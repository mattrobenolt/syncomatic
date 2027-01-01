//go:build linux

package interop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	watchContinuousLimit   = 5 * time.Minute
	watchRuleChangeLimit   = 3 * time.Minute
	watchLockServiceLimit  = 3 * time.Minute
	watchScaleDeleteLimit  = 6 * time.Minute
	watchScaleDeleteSettle = 3 * time.Minute
	watchLockDrainProof    = 2500 * time.Millisecond
	watchLockPullerDelayS  = 5
	watchForceScanLimit    = 30 * time.Second
	watchSoakBaseLimit     = 8 * time.Minute
	watchSoakRoundLimit    = time.Minute
	watchSettleLimit       = time.Minute
	watchSettleTickLimit   = 16
	watchQuietTickCount    = 2
	watchPollInterval      = 50 * time.Millisecond
	watchDefaultSeed       = int64(0x5eedc0de)
)

type watchStats struct {
	received  uint64
	sent      uint64
	requested uint64
	reused    uint64
}

func (s *watchStats) add(other watchStats) {
	s.received += other.received
	s.sent += other.sent
	s.requested += other.requested
	s.reused += other.reused
}

type watchEvent struct {
	kind  string
	stats watchStats
	err   error
}

type watchClient struct {
	command    *exec.Cmd
	done       chan struct{}
	readDone   chan struct{}
	stderrFile *os.File

	mu      sync.Mutex
	waitErr error
	events  []watchEvent
	notify  chan struct{}
}

type watchHarness struct {
	sandbox *sandbox
	client  *watchClient
}

type watchMemory struct {
	rssKB uint64
	hwmKB uint64
}

func newWatchHarness(t *testing.T) *watchHarness {
	t.Helper()
	h := &watchHarness{sandbox: newTreeSandbox(t)}
	t.Cleanup(func() {
		h.stopClient(t)
		if t.Failed() {
			h.logClientStderr(t)
		}
	})
	return h
}

func TestWatchContinuous(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchContinuousLimit)
	defer cancel()
	t.Logf("watch continuous test timeout=%s; stock and client are disposable loopback processes", watchContinuousLimit)

	h := newWatchHarness(t)
	s := h.sandbox
	localCreate := syncTestBytes(3*syncTestBlockSize, 11)
	remoteCreate := syncTestBytes(3*syncTestBlockSize, 23)
	remoteRename := []byte("remote rename source\n")
	fixtures := []struct {
		root    string
		name    string
		payload []byte
	}{
		{s.local, "local-create.bin", localCreate},
		{s.local, "local-rename.txt", []byte("local rename source\n")},
		{s.local, "local-delete.txt", []byte("local delete source\n")},
		{s.local, "conflict.txt", []byte("common conflict ancestor\n")},
		{s.remote, "remote-create.bin", remoteCreate},
		{s.remote, "remote-rename.txt", remoteRename},
		{s.remote, "remote-delete.txt", []byte("remote delete source\n")},
	}
	want := make(treeModel, len(fixtures)+8)
	knownPaths := make(map[string]struct{})
	for _, fixture := range fixtures {
		treeWrite(t, fixture.root, fixture.name, fixture.payload, 0o644)
		want[fixture.name] = treeFileEntry(fixture.payload, 0o644)
		knownPaths[fixture.name] = struct{}{}
	}

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	firstPID := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats.received == 0 || ready.stats.sent == 0 {
		t.Fatalf("initial watch ready stats = %+v, want remote and local index rows", ready.stats)
	}
	h.settle(ctx, t, cursor, want)
	h.requireReadyCount(t, 1)

	// All edits made while the persistent client runs are cooperative. The
	// client-created flock serializes the harness with offline scan, incoming
	// transfers and reconciliation; stock's REST scan completes before unlock.
	localUpdated := bytes.Clone(localCreate)
	localUpdated[17] ^= 0xff
	localNew := syncTestBytes(syncTestBlockSize+71, 37)
	start := h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, "local-create.bin", localUpdated, 0o644)
		syncTestRename(t, s.local, "local-rename.txt", "local-renamed.txt")
		syncTestRemove(t, s.local, "local-delete.txt")
		treeWrite(t, s.local, "local-new.bin", localNew, 0o644)
	})
	want["local-create.bin"] = treeFileEntry(localUpdated, 0o644)
	want["local-renamed.txt"] = want["local-rename.txt"]
	delete(want, "local-rename.txt")
	delete(want, "local-delete.txt")
	want["local-new.bin"] = treeFileEntry(localNew, 0o644)
	knownPaths["local-renamed.txt"] = struct{}{}
	knownPaths["local-new.bin"] = struct{}{}
	localStats := h.settle(ctx, t, start, want)
	if localStats.sent != 5 {
		t.Fatalf("local CRUD sent rows = %d, want update + rename pair + delete + create = 5 (all stats %+v)", localStats.sent, localStats)
	}
	if localStats.requested != 0 || localStats.reused != 0 {
		t.Fatalf("local-only CRUD transfer stats = %+v, want no incoming blocks", localStats)
	}
	h.requireSameConnection(t, firstPID, 1)

	remoteUpdated := bytes.Clone(remoteCreate)
	remoteUpdated[syncTestBlockSize+117] ^= 0xff // Reuse the two unchanged blocks.
	remoteNew := syncTestBytes(syncTestBlockSize+93, 51)
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.remote, "remote-create.bin", remoteUpdated, 0o644)
		syncTestRename(t, s.remote, "remote-rename.txt", "remote-renamed.txt")
		syncTestRemove(t, s.remote, "remote-delete.txt")
		treeWrite(t, s.remote, "remote-new.bin", remoteNew, 0o644)
	})
	want["remote-create.bin"] = treeFileEntry(remoteUpdated, 0o644)
	want["remote-renamed.txt"] = want["remote-rename.txt"]
	delete(want, "remote-rename.txt")
	delete(want, "remote-delete.txt")
	want["remote-new.bin"] = treeFileEntry(remoteNew, 0o644)
	knownPaths["remote-renamed.txt"] = struct{}{}
	knownPaths["remote-new.bin"] = struct{}{}
	remoteStats := h.settle(ctx, t, start, want)
	if remoteStats.received != 5 {
		t.Fatalf("remote CRUD received rows = %d, want update + rename pair + delete + create = 5 (all stats %+v)", remoteStats.received, remoteStats)
	}
	wantRequested := uint64(syncTestBlockSize + len(remoteNew) + len(remoteRename))
	if remoteStats.requested != wantRequested {
		t.Fatalf("remote CRUD requested bytes = %d, want one changed block plus remote-new.bin and the renamed destination payload (%d)", remoteStats.requested, wantRequested)
	}
	if wantReused := uint64(2 * syncTestBlockSize); remoteStats.reused != wantReused {
		t.Fatalf("remote CRUD reused bytes = %d, want two unchanged blocks (%d)", remoteStats.reused, wantReused)
	}
	h.requireSameConnection(t, firstPID, 1)

	localWinner := syncTestBytes(syncTestBlockSize+19, 67)
	remoteLoser := syncTestBytes(syncTestBlockSize+29, 79)
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, "conflict.txt", localWinner, 0o644)
		treeWrite(t, s.remote, "conflict.txt", remoteLoser, 0o644)
		syncTestMtime(t, s.local, "conflict.txt", 1_700_000_200)
		syncTestMtime(t, s.remote, "conflict.txt", 1_700_000_100)
	})
	want, conflictStats := h.settleConflict(ctx, t, start, want, "conflict.txt", localWinner, remoteLoser)
	for name := range want {
		knownPaths[name] = struct{}{}
	}
	if conflictStats.received == 0 || conflictStats.sent == 0 {
		t.Fatalf("offline conflict stats = %+v, want metadata rows in both directions", conflictStats)
	}
	h.requireSameConnection(t, firstPID, 1)

	// A stock transport failure must discard the old stream. Both shares change
	// while disconnected; the same client PID must reconnect and resume both
	// directions using the unchanged stock config and persistent client state.
	h.sandbox.stopStock(t)
	localDisconnected := []byte("local edit while stock was disconnected\n")
	remoteDisconnected := []byte("remote edit while stock was disconnected\n")
	h.withEditLock(ctx, t, func() {
		treeWrite(t, s.local, "local-disconnected.txt", localDisconnected, 0o644)
		treeWrite(t, s.remote, "remote-disconnected.txt", remoteDisconnected, 0o644)
	})
	want["local-disconnected.txt"] = treeFileEntry(localDisconnected, 0o644)
	want["remote-disconnected.txt"] = treeFileEntry(remoteDisconnected, 0o644)
	knownPaths["local-disconnected.txt"] = struct{}{}
	knownPaths["remote-disconnected.txt"] = struct{}{}
	reconnectStart := h.client.eventCount()
	h.startStock(ctx, t)
	reconnected, afterReconnect := h.waitEvent(ctx, t, reconnectStart, "ready")
	if reconnected.stats.received == 0 || reconnected.stats.sent == 0 {
		t.Fatalf("reconnect ready stats = %+v, want actual remote and local metadata rows", reconnected.stats)
	}
	// A resumed full index and the rows adopted during this reconciliation can
	// each contribute metadata; neither direction may exceed that combined bound.
	h.requireMetadataBound(t, reconnected.stats, 2*len(knownPaths))
	h.settle(ctx, t, afterReconnect, want)
	if got := h.client.command.Process.Pid; got != firstPID {
		t.Fatalf("client PID changed across stock restart: got %d, want %d", got, firstPID)
	}
	h.requireReadyCount(t, 2)

	// Restart only the client after two quiet ticks drained all asynchronous
	// adoption announcements. A clean resume needs no metadata or payload in
	// either direction; subsequent increments carry one row each way.
	h.stopClient(t)
	h.startClient(ctx, t)
	restarted, afterRestart := h.waitEvent(ctx, t, 0, "ready")
	if restarted.stats != (watchStats{}) {
		t.Fatalf("clean client restart ready stats = %+v, want zero metadata and payload in both directions", restarted.stats)
	}
	h.settle(ctx, t, afterRestart, want)
	h.requireReadyCount(t, 1)

	remoteIncremental := []byte("one remote row after the persistent client restart\n")
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.remote, "remote-new.bin", remoteIncremental, 0o644)
	})
	want["remote-new.bin"] = treeFileEntry(remoteIncremental, 0o644)
	incremental := h.settle(ctx, t, start, want)
	if incremental.received != 1 || incremental.sent != 1 {
		t.Fatalf("single remote update stats = %+v, want exactly one received row and one locally adopted row announced back", incremental)
	}
	if incremental.requested != uint64(len(remoteIncremental)) || incremental.reused != 0 {
		t.Fatalf("single small remote update transfer stats = %+v, want exactly %d requested bytes", incremental, len(remoteIncremental))
	}

	localIncremental := []byte("one local row after the persistent client restart\n")
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, "local-new.bin", localIncremental, 0o644)
	})
	want["local-new.bin"] = treeFileEntry(localIncremental, 0o644)
	incremental = h.settle(ctx, t, start, want)
	if incremental.sent != 1 || incremental.received != 1 {
		t.Fatalf("single local update stats = %+v, want exactly one sent row and one stock adoption row echoed back", incremental)
	}
	h.requireReadyCount(t, 1)
	h.sandbox.daemon.assertRunning(t)
}

func TestWatchLockService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchLockServiceLimit)
	defer cancel()
	t.Logf("watch lock-service test timeout=%s, minimum held-lock drain proof=%s, stock pullerDelayS=%d",
		watchLockServiceLimit, watchLockDrainProof, watchLockPullerDelayS)

	h := newWatchHarness(t)
	s := h.sandbox
	want := treeModel{}
	h.startStock(ctx, t)
	// Only this disposable folder delays pulling. Stock cannot finish before
	// the drain proof even on a fast host, so pending work is deterministic.
	h.setStockPullerDelay(ctx, t, watchLockPullerDelayS)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats != (watchStats{}) {
		t.Fatalf("initial lock-service ready stats = %+v, want zero", ready.stats)
	}
	h.settle(ctx, t, cursor, want)

	// Announce enough distinct files for a substantial stock pull. The five-
	// second puller delay guarantees pending work beyond the client's two-second
	// idle drain. Do not settle after this announcement: taking the lock
	// immediately is the regression window.
	start := h.client.eventCount()
	h.withEditLock(ctx, t, func() {
		scaleCreateFiles(t, s.local, "locked", scaleStockFiles, want)
	})
	announced, _ := h.waitEvent(ctx, t, start, "tick")
	if announced.stats.sent < scaleStockFiles {
		t.Fatalf("large local announcement sent %d rows, want at least %d", announced.stats.sent, scaleStockFiles)
	}

	h.withEditLock(ctx, t, func() {
		heldSince := time.Now()
		time.Sleep(watchLockDrainProof)
		idle, status := s.stockIdle(ctx)
		if idle {
			t.Fatalf("stock finished the large pull before the drain proof elapsed; status=%s", status)
		}
		// This waits for stock's outstanding pulls and then forces a scan while
		// the harness still owns edit.lock. The client must keep serving blocks.
		h.forceStockScan(ctx, t)
		if elapsed := time.Since(heldSince); elapsed < watchLockDrainProof {
			t.Fatalf("lock held for %s, want at least %s", elapsed, watchLockDrainProof)
		}
		treeRequireTree(t, s.remote, want)
	})

	// Stock echoes the adopted rows after the pull. Drain those without
	// weakening the single-PID/single-connection requirement or exact trees.
	h.settle(ctx, t, h.client.eventCount(), want)
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}
	h.requireSameConnection(t, pid, 1)
}

func TestWatchRemoteSubtreeDeleteScale(t *testing.T) {
	switch os.Getenv("SYNCOMATIC_SCALE") {
	case "":
		t.Skip("SYNCOMATIC_SCALE=1 is required for the multi-batch remote subtree deletion test")
	case "1":
	default:
		t.Fatal("SYNCOMATIC_SCALE must be unset or 1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), watchScaleDeleteLimit)
	defer cancel()
	t.Logf("watch remote subtree deletion test overall_timeout=%s deletion_settle_timeout=%s", watchScaleDeleteLimit, watchScaleDeleteSettle)

	h := newWatchHarness(t)
	s := h.sandbox
	want := make(treeModel, scaleTrackedPathsMax)
	scaleCreateFiles(t, s.remote, "remote", scaleStockFiles, want)
	if len(want) <= 1000 {
		t.Fatalf("remote subtree fixture has %d entries, want more than 1000", len(want))
	}
	h.startStock(ctx, t)
	initialStarted := time.Now()
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	t.Logf("remote scale initial ready took %s: received=%d sent=%d requested=%d reused=%d",
		time.Since(initialStarted).Round(time.Millisecond), ready.stats.received, ready.stats.sent, ready.stats.requested, ready.stats.reused)
	if ready.stats.received < scaleStockFiles || ready.stats.requested == 0 {
		t.Fatalf("remote scale initial ready stats = %+v, want all files and payload", ready.stats)
	}
	h.settle(ctx, t, cursor, want)
	t.Logf("remote scale initial ready and quiet drain took %s", time.Since(initialStarted).Round(time.Millisecond))
	h.requireSameConnection(t, pid, 1)

	deleteStarted := time.Now()
	start := h.changeUnderLock(ctx, t, func() {
		if err := os.RemoveAll(treePath(s.remote, "remote")); err != nil {
			t.Fatalf("remove synced remote subtree: %v", err)
		}
		for name := range want {
			delete(want, name)
		}
	})
	deleted := h.settleWithLimit(ctx, t, start, want, watchScaleDeleteSettle)
	t.Logf("remote subtree deletion and quiet drain took %s: received=%d sent=%d requested=%d reused=%d",
		time.Since(deleteStarted).Round(time.Millisecond), deleted.received, deleted.sent, deleted.requested, deleted.reused)
	if deleted.received < scaleStockFiles {
		t.Fatalf("remote subtree deletion received %d rows, want at least %d file tombstones", deleted.received, scaleStockFiles)
	}
	if deleted.requested != 0 || deleted.reused != 0 {
		t.Fatalf("remote subtree deletion moved payload: %+v", deleted)
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}
	h.requireSameConnection(t, pid, 1)
}

func TestWatchRuleChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchRuleChangeLimit)
	defer cancel()
	t.Logf("watch rule-change test timeout=%s", watchRuleChangeLimit)

	h := newWatchHarness(t)
	s := h.sandbox
	const name = "tracked.txt"
	payload := syncTestBytes(syncTestBlockSize+43, 101)
	want := treeModel{}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want) // Both shares start with only .stfolder.
	}

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats != (watchStats{}) {
		t.Fatalf("initially empty watch ready stats = %+v, want zero", ready.stats)
	}
	h.settle(ctx, t, cursor, want)
	h.requireSameConnection(t, pid, 1)

	start := h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, name, payload, 0o644)
	})
	want[name] = treeFileEntry(payload, 0o644)
	created := h.settle(ctx, t, start, want)
	if created.sent != 1 || created.received != 1 {
		t.Fatalf("initial tracked-file create stats = %+v, want one row each way", created)
	}
	h.requireSameConnection(t, pid, 1)

	// Changing raw ignore rules rotates the local index generation. The watch
	// must reconnect automatically, and its full replacement excludes tracked.
	ignoreRules := []byte("/tracked.txt\n")
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, ".stignore", ignoreRules, 0o644)
	})
	ignoredReady, afterIgnored := h.waitEvent(ctx, t, start, "ready")
	if ignoredReady.stats != (watchStats{}) {
		t.Fatalf("ignore-generation ready stats = %+v, want an empty replacement and no transferred payload", ignoredReady.stats)
	}
	h.requireSameConnection(t, pid, 2)
	ignored := h.settleViews(ctx, t, afterIgnored, treeModel{}, want, name)
	if ignored.sent != 0 || ignored.requested != 0 || ignored.reused != 0 {
		t.Fatalf("ignored tracked file was announced or fetched: %+v", ignored)
	}
	treeRequireFile(t, s.local, name, payload, 0o644)
	treeRequireFile(t, s.remote, name, payload, 0o644)
	syncTestRequireFile(t, s.local, ".stignore", ignoreRules)
	syncTestRequireAbsent(t, s.remote, ".stignore")

	// Ignored absence is not a local tombstone: deleting the private copy must
	// leave stock's tracked payload untouched and emit no metadata or blocks.
	start = h.changeUnderLock(ctx, t, func() {
		syncTestRemove(t, s.local, name)
	})
	deleted := h.settleViews(ctx, t, start, treeModel{}, want, name)
	if deleted != (watchStats{}) {
		t.Fatalf("local delete while ignored stats = %+v, want no announcement or transfer", deleted)
	}
	syncTestRequireAbsent(t, s.local, name)
	treeRequireFile(t, s.remote, name, payload, 0o644)
	h.requireSameConnection(t, pid, 2)

	// Removing the rules rotates again. The full effective remote row restores
	// the deleted local file instead of treating its ignored absence as a delete.
	start = h.changeUnderLock(ctx, t, func() {
		syncTestRemove(t, s.local, ".stignore")
	})
	restoredReady, afterRestore := h.waitEvent(ctx, t, start, "ready")
	if restoredReady.stats.sent != 1 || restoredReady.stats.requested != uint64(len(payload)) || restoredReady.stats.reused != 0 {
		t.Fatalf("unignore restoration ready stats = %+v, want one adopted row and %d requested bytes", restoredReady.stats, len(payload))
	}
	h.requireSameConnection(t, pid, 3)
	h.settle(ctx, t, afterRestore, want)
	for _, root := range []string{s.local, s.remote} {
		treeRequireFile(t, root, name, payload, 0o644)
		syncTestRequireAbsent(t, root, ".stignore")
	}
	h.requireSameConnection(t, pid, 3)
	s.daemon.assertRunning(t)
}

func TestWatchSoak(t *testing.T) {
	roundsText := os.Getenv("SYNCOMATIC_SOAK_ROUNDS")
	if roundsText == "" {
		t.Skip("SYNCOMATIC_SOAK_ROUNDS is unset; set a positive round count and a suitable go test -timeout for the persistent scale soak")
	}
	rounds, err := strconv.Atoi(roundsText)
	if err != nil || rounds <= 0 {
		t.Fatalf("SYNCOMATIC_SOAK_ROUNDS = %q, want a positive decimal integer", roundsText)
	}
	seed := watchDefaultSeed
	if text := os.Getenv("SYNCOMATIC_SEED"); text != "" {
		seed, err = strconv.ParseInt(text, 0, 64)
		if err != nil {
			t.Fatalf("parse SYNCOMATIC_SEED %q: %v", text, err)
		}
	}
	limit := watchSoakBaseLimit + time.Duration(rounds)*watchSoakRoundLimit
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	t.Logf("watch soak seed=%d (%#x), rounds=%d, internal timeout=%s; set go test -timeout above this internal budget", seed, seed, rounds, limit)

	h := newWatchHarness(t)
	s := h.sandbox
	want := make(treeModel, scaleTrackedPathsMax)
	scaleCreateFiles(t, s.remote, "stock", scaleStockFiles, want)
	scaleCreateFiles(t, s.local, "client", scaleClientFiles, want)
	// The third fixture contributes 1060 entries: 1048 files, eleven
	// directories and its root. The initial live tree is exactly 4096 paths.
	scaleCreateFiles(t, s.remote, "soak", 1048, want)
	if len(want) != scaleTrackedPathsMax {
		t.Fatalf("watch soak initial model has %d paths, want exactly %d", len(want), scaleTrackedPathsMax)
	}
	pathPool := watchRegularNames(want)
	t.Logf("watch soak scale fixture initial_paths=%d path_limit=%d", len(want), scaleTrackedPathsMax)

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats.received == 0 || ready.stats.sent == 0 || ready.stats.requested == 0 {
		t.Fatalf("4096-path initial ready stats = %+v, want both metadata directions and incoming payload", ready.stats)
	}
	h.settle(ctx, t, cursor, want)
	watchRequireObjectBound(t, s.state)
	h.requireReadyCount(t, 1)

	// Retire 256 remote files in one real reconciliation. Their names become a
	// fixed absent-name pool for later creates and renames, so every subsequent
	// pass still loads a full effective 4096-row history without unbounded
	// tombstone growth, regardless of the requested round count.
	const retiredFiles = 256
	primingStart := h.changeUnderLock(ctx, t, func() {
		for index := 1048 - retiredFiles; index < 1048; index++ {
			name := scaleFileName("soak", index)
			syncTestRemove(t, s.remote, name)
			delete(want, name)
		}
	})
	primingStats := h.settle(ctx, t, primingStart, want)
	watchRequireObjectBound(t, s.state)
	if primingStats.received < retiredFiles {
		t.Fatalf("scale priming deletion received %d rows, want at least %d file tombstones (all stats %+v)", primingStats.received, retiredFiles, primingStats)
	}
	h.requireSameConnection(t, pid, 1)

	rng := rand.New(rand.NewSource(seed))
	total := ready.stats
	total.add(primingStats)
	maxClientMemory := watchMemory{}
	maxStockMemory := watchMemory{}
	for round := 0; round < rounds; round++ {
		root, side := s.local, "local"
		if round%2 == 1 {
			root, side = s.remote, "remote"
		}
		roundStarted := time.Now()
		start := h.changeUnderLock(ctx, t, func() {
			for operationIndex, operation := range rng.Perm(4) {
				names := watchRegularNames(want)
				available := watchAvailableNames(want, pathPool)
				if len(names) == 0 || len(available) == 0 {
					t.Fatalf("seed=%d round=%d operation=%d has %d live files and %d available paths",
						seed, round, operation, len(names), len(available))
				}
				switch operation {
				case 0: // create or recreate an absent pool path
					name := available[rng.Intn(len(available))]
					payload := watchSoakPayload(rng, round, operationIndex)
					treeWrite(t, root, name, payload, 0o644)
					want[name] = treeFileEntry(payload, 0o644)
				case 1: // update
					name := names[rng.Intn(len(names))]
					payload := watchSoakPayload(rng, round, operationIndex)
					treeWrite(t, root, name, payload, want[name].mode)
					want[name] = treeFileEntry(payload, want[name].mode)
				case 2: // delete
					name := names[rng.Intn(len(names))]
					syncTestRemove(t, root, name)
					delete(want, name)
				case 3: // rename to an absent pool path
					oldName := names[rng.Intn(len(names))]
					newName := available[rng.Intn(len(available))]
					syncTestRename(t, root, oldName, newName)
					want[newName] = want[oldName]
					delete(want, oldName)
				}
			}
		})
		roundStats := h.settle(ctx, t, start, want)
		watchRequireObjectBound(t, s.state)
		if side == "local" && roundStats.sent == 0 {
			t.Fatalf("seed=%d round=%d local mixed operations sent no metadata: %+v", seed, round, roundStats)
		}
		if side == "remote" && roundStats.received == 0 {
			t.Fatalf("seed=%d round=%d remote mixed operations received no metadata: %+v", seed, round, roundStats)
		}
		total.add(roundStats)
		h.requireSameConnection(t, pid, 1)

		clientMemory, err := watchReadMemory(h.client.command.Process.Pid)
		if err != nil {
			t.Fatalf("read client /proc memory after round %d: %v", round, err)
		}
		stockMemory, err := watchReadMemory(s.daemon.command.Process.Pid)
		if err != nil {
			t.Fatalf("read stock /proc memory after round %d: %v", round, err)
		}
		maxClientMemory = watchMaxMemory(maxClientMemory, clientMemory)
		maxStockMemory = watchMaxMemory(maxStockMemory, stockMemory)
		t.Logf("seed=%d round=%d side=%s paths=%d elapsed=%s received=%d sent=%d requested=%d reused=%d client_rss_kb=%d stock_rss_kb=%d",
			seed, round, side, len(want), time.Since(roundStarted).Round(time.Millisecond),
			roundStats.received, roundStats.sent, roundStats.requested, roundStats.reused,
			clientMemory.rssKB, stockMemory.rssKB)
	}
	t.Logf("watch soak measured seed=%d rounds=%d final_paths=%d received_rows=%d sent_rows=%d requested_bytes=%d reused_bytes=%d client_max_rss_kb=%d client_max_hwm_kb=%d stock_max_rss_kb=%d stock_max_hwm_kb=%d",
		seed, rounds, len(want), total.received, total.sent, total.requested, total.reused,
		maxClientMemory.rssKB, maxClientMemory.hwmKB, maxStockMemory.rssKB, maxStockMemory.hwmKB)
	h.logClientStderr(t) // Diagnostics are informational and never a failure.
}

func (h *watchHarness) startStock(ctx context.Context, t *testing.T) {
	t.Helper()
	s := h.sandbox
	if s.daemon != nil {
		t.Fatal("watch stock started while a previous stock process is still running")
	}
	s.operation++
	stockCtx, cancel := context.WithCancel(ctx)
	s.stockCancel = cancel
	s.stockLogPath = filepath.Join(s.home, fmt.Sprintf("watch-stock-%03d.log", s.operation))
	logFile, err := os.Create(s.stockLogPath)
	if err != nil {
		cancel()
		t.Fatalf("create watch stock log: %v", err)
	}
	command := exec.CommandContext(stockCtx, "syncthing", "serve",
		"--home", s.home, "--no-browser", "--no-upgrade", "--no-restart", "--log-file=-")
	command.Env = append(os.Environ(), "STMONITORED=yes", "STGUIAPIKEY="+s.apiKey)
	command.Stdout = logFile
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		logFile.Close()
		cancel()
		t.Fatalf("start watch stock Syncthing: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- command.Wait()
		close(done)
	}()
	daemon := &stockDaemon{command: command, done: done, logPath: s.stockLogPath, logFile: logFile}
	s.daemon = daemon
	daemon.waitReady(t, s.port)

	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	for {
		if strings.Contains(daemon.logs(), "Completed initial scan") {
			return
		}
		select {
		case err := <-daemon.done:
			t.Fatalf("watch stock exited before completing its initial scan: %v\n%s", err, daemon.logs())
		case <-ctx.Done():
			t.Fatalf("watch stock initial scan did not complete: %v\n%s", context.Cause(ctx), daemon.logs())
		case <-ticker.C:
		}
	}
}

func (h *watchHarness) startClient(ctx context.Context, t *testing.T) {
	t.Helper()
	s := h.sandbox
	if h.client != nil {
		t.Fatal("watch client started while a previous client is still running")
	}
	s.clientLogPath = filepath.Join(s.home, fmt.Sprintf("watch-client-%03d.stderr.log", s.operation))
	stderrFile, err := os.Create(s.clientLogPath)
	if err != nil {
		t.Fatalf("create watch client stderr log: %v", err)
	}
	command := exec.CommandContext(ctx, s.binaryPath, "--watch",
		s.certPath, s.keyPath, s.peerID, s.port, stockFolderID, s.local, s.state)
	command.Stderr = stderrFile
	stdout, err := command.StdoutPipe()
	if err != nil {
		stderrFile.Close()
		t.Fatalf("create watch client stdout pipe: %v", err)
	}
	if err := command.Start(); err != nil {
		stderrFile.Close()
		t.Fatalf("start syncomatic-pull --watch: %v", err)
	}
	client := &watchClient{
		command:    command,
		done:       make(chan struct{}),
		readDone:   make(chan struct{}),
		stderrFile: stderrFile,
		notify:     make(chan struct{}),
	}
	h.client = client
	go client.readStdout(stdout)
	go func() {
		err := command.Wait()
		client.mu.Lock()
		client.waitErr = err
		client.signalLocked()
		client.mu.Unlock()
		close(client.done)
	}()
}

func (c *watchClient) readStdout(reader io.Reader) {
	defer close(c.readDone)
	buffered := bufio.NewReader(reader)
	for {
		line, err := buffered.ReadString('\n')
		if len(line) != 0 {
			event := watchEvent{}
			event.kind, event.stats, event.err = parseWatchEvent(line)
			c.mu.Lock()
			c.events = append(c.events, event)
			c.signalLocked()
			c.mu.Unlock()
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				c.mu.Lock()
				c.events = append(c.events, watchEvent{err: fmt.Errorf("read watch stdout: %w", err)})
				c.signalLocked()
				c.mu.Unlock()
			}
			return
		}
	}
}

func (c *watchClient) signalLocked() {
	close(c.notify)
	c.notify = make(chan struct{})
}

func parseWatchEvent(line string) (string, watchStats, error) {
	for _, kind := range []string{"ready", "tick"} {
		prefix := "watch " + kind + " "
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		var parsed watchStats
		if _, err := fmt.Sscanf(line, "watch "+kind+" received=%d sent=%d requested=%d reused=%d\n",
			&parsed.received, &parsed.sent, &parsed.requested, &parsed.reused); err != nil {
			return "", watchStats{}, fmt.Errorf("parse watch %s line %q: %w", kind, line, err)
		}
		canonical := fmt.Sprintf("watch %s received=%d sent=%d requested=%d reused=%d\n",
			kind, parsed.received, parsed.sent, parsed.requested, parsed.reused)
		if line != canonical {
			return "", watchStats{}, fmt.Errorf("watch line %q does not match canonical form %q", line, canonical)
		}
		return kind, parsed, nil
	}
	return "", watchStats{}, fmt.Errorf("unexpected watch stdout line %q", line)
}

func (c *watchClient) eventCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.events)
}

func (c *watchClient) eventAt(index int) (watchEvent, <-chan struct{}, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if index < len(c.events) {
		return c.events[index], nil, true
	}
	return watchEvent{}, c.notify, false
}

func (c *watchClient) statsBetween(start, end int) (watchStats, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var total watchStats
	readyCount := 0
	for index := start; index < end && index < len(c.events); index++ {
		event := c.events[index]
		if event.err != nil {
			return watchStats{}, readyCount, event.err
		}
		if event.kind == "ready" {
			readyCount++
		}
		total.add(event.stats)
	}
	return total, readyCount, nil
}

func (c *watchClient) readyCount() (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, event := range c.events {
		if event.err != nil {
			return 0, event.err
		}
		if event.kind == "ready" {
			count++
		}
	}
	return count, nil
}

func (h *watchHarness) waitEvent(ctx context.Context, t *testing.T, after int, wantKind string) (watchEvent, int) {
	t.Helper()
	client := h.client
	if client == nil {
		t.Fatal("wait for watch event without a running client")
	}
	for {
		event, notify, ok := client.eventAt(after)
		if ok {
			if event.err != nil {
				t.Fatalf("watch stdout failed after event %d: %v", after, event.err)
			}
			if event.kind != wantKind {
				t.Fatalf("watch event %d = %q (%+v), want %q", after, event.kind, event.stats, wantKind)
			}
			return event, after + 1
		}
		var stockDone <-chan error
		if h.sandbox.daemon != nil {
			stockDone = h.sandbox.daemon.done
		}
		select {
		case <-notify:
		case <-client.done:
			client.mu.Lock()
			waitErr := client.waitErr
			client.mu.Unlock()
			t.Fatalf("watch client exited before event %d (%s): %v", after, wantKind, waitErr)
		case err := <-stockDone:
			t.Fatalf("watch stock exited before client event %d (%s): %v", after, wantKind, err)
		case <-ctx.Done():
			t.Fatalf("timed out waiting for watch %s event %d: %v", wantKind, after, context.Cause(ctx))
		}
	}
}

func (h *watchHarness) requireReadyCount(t *testing.T, want int) {
	t.Helper()
	got, err := h.client.readyCount()
	if err != nil {
		t.Fatalf("invalid watch stdout: %v", err)
	}
	if got != want {
		t.Fatalf("watch ready count = %d, want %d (one per TLS connection)", got, want)
	}
}

func (h *watchHarness) requireSameConnection(t *testing.T, pid, readyCount int) {
	t.Helper()
	if got := h.client.command.Process.Pid; got != pid {
		t.Fatalf("watch client PID = %d, want original persistent PID %d", got, pid)
	}
	h.requireReadyCount(t, readyCount)
	select {
	case <-h.client.done:
		t.Fatal("persistent watch client exited unexpectedly")
	default:
	}
}

func (h *watchHarness) settle(ctx context.Context, t *testing.T, start int, want treeModel) watchStats {
	t.Helper()
	return h.settleWithLimit(ctx, t, start, want, watchSettleLimit)
}

func (h *watchHarness) settleWithLimit(ctx context.Context, t *testing.T, start int, want treeModel, limit time.Duration) watchStats {
	t.Helper()
	return h.settleViewsWithLimit(ctx, t, start, want, want, limit)
}

func (h *watchHarness) settleViews(ctx context.Context, t *testing.T, start int,
	localWant, remoteWant treeModel, localIgnored ...string,
) watchStats {
	t.Helper()
	return h.settleViewsWithLimit(ctx, t, start, localWant, remoteWant, watchSettleLimit, localIgnored...)
}

func (h *watchHarness) settleViewsWithLimit(ctx context.Context, t *testing.T, start int,
	localWant, remoteWant treeModel, limit time.Duration, localIgnored ...string,
) watchStats {
	t.Helper()
	settleCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	_, _ = h.waitEvent(settleCtx, t, start, "tick")
	h.waitViews(settleCtx, t, localWant, remoteWant, localIgnored...)
	h.waitStockIdle(settleCtx, t)
	// Stock can announce its own successful pulls after REST reports idle.
	// Drain until two consecutive ticks carry no traffic; every tick from the
	// original pass through the second quiet one contributes to the oracle.
	end := h.waitQuiet(settleCtx, t, h.client.eventCount())
	treeRequireTree(t, h.sandbox.local, localWant, localIgnored...)
	treeRequireTree(t, h.sandbox.remote, remoteWant)
	total, readies, err := h.client.statsBetween(start, end)
	if err != nil {
		t.Fatalf("invalid watch stdout during reconciliation: %v", err)
	}
	if readies != 0 {
		t.Fatalf("unexpected TLS reconnect during a persistent reconciliation (ready count delta %d)", readies)
	}
	return total
}

func (h *watchHarness) waitQuiet(ctx context.Context, t *testing.T, start int) int {
	t.Helper()
	cursor := start
	quiet := 0
	for tick := 1; tick <= watchSettleTickLimit; tick++ {
		event, next := h.waitEvent(ctx, t, cursor, "tick")
		cursor = next
		if event.stats == (watchStats{}) {
			quiet++
		} else {
			quiet = 0
		}
		if quiet == watchQuietTickCount {
			return cursor
		}
	}
	total, readies, err := h.client.statsBetween(start, cursor)
	if err != nil {
		t.Fatalf("invalid watch stdout while draining: %v", err)
	}
	t.Fatalf("watch did not reach %d consecutive quiet ticks within %d ticks; drained stats = %+v, ready delta = %d",
		watchQuietTickCount, watchSettleTickLimit, total, readies)
	return 0
}

func (h *watchHarness) settleConflict(ctx context.Context, t *testing.T, start int,
	base treeModel, name string, winner, loser []byte,
) (treeModel, watchStats) {
	t.Helper()
	settleCtx, cancel := context.WithTimeout(ctx, watchSettleLimit)
	defer cancel()
	_, _ = h.waitEvent(settleCtx, t, start, "tick")
	want := h.waitConflictTrees(settleCtx, t, base, name, winner, loser)
	h.waitStockIdle(settleCtx, t)
	end := h.waitQuiet(settleCtx, t, h.client.eventCount())
	for _, root := range []string{h.sandbox.local, h.sandbox.remote} {
		treeRequireTree(t, root, want)
	}
	total, readies, err := h.client.statsBetween(start, end)
	if err != nil {
		t.Fatalf("invalid watch stdout during conflict reconciliation: %v", err)
	}
	if readies != 0 {
		t.Fatalf("unexpected TLS reconnect during conflict reconciliation (ready count delta %d)", readies)
	}
	return want, total
}

func (h *watchHarness) waitConflictTrees(ctx context.Context, t *testing.T,
	base treeModel, name string, winner, loser []byte,
) treeModel {
	t.Helper()
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	last := "conflict has not appeared on both roots"
	for {
		localConflict, localErr := watchFindConflict(h.sandbox.local, name)
		remoteConflict, remoteErr := watchFindConflict(h.sandbox.remote, name)
		if localErr == nil && remoteErr == nil && localConflict == remoteConflict {
			candidate := make(treeModel, len(base)+2)
			for path, entry := range base {
				candidate[path] = entry
			}
			candidate[name] = treeFileEntry(winner, 0o644)
			candidate[localConflict] = treeFileEntry(loser, 0o644)
			localDiff, localDiffErr := watchTreeDifference(h.sandbox.local, candidate)
			remoteDiff, remoteDiffErr := watchTreeDifference(h.sandbox.remote, candidate)
			if localDiffErr == nil && remoteDiffErr == nil && localDiff == "" && remoteDiff == "" {
				return candidate
			}
			last = fmt.Sprintf("local: %s (%v); remote: %s (%v)", localDiff, localDiffErr, remoteDiff, remoteDiffErr)
		} else {
			last = fmt.Sprintf("local conflict=%q err=%v; remote conflict=%q err=%v", localConflict, localErr, remoteConflict, remoteErr)
		}
		select {
		case <-h.client.done:
			t.Fatalf("watch client exited during conflict convergence: %s", last)
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("watch stock exited during conflict convergence: %v; %s", err, last)
		case <-ctx.Done():
			t.Fatalf("conflict trees did not converge: %v; %s", context.Cause(ctx), last)
		case <-ticker.C:
		}
	}
}

func watchFindConflict(root, name string) (string, error) {
	extension := filepath.Ext(name)
	prefix := strings.TrimSuffix(name, extension) + ".sync-conflict-"
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", err
	}
	var conflicts []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) && strings.HasSuffix(entry.Name(), extension) {
			conflicts = append(conflicts, entry.Name())
		}
	}
	if len(conflicts) != 1 {
		return "", fmt.Errorf("conflict copies = %q, want exactly one", conflicts)
	}
	return conflicts[0], nil
}

func (h *watchHarness) changeUnderLock(ctx context.Context, t *testing.T, change func()) int {
	t.Helper()
	start := 0
	h.withEditLock(ctx, t, func() {
		start = h.client.eventCount()
		change()
		h.forceStockScan(ctx, t)
	})
	return start
}

func (h *watchHarness) withEditLock(ctx context.Context, t *testing.T, change func()) {
	t.Helper()
	// Cooperative-write contract: the harness is the only external writer and
	// holds this advisory flock across its edits and stock's forced scan. Apart
	// from protocol-driven peer transfers, no concurrent uncooperative writer
	// is permitted.
	path := filepath.Join(h.sandbox.state, "edit.lock")
	// Do not create the lock here: the client must create it after History.open.
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open client-created edit.lock: %v", err)
	}
	locked := false
	closed := false
	defer func() {
		if locked {
			_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		}
		if !closed {
			_ = file.Close()
		}
	}()
	for {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			locked = true
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			t.Fatalf("flock edit.lock LOCK_EX: %v", err)
		}
		select {
		case <-h.client.done:
			t.Fatal("watch client exited while harness waited for edit.lock")
		case <-ctx.Done():
			t.Fatalf("timed out acquiring edit.lock: %v", context.Cause(ctx))
		case <-time.After(watchPollInterval):
		}
	}
	change()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatalf("unlock edit.lock: %v", err)
	}
	locked = false
	if err := file.Close(); err != nil {
		t.Fatalf("close edit.lock: %v", err)
	}
	closed = true
}

type watchStateEvent struct {
	ID   int    `json:"id"`
	Type string `json:"type"`
	Data struct {
		Folder string `json:"folder"`
		From   string `json:"from"`
		To     string `json:"to"`
	} `json:"data"`
}

func (h *watchHarness) setStockPullerDelay(ctx context.Context, t *testing.T, seconds float64) {
	t.Helper()
	payload, err := json.Marshal(struct {
		PullerDelayS float64 `json:"pullerDelayS"`
	}{PullerDelayS: seconds})
	if err != nil {
		t.Fatalf("encode stock puller delay: %v", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPatch,
		"http://"+h.sandbox.guiAddress+"/rest/config/folders/"+stockFolderID, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("create stock puller-delay request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-API-Key", h.sandbox.apiKey)
	response, err := h.sandbox.httpClient.Do(request)
	if err != nil {
		t.Fatalf("set stock pullerDelayS=%v: %v", seconds, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		t.Fatalf("set stock pullerDelayS=%v: HTTP %s: %s", seconds, response.Status, bytes.TrimSpace(body))
	}
	_, _ = io.Copy(io.Discard, response.Body)
}

func (h *watchHarness) forceStockScan(ctx context.Context, t *testing.T) {
	t.Helper()
	scanCtx, cancel := context.WithTimeout(ctx, watchForceScanLimit)
	defer cancel()
	// The shared REST client has a one-second timeout for cheap status polls.
	// A full 4096-path scan can legitimately take longer; keep both this
	// 30-second allowance and the parent test deadline through scanCtx.
	client := *h.sandbox.httpClient
	client.Timeout = watchForceScanLimit
	h.waitStockIdle(scanCtx, t)
	since := h.latestStockStateEvent(scanCtx, t, &client)
	query := url.Values{"folder": []string{stockFolderID}}
	request, err := http.NewRequestWithContext(scanCtx, http.MethodPost,
		"http://"+h.sandbox.guiAddress+"/rest/db/scan?"+query.Encode(), nil)
	if err != nil {
		t.Fatalf("create forced stock scan request: %v", err)
	}
	request.Header.Set("X-API-Key", h.sandbox.apiKey)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("force stock scan through REST: %v", err)
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("force stock scan through REST: HTTP %s", response.Status)
	}

	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	for {
		events := h.stockStateEvents(scanCtx, t, since, 0, &client)
		for _, event := range events {
			since = event.ID
			if event.Type == "StateChanged" && event.Data.Folder == stockFolderID &&
				event.Data.From == "scanning" && event.Data.To == "idle" {
				return
			}
		}
		select {
		case <-h.client.done:
			t.Fatal("watch client exited while waiting for forced stock scan")
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("stock exited during forced scan: %v", err)
		case <-scanCtx.Done():
			t.Fatalf("forced stock scan did not reach scanning -> idle within %s or the parent deadline: %v", watchForceScanLimit, context.Cause(scanCtx))
		case <-ticker.C:
		}
	}
}

func (h *watchHarness) latestStockStateEvent(ctx context.Context, t *testing.T, client *http.Client) int {
	t.Helper()
	events := h.stockStateEvents(ctx, t, 0, 1, client)
	if len(events) == 0 {
		return 0
	}
	return events[len(events)-1].ID
}

func (h *watchHarness) stockStateEvents(ctx context.Context, t *testing.T, since, limit int, client *http.Client) []watchStateEvent {
	t.Helper()
	query := url.Values{
		"events":  []string{"StateChanged"},
		"since":   []string{strconv.Itoa(since)},
		"timeout": []string{"0"},
	}
	if limit != 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+h.sandbox.guiAddress+"/rest/events?"+query.Encode(), nil)
	if err != nil {
		t.Fatalf("create stock state-event request: %v", err)
	}
	request.Header.Set("X-API-Key", h.sandbox.apiKey)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("query stock state events: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		t.Fatalf("query stock state events: HTTP %s: %s", response.Status, bytes.TrimSpace(body))
	}
	var events []watchStateEvent
	if err := json.NewDecoder(response.Body).Decode(&events); err != nil {
		t.Fatalf("decode stock state events: %v", err)
	}
	return events
}

func (h *watchHarness) waitStockIdle(ctx context.Context, t *testing.T) {
	t.Helper()
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	last := "not queried"
	for {
		idle, status := h.sandbox.stockIdle(ctx)
		last = status
		if idle {
			return
		}
		select {
		case <-h.client.done:
			t.Fatalf("watch client exited before stock became idle: %s", last)
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("watch stock exited before becoming idle: %v; %s", err, last)
		case <-ctx.Done():
			t.Fatalf("stock did not become idle: %v; last status %s", context.Cause(ctx), last)
		case <-ticker.C:
		}
	}
}

func (h *watchHarness) waitViews(ctx context.Context, t *testing.T,
	localWant, remoteWant treeModel, localIgnored ...string,
) {
	t.Helper()
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	lastLocal, lastRemote := "not compared", "not compared"
	for {
		localDiff, localErr := watchTreeDifference(h.sandbox.local, localWant, localIgnored...)
		remoteDiff, remoteErr := watchTreeDifference(h.sandbox.remote, remoteWant)
		if localErr == nil && remoteErr == nil && localDiff == "" && remoteDiff == "" {
			treeRequireTree(t, h.sandbox.local, localWant, localIgnored...)
			treeRequireTree(t, h.sandbox.remote, remoteWant)
			return
		}
		lastLocal = fmt.Sprintf("%s (%v)", localDiff, localErr)
		lastRemote = fmt.Sprintf("%s (%v)", remoteDiff, remoteErr)
		select {
		case <-h.client.done:
			t.Fatalf("watch client exited before exact tree convergence; local %s; remote %s", lastLocal, lastRemote)
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("watch stock exited before exact tree convergence: %v; local %s; remote %s", err, lastLocal, lastRemote)
		case <-ctx.Done():
			t.Fatalf("exact watch trees did not converge: %v; local %s; remote %s", context.Cause(ctx), lastLocal, lastRemote)
		case <-ticker.C:
		}
	}
}

func watchTreeDifference(root string, want treeModel, ignored ...string) (string, error) {
	got, err := treeSnapshot(root, treeIgnoreSet(ignored))
	if err != nil {
		return "", err
	}
	names := make(map[string]struct{}, len(got)+len(want))
	for name := range got {
		names[name] = struct{}{}
	}
	for name := range want {
		names[name] = struct{}{}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	var differences []string
	for _, name := range ordered {
		wantEntry, wantOK := want[name]
		gotEntry, gotOK := got[name]
		switch {
		case !wantOK:
			differences = append(differences, fmt.Sprintf("%q unexpected", name))
		case !gotOK:
			differences = append(differences, fmt.Sprintf("%q missing", name))
		default:
			if difference := treeEntryDifference(wantEntry, gotEntry); difference != "" {
				differences = append(differences, fmt.Sprintf("%q %s", name, difference))
			}
		}
	}
	return strings.Join(differences, "; "), nil
}

func (h *watchHarness) requireMetadataBound(t *testing.T, got watchStats, pathBound int) {
	t.Helper()
	if got.received > uint64(pathBound) || got.sent > uint64(pathBound) {
		t.Fatalf("connection metadata stats = %+v, exceed full effective path bound %d", got, pathBound)
	}
}

func (h *watchHarness) stopClient(t *testing.T) {
	t.Helper()
	client := h.client
	if client == nil {
		return
	}
	select {
	case <-client.done:
	default:
		if err := client.command.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("signal watch client: %v", err)
		}
		select {
		case <-client.done:
		case <-time.After(sandboxStopLimit):
			if err := client.command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Errorf("kill watch client after graceful-stop timeout: %v", err)
			}
			select {
			case <-client.done:
			case <-time.After(sandboxStopLimit):
				t.Error("watch client did not exit after SIGKILL")
			}
		}
	}
	select {
	case <-client.readDone:
	case <-time.After(sandboxStopLimit):
		t.Error("watch client stdout reader did not stop")
	}
	if err := client.stderrFile.Close(); err != nil {
		t.Errorf("close watch client stderr log: %v", err)
	}
	h.client = nil
}

func (h *watchHarness) logClientStderr(t *testing.T) {
	t.Helper()
	contents, err := os.ReadFile(h.sandbox.clientLogPath)
	if err != nil {
		t.Logf("read watch client stderr (nonfatal): %v", err)
		return
	}
	if len(contents) == 0 {
		return
	}
	const limit = 32 * 1024
	if len(contents) > limit {
		contents = contents[len(contents)-limit:]
		t.Logf("watch client stderr (nonfatal, last %d bytes):\n%s", limit, contents)
		return
	}
	t.Logf("watch client stderr (nonfatal):\n%s", contents)
}

func watchRegularNames(model treeModel) []string {
	names := make([]string, 0, len(model))
	for name, entry := range model {
		if entry.kind == treeRegular {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func watchAvailableNames(model treeModel, pool []string) []string {
	available := make([]string, 0, len(pool))
	for _, name := range pool {
		if _, exists := model[name]; !exists {
			available = append(available, name)
		}
	}
	return available
}

func watchSoakPayload(rng *rand.Rand, round, operation int) []byte {
	prefix := []byte(fmt.Sprintf("soak round %d operation %d\n", round, operation))
	payload := make([]byte, len(prefix)+rng.Intn(2*syncTestBlockSize))
	_, _ = rng.Read(payload)
	copy(payload, prefix)
	return payload
}

func watchRequireObjectBound(t *testing.T, state string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(state, "objects"))
	if err != nil {
		t.Fatalf("read watch object directory after quiet ticks: %v", err)
	}
	const bound = 2 * scaleTrackedPathsMax
	if len(entries) > bound {
		t.Fatalf("watch retained %d objects after quiet ticks, want at most %d referenced digests with no pending row", len(entries), bound)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatalf("stat watch object %q: %v", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("watch object %q has non-regular mode %s", entry.Name(), info.Mode())
		}
		digest, err := hex.DecodeString(entry.Name())
		if err != nil || len(digest) != 32 {
			t.Fatalf("watch object name %q is not a SHA-256 digest", entry.Name())
		}
	}
}

func watchReadMemory(pid int) (watchMemory, error) {
	contents, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return watchMemory{}, err
	}
	var memory watchMemory
	var rssFound, hwmFound bool
	for _, line := range strings.Split(string(contents), "\n") {
		var destination *uint64
		var found *bool
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			destination, found = &memory.rssKB, &rssFound
		case strings.HasPrefix(line, "VmHWM:"):
			destination, found = &memory.hwmKB, &hwmFound
		default:
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[2] != "kB" {
			return watchMemory{}, fmt.Errorf("parse %q: want NAME VALUE kB", line)
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return watchMemory{}, fmt.Errorf("parse %q: %w", line, err)
		}
		*destination = value
		*found = true
	}
	if !rssFound || !hwmFound {
		return watchMemory{}, fmt.Errorf("PID %d status lacks VmRSS or VmHWM", pid)
	}
	return memory, nil
}

func watchMaxMemory(a, b watchMemory) watchMemory {
	if b.rssKB > a.rssKB {
		a.rssKB = b.rssKB
	}
	if b.hwmKB > a.hwmKB {
		a.hwmKB = b.hwmKB
	}
	return a
}
