//go:build linux

package interop

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	watchChurnUnrelatedFiles = 16
	watchChurnUnrelatedBytes = 1 << 20
	watchChurnWorktree       = "worktree"
	watchChurnWorktreeFiles  = 600
	watchChurnWorktreeDirs   = (watchChurnWorktreeFiles + scaleFilesPerDirectory - 1) / scaleFilesPerDirectory
	watchChurnWorktreePaths  = 1 + watchChurnWorktreeDirs + watchChurnWorktreeFiles
	watchChurnEditable       = "editable.txt"
	watchChurnEditableBytes  = 1024
	watchChurnRcharLimit     = 8 << 20 // A full unrelated-tree read is at least 16 MiB.
	watchChurnLimit          = 8 * time.Minute
	watchChurnSettleLimit    = 3 * time.Minute
)

// TestWatchWorktreeChurn measures client /proc I/O, CPU and duration for a
// known 600-file worktree deletion plus a separate edit in one edit.lock
// window, then for one small edit. A stock-seeded 16 MiB tree makes a full
// scan read at least 16 MiB; each round must read under 8 MiB and bring no
// payload to the client. Compare binaries with:
//
//	cd tools/bepref
//	SYNCOMATIC_CHURN=1 SYNCOMATIC_PULL="$PWD/../../zig-out/bin/syncomatic-pull" \
//	    go test -v -count=1 -run '^TestWatchWorktreeChurn$' ./interop
func TestWatchWorktreeChurn(t *testing.T) {
	if os.Getenv("SYNCOMATIC_CHURN") != "1" {
		t.Skip("SYNCOMATIC_CHURN=1 is required for the watch worktree churn measurement")
	}
	ctx, cancel := context.WithTimeout(context.Background(), watchChurnLimit)
	defer cancel()

	h := newWatchHarness(t)
	s := h.sandbox
	want := make(treeModel, 640)
	treeMkdir(t, s.remote, "unrelated", scaleDirectoryMode)
	want["unrelated"] = treeDirectoryEntry(scaleDirectoryMode)
	for index := 0; index < watchChurnUnrelatedFiles; index++ {
		name := fmt.Sprintf("unrelated/file-%02d.bin", index)
		payload := syncTestBytes(watchChurnUnrelatedBytes, byte(index+1))
		treeWrite(t, s.remote, name, payload, scaleFileMode)
		want[name] = treeFileEntry(payload, scaleFileMode)
	}
	scaleCreateFiles(t, s.remote, watchChurnWorktree, watchChurnWorktreeFiles, want)
	editableOriginal := syncTestBytes(watchChurnEditableBytes, 0x21)
	treeWrite(t, s.remote, watchChurnEditable, editableOriginal, scaleFileMode)
	want[watchChurnEditable] = treeFileEntry(editableOriginal, scaleFileMode)

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats.received == 0 || ready.stats.requested == 0 {
		t.Fatalf("initial stock ready stats = %+v, want index rows and payload", ready.stats)
	}
	h.settleWithLimit(ctx, t, cursor, want, watchChurnSettleLimit)
	h.requireSameConnection(t, pid, 1)

	edited := syncTestBytes(watchChurnEditableBytes+37, 0x5a)
	for name := range want {
		if name == watchChurnWorktree || strings.HasPrefix(name, watchChurnWorktree+"/") {
			delete(want, name)
		}
	}
	want[watchChurnEditable] = treeFileEntry(edited, scaleFileMode)
	churnStats, churnSample := watchChurnMeasure(ctx, t, h, pid, want, func() {
		if err := os.RemoveAll(treePath(s.local, watchChurnWorktree)); err != nil {
			t.Fatalf("remove local disposable worktree %s: %v", watchChurnWorktree, err)
		}
		treeWrite(t, s.local, watchChurnEditable, edited, scaleFileMode)
	})
	t.Logf("watch churn worktree delete+edit measured: binary=%s removed_worktree_paths=%d duration_ms=%d rchar_delta=%d syscr_delta=%d cpu_ticks_delta=%d received=%d sent=%d requested=%d reused=%d client_pid=%d",
		s.binaryPath, watchChurnWorktreePaths, churnSample.elapsedMS, churnSample.rcharDelta, churnSample.syscrDelta, churnSample.cpuTicksDelta,
		churnStats.received, churnStats.sent, churnStats.requested, churnStats.reused, pid)

	editedAgain := syncTestBytes(watchChurnEditableBytes+41, 0x7b)
	want[watchChurnEditable] = treeFileEntry(editedAgain, scaleFileMode)
	singleStats, singleSample := watchChurnMeasure(ctx, t, h, pid, want, func() {
		treeWrite(t, s.local, watchChurnEditable, editedAgain, scaleFileMode)
	})
	t.Logf("watch churn single small edit measured: binary=%s bytes=%d duration_ms=%d rchar_delta=%d syscr_delta=%d cpu_ticks_delta=%d received=%d sent=%d requested=%d reused=%d client_pid=%d",
		s.binaryPath, len(editedAgain), singleSample.elapsedMS, singleSample.rcharDelta, singleSample.syscrDelta, singleSample.cpuTicksDelta,
		singleStats.received, singleStats.sent, singleStats.requested, singleStats.reused, pid)

	if churnStats.sent != 608 {
		t.Errorf("worktree churn sent %d rows, want 608 (607 tombstones + 1 edit)", churnStats.sent)
	}
	if churnStats.requested != 0 || churnStats.reused != 0 {
		t.Errorf("worktree churn stats = %+v, want no payload to client", churnStats)
	}
	if churnSample.rcharDelta >= watchChurnRcharLimit {
		t.Errorf("worktree churn rchar delta = %d, want < %d (8 MiB)", churnSample.rcharDelta, watchChurnRcharLimit)
	}
	if singleStats.sent != 1 {
		t.Errorf("single edit sent %d rows, want 1", singleStats.sent)
	}
	if singleStats.requested != 0 || singleStats.reused != 0 {
		t.Errorf("single edit stats = %+v, want no payload to client", singleStats)
	}
	if singleSample.rcharDelta >= watchChurnRcharLimit {
		t.Errorf("single edit rchar delta = %d, want < %d (8 MiB)", singleSample.rcharDelta, watchChurnRcharLimit)
	}
	h.requireSameConnection(t, pid, 1)
	s.daemon.assertRunning(t)
}

type watchChurnSample struct {
	elapsedMS     int64
	rcharDelta    uint64
	syscrDelta    uint64
	cpuTicksDelta uint64
}

func watchChurnMeasure(
	ctx context.Context,
	t *testing.T,
	h *watchHarness,
	pid int,
	want treeModel,
	change func(),
) (watchStats, watchChurnSample) {
	t.Helper()
	extra, _ := h.waitEvent(ctx, t, h.client.eventCount(), "tick")
	if extra.stats != (watchStats{}) {
		t.Fatalf("pre-measurement quiet tick stats = %+v, want no payload or metadata activity", extra.stats)
	}
	before := watchIdleReadProc(t, pid)
	started := time.Now()
	start := h.changeUnderLock(ctx, t, change)
	stats := h.settleWithLimit(ctx, t, start, want, watchChurnSettleLimit)
	after := watchIdleReadProc(t, pid)
	elapsed := time.Since(started)
	return stats, watchChurnSample{
		elapsedMS:     elapsed.Milliseconds(),
		rcharDelta:    after.rchar - before.rchar,
		syscrDelta:    after.syscr - before.syscr,
		cpuTicksDelta: after.ticks - before.ticks,
	}
}
