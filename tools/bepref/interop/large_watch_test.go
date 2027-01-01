//go:build linux

package interop

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"
)

const (
	hundredFiles         = 99008
	hundredSubdirs       = (hundredFiles + scaleFilesPerDirectory - 1) / scaleFilesPerDirectory
	hundredPaths         = 1 + hundredSubdirs + hundredFiles
	hundredPayloadEvery  = 100
	hundredPayload       = "hundred\n"
	hundredPayloadBytes  = (hundredFiles / hundredPayloadEvery) * len(hundredPayload)
	hundredRoot          = "root"
	hundredSparseIndex   = 50001
	hundredStockIndex    = 50002
	hundredSparsePayload = "sparse hundred edit\n"
	hundredStockPayload  = "stock hundred edit\n"
	hundredRestPoll      = time.Second
	hundredInitialLimit  = 15 * time.Minute
	hundredStageLimit    = 4 * time.Minute
	hundredStatusTimeout = 5 * time.Second
	hundredTestLimit     = 24 * time.Minute
)

type hundredCounts struct {
	files       int
	directories int
	total       int
	bytes       int64
}

type hundredStatus struct {
	State            string `json:"state"`
	Error            string `json:"error"`
	Errors           int    `json:"errors"`
	PullErrors       int    `json:"pullErrors"`
	LocalFiles       int    `json:"localFiles"`
	LocalDirectories int    `json:"localDirectories"`
	LocalTotalItems  int    `json:"localTotalItems"`
	LocalBytes       int64  `json:"localBytes"`
	NeedTotalItems   int    `json:"needTotalItems"`
	NeedFiles        int    `json:"needFiles"`
	NeedDirectories  int    `json:"needDirectories"`
	NeedBytes        int64  `json:"needBytes"`
}

type hundredStage struct {
	label        string
	started      time.Time
	clientPID    int
	stockPID     int
	clientBefore watchIdleProc
	stockBefore  watchIdleProc
}

func (s hundredStatus) synchronized(counts hundredCounts) bool {
	return s.State == "idle" && s.Error == "" && s.Errors == 0 && s.PullErrors == 0 &&
		s.NeedTotalItems == 0 && s.NeedFiles == 0 && s.NeedDirectories == 0 && s.NeedBytes == 0 &&
		s.LocalFiles == counts.files && s.LocalDirectories == counts.directories &&
		s.LocalTotalItems == counts.total && s.LocalBytes == counts.bytes
}

func (s hundredStatus) String() string {
	return fmt.Sprintf("state=%q error=%q errors=%d pull_errors=%d "+
		"local_files=%d local_dirs=%d local_total=%d local_bytes=%d "+
		"need_total=%d need_files=%d need_dirs=%d need_bytes=%d",
		s.State, s.Error, s.Errors, s.PullErrors,
		s.LocalFiles, s.LocalDirectories, s.LocalTotalItems, s.LocalBytes,
		s.NeedTotalItems, s.NeedFiles, s.NeedDirectories, s.NeedBytes)
}

// TestWatchHundredK is the opt-in Linux metadata-scale stock watch test for
// pull-scale builds. It is a metadata-scale workload, not a payload benchmark:
// it seeds 100000 local paths (99008 files, 991 subdirectories, and the root)
// with only every 100th file carrying a small payload. It requires the
// original client PID and connection to announce all rows sent=100000, polls
// REST folder status for readiness, then verifies quiet ticks and exact trees.
// It covers one local sparse edit, one targeted stock edit, and a clean client
// restart. Reproduce with:
//
//	zig build pull-scale -Doptimize=fast
//	cd tools/bepref
//	SYNCOMATIC_100K=1 SYNCOMATIC_PULL="$PWD/../../zig-out/bin/syncomatic-pull-scale" \
//	    go test -v -count=1 -timeout 25m -run '^TestWatchHundredK$' ./interop
func TestWatchHundredK(t *testing.T) {
	if os.Getenv("SYNCOMATIC_100K") != "1" {
		t.Skip("SYNCOMATIC_100K=1 is required for the 100k-path stock watch test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), hundredTestLimit)
	defer cancel()
	t.Logf("watch 100k metadata-scale test cap=%s initial_rest_limit=%s; stock Linux loopback only",
		hundredTestLimit, hundredInitialLimit)

	h := newWatchHarness(t)
	s := h.sandbox
	stageStart := time.Now()
	want, counts := hundredSeed(t, s.local)
	treeRequireTree(t, s.remote, treeModel{})
	t.Logf("watch 100k metadata-scale fixture seeded elapsed=%s paths=%d files=%d dirs=%d bytes=%d",
		time.Since(stageStart).Round(time.Millisecond), len(want), counts.files, counts.directories, counts.bytes)

	// Initial stage timing includes stock and client startup plus the ready line.
	stage := hundredStage{label: "initial", started: time.Now()}
	h.startStock(ctx, t)
	stage.stockPID = s.daemon.command.Process.Pid
	h.startClient(ctx, t)
	stage.clientPID = h.client.command.Process.Pid
	pid := stage.clientPID
	stockPID := stage.stockPID
	stage.clientBefore, stage.stockBefore = watchIdleReadProc(t, pid), watchIdleReadProc(t, stockPID)
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats != (watchStats{sent: hundredPaths}) {
		t.Fatalf("initial ready stats=%+v, want sent=%d only", ready.stats, hundredPaths)
	}
	stats := hundredSettle(ctx, t, h, &stage, cursor, ready.stats, counts, want, hundredInitialLimit)
	if stats.sent < hundredPaths {
		t.Fatalf("initial stage stats=%+v, want ready sent=%d included", stats, hundredPaths)
	}
	h.requireSameConnection(t, pid, 1)
	// Final snapshot runs after quiet ticks and exact tree verification.
	hundredSnapshot(t, stage, "", stats)

	sparseName := scaleFileName(hundredRoot, hundredSparseIndex)
	stockName := scaleFileName(hundredRoot, hundredStockIndex)
	sparsePayload := []byte(hundredSparsePayload)
	stockPayload := []byte(hundredStockPayload)

	stage = hundredStage{label: "local_sparse", started: time.Now(), clientPID: pid, stockPID: stockPID}
	stage.clientBefore, stage.stockBefore = watchIdleReadProc(t, pid), watchIdleReadProc(t, stockPID)
	start := 0
	h.withEditLock(ctx, t, func() {
		start = h.client.eventCount()
		treeWrite(t, s.local, sparseName, sparsePayload, scaleFileMode)
	})
	want[sparseName] = treeFileEntry(sparsePayload, scaleFileMode)
	counts.bytes += int64(len(sparsePayload))
	stats = hundredSettle(ctx, t, h, &stage, start, watchStats{}, counts, want, hundredStageLimit)
	if stats.sent != 1 || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("local sparse edit stats=%+v, want one sent row and no incoming bytes", stats)
	}
	h.requireSameConnection(t, pid, 1)
	hundredSnapshot(t, stage, "", stats)

	stage = hundredStage{label: "stock_edit", started: time.Now(), clientPID: pid, stockPID: stockPID}
	stage.clientBefore, stage.stockBefore = watchIdleReadProc(t, pid), watchIdleReadProc(t, stockPID)
	h.withEditLock(ctx, t, func() {
		start = h.client.eventCount()
		treeWrite(t, s.remote, stockName, stockPayload, scaleFileMode)
		hundredScanPath(ctx, t, h, stockName)
	})
	want[stockName] = treeFileEntry(stockPayload, scaleFileMode)
	counts.bytes += int64(len(stockPayload))
	// Stock REST status updates from the targeted scan before the client has
	// applied the edit, so require client tick traffic before settling.
	hundredWaitTraffic(ctx, t, h, start)
	stats = hundredSettle(ctx, t, h, &stage, start, watchStats{}, counts, want, hundredStageLimit)
	if stats.requested != uint64(len(stockPayload)) {
		t.Fatalf("stock edit stats=%+v, want %d requested bytes", stats, len(stockPayload))
	}
	h.requireSameConnection(t, pid, 1)
	hundredSnapshot(t, stage, "", stats)

	stage = hundredStage{label: "restart", started: time.Now(), stockPID: stockPID}
	h.stopClient(t)
	h.startClient(ctx, t)
	restartPID := h.client.command.Process.Pid
	stage.clientPID = restartPID
	stage.clientBefore, stage.stockBefore = watchIdleReadProc(t, restartPID), watchIdleReadProc(t, stockPID)
	resumed, restartCursor := h.waitEvent(ctx, t, 0, "ready")
	if resumed.stats != (watchStats{}) {
		t.Fatalf("client restart ready stats=%+v, want zero metadata and payload", resumed.stats)
	}
	stats = hundredSettle(ctx, t, h, &stage, restartCursor, watchStats{}, counts, want, hundredStageLimit)
	if stats != (watchStats{}) {
		t.Fatalf("client restart no-op stats=%+v, want zero", stats)
	}
	h.requireSameConnection(t, restartPID, 1)
	hundredSnapshot(t, stage, "", stats)
	s.daemon.assertRunning(t)
}

func hundredSeed(t *testing.T, root string) (treeModel, hundredCounts) {
	t.Helper()
	want := make(treeModel, hundredPaths)
	treeMkdir(t, root, hundredRoot, scaleDirectoryMode)
	want[hundredRoot] = treeDirectoryEntry(scaleDirectoryMode)
	files, directories, nonempty := 0, 1, 0
	var payloadBytes int64
	for index := 0; index < hundredFiles; index++ {
		directory := scaleDirectoryName(hundredRoot, index)
		if _, exists := want[directory]; !exists {
			treeMkdir(t, root, directory, scaleDirectoryMode)
			want[directory] = treeDirectoryEntry(scaleDirectoryMode)
			directories++
		}
		var payload []byte
		if (index+1)%hundredPayloadEvery == 0 {
			payload = []byte(hundredPayload)
			nonempty++
			payloadBytes += int64(len(payload))
		}
		name := scaleFileName(hundredRoot, index)
		treeWrite(t, root, name, payload, scaleFileMode)
		want[name] = treeFileEntry(payload, scaleFileMode)
		files++
	}
	counts := hundredCounts{files: files, directories: directories, total: len(want), bytes: payloadBytes}
	if len(want) != hundredPaths || files != hundredFiles || directories != 1+hundredSubdirs ||
		nonempty != hundredFiles/hundredPayloadEvery || payloadBytes != int64(hundredPayloadBytes) {
		t.Fatalf("100k fixture paths=%d files=%d dirs=%d nonempty=%d bytes=%d, want %d/%d/%d/%d/%d",
			len(want), files, directories, nonempty, payloadBytes,
			hundredPaths, hundredFiles, 1+hundredSubdirs, hundredFiles/hundredPayloadEvery, hundredPayloadBytes)
	}
	return want, counts
}

// hundredSettle waits up to limit for lightweight stock REST status counts
// (local counts, need zero, idle). REST ready is stock-side only and does not
// prove client convergence, especially for stock-originated edits. It logs a
// separate timing/counter snapshot at REST ready, then drains two consecutive
// quiet client ticks and only afterwards verifies the exact trees once; final
// stage timing and counters therefore include quiet ticks and verification.
func hundredSettle(ctx context.Context, t *testing.T, h *watchHarness, stage *hundredStage,
	start int, base watchStats, counts hundredCounts, want treeModel, limit time.Duration,
) watchStats {
	t.Helper()
	phase := stage.label
	s := h.sandbox
	restCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ticker := time.NewTicker(hundredRestPoll)
	defer ticker.Stop()
	var status hundredStatus
	var statusErr error
	for {
		status, statusErr = hundredStatusAt(restCtx, s)
		if statusErr == nil && status.synchronized(counts) {
			break
		}
		select {
		case <-h.client.done:
			t.Fatalf("phase %s: watch client exited before stock REST ready; status=%+v err=%v",
				phase, status, statusErr)
		case err := <-s.daemon.done:
			t.Fatalf("phase %s: stock exited before REST ready: %v; status=%+v err=%v",
				phase, err, status, statusErr)
		case <-restCtx.Done():
			t.Fatalf("phase %s: stock REST not ready within %s: %v; status=%+v err=%v",
				phase, limit, context.Cause(restCtx), status, statusErr)
		case <-ticker.C:
		}
	}
	t.Logf("phase %s stock REST ready (not client convergence): %s", phase, status)
	restEnd := h.client.eventCount()
	restStats, restReadies, err := h.client.statsBetween(start, restEnd)
	if err != nil || restReadies != 0 {
		t.Fatalf("phase %s: invalid REST-ready watch stdout err=%v readies=%d", phase, err, restReadies)
	}
	restStats.add(base)
	hundredSnapshot(t, *stage, "_rest_ready", restStats)
	end := h.waitQuiet(ctx, t, h.client.eventCount())
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}
	total, readies, err := h.client.statsBetween(start, end)
	if err != nil || readies != 0 {
		t.Fatalf("phase %s: invalid watch stdout err=%v readies=%d", phase, err, readies)
	}
	total.add(base)
	if final, err := hundredStatusAt(ctx, s); err != nil || !final.synchronized(counts) {
		t.Fatalf("phase %s: stock not synchronized after quiet ticks and tree checks: status=%+v err=%v",
			phase, final, err)
	}
	return total
}

func hundredWaitTraffic(ctx context.Context, t *testing.T, h *watchHarness, start int) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(ctx, hundredStageLimit)
	defer cancel()
	for cursor := start; ; {
		event, next := h.waitEvent(waitCtx, t, cursor, "tick")
		cursor = next
		if event.stats != (watchStats{}) {
			return
		}
	}
}

func hundredStatusAt(ctx context.Context, s *sandbox) (hundredStatus, error) {
	client := *s.httpClient
	client.Timeout = hundredStatusTimeout
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+s.guiAddress+"/rest/db/status?folder="+stockFolderID, nil)
	if err != nil {
		return hundredStatus{}, fmt.Errorf("create stock status request: %w", err)
	}
	request.Header.Set("X-API-Key", s.apiKey)
	response, err := client.Do(request)
	if err != nil {
		return hundredStatus{}, fmt.Errorf("query stock status: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return hundredStatus{}, fmt.Errorf("stock status HTTP %s: %s", response.Status, bytes.TrimSpace(body))
	}
	var status hundredStatus
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		return hundredStatus{}, fmt.Errorf("decode stock status: %w", err)
	}
	return status, nil
}

func hundredScanPath(ctx context.Context, t *testing.T, h *watchHarness, name string) {
	t.Helper()
	s := h.sandbox
	scanCtx, cancel := context.WithTimeout(ctx, hundredStageLimit)
	defer cancel()
	client := *s.httpClient
	client.Timeout = hundredStageLimit
	query := url.Values{"folder": []string{stockFolderID}, "sub": []string{name}}
	request, err := http.NewRequestWithContext(scanCtx, http.MethodPost,
		"http://"+s.guiAddress+"/rest/db/scan?"+query.Encode(), nil)
	if err != nil {
		t.Fatalf("create targeted stock scan request: %v", err)
	}
	request.Header.Set("X-API-Key", s.apiKey)
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("targeted stock scan %s: %v", name, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		t.Fatalf("targeted stock scan %s: HTTP %s: %s", name, response.Status, bytes.TrimSpace(body))
	}
	_, _ = io.Copy(io.Discard, response.Body)
}

func hundredMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// hundredSnapshot logs elapsed and /proc I/O plus memory counters relative to
// the stage start. The _rest_ready suffix is a partial stock-side snapshot;
// final snapshots are taken after quiet ticks and exact tree verification.
func hundredSnapshot(t *testing.T, stage hundredStage, suffix string, stats watchStats) {
	t.Helper()
	ca, sa := watchIdleReadProc(t, stage.clientPID), watchIdleReadProc(t, stage.stockPID)
	cm, err := watchReadMemory(stage.clientPID)
	hundredMust(t, err)
	sm, err := watchReadMemory(stage.stockPID)
	hundredMust(t, err)
	t.Logf("watch 100k metadata-scale stage=%s%s elapsed=%s stats=%+v "+
		"client_rchar=%d client_wchar=%d client_syscr=%d client_syscw=%d "+
		"client_cpu_ticks=%d client_rss_kb=%d client_hwm_kb=%d "+
		"stock_rchar=%d stock_wchar=%d stock_syscr=%d stock_syscw=%d "+
		"stock_cpu_ticks=%d stock_rss_kb=%d stock_hwm_kb=%d",
		stage.label, suffix, time.Since(stage.started).Round(time.Millisecond), stats,
		ca.rchar-stage.clientBefore.rchar, ca.wchar-stage.clientBefore.wchar,
		ca.syscr-stage.clientBefore.syscr, ca.syscw-stage.clientBefore.syscw,
		ca.ticks-stage.clientBefore.ticks, cm.rssKB, cm.hwmKB,
		sa.rchar-stage.stockBefore.rchar, sa.wchar-stage.stockBefore.wchar,
		sa.syscr-stage.stockBefore.syscr, sa.syscw-stage.stockBefore.syscw,
		sa.ticks-stage.stockBefore.ticks, sm.rssKB, sm.hwmKB)
}
