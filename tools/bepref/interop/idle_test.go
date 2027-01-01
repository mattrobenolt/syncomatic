//go:build linux

package interop

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	watchIdleFiles       = 1500
	watchIdleFileBytes   = 10 * 1024
	watchIdleTicks       = 5
	watchIdleRcharLimit  = 1 << 20
	watchIdleLimit       = 5 * time.Minute
	watchIdleSettleLimit = 3 * time.Minute
)

// TestWatchIdleCost measures the watch client's idle I/O and CPU across five
// successive quiet ticks. On the 1500-file, 15 MiB fixture, five full rescans
// read about 77 MB; the five quiet ticks must read less than 1 MiB in total.
// Run it against each binary under test with:
//
//	SYNCOMATIC_IDLE=1 SYNCOMATIC_PULL=$PWD/zig-out/bin/syncomatic-pull \
//	    go test -v -count=1 -run TestWatchIdleCost ./interop
func TestWatchIdleCost(t *testing.T) {
	if os.Getenv("SYNCOMATIC_IDLE") != "1" {
		t.Skip("SYNCOMATIC_IDLE=1 is required for the watch idle cost measurement")
	}
	ctx, cancel := context.WithTimeout(context.Background(), watchIdleLimit)
	defer cancel()

	h := newWatchHarness(t)
	s := h.sandbox
	want := make(treeModel, watchIdleFiles+32)
	treeMkdir(t, s.local, "idle", scaleDirectoryMode)
	want["idle"] = treeDirectoryEntry(scaleDirectoryMode)
	var liveBytes int64
	for index := 0; index < watchIdleFiles; index++ {
		directory := scaleDirectoryName("idle", index)
		if _, exists := want[directory]; !exists {
			treeMkdir(t, s.local, directory, scaleDirectoryMode)
			want[directory] = treeDirectoryEntry(scaleDirectoryMode)
		}
		payload := syncTestBytes(watchIdleFileBytes, byte(index))
		name := scaleFileName("idle", index)
		treeWrite(t, s.local, name, payload, scaleFileMode)
		want[name] = treeFileEntry(payload, scaleFileMode)
		liveBytes += int64(len(payload))
	}
	wantPaths := watchIdleFiles + 1 + (watchIdleFiles+scaleFilesPerDirectory-1)/scaleFilesPerDirectory
	wantBytes := int64(watchIdleFiles * watchIdleFileBytes)
	if len(want) != wantPaths || liveBytes != wantBytes {
		t.Fatalf("watch idle fixture: paths=%d live_bytes=%d, want paths=%d live_bytes=%d",
			len(want), liveBytes, wantPaths, wantBytes)
	}

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	_, cursor := h.waitEvent(ctx, t, 0, "ready")
	h.settleWithLimit(ctx, t, cursor, want, watchIdleSettleLimit)
	cursor = h.client.eventCount()
	h.requireSameConnection(t, pid, 1)

	fresh, next := h.waitEvent(ctx, t, cursor, "tick")
	if fresh.stats != (watchStats{}) {
		t.Fatalf("pre-window tick stats = %+v, want no payload or metadata activity", fresh.stats)
	}
	cursor = next
	started := time.Now()
	before := watchIdleReadProc(t, pid)
	for tick := 1; tick <= watchIdleTicks; tick++ {
		event, next := h.waitEvent(ctx, t, cursor, "tick")
		if event.stats != (watchStats{}) {
			t.Fatalf("idle tick %d stats = %+v, want no payload or metadata activity", tick, event.stats)
		}
		cursor = next
	}
	after := watchIdleReadProc(t, pid)
	elapsed := time.Since(started)
	memory, err := watchReadMemory(pid)
	if err != nil {
		t.Fatalf("read client /proc memory: %v", err)
	}
	h.requireSameConnection(t, pid, 1)
	rcharDelta := after.rchar - before.rchar

	t.Logf("watch idle fixture: binary=%s files=%d dirs=%d live_paths=%d live_bytes=%d",
		s.binaryPath, watchIdleFiles, len(want)-watchIdleFiles, len(want), liveBytes)
	t.Logf("watch idle measured: binary=%s ticks=%d duration_ms=%d rchar_delta=%d syscr_delta=%d wchar_delta=%d syscw_delta=%d cpu_ticks_delta=%d vm_hwm_kb=%d vm_rss_kb=%d client_pid=%d",
		s.binaryPath, watchIdleTicks, elapsed.Milliseconds(),
		rcharDelta, after.syscr-before.syscr,
		after.wchar-before.wchar, after.syscw-before.syscw,
		after.ticks-before.ticks, memory.hwmKB, memory.rssKB, pid)
	if rcharDelta >= watchIdleRcharLimit {
		t.Fatalf("watch idle rchar delta = %d over %d quiet ticks, want < %d (1 MiB)",
			rcharDelta, watchIdleTicks, watchIdleRcharLimit)
	}
}

type watchIdleProc struct {
	rchar, syscr, wchar, syscw, ticks uint64
}

func watchIdleUint(t *testing.T, text string) uint64 {
	t.Helper()
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		t.Fatalf("parse /proc value %q: %v", text, err)
	}
	return value
}

func watchIdleReadProc(t *testing.T, pid int) watchIdleProc {
	t.Helper()
	var p watchIdleProc
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	ioText, err := os.ReadFile(filepath.Join(dir, "io"))
	if err != nil {
		t.Fatalf("read /proc/%d/io: %v", pid, err)
	}
	if _, err := fmt.Sscanf(string(ioText), "rchar: %d\nwchar: %d\nsyscr: %d\nsyscw: %d",
		&p.rchar, &p.wchar, &p.syscr, &p.syscw); err != nil {
		t.Fatalf("parse /proc/%d/io: %v", pid, err)
	}
	statText, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		t.Fatalf("read /proc/%d/stat: %v", pid, err)
	}
	stat := string(statText)
	commEnd := strings.LastIndexByte(stat, ')')
	if commEnd < 0 {
		t.Fatalf("/proc/%d/stat has no comm terminator", pid)
	}
	fields := strings.Fields(stat[commEnd+1:])
	if len(fields) < 13 {
		t.Fatalf("/proc/%d/stat has %d fields after comm, want utime and stime", pid, len(fields))
	}
	p.ticks = watchIdleUint(t, fields[11]) + watchIdleUint(t, fields[12])
	return p
}
