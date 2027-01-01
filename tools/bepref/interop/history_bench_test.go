//go:build linux

package interop

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const historyMeasureFiles = 4054 // 1 root + 41 dirs + 4054 files = 4096 tracked paths.

func TestOfflineHistoryFootprint(t *testing.T) {
	if os.Getenv("SYNCOMATIC_HISTORY_MEASURE") != "1" {
		t.Skip("SYNCOMATIC_HISTORY_MEASURE=1 is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	h := newWatchHarness(t)
	s := h.sandbox
	want := make(treeModel, scaleTrackedPathsMax)
	scaleCreateFiles(t, s.local, "history", historyMeasureFiles, want)
	if len(want) != 4096 || scaleTrackedPathsMax != 4096 {
		t.Fatalf("history fixture has %d paths, want exactly 4096", len(want))
	}
	var maxHWM uint64
	measure := func(label string) time.Duration {
		started := time.Now()
		h.startClient(ctx, t)
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		for {
			sequences, err := watchOfflineReadSequences(s.clientLogPath)
			if err != nil {
				t.Fatalf("%s: read offline sequences: %v", label, err)
			}
			if len(sequences) != 0 {
				if sequences[0] != 4096 || sequences[len(sequences)-1] != 4096 {
					t.Fatalf("%s: offline sequences = %v, want exactly 4096", label, sequences)
				}
				break
			}
			select {
			case <-h.client.done:
				t.Fatalf("%s: watch client exited before offline sequence", label)
			case <-ctx.Done():
				t.Fatalf("%s: offline sequence not observed: %v", label, context.Cause(ctx))
			case <-ticker.C:
			}
		}
		elapsed := time.Since(started)
		memory, err := watchReadMemory(h.client.command.Process.Pid)
		if err != nil {
			t.Fatalf("%s: read client memory: %v", label, err)
		}
		if memory.hwmKB > maxHWM {
			maxHWM = memory.hwmKB
		}
		h.stopClient(t)
		return elapsed
	}
	cold := measure("cold")
	var warm [3]time.Duration
	for index := range warm {
		warm[index] = measure(fmt.Sprintf("warm-%d", index+1))
	}
	files, allocated := historyObjectsAllocated(t, s.state)
	t.Logf("offline history measured tracked_paths=4096 sequence=4096 cold_ms=%d warm_ms=%d,%d,%d max_rss_kb=%d objects_files=%d objects_allocated_bytes=%d",
		cold.Milliseconds(), warm[0].Milliseconds(), warm[1].Milliseconds(), warm[2].Milliseconds(),
		maxHWM, files, allocated)
}

func historyObjectsAllocated(t *testing.T, state string) (int, int64) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(state, "objects"))
	if os.IsNotExist(err) {
		return 0, 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var files int
	var allocated int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatalf("stat object %s: %v", entry.Name(), err)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && info.Mode().IsRegular() {
			files++
			allocated += stat.Blocks * 512
		}
	}
	return files, allocated
}
