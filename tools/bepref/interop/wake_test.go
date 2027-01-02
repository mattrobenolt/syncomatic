//go:build linux

package interop

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

const (
	wakeFiles          = 100
	wakeRoot           = "wake"
	wakeTargetIndex    = 50
	wakeOverwrites     = 5
	wakePayloadBytes   = 1024
	wakeTempName       = ".syncthing.foo.tmp"
	wakeTempDuration   = 5 * time.Second
	wakeTempMinWrites  = 75
	wakeTempMaxTicks   = 6
	wakeTestLimit      = 5 * time.Minute
	wakeOverwriteLimit = time.Minute
)

// TestWatchWake measures watcher-driven local overwrite latency without a
// latency threshold. The first client sent=1 tick and exact stock destination
// are observed independently from the same write completion under edit.lock.
// Five sequential overwrites require an echo, quiet ticks, one connection and
// exact trees. Sustained ignored temporary writes then bound readiness storms
// by tick count, not by CPU or elapsed time. Run against an existing binary:
//
//	cd tools/bepref
//	SYNCOMATIC_WAKE=1 SYNCOMATIC_PULL=/absolute/path/to/syncomatic-pull \
//	    go test -v -count=1 -run '^TestWatchWake$' ./interop
func TestWatchWake(t *testing.T) {
	if os.Getenv("SYNCOMATIC_WAKE") != "1" {
		t.Skip("SYNCOMATIC_WAKE=1 is required for the watch wake measurement")
	}
	ctx, cancel := context.WithTimeout(context.Background(), wakeTestLimit)
	defer cancel()

	h := newWatchHarness(t)
	s := h.sandbox
	want := make(treeModel, wakeFiles+2)
	scaleCreateFiles(t, s.local, wakeRoot, wakeFiles, want)
	t.Logf("watch wake fixture binary=%s files=%d tracked_paths=%d overwrite=%q temp=%q",
		s.binaryPath, wakeFiles, len(want), scaleFileName(wakeRoot, wakeTargetIndex), wakeTempName)

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats != (watchStats{sent: uint64(len(want))}) {
		t.Fatalf("initial wake ready stats=%+v, want sent=%d only", ready.stats, len(want))
	}
	h.settleWithLimit(ctx, t, cursor, want, wakeOverwriteLimit)
	h.requireSameConnection(t, pid, 1)

	for round := 1; round <= wakeOverwrites; round++ {
		wakeOverwrite(ctx, t, h, pid, round, want)
	}
	wakeTempWrites(ctx, t, h, pid, want)

	// A real tracked overwrite after the ignored-write window proves that the
	// watcher and persistent connection still reconcile new local content.
	wakeOverwrite(ctx, t, h, pid, wakeOverwrites+1, want)
	s.daemon.assertRunning(t)
}

func wakeOverwrite(ctx context.Context, t *testing.T, h *watchHarness, pid, round int, want treeModel) {
	t.Helper()
	name := scaleFileName(wakeRoot, wakeTargetIndex)
	previous, ok := want[name]
	if !ok || previous.kind != treeRegular {
		t.Fatalf("wake overwrite %d target %q is not an extant regular file", round, name)
	}
	payload := syncTestBytes(wakePayloadBytes, byte(round+64))
	if bytes.Equal(previous.data, payload) {
		t.Fatalf("wake overwrite %d did not change target bytes", round)
	}

	start := 0
	var written time.Time
	var before watchIdleProc
	h.withEditLock(ctx, t, func() {
		start = h.client.eventCount()
		before = watchIdleReadProc(t, pid)
		treeWrite(t, h.sandbox.local, name, payload, scaleFileMode)
		written = time.Now()
	})
	want[name] = treeFileEntry(payload, scaleFileMode)

	sentLatency, stockLatency := wakeWaitSentAndDestination(ctx, t, h, start, written, name, payload)
	stats := h.settleWithLimit(ctx, t, start, want, wakeOverwriteLimit)
	if stats != (watchStats{received: 1, sent: 1}) {
		t.Fatalf("wake overwrite %d stats=%+v, want one sent row, one echo, and no payload", round, stats)
	}
	h.requireSameConnection(t, pid, 1)
	after := watchIdleReadProc(t, pid)
	t.Logf("watch wake overwrite=%d client_sent_ms=%d stock_exact_ms=%d elapsed_ms=%d rchar_delta=%d syscr_delta=%d cpu_ticks_delta=%d received=%d sent=%d requested=%d reused=%d",
		round, sentLatency.Milliseconds(), stockLatency.Milliseconds(), time.Since(written).Milliseconds(),
		after.rchar-before.rchar, after.syscr-before.syscr, after.ticks-before.ticks,
		stats.received, stats.sent, stats.requested, stats.reused)
}

// wakeWaitSentAndDestination polls both observations from one timestamp. It
// never substitutes stock REST readiness, a quiet tick, or destination content
// for the client's first sent=1 tick.
func wakeWaitSentAndDestination(ctx context.Context, t *testing.T, h *watchHarness,
	start int, written time.Time, name string, payload []byte,
) (time.Duration, time.Duration) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(ctx, wakeOverwriteLimit)
	defer cancel()
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()

	cursor := start
	sentLatency, stockLatency := time.Duration(0), time.Duration(0)
	lastDestination := "not read"
	for sentLatency == 0 || stockLatency == 0 {
		for {
			event, _, ok := h.client.eventAt(cursor)
			if !ok {
				break
			}
			if event.err != nil {
				t.Fatalf("watch wake stdout failed after event %d: %v", cursor, event.err)
			}
			if event.kind != "tick" {
				t.Fatalf("watch wake event %d kind=%q, want tick without reconnect", cursor, event.kind)
			}
			cursor++
			if sentLatency == 0 && event.stats.sent != 0 {
				if event.stats.sent != 1 {
					t.Fatalf("watch wake first sending tick stats=%+v, want sent=1", event.stats)
				}
				sentLatency = time.Since(written)
			}
		}

		if stockLatency == 0 {
			got, err := os.ReadFile(treePath(h.sandbox.remote, name))
			switch {
			case err == nil && bytes.Equal(got, payload):
				stockLatency = time.Since(written)
			case err != nil:
				lastDestination = err.Error()
			default:
				lastDestination = fmt.Sprintf("got %d bytes, want %d exact bytes", len(got), len(payload))
			}
		}
		if sentLatency != 0 && stockLatency != 0 {
			return sentLatency, stockLatency
		}

		select {
		case <-h.client.done:
			t.Fatalf("watch wake client exited before sent tick and stock visibility: %s", lastDestination)
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("watch wake stock exited before sent tick and stock visibility: %v; %s", err, lastDestination)
		case <-waitCtx.Done():
			t.Fatalf("watch wake observations incomplete after %s: sent=%t stock=%t: %v; %s",
				wakeOverwriteLimit, sentLatency != 0, stockLatency != 0, context.Cause(waitCtx), lastDestination)
		case <-ticker.C:
		}
	}
	return sentLatency, stockLatency
}

func wakeTempWrites(ctx context.Context, t *testing.T, h *watchHarness, pid int, want treeModel) {
	t.Helper()
	start := h.client.eventCount()
	before := watchIdleReadProc(t, pid)
	started := time.Now()
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	deadline := time.NewTimer(wakeTempDuration)
	defer deadline.Stop()
	writes := 0

measure:
	for {
		select {
		case <-ticker.C:
			h.withEditLock(ctx, t, func() {
				payload := []byte(fmt.Sprintf("ignored wake write %d\n", writes))
				treeWrite(t, h.sandbox.local, wakeTempName, payload, scaleFileMode)
			})
			writes++
		case <-h.client.done:
			t.Fatal("watch wake client exited during ignored temporary writes")
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("watch wake stock exited during ignored temporary writes: %v", err)
		case <-ctx.Done():
			t.Fatalf("watch wake temporary-write window canceled: %v", context.Cause(ctx))
		case <-deadline.C:
			break measure
		}
	}
	elapsed := time.Since(started)
	end := h.client.eventCount()
	after := watchIdleReadProc(t, pid)
	stats, readies, err := h.client.statsBetween(start, end)
	if err != nil {
		t.Fatalf("watch wake temporary-write stdout: %v", err)
	}
	if readies != 0 {
		t.Fatalf("watch wake temporary writes caused %d reconnects", readies)
	}
	tickLines := end - start
	t.Logf("watch wake temp window elapsed_ms=%d writes=%d tick_lines=%d rchar_delta=%d syscr_delta=%d cpu_ticks_delta=%d received=%d sent=%d requested=%d reused=%d",
		elapsed.Milliseconds(), writes, tickLines, after.rchar-before.rchar, after.syscr-before.syscr,
		after.ticks-before.ticks, stats.received, stats.sent, stats.requested, stats.reused)
	if writes < wakeTempMinWrites {
		t.Fatalf("watch wake temporary window completed %d writes, want at least %d sustained writes", writes, wakeTempMinWrites)
	}
	if tickLines > wakeTempMaxTicks {
		t.Fatalf("watch wake temporary writes produced %d tick lines in %s, want <= %d (readiness storm)",
			tickLines, elapsed.Round(time.Millisecond), wakeTempMaxTicks)
	}
	if stats != (watchStats{}) {
		t.Fatalf("watch wake ignored temporary writes produced tracked rows or bytes: %+v", stats)
	}
	h.requireSameConnection(t, pid, 1)

	h.withEditLock(ctx, t, func() {
		syncTestRemove(t, h.sandbox.local, wakeTempName)
	})
	for _, root := range []string{h.sandbox.local, h.sandbox.remote} {
		syncTestRequireAbsent(t, root, wakeTempName)
		treeRequireTree(t, root, want)
	}
}
