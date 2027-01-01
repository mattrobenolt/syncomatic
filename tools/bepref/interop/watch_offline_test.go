//go:build linux

package interop

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const watchOfflineHistoryLimit = 4 * time.Minute

type watchOfflineFileStatus struct {
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
	Size    int64  `json:"size"`
}

func TestWatchOfflineHistory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchOfflineHistoryLimit)
	defer cancel()

	h := newWatchHarness(t)
	s := h.sandbox
	const (
		original = "offline-original.txt"
		survivor = "offline-survivor.txt"
	)
	originalCreated := []byte("created before stock was available\n")
	originalEdited := []byte("edited offline with a different length before deletion\n")
	survivorCreated := syncTestBytes(syncTestBlockSize+37, 163)
	survivorEdited := syncTestBytes(2*syncTestBlockSize+53, 167)

	// The client owns its folder and edit.lock before the first dial. Every
	// mutation is durable before the next mutation begins, including the delete.
	h.startClient(ctx, t)
	sequence, cursor := watchOfflineWaitSequence(ctx, t, h, 0, 0)
	h.withEditLock(ctx, t, func() {
		treeWrite(t, s.local, original, originalCreated, 0o644)
		treeWrite(t, s.local, survivor, survivorCreated, 0o644)
	})
	sequence, cursor = watchOfflineWaitSequence(ctx, t, h, cursor, sequence+1)
	h.withEditLock(ctx, t, func() {
		treeWrite(t, s.local, original, originalEdited, 0o644)
	})
	sequence, cursor = watchOfflineWaitSequence(ctx, t, h, cursor, sequence+1)
	h.withEditLock(ctx, t, func() {
		syncTestRemove(t, s.local, original)
	})
	sequence, _ = watchOfflineWaitSequence(ctx, t, h, cursor, sequence+1)
	offlineMaximum := sequence
	t.Logf("offline create, edit and delete reached durable sequence %d", offlineMaximum)

	// A process restart without stock must reopen the same history without
	// inventing another revision. Two passes also check that the unchanged max
	// is stable rather than merely an initial message emitted before a scan.
	h.stopClient(t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	restartedSequence, restartCursor := watchOfflineWaitSequence(ctx, t, h, 0, offlineMaximum)
	if restartedSequence != offlineMaximum {
		t.Fatalf("offline sequence after client restart = %d, want unchanged durable max %d", restartedSequence, offlineMaximum)
	}
	restartedSequence, _ = watchOfflineWaitSequence(ctx, t, h, restartCursor, offlineMaximum)
	if restartedSequence != offlineMaximum {
		t.Fatalf("offline sequence on second post-restart pass = %d, want unchanged durable max %d", restartedSequence, offlineMaximum)
	}

	// Stock starts only after the original has become a tombstone. The first
	// connection must publish both that tombstone and the surviving payload.
	h.startStock(ctx, t)
	ready, readyCursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats.sent != 2 {
		t.Fatalf("initial stock connection sent %d rows, want one surviving file and one tombstone", ready.stats.sent)
	}
	want := treeModel{survivor: treeFileEntry(survivorCreated, 0o644)}
	h.settle(ctx, t, readyCursor, want)
	h.requireSameConnection(t, pid, 1)
	watchOfflineWaitStockFile(ctx, t, h, original, watchOfflineFileStatus{
		Name: original, Deleted: true,
	})
	watchOfflineWaitStockFile(ctx, t, h, survivor, watchOfflineFileStatus{
		Name: survivor, Size: int64(len(survivorCreated)),
	})

	// Drop an established TLS session, then edit locally only after a fresh
	// offline pass proves the same folder owner is active without stock.
	offlineLines, err := watchOfflineReadSequences(s.clientLogPath)
	if err != nil {
		t.Fatalf("read offline progress before stock disconnect: %v", err)
	}
	dropCursor := len(offlineLines)
	s.stopStock(t)
	dropSequence, dropCursor := watchOfflineWaitSequence(ctx, t, h, dropCursor, offlineMaximum)
	if dropSequence != offlineMaximum {
		t.Fatalf("unchanged offline sequence after disconnect = %d, want %d", dropSequence, offlineMaximum)
	}
	h.withEditLock(ctx, t, func() {
		treeWrite(t, s.local, survivor, survivorEdited, 0o644)
	})
	disconnectedMaximum, _ := watchOfflineWaitSequence(ctx, t, h, dropCursor, offlineMaximum+1)
	t.Logf("edit after established connection dropped reached durable sequence %d", disconnectedMaximum)

	// Reconnection uses the same client PID and publishes the edit made while
	// disconnected. The original tombstone must survive the reconnect as well.
	reconnectStart := h.client.eventCount()
	h.startStock(ctx, t)
	_, reconnectCursor := h.waitEvent(ctx, t, reconnectStart, "ready")
	want[survivor] = treeFileEntry(survivorEdited, 0o644)
	h.settle(ctx, t, reconnectCursor, want)
	h.requireSameConnection(t, pid, 2)
	watchOfflineWaitStockFile(ctx, t, h, original, watchOfflineFileStatus{
		Name: original, Deleted: true,
	})
	watchOfflineWaitStockFile(ctx, t, h, survivor, watchOfflineFileStatus{
		Name: survivor, Size: int64(len(survivorEdited)),
	})
	s.daemon.assertRunning(t)
}

// watchOfflineWaitSequence waits for a new complete stderr record whose durable
// maximum is at least minimum. The returned cursor includes every record read.
func watchOfflineWaitSequence(
	ctx context.Context,
	t *testing.T,
	h *watchHarness,
	after int,
	minimum int64,
) (int64, int) {
	t.Helper()
	client := h.client
	if client == nil {
		t.Fatal("wait for offline sequence without a running client")
	}
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	last := "no complete offline record"
	for {
		sequences, err := watchOfflineReadSequences(h.sandbox.clientLogPath)
		if err != nil {
			t.Fatalf("read watch offline sequences: %v", err)
		}
		if len(sequences) > after {
			sequence := sequences[len(sequences)-1]
			last = fmt.Sprintf("latest sequence %d after %d records", sequence, len(sequences))
			if sequence >= minimum {
				return sequence, len(sequences)
			}
		}
		select {
		case <-client.done:
			t.Fatalf("watch client exited before offline sequence >= %d: %s", minimum, last)
		case <-ctx.Done():
			t.Fatalf("watch offline sequence did not reach %d: %v; %s", minimum, context.Cause(ctx), last)
		case <-ticker.C:
		}
	}
}

func watchOfflineReadSequences(path string) ([]int64, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sequences []int64
	for len(contents) != 0 {
		newline := bytes.IndexByte(contents, '\n')
		if newline < 0 {
			break // A concurrent read can observe a partially written final line.
		}
		line := string(contents[:newline])
		contents = contents[newline+1:]
		if !strings.HasPrefix(line, "watch offline sequence=") {
			continue
		}
		var sequence int64
		if _, err := fmt.Sscanf(line, "watch offline sequence=%d", &sequence); err != nil {
			return nil, fmt.Errorf("parse offline record %q: %w", line, err)
		}
		if canonical := fmt.Sprintf("watch offline sequence=%d", sequence); line != canonical {
			return nil, fmt.Errorf("offline record %q does not match canonical form %q", line, canonical)
		}
		if sequence < 0 {
			return nil, fmt.Errorf("offline record %q has a negative durable sequence", line)
		}
		if len(sequences) != 0 && sequence < sequences[len(sequences)-1] {
			return nil, fmt.Errorf("offline sequence regressed from %d to %d", sequences[len(sequences)-1], sequence)
		}
		sequences = append(sequences, sequence)
	}
	return sequences, nil
}

func watchOfflineWaitStockFile(
	ctx context.Context,
	t *testing.T,
	h *watchHarness,
	name string,
	want watchOfflineFileStatus,
) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(ctx, watchSettleLimit)
	defer cancel()
	query := url.Values{"folder": []string{stockFolderID}, "file": []string{name}}
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	last := "not queried"
	for {
		var response struct {
			Global watchOfflineFileStatus `json:"global"`
		}
		err := watchCrashGet(waitCtx, h.sandbox, "/rest/db/file", query, http.StatusOK, &response)
		if err == nil && response.Global == want {
			return
		}
		if err != nil {
			last = err.Error()
		} else {
			last = fmt.Sprintf("global row = %+v, want %+v", response.Global, want)
		}
		select {
		case <-h.client.done:
			t.Fatalf("watch client exited while waiting for stock row %q: %s", name, last)
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("stock exited while waiting for row %q: %v; %s", name, err, last)
		case <-waitCtx.Done():
			t.Fatalf("stock row %q did not converge: %v; %s", name, context.Cause(waitCtx), last)
		case <-ticker.C:
		}
	}
}
