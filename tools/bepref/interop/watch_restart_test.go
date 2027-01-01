//go:build linux

package interop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const watchCrashResumeLimit = 3 * time.Minute

// TestWatchCrashResume requires a debug syncomatic-pull binary. The pause-block
// hook runs after the first verified network block, while the remote index batch
// and its slot-1 cursor are already durable but no file bytes have been published.
func TestWatchCrashResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchCrashResumeLimit)
	defer cancel()

	h := newWatchHarness(t)
	s := h.sandbox
	const name = "watch-crash-resume.bin"
	payload := syncTestBytes(3*syncTestBlockSize+53, 149)
	const mode = 0o751
	treeWrite(t, s.remote, name, payload, mode)
	want := treeModel{name: treeFileEntry(payload, mode)}
	peerID, clientID := s.peerID, s.clientID

	h.startStock(ctx, t)
	stockPID := s.daemon.command.Process.Pid
	pausePath := filepath.Join(s.state, "pause-block")
	pausedPath := filepath.Join(s.state, "paused-block")
	if err := os.WriteFile(pausePath, nil, 0o600); err != nil {
		t.Fatalf("arm watch crash pause: %v", err)
	}
	h.startClient(ctx, t)
	watchCrashWaitPaused(ctx, t, h, pausedPath)
	if got := h.client.eventCount(); got != 0 {
		t.Fatalf("watch emitted %d stdout events before the crash pause, want none", got)
	}

	// The marker proves that one complete verified block arrived. Replies may
	// arrive in any order, so any of the four blocks, including the short final
	// block, can be the first one staged at its positional offset. Independently
	// inspect the private stage and public trees to prove that exactly that one
	// block is present and that no truncated destination became visible.
	staged, err := os.ReadFile(filepath.Join(s.state, "incoming"))
	if err != nil {
		t.Fatalf("read partially staged incoming file: %v", err)
	}
	if _, err := watchCrashStageBlock(staged, payload); err != nil {
		t.Fatalf("crash pause stage is not exactly one positional verified block: %v (staged %d bytes, payload %d bytes)",
			err, len(staged), len(payload))
	}
	treeRequireTree(t, s.local, treeModel{})
	treeRequireTree(t, s.remote, want)
	syncTestRequireAbsent(t, s.local, name)
	watchCrashRequireIdentities(ctx, t, s, peerID, clientID)
	watchCrashRequirePrivateArtifactsAbsent(ctx, t, s)

	watchCrashKillClient(t, h)
	for _, path := range []string{pausePath, pausedPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remove watch crash marker %s: %v", path, err)
		}
	}
	// Keep the partial incoming file: restart recovery must discard it rather
	// than publish or mistake it for a complete local edit.
	if got := s.daemon.command.Process.Pid; got != stockPID {
		t.Fatalf("stock PID changed across client crash: got %d, want %d", got, stockPID)
	}
	s.daemon.assertRunning(t)

	h.startClient(ctx, t)
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats.received != 0 {
		t.Fatalf("crash-resume ready received = %d, want zero from durable slot-1 cursor resume (all stats %+v)",
			ready.stats.received, ready.stats)
	}
	h.settle(ctx, t, cursor, want)
	for _, root := range []string{s.local, s.remote} {
		treeRequireFile(t, root, name, payload, mode)
		treeRequireTree(t, root, want)
	}
	syncTestRequireAbsent(t, s.state, "incoming")
	watchCrashRequireIdentities(ctx, t, s, peerID, clientID)
	watchCrashRequirePrivateArtifactsAbsent(ctx, t, s)
	if got := s.daemon.command.Process.Pid; got != stockPID {
		t.Fatalf("stock PID changed during crash resume: got %d, want %d", got, stockPID)
	}
	s.daemon.assertRunning(t)
}

// watchCrashStageBlock validates the private staging file after the first
// network block. The pipeline writes each accepted block at its own offset, so
// the stage is exactly zero holes before one verified block and ends at that
// block. Any payload block, including the short final block, may be first.
func watchCrashStageBlock(staged, payload []byte) (int, error) {
	for index, offset := 0, 0; offset < len(payload); index, offset = index+1, offset+syncTestBlockSize {
		end := min(offset+syncTestBlockSize, len(payload))
		if len(staged) != end {
			continue
		}
		if bytes.Count(staged[:offset], []byte{0}) != offset {
			return -1, fmt.Errorf("bytes before block %d (offset %d) are not zero holes", index, offset)
		}
		if !bytes.Equal(staged[offset:end], payload[offset:end]) {
			return -1, fmt.Errorf("block %d bytes at offset %d differ from the remote payload", index, offset)
		}
		return index, nil
	}
	return -1, fmt.Errorf("staged %d bytes matches no payload block end (payload %d bytes, block size %d)",
		len(staged), len(payload), syncTestBlockSize)
}

func TestWatchCrashStageBlock(t *testing.T) {
	payload := syncTestBytes(3*syncTestBlockSize+53, 149)
	stage := func(first int) []byte {
		offset := first * syncTestBlockSize
		end := min(offset+syncTestBlockSize, len(payload))
		staged := make([]byte, end)
		copy(staged[offset:], payload[offset:end])
		return staged
	}
	corrupt := func(data []byte, at int) []byte {
		cloned := bytes.Clone(data)
		cloned[at] ^= 0xff
		return cloned
	}
	twoBlocks := stage(3)
	copy(twoBlocks, stage(0))
	tests := []struct {
		name   string
		staged []byte
		want   int
	}{
		{"first block 0", stage(0), 0},
		{"first block 1 behind zero hole", stage(1), 1},
		{"first block 2 behind zero hole", stage(2), 2},
		{"short final block first", stage(3), 3},
		{"empty stage", nil, -1},
		{"partial first block", stage(0)[:syncTestBlockSize-1], -1},
		{"partial short tail", stage(3)[:len(payload)-1], -1},
		{"garbage in hole", corrupt(stage(2), 17), -1},
		{"garbage block bytes", corrupt(stage(1), syncTestBlockSize+9), -1},
		{"block 0 at block 1 offset", append(make([]byte, syncTestBlockSize), payload[:syncTestBlockSize]...), -1},
		{"two adjacent blocks", append(stage(0), payload[syncTestBlockSize:2*syncTestBlockSize]...), -1},
		{"two blocks around hole", twoBlocks, -1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := watchCrashStageBlock(test.staged, payload)
			if test.want < 0 {
				if err == nil {
					t.Fatalf("staged %d bytes accepted as block %d, want rejection", len(test.staged), got)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("staged %d bytes = block %d, error %v; want block %d", len(test.staged), got, err, test.want)
			}
		})
	}
}

func watchCrashWaitPaused(ctx context.Context, t *testing.T, h *watchHarness, pausedPath string) {
	t.Helper()
	ticker := time.NewTicker(watchPollInterval)
	defer ticker.Stop()
	for {
		info, err := os.Stat(pausedPath)
		if err == nil {
			if !info.Mode().IsRegular() {
				t.Fatalf("watch paused marker is not a regular file: %s", pausedPath)
			}
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat watch paused marker: %v", err)
		}
		select {
		case <-h.client.done:
			t.Fatal("watch client exited before the debug block pause")
		case err := <-h.sandbox.daemon.done:
			t.Fatalf("stock exited before the watch debug block pause: %v", err)
		case <-ctx.Done():
			t.Fatalf("watch client did not reach the debug block pause: %v", context.Cause(ctx))
		case <-ticker.C:
		}
	}
}

func watchCrashKillClient(t *testing.T, h *watchHarness) {
	t.Helper()
	client := h.client
	if client == nil {
		t.Fatal("kill watch client without a running client")
	}
	if err := client.command.Process.Signal(syscall.SIGKILL); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("SIGKILL watch client at block pause: %v", err)
	}
	select {
	case <-client.done:
	case <-time.After(sandboxStopLimit):
		t.Fatal("watch client did not exit after SIGKILL")
	}
	// The harness owns stdout-reader and stderr cleanup even for a killed client.
	h.stopClient(t)
}

func watchCrashRequireIdentities(
	ctx context.Context,
	t *testing.T,
	s *sandbox,
	peerID, clientID string,
) {
	t.Helper()
	var status struct {
		MyID string `json:"myID"`
	}
	if err := watchCrashGet(ctx, s, "/rest/system/status", nil, http.StatusOK, &status); err != nil {
		t.Fatalf("query stock identity: %v", err)
	}
	if status.MyID != peerID {
		t.Fatalf("stock identity = %q, want original peer %q", status.MyID, peerID)
	}
	var connections struct {
		Connections map[string]struct {
			Connected bool `json:"connected"`
		} `json:"connections"`
	}
	if err := watchCrashGet(ctx, s, "/rest/system/connections", nil, http.StatusOK, &connections); err != nil {
		t.Fatalf("query stock peer identity: %v", err)
	}
	connection, ok := connections.Connections[clientID]
	if !ok || !connection.Connected {
		t.Fatalf("stock has no connected original client %q: %+v", clientID, connections.Connections)
	}
	if len(connections.Connections) != 1 {
		t.Fatalf("stock peer set changed across watch restart: %+v", connections.Connections)
	}
}

func watchCrashRequirePrivateArtifactsAbsent(ctx context.Context, t *testing.T, s *sandbox) {
	t.Helper()
	err := filepath.WalkDir(s.state, func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == s.state {
			return nil
		}
		relative, err := filepath.Rel(s.state, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		query := url.Values{"folder": []string{stockFolderID}, "file": []string{name}}
		if err := watchCrashGet(ctx, s, "/rest/db/file", query, http.StatusNotFound, nil); err != nil {
			return fmt.Errorf("private artifact %q: %w", name, err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("private state was advertised through stock: %v", err)
	}
}

func watchCrashGet(
	ctx context.Context,
	s *sandbox,
	path string,
	query url.Values,
	wantStatus int,
	result any,
) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+s.guiAddress+path, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	if query != nil {
		request.URL.RawQuery = query.Encode()
	}
	request.Header.Set("X-API-Key", s.apiKey)
	response, err := s.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("perform request: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if response.StatusCode != wantStatus {
		return fmt.Errorf("HTTP %s, want status %d: %s", response.Status, wantStatus, bytes.TrimSpace(body))
	}
	if result != nil {
		if err := json.Unmarshal(body, result); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}
