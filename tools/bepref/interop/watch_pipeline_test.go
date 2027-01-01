//go:build linux

package interop

import (
	"bytes"
	"context"
	"testing"
	"time"
)

const watchPipelineLimit = 5 * time.Minute

// TestWatchPipelineDuplex stresses simultaneous large transfers in both
// directions over one established stock TLS connection, then edits
// noncontiguous blocks of the stock-created file to check exact reuse.
func TestWatchPipelineDuplex(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchPipelineLimit)
	defer cancel()
	t.Logf("watch pipeline duplex test timeout=%s", watchPipelineLimit)

	h := newWatchHarness(t)
	s := h.sandbox
	const (
		localName    = "pipeline-local.bin"
		remoteName   = "pipeline-remote.bin"
		pipelineSize = 3*1024*1024 + 31337 // 24 full blocks plus an odd tail
	)

	// Different seeds make every 128 KiB block, including the 31337-byte
	// tail, distinct within each file and between the two directions.
	localPayload := syncTestBytes(pipelineSize, 211)
	remotePayload := syncTestBytes(pipelineSize, 227)
	want := treeModel{}

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats != (watchStats{}) {
		t.Fatalf("initial watch pipeline ready stats = %+v, want zero", ready.stats)
	}
	h.settle(ctx, t, cursor, want)
	h.requireSameConnection(t, pid, 1)

	// Both new files appear in one edit-lock window while the connection is
	// already established. The harness settles to exact trees, two quiet
	// ticks, stock idle and no reconnect.
	start := h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, localName, localPayload, 0o644)
		treeWrite(t, s.remote, remoteName, remotePayload, 0o644)
	})
	want[localName] = treeFileEntry(localPayload, 0o644)
	want[remoteName] = treeFileEntry(remotePayload, 0o644)
	duplex := h.settle(ctx, t, start, want)
	if duplex.received == 0 || duplex.sent == 0 {
		t.Fatalf("duplex round stats = %+v, want metadata rows in both directions", duplex)
	}
	if duplex.requested != uint64(len(remotePayload)) || duplex.reused != 0 {
		t.Fatalf("duplex round stats = %+v, want %d requested bytes and no reuse", duplex, len(remotePayload))
	}
	t.Logf("duplex round size=%d requested=%d reused=%d", len(remotePayload), duplex.requested, duplex.reused)
	h.requireSameConnection(t, pid, 1)

	// Ten noncontiguous full blocks change; the other fourteen blocks and the
	// 31337-byte tail must be reused byte-for-byte from the local copy.
	edited := bytes.Clone(remotePayload)
	changedBlocks := []int{0, 2, 5, 8, 11, 13, 16, 19, 21, 23}
	for _, block := range changedBlocks {
		edited[block*syncTestBlockSize+block*4096] ^= 0xff
	}
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.remote, remoteName, edited, 0o644)
	})
	want[remoteName] = treeFileEntry(edited, 0o644)
	editedStats := h.settle(ctx, t, start, want)
	changedBytes := uint64(len(changedBlocks) * syncTestBlockSize)
	reusedBytes := uint64(len(edited)) - changedBytes
	if editedStats.requested != changedBytes || editedStats.reused != reusedBytes {
		t.Fatalf("partial block edit stats = %+v, want requested=%d reused=%d", editedStats, changedBytes, reusedBytes)
	}
	t.Logf("stock partial edit changed_blocks=%d requested=%d reused=%d", len(changedBlocks), editedStats.requested, editedStats.reused)
	h.requireSameConnection(t, pid, 1)

	for _, root := range []string{s.local, s.remote} {
		treeRequireFile(t, root, localName, localPayload, 0o644)
		treeRequireFile(t, root, remoteName, edited, 0o644)
	}
	s.daemon.assertRunning(t)
}
