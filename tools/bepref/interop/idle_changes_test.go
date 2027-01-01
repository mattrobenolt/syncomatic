//go:build linux

package interop

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestWatchIdleChanges edits after several quiet ticks: a same-stat overwrite
// sends one row and exact bytes to stock, then rename/delete/create/chmod
// converge on the same connection.
func TestWatchIdleChanges(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	h := newWatchHarness(t)
	s := h.sandbox
	const (
		overwrite  = "idle-overwrite.bin"
		renameFrom = "idle-rename-source.txt"
		renameTo   = "idle-rename-target.txt"
		remove     = "idle-delete.txt"
		create     = "idle-created.bin"
	)
	original := syncTestBytes(3*syncTestBlockSize+37, 113)
	renamed := []byte("idle rename source\n")
	deleted := []byte("idle delete source\n")
	want := treeModel{
		overwrite:  treeFileEntry(original, 0o640),
		renameFrom: treeFileEntry(renamed, 0o644),
		remove:     treeFileEntry(deleted, 0o644),
	}
	treeWrite(t, s.local, overwrite, original, 0o640)
	treeWrite(t, s.local, renameFrom, renamed, 0o644)
	treeWrite(t, s.local, remove, deleted, 0o644)

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	_, cursor := h.waitEvent(ctx, t, 0, "ready")
	h.settle(ctx, t, cursor, want)
	h.requireSameConnection(t, pid, 1)
	h.waitQuiet(ctx, t, h.client.eventCount())

	edited := bytes.Clone(original)
	edited[syncTestBlockSize+117] ^= 0xff
	start := h.changeUnderLock(ctx, t, func() {
		path := treePath(s.local, overwrite)
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		treeWrite(t, s.local, overwrite, edited, before.Mode().Perm())
		if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
			t.Fatal(err)
		}
		after, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if after.Size() != before.Size() || after.Mode().Perm() != before.Mode().Perm() || !after.ModTime().Equal(before.ModTime()) {
			t.Fatalf("%s stat changed: before=%v after=%v", overwrite, before, after)
		}
	})
	want[overwrite] = treeFileEntry(edited, 0o640)
	stats := h.settle(ctx, t, start, want)
	if stats.sent != 1 || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("same-stat overwrite stats = %+v, want one sent row and no incoming blocks", stats)
	}
	treeRequireFile(t, s.remote, overwrite, edited, 0o640)
	h.requireSameConnection(t, pid, 1)
	h.waitQuiet(ctx, t, h.client.eventCount())

	created := syncTestBytes(2*syncTestBlockSize+59, 127)
	start = h.changeUnderLock(ctx, t, func() {
		syncTestRename(t, s.local, renameFrom, renameTo)
		syncTestRemove(t, s.local, remove)
		treeWrite(t, s.local, create, created, 0o644)
		treeChmod(t, s.local, overwrite, 0o600)
	})
	delete(want, renameFrom)
	delete(want, remove)
	want[renameTo] = treeFileEntry(renamed, 0o644)
	want[create] = treeFileEntry(created, 0o644)
	want[overwrite] = treeFileEntry(edited, 0o600)
	stats = h.settle(ctx, t, start, want)
	if stats.sent != 5 || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("idle rename/delete/create/chmod stats = %+v, want five sent rows and no incoming blocks", stats)
	}
	h.requireSameConnection(t, pid, 1)
	s.daemon.assertRunning(t)
}

// TestWatchMovedTreeChanges moves a nested tree into the local share, edits a
// child on the next pass, renames the child and tree together, moves the tree
// out to a sibling directory outside the share, edits it there, and then
// creates another local file so the rebuilt watch must still converge. The
// same connection must converge exact trees and ignore the external edit.
func TestWatchMovedTreeChanges(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	h := newWatchHarness(t)
	s := h.sandbox
	treeMkdir(t, filepath.Dir(s.local), "outside", 0o755)
	outside := filepath.Join(filepath.Dir(s.local), "outside")
	const (
		incoming = "incoming"
		imported = "imported"
		moved    = "moved"
		escaped  = "escaped"
	)
	original := syncTestBytes(syncTestBlockSize+37, 41)
	treeMkdir(t, outside, incoming, 0o755)
	treeMkdir(t, outside, incoming+"/nested", 0o750)
	treeWrite(t, outside, incoming+"/nested/child.bin", original, 0o640)
	want := treeModel{}

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	pid := h.client.command.Process.Pid
	ready, cursor := h.waitEvent(ctx, t, 0, "ready")
	if ready.stats != (watchStats{}) {
		t.Fatalf("empty watch ready stats = %+v, want zero", ready.stats)
	}
	h.settle(ctx, t, cursor, want)
	h.requireSameConnection(t, pid, 1)

	start := h.changeUnderLock(ctx, t, func() {
		if err := os.Rename(treePath(outside, incoming), treePath(s.local, imported)); err != nil {
			t.Fatalf("move nested tree into local share: %v", err)
		}
	})
	want = treeModel{
		imported:                       treeDirectoryEntry(0o755),
		imported + "/nested":           treeDirectoryEntry(0o750),
		imported + "/nested/child.bin": treeFileEntry(original, 0o640),
	}
	stats := h.settle(ctx, t, start, want)
	if stats.sent != uint64(len(want)) || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("moved-in tree stats = %+v, want %d sent rows and no incoming blocks", stats, len(want))
	}
	h.requireSameConnection(t, pid, 1)

	edited := syncTestBytes(2*syncTestBlockSize+19, 43)
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, imported+"/nested/child.bin", edited, 0o640)
	})
	want[imported+"/nested/child.bin"] = treeFileEntry(edited, 0o640)
	stats = h.settle(ctx, t, start, want)
	if stats.sent != 1 || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("edited moved-in child stats = %+v, want one sent row and no incoming blocks", stats)
	}
	h.requireSameConnection(t, pid, 1)

	// Rename the child and its ancestor directory in one pass so both old/new
	// path pairs must converge together.
	start = h.changeUnderLock(ctx, t, func() {
		syncTestRename(t, s.local, imported+"/nested/child.bin", imported+"/nested/renamed.bin")
		syncTestRename(t, s.local, imported, moved)
	})
	want = treeModel{
		moved:                         treeDirectoryEntry(0o755),
		moved + "/nested":             treeDirectoryEntry(0o750),
		moved + "/nested/renamed.bin": treeFileEntry(edited, 0o640),
	}
	stats = h.settle(ctx, t, start, want)
	if stats.sent != 6 || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("paired rename stats = %+v, want three old tombstones, three new rows and no incoming blocks", stats)
	}
	h.requireSameConnection(t, pid, 1)

	start = h.changeUnderLock(ctx, t, func() {
		if err := os.Rename(treePath(s.local, moved), treePath(outside, escaped)); err != nil {
			t.Fatalf("move nested tree out of local share: %v", err)
		}
	})
	want = treeModel{}
	stats = h.settle(ctx, t, start, want)
	if stats.sent != 3 || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("moved-out tree stats = %+v, want three sent tombstones and no incoming blocks", stats)
	}
	h.requireSameConnection(t, pid, 1)
	treeRequireFile(t, outside, escaped+"/nested/renamed.bin", edited, 0o640)

	outsideEdited := syncTestBytes(syncTestBlockSize+71, 47)
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, outside, escaped+"/nested/renamed.bin", outsideEdited, 0o640)
	})
	stats = h.settle(ctx, t, start, want)
	if stats != (watchStats{}) {
		t.Fatalf("external edit after move-out stats = %+v, want no traffic", stats)
	}
	h.requireSameConnection(t, pid, 1)
	treeRequireFile(t, outside, escaped+"/nested/renamed.bin", outsideEdited, 0o640)

	const afterMoveOut = "after-move-out.bin"
	afterMoveOutPayload := syncTestBytes(syncTestBlockSize+23, 53)
	start = h.changeUnderLock(ctx, t, func() {
		treeWrite(t, s.local, afterMoveOut, afterMoveOutPayload, 0o644)
	})
	want[afterMoveOut] = treeFileEntry(afterMoveOutPayload, 0o644)
	stats = h.settle(ctx, t, start, want)
	if stats.sent != 1 || stats.requested != 0 || stats.reused != 0 {
		t.Fatalf("post-move-out local create stats = %+v, want one sent row and no incoming blocks", stats)
	}
	h.requireSameConnection(t, pid, 1)
	s.daemon.assertRunning(t)
}

// TestWatchIdleMarkerRemoval removes .stfolder while quiet; the client must stop before announcing deletions.
func TestWatchIdleMarkerRemoval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	h := newWatchHarness(t)
	s := h.sandbox
	const name = "idle-marker.bin"
	payload := syncTestBytes(syncTestBlockSize+19, 131)
	want := treeModel{name: treeFileEntry(payload, 0o640)}
	treeWrite(t, s.local, name, payload, 0o640)

	h.startStock(ctx, t)
	h.startClient(ctx, t)
	_, cursor := h.waitEvent(ctx, t, 0, "ready")
	h.settle(ctx, t, cursor, want)
	cursor = h.waitQuiet(ctx, t, h.client.eventCount())
	h.withEditLock(ctx, t, func() {
		if err := os.Remove(treePath(s.local, ".stfolder")); err != nil {
			t.Fatalf("remove .stfolder: %v", err)
		}
	})
	client := h.client
	select {
	case <-client.done:
	case err := <-s.daemon.done:
		t.Fatalf("stock exited before client stopped: %v", err)
	case <-ctx.Done():
		t.Fatalf("watch client did not stop after .stfolder removal: %v", context.Cause(ctx))
	}
	if client.command.ProcessState.ExitCode() == 0 {
		t.Fatal("watch client exited successfully after .stfolder removal")
	}
	<-client.readDone
	total, readies, err := client.statsBetween(cursor, client.eventCount())
	if err != nil || total != (watchStats{}) || readies != 0 {
		t.Fatalf("after marker removal stats=%+v readies=%d err=%v, want no announcement or reconnect", total, readies, err)
	}
	treeRequireTree(t, s.remote, want)
	treeRequireFile(t, s.local, name, payload, 0o640)
	s.daemon.assertRunning(t)
}
