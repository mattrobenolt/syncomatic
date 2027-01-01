package interop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type treeKind uint8

const (
	treeRegular treeKind = iota
	treeDirectory
	treeSymlink
)

type treeEntry struct {
	kind   treeKind
	mode   os.FileMode
	data   []byte
	target string
}

type treeModel map[string]treeEntry

func treeFileEntry(data []byte, mode os.FileMode) treeEntry {
	return treeEntry{kind: treeRegular, mode: mode, data: data}
}

func treeDirectoryEntry(mode os.FileMode) treeEntry {
	return treeEntry{kind: treeDirectory, mode: mode}
}

func treeLinkEntry(target string) treeEntry {
	return treeEntry{kind: treeSymlink, mode: 0o777, target: target}
}

// newTreeSandbox keeps the original flat sandbox intact and opts only these
// tests into recursive comparison and stock permission propagation. ignored
// contains exact relative fixture paths; an ignored directory skips its tree.
func newTreeSandbox(t *testing.T, ignored ...string) *sandbox {
	t.Helper()
	s := newSandbox(t)
	sandboxSetIgnorePerms(t, s.home, false)
	ignoreSet := treeIgnoreSet(ignored)
	s.compareDirectories = func(local, remote string) (string, error) {
		return treeDirectoryDiff(local, remote, ignoreSet)
	}
	return s
}

func TestTreeCreatesNestedBothDirections(t *testing.T) {
	s := newTreeSandbox(t)
	localBinary := []byte{0, 1, 2, 3, 0, 0xff, 0x80, 0x7f, 0}
	remoteBinary := syncTestBytes(syncTestBlockSize+19, 23)
	localScript := []byte("#!/bin/sh\nprintf 'local executable\\n'\n")
	remoteScript := []byte("#!/bin/sh\nprintf 'remote executable\\n'\n")

	treeMkdir(t, s.local, "local", 0o755)
	treeMkdir(t, s.local, "local/empty", 0o750)
	treeMkdir(t, s.local, "local/bin", 0o755)
	treeWrite(t, s.local, "local/bin/local.bin", localBinary, 0o751)
	treeWrite(t, s.local, "local/bin/local.sh", localScript, 0o755)
	treeMkdir(t, s.local, "unicode", 0o755)
	// Keep the café basename in NFC and reject a silently substituted NFD name.
	nfcName := "unicode/caf\u00e9"
	treeWrite(t, s.local, nfcName, []byte("NFC basename café\n"), 0o644)

	treeMkdir(t, s.remote, "remote", 0o755)
	treeMkdir(t, s.remote, "remote/empty", 0o700)
	treeMkdir(t, s.remote, "remote/nested", 0o755)
	treeWrite(t, s.remote, "remote/nested/remote.bin", remoteBinary, 0o640)
	treeWrite(t, s.remote, "remote/nested/remote.sh", remoteScript, 0o755)

	s.round(t)
	want := treeModel{
		"local":                    treeDirectoryEntry(0o755),
		"local/empty":              treeDirectoryEntry(0o750),
		"local/bin":                treeDirectoryEntry(0o755),
		"local/bin/local.bin":      treeFileEntry(localBinary, 0o751),
		"local/bin/local.sh":       treeFileEntry(localScript, 0o755),
		"remote":                   treeDirectoryEntry(0o755),
		"remote/empty":             treeDirectoryEntry(0o700),
		"remote/nested":            treeDirectoryEntry(0o755),
		"remote/nested/remote.bin": treeFileEntry(remoteBinary, 0o640),
		"remote/nested/remote.sh":  treeFileEntry(remoteScript, 0o755),
		"unicode":                  treeDirectoryEntry(0o755),
		nfcName:                    treeFileEntry([]byte("NFC basename café\n"), 0o644),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		// These assertions deliberately do not depend on the two roots being
		// equal: executable bits, empty directories, and NFC names are required.
		treeRequireFile(t, root, "local/bin/local.bin", localBinary, 0o751)
		treeRequireFile(t, root, "remote/nested/remote.bin", remoteBinary, 0o640)
		treeRequireDir(t, root, "local/empty", 0o750)
		treeRequireDir(t, root, "remote/empty", 0o700)
		treeRequireFile(t, root, nfcName, []byte("NFC basename café\n"), 0o644)
		syncTestRequireAbsent(t, root, "unicode/cafe\u0301")
	}
}

func TestTreeChmodAfterRestart(t *testing.T) {
	s := newTreeSandbox(t)
	for _, root := range []string{s.local, s.remote} {
		treeMkdir(t, root, "modes", 0o755)
	}
	treeMkdir(t, s.local, "modes/local", 0o755)
	treeWrite(t, s.local, "modes/local/file.txt", []byte("local mode change\n"), 0o644)
	treeMkdir(t, s.remote, "modes/remote", 0o755)
	treeWrite(t, s.remote, "modes/remote/file.txt", []byte("remote mode change\n"), 0o644)
	s.round(t)

	// round has stopped both processes. Change only permission bits, rather
	// than rewriting either file, then restart both peers for the next scan.
	treeChmod(t, s.local, "modes/local", 0o711)
	treeChmod(t, s.local, "modes/local/file.txt", 0o751)
	treeChmod(t, s.remote, "modes/remote", 0o700)
	treeChmod(t, s.remote, "modes/remote/file.txt", 0o600)
	s.round(t)

	want := treeModel{
		"modes":                 treeDirectoryEntry(0o755),
		"modes/local":           treeDirectoryEntry(0o711),
		"modes/local/file.txt":  treeFileEntry([]byte("local mode change\n"), 0o751),
		"modes/remote":          treeDirectoryEntry(0o700),
		"modes/remote/file.txt": treeFileEntry([]byte("remote mode change\n"), 0o600),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		treeRequireDir(t, root, "modes/local", 0o711)
		treeRequireDir(t, root, "modes/remote", 0o700)
		treeRequireFile(t, root, "modes/local/file.txt", []byte("local mode change\n"), 0o751)
		treeRequireFile(t, root, "modes/remote/file.txt", []byte("remote mode change\n"), 0o600)
	}
}

func TestTreeSymlinkRetargetAndDelete(t *testing.T) {
	s := newTreeSandbox(t)
	treeMkdir(t, s.local, "links", 0o755)
	treeWrite(t, s.local, "links/old.txt", []byte("old local target\n"), 0o644)
	treeWrite(t, s.local, "links/new.txt", []byte("new local target\n"), 0o644)
	treeLink(t, s.local, "links/retarget", "old.txt")
	treeLink(t, s.local, "links/delete", "old.txt")

	treeMkdir(t, s.remote, "remote-links", 0o755)
	treeWrite(t, s.remote, "remote-links/old.txt", []byte("old remote target\n"), 0o644)
	treeWrite(t, s.remote, "remote-links/new.txt", []byte("new remote target\n"), 0o644)
	treeLink(t, s.remote, "remote-links/retarget", "old.txt")
	treeLink(t, s.remote, "remote-links/delete", "old.txt")
	s.round(t)

	treeRetarget(t, s.local, "links/retarget", "new.txt")
	treeRetarget(t, s.remote, "remote-links/retarget", "new.txt")
	syncTestRemove(t, s.local, "links/delete")
	syncTestRemove(t, s.remote, "remote-links/delete")
	s.round(t)

	want := treeModel{
		"links":                 treeDirectoryEntry(0o755),
		"links/old.txt":         treeFileEntry([]byte("old local target\n"), 0o644),
		"links/new.txt":         treeFileEntry([]byte("new local target\n"), 0o644),
		"links/retarget":        treeLinkEntry("new.txt"),
		"remote-links":          treeDirectoryEntry(0o755),
		"remote-links/old.txt":  treeFileEntry([]byte("old remote target\n"), 0o644),
		"remote-links/new.txt":  treeFileEntry([]byte("new remote target\n"), 0o644),
		"remote-links/retarget": treeLinkEntry("new.txt"),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		treeRequireLink(t, root, "links/retarget", "new.txt")
		treeRequireLink(t, root, "remote-links/retarget", "new.txt")
		syncTestRequireAbsent(t, root, "links/delete")
		syncTestRequireAbsent(t, root, "remote-links/delete")
	}
}

func TestTreeNestedRenameAndDelete(t *testing.T) {
	s := newTreeSandbox(t)
	treeMkdir(t, s.local, "rename/from", 0o755)
	treeMkdir(t, s.local, "rename/to", 0o755)
	treeWrite(t, s.local, "rename/from/local.bin", []byte("local nested rename\n"), 0o644)
	treeWrite(t, s.local, "rename/from/remote.bin", []byte("remote nested rename\n"), 0o644)
	treeMkdir(t, s.local, "delete/local-empty", 0o755)
	treeMkdir(t, s.local, "delete/remote-empty", 0o755)
	treeWrite(t, s.local, "delete/local.txt", []byte("delete local\n"), 0o644)
	treeWrite(t, s.local, "delete/remote.txt", []byte("delete remote\n"), 0o644)
	s.round(t)

	syncTestRename(t, s.local, "rename/from/local.bin", "rename/to/local-renamed.bin")
	syncTestRename(t, s.remote, "rename/from/remote.bin", "rename/to/remote-renamed.bin")
	syncTestRemove(t, s.local, "delete/local.txt")
	syncTestRemove(t, s.remote, "delete/remote.txt")
	syncTestRemove(t, s.local, "delete/local-empty")
	syncTestRemove(t, s.remote, "delete/remote-empty")
	s.round(t)

	want := treeModel{
		"rename":                       treeDirectoryEntry(0o755),
		"rename/from":                  treeDirectoryEntry(0o755),
		"rename/to":                    treeDirectoryEntry(0o755),
		"rename/to/local-renamed.bin":  treeFileEntry([]byte("local nested rename\n"), 0o644),
		"rename/to/remote-renamed.bin": treeFileEntry([]byte("remote nested rename\n"), 0o644),
		"delete":                       treeDirectoryEntry(0o755),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		for _, name := range []string{
			"rename/from/local.bin", "rename/from/remote.bin",
			"delete/local.txt", "delete/remote.txt", "delete/local-empty", "delete/remote-empty",
		} {
			syncTestRequireAbsent(t, root, name)
		}
	}

	// A second restart must not resurrect a rename source or a tombstone.
	s.round(t)
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}
}

func TestTreeDeleteNestedDirectoryWithEmptyChildRegularAndSymlink(t *testing.T) {
	s := newTreeSandbox(t)
	regular := []byte("regular file in deleted nested directory\n")
	target := []byte("symlink target must not leave a residual\n")
	treeMkdir(t, s.local, "corpus", 0o755)
	treeMkdir(t, s.local, "corpus/nested", 0o755)
	treeMkdir(t, s.local, "corpus/nested/empty", 0o750)
	treeWrite(t, s.local, "corpus/nested/regular.bin", regular, 0o644)
	treeWrite(t, s.local, "corpus/nested/target.txt", target, 0o644)
	treeLink(t, s.local, "corpus/nested/link", "target.txt")
	s.round(t)

	initial := treeModel{
		"corpus":                    treeDirectoryEntry(0o755),
		"corpus/nested":             treeDirectoryEntry(0o755),
		"corpus/nested/empty":       treeDirectoryEntry(0o750),
		"corpus/nested/regular.bin": treeFileEntry(regular, 0o644),
		"corpus/nested/target.txt":  treeFileEntry(target, 0o644),
		"corpus/nested/link":        treeLinkEntry("target.txt"),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, initial)
	}

	// Remove the complete remote corpus while both peers are stopped. The
	// empty child, regular file, and symlink exercise deletion ordering.
	if err := os.RemoveAll(treePath(s.remote, "corpus/nested")); err != nil {
		t.Fatalf("remove remote nested corpus: %v", err)
	}
	s.round(t)
	want := treeModel{"corpus": treeDirectoryEntry(0o755)}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		for _, name := range []string{
			"corpus/nested", "corpus/nested/empty", "corpus/nested/regular.bin",
			"corpus/nested/target.txt", "corpus/nested/link",
		} {
			syncTestRequireAbsent(t, root, name)
		}
	}

	// Restart once more to expose stale tombstone targets or ordering state.
	s.round(t)
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}
}

func TestTreeConflictCopiesStayInParent(t *testing.T) {
	s := newTreeSandbox(t)
	const (
		localWins  = "conflict/nested/local-wins.txt"
		remoteWins = "conflict/nested/remote-wins.txt"
	)
	treeMkdir(t, s.local, "conflict/nested", 0o755)
	treeWrite(t, s.local, localWins, []byte("common local-wins ancestor\n"), 0o644)
	treeWrite(t, s.local, remoteWins, []byte("common remote-wins ancestor\n"), 0o644)
	s.round(t)

	localNewer := syncTestBytes(syncTestBlockSize+17, 29)
	localOlder := syncTestBytes(syncTestBlockSize+17, 83)
	remoteNewer := syncTestBytes(syncTestBlockSize+17, 107)
	remoteOlder := syncTestBytes(syncTestBlockSize+17, 139)
	treeWrite(t, s.local, localWins, localNewer, 0o644)
	treeWrite(t, s.remote, localWins, remoteOlder, 0o644)
	treeWrite(t, s.local, remoteWins, localOlder, 0o644)
	treeWrite(t, s.remote, remoteWins, remoteNewer, 0o644)
	for _, root := range []string{s.local, s.remote} {
		syncTestMtime(t, root, localWins, 1_700_000_100)
		syncTestMtime(t, root, remoteWins, 1_700_000_100)
	}
	syncTestMtime(t, s.local, localWins, 1_700_000_200)
	syncTestMtime(t, s.remote, remoteWins, 1_700_000_200)
	s.round(t)

	localConflict := treeRequireConflict(t, s.local, localWins, localNewer, remoteOlder)
	remoteConflict := treeRequireConflict(t, s.remote, localWins, localNewer, remoteOlder)
	if localConflict != remoteConflict {
		t.Fatalf("local-wins conflict paths differ: local=%q remote=%q", localConflict, remoteConflict)
	}
	localOtherConflict := treeRequireConflict(t, s.local, remoteWins, remoteNewer, localOlder)
	remoteOtherConflict := treeRequireConflict(t, s.remote, remoteWins, remoteNewer, localOlder)
	if localOtherConflict != remoteOtherConflict {
		t.Fatalf("remote-wins conflict paths differ: local=%q remote=%q", localOtherConflict, remoteOtherConflict)
	}
	want := treeModel{
		"conflict":         treeDirectoryEntry(0o755),
		"conflict/nested":  treeDirectoryEntry(0o755),
		localWins:          treeFileEntry(localNewer, 0o644),
		localConflict:      treeFileEntry(remoteOlder, 0o644),
		remoteWins:         treeFileEntry(remoteNewer, 0o644),
		localOtherConflict: treeFileEntry(localOlder, 0o644),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}

	// A fresh round binds the existing copies instead of manufacturing a new
	// generation in either the nested parent or the share root.
	s.round(t)
	for _, root := range []string{s.local, s.remote} {
		treeRequireConflict(t, root, localWins, localNewer, remoteOlder)
		treeRequireConflict(t, root, remoteWins, remoteNewer, localOlder)
		treeRequireTree(t, root, want)
	}
}

func TestTreeIgnoreSubsetKeepsPrivatePayloadsLocal(t *testing.T) {
	ignored := []string{"build", "local.o", "remote.o", "src/local-private.o", "src/remote-private.o"}
	s := newTreeSandbox(t, ignored...)
	ignoreRules := []byte("/build\n*.o\n")
	for _, root := range []string{s.local, s.remote} {
		treeWrite(t, root, ".stignore", ignoreRules, 0o644)
		treeMkdir(t, root, "build", 0o755)
		treeMkdir(t, root, "src", 0o755)
	}
	localBuild := []byte("local build payload must stay local\n")
	remoteBuild := []byte("remote build payload must stay remote\n")
	localObject := []byte("local root object\n")
	remoteObject := []byte("remote root object\n")
	localNestedObject := []byte("local nested object\n")
	remoteNestedObject := []byte("remote nested object\n")
	treeWrite(t, s.local, "build/local-only.txt", localBuild, 0o644)
	treeWrite(t, s.remote, "build/remote-only.txt", remoteBuild, 0o644)
	treeWrite(t, s.local, "local.o", localObject, 0o644)
	treeWrite(t, s.remote, "remote.o", remoteObject, 0o644)
	treeWrite(t, s.local, "src/local-private.o", localNestedObject, 0o644)
	treeWrite(t, s.remote, "src/remote-private.o", remoteNestedObject, 0o644)
	treeWrite(t, s.local, "src/from-local.c", []byte("local source\n"), 0o644)
	treeWrite(t, s.remote, "src/from-remote.c", []byte("remote source\n"), 0o644)

	s.round(t)
	want := treeModel{
		"src":               treeDirectoryEntry(0o755),
		"src/from-local.c":  treeFileEntry([]byte("local source\n"), 0o644),
		"src/from-remote.c": treeFileEntry([]byte("remote source\n"), 0o644),
	}
	assertIgnored := func() {
		t.Helper()
		for _, root := range []string{s.local, s.remote} {
			treeRequireTree(t, root, want, ignored...)
			syncTestRequireFile(t, root, ".stignore", ignoreRules)
		}
		// The comparator must prune /build, so independently verify that its
		// complete visible contents are still only the owner's private payload.
		treeRequireDirNames(t, s.local, "build", "local-only.txt")
		treeRequireDirNames(t, s.remote, "build", "remote-only.txt")
		private := []struct {
			owner   string
			other   string
			name    string
			payload []byte
		}{
			{s.local, s.remote, "build/local-only.txt", localBuild},
			{s.remote, s.local, "build/remote-only.txt", remoteBuild},
			{s.local, s.remote, "local.o", localObject},
			{s.remote, s.local, "remote.o", remoteObject},
			{s.local, s.remote, "src/local-private.o", localNestedObject},
			{s.remote, s.local, "src/remote-private.o", remoteNestedObject},
		}
		for _, item := range private {
			treeRequireFile(t, item.owner, item.name, item.payload, 0o644)
			syncTestRequireAbsent(t, item.other, item.name)
		}
	}
	assertIgnored()
	s.round(t)
	assertIgnored()
}

func TestTreeLocalIgnoreDeleteUnignoreRestores(t *testing.T) {
	s := newTreeSandbox(t)
	const name = "nested/keep.txt"
	payload := []byte("the peer must survive a local ignored deletion\n")
	treeMkdir(t, s.local, "nested", 0o755)
	treeWrite(t, s.local, name, payload, 0o644)
	s.round(t)
	want := treeModel{
		"nested": treeDirectoryEntry(0o755),
		name:     treeFileEntry(payload, 0o644),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}

	// Only the local peer ignores the tracked path. Keep the comparator's
	// ignore set dynamic so the final round checks the restored bytes too.
	ignored := treeIgnoreSet([]string{name})
	s.compareDirectories = func(local, remote string) (string, error) {
		return treeDirectoryDiff(local, remote, ignored)
	}
	treeWrite(t, s.local, ".stignore", []byte("/nested/keep.txt\n"), 0o644)
	syncTestRemove(t, s.local, name)
	s.round(t)
	withoutKeep := treeModel{"nested": treeDirectoryEntry(0o755)}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, withoutKeep, name)
	}
	treeRequireFile(t, s.remote, name, payload, 0o644)
	syncTestRequireAbsent(t, s.local, name)

	// Removing the rule must restore the peer's copy, not announce a local
	// tombstone for the ignored absence.
	syncTestRemove(t, s.local, ".stignore")
	delete(ignored, name)
	s.round(t)
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		treeRequireFile(t, root, name, payload, 0o644)
	}
}

func TestTreePeerOnlyIgnoredTrackedEntriesDoNotBlockWork(t *testing.T) {
	s := newTreeSandbox(t)
	const (
		tracked   = "nested/tracked.o"
		unrelated = "nested/unrelated.txt"
	)
	trackedPayload := []byte("tracked object remains usable while peer ignores it\n")
	initialPayload := []byte("before the peer-only ignore\n")
	treeMkdir(t, s.local, "nested", 0o755)
	treeWrite(t, s.local, tracked, trackedPayload, 0o644)
	treeWrite(t, s.local, unrelated, initialPayload, 0o644)
	s.round(t)
	want := treeModel{
		"nested":  treeDirectoryEntry(0o755),
		tracked:   treeFileEntry(trackedPayload, 0o644),
		unrelated: treeFileEntry(initialPayload, 0o644),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
	}

	afterIgnore := []byte("unrelated work after the stock-only ignore\n")
	treeWrite(t, s.local, unrelated, afterIgnore, 0o644)
	s.roundWithSetup(t, func(ctx context.Context, t *testing.T) {
		s.setStockIgnores(ctx, t, []string{"*.o"})
		s.waitStockFileInvalid(ctx, t, tracked, true)
	})
	want[unrelated] = treeFileEntry(afterIgnore, 0o644)
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		treeRequireFile(t, root, tracked, trackedPayload, 0o644)
		treeRequireFile(t, root, unrelated, afterIgnore, 0o644)
	}
	syncTestRequireAbsent(t, s.local, ".stignore")

	// Clear the stock-only rule through the same REST API and do another
	// unrelated edit, proving the invalid tracked row did not poison recovery.
	afterUnignore := []byte("unrelated work after clearing the stock-only ignore\n")
	treeWrite(t, s.local, unrelated, afterUnignore, 0o644)
	s.roundWithSetup(t, func(ctx context.Context, t *testing.T) {
		s.setStockIgnores(ctx, t, []string{})
		s.waitStockFileInvalid(ctx, t, tracked, false)
	})
	want[unrelated] = treeFileEntry(afterUnignore, 0o644)
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		treeRequireFile(t, root, tracked, trackedPayload, 0o644)
		treeRequireFile(t, root, unrelated, afterUnignore, 0o644)
	}
	syncTestRequireAbsent(t, s.local, ".stignore")
}

func TestTreeChmodAfterCrashRestoresLocalMode(t *testing.T) {
	s := newTreeSandbox(t)
	const (
		dir  = "mode-recovery/nested"
		file = "mode-recovery/nested/payload.txt"
	)
	payload := []byte("directory chmod recovery must preserve this file\n")
	treeMkdir(t, s.local, "mode-recovery", 0o755)
	treeMkdir(t, s.local, dir, 0o700)
	treeWrite(t, s.local, file, payload, 0o644)
	s.round(t)
	for _, root := range []string{s.local, s.remote} {
		treeRequireDir(t, root, dir, 0o700)
		treeRequireFile(t, root, file, payload, 0o644)
	}

	// paused-rename is after changeDirMode and before history.save. The crash
	// therefore leaves the remote mode applied locally without durable metadata.
	treeChmod(t, s.remote, dir, 0o755)
	s.crash(t, "rename")
	treeRequireDir(t, s.local, dir, 0o755)
	treeRequireDir(t, s.remote, dir, 0o755)

	// This is a new offline local edit, not a rollback to be overwritten by
	// recovery. The next round must propagate 0700 back to the remote peer.
	treeChmod(t, s.local, dir, 0o700)
	treeRequireDir(t, s.local, dir, 0o700)
	s.round(t)
	want := treeModel{
		"mode-recovery": treeDirectoryEntry(0o755),
		dir:             treeDirectoryEntry(0o700),
		file:            treeFileEntry(payload, 0o644),
	}
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, want)
		treeRequireDir(t, root, dir, 0o700)
		treeRequireFile(t, root, file, payload, 0o644)
	}
}

func TestTreeNestedCrashRecovery(t *testing.T) {
	s := newTreeSandbox(t)
	const name = "recovery/deep/payload.bin"
	before := syncTestBytes(3*syncTestBlockSize+53, 5)
	after := syncTestBytes(3*syncTestBlockSize+53, 97)
	treeMkdir(t, s.remote, "recovery/deep", 0o755)
	treeWrite(t, s.remote, name, before, 0o644)
	s.round(t)

	treeWrite(t, s.remote, name, after, 0o644)
	s.crash(t, "block")
	beforeModel := treeModel{
		"recovery":      treeDirectoryEntry(0o755),
		"recovery/deep": treeDirectoryEntry(0o755),
		name:            treeFileEntry(before, 0o644),
	}
	afterModel := treeModel{
		"recovery":      treeDirectoryEntry(0o755),
		"recovery/deep": treeDirectoryEntry(0o755),
		name:            treeFileEntry(after, 0o644),
	}
	// The interrupted nested temporary write must not publish partial bytes.
	treeRequireTree(t, s.local, beforeModel)
	treeRequireTree(t, s.remote, afterModel)

	s.round(t)
	for _, root := range []string{s.local, s.remote} {
		treeRequireTree(t, root, afterModel)
		treeRequireFile(t, root, name, after, 0o644)
	}
}

func treeIgnoreSet(paths []string) map[string]struct{} {
	result := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		result[filepath.ToSlash(filepath.Clean(path))] = struct{}{}
	}
	return result
}

func treePath(root, name string) string {
	return filepath.Join(root, filepath.FromSlash(name))
}

func treeMkdir(t *testing.T, root, name string, mode os.FileMode) {
	t.Helper()
	path := treePath(root, name)
	if err := os.MkdirAll(path, mode); err != nil {
		t.Fatalf("create tree directory %s: %v", name, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod tree directory %s: %v", name, err)
	}
}

func treeWrite(t *testing.T, root, name string, payload []byte, mode os.FileMode) {
	t.Helper()
	path := treePath(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent for tree file %s: %v", name, err)
	}
	if err := os.WriteFile(path, payload, mode); err != nil {
		t.Fatalf("write tree file %s: %v", name, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod tree file %s: %v", name, err)
	}
}

func treeLink(t *testing.T, root, name, target string) {
	t.Helper()
	path := treePath(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent for tree symlink %s: %v", name, err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("create tree symlink %s: %v", name, err)
	}
}

func treeRetarget(t *testing.T, root, name, target string) {
	t.Helper()
	path := treePath(root, name)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove old tree symlink %s: %v", name, err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatalf("retarget tree symlink %s: %v", name, err)
	}
}

func treeChmod(t *testing.T, root, name string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(treePath(root, name), mode); err != nil {
		t.Fatalf("chmod tree path %s: %v", name, err)
	}
}

func treeDirectoryDiff(local, remote string, ignored map[string]struct{}) (string, error) {
	localEntries, err := treeSnapshot(local, ignored)
	if err != nil {
		return "", fmt.Errorf("snapshot local tree: %w", err)
	}
	remoteEntries, err := treeSnapshot(remote, ignored)
	if err != nil {
		return "", fmt.Errorf("snapshot remote tree: %w", err)
	}
	names := make(map[string]struct{}, len(localEntries)+len(remoteEntries))
	for name := range localEntries {
		names[name] = struct{}{}
	}
	for name := range remoteEntries {
		names[name] = struct{}{}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	var differences []string
	for _, name := range ordered {
		localEntry, localOK := localEntries[name]
		remoteEntry, remoteOK := remoteEntries[name]
		switch {
		case !localOK:
			differences = append(differences, fmt.Sprintf("%q missing from local", name))
		case !remoteOK:
			differences = append(differences, fmt.Sprintf("%q missing from remote", name))
		default:
			if difference := treeEntryDifference(localEntry, remoteEntry); difference != "" {
				differences = append(differences, fmt.Sprintf("%q %s", name, difference))
			}
		}
	}
	return strings.Join(differences, "; "), nil
}

// treeSnapshot uses Lstat and Readlink for every entry. WalkDir does not follow
// symlink leaves, so a link is compared as a link rather than as its target.
func treeSnapshot(root string, ignored map[string]struct{}) (map[string]treeEntry, error) {
	entries := make(map[string]treeEntry)
	markerSeen := false
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(relative)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if name == ".stfolder" {
			if !info.IsDir() {
				return errors.New(".stfolder is not a directory")
			}
			markerSeen = true
			return fs.SkipDir
		}
		if name == ".stignore" {
			if !info.Mode().IsRegular() {
				return errors.New(".stignore is not a regular file")
			}
			return nil
		}
		if _, ok := ignored[name]; ok {
			if info.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if sandboxTemporaryName(entry.Name()) {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("temporary entry %q is not a regular file", name)
			}
			return nil
		}
		switch {
		case info.IsDir():
			entries[name] = treeDirectoryEntry(info.Mode().Perm())
		case info.Mode().IsRegular():
			contents, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entries[name] = treeFileEntry(contents, info.Mode().Perm())
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			entries[name] = treeLinkEntry(target)
		default:
			return fmt.Errorf("entry %q has unsupported mode %s", name, info.Mode())
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !markerSeen {
		return nil, errors.New("required .stfolder directory is missing")
	}
	return entries, nil
}

func treeEntryDifference(want, got treeEntry) string {
	if want.kind != got.kind {
		return fmt.Sprintf("kind = %s, want %s", treeKindName(got.kind), treeKindName(want.kind))
	}
	if want.mode != got.mode {
		return fmt.Sprintf("mode = %04o, want %04o", got.mode, want.mode)
	}
	switch want.kind {
	case treeRegular:
		if !bytes.Equal(want.data, got.data) {
			return fmt.Sprintf("contents differ (got %d bytes, want %d)", len(got.data), len(want.data))
		}
	case treeSymlink:
		if want.target != got.target {
			return fmt.Sprintf("target = %q, want %q", got.target, want.target)
		}
	}
	return ""
}

func treeKindName(kind treeKind) string {
	switch kind {
	case treeRegular:
		return "regular file"
	case treeDirectory:
		return "directory"
	case treeSymlink:
		return "symlink"
	default:
		return fmt.Sprintf("unknown kind %d", kind)
	}
}

func treeRequireTree(t *testing.T, root string, want treeModel, ignored ...string) {
	t.Helper()
	got, err := treeSnapshot(root, treeIgnoreSet(ignored))
	if err != nil {
		t.Fatalf("snapshot expected tree %s: %v", root, err)
	}
	gotNames := make([]string, 0, len(got))
	for name := range got {
		gotNames = append(gotNames, name)
	}
	wantNames := make([]string, 0, len(want))
	for name := range want {
		wantNames = append(wantNames, name)
	}
	sort.Strings(gotNames)
	sort.Strings(wantNames)
	if strings.Join(gotNames, "\x00") != strings.Join(wantNames, "\x00") {
		t.Fatalf("entries in %s = %q, want %q", root, gotNames, wantNames)
	}
	for _, name := range wantNames {
		if difference := treeEntryDifference(want[name], got[name]); difference != "" {
			t.Fatalf("%s in %s: %s", name, root, difference)
		}
	}
}

func treeRequireFile(t *testing.T, root, name string, want []byte, mode os.FileMode) {
	t.Helper()
	path := treePath(root, name)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat tree file %s in %s: %v", name, root, err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("%s in %s has mode %s, want regular file", name, root, info.Mode())
	}
	if info.Mode().Perm() != mode {
		t.Fatalf("%s in %s has mode %04o, want %04o", name, root, info.Mode().Perm(), mode)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read tree file %s in %s: %v", name, root, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s in %s differs: got %d bytes, want %d independent expected bytes", name, root, len(got), len(want))
	}
}

func treeRequireDir(t *testing.T, root, name string, mode os.FileMode) {
	t.Helper()
	info, err := os.Lstat(treePath(root, name))
	if err != nil {
		t.Fatalf("lstat tree directory %s in %s: %v", name, root, err)
	}
	if !info.IsDir() {
		t.Fatalf("%s in %s has mode %s, want directory", name, root, info.Mode())
	}
	if info.Mode().Perm() != mode {
		t.Fatalf("%s in %s has mode %04o, want %04o", name, root, info.Mode().Perm(), mode)
	}
}

func treeRequireDirNames(t *testing.T, root, name string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(treePath(root, name))
	if err != nil {
		t.Fatalf("read tree directory %s in %s: %v", name, root, err)
	}
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !sandboxTemporaryName(entry.Name()) {
			got = append(got, entry.Name())
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("entries in %s/%s = %q, want private entries %q", root, name, got, want)
	}
}

func treeRequireLink(t *testing.T, root, name, target string) {
	t.Helper()
	path := treePath(root, name)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat tree symlink %s in %s: %v", name, root, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s in %s has mode %s, want symlink", name, root, info.Mode())
	}
	got, err := os.Readlink(path)
	if err != nil {
		t.Fatalf("read tree symlink %s in %s: %v", name, root, err)
	}
	if got != target {
		t.Fatalf("%s in %s targets %q, want %q", name, root, got, target)
	}
}

func treeRequireConflict(t *testing.T, root, name string, winner, loser []byte) string {
	t.Helper()
	treeRequireFile(t, root, name, winner, 0o644)
	parent := filepath.Dir(name)
	base := filepath.Base(name)
	extension := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, extension) + ".sync-conflict-"
	entries, err := os.ReadDir(treePath(root, parent))
	if err != nil {
		t.Fatalf("read nested conflict parent %s in %s: %v", parent, root, err)
	}
	var conflicts []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) && strings.HasSuffix(entry.Name(), extension) {
			conflicts = append(conflicts, entry.Name())
		}
	}
	if len(conflicts) != 1 {
		t.Fatalf("conflict copies for %s in %s = %q, want exactly one in its parent", name, root, conflicts)
	}
	conflict := filepath.ToSlash(filepath.Join(parent, conflicts[0]))
	treeRequireFile(t, root, conflict, loser, 0o644)
	return conflict
}
