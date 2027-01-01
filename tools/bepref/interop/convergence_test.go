package interop

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

const syncTestBlockSize = 128 * 1024

func TestSyncCreatesBothDirections(t *testing.T) {
	s := newSandbox(t)
	localPayload := syncTestBytes(syncTestBlockSize+19, 3)
	remotePayload := syncTestBytes(2*syncTestBlockSize+41, 7)
	syncTestWrite(t, s.local, "local.bin", localPayload)
	syncTestWrite(t, s.local, "empty.txt", []byte{})
	syncTestWrite(t, s.remote, "remote.bin", remotePayload)

	stats := s.round(t)
	want := map[string][]byte{
		"local.bin":  localPayload,
		"empty.txt":  {},
		"remote.bin": remotePayload,
	}
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)
	if stats.requested != uint64(len(remotePayload)) {
		t.Fatalf("requested bytes = %d, want exactly the remote create (%d)", stats.requested, len(remotePayload))
	}
}

func TestSyncOfflineRenameDelete(t *testing.T) {
	s := newSandbox(t)
	want := map[string][]byte{
		"local-rename.txt":  []byte("local rename keeps these exact bytes\n"),
		"remote-rename.txt": []byte("remote rename keeps these exact bytes\n"),
		"local-delete.txt":  []byte("delete this on the local side\n"),
		"remote-delete.txt": []byte("delete this on the remote side\n"),
	}
	for _, name := range []string{"local-rename.txt", "local-delete.txt"} {
		syncTestWrite(t, s.local, name, want[name])
	}
	for _, name := range []string{"remote-rename.txt", "remote-delete.txt"} {
		syncTestWrite(t, s.remote, name, want[name])
	}
	s.round(t)
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)

	syncTestRename(t, s.local, "local-rename.txt", "local-renamed.txt")
	syncTestRename(t, s.remote, "remote-rename.txt", "remote-renamed.txt")
	syncTestRemove(t, s.local, "local-delete.txt")
	syncTestRemove(t, s.remote, "remote-delete.txt")
	want["local-renamed.txt"] = want["local-rename.txt"]
	want["remote-renamed.txt"] = want["remote-rename.txt"]
	delete(want, "local-rename.txt")
	delete(want, "remote-rename.txt")
	delete(want, "local-delete.txt")
	delete(want, "remote-delete.txt")

	s.round(t)
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)

	// A further fresh stock scan and client restart must not resurrect any
	// offline deletion or the source name of either rename.
	s.round(t)
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)
	for _, root := range []string{s.local, s.remote} {
		for _, name := range []string{
			"local-rename.txt", "remote-rename.txt", "local-delete.txt", "remote-delete.txt",
		} {
			syncTestRequireAbsent(t, root, name)
		}
	}
}

func TestSyncConflictPreservesBothCopies(t *testing.T) {
	s := newSandbox(t)
	const (
		localWins  = "local-wins.txt"
		remoteWins = "remote-wins.txt"
	)
	syncTestWrite(t, s.local, localWins, []byte("common local-wins ancestor\n"))
	syncTestWrite(t, s.local, remoteWins, []byte("common remote-wins ancestor\n"))
	s.round(t)

	localNewer := syncTestBytes(syncTestBlockSize+17, 29)
	localOlder := syncTestBytes(syncTestBlockSize+17, 83)
	remoteNewer := syncTestBytes(syncTestBlockSize+17, 107)
	remoteOlder := syncTestBytes(syncTestBlockSize+17, 139)
	syncTestWrite(t, s.local, localWins, localNewer)
	syncTestWrite(t, s.remote, localWins, remoteOlder)
	syncTestWrite(t, s.local, remoteWins, localOlder)
	syncTestWrite(t, s.remote, remoteWins, remoteNewer)
	for _, root := range []string{s.local, s.remote} {
		syncTestMtime(t, root, localWins, 1_700_000_100)
		syncTestMtime(t, root, remoteWins, 1_700_000_100)
	}
	syncTestMtime(t, s.local, localWins, 1_700_000_200)
	syncTestMtime(t, s.remote, remoteWins, 1_700_000_200)
	s.round(t)

	want := make(map[string][]byte)
	syncTestRequireConflict(t, s.local, localWins, localNewer, remoteOlder, want)
	syncTestRequireConflict(t, s.local, remoteWins, remoteNewer, localOlder, want)
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)

	// A fresh round must bind the existing copies rather than choose a new
	// winner or manufacture another generation of conflict names.
	s.round(t)
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)
}

func TestSyncConcurrentEditDelete(t *testing.T) {
	s := newSandbox(t)
	const (
		localEdit  = "edit-local-delete-remote.txt"
		remoteEdit = "edit-remote-delete-local.txt"
	)
	syncTestWrite(t, s.local, localEdit, []byte("ancestor for local edit\n"))
	syncTestWrite(t, s.local, remoteEdit, []byte("ancestor for remote edit\n"))
	s.round(t)

	localLive := syncTestBytes(301, 47)
	remoteLive := syncTestBytes(302, 71)
	syncTestWrite(t, s.local, localEdit, localLive)
	syncTestRemove(t, s.remote, localEdit)
	syncTestRemove(t, s.local, remoteEdit)
	syncTestWrite(t, s.remote, remoteEdit, remoteLive)
	s.round(t)

	// Concurrent live-versus-deleted versions keep the live bytes in either
	// direction; neither tombstone may win or generate a conflict copy.
	want := map[string][]byte{localEdit: localLive, remoteEdit: remoteLive}
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)
	s.round(t)
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)
}

func TestSyncBlockReuse(t *testing.T) {
	s := newSandbox(t)
	const name = "three-blocks.bin"
	before := syncTestBytes(3*syncTestBlockSize, 11)
	syncTestWrite(t, s.remote, name, before)
	s.round(t)
	syncTestRequireTree(t, s.local, map[string][]byte{name: before})

	after := bytes.Clone(before)
	after[syncTestBlockSize+117] ^= 0xff // Change only the middle of three blocks.
	syncTestWrite(t, s.remote, name, after)
	stats := s.round(t)

	syncTestRequireTree(t, s.local, map[string][]byte{name: after})
	syncTestRequireTree(t, s.remote, map[string][]byte{name: after})
	if stats.requested != syncTestBlockSize {
		t.Fatalf("requested bytes = %d, want one changed block (%d)", stats.requested, syncTestBlockSize)
	}
	if stats.reused != 2*syncTestBlockSize {
		t.Fatalf("reused bytes = %d, want two unchanged blocks (%d)", stats.reused, 2*syncTestBlockSize)
	}
}

func TestSyncCrashDuringBlock(t *testing.T) {
	s := newSandbox(t)
	const name = "crash-block.bin"
	before := syncTestBytes(3*syncTestBlockSize+53, 5)
	after := syncTestBytes(3*syncTestBlockSize+53, 97)
	syncTestWrite(t, s.remote, name, before)
	s.round(t)

	syncTestWrite(t, s.remote, name, after)
	s.crash(t, "block")
	// The interrupted temporary write must not have published a partial file.
	syncTestRequireFile(t, s.local, name, before)

	s.round(t)
	syncTestRequireFile(t, s.local, name, after)
	syncTestRequireFile(t, s.remote, name, after)
	syncTestRequireNoConflicts(t, s.local)
	syncTestRequireNoConflicts(t, s.remote)
}

func TestSyncCrashAfterRename(t *testing.T) {
	s := newSandbox(t)
	const name = "crash-rename.bin"
	before := bytes.Repeat([]byte("old "), 1024)
	after := bytes.Repeat([]byte("new "), len(before)/4)
	latest := bytes.Repeat([]byte("v3  "), len(before)/4)
	syncTestWrite(t, s.remote, name, before)
	s.round(t)

	syncTestWrite(t, s.remote, name, after)
	syncTestMtime(t, s.remote, name, 2_000_000_100)
	s.crash(t, "rename")
	// This assertion makes the crash point observable: data was renamed into
	// place, but the corresponding metadata transaction was not committed.
	syncTestRequireFile(t, s.local, name, after)

	// Advance the same remote revision while both processes are stopped. The
	// recovery must commit the renamed revision, not rediscover it as a local
	// concurrent edit; the causal remote descendant then wins without a copy.
	syncTestWrite(t, s.remote, name, latest)
	syncTestMtime(t, s.remote, name, 2_000_000_200)
	s.round(t)
	syncTestRequireFile(t, s.local, name, latest)
	syncTestRequireFile(t, s.remote, name, latest)
	syncTestRequireNoConflicts(t, s.local)
	syncTestRequireNoConflicts(t, s.remote)
}

func TestSyncCrashThenLocalEdit(t *testing.T) {
	t.Run("restore old bytes", func(t *testing.T) {
		s := newSandbox(t)
		const name = "restore-old.bin"
		oldPayload := bytes.Repeat([]byte("old "), 1024)
		remotePayload := bytes.Repeat([]byte("new "), len(oldPayload)/4)
		syncTestWrite(t, s.remote, name, oldPayload)
		s.round(t)

		syncTestWrite(t, s.remote, name, remotePayload)
		s.crash(t, "rename")
		syncTestRequireFile(t, s.local, name, remotePayload)

		// The outstanding intent must not hide a user's subsequent revert to
		// exactly the pre-pull bytes. The revert is a new causal local edit.
		syncTestWrite(t, s.local, name, oldPayload)
		s.round(t)
		want := map[string][]byte{name: oldPayload}
		syncTestRequireTree(t, s.local, want)
		syncTestRequireTree(t, s.remote, want)
	})

	t.Run("recreate after deleted rename", func(t *testing.T) {
		s := newSandbox(t)
		const name = "recreate-old.bin"
		oldPayload := bytes.Repeat([]byte("old "), 1024)
		syncTestWrite(t, s.remote, name, oldPayload)
		s.round(t)

		syncTestRemove(t, s.remote, name)
		s.crash(t, "rename")
		syncTestRequireAbsent(t, s.local, name)
		syncTestRequireFile(t, s.state, "removed", oldPayload)

		// Recreating the previous bytes after the deletion was published is a
		// user edit, not an ambiguous crash rollback or a reason for a conflict.
		syncTestWrite(t, s.local, name, oldPayload)
		s.round(t)
		want := map[string][]byte{name: oldPayload}
		syncTestRequireTree(t, s.local, want)
		syncTestRequireTree(t, s.remote, want)
	})
}

func TestSyncSeededOperations(t *testing.T) {
	s := newSandbox(t)
	seed := int64(0x5eedc0de)
	if text := os.Getenv("SYNCOMATIC_SEED"); text != "" {
		parsed, err := strconv.ParseInt(text, 0, 64)
		if err != nil {
			t.Fatalf("parse SYNCOMATIC_SEED %q: %v", text, err)
		}
		seed = parsed
	}
	t.Logf("random sync seed=%d (%#x)", seed, seed)
	rng := rand.New(rand.NewSource(seed))
	model := make(map[string][]byte)
	nextName := 0

	for round := 0; round < 6; round++ {
		root, side := s.local, "local"
		if round%2 == 1 {
			root, side = s.remote, "remote"
		}
		t.Logf("seed=%d round=%d side=%s", seed, round, side)

		for _, operation := range rng.Perm(4) {
			names := syncTestNames(model)
			if len(names) == 0 {
				operation = 0 // Every non-create operation needs an existing path.
			}
			switch operation {
			case 0: // create
				name := fmt.Sprintf("file-%02d.bin", nextName)
				nextName++
				payload := syncTestRandomBytes(rng)
				syncTestWrite(t, root, name, payload)
				model[name] = payload
			case 1: // update
				name := names[rng.Intn(len(names))]
				payload := syncTestRandomBytes(rng)
				syncTestWrite(t, root, name, payload)
				model[name] = payload
			case 2: // delete
				name := names[rng.Intn(len(names))]
				syncTestRemove(t, root, name)
				delete(model, name)
			case 3: // rename
				oldName := names[rng.Intn(len(names))]
				newName := fmt.Sprintf("file-%02d.bin", nextName)
				nextName++
				syncTestRename(t, root, oldName, newName)
				model[newName] = model[oldName]
				delete(model, oldName)
			}
		}

		s.round(t)
		syncTestRequireTree(t, s.local, model)
		syncTestRequireTree(t, s.remote, model)
	}
}

func syncTestBytes(size int, seed byte) []byte {
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i*31 + i/251 + int(seed))
	}
	return payload
}

func syncTestRandomBytes(rng *rand.Rand) []byte {
	payload := make([]byte, rng.Intn(4097))
	_, _ = rng.Read(payload)
	return payload
}

func syncTestWrite(t *testing.T, root, name string, payload []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), payload, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func syncTestMtime(t *testing.T, root, name string, seconds int64) {
	t.Helper()
	stamp := time.Unix(seconds, 0)
	if err := os.Chtimes(filepath.Join(root, name), stamp, stamp); err != nil {
		t.Fatalf("set mtime on %s: %v", name, err)
	}
}

func syncTestRename(t *testing.T, root, oldName, newName string) {
	t.Helper()
	if err := os.Rename(filepath.Join(root, oldName), filepath.Join(root, newName)); err != nil {
		t.Fatalf("rename %s to %s: %v", oldName, newName, err)
	}
}

func syncTestRemove(t *testing.T, root, name string) {
	t.Helper()
	if err := os.Remove(filepath.Join(root, name)); err != nil {
		t.Fatalf("remove %s: %v", name, err)
	}
}

func syncTestRequireFile(t *testing.T, root, name string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatalf("read %s from %s: %v", name, root, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s in %s differs: got %d bytes, want %d independent expected bytes", name, root, len(got), len(want))
	}
}

func syncTestRequireAbsent(t *testing.T, root, name string) {
	t.Helper()
	_, err := os.Lstat(filepath.Join(root, name))
	if err == nil {
		t.Fatalf("%s was resurrected in %s", name, root)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat %s in %s: %v", name, root, err)
	}
}

func syncTestRequireTree(t *testing.T, root string, want map[string][]byte) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read directory %s: %v", root, err)
	}
	gotNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Name() == ".stfolder" {
			if !entry.IsDir() {
				t.Fatalf(".stfolder in %s is not a directory", root)
			}
			continue
		}
		if !entry.Type().IsRegular() {
			t.Fatalf("unexpected non-regular entry %s in %s", entry.Name(), root)
		}
		gotNames = append(gotNames, entry.Name())
	}
	sort.Strings(gotNames)
	wantNames := syncTestNames(want)
	if strings.Join(gotNames, "\x00") != strings.Join(wantNames, "\x00") {
		t.Fatalf("files in %s = %q, want %q", root, gotNames, wantNames)
	}
	for _, name := range wantNames {
		syncTestRequireFile(t, root, name, want[name])
	}
}

func syncTestRequireConflict(t *testing.T, root, name string, winner, loser []byte, want map[string][]byte) {
	t.Helper()
	syncTestRequireFile(t, root, name, winner)
	extension := filepath.Ext(name)
	prefix := strings.TrimSuffix(name, extension) + ".sync-conflict-"
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read conflict directory %s: %v", root, err)
	}
	var conflicts []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) && strings.HasSuffix(entry.Name(), extension) {
			conflicts = append(conflicts, entry.Name())
		}
	}
	if len(conflicts) != 1 {
		t.Fatalf("conflict copies for %s in %s = %q, want exactly one", name, root, conflicts)
	}
	syncTestRequireFile(t, root, conflicts[0], loser)
	want[name] = winner
	want[conflicts[0]] = loser
}

func syncTestRequireNoConflicts(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read directory %s: %v", root, err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".sync-conflict-") {
			t.Fatalf("unexpected conflict file %s in %s", entry.Name(), root)
		}
	}
}

func syncTestNames(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
