package interop

import (
	"fmt"
	"os"
	"testing"
	"time"
)

const (
	scaleStockFiles        = 2001
	scaleClientFiles       = 1001
	scaleFilesPerDirectory = 100
	scaleTrackedPathsMax   = 4096
	scaleDirectoryMode     = 0o755
	scaleFileMode          = 0o644
)

func TestSyncMultiBatch(t *testing.T) {
	// The default smoke crosses the 1000-file boundary without making every
	// interop run pay for the full debug-scale publication.
	stockFiles, clientFiles := 1003, 103
	initialRoundLimit := sandboxRoundLimit
	switch os.Getenv("SYNCOMATIC_SCALE") {
	case "":
	case "1":
		stockFiles, clientFiles = scaleStockFiles, scaleClientFiles
		initialRoundLimit = 5 * time.Minute
	default:
		t.Fatal("SYNCOMATIC_SCALE must be unset or 1")
	}
	trackedPaths := stockFiles + clientFiles + 2 +
		(stockFiles+scaleFilesPerDirectory-1)/scaleFilesPerDirectory +
		(clientFiles+scaleFilesPerDirectory-1)/scaleFilesPerDirectory
	if trackedPaths >= scaleTrackedPathsMax {
		t.Fatalf("scale fixture tracks %d paths, want fewer than %d", trackedPaths, scaleTrackedPathsMax)
	}
	t.Logf("multi-batch fixture has %d stock files, %d client files, %d tracked paths",
		stockFiles, clientFiles, trackedPaths)

	s := newTreeSandbox(t)
	want := make(treeModel, trackedPaths)
	scaleCreateFiles(t, s.remote, "stock", stockFiles, want)
	scaleCreateFiles(t, s.local, "client", clientFiles, want)

	round := func(label string, limit time.Duration) stats {
		t.Helper()
		started := time.Now()
		result := s.roundWithLimit(t, limit)
		t.Logf("%s round took %s: requested=%d reused=%d served=%d",
			label, time.Since(started).Round(time.Millisecond), result.requested, result.reused, result.served)
		return result
	}
	requireTrees := func(label string) {
		t.Helper()
		for _, root := range []string{s.local, s.remote} {
			treeRequireTree(t, root, want)
		}
		t.Logf("%s exact tree check passed independently on both roots (%d live paths)", label, len(want))
	}

	round("initial multi-batch", initialRoundLimit)
	requireTrees("initial multi-batch")

	// Edit and delete sparsely on opposite sides while both peers are stopped.
	// Indices 999 and 1000 cover the 1000-file naming boundary; the first and
	// last names also pin the ends of the complete index.
	edits := []struct {
		root  string
		side  string
		index int
	}{
		{root: s.remote, side: "stock", index: 0},
		{root: s.remote, side: "stock", index: 1000},
		{root: s.remote, side: "stock", index: stockFiles - 2},
		{root: s.local, side: "client", index: clientFiles - 2},
	}
	for _, edit := range edits {
		name := scaleFileName(edit.side, edit.index)
		payload := scalePayload(edit.side, edit.index, 1)
		treeWrite(t, edit.root, name, payload, scaleFileMode)
		want[name] = treeFileEntry(payload, scaleFileMode)
	}
	deletes := []struct {
		root  string
		side  string
		index int
	}{
		{root: s.remote, side: "stock", index: 999},
		{root: s.remote, side: "stock", index: stockFiles - 1},
		{root: s.local, side: "client", index: 0},
		{root: s.local, side: "client", index: clientFiles - 1},
	}
	for _, deletion := range deletes {
		name := scaleFileName(deletion.side, deletion.index)
		syncTestRemove(t, deletion.root, name)
		delete(want, name)
	}

	round("sparse edits and deletes", sandboxRoundLimit)
	requireTrees("sparse edits and deletes")

	// Tombstones survive this restart, and an unchanged round must not fetch or
	// reuse any file data again. Exact tree checks also catch resurrection.
	noOp := round("no-op restart", sandboxRoundLimit)
	if noOp != (stats{}) {
		t.Fatalf("no-op transfer stats = %+v, want no requested, reused, or served bytes", noOp)
	}
	requireTrees("no-op restart")
}

func scaleCreateFiles(t *testing.T, root, side string, count int, want treeModel) {
	t.Helper()
	treeMkdir(t, root, side, scaleDirectoryMode)
	want[side] = treeDirectoryEntry(scaleDirectoryMode)
	for index := 0; index < count; index++ {
		directory := scaleDirectoryName(side, index)
		if _, exists := want[directory]; !exists {
			treeMkdir(t, root, directory, scaleDirectoryMode)
			want[directory] = treeDirectoryEntry(scaleDirectoryMode)
		}
		name := scaleFileName(side, index)
		payload := scalePayload(side, index, 0)
		treeWrite(t, root, name, payload, scaleFileMode)
		want[name] = treeFileEntry(payload, scaleFileMode)
	}
}

func scaleDirectoryName(side string, index int) string {
	return fmt.Sprintf("%s/%02d", side, index/scaleFilesPerDirectory)
}

func scaleFileName(side string, index int) string {
	return fmt.Sprintf("%s/%04d.txt", scaleDirectoryName(side, index), index)
}

func scalePayload(side string, index, revision int) []byte {
	return []byte(fmt.Sprintf("%s file %04d revision %d\n", side, index, revision))
}
