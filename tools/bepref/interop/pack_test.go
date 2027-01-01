//go:build linux

package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	historyPackName         = "history.pack"
	historyPackMagic        = "SMO1"
	historyPackHeaderSize   = 4 + 4 + sha256.Size + 4
	historyPackDigestOffset = 8
	historyPackCRCOffset    = historyPackDigestOffset + sha256.Size
	historyPackMaxPayload   = 1 << 20
	historyPackMaxRecords   = 32768
	historyPackMaxBytes     = 256 << 20
	historyPackStaleBound   = 4095
	historyPackStreamBuffer = 64 * 1024
	historyPackCorruptLimit = 15 * time.Second
)

var historyPackCRCTable = crc32.MakeTable(crc32.Castagnoli)

type historyPackSummary struct {
	records int
	bytes   int64
}

// requireHistoryPackLayout independently validates STATE_DIR/objects using a
// streaming oracle: exactly one regular history.pack with no loose digest
// files, and every record complete with matching header CRC32C and payload
// SHA-256. The payload is hashed in bounded buffers rather than loaded whole.
func requireHistoryPackLayout(t *testing.T, state string) historyPackSummary {
	t.Helper()
	objects := filepath.Join(state, "objects")
	entries, err := os.ReadDir(objects)
	if err != nil {
		t.Fatalf("read History objects directory %s: %v", objects, err)
	}
	if len(entries) != 1 || entries[0].Name() != historyPackName {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("History objects directory contains %q, want only %s with no loose files", names, historyPackName)
	}
	packPath := filepath.Join(objects, historyPackName)
	info, err := os.Lstat(packPath)
	if err != nil {
		t.Fatalf("lstat History pack %s: %v", packPath, err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("History pack %s has mode %s, want regular file", packPath, info.Mode())
	}
	summary, err := readHistoryPack(packPath)
	if err != nil {
		t.Fatalf("validate History pack %s: %v", packPath, err)
	}
	return summary
}

func readHistoryPack(path string) (historyPackSummary, error) {
	file, err := os.Open(path)
	if err != nil {
		return historyPackSummary{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return historyPackSummary{}, err
	}
	if !info.Mode().IsRegular() {
		return historyPackSummary{}, fmt.Errorf("mode = %s, want regular file", info.Mode())
	}
	if info.Size() > historyPackMaxBytes {
		return historyPackSummary{}, fmt.Errorf("size = %d bytes, want at most %d", info.Size(), historyPackMaxBytes)
	}

	reader := bufio.NewReaderSize(file, historyPackStreamBuffer)
	scratch := make([]byte, historyPackStreamBuffer)
	var header [historyPackHeaderSize]byte
	var summary historyPackSummary
	for {
		read, err := io.ReadFull(reader, header[:])
		if errors.Is(err, io.EOF) && read == 0 {
			if summary.bytes != info.Size() {
				return historyPackSummary{}, fmt.Errorf("consumed %d bytes, file size is %d", summary.bytes, info.Size())
			}
			return summary, nil
		}
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return historyPackSummary{}, fmt.Errorf("record %d: truncated final record with %d of %d header bytes",
				summary.records, read, historyPackHeaderSize)
		}
		if err != nil {
			return historyPackSummary{}, fmt.Errorf("record %d: read header: %w", summary.records, err)
		}
		if string(header[:len(historyPackMagic)]) != historyPackMagic {
			return historyPackSummary{}, fmt.Errorf("record %d: magic = %q, want %q",
				summary.records, header[:len(historyPackMagic)], historyPackMagic)
		}
		payloadLength := binary.LittleEndian.Uint32(header[4:historyPackDigestOffset])
		if payloadLength == 0 || payloadLength > historyPackMaxPayload {
			return historyPackSummary{}, fmt.Errorf("record %d: payload length = %d, want 1..%d",
				summary.records, payloadLength, historyPackMaxPayload)
		}
		digest := header[historyPackDigestOffset:historyPackCRCOffset]
		storedCRC := binary.LittleEndian.Uint32(header[historyPackCRCOffset:historyPackHeaderSize])
		actualCRC := crc32.Checksum(header[:historyPackCRCOffset], historyPackCRCTable)
		if storedCRC != actualCRC {
			return historyPackSummary{}, fmt.Errorf("record %d: header CRC32C = %#08x, want %#08x",
				summary.records, storedCRC, actualCRC)
		}
		summary.records++
		if summary.records > historyPackMaxRecords {
			return historyPackSummary{}, fmt.Errorf("record count exceeds maximum %d", historyPackMaxRecords)
		}
		hash := sha256.New()
		copied, err := io.CopyBuffer(hash, io.LimitReader(reader, int64(payloadLength)), scratch)
		if err != nil {
			return historyPackSummary{}, fmt.Errorf("record %d: read payload: %w", summary.records-1, err)
		}
		if copied != int64(payloadLength) {
			return historyPackSummary{}, fmt.Errorf("record %d: truncated payload with %d of %d bytes",
				summary.records-1, copied, payloadLength)
		}
		summary.bytes += int64(historyPackHeaderSize) + int64(payloadLength)
		if summary.bytes > historyPackMaxBytes {
			return historyPackSummary{}, fmt.Errorf("pack bytes = %d, want at most %d",
				summary.bytes, historyPackMaxBytes)
		}
		var actualDigest [sha256.Size]byte
		sum := hash.Sum(actualDigest[:0])
		if !bytes.Equal(sum, digest) {
			return historyPackSummary{}, fmt.Errorf("record %d: payload SHA-256 = %x, want %x",
				summary.records-1, sum, digest)
		}
	}
}

func historyPackRecord(payload []byte) []byte {
	record := make([]byte, historyPackHeaderSize+len(payload))
	copy(record[:len(historyPackMagic)], historyPackMagic)
	binary.LittleEndian.PutUint32(record[4:historyPackDigestOffset], uint32(len(payload)))
	digest := sha256.Sum256(payload)
	copy(record[historyPackDigestOffset:historyPackCRCOffset], digest[:])
	checksum := crc32.Checksum(record[:historyPackCRCOffset], historyPackCRCTable)
	binary.LittleEndian.PutUint32(record[historyPackCRCOffset:historyPackHeaderSize], checksum)
	copy(record[historyPackHeaderSize:], payload)
	return record
}

func TestHistoryPackOracleLayout(t *testing.T) {
	state := t.TempDir()
	if err := os.Mkdir(filepath.Join(state, "objects"), 0o755); err != nil {
		t.Fatalf("create objects directory: %v", err)
	}
	pack := append(historyPackRecord([]byte("first record")), historyPackRecord([]byte("second record"))...)
	path := filepath.Join(state, "objects", historyPackName)
	if err := os.WriteFile(path, pack, 0o644); err != nil {
		t.Fatalf("write fixture pack: %v", err)
	}
	summary := requireHistoryPackLayout(t, state)
	if summary.records != 2 || summary.bytes != int64(len(pack)) {
		t.Fatalf("summary = %+v, want 2 records and %d bytes", summary, len(pack))
	}

	base := historyPackRecord([]byte("corruptible payload"))
	for _, test := range []struct {
		name string
		pack []byte
	}{
		{name: "payload", pack: func() []byte {
			corrupt := bytes.Clone(base)
			corrupt[historyPackHeaderSize] ^= 0xff
			return corrupt
		}()},
		{name: "header CRC", pack: func() []byte {
			corrupt := bytes.Clone(base)
			corrupt[historyPackCRCOffset] ^= 0xff
			return corrupt
		}()},
		{name: "truncated payload", pack: base[:len(base)-1]},
		{name: "trailing byte", pack: append(bytes.Clone(base), 0)},
	} {
		corruptPath := filepath.Join(state, test.name+".pack")
		if err := os.WriteFile(corruptPath, test.pack, 0o644); err != nil {
			t.Fatalf("write %s corrupt pack: %v", test.name, err)
		}
		if _, err := readHistoryPack(corruptPath); err == nil {
			t.Fatalf("readHistoryPack accepted %s corruption", test.name)
		}
	}
}

func TestWatchOfflineHistoryPack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), watchOfflineHistoryLimit)
	defer cancel()

	h := newWatchHarness(t)
	s := h.sandbox
	const (
		first  = "offline-pack-first.txt"
		second = "offline-pack-second.txt"
	)
	firstPayload := []byte("offline pack first payload\n")
	secondPayload := syncTestBytes(2*syncTestBlockSize+29, 173)
	want := treeModel{
		first:  treeFileEntry(firstPayload, 0o644),
		second: treeFileEntry(secondPayload, 0o644),
	}

	h.startClient(ctx, t)
	sequence, cursor := watchOfflineWaitSequence(ctx, t, h, 0, 0)
	h.withEditLock(ctx, t, func() {
		treeWrite(t, s.local, first, firstPayload, 0o644)
		treeWrite(t, s.local, second, secondPayload, 0o644)
	})
	// One offline pass observes both creates and persists two local rows.
	_, _ = watchOfflineWaitSequence(ctx, t, h, cursor, sequence+2)
	h.stopClient(t)
	treeRequireTree(t, s.local, want)

	summary := requireHistoryPackLayout(t, s.state)
	if summary.records != len(want) {
		t.Fatalf("History pack holds %d records, want %d persisted local rows", summary.records, len(want))
	}

	packPath := filepath.Join(s.state, "objects", historyPackName)
	historyPackCorruptFirstPayload(t, packPath)

	// Restarting the offline client must reject the complete corrupt record.
	// The failed open must not scan, rewrite, or otherwise touch the share.
	h.startClient(ctx, t)
	failureCtx, cancelFailure := context.WithTimeout(ctx, historyPackCorruptLimit)
	defer cancelFailure()
	select {
	case <-h.client.done:
	case <-failureCtx.Done():
		t.Fatalf("offline watch client did not reject corrupted %s within %s: %v",
			historyPackName, historyPackCorruptLimit, context.Cause(failureCtx))
	}
	h.client.mu.Lock()
	waitErr := h.client.waitErr
	h.client.mu.Unlock()
	if waitErr == nil {
		t.Fatal("offline watch client exited successfully with a corrupted History pack, want nonzero rejection")
	}
	stderr, err := os.ReadFile(s.clientLogPath)
	if err != nil {
		t.Fatalf("read corrupt-pack client stderr: %v", err)
	}
	diagnostic := string(stderr)
	if !strings.Contains(diagnostic, "syncomatic-pull: ") {
		t.Fatalf("corrupt History pack stderr = %q, want syncomatic-pull error diagnostic", diagnostic)
	}
	if strings.Contains(diagnostic, "watch offline sequence=") {
		t.Fatalf("corrupt History pack reached an offline pass instead of failing on open: %q", diagnostic)
	}
	h.stopClient(t)
	treeRequireTree(t, s.local, want)
}

func historyPackCorruptFirstPayload(t *testing.T, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open History pack for corruption test: %v", err)
	}
	defer file.Close()
	var header [historyPackHeaderSize]byte
	if _, err := io.ReadFull(file, header[:]); err != nil {
		t.Fatalf("read first History pack header: %v", err)
	}
	if string(header[:len(historyPackMagic)]) != historyPackMagic {
		t.Fatalf("first History pack magic = %q, want %q", header[:len(historyPackMagic)], historyPackMagic)
	}
	payloadLength := binary.LittleEndian.Uint32(header[4:historyPackDigestOffset])
	if payloadLength == 0 || payloadLength > historyPackMaxPayload {
		t.Fatalf("first History pack payload length = %d, want 1..%d", payloadLength, historyPackMaxPayload)
	}
	var payloadByte [1]byte
	if _, err := file.ReadAt(payloadByte[:], int64(historyPackHeaderSize)); err != nil {
		t.Fatalf("read first History pack payload byte: %v", err)
	}
	payloadByte[0] ^= 0x5a
	if _, err := file.WriteAt(payloadByte[:], int64(historyPackHeaderSize)); err != nil {
		t.Fatalf("corrupt first History pack payload byte: %v", err)
	}
	if err := file.Sync(); err != nil {
		t.Fatalf("sync corrupted History pack: %v", err)
	}
}
