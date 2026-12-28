package main

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bep "github.com/syncthing/syncthing/internal/gen/bep"
	"google.golang.org/protobuf/proto"
)

func fixtureByName(t *testing.T, name string) fixture {
	t.Helper()
	for _, f := range canonicalFixtures() {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("fixture %q not found", name)
	return fixture{}
}

func TestCanonicalFixturesDeterministic(t *testing.T) {
	first := canonicalFixtures()
	second := canonicalFixtures()
	if len(first) != 10 {
		t.Fatalf("got %d fixtures, want 10", len(first))
	}

	wantFiles := map[string]bool{
		"hello.hex": true, "header.hex": true, "clusterconfig.hex": true,
		"index.hex": true, "indexupdate.hex": true, "request.hex": true,
		"response.hex": true, "downloadprogress.hex": true, "ping.hex": true,
		"close.hex": true,
	}
	seen := make(map[string]bool, len(first))
	for i, f := range first {
		if got := f.Message.ProtoReflect().Descriptor().Name(); string(got) != f.Name {
			t.Errorf("fixture %d: name %q, descriptor %q", i, f.Name, got)
		}
		file := f.file()
		if !wantFiles[file] {
			t.Errorf("unexpected fixture file %q", file)
		}
		seen[file] = true
		if !strings.HasSuffix(file, ".hex") || file != strings.ToLower(file) {
			t.Errorf("fixture filename %q is not lowercase .hex", file)
		}

		a, err := encodeFixture(f)
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		b, err := encodeFixture(second[i])
		if err != nil {
			t.Fatalf("%s (second run): %v", f.Name, err)
		}
		if a != b {
			t.Errorf("%s: non-deterministic encoding", f.Name)
		}
		for _, c := range a {
			if !strings.ContainsRune("0123456789abcdef", c) {
				t.Errorf("%s: hex contains non-lowercase/whitespace rune %q", f.Name, c)
				break
			}
		}

		raw, err := hex.DecodeString(a)
		if err != nil {
			t.Fatalf("%s: invalid generated hex: %v", f.Name, err)
		}
		msg := f.Message.ProtoReflect().Type().New().Interface()
		if err := proto.Unmarshal(raw, msg); err != nil {
			t.Fatalf("%s: decode generated payload: %v", f.Name, err)
		}
		if !proto.Equal(msg, f.Message) {
			t.Errorf("%s: generated payload does not round-trip semantically", f.Name)
		}
	}
	for file := range wantFiles {
		if !seen[file] {
			t.Errorf("missing fixture file %q", file)
		}
	}

	if got, _ := encodeFixture(fixtureByName(t, "Header")); got != "08021001" {
		t.Errorf("header fixture = %q, want %q", got, "08021001")
	}
	if got, _ := encodeFixture(fixtureByName(t, "Ping")); got != "" {
		t.Errorf("ping fixture = %q, want empty", got)
	}
}

func TestFixtureCoverage(t *testing.T) {
	hello := fixtureByName(t, "Hello").Message.(*bep.Hello)
	if hello.DeviceName == "" || hello.ClientName == "" || hello.ClientVersion == "" ||
		hello.NumConnections == 0 || hello.Timestamp == 0 {
		t.Errorf("Hello has default fields: %+v", hello)
	}

	header := fixtureByName(t, "Header").Message.(*bep.Header)
	if header.Type == bep.MessageType_MESSAGE_TYPE_CLUSTER_CONFIG ||
		header.Compression != bep.MessageCompression_MESSAGE_COMPRESSION_LZ4 {
		t.Errorf("Header = %+v, want non-default type and LZ4", header)
	}

	cc := fixtureByName(t, "ClusterConfig").Message.(*bep.ClusterConfig)
	if !cc.Secondary || len(cc.Folders) < 2 {
		t.Fatalf("ClusterConfig lacks secondary/folders: %+v", cc)
	}
	var paused, introducer, indexID, skipRemovals, token, compressionNever, compressionAlways bool
	for _, folder := range cc.Folders {
		if folder.Id == "" || folder.Label == "" || len(folder.Devices) == 0 {
			t.Errorf("Folder lacks nested fields: %+v", folder)
		}
		if folder.StopReason == bep.FolderStopReason_FOLDER_STOP_REASON_PAUSED {
			paused = true
		}
		for _, d := range folder.Devices {
			if len(d.Id) != 32 {
				t.Errorf("Device %q id length = %d, want 32", d.Name, len(d.Id))
			}
			if d.Name == "" || len(d.Addresses) == 0 || d.CertName == "" || d.MaxSequence == 0 {
				t.Errorf("Device %q lacks fields: %+v", d.Name, d)
			}
			if d.Introducer {
				introducer = true
			}
			if d.IndexId != 0 {
				indexID = true
			}
			if d.SkipIntroductionRemovals {
				skipRemovals = true
			}
			if len(d.EncryptionPasswordToken) > 0 {
				token = true
			}
			switch d.Compression {
			case bep.Compression_COMPRESSION_NEVER:
				compressionNever = true
			case bep.Compression_COMPRESSION_ALWAYS:
				compressionAlways = true
			}
		}
	}
	if !(paused && introducer && indexID && skipRemovals && token && compressionNever && compressionAlways) {
		t.Errorf("ClusterConfig missing v2.2 extras or enum coverage: paused=%v introducer=%v index_id=%v skip=%v token=%v never=%v always=%v",
			paused, introducer, indexID, skipRemovals, token, compressionNever, compressionAlways)
	}

	index := fixtureByName(t, "Index").Message.(*bep.Index)
	if index.Folder == "" || index.LastSequence == 0 || len(index.Files) < 3 {
		t.Fatalf("Index lacks fields: %+v", index)
	}
	var sawDir, sawSymlink, sawFullPlatform bool
	var lastBlockHash []byte
	for _, fi := range index.Files {
		switch fi.Type {
		case bep.FileInfoType_FILE_INFO_TYPE_DIRECTORY:
			sawDir = true
		case bep.FileInfoType_FILE_INFO_TYPE_SYMLINK:
			sawSymlink = fi.SymlinkTarget != nil && len(fi.SymlinkTarget) > 0
		case bep.FileInfoType_FILE_INFO_TYPE_FILE:
			if fi.Size == 0 || len(fi.Blocks) < 2 || fi.BlocksHash == nil ||
				fi.Permissions == 0 || fi.ModifiedNs == 0 || fi.BlockSize == 0 ||
				fi.Version == nil || len(fi.Version.Counters) < 2 || fi.Platform == nil {
				t.Errorf("regular file lacks nested fields: %+v", fi)
			}
			p := fi.Platform
			sawFullPlatform = p.Unix != nil && p.Windows != nil && p.Linux != nil &&
				p.Darwin != nil && p.Freebsd != nil && p.Netbsd != nil &&
				p.Unix.OwnerName != "" && p.Unix.GroupName != "" && p.Unix.Uid != 0 &&
				p.Windows.OwnerName != "" && p.Windows.OwnerIsGroup &&
				len(p.Linux.Xattrs) > 0 && len(p.Darwin.Xattrs) > 0 &&
				len(p.Freebsd.Xattrs) > 0 && len(p.Netbsd.Xattrs) > 0
			lastBlockHash = fi.Blocks[len(fi.Blocks)-1].Hash
		}
	}
	if !(sawDir && sawSymlink && sawFullPlatform) {
		t.Errorf("Index coverage: dir=%v symlink=%v fullPlatform=%v", sawDir, sawSymlink, sawFullPlatform)
	}

	update := fixtureByName(t, "IndexUpdate").Message.(*bep.IndexUpdate)
	if update.Folder == "" || update.PrevSequence == 0 || update.LastSequence <= update.PrevSequence {
		t.Fatalf("IndexUpdate sequences/folder invalid: %+v", update)
	}
	var sawPreviousHash, sawEncrypted, sawDeleted, sawEncryptedBlocks bool
	for _, fi := range update.Files {
		if len(fi.PreviousBlocksHash) == 32 {
			sawPreviousHash = true
		}
		if len(fi.Encrypted) > 0 {
			sawEncrypted = true
		}
		if fi.Deleted && fi.Invalid && fi.NoPermissions {
			sawDeleted = true
		}
		if len(fi.Encrypted) > 0 {
			if len(fi.Blocks) == 0 {
				t.Errorf("encrypted file %q has no blocks", fi.Name)
			}
			sawEncryptedBlocks = true
			for _, b := range fi.Blocks {
				if len(b.Hash) != 48 {
					t.Errorf("encrypted block hash length = %d, want 48", len(b.Hash))
				}
			}
		}
	}
	if !(sawPreviousHash && sawEncrypted && sawDeleted && sawEncryptedBlocks) {
		t.Errorf("IndexUpdate coverage: previous_hash=%v encrypted=%v deleted=%v encrypted_blocks=%v",
			sawPreviousHash, sawEncrypted, sawDeleted, sawEncryptedBlocks)
	}

	req := fixtureByName(t, "Request").Message.(*bep.Request)
	if req.Id == 0 || req.Folder == "" || req.Name == "" || req.Offset == 0 ||
		req.Size == 0 || len(req.Hash) != 32 || !req.FromTemporary || req.BlockNo == 0 {
		t.Errorf("Request lacks v2.2 extras or fields: %+v", req)
	}
	if !bytes.Equal(req.Hash, lastBlockHash) {
		t.Errorf("Request hash does not match Index final block hash")
	}

	resp := fixtureByName(t, "Response").Message.(*bep.Response)
	if resp.Id == 0 || len(resp.Data) == 0 || resp.Code == bep.ErrorCode_ERROR_CODE_NO_ERROR {
		t.Errorf("Response lacks non-default fields: %+v", resp)
	}

	dp := fixtureByName(t, "DownloadProgress").Message.(*bep.DownloadProgress)
	if dp.Folder == "" || len(dp.Updates) < 2 {
		t.Fatalf("DownloadProgress lacks updates: %+v", dp)
	}
	var appendUpdate, forgetUpdate bool
	for _, u := range dp.Updates {
		if u.Name == "" || u.Version == nil || len(u.Version.Counters) == 0 {
			t.Errorf("DownloadProgress update lacks nested fields: %+v", u)
		}
		switch u.UpdateType {
		case bep.FileDownloadProgressUpdateType_FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_APPEND:
			appendUpdate = u.BlockSize > 0 && len(u.BlockIndexes) > 0
		case bep.FileDownloadProgressUpdateType_FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_FORGET:
			forgetUpdate = true
		}
	}
	if !appendUpdate || !forgetUpdate {
		t.Errorf("DownloadProgress updates: append=%v forget=%v", appendUpdate, forgetUpdate)
	}

	closeMsg := fixtureByName(t, "Close").Message.(*bep.Close)
	if closeMsg.Reason == "" {
		t.Error("Close reason is empty")
	}
}

func TestWriteCheckAndVerify(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := writeFixtures(dir, &out); err != nil {
		t.Fatalf("writeFixtures: %v", err)
	}
	out.Reset()
	if err := checkFixtures(dir, &out); err != nil {
		t.Fatalf("checkFixtures: %v", err)
	}
	if !strings.Contains(out.String(), "10 files") {
		t.Errorf("check output = %q", out.String())
	}
	out.Reset()
	if err := verifyFixtures(dir, &out); err != nil {
		t.Fatalf("verifyFixtures: %v", err)
	}
	if !strings.Contains(out.String(), "verified 10") {
		t.Errorf("verify output = %q", out.String())
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 10 {
		t.Fatalf("got %d files, want 10", len(entries))
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.HasSuffix(data, []byte("\n")) || (len(data) > 0 && strings.ToLower(string(data)) != string(data)) {
			t.Errorf("%s: not canonical lowercase hex without newline", entry.Name())
		}
		if entry.Name() == "ping.hex" && len(data) != 0 {
			t.Errorf("ping.hex = %q, want empty", data)
		}
		if entry.Name() != "ping.hex" && len(data) == 0 {
			t.Errorf("%s is empty", entry.Name())
		}
	}
}

func TestCheckNegative(t *testing.T) {
	setup := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := writeFixtures(dir, io.Discard); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("stale", func(t *testing.T) {
		dir := setup(t)
		if err := os.WriteFile(filepath.Join(dir, "header.hex"), []byte("0803"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := checkFixtures(dir, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "header.hex") {
			t.Fatalf("checkFixtures error = %v, want stale header.hex", err)
		}
	})

	t.Run("missing", func(t *testing.T) {
		dir := setup(t)
		if err := os.Remove(filepath.Join(dir, "close.hex")); err != nil {
			t.Fatal(err)
		}
		err := checkFixtures(dir, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "close.hex") {
			t.Fatalf("checkFixtures error = %v, want missing close.hex", err)
		}
	})

	t.Run("unexpected", func(t *testing.T) {
		dir := setup(t)
		if err := os.WriteFile(filepath.Join(dir, "old.bin"), []byte{0}, 0o644); err != nil {
			t.Fatal(err)
		}
		err := checkFixtures(dir, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "old.bin") {
			t.Fatalf("checkFixtures error = %v, want unexpected old.bin", err)
		}
	})

	t.Run("uppercase", func(t *testing.T) {
		dir := setup(t)
		data, err := os.ReadFile(filepath.Join(dir, "request.hex"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "request.hex"), []byte(strings.ToUpper(string(data))), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkFixtures(dir, io.Discard); err == nil {
			t.Fatal("checkFixtures accepted uppercase hex")
		}
	})

	t.Run("newline", func(t *testing.T) {
		dir := setup(t)
		data, err := os.ReadFile(filepath.Join(dir, "hello.hex"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "hello.hex"), append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkFixtures(dir, io.Discard); err == nil {
			t.Fatal("checkFixtures accepted trailing newline")
		}
	})

	t.Run("missing directory", func(t *testing.T) {
		if err := checkFixtures(filepath.Join(t.TempDir(), "absent"), io.Discard); err == nil {
			t.Fatal("checkFixtures accepted absent directory")
		}
	})
}

func TestVerifySemanticEquivalence(t *testing.T) {
	dir := t.TempDir()
	if err := writeFixtures(dir, io.Discard); err != nil {
		t.Fatal(err)
	}
	// Same Header message with fields in the opposite wire order. Semantic
	// equivalence accepts this even though the bytes differ.
	if err := os.WriteFile(filepath.Join(dir, "header.hex"), []byte("10010802"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Whitespace is ignored by testingx.hex, so verify accepts it too.
	if err := os.WriteFile(filepath.Join(dir, "close.hex"), []byte("0a0d 7368757474696e6720646f776e\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyFixtures(dir, io.Discard); err != nil {
		t.Fatalf("verifyFixtures rejected semantically equivalent payloads: %v", err)
	}
}

func TestVerifyNegative(t *testing.T) {
	setup := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		if err := writeFixtures(dir, io.Discard); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	cases := []struct {
		name  string
		file  string
		write *string // nil removes the file
	}{
		{name: "missing file", file: "close.hex", write: nil},
		{name: "invalid hex character", file: "header.hex", write: strptr("zz")},
		{name: "odd length hex", file: "header.hex", write: strptr("080")},
		{name: "truncated protobuf", file: "close.hex", write: strptr("0a")},
		{name: "trailing garbage", file: "header.hex", write: strptr("08021001ff")},
		{name: "changed value", file: "header.hex", write: strptr("0803")},
		{name: "unknown field", file: "header.hex", write: strptr("08021001a00601")},
		{name: "empty non-ping", file: "close.hex", write: strptr("")},
		{name: "non-empty ping", file: "ping.hex", write: strptr("0800")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := setup(t)
			path := filepath.Join(dir, tc.file)
			if tc.write == nil {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte(*tc.write), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := verifyFixtures(dir, io.Discard); err == nil {
				t.Fatalf("verifyFixtures accepted %s", tc.name)
			}
		})
	}
}

func TestDecodeHex(t *testing.T) {
	ok := []struct {
		in   string
		want []byte
	}{
		{"", nil},
		{"0a0d", []byte{0x0a, 0x0d}},
		{"0A 0d\n", []byte{0x0a, 0x0d}},
		{"\t0a\r\n", []byte{0x0a}},
	}
	for _, tc := range ok {
		got, err := decodeHex(tc.in)
		if err != nil {
			t.Errorf("decodeHex(%q): %v", tc.in, err)
			continue
		}
		if !bytes.Equal(got, tc.want) {
			t.Errorf("decodeHex(%q) = %x, want %x", tc.in, got, tc.want)
		}
	}
	for _, in := range []string{"0", "zz", "0g"} {
		if _, err := decodeHex(in); err == nil {
			t.Errorf("decodeHex(%q) accepted invalid input", in)
		}
	}
}

func TestRunFlags(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if err := run([]string{"-out", dir}, &stdout, &stderr); err != nil {
		t.Fatalf("run -out: %v", err)
	}
	stdout.Reset()
	if err := run([]string{"-check", "-out", dir}, &stdout, &stderr); err != nil {
		t.Fatalf("run -check: %v", err)
	}
	stdout.Reset()
	if err := run([]string{"-verify", dir}, &stdout, &stderr); err != nil {
		t.Fatalf("run -verify: %v", err)
	}
	if err := run([]string{"-check", "-verify", dir}, io.Discard, io.Discard); err == nil {
		t.Fatal("run accepted -check with -verify")
	}
	if err := run([]string{"unexpected"}, io.Discard, io.Discard); err == nil {
		t.Fatal("run accepted unexpected argument")
	}
	if err := run([]string{"-bogus"}, io.Discard, io.Discard); err == nil {
		t.Fatal("run accepted unknown flag")
	}
}

func TestCommittedFixturesCurrent(t *testing.T) {
	if err := checkFixtures("../../src/bep/testdata", io.Discard); err != nil {
		t.Fatalf("committed fixtures are stale: %v", err)
	}
}

func strptr(s string) *string { return &s }
