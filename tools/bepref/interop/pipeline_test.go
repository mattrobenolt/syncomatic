package interop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	bep "github.com/syncthing/syncthing/internal/gen/bep"
)

const (
	pipelineBlockCount       = 19
	pipelineWindow           = 8
	pipelineBlockSize        = 128 * 1024
	pipelineTailSize         = 37
	pipelineFinalWindowStart = pipelineBlockCount - pipelineWindow
)

func TestPipelinedPull(t *testing.T) {
	binaryPath := pullBinary(t)
	clientCert, clientKey, clientID := identity(t)
	serverCert, serverKey, serverID := identity(t)
	clientDER := negativeCertificateDER(t, clientCert)
	serverDER := negativeCertificateDER(t, serverCert)
	clientHash := sha256.Sum256(clientDER)
	serverHash := sha256.Sum256(serverDER)

	payload, file := pipelineFixture()
	config := pipelineClusterConfig(clientID, serverID, clientHash, serverHash)
	index := &bep.Index{
		Folder:       negativeFolderID,
		LastSequence: 1,
		Files:        []*bep.FileInfo{file},
	}

	port, peerDone := negativeStartPeer(t, serverCert, serverKey, clientDER,
		func(conn net.Conn) error {
			requests := &pipelineRequests{
				conn:    conn,
				file:    file,
				payload: payload,
			}
			if err := pipelineAnnounce(conn, config, index); err != nil {
				return err
			}
			// The client must fill its window before the first response.
			for range pipelineWindow {
				if err := requests.read(); err != nil {
					return fmt.Errorf("initial request: %w", err)
				}
			}
			if err := requests.respond(0); err != nil {
				return err
			}
			// One accepted response must release exactly one sliding refill.
			if err := requests.read(); err != nil {
				return fmt.Errorf("refill after response 0: %w", err)
			}
			for id := int32(1); id < pipelineFinalWindowStart; id++ {
				if err := requests.respond(id); err != nil {
					return err
				}
				if err := requests.read(); err != nil {
					return fmt.Errorf("refill after response %d: %w", id, err)
				}
			}
			// The final window is now outstanding. Return its short tail first,
			// then the remaining blocks in reverse order.
			for id := int32(pipelineBlockCount - 1); id >= pipelineFinalWindowStart; id-- {
				if err := requests.respond(id); err != nil {
					return err
				}
			}
			if requests.issued != pipelineBlockCount {
				return fmt.Errorf("read %d requests, want %d", requests.issued, pipelineBlockCount)
			}
			return nil
		})

	outputDir := t.TempDir()
	stderr := pipelineRunPull(t, binaryPath, clientCert, clientKey, serverID, port, outputDir)
	if stderr != "" {
		t.Logf("syncomatic-pull stderr: %s", stderr)
	}
	negativeWaitPeer(t, peerDone)
	pipelineRequirePublished(t, outputDir, payload)
}

func TestPipelinedPullDuplicateResponseID(t *testing.T) {
	binaryPath := pullBinary(t)
	clientCert, clientKey, clientID := identity(t)
	serverCert, serverKey, serverID := identity(t)
	clientDER := negativeCertificateDER(t, clientCert)
	serverDER := negativeCertificateDER(t, serverCert)
	clientHash := sha256.Sum256(clientDER)
	serverHash := sha256.Sum256(serverDER)

	payload, file := pipelineFixture()
	config := pipelineClusterConfig(clientID, serverID, clientHash, serverHash)
	index := &bep.Index{
		Folder:       negativeFolderID,
		LastSequence: 1,
		Files:        []*bep.FileInfo{file},
	}

	port, peerDone := negativeStartPeer(t, serverCert, serverKey, clientDER,
		func(conn net.Conn) error {
			requests := &pipelineRequests{
				conn:    conn,
				file:    file,
				payload: payload,
			}
			if err := pipelineAnnounce(conn, config, index); err != nil {
				return err
			}
			for range pipelineWindow {
				if err := requests.read(); err != nil {
					return fmt.Errorf("initial request: %w", err)
				}
			}
			if err := requests.respond(0); err != nil {
				return err
			}
			if err := requests.read(); err != nil {
				return fmt.Errorf("refill after response 0: %w", err)
			}
			// Duplicate block 0 while the refilled window of blocks 1..8 is
			// still pending. The pull must fail without publishing anything.
			return requests.respond(0)
		})

	outputDir := t.TempDir()
	stderr := negativeRunPull(t, binaryPath, clientCert, clientKey, serverID, port, outputDir)
	if !strings.Contains(stderr, "ResponseIdMismatch") {
		t.Fatalf("stderr = %q, want ResponseIdMismatch", stderr)
	}
	negativeWaitPeer(t, peerDone)
	negativeRequireEmptyOutput(t, outputDir)
}

type pipelineRequests struct {
	conn    net.Conn
	file    *bep.FileInfo
	payload []byte
	issued  int32
}

func (r *pipelineRequests) read() error {
	request, err := negativeReadRequest(r.conn)
	if err != nil {
		return err
	}
	if request.Folder != negativeFolderID || request.Name != negativeFileName {
		return fmt.Errorf("request names %q/%q", request.Folder, request.Name)
	}
	if r.issued >= int32(len(r.file.Blocks)) {
		return fmt.Errorf("request ID %d after %d blocks", request.Id, len(r.file.Blocks))
	}
	if request.Id != r.issued {
		return fmt.Errorf("request ID = %d, want %d", request.Id, r.issued)
	}
	block := r.file.Blocks[r.issued]
	if request.Offset != block.Offset || request.Size != block.Size {
		return fmt.Errorf("request %d offset/size = %d/%d, want %d/%d",
			request.Id, request.Offset, request.Size, block.Offset, block.Size)
	}
	if !bytes.Equal(request.Hash, block.Hash) {
		return fmt.Errorf("request %d hash = %x, want %x",
			request.Id, request.Hash, block.Hash)
	}
	r.issued++
	return nil
}

func (r *pipelineRequests) respond(id int32) error {
	block := r.file.Blocks[id]
	end := block.Offset + int64(block.Size)
	if err := negativeWriteMessage(r.conn, bep.MessageType_MESSAGE_TYPE_RESPONSE,
		bep.MessageCompression_MESSAGE_COMPRESSION_NONE,
		&bep.Response{Id: id, Data: r.payload[block.Offset:end]}); err != nil {
		return fmt.Errorf("write response %d: %w", id, err)
	}
	return nil
}

func pipelineFixture() ([]byte, *bep.FileInfo) {
	total := (pipelineBlockCount-1)*pipelineBlockSize + pipelineTailSize
	payload := make([]byte, total)
	offset := 0
	for index := 0; index < pipelineBlockCount; index++ {
		size := pipelineBlockSize
		if index == pipelineBlockCount-1 {
			size = pipelineTailSize
		}
		for i := offset; i < offset+size; i++ {
			payload[i] = byte(index + 1)
		}
		offset += size
	}

	blocks := make([]*bep.BlockInfo, pipelineBlockCount)
	blocksHash := sha256.New()
	offset = 0
	for index := range blocks {
		size := pipelineBlockSize
		if index == len(blocks)-1 {
			size = pipelineTailSize
		}
		data := payload[offset : offset+size]
		hash := sha256.Sum256(data)
		blocks[index] = &bep.BlockInfo{
			Offset: int64(offset),
			Size:   int32(size),
			Hash:   hash[:],
		}
		_, _ = blocksHash.Write(hash[:])
		offset += size
	}

	file := &bep.FileInfo{
		Name:        negativeFileName,
		Size:        int64(offset),
		ModifiedS:   1,
		ModifiedBy:  1,
		Sequence:    1,
		Permissions: 0o644,
		BlockSize:   pipelineBlockSize,
		Version: &bep.Vector{Counters: []*bep.Counter{{
			Id:    1,
			Value: 1,
		}}},
		BlocksHash: blocksHash.Sum(nil),
		Blocks:     blocks,
	}
	return payload, file
}

func pipelineClusterConfig(clientID, serverID string, clientHash, serverHash [32]byte) *bep.ClusterConfig {
	return &bep.ClusterConfig{Folders: []*bep.Folder{{
		Id: negativeFolderID,
		Devices: []*bep.Device{
			{
				Id:          serverHash[:],
				Name:        serverID,
				IndexId:     1,
				MaxSequence: 1,
			},
			{
				Id:      clientHash[:],
				Name:    clientID,
				IndexId: 2,
			},
		},
	}}}
}

func pipelineAnnounce(conn net.Conn, config *bep.ClusterConfig, index *bep.Index) error {
	if err := negativeExchangeHello(conn); err != nil {
		return err
	}
	if err := negativeWriteMessage(conn, bep.MessageType_MESSAGE_TYPE_CLUSTER_CONFIG,
		bep.MessageCompression_MESSAGE_COMPRESSION_LZ4, config); err != nil {
		return fmt.Errorf("write ClusterConfig: %w", err)
	}
	if err := negativeWriteMessage(conn, bep.MessageType_MESSAGE_TYPE_INDEX,
		bep.MessageCompression_MESSAGE_COMPRESSION_LZ4, index); err != nil {
		return fmt.Errorf("write Index: %w", err)
	}
	return nil
}

func pipelineRunPull(t *testing.T, binaryPath, certPath, keyPath, peerID, port, outputDir string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), negativeProcessTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, binaryPath,
		certPath, keyPath, peerID, port, negativeFolderID, negativeFileName, outputDir)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatalf("syncomatic-pull exceeded %s; stdout = %q, stderr = %q",
			negativeProcessTimeout, stdout.String(), stderr.String())
	}
	if err != nil {
		t.Fatalf("syncomatic-pull failed: %v; stdout = %q, stderr = %q",
			err, stdout.String(), stderr.String())
	}
	return stderr.String()
}

func pipelineRequirePublished(t *testing.T, outputDir string, want []byte) {
	t.Helper()
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		t.Fatalf("read output directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != negativeFileName {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("output directory contains %v, want only %s", names, negativeFileName)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatalf("stat published file: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("published file mode = %s, want regular", info.Mode())
	}
	data, err := os.ReadFile(filepath.Join(outputDir, negativeFileName))
	if err != nil {
		t.Fatalf("read published file: %v", err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("published bytes differ: got %d bytes, want %d", len(data), len(want))
	}
}
