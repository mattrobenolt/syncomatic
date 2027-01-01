package interop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	bep "github.com/syncthing/syncthing/internal/gen/bep"
	"google.golang.org/protobuf/proto"
)

const (
	negativeFolderID       = "interop"
	negativeFileName       = "payload.bin"
	negativeHelloMagic     = 0x2EA7D90B
	negativeMaxHelloSize   = 32767
	negativeMaxHeaderSize  = 32767
	negativeMaxMessageSize = 1 << 20
	negativeIOTimeout      = 10 * time.Second
	negativeProcessTimeout = 15 * time.Second
)

func TestWrongPeer(t *testing.T) {
	binaryPath := pullBinary(t)
	clientCert, clientKey, _ := identity(t)
	serverCert, serverKey, serverID := identity(t)
	_, _, wrongID := identity(t)
	if wrongID == serverID {
		t.Fatal("fresh server and wrong-peer identities have the same device ID")
	}
	clientDER := negativeCertificateDER(t, clientCert)

	port, peerDone := negativeStartPeer(t, serverCert, serverKey, clientDER,
		func(conn net.Conn) error {
			var oneByte [1]byte
			n, err := conn.Read(oneByte[:])
			if n != 0 {
				return fmt.Errorf("client sent BEP byte %#x after a peer mismatch", oneByte[0])
			}
			if err == nil {
				return errors.New("client read returned neither a byte nor an error")
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return errors.New("client neither sent BEP bytes nor closed after a peer mismatch")
			}
			// EOF, an unexpected EOF, or a TLS alert all prove that the peer
			// closed without sending application data after the mismatch.
			return nil
		})

	outputDir := t.TempDir()
	stderr := negativeRunPull(t, binaryPath, clientCert, clientKey, wrongID, port, outputDir)
	if !strings.Contains(stderr, "PeerMismatch") {
		t.Fatalf("stderr = %q, want PeerMismatch", stderr)
	}
	negativeWaitPeer(t, peerDone)
	negativeRequireEmptyOutput(t, outputDir)
}

func TestCorruptBlock(t *testing.T) {
	binaryPath := pullBinary(t)
	clientCert, clientKey, clientID := identity(t)
	serverCert, serverKey, serverID := identity(t)
	clientDER := negativeCertificateDER(t, clientCert)
	serverDER := negativeCertificateDER(t, serverCert)
	clientHash := sha256.Sum256(clientDER)
	serverHash := sha256.Sum256(serverDER)

	firstBlock := bytes.Repeat([]byte{0x5a}, 128*1024)
	shortTail := []byte("short tail bytes!")
	firstHash := sha256.Sum256(firstBlock)
	tailHash := sha256.Sum256(shortTail)
	blocksHash := sha256.New()
	_, _ = blocksHash.Write(firstHash[:])
	_, _ = blocksHash.Write(tailHash[:])

	clusterConfig := &bep.ClusterConfig{Folders: []*bep.Folder{{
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
	index := &bep.Index{
		Folder:       negativeFolderID,
		LastSequence: 1,
		Files: []*bep.FileInfo{{
			Name:        negativeFileName,
			Size:        int64(len(firstBlock) + len(shortTail)),
			ModifiedS:   1,
			ModifiedBy:  1,
			Sequence:    1,
			Permissions: 0o644,
			BlockSize:   int32(len(firstBlock)),
			Version: &bep.Vector{Counters: []*bep.Counter{{
				Id:    1,
				Value: 1,
			}}},
			BlocksHash: blocksHash.Sum(nil),
			Blocks: []*bep.BlockInfo{
				{Offset: 0, Size: int32(len(firstBlock)), Hash: firstHash[:]},
				{Offset: int64(len(firstBlock)), Size: int32(len(shortTail)), Hash: tailHash[:]},
			},
		}},
	}

	port, peerDone := negativeStartPeer(t, serverCert, serverKey, clientDER,
		func(conn net.Conn) error {
			if err := negativeExchangeHello(conn); err != nil {
				return err
			}
			if err := negativeWriteMessage(conn, bep.MessageType_MESSAGE_TYPE_CLUSTER_CONFIG,
				bep.MessageCompression_MESSAGE_COMPRESSION_LZ4, clusterConfig); err != nil {
				return fmt.Errorf("write ClusterConfig: %w", err)
			}
			if err := negativeWriteMessage(conn, bep.MessageType_MESSAGE_TYPE_INDEX,
				bep.MessageCompression_MESSAGE_COMPRESSION_LZ4, index); err != nil {
				return fmt.Errorf("write Index: %w", err)
			}

			blocks := []struct {
				offset int64
				data   []byte
				hash   []byte
			}{
				{offset: 0, data: firstBlock, hash: firstHash[:]},
				{offset: int64(len(firstBlock)), data: shortTail, hash: tailHash[:]},
			}
			for blockIndex, want := range blocks {
				request, err := negativeReadRequest(conn)
				if err != nil {
					return fmt.Errorf("read request %d: %w", blockIndex, err)
				}
				if request.Folder != negativeFolderID || request.Name != negativeFileName {
					return fmt.Errorf("request %d names %q/%q", blockIndex, request.Folder, request.Name)
				}
				if request.Offset != want.offset || request.Size != int32(len(want.data)) {
					return fmt.Errorf("request %d offset/size = %d/%d, want %d/%d",
						blockIndex, request.Offset, request.Size, want.offset, len(want.data))
				}
				if !bytes.Equal(request.Hash, want.hash) {
					return fmt.Errorf("request %d hash = %x, want %x", blockIndex, request.Hash, want.hash)
				}

				data := want.data
				if blockIndex == 1 {
					data = bytes.Clone(data)
					data[0] ^= 0xff
				}
				response := &bep.Response{Id: request.Id, Data: data}
				if err := negativeWriteMessage(conn, bep.MessageType_MESSAGE_TYPE_RESPONSE,
					bep.MessageCompression_MESSAGE_COMPRESSION_NONE, response); err != nil {
					return fmt.Errorf("write response %d: %w", blockIndex, err)
				}
			}
			return nil
		})

	outputDir := t.TempDir()
	stderr := negativeRunPull(t, binaryPath, clientCert, clientKey, serverID, port, outputDir)
	if !strings.Contains(stderr, "BlockHashMismatch") {
		t.Fatalf("stderr = %q, want BlockHashMismatch", stderr)
	}
	negativeWaitPeer(t, peerDone)
	negativeRequireEmptyOutput(t, outputDir)
}

// negativeStartPeer starts a TLS 1.3 server that requires and pins the fresh
// client certificate. The listener, handshake, connection, and result wait are
// all bounded independently of the client process timeout.
func negativeStartPeer(t *testing.T, certPath, keyPath string, clientDER []byte,
	serve func(net.Conn) error,
) (port string, done <-chan error) {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load server identity: %v", err)
	}
	tcpListener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	if err := tcpListener.SetDeadline(time.Now().Add(negativeIOTimeout)); err != nil {
		tcpListener.Close()
		t.Fatalf("deadline listener: %v", err)
	}
	t.Cleanup(func() { _ = tcpListener.Close() })

	config := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"bep/1.0"},
		Certificates: []tls.Certificate{certificate},
		// The generated identities are self-signed. Requiring any certificate
		// proves key possession; the exact DER pin below authenticates it.
		ClientAuth: tls.RequireAnyClientCert,
	}
	listener := tls.NewListener(tcpListener, config)
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- fmt.Errorf("accept: %w", err)
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(negativeIOTimeout)); err != nil {
			result <- fmt.Errorf("deadline connection: %w", err)
			return
		}
		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			result <- fmt.Errorf("accepted connection has type %T, want *tls.Conn", conn)
			return
		}
		if err := tlsConn.Handshake(); err != nil {
			result <- fmt.Errorf("TLS handshake: %w", err)
			return
		}
		state := tlsConn.ConnectionState()
		if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "bep/1.0" {
			result <- fmt.Errorf("negotiated TLS/ALPN = %x/%q", state.Version, state.NegotiatedProtocol)
			return
		}
		if len(state.PeerCertificates) != 1 || !bytes.Equal(state.PeerCertificates[0].Raw, clientDER) {
			result <- errors.New("server did not receive the pinned client certificate")
			return
		}
		result <- serve(tlsConn)
	}()
	return strconv.Itoa(tcpListener.Addr().(*net.TCPAddr).Port), result
}

func negativeRunPull(t *testing.T, binaryPath, certPath, keyPath, peerID, port, outputDir string) string {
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
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("syncomatic-pull did not exit nonzero: %v; stdout = %q, stderr = %q",
			err, stdout.String(), stderr.String())
	}
	return stderr.String()
}

func negativeWaitPeer(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("fake peer: %v", err)
		}
	case <-time.After(negativeIOTimeout):
		t.Fatal("timed out waiting for fake peer")
	}
}

func negativeRequireEmptyOutput(t *testing.T, outputDir string) {
	t.Helper()
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		t.Fatalf("read output directory: %v", err)
	}
	if len(entries) == 0 {
		return
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	t.Fatalf("failed pull left final or temporary files in %s: %v", filepath.Clean(outputDir), names)
}

func negativeCertificateDER(t *testing.T, certPath string) []byte {
	t.Helper()
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("certificate %s is not PEM", certPath)
	}
	return block.Bytes
}

func negativeExchangeHello(conn net.Conn) error {
	var prefix [6]byte
	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return fmt.Errorf("read Hello prefix: %w", err)
	}
	if magic := binary.BigEndian.Uint32(prefix[:4]); magic != negativeHelloMagic {
		return fmt.Errorf("Hello magic = %#x, want %#x", magic, negativeHelloMagic)
	}
	size := binary.BigEndian.Uint16(prefix[4:])
	if size > negativeMaxHelloSize {
		return fmt.Errorf("Hello size = %d", size)
	}
	payload := make([]byte, int(size))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return fmt.Errorf("read Hello: %w", err)
	}
	var hello bep.Hello
	if err := proto.Unmarshal(payload, &hello); err != nil {
		return fmt.Errorf("decode Hello: %w", err)
	}

	serverHello := &bep.Hello{
		DeviceName:     "negative-test-peer",
		ClientName:     "syncthing",
		ClientVersion:  "v2.2.0",
		NumConnections: 1,
		Timestamp:      1,
	}
	payload, err := proto.Marshal(serverHello)
	if err != nil {
		return fmt.Errorf("encode Hello: %w", err)
	}
	binary.BigEndian.PutUint32(prefix[:4], negativeHelloMagic)
	binary.BigEndian.PutUint16(prefix[4:], uint16(len(payload)))
	if err := negativeWriteAll(conn, prefix[:]); err != nil {
		return fmt.Errorf("write Hello prefix: %w", err)
	}
	if err := negativeWriteAll(conn, payload); err != nil {
		return fmt.Errorf("write Hello: %w", err)
	}
	return nil
}

func negativeReadRequest(conn net.Conn) (*bep.Request, error) {
	for {
		header, payload, err := negativeReadMessage(conn)
		if err != nil {
			return nil, err
		}
		if header.Type != bep.MessageType_MESSAGE_TYPE_REQUEST {
			continue
		}
		if header.Compression != bep.MessageCompression_MESSAGE_COMPRESSION_NONE {
			return nil, fmt.Errorf("Request compression = %s", header.Compression)
		}
		var request bep.Request
		if err := proto.Unmarshal(payload, &request); err != nil {
			return nil, fmt.Errorf("decode Request: %w", err)
		}
		return &request, nil
	}
}

func negativeReadMessage(conn net.Conn) (*bep.Header, []byte, error) {
	var sizeBuffer [4]byte
	if _, err := io.ReadFull(conn, sizeBuffer[:2]); err != nil {
		return nil, nil, fmt.Errorf("read Header length: %w", err)
	}
	headerSize := binary.BigEndian.Uint16(sizeBuffer[:2])
	if headerSize > negativeMaxHeaderSize {
		return nil, nil, fmt.Errorf("Header size = %d", headerSize)
	}
	headerPayload := make([]byte, int(headerSize))
	if _, err := io.ReadFull(conn, headerPayload); err != nil {
		return nil, nil, fmt.Errorf("read Header: %w", err)
	}
	var header bep.Header
	if err := proto.Unmarshal(headerPayload, &header); err != nil {
		return nil, nil, fmt.Errorf("decode Header: %w", err)
	}
	if _, err := io.ReadFull(conn, sizeBuffer[:]); err != nil {
		return nil, nil, fmt.Errorf("read message length: %w", err)
	}
	messageSize := binary.BigEndian.Uint32(sizeBuffer[:])
	if messageSize > negativeMaxMessageSize {
		return nil, nil, fmt.Errorf("message size = %d", messageSize)
	}
	payload := make([]byte, int(messageSize))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, nil, fmt.Errorf("read message: %w", err)
	}
	return &header, payload, nil
}

func negativeWriteMessage(conn net.Conn, messageType bep.MessageType,
	compression bep.MessageCompression, message proto.Message,
) error {
	payload, err := proto.Marshal(message)
	if err != nil {
		return err
	}
	if compression == bep.MessageCompression_MESSAGE_COMPRESSION_LZ4 {
		compressed := make([]byte, 4, 4+len(payload)+len(payload)/255+2)
		binary.BigEndian.PutUint32(compressed, uint32(len(payload)))
		payload = append(compressed, negativeLZ4Literals(payload)...)
	}
	headerPayload, err := proto.Marshal(&bep.Header{Type: messageType, Compression: compression})
	if err != nil {
		return err
	}
	if len(headerPayload) > negativeMaxHeaderSize || len(payload) > negativeMaxMessageSize {
		return errors.New("outgoing test message exceeds bounds")
	}
	frame := make([]byte, 2+len(headerPayload)+4+len(payload))
	binary.BigEndian.PutUint16(frame, uint16(len(headerPayload)))
	copy(frame[2:], headerPayload)
	binary.BigEndian.PutUint32(frame[2+len(headerPayload):], uint32(len(payload)))
	copy(frame[2+len(headerPayload)+4:], payload)
	return negativeWriteAll(conn, frame)
}

// negativeLZ4Literals emits one valid raw LZ4 literal-only sequence. Stock
// prefixes the block with the uncompressed size; no match or offset is needed
// to exercise the receiver's compressed-metadata path.
func negativeLZ4Literals(payload []byte) []byte {
	encoded := make([]byte, 0, len(payload)+len(payload)/255+2)
	literalLength := len(payload)
	if literalLength < 15 {
		encoded = append(encoded, byte(literalLength<<4))
	} else {
		encoded = append(encoded, 0xf0)
		extra := literalLength - 15
		for extra >= 255 {
			encoded = append(encoded, 255)
			extra -= 255
		}
		encoded = append(encoded, byte(extra))
	}
	return append(encoded, payload...)
}

func negativeWriteAll(writer io.Writer, payload []byte) error {
	for len(payload) != 0 {
		n, err := writer.Write(payload)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		payload = payload[n:]
	}
	return nil
}
