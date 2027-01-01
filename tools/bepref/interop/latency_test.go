//go:build linux

package interop

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

const (
	latencyFullBlocks, latencySeed = 32, 211
	latencyDelay                   = 40 * time.Millisecond
	latencyTimeout                 = 30 * time.Second
)

type latencyChunk struct {
	data    []byte
	release time.Time
}

// TestPullLatency measures one-file pull latency from stock Syncthing through
// a transparent loopback proxy delaying stock-to-client bytes by 40ms. A direct
// warmup pull absorbs stock's first scan before the measured proxy pull.
func TestPullLatency(t *testing.T) {
	if os.Getenv("SYNCOMATIC_LATENCY") != "1" {
		t.Skip("SYNCOMATIC_LATENCY=1 is required for the delayed pull latency measurement")
	}
	binaryPath := pullBinary(t)
	clientCert, clientKey, clientID := identity(t)
	serverCert, _, serverID := identity(t)
	shareDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(shareDir, ".stfolder"), 0o755); err != nil {
		t.Fatalf("create folder marker: %v", err)
	}
	fileSize := latencyFullBlocks*stockBlockSize + stockTailSize
	want := syncTestBytes(fileSize, latencySeed)
	if err := os.WriteFile(filepath.Join(shareDir, stockFileName), want, 0o644); err != nil {
		t.Fatalf("write source payload: %v", err)
	}
	stockPort := stockFreePort(t)
	home := filepath.Dir(serverCert)
	stockWriteConfig(t, home, shareDir, serverID, clientID, stockPort)
	proxyPort, proxyDone := startLatencyProxy(t, net.JoinHostPort("127.0.0.1", stockPort))
	daemon := stockStartDaemon(t, home, stockPort)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("stock Syncthing log:\n%s", daemon.logs())
		}
	})
	_ = stockPull(t, binaryPath, clientCert, clientKey, serverID, stockPort, t.TempDir(), true)
	outputDir := t.TempDir()
	started := time.Now()
	stderr := stockPull(t, binaryPath, clientCert, clientKey, serverID, proxyPort, outputDir, true)
	elapsed := time.Since(started)
	if stderr != "" {
		t.Logf("syncomatic-pull stderr: %s", stderr)
	}
	stockVerifyResult(t, outputDir, want)
	daemon.assertRunning(t)
	var proxyErr error
	select {
	case proxyErr = <-proxyDone:
		if latencyPeerClose(proxyErr) {
			proxyErr = nil
		}
	case <-time.After(latencyTimeout):
		proxyErr = errors.New("latency proxy did not finish")
	}
	t.Logf("pull latency workload: file=%s bytes=%d blocks=%d blockSize=%d tail=%d seed=%d", stockFileName, fileSize, latencyFullBlocks+1, stockBlockSize, stockTailSize, latencySeed)
	t.Logf("pull latency: elapsed=%s delay=%s direction=stock-to-client", elapsed.Round(time.Millisecond), latencyDelay)
	if proxyErr != nil {
		t.Fatalf("latency proxy: %v", proxyErr)
	}
}

func startLatencyProxy(t *testing.T, target string) (string, <-chan error) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen latency proxy: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			client, err := listener.AcceptTCP()
			if err != nil {
				return nil // cleanup closed the listener before a pull connected
			}
			defer client.Close()
			raw, err := net.DialTimeout("tcp4", target, latencyTimeout)
			if err != nil {
				return err
			}
			server := raw.(*net.TCPConn)
			defer server.Close()
			deadline := time.Now().Add(latencyTimeout)
			_ = client.SetDeadline(deadline)
			_ = server.SetDeadline(deadline)
			return latencyServe(client, server)
		}()
	}()
	return strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), done
}

func latencyServe(client, server *net.TCPConn) error {
	results := make(chan error, 2)
	go func() { results <- latencyCopyDirect(server, client) }()
	go func() { results <- latencyCopyDelayed(client, server) }()
	first := <-results
	if first == nil {
		return <-results
	}
	_ = client.Close()
	_ = server.Close()
	<-results
	return first
}

func latencyCopyDirect(dst, src *net.TCPConn) error {
	if _, err := io.Copy(dst, src); err != nil && !latencyPeerClose(err) {
		return err
	}
	if err := dst.CloseWrite(); err != nil && !latencyPeerClose(err) {
		return err
	}
	return nil
}

func latencyCopyDelayed(dst, src *net.TCPConn) error {
	chunks := make(chan latencyChunk, 32) // bounded queue, at most 1 MiB in flight
	writeDone := make(chan error, 1)
	go func() {
		for chunk := range chunks {
			if wait := time.Until(chunk.release); wait > 0 {
				time.Sleep(wait)
			}
			if _, err := dst.Write(chunk.data); err != nil {
				_ = src.Close()
				writeDone <- err
				return
			}
		}
		writeDone <- dst.CloseWrite()
	}()
	buffer := make([]byte, 32*1024)
	for {
		n, err := src.Read(buffer)
		if n > 0 {
			chunk := latencyChunk{append([]byte(nil), buffer[:n]...), time.Now().Add(latencyDelay)}
			select {
			case chunks <- chunk:
			case writeErr := <-writeDone:
				return writeErr
			}
		}
		if err == nil {
			continue
		}
		close(chunks)
		if latencyPeerClose(err) {
			return <-writeDone
		}
		_ = dst.Close()
		return errors.Join(err, <-writeDone)
	}
}

func latencyPeerClose(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ENOTCONN)
}
