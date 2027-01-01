package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	sandboxPollInterval = 20 * time.Millisecond
	sandboxRoundLimit   = 2 * stockTransferLimit
	sandboxStopLimit    = 5 * time.Second
)

type stats struct {
	requested uint64
	reused    uint64
	served    uint64
}

type sandbox struct {
	local  string
	remote string
	state  string

	binaryPath string
	certPath   string
	keyPath    string
	peerID     string
	clientID   string
	port       string
	home       string
	guiAddress string
	apiKey     string
	httpClient *http.Client

	// compareDirectories is nil for the original flat-file sandbox tests. Tree
	// tests install a recursive comparator without changing those tests' rules.
	compareDirectories func(local, remote string) (string, error)

	operation     int
	daemon        *stockDaemon
	stockCancel   context.CancelFunc
	client        *sandboxClient
	stockLogPath  string
	clientLogPath string
}

type sandboxClient struct {
	command    *exec.Cmd
	done       <-chan error
	listening  <-chan error
	ready      <-chan sandboxReady
	stderrFile *os.File
}

type sandboxReady struct {
	stats stats
	err   error
}

func TestSyncStockDials(t *testing.T) {
	s := newSandbox(t)
	localPayload := []byte("local file accepted over the inbound connection\n")
	stockPayload := []byte("stock file returned over the inbound connection\n")
	syncTestWrite(t, s.local, "local-listen.txt", localPayload)
	syncTestWrite(t, s.remote, "stock-listen.txt", stockPayload)

	s.requireStopped(t)
	s.operation++
	s.startStock(t)
	ctx, cancel := context.WithTimeout(context.Background(), sandboxRoundLimit)
	defer cancel()
	defer s.cleanup(t)

	listenPort := stockFreePort(t)
	client := s.startListeningClient(ctx, t, listenPort)
	s.waitListening(ctx, t, client)
	s.patchStockDeviceAddress(ctx, t, listenPort)
	s.waitReady(ctx, t, client)
	s.waitEqual(ctx, t, client)
	s.waitStockIdle(ctx, t, client)

	want := map[string][]byte{
		"local-listen.txt": localPayload,
		"stock-listen.txt": stockPayload,
	}
	syncTestRequireTree(t, s.local, want)
	syncTestRequireTree(t, s.remote, want)
	s.assertClientRunning(t, client)
	s.daemon.assertRunning(t)
}

// newSandbox creates disjoint disposable shares and identities. The stock
// database and both shares survive across rounds, but no process does.
func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	binaryPath := pullBinary(t)
	clientCert, clientKey, clientID := identity(t)
	serverCert, _, serverID := identity(t)

	local := t.TempDir()
	remote := t.TempDir()
	state := t.TempDir()
	for _, dir := range []string{local, remote} {
		if err := os.Mkdir(filepath.Join(dir, ".stfolder"), 0o755); err != nil {
			t.Fatalf("create sandbox folder marker: %v", err)
		}
	}

	port := stockFreePort(t)
	guiPort := stockFreePort(t)
	for guiPort == port {
		guiPort = stockFreePort(t)
	}
	home := filepath.Dir(serverCert)
	guiAddress := net.JoinHostPort("127.0.0.1", guiPort)
	sandboxWriteConfig(t, home, remote, serverID, clientID, port, guiAddress)

	s := &sandbox{
		local:      local,
		remote:     remote,
		state:      state,
		binaryPath: binaryPath,
		certPath:   clientCert,
		keyPath:    clientKey,
		peerID:     serverID,
		clientID:   clientID,
		port:       port,
		home:       home,
		guiAddress: guiAddress,
		apiKey:     rand.Text(),
		httpClient: &http.Client{
			Timeout: time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	t.Cleanup(func() { s.cleanup(t) })
	return s
}

// sandboxWriteConfig starts from the existing stock configuration and changes
// only the folder mode and disposable REST endpoint used for readiness.
func sandboxWriteConfig(t *testing.T, home, shareDir, serverID, clientID, port, guiAddress string) {
	t.Helper()
	stockWriteConfig(t, home, shareDir, serverID, clientID, port)
	configPath := filepath.Join(home, "config.xml")
	encoded, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read sandbox stock config: %v", err)
	}
	var config stockConfiguration
	if err := xml.Unmarshal(encoded, &config); err != nil {
		t.Fatalf("decode sandbox stock config: %v", err)
	}
	config.Folder.Type = "sendreceive"
	config.Folder.RescanIntervalS = 0
	config.Folder.FSWatcherEnabled = false
	config.GUI.Enabled = true
	config.GUI.Address = guiAddress
	encoded, err = xml.MarshalIndent(config, "", "    ")
	if err != nil {
		t.Fatalf("encode sandbox stock config: %v", err)
	}
	encoded = append([]byte(xml.Header), encoded...)
	encoded = append(encoded, '\n')
	if err := os.WriteFile(configPath, encoded, 0o600); err != nil {
		t.Fatalf("write sandbox stock config: %v", err)
	}
}

// sandboxSetIgnorePerms changes only the disposable stock folder's permission
// policy. Tree tests opt in; the original sandbox remains ignorePerms=true.
func sandboxSetIgnorePerms(t *testing.T, home string, ignore bool) {
	t.Helper()
	configPath := filepath.Join(home, "config.xml")
	encoded, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read sandbox stock config: %v", err)
	}
	var config stockConfiguration
	if err := xml.Unmarshal(encoded, &config); err != nil {
		t.Fatalf("decode sandbox stock config: %v", err)
	}
	config.Folder.IgnorePerms = ignore
	encoded, err = xml.MarshalIndent(config, "", "    ")
	if err != nil {
		t.Fatalf("encode sandbox stock config: %v", err)
	}
	encoded = append([]byte(xml.Header), encoded...)
	encoded = append(encoded, '\n')
	if err := os.WriteFile(configPath, encoded, 0o600); err != nil {
		t.Fatalf("write sandbox stock config: %v", err)
	}
}

func (s *sandbox) round(t *testing.T) stats {
	return s.roundWithSetupLimit(t, nil, sandboxRoundLimit)
}

func (s *sandbox) roundWithLimit(t *testing.T, limit time.Duration) stats {
	return s.roundWithSetupLimit(t, nil, limit)
}

// roundWithSetup starts stock before running setup, then starts the client.
// It is used for REST changes that must be visible before the sync round.
func (s *sandbox) roundWithSetup(t *testing.T, setup func(context.Context, *testing.T)) stats {
	return s.roundWithSetupLimit(t, setup, sandboxRoundLimit)
}

func (s *sandbox) roundWithSetupLimit(
	t *testing.T,
	setup func(context.Context, *testing.T),
	limit time.Duration,
) stats {
	t.Helper()
	s.requireStopped(t)
	s.operation++
	s.startStock(t)

	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	defer s.cleanup(t)
	if setup != nil {
		setup(ctx, t)
	}
	client := s.startClient(ctx, t)
	result := s.waitReady(ctx, t, client)
	s.waitEqual(ctx, t, client)
	s.waitStockIdle(ctx, t, client)

	// After waiting for stock to become idle, confirm that settling did not
	// change the on-disk result.
	diff, err := s.directoryDiff()
	if err != nil {
		t.Fatalf("compare sandbox directories after stock became idle: %v", err)
	}
	if diff != "" {
		t.Fatalf("sandbox directories diverged after stock became idle: %s", diff)
	}
	s.assertClientRunning(t, client)
	s.daemon.assertRunning(t)
	return result
}

func (s *sandbox) crash(t *testing.T, point string) {
	t.Helper()
	if point != "block" && point != "rename" {
		t.Fatalf("invalid sandbox crash point %q, want block or rename", point)
	}
	s.requireStopped(t)
	s.operation++
	s.startStock(t)

	ctx, cancel := context.WithTimeout(context.Background(), sandboxRoundLimit)
	defer cancel()
	defer s.cleanup(t)
	pausePath := filepath.Join(s.state, "pause-"+point)
	pausedPath := filepath.Join(s.state, "paused-"+point)
	if err := os.WriteFile(pausePath, nil, 0o600); err != nil {
		t.Fatalf("arm sandbox crash point %q: %v", point, err)
	}
	client := s.startClient(ctx, t)
	s.waitPaused(ctx, t, client, pausedPath)
	s.killClient(t, client)
	for _, path := range []string{pausePath, pausedPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remove sandbox crash marker %s: %v", path, err)
		}
	}
	s.daemon.assertRunning(t)
}

func (s *sandbox) requireStopped(t *testing.T) {
	t.Helper()
	if s.client != nil || s.daemon != nil {
		t.Fatal("sandbox operation started while a previous client or stock process is still running")
	}
}

func (s *sandbox) startStock(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*stockTransferLimit)
	s.stockCancel = cancel
	s.stockLogPath = filepath.Join(s.home, fmt.Sprintf("stock-%03d.log", s.operation))
	logFile, err := os.Create(s.stockLogPath)
	if err != nil {
		cancel()
		t.Fatalf("create sandbox stock log: %v", err)
	}
	command := exec.CommandContext(ctx, "syncthing", "serve",
		"--home", s.home, "--no-browser", "--no-upgrade", "--no-restart", "--log-file=-")
	// Bypass the monitor so SIGTERM always reaches the process owning the DB.
	// STGUIAPIKEY authenticates only this disposable loopback REST endpoint.
	command.Env = append(os.Environ(), "STMONITORED=yes", "STGUIAPIKEY="+s.apiKey)
	command.Stdout = logFile
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		logFile.Close()
		cancel()
		t.Fatalf("start sandbox stock Syncthing: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- command.Wait()
		close(done)
	}()
	daemon := &stockDaemon{command: command, done: done, logPath: s.stockLogPath, logFile: logFile}
	s.daemon = daemon
	daemon.waitReady(t, s.port)
	s.waitInitialScan(t, daemon)
}

func (s *sandbox) waitInitialScan(t *testing.T, daemon *stockDaemon) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), stockCommandLimit)
	defer cancel()
	ticker := time.NewTicker(sandboxPollInterval)
	defer ticker.Stop()
	for {
		if strings.Contains(daemon.logs(), "Completed initial scan") {
			return
		}
		select {
		case err := <-daemon.done:
			t.Fatalf("sandbox stock exited before completing its initial scan: %v", err)
		case <-ctx.Done():
			t.Fatalf("sandbox stock did not complete its initial scan within %s", stockCommandLimit)
		case <-ticker.C:
		}
	}
}

func (s *sandbox) startClient(ctx context.Context, t *testing.T) *sandboxClient {
	t.Helper()
	return s.startClientCommand(ctx, t, "--sync", s.port)
}

func (s *sandbox) startListeningClient(ctx context.Context, t *testing.T, port string) *sandboxClient {
	t.Helper()
	return s.startClientCommand(ctx, t, "--listen", port)
}

func (s *sandbox) startClientCommand(ctx context.Context, t *testing.T, mode, port string) *sandboxClient {
	t.Helper()
	s.clientLogPath = filepath.Join(s.home, fmt.Sprintf("client-%03d.stderr.log", s.operation))
	stderrFile, err := os.Create(s.clientLogPath)
	if err != nil {
		t.Fatalf("create sandbox client stderr log: %v", err)
	}
	command := exec.CommandContext(ctx, s.binaryPath, mode,
		s.certPath, s.keyPath, s.peerID, port, stockFolderID, s.local, s.state)
	command.Stderr = stderrFile
	stdout, err := command.StdoutPipe()
	if err != nil {
		stderrFile.Close()
		t.Fatalf("create sandbox client stdout pipe: %v", err)
	}
	if err := command.Start(); err != nil {
		stderrFile.Close()
		t.Fatalf("start sandbox syncomatic-pull %s: %v", mode, err)
	}

	done := make(chan error, 1)
	go func() {
		done <- command.Wait()
		close(done)
	}()
	var listening chan error
	if mode == "--listen" {
		listening = make(chan error, 1)
	}
	ready := make(chan sandboxReady, 1)
	go func() {
		reader := bufio.NewReader(stdout)
		if listening != nil {
			line, err := reader.ReadString('\n')
			if err != nil {
				listening <- fmt.Errorf("read listening line: %w (partial stdout %q)", err, line)
				_, _ = io.Copy(io.Discard, reader)
				return
			}
			if line != "listening\n" {
				listening <- fmt.Errorf("listening line = %q, want %q", line, "listening\n")
				_, _ = io.Copy(io.Discard, reader)
				return
			}
			listening <- nil
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			ready <- sandboxReady{err: fmt.Errorf("read ready line: %w (partial stdout %q)", err, line)}
			return
		}
		parsed, err := parseSandboxReady(line)
		ready <- sandboxReady{stats: parsed, err: err}
		// The protocol has no more stdout, but drain it so a broken client
		// cannot block on a full pipe instead of exiting during cleanup.
		_, _ = io.Copy(io.Discard, reader)
	}()
	client := &sandboxClient{command: command, done: done, ready: ready, stderrFile: stderrFile}
	if listening != nil {
		client.listening = listening
	}
	s.client = client
	return client
}

func (s *sandbox) waitListening(ctx context.Context, t *testing.T, client *sandboxClient) {
	t.Helper()
	select {
	case err := <-client.listening:
		if err != nil {
			t.Fatalf("sandbox client listen failed: %v", err)
		}
	case err := <-client.done:
		t.Fatalf("sandbox client exited before announcing listening: %v", err)
	case err := <-s.daemon.done:
		t.Fatalf("sandbox stock exited before client listening: %v", err)
	case <-ctx.Done():
		t.Fatalf("sandbox client did not announce listening: %v", ctx.Err())
	}
}

func (s *sandbox) patchStockDeviceAddress(ctx context.Context, t *testing.T, port string) {
	t.Helper()
	payload, err := json.Marshal(struct {
		Addresses []string `json:"addresses"`
	}{Addresses: []string{"tcp://" + net.JoinHostPort("127.0.0.1", port)}})
	if err != nil {
		t.Fatalf("encode stock device address: %v", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPatch,
		"http://"+s.guiAddress+"/rest/config/devices/"+s.clientID, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("create stock device address request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-API-Key", s.apiKey)
	response, err := s.httpClient.Do(request)
	if err != nil {
		t.Fatalf("patch stock device address: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		t.Fatalf("patch stock device address: HTTP %s: %s", response.Status, bytes.TrimSpace(body))
	}
	_, _ = io.Copy(io.Discard, response.Body)
}

// setStockIgnores changes only the running disposable stock peer.
func (s *sandbox) setStockIgnores(ctx context.Context, t *testing.T, lines []string) {
	t.Helper()
	payload, err := json.Marshal(struct {
		Ignore []string `json:"ignore"`
	}{Ignore: lines})
	if err != nil {
		t.Fatalf("encode stock ignores: %v", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+s.guiAddress+"/rest/db/ignores?folder="+stockFolderID, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("create stock ignores request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-API-Key", s.apiKey)
	response, err := s.httpClient.Do(request)
	if err != nil {
		t.Fatalf("set stock ignores: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		t.Fatalf("set stock ignores: HTTP %s: %s", response.Status, bytes.TrimSpace(body))
	}
	var result struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("decode stock ignores response: %v", err)
	}
	if result.Error != "" {
		t.Fatalf("set stock ignores: %s", result.Error)
	}
}

// waitStockFileInvalid waits for the scan scheduled by setStockIgnores.
func (s *sandbox) waitStockFileInvalid(ctx context.Context, t *testing.T, name string, want bool) {
	t.Helper()
	ticker := time.NewTicker(sandboxPollInterval)
	defer ticker.Stop()
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet,
			"http://"+s.guiAddress+"/rest/db/file?folder="+stockFolderID+"&file="+name, nil)
		if err != nil {
			t.Fatalf("create stock file request: %v", err)
		}
		request.Header.Set("X-API-Key", s.apiKey)
		response, err := s.httpClient.Do(request)
		if err != nil {
			t.Fatalf("query stock file ignore state: %v", err)
		}
		var result struct {
			Local struct {
				Invalid bool `json:"invalid"`
			} `json:"local"`
		}
		decodeErr := json.NewDecoder(response.Body).Decode(&result)
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("query stock file ignore state: HTTP %s", response.Status)
		}
		if decodeErr != nil {
			t.Fatalf("decode stock file ignore state: %v", decodeErr)
		}
		if result.Local.Invalid == want {
			return
		}
		select {
		case err := <-s.daemon.done:
			t.Fatalf("stock exited while waiting for file ignore state: %v", err)
		case <-ctx.Done():
			t.Fatalf("stock file %q invalid=%v, want %v: %v", name, result.Local.Invalid, want, ctx.Err())
		case <-ticker.C:
		}
	}
}

func parseSandboxReady(line string) (stats, error) {
	var parsed stats
	if _, err := fmt.Sscanf(line, "ready requested=%d reused=%d served=%d\n",
		&parsed.requested, &parsed.reused, &parsed.served); err != nil {
		return stats{}, fmt.Errorf("parse ready line %q: %w", line, err)
	}
	if want := fmt.Sprintf("ready requested=%d reused=%d served=%d\n",
		parsed.requested, parsed.reused, parsed.served); line != want {
		return stats{}, fmt.Errorf("ready line %q does not match canonical form %q", line, want)
	}
	return parsed, nil
}

func (s *sandbox) waitReady(ctx context.Context, t *testing.T, client *sandboxClient) stats {
	t.Helper()
	select {
	case result := <-client.ready:
		if result.err != nil {
			t.Fatalf("sandbox client readiness failed: %v", result.err)
		}
		return result.stats
	case err := <-client.done:
		t.Fatalf("sandbox client exited before announcing ready: %v", err)
	case err := <-s.daemon.done:
		t.Fatalf("sandbox stock exited before client readiness: %v", err)
	case <-ctx.Done():
		t.Fatalf("sandbox client did not announce ready: %v", ctx.Err())
	}
	return stats{}
}

func (s *sandbox) directoryDiff() (string, error) {
	if s.compareDirectories != nil {
		return s.compareDirectories(s.local, s.remote)
	}
	return sandboxDirectoryDiff(s.local, s.remote)
}

func (s *sandbox) waitEqual(ctx context.Context, t *testing.T, client *sandboxClient) {
	t.Helper()
	ticker := time.NewTicker(sandboxPollInterval)
	defer ticker.Stop()
	lastDiff := "not compared"
	for {
		diff, err := s.directoryDiff()
		switch {
		case err == nil && diff == "":
			return
		case err == nil:
			lastDiff = diff
		case errors.Is(err, os.ErrNotExist):
			// A rename between ReadDir and ReadFile is expected while stock is
			// publishing a file. The next poll observes a complete snapshot.
			lastDiff = err.Error()
		default:
			t.Fatalf("compare sandbox directories: %v", err)
		}
		select {
		case err := <-client.done:
			t.Fatalf("sandbox client exited before directory convergence: %v; last difference: %s", err, lastDiff)
		case err := <-s.daemon.done:
			t.Fatalf("sandbox stock exited before directory convergence: %v; last difference: %s", err, lastDiff)
		case <-ctx.Done():
			t.Fatalf("sandbox directories did not converge: %v; last difference: %s", ctx.Err(), lastDiff)
		case <-ticker.C:
		}
	}
}

func (s *sandbox) waitStockIdle(ctx context.Context, t *testing.T, client *sandboxClient) {
	t.Helper()
	ticker := time.NewTicker(sandboxPollInterval)
	defer ticker.Stop()
	lastStatus := "not queried"
	for {
		idle, status := s.stockIdle(ctx)
		lastStatus = status
		if idle {
			return
		}
		select {
		case err := <-client.done:
			t.Fatalf("sandbox client exited before stock became idle: %v; last status: %s", err, lastStatus)
		case err := <-s.daemon.done:
			t.Fatalf("sandbox stock exited before becoming idle: %v; last status: %s", err, lastStatus)
		case <-ctx.Done():
			t.Fatalf("sandbox stock did not become idle after content convergence: %v; last status: %s", ctx.Err(), lastStatus)
		case <-ticker.C:
		}
	}
}

func (s *sandbox) stockIdle(ctx context.Context) (bool, string) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+s.guiAddress+"/rest/db/status?folder="+stockFolderID, nil)
	if err != nil {
		return false, err.Error()
	}
	request.Header.Set("X-API-Key", s.apiKey)
	response, err := s.httpClient.Do(request)
	if err != nil {
		return false, err.Error()
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return false, fmt.Sprintf("HTTP %s: %s", response.Status, bytes.TrimSpace(body))
	}
	var status struct {
		State          string `json:"state"`
		Error          string `json:"error"`
		NeedTotalItems int    `json:"needTotalItems"`
	}
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		return false, fmt.Sprintf("decode folder status: %v", err)
	}
	description := fmt.Sprintf("state=%q needTotalItems=%d error=%q",
		status.State, status.NeedTotalItems, status.Error)
	return status.State == "idle" && status.NeedTotalItems == 0 && status.Error == "", description
}

func (s *sandbox) waitPaused(ctx context.Context, t *testing.T, client *sandboxClient, pausedPath string) {
	t.Helper()
	ticker := time.NewTicker(sandboxPollInterval)
	defer ticker.Stop()
	for {
		info, err := os.Stat(pausedPath)
		if err == nil {
			if !info.Mode().IsRegular() {
				t.Fatalf("sandbox paused marker %s is not a regular file", pausedPath)
			}
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat sandbox paused marker: %v", err)
		}
		select {
		case err := <-client.done:
			t.Fatalf("sandbox client exited before crash pause: %v", err)
		case err := <-s.daemon.done:
			t.Fatalf("sandbox stock exited before crash pause: %v", err)
		case <-ctx.Done():
			t.Fatalf("sandbox client did not reach crash pause %s: %v", pausedPath, ctx.Err())
		case <-ticker.C:
		}
	}
}

func (s *sandbox) assertClientRunning(t *testing.T, client *sandboxClient) {
	t.Helper()
	select {
	case err := <-client.done:
		t.Fatalf("sandbox client exited before harness shutdown: %v", err)
	default:
	}
}

func (s *sandbox) killClient(t *testing.T, client *sandboxClient) {
	t.Helper()
	s.assertClientRunning(t, client)
	if err := client.command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("kill sandbox client at crash point: %v", err)
	}
	select {
	case <-client.done:
	case <-time.After(sandboxStopLimit):
		t.Error("sandbox client did not exit after SIGKILL")
	}
	s.closeClient(t, client)
}

func (s *sandbox) stopClient(t *testing.T) {
	t.Helper()
	client := s.client
	if client == nil {
		return
	}
	select {
	case <-client.done:
	default:
		if err := client.command.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("signal sandbox client: %v", err)
		}
		select {
		case <-client.done:
		case <-time.After(sandboxStopLimit):
			if err := client.command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Errorf("kill sandbox client after graceful-stop timeout: %v", err)
			}
			select {
			case <-client.done:
			case <-time.After(sandboxStopLimit):
				t.Error("sandbox client did not exit after SIGKILL")
			}
		}
	}
	s.closeClient(t, client)
}

func (s *sandbox) closeClient(t *testing.T, client *sandboxClient) {
	t.Helper()
	if err := client.stderrFile.Close(); err != nil {
		t.Errorf("close sandbox client stderr log: %v", err)
	}
	if s.client == client {
		s.client = nil
	}
}

func (s *sandbox) stopStock(t *testing.T) {
	t.Helper()
	if s.daemon == nil {
		return
	}
	s.daemon.stop(t)
	s.daemon = nil
	if s.stockCancel != nil {
		s.stockCancel()
		s.stockCancel = nil
	}
}

func (s *sandbox) cleanup(t *testing.T) {
	t.Helper()
	active := s.client != nil || s.daemon != nil
	s.stopClient(t)
	s.stopStock(t)
	if active && t.Failed() {
		if contents, err := os.ReadFile(s.clientLogPath); err == nil && len(contents) != 0 {
			t.Logf("sandbox client stderr:\n%s", contents)
		}
		if contents, err := os.ReadFile(s.stockLogPath); err == nil && len(contents) != 0 {
			t.Logf("sandbox stock log:\n%s", contents)
		}
	}
}

type sandboxFile struct {
	size int64
	hash [sha256.Size]byte
}

// sandboxDirectoryDiff compares every final basename and its bytes. Only the
// required marker and stock's own in-flight temporary files are synthetic.
func sandboxDirectoryDiff(local, remote string) (string, error) {
	localFiles, err := sandboxSnapshot(local)
	if err != nil {
		return "", fmt.Errorf("snapshot local share: %w", err)
	}
	remoteFiles, err := sandboxSnapshot(remote)
	if err != nil {
		return "", fmt.Errorf("snapshot remote share: %w", err)
	}
	var differences []string
	for name, localFile := range localFiles {
		remoteFile, ok := remoteFiles[name]
		if !ok {
			differences = append(differences, fmt.Sprintf("%q missing from remote", name))
			continue
		}
		if localFile.size != remoteFile.size {
			differences = append(differences, fmt.Sprintf("%q size local=%d remote=%d",
				name, localFile.size, remoteFile.size))
		} else if localFile.hash != remoteFile.hash {
			differences = append(differences, fmt.Sprintf("%q contents differ", name))
		}
	}
	for name := range remoteFiles {
		if _, ok := localFiles[name]; !ok {
			differences = append(differences, fmt.Sprintf("%q missing from local", name))
		}
	}
	sort.Strings(differences)
	return strings.Join(differences, "; "), nil
}

func sandboxSnapshot(dir string) (map[string]sandboxFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := make(map[string]sandboxFile, len(entries))
	markerSeen := false
	for _, entry := range entries {
		name := entry.Name()
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if name == ".stfolder" {
			if !info.IsDir() {
				return nil, errors.New(".stfolder is not a directory")
			}
			markerSeen = true
			continue
		}
		if sandboxTemporaryName(name) {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("temporary entry %q is not a regular file", name)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("entry %q has non-regular mode %s", name, info.Mode())
		}
		contents, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		files[name] = sandboxFile{size: int64(len(contents)), hash: sha256.Sum256(contents)}
	}
	if !markerSeen {
		return nil, errors.New("required .stfolder directory is missing")
	}
	return files, nil
}

func sandboxTemporaryName(name string) bool {
	return (strings.HasPrefix(name, ".syncthing.") || strings.HasPrefix(name, "~syncthing~")) &&
		strings.HasSuffix(name, ".tmp")
}
