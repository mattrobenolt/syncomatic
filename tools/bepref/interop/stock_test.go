package interop

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	stockFolderID      = "interop"
	stockFileName      = "payload.bin"
	stockBlockSize     = 128 * 1024
	stockTailSize      = 37
	stockCommandLimit  = 20 * time.Second
	stockTransferLimit = 45 * time.Second
)

// identity creates a disposable Syncthing identity and returns its PEM paths
// and canonical device ID. The test owns the temporary home for its lifetime.
func identity(t *testing.T) (certPath, keyPath, id string) {
	t.Helper()
	home := t.TempDir()
	stockRun(t, "generate", "--home", home, "--no-port-probing")
	output := stockRun(t, "device-id", "--home", home)
	id = strings.TrimSpace(string(output))
	if len(id) != 63 {
		t.Fatalf("syncthing device-id returned %q, want a canonical 63-byte ID", id)
	}
	return filepath.Join(home, "cert.pem"), filepath.Join(home, "key.pem"), id
}

// pullBinary opts the interop suite in only when the caller supplies an
// absolute syncomatic-pull executable. Negative tests use the same gate.
func pullBinary(t *testing.T) string {
	t.Helper()
	binaryPath := os.Getenv("SYNCOMATIC_PULL")
	if binaryPath == "" {
		t.Skip("SYNCOMATIC_PULL is unset; skipping syncomatic-pull interop")
	}
	if !filepath.IsAbs(binaryPath) {
		t.Fatalf("SYNCOMATIC_PULL = %q, want an absolute executable path", binaryPath)
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatalf("stat SYNCOMATIC_PULL: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("SYNCOMATIC_PULL = %q is not an executable regular file", binaryPath)
	}
	return binaryPath
}

func stockRun(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), stockCommandLimit)
	defer cancel()
	command := exec.CommandContext(ctx, "syncthing", args...)
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("syncthing %s exceeded %s: %s", args[0], stockCommandLimit, output)
	}
	if err != nil {
		t.Fatalf("syncthing %s: %v\n%s", args[0], err, output)
	}
	return output
}

func TestStockPull(t *testing.T) {
	binaryPath := pullBinary(t)
	clientCert, clientKey, clientID := identity(t)
	serverCert, _, serverID := identity(t)

	shareDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(shareDir, ".stfolder"), 0o755); err != nil {
		t.Fatalf("create folder marker: %v", err)
	}
	want := stockPayload()
	if err := os.WriteFile(filepath.Join(shareDir, stockFileName), want, 0o644); err != nil {
		t.Fatalf("write source payload: %v", err)
	}

	port := stockFreePort(t)
	home := filepath.Dir(serverCert)
	stockWriteConfig(t, home, shareDir, serverID, clientID, port)
	outputDir := t.TempDir()
	daemon := stockStartDaemon(t, home, port)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("stock Syncthing log:\n%s", daemon.logs())
		}
	})

	stderr := stockPull(t, binaryPath, clientCert, clientKey, serverID, port, outputDir, true)
	if stderr != "" {
		t.Logf("syncomatic-pull stderr: %s", stderr)
	}
	stockVerifyResult(t, outputDir, want)

	// Atomic.link reports PathAlreadyExists and must preserve this sentinel.
	sentinel := []byte("existing destination must survive\n")
	if err := os.WriteFile(filepath.Join(outputDir, stockFileName), sentinel, 0o644); err != nil {
		t.Fatalf("replace destination with sentinel: %v", err)
	}
	stderr = stockPull(t, binaryPath, clientCert, clientKey, serverID, port, outputDir, false)
	if !strings.Contains(stderr, "PathAlreadyExists") {
		t.Fatalf("overwrite attempt stderr = %q, want PathAlreadyExists", stderr)
	}
	stockVerifyResult(t, outputDir, sentinel)
	daemon.assertRunning(t)
}

func stockPayload() []byte {
	payload := make([]byte, 2*stockBlockSize+stockTailSize)
	for i := range payload {
		payload[i] = byte(i*31 + i/251 + i/65536)
	}
	return payload
}

func stockFreePort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatalf("release loopback port: %v", err)
	}
	return port
}

type stockConfiguration struct {
	XMLName xml.Name      `xml:"configuration"`
	Version int           `xml:"version,attr"`
	Folder  stockFolder   `xml:"folder"`
	Devices []stockDevice `xml:"device"`
	GUI     stockGUI      `xml:"gui"`
	Options stockOptions  `xml:"options"`
}

type stockFolder struct {
	ID               string              `xml:"id,attr"`
	Label            string              `xml:"label,attr"`
	Path             string              `xml:"path,attr"`
	Type             string              `xml:"type,attr"`
	RescanIntervalS  int                 `xml:"rescanIntervalS,attr"`
	FSWatcherEnabled bool                `xml:"fsWatcherEnabled,attr"`
	IgnorePerms      bool                `xml:"ignorePerms,attr"`
	AutoNormalize    bool                `xml:"autoNormalize,attr"`
	Devices          []stockFolderDevice `xml:"device"`
	MarkerName       string              `xml:"markerName"`
	CopyRangeMethod  string              `xml:"copyRangeMethod"`
	DisableFsync     bool                `xml:"disableFsync"`
	BlockPullOrder   string              `xml:"blockPullOrder"`
}

type stockFolderDevice struct {
	ID string `xml:"id,attr"`
}

type stockDevice struct {
	ID          string   `xml:"id,attr"`
	Name        string   `xml:"name,attr"`
	Compression string   `xml:"compression,attr"`
	Introducer  bool     `xml:"introducer,attr"`
	Addresses   []string `xml:"address"`
	Paused      bool     `xml:"paused"`
}

type stockGUI struct {
	Enabled bool   `xml:"enabled,attr"`
	Address string `xml:"address"`
}

type stockOptions struct {
	ListenAddress         string `xml:"listenAddress"`
	GlobalAnnounceServer  string `xml:"globalAnnounceServer"`
	GlobalAnnounceEnabled bool   `xml:"globalAnnounceEnabled"`
	LocalAnnounceEnabled  bool   `xml:"localAnnounceEnabled"`
	RelaysEnabled         bool   `xml:"relaysEnabled"`
	StartBrowser          bool   `xml:"startBrowser"`
	NATEnabled            bool   `xml:"natEnabled"`
	URAccepted            int    `xml:"urAccepted"`
	AutoUpgradeIntervalH  int    `xml:"autoUpgradeIntervalH"`
	ReleasesURL           string `xml:"releasesURL"`
	CrashReportingEnabled bool   `xml:"crashReportingEnabled"`
	STUNServer            string `xml:"stunServer"`
	AnnounceLANAddresses  bool   `xml:"announceLANAddresses"`
}

func stockWriteConfig(t *testing.T, home, shareDir, serverID, clientID, port string) {
	t.Helper()
	config := stockConfiguration{
		Version: 52,
		Folder: stockFolder{
			ID:               stockFolderID,
			Label:            "isolated interop",
			Path:             shareDir,
			Type:             "sendonly",
			RescanIntervalS:  0,
			FSWatcherEnabled: false,
			IgnorePerms:      true,
			AutoNormalize:    false,
			Devices: []stockFolderDevice{
				{ID: serverID},
				{ID: clientID},
			},
			MarkerName:      ".stfolder",
			CopyRangeMethod: "standard",
			DisableFsync:    false,
			BlockPullOrder:  "standard",
		},
		Devices: []stockDevice{
			{
				ID:          serverID,
				Name:        "stock-sender",
				Compression: "metadata",
				Addresses:   []string{"dynamic"},
			},
			{
				ID:          clientID,
				Name:        "syncomatic-pull",
				Compression: "metadata",
				Addresses:   []string{""},
			},
		},
		GUI: stockGUI{Enabled: false, Address: "127.0.0.1:0"},
		Options: stockOptions{
			ListenAddress:         "tcp://127.0.0.1:" + port,
			GlobalAnnounceServer:  "",
			GlobalAnnounceEnabled: false,
			LocalAnnounceEnabled:  false,
			RelaysEnabled:         false,
			StartBrowser:          false,
			NATEnabled:            false,
			URAccepted:            -1,
			AutoUpgradeIntervalH:  0,
			ReleasesURL:           "",
			CrashReportingEnabled: false,
			STUNServer:            "",
			AnnounceLANAddresses:  false,
		},
	}
	encoded, err := xml.MarshalIndent(config, "", "    ")
	if err != nil {
		t.Fatalf("encode stock config: %v", err)
	}
	encoded = append([]byte(xml.Header), encoded...)
	encoded = append(encoded, '\n')
	if err := os.WriteFile(filepath.Join(home, "config.xml"), encoded, 0o600); err != nil {
		t.Fatalf("write stock config: %v", err)
	}
}

type stockDaemon struct {
	command *exec.Cmd
	done    <-chan error
	logPath string
	logFile *os.File
}

func stockStartDaemon(t *testing.T, home, port string) *stockDaemon {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), stockTransferLimit*2)
	t.Cleanup(cancel)
	logPath := filepath.Join(home, "stock-daemon.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create stock log: %v", err)
	}
	command := exec.CommandContext(ctx, "syncthing", "serve",
		"--home", home, "--no-browser", "--no-upgrade", "--no-restart", "--log-file=-")
	command.Stdout = logFile
	command.Stderr = logFile
	if err := command.Start(); err != nil {
		logFile.Close()
		t.Fatalf("start stock Syncthing: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	daemon := &stockDaemon{command: command, done: done, logPath: logPath, logFile: logFile}
	t.Cleanup(func() { daemon.stop(t) })
	daemon.waitReady(t, port)
	return daemon
}

func (daemon *stockDaemon) waitReady(t *testing.T, port string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), stockCommandLimit)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	address := net.JoinHostPort("127.0.0.1", port)
	for {
		attempt, stop := context.WithTimeout(ctx, 100*time.Millisecond)
		connection, err := (&net.Dialer{}).DialContext(attempt, "tcp4", address)
		stop()
		if err == nil {
			connection.Close()
			return
		}
		select {
		case waitErr := <-daemon.done:
			t.Fatalf("stock Syncthing exited before listening: %v\n%s", waitErr, daemon.logs())
		case <-ctx.Done():
			t.Fatalf("stock Syncthing did not listen on %s: %v\n%s", address, ctx.Err(), daemon.logs())
		case <-ticker.C:
		}
	}
}

func (daemon *stockDaemon) assertRunning(t *testing.T) {
	t.Helper()
	select {
	case err := <-daemon.done:
		t.Fatalf("stock Syncthing exited during transfer: %v\n%s", err, daemon.logs())
	default:
	}
}

func (daemon *stockDaemon) stop(t *testing.T) {
	t.Helper()
	select {
	case <-daemon.done:
	default:
		if err := daemon.command.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("signal stock Syncthing: %v", err)
		}
		select {
		case <-daemon.done:
		case <-time.After(5 * time.Second):
			if err := daemon.command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Errorf("kill stock Syncthing: %v", err)
			}
			select {
			case <-daemon.done:
			case <-time.After(5 * time.Second):
				t.Error("stock Syncthing did not exit after SIGKILL")
			}
		}
	}
	if err := daemon.logFile.Close(); err != nil {
		t.Errorf("close stock log: %v", err)
	}
}

func (daemon *stockDaemon) logs() string {
	contents, err := os.ReadFile(daemon.logPath)
	if err != nil {
		return fmt.Sprintf("read stock log: %v", err)
	}
	return string(contents)
}

func stockPull(t *testing.T, binaryPath, certPath, keyPath, peerID, port, outputDir string, wantSuccess bool) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), stockTransferLimit)
	defer cancel()
	command := exec.CommandContext(ctx, binaryPath,
		certPath, keyPath, peerID, port, stockFolderID, stockFileName, outputDir)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatalf("syncomatic-pull exceeded %s; stdout = %q, stderr = %q",
			stockTransferLimit, stdout.String(), stderr.String())
	}
	if wantSuccess && err != nil {
		t.Fatalf("syncomatic-pull: %v; stdout = %q, stderr = %q", err, stdout.String(), stderr.String())
	}
	if !wantSuccess {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("overwrite attempt did not exit nonzero: %v; stdout = %q, stderr = %q",
				err, stdout.String(), stderr.String())
		}
	}
	return stderr.String()
}

func stockVerifyResult(t *testing.T, outputDir string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(outputDir, stockFileName))
	if err != nil {
		t.Fatalf("read pulled payload: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("pulled payload differs: got %d bytes, want %d", len(got), len(want))
	}
	entries, err := os.ReadDir(outputDir)
	if err != nil {
		t.Fatalf("read output directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != stockFileName {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Fatalf("output directory contains final or temporary leftovers: %v", names)
	}
}
