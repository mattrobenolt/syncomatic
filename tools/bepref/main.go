// Command bepref writes and verifies canonical BEP protobuf fixtures using
// the generated Go types from Syncthing v2.2.0.
package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/proto"
)

const defaultOutDir = "../../src/bep/testdata"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "bepref: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bepref", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out", defaultOutDir, "fixture directory for -out and -check")
	check := fs.Bool("check", false, "verify that -out fixtures are current without writing")
	verifyDir := fs.String("verify", "", "decode and semantically verify Zig-generated hex payloads in DIR")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage:")
		fmt.Fprintln(stderr, "  go run . -out DIR")
		fmt.Fprintln(stderr, "  go run . -check [-out DIR]")
		fmt.Fprintln(stderr, "  go run . -verify DIR")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *check && *verifyDir != "" {
		return errors.New("-check and -verify are mutually exclusive")
	}
	if *verifyDir != "" {
		return verifyFixtures(*verifyDir, stdout)
	}
	if *check {
		return checkFixtures(*outDir, stdout)
	}
	return writeFixtures(*outDir, stdout)
}

func encodeFixture(f fixture) (string, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(f.Message)
	if err != nil {
		return "", fmt.Errorf("%s: marshal: %w", f.Name, err)
	}
	return hex.EncodeToString(raw), nil
}

func writeFixtures(dir string, w io.Writer) error {
	fixtures := canonicalFixtures()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create fixture directory: %w", err)
	}
	for _, f := range fixtures {
		text, err := encodeFixture(f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, f.file()), []byte(text), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", f.file(), err)
		}
	}
	fmt.Fprintf(w, "wrote %d fixtures to %s\n", len(fixtures), dir)
	return nil
}

func checkFixtures(dir string, w io.Writer) error {
	fixtures := canonicalFixtures()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read fixture directory: %w", err)
	}
	expected := make(map[string]bool, len(fixtures))
	var stale []string
	for _, f := range fixtures {
		name := f.file()
		expected[name] = true
		want, err := encodeFixture(f)
		if err != nil {
			return err
		}
		got, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			stale = append(stale, name+": missing")
			continue
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if string(got) != want {
			stale = append(stale, name+": differs from generated payload")
		}
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !expected[entry.Name()] {
			stale = append(stale, entry.Name()+": unexpected file")
		}
	}
	if len(stale) > 0 {
		return fmt.Errorf("fixtures in %s are stale:\n  %s", dir, strings.Join(stale, "\n  "))
	}
	fmt.Fprintf(w, "fixtures up to date: %d files in %s\n", len(fixtures), dir)
	return nil
}

func verifyFixtures(dir string, w io.Writer) error {
	fixtures := canonicalFixtures()
	for _, f := range fixtures {
		name := f.file()
		text, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		payload, err := decodeHex(string(text))
		if err != nil {
			return fmt.Errorf("%s: invalid hex: %w", name, err)
		}
		got := f.Message.ProtoReflect().Type().New().Interface()
		if err := proto.Unmarshal(payload, got); err != nil {
			return fmt.Errorf("%s: protobuf decode: %w", name, err)
		}
		if !proto.Equal(got, f.Message) {
			return fmt.Errorf("%s: decoded message differs from canonical %s", name, f.Name)
		}
	}
	fmt.Fprintf(w, "verified %d fixtures in %s\n", len(fixtures), dir)
	return nil
}

// decodeHex reads the testingx.hex text format: hex digits with ASCII
// whitespace ignored. Empty input is the valid empty protobuf payload.
func decodeHex(text string) ([]byte, error) {
	clean := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ' ', '\t', '\n', '\r', '\v', '\f':
			continue
		default:
			clean = append(clean, text[i])
		}
	}
	if len(clean)%2 != 0 {
		return nil, fmt.Errorf("odd-length hex (%d digits)", len(clean))
	}
	out := make([]byte, hex.DecodedLen(len(clean)))
	n, err := hex.Decode(out, clean)
	if err != nil {
		return nil, err
	}
	return out[:n], nil
}
