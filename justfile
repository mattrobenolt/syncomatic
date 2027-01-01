[private]
default:
    @just --list

# Build syncomatic into zig-out/bin
build:
    zig build

# Build an optimized binary
release:
    zig build -Doptimize=fast -Dstrip

# Run syncomatic
[positional-arguments]
run *args:
    zig build run -- "$@"

# Build and run the index benchmark
[positional-arguments]
index-bench *args:
    zig build index-bench -Doptimize=fast
    ./zig-out/bin/index-bench "$@"

# Run unit tests
test:
    zig build test --summary all

# Run the BEP reference tool's Go tests
test-go:
    cd tools/bepref && go test ./...

# Build the pull client and run its disposable Syncthing interop tests
interop:
    zig build pull
    cd tools/bepref && SYNCOMATIC_PULL="{{ absolute_path("zig-out/bin/syncomatic-pull") }}" go test -v -count=1 ./interop

# Build the Lean model in proofs
lean-build:
    lake -d proofs build

# Lint the Lean model in proofs
lean-lint:
    lake -d proofs lint --builtin-only
    lean-fmt format --root proofs --check

# Check Zig style and formatting, Go formatting and vet, and Lean formatting and lints
lint: lean-lint
    ziglint
    baskingspot-lint src
    ziglint fmt --check
    zig fmt --check src build.zig build.zig.zon
    @files=$(gofmt -l tools/bepref); if [ -n "$files" ]; then printf '%s\n' "$files"; exit 1; fi
    cd tools/bepref && go vet ./...

# Format Zig, Go and Lean sources
fmt:
    ziglint fmt
    zig fmt src build.zig build.zig.zon
    gofmt -w tools/bepref
    lean-fmt format --root proofs

# Regenerate the BEP reference fixtures in src/bep/testdata
fixtures:
    cd tools/bepref && go run . -out ../../src/bep/testdata

# Verify the committed BEP fixtures match the reference tool
check-fixtures:
    cd tools/bepref && go run . -check -out ../../src/bep/testdata

# Build, test, lint and verify committed fixtures
check: build test test-go lint check-fixtures lean-build
