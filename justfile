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

# Run unit tests
test:
    zig build test --summary all

# Run the BEP reference tool's Go tests
test-go:
    cd tools/bepref && go test ./...

# Check Zig style and formatting, and Go formatting and vet
lint:
    ziglint
    baskingspot-lint src
    ziglint fmt --check
    zig fmt --check src build.zig build.zig.zon
    @files=$(gofmt -l tools/bepref); if [ -n "$files" ]; then printf '%s\n' "$files"; exit 1; fi
    cd tools/bepref && go vet ./...

# Format Zig and Go sources
fmt:
    ziglint fmt
    zig fmt src build.zig build.zig.zon
    gofmt -w tools/bepref

# Regenerate the BEP reference fixtures in src/bep/testdata
fixtures:
    cd tools/bepref && go run . -out ../../src/bep/testdata

# Verify the committed BEP fixtures match the reference tool
check-fixtures:
    cd tools/bepref && go run . -check -out ../../src/bep/testdata

# Build, test, lint and verify committed fixtures
check: build test test-go lint check-fixtures
