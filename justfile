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

# Check Zig style and formatting
lint:
    ziglint
    baskingspot-lint src
    ziglint fmt --check
    zig fmt --check src build.zig build.zig.zon

# Format Zig sources
fmt:
    ziglint fmt
    zig fmt src build.zig build.zig.zon

# Build, test and lint
check: build test lint
