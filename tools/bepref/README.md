# BEP reference fixtures

`tools/bepref` is a standalone Go module that owns the canonical BEP wire
fixtures in `src/bep/testdata`. It uses the generated Go protobuf types from
Syncthing v2.2.0 as the reference codec. Zig tests consume the fixtures with
`testingx.hex`.

## Commands

Run from `tools/bepref` (or use the `just fixtures` and `just check-fixtures`
recipes):

```sh
go run . -out ../../src/bep/testdata     # write the ten fixtures
go run . -check -out ../../src/bep/testdata  # fail if fixtures are stale
go run . -verify DIR                     # verify Zig-generated .hex payloads
```

`-out` defaults to `../../src/bep/testdata`. `-check` reports missing, stale,
and unexpected files in the fixture directory without writing anything.
`-verify` takes a directory of `<lowercase typename>.hex` payloads, decodes
them with the upstream Go types, and asserts `proto.Equal` with the canonical
messages. Field order, packed versus unpacked repeated fields, and explicit
defaults may differ; value changes, extra unknown fields, invalid hex or
protobuf, and missing or truncated payloads fail.

All fixture files are lowercase hex with no trailing newline. `ping.hex` is
the valid empty payload. `-verify` ignores ASCII whitespace in its input, as
`testingx.hex` does.

## Fixture files

| File | Message | Highlights |
| --- | --- | --- |
| `hello.hex` | `Hello` | All pre-authentication fields, fixed timestamp |
| `header.hex` | `Header` | `MESSAGE_TYPE_INDEX_UPDATE`, LZ4 compression |
| `clusterconfig.hex` | `ClusterConfig` | `secondary`, two folders, nested devices, paused stop reason, `index_id`, `skip_introduction_removals`, `encryption_password_token` |
| `index.hex` | `Index` | Regular file with three blocks and short final block, directory, symlink, version vectors, all platform and xattr variants |
| `indexupdate.hex` | `IndexUpdate` | Updated file with `previous_blocks_hash`, deleted/invalid/no-permissions directory, receive-encrypted file with `encrypted` metadata and 48-byte block hashes |
| `request.hex` | `Request` | Short final block request, `from_temporary`, `block_no`, hash matching `index.hex` |
| `response.hex` | `Response` | Non-empty data and non-zero `ERROR_CODE_NO_SUCH_FILE` |
| `downloadprogress.hex` | `DownloadProgress` | Append update with packed block indexes and forget update |
| `ping.hex` | `Ping` | Empty message (zero bytes) |
| `close.hex` | `Close` | Non-empty reason |

`FileInfo`'s host-local `local_flags`, `version_hash`, and
`encryption_trailer_size` fields are intentionally zero; Syncthing does not
send them on the wire. `PlatformData` carries one example of each platform
variant in `index.hex` so every nested schema field is exercised.

## Upstream pin

The module requires `github.com/syncthing/syncthing` at Syncthing v2.2.0 (tag
`v2.2.0`, commit `4c7658921531133bfcb7f73679bf4263555d5332`). Upstream's
`go.mod` does not end in `/v2`, so Go rejects the `v2.2.0` tag as a module
version; `go.mod` pins the exact commit through the equivalent pseudo-version
`v1.30.0-rc.1.0.20261208095134-4c7658921531`. The module path nests under
`github.com/syncthing/syncthing/` so Go allows importing upstream's
`internal/gen/bep` package. Generated types imported by the tool match
upstream `internal/gen/bep/bep.pb.go` from that commit.

## Tests

```sh
go test ./...
go vet ./...
```

Tests cover deterministic encoding, fixture field coverage, the canonical hex
format, `-check` and `-verify` success, and negative cases for stale, missing,
unexpected, malformed, truncated, changed, and unknown-field payloads.
