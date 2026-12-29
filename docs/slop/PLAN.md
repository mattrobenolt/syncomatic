# Sync-O-Matic

Syncomatic is a personal Zig project. The goal is to replace Syncthing on Linux and macOS, one host at a time. Stock Syncthing must remain a peer throughout the transition.

This is a scope proposal. The library names below describe possible homes, not commitments to new repositories.

## Gaps in baskingspot

| Primitive | Proposed home | What proves it works |
| --- | --- | --- |
| RFC 4648 Base32 | `stdx` | A 32-byte digest produces 52 unpadded uppercase symbols. The decoder rejects nonzero tail bits. Existing Crockford users see no change. |
| Peer certificate identity | `tls` | Both TLS roles expose the SHA-256 fingerprint of the exact leaf DER after proof of key possession. A different certificate with the same key produces a different identity. |
| Path globs | Candidate `glob` library | A compiled match respects separators, `**`, classes, alternatives and escapes. Adversarial patterns stay within a fixed work budget. |
| Recursive filesystem events | Candidate `watch` library | Linux inotify and macOS FSEvents report dirty paths or subtrees. Queue overflow, event loss and root replacement trigger an explicit rescan signal. |

`stdx/src/base32.zig` uses lowercase Crockford symbols and requires whole groups of five bytes. Neither constraint fits a Syncthing device ID. Syncomatic owns the check digits and display groups.

`tls` already exposes `ClientHandshake.peerCertificateChain()` and `ServerHandshake.clientCertificateDer()` with caller-supplied storage. The gap is a supported self-signed peer policy without the test-only trust bypass. Syncomatic owns the allowlist and certificate name checks. Only Hello can pass before peer authorization. Discovery HTTPS needs its own server trust policy.

The watcher reports hints, not an exact change log. Syncomatic owns debounce, scan schedules and recovery. The glob library knows nothing about `.stignore` precedence or directory pruning.

### No new library yet

- **Storage:** Use the [grouped index with sparse checkpoints](STORAGE.md) for three-device metadata. SQLite remains a test control. Peer cursors commit with the corresponding rows. Full BEP records and persistent device slot assignments remain open.
- **Self-signed certificates:** `syncthing generate` supplies disposable test identities. Native issuance needs a library API, not a call to `scute`.
- **Codecs:** `protobuf`, `compress.lz4`, `crypto.sha2` and `text.normalize` cover the underlying formats. Interop tests must prove the combinations.

Upstream issues: [Base32](https://github.com/baskingspot/stdx/issues/68), [peer identity](https://github.com/baskingspot/tls/issues/280) and [certificate creation](https://github.com/baskingspot/crypto/issues/68).

## Transport and I/O targets

Linux and macOS are the only targets. Prefer `baskingspot/quic` for direct BEP when both peers support it. Keep TCP with `baskingspot/tls` for interoperability and fallback. The fixed TCP proof isolates the wire format from transport work. An early independent QUIC test must prove peer identity and bidirectional block exchange with stock Syncthing in both connection roles.

Discovery includes local IPv4 broadcast, local IPv6 multicast and global HTTPS queries and announcements. Relay pool discovery and relay sessions provide a separate fallback. NAT traversal needs separate tests because discovery alone does not establish reachability.

Use `std.Io` at application boundaries. Compare [zio](https://github.com/lalinsky/zio) with a dedicated `baskingspot/uring` path for Linux scans and block I/O. The zio runtime offers fibers and Linux io_uring. On macOS it uses kqueue for sockets and workers for file operations. Measure syscall batches, CPU time and throughput at equal concurrency. Include a warm metadata scan and a cold block transfer.

## Independent work in Syncomatic

Each row has a test that needs no live cluster. These are units of work, not a package hierarchy.

| Unit | Inputs and outputs | Independent check |
| --- | --- | --- |
| Device ID | Certificate DER to digest, short ID and checked text | Compare disposable certificates with `syncthing device-id`. Corrupt each check digit. |
| BEP messages | Zig descriptors for Hello, Header and the eight post-Hello message types | Exchange fixtures with the v2.2.0 Go codecs. Cover unknown fields and omitted defaults. |
| Frame reader and writer | Byte fragments to bounded Hello or message frames and back | Split at every byte. Cover coalesced frames, raw LZ4 blocks, false sizes and truncation. |
| Session rules | Events and clock ticks to permitted messages, timers and close decisions | Replay Hello, rejected identities, premature requests and ClusterConfig changes without sockets. |
| Block map | File bytes to offsets, sizes and SHA-256 hashes | Compare empty files, size transitions and short final blocks with stock indexes. |
| Version vectors | Counters to partial order, merge and local advance | Compare against a map model. Test concurrent edits and merge in either order. |
| Reconciliation | Per-device versions and metadata to a desired state and conflict actions | Permute three peers. Check edit versus delete, simultaneous edits and identical content against stock behavior. |
| Index exchange | Per-folder and per-device index IDs, sequences and batches to a peer view | Replay replacement, updates, disconnects and resets. Never advance a cursor past durable data. |
| Paths | Local names to NFC wire paths and back | Test decomposed names, case collisions, absolute paths and parent components on both hosts. |
| Ignore rules | Ordered `.stignore` rules and includes to match, delete and traversal decisions | Compare with stock scans. Cover negation below an ignored parent, include cycles and case flags. |
| Scanner | Prior entries and filesystem observations to local changes | Distinguish an absent file from a failed walk or a lost `.stfolder` marker. Only confirmed absence can cause a deletion. |
| Transfer planner | Desired blocks, local sources and peer availability to bounded requests | Reorder responses, lose a peer and inject a bad block. Check request IDs and bytes in flight. |
| File operations | Authorized relative paths and verified blocks to a complete file | Use disposable trees. Test symlink swaps, concurrent local edits, disk exhaustion and crashes around rename. Confine reads and writes to the share. |

Device IDs, message fixtures, block maps and version vectors can start independently. The frame tests can use opaque payloads before the message descriptors exist. `testingx` can hold the fixtures and fuzz inputs.

## Proposed scope

The initial target is Syncthing v2.2.0. The current Linux daemon shares `code` with the Mac and DiskStation, and `pi-agent` with the Mac only. Both folders use send and receive mode, permissions, automatic normalization and filesystem watches. Both observed peer connections used direct WAN TCP. That snapshot does not establish how either peer became reachable.

The Linux index occupied 3.2 GiB at inspection. The `code` database held about 2.9 million distinct names and 7.5 million per-device rows. Neither count represents live local files. A rescan recovers present bytes, not prior version vectors or deletion records. A full peer index alone does not resolve that ambiguity.

### Milestones and exit tests

1. **Proof of concept: pull one file from stock Syncthing.** Two fresh identities share one disposable folder over a fixed loopback TCP address. Syncomatic dials with TLS 1.3. Both sides exchange Hello, authenticate the peer and exchange ClusterConfig and indexes. Syncomatic requests a multi-block file with a short final block, verifies each hash and renames a temporary file. The output matches the source byte for byte. A wrong device ID yields no folder metadata. A corrupt response leaves no final file. No database, watcher, discovery or live credentials enter this test.
2. **Two-way sync in a sandbox.** Either peer can dial. A scan on either side propagates creates, edits and deletions. Concurrent edits preserve both copies. A restart after an offline deletion does not resurrect the file. A crash between rename and database commit does not create a new local edit.
3. **Linux and Mac working trees.** Both hosts pass the same directory, symlink, permission, normalization, ignore and case-collision tests. Watch loss converges through a rescan. A missing folder marker stops the folder. A third stock peer receives only the folders it shares.
4. **Replacement rehearsal.** A representative copy of the tree converges after disconnects and restarts over the intended WAN route. Compare cold scan time, idle CPU, peak RSS, index size and reconnect traffic against stock on the same tree. A cutover and rollback rehearsal preserves offline changes and deletions. No two daemons use one identity at once.

### Decisions before implementation expands

- **First transfer:** The proposal pulls a file. A sender-first proof instead tests our scanner and block server without any remote writes to our tree.
- **State and migration:** The sandbox starts with fresh test identities. Identity reuse and history import need a separate cutover design.
- **WAN:** The replacement rehearsal needs tests for direct QUIC, TCP fallback, discovery and relay access.
- **Operations:** A native config and CLI are enough for the sandbox. The replacement needs an inventory of callers that depend on Syncthing XML, REST or service conventions.

Parallel connections, encrypted folders, version archives, ownership, extended attributes and a web GUI are outside the proposed first replacement.

## References

- [Block Exchange Protocol](https://docs.syncthing.net/specs/bep-v1.html) and [v2.2.0 wire schemas](https://github.com/syncthing/syncthing/tree/v2.2.0/proto)
- [Device IDs](https://docs.syncthing.net/dev/device-ids.html) and [ignore rules](https://docs.syncthing.net/users/ignoring.html)
- [Local discovery](https://docs.syncthing.net/specs/localdisco-v4.html) and [global discovery](https://docs.syncthing.net/specs/globaldisco-v3.html)
