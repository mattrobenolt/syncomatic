# Sync-O-Matic

Syncomatic is a personal Zig project. The goal is to replace Syncthing on Linux and macOS, one host at a time. Stock Syncthing must remain a peer throughout the transition.

This is a scope proposal. The library names below describe possible homes, not commitments to new repositories.

Status: the main `syncomatic` executable still prints help. A separate pull client (`zig build pull`, `just interop`, `zig build pull-test`) has a verified Milestone 1 one-file pull proof. It pulls from stock Syncthing v2.2.0 on Linux over loopback TCP. The verified two-way sandbox is current on Linux: one-shot `--sync` and `--listen` modes for one bounded nested two-way round and `--watch` over one persistent connection. The Linux `--watch` clean connected tick uses the git-pinned `stdx.fswatch` to skip quiet ticks and refresh hinted paths in place, with full-scan fallback under `edit.lock`. The sandbox packs complete history records into one append-only file. These pull-client modes are not a daemon.

## Gaps in baskingspot

| Primitive | Proposed home | What proves it works |
| --- | --- | --- |
| Path globs | Candidate `glob` library | A compiled match respects separators, `**`, classes, alternatives and escapes. Adversarial patterns stay within a fixed work budget. |
| Recursive filesystem events | `baskingspot/fswatch` from the git-pinned `stdx` commit, plus the standalone `src/fswatch` Linux reference. | Linux `--watch` skips quiet ticks and scopes hinted refreshes with `stdx.fswatch`, with full-scan fallback on ambiguity, rescan or loss. The local Linux reference keeps its own disposable-tree tests and benchmark. The pinned `stdx` commit includes a macOS backend, but no macOS runtime has run. |

Two earlier gaps are closed in the pinned dependencies. `stdx` is git-pinned to `ecaf7db` (not a release) and packages the unpadded RFC 4648 Base32 codec as `stdx.base32.rfc4648`: 32 bytes produce 52 uppercase symbols and decode rejects nonzero tail bits. Syncomatic's device ID parser uses it and owns the four check digits and display groups.

The same pin provides `stdx.fswatch`. `src/fswatch` remains a standalone Linux reference for its own tests and benchmark, not the watcher used by `--watch`.

`stdx` `ecaf7db`, `tls` `000b427` and `compress` `558c453` are git-pinned in `build.zig.zon`. `compress` needs the pin because its raw LZ4 block decoder is not in a release tag. `tls` uses its default native crypto backend and exposes `leaf_fingerprint` identity for client and server roles. This is the SHA-256 of the exact leaf DER after proof of key possession. The pull proof uses the client policy to pin its peer before exchanging BEP. Syncomatic owns the allowlist. Discovery HTTPS still needs its own server trust policy. `compress` supplies the raw LZ4 block decoder for BEP metadata.

The watcher reports hints, not an exact change log. Syncomatic owns debounce, ignore rules, scan schedules and reconciliation. The glob library knows nothing about `.stignore` precedence or directory pruning.

Isolated Linux arm64 Neoverse V3 `fast` baseline over a disposable 1011-directory, 1000-file tree for the standalone local Linux reference (`src/fswatch`): registration plus teardown 19.16 ms, drained `next` 319 ns, and overwriting 64 distinct files plus drain and validation 1.044 ms. Reproduce with `zig build watch-bench -Doptimize=fast && zig-out/bin/watch-bench`. These measure the local reference only, not the pinned `stdx.fswatch` backend used by `--watch`. They make no sync performance claim.

### No new library yet

- **Storage:** Use the [grouped index with sparse checkpoints](STORAGE.md) for three-device metadata. SQLite remains a test control. Peer cursors commit with the corresponding rows. Full BEP records and persistent device slot assignments remain open.
- **Self-signed certificates:** The pinned `crypto` `343f719` exposes `x509.selfSignedDer` (`src/x509.zig`). Syncomatic has not integrated it yet. The pull proof reads disposable identities from `syncthing generate`.
- **Codecs:** `protobuf`, `compress.lz4` from `compress` `558c453`, `crypto.sha2` and `text.normalize` cover the underlying formats. The pull proof exercises protobuf framing and raw-LZ4 metadata decode. Other combinations remain unproven.

## Transport and I/O targets

Linux and macOS are the only targets. Prefer `baskingspot/quic` for direct BEP when both peers support it. Keep TCP with `baskingspot/tls` for interoperability and fallback. The verified fixed-loopback TCP proof isolates the wire format from transport work. An early independent QUIC test must prove peer identity and bidirectional block exchange with stock Syncthing in both connection roles.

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

### Roadmap and exit tests

1. **Verified proof of concept: pull one file from stock Syncthing (done).** Two fresh `syncthing generate` identities share one disposable send-only folder over fixed loopback TCP `127.0.0.1`. Syncomatic keeps no persistent database. The stock daemon uses a temporary home with watching, discovery and relays disabled. Syncomatic dials TLS 1.3, pins the peer leaf SHA-256 and `bep/1.0` ALPN, then exchanges Hello, ClusterConfig and Index. It verifies every block hash and final length before a non-overwriting publish.
   - **Scope:** one nonempty printable ASCII basename and a nonempty file up to 1 GiB. Interop exercised 262181 bytes, and `TestPullLatency` exercised 4,194,341 bytes on Linux. Larger payloads, non-ASCII names, subpaths, empty files, macOS, other transports and session controls are untested.
   - **Evidence:** On Linux, six consecutive `just interop` runs pulled the same 262181-byte file (two 128 KiB blocks plus a 37-byte tail) from stock Syncthing v2.2.0 byte for byte. No temporary leftovers remained. A second pull over an existing destination failed with `PathAlreadyExists` and preserved it.
   - **Negative cases:** Tests use a Go TLS peer, not stock Syncthing. A wrong device ID fails with `PeerMismatch` before any BEP bytes. A corrupted tail block fails with `BlockHashMismatch`. Neither leaves final or temporary files.
   - **Limits:** The Go harness bounds each pull process (45 s stock, 15 s negative) and fake-peer I/O (10 s). Standalone `syncomatic-pull` sets socket timeout `.none` and has no session deadline.
2. **Two-way sync in a sandbox (current, verified).** Either peer can dial. A scan on either side propagates creates, edits and deletions. Concurrent edits preserve both copies. A restart after an offline deletion does not resurrect the file. A crash between rename and database commit does not create a new local edit.
3. **Linux and Mac working trees (next).** Both hosts pass the same directory, symlink, permission, normalization, ignore and case-collision tests. Watch loss converges through a rescan. A missing folder marker stops the folder. A third stock peer receives only the folders it shares. Proposed next exit target: folder-owned state independent of the connection, incremental metadata updates checked against a full-scan oracle, cooperative `edit.lock` removal and a disposable Linux/macOS multi-peer 100k-path test that also compares the packed history.
   - **Folder state:** `--watch` folder state outlives TLS sessions. `Folder` in `src/pull/folder.zig` borrows the share and state handles, owns the locks and identity, and opens `History` for offline passes before dial and between retries while stock is unavailable. Those passes persist offline revisions and tombstones, hold `edit.lock` across scans and publication, keep generation rules consistent and never reconcile stale peer rows offline. The CLI enables `Folder.monitor` from the git-pinned `stdx.fswatch` before the first offline pass. `--sync`, `--listen` and pull remain one-shot without a watcher.
4. **Performance/runtime, WAN and migration (later).** A representative copy of the tree converges after disconnects and restarts over the intended WAN route. Compare cold scan time, idle CPU, peak RSS, index size and reconnect traffic against stock on the same tree. A cutover and rollback rehearsal preserves offline changes and deletions. No two daemons use one identity at once.

### Stock workload baseline

On launchpad, stock Syncthing v2.2.0 on Linux arm64 ran for about 37.5 h and was sampled on 2027-01-01. No live paths or IDs are recorded.

The large share held 623,790 files, 125,940 directories, 1,333 symlinks and 1,407,693 local tombstones. Both shares reported zero items needed.

REST `/metrics` for the large share recorded 1,580 scans, 265 million items scanned, 164 million `GetDeviceFile` and 1.45 billion `lstat` calls. Among the last 1,000 disk events across both shares, 574 were worktree deletions.

A 12 s REST pprof attributed 86% of samples to the walk, including 40% to `CurrentFile`. A separate 7 s profile attributed 85% to `scanSubdirsDeletedAndIgnored`, including 45% to `TraversesSymlink`.

Process RSS was 612 MiB, while the service cgroup showed 1.72 GiB file and 1.20 GiB reclaimable slab plus anon. A post-GC sampled heap was about 206 MiB, including at least 152 MiB in `notify`.

These are observations from one stock deployment and a target for a disposable worktree-churn baseline, not a head-to-head syncomatic result.

### Sandbox modes

On Linux, `syncomatic-pull --sync CERT_PEM KEY_PEM PEER_DEVICE_ID PORT FOLDER SHARE_DIR STATE_DIR` dials a fixed loopback port. `--listen ...` accepts one connection there instead. These one-shot modes keep one bounded nested two-way round with stock Syncthing over `127.0.0.1` TLS using a pinned leaf and `bep/1.0` ALPN. Each session uses a fresh local index ID and no peer cursor. It receives the peer's full index and announces its complete local index.

The Linux-only `--watch CERT_PEM KEY_PEM PEER_DEVICE_ID PORT FOLDER SHARE_DIR STATE_DIR` mode dials stock Syncthing v2.2.0 on loopback `127.0.0.1`. It uses TLS with a pinned leaf and `bep/1.0` ALPN. It keeps one PID and one TLS connection across local changes and remote updates. The normal delay is 1 s for a dirty session and 2 s otherwise. Full stock batches extend the wait. After a quiet tick, filesystem activity can wake a clean session early. Between passes, 1 s receive polls and 30 s pings watch for messages. A silent peer fails after 180 s, and each block response wait has its own 180 s deadline even while other traffic arrives.

Before the first offline pass the CLI enables `Folder.monitor`, a `Monitor` over the git-pinned `stdx.fswatch` that fails on startup rather than degrading. Every connected tick runs `Monitor.plan` under `edit.lock` after generation and binding-marker checks, draining bounded watcher batches. A `.quiet` plan on a clean session releases `edit.lock` and prints the usual tick line with zero counters. A `.quiet` plan on a dirty session reconciles saved rows with an empty scope and no filesystem scan, falling back to full only when a remote action needs one.

Path and subtree hints become a `.paths` plan of bounded, validated, deduplicated prefixes in the work arena, retaining unchanged rows outside them. Under the lock, a scoped pass checks the open `History` against the private files. It persists local changes only if all remote actions stay `keep` and no recovery, ignore transition or ambiguity requires a full scan. Otherwise it returns `FullScanRequired` and the caller runs a full scan. Hint overflow or invalid hints, `.rescan`, missing or non-directory ancestors, invalid baseline rows or ignored live rows, overlapping prefixes, missing live parents and any regular file with `nlink > 1` seen during scoped inspection also force a full scan.

A `.full` plan runs a full scan, as do the first tick, every 300 s on the monotonic `.awake` clock and `.rebuild` or `ReadFailed` loss, which recreates the watcher before scanning. `.root_changed` is terminal and `Canceled` propagates. Demand stays latched so `scanned` clears a full demand, `refreshed` clears paths only, and an unacknowledged path plan escalates to full.

Offline, initial and retry passes still scan. `Folder.generation` and `openHistory` fail `RootChanged` when the watched path or borrowed share no longer matches the pinned root.

A single regular-file overwrite can use only the two verified records for that path. Other scoped passes still read, verify and compare all local and peer rows. Writes through `mmap` or outside hardlinks can escape watcher notice until the 300 s fallback.

When a full clean scan in scratch matches the advertised snapshot, the tick skips `History` reopen, sweep, reconciliation and announce. A changed local scan reuses the observed view on its first reconciliation attempt.

The first reconcile per connection prints `watch ready received=N sent=N requested=N reused=N`. Later passes print `watch tick` with the same counters. Counters are decimal totals since connection start or the prior line. `received` and `sent` count index rows. `requested` and `reused` count block bytes. Diagnostics use stderr.

Restarts keep the stock config unchanged and resume both directions. A changed raw `.stignore` rotates the local generation and reconnects. A clean client restart reports zero ready counters. A stock restart resumes with the same client PID and a new TLS connection.

Failed or canceled streams are discarded and never reused. Retryable errors keep the PID and reconnect with backoff from 100 ms to 5 s. Backoff resets after an attempt lasts 60 s. Authentication, sequence and storage errors fail instead of retrying. Handshake protocol errors retry at most three times consecutively.

One-file pull and sandbox staging (`--sync`, `--listen` and `--watch`) share an 8-slot sliding request window. At most eight requests and 1 MiB of requested response bytes may be in flight. An empty window also admits one validated oversized legacy block alone, within the 16 MiB response limit, for the one-file pull path. Requests issue in block order and refill as replies are accepted. Replies may arrive in any order. Each reply is matched by request ID to its issued block. It is verified for length and hash and written at that block's offset. On a remote error response, staging stops issuing and drains every outstanding reply before returning the error. A watch retry keeps monotonic request IDs. There is no cross-file scheduling.

Measured on Linux arm64 with a `-Doptimize=fast` build. Each binary ran a direct warmup pull before a measured 4,194,341-byte pull. The pull used stock Syncthing v2.2.0 and a loopback proxy. The proxy adds 40 ms only to stock-to-client traffic. Three alternating runs per binary recorded process duration. Serial commit `2b935bc` measured 2743, 2785 and 2443 ms (median 2743 ms). The new window measured 1385, 1361 and 1349 ms (median 1361 ms). Reproduce with:

```sh
cd tools/bepref
SYNCOMATIC_LATENCY=1 SYNCOMATIC_PULL=/absolute/path/to/binary go test -v -count=1 -run '^TestPullLatency$' ./interop
```

Run against either fast binary. These fixed-loopback measurements under an injected delay make no WAN claim.

Idle watch cost was measured on Linux arm64 with a `-Doptimize=fast` build against stock Syncthing v2.2.0. The fixture held 1500 files of 10 KiB each (1516 paths including directories). One run each of baseline `916494e` and quiet-gate `5df6769` recorded five quiet ticks, about 10 s per run. Baseline `916494e` still performed a full exact scan on every quiet tick.

Client `/proc` counters from baseline `916494e` to `5df6769`: `rchar` 76,801,240 to 1,230, `syscr` 15,015 to 20, `utime`+`stime` 9 to 0 ticks, and VmHWM 39,400 to 39,848 KiB. `rchar` and `syscr` are process I/O counters, not physical disk reads. VmHWM is a peak resident high-water mark, not an RSS improvement. This is one run each, not a distribution.

Reproduce by building each checkout with `-Doptimize=fast` and running the harness from `5df6769` against either binary. That guard fails when five quiet ticks read 1 MiB or more of `rchar`.

```sh
cd tools/bepref
SYNCOMATIC_IDLE=1 SYNCOMATIC_PULL=/absolute/path/to/binary \
  go test -v -count=1 -run '^TestWatchIdleCost$' ./interop
```

Worktree churn was measured on Linux arm64 with a `-Doptimize=fast` build against stock Syncthing v2.2.0. The disposable fixture seeded stock with a 16 MiB unrelated tree (16 files of 1 MiB in one directory), a 600-file worktree in 6 subdirectories (607 tracked paths including the worktree root), and a 1024-byte editable file. Under one `edit.lock` window the harness deleted the 607 worktree paths and edited that file, then repeated the measurement for a single edit of the same file. One run each of baseline `5df6769` and this change used the identical new `TestWatchWorktreeChurn` harness, summing client `/proc` counters and elapsed time through two quiet ticks.

The harness checks sent row counts, zero client payload bytes and under 8 MiB `rchar` per round. It intentionally fails baseline `5df6769` after logging because a full scan reads the 16 MiB unrelated tree.

Worktree delete plus edit: `rchar` 35,740,104 to 2,190,576, `syscr` 24,215 to 23,895, elapsed 8570 to 8578 ms, 608 rows sent and 608 received, with no requested or reused bytes. Next single edit: `rchar` 34,945,181 to 1,399,473, `syscr` 15,332 to 15,042, elapsed 8313 to 8298 ms.

`rchar` and `syscr` are process I/O counters, not physical disk reads. These are one run each, not a distribution, and elapsed time did not improve while `syscr` fell only slightly, so this makes no latency or physical disk claim. The `rchar` drop reflects skipped full-tree walks and file hashing. At that revision, each scoped pass reopened `History`, verified the whole pack and compared full rows.

Reproduce by building each checkout with `-Doptimize=fast` and running the same harness from this change against each binary:

```sh
cd tools/bepref
SYNCOMATIC_CHURN=1 SYNCOMATIC_PULL=/absolute/path/to/binary \
  go test -v -count=1 -run '^TestWatchWorktreeChurn$' ./interop
```

The buffered pack reader trades more logical bytes for fewer read calls. It verifies each payload even on a window hit. Exact row reservations reduce unused arena space. The pack format and recovery checks stay the same.

One repeat of the churn fixture against `124b111` gave these client results:

| Round | `syscr` before → after | `rchar` before → after | Elapsed ms before → after |
| --- | ---: | ---: | ---: |
| Delete and edit | 23,895 → 13,192 | 2,190,576 → 3,515,417 | 8578 → 8543 |
| Single edit | 15,042 → 6,302 | 1,399,473 → 1,805,217 | 8298 → 8292 |

Five quiet ticks took 20 reads and 1,240 logical bytes. The client peak fell from 35,936 to 25,968 KiB in the idle test.

### Experimental Linux metadata scale

The separate `pull-scale` build permits 102,400 tracked paths and 524,288 pack records. Watch mode limits persistent index allocations to 1 GiB and the temporary workspace to another 1 GiB. The 32 MiB live content limit and 256 MiB pack limit still apply. Ordinary builds retain the 4096-path limit. Use fresh disposable state for each build. One-shot modes still use a 128 MiB arena and do not target this scale.

```sh
zig build pull-scale -Doptimize=fast
cd tools/bepref
SYNCOMATIC_100K=1 SYNCOMATIC_PULL="$PWD/../../zig-out/bin/syncomatic-pull-scale" \
  go test -v -count=1 -timeout=26m -run '^TestWatchHundredK$' ./interop
```

The fixture contains 992 directories and 99,008 files. Only 990 files carry data, all with the same eight bytes. This tests metadata, not representative worktree contents or block throughput. Stock can reuse identical files. Each client block request still searches advertised names linearly. Index those names before a distinct-content benchmark.

One Linux arm64 run against stock v2.2.0 took 417.77 s. The first column measures time until the harness observed stock REST readiness. For the stock edit, the harness first waits for a client traffic tick. The second column includes two quiet ticks and exact checks of both trees. Initial time includes startup. Neither column measures isolated network latency.

| Stage | REST ready | Verified | Client `rchar` | Client `syscr` | Rows sent / received |
| --- | ---: | ---: | ---: | ---: | ---: |
| Initial | 379.073 s | 383.181 s | 10,275,580,164 | 5,790,364 | 100,000 / 100,000 |
| Local edit | 4.001 s | 10.602 s | 252,129,097 | 205,228 | 1 / 1 |
| Stock edit | 3.531 s | 9.847 s | 378,206,159 | 407,848 | 1 / 1 |
| Client restart | 4.320 s | 9.875 s | 330,017,483 | 406,692 | 0 / 0 |

Both edits used the original connection. The stock edit requested 19 bytes. Restart requested none. Client peak RSS reached 1,114,864 KiB against 114,872 KiB for stock. The two processes did different work. An earlier scratch build with larger arenas reached 2,017,636 KiB through the local edit. This is not a controlled comparison of allocator changes alone.

The local edit took 126,063,693 logical bytes before stock REST readiness and almost as many again for the echo. Profile the repeated pack and index reads before any increase to the ordinary limit. Retain digest checks and full observation before remote publication. The 100k fixture does not cover bulk deletes, conflicts or a stock-originated initial tree.

### Watch memory

The client retains the last successful announcement independently of the reconciliation arena. `advertised.Snapshot` owns sorted 32-byte rows and one pool for names, link targets and hashes. Lookup uses binary search. The caller supplies up to 64 block descriptors. Validated sizes and the fixed block size determine offsets and lengths. The snapshot omits platform data and vectors. It cannot authorize reconciliation or a deletion.

The client prepares the next snapshot before the first announcement write. Only a complete announcement replaces the previous snapshot. Commit `2381360` reused one arena for offline scans and connected passes. A second arena held hints, identity checks and full observations. The folder workspace below replaces that pair.

The Linux arm64 baseline `d544d9e` reached 222,600, 647,368 and 1,114,864 KiB peak RSS at 10k, 50k and 100k paths. The smaller fixtures use the same directory fanout and payload frequency as `TestWatchHundredK`. A diagnostic build recorded the fixed allocator cursor at each stage. The cursor measures reserved bytes, not RSS. Each `FileInfo` occupies 528 bytes before variable data.

| 100k local edit on `d544d9e` | Additional arena bytes |
| --- | ---: |
| Identity, hints, index and pack open | 107,109,216 |
| Peer decode | 79,946,368 |
| Local decode and active rows | 138,251,968 |
| Peer validation and active rows | 56,076,824 |
| Scoped refresh | 66,716,532 |
| Local comparison | 35,261,572 |
| Preflight | 38,042,056 |
| Persistence | 104 |

The arena reached 521,404,640 bytes for the local edit and 584,164,392 bytes for the stock edit. Repeated full-size arrays dominate. A slab with individual frees cannot retire the previous pass while the block server borrows its rows. The independent snapshot removes that lifetime dependency.

The same 100k test at `2381360` with independent snapshots reached 681,032 KiB client peak RSS and 117,640 KiB stock peak RSS. The test took 429.56 s. Local edit reads remained high at 249,654,647 logical bytes. These single runs support a memory claim, not a speed claim.

#### Folder workspace and index allocation

`watch_memory.Storage` charges live bytes for the index and pack maps. At `543022b` the process allocator handled every request. A failed request leaves the charge intact. Map growth and journal replay can reclaim old buffers immediately. The quota excludes child allocator overhead, transport buffers and the independent announcement snapshot.

`watch_memory.Workspace` reserves one fixed buffer. The scratch allocator records its high-water mark even when the last allocation shrinks or the caller frees it. Index messages borrow space above the active reconciliation cursor. After synchronous acceptance the caller restores the previous object buffer and rewinds to that cursor. Only the durable maps and the independent snapshot survive a complete reset.

Linux uses a private anonymous mapping. After offline work or a clean quiet tick, `stdx.pages.release` discards whole unused pages above a 2 MiB warm prefix. This avoids repeated page faults between active passes. Other platforms use the supplied allocator without page discard. A slab requires individual returns for temporary data that dies together. A general bump arena alone retains obsolete index buffers. The two lifetimes need different rules.

The engine compacts decoded local and peer arrays in place. A plan with only `keep` actions still checks topology, aliases and budgets but needs no second simulated tree. If any peer action changes a row, the complete simulation still runs.

Linux arm64, fast, stock v2.2.0, one run per size. RSS and peak are client KiB after the stock edit and two quiet ticks. Restart uses a new process. The smaller fixtures use 9,900 or 49,503 files, respectively, and 100 files per subdirectory. The client edits file `paths / 2 + 1` and stock edits the next file.

| Paths | `d544d9e` peak | Split peak | Split quiet RSS | Restart quiet RSS |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 222,600 | 85,584 | 19,772 | 14,552 |
| 50,000 | 647,368 | 268,344 | 64,156 | 43,780 |
| 100,000 | 1,114,864 | 507,892 | 124,256 | 93,260 |

The 100k run took 448.42 s. Stock reached 107,332 KiB peak and 83,408 KiB quiet RSS. The local edit still cost 252,180,427 logical bytes through its echo. The 10k to 100k difference implies about 1,189 resident bytes per added path after the stock edit, versus 4,805 at peak. These slopes exclude a constant intercept, not a measured breakdown of process overhead.

#### Compact rows and pooled index allocations

`153e25b` moves optional platform data out of the 528-byte wire row. The internal row fits in 240 bytes. Both the pack and the network still use the full protobuf schema. Only present platform values need a separate allocation. Each outbound batch uses at most 1,001 wire rows on the stack.

On Linux, `Storage` uses `stdx.heap.SizeClassPool` for requests up to 8 KiB with alignment up to eight bytes. Quotas below 64 MiB bypass the pool. The pool reserves a quarter of the quota, at most 128 MiB, on first use. The last pooled free releases the entire mapping. Other requests and pool failures fall back to the process allocator. Both paths charge requested bytes, not class sizes or unused capacity. Pooled blocks cannot change size in place because the original size selects the free list.

The same 100k test isolated each change against `543022b`. Compact rows alone used 386,476 KiB peak and 116,104 KiB quiet. The pool alone used 478,920 KiB peak and 95,356 KiB quiet. The table shows both changes together under the same conditions as the split test.

| Paths | Peak KiB | Quiet KiB | Restart quiet KiB |
| ---: | ---: | ---: | ---: |
| 10,000 | 72,616 | 17,732 | 14,400 |
| 50,000 | 195,496 | 46,680 | 43,644 |
| 100,000 | 364,636 | 94,208 | 92,704 |

The 10k to 100k slope is 870 bytes per path at rest and 3,323 at peak. The implied intercepts are 9 MiB and 39 MiB, not direct measurements. The 100k run took 463.43 s. Stock used 101,968 KiB quiet and 115,228 KiB peak. A single run does not establish a speed difference.

The local edit and echo cost 252,071,255 logical read bytes. The stock edit cost 378,143,968 for 19 payload bytes. Before any limit increase, measure a bounded merge over verified index rows instead of full local and peer arrays. Preserve alias checks, pending intents and complete preflight before publication.

#### Retain verified index state across scoped passes

After a successful sweep, watch records file metadata before it releases `edit.lock`. `backing.zig` checks the active base, head, pack, Store lock and private directories against this record. A mismatch stops the session. These checks detect unexpected changes under the private single-writer contract. They do not prove file integrity.

Between passes, each peer batch checks the record before acceptance and refreshes it after persistence. During reconciliation the record is absent until the next successful sweep. Scoped passes without a record reopen `History`. Retries and fallback to a full pass still reopen it before any remote publication.

For slots with at least 1,024 rows, `History.scanSlot` sorts 40-byte descriptors by pack offset. It verifies each payload digest and places the decoded row at its original ordinal. A separate index scan checks each name and sequence. If descriptor allocation fails, the direct path reads in name order.

The same Linux arm64 fast 100k fixture compared `3b634e9` with both changes against stock v2.2.0. Each stage includes two quiet ticks and exact tree checks. Values are client logical read bytes and calls from `/proc`, not physical I/O.

| Stage | Bytes before | Bytes after | Calls before | Calls after |
| --- | ---: | ---: | ---: | ---: |
| Initial | 11,258,665,856 | 3,362,412,142 | 6,362,595 | 600,194 |
| Local edit and echo | 252,071,255 | 76,021,804 | 205,227 | 4,665 |
| Stock edit | 378,143,968 | 206,347,976 | 407,848 | 108,428 |
| Restart | 329,963,598 | 334,000,048 | 406,692 | 307,843 |

The local edit took 10.409 s before and 10.574 s after. CPU ticks fell from 250 to 229. Restart read 1.2% more bytes with read-ahead. Peak RSS rose from 364,636 to 366,488 KiB. Neither elapsed time nor peak memory improved in this run.

#### Release alias and topology scratch before publication

`tree_plan.order` reserves the result before it builds temporary indexes. `Workspace.scope` rewinds each temporary region after its last use. A failed plan also releases the result. Other allocators retain their existing lifetime rules. Tests overwrite the reclaimed bytes and check that the input names and result order survive.

Against `b32f84d`, peak RSS fell from 366,488 to 312,924 KiB on the same 100k test. The local edit and echo took 10.530 s, with 75,956,264 logical read bytes and 4,661 calls. The stock edit took 9.681 s, with 206,259,983 bytes and 108,424 calls. Restart transferred no rows or blocks. The test took 408.20 s. These single runs do not establish a latency improvement.

#### Single-file overwrite and peer echo

A complete pass can authorize a point update if all peer decisions are `keep` and no ignore rules or invalid local rows intervene. The session retains the highest local sequence and each side's live byte count. It discards these totals on errors, history renewal, ordinary reconciliation and unexpected peer batches. No certificate survives a restart.

Under `edit.lock`, watch checks the generation, marker, private files and recovery evidence. One hint must resolve to a regular file that already exists in both indexes. The client verifies both packed rows and hashes the observed file without symlink traversal. Multiple links, missing components or type changes cannot take this path. Names and topology stay fixed. The ordinary vector decision must still select `keep` before and after the edit.

The client checks the new byte total and snapshot capacity before it saves the row. It releases the lock before announcement. Only a successful announcement replaces the advertised row. The snapshot has 64 KiB of extra hash space for growth. A matching one-row `IndexUpdate` still commits the mirror and cursor before the client checks the echo. The mirror caches the row count with its cursor, before any invalid or unknown rows drop out of the active view.

Only a quiet local scope and a verified equal version with equivalent content permit the echo shortcut. The next ordinary pass sweeps the pack. Watch stops the shortcut after 32 overwrites or 1 MiB of pack growth, or near either pack limit. These limits do not postpone the periodic scan. Remote publication always requires full preflight.

For the repeated overwrite test, add `SYNCOMATIC_100K_REPEAT=1` to `TestWatchHundredK`. The harness checks the target on stock every 50 ms after the local write. It measures destination visibility separately from REST status, echo receipt, two quiet ticks and both exact tree checks. Each local stage must send and receive one row and read less than 1 MiB on the client.

On Linux arm64 with stock v2.2.0, the fast `93e3708` binary read 76,026,055 logical bytes in 4,665 calls for the first 20-byte overwrite and echo. The point update read 9,817 bytes in 24 calls. The destination first matched after 3.150 s and 1.851 s respectively. The baseline ran under memory pressure. Do not infer a general speedup from this pair.

The repeated run took 526.09 s. Payloads ranged from 20 to 143,360 bytes, with growth, a same-size replacement and a shrink. The seven changes read 3,444 to 296,641 bytes each. Median visibility was 1.900 s. The subsequent stock edit still read 206,752,631 bytes on the client. Restart transferred nothing. `src/pull/overwrite_test.zig` compares prepared rows and aggregate counts with ordinary scoped reconciliation.

### Watch latency on Linux

Only a clean session with a valid overwrite baseline and no outstanding echo can use an early wake. An ordinary reconciliation or full scan disables it until the next clean, quiet tick. This limits repeated full scans during temporary file churn. A point update retains eligibility after its echo.

`Inbox` waits for the peer frame or a readable watcher descriptor. It allows 20 ms for adjacent hints and preserves a partial peer frame. Only the monitor consumes events under `edit.lock`. Lock retries service peer traffic at 50 ms intervals.

The readiness probe depends on Zig 0.17.1 `Io.Threaded`. A finite `operateTimeout` polls the descriptor before an empty read returns zero without a syscall to read data. On a runtime upgrade, run the quiet descriptor and unread data tests in `src/pull/inbox.zig`.

For the small control, run `zig build pull -Doptimize=fast` from the repository root. From `tools/bepref`, run `SYNCOMATIC_WAKE=1 SYNCOMATIC_PULL="$PWD/../../zig-out/bin/syncomatic-pull" go test -v -count=1 -run '^TestWatchWake$' ./interop`. The test polls at 50 ms intervals. It measures the first client report with one sent row separately from exact bytes at the destination.

Against `4bf19d1`, the first five 1 KiB overwrites on the 100-file fixture showed a median client report time of 50 ms versus 2,050 ms. Exact stock bytes appeared after 1,050 ms versus 3,050 ms. These are poll observations, not transport timings. Both versions processed 100 temporary writes in five seconds without a row transfer. The wake version ran three ticks instead of two and read 23,238 logical bytes instead of 19,108. Both recorded zero CPU ticks in that window. A subsequent tracked edit reached stock in 2.100 s on the wake version.

The same seven overwrites on the 100k fixture above reached the destination in 1.050 to 1.051 s each. The median was 1.051 s versus 1.900 s. The first edit and echo read 9,804 logical bytes in 24 calls. The longest read total was 296,628 bytes. The first stage took 7.344 s with the quiet ticks and tree checks. Restart transferred nothing. A stock edit still cost the client 204,741,185 logical bytes.

A poll can return just before its timeout. A third one-second wait extended five idle ticks to 13.998 s in the first test. The final wait now uses the time left before the deadline, with a 2 ms minimum. Five idle ticks took 10.005 s versus 10.001 s, with 20 read calls and zero CPU ticks in both runs.

### Writer contract

External local edits are allowed between reconciliation passes only under `STATE_DIR/edit.lock`. The client creates this file after its first `History.open`. A writer opens the existing file and holds an exclusive advisory flock across local edits and forced stock scan. The client holds the same lock across generation check, offline scan, reconciliation and incoming transfers. Between passes it serves requests without the lock. It may also serve while waiting for `edit.lock` and interleaved during block transfer. Concurrent uncooperative writers are unsupported. The watch harness edits under the lock and forces stock scans through loopback REST. Watch shares the sandbox limits and assumptions below. macOS sandbox coverage is TODO.

Share and state directories must exist, be absolute, share a filesystem and not overlap. `STATE_DIR` must be private and initially empty. Use disposable directories, fresh `syncthing generate` identities and a `.stfolder` directory in the share. Never use a live share or production key. Do not edit share files during a one-shot round. Shares, state and identities persist between rounds and restarts. Tests cover process crashes, not power loss.

Scope and limits:
- Regular files, directories and relative symlinks with NFC names and `0o777` mode bits on files and directories. No ownership, xattrs, ACLs, restored times or encryption.
- 8 MiB per file, 128 KiB blocks, 64 blocks, 32 MiB live bytes and 4096 tracked names including tombstones and ignored history. Commit `5e031a8` published this bound.
- Paths up to 1024 bytes, 16 components of 255 bytes. Symlink targets relative, NFC, up to 1024 bytes, 16 components of 255 bytes and without `..`.
- Root `.stignore` is a non-symlink regular file of up to 64 KiB, 256 rules, 1024-byte patterns, 16 components and 255 bytes per component. Missing means empty. Invalid rules fail.
- Ignore syntax: blank lines, `//` comments, literal UTF-8, leading `/`, `*`/`?` in components, trailing `/` or `/**` for descendants only. Case-sensitive with Unicode trim and NFC. Ordinary matches ignore descendants, unrooted rules match any component. Includes, negation, options, escapes, classes, alternatives and other globstars are rejected.

Assumptions and failures:
- Paths are NFC UTF-8, without controls, backslashes, traversal, absolute or reserved names or case aliases. Unsupported entries fail.
- Wire permissions are masked to `0o777`, not rejected. Invalid stock rows are skipped after name and version checks. Empty-version tombstones mean unknown.
- Fail closed on missing/non-directory `.stfolder`, oversized trees/files/blocks/names, unsafe directory modes or symlink metadata, bad block maps, live type replacement, missing/non-directory parents and concurrent live type changes.
- Operations never follow symlinks or escape the share. Preflight rejects directory removal when children remain.

The [storage decision](STORAGE.md) covers slots, generations, cursors, markers, pack bounds, durability order and sweep scope.

`Tree.lean` proves every prefix-closed plan cut, including a crash cut, preserves valid parents under any parent relation when creation is parent-first, deletion child-first and endpoints are valid.

`Resume.lean` models latest-per-name resume from an exact snapshot at a cursor and any complete batch prefix. It proves latest rows after the cursor reconstruct the complete snapshot from an exact base. Sequences increase strictly per device and may have gaps. Tombstones are present values rather than absent rows. Generation resets and omitted tombstones are explicit counterexamples. The model excludes Zig, wire codecs and filesystems.

Stock Syncthing v2.2.0 coverage on Linux covers nested NFC creates, modes after restart, symlink retarget/delete, nested rename/delete, same-parent conflicts, private ignored payloads and crash recovery. No macOS runtime.

The sandbox interop tests run only when `SYNCOMATIC_PULL` is set, which `just interop` does. `just check` leaves it unset, so the Go interop tests skip there. The harness starts stock Syncthing in send-receive mode with rescan and watcher disabled. Convergence requires equal recursive trees including types, contents, symlink targets and low modes, then waits for stock to report idle over loopback REST. The one-shot client prints `ready requested=... reused=... served=...` after sending its final index. It keeps serving block requests until the harness terminates it. Crash tests use debug-only pause markers in `STATE_DIR`.

Watch tests edit shares under `edit.lock` and force stock scans through loopback REST. They require exact trees, stock idle and two consecutive quiet ticks. They assert one client PID and one `watch ready` line per connection. Tests cover stock restart, client restart, ignore-rule reconnects, clean resume, crash resume, edits after quiet ticks, moved trees and marker removal. They parse canonical stdout lines and keep stderr as diagnostics.

Zig tests compare scoped refresh against full-snapshot oracles on disposable trees, exercise monitor hint and fallback cases, and cover scoped reconcile restrictions.

`SYNCOMATIC_SEED` overrides the default seed `0x5eedc0de` for `TestSyncSeededOperations` and `TestWatchSoak`. `SYNCOMATIC_IDLE=1` and `SYNCOMATIC_CHURN=1` opt into `TestWatchIdleCost` and `TestWatchWorktreeChurn`, the idle and churn fixtures above. `SYNCOMATIC_HISTORY_MEASURE=1` enables `TestOfflineHistoryFootprint`. The 4096-path packed-history result and reproduction are in the [storage decision](STORAGE.md), and `TestWatchHundredK` covers the separate metadata fixture above.

`TestSyncMultiBatch` covers multi-batch sync, sparse edits and deletes, then an unchanged restart. The unchanged restart requires zero payload bytes and exact trees. `SYNCOMATIC_SCALE=1` expands it and enables `TestWatchRemoteSubtreeDeleteScale`. `TestWatchSoak` repeats seeded create, update, delete and rename rounds over 4096 paths. It requires `SYNCOMATIC_SOAK_ROUNDS=N`. Its internal timeout is 8 minutes plus 1 minute per round. Set the Go timeout above that.

```sh
zig build pull
cd tools/bepref
export SYNCOMATIC_PULL="$PWD/../../zig-out/bin/syncomatic-pull"
go test -v -count=1 -timeout 20m -run 'TestWatch(Continuous|LockService|RuleChange|CrashResume)$' ./interop
SYNCOMATIC_SCALE=1 go test -v -count=1 -timeout 20m -run 'TestSyncMultiBatch|TestWatchRemoteSubtreeDeleteScale' ./interop
SYNCOMATIC_SOAK_ROUNDS=8 go test -v -count=1 -timeout 20m -run TestWatchSoak ./interop
```

### Decisions before implementation expands

- **State and migration:** The sandbox starts with fresh test identities. History state version 3 rejects version 2 scratch state with no migration. Identity reuse and history import need a separate cutover design.
- **WAN:** The replacement rehearsal needs tests for direct QUIC, TCP fallback, discovery and relay access.
- **Operations:** A native config and CLI are enough for the sandbox. The replacement needs an inventory of callers that depend on Syncthing XML, REST or service conventions.

## Technical debt

| Liability | Consequence | Revisit or retire when |
| --- | --- | --- |
| `src/pull/history.zig` packs whole `FileInfo` protobuf records into one append-only file, and `open` verifies every record and payload digest ([storage decision](STORAGE.md)). | Packing is measured only at the 4096-path sandbox bound; version vectors and block lists are not interned, and reopen still reads every payload. | On the same 100k tree, compare inode count, peak RSS, cold start and warm restart against the `9d904ad` per-file baseline. |
| `edit.lock` is cooperative and reconciliation still needs the watch session ([storage decision](STORAGE.md)). | Uncooperative writers are unsupported and full folder decoupling is unfinished. | Concurrent-writer tests pass without `edit.lock` and reconciliation runs without a watch session. |
| One existing regular-file overwrite and its echo use verified point reads. Other changes still compare complete views. | Creates, deletes, simultaneous changes and remote publication still cost a tree pass. | Compare bounded batches with the complete oracle before any expansion. Preserve periodic scans for missed events. |
| `--watch` is Linux-only and sandbox bounds limit files, names and peers. | No macOS, multi-peer or representative-tree evidence. | Disposable Linux/macOS multi-peer 100k-path exit test passes. |
| History state is version 3 and disposable; it rejects v2 scratch state with no migration or identity reuse ([storage decision](STORAGE.md)). | A live folder cannot cut over or import history. | Cutover rehearsal proves identity reuse, history import and format migration with rollback. |

Parallel connections, encrypted folders, version archives, ownership, extended attributes and a web GUI are outside the proposed first replacement.

## References

- [Block Exchange Protocol](https://docs.syncthing.net/specs/bep-v1.html) and [v2.2.0 wire schemas](https://github.com/syncthing/syncthing/tree/v2.2.0/proto)
- [Device IDs](https://docs.syncthing.net/dev/device-ids.html) and [ignore rules](https://docs.syncthing.net/users/ignoring.html)
- [Local discovery](https://docs.syncthing.net/specs/localdisco-v4.html) and [global discovery](https://docs.syncthing.net/specs/globaldisco-v3.html)
