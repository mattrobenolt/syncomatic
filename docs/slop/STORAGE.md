# Storage decision: use the grouped index with sparse checkpoints

Use `@import("index").Store` as Syncomatic's internal metadata store. Keep SQLite and the full checkpoint implementation as controls. The choice covers the engine, not a stable disk format or a production cutover. The earlier experiments below explain the alternatives.

At 2,902,341 paths, 786,432 changes to a hot set took 3.52 s instead of 28.40 s. Scattered changes took 7.90 s instead of 30.62 s. The new layout reduced logical writes by 97% and 81%, respectively. The scattered workload still paused the writer for up to 1.91 s. Keep storage work off the network loop.

## Contract

`src/index/root.zig` exposes the store and index types without SQLite. `src/index_smoke.zig` exercises the public API. One writer owns a private directory and holds an advisory lock. The caller owns the directory handle. `Store.create` takes ownership of the initial sorted index on success. `Store.open` requires an existing store. `Store.view` borrows the current index. Reads and writes must not overlap.

`Store.apply` commits one batch of up to 1,024 changes and 4 MiB of encoded payload. `null` removes one device entry. A tombstone is a present revision. The latest override for each path and device wins. A device without an override inherits its base value.

The immutable base holds a grouped snapshot. `store.head` identifies the active base by slot, length and checksum. It contains the latest overrides and at most 8 MiB of journal records. A checkpoint normally replaces only the head. A full rebuild replaces the base if the overlay exceeds any limit:

- 262,144 distinct paths
- 32 MiB of decoded path bytes
- 32 MiB of encoded overlay data

These limits apply at checkpoint boundaries. The active journal can add more paths. The entire base still lives in memory.

Only the head rename commits a new generation. The writer syncs the inactive base and its directory before that rename. It syncs the directory again before it reclaims the old base. A durable `store.creating` marker permits a retry after interrupted initialization. An orphaned base without that marker never authorizes an overwrite.

An error after an attempted write poisons the handle. The batch can be durable even if the caller never received success. A real writeback failure requires restoration from verified data. Recovery truncates a short final record but rejects a full-length corrupt record. It never silently selects an older base.

## Sustained writes, 2026-12-28

Each run starts with the same three-device synthetic trace. The hot pattern cycles through 4,096 names. The scattered pattern visits distinct paths with a stride coprime to the path count. Each transaction has 1,024 changes: 896 updates, 64 tombstones and 64 removals. The 768 transactions fill the journal 15 times.

| 2,902,341 paths | Logical bytes written | Amplification | Full rebuilds | Write time | Slowest batch |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hot, full snapshot | 4,749,468,720 | 37.34× | 15 | 28.40 s | 1.91 s |
| Hot, sparse | 140,538,900 | 1.11× | 0 | 3.52 s | 97 ms |
| Scattered, full snapshot | 5,094,389,448 | 40.06× | 15 | 30.62 s | 2.01 s |
| Scattered, sparse | 966,243,301 | 7.60× | 2 | 7.90 s | 1.91 s |

Amplification divides journal plus checkpoint file lengths by 127,180,800 encoded journal bytes. It excludes setup, header rewrites, directory metadata and device effects. These are not SSD write counts. At one million paths the same comparison gave 13.56× versus 1.11× hot and 16.27× versus 4.38× scattered.

Write time is the median of three fresh processes. Slowest batch is the maximum across those runs. The first run used `8f3f46e`. Two repeats used `1df9db6` with the decoded key limit. All byte counts agreed. Both live and reopened digests matched the independent trace: `b8582ab624fb2a8a` hot and `69e5de45da3bc0ca` scattered.

The scattered store used up to 971 MiB peak process RSS versus 871 MiB with full checkpoints. Both figures include precomputed inputs and reference data. Scattered store reopen took 1.02–1.33 s. The two full rebuilds still dominate the worst stalls. The design reduces their frequency, not their duration.

One SQLite control run per pattern used WAL, FULL sync and a 256 MiB cache. Writes took 6.84 s hot and 321.25 s scattered, including a final WAL checkpoint. SQLite opened in about 0.3 ms without a scan. The store reconstructs all state on open. SQLite wrote an unmeasured number of bytes. The results describe this schema and host, not Syncthing performance.

The host ran Linux aarch64 on Neoverse V3 with Zig 0.17.1 and SQLite 3.54.1. `/tmp` used Btrfs on NVMe. The benchmark removes its own temporary directory. Use a disk-backed parent for durability measurements.

```sh
set -e
zig build write-bench -Doptimize=fast
for pattern in hot scatter; do
  for engine in store full full store store full sqlite; do
    "$(which time)" -f 'rss_kb=%M' zig-out/bin/write-bench --dir /tmp \
      --engine "$engine" --pattern "$pattern" --paths 2902341 --batches 768
  done
done
```

## Evidence and limits

`store_test.zig` injects stops before and after sync and rename operations during creation, checkpoint and rebuild. It checks acknowledged data and subsequent writes across restart. The tests also compare repeated rebuilds against SQLite. `overlay_test.zig` checks corruption, raw key limits and inheritance. `proofs/Syncomatic/Overlay.lean` proves that the logical overlay and a rebuilt base agree with reference replay under any future suffix.

The tests do not simulate real power loss. Both macOS targets compile the store smoke test. A Mac still needs to exercise file and directory `F_FULLFSYNC` on APFS. Unsupported barriers fail closed.

The `Store` index model represents three devices, a numeric version and one block hash, not complete BEP vectors or block lists. The pull sandbox keeps whole `FileInfo` protobuf objects in its pack and does not intern vectors or blocks. No migration or disaster recovery utility exists. Do not use this format for the only copy of a live index.

## Peer cursors, 2026-12-29

`Store.replace` resets one device, even if its index ID stays the same. It streams a new base without that device. The first batch and its cursor enter the new head together. Only the head rename publishes the replacement. An empty replacement has sequence zero. Each replacement costs a full rebuild.

`Store.update` requires the current index ID and exact previous sequence. Sequence gaps are valid. Rows must advance strictly and end at the claimed last sequence. A deletion is a present tombstone. A null row, duplicate batch or stale cursor fails before any write. Plain `Store.apply` cannot change a tracked device.

One checksummed journal record contains the transition and its rows. The transition uses 25 bytes of the 4 MiB payload budget. Overlay version 2 stores all three cursors under the header checksum. It rejects version 1. `Store.cursor` returns no cursor for an untracked device or a poisoned handle.

The caller must keep the folder and device slot assignments stable across restarts. The API requires nonzero index IDs and explicit sequence bounds. It does not negotiate legacy peers. Syncthing v2.2.0 logs some sequence anomalies instead of rejecting them. The stricter checks here protect the local resume position.

`src/peer_cursor_test.zig` uses Go fixtures to replace through sequence 43, reopen, advance to 46, checkpoint and reject a duplicate. The test projects only selected fields. It is not a full wire adapter. `src/index/store_test.zig` injects failures around replacement and update, then resumes from the recovered cursor.

## Pull sandbox use

The one-shot `--sync` and `--listen` modes in `syncomatic-pull` are narrow store consumers. Device slot 0 holds local rows and slot 2 holds one pending mutation intent. Slot 1 stays unused. Each one-shot session uses a fresh local index ID and no peer cursor. They are not a general multi-device schema. `STATE_DIR/index` holds the grouped index. `history.identity` binds the local and peer device IDs, folder, share inode and resolved path. `history.initializing` recovers an interrupted first open. `STATE_DIR` must be private and initially empty.

Rename evidence covers installs and deletes. A pending install consumes `STATE_DIR/incoming`. A pending delete creates `STATE_DIR/removed` by rename. Recovery selects the published revision from that evidence before a later scan reports user edits. A directory chmod has no rename sentinel. Crash recovery commits pending mode as baseline, never replays chmod and lets the next scan compare disk. Ignored paths stay private with a durable invalid history marker and are never announced. The marker records an offline absence or edit that occurred under an ignore rule. An ignored absence is an empty-version tombstone meaning unknown, so a live remote row can restore it. This covers process crashes, not power loss. Keep `STATE_DIR` disposable.

### Packed objects

Complete `FileInfo` protobuf records live in one append-only pack, `STATE_DIR/objects/history.pack`, with a fixed `history.pack.tmp` for compaction. Each record is a 44-byte header (`SMO1`, little-endian `u32` payload length, 32-byte SHA-256 of the payload and little-endian CRC-32C of the first 40 header bytes) followed by a nonempty payload of at most 1 MiB. Duplicate digests are invalid. A pack holds at most 32,768 records and 256 MiB. Records are whole encoded `FileInfo` objects; version vectors and block lists are not interned.

`put` appends and deduplicates without syncing. `open` removes a stale temporary file, rebuilds an offset map without retaining payloads, verifies every complete record's header CRC-32C and payload SHA-256, and truncates an incomplete final record only after verification passes. A complete corrupt record or oversized pack fails without truncation. A write or sync failure poisons the handle.

`History.save` and `prepare` append, sync the pack, then apply the index batch. `mirror.replace` and `update` validate the batch, stage every object, sync the pack once, then call `Store.replace` or `Store.update` with the matching slot-1 cursor. `open` requires every stored digest reference to resolve before any mutation. Pack creation syncs the file and directory.

Complete local scan persistence uses `History.saveLocalScan` after engine preflight and changes only local-slot rows. `persistLocalChanges` sorts the batch by sequence because reactivated ignored rows can retain an older stored sequence. The call validates the whole batch before staging objects, then stages every object, syncs the pack once and applies ordered entries in chunks of 512 through `Store.apply`.

Each chunk is a separate durable index batch, so the scan is not atomic across chunks. A failure can leave a committed prefix and unreachable staged objects in the pack. The caller discards that handle so a fresh `History.open` and full scan resume from the committed prefix. A real writeback failure still requires restoration from verified data, and single-row `save`, `prepare` and `cancel` keep their existing durability, so pending-intent and user publication semantics are unchanged.

`src/pull/scan_batch_test.zig` cuts sync before and after each of the three syncs for a 513-row scan and reopens to find 0, 512 or 513 new rows committed: whole chunks only. It also checks pre-staging rejection and a 4,096-row scan. `src/pull/sync_engine.zig` tests `recordLocal` resuming from a committed 512-row prefix to 1,025 rows, a repeat pass adding no objects, and ordering reactivated ignored rows.

Compaction rewrites live records through the temporary file, syncs it, renames it over the pack and syncs the directory before refreshing the handle. It runs only when stale records exceed 25% of pack bytes or number at least 4096. `collect.sweep` marks every digest across the three device slots in a bounded pass and rejects a poisoned store before marking.

`history.identity` and `history.initializing` are version 3. Version 3 rejects version 2 scratch state with `UnsupportedHistoryVersion`, leaves it unmodified and has no migration path.

### Watch persistence

Linux `--watch` adds device slot 1 for the remote mirror and its cursor. Local rows, remote rows, pending intent, local generation and remote cursor persist across connections and client restarts.

The local generation is a checksummed nonzero ID in `STATE_DIR/local-index-generation`. It binds the raw root `.stignore` bytes, where missing differs from empty. Unchanged bytes perform no write. A changed digest writes a fresh ID atomically and syncs the directory. Corruption fails with `CorruptGenerationRecord` instead of rotating the ID. ClusterConfig advertises this generation, the maximum local sequence and the remembered remote cursor. Receive resumes when the remote index ID matches and the remembered sequence is positive and in range. Send resumes when stock advertises the current local generation and a nonzero sequence within persisted local rows. A changed generation requires a fresh connection and a full local replacement.

Slot 1 commits each validated batch and its cursor atomically before the in-memory cursor advances. A replacement uses `Store.replace`. Later batches use `Store.update` with the exact previous sequence. An empty full index commits cursor zero. Later rows still arrive as a full Index until the first nonempty replacement. Each reconciliation loads the full effective remote view from slot 1. A full send announces all local rows. Later sends include only rows above the last sent sequence.

Invalid peer rows keep only name, type, deletion, invalid marker, version and sequence. They remain durable sequencing evidence, occupy a tracked path and advance the cursor. Effective loads exclude invalid rows and empty-version deleted tombstones. They never drive reconciliation.

A watch tick still runs a full exact scan. Under `edit.lock`, it checks the generation and identity. If a remote row is dirty, it takes the normal reopen and reconcile path. Otherwise it scans into a spare arena. An exact match with the advertised snapshot releases the lock and skips `History` reopen, sweep, reconciliation and announce. A local change opens the next `History` in the spare arena and reuses the observed scan for its first reconciliation attempt; a retry rescans. Two pass arenas retain the previous advertised snapshot until a later changed pass replaces it.

`collect.sweep` runs under `edit.lock` after a successful watch reconciliation or offline folder pass, never on an unchanged idle tick. `History.open` runs it before new writes when the pack reaches 16,384 records or 128 MiB. It is not a general quota.

## What the index must remember

The filesystem holds file contents. Syncomatic needs a durable record of what each replica knew, even after the last copy of a file disappears.

## Baseline: Syncthing v2.2.0

The Linux installation uses SQLite in WAL mode under `index-v2/`. `main.db` contains the folder map and key-value state. Each folder has a separate database. The schema separates names and versions from per-device rows. It stores file metadata and block lists as protobuf blobs. The `blocks` table maps hashes to block locations, not payload bytes.

A snapshot of the `code` folder returned these counts:

```sql
SELECT deleted, count(*) FROM files GROUP BY deleted;
-- 0  2766052
-- 1  4753076
```

These counts span three devices. Deletions account for 63% of the rows, not necessarily 63% of the bytes. The first benchmark needs this history, not just a fresh tree.

## Workload for a prototype

| Operation | Required access |
| --- | --- |
| Scan a folder | Walk local names by prefix. Compare each entry with its last observation. Detect absence only after a complete scan. |
| Accept an index batch | Replace a device view or amend it. Commit the changes and the peer cursor together. |
| Reconcile a path | Read all device versions for one name. Find the peers that hold the desired version. |
| Resume after disconnect | Stream local changes in sequence order after a cursor. Detect a different index ID. |
| Reuse a block | Find local candidates by hash and size. Verify bytes before use. |
| Recover after a crash | Resolve incomplete file replacements before the scanner treats them as local edits. |

The engine needs ordered scans and atomic batches. One writer per folder with concurrent readers is a candidate, not a protocol requirement. A slow peer must not hold a database snapshot open for an entire transfer.

A block lookup table and summary counts can be rebuilt. Local versions and tombstones cannot come from a directory walk. Remote views can be discarded if the next session requests a full index. A peer cursor without its matching view is invalid.

## Experiments before an engine choice

1. Build a deterministic trace with three replicas and the observed deletion ratio. Include branch switches and long offline periods.
2. Compare SQLite WAL with a prototype ordered key-value store on the same trace. Use the same durability policy.
3. Measure disk bytes, peak RSS, bytes written, scan throughput and commit latency under concurrent reads.
4. Interrupt commits and file replacements at each durable boundary. Compare recovered state with a simple reference model.
5. Test an offline peer after compaction. Reject any policy that revives a deleted file or loses a concurrent edit.

A custom engine also needs a recovery format, corruption detection, space reclamation and upgrades. SQL compatibility and compatibility with Syncthing database files are separate from BEP interoperability.

## Journal-only baseline, 2026-12-28: iterate, do not adopt

Keep the grouped base and ordered delta as an experiment. Keep SQLite as the control. Do not use the journal as the only copy of a folder index.

At one million paths, a full scan with a digest after sparse edits took 89 ms versus 1.04 s for SQLite. Recovery peaked at 832 MiB versus 270 MiB for SQLite. The journal grows with every edit. Compaction only replaces the in-memory base.

The checkpoint experiment below tests a durable snapshot and a bounded journal suffix. Test crashes across snapshot publication and log retirement before any test with real data. Require the reference state after each crash. Measure peak memory and bytes on disk after repeated edits to a fixed set of paths. Reject this design if space grows with history or recovery still needs the whole delta in RAM.

### Functional evidence

`src/index/Index.zig` stores one `std.MultiArrayList` row per path. Variable path bytes and distinct revisions live in separate arrays. Three device slots share only exact revisions. A removal hides the base entry. A tombstone remains visible. `stdx.btree.String(Row)` stores edits. Prefix scans and compaction share an ordered merge.

`src/index/index_test.zig` checks a separate map model, binary ranges, key ownership and allocation failures. `recovery_test.zig` compares the index with SQLite across edits, compaction and replay. Tests cover failures at B+tree splits. In stdx 0.11.0 a failed split can retain a borrowed extreme key. The index keeps at most two such keys alive.

`proofs/Syncomatic/Transaction.lean` assumes one writer and a durable prefix of complete batches. The acknowledged history remains a prefix. A crash during a flush can preserve or lose that batch. The proof covers the logical model, not Zig, the codec or the filesystem.

`journal_test.zig` checks every byte cut and single-bit flip in small fixtures. Recovery syncs the file and discards a short final record. It rejects checksum errors and full-length torn pages. There is no safe way to distinguish those pages from damage to acknowledged data. A writeback failure requires restoration from verified data. Discard the index after any failed replay or failed in-memory update after append. No test simulates actual power loss or guarantees durable directory creation.

### Measurements

Linux aarch64, Neoverse V3, Btrfs on NVMe under `/tmp`, Zig 0.17.1 fast, SQLite 3.54.1. The SQLite control uses prepared statements, a `WITHOUT ROWID` table keyed by `(path, device)`, WAL, FULL sync and a 256 MiB cache limit. This is not a benchmark of Syncthing's schema or daemon.

`src/index/trace.zig` generates 91-byte names in groups of 64. Two devices always have entries. A third has 59% coverage. About 63% of paths have tombstones and 99% share exact revisions across devices. The revision contains a version ID and a 32-byte hash, not a full vector or block list.

Medians of three fresh processes per cell. Each process verifies the initial state before timed reads. The OS page cache stays warm. The point test cycles through 1,024 hits. Prefix tests repeat the first directory. Sparse edits change one device on every hundredth path. The digest covers every field and path. The lighter scan consumes numeric fields, path length and one hash byte.

| Metric | Index 100k | SQLite 100k | Index 1M | SQLite 1M |
| --- | ---: | ---: | ---: | ---: |
| Full scan + digest after edits, ms | 8.90 | 96.19 | 89.34 | 1038.05 |
| Light scan before edits, ms | 1.79 | 93.15 | 18.09 | 1010.68 |
| Prefix before edits, µs | 1.87 | 64.56 | 1.96 | 64.79 |
| Prefix after edits, µs | 1.92 | 64.56 | 2.04 | 64.78 |
| Point hit, µs | 0.64 | 2.00 | 0.84 | 2.11 |
| Durable batch, ms | 2.99 | 3.88 | 3.00 | 3.30 |
| Peak process RSS, MiB | 27 | 50 | 202 | 273 |
| Final file bytes | 43,862,080 | 45,117,440 | 432,386,816 | 451,162,112 |

The durable test changes sequences on the same 64 paths for 64 transactions. Both engines request a sync per commit. The 1M process means overlap (2.89–5.72 ms versus 3.28–6.18 ms). No write winner. SQLite checkpoints before the size report. The index retains all records. Bulk load uses different transaction sizes and has no timing comparison.

The 1M recovery test uses the initial 2,590,000 entries. Replay into an empty tree plus compaction took 2.54 s (2.38–2.85 s). SQLite reopen **plus a full scan** took 1.24 s (1.23–1.37 s). SQLite can serve a point read without that scan. RSS includes setup. Neither test measures a cold boot. The restored digest was `ede1e7587c7a3f77` in all six runs. All normal runs agreed on the final digest: `0e6c99800fb8524e` at 100k and `ce312ceb08ce9b5e` at 1M.

### Why the tree stayed

The hash delta at `d50309a` examined every edit on each prefix scan. At 1M paths the three post-edit times were 57.47, 50.85 and 52.56 µs. The tree took 2.04, 2.04 and 2.17 µs. It also removes the sort from compaction. The tradeoff was a slower light scan without edits (15.41 to 18.09 ms). Both layouts use `std.MultiArrayList`. The earlier separate arrays took 17.49 ms in one pilot. That single run does not establish a layout speedup.

### Reproduction

Run in the Nix shell on a disk-backed `/tmp`. Use GNU Time for RSS in KiB.

```sh
set -e
zig build index-bench -Doptimize=fast
for n in 100000 1000000; do
  for e in index sqlite sqlite index index sqlite; do
    "$(which time)" -f 'rss_kb=%M elapsed=%e' zig-out/bin/index-bench --engine "$e" --paths "$n" -t 500ms
  done
done
for e in index sqlite sqlite index index sqlite; do
  "$(which time)" -f 'rss_kb=%M elapsed=%e' zig-out/bin/index-bench --engine "$e" --paths 1000000 --recover
done
```

## Checkpoints, 2026-12-28: keep bounded replay, iterate on rewrite cost

The snapshot removes the need to load all history into the tree. At one million paths, recovery took 167 ms and peak RSS was 227 MiB. The earlier journal-only test took 2.54 s and 832 MiB without the sparse edits. Both results use a warm OS cache.

Do not adopt this file layout yet. At 2,902,341 paths, replacement wrote a 309,487,784-byte snapshot and blocked the sole writer for about 728 ms. At the 8 MiB cap, that is roughly 37 bytes of snapshot per journal byte, before the journal itself. The test forced replacement earlier, after 4,818,912 journal bytes. These are logical file sizes, not device write counts. The old and new files coexist until rename.

The next comparison needs sustained edits, not another fresh load. Compare full replacement against independent sorted path ranges with a cap on total replay. Measure bytes per acknowledged edit, writer stalls and peak RSS. Include clustered edits, uniformly scattered edits and paths with little shared text. Require crash tests for any new publication protocol.

### File and failure model

`src/index/checkpoint.zig` uses one active file in a private directory. The snapshot header identifies the journal boundary. The writer closes the old handle, writes a fresh temporary snapshot, syncs it, renames it over the active file and syncs the directory. The next publish removes a stale temporary file. Open never promotes one. Open syncs the directory before any new suffix writes.

`apply` returns `CheckpointRequired` before a batch crosses 8 MiB. The caller must close, publish the current view, reopen into an empty index and retry that batch. Other errors end the session. A successful append followed by an allocation failure can leave an unacknowledged batch on disk. A writeback failure still requires restoration from verified data. The cap bounds journal bytes, not base memory or total startup time.

`checkpoint_test.zig` injects stops before and after file sync, rename and directory sync. Each test checks an acknowledged suffix from before the stop and a subsequent commit after reopen. This checks software ordering, not real power loss. `churn_test.zig` compares against SQLite through three forced replacements on 1,024 long keys. Tests also cover a suffix of exactly 8 MiB, every byte cut and single-bit flip in a snapshot fixture, and invalid lengths with repaired checksums.

`proofs/Syncomatic/Checkpoint.lean` proves that equivalent valid snapshots remain equivalent after any future batch sequence. The rename theorem assumes a complete old or new generation. It does not establish those filesystem semantics.

### Isolated changes

- `f387c67`: grouped streaming snapshot and bounded suffix. At 1M paths, median initial publish took 627 ms and open took 573 ms.
- `a0586e5`: `stdx.hash.crc32c` replaced the snapshot's IEEE CRC. The first three 1M runs gave 235 ms for publish and 164 ms for open. Journal records did not change.
- `3b69e53`: each sorted path stores a shared prefix length and the remaining bytes. The 1M snapshot fell from 181,690,477 to 106,020,397 bytes. In three interleaved runs per layout, median opens took 164 versus 156 ms at 1M and 934 versus 947 ms at 2.9M. Keep this change for space, not speed. Synthetic names share unusually long prefixes. Version 3 rejects earlier experimental formats. There is no migration.

### Results after sparse edits

The same host, build mode and SQLite settings as above apply. Both engines receive one edit per hundred paths in batches of at most 1,024. The index timer covers open, snapshot decode and suffix replay. The SQLite timer includes a full scan, not just open. SQLite can answer a point query without that scan. These numbers do not rank time to first query.

| Paths | Index open | Index replacement | SQLite reopen + scan | Peak RSS index / SQLite | Snapshot + suffix bytes | SQLite bytes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100,000 | 14.9 ms | 29.4 ms | 104 ms | 37 / 51 MiB | 10,603,047 + 166,032 | 45,117,440 |
| 1,000,000 | 167 ms | 243 ms | 986 ms | 227 / 274 MiB | 106,020,397 + 1,660,320 | 451,162,112 |
| 2,902,341 | 940 ms | 728 ms | 2,855 ms | 590 / 279 MiB | 307,702,290 + 4,818,912 | 1,310,605,312 |

Medians use three processes per cell, plus the three interleaved version 3 runs at each larger size. RSS includes setup and verification. The 1M opens ranged from 154 to 271 ms. Each index process also reopened the replacement with an empty suffix. All digests matched the trace and SQLite: `5c9e6bfc8629890a`, `549ccf75c0741a98` and `ea270d521c313bdc` respectively.

```sh
set -e
zig build index-bench -Doptimize=fast
for n in 100000 1000000 2902341; do
  for e in index sqlite sqlite index index sqlite; do
    "$(which time)" -f 'rss_kb=%M' zig-out/bin/index-bench --engine "$e" --paths "$n" --recover --checkpoint
  done
done
```

## Offline history footprint

Linux arm64 on Btrfs with `-Doptimize=fast`. The fixture has 4096 tracked paths: 4054 files plus 42 directories (the root and 41 nested).

The original packed measurement compared `9d904ad` with `7781a23`, which introduced the pack. Its cold timing is one run per binary under variable concurrent load, not a speed claim:

| Metric | `9d904ad` | `7781a23` packed |
| --- | ---: | ---: |
| First durable offline sequence from process start | 58193 ms | 44109 ms |
| Warm restart, three runs | 82, 82, 78 ms | 71, 70, 68 ms |
| Max VmHWM, KiB | 33172 | 33616 |
| Regular files under `objects/` | 4096 | 1 |
| `st_blocks * 512` under `objects/`, bytes | 16777216 | 786432 |

The scan batching measurement compared `6fc8e06` with the batch change in three alternating runs per binary, each starting from fresh private state. Time is process start to the first durable offline sequence. Every cold start and each of the three restarts per run observed sequence 4096.

| Metric | `6fc8e06` | Batch |
| --- | ---: | ---: |
| First durable offline sequence from process start, ms | 33287, 30295, 32404 (median 32404) | 183, 224, 219 (median 219) |
| Max VmHWM, KiB | 28968 | 29424 |

These measure initial metadata recording only, not end-to-end sync, and make no throughput extrapolation. Both cover the 4096-path sandbox bound. Comparing the same workload on a 100k tree remains a future goal.

```sh
zig build pull -Doptimize=fast
cd tools/bepref
SYNCOMATIC_HISTORY_MEASURE=1 \
SYNCOMATIC_PULL=/absolute/path/to/syncomatic-pull \
  go test -v -count=1 -timeout=10m -run '^TestOfflineHistoryFootprint$' ./interop
```

Build each version separately and point `SYNCOMATIC_PULL` at its binary.
