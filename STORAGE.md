# What the index must remember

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
