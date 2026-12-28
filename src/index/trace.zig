//! Deterministic synthetic workload for index prototypes.
//!
//! Every value depends only on the path index, device and edit round. The
//! functions perform no I/O and read no clock, so engines and reference models
//! see the same trace on every run and machine.

const std = @import("std");
const Order = std.math.Order;
const mem = std.mem;
const testing = std.testing;

const types = @import("types.zig");
const Entry = types.Entry;
const Revision = types.Revision;

/// Entries per generated directory.
const files_per_directory: u32 = 64;

/// Width of the repository paths returned by `path`.
const path_len: u32 = 91;

const path_format = "packages/sync-engine/src/internal/index/store/segment_{d:0>8}/" ++
    "revisions_{d:0>4}_{d:0>8}.json";

/// Device 2 is the occasionally absent replica; devices 0 and 1 always exist.
const peer_device: u8 = 2;
const peer_present_percent: u32 = 59;
const tombstone_percent: u32 = 63;
const divergent_percent: u32 = 1;

const bucket_span: u64 = 100;
const presence_multiplier: u64 = 37;
const presence_salt: u64 = 0x1111_2222_3333_4444;
const tombstone_multiplier: u64 = 53;
const tombstone_salt: u64 = 0x5555_6666_7777_8888;
const divergent_multiplier: u64 = 71;
const divergent_salt: u64 = 0x9999_AAAA_BBBB_CCCC;

const splitmix_add: u64 = 0x9E3779B97F4A7C15;
const splitmix_mul_a: u64 = 0xBF58476D1CE4E5B9;
const splitmix_mul_b: u64 = 0x94D049BB133111EB;

const metadata_salt: u64 = 0x0F1E_2D3C_4B5A_6978;
const hash_salt: u64 = 0xA5A5_5A5A_C3C3_3C3C;

const max_file_size: u64 = 1 << 20;
const mtime_base_ns: i64 = 1_700_000_000_000_000_000;
const mtime_span_ns: u64 = 94_672_800_000_000_000;

/// Low 29 bits of an edit round; edit identifiers use the remaining bits for
/// the device and path.
const edit_round_mask: u64 = 0x1FFF_FFFF;
const edit_tag: u64 = 1 << 63;

/// Write a repository path for `i` into `buf` and return the populated slice.
///
/// The path is 91 bytes, 64 consecutive indices share one directory, and the
/// byte order strictly increases with `i` over the full `u32` range.
pub fn path(buf: *[128]u8, i: u32) []const u8 {
    const directory: u32 = i / files_per_directory;
    const file: u32 = i % files_per_directory;
    const serial: u32 = i % 100_000_000;
    return mem.print(buf, path_format, .{ directory, file, serial }) catch unreachable;
}

/// Return the initial entry for `i` on `device`, or null when the device has
/// never seen the path.
///
/// Devices 0 and 1 are always present. Device 2 is present for 59% of paths.
/// Across present entries 63% are tombstones, and 99% of paths have one
/// converged revision shared by every device that holds them.
pub fn initial(i: u32, device: u8) ?Entry {
    if (!present(i, device)) return null;
    const version = initialVersion(i, device, divergent(i));
    return .{
        .revision = revisionFor(version, deleted(i)),
        .sequence = initialSequence(i, device),
    };
}

/// Return the entry produced by edit `round` of `i` on `device`.
///
/// Round 0 is the first edit after the initial state. Edits are live
/// revisions; each round below 2^29 advances the version and sequence.
pub fn edit(i: u32, device: u8, round: u32) Entry {
    const identity = editIdentity(i, device, round);
    return .{
        .revision = revisionFor(identity, false),
        .sequence = identity,
    };
}

/// Splitmix64 finalizer. It is a bijection on `u64`, so distinct inputs yield
/// distinct outputs.
fn mix64(input: u64) u64 {
    var value = input +% splitmix_add;
    value = (value ^ (value >> 30)) *% splitmix_mul_a;
    value = (value ^ (value >> 27)) *% splitmix_mul_b;
    return value ^ (value >> 31);
}

/// Deterministic fraction bucket in `0..99`.
///
/// Within each aligned block of 100 paths, the multiplier visits every value
/// once, so the requested ratios hold closely without relying on chance.
fn bucket(i: u32, multiplier: u64, salt: u64) u32 {
    const block: u64 = i / 100;
    const offset = mix64(block ^ salt) % bucket_span;
    const residue = (@as(u64, i % 100) * multiplier + offset) % bucket_span;
    return @intCast(residue);
}

fn present(i: u32, device: u8) bool {
    if (device < peer_device) return true;
    if (device > peer_device) return false;
    return bucket(i, presence_multiplier, presence_salt) < peer_present_percent;
}

fn deleted(i: u32) bool {
    return bucket(i, tombstone_multiplier, tombstone_salt) < tombstone_percent;
}

fn divergent(i: u32) bool {
    return bucket(i, divergent_multiplier, divergent_salt) < divergent_percent;
}

/// Converged paths share tag 0; divergent paths give each device its own tag.
/// The four tags fill four consecutive version values per path.
fn initialVersion(i: u32, device: u8, is_divergent: bool) u64 {
    const tag: u64 = if (is_divergent) @as(u64, device & 3) + 1 else 0;
    return (@as(u64, i) << 2) + tag + 1;
}

/// Edit identities set the top bit, which keeps them disjoint from initial
/// versions and sequences. They stay unique for rounds below 2^29.
fn editIdentity(i: u32, device: u8, round: u32) u64 {
    return edit_tag |
        (@as(u64, device & 3) << 61) |
        (@as(u64, i) << 29) |
        (@as(u64, round) & edit_round_mask);
}

/// Initial sequences occupy three contiguous ranges after zero; edit
/// sequences start at `edit_tag`, so the two populations never overlap.
fn initialSequence(i: u32, device: u8) u64 {
    return (@as(u64, device) << 32) + @as(u64, i) + 1;
}

fn revisionFor(version: u64, is_deleted: bool) Revision {
    const seed = mix64(version ^ metadata_salt);
    const size: u64 = if (is_deleted) 0 else 1 + seed % max_file_size;
    const mtime_offset: i64 = @intCast(seed % mtime_span_ns);
    const mode: u32 = if (is_deleted) 0 else if ((seed & 0xf) == 0) 0o755 else 0o644;
    return .{
        .version = version,
        .size = size,
        .mtime_ns = mtime_base_ns + mtime_offset,
        .mode = mode,
        .deleted = is_deleted,
        .block_hash = hashFrom(version ^ hash_salt),
    };
}

fn hashFrom(seed: u64) [32]u8 {
    var hash: [32]u8 = undefined;
    var state = seed;
    inline for (0..4) |index| {
        state = mix64(state);
        mem.writeInt(u64, hash[index * 8 ..][0..8], state, .little);
    }
    return hash;
}

fn lessThanU64(_: void, lhs: u64, rhs: u64) bool {
    return lhs < rhs;
}

fn expectPercent(actual: u32, total: u32, expected: u32, tolerance: u32) !void {
    const scaled = @as(u64, actual) * 100;
    const target = @as(u64, total) * expected;
    const difference = if (scaled > target) scaled - target else target - scaled;
    try testing.expect(difference <= @as(u64, total) * tolerance);
}

fn expectRevisionEqual(expected: *const Revision, actual: *const Revision) !void {
    try testing.expect(expected.eql(actual));
    try testing.expectEqual(expected.version, actual.version);
    try testing.expectEqual(expected.size, actual.size);
    try testing.expectEqual(expected.mtime_ns, actual.mtime_ns);
    try testing.expectEqual(expected.mode, actual.mode);
    try testing.expectEqual(expected.deleted, actual.deleted);
    try testing.expectEqualSlices(u8, &expected.block_hash, &actual.block_hash);
}

fn expectEntryEqual(expected: Entry, actual: Entry) !void {
    try expectRevisionEqual(&expected.revision, &actual.revision);
    try testing.expectEqual(expected.sequence, actual.sequence);
}

test "path is deterministic, ordered and groups 64 files per directory" {
    const sample_paths: u32 = 4096;
    const max_u32: u32 = 0xFFFF_FFFF;

    var current_buffer: [128]u8 = undefined;
    var repeat_buffer: [128]u8 = undefined;
    var previous: [128]u8 = undefined;
    var previous_len: usize = 0;
    var group_prefix: [128]u8 = undefined;

    for (0..sample_paths) |raw| {
        const i: u32 = @intCast(raw);
        const current = path(&current_buffer, i);
        try testing.expectEqual(@as(usize, path_len), current.len);

        if (i % files_per_directory == 0) {
            @memcpy(group_prefix[0..current.len], current);
        } else {
            const slash = mem.findLast(u8, current, "/") orelse {
                return error.TestUnexpectedResult;
            };
            try testing.expectEqualStrings(
                group_prefix[0 .. slash + 1],
                current[0 .. slash + 1],
            );
        }

        if (i > 0) {
            const order = mem.order(u8, previous[0..previous_len], current);
            try testing.expectEqual(Order.lt, order);
        }
        @memcpy(previous[0..current.len], current);
        previous_len = current.len;

        const repeated = path(&repeat_buffer, i);
        try testing.expectEqualStrings(current, repeated);
    }

    const near_end = path(&current_buffer, max_u32 - 1);
    const at_end = path(&repeat_buffer, max_u32);
    try testing.expectEqual(@as(usize, path_len), near_end.len);
    try testing.expectEqual(@as(usize, path_len), at_end.len);
    try testing.expectEqual(Order.lt, mem.order(u8, near_end, at_end));
}

test "initial reproduces the observed ratios and convergence" {
    const sample_paths: u32 = 100_000;

    var entries: u32 = 0;
    var present_peer: u32 = 0;
    var deleted_entries: u32 = 0;
    var divergent_paths: u32 = 0;

    for (0..sample_paths) |raw| {
        const i: u32 = @intCast(raw);
        const device0 = initial(i, 0) orelse return error.TestUnexpectedResult;
        const device1 = initial(i, 1) orelse return error.TestUnexpectedResult;
        const device2 = initial(i, 2);

        entries += 2;
        present_peer += @intFromBool(device2 != null);
        deleted_entries += @intFromBool(device0.revision.deleted);
        deleted_entries += @intFromBool(device1.revision.deleted);

        const both_agree = device0.revision.eql(&device1.revision);
        if (!both_agree) divergent_paths += 1;

        if (device2) |entry| {
            entries += 1;
            deleted_entries += @intFromBool(entry.revision.deleted);
            if (both_agree) {
                try testing.expect(device0.revision.eql(&entry.revision));
            }
        }
    }

    try expectPercent(present_peer, sample_paths, peer_present_percent, 1);
    try expectPercent(deleted_entries, entries, tombstone_percent, 1);
    try expectPercent(divergent_paths, sample_paths, divergent_percent, 1);
    try testing.expect(initial(0, 3) == null);
    try testing.expect(initial(0, 255) == null);
}

test "initial sequences are distinct and values are deterministic" {
    const sample_paths: u32 = 10_000;

    var sequences: [sample_paths * 3]u64 = undefined;
    var count: u32 = 0;
    for (0..sample_paths) |raw| {
        const i: u32 = @intCast(raw);
        for (0..3) |raw_device| {
            const device: u8 = @intCast(raw_device);
            const entry = initial(i, device) orelse continue;
            sequences[count] = entry.sequence;
            count += 1;

            const repeated = initial(i, device) orelse return error.TestUnexpectedResult;
            try expectEntryEqual(entry, repeated);
            try testing.expect(entry.revision.version != 0);
        }
    }

    mem.sort(u64, sequences[0..count], {}, lessThanU64);
    var index: u32 = 1;
    while (index < count) : (index += 1) {
        try testing.expect(sequences[index - 1] < sequences[index]);
    }
}

test "initial tombstones and divergent revisions differ as designed" {
    for (0..1_000) |raw| {
        const i: u32 = @intCast(raw);
        const device0 = initial(i, 0) orelse return error.TestUnexpectedResult;
        const device1 = initial(i, 1) orelse return error.TestUnexpectedResult;
        const device2 = initial(i, 2);

        if (device0.revision.deleted) {
            try testing.expectEqual(@as(u64, 0), device0.revision.size);
            try testing.expectEqual(@as(u32, 0), device0.revision.mode);
        } else {
            try testing.expect(device0.revision.size > 0);
            try testing.expect(device0.revision.size <= max_file_size);
        }

        if (!device0.revision.eql(&device1.revision)) {
            try testing.expect(device0.revision.version != device1.revision.version);
            try testing.expect(!mem.eql(
                u8,
                &device0.revision.block_hash,
                &device1.revision.block_hash,
            ));
        }

        if (device2) |entry| {
            try testing.expect(entry.sequence != device0.sequence);
            try testing.expect(entry.sequence != device1.sequence);
        }
    }
}

test "edit is deterministic, live and distinct from earlier rounds" {
    const sample_paths: u32 = 256;
    const rounds: u32 = 4;

    for (0..sample_paths) |raw| {
        const i: u32 = @intCast(raw);
        for (0..3) |raw_device| {
            const device: u8 = @intCast(raw_device);
            var previous = initial(i, device);
            var previous_edit_version: ?u64 = null;
            var previous_edit_sequence: ?u64 = null;

            for (0..rounds) |raw_round| {
                const round: u32 = @intCast(raw_round);
                const entry = edit(i, device, round);
                const repeated = edit(i, device, round);

                try expectEntryEqual(entry, repeated);
                try testing.expect(!entry.revision.deleted);
                try testing.expect(entry.revision.size > 0);

                if (previous) |before| {
                    try testing.expect(!entry.revision.eql(&before.revision));
                    try testing.expect(entry.revision.version != before.revision.version);
                    try testing.expect(entry.sequence != before.sequence);
                    try testing.expect(!mem.eql(
                        u8,
                        &entry.revision.block_hash,
                        &before.revision.block_hash,
                    ));
                }
                if (previous_edit_version) |before| {
                    try testing.expect(entry.revision.version > before);
                }
                if (previous_edit_sequence) |before| {
                    try testing.expect(entry.sequence > before);
                }

                previous_edit_version = entry.revision.version;
                previous_edit_sequence = entry.sequence;
                previous = entry;
            }
        }
    }
}

test "initial and edit sequences never collide in a mixed sample" {
    const sample_paths: u32 = 512;

    var seen: [sample_paths * 3 * 5]u64 = undefined;
    var count: u32 = 0;

    for (0..sample_paths) |raw| {
        const i: u32 = @intCast(raw);
        for (0..3) |raw_device| {
            const device: u8 = @intCast(raw_device);
            if (initial(i, device)) |entry| {
                seen[count] = entry.sequence;
                count += 1;
            }
            for (0..4) |raw_round| {
                const entry = edit(i, device, @intCast(raw_round));
                seen[count] = entry.sequence;
                count += 1;
            }
        }
    }

    mem.sort(u64, seen[0..count], {}, lessThanU64);
    var index: u32 = 1;
    while (index < count) : (index += 1) {
        try testing.expect(seen[index - 1] < seen[index]);
    }
}

test "edit handles boundary inputs deterministically" {
    const max_u32: u32 = 0xFFFF_FFFF;
    const first = edit(max_u32, 2, max_u32);
    const second = edit(max_u32, 2, max_u32);
    try expectEntryEqual(first, second);
    try testing.expect(!first.revision.deleted);
}
