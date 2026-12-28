//! Full-scan checksum for the index benchmark.
//!
//! Every entry field, path, and device is folded in. The fold is commutative,
//! so engines that agree on the stored rows agree on the checksum regardless
//! of scan order, while a changed or missing field changes the result. Count,
//! wrapping sum, and xor are combined at the end so duplicate entries matter.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const RapidHash = @import("stdx").hash.RapidHash;

const types = @import("types.zig");

const entry_seed: u64 = 0x6D09_1E5B_3F27_C4A1;
const fold_seed: u64 = 0x2C1B_3E4D_5F60_7182;
const tail_size: usize = 1 + 8 + 8 + 8 + 8 + 4 + 1 + 32;

pub const Checksum = struct {
    sum: u64,
    xor: u64,
    count: u64,

    pub const empty: Checksum = .{ .sum = 0, .xor = 0, .count = 0 };

    pub fn add(self: *Checksum, path: []const u8, device: u8, entry: *const types.Entry) void {
        const hash = entryHash(path, device, entry);
        self.sum +%= hash;
        self.xor ^= hash;
        self.count += 1;
    }

    pub fn finish(self: *const Checksum) u64 {
        var bytes: [24]u8 = undefined;
        mem.writeInt(u64, bytes[0..8], self.count, .little);
        mem.writeInt(u64, bytes[8..16], self.sum, .little);
        mem.writeInt(u64, bytes[16..24], self.xor, .little);
        return RapidHash.hash(fold_seed, &bytes);
    }

    pub fn visitor(self: *Checksum) types.Visit {
        return .{
            .context = @ptrCast(self),
            .callback = visitCallback,
        };
    }
};

fn visitCallback(
    context: *anyopaque,
    path: []const u8,
    device: u8,
    entry: *const types.Entry,
) void {
    const self: *Checksum = @ptrCast(@alignCast(context));
    self.add(path, device, entry);
}

fn entryHash(path: []const u8, device: u8, entry: *const types.Entry) u64 {
    var tail: [tail_size]u8 = undefined;
    tail[0] = device;
    mem.writeInt(u64, tail[1..9], entry.sequence, .little);
    mem.writeInt(u64, tail[9..17], entry.revision.version, .little);
    mem.writeInt(u64, tail[17..25], entry.revision.size, .little);
    mem.writeInt(u64, tail[25..33], @bitCast(entry.revision.mtime_ns), .little);
    mem.writeInt(u32, tail[33..37], entry.revision.mode, .little);
    tail[37] = @intFromBool(entry.revision.deleted);
    @memcpy(tail[38..70], &entry.revision.block_hash);
    const path_hash = RapidHash.hash(entry_seed, path);
    return RapidHash.hash(path_hash, &tail);
}

fn sampleEntry() types.Entry {
    return .{
        .revision = .{
            .version = 7,
            .size = 1234,
            .mtime_ns = 1_700_000_000_000_000_123,
            .mode = 0o644,
            .deleted = false,
            .block_hash = @splat(0x5A),
        },
        .sequence = 99,
    };
}

test "checksum is deterministic and independent of visit order" {
    const first = sampleEntry();
    var second = sampleEntry();
    second.sequence = 100;
    second.revision.version = 8;

    var forward: Checksum = .empty;
    forward.add("a/b", 0, &first);
    forward.add("a/c", 2, &second);

    var reverse: Checksum = .empty;
    reverse.add("a/c", 2, &second);
    reverse.add("a/b", 0, &first);

    try testing.expectEqual(@as(u64, 2), forward.count);
    try testing.expectEqual(forward.finish(), reverse.finish());
}

test "checksum covers path, device, and every entry field" {
    const base = sampleEntry();
    var expected: Checksum = .empty;
    expected.add("a/b", 1, &base);
    const baseline = expected.finish();

    var other_path: Checksum = .empty;
    other_path.add("a/c", 1, &base);
    try testing.expect(other_path.finish() != baseline);

    var other_device: Checksum = .empty;
    other_device.add("a/b", 2, &base);
    try testing.expect(other_device.finish() != baseline);

    var other = base;
    other.sequence += 1;
    var changed: Checksum = .empty;
    changed.add("a/b", 1, &other);
    try testing.expect(changed.finish() != baseline);

    other = base;
    other.revision.version += 1;
    changed = .empty;
    changed.add("a/b", 1, &other);
    try testing.expect(changed.finish() != baseline);

    other = base;
    other.revision.size += 1;
    changed = .empty;
    changed.add("a/b", 1, &other);
    try testing.expect(changed.finish() != baseline);

    other = base;
    other.revision.mtime_ns += 1;
    changed = .empty;
    changed.add("a/b", 1, &other);
    try testing.expect(changed.finish() != baseline);

    other = base;
    other.revision.mode ^= 0o100;
    changed = .empty;
    changed.add("a/b", 1, &other);
    try testing.expect(changed.finish() != baseline);

    other = base;
    other.revision.deleted = !other.revision.deleted;
    changed = .empty;
    changed.add("a/b", 1, &other);
    try testing.expect(changed.finish() != baseline);

    other = base;
    other.revision.block_hash[31] ^= 1;
    changed = .empty;
    changed.add("a/b", 1, &other);
    try testing.expect(changed.finish() != baseline);
}

test "visitor forwards array entries" {
    var checksum: Checksum = .empty;
    const entry = sampleEntry();
    const visit = checksum.visitor();
    visit.call("a/b", 0, &entry);
    try testing.expectEqual(@as(u64, 1), checksum.count);
    try testing.expect(checksum.finish() != Checksum.empty.finish());
}
