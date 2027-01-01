//! Compact, immutable FileInfo projections for request serving and idle scans.
//!
//! Names, symlink targets, and block hashes occupy one exact-size pool. Each
//! projection borrows its caller's block array, which must stay untouched until
//! the projection is consumed. Versions and unrelated wire metadata are omitted.

const std = @import("std");
const assert = std.debug.assert;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const sort = std.sort;

const bep = @import("bep");
const BlockInfo = bep.messages.BlockInfo;
const testingx = @import("testingx");

const idle = @import("idle.zig");
const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const scan = @import("scan.zig");

const hash_length: u32 = 32;

const Flags = packed struct(u8) { kind: u3, deleted: bool, no_permissions: bool, reserved: u3 };
const Row = struct {
    sequence: i64,
    size: u32,
    block_size: i32,
    name_offset: u32,
    target_offset: u32,
    blocks_offset: u32,
    permissions: u16,
    block_count: u8,
    flags: Flags,
};

comptime {
    assert(@sizeOf(Row) == 32);
}

const Lookup = struct { pool: []const u8, name: []const u8 };

pub const Snapshot = struct {
    rows: []const Row,
    pool: []const u8,

    pub const empty: Snapshot = .{ .rows = &.{}, .pool = &.{} };

    pub fn init(gpa: Allocator, files: []const FileInfo) !Snapshot {
        if (files.len > max_files) return error.TooManyFiles;
        const pool_size = try measure(files);
        if (files.len == 0) return .empty;

        const rows = try gpa.alloc(Row, files.len);
        errdefer gpa.free(rows);
        const pool = try gpa.alloc(u8, pool_size);
        errdefer gpa.free(pool);
        pack(rows, pool, files);

        mem.sortUnstable(Row, rows, @as([]const u8, pool), rowLessThan);
        for (rows[1..], 1..) |row, index| {
            const left = readString(pool, rows[index - 1].name_offset);
            const right = readString(pool, row.name_offset);
            if (mem.eql(u8, left, right)) return error.DuplicateName;
        }
        return .{ .rows = rows, .pool = pool };
    }

    pub fn deinit(self: *Snapshot, gpa: Allocator) void {
        gpa.free(self.rows);
        gpa.free(self.pool);
        self.* = undefined;
    }

    /// Project one row, including tombstones, borrowing `blocks` until consumed.
    pub fn find(self: *const Snapshot, name: []const u8, blocks: *[64]BlockInfo) ?FileInfo {
        const context: Lookup = .{ .pool = self.pool, .name = name };
        const index = sort.binarySearch(Row, self.rows, context, lookupOrder) orelse return null;
        return self.project(&self.rows[index], blocks);
    }

    /// Compare a strictly name-sorted complete scan in one linear merge.
    pub fn unchanged(self: *const Snapshot, observed: []const FileInfo) !bool {
        if (observed.len > max_files) return error.TooManyFiles;
        for (observed, 0..) |file, index| {
            try scan.validate(file);
            if (file.deleted) return false;
            if (index != 0) switch (mem.order(u8, observed[index - 1].name, file.name)) {
                .lt => {},
                .eq => return error.DuplicateName,
                .gt => return error.UnsortedObserved,
            };
        }

        var row_index: u32 = 0;
        var blocks: [64]BlockInfo = undefined;
        for (observed) |file| {
            while (row_index < self.rows.len and self.rows[row_index].flags.deleted) {
                row_index += 1;
            }
            if (row_index == self.rows.len) return false;
            const row = &self.rows[row_index];
            if (!mem.eql(u8, readString(self.pool, row.name_offset), file.name)) return false;
            if (!scan.same(self.project(row, &blocks), file)) return false;
            row_index += 1;
        }
        for (self.rows[row_index..]) |row| {
            if (!row.flags.deleted) return false;
        }
        return true;
    }

    pub fn count(self: *const Snapshot) usize {
        return self.rows.len;
    }

    fn project(self: *const Snapshot, row: *const Row, blocks: *[64]BlockInfo) FileInfo {
        for (0..row.block_count) |index| {
            const offset = @as(i64, row.block_size) * @as(i64, @intCast(index));
            const remaining = @as(i64, row.size) - offset;
            const hash_offset = row.blocks_offset + @as(u32, @intCast(index)) * hash_length;
            blocks[index] = .{
                .offset = offset,
                .size = @intCast(@min(@as(i64, row.block_size), remaining)),
                .hash = self.pool[hash_offset..][0..hash_length],
            };
        }
        return .{
            .name = readString(self.pool, row.name_offset),
            .type = @fromBackingInt(row.flags.kind),
            .size = row.size,
            .permissions = row.permissions,
            .deleted = row.flags.deleted,
            .no_permissions = row.flags.no_permissions,
            .sequence = row.sequence,
            .block_size = row.block_size,
            .blocks = blocks[0..row.block_count],
            .symlink_target = readString(self.pool, row.target_offset),
        };
    }
};

fn measure(files: []const FileInfo) !u32 {
    var total: u64 = 0;
    for (files) |file| {
        try scan.validate(file);
        total +|= file.name.len + 4;
        total +|= file.symlink_target.len;
        total +|= 4;
        total +|= file.blocks.len * hash_length;
    }
    // Saturation makes even adversarial slice lengths fail the final bound.
    return math.cast(u32, total) orelse return error.SnapshotTooLarge;
}

fn pack(rows: []Row, pool: []u8, files: []const FileInfo) void {
    var cursor: u32 = 0;
    for (rows, files) |*row, file| {
        const name_offset = cursor;
        cursor = putString(pool, cursor, file.name);
        const target_offset = cursor;
        cursor = putString(pool, cursor, file.symlink_target);
        const blocks_offset = cursor;
        for (file.blocks) |block| {
            @memcpy(pool[cursor..][0..hash_length], block.hash);
            cursor += hash_length;
        }
        row.* = .{
            .sequence = file.sequence,
            .size = @intCast(file.size),
            .block_size = file.block_size,
            .name_offset = name_offset,
            .target_offset = target_offset,
            .blocks_offset = blocks_offset,
            .permissions = @intCast(file.permissions),
            .block_count = @intCast(file.blocks.len),
            .flags = .{
                .kind = @intCast(@backingInt(file.type)),
                .deleted = file.deleted,
                .no_permissions = file.no_permissions,
                .reserved = 0,
            },
        };
    }
    assert(cursor == @as(u32, @intCast(pool.len)));
}

fn putString(pool: []u8, offset: u32, value: []const u8) u32 {
    mem.writeInt(u32, pool[offset..][0..4], @intCast(value.len), .little);
    @memcpy(pool[offset + 4 ..][0..value.len], value);
    return offset + 4 + @as(u32, @intCast(value.len));
}

fn readString(pool: []const u8, offset: u32) []const u8 {
    const length = mem.readInt(u32, pool[offset..][0..4], .little);
    return pool[offset + 4 ..][0..length];
}

fn rowLessThan(pool: []const u8, first: Row, second: Row) bool {
    const left = readString(pool, first.name_offset);
    const right = readString(pool, second.name_offset);
    return mem.order(u8, left, right) == .lt;
}

fn lookupOrder(context: Lookup, row: Row) math.Order {
    return mem.order(u8, context.name, readString(context.pool, row.name_offset));
}

const testing = std.testing;

const block_size = 128 * 1024;
const empty_hash = testingx.hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
const first_hash = testingx.hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
const second_hash = testingx.hex(
    "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34",
);
const empty_blocks = [_]BlockInfo{.{ .size = 0, .hash = empty_hash }};
const odd_blocks = [_]BlockInfo{
    .{ .size = block_size, .hash = first_hash },
    .{ .offset = block_size, .size = 3, .hash = second_hash },
};
const changed_blocks = [_]BlockInfo{
    .{ .size = block_size, .hash = second_hash },
    .{ .offset = block_size, .size = 3, .hash = first_hash },
};

const odd_file: FileInfo = .{
    .name = "a-odd",
    .size = block_size + 3,
    .permissions = 0o640,
    .sequence = 11,
    .block_size = block_size,
    .blocks = &odd_blocks,
};
const directory: FileInfo = .{
    .name = "d-dir",
    .type = .FILE_INFO_TYPE_DIRECTORY,
    .permissions = 0o750,
    .sequence = 12,
};
const link: FileInfo = .{
    .name = "l-link",
    .type = .FILE_INFO_TYPE_SYMLINK,
    .no_permissions = true,
    .sequence = 13,
    .symlink_target = "a-odd",
};
const no_mode: FileInfo = .{
    .name = "n-no-mode",
    .permissions = 0o600,
    .no_permissions = true,
    .sequence = 14,
    .block_size = block_size,
    .blocks = &empty_blocks,
};
const tombstone: FileInfo = .{
    .name = "t-gone",
    .permissions = 0o700,
    .deleted = true,
    .sequence = 15,
    .block_size = 999,
    .symlink_target = "inert\x00residual",
};
const empty_file: FileInfo = .{
    .name = "z-empty",
    .sequence = 16,
    .block_size = block_size,
    .blocks = &empty_blocks,
};
const advertised = [_]FileInfo{ empty_file, tombstone, link, odd_file, no_mode, directory };
const observed_rows = [_]FileInfo{ odd_file, directory, link, no_mode, empty_file };

fn expectIdentity(expected: FileInfo, actual: FileInfo) !void {
    try testing.expectEqualStrings(expected.name, actual.name);
    try testing.expectEqual(expected.sequence, actual.sequence);
    try testing.expectEqual(expected.size, actual.size);
    try testing.expectEqual(expected.permissions, actual.permissions);
    try testing.expectEqual(expected.no_permissions, actual.no_permissions);
    try testing.expectEqual(expected.type, actual.type);
    try testing.expectEqual(expected.deleted, actual.deleted);
    try testing.expectEqual(expected.block_size, actual.block_size);
    try testing.expectEqualStrings(expected.symlink_target, actual.symlink_target);
    try testing.expectEqual(expected.blocks.len, actual.blocks.len);
    for (expected.blocks, actual.blocks) |left, right| {
        try testing.expectEqual(left.offset, right.offset);
        try testing.expectEqual(left.size, right.size);
        try testing.expectEqualSlices(u8, left.hash, right.hash);
    }
    try testing.expectEqual(@as(usize, 0), actual.blocks_hash.len);
    try scan.validate(actual);
    try testing.expect(scan.same(expected, actual));
}

test "lookup is sorted, independent, and preserves serving identity" {
    var snapshot: Snapshot = try .init(testing.allocator, &advertised);
    defer snapshot.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, advertised.len), snapshot.count());
    const sorted = [_][]const u8{ "a-odd", "d-dir", "l-link", "n-no-mode", "t-gone", "z-empty" };
    for (sorted, snapshot.rows) |name, row| {
        try testing.expectEqualStrings(name, readString(snapshot.pool, row.name_offset));
    }
    for (advertised) |expected| {
        var blocks: [64]BlockInfo = undefined;
        const actual = snapshot.find(expected.name, &blocks) orelse {
            return error.TestUnexpectedResult;
        };
        try expectIdentity(expected, actual);
    }
    var blocks: [64]BlockInfo = undefined;
    try testing.expect(snapshot.find("a", &blocks) == null);
    try testing.expect(snapshot.find("a-odd/child", &blocks) == null);
    try testing.expect(snapshot.find("zz", &blocks) == null);
}

test "empty snapshots validate before their no-allocation path" {
    var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var snapshot: Snapshot = try .init(failing.allocator(), &.{});
    defer snapshot.deinit(failing.allocator());
    try testing.expectEqual(@as(usize, 0), snapshot.count());
    try testing.expect(try snapshot.unchanged(&.{}));
    var blocks: [64]BlockInfo = undefined;
    try testing.expect(snapshot.find("missing", &blocks) == null);

    const invalid: FileInfo = .{ .name = "bad", .size = -1, .block_size = block_size };
    try testing.expectError(error.InvalidBlockMap, Snapshot.init(testing.allocator, &.{invalid}));
}

test "snapshot owns nested names, targets, hashes, and block shapes" {
    var name = "odd".*;
    var target = "odd".*;
    var first = first_hash[0..32].*;
    var second = second_hash[0..32].*;
    var blocks = [_]BlockInfo{
        .{ .size = block_size, .hash = &first },
        .{ .offset = block_size, .size = 3, .hash = &second },
    };
    var counters = [_]bep.messages.Counter{.{ .id = 1, .value = 2 }};
    const files = [_]FileInfo{
        .{
            .name = &name,
            .size = block_size + 3,
            .permissions = 0o640,
            .sequence = 21,
            .block_size = block_size,
            .blocks = &blocks,
            .version = .{ .counters = &counters },
        },
        .{
            .name = "link",
            .type = .FILE_INFO_TYPE_SYMLINK,
            .no_permissions = true,
            .symlink_target = &target,
        },
    };
    var snapshot: Snapshot = try .init(testing.allocator, &files);
    defer snapshot.deinit(testing.allocator);
    @memset(&name, 'x');
    @memset(&target, 'x');
    @memset(&first, 0);
    @memset(&second, 0);
    @memset(&blocks, .{});
    counters[0] = .{ .id = 99, .value = 99 };

    var projection_blocks: [64]BlockInfo = undefined;
    const actual = snapshot.find("odd", &projection_blocks) orelse {
        return error.TestUnexpectedResult;
    };
    var expected = odd_file;
    expected.name = "odd";
    expected.sequence = 21;
    try expectIdentity(expected, actual);
    try testing.expect(actual.version == null);
    const actual_link = snapshot.find("link", &projection_blocks) orelse {
        return error.TestUnexpectedResult;
    };
    try testing.expectEqualStrings("odd", actual_link.symlink_target);
}

fn expectIdleDifferential(snapshot: *const Snapshot, rows: []const FileInfo) !void {
    const expected = try idle.unchanged(testing.allocator, &advertised, rows);
    try testing.expectEqual(expected, try snapshot.unchanged(rows));
}

test "unchanged is differential against idle and scan.same" {
    var snapshot: Snapshot = try .init(testing.allocator, &advertised);
    defer snapshot.deinit(testing.allocator);
    try expectIdleDifferential(&snapshot, &observed_rows);

    var edited = observed_rows;
    edited[0].permissions = 0o600;
    try expectIdleDifferential(&snapshot, &edited);
    edited = observed_rows;
    edited[0].blocks = &changed_blocks;
    try expectIdleDifferential(&snapshot, &edited);
    edited = observed_rows;
    edited[2].symlink_target = "z-empty";
    try expectIdleDifferential(&snapshot, &edited);
    edited = observed_rows;
    edited[0].sequence = 999;
    edited[0].modified_s = 123;
    edited[3].no_permissions = false;
    try expectIdleDifferential(&snapshot, &edited);
    try expectIdleDifferential(&snapshot, observed_rows[1..]);
    try expectIdleDifferential(&snapshot, &.{});

    const recreated = [_]FileInfo{ odd_file, directory, link, no_mode, .{
        .name = "t-gone",
        .block_size = block_size,
        .blocks = &empty_blocks,
    }, empty_file };
    try expectIdleDifferential(&snapshot, &recreated);
}

test "duplicates and unsorted observations fail closed" {
    var snapshot: Snapshot = try .init(testing.allocator, &advertised);
    defer snapshot.deinit(testing.allocator);
    const duplicates = [_]FileInfo{ odd_file, odd_file };
    try testing.expectError(error.DuplicateName, snapshot.unchanged(&duplicates));
    try testing.expectError(error.DuplicateName, Snapshot.init(testing.allocator, &duplicates));
    var unsorted = observed_rows;
    mem.swap(FileInfo, &unsorted[0], &unsorted[1]);
    try testing.expectError(error.UnsortedObserved, snapshot.unchanged(&unsorted));
}

fn allocationWorkflow(gpa: Allocator) !void {
    var snapshot: Snapshot = try .init(gpa, &advertised);
    defer snapshot.deinit(gpa);
    var blocks: [64]BlockInfo = undefined;
    const actual = snapshot.find("a-odd", &blocks) orelse return error.TestUnexpectedResult;
    try expectIdentity(odd_file, actual);
    try testing.expect(try snapshot.unchanged(&observed_rows));
}

test "init unwinds every allocation failure" {
    try testing.checkAllAllocationFailures(testing.allocator, allocationWorkflow, .{});
}
