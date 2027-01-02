//! Compact FileInfo projections for request serving and idle scans.
//!
//! Names, symlink targets, and block hashes occupy one owned pool with bounded
//! hash slack for single-file replacements. Each projection borrows its caller's
//! block array, which must stay untouched until the projection is consumed.
//! Versions and unrelated wire metadata are omitted.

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
const replacement_hash_bytes: u32 = 32 * 64 * hash_length;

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
    rows: []Row,
    pool: []u8,
    pool_used: u32,

    pub const empty: Snapshot = .{ .rows = &.{}, .pool = &.{}, .pool_used = 0 };

    pub fn init(gpa: Allocator, files: []const FileInfo) !Snapshot {
        if (files.len > max_files) return error.TooManyFiles;
        const pool_used = try measure(files);
        if (files.len == 0) return .empty;
        const pool_size = math.add(u32, pool_used, replacement_hash_bytes) catch {
            return error.SnapshotTooLarge;
        };

        const rows = try gpa.alloc(Row, files.len);
        errdefer gpa.free(rows);
        const pool = try gpa.alloc(u8, pool_size);
        errdefer gpa.free(pool);
        pack(rows, pool[0..pool_used], files);

        mem.sortUnstable(Row, rows, @as([]const u8, pool), rowLessThan);
        for (rows[1..], 1..) |row, index| {
            const left = readString(pool, rows[index - 1].name_offset);
            const right = readString(pool, row.name_offset);
            if (mem.eql(u8, left, right)) return error.DuplicateName;
        }
        return .{ .rows = rows, .pool = pool, .pool_used = pool_used };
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

    const Replacement = struct {
        row_index: usize,
        blocks_offset: u32,
        pool_used: u32,
    };

    /// Check whether one announced regular file can replace an existing row.
    pub fn canReplace(self: *const Snapshot, file: FileInfo) !bool {
        return (try self.replacement(file)) != null;
    }

    /// Replace one row after its announcement succeeds, without allocating.
    /// The caller must first establish `canReplace(file)`.
    pub fn replace(self: *Snapshot, file: FileInfo) void {
        const target = (self.replacement(file) catch unreachable) orelse unreachable;

        // Stage the bounded hashes so even a projection of this snapshot can be
        // replaced without later copies observing earlier writes.
        var hashes: [64 * hash_length]u8 = undefined;
        for (file.blocks, 0..) |block, index| {
            const offset = index * hash_length;
            @memcpy(hashes[offset..][0..hash_length], block.hash);
        }
        const hash_bytes = file.blocks.len * hash_length;
        @memcpy(self.pool[target.blocks_offset..][0..hash_bytes], hashes[0..hash_bytes]);

        const row = &self.rows[target.row_index];
        row.sequence = file.sequence;
        row.size = @intCast(file.size);
        row.block_size = file.block_size;
        row.blocks_offset = target.blocks_offset;
        row.permissions = @intCast(file.permissions);
        row.block_count = @intCast(file.blocks.len);
        row.flags = .{
            .kind = @intCast(@backingInt(file.type)),
            .deleted = file.deleted,
            .no_permissions = file.no_permissions,
            .reserved = 0,
        };
        self.pool_used = target.pool_used;
    }

    fn replacement(self: *const Snapshot, file: FileInfo) !?Replacement {
        try scan.validate(file);
        if (file.deleted or file.type != .FILE_INFO_TYPE_FILE) return null;

        const context: Lookup = .{ .pool = self.pool, .name = file.name };
        const row_index = sort.binarySearch(
            Row,
            self.rows,
            context,
            lookupOrder,
        ) orelse return null;
        const row = self.rows[row_index];
        const regular: u3 = @intCast(@backingInt(file.type));
        if (row.flags.deleted or row.flags.kind != regular) return null;

        var blocks_offset = row.blocks_offset;
        var pool_used = self.pool_used;
        if (file.blocks.len > row.block_count) {
            assert(self.pool_used <= self.pool.len);
            const hash_bytes: u32 = @intCast(file.blocks.len * hash_length);
            if (hash_bytes > self.pool.len - self.pool_used) return null;
            blocks_offset = self.pool_used;
            pool_used += hash_bytes;
        }
        return .{ .row_index = row_index, .blocks_offset = blocks_offset, .pool_used = pool_used };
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
    try testing.expect(!try snapshot.canReplace(empty_file));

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

fn expectRawState(
    snapshot: *const Snapshot,
    rows: []const Row,
    pool: []const u8,
    pool_used: u32,
) !void {
    try testing.expectEqual(pool_used, snapshot.pool_used);
    try testing.expectEqualSlices(u8, mem.sliceAsBytes(rows), mem.sliceAsBytes(snapshot.rows));
    try testing.expectEqualSlices(u8, pool, snapshot.pool);
}

test "replace grows from empty, owns its input, and preserves other rows" {
    const files = [_]FileInfo{ empty_file, directory, odd_file };
    var snapshot: Snapshot = try .init(testing.allocator, &files);
    defer snapshot.deinit(testing.allocator);
    try testing.expectEqual(
        @as(usize, replacement_hash_bytes),
        snapshot.pool.len - snapshot.pool_used,
    );

    const rows_before = try testing.allocator.dupe(Row, snapshot.rows);
    defer testing.allocator.free(rows_before);
    const initial_used = snapshot.pool_used;
    const initial_offset = snapshot.rows[snapshot.rows.len - 1].blocks_offset;

    var name = "z-empty".*;
    var first = first_hash[0..32].*;
    var second = second_hash[0..32].*;
    var input_blocks = [_]BlockInfo{
        .{ .size = block_size, .hash = &first },
        .{ .offset = block_size, .size = 3, .hash = &second },
    };
    const input: FileInfo = .{
        .name = &name,
        .size = block_size + 3,
        .permissions = 0o600,
        .sequence = 17,
        .block_size = block_size,
        .blocks = &input_blocks,
    };
    const grown: FileInfo = .{
        .name = "z-empty",
        .size = block_size + 3,
        .permissions = 0o600,
        .sequence = 17,
        .block_size = block_size,
        .blocks = &odd_blocks,
    };
    try testing.expect(try snapshot.canReplace(input));
    snapshot.replace(input);

    const grown_row = snapshot.rows[snapshot.rows.len - 1];
    try testing.expect(grown_row.blocks_offset != initial_offset);
    try testing.expectEqual(initial_used, grown_row.blocks_offset);
    try testing.expectEqual(initial_used + 2 * hash_length, snapshot.pool_used);
    try testing.expectEqualSlices(
        u8,
        mem.sliceAsBytes(rows_before[0 .. rows_before.len - 1]),
        mem.sliceAsBytes(snapshot.rows[0 .. snapshot.rows.len - 1]),
    );

    @memset(&name, 'x');
    @memset(&first, 0);
    @memset(&second, 0);
    @memset(&input_blocks, .{});
    var blocks: [64]BlockInfo = undefined;
    const actual = snapshot.find("z-empty", &blocks) orelse return error.TestUnexpectedResult;
    try expectIdentity(grown, actual);
    try expectIdentity(
        odd_file,
        snapshot.find("a-odd", &blocks) orelse return error.TestUnexpectedResult,
    );
    try expectIdentity(
        directory,
        snapshot.find("d-dir", &blocks) orelse return error.TestUnexpectedResult,
    );

    const grown_advertised = [_]FileInfo{ grown, directory, odd_file };
    const grown_observed = [_]FileInfo{ odd_file, directory, grown };
    try testing.expect(try idle.unchanged(testing.allocator, &grown_advertised, &grown_observed));
    try testing.expect(try snapshot.unchanged(&grown_observed));
    var changed_observed = grown_observed;
    changed_observed[2].permissions = 0o640;
    try testing.expect(!try idle.unchanged(
        testing.allocator,
        &grown_advertised,
        &changed_observed,
    ));
    try testing.expect(!try snapshot.unchanged(&changed_observed));

    var changed = grown;
    changed.sequence = 18;
    changed.no_permissions = true;
    changed.blocks = &changed_blocks;
    try testing.expect(try snapshot.canReplace(changed));
    snapshot.replace(changed);
    try testing.expectEqual(
        grown_row.blocks_offset,
        snapshot.rows[snapshot.rows.len - 1].blocks_offset,
    );
    try testing.expectEqual(initial_used + 2 * hash_length, snapshot.pool_used);
    try expectIdentity(
        changed,
        snapshot.find("z-empty", &blocks) orelse return error.TestUnexpectedResult,
    );

    var shrunk = empty_file;
    shrunk.permissions = 0o600;
    shrunk.sequence = 19;
    try testing.expect(try snapshot.canReplace(shrunk));
    snapshot.replace(shrunk);
    try testing.expectEqual(
        grown_row.blocks_offset,
        snapshot.rows[snapshot.rows.len - 1].blocks_offset,
    );
    try testing.expectEqual(initial_used + 2 * hash_length, snapshot.pool_used);
    try expectIdentity(
        shrunk,
        snapshot.find("z-empty", &blocks) orelse return error.TestUnexpectedResult,
    );

    const final_advertised = [_]FileInfo{ shrunk, directory, odd_file };
    const final_observed = [_]FileInfo{ odd_file, directory, shrunk };
    try testing.expect(try idle.unchanged(testing.allocator, &final_advertised, &final_observed));
    try testing.expect(try snapshot.unchanged(&final_observed));
    try testing.expectEqualSlices(
        u8,
        mem.sliceAsBytes(rows_before[0 .. rows_before.len - 1]),
        mem.sliceAsBytes(snapshot.rows[0 .. snapshot.rows.len - 1]),
    );
    try expectIdentity(
        odd_file,
        snapshot.find("a-odd", &blocks) orelse return error.TestUnexpectedResult,
    );
    try expectIdentity(
        directory,
        snapshot.find("d-dir", &blocks) orelse return error.TestUnexpectedResult,
    );
}

test "replacement slack exhaustion rejects growth without mutation" {
    var snapshot: Snapshot = try .init(testing.allocator, &.{empty_file});
    defer snapshot.deinit(testing.allocator);
    var grown = empty_file;
    grown.size = block_size + 3;
    grown.blocks = &odd_blocks;

    const growths = replacement_hash_bytes / (2 * hash_length);
    for (0..growths) |_| {
        try testing.expect(try snapshot.canReplace(grown));
        snapshot.replace(grown);
        try testing.expect(try snapshot.canReplace(empty_file));
        snapshot.replace(empty_file);
    }
    try testing.expectEqual(snapshot.pool.len, @as(usize, snapshot.pool_used));

    const rows_before = try testing.allocator.dupe(Row, snapshot.rows);
    defer testing.allocator.free(rows_before);
    const pool_before = try testing.allocator.dupe(u8, snapshot.pool);
    defer testing.allocator.free(pool_before);
    const used_before = snapshot.pool_used;
    try testing.expect(!try snapshot.canReplace(grown));
    try expectRawState(&snapshot, rows_before, pool_before, used_before);

    // A map that fits its current allocation needs no slack.
    try testing.expect(try snapshot.canReplace(empty_file));
    snapshot.replace(empty_file);
    try expectRawState(&snapshot, rows_before, pool_before, used_before);
}

test "canReplace rejects poison and invalid targets without mutation" {
    var snapshot: Snapshot = try .init(testing.allocator, &advertised);
    defer snapshot.deinit(testing.allocator);
    @memset(snapshot.pool[snapshot.pool_used..], 0xa5);
    const rows_before = try testing.allocator.dupe(Row, snapshot.rows);
    defer testing.allocator.free(rows_before);
    const pool_before = try testing.allocator.dupe(u8, snapshot.pool);
    defer testing.allocator.free(pool_before);
    const used_before = snapshot.pool_used;

    const invalid: FileInfo = .{ .name = "a-odd", .size = -1, .block_size = block_size };
    try testing.expectError(error.InvalidBlockMap, snapshot.canReplace(invalid));
    try expectRawState(&snapshot, rows_before, pool_before, used_before);

    const short_hash_blocks = [_]BlockInfo{.{ .size = 3, .hash = first_hash[0..31] }};
    var bad_hash = empty_file;
    bad_hash.name = "a-odd";
    bad_hash.size = 3;
    bad_hash.blocks = &short_hash_blocks;
    try testing.expectError(error.InvalidBlockMap, snapshot.canReplace(bad_hash));
    try expectRawState(&snapshot, rows_before, pool_before, used_before);

    var deleted = odd_file;
    deleted.deleted = true;
    deleted.size = 0;
    deleted.block_size = 0;
    deleted.blocks = &.{};
    try testing.expect(!try snapshot.canReplace(deleted));
    try expectRawState(&snapshot, rows_before, pool_before, used_before);

    var new_directory = directory;
    new_directory.name = "a-odd";
    try testing.expect(!try snapshot.canReplace(new_directory));
    try expectRawState(&snapshot, rows_before, pool_before, used_before);

    var target = empty_file;
    target.name = "d-dir";
    try testing.expect(!try snapshot.canReplace(target));
    target.name = "l-link";
    try testing.expect(!try snapshot.canReplace(target));
    target.name = "t-gone";
    try testing.expect(!try snapshot.canReplace(target));
    target.name = "missing";
    try testing.expect(!try snapshot.canReplace(target));
    try expectRawState(&snapshot, rows_before, pool_before, used_before);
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
