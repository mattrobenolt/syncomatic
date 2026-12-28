//! File-fault and wire-format tests for the journal prototype.

const std = @import("std");
const Crc32 = std.hash.Crc32;
const Io = std.Io;
const mem = std.mem;
const testing = std.testing;
const io = testing.io;

const testingx = @import("testingx");

const journal = @import("journal.zig");
const types = @import("types.zig");
const Change = types.Change;

const fixture_hash = [32]u8{
    0,  1,  2,  3,  4,  5,  6,  7,
    8,  9,  10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31,
};

const fixture_batch = [_]Change{.{
    .path = "a",
    .device = 2,
    .value = .{
        .sequence = 0x0102_0304_0506_0708,
        .revision = .{
            .version = 0x1112_1314_1516_1718,
            .size = 0x2122_2324_2526_2728,
            .mtime_ns = -2,
            .mode = 0o644,
            .deleted = true,
            .block_hash = fixture_hash,
        },
    },
}};

const second_batch = [_]Change{
    .{ .path = "gone", .device = 2, .value = null },
    .{
        .path = "dir/b",
        .device = 1,
        .value = .{
            .sequence = 99,
            .revision = .{
                .version = 7,
                .size = 1234,
                .mtime_ns = 1_700_000_000_000_000_001,
                .mode = 0o755,
                .deleted = false,
                .block_hash = @splat(0xA5),
            },
        },
    },
};

const third_batch = [_]Change{
    .{ .path = "third", .device = 0, .value = null },
    .{ .path = "fourth", .device = 1, .value = null },
};

const replacement_batch = [_]Change{.{
    .path = "replacement",
    .device = 0,
    .value = null,
}};

const fixture_log = [_][]const Change{&fixture_batch};
const all_batches = [_][]const Change{ &fixture_batch, &second_batch, &third_batch };

const Replay = struct {
    expected: []const []const Change,
    index: u32 = 0,

    pub fn apply(self: *Replay, actual: []const Change) !void {
        if (self.index >= self.expected.len) return error.TestUnexpectedResult;
        const expected = self.expected[self.index];
        try testing.expectEqual(expected.len, actual.len);
        for (expected, actual) |*expected_change, *actual_change| {
            try expectChange(expected_change, actual_change);
        }
        self.index += 1;
    }

    fn finish(self: *const Replay) !void {
        const expected_count: u32 = @intCast(self.expected.len);
        try testing.expectEqual(expected_count, self.index);
    }
};

fn expectChange(expected: *const Change, actual: *const Change) !void {
    try testing.expectEqualStrings(expected.path, actual.path);
    try testing.expectEqual(expected.device, actual.device);
    if (expected.value) |*expected_entry| {
        if (actual.value) |*actual_entry| {
            try testing.expectEqual(expected_entry.sequence, actual_entry.sequence);
            const expected_revision = &expected_entry.revision;
            const actual_revision = &actual_entry.revision;
            try testing.expect(expected_revision.eql(actual_revision));
        } else {
            return error.TestUnexpectedResult;
        }
    } else {
        try testing.expect(actual.value == null);
    }
}

fn createJournal(dir: Io.Dir, name: []const u8) !Io.File {
    return dir.createFile(io, name, .{ .read = true, .truncate = true });
}

fn openJournal(dir: Io.Dir, name: []const u8) !Io.File {
    return dir.openFile(io, name, .{ .mode = .read_write });
}

fn readAll(file: Io.File) ![]u8 {
    const size = try file.length(io);
    const bytes = try testing.allocator.alloc(u8, size);
    errdefer testing.allocator.free(bytes);
    const read = try file.readPositionalAll(io, bytes, 0);
    try testing.expectEqual(size, @as(u64, @intCast(read)));
    return bytes;
}

fn expectReplay(file: Io.File, expected: []const []const Change) !void {
    var replay: Replay = .{ .expected = expected };
    try journal.recover(io, file, testing.allocator, &replay);
    try replay.finish();
}

fn expectInvalidAppend(
    file: Io.File,
    changes: []const Change,
    expected_error: anyerror,
) !void {
    try testing.expectError(
        expected_error,
        journal.append(io, file, testing.allocator, changes),
    );
    try expectReplay(file, &fixture_log);
}

fn completeBatches(boundaries: *const [4]u64, cut: u64) u32 {
    var complete: u32 = 0;
    while (complete < all_batches.len) {
        if (boundaries[complete + 1] <= cut) {
            complete += 1;
        } else {
            break;
        }
    }
    return complete;
}

fn expectTruncationCase(
    dir: Io.Dir,
    original: []const u8,
    boundaries: *const [4]u64,
    cut: u64,
) !void {
    var file = try createJournal(dir, "journal");
    defer file.close(io);
    try file.writePositionalAll(io, original[0..cut], 0);

    const complete = completeBatches(boundaries, cut);
    try expectReplay(file, all_batches[0..complete]);
    try testing.expectEqual(boundaries[complete], try file.length(io));

    try journal.append(io, file, testing.allocator, &replacement_batch);
    var expected: [4][]const Change = undefined;
    for (all_batches[0..complete], 0..) |batch, index| expected[index] = batch;
    expected[complete] = &replacement_batch;
    try expectReplay(file, expected[0 .. complete + 1]);
}

fn expectCorruptionCase(dir: Io.Dir, original: []const u8, index: u32) !void {
    const damaged = try testing.allocator.dupe(u8, original);
    defer testing.allocator.free(damaged);
    damaged[index] ^= 1;

    var file = try createJournal(dir, "journal");
    defer file.close(io);
    try file.writePositionalAll(io, damaged, 0);
    var replay: Replay = .{ .expected = all_batches[0..2] };
    try testing.expectError(
        error.CorruptJournal,
        journal.recover(io, file, testing.allocator, &replay),
    );
    const after = try readAll(file);
    defer testing.allocator.free(after);
    try testing.expectEqualSlices(u8, damaged, after);
}

const FullTailFault = enum {
    zero_tail,
    missing_first_page,
    missing_last_page,
};

const page_size: u64 = 4096;

fn expectFullSizedTailRejected(
    dir: Io.Dir,
    original: []const u8,
    prefix_size: u64,
    fault: FullTailFault,
) !void {
    try testing.expect(prefix_size + page_size < original.len);
    const damaged = try testing.allocator.dupe(u8, original);
    defer testing.allocator.free(damaged);
    switch (fault) {
        .zero_tail => @memset(damaged[prefix_size..], 0),
        .missing_first_page => @memset(damaged[prefix_size..][0..page_size], 0),
        .missing_last_page => @memset(damaged[prefix_size + page_size ..], 0),
    }

    var file = try createJournal(dir, "journal");
    defer file.close(io);
    try file.writePositionalAll(io, damaged, 0);
    var replay: Replay = .{ .expected = &fixture_log };
    try testing.expectError(
        error.CorruptJournal,
        journal.recover(io, file, testing.allocator, &replay),
    );
    try testing.expectEqual(@as(u32, 1), replay.index);

    const after = try readAll(file);
    defer testing.allocator.free(after);
    try testing.expectEqualSlices(u8, damaged, after);
}

fn repairRecordChecksum(record: []u8) void {
    var checksum: Crc32 = .init();
    checksum.update(record[0..20]);
    checksum.update(record[20 .. record.len - 12]);
    mem.writeInt(u32, record[record.len - 4 ..][0..4], checksum.final(), .little);
}

test "wire fixture and empty recovery" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var file = try createJournal(temporary.dir, "journal");
    defer file.close(io);

    try expectReplay(file, &.{});
    try journal.append(io, file, testing.allocator, &fixture_batch);
    const actual = try readAll(file);
    defer testing.allocator.free(actual);
    const expected = testingx.hex(
        "53 59 4e 4a 4e 4c 30 31 4c 00 00 00 01 00 00 00 " ++
            "ca 98 06 6a 01 00 00 00 02 01 08 07 06 05 04 03 " ++
            "02 01 18 17 16 15 14 13 12 11 28 27 26 25 24 23 " ++
            "22 21 fe ff ff ff ff ff ff ff a4 01 00 00 01 00 " ++
            "01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 " ++
            "11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 61 " ++
            "53 59 4e 4a 43 4d 54 31 e8 2a 5a b1",
    );
    try testing.expectEqualSlices(u8, expected, actual);
    try expectReplay(file, &fixture_log);
}

test "multiple batches round trip every entry field" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var file = try createJournal(temporary.dir, "journal");
    defer file.close(io);

    for (all_batches) |batch| {
        try journal.append(io, file, testing.allocator, batch);
    }
    try expectReplay(file, &all_batches);
}

test "truncation at every byte preserves only complete batches" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var source = try createJournal(temporary.dir, "source");
    defer source.close(io);

    var boundaries: [4]u64 = .{ 0, 0, 0, 0 };
    for (all_batches, 0..) |batch, index| {
        try journal.append(io, source, testing.allocator, batch);
        boundaries[index + 1] = try source.length(io);
    }
    const original = try readAll(source);
    defer testing.allocator.free(original);

    var cut: u64 = 0;
    while (cut <= original.len) : (cut += 1) {
        try expectTruncationCase(temporary.dir, original, &boundaries, cut);
    }
}

test "single-bit corruption at every byte is rejected without truncation" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var source = try createJournal(temporary.dir, "source");
    defer source.close(io);
    for (all_batches[0..2]) |batch| {
        try journal.append(io, source, testing.allocator, batch);
    }
    const original = try readAll(source);
    defer testing.allocator.free(original);

    for (0..original.len) |index| {
        try expectCorruptionCase(temporary.dir, original, @intCast(index));
    }
}

test "full-sized zero and missing-page tails fail closed" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var source = try createJournal(temporary.dir, "source");
    defer source.close(io);

    var long_path: [4096]u8 = @splat('p');
    const large_batch = [_]Change{.{ .path = &long_path, .device = 1, .value = null }};
    try journal.append(io, source, testing.allocator, &fixture_batch);
    const prefix_size = try source.length(io);
    try journal.append(io, source, testing.allocator, &large_batch);
    const expected = [_][]const Change{ &fixture_batch, &large_batch };
    try expectReplay(source, &expected);

    const original = try readAll(source);
    defer testing.allocator.free(original);
    const faults = [_]FullTailFault{ .zero_tail, .missing_first_page, .missing_last_page };
    for (faults) |fault| {
        try expectFullSizedTailRejected(temporary.dir, original, prefix_size, fault);
    }
}

test "length corruption is not classified as an incomplete tail" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var file = try createJournal(temporary.dir, "journal");
    defer file.close(io);
    try journal.append(io, file, testing.allocator, &fixture_batch);

    const damaged = try readAll(file);
    defer testing.allocator.free(damaged);
    damaged[8] ^= 1;
    try file.writePositionalAll(io, damaged, 0);
    var replay: Replay = .{ .expected = &fixture_log };
    try testing.expectError(
        error.CorruptJournal,
        journal.recover(io, file, testing.allocator, &replay),
    );
    try testing.expectEqual(@as(u64, @intCast(damaged.len)), try file.length(io));
}

test "invalid presence is rejected even with repaired checksums" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var file = try createJournal(temporary.dir, "journal");
    defer file.close(io);
    try journal.append(io, file, testing.allocator, &fixture_batch);

    const damaged = try readAll(file);
    defer testing.allocator.free(damaged);
    damaged[25] = 2;
    repairRecordChecksum(damaged);
    try file.writePositionalAll(io, damaged, 0);
    var replay: Replay = .{ .expected = &fixture_log };
    try testing.expectError(
        error.CorruptJournal,
        journal.recover(io, file, testing.allocator, &replay),
    );
}

test "reopened recovery repairs a torn tail before append" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var first_size: u64 = 0;
    {
        var file = try createJournal(temporary.dir, "journal");
        defer file.close(io);
        try journal.append(io, file, testing.allocator, &fixture_batch);
        first_size = try file.length(io);
    }
    {
        var file = try openJournal(temporary.dir, "journal");
        defer file.close(io);
        try expectReplay(file, &fixture_log);
        try journal.append(io, file, testing.allocator, &second_batch);
        try file.setLength(io, first_size + 11);
        try file.sync(io);
    }
    {
        var file = try openJournal(temporary.dir, "journal");
        defer file.close(io);
        try expectReplay(file, &fixture_log);
        try testing.expectEqual(first_size, try file.length(io));
        try journal.append(io, file, testing.allocator, &replacement_batch);
    }

    var file = try openJournal(temporary.dir, "journal");
    defer file.close(io);
    const expected = [_][]const Change{ &fixture_batch, &replacement_batch };
    try expectReplay(file, &expected);
}

test "invalid batches leave the file unchanged" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var file = try createJournal(temporary.dir, "journal");
    defer file.close(io);
    try journal.append(io, file, testing.allocator, &fixture_batch);
    const original = try readAll(file);
    defer testing.allocator.free(original);

    try expectInvalidAppend(file, &.{}, error.EmptyBatch);
    const empty_path = [_]Change{.{ .path = "", .device = 0, .value = null }};
    try expectInvalidAppend(file, &empty_path, error.EmptyPath);
    const invalid_device = [_]Change{.{ .path = "a", .device = 3, .value = null }};
    try expectInvalidAppend(file, &invalid_device, error.InvalidDevice);

    var long_path: [4097]u8 = @splat('p');
    const too_long = [_]Change{.{ .path = &long_path, .device = 0, .value = null }};
    try expectInvalidAppend(file, &too_long, error.PathTooLong);

    const many = try testing.allocator.alloc(Change, 1025);
    defer testing.allocator.free(many);
    for (many) |*change| change.* = .{ .path = "x", .device = 0, .value = null };
    try expectInvalidAppend(file, many, error.TooManyChanges);
    for (many[0..1024]) |*change| change.path = long_path[0..4096];
    try expectInvalidAppend(file, many[0..1024], error.BatchTooLarge);

    const after = try readAll(file);
    defer testing.allocator.free(after);
    try testing.expectEqualSlices(u8, original, after);
}
