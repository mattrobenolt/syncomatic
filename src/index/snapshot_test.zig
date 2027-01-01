//! Wire-format, round-trip, truncation, and corruption tests for snapshots.

const std = @import("std");
const crc32c = std.hash.crc.@"CRC-32/ISCSI";
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const io = testing.io;

const testingx = @import("testingx");

const Index = @import("Index.zig");
const snapshot = @import("snapshot.zig");
const types = @import("types.zig");
const Entry = types.Entry;
const Revision = types.Revision;
const Visit = types.Visit;

const header_size: u32 = 28;
const payload_checksum_offset: u32 = 20;
const header_checksum_offset: u32 = 24;
const revision_size: u32 = 61;
const fixture_hash = [32]u8{
    0,  1,  2,  3,  4,  5,  6,  7,
    8,  9,  10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31,
};
const fixture_revision: Revision = .{
    .version = 0x1112_1314_1516_1718,
    .size = 0x2122_2324_2526_2728,
    .mtime_ns = -2,
    .mode = 0o644,
    .deleted = true,
    .block_hash = fixture_hash,
};
const fixture_entry: Entry = .{
    .sequence = 0x0102_0304_0506_0708,
    .revision = fixture_revision,
};
const fixture_peer: Entry = .{
    .sequence = 0x3132_3334_3536_3738,
    .revision = fixture_revision,
};
const live_entry: Entry = .{
    .sequence = 7,
    .revision = .{
        .version = 70,
        .size = 700,
        .mtime_ns = 7_000,
        .mode = 0o640,
        .deleted = false,
        .block_hash = @splat(0x70),
    },
};
const tombstone_entry: Entry = .{
    .sequence = 8,
    .revision = .{
        .version = 80,
        .size = 0,
        .mtime_ns = 8_000,
        .mode = 0o600,
        .deleted = true,
        .block_hash = @splat(0x80),
    },
};
const other_tombstone: Entry = .{
    .sequence = 9,
    .revision = .{
        .version = 90,
        .size = 0,
        .mtime_ns = 9_000,
        .mode = 0o755,
        .deleted = true,
        .block_hash = @splat(0x90),
    },
};

fn createSnapshot(dir: Io.Dir, name: []const u8) !Io.File {
    return dir.createFile(io, name, .{
        .read = true,
        .truncate = true,
        .exclusive = false,
    });
}

fn replaceContents(file: Io.File, bytes: []const u8) !void {
    try file.setLength(io, 0);
    try file.writePositionalAll(io, bytes, 0);
}

fn readAll(file: Io.File, arena: Allocator) ![]u8 {
    const size = try file.length(io);
    const bytes = try arena.alloc(u8, size);
    const count = try file.readPositionalAll(io, bytes, 0);
    try testing.expectEqual(size, @as(u64, @intCast(count)));
    return bytes;
}

fn appendFixture(index: *Index) !void {
    try index.append("a", .{ fixture_entry, fixture_peer, null });
}

fn expectEntry(expected: ?Entry, actual: ?Entry) !void {
    if (expected == null or actual == null) {
        try testing.expectEqual(expected == null, actual == null);
        return;
    }
    try testing.expectEqual(expected.?.sequence, actual.?.sequence);
    try testing.expect(expected.?.revision.eql(&actual.?.revision));
}

fn expectFixture(index: *const Index) !void {
    try expectEntry(fixture_entry, index.get("a", 0));
    try expectEntry(fixture_peer, index.get("a", 1));
    try expectEntry(null, index.get("a", 2));
    try expectEntry(null, index.get("missing", 0));
}

fn expectChecksums(bytes: []const u8) !void {
    const payload_checksum = mem.readInt(u32, bytes[payload_checksum_offset..][0..4], .little);
    try testing.expectEqual(crc32c.hash(bytes[header_size..]), payload_checksum);
    const header_checksum = mem.readInt(u32, bytes[header_checksum_offset..][0..4], .little);
    try testing.expectEqual(crc32c.hash(bytes[0..header_checksum_offset]), header_checksum);
}

fn repairChecksums(bytes: []u8) void {
    const payload_checksum = crc32c.hash(bytes[header_size..]);
    mem.writeInt(u32, bytes[payload_checksum_offset..][0..4], payload_checksum, .little);
    const header_checksum = crc32c.hash(bytes[0..header_checksum_offset]);
    mem.writeInt(u32, bytes[header_checksum_offset..][0..4], header_checksum, .little);
}

fn expectReadError(file: Io.File, bytes: []const u8, expected_error: anyerror) !void {
    try replaceContents(file, bytes);
    var recovered: Index = .init(testing.allocator);
    defer recovered.deinit();
    try testing.expectError(
        expected_error,
        snapshot.read(testing.allocator, io, file, &recovered),
    );
}

fn expectVisibleCount(index: *const Index, expected: u32) !void {
    const Counter = struct {
        const Self = @This();

        count: u32 = 0,

        fn callback(context: *anyopaque, path: []const u8, device: u8, entry: *const Entry) void {
            _ = path;
            _ = device;
            _ = entry;
            const self: *Self = @ptrCast(@alignCast(context));
            self.count += 1;
        }
    };
    var counter: Counter = .{};
    const visit: Visit = .{ .context = &counter, .callback = Counter.callback };
    index.scan("", visit);
    try testing.expectEqual(expected, counter.count);
}

test "wire fixture round trips and trailing bytes are outside the snapshot" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var file = try createSnapshot(temporary.dir, "snapshot");
    defer file.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();
    try appendFixture(&index);
    const end = try snapshot.write(gpa, io, file, &index);
    try testing.expectEqual(@as(u64, 114), end);
    try testing.expectEqual(end, try snapshot.endOffset(io, file));

    const actual = try readAll(file, arena);
    const expected = testingx.hex(
        "53 59 4e 53 4e 50 30 31 03 00 00 00 56 00 00 00 " ++
            "00 00 00 00 8f 22 8b 41 ff 59 c6 66 00 00 01 00 " ++
            "01 00 00 03 18 17 16 15 14 13 12 11 28 27 26 25 " ++
            "24 23 22 21 fe ff ff ff ff ff ff ff a4 01 00 00 " ++
            "01 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e " ++
            "0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e " ++
            "1f 08 07 06 05 04 03 02 01 38 37 36 35 34 33 32 " ++
            "31 61",
    );
    try testing.expectEqualSlices(u8, expected, actual);
    try expectChecksums(actual);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectEqual(end, try snapshot.read(gpa, io, file, &recovered));
    try expectFixture(&recovered);

    const trailing = testingx.hex("de ad be ef 00 ff");
    try file.writePositionalAll(io, trailing, end);
    try testing.expectEqual(end, try snapshot.endOffset(io, file));
    var with_trailing: Index = .init(gpa);
    defer with_trailing.deinit();
    try testing.expectEqual(end, try snapshot.read(gpa, io, file, &with_trailing));
    try expectFixture(&with_trailing);
    try testing.expectError(error.NonEmptyFile, snapshot.write(gpa, io, file, &index));
}

test "version 2 snapshots are rejected without migration" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var file = try createSnapshot(temporary.dir, "snapshot");
    defer file.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();
    try appendFixture(&index);
    _ = try snapshot.write(gpa, io, file, &index);

    const previous = try readAll(file, arena);
    mem.writeInt(u32, previous[8..12], 2, .little);
    const header_checksum = crc32c.hash(previous[0..header_checksum_offset]);
    mem.writeInt(u32, previous[header_checksum_offset..][0..4], header_checksum, .little);
    try replaceContents(file, previous);
    try testing.expectError(error.CorruptSnapshot, snapshot.endOffset(io, file));
    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectError(
        error.CorruptSnapshot,
        snapshot.read(gpa, io, file, &recovered),
    );
}

test "empty snapshot has a valid zero-length payload" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var file = try createSnapshot(temporary.dir, "snapshot");
    defer file.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();

    const end = try snapshot.write(gpa, io, file, &index);
    try testing.expectEqual(@as(u64, header_size), end);
    try testing.expectEqual(end, try file.length(io));
    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectEqual(end, try snapshot.read(gpa, io, file, &recovered));
    try expectVisibleCount(&recovered, 0);
}

test "multiple groups preserve sharing, absences, and tombstones" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var file = try createSnapshot(temporary.dir, "snapshot");
    defer file.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();

    try index.append("a", .{ live_entry, live_entry, other_tombstone });
    try index.append("b", .{ tombstone_entry, null, other_tombstone });
    try index.append("d", .{ live_entry, live_entry, live_entry });
    try index.apply(&.{
        .{ .path = "c", .device = 1, .value = tombstone_entry },
        .{ .path = "d", .device = 0, .value = null },
        .{ .path = "d", .device = 1, .value = null },
        .{ .path = "d", .device = 2, .value = null },
    });

    const end = try snapshot.write(gpa, io, file, &index);
    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectEqual(end, try snapshot.read(gpa, io, file, &recovered));
    try expectEntry(live_entry, recovered.get("a", 0));
    try expectEntry(live_entry, recovered.get("a", 1));
    try expectEntry(other_tombstone, recovered.get("a", 2));
    try expectEntry(tombstone_entry, recovered.get("b", 0));
    try expectEntry(null, recovered.get("b", 1));
    try expectEntry(other_tombstone, recovered.get("b", 2));
    try expectEntry(tombstone_entry, recovered.get("c", 1));
    for (0..3) |device| try expectEntry(null, recovered.get("d", @intCast(device)));
    try expectVisibleCount(&recovered, 6);
}

test "front coding handles binary paths and checks previous prefix bounds" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var file = try createSnapshot(temporary.dir, "snapshot");
    defer file.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();

    const paths = [_][]const u8{
        "\x00",
        "\x00\x00",
        "\x00\xff",
        "a",
        "a\x00",
        "a\x00\xff",
        "b",
    };
    for (paths, 0..) |path, path_index| {
        var entry = live_entry;
        entry.sequence = path_index;
        try index.append(path, .{ entry, null, null });
    }

    // Every transition has a one-byte suffix, including those with no prefix.
    const group_size = 4 + 1 + 3 + revision_size + @sizeOf(u64) + 1;
    const expected_end = header_size + paths.len * group_size;
    const end = try snapshot.write(gpa, io, file, &index);
    try testing.expectEqual(@as(u64, @intCast(expected_end)), end);
    const encoded = try readAll(file, arena);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectEqual(end, try snapshot.read(gpa, io, file, &recovered));
    for (paths, 0..) |path, path_index| {
        var expected = live_entry;
        expected.sequence = path_index;
        try expectEntry(expected, recovered.get(path, 0));
        try expectEntry(null, recovered.get(path, 1));
    }

    // The second group may share one byte, not two, with its one-byte predecessor.
    const damaged = try arena.dupe(u8, encoded);
    damaged[header_size + group_size] = 2;
    repairChecksums(damaged);
    try expectReadError(file, damaged, error.CorruptSnapshot);

    // The largest suffix must not wrap when added to a valid nonzero prefix.
    @memcpy(damaged, encoded);
    const second_suffix = header_size + group_size + 2;
    mem.writeInt(u16, damaged[second_suffix..][0..2], 0xffff, .little);
    repairChecksums(damaged);
    try expectReadError(file, damaged, error.CorruptSnapshot);
}

test "maximum shared prefix writes only the nonempty suffix" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var file = try createSnapshot(temporary.dir, "snapshot");
    defer file.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();

    var previous: [4095]u8 = @splat('p');
    var next: [4096]u8 = @splat('p');
    next[4095] = 'x';
    try index.append(&previous, .{ live_entry, null, null });
    try index.append(&next, .{ live_entry, null, null });

    const group_overhead = 4 + 1 + 3 + revision_size + @sizeOf(u64);
    const first_group_size = group_overhead + previous.len;
    const second_group_size = group_overhead + 1;
    const expected_end = header_size + first_group_size + second_group_size;
    const end = try snapshot.write(gpa, io, file, &index);
    try testing.expectEqual(@as(u64, @intCast(expected_end)), end);
    const encoded = try readAll(file, arena);
    const second_group = header_size + first_group_size;
    try testing.expectEqual(
        @as(u16, 4095),
        mem.readInt(u16, encoded[second_group..][0..2], .little),
    );
    try testing.expectEqual(
        @as(u16, 1),
        mem.readInt(u16, encoded[second_group + 2 ..][0..2], .little),
    );
    try testing.expectEqual(@as(u8, 'x'), encoded[encoded.len - 1]);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectEqual(end, try snapshot.read(gpa, io, file, &recovered));
    try expectEntry(live_entry, recovered.get(&previous, 0));
    try expectEntry(live_entry, recovered.get(&next, 0));
}

test "every truncation is rejected before a complete snapshot" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var source = try createSnapshot(temporary.dir, "source");
    defer source.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();
    try appendFixture(&index);
    _ = try snapshot.write(gpa, io, source, &index);
    const original = try readAll(source, arena);

    var file = try createSnapshot(temporary.dir, "case");
    defer file.close(io);
    for (0..original.len) |cut| {
        try replaceContents(file, original[0..cut]);
        try testing.expectError(error.CorruptSnapshot, snapshot.endOffset(io, file));
        var recovered: Index = .init(gpa);
        defer recovered.deinit();
        try testing.expectError(
            error.CorruptSnapshot,
            snapshot.read(gpa, io, file, &recovered),
        );
    }
}

test "every single-bit flip is rejected and endOffset never scans payload" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var source = try createSnapshot(temporary.dir, "source");
    defer source.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();
    try appendFixture(&index);
    _ = try snapshot.write(gpa, io, source, &index);
    const original = try readAll(source, arena);
    const damaged = try arena.dupe(u8, original);

    var file = try createSnapshot(temporary.dir, "case");
    defer file.close(io);
    for (original, 0..) |byte, byte_index| {
        @memcpy(damaged, original);
        for (0..8) |raw_bit| {
            const bit: u3 = @intCast(raw_bit);
            damaged[byte_index] = byte ^ (@as(u8, 1) << bit);
            try replaceContents(file, damaged);
            if (byte_index < header_size) {
                try testing.expectError(error.CorruptSnapshot, snapshot.endOffset(io, file));
            } else {
                try testing.expectEqual(original.len, try snapshot.endOffset(io, file));
            }
            var recovered: Index = .init(gpa);
            defer recovered.deinit();
            try testing.expectError(
                error.CorruptSnapshot,
                snapshot.read(gpa, io, file, &recovered),
            );
        }
    }
}

test "semantic bounds are checked even when checksums are repaired" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var source = try createSnapshot(temporary.dir, "source");
    defer source.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();
    try appendFixture(&index);
    _ = try snapshot.write(gpa, io, source, &index);
    const original = try readAll(source, arena);
    const damaged = try arena.dupe(u8, original);

    const Mutation = struct { offset: u32, value: u8 };
    const mutations = [_]Mutation{
        .{ .offset = 28, .value = 1 }, // Prefix before the first path.
        .{ .offset = 30, .value = 0 }, // Empty suffix.
        .{ .offset = 31, .value = 0x10 }, // Path longer than 4096 bytes.
        .{ .offset = 32, .value = 0 }, // No revisions.
        .{ .offset = 32, .value = 4 }, // Too many revisions.
        .{ .offset = 33, .value = 1 }, // Slot outside the revision array.
        .{ .offset = 33, .value = 4 }, // Invalid absence marker.
        .{ .offset = 64, .value = 2 }, // Non-boolean deletion flag.
    };
    var file = try createSnapshot(temporary.dir, "case");
    defer file.close(io);
    for (mutations) |mutation| {
        @memcpy(damaged, original);
        damaged[mutation.offset] = mutation.value;
        repairChecksums(damaged);
        try expectReadError(file, damaged, error.CorruptSnapshot);
    }

    const extended = try arena.alloc(u8, original.len + 1);
    @memcpy(extended[0..original.len], original);
    extended[original.len] = 0;
    const payload_size = mem.readInt(u64, extended[12..20], .little) + 1;
    mem.writeInt(u64, extended[12..20], payload_size, .little);
    repairChecksums(extended);
    try expectReadError(file, extended, error.CorruptSnapshot);
}

test "unreferenced and duplicate revisions are rejected with valid checksums" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var source = try createSnapshot(temporary.dir, "source");
    defer source.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();
    try index.append("a", .{ live_entry, tombstone_entry, null });
    _ = try snapshot.write(gpa, io, source, &index);
    const original = try readAll(source, arena);
    const damaged = try arena.dupe(u8, original);
    var file = try createSnapshot(temporary.dir, "case");
    defer file.close(io);

    damaged[34] = 0;
    repairChecksums(damaged);
    try expectReadError(file, damaged, error.CorruptSnapshot);

    @memcpy(damaged, original);
    const first_revision = header_size + 8;
    const second_revision = first_revision + revision_size;
    @memcpy(
        damaged[second_revision..][0..revision_size],
        original[first_revision..][0..revision_size],
    );
    repairChecksums(damaged);
    try expectReadError(file, damaged, error.CorruptSnapshot);
}

test "path order is checked independently of checksum validation" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var source = try createSnapshot(temporary.dir, "source");
    defer source.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();
    try appendFixture(&index);
    try index.append("b", .{ live_entry, null, null });
    _ = try snapshot.write(gpa, io, source, &index);
    const original = try readAll(source, arena);
    const damaged = try arena.dupe(u8, original);
    var file = try createSnapshot(temporary.dir, "case");
    defer file.close(io);

    const first_path = header_size + 4 + 1 + 3 + revision_size + 2 * @sizeOf(u64);
    const second_path = original.len - 1;
    damaged[first_path] = 'b';
    damaged[second_path] = 'a';
    repairChecksums(damaged);
    try expectReadError(file, damaged, error.CorruptSnapshot);

    @memcpy(damaged, original);
    damaged[second_path] = 'a';
    repairChecksums(damaged);
    try expectReadError(file, damaged, error.CorruptSnapshot);
}

test "payloads larger than the I/O buffer stream without whole-file storage" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var file = try createSnapshot(temporary.dir, "snapshot");
    defer file.close(io);
    var index: Index = .init(gpa);
    defer index.deinit();

    const group_count = 2048;
    for (0..group_count) |path_index| {
        var path: [1024]u8 = @splat('p');
        const printed = try mem.print(path[0..4], "{d:0>4}", .{path_index});
        try testing.expectEqual(@as(usize, 4), printed.len);
        var entry = live_entry;
        entry.sequence = path_index;
        entry.revision.version = path_index;
        try index.append(&path, .{ entry, null, null });
    }
    const end = try snapshot.write(gpa, io, file, &index);
    try testing.expect(end > 2 * 64 * 1024);
    try testing.expectEqual(end, try snapshot.endOffset(io, file));

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectEqual(end, try snapshot.read(gpa, io, file, &recovered));
    for (0..group_count) |path_index| {
        var path: [1024]u8 = @splat('p');
        _ = try mem.print(path[0..4], "{d:0>4}", .{path_index});
        var expected = live_entry;
        expected.sequence = path_index;
        expected.revision.version = path_index;
        try expectEntry(expected, recovered.get(&path, 0));
        try expectEntry(null, recovered.get(&path, 1));
    }
    try expectVisibleCount(&recovered, group_count);
}
