//! Wire-format, round-trip, truncation, and corruption tests for overlays.

const std = @import("std");
const crc32c = std.hash.crc.@"CRC-32/ISCSI";
const Io = std.Io;
const maxInt = std.math.maxInt;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const io = testing.io;

const testingx = @import("testingx");

const Index = @import("Index.zig");
const snapshot = @import("snapshot.zig");
const Store = @import("Store.zig");
const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;
const Revision = types.Revision;

const overlay_header_size: u32 = 89;
const overlay_cursors_offset: u32 = 37;
const overlay_header_checksum_offset: u32 = 85;
const cursor_size: u32 = 16;
const revision_size: u32 = 61;
const long_path_size = 4096;
const long_batch_size = 512;
const long_paths_at_cap: u32 = @intCast(snapshot.overlay_path_bytes_max / long_path_size);

const BaseFile = struct {
    file: Io.File,
    binding: snapshot.Binding,
    end: u64,
};

const OverlayFile = struct {
    file: Io.File,
    end: u64,
};

const EncodedFixture = struct {
    base: BaseFile,
    head: OverlayFile,
    bytes: []u8,

    fn close(self: *const EncodedFixture) void {
        self.base.file.close(io);
        self.head.file.close(io);
    }
};

fn createFile(dir: Io.Dir, name: []const u8) !Io.File {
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

fn fillLongPath(path: *[long_path_size]u8, path_index: u32) void {
    @memset(path, testingx.hex("70")[0]);
    _ = mem.print(path[long_path_size - 8 ..], "{d:0>8}", .{path_index}) catch unreachable;
}

fn fillLongChanges(paths: [][long_path_size]u8, changes: []Change, first: u32) void {
    for (paths, changes, 0..) |*path, *change, offset| {
        const path_index: u32 = first + @as(u32, @intCast(offset));
        fillLongPath(path, path_index);
        change.* = .{
            .path = path,
            .device = 0,
            .value = makeEntry(path_index, 70, path_index),
        };
    }
}

fn makeEntry(version: u64, salt: u64, sequence: u64) Entry {
    var revision: Revision = .{
        .version = version,
        .size = 1_000 + salt,
        .mtime_ns = @intCast(1_700_000_000_000_000_000 + salt),
        .mode = @intCast(0o600 + salt % 8),
        .deleted = salt % 4 == 0,
        .block_hash = @splat(0),
    };
    mem.writeInt(u64, revision.block_hash[0..8], salt, .little);
    mem.writeInt(u64, revision.block_hash[8..16], version, .little);
    return .{ .revision = revision, .sequence = sequence };
}

fn expectEntry(expected: ?Entry, actual: ?Entry) !void {
    if (expected == null or actual == null) {
        try testing.expectEqual(expected == null, actual == null);
        return;
    }
    try testing.expectEqual(expected.?.sequence, actual.?.sequence);
    try testing.expect(expected.?.revision.eql(&actual.?.revision));
}

fn expectBinding(expected: snapshot.Binding, actual: snapshot.Binding) !void {
    try testing.expectEqual(expected.slot, actual.slot);
    try testing.expectEqual(expected.size, actual.size);
    try testing.expectEqual(expected.checksum, actual.checksum);
}

fn expectCursors(expected: types.Cursors, actual: types.Cursors) !void {
    for (expected, actual) |wanted, found| {
        if (wanted == null or found == null) {
            try testing.expectEqual(wanted == null, found == null);
            continue;
        }
        try testing.expectEqual(wanted.?.index_id, found.?.index_id);
        try testing.expectEqual(wanted.?.sequence, found.?.sequence);
    }
}

fn writeBase(dir: Io.Dir, gpa: Allocator, index: *const Index, slot: u8) !BaseFile {
    const file = try createFile(dir, "base");
    errdefer file.close(io);
    const end = try snapshot.write(io, file, gpa, index);
    const binding = try snapshot.binding(io, file, slot);
    try testing.expectEqual(end, binding.size);
    return .{ .file = file, .binding = binding, .end = end };
}

fn writeHead(
    dir: Io.Dir,
    gpa: Allocator,
    index: *const Index,
    base: snapshot.Binding,
) !OverlayFile {
    const cursors: types.Cursors = @splat(null);
    return writeHeadWithCursors(dir, gpa, index, base, cursors);
}

fn writeHeadWithCursors(
    dir: Io.Dir,
    gpa: Allocator,
    index: *const Index,
    base: snapshot.Binding,
    cursors: types.Cursors,
) !OverlayFile {
    const file = try createFile(dir, "head");
    errdefer file.close(io);
    const end = try snapshot.writeOverlayWithCursors(io, file, gpa, index, base, cursors);
    return .{ .file = file, .end = end };
}

fn writeCorruptionFixture(dir: Io.Dir, gpa: Allocator, arena: Allocator) !EncodedFixture {
    var index: Index = .init(gpa);
    defer index.deinit();
    const old = makeEntry(1, 42, 1);
    try index.append("a", .{ old, old, old });
    const base = try writeBase(dir, gpa, &index, 0);
    errdefer base.file.close(io);
    try index.apply(&.{
        .{ .path = "a", .device = 0, .value = makeEntry(2, 43, 2) },
        .{ .path = "a", .device = 1, .value = makeEntry(3, 44, 3) },
        .{ .path = "b", .device = 0, .value = makeEntry(4, 45, 4) },
    });
    const head = try writeHeadWithCursors(dir, gpa, &index, base.binding, .{
        .{ .index_id = 11, .sequence = 12 },
        null,
        .{ .index_id = 13, .sequence = 0 },
    });
    errdefer head.file.close(io);
    return .{ .base = base, .head = head, .bytes = try readAll(head.file, arena) };
}

fn repairChecksums(bytes: []u8) void {
    const payload_checksum = crc32c.hash(bytes[overlay_header_size..]);
    mem.writeInt(u32, bytes[33..37], payload_checksum, .little);
    const header_checksum = crc32c.hash(bytes[0..overlay_header_checksum_offset]);
    mem.writeInt(u32, bytes[overlay_header_checksum_offset..][0..4], header_checksum, .little);
}

fn expectReadError(file: Io.File, bytes: []const u8) !void {
    try replaceContents(file, bytes);
    var recovered: Index = .init(testing.allocator);
    defer recovered.deinit();
    try testing.expectError(
        error.CorruptOverlay,
        snapshot.readOverlay(io, file, testing.allocator, &recovered),
    );
}

test "empty overlay is self-delimiting and base binding requires exact length" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    const original = makeEntry(1, 42, 1);
    try index.append("a", .{ original, null, null });

    const base = try writeBase(temporary.dir, gpa, &index, 0);
    defer base.file.close(io);
    const head = try writeHead(temporary.dir, gpa, &index, base.binding);
    defer head.file.close(io);
    try testing.expectEqual(@as(u64, overlay_header_size), head.end);
    try testing.expectEqual(head.end, try head.file.length(io));
    const info = try snapshot.overlayInfo(io, head.file);
    try expectBinding(base.binding, info.base);
    try expectCursors(@splat(null), info.cursors);
    try testing.expectEqual(head.end, info.end);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    _ = try snapshot.read(io, base.file, gpa, &recovered);
    try testing.expectEqual(head.end, try snapshot.readOverlay(io, head.file, gpa, &recovered));
    try testing.expectEqual(@as(usize, 0), recovered.deltaCount());
    try expectEntry(original, recovered.get("a", 0));

    try testing.expectError(error.InvalidSlot, snapshot.binding(io, base.file, 2));
    try testing.expectError(
        error.NonEmptyFile,
        snapshot.writeOverlay(io, head.file, gpa, &index, base.binding),
    );
    try base.file.writePositionalAll(io, testingx.hex("00"), base.end);
    try testing.expectError(error.CorruptSnapshot, snapshot.binding(io, base.file, 0));
}

test "filtered snapshot excludes one device and paths left invisible" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var source: Index = .init(gpa);
    defer source.deinit();

    const old0 = makeEntry(1, 41, 1);
    const old1 = makeEntry(2, 42, 2);
    const old2 = makeEntry(3, 43, 3);
    try source.append("a", .{ old0, old1, old2 });
    try source.append("b", .{ null, old1, null });
    try source.append("c", .{ old0, null, null });
    const next0 = makeEntry(4, 44, 4);
    const next2 = makeEntry(5, 45, 5);
    try source.apply(&.{
        .{ .path = "a", .device = 0, .value = next0 },
        .{ .path = "a", .device = 1, .value = makeEntry(6, 46, 6) },
        .{ .path = "a", .device = 2, .value = null },
        .{ .path = "d", .device = 1, .value = makeEntry(7, 47, 7) },
        .{ .path = "e", .device = 2, .value = next2 },
    });

    var expected: Index = .init(gpa);
    defer expected.deinit();
    try expected.append("a", .{ next0, null, null });
    try expected.append("c", .{ old0, null, null });
    try expected.append("e", .{ null, null, next2 });
    const filtered_file = try createFile(temporary.dir, "filtered");
    defer filtered_file.close(io);
    const expected_file = try createFile(temporary.dir, "expected");
    defer expected_file.close(io);
    const filtered_end = try snapshot.writeExcept(io, filtered_file, gpa, &source, 1);
    const expected_end = try snapshot.write(io, expected_file, gpa, &expected);
    try testing.expectEqual(expected_end, filtered_end);
    const filtered_bytes = try readAll(filtered_file, arena);
    try testing.expectEqualSlices(u8, try readAll(expected_file, arena), filtered_bytes);
    try testing.expectEqual(@as(u32, 3), mem.readInt(u32, filtered_bytes[8..12], .little));

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectEqual(filtered_end, try snapshot.read(io, filtered_file, gpa, &recovered));
    try expectEntry(next0, recovered.get("a", 0));
    try expectEntry(null, recovered.get("a", 1));
    try expectEntry(null, recovered.get("a", 2));
    try expectEntry(null, recovered.get("b", 0));
    try expectEntry(old0, recovered.get("c", 0));
    try expectEntry(null, recovered.get("d", 1));
    try expectEntry(next2, recovered.get("e", 2));
    try testing.expectError(
        error.InvalidDevice,
        snapshot.writeExcept(io, filtered_file, gpa, &source, 3),
    );
}

test "overlay v2 round trips three fixed cursor slots" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var index: Index = .init(gpa);
    defer index.deinit();
    const base = try writeBase(temporary.dir, gpa, &index, 0);
    defer base.file.close(io);
    const cursors: types.Cursors = .{
        .{ .index_id = 0x0102_0304_0506_0708, .sequence = 0x2122_2324_2526_2728 },
        null,
        .{ .index_id = 0x3132_3334_3536_3738, .sequence = 0 },
    };
    const head = try writeHeadWithCursors(temporary.dir, gpa, &index, base.binding, cursors);
    defer head.file.close(io);

    const info = try snapshot.overlayInfo(io, head.file);
    try expectBinding(base.binding, info.base);
    try expectCursors(cursors, info.cursors);
    try testing.expectEqual(@as(u64, overlay_header_size), info.end);
    const encoded = try readAll(head.file, arena);
    const expected = testingx.hex(
        "08 07 06 05 04 03 02 01 28 27 26 25 24 23 22 21 " ++
            "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " ++
            "38 37 36 35 34 33 32 31 00 00 00 00 00 00 00 00",
    );
    try testing.expectEqualSlices(
        u8,
        expected,
        encoded[overlay_cursors_offset..overlay_header_checksum_offset],
    );
    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    _ = try snapshot.read(io, base.file, gpa, &recovered);
    try testing.expectEqual(head.end, try snapshot.readOverlay(io, head.file, gpa, &recovered));
}

test "overlay cursor writer rejects invalid values before writing" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    const base = try writeBase(temporary.dir, gpa, &index, 0);
    defer base.file.close(io);
    const file = try createFile(temporary.dir, "invalid-cursors");
    defer file.close(io);
    const invalid = [_]types.Cursor{
        .{ .index_id = 0, .sequence = 0 },
        .{ .index_id = 0, .sequence = 1 },
        .{ .index_id = 1, .sequence = @as(u64, maxInt(i64)) + 1 },
    };
    for (invalid) |cursor| {
        const cursors: types.Cursors = .{ cursor, null, null };
        try testing.expectError(
            error.InvalidCursor,
            snapshot.writeOverlayWithCursors(io, file, gpa, &index, base.binding, cursors),
        );
        try testing.expectEqual(@as(u64, 0), try file.length(io));
    }
}

test "overlay encodes net overrides without materializing inherited devices" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var index: Index = .init(gpa);
    defer index.deinit();

    const old0 = makeEntry(1, 41, 1);
    const old1 = makeEntry(2, 42, 2);
    const old2 = makeEntry(3, 43, 3);
    try index.append("a", .{ old0, old1, old2 });
    try index.append("b", .{ old0, null, null });
    const base = try writeBase(temporary.dir, gpa, &index, 1);
    defer base.file.close(io);

    const tombstone = makeEntry(9, 48, 90);
    const latest = makeEntry(10, 49, 100);
    try testing.expect(tombstone.revision.deleted);
    try index.apply(&.{.{ .path = "a", .device = 0, .value = makeEntry(8, 47, 80) }});
    try index.apply(&.{
        .{ .path = "a", .device = 0, .value = tombstone },
        .{ .path = "a", .device = 1, .value = null },
        .{ .path = "b", .device = 0, .value = old0 },
        .{ .path = "c", .device = 2, .value = makeEntry(9, 50, 91) },
        .{ .path = "c", .device = 2, .value = latest },
        .{ .path = "d", .device = 0, .value = null },
    });
    try testing.expectEqual(@as(usize, 4), index.deltaCount());
    const head = try writeHead(temporary.dir, gpa, &index, base.binding);
    defer head.file.close(io);
    const encoded = try readAll(head.file, arena);

    try testing.expectEqualSlices(u8, testingx.hex("53 59 4e 4f 56 4c 30 31"), encoded[0..8]);
    try testing.expectEqual(@as(u32, 2), mem.readInt(u32, encoded[8..12], .little));
    try testing.expectEqual(@as(u8, 1), encoded[12]);
    try testing.expectEqual(base.binding.size, mem.readInt(u64, encoded[13..21], .little));
    try testing.expectEqual(base.binding.checksum, mem.readInt(u32, encoded[21..25], .little));
    const empty_cursors: [overlay_header_checksum_offset - overlay_cursors_offset]u8 = @splat(0);
    try testing.expectEqualSlices(
        u8,
        &empty_cursors,
        encoded[overlay_cursors_offset..overlay_header_checksum_offset],
    );
    try testing.expectEqual(@as(u8, 1), encoded[93]);
    try testing.expectEqualSlices(u8, &.{ 0, 3, 4 }, encoded[94..97]);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    _ = try snapshot.read(io, base.file, gpa, &recovered);
    try testing.expectEqual(head.end, try snapshot.readOverlay(io, head.file, gpa, &recovered));
    try testing.expectEqual(@as(usize, 4), recovered.deltaCount());
    try expectEntry(tombstone, recovered.get("a", 0));
    try expectEntry(null, recovered.get("a", 1));
    try expectEntry(old2, recovered.get("a", 2));
    try expectEntry(old0, recovered.get("b", 0));
    try expectEntry(latest, recovered.get("c", 2));
    try expectEntry(null, recovered.get("d", 0));

    try head.file.writePositionalAll(io, testingx.hex("de ad be ef 00 ff"), head.end);
    const info = try snapshot.overlayInfo(io, head.file);
    try expectBinding(base.binding, info.base);
    try testing.expectEqual(head.end, info.end);
    var with_journal: Index = .init(gpa);
    defer with_journal.deinit();
    _ = try snapshot.read(io, base.file, gpa, &with_journal);
    try testing.expectEqual(head.end, try snapshot.readOverlay(io, head.file, gpa, &with_journal));
    try expectEntry(old2, with_journal.get("a", 2));
}

test "binary paths and repeated keys recover in arbitrary byte order" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    const paths = [_][]const u8{
        "\x00", "\x00\x00", "\x00\xff", "a", "a\x00", "a\x00\xff", "b", "\x80", "\xff",
    };
    var expected: [paths.len][3]?Entry = @splat(@splat(null));
    for (paths, 0..) |path, path_index| {
        if (path_index % 2 != 0) continue;
        for (0..3) |device| {
            expected[path_index][device] = makeEntry(
                path_index,
                40 + device,
                path_index * 10 + device,
            );
        }
        try index.append(path, expected[path_index]);
    }
    const base = try writeBase(temporary.dir, gpa, &index, 0);
    defer base.file.close(io);

    var reverse_index = paths.len;
    while (reverse_index > 0) {
        reverse_index -= 1;
        const path = paths[reverse_index];
        const present: u8 = @intCast(reverse_index % 3);
        const removed: u8 = @intCast((reverse_index + 1) % 3);
        const final = makeEntry(100 + reverse_index, 50 + reverse_index, 200 + reverse_index);
        try index.apply(&.{.{ .path = path, .device = present, .value = makeEntry(90, 60, 90) }});
        try index.apply(&.{
            .{ .path = path, .device = present, .value = final },
            .{ .path = path, .device = removed, .value = null },
        });
        expected[reverse_index][present] = final;
        expected[reverse_index][removed] = null;
    }
    try testing.expectEqual(paths.len, index.deltaCount());
    const head = try writeHead(temporary.dir, gpa, &index, base.binding);
    defer head.file.close(io);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    _ = try snapshot.read(io, base.file, gpa, &recovered);
    try testing.expectEqual(head.end, try snapshot.readOverlay(io, head.file, gpa, &recovered));
    try testing.expectEqual(paths.len, recovered.deltaCount());
    for (paths, 0..) |path, path_index| {
        for (0..3) |device| {
            try expectEntry(expected[path_index][device], recovered.get(path, @intCast(device)));
        }
    }
}

test "every overlay truncation and single-bit flip is rejected" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const fixture = try writeCorruptionFixture(temporary.dir, gpa, arena);
    defer fixture.close();
    const original = fixture.bytes;
    const damaged = try arena.dupe(u8, original);

    for (0..original.len) |cut| {
        try replaceContents(fixture.head.file, original[0..cut]);
        try testing.expectError(
            error.CorruptOverlay,
            snapshot.overlayInfo(io, fixture.head.file),
        );
        var recovered: Index = .init(gpa);
        defer recovered.deinit();
        try testing.expectError(
            error.CorruptOverlay,
            snapshot.readOverlay(io, fixture.head.file, gpa, &recovered),
        );
    }

    for (original, 0..) |byte, byte_index| {
        @memcpy(damaged, original);
        for (0..8) |raw_bit| {
            const bit: u3 = @intCast(raw_bit);
            damaged[byte_index] = byte ^ (@as(u8, 1) << bit);
            try replaceContents(fixture.head.file, damaged);
            if (byte_index < overlay_header_size) {
                try testing.expectError(
                    error.CorruptOverlay,
                    snapshot.overlayInfo(io, fixture.head.file),
                );
            } else {
                const info = try snapshot.overlayInfo(io, fixture.head.file);
                try testing.expectEqual(original.len, info.end);
            }
            try expectReadError(fixture.head.file, damaged);
        }
    }
}

test "overlay semantic bounds are checked with repaired checksums" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const fixture = try writeCorruptionFixture(temporary.dir, gpa, arena);
    defer fixture.close();
    const original = fixture.bytes;
    const damaged = try arena.dupe(u8, original);

    const Mutation = struct { offset: u32, value: u8 };
    const mutations = [_]Mutation{
        .{ .offset = 89, .value = 1 }, // Prefix before the first path.
        .{ .offset = 91, .value = 0 }, // Empty suffix.
        .{ .offset = 93, .value = 4 }, // Too many revisions.
        .{ .offset = 94, .value = 5 }, // Invalid slot marker.
        .{ .offset = 125, .value = 2 }, // Non-boolean deletion flag.
        .{ .offset = 236, .value = 2 }, // Prefix beyond the previous path.
    };
    for (mutations) |mutation| {
        @memcpy(damaged, original);
        damaged[mutation.offset] = mutation.value;
        repairChecksums(damaged);
        try expectReadError(fixture.head.file, damaged);
    }

    @memcpy(damaged, original);
    mem.writeInt(u16, damaged[91..93], 4097, .little);
    repairChecksums(damaged);
    try expectReadError(fixture.head.file, damaged);
    @memcpy(damaged, original);
    mem.writeInt(u16, damaged[238..240], 0xffff, .little);
    repairChecksums(damaged);
    try expectReadError(fixture.head.file, damaged);

    @memcpy(damaged, original);
    damaged[93] = 0;
    @memcpy(damaged[94..97], &[_]u8{ 4, 4, 4 });
    repairChecksums(damaged);
    try expectReadError(fixture.head.file, damaged);

    const extended = try arena.alloc(u8, original.len + 1);
    @memcpy(extended[0..original.len], original);
    extended[original.len] = 0;
    const payload_size = mem.readInt(u64, extended[25..33], .little) + 1;
    mem.writeInt(u64, extended[25..33], payload_size, .little);
    repairChecksums(extended);
    try expectReadError(fixture.head.file, extended);
}

test "overlay cursor corruption is rejected with repaired checksums" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const fixture = try writeCorruptionFixture(temporary.dir, gpa, arena);
    defer fixture.close();
    const original = fixture.bytes;
    const damaged = try arena.dupe(u8, original);
    const info = try snapshot.overlayInfo(io, fixture.head.file);
    try expectCursors(.{
        .{ .index_id = 11, .sequence = 12 },
        null,
        .{ .index_id = 13, .sequence = 0 },
    }, info.cursors);

    const Mutation = struct { offset: u32, value: u8 };
    const mutations = [_]Mutation{
        .{ .offset = overlay_cursors_offset, .value = 0 }, // Zero ID, nonzero sequence.
        .{ .offset = overlay_cursors_offset + cursor_size + 8, .value = 1 }, // Absent slot.
        .{
            .offset = overlay_cursors_offset + 2 * cursor_size + 15,
            .value = 0x80,
        }, // Sequence beyond nonnegative i64.
    };
    for (mutations) |mutation| {
        @memcpy(damaged, original);
        damaged[mutation.offset] = mutation.value;
        repairChecksums(damaged);
        try replaceContents(fixture.head.file, damaged);
        try testing.expectError(error.CorruptOverlay, snapshot.overlayInfo(io, fixture.head.file));
        try expectReadError(fixture.head.file, damaged);
    }
}

test "overlay rejects invalid headers, noncanonical revisions, and path disorder" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const fixture = try writeCorruptionFixture(temporary.dir, gpa, arena);
    defer fixture.close();
    const original = fixture.bytes;
    const damaged = try arena.dupe(u8, original);

    const Mutation = struct { offset: u32, value: u8 };
    const header_mutations = [_]Mutation{
        .{ .offset = 8, .value = 1 }, // Legacy version has no cursor slots.
        .{ .offset = 8, .value = 3 }, // Unsupported overlay version.
        .{ .offset = 12, .value = 2 }, // Unknown base slot.
        .{ .offset = 13, .value = 0 }, // Impossible base length.
    };
    for (header_mutations) |mutation| {
        @memcpy(damaged, original);
        damaged[mutation.offset] = mutation.value;
        repairChecksums(damaged);
        try replaceContents(fixture.head.file, damaged);
        try testing.expectError(error.CorruptOverlay, snapshot.overlayInfo(io, fixture.head.file));
        try expectReadError(fixture.head.file, damaged);
    }

    const first_revision = overlay_header_size + 8;
    @memcpy(damaged, original);
    @memcpy(
        damaged[first_revision + revision_size ..][0..revision_size],
        original[first_revision..][0..revision_size],
    );
    repairChecksums(damaged);
    try expectReadError(fixture.head.file, damaged);

    @memcpy(damaged, original);
    damaged[95] = 0;
    repairChecksums(damaged);
    try expectReadError(fixture.head.file, damaged);

    const first_path = overlay_header_size + 8 + 2 * revision_size + 2 * @sizeOf(u64);
    const second_path = original.len - 1;
    @memcpy(damaged, original);
    damaged[first_path] = 'b';
    damaged[second_path] = 'a';
    repairChecksums(damaged);
    try expectReadError(fixture.head.file, damaged);

    @memcpy(damaged, original);
    damaged[second_path] = 'a';
    repairChecksums(damaged);
    try expectReadError(fixture.head.file, damaged);
}

test "overlay payloads stream across the bounded I/O buffer" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    const base = try writeBase(temporary.dir, gpa, &index, 0);
    defer base.file.close(io);

    const path_count = 128;
    for (0..path_count) |path_index| {
        var path: [1024]u8 = @splat('p');
        _ = try mem.print(path[0..4], "{d:0>4}", .{path_index});
        try index.apply(&.{.{
            .path = &path,
            .device = 0,
            .value = makeEntry(path_index, 70, path_index),
        }});
    }
    const head = try writeHead(temporary.dir, gpa, &index, base.binding);
    defer head.file.close(io);
    try testing.expect(head.end > 2 * 64 * 1024);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    _ = try snapshot.read(io, base.file, gpa, &recovered);
    try testing.expectEqual(head.end, try snapshot.readOverlay(io, head.file, gpa, &recovered));
    try testing.expectEqual(path_count, recovered.deltaCount());
    for (0..path_count) |path_index| {
        var path: [1024]u8 = @splat('p');
        _ = try mem.print(path[0..4], "{d:0>4}", .{path_index});
        try expectEntry(makeEntry(path_index, 70, path_index), recovered.get(&path, 0));
    }
}

test "raw delta path bytes force rebase only above 32 MiB" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const paths = try arena.alloc([long_path_size]u8, long_batch_size);
    const changes = try arena.alloc(Change, long_batch_size);

    var initial: Index = .init(gpa);
    defer initial.deinit();
    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    var first: u32 = 0;
    while (first < long_paths_at_cap) : (first += long_batch_size) {
        fillLongChanges(paths, changes, first);
        try store.apply(changes);
    }
    try store.checkpoint();
    try testing.expectEqual(@as(u64, 0), store.stats.rebases);
    try testing.expectEqual(@as(usize, long_paths_at_cap), store.view().deltaCount());

    {
        const head = try temporary.dir.openFile(io, Store.head_filename, .{
            .mode = .read_only,
            .allow_directory = false,
            .path_only = false,
        });
        defer head.close(io);
        const info = try snapshot.overlayInfo(io, head);
        try testing.expect(info.end < 1024 * 1024);
    }
    store.deinit();

    var reopened: Store = try .open(io, temporary.dir, gpa);
    try testing.expectEqual(@as(usize, long_paths_at_cap), reopened.view().deltaCount());
    var last_path: [long_path_size]u8 = undefined;
    fillLongPath(&last_path, long_paths_at_cap);
    const last_entry = makeEntry(long_paths_at_cap, 70, long_paths_at_cap);
    try reopened.apply(&.{.{ .path = &last_path, .device = 0, .value = last_entry }});
    try reopened.checkpoint();
    try testing.expectEqual(@as(u64, 1), reopened.stats.rebases);
    try testing.expectEqual(@as(usize, 0), reopened.view().deltaCount());
    try expectEntry(last_entry, reopened.view().get(&last_path, 0));
    reopened.deinit();

    var again: Store = try .open(io, temporary.dir, gpa);
    defer again.deinit();
    try expectEntry(last_entry, again.view().get(&last_path, 0));
}

test "recovery rejects excess raw path bytes before the offending row" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const paths = try arena.alloc([long_path_size]u8, long_batch_size);
    const changes = try arena.alloc(Change, long_batch_size);
    var index: Index = .init(gpa);
    defer index.deinit();

    {
        const base = try createFile(temporary.dir, Store.base_filenames[0]);
        defer base.close(io);
        _ = try snapshot.write(io, base, gpa, &index);
        const binding = try snapshot.binding(io, base, 0);
        var first: u32 = 0;
        while (first <= long_paths_at_cap) : (first += long_batch_size) {
            const remaining: u32 = long_paths_at_cap + 1 - first;
            const count: u32 = @min(remaining, long_batch_size);
            fillLongChanges(paths[0..count], changes[0..count], first);
            try index.apply(changes[0..count]);
        }
        const head = try createFile(temporary.dir, Store.head_filename);
        defer head.close(io);
        _ = try snapshot.writeOverlay(io, head, gpa, &index, binding);

        var recovered: Index = .init(gpa);
        defer recovered.deinit();
        _ = try snapshot.read(io, base, gpa, &recovered);
        try testing.expectError(
            error.CheckpointRequired,
            snapshot.readOverlay(io, head, gpa, &recovered),
        );
        try testing.expectEqual(@as(usize, long_paths_at_cap), recovered.deltaCount());
        var offending_path: [long_path_size]u8 = undefined;
        fillLongPath(&offending_path, long_paths_at_cap);
        try expectEntry(null, recovered.get(&offending_path, 0));
    }

    const lock = try createFile(temporary.dir, Store.lock_filename);
    lock.close(io);
    try testing.expectError(
        error.CheckpointRequired,
        Store.open(io, temporary.dir, gpa),
    );
}
