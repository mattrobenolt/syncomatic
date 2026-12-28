//! Integration tests for alternating immutable bases and the active head.
//!
//! The cases cover create recovery, automatic journal rotation, explicit and
//! forced rebases, overlay semantics, corruption without fallback, advisory
//! locking, poisoning, and deterministic fault cuts at file sync, directory
//! sync, and rename steps.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const io = testing.io;

const testingx = @import("testingx");

const Index = @import("Index.zig");
const journal = @import("journal.zig");
const snapshot = @import("snapshot.zig");
const Sqlite = @import("Sqlite.zig");
const Store = @import("Store.zig");
const trace = @import("trace.zig");
const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;

const fixtures = testingx.fixtures(
    \\Store integration fixture bytes.
    \\-- salt.b64 --
    \\AAECAwQ=
    \\-- damage.hex --
    \\de ad be ef 00 ff
    \\
);

fn makeEntry(version: u64, sequence: u64, deleted: bool) Entry {
    var hash: [32]u8 = @splat(0);
    const salt = fixtures.b64("salt.b64");
    @memcpy(hash[0..salt.len], salt);
    mem.writeInt(u64, hash[8..16], version, .little);
    return .{
        .sequence = sequence,
        .revision = .{
            .version = version,
            .size = version * 10 + 1,
            .mtime_ns = @intCast(version * 1000),
            .mode = 0o644,
            .deleted = deleted,
            .block_hash = hash,
        },
    };
}

fn expectEntry(index: *const Index, path: []const u8, device: u8, expected: ?Entry) !void {
    const actual = index.get(path, device);
    if (expected == null or actual == null) {
        try testing.expectEqual(expected == null, actual == null);
        return;
    }
    try testing.expectEqual(expected.?.sequence, actual.?.sequence);
    try testing.expect(expected.?.revision.eql(&actual.?.revision));
}

fn expectFailure(result: anytype) !void {
    _ = result catch return;
    return error.TestUnexpectedResult;
}

fn readFileAll(dir: Io.Dir, name: []const u8, arena: Allocator) ![]u8 {
    const file = try dir.openFile(io, name, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
    });
    defer file.close(io);
    const bytes = try arena.alloc(u8, try file.length(io));
    const count = try file.readPositionalAll(io, bytes, 0);
    try testing.expectEqual(bytes.len, count);
    return bytes;
}

fn writeFileBytes(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{
        .read = true,
        .truncate = true,
        .exclusive = false,
    });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
}

fn replaceFile(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.openFile(io, name, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
    defer file.close(io);
    try file.setLength(io, 0);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn overwriteAt(dir: Io.Dir, name: []const u8, offset: u64, bytes: []const u8) !void {
    const file = try dir.openFile(io, name, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, offset);
    try file.sync(io);
}

fn flipByte(dir: Io.Dir, name: []const u8, offset: u64) !void {
    const file = try dir.openFile(io, name, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
    defer file.close(io);
    var byte: [1]u8 = undefined;
    const count = try file.readPositionalAll(io, &byte, offset);
    try testing.expectEqual(@as(usize, 1), count);
    byte[0] ^= 0xff;
    try file.writePositionalAll(io, &byte, offset);
    try file.sync(io);
}

fn exists(dir: Io.Dir, name: []const u8) !bool {
    _ = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => |other| return other,
    };
    return true;
}

fn headInfo(dir: Io.Dir) !snapshot.OverlayInfo {
    const file = try dir.openFile(io, Store.head_filename, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
    });
    defer file.close(io);
    return snapshot.overlayInfo(io, file);
}

test "create, apply, checkpoint and open preserve the bulk index" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    const base_a = makeEntry(1, 10, false);
    const base_b = makeEntry(2, 20, false);

    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("a", .{ base_a, null, null });
    try initial.append("b", .{ base_b, base_b, null });

    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    try testing.expectEqual(@as(usize, 0), initial.deltaCount());
    try expectEntry(&initial, "a", 0, null);
    try expectEntry(store.view(), "a", 0, base_a);
    try expectEntry(store.view(), "b", 1, base_b);
    try testing.expect(store.stats.base_bytes > 0);
    try testing.expect(store.stats.overlay_bytes > 0);
    try testing.expectEqual(@as(u64, 0), store.stats.journal_bytes);
    try testing.expectEqual(@as(u64, 0), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 0), store.stats.rebases);

    const batch = [_]Change{
        .{ .path = "a", .device = 1, .value = makeEntry(3, 30, false) },
        .{ .path = "b", .device = 0, .value = null },
        .{ .path = "c", .device = 2, .value = makeEntry(4, 40, true) },
    };
    try store.apply(&batch);
    try testing.expectEqual(@as(usize, 3), store.view().deltaCount());
    try testing.expectEqual(@as(u64, try journal.encodedSize(&batch)), store.stats.journal_bytes);
    try expectEntry(store.view(), "b", 0, null);
    try expectEntry(store.view(), "b", 1, base_b);
    try expectEntry(store.view(), "c", 2, makeEntry(4, 40, true));

    const overlay_before = store.stats.overlay_bytes;
    try store.checkpoint();
    try testing.expectEqual(@as(u64, 1), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 0), store.stats.rebases);
    try testing.expect(store.stats.overlay_bytes > overlay_before);
    const clean_stats = store.stats;
    try store.checkpoint();
    try testing.expectEqual(clean_stats.checkpoints, store.stats.checkpoints);
    try testing.expectEqual(clean_stats.overlay_bytes, store.stats.overlay_bytes);
    store.deinit();

    var reopened: Store = try .open(io, temporary.dir, gpa);
    defer reopened.deinit();
    try expectEntry(reopened.view(), "a", 0, base_a);
    try expectEntry(reopened.view(), "a", 1, makeEntry(3, 30, false));
    try expectEntry(reopened.view(), "b", 0, null);
    try expectEntry(reopened.view(), "b", 1, base_b);
    try expectEntry(reopened.view(), "c", 2, makeEntry(4, 40, true));
    try expectEntry(reopened.view(), "c", 0, null);
    try testing.expectEqual(@as(usize, 3), reopened.view().deltaCount());
    try testing.expectEqual(@as(u64, 0), reopened.stats.journal_bytes);
}

test "create rejects dirty initial indexes and preserves existing files" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var dirty: Index = .init(gpa);
    defer dirty.deinit();
    try dirty.append("x", .{ makeEntry(1, 1, false), null, null });
    try dirty.apply(&.{.{ .path = "y", .device = 0, .value = null }});
    try expectFailure(Store.create(io, temporary.dir, gpa, &dirty));
    try testing.expectEqual(@as(usize, 1), dirty.deltaCount());
    try expectEntry(&dirty, "x", 0, makeEntry(1, 1, false));
    try testing.expect(!try exists(temporary.dir, Store.head_filename));
    try expectFailure(Store.open(io, temporary.dir, gpa));

    var occupied = testing.tmpDir(.{});
    defer occupied.cleanup();
    const marker = fixtures.hex("damage.hex");
    try writeFileBytes(occupied.dir, Store.head_filename, marker);
    try writeFileBytes(occupied.dir, Store.base_filenames[0], marker);

    var bulk: Index = .init(gpa);
    defer bulk.deinit();
    try bulk.append("x", .{ makeEntry(1, 1, false), null, null });
    try expectFailure(Store.create(io, occupied.dir, gpa, &bulk));
    try testing.expectEqualSlices(
        u8,
        marker,
        try readFileAll(occupied.dir, Store.head_filename, arena),
    );
    try testing.expectEqualSlices(
        u8,
        marker,
        try readFileAll(occupied.dir, Store.base_filenames[0], arena),
    );
    try expectEntry(&bulk, "x", 0, makeEntry(1, 1, false));

    var inactive = testing.tmpDir(.{});
    defer inactive.cleanup();
    try writeFileBytes(inactive.dir, Store.base_filenames[1], marker);
    try expectFailure(Store.create(io, inactive.dir, gpa, &bulk));
    try testing.expectEqualSlices(
        u8,
        marker,
        try readFileAll(inactive.dir, Store.base_filenames[1], arena),
    );
}

test "apply validation is atomic and leaves the store usable" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("seed", .{ makeEntry(1, 1, false), null, null });
    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    defer store.deinit();

    const invalid = [_]Change{
        .{ .path = "ok", .device = 0, .value = makeEntry(2, 2, false) },
        .{ .path = "bad", .device = 3, .value = null },
    };
    try expectFailure(store.apply(&invalid));
    try expectEntry(store.view(), "ok", 0, null);
    try testing.expectEqual(@as(u64, 0), store.stats.journal_bytes);
    try expectFailure(store.apply(&.{}));
    try testing.expectEqual(@as(usize, 0), store.view().deltaCount());

    try store.apply(&.{.{ .path = "good", .device = 1, .value = makeEntry(3, 3, false) }});
    try expectEntry(store.view(), "good", 1, makeEntry(3, 3, false));
    try testing.expect(store.stats.journal_bytes > 0);
}

test "repeated hot overrides keep one delta row and net overlay" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    const base_entry = makeEntry(1, 1, false);
    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("hot", .{ base_entry, base_entry, base_entry });
    var store: Store = try .create(io, temporary.dir, gpa, &initial);

    var round: u32 = 0;
    while (round < 32) : (round += 1) {
        const value: ?Entry = if (round % 7 == 6)
            null
        else if (round % 5 == 4)
            makeEntry(round + 2, round + 2, true)
        else
            makeEntry(round + 2, round + 2, false);
        const changes = [_]Change{.{
            .path = "hot",
            .device = @intCast(round % 3),
            .value = value,
        }};
        try store.apply(&changes);
        try testing.expectEqual(@as(usize, 1), store.view().deltaCount());
        if (round % 8 == 7) try store.checkpoint();
    }
    const last = makeEntry(100, 100, false);
    try store.apply(&.{.{ .path = "hot", .device = 0, .value = last }});
    try store.checkpoint();
    try testing.expect(store.stats.checkpoints >= 4);
    try testing.expectEqual(@as(u64, 0), store.stats.rebases);
    try testing.expect(store.stats.overlay_bytes < 4096);
    try testing.expectEqual(@as(usize, 1), store.view().deltaCount());
    store.deinit();

    var reopened: Store = try .open(io, temporary.dir, gpa);
    defer reopened.deinit();
    try expectEntry(reopened.view(), "hot", 0, last);
    try testing.expectEqual(@as(usize, 1), reopened.view().deltaCount());
}

test "automatic 8 MiB rollover checkpoints before journal overflow" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    const seed = makeEntry(1, 1, false);
    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("seed", .{ seed, null, null });

    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    var long_path: [4096]u8 = @splat('h');
    const large_count = 1022;
    var changes: [large_count]Change = undefined;
    for (&changes, 0..) |*change, index| {
        change.* = .{
            .path = &long_path,
            .device = @intCast(index % 3),
            .value = null,
        };
    }
    const record_size: u64 = try journal.encodedSize(&changes);
    try testing.expectEqual(1022, large_count);

    try store.apply(&changes);
    try store.apply(&changes);
    try testing.expectEqual(@as(u64, 0), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 2) * record_size, store.stats.journal_bytes);
    try testing.expectEqual(@as(usize, 1), store.view().deltaCount());
    try store.apply(&changes);

    try testing.expectEqual(@as(u64, 1), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 0), store.stats.rebases);
    try testing.expectEqual(@as(u64, 3) * record_size, store.stats.journal_bytes);
    try testing.expect(store.stats.overlay_bytes < 64 * 1024);
    try expectEntry(store.view(), &long_path, 0, null);
    try expectEntry(store.view(), &long_path, 1, null);
    try expectEntry(store.view(), &long_path, 2, null);
    store.deinit();

    const info = try headInfo(temporary.dir);
    const head_file = try temporary.dir.openFile(io, Store.head_filename, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
    });
    const head_size = try head_file.length(io);
    head_file.close(io);
    try testing.expectEqual(record_size, head_size - info.end);

    var reopened: Store = try .open(io, temporary.dir, gpa);
    try expectEntry(reopened.view(), "seed", 0, seed);
    try expectEntry(reopened.view(), &long_path, 0, null);
    try testing.expectEqual(@as(usize, 1), reopened.view().deltaCount());
    const after = makeEntry(9, 9, false);
    try reopened.apply(&.{.{ .path = "after", .device = 2, .value = after }});
    reopened.deinit();

    var again: Store = try .open(io, temporary.dir, gpa);
    defer again.deinit();
    try expectEntry(again.view(), &long_path, 0, null);
    try expectEntry(again.view(), "after", 2, after);
}

test "limits force path rebase, count checkpoints, and alternate base slots" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("seed", .{ makeEntry(1, 1, false), null, null });
    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    store.limits = .{ .paths = 2, .bytes = 1024 };

    const two = [_]Change{
        .{ .path = "p1", .device = 0, .value = makeEntry(2, 2, false) },
        .{ .path = "p2", .device = 1, .value = makeEntry(3, 3, false) },
    };
    try store.apply(&two);
    try store.checkpoint();
    try testing.expectEqual(@as(u64, 1), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 0), store.stats.rebases);
    try testing.expectEqual(@as(usize, 2), store.view().deltaCount());

    const three = [_]Change{
        .{ .path = "p3", .device = 2, .value = makeEntry(4, 4, false) },
        .{ .path = "p2", .device = 1, .value = null },
        .{ .path = "p4", .device = 0, .value = makeEntry(5, 5, true) },
    };
    try store.apply(&three);
    const base_before = store.stats.base_bytes;
    try store.checkpoint();
    try testing.expectEqual(@as(u64, 2), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 1), store.stats.rebases);
    try testing.expect(store.stats.base_bytes > base_before);
    try testing.expectEqual(@as(usize, 0), store.view().deltaCount());
    try testing.expectEqual(@as(u8, 1), (try headInfo(temporary.dir)).base.slot);
    try testing.expect(try exists(temporary.dir, Store.base_filenames[1]));
    try testing.expect(!try exists(temporary.dir, Store.base_filenames[0]));
    try expectEntry(store.view(), "p1", 0, makeEntry(2, 2, false));
    try expectEntry(store.view(), "p2", 1, null);
    try expectEntry(store.view(), "p4", 0, makeEntry(5, 5, true));
    store.deinit();

    var reopened: Store = try .open(io, temporary.dir, gpa);
    try expectEntry(reopened.view(), "seed", 0, makeEntry(1, 1, false));
    try expectEntry(reopened.view(), "p4", 0, makeEntry(5, 5, true));
    reopened.limits = .{ .paths = 2, .bytes = 1024 };
    const next = [_]Change{
        .{ .path = "q1", .device = 0, .value = makeEntry(6, 6, false) },
        .{ .path = "q2", .device = 1, .value = makeEntry(7, 7, false) },
        .{ .path = "q3", .device = 2, .value = null },
    };
    try reopened.apply(&next);
    try reopened.checkpoint();
    try testing.expectEqual(@as(u64, 1), reopened.stats.checkpoints);
    try testing.expectEqual(@as(u64, 1), reopened.stats.rebases);
    try testing.expectEqual(@as(u8, 0), (try headInfo(temporary.dir)).base.slot);
    try testing.expect(try exists(temporary.dir, Store.base_filenames[0]));
    try testing.expect(!try exists(temporary.dir, Store.base_filenames[1]));
    reopened.deinit();

    var again: Store = try .open(io, temporary.dir, gpa);
    defer again.deinit();
    try expectEntry(again.view(), "q1", 0, makeEntry(6, 6, false));
    try expectEntry(again.view(), "q3", 2, null);
}

test "forced byte rebase counts the discarded overlay trial" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("seed", .{ makeEntry(1, 1, false), null, null });
    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    store.limits = .{ .paths = 262_144, .bytes = 1024 };

    var changes: [20]Change = undefined;
    var names: [20][8]u8 = undefined;
    var name_lengths: [20]u8 = undefined;
    for (&changes, &names, &name_lengths, 0..) |*change, *name, *name_length, index| {
        const path = mem.print(name, "p/{d:0>3}", .{index}) catch unreachable;
        name_length.* = @intCast(path.len);
        change.* = .{
            .path = path,
            .device = @intCast(index % 3),
            .value = makeEntry(index + 2, index + 2, false),
        };
    }
    try store.apply(&changes);
    try testing.expectEqual(@as(usize, 20), store.view().deltaCount());
    try store.checkpoint();
    try testing.expectEqual(@as(u64, 1), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 1), store.stats.rebases);
    try testing.expect(store.stats.overlay_bytes > 1024 + 41);
    try testing.expectEqual(@as(usize, 0), store.view().deltaCount());
    try testing.expectEqual(@as(u8, 1), (try headInfo(temporary.dir)).base.slot);
    store.deinit();

    var reopened: Store = try .open(io, temporary.dir, gpa);
    defer reopened.deinit();
    for (names, name_lengths, 0..) |name, name_length, index| {
        const path = name[0..name_length];
        try expectEntry(
            reopened.view(),
            path,
            @intCast(index % 3),
            makeEntry(index + 2, index + 2, false),
        );
    }
}

test "corruption fails closed and never falls back to the inactive base" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("base", .{ makeEntry(1, 1, false), null, null });
    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    try store.apply(&.{.{ .path = "ack", .device = 0, .value = makeEntry(2, 2, false) }});
    try store.checkpoint();
    try store.apply(&.{.{ .path = "tail", .device = 1, .value = makeEntry(3, 3, false) }});
    store.deinit();

    const head_before = try readFileAll(temporary.dir, Store.head_filename, arena);
    const base_before = try readFileAll(temporary.dir, Store.base_filenames[0], arena);
    const info = try headInfo(temporary.dir);

    var fallback: Index = .init(gpa);
    defer fallback.deinit();
    try fallback.append("fallback", .{ makeEntry(99, 99, false), null, null });
    const fallback_file = try temporary.dir.createFile(io, Store.base_filenames[1], .{
        .read = true,
        .truncate = true,
        .exclusive = false,
    });
    _ = try snapshot.write(io, fallback_file, gpa, &fallback);
    fallback_file.close(io);
    const fallback_before = try readFileAll(temporary.dir, Store.base_filenames[1], arena);

    const damage = fixtures.hex("damage.hex");
    try overwriteAt(temporary.dir, Store.head_filename, 0, damage);
    try expectFailure(Store.open(io, temporary.dir, gpa));

    try replaceFile(temporary.dir, Store.head_filename, head_before);
    try overwriteAt(temporary.dir, Store.head_filename, 40, damage[0..1]);
    try expectFailure(Store.open(io, temporary.dir, gpa));

    try replaceFile(temporary.dir, Store.head_filename, head_before);
    try overwriteAt(temporary.dir, Store.head_filename, 41, damage[0..1]);
    try expectFailure(Store.open(io, temporary.dir, gpa));

    try replaceFile(temporary.dir, Store.head_filename, head_before);
    const journal_len = head_before.len - info.end;
    try testing.expect(journal_len > 20);
    try flipByte(temporary.dir, Store.head_filename, info.end + 20);
    try expectFailure(Store.open(io, temporary.dir, gpa));
    try testing.expectEqual(head_before.len, (try readFileAll(
        temporary.dir,
        Store.head_filename,
        arena,
    )).len);

    try replaceFile(temporary.dir, Store.head_filename, head_before);
    try flipByte(temporary.dir, Store.base_filenames[0], base_before.len - 1);
    try expectFailure(Store.open(io, temporary.dir, gpa));
    try replaceFile(temporary.dir, Store.base_filenames[0], base_before);
    try flipByte(temporary.dir, Store.base_filenames[0], 24);
    try expectFailure(Store.open(io, temporary.dir, gpa));

    try replaceFile(temporary.dir, Store.base_filenames[0], base_before);
    try testing.expectEqualSlices(
        u8,
        fallback_before,
        try readFileAll(temporary.dir, Store.base_filenames[1], arena),
    );
}

test "create refuses orphaned base without a creating marker" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for (Store.base_filenames) |base_name| {
        var temporary = testing.tmpDir(.{});
        defer temporary.cleanup();
        var orphan: Index = .init(gpa);
        defer orphan.deinit();
        try orphan.append("orphan", .{ makeEntry(7, 7, false), null, null });
        const file = try temporary.dir.createFile(io, base_name, .{
            .read = true,
            .truncate = true,
            .exclusive = false,
        });
        _ = try snapshot.write(io, file, gpa, &orphan);
        file.close(io);
        const before = try readFileAll(temporary.dir, base_name, arena);

        var initial: Index = .init(gpa);
        defer initial.deinit();
        try initial.append("seed", .{ makeEntry(1, 1, false), null, null });
        try expectFailure(Store.create(io, temporary.dir, gpa, &initial));
        try testing.expect(!try exists(temporary.dir, Store.creating_filename));
        try testing.expect(!try exists(temporary.dir, Store.head_filename));
        try expectEntry(&initial, "seed", 0, makeEntry(1, 1, false));
        try testing.expectEqualSlices(
            u8,
            before,
            try readFileAll(temporary.dir, base_name, arena),
        );
    }
}

test "advisory lock excludes a second writer until deinit" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("seed", .{ makeEntry(1, 1, false), null, null });
    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    try expectFailure(Store.open(io, temporary.dir, gpa));

    var second: Index = .init(gpa);
    defer second.deinit();
    try second.append("other", .{ makeEntry(2, 2, false), null, null });
    try expectFailure(Store.create(io, temporary.dir, gpa, &second));
    try expectEntry(&second, "other", 0, makeEntry(2, 2, false));

    store.deinit();
    var reopened: Store = try .open(io, temporary.dir, gpa);
    defer reopened.deinit();
    try expectEntry(reopened.view(), "seed", 0, makeEntry(1, 1, false));
}

const FaultKind = enum { file_sync, directory_sync, rename };
const FaultTiming = enum { before, after };
const FaultPoint = struct {
    kind: FaultKind,
    occurrence: u32,
    timing: FaultTiming,
};

threadlocal var active_fault: ?*FaultIo = null;

const FaultIo = struct {
    base: Io,
    point: FaultPoint,
    vtable: Io.VTable,
    counts: [3]u32 = .{ 0, 0, 0 },
    triggered: bool = false,
    armed: bool = false,

    fn init(self: *FaultIo, base: Io, point: FaultPoint) void {
        self.* = .{ .base = base, .point = point, .vtable = base.vtable.* };
        self.vtable.fileSync = fileSync;
        self.vtable.dirRename = dirRename;
    }

    fn arm(self: *FaultIo) void {
        self.counts = .{ 0, 0, 0 };
        self.triggered = false;
        self.armed = true;
    }

    fn activate(self: *FaultIo) Io {
        assert(active_fault == null);
        active_fault = self;
        return .{ .userdata = self.base.userdata, .vtable = &self.vtable };
    }

    fn deactivate(self: *FaultIo) void {
        assert(active_fault == self);
        active_fault = null;
    }

    fn current(userdata: ?*anyopaque) *FaultIo {
        const self = active_fault.?;
        assert(userdata == self.base.userdata);
        return self;
    }

    fn isCut(self: *FaultIo, kind: FaultKind) bool {
        if (!self.armed) return false;
        const index: usize = @backingInt(kind);
        self.counts[index] += 1;
        return self.point.kind == kind and self.counts[index] == self.point.occurrence;
    }

    fn fileSync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = current(userdata);
        const stat = self.base.vtable.fileStat(userdata, file) catch return error.Unexpected;
        const kind: FaultKind = if (stat.kind == .directory) .directory_sync else .file_sync;
        const cut = self.isCut(kind);
        if (cut and self.point.timing == .before) {
            self.triggered = true;
            return error.Unexpected;
        }
        try self.base.vtable.fileSync(userdata, file);
        if (cut and self.point.timing == .after) {
            self.triggered = true;
            return error.Unexpected;
        }
    }

    fn dirRename(
        userdata: ?*anyopaque,
        old_dir: Io.Dir,
        old_path: []const u8,
        new_dir: Io.Dir,
        new_path: []const u8,
    ) Io.Dir.RenameError!void {
        const self = current(userdata);
        const cut = self.isCut(.rename);
        if (cut and self.point.timing == .before) {
            self.triggered = true;
            return error.Unexpected;
        }
        try self.base.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        if (cut and self.point.timing == .after) {
            self.triggered = true;
            return error.Unexpected;
        }
    }
};

fn expectPoisonRejectsWrites(store: *Store) !void {
    const probe = [_]Change{.{
        .path = "poison/probe",
        .device = 0,
        .value = makeEntry(12, 12, false),
    }};
    try expectFailure(store.apply(&probe));
    try expectFailure(store.checkpoint());
}

const Operation = enum { checkpoint, rebase };

fn expectAfterFaultCut(operation: Operation, point: FaultPoint) !bool {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    const ack_a = makeEntry(2, 2, false);
    const ack_b = makeEntry(3, 3, true);

    var fault: FaultIo = undefined;
    fault.init(io, point);
    const fault_io = fault.activate();
    defer fault.deactivate();

    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("seed", .{ makeEntry(1, 1, false), null, null });
    var store: Store = try .create(fault_io, temporary.dir, gpa, &initial);
    const ack = [_]Change{
        .{ .path = "ack/a", .device = 0, .value = ack_a },
        .{ .path = "ack/b", .device = 2, .value = ack_b },
    };
    try store.apply(&ack);
    if (operation == .rebase) {
        store.limits = .{ .paths = 1, .bytes = 64 * 1024 };
    }

    fault.arm();
    const result = store.checkpoint();
    if (fault.triggered) {
        if (result) |_| return error.TestUnexpectedResult else |_| {}
        try expectPoisonRejectsWrites(&store);
    } else {
        try result;
    }
    store.deinit();

    var reopened: Store = try .open(io, temporary.dir, gpa);
    try expectEntry(reopened.view(), "seed", 0, makeEntry(1, 1, false));
    try expectEntry(reopened.view(), "ack/a", 0, ack_a);
    try expectEntry(reopened.view(), "ack/b", 2, ack_b);
    try expectEntry(reopened.view(), "poison/probe", 0, null);
    const after = makeEntry(10, 10, false);
    try reopened.apply(&.{.{ .path = "after", .device = 1, .value = after }});
    reopened.deinit();

    var again: Store = try .open(io, temporary.dir, gpa);
    defer again.deinit();
    try expectEntry(again.view(), "ack/a", 0, ack_a);
    try expectEntry(again.view(), "ack/b", 2, ack_b);
    try expectEntry(again.view(), "after", 1, after);
    try expectEntry(again.view(), "poison/probe", 0, null);
    return fault.triggered;
}

test "every file sync, directory sync and rename cut recovers bounds" {
    const kinds = [_]FaultKind{ .file_sync, .directory_sync, .rename };
    const timings = [_]FaultTiming{ .before, .after };
    const operations = [_]Operation{ .checkpoint, .rebase };
    for (operations) |operation| {
        for (kinds) |kind| {
            for (timings) |timing| {
                var occurrence: u32 = 1;
                var saw_trigger = false;
                while (occurrence <= 8) : (occurrence += 1) {
                    const triggered = try expectAfterFaultCut(operation, .{
                        .kind = kind,
                        .occurrence = occurrence,
                        .timing = timing,
                    });
                    if (!triggered) break;
                    saw_trigger = true;
                }
                try testing.expect(saw_trigger);
            }
        }
    }
}

fn verifyCommittedCreate(dir: Io.Dir, gpa: Allocator, seed: Entry) !void {
    var store: Store = try .open(io, dir, gpa);
    try expectEntry(store.view(), "seed", 0, seed);
    try testing.expect(!try exists(dir, Store.creating_filename));
    const after = makeEntry(10, 10, false);
    try store.apply(&.{.{ .path = "after", .device = 1, .value = after }});
    store.deinit();

    var retry: Index = .init(gpa);
    defer retry.deinit();
    try retry.append("retry", .{ makeEntry(11, 11, false), null, null });
    try expectFailure(Store.create(io, dir, gpa, &retry));
    try expectEntry(&retry, "retry", 0, makeEntry(11, 11, false));

    var again: Store = try .open(io, dir, gpa);
    defer again.deinit();
    try expectEntry(again.view(), "seed", 0, seed);
    try expectEntry(again.view(), "after", 1, after);
}

fn verifyUncommittedCreate(
    dir: Io.Dir,
    gpa: Allocator,
    initial: *Index,
    seed: Entry,
) !void {
    try expectFailure(Store.open(io, dir, gpa));
    var store: Store = try .create(io, dir, gpa, initial);
    try testing.expect(!try exists(dir, Store.creating_filename));
    try expectEntry(store.view(), "seed", 0, seed);
    const after = makeEntry(10, 10, false);
    try store.apply(&.{.{ .path = "after", .device = 1, .value = after }});
    store.deinit();

    var again: Store = try .open(io, dir, gpa);
    defer again.deinit();
    try expectEntry(again.view(), "seed", 0, seed);
    try expectEntry(again.view(), "after", 1, after);
}

fn expectAfterCreateFault(point: FaultPoint) !bool {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    const seed = makeEntry(1, 1, false);
    var initial: Index = .init(gpa);
    defer initial.deinit();
    try initial.append("seed", .{ seed, null, null });

    var fault: FaultIo = undefined;
    fault.init(io, point);
    const fault_io = fault.activate();
    defer fault.deactivate();
    fault.arm();

    const result = Store.create(fault_io, temporary.dir, gpa, &initial);
    if (result) |created| {
        var store = created;
        try testing.expect(!fault.triggered);
        try testing.expect(!try exists(temporary.dir, Store.creating_filename));
        try expectEntry(store.view(), "seed", 0, seed);
        store.deinit();
        return false;
    } else |_| {
        try testing.expect(fault.triggered);
    }

    try expectEntry(&initial, "seed", 0, seed);
    try testing.expectEqual(@as(usize, 0), initial.deltaCount());
    if (try exists(temporary.dir, Store.head_filename)) {
        try verifyCommittedCreate(temporary.dir, gpa, seed);
    } else {
        try verifyUncommittedCreate(temporary.dir, gpa, &initial, seed);
    }
    return true;
}

test "every initial create sync and rename cut permits open or retry" {
    const kinds = [_]FaultKind{ .file_sync, .directory_sync, .rename };
    const timings = [_]FaultTiming{ .before, .after };
    for (kinds) |kind| {
        for (timings) |timing| {
            var occurrence: u32 = 1;
            var saw_trigger = false;
            while (occurrence <= 12) : (occurrence += 1) {
                const triggered = try expectAfterCreateFault(.{
                    .kind = kind,
                    .occurrence = occurrence,
                    .timing = timing,
                });
                if (!triggered) break;
                saw_trigger = true;
            }
            try testing.expect(saw_trigger);
        }
    }
}

test "ambiguous apply sync cut poisons later writes" {
    const timings = [_]FaultTiming{ .before, .after };
    for (timings) |timing| {
        var temporary = testing.tmpDir(.{});
        defer temporary.cleanup();
        const gpa = testing.allocator;
        const seed = makeEntry(1, 1, false);
        const ack = makeEntry(2, 2, false);
        var fault: FaultIo = undefined;
        fault.init(io, .{ .kind = .file_sync, .occurrence = 1, .timing = timing });
        const fault_io = fault.activate();
        defer fault.deactivate();

        var initial: Index = .init(gpa);
        defer initial.deinit();
        try initial.append("seed", .{ seed, null, null });
        var store: Store = try .create(fault_io, temporary.dir, gpa, &initial);
        try store.apply(&.{.{ .path = "ack", .device = 0, .value = ack }});

        fault.arm();
        const pending = [_]Change{
            .{ .path = "batch/a", .device = 0, .value = makeEntry(3, 3, false) },
            .{ .path = "batch/b", .device = 1, .value = makeEntry(4, 4, false) },
        };
        const result = store.apply(&pending);
        try testing.expect(fault.triggered);
        if (result) |_| return error.TestUnexpectedResult else |_| {}
        try expectPoisonRejectsWrites(&store);
        store.deinit();

        var reopened: Store = try .open(io, temporary.dir, gpa);
        try expectEntry(reopened.view(), "seed", 0, seed);
        try expectEntry(reopened.view(), "ack", 0, ack);
        const batch_present = reopened.view().get("batch/a", 0) != null;
        try testing.expectEqual(
            batch_present,
            reopened.view().get("batch/b", 1) != null,
        );
        if (batch_present) {
            try expectEntry(reopened.view(), "batch/a", 0, makeEntry(3, 3, false));
            try expectEntry(reopened.view(), "batch/b", 1, makeEntry(4, 4, false));
        }
        try expectEntry(reopened.view(), "poison/probe", 0, null);
        const after = makeEntry(9, 9, false);
        try reopened.apply(&.{.{ .path = "after", .device = 2, .value = after }});
        reopened.deinit();

        var again: Store = try .open(io, temporary.dir, gpa);
        defer again.deinit();
        try expectEntry(again.view(), "ack", 0, ack);
        try expectEntry(again.view(), "after", 2, after);
        if (batch_present) {
            try expectEntry(again.view(), "batch/a", 0, makeEntry(3, 3, false));
            try expectEntry(again.view(), "batch/b", 1, makeEntry(4, 4, false));
        } else {
            try expectEntry(again.view(), "batch/a", 0, null);
            try expectEntry(again.view(), "batch/b", 1, null);
        }
    }
}

fn expectSqliteMatch(index: *const Index, sqlite: *Sqlite, paths: []const []const u8) !void {
    for (paths) |path| {
        for (0..3) |device_index| {
            const device: u8 = @intCast(device_index);
            const expected = try sqlite.get(path, device);
            const actual = index.get(path, device);
            if (expected == null or actual == null) {
                try testing.expectEqual(expected == null, actual == null);
                continue;
            }
            try testing.expectEqual(expected.?.sequence, actual.?.sequence);
            try testing.expect(expected.?.revision.eql(&actual.?.revision));
        }
    }
}

fn differentialChanges(paths: []const []const u8, round: u32, out: *[4]Change) void {
    const device0: u8 = @intCast(round % 3);
    const device1: u8 = @intCast((round + 1) % 3);
    const device2: u8 = @intCast((round + 2) % 3);
    var tombstone = trace.edit(1, device1, round + 1);
    tombstone.revision.deleted = true;
    out.* = .{
        .{ .path = paths[0], .device = device0, .value = trace.edit(0, device0, round + 1) },
        .{ .path = paths[1], .device = device1, .value = tombstone },
        .{ .path = paths[2], .device = device2, .value = null },
        .{ .path = paths[3], .device = device2, .value = trace.edit(3, device2, round + 1) },
    };
}

test "multi-cycle rebase matches sqlite across restarts" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const paths = [_][]const u8{ "p0", "p1", "p2", "p3", "p4", "p5" };
    var dir_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try temporary.dir.realPath(io, &dir_buffer);
    const db_path = try arena.printSentinel("{s}/d.sqlite", .{dir_buffer[0..dir_len]}, 0);
    var sqlite: Sqlite = try .init(db_path);
    defer sqlite.deinit();

    var initial: Index = .init(gpa);
    defer initial.deinit();
    try sqlite.begin();
    for (paths, 0..) |path, path_index| {
        var entries: [3]?Entry = undefined;
        for (&entries, 0..) |*slot, device_index| {
            slot.* = trace.initial(@intCast(path_index), @intCast(device_index));
        }
        try initial.append(path, entries);
        try sqlite.append(path, entries);
    }
    try sqlite.commit();

    var store: Store = try .create(io, temporary.dir, gpa, &initial);
    store.limits = .{ .paths = 2, .bytes = 1024 * 1024 };
    var slot_previous: u8 = (try headInfo(temporary.dir)).base.slot;
    var round: u32 = 0;
    while (round < 4) : (round += 1) {
        var changes: [4]Change = undefined;
        differentialChanges(&paths, round, &changes);
        try store.apply(&changes);
        try sqlite.apply(&changes);
        try store.checkpoint();
        try testing.expectEqual(@as(usize, 0), store.view().deltaCount());
        try expectSqliteMatch(store.view(), &sqlite, &paths);
        const slot = (try headInfo(temporary.dir)).base.slot;
        try testing.expect(slot != slot_previous);
        try testing.expect(!try exists(temporary.dir, Store.base_filenames[slot_previous]));
        slot_previous = slot;
    }
    try testing.expectEqual(@as(u64, 4), store.stats.checkpoints);
    try testing.expectEqual(@as(u64, 4), store.stats.rebases);
    store.deinit();

    var reopened: Store = try .open(io, temporary.dir, gpa);
    try expectSqliteMatch(reopened.view(), &sqlite, &paths);
    reopened.limits = .{ .paths = 2, .bytes = 1024 * 1024 };
    var changes: [4]Change = undefined;
    differentialChanges(&paths, 4, &changes);
    try reopened.apply(&changes);
    try sqlite.apply(&changes);
    try reopened.checkpoint();
    try expectSqliteMatch(reopened.view(), &sqlite, &paths);
    reopened.deinit();

    var again: Store = try .open(io, temporary.dir, gpa);
    defer again.deinit();
    try expectSqliteMatch(again.view(), &sqlite, &paths);
}
