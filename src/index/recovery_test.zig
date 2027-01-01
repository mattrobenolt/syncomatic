//! Integration test for the index prototype, SQLite control and journal.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const io = testing.io;

const Index = @import("Index.zig");
const journal = @import("journal.zig");
const Sqlite = @import("Sqlite.zig");
const trace = @import("trace.zig");
const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;

const path_count = 201;
const change_max = 20;
const base_indices = [_]u32{ 0, 2, 4, 6, 8, 10, 12, 14, 81 };
const known_indices = [_]u32{
    0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10,
    11, 12, 13, 14, 15, 16, 80, 81, 82, 90, 200,
};

const Batch = struct {
    items: [change_max]Change = undefined,
    len: u32 = 0,

    fn put(self: *Batch, path: []const u8, device: u8, entry: Entry) void {
        self.add(path, device, entry);
    }

    fn remove(self: *Batch, path: []const u8, device: u8) void {
        self.add(path, device, null);
    }

    fn slice(self: *const Batch) []const Change {
        return self.items[0..self.len];
    }

    fn add(self: *Batch, path: []const u8, device: u8, value: ?Entry) void {
        assert(self.len < self.items.len);
        self.items[self.len] = .{ .path = path, .device = device, .value = value };
        self.len += 1;
    }
};

fn baseEntries(path_index: u32) [3]?Entry {
    return .{
        trace.initial(path_index, 0),
        trace.initial(path_index, 1),
        trace.initial(path_index, 2),
    };
}

fn loadModels(index: *Index, sqlite: *Sqlite, paths: []const []const u8) !void {
    try sqlite.begin();
    for (base_indices) |path_index| {
        const entries = baseEntries(path_index);
        try index.append(paths[path_index], entries);
        try sqlite.append(paths[path_index], entries);
    }
    try sqlite.commit();
}

fn loadIndexBase(index: *Index, paths: []const []const u8) !void {
    for (base_indices) |path_index| {
        try index.append(paths[path_index], baseEntries(path_index));
    }
}

fn overwriteBatch(paths: []const []const u8) Batch {
    var batch: Batch = .{};
    batch.put(paths[0], 0, trace.edit(0, 0, 0));
    batch.put(paths[1], 0, trace.initial(1, 0).?);
    batch.put(paths[1], 1, trace.initial(1, 1).?);
    batch.put(paths[1], 2, trace.edit(1, 2, 0));
    batch.put(paths[3], 0, trace.edit(3, 0, 0));
    batch.put(paths[3], 0, trace.edit(3, 0, 1));
    batch.put(paths[3], 1, trace.edit(3, 1, 0));
    batch.remove(paths[3], 1);
    batch.put(paths[3], 1, trace.edit(3, 1, 1));
    batch.put(paths[80], 0, trace.edit(80, 0, 0));
    batch.put(paths[82], 1, trace.edit(82, 1, 0));
    return batch;
}

fn removeBatch(paths: []const []const u8) Batch {
    var batch: Batch = .{};
    batch.remove(paths[2], 0);
    batch.remove(paths[2], 1);
    batch.put(paths[4], 0, trace.edit(4, 0, 0));
    batch.put(paths[81], 0, trace.edit(81, 0, 0));
    batch.put(paths[5], 0, trace.initial(5, 0).?);
    batch.put(paths[5], 1, trace.edit(5, 1, 0));
    batch.put(paths[7], 0, trace.initial(7, 0).?);
    batch.put(paths[7], 2, trace.edit(7, 2, 0));
    batch.put(paths[13], 2, trace.edit(13, 2, 0));
    batch.put(paths[90], 0, trace.edit(90, 0, 0));
    return batch;
}

fn convergeBatch(paths: []const []const u8) Batch {
    var batch: Batch = .{};
    const revision4 = trace.edit(4, 0, 1).revision;
    batch.put(paths[4], 0, .{ .revision = revision4, .sequence = trace.edit(4, 0, 2).sequence });
    batch.put(paths[4], 1, .{ .revision = revision4, .sequence = trace.edit(4, 1, 2).sequence });
    batch.put(paths[4], 2, .{ .revision = revision4, .sequence = trace.edit(4, 2, 2).sequence });

    const revision81 = trace.edit(81, 0, 2).revision;
    batch.put(paths[81], 0, .{ .revision = revision81, .sequence = trace.edit(81, 0, 3).sequence });
    batch.put(paths[81], 1, .{ .revision = revision81, .sequence = trace.edit(81, 1, 3).sequence });
    batch.put(paths[81], 2, .{ .revision = revision81, .sequence = trace.edit(81, 2, 3).sequence });

    const revision7 = trace.edit(7, 0, 1).revision;
    batch.put(paths[7], 0, .{ .revision = revision7, .sequence = trace.edit(7, 0, 2).sequence });
    batch.put(paths[7], 1, .{ .revision = revision7, .sequence = trace.edit(7, 1, 2).sequence });
    batch.put(paths[7], 2, .{ .revision = revision7, .sequence = trace.edit(7, 2, 2).sequence });

    batch.put(paths[6], 0, trace.edit(6, 0, 0));
    batch.remove(paths[10], 0);
    batch.put(paths[9], 0, trace.initial(9, 0).?);
    batch.put(paths[9], 1, trace.initial(9, 1).?);
    batch.put(paths[9], 2, trace.initial(9, 2).?);
    batch.put(paths[11], 0, trace.edit(11, 0, 0));
    batch.put(paths[11], 2, trace.edit(11, 2, 0));
    batch.put(paths[82], 2, trace.edit(82, 2, 0));
    return batch;
}

fn repeatBatch(paths: []const []const u8) Batch {
    var batch: Batch = .{};
    batch.remove(paths[8], 0);
    batch.remove(paths[8], 1);
    batch.remove(paths[8], 2);
    batch.put(paths[12], 0, trace.edit(12, 0, 0));
    batch.remove(paths[12], 0);
    batch.put(paths[14], 0, trace.edit(14, 0, 0));
    batch.put(paths[14], 0, trace.edit(14, 0, 1));
    batch.put(paths[15], 0, trace.edit(15, 0, 0));
    batch.remove(paths[15], 0);
    batch.put(paths[15], 0, trace.edit(15, 0, 1));
    batch.remove(paths[0], 2);
    batch.put(paths[2], 0, trace.edit(2, 0, 0));
    batch.put(paths[2], 1, trace.edit(2, 1, 0));
    return batch;
}

fn tailBatch(paths: []const []const u8) Batch {
    var batch: Batch = .{};
    batch.put(paths[0], 0, trace.edit(0, 0, 1));
    batch.put(paths[0], 1, trace.edit(0, 1, 0));
    batch.remove(paths[0], 1);
    batch.put(paths[14], 0, trace.edit(14, 0, 2));
    batch.remove(paths[81], 1);
    batch.remove(paths[81], 0);
    batch.put(paths[81], 0, trace.edit(81, 0, 4));
    batch.put(paths[5], 2, trace.initial(5, 2).?);
    batch.remove(paths[9], 2);
    batch.remove(paths[13], 2);
    batch.put(paths[16], 1, trace.edit(16, 1, 0));
    return batch;
}

fn appendBatch(
    index: *Index,
    sqlite: *Sqlite,
    file: Io.File,
    gpa: Allocator,
    batch: *const Batch,
) !void {
    const changes = batch.slice();
    try index.apply(changes);
    try sqlite.apply(changes);
    try journal.append(gpa, io, file, changes);
}

fn recoverIndex(index: *Index, file: Io.File, gpa: Allocator, paths: []const []const u8) !void {
    // The journal holds only update batches; a fresh index rebuilds its sorted
    // base before replay, as startup does from a snapshot.
    try loadIndexBase(index, paths);
    try journal.recover(gpa, io, file, index);
}

fn expectSameEntry(expected: ?Entry, actual: ?Entry) !void {
    if (expected == null) {
        try testing.expect(actual == null);
        return;
    }
    const want = expected.?;
    const have = actual orelse return error.TestUnexpectedResult;
    try testing.expectEqual(want.sequence, have.sequence);
    try testing.expectEqual(want.revision.version, have.revision.version);
    try testing.expectEqual(want.revision.size, have.revision.size);
    try testing.expectEqual(want.revision.mtime_ns, have.revision.mtime_ns);
    try testing.expectEqual(want.revision.mode, have.revision.mode);
    try testing.expectEqual(want.revision.deleted, have.revision.deleted);
    try testing.expectEqualSlices(u8, &want.revision.block_hash, &have.revision.block_hash);
}

fn expectModelsEqual(index: *const Index, sqlite: *Sqlite, paths: []const []const u8) !void {
    for (known_indices) |path_index| {
        for (0..3) |raw_device| {
            const device: u8 = @intCast(raw_device);
            const expected = try sqlite.get(paths[path_index], device);
            try expectSameEntry(expected, index.get(paths[path_index], device));
        }
    }
}

fn sqlitePath(tmp: *testing.TmpDir, buffer: []u8) ![:0]const u8 {
    var dir_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(io, &dir_buffer);
    return mem.printSentinel(buffer, "{s}/control.db", .{dir_buffer[0..length]}, 0);
}

test "index, journal recovery and sqlite control agree" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var sqlite_path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const sqlite_path = try sqlitePath(&tmp, &sqlite_path_buffer);
    var sqlite: Sqlite = try .init(sqlite_path);
    defer sqlite.deinit();

    var file = try tmp.dir.createFile(io, "journal", .{ .read = true, .truncate = true });
    defer file.close(io);

    var path_buffers: [path_count][128]u8 = undefined;
    var paths: [path_count][]const u8 = undefined;
    for (0..path_count) |raw_index| {
        paths[raw_index] = trace.path(&path_buffers[raw_index], @intCast(raw_index));
    }

    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    try loadModels(&index, &sqlite, &paths);

    const batches = [_]Batch{
        overwriteBatch(&paths),
        removeBatch(&paths),
        convergeBatch(&paths),
        repeatBatch(&paths),
    };
    for (&batches) |*batch| try appendBatch(&index, &sqlite, file, gpa, batch);
    try expectModelsEqual(&index, &sqlite, &paths);

    try index.compact();
    try expectModelsEqual(&index, &sqlite, &paths);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try recoverIndex(&recovered, file, gpa, &paths);
    try expectModelsEqual(&recovered, &sqlite, &paths);
    try recovered.compact();
    try expectModelsEqual(&recovered, &sqlite, &paths);

    const tail = tailBatch(&paths);
    try appendBatch(&index, &sqlite, file, gpa, &tail);
    try recovered.apply(tail.slice());
    try expectModelsEqual(&index, &sqlite, &paths);
    try expectModelsEqual(&recovered, &sqlite, &paths);
    try index.compact();
    try recovered.compact();
    try expectModelsEqual(&index, &sqlite, &paths);
    try expectModelsEqual(&recovered, &sqlite, &paths);

    var replayed: Index = .init(gpa);
    defer replayed.deinit();
    try recoverIndex(&replayed, file, gpa, &paths);
    try expectModelsEqual(&replayed, &sqlite, &paths);
    try replayed.compact();
    try expectModelsEqual(&replayed, &sqlite, &paths);
}
