//! Durable remote-index mirroring in the peer slot of a pull History.
//!
//! Batches are validated before any object is staged. One pack sync makes the
//! staged records durable before Store.replace/update publishes rows and the
//! slot-1 cursor, so reopening never exposes a partial batch.

const std = @import("std");
const assert = std.debug.assert;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const maxInt = std.math.maxInt;
const mem = std.mem;
const StringHashMap = std.StringHashMap;
const testing = std.testing;

const bep = @import("bep");
const index = @import("index");
const Cursor = @import("index").Cursor;
const testingx = @import("testingx");

const History = @import("history.zig").History;
const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const scan = @import("scan.zig");

const local_slot: u8 = 0;
const remote_slot: u8 = 1;
const batch_files_max: u32 = 1001;
const test_arena_size: u32 = 32 * 1024 * 1024;
const test_store_batch_files: u32 = 1024;

const BatchKind = enum {
    replacement,
    increment,
};

/// Return the committed remote generation and sequence, if one exists.
pub fn cursor(h: *History) ?Cursor {
    return h.store.cursor(remote_slot);
}

/// Atomically replace the complete remote view and its generation.
pub fn replace(h: *History, id: u64, last: i64, files: []const FileInfo) !void {
    return writeBatch(h, .replacement, id, 0, last, files);
}

/// Atomically append one ordered remote batch and advance its cursor.
pub fn update(
    h: *History,
    id: u64,
    previous: i64,
    last: i64,
    files: []const FileInfo,
) !void {
    return writeBatch(h, .increment, id, previous, last, files);
}

/// Load every remote row; the caller decides which invalid or unknown rows to use.
pub fn load(h: *History) ![]FileInfo {
    const files = h.scanSlot(remote_slot, max_files, error.TooManyFiles) catch |err| {
        h.remote_cardinality = null;
        return err;
    };
    // Invalid and unknown rows occupy paths too, so count before any filtering.
    if (cursor(h)) |current| {
        h.remote_cardinality = .{
            .cursor = current,
            .count = @intCast(files.len),
        };
    } else {
        h.remote_cardinality = null;
    }
    return files;
}

/// Return the largest local sequence without decoding ignored rows' objects.
pub fn localSequence(h: *History) !i64 {
    var context: LocalSequenceScan = .{};
    h.store.view().scan("", .{
        .context = &context,
        .callback = LocalSequenceScan.callback,
    });
    if (context.maximum > maxInt(i64)) return error.SequenceTooLarge;
    return @intCast(context.maximum);
}

const LocalSequenceScan = struct {
    maximum: u64 = 0,

    fn callback(
        opaque_context: *anyopaque,
        path: []const u8,
        device: u8,
        entry: *const index.Entry,
    ) void {
        _ = path;
        if (device != local_slot) return;
        const self: *LocalSequenceScan = @ptrCast(@alignCast(opaque_context));
        self.maximum = @max(self.maximum, entry.sequence);
    }
};

fn writeBatch(
    h: *History,
    kind: BatchKind,
    id: u64,
    previous: i64,
    last: i64,
    files: []const FileInfo,
) !void {
    if (id == 0) return error.InvalidIndexId;
    var names: StringHashMap(void) = .init(h.arena);
    defer names.deinit();
    try validateBatch(&names, kind, previous, last, files);
    if (kind == .increment) try validateCursor(h, id, previous);
    const path_count = try validatePathCount(h, kind, &names);

    const changes = try h.arena.alloc(index.Change, files.len);
    for (files, changes) |file, *change| {
        change.* = .{
            .path = file.name,
            .device = remote_slot,
            .value = try h.stageObject(file),
        };
    }
    try h.pack.sync();

    const next: Cursor = .{ .index_id = id, .sequence = @intCast(last) };
    // A failed store mutation has an unacknowledged outcome; never reuse the old memo.
    h.remote_cardinality = null;
    switch (kind) {
        .replacement => try h.store.replace(remote_slot, next, changes),
        .increment => try h.store.update(.{
            .device = remote_slot,
            .index_id = id,
            .previous = @intCast(previous),
            .sequence = next.sequence,
        }, changes),
    }
    h.remote_cardinality = .{ .cursor = next, .count = path_count };
}

fn validateCursor(h: *History, id: u64, previous: i64) !void {
    const current = cursor(h) orelse return error.MissingCursor;
    if (current.index_id != id) return error.CursorMismatch;
    if (current.sequence != previous) return error.CursorMismatch;
}

fn validateBatch(
    names: *StringHashMap(void),
    kind: BatchKind,
    previous: i64,
    last: i64,
    files: []const FileInfo,
) !void {
    if (previous < 0 or last < 0) return error.InvalidSequence;
    if (files.len > batch_files_max) return error.BatchTooLarge;
    if (files.len == 0) {
        if (kind == .replacement and previous == 0 and last == 0) return;
        return error.EmptyBatch;
    }

    try names.ensureTotalCapacity(batch_files_max);
    var sequence = previous;
    for (files) |file| {
        try validateName(names, file.name);
        if (file.sequence <= sequence) return error.NonIncreasingSequence;
        sequence = file.sequence;
    }
    if (sequence != last) return error.SequenceMismatch;
}

fn validateName(names: *StringHashMap(void), name: []const u8) !void {
    try scan.validateName(name);
    const entry = try names.getOrPut(name);
    if (entry.found_existing) return error.DuplicateName;
}

fn validatePathCount(
    h: *History,
    kind: BatchKind,
    names: *const StringHashMap(void),
) !u32 {
    if (names.count() > max_files) return error.TooManyFiles;
    if (kind == .replacement) return @intCast(names.count());

    if (h.remote_cardinality) |cached| {
        if (cursor(h)) |current| {
            if (cached.cursor.index_id == current.index_id and
                cached.cursor.sequence == current.sequence)
            {
                if (cached.count > max_files) return error.TooManyFiles;
                var count = cached.count;
                var iterator = names.keyIterator();
                while (iterator.next()) |name| {
                    if (h.store.view().get(name.*, remote_slot) != null) continue;
                    if (count == max_files) return error.TooManyFiles;
                    count += 1;
                }
                return count;
            }
        }
    }

    var context: RemotePathScan = .{
        .names = names,
        .count = @intCast(names.count()),
    };
    h.store.view().scan("", .{
        .context = &context,
        .callback = RemotePathScan.callback,
    });
    if (context.overflow) return error.TooManyFiles;
    return context.count;
}

const RemotePathScan = struct {
    names: *const StringHashMap(void),
    count: u32,
    overflow: bool = false,

    fn callback(
        opaque_context: *anyopaque,
        path: []const u8,
        device: u8,
        entry: *const index.Entry,
    ) void {
        _ = entry;
        if (device != remote_slot) return;
        const self: *RemotePathScan = @ptrCast(@alignCast(opaque_context));
        if (self.overflow or self.names.contains(path)) return;
        if (self.count == max_files) {
            self.overflow = true;
            return;
        }
        self.count += 1;
    }
};

const test_local_id: [32]u8 = testingx.hex(
    "0101010101010101010101010101010101010101010101010101010101010101",
)[0..32].*;
const test_peer_id: [32]u8 = testingx.hex(
    "0202020202020202020202020202020202020202020202020202020202020202",
)[0..32].*;
const test_counters = [_]bep.messages.Counter{.{ .id = 7, .value = 9 }};

const TestTree = struct {
    state: testing.TmpDir,
    share: testing.TmpDir,
    storage: []u8,
    fixed: FixedBufferAllocator,

    fn init() !TestTree {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer state.cleanup();
        var share = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer share.cleanup();
        try share.dir.createDirPath(testing.io, ".stfolder");
        const storage = try testing.allocator.alloc(u8, test_arena_size);
        return .{
            .state = state,
            .share = share,
            .storage = storage,
            .fixed = .init(storage),
        };
    }

    fn deinit(self: *TestTree) void {
        self.state.cleanup();
        self.share.cleanup();
        testing.allocator.free(self.storage);
        self.* = undefined;
    }

    fn open(self: *TestTree) !History {
        return .open(
            self.fixed.allocator(),
            testing.io,
            self.state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            self.share.dir,
        );
    }
};

fn testFile(name: []const u8, sequence: i64) FileInfo {
    return .{
        .name = name,
        .permissions = 0o640,
        .modified_s = 1_700_000_000,
        .version = .{ .counters = &test_counters },
        .sequence = sequence,
    };
}

fn expectCursor(h: *History, id: u64, sequence: u64) !void {
    const actual = cursor(h) orelse return error.MissingCursor;
    try testing.expectEqual(id, actual.index_id);
    try testing.expectEqual(sequence, actual.sequence);
}

fn expectCardinality(h: *History, id: u64, sequence: u64, count: u32) !void {
    const memo = h.remote_cardinality orelse return error.TestUnexpectedResult;
    try testing.expectEqual(id, memo.cursor.index_id);
    try testing.expectEqual(sequence, memo.cursor.sequence);
    try testing.expectEqual(count, memo.count);
}

fn expectRemoteNames(h: *History, expected: []const []const u8) !void {
    const files = try load(h);
    try testing.expectEqual(expected.len, files.len);
    for (expected, files) |name, file| try testing.expectEqualStrings(name, file.name);
}

fn truncateHead(tree: *const TestTree, size: u64) !void {
    const head = try tree.state.dir.openFile(testing.io, "index/store.head", .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
    defer head.close(testing.io);
    try head.setLength(testing.io, size);
    try head.sync(testing.io);
}

fn headSize(tree: *const TestTree) !u64 {
    const head = try tree.state.dir.openFile(testing.io, "index/store.head", .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
    });
    defer head.close(testing.io);
    return head.length(testing.io);
}

fn populateRemote(
    history: *History,
    id: u64,
    names: [][16]u8,
    changes: []index.Change,
) !void {
    assert(names.len == max_files);
    assert(changes.len == test_store_batch_files);
    var previous: i64 = 0;
    for (0..max_files / test_store_batch_files) |batch_index| {
        for (changes, 0..) |*change, row_index| {
            const file_index = batch_index * changes.len + row_index;
            const sequence: i64 = @intCast(file_index + 1);
            const name = try mem.print(&names[file_index], "file-{d:0>4}", .{file_index});
            change.* = .{
                .path = name,
                .device = remote_slot,
                .value = try history.stageObject(testFile(name, sequence)),
            };
        }
        try history.pack.sync();
        const last = previous + @as(i64, @intCast(changes.len));
        if (batch_index == 0) {
            try history.store.replace(remote_slot, .{
                .index_id = id,
                .sequence = @intCast(last),
            }, changes);
        } else {
            try history.store.update(.{
                .device = remote_slot,
                .index_id = id,
                .previous = @intCast(previous),
                .sequence = @intCast(last),
            }, changes);
        }
        previous = last;
    }
    assert(previous == max_files);
}

test "mirror persists invalid and unknown rows while isolating local slots" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();

    try history.save(testFile("local", 4));
    var ignored = testFile("ignored", 9);
    ignored.invalid = true;
    try history.save(ignored);
    try history.prepare(testFile("pending", 40));

    const empty_counters: [0]bep.messages.Counter = .{};
    const remote = [_]FileInfo{
        .{
            .name = "invalid",
            .type = .FILE_INFO_TYPE_SYMLINK_FILE,
            .invalid = true,
            .version = .{ .counters = &test_counters },
            .sequence = 10,
        },
        .{
            .name = "unknown",
            .deleted = true,
            .version = .{ .counters = &empty_counters },
            .sequence = 11,
        },
    };
    try replace(&history, 11, 11, &remote);

    try expectCursor(&history, 11, 11);
    try expectCardinality(&history, 11, 11, 2);
    try testing.expectEqual(@as(i64, 9), try localSequence(&history));
    try testing.expectEqual(@as(usize, 2), (try history.load()).len);
    try testing.expectEqualStrings("pending", (try history.pending()).?.name);
    const files = try load(&history);
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expect(files[0].invalid);
    try testing.expectEqual(.FILE_INFO_TYPE_SYMLINK_FILE, files[0].type);
    try testing.expect(files[1].deleted);
    try testing.expectEqual(@as(usize, 0), files[1].version.?.counters.len);
    try expectCardinality(&history, 11, 11, 2);
}

test "mirror rejects duplicate stale and malformed batches before object writes" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try replace(&history, 7, 1, &.{testFile("base", 1)});
    const objects_before = history.pack.count();

    const duplicate = [_]FileInfo{ testFile("same", 2), testFile("same", 3) };
    try testing.expectError(error.DuplicateName, replace(&history, 7, 3, &duplicate));
    try testing.expectError(
        error.CursorMismatch,
        update(&history, 7, 0, 2, &.{testFile("stale", 2)}),
    );
    try testing.expectError(
        error.CursorMismatch,
        update(&history, 8, 1, 2, &.{testFile("wrong-id", 2)}),
    );
    try testing.expectError(error.InvalidIndexId, replace(&history, 0, 0, &.{}));
    try testing.expectError(
        error.EmptyBatch,
        update(&history, 7, 1, 1, &.{}),
    );
    const disordered = [_]FileInfo{ testFile("a", 2), testFile("b", 2) };
    try testing.expectError(error.NonIncreasingSequence, replace(&history, 7, 2, &disordered));
    try testing.expectError(
        error.SequenceMismatch,
        replace(&history, 7, 3, &.{testFile("last", 2)}),
    );
    try testing.expectError(error.InvalidName, replace(&history, 7, 2, &.{testFile("", 2)}));
    const long_path: [1025]u8 = @splat('x');
    try testing.expectError(
        error.InvalidName,
        replace(&history, 7, 2, &.{testFile(&long_path, 2)}),
    );

    const too_many = try testing.allocator.alloc(FileInfo, batch_files_max + 1);
    defer testing.allocator.free(too_many);
    for (too_many) |*file| file.* = testFile("x", 1);
    try testing.expectError(error.BatchTooLarge, replace(&history, 7, 1, too_many));
    try testing.expectEqual(objects_before, history.pack.count());
    try expectCursor(&history, 7, 1);
    try expectRemoteNames(&history, &.{"base"});

    try update(&history, 7, 1, 2, &.{testFile("base", 2)});
    try expectCursor(&history, 7, 2);
    try expectRemoteNames(&history, &.{"base"});
}

test "mirror reopen discards a torn batch and permits its retry" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    try replace(&history, 21, 1, &.{testFile("before", 1)});
    const committed_size = try headSize(&tree);
    try update(&history, 21, 1, 2, &.{testFile("after", 2)});
    try testing.expect((try headSize(&tree)) > committed_size + 11);
    history.deinit();

    try truncateHead(&tree, committed_size + 11);
    history = try tree.open();
    try expectCursor(&history, 21, 1);
    try expectRemoteNames(&history, &.{"before"});
    history.deinit();

    history = try tree.open();
    defer history.deinit();
    try update(&history, 21, 1, 2, &.{testFile("after", 2)});
    try expectCursor(&history, 21, 2);
    try expectRemoteNames(&history, &.{ "after", "before" });
}

test "mirror empty replacement and generation reset retain local rows" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try history.save(testFile("local", 8));
    try replace(&history, 31, 9, &.{testFile("old", 9)});

    try replace(&history, 31, 0, &.{});
    try expectCursor(&history, 31, 0);
    try expectRemoteNames(&history, &.{});
    try testing.expectEqual(@as(usize, 1), (try history.load()).len);

    try replace(&history, 32, 1, &.{testFile("new", 1)});
    try expectCursor(&history, 32, 1);
    try expectRemoteNames(&history, &.{"new"});
    try testing.expectError(
        error.CursorMismatch,
        update(&history, 31, 0, 2, &.{testFile("stale", 2)}),
    );
    try update(&history, 32, 1, 2, &.{testFile("next", 2)});
    try expectCursor(&history, 32, 2);
    try expectRemoteNames(&history, &.{ "new", "next" });
    try testing.expectEqual(@as(i64, 8), try localSequence(&history));
}

test "mirror store mutation failure invalidates the cardinality memo" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try replace(&history, 37, 1, &.{testFile("base", 1)});
    try expectCardinality(&history, 37, 1, 1);

    const saved_journal_size = history.store.journal_size;
    history.store.journal_size = maxInt(u64);
    try testing.expectError(
        error.CheckpointRequired,
        update(&history, 37, 1, 2, &.{testFile("base", 2)}),
    );
    history.store.journal_size = saved_journal_size;
    try testing.expect(history.remote_cardinality == null);
    try expectCursor(&history, 37, 1);

    // The retry has no memo and must rebuild cardinality before publishing.
    try update(&history, 37, 1, 2, &.{testFile("base", 2)});
    try expectCardinality(&history, 37, 2, 1);
}

test "mirror cumulative path overflow leaves prior state resumable" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    const names = try testing.allocator.alloc([16]u8, max_files);
    defer testing.allocator.free(names);
    const changes = try testing.allocator.alloc(index.Change, test_store_batch_files);
    defer testing.allocator.free(changes);
    try populateRemote(&history, 41, names, changes);
    try testing.expect(history.remote_cardinality == null);
    const objects_before = history.pack.count();

    // An unseeded memo retains the full-scan insertion check at the limit.
    try testing.expectError(
        error.TooManyFiles,
        update(&history, 41, max_files, max_files + 1, &.{testFile("overflow", max_files + 1)}),
    );
    try testing.expectEqual(objects_before, history.pack.count());
    try expectCursor(&history, 41, max_files);
    history.deinit();

    history = try tree.open();
    defer history.deinit();
    try testing.expect(history.remote_cardinality == null);
    try expectCursor(&history, 41, max_files);
    const files = try load(&history);
    try testing.expectEqual(@as(usize, max_files), files.len);
    try testing.expectEqualStrings("file-0000", files[0].name);
    try testing.expectEqualStrings("file-4095", files[files.len - 1].name);
    try expectCardinality(&history, 41, max_files, max_files);

    // A cached full view permits replacement, including an invalid row, but no insert.
    var invalid = testFile("file-0000", max_files + 1);
    invalid.invalid = true;
    try update(&history, 41, max_files, max_files + 1, &.{invalid});
    try expectCardinality(&history, 41, max_files + 1, max_files);
    try testing.expect((try history.lookup(remote_slot, "file-0000")).?.invalid);
    try testing.expectError(
        error.TooManyFiles,
        update(&history, 41, max_files + 1, max_files + 2, &.{
            testFile("cached-overflow", max_files + 2),
        }),
    );

    // A stale memo falls back to the full counter and is refreshed by a commit.
    var stale = history.remote_cardinality.?;
    stale.cursor.sequence -= 1;
    stale.count = 0;
    history.remote_cardinality = stale;
    try update(&history, 41, max_files + 1, max_files + 2, &.{
        testFile("file-0001", max_files + 2),
    });
    try expectCardinality(&history, 41, max_files + 2, max_files);
    stale = history.remote_cardinality.?;
    stale.cursor.sequence -= 1;
    stale.count = 0;
    history.remote_cardinality = stale;
    try testing.expectError(
        error.TooManyFiles,
        update(&history, 41, max_files + 2, max_files + 3, &.{
            testFile("stale-overflow", max_files + 3),
        }),
    );

    // Direct storage fixtures can create an over-limit view. Neither a stale
    // memo nor a reopen may hide it when replacing an existing row.
    changes[0] = .{
        .path = "overflow",
        .device = remote_slot,
        .value = try history.stageObject(testFile("overflow", max_files + 3)),
    };
    try history.pack.sync();
    try history.store.update(.{
        .device = remote_slot,
        .index_id = 41,
        .previous = max_files + 2,
        .sequence = max_files + 3,
    }, changes[0..1]);
    try testing.expectError(
        error.TooManyFiles,
        update(&history, 41, max_files + 3, max_files + 4, &.{
            testFile("file-0000", max_files + 4),
        }),
    );
    history.deinit();
    history = try tree.open();
    try testing.expect(history.remote_cardinality == null);
    try testing.expectError(error.TooManyFiles, load(&history));
    try testing.expectError(
        error.TooManyFiles,
        update(&history, 41, max_files + 3, max_files + 4, &.{
            testFile("file-0000", max_files + 4),
        }),
    );
}
