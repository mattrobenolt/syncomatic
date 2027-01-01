//! Durable remote-index mirroring in the peer slot of a pull History.
//!
//! Batches are validated before any immutable object is written. The object
//! writes may survive a failed commit, but only Store.replace/update publishes
//! rows and the slot-1 cursor, so reopening never exposes a partial batch.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const fmt = std.fmt;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const maxInt = std.math.maxInt;
const mem = std.mem;
const StringHashMap = std.StringHashMap;
const testing = std.testing;

const bep = @import("bep");
const FileInfo = bep.messages.FileInfo;
const index = @import("index");
const Cursor = @import("index").Cursor;
const pb = @import("protobuf");
const testingx = @import("testingx");

const History = @import("history.zig").History;
const max_files = @import("limits.zig").max_files;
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
    return h.scanSlot(remote_slot, max_files, error.TooManyFiles);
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
    try validatePathCount(h, kind, &names);

    const changes = try h.arena.alloc(index.Change, files.len);
    for (files, changes) |file, *change| {
        change.* = .{
            .path = file.name,
            .device = remote_slot,
            .value = try h.writeObject(file),
        };
    }

    const next: Cursor = .{ .index_id = id, .sequence = @intCast(last) };
    switch (kind) {
        .replacement => try h.store.replace(remote_slot, next, changes),
        .increment => try h.store.update(.{
            .device = remote_slot,
            .index_id = id,
            .previous = @intCast(previous),
            .sequence = next.sequence,
        }, changes),
    }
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
) !void {
    if (names.count() > max_files) return error.TooManyFiles;
    if (kind == .replacement) return;

    var context: RemotePathScan = .{
        .names = names,
        .remaining = max_files - @as(u32, @intCast(names.count())),
    };
    h.store.view().scan("", .{
        .context = &context,
        .callback = RemotePathScan.callback,
    });
    if (context.overflow) return error.TooManyFiles;
}

const RemotePathScan = struct {
    names: *const StringHashMap(void),
    remaining: u32,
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
        if (self.remaining == 0) {
            self.overflow = true;
            return;
        }
        self.remaining -= 1;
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

    fn objectCount(self: *const TestTree) !u32 {
        const objects = try self.state.dir.openDir(testing.io, "objects", .{
            .access_sub_paths = false,
            .iterate = true,
            .follow_symlinks = false,
        });
        defer objects.close(testing.io);
        var iterator = objects.iterate();
        var count: u32 = 0;
        while (try iterator.next(testing.io)) |_| {
            count += 1;
            if (count > 4 * max_files) return error.TestUnexpectedResult;
        }
        return count;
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

// Seed object files without per-object fsync; Store commits still exercise durability.
fn writeTestObject(history: *History, file: FileInfo) !index.Entry {
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    const encoded_size = pb.encodedSize(FileInfo, file, options);
    const bytes = try testing.allocator.alloc(u8, encoded_size);
    defer testing.allocator.free(bytes);
    var writer: Io.Writer = .fixed(bytes);
    try pb.encode(FileInfo, file, options, &writer);
    assert(writer.buffered().len == bytes.len);

    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    const filename = fmt.bytesToHex(digest, .lower);
    try history.objects.writeFile(testing.io, .{
        .sub_path = &filename,
        .data = bytes,
        .flags = .{
            .read = false,
            .truncate = false,
            .exclusive = true,
            .lock = .none,
            .lock_nonblocking = false,
            .permissions = .default_file,
            .resolve_beneath = true,
        },
    });
    return .{
        .sequence = @intCast(file.sequence),
        .revision = .{
            .version = 0,
            .size = @intCast(file.size),
            .mtime_ns = 0,
            .mode = file.permissions,
            .deleted = file.deleted,
            .block_hash = digest,
        },
    };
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
                .value = try writeTestObject(history, testFile(name, sequence)),
            };
        }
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
    try testing.expectEqual(@as(i64, 9), try localSequence(&history));
    try testing.expectEqual(@as(usize, 2), (try history.load()).len);
    try testing.expectEqualStrings("pending", (try history.pending()).?.name);
    const files = try load(&history);
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expect(files[0].invalid);
    try testing.expectEqual(.FILE_INFO_TYPE_SYMLINK_FILE, files[0].type);
    try testing.expect(files[1].deleted);
    try testing.expectEqual(@as(usize, 0), files[1].version.?.counters.len);
}

test "mirror rejects duplicate stale and malformed batches before object writes" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try replace(&history, 7, 1, &.{testFile("base", 1)});
    const objects_before = try tree.objectCount();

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
    try testing.expectEqual(objects_before, try tree.objectCount());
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

test "mirror cumulative path overflow leaves prior state resumable" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    const names = try testing.allocator.alloc([16]u8, max_files);
    defer testing.allocator.free(names);
    const changes = try testing.allocator.alloc(index.Change, test_store_batch_files);
    defer testing.allocator.free(changes);
    try populateRemote(&history, 41, names, changes);
    const objects_before = try tree.objectCount();

    try testing.expectError(
        error.TooManyFiles,
        update(&history, 41, max_files, max_files + 1, &.{testFile("overflow", max_files + 1)}),
    );
    try testing.expectEqual(objects_before, try tree.objectCount());
    try expectCursor(&history, 41, max_files);
    history.deinit();

    history = try tree.open();
    defer history.deinit();
    try expectCursor(&history, 41, max_files);
    const files = try load(&history);
    try testing.expectEqual(@as(usize, max_files), files.len);
    try testing.expectEqualStrings("file-0000", files[0].name);
    try testing.expectEqualStrings("file-4095", files[files.len - 1].name);

    // Replacing an existing row remains legal when the remote view is full.
    try update(&history, 41, max_files, max_files + 1, &.{
        testFile("file-0000", max_files + 1),
    });
    try expectCursor(&history, 41, max_files + 1);
    const updated = try load(&history);
    try testing.expectEqual(@as(usize, max_files), updated.len);
    try testing.expectEqual(@as(i64, max_files + 1), updated[0].sequence);
}
