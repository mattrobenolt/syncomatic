//! Compact unreferenced History pack records after a committed index pass.
//!
//! The caller holds the exclusive Store and private-state locks. A complete
//! bounded mark phase over every device slot precedes compaction, and a
//! poisoned Store is rejected before its diagnostic view can select live rows.
//! Only records absent from the complete mark set are reclaimed, so pending,
//! tombstone, ignored, invalid, and otherwise unknown rows keep their objects.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const FileInfo = bep.messages.FileInfo;
const index = @import("index");
const testingx = @import("testingx");

const History = @import("history.zig").History;
const max_files = @import("limits.zig").max_files;
const mirror = @import("mirror.zig");
const pack_mod = @import("pack.zig");

const slot_count = 3;
const reference_count_max = slot_count * max_files;

/// Reclaim unreferenced pack records and return the number reclaimed.
///
/// Mark allocation or mark-limit failure happens before compaction.
pub fn sweep(arena: Allocator, io: Io, h: *History) !usize {
    // The pack owns its I/O handle; the argument preserves the collector API.
    _ = io;
    // A poisoned Store's in-memory view is diagnostic, not authoritative.
    _ = try h.store.bytes();

    var marks: pack_mod.Marks = .init(arena);
    defer marks.deinit();
    try marks.ensureTotalCapacity(reference_count_max);
    var context: MarkContext = .{ .marks = &marks };
    h.store.view().scan("", .{
        .context = &context,
        .callback = MarkContext.callback,
    });
    if (context.overflow) return error.TooManyReferencedObjects;
    return h.pack.compact(&marks);
}

const MarkContext = struct {
    marks: *pack_mod.Marks,
    overflow: bool = false,

    fn callback(
        opaque_context: *anyopaque,
        path: []const u8,
        device: u8,
        entry: *const index.Entry,
    ) void {
        _ = path;
        _ = device;
        const self: *MarkContext = @ptrCast(@alignCast(opaque_context));
        if (self.overflow) return;
        const digest = entry.revision.block_hash;
        if (self.marks.contains(digest)) return;
        if (self.marks.count() >= reference_count_max) {
            self.overflow = true;
            return;
        }
        self.marks.putAssumeCapacityNoClobber(digest, {});
    }
};

const test_local_id: [32]u8 = testingx.hex(
    "0101010101010101010101010101010101010101010101010101010101010101",
)[0..32].*;
const test_peer_id: [32]u8 = testingx.hex(
    "0202020202020202020202020202020202020202020202020202020202020202",
)[0..32].*;
const test_sweep_memory_size = 1024 * 1024;
const test_garbage_count = 512;
const stale_record_threshold = 4096;

const TestTree = struct {
    state: testing.TmpDir,
    share: testing.TmpDir,

    fn init() !TestTree {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer state.cleanup();
        var share = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer share.cleanup();
        try share.dir.createDirPath(testing.io, ".stfolder");
        return .{ .state = state, .share = share };
    }

    fn deinit(self: *TestTree) void {
        self.state.cleanup();
        self.share.cleanup();
        self.* = undefined;
    }

    fn open(self: *const TestTree, arena: Allocator) !History {
        return .open(
            arena,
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
    return .{ .name = name, .sequence = sequence };
}

fn writeRawObject(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    try dir.writeFile(testing.io, .{
        .sub_path = name,
        .data = data,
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
}

fn expectCurrentRows(history: *History) !void {
    const local = try history.load();
    try testing.expectEqual(@as(usize, 3), local.len);
    try testing.expectEqualStrings("ignored", local[0].name);
    try testing.expect(local[0].invalid);
    try testing.expectEqualStrings("local", local[1].name);
    try testing.expect(!local[1].invalid);
    try testing.expectEqualStrings("tombstone", local[2].name);
    try testing.expect(local[2].deleted);
    try testing.expectEqualStrings("pending", (try history.pending()).?.name);

    const remote = try mirror.load(history);
    try testing.expectEqual(@as(usize, 3), remote.len);
    try testing.expectEqualStrings("remote", remote[0].name);
    try testing.expectEqual(@as(i64, 13), remote[0].sequence);
    try testing.expectEqualStrings("remote-deleted", remote[1].name);
    try testing.expect(remote[1].deleted);
    try testing.expectEqualStrings("remote-invalid", remote[2].name);
    try testing.expect(remote[2].invalid);
}

test "sweep retains every slot and row kind and garbage across restart" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    {
        var history: History = try tree.open(arena);
        defer history.deinit();

        const local_first = testFile("local", 1);
        const stale_local = try history.writeObject(local_first);
        try history.save(local_first);
        try history.save(testFile("local", 2));
        var tombstone = testFile("tombstone", 3);
        tombstone.deleted = true;
        try history.save(tombstone);
        var ignored = testFile("ignored", 4);
        ignored.invalid = true;
        try history.save(ignored);
        try history.prepare(testFile("pending", 5));

        const remote_first = testFile("remote", 10);
        const stale_remote = try history.writeObject(remote_first);
        var remote_tombstone = testFile("remote-deleted", 11);
        remote_tombstone.deleted = true;
        var remote_invalid = testFile("remote-invalid", 12);
        remote_invalid.invalid = true;
        try mirror.replace(&history, 42, 12, &.{
            remote_first,
            remote_tombstone,
            remote_invalid,
        });
        try mirror.update(&history, 42, 12, 13, &.{testFile("remote", 13)});

        try testing.expectEqual(@as(usize, 9), history.pack.count());
        // Two small stale records stay below a quarter of the pack bytes.
        try testing.expectEqual(@as(usize, 0), try sweep(arena, testing.io, &history));
        try testing.expectEqual(@as(usize, 9), history.pack.count());

        // Garbage remains readable while it has not been compacted away.
        var scratch: [256]u8 = undefined;
        _ = try history.pack.read(stale_local.revision.block_hash, &scratch);
        _ = try history.pack.read(stale_remote.revision.block_hash, &scratch);
    }

    {
        var history: History = try tree.open(arena);
        defer history.deinit();
        try testing.expectEqual(@as(usize, 9), history.pack.count());
        try expectCurrentRows(&history);
        try testing.expectEqual(@as(usize, 0), try sweep(arena, testing.io, &history));
        try testing.expectEqual(@as(usize, 9), history.pack.count());

        // A large post-restart garbage record crosses the byte threshold.
        var big = testFile("garbage-large", 14);
        const big_payload = try arena.alloc(u8, 16 * 1024);
        @memset(big_payload, 'x');
        big.encrypted = big_payload;
        _ = try history.writeObject(big);
        try testing.expectEqual(@as(usize, 10), history.pack.count());
        try testing.expectEqual(@as(usize, 3), try sweep(arena, testing.io, &history));
        try testing.expectEqual(@as(usize, 7), history.pack.count());
        try expectCurrentRows(&history);
    }

    var history: History = try tree.open(arena);
    defer history.deinit();
    try testing.expectEqual(@as(usize, 7), history.pack.count());
    try expectCurrentRows(&history);
    try testing.expectEqual(@as(usize, 0), try sweep(arena, testing.io, &history));
    try testing.expectEqual(@as(usize, 7), history.pack.count());
}

test "sweep compacts garbage over a quarter of pack bytes and returns records" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history: History = try tree.open(arena);
    defer history.deinit();

    var live = testFile("live", 1);
    const live_payload = try arena.alloc(u8, 1200);
    @memset(live_payload, 'l');
    live.encrypted = live_payload;
    try history.save(live);
    try testing.expectEqual(@as(usize, 1), history.pack.count());

    const small_payload: [160]u8 = @splat('s');
    const small_digest = try history.pack.put(&small_payload);
    try history.pack.sync();
    try testing.expectEqual(@as(usize, 2), history.pack.count());
    try testing.expectEqual(@as(usize, 0), try sweep(arena, testing.io, &history));
    try testing.expectEqual(@as(usize, 2), history.pack.count());

    var scratch: [2048]u8 = undefined;
    try testing.expectEqualSlices(
        u8,
        &small_payload,
        try history.pack.read(small_digest, &scratch),
    );

    const large_payload: [1200]u8 = @splat('g');
    _ = try history.pack.put(&large_payload);
    try history.pack.sync();
    try testing.expectEqual(@as(usize, 3), history.pack.count());
    try testing.expectEqual(@as(usize, 2), try sweep(arena, testing.io, &history));
    try testing.expectEqual(@as(usize, 1), history.pack.count());
    const files = try history.load();
    try testing.expectEqual(@as(usize, 1), files.len);
    try testing.expectEqualStrings("live", files[0].name);
}

test "sweep leaves unrelated objects directory entries intact" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history: History = try tree.open(arena);
    defer history.deinit();

    try history.save(testFile("live", 1));
    try writeRawObject(history.objects, "notes", "keep");
    try history.objects.symLink(testing.io, "notes", "link", .{ .is_directory = false });
    try history.objects.createDirPath(testing.io, "nested");
    try writeRawObject(history.objects, "nested/keep", "keep");

    const garbage: [512]u8 = @splat('g');
    _ = try history.pack.put(&garbage);
    try history.pack.sync();
    try testing.expectEqual(@as(usize, 1), try sweep(arena, testing.io, &history));
    try testing.expectEqual(@as(usize, 1), history.pack.count());

    for ([_][]const u8{ "notes", "nested/keep" }) |name| {
        const stat = try history.objects.statFile(testing.io, name, .{
            .follow_symlinks = false,
        });
        try testing.expectEqual(.file, stat.kind);
        const bytes = try history.objects.readFileAlloc(
            testing.io,
            name,
            arena,
            .limited(5),
        );
        try testing.expectEqualStrings("keep", bytes);
    }
    const link_stat = try history.objects.statFile(testing.io, "link", .{
        .follow_symlinks = false,
    });
    try testing.expectEqual(.sym_link, link_stat.kind);
    const directory_stat = try history.objects.statFile(testing.io, "nested", .{
        .follow_symlinks = false,
    });
    try testing.expectEqual(.directory, directory_stat.kind);
}

test "sweep compacts at 4096 stale records below the byte share" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history: History = try tree.open(arena);
    defer history.deinit();

    var live = testFile("live", 1);
    const live_payload = try arena.alloc(u8, 900 * 1024);
    @memset(live_payload, 0x5a);
    live.encrypted = live_payload;
    try history.save(live);

    for (0..stale_record_threshold) |record_index| {
        var small: [4]u8 = undefined;
        mem.writeInt(u32, &small, @intCast(record_index), .little);
        _ = try history.pack.put(&small);
    }
    try history.pack.sync();
    try testing.expectEqual(
        @as(usize, stale_record_threshold + 1),
        history.pack.count(),
    );
    try testing.expectEqual(
        @as(usize, stale_record_threshold),
        try sweep(arena, testing.io, &history),
    );
    try testing.expectEqual(@as(usize, 1), history.pack.count());
    const files = try history.load();
    try testing.expectEqual(@as(usize, 1), files.len);
    try testing.expectEqualStrings("live", files[0].name);
}

test "sweep mark allocation failure compacts nothing" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history: History = try tree.open(arena);
    defer history.deinit();

    const entry = try history.writeObject(testFile("stale", 1));
    try testing.expectEqual(@as(usize, 1), history.pack.count());
    var no_storage: [0]u8 = .{};
    var fixed: FixedBufferAllocator = .init(&no_storage);
    try testing.expectError(
        error.OutOfMemory,
        sweep(fixed.allocator(), testing.io, &history),
    );
    try testing.expectEqual(@as(usize, 1), history.pack.count());
    var scratch: [256]u8 = undefined;
    const bytes = try history.pack.read(entry.revision.block_hash, &scratch);
    try testing.expect(bytes.len > 0);
}

test "sweep of many garbage records uses only bounded pass memory" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var history: History = try tree.open(arena_state.allocator());
    defer history.deinit();

    for (0..test_garbage_count) |record_index| {
        var small: [8]u8 = undefined;
        mem.writeInt(u64, &small, @intCast(record_index), .little);
        _ = try history.pack.put(&small);
    }
    try history.pack.sync();
    try testing.expectEqual(@as(usize, test_garbage_count), history.pack.count());

    const storage = try testing.allocator.alloc(u8, test_sweep_memory_size);
    defer testing.allocator.free(storage);
    var fixed: FixedBufferAllocator = .init(storage);
    try testing.expectEqual(
        @as(usize, test_garbage_count),
        try sweep(fixed.allocator(), testing.io, &history),
    );
    try testing.expectEqual(@as(usize, 0), history.pack.count());
}

test "sweep rejects a poisoned store before compaction" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history: History = try tree.open(arena);
    defer history.deinit();

    try history.save(testFile("live", 1));
    const garbage_payload: [256]u8 = @splat('g');
    _ = try history.pack.put(&garbage_payload);
    try history.pack.sync();
    try testing.expectEqual(@as(usize, 2), history.pack.count());

    // Make the next mandatory rebase fail so the Store poisons itself.
    try tree.state.dir.createDirPath(testing.io, "index/store.base.tmp");
    history.store.limits = .{ .paths = 0, .bytes = 64 * 1024 };
    if (history.store.checkpoint()) |_| return error.TestUnexpectedResult else |_| {}

    try testing.expectError(error.Poisoned, sweep(arena, testing.io, &history));
    try testing.expectEqual(@as(usize, 2), history.pack.count());
}
