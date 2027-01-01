//! Reclaim immutable History objects after a committed index pass.
//!
//! The caller holds the exclusive Store and private-state locks. A complete
//! mark phase precedes the first unlink, and only canonical SHA-256 filenames
//! are candidates. Object contents are never decoded, so pending, tombstone,
//! ignored, invalid, and otherwise unknown rows all retain their objects.

const std = @import("std");
const AutoHashMap = std.AutoHashMap;
const Sha256 = std.crypto.hash.sha2.Sha256;
const fmt = std.fmt;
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

const Digest = [Sha256.digest_length]u8;
const DigestSet = AutoHashMap(Digest, void);
const digest_filename_size = 2 * Sha256.digest_length;
const slot_count = 3;
const reference_count_max = slot_count * max_files;

/// Delete unreferenced objects and return the number unlinked.
///
/// Mark allocation or index-size failure happens before deletion. A directory
/// failure may leave a partial collection, but never removes a marked object;
/// any completed unlinks are synced before the error is returned.
pub fn sweep(arena: Allocator, io: Io, h: *History) !usize {
    // A poisoned Store's in-memory view is diagnostic, not authoritative.
    _ = try h.store.bytes();

    var referenced: DigestSet = .init(arena);
    defer referenced.deinit();
    try referenced.ensureTotalCapacity(reference_count_max);
    var marks: MarkContext = .{ .referenced = &referenced };
    h.store.view().scan("", .{
        .context = &marks,
        .callback = MarkContext.callback,
    });
    if (marks.overflow) return error.TooManyReferencedObjects;

    const objects = try h.objects.openDir(io, ".", .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
    defer objects.close(io);
    return deleteUnreferenced(io, objects, &referenced);
}

const MarkContext = struct {
    referenced: *DigestSet,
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
        if (self.referenced.contains(digest)) return;
        if (self.referenced.count() >= reference_count_max) {
            self.overflow = true;
            return;
        }
        self.referenced.putAssumeCapacityNoClobber(digest, {});
    }
};

fn deleteUnreferenced(io: Io, objects: Io.Dir, referenced: *const DigestSet) !usize {
    var iterator = objects.iterate();
    var deleted: usize = 0;
    var failure: ?anyerror = null;
    while (true) {
        const next = iterator.next(io) catch |err| {
            failure = err;
            break;
        };
        const entry = next orelse break;
        const digest = digestFromFilename(entry.name) orelse continue;
        if (referenced.contains(digest)) continue;

        const stat = objects.statFile(io, entry.name, .{
            .follow_symlinks = false,
        }) catch |err| {
            failure = err;
            break;
        };
        if (stat.kind != .file) continue;
        objects.deleteFile(io, entry.name) catch |err| {
            failure = err;
            break;
        };
        deleted += 1;
    }

    if (deleted != 0) {
        syncDirectory(io, objects) catch |err| {
            if (failure == null) failure = err;
        };
    }
    if (failure) |err| return err;
    return deleted;
}

fn digestFromFilename(name: []const u8) ?Digest {
    if (name.len != digest_filename_size) return null;
    var digest: Digest = undefined;
    _ = fmt.hexToBytes(&digest, name) catch return null;
    const canonical = fmt.bytesToHex(digest, .lower);
    if (!mem.eql(u8, name, &canonical)) return null;
    return digest;
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
        .follow_symlinks = false,
    });
    defer file.close(io);
    try file.sync(io);
}

const test_local_id: Digest = testingx.hex(
    "0101010101010101010101010101010101010101010101010101010101010101",
)[0..32].*;
const test_peer_id: Digest = testingx.hex(
    "0202020202020202020202020202020202020202020202020202020202020202",
)[0..32].*;
const test_sweep_memory_size = 1024 * 1024;
const test_garbage_count = 512;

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

    fn objectCount(self: *const TestTree) !usize {
        const objects = try self.state.dir.openDir(testing.io, "objects", .{
            .access_sub_paths = false,
            .iterate = true,
            .follow_symlinks = false,
        });
        defer objects.close(testing.io);
        var iterator = objects.iterate();
        var count: usize = 0;
        while (try iterator.next(testing.io)) |_| count += 1;
        return count;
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

test "sweep retains every slot and row kind across restart" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history: History = try tree.open(arena);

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

    const stale_local_name = fmt.bytesToHex(stale_local.revision.block_hash, .lower);
    const stale_remote_name = fmt.bytesToHex(stale_remote.revision.block_hash, .lower);
    try testing.expectEqual(@as(usize, 2), try sweep(arena, testing.io, &history));
    try testing.expectError(error.FileNotFound, history.objects.statFile(
        testing.io,
        &stale_local_name,
        .{ .follow_symlinks = false },
    ));
    try testing.expectError(error.FileNotFound, history.objects.statFile(
        testing.io,
        &stale_remote_name,
        .{ .follow_symlinks = false },
    ));
    try testing.expectEqual(@as(usize, 7), try tree.objectCount());
    history.deinit();

    history = try tree.open(arena);
    defer history.deinit();
    try expectCurrentRows(&history);
    try testing.expectEqual(@as(usize, 0), try sweep(arena, testing.io, &history));
    try testing.expectEqual(@as(usize, 7), try tree.objectCount());
}

test "sweep deletes only regular lowercase digest files" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history: History = try tree.open(arena);
    defer history.deinit();

    const orphan: Digest = testingx.hex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    )[0..32].*;
    const link_digest: Digest = testingx.hex(
        "abababababababababababababababababababababababababababababababab",
    )[0..32].*;
    const directory_digest: Digest = testingx.hex(
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
    )[0..32].*;
    const orphan_name = fmt.bytesToHex(orphan, .lower);
    const uppercase_name = fmt.bytesToHex(orphan, .upper);
    const link_name = fmt.bytesToHex(link_digest, .lower);
    const directory_name = fmt.bytesToHex(directory_digest, .lower);
    try writeRawObject(history.objects, &orphan_name, "stale");
    try writeRawObject(history.objects, &uppercase_name, "keep");
    try writeRawObject(history.objects, "notes", "keep");
    try history.objects.symLink(testing.io, "notes", &link_name, .{
        .is_directory = false,
    });
    try history.objects.createDirPath(testing.io, &directory_name);
    var nested_name_buffer: [digest_filename_size + 5]u8 = undefined;
    const nested_name = try mem.print(&nested_name_buffer, "{s}/keep", .{directory_name});
    try writeRawObject(history.objects, nested_name, "keep");

    try testing.expectEqual(@as(usize, 1), try sweep(arena, testing.io, &history));
    try testing.expectError(error.FileNotFound, history.objects.statFile(
        testing.io,
        &orphan_name,
        .{ .follow_symlinks = false },
    ));
    for ([_][]const u8{ &uppercase_name, "notes" }) |name| {
        const stat = try history.objects.statFile(testing.io, name, .{
            .follow_symlinks = false,
        });
        try testing.expectEqual(.file, stat.kind);
    }
    const link_stat = try history.objects.statFile(testing.io, &link_name, .{
        .follow_symlinks = false,
    });
    try testing.expectEqual(.sym_link, link_stat.kind);
    const directory_stat = try history.objects.statFile(testing.io, &directory_name, .{
        .follow_symlinks = false,
    });
    try testing.expectEqual(.directory, directory_stat.kind);
    const nested = try history.objects.readFileAlloc(
        testing.io,
        nested_name,
        arena,
        .limited(5),
    );
    try testing.expectEqualStrings("keep", nested);
}

test "sweep garbage walk does not allocate from the pass arena" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var history: History = try tree.open(arena_state.allocator());
    defer history.deinit();

    for (0..test_garbage_count) |file_index| {
        var input: [8]u8 = undefined;
        const value: u64 = @intCast(file_index);
        mem.writeInt(u64, &input, value, .little);
        var digest: Digest = undefined;
        Sha256.hash(&input, &digest, .{});
        const name = fmt.bytesToHex(digest, .lower);
        try writeRawObject(history.objects, &name, "stale");
    }

    const storage = try testing.allocator.alloc(u8, test_sweep_memory_size);
    defer testing.allocator.free(storage);
    var fixed: FixedBufferAllocator = .init(storage);
    try testing.expectEqual(
        @as(usize, test_garbage_count),
        try sweep(fixed.allocator(), testing.io, &history),
    );
    try testing.expectEqual(@as(usize, 0), try tree.objectCount());
}

test "sweep mark allocation failure deletes nothing" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var history: History = try tree.open(arena_state.allocator());
    defer history.deinit();

    const digest: Digest = testingx.hex(
        "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef",
    )[0..32].*;
    const name = fmt.bytesToHex(digest, .lower);
    try writeRawObject(history.objects, &name, "stale");
    var no_storage: [0]u8 = .{};
    var fixed: FixedBufferAllocator = .init(&no_storage);
    try testing.expectError(
        error.OutOfMemory,
        sweep(fixed.allocator(), testing.io, &history),
    );
    const stat = try history.objects.statFile(testing.io, &name, .{
        .follow_symlinks = false,
    });
    try testing.expectEqual(.file, stat.kind);
}
