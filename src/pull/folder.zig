//! Connection-independent identity, locks, and offline scans for one watch folder.
//!
//! The watch-instance lock is acquired before History initialization and held
//! until deinit, including across TLS reconnects, so another watch cannot steal
//! the Store lock between passes. The edit lock becomes visible only after the
//! first successful History open. It is retained, but its exclusive lease
//! covers only local scans and publication. Share and state handles are borrowed.

const std = @import("std");
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const testingx = @import("testingx");

const collect = @import("collect.zig");
const generation_rules = @import("generation.zig");
const History = @import("history.zig").History;
const pass_bytes = @import("limits.zig").pass_bytes;
const mirror = @import("mirror.zig");
const Monitor = @import("monitor.zig").Monitor;
const sync_engine = @import("sync_engine.zig");
const watch_memory = @import("watch_memory.zig");

const edit_lock_filename = "edit.lock";
const watch_lock_filename = "watch.lock";

pub const Folder = struct {
    gpa: Allocator,
    io: Io,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    share: Io.Dir,
    state: Io.Dir,
    monitor: ?Monitor,
    lock_file: Io.File,
    watch_lock_file: Io.File,
    storage: watch_memory.Storage,
    work: watch_memory.Workspace,

    pub fn init(
        self: *Folder,
        gpa: Allocator,
        io: Io,
        local_id: [32]u8,
        peer_id: [32]u8,
        folder: []const u8,
        share: Io.Dir,
        state: Io.Dir,
    ) !void {
        const watch_file = try createLockFile(io, state, watch_lock_filename);
        errdefer watch_file.close(io);
        if (!try watch_file.tryLock(io, .exclusive)) return error.WatchLocked;
        errdefer watch_file.unlock(io);

        const owned_folder = try gpa.dupe(u8, folder);
        errdefer gpa.free(owned_folder);
        var storage: watch_memory.Storage = .init(gpa, pass_bytes);
        errdefer storage.deinit();
        var work: watch_memory.Workspace = try .init(gpa, pass_bytes);
        errdefer work.deinit(gpa);

        // History.ensureFresh permits watch.lock, which already excludes peers.
        var initial: History = try .openWithStorage(
            storage.allocator(),
            work.allocator(),
            io,
            state,
            local_id,
            peer_id,
            owned_folder,
            share,
        );
        initial.dropScratch();
        initial.deinit();
        assert(storage.live == 0);
        // No Storage client survives the allocators' move into the stable Folder.
        work.reset();

        const edit_file = try createLockFile(io, state, edit_lock_filename);
        errdefer edit_file.close(io);

        self.* = .{
            .gpa = gpa,
            .io = io,
            .local_id = local_id,
            .peer_id = peer_id,
            .folder = owned_folder,
            .share = share,
            .state = state,
            .monitor = null,
            .lock_file = edit_file,
            .watch_lock_file = watch_file,
            .storage = storage,
            .work = work,
        };
    }

    pub fn deinit(self: *Folder) void {
        if (self.monitor) |*monitor| monitor.deinit();
        self.watch_lock_file.unlock(self.io);
        self.watch_lock_file.close(self.io);
        self.lock_file.close(self.io);
        self.work.deinit(self.gpa);
        self.storage.deinit();
        self.gpa.free(self.folder);
        self.* = undefined;
    }

    /// Activate the native quiet-tick gate before the first offline scan.
    /// Watcher startup failure is returned, never silently degraded.
    pub fn enableMonitor(self: *Folder, share_path: []const u8) !void {
        assert(self.monitor == null);
        self.monitor = try .init(self.gpa, self.io, share_path, self.share);
    }

    pub fn openHistory(self: *Folder, arena: Allocator) !History {
        if (self.monitor) |*monitor| try monitor.checkRoot();
        return .openWithStorage(
            self.storage.allocator(),
            arena,
            self.io,
            self.state,
            self.local_id,
            self.peer_id,
            self.folder,
            self.share,
        );
    }

    /// The caller holds edit.lock for the complete local generation check.
    pub fn generation(self: *Folder) !u64 {
        if (self.monitor) |*monitor| try monitor.checkRoot();
        return generation_rules.ensure(self.io, self.state, self.share);
    }

    /// Persist local changes without reading or reconciling the peer mirror.
    pub fn offline(self: *Folder) !i64 {
        self.work.reset();
        defer {
            self.work.reset();
            self.work.trim();
        }
        var history = try self.openHistory(self.work.allocator());
        defer {
            history.dropScratch();
            history.deinit();
        }
        const arena = self.work.allocator();

        try self.lock_file.lock(self.io, .exclusive);
        defer self.lock_file.unlock(self.io);
        _ = try self.generation();
        try sync_engine.recordLocal(
            arena,
            self.io,
            self.share,
            self.state,
            &history,
            self.local_id,
        );
        _ = try collect.sweep(arena, self.io, &history);
        return mirror.localSequence(&history);
    }
};

fn createLockFile(io: Io, state: Io.Dir, name: []const u8) !Io.File {
    return state.createFile(io, name, .{
        .read = true,
        .truncate = false,
        .exclusive = false,
        .lock = .none,
        .lock_nonblocking = false,
        .permissions = .default_file,
        .resolve_beneath = true,
    });
}

const test_local_id: [32]u8 = testingx.hex(
    "0101010101010101010101010101010101010101010101010101010101010101",
)[0..32].*;
const test_peer_id: [32]u8 = testingx.hex(
    "0202020202020202020202020202020202020202020202020202020202020202",
)[0..32].*;

const TestTree = struct {
    state: testing.TmpDir,
    share: testing.TmpDir,

    fn init() !TestTree {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer state.cleanup();
        var share = testing.tmpDir(.{
            .access_sub_paths = true,
            .iterate = true,
        });
        errdefer share.cleanup();
        try share.dir.createDirPath(testing.io, ".stfolder");
        return .{ .state = state, .share = share };
    }

    fn deinit(self: *TestTree) void {
        self.state.cleanup();
        self.share.cleanup();
        self.* = undefined;
    }

    fn initOwner(self: *const TestTree, owner: *Folder) !void {
        try owner.init(
            testing.allocator,
            testing.io,
            test_local_id,
            test_peer_id,
            "interop",
            self.share.dir,
            self.state.dir,
        );
    }
};

fn writeTestFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    try dir.writeFile(testing.io, .{
        .sub_path = name,
        .data = data,
        .flags = .{
            .read = false,
            .truncate = true,
            .exclusive = false,
            .lock = .none,
            .lock_nonblocking = false,
            .permissions = .default_file,
            .resolve_beneath = true,
        },
    });
}

fn expectTestRow(history: *History, name: []const u8, deleted: bool) !void {
    const rows = try history.load();
    for (rows) |row| {
        if (!mem.eql(u8, row.name, name)) continue;
        try testing.expectEqual(deleted, row.deleted);
        return;
    }
    return error.TestUnexpectedResult;
}

test "watch ownership is exclusive until deinit and directory handles are borrowed" {
    var tree: TestTree = try .init();
    defer tree.deinit();

    {
        var first: Folder = undefined;
        try tree.initOwner(&first);
        defer first.deinit();
        var second: Folder = undefined;
        var store_arena: ArenaAllocator = .init(testing.allocator);
        defer store_arena.deinit();
        {
            // Holding Store proves refusal happens before a Store open.
            var held_store = try first.openHistory(store_arena.allocator());
            defer held_store.deinit();
            try testing.expectError(error.WatchLocked, tree.initOwner(&second));
        }
        try testing.expectEqual(@as(i64, 0), try first.offline());
        try testing.expectError(error.WatchLocked, tree.initOwner(&second));
        _ = try tree.state.dir.statFile(testing.io, edit_lock_filename, .{
            .follow_symlinks = false,
        });
    }

    var reopened: Folder = undefined;
    try tree.initOwner(&reopened);
    reopened.deinit();
    _ = try tree.share.dir.statFile(testing.io, ".stfolder", .{
        .follow_symlinks = false,
    });
    _ = try tree.state.dir.statFile(testing.io, edit_lock_filename, .{
        .follow_symlinks = false,
    });
}

test "offline passes persist edits and tombstones across repeated owner reopens" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var durable_max: i64 = 0;

    for (0..2) |reopen_index| {
        var owner: Folder = undefined;
        try tree.initOwner(&owner);
        defer owner.deinit();

        if (reopen_index == 0) {
            try testing.expectEqual(@as(i64, 0), try owner.offline());
            {
                try owner.lock_file.lock(testing.io, .exclusive);
                defer owner.lock_file.unlock(testing.io);
                try writeTestFile(tree.share.dir, "keep.txt", "first");
                try writeTestFile(tree.share.dir, "gone.txt", "delete me");
            }
            durable_max = try owner.offline();
            try testing.expect(durable_max >= 2);
            {
                try owner.lock_file.lock(testing.io, .exclusive);
                defer owner.lock_file.unlock(testing.io);
                try writeTestFile(tree.share.dir, "keep.txt", "a longer edit");
                try tree.share.dir.deleteFile(testing.io, "gone.txt");
            }
            durable_max = try owner.offline();
            try testing.expect(durable_max >= 4);
        }

        try testing.expectEqual(durable_max, try owner.offline());
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var history = try owner.openHistory(arena.allocator());
        defer history.deinit();
        try expectTestRow(&history, "keep.txt", false);
        try expectTestRow(&history, "gone.txt", true);
    }
}

test {
    _ = collect;
    _ = generation_rules;
    _ = mirror;
    _ = sync_engine;
}
