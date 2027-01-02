//! Cheap metadata tripwire for a retained History's private backing files.
//!
//! A stamp detects unexpected interference between locked passes; it is not an
//! adversarial proof and does not replace validated reads. Capture and check
//! only stat pinned handles and fixed names without following symlinks. Access
//! times are excluded so validated pack reads do not invalidate a clean stamp.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const meta = std.meta;
const testing = std.testing;
const time = std.time;

const index = @import("index");
const testingx = @import("testingx");

const History = @import("history.zig").History;
const FileInfo = @import("metadata.zig").FileInfo;
const pack_mod = @import("pack.zig");

const index_dirname = "index";
const objects_dirname = "objects";

pub const Backing = struct {
    base: Stamp,
    head: Stamp,
    pack: Stamp,
    lock: Stamp,
    index_directory: Stamp,
    objects_directory: Stamp,
    base_slot: u8,

    const Stamp = struct {
        inode: Io.File.INode,
        nlink: Io.File.NLink,
        size: u64,
        permissions: Io.File.Permissions,
        kind: Io.File.Kind,
        mtime_ns: i96,
        ctime_ns: i96,

        fn fromStat(stat: Io.File.Stat) Stamp {
            return .{
                .inode = stat.inode,
                .nlink = stat.nlink,
                .size = stat.size,
                .permissions = stat.permissions,
                .kind = stat.kind,
                .mtime_ns = stat.mtime.nanoseconds,
                .ctime_ns = stat.ctime.nanoseconds,
            };
        }
    };

    pub fn capture(io: Io, state: Io.Dir, h: *const History) !Backing {
        try ensureReady(h);
        const base_slot = h.store.base.slot;
        return .{
            .base = try captureFile(
                io,
                h.index_dir,
                index.Store.base_filenames[base_slot],
                null,
                h.store.base.size,
            ),
            .head = try captureFile(
                io,
                h.index_dir,
                index.Store.head_filename,
                h.store.head,
                null,
            ),
            .pack = try captureFile(io, h.objects, pack_mod.filename, h.pack.file, h.pack.end),
            .lock = try captureFile(
                io,
                h.index_dir,
                index.Store.lock_filename,
                h.store.lock_file,
                null,
            ),
            .index_directory = try captureDirectory(io, state, index_dirname, h.index_dir),
            .objects_directory = try captureDirectory(io, state, objects_dirname, h.objects),
            .base_slot = base_slot,
        };
    }

    pub fn check(self: Backing, io: Io, state: Io.Dir, h: *const History) !void {
        const current: Backing = try .capture(io, state, h);
        if (!meta.eql(self, current)) return error.HistoryBackingChanged;
    }

    fn captureFile(
        io: Io,
        dir: Io.Dir,
        name: []const u8,
        held: ?Io.File,
        expected_size: ?u64,
    ) !Stamp {
        const named: Stamp = .fromStat(try dir.statFile(io, name, .{ .follow_symlinks = false }));
        if (named.kind != .file) return error.HistoryBackingChanged;
        if (expected_size) |size| {
            if (named.size != size) return error.HistoryBackingChanged;
        }
        if (held) |file| {
            const open: Stamp = .fromStat(try file.stat(io));
            if (open.kind != .file) return error.HistoryBackingChanged;
            if (!meta.eql(named, open)) return error.HistoryBackingChanged;
        }
        return named;
    }

    fn captureDirectory(io: Io, state: Io.Dir, name: []const u8, held: Io.Dir) !Stamp {
        const named: Stamp = .fromStat(try state.statFile(io, name, .{ .follow_symlinks = false }));
        const open: Stamp = .fromStat(try held.stat(io));
        if (named.kind != .directory) return error.HistoryBackingChanged;
        if (open.kind != .directory) return error.HistoryBackingChanged;
        if (!meta.eql(named, open)) return error.HistoryBackingChanged;
        return named;
    }

    fn ensureReady(h: *const History) !void {
        if (h.store.phase == .poisoned) return error.HistoryBackingChanged;
        if (h.pack.poisoned) return error.HistoryBackingChanged;
        if (h.store.base.slot >= index.Store.base_filenames.len) {
            return error.HistoryBackingChanged;
        }
    }
};

const Fixture = struct {
    state: testing.TmpDir,
    share: testing.TmpDir,
    arena_state: ArenaAllocator,
    history: History,

    fn init(self: *Fixture) !void {
        self.state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer self.state.cleanup();
        self.share = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer self.share.cleanup();
        try self.share.dir.createDirPath(testing.io, ".stfolder");
        self.arena_state = .init(testing.allocator);
        errdefer self.arena_state.deinit();
        self.history = try .open(
            self.arena_state.allocator(),
            testing.io,
            self.state.dir,
            @splat(1),
            @splat(2),
            "interop",
            self.share.dir,
        );
        errdefer self.history.deinit();
        try self.history.save(testFile(1));
    }

    fn deinit(self: *Fixture) void {
        self.history.deinit();
        self.arena_state.deinit();
        self.share.cleanup();
        self.state.cleanup();
        self.* = undefined;
    }

    fn capture(self: *const Fixture) !Backing {
        return Backing.capture(testing.io, self.state.dir, &self.history);
    }

    fn check(self: *const Fixture, backing: Backing) !void {
        return backing.check(testing.io, self.state.dir, &self.history);
    }
};

fn testFile(sequence: i64) FileInfo {
    return .{ .name = "alpha.txt", .sequence = sequence };
}

test "same-size pack damage invalidates a real History stamp" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const backing = try fixture.capture();
    const file = try fixture.history.objects.openFile(testing.io, pack_mod.filename, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    defer file.close(testing.io);
    try file.writePositionalAll(testing.io, testingx.hex("de ad be ef"), 0);
    // Make the metadata change visible even on a coarse-timestamp filesystem.
    try file.setTimestamps(testing.io, .{
        .access_timestamp = .unchanged,
        .modify_timestamp = .{ .new = .{ .nanoseconds = backing.pack.mtime_ns + time.ns_per_s } },
    });
    try file.sync(testing.io);
    try testing.expectError(error.HistoryBackingChanged, fixture.check(backing));
}

test "renamed pack replacement does not match the held file" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const backing = try fixture.capture();
    {
        const replacement = try fixture.history.objects.createFile(testing.io, "replacement", .{
            .read = true,
            .truncate = false,
            .exclusive = true,
            .permissions = .default_file,
            .resolve_beneath = true,
        });
        defer replacement.close(testing.io);
        try replacement.setLength(testing.io, backing.pack.size);
    }
    try fixture.history.objects.rename(
        "replacement",
        fixture.history.objects,
        pack_mod.filename,
        testing.io,
    );
    try testing.expectError(error.HistoryBackingChanged, fixture.check(backing));
}

test "missing backing files propagate failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const backing = try fixture.capture();
    try fixture.history.index_dir.deleteFile(testing.io, index.Store.head_filename);
    try testing.expectError(error.FileNotFound, fixture.check(backing));
}

test "state directory symlinks are not followed" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const backing = try fixture.capture();
    try fixture.state.dir.rename("index", fixture.state.dir, "index-real", testing.io);
    try fixture.state.dir.symLink(testing.io, "index-real", "index", .{ .is_directory = true });
    try testing.expectError(error.HistoryBackingChanged, fixture.check(backing));
}

test "legitimate save requires and permits recapture" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var backing = try fixture.capture();
    try fixture.history.save(testFile(2));
    try testing.expectError(error.HistoryBackingChanged, fixture.check(backing));
    backing = try fixture.capture();
    try fixture.check(backing);
}

test "poisoned Store and Pack fail closed" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    fixture.history.pack.poisoned = true;
    try testing.expectError(error.HistoryBackingChanged, fixture.capture());
    fixture.history.pack.poisoned = false;
    const backing = try fixture.capture();
    fixture.history.store.phase = .poisoned;
    try testing.expectError(error.HistoryBackingChanged, fixture.check(backing));
    fixture.history.store.phase = .ready;
}
