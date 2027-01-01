//! Independent Linux integration tests for the filesystem watcher.
//!
//! Tests drive the public watcher API only. Each test owns a disposable
//! directory and checks hints against a full snapshot walk of the tree. The
//! snapshot oracle applies dirty paths by refreshing that path, and rebuilds
//! the watcher and rescans on `rescan` or `root_changed`.

const std = @import("std");
const print = std.debug.print;
const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const builtin = @import("builtin");

const testingx = @import("testingx");

const fswatch = @import("root.zig");
const Event = fswatch.Event;
const Watcher = fswatch.Watcher;

const fixtures = testingx.fixtures(
    \\Watcher deterministic payloads.
    \\-- one.hex --
    \\00 01 02 03 04 05 06 07
    \\-- two.hex --
    \\ff fe fd fc 10 20 30 40
    \\-- three.hex --
    \\de ad be ef 00 ff
    \\
);

const payload_one = fixtures.hex("one.hex");
const payload_two = fixtures.hex("two.hex");
const payload_three = fixtures.hex("three.hex");

const max_drain_events: u32 = 200_000;
const overflow_queued_events_max: u32 = 65536;
const max_snapshot_file_bytes: usize = 1024 * 1024;
const default_max_dirs: u32 = 32;
const external_dir_name = "external";
const external_link_target = "../external";

fn requireLinux() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
}

const DirFixture = struct {
    temp: testing.TmpDir,
    root: Dir,

    fn init() !DirFixture {
        var temp = testing.tmpDir(.{});
        errdefer temp.cleanup();
        const root = try temp.dir.createDirPathOpen(testing.io, "root", .{
            .open_options = .{ .iterate = true },
        });
        return .{ .temp = temp, .root = root };
    }

    fn deinit(self: *DirFixture) void {
        self.root.close(testing.io);
        self.temp.cleanup();
        self.* = undefined;
    }
};

const Node = union(enum) {
    directory,
    file: []u8,
    sym_link: []u8,

    fn deinit(self: *Node, gpa: Allocator) void {
        switch (self.*) {
            .directory => {},
            .file => |bytes| gpa.free(bytes),
            .sym_link => |target| gpa.free(target),
        }
        self.* = undefined;
    }

    fn expectSame(self: *const Node, other: *const Node) !void {
        if (std.meta.activeTag(self.*) != std.meta.activeTag(other.*)) {
            return error.SnapshotKindMismatch;
        }
        switch (self.*) {
            .directory => {},
            .file => |bytes| try expectBytes(bytes, other.file),
            .sym_link => |target| try expectBytes(target, other.sym_link),
        }
    }
};

fn expectBytes(expected: []const u8, actual: []const u8) !void {
    if (mem.eql(u8, expected, actual)) return;
    return error.SnapshotPayloadMismatch;
}

const Reporting = enum { report, quiet };

const Snapshot = struct {
    gpa: Allocator,
    nodes: std.array_hash_map.String(Node) = .empty,

    fn init(gpa: Allocator) Snapshot {
        return .{ .gpa = gpa, .nodes = .empty };
    }

    fn deinit(self: *Snapshot) void {
        var iterator = self.nodes.iterator();
        while (iterator.next()) |entry| {
            self.gpa.free(entry.key_ptr.*);
            entry.value_ptr.deinit(self.gpa);
        }
        self.nodes.deinit(self.gpa);
        self.* = undefined;
    }

    fn capture(gpa: Allocator, io: Io, root: Dir) !Snapshot {
        var snapshot: Snapshot = .init(gpa);
        errdefer snapshot.deinit();
        var path_buffer: [Dir.max_path_bytes]u8 = undefined;
        var root_scan = try root.openDir(io, ".", .{ .iterate = true });
        defer root_scan.close(io);
        try snapshot.scanDirectory(io, root_scan, &path_buffer, 0);
        return snapshot;
    }

    fn scanDirectory(
        self: *Snapshot,
        io: Io,
        dir: Dir,
        path_buffer: *[Dir.max_path_bytes]u8,
        prefix_len: usize,
    ) !void {
        var iterator = dir.iterate();
        while (try iterator.next(io)) |entry| {
            const name = entry.name;
            const separator: usize = if (prefix_len == 0) 0 else 1;
            if (prefix_len + separator + name.len > path_buffer.len) return error.NameTooLong;
            if (separator == 1) path_buffer[prefix_len] = '/';
            const name_start = prefix_len + separator;
            @memcpy(path_buffer[name_start..][0..name.len], name);
            const child_len = name_start + name.len;
            const path = path_buffer[0..child_len];
            const stat = try dir.statFile(io, name, .{ .follow_symlinks = false });
            switch (stat.kind) {
                .directory => {
                    try self.addNode(path, .directory);
                    var child = try dir.openDir(io, name, .{
                        .iterate = true,
                        .follow_symlinks = false,
                    });
                    defer child.close(io);
                    try self.scanDirectory(io, child, path_buffer, child_len);
                },
                .file => {
                    const bytes = try dir.readFileAlloc(
                        io,
                        name,
                        self.gpa,
                        .limited(max_snapshot_file_bytes),
                    );
                    errdefer self.gpa.free(bytes);
                    try self.addNode(path, .{ .file = bytes });
                },
                .sym_link => {
                    var link_buffer: [Dir.max_path_bytes]u8 = undefined;
                    const length = try dir.readLink(io, name, &link_buffer);
                    const target = try self.gpa.dupe(u8, link_buffer[0..length]);
                    errdefer self.gpa.free(target);
                    try self.addNode(path, .{ .sym_link = target });
                },
                else => return error.UnsupportedEntryKind,
            }
        }
    }

    fn addNode(self: *Snapshot, path: []const u8, node: Node) !void {
        const key = try self.gpa.dupe(u8, path);
        errdefer self.gpa.free(key);
        var owned = node;
        errdefer owned.deinit(self.gpa);
        try self.nodes.putNoClobber(self.gpa, key, owned);
    }

    fn refreshPath(self: *Snapshot, io: Io, root: Dir, path: []const u8) !void {
        try validateRelativePath(path);
        self.removePrefix(path);
        const stat = try statNoFollow(io, root, path) orelse return;
        switch (stat.kind) {
            .directory => try self.refreshDirectory(io, root, path),
            .file => {
                const bytes = try root.readFileAlloc(
                    io,
                    path,
                    self.gpa,
                    .limited(max_snapshot_file_bytes),
                );
                errdefer self.gpa.free(bytes);
                try self.addNode(path, .{ .file = bytes });
            },
            .sym_link => {
                var link_buffer: [Dir.max_path_bytes]u8 = undefined;
                const length = try root.readLink(io, path, &link_buffer);
                const target = try self.gpa.dupe(u8, link_buffer[0..length]);
                errdefer self.gpa.free(target);
                try self.addNode(path, .{ .sym_link = target });
            },
            else => return error.UnsupportedEntryKind,
        }
    }

    fn refreshDirectory(self: *Snapshot, io: Io, root: Dir, path: []const u8) !void {
        var path_buffer: [Dir.max_path_bytes]u8 = undefined;
        if (path.len > path_buffer.len) return error.NameTooLong;
        @memcpy(path_buffer[0..path.len], path);
        try self.addNode(path, .directory);
        var child = try root.openDir(io, path, .{
            .iterate = true,
            .follow_symlinks = false,
        });
        defer child.close(io);
        try self.scanDirectory(io, child, &path_buffer, path.len);
    }

    fn removePrefix(self: *Snapshot, path: []const u8) void {
        const existing = self.nodes.get(path) orelse return;
        switch (existing) {
            .directory => self.removeSubtree(path),
            .file => self.removeNode(path),
            .sym_link => self.removeNode(path),
        }
    }

    fn removeSubtree(self: *Snapshot, path: []const u8) void {
        var index: usize = 0;
        while (index < self.nodes.count()) {
            const key = self.nodes.keys()[index];
            if (isSameOrDescendant(key, path)) {
                self.removeNode(key);
            } else {
                index += 1;
            }
        }
    }

    fn removeNode(self: *Snapshot, path: []const u8) void {
        const removed = self.nodes.fetchOrderedRemove(path) orelse return;
        self.gpa.free(removed.key);
        var value = removed.value;
        value.deinit(self.gpa);
    }

    fn expectSame(expected: *const Snapshot, actual: *const Snapshot, reporting: Reporting) !void {
        if (expected.nodes.count() != actual.nodes.count()) {
            if (reporting == .report) printSnapshotDiff(expected, actual);
            return error.SnapshotLengthMismatch;
        }
        var iterator = expected.nodes.iterator();
        while (iterator.next()) |entry| {
            const path = entry.key_ptr.*;
            const actual_node = actual.nodes.get(path) orelse {
                if (reporting == .report) print("snapshot missing path: {s}\n", .{path});
                return error.SnapshotMissingPath;
            };
            entry.value_ptr.expectSame(&actual_node) catch |err| {
                if (reporting == .report) {
                    print("snapshot mismatch at {s}: {s}\n", .{ path, @errorName(err) });
                }
                return err;
            };
        }
    }
};

fn isSameOrDescendant(key: []const u8, path: []const u8) bool {
    if (!mem.startsWith(u8, key, path)) return false;
    if (key.len == path.len) return true;
    return key[path.len] == '/';
}

fn validateRelativePath(path: []const u8) !void {
    try testing.expect(path.len > 0);
    try testing.expect(path.len <= Dir.max_path_bytes);
    try testing.expect(!Dir.path.isAbsolute(path));
    var iterator = mem.splitScalar(u8, path, '/');
    while (iterator.next()) |component| {
        try testing.expect(component.len > 0);
        try testing.expect(!mem.eql(u8, component, "."));
        try testing.expect(!mem.eql(u8, component, ".."));
    }
}

fn statNoFollow(io: Io, root: Dir, path: []const u8) !?File.Stat {
    var start: usize = 0;
    while (mem.findScalarPos(u8, path, start, '/')) |separator| {
        const ancestor = path[0..separator];
        const stat = root.statFile(io, ancestor, .{ .follow_symlinks = false }) catch |err|
            switch (err) {
                error.FileNotFound => return null,
                error.NotDir => return null,
                else => return err,
            };
        if (stat.kind == .sym_link) return error.SymlinkTraversal;
        start = separator + 1;
    }
    const stat = root.statFile(io, path, .{ .follow_symlinks = false }) catch |err|
        switch (err) {
            error.FileNotFound => return null,
            error.NotDir => return null,
            else => return err,
        };
    return stat;
}

fn printSnapshotDiff(expected: *const Snapshot, actual: *const Snapshot) void {
    print("snapshot count mismatch: expected {d}, found {d}\n", .{
        expected.nodes.count(),
        actual.nodes.count(),
    });
    var expected_iterator = expected.nodes.iterator();
    while (expected_iterator.next()) |entry| {
        if (actual.nodes.get(entry.key_ptr.*) == null) {
            print("  missing: {s}\n", .{entry.key_ptr.*});
        }
    }
    var actual_iterator = actual.nodes.iterator();
    while (actual_iterator.next()) |entry| {
        if (expected.nodes.get(entry.key_ptr.*) == null) {
            print("  unexpected: {s}\n", .{entry.key_ptr.*});
        }
    }
}

const HarnessState = enum { inactive, active };

const Harness = struct {
    gpa: Allocator,
    io: Io,
    root: Dir,
    rebuild_dirs: u32,
    watcher: Watcher,
    state: HarnessState,
    model: Snapshot,
    dirty_events: u32 = 0,
    rescans: u32 = 0,
    root_changes: u32 = 0,

    fn init(self: *Harness, gpa: Allocator, io: Io, root: Dir, max_dirs: u32) !void {
        self.* = .{
            .gpa = gpa,
            .io = io,
            .root = root,
            .rebuild_dirs = max_dirs,
            .watcher = undefined,
            .state = .inactive,
            .model = .init(gpa),
        };
        errdefer self.deinit();
        try self.watcher.init(gpa, io, root, max_dirs);
        self.state = .active;
        self.model = try .capture(gpa, io, root);
    }

    fn deinit(self: *Harness) void {
        if (self.state == .active) self.watcher.deinit();
        self.model.deinit();
        self.* = undefined;
    }

    fn rebuild(self: *Harness) !void {
        self.watcher.deinit();
        self.state = .inactive;
        self.watcher = undefined;
        self.model.deinit();
        self.model = .init(self.gpa);
        try self.watcher.init(self.gpa, self.io, self.root, self.rebuild_dirs);
        self.state = .active;
        self.model = try .capture(self.gpa, self.io, self.root);
    }

    fn drain(self: *Harness) !void {
        var seen: u32 = 0;
        while (seen < max_drain_events) : (seen += 1) {
            const event = try self.watcher.next();
            const actual = event orelse return;
            try self.applyEvent(actual);
        }
        return error.EventDrainBoundExceeded;
    }

    fn applyEvent(self: *Harness, event: Event) !void {
        switch (event) {
            .dirty => |path| {
                self.dirty_events += 1;
                try self.model.refreshPath(self.io, self.root, path);
            },
            .rescan => {
                self.rescans += 1;
                try self.rebuild();
            },
            .root_changed => {
                self.root_changes += 1;
                try self.rebuild();
            },
        }
    }

    fn checkConverged(self: *Harness) !void {
        var fresh: Snapshot = try .capture(self.gpa, self.io, self.root);
        defer fresh.deinit();
        try Snapshot.expectSame(&self.model, &fresh, .report);
    }

    fn expectDrained(self: *Harness) !void {
        const event = try self.watcher.next();
        if (event) |unexpected| {
            print("expected drained watcher, found {s}\n", .{@tagName(unexpected)});
            return error.ExpectedDrained;
        }
    }
};

test "nested changes and updates converge through relative dirty hints" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    try fixture.root.writeFile(io, .{ .sub_path = "seed.bin", .data = payload_one });

    var harness: Harness = undefined;
    try harness.init(gpa, io, fixture.root, default_max_dirs);
    defer harness.deinit();
    try harness.expectDrained();

    try fixture.root.createDirPath(io, "nested/deep");
    try fixture.root.writeFile(io, .{
        .sub_path = "nested/deep/note.bin",
        .data = payload_one,
    });
    try harness.drain();
    try testing.expect(harness.dirty_events + harness.rescans > 0);
    try harness.checkConverged();

    const dirty_before = harness.dirty_events;
    try fixture.root.writeFile(io, .{
        .sub_path = "nested/deep/note.bin",
        .data = payload_two,
    });
    try harness.drain();
    try testing.expect(harness.dirty_events > dirty_before);
    try harness.checkConverged();

    try fixture.root.deleteFile(io, "nested/deep/note.bin");
    try fixture.root.deleteDir(io, "nested/deep");
    try harness.drain();
    try harness.checkConverged();
    try harness.expectDrained();
}

test "file and directory renames converge and moved subtrees lose coverage" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    try fixture.root.createDirPath(io, "dir");
    try fixture.root.writeFile(io, .{ .sub_path = "dir/old.bin", .data = payload_one });
    try fixture.root.writeFile(io, .{ .sub_path = "keep.bin", .data = payload_two });

    var harness: Harness = undefined;
    try harness.init(gpa, io, fixture.root, default_max_dirs);
    defer harness.deinit();
    try harness.expectDrained();

    try fixture.root.rename("dir/old.bin", fixture.root, "dir/new.bin", io);
    try harness.drain();
    try harness.checkConverged();

    try fixture.root.rename("dir", fixture.root, "renamed", io);
    try harness.drain();
    try harness.checkConverged();

    try fixture.root.rename("renamed", fixture.temp.dir, "escaped", io);
    try harness.drain();
    try harness.checkConverged();
    try harness.expectDrained();
    try fixture.temp.dir.writeFile(io, .{
        .sub_path = "escaped/outside.bin",
        .data = payload_three,
    });
    try harness.expectDrained();

    try fixture.temp.dir.createDirPath(io, "incoming/nested");
    try fixture.temp.dir.writeFile(io, .{
        .sub_path = "incoming/nested/kept.bin",
        .data = payload_one,
    });
    try fixture.temp.dir.rename("incoming", fixture.root, "imported", io);
    try harness.drain();
    try harness.checkConverged();
    try fixture.root.writeFile(io, .{
        .sub_path = "imported/nested/kept.bin",
        .data = payload_two,
    });
    try harness.drain();
    try harness.checkConverged();
}

test "symlink targets outside the root are not watched" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    try fixture.temp.dir.createDirPath(io, "external/nested");
    try fixture.root.symLink(io, external_link_target, "link", .{ .is_directory = true });

    var harness: Harness = undefined;
    try harness.init(gpa, io, fixture.root, default_max_dirs);
    defer harness.deinit();
    try harness.expectDrained();

    try fixture.temp.dir.writeFile(io, .{
        .sub_path = external_dir_name ++ "/escaped.bin",
        .data = payload_one,
    });
    try harness.expectDrained();
    try harness.checkConverged();

    try fixture.root.writeFile(io, .{ .sub_path = "link/via_link.bin", .data = payload_two });
    try harness.expectDrained();
    try harness.checkConverged();

    try fixture.root.symLink(io, external_link_target, "late_link", .{ .is_directory = true });
    try harness.drain();
    try harness.checkConverged();
    try fixture.temp.dir.writeFile(io, .{
        .sub_path = external_dir_name ++ "/after_late.bin",
        .data = payload_three,
    });
    try harness.expectDrained();
    try harness.checkConverged();

    try fixture.root.writeFile(io, .{ .sub_path = "live.bin", .data = payload_three });
    try harness.drain();
    try harness.checkConverged();
    try testing.expect(harness.dirty_events > 0);
}

test "root rename signals root_changed and rebuild restores coverage" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    try fixture.root.writeFile(io, .{ .sub_path = "keep.bin", .data = payload_one });

    var harness: Harness = undefined;
    try harness.init(gpa, io, fixture.root, default_max_dirs);
    defer harness.deinit();
    try harness.expectDrained();

    try fixture.temp.dir.rename("root", fixture.temp.dir, "root-moved", io);
    try harness.drain();
    try testing.expect(harness.root_changes > 0);
    try harness.checkConverged();
    try harness.expectDrained();

    try fixture.root.writeFile(io, .{ .sub_path = "moved-edit.bin", .data = payload_two });
    try harness.drain();
    try harness.checkConverged();
    try testing.expect(harness.dirty_events + harness.rescans > 0);
}

test "directory budget loss signals rescan and rebuild restores coverage" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    try fixture.root.writeFile(io, .{ .sub_path = "seed.bin", .data = payload_one });

    var harness: Harness = undefined;
    try harness.init(gpa, io, fixture.root, 1);
    defer harness.deinit();
    try harness.expectDrained();

    harness.rebuild_dirs = 16;
    try fixture.root.createDirPath(io, "overflow/deep/deeper");
    try fixture.root.writeFile(io, .{
        .sub_path = "overflow/deep/deeper/lost.bin",
        .data = payload_two,
    });
    try harness.drain();
    try testing.expect(harness.rescans > 0);
    try harness.checkConverged();
    try harness.expectDrained();

    const dirty_before = harness.dirty_events;
    try fixture.root.writeFile(io, .{
        .sub_path = "overflow/deep/deeper/after.bin",
        .data = payload_three,
    });
    try harness.drain();
    try testing.expect(harness.dirty_events > dirty_before or harness.rescans > 1);
    try harness.checkConverged();
}

fn oracleCreateAndUpdate(harness: *Harness, fixture: *DirFixture) !void {
    const io = harness.io;
    const root = fixture.root;
    try root.createDirPath(io, "alpha/beta");
    try root.writeFile(io, .{ .sub_path = "alpha/beta/one.bin", .data = payload_one });
    try root.writeFile(io, .{ .sub_path = "alpha/top.bin", .data = payload_two });
    try harness.drain();
    try harness.checkConverged();

    try root.writeFile(io, .{ .sub_path = "alpha/beta/one.bin", .data = payload_two });
    try root.writeFile(io, .{ .sub_path = "alpha/beta/extra.bin", .data = payload_three });
    try harness.drain();
    try harness.checkConverged();

    try root.deleteFile(io, "alpha/beta/extra.bin");
    try root.rename("alpha/beta/one.bin", root, "alpha/beta/moved.bin", io);
    try harness.drain();
    try harness.checkConverged();
}

fn oracleRenameAndExport(harness: *Harness, fixture: *DirFixture) !void {
    const io = harness.io;
    const root = fixture.root;
    try root.rename("alpha/beta", root, "alpha/gamma", io);
    try root.writeFile(io, .{ .sub_path = "alpha/gamma/three.bin", .data = payload_three });
    try harness.drain();
    try harness.checkConverged();

    try fixture.temp.dir.createDirPath(io, "detached");
    try root.rename("alpha/gamma", fixture.temp.dir, "detached/moved", io);
    try harness.drain();
    try harness.checkConverged();
    try harness.expectDrained();
    try fixture.temp.dir.writeFile(io, .{
        .sub_path = "detached/moved/external.bin",
        .data = payload_one,
    });
    try harness.expectDrained();
}

fn oracleReimport(harness: *Harness, fixture: *DirFixture) !void {
    const io = harness.io;
    const root = fixture.root;
    try fixture.temp.dir.deleteFile(io, "detached/moved/external.bin");
    try fixture.temp.dir.rename("detached/moved", root, "alpha/returned", io);
    try harness.drain();
    try harness.checkConverged();

    try root.writeFile(io, .{
        .sub_path = "alpha/returned/final.bin",
        .data = payload_two,
    });
    try harness.drain();
    try harness.checkConverged();
}

test "deterministic edits converge against an independent snapshot oracle" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    try fixture.root.writeFile(io, .{ .sub_path = "seed.bin", .data = payload_one });
    try fixture.root.symLink(io, external_link_target, "outside", .{ .is_directory = true });

    var harness: Harness = undefined;
    try harness.init(gpa, io, fixture.root, default_max_dirs);
    defer harness.deinit();
    try harness.expectDrained();
    try harness.checkConverged();

    try oracleCreateAndUpdate(&harness, &fixture);
    try oracleRenameAndExport(&harness, &fixture);
    try oracleReimport(&harness, &fixture);
}

test "init rejects a tree larger than its directory budget" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const io = testing.io;
    try fixture.root.createDirPath(io, "one/two");

    var watcher: Watcher = undefined;
    if (watcher.init(testing.allocator, io, fixture.root, 2)) |_| {
        watcher.deinit();
        return error.ExpectedDirectoryBudgetError;
    } else |_| {}
    try watcher.init(testing.allocator, io, fixture.root, 3);
    defer watcher.deinit();
    try testing.expect((try watcher.next()) == null);
}

test "borrowed root handle stays open after watcher deinit" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const io = testing.io;
    const gpa = testing.allocator;

    var watcher: Watcher = undefined;
    try watcher.init(gpa, io, fixture.root, default_max_dirs);
    watcher.deinit();

    try fixture.root.writeFile(io, .{ .sub_path = "still-open.bin", .data = payload_one });
    const bytes = try fixture.root.readFileAlloc(io, "still-open.bin", gpa, .limited(64));
    defer gpa.free(bytes);
    try testing.expectEqualSlices(u8, payload_one, bytes);
}

fn readQueueLimit(io: Io) !u32 {
    var file = try Dir.cwd().openFile(io, "/proc/sys/fs/inotify/max_queued_events", .{
        .allow_directory = false,
    });
    defer file.close(io);
    var buffer: [32]u8 = undefined;
    var reader = file.reader(io, &.{});
    const count = try reader.interface.readSliceShort(&buffer);
    const text = mem.trim(u8, buffer[0..count], " \t\r\n");
    return std.fmt.parseInt(u32, text, 10) catch return error.UnexpectedQueueLimit;
}

test "inotify queue overflow signals rescan and rebuild restores coverage" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    const limit = try readQueueLimit(io);
    if (limit == 0 or limit > overflow_queued_events_max) return error.SkipZigTest;

    var harness: Harness = undefined;
    try harness.init(gpa, io, fixture.root, default_max_dirs);
    defer harness.deinit();
    try harness.expectDrained();

    // Alternate create and delete on one path. Consecutive events have
    // different masks, so the kernel cannot coalesce them in the queue.
    const cycle_count = limit / 2 + 128;
    var cycle: u32 = 0;
    while (cycle < cycle_count) : (cycle += 1) {
        var file = try fixture.root.createFile(io, "churn.bin", .{ .exclusive = true });
        file.close(io);
        try fixture.root.deleteFile(io, "churn.bin");
    }
    try harness.drain();
    try testing.expect(harness.rescans > 0);
    try harness.checkConverged();
    try harness.expectDrained();

    const dirty_before = harness.dirty_events;
    try fixture.root.writeFile(io, .{ .sub_path = "after-overflow.bin", .data = payload_one });
    try harness.drain();
    try testing.expect(harness.dirty_events > dirty_before);
    try harness.checkConverged();
}

test "snapshot oracle detects a missing dirty refresh" {
    try requireLinux();
    var fixture: DirFixture = try .init();
    defer fixture.deinit();
    const gpa = testing.allocator;
    const io = testing.io;
    try fixture.root.writeFile(io, .{ .sub_path = "before.bin", .data = payload_one });

    var model: Snapshot = try .capture(gpa, io, fixture.root);
    defer model.deinit();
    try fixture.root.writeFile(io, .{ .sub_path = "after.bin", .data = payload_two });
    var fresh: Snapshot = try .capture(gpa, io, fixture.root);
    defer fresh.deinit();
    try testing.expectError(
        error.SnapshotLengthMismatch,
        Snapshot.expectSame(&model, &fresh, .quiet),
    );

    try model.refreshPath(io, fixture.root, "after.bin");
    try Snapshot.expectSame(&model, &fresh, .report);
}
