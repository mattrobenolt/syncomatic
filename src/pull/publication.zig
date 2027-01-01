//! No-follow publication and private rename evidence for sandbox sync rounds.
//!
//! Regular files are staged by `blocks`; directories and symlinks are staged
//! here. Every public share path is resolved parent-by-parent, and every rename
//! is synced in both affected directories before the caller commits its intent.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const posix = std.posix;
const testing = std.testing;

const bep = @import("bep");
const FileInfo = bep.messages.FileInfo;

const max_files = @import("limits.zig").max_files;
const paths = @import("paths.zig");
const scan = @import("scan.zig");

const incoming_name = "incoming";
const removed_name = "removed";
const max_path_length = 1024;

/// Create the private sentinel for a live directory or safe relative symlink.
pub fn stageSpecial(io: Io, state: Io.Dir, final: FileInfo) !void {
    try scan.validate(final);
    if (final.deleted) return error.UnsupportedFile;
    switch (final.type) {
        .FILE_INFO_TYPE_DIRECTORY, .FILE_INFO_TYPE_SYMLINK => {},
        else => return error.UnsupportedFile,
    }

    try clear(io, state, incoming_name);
    switch (final.type) {
        .FILE_INFO_TYPE_DIRECTORY => try state.createDir(io, incoming_name, .default_dir),
        .FILE_INFO_TYPE_SYMLINK => try state.symLink(
            io,
            final.symlink_target,
            incoming_name,
            .{ .is_directory = false },
        ),
        else => unreachable,
    }
    // The sentinel must be durable before the caller records its pending intent.
    try syncDirectory(io, state);
}

/// Apply tracked low permission bits to a staged regular file or directory.
///
/// Symlinks are leaves: returning without opening `incoming` avoids resolving
/// their targets. The open handle pins the object while chmod and fsync run.
pub fn setStagedMode(io: Io, state: Io.Dir, final: FileInfo) !void {
    try scan.validate(final);
    if (final.deleted) return error.UnsupportedFile;
    if (final.type == .FILE_INFO_TYPE_SYMLINK) return;
    switch (final.type) {
        .FILE_INFO_TYPE_FILE, .FILE_INFO_TYPE_DIRECTORY => {},
        else => return error.UnsupportedFile,
    }

    const handle = try openNoFollow(io, state, incoming_name);
    defer handle.close(io);
    try applyHandleMode(io, handle, final);
}

/// Atomically move `STATE/incoming` to an existing share parent.
pub fn install(
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    name: []const u8,
    replace: bool,
) !void {
    try paths.validate(name);
    const source = try paths.parent(io, state, incoming_name);
    defer source.close(io);
    const target = try paths.parent(io, share, name);
    defer target.close(io);

    if (replace) {
        try source.dir.rename(source.leaf, target.dir, target.leaf, io);
    } else {
        try source.dir.renamePreserve(source.leaf, target.dir, target.leaf, io);
    }
    try syncDirectory(io, target.dir);
    try syncDirectory(io, source.dir);
}

/// Reject a planned directory removal while any direct child must survive.
///
/// The scan omits ignored and internal entries, so every observed child must
/// have a live local row and a matching final tombstone. Checking the complete
/// plan before applying it prevents tracked sibling removals from happening
/// before an ignored child is discovered.
pub fn preflightRemove(
    io: Io,
    share: Io.Dir,
    local: []const FileInfo,
    final: []const FileInfo,
) !void {
    if (local.len > max_files) return error.TooManyFiles;
    if (final.len > max_files) return error.TooManyFiles;

    for (local) |directory| {
        if (directory.deleted) continue;
        if (directory.type != .FILE_INFO_TYPE_DIRECTORY) continue;
        if (!plannedForDeletion(final, directory.name)) continue;
        try preflightDirectory(io, share, directory.name, local, final);
    }
}

/// Move a share entry to `STATE/removed`, preserving any stale evidence.
///
/// A directory must be observably empty through a no-follow open handle. In
/// particular, ignored children prevent the rename instead of disappearing
/// into private state.
pub fn remove(io: Io, share: Io.Dir, state: Io.Dir, name: []const u8) !void {
    try paths.validate(name);
    const source = try paths.parent(io, share, name);
    defer source.close(io);
    try requireRemovable(io, source.dir, source.leaf);
    const target = try paths.parent(io, state, removed_name);
    defer target.close(io);

    try source.dir.renamePreserve(source.leaf, target.dir, target.leaf, io);
    try syncDirectory(io, target.dir);
    try syncDirectory(io, source.dir);
}

/// Clear one stale private sentinel without recursion or symlink traversal.
pub fn clear(io: Io, state: Io.Dir, name: []const u8) !void {
    if (!mem.eql(u8, name, incoming_name)) {
        if (!mem.eql(u8, name, removed_name)) return error.InvalidName;
    }
    const stat = state.statFile(io, name, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };

    switch (stat.kind) {
        .directory => try state.deleteDir(io, name),
        .file, .sym_link => try state.deleteFile(io, name),
        else => return error.InvalidSentinel,
    }
    try syncDirectory(io, state);
}

/// Change a live directory through a pinned no-follow handle.
pub fn changeDirMode(io: Io, share: Io.Dir, final: FileInfo) !void {
    try scan.validate(final);
    if (final.deleted) return error.UnsupportedFile;
    if (final.type != .FILE_INFO_TYPE_DIRECTORY) return error.UnsupportedFile;
    if (final.no_permissions) return;

    const parent = try paths.parent(io, share, final.name);
    defer parent.close(io);
    const handle = try openNoFollow(io, parent.dir, parent.leaf);
    defer handle.close(io);
    try applyHandleMode(io, handle, final);
}

fn preflightDirectory(
    io: Io,
    share: Io.Dir,
    name: []const u8,
    local: []const FileInfo,
    final: []const FileInfo,
) !void {
    const parent = try paths.parent(io, share, name);
    defer parent.close(io);
    const handle = try openDirectoryNoFollow(io, parent.dir, parent.leaf);
    defer handle.close(io);

    var iterator = handle.iterate();
    while (try iterator.next(io)) |entry| {
        var storage: [max_path_length]u8 = undefined;
        const child = try directChildName(&storage, name, entry.name);
        try preflightChild(child, local, final);
    }
}

fn directChildName(
    storage: *[max_path_length]u8,
    parent: []const u8,
    leaf: []const u8,
) ![]const u8 {
    if (parent.len >= storage.len) return error.DirNotEmpty;
    const available = storage.len - parent.len - 1;
    if (leaf.len > available) return error.DirNotEmpty;
    const length = parent.len + 1 + leaf.len;
    @memcpy(storage[0..parent.len], parent);
    storage[parent.len] = '/';
    @memcpy(storage[parent.len + 1 .. length], leaf);
    return storage[0..length];
}

fn preflightChild(name: []const u8, local: []const FileInfo, final: []const FileInfo) !void {
    paths.validate(name) catch return error.DirNotEmpty;
    const local_row = findRow(local, name) orelse return error.DirNotEmpty;
    if (local_row.deleted) return error.DirNotEmpty;
    if (!plannedForDeletion(final, name)) return error.DirNotEmpty;
}

fn plannedForDeletion(rows: []const FileInfo, name: []const u8) bool {
    const row = findRow(rows, name) orelse return false;
    return row.deleted;
}

fn findRow(rows: []const FileInfo, name: []const u8) ?*const FileInfo {
    for (rows) |*row| {
        if (mem.eql(u8, row.name, name)) return row;
    }
    return null;
}

fn requireRemovable(io: Io, parent: Io.Dir, leaf: []const u8) !void {
    const stat = try parent.statFile(io, leaf, .{ .follow_symlinks = false });
    switch (stat.kind) {
        .file, .sym_link => return,
        .directory => {},
        else => return error.UnsupportedEntry,
    }

    const handle = try openDirectoryNoFollow(io, parent, leaf);
    defer handle.close(io);
    var iterator = handle.iterate();
    if (try iterator.next(io) != null) return error.DirNotEmpty;
}

fn openDirectoryNoFollow(io: Io, parent: Io.Dir, leaf: []const u8) !Io.Dir {
    return parent.openDir(io, leaf, .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
}

fn applyHandleMode(io: Io, handle: Io.File, final: FileInfo) !void {
    const stat = try handle.stat(io);
    switch (final.type) {
        .FILE_INFO_TYPE_FILE => if (stat.kind != .file) return error.FileTypeMismatch,
        .FILE_INFO_TYPE_DIRECTORY => if (stat.kind != .directory) {
            return error.FileTypeMismatch;
        },
        else => return error.UnsupportedFile,
    }

    if (!final.no_permissions) {
        if (final.permissions > 0o777) return error.UnsafePermissions;
        const mode: posix.mode_t = @intCast(final.permissions);
        try handle.setPermissions(io, .fromMode(mode));
    }
    try handle.sync(io);
}

fn openNoFollow(io: Io, parent: Io.Dir, leaf: []const u8) !Io.File {
    return parent.openFile(io, leaf, .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const handle = try dir.openFile(io, ".", .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    defer handle.close(io);
    try handle.sync(io);
}

const TestTree = struct {
    temporary: testing.TmpDir,
    share: Io.Dir,
    state: Io.Dir,
    outside: Io.Dir,

    fn init() !TestTree {
        var temporary = testing.tmpDir(.{
            .access_sub_paths = true,
            .iterate = true,
            .follow_symlinks = false,
        });
        errdefer temporary.cleanup();
        try temporary.dir.createDir(testing.io, "share", .default_dir);
        try temporary.dir.createDir(testing.io, "state", .default_dir);
        try temporary.dir.createDir(testing.io, "outside", .default_dir);
        const share = try openTestDir(temporary.dir, "share");
        errdefer share.close(testing.io);
        const state = try openTestDir(temporary.dir, "state");
        errdefer state.close(testing.io);
        const outside = try openTestDir(temporary.dir, "outside");
        return .{
            .temporary = temporary,
            .share = share,
            .state = state,
            .outside = outside,
        };
    }

    fn deinit(self: *TestTree) void {
        self.outside.close(testing.io);
        self.state.close(testing.io);
        self.share.close(testing.io);
        self.temporary.cleanup();
        self.* = undefined;
    }

    fn linkParentToOutside(self: *const TestTree, name: []const u8) !void {
        try self.share.symLink(testing.io, "../outside", name, .{ .is_directory = true });
    }
};

fn openTestDir(root: Io.Dir, name: []const u8) !Io.Dir {
    return root.openDir(testing.io, name, .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
}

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

fn expectContents(dir: Io.Dir, name: []const u8, expected: []const u8) !void {
    const data = try dir.readFileAlloc(testing.io, name, testing.allocator, .limited(1024));
    defer testing.allocator.free(data);
    try testing.expectEqualSlices(u8, expected, data);
}

fn expectAbsent(dir: Io.Dir, name: []const u8) !void {
    try testing.expectError(error.FileNotFound, dir.statFile(
        testing.io,
        name,
        .{ .follow_symlinks = false },
    ));
}

fn expectMode(dir: Io.Dir, name: []const u8, expected: u32) !void {
    const stat = try dir.statFile(testing.io, name, .{ .follow_symlinks = false });
    const actual: u32 = @intCast(@backingInt(stat.permissions) & 0o777);
    try testing.expectEqual(expected, actual);
}

test "symlink staging preserves the leaf and never chmods its target" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.share.createDir(testing.io, "nested", .default_dir);
    try writeTestFile(tree.state, "victim", "unchanged");
    try tree.state.setFilePermissions(
        testing.io,
        "victim",
        .fromMode(0o640),
        .{ .follow_symlinks = false },
    );
    const final: FileInfo = .{
        .name = "nested/link",
        .type = .FILE_INFO_TYPE_SYMLINK,
        .no_permissions = true,
        .symlink_target = "victim",
    };

    try stageSpecial(testing.io, tree.state, final);
    try setStagedMode(testing.io, tree.state, final);
    try install(testing.io, tree.share, tree.state, final.name, false);

    var buffer: [32]u8 = undefined;
    const target_len = try tree.share.readLink(testing.io, final.name, &buffer);
    try testing.expectEqualStrings("victim", buffer[0..target_len]);
    try expectContents(tree.state, "victim", "unchanged");
    try expectMode(tree.state, "victim", 0o640);
    try expectAbsent(tree.state, incoming_name);
}

test "directory staging, publication, and chmod retain exact low modes" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.share.createDir(testing.io, "nested", .default_dir);
    var final: FileInfo = .{
        .name = "nested/dir",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o750,
    };

    try stageSpecial(testing.io, tree.state, final);
    try setStagedMode(testing.io, tree.state, final);
    try expectMode(tree.state, incoming_name, 0o750);
    try install(testing.io, tree.share, tree.state, final.name, false);
    try expectMode(tree.share, final.name, 0o750);

    final.permissions = 0o700;
    try changeDirMode(testing.io, tree.share, final);
    try expectMode(tree.share, final.name, 0o700);
}

test "clear removes empty directories and symlinks but never dirty trees" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.state.createDir(testing.io, incoming_name, .default_dir);
    try writeTestFile(tree.state, "incoming/ignored", "keep");
    try testing.expectError(error.DirNotEmpty, clear(testing.io, tree.state, incoming_name));
    try expectContents(tree.state, "incoming/ignored", "keep");

    try tree.state.deleteFile(testing.io, "incoming/ignored");
    try clear(testing.io, tree.state, incoming_name);
    try expectAbsent(tree.state, incoming_name);
    try writeTestFile(tree.state, "victim", "safe");
    try tree.state.symLink(testing.io, "victim", removed_name, .{
        .is_directory = false,
    });
    try clear(testing.io, tree.state, removed_name);
    try expectAbsent(tree.state, removed_name);
    try expectContents(tree.state, "victim", "safe");
}

test "remove refuses ignored children and publishes only an empty directory" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.share.createDir(testing.io, "nested", .default_dir);
    try tree.share.createDir(testing.io, "nested/dir", .default_dir);
    try writeTestFile(tree.share, "nested/dir/ignored", "keep");

    try testing.expectError(
        error.DirNotEmpty,
        remove(testing.io, tree.share, tree.state, "nested/dir"),
    );
    try expectContents(tree.share, "nested/dir/ignored", "keep");
    try expectAbsent(tree.state, removed_name);

    try tree.share.deleteFile(testing.io, "nested/dir/ignored");
    try remove(testing.io, tree.share, tree.state, "nested/dir");
    try expectAbsent(tree.share, "nested/dir");
    const stat = try tree.state.statFile(testing.io, removed_name, .{
        .follow_symlinks = false,
    });
    try testing.expectEqual(Io.File.Kind.directory, stat.kind);
    try clear(testing.io, tree.state, removed_name);
}

test "install and remove reject a parent symlink to outside" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.linkParentToOutside("linked");
    try writeTestFile(tree.state, incoming_name, "new");
    try testing.expectError(
        error.NotDir,
        install(testing.io, tree.share, tree.state, "linked/new", false),
    );
    try expectAbsent(tree.outside, "new");
    try expectContents(tree.state, incoming_name, "new");

    try writeTestFile(tree.outside, "existing", "safe");
    try testing.expectError(
        error.NotDir,
        remove(testing.io, tree.share, tree.state, "linked/existing"),
    );
    try expectContents(tree.outside, "existing", "safe");
    try expectAbsent(tree.state, removed_name);
}

test "preflight removal accepts 4096 tracked paths and rejects 4097" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    const file_count = max_files;
    const rows = try testing.allocator.alloc(FileInfo, file_count + 1);
    defer testing.allocator.free(rows);
    @memset(rows, .{});

    try preflightRemove(testing.io, tree.share, rows[0..file_count], rows[0..file_count]);
    try testing.expectError(
        error.TooManyFiles,
        preflightRemove(testing.io, tree.share, rows, &.{}),
    );
    try testing.expectError(
        error.TooManyFiles,
        preflightRemove(testing.io, tree.share, &.{}, rows),
    );
}

test "preflight removal accepts tracked deletions and checks nested directories" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.share.createDir(testing.io, "src", .default_dir);
    try tree.share.createDir(testing.io, "src/empty", .default_dir);
    try writeTestFile(tree.share, "src/file", "tracked");
    try tree.share.symLink(testing.io, "file", "src/link", .{ .is_directory = false });
    const local = [_]FileInfo{
        .{ .name = "src", .type = .FILE_INFO_TYPE_DIRECTORY, .permissions = 0o700 },
        .{ .name = "src/empty", .type = .FILE_INFO_TYPE_DIRECTORY, .permissions = 0o700 },
        .{ .name = "src/file" },
        .{
            .name = "src/link",
            .type = .FILE_INFO_TYPE_SYMLINK,
            .no_permissions = true,
            .symlink_target = "file",
        },
    };
    var final: [local.len]FileInfo = undefined;
    for (local, &final) |row, *tombstone| {
        tombstone.* = row;
        tombstone.deleted = true;
    }

    try preflightRemove(testing.io, tree.share, &local, &final);
    try expectContents(tree.share, "src/file", "tracked");
    var target_storage: [16]u8 = undefined;
    const target_len = try tree.share.readLink(testing.io, "src/link", &target_storage);
    try testing.expectEqualStrings("file", target_storage[0..target_len]);

    try writeTestFile(tree.share, "src/empty/ignored", "keep");
    try testing.expectError(
        error.DirNotEmpty,
        preflightRemove(testing.io, tree.share, &local, &final),
    );
    try expectContents(tree.share, "src/empty/ignored", "keep");
}

test "preflight removal rejects ignored and internal direct children" {
    const cases = [_]struct { path: []const u8 }{
        .{ .path = "src/ignored.o" },
        .{ .path = "src/.stignore" },
    };
    for (cases) |case| {
        var tree: TestTree = try .init();
        defer tree.deinit();
        try tree.share.createDir(testing.io, "src", .default_dir);
        try writeTestFile(tree.share, case.path, "keep");
        const local = [_]FileInfo{.{
            .name = "src",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .permissions = 0o700,
        }};
        const final = [_]FileInfo{.{
            .name = "src",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .deleted = true,
        }};

        try testing.expectError(
            error.DirNotEmpty,
            preflightRemove(testing.io, tree.share, &local, &final),
        );
        try expectContents(tree.share, case.path, "keep");
    }
}

test "preflight removal requires live local children with final tombstones" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.share.createDir(testing.io, "src", .default_dir);
    try writeTestFile(tree.share, "src/keep", "keep");
    var local = [_]FileInfo{
        .{ .name = "src", .type = .FILE_INFO_TYPE_DIRECTORY, .permissions = 0o700 },
        .{ .name = "src/keep" },
    };
    var final = [_]FileInfo{
        .{ .name = "src", .type = .FILE_INFO_TYPE_DIRECTORY, .deleted = true },
        .{ .name = "src/keep" },
    };
    try testing.expectError(
        error.DirNotEmpty,
        preflightRemove(testing.io, tree.share, &local, &final),
    );

    final[1].deleted = true;
    try preflightRemove(testing.io, tree.share, &local, &final);
    local[1].deleted = true;
    try testing.expectError(
        error.DirNotEmpty,
        preflightRemove(testing.io, tree.share, &local, &final),
    );
    try expectContents(tree.share, "src/keep", "keep");
}

test "preflight removal does not follow a directory symlink" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    try tree.linkParentToOutside("linked");
    try writeTestFile(tree.outside, "secret", "safe");
    const local = [_]FileInfo{.{
        .name = "linked",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o700,
    }};
    const final = [_]FileInfo{.{
        .name = "linked",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .deleted = true,
    }};

    try testing.expectError(
        error.NotDir,
        preflightRemove(testing.io, tree.share, &local, &final),
    );
    try expectContents(tree.outside, "secret", "safe");
}
