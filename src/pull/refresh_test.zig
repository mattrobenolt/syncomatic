//! Differential tests for scoped refresh against a full snapshot.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const FileInfo = bep.messages.FileInfo;
const testingx = @import("testingx");

const ignore = @import("ignore.zig");
const scan = @import("scan.zig");

const max_file_size: u64 = 8 * 1024 * 1024;
const max_tree_size: u64 = 32 * 1024 * 1024;
const Rows = []const FileInfo;
const Prefixes = []const []const u8;
fn makeTmpDir() !testing.TmpDir {
    var tmp = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    errdefer tmp.cleanup();
    try tmp.dir.createDir(testing.io, ".stfolder", .default_dir);
    return tmp;
}
fn writeFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    if (mem.findLast(u8, name, "/")) |slash| {
        try dir.createDirPath(testing.io, name[0..slash]);
    }
    try dir.writeFile(testing.io, .{ .sub_path = name, .data = data });
}
fn createSparse(dir: Io.Dir, name: []const u8, size: u64) !void {
    const file = try dir.createFile(testing.io, name, .{
        .read = false,
        .truncate = false,
        .exclusive = true,
        .lock = .none,
        .lock_nonblocking = false,
        .permissions = .default_file,
        .resolve_beneath = true,
    });
    defer file.close(testing.io);
    try file.setLength(testing.io, size);
}
fn snapshot(arena: Allocator, dir: Io.Dir) ![]FileInfo {
    return scan.snapshot(arena, testing.io, dir);
}
fn refresh(arena: Allocator, dir: Io.Dir, baseline: Rows, prefixes: Prefixes) ![]FileInfo {
    const rules: ignore.Rules = try .load(arena, testing.io, dir);
    return scan.refresh(arena, testing.io, dir, &rules, baseline, prefixes);
}
fn findRow(rows: []const FileInfo, name: []const u8) ?FileInfo {
    for (rows) |row| {
        if (mem.eql(u8, row.name, name)) return row;
    }
    return null;
}
fn expectSameRow(rows: []const FileInfo, name: []const u8, reference: []const FileInfo) !void {
    const row = findRow(rows, name) orelse return error.TestUnexpectedResult;
    const expected = findRow(reference, name) orelse return error.TestUnexpectedResult;
    try testing.expect(scan.same(row, expected));
}
fn expectSorted(rows: []const FileInfo) !void {
    if (rows.len == 0) return;
    for (rows[1..], rows[0 .. rows.len - 1]) |current, previous| {
        try testing.expect(mem.order(u8, previous.name, current.name) == .lt);
    }
}
fn expectSameView(actual: []const FileInfo, oracle: []const FileInfo) !void {
    try testing.expectEqual(oracle.len, actual.len);
    for (actual, oracle) |got, want| {
        try testing.expectEqualStrings(want.name, got.name);
        try testing.expect(scan.same(want, got));
    }
}
fn expectRefreshFailed(result: anytype, expected: ?anyerror) !void {
    if (result) |_| return error.TestExpectedError else |err| {
        const actual: anyerror = err;
        const want = expected orelse return;
        if (actual == error.FullScanRequired) return;
        if (actual == want) return;
        return actual;
    }
}
fn reverseWithTombstone(arena: Allocator, live: []const FileInfo) ![]FileInfo {
    const rows = try arena.alloc(FileInfo, live.len + 1);
    for (live, 0..) |row, index| {
        var saved = row;
        saved.sequence = @intCast(live.len - index);
        saved.modified_by = 1;
        rows[live.len - 1 - index] = saved;
    }
    var gone: FileInfo = .{ .name = "z-gone", .deleted = true };
    gone.sequence = @intCast(live.len + 1);
    gone.modified_by = 1;
    rows[live.len] = gone;
    return rows;
}
const mutated_paths = [_][]const u8{
    "a/b/deep", "a-/sibling", "root.dat", "a/skip.tmp",
};
const removed_paths = [_][]const u8{ "a", "a/b", "a-", "ab", "ignored", "root.dat" };
const rename_pairs = [_][2][]const u8{
    .{ "a/base", "a/moved" },     .{ "a/moved", "a/base" },
    .{ "a/b/deep", "a/b/moved" }, .{ "a/b/moved", "a/b/deep" },
};
const payloads = [_][]const u8{ "", "x", testingx.hex("00 ff"), testingx.hex("ab cd ef") };
fn mutateOnce(gen: *testingx.Gen, dir: Io.Dir) !void {
    switch (gen.intRangeAtMost(u8, 0, 4)) {
        0, 1, 4 => {
            const path = mutated_paths[gen.index(mutated_paths.len)];
            try writeFile(dir, path, payloads[gen.index(payloads.len)]);
        },
        2 => try dir.deleteTree(testing.io, removed_paths[gen.index(removed_paths.len)]),
        else => {
            const pair = rename_pairs[gen.index(rename_pairs.len)];
            dir.rename(pair[0], dir, pair[1], testing.io) catch |err| switch (err) {
                error.FileNotFound, error.NotDir => {},
                else => return err,
            };
        },
    }
}
const SeededOracle = struct {
    fn run(_: void, gen: *testingx.Gen) !void {
        var tmp = try makeTmpDir();
        defer tmp.cleanup();
        const dir = tmp.dir;
        const base = [_][2][]const u8{
            .{ ".stignore", "/ignored\n*.tmp\n" }, .{ "a/base", "old" },
            .{ "a/b/deep", "deep" },               .{ "a-/sibling", "sibling" },
            .{ "root.dat", "root" },               .{ "a/skip.tmp", "skip" },
        };
        for (base) |file| try writeFile(dir, file[0], file[1]);
        var baseline_arena: ArenaAllocator = .init(testing.allocator);
        defer baseline_arena.deinit();
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        const live = try snapshot(baseline_arena.allocator(), dir);
        const baseline = try reverseWithTombstone(baseline_arena.allocator(), live);
        while (gen.more()) try mutateOnce(gen, dir);
        const a = arena.allocator();
        const partial = try refresh(a, dir, baseline, &.{ "a", "a-", "ab", "root.dat" });
        const full = try snapshot(a, dir);
        try expectSorted(partial);
        try expectSameView(partial, full);
    }
};
test "seeded refresh matches full snapshot oracle" {
    try testingx.check({}, SeededOracle.run, .{ .runs = 32 });
}
test "refresh respects prefix boundaries and retains unhinted rows" {
    var tmp = try makeTmpDir();
    defer tmp.cleanup();
    const dir = tmp.dir;
    const initial_files = [_][2][]const u8{
        .{ ".stignore", "/ignored\n*.tmp\n" }, .{ "a/one", "old-one" },
        .{ "a/two", "old-two" },               .{ "a/b/deep", "old-deep" },
        .{ "a/skip.tmp", "skip" },             .{ "a-/three", "old-three" },
        .{ "ab/four", "old-four" },            .{ "root", "old-root" },
        .{ "ignored/secret", "secret" },
    };
    for (initial_files) |file| try writeFile(dir, file[0], file[1]);
    var baseline_arena: ArenaAllocator = .init(testing.allocator);
    defer baseline_arena.deinit();
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const initial = try snapshot(baseline_arena.allocator(), dir);
    const baseline = try reverseWithTombstone(baseline_arena.allocator(), initial);
    const edits = [_][2][]const u8{
        .{ "a/one", "new-one" },    .{ "a/b/deep", "new-deep" },
        .{ "a/b/new", "new-file" }, .{ "a-/three", "new-three" },
        .{ "ab/four", "new-four" }, .{ "root", "new-root" },
    };
    for (edits) |edit| try writeFile(dir, edit[0], edit[1]);
    try dir.deleteFile(testing.io, "a/two");
    const full = try snapshot(a, dir);
    const only_a = try refresh(a, dir, baseline, &.{"a"});
    try expectSorted(only_a);
    try testing.expectEqual(initial.len, only_a.len);
    try expectSameRow(only_a, "a/one", full);
    try expectSameRow(only_a, "a/b/deep", full);
    try expectSameRow(only_a, "a/b/new", full);
    try testing.expect(findRow(only_a, "a/two") == null);
    try testing.expect(findRow(only_a, "a/skip.tmp") == null);
    try expectSameRow(only_a, "a-/three", initial);
    try expectSameRow(only_a, "ab/four", initial);
    try expectSameRow(only_a, "root", initial);
    const only_nested = try refresh(a, dir, baseline, &.{"a/b"});
    try expectSorted(only_nested);
    try testing.expectEqual(initial.len + 1, only_nested.len);
    try expectSameRow(only_nested, "a/b/deep", full);
    try expectSameRow(only_nested, "a/b/new", full);
    try expectSameRow(only_nested, "a/one", initial);
    try expectSameRow(only_nested, "a/two", initial);
    try expectSameRow(only_nested, "a-/three", initial);
    const unchanged = try refresh(a, dir, baseline, &.{});
    try expectSameView(unchanged, initial);
    try testing.expect(findRow(full, "a/two") == null);
    try testing.expect(!scan.same(findRow(full, "a-/three").?, findRow(initial, "a-/three").?));
}
test "refresh propagates scan failures and rejects ambiguous scope" {
    var tmp = try makeTmpDir();
    defer tmp.cleanup();
    const dir = tmp.dir;
    try writeFile(dir, "E/file", "old");
    try writeFile(dir, "d/ok", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const baseline = try snapshot(a, dir);
    const bad_names = [_][]const u8{ "d/bad\\name", "d/.STFOLDER" };
    for (bad_names) |name| {
        try writeFile(dir, name, "bad");
        try testing.expectError(error.InvalidName, refresh(a, dir, baseline, &.{"d"}));
        try testing.expectError(error.InvalidName, snapshot(a, dir));
        try dir.deleteFile(testing.io, name);
    }
    try dir.symLink(testing.io, "../outside", "d/link", .{ .is_directory = false });
    try testing.expectError(error.InvalidTarget, refresh(a, dir, baseline, &.{"d"}));
    try testing.expectError(error.InvalidTarget, snapshot(a, dir));
    try dir.deleteFile(testing.io, "d/link");
    try writeFile(dir, "d/Foo", "old");
    try writeFile(dir, "d/foo", "new");
    try testing.expectError(error.CaseCollision, refresh(a, dir, baseline, &.{"d"}));
    try testing.expectError(error.CaseCollision, snapshot(a, dir));
    try dir.deleteTree(testing.io, "d/Foo");
    try dir.deleteTree(testing.io, "d/foo");
    try testing.expectError(error.FullScanRequired, refresh(a, dir, baseline, &.{"missing/child"}));
    try writeFile(dir, "e/file", "new");
    try expectRefreshFailed(refresh(a, dir, baseline, &.{"e"}), error.CaseCollision);
    try testing.expectError(error.CaseCollision, snapshot(a, dir));
}
test "refresh rejects aggregate size growth beyond the full tree budget" {
    var tmp = try makeTmpDir();
    defer tmp.cleanup();
    const dir = tmp.dir;
    var index: u64 = 0;
    while (index < max_tree_size / max_file_size) : (index += 1) {
        var name_buffer: [32]u8 = undefined;
        const name = try mem.print(&name_buffer, "saved{d}", .{index});
        try createSparse(dir, name, max_file_size);
    }
    try dir.createDir(testing.io, "d", .default_dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const baseline = try snapshot(a, dir);
    try writeFile(dir, "d/new", "x");
    try expectRefreshFailed(refresh(a, dir, baseline, &.{"d"}), error.TreeTooLarge);
    try testing.expectError(error.TreeTooLarge, snapshot(a, dir));
}

test "refresh rejects hardlinked files while snapshot keeps both updated" {
    var tmp = try makeTmpDir();
    defer tmp.cleanup();
    const dir = tmp.dir;
    try writeFile(dir, "direct", "old-direct");
    try dir.hardLink("direct", dir, "direct-link", testing.io, .{ .follow_symlinks = false });
    try writeFile(dir, "tree/file", "old-tree");
    try dir.hardLink("tree/file", dir, "tree/link", testing.io, .{ .follow_symlinks = false });
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const baseline = try snapshot(a, dir);
    try writeFile(dir, "direct", "new-direct");
    try writeFile(dir, "tree/link", "new-tree");
    try testing.expectError(error.FullScanRequired, refresh(a, dir, baseline, &.{"direct"}));
    try testing.expectError(error.FullScanRequired, refresh(a, dir, baseline, &.{"tree"}));
    const full = try snapshot(a, dir);
    const old_direct = findRow(baseline, "direct") orelse return error.TestUnexpectedResult;
    const new_direct = findRow(full, "direct") orelse return error.TestUnexpectedResult;
    const new_link = findRow(full, "direct-link") orelse return error.TestUnexpectedResult;
    try testing.expect(!scan.same(old_direct, new_direct));
    try testing.expect(scan.same(new_direct, new_link));
    const old_tree = findRow(baseline, "tree/file") orelse return error.TestUnexpectedResult;
    const new_tree = findRow(full, "tree/file") orelse return error.TestUnexpectedResult;
    const new_tree_link = findRow(full, "tree/link") orelse return error.TestUnexpectedResult;
    try testing.expect(!scan.same(old_tree, new_tree));
    try testing.expect(scan.same(new_tree, new_tree_link));
}
