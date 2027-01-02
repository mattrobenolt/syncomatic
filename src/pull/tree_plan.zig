//! Pure topology preflight and deterministic application ordering for tree sync.
//!
//! The final rows are the complete simulated state, including tombstones and
//! generated conflict copies. Validating them before returning an order keeps
//! missing parents, case aliases, and live type replacements out of the durable
//! apply phase. No filesystem or version-vector decisions are made here.

const std = @import("std");
const ArrayList = std.ArrayList;
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const mem = std.mem;
const Allocator = mem.Allocator;
const StringHashMap = std.StringHashMap;
const testing = std.testing;

const bep = @import("bep");
const directory_type = bep.messages.FileInfoType.FILE_INFO_TYPE_DIRECTORY;
const testingx = @import("testingx");

const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const paths = @import("paths.zig");
const scan = @import("scan.zig");
const Workspace = @import("watch_memory.zig").Workspace;

const Phase = enum(u8) {
    remove,
    directory,
    leaf,
    unchanged,
};

const PlanEntry = struct {
    remote_index: usize,
    name: []const u8,
    depth: u8,
    phase: Phase,
};

/// Validate the complete final topology and return every remote index exactly
/// once, ordered for safe application.
///
/// Removals are deepest-first, directory creations and updates are
/// shallowest-first, and file or symlink changes follow. Rows needing only a
/// metadata update come last. Names break ties so permuting the remote input
/// does not change the sequence of filesystem operations.
pub fn order(
    arena: Allocator,
    local: []const FileInfo,
    remote: []const FileInfo,
    final: []const FileInfo,
) ![]const usize {
    try validateRowCounts(local, remote, final);

    // The caller keeps the result. An outer error mark releases it on failure,
    // while the inner phase reclaims every temporary after a successful order.
    var failure_scope = Workspace.scope(arena);
    errdefer if (failure_scope) |*scope| scope.deinit();
    const result = try arena.alloc(usize, remote.len);
    var scratch_scope = Workspace.scope(arena);
    defer if (scratch_scope) |*scope| scope.deinit();

    var local_index = try indexRows(arena, local);
    defer local_index.deinit();
    var remote_index = try indexRows(arena, remote);
    defer remote_index.deinit();
    var final_index = try indexRows(arena, final);
    defer final_index.deinit();

    try validateAliases(arena, local, remote, final);
    try validateFinalTopology(final, &final_index);
    try rejectTypeReplacements(local, final, &final_index);

    var entries: ArrayList(PlanEntry) = .empty;
    try entries.ensureTotalCapacity(arena, remote.len);
    for (remote, 0..) |remote_row, index| {
        const final_position = final_index.get(remote_row.name) orelse
            return error.MissingFinalRow;
        const final_row = final[final_position];
        const local_row = if (local_index.get(remote_row.name)) |position|
            local[position]
        else
            null;
        entries.appendAssumeCapacity(.{
            .remote_index = index,
            .name = final_row.name,
            .depth = pathDepth(final_row.name),
            .phase = classify(local_row, remote_row, final_row),
        });
    }

    mem.sort(PlanEntry, entries.items, {}, entryBefore);
    for (entries.items, result) |entry, *remote_position| {
        remote_position.* = entry.remote_index;
    }
    assert(result.len == remote.len);
    return result;
}

fn indexRows(arena: Allocator, rows: []const FileInfo) !StringHashMap(usize) {
    if (rows.len > max_files) return error.TooManyFiles;
    var index: StringHashMap(usize) = .init(arena);
    errdefer index.deinit();
    try index.ensureTotalCapacity(@intCast(rows.len));
    for (rows, 0..) |file, position| {
        try paths.validate(file.name);
        const entry = try index.getOrPut(file.name);
        if (entry.found_existing) return error.DuplicateName;
        entry.value_ptr.* = position;
    }
    return index;
}

/// Reject folded leaf and ancestor aliases across all three bounded inputs.
/// Exact names shared by local, remote, and final rows remain valid.
pub fn validateAliases(
    arena: Allocator,
    local: []const FileInfo,
    remote: []const FileInfo,
    final: []const FileInfo,
) !void {
    try validateRowCounts(local, remote, final);

    // The map and its folded keys share this phase, so rewind only after
    // deinit. Inputs and all earlier allocations survive both success and error.
    var scratch_scope = Workspace.scope(arena);
    defer if (scratch_scope) |*scope| scope.deinit();
    var aliases: StringHashMap([]const u8) = .init(arena);
    defer aliases.deinit();
    try aliases.ensureTotalCapacity(@intCast(local.len + remote.len + final.len));
    try addAliasRows(arena, &aliases, local);
    try addAliasRows(arena, &aliases, remote);
    try addAliasRows(arena, &aliases, final);
}

fn validateRowCounts(
    local: []const FileInfo,
    remote: []const FileInfo,
    final: []const FileInfo,
) !void {
    if (local.len > max_files) return error.TooManyFiles;
    if (remote.len > max_files) return error.TooManyFiles;
    if (final.len > max_files) return error.TooManyFiles;
}

fn addAliasRows(
    arena: Allocator,
    aliases: *StringHashMap([]const u8),
    rows: []const FileInfo,
) !void {
    for (rows) |file| try paths.addAlias(arena, aliases, file.name);
}

fn validateFinalTopology(final: []const FileInfo, index: *const StringHashMap(usize)) !void {
    for (final) |file| {
        var component_start: usize = 0;
        while (mem.findScalarPos(u8, file.name, component_start, '/')) |slash| {
            const parent_position = index.get(file.name[0..slash]) orelse {
                if (!file.deleted) return error.MissingParent;
                component_start = slash + 1;
                continue;
            };
            const parent = final[parent_position];
            if (!parent.deleted and parent.type != directory_type) {
                return error.NonDirectoryParent;
            }
            if (!file.deleted and parent.deleted) return error.DeletedParent;
            component_start = slash + 1;
        }
    }
}

fn rejectTypeReplacements(
    local: []const FileInfo,
    final: []const FileInfo,
    final_index: *const StringHashMap(usize),
) !void {
    for (local) |old| {
        if (old.deleted) continue;
        const position = final_index.get(old.name) orelse continue;
        const new = final[position];
        if (!new.deleted and old.type != new.type) return error.TypeReplacement;
    }
}

fn classify(local: ?FileInfo, remote: FileInfo, final: FileInfo) Phase {
    if (final.deleted) {
        if (local) |old| {
            if (!old.deleted) return .remove;
        }
        return .unchanged;
    }
    if (local) |old| {
        const old_unchanged = !old.deleted and scan.same(old, final);
        if (old_unchanged and scan.same(remote, final)) return .unchanged;
    }
    // A local winner can still publish the remote loser as a conflict copy.
    // The simulated winner, not the incoming remote kind, selects the phase.
    return if (final.type == directory_type) .directory else .leaf;
}

fn pathDepth(name: []const u8) u8 {
    const depth = 1 + mem.count(u8, name, "/");
    assert(depth <= 16);
    return @intCast(depth);
}

fn entryBefore(_: void, left: PlanEntry, right: PlanEntry) bool {
    const left_phase = @backingInt(left.phase);
    const right_phase = @backingInt(right.phase);
    if (left_phase != right_phase) return left_phase < right_phase;
    if (left.phase == .remove and left.depth != right.depth) {
        return left.depth > right.depth;
    }
    if (left.phase == .directory and left.depth != right.depth) {
        return left.depth < right.depth;
    }
    const name_order = mem.order(u8, left.name, right.name);
    if (name_order != .eq) return name_order == .lt;
    return left.remote_index < right.remote_index;
}

fn row(name: []const u8, kind: bep.messages.FileInfoType) FileInfo {
    return .{ .name = name, .type = kind };
}

fn deleted(name: []const u8, kind: bep.messages.FileInfoType) FileInfo {
    return .{ .name = name, .type = kind, .deleted = true };
}

fn expectOrderNames(
    remote: []const FileInfo,
    ordered: []const usize,
    expected: []const []const u8,
) !void {
    try testing.expectEqual(expected.len, ordered.len);
    for (expected, ordered) |name, remote_index| {
        try testing.expect(remote_index < remote.len);
        try testing.expectEqualStrings(name, remote[remote_index].name);
    }
}

fn hasComponentAliasOracle(left: []const u8, right: []const u8) bool {
    if (mem.eql(u8, left, right)) return false;
    var left_parts = mem.splitScalar(u8, left, '/');
    var right_parts = mem.splitScalar(u8, right, '/');
    while (left_parts.next()) |left_part| {
        const right_part = right_parts.next() orelse return false;
        if (mem.eql(u8, left_part, right_part)) continue;
        return paths.eqlFold(left_part, right_part);
    }
    return false;
}

const AliasPairCheck = struct {
    fn run(_: void, gen: *testingx.Gen) !void {
        const names = [_][]const u8{
            "alpha",
            "ALPHA",
            "dir",
            "dir/file",
            "Dir/other",
            "dir/file/child",
            "a/Foo",
            "a/foo",
            "b/foo",
            "Stra\u{00df}e",
            "STRASSE",
            "parent/\u{0390}",
        };
        const left = names[gen.index(names.len)];
        const right = names[gen.index(names.len)];
        const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
        const rows = [_]FileInfo{ row(left, file), row(right, file) };
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        if (hasComponentAliasOracle(left, right)) {
            try testing.expectError(
                error.CaseCollision,
                validateAliases(arena.allocator(), &.{}, &.{}, &rows),
            );
        } else {
            try validateAliases(arena.allocator(), &.{}, &.{}, &rows);
        }
    }
};

test "tree plan: folded prefix keys match the pairwise alias oracle" {
    try testingx.check({}, AliasPairCheck.run, .{ .runs = 500 });
}

test "tree plan: empty inputs return an empty permutation" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const result = try order(arena.allocator(), &.{}, &.{}, &.{});
    try testing.expectEqual(@as(usize, 0), result.len);
}

test "tree plan: Workspace alias validation rewinds success and failure exactly" {
    var workspace: Workspace = try .init(testing.allocator, 64 * 1024);
    defer workspace.deinit(testing.allocator);
    const arena = workspace.allocator();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const input_name = try arena.dupe(u8, "dir/file");
    const valid = [_]FileInfo{
        row("dir", directory_type),
        row(input_name, file),
    };
    const mark = workspace.fixed.end_index;

    try validateAliases(arena, &.{}, &valid, &.{});
    try testing.expectEqual(mark, workspace.fixed.end_index);
    try testing.expectEqualStrings("dir/file", input_name);
    const peak = workspace.peak;
    try testing.expect(peak > mark);
    @memset(workspace.fixed.buffer[mark..peak], 0xa5);
    const reused = try arena.alloc(u8, peak - mark);
    try testing.expect(reused.ptr == workspace.fixed.buffer.ptr + mark);
    try testing.expectEqualStrings("dir/file", input_name);

    workspace.rewind(mark);
    const invalid = [_]FileInfo{ row("Foo", file), row("foo", file) };
    try testing.expectError(
        error.CaseCollision,
        validateAliases(arena, &.{}, &invalid, &.{}),
    );
    try testing.expectEqual(mark, workspace.fixed.end_index);
    try testing.expectEqualStrings("dir/file", input_name);
}

test "tree plan: Workspace order retains only its result and rewinds failures" {
    var workspace: Workspace = try .init(testing.allocator, 64 * 1024);
    defer workspace.deinit(testing.allocator);
    const arena = workspace.allocator();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const input_dir = try arena.dupe(u8, "dir");
    const input_file = try arena.dupe(u8, "dir/file");
    const final = [_]FileInfo{
        row(input_dir, directory_type),
        row(input_file, file),
    };
    const remote = [_]FileInfo{ final[1], final[0] };
    const initial = workspace.fixed.end_index;

    const result = try order(arena, &.{}, &remote, &final);
    const result_start = @intFromPtr(result.ptr) - @intFromPtr(workspace.fixed.buffer.ptr);
    const result_end = result_start + result.len * @sizeOf(usize);
    try testing.expectEqual(result_end, workspace.fixed.end_index);
    try expectOrderNames(&remote, result, &.{ "dir", "dir/file" });
    const peak = workspace.peak;
    try testing.expect(peak > result_end);
    @memset(workspace.fixed.buffer[result_end..peak], 0xa5);
    try expectOrderNames(&remote, result, &.{ "dir", "dir/file" });
    try testing.expectEqualStrings("dir", input_dir);
    try testing.expectEqualStrings("dir/file", input_file);
    const reused = try arena.alloc(u8, peak - result_end);
    try testing.expect(reused.ptr == workspace.fixed.buffer.ptr + result_end);
    try expectOrderNames(&remote, result, &.{ "dir", "dir/file" });

    workspace.rewind(initial);
    const missing = [_]FileInfo{row("missing/child", file)};
    try testing.expectError(
        error.MissingParent,
        order(arena, &.{}, &missing, &missing),
    );
    try testing.expectEqual(initial, workspace.fixed.end_index);
    try testing.expectEqualStrings("dir", input_dir);
    try testing.expectEqualStrings("dir/file", input_file);
}

test "tree plan: changes use final kinds and deterministic remove directory leaf phases" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const directory = directory_type;
    const symlink = bep.messages.FileInfoType.FILE_INFO_TYPE_SYMLINK;
    const local = [_]FileInfo{
        row("old", directory),
        row("old/deep", directory),
        row("old/deep/file", file),
        row("z-unchanged", file),
    };
    const remote = [_]FileInfo{
        row("a/link", directory),
        row("z-unchanged", file),
        deleted("old", file),
        row("a/b", file),
        deleted("old/deep/file", directory),
        row("a", file),
        row("a/b/file", symlink),
        deleted("old/deep", file),
    };
    const final = [_]FileInfo{
        row("a", directory),
        row("a/b", directory),
        row("a/b/file", file),
        row("a/link", symlink),
        deleted("old", directory),
        deleted("old/deep", directory),
        deleted("old/deep/file", file),
        row("z-unchanged", file),
    };
    const result = try order(arena.allocator(), &local, &remote, &final);
    try expectOrderNames(&remote, result, &.{
        "old/deep/file",
        "old/deep",
        "old",
        "a",
        "a/b",
        "a/b/file",
        "a/link",
        "z-unchanged",
    });
}

const PermutationCheck = struct {
    fn run(_: void, gen: *testingx.Gen) !void {
        const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
        const directory = directory_type;
        const local = [_]FileInfo{
            row("gone/child", file),
            row("gone", directory),
            row("same", file),
        };
        const final = [_]FileInfo{
            row("new", directory),
            row("new/child", file),
            deleted("gone/child", file),
            deleted("gone", directory),
            row("same", file),
        };
        var remote = [_]FileInfo{
            row("same", file),
            deleted("gone", directory),
            row("new/child", file),
            deleted("gone/child", file),
            row("new", directory),
        };
        for (1..remote.len) |end| {
            const selected = gen.index(end + 1);
            mem.swap(FileInfo, &remote[end], &remote[selected]);
        }

        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        const result = try order(arena.allocator(), &local, &remote, &final);
        try expectOrderNames(&remote, result, &.{
            "gone/child",
            "gone",
            "new",
            "new/child",
            "same",
        });
    }
};

test "tree plan: remote permutations preserve the filesystem operation sequence" {
    try testingx.check({}, PermutationCheck.run, .{ .runs = 200 });
}

test "tree plan: a sixteen-component chain orders removal and creation by depth" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var names: [16][]const u8 = undefined;
    names[0] = "d00";
    for (1..names.len) |index| {
        names[index] = try allocator.print("{s}/d{d:0>2}", .{ names[index - 1], index });
    }
    var local: [16]FileInfo = undefined;
    var final: [16]FileInfo = undefined;
    var remote: [16]FileInfo = undefined;
    for (0..names.len) |index| {
        local[index] = row(names[index], directory_type);
        final[index] = deleted(names[index], directory_type);
    }
    for (0..names.len) |index| remote[index] = final[names.len - index - 1];

    const removals = try order(allocator, &local, &remote, &final);
    for (removals, 0..) |remote_index, index| {
        try testing.expectEqual(index, remote_index);
    }

    for (0..names.len) |index| final[index] = row(names[index], directory_type);
    for (0..names.len) |index| remote[index] = final[names.len - index - 1];
    const creations = try order(allocator, &.{}, &remote, &final);
    for (creations, 0..) |remote_index, index| {
        try testing.expectEqual(names.len - index - 1, remote_index);
    }
}

test "tree plan: parent tombstones are allowed when every descendant is tombstoned" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const local = [_]FileInfo{
        row("a", directory_type),
        row("a/b", directory_type),
        row("a/b/c", bep.messages.FileInfoType.FILE_INFO_TYPE_FILE),
    };
    const final = [_]FileInfo{
        deleted("a", directory_type),
        deleted("a/b", directory_type),
        deleted("a/b/c", bep.messages.FileInfoType.FILE_INFO_TYPE_FILE),
        deleted("missing/child", bep.messages.FileInfoType.FILE_INFO_TYPE_FILE),
    };
    const remote = [_]FileInfo{ final[2], final[0], final[1], final[3] };
    const result = try order(arena.allocator(), &local, &remote, &final);
    try expectOrderNames(&remote, result, &.{ "a/b/c", "a/b", "a", "missing/child" });
}

test "tree plan: live rows require explicit live directory parents" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const missing = [_]FileInfo{row("missing/child", file)};
    try testing.expectError(error.MissingParent, order(allocator, &.{}, &missing, &missing));
    // Final-only rows model generated conflict copies; they are not optional
    // topology input merely because no remote index points at them.
    try testing.expectError(error.MissingParent, order(allocator, &.{}, &.{}, &missing));

    const deleted_parent = [_]FileInfo{
        deleted("a", directory_type),
        row("a/child", file),
    };
    try testing.expectError(
        error.DeletedParent,
        order(allocator, &.{}, &deleted_parent, &deleted_parent),
    );
}

test "tree plan: file and symlink parents are rejected even below a tombstone" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const symlink = bep.messages.FileInfoType.FILE_INFO_TYPE_SYMLINK;
    const cases = [_]bep.messages.FileInfoType{ file, symlink };
    for (cases) |kind| {
        const final = [_]FileInfo{
            row("parent", kind),
            deleted("parent/child", file),
        };
        try testing.expectError(
            error.NonDirectoryParent,
            order(allocator, &.{}, &final, &final),
        );
    }
}

test "tree plan: live type replacements fail closed for every supported kind" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const kinds = [_]bep.messages.FileInfoType{
        .FILE_INFO_TYPE_FILE,
        .FILE_INFO_TYPE_DIRECTORY,
        .FILE_INFO_TYPE_SYMLINK,
    };
    for (kinds) |old_kind| {
        for (kinds) |new_kind| {
            if (old_kind == new_kind) continue;
            const local = [_]FileInfo{row("entry", old_kind)};
            const final = [_]FileInfo{row("entry", new_kind)};
            try testing.expectError(
                error.TypeReplacement,
                order(allocator, &local, &final, &final),
            );
        }
    }
}

test "tree plan: case aliases are rejected at leaves ancestors and across input sets" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const leaf_alias = [_]FileInfo{
        row("dir", directory_type),
        row("dir/Foo", file),
        row("dir/foo", file),
    };
    try testing.expectError(
        error.CaseCollision,
        order(allocator, &.{}, &leaf_alias, &leaf_alias),
    );

    const parent_alias = [_]FileInfo{
        row("Foo", directory_type),
        row("Foo/a", file),
        row("foo", directory_type),
        row("foo/b", file),
    };
    try testing.expectError(
        error.CaseCollision,
        order(allocator, &.{}, &parent_alias, &parent_alias),
    );

    const local = [_]FileInfo{row("Dir/file", file)};
    const final = [_]FileInfo{
        row("dir", directory_type),
        row("dir/file", file),
    };
    try testing.expectError(error.CaseCollision, order(allocator, &local, &final, &final));

    const ancestor_alias = [_]FileInfo{
        deleted("Foo", directory_type),
        row("foo", directory_type),
        row("foo/bar", file),
    };
    try testing.expectError(
        error.CaseCollision,
        order(allocator, &.{}, &ancestor_alias, &ancestor_alias),
    );
}

test "tree plan: Unicode case folding covers parent components" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const final = [_]FileInfo{
        row("Stra\u{00df}e", directory_type),
        row("Stra\u{00df}e/a", file),
        row("STRASSE", directory_type),
        row("STRASSE/b", file),
    };
    try testing.expectError(
        error.CaseCollision,
        order(arena.allocator(), &.{}, &final, &final),
    );
}

test "tree plan: equal folded components in unrelated subtrees are not aliases" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const final = [_]FileInfo{
        row("a", directory_type),
        row("b", directory_type),
        row("a/Foo", file),
        row("b/foo", file),
    };
    const result = try order(arena.allocator(), &final, &final, &final);
    try testing.expectEqual(@as(usize, final.len), result.len);
}

test "tree plan: duplicate names and missing final rows fail" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const duplicate = [_]FileInfo{ row("same", file), row("same", file) };
    try testing.expectError(error.DuplicateName, order(allocator, &.{}, &duplicate, &duplicate));

    const remote = [_]FileInfo{row("missing", file)};
    try testing.expectError(error.MissingFinalRow, order(allocator, &.{}, &remote, &.{}));
}

test "tree plan: the tracked path bound includes tombstones without large stack arrays" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const rows = try allocator.alloc(FileInfo, max_files + 1);
    for (rows, 0..) |*entry, index| {
        entry.* = deleted(try allocator.print("p{d}", .{index}), file);
    }

    const at_max = rows[0..max_files];
    const ordered = try order(allocator, &.{}, at_max, at_max);
    try testing.expectEqual(@as(usize, max_files), ordered.len);
    try testing.expectError(error.TooManyFiles, order(allocator, &.{}, &.{}, rows));
    try testing.expectError(error.TooManyFiles, validateAliases(allocator, &.{}, &.{}, rows));

    rows[max_files - 2].name = "Foo/child";
    rows[max_files - 1].name = "foo/other";
    try testing.expectError(
        error.CaseCollision,
        validateAliases(allocator, &.{}, &.{}, at_max),
    );
}

test "tree plan: a local winner with a remote conflict copy stays in the leaf phase" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    const unchanged = row("a-same", file);
    const original = row("z-original", file);
    var remote_original = original;
    remote_original.size = 1;
    var conflict_copy = remote_original;
    conflict_copy.name = "z-original.sync-conflict";
    const local = [_]FileInfo{ unchanged, original };
    const remote = [_]FileInfo{ unchanged, remote_original };
    const final = [_]FileInfo{ unchanged, original, conflict_copy };
    const result = try order(arena.allocator(), &local, &remote, &final);
    try expectOrderNames(&remote, result, &.{ "z-original", "a-same" });
}

test "tree plan: a mode-only file update is a leaf change before unchanged metadata" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const file = bep.messages.FileInfoType.FILE_INFO_TYPE_FILE;
    var changed = row("z-mode", file);
    changed.permissions = 0o600;
    var old_changed = changed;
    old_changed.permissions = 0o644;
    const unchanged = row("a-same", file);
    const local = [_]FileInfo{ unchanged, old_changed };
    const final = [_]FileInfo{ unchanged, changed };
    const remote = [_]FileInfo{ unchanged, changed };
    const result = try order(arena.allocator(), &local, &remote, &final);
    try expectOrderNames(&remote, result, &.{ "z-mode", "a-same" });
}
