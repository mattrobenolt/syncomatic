//! Pure comparison between an advertised live view and a complete local scan.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const BlockInfo = bep.messages.BlockInfo;
const testingx = @import("testingx");

const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const scan = @import("scan.zig");

/// Report whether the advertised live rows exactly match the observed scan.
///
/// Inputs may arrive in any order, and advertised tombstones count as absent.
/// Invalid rows return false so the caller takes the complete reconciliation
/// path. Duplicate names or views over the tracked-path limit are rejected
/// before the bounded maps are built, and names are borrowed, never copied.
pub fn unchanged(
    arena: Allocator,
    advertised: []const FileInfo,
    observed: []const FileInfo,
) !bool {
    if (advertised.len > max_files) return error.TooManyFiles;
    if (observed.len > max_files) return error.TooManyFiles;

    var rows: std.StringHashMap(u32) = .init(arena);
    defer rows.deinit();
    try rows.ensureTotalCapacity(@intCast(advertised.len));
    var live_count: u32 = 0;
    var invalid = false;
    for (advertised, 0..) |file, position| {
        const entry = try rows.getOrPut(file.name);
        if (entry.found_existing) return error.DuplicateName;
        entry.value_ptr.* = @intCast(position);
        invalid = invalid or file.invalid;
        if (!file.deleted) live_count += 1;
    }

    var seen: std.StringHashMap(void) = .init(arena);
    defer seen.deinit();
    try seen.ensureTotalCapacity(@intCast(observed.len));
    for (observed) |file| {
        const entry = try seen.getOrPut(file.name);
        if (entry.found_existing) return error.DuplicateName;
    }
    if (invalid) return false;
    var matched: u32 = 0;
    for (observed) |file| {
        if (file.invalid) return false;
        const position = rows.get(file.name) orelse return false;
        const previous = advertised[position];
        if (previous.deleted) return false;
        if (!scan.same(previous, file)) return false;
        matched += 1;
    }
    return matched == live_count;
}

const hash_first = testingx.hex("aa");
const hash_second = testingx.hex("bb");
const first_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = hash_first }};
const second_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = hash_second }};

const file_info: FileInfo = .{
    .name = "file",
    .size = 3,
    .permissions = 0o640,
    .blocks = &first_blocks,
};
const dir_info: FileInfo = .{
    .name = "dir",
    .type = .FILE_INFO_TYPE_DIRECTORY,
    .permissions = 0o750,
};
const link_info: FileInfo = .{
    .name = "link",
    .type = .FILE_INFO_TYPE_SYMLINK,
    .no_permissions = true,
    .symlink_target = "../file",
};
const tomb_info: FileInfo = .{
    .name = "gone",
    .deleted = true,
    .size = 5,
    .permissions = 0o777,
};

fn naiveSame(first: FileInfo, second: FileInfo) bool {
    if (first.type != second.type) return false;
    if (first.deleted != second.deleted) return false;
    if (first.invalid != second.invalid) return false;
    if (!first.no_permissions and !second.no_permissions) {
        if (first.permissions & 0o777 != second.permissions & 0o777) return false;
    }
    if (first.deleted) return true;
    return switch (first.type) {
        .FILE_INFO_TYPE_FILE => {
            if (first.size != second.size) return false;
            if (first.blocks.len != second.blocks.len) return false;
            for (first.blocks, second.blocks) |left, right| {
                if (left.offset != right.offset or left.size != right.size) return false;
                if (!mem.eql(u8, left.hash, right.hash)) return false;
            }
            return true;
        },
        .FILE_INFO_TYPE_DIRECTORY => true,
        .FILE_INFO_TYPE_SYMLINK => mem.eql(u8, first.symlink_target, second.symlink_target),
        else => false,
    };
}

fn naiveUnchanged(advertised: []const FileInfo, observed: []const FileInfo) bool {
    var advertised_live: u32 = 0;
    for (advertised) |row| {
        if (row.invalid) return false;
        if (row.deleted) continue;
        advertised_live += 1;
        for (observed) |candidate| {
            if (!mem.eql(u8, row.name, candidate.name)) continue;
            if (!naiveSame(row, candidate)) return false;
            break;
        } else return false;
    }
    var observed_live: u32 = 0;
    for (observed) |row| {
        if (row.invalid or row.deleted) return false;
        observed_live += 1;
        for (advertised) |candidate| {
            if (candidate.deleted) continue;
            if (mem.eql(u8, row.name, candidate.name)) break;
        } else return false;
    }
    return observed_live == advertised_live;
}

fn checkView(advertised: []const FileInfo, observed: []const FileInfo, expected: ?bool) !void {
    const oracle = naiveUnchanged(advertised, observed);
    if (expected) |want| try testing.expectEqual(want, oracle);
    try testing.expectEqual(oracle, try unchanged(testing.allocator, advertised, observed));
}

test "unchanged detects permission, type, symlink and content edits" {
    const live = [_]FileInfo{ file_info, dir_info, link_info };
    try checkView(&live, &live, true);
    var permission = file_info;
    permission.permissions = 0o600;
    try checkView(&live, &.{ permission, dir_info, link_info }, false);
    // Same size and modification time: only the exact block hashes differ.
    var edited = file_info;
    edited.blocks = &second_blocks;
    try checkView(&live, &.{ edited, dir_info, link_info }, false);
    var retimed = file_info;
    retimed.modified_s = 99;
    retimed.modified_ns = 77;
    try checkView(&live, &.{ retimed, dir_info, link_info }, true);
    var retargeted = link_info;
    retargeted.symlink_target = "../other";
    try checkView(&live, &.{ file_info, dir_info, retargeted }, false);
    var link_mode = link_info;
    link_mode.permissions = 0o777;
    try checkView(&live, &.{ file_info, dir_info, link_mode }, true);
    var directory_file = dir_info;
    directory_file.type = .FILE_INFO_TYPE_FILE;
    try checkView(&live, &.{ file_info, directory_file, link_info }, false);
    var directory_mode = dir_info;
    directory_mode.permissions = 0o700;
    try checkView(&live, &.{ file_info, directory_mode, link_info }, false);
}

test "unchanged treats tombstones as absent and detects recreation" {
    const live = [_]FileInfo{file_info};
    const tombstoned = [_]FileInfo{ file_info, tomb_info };
    try checkView(&tombstoned, &live, true);
    try checkView(&.{tomb_info}, &.{}, true);
    const recreated = [_]FileInfo{.{ .name = "gone", .size = 3, .blocks = &first_blocks }};
    try checkView(&.{tomb_info}, &recreated, false);
    try checkView(&live, &.{}, false);
}

test "unchanged ignores excluded paths and honors view order" {
    const kept = [_]FileInfo{ file_info, link_info };
    const reversed = [_]FileInfo{ link_info, file_info };
    try checkView(&kept, &reversed, true);
    // An ignored path stays out of both views, so only an extra observed row differs.
    try checkView(&kept, &.{ file_info, link_info, .{ .name = "ignored" } }, false);
}

test "unchanged rejects duplicate paths, oversized views and invalid rows" {
    const gpa = testing.allocator;
    const duplicate: FileInfo = .{ .name = "dup" };
    const duplicates = [_]FileInfo{ duplicate, duplicate };
    const single = [_]FileInfo{duplicate};
    try testing.expectError(error.DuplicateName, unchanged(gpa, &duplicates, &single));
    try testing.expectError(error.DuplicateName, unchanged(gpa, &single, &duplicates));
    try testing.expectError(error.DuplicateName, unchanged(gpa, &.{}, &duplicates));
    const invalid: FileInfo = .{ .name = "bad", .invalid = true };
    try testing.expectEqual(false, try unchanged(gpa, &.{invalid}, &.{}));
    try testing.expectEqual(false, try unchanged(gpa, &.{}, &.{invalid}));
    const many: [max_files + 1]FileInfo = @splat(.{});
    try testing.expectError(error.TooManyFiles, unchanged(gpa, &many, &.{}));
    try testing.expectError(error.TooManyFiles, unchanged(gpa, &.{}, &many));
}

test "unchanged matches an independent naive oracle on deterministic views" {
    const base = [_]FileInfo{
        file_info,
        dir_info,
        link_info,
        .{ .name = "empty", .blocks = &first_blocks },
        tomb_info,
    };
    var state: u64 = 0x9e3779b97f4a7c15;
    for (0..64) |_| {
        var advertised: [base.len]FileInfo = base;
        var observed_storage: [base.len]FileInfo = base;
        var observed_len: u32 = 4;
        state = state *% 6364136223846793005 +% 1442695040888963407;
        switch ((state >> 16) % 12) {
            0 => advertised[1].permissions ^= 0o040,
            1 => observed_storage[0].blocks = &second_blocks,
            2 => observed_storage[1].permissions = 0o700,
            3 => observed_storage[2].symlink_target = "../other",
            4 => observed_storage[1].type = .FILE_INFO_TYPE_FILE,
            5 => advertised[4].deleted = false,
            6 => {
                observed_len = 5;
                observed_storage[4] = .{ .name = "gone", .size = 3, .blocks = &first_blocks };
            },
            7 => advertised[0].invalid = true,
            8 => observed_storage[2].no_permissions = false,
            9 => observed_storage[0].modified_s += 1,
            10 => observed_storage[0].size += 1,
            else => observed_storage[1].no_permissions = true,
        }
        const left: u32 = @intCast((state >> 24) % 5);
        const right: u32 = @intCast((state >> 32) % 5);
        mem.swap(FileInfo, &advertised[left], &advertised[right]);
        const observed_left: u32 = @intCast((state >> 40) % observed_len);
        const observed_right: u32 = @intCast((state >> 48) % observed_len);
        mem.swap(FileInfo, &observed_storage[observed_left], &observed_storage[observed_right]);
        try checkView(&advertised, observed_storage[0..observed_len], null);
    }
}
