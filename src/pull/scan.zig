//! Bounded, no-follow filesystem observations for the two-way sync sandbox.
//!
//! A snapshot is a complete, name-sorted view of the regular files in one flat
//! share. The required marker and Syncthing's internal entries are never
//! advertised. All returned storage belongs to the caller's arena and remains
//! valid for the round; file contents are hashed in one reusable block buffer.

const std = @import("std");
const ArrayList = std.ArrayList;
const Sha256 = std.crypto.hash.sha2.Sha256;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const time = std.time;

const bep = @import("bep");
const BlockInfo = bep.messages.BlockInfo;
const FileInfo = bep.messages.FileInfo;
const testingx = @import("testingx");

const transfer = @import("transfer.zig");

const marker_name = ".stfolder";
const block_size: i32 = 128 * 1024;
const max_file_size: u64 = 8 * 1024 * 1024;
const max_tree_size: u64 = 32 * 1024 * 1024;
const max_files: u32 = 256;
const max_blocks: u32 = 64;

/// Return a complete live view, or fail without converting an error to absence.
pub fn snapshot(arena: Allocator, io: Io, dir: Io.Dir) ![]FileInfo {
    try requireMarker(io, dir);
    var files: ArrayList(FileInfo) = .empty;
    var iterator = dir.iterate();
    var total_size: u64 = 0;

    while (try iterator.next(io)) |entry| {
        if (isInternal(entry.name)) continue;
        try validateName(entry.name);
        if (files.items.len == max_files) return error.TooManyFiles;

        const observed = try observeFile(arena, io, dir, entry.name);
        // An iterated name that vanishes is an incomplete scan, not a deletion.
        const file = observed orelse return error.FileChanged;
        const file_size: u64 = @intCast(file.size);
        if (file_size > max_tree_size - total_size) return error.TreeTooLarge;
        total_size += file_size;
        try files.append(arena, file);
    }

    const result = try files.toOwnedSlice(arena);
    mem.sort(FileInfo, result, {}, fileNameLessThan);
    return result;
}

/// Observe one basename, returning null only when that basename is absent.
pub fn observe(arena: Allocator, io: Io, dir: Io.Dir, name: []const u8) !?FileInfo {
    try validateName(name);
    try requireMarker(io, dir);
    return observeFile(arena, io, dir, name);
}

/// Compare synchronizable content, not metadata or version history.
pub fn same(a: FileInfo, b: FileInfo) bool {
    if (a.deleted or b.deleted) return a.deleted == b.deleted;
    if (a.type != b.type) return false;
    if (a.type != .FILE_INFO_TYPE_FILE) return false;
    if (a.size != b.size) return false;
    return blocksEqual(a.blocks, b.blocks);
}

/// Validate an untrusted regular-file record without inspecting its version.
pub fn validate(file: FileInfo) !void {
    try validateName(file.name);
    if (file.type != .FILE_INFO_TYPE_FILE) return error.UnsupportedFile;
    if (file.invalid) return error.UnsupportedFile;
    if (file.encrypted.len != 0) return error.UnsupportedFile;
    if (file.encryption_trailer_size != 0) return error.UnsupportedFile;
    if (file.size < 0) return error.InvalidBlockMap;

    // Stock retains size, block size, and blocks_hash when deleting a file.
    // None describes content after deletion, but a retained block list would.
    if (file.deleted) {
        if (file.blocks.len != 0) return error.InvalidBlockMap;
        return;
    }
    try validateLive(file);
}

/// Accept only a printable ASCII basename that is not Syncthing-internal.
pub fn validateName(name: []const u8) !void {
    try transfer.validateName(name);
    if (isInternal(name)) return error.InvalidName;
}

/// Hash the concatenated block hashes exactly as stock protocol.BlocksHash.
pub fn blocksHash(blocks: []const BlockInfo) [Sha256.digest_length]u8 {
    var hasher: Sha256 = .init(.{});
    for (blocks) |block| hasher.update(block.hash);
    return hasher.finalResult();
}

fn observeFile(arena: Allocator, io: Io, dir: Io.Dir, name: []const u8) !?FileInfo {
    const path_stat = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    if (path_stat.kind != .file) return error.UnsupportedEntry;
    if (path_stat.size > max_file_size) return error.FileTooLarge;

    const file = dir.openFile(io, name, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    }) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    defer file.close(io);

    const stat = try file.stat(io);
    if (stat.kind != .file) return error.UnsupportedEntry;
    if (stat.size > max_file_size) return error.FileTooLarge;
    const observation = try makeObservation(arena, io, file, name, stat);
    return observation;
}

fn makeObservation(
    arena: Allocator,
    io: Io,
    file: Io.File,
    name: []const u8,
    stat: Io.File.Stat,
) !FileInfo {
    const blocks = try readBlocks(arena, io, file, stat.size);
    const digest = blocksHash(blocks);
    const owned_name = try arena.dupe(u8, name);
    const owned_digest = try arena.dupe(u8, &digest);

    const total_ns = stat.mtime.toNanoseconds();
    const seconds_ns = @divFloor(total_ns, time.ns_per_s);
    const modified_s = math.cast(i64, seconds_ns) orelse return error.InvalidTimestamp;
    const modified_ns: i32 = @intCast(total_ns - seconds_ns * time.ns_per_s);
    const mode = @backingInt(stat.permissions);
    const permissions: u32 = @intCast(mode & 0o777);

    return .{
        .name = owned_name,
        .type = .FILE_INFO_TYPE_FILE,
        .size = @intCast(stat.size),
        .permissions = permissions,
        .modified_s = modified_s,
        .modified_ns = modified_ns,
        .block_size = block_size,
        .blocks = blocks,
        .blocks_hash = owned_digest,
    };
}

fn readBlocks(arena: Allocator, io: Io, file: Io.File, size: u64) ![]BlockInfo {
    const count: u32 = if (size == 0)
        1
    else
        @intCast((size + @as(u64, block_size) - 1) / @as(u64, block_size));
    const blocks = try arena.alloc(BlockInfo, count);
    const hashes = try arena.alloc(u8, count * Sha256.digest_length);
    var buffer: [block_size]u8 = undefined;

    var index: u32 = 0;
    while (index < count) : (index += 1) {
        const offset: u64 = @as(u64, index) * @as(u64, block_size);
        const expected: u32 = @intCast(@min(@as(u64, block_size), size - offset));
        const read = try file.readPositionalAll(io, buffer[0..expected], offset);
        if (read != expected) return error.ShortRead;

        const hash_start: usize = @intCast(index * Sha256.digest_length);
        const hash: *[Sha256.digest_length]u8 = hashes[hash_start..][0..Sha256.digest_length];
        Sha256.hash(buffer[0..expected], hash, .{});
        blocks[index] = .{
            .offset = @intCast(offset),
            .size = @intCast(expected),
            .hash = hash,
        };
    }

    var extra: [1]u8 = undefined;
    if (try file.readPositional(io, &.{&extra}, size) != 0) return error.FileChanged;
    return blocks;
}

fn validateLive(file: FileInfo) !void {
    if (file.size > max_file_size) return error.FileTooLarge;
    if (file.block_size != block_size) return error.InvalidBlockMap;
    if (file.blocks.len > max_blocks) return error.TooManyBlocks;

    const expected_count: u32 = if (file.size == 0)
        1
    else
        @intCast(@divFloor(file.size + block_size - 1, block_size));
    if (file.blocks.len != expected_count) return error.InvalidBlockMap;
    for (file.blocks, 0..) |block, index| try validateBlock(file, block, index);

    if (file.size == 0) {
        var expected_empty_hash: [Sha256.digest_length]u8 = undefined;
        Sha256.hash("", &expected_empty_hash, .{});
        if (!mem.eql(u8, file.blocks[0].hash, &expected_empty_hash)) {
            return error.InvalidBlockMap;
        }
    }
    if (file.blocks_hash.len != 0) {
        const expected_hash = blocksHash(file.blocks);
        if (!mem.eql(u8, file.blocks_hash, &expected_hash)) return error.InvalidBlockMap;
    }
}

fn validateBlock(file: FileInfo, block: BlockInfo, index: usize) !void {
    const expected_offset: i64 = @intCast(index * @as(usize, block_size));
    if (block.offset != expected_offset) return error.InvalidBlockMap;
    if (block.hash.len != Sha256.digest_length) return error.InvalidBlockMap;

    const remaining = file.size - expected_offset;
    const expected_size: i32 = @intCast(@min(@as(i64, block_size), remaining));
    if (block.size != expected_size) return error.InvalidBlockMap;
}

fn requireMarker(io: Io, dir: Io.Dir) !void {
    const stat = dir.statFile(io, marker_name, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return error.MissingFolderMarker;
        return err;
    };
    if (stat.kind != .directory) return error.InvalidFolderMarker;
}

fn isInternal(name: []const u8) bool {
    if (mem.eql(u8, name, marker_name)) return true;
    if (mem.eql(u8, name, ".stignore")) return true;
    return mem.eql(u8, name, ".stversions");
}

fn blocksEqual(a: []const BlockInfo, b: []const BlockInfo) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| {
        if (left.offset != right.offset) return false;
        if (left.size != right.size) return false;
        if (!mem.eql(u8, left.hash, right.hash)) return false;
    }
    return true;
}

fn fileNameLessThan(_: void, a: FileInfo, b: FileInfo) bool {
    return mem.order(u8, a.name, b.name) == .lt;
}

const empty_hash = testingx.hex(
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
);
const abc_hash = testingx.hex(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
);
const zeros_hash = testingx.hex(
    "fa43239bcee7b97ca62f007cc68487560a39e19f74f3dde7486db3f98df8e471",
);
const empty_blocks = [_]BlockInfo{.{ .offset = 0, .size = 0, .hash = empty_hash }};
const abc_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
const multi_blocks = [_]BlockInfo{
    .{ .offset = 0, .size = block_size, .hash = zeros_hash },
    .{ .offset = block_size, .size = 3, .hash = abc_hash },
};
const empty_file: FileInfo = .{
    .name = "empty",
    .size = 0,
    .block_size = block_size,
    .blocks = &empty_blocks,
};
const abc_file: FileInfo = .{
    .name = "abc",
    .size = 3,
    .block_size = block_size,
    .blocks = &abc_blocks,
};
const multi_file: FileInfo = .{
    .name = "multi",
    .size = block_size + 3,
    .block_size = block_size,
    .blocks = &multi_blocks,
};

fn writeTestFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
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

fn makeMarker(dir: Io.Dir) !void {
    try dir.createDir(testing.io, marker_name, .default_dir);
}

test "blocksHash matches stock for empty, one-block, and multi-block maps" {
    try testing.expectEqualSlices(u8, empty_hash, &blocksHash(&.{}));
    try testing.expectEqualSlices(u8, testingx.hex(
        "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456",
    ), &blocksHash(&empty_blocks));
    try testing.expectEqualSlices(u8, testingx.hex(
        "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
    ), &blocksHash(&abc_blocks));
    try testing.expectEqualSlices(u8, testingx.hex(
        "5a52477a951e2467d155c0dd70fd79bf0797bdd0673ce0283925feaa4f43b7ea",
    ), &blocksHash(&multi_blocks));
}

test "validateName rejects traversal, non-ASCII, and stock internals" {
    try validateName("ordinary file.txt");
    const invalid = [_][]const u8{ "", "..", "../outside", "dir/file", "caf\u{00e9}" };
    for (invalid) |name| try testing.expectError(error.InvalidName, validateName(name));
    const reserved = [_][]const u8{ ".stfolder", ".stignore", ".stversions" };
    for (reserved) |name| try testing.expectError(error.InvalidName, validateName(name));
}

test "validate accepts canonical empty, short-tail, and omitted blocks hash" {
    try validate(empty_file);
    try validate(abc_file);
    try validate(multi_file);

    var with_hash = abc_file;
    with_hash.blocks_hash = &blocksHash(&abc_blocks);
    try validate(with_hash);
}

test "validate checks tombstones but ignores residual content metadata" {
    const tombstone: FileInfo = .{
        .name = "gone",
        .deleted = true,
        .size = 12345,
        .block_size = 999,
        .blocks_hash = abc_hash,
    };
    try validate(tombstone);

    var with_blocks = tombstone;
    with_blocks.blocks = &abc_blocks;
    try testing.expectError(error.InvalidBlockMap, validate(with_blocks));
    var negative = tombstone;
    negative.size = -1;
    try testing.expectError(error.InvalidBlockMap, validate(negative));
    var invalid = tombstone;
    invalid.invalid = true;
    try testing.expectError(error.UnsupportedFile, validate(invalid));
    var encrypted = tombstone;
    encrypted.encrypted = "encrypted";
    try testing.expectError(error.UnsupportedFile, validate(encrypted));
    var encrypted_trailer = tombstone;
    encrypted_trailer.encryption_trailer_size = 12;
    try testing.expectError(error.UnsupportedFile, validate(encrypted_trailer));
}

test "validate rejects malformed block maps" {
    const bad_hash = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = "short" }};
    const bad_offset = [_]BlockInfo{.{ .offset = 1, .size = 3, .hash = abc_hash }};
    const short_nonfinal = [_]BlockInfo{
        .{ .offset = 0, .size = block_size - 1, .hash = zeros_hash },
        .{ .offset = block_size, .size = 3, .hash = abc_hash },
    };
    const cases = [_]FileInfo{
        .{ .name = "bad", .size = -1, .block_size = block_size },
        .{ .name = "bad", .size = 3, .block_size = block_size },
        .{ .name = "bad", .size = 3, .block_size = 3, .blocks = &abc_blocks },
        .{ .name = "bad", .size = 3, .block_size = block_size, .blocks = &bad_hash },
        .{ .name = "bad", .size = 3, .block_size = block_size, .blocks = &bad_offset },
        .{
            .name = "bad",
            .size = block_size + 3,
            .block_size = block_size,
            .blocks = &short_nonfinal,
        },
        .{ .name = "bad", .size = 3, .block_size = block_size, .blocks = &multi_blocks },
    };
    for (cases) |file| try testing.expectError(error.InvalidBlockMap, validate(file));

    const bad_blocks_hash: FileInfo = .{
        .name = "bad",
        .size = 3,
        .block_size = block_size,
        .blocks = &abc_blocks,
        .blocks_hash = empty_hash,
    };
    try testing.expectError(error.InvalidBlockMap, validate(bad_blocks_hash));
}

test "validate rejects unsupported live records and oversized files" {
    var directory = empty_file;
    directory.type = .FILE_INFO_TYPE_DIRECTORY;
    try testing.expectError(error.UnsupportedFile, validate(directory));

    var encrypted = empty_file;
    encrypted.encrypted = "encrypted";
    try testing.expectError(error.UnsupportedFile, validate(encrypted));

    var oversized = empty_file;
    oversized.size = max_file_size + 1;
    try testing.expectError(error.FileTooLarge, validate(oversized));
}

test "same compares content while ignoring metadata and tombstone residue" {
    var other = abc_file;
    other.name = "different";
    other.permissions = 0o777;
    other.modified_s = 1234;
    other.modified_ns = 999;
    other.block_size = 256 * 1024;
    other.sequence = 99;
    other.version = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    try testing.expect(same(abc_file, other));

    const changed_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = empty_hash }};
    other.blocks = &changed_blocks;
    try testing.expect(!same(abc_file, other));

    const first_tombstone: FileInfo = .{ .name = "a", .deleted = true, .size = 3 };
    const second_tombstone: FileInfo = .{
        .name = "b",
        .deleted = true,
        .size = 999,
        .blocks_hash = abc_hash,
    };
    try testing.expect(same(first_tombstone, second_tombstone));
    try testing.expect(!same(first_tombstone, abc_file));
}

const MarkerCase = enum { missing, file, symlink };

fn expectMarkerRejected(case: MarkerCase) !void {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    switch (case) {
        .missing => {},
        .file => try writeTestFile(temporary.dir, marker_name, "not a directory"),
        .symlink => {
            try temporary.dir.createDir(testing.io, "target", .default_dir);
            try temporary.dir.symLink(testing.io, "target", marker_name, .{
                .is_directory = true,
            });
        },
    }

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const expected = if (case == .missing)
        error.MissingFolderMarker
    else
        error.InvalidFolderMarker;
    try testing.expectError(expected, snapshot(arena, testing.io, temporary.dir));
    try testing.expectError(expected, observe(arena, testing.io, temporary.dir, "file"));
}

test "snapshot and observe distinguish a missing marker" {
    try expectMarkerRejected(.missing);
}

test "snapshot and observe reject a regular-file marker" {
    try expectMarkerRejected(.file);
}

test "snapshot and observe do not follow a marker symlink" {
    try expectMarkerRejected(.symlink);
}

test "observe returns null only for an absent basename with a valid marker" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const observed = try observe(arena_state.allocator(), testing.io, temporary.dir, "absent");
    try testing.expect(observed == null);
}

fn missingIteratedStatFile(
    userdata: ?*anyopaque,
    dir: Io.Dir,
    name: []const u8,
    options: Io.Dir.StatFileOptions,
) Io.Dir.StatFileError!Io.File.Stat {
    if (mem.eql(u8, name, "vanished")) return error.FileNotFound;
    return testing.io.vtable.dirStatFile(userdata, dir, name, options);
}

test "snapshot fails closed when an iterated file disappears" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, "vanished", "still here");

    // Fault injection at the Io boundary models loss between readdir and stat.
    var vtable = testing.io.vtable.*;
    vtable.dirStatFile = missingIteratedStatFile;
    const disappearing_io: Io = .{
        .userdata = testing.io.userdata,
        .vtable = &vtable,
    };
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.FileChanged,
        snapshot(arena_state.allocator(), disappearing_io, temporary.dir),
    );
}

test "observe emits the stock empty-file block and metadata" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, "empty", "");

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const observed = try observe(arena_state.allocator(), testing.io, temporary.dir, "empty");
    const file = observed orelse return error.TestUnexpectedResult;
    try validate(file);
    try testing.expectEqualStrings("empty", file.name);
    try testing.expectEqual(@as(i64, 0), file.size);
    try testing.expectEqual(block_size, file.block_size);
    try testing.expectEqual(@as(usize, 1), file.blocks.len);
    try testing.expectEqual(@as(i32, 0), file.blocks[0].size);
    try testing.expectEqualSlices(u8, empty_hash, file.blocks[0].hash);
    try testing.expectEqualSlices(u8, &blocksHash(&empty_blocks), file.blocks_hash);
    try testing.expect(file.version == null);

    const stat = try temporary.dir.statFile(testing.io, "empty", .{
        .follow_symlinks = false,
    });
    const expected_ns = @as(i96, file.modified_s) * time.ns_per_s + file.modified_ns;
    try testing.expectEqual(stat.mtime.toNanoseconds(), expected_ns);
    const expected_permissions: u32 = @intCast(@backingInt(stat.permissions) & 0o777);
    try testing.expectEqual(expected_permissions, file.permissions);
}

test "observe hashes a full block and its short tail" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    const gpa = testing.allocator;
    const contents = try gpa.alloc(u8, block_size + 3);
    defer gpa.free(contents);
    @memset(contents, 0);
    @memcpy(contents[block_size..], "abc");
    try writeTestFile(temporary.dir, "multi", contents);

    var arena_state: ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const observed = try observe(arena_state.allocator(), testing.io, temporary.dir, "multi");
    const file = observed orelse return error.TestUnexpectedResult;
    try validate(file);
    try testing.expectEqual(@as(i64, block_size + 3), file.size);
    try testing.expectEqual(@as(usize, 2), file.blocks.len);
    try testing.expectEqual(@as(i32, block_size), file.blocks[0].size);
    try testing.expectEqual(@as(i64, block_size), file.blocks[1].offset);
    try testing.expectEqual(@as(i32, 3), file.blocks[1].size);
    try testing.expectEqualSlices(u8, zeros_hash, file.blocks[0].hash);
    try testing.expectEqualSlices(u8, abc_hash, file.blocks[1].hash);
    try testing.expectEqualSlices(u8, &blocksHash(&multi_blocks), file.blocks_hash);
}

test "snapshot sorts live files and never advertises internal entries" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, "z-last", "z");
    try writeTestFile(temporary.dir, "a-first", "a");
    try writeTestFile(temporary.dir, ".stignore", "ignored user data");
    try temporary.dir.createDir(testing.io, ".stversions", .default_dir);

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const files = try snapshot(arena_state.allocator(), testing.io, temporary.dir);
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqualStrings("a-first", files[0].name);
    try testing.expectEqualStrings("z-last", files[1].name);
    for (files) |file| try validate(file);
}

const UnsupportedCase = enum { directory, symlink };

fn expectUnsupportedEntry(case: UnsupportedCase) !void {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    switch (case) {
        .directory => try temporary.dir.createDir(testing.io, "unsupported", .default_dir),
        .symlink => {
            try writeTestFile(temporary.dir, "target", "unchanged");
            try temporary.dir.symLink(testing.io, "target", "unsupported", .{
                .is_directory = false,
            });
        },
    }

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expectError(error.UnsupportedEntry, snapshot(arena, testing.io, temporary.dir));
    try testing.expectError(
        error.UnsupportedEntry,
        observe(arena, testing.io, temporary.dir, "unsupported"),
    );
}

test "snapshot fails closed on a directory" {
    try expectUnsupportedEntry(.directory);
}

test "snapshot and observe do not follow file symlinks" {
    try expectUnsupportedEntry(.symlink);
}

test "observe rejects an oversized sparse file before hashing" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    const file = try temporary.dir.createFile(testing.io, "large", .{
        .read = false,
        .truncate = false,
        .exclusive = true,
        .lock = .none,
        .lock_nonblocking = false,
        .permissions = .default_file,
        .resolve_beneath = true,
    });
    try file.setLength(testing.io, max_file_size + 1);
    file.close(testing.io);

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.FileTooLarge,
        observe(arena_state.allocator(), testing.io, temporary.dir, "large"),
    );
}
