//! Bounded, no-follow filesystem observations for the two-way sync sandbox.
//!
//! A snapshot is a complete, name-sorted view of regular files, directories,
//! and safe relative symlinks. The required marker and Syncthing's internal
//! entries are never advertised. All returned storage belongs to the caller's
//! arena and remains valid for the round; file contents use a fixed block buffer.

const std = @import("std");
const ArrayList = std.ArrayList;
const Sha256 = std.crypto.hash.sha2.Sha256;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const StringHashMap = std.StringHashMap;
const testing = std.testing;
const time = std.time;

const bep = @import("bep");
const BlockInfo = bep.messages.BlockInfo;
const FileInfoType = bep.messages.FileInfoType;
const testingx = @import("testingx");

const ignore = @import("ignore.zig");
const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const paths = @import("paths.zig");

const marker_name = ".stfolder";
const block_size: i32 = 128 * 1024;
const max_file_size: u64 = 8 * 1024 * 1024;
const max_tree_size: u64 = 32 * 1024 * 1024;
const max_blocks: u32 = 64;
const max_depth: u32 = 16;
const max_path_length = 1024;
const permissions_mask: u32 = 0o777;
const reserved_names = [_][]const u8{ marker_name, ".stignore", ".stversions" };
const temporary_prefixes = [_][]const u8{ ".syncthing.", "~syncthing~" };

const Frame = struct {
    dir: Io.Dir,
    iterator: Io.Dir.Iterator,
    prefix: []const u8,
    depth: u32,
    owned: bool,

    fn init(dir: Io.Dir, prefix: []const u8, depth: u32, owned: bool) Frame {
        return .{
            .dir = dir,
            .iterator = dir.iterate(),
            .prefix = prefix,
            .depth = depth,
            .owned = owned,
        };
    }
};

const Modified = struct {
    seconds: i64,
    nanoseconds: i32,
};

/// Load the share's ignore rules and return a complete live view.
pub fn snapshot(arena: Allocator, io: Io, dir: Io.Dir) ![]FileInfo {
    try requireMarker(io, dir);
    const rules: ignore.Rules = try .load(arena, io, dir);
    return scanTree(arena, io, dir, &rules);
}

/// Return a complete live view using rules already loaded by the caller.
pub fn snapshotFiltered(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    rules: *const ignore.Rules,
) ![]FileInfo {
    try requireMarker(io, dir);
    return scanTree(arena, io, dir, rules);
}

/// Return a sorted live view replacing only exact prefix paths and descendants.
///
/// Valid live baseline rows outside every prefix are borrowed unchanged. An
/// empty prefix list returns the live baseline rows. Invalid baseline rows,
/// missing or unsafe ancestors, overlapping prefixes, and missing live parents
/// return `error.FullScanRequired`; any error discards the whole pass.
pub fn refresh(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    rules: *const ignore.Rules,
    baseline: []const FileInfo,
    prefixes: []const []const u8,
) ![]FileInfo {
    try requireMarker(io, dir);
    var scanner: Scanner = try .init(arena, io, rules, true);
    defer scanner.deinit();
    var prefix_set: StringHashMap(void) = try buildPrefixSet(arena, prefixes);
    defer prefix_set.deinit();
    try loadBaseline(&scanner, baseline, &prefix_set);
    for (prefixes) |prefix| try refreshPrefix(&scanner, dir, prefix);
    try scanner.validateParents();
    const result = scanner.files.items;
    mem.sort(FileInfo, result, {}, fileNameLessThan);
    return result;
}

fn buildPrefixSet(
    arena: Allocator,
    prefixes: []const []const u8,
) !StringHashMap(void) {
    var prefix_set: StringHashMap(void) = .init(arena);
    errdefer prefix_set.deinit();
    try prefix_set.ensureTotalCapacity(@intCast(prefixes.len));
    for (prefixes) |prefix| {
        try validateName(prefix);
        const entry = try prefix_set.getOrPut(prefix);
        if (entry.found_existing) return error.FullScanRequired;
    }
    for (prefixes) |prefix| {
        var end = prefix.len;
        while (mem.findScalarLast(u8, prefix[0..end], '/')) |slash| {
            if (prefix_set.contains(prefix[0..slash])) return error.FullScanRequired;
            end = slash;
        }
    }
    return prefix_set;
}

fn loadBaseline(
    scanner: *Scanner,
    baseline: []const FileInfo,
    prefix_set: *const StringHashMap(void),
) !void {
    const arena = scanner.arena;
    var baseline_rows: StringHashMap(?FileInfoType) = .init(arena);
    defer baseline_rows.deinit();
    try baseline_rows.ensureTotalCapacity(@intCast(@min(
        baseline.len,
        @as(usize, max_files),
    )));
    for (baseline) |file| {
        validate(file) catch return error.FullScanRequired;
        if (scanner.rules.matches(file.name)) return error.FullScanRequired;
        const row_entry = try baseline_rows.getOrPut(file.name);
        if (row_entry.found_existing) return error.FullScanRequired;
        row_entry.value_ptr.* = if (file.deleted) null else file.type;
        if (!file.deleted and !coveredByPrefixes(file.name, prefix_set)) {
            scanner.appendLive(file) catch |err| switch (err) {
                error.OutOfMemory, error.TooManyFiles, error.TreeTooLarge => return err,
                else => return error.FullScanRequired,
            };
        } else {
            paths.addAlias(arena, &scanner.aliases, file.name) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.FullScanRequired,
            };
        }
    }
    for (baseline) |file| {
        if (file.deleted) continue;
        const slash = mem.findScalarLast(u8, file.name, '/') orelse continue;
        const parent = baseline_rows.get(file.name[0..slash]) orelse
            return error.FullScanRequired;
        const parent_type = parent orelse return error.FullScanRequired;
        if (parent_type != .FILE_INFO_TYPE_DIRECTORY) return error.FullScanRequired;
    }
}

fn refreshPrefix(scanner: *Scanner, dir: Io.Dir, prefix: []const u8) !void {
    if (scanner.rules.matches(prefix)) return;
    const parent = try prefixParent(scanner.io, dir, prefix);
    defer parent.close(scanner.io);
    const observed = (try observeEntry(
        scanner.arena,
        scanner.io,
        parent.dir,
        parent.leaf,
        prefix,
        true,
    )) orelse return;
    try scanner.appendLive(observed);
    if (observed.type != .FILE_INFO_TYPE_DIRECTORY) return;
    const child = parent.dir.openDir(scanner.io, parent.leaf, .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.FileChanged,
        else => return err,
    };
    const depth: u32 = @intCast(1 + mem.count(u8, prefix, "/"));
    scanner.frames[0] = .init(child, observed.name, depth, true);
    scanner.frame_count = 1;
    try scanner.runFrames();
}

/// Observe one relative path, returning null only when its leaf is absent.
pub fn observe(arena: Allocator, io: Io, dir: Io.Dir, name: []const u8) !?FileInfo {
    try validateName(name);
    try requireMarker(io, dir);
    const parent_handle = try paths.parent(io, dir, name);
    defer parent_handle.close(io);
    return observeEntry(arena, io, parent_handle.dir, parent_handle.leaf, name, false);
}

/// Observe one regular file for a scoped pass without following any symlink.
/// Nonregular and absent leaves return null; ambiguous ancestors and hardlinks
/// require a full scan so a hinted refresh cannot miss aliased changes.
pub fn observeScopedFile(arena: Allocator, io: Io, dir: Io.Dir, name: []const u8) !?FileInfo {
    try validateName(name);
    try requireMarker(io, dir);
    const parent = try prefixParent(io, dir, name);
    defer parent.close(io);
    const stat = parent.dir.statFile(io, parent.leaf, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    if (stat.kind != .file) return null;
    const observed = (try observeEntry(
        arena,
        io,
        parent.dir,
        parent.leaf,
        name,
        true,
    )) orelse return null;
    if (observed.type != .FILE_INFO_TYPE_FILE) return null;
    return observed;
}

/// Compare type, content, and tracked permissions, ignoring times and versions.
pub fn same(a: FileInfo, b: FileInfo) bool {
    if (a.type != b.type) return false;
    if (a.deleted != b.deleted) return false;
    if (a.invalid != b.invalid) return false;
    if (!a.no_permissions and !b.no_permissions) {
        if (a.permissions & permissions_mask != b.permissions & permissions_mask) {
            return false;
        }
    }
    if (a.deleted) return true;

    return switch (a.type) {
        .FILE_INFO_TYPE_FILE => a.size == b.size and blocksEqual(a.blocks, b.blocks),
        .FILE_INFO_TYPE_DIRECTORY => true,
        .FILE_INFO_TYPE_SYMLINK => mem.eql(u8, a.symlink_target, b.symlink_target),
        else => false,
    };
}

/// Validate an untrusted record without inspecting its version.
pub fn validate(file: FileInfo) !void {
    try validateName(file.name);
    switch (file.type) {
        .FILE_INFO_TYPE_FILE,
        .FILE_INFO_TYPE_DIRECTORY,
        .FILE_INFO_TYPE_SYMLINK,
        => {},
        else => return error.UnsupportedFile,
    }
    if (file.invalid) return error.UnsupportedFile;
    if (file.encrypted.len != 0) return error.UnsupportedFile;
    if (file.encryption_trailer_size != 0) return error.UnsupportedFile;
    if (file.size < 0) return error.InvalidBlockMap;
    if (file.permissions & ~permissions_mask != 0) return error.UnsafePermissions;

    // Stock clears blocks, their hash, and size when deleting. Other residue,
    // including a symlink target, can remain but never describes live content.
    if (file.deleted) {
        if (file.size != 0) return error.InvalidBlockMap;
        if (file.blocks.len != 0) return error.InvalidBlockMap;
        if (file.blocks_hash.len != 0) return error.InvalidBlockMap;
        return;
    }
    switch (file.type) {
        .FILE_INFO_TYPE_FILE => try validateLiveFile(file),
        .FILE_INFO_TYPE_DIRECTORY => try validateLiveDirectory(file),
        .FILE_INFO_TYPE_SYMLINK => try validateLiveSymlink(file),
        else => unreachable,
    }
}

/// Validate a canonical, bounded, non-internal relative path.
pub fn validateName(name: []const u8) !void {
    try paths.validate(name);
    return validateReservedAliases(name);
}

/// Hash the concatenated block hashes exactly as stock protocol.BlocksHash.
pub fn blocksHash(blocks: []const BlockInfo) [Sha256.digest_length]u8 {
    var hasher: Sha256 = .init(.{});
    for (blocks) |block| hasher.update(block.hash);
    return hasher.finalResult();
}

const Scanner = struct {
    arena: Allocator,
    io: Io,
    rules: *const ignore.Rules,
    files: ArrayList(FileInfo),
    live_index: StringHashMap(usize),
    aliases: StringHashMap([]const u8),
    total_size: u64,
    name_buffer: [max_path_length]u8,
    frames: [max_depth + 1]Frame,
    frame_count: u32,
    scoped: bool,

    fn init(
        arena: Allocator,
        io: Io,
        rules: *const ignore.Rules,
        scoped: bool,
    ) !Scanner {
        var live_index: StringHashMap(usize) = .init(arena);
        errdefer live_index.deinit();
        if (scoped) try live_index.ensureTotalCapacity(max_files);
        var aliases: StringHashMap([]const u8) = .init(arena);
        errdefer aliases.deinit();
        try aliases.ensureTotalCapacity(max_files);
        var files: ArrayList(FileInfo) = .empty;
        try files.ensureTotalCapacityPrecise(arena, max_files);
        return .{
            .arena = arena,
            .io = io,
            .rules = rules,
            .files = files,
            .live_index = live_index,
            .aliases = aliases,
            .total_size = 0,
            .name_buffer = undefined,
            .frames = undefined,
            .frame_count = 0,
            .scoped = scoped,
        };
    }

    fn deinit(self: *Scanner) void {
        self.live_index.deinit();
        self.aliases.deinit();
        self.* = undefined;
    }

    fn appendLive(self: *Scanner, file: FileInfo) !void {
        if (self.files.items.len == max_files) return error.TooManyFiles;
        try paths.addAlias(self.arena, &self.aliases, file.name);
        if (self.scoped) {
            const entry = try self.live_index.getOrPut(file.name);
            if (entry.found_existing) return error.FullScanRequired;
            entry.value_ptr.* = self.files.items.len;
        }
        if (file.type == .FILE_INFO_TYPE_FILE) {
            const size: u64 = @intCast(file.size);
            if (size > max_tree_size - self.total_size) return error.TreeTooLarge;
            self.total_size += size;
        }
        self.files.appendAssumeCapacity(file);
    }

    fn validateParents(self: *const Scanner) !void {
        for (self.files.items) |file| {
            const slash = mem.findScalarLast(u8, file.name, '/') orelse continue;
            const position = self.live_index.get(file.name[0..slash]) orelse
                return error.FullScanRequired;
            if (self.files.items[position].type != .FILE_INFO_TYPE_DIRECTORY) {
                return error.FullScanRequired;
            }
        }
    }

    fn runFrames(self: *Scanner) !void {
        defer self.closeFrames();
        while (self.frame_count > 0) {
            const frame_index = self.frame_count - 1;
            const next = try self.frames[frame_index].iterator.next(self.io);
            if (next == null) {
                const frame = &self.frames[frame_index];
                if (frame.owned) frame.dir.close(self.io);
                self.frame_count -= 1;
                continue;
            }
            const entry = next.?;
            const name = try joinName(
                &self.name_buffer,
                self.frames[frame_index].prefix,
                entry.name,
            );
            if (isInternalPath(name)) continue;
            try validateName(name);
            if (self.rules.matches(name)) continue;
            if (self.files.items.len == max_files) return error.TooManyFiles;
            // An iterated name that vanishes is an incomplete scan, not a deletion.
            const file = (try observeEntry(
                self.arena,
                self.io,
                self.frames[frame_index].dir,
                entry.name,
                name,
                self.scoped,
            )) orelse return error.FileChanged;
            try self.appendLive(file);
            if (file.type == .FILE_INFO_TYPE_DIRECTORY) {
                try pushDirectory(
                    self.io,
                    &self.frames,
                    &self.frame_count,
                    frame_index,
                    entry.name,
                    file.name,
                );
            }
        }
    }

    fn closeFrames(self: *Scanner) void {
        var index: u32 = 0;
        while (index < self.frame_count) : (index += 1) {
            if (self.frames[index].owned) self.frames[index].dir.close(self.io);
        }
        self.frame_count = 0;
    }
};

fn scanTree(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    rules: *const ignore.Rules,
) ![]FileInfo {
    var scanner: Scanner = try .init(arena, io, rules, false);
    defer scanner.deinit();
    scanner.frames[0] = .init(dir, "", 0, false);
    scanner.frame_count = 1;
    try scanner.runFrames();
    const result = scanner.files.items;
    mem.sort(FileInfo, result, {}, fileNameLessThan);
    return result;
}

fn prefixParent(io: Io, root: Io.Dir, prefix: []const u8) !paths.Parent {
    return paths.parent(io, root, prefix) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.FullScanRequired,
        else => return err,
    };
}

fn coveredByPrefixes(name: []const u8, prefixes: *const StringHashMap(void)) bool {
    if (prefixes.count() == 0) return false;
    if (prefixes.contains(name)) return true;
    var end = name.len;
    while (mem.findScalarLast(u8, name[0..end], '/')) |slash| {
        if (prefixes.contains(name[0..slash])) return true;
        end = slash;
    }
    return false;
}

fn pushDirectory(
    io: Io,
    frames: *[max_depth + 1]Frame,
    frame_count: *u32,
    parent_index: u32,
    leaf: []const u8,
    name: []const u8,
) !void {
    const depth = frames[parent_index].depth + 1;
    if (depth > max_depth) return error.InvalidName;
    const child = frames[parent_index].dir.openDir(io, leaf, .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    }) catch |err| {
        if (err == error.FileNotFound) return error.FileChanged;
        return err;
    };
    frames[frame_count.*] = .init(child, name, depth, true);
    frame_count.* += 1;
}

fn joinName(
    buffer: *[max_path_length]u8,
    prefix: []const u8,
    leaf: []const u8,
) ![]const u8 {
    if (prefix.len > max_path_length) return error.InvalidName;
    const separator: usize = if (prefix.len == 0) 0 else 1;
    if (prefix.len == max_path_length and separator == 1) return error.InvalidName;
    const leaf_start = prefix.len + separator;
    if (leaf.len > max_path_length - leaf_start) return error.InvalidName;
    @memcpy(buffer[0..prefix.len], prefix);
    if (separator == 1) buffer[prefix.len] = '/';
    @memcpy(buffer[leaf_start..][0..leaf.len], leaf);
    return buffer[0 .. leaf_start + leaf.len];
}

fn isInternalPath(name: []const u8) bool {
    var components = mem.splitScalar(u8, name, '/');
    while (components.next()) |component| {
        if (isExactInternalComponent(component)) return true;
    }
    return false;
}

fn isExactInternalComponent(component: []const u8) bool {
    for (reserved_names) |reserved| {
        if (mem.eql(u8, component, reserved)) return true;
    }
    for (temporary_prefixes) |prefix| {
        if (mem.startsWith(u8, component, prefix)) return true;
    }
    return false;
}

fn validateReservedAliases(name: []const u8) !void {
    var components = mem.splitScalar(u8, name, '/');
    while (components.next()) |component| {
        for (reserved_names) |reserved| {
            if (mem.eql(u8, component, reserved)) continue;
            if (paths.eqlFold(component, reserved)) return error.CaseCollision;
        }
        if (paths.isInternal(component) and !isExactInternalComponent(component)) {
            return error.CaseCollision;
        }
    }
}

fn observeEntry(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    leaf: []const u8,
    name: []const u8,
    scoped: bool,
) !?FileInfo {
    const stat = dir.statFile(io, leaf, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    const observed: FileInfo = switch (stat.kind) {
        .file => (try observeRegular(
            arena,
            io,
            dir,
            leaf,
            name,
            stat,
            scoped,
        )) orelse return null,
        .directory => try makeDirectoryObservation(arena, name, stat),
        .sym_link => try makeSymlinkObservation(arena, io, dir, leaf, name),
        else => return error.UnsupportedEntry,
    };
    try validate(observed);
    return observed;
}

fn observeRegular(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    leaf: []const u8,
    name: []const u8,
    path_stat: Io.File.Stat,
    scoped: bool,
) !?FileInfo {
    if (path_stat.size > max_file_size) return error.FileTooLarge;
    const file = dir.openFile(io, leaf, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    }) catch |err| {
        if (err == error.FileNotFound) {
            if (scoped) return error.FileChanged;
            return null;
        }
        return err;
    };
    defer file.close(io);

    const stat = try file.stat(io);
    if (stat.kind != .file) return error.UnsupportedEntry;
    if (scoped and stat.nlink > 1) return error.FullScanRequired;
    if (stat.size > max_file_size) return error.FileTooLarge;
    const observation = try makeFileObservation(arena, io, file, name, stat);
    return observation;
}

fn makeFileObservation(
    arena: Allocator,
    io: Io,
    file: Io.File,
    name: []const u8,
    stat: Io.File.Stat,
) !FileInfo {
    const blocks = try readBlocks(arena, io, file, stat.size);
    const digest = blocksHash(blocks);
    const modified = try modifiedTime(stat);
    return .{
        .name = try arena.dupe(u8, name),
        .type = .FILE_INFO_TYPE_FILE,
        .size = @intCast(stat.size),
        .permissions = permissionBits(stat),
        .modified_s = modified.seconds,
        .modified_ns = modified.nanoseconds,
        .block_size = block_size,
        .blocks = blocks,
        .blocks_hash = try arena.dupe(u8, &digest),
    };
}

fn makeDirectoryObservation(
    arena: Allocator,
    name: []const u8,
    stat: Io.File.Stat,
) !FileInfo {
    const modified = try modifiedTime(stat);
    return .{
        .name = try arena.dupe(u8, name),
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = permissionBits(stat),
        .modified_s = modified.seconds,
        .modified_ns = modified.nanoseconds,
    };
}

fn makeSymlinkObservation(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    leaf: []const u8,
    name: []const u8,
) !FileInfo {
    // Linux and macOS both bound link targets below this fixed storage size.
    var target_storage: [4096]u8 = undefined;
    const target_len = try dir.readLink(io, leaf, &target_storage);
    const target = target_storage[0..target_len];
    try paths.validateTarget(target);
    return .{
        .name = try arena.dupe(u8, name),
        .type = .FILE_INFO_TYPE_SYMLINK,
        .no_permissions = true,
        .symlink_target = try arena.dupe(u8, target),
    };
}

fn modifiedTime(stat: Io.File.Stat) !Modified {
    const total_ns = stat.mtime.toNanoseconds();
    const seconds_ns = @divFloor(total_ns, time.ns_per_s);
    const seconds = math.cast(i64, seconds_ns) orelse return error.InvalidTimestamp;
    const nanoseconds: i32 = @intCast(total_ns - seconds_ns * time.ns_per_s);
    return .{ .seconds = seconds, .nanoseconds = nanoseconds };
}

fn permissionBits(stat: Io.File.Stat) u32 {
    const mode = @backingInt(stat.permissions);
    return @intCast(mode & permissions_mask);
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

fn validateLiveFile(file: FileInfo) !void {
    if (file.symlink_target.len != 0) return error.UnsupportedFile;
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

fn validateLiveDirectory(file: FileInfo) !void {
    try requireNoContent(file);
    if (file.symlink_target.len != 0) return error.UnsupportedFile;
    if (file.permissions & 0o700 != 0o700) return error.UnsafePermissions;
}

fn validateLiveSymlink(file: FileInfo) !void {
    try requireNoContent(file);
    if (!file.no_permissions) return error.UnsupportedFile;
    if (file.permissions != 0) return error.UnsafePermissions;
    if (file.modified_s != 0) return error.UnsupportedFile;
    if (file.modified_ns != 0) return error.UnsupportedFile;
    try paths.validateTarget(file.symlink_target);
}

fn requireNoContent(file: FileInfo) !void {
    if (file.size != 0) return error.InvalidBlockMap;
    if (file.block_size != 0) return error.InvalidBlockMap;
    if (file.blocks.len != 0) return error.InvalidBlockMap;
    if (file.blocks_hash.len != 0) return error.InvalidBlockMap;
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

test "validateName accepts nested NFC and rejects unsafe or reserved paths" {
    try validateName("ordinary file.txt");
    try validateName("nested/caf\u{00e9}.txt");
    const invalid = [_][]const u8{
        "",
        "..",
        "../outside",
        "/absolute",
        "nested/..",
        "cafe\u{0301}",
        "back\\slash",
    };
    for (invalid) |name| try testing.expectError(error.InvalidName, validateName(name));
    const reserved = [_][]const u8{
        ".stfolder",
        ".stignore",
        ".stversions",
        ".syncthing.unfinished",
        "~syncthing~unfinished",
    };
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

test "validate checks tombstone content and tolerates inert residual metadata" {
    const tombstone: FileInfo = .{
        .name = "gone",
        .type = .FILE_INFO_TYPE_SYMLINK,
        .deleted = true,
        .block_size = 999,
        .symlink_target = "../residual-is-never-resolved",
    };
    try validate(tombstone);

    var with_blocks = tombstone;
    with_blocks.blocks = &abc_blocks;
    try testing.expectError(error.InvalidBlockMap, validate(with_blocks));
    var with_size = tombstone;
    with_size.size = 12345;
    try testing.expectError(error.InvalidBlockMap, validate(with_size));
    var with_hash = tombstone;
    with_hash.blocks_hash = abc_hash;
    try testing.expectError(error.InvalidBlockMap, validate(with_hash));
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

test "validate accepts stock directory and symlink metadata" {
    const directory: FileInfo = .{
        .name = "nested",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o750,
        .modified_s = 123,
        .modified_ns = 456,
    };
    try validate(directory);
    const link: FileInfo = .{
        .name = "nested/link",
        .type = .FILE_INFO_TYPE_SYMLINK,
        .no_permissions = true,
        .symlink_target = "target",
    };
    try validate(link);
}

test "validate rejects unsafe modes and malformed directory or link records" {
    var directory: FileInfo = .{
        .name = "nested",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o755,
    };
    directory.permissions = 0o4755;
    try testing.expectError(error.UnsafePermissions, validate(directory));
    directory.permissions = 0o055;
    try testing.expectError(error.UnsafePermissions, validate(directory));
    directory.permissions = 0o700;
    directory.blocks = &empty_blocks;
    try testing.expectError(error.InvalidBlockMap, validate(directory));

    var link: FileInfo = .{
        .name = "link",
        .type = .FILE_INFO_TYPE_SYMLINK,
        .no_permissions = true,
        .symlink_target = "target",
    };
    link.modified_s = 1;
    try testing.expectError(error.UnsupportedFile, validate(link));
    link.modified_s = 0;
    link.symlink_target = "../outside";
    try testing.expectError(error.InvalidTarget, validate(link));
}

test "validate rejects unsupported live records and oversized files" {
    var encrypted = empty_file;
    encrypted.encrypted = "encrypted";
    try testing.expectError(error.UnsupportedFile, validate(encrypted));

    var deprecated = empty_file;
    deprecated.type = .FILE_INFO_TYPE_SYMLINK_FILE;
    try testing.expectError(error.UnsupportedFile, validate(deprecated));

    var oversized = empty_file;
    oversized.size = max_file_size + 1;
    try testing.expectError(error.FileTooLarge, validate(oversized));
}

test "same compares content and tracked modes while ignoring other metadata" {
    var other = abc_file;
    other.name = "different";
    other.permissions = 0o777;
    other.modified_s = 1234;
    other.modified_ns = 999;
    other.block_size = 256 * 1024;
    other.sequence = 99;
    other.version = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    try testing.expect(!same(abc_file, other));
    other.no_permissions = true;
    try testing.expect(same(abc_file, other));

    const changed_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = empty_hash }};
    other.blocks = &changed_blocks;
    try testing.expect(!same(abc_file, other));

    const first_tombstone: FileInfo = .{ .name = "a", .deleted = true };
    const second_tombstone: FileInfo = .{
        .name = "b",
        .deleted = true,
        .block_size = 999,
        .symlink_target = "inert",
    };
    try testing.expect(same(first_tombstone, second_tombstone));
    try testing.expect(!same(first_tombstone, abc_file));
}

test "same handles directories and symlink targets without comparing times" {
    const first_directory: FileInfo = .{
        .name = "a",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o700,
        .size = 10,
        .modified_s = 1,
    };
    var second_directory = first_directory;
    second_directory.size = 999;
    second_directory.modified_s = 2;
    try testing.expect(same(first_directory, second_directory));
    second_directory.permissions = 0o701;
    try testing.expect(!same(first_directory, second_directory));

    const first_link: FileInfo = .{
        .type = .FILE_INFO_TYPE_SYMLINK,
        .no_permissions = true,
        .symlink_target = "first",
    };
    var second_link = first_link;
    second_link.modified_s = 999;
    try testing.expect(same(first_link, second_link));
    second_link.symlink_target = "second";
    try testing.expect(!same(first_link, second_link));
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
    try testing.expectError(
        expected,
        observeScopedFile(arena, testing.io, temporary.dir, "file"),
    );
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

test "observe distinguishes an absent leaf from a missing parent" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try temporary.dir.createDir(testing.io, "nested", .default_dir);
    try writeTestFile(temporary.dir, "nested/file", "abc");

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const nested = (try observe(arena, testing.io, temporary.dir, "nested/file")).?;
    try testing.expectEqualStrings("nested/file", nested.name);
    try testing.expectEqual(@as(i64, 3), nested.size);
    const observed = try observe(arena, testing.io, temporary.dir, "nested/absent");
    try testing.expect(observed == null);
    try testing.expectError(
        error.FileNotFound,
        observe(arena, testing.io, temporary.dir, "missing/absent"),
    );
}

test "observeScopedFile handles regular, absent, nonregular, and hardlinked leaves" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try temporary.dir.createDir(testing.io, "nested", .default_dir);
    try writeTestFile(temporary.dir, "nested/file", "abc");
    try temporary.dir.symLink(testing.io, "../outside", "nested/link", .{
        .is_directory = false,
    });
    try temporary.dir.symLink(testing.io, "../outside", "escape", .{
        .is_directory = true,
    });

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const file = (try observeScopedFile(arena, testing.io, temporary.dir, "nested/file")).?;
    try testing.expectEqual(FileInfoType.FILE_INFO_TYPE_FILE, file.type);
    try testing.expectEqualStrings("nested/file", file.name);
    try testing.expectEqualSlices(u8, abc_hash, file.blocks[0].hash);
    try testing.expect((try observeScopedFile(
        arena,
        testing.io,
        temporary.dir,
        "nested/absent",
    )) == null);
    try testing.expect((try observeScopedFile(arena, testing.io, temporary.dir, "nested")) == null);
    try testing.expect((try observeScopedFile(
        arena,
        testing.io,
        temporary.dir,
        "nested/link",
    )) == null);
    try testing.expectError(
        error.FullScanRequired,
        observeScopedFile(arena, testing.io, temporary.dir, "missing/file"),
    );
    try testing.expectError(
        error.FullScanRequired,
        observeScopedFile(arena, testing.io, temporary.dir, "escape/file"),
    );

    try temporary.dir.hardLink(
        "nested/file",
        temporary.dir,
        "nested/hardlink",
        testing.io,
        .{ .follow_symlinks = false },
    );
    try testing.expectError(
        error.FullScanRequired,
        observeScopedFile(arena, testing.io, temporary.dir, "nested/hardlink"),
    );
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

fn expectNames(files: []const FileInfo, expected: []const []const u8) !void {
    try testing.expectEqual(expected.len, files.len);
    for (expected, files) |name, file| try testing.expectEqualStrings(name, file.name);
}

test "snapshot walks nested directories and never follows safe symlinks" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try temporary.dir.createDir(testing.io, "dir", .default_dir);
    try temporary.dir.createDir(testing.io, "dir/deep", .default_dir);
    try writeTestFile(temporary.dir, "dir/deep/file", "contents");
    try temporary.dir.symLink(testing.io, "deep/file", "dir/link", .{
        .is_directory = false,
    });
    try temporary.dir.symLink(testing.io, "dir", "dir-link", .{
        .is_directory = true,
    });

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const files = try snapshot(arena_state.allocator(), testing.io, temporary.dir);
    try expectNames(files, &.{ "dir", "dir-link", "dir/deep", "dir/deep/file", "dir/link" });
    for (files) |file| try validate(file);
    try testing.expectEqual(FileInfoType.FILE_INFO_TYPE_DIRECTORY, files[0].type);
    try testing.expectEqualStrings("dir", files[1].symlink_target);
    try testing.expectEqualStrings("deep/file", files[4].symlink_target);
    try testing.expect(files[4].no_permissions);
    try testing.expectEqual(@as(i64, 0), files[4].modified_s);
    try testing.expectEqual(@as(i32, 0), files[4].modified_ns);
}

test "snapshot enforces the sixteen-component depth bound iteratively" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var nested = try arena.dupe(u8, "d00");
    try temporary.dir.createDirPath(testing.io, nested);
    for (1..max_depth) |index| {
        nested = try arena.print("{s}/d{d:0>2}", .{ nested, index });
        try temporary.dir.createDirPath(testing.io, nested);
    }
    const files = try snapshot(arena, testing.io, temporary.dir);
    try testing.expectEqual(@as(usize, max_depth), files.len);

    const too_deep = try arena.print("{s}/d16", .{nested});
    try temporary.dir.createDirPath(testing.io, too_deep);
    try testing.expectError(error.InvalidName, snapshot(arena, testing.io, temporary.dir));
}

fn expectUnsafeLink(target: []const u8) !void {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try temporary.dir.symLink(testing.io, target, "link", .{ .is_directory = false });

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    try testing.expectError(error.InvalidTarget, snapshot(arena, testing.io, temporary.dir));
    try testing.expectError(
        error.InvalidTarget,
        observe(arena, testing.io, temporary.dir, "link"),
    );
}

test "snapshot and observe reject outbound and backslash symlink targets" {
    try expectUnsafeLink("/absolute");
    try expectUnsafeLink("../outside");
    try expectUnsafeLink("..\\outside");
}

fn rejectIgnoredOpenDir(
    userdata: ?*anyopaque,
    dir: Io.Dir,
    name: []const u8,
    options: Io.Dir.OpenOptions,
) Io.Dir.OpenError!Io.Dir {
    if (mem.eql(u8, name, "ignored")) return error.AccessDenied;
    return testing.io.vtable.dirOpenDir(userdata, dir, name, options);
}

test "snapshot prunes ignored subtrees before opening them" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, ".stignore", "/ignored\n*.tmp\n");
    try temporary.dir.createDir(testing.io, "ignored", .default_dir);
    try writeTestFile(temporary.dir, "ignored/secret", "secret");
    try temporary.dir.createDir(testing.io, "kept", .default_dir);
    try writeTestFile(temporary.dir, "kept/ok", "ok");
    try writeTestFile(temporary.dir, "root.tmp", "ignored");

    var vtable = testing.io.vtable.*;
    vtable.dirOpenDir = rejectIgnoredOpenDir;
    const filtered_io: Io = .{ .userdata = testing.io.userdata, .vtable = &vtable };
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const files = try snapshot(arena_state.allocator(), filtered_io, temporary.dir);
    try expectNames(files, &.{ "kept", "kept/ok" });
}

test "snapshot skips stock temporary prefixes without requiring a suffix" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, "kept", "visible");
    try writeTestFile(temporary.dir, ".syncthing.", "partial");
    try writeTestFile(temporary.dir, ".syncthing.unfinished", "partial");
    try writeTestFile(temporary.dir, "~syncthing~", "partial");
    try writeTestFile(temporary.dir, "~syncthing~unfinished", "partial");
    try temporary.dir.createDir(testing.io, ".syncthing.partial", .default_dir);
    try writeTestFile(temporary.dir, ".syncthing.partial/child", "partial");

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const files = try snapshot(arena_state.allocator(), testing.io, temporary.dir);
    try expectNames(files, &.{"kept"});
}

test "snapshot rejects case aliases of temporary prefixes" {
    const aliases = [_][]const u8{
        ".Syncthing.unfinished",
        "~Syncthing~unfinished",
        ".\u{017f}yncthing.unfinished",
    };
    for (aliases) |name| {
        var temporary = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
        defer temporary.cleanup();
        try makeMarker(temporary.dir);
        try writeTestFile(temporary.dir, name, "not temporary");
        var arena_state: ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        try testing.expectError(
            error.InvalidName,
            snapshot(arena_state.allocator(), testing.io, temporary.dir),
        );
    }
}

test "snapshot rejects ordinary case aliases" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, "Foo", "first");
    try writeTestFile(temporary.dir, "foo", "second");
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.CaseCollision,
        snapshot(arena_state.allocator(), testing.io, temporary.dir),
    );
}

test "snapshot rejects a case alias of the folder marker" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, ".STFOLDER", "not the marker");
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.InvalidName,
        snapshot(arena_state.allocator(), testing.io, temporary.dir),
    );
}

fn chmodTestFile(dir: Io.Dir, name: []const u8, mode: u32) !void {
    const file = try dir.openFile(testing.io, name, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    defer file.close(testing.io);
    try file.setPermissions(testing.io, .fromMode(mode));
}

test "observe reports chmod changes and same honors tracked permissions" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try makeMarker(temporary.dir);
    try writeTestFile(temporary.dir, "file", "contents");
    try chmodTestFile(temporary.dir, "file", 0o600);

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const first = (try observe(arena, testing.io, temporary.dir, "file")).?;
    try testing.expectEqual(@as(u32, 0o600), first.permissions);
    try chmodTestFile(temporary.dir, "file", 0o644);
    const second = (try observe(arena, testing.io, temporary.dir, "file")).?;
    try testing.expectEqual(@as(u32, 0o644), second.permissions);
    try testing.expect(!same(first, second));
    var untracked = second;
    untracked.no_permissions = true;
    try testing.expect(same(first, untracked));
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
