//! Append-only storage for immutable SHA-256 objects in one pack file.
//!
//! A pack is a sequence of records with no file header or trailer. Each record
//! is a 44-byte header followed by a nonempty payload of at most 1 MiB:
//! 4-byte magic `SMO1`, little-endian `u32` payload length, 32-byte SHA-256 of
//! the payload, and little-endian CRC-32C of the preceding 40 header bytes.
//! Duplicate digests are invalid. A valid pack holds at most `max_records`
//! records (32768 by default, 524288 in an experimental scale build) and
//! occupies at most 256 MiB.
//!
//! `put` appends without syncing and deduplicates an existing digest. The
//! caller syncs the pack before publishing index references to new digests.
//! `open` verifies every complete record's checksum and payload digest and
//! rebuilds a bounded offset map without retaining payloads. It rejects a
//! complete corrupt record without truncation; only an incomplete final record
//! is truncated. A stale fixed temporary file from an interrupted compaction is
//! removed on open and never promoted.
//!
//! `compact` rewrites live records through the fixed private temporary file,
//! syncs it, renames it over the pack, syncs the directory, and refreshes the
//! file handle and offsets. It runs only when stale records exceed 25% of the
//! pack bytes or number at least 4096, and returns the number of reclaimed
//! records. The borrowed objects directory and all I/O must stay valid for the
//! pack lifetime. After any write or sync failure the handle is poisoned and
//! rejects further operations; discard and reopen it from disk.
//!
//! Reads from the append-only pack use positional reads and writes and never
//! follow symlinks. CRC-32C catches accidental header damage; SHA-256 binds
//! payload bytes to their digest. Neither authenticates the pack against an
//! attacker able to rewrite it and recompute checksums.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const ArenaAllocator = std.heap.ArenaAllocator;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const stdx = @import("stdx");
const crc32c = stdx.hash.crc32c;
const testingx = @import("testingx");

const limits = @import("limits.zig");

pub const Digest = [Sha256.digest_length]u8;
pub const Marks = std.AutoHashMap(Digest, void);
pub const filename = "history.pack";
pub const temporary_filename = "history.pack.tmp";
pub const max_payload_size: u32 = 1024 * 1024;
pub const max_records: usize = limits.max_pack_records;
pub const max_bytes: u64 = 256 * 1024 * 1024;

const record_magic = "SMO1";
pub const header_size: u32 = 44;
const header_checksum_offset: u32 = 40;
const stale_bytes_divisor = 4;
const stale_record_threshold: usize = 4096;
const stream_buffer_size = 64 * 1024;
const window_initial_size: u32 = 4 * 1024;
const window_adjacent_size: u32 = 16 * 1024;

/// Caller-owned scan window metadata. The bytes live in the caller's scratch.
pub const Window = struct {
    start: u64,
    len: u32,

    pub const empty: Window = .{ .start = 0, .len = 0 };
};

const Map = std.AutoHashMap(Digest, Location);

const Location = struct {
    offset: u64,
    size: u32,
};

const ReadTarget = struct { payload_offset: u64, size: usize };

const DecodedHeader = struct {
    digest: Digest,
    payload_size: u32,
};

const HeaderScan = struct {
    valid_end: u64,
    records: usize,
    truncate: bool,
};

/// One opened pack. The directory is borrowed; the file handle is owned.
pub const Pack = struct {
    io: Io,
    dir: Io.Dir,
    file: Io.File,
    entries: Map,
    end: u64,
    poisoned: bool,

    /// Open an existing pack, or create an empty one when `create` is true.
    /// The caller must hold the Store lock and pass `create` only during empty
    /// initialization. A missing pack fails in normal open, and `create`
    /// accepts only an existing empty pack. Stale compaction temporary files are
    /// removed; valid existing records are verified.
    pub fn open(arena: Allocator, io: Io, dir: Io.Dir, create: bool) !Pack {
        const file = openPackFile(io, dir) catch |err| switch (err) {
            error.FileNotFound => {
                if (!create) return error.FileNotFound;
                return createPack(arena, io, dir);
            },
            else => |other| return other,
        };
        errdefer file.close(io);
        try requireRegularFile(io, file);
        if (create and try file.length(io) != 0) return error.PackAlreadyExists;

        _ = try deleteReserved(io, dir, temporary_filename);
        // Stabilize any previous creation or rename before recovery can truncate
        // a tail or the caller can append new records.
        try syncDirectory(io, dir);
        return recoverExisting(arena, io, dir, file);
    }

    pub fn deinit(self: *Pack) void {
        self.file.close(self.io);
        self.entries.deinit();
        self.* = undefined;
    }

    /// Return the current number of records stored in the pack.
    pub fn count(self: *const Pack) usize {
        return @intCast(self.entries.count());
    }

    /// Check whether a digest is present. A poisoned pack reports nothing.
    pub fn contains(self: *const Pack, digest: Digest) bool {
        if (self.poisoned) return false;
        return self.entries.contains(digest);
    }

    /// Return a checked payload offset for scan ordering without reading bytes.
    /// Callers must still use `readWindow` to verify every payload.
    pub fn offsetForOrdering(self: *const Pack, digest: Digest) !u32 {
        try self.ensureReady();
        const location = self.entries.get(digest) orelse return error.MissingObject;
        if (self.end > max_bytes) return error.CorruptPack;
        if (location.offset > self.end) return error.CorruptPack;
        const payload_offset = location.offset + @as(u64, header_size);
        if (payload_offset > self.end) return error.CorruptPack;
        if (location.size > self.end - payload_offset) return error.CorruptPack;
        return @intCast(payload_offset);
    }

    /// Append one payload, or return the existing digest when already present.
    /// This does not sync; call `sync` before publishing a Store reference.
    pub fn put(self: *Pack, bytes: []const u8) !Digest {
        try self.ensureReady();
        if (bytes.len == 0) return error.EmptyObject;
        if (bytes.len > max_payload_size) return error.ObjectTooLarge;

        var digest: Digest = undefined;
        Sha256.hash(bytes, &digest, .{});
        if (self.entries.contains(digest)) return digest;
        if (self.entries.count() >= max_records) return error.TooManyRecords;

        const record_size: u64 = @as(u64, header_size) + bytes.len;
        if (self.end > max_bytes or record_size > max_bytes - self.end) {
            return error.PackTooLarge;
        }

        var header_bytes: [header_size]u8 = undefined;
        encodeHeader(&header_bytes, digest, @intCast(bytes.len));

        // Reserve map capacity before touching the file, so a later allocation
        // failure cannot leave an appended record outside the offset map.
        try self.entries.ensureUnusedCapacity(1);
        errdefer self.poisoned = true;

        const offset = self.end;
        try self.file.writePositionalAll(self.io, &header_bytes, offset);
        const payload_offset = offset + @as(u64, header_size);
        try self.file.writePositionalAll(self.io, bytes, payload_offset);

        self.entries.putAssumeCapacityNoClobber(digest, .{
            .offset = offset,
            .size = @intCast(bytes.len),
        });
        self.end = offset + record_size;
        return digest;
    }

    /// Synchronize appended records. A sync failure poisons the pack.
    pub fn sync(self: *Pack) !void {
        try self.ensureReady();
        self.file.sync(self.io) catch |err| {
            self.poisoned = true;
            return err;
        };
    }

    /// Read and verify one payload into the caller's scratch buffer.
    pub fn read(self: *Pack, digest: Digest, scratch: []u8) ![]const u8 {
        try self.ensureReady();
        const location = self.entries.get(digest) orelse return error.MissingObject;
        const size: usize = location.size;
        if (scratch.len < size) return error.BufferTooSmall;

        const bytes = scratch[0..size];
        const payload_offset = location.offset + @as(u64, header_size);
        const read_count = try self.file.readPositionalAll(self.io, bytes, payload_offset);
        if (read_count != size) return error.CorruptPack;
        try verifyPayload(bytes, digest);
        return bytes;
    }

    /// Read and verify one payload into a caller-owned scan-local window.
    pub fn readWindow(self: *Pack, digest: Digest, scratch: []u8, window: *Window) ![]const u8 {
        try self.ensureReady();
        const location = self.entries.get(digest) orelse return error.MissingObject;
        const size: usize = location.size;
        if (scratch.len < size) return error.BufferTooSmall;
        const target: ReadTarget = .{
            .payload_offset = location.offset + @as(u64, header_size),
            .size = size,
        };
        if (target.payload_offset + @as(u64, @intCast(size)) > self.end) return error.CorruptPack;
        if (self.windowContains(window, target, scratch.len)) {
            const cached = scratch[@intCast(target.payload_offset - window.start)..][0..size];
            try verifyPayload(cached, digest);
            return cached;
        }
        const readahead: u32 = if (window.len == 0) window_initial_size else window_adjacent_size;
        const adjacent = window.len != 0 and self.windowAdjacent(window, target);
        if ((window.len != 0 and !adjacent) or size > @as(usize, readahead)) {
            return self.readWindowInto(digest, target, scratch, window, size);
        }
        const available: usize = @intCast(self.end - target.payload_offset);
        const length = @min(@min(@as(usize, readahead), scratch.len), available);
        return self.readWindowInto(digest, target, scratch, window, length);
    }

    /// Rewrite the pack without records absent from `live` when garbage exceeds
    /// 25% of the file bytes or at least 4096 records are stale. Return the
    /// number of records reclaimed, or zero when no rewrite was needed.
    pub fn compact(self: *Pack, live: *const Marks) !usize {
        try self.ensureReady();
        var live_iterator = live.keyIterator();
        while (live_iterator.next()) |digest| {
            if (!self.entries.contains(digest.*)) return error.MissingObject;
        }

        const original_count = self.entries.count();
        var stale_records: usize = 0;
        var stale_bytes: u64 = 0;
        {
            var iterator = self.entries.iterator();
            while (iterator.next()) |entry| {
                if (live.contains(entry.key_ptr.*)) continue;
                stale_records += 1;
                stale_bytes += @as(u64, header_size) + entry.value_ptr.size;
            }
        }
        if (stale_records == 0) return 0;
        const too_large_fraction = stale_bytes * stale_bytes_divisor > self.end;
        if (!too_large_fraction and stale_records < stale_record_threshold) return 0;

        errdefer self.poisoned = true;

        // A crash may leave an uncommitted staging file. It is never promoted.
        _ = try deleteReserved(self.io, self.dir, temporary_filename);
        const temporary = try self.dir.createFile(self.io, temporary_filename, .{
            .read = true,
            .truncate = false,
            .exclusive = true,
            .permissions = .default_file,
            .resolve_beneath = true,
        });
        var temporary_open = true;
        errdefer {
            if (temporary_open) temporary.close(self.io);
            _ = deleteReserved(self.io, self.dir, temporary_filename) catch false;
        }
        try requireRegularFile(self.io, temporary);

        var old_offset: u64 = 0;
        var new_offset: u64 = 0;
        var kept: usize = 0;
        while (old_offset < self.end) {
            var header_bytes: [header_size]u8 = undefined;
            const got = try self.file.readPositionalAll(self.io, &header_bytes, old_offset);
            if (got != header_size) return error.CorruptPack;
            const header = try decodeHeader(&header_bytes);
            const record_size: u64 = @as(u64, header_size) + header.payload_size;
            if (record_size > self.end - old_offset) return error.CorruptPack;

            const location = self.entries.getPtr(header.digest) orelse return error.CorruptPack;
            if (location.offset != old_offset or location.size != header.payload_size) {
                return error.CorruptPack;
            }

            const old_payload_offset = old_offset + @as(u64, header_size);
            if (live.contains(header.digest)) {
                try temporary.writePositionalAll(self.io, &header_bytes, new_offset);
                const new_payload_offset = new_offset + @as(u64, header_size);
                const digest = try streamPayload(
                    self.io,
                    self.file,
                    old_payload_offset,
                    temporary,
                    new_payload_offset,
                    header.payload_size,
                );
                if (!mem.eql(u8, &digest, &header.digest)) return error.ObjectHashMismatch;
                location.offset = new_offset;
                new_offset += record_size;
                kept += 1;
            } else {
                const digest = try streamPayload(
                    self.io,
                    self.file,
                    old_payload_offset,
                    null,
                    0,
                    header.payload_size,
                );
                if (!mem.eql(u8, &digest, &header.digest)) return error.ObjectHashMismatch;
                if (!self.entries.remove(header.digest)) return error.CorruptPack;
            }
            old_offset += record_size;
        }
        if (old_offset != self.end) return error.CorruptPack;
        if (kept + stale_records != original_count) return error.CorruptPack;
        if (self.entries.count() != kept) return error.CorruptPack;
        if (try temporary.length(self.io) != new_offset) return error.CorruptPack;

        try temporary.sync(self.io);
        try self.dir.rename(temporary_filename, self.dir, filename, self.io);
        try syncDirectory(self.io, self.dir);

        const old_file = self.file;
        self.file = temporary;
        temporary_open = false;
        old_file.close(self.io);
        self.end = new_offset;
        return stale_records;
    }

    fn ensureReady(self: *const Pack) !void {
        if (self.poisoned) return error.Poisoned;
    }

    fn windowContains(
        self: *const Pack,
        window: *const Window,
        target: ReadTarget,
        scratch_len: usize,
    ) bool {
        const len: usize = @intCast(window.len);
        if (len == 0 or len > scratch_len) return false;
        if (window.start > self.end or @as(u64, window.len) > self.end - window.start) {
            return false;
        }
        if (target.payload_offset < window.start) return false;
        const offset: usize = @intCast(target.payload_offset - window.start);
        return offset <= len and target.size <= len - offset;
    }

    fn windowAdjacent(self: *const Pack, window: *const Window, target: ReadTarget) bool {
        if (window.start > self.end or @as(u64, window.len) > self.end - window.start) return false;
        const end = window.start + @as(u64, window.len);
        return target.payload_offset >= window.start and
            target.payload_offset <= end + @as(u64, header_size);
    }

    fn readWindowInto(
        self: *const Pack,
        digest: Digest,
        target: ReadTarget,
        scratch: []u8,
        window: *Window,
        length: usize,
    ) ![]const u8 {
        const buffer = scratch[0..length];
        const read_count = try self.file.readPositionalAll(self.io, buffer, target.payload_offset);
        if (read_count != length) return error.CorruptPack;
        const bytes = buffer[0..target.size];
        try verifyPayload(bytes, digest);
        window.* = .{ .start = target.payload_offset, .len = @intCast(length) };
        return bytes;
    }
};

fn createPack(arena: Allocator, io: Io, dir: Io.Dir) !Pack {
    _ = try deleteReserved(io, dir, temporary_filename);
    const file = try dir.createFile(io, filename, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .permissions = .default_file,
        .resolve_beneath = true,
    });
    errdefer file.close(io);
    try requireRegularFile(io, file);
    try file.sync(io);
    try syncDirectory(io, dir);
    return .{
        .io = io,
        .dir = dir,
        .file = file,
        .entries = .init(arena),
        .end = 0,
        .poisoned = false,
    };
}

fn openPackFile(io: Io, dir: Io.Dir) !Io.File {
    return dir.openFile(io, filename, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
}

fn requireRegularFile(io: Io, file: Io.File) !void {
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.NotRegularFile;
}

fn recoverExisting(arena: Allocator, io: Io, dir: Io.Dir, file: Io.File) !Pack {
    const file_size = try file.length(io);
    if (file_size > max_bytes) return error.PackTooLarge;

    const scan = try scanHeaders(io, file, file_size);
    var entries: Map = .init(arena);
    errdefer entries.deinit();
    if (scan.records > 0) try entries.ensureTotalCapacity(@intCast(scan.records));

    try verifyRecords(io, file, scan.valid_end, &entries);
    if (scan.truncate) {
        try file.setLength(io, scan.valid_end);
        try file.sync(io);
    }

    return .{
        .io = io,
        .dir = dir,
        .file = file,
        .entries = entries,
        .end = scan.valid_end,
        .poisoned = false,
    };
}

fn readReader(reader: *Io.File.Reader, dest: []u8) !usize {
    return reader.interface.readSliceShort(dest) catch |err| switch (err) {
        error.ReadFailed => return reader.err orelse error.Unexpected,
    };
}

fn scanHeaders(io: Io, file: Io.File, file_size: u64) !HeaderScan {
    var buffer: [stream_buffer_size]u8 = undefined;
    var reader: Io.File.Reader = .initSize(file, io, &buffer, file_size);
    var offset: u64 = 0;
    var records: usize = 0;
    while (offset < file_size) {
        var header_bytes: [header_size]u8 = undefined;
        const got = try readReader(&reader, &header_bytes);
        if (got < header_size) {
            return .{ .valid_end = offset, .records = records, .truncate = true };
        }
        const header = try decodeHeader(&header_bytes);
        const record_size: u64 = @as(u64, header_size) + header.payload_size;
        if (record_size > file_size - offset) {
            return .{ .valid_end = offset, .records = records, .truncate = true };
        }
        if (records >= max_records) return error.TooManyRecords;
        records += 1;
        offset += record_size;
        try reader.seekTo(offset);
    }
    return .{ .valid_end = file_size, .records = records, .truncate = false };
}

fn verifyRecords(io: Io, file: Io.File, valid_end: u64, entries: *Map) !void {
    var buffer: [stream_buffer_size]u8 = undefined;
    var reader: Io.File.Reader = .initSize(file, io, &buffer, valid_end);
    var offset: u64 = 0;
    while (offset < valid_end) {
        var header_bytes: [header_size]u8 = undefined;
        if (try readReader(&reader, &header_bytes) != header_size) return error.CorruptPack;
        const header = try decodeHeader(&header_bytes);
        const record_size: u64 = @as(u64, header_size) + header.payload_size;
        if (record_size > valid_end - offset) return error.CorruptPack;
        if (entries.contains(header.digest)) return error.DuplicateDigest;

        var hasher: Sha256 = .init(.{});
        var remaining: usize = header.payload_size;
        while (remaining > 0) {
            const length = @min(remaining, stream_buffer_size);
            const chunk = reader.interface.take(length) catch |err| switch (err) {
                error.EndOfStream => return error.CorruptPack,
                error.ReadFailed => return reader.err orelse error.Unexpected,
            };
            hasher.update(chunk);
            remaining -= length;
        }
        var actual: Digest = undefined;
        hasher.final(&actual);
        if (!mem.eql(u8, &actual, &header.digest)) return error.ObjectHashMismatch;

        entries.putAssumeCapacityNoClobber(header.digest, .{
            .offset = offset,
            .size = header.payload_size,
        });
        offset += record_size;
    }
    if (offset != valid_end) return error.CorruptPack;
}

fn streamPayload(
    io: Io,
    source: Io.File,
    source_offset: u64,
    destination: ?Io.File,
    destination_offset: u64,
    size: u32,
) ![32]u8 {
    var hasher: Sha256 = .init(.{});
    var buffer: [stream_buffer_size]u8 = undefined;
    var remaining: usize = size;
    var source_position = source_offset;
    var destination_position = destination_offset;
    while (remaining > 0) {
        const chunk_len = @min(remaining, buffer.len);
        const chunk = buffer[0..chunk_len];
        const read_count = try source.readPositionalAll(io, chunk, source_position);
        if (read_count != chunk.len) return error.CorruptPack;
        if (destination) |file| {
            try file.writePositionalAll(io, chunk, destination_position);
        }
        hasher.update(chunk);
        source_position += read_count;
        destination_position += read_count;
        remaining -= read_count;
    }
    var digest: Digest = undefined;
    hasher.final(&digest);
    return digest;
}

fn encodeHeader(header: *[header_size]u8, digest: Digest, payload_size: u32) void {
    @memcpy(header[0..4], record_magic);
    mem.writeInt(u32, header[4..8], payload_size, .little);
    @memcpy(header[8..header_checksum_offset], &digest);
    const checksum = crc32c.hash(header[0..header_checksum_offset]);
    mem.writeInt(u32, header[header_checksum_offset..header_size], checksum, .little);
}

fn decodeHeader(header: *const [header_size]u8) !DecodedHeader {
    if (!mem.eql(u8, header[0..4], record_magic)) return error.CorruptPack;
    const stored_checksum = mem.readInt(
        u32,
        header[header_checksum_offset..header_size],
        .little,
    );
    if (stored_checksum != crc32c.hash(header[0..header_checksum_offset])) {
        return error.CorruptPack;
    }
    const payload_size = mem.readInt(u32, header[4..8], .little);
    if (payload_size == 0 or payload_size > max_payload_size) return error.CorruptPack;

    var digest: Digest = undefined;
    @memcpy(&digest, header[8..header_checksum_offset]);
    return .{ .digest = digest, .payload_size = payload_size };
}

fn deleteReserved(io: Io, dir: Io.Dir, name: []const u8) !bool {
    dir.deleteFile(io, name) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => |other| return other,
    };
    return true;
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const directory = try dir.openFile(io, ".", .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
    });
    defer directory.close(io);
    try directory.sync(io);
}

fn sha256(bytes: []const u8) Digest {
    var digest: Digest = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}

fn verifyPayload(bytes: []const u8, digest: Digest) !void {
    const actual = sha256(bytes);
    if (!mem.eql(u8, &actual, &digest)) return error.ObjectHashMismatch;
}

const TestTree = struct {
    temporary: testing.TmpDir,
    objects: Io.Dir,

    fn init() !TestTree {
        var temporary = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer temporary.cleanup();
        try temporary.dir.createDirPath(testing.io, "objects");
        const objects = try temporary.dir.openDir(testing.io, "objects", .{
            .access_sub_paths = true,
            .iterate = false,
            .follow_symlinks = false,
        });
        return .{ .temporary = temporary, .objects = objects };
    }

    fn deinit(self: *TestTree) void {
        self.objects.close(testing.io);
        self.temporary.cleanup();
        self.* = undefined;
    }

    fn open(self: *const TestTree, arena: Allocator, create: bool) !Pack {
        return Pack.open(arena, testing.io, self.objects, create);
    }

    fn readBytes(self: *const TestTree) ![]u8 {
        return self.temporary.dir.readFileAlloc(
            testing.io,
            "objects/" ++ filename,
            testing.allocator,
            .limited(max_bytes + 1),
        );
    }
};

test "pack roundtrip writes exact records dedups and reopens" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const hello = testingx.hex("68 65 6c 6c 6f");
    const world = testingx.hex("77 6f 72 6c 64 21");
    const hello_digest: Digest = testingx.hex(
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    )[0..32].*;
    const world_digest = sha256(world);

    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        try testing.expectEqual(@as(usize, 0), pack.count());
        try testing.expect(!pack.contains(hello_digest));
        try testing.expectEqual(hello_digest, try pack.put(hello));
        try testing.expect(pack.contains(hello_digest));
        try testing.expectEqual(hello_digest, try pack.put(hello));
        try testing.expectEqual(@as(usize, 1), pack.count());
        try testing.expectEqual(world_digest, try pack.put(world));
        try testing.expectEqual(@as(usize, 2), pack.count());
        try pack.sync();
    }

    const raw = try tree.readBytes();
    defer testing.allocator.free(raw);
    try testing.expectEqual(@as(usize, 2 * 44 + hello.len + world.len), raw.len);
    try testing.expectEqualStrings(record_magic, raw[0..4]);
    try testing.expectEqual(@as(u32, @intCast(hello.len)), mem.readInt(u32, raw[4..8], .little));
    try testing.expectEqualSlices(u8, &hello_digest, raw[8..40]);
    try testing.expectEqual(
        crc32c.hash(raw[0..40]),
        mem.readInt(u32, raw[40..44], .little),
    );
    try testing.expectEqualSlices(u8, hello, raw[44 .. 44 + hello.len]);
    const second = 44 + hello.len;
    try testing.expectEqualStrings(record_magic, raw[second .. second + 4]);
    try testing.expectEqual(
        @as(u32, @intCast(world.len)),
        mem.readInt(u32, raw[second + 4 ..][0..4], .little),
    );
    try testing.expectEqualSlices(u8, &world_digest, raw[second + 8 .. second + 40]);
    try testing.expectEqual(
        crc32c.hash(raw[second .. second + 40]),
        mem.readInt(u32, raw[second + 40 ..][0..4], .little),
    );
    try testing.expectEqualSlices(u8, world, raw[second + 44 ..]);

    {
        var pack: Pack = try tree.open(arena, false);
        defer pack.deinit();
        try testing.expectEqual(@as(usize, 2), pack.count());
        try testing.expect(pack.contains(hello_digest));
        var scratch: [8]u8 = undefined;
        try testing.expectEqualSlices(u8, hello, try pack.read(hello_digest, &scratch));
        try testing.expectEqualSlices(u8, world, try pack.read(world_digest, &scratch));
        try testing.expectError(error.MissingObject, pack.read(@splat(0xff), &scratch));
        var tiny: [2]u8 = undefined;
        try testing.expectError(error.BufferTooSmall, pack.read(hello_digest, &tiny));
        try testing.expectError(error.EmptyObject, pack.put(&.{}));
        const oversized = try testing.allocator.alloc(u8, max_payload_size + 1);
        defer testing.allocator.free(oversized);
        @memset(oversized, 'x');
        try testing.expectError(error.ObjectTooLarge, pack.put(oversized));
    }
}

test "open enforces creation and no-follow semantics" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectError(error.FileNotFound, tree.open(arena, false));
    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        try testing.expectEqual(@as(usize, 0), pack.count());
    }
    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        try testing.expectEqual(@as(usize, 0), pack.count());
    }
    {
        var pack: Pack = try tree.open(arena, false);
        defer pack.deinit();
        _ = try pack.put(testingx.hex("01 02"));
        try pack.sync();
    }
    try testing.expectError(error.PackAlreadyExists, tree.open(arena, true));

    var link_tree: TestTree = try .init();
    defer link_tree.deinit();
    try link_tree.objects.writeFile(testing.io, .{
        .sub_path = "target",
        .data = testingx.hex("aa bb"),
        .flags = .{ .read = false, .truncate = true, .exclusive = false },
    });
    try link_tree.objects.symLink(testing.io, "target", filename, .{
        .is_directory = false,
    });
    for ([_]bool{ false, true }) |create| {
        const result = Pack.open(arena, testing.io, link_tree.objects, create);
        if (result) |value| {
            var pack = value;
            pack.deinit();
            return error.TestExpectedError;
        } else |_| {}
    }
    const target = try link_tree.temporary.dir.readFileAlloc(
        testing.io,
        "objects/target",
        testing.allocator,
        .limited(16),
    );
    defer testing.allocator.free(target);
    try testing.expectEqualSlices(u8, testingx.hex("aa bb"), target);
}

test "replay and compaction stream payloads without arena growth per record" {
    var tree: TestTree = try .init();
    defer tree.deinit();

    const payload_size = 256 * 1024;
    const payload = try testing.allocator.alloc(u8, payload_size);
    defer testing.allocator.free(payload);
    @memset(payload, 0x5a);
    var digests: [4]Digest = undefined;
    {
        var arena_state: ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var pack: Pack = try tree.open(arena_state.allocator(), true);
        defer pack.deinit();
        for (&digests, 0..) |*digest, index| {
            payload[0] = @intCast(index);
            digest.* = try pack.put(payload);
        }
        try pack.sync();
    }

    var storage: [16 * 1024]u8 = undefined;
    var fixed: FixedBufferAllocator = .init(&storage);
    var pack: Pack = try tree.open(fixed.allocator(), false);
    defer pack.deinit();
    try testing.expectEqual(@as(usize, 4), pack.count());

    var live: Marks = .init(testing.allocator);
    defer live.deinit();
    try live.put(digests[0], {});
    try testing.expectEqual(@as(usize, 3), try pack.compact(&live));
    try testing.expectEqual(@as(usize, 1), pack.count());

    var missing: Marks = .init(testing.allocator);
    defer missing.deinit();
    try missing.put(@splat(0xff), {});
    try testing.expectError(error.MissingObject, pack.compact(&missing));

    const scratch = try testing.allocator.alloc(u8, payload_size);
    defer testing.allocator.free(scratch);
    payload[0] = 0;
    try testing.expectEqualSlices(u8, payload, try pack.read(digests[0], scratch));
}

test "readWindow coalesces sequential reads with a bounded window" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const count: usize = 1600;
    const payload_size: usize = 64;
    const payloads = try arena.alloc(u8, count * payload_size);
    const digests = try arena.alloc(Digest, count);
    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        for (0..count) |index| {
            const payload = payloads[index * payload_size ..][0..payload_size];
            mem.writeInt(u32, payload[0..4], @intCast(index), .little);
            const fill: u8 = @truncate(index);
            @memset(payload[4..], fill);
            digests[index] = try pack.put(payload);
        }
        try pack.sync();
    }

    var pack: Pack = try tree.open(arena, false);
    defer pack.deinit();
    const scratch = try arena.alloc(u8, max_payload_size);
    var window: Window = .empty;
    var largest: u32 = 0;
    for (0..count) |index| {
        const payload = payloads[index * payload_size ..][0..payload_size];
        const bytes = try pack.readWindow(digests[index], scratch, &window);
        try testing.expectEqualSlices(u8, payload, bytes);
        try testing.expect(window.start <= pack.end);
        try testing.expect(@as(u64, window.len) <= pack.end - window.start);
        try testing.expect(@as(usize, window.len) <= scratch.len);
        if (index == 0) try testing.expectEqual(@as(u32, 4 * 1024), window.len);
        largest = @max(largest, window.len);
    }
    try testing.expectEqual(@as(u32, 16 * 1024), largest);
}

test "readWindow serves random access without read-ahead" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const count: usize = 512;
    const payload_size: usize = 64;
    const payloads = try arena.alloc(u8, count * payload_size);
    const digests = try arena.alloc(Digest, count);
    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        for (0..count) |index| {
            const payload = payloads[index * payload_size ..][0..payload_size];
            mem.writeInt(u32, payload[0..4], @intCast(index), .little);
            const fill: u8 = @truncate(index);
            @memset(payload[4..], fill);
            digests[index] = try pack.put(payload);
        }
        try pack.sync();
    }

    var pack: Pack = try tree.open(arena, false);
    defer pack.deinit();
    const scratch = try arena.alloc(u8, max_payload_size);
    var window: Window = .empty;
    for (0..24) |step| {
        const index = (step * 137) % count;
        const payload = payloads[index * payload_size ..][0..payload_size];
        const bytes = try pack.readWindow(digests[index], scratch, &window);
        try testing.expectEqualSlices(u8, payload, bytes);
    }
    try testing.expectEqual(@as(u32, 64), window.len);

    const order = try arena.alloc(u32, count);
    for (order, 0..) |*slot, index| slot.* = @intCast(index);
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const random = prng.random();
    random.shuffle(u32, order);
    for (order) |entry| {
        const index: usize = @intCast(entry);
        const payload = payloads[index * payload_size ..][0..payload_size];
        const bytes = try pack.readWindow(digests[index], scratch, &window);
        try testing.expectEqualSlices(u8, payload, bytes);
        try testing.expect(window.start <= pack.end);
        try testing.expect(@as(u64, window.len) <= pack.end - window.start);
    }
}

test "readWindow handles boundary and oversized payloads" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const sizes = [_]usize{ 1, 4096, 65536, 128 * 1024 };
    var payloads: [sizes.len][]u8 = undefined;
    var digests: [sizes.len]Digest = undefined;
    for (&payloads, sizes, 0..) |*payload, size, index| {
        payload.* = try arena.alloc(u8, size);
        const fill: u8 = @intCast(index + 1);
        @memset(payload.*, fill);
    }
    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        for (&payloads, &digests) |payload, *digest| digest.* = try pack.put(payload);
        try pack.sync();
    }

    var pack: Pack = try tree.open(arena, false);
    defer pack.deinit();
    const scratch = try arena.alloc(u8, max_payload_size);
    var window: Window = .empty;
    for (&payloads, &digests) |payload, digest| {
        const bytes = try pack.readWindow(digest, scratch, &window);
        try testing.expectEqualSlices(u8, payload, bytes);
        try testing.expect(window.start <= pack.end);
        try testing.expect(@as(u64, window.len) <= pack.end - window.start);
        try testing.expect(@as(usize, window.len) <= scratch.len);
    }
    window = .empty;
    const last = sizes.len - 1;
    const bytes = try pack.readWindow(digests[last], scratch, &window);
    try testing.expectEqualSlices(u8, payloads[last], bytes);
    try testing.expectEqual(pack.end, window.start + @as(u64, window.len));
}

test "readWindow falls back within a small caller scratch" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const sizes = [_]usize{ 3, 16, 7, 12, 1 };
    var payloads: [sizes.len][]u8 = undefined;
    var digests: [sizes.len]Digest = undefined;
    for (&payloads, sizes, 0..) |*payload, size, index| {
        payload.* = try arena.alloc(u8, size);
        const fill: u8 = @intCast(index + 1);
        @memset(payload.*, fill);
    }
    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        for (&payloads, &digests) |payload, *digest| digest.* = try pack.put(payload);
        try pack.sync();
    }

    var pack: Pack = try tree.open(arena, false);
    defer pack.deinit();
    const scratch = try arena.alloc(u8, 16);
    var window: Window = .empty;
    for (&payloads, &digests) |payload, digest| {
        const bytes = try pack.readWindow(digest, scratch, &window);
        try testing.expectEqualSlices(u8, payload, bytes);
        try testing.expect(@as(usize, window.len) <= scratch.len);
        try testing.expect(window.start <= pack.end);
        try testing.expect(@as(u64, window.len) <= pack.end - window.start);
    }
    var tiny: [8]u8 = undefined;
    try testing.expectError(
        error.BufferTooSmall,
        pack.readWindow(digests[1], &tiny, &window),
    );
}

test "buffered open truncates only verified trailing partial records" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const count: usize = 1500;
    const payload_size: usize = 8;
    const payloads = try arena.alloc(u8, count * payload_size);
    const digests = try arena.alloc(Digest, count);
    {
        var pack: Pack = try tree.open(arena, true);
        defer pack.deinit();
        for (0..count) |index| {
            const payload = payloads[index * payload_size ..][0..payload_size];
            mem.writeInt(u32, payload[0..4], @intCast(index), .little);
            mem.writeInt(u32, payload[4..8], @intCast(index ^ 0xaa), .little);
            digests[index] = try pack.put(payload);
        }
        try pack.sync();
    }
    const original = try tree.readBytes();
    defer testing.allocator.free(original);

    var partial: [20]u8 = undefined;
    @memset(&partial, 0xab);
    {
        const file = try openPackFile(testing.io, tree.objects);
        defer file.close(testing.io);
        try file.writePositionalAll(testing.io, &partial, @intCast(original.len));
    }
    {
        var pack: Pack = try tree.open(arena, false);
        defer pack.deinit();
        try testing.expectEqual(count, pack.count());
        var scratch: [payload_size]u8 = undefined;
        var window: Window = .empty;
        const last = count - 1;
        const bytes = try pack.readWindow(digests[last], &scratch, &window);
        try testing.expectEqualSlices(
            u8,
            payloads[last * payload_size ..][0..payload_size],
            bytes,
        );
    }
    const truncated = try tree.readBytes();
    defer testing.allocator.free(truncated);
    try testing.expectEqualSlices(u8, original, truncated);

    const header_bytes: usize = @intCast(header_size);
    const record_size = header_bytes + payload_size;
    const damaged_offset = 1300 * record_size + header_bytes;
    {
        const file = try openPackFile(testing.io, tree.objects);
        defer file.close(testing.io);
        const flipped = [1]u8{original[damaged_offset] ^ 1};
        try file.writePositionalAll(testing.io, &flipped, @intCast(damaged_offset));
        try file.writePositionalAll(testing.io, &partial, @intCast(original.len));
    }
    const expected = try arena.alloc(u8, original.len + partial.len);
    @memcpy(expected[0..original.len], original);
    @memcpy(expected[original.len..], &partial);
    expected[damaged_offset] ^= 1;
    if (tree.open(arena, false)) |opened| {
        var pack = opened;
        pack.deinit();
        return error.TestExpectedError;
    } else |_| {}
    const rejected = try tree.readBytes();
    defer testing.allocator.free(rejected);
    try testing.expectEqualSlices(u8, expected, rejected);
}

test {
    _ = @import("pack_fault_test.zig");
}
