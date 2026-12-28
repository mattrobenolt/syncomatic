//! Streaming snapshots of the visible, sorted index state.
//!
//! A 28-byte header contains magic, a format version, the payload length, a
//! header CRC-32C, and a payload CRC-32C. The header checksum covers every
//! preceding header byte, including the length, so `endOffset` can find the
//! journal boundary without scanning the payload. The payload checksum covers
//! every payload byte. All integers are little-endian. Trailing bytes are
//! outside the snapshot and are deliberately accepted.
//!
//! Each payload group stores a little-endian u16 shared-prefix length against
//! the previous path, a nonempty u16 suffix length, and only that suffix. The
//! first path has no predecessor and therefore has a zero prefix. Groups also
//! store their exact distinct revisions, three device slots, and the sequences
//! of present devices. Slot 3 means absent; slots 0...2 select a group
//! revision. A deleted revision is present data and therefore survives, while
//! a path with no visible devices is not written. Readers reject truncation,
//! invalid path bounds, noncanonical groups, unsorted paths,
//! malformed values, and checksum damage as `error.CorruptSnapshot`. The
//! caller discards the partially filled index after any read error.
//!
//! The writer requires a fresh empty file and does not sync it. Both sides use
//! one bounded file buffer and fixed-size group storage; neither allocates in
//! proportion to the snapshot. CRC-32C detects accidental damage, not
//! malicious modification by an attacker able to recompute it.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const maxInt = std.math.maxInt;
const mem = std.mem;
const Allocator = mem.Allocator;

const stdx = @import("stdx");
const crc32c = stdx.hash.crc32c;

const Index = @import("Index.zig");
const types = @import("types.zig");
const Entry = types.Entry;
const Revision = types.Revision;
const Visit = types.Visit;

const snapshot_magic = "SYNSNP01";
const snapshot_version: u32 = 3;
const header_size: u32 = 28;
const header_checksum_offset: u32 = 24;
const payload_size_max: u64 = maxInt(u64) - @as(u64, header_size);
const io_buffer_size: u32 = 64 * 1024;
const path_size_max: u32 = 4096;
const device_count: u8 = 3;
const absent_slot: u8 = device_count;

const Header = struct {
    payload_size: u64,
    payload_checksum: u32,

    fn end(self: *const Header) u64 {
        return @as(u64, header_size) + self.payload_size;
    }
};

/// Write a complete snapshot at offset zero and return its exclusive end.
/// The file must be empty. Publication owns syncing and renaming the file.
pub fn write(io: Io, file: Io.File, gpa: Allocator, index: *const Index) !u64 {
    if (try file.length(io) != 0) return error.NonEmptyFile;

    const buffer = try gpa.alloc(u8, io_buffer_size);
    defer gpa.free(buffer);

    var file_writer: Io.File.Writer = .init(file, io, buffer);
    const placeholder: [header_size]u8 = @splat(0);
    try file_writer.interface.writeAll(&placeholder);

    var payload: PayloadWriter = .init(&file_writer.interface);
    var groups: GroupWriter = .init(&payload);
    index.scan("", groups.visitor());
    try groups.finish();
    try file_writer.interface.flush();

    const header = encodeHeader(payload.size, payload.checksum);
    try file.writePositionalAll(io, &header, 0);
    return @as(u64, header_size) + payload.size;
}

/// Fill a fresh index through its sorted bulk-loading interface.
/// Bytes after the returned offset are not interpreted as snapshot data.
pub fn read(io: Io, file: Io.File, gpa: Allocator, out: *Index) !u64 {
    const header = try readHeader(io, file);
    const buffer = try gpa.alloc(u8, io_buffer_size);
    defer gpa.free(buffer);

    var file_reader: Io.File.Reader = .init(file, io, buffer);
    try file_reader.seekTo(header_size);
    var payload: PayloadReader = .init(&file_reader.interface, header.payload_size);

    var path_buffer: [path_size_max]u8 = undefined;
    var previous_size: u16 = 0;
    while (payload.remaining > 0) {
        try readGroup(&payload, out, &path_buffer, &previous_size);
    }

    if (payload.checksum != header.payload_checksum) {
        return error.CorruptSnapshot;
    }
    return header.end();
}

/// Validate only the header and its claimed extent, without reading payload.
pub fn endOffset(io: Io, file: Io.File) !u64 {
    const header = try readHeader(io, file);
    return header.end();
}

const WriteError = Io.Writer.Error || error{SnapshotTooLarge};

const PayloadWriter = struct {
    writer: *Io.Writer,
    checksum: u32,
    size: u64,

    fn init(writer: *Io.Writer) PayloadWriter {
        return .{ .writer = writer, .checksum = 0, .size = 0 };
    }

    fn writeAll(self: *PayloadWriter, bytes: []const u8) WriteError!void {
        if (bytes.len > payload_size_max - self.size) return error.SnapshotTooLarge;
        try self.writer.writeAll(bytes);
        self.checksum = crc32c.append(self.checksum, bytes);
        self.size += @intCast(bytes.len);
    }

    fn writeInt(self: *PayloadWriter, comptime T: type, value: T) WriteError!void {
        var bytes: [@sizeOf(T)]u8 = undefined;
        mem.writeInt(T, &bytes, value, .little);
        try self.writeAll(&bytes);
    }

    fn writeByte(self: *PayloadWriter, value: u8) WriteError!void {
        try self.writeAll(&.{value});
    }
};

const Group = struct {
    path: [path_size_max]u8,
    path_size: u16,
    shared_size: u16,
    entries: [device_count]?Entry,

    const empty: Group = .{
        .path = undefined,
        .path_size = 0,
        .shared_size = 0,
        .entries = @splat(null),
    };
};

const GroupWriter = struct {
    payload: *PayloadWriter,
    group: Group,
    phase: enum { empty, collecting },
    failure: ?WriteError,

    fn init(payload: *PayloadWriter) GroupWriter {
        return .{
            .payload = payload,
            .group = .empty,
            .phase = .empty,
            .failure = null,
        };
    }

    fn visitor(self: *GroupWriter) Visit {
        return .{ .context = self, .callback = callback };
    }

    fn callback(context: *anyopaque, path: []const u8, device: u8, entry: *const Entry) void {
        const self: *GroupWriter = @ptrCast(@alignCast(context));
        if (self.failure != null) return;
        self.add(path, device, entry) catch |err| {
            self.failure = err;
        };
    }

    fn add(self: *GroupWriter, path: []const u8, device: u8, entry: *const Entry) WriteError!void {
        assert(path.len > 0);
        assert(path.len <= path_size_max);
        assert(device < device_count);
        var shared_size: u16 = 0;
        if (self.phase == .collecting) {
            const previous = self.group.path[0..self.group.path_size];
            if (!mem.eql(u8, previous, path)) {
                shared_size = sharedPrefixSize(previous, path);
                try self.flush();
            }
        }
        if (self.phase == .empty) {
            @memcpy(self.group.path[0..path.len], path);
            self.group.path_size = @intCast(path.len);
            self.group.shared_size = shared_size;
            self.group.entries = @splat(null);
            self.phase = .collecting;
        }
        self.group.entries[device] = entry.*;
    }

    fn flush(self: *GroupWriter) WriteError!void {
        if (self.phase == .empty) return;
        try writeGroup(self.payload, &self.group);
        self.phase = .empty;
    }

    fn finish(self: *GroupWriter) WriteError!void {
        if (self.failure) |err| return err;
        try self.flush();
        assert(self.phase == .empty);
    }
};

fn writeGroup(payload: *PayloadWriter, group: *const Group) WriteError!void {
    var revisions: [device_count]Revision = undefined;
    var slots: [device_count]u8 = @splat(absent_slot);
    var revision_count: u8 = 0;
    for (group.entries, 0..) |value, device| {
        const entry = value orelse continue;
        const slot = findRevision(&revisions, revision_count, &entry.revision) orelse blk: {
            assert(revision_count < device_count);
            revisions[revision_count] = entry.revision;
            revision_count += 1;
            break :blk revision_count - 1;
        };
        slots[device] = slot;
    }
    assert(revision_count > 0);
    assert(group.shared_size < group.path_size);
    const suffix_size = group.path_size - group.shared_size;

    try payload.writeInt(u16, group.shared_size);
    try payload.writeInt(u16, suffix_size);
    try payload.writeByte(revision_count);
    try payload.writeAll(&slots);
    for (revisions[0..revision_count]) |*revision| try writeRevision(payload, revision);
    for (group.entries) |value| {
        if (value) |entry| try payload.writeInt(u64, entry.sequence);
    }
    try payload.writeAll(group.path[group.shared_size..group.path_size]);
}

fn sharedPrefixSize(previous: []const u8, next: []const u8) u16 {
    assert(previous.len <= path_size_max);
    assert(next.len <= path_size_max);
    return @intCast(mem.findDiff(u8, previous, next) orelse previous.len);
}

fn findRevision(
    revisions: *const [device_count]Revision,
    revision_count: u8,
    wanted: *const Revision,
) ?u8 {
    for (revisions[0..revision_count], 0..) |*revision, slot| {
        if (wanted.eql(revision)) return @intCast(slot);
    }
    return null;
}

fn writeRevision(payload: *PayloadWriter, revision: *const Revision) WriteError!void {
    try payload.writeInt(u64, revision.version);
    try payload.writeInt(u64, revision.size);
    try payload.writeInt(i64, revision.mtime_ns);
    try payload.writeInt(u32, revision.mode);
    try payload.writeByte(if (revision.deleted) 1 else 0);
    try payload.writeAll(&revision.block_hash);
}

const PayloadReader = struct {
    reader: *Io.Reader,
    checksum: u32,
    remaining: u64,

    fn init(reader: *Io.Reader, size: u64) PayloadReader {
        return .{ .reader = reader, .checksum = 0, .remaining = size };
    }

    fn readAll(self: *PayloadReader, bytes: []u8) !void {
        if (bytes.len > self.remaining) return error.CorruptSnapshot;
        self.reader.readSliceAll(bytes) catch |err| return switch (err) {
            error.EndOfStream => error.CorruptSnapshot,
            error.ReadFailed => error.ReadFailed,
        };
        self.remaining -= @intCast(bytes.len);
        self.checksum = crc32c.append(self.checksum, bytes);
    }

    fn readInt(self: *PayloadReader, comptime T: type) !T {
        var bytes: [@sizeOf(T)]u8 = undefined;
        try self.readAll(&bytes);
        return mem.readInt(T, &bytes, .little);
    }
};

fn readGroup(
    payload: *PayloadReader,
    out: *Index,
    path_buffer: *[path_size_max]u8,
    previous_size: *u16,
) !void {
    const shared_size = try payload.readInt(u16);
    const suffix_size = try payload.readInt(u16);
    if (shared_size > previous_size.*) return error.CorruptSnapshot;
    if (suffix_size == 0) return error.CorruptSnapshot;
    if (suffix_size > path_size_max - shared_size) return error.CorruptSnapshot;
    const path_size = @as(u32, shared_size) + suffix_size;
    const revision_count = try payload.readInt(u8);
    if (revision_count == 0) return error.CorruptSnapshot;
    if (revision_count > device_count) return error.CorruptSnapshot;

    var slots: [device_count]u8 = undefined;
    try payload.readAll(&slots);
    try validateSlots(&slots, revision_count);

    var revisions: [device_count]Revision = undefined;
    for (revisions[0..revision_count]) |*revision| {
        revision.* = try readRevision(payload);
    }
    try validateRevisions(revisions[0..revision_count]);

    var entries: [device_count]?Entry = @splat(null);
    for (slots, 0..) |slot, device| {
        if (slot == absent_slot) continue;
        entries[device] = .{
            .revision = revisions[slot],
            .sequence = try payload.readInt(u64),
        };
    }

    const suffix = path_buffer[shared_size..path_size];
    try payload.readAll(suffix);
    const path = path_buffer[0..path_size];
    out.append(path, entries) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.CorruptSnapshot,
    };
    previous_size.* = @intCast(path_size);
}

fn validateSlots(slots: *const [device_count]u8, revision_count: u8) !void {
    for (slots) |slot| {
        if (slot == absent_slot) continue;
        if (slot >= revision_count) return error.CorruptSnapshot;
    }
    for (0..revision_count) |raw_revision| {
        const revision: u8 = @intCast(raw_revision);
        var references: u8 = 0;
        for (slots) |slot| {
            if (slot == revision) references += 1;
        }
        if (references == 0) return error.CorruptSnapshot;
    }
}

fn validateRevisions(revisions: []const Revision) !void {
    for (revisions, 0..) |*revision, index| {
        for (revisions[0..index]) |*previous| {
            if (revision.eql(previous)) return error.CorruptSnapshot;
        }
    }
}

fn readRevision(payload: *PayloadReader) !Revision {
    const version = try payload.readInt(u64);
    const size = try payload.readInt(u64);
    const mtime_ns = try payload.readInt(i64);
    const mode = try payload.readInt(u32);
    const deleted = try payload.readInt(u8);
    if (deleted > 1) return error.CorruptSnapshot;

    var block_hash: [32]u8 = undefined;
    try payload.readAll(&block_hash);
    return .{
        .version = version,
        .size = size,
        .mtime_ns = mtime_ns,
        .mode = mode,
        .deleted = deleted == 1,
        .block_hash = block_hash,
    };
}

fn encodeHeader(payload_size: u64, payload_checksum: u32) [header_size]u8 {
    assert(payload_size <= payload_size_max);
    var bytes: [header_size]u8 = undefined;
    var writer: Io.Writer = .fixed(&bytes);
    writer.writeAll(snapshot_magic) catch unreachable;
    writer.writeInt(u32, snapshot_version, .little) catch unreachable;
    writer.writeInt(u64, payload_size, .little) catch unreachable;
    writer.writeInt(u32, payload_checksum, .little) catch unreachable;
    writer.writeInt(u32, crc32c.hash(bytes[0..header_checksum_offset]), .little) catch unreachable;
    assert(writer.buffered().len == header_size);
    return bytes;
}

fn readHeader(io: Io, file: Io.File) !Header {
    var bytes: [header_size]u8 = undefined;
    const count = try file.readPositionalAll(io, &bytes, 0);
    if (count != header_size) return error.CorruptSnapshot;
    if (!mem.eql(u8, bytes[0..snapshot_magic.len], snapshot_magic)) {
        return error.CorruptSnapshot;
    }
    if (mem.readInt(u32, bytes[8..12], .little) != snapshot_version) {
        return error.CorruptSnapshot;
    }
    const stored_checksum = mem.readInt(u32, bytes[24..28], .little);
    if (stored_checksum != crc32c.hash(bytes[0..header_checksum_offset])) {
        return error.CorruptSnapshot;
    }

    const payload_size = mem.readInt(u64, bytes[12..20], .little);
    const file_size = try file.length(io);
    if (file_size < header_size) return error.CorruptSnapshot;
    if (payload_size > file_size - header_size) return error.CorruptSnapshot;
    return .{
        .payload_size = payload_size,
        .payload_checksum = mem.readInt(u32, bytes[20..24], .little),
    };
}

test {
    _ = @import("snapshot_test.zig");
}
