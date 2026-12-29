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
//! An overlay has an 89-byte version-2 header with its own magic and version,
//! the base slot, exact base length and snapshot header CRC, payload length and
//! CRC, three fixed cursor slots, and a header CRC. Each cursor slot stores an
//! index ID and sequence; (0, 0) means absent. A zero ID with a nonzero
//! sequence, or a sequence beyond nonnegative i64, is corrupt. Version 1 is
//! rejected as `error.CorruptOverlay` because it has no cursor slots.
//!
//! The overlay payload reuses the group codec, but slot 3 is a removal and slot
//! 4 inherits the base device. Removal-only groups have zero revisions; an
//! all-inherited group is noncanonical. Every sorted delta path is written,
//! including paths with no visible devices. Overlay trailing bytes are the
//! journal boundary, and readers discard partial updates after errors.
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
const Change = types.Change;
const Entry = types.Entry;
const Revision = types.Revision;
const Visit = types.Visit;

const snapshot_magic = "SYNSNP01";
const snapshot_version: u32 = 3;
const header_size: u32 = 28;
const header_checksum_offset: u32 = 24;
const payload_size_max: u64 = maxInt(u64) - @as(u64, header_size);
const overlay_magic = "SYNOVL01";
const overlay_version: u32 = 2;
const overlay_header_size: u32 = 89;
const overlay_cursors_offset: u32 = 37;
const overlay_header_checksum_offset: u32 = 85;
const overlay_payload_size_max: u64 = maxInt(u64) - @as(u64, overlay_header_size);
const cursor_size: u32 = 2 * @sizeOf(u64);
const cursor_sequence_max: u64 = @intCast(maxInt(i64));
pub const overlay_encoded_size_max: u64 = 32 * 1024 * 1024;
pub const overlay_path_bytes_max: u64 = 32 * 1024 * 1024;
pub const overlay_path_count_max: u32 = 262_144;
const base_slot_count: u8 = 2;
const io_buffer_size: u32 = 64 * 1024;
const path_size_max: u32 = 4096;
const device_count: u8 = 3;
const absent_slot: u8 = device_count;
const inherit_slot: u8 = device_count + 1;

const Header = struct {
    payload_size: u64,
    payload_checksum: u32,
    checksum: u32,

    fn end(self: *const Header) u64 {
        return @as(u64, header_size) + self.payload_size;
    }
};

pub const Binding = struct {
    slot: u8,
    size: u64,
    /// The validated snapshot header CRC, which also binds the payload CRC.
    checksum: u32,
};

pub const OverlayInfo = struct {
    base: Binding,
    cursors: types.Cursors,
    end: u64,
};

const OverlayHeader = struct {
    base: Binding,
    cursors: types.Cursors,
    payload_size: u64,
    payload_checksum: u32,

    fn end(self: *const OverlayHeader) u64 {
        return @as(u64, overlay_header_size) + self.payload_size;
    }
};

const PayloadKind = enum {
    snapshot,
    overlay,
};

/// Write a complete snapshot at offset zero and return its exclusive end.
/// The file must be empty. Publication owns syncing and renaming the file.
pub fn write(io: Io, file: Io.File, gpa: Allocator, index: *const Index) !u64 {
    return writeSnapshot(io, file, gpa, index, null);
}

/// Write visible bulk state except for one caller-owned device slot.
/// Paths left without any visible device are omitted.
pub fn writeExcept(
    io: Io,
    file: Io.File,
    gpa: Allocator,
    index: *const Index,
    device: u8,
) !u64 {
    if (device >= device_count) return error.InvalidDevice;
    return writeSnapshot(io, file, gpa, index, device);
}

fn writeSnapshot(
    io: Io,
    file: Io.File,
    gpa: Allocator,
    index: *const Index,
    excluded_device: ?u8,
) !u64 {
    if (try file.length(io) != 0) return error.NonEmptyFile;

    const buffer = try gpa.alloc(u8, io_buffer_size);
    defer gpa.free(buffer);

    var file_writer: Io.File.Writer = .init(file, io, buffer);
    const placeholder: [header_size]u8 = @splat(0);
    try file_writer.interface.writeAll(&placeholder);

    var payload: PayloadWriter = .init(&file_writer.interface, payload_size_max);
    var groups: GroupWriter = .init(&payload, .snapshot, excluded_device);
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
        const group = try readGroup(&payload, &path_buffer, previous_size, .snapshot);
        const path = path_buffer[0..group.path_size];
        out.append(path, group.entries) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.CorruptSnapshot,
        };
        previous_size = group.path_size;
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

/// Bind an overlay to one exact, immutable snapshot file.
pub fn binding(io: Io, file: Io.File, slot: u8) !Binding {
    if (slot >= base_slot_count) return error.InvalidSlot;
    const header = try readHeader(io, file);
    const file_size = try file.length(io);
    if (file_size != header.end()) return error.CorruptSnapshot;
    return .{ .slot = slot, .size = file_size, .checksum = header.checksum };
}

/// Write only the sorted net delta at offset zero and return its exclusive end.
/// The file must be empty. Publication owns syncing and renaming the file.
pub fn writeOverlay(
    io: Io,
    file: Io.File,
    gpa: Allocator,
    index: *const Index,
    base: Binding,
) !u64 {
    const cursors: types.Cursors = @splat(null);
    return writeOverlayWithCursors(io, file, gpa, index, base, cursors);
}

/// Write a net delta together with all three durable device cursors.
/// Non-null cursors require a nonzero index ID and a nonnegative-i64 sequence.
pub fn writeOverlayWithCursors(
    io: Io,
    file: Io.File,
    gpa: Allocator,
    index: *const Index,
    base: Binding,
    cursors: types.Cursors,
) !u64 {
    if (try file.length(io) != 0) return error.NonEmptyFile;
    if (base.slot >= base_slot_count) return error.InvalidSlot;
    if (base.size < header_size) return error.InvalidBinding;
    try validateCursors(&cursors);

    const buffer = try gpa.alloc(u8, io_buffer_size);
    defer gpa.free(buffer);

    var file_writer: Io.File.Writer = .init(file, io, buffer);
    const placeholder: [overlay_header_size]u8 = @splat(0);
    try file_writer.interface.writeAll(&placeholder);

    var payload: PayloadWriter = .init(&file_writer.interface, overlay_payload_size_max);
    var groups: GroupWriter = .init(&payload, .overlay, null);
    var iterator = index.deltaIterator();
    while (iterator.next()) |item| try groups.addDelta(item.path, &item);
    try groups.finish();
    try file_writer.interface.flush();

    const header = encodeOverlayHeader(base, &cursors, payload.size, payload.checksum);
    try file.writePositionalAll(io, &header, 0);
    return @as(u64, overlay_header_size) + payload.size;
}

/// Validate an overlay header and its claimed extent, without reading payload.
/// Bytes after the returned offset belong to the unchanged journal.
pub fn overlayInfo(io: Io, file: Io.File) !OverlayInfo {
    const header = try readOverlayHeader(io, file);
    return .{ .base = header.base, .cursors = header.cursors, .end = header.end() };
}

/// Apply sorted overlay rows to an index whose base snapshot is already loaded.
/// The caller discards the partially updated index after any read error.
pub fn readOverlay(io: Io, file: Io.File, gpa: Allocator, index: *Index) !u64 {
    const header = try readOverlayHeader(io, file);
    const buffer = try gpa.alloc(u8, io_buffer_size);
    defer gpa.free(buffer);

    var file_reader: Io.File.Reader = .init(file, io, buffer);
    try file_reader.seekTo(overlay_header_size);
    var payload: PayloadReader = .init(&file_reader.interface, header.payload_size);

    var path_buffer: [path_size_max]u8 = undefined;
    var previous_path: [path_size_max]u8 = undefined;
    var previous_size: u16 = 0;
    var path_count: u32 = 0;
    var path_bytes: u64 = 0;
    while (payload.remaining > 0) {
        const group = try readOverlayGroup(&payload, &path_buffer, previous_size);
        const path = path_buffer[0..group.path_size];
        if (previous_size > 0) {
            const previous = previous_path[0..previous_size];
            if (mem.order(u8, previous, path) != .lt) return error.CorruptOverlay;
        }
        if (path_count >= overlay_path_count_max) return error.CheckpointRequired;
        const path_size: u64 = @intCast(path.len);
        if (path_size > overlay_path_bytes_max - path_bytes) return error.CheckpointRequired;
        path_count += 1;
        path_bytes += path_size;
        try applyOverlayGroup(index, path, &group);
        @memcpy(previous_path[0..path.len], path);
        previous_size = group.path_size;
    }

    if (payload.checksum != header.payload_checksum) return error.CorruptOverlay;
    return header.end();
}

fn applyOverlayGroup(index: *Index, path: []const u8, group: *const ParsedGroup) !void {
    var changes: [device_count]Change = undefined;
    var change_count: u8 = 0;
    for (0..device_count) |device_index| {
        const device: u8 = @intCast(device_index);
        if (group.inherited[device]) continue;
        changes[change_count] = .{
            .path = path,
            .device = device,
            .value = group.entries[device],
        };
        change_count += 1;
    }
    assert(change_count > 0);
    index.apply(changes[0..change_count]) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.CorruptOverlay,
    };
}

const WriteError = Io.Writer.Error || error{SnapshotTooLarge};

const PayloadWriter = struct {
    writer: *Io.Writer,
    checksum: u32,
    size: u64,
    size_max: u64,

    fn init(writer: *Io.Writer, size_max: u64) PayloadWriter {
        return .{ .writer = writer, .checksum = 0, .size = 0, .size_max = size_max };
    }

    fn writeAll(self: *PayloadWriter, bytes: []const u8) WriteError!void {
        if (bytes.len > self.size_max - self.size) return error.SnapshotTooLarge;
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
    inherited: [device_count]bool,

    const empty: Group = .{
        .path = undefined,
        .path_size = 0,
        .shared_size = 0,
        .entries = @splat(null),
        .inherited = @splat(false),
    };
};

const ParsedGroup = struct {
    path_size: u16,
    entries: [device_count]?Entry,
    inherited: [device_count]bool,
};

const GroupWriter = struct {
    payload: *PayloadWriter,
    group: Group,
    kind: PayloadKind,
    excluded_device: ?u8,
    phase: enum { empty, collecting },
    failure: ?WriteError,

    fn init(payload: *PayloadWriter, kind: PayloadKind, excluded_device: ?u8) GroupWriter {
        return .{
            .payload = payload,
            .group = .empty,
            .kind = kind,
            .excluded_device = excluded_device,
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
        if (self.excluded_device) |excluded| {
            if (device == excluded) return;
        }
        self.add(path, device, entry) catch |err| {
            self.failure = err;
        };
    }

    fn start(self: *GroupWriter, path: []const u8) WriteError!void {
        assert(path.len > 0);
        assert(path.len <= path_size_max);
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
            self.group.inherited = @splat(false);
            self.phase = .collecting;
        }
    }

    fn add(self: *GroupWriter, path: []const u8, device: u8, entry: *const Entry) WriteError!void {
        assert(self.kind == .snapshot);
        assert(device < device_count);
        try self.start(path);
        self.group.entries[device] = entry.*;
    }

    fn addDelta(
        self: *GroupWriter,
        path: []const u8,
        item: *const Index.DeltaItem,
    ) WriteError!void {
        assert(self.kind == .overlay);
        try self.start(path);
        for (0..device_count) |device_index| {
            const device: u8 = @intCast(device_index);
            self.group.entries[device] = item.entry(device);
            self.group.inherited[device] = item.inherits(device);
        }
    }

    fn flush(self: *GroupWriter) WriteError!void {
        if (self.phase == .empty) return;
        try writeGroup(self.payload, &self.group, self.kind);
        self.phase = .empty;
    }

    fn finish(self: *GroupWriter) WriteError!void {
        if (self.failure) |err| return err;
        try self.flush();
        assert(self.phase == .empty);
    }
};

fn writeGroup(payload: *PayloadWriter, group: *const Group, kind: PayloadKind) WriteError!void {
    var revisions: [device_count]Revision = undefined;
    var slots: [device_count]u8 = undefined;
    for (group.inherited, 0..) |inherited, device| {
        slots[device] = if (inherited) inherit_slot else absent_slot;
    }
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
    if (kind == .snapshot) assert(revision_count > 0);
    var override_count: u8 = 0;
    for (slots) |slot| {
        if (slot != inherit_slot) override_count += 1;
    }
    assert(override_count > 0);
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
    path_buffer: *[path_size_max]u8,
    previous_size: u16,
    kind: PayloadKind,
) !ParsedGroup {
    const shared_size = try payload.readInt(u16);
    const suffix_size = try payload.readInt(u16);
    if (shared_size > previous_size) return error.CorruptSnapshot;
    if (suffix_size == 0) return error.CorruptSnapshot;
    if (suffix_size > path_size_max - shared_size) return error.CorruptSnapshot;
    const path_size = @as(u32, shared_size) + suffix_size;
    const revision_count = try payload.readInt(u8);
    if (kind == .snapshot and revision_count == 0) return error.CorruptSnapshot;
    if (revision_count > device_count) return error.CorruptSnapshot;

    var slots: [device_count]u8 = undefined;
    try payload.readAll(&slots);
    try validateSlots(&slots, revision_count, kind);

    var revisions: [device_count]Revision = undefined;
    for (revisions[0..revision_count]) |*revision| {
        revision.* = try readRevision(payload);
    }
    try validateRevisions(revisions[0..revision_count]);

    var entries: [device_count]?Entry = @splat(null);
    var inherited: [device_count]bool = undefined;
    for (slots, 0..) |slot, device| {
        inherited[device] = slot == inherit_slot;
        if (slot >= absent_slot) continue;
        entries[device] = .{
            .revision = revisions[slot],
            .sequence = try payload.readInt(u64),
        };
    }

    const suffix = path_buffer[shared_size..path_size];
    try payload.readAll(suffix);
    return .{
        .path_size = @intCast(path_size),
        .entries = entries,
        .inherited = inherited,
    };
}

fn readOverlayGroup(
    payload: *PayloadReader,
    path_buffer: *[path_size_max]u8,
    previous_size: u16,
) !ParsedGroup {
    return readGroup(payload, path_buffer, previous_size, .overlay) catch |err| switch (err) {
        error.CorruptSnapshot => error.CorruptOverlay,
        else => |other| other,
    };
}

fn validateSlots(slots: *const [device_count]u8, revision_count: u8, kind: PayloadKind) !void {
    var override_count: u8 = 0;
    for (slots) |slot| {
        if (slot == absent_slot) {
            override_count += 1;
            continue;
        }
        if (kind == .overlay and slot == inherit_slot) continue;
        if (slot >= revision_count) return error.CorruptSnapshot;
        override_count += 1;
    }
    if (kind == .overlay and override_count == 0) return error.CorruptSnapshot;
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
        .checksum = stored_checksum,
    };
}

fn validateCursors(cursors: *const types.Cursors) !void {
    for (cursors.*) |value| {
        const cursor = value orelse continue;
        if (cursor.index_id == 0) return error.InvalidCursor;
        if (cursor.sequence > cursor_sequence_max) return error.InvalidCursor;
    }
}

fn decodeCursor(index_id: u64, sequence: u64) !?types.Cursor {
    if (sequence > cursor_sequence_max) return error.CorruptOverlay;
    if (index_id == 0) {
        if (sequence != 0) return error.CorruptOverlay;
        return null;
    }
    return .{ .index_id = index_id, .sequence = sequence };
}

fn encodeOverlayHeader(
    base: Binding,
    cursors: *const types.Cursors,
    payload_size: u64,
    payload_checksum: u32,
) [overlay_header_size]u8 {
    assert(base.slot < base_slot_count);
    assert(base.size >= header_size);
    assert(payload_size <= overlay_payload_size_max);
    var bytes: [overlay_header_size]u8 = undefined;
    var writer: Io.Writer = .fixed(&bytes);
    writer.writeAll(overlay_magic) catch unreachable;
    writer.writeInt(u32, overlay_version, .little) catch unreachable;
    writer.writeAll(&.{base.slot}) catch unreachable;
    writer.writeInt(u64, base.size, .little) catch unreachable;
    writer.writeInt(u32, base.checksum, .little) catch unreachable;
    writer.writeInt(u64, payload_size, .little) catch unreachable;
    writer.writeInt(u32, payload_checksum, .little) catch unreachable;
    for (cursors.*) |cursor| {
        const value: types.Cursor = cursor orelse .{ .index_id = 0, .sequence = 0 };
        writer.writeInt(u64, value.index_id, .little) catch unreachable;
        writer.writeInt(u64, value.sequence, .little) catch unreachable;
    }
    const header_checksum = crc32c.hash(bytes[0..overlay_header_checksum_offset]);
    writer.writeInt(u32, header_checksum, .little) catch unreachable;
    assert(writer.buffered().len == overlay_header_size);
    return bytes;
}

fn readOverlayHeader(io: Io, file: Io.File) !OverlayHeader {
    var bytes: [overlay_header_size]u8 = undefined;
    const count = try file.readPositionalAll(io, &bytes, 0);
    if (count != overlay_header_size) return error.CorruptOverlay;
    if (!mem.eql(u8, bytes[0..overlay_magic.len], overlay_magic)) return error.CorruptOverlay;
    if (mem.readInt(u32, bytes[8..12], .little) != overlay_version) return error.CorruptOverlay;
    const stored_checksum = mem.readInt(
        u32,
        bytes[overlay_header_checksum_offset..][0..4],
        .little,
    );
    if (stored_checksum != crc32c.hash(bytes[0..overlay_header_checksum_offset])) {
        return error.CorruptOverlay;
    }

    const base: Binding = .{
        .slot = bytes[12],
        .size = mem.readInt(u64, bytes[13..21], .little),
        .checksum = mem.readInt(u32, bytes[21..25], .little),
    };
    if (base.slot >= base_slot_count) return error.CorruptOverlay;
    if (base.size < header_size) return error.CorruptOverlay;
    var cursors: types.Cursors = undefined;
    for (&cursors, 0..) |*cursor, device| {
        const device_offset: u32 = @intCast(device);
        const offset = overlay_cursors_offset + device_offset * cursor_size;
        const index_id = mem.readInt(u64, bytes[offset..][0..8], .little);
        const sequence = mem.readInt(u64, bytes[offset + 8 ..][0..8], .little);
        cursor.* = try decodeCursor(index_id, sequence);
    }
    const payload_size = mem.readInt(u64, bytes[25..33], .little);
    const file_size = try file.length(io);
    if (file_size < overlay_header_size) return error.CorruptOverlay;
    if (payload_size > file_size - overlay_header_size) return error.CorruptOverlay;
    return .{
        .base = base,
        .cursors = cursors,
        .payload_size = payload_size,
        .payload_checksum = mem.readInt(u32, bytes[33..37], .little),
    };
}

test {
    _ = @import("snapshot_test.zig");
    _ = @import("overlay_test.zig");
}
