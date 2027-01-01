//! Durable batches in an existing, single-writer file.
//!
//! A record has a 20-byte header, a bounded payload, and a 12-byte commit
//! trailer. All integers are little-endian. A batch has 1...1024 changes,
//! paths have 1...4096 bytes, devices are 0...2, and payloads are at most 4
//! MiB. Update records use distinct magic and add a 25-byte cursor transition
//! inside that same payload bound. The header checksum covers its magic,
//! payload length, and change count; the commit checksum covers the whole
//! header and payload. Consequently a damaged length is corruption, not an
//! incomplete tail. Paths and entries in recovered changes borrow storage that
//! is valid only until `receiver.apply` or `receiver.update` returns. Recovery
//! rejects an update record when the receiver has no `update` method.
//!
//! `append` does not scan or repair the existing log. It requires exclusive
//! access to a fresh empty file or a clean boundary established by a successful
//! `recover` or previous successful `append`. It obtains EOF with `File.length`,
//! writes positionally, and syncs before returning success. After a failed
//! append other than a sync/writeback failure, the caller must successfully
//! `recover` before another append. `recover` syncs before reading or replaying,
//! stabilizing a complete but unsynced record left by process death. It then
//! scans and replays each complete batch in order. A short header or a record
//! shorter than its checksummed length is a torn tail; it is truncated and the
//! truncation is synced. A full-sized torn tail cannot be distinguished from
//! corruption, so recovery fails closed: malformed, checksum-failing, or invalid
//! records return `error.CorruptJournal` without truncation. Batches replayed
//! before a later error are not rolled back.
//!
//! The caller provides a regular, seekable file opened read/write and excludes
//! all concurrent writers and file-size changes. Success requires the filesystem
//! to honor positional writes and `durability.sync`; no directory is synced
//! because this API never creates or renames the file. A non-sync write error
//! can leave a partial batch; recovery determines what is present and removes
//! the tail before retrying. Any sync error, including deferred writeback failure,
//! is fatal for the file. Reopening or repeating recovery cannot repair it or
//! prove which writes reached stable storage; the caller must restore verified
//! data. Sync/writeback failures are outside the automatic recovery model.
//! CRC-32 detects accidental damage; this format is not authentication against
//! an adversary able to recompute checksums.

const std = @import("std");
const assert = std.debug.assert;
const Crc32 = std.hash.Crc32;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;

const durability = @import("durability.zig");
const types = @import("types.zig");
const Advance = types.Advance;
const Change = types.Change;
const Entry = types.Entry;

const record_magic = "SYNJNL01";
const update_magic = "SYNJNU01";
const commit_magic = "SYNJCMT1";
const header_size: u32 = 20;
const header_checksum_offset: u32 = 16;
const trailer_size: u32 = 12;
const record_overhead: u32 = header_size + trailer_size;
const payload_size_max: u32 = 4 * 1024 * 1024;
const changes_max: u32 = 1024;
const path_size_max: u32 = 4096;
const device_max: u8 = 2;
const change_overhead: u32 = 6;
const entry_size: u32 = 69;
const advance_size: u32 = 25;

const RecordKind = enum {
    plain,
    update,
};

const Header = struct {
    payload_size: u32,
    change_count: u32,
    kind: RecordKind,
};

const RecordStatus = enum {
    complete,
    incomplete,
};

/// Return the exact encoded size of one batch, including header and trailer.
/// Input validation is identical to `append`, so callers can enforce a size
/// bound without modifying either their index or the journal.
pub fn encodedSize(changes: []const Change) !u32 {
    return record_overhead + try encodedPayloadSize(changes);
}

/// Return the exact size of an atomic cursor update and its row changes.
/// The cursor prefix consumes part of the unchanged 4 MiB payload limit.
pub fn encodedUpdateSize(advance: Advance, changes: []const Change) !u32 {
    try validateUpdate(advance, changes);
    const changes_size = try encodedPayloadSize(changes);
    const payload_size = @as(u64, advance_size) + changes_size;
    if (payload_size > payload_size_max) return error.BatchTooLarge;
    return record_overhead + advance_size + changes_size;
}

/// Append one atomic batch at `File.length` and synchronize it before success.
///
/// The caller must establish a clean boundary as described above; this function
/// does not inspect existing records. Input validation finishes before the file
/// is modified. A non-sync error requires successful recovery before another
/// append; a sync/writeback error is fatal for the file as described above.
pub fn append(gpa: Allocator, io: Io, file: Io.File, changes: []const Change) !void {
    const record_size = try encodedSize(changes);
    const payload_size = record_size - record_overhead;
    const record = try gpa.alloc(u8, record_size);
    defer gpa.free(record);
    encodeRecord(record, changes, payload_size);
    try appendEncoded(io, file, record);
}

/// Append one cursor transition and its rows as a single atomic record.
/// Validation finishes before the file is modified; durability matches `append`.
pub fn appendUpdate(
    gpa: Allocator,
    io: Io,
    file: Io.File,
    advance: Advance,
    changes: []const Change,
) !void {
    const record_size = try encodedUpdateSize(advance, changes);
    const payload_size = record_size - record_overhead;
    const record = try gpa.alloc(u8, record_size);
    defer gpa.free(record);
    encodeUpdateRecord(record, advance, changes, payload_size);
    try appendEncoded(io, file, record);
}

/// Replay complete batches and remove an incomplete final record.
///
/// The file must be opened read/write. The initial sync surfaces deferred
/// writeback failure before any replay; such failure is fatal for the file.
/// `receiver.apply` and `receiver.update` must copy data needed after return.
pub fn recover(gpa: Allocator, io: Io, file: Io.File, receiver: anytype) !void {
    try recoverFrom(gpa, io, file, 0, receiver);
}

/// Recover only the journal suffix beginning at a verified snapshot boundary.
/// The prefix is neither scanned nor truncated. All other semantics are the
/// same as `recover`; an offset past EOF is `error.CorruptJournal`.
pub fn recoverFrom(
    gpa: Allocator,
    io: Io,
    file: Io.File,
    offset: u64,
    receiver: anytype,
) !void {
    try durability.sync(io, file);
    try scan(gpa, io, file, offset, receiver);
}

fn appendEncoded(io: Io, file: Io.File, record: []const u8) !void {
    const end = try file.length(io);
    try file.writePositionalAll(io, record, end);
    try durability.sync(io, file);
}

fn validateUpdate(advance: Advance, changes: []const Change) !void {
    if (advance.index_id == 0) return error.InvalidIndexId;
    if (changes.len == 0) return error.EmptyBatch;
    try types.validateBatch(advance.device, advance.previous, advance.sequence, changes);
}

fn encodedPayloadSize(changes: []const Change) !u32 {
    if (changes.len == 0) return error.EmptyBatch;
    if (changes.len > changes_max) return error.TooManyChanges;

    var payload_size: u64 = 0;
    for (changes) |change| {
        if (change.path.len == 0) return error.EmptyPath;
        if (change.path.len > path_size_max) return error.PathTooLong;
        if (change.device > device_max) return error.InvalidDevice;

        const optional_size: u32 = if (change.value == null) 0 else entry_size;
        payload_size += change_overhead + optional_size + change.path.len;
        if (payload_size > payload_size_max) return error.BatchTooLarge;
    }
    return @intCast(payload_size);
}

fn encodeRecord(record: []u8, changes: []const Change, payload_size: u32) void {
    var writer = encodeHeader(record, record_magic, changes, payload_size);
    for (changes) |change| encodeChange(&writer, change);
    encodeTrailer(&writer, record, payload_size);
}

fn encodeUpdateRecord(
    record: []u8,
    advance: Advance,
    changes: []const Change,
    payload_size: u32,
) void {
    var writer = encodeHeader(record, update_magic, changes, payload_size);
    encodeAdvance(&writer, advance);
    for (changes) |change| encodeChange(&writer, change);
    encodeTrailer(&writer, record, payload_size);
}

fn encodeHeader(
    record: []u8,
    magic: *const [8]u8,
    changes: []const Change,
    payload_size: u32,
) Io.Writer {
    assert(record.len == record_overhead + payload_size);
    assert(changes.len > 0);
    assert(changes.len <= changes_max);

    var writer: Io.Writer = .fixed(record);
    writer.writeAll(magic) catch unreachable;
    writer.writeInt(u32, payload_size, .little) catch unreachable;
    writer.writeInt(u32, @intCast(changes.len), .little) catch unreachable;
    const header_checksum = Crc32.hash(record[0..header_checksum_offset]);
    writer.writeInt(u32, header_checksum, .little) catch unreachable;
    return writer;
}

fn encodeTrailer(writer: *Io.Writer, record: []const u8, payload_size: u32) void {
    writer.writeAll(commit_magic) catch unreachable;
    const checksum = recordChecksum(
        record[0..header_size],
        record[header_size..][0..payload_size],
    );
    writer.writeInt(u32, checksum, .little) catch unreachable;
    assert(writer.buffered().len == record.len);
}

fn encodeAdvance(writer: *Io.Writer, advance: Advance) void {
    writer.writeByte(advance.device) catch unreachable;
    writer.writeInt(u64, advance.index_id, .little) catch unreachable;
    writer.writeInt(u64, advance.previous, .little) catch unreachable;
    writer.writeInt(u64, advance.sequence, .little) catch unreachable;
}

fn encodeChange(writer: *Io.Writer, change: Change) void {
    writer.writeInt(u32, @intCast(change.path.len), .little) catch unreachable;
    writer.writeByte(change.device) catch unreachable;
    writer.writeByte(if (change.value == null) 0 else 1) catch unreachable;
    if (change.value) |entry| encodeEntry(writer, entry);
    writer.writeAll(change.path) catch unreachable;
}

fn encodeEntry(writer: *Io.Writer, entry: Entry) void {
    const revision = entry.revision;
    writer.writeInt(u64, entry.sequence, .little) catch unreachable;
    writer.writeInt(u64, revision.version, .little) catch unreachable;
    writer.writeInt(u64, revision.size, .little) catch unreachable;
    writer.writeInt(i64, revision.mtime_ns, .little) catch unreachable;
    writer.writeInt(u32, revision.mode, .little) catch unreachable;
    writer.writeByte(if (revision.deleted) 1 else 0) catch unreachable;
    writer.writeAll(&revision.block_hash) catch unreachable;
}

fn scan(
    gpa: Allocator,
    io: Io,
    file: Io.File,
    start: u64,
    receiver: anytype,
) !void {
    const file_size = try file.length(io);
    if (start > file_size) return error.CorruptJournal;
    var offset = start;
    while (offset < file_size) {
        var header_bytes: [header_size]u8 = undefined;
        const header_read = try file.readPositionalAll(io, &header_bytes, offset);
        if (header_read < header_size) {
            try truncateTail(io, file, offset);
            break;
        }

        const header = try decodeHeader(&header_bytes);
        const record_size: u64 = record_overhead + header.payload_size;
        if (record_size > file_size - offset) {
            try truncateTail(io, file, offset);
            break;
        }

        const status = try scanRecord(
            gpa,
            io,
            file,
            offset,
            &header_bytes,
            header,
            receiver,
        );
        if (status == .incomplete) {
            try truncateTail(io, file, offset);
            break;
        }
        offset += record_size;
        assert(offset <= file_size);
    }
}

fn scanRecord(
    gpa: Allocator,
    io: Io,
    file: Io.File,
    offset: u64,
    header_bytes: *const [header_size]u8,
    header: Header,
    receiver: anytype,
) !RecordStatus {
    const tail_size: u32 = header.payload_size + trailer_size;
    const tail = try gpa.alloc(u8, tail_size);
    defer gpa.free(tail);

    const tail_offset: u64 = offset + header_size;
    const tail_read = try file.readPositionalAll(io, tail, tail_offset);
    if (tail_read < tail_size) return .incomplete;
    try decodeTrailer(header_bytes, tail, header.payload_size);

    const changes = try gpa.alloc(Change, header.change_count);
    defer gpa.free(changes);
    const payload = tail[0..header.payload_size];
    switch (header.kind) {
        .plain => {
            try decodePayload(payload, changes);
            try receiver.apply(changes);
        },
        .update => {
            const advance = try decodeUpdatePayload(payload, changes);
            try receiveUpdate(receiver, advance, changes);
        },
    }
    return .complete;
}

fn decodeHeader(bytes: *const [header_size]u8) !Header {
    const kind: RecordKind = if (mem.eql(u8, bytes[0..record_magic.len], record_magic))
        .plain
    else if (mem.eql(u8, bytes[0..update_magic.len], update_magic))
        .update
    else
        return error.CorruptJournal;
    const stored_checksum = mem.readInt(u32, bytes[16..20], .little);
    if (stored_checksum != Crc32.hash(bytes[0..header_checksum_offset])) {
        return error.CorruptJournal;
    }

    const payload_size = mem.readInt(u32, bytes[8..12], .little);
    const change_count = mem.readInt(u32, bytes[12..16], .little);
    if (payload_size > payload_size_max) return error.CorruptJournal;
    if (change_count == 0) return error.CorruptJournal;
    if (change_count > changes_max) return error.CorruptJournal;
    const prefix_size: u32 = if (kind == .update) advance_size else 0;
    if (payload_size < prefix_size) return error.CorruptJournal;
    if (payload_size - prefix_size < change_count * change_overhead) {
        return error.CorruptJournal;
    }
    return .{
        .payload_size = payload_size,
        .change_count = change_count,
        .kind = kind,
    };
}

fn decodeTrailer(
    header: *const [header_size]u8,
    tail: []const u8,
    payload_size: u32,
) !void {
    assert(tail.len == payload_size + trailer_size);
    const commit = tail[payload_size..][0..commit_magic.len];
    if (!mem.eql(u8, commit, commit_magic)) return error.CorruptJournal;

    const stored = mem.readInt(u32, tail[tail.len - 4 ..][0..4], .little);
    const expected = recordChecksum(header, tail[0..payload_size]);
    if (stored != expected) return error.CorruptJournal;
}

fn recordChecksum(header: []const u8, payload: []const u8) u32 {
    assert(header.len == header_size);
    var checksum: Crc32 = .init();
    checksum.update(header);
    checksum.update(payload);
    return checksum.final();
}

fn decodeUpdatePayload(payload: []const u8, changes: []Change) !Advance {
    if (payload.len < advance_size) return error.CorruptJournal;
    var reader: Io.Reader = .fixed(payload[0..advance_size]);
    const advance = try decodeAdvance(&reader);
    try decodePayload(payload[advance_size..], changes);
    validateUpdate(advance, changes) catch return error.CorruptJournal;
    return advance;
}

fn decodeAdvance(reader: *Io.Reader) !Advance {
    const device = reader.takeByte() catch return error.CorruptJournal;
    const index_id = reader.takeInt(u64, .little) catch return error.CorruptJournal;
    const previous = reader.takeInt(u64, .little) catch return error.CorruptJournal;
    const sequence = reader.takeInt(u64, .little) catch return error.CorruptJournal;
    return .{
        .device = device,
        .index_id = index_id,
        .previous = previous,
        .sequence = sequence,
    };
}

fn receiveUpdate(receiver: anytype, advance: Advance, changes: []const Change) !void {
    const Receiver = @TypeOf(receiver);
    const Owner = switch (@typeInfo(Receiver)) {
        .pointer => |pointer| pointer.child,
        else => Receiver,
    };
    if (@hasDecl(Owner, "update")) {
        try receiver.update(advance, changes);
    } else {
        return error.UpdateUnsupported;
    }
}

fn decodePayload(payload: []const u8, changes: []Change) !void {
    var reader: Io.Reader = .fixed(payload);
    for (changes) |*change| {
        const path_size = reader.takeInt(u32, .little) catch {
            return error.CorruptJournal;
        };
        if (path_size == 0) return error.CorruptJournal;
        if (path_size > path_size_max) return error.CorruptJournal;

        const device = reader.takeByte() catch return error.CorruptJournal;
        if (device > device_max) return error.CorruptJournal;
        const presence = reader.takeByte() catch return error.CorruptJournal;
        if (presence > 1) return error.CorruptJournal;

        var value: ?Entry = null;
        if (presence == 1) value = try decodeEntry(&reader);
        const path = reader.take(path_size) catch return error.CorruptJournal;
        change.* = .{ .path = path, .device = device, .value = value };
    }
    if (reader.seek != payload.len) return error.CorruptJournal;
}

fn decodeEntry(reader: *Io.Reader) !Entry {
    const sequence = reader.takeInt(u64, .little) catch {
        return error.CorruptJournal;
    };
    const version = reader.takeInt(u64, .little) catch {
        return error.CorruptJournal;
    };
    const size = reader.takeInt(u64, .little) catch {
        return error.CorruptJournal;
    };
    const mtime_ns = reader.takeInt(i64, .little) catch {
        return error.CorruptJournal;
    };
    const mode = reader.takeInt(u32, .little) catch {
        return error.CorruptJournal;
    };
    const deleted = reader.takeByte() catch return error.CorruptJournal;
    if (deleted > 1) return error.CorruptJournal;

    var block_hash: [32]u8 = undefined;
    reader.readSliceAll(&block_hash) catch return error.CorruptJournal;
    return .{
        .sequence = sequence,
        .revision = .{
            .version = version,
            .size = size,
            .mtime_ns = mtime_ns,
            .mode = mode,
            .deleted = deleted == 1,
            .block_hash = block_hash,
        },
    };
}

fn truncateTail(io: Io, file: Io.File, end: u64) !void {
    try file.setLength(io, end);
    try durability.sync(io, file);
}

test {
    _ = @import("journal_test.zig");
}
