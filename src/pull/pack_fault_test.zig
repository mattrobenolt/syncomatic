//! Independent record-format, recovery, compaction and injected-fault tests.
//!
//! Expected record bytes come from the wire description in this file, never
//! from production helpers: "SMO1", a little-endian u32 payload length, the
//! payload SHA-256, the little-endian CRC-32C of the first 40 header bytes and
//! the payload. The fixed "abc" record below was derived separately from that
//! description.

const std = @import("std");
const ArrayList = std.ArrayList;
const Sha256 = std.crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const crc32c = std.hash.crc.@"CRC-32/ISCSI";
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const io = testing.io;

const testingx = @import("testingx");

const pack_mod = @import("pack.zig");
const Digest = pack_mod.Digest;
const Marks = pack_mod.Marks;
const Pack = pack_mod.Pack;

const pack_filename = "history.pack";
const temp_filename = "history.pack.tmp";
const objects_dirname = "objects";
const record_magic = "SMO1";
const payload_size_max: u32 = 1024 * 1024;
const records_max: usize = 32768;
const digest_offset: usize = 8;
const checksum_offset: usize = 40;
const header_size: usize = 44;
const raw_file_limit: usize = 4 * 1024 * 1024;
const max_bytes_limit: u64 = 256 * 1024 * 1024;
const stale_floor: usize = 4096;

const abc_payload = "abc";
const abc_digest: Digest = testingx.hex(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
)[0..32].*;
const abc_record = testingx.hex(
    "534d4f3103000000" ++
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" ++
        "6348b7bb" ++
        "616263",
);

const OracleEntry = struct {
    digest: Digest,
    payload: []const u8,
};

fn oracleDigest(payload: []const u8) Digest {
    var digest: Digest = undefined;
    Sha256.hash(payload, &digest, .{});
    return digest;
}

fn oracleRecordSize(payload_size: usize) usize {
    return header_size + payload_size;
}

fn oracleWriteRecord(record: []u8, payload: []const u8) void {
    assert(record.len == oracleRecordSize(payload.len));
    const payload_size: u32 = @intCast(payload.len);
    @memcpy(record[0..4], record_magic);
    mem.writeInt(u32, record[4..8], payload_size, .little);
    const digest = oracleDigest(payload);
    @memcpy(record[digest_offset..checksum_offset], &digest);
    const checksum = crc32c.hash(record[0..checksum_offset]);
    mem.writeInt(u32, record[checksum_offset..header_size], checksum, .little);
    @memcpy(record[header_size..], payload);
}

fn oracleRecord(arena: Allocator, payload: []const u8) ![]u8 {
    const record = try arena.alloc(u8, oracleRecordSize(payload.len));
    oracleWriteRecord(record, payload);
    return record;
}

fn oracleFile(arena: Allocator, payloads: []const []const u8) ![]u8 {
    var size: usize = 0;
    for (payloads) |payload| size += oracleRecordSize(payload.len);
    const bytes = try arena.alloc(u8, size);
    var offset: usize = 0;
    for (payloads) |payload| {
        const record_size = oracleRecordSize(payload.len);
        oracleWriteRecord(bytes[offset..][0..record_size], payload);
        offset += record_size;
    }
    assert(offset == bytes.len);
    return bytes;
}

fn repairChecksum(record: []u8) void {
    const checksum = crc32c.hash(record[0..checksum_offset]);
    mem.writeInt(u32, record[checksum_offset..header_size], checksum, .little);
}

fn oracleParse(arena: Allocator, bytes: []const u8) ![]OracleEntry {
    var entries: ArrayList(OracleEntry) = .empty;
    var offset: usize = 0;
    while (offset < bytes.len) {
        if (bytes.len - offset < header_size) return error.TestUnexpectedResult;
        const record = bytes[offset..];
        if (!mem.eql(u8, record[0..4], record_magic)) return error.TestUnexpectedResult;
        const payload_size = mem.readInt(u32, record[4..8], .little);
        if (payload_size == 0) return error.TestUnexpectedResult;
        if (payload_size > payload_size_max) return error.TestUnexpectedResult;
        const record_size = oracleRecordSize(payload_size);
        if (record.len < record_size) return error.TestUnexpectedResult;
        const complete = record[0..record_size];
        const payload = complete[header_size..];
        const expected = try oracleRecord(arena, payload);
        if (!mem.eql(u8, complete, expected)) return error.TestUnexpectedResult;
        try entries.append(arena, .{
            .digest = oracleDigest(payload),
            .payload = payload,
        });
        offset += record_size;
    }
    return entries.toOwnedSlice(arena);
}

fn expectOnlyEntries(
    arena: Allocator,
    bytes: []const u8,
    expected_payloads: []const []const u8,
) !void {
    const entries = try oracleParse(arena, bytes);
    try testing.expectEqual(expected_payloads.len, entries.len);
    for (expected_payloads) |payload| {
        const digest = oracleDigest(payload);
        var found = false;
        for (entries) |entry| {
            if (mem.eql(u8, &entry.digest, &digest)) {
                try testing.expectEqualSlices(u8, payload, entry.payload);
                found = true;
                break;
            }
        }
        try testing.expect(found);
    }
}

const Fixture = struct {
    temporary: testing.TmpDir,
    objects: Io.Dir,
    memory: ArenaAllocator,

    fn init() !Fixture {
        var temporary = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer temporary.cleanup();
        try temporary.dir.createDirPath(io, objects_dirname);
        const objects = try temporary.dir.openDir(io, objects_dirname, .{
            .access_sub_paths = true,
            .iterate = true,
            .follow_symlinks = false,
        });
        return .{
            .temporary = temporary,
            .objects = objects,
            .memory = .init(testing.allocator),
        };
    }

    fn deinit(self: *Fixture) void {
        self.objects.close(io);
        self.memory.deinit();
        self.temporary.cleanup();
        self.* = undefined;
    }

    fn arena(self: *Fixture) Allocator {
        return self.memory.allocator();
    }
};

fn existsForTest(dir: Io.Dir, name: []const u8) !bool {
    _ = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => |other| return other,
    };
    return true;
}

fn writeRaw(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    try dir.writeFile(io, .{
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

fn readRaw(arena: Allocator, dir: Io.Dir, name: []const u8) ![]u8 {
    return dir.readFileAlloc(io, name, arena, .limited(raw_file_limit));
}

fn rawLength(dir: Io.Dir, name: []const u8) !u64 {
    const file = try dir.openFile(io, name, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    defer file.close(io);
    return file.length(io);
}

fn setRawLength(dir: Io.Dir, name: []const u8, length: u64) !void {
    const file = try dir.openFile(io, name, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    defer file.close(io);
    try file.setLength(io, length);
    try file.sync(io);
}

fn overwriteByte(dir: Io.Dir, name: []const u8, offset: u64, value: u8) !void {
    const file = try dir.openFile(io, name, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    defer file.close(io);
    const byte = [_]u8{value};
    try file.writePositionalAll(io, &byte, offset);
}

fn expectFailure(result: anytype) !void {
    if (result) |_| return error.TestExpectedError else |_| {}
}

fn expectOpenError(arena: Allocator, dir: Io.Dir, create: bool) !void {
    const result = Pack.open(arena, io, dir, create);
    if (result) |opened| {
        var pack = opened;
        pack.deinit();
        return error.TestExpectedError;
    } else |_| {}
}

fn expectOpenRejected(dir: Io.Dir, damaged: []const u8) !void {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try writeRaw(dir, pack_filename, damaged);
    try expectOpenError(arena_state.allocator(), dir, false);
    const actual = try readRaw(arena_state.allocator(), dir, pack_filename);
    try testing.expectEqualSlices(u8, damaged, actual);
}

fn putAll(pack: *Pack, arena: Allocator, payloads: []const []const u8) ![]Digest {
    const digests = try arena.alloc(Digest, payloads.len);
    for (payloads, digests) |payload, *digest| digest.* = try pack.put(payload);
    return digests;
}

fn seedPack(fixture: *Fixture, payloads: []const []const u8) ![]Digest {
    var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
    defer pack.deinit();
    const digests = try putAll(&pack, fixture.arena(), payloads);
    try pack.sync();
    return digests;
}

fn makeMarks(arena: Allocator, digests: []const Digest) !Marks {
    var marks: Marks = .init(arena);
    for (digests) |digest| try marks.put(digest, {});
    return marks;
}

fn readPayload(pack: *Pack, arena: Allocator, digest: Digest, expected: []const u8) !void {
    const scratch = try arena.alloc(u8, expected.len);
    const actual = try pack.read(digest, scratch);
    try testing.expectEqualSlices(u8, expected, actual);
}

fn expectTruncatedOpen(
    dir: Io.Dir,
    original: []const u8,
    payloads: []const []const u8,
    cut: usize,
) !void {
    try writeRaw(dir, pack_filename, original[0..cut]);
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var expected_count: usize = 0;
    var expected_end: usize = 0;
    var offset: usize = 0;
    for (payloads) |payload| {
        const record_size = oracleRecordSize(payload.len);
        if (cut < offset + record_size) break;
        expected_count += 1;
        expected_end = offset + record_size;
        offset += record_size;
    }
    var pack: Pack = try .open(arena, io, dir, false);
    defer pack.deinit();
    try testing.expectEqual(expected_count, pack.count());
    const actual = try readRaw(arena, dir, pack_filename);
    try testing.expectEqualSlices(u8, original[0..expected_end], actual);
    var scratch: [256]u8 = undefined;
    for (payloads, 0..) |payload, index| {
        const digest = oracleDigest(payload);
        if (index < expected_count) {
            const bytes = try pack.read(digest, scratch[0..]);
            try testing.expectEqualSlices(u8, payload, bytes);
        } else {
            try expectFailure(pack.read(digest, scratch[0..]));
        }
    }
}

const HeaderDamage = enum { magic, length_zero, length_large, length_huge, digest };

fn expectHeaderDamage(
    arena: Allocator,
    dir: Io.Dir,
    original: []const u8,
    record_offset: usize,
    damage: HeaderDamage,
) !void {
    const payload_size = mem.readInt(u32, original[record_offset + 4 ..][0..4], .little);
    const record_size = oracleRecordSize(payload_size);
    const damaged = try arena.dupe(u8, original);
    const record = damaged[record_offset..][0..record_size];
    switch (damage) {
        .magic => record[0] ^= 1,
        .length_zero => mem.writeInt(u32, record[4..8], 0, .little),
        .length_large => mem.writeInt(u32, record[4..8], payload_size_max + 1, .little),
        .length_huge => mem.writeInt(u32, record[4..8], 0xffff_ffff, .little),
        .digest => record[digest_offset] ^= 1,
    }
    repairChecksum(record);
    try expectOpenRejected(dir, damaged);
}

fn expectPayloadDamage(
    arena: Allocator,
    dir: Io.Dir,
    original: []const u8,
    record_offset: usize,
    payload_index: usize,
) !void {
    const payload_size = mem.readInt(u32, original[record_offset + 4 ..][0..4], .little);
    const record_size = oracleRecordSize(payload_size);
    const damaged = try arena.dupe(u8, original);
    const record = damaged[record_offset..][0..record_size];
    record[header_size + payload_index] ^= 1;
    try expectOpenRejected(dir, damaged);
}

const FaultKind = enum { file_sync, directory_sync, rename };
const FaultTiming = enum { before, after };
const FaultPoint = struct {
    kind: FaultKind,
    occurrence: u32,
    timing: FaultTiming,
};

const FaultCounts = struct {
    file_sync: u32 = 0,
    directory_sync: u32 = 0,
    rename: u32 = 0,

    fn record(self: *FaultCounts, kind: FaultKind) void {
        switch (kind) {
            .file_sync => self.file_sync += 1,
            .directory_sync => self.directory_sync += 1,
            .rename => self.rename += 1,
        }
    }
};

threadlocal var active_fault: ?*FaultIo = null;

const FaultIo = struct {
    base: Io,
    point: FaultPoint,
    vtable: Io.VTable,
    counts: [3]u32 = .{ 0, 0, 0 },
    triggered: bool = false,
    armed: bool = false,

    fn init(self: *FaultIo, base: Io, point: FaultPoint) void {
        self.* = .{ .base = base, .point = point, .vtable = base.vtable.* };
        self.vtable.fileSync = fileSync;
        self.vtable.dirRename = dirRename;
    }

    fn arm(self: *FaultIo) void {
        self.counts = .{ 0, 0, 0 };
        self.triggered = false;
        self.armed = true;
    }

    fn activate(self: *FaultIo) Io {
        assert(active_fault == null);
        active_fault = self;
        return .{ .userdata = self.base.userdata, .vtable = &self.vtable };
    }

    fn deactivate(self: *FaultIo) void {
        assert(active_fault == self);
        active_fault = null;
    }

    fn current(userdata: ?*anyopaque) *FaultIo {
        const self = active_fault.?;
        assert(userdata == self.base.userdata);
        return self;
    }

    fn isCut(self: *FaultIo, kind: FaultKind) bool {
        if (!self.armed) return false;
        const index: usize = @backingInt(kind);
        self.counts[index] += 1;
        return self.point.kind == kind and self.counts[index] == self.point.occurrence;
    }

    fn fileSync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = current(userdata);
        const stat = self.base.vtable.fileStat(userdata, file) catch return error.Unexpected;
        const kind: FaultKind = if (stat.kind == .directory) .directory_sync else .file_sync;
        const cut = self.isCut(kind);
        if (cut and self.point.timing == .before) {
            self.triggered = true;
            return error.Unexpected;
        }
        try self.base.vtable.fileSync(userdata, file);
        if (cut and self.point.timing == .after) {
            self.triggered = true;
            return error.Unexpected;
        }
    }

    fn dirRename(
        userdata: ?*anyopaque,
        old_dir: Io.Dir,
        old_path: []const u8,
        new_dir: Io.Dir,
        new_path: []const u8,
    ) Io.Dir.RenameError!void {
        const self = current(userdata);
        const cut = self.isCut(.rename);
        if (cut and self.point.timing == .before) {
            self.triggered = true;
            return error.Unexpected;
        }
        try self.base.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        if (cut and self.point.timing == .after) {
            self.triggered = true;
            return error.Unexpected;
        }
    }
};

const fault_stale_payload = "stale-before-compaction";
const fault_live_payload = "live-after-compaction";

fn seedCompactionFixture(fixture: *Fixture) !Marks {
    var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
    defer pack.deinit();
    _ = try pack.put(fault_stale_payload);
    const live_digest = try pack.put(fault_live_payload);
    try pack.sync();
    const live_digests = [_]Digest{live_digest};
    return makeMarks(fixture.arena(), &live_digests);
}

fn verifyCompactionRecovery(fixture: *Fixture, marks: *const Marks) !void {
    var pack: Pack = try .open(fixture.arena(), io, fixture.objects, false);
    defer pack.deinit();
    const count = pack.count();
    try testing.expect(count == 1 or count == 2);
    try readPayload(
        &pack,
        fixture.arena(),
        oracleDigest(fault_live_payload),
        fault_live_payload,
    );
    const reclaimed = try pack.compact(marks);
    try testing.expectEqual(count - 1, reclaimed);
    try testing.expectEqual(@as(usize, 1), pack.count());
    const raw = try readRaw(fixture.arena(), fixture.objects, pack_filename);
    const expected = [_][]const u8{fault_live_payload};
    try expectOnlyEntries(fixture.arena(), raw, &expected);
    var scratch: [64]u8 = undefined;
    try expectFailure(pack.read(oracleDigest(fault_stale_payload), scratch[0..]));
    const appended = try pack.put("after-recovery");
    try pack.sync();
    try readPayload(&pack, fixture.arena(), appended, "after-recovery");
}

fn expectCompactionFault(point: FaultPoint) !bool {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    var marks: Marks = try seedCompactionFixture(&fixture);
    defer marks.deinit();
    var fault: FaultIo = undefined;
    fault.init(io, point);
    var triggered = false;
    {
        const fault_io = fault.activate();
        defer fault.deactivate();
        var pack: Pack = try .open(fixture.arena(), fault_io, fixture.objects, false);
        defer pack.deinit();
        fault.arm();
        const result = pack.compact(&marks);
        if (fault.triggered) {
            triggered = true;
            if (result) |_| return error.TestExpectedError else |_| {}
        } else {
            const reclaimed = try result;
            try testing.expectEqual(@as(usize, 1), reclaimed);
        }
    }
    try verifyCompactionRecovery(&fixture, &marks);
    return triggered;
}

fn sweepCompactionFaults() !FaultCounts {
    const kinds = [_]FaultKind{ .file_sync, .directory_sync, .rename };
    const timings = [_]FaultTiming{ .before, .after };
    var counts: FaultCounts = .{};
    for (kinds) |kind| {
        var occurrence: u32 = 1;
        while (occurrence <= 8) : (occurrence += 1) {
            var any_triggered = false;
            for (timings) |timing| {
                const triggered = try expectCompactionFault(.{
                    .kind = kind,
                    .occurrence = occurrence,
                    .timing = timing,
                });
                if (triggered) {
                    any_triggered = true;
                    counts.record(kind);
                }
            }
            if (!any_triggered) break;
        }
    }
    return counts;
}

test "independent header oracle matches fixed SHA-256 and CRC-32C vectors" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectEqual(@as(u32, 0xe3069283), crc32c.hash("123456789"));
    const digest = oracleDigest(abc_payload);
    try testing.expectEqualSlices(u8, &abc_digest, &digest);
    const record = try oracleRecord(arena_state.allocator(), abc_payload);
    try testing.expectEqualSlices(u8, abc_record, record);
}

test "open fails without a pack and creates only on empty initialization" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    try expectOpenError(fixture.arena(), fixture.objects, false);
    try testing.expect(!try existsForTest(fixture.objects, pack_filename));
    var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
    defer pack.deinit();
    try testing.expectEqual(@as(usize, 0), pack.count());
    try testing.expectEqual(@as(u64, 0), try rawLength(fixture.objects, pack_filename));
    const digest = try pack.put(abc_payload);
    try testing.expectEqualSlices(u8, &abc_digest, &digest);
    try pack.sync();
    const raw = try readRaw(fixture.arena(), fixture.objects, pack_filename);
    try testing.expectEqualSlices(u8, abc_record, raw);
    const scratch = try fixture.arena().alloc(u8, abc_payload.len);
    const actual = try pack.read(digest, scratch);
    try testing.expectEqualStrings(abc_payload, actual);
    try expectFailure(pack.read(oracleDigest("missing"), scratch));
}

test "duplicate puts dedup in memory and across reopen" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "duplicate-me", "other-object" };
    const expected_digest = oracleDigest(payloads[0]);
    const expected_file = try oracleFile(fixture.arena(), &payloads);
    {
        var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
        defer pack.deinit();
        const first = try pack.put(payloads[0]);
        try testing.expectEqualSlices(u8, &expected_digest, &first);
        try testing.expectEqual(@as(usize, 1), pack.count());
        const repeated = try pack.put(payloads[0]);
        try testing.expectEqualSlices(u8, &first, &repeated);
        try testing.expectEqual(@as(usize, 1), pack.count());
        _ = try pack.put(payloads[1]);
        try testing.expectEqual(@as(usize, 2), pack.count());
        const after_other = try pack.put(payloads[0]);
        try testing.expectEqualSlices(u8, &first, &after_other);
        try testing.expectEqual(@as(usize, 2), pack.count());
        try pack.sync();
        const raw = try readRaw(fixture.arena(), fixture.objects, pack_filename);
        try testing.expectEqualSlices(u8, expected_file, raw);
    }
    var reopened: Pack = try .open(fixture.arena(), io, fixture.objects, false);
    defer reopened.deinit();
    try testing.expectEqual(@as(usize, 2), reopened.count());
    const before = try rawLength(fixture.objects, pack_filename);
    const again = try reopened.put(payloads[0]);
    try testing.expectEqualSlices(u8, &expected_digest, &again);
    try testing.expectEqual(@as(usize, 2), reopened.count());
    try testing.expectEqual(before, try rawLength(fixture.objects, pack_filename));
    const raw = try readRaw(fixture.arena(), fixture.objects, pack_filename);
    try testing.expectEqualSlices(u8, expected_file, raw);
}

test "truncation across every header and payload byte preserves the valid prefix" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "first", "second-payload" };
    const original = try oracleFile(fixture.arena(), &payloads);
    _ = try seedPack(&fixture, &payloads);
    const on_disk = try readRaw(fixture.arena(), fixture.objects, pack_filename);
    try testing.expectEqualSlices(u8, original, on_disk);
    var cut: usize = 0;
    while (cut <= original.len) : (cut += 1) {
        try expectTruncatedOpen(fixture.objects, original, &payloads, cut);
    }
    const tail_cut = original.len - 1;
    try writeRaw(fixture.objects, pack_filename, original[0..tail_cut]);
    {
        var arena_state: ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var pack: Pack = try .open(arena_state.allocator(), io, fixture.objects, false);
        defer pack.deinit();
        _ = try pack.put("after-cut");
        try pack.sync();
    }
    const recovered = try readRaw(fixture.arena(), fixture.objects, pack_filename);
    const expected_payloads = [_][]const u8{ payloads[0], "after-cut" };
    const expected = try oracleFile(fixture.arena(), &expected_payloads);
    try testing.expectEqualSlices(u8, expected, recovered);
}

test "single-bit corruption across complete records fails without rewriting bytes" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "alpha", "bravo-payload" };
    const original = try oracleFile(fixture.arena(), &payloads);
    _ = try seedPack(&fixture, &payloads);
    for (0..original.len) |byte_index| {
        const damaged = try fixture.arena().dupe(u8, original);
        damaged[byte_index] ^= 1;
        try expectOpenRejected(fixture.objects, damaged);
    }
}

test "corrupt earlier payload with incomplete last record leaves bytes untouched" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "earlier-payload", "final-payload" };
    const original = try oracleFile(fixture.arena(), &payloads);
    const first_size = oracleRecordSize(payloads[0].len);
    const damaged = try fixture.arena().dupe(u8, original);
    damaged[header_size] ^= 1;
    const incomplete_end = first_size + header_size + 1;
    try expectOpenRejected(fixture.objects, damaged[0..incomplete_end]);
}

test "compact rejects an absent live mark and preserves records" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "stale-object", "live-object" };
    var digests: []Digest = undefined;
    var before: []u8 = undefined;
    {
        var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
        defer pack.deinit();
        digests = try putAll(&pack, fixture.arena(), &payloads);
        try pack.sync();
        before = try readRaw(fixture.arena(), fixture.objects, pack_filename);
        const live_digests = [_]Digest{ digests[1], oracleDigest("absent-live-mark") };
        var marks: Marks = try makeMarks(fixture.arena(), &live_digests);
        defer marks.deinit();
        try expectFailure(pack.compact(&marks));
        try testing.expectEqual(@as(usize, 2), pack.count());
        const after = try readRaw(fixture.arena(), fixture.objects, pack_filename);
        try testing.expectEqualSlices(u8, before, after);
    }
    var reopened: Pack = try .open(fixture.arena(), io, fixture.objects, false);
    defer reopened.deinit();
    try testing.expectEqual(@as(usize, 2), reopened.count());
    try readPayload(&reopened, fixture.arena(), digests[0], payloads[0]);
    try readPayload(&reopened, fixture.arena(), digests[1], payloads[1]);
}

test "repaired checksum corruption of headers and payloads is rejected" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "alpha", "bravo-payload" };
    const original = try oracleFile(fixture.arena(), &payloads);
    _ = try seedPack(&fixture, &payloads);
    const first_size = oracleRecordSize(payloads[0].len);
    const offsets = [_]usize{ 0, first_size };
    const damages = [_]HeaderDamage{ .magic, .length_zero, .length_large, .length_huge, .digest };
    for (offsets) |offset| {
        for (damages) |damage| {
            try expectHeaderDamage(fixture.arena(), fixture.objects, original, offset, damage);
        }
    }
    try expectPayloadDamage(fixture.arena(), fixture.objects, original, 0, 0);
    try expectPayloadDamage(fixture.arena(), fixture.objects, original, 0, payloads[0].len - 1);
    try expectPayloadDamage(fixture.arena(), fixture.objects, original, first_size, 0);
    const second = first_size;
    const last_index = payloads[1].len - 1;
    try expectPayloadDamage(fixture.arena(), fixture.objects, original, second, last_index);
    const duplicate = try oracleFile(fixture.arena(), &.{ "alpha", "alpha" });
    try expectOpenRejected(fixture.objects, duplicate);
}

test "read verifies the payload hash after an external change" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payload = "verified-payload";
    const digest = oracleDigest(payload);
    {
        var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
        defer pack.deinit();
        try testing.expectEqualSlices(u8, &digest, &(try pack.put(payload)));
        try pack.sync();
        var scratch: [64]u8 = undefined;
        const before = try pack.read(digest, scratch[0..]);
        try testing.expectEqualSlices(u8, payload, before);
        try overwriteByte(fixture.objects, pack_filename, header_size, payload[0] ^ 1);
        try expectFailure(pack.read(digest, scratch[0..]));
    }
    const damaged = try readRaw(fixture.arena(), fixture.objects, pack_filename);
    try expectOpenRejected(fixture.objects, damaged);
}

test "stale temp is removed on open and never promoted as the pack" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "kept-one", "kept-two" };
    _ = try seedPack(&fixture, &payloads);
    const stale_payload = "from-temp";
    const stale_record = try oracleRecord(fixture.arena(), stale_payload);
    try writeRaw(fixture.objects, temp_filename, stale_record);
    {
        var arena_state: ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var pack: Pack = try .open(arena, io, fixture.objects, false);
        defer pack.deinit();
        try testing.expectEqual(@as(usize, 2), pack.count());
        try testing.expect(!try existsForTest(fixture.objects, temp_filename));
        var scratch: [64]u8 = undefined;
        for (payloads) |payload| {
            const actual = try pack.read(oracleDigest(payload), scratch[0..]);
            try testing.expectEqualSlices(u8, payload, actual);
        }
        try expectFailure(pack.read(oracleDigest(stale_payload), scratch[0..]));
    }
    var missing: Fixture = try .init();
    defer missing.deinit();
    try writeRaw(missing.objects, temp_filename, stale_record);
    try expectOpenError(missing.arena(), missing.objects, false);
    try testing.expect(!try existsForTest(missing.objects, pack_filename));
}

test "compaction replaces a stale temp and removes unreferenced records" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const payloads = [_][]const u8{ "stale-a", "live-b", "live-c", "stale-d" };
    var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
    defer pack.deinit();
    const digests = try putAll(&pack, fixture.arena(), &payloads);
    try pack.sync();
    const live_digests = [_]Digest{ digests[1], digests[2] };
    var marks: Marks = try makeMarks(fixture.arena(), &live_digests);
    defer marks.deinit();
    try writeRaw(fixture.objects, temp_filename, "stale temp bytes");
    try testing.expectEqual(@as(usize, 2), try pack.compact(&marks));
    try testing.expect(!try existsForTest(fixture.objects, temp_filename));
    try testing.expectEqual(@as(usize, 2), pack.count());
    try readPayload(&pack, fixture.arena(), digests[1], payloads[1]);
    try readPayload(&pack, fixture.arena(), digests[2], payloads[2]);
    var scratch: [64]u8 = undefined;
    try expectFailure(pack.read(digests[0], scratch[0..]));
    try expectFailure(pack.read(digests[3], scratch[0..]));
    const raw = try readRaw(fixture.arena(), fixture.objects, pack_filename);
    const expected = [_][]const u8{ payloads[1], payloads[2] };
    try expectOnlyEntries(fixture.arena(), raw, &expected);
}

test "compaction threshold is strictly above one quarter and retains refs" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const initial = [_][]const u8{ "a", "b", "c", "d" };
    var digests: []Digest = undefined;
    var appended: Digest = undefined;
    {
        var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
        defer pack.deinit();
        digests = try putAll(&pack, fixture.arena(), &initial);
        try pack.sync();
        const live_digests = [_]Digest{ digests[1], digests[2], digests[3] };
        var marks: Marks = try makeMarks(fixture.arena(), &live_digests);
        defer marks.deinit();
        const before = try readRaw(fixture.arena(), fixture.objects, pack_filename);
        try testing.expectEqual(@as(usize, 0), try pack.compact(&marks));
        const unchanged = try readRaw(fixture.arena(), fixture.objects, pack_filename);
        try testing.expectEqualSlices(u8, before, unchanged);
        _ = try pack.put("e");
        try pack.sync();
        try testing.expectEqual(@as(usize, 2), try pack.compact(&marks));
        try testing.expectEqual(@as(usize, 3), pack.count());
        const after = try readRaw(fixture.arena(), fixture.objects, pack_filename);
        const expected = [_][]const u8{ initial[1], initial[2], initial[3] };
        try expectOnlyEntries(fixture.arena(), after, &expected);
        try testing.expectEqual(@as(usize, 0), try pack.compact(&marks));
        const again = try readRaw(fixture.arena(), fixture.objects, pack_filename);
        try testing.expectEqualSlices(u8, after, again);
        appended = try pack.put("f");
        try pack.sync();
    }
    var reopened: Pack = try .open(fixture.arena(), io, fixture.objects, false);
    defer reopened.deinit();
    try testing.expectEqual(@as(usize, 4), reopened.count());
    try readPayload(&reopened, fixture.arena(), digests[1], initial[1]);
    try readPayload(&reopened, fixture.arena(), digests[2], initial[2]);
    try readPayload(&reopened, fixture.arena(), digests[3], initial[3]);
    try readPayload(&reopened, fixture.arena(), appended, "f");
    var scratch: [8]u8 = undefined;
    try expectFailure(reopened.read(digests[0], scratch[0..]));
}

test "compaction with empty marks reclaims every record and remains appendable" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    {
        var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
        defer pack.deinit();
        const payloads = [_][]const u8{ "one", "two" };
        const digests = try putAll(&pack, fixture.arena(), &payloads);
        try pack.sync();
        var marks: Marks = .init(fixture.arena());
        defer marks.deinit();
        try testing.expectEqual(@as(usize, 2), try pack.compact(&marks));
        try testing.expectEqual(@as(usize, 0), pack.count());
        try testing.expectEqual(@as(u64, 0), try rawLength(fixture.objects, pack_filename));
        var scratch: [16]u8 = undefined;
        try expectFailure(pack.read(digests[0], scratch[0..]));
        const appended = try pack.put("three");
        try pack.sync();
        try readPayload(&pack, fixture.arena(), appended, "three");
    }
    var reopened: Pack = try .open(fixture.arena(), io, fixture.objects, false);
    defer reopened.deinit();
    try testing.expectEqual(@as(usize, 1), reopened.count());
    try readPayload(&reopened, fixture.arena(), oracleDigest("three"), "three");
}

test "compaction rewrites at 4096 stale records below the byte ratio" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const live_payload = try fixture.arena().alloc(u8, 600_000);
    @memset(live_payload, 0xA5);
    var live_digest: Digest = undefined;
    var first_stale: Digest = undefined;
    {
        var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
        defer pack.deinit();
        live_digest = try pack.put(live_payload);
        var counter: u32 = 0;
        while (counter < stale_floor) : (counter += 1) {
            var payload: [4]u8 = undefined;
            mem.writeInt(u32, &payload, counter, .little);
            const digest = try pack.put(&payload);
            if (counter == 0) first_stale = digest;
        }
        try pack.sync();
        try testing.expectEqual(@as(usize, stale_floor + 1), pack.count());
        const stale_record_bytes: u64 = @intCast(oracleRecordSize(4));
        const stale_bytes = stale_record_bytes * stale_floor;
        const live_bytes: u64 = @intCast(oracleRecordSize(live_payload.len));
        const before_length = try rawLength(fixture.objects, pack_filename);
        try testing.expectEqual(live_bytes + stale_bytes, before_length);
        try testing.expect(stale_bytes * 4 <= before_length);
        const live_digests = [_]Digest{live_digest};
        var marks: Marks = try makeMarks(fixture.arena(), &live_digests);
        defer marks.deinit();
        try testing.expectEqual(@as(usize, stale_floor), try pack.compact(&marks));
        try testing.expectEqual(@as(usize, 1), pack.count());
        try testing.expectEqual(live_bytes, try rawLength(fixture.objects, pack_filename));
        try readPayload(&pack, fixture.arena(), live_digest, live_payload);
        var scratch: [4]u8 = undefined;
        try expectFailure(pack.read(first_stale, scratch[0..]));
    }
    var reopened: Pack = try .open(fixture.arena(), io, fixture.objects, false);
    defer reopened.deinit();
    try testing.expectEqual(@as(usize, 1), reopened.count());
    try readPayload(&reopened, fixture.arena(), live_digest, live_payload);
}

test "payload and record bounds accept maxima and reject overflow" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
    defer pack.deinit();
    try expectFailure(pack.put(""));
    try testing.expectEqual(@as(usize, 0), pack.count());
    const maximum_size: usize = payload_size_max;
    const maximum = try fixture.arena().alloc(u8, maximum_size);
    @memset(maximum, 0x5A);
    const digest = try pack.put(maximum);
    const expected_digest = oracleDigest(maximum);
    try testing.expectEqualSlices(u8, &expected_digest, &digest);
    try pack.sync();
    const oversized = try fixture.arena().alloc(u8, maximum_size + 1);
    @memset(oversized, 0x5B);
    try expectFailure(pack.put(oversized));
    try testing.expectEqual(@as(usize, 1), pack.count());
    const expected_length: u64 = @intCast(oracleRecordSize(maximum_size));
    try testing.expectEqual(expected_length, try rawLength(fixture.objects, pack_filename));
    try readPayload(&pack, fixture.arena(), digest, maximum);
}

test "oversized pack file is rejected without truncation" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    {
        var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
        defer pack.deinit();
        _ = try pack.put("within-budget");
        try pack.sync();
    }
    const oversized_length: u64 = max_bytes_limit + 1;
    try setRawLength(fixture.objects, pack_filename, oversized_length);
    try expectOpenError(fixture.arena(), fixture.objects, false);
    try testing.expectEqual(oversized_length, try rawLength(fixture.objects, pack_filename));
}

test "record count bound accepts 32768 distinct objects and rejects one more" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    var pack: Pack = try .open(fixture.arena(), io, fixture.objects, true);
    defer pack.deinit();
    var last_payload: [4]u8 = undefined;
    var last_digest: Digest = undefined;
    var counter: u32 = 0;
    while (counter < records_max) : (counter += 1) {
        mem.writeInt(u32, &last_payload, counter, .little);
        last_digest = try pack.put(&last_payload);
    }
    try pack.sync();
    try testing.expectEqual(records_max, pack.count());
    const full_length = try rawLength(fixture.objects, pack_filename);
    var overflow_payload: [4]u8 = undefined;
    mem.writeInt(u32, &overflow_payload, @intCast(records_max), .little);
    try expectFailure(pack.put(&overflow_payload));
    try testing.expectEqual(records_max, pack.count());
    try testing.expectEqual(full_length, try rawLength(fixture.objects, pack_filename));
    const expected_bytes: u64 = @intCast(records_max * oracleRecordSize(4));
    try testing.expectEqual(expected_bytes, full_length);
    var scratch: [4]u8 = undefined;
    const actual = try pack.read(last_digest, scratch[0..]);
    try testing.expectEqualSlices(u8, &last_payload, actual);
}

test "sync failure injection poisons the handle and preserves complete records" {
    const timings = [_]FaultTiming{ .before, .after };
    for (timings) |timing| {
        var fixture: Fixture = try .init();
        defer fixture.deinit();
        var fault: FaultIo = undefined;
        fault.init(io, .{ .kind = .file_sync, .occurrence = 1, .timing = timing });
        {
            const fault_io = fault.activate();
            defer fault.deactivate();
            var pack: Pack = try .open(fixture.arena(), fault_io, fixture.objects, true);
            defer pack.deinit();
            _ = try pack.put("sync-subject");
            fault.arm();
            const result = pack.sync();
            try testing.expect(fault.triggered);
            if (result) |_| return error.TestExpectedError else |_| {}
        }
        var reopened: Pack = try .open(fixture.arena(), io, fixture.objects, false);
        defer reopened.deinit();
        try testing.expectEqual(@as(usize, 1), reopened.count());
        try readPayload(&reopened, fixture.arena(), oracleDigest("sync-subject"), "sync-subject");
        try reopened.sync();
    }
}

test "compaction sync and rename faults recover a complete old or new pack" {
    const counts = try sweepCompactionFaults();
    try testing.expect(counts.file_sync > 0);
    try testing.expect(counts.directory_sync > 0);
    try testing.expect(counts.rename > 0);
}
