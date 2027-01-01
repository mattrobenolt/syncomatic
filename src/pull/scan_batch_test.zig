//! Batch persistence tests for complete, preflighted local scans.
//!
//! Fixtures use a real temporary History. Sync failures are injected through
//! an Io vtable wrapper so each durable write boundary is exercised directly.

const std = @import("std");
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const testingx = @import("testingx");

const History = @import("history.zig").History;
const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const mirror = @import("mirror.zig");

const test_local_id: [32]u8 = testingx.hex(
    "0101010101010101010101010101010101010101010101010101010101010101",
)[0..32].*;
const test_peer_id: [32]u8 = testingx.hex(
    "0202020202020202020202020202020202020202020202020202020202020202",
)[0..32].*;
const test_blocks = [_]bep.messages.BlockInfo{.{
    .offset = 0,
    .size = 3,
    .hash = testingx.hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
}};
const test_counters = [_]bep.messages.Counter{.{ .id = 7, .value = 9 }};

const Timing = enum { before, after };

const Fixture = struct {
    state: testing.TmpDir,
    share: testing.TmpDir,
    memory: ArenaAllocator,

    fn init() !Fixture {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer state.cleanup();
        var share = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer share.cleanup();
        try share.dir.createDirPath(testing.io, ".stfolder");
        return .{ .state = state, .share = share, .memory = .init(testing.allocator) };
    }

    fn deinit(self: *Fixture) void {
        self.memory.deinit();
        self.share.cleanup();
        self.state.cleanup();
        self.* = undefined;
    }

    fn arena(self: *Fixture) Allocator {
        return self.memory.allocator();
    }

    fn open(self: *Fixture, io: Io) !History {
        return .open(
            self.arena(),
            io,
            self.state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            self.share.dir,
        );
    }
};

fn testFile(name: []const u8, sequence: i64) FileInfo {
    return .{
        .name = name,
        .size = 3,
        .permissions = 0o640,
        .version = .{ .counters = &test_counters },
        .sequence = sequence,
        .block_size = 128 * 1024,
        .blocks = &test_blocks,
    };
}

fn testTombstone(name: []const u8, sequence: i64) FileInfo {
    var file = testFile(name, sequence);
    file.deleted = true;
    file.size = 0;
    file.permissions = 0;
    file.blocks = &.{};
    return file;
}

fn makeBatch(arena: Allocator, count: usize, first_sequence: i64) ![]FileInfo {
    const files = try arena.alloc(FileInfo, count);
    for (files, 0..) |*file, position| {
        const name = try arena.print("batch-{d:0>4}", .{position});
        file.* = testFile(name, first_sequence + @as(i64, @intCast(position)));
    }
    return files;
}

fn seed(history: *History) !void {
    try history.save(testFile("old-live", 1));
    try history.save(testTombstone("old-gone", 2));
    try mirror.replace(history, 77, 5, &.{testFile("remote", 5)});
}

fn expectBatchRows(rows: []const FileInfo, new_count: usize) !void {
    assert(rows.len >= new_count);
    var position: usize = 0;
    while (position < new_count) : (position += 1) {
        var storage: [32]u8 = undefined;
        const name = try mem.print(&storage, "batch-{d:0>4}", .{position});
        const file = rows[position];
        try testing.expectEqualStrings(name, file.name);
        const expected_sequence: i64 = 3 + @as(i64, @intCast(position));
        try testing.expectEqual(expected_sequence, file.sequence);
        try testing.expectEqual(@as(i64, 3), file.size);
        try testing.expect(!file.deleted);
        try testing.expectEqual(@as(u64, 9), file.version.?.counters[0].value);
        try testing.expectEqualSlices(u8, test_blocks[0].hash, file.blocks[0].hash);
    }
}

fn expectSeededState(history: *History, new_count: usize) !void {
    const local = try history.load();
    try testing.expectEqual(2 + new_count, local.len);
    try expectBatchRows(local, new_count);
    const gone = local[new_count];
    try testing.expectEqualStrings("old-gone", gone.name);
    try testing.expect(gone.deleted);
    const live = local[new_count + 1];
    try testing.expectEqualStrings("old-live", live.name);
    try testing.expectEqual(@as(i64, 1), live.sequence);
    try testing.expectEqualSlices(u8, test_blocks[0].hash, live.blocks[0].hash);
    const remote = try mirror.load(history);
    try testing.expectEqual(@as(usize, 1), remote.len);
    try testing.expectEqualStrings("remote", remote[0].name);
    try testing.expectEqual(@as(i64, 5), remote[0].sequence);
    const cursor = mirror.cursor(history) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 77), cursor.index_id);
    try testing.expectEqual(@as(u64, 5), cursor.sequence);
    try testing.expect((try history.pending()) == null);
}

threadlocal var active_fault: ?*SyncFault = null;

const SyncFault = struct {
    base: Io,
    fail_at: u32 = 0,
    timing: Timing,
    vtable: Io.VTable,
    syncs: u32 = 0,
    triggered: bool = false,

    fn init(base: Io, timing: Timing) SyncFault {
        var self: SyncFault = .{
            .base = base,
            .timing = timing,
            .vtable = base.vtable.*,
        };
        self.vtable.fileSync = fileSync;
        return self;
    }

    fn arm(self: *SyncFault, fail_at: u32) void {
        self.syncs = 0;
        self.triggered = false;
        self.fail_at = fail_at;
    }

    fn activate(self: *SyncFault) Io {
        assert(active_fault == null);
        active_fault = self;
        return .{ .userdata = self.base.userdata, .vtable = &self.vtable };
    }

    fn deactivate(self: *SyncFault) void {
        assert(active_fault == self);
        active_fault = null;
    }

    fn fileSync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = active_fault.?;
        assert(userdata == self.base.userdata);
        self.syncs += 1;
        const cut = self.syncs == self.fail_at;
        if (cut and self.timing == .before) {
            self.triggered = true;
            return error.Unexpected;
        }
        try self.base.vtable.fileSync(userdata, file);
        if (cut and self.timing == .after) {
            self.triggered = true;
            return error.Unexpected;
        }
    }
};

fn expectSaveScan(occurrence: u32, timing: Timing) !void {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const files = try makeBatch(fixture.arena(), 513, 3);
    var fault: SyncFault = .init(testing.io, timing);
    {
        const fault_io = fault.activate();
        defer fault.deactivate();
        var history: History = try fixture.open(fault_io);
        defer history.deinit();
        try seed(&history);
        fault.arm(occurrence);
        try testing.expectError(error.Unexpected, history.saveLocalScan(files));
        try testing.expect(fault.triggered);
    }
    try testing.expectEqual(occurrence, fault.syncs);
    const expected_new: usize = switch (occurrence) {
        1 => 0,
        2 => 512,
        3 => 513,
        else => unreachable,
    };
    var history: History = try fixture.open(testing.io);
    defer history.deinit();
    try expectSeededState(&history, expected_new);
}

test "saveLocalScan publishes whole chunks across sync faults" {
    for ([_]u32{ 1, 2, 3 }) |occurrence| {
        for ([_]Timing{ .before, .after }) |timing| {
            try expectSaveScan(occurrence, timing);
        }
    }
}

test "saveLocalScan rejects invalid batches before staging" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    var history: History = try fixture.open(testing.io);
    defer history.deinit();
    try seed(&history);
    const objects_before = history.pack.count();

    try history.saveLocalScan(&.{});
    try testing.expectEqual(objects_before, history.pack.count());

    const arena = fixture.arena();
    const too_many = try arena.alloc(FileInfo, max_files + 1);
    for (too_many, 0..) |*file, position| {
        const name = try arena.print("overflow-{d:0>4}", .{position});
        file.* = testFile(name, @intCast(position + 1));
    }
    try testing.expectError(error.TooManyFiles, history.saveLocalScan(too_many));

    const duplicate = [_]FileInfo{ testFile("dup", 4), testFile("dup", 5) };
    try testing.expectError(error.DuplicateName, history.saveLocalScan(&duplicate));

    var invalid = testFile("invalid", 4);
    invalid.size = -1;
    try testing.expectError(error.InvalidFile, history.saveLocalScan(&.{invalid}));

    for ([_]i64{ 0, -1 }) |sequence| {
        try testing.expectError(
            error.InvalidSequence,
            history.saveLocalScan(&.{testFile("zero", sequence)}),
        );
    }
    const regressed = [_]FileInfo{ testFile("later", 5), testFile("earlier", 4) };
    try testing.expectError(error.NonIncreasingSequence, history.saveLocalScan(&regressed));
    const repeated = [_]FileInfo{ testFile("first", 5), testFile("second", 5) };
    try testing.expectError(error.NonIncreasingSequence, history.saveLocalScan(&repeated));
    try testing.expectEqual(objects_before, history.pack.count());
    try expectSeededState(&history, 0);

    try history.prepare(testFile("pending", 10));
    const with_pending = history.pack.count();
    try testing.expectError(
        error.PendingIntent,
        history.saveLocalScan(&.{testFile("blocked", 11)}),
    );
    try testing.expectEqual(with_pending, history.pack.count());
    try testing.expectEqualStrings("pending", (try history.pending()).?.name);
    try history.cancel("pending");
    try expectSeededState(&history, 0);
}

test "saveLocalScan accepts exactly 4096 rows" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    const files = try makeBatch(fixture.arena(), max_files, 3);
    var history: History = try fixture.open(testing.io);
    defer history.deinit();
    try history.saveLocalScan(files);
    const local = try history.load();
    try testing.expectEqual(@as(usize, max_files), local.len);
    try expectBatchRows(local, max_files);
}
