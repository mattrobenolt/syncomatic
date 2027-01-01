//! Deterministic churn test for the checkpointed snapshot and journal suffix.
//! Fixed long keys receive overwrites, tombstones, removals and reinserts
//! while SQLite records the same batches; the suffix reaches the 8 MiB limit
//! three times, each trigger closes, publishes, reopens and retries.

const std = @import("std");
const Io = std.Io;
const maxInt = std.math.maxInt;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const io = testing.io;

const checkpoint = @import("checkpoint.zig");
const Index = @import("Index.zig");
const journal = @import("journal.zig");
const Sqlite = @import("Sqlite.zig");
const trace = @import("trace.zig");
const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;

const log = std.log.scoped(.churn_test);
const key_count: u32 = 1024;
const path_prefix_len: u32 = "churn/".len + 8 + 1;
const device_count: u8 = 3;
const Churn = struct {
    dir: Io.Dir,
    gpa: Allocator,
    file: Io.File,
    file_open: bool = false,
    snapshot_bytes: u64,
    index: Index,
    sqlite: Sqlite,
    paths: []const []const u8,
    changes: []Change,
    ops: [5]u32 = @splat(0),
    snapshot_min: u64 = maxInt(u64),
    snapshot_max: u64 = 0,
    suffix_min: u64 = maxInt(u64),
    suffix_max: u64 = 0,
    trigger_min: u64 = maxInt(u64),
    trigger_max: u64 = 0,
    cycles: u32 = 0,
    fn init(self: *Churn, dir: Io.Dir, arena: Allocator, gpa: Allocator) !void {
        self.* = .{
            .dir = dir,
            .gpa = gpa,
            .file = undefined,
            .snapshot_bytes = 0,
            .index = .init(gpa),
            .sqlite = undefined,
            .paths = undefined,
            .changes = undefined,
        };
        errdefer self.closeFile();
        errdefer self.index.deinit();
        var dir_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const dir_len = try dir.realPath(io, &dir_buffer);
        const db_path = try arena.printSentinel("{s}/m.db", .{dir_buffer[0..dir_len]}, 0);
        self.sqlite = try .init(db_path);
        errdefer self.sqlite.deinit();
        self.paths = try makePaths(arena);
        self.changes = try arena.alloc(Change, key_count);
        try loadBase(&self.index, &self.sqlite, self.paths);
        try checkpoint.publish(gpa, io, dir, &self.index);
        try self.reopen();
        self.snapshot_min = self.snapshot_bytes;
        self.snapshot_max = self.snapshot_bytes;
        try self.verify();
    }
    fn closeFile(self: *Churn) void {
        if (!self.file_open) return;
        self.file.close(io);
        self.file_open = false;
    }
    fn reopen(self: *Churn) !void {
        self.closeFile();
        self.index.deinit();
        self.index = .init(self.gpa);
        self.file = try checkpoint.open(self.gpa, io, self.dir, &self.index);
        self.file_open = true;
        self.snapshot_bytes = try self.file.length(io);
    }
    fn verify(self: *Churn) !void {
        for (self.paths) |path| for (0..device_count) |raw_device| {
            const device: u8 = @intCast(raw_device);
            const expected = try self.sqlite.get(path, device);
            const actual = self.index.get(path, device);
            try testing.expectEqual(expected == null, actual == null);
            if (expected) |want| {
                try testing.expectEqual(want.sequence, actual.?.sequence);
                try testing.expect(want.revision.eql(&actual.?.revision));
            }
        };
    }
    fn applyRound(self: *Churn, round: u32) !void {
        fillChanges(self.changes, self.paths, round, &self.ops);
        const before_bytes = try self.file.length(io);
        const suffix_before = before_bytes - self.snapshot_bytes;
        try testing.expect(suffix_before <= checkpoint.suffix_size_max);
        checkpoint.apply(self.gpa, io, self.file, &self.index, self.changes) catch |err| {
            if (err != error.CheckpointRequired) return err;
            return self.retryAfterCheckpoint(before_bytes, suffix_before);
        };
        try self.accept(before_bytes);
    }
    fn retryAfterCheckpoint(self: *Churn, before_bytes: u64, suffix_before: u64) !void {
        try testing.expectEqual(before_bytes, try self.file.length(io));
        try testing.expect(suffix_before <= checkpoint.suffix_size_max);
        const record_bytes = try journal.encodedSize(self.changes);
        try testing.expect(suffix_before + record_bytes > checkpoint.suffix_size_max);
        self.trigger_min = @min(self.trigger_min, suffix_before);
        self.trigger_max = @max(self.trigger_max, suffix_before);
        self.cycles += 1;
        self.closeFile();
        try checkpoint.publish(self.gpa, io, self.dir, &self.index);
        try self.reopen();
        self.snapshot_min = @min(self.snapshot_min, self.snapshot_bytes);
        self.snapshot_max = @max(self.snapshot_max, self.snapshot_bytes);
        try self.verify();
        try checkpoint.apply(self.gpa, io, self.file, &self.index, self.changes);
        try self.accept(self.snapshot_bytes);
    }
    fn accept(self: *Churn, before_bytes: u64) !void {
        const after_bytes = try self.file.length(io);
        try testing.expect(after_bytes > before_bytes);
        try testing.expect(after_bytes - before_bytes <= 4 * 1024 * 1024);
        const suffix_bytes = after_bytes - self.snapshot_bytes;
        try testing.expect(suffix_bytes <= checkpoint.suffix_size_max);
        self.suffix_min = @min(self.suffix_min, suffix_bytes);
        self.suffix_max = @max(self.suffix_max, suffix_bytes);
        try self.sqlite.apply(self.changes);
        try self.verify();
    }
};
test "checkpoint churn matches sqlite across three suffix limit cycles" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = testing.allocator;
    const arena = arena_state.allocator();
    var churn: Churn = undefined;
    try churn.init(temporary.dir, arena, gpa);
    defer churn.closeFile();
    defer churn.index.deinit();
    defer churn.sqlite.deinit();
    var round: u32 = 0;
    while (round < 7) : (round += 1) try churn.applyRound(round);
    try testing.expectEqual(@as(u32, 3), churn.cycles);
    for (churn.ops) |count| try testing.expect(count > 0);
    try churn.reopen();
    try churn.verify();
    log.info("churn bytes: snapshot={d}..{d} suffix={d}..{d} trigger={d}..{d}", .{
        churn.snapshot_min, churn.snapshot_max, churn.suffix_min,
        churn.suffix_max,   churn.trigger_min,  churn.trigger_max,
    });
}
fn makePaths(arena: Allocator) ![][]const u8 {
    const paths = try arena.alloc([]const u8, key_count);
    for (paths, 0..) |*slot, raw_key| {
        const key: u32 = @intCast(raw_key);
        const bytes = try arena.alloc(u8, 3800);
        _ = mem.print(bytes[0..path_prefix_len], "churn/{d:0>8}/", .{key}) catch unreachable;
        @memset(bytes[path_prefix_len..], @intCast('a' + key % 26));
        slot.* = bytes;
    }
    return paths;
}
fn loadBase(index: *Index, sqlite: *Sqlite, paths: []const []const u8) !void {
    try sqlite.begin();
    for (paths, 0..) |path, raw_key| {
        const key: u32 = @intCast(raw_key);
        var entries: [device_count]?Entry = undefined;
        for (&entries, 0..) |*slot, raw_device| slot.* = trace.edit(key, @intCast(raw_device), 0);
        try index.append(path, entries);
        try sqlite.append(path, entries);
    }
    try sqlite.commit();
}
/// Five rounds on one device form a cycle: two overwrites, a tombstone, a
/// removal, then a reinsert. Staggering keys puts every operation in each
/// batch and rotates the device between cycles.
fn fillChanges(changes: []Change, paths: []const []const u8, round: u32, ops: *[5]u32) void {
    for (changes, paths, 0..) |*change, path, raw_key| {
        const key: u32 = @intCast(raw_key);
        const position = round + key % 5;
        const phase = position % 5;
        const device: u8 = @intCast((key + position / 5) % device_count);
        ops[phase] += 1;
        var value: ?Entry = null;
        if (phase != 3) {
            var entry = trace.edit(key, device, round + 1);
            entry.revision.deleted = phase == 2;
            value = entry;
        }
        change.* = .{ .path = path, .device = device, .value = value };
    }
}
