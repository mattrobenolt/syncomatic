//! Real-file publication, recovery, bounds, and deterministic fault tests.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const testing = std.testing;
const FailingAllocator = testing.FailingAllocator;
const io = testing.io;

const testingx = @import("testingx");

const checkpoint = @import("checkpoint.zig");
const Index = @import("Index.zig");
const journal = @import("journal.zig");
const snapshot = @import("snapshot.zig");
const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;

const old_entry: Entry = .{
    .sequence = 1,
    .revision = .{
        .version = 11,
        .size = 101,
        .mtime_ns = 1001,
        .mode = 0o644,
        .deleted = false,
        .block_hash = @splat(0x11),
    },
};
const new_entry: Entry = .{
    .sequence = 2,
    .revision = .{
        .version = 22,
        .size = 202,
        .mtime_ns = 2002,
        .mode = 0o755,
        .deleted = false,
        .block_hash = @splat(0x22),
    },
};
const suffix_entry: Entry = .{
    .sequence = 3,
    .revision = .{
        .version = 33,
        .size = 303,
        .mtime_ns = 3003,
        .mode = 0o600,
        .deleted = false,
        .block_hash = @splat(0x33),
    },
};
const acknowledged_entry: Entry = .{
    .sequence = 4,
    .revision = .{
        .version = 44,
        .size = 404,
        .mtime_ns = 4004,
        .mode = 0o640,
        .deleted = false,
        .block_hash = @splat(0x44),
    },
};

const new_changes = [_]Change{.{
    .path = "new",
    .device = 1,
    .value = new_entry,
}};
const suffix_changes = [_]Change{.{
    .path = "suffix",
    .device = 2,
    .value = suffix_entry,
}};
const acknowledged_changes = [_]Change{.{
    .path = "acknowledged",
    .device = 0,
    .value = acknowledged_entry,
}};

const Generation = enum {
    old,
    new,
};

fn expectEntry(index: *const Index, path: []const u8, device: u8, expected: ?Entry) !void {
    if (expected) |wanted| {
        const actual = index.get(path, device) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(wanted.sequence, actual.sequence);
        try testing.expect(wanted.revision.eql(&actual.revision));
    } else {
        try testing.expect(index.get(path, device) == null);
    }
}

fn expectGeneration(index: *const Index, generation: Generation) !void {
    try expectEntry(index, "old", 0, old_entry);
    const expected: ?Entry = if (generation == .new) new_entry else null;
    try expectEntry(index, "new", 1, expected);
}

fn openRaw(dir: Io.Dir) !Io.File {
    return dir.openFile(io, checkpoint.filename, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
}

test "open requires a preexisting active file" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var recovered: Index = .init(gpa);
    defer recovered.deinit();

    try testing.expectError(
        error.FileNotFound,
        checkpoint.open(gpa, io, temporary.dir, &recovered),
    );
    try testing.expectError(error.FileNotFound, openRaw(temporary.dir));
}

test "snapshot and suffix survive publication and untrusted temp files are ignored" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    try index.append("old", .{ old_entry, null, null });
    try checkpoint.publish(gpa, io, temporary.dir, &index);

    const untrusted = try temporary.dir.createFile(
        io,
        checkpoint.filename ++ ".tmp",
        .{ .read = false, .truncate = true, .exclusive = false },
    );
    try untrusted.writePositionalAll(io, testingx.hex("de ad be ef 00 ff"), 0);
    untrusted.close(io);

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    const file = try checkpoint.open(gpa, io, temporary.dir, &recovered);
    try expectGeneration(&recovered, .old);
    try checkpoint.apply(gpa, io, file, &recovered, &new_changes);
    file.close(io);

    // Closing the writable handle before publication keeps the old suffix and
    // new snapshot from ever being live as separate writable files.
    try checkpoint.publish(gpa, io, temporary.dir, &recovered);
    var replayed: Index = .init(gpa);
    defer replayed.deinit();
    const replayed_file = try checkpoint.open(gpa, io, temporary.dir, &replayed);
    defer replayed_file.close(io);
    try expectGeneration(&replayed, .new);
    try testing.expectEqual(
        try snapshot.endOffset(io, replayed_file),
        try replayed_file.length(io),
    );
}

test "a torn suffix is truncated without damaging the snapshot" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    try checkpoint.publish(gpa, io, temporary.dir, &index);

    const snapshot_end = blk: {
        const file = try openRaw(temporary.dir);
        defer file.close(io);
        break :blk try snapshot.endOffset(io, file);
    };
    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    const file = try checkpoint.open(gpa, io, temporary.dir, &recovered);
    try checkpoint.apply(gpa, io, file, &recovered, &new_changes);
    file.close(io);

    const damaged = try openRaw(temporary.dir);
    try damaged.setLength(io, snapshot_end + 11);
    try damaged.sync(io);
    damaged.close(io);

    var truncated: Index = .init(gpa);
    defer truncated.deinit();
    const truncated_file = try checkpoint.open(gpa, io, temporary.dir, &truncated);
    try expectEntry(&truncated, "new", 1, null);
    try testing.expectEqual(snapshot_end, try truncated_file.length(io));
    try checkpoint.apply(gpa, io, truncated_file, &truncated, &suffix_changes);
    truncated_file.close(io);

    var replayed: Index = .init(gpa);
    defer replayed.deinit();
    const replayed_file = try checkpoint.open(gpa, io, temporary.dir, &replayed);
    defer replayed_file.close(io);
    try expectEntry(&replayed, "suffix", 2, suffix_entry);
}

test "suffix corruption fails closed without truncation" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    try checkpoint.publish(gpa, io, temporary.dir, &index);
    const file = try checkpoint.open(gpa, io, temporary.dir, &index);
    try checkpoint.apply(gpa, io, file, &index, &new_changes);
    file.close(io);

    const damaged_size = blk: {
        const damaged = try openRaw(temporary.dir);
        defer damaged.close(io);
        const snapshot_end = try snapshot.endOffset(io, damaged);
        var byte: [1]u8 = undefined;
        try testing.expectEqual(1, try damaged.readPositionalAll(io, &byte, snapshot_end + 20));
        byte[0] ^= 1;
        try damaged.writePositionalAll(io, &byte, snapshot_end + 20);
        break :blk try damaged.length(io);
    };

    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    try testing.expectError(
        error.CorruptJournal,
        checkpoint.open(gpa, io, temporary.dir, &recovered),
    );
    const damaged = try openRaw(temporary.dir);
    defer damaged.close(io);
    try testing.expectEqual(damaged_size, try damaged.length(io));
}

const large_change_count = 1022;
const large_record_size: u32 = 32 + large_change_count * (4096 + 6);
const final_path_size: u32 = @intCast(
    checkpoint.suffix_size_max - 2 * @as(u64, large_record_size) - 107,
);
const overflow_changes = [_]Change{.{ .path = "overflow", .device = 0, .value = null }};

fn applyLargeBatch(file: Io.File, index: *Index, changes: []const Change) !void {
    try testing.expectEqual(large_record_size, try journal.encodedSize(changes));
    try checkpoint.apply(testing.allocator, io, file, index, changes);
}

test "apply permits exactly 8 MiB and open refuses a larger suffix before replay" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    try checkpoint.publish(gpa, io, temporary.dir, &index);
    const file = try checkpoint.open(gpa, io, temporary.dir, &index);

    var long_path: [4096]u8 = @splat('p');
    var large_changes: [large_change_count]Change = undefined;
    for (&large_changes) |*change| {
        change.* = .{ .path = &long_path, .device = 0, .value = null };
    }
    try applyLargeBatch(file, &index, &large_changes);
    try applyLargeBatch(file, &index, &large_changes);

    var final_path: [final_path_size]u8 = @splat('f');
    const final_changes = [_]Change{.{
        .path = &final_path,
        .device = 0,
        .value = suffix_entry,
    }};
    try testing.expectEqual(4056, try journal.encodedSize(&final_changes));
    try checkpoint.apply(gpa, io, file, &index, &final_changes);
    const snapshot_end = try snapshot.endOffset(io, file);
    try testing.expectEqual(snapshot_end + checkpoint.suffix_size_max, try file.length(io));

    try testing.expectError(
        error.CheckpointRequired,
        checkpoint.apply(gpa, io, file, &index, &overflow_changes),
    );
    try testing.expectEqual(snapshot_end + checkpoint.suffix_size_max, try file.length(io));
    try expectEntry(&index, "overflow", 0, null);
    file.close(io);

    var exact: Index = .init(gpa);
    defer exact.deinit();
    const exact_file = try checkpoint.open(gpa, io, temporary.dir, &exact);
    try expectEntry(&exact, &final_path, 0, suffix_entry);
    try journal.append(gpa, io, exact_file, &overflow_changes);
    exact_file.close(io);

    var refused: Index = .init(gpa);
    defer refused.deinit();
    try testing.expectError(
        error.CheckpointRequired,
        checkpoint.open(gpa, io, temporary.dir, &refused),
    );
    try expectEntry(&refused, &final_path, 0, null);
}

test "fatal apply OOM leaves the appended batch recoverable" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var failing: FailingAllocator = .init(gpa, .{ .fail_index = 0 });
    var index: Index = .init(failing.allocator());
    defer index.deinit();
    try checkpoint.publish(gpa, io, temporary.dir, &index);

    {
        const file = try checkpoint.open(gpa, io, temporary.dir, &index);
        defer file.close(io);
        const before = try file.length(io);
        try testing.expectError(
            error.OutOfMemory,
            checkpoint.apply(gpa, io, file, &index, &new_changes),
        );
        try testing.expect(failing.has_induced_failure);
        const record_size = try journal.encodedSize(&new_changes);
        try testing.expectEqual(before + record_size, try file.length(io));
        try expectEntry(&index, "new", 1, null);
    }

    // The index allocation fails only after journal.append has returned, so a
    // fatal caller can discard its memory and recover the acknowledged batch.
    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    const file = try checkpoint.open(gpa, io, temporary.dir, &recovered);
    defer file.close(io);
    try expectEntry(&recovered, "new", 1, new_entry);
}

const Stop = enum {
    none,
    before_temporary_sync,
    after_temporary_sync,
    before_rename,
    after_rename,
    before_directory_sync,
    after_directory_sync,

    fn syncCount(self: Stop) u32 {
        return switch (self) {
            .none, .after_directory_sync => 2,
            .before_temporary_sync => 0,
            else => 1,
        };
    }
};

// An injected error after a successful call models a deterministic process
// stop at that boundary. It is not an assertion about real writeback errors.
// The vtable copy retains the base userdata so pass-through calls are safe.
threadlocal var active_fault: ?*FaultIo = null;

const FaultIo = struct {
    base: Io,
    stop: Stop,
    vtable: Io.VTable,
    sync_count: u32 = 0,
    generation: Generation = .old,

    fn init(self: *FaultIo, base: Io, stop: Stop) void {
        self.* = .{ .base = base, .stop = stop, .vtable = base.vtable.* };
        self.vtable.fileSync = fileSync;
        self.vtable.dirRename = dirRename;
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

    fn fileSync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = current(userdata);
        assert(self.sync_count < 2);
        const before: Stop = if (self.sync_count == 0)
            .before_temporary_sync
        else
            .before_directory_sync;
        const after: Stop = if (self.sync_count == 0)
            .after_temporary_sync
        else
            .after_directory_sync;
        if (self.stop == before) return error.Unexpected;
        try self.base.vtable.fileSync(userdata, file);
        self.sync_count += 1;
        if (self.stop == after) return error.Unexpected;
    }

    fn dirRename(
        userdata: ?*anyopaque,
        old_dir: Io.Dir,
        old_path: []const u8,
        new_dir: Io.Dir,
        new_path: []const u8,
    ) Io.Dir.RenameError!void {
        const self = current(userdata);
        if (self.stop == .before_rename) return error.Unexpected;
        try self.base.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
        self.generation = .new;
        if (self.stop == .after_rename) return error.Unexpected;
    }
};

threadlocal var active_recovery: ?*RecoveryIo = null;

const RecoveryIo = struct {
    base: Io,
    vtable: Io.VTable,
    directory_syncs: u32 = 0,
    writes_before_directory_sync: u32 = 0,

    fn init(self: *RecoveryIo, base: Io) void {
        self.* = .{ .base = base, .vtable = base.vtable.* };
        self.vtable.fileSync = fileSync;
        self.vtable.fileSetLength = fileSetLength;
        self.vtable.fileWritePositional = fileWritePositional;
    }

    fn activate(self: *RecoveryIo) Io {
        assert(active_recovery == null);
        active_recovery = self;
        return .{ .userdata = self.base.userdata, .vtable = &self.vtable };
    }

    fn deactivate(self: *RecoveryIo) void {
        assert(active_recovery == self);
        active_recovery = null;
    }

    fn current(userdata: ?*anyopaque) *RecoveryIo {
        const self = active_recovery.?;
        assert(userdata == self.base.userdata);
        return self;
    }

    fn fileSync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = current(userdata);
        const stat = self.base.vtable.fileStat(userdata, file) catch {
            return error.Unexpected;
        };
        try self.base.vtable.fileSync(userdata, file);
        if (stat.kind == .directory) self.directory_syncs += 1;
    }

    fn fileSetLength(
        userdata: ?*anyopaque,
        file: Io.File,
        length: u64,
    ) Io.File.SetLengthError!void {
        const self = current(userdata);
        if (self.directory_syncs == 0) self.writes_before_directory_sync += 1;
        return self.base.vtable.fileSetLength(userdata, file, length);
    }

    fn fileWritePositional(
        userdata: ?*anyopaque,
        file: Io.File,
        header: []const u8,
        data: []const []const u8,
        splat: usize,
        offset: u64,
    ) Io.File.WritePositionalError!usize {
        const self = current(userdata);
        if (self.directory_syncs == 0) self.writes_before_directory_sync += 1;
        return self.base.vtable.fileWritePositional(
            userdata,
            file,
            header,
            data,
            splat,
            offset,
        );
    }
};

fn expectPublicationFault(stop: Stop) !void {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var index: Index = .init(gpa);
    defer index.deinit();
    try index.append("old", .{ old_entry, null, null });
    try checkpoint.publish(gpa, io, temporary.dir, &index);

    index.deinit();
    index = .init(gpa);
    {
        const file = try checkpoint.open(gpa, io, temporary.dir, &index);
        defer file.close(io);
        try checkpoint.apply(gpa, io, file, &index, &acknowledged_changes);
    }
    try index.apply(&new_changes);

    var fault: FaultIo = undefined;
    fault.init(io, stop);
    const result = blk: {
        const fault_io = fault.activate();
        defer fault.deactivate();
        break :blk checkpoint.publish(gpa, fault_io, temporary.dir, &index);
    };
    if (stop == .none) {
        try result;
    } else {
        try testing.expectError(error.Unexpected, result);
    }
    try testing.expectEqual(stop.syncCount(), fault.sync_count);

    var recovery: RecoveryIo = undefined;
    recovery.init(io);
    var recovered: Index = .init(gpa);
    defer recovered.deinit();
    {
        const recovery_io = recovery.activate();
        defer recovery.deactivate();
        const file = try checkpoint.open(gpa, recovery_io, temporary.dir, &recovered);
        defer file.close(recovery_io);
        try expectGeneration(&recovered, fault.generation);
        try expectEntry(&recovered, "acknowledged", 0, acknowledged_entry);
        try checkpoint.apply(gpa, recovery_io, file, &recovered, &suffix_changes);
    }
    try testing.expectEqual(1, recovery.directory_syncs);
    try testing.expectEqual(0, recovery.writes_before_directory_sync);

    // Both generations retain the earlier acknowledged suffix, and a suffix
    // written after recovery belongs to the same active file on the next open.
    var replayed: Index = .init(gpa);
    defer replayed.deinit();
    const replayed_file = try checkpoint.open(gpa, io, temporary.dir, &replayed);
    defer replayed_file.close(io);
    try expectGeneration(&replayed, fault.generation);
    try expectEntry(&replayed, "acknowledged", 0, acknowledged_entry);
    try expectEntry(&replayed, "suffix", 2, suffix_entry);
}

test "every publication boundary recovers old or new without stranding a suffix" {
    const stops = [_]Stop{
        .none,
        .before_temporary_sync,
        .after_temporary_sync,
        .before_rename,
        .after_rename,
        .before_directory_sync,
        .after_directory_sync,
    };
    for (stops) |stop| try expectPublicationFault(stop);
}
