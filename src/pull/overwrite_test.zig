//! Differential checks for one-file overwrite preparation against scoped reconciliation.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const io = testing.io;

const bep = @import("bep");
const Counter = bep.messages.Counter;
const testingx = @import("testingx");

const blocks = @import("blocks.zig");
const History = @import("history.zig").History;
const FileInfo = @import("metadata.zig").FileInfo;
const mirror = @import("mirror.zig");
const scan = @import("scan.zig");
const sync_engine = @import("sync_engine.zig");
const Baseline = sync_engine.Baseline;
const Overwrite = sync_engine.Overwrite;
const vectors = @import("vectors.zig");

const local_id: [32]u8 = testingx.hex(
    "0101010101010101010101010101010101010101010101010101010101010101",
)[0..32].*;
const peer_id: [32]u8 = testingx.hex(
    "0202020202020202020202020202020202020202020202020202020202020202",
)[0..32].*;
const local_short = mem.readInt(u64, local_id[0..8], .big);
const peer_short = mem.readInt(u64, peer_id[0..8], .big);
const remote_index_id = 1;
const high_counter = 4_000_000_000_000;
const target_name = "nested/deep/target.bin";
const peer_name = "nested/deep/peer.keep";
const seed_counters = [_]Counter{
    .{ .id = local_short, .value = high_counter },
    .{ .id = peer_short, .value = 23 },
};

const Fixture = struct {
    share: testing.TmpDir,
    state: testing.TmpDir,

    fn init() !Fixture {
        var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
        errdefer share.cleanup();
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer state.cleanup();
        try share.dir.createDir(io, ".stfolder", .default_dir);
        return .{ .share = share, .state = state };
    }

    fn deinit(self: *Fixture) void {
        self.share.cleanup();
        self.state.cleanup();
        self.* = undefined;
    }

    fn open(self: *Fixture, arena: Allocator) !History {
        return .open(
            arena,
            io,
            self.state.dir,
            local_id,
            peer_id,
            "interop",
            self.share.dir,
        );
    }
};

const Edit = struct {
    data: ?[]const u8 = null,
    mode: ?u32 = null,
};

const Expectation = struct {
    data: []const u8,
    mode: u32,
};

fn writeFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    if (mem.findLast(u8, name, "/")) |slash| {
        try dir.createDirPath(io, name[0..slash]);
    }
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

fn findRow(rows: []const FileInfo, name: []const u8) ?FileInfo {
    for (rows) |row| {
        if (mem.eql(u8, row.name, name)) return row;
    }
    return null;
}

fn counter(row: FileInfo, id: u64) ?u64 {
    const version = row.version orelse return null;
    for (version.counters) |entry| {
        if (entry.id == id) return entry.value;
    }
    return null;
}

fn liveBytes(rows: []const FileInfo) u64 {
    var total: u64 = 0;
    for (rows) |row| {
        if (row.deleted or row.type != .FILE_INFO_TYPE_FILE) continue;
        total += @intCast(row.size);
    }
    return total;
}

fn expectBaseline(expected: Baseline, local: []const FileInfo, remote: []const FileInfo) !void {
    var sequence: i64 = 0;
    for (local) |row| sequence = @max(sequence, row.sequence);
    try testing.expectEqual(sequence, expected.sequence);
    try testing.expectEqual(liveBytes(local), expected.local_bytes);
    try testing.expectEqual(liveBytes(remote), expected.remote_bytes);
}

fn expectRows(expected: []const FileInfo, actual: []const FileInfo) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected) |wanted| {
        const found = findRow(actual, wanted.name) orelse return error.TestUnexpectedResult;
        try testing.expectEqualDeep(wanted, found);
    }
}

fn fullTracked(
    arena: Allocator,
    fixture: *Fixture,
    history: *History,
    remote: []const FileInfo,
    out: *?Baseline,
) ![]FileInfo {
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");
    return sync_engine.reconcileObservedTracked(
        arena,
        io,
        fixture.share.dir,
        fixture.state.dir,
        history,
        &channel,
        local_id,
        try arena.dupe(FileInfo, remote),
        null,
        out,
    );
}

fn scopedTracked(
    arena: Allocator,
    fixture: *Fixture,
    history: *History,
    remote: []const FileInfo,
    prefixes: []const []const u8,
    out: *?Baseline,
) ![]FileInfo {
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");
    return sync_engine.reconcileScopedTracked(
        arena,
        io,
        fixture.share.dir,
        fixture.state.dir,
        history,
        &channel,
        local_id,
        try arena.dupe(FileInfo, remote),
        prefixes,
        out,
    );
}

fn prepare(
    arena: Allocator,
    fixture: *Fixture,
    history: *History,
    baseline: Baseline,
    name: []const u8,
) !?Overwrite {
    return sync_engine.prepareOverwrite(
        arena,
        io,
        fixture.share.dir,
        fixture.state.dir,
        history,
        local_id,
        baseline,
        name,
    );
}

fn seedBaseline(arena: Allocator, fixture: *Fixture, history: *History) !Baseline {
    try writeFile(fixture.share.dir, target_name, "before");
    try writeFile(fixture.share.dir, peer_name, "peer payload");
    var first: ?Baseline = null;
    _ = try fullTracked(arena, fixture, history, &.{}, &first);

    var seeded = (try history.lookup(0, target_name)).?;
    seeded.sequence = first.?.sequence + 1;
    seeded.modified_by = local_short;
    seeded.version = .{ .counters = &seed_counters };
    try history.save(seeded);

    const local = try history.load();
    const remote = try arena.alloc(FileInfo, local.len);
    for (local, remote, 0..) |row, *copy, index| {
        copy.* = row;
        copy.sequence = @intCast(index + 1);
    }
    try mirror.replace(history, remote_index_id, @intCast(remote.len), remote);

    var tracked: ?Baseline = null;
    const rows = try fullTracked(arena, fixture, history, remote, &tracked);
    const baseline = tracked orelse return error.TestUnexpectedResult;
    try expectBaseline(baseline, rows, remote);
    const saved = findRow(rows, target_name) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(high_counter, counter(saved, local_short).?);
    try testing.expectEqual(@as(?u64, 23), counter(saved, peer_short));
    return baseline;
}

fn applyEdit(arena: Allocator, fixture: *Fixture, old: FileInfo, edit: Edit) !Expectation {
    const previous = try fixture.share.dir.readFileAlloc(
        io,
        target_name,
        arena,
        .limited(8 * 1024 * 1024),
    );
    if (edit.data) |data| try writeFile(fixture.share.dir, target_name, data);
    if (edit.mode) |mode| {
        const file = try fixture.share.dir.openFile(io, target_name, .{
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
        try file.setPermissions(io, .fromMode(@intCast(mode)));
    }
    return .{
        .data = edit.data orelse previous,
        .mode = edit.mode orelse old.permissions,
    };
}

fn expectPrepared(
    prepared: *const Overwrite,
    old_local: FileInfo,
    old_remote: FileInfo,
    before: Baseline,
) !void {
    const file = prepared.file;
    try testing.expectEqual(before.sequence + 1, file.sequence);
    try testing.expectEqual(counter(old_local, local_short).? + 1, counter(file, local_short).?);
    try testing.expectEqual(counter(old_local, peer_short), counter(file, peer_short));
    try testing.expectEqual(@as(u64, @intCast(old_remote.size)), prepared.previous_remote_size);
    try testing.expectEqual(file.sequence, prepared.baseline.sequence);
    try testing.expectEqual(before.remote_bytes, prepared.baseline.remote_bytes);
    const old_size: u64 = @intCast(old_local.size);
    const new_size: u64 = @intCast(file.size);
    try testing.expectEqual(
        before.local_bytes - old_size + new_size,
        prepared.baseline.local_bytes,
    );
    try scan.validate(file);
}

fn expectReadOnly(
    history: *History,
    local: []const FileInfo,
    remote: []const FileInfo,
    objects: usize,
) !void {
    try expectRows(local, try history.load());
    try expectRows(remote, try mirror.load(history));
    try testing.expectEqual(objects, history.pack.count());
    try testing.expect((try history.pending()) == null);
}

fn expectSlowResult(
    history: *History,
    prepared: *const Overwrite,
    rows: []const FileInfo,
    baseline: Baseline,
    local_before: []const FileInfo,
    remote_before: []const FileInfo,
) !void {
    const slow = findRow(rows, target_name) orelse return error.TestUnexpectedResult;
    try testing.expectEqualDeep(prepared.file, slow);
    try testing.expectEqualDeep(prepared.baseline, baseline);
    try expectRows(rows, try history.load());
    try expectBaseline(baseline, rows, remote_before);

    for (local_before) |old| {
        if (mem.eql(u8, old.name, target_name)) continue;
        const kept = findRow(rows, old.name) orelse return error.TestUnexpectedResult;
        try testing.expectEqualDeep(old, kept);
    }
    for (remote_before) |remote| {
        const local = findRow(rows, remote.name) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(vectors.Action.keep, try vectors.decide(local, remote));
    }
}

fn expectContents(dir: Io.Dir, name: []const u8, expected: []const u8) !void {
    const data = try dir.readFileAlloc(io, name, testing.allocator, .limited(8 * 1024 * 1024));
    defer testing.allocator.free(data);
    try testing.expectEqualSlices(u8, expected, data);
}

fn expectDisk(fixture: *Fixture, expected: Expectation) !void {
    try expectContents(fixture.share.dir, target_name, expected.data);
    const stat = try fixture.share.dir.statFile(io, target_name, .{
        .follow_symlinks = false,
    });
    const mode: u32 = @intCast(@backingInt(stat.permissions) & 0o777);
    try testing.expectEqual(expected.mode, mode);
}

fn updateRemote(history: *History, row: FileInfo) !void {
    const current = mirror.cursor(history) orelse return error.TestUnexpectedResult;
    const previous: i64 = @intCast(current.sequence);
    var updated = row;
    updated.sequence = previous + 1;
    try mirror.update(history, remote_index_id, previous, updated.sequence, &.{updated});
}

fn confirm(history: *History, previous_size: u64, baseline: Baseline) !?Baseline {
    return sync_engine.confirmEcho(history, target_name, previous_size, baseline);
}

fn acceptEcho(
    history: *History,
    prepared: *const Overwrite,
    rows: []const FileInfo,
) !Baseline {
    try updateRemote(history, prepared.file);
    const maybe = try confirm(history, prepared.previous_remote_size, prepared.baseline);
    const confirmed = maybe orelse return error.TestUnexpectedResult;
    const new_size: u64 = @intCast(prepared.file.size);
    try testing.expectEqual(
        prepared.baseline.remote_bytes - prepared.previous_remote_size + new_size,
        confirmed.remote_bytes,
    );
    try expectBaseline(confirmed, rows, try mirror.load(history));
    return confirmed;
}

fn checkEdit(
    arena: Allocator,
    fixture: *Fixture,
    history: *History,
    baseline: *Baseline,
    edit: Edit,
) !void {
    const old_local = (try history.lookup(0, target_name)).?;
    const old_remote = (try history.lookup(1, target_name)).?;
    const expected = try applyEdit(arena, fixture, old_local, edit);
    const local_before = try history.load();
    const remote_before = try mirror.load(history);
    const objects_before = history.pack.count();

    const maybe = try prepare(arena, fixture, history, baseline.*, target_name);
    const prepared = maybe orelse return error.TestUnexpectedResult;
    try expectReadOnly(history, local_before, remote_before, objects_before);
    try expectPrepared(&prepared, old_local, old_remote, baseline.*);

    var slow_baseline: ?Baseline = null;
    const rows = try scopedTracked(
        arena,
        fixture,
        history,
        remote_before,
        &.{target_name},
        &slow_baseline,
    );
    try expectSlowResult(
        history,
        &prepared,
        rows,
        slow_baseline orelse return error.TestUnexpectedResult,
        local_before,
        remote_before,
    );
    try expectDisk(fixture, expected);
    baseline.* = try acceptEcho(history, &prepared, rows);
}

fn expectEchoRejections(
    arena: Allocator,
    fixture: *Fixture,
    history: *History,
    baseline: Baseline,
) !void {
    const local = (try history.lookup(0, target_name)).?;
    const remote = (try history.lookup(1, target_name)).?;
    const remote_size: u64 = @intCast(remote.size);
    var divergent = local;
    divergent.permissions ^= 0o040;
    divergent.modified_by = peer_short;
    try updateRemote(history, divergent);
    try testing.expect((try confirm(history, remote_size, baseline)) == null);
    try testing.expect((try prepare(arena, fixture, history, baseline, target_name)) == null);

    var non_echo = local;
    non_echo.modified_by = peer_short;
    non_echo.version = try vectors.advance(arena, local.version.?, peer_short, 1);
    try updateRemote(history, non_echo);
    try testing.expect((try confirm(history, remote_size, baseline)) == null);
}

test "prepared nested overwrites match slow scoped rows and echoed aggregates" {
    var fixture: Fixture = try .init();
    defer fixture.deinit();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var history = try fixture.open(arena);
    defer history.deinit();
    var baseline = try seedBaseline(arena, &fixture, &history);
    const initial_mode = (try history.lookup(0, target_name)).?.permissions;

    try testing.expect((try prepare(arena, &fixture, &history, baseline, target_name)) == null);
    try testing.expect((try prepare(
        arena,
        &fixture,
        &history,
        baseline,
        "nested/deep/missing",
    )) == null);

    var multiblock: [128 * 1024 + 17]u8 = @splat(0x5a);
    var same_size: [multiblock.len]u8 = @splat(0xa5);
    @memcpy(multiblock[0..4], testingx.hex("00 01 fe ff"));
    @memcpy(same_size[0..4], testingx.hex("ff fe 01 00"));
    const edits = [_]Edit{
        .{ .data = "a nonempty overwrite" },
        .{ .data = "" },
        .{ .data = &multiblock },
        .{ .data = &same_size },
        .{ .mode = initial_mode ^ 0o040 },
    };
    for (edits) |edit| try checkEdit(arena, &fixture, &history, &baseline, edit);
    try expectContents(fixture.share.dir, peer_name, "peer payload");
    try expectEchoRejections(arena, &fixture, &history, baseline);
}

test "tracked baseline rejects ignore rules and remote application" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var ignored: Fixture = try .init();
    defer ignored.deinit();
    try writeFile(ignored.share.dir, ".stignore", "private\n");
    try writeFile(ignored.share.dir, "local", "payload");
    var ignored_history = try ignored.open(arena);
    defer ignored_history.deinit();
    var ignored_baseline: ?Baseline = null;
    _ = try fullTracked(arena, &ignored, &ignored_history, &.{}, &ignored_baseline);
    try testing.expect(ignored_baseline == null);
    _ = try scopedTracked(arena, &ignored, &ignored_history, &.{}, &.{}, &ignored_baseline);
    try testing.expect(ignored_baseline == null);

    var applied: Fixture = try .init();
    defer applied.deinit();
    try writeFile(applied.share.dir, "local", "payload");
    var applied_history = try applied.open(arena);
    defer applied_history.deinit();
    var initial: ?Baseline = null;
    _ = try fullTracked(arena, &applied, &applied_history, &.{}, &initial);
    try testing.expect(initial != null);
    const remote = [_]FileInfo{.{
        .name = "remote",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o755,
        .sequence = 1,
        .version = .{ .counters = &.{.{ .id = peer_short, .value = 1 }} },
    }};
    var applied_baseline: ?Baseline = initial;
    _ = try fullTracked(arena, &applied, &applied_history, &remote, &applied_baseline);
    try testing.expect(applied_baseline == null);

    var invalid: Fixture = try .init();
    defer invalid.deinit();
    try writeFile(invalid.share.dir, "local", "payload");
    var invalid_history = try invalid.open(arena);
    defer invalid_history.deinit();
    var valid_baseline: ?Baseline = null;
    _ = try fullTracked(arena, &invalid, &invalid_history, &.{}, &valid_baseline);
    var invalid_row = (try invalid_history.lookup(0, "local")).?;
    invalid_row.invalid = true;
    invalid_row.sequence += 1;
    try invalid_history.save(invalid_row);
    _ = try fullTracked(arena, &invalid, &invalid_history, &.{}, &valid_baseline);
    try testing.expect(valid_baseline == null);
}
