//! Syncthing version-vector arithmetic and two-way file reconciliation.
//!
//! Vectors are sorted by counter ID, as in Syncthing's `lib/protocol/vector.go`.
//! The caller owns the arena used for results and keeps borrowed FileInfo data
//! alive for the round. Reconciliation uses the scanner's equivalence rules,
//! with a digest-only fallback for metadata fixtures that omit block lists.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const Counter = bep.messages.Counter;
const Vector = bep.messages.Vector;
const testingx = @import("testingx");

const FileInfo = @import("metadata.zig").FileInfo;
const scan = @import("scan.zig");

const max_counters = 64;

/// The relation of the first vector to the second.
///
/// The concurrent variants preserve Syncthing's deterministic strict ordering:
/// `concurrent_after` is upstream `ConcurrentGreater`, and `concurrent_before`
/// is upstream `ConcurrentLesser`.
pub const Order = enum {
    equal,
    before,
    after,
    concurrent_before,
    concurrent_after,
};

pub const Action = enum {
    keep,
    take,
    merge_local,
    merge_remote,
    conflict_local,
    conflict_remote,
};

/// Compare two valid vectors using Syncthing's partial and tie-break ordering.
///
/// Call `validate` on untrusted input first. Missing counters have value zero.
pub fn compare(a: Vector, b: Vector) Order {
    var a_index: usize = 0;
    var b_index: usize = 0;
    var result: Order = .equal;

    while (a_index < a.counters.len or b_index < b.counters.len) {
        const a_counter = if (a_index < a.counters.len)
            a.counters[a_index]
        else
            null;
        const b_counter = if (b_index < b.counters.len)
            b.counters[b_index]
        else
            null;

        if (a_counter != null and
            (b_counter == null or a_counter.?.id < b_counter.?.id))
        {
            if (a_counter.?.value > 0) {
                if (result == .before) return .concurrent_before;
                result = .after;
            }
            a_index += 1;
            continue;
        }
        if (b_counter != null and
            (a_counter == null or b_counter.?.id < a_counter.?.id))
        {
            if (b_counter.?.value > 0) {
                if (result == .after) return .concurrent_after;
                result = .before;
            }
            b_index += 1;
            continue;
        }

        const a_value = a_counter.?.value;
        const b_value = b_counter.?.value;
        if (a_value > b_value) {
            if (result == .before) return .concurrent_before;
            result = .after;
        } else if (a_value < b_value) {
            if (result == .after) return .concurrent_after;
            result = .before;
        }
        a_index += 1;
        b_index += 1;
    }
    return result;
}

/// Return the sorted pointwise maximum of two valid vectors.
pub fn merge(arena: Allocator, a: Vector, b: Vector) !Vector {
    try validate(a);
    try validate(b);

    const storage = try arena.alloc(Counter, a.counters.len + b.counters.len);
    var a_index: usize = 0;
    var b_index: usize = 0;
    var output_len: usize = 0;
    while (a_index < a.counters.len and b_index < b.counters.len) {
        const a_counter = a.counters[a_index];
        const b_counter = b.counters[b_index];
        if (a_counter.id < b_counter.id) {
            storage[output_len] = a_counter;
            a_index += 1;
        } else if (b_counter.id < a_counter.id) {
            storage[output_len] = b_counter;
            b_index += 1;
        } else {
            storage[output_len] = if (b_counter.value > a_counter.value)
                b_counter
            else
                a_counter;
            a_index += 1;
            b_index += 1;
        }
        output_len += 1;
    }
    while (a_index < a.counters.len) : (a_index += 1) {
        storage[output_len] = a.counters[a_index];
        output_len += 1;
    }
    while (b_index < b.counters.len) : (b_index += 1) {
        storage[output_len] = b.counters[b_index];
        output_len += 1;
    }
    if (output_len > max_counters) return error.TooManyCounters;
    return .{ .counters = storage[0..output_len] };
}

/// Advance one device counter without mutating the input vector.
///
/// As upstream, an existing counter becomes `max(value + 1, now)`, while a new
/// counter becomes `max(1, now)`. Overflow is an error rather than wraparound.
pub fn advance(arena: Allocator, v: Vector, id: u64, now: u64) !Vector {
    try validate(v);
    for (v.counters, 0..) |counter, index| {
        if (counter.id == id) return advanceExisting(arena, v, index, now);
        if (counter.id > id) return advanceInsert(arena, v, index, id, now);
    }
    return advanceInsert(arena, v, v.counters.len, id, now);
}

/// Require at most 64 strictly sorted, unique counter IDs.
pub fn validate(v: Vector) !void {
    if (v.counters.len > max_counters) return error.TooManyCounters;
    if (v.counters.len < 2) return;

    var previous = v.counters[0].id;
    for (v.counters[1..]) |counter| {
        if (counter.id <= previous) return error.InvalidVector;
        previous = counter.id;
    }
}

/// Reconcile one local and remote version of a file.
///
/// Strict descendants keep or take directly. Concurrent live-versus-deleted
/// versions keep the live entry and merge vectors. Identical payloads, including
/// permission-only edits and directories, merge without a conflict copy. Other
/// concurrent edits use modification time and then Syncthing's vector tie-break
/// to choose the winner. Concurrent live type changes fail closed.
pub fn decide(local: FileInfo, remote: FileInfo) !Action {
    const local_version = local.version orelse Vector{};
    const remote_version = remote.version orelse Vector{};
    try validate(local_version);
    try validate(remote_version);

    const order = compare(local_version, remote_version);
    switch (order) {
        .equal => {
            if (!equivalent(local, remote)) return error.InconsistentEqualVersions;
            return .keep;
        },
        .before => return .take,
        .after => return .keep,
        .concurrent_before,
        .concurrent_after,
        => return decideConcurrent(local, remote, order),
    }
}

fn advanceExisting(arena: Allocator, v: Vector, index: usize, now: u64) !Vector {
    const current = v.counters[index].value;
    if (current == math.maxInt(u64)) return error.CounterOverflow;

    const counters = try arena.dupe(Counter, v.counters);
    counters[index].value = @max(current + 1, now);
    return .{ .counters = counters };
}

fn advanceInsert(
    arena: Allocator,
    v: Vector,
    index: usize,
    id: u64,
    now: u64,
) !Vector {
    if (v.counters.len == max_counters) return error.TooManyCounters;

    const counters = try arena.alloc(Counter, v.counters.len + 1);
    @memcpy(counters[0..index], v.counters[0..index]);
    counters[index] = .{ .id = id, .value = @max(1, now) };
    @memcpy(counters[index + 1 ..], v.counters[index..]);
    return .{ .counters = counters };
}

fn decideConcurrent(local: FileInfo, remote: FileInfo, order: Order) !Action {
    if (local.deleted != remote.deleted) {
        return if (local.deleted) .merge_remote else .merge_local;
    }
    if (!local.deleted and local.type != remote.type) {
        return error.ConcurrentTypeMismatch;
    }

    const winner = conflictWinner(local, remote, order);
    if (local.deleted or samePayload(local, remote)) {
        return if (winner == .local) .merge_local else .merge_remote;
    }
    return if (winner == .local) .conflict_local else .conflict_remote;
}

const Winner = enum { local, remote };

fn conflictWinner(local: FileInfo, remote: FileInfo, order: Order) Winner {
    if (local.modified_s > remote.modified_s) return .local;
    if (local.modified_s < remote.modified_s) return .remote;
    if (local.modified_ns > remote.modified_ns) return .local;
    if (local.modified_ns < remote.modified_ns) return .remote;
    return if (order == .concurrent_after) .local else .remote;
}

fn equivalent(local: FileInfo, remote: FileInfo) bool {
    if (digestOnlyMismatch(local, remote)) return false;
    return scan.same(local, remote);
}

fn samePayload(local: FileInfo, remote: FileInfo) bool {
    var left = local;
    var right = remote;
    // Permission-only concurrent edits have a deterministic metadata winner.
    left.no_permissions = true;
    right.no_permissions = true;
    return equivalent(left, right);
}

fn digestOnlyMismatch(local: FileInfo, remote: FileInfo) bool {
    if (local.deleted or remote.deleted) return false;
    if (local.type != .FILE_INFO_TYPE_FILE) return false;
    if (remote.type != .FILE_INFO_TYPE_FILE) return false;
    if (local.blocks.len != 0 or remote.blocks.len != 0) return false;
    if (local.blocks_hash.len == 0 and remote.blocks_hash.len == 0) return false;
    if (local.size != remote.size) return true;
    return !mem.eql(u8, local.blocks_hash, remote.blocks_hash);
}

fn expectVector(expected: []const Counter, actual: Vector) !void {
    try testing.expectEqual(expected.len, actual.counters.len);
    for (expected, actual.counters) |wanted, actual_counter| {
        try testing.expectEqual(wanted.id, actual_counter.id);
        try testing.expectEqual(wanted.value, actual_counter.value);
    }
}

test "compare matches upstream ordering examples including zero counters" {
    const cases = [_]struct { a: Vector, b: Vector, expected: Order }{
        .{ .a = .{}, .b = .{}, .expected = .equal },
        .{
            .a = .{ .counters = &.{.{ .id = 42, .value = 0 }} },
            .b = .{},
            .expected = .equal,
        },
        .{
            .a = .{ .counters = &.{.{ .id = 42, .value = 2 }} },
            .b = .{ .counters = &.{.{ .id = 42, .value = 1 }} },
            .expected = .after,
        },
        .{
            .a = .{ .counters = &.{.{ .id = 42, .value = 1 }} },
            .b = .{ .counters = &.{.{ .id = 42, .value = 2 }} },
            .expected = .before,
        },
        .{
            .a = .{ .counters = &.{.{ .id = 42, .value = 2 }} },
            .b = .{ .counters = &.{.{ .id = 43, .value = 1 }} },
            .expected = .concurrent_after,
        },
        .{
            .a = .{ .counters = &.{.{ .id = 43, .value = 1 }} },
            .b = .{ .counters = &.{.{ .id = 42, .value = 2 }} },
            .expected = .concurrent_before,
        },
        .{
            .a = .{ .counters = &.{
                .{ .id = 22, .value = 23 },
                .{ .id = 42, .value = 1 },
            } },
            .b = .{ .counters = &.{
                .{ .id = 22, .value = 22 },
                .{ .id = 42, .value = 2 },
            } },
            .expected = .concurrent_after,
        },
        .{
            .a = .{ .counters = &.{
                .{ .id = 22, .value = 21 },
                .{ .id = 42, .value = 2 },
            } },
            .b = .{ .counters = &.{
                .{ .id = 22, .value = 22 },
                .{ .id = 42, .value = 1 },
            } },
            .expected = .concurrent_before,
        },
    };
    for (cases) |case| try testing.expectEqual(case.expected, compare(case.a, case.b));
}

test "validate accepts sorted zero and boundary IDs and rejects malformed vectors" {
    try validate(.{});
    try validate(.{ .counters = &.{
        .{ .id = 0, .value = 0 },
        .{ .id = math.maxInt(u64), .value = math.maxInt(u64) },
    } });
    try testing.expectError(error.InvalidVector, validate(.{ .counters = &.{
        .{ .id = 2, .value = 1 },
        .{ .id = 1, .value = 1 },
    } }));
    try testing.expectError(error.InvalidVector, validate(.{ .counters = &.{
        .{ .id = 2, .value = 1 },
        .{ .id = 2, .value = 2 },
    } }));

    var counters: [max_counters + 1]Counter = undefined;
    for (&counters, 0..) |*counter, index| {
        counter.* = .{ .id = @intCast(index), .value = 1 };
    }
    try validate(.{ .counters = counters[0..max_counters] });
    try testing.expectError(error.TooManyCounters, validate(.{ .counters = &counters }));
}

test "advance matches upstream append insert and timestamp examples" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    var value = try advance(gpa, .{}, 42, 5);
    try expectVector(&.{.{ .id = 42, .value = 5 }}, value);
    value = try advance(gpa, value, 36, 6);
    try expectVector(&.{
        .{ .id = 36, .value = 6 },
        .{ .id = 42, .value = 5 },
    }, value);
    value = try advance(gpa, value, 37, 7);
    try expectVector(&.{
        .{ .id = 36, .value = 6 },
        .{ .id = 37, .value = 7 },
        .{ .id = 42, .value = 5 },
    }, value);

    const before_update = value;
    value = try advance(gpa, value, 37, 1);
    try expectVector(&.{
        .{ .id = 36, .value = 6 },
        .{ .id = 37, .value = 8 },
        .{ .id = 42, .value = 5 },
    }, value);
    try testing.expectEqual(@as(u64, 7), before_update.counters[1].value);
    value = try advance(gpa, value, 37, 100);
    try testing.expectEqual(@as(u64, 100), value.counters[1].value);
    value = try advance(gpa, value, 37, 50);
    try testing.expectEqual(@as(u64, 101), value.counters[1].value);

    const zero_now = try advance(gpa, .{}, 7, 0);
    try expectVector(&.{.{ .id = 7, .value = 1 }}, zero_now);
}

test "merge takes the sorted pointwise maximum without changing inputs" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const a: Vector = .{ .counters = &.{
        .{ .id = 10, .value = 1 },
        .{ .id = 20, .value = 2 },
        .{ .id = 30, .value = 1 },
    } };
    const b: Vector = .{ .counters = &.{
        .{ .id = 5, .value = 1 },
        .{ .id = 10, .value = 2 },
        .{ .id = 15, .value = 1 },
        .{ .id = 20, .value = 1 },
        .{ .id = 25, .value = 1 },
        .{ .id = 35, .value = 1 },
    } };
    const merged = try merge(gpa, a, b);
    try expectVector(&.{
        .{ .id = 5, .value = 1 },
        .{ .id = 10, .value = 2 },
        .{ .id = 15, .value = 1 },
        .{ .id = 20, .value = 2 },
        .{ .id = 25, .value = 1 },
        .{ .id = 30, .value = 1 },
        .{ .id = 35, .value = 1 },
    }, merged);
    try testing.expectEqual(@as(u64, 1), a.counters[0].value);
    try testing.expectEqual(@as(u64, 1), b.counters[3].value);
}

test "counter capacity and overflow are explicit errors" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var a_counters: [max_counters]Counter = undefined;
    var b_counters: [max_counters]Counter = undefined;
    for (&a_counters, &b_counters, 0..) |*a, *b, index| {
        a.* = .{ .id = @intCast(index), .value = 1 };
        b.* = .{ .id = @intCast(index + max_counters), .value = 1 };
    }
    const a: Vector = .{ .counters = &a_counters };
    const b: Vector = .{ .counters = &b_counters };
    try testing.expectError(error.TooManyCounters, merge(gpa, a, b));
    try testing.expectError(error.TooManyCounters, advance(gpa, a, max_counters, 1));

    const saturated: Vector = .{ .counters = &.{.{
        .id = 42,
        .value = math.maxInt(u64),
    }} };
    try testing.expectError(error.CounterOverflow, advance(gpa, saturated, 42, 0));
}

const oracle_ids = [_]u64{ 0, 1, 22, 42, 43, 77, math.maxInt(u64) };

fn oracleVector(gen: *testingx.Gen, storage: *[oracle_ids.len]Counter) Vector {
    var len: usize = 0;
    for (oracle_ids) |id| {
        const present = gen.intRangeAtMost(u8, 0, 3);
        if (present == 0) continue;
        storage[len] = .{
            .id = id,
            .value = gen.intRangeAtMost(u64, 0, 3),
        };
        len += 1;
    }
    return .{ .counters = storage[0..len] };
}

fn oracleFind(v: Vector, id: u64) ?Counter {
    for (v.counters) |counter| {
        if (counter.id == id) return counter;
    }
    return null;
}

fn oracleValue(v: Vector, id: u64) u64 {
    const counter = oracleFind(v, id) orelse return 0;
    return counter.value;
}

fn oracleCompare(a: Vector, b: Vector) Order {
    var result: Order = .equal;
    for (oracle_ids) |id| {
        const a_value = oracleValue(a, id);
        const b_value = oracleValue(b, id);
        if (a_value == b_value) continue;
        const difference: Order = if (a_value > b_value) .after else .before;
        if (result == .equal) {
            result = difference;
        } else if (result != difference) {
            return if (result == .after) .concurrent_after else .concurrent_before;
        }
    }
    return result;
}

fn expectOracleMerge(a: Vector, b: Vector, merged: Vector) !void {
    try validate(merged);
    var expected_index: usize = 0;
    for (oracle_ids) |id| {
        const a_counter = oracleFind(a, id);
        const b_counter = oracleFind(b, id);
        if (a_counter == null and b_counter == null) continue;
        try testing.expect(expected_index < merged.counters.len);
        const actual = merged.counters[expected_index];
        try testing.expectEqual(id, actual.id);
        try testing.expectEqual(@max(oracleValue(a, id), oracleValue(b, id)), actual.value);
        expected_index += 1;
    }
    try testing.expectEqual(expected_index, merged.counters.len);
}

const Oracle = struct {
    fn run(_: void, gen: *testingx.Gen) !void {
        var a_storage: [oracle_ids.len]Counter = undefined;
        var b_storage: [oracle_ids.len]Counter = undefined;
        const a = oracleVector(gen, &a_storage);
        const b = oracleVector(gen, &b_storage);
        try testing.expectEqual(oracleCompare(a, b), compare(a, b));

        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        const gpa = arena.allocator();
        const merged = try merge(gpa, a, b);
        try expectOracleMerge(a, b, merged);
        const reverse = try merge(gpa, b, a);
        try expectVector(merged.counters, reverse);
    }
};

test "compare and merge match an independent counter-map oracle" {
    try testingx.check({}, Oracle.run, .{ .runs = 500 });
}

const content_a = testingx.hex(
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
);
const content_b = testingx.hex(
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
);

fn liveFile(version: Vector, blocks_hash: []const u8) FileInfo {
    return .{
        .version = version,
        .size = 3,
        .blocks_hash = blocks_hash,
    };
}

fn deletedFile(version: Vector) FileInfo {
    return .{ .version = version, .deleted = true };
}

fn directoryFile(version: Vector) FileInfo {
    return .{
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .version = version,
        .permissions = 0o755,
    };
}

fn symlinkFile(version: Vector, target: []const u8) FileInfo {
    return .{
        .type = .FILE_INFO_TYPE_SYMLINK,
        .version = version,
        .no_permissions = true,
        .symlink_target = target,
    };
}

test "decide keeps or takes strict descendants and checks equal-version content" {
    const older: Vector = .{ .counters = &.{.{ .id = 1, .value = 1 }} };
    const newer: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    try testing.expectEqual(Action.keep, try decide(
        liveFile(newer, content_a),
        liveFile(older, content_b),
    ));
    try testing.expectEqual(Action.take, try decide(
        liveFile(older, content_a),
        liveFile(newer, content_b),
    ));
    try testing.expectEqual(Action.keep, try decide(
        liveFile(newer, content_a),
        liveFile(newer, content_a),
    ));
    try testing.expectEqual(Action.keep, try decide(
        liveFile(.{}, content_a),
        liveFile(.{}, content_a),
    ));
    try testing.expectError(error.InconsistentEqualVersions, decide(
        liveFile(newer, content_a),
        liveFile(newer, content_b),
    ));
    try testing.expectError(error.InconsistentEqualVersions, decide(
        liveFile(newer, content_a),
        deletedFile(newer),
    ));

    var wrong_size = liveFile(newer, content_a);
    wrong_size.size = 4;
    try testing.expectError(error.InconsistentEqualVersions, decide(
        liveFile(newer, content_a),
        wrong_size,
    ));
}

test "concurrent edits use mtime then the upstream vector tie-break" {
    const local_version: Vector = .{ .counters = &.{
        .{ .id = 22, .value = 23 },
        .{ .id = 42, .value = 1 },
    } };
    const remote_version: Vector = .{ .counters = &.{
        .{ .id = 22, .value = 22 },
        .{ .id = 42, .value = 2 },
    } };
    var local = liveFile(local_version, content_a);
    var remote = liveFile(remote_version, content_b);
    local.modified_s = 41;
    remote.modified_s = 41;
    try testing.expectEqual(Action.conflict_local, try decide(local, remote));
    try testing.expectEqual(Action.conflict_remote, try decide(remote, local));

    remote.modified_s = 42;
    try testing.expectEqual(Action.conflict_remote, try decide(local, remote));
    remote.modified_s = 41;
    local.modified_ns = 10;
    remote.modified_ns = 9;
    try testing.expectEqual(Action.conflict_local, try decide(local, remote));
}

test "identical concurrent content and two tombstones merge without a copy" {
    const local_version: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    const remote_version: Vector = .{ .counters = &.{.{ .id = 2, .value = 1 }} };
    var local = liveFile(local_version, content_a);
    var remote = liveFile(remote_version, content_a);
    local.modified_s = 10;
    remote.modified_s = 11;
    try testing.expectEqual(Action.merge_remote, try decide(local, remote));
    try testing.expectEqual(Action.merge_local, try decide(remote, local));

    var local_deleted = deletedFile(local_version);
    var remote_deleted = deletedFile(remote_version);
    local_deleted.modified_s = 10;
    remote_deleted.modified_s = 11;
    try testing.expectEqual(Action.merge_remote, try decide(local_deleted, remote_deleted));
    remote_deleted.modified_s = 10;
    try testing.expectEqual(Action.merge_local, try decide(local_deleted, remote_deleted));

    local = liveFile(local_version, content_a);
    remote = liveFile(remote_version, content_a);
    try testing.expectEqual(Action.merge_local, try decide(local, remote));
}

test "concurrent edit versus delete keeps the live file and merges" {
    const local_version: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    const remote_version: Vector = .{ .counters = &.{.{ .id = 2, .value = 1 }} };
    var local = liveFile(local_version, content_a);
    var remote = deletedFile(remote_version);
    local.modified_s = 1;
    remote.modified_s = 100;
    try testing.expectEqual(Action.merge_local, try decide(local, remote));
    try testing.expectEqual(Action.merge_remote, try decide(remote, local));
}

test "equal versions reject a tracked mode mismatch" {
    const version: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    var local = liveFile(version, content_a);
    var remote = liveFile(version, content_a);
    local.permissions = 0o644;
    remote.permissions = 0o600;
    try testing.expectError(error.InconsistentEqualVersions, decide(local, remote));

    remote.no_permissions = true;
    try testing.expectEqual(Action.keep, try decide(local, remote));
    remote.no_permissions = false;
    remote.permissions = 0o100644;
    local.permissions = 0o644;
    try testing.expectEqual(Action.keep, try decide(local, remote));
}

test "concurrent mode edits merge without a conflict copy" {
    const local_version: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    const remote_version: Vector = .{ .counters = &.{.{ .id = 2, .value = 1 }} };
    var local = liveFile(local_version, content_a);
    var remote = liveFile(remote_version, content_a);
    local.permissions = 0o644;
    remote.permissions = 0o600;
    local.modified_s = 10;
    remote.modified_s = 11;
    try testing.expectEqual(Action.merge_remote, try decide(local, remote));
    try testing.expectEqual(Action.merge_local, try decide(remote, local));

    remote.blocks_hash = content_b;
    try testing.expectEqual(Action.conflict_remote, try decide(local, remote));
}

test "concurrent directories use deterministic metadata merges" {
    const local_version: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    const remote_version: Vector = .{ .counters = &.{.{ .id = 2, .value = 1 }} };
    var local = directoryFile(local_version);
    var remote = directoryFile(remote_version);
    local.size = 0;
    remote.size = 128;
    local.permissions = 0o755;
    remote.permissions = 0o700;
    local.modified_s = 10;
    remote.modified_s = 11;
    try testing.expectEqual(Action.merge_remote, try decide(local, remote));
    try testing.expectEqual(Action.merge_local, try decide(remote, local));

    remote.version = local.version;
    try testing.expectError(error.InconsistentEqualVersions, decide(local, remote));
}

test "concurrent symlink targets merge or conflict like file contents" {
    const local_version: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    const remote_version: Vector = .{ .counters = &.{.{ .id = 2, .value = 1 }} };
    var local = symlinkFile(local_version, "target-a");
    var remote = symlinkFile(remote_version, "target-a");
    local.modified_s = 10;
    remote.modified_s = 11;
    try testing.expectEqual(Action.merge_remote, try decide(local, remote));

    remote.symlink_target = "target-b";
    try testing.expectEqual(Action.conflict_remote, try decide(local, remote));
    try testing.expectEqual(Action.conflict_local, try decide(remote, local));

    remote.version = local.version;
    try testing.expectError(error.InconsistentEqualVersions, decide(local, remote));
}

test "concurrent live type mismatches fail closed" {
    const local_version: Vector = .{ .counters = &.{.{ .id = 1, .value = 2 }} };
    const remote_version: Vector = .{ .counters = &.{.{ .id = 2, .value = 1 }} };
    const local = liveFile(local_version, content_a);
    const remote = directoryFile(remote_version);
    try testing.expectError(error.ConcurrentTypeMismatch, decide(local, remote));
    try testing.expectError(error.ConcurrentTypeMismatch, decide(remote, local));
}

test "decide validates both vectors before reconciling" {
    const invalid: Vector = .{ .counters = &.{
        .{ .id = 2, .value = 1 },
        .{ .id = 1, .value = 1 },
    } };
    try testing.expectError(error.InvalidVector, decide(
        liveFile(invalid, content_a),
        liveFile(.{}, content_a),
    ));
    try testing.expectError(error.InvalidVector, decide(
        liveFile(.{}, content_a),
        liveFile(invalid, content_a),
    ));
}
