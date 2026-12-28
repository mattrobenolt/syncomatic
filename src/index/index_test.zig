const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const print = mem.print;
const testing = std.testing;
const FailingAllocator = testing.FailingAllocator;

const Index = @import("Index.zig");
const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;
const Revision = types.Revision;
const Visit = types.Visit;

const device_count: u8 = 3;
const test_paths = [_][]const u8{
    "\x00",      "\x00\x00", "\x00\xff", "a",   "a\x00", "a\x00\x00",
    "a\x00\xff", "a/0",      "a/1",      "a/2", "b",     "b/0",
    "b/1",       "c",        "c/0",      "c/1", "d",     "d/0",
    "d/1",       "e",        "e/0",      "e/1", "z",     "z/0",
    "\x80",      "\x80\x00", "\xff",
};
const path_count = test_paths.len;

fn makeRevision(version: u64, salt: u64) Revision {
    var result: Revision = .{
        .version = version,
        .size = 1_000 + salt,
        .mtime_ns = @intCast(1_700_000_000_000_000_000 + @as(u64, salt)),
        .mode = @intCast(0o600 + salt % 8),
        .deleted = salt % 4 == 0,
        .block_hash = @splat(0),
    };
    mem.writeInt(u64, result.block_hash[0..8], salt, .little);
    mem.writeInt(u64, result.block_hash[8..16], version, .little);
    return result;
}

fn makeEntry(version: u64, salt: u64, sequence: u64) Entry {
    return .{ .revision = makeRevision(version, salt), .sequence = sequence };
}

fn expectEntryEqual(expected: ?Entry, actual: ?Entry) !void {
    if (expected == null or actual == null) {
        try testing.expectEqual(expected == null, actual == null);
        return;
    }
    const expected_entry = expected.?;
    const actual_entry = actual.?;
    try testing.expectEqual(expected_entry.sequence, actual_entry.sequence);
    try testing.expect(expected_entry.revision.eql(&actual_entry.revision));
}

const Reference = struct {
    const Key = struct {
        path: u16,
        device: u8,
    };

    map: std.AutoHashMapUnmanaged(Key, Entry) = .empty,

    fn deinit(self: *Reference, gpa: Allocator) void {
        self.map.deinit(gpa);
        self.* = undefined;
    }

    fn get(self: *const Reference, path: u16, device: u8) ?Entry {
        return self.map.get(.{ .path = path, .device = device });
    }

    fn apply(self: *Reference, gpa: Allocator, path: u16, change: Change) !void {
        const key: Key = .{ .path = path, .device = change.device };
        if (change.value) |entry_value| {
            try self.map.put(gpa, key, entry_value);
        } else {
            _ = self.map.remove(key);
        }
    }
};

fn findPath(path: []const u8) ?u16 {
    for (test_paths, 0..) |candidate, index| {
        if (mem.eql(u8, candidate, path)) return @intCast(index);
    }
    return null;
}

const ScanCheck = struct {
    reference: *const Reference,
    seen: [path_count][device_count]bool = @splat(@splat(false)),
    values: [path_count][device_count]?Entry = @splat(@splat(null)),
    valid: bool = true,

    fn callback(context: *anyopaque, path: []const u8, device: u8, entry: *const Entry) void {
        const self: *ScanCheck = @ptrCast(@alignCast(context));
        const path_index = findPath(path) orelse {
            self.valid = false;
            return;
        };
        if (device >= device_count) {
            self.valid = false;
            return;
        }
        if (self.seen[path_index][device]) self.valid = false;
        self.seen[path_index][device] = true;
        self.values[path_index][device] = entry.*;
    }

    fn verify(self: *const ScanCheck, prefix: []const u8) !void {
        try testing.expect(self.valid);
        for (test_paths, 0..) |path, path_index| {
            for (0..device_count) |device_index| {
                const device: u8 = @intCast(device_index);
                const matches = mem.startsWith(u8, path, prefix);
                const expected = if (matches)
                    self.reference.get(@intCast(path_index), device)
                else
                    null;
                try expectEntryEqual(expected, self.values[path_index][device]);
            }
        }
    }
};

fn expectPathList(
    index: *const Index,
    reference: *const Reference,
    paths: []const []const u8,
) !void {
    for (paths, 0..) |path, path_index| {
        for (0..device_count) |device_index| {
            const device: u8 = @intCast(device_index);
            const expected = reference.get(@intCast(path_index), device);
            try expectEntryEqual(expected, index.get(path, device));
        }
    }
}

fn expectPoints(index: *const Index, reference: *const Reference) !void {
    try expectPathList(index, reference, &test_paths);
}

fn expectScan(index: *const Index, reference: *const Reference, prefix: []const u8) !void {
    var check: ScanCheck = .{ .reference = reference };
    const visit: Visit = .{ .context = &check, .callback = ScanCheck.callback };
    index.scan(prefix, visit);
    try check.verify(prefix);
}

fn loadBase(index: *Index, reference: *Reference, gpa: Allocator) !void {
    for (test_paths, 0..) |path, path_index| {
        if (path_index % 2 != 0) continue;
        var entries: [device_count]?Entry = @splat(null);
        for (0..device_count) |device_index| {
            if ((path_index + device_index) % 5 == 0) continue;
            const salt: u64 = if (device_index == 2 and path_index % 3 == 0) 99 else 42;
            const version: u64 = @intCast(path_index % 4);
            entries[device_index] = makeEntry(version, salt, path_index * 10 + device_index);
        }
        try index.append(path, entries);
        for (entries, 0..) |entry_value, device_index| {
            if (entry_value == null) continue;
            const change: Change = .{
                .path = path,
                .device = @intCast(device_index),
                .value = entry_value,
            };
            try reference.apply(gpa, @intCast(path_index), change);
        }
    }
}

test "empty index and invalid device lookups" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    try testing.expectEqual(null, index.get("missing", 0));
    try testing.expectEqual(null, index.get("missing", 3));
    try testing.expectEqual(null, index.get("missing", 255));
    try index.compact();
    try testing.expectEqual(@as(usize, 0), index.base.rows.len);
}

test "exact revisions group without merging equal version IDs" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    const shared = makeEntry(7, 42, 10);
    const different = makeEntry(7, 43, 30);
    try index.append("path", .{ shared, shared, different });

    try expectEntryEqual(shared, index.get("path", 0));
    try expectEntryEqual(different, index.get("path", 2));
    const rejoined = makeEntry(7, 43, 40);
    try index.apply(&.{.{ .path = "path", .device = 0, .value = rejoined }});
    try expectEntryEqual(rejoined, index.get("path", 0));
    try expectEntryEqual(shared, index.get("path", 1));
    try expectEntryEqual(different, index.get("path", 2));
    try testing.expectEqual(@as(u32, 1), index.delta.getPtr("path").?.revision_count);

    try index.compact();
    try testing.expectEqual(@as(usize, 2), index.base.revisions.items.len);
    try expectEntryEqual(rejoined, index.get("path", 0));
    try expectEntryEqual(shared, index.get("path", 1));
    try expectEntryEqual(different, index.get("path", 2));
}

test "removal differs from a visible tombstone" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    const live = makeEntry(1, 42, 1);
    const tombstone = makeEntry(2, 4, 2);
    try testing.expect(tombstone.revision.deleted);
    try index.append("a", .{ live, live, null });
    try index.apply(&.{
        .{ .path = "a", .device = 0, .value = tombstone },
        .{ .path = "a", .device = 1, .value = null },
        .{ .path = "b", .device = 2, .value = tombstone },
    });

    var reference: Reference = .{};
    defer reference.deinit(testing.allocator);
    try reference.map.put(testing.allocator, .{ .path = findPath("a").?, .device = 0 }, tombstone);
    try reference.map.put(testing.allocator, .{ .path = findPath("b").?, .device = 2 }, tombstone);
    try expectScan(&index, &reference, "");
    try expectEntryEqual(null, index.get("a", 1));

    try index.compact();
    try expectScan(&index, &reference, "");
    try testing.expectEqual(@as(usize, 2), index.base.rows.len);
}

test "append validates order and edits close bulk loading" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    try index.append("b", .{ null, null, null });
    try testing.expectError(error.UnsortedPath, index.append("a", .{ null, null, null }));
    try testing.expectError(error.UnsortedPath, index.append("b", .{ null, null, null }));
    try index.apply(&.{});
    try testing.expectError(error.BulkLoadClosed, index.append("c", .{ null, null, null }));
}

test "path validation matches journal limits" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    var long_path: [4097]u8 = @splat('x');
    try testing.expectError(error.EmptyPath, index.append("", .{ null, null, null }));
    try testing.expectError(error.PathTooLong, index.append(&long_path, .{ null, null, null }));
    try testing.expectError(error.EmptyPath, index.apply(&.{
        .{ .path = "", .device = 0, .value = null },
    }));
    try testing.expectError(error.PathTooLong, index.apply(&.{
        .{ .path = &long_path, .device = 0, .value = null },
    }));
    try index.append("a", .{ null, null, null });
}

test "invalid batches are atomic and leave bulk loading open" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    const original = makeEntry(1, 42, 1);
    const replacement = makeEntry(2, 43, 2);
    try index.append("a", .{ original, null, null });
    const changes = [_]Change{
        .{ .path = "a", .device = 0, .value = replacement },
        .{ .path = "b", .device = 3, .value = replacement },
    };
    try testing.expectError(error.InvalidDevice, index.apply(&changes));
    try expectEntryEqual(original, index.get("a", 0));
    try expectEntryEqual(null, index.get("b", 0));
    try index.append("b", .{ null, replacement, null });
    try expectEntryEqual(replacement, index.get("b", 1));
}

test "append and apply own path bytes" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    const entry_value = makeEntry(1, 42, 1);
    const base_path = try testing.allocator.dupe(u8, "base");
    defer testing.allocator.free(base_path);
    try index.append(base_path, .{ entry_value, null, null });
    @memset(base_path, 'x');

    const delta_path = try testing.allocator.dupe(u8, "delta");
    defer testing.allocator.free(delta_path);
    try index.apply(&.{.{ .path = delta_path, .device = 1, .value = entry_value }});
    @memset(delta_path, 'y');
    try expectEntryEqual(entry_value, index.get("base", 0));
    try expectEntryEqual(entry_value, index.get("delta", 1));
}

test "compaction drops obsolete paths and delta state" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    const old = makeEntry(1, 42, 1);
    const current = makeEntry(2, 43, 2);
    try index.append("a", .{ old, old, old });
    try index.append("c", .{ old, null, null });
    try index.apply(&.{
        .{ .path = "a", .device = 0, .value = null },
        .{ .path = "a", .device = 1, .value = null },
        .{ .path = "a", .device = 2, .value = null },
        .{ .path = "b", .device = 0, .value = old },
        .{ .path = "b", .device = 0, .value = null },
        .{ .path = "c", .device = 0, .value = current },
    });
    try index.compact();

    try testing.expectEqual(@as(usize, 0), index.delta.count());
    try testing.expectEqual(@as(usize, 1), index.base.rows.len);
    try testing.expectEqual(@as(usize, 1), index.base.revisions.items.len);
    try expectEntryEqual(null, index.get("a", 0));
    try expectEntryEqual(null, index.get("b", 0));
    try expectEntryEqual(current, index.get("c", 0));

    try index.apply(&.{.{ .path = "c", .device = 0, .value = null }});
    try index.compact();
    try testing.expectEqual(@as(usize, 0), index.base.rows.len);
    try testing.expectEqual(@as(usize, 0), index.base.revisions.items.len);
    try testing.expectEqual(@as(usize, 0), index.base.path_bytes.items.len);
}

test "random updates and scans match an independent map" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    var reference: Reference = .{};
    defer reference.deinit(testing.allocator);
    try loadBase(&index, &reference, testing.allocator);
    try expectPoints(&index, &reference);
    try expectScan(&index, &reference, "");

    var prng: std.Random.DefaultPrng = .init(0x51_4d_49_44_45_58);
    const random = prng.random();
    for (0..2_000) |step| {
        const path_index = random.intRangeLessThan(u16, 0, path_count);
        const device = random.intRangeLessThan(u8, 0, device_count);
        const value: ?Entry = if (random.uintLessThan(u8, 5) == 0)
            null
        else
            makeEntry(random.uintLessThan(u64, 8), random.uintLessThan(u64, 12), step + 100);
        const change: Change = .{
            .path = test_paths[path_index],
            .device = device,
            .value = value,
        };
        try index.apply(&.{change});
        try reference.apply(testing.allocator, path_index, change);

        if (step % 29 == 0) try expectPoints(&index, &reference);
        if (step % 47 == 0) try expectScan(&index, &reference, "a/");
        if (step % 83 == 0) try expectScan(&index, &reference, "");
        if (step % 251 == 0) {
            try index.compact();
            try testing.expectEqual(@as(usize, 0), index.delta.count());
            try expectPoints(&index, &reference);
            try expectScan(&index, &reference, "");
        }
    }
    try index.compact();
    try expectPoints(&index, &reference);
    try expectScan(&index, &reference, "b");
    try expectScan(&index, &reference, "missing");
    try expectScan(&index, &reference, "");
}

fn expectBinaryScans(index: *const Index, reference: *const Reference) !void {
    try expectScan(index, reference, "\x00");
    try expectScan(index, reference, "a\x00");
    try expectScan(index, reference, "\x80");
    try expectScan(index, reference, "\xff");
    try expectScan(index, reference, "");
}

test "binary prefixes merge base and delta in byte order" {
    var index: Index = .init(testing.allocator);
    defer index.deinit();
    var reference: Reference = .{};
    defer reference.deinit(testing.allocator);
    try loadBase(&index, &reference, testing.allocator);
    const changes = [_]Change{
        .{ .path = "\x00", .device = 0, .value = makeEntry(1, 42, 1) },
        .{ .path = "\x00\x00", .device = 1, .value = makeEntry(2, 43, 2) },
        .{ .path = "a\x00", .device = 2, .value = makeEntry(3, 44, 3) },
        .{ .path = "a\x00\x00", .device = 0, .value = makeEntry(4, 45, 4) },
        .{ .path = "\x80", .device = 1, .value = makeEntry(5, 46, 5) },
        .{ .path = "\x80\x00", .device = 2, .value = makeEntry(6, 47, 6) },
    };
    try index.apply(&changes);
    for (changes) |change| {
        try reference.apply(testing.allocator, findPath(change.path).?, change);
    }
    try expectPoints(&index, &reference);
    try expectBinaryScans(&index, &reference);
    try index.compact();
    try expectPoints(&index, &reference);
    try expectBinaryScans(&index, &reference);
}

fn expectApplyFailureState(index: *const Index, original: Entry) !void {
    for (0..device_count) |device_index| {
        const device: u8 = @intCast(device_index);
        const expected: ?Entry = if (device == 0) original else null;
        try expectEntryEqual(expected, index.get("a", device));
        try expectEntryEqual(null, index.get("b", device));
        try expectEntryEqual(null, index.get("c", device));
    }
}

test "existing delta overwrites do not allocate" {
    var failing: FailingAllocator = .init(testing.allocator, .{});
    var index: Index = .init(failing.allocator());
    defer index.deinit();
    try index.apply(&.{.{ .path = "a", .device = 0, .value = makeEntry(1, 42, 1) }});
    failing.fail_index = failing.alloc_index;
    try index.apply(&.{
        .{ .path = "a", .device = 0, .value = makeEntry(2, 43, 2) },
        .{ .path = "a", .device = 1, .value = makeEntry(2, 43, 3) },
        .{ .path = "a", .device = 0, .value = null },
    });
    try testing.expect(!failing.has_induced_failure);
    try expectEntryEqual(null, index.get("a", 0));
    try expectEntryEqual(makeEntry(2, 43, 3), index.get("a", 1));
}

test "apply is atomic at every allocation failure" {
    var fail_offset: usize = 0;
    var saw_failure = false;
    while (fail_offset < 32) : (fail_offset += 1) {
        var failing: FailingAllocator = .init(testing.allocator, .{});
        var index: Index = .init(failing.allocator());
        defer index.deinit();
        const original = makeEntry(1, 42, 1);
        try index.append("a", .{ original, null, null });
        const changes = [_]Change{
            .{ .path = "a", .device = 0, .value = makeEntry(2, 43, 2) },
            .{ .path = "b", .device = 0, .value = makeEntry(3, 44, 3) },
            .{ .path = "b", .device = 1, .value = makeEntry(3, 44, 4) },
            .{ .path = "b", .device = 0, .value = makeEntry(4, 45, 5) },
            .{ .path = "c", .device = 2, .value = makeEntry(5, 46, 6) },
        };
        failing.fail_index = failing.alloc_index + fail_offset;
        if (index.apply(&changes)) {
            try testing.expect(!failing.has_induced_failure);
            try expectEntryEqual(changes[0].value, index.get("a", 0));
            try expectEntryEqual(changes[3].value, index.get("b", 0));
            try expectEntryEqual(changes[2].value, index.get("b", 1));
            try expectEntryEqual(changes[4].value, index.get("c", 2));
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            saw_failure = true;
            try expectApplyFailureState(&index, original);
        }
    }
    try testing.expect(saw_failure);
}

const split_initial_count = 40;
const split_path_count = 64;

test "apply rollback covers btree splits" {
    var storage: [split_path_count][16]u8 = undefined;
    var paths: [split_path_count][]const u8 = undefined;
    for (0..split_initial_count) |index| {
        paths[index] = try print(&storage[index], "p/{d:0>3}", .{index});
    }
    paths[split_initial_count] = "a/low";
    for (split_initial_count + 1..split_path_count) |index| {
        paths[index] = try print(&storage[index], "p/{d:0>3}", .{index - 1});
    }
    var initial: [split_initial_count]Change = undefined;
    var batch: [split_path_count - split_initial_count]Change = undefined;
    for (&initial, 0..) |*change, index| {
        change.* = .{ .path = paths[index], .device = 0, .value = makeEntry(1, 42, index + 1) };
    }
    for (&batch, split_initial_count..) |*change, index| {
        change.* = .{ .path = paths[index], .device = 1, .value = makeEntry(2, 43, index + 1) };
    }

    var fail_offset: usize = 0;
    var saw_failure = false;
    var saw_success = false;
    while (fail_offset < 256 and !saw_success) : (fail_offset += 1) {
        var failing: FailingAllocator = .init(testing.allocator, .{});
        var index: Index = .init(failing.allocator());
        defer index.deinit();
        var reference: Reference = .{};
        defer reference.deinit(testing.allocator);
        try index.apply(&initial);
        for (initial, 0..) |change, path_index| {
            try reference.apply(testing.allocator, @intCast(path_index), change);
        }
        failing.fail_index = failing.alloc_index + fail_offset;
        if (index.apply(&batch)) {
            try testing.expect(!failing.has_induced_failure);
            for (batch, split_initial_count..) |change, path_index| {
                try reference.apply(testing.allocator, @intCast(path_index), change);
            }
            try expectPathList(&index, &reference, &paths);
            try testing.expectEqual(@as(usize, 0), index.key_scratch.items.len);
            saw_success = true;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try expectPathList(&index, &reference, &paths);
            try testing.expectEqual(@as(usize, split_initial_count), index.delta.count());
            try testing.expect(index.key_scratch.items.len <= 2);
            saw_failure = true;
        }
    }
    try testing.expect(saw_failure);
    try testing.expect(saw_success);
}

test "repeated split failures retain only live fence keys" {
    var failing: FailingAllocator = .init(testing.allocator, .{});
    var index: Index = .init(failing.allocator());
    defer index.deinit();
    var storage: [31][16]u8 = undefined;
    var changes: [31]Change = undefined;
    for (&changes, &storage, 0..) |*change, *path, sequence| {
        const owned = try print(path, "p/{d:0>3}", .{sequence});
        change.* = .{ .path = owned, .device = 0, .value = makeEntry(1, 42, sequence) };
    }
    try index.apply(&changes);
    for (0..12) |attempt| {
        var buffer: [16]u8 = undefined;
        const path = if (attempt % 2 == 0)
            try print(&buffer, "a/{d:0>3}", .{1_000 - attempt})
        else
            try print(&buffer, "z/{d:0>3}", .{attempt});
        failing.fail_index = failing.alloc_index + 1;
        const change: Change = .{ .path = path, .device = 0, .value = null };
        try testing.expectError(error.OutOfMemory, index.apply(&.{change}));
        try testing.expect(index.key_scratch.items.len <= 2);
        try testing.expectEqual(@as(usize, 31), index.delta.count());
    }
    failing.fail_index = failing.alloc_index + 1_000_000;
    try index.compact();
    try testing.expectEqual(@as(usize, 0), index.key_scratch.items.len);
}

const compaction_paths = [3][]const u8{ "a", "a/0", "a/1" };

fn captureThreePaths(index: *const Index) [3][device_count]?Entry {
    var result: [3][device_count]?Entry = @splat(@splat(null));
    for (compaction_paths, 0..) |path, path_index| {
        for (0..device_count) |device_index| {
            result[path_index][device_index] = index.get(path, @intCast(device_index));
        }
    }
    return result;
}

fn expectThreePaths(index: *const Index, expected: *const [3][device_count]?Entry) !void {
    for (compaction_paths, 0..) |path, path_index| {
        for (0..device_count) |device_index| {
            const actual = index.get(path, @intCast(device_index));
            try expectEntryEqual(expected[path_index][device_index], actual);
        }
    }
}

test "compaction is atomic at every allocation failure" {
    var fail_offset: usize = 0;
    var saw_failure = false;
    while (fail_offset < 64) : (fail_offset += 1) {
        var failing: FailingAllocator = .init(testing.allocator, .{});
        var index: Index = .init(failing.allocator());
        defer index.deinit();
        try index.append("a", .{ makeEntry(1, 42, 1), null, null });
        try index.append("a/1", .{ makeEntry(2, 43, 2), null, null });
        try index.apply(&.{
            .{ .path = "a", .device = 0, .value = makeEntry(3, 44, 3) },
            .{ .path = "a/0", .device = 1, .value = makeEntry(4, 45, 4) },
            .{ .path = "a/1", .device = 0, .value = null },
        });
        const expected = captureThreePaths(&index);
        failing.fail_index = failing.alloc_index + fail_offset;
        if (index.compact()) {
            try testing.expect(!failing.has_induced_failure);
            try expectThreePaths(&index, &expected);
            try testing.expectEqual(@as(usize, 0), index.delta.count());
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            saw_failure = true;
            try expectThreePaths(&index, &expected);
            try testing.expect(index.delta.count() != 0);
        }
    }
    try testing.expect(saw_failure);
}

fn allocationWorkflow(gpa: Allocator) !void {
    var index: Index = .init(gpa);
    defer index.deinit();
    try index.append("a", .{ makeEntry(1, 42, 1), makeEntry(1, 42, 2), null });
    try index.append("b", .{ null, makeEntry(2, 43, 3), null });
    try index.apply(&.{
        .{ .path = "a", .device = 2, .value = makeEntry(3, 44, 4) },
        .{ .path = "c", .device = 0, .value = makeEntry(4, 45, 5) },
        .{ .path = "b", .device = 1, .value = null },
    });
    try index.compact();
    try index.apply(&.{.{ .path = "d", .device = 2, .value = makeEntry(5, 46, 6) }});
    try index.compact();
}

test "all allocation failure paths release their storage" {
    try testing.checkAllAllocationFailures(testing.allocator, allocationWorkflow, .{});
}
