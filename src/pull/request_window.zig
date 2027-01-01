//! Bounded in-flight block requests shared by one-file pull and two-way staging.
//!
//! A window tracks only request metadata: IDs, block numbers, and requested
//! response bytes. It does no I/O, allocates nothing, keeps no payloads, and
//! accepts responses in any order. Callers fill it while `canIssue` is true and
//! refill after each accepted response removes an entry with `take`.
//!
//! An empty window admits one positive block larger than the usual 1 MiB byte
//! budget, up to 16 MiB, for the legacy one-file path. Otherwise at most eight
//! requests and 1 MiB of requested response bytes may be in flight at once.

const std = @import("std");
const assert = std.debug.assert;
const math = std.math;
const testing = std.testing;

const testingx = @import("testingx");

pub const Window = struct {
    /// Maximum number of requests in flight at once.
    pub const capacity: usize = 8;

    const max_in_flight_bytes: u32 = 1024 * 1024;
    const max_single_size: i32 = 16 * 1024 * 1024;

    const Entry = struct {
        id: i32,
        block_no: u32,
        size: i32,
    };

    const empty_entry: Entry = .{ .id = 0, .block_no = 0, .size = 0 };

    /// An empty window that accepts any nonnegative starting ID.
    pub const empty: Window = .{
        .entries = @splat(empty_entry),
        .len = 0,
        .bytes = 0,
        .last_id = -1,
    };

    entries: [capacity]Entry,
    len: usize,
    bytes: u32,
    last_id: i32,

    /// Return true while at least one request is in flight.
    pub fn pending(self: *const Window) bool {
        self.assertValid();
        return self.len != 0;
    }

    /// Return whether a request for `size` response bytes fits right now.
    ///
    /// An empty window accepts any positive size up to 16 MiB, including one
    /// block over the 1 MiB budget. A nonempty window accepts positive sizes
    /// whose total with the outstanding bytes stays within 1 MiB, while fewer
    /// than eight requests are in flight. Non-positive sizes never fit.
    pub fn canIssue(self: *const Window, size: i32) bool {
        self.assertValid();
        if (size <= 0 or size > max_single_size) return false;
        if (self.len == 0) return true;
        if (self.len == capacity) return false;
        return self.bytes + @as(u32, @intCast(size)) <= max_in_flight_bytes;
    }

    /// Add one in-flight request.
    ///
    /// `id` starts at any nonnegative `i32` and must strictly increase for the
    /// window's lifetime; gaps are allowed and IDs are never reused. A failed
    /// call leaves the window and its ID history unchanged.
    pub fn issue(self: *Window, id: i32, block_no: u32, size: i32) !void {
        self.assertValid();
        if (id <= self.last_id) return error.InvalidRequestId;
        if (size <= 0 or size > max_single_size) return error.InvalidRequestSize;
        if (self.len == capacity) return error.WindowFull;
        if (self.len != 0) {
            const added: u32 = @intCast(size);
            if (self.bytes + added > max_in_flight_bytes) {
                return error.WindowBytesExceeded;
            }
        }

        self.entries[self.len] = .{
            .id = id,
            .block_no = block_no,
            .size = size,
        };
        self.len += 1;
        self.bytes += @intCast(size);
        self.last_id = id;
        self.assertValid();
    }

    /// Remove and return the block number for `id`.
    ///
    /// An unknown or already answered request is a fatal response mismatch.
    /// A failed call leaves the window unchanged.
    pub fn take(self: *Window, id: i32) !u32 {
        self.assertValid();
        for (self.entries[0..self.len], 0..) |entry, index| {
            if (entry.id != id) continue;
            const block_no = entry.block_no;
            const last = self.len - 1;
            for (index..last) |current| {
                self.entries[current] = self.entries[current + 1];
            }
            self.entries[last] = empty_entry;
            self.len = last;
            self.bytes -= @intCast(entry.size);
            self.assertValid();
            return block_no;
        }
        return error.ResponseIdMismatch;
    }

    fn assertValid(self: *const Window) void {
        assert(self.len <= capacity);
        if (self.len == 0) {
            assert(self.bytes == 0);
            return;
        }
        assert(self.last_id >= 0);
        var total: u32 = 0;
        for (self.entries[0..self.len], 0..) |entry, index| {
            assert(entry.id >= 0);
            assert(entry.id <= self.last_id);
            assert(entry.size > 0);
            assert(entry.size <= max_single_size);
            if (index != 0) assert(self.entries[index - 1].id < entry.id);
            total += @intCast(entry.size);
        }
        assert(total == self.bytes);
        if (self.len == 1) {
            assert(self.bytes <= max_single_size);
        } else {
            assert(self.bytes <= max_in_flight_bytes);
        }
    }
};

fn expectInvariants(window: *const Window) !void {
    try testing.expect(window.len <= Window.capacity);
    try testing.expectEqual(window.len != 0, window.pending());
    if (window.len == 0) {
        try testing.expectEqual(@as(u32, 0), window.bytes);
        return;
    }
    try testing.expect(window.last_id >= 0);
    var total: u32 = 0;
    for (window.entries[0..window.len], 0..) |entry, index| {
        try testing.expect(entry.id >= 0);
        try testing.expect(entry.id <= window.last_id);
        try testing.expect(entry.size > 0);
        try testing.expect(entry.size <= 16 * 1024 * 1024);
        if (index != 0) {
            try testing.expect(window.entries[index - 1].id < entry.id);
        }
        total += @intCast(entry.size);
    }
    try testing.expectEqual(total, window.bytes);
    if (window.len == 1) {
        try testing.expect(window.bytes <= 16 * 1024 * 1024);
    } else {
        try testing.expect(window.bytes <= 1024 * 1024);
    }
}

test "empty window admits one legacy block and rejects invalid sizes" {
    var window: Window = .empty;
    try testing.expect(!window.pending());

    try testing.expect(!window.canIssue(0));
    try testing.expect(!window.canIssue(-1));
    try testing.expect(!window.canIssue(16 * 1024 * 1024 + 1));
    try testing.expectError(error.InvalidRequestSize, window.issue(0, 0, 0));
    try testing.expectError(error.InvalidRequestSize, window.issue(0, 0, -1));
    try testing.expectError(
        error.InvalidRequestSize,
        window.issue(0, 0, 16 * 1024 * 1024 + 1),
    );
    try testing.expectError(error.InvalidRequestId, window.issue(-1, 0, 1));
    try testing.expect(!window.pending());

    try testing.expect(window.canIssue(16 * 1024 * 1024));
    try window.issue(0, 17, 16 * 1024 * 1024);
    try testing.expect(window.pending());
    try testing.expect(!window.canIssue(1));
    try testing.expectError(error.WindowBytesExceeded, window.issue(1, 18, 1));
    try testing.expectEqual(@as(u32, 17), try window.take(0));
    try testing.expect(!window.pending());

    // Sequential large blocks are each allowed once the window is empty.
    try testing.expect(window.canIssue(16 * 1024 * 1024));
    try window.issue(1, 18, 16 * 1024 * 1024);
    try testing.expectEqual(@as(u32, 18), try window.take(1));

    try testing.expect(window.canIssue(1024 * 1024 + 1));
    try window.issue(2, 19, 1024 * 1024 + 1);
    try testing.expect(!window.canIssue(1));
    try testing.expectEqual(@as(u32, 19), try window.take(2));
    try testing.expect(window.canIssue(1));
}

test "window bounds request count and refills after each take" {
    var window: Window = .empty;
    for (0..Window.capacity) |index| {
        const id: i32 = @intCast(index);
        try testing.expect(window.canIssue(1));
        try window.issue(id, @intCast(index), 1);
    }
    try testing.expect(window.pending());
    try testing.expect(!window.canIssue(1));
    try testing.expectError(error.WindowFull, window.issue(8, 8, 1));
    try expectInvariants(&window);

    // Taking any request makes room for exactly one more.
    try testing.expectEqual(@as(u32, 5), try window.take(5));
    try testing.expect(window.canIssue(1));
    try window.issue(8, 100, 1);
    try testing.expect(!window.canIssue(1));
    try testing.expectError(error.WindowFull, window.issue(9, 101, 1));

    const order = [_]i32{ 7, 0, 6, 2, 4, 1, 3, 8 };
    for (order) |id| {
        const block_no = try window.take(id);
        const expected_block: u32 = if (id == 8) 100 else @intCast(id);
        try testing.expectEqual(expected_block, block_no);
        try testing.expect(window.canIssue(1));
        try expectInvariants(&window);
    }
    try testing.expect(!window.pending());
    try testing.expectError(error.ResponseIdMismatch, window.take(5));
}

test "byte budget counts mixed sizes and releases bytes on take" {
    const kib: i32 = 1024;
    var window: Window = .empty;
    try testing.expect(window.canIssue(600 * kib));
    try window.issue(0, 0, 600 * kib);
    try testing.expect(window.canIssue(424 * kib));
    try testing.expect(!window.canIssue(424 * kib + 1));
    try testing.expectError(error.WindowBytesExceeded, window.issue(1, 1, 424 * kib + 1));
    try window.issue(1, 1, 424 * kib);
    try testing.expect(!window.canIssue(1));
    try testing.expectError(error.WindowBytesExceeded, window.issue(2, 2, 1));
    try expectInvariants(&window);

    // An out-of-order response for either request frees only its own bytes.
    try testing.expectEqual(@as(u32, 1), try window.take(1));
    try testing.expect(window.canIssue(424 * kib));
    try testing.expect(!window.canIssue(424 * kib + 1));
    try window.issue(2, 2, 424 * kib);
    try testing.expect(!window.canIssue(1));
    try testing.expectEqual(@as(u32, 0), try window.take(0));
    try testing.expectEqual(@as(u32, 2), try window.take(2));
    try testing.expect(!window.pending());
    try testing.expect(window.canIssue(1024 * 1024));

    // One request over 1 MiB fits only while the window is empty.
    try window.issue(3, 3, 1024 * 1024 + 1);
    try testing.expect(!window.canIssue(1));
    try testing.expectError(error.WindowBytesExceeded, window.issue(4, 4, 1));
    try testing.expectEqual(@as(u32, 3), try window.take(3));
    try testing.expect(window.canIssue(1));
}

test "request IDs strictly increase with gaps and are never reused" {
    var window: Window = .empty;
    try window.issue(10, 0, 5);
    try testing.expectError(error.InvalidRequestId, window.issue(10, 1, 5));
    try testing.expectError(error.InvalidRequestId, window.issue(9, 1, 5));
    try testing.expectError(error.InvalidRequestId, window.issue(-1, 1, 5));
    try testing.expectError(error.InvalidRequestId, window.issue(math.minInt(i32), 1, 5));
    try testing.expectEqual(@as(u32, 0), try window.take(10));

    // Gaps are allowed, and the ID history survives an empty window.
    try testing.expectError(error.InvalidRequestId, window.issue(10, 1, 5));
    try testing.expectError(error.InvalidRequestId, window.issue(3, 1, 5));
    try window.issue(42, 3, 5);
    try testing.expectEqual(@as(u32, 3), try window.take(42));
    try window.issue(math.maxInt(i32), 4, 5);
    try testing.expectEqual(@as(u32, 4), try window.take(math.maxInt(i32)));
    try testing.expectError(error.InvalidRequestId, window.issue(math.maxInt(i32), 5, 5));

    // A fresh window may start at any nonnegative ID, including zero or max.
    var zero: Window = .empty;
    try zero.issue(0, 0, 1);
    try testing.expectEqual(@as(u32, 0), try zero.take(0));
    try testing.expectError(error.InvalidRequestId, zero.issue(0, 1, 1));

    var high: Window = .empty;
    try high.issue(math.maxInt(i32), 9, 1);
    try testing.expectEqual(@as(u32, 9), try high.take(math.maxInt(i32)));

    // A rejected issue neither records the ID nor consumes the next slot.
    var rejected: Window = .empty;
    try rejected.issue(5, 0, 10);
    try testing.expectError(
        error.WindowBytesExceeded,
        rejected.issue(6, 1, 1024 * 1024),
    );
    try testing.expectEqual(@as(u32, 0), try rejected.take(5));
    try rejected.issue(6, 1, 1024 * 1024);
    try testing.expectEqual(@as(u32, 1), try rejected.take(6));
}

test "take accepts any order and rejects unknown or duplicate replies" {
    var window: Window = .empty;
    try window.issue(2, 100, 7);
    try window.issue(5, math.maxInt(u32), 11);
    try window.issue(9, 300, 13);
    try testing.expect(window.pending());

    try testing.expectError(error.ResponseIdMismatch, window.take(0));
    try testing.expectError(error.ResponseIdMismatch, window.take(-1));
    try testing.expectError(error.ResponseIdMismatch, window.take(math.maxInt(i32)));
    try testing.expect(window.pending());
    try expectInvariants(&window);

    try testing.expectEqual(@as(u32, math.maxInt(u32)), try window.take(5));
    try testing.expectError(error.ResponseIdMismatch, window.take(5));
    try testing.expectEqual(@as(u32, 300), try window.take(9));
    try testing.expect(window.pending());
    try testing.expectEqual(@as(u32, 100), try window.take(2));
    try testing.expect(!window.pending());
    try testing.expectError(error.ResponseIdMismatch, window.take(2));
}

test "fill issues until the budget then refills after each accepted response" {
    const blocks = [_]i32{ 600 * 1024, 400 * 1024, 1, 600 * 1024 };
    const triggers = [_]?i32{ null, 103, 100, 109, 106 };
    const expected_blocks = [_]u32{ 1, 0, 3, 2 };

    var window: Window = .empty;
    var issued: [blocks.len]bool = @splat(false);
    var next_block: usize = 0;
    var next_id: i32 = 100;
    var arrivals: usize = 0;

    for (triggers) |trigger| {
        if (trigger) |id| {
            const block_no = try window.take(id);
            try testing.expectEqual(expected_blocks[arrivals], block_no);
            arrivals += 1;
        }
        while (next_block < blocks.len) {
            const block_no: u32 = @intCast(next_block);
            const size = blocks[block_no];
            if (!window.canIssue(size)) break;
            try window.issue(next_id, block_no, size);
            try testing.expect(!issued[block_no]);
            issued[block_no] = true;
            next_block += 1;
            next_id += 3;
        }
        try expectInvariants(&window);
    }

    try testing.expectEqual(blocks.len, arrivals);
    try testing.expectEqual(blocks.len, next_block);
    for (issued) |value| try testing.expect(value);
    try testing.expect(!window.pending());
    try testing.expectError(error.ResponseIdMismatch, window.take(106));
}

const IssueOutcome = enum {
    accepted,
    invalid_id,
    invalid_size,
    full,
    bytes,
};

const ModelEntry = struct {
    id: i32,
    block_no: u32,
    size: i32,
};

const Model = struct {
    entries: [Window.capacity]ModelEntry = undefined,
    len: usize = 0,
    last_id: i32 = -1,

    fn totalBytes(self: *const Model) u32 {
        var total: u32 = 0;
        for (self.entries[0..self.len]) |entry| total += @intCast(entry.size);
        return total;
    }

    fn canIssue(self: *const Model, size: i32) bool {
        if (size <= 0) return false;
        if (size > 16 * 1024 * 1024) return false;
        if (self.len == 0) return true;
        if (self.len == Window.capacity) return false;
        return self.totalBytes() + @as(u32, @intCast(size)) <= 1024 * 1024;
    }

    fn issue(self: *Model, id: i32, block_no: u32, size: i32) IssueOutcome {
        if (id <= self.last_id) return .invalid_id;
        if (size <= 0 or size > 16 * 1024 * 1024) return .invalid_size;
        if (self.len == Window.capacity) return .full;
        if (self.len != 0) {
            const added: u32 = @intCast(size);
            if (self.totalBytes() + added > 1024 * 1024) return .bytes;
        }
        self.entries[self.len] = .{ .id = id, .block_no = block_no, .size = size };
        self.len += 1;
        self.last_id = id;
        return .accepted;
    }

    fn take(self: *Model, id: i32) ?u32 {
        for (self.entries[0..self.len], 0..) |entry, index| {
            if (entry.id != id) continue;
            self.entries[index] = self.entries[self.len - 1];
            self.len -= 1;
            return entry.block_no;
        }
        return null;
    }
};

fn issueOutcome(window: *Window, id: i32, block_no: u32, size: i32) IssueOutcome {
    window.issue(id, block_no, size) catch |err| {
        return switch (err) {
            error.InvalidRequestId => .invalid_id,
            error.InvalidRequestSize => .invalid_size,
            error.WindowFull => .full,
            error.WindowBytesExceeded => .bytes,
        };
    };
    return .accepted;
}

fn nextId(last: i32, gap: u8) i32 {
    const next = @as(i64, last) + @as(i64, gap);
    if (next > math.maxInt(i32)) return math.maxInt(i32);
    return @intCast(next);
}

fn expectCanIssueProbes(window: *const Window, model: *const Model) !void {
    const budget: i32 = 1024 * 1024;
    const probes = [_]i32{
        math.minInt(i32),
        -1,
        0,
        1,
        128 * 1024,
        budget - 1,
        budget,
        budget + 1,
        16 * 1024 * 1024 - 1,
        16 * 1024 * 1024,
        16 * 1024 * 1024 + 1,
        math.maxInt(i32),
    };
    for (probes) |size| {
        try testing.expectEqual(model.canIssue(size), window.canIssue(size));
    }
}

fn verifyWindow(window: *const Window, model: *const Model) !void {
    try expectInvariants(window);
    try testing.expectEqual(model.len != 0, window.pending());
    try expectCanIssueProbes(window, model);
}

fn randomIssue(window: *Window, model: *Model, gen: *testingx.Gen) !void {
    const budget: i32 = 1024 * 1024;
    const sizes = [_]i32{
        -1,
        0,
        1,
        5,
        128 * 1024,
        300 * 1024,
        512 * 1024,
        600 * 1024,
        budget - 1,
        budget,
        budget + 1,
        2 * 1024 * 1024,
        16 * 1024 * 1024 - 1,
        16 * 1024 * 1024,
        16 * 1024 * 1024 + 1,
        math.maxInt(i32),
        math.minInt(i32),
    };
    const size: i32 = switch (gen.intRangeAtMost(u8, 0, 2)) {
        0, 1 => sizes[gen.index(sizes.len)],
        else => gen.intRangeAtMost(i32, 1, 700 * 1024),
    };
    const id: i32 = switch (gen.intRangeAtMost(u8, 0, 6)) {
        0, 1 => nextId(model.last_id, gen.intRangeAtMost(u8, 1, 5)),
        2 => if (model.len != 0) model.entries[gen.index(model.len)].id else -1,
        3 => model.last_id,
        4 => gen.intRangeAtMost(i32, -2, 16),
        5 => math.maxInt(i32),
        else => gen.intRangeAtMost(i32, 0, math.maxInt(i32)),
    };
    const block_no: u32 = gen.value(u32);

    const expected = model.issue(id, block_no, size);
    const actual = issueOutcome(window, id, block_no, size);
    try testing.expectEqual(expected, actual);
}

fn randomTake(window: *Window, model: *Model, gen: *testingx.Gen) !void {
    const id: i32 = switch (gen.intRangeAtMost(u8, 0, 4)) {
        0, 1 => if (model.len != 0) model.entries[gen.index(model.len)].id else 0,
        2 => model.last_id,
        3 => gen.intRangeAtMost(i32, -2, 16),
        else => if (gen.value(bool)) math.maxInt(i32) else math.minInt(i32),
    };
    const expected = model.take(id);
    const actual = window.take(id);
    if (expected) |block_no| {
        try testing.expectEqual(block_no, try actual);
    } else {
        try testing.expectError(error.ResponseIdMismatch, actual);
    }
}

fn randomCanIssue(window: *const Window, model: *const Model, gen: *testingx.Gen) !void {
    const budget: i32 = 1024 * 1024;
    const size: i32 = switch (gen.intRangeAtMost(u8, 0, 3)) {
        0 => 0,
        1 => gen.intRangeAtMost(i32, 1, budget + 1),
        2 => gen.intRangeAtMost(i32, 1, 16 * 1024 * 1024 + 1),
        else => gen.intRangeAtMost(i32, -4, 4),
    };
    try testing.expectEqual(model.canIssue(size), window.canIssue(size));
}

const Oracle = struct {
    fn run(_: void, gen: *testingx.Gen) !void {
        var window: Window = .empty;
        var model: Model = .{};
        try verifyWindow(&window, &model);
        while (gen.more()) {
            switch (gen.intRangeAtMost(u8, 0, 9)) {
                0, 1, 2, 3, 4 => try randomIssue(&window, &model, gen),
                5, 6, 7 => try randomTake(&window, &model, gen),
                8 => try randomCanIssue(&window, &model, gen),
                else => try expectCanIssueProbes(&window, &model),
            }
            try verifyWindow(&window, &model);
        }
        try verifyWindow(&window, &model);
    }
};

test "random mixed operations match an independent request window model" {
    try testingx.check({}, Oracle.run, .{ .runs = 500 });
}
