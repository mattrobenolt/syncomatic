//! In-memory sorted index with an immutable bulk base and a sparse delta.
//!
//! The base owns contiguous path bytes and revision groups. A delta row owns
//! its map key and overrides only the devices present in a change batch. Both
//! bulk loads and updates copy paths, which are nonempty raw byte strings of at
//! most 4096 bytes. Exactly three devices are represented.
//!
//! Absence overrides a base entry, while a deleted revision remains visible.
//! Callers must exclude concurrent mutation, must not mutate during a scan, and
//! must not retain borrowed scan arguments after the callback returns. This is
//! an in-memory experiment, not a durable or general-purpose database.

const std = @import("std");
const ArrayList = std.ArrayList;
const assert = std.debug.assert;
const maxInt = std.math.maxInt;
const mem = std.mem;
const Allocator = mem.Allocator;
const sortUnstable = mem.sortUnstable;
const startsWith = mem.startsWith;
const MultiArrayList = std.MultiArrayList;
const StringHashMapUnmanaged = std.StringHashMapUnmanaged;

const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;
const Revision = types.Revision;
const Visit = types.Visit;

const Index = @This();

const device_count: u8 = 3;
const path_size_max: u32 = 4096;
const absent_slot: u8 = device_count;
const inherit_slot: u8 = device_count + 1;

gpa: Allocator,
base: Base,
delta: DeltaMap,
phase: Phase,

const Phase = enum {
    loading,
    editing,
};

const BaseRow = struct {
    path_offset: u64,
    revision_offset: u32,
    path_length: u32,
    sequences: [device_count]u64,
    slots: [device_count]u8,
};

const Base = struct {
    path_bytes: ArrayList(u8) = .empty,
    rows: MultiArrayList(BaseRow) = .empty,
    revisions: ArrayList(Revision) = .empty,

    const empty: Base = .{};

    fn deinit(self: *Base, gpa: Allocator) void {
        self.path_bytes.deinit(gpa);
        self.rows.deinit(gpa);
        self.revisions.deinit(gpa);
        self.* = undefined;
    }

    fn shrinkToLen(self: *Base, gpa: Allocator) !void {
        try self.path_bytes.shrinkToLen(gpa);
        if (self.rows.capacity != self.rows.len) try self.rows.setCapacity(gpa, self.rows.len);
        try self.revisions.shrinkToLen(gpa);
    }

    fn appendRow(self: *Base, gpa: Allocator, path: []const u8, row: *const Row) !void {
        if (path.len > maxInt(u32)) return error.PathTooLong;
        if (self.rows.len >= maxInt(u32)) return error.IndexTooLarge;
        const revision_total = @as(u64, @intCast(self.revisions.items.len)) + row.revision_count;
        if (revision_total > maxInt(u32)) return error.IndexTooLarge;

        try self.path_bytes.ensureUnusedCapacity(gpa, path.len);
        try self.rows.ensureUnusedCapacity(gpa, 1);
        try self.revisions.ensureUnusedCapacity(gpa, row.revision_count);

        const base_row: BaseRow = .{
            .path_offset = @intCast(self.path_bytes.items.len),
            .revision_offset = @intCast(self.revisions.items.len),
            .path_length = @intCast(path.len),
            .sequences = row.sequences,
            .slots = row.slots,
        };
        const revision_count: usize = row.revision_count;
        self.path_bytes.appendSliceAssumeCapacity(path);
        self.revisions.appendSliceAssumeCapacity(row.revisions[0..revision_count]);
        self.rows.appendAssumeCapacity(base_row);
    }

    fn pathAt(self: *const Base, row_index: u32) []const u8 {
        const rows = self.rows.slice();
        const start: usize = @intCast(rows.items(.path_offset)[row_index]);
        const end = start + rows.items(.path_length)[row_index];
        return self.path_bytes.items[start..end];
    }

    fn find(self: *const Base, path: []const u8) ?u32 {
        var low: u32 = 0;
        var high: u32 = @intCast(self.rows.len);
        while (low < high) {
            const middle = low + @divFloor(high - low, 2);
            switch (mem.order(u8, path, self.pathAt(middle))) {
                .lt => high = middle,
                .gt => low = middle + 1,
                .eq => return middle,
            }
        }
        return null;
    }

    fn lowerBound(self: *const Base, prefix: []const u8) u32 {
        var low: u32 = 0;
        var high: u32 = @intCast(self.rows.len);
        while (low < high) {
            const middle = low + @divFloor(high - low, 2);
            if (mem.order(u8, self.pathAt(middle), prefix) == .lt) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        return low;
    }

    fn entry(self: *const Base, row_index: u32, device: u8) ?Entry {
        assert(device < device_count);
        const rows = self.rows.slice();
        const slot = rows.items(.slots)[row_index][device];
        if (slot >= absent_slot) return null;
        const revision_offset = rows.items(.revision_offset)[row_index];
        const revision_index: usize = @intCast(@as(u64, revision_offset) + slot);
        return .{
            .revision = self.revisions.items[revision_index],
            .sequence = rows.items(.sequences)[row_index][device],
        };
    }

    fn toRow(self: *const Base, row_index: u32) Row {
        var result: Row = .empty;
        for (0..device_count) |device_index| {
            const device: u8 = @intCast(device_index);
            if (self.entry(row_index, device)) |entry_value| {
                result.set(device, entry_value);
            }
        }
        return result;
    }
};

const Row = struct {
    revisions: [device_count]Revision,
    sequences: [device_count]u64,
    slots: [device_count]u8,
    revision_count: u8,

    const empty: Row = .{
        .revisions = undefined,
        .sequences = @splat(0),
        .slots = @splat(absent_slot),
        .revision_count = 0,
    };
    const inherited: Row = .{
        .revisions = undefined,
        .sequences = @splat(0),
        .slots = @splat(inherit_slot),
        .revision_count = 0,
    };

    fn entry(self: *const Row, device: u8) ?Entry {
        assert(device < device_count);
        const slot = self.slots[device];
        if (slot >= absent_slot) return null;
        return .{
            .revision = self.revisions[slot],
            .sequence = self.sequences[device],
        };
    }

    fn set(self: *Row, device: u8, value: ?Entry) void {
        assert(device < device_count);
        self.slots[device] = absent_slot;
        self.prune();
        if (value) |entry_value| {
            const slot = self.findOrAddRevision(&entry_value.revision);
            self.slots[device] = slot;
            self.sequences[device] = entry_value.sequence;
        }
    }

    fn merge(self: *Row, delta_row: *const Row) void {
        for (0..device_count) |device_index| {
            const device: u8 = @intCast(device_index);
            if (delta_row.slots[device] == inherit_slot) continue;
            self.set(device, delta_row.entry(device));
        }
    }

    fn hasVisible(self: *const Row) bool {
        for (self.slots) |slot| {
            if (slot < absent_slot) return true;
        }
        return false;
    }

    fn findOrAddRevision(self: *Row, revision: *const Revision) u8 {
        for (0..self.revision_count) |slot| {
            if (self.revisions[slot].eql(revision)) return @intCast(slot);
        }
        assert(self.revision_count < device_count);
        const slot = self.revision_count;
        self.revisions[slot] = revision.*;
        self.revision_count += 1;
        return slot;
    }

    fn prune(self: *Row) void {
        var remap: [device_count]u8 = @splat(absent_slot);
        var target: u8 = 0;
        var source: u8 = 0;
        while (source < self.revision_count) : (source += 1) {
            var used = false;
            for (self.slots) |slot| {
                if (slot == source) used = true;
            }
            if (used) {
                if (target != source) self.revisions[target] = self.revisions[source];
                remap[source] = target;
                target += 1;
            }
        }
        for (&self.slots) |*slot| {
            if (slot.* < absent_slot) slot.* = remap[slot.*];
        }
        self.revision_count = target;
    }
};

const DeltaMap = StringHashMapUnmanaged(Row);
const PathSet = StringHashMapUnmanaged(void);

pub fn init(gpa: Allocator) Index {
    return .{
        .gpa = gpa,
        .base = .empty,
        .delta = .empty,
        .phase = .loading,
    };
}

pub fn deinit(self: *Index) void {
    self.base.deinit(self.gpa);
    self.deinitDelta();
    self.* = undefined;
}

/// Append one strictly sorted row during the initial bulk load.
pub fn append(self: *Index, path: []const u8, entries: [device_count]?Entry) !void {
    if (self.phase != .loading) return error.BulkLoadClosed;
    if (path.len == 0) return error.EmptyPath;
    if (path.len > path_size_max) return error.PathTooLong;
    if (self.base.rows.len > 0) {
        const last_index: u32 = @intCast(self.base.rows.len - 1);
        if (mem.order(u8, self.base.pathAt(last_index), path) != .lt) {
            return error.UnsortedPath;
        }
    }

    var row: Row = .empty;
    for (entries, 0..) |entry_value, device_index| {
        if (entry_value) |present| row.set(@intCast(device_index), present);
    }
    try self.base.appendRow(self.gpa, path, &row);
}

pub fn get(self: *const Index, path: []const u8, device: u8) ?Entry {
    if (device >= device_count) return null;
    const delta_row: ?*const Row = self.delta.getPtr(path);
    if (delta_row) |row| {
        if (row.slots[device] != inherit_slot) return row.entry(device);
    }
    const row_index = self.base.find(path) orelse return null;
    return self.base.entry(row_index, device);
}

/// Visit every visible path/device entry matching a raw byte prefix.
pub fn scan(self: *const Index, prefix: []const u8, visit: Visit) void {
    var row_index = self.base.lowerBound(prefix);
    const row_count: u32 = @intCast(self.base.rows.len);
    while (row_index < row_count) : (row_index += 1) {
        const path = self.base.pathAt(row_index);
        if (!startsWith(u8, path, prefix)) break;
        const delta_row: ?*const Row = self.delta.getPtr(path);
        self.scanBaseRow(row_index, path, delta_row, visit);
    }

    var iterator = self.delta.iterator();
    while (iterator.next()) |item| {
        const path = item.key_ptr.*;
        if (!startsWith(u8, path, prefix)) continue;
        if (self.base.find(path) != null) continue;
        scanDeltaRow(path, item.value_ptr, visit);
    }
}

/// Apply a batch from left to right, with no visible changes on failure.
pub fn apply(self: *Index, changes: []const Change) !void {
    try applyValidate(changes);
    var staged = try self.applyStagePaths(changes);
    defer applyFreePaths(self.gpa, &staged);

    try self.delta.ensureUnusedCapacity(self.gpa, staged.count());
    self.phase = .editing;
    self.applyCommit(changes, &staged);
}

/// Rebuild the base from visible entries and release all superseded state.
pub fn compact(self: *Index) !void {
    var delta_paths: ArrayList([]const u8) = .empty;
    defer delta_paths.deinit(self.gpa);
    var iterator = self.delta.iterator();
    while (iterator.next()) |item| {
        if (!item.value_ptr.hasVisible()) continue;
        if (self.base.find(item.key_ptr.*) != null) continue;
        try delta_paths.append(self.gpa, item.key_ptr.*);
    }
    sortUnstable([]const u8, delta_paths.items, {}, pathLessThan);

    var replacement: Base = .empty;
    errdefer replacement.deinit(self.gpa);
    var base_index: u32 = 0;
    var delta_index: u32 = 0;
    const base_count: u32 = @intCast(self.base.rows.len);
    const delta_count: u32 = @intCast(delta_paths.items.len);
    while (base_index < base_count and delta_index < delta_count) {
        const order = mem.order(u8, self.base.pathAt(base_index), delta_paths.items[delta_index]);
        assert(order != .eq);
        if (order == .lt) {
            try self.compactBaseRow(&replacement, base_index);
            base_index += 1;
        } else {
            try self.compactDeltaRow(&replacement, delta_paths.items[delta_index]);
            delta_index += 1;
        }
    }
    while (base_index < base_count) : (base_index += 1) {
        try self.compactBaseRow(&replacement, base_index);
    }
    while (delta_index < delta_count) : (delta_index += 1) {
        try self.compactDeltaRow(&replacement, delta_paths.items[delta_index]);
    }

    try replacement.shrinkToLen(self.gpa);
    self.base.deinit(self.gpa);
    self.deinitDelta();
    self.base = replacement;
    self.phase = .editing;
}

fn deinitDelta(self: *Index) void {
    applyFreePaths(self.gpa, &self.delta);
}

fn scanBaseRow(
    self: *const Index,
    row_index: u32,
    path: []const u8,
    delta_row: ?*const Row,
    visit: Visit,
) void {
    for (0..device_count) |device_index| {
        const device: u8 = @intCast(device_index);
        if (delta_row) |row| {
            if (row.slots[device] != inherit_slot) {
                if (row.entry(device)) |entry_value| visit.call(path, device, &entry_value);
                continue;
            }
        }
        if (self.base.entry(row_index, device)) |entry_value| {
            visit.call(path, device, &entry_value);
        }
    }
}

fn scanDeltaRow(path: []const u8, row: *const Row, visit: Visit) void {
    for (0..device_count) |device_index| {
        const device: u8 = @intCast(device_index);
        if (row.slots[device] == inherit_slot) continue;
        if (row.entry(device)) |entry_value| visit.call(path, device, &entry_value);
    }
}

fn applyValidate(changes: []const Change) !void {
    for (changes) |change| {
        if (change.device >= device_count) return error.InvalidDevice;
        if (change.path.len == 0) return error.EmptyPath;
        if (change.path.len > path_size_max) return error.PathTooLong;
    }
}

fn applyStagePaths(self: *Index, changes: []const Change) !PathSet {
    var staged: PathSet = .empty;
    errdefer applyFreePaths(self.gpa, &staged);
    for (changes) |change| {
        if (self.delta.contains(change.path)) continue;
        if (staged.contains(change.path)) continue;
        const owned = try self.gpa.dupe(u8, change.path);
        const result = staged.getOrPut(self.gpa, owned) catch |err| {
            self.gpa.free(owned);
            return err;
        };
        assert(!result.found_existing);
    }
    return staged;
}

fn applyCommit(self: *Index, changes: []const Change, staged: *PathSet) void {
    for (changes) |change| {
        const row = self.delta.getPtr(change.path) orelse blk: {
            const owned = staged.fetchRemove(change.path).?.key;
            const result = self.delta.getOrPutAssumeCapacity(owned);
            assert(!result.found_existing);
            result.value_ptr.* = .inherited;
            break :blk result.value_ptr;
        };
        row.set(change.device, change.value);
    }
    assert(staged.count() == 0);
}

fn applyFreePaths(gpa: Allocator, paths: anytype) void {
    var iterator = paths.keyIterator();
    while (iterator.next()) |path| gpa.free(path.*);
    paths.deinit(gpa);
    paths.* = .empty;
}

fn compactBaseRow(self: *const Index, replacement: *Base, row_index: u32) !void {
    const path = self.base.pathAt(row_index);
    var row = self.base.toRow(row_index);
    const delta_row: ?*const Row = self.delta.getPtr(path);
    if (delta_row) |overlay| row.merge(overlay);
    if (row.hasVisible()) try replacement.appendRow(self.gpa, path, &row);
}

fn compactDeltaRow(self: *const Index, replacement: *Base, path: []const u8) !void {
    const delta_row: *const Row = self.delta.getPtr(path).?;
    var row: Row = .empty;
    row.merge(delta_row);
    assert(row.hasVisible());
    try replacement.appendRow(self.gpa, path, &row);
}

fn pathLessThan(_: void, left: []const u8, right: []const u8) bool {
    return mem.order(u8, left, right) == .lt;
}

test {
    _ = @import("index_test.zig");
}
