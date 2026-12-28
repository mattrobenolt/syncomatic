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
const startsWith = mem.startsWith;
const MultiArrayList = std.MultiArrayList;

const stdx = @import("stdx");
const btree = stdx.btree;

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
key_scratch: ArrayList([]const u8),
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

const DeltaMap = btree.String(Row);

const MergeItem = struct {
    path: []const u8,
    base_index: ?u32,
    delta_row: ?*const Row,
};

/// One borrowed delta path. Its row remains valid until the index is mutated.
pub const DeltaItem = struct {
    path: []const u8,
    row: *const Row,

    pub fn entry(self: *const DeltaItem, device: u8) ?Entry {
        assert(device < device_count);
        return self.row.entry(device);
    }

    pub fn inherits(self: *const DeltaItem, device: u8) bool {
        assert(device < device_count);
        return self.row.slots[device] == inherit_slot;
    }
};

/// Iterate net overrides in raw byte order without scanning the base.
pub const DeltaIterator = struct {
    iterator: DeltaMap.Iterator,

    pub fn next(self: *DeltaIterator) ?DeltaItem {
        const entry = self.iterator.next() orelse return null;
        return .{ .path = entry.key_ptr.*, .row = entry.value_ptr };
    }
};

const Merge = struct {
    base: *const Base,
    base_index: u32,
    base_count: u32,
    delta_iterator: DeltaMap.Iterator,
    delta_entry: ?DeltaMap.Entry,
    prefix: []const u8,

    fn init(index: *const Index, prefix: []const u8) Merge {
        var result: Merge = .{
            .base = &index.base,
            .base_index = index.base.lowerBound(prefix),
            .base_count = @intCast(index.base.rows.len),
            .delta_iterator = index.delta.iteratorFrom(prefix, true),
            .delta_entry = undefined,
            .prefix = prefix,
        };
        result.delta_entry = result.delta_iterator.next();
        return result;
    }

    fn next(self: *Merge) ?MergeItem {
        if (self.base_index >= self.base_count) return self.nextDelta();
        const base_path = self.base.pathAt(self.base_index);
        if (!startsWith(u8, base_path, self.prefix)) {
            self.base_index = self.base_count;
            return self.nextDelta();
        }
        const delta_entry = self.delta_entry orelse return self.nextBase();
        const delta_path = delta_entry.key_ptr.*;
        if (!startsWith(u8, delta_path, self.prefix)) {
            self.delta_entry = null;
            return self.nextBase();
        }
        switch (mem.order(u8, base_path, delta_path)) {
            .lt => return self.nextBase(),
            .gt => return self.nextDelta(),
            .eq => {
                const item: MergeItem = .{
                    .path = base_path,
                    .base_index = self.base_index,
                    .delta_row = delta_entry.value_ptr,
                };
                self.base_index += 1;
                self.delta_entry = self.delta_iterator.next();
                return item;
            },
        }
    }

    fn nextBase(self: *Merge) MergeItem {
        const item: MergeItem = .{
            .path = self.base.pathAt(self.base_index),
            .base_index = self.base_index,
            .delta_row = null,
        };
        self.base_index += 1;
        return item;
    }

    fn nextDelta(self: *Merge) ?MergeItem {
        const entry = self.delta_entry orelse return null;
        const path = entry.key_ptr.*;
        if (!startsWith(u8, path, self.prefix)) {
            self.delta_entry = null;
            return null;
        }
        self.delta_entry = self.delta_iterator.next();
        return .{ .path = path, .base_index = null, .delta_row = entry.value_ptr };
    }
};

pub fn init(gpa: Allocator) Index {
    return .{
        .gpa = gpa,
        .base = .empty,
        .delta = .empty,
        .key_scratch = .empty,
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

/// Start a sorted delta iteration. Do not mutate the index until it finishes.
pub fn deltaIterator(self: *const Index) DeltaIterator {
    return .{ .iterator = self.delta.iterator() };
}

/// Count delta paths, including paths whose overrides hide every device.
pub fn deltaCount(self: *const Index) usize {
    return self.delta.count();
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
    var merge: Merge = .init(self, prefix);
    while (merge.next()) |item| {
        if (item.base_index) |base_index| {
            self.scanBaseRow(base_index, item.path, item.delta_row, visit);
        } else {
            scanDeltaRow(item.path, item.delta_row.?, visit);
        }
    }
}

/// Apply a batch from left to right, with no visible changes on failure.
pub fn apply(self: *Index, changes: []const Change) !void {
    try applyValidate(changes);
    const checkpoint = self.key_scratch.items.len;
    var inserted_count: usize = 0;
    self.applyPreinsert(changes, &inserted_count) catch |err| {
        self.applyRollback(checkpoint, inserted_count);
        return err;
    };
    self.key_scratch.shrinkRetainingCapacity(checkpoint);
    self.pruneKeyScratch();
    self.phase = .editing;
    self.applyCommit(changes);
}

/// Rebuild the base from visible entries and release all superseded state.
pub fn compact(self: *Index) !void {
    var replacement: Base = .empty;
    errdefer replacement.deinit(self.gpa);
    var merge: Merge = .init(self, "");
    while (merge.next()) |item| {
        if (item.base_index != null) {
            try self.compactBaseRow(&replacement, item);
        } else {
            try compactDeltaRow(self.gpa, &replacement, item);
        }
    }

    try replacement.shrinkToLen(self.gpa);
    self.base.deinit(self.gpa);
    self.deinitDelta();
    self.base = replacement;
    self.phase = .editing;
}

fn deinitDelta(self: *Index) void {
    var iterator = self.delta.iterator();
    while (iterator.next()) |entry| self.gpa.free(entry.key_ptr.*);
    self.delta.clearAndFree(self.gpa);
    for (self.key_scratch.items) |path| self.gpa.free(path);
    self.key_scratch.clearAndFree(self.gpa);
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

fn applyPreinsert(self: *Index, changes: []const Change, inserted_count: *usize) !void {
    for (changes) |change| {
        if (self.delta.getPtr(change.path) != null) continue;
        try self.key_scratch.ensureUnusedCapacity(self.gpa, 1);
        const owned = try self.gpa.dupe(u8, change.path);
        const result = self.delta.getOrPut(self.gpa, owned) catch |err| {
            // A failed insertion can retain its key in the tree's outer fences.
            self.key_scratch.appendAssumeCapacity(owned);
            return err;
        };
        assert(!result.found_existing);
        result.value_ptr.* = .inherited;
        self.key_scratch.appendAssumeCapacity(owned);
        inserted_count.* += 1;
    }
}

fn applyRollback(self: *Index, checkpoint: usize, inserted_count: usize) void {
    const scratch_count = self.key_scratch.items.len - checkpoint;
    assert(scratch_count >= inserted_count);
    assert(scratch_count <= inserted_count + 1);
    var index = checkpoint + inserted_count;
    while (index > checkpoint) {
        index -= 1;
        const path = self.key_scratch.items[index];
        assert(self.delta.remove(self.gpa, path));
        self.gpa.free(path);
    }
    if (scratch_count == inserted_count + 1) {
        self.key_scratch.items[checkpoint] = self.key_scratch.items[checkpoint + inserted_count];
        self.key_scratch.shrinkRetainingCapacity(checkpoint + 1);
    } else {
        self.key_scratch.shrinkRetainingCapacity(checkpoint);
    }
    self.pruneKeyScratch();
}

fn pruneKeyScratch(self: *Index) void {
    var target: usize = 0;
    for (self.key_scratch.items) |path| {
        if (self.isDeltaFence(path)) {
            self.key_scratch.items[target] = path;
            target += 1;
        } else {
            self.gpa.free(path);
        }
    }
    self.key_scratch.shrinkRetainingCapacity(target);
    assert(self.key_scratch.items.len <= 2);
}

fn isDeltaFence(self: *const Index, path: []const u8) bool {
    if (self.delta.lowest) |lowest| {
        if (lowest.ptr == path.ptr) return true;
    }
    if (self.delta.highest) |highest| {
        if (highest.ptr == path.ptr) return true;
    }
    return false;
}

fn applyCommit(self: *Index, changes: []const Change) void {
    for (changes) |change| {
        const row = self.delta.getPtr(change.path).?;
        row.set(change.device, change.value);
    }
}

fn compactBaseRow(self: *const Index, replacement: *Base, item: MergeItem) !void {
    var row = self.base.toRow(item.base_index.?);
    if (item.delta_row) |overlay| row.merge(overlay);
    if (row.hasVisible()) try replacement.appendRow(self.gpa, item.path, &row);
}

fn compactDeltaRow(gpa: Allocator, replacement: *Base, item: MergeItem) !void {
    var row: Row = .empty;
    row.merge(item.delta_row.?);
    if (row.hasVisible()) try replacement.appendRow(gpa, item.path, &row);
}

test {
    _ = @import("index_test.zig");
}
