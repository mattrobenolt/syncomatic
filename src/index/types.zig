//! Shared value types for the index prototype.
//!
//! The types are plain values: revisions and entries are copied into storage
//! implementations, while `Change` and `Visit` borrow paths and entries for
//! the duration of a call.

const std = @import("std");
const maxInt = std.math.maxInt;
const mem = std.mem;
const testing = std.testing;

const device_count: u8 = 3;
const changes_max: u32 = 1024;
const path_size_max: u32 = 4096;

/// One device's observation of a path.
pub const Revision = struct {
    version: u64,
    size: u64,
    mtime_ns: i64,
    mode: u32,
    deleted: bool,
    block_hash: [32]u8,

    /// True when every field matches. Versions alone do not identify a
    /// revision because concurrent edits can carry different metadata.
    pub fn eql(a: *const Revision, b: *const Revision) bool {
        return a.version == b.version and
            a.size == b.size and
            a.mtime_ns == b.mtime_ns and
            a.mode == b.mode and
            a.deleted == b.deleted and
            mem.eql(u8, &a.block_hash, &b.block_hash);
    }
};

/// A revision together with the device sequence that last published it.
pub const Entry = struct {
    revision: Revision,
    sequence: u64,
};

/// One ordered update: a present entry, or an absent value that removes the
/// path from that device's view.
pub const Change = struct {
    path: []const u8,
    device: u8,
    value: ?Entry,
};

/// A durable position in one device's indexed view.
pub const Cursor = struct {
    index_id: u64,
    sequence: u64,
};

/// Device slots are caller-owned and retain their meaning across restarts.
pub const Cursors = [device_count]?Cursor;

/// The cursor transition committed atomically with one modern index batch.
pub const Advance = struct {
    device: u8,
    index_id: u64,
    previous: u64,
    sequence: u64,

    /// Check an incremental transition against the currently committed view.
    /// Replacement uses `validateBatch` directly because it may change the ID.
    pub fn validate(self: Advance, cursors: Cursors, changes: []const Change) !void {
        if (self.index_id == 0) return error.InvalidIndexId;
        if (changes.len == 0) return error.EmptyBatch;
        try validateBatch(self.device, self.previous, self.sequence, changes);

        const current = cursors[self.device] orelse return error.MissingCursor;
        if (current.index_id != self.index_id) return error.CursorMismatch;
        if (current.sequence != self.previous) return error.CursorMismatch;
    }
};

/// Validate the rules shared by incremental updates and full replacements.
/// An empty batch is valid only for an empty initial replacement. Every row in
/// a nonempty tracked batch is present: BEP deletion is a present tombstone,
/// not an absent value. Sequences strictly increase to the cursor sequence.
pub fn validateBatch(
    device: u8,
    previous: u64,
    sequence: u64,
    changes: []const Change,
) !void {
    if (device >= device_count) return error.InvalidDevice;
    if (previous > maxInt(i64)) return error.SequenceTooLarge;
    if (sequence > maxInt(i64)) return error.SequenceTooLarge;
    if (changes.len > changes_max) return error.TooManyChanges;
    if (changes.len == 0) {
        if (previous == 0 and sequence == 0) return;
        return error.EmptyBatch;
    }

    var final_sequence = previous;
    for (changes) |change| {
        if (change.device >= device_count) return error.InvalidDevice;
        if (change.device != device) return error.DeviceMismatch;
        if (change.path.len == 0) return error.EmptyPath;
        if (change.path.len > path_size_max) return error.PathTooLong;
        const entry = change.value orelse return error.MissingEntry;
        if (entry.sequence > maxInt(i64)) return error.SequenceTooLarge;
        if (entry.sequence <= final_sequence) return error.NonIncreasingSequence;
        final_sequence = entry.sequence;
    }
    if (final_sequence != sequence) return error.SequenceMismatch;
}

/// A borrowed callback plus its opaque context, so callers do not allocate a
/// closure for each scan.
pub const Visit = struct {
    context: *anyopaque,
    callback: *const fn (*anyopaque, []const u8, u8, *const Entry) void,

    pub fn call(self: Visit, path: []const u8, device: u8, entry: *const Entry) void {
        self.callback(self.context, path, device, entry);
    }
};

fn testRevision(version: u64) Revision {
    var revision: Revision = .{
        .version = version,
        .size = 91,
        .mtime_ns = 1_700_000_000_000_000_000,
        .mode = 0o644,
        .deleted = false,
        .block_hash = @splat(0),
    };
    mem.writeInt(u64, revision.block_hash[0..8], version, .little);
    return revision;
}

test "Revision.eql compares every field" {
    const base = testRevision(7);
    try testing.expect(base.eql(&base));

    var other = base;
    other.version += 1;
    try testing.expect(!base.eql(&other));

    other = base;
    other.size += 1;
    try testing.expect(!base.eql(&other));

    other = base;
    other.mtime_ns += 1;
    try testing.expect(!base.eql(&other));

    other = base;
    other.mode ^= 0o100;
    try testing.expect(!base.eql(&other));

    other = base;
    other.deleted = !other.deleted;
    try testing.expect(!base.eql(&other));

    other = base;
    other.block_hash[31] ^= 1;
    try testing.expect(!base.eql(&other));
}

test "Visit.call forwards the context, path, device and entry" {
    const Context = struct {
        const Self = @This();

        calls: u8 = 0,
        device: u8 = 0,
        sequence: u64 = 0,

        fn callback(context: *anyopaque, path: []const u8, device: u8, entry: *const Entry) void {
            const self: *Self = @ptrCast(@alignCast(context));
            self.calls += 1;
            self.device = device;
            self.sequence = entry.sequence;
            if (mem.eql(u8, path, "a.zig")) self.sequence += 1_000;
        }
    };

    var context: Context = .{};
    const visit: Visit = .{
        .context = &context,
        .callback = Context.callback,
    };
    const entry: Entry = .{
        .revision = testRevision(3),
        .sequence = 42,
    };
    visit.call("a.zig", 2, &entry);

    try testing.expectEqual(@as(u8, 1), context.calls);
    try testing.expectEqual(@as(u8, 2), context.device);
    try testing.expectEqual(@as(u64, 1_042), context.sequence);
}

test "Change distinguishes removal from a present entry" {
    const present: Change = .{
        .path = "a.zig",
        .device = 0,
        .value = .{ .revision = testRevision(1), .sequence = 1 },
    };
    const removed: Change = .{
        .path = "a.zig",
        .device = 0,
        .value = null,
    };

    try testing.expect(present.value != null);
    try testing.expect(removed.value == null);
    try testing.expectEqualStrings("a.zig", present.path);
    try testing.expectEqual(@as(u8, 0), removed.device);
}

test "validateBatch accepts ordered rows and rejects cursor inconsistencies" {
    const ordered = [_]Change{
        .{ .path = "a", .device = 1, .value = .{
            .revision = testRevision(2),
            .sequence = 2,
        } },
        .{ .path = "b", .device = 1, .value = .{
            .revision = testRevision(3),
            .sequence = 3,
        } },
    };
    try validateBatch(1, 1, 3, &ordered);
    try validateBatch(2, 0, 0, &.{});

    const wrong_device = [_]Change{.{
        .path = "a",
        .device = 0,
        .value = .{ .revision = testRevision(2), .sequence = 2 },
    }};
    try testing.expectError(error.DeviceMismatch, validateBatch(1, 1, 2, &wrong_device));
    try testing.expectError(error.NonIncreasingSequence, validateBatch(1, 2, 2, ordered[0..1]));
    try testing.expectError(error.SequenceMismatch, validateBatch(1, 1, 4, &ordered));
    try testing.expectError(error.EmptyBatch, validateBatch(1, 1, 1, &.{}));
    try testing.expectError(error.InvalidDevice, validateBatch(3, 0, 0, &.{}));
    const many: [changes_max + 1]Change = @splat(.{
        .path = "a",
        .device = 1,
        .value = null,
    });
    try testing.expectError(error.TooManyChanges, validateBatch(1, 0, 0, &many));

    const sequence_limit: u64 = maxInt(i64) + 1;
    const too_large = [_]Change{.{
        .path = "a",
        .device = 1,
        .value = .{ .revision = testRevision(1), .sequence = sequence_limit },
    }};
    try testing.expectError(error.SequenceTooLarge, validateBatch(1, 0, 1, &too_large));
}

test "validateBatch rejects absent rows and accepts present tombstones" {
    var deleted_revision = testRevision(2);
    deleted_revision.deleted = true;
    const tombstone = [_]Change{.{
        .path = "deleted",
        .device = 1,
        .value = .{ .revision = deleted_revision, .sequence = 2 },
    }};
    try validateBatch(1, 1, 2, &tombstone);

    const absent = [_]Change{.{
        .path = "absent",
        .device = 1,
        .value = null,
    }};
    const mixed = [_]Change{ tombstone[0], absent[0] };
    try testing.expectError(error.MissingEntry, validateBatch(1, 1, 2, &mixed));
    try testing.expectError(error.MissingEntry, validateBatch(1, 1, 1, &absent));
    try testing.expectError(error.MissingEntry, validateBatch(1, 0, 0, &absent));

    var cursors: Cursors = @splat(null);
    cursors[1] = .{ .index_id = 7, .sequence = 1 };
    const hold: Advance = .{
        .device = 1,
        .index_id = 7,
        .previous = 1,
        .sequence = 1,
    };
    try testing.expectError(error.MissingEntry, hold.validate(cursors, &absent));
}

test "Advance.validate requires the current old cursor pair and nonempty rows" {
    var cursors: Cursors = @splat(null);
    cursors[1] = .{ .index_id = 7, .sequence = 1 };
    const changes = [_]Change{.{
        .path = "a",
        .device = 1,
        .value = .{ .revision = testRevision(2), .sequence = 2 },
    }};
    const advance: Advance = .{
        .device = 1,
        .index_id = 7,
        .previous = 1,
        .sequence = 2,
    };
    try advance.validate(cursors, &changes);
    try testing.expectError(error.EmptyBatch, advance.validate(cursors, &.{}));
    try testing.expectError(error.MissingCursor, advance.validate(@splat(null), &changes));

    var wrong_id = advance;
    wrong_id.index_id = 8;
    try testing.expectError(error.CursorMismatch, wrong_id.validate(cursors, &changes));
    var wrong_previous = advance;
    wrong_previous.previous = 0;
    try testing.expectError(error.CursorMismatch, wrong_previous.validate(cursors, &changes));
    var zero_id = advance;
    zero_id.index_id = 0;
    try testing.expectError(error.InvalidIndexId, zero_id.validate(cursors, &changes));
}
