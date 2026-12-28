//! Shared value types for the index prototype.
//!
//! The types are plain values: revisions and entries are copied into storage
//! implementations, while `Change` and `Visit` borrow paths and entries for
//! the duration of a call.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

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
