//! Recursive filesystem watcher prototype, independent of BEP and sync policy.
//!
//! `Watcher` reports hints, not an exact change log. On Linux it registers
//! recursive inotify watches without following symlinks and bounded by
//! `max_dirs`. Unsupported platforms fail `init` with
//! `error.UnsupportedPlatform`.
//!
//! `next` never blocks. A dirty path is relative to the borrowed root and its
//! bytes stay valid only until the next call. Directory membership changes,
//! queue overflow, lost watches, malformed event bytes and overlong relative
//! paths conservatively yield `.rescan`. Renaming or deleting the root yields
//! `.root_changed`. Renaming an ancestor directory of the root is not
//! observable through a borrowed directory handle and is not detected. After
//! either signal the caller must `deinit` and rebuild the watcher before any
//! full scan, so changes between the signal and the rebuild are covered by the
//! new watches.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const builtin = @import("builtin");

const linux = @import("linux.zig");

pub const Event = union(enum) {
    dirty: []const u8,
    rescan,
    root_changed,
};

pub const Watcher = if (builtin.os.tag == .linux) linux.Watcher else UnsupportedWatcher;

const UnsupportedWatcher = struct {
    pub fn init(
        _: *UnsupportedWatcher,
        _: Allocator,
        _: Io,
        _: Io.Dir,
        _: u32,
    ) error{UnsupportedPlatform}!void {
        return error.UnsupportedPlatform;
    }

    pub fn deinit(self: *UnsupportedWatcher) void {
        self.* = undefined;
    }

    pub fn next(_: *UnsupportedWatcher) error{UnsupportedPlatform}!?Event {
        return error.UnsupportedPlatform;
    }
};

test {
    _ = @import("integration_test.zig");
    if (builtin.os.tag == .linux) _ = linux;
}
