//! Linux recursive inotify watcher implementation.
//!
//! Registration walks the tree iteratively with an explicit stack and opens
//! each directory through its parent descriptor with `O_NOFOLLOW |
//! O_DIRECTORY`, so symlinks are never traversed even if an entry is swapped
//! during registration. Each directory is watched through `/proc/self/fd` of
//! that already-open descriptor, which keeps watch placement bound to the
//! inspected inode. The root handle is borrowed and never closed.
//!
//! A root rename or delete is signalled through the root watch and its nlink.
//! Renaming an ancestor directory of the root changes no inode or entry in the
//! watched tree and cannot be observed through a borrowed directory handle, so
//! that case is not detected.

const std = @import("std");
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const linux = std.os.linux;
const testing = std.testing;
const builtin = @import("builtin");

const testingx = @import("testingx");

const root_mod = @import("root.zig");
const Event = root_mod.Event;

const native_endian = builtin.cpu.arch.endian();

const name_bytes_max = 255;
const event_header_bytes = @sizeOf(linux.inotify_event);
const event_name_bytes_max = 256;
const events_buffer_len = 8192;
const path_buffer_len = Io.Dir.max_path_bytes;
const read_attempts_max: u8 = 8;
const no_parent: u32 = math.maxInt(u32);
const root_slot: u32 = 0;

// Linux inotify masks from the standard library.
const membership_bits: u32 = linux.IN.CREATE | linux.IN.DELETE |
    linux.IN.MOVED_FROM | linux.IN.MOVED_TO;
const self_loss_bits: u32 = linux.IN.DELETE_SELF | linux.IN.MOVE_SELF |
    linux.IN.UNMOUNT | linux.IN.IGNORED;
const change_bits: u32 = membership_bits | linux.IN.MODIFY |
    linux.IN.CLOSE_WRITE | linux.IN.ATTRIB;
const watch_mask: u32 = change_bits | linux.IN.DELETE_SELF | linux.IN.MOVE_SELF |
    linux.IN.UNMOUNT | linux.IN.ONLYDIR;
const inotify_init_flags: u32 = linux.IN.CLOEXEC | linux.IN.NONBLOCK;

const directory_flags: linux.O = .{
    .ACCMODE = .RDONLY,
    .DIRECTORY = true,
    .NOFOLLOW = true,
    .CLOEXEC = true,
};

const Watch = struct {
    parent: u32,
    name_len: u16,
    name: [name_bytes_max]u8,
};

const Added = struct {
    slot: u32,
    wd: i32,
};

const Frame = struct {
    dir: Io.Dir,
    iter: Io.Dir.Iterator,
    slot: u32,
};

const ParsedRecord = struct {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: []const u8,
    consumed: u32,
};

const ParseError = error{
    TruncatedHeader,
    TruncatedName,
    InvalidNameLength,
    MissingTerminator,
    InvalidPadding,
    InvalidName,
};

const Action = union(enum) {
    ignore,
    rescan,
    root_changed,
    dirty: []const u8,
};

pub const Watcher = struct {
    gpa: Allocator,
    fd: linux.fd_t,
    root_fd: linux.fd_t,
    root_wd: i32,
    max_dirs: u32,
    watches: std.ArrayList(Watch),
    wd_slots: std.AutoHashMapUnmanaged(i32, u32),
    event_buffer: [events_buffer_len]u8,
    event_len: u32,
    event_offset: u32,
    path_buffer: [path_buffer_len]u8,
    root_changed_reported: bool,

    /// Starts watching the borrowed root. The root must outlive the watcher.
    pub fn init(
        self: *Watcher,
        gpa: Allocator,
        io: Io,
        root: Io.Dir,
        max_dirs: u32,
    ) !void {
        self.* = .{
            .gpa = gpa,
            .fd = -1,
            .root_fd = root.handle,
            .root_wd = -1,
            .max_dirs = max_dirs,
            .watches = .empty,
            .wd_slots = .empty,
            .event_buffer = undefined,
            .event_len = 0,
            .event_offset = 0,
            .path_buffer = undefined,
            .root_changed_reported = false,
        };
        errdefer self.deinit();

        if (max_dirs == 0) return error.DirectoryBudgetExceeded;
        const raw = linux.inotify_init1(inotify_init_flags);
        if (linux.errno(raw) != .SUCCESS) return error.WatcherInitFailed;
        self.fd = try castFd(raw);
        try self.registerTree(io, root);
    }

    /// Closes the inotify descriptor and frees the watch table. Does not close
    /// the borrowed root handle.
    pub fn deinit(self: *Watcher) void {
        if (self.fd >= 0) _ = linux.close(self.fd);
        self.watches.deinit(self.gpa);
        self.wd_slots.deinit(self.gpa);
        self.* = undefined;
    }

    /// Returns one pending hint without blocking, or `null` when drained.
    pub fn next(self: *Watcher) !?Event {
        if (self.root_changed_reported) return null;

        while (true) {
            if (self.event_offset >= self.event_len) {
                if (try self.rootGone()) {
                    self.reportRootChanged();
                    return .root_changed;
                }
                if (try self.readEvents() == 0) return null;
            }
            const start: usize = @intCast(self.event_offset);
            const end: usize = @intCast(self.event_len);
            const remaining = self.event_buffer[start..end];
            const record = parseRecord(remaining) catch {
                self.event_len = 0;
                self.event_offset = 0;
                return .rescan;
            };
            self.event_offset += record.consumed;
            const slot = self.wd_slots.get(record.wd);
            const action = classifyRecord(record, record.wd == self.root_wd, slot != null);
            switch (action) {
                .ignore => continue,
                .rescan => return .rescan,
                .root_changed => {
                    self.reportRootChanged();
                    return .root_changed;
                },
                .dirty => |name| {
                    const path = self.makeDirtyPath(slot.?, name) orelse return .rescan;
                    return .{ .dirty = path };
                },
            }
        }
    }

    fn reportRootChanged(self: *Watcher) void {
        self.root_changed_reported = true;
        self.event_len = 0;
        self.event_offset = 0;
    }

    fn rootGone(self: *const Watcher) !bool {
        var info: linux.Statx = undefined;
        const mask: linux.STATX = .{ .NLINK = true };
        const raw = linux.statx(self.root_fd, "", linux.AT.EMPTY_PATH, mask, &info);
        return switch (linux.errno(raw)) {
            .SUCCESS => if (info.mask.NLINK) info.nlink == 0 else false,
            .NOENT => true,
            else => error.RootStatusFailed,
        };
    }

    fn readEvents(self: *Watcher) !u32 {
        var attempts: u8 = 0;
        while (attempts < read_attempts_max) : (attempts += 1) {
            const buffer = self.event_buffer[0..];
            const raw = linux.read(self.fd, buffer.ptr, buffer.len);
            switch (linux.errno(raw)) {
                .SUCCESS => {
                    if (raw == 0) return 0;
                    if (raw > buffer.len) return error.EventReadFailed;
                    self.event_len = @intCast(raw);
                    self.event_offset = 0;
                    return self.event_len;
                },
                .INTR => continue,
                .AGAIN => return 0,
                else => return error.EventReadFailed,
            }
        }
        return error.Interrupted;
    }

    fn makeDirtyPath(self: *Watcher, dir_slot: u32, child_name: []const u8) ?[]const u8 {
        var pos: u32 = @intCast(self.path_buffer.len);
        if (child_name.len != 0) {
            const len: u32 = @intCast(child_name.len);
            if (len > pos) return null;
            pos -= len;
            @memcpy(self.path_buffer[pos..][0..len], child_name);
        }
        var slot = dir_slot;
        while (slot != root_slot) {
            const watch = &self.watches.items[slot];
            if (pos < self.path_buffer.len) {
                if (pos == 0) return null;
                pos -= 1;
                self.path_buffer[pos] = '/';
            }
            const len: u32 = watch.name_len;
            if (len > pos) return null;
            pos -= len;
            @memcpy(self.path_buffer[pos..][0..len], watch.name[0..len]);
            slot = watch.parent;
        }
        if (pos == self.path_buffer.len) return null;
        return self.path_buffer[pos..];
    }

    fn registerTree(self: *Watcher, io: Io, root: Io.Dir) !void {
        var stack: std.ArrayList(Frame) = .empty;
        defer {
            for (stack.items) |frame| _ = linux.close(frame.dir.handle);
            stack.deinit(self.gpa);
        }

        const root_fd = try openRootDirectory(root);
        const root_added = self.addWatch(root_fd, no_parent, &.{}) catch |err| {
            _ = linux.close(root_fd);
            return err;
        };
        self.root_wd = root_added.wd;
        const root_dir: Io.Dir = .{ .handle = root_fd };
        stack.append(self.gpa, .{
            .dir = root_dir,
            .iter = root_dir.iterate(),
            .slot = root_added.slot,
        }) catch |err| {
            _ = linux.close(root_fd);
            return err;
        };

        while (stack.items.len > 0) {
            const frame = &stack.items[stack.items.len - 1];
            const maybe_entry = try frame.iter.next(io);
            const entry = maybe_entry orelse {
                const finished = stack.pop().?;
                _ = linux.close(finished.dir.handle);
                continue;
            };
            if (entry.kind != .directory and entry.kind != .unknown) continue;
            if (entry.name.len == 0 or entry.name.len > name_bytes_max) {
                return error.InvalidEntryName;
            }

            var name_buffer: [name_bytes_max + 1]u8 = undefined;
            @memcpy(name_buffer[0..entry.name.len], entry.name);
            name_buffer[entry.name.len] = 0;
            const parent_fd = frame.dir.handle;
            const parent_slot = frame.slot;
            const name_z: [*:0]const u8 = @ptrCast(&name_buffer);
            const child_fd = try openChildDirectory(parent_fd, name_z) orelse continue;
            const added = self.addWatch(child_fd, parent_slot, entry.name) catch |err| {
                _ = linux.close(child_fd);
                return err;
            };
            const child_dir: Io.Dir = .{ .handle = child_fd };
            stack.append(self.gpa, .{
                .dir = child_dir,
                .iter = child_dir.iterate(),
                .slot = added.slot,
            }) catch |err| {
                _ = linux.close(child_fd);
                return err;
            };
        }
    }

    fn addWatch(
        self: *Watcher,
        dir_fd: linux.fd_t,
        parent: u32,
        name: []const u8,
    ) !Added {
        if (self.watches.items.len >= self.max_dirs) return error.DirectoryBudgetExceeded;
        if (name.len > name_bytes_max) return error.NameTooLong;
        if (parent == no_parent and self.watches.items.len != 0) {
            return error.InvalidWatchParent;
        }

        const wd = try addInotifyWatch(self.fd, dir_fd);
        if (self.wd_slots.get(wd) != null) return error.DuplicateWatch;
        errdefer _ = linux.inotify_rm_watch(self.fd, wd);

        var watch: Watch = .{
            .parent = parent,
            .name_len = @intCast(name.len),
            .name = undefined,
        };
        @memcpy(watch.name[0..name.len], name);
        if (name.len < name_bytes_max) @memset(watch.name[name.len..], 0);

        const slot: u32 = @intCast(self.watches.items.len);
        try self.watches.append(self.gpa, watch);
        errdefer _ = self.watches.pop();
        try self.wd_slots.put(self.gpa, wd, slot);
        return .{ .slot = slot, .wd = wd };
    }
};

fn openRootDirectory(root: Io.Dir) !linux.fd_t {
    const raw = linux.openat(root.handle, ".", directory_flags, 0);
    return switch (linux.errno(raw)) {
        .SUCCESS => try castFd(raw),
        .ACCES, .PERM => error.AccessDenied,
        .NOTDIR => error.NotDir,
        .NOENT => error.FileNotFound,
        .LOOP => error.SymLinkLoop,
        .BADF => error.InvalidRoot,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOMEM => error.OutOfMemory,
        else => error.OpenRootFailed,
    };
}

fn openChildDirectory(parent_fd: linux.fd_t, name: [*:0]const u8) !?linux.fd_t {
    const raw = linux.openat(parent_fd, name, directory_flags, 0);
    return switch (linux.errno(raw)) {
        .SUCCESS => try castFd(raw),
        .NOENT, .NOTDIR, .LOOP => null,
        .ACCES, .PERM => error.AccessDenied,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOMEM => error.OutOfMemory,
        else => error.OpenDirectoryFailed,
    };
}

fn addInotifyWatch(inotify_fd: linux.fd_t, dir_fd: linux.fd_t) !i32 {
    var proc_path_buffer: [40]u8 = undefined;
    const proc_path = mem.printSentinel(
        &proc_path_buffer,
        "/proc/self/fd/{d}",
        .{dir_fd},
        0,
    ) catch return error.Unexpected;
    const raw = linux.inotify_add_watch(inotify_fd, proc_path.ptr, watch_mask);
    switch (linux.errno(raw)) {
        .SUCCESS => {},
        .NOSPC => return error.WatchLimitExceeded,
        .ACCES, .PERM => return error.AccessDenied,
        .NOENT => return error.ProcUnavailable,
        .NOTDIR => return error.NotDir,
        .NOMEM => return error.OutOfMemory,
        .LOOP => return error.SymLinkLoop,
        else => return error.Unexpected,
    }
    if (raw > math.maxInt(i32)) return error.Unexpected;
    return @intCast(raw);
}

fn castFd(raw: usize) !linux.fd_t {
    if (raw > math.maxInt(i32)) return error.Unexpected;
    return @intCast(raw);
}

fn classifyRecord(record: ParsedRecord, is_root: bool, known: bool) Action {
    if ((record.mask & linux.IN.Q_OVERFLOW) != 0) return .rescan;
    if (!known) return .rescan;
    if ((record.mask & self_loss_bits) != 0) {
        return if (is_root) .root_changed else .rescan;
    }
    const is_directory_membership = (record.name.len != 0) and
        ((record.mask & linux.IN.ISDIR) != 0) and
        ((record.mask & membership_bits) != 0);
    if (is_directory_membership) return .rescan;
    if ((record.mask & change_bits) == 0) return .ignore;
    if (record.name.len != 0) return .{ .dirty = record.name };
    if (is_root) return .rescan;
    return .{ .dirty = record.name };
}

fn parseRecord(bytes: []const u8) ParseError!ParsedRecord {
    if (bytes.len < event_header_bytes) return error.TruncatedHeader;
    const header = bytes[0..event_header_bytes];
    const wd = mem.readInt(i32, header[0..4], native_endian);
    const mask = mem.readInt(u32, header[4..8], native_endian);
    const cookie = mem.readInt(u32, header[8..12], native_endian);
    const name_bytes = mem.readInt(u32, header[12..16], native_endian);
    if (name_bytes > event_name_bytes_max) return error.InvalidNameLength;
    if (name_bytes % 4 != 0) return error.InvalidNameLength;
    if (name_bytes > bytes.len - event_header_bytes) return error.TruncatedName;

    const name_field = bytes[event_header_bytes..][0..name_bytes];
    var name: []const u8 = &.{};
    if (name_bytes > 0) {
        const terminator = mem.findScalar(u8, name_field, 0) orelse
            return error.MissingTerminator;
        if (terminator == 0) return error.InvalidName;
        const padding = name_field[terminator + 1 ..];
        for (padding) |byte| {
            if (byte != 0) return error.InvalidPadding;
        }
        const raw_name = name_field[0..terminator];
        if (raw_name.len > name_bytes_max) return error.InvalidName;
        if (mem.eql(u8, raw_name, ".") or mem.eql(u8, raw_name, "..")) {
            return error.InvalidName;
        }
        if (mem.findScalar(u8, raw_name, '/') != null) return error.InvalidName;
        name = raw_name;
    }
    const total: u32 = @intCast(event_header_bytes + name_bytes);
    return .{
        .wd = wd,
        .mask = mask,
        .cookie = cookie,
        .name = name,
        .consumed = total,
    };
}

test "synthetic queue overflow conservatively reports rescan" {
    const bytes = testingx.hex(
        "ffffffff 00400000 00000000 00000000",
    );
    const record = try parseRecord(bytes);
    try testing.expectEqual(@as(i32, -1), record.wd);
    try testing.expectEqual(@as(u32, 0), record.cookie);
    try testing.expectEqual(@as(usize, 0), record.name.len);
    try testing.expectEqual(@as(u32, 16), record.consumed);
    switch (classifyRecord(record, false, false)) {
        .rescan => {},
        else => return error.TestUnexpectedResult,
    }
}

test "root and child self loss classify as root change and rescan" {
    const ignored = testingx.hex(
        "01000000 00800000 00000000 00000000",
    );
    const record = try parseRecord(ignored);
    switch (classifyRecord(record, true, true)) {
        .root_changed => {},
        else => return error.TestUnexpectedResult,
    }
    switch (classifyRecord(record, false, true)) {
        .rescan => {},
        else => return error.TestUnexpectedResult,
    }
    switch (classifyRecord(record, false, false)) {
        .rescan => {},
        else => return error.TestUnexpectedResult,
    }
}

test "directory membership events classify as rescan" {
    const created_dir = testingx.hex(
        "01000000 00010040 00000000 04000000 64000000",
    );
    const record = try parseRecord(created_dir);
    try testing.expectEqualStrings("d", record.name);
    switch (classifyRecord(record, true, true)) {
        .rescan => {},
        else => return error.TestUnexpectedResult,
    }
}

test "malformed and truncated records are rejected" {
    const truncated_header = testingx.hex(
        "01000000 00010000 00000000",
    );
    try testing.expectError(error.TruncatedHeader, parseRecord(truncated_header));

    const truncated_name = testingx.hex(
        "01000000 00010000 00000000 04000000 6400",
    );
    try testing.expectError(error.TruncatedName, parseRecord(truncated_name));

    const unaligned_length = testingx.hex(
        "01000000 00010000 00000000 03000000 640000",
    );
    try testing.expectError(error.InvalidNameLength, parseRecord(unaligned_length));

    const oversized_length = testingx.hex(
        "01000000 00010000 00000000 04010000",
    );
    try testing.expectError(error.InvalidNameLength, parseRecord(oversized_length));

    const missing_terminator = testingx.hex(
        "01000000 00010000 00000000 04000000 64656667",
    );
    try testing.expectError(error.MissingTerminator, parseRecord(missing_terminator));

    const bad_padding = testingx.hex(
        "01000000 00010000 00000000 04000000 64000100",
    );
    try testing.expectError(error.InvalidPadding, parseRecord(bad_padding));

    const slash_name = testingx.hex(
        "01000000 00010000 00000000 04000000 612f6200",
    );
    try testing.expectError(error.InvalidName, parseRecord(slash_name));

    const dot_name = testingx.hex(
        "01000000 00010000 00000000 04000000 2e000000",
    );
    try testing.expectError(error.InvalidName, parseRecord(dot_name));
}

test "valid named and unnamed records parse and consume exact bytes" {
    const named = testingx.hex(
        "01000000 00010000 00000000 04000000 64000000" ++
            "02000000 00020000 00000000 00000000",
    );
    const first = try parseRecord(named);
    try testing.expectEqual(@as(i32, 1), first.wd);
    try testing.expectEqual(@as(u32, 20), first.consumed);
    try testing.expectEqualStrings("d", first.name);

    const second = try parseRecord(named[first.consumed..]);
    try testing.expectEqual(@as(i32, 2), second.wd);
    try testing.expectEqual(@as(usize, 0), second.name.len);
    try testing.expectEqual(@as(u32, 16), second.consumed);
}

test "directory budget rejects oversized trees and cleans up" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const io = testing.io;
    try temporary.dir.createDirPath(io, "one/two");

    var watcher: Watcher = undefined;
    try testing.expectError(
        error.DirectoryBudgetExceeded,
        watcher.init(testing.allocator, io, temporary.dir, 0),
    );
    try testing.expectError(
        error.DirectoryBudgetExceeded,
        watcher.init(testing.allocator, io, temporary.dir, 2),
    );
    try watcher.init(testing.allocator, io, temporary.dir, 3);
    defer watcher.deinit();
    try testing.expectEqual(@as(?Event, null), try watcher.next());
}

test "root deletion signals root_changed while the root handle stays borrowed" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const io = testing.io;
    try temporary.dir.createDirPath(io, "root/child");
    try temporary.dir.writeFile(io, .{
        .sub_path = "root/child/file",
        .data = "payload",
    });
    var root = try temporary.dir.createDirPathOpen(io, "root", .{
        .open_options = .{ .iterate = true },
    });
    defer root.close(io);

    var watcher: Watcher = undefined;
    try watcher.init(testing.allocator, io, root, 8);
    defer watcher.deinit();
    try testing.expectEqual(@as(?Event, null), try watcher.next());

    try temporary.dir.deleteTree(io, "root");
    const event = try watcher.next();
    switch (event.?) {
        .root_changed => {},
        else => return error.TestUnexpectedResult,
    }
    try testing.expectEqual(@as(?Event, null), try watcher.next());
}
