//! Single-writer storage with alternating bases and one checksummed overlay.
//!
//! Only replacing `store.head` commits a generation. A full rebase writes and
//! syncs the inactive base before that replacement; an overlay rotation keeps
//! the base and the in-memory index unchanged. Directory syncs bracket the
//! head rename before recovery, further appends, or old-base reclamation. A
//! durable `store.creating` marker protects interrupted initial creation and
//! remains until the new head is stable.
//!
//! Corrupt active data never falls back to another generation. An apply error
//! is unacknowledged, not necessarily uncommitted: its journal batch may be
//! durable while the in-memory index lacks it. Any error after a write begins
//! poisons the store and rejects later writes. A poisoned `view` and `stats`
//! are diagnostic only, never authoritative; discard the store after cleanup.
//! Reopening does not roll back an unacknowledged batch and is not a general
//! remedy for write failure. Sync/writeback failure is fatal for the folder:
//! durability is unknowable, so restore verified data rather than replaying
//! or reopening it. The directory is borrowed and must outlive the store. A
//! stable advisory lock excludes cooperating writers, not unrelated mutation.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const maxInt = std.math.maxInt;
const mem = std.mem;
const Allocator = mem.Allocator;

const checkpoint_file = @import("checkpoint.zig");
const durability = @import("durability.zig");
const Index = @import("Index.zig");
const journal = @import("journal.zig");
const snapshot = @import("snapshot.zig");
const types = @import("types.zig");
const Change = types.Change;

const Store = @This();

pub const base_filenames = [2][]const u8{ "store.base.0", "store.base.1" };
pub const head_filename = "store.head";
pub const lock_filename = "store.lock";
pub const creating_filename = "store.creating";

const base_temporary_filename = "store.base.tmp";
const head_temporary_filename = "store.head.tmp";
const journal_size_max = checkpoint_file.suffix_size_max;

pub const Limits = struct {
    paths: usize,
    bytes: u64,

    pub const defaults: Limits = .{
        .paths = snapshot.overlay_path_count_max,
        .bytes = snapshot.overlay_encoded_size_max,
    };
};

/// Logical bytes written since create/open; rebases are a subset of checkpoints.
pub const Stats = struct {
    journal_bytes: u64,
    overlay_bytes: u64,
    base_bytes: u64,
    checkpoints: u64,
    rebases: u64,

    pub const zero: Stats = .{
        .journal_bytes = 0,
        .overlay_bytes = 0,
        .base_bytes = 0,
        .checkpoints = 0,
        .rebases = 0,
    };
};

const Phase = enum {
    ready,
    poisoned,
};

const PendingFile = struct {
    handle: ?Io.File,
    size: u64,

    fn close(self: *PendingFile, io: Io) void {
        if (self.handle) |file| file.close(io);
        self.handle = null;
    }

    fn take(self: *PendingFile) Io.File {
        const file = self.handle.?;
        self.handle = null;
        return file;
    }
};

const Recovery = struct {
    base: snapshot.Binding,
    journal_size: u64,
    cursors: types.Cursors,
};

const Replacement = struct {
    device: u8,
    next: types.Cursor,
    changes: []const Change,
};

const RecoveryReceiver = struct {
    index: *Index,
    cursors: *types.Cursors,

    pub fn apply(self: *RecoveryReceiver, changes: []const Change) !void {
        try validatePlain(self.cursors.*, changes);
        try self.index.apply(changes);
    }

    pub fn update(
        self: *RecoveryReceiver,
        advance: types.Advance,
        changes: []const Change,
    ) !void {
        try advance.validate(self.cursors.*, changes);
        try self.index.apply(changes);
        self.cursors[advance.device] = .{
            .index_id = advance.index_id,
            .sequence = advance.sequence,
        };
    }
};

io: Io,
dir: Io.Dir,
gpa: Allocator,
index: Index,
head: Io.File,
lock_file: Io.File,
base: snapshot.Binding,
journal_size: u64,
cursors: types.Cursors,
phase: Phase,
limits: Limits,
stats: Stats,

/// Create a new store without replacing any existing active generation.
/// Only a marked interrupted initial create may discard base0 and restart.
/// On success ownership of `initial` moves to the store and it is reset empty.
pub fn create(gpa: Allocator, io: Io, dir: Io.Dir, initial: *Index) !Store {
    if (initial.phase != .loading) return error.InvalidInitialIndex;
    if (initial.deltaCount() != 0) return error.InvalidInitialIndex;

    const lock_file = try acquireLock(io, dir, .create);
    errdefer releaseLock(io, lock_file);
    try prepareCreate(io, dir);
    try deleteReserved(io, dir, base_temporary_filename);
    try deleteReserved(io, dir, head_temporary_filename);

    var base: snapshot.Binding = undefined;
    var pending_base = try writeBase(gpa, io, dir, initial, 0, &base, null);
    defer pending_base.close(io);
    var pending_head = try writeHead(gpa, io, dir, initial, base, @splat(null));
    defer pending_head.close(io);

    try dir.rename(base_temporary_filename, dir, base_filenames[0], io);
    try checkpoint_file.syncDirectory(io, dir);
    try dir.rename(head_temporary_filename, dir, head_filename, io);
    try checkpoint_file.syncDirectory(io, dir);
    try deleteReserved(io, dir, creating_filename);
    try checkpoint_file.syncDirectory(io, dir);

    var stats: Stats = .zero;
    stats.base_bytes = pending_base.size;
    stats.overlay_bytes = pending_head.size;
    const result: Store = .{
        .io = io,
        .dir = dir,
        .gpa = gpa,
        .index = initial.*,
        .head = pending_head.take(),
        .lock_file = lock_file,
        .base = base,
        .journal_size = 0,
        .cursors = @splat(null),
        .phase = .ready,
        .limits = .defaults,
        .stats = stats,
    };
    initial.* = .init(gpa);
    return result;
}

/// Open and recover an existing store, never creating missing active files.
pub fn open(gpa: Allocator, io: Io, dir: Io.Dir) !Store {
    const lock_file = try acquireLock(io, dir, .open);
    errdefer releaseLock(io, lock_file);
    const head = try dir.openFile(io, head_filename, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
    errdefer head.close(io);
    try checkpoint_file.syncDirectory(io, dir);

    var index: Index = .init(gpa);
    errdefer index.deinit();
    const recovered = try recover(gpa, io, dir, head, &index);
    try cleanRecoveredDirectory(io, dir, recovered.base.slot);

    return .{
        .io = io,
        .dir = dir,
        .gpa = gpa,
        .index = index,
        .head = head,
        .lock_file = lock_file,
        .base = recovered.base,
        .journal_size = recovered.journal_size,
        .cursors = recovered.cursors,
        .phase = .ready,
        .limits = .defaults,
        .stats = .zero,
    };
}

pub fn deinit(self: *Store) void {
    self.head.close(self.io);
    releaseLock(self.io, self.lock_file);
    self.index.deinit();
    self.* = undefined;
}

/// Append one durable batch, rotating before the journal bound is exceeded.
pub fn apply(self: *Store, changes: []const Change) !void {
    try self.ensureReady();
    try validatePlain(self.cursors, changes);
    try self.append(null, changes);
}

/// Append a durable incremental batch and its cursor in one journal record.
pub fn update(self: *Store, advance: types.Advance, changes: []const Change) !void {
    try self.ensureReady();
    try advance.validate(self.cursors, changes);
    try self.append(advance, changes);
}

/// Replace one device's complete view and publish its first batch and cursor
/// through the same single-head-rename rebase used by checkpointing.
pub fn replace(
    self: *Store,
    device: u8,
    next: types.Cursor,
    changes: []const Change,
) !void {
    try self.ensureReady();
    if (device >= self.cursors.len) return error.InvalidDevice;

    if (next.index_id == 0) return error.InvalidIndexId;
    try types.validateBatch(device, 0, next.sequence, changes);
    if (changes.len != 0) _ = try journal.encodedSize(changes);

    errdefer self.phase = .poisoned;
    try self.rebase(.{ .device = device, .next = next, .changes = changes });
}

/// Return the durable cursor associated with a stable caller-owned device slot.
pub fn cursor(self: *const Store, device: u8) ?types.Cursor {
    if (self.phase == .poisoned or device >= self.cursors.len) return null;
    return self.cursors[device];
}

/// Rotate the overlay, or rebase when either configured limit is exceeded.
/// Limits above the defaults are clamped to keep every committed head openable.
pub fn checkpoint(self: *Store) !void {
    try self.ensureReady();
    if (self.journal_size == 0) return;
    errdefer self.phase = .poisoned;

    const path_limit = @min(self.limits.paths, Limits.defaults.paths);
    const byte_limit = @min(self.limits.bytes, Limits.defaults.bytes);
    if (self.index.deltaCount() > path_limit) {
        try self.rebase(null);
        return;
    }
    if (deltaPathBytes(&self.index) > snapshot.overlay_path_bytes_max) {
        try self.rebase(null);
        return;
    }
    var pending = try writeHead(
        self.gpa,
        self.io,
        self.dir,
        &self.index,
        self.base,
        self.cursors,
    );
    defer pending.close(self.io);
    self.stats.overlay_bytes +|= pending.size;
    if (pending.size > byte_limit) {
        pending.close(self.io);
        try self.rebase(null);
        return;
    }

    try self.commitHead(&pending, null);
    self.stats.checkpoints +|= 1;
}

pub fn view(self: *const Store) *const Index {
    return &self.index;
}

/// Return the physical lengths of the active base and head, including journal.
pub fn bytes(self: *const Store) !u64 {
    try self.ensureReady();
    const base_file = try self.dir.openFile(self.io, base_filenames[self.base.slot], .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
    });
    defer base_file.close(self.io);
    const base_size = try base_file.length(self.io);
    const head_size = try self.head.length(self.io);
    if (head_size > maxInt(u64) - base_size) return error.StoreTooLarge;
    return base_size + head_size;
}

fn deltaPathBytes(index: *const Index) u64 {
    var total: u64 = 0;
    var iterator = index.deltaIterator();
    while (iterator.next()) |item| {
        const path_size: u64 = @intCast(item.path.len);
        total +|= path_size;
        if (total > snapshot.overlay_path_bytes_max) return total;
    }
    return total;
}

fn append(self: *Store, advance: ?types.Advance, changes: []const Change) !void {
    const record_size: u64 = if (advance) |value|
        try journal.encodedUpdateSize(value, changes)
    else
        try journal.encodedSize(changes);
    if (self.journal_size > journal_size_max) return error.CheckpointRequired;
    if (record_size > journal_size_max - self.journal_size) {
        try self.checkpoint();
    }
    assert(record_size <= journal_size_max - self.journal_size);

    errdefer self.phase = .poisoned;
    if (advance) |value| {
        try journal.appendUpdate(self.gpa, self.io, self.head, value, changes);
    } else {
        try journal.append(self.gpa, self.io, self.head, changes);
    }
    self.stats.journal_bytes +|= record_size;
    self.journal_size += record_size;
    try self.index.apply(changes);
    if (advance) |value| {
        self.cursors[value.device] = .{
            .index_id = value.index_id,
            .sequence = value.sequence,
        };
    }
}

fn rebase(self: *Store, replacement: ?Replacement) !void {
    const old_slot = self.base.slot;
    const new_slot: u8 = old_slot ^ 1;
    const excluded_device: ?u8 = if (replacement) |value| value.device else null;
    var binding: snapshot.Binding = undefined;
    var pending_base = try writeBase(
        self.gpa,
        self.io,
        self.dir,
        &self.index,
        new_slot,
        &binding,
        excluded_device,
    );
    defer pending_base.close(self.io);
    self.stats.base_bytes +|= pending_base.size;
    try self.dir.rename(base_temporary_filename, self.dir, base_filenames[new_slot], self.io);

    self.index.deinit();
    self.index = .init(self.gpa);
    _ = try snapshot.read(self.gpa, self.io, pending_base.handle.?, &self.index);
    pending_base.close(self.io);

    if (replacement) |value| {
        try self.index.apply(value.changes);
        self.cursors[value.device] = value.next;
    }
    var pending_head = try writeHead(
        self.gpa,
        self.io,
        self.dir,
        &self.index,
        binding,
        self.cursors,
    );
    defer pending_head.close(self.io);
    self.stats.overlay_bytes +|= pending_head.size;
    try self.commitHead(&pending_head, binding);
    try deleteReserved(self.io, self.dir, base_filenames[old_slot]);
    try checkpoint_file.syncDirectory(self.io, self.dir);
    if (replacement == null) {
        self.stats.checkpoints +|= 1;
        self.stats.rebases +|= 1;
    }
}

fn commitHead(self: *Store, pending: *PendingFile, base: ?snapshot.Binding) !void {
    try checkpoint_file.syncDirectory(self.io, self.dir);
    try self.dir.rename(head_temporary_filename, self.dir, head_filename, self.io);

    const old_head = self.head;
    self.head = pending.take();
    old_head.close(self.io);
    if (base) |binding| self.base = binding;
    self.journal_size = 0;
    try checkpoint_file.syncDirectory(self.io, self.dir);
}

fn recover(gpa: Allocator, io: Io, dir: Io.Dir, head: Io.File, index: *Index) !Recovery {
    const info = try snapshot.overlayInfo(io, head);
    if (info.base.slot >= base_filenames.len) return error.CorruptOverlay;
    if (info.end > snapshot.overlay_encoded_size_max) return error.CheckpointRequired;
    const file_size = try head.length(io);
    if (file_size < info.end) return error.CorruptOverlay;
    if (file_size - info.end > journal_size_max) return error.CheckpointRequired;

    const base_file = try dir.openFile(io, base_filenames[info.base.slot], .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
    });
    defer base_file.close(io);
    const binding = try snapshot.binding(io, base_file, info.base.slot);
    if (!bindingsEqual(binding, info.base)) return error.BaseMismatch;
    _ = try snapshot.read(gpa, io, base_file, index);
    const overlay_end = try snapshot.readOverlay(gpa, io, head, index);
    if (overlay_end != info.end) return error.CorruptOverlay;

    var cursors = info.cursors;
    var receiver: RecoveryReceiver = .{ .index = index, .cursors = &cursors };
    try journal.recoverFrom(gpa, io, head, overlay_end, &receiver);
    const recovered_size = try head.length(io);
    assert(recovered_size >= overlay_end);
    return .{
        .base = binding,
        .journal_size = recovered_size - overlay_end,
        .cursors = cursors,
    };
}

fn writeBase(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    index: *const Index,
    slot: u8,
    binding: *snapshot.Binding,
    excluded_device: ?u8,
) !PendingFile {
    const file = try createFresh(io, dir, base_temporary_filename);
    errdefer file.close(io);
    const size = if (excluded_device) |device|
        try snapshot.writeExcept(gpa, io, file, index, device)
    else
        try snapshot.write(gpa, io, file, index);
    try durability.sync(io, file);
    binding.* = try snapshot.binding(io, file, slot);
    assert(binding.size == size);
    return .{ .handle = file, .size = size };
}

fn writeHead(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    index: *const Index,
    base: snapshot.Binding,
    cursors: types.Cursors,
) !PendingFile {
    const file = try createFresh(io, dir, head_temporary_filename);
    errdefer file.close(io);
    const size = try snapshot.writeOverlayWithCursors(gpa, io, file, index, base, cursors);
    try durability.sync(io, file);
    return .{ .handle = file, .size = size };
}

const LockMode = enum { create, open };

fn acquireLock(io: Io, dir: Io.Dir, mode: LockMode) !Io.File {
    const file = switch (mode) {
        .create => try dir.createFile(io, lock_filename, .{
            .read = true,
            .truncate = false,
            .exclusive = false,
        }),
        .open => try dir.openFile(io, lock_filename, .{
            .mode = .read_write,
            .allow_directory = false,
            .path_only = false,
        }),
    };
    errdefer file.close(io);
    if (!try file.tryLock(io, .exclusive)) return error.StoreLocked;
    return file;
}

fn releaseLock(io: Io, file: Io.File) void {
    file.unlock(io);
    file.close(io);
}

fn prepareCreate(io: Io, dir: Io.Dir) !void {
    if (try reservedExists(io, dir, head_filename)) return error.StoreAlreadyExists;
    if (try reservedExists(io, dir, base_filenames[1])) return error.StoreAlreadyExists;
    const base_exists = try reservedExists(io, dir, base_filenames[0]);
    if (!try reservedExists(io, dir, creating_filename)) {
        if (base_exists) return error.StoreAlreadyExists;
        try createMarker(io, dir);
        return;
    }

    // Marker existence is the only permission to discard initial base0. The
    // marker is empty by construction, so there is no payload to validate.
    try syncCreateMarker(io, dir);
    if (base_exists) try deleteReserved(io, dir, base_filenames[0]);
}

fn createMarker(io: Io, dir: Io.Dir) !void {
    {
        const file = try dir.createFile(io, creating_filename, .{
            .read = true,
            .truncate = false,
            .exclusive = true,
        });
        defer file.close(io);
        try durability.sync(io, file);
    }
    try checkpoint_file.syncDirectory(io, dir);
}

fn syncCreateMarker(io: Io, dir: Io.Dir) !void {
    {
        const file = try dir.openFile(io, creating_filename, .{
            .mode = .read_write,
            .allow_directory = false,
            .path_only = false,
        });
        defer file.close(io);
        try durability.sync(io, file);
    }
    try checkpoint_file.syncDirectory(io, dir);
}

fn reservedExists(io: Io, dir: Io.Dir, filename: []const u8) !bool {
    _ = dir.statFile(io, filename, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => |other| return other,
    };
    return true;
}

fn cleanRecoveredDirectory(io: Io, dir: Io.Dir, active_slot: u8) !void {
    try deleteReserved(io, dir, base_temporary_filename);
    try deleteReserved(io, dir, head_temporary_filename);
    try deleteReserved(io, dir, base_filenames[active_slot ^ 1]);
    try deleteReserved(io, dir, creating_filename);
    try checkpoint_file.syncDirectory(io, dir);
}

fn createFresh(io: Io, dir: Io.Dir, filename: []const u8) !Io.File {
    try deleteReserved(io, dir, filename);
    return dir.createFile(io, filename, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
    });
}

fn deleteReserved(io: Io, dir: Io.Dir, filename: []const u8) !void {
    dir.deleteFile(io, filename) catch |err| switch (err) {
        error.FileNotFound => {},
        else => |other| return other,
    };
}

fn bindingsEqual(a: snapshot.Binding, b: snapshot.Binding) bool {
    return a.slot == b.slot and a.size == b.size and a.checksum == b.checksum;
}

fn validatePlain(cursors: types.Cursors, changes: []const Change) !void {
    for (changes) |change| {
        if (change.device >= cursors.len) return error.InvalidDevice;
        if (cursors[change.device] != null) return error.TrackedDevice;
    }
}

fn ensureReady(self: *const Store) !void {
    if (self.phase == .poisoned) return error.Poisoned;
}
