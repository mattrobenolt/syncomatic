//! Durable local BEP metadata and one pending file-mutation intent.
//!
//! The protobuf object is authoritative and lives in one append-only pack under
//! the borrowed objects directory. The index contains only its digest, sequence,
//! and summary metadata, so every reopen verifies the binding before returning
//! borrowed FileInfo values from the caller's round arena.

const std = @import("std");
const ArrayList = std.ArrayList;
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const StringHashMap = std.StringHashMap;
const testing = std.testing;

const bep = @import("bep");
const index = @import("index");
const pb = @import("protobuf");
const testingx = @import("testingx");

const collect = @import("collect.zig");
const max_files = @import("limits.zig").max_files;
const pass_bytes = @import("limits.zig").pass_bytes;
const FileInfo = @import("metadata.zig").FileInfo;
const pack_mod = @import("pack.zig");
const watch_memory = @import("watch_memory.zig");

const local_slot: u8 = 0;
const pending_slot: u8 = 2;
const object_size_max: u32 = 1024 * 1024;
// One shared payload buffer covers the largest valid object.
const object_scratch_size: u32 = object_size_max;
// One-shot and interrupted passes skip sweeping, so reopen reclaims garbage
// before it can reach the pack record or byte limit and wedge the history.
const auto_sweep_record_threshold: usize = 16384;
const auto_sweep_bytes_threshold: u64 = 128 * 1024 * 1024;
// Smaller than the 1024-change journal limit so a failed later chunk leaves a
// bounded prefix.
const local_batch_rows: usize = 512;
const ordered_scan_threshold: u32 = 1024;
const folder_size_max: u32 = 4096;
const identity_size_max: u32 = 16 * 1024;
const identity_filename = "history.identity";
const initialization_filename = "history.initializing";
const objects_dirname = "objects";
const index_dirname = "index";
const identity_magic = "syncomatic-pull-history\x00\x03";
const identity_version: u8 = identity_magic[identity_magic.len - 1];
const identity_prefix_len: usize = identity_magic.len - 1;

const RemoteCardinality = struct {
    cursor: index.Cursor,
    count: u32,
};

pub const History = struct {
    arena: Allocator,
    io: Io,
    objects: Io.Dir,
    index_dir: Io.Dir,
    pack: pack_mod.Pack,
    store: index.Store,
    object_scratch: ?[]u8 = null,
    // In-memory only; a complete remote load or committed mirror batch certifies this.
    remote_cardinality: ?RemoteCardinality = null,

    const ScanContext = struct {
        history: *History,
        device: u8,
        limit: u32,
        limit_error: anyerror,
        files: []FileInfo,
        filled: u32 = 0,
        window: pack_mod.Window = .empty,
        failure: ?anyerror = null,

        fn callback(
            opaque_context: *anyopaque,
            path: []const u8,
            device: u8,
            entry: *const index.Entry,
        ) void {
            const self: *ScanContext = @ptrCast(@alignCast(opaque_context));
            if (device != self.device) return;
            if (self.failure != null) return;
            if (self.filled >= self.limit) {
                self.failure = self.limit_error;
                return;
            }

            const file = self.history.readObjectWindowed(
                path,
                entry,
                &self.window,
            ) catch |err| {
                self.failure = err;
                return;
            };
            const index_value: usize = @intCast(self.filled);
            assert(index_value < self.files.len);
            self.files[index_value] = file;
            self.filled += 1;
        }
    };

    const ScanDescriptor = struct {
        offset: u32,
        ordinal: u32,
        digest: pack_mod.Digest,

        fn lessThan(_: void, left: ScanDescriptor, right: ScanDescriptor) bool {
            if (left.offset == right.offset) return left.ordinal < right.ordinal;
            return left.offset < right.offset;
        }
    };

    const ScanGatherContext = struct {
        pack: *const pack_mod.Pack,
        device: u8,
        limit: u32,
        limit_error: anyerror,
        descriptors: []ScanDescriptor,
        filled: u32 = 0,
        failure: ?anyerror = null,

        fn callback(
            opaque_context: *anyopaque,
            path: []const u8,
            device: u8,
            entry: *const index.Entry,
        ) void {
            _ = path;
            const self: *ScanGatherContext = @ptrCast(@alignCast(opaque_context));
            if (device != self.device) return;
            if (self.failure != null) return;
            if (self.filled >= self.limit) {
                self.failure = self.limit_error;
                return;
            }

            const descriptor_index: usize = @intCast(self.filled);
            assert(descriptor_index < self.descriptors.len);
            const offset = self.pack.offsetForOrdering(entry.revision.block_hash) catch |err| {
                self.failure = err;
                return;
            };
            self.descriptors[descriptor_index] = .{
                .offset = offset,
                .ordinal = self.filled,
                .digest = entry.revision.block_hash,
            };
            self.filled += 1;
        }
    };

    const ScanCheckContext = struct {
        device: u8,
        limit: u32,
        limit_error: anyerror,
        files: []const FileInfo,
        filled: u32 = 0,
        failure: ?anyerror = null,

        fn callback(
            opaque_context: *anyopaque,
            path: []const u8,
            device: u8,
            entry: *const index.Entry,
        ) void {
            const self: *ScanCheckContext = @ptrCast(@alignCast(opaque_context));
            if (device != self.device) return;
            if (self.failure != null) return;
            if (self.filled >= self.limit) {
                self.failure = self.limit_error;
                return;
            }

            const file_index: usize = @intCast(self.filled);
            assert(file_index < self.files.len);
            validateObject(&self.files[file_index], path, entry) catch |err| {
                self.failure = err;
                return;
            };
            self.filled += 1;
        }
    };

    const ScanCountContext = struct {
        device: u8,
        limit: u32,
        count: u32 = 0,

        fn callback(
            opaque_context: *anyopaque,
            path: []const u8,
            device: u8,
            entry: *const index.Entry,
        ) void {
            _ = path;
            _ = entry;
            const self: *ScanCountContext = @ptrCast(@alignCast(opaque_context));
            if (device != self.device) return;
            if (self.count < self.limit) self.count += 1;
        }
    };

    const PendingStatus = enum {
        empty,
        matching,
        conflict,
    };

    const PendingContext = struct {
        name: []const u8,
        status: PendingStatus = .empty,

        fn callback(
            opaque_context: *anyopaque,
            path: []const u8,
            device: u8,
            entry: *const index.Entry,
        ) void {
            _ = entry;
            if (device != pending_slot) return;
            const self: *PendingContext = @ptrCast(@alignCast(opaque_context));
            if (self.status != .empty) {
                self.status = .conflict;
                return;
            }
            self.status = if (mem.eql(u8, path, self.name)) .matching else .conflict;
        }
    };

    /// Open one bound history, creating it only when no identity or index exists.
    pub fn open(
        arena: Allocator,
        io: Io,
        state: Io.Dir,
        local_id: [32]u8,
        peer_id: [32]u8,
        folder: []const u8,
        share: Io.Dir,
    ) !History {
        return openWithStorage(arena, arena, io, state, local_id, peer_id, folder, share);
    }

    /// Keep Store and Pack allocations in reclaiming storage, not the transient workspace.
    pub fn openWithStorage(
        storage: Allocator,
        arena: Allocator,
        io: Io,
        state: Io.Dir,
        local_id: [32]u8,
        peer_id: [32]u8,
        folder: []const u8,
        share: Io.Dir,
    ) !History {
        const binding = try inspectBinding(arena, io, state, local_id, peer_id, folder, share);

        if (binding.identity != null) {
            var history = try openExisting(storage, arena, io, state);
            errdefer history.deinit();
            if (binding.initialization != null) {
                try ensureEmptyStore(&history.store);
                try finishInitialization(io, state);
            }
            return history;
        }

        if (binding.initialization == null) {
            try ensureFresh(io, state);
            try writeImmutable(arena, io, state, initialization_filename, binding.expected);
        }
        return initialize(storage, arena, io, state, binding.expected);
    }

    pub fn deinit(self: *History) void {
        self.pack.deinit();
        self.store.deinit();
        self.index_dir.close(self.io);
        self.objects.close(self.io);
        self.* = undefined;
    }

    /// Clear the only workspace-backed slice after the caller retires all FileInfo values.
    /// The workspace may then reset while Store and Pack stay open.
    pub fn dropScratch(self: *History) void {
        self.object_scratch = null;
    }

    /// Return all current local rows, including BEP deletion tombstones.
    pub fn load(self: *History) ![]FileInfo {
        return self.scanSlot(local_slot, max_files, error.TooManyFiles);
    }

    /// Return one verified row without scanning unrelated index entries.
    pub fn lookup(self: *History, device: u8, name: []const u8) !?FileInfo {
        if (self.store.phase == .poisoned or self.pack.poisoned) return error.Poisoned;
        const entry = self.store.view().get(name, device) orelse return null;
        const file = try self.readObject(name, &entry);
        return file;
    }

    /// Return the sole pending intent, or null when no mutation is in progress.
    pub fn pending(self: *History) !?FileInfo {
        const files = try self.scanSlot(pending_slot, 1, error.MultiplePending);
        return if (files.len == 0) null else files[0];
    }

    /// Commit the local row and clear its pending row in one index batch.
    pub fn save(self: *History, file: FileInfo) !void {
        const entry = try self.writeObject(file);
        const changes: [2]index.Change = .{
            .{ .path = file.name, .device = local_slot, .value = entry },
            .{ .path = file.name, .device = pending_slot, .value = null },
        };
        try self.store.apply(&changes);
    }

    /// Persist the intent before the caller mutates the shared file.
    pub fn prepare(self: *History, file: FileInfo) !void {
        if (self.pendingStatus(file.name) == .conflict) return error.PendingConflict;
        const entry = try self.writeObject(file);
        const changes: [1]index.Change = .{.{
            .path = file.name,
            .device = pending_slot,
            .value = entry,
        }};
        try self.store.apply(&changes);
    }

    /// Remove a pending row without changing the current local row.
    pub fn cancel(self: *History, name: []const u8) !void {
        const changes: [1]index.Change = .{.{
            .path = name,
            .device = pending_slot,
            .value = null,
        }};
        try self.store.apply(&changes);
    }

    /// Commit ordered local changes from one complete, preflighted scan.
    ///
    /// Input validation completes before any object is staged. One pack sync
    /// precedes ordered local-slot chunks; pending and remote rows never
    /// change. A later failure can leave unreachable objects or a committed
    /// prefix, so the caller discards this History for the next full scan.
    pub fn saveLocalScan(self: *History, files: []const FileInfo) !void {
        if (files.len == 0) return;
        if (files.len > max_files) return error.TooManyFiles;
        if (self.pendingStatus("") != .empty) return error.PendingIntent;
        try validateLocalScan(self.arena, files);

        const changes = try self.arena.alloc(index.Change, files.len);
        for (files, changes) |file, *change| {
            change.* = .{
                .path = file.name,
                .device = local_slot,
                .value = try self.stageObject(file),
            };
        }
        try self.pack.sync();

        var start: usize = 0;
        while (start < changes.len) : (start += local_batch_rows) {
            const end = @min(start + local_batch_rows, changes.len);
            try self.store.apply(changes[start..end]);
        }
    }

    pub fn scanSlot(
        self: *History,
        device: u8,
        limit: u32,
        limit_error: anyerror,
    ) ![]FileInfo {
        const capacity = self.scanCapacity(device, limit);
        const capacity_size: usize = @intCast(capacity);
        const files: []FileInfo = if (capacity == 0)
            &.{}
        else
            try self.arena.alloc(FileInfo, capacity_size);
        if (capacity < ordered_scan_threshold) {
            return self.scanSlotDirect(files, device, limit, limit_error);
        }

        // This optional storage allocation must not consume the transient result arena.
        const descriptors = self.pack.entries.allocator.alloc(
            ScanDescriptor,
            capacity_size,
        ) catch |err| switch (err) {
            error.OutOfMemory => return self.scanSlotDirect(files, device, limit, limit_error),
        };
        defer self.pack.entries.allocator.free(descriptors);
        return self.scanSlotOrdered(files, descriptors, device, limit, limit_error);
    }

    fn scanSlotDirect(
        self: *History,
        files: []FileInfo,
        device: u8,
        limit: u32,
        limit_error: anyerror,
    ) ![]FileInfo {
        var context: ScanContext = .{
            .history = self,
            .device = device,
            .limit = limit,
            .limit_error = limit_error,
            .files = files,
        };
        self.store.view().scan("", .{
            .context = &context,
            .callback = ScanContext.callback,
        });
        if (context.failure) |err| return err;
        const length: usize = @intCast(context.filled);
        return files[0..length];
    }

    fn scanSlotOrdered(
        self: *History,
        files: []FileInfo,
        descriptors: []ScanDescriptor,
        device: u8,
        limit: u32,
        limit_error: anyerror,
    ) ![]FileInfo {
        var gather: ScanGatherContext = .{
            .pack = &self.pack,
            .device = device,
            .limit = limit,
            .limit_error = limit_error,
            .descriptors = descriptors,
        };
        self.store.view().scan("", .{
            .context = &gather,
            .callback = ScanGatherContext.callback,
        });
        if (gather.failure) |err| return err;

        const gathered = descriptors[0..@intCast(gather.filled)];
        mem.sort(ScanDescriptor, gathered, {}, ScanDescriptor.lessThan);
        var window: pack_mod.Window = .empty;
        for (gathered) |descriptor| {
            const ordinal: usize = @intCast(descriptor.ordinal);
            assert(ordinal < files.len);
            files[ordinal] = try self.decodeObjectWindowed(descriptor.digest, &window);
        }

        // Borrowed callback values cannot survive the sort, so bind every decoded
        // row to its path and sequence in an independent path-order scan.
        var check: ScanCheckContext = .{
            .device = device,
            .limit = limit,
            .limit_error = limit_error,
            .files = files,
        };
        self.store.view().scan("", .{
            .context = &check,
            .callback = ScanCheckContext.callback,
        });
        if (check.failure) |err| return err;
        assert(check.filled == gather.filled);
        const length: usize = @intCast(check.filled);
        return files[0..length];
    }

    fn scanCapacity(self: *const History, device: u8, limit: u32) u32 {
        // Pending permits one row, so its capacity is known without counting.
        if (limit <= 1) return limit;
        // Count first so the returned arena slice is exact and never copied.
        var context: ScanCountContext = .{ .device = device, .limit = limit };
        self.store.view().scan("", .{
            .context = &context,
            .callback = ScanCountContext.callback,
        });
        return context.count;
    }

    fn pendingStatus(self: *const History, name: []const u8) PendingStatus {
        var context: PendingContext = .{ .name = name };
        self.store.view().scan("", .{
            .context = &context,
            .callback = PendingContext.callback,
        });
        return context.status;
    }

    /// Append the object and sync the pack before its index entry can be stored.
    pub fn writeObject(self: *History, file: FileInfo) !index.Entry {
        const entry = try self.stageObject(file);
        try self.pack.sync();
        return entry;
    }

    /// Append the object without syncing; sync the pack before committing it.
    pub fn stageObject(self: *History, file: FileInfo) !index.Entry {
        const sequence = try validateFile(file);
        const wire_file = file.toWire();
        const options: pb.EncodeOptions = .{ .write_defaults = false };
        const encoded_size = pb.encodedSize(bep.messages.FileInfo, wire_file, options);
        if (encoded_size > object_size_max) return error.ObjectTooLarge;

        const bytes = try self.encodeBytes(encoded_size);
        var writer: Io.Writer = .fixed(bytes);
        try pb.encode(bep.messages.FileInfo, wire_file, options, &writer);
        assert(writer.buffered().len == bytes.len);

        const digest = try self.pack.put(bytes);
        return .{
            .sequence = sequence,
            .revision = .{
                // The complete object, not these summary fields, is authoritative.
                .version = 0,
                .size = @intCast(file.size),
                .mtime_ns = 0,
                .mode = file.permissions,
                .deleted = file.deleted,
                .block_hash = digest,
            },
        };
    }

    fn readObject(
        self: *History,
        path: []const u8,
        entry: *const index.Entry,
    ) !FileInfo {
        var window: pack_mod.Window = .empty;
        return self.readObjectWindowed(path, entry, &window);
    }

    fn readObjectWindowed(
        self: *History,
        path: []const u8,
        entry: *const index.Entry,
        window: *pack_mod.Window,
    ) !FileInfo {
        const file = try self.decodeObjectWindowed(entry.revision.block_hash, window);
        try validateObject(&file, path, entry);
        return file;
    }

    fn decodeObjectWindowed(
        self: *History,
        digest: pack_mod.Digest,
        window: *pack_mod.Window,
    ) !FileInfo {
        const scratch = try self.objectScratch();
        // The pack verifies the payload SHA-256 against the index digest every time.
        const bytes = try self.pack.readWindow(digest, scratch, window);

        // Reuse the encoded-object buffer across rows, so decoded strings and bytes must be copied.
        var reader: Io.Reader = .fixed(bytes);
        const options: pb.DecodeOptions = .{ .validate_utf8 = true };
        const decoded = try pb.decodeLeaky(bep.messages.FileInfo, self.arena, &reader, options);
        const file: FileInfo = try .fromWire(self.arena, decoded);
        return file;
    }

    fn encodeBytes(self: *History, size: usize) ![]u8 {
        assert(size <= object_scratch_size);
        const scratch = self.objectScratch() catch |err| switch (err) {
            error.OutOfMemory => return self.arena.alloc(u8, size),
        };
        return scratch[0..size];
    }

    fn objectScratch(self: *History) ![]u8 {
        if (self.object_scratch == null) {
            self.object_scratch = try self.arena.alloc(u8, object_scratch_size);
        }
        return self.object_scratch.?;
    }
};

/// Verify the marker and durable binding without opening or creating state.
pub fn checkBinding(
    arena: Allocator,
    io: Io,
    state: Io.Dir,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    share: Io.Dir,
) !void {
    const binding = try inspectBinding(arena, io, state, local_id, peer_id, folder, share);
    if (binding.initialization != null) return error.UnfinishedInitialization;
    if (binding.identity == null) return error.MissingIdentity;
}

fn openExisting(storage: Allocator, arena: Allocator, io: Io, state: Io.Dir) !History {
    const objects = try openPrivateDir(io, state, objects_dirname);
    errdefer objects.close(io);
    const index_dir = try openPrivateDir(io, state, index_dirname);
    errdefer index_dir.close(io);
    var store: index.Store = try .open(storage, io, index_dir);
    errdefer store.deinit();
    var pack: pack_mod.Pack = try .open(storage, io, objects, false);
    errdefer pack.deinit();
    try validateReferences(&store, &pack);
    var result: History = .{
        .arena = arena,
        .io = io,
        .objects = objects,
        .index_dir = index_dir,
        .pack = pack,
        .store = store,
    };
    if (result.pack.count() >= auto_sweep_record_threshold or
        result.pack.end >= auto_sweep_bytes_threshold)
    {
        // Sweep only after every stored reference resolves, under the Store lock.
        _ = try collect.sweep(arena, io, &result);
    }
    return result;
}

fn initialize(
    storage: Allocator,
    arena: Allocator,
    io: Io,
    state: Io.Dir,
    identity: []const u8,
) !History {
    try state.createDirPath(io, objects_dirname);
    try state.createDirPath(io, index_dirname);
    try syncDirectory(io, state);

    const objects = try openPrivateDir(io, state, objects_dirname);
    errdefer objects.close(io);
    const index_dir = try openPrivateDir(io, state, index_dirname);
    errdefer index_dir.close(io);

    var store: index.Store = undefined;
    if (try activeStoreExists(io, state)) {
        store = try .open(storage, io, index_dir);
    } else {
        var initial: index.Index = .init(storage);
        defer initial.deinit();
        store = try .create(storage, io, index_dir, &initial);
    }
    errdefer store.deinit();
    try ensureEmptyStore(&store);
    var pack: pack_mod.Pack = try .open(storage, io, objects, true);
    errdefer pack.deinit();
    try validateReferences(&store, &pack);

    // The identity becomes visible before the initialization marker is removed.
    // Either state after a crash is therefore recoverable on the next open.
    try writeImmutable(arena, io, state, identity_filename, identity);
    try finishInitialization(io, state);
    return .{
        .arena = arena,
        .io = io,
        .objects = objects,
        .index_dir = index_dir,
        .pack = pack,
        .store = store,
    };
}

fn rejectUnsupportedIdentity(bytes: []const u8) !void {
    if (bytes.len <= identity_prefix_len) return;
    if (!mem.eql(u8, bytes[0..identity_prefix_len], identity_magic[0..identity_prefix_len])) {
        return;
    }
    if (bytes[identity_prefix_len] != identity_version) {
        return error.UnsupportedHistoryVersion;
    }
}

fn readOptional(
    arena: Allocator,
    io: Io,
    state: Io.Dir,
    name: []const u8,
) !?[]u8 {
    return state.readFileAlloc(
        io,
        name,
        arena,
        .limited(identity_size_max + 1),
    ) catch |err| switch (err) {
        error.FileNotFound => null,
        else => |other| return other,
    };
}

fn activeStoreExists(io: Io, state: Io.Dir) !bool {
    _ = state.statFile(io, index_dirname ++ "/store.head", .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => |other| return other,
    };
    return true;
}

fn finishInitialization(io: Io, state: Io.Dir) !void {
    try state.deleteFile(io, initialization_filename);
    try syncDirectory(io, state);
}

const EmptyScanContext = struct {
    count: u32 = 0,

    fn callback(
        opaque_context: *anyopaque,
        path: []const u8,
        device: u8,
        entry: *const index.Entry,
    ) void {
        _ = path;
        _ = device;
        _ = entry;
        const self: *EmptyScanContext = @ptrCast(@alignCast(opaque_context));
        self.count +|= 1;
    }
};

fn ensureEmptyStore(store: *const index.Store) !void {
    // Absent-only delta rows also prove that this is not a fresh index.
    if (store.view().deltaCount() != 0) return error.NonEmptyInitialStore;
    var context: EmptyScanContext = .{};
    store.view().scan("", .{
        .context = &context,
        .callback = EmptyScanContext.callback,
    });
    if (context.count != 0) return error.NonEmptyInitialStore;
    for (0..3) |device| {
        if (store.cursor(@intCast(device)) != null) return error.NonEmptyInitialStore;
    }
}

const ReferenceContext = struct {
    pack: *const pack_mod.Pack,
    missing: bool = false,

    fn callback(
        opaque_context: *anyopaque,
        path: []const u8,
        device: u8,
        entry: *const index.Entry,
    ) void {
        _ = path;
        _ = device;
        const self: *ReferenceContext = @ptrCast(@alignCast(opaque_context));
        if (self.missing) return;
        if (!self.pack.contains(entry.revision.block_hash)) self.missing = true;
    }
};

/// Every stored digest reference must resolve before any history mutation.
fn validateReferences(store: *const index.Store, pack: *const pack_mod.Pack) !void {
    var context: ReferenceContext = .{ .pack = pack };
    store.view().scan("", .{
        .context = &context,
        .callback = ReferenceContext.callback,
    });
    if (context.missing) return error.MissingObject;
}

fn openPrivateDir(io: Io, state: Io.Dir, name: []const u8) !Io.Dir {
    return state.openDir(io, name, .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = false,
    });
}

fn requireShareMarker(io: Io, share: Io.Dir) !void {
    const marker = try share.statFile(io, ".stfolder", .{ .follow_symlinks = false });
    if (marker.kind != .directory) return error.InvalidShareMarker;
}

const Binding = struct {
    expected: []u8,
    identity: ?[]u8,
    initialization: ?[]u8,
};

fn inspectBinding(
    arena: Allocator,
    io: Io,
    state: Io.Dir,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    share: Io.Dir,
) !Binding {
    try requireShareMarker(io, share);
    const expected = try identityBytes(arena, io, local_id, peer_id, folder, share);
    const identity = try readOptional(arena, io, state, identity_filename);
    if (identity) |bytes| try verifyIdentity(expected, bytes);
    const initialization = try readOptional(arena, io, state, initialization_filename);
    if (initialization) |marker| try verifyIdentity(expected, marker);
    return .{
        .expected = expected,
        .identity = identity,
        .initialization = initialization,
    };
}

fn verifyIdentity(expected: []const u8, actual: []const u8) !void {
    try rejectUnsupportedIdentity(actual);
    if (!mem.eql(u8, actual, expected)) return error.IdentityMismatch;
}

fn identityBytes(
    arena: Allocator,
    io: Io,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    share: Io.Dir,
) ![]u8 {
    if (folder.len > folder_size_max) return error.IdentityTooLarge;
    const share_stat = try share.stat(io);
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const path_len = try share.realPath(io, &path_buffer);
    const size = identity_magic.len + 2 * 32 + 8 + 2 * 4 + folder.len + path_len;
    if (size > identity_size_max) return error.IdentityTooLarge;

    const bytes = try arena.alloc(u8, size);
    var writer: Io.Writer = .fixed(bytes);
    try writer.writeAll(identity_magic);
    try writer.writeAll(&local_id);
    try writer.writeAll(&peer_id);
    try writer.writeInt(u64, @intCast(share_stat.inode), .little);
    try writer.writeInt(u32, @intCast(folder.len), .little);
    try writer.writeAll(folder);
    try writer.writeInt(u32, @intCast(path_len), .little);
    try writer.writeAll(path_buffer[0..path_len]);
    assert(writer.buffered().len == bytes.len);
    return bytes;
}

fn ensureFresh(io: Io, state: Io.Dir) !void {
    try ensureAbsent(io, state, objects_dirname);
    try ensureAbsent(io, state, index_dirname);
    try ensureAbsent(io, state, "incoming");
    try ensureAbsent(io, state, "removed");
    try ensureAbsent(io, state, "paused-block");
    try ensureAbsent(io, state, "paused-rename");
}

fn ensureAbsent(io: Io, state: Io.Dir, name: []const u8) !void {
    _ = state.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => |other| return other,
    };
    return error.MissingIdentity;
}

fn validateFile(file: FileInfo) !u64 {
    if (file.name.len == 0) return error.InvalidName;
    if (file.name.len > 4096) return error.InvalidName;
    if (file.size < 0) return error.InvalidFile;
    if (file.sequence <= 0) return error.InvalidSequence;
    return @intCast(file.sequence);
}

fn validateObject(file: *const FileInfo, path: []const u8, entry: *const index.Entry) !void {
    if (!mem.eql(u8, file.name, path)) return error.ObjectNameMismatch;
    const sequence = try validateFile(file.*);
    if (sequence != entry.sequence) return error.SequenceMismatch;
}

fn validateLocalScan(arena: Allocator, files: []const FileInfo) !void {
    var names: StringHashMap(void) = .init(arena);
    defer names.deinit();
    try names.ensureTotalCapacity(@intCast(files.len));
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    var previous: u64 = 0;
    for (files) |file| {
        const sequence = try validateFile(file);
        if (sequence <= previous) return error.NonIncreasingSequence;
        previous = sequence;
        if (pb.encodedSize(bep.messages.FileInfo, file.toWire(), options) > object_size_max) {
            return error.ObjectTooLarge;
        }
        const entry = try names.getOrPut(file.name);
        if (entry.found_existing) return error.DuplicateName;
    }
}

/// Publish without replacement so a digest name can never change contents.
fn writeImmutable(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    name: []const u8,
    data: []const u8,
) !void {
    var atomic = try dir.createFileAtomic(io, name, .{
        .permissions = .default_file,
        .make_path = false,
        .replace = false,
    });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, data);
    try atomic.file.sync(io);

    var status: enum { created, existing } = .created;
    atomic.link(io) catch |err| switch (err) {
        error.PathAlreadyExists => status = .existing,
        else => |other| return other,
    };
    if (status == .existing) {
        const actual = try dir.readFileAlloc(io, name, arena, .limited(data.len + 1));
        if (!mem.eql(u8, actual, data)) return error.ImmutableDataMismatch;
        const file = try dir.openFile(io, name, .{
            .mode = .read_only,
            .allow_directory = false,
            .path_only = false,
            .follow_symlinks = false,
        });
        defer file.close(io);
        try file.sync(io);
    }
    try syncDirectory(io, dir);
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
    });
    defer file.close(io);
    try file.sync(io);
}

const test_local_id: [32]u8 = @splat(1);
const test_peer_id: [32]u8 = @splat(2);
const test_blocks = [_]bep.messages.BlockInfo{.{
    .offset = 0,
    .size = 3,
    .hash = testingx.hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
}};
const test_counters = [_]bep.messages.Counter{.{ .id = 7, .value = 9 }};

fn testFile(name: []const u8, sequence: i64) FileInfo {
    return .{
        .name = name,
        .size = 3,
        .permissions = 0o640,
        .modified_s = 1_700_000_000,
        .modified_ns = 42,
        .version = .{ .counters = &test_counters },
        .sequence = sequence,
        .block_size = 128 * 1024,
        .blocks = &test_blocks,
    };
}

fn makeShareMarker(dir: Io.Dir) !void {
    try dir.createDirPath(testing.io, ".stfolder");
}

fn expectAlphaSequence(history: *History, sequence: i64) !void {
    const files = try history.load();
    try testing.expectEqual(@as(usize, 1), files.len);
    try testing.expectEqualStrings("alpha.txt", files[0].name);
    try testing.expectEqual(sequence, files[0].sequence);
}

fn checkStorageAllocationUnwind(gpa: Allocator) !void {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);

    var work: watch_memory.Workspace = try .init(testing.allocator, 2 * 1024 * 1024);
    defer work.deinit(testing.allocator);
    // Stay below the 64 MiB threshold where Storage pools small allocations on
    // Linux; pooled requests would bypass the injected failure allocator.
    var storage: watch_memory.Storage = .init(gpa, 16 * 1024 * 1024);
    defer storage.deinit();
    var history: History = try .openWithStorage(
        storage.allocator(),
        work.allocator(),
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer {
        history.dropScratch();
        history.deinit();
    }
    try history.save(testFile("alpha.txt", 1));
    try testing.expect(storage.live > 0);
}

fn expectOpenError(
    expected: anyerror,
    arena: Allocator,
    state: Io.Dir,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    share: Io.Dir,
) !void {
    const result = History.open(arena, testing.io, state, local_id, peer_id, folder, share);
    if (result) |value| {
        var history = value;
        history.deinit();
        return error.TestExpectedError;
    } else |err| {
        try testing.expectEqual(expected, err);
    }
}

const BindingFixture = struct {
    root: testing.TmpDir,
    state: Io.Dir,
    share: Io.Dir,
    arena_state: ArenaAllocator,

    fn init() !BindingFixture {
        var root = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
        errdefer root.cleanup();
        try root.dir.createDirPath(testing.io, "state");
        try root.dir.createDirPath(testing.io, "share/.stfolder");
        const state = try root.dir.openDir(testing.io, "state", .{ .iterate = true });
        errdefer state.close(testing.io);
        const share = try root.dir.openDir(testing.io, "share", .{ .follow_symlinks = true });
        return .{
            .root = root,
            .state = state,
            .share = share,
            .arena_state = .init(testing.allocator),
        };
    }

    fn deinit(self: *BindingFixture) void {
        self.share.close(testing.io);
        self.state.close(testing.io);
        self.root.cleanup();
        self.arena_state.deinit();
        self.* = undefined;
    }

    fn arena(self: *BindingFixture) Allocator {
        return self.arena_state.allocator();
    }

    fn open(self: *BindingFixture, folder: []const u8) !History {
        return .open(
            self.arena(),
            testing.io,
            self.state,
            test_local_id,
            test_peer_id,
            folder,
            self.share,
        );
    }

    fn seed(self: *BindingFixture) !void {
        var history = try self.open("interop");
        defer history.deinit();
        try history.save(testFile("kept.txt", 1));
    }

    fn expectKept(self: *BindingFixture) !void {
        var history = try self.open("interop");
        defer history.deinit();
        const files = try history.load();
        try testing.expectEqual(@as(usize, 1), files.len);
        try testing.expectEqualStrings("kept.txt", files[0].name);
    }

    fn checkOn(self: *BindingFixture, share: Io.Dir, folder: []const u8) !void {
        return checkBinding(
            self.arena(),
            testing.io,
            self.state,
            test_local_id,
            test_peer_id,
            folder,
            share,
        );
    }

    fn expectErrorOn(
        self: *BindingFixture,
        expected: anyerror,
        share: Io.Dir,
        folder: []const u8,
    ) !void {
        try testing.expectError(expected, self.checkOn(share, folder));
    }

    fn identity(self: *BindingFixture) ![]u8 {
        return self.state.readFileAlloc(
            testing.io,
            identity_filename,
            self.arena(),
            .limited(identity_size_max + 1),
        );
    }

    fn writeIdentity(self: *BindingFixture, data: []const u8) !void {
        try self.state.writeFile(testing.io, .{
            .sub_path = identity_filename,
            .data = data,
        });
    }

    fn digest(self: *BindingFixture) ![32]u8 {
        var hasher: std.crypto.hash.sha2.Sha256 = .init(.{});
        try hashState(self.arena(), self.state, "", &hasher);
        var result: [32]u8 = undefined;
        hasher.final(&result);
        return result;
    }
};

fn hashState(
    arena: Allocator,
    dir: Io.Dir,
    prefix: []const u8,
    hasher: *std.crypto.hash.sha2.Sha256,
) !void {
    var iterator = dir.iterate();
    var names: ArrayList([]const u8) = .empty;
    while (try iterator.next(testing.io)) |entry| {
        try names.append(arena, try arena.dupe(u8, entry.name));
    }
    mem.sort([]const u8, names.items, {}, struct {
        fn lessThan(_: void, left: []const u8, right: []const u8) bool {
            return mem.lessThan(u8, left, right);
        }
    }.lessThan);
    for (names.items) |name| {
        const path = if (prefix.len == 0)
            name
        else
            try Io.Dir.path.join(arena, &.{ prefix, name });
        hasher.update(path);
        const stat = try dir.statFile(testing.io, name, .{ .follow_symlinks = false });
        if (stat.kind == .directory) {
            const child = try dir.openDir(testing.io, name, .{
                .iterate = true,
                .follow_symlinks = false,
            });
            defer child.close(testing.io);
            try hashState(arena, child, path, hasher);
        } else {
            const bytes = try dir.readFileAlloc(
                testing.io,
                name,
                arena,
                .limited(object_size_max + 1),
            );
            hasher.update(bytes);
        }
    }
}

fn testIndexEntry() index.Entry {
    return .{
        .sequence = 1,
        .revision = .{
            .version = 0,
            .size = 0,
            .mtime_ns = 0,
            .mode = 0,
            .deleted = false,
            .block_hash = @splat(9),
        },
    };
}

fn writeInitializationMarker(arena: Allocator, state: Io.Dir, share: Io.Dir) !void {
    const identity = try identityBytes(
        arena,
        testing.io,
        test_local_id,
        test_peer_id,
        "interop",
        share,
    );
    try writeImmutable(arena, testing.io, state, initialization_filename, identity);
}

fn createBareStore(arena: Allocator, state: Io.Dir, entry: ?index.Entry) !void {
    try state.createDirPath(testing.io, objects_dirname);
    try state.createDirPath(testing.io, index_dirname);
    const index_dir = try openPrivateDir(testing.io, state, index_dirname);
    defer index_dir.close(testing.io);
    var initial: index.Index = .init(arena);
    defer initial.deinit();
    var store: index.Store = try .create(arena, testing.io, index_dir, &initial);
    defer store.deinit();
    if (entry) |value| {
        const changes: [1]index.Change = .{.{
            .path = "unexpected",
            .device = local_slot,
            .value = value,
        }};
        try store.apply(&changes);
    }
}

fn addReadObject(history: *History, bytes: []const u8) !index.Entry {
    const digest = try history.pack.put(bytes);
    var entry = testIndexEntry();
    entry.revision.block_hash = digest;
    return entry;
}

fn createEmptyPack(arena: Allocator, state: Io.Dir) !void {
    const objects = try openPrivateDir(testing.io, state, objects_dirname);
    defer objects.close(testing.io);
    var pack: pack_mod.Pack = try .open(arena, testing.io, objects, true);
    defer pack.deinit();
}

const pack_test_path = "objects/history.pack";
const pack_test_header_size: u64 = 44;

fn openPackFile(state: Io.Dir) !Io.File {
    return state.openFile(testing.io, pack_test_path, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
}

fn readPackByte(state: Io.Dir, offset: u64) ![1]u8 {
    const file = try openPackFile(state);
    defer file.close(testing.io);
    var byte: [1]u8 = undefined;
    const count = try file.readPositionalAll(testing.io, &byte, offset);
    try testing.expectEqual(@as(usize, 1), count);
    return byte;
}

fn writePackByte(state: Io.Dir, offset: u64, byte: [1]u8) !void {
    const file = try openPackFile(state);
    defer file.close(testing.io);
    try file.writePositionalAll(testing.io, &byte, offset);
    try file.sync(testing.io);
}

fn truncatePack(state: Io.Dir, size: u64) !void {
    const file = try openPackFile(state);
    defer file.close(testing.io);
    try file.setLength(testing.io, size);
    try file.sync(testing.io);
}

fn oldIdentityBytes(arena: Allocator, share: Io.Dir) ![]u8 {
    const identity = try identityBytes(
        arena,
        testing.io,
        test_local_id,
        test_peer_id,
        "interop",
        share,
    );
    identity[identity_prefix_len] = 2;
    return identity;
}

// Batch in reverse path order so scale coverage exercises ordered payload reads.
fn populateSynthetic(
    history: *History,
    names: [][32]u8,
    changes: []index.Change,
    count: usize,
) !void {
    assert(names.len >= count);
    assert(count > 0);
    assert(count <= max_files);
    assert(changes.len > 0);
    var change_count: usize = 0;
    for (0..count) |pack_index| {
        const file_index = count - 1 - pack_index;
        const name = try mem.print(&names[file_index], "file-{d:0>4}", .{file_index});
        var file = testFile(name, @intCast(file_index + 1));
        if (file_index % 4 == 3) {
            file.deleted = true;
            file.size = 0;
            file.blocks = &.{};
        }
        changes[change_count] = .{
            .path = name,
            .device = local_slot,
            .value = try history.stageObject(file),
        };
        change_count += 1;
        if (change_count == changes.len) {
            try history.pack.sync();
            try history.store.apply(changes);
            change_count = 0;
        }
    }
    if (change_count != 0) {
        try history.pack.sync();
        try history.store.apply(changes[0..change_count]);
    }
}

fn expectLocalEntryError(
    history: *History,
    path: []const u8,
    replacement: index.Entry,
    expected: anyerror,
) !void {
    const original = history.store.view().get(path, local_slot) orelse
        return error.TestUnexpectedResult;
    var changes = [_]index.Change{.{
        .path = path,
        .device = local_slot,
        .value = replacement,
    }};
    try history.store.apply(&changes);
    try testing.expectError(expected, history.load());
    changes[0].value = original;
    try history.store.apply(&changes);
}

test "Store and Pack storage survives overwriting the transient workspace" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);

    var storage: watch_memory.Storage = .init(testing.allocator, pass_bytes);
    defer storage.deinit();
    var work: watch_memory.Workspace = try .init(testing.allocator, 4 * 1024 * 1024);
    defer work.deinit(testing.allocator);

    {
        var history: History = try .openWithStorage(
            storage.allocator(),
            work.allocator(),
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer {
            history.dropScratch();
            history.deinit();
        }
        try history.save(testFile("alpha.txt", 1));
        try testing.expect(storage.live > 0);
    }
    try testing.expectEqual(@as(usize, 0), storage.live);
    work.reset();

    var history: History = try .openWithStorage(
        storage.allocator(),
        work.allocator(),
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer {
        history.dropScratch();
        history.deinit();
    }
    try expectAlphaSequence(&history, 1);
    history.dropScratch();
    @memset(work.fixed.buffer, 0xa5);
    try testing.expect(history.object_scratch == null);

    try expectAlphaSequence(&history, 1);
    try history.save(testFile("alpha.txt", 2));
    try expectAlphaSequence(&history, 2);
}

test "openWithStorage unwinds every storage allocation failure" {
    try testing.checkAllAllocationFailures(
        testing.allocator,
        checkStorageAllocationUnwind,
        .{},
    );
}

test "reopen preserves full objects, tombstones, and pending transitions" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const platform: bep.messages.PlatformData = .{
        .unix = .{ .uid = 1000, .gid = 1001 },
    };
    const unknown = [_]pb.Unknown.Record{.{
        .varint = .{ .number = 2000, .value = 99 },
    }};
    var live = testFile("alpha.txt", 1);
    live.invalid = true;
    live.local_flags = 17;
    live.platform = &platform;
    live.unknown = .{ .records = &unknown };
    var tombstone = testFile("gone.txt", 2);
    tombstone.deleted = true;
    tombstone.size = 0;
    tombstone.blocks = &.{};
    const pending_file = testFile("pending.txt", 3);

    {
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        try history.prepare(live);
        try testing.expectEqualStrings("alpha.txt", (try history.pending()).?.name);
        try history.save(live);
        try testing.expect((try history.pending()) == null);
        try history.prepare(tombstone);
        try history.save(tombstone);
        try history.prepare(pending_file);
    }

    {
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        const files = try history.load();
        try testing.expectEqual(@as(usize, 2), files.len);
        try testing.expectEqualStrings("alpha.txt", files[0].name);
        try testing.expectEqualStrings("gone.txt", files[1].name);
        try testing.expect(files[1].deleted);
        try testing.expectEqual(@as(u64, 9), files[0].version.?.counters[0].value);
        try testing.expectEqualSlices(u8, test_blocks[0].hash, files[0].blocks[0].hash);
        try testing.expect(files[0].invalid);
        try testing.expectEqual(@as(u32, 17), files[0].local_flags);
        try testing.expectEqual(@as(i32, 1001), files[0].platform.?.unix.?.gid);
        try testing.expectEqual(@as(usize, 1), files[0].unknown.records.len);
        try testing.expect(files[1].platform == null);
        try testing.expectEqualStrings("pending.txt", (try history.pending()).?.name);
        try testing.expectError(error.PendingConflict, history.prepare(testFile("other.txt", 4)));
        try history.save(pending_file);
        try testing.expect((try history.pending()) == null);
        try history.prepare(testFile("cancelled.txt", 4));
        try history.cancel("cancelled.txt");
    }

    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    const files = try history.load();
    try testing.expectEqual(@as(usize, 3), files.len);
    try testing.expectEqualStrings("pending.txt", files[2].name);
    try testing.expect((try history.pending()) == null);
}

test "4096 anti-correlated paths including tombstones fit repeated loads in 128 MiB" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    const round_storage = try testing.allocator.alloc(u8, 128 * 1024 * 1024);
    defer testing.allocator.free(round_storage);
    var round_fixed: FixedBufferAllocator = .init(round_storage);
    const arena = round_fixed.allocator();
    const file_count = max_files;
    try testing.expectEqual(@as(u32, 4096), file_count);
    const names = try testing.allocator.alloc([32]u8, file_count);
    defer testing.allocator.free(names);
    const changes = try testing.allocator.alloc(index.Change, 1024);
    defer testing.allocator.free(changes);

    {
        var history: History = try .open(
            arena,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        try populateSynthetic(&history, names, changes, file_count);
    }

    var history: History = try .open(
        arena,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    const first = try history.load();
    try testing.expectEqual(@as(usize, file_count), first.len);
    var tombstones: u32 = 0;
    for (first, 0..) |file, file_index| {
        var name_storage: [32]u8 = undefined;
        const expected = try mem.print(&name_storage, "file-{d:0>4}", .{file_index});
        try testing.expectEqualStrings(expected, file.name);
        if (file.deleted) tombstones += 1;
    }
    try testing.expectEqual(file_count / 4, tombstones);

    const second = try history.load();
    try testing.expectEqual(first.len, second.len);
    try testing.expectEqualStrings(first[first.len - 1].name, second[second.len - 1].name);
    var name_storage: [32]u8 = undefined;
    const extra_name = try mem.print(&name_storage, "file-{d:0>4}", .{file_count});
    const extra_file = testFile(extra_name, @intCast(file_count + 1));
    const extra_entry = try history.writeObject(extra_file);
    const extra_change = [_]index.Change{.{
        .path = extra_name,
        .device = local_slot,
        .value = extra_entry,
    }};
    try history.store.apply(&extra_change);
    try testing.expectError(error.TooManyFiles, history.load());
}

test "large ordered scans preserve validation and allocation fallback" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var storage: watch_memory.Storage = .init(testing.allocator, 16 * 1024 * 1024);
    defer storage.deinit();
    var history: History = try .openWithStorage(
        storage.allocator(),
        arena.allocator(),
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();

    const count: usize = @intCast(ordered_scan_threshold);
    const names = try testing.allocator.alloc([32]u8, count);
    defer testing.allocator.free(names);
    const changes = try testing.allocator.alloc(index.Change, 1024);
    defer testing.allocator.free(changes);
    try populateSynthetic(&history, names, changes, count);

    const storage_live = storage.live;
    const files = try history.load();
    try testing.expectEqual(count, files.len);
    try testing.expectEqualStrings("file-0000", files[0].name);
    try testing.expectEqualStrings("file-1023", files[count - 1].name);
    try testing.expectEqual(@as(i64, 1), files[0].sequence);
    try testing.expectEqual(@as(i64, 1024), files[count - 1].sequence);
    try testing.expectEqual(storage_live, storage.live);

    const original = history.store.view().get("file-0512", local_slot).?;
    var wrong_sequence = original;
    wrong_sequence.sequence += 1;
    try expectLocalEntryError(&history, "file-0512", wrong_sequence, error.SequenceMismatch);
    var missing = original;
    missing.revision.block_hash = @splat(0xff);
    try expectLocalEntryError(&history, "file-0512", missing, error.MissingObject);

    // A second reference must still be read before the independent name check.
    const duplicate = history.store.view().get("file-0513", local_slot).?;
    try expectLocalEntryError(&history, "file-0512", duplicate, error.ObjectNameMismatch);

    const storage_limit = storage.limit;
    storage.limit = storage.live;
    const fallback = try history.load();
    storage.limit = storage_limit;
    try testing.expectEqual(count, fallback.len);
    try testing.expectEqualStrings("file-0000", fallback[0].name);
    try testing.expectEqualStrings("file-1023", fallback[count - 1].name);
}

test "open rejects device, folder, and share identity mismatches without resetting" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var other_share = testing.tmpDir(.{ .access_sub_paths = true });
    defer other_share.cleanup();
    try makeShareMarker(share.dir);
    try makeShareMarker(other_share.dir);

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    {
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        try history.save(testFile("kept.txt", 1));
    }

    var wrong_local = test_local_id;
    wrong_local[0] ^= 1;
    try expectOpenError(
        error.IdentityMismatch,
        gpa,
        state.dir,
        wrong_local,
        test_peer_id,
        "interop",
        share.dir,
    );
    try expectOpenError(
        error.IdentityMismatch,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "other-folder",
        share.dir,
    );
    try expectOpenError(
        error.IdentityMismatch,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        other_share.dir,
    );

    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    const files = try history.load();
    try testing.expectEqual(@as(usize, 1), files.len);
    try testing.expectEqualStrings("kept.txt", files[0].name);
}

test "open requires a real .stfolder directory before creating state" {
    var state = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    try expectOpenError(
        error.FileNotFound,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    var iterator = state.dir.iterate();
    try testing.expect((try iterator.next(testing.io)) == null);

    try share.dir.writeFile(testing.io, .{
        .sub_path = ".stfolder",
        .data = "",
        .flags = .{ .read = false, .truncate = false, .exclusive = true },
    });
    try expectOpenError(
        error.InvalidShareMarker,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
}

test "load reports object corruption instead of resetting history" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const file = testFile("payload.txt", 1);

    {
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        try history.save(file);

        const original = try readPackByte(state.dir, pack_test_header_size);
        var flipped = original;
        flipped[0] ^= 1;
        try writePackByte(state.dir, pack_test_header_size, flipped);
        try testing.expectError(error.ObjectHashMismatch, history.load());
        try writePackByte(state.dir, pack_test_header_size, original);
        const files = try history.load();
        try testing.expectEqual(@as(usize, 1), files.len);
        try testing.expectEqualStrings("payload.txt", files[0].name);
    }

    const original = try readPackByte(state.dir, pack_test_header_size);
    var flipped = original;
    flipped[0] ^= 1;
    try writePackByte(state.dir, pack_test_header_size, flipped);
    try expectOpenError(
        error.ObjectHashMismatch,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    try writePackByte(state.dir, pack_test_header_size, original);

    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    const files = try history.load();
    try testing.expectEqual(@as(usize, 1), files.len);
    try testing.expectEqualStrings("payload.txt", files[0].name);
}

test "scan verifies payloads again after a successful scan" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const first = testFile("alpha.txt", 1);
    const second = testFile("bravo.txt", 2);

    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    try history.save(first);
    try history.save(second);
    try testing.expectEqual(@as(usize, 2), (try history.load()).len);

    const first_size: u64 = @intCast(pb.encodedSize(
        bep.messages.FileInfo,
        first.toWire(),
        .{ .write_defaults = false },
    ));
    const second_payload = pack_test_header_size + first_size + pack_test_header_size;
    const original = try readPackByte(state.dir, second_payload);
    var flipped = original;
    flipped[0] ^= 1;
    try writePackByte(state.dir, second_payload, flipped);
    try testing.expectError(error.ObjectHashMismatch, history.load());
    try writePackByte(state.dir, second_payload, original);
    const files = try history.load();
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqualStrings("bravo.txt", files[1].name);
}

test "scan verifies out-of-order digests" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    try history.save(testFile("zulu.txt", 1));
    try history.save(testFile("alpha.txt", 2));
    try history.save(testFile("middle.txt", 3));
    try history.save(testFile("alpha.txt", 4));

    for (0..2) |_| {
        const files = try history.load();
        try testing.expectEqual(@as(usize, 3), files.len);
        try testing.expectEqualStrings("alpha.txt", files[0].name);
        try testing.expectEqual(@as(i64, 4), files[0].sequence);
        try testing.expectEqualStrings("middle.txt", files[1].name);
        try testing.expectEqual(@as(i64, 3), files[1].sequence);
        try testing.expectEqualStrings("zulu.txt", files[2].name);
        try testing.expectEqual(@as(i64, 1), files[2].sequence);
    }

    try history.prepare(testFile("pending.txt", 5));
    const pending = (try history.pending()) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("pending.txt", pending.name);
    try history.cancel("pending.txt");
}

test "prepare rejects oversized objects before creating a pending row" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    const large = try gpa.alloc(u8, object_size_max);
    @memset(large, 'x');
    var file = testFile("large.txt", 1);
    file.encrypted = large;
    try testing.expectError(error.ObjectTooLarge, history.prepare(file));
    try testing.expect((try history.pending()) == null);
}

test "interrupted first open recovers through every initialization marker state" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    // Cover crashes before index creation, after an empty index, after the pack
    // is created, and after the identity becomes visible before marker removal.
    for (0..4) |case_index| {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        defer state.cleanup();
        try writeInitializationMarker(gpa, state.dir, share.dir);
        if (case_index >= 1) try createBareStore(gpa, state.dir, null);
        if (case_index >= 2) try createEmptyPack(gpa, state.dir);
        if (case_index == 3) {
            const identity = try identityBytes(
                gpa,
                testing.io,
                test_local_id,
                test_peer_id,
                "interop",
                share.dir,
            );
            try writeImmutable(gpa, testing.io, state.dir, identity_filename, identity);
        }

        {
            var history: History = try .open(
                gpa,
                testing.io,
                state.dir,
                test_local_id,
                test_peer_id,
                "interop",
                share.dir,
            );
            defer history.deinit();
            try testing.expectEqual(@as(usize, 0), (try history.load()).len);
        }
        try testing.expectError(error.FileNotFound, state.dir.statFile(
            testing.io,
            initialization_filename,
            .{ .follow_symlinks = false },
        ));

        var reopened: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer reopened.deinit();
        try testing.expectEqual(@as(usize, 0), (try reopened.load()).len);
    }
}

test "missing identity never replaces active or nonempty initialization state" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    for (0..3) |case_index| {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        defer state.cleanup();
        if (case_index == 2) try writeInitializationMarker(gpa, state.dir, share.dir);
        try createBareStore(
            gpa,
            state.dir,
            if (case_index == 0) null else testIndexEntry(),
        );
        const expected = if (case_index == 2)
            error.NonEmptyInitialStore
        else
            error.MissingIdentity;
        try expectOpenError(
            expected,
            gpa,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        try testing.expectError(error.FileNotFound, state.dir.statFile(
            testing.io,
            identity_filename,
            .{ .follow_symlinks = false },
        ));
        try testing.expectError(error.FileNotFound, state.dir.statFile(
            testing.io,
            pack_test_path,
            .{ .follow_symlinks = false },
        ));
    }
}

test "open rejects old identity versions without migration" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    for ([_][]const u8{ identity_filename, initialization_filename }) |name| {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        defer state.cleanup();
        const old = try oldIdentityBytes(gpa, share.dir);
        try writeImmutable(gpa, testing.io, state.dir, name, old);

        try expectOpenError(
            error.UnsupportedHistoryVersion,
            gpa,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        const kept = try state.dir.readFileAlloc(
            testing.io,
            name,
            gpa,
            .limited(identity_size_max + 1),
        );
        try testing.expectEqualSlices(u8, old, kept);
        for ([_][]const u8{ objects_dirname, index_dirname }) |absent| {
            try testing.expectError(error.FileNotFound, state.dir.statFile(
                testing.io,
                absent,
                .{ .follow_symlinks = false },
            ));
        }
    }
}

test "open requires the pack file and does not recreate it" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    {
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        try history.save(testFile("kept.txt", 1));
        try testing.expectEqual(@as(usize, 1), history.pack.count());
    }
    try state.dir.deleteFile(testing.io, pack_test_path);

    try expectOpenError(
        error.FileNotFound,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    try testing.expectError(error.FileNotFound, state.dir.statFile(
        testing.io,
        pack_test_path,
        .{ .follow_symlinks = false },
    ));
    _ = try state.dir.statFile(testing.io, identity_filename, .{
        .follow_symlinks = false,
    });
}

test "open rejects missing pack references in every device slot" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    for (0..3) |slot_index| {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        defer state.cleanup();
        const slot: u8 = @intCast(slot_index);
        {
            var history: History = try .open(
                gpa,
                testing.io,
                state.dir,
                test_local_id,
                test_peer_id,
                "interop",
                share.dir,
            );
            defer history.deinit();
            const entry = try history.writeObject(testFile("row.txt", 1));
            const changes = [_]index.Change{.{
                .path = "row.txt",
                .device = slot,
                .value = entry,
            }};
            try history.store.apply(&changes);
        }
        const length = blk: {
            const file = try openPackFile(state.dir);
            defer file.close(testing.io);
            break :blk try file.length(testing.io);
        };
        try truncatePack(state.dir, length - 1);

        try expectOpenError(
            error.MissingObject,
            gpa,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        try expectOpenError(
            error.MissingObject,
            gpa,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        _ = try state.dir.statFile(testing.io, identity_filename, .{
            .follow_symlinks = false,
        });
    }
}

test "open validates references before removing the initialization marker" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    {
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        try history.save(testFile("kept.txt", 1));
    }
    {
        const index_dir = try openPrivateDir(testing.io, state.dir, index_dirname);
        defer index_dir.close(testing.io);
        var store: index.Store = try .open(gpa, testing.io, index_dir);
        defer store.deinit();
        const missing = testIndexEntry();
        const changes = [_]index.Change{.{
            .path = "missing",
            .device = local_slot,
            .value = missing,
        }};
        try store.apply(&changes);
    }
    try writeInitializationMarker(gpa, state.dir, share.dir);

    try expectOpenError(
        error.MissingObject,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    _ = try state.dir.statFile(testing.io, initialization_filename, .{
        .follow_symlinks = false,
    });
}

test "reopen reclaims large orphan packs before new writes" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    const orphan_count: usize = 16384;
    {
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        defer history.deinit();
        try history.save(testFile("live.txt", 1));
        for (0..orphan_count) |orphan_index| {
            var name_storage: [32]u8 = undefined;
            const name = try mem.print(&name_storage, "orphan-{d:0>5}", .{orphan_index});
            _ = try history.stageObject(testFile(name, @intCast(orphan_index + 2)));
        }
        try history.pack.sync();
        try testing.expectEqual(orphan_count + 1, history.pack.count());
    }

    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    try testing.expectEqual(@as(usize, 1), history.pack.count());
    try history.save(testFile("after.txt", 2));
    try testing.expectEqual(@as(usize, 2), history.pack.count());
    const files = try history.load();
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqualStrings("after.txt", files[0].name);
    try testing.expectEqualStrings("live.txt", files[1].name);
}

test "open rejects a same-path share directory replacement" {
    var root = testing.tmpDir(.{ .access_sub_paths = true });
    defer root.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try root.dir.createDirPath(testing.io, "share/.stfolder");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    {
        const share = try root.dir.openDir(testing.io, "share", .{
            .access_sub_paths = true,
            .iterate = false,
            .follow_symlinks = true,
        });
        defer share.close(testing.io);
        var history: History = try .open(
            gpa,
            testing.io,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share,
        );
        defer history.deinit();
        try history.save(testFile("do-not-delete.txt", 1));
    }

    // Keep the old directory alive so its inode cannot be reused immediately.
    try root.dir.rename("share", root.dir, "retired-share", testing.io);
    try root.dir.createDirPath(testing.io, "share/.stfolder");
    const replacement = try root.dir.openDir(testing.io, "share", .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = true,
    });
    defer replacement.close(testing.io);
    try expectOpenError(
        error.IdentityMismatch,
        gpa,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        replacement,
    );
}

test "lookup verifies only the selected object and rejects poisoned handles" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();
    const first = testFile("alpha.txt", 1);
    const second = testFile("bravo.txt", 2);
    try history.save(first);
    try history.save(second);

    try testing.expect((try history.lookup(local_slot, "missing.txt")) == null);
    const alpha = (try history.lookup(local_slot, "alpha.txt")).?;
    try testing.expectEqualStrings("alpha.txt", alpha.name);
    try testing.expectEqual(@as(i64, 1), alpha.sequence);

    const original = history.store.view().get("alpha.txt", local_slot).?;
    var changes = [_]index.Change{.{
        .path = "alpha.txt",
        .device = local_slot,
        .value = original,
    }};
    var wrong_sequence = original;
    wrong_sequence.sequence += 1;
    changes[0].value = wrong_sequence;
    try history.store.apply(&changes);
    try testing.expectError(
        error.SequenceMismatch,
        history.lookup(local_slot, "alpha.txt"),
    );
    changes[0].value = history.store.view().get("bravo.txt", local_slot).?;
    try history.store.apply(&changes);
    try testing.expectError(
        error.ObjectNameMismatch,
        history.lookup(local_slot, "alpha.txt"),
    );
    var missing = original;
    missing.revision.block_hash = @splat(0xff);
    changes[0].value = missing;
    try history.store.apply(&changes);
    try testing.expectError(error.MissingObject, history.lookup(local_slot, "alpha.txt"));
    changes[0].value = original;
    try history.store.apply(&changes);

    const first_size: u64 = @intCast(pb.encodedSize(
        bep.messages.FileInfo,
        first.toWire(),
        .{ .write_defaults = false },
    ));
    const second_payload = pack_test_header_size + first_size + pack_test_header_size;
    const original_byte = try readPackByte(state.dir, second_payload);
    var flipped = original_byte;
    flipped[0] ^= 1;
    try writePackByte(state.dir, second_payload, flipped);
    try testing.expectError(
        error.ObjectHashMismatch,
        history.lookup(local_slot, "bravo.txt"),
    );
    // Damage to an unselected row must not turn this point lookup into a scan.
    try testing.expectEqualStrings(
        "alpha.txt",
        (try history.lookup(local_slot, "alpha.txt")).?.name,
    );
    try writePackByte(state.dir, second_payload, original_byte);

    history.store.phase = .poisoned;
    try testing.expectError(error.Poisoned, history.lookup(local_slot, "missing.txt"));
    history.store.phase = .ready;
    history.pack.poisoned = true;
    try testing.expectError(error.Poisoned, history.lookup(local_slot, "alpha.txt"));
    history.pack.poisoned = false;
}

test "readObject rejects malformed, oversized, and inconsistent input" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var history: History = try .open(
        gpa,
        testing.io,
        state.dir,
        test_local_id,
        test_peer_id,
        "interop",
        share.dir,
    );
    defer history.deinit();

    const malformed = [_]u8{ 0x0a, 0x05, 'x' };
    const malformed_entry = try addReadObject(&history, &malformed);
    try testing.expectError(
        error.Truncated,
        history.readObject("payload.txt", &malformed_entry),
    );

    const valid_entry = try history.writeObject(testFile("actual.txt", 1));
    try testing.expectError(
        error.ObjectNameMismatch,
        history.readObject("expected.txt", &valid_entry),
    );
    var wrong_sequence = valid_entry;
    wrong_sequence.sequence += 1;
    try testing.expectError(
        error.SequenceMismatch,
        history.readObject("actual.txt", &wrong_sequence),
    );

    var invalid = testFile("invalid.txt", 1);
    invalid.size = -1;
    const invalid_wire = invalid.toWire();
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    const invalid_size = pb.encodedSize(bep.messages.FileInfo, invalid_wire, options);
    const invalid_bytes = try gpa.alloc(u8, invalid_size);
    var writer: Io.Writer = .fixed(invalid_bytes);
    try pb.encode(bep.messages.FileInfo, invalid_wire, options, &writer);
    const invalid_entry = try addReadObject(&history, invalid_bytes);
    try testing.expectError(
        error.InvalidFile,
        history.readObject("invalid.txt", &invalid_entry),
    );

    const oversized = try gpa.alloc(u8, object_size_max + 1);
    @memset(oversized, 0);
    try testing.expectError(error.ObjectTooLarge, history.pack.put(oversized));
}

test "checkBinding verifies active state without mutating it" {
    var fixture: BindingFixture = try .init();
    defer fixture.deinit();
    try fixture.seed();
    const before = try fixture.digest();
    try fixture.checkOn(fixture.share, "interop");
    const after = try fixture.digest();
    try testing.expectEqualSlices(u8, &before, &after);
    try fixture.expectKept();
}

test "checkBinding rejects a renamed or replaced share and changed folder" {
    var fixture: BindingFixture = try .init();
    defer fixture.deinit();
    try fixture.seed();
    try fixture.expectErrorOn(error.IdentityMismatch, fixture.share, "other-folder");

    try fixture.root.dir.rename("share", fixture.root.dir, "moved", testing.io);
    try fixture.expectErrorOn(error.IdentityMismatch, fixture.share, "interop");

    try fixture.root.dir.createDirPath(testing.io, "share/.stfolder");
    const replaced = try fixture.root.dir.openDir(testing.io, "share", .{});
    defer replaced.close(testing.io);
    try fixture.expectErrorOn(error.IdentityMismatch, replaced, "interop");
}

test "checkBinding requires the share marker without mutating state" {
    var fixture: BindingFixture = try .init();
    defer fixture.deinit();
    try fixture.seed();
    try fixture.share.deleteDir(testing.io, ".stfolder");
    const before = try fixture.digest();
    try fixture.expectErrorOn(error.FileNotFound, fixture.share, "interop");
    const after = try fixture.digest();
    try testing.expectEqualSlices(u8, &before, &after);
}

test "checkBinding rejects damaged identity while preserving state" {
    var fixture: BindingFixture = try .init();
    defer fixture.deinit();
    try fixture.seed();
    const arena = fixture.arena();
    const original = try fixture.identity();
    const damaged = try arena.dupe(u8, original);
    damaged[damaged.len - 1] ^= 1;
    try fixture.writeIdentity(damaged);
    const before = try fixture.digest();
    try fixture.expectErrorOn(error.IdentityMismatch, fixture.share, "interop");
    const after = try fixture.digest();
    try testing.expectEqualSlices(u8, &before, &after);

    try fixture.writeIdentity(try oldIdentityBytes(arena, fixture.share));
    try fixture.expectErrorOn(error.UnsupportedHistoryVersion, fixture.share, "interop");
    try fixture.writeIdentity(original);
    try fixture.checkOn(fixture.share, "interop");
    try fixture.expectKept();
}

test "checkBinding rejects missing identity and unfinished initialization" {
    var fresh: BindingFixture = try .init();
    defer fresh.deinit();
    try fresh.expectErrorOn(error.MissingIdentity, fresh.share, "interop");
    var iterator = fresh.state.iterate();
    try testing.expect((try iterator.next(testing.io)) == null);
    try writeInitializationMarker(fresh.arena(), fresh.state, fresh.share);
    try fresh.expectErrorOn(error.UnfinishedInitialization, fresh.share, "interop");

    var active: BindingFixture = try .init();
    defer active.deinit();
    try active.seed();
    try writeInitializationMarker(active.arena(), active.state, active.share);
    try active.expectErrorOn(error.UnfinishedInitialization, active.share, "interop");
}

test "fresh open rejects and preserves interrupted transfer files" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try makeShareMarker(share.dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const names = [_][]const u8{ "incoming", "removed", "paused-block", "paused-rename" };
    const payload = testingx.hex("00 de ad be ef ff");

    for (names) |name| {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        defer state.cleanup();
        try state.dir.writeFile(testing.io, .{
            .sub_path = name,
            .data = payload,
            .flags = .{ .read = false, .truncate = false, .exclusive = true },
        });

        try expectOpenError(
            error.MissingIdentity,
            gpa,
            state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            share.dir,
        );
        const actual = try state.dir.readFileAlloc(
            testing.io,
            name,
            gpa,
            .limited(payload.len + 1),
        );
        try testing.expectEqualSlices(u8, payload, actual);
        try testing.expectError(error.FileNotFound, state.dir.statFile(
            testing.io,
            initialization_filename,
            .{ .follow_symlinks = false },
        ));
    }
}

test {
    _ = @import("metadata.zig");
    _ = @import("scan_batch_test.zig");
}
