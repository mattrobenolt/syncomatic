//! Durable two-way reconciliation for one bounded sandbox round.
//!
//! A pending row is the write-ahead intent for every share mutation. Recovery
//! runs before the scan so a completed rename is committed with its original
//! version instead of being mistaken for a new local edit. Conflict copies are
//! published without replacement and committed before the original changes.

const std = @import("std");
const ascii = std.ascii;
const Io = std.Io;
const path = Io.Dir.path;
const Timestamp = Io.Timestamp;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const epoch = std.time.epoch;
const builtin = @import("builtin");

const bep = @import("bep");
const Counter = bep.messages.Counter;
const FileInfo = bep.messages.FileInfo;
const Vector = bep.messages.Vector;

const blocks = @import("blocks.zig");
const history_mod = @import("history.zig");
const scan = @import("scan.zig");
const vectors = @import("vectors.zig");

const max_files = 256;
const max_tree_bytes = 32 * 1024 * 1024;
const max_name_len = 255;
const max_conflict_timestamp = 253402300799;
const pause_attempts = 600;
const pause_interval_ms = 50;

const Publication = enum { create, replace };
const Sentinel = enum { absent, present };
const ConflictDisposition = enum { bind, create };
const ConflictSelection = struct {
    name: []const u8,
    disposition: ConflictDisposition,
};

const Engine = struct {
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    channel: *blocks.Channel,
    local_short: u64,
    now: u64,
    last_sequence: i64,
    rows: std.ArrayList(FileInfo),
    local_changes: std.ArrayList(FileInfo),
    remote: []const FileInfo,
    actions: []vectors.Action,

    fn recover(self: *Engine) !void {
        const incoming = try sentinelStatus(self.io, self.state, "incoming");
        const removed = try sentinelStatus(self.io, self.state, "removed");
        if (try self.history.pending()) |pending| {
            try scan.validate(pending);
            try vectors.validate(pending.version orelse Vector{});
            if (pending.deleted) {
                if (removed == .present) {
                    try self.history.save(pending);
                } else {
                    try self.history.cancel(pending.name);
                }
            } else {
                if (incoming == .present) {
                    try self.history.cancel(pending.name);
                } else {
                    try self.history.save(pending);
                }
            }
        }
        if (removed == .present) try self.removeRemoved();
    }

    fn load(self: *Engine) !void {
        const saved = try self.history.load();
        if (saved.len > max_files) return error.TooManyFiles;
        for (saved) |file| {
            try validateSaved(file);
            if (findConst(self.rows.items, file.name) != null) {
                return error.DuplicateLocalName;
            }
            if (file.sequence > self.last_sequence) self.last_sequence = file.sequence;
            try self.rows.append(self.arena, file);
        }
    }

    fn validateRemote(self: *Engine) !void {
        if (self.remote.len > max_files) return error.TooManyFiles;
        for (self.remote, 0..) |file, index| {
            try scan.validate(file);
            try vectors.validate(file.version orelse Vector{});
            for (self.remote[0..index]) |earlier| {
                if (mem.eql(u8, earlier.name, file.name)) {
                    return error.DuplicateRemoteName;
                }
                if (ascii.eqlIgnoreCase(earlier.name, file.name)) {
                    return error.CaseCollision;
                }
            }
        }
    }

    fn scanLocal(self: *Engine) !void {
        const observed = try scan.snapshot(self.arena, self.io, self.share);
        if (observed.len > max_files) return error.TooManyFiles;
        try validateCaseDistinct(self.rows.items, observed, self.remote);
        for (self.rows.items) |*old| {
            const current = findConst(observed, old.name);
            const changed = try self.localChange(old.*, current);
            if (changed) |file| {
                try self.local_changes.append(self.arena, file);
                old.* = file;
            }
        }
        for (observed) |file| {
            try scan.validate(file);
            if (find(self.rows.items, file.name) != null) continue;
            if (self.rows.items.len >= max_files) return error.TooManyFiles;
            var added = file;
            added.version = try vectors.advance(self.arena, .{}, self.local_short, self.now);
            added.modified_by = self.local_short;
            added.sequence = try self.nextSequence();
            added.local_flags = 0;
            added.version_hash = "";
            try self.local_changes.append(self.arena, added);
            try self.rows.append(self.arena, added);
        }
    }

    fn localChange(self: *Engine, old: FileInfo, observed: ?FileInfo) !?FileInfo {
        if (observed) |file| {
            if (scan.same(old, file)) return null;
            var changed = file;
            changed.version = try vectors.advance(
                self.arena,
                old.version orelse Vector{},
                self.local_short,
                self.now,
            );
            changed.modified_by = self.local_short;
            changed.sequence = try self.nextSequence();
            changed.local_flags = 0;
            changed.version_hash = "";
            return changed;
        }
        if (old.deleted) return null;
        var deleted = old;
        deleted.deleted = true;
        deleted.size = 0;
        deleted.permissions = 0;
        deleted.modified_s = @intCast(self.now);
        deleted.modified_ns = 0;
        deleted.modified_by = self.local_short;
        deleted.block_size = 0;
        deleted.blocks = &.{};
        deleted.blocks_hash = "";
        deleted.version = try vectors.advance(
            self.arena,
            old.version orelse Vector{},
            self.local_short,
            self.now,
        );
        deleted.sequence = try self.nextSequence();
        return deleted;
    }

    fn plan(self: *Engine) !void {
        self.actions = try self.arena.alloc(vectors.Action, self.remote.len);
        for (self.remote, self.actions) |remote, *action| {
            const local = find(self.rows.items, remote.name);
            if (local) |file| {
                action.* = try vectors.decide(file.*, remote);
            } else {
                // An unseen tombstone is causal history for a later local create.
                action.* = .take;
            }
        }
    }

    fn preflight(self: *Engine) !void {
        var simulated: std.ArrayList(FileInfo) = .empty;
        try simulated.appendSlice(self.arena, self.rows.items);
        for (self.remote, self.actions) |remote, action| {
            switch (action) {
                .keep, .merge_local => {},
                .take, .merge_remote => try upsertSimulation(&simulated, self.arena, remote),
                .conflict_local => try self.simulateConflict(&simulated, remote, remote),
                .conflict_remote => {
                    const local = find(simulated.items, remote.name) orelse unreachable;
                    try self.simulateConflict(&simulated, remote, local.*);
                    try upsertSimulation(&simulated, self.arena, remote);
                },
            }
        }
        try validateLiveBudget(simulated.items);
    }

    fn simulateConflict(
        self: *Engine,
        simulated: *std.ArrayList(FileInfo),
        remote: FileInfo,
        loser: FileInfo,
    ) !void {
        const selection = try self.selectConflict(simulated.items, remote.name, loser);
        if (selection.disposition == .bind) return;
        var copy = loser;
        copy.name = selection.name;
        try upsertSimulation(simulated, self.arena, copy);
    }

    fn persistLocalChanges(self: *Engine) !void {
        for (self.local_changes.items) |file| try self.history.save(file);
    }

    fn apply(self: *Engine) !void {
        for (self.remote, self.actions) |remote, action| {
            switch (action) {
                .keep => {},
                .take => try self.applyRemote(remote, remote.version orelse Vector{}),
                .merge_local => try self.mergeLocal(remote),
                .merge_remote => try self.mergeRemote(remote),
                .conflict_local => try self.conflictLocal(remote),
                .conflict_remote => try self.conflictRemote(remote),
            }
        }
    }

    fn mergeLocal(self: *Engine, remote: FileInfo) !void {
        const local = find(self.rows.items, remote.name) orelse unreachable;
        const merged = try self.mergedVersion(local.*, remote);
        var final = local.*;
        final.version = merged;
        final.sequence = try self.nextSequence();
        try self.saveMetadata(final);
    }

    fn mergeRemote(self: *Engine, remote: FileInfo) !void {
        const local = find(self.rows.items, remote.name) orelse unreachable;
        const merged = try self.mergedVersion(local.*, remote);
        try self.applyRemote(remote, merged);
    }

    fn conflictLocal(self: *Engine, remote: FileInfo) !void {
        const local = find(self.rows.items, remote.name) orelse unreachable;
        try self.preserveConflict(local.*, remote, .conflict_local);
        const current = find(self.rows.items, remote.name) orelse unreachable;
        const merged = try self.mergedVersion(current.*, remote);
        var final = current.*;
        final.version = merged;
        final.sequence = try self.nextSequence();
        try self.saveMetadata(final);
    }

    fn conflictRemote(self: *Engine, remote: FileInfo) !void {
        const local = (find(self.rows.items, remote.name) orelse unreachable).*;
        try self.preserveConflict(local, remote, .conflict_remote);
        const merged = try vectors.merge(
            self.arena,
            local.version orelse Vector{},
            remote.version orelse Vector{},
        );
        try self.applyRemote(remote, merged);
    }

    fn mergedVersion(self: *Engine, local: FileInfo, remote: FileInfo) !Vector {
        return vectors.merge(
            self.arena,
            local.version orelse Vector{},
            remote.version orelse Vector{},
        );
    }

    fn applyRemote(self: *Engine, remote: FileInfo, version: Vector) !void {
        const local = find(self.rows.items, remote.name);
        var final = remote;
        final.version = version;
        final.sequence = try self.nextSequence();
        final.local_flags = 0;
        final.version_hash = "";
        try scan.validate(final);
        try vectors.validate(version);

        if (remote.deleted) {
            if (local) |file| {
                if (!file.deleted) {
                    try self.deleteLocal(final);
                    return;
                }
            }
            try self.saveMetadata(final);
            return;
        }
        if (local) |file| {
            if (!file.deleted and scan.same(file.*, remote)) {
                try self.saveMetadata(final);
                return;
            }
        }
        const source: ?FileInfo = if (local != null and !local.?.deleted)
            local.?.*
        else
            null;
        const publication: Publication = if (source == null) .create else .replace;
        try self.stageAndPublish(remote, final, source, remote.name, publication);
    }

    fn deleteLocal(self: *Engine, final: FileInfo) !void {
        try self.removeRemoved();
        try self.history.prepare(final);
        try self.share.renamePreserve(final.name, self.state, "removed", self.io);
        try syncDirectory(self.io, self.share);
        try syncDirectory(self.io, self.state);
        try self.pauseIfRequested();
        try self.history.save(final);
        try self.replaceRow(final);
        try self.removeRemoved();
    }

    fn removeRemoved(self: *Engine) !void {
        const status = try sentinelStatus(self.io, self.state, "removed");
        if (status == .present) try self.state.deleteFile(self.io, "removed");
        try syncDirectory(self.io, self.state);
    }

    fn stageAndPublish(
        self: *Engine,
        target: FileInfo,
        final: FileInfo,
        source: ?FileInfo,
        output_name: []const u8,
        publication: Publication,
    ) !void {
        try self.channel.stage(
            self.arena,
            self.io,
            self.share,
            self.state,
            source,
            target,
        );
        // The synced sentinel distinguishes an unpublished stage from a rename.
        try syncDirectory(self.io, self.state);
        try self.history.prepare(final);
        try self.publish(output_name, publication);
        try syncDirectory(self.io, self.share);
        try syncDirectory(self.io, self.state);
        try self.pauseIfRequested();
        try self.history.save(final);
        try self.replaceRow(final);
    }

    fn publish(self: *Engine, name: []const u8, publication: Publication) !void {
        switch (publication) {
            .create => try self.state.renamePreserve(
                "incoming",
                self.share,
                name,
                self.io,
            ),
            .replace => try self.state.rename("incoming", self.share, name, self.io),
        }
    }

    fn preserveConflict(
        self: *Engine,
        local: FileInfo,
        remote: FileInfo,
        action: vectors.Action,
    ) !void {
        const loser = if (action == .conflict_local) remote else local;
        const selection = try self.selectConflict(self.rows.items, remote.name, loser);
        if (selection.disposition == .bind) return;
        const existing = find(self.rows.items, selection.name);
        return self.createConflict(local, loser, existing, selection.name);
    }

    fn selectConflict(
        self: *Engine,
        rows: []FileInfo,
        original_name: []const u8,
        loser: FileInfo,
    ) !ConflictSelection {
        var attempt: u32 = 0;
        while (attempt < max_files) : (attempt += 1) {
            const name = try conflictName(self.arena, original_name, loser, attempt);
            if (hasCaseAlias(rows, name)) return error.CaseCollision;
            if (hasCaseAlias(self.remote, name)) return error.CaseCollision;
            const existing = find(rows, name);
            if (existing) |file| {
                if (!file.deleted) {
                    if (scan.same(file.*, loser) and self.remotePreserves(name, loser)) {
                        return .{ .name = name, .disposition = .bind };
                    }
                    continue;
                }
            }
            if (self.remoteNamed(name) != null) continue;
            if (existing == null and rows.len >= max_files) return error.TooManyFiles;
            return .{ .name = name, .disposition = .create };
        }
        return error.TooManyConflicts;
    }

    fn createConflict(
        self: *Engine,
        source: FileInfo,
        loser: FileInfo,
        existing: ?*FileInfo,
        name: []const u8,
    ) !void {
        var final = loser;
        final.name = name;
        const base = if (existing) |file| file.version orelse Vector{} else Vector{};
        final.version = try vectors.advance(self.arena, base, self.local_short, self.now);
        final.modified_by = self.local_short;
        final.sequence = try self.nextSequence();
        final.local_flags = 0;
        final.version_hash = "";
        try scan.validate(final);
        try self.stageAndPublish(loser, final, source, name, .create);
    }

    fn remotePreserves(self: *Engine, name: []const u8, loser: FileInfo) bool {
        const remote = self.remoteNamed(name) orelse return true;
        if (remote.deleted) return false;
        return scan.same(remote, loser);
    }

    fn remoteNamed(self: *Engine, name: []const u8) ?FileInfo {
        return findConst(self.remote, name);
    }

    fn saveMetadata(self: *Engine, final: FileInfo) !void {
        try scan.validate(final);
        try vectors.validate(final.version orelse Vector{});
        try self.history.save(final);
        try self.replaceRow(final);
    }

    fn replaceRow(self: *Engine, final: FileInfo) !void {
        if (find(self.rows.items, final.name)) |file| {
            file.* = final;
            return;
        }
        if (self.rows.items.len >= max_files) return error.TooManyFiles;
        try self.rows.append(self.arena, final);
    }

    fn nextSequence(self: *Engine) !i64 {
        if (self.last_sequence == math.maxInt(i64)) return error.SequenceOverflow;
        self.last_sequence += 1;
        return self.last_sequence;
    }

    fn pauseIfRequested(self: *Engine) !void {
        if (builtin.mode != .debug) return;
        _ = self.state.statFile(self.io, "pause-rename", .{
            .follow_symlinks = false,
        }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        try self.state.writeFile(self.io, .{
            .sub_path = "paused-rename",
            .data = "",
            .flags = .{
                .read = false,
                .truncate = true,
                .exclusive = false,
                .lock = .none,
                .lock_nonblocking = false,
                .permissions = .default_file,
                .resolve_beneath = true,
            },
        });
        var attempt: u32 = 0;
        while (attempt < pause_attempts) : (attempt += 1) {
            _ = self.state.statFile(self.io, "pause-rename", .{
                .follow_symlinks = false,
            }) catch |err| switch (err) {
                error.FileNotFound => {
                    self.state.deleteFile(self.io, "paused-rename") catch |delete_err| {
                        if (delete_err != error.FileNotFound) return delete_err;
                    };
                    return;
                },
                else => return err,
            };
            try self.io.sleep(.fromMilliseconds(pause_interval_ms), .awake);
        }
        return error.PauseRenameTimeout;
    }

    fn finish(self: *Engine) ![]FileInfo {
        mem.sort(FileInfo, self.rows.items, {}, sequenceBefore);
        var previous: i64 = 0;
        for (self.rows.items) |file| {
            if (file.sequence <= previous) return error.InvalidSequence;
            previous = file.sequence;
        }
        return self.rows.items;
    }
};

/// Reconcile local observations and one complete remote index into final rows.
pub fn reconcile(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    channel: *blocks.Channel,
    local_id: [32]u8,
    remote: []const FileInfo,
) ![]FileInfo {
    try requireMarker(io, share);
    var engine: Engine = .{
        .arena = arena,
        .io = io,
        .share = share,
        .state = state,
        .history = history,
        .channel = channel,
        .local_short = mem.readInt(u64, local_id[0..8], .big),
        .now = 0,
        .last_sequence = 0,
        .rows = .empty,
        .local_changes = .empty,
        .remote = remote,
        .actions = &.{},
    };
    try engine.recover();
    try engine.load();
    try engine.validateRemote();
    engine.now = try unixSeconds(io);
    try engine.scanLocal();
    try engine.plan();
    try engine.preflight();
    try engine.persistLocalChanges();
    try engine.apply();
    return engine.finish();
}

fn requireMarker(io: Io, share: Io.Dir) !void {
    const marker = share.statFile(io, ".stfolder", .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return error.MissingFolderMarker,
        else => return err,
    };
    if (marker.kind != .directory) return error.InvalidFolderMarker;
}

fn unixSeconds(io: Io) !u64 {
    const seconds = Timestamp.now(io, .real).toSeconds();
    if (seconds < 0) return error.InvalidTimestamp;
    return @intCast(seconds);
}

fn validateSaved(file: FileInfo) !void {
    if (file.sequence <= 0) return error.InvalidSequence;
    try scan.validate(file);
    try vectors.validate(file.version orelse Vector{});
}

fn find(rows: []FileInfo, name: []const u8) ?*FileInfo {
    for (rows) |*file| {
        if (mem.eql(u8, file.name, name)) return file;
    }
    return null;
}

fn validateCaseDistinct(
    saved: []const FileInfo,
    observed: []const FileInfo,
    remote: []const FileInfo,
) !void {
    for (saved, 0..) |file, index| {
        for (saved[0..index]) |earlier| {
            if (ascii.eqlIgnoreCase(earlier.name, file.name)) return error.CaseCollision;
        }
    }
    for (observed, 0..) |file, index| {
        try checkCaseAliases(saved, file.name);
        for (observed[0..index]) |earlier| {
            if (ascii.eqlIgnoreCase(earlier.name, file.name)) return error.CaseCollision;
        }
    }
    for (remote, 0..) |file, index| {
        try checkCaseAliases(saved, file.name);
        try checkCaseAliases(observed, file.name);
        for (remote[0..index]) |earlier| {
            if (ascii.eqlIgnoreCase(earlier.name, file.name)) return error.CaseCollision;
        }
    }
}

fn checkCaseAliases(rows: []const FileInfo, name: []const u8) !void {
    if (hasCaseAlias(rows, name)) return error.CaseCollision;
}

fn hasCaseAlias(rows: []const FileInfo, name: []const u8) bool {
    for (rows) |file| {
        if (mem.eql(u8, file.name, name)) continue;
        if (ascii.eqlIgnoreCase(file.name, name)) return true;
    }
    return false;
}

fn upsertSimulation(
    rows: *std.ArrayList(FileInfo),
    arena: Allocator,
    final: FileInfo,
) !void {
    if (find(rows.items, final.name)) |file| {
        file.* = final;
        return;
    }
    if (rows.items.len >= max_files) return error.TooManyFiles;
    try rows.append(arena, final);
}

fn validateLiveBudget(rows: []const FileInfo) !void {
    var live_bytes: u64 = 0;
    for (rows) |file| {
        if (file.deleted) continue;
        const size: u64 = @intCast(file.size);
        if (size > max_tree_bytes - live_bytes) return error.TreeTooLarge;
        live_bytes += size;
    }
}

fn findConst(rows: []const FileInfo, name: []const u8) ?FileInfo {
    for (rows) |file| {
        if (mem.eql(u8, file.name, name)) return file;
    }
    return null;
}

fn sentinelStatus(io: Io, state: Io.Dir, name: []const u8) !Sentinel {
    const stat = state.statFile(io, name, .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return .absent,
        else => return err,
    };
    if (stat.kind != .file) return error.InvalidSentinel;
    return .present;
}

fn sequenceBefore(_: void, a: FileInfo, b: FileInfo) bool {
    return a.sequence < b.sequence;
}

fn conflictName(
    arena: Allocator,
    original: []const u8,
    loser: FileInfo,
    attempt: u32,
) ![]const u8 {
    try scan.validateName(original);
    const extension = path.extension(original);
    const stem = original[0 .. original.len - extension.len];
    const seconds: u64 = if (loser.modified_s > 0)
        @min(@as(u64, @intCast(loser.modified_s)), max_conflict_timestamp)
    else
        0;
    const date: epoch.EpochSeconds = .{ .secs = seconds };
    const year_day = date.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day = date.getDaySeconds();
    const suffix = if (attempt == 0)
        try arena.dupe(u8, "")
    else
        try arena.print("-{d}", .{attempt});
    const fixed = try arena.print(
        ".sync-conflict-{d:0>4}{d:0>2}{d:0>2}-{d:0>2}{d:0>2}{d:0>2}-{x:0>16}{s}",
        .{
            year_day.year,
            month_day.month.numeric(),
            month_day.day_index + 1,
            day.getHoursIntoDay(),
            day.getMinutesIntoHour(),
            day.getSecondsIntoMinute(),
            loser.modified_by,
            suffix,
        },
    );
    const extension_len = @min(extension.len, max_name_len -| fixed.len);
    const stem_len = @min(stem.len, max_name_len - fixed.len - extension_len);
    const name = try arena.print("{s}{s}{s}", .{
        stem[0..stem_len],
        fixed,
        extension[0..extension_len],
    });
    try scan.validateName(name);
    return name;
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    defer file.close(io);
    try file.sync(io);
}

test "conflict names are deterministic, stock-shaped, and bounded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const loser: FileInfo = .{ .modified_s = 0, .modified_by = 42 };
    const first = try conflictName(arena.allocator(), "report.txt", loser, 0);
    try testing.expectEqualStrings(
        "report.sync-conflict-19700101-000000-000000000000002a.txt",
        first,
    );
    const retry = try conflictName(arena.allocator(), "report.txt", loser, 0);
    try testing.expectEqualStrings(first, retry);
    const second = try conflictName(arena.allocator(), "report.txt", loser, 2);
    try testing.expectEqualStrings(
        "report.sync-conflict-19700101-000000-000000000000002a-2.txt",
        second,
    );

    var long: [max_name_len]u8 = undefined;
    @memset(&long, 'a');
    const bounded = try conflictName(arena.allocator(), &long, loser, 0);
    try testing.expectEqual(@as(usize, max_name_len), bounded.len);
    try scan.validateName(bounded);
}

const test_local_id: [32]u8 = @splat(1);
const test_peer_id: [32]u8 = @splat(2);
const test_local_short = mem.readInt(u64, test_local_id[0..8], .big);
const test_peer_short = mem.readInt(u64, test_peer_id[0..8], .big);

fn openTestHistory(arena: Allocator, state: Io.Dir, share: Io.Dir) !history_mod.History {
    return .open(
        arena,
        testing.io,
        state,
        test_local_id,
        test_peer_id,
        "interop",
        share,
    );
}

fn reconcileWithoutPeer(
    arena: Allocator,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    remote: []const FileInfo,
) ![]FileInfo {
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");
    return reconcile(
        arena,
        testing.io,
        share,
        state,
        history,
        &channel,
        test_local_id,
        remote,
    );
}

fn writeTestFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    try dir.writeFile(testing.io, .{
        .sub_path = name,
        .data = data,
        .flags = .{
            .read = false,
            .truncate = true,
            .exclusive = false,
            .lock = .none,
            .lock_nonblocking = false,
            .permissions = .default_file,
            .resolve_beneath = true,
        },
    });
}

fn observeTestRow(
    arena: Allocator,
    share: Io.Dir,
    name: []const u8,
    sequence: i64,
    counter: u64,
) !FileInfo {
    var file = (try scan.observe(arena, testing.io, share, name)).?;
    file.sequence = sequence;
    file.modified_by = test_local_short;
    const counters = try arena.alloc(Counter, 1);
    counters[0] = .{ .id = test_local_short, .value = counter };
    file.version = .{ .counters = counters };
    return file;
}

fn testTombstone(
    arena: Allocator,
    old: FileInfo,
    sequence: i64,
    counter: u64,
) !FileInfo {
    var file = old;
    file.deleted = true;
    file.size = 0;
    file.block_size = 0;
    file.blocks = &.{};
    file.blocks_hash = "";
    file.sequence = sequence;
    const counters = try arena.alloc(Counter, 1);
    counters[0] = .{ .id = test_local_short, .value = counter };
    file.version = .{ .counters = counters };
    return file;
}

fn expectTestContents(dir: Io.Dir, name: []const u8, expected: []const u8) !void {
    const data = try dir.readFileAlloc(testing.io, name, testing.allocator, .limited(1024));
    defer testing.allocator.free(data);
    try testing.expectEqualSlices(u8, expected, data);
}

fn testCounter(file: FileInfo, id: u64) ?u64 {
    const version = file.version orelse return null;
    for (version.counters) |counter| {
        if (counter.id == id) return counter.value;
    }
    return null;
}

test "absent incoming saves a rename before scanning a user revert" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(allocator, share.dir, "a", 1, 6);
    try history.save(old);
    try writeTestFile(share.dir, "a", "new");
    const intended = try observeTestRow(allocator, share.dir, "a", 2, 7);
    try history.prepare(intended);
    try writeTestFile(share.dir, "a", "old");

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expectEqual(@as(i64, 3), rows[0].sequence);
    try testing.expect(scan.same(rows[0], old));
    try testing.expect(testCounter(rows[0], test_local_short).? > 7);
    try testing.expect((try history.pending()) == null);
}

test "present incoming cancels a rename before scanning a user edit" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(allocator, share.dir, "a", 1, 6);
    try history.save(old);
    try writeTestFile(share.dir, "a", "new");
    const intended = try observeTestRow(allocator, share.dir, "a", 2, 7);
    try history.prepare(intended);
    try writeTestFile(state.dir, "incoming", "new");
    try writeTestFile(share.dir, "a", "user");

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(i64, 2), rows[0].sequence);
    try testing.expectEqual(@as(i64, 4), rows[0].size);
    try testing.expect(testCounter(rows[0], test_local_short).? > 7);
    try testing.expect((try history.pending()) == null);
}

test "present removed saves a deletion before scanning a user recreate" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(allocator, share.dir, "a", 1, 6);
    try history.save(old);
    try history.prepare(try testTombstone(allocator, old, 2, 7));
    try writeTestFile(state.dir, "removed", "old");
    try writeTestFile(share.dir, "a", "user");

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(i64, 3), rows[0].sequence);
    try testing.expectEqual(@as(i64, 4), rows[0].size);
    try testing.expect(testCounter(rows[0], test_local_short).? > 7);
    try testing.expectError(error.FileNotFound, state.dir.statFile(
        testing.io,
        "removed",
        .{ .follow_symlinks = false },
    ));
}

test "absent removed cancels a deletion before scanning a user delete" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(allocator, share.dir, "a", 1, 6);
    try history.save(old);
    try history.prepare(try testTombstone(allocator, old, 2, 7));
    try share.dir.deleteFile(testing.io, "a");

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(i64, 2), rows[0].sequence);
    try testing.expect(rows[0].deleted);
    try testing.expect(testCounter(rows[0], test_local_short).? > 7);
    try testing.expect((try history.pending()) == null);
}

test "sentinels fail closed on non-regular entries" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try state.dir.createDir(testing.io, "incoming", .default_dir);
    try testing.expectError(
        error.InvalidSentinel,
        sentinelStatus(testing.io, state.dir, "incoming"),
    );
}

test "case aliases are rejected before a local edit is persisted" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "foo", "user");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const tombstone: FileInfo = .{
        .name = "Foo",
        .deleted = true,
        .sequence = 1,
        .version = .{ .counters = &.{.{ .id = test_local_short, .value = 1 }} },
    };
    try history.save(tombstone);

    try testing.expectError(
        error.CaseCollision,
        reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{}),
    );
    const saved = try history.load();
    try testing.expectEqual(@as(usize, 1), saved.len);
    try testing.expectEqualStrings("Foo", saved[0].name);
    try expectTestContents(share.dir, "foo", "user");
}

test "case checks cover remote rows and generated conflict names" {
    const saved = [_]FileInfo{.{ .name = "Foo", .deleted = true }};
    const observed = [_]FileInfo{.{ .name = "foo" }};
    try testing.expectError(
        error.CaseCollision,
        validateCaseDistinct(&saved, &observed, &.{}),
    );
    try testing.expectError(
        error.CaseCollision,
        validateCaseDistinct(&saved, &.{}, &.{.{ .name = "FOO" }}),
    );
    try validateCaseDistinct(&saved, &.{.{ .name = "Foo" }}, &.{.{ .name = "Foo" }});

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const loser: FileInfo = .{ .modified_s = 100, .modified_by = 42 };
    const generated = try conflictName(allocator, "shared.txt", loser, 0);
    const alias = try allocator.dupe(u8, generated);
    alias[0] = 'S';
    try testing.expect(hasCaseAlias(&.{.{ .name = alias, .deleted = true }}, generated));
    try testing.expect(!hasCaseAlias(&.{.{ .name = generated }}, generated));
}

test "an unseen remote tombstone gives a later local create causality" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const local_short = test_local_short;
    const peer_short = test_peer_short;
    var history = try openTestHistory(arena.allocator(), state.dir, share.dir);
    defer history.deinit();
    const remote = [_]FileInfo{.{
        .name = "ghost",
        .deleted = true,
        .version = .{ .counters = &.{.{ .id = peer_short, .value = 7 }} },
    }};
    const first = try reconcileWithoutPeer(
        arena.allocator(),
        share.dir,
        state.dir,
        &history,
        &remote,
    );
    try testing.expectEqual(@as(usize, 1), first.len);
    try testing.expect(first[0].deleted);
    try writeTestFile(share.dir, "ghost", "new");
    const second = try reconcileWithoutPeer(
        arena.allocator(),
        share.dir,
        state.dir,
        &history,
        &.{},
    );
    try testing.expect(!second[0].deleted);
    try testing.expectEqual(@as(?u64, 7), testCounter(second[0], peer_short));
    try testing.expect(testCounter(second[0], local_short) != null);
}

test "an identical deterministic conflict copy is bound without another transfer" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const local_short = test_local_short;
    const peer_short = test_peer_short;
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();

    try writeTestFile(share.dir, "shared.txt", "local");
    var local = (try scan.observe(allocator, testing.io, share.dir, "shared.txt")).?;
    local.sequence = 1;
    local.modified_s = 200;
    local.modified_by = local_short;
    local.version = .{ .counters = &.{.{ .id = local_short, .value = 2 }} };
    try history.save(local);
    const name_template: FileInfo = .{ .modified_s = 100, .modified_by = peer_short };
    const conflict_name = try conflictName(allocator, "shared.txt", name_template, 0);
    try writeTestFile(share.dir, conflict_name, "remote");
    var copy = (try scan.observe(allocator, testing.io, share.dir, conflict_name)).?;
    copy.sequence = 2;
    copy.modified_by = local_short;
    copy.version = .{ .counters = &.{.{ .id = local_short, .value = 3 }} };
    try history.save(copy);
    var remote = copy;
    remote.name = "shared.txt";
    remote.modified_s = 100;
    remote.modified_by = peer_short;
    remote.version = .{ .counters = &.{.{ .id = peer_short, .value = 2 }} };

    const remote_rows = [_]FileInfo{remote};
    const rows = try reconcileWithoutPeer(
        allocator,
        share.dir,
        state.dir,
        &history,
        &remote_rows,
    );
    try testing.expectEqual(@as(usize, 2), rows.len);
    try expectTestContents(share.dir, "shared.txt", "local");
    try expectTestContents(share.dir, conflict_name, "remote");
    const original = find(rows, "shared.txt") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?u64, 2), testCounter(original.*, local_short));
    try testing.expectEqual(@as(?u64, 2), testCounter(original.*, peer_short));
}

test "simulation bounds combined tombstones and final live bytes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var rows: std.ArrayList(FileInfo) = .empty;
    for (0..max_files) |index| {
        try rows.append(allocator, .{
            .name = try allocator.print("gone-{d}", .{index}),
            .deleted = true,
        });
    }
    try upsertSimulation(&rows, allocator, rows.items[0]);
    try testing.expectError(error.TooManyFiles, upsertSimulation(&rows, allocator, .{
        .name = "one-too-many",
        .deleted = true,
    }));
    try testing.expectError(error.TreeTooLarge, validateLiveBudget(&.{
        .{ .name = "large", .size = max_tree_bytes },
        .{ .name = "small", .size = 1 },
    }));
}
