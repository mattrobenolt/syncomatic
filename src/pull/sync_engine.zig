//! Durable two-way reconciliation for one bounded sandbox round.
//!
//! A pending row is the write-ahead intent for every share mutation. Recovery
//! runs before the scan so a completed rename is committed with its original
//! version instead of being mistaken for a new local edit. Conflict copies are
//! published without replacement and committed before the original changes.

const std = @import("std");
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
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
const BlockInfo = bep.messages.BlockInfo;
const Counter = bep.messages.Counter;
const Vector = bep.messages.Vector;
const testingx = @import("testingx");

const blocks = @import("blocks.zig");
const history_mod = @import("history.zig");
const ignore = @import("ignore.zig");
const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const mirror = @import("mirror.zig");
const paths = @import("paths.zig");
const publication = @import("publication.zig");
const scan = @import("scan.zig");
const tree_plan = @import("tree_plan.zig");
const vectors = @import("vectors.zig");

const max_tree_bytes = 32 * 1024 * 1024;
const NameIndex = std.StringHashMap(usize);
const max_name_len = 255;
const max_conflict_timestamp = 253402300799;
const pause_attempts = 600;
const pause_interval_ms = 50;

pub const Baseline = struct {
    sequence: i64,
    local_bytes: u64,
    remote_bytes: u64,
};

pub const Overwrite = struct {
    file: FileInfo,
    previous_remote_size: u64,
    baseline: Baseline,
};

const Publication = enum { create, replace };
const Sentinel = enum { absent, present };
const Reload = enum { skip, perform };
const LoadMode = enum { normal, scoped };
const ApplyMode = enum { skip, perform };
const Recovery = struct {
    saved: []FileInfo,
    reload: Reload,
};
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
    channel: ?*blocks.Channel,
    rules: ignore.Rules,
    ignored_count: u32,
    had_invalid: bool,
    local_short: u64,
    now: u64,
    last_sequence: i64,
    rows: std.ArrayList(FileInfo),
    rows_index: NameIndex,
    local_changes: std.ArrayList(FileInfo),
    remote: []FileInfo,
    remote_index: NameIndex,
    actions: []vectors.Action,
    apply_order: []const usize,
    conflict_selections: []?ConflictSelection,

    fn init(
        self: *Engine,
        arena: Allocator,
        io: Io,
        share: Io.Dir,
        state: Io.Dir,
        history: *history_mod.History,
        channel: ?*blocks.Channel,
        local_id: [32]u8,
        remote: []FileInfo,
    ) !void {
        try requireMarker(io, share);
        const rules: ignore.Rules = try .load(arena, io, share);
        self.* = .{
            .arena = arena,
            .io = io,
            .share = share,
            .state = state,
            .history = history,
            .channel = channel,
            .rules = rules,
            .ignored_count = 0,
            .had_invalid = false,
            .local_short = mem.readInt(u64, local_id[0..8], .big),
            .now = 0,
            .last_sequence = 0,
            .rows = .empty,
            .rows_index = .init(arena),
            .local_changes = .empty,
            .remote = remote,
            .remote_index = .init(arena),
            .actions = &.{},
            .apply_order = &.{},
            .conflict_selections = &.{},
        };
    }

    fn deinit(self: *Engine) void {
        self.rows_index.deinit();
        self.remote_index.deinit();
        self.* = undefined;
    }

    fn recoverAndLoad(self: *Engine) !void {
        const recovery = try self.recover();
        // Recovery already decoded and validated local rows. Reload only when
        // it committed a pending intent into the local slot.
        const saved = switch (recovery.reload) {
            .skip => recovery.saved,
            .perform => try self.history.load(),
        };
        try self.loadSaved(saved, .normal);
    }

    fn observe(self: *Engine, observed: ?[]const FileInfo) !void {
        self.now = try unixSeconds(self.io);
        try self.scanLocal(observed);
    }

    fn recover(self: *Engine) !Recovery {
        const saved = try self.history.load();
        if (saved.len > max_files) return error.TooManyFiles;
        for (saved) |file| try validateSaved(file);

        const incoming = try sentinelStatus(self.io, self.state, "incoming");
        const removed = try sentinelStatus(self.io, self.state, "removed");
        if (incoming == .present and removed == .present) return error.InvalidSentinel;
        var reload: Reload = .skip;
        if (try self.history.pending()) |pending| {
            try validateSaved(pending);
            if (pending.deleted) {
                if (removed == .present) {
                    try self.history.save(pending);
                    reload = .perform;
                } else {
                    try self.history.cancel(pending.name);
                }
            } else {
                if (incoming == .present) {
                    try self.history.cancel(pending.name);
                } else {
                    // Rename evidence commits the prepared baseline. The scan,
                    // not a replayed chmod, owns any offline directory edit.
                    try self.history.save(pending);
                    reload = .perform;
                }
            }
        }
        try publication.clear(self.io, self.state, "incoming");
        try publication.clear(self.io, self.state, "removed");
        return .{ .saved = saved, .reload = reload };
    }

    fn loadSaved(self: *Engine, saved: []FileInfo, mode: LoadMode) !void {
        if (saved.len > max_files) return error.TooManyFiles;
        // ArrayList growth must use the allocator that owns the decoded slice.
        const owned = if (self.arena.ptr == self.history.arena.ptr and
            self.arena.vtable == self.history.arena.vtable)
            saved
        else
            try self.arena.dupe(FileInfo, saved);
        try self.load(owned, mode);
    }

    fn load(self: *Engine, saved: []FileInfo, mode: LoadMode) !void {
        if (saved.len > max_files) return error.TooManyFiles;
        var saved_index: NameIndex = .init(self.arena);
        defer saved_index.deinit();
        try saved_index.ensureTotalCapacity(@intCast(saved.len));
        try self.rows_index.ensureTotalCapacity(@intCast(saved.len));
        self.rows = .fromOwnedSlice(saved);
        // clearRetainingCapacity writes undefined over the decoded input in 0.17.
        self.rows.items.len = 0;
        for (saved, 0..) |file, saved_position| {
            try validateSaved(file);
            if (file.invalid) self.had_invalid = true;
            const saved_entry = try saved_index.getOrPut(file.name);
            if (saved_entry.found_existing) return error.DuplicateLocalName;
            saved_entry.value_ptr.* = saved_position;
            if (file.sequence > self.last_sequence) self.last_sequence = file.sequence;
            if (self.rules.matches(file.name)) {
                if (mode == .scoped) {
                    if (!file.invalid) return error.FullScanRequired;
                } else if (!file.invalid) {
                    var ignored = file;
                    ignored.invalid = true;
                    // A later failed round must not erase the evidence that an
                    // offline absence or edit happened while this row was ignored.
                    try self.history.save(ignored);
                }
                self.ignored_count += 1;
                continue;
            }
            if (mode == .scoped and file.invalid) return error.FullScanRequired;
            const active = if (file.deleted) clearedTombstone(file) else file;
            const row_position = self.rows.items.len;
            // Compaction never overwrites an unread decoded row.
            assert(row_position <= saved_position);
            self.rows.appendAssumeCapacity(active);
            try self.rows_index.put(active.name, row_position);
        }
    }

    fn validateRemote(self: *Engine) !void {
        if (self.remote.len > max_files) return error.TooManyFiles;
        try self.remote_index.ensureTotalCapacity(@intCast(self.remote.len));
        var active_count: usize = 0;
        for (self.remote, 0..) |input, remote_position| {
            if (input.deleted) {
                var residual = input;
                residual.permissions &= 0o777;
                try scan.validate(residual);
            }
            const file = canonicalRemote(input);
            try scan.validate(file);
            try vectors.validate(file.version orelse Vector{});
            if (self.rules.matches(file.name)) continue;
            const remote_entry = try self.remote_index.getOrPut(file.name);
            if (remote_entry.found_existing) return error.DuplicateRemoteName;
            remote_entry.value_ptr.* = active_count;
            assert(active_count <= remote_position);
            self.remote[active_count] = file;
            active_count += 1;
        }
        self.remote = self.remote[0..active_count];
    }

    fn scanLocal(self: *Engine, provided: ?[]const FileInfo) !void {
        const observed = if (provided) |complete|
            complete
        else
            try scan.snapshotFiltered(self.arena, self.io, self.share, &self.rules);
        if (observed.len > max_files) return error.TooManyFiles;
        try tree_plan.validateAliases(self.arena, self.rows.items, observed, self.remote);
        // A complete, valid live topology must precede every derived absence.
        _ = try tree_plan.order(self.arena, &.{}, &.{}, observed);
        var observed_index = try indexRows(self.arena, observed, observed.len);
        defer observed_index.deinit();
        var matched: usize = 0;
        for (self.rows.items) |*old| {
            const position = observed_index.get(old.name);
            if (position != null) matched += 1;
            const current = if (position) |found| observed[found] else null;
            const changed = try self.localChange(old.*, current);
            if (changed) |file| {
                try self.local_changes.append(self.arena, file);
                old.* = file;
            }
        }
        const fresh = observed.len - matched;
        if (self.rows.items.len == 0) {
            try self.local_changes.ensureTotalCapacityPrecise(self.arena, observed.len);
        }
        if (fresh > 0) {
            const limit: usize = max_files - self.ignored_count;
            const target = @min(self.rows.items.len + fresh, limit);
            try self.rows.ensureTotalCapacityPrecise(self.arena, target);
            try self.rows_index.ensureTotalCapacity(@intCast(target));
        }
        for (observed) |file| {
            try scan.validate(file);
            if (self.rows_index.contains(file.name)) continue;
            if (self.rows.items.len + self.ignored_count >= max_files) {
                return error.TooManyFiles;
            }
            var added = file;
            added.version = try vectors.advance(self.arena, .{}, self.local_short, self.now);
            added.modified_by = self.local_short;
            added.sequence = try self.nextSequence();
            added.local_flags = 0;
            added.version_hash = "";
            try self.local_changes.append(self.arena, added);
            const row_position = self.rows.items.len;
            try self.rows.append(self.arena, added);
            try self.rows_index.put(added.name, row_position);
        }
    }

    fn localChange(self: *Engine, stored: FileInfo, observed: ?FileInfo) !?FileInfo {
        const reactivated = stored.invalid;
        var old = stored;
        old.invalid = false;
        if (observed) |file| {
            if (scan.same(old, file)) {
                return if (reactivated) old else null;
            }
            const base = if (reactivated)
                dropOthers(old.version orelse Vector{}, self.local_short)
            else
                old.version orelse Vector{};
            var changed = file;
            changed.version = try vectors.advance(self.arena, base, self.local_short, self.now);
            changed.modified_by = self.local_short;
            changed.sequence = try self.nextSequence();
            changed.local_flags = 0;
            changed.version_hash = "";
            return changed;
        }
        if (old.deleted and !reactivated) return null;
        var deleted = clearedTombstone(old);
        deleted.modified_s = @intCast(self.now);
        deleted.modified_by = self.local_short;
        // An ignored absence is unknown, not a new local deletion. An empty
        // vector lets any surviving remote live row win and restore the entry.
        deleted.version = if (reactivated)
            Vector{}
        else
            try vectors.advance(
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
            const local = self.localNamed(remote.name);
            if (local) |file| {
                action.* = try vectors.decide(file.*, remote);
            } else {
                // An unseen tombstone is causal history for a later local create.
                action.* = .take;
            }
        }
    }

    fn preflight(self: *Engine) !void {
        var additions: usize = 0;
        for (self.remote, self.actions) |remote, action| {
            if (!self.rows_index.contains(remote.name)) additions += 1;
            switch (action) {
                .conflict_local, .conflict_remote => additions += 1,
                else => {},
            }
        }
        const simulated_capacity = @min(
            self.rows.items.len + additions,
            @as(usize, max_files),
        );
        var simulated: std.ArrayList(FileInfo) = .empty;
        try simulated.ensureTotalCapacityPrecise(self.arena, simulated_capacity);
        simulated.appendSliceAssumeCapacity(self.rows.items);
        var simulated_index = try indexRows(
            self.arena,
            simulated.items,
            simulated_capacity,
        );
        defer simulated_index.deinit();
        self.conflict_selections = try self.arena.alloc(?ConflictSelection, self.remote.len);
        @memset(self.conflict_selections, null);
        for (self.remote, self.actions, 0..) |remote, action, index| {
            switch (action) {
                .keep, .merge_local => {},
                .take, .merge_remote => try upsertSimulation(
                    self.arena,
                    &simulated,
                    &simulated_index,
                    remote,
                ),
                .conflict_local => try self.simulateConflict(
                    index,
                    &simulated,
                    &simulated_index,
                    remote,
                    remote,
                ),
                .conflict_remote => {
                    const local_position = simulated_index.get(remote.name) orelse unreachable;
                    const local = simulated.items[local_position];
                    try self.simulateConflict(
                        index,
                        &simulated,
                        &simulated_index,
                        remote,
                        local,
                    );
                    try upsertSimulation(self.arena, &simulated, &simulated_index, remote);
                },
            }
        }
        if (simulated.items.len + self.ignored_count > max_files) return error.TooManyFiles;
        try validateLiveBudget(simulated.items);
        self.apply_order = try tree_plan.order(
            self.arena,
            self.rows.items,
            self.remote,
            simulated.items,
        );
        try publication.preflightRemove(self.io, self.share, self.rows.items, simulated.items);
        try self.rows.ensureTotalCapacityPrecise(self.arena, simulated.items.len);
        try self.rows_index.ensureTotalCapacity(@intCast(simulated.items.len));
    }

    fn simulateConflict(
        self: *Engine,
        index: usize,
        simulated: *std.ArrayList(FileInfo),
        simulated_index: *NameIndex,
        remote: FileInfo,
        loser: FileInfo,
    ) !void {
        const selection = try self.selectConflict(simulated.items, remote.name, loser);
        self.conflict_selections[index] = selection;
        if (selection.disposition == .bind) return;
        var copy = loser;
        copy.name = selection.name;
        try upsertSimulation(self.arena, simulated, simulated_index, copy);
    }

    fn preflightPlan(self: *Engine) !ApplyMode {
        assert(self.actions.len == self.remote.len);
        for (self.actions) |action| {
            if (action != .keep) {
                try self.preflight();
                return .perform;
            }
        }
        // Keep-only rows are the final rows, so no live directory becomes a
        // tombstone and publication.preflightRemove has no removal to check.
        try self.preflightScoped();
        return .skip;
    }

    fn preflightLocal(self: *Engine) !void {
        if (self.rows.items.len + self.ignored_count > max_files) return error.TooManyFiles;
        try validateLiveBudget(self.rows.items);
        _ = try tree_plan.order(self.arena, self.rows.items, &.{}, self.rows.items);
    }

    fn requireScopedKeep(self: *Engine) !void {
        for (self.remote) |remote| {
            const local = self.localNamed(remote.name) orelse return error.FullScanRequired;
            const action = vectors.decide(local.*, remote) catch return error.FullScanRequired;
            if (action != .keep) return error.FullScanRequired;
        }
    }

    fn preflightScoped(self: *Engine) !void {
        if (self.rows.items.len + self.ignored_count > max_files) return error.TooManyFiles;
        try validateLiveBudget(self.rows.items);
        _ = try tree_plan.order(self.arena, self.rows.items, self.remote, self.rows.items);
    }

    fn persistLocalChanges(self: *Engine) !void {
        // Reactivated ignored rows can retain an older stored sequence, so order
        // the complete batch before the strictly increasing history contract.
        mem.sort(FileInfo, self.local_changes.items, {}, sequenceBefore);
        try self.history.saveLocalScan(self.local_changes.items);
    }

    fn apply(self: *Engine) !void {
        for (self.apply_order) |index| {
            const remote = self.remote[index];
            switch (self.actions[index]) {
                .keep => {},
                .take => try self.applyRemote(remote, remote.version orelse Vector{}),
                .merge_local => try self.mergeLocal(remote),
                .merge_remote => try self.mergeRemote(remote),
                .conflict_local => try self.conflictLocal(
                    remote,
                    self.conflict_selections[index].?,
                ),
                .conflict_remote => try self.conflictRemote(
                    remote,
                    self.conflict_selections[index].?,
                ),
            }
        }
    }

    fn mergeLocal(self: *Engine, remote: FileInfo) !void {
        const local = self.localNamed(remote.name) orelse unreachable;
        const merged = try self.mergedVersion(local.*, remote);
        var final = local.*;
        final.version = merged;
        final.sequence = try self.nextSequence();
        try self.saveMetadata(final);
    }

    fn mergeRemote(self: *Engine, remote: FileInfo) !void {
        const local = self.localNamed(remote.name) orelse unreachable;
        const merged = try self.mergedVersion(local.*, remote);
        try self.applyRemote(remote, merged);
    }

    fn conflictLocal(self: *Engine, remote: FileInfo, selection: ConflictSelection) !void {
        const local = self.localNamed(remote.name) orelse unreachable;
        try self.preserveConflict(local.*, remote, .conflict_local, selection);
        const current = self.localNamed(remote.name) orelse unreachable;
        const merged = try self.mergedVersion(current.*, remote);
        var final = current.*;
        final.version = merged;
        final.sequence = try self.nextSequence();
        try self.saveMetadata(final);
    }

    fn conflictRemote(self: *Engine, remote: FileInfo, selection: ConflictSelection) !void {
        const local = (self.localNamed(remote.name) orelse unreachable).*;
        try self.preserveConflict(local, remote, .conflict_remote, selection);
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
        const local = self.localNamed(remote.name);
        var final = canonicalRemote(remote);
        final.version = version;
        final.sequence = try self.nextSequence();
        final.local_flags = 0;
        final.version_hash = "";
        try scan.validate(final);
        try vectors.validate(version);

        if (final.deleted) {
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
            if (!file.deleted and scan.same(file.*, final)) {
                try self.saveMetadata(final);
                return;
            }
            if (!file.deleted and
                file.type == .FILE_INFO_TYPE_DIRECTORY and
                final.type == .FILE_INFO_TYPE_DIRECTORY)
            {
                try self.applyDirectoryMode(final);
                return;
            }
        }
        const source: ?FileInfo = if (local != null and !local.?.deleted)
            local.?.*
        else
            null;
        const operation: Publication = if (source == null) .create else .replace;
        try self.stageAndPublish(remote, final, source, remote.name, operation);
    }

    fn applyDirectoryMode(self: *Engine, final: FileInfo) !void {
        try self.validateWritable(final.name);
        try self.history.prepare(final);
        try publication.changeDirMode(self.io, self.share, final);
        try self.pauseIfRequested();
        try self.history.save(final);
        try self.replaceRow(final);
    }

    fn deleteLocal(self: *Engine, final: FileInfo) !void {
        try self.validateWritable(final.name);
        try publication.clear(self.io, self.state, "removed");
        try self.history.prepare(final);
        try publication.remove(self.io, self.share, self.state, final.name);
        try self.pauseIfRequested();
        try self.history.save(final);
        try self.replaceRow(final);
        try publication.clear(self.io, self.state, "removed");
    }

    fn stageAndPublish(
        self: *Engine,
        target: FileInfo,
        final: FileInfo,
        source: ?FileInfo,
        output_name: []const u8,
        operation: Publication,
    ) !void {
        try self.validateWritable(output_name);
        try publication.clear(self.io, self.state, "incoming");
        switch (final.type) {
            .FILE_INFO_TYPE_FILE => try (self.channel orelse unreachable).stage(
                self.arena,
                self.io,
                self.share,
                self.state,
                source,
                target,
            ),
            .FILE_INFO_TYPE_DIRECTORY, .FILE_INFO_TYPE_SYMLINK => {
                try publication.stageSpecial(self.io, self.state, final);
            },
            else => return error.UnsupportedFile,
        }
        try publication.setStagedMode(self.io, self.state, final);
        // The synced sentinel distinguishes an unpublished stage from a rename.
        try syncDirectory(self.io, self.state);
        try self.history.prepare(final);
        try self.publish(output_name, operation);
        try self.pauseIfRequested();
        try self.history.save(final);
        try self.replaceRow(final);
    }

    fn publish(self: *Engine, name: []const u8, operation: Publication) !void {
        try publication.install(
            self.io,
            self.share,
            self.state,
            name,
            operation == .replace,
        );
    }

    fn validateWritable(self: *Engine, name: []const u8) !void {
        try scan.validateName(name);
        if (self.rules.matches(name)) return error.IgnoredPath;
    }

    fn preserveConflict(
        self: *Engine,
        local: FileInfo,
        remote: FileInfo,
        action: vectors.Action,
        selection: ConflictSelection,
    ) !void {
        if (selection.disposition == .bind) return;
        const loser = if (action == .conflict_local) remote else local;
        const existing = self.localNamed(selection.name);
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
            if (self.rules.matches(name)) return error.IgnoredPath;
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
            if (existing == null and rows.len + self.ignored_count >= max_files) {
                return error.TooManyFiles;
            }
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

    fn localNamed(self: *Engine, name: []const u8) ?*FileInfo {
        const position = self.rows_index.get(name) orelse return null;
        return &self.rows.items[position];
    }

    fn remoteNamed(self: *Engine, name: []const u8) ?FileInfo {
        const position = self.remote_index.get(name) orelse return null;
        return self.remote[position];
    }

    fn saveMetadata(self: *Engine, final: FileInfo) !void {
        try scan.validate(final);
        try vectors.validate(final.version orelse Vector{});
        try self.history.save(final);
        try self.replaceRow(final);
    }

    fn replaceRow(self: *Engine, final: FileInfo) !void {
        if (self.rows_index.get(final.name)) |position| {
            self.rows.items[position] = final;
            return;
        }
        if (self.rows.items.len + self.ignored_count >= max_files) {
            return error.TooManyFiles;
        }
        const row_position = self.rows.items.len;
        try self.rows.append(self.arena, final);
        try self.rows_index.put(final.name, row_position);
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

/// Persist one complete local observation without reading or applying a peer mirror.
/// The caller holds edit.lock throughout recovery, scanning, and publication.
pub fn recordLocal(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    local_id: [32]u8,
) !void {
    var engine: Engine = undefined;
    try engine.init(arena, io, share, state, history, null, local_id, &.{});
    defer engine.deinit();
    try engine.recoverAndLoad();
    try engine.observe(null);
    try engine.preflightLocal();
    try engine.persistLocalChanges();
}

/// Reconcile local observations and one complete remote index into final rows.
/// The borrowed remote view is copied exactly before in-place canonicalization.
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
    if (remote.len > max_files) return error.TooManyFiles;
    const owned_remote = try arena.dupe(FileInfo, remote);
    return reconcileObserved(
        arena,
        io,
        share,
        state,
        history,
        channel,
        local_id,
        owned_remote,
        null,
    );
}

/// Reconcile using an observation captured under the caller's edit lock.
///
/// The caller must own edit.lock and have completed a previous successful pass
/// without a pending intent. A non-null `observed` is a complete `scan.snapshot`
/// view; a pending intent rejects it before recovery. A null observation falls
/// back to `scan.snapshotFiltered`. The exclusively owned `remote` slice is
/// canonicalized and compacted in place.
pub fn reconcileObserved(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    channel: *blocks.Channel,
    local_id: [32]u8,
    remote: []FileInfo,
    observed: ?[]const FileInfo,
) ![]FileInfo {
    var baseline: ?Baseline = null;
    return reconcileObservedTracked(
        arena,
        io,
        share,
        state,
        history,
        channel,
        local_id,
        remote,
        observed,
        &baseline,
    );
}

/// Reconcile and certify a later one-file overwrite only for a keep-only,
/// unignored, fully validated result. The certificate owns no borrowed storage.
pub fn reconcileObservedTracked(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    channel: *blocks.Channel,
    local_id: [32]u8,
    remote: []FileInfo,
    observed: ?[]const FileInfo,
    out: *?Baseline,
) ![]FileInfo {
    out.* = null;
    if (observed != null) {
        if (try history.pending() != null) return error.PendingIntent;
    }
    var engine: Engine = undefined;
    try engine.init(arena, io, share, state, history, channel, local_id, remote);
    defer engine.deinit();
    try engine.recoverAndLoad();
    try engine.validateRemote();
    try engine.observe(observed);
    try engine.plan();
    const apply_mode = try engine.preflightPlan();
    try engine.persistLocalChanges();
    if (apply_mode == .perform) try engine.apply();
    const baseline = certifiedBaseline(&engine, apply_mode == .skip);
    const rows = try engine.finish();
    out.* = baseline;
    return rows;
}

/// Persist one scoped local observation when every remote action stays `keep`.
///
/// The caller holds edit.lock and a retained, backing-checked History after a successful pass.
/// Pending recovery, ignored transitions, remote applies, and share mutations
/// require the full path, so encountering one returns `error.FullScanRequired`
/// before any durable change. The exclusively owned `remote` slice is
/// canonicalized and compacted in place.
pub fn reconcileScoped(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    channel: *blocks.Channel,
    local_id: [32]u8,
    remote: []FileInfo,
    prefixes: []const []const u8,
) ![]FileInfo {
    var baseline: ?Baseline = null;
    return reconcileScopedTracked(
        arena,
        io,
        share,
        state,
        history,
        channel,
        local_id,
        remote,
        prefixes,
        &baseline,
    );
}

/// Persist a scoped keep-only pass and return a certificate when its complete
/// saved and remote views satisfy the one-file overwrite preconditions.
pub fn reconcileScopedTracked(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    channel: *blocks.Channel,
    local_id: [32]u8,
    remote: []FileInfo,
    prefixes: []const []const u8,
    out: *?Baseline,
) ![]FileInfo {
    out.* = null;
    if (try history.pending() != null) return error.FullScanRequired;
    try requireNoRecovery(io, state);
    var engine: Engine = undefined;
    try engine.init(arena, io, share, state, history, channel, local_id, remote);
    defer engine.deinit();
    const saved = try history.load();
    try engine.loadSaved(saved, .scoped);
    try engine.validateRemote();
    try engine.requireScopedKeep();
    const observed = try scan.refresh(
        arena,
        io,
        share,
        &engine.rules,
        engine.rows.items,
        prefixes,
    );
    try engine.observe(observed);
    try engine.requireScopedKeep();
    try engine.preflightScoped();
    try engine.persistLocalChanges();
    const baseline = certifiedBaseline(&engine, true);
    const rows = try engine.finish();
    out.* = baseline;
    return rows;
}

/// Prepare one changed regular file without loading or scanning the whole tree.
///
/// A null result requests the ordinary scoped path. Pending recovery retains its
/// usual `error.FullScanRequired` behavior; corruption and I/O errors propagate.
/// The session's checked baseline and backing stamp prove that no other pending
/// intent exists; a slot-2 point read rejects one for this name without a scan.
/// The returned row and its nested storage belong to `arena`; no state is written.
pub fn prepareOverwrite(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    local_id: [32]u8,
    baseline: Baseline,
    name: []const u8,
) !?Overwrite {
    try scan.validateName(name);
    if (try history.lookup(2, name) != null) return error.FullScanRequired;
    try requireNoRecovery(io, state);
    var engine: Engine = undefined;
    try engine.init(arena, io, share, state, history, null, local_id, &.{});
    defer engine.deinit();
    if (engine.rules.patterns.len != 0) return null;

    const local = (try history.lookup(0, name)) orelse return null;
    if (!activeRegular(local)) return null;
    try validateSaved(local);
    const remote_input = (try history.lookup(1, name)) orelse return null;
    if (!activeRegular(remote_input)) return null;
    const remote = canonicalRemote(remote_input);
    try scan.validate(remote);
    try vectors.validate(remote.version.?);
    if (local.sequence > baseline.sequence or
        baseline.local_bytes > max_tree_bytes or
        baseline.remote_bytes > max_tree_bytes) return null;

    const previous_local_size: u64 = @intCast(local.size);
    const previous_remote_size: u64 = @intCast(remote.size);
    if (baseline.local_bytes < previous_local_size or
        baseline.remote_bytes < previous_remote_size) return null;
    const before = vectors.decide(local, remote) catch return null;
    if (before != .keep) return null;

    const maybe_observed = scan.observeScopedFile(arena, io, share, name) catch |err| switch (err) {
        error.FullScanRequired => return null,
        else => return err,
    };
    const observed = maybe_observed orelse return null;
    if (observed.deleted or observed.invalid or observed.type != .FILE_INFO_TYPE_FILE) return null;

    engine.last_sequence = baseline.sequence;
    engine.now = try unixSeconds(io);
    const file = (try engine.localChange(local, observed)) orelse return null;
    try validateSaved(file);
    const after = vectors.decide(file, remote) catch return null;
    if (after != .keep) return null;

    const new_size: u64 = @intCast(file.size);
    const other_local_bytes = baseline.local_bytes - previous_local_size;
    if (new_size > max_tree_bytes - other_local_bytes) return error.TreeTooLarge;
    return .{
        .file = file,
        .previous_remote_size = previous_remote_size,
        .baseline = .{
            .sequence = file.sequence,
            .local_bytes = other_local_bytes + new_size,
            .remote_bytes = baseline.remote_bytes,
        },
    };
}

/// Certify the echoed remote row after its durable one-row update. The caller
/// checks recovery, generation, and backing state around this point-read check.
pub fn confirmEcho(
    history: *history_mod.History,
    name: []const u8,
    previous_remote_size: u64,
    baseline: Baseline,
) !?Baseline {
    try scan.validateName(name);
    const local = (try history.lookup(0, name)) orelse return null;
    if (!activeRegular(local)) return null;
    try validateSaved(local);
    const remote_input = (try history.lookup(1, name)) orelse return null;
    if (!activeRegular(remote_input)) return null;
    const remote = canonicalRemote(remote_input);
    try scan.validate(remote);
    try vectors.validate(remote.version.?);
    if (local.sequence != baseline.sequence or
        vectors.compare(local.version.?, remote.version.?) != .equal) return null;
    const action = vectors.decide(local, remote) catch return null;
    if (action != .keep) return null;

    const local_size: u64 = @intCast(local.size);
    const remote_size: u64 = @intCast(remote.size);
    if (baseline.local_bytes > max_tree_bytes or
        baseline.local_bytes < local_size or
        baseline.remote_bytes > max_tree_bytes or
        baseline.remote_bytes < previous_remote_size) return null;
    const other_remote_bytes = baseline.remote_bytes - previous_remote_size;
    if (remote_size > max_tree_bytes - other_remote_bytes) return null;
    return .{
        .sequence = baseline.sequence,
        .local_bytes = baseline.local_bytes,
        .remote_bytes = other_remote_bytes + remote_size,
    };
}

fn activeRegular(file: FileInfo) bool {
    return !file.deleted and
        !file.invalid and
        file.type == .FILE_INFO_TYPE_FILE and
        file.version != null;
}

/// Require no pending recovery evidence before reconciliation or echo acceptance.
pub fn requireNoRecovery(io: Io, state: Io.Dir) !void {
    if (try sentinelStatus(io, state, "incoming") != .absent) return error.FullScanRequired;
    if (try sentinelStatus(io, state, "removed") != .absent) return error.FullScanRequired;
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
    var stored = file;
    // Invalid is a private ignored marker in history, never a wire decision.
    stored.invalid = false;
    try scan.validate(stored);
    try vectors.validate(file.version orelse Vector{});
}

fn dropOthers(version: Vector, id: u64) Vector {
    for (version.counters, 0..) |counter, index| {
        if (counter.id == id) return .{ .counters = version.counters[index..][0..1] };
    }
    return .{};
}

fn canonicalRemote(input: FileInfo) FileInfo {
    var file = input;
    file.permissions &= 0o777;
    if (file.deleted) return clearedTombstone(file);
    if (file.type == .FILE_INFO_TYPE_SYMLINK) {
        file.no_permissions = true;
        file.permissions = 0;
        file.modified_s = 0;
        file.modified_ns = 0;
    }
    return file;
}

fn clearedTombstone(input: FileInfo) FileInfo {
    var file = input;
    file.deleted = true;
    file.size = 0;
    file.permissions = 0;
    file.modified_ns = 0;
    file.block_size = 0;
    file.blocks = &.{};
    file.blocks_hash = "";
    file.previous_blocks_hash = "";
    file.symlink_target = "";
    file.encrypted = "";
    file.encryption_trailer_size = 0;
    file.local_flags = 0;
    file.version_hash = "";
    return file;
}

fn find(rows: []FileInfo, name: []const u8) ?*FileInfo {
    for (rows) |*file| {
        if (mem.eql(u8, file.name, name)) return file;
    }
    return null;
}

fn indexRows(arena: Allocator, rows: []const FileInfo, capacity: usize) !NameIndex {
    var index: NameIndex = .init(arena);
    errdefer index.deinit();
    try index.ensureTotalCapacity(@intCast(@max(rows.len, capacity)));
    for (rows, 0..) |file, position| {
        const entry = try index.getOrPut(file.name);
        if (entry.found_existing) return error.DuplicateName;
        entry.value_ptr.* = position;
    }
    return index;
}

fn hasCaseAlias(rows: []const FileInfo, name: []const u8) bool {
    for (rows) |file| {
        if (mem.eql(u8, file.name, name)) continue;
        if (paths.eqlFold(file.name, name)) return true;
    }
    return false;
}

fn upsertSimulation(
    arena: Allocator,
    rows: *std.ArrayList(FileInfo),
    index: *NameIndex,
    final: FileInfo,
) !void {
    if (index.get(final.name)) |position| {
        rows.items[position] = final;
        return;
    }
    if (rows.items.len >= max_files) return error.TooManyFiles;
    const row_position = rows.items.len;
    try rows.append(arena, final);
    try index.put(final.name, row_position);
}

fn certifiedBaseline(engine: *const Engine, all_keep: bool) ?Baseline {
    if (!all_keep or
        engine.rules.patterns.len != 0 or
        engine.ignored_count != 0 or
        engine.had_invalid) return null;
    const local_bytes = liveRegularBytes(engine.rows.items) catch return null;
    const remote_bytes = liveRegularBytes(engine.remote) catch return null;
    return .{
        .sequence = engine.last_sequence,
        .local_bytes = local_bytes,
        .remote_bytes = remote_bytes,
    };
}

fn liveRegularBytes(rows: []const FileInfo) !u64 {
    var live_bytes: u64 = 0;
    for (rows) |file| {
        if (file.deleted or file.type != .FILE_INFO_TYPE_FILE) continue;
        const size: u64 = @intCast(file.size);
        if (size > max_tree_bytes - live_bytes) return error.TreeTooLarge;
        live_bytes += size;
    }
    return live_bytes;
}

fn validateLiveBudget(rows: []const FileInfo) !void {
    _ = try liveRegularBytes(rows);
}

fn findConst(rows: []const FileInfo, name: []const u8) ?FileInfo {
    for (rows) |file| {
        if (mem.eql(u8, file.name, name)) return file;
    }
    return null;
}

fn sentinelStatus(io: Io, state: Io.Dir, name: []const u8) !Sentinel {
    _ = state.statFile(io, name, .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return .absent,
        else => return err,
    };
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
    const parent = path.dirname(original);
    const leaf = path.basename(original);
    const extension = path.extension(leaf);
    const stem = leaf[0 .. leaf.len - extension.len];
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
    if (fixed.len + extension.len > max_name_len) return error.NameTooLong;
    const stem_len = utf8PrefixLen(stem, max_name_len - fixed.len - extension.len);
    const conflict_leaf = try arena.print("{s}{s}{s}", .{
        stem[0..stem_len],
        fixed,
        extension,
    });
    const name = if (parent) |directory|
        try arena.print("{s}/{s}", .{ directory, conflict_leaf })
    else
        conflict_leaf;
    try scan.validateName(name);
    return name;
}

fn utf8PrefixLen(bytes: []const u8, budget: usize) usize {
    var len = @min(bytes.len, budget);
    if (len == bytes.len) return len;
    while (len > 0 and bytes[len] & 0xc0 == 0x80) len -= 1;
    return len;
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
    var arena: ArenaAllocator = .init(testing.allocator);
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
    const nested = try conflictName(arena.allocator(), "dir/report.txt", loser, 0);
    try testing.expectEqualStrings(
        "dir/report.sync-conflict-19700101-000000-000000000000002a.txt",
        nested,
    );
    try testing.expectEqual(@as(usize, 0), utf8PrefixLen("é", 1));
    try testing.expectEqual(@as(usize, 2), utf8PrefixLen("éx", 2));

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
const test_version: Vector = .{ .counters = &.{.{ .id = test_peer_short, .value = 1 }} };
const test_empty_hash = testingx.hex(
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
);
const test_empty_blocks = [_]BlockInfo{.{
    .offset = 0,
    .size = 0,
    .hash = test_empty_hash,
}};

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

/// Construct an engine for unit tests that never access files or history.
fn testEngine(arena: Allocator, remote: []FileInfo) Engine {
    return .{
        .arena = arena,
        .io = testing.io,
        .share = undefined,
        .state = undefined,
        .history = undefined,
        .channel = null,
        .rules = .empty,
        .ignored_count = 0,
        .had_invalid = false,
        .local_short = test_local_short,
        .now = 0,
        .last_sequence = 0,
        .rows = .empty,
        .rows_index = .init(arena),
        .local_changes = .empty,
        .remote = remote,
        .remote_index = .init(arena),
        .actions = &.{},
        .apply_order = &.{},
        .conflict_selections = &.{},
    };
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

fn reconcileObservedWithoutPeer(
    arena: Allocator,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    remote: []const FileInfo,
    observed: ?[]const FileInfo,
) ![]FileInfo {
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");
    if (remote.len > max_files) return error.TooManyFiles;
    const owned_remote = try arena.dupe(FileInfo, remote);
    return reconcileObserved(
        arena,
        testing.io,
        share,
        state,
        history,
        &channel,
        test_local_id,
        owned_remote,
        observed,
    );
}

fn reconcileScopedWithoutPeer(
    arena: Allocator,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
    remote: []const FileInfo,
    prefixes: []const []const u8,
) ![]FileInfo {
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");
    if (remote.len > max_files) return error.TooManyFiles;
    const owned_remote = try arena.dupe(FileInfo, remote);
    return reconcileScoped(
        arena,
        testing.io,
        share,
        state,
        history,
        &channel,
        test_local_id,
        owned_remote,
        prefixes,
    );
}

fn seedObservedTree(
    arena: Allocator,
    share: Io.Dir,
    state: Io.Dir,
) !history_mod.History {
    try share.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share, "local", "same");
    var history = try openTestHistory(arena, state, share);
    errdefer history.deinit();
    var local = (try scan.observe(arena, testing.io, share, "local")).?;
    local.sequence = 1;
    local.modified_by = test_local_short;
    local.modified_s = 42;
    local.modified_ns = 0;
    local.version = .{ .counters = &.{.{ .id = test_local_short, .value = 6 }} };
    try history.save(local);
    return history;
}

fn recordTestLocal(
    arena: Allocator,
    share: Io.Dir,
    state: Io.Dir,
    history: *history_mod.History,
) !void {
    return recordLocal(arena, testing.io, share, state, history, test_local_id);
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

fn expectTestMode(dir: Io.Dir, name: []const u8, expected: u32) !void {
    const stat = try dir.statFile(testing.io, name, .{ .follow_symlinks = false });
    const actual: u32 = @intCast(@backingInt(stat.permissions) & 0o777);
    try testing.expectEqual(expected, actual);
}

fn expectTestAbsent(dir: Io.Dir, name: []const u8) !void {
    try testing.expectError(error.FileNotFound, dir.statFile(
        testing.io,
        name,
        .{ .follow_symlinks = false },
    ));
}

fn expectSameSavedRows(expected: []const FileInfo, actual: []const FileInfo) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected) |file| {
        const match = findConst(actual, file.name) orelse return error.TestUnexpectedResult;
        try testing.expectEqualDeep(file, match);
    }
}

fn testCounter(file: FileInfo, id: u64) ?u64 {
    const version = file.version orelse return null;
    for (version.counters) |counter| {
        if (counter.id == id) return counter.value;
    }
    return null;
}

test "loadSaved copies history rows before cross-allocator growth" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var history_arena: ArenaAllocator = .init(testing.allocator);
    defer history_arena.deinit();
    var history = try openTestHistory(history_arena.allocator(), state.dir, share.dir);
    defer history.deinit();
    try history.save(.{
        .name = "old",
        .deleted = true,
        .sequence = 1,
        .version = test_version,
    });

    var engine: Engine = undefined;
    try engine.init(
        testing.allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        null,
        test_local_id,
        &.{},
    );
    defer engine.deinit();
    defer engine.rows.deinit(testing.allocator);
    const saved = try history.load();
    try engine.loadSaved(saved, .scoped);
    try engine.rows.append(testing.allocator, .{ .name = "fresh", .deleted = true });
    try testing.expectEqual(@as(usize, 2), engine.rows.items.len);
    try testing.expectEqualStrings("old", engine.rows.items[0].name);
    try testing.expectEqualStrings("fresh", engine.rows.items[1].name);
}

test "recordLocal persists offline edits and deletes without using the peer mirror" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var history = try openTestHistory(gpa, state.dir, share.dir);
    defer history.deinit();
    const stale = [_]FileInfo{.{
        .name = "peer-only",
        .sequence = 1,
        .permissions = 0o644,
        .block_size = 128 * 1024,
        .blocks = &test_empty_blocks,
        .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 1 }} },
    }};
    try mirror.replace(&history, 1, 1, &stale);

    try writeTestFile(share.dir, "a", "old");
    try recordTestLocal(gpa, share.dir, state.dir, &history);
    const first = try history.load();
    try testing.expectEqual(@as(usize, 1), first.len);
    try testing.expectEqual(@as(i64, 1), first[0].sequence);
    const first_counter = testCounter(first[0], test_local_short).?;
    try expectTestAbsent(share.dir, "peer-only");

    try writeTestFile(share.dir, "a", "new");
    try recordTestLocal(gpa, share.dir, state.dir, &history);
    const second = try history.load();
    try testing.expectEqual(@as(i64, 2), second[0].sequence);
    try testing.expect(!scan.same(first[0], second[0]));
    const second_counter = testCounter(second[0], test_local_short).?;
    try testing.expect(second_counter > first_counter);

    try share.dir.deleteFile(testing.io, "a");
    try recordTestLocal(gpa, share.dir, state.dir, &history);
    const third = try history.load();
    try testing.expectEqual(@as(usize, 1), third.len);
    try testing.expectEqual(@as(i64, 3), third[0].sequence);
    try testing.expect(third[0].deleted);
    try testing.expectEqual(@as(i64, 0), third[0].size);
    try testing.expectEqual(@as(usize, 0), third[0].blocks.len);
    try testing.expect(testCounter(third[0], test_local_short).? > second_counter);
    try expectTestAbsent(share.dir, "peer-only");

    try recordTestLocal(gpa, share.dir, state.dir, &history);
    try testing.expectEqual(@as(i64, 3), (try history.load())[0].sequence);
}

test "recordLocal scan failure preserves prior rows and permits a later scan" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "gone", "old");
    try writeTestFile(share.dir, "keep", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var history = try openTestHistory(gpa, state.dir, share.dir);
    defer history.deinit();
    try recordTestLocal(gpa, share.dir, state.dir, &history);

    try writeTestFile(share.dir, "keep", "changed");
    try share.dir.deleteFile(testing.io, "gone");
    try share.dir.symLink(testing.io, "../outside", "bad", .{ .is_directory = false });
    try testing.expectError(
        error.InvalidTarget,
        recordTestLocal(gpa, share.dir, state.dir, &history),
    );
    const failed = try history.load();
    const old_gone = findConst(failed, "gone") orelse return error.TestUnexpectedResult;
    const old_keep = findConst(failed, "keep") orelse return error.TestUnexpectedResult;
    try testing.expect(!old_gone.deleted);
    try testing.expectEqual(@as(i64, 1), old_gone.sequence);
    try testing.expectEqual(@as(i64, 2), old_keep.sequence);
    try testing.expectEqual(@as(i64, 3), old_keep.size);

    try share.dir.deleteFile(testing.io, "bad");
    try recordTestLocal(gpa, share.dir, state.dir, &history);
    const recovered = try history.load();
    const deleted = findConst(recovered, "gone") orelse return error.TestUnexpectedResult;
    const edited = findConst(recovered, "keep") orelse return error.TestUnexpectedResult;
    try testing.expect(deleted.deleted);
    try testing.expect(deleted.sequence > old_gone.sequence);
    try testing.expectEqual(@as(i64, 7), edited.size);
    try testing.expect(edited.sequence > old_keep.sequence);
}

test "recordLocal crash recovery commits a published rename without a new edit" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var history = try openTestHistory(gpa, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(gpa, share.dir, "a", 1, 6);
    try history.save(old);
    try writeTestFile(share.dir, "a", "new");
    const intended = try observeTestRow(gpa, share.dir, "a", 2, 7);
    try history.prepare(intended);

    try recordTestLocal(gpa, share.dir, state.dir, &history);
    const saved = try history.load();
    try testing.expectEqual(@as(usize, 1), saved.len);
    try testing.expectEqual(@as(i64, 2), saved[0].sequence);
    try testing.expectEqual(@as(?u64, 7), testCounter(saved[0], test_local_short));
    try testing.expect(scan.same(saved[0], intended));
    try testing.expect((try history.pending()) == null);
}

test "recordLocal resumes from a committed local scan prefix" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();

    const total_files: usize = 1025;
    const seeded_prefix: usize = 512;
    const seed_counters = [_]Counter{.{ .id = test_local_short, .value = 1 }};
    for (0..total_files) |file_index| {
        var name_buffer: [32]u8 = undefined;
        const name = try mem.print(&name_buffer, "file-{d:0>4}", .{file_index});
        try writeTestFile(share.dir, name, "x");
    }
    const observed = try scan.snapshot(gpa, testing.io, share.dir);
    try testing.expectEqual(total_files, observed.len);
    const prefix = try gpa.alloc(FileInfo, seeded_prefix);
    for (observed[0..seeded_prefix], prefix, 0..) |file, *seeded, file_index| {
        seeded.* = file;
        seeded.sequence = @intCast(file_index + 1);
        seeded.modified_by = test_local_short;
        seeded.version = .{ .counters = &seed_counters };
    }

    {
        var history = try openTestHistory(gpa, state.dir, share.dir);
        defer history.deinit();
        try history.saveLocalScan(prefix);
    }

    var committed_objects: usize = 0;
    {
        var history = try openTestHistory(gpa, state.dir, share.dir);
        defer history.deinit();
        try recordTestLocal(gpa, share.dir, state.dir, &history);
        const rows = try history.load();
        try testing.expectEqual(total_files, rows.len);
        for (rows, 0..) |row, file_index| {
            var name_buffer: [32]u8 = undefined;
            const name = try mem.print(&name_buffer, "file-{d:0>4}", .{file_index});
            try testing.expectEqualStrings(name, row.name);
            try testing.expectEqual(@as(i64, @intCast(file_index + 1)), row.sequence);
            if (file_index < seeded_prefix) {
                try testing.expectEqual(@as(?u64, 1), testCounter(row, test_local_short));
            }
        }
        committed_objects = history.pack.count();
    }

    {
        var history = try openTestHistory(gpa, state.dir, share.dir);
        defer history.deinit();
        try recordTestLocal(gpa, share.dir, state.dir, &history);
        try testing.expectEqual(committed_objects, history.pack.count());
        const rows = try history.load();
        try testing.expectEqual(total_files, rows.len);
        for (rows, 0..) |row, file_index| {
            try testing.expectEqual(@as(i64, @intCast(file_index + 1)), row.sequence);
        }
        try testing.expect((try history.pending()) == null);
    }
}

test "recordLocal orders reactivated rows with newly issued sequences" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    try writeTestFile(share.dir, "b", "same");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var history = try openTestHistory(gpa, state.dir, share.dir);
    defer history.deinit();
    const old_a = try observeTestRow(gpa, share.dir, "a", 1, 6);
    try history.save(old_a);
    var ignored_b = try observeTestRow(gpa, share.dir, "b", 2, 6);
    ignored_b.invalid = true;
    try history.save(ignored_b);
    try writeTestFile(share.dir, "a", "changed");

    try recordTestLocal(gpa, share.dir, state.dir, &history);
    const rows = try history.load();
    try testing.expectEqual(@as(usize, 2), rows.len);
    const saved_a = findConst(rows, "a") orelse return error.TestUnexpectedResult;
    const saved_b = findConst(rows, "b") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(i64, 3), saved_a.sequence);
    try testing.expectEqual(@as(i64, 7), saved_a.size);
    try testing.expect(!saved_a.invalid);
    try testing.expectEqual(@as(i64, 2), saved_b.sequence);
    try testing.expect(!saved_b.invalid);
    try testing.expectEqual(@as(?u64, 6), testCounter(saved_b, test_local_short));
    try testing.expect((try history.pending()) == null);
}

test "absent incoming saves a rename before scanning a user revert" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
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
    var arena: ArenaAllocator = .init(testing.allocator);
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
    var arena: ArenaAllocator = .init(testing.allocator);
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
    var arena: ArenaAllocator = .init(testing.allocator);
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

test "sentinels retain no-follow evidence for directories and symlinks" {
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try state.dir.createDir(testing.io, "incoming", .default_dir);
    try testing.expectEqual(Sentinel.present, sentinelStatus(testing.io, state.dir, "incoming"));
    try writeTestFile(state.dir, "victim", "unchanged");
    try state.dir.symLink(testing.io, "victim", "removed", .{ .is_directory = false });
    try testing.expectEqual(Sentinel.present, sentinelStatus(testing.io, state.dir, "removed"));
    try publication.clear(testing.io, state.dir, "incoming");
    try publication.clear(testing.io, state.dir, "removed");
    try expectTestContents(state.dir, "victim", "unchanged");
}

test "case aliases are rejected before a local edit is persisted" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "foo", "user");
    var arena: ArenaAllocator = .init(testing.allocator);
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
    try testing.expectError(
        error.CaseCollision,
        recordTestLocal(allocator, share.dir, state.dir, &history),
    );
    const saved = try history.load();
    try testing.expectEqual(@as(usize, 1), saved.len);
    try testing.expectEqualStrings("Foo", saved[0].name);
    try expectTestContents(share.dir, "foo", "user");
}

test "case checks cover remote rows and generated conflict names" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const saved = [_]FileInfo{.{ .name = "Foo", .deleted = true }};
    const observed = [_]FileInfo{.{ .name = "foo" }};
    try testing.expectError(
        error.CaseCollision,
        tree_plan.validateAliases(allocator, &saved, &observed, &.{}),
    );
    try testing.expectError(
        error.CaseCollision,
        tree_plan.validateAliases(allocator, &saved, &.{}, &.{.{ .name = "FOO" }}),
    );
    try tree_plan.validateAliases(
        allocator,
        &saved,
        &.{.{ .name = "Foo" }},
        &.{.{ .name = "Foo" }},
    );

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
    var arena: ArenaAllocator = .init(testing.allocator);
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

test "the bounded tree accepts a full remote tombstone index" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const remote = try allocator.alloc(FileInfo, max_files);
    for (remote, 0..) |*file, index| {
        file.* = .{
            .name = try allocator.print("gone-{d}", .{index}),
            .deleted = true,
            .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 1 }} },
        };
    }

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, remote);
    try testing.expectEqual(@as(usize, max_files), rows.len);
    for (rows) |row| {
        try testing.expect(row.deleted);
        try testing.expectEqual(@as(?u64, 1), testCounter(row, test_peer_short));
    }
    try testing.expectEqual(@as(usize, max_files), (try history.load()).len);
}

test "an identical deterministic conflict copy is bound without another transfer" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var arena: ArenaAllocator = .init(testing.allocator);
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
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var rows: std.ArrayList(FileInfo) = .empty;
    for (0..max_files) |index| {
        try rows.append(allocator, .{
            .name = try allocator.print("gone-{d}", .{index}),
            .deleted = true,
        });
    }
    var index = try indexRows(allocator, rows.items, rows.items.len);
    defer index.deinit();
    for (rows.items) |row| try upsertSimulation(allocator, &rows, &index, row);
    try testing.expectError(error.TooManyFiles, upsertSimulation(allocator, &rows, &index, .{
        .name = "one-too-many",
        .deleted = true,
    }));
    try testing.expectError(error.TreeTooLarge, validateLiveBudget(&.{
        .{ .name = "large", .size = max_tree_bytes },
        .{ .name = "small", .size = 1 },
    }));
}

test "remote application creates parents before nested files regardless of input order" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const remote = [_]FileInfo{
        .{
            .name = "dir/file",
            .permissions = 0o644,
            .block_size = 128 * 1024,
            .blocks = &test_empty_blocks,
            .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 2 }} },
        },
        .{
            .name = "dir",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .permissions = 0o750,
            .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 1 }} },
        },
    };

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &remote);
    try testing.expectEqual(@as(usize, 2), rows.len);
    try expectTestContents(share.dir, "dir/file", "");
    try expectTestMode(share.dir, "dir", 0o750);
    try testing.expectEqualStrings("dir", rows[0].name);
    try testing.expectEqualStrings("dir/file", rows[1].name);
}

test "ignored history is preserved and consumes sequence space without announcement" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, ".stignore", "ignored\n");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    try history.save(.{
        .name = "ignored",
        .deleted = true,
        .sequence = 7,
        .version = .{ .counters = &.{.{ .id = test_local_short, .value = 7 }} },
    });

    const first = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(usize, 0), first.len);
    const ignored = try history.load();
    try testing.expectEqual(@as(usize, 1), ignored.len);
    try testing.expect(ignored[0].invalid);
    try writeTestFile(share.dir, "active", "new");
    const second = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(usize, 1), second.len);
    try testing.expectEqualStrings("active", second[0].name);
    try testing.expectEqual(@as(i64, 8), second[0].sequence);
    try testing.expectEqual(@as(usize, 2), (try history.load()).len);
}

test "unignoring an absent live row restores the peer instead of deleting it" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "keep", "");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    var old = try observeTestRow(allocator, share.dir, "keep", 1, 6);
    old.version = .{ .counters = &.{.{ .id = test_local_short, .value = 6 }} };
    old.modified_by = test_local_short;
    try history.save(old);
    const remote = [_]FileInfo{old};
    try writeTestFile(share.dir, ".stignore", "keep\n");
    try share.dir.deleteFile(testing.io, "keep");

    const ignored = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &remote);
    try testing.expectEqual(@as(usize, 0), ignored.len);
    try testing.expect((try history.load())[0].invalid);
    try writeTestFile(share.dir, ".stignore", "");
    const restored = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &remote);
    try testing.expectEqual(@as(usize, 1), restored.len);
    try testing.expect(!restored[0].deleted);
    try testing.expect(!restored[0].invalid);
    try testing.expectEqual(@as(?u64, 6), testCounter(restored[0], test_local_short));
    try testing.expect(testCounter(restored[0], test_peer_short) == null);
    try expectTestContents(share.dir, "keep", "");
}

test "an edit made while ignored drops peer counters when reactivated" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "keep", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    var old = try observeTestRow(allocator, share.dir, "keep", 1, 6);
    const counters = try allocator.alloc(Counter, 2);
    counters[0] = .{ .id = test_local_short, .value = 6 };
    counters[1] = .{ .id = test_peer_short, .value = 5 };
    old.version = .{ .counters = counters };
    old.invalid = true;
    try history.save(old);
    try writeTestFile(share.dir, "keep", "new");

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expect(!rows[0].invalid);
    try testing.expect(testCounter(rows[0], test_local_short).? > 6);
    try testing.expect(testCounter(rows[0], test_peer_short) == null);
    try testing.expect(!(try history.load())[0].invalid);
}

test "an ignored remote parent filters its live child without creating either" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, ".stignore", "ignored\n");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const remote = [_]FileInfo{
        .{
            .name = "ignored",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .permissions = 0o755,
            .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 1 }} },
        },
        .{
            .name = "ignored/child",
            .block_size = 128 * 1024,
            .blocks = &test_empty_blocks,
            .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 2 }} },
        },
    };

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &remote);
    try testing.expectEqual(@as(usize, 0), rows.len);
    try expectTestAbsent(share.dir, "ignored");
    try testing.expectEqual(@as(usize, 0), (try history.load()).len);
}

test "chmod recovery keeps an offline revert to the old directory mode" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try share.dir.createDir(testing.io, "dir", .default_dir);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(allocator, share.dir, "dir", 1, 6);
    try history.save(old);
    var intended = old;
    intended.permissions = if (old.permissions == 0o700) 0o750 else 0o700;
    intended.sequence = 2;
    intended.version = try vectors.advance(allocator, old.version.?, test_local_short, 7);
    try history.prepare(intended);
    try publication.changeDirMode(testing.io, share.dir, intended);
    try publication.changeDirMode(testing.io, share.dir, old);

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expectEqual(@as(i64, 3), rows[0].sequence);
    try testing.expect(testCounter(rows[0], test_local_short).? > 7);
    try testing.expectEqual(old.permissions, rows[0].permissions);
    try expectTestMode(share.dir, "dir", old.permissions);
    try testing.expect((try history.pending()) == null);
}

test "a dirty ignored directory fails preflight before any remote mutation" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try share.dir.createDir(testing.io, "src", .default_dir);
    try writeTestFile(share.dir, ".stignore", "*.o\n");
    try writeTestFile(share.dir, "src/keep.o", "private");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const initial = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    const directory = findConst(initial, "src") orelse return error.TestUnexpectedResult;
    const deleted_version = try vectors.advance(
        allocator,
        directory.version.?,
        test_peer_short,
        1,
    );
    const remote = [_]FileInfo{
        .{
            .name = "src",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .deleted = true,
            .version = deleted_version,
        },
        .{
            .name = "unrelated",
            .permissions = 0o644,
            .block_size = 128 * 1024,
            .blocks = &test_empty_blocks,
            .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 2 }} },
        },
    };

    try testing.expectError(
        error.DirNotEmpty,
        reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &remote),
    );
    try expectTestContents(share.dir, "src/keep.o", "private");
    try expectTestAbsent(share.dir, "unrelated");
    try testing.expect((try history.pending()) == null);
}

test "remote symlink tombstones tolerate but never publish residual targets" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try share.dir.symLink(testing.io, "missing", "link", .{ .is_directory = false });
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(allocator, share.dir, "link", 1, 6);
    try history.save(old);
    const counters = try allocator.alloc(Counter, 2);
    counters[0] = .{ .id = test_local_short, .value = 6 };
    counters[1] = .{ .id = test_peer_short, .value = 7 };
    const remote = [_]FileInfo{.{
        .name = "link",
        .type = .FILE_INFO_TYPE_SYMLINK,
        .deleted = true,
        .permissions = 0o777,
        .modified_s = 99,
        .symlink_target = "../never-resolve",
        .version = .{ .counters = counters },
    }};

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &remote);
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expect(rows[0].deleted);
    try testing.expectEqual(@as(usize, 0), rows[0].symlink_target.len);
    try expectTestAbsent(share.dir, "link");
}

test "reconcileObserved matches the scanning fallback" {
    var share_observed = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share_observed.cleanup();
    var state_observed = testing.tmpDir(.{ .access_sub_paths = true });
    defer state_observed.cleanup();
    var share_fallback = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share_fallback.cleanup();
    var state_fallback = testing.tmpDir(.{ .access_sub_paths = true });
    defer state_fallback.cleanup();
    var arena_observed: ArenaAllocator = .init(testing.allocator);
    defer arena_observed.deinit();
    var arena_fallback: ArenaAllocator = .init(testing.allocator);
    defer arena_fallback.deinit();
    const observed_alloc = arena_observed.allocator();
    const fallback_alloc = arena_fallback.allocator();
    var observed_history = try seedObservedTree(
        observed_alloc,
        share_observed.dir,
        state_observed.dir,
    );
    defer observed_history.deinit();
    var fallback_history = try seedObservedTree(
        fallback_alloc,
        share_fallback.dir,
        state_fallback.dir,
    );
    defer fallback_history.deinit();
    const remote = [_]FileInfo{.{
        .name = "remote",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o755,
        .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 1 }} },
    }};
    const observed = try scan.snapshot(observed_alloc, testing.io, share_observed.dir);
    const observed_rows = try reconcileObservedWithoutPeer(
        observed_alloc,
        share_observed.dir,
        state_observed.dir,
        &observed_history,
        &remote,
        observed,
    );
    const fallback_rows = try reconcileWithoutPeer(
        fallback_alloc,
        share_fallback.dir,
        state_fallback.dir,
        &fallback_history,
        &remote,
    );
    try testing.expectEqual(fallback_rows.len, observed_rows.len);
    try testing.expectEqualDeep(fallback_rows, observed_rows);
    const observed_saved = try observed_history.load();
    const fallback_saved = try fallback_history.load();
    try testing.expectEqual(fallback_saved.len, observed_saved.len);
    for (fallback_saved) |file| {
        const actual = findConst(observed_saved, file.name) orelse {
            return error.TestUnexpectedResult;
        };
        try testing.expectEqualDeep(file, actual);
    }
    try expectTestContents(share_observed.dir, "local", "same");
    try expectTestContents(share_fallback.dir, "local", "same");
    try expectTestMode(share_observed.dir, "remote", 0o755);
    try expectTestMode(share_fallback.dir, "remote", 0o755);
}

test "reconcileObserved consumes the supplied view and falls back when null" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try seedObservedTree(allocator, share.dir, state.dir);
    defer history.deinit();
    try writeTestFile(share.dir, "local", "changed");
    const observed = try scan.snapshot(allocator, testing.io, share.dir);
    try writeTestFile(share.dir, "late", "new");

    const reused = try reconcileObservedWithoutPeer(
        allocator,
        share.dir,
        state.dir,
        &history,
        &.{},
        observed,
    );
    try testing.expectEqual(@as(usize, 1), reused.len);
    try testing.expectEqualStrings("local", reused[0].name);
    try testing.expectEqual(@as(i64, 2), reused[0].sequence);
    try testing.expectEqual(@as(i64, 7), reused[0].size);
    try testing.expect(testCounter(reused[0], test_local_short).? > 6);
    try testing.expect(findConst(reused, "late") == null);
    try testing.expectEqual(@as(usize, 1), (try history.load()).len);

    const rescanned = try reconcileObservedWithoutPeer(
        allocator,
        share.dir,
        state.dir,
        &history,
        &.{},
        null,
    );
    try testing.expectEqual(@as(usize, 2), rescanned.len);
    const late = findConst(rescanned, "late") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(i64, 3), late.sequence);
    try testing.expectEqual(@as(i64, 3), late.size);
}

test "reconcileObserved rejects a pending intent before recovery" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "a", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const old = try observeTestRow(allocator, share.dir, "a", 1, 6);
    try history.save(old);
    try writeTestFile(share.dir, "a", "new");
    const intended = try observeTestRow(allocator, share.dir, "a", 2, 7);
    try history.prepare(intended);
    const observed = try scan.snapshot(allocator, testing.io, share.dir);

    try testing.expectError(
        error.PendingIntent,
        reconcileObservedWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &.{},
            observed,
        ),
    );
    const duplicate = [_]FileInfo{ .{ .name = "dup" }, .{ .name = "dup" } };
    try testing.expectError(
        error.PendingIntent,
        reconcileObservedWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &.{},
            &duplicate,
        ),
    );
    const pending = (try history.pending()) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(i64, 2), pending.sequence);
    const saved = try history.load();
    try testing.expectEqual(@as(usize, 1), saved.len);
    try testing.expectEqual(@as(i64, 1), saved[0].sequence);
}

test "reconcileScoped persists prefix local changes and keeps unrelated absence" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try share.dir.createDir(testing.io, "scope", .default_dir);
    try share.dir.createDir(testing.io, "other", .default_dir);
    try writeTestFile(share.dir, "scope/a", "old");
    try writeTestFile(share.dir, "scope/b", "gone");
    try writeTestFile(share.dir, "other/absent", "kept");
    try writeTestFile(share.dir, "other/keep", "same");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const baseline = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    const old_a = findConst(baseline, "scope/a") orelse return error.TestUnexpectedResult;
    const old_absent = findConst(baseline, "other/absent") orelse {
        return error.TestUnexpectedResult;
    };
    const old_keep = findConst(baseline, "other/keep") orelse return error.TestUnexpectedResult;
    try writeTestFile(share.dir, "scope/a", "changed");
    try share.dir.deleteFile(testing.io, "scope/b");
    try writeTestFile(share.dir, "scope/new", "new");
    try share.dir.deleteFile(testing.io, "other/absent");
    try writeTestFile(share.dir, "other/new", "outside");

    const rows = try reconcileScopedWithoutPeer(
        allocator,
        share.dir,
        state.dir,
        &history,
        baseline,
        &.{"scope"},
    );
    const a = findConst(rows, "scope/a") orelse return error.TestUnexpectedResult;
    const b = findConst(rows, "scope/b") orelse return error.TestUnexpectedResult;
    const created = findConst(rows, "scope/new") orelse return error.TestUnexpectedResult;
    const absent = findConst(rows, "other/absent") orelse {
        return error.TestUnexpectedResult;
    };
    const keep = findConst(rows, "other/keep") orelse return error.TestUnexpectedResult;
    try testing.expect(!a.deleted);
    try testing.expectEqual(@as(i64, 7), a.size);
    try testing.expect(a.sequence > old_a.sequence);
    const old_counter = testCounter(old_a, test_local_short).?;
    const new_counter = testCounter(a, test_local_short).?;
    try testing.expect(new_counter > old_counter);
    try testing.expect(b.deleted);
    try testing.expect(b.sequence > old_a.sequence);
    try testing.expect(!created.deleted);
    try testing.expectEqual(@as(i64, 3), created.size);
    try testing.expectEqual(old_absent.sequence, absent.sequence);
    try testing.expect(!absent.deleted);
    try testing.expectEqual(old_keep.sequence, keep.sequence);
    try testing.expect(findConst(rows, "other/new") == null);
    try expectTestContents(share.dir, "scope/a", "changed");
    try expectTestAbsent(share.dir, "scope/b");
    try expectTestContents(share.dir, "scope/new", "new");
    try expectTestAbsent(share.dir, "other/absent");
    try expectTestContents(share.dir, "other/new", "outside");
    const saved = try history.load();
    try testing.expectEqual(rows.len, saved.len);
    const saved_a = findConst(saved, "scope/a") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(a.sequence, saved_a.sequence);
    try testing.expectEqual(@as(i64, 7), saved_a.size);
    const saved_b = findConst(saved, "scope/b") orelse return error.TestUnexpectedResult;
    try testing.expect(saved_b.deleted);
    const saved_new = findConst(saved, "scope/new") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(created.sequence, saved_new.sequence);
    const saved_absent = findConst(saved, "other/absent") orelse {
        return error.TestUnexpectedResult;
    };
    try testing.expectEqual(old_absent.sequence, saved_absent.sequence);
    try testing.expect((try history.pending()) == null);
}

test "reconcileScoped with empty prefixes keeps saved rows unchanged" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "changed", "old");
    try writeTestFile(share.dir, "gone", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const baseline = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    const before = try history.load();
    const old_changed = findConst(baseline, "changed") orelse return error.TestUnexpectedResult;
    try writeTestFile(share.dir, "changed", "disk");
    try share.dir.deleteFile(testing.io, "gone");
    try writeTestFile(share.dir, "new", "disk-new");

    const rows = try reconcileScopedWithoutPeer(
        allocator,
        share.dir,
        state.dir,
        &history,
        baseline,
        &.{},
    );
    try testing.expectEqual(baseline.len, rows.len);
    const changed = findConst(rows, "changed") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(old_changed.sequence, changed.sequence);
    try testing.expectEqual(@as(i64, 3), changed.size);
    const gone = findConst(rows, "gone") orelse return error.TestUnexpectedResult;
    try testing.expect(!gone.deleted);
    try testing.expect(findConst(rows, "new") == null);
    try expectSameSavedRows(before, try history.load());
    try expectTestContents(share.dir, "changed", "disk");
    try expectTestAbsent(share.dir, "gone");
    try expectTestContents(share.dir, "new", "disk-new");
}

test "reconcileScoped rejects remote overwrite or delete after a missed hardlink" {
    for ([_]bool{ false, true }) |remote_removes| {
        var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
        defer share.cleanup();
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        defer state.cleanup();
        var external = testing.tmpDir(.{ .access_sub_paths = true });
        defer external.cleanup();
        try share.dir.createDir(testing.io, ".stfolder", .default_dir);
        try share.dir.createDir(testing.io, "scope", .default_dir);
        try writeTestFile(external.dir, "target.txt", "first");
        try external.dir.hardLink(
            "target.txt",
            share.dir,
            "linked.txt",
            testing.io,
            .{ .follow_symlinks = false },
        );
        try writeTestFile(share.dir, "scope/local", "old");
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        var history = try openTestHistory(allocator, state.dir, share.dir);
        defer history.deinit();
        const baseline = try reconcileWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &.{},
        );
        const linked = findConst(baseline, "linked.txt") orelse {
            return error.TestUnexpectedResult;
        };
        const before = try history.load();
        try writeTestFile(external.dir, "target.txt", "other");
        try writeTestFile(share.dir, "scope/local", "changed");
        var remote_row = if (remote_removes) clearedTombstone(linked) else linked;
        remote_row.version = try vectors.advance(
            allocator,
            linked.version.?,
            test_peer_short,
            9,
        );
        remote_row.modified_s = linked.modified_s + 1;
        const remote = [_]FileInfo{remote_row};
        try testing.expectError(
            error.FullScanRequired,
            reconcileScopedWithoutPeer(
                allocator,
                share.dir,
                state.dir,
                &history,
                &remote,
                &.{"scope"},
            ),
        );
        try expectSameSavedRows(before, try history.load());
        try expectTestContents(external.dir, "target.txt", "other");
        try expectTestContents(share.dir, "linked.txt", "other");
        try expectTestContents(share.dir, "scope/local", "changed");
        try testing.expect((try history.pending()) == null);
        try testing.expectEqual(
            Sentinel.absent,
            try sentinelStatus(testing.io, state.dir, "incoming"),
        );
        try testing.expectEqual(
            Sentinel.absent,
            try sentinelStatus(testing.io, state.dir, "removed"),
        );
    }
}

test "reconcileScoped treats unsettled remote decisions as full scans" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "keep", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const baseline = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    const old = findConst(baseline, "keep") orelse return error.TestUnexpectedResult;
    const before = try history.load();
    const different_hash = testingx.hex(
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    const different_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = different_hash }};
    var conflicting = old;
    conflicting.blocks = &different_blocks;
    conflicting.blocks_hash = "";
    const equal_version = [_]FileInfo{conflicting};
    try testing.expectError(
        error.FullScanRequired,
        reconcileScopedWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &equal_version,
            &.{},
        ),
    );
    try expectSameSavedRows(before, try history.load());
    const concurrent = [_]FileInfo{.{
        .name = "keep",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o755,
        .version = .{ .counters = &.{.{ .id = test_peer_short, .value = 1 }} },
    }};
    try testing.expectError(
        error.FullScanRequired,
        reconcileScopedWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &concurrent,
            &.{},
        ),
    );
    try expectSameSavedRows(before, try history.load());
}

test "reconcileScoped forces full for pending and ignored transitions" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, "keep", "old");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const baseline = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &.{});
    const old = findConst(baseline, "keep") orelse return error.TestUnexpectedResult;
    const before = try history.load();
    var pending_row = old;
    pending_row.sequence = old.sequence + 1;
    pending_row.version = try vectors.advance(
        allocator,
        old.version.?,
        test_local_short,
        100,
    );
    try history.prepare(pending_row);
    try testing.expectError(
        error.FullScanRequired,
        reconcileScopedWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &.{},
            &.{},
        ),
    );
    const pending = (try history.pending()) orelse return error.TestUnexpectedResult;
    try testing.expectEqualDeep(pending_row, pending);
    try expectSameSavedRows(before, try history.load());
    try history.cancel("keep");

    try writeTestFile(share.dir, ".stignore", "keep\n");
    try testing.expectError(
        error.FullScanRequired,
        reconcileScopedWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &.{},
            &.{},
        ),
    );
    try expectSameSavedRows(before, try history.load());

    var ignored = old;
    ignored.invalid = true;
    try history.save(ignored);
    const ignored_saved = try history.load();
    const empty = try reconcileScopedWithoutPeer(
        allocator,
        share.dir,
        state.dir,
        &history,
        &.{},
        &.{},
    );
    try testing.expectEqual(@as(usize, 0), empty.len);
    try expectSameSavedRows(ignored_saved, try history.load());

    try writeTestFile(share.dir, ".stignore", "");
    try testing.expectError(
        error.FullScanRequired,
        reconcileScopedWithoutPeer(
            allocator,
            share.dir,
            state.dir,
            &history,
            &.{},
            &.{},
        ),
    );
    try expectSameSavedRows(ignored_saved, try history.load());
}

test "local and remote validation reuse owned row storage" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, ".stignore", "b-ignore\n");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    try history.save(.{
        .name = "a-dir",
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o755,
        .sequence = 1,
        .version = test_version,
    });
    try history.save(.{
        .name = "b-ignore",
        .deleted = true,
        .invalid = true,
        .sequence = 2,
        .version = test_version,
    });
    try history.save(.{
        .name = "c-gone",
        .deleted = true,
        .sequence = 3,
        .version = test_version,
    });
    const saved = try history.load();
    const remote = try allocator.dupe(FileInfo, &.{
        .{
            .name = "a-dir",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .permissions = 0o100755,
            .version = test_version,
        },
        .{ .name = "b-ignore", .deleted = true, .version = test_version },
        .{
            .name = "c-gone",
            .deleted = true,
            .permissions = 0o777,
            .version = test_version,
        },
    });
    var engine = testEngine(allocator, remote);
    engine.rules = try .load(allocator, testing.io, share.dir);
    defer engine.deinit();

    try engine.load(saved, .scoped);
    try testing.expectEqual(saved.ptr, engine.rows.items.ptr);
    try testing.expectEqual(saved.len, engine.rows.capacity);
    try testing.expectEqual(@as(usize, 2), engine.rows.items.len);
    try testing.expectEqualStrings("a-dir", engine.rows.items[0].name);
    try testing.expectEqualStrings("c-gone", engine.rows.items[1].name);
    try testing.expectEqual(@as(u32, 1), engine.ignored_count);
    try testing.expectEqual(@as(i64, 3), engine.last_sequence);

    try engine.validateRemote();
    try testing.expectEqual(remote.ptr, engine.remote.ptr);
    try testing.expectEqual(@as(usize, 2), engine.remote.len);
    try testing.expectEqualStrings("a-dir", engine.remote[0].name);
    try testing.expectEqual(@as(u32, 0o755), engine.remote[0].permissions);
    try testing.expectEqualStrings("c-gone", engine.remote[1].name);
    try testing.expectEqual(@as(u32, 0), engine.remote[1].permissions);
    try testing.expectEqual(@as(usize, 0), engine.remote_index.get("a-dir").?);
    try testing.expectEqual(@as(usize, 1), engine.remote_index.get("c-gone").?);
}

test "owned compaction preserves duplicate rejection and OOM behavior" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const duplicates = [_]FileInfo{
        .{ .name = "dup", .deleted = true, .sequence = 1, .version = test_version },
        .{ .name = "dup", .deleted = true, .sequence = 2, .version = test_version },
    };
    const saved = try allocator.dupe(FileInfo, &duplicates);
    var local_engine = testEngine(allocator, &.{});
    defer local_engine.deinit();
    try testing.expectError(error.DuplicateLocalName, local_engine.load(saved, .scoped));

    const remote = try allocator.dupe(FileInfo, &duplicates);
    var remote_engine = testEngine(allocator, remote);
    defer remote_engine.deinit();
    try testing.expectError(error.DuplicateRemoteName, remote_engine.validateRemote());

    const saved_before = saved[0];
    const remote_before = remote[0];
    var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var failing_engine = testEngine(failing.allocator(), remote);
    defer failing_engine.deinit();
    try testing.expectError(error.OutOfMemory, failing_engine.load(saved, .scoped));
    try testing.expectEqual(@as(usize, 0), failing_engine.rows.items.len);
    try testing.expectEqualDeep(saved_before, saved[0]);
    try testing.expectError(error.OutOfMemory, failing_engine.validateRemote());
    try testing.expectEqualDeep(remote_before, remote[0]);
}

test "keep-only preflight preserves alias and topology rejection" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var engine = testEngine(allocator, &.{});
    defer engine.deinit();
    try testing.expectEqual(ApplyMode.skip, try engine.preflightPlan());

    var keep = [_]vectors.Action{.keep};
    engine.actions = &keep;
    engine.rows = .fromOwnedSlice(try allocator.dupe(FileInfo, &.{
        .{ .name = "Foo", .deleted = true },
        .{ .name = "foo", .deleted = true },
    }));
    engine.remote = try allocator.dupe(FileInfo, &.{
        .{ .name = "Foo", .deleted = true },
    });
    try testing.expectError(error.CaseCollision, engine.preflightPlan());

    engine.rows = .fromOwnedSlice(try allocator.dupe(FileInfo, &.{
        .{ .name = "missing/child" },
    }));
    engine.remote = try allocator.dupe(FileInfo, &.{
        .{ .name = "missing/child" },
    });
    try testing.expectError(error.MissingParent, engine.preflightPlan());
}

test "reconcile preserves borrowed remote rows during canonicalization" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    try writeTestFile(share.dir, ".stignore", "ignored\n");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try openTestHistory(allocator, state.dir, share.dir);
    defer history.deinit();
    const remote = [_]FileInfo{
        .{
            .name = "dir",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .permissions = 0o100755,
            .version = test_version,
        },
        .{
            .name = "ignored",
            .deleted = true,
            .permissions = 0o777,
            .version = test_version,
        },
    };
    const before = remote;

    const rows = try reconcileWithoutPeer(allocator, share.dir, state.dir, &history, &remote);
    try testing.expectEqualDeep(before, remote);
    try testing.expectEqual(@as(usize, 1), rows.len);
    try testing.expectEqualStrings("dir", rows[0].name);
    try testing.expectEqual(@as(u32, 0o755), rows[0].permissions);
    try testing.expectEqual(@as(usize, 1), (try history.load()).len);
}

test "overwrite certificates track one changed row through its echo" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try seedObservedTree(allocator, share.dir, state.dir);
    defer history.deinit();
    const local = (try history.load())[0];
    try mirror.replace(&history, 1, 1, &.{local});
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");

    var certified: ?Baseline = null;
    const observed = try scan.snapshot(allocator, testing.io, share.dir);
    _ = try reconcileObservedTracked(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        &channel,
        test_local_id,
        try allocator.dupe(FileInfo, &.{local}),
        observed,
        &certified,
    );
    const initial = certified.?;
    try testing.expectEqual(Baseline{
        .sequence = 1,
        .local_bytes = 4,
        .remote_bytes = 4,
    }, initial);

    try writeTestFile(state.dir, "incoming", "staged");
    try testing.expectError(error.FullScanRequired, prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        initial,
        "local",
    ));
    try publication.clear(testing.io, state.dir, "incoming");
    try testing.expect((try prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        initial,
        "missing",
    )) == null);

    try writeTestFile(share.dir, "local", "changed");
    var too_large = initial;
    too_large.local_bytes = max_tree_bytes;
    try testing.expectError(error.TreeTooLarge, prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        too_large,
        "local",
    ));
    const prepared = (try prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        initial,
        "local",
    )).?;
    try testing.expectEqual(@as(i64, 2), prepared.file.sequence);
    try testing.expectEqual(@as(u64, 4), prepared.previous_remote_size);
    try testing.expectEqual(Baseline{
        .sequence = 2,
        .local_bytes = 7,
        .remote_bytes = 4,
    }, prepared.baseline);
    try testing.expectEqual(@as(i64, 1), (try history.lookup(0, "local")).?.sequence);

    try history.save(prepared.file);
    var echo = prepared.file;
    echo.sequence = 2;
    try mirror.update(&history, 1, 1, 2, &.{echo});
    var excessive_echo = prepared.baseline;
    excessive_echo.remote_bytes = max_tree_bytes;
    try testing.expect((try confirmEcho(
        &history,
        "local",
        prepared.previous_remote_size,
        excessive_echo,
    )) == null);
    const confirmed = (try confirmEcho(
        &history,
        "local",
        prepared.previous_remote_size,
        prepared.baseline,
    )).?;
    try testing.expectEqual(Baseline{
        .sequence = 2,
        .local_bytes = 7,
        .remote_bytes = 7,
    }, confirmed);

    var scoped_certificate: ?Baseline = null;
    _ = try reconcileScopedTracked(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        &channel,
        test_local_id,
        try allocator.dupe(FileInfo, &.{echo}),
        &.{},
        &scoped_certificate,
    );
    try testing.expectEqual(confirmed, scoped_certificate.?);
}

test "overwrite preparation falls back for missing and unsettled rows" {
    var share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var history = try seedObservedTree(allocator, share.dir, state.dir);
    defer history.deinit();
    const local = (try history.load())[0];
    const baseline: Baseline = .{
        .sequence = 1,
        .local_bytes = 4,
        .remote_bytes = 4,
    };
    try testing.expect((try prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        baseline,
        "local",
    )) == null);

    var remote = local;
    remote.permissions = if (local.permissions == 0o600) 0o644 else 0o600;
    try mirror.replace(&history, 1, 1, &.{remote});
    try testing.expect((try prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        baseline,
        "local",
    )) == null);

    const invalid_counters = try allocator.alloc(Counter, 2);
    invalid_counters[0] = .{ .id = 2, .value = 1 };
    invalid_counters[1] = .{ .id = 1, .value = 1 };
    remote.permissions = local.permissions;
    remote.version = .{ .counters = invalid_counters };
    try mirror.replace(&history, 2, 1, &.{remote});
    try testing.expectError(error.InvalidVector, prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        baseline,
        "local",
    ));

    var invalid = local;
    invalid.sequence = 2;
    invalid.block_size = 0;
    try history.save(invalid);
    try testing.expectError(error.InvalidBlockMap, prepareOverwrite(
        allocator,
        testing.io,
        share.dir,
        state.dir,
        &history,
        test_local_id,
        baseline,
        "local",
    ));
}

test "saved invalid rows block certification after ignore removal" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    var engine = testEngine(allocator, &.{});
    defer engine.deinit();
    const saved = try allocator.dupe(FileInfo, &.{.{
        .name = "reactivated",
        .deleted = true,
        .invalid = true,
        .sequence = 1,
        .version = test_version,
    }});
    try engine.load(saved, .normal);
    try testing.expect(engine.had_invalid);
    try testing.expect(certifiedBaseline(&engine, true) == null);
}
