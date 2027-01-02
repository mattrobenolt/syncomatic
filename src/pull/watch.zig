//! One Linux watch session over an authenticated BEP connection.
//!
//! The caller's Folder owns identity and lock files across TLS reconnects.
//! Cooperative writers open the existing `STATE_DIR/edit.lock` and hold an
//! exclusive advisory flock across local edits and forced stock scans. Each
//! session holds that lease across generation checks, reconciliation, and
//! incoming transfers, but never while waiting for transport. Concurrent
//! uncooperative writers are not supported.
//!
//! A native monitor gates idle passes. Quiet ticks skip the scan; path hints
//! refresh their prefixes, while ticks with full demand run a complete exact
//! scan in the Folder's Workspace. A scoped pass reuses its History while a
//! stamp confirms that the private backing files have not changed, or opens a
//! fresh History under the same held lock when no stamp is available. Ambiguous
//! scope or remote actions still fall back to a full reconcile. Unchanged scans
//! keep the open History and advertised snapshot; only changed observations
//! reopen it. Incoming index batches check and refresh the stamp between
//! passes; reconciliation invalidates it until the post-sweep recapture.
//! History's Store and Pack use persistent reclaiming storage, while transient
//! rows share its Workspace. The independent advertised snapshot survives work
//! resets and failed passes. Receive and decode scratch remain separate during
//! interleaved block-fetch traffic.
//!
//! A keep-only, unignored reconcile can certify one existing regular-file
//! overwrite. The shortcut still hashes and saves under edit.lock, announces
//! before replacing the independent snapshot, and accepts only the matching
//! durable echo. Ambiguity, 32 updates, or 1 MiB of pack growth returns to the
//! ordinary reconciler and its sweep.

const std = @import("std");
const assert = std.debug.assert;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const Timestamp = Io.Timestamp;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const posix = std.posix;
const testing = std.testing;
const builtin = @import("builtin");

const bep = @import("bep");
const stdio = @import("stdx").stdio;
const testingx = @import("testingx");

const advertised_mod = @import("advertised.zig");
const Backing = @import("backing.zig").Backing;
const blocks = @import("blocks.zig");
const collect = @import("collect.zig");
const Folder = @import("folder.zig").Folder;
const history_mod = @import("history.zig");
const History = history_mod.History;
const inbox = @import("inbox.zig");
const Inbox = inbox.Inbox;
const Wake = inbox.Wake;
const metadata = @import("metadata.zig");
const FileInfo = metadata.FileInfo;
const mirror = @import("mirror.zig");
const monitor_mod = @import("monitor.zig");
const Plan = monitor_mod.Plan;
const pack_mod = @import("pack.zig");
const scan = @import("scan.zig");
const session = @import("session.zig");
const sync_engine = @import("sync_engine.zig");
const sync_session = @import("sync_session.zig");
const watch_memory = @import("watch_memory.zig");
const watch_protocol = @import("watch_protocol.zig");
const wire = @import("wire.zig");

const message_memory_size: u32 = 48 * 1024 * 1024;
const receive_poll_ms: u32 = 1000;
const wake_receive_min_ms: u32 = 2;
const lock_receive_poll_ms: u32 = 50;
const dirty_pass_delay_ms: u32 = 1000;
const idle_pass_delay_ms: u32 = 2000;
const ping_interval_seconds: i64 = 30;
const peer_stall_seconds: i64 = 180;
const pass_retry_wait_ms: u32 = 250;
const pass_retry_timeout_ms: u32 = 30_000;
const stock_batch_files: u32 = 1000;
const stock_batch_blocks: u32 = 5000;
const fast_overwrite_max: u8 = 32;
const fast_pack_growth_bytes: u64 = 1024 * 1024;
// Leave room for two largest records, including their 44-byte headers.
const fast_pack_headroom_bytes: u64 = 2 * (pack_mod.max_payload_size + pack_mod.header_size);

const PassKind = enum { ready, tick };
const ResponseMode = enum {
    reject,
    deliver,

    fn dispatch(self: ResponseMode, message: wire.Message) !?wire.Message {
        return switch (self) {
            .deliver => message,
            .reject => error.ResponseIdMismatch,
        };
    }
};

const Counts = struct {
    received: u64 = 0,
    sent: u64 = 0,
    requested: u64 = 0,
    reused: u64 = 0,
};

const ReconcileInput = union(enum) {
    full: ?[]const FileInfo,
    scoped: []const []const u8,
};

const Session = struct {
    gpa: Allocator,
    io: Io,
    owner: *Folder,
    inbox_storage: []u8,
    decode_storage: []u8,
    inbox: Inbox,
    channel: blocks.Channel,
    history: ?History,
    stamp: ?Backing,
    locked: bool,
    link: watch_protocol.Link,
    local_generation: u64,
    advertised: advertised_mod.Snapshot,
    full_batch_pending: bool,
    counts: Counts,
    dirty: bool,
    wake_armed: bool,
    last_message: Timestamp,
    last_ping: Timestamp,
    fast: FastState,

    const FastState = struct {
        baseline: ?sync_engine.Baseline = null,
        pack_end: u64 = 0,
        previous_name: [1024]u8 = undefined,
        previous_name_len: u16 = 0,
        previous_remote_size: u64 = 0,
        echo_received: bool = false,
        fast_count: u8 = 0,

        fn clear(self: *FastState) void {
            self.* = .{};
        }

        fn issue(self: *FastState, baseline: sync_engine.Baseline, pack_end: u64) void {
            self.* = .{ .baseline = baseline, .pack_end = pack_end };
        }

        fn previousName(self: *const FastState) ?[]const u8 {
            if (self.previous_name_len == 0) return null;
            return self.previous_name[0..self.previous_name_len];
        }

        fn rememberOverwrite(self: *FastState, name: []const u8, remote_size: u64) void {
            assert(self.previous_name_len == 0);
            assert(name.len > 0);
            assert(name.len <= self.previous_name.len);
            @memcpy(self.previous_name[0..name.len], name);
            self.previous_name_len = @intCast(name.len);
            self.previous_remote_size = remote_size;
            self.echo_received = false;
        }

        fn completeEcho(self: *FastState, baseline: sync_engine.Baseline) void {
            self.baseline = baseline;
            self.previous_name_len = 0;
            self.previous_remote_size = 0;
            self.echo_received = false;
        }
    };

    fn init(
        gpa: Allocator,
        io: Io,
        reader: *Io.Reader,
        writer: *Io.Writer,
        owner: *Folder,
    ) !Session {
        const inbox_storage = try gpa.alloc(u8, message_memory_size);
        errdefer gpa.free(inbox_storage);
        const decode_storage = try gpa.alloc(u8, message_memory_size);
        errdefer gpa.free(decode_storage);
        return .{
            .gpa = gpa,
            .io = io,
            .owner = owner,
            .inbox_storage = inbox_storage,
            .decode_storage = decode_storage,
            .inbox = undefined,
            .channel = .init(reader, writer, owner.folder),
            .history = null,
            .stamp = null,
            .locked = false,
            .link = undefined,
            .local_generation = 0,
            .advertised = .empty,
            .full_batch_pending = false,
            .counts = .{},
            .dirty = false,
            .wake_armed = false,
            .last_message = .zero,
            .last_ping = .zero,
            .fast = .{},
        };
    }

    fn deinit(self: *Session) void {
        self.channel.receive_hook = null;
        self.inbox.deinit();
        self.closeHistory();
        self.resetWork();
        self.releaseLock();
        self.advertised.deinit(self.gpa);
        self.gpa.free(self.decode_storage);
        self.gpa.free(self.inbox_storage);
        self.* = undefined;
    }

    fn openInitial(self: *Session) !void {
        self.resetWork();
        self.history = try self.owner.openHistory(self.owner.work.allocator());
        self.local_generation = try self.initialGeneration();
        self.link = try watch_protocol.handshake(
            self.io,
            self.channel.reader,
            self.channel.writer,
            self.inbox_storage,
            self.currentHistory(),
            self.owner.local_id,
            self.owner.peer_id,
            self.owner.folder,
            self.local_generation,
        );
        // The link retains cursors, not the rows loaded during handshake.
        self.resetWork();
        self.channel.receive_hook = .{
            .context = self,
            .receive = fetchReceive,
        };
        const now: Timestamp = .now(self.io, .awake);
        self.last_message = now;
        self.last_ping = now;
    }

    fn resetHistoryArena(self: *Session) void {
        self.closeHistory();
        // The independent advertised snapshot remains live across every retry.
        self.resetWork();
    }

    fn renewHistory(self: *Session) !void {
        self.resetHistoryArena();
        self.history = try self.owner.openHistory(self.owner.work.allocator());
        try self.acquirePass();
    }

    fn reconcilePass(self: *Session, input: ReconcileInput) !void {
        self.wake_armed = false;
        // Interleaved incoming rows must never be compared with a pre-pass stamp.
        self.fast.clear();
        self.stamp = null;
        errdefer {
            self.stamp = null;
            self.fast.clear();
        }
        defer self.releaseLock();
        self.dirty = false;
        const remote = try watch_protocol.effective(self.currentHistory());
        const requested_before = self.channel.stats.requested;
        const reused_before = self.channel.stats.reused;
        defer {
            self.counts.requested += self.channel.stats.requested - requested_before;
            self.counts.reused += self.channel.stats.reused - reused_before;
        }
        var baseline: ?sync_engine.Baseline = null;
        const files = try self.reconcileInput(input, remote, &baseline);
        _ = try collect.sweep(self.owner.work.allocator(), self.io, self.currentHistory());
        self.stamp = try .capture(self.io, self.owner.state, self.currentHistory());
        // A blocked peer must not exclude cooperative local writers.
        self.releaseLock();
        var candidate: advertised_mod.Snapshot = try .init(self.gpa, files);
        errdefer candidate.deinit(self.gpa);
        const sent = try watch_protocol.announce(
            &self.link,
            self.channel.writer,
            self.owner.folder,
            files,
        );
        self.counts.sent = @intCast(sent);
        var retired = self.advertised;
        self.advertised = candidate;
        retired.deinit(self.gpa);
        if (baseline) |value| {
            if (!self.dirty and !self.link.full_send) {
                if (self.link.sent_through == value.sequence) {
                    self.fast.issue(value, self.currentHistory().pack.end);
                }
            }
        }
        self.resetWork();
    }

    fn reconcileInput(
        self: *Session,
        input: ReconcileInput,
        remote: []FileInfo,
        baseline: *?sync_engine.Baseline,
    ) ![]FileInfo {
        switch (input) {
            .full => |observed| return sync_engine.reconcileObservedTracked(
                self.owner.work.allocator(),
                self.io,
                self.owner.share,
                self.owner.state,
                self.currentHistory(),
                &self.channel,
                self.owner.local_id,
                remote,
                observed,
                baseline,
            ),
            .scoped => |prefixes| {
                const files = try sync_engine.reconcileScopedTracked(
                    self.owner.work.allocator(),
                    self.io,
                    self.owner.share,
                    self.owner.state,
                    self.currentHistory(),
                    &self.channel,
                    self.owner.local_id,
                    remote,
                    prefixes,
                    baseline,
                );
                if (self.owner.monitor) |*monitor| monitor.refreshed();
                return files;
            },
        }
    }

    fn reconcileWithRetry(self: *Session, observed: ?[]const FileInfo) !void {
        var reuse = observed;
        var retry_deadline: ?Timestamp = null;
        while (true) {
            self.reconcilePass(.{ .full = reuse }) catch |err| {
                // Never carry an arena view across History renewal and retry.
                reuse = null;
                if (!isPassRetryable(err)) return err;
                const now: Timestamp = .now(self.io, .awake);
                if (retry_deadline == null) {
                    retry_deadline = now.addDuration(.fromMilliseconds(pass_retry_timeout_ms));
                }
                const deadline = retry_deadline.?;
                if (now.compare(.gte, deadline)) return err;
                try self.waitForRetry(deadline);
                const waited: Timestamp = .now(self.io, .awake);
                if (waited.compare(.gte, deadline)) return err;
                try self.renewHistory();
                const renewed_at: Timestamp = .now(self.io, .awake);
                if (renewed_at.compare(.gte, deadline)) return err;
                continue;
            };
            return;
        }
    }

    /// Run one pass after a successful pass on a clean session. Unchanged exact
    /// scans skip History reopen, sweep, announce and reconcile. An active
    /// monitor may skip a quiet tick or narrow a hinted scan after generation
    /// and binding checks.
    fn tick(self: *Session) !void {
        return self.tickAt(.now(self.io, .awake));
    }

    fn tickAt(self: *Session, now: Timestamp) !void {
        assert(self.history != null);
        errdefer {
            self.stamp = null;
            self.fast.clear();
            self.wake_armed = false;
        }
        try self.acquirePass();
        errdefer self.releaseLock();
        self.resetWork();
        const work = self.owner.work.allocator();
        try history_mod.checkBinding(
            work,
            self.io,
            self.owner.state,
            self.owner.local_id,
            self.owner.peer_id,
            self.owner.folder,
            self.owner.share,
        );
        const plan: Plan = if (self.owner.monitor) |*monitor|
            try monitor.plan(work, now)
        else
            .full;
        switch (plan) {
            .quiet => {
                if (!self.dirty) {
                    self.releaseLock();
                    self.resetWork();
                    self.owner.work.trim();
                    self.wake_armed = true;
                    return;
                }
                try self.scopedPass(&.{}, now);
            },
            .paths => |prefixes| try self.scopedPass(prefixes, now),
            .full => {
                if (self.dirty) {
                    try self.dirtyFullPass(now);
                    return;
                }
                try self.fullPass(now);
            },
        }
    }

    fn dirtyFullPass(self: *Session, now: Timestamp) !void {
        self.resetHistoryArena();
        self.releaseLock();
        self.history = try self.owner.openHistory(self.owner.work.allocator());
        try self.acquirePass();
        try self.reconcileWithRetry(null);
        if (self.owner.monitor) |*monitor| monitor.scanned(now);
    }

    fn fullPass(self: *Session, now: Timestamp) !void {
        self.wake_armed = false;
        const observed = try scan.snapshot(self.owner.work.allocator(), self.io, self.owner.share);
        if (self.owner.monitor) |*monitor| monitor.scanned(now);
        if (try self.advertised.unchanged(observed)) {
            self.releaseLock();
            self.resetWork();
            return;
        }
        // History closes, but the observation stays live through reconciliation.
        self.closeHistory();
        self.history = try self.owner.openHistory(self.owner.work.allocator());
        try self.reconcileWithRetry(observed);
    }

    fn scopedPass(
        self: *Session,
        prefixes: []const []const u8,
        now: Timestamp,
    ) !void {
        // Prefixes stay in work until the scoped reconcile has consumed them.
        errdefer {
            self.stamp = null;
            self.fast.clear();
            self.wake_armed = false;
        }
        if (self.stamp) |*stamp| {
            stamp.check(self.io, self.owner.state, self.currentHistory()) catch |err| {
                self.closeHistory();
                return err;
            };
        } else {
            self.closeHistory();
            self.history = try self.owner.openHistory(self.owner.work.allocator());
        }
        if (try self.fastEchoPass(prefixes)) return;
        if (try self.fastOverwritePass(prefixes)) return;
        self.reconcilePass(.{ .scoped = prefixes }) catch |err| switch (err) {
            error.FullScanRequired => {
                try self.renewHistory();
                try self.reconcileWithRetry(null);
                if (self.owner.monitor) |*monitor| monitor.scanned(now);
            },
            else => return err,
        };
    }

    fn fastLinkReady(self: *const Session) bool {
        if (self.link.full_send) return false;
        if (self.link.full_receive) return false;
        if (self.link.full_snapshot) return false;
        return !self.full_batch_pending;
    }

    fn fastEligible(self: *const Session) bool {
        const baseline = self.fast.baseline orelse return false;
        if (self.stamp == null) return false;
        if (!self.fastLinkReady()) return false;
        if (self.link.sent_through != baseline.sequence) return false;
        if (self.fast.fast_count >= fast_overwrite_max) return false;
        const history = if (self.history) |*open| open else return false;
        if (history.pack.end < self.fast.pack_end) return false;
        if (history.pack.end - self.fast.pack_end >= fast_pack_growth_bytes) return false;
        if (history.pack.end > pack_mod.max_bytes - fast_pack_headroom_bytes) return false;
        return history.pack.count() < pack_mod.max_records - 1;
    }

    fn fastOverwritePass(self: *Session, prefixes: []const []const u8) !bool {
        if (self.dirty) return false;
        if (prefixes.len != 1) return false;
        if (self.fast.previousName() != null) return false;
        if (!self.fastEligible()) return false;
        assert(self.locked);
        const prepared = sync_engine.prepareOverwrite(
            self.owner.work.allocator(),
            self.io,
            self.owner.share,
            self.owner.state,
            self.currentHistory(),
            self.owner.local_id,
            self.fast.baseline.?,
            prefixes[0],
        ) catch |err| switch (err) {
            error.FullScanRequired => return false,
            else => return err,
        } orelse return false;
        if (!mem.eql(u8, prepared.file.name, prefixes[0])) return error.InvalidName;
        if (prepared.file.sequence != prepared.baseline.sequence) return error.InvalidSequence;
        if (!try self.advertised.canReplace(prepared.file)) return false;

        try self.currentHistory().save(prepared.file);
        self.stamp = try .capture(self.io, self.owner.state, self.currentHistory());
        // A blocked peer must not exclude cooperative local writers.
        self.releaseLock();
        const rows: [1]FileInfo = .{prepared.file};
        const sent = try watch_protocol.announce(
            &self.link,
            self.channel.writer,
            self.owner.folder,
            &rows,
        );
        if (sent != 1) return error.InvalidSequence;
        if (self.link.full_send) return error.InvalidSequence;
        if (self.link.sent_through != prepared.baseline.sequence) return error.InvalidSequence;
        self.advertised.replace(prepared.file);
        self.counts.sent = @intCast(sent);
        self.fast.baseline = prepared.baseline;
        self.fast.rememberOverwrite(prepared.file.name, prepared.previous_remote_size);
        assert(self.fast.fast_count < fast_overwrite_max);
        self.fast.fast_count += 1;
        self.resetWork();
        if (self.owner.monitor) |*monitor| monitor.refreshed();
        return true;
    }

    fn fastEchoPass(self: *Session, prefixes: []const []const u8) !bool {
        if (prefixes.len != 0) return false;
        if (!self.dirty) return false;
        if (!self.fast.echo_received) return false;
        if (!self.fastEligible()) return false;
        assert(self.locked);
        const name = self.fast.previousName() orelse return false;
        sync_engine.requireNoRecovery(self.io, self.owner.state) catch |err| switch (err) {
            error.FullScanRequired => return false,
            else => return err,
        };
        const baseline = (try sync_engine.confirmEcho(
            self.currentHistory(),
            name,
            self.fast.previous_remote_size,
            self.fast.baseline.?,
        )) orelse return false;
        self.fast.completeEcho(baseline);
        self.dirty = false;
        self.releaseLock();
        self.resetWork();
        if (self.owner.monitor) |*monitor| monitor.refreshed();
        return true;
    }

    fn waitForRetry(self: *Session, retry_deadline: Timestamp) !void {
        const started: Timestamp = .now(self.io, .awake);
        const wait_deadline = started.addDuration(.fromMilliseconds(pass_retry_wait_ms));
        while (true) {
            const now: Timestamp = .now(self.io, .awake);
            if (now.compare(.gte, retry_deadline)) return;
            if (!self.full_batch_pending and now.compare(.gte, wait_deadline)) return;
            const received = try self.serviceOne(receive_poll_ms);
            if (!received and self.full_batch_pending) {
                self.full_batch_pending = false;
                return;
            }
        }
    }

    /// Borrow the descriptor only for the next wait. The following tick remains
    /// the sole watcher consumer and can rebuild it after the wait has ended.
    fn monitorReadinessFd(self: *Session) ?posix.fd_t {
        if (!self.wake_armed) return null;
        if (self.dirty) return null;
        if (self.full_batch_pending) return null;
        if (self.fast.baseline == null) return null;
        if (self.fast.previousName() != null) return null;
        if (!self.fastLinkReady()) return null;
        const monitor = if (self.owner.monitor) |*value| value else return null;
        const watcher = if (monitor.watcher) |*value| value else return null;
        return watcher.readinessFd();
    }

    fn drainBetweenPasses(self: *Session) !void {
        errdefer self.wake_armed = false;
        const delay_ms = if (self.dirty) dirty_pass_delay_ms else idle_pass_delay_ms;
        const started: Timestamp = .now(self.io, .awake);
        const deadline = started.addDuration(.fromMilliseconds(delay_ms));
        while (true) {
            if (!self.full_batch_pending) {
                const now: Timestamp = .now(self.io, .awake);
                if (now.compare(.gte, deadline)) return;
            }
            const received = if (self.monitorReadinessFd()) |fd| received: {
                const now: Timestamp = .now(self.io, .awake);
                const wake = try self.nextWake(fd, wakeReceiveTimeout(now, deadline));
                switch (wake) {
                    .readable => return,
                    .tick => break :received false,
                    .message => |message| {
                        _ = try self.handleMessage(message, .reject);
                        break :received true;
                    },
                }
            } else try self.serviceOne(receive_poll_ms);
            if (!received and self.full_batch_pending) {
                self.full_batch_pending = false;
                return;
            }
        }
    }

    fn emit(self: *Session, kind: PassKind) void {
        stdio.out.print("watch {s} received={d} sent={d} requested={d} reused={d}\n", .{
            @tagName(kind),
            self.counts.received,
            self.counts.sent,
            self.counts.requested,
            self.counts.reused,
        });
        stdio.out.flush();
        self.counts = .{};
    }

    fn receiveOne(self: *Session, mode: ResponseMode) !?wire.Message {
        const message = try self.nextMessage(receive_poll_ms) orelse return null;
        return self.handleMessage(message, mode);
    }

    fn serviceOne(self: *Session, timeout_ms: u32) !bool {
        const message = try self.nextMessage(timeout_ms) orelse return false;
        _ = try self.handleMessage(message, .reject);
        return true;
    }

    fn nextMessage(self: *Session, timeout_ms: u32) !?wire.Message {
        const result = self.inbox.next(timeout_ms) catch |err| switch (err) {
            error.EndOfStream => return error.RemoteClosed,
            else => |other| return other,
        };
        try self.maintainReceive(result != null);
        return result;
    }

    fn nextWake(self: *Session, readiness_fd: posix.fd_t, timeout_ms: u32) !Wake {
        const result = self.inbox.nextOrReadable(
            timeout_ms,
            readiness_fd,
        ) catch |err| switch (err) {
            error.EndOfStream => return error.RemoteClosed,
            else => |other| return other,
        };
        try self.maintainReceive(result == .message);
        return result;
    }

    fn maintainReceive(self: *Session, received: bool) !void {
        const now: Timestamp = .now(self.io, .awake);
        if (received) self.last_message = now;
        try self.maintain(now);
    }

    fn maintain(self: *Session, now: Timestamp) !void {
        if (self.last_message.durationTo(now).toSeconds() >= peer_stall_seconds) {
            return error.PeerStalled;
        }
        if (self.last_ping.durationTo(now).toSeconds() < ping_interval_seconds) return;
        try wire.send(self.channel.writer, .MESSAGE_TYPE_PING, bep.Ping{});
        self.last_ping = now;
    }

    fn fastEchoCandidate(
        self: *const Session,
        kind: bep.messages.MessageType,
        files: []const FileInfo,
    ) bool {
        if (kind != .MESSAGE_TYPE_INDEX_UPDATE) return false;
        if (files.len != 1) return false;
        if (self.dirty) return false;
        if (self.fast.echo_received) return false;
        if (self.fast.baseline == null) return false;
        if (self.stamp == null) return false;
        if (!self.fastLinkReady()) return false;
        const name = self.fast.previousName() orelse return false;
        return mem.eql(u8, files[0].name, name);
    }

    fn handleMessage(self: *Session, message: wire.Message, mode: ResponseMode) !?wire.Message {
        errdefer {
            self.stamp = null;
            self.fast.clear();
            self.wake_armed = false;
        }
        var fixed: FixedBufferAllocator = .init(self.decode_storage);
        const decode = fixed.allocator();
        switch (message.kind) {
            .MESSAGE_TYPE_INDEX, .MESSAGE_TYPE_INDEX_UPDATE => {
                if (self.stamp) |*stamp| {
                    try stamp.check(self.io, self.owner.state, self.currentHistory());
                }
                const view = try sync_session.decodeIndex(message, decode);
                const preserve_echo = self.fastEchoCandidate(message.kind, view.files);
                if (!preserve_echo) self.fast.clear();
                self.full_batch_pending = batchMayContinue(view.files);
                fixed.reset();
                const mark = self.owner.work.fixed.end_index;
                const saved_scratch = self.currentHistory().object_scratch;
                defer {
                    self.currentHistory().object_scratch = saved_scratch;
                    self.owner.work.rewind(mark);
                }
                const count = try watch_protocol.accept(
                    &self.link,
                    self.currentHistory(),
                    self.owner.folder,
                    message,
                    fixed.allocator(),
                );
                // A null stamp marks an interleaved reconcile, whose post-sweep
                // capture will include both local and incoming mutations.
                if (self.stamp != null) {
                    self.stamp = try .capture(
                        self.io,
                        self.owner.state,
                        self.currentHistory(),
                    );
                }
                if (preserve_echo) {
                    assert(count == 1);
                    self.fast.echo_received = true;
                }
                self.counts.received = math.add(
                    u64,
                    self.counts.received,
                    @intCast(count),
                ) catch return error.StatsOverflow;
                self.dirty = true;
            },
            .MESSAGE_TYPE_REQUEST => {
                const request = try session.decodeBody(bep.Request, decode, message.body);
                var block_storage: [64]bep.messages.BlockInfo = undefined;
                var selected: [1]FileInfo = undefined;
                const files: []const FileInfo = if (self.advertised.find(
                    request.name,
                    &block_storage,
                )) |file| blk: {
                    selected[0] = file;
                    break :blk &selected;
                } else &.{};
                try self.channel.serveWatch(
                    decode,
                    self.io,
                    self.owner.share,
                    files,
                    request,
                );
            },
            .MESSAGE_TYPE_CLUSTER_CONFIG => {
                const config = try session.decodeBody(bep.ClusterConfig, decode, message.body);
                try session.authorizeFolder(
                    &config,
                    self.owner.local_id,
                    self.owner.peer_id,
                    self.owner.folder,
                );
            },
            .MESSAGE_TYPE_PING => _ = try session.decodeBody(bep.Ping, decode, message.body),
            .MESSAGE_TYPE_CLOSE => return error.RemoteClosed,
            .MESSAGE_TYPE_RESPONSE => return mode.dispatch(message),
            .MESSAGE_TYPE_DOWNLOAD_PROGRESS => {},
        }
        return null;
    }

    fn initialGeneration(self: *Session) !u64 {
        try self.acquireLock();
        defer self.releaseLock();
        return self.owner.generation();
    }

    fn acquireLock(self: *Session) !void {
        assert(!self.locked);
        try self.owner.lock_file.lock(self.io, .exclusive);
        self.locked = true;
    }

    fn acquireLockWhileServing(self: *Session) !void {
        assert(!self.locked);
        while (!try self.owner.lock_file.tryLock(self.io, .exclusive)) {
            _ = try self.serviceOne(lock_receive_poll_ms);
        }
        self.locked = true;
    }

    fn acquirePass(self: *Session) !void {
        try self.acquireLockWhileServing();
        errdefer self.releaseLock();
        const current = try self.owner.generation();
        if (current != self.local_generation) return error.WatchGenerationChanged;
    }

    fn releaseLock(self: *Session) void {
        if (!self.locked) return;
        self.owner.lock_file.unlock(self.io);
        self.locked = false;
    }

    fn closeHistory(self: *Session) void {
        self.wake_armed = false;
        self.fast.clear();
        self.stamp = null;
        if (self.history) |*history| {
            history.dropScratch();
            history.deinit();
        }
        self.history = null;
    }

    fn resetWork(self: *Session) void {
        if (self.history) |*history| history.dropScratch();
        self.owner.work.reset();
    }

    fn currentHistory(self: *Session) *History {
        return &self.history.?;
    }
};

fn isPassRetryable(err: anyerror) bool {
    return switch (err) {
        error.ResponseCodeError,
        error.DeletedParent,
        error.MissingParent,
        => true,
        else => false,
    };
}

fn batchMayContinue(files: []const FileInfo) bool {
    if (files.len >= stock_batch_files) return true;
    var block_count: u32 = 0;
    for (files) |file| {
        if (file.blocks.len >= stock_batch_blocks) return true;
        block_count += @intCast(file.blocks.len);
        if (block_count >= stock_batch_blocks) return true;
    }
    return false;
}

/// Run one connection until it closes or must be replaced. The caller owns the
/// retry loop and must discard the TLS stream after every returned error.
pub fn run(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    owner: *Folder,
) !void {
    var watch: Session = try .init(
        gpa,
        io,
        reader,
        writer,
        owner,
    );
    watch.inbox.init(io, reader, watch.inbox_storage);
    defer watch.deinit();

    try watch.openInitial();
    while (watch.link.received_through < watch.link.peer_max) {
        _ = try watch.serviceOne(receive_poll_ms);
    }
    try watch.acquirePass();
    watch.resetWork();
    try watch.reconcileWithRetry(null);
    watch.emit(.ready);

    while (true) {
        try watch.drainBetweenPasses();
        try watch.tick();
        watch.emit(.tick);
    }
}

/// Block-fetch entry point. The response borrows Inbox storage and remains
/// valid until the next invocation; interleaved decoding uses decode_storage.
fn fetchReceive(context: *anyopaque, gpa: Allocator) anyerror!wire.Message {
    _ = gpa;
    const self: *Session = @ptrCast(@alignCast(context));
    const started: Timestamp = .now(self.io, .awake);
    while (true) {
        const response = try self.receiveOne(.deliver);
        const now: Timestamp = .now(self.io, .awake);
        try checkResponseDeadline(started, now);
        if (response) |message| return message;
    }
}

/// Non-response traffic keeps last_message fresh, so the next response needs
/// its own monotonic budget to bound an otherwise open-ended wait.
fn checkResponseDeadline(started: Timestamp, now: Timestamp) !void {
    if (started.durationTo(now).toSeconds() < peer_stall_seconds) return;
    return error.PeerStalled;
}

fn wakeReceiveTimeout(now: Timestamp, deadline: Timestamp) u32 {
    const remaining_ns = now.durationTo(deadline).toNanoseconds();
    if (remaining_ns <= wake_receive_min_ms * std.time.ns_per_ms) return wake_receive_min_ms;
    const rounded_ms = @divCeil(remaining_ns, std.time.ns_per_ms);
    return @intCast(@min(@as(i64, receive_poll_ms), rounded_ms));
}

test "only stale responses and incomplete remote views retry" {
    try testing.expect(isPassRetryable(error.ResponseCodeError));
    try testing.expect(isPassRetryable(error.DeletedParent));
    try testing.expect(isPassRetryable(error.MissingParent));
    try testing.expect(!isPassRetryable(error.BlockHashMismatch));
    try testing.expect(!isPassRetryable(error.PendingIntent));
    try testing.expect(!isPassRetryable(error.OutOfMemory));
}

const test_local_id: [32]u8 = testingx.hex(
    "0101010101010101010101010101010101010101010101010101010101010101",
)[0..32].*;
const test_peer_id: [32]u8 = testingx.hex(
    "0202020202020202020202020202020202020202020202020202020202020202",
)[0..32].*;
const test_pass_storage_size: u32 = 8 * 1024 * 1024;
const test_scratch_size: u32 = 8 * 1024;

fn lockFileOptions() Io.Dir.CreateFileOptions {
    return .{
        .read = true,
        .truncate = false,
        .exclusive = false,
        .lock = .none,
        .lock_nonblocking = false,
        .permissions = .default_file,
        .resolve_beneath = true,
    };
}

fn initTestOwner(owner: *Folder, state: Io.Dir, share: Io.Dir) !void {
    const watch_file = try state.createFile(testing.io, "watch.lock", lockFileOptions());
    errdefer watch_file.close(testing.io);
    if (!try watch_file.tryLock(testing.io, .exclusive)) return error.WatchLocked;
    errdefer watch_file.unlock(testing.io);
    const edit_file = try state.createFile(testing.io, "edit.lock", lockFileOptions());
    errdefer edit_file.close(testing.io);
    const folder = try testing.allocator.dupe(u8, "interop");
    errdefer testing.allocator.free(folder);
    var storage: watch_memory.Storage = .init(testing.allocator, test_pass_storage_size);
    errdefer storage.deinit();
    var work: watch_memory.Workspace = try .init(testing.allocator, test_pass_storage_size);
    errdefer work.deinit(testing.allocator);
    owner.* = .{
        .gpa = testing.allocator,
        .io = testing.io,
        .local_id = test_local_id,
        .peer_id = test_peer_id,
        .folder = folder,
        .share = share,
        .state = state,
        .monitor = null,
        .lock_file = edit_file,
        .watch_lock_file = watch_file,
        .storage = storage,
        .work = work,
    };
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

fn findAdvertisedRow(
    snapshot: *const advertised_mod.Snapshot,
    name: []const u8,
    block_storage: *[64]bep.messages.BlockInfo,
) !FileInfo {
    return snapshot.find(name, block_storage) orelse error.TestUnexpectedResult;
}

fn expectBackingCurrent(active: *Session) !void {
    if (active.stamp) |*stamp| {
        return stamp.check(active.io, active.owner.state, active.currentHistory());
    }
    return error.TestUnexpectedResult;
}

fn encodeWatchUpdate(
    arena: Allocator,
    previous: i64,
    last: i64,
    files: []const FileInfo,
) !wire.Message {
    var encoded: Io.Writer.Allocating = .init(testing.allocator);
    defer encoded.deinit();
    const wire_storage = try testing.allocator.alloc(bep.messages.FileInfo, files.len);
    defer testing.allocator.free(wire_storage);
    try wire.send(&encoded.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = metadata.toBatch(wire_storage, files),
        .prev_sequence = previous,
        .last_sequence = last,
    });
    var reader: Io.Reader = .fixed(encoded.written());
    return wire.receive(&reader, arena);
}

fn requireLinux() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
}

const TestWatch = struct {
    state: testing.TmpDir,
    share: testing.TmpDir,
    owner: Folder,
    reader: Io.Reader,
    writer: Io.Writer.Allocating,
    inbox_storage: []u8,
    decode_storage: []u8,
    session: Session,

    fn init(self: *TestWatch) !void {
        self.state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer self.state.cleanup();
        self.share = testing.tmpDir(.{ .access_sub_paths = true, .iterate = true });
        errdefer self.share.cleanup();
        try self.share.dir.createDirPath(testing.io, ".stfolder");
        try initTestOwner(&self.owner, self.state.dir, self.share.dir);
        errdefer self.owner.deinit();
        self.reader = .fixed("");
        self.writer = .init(testing.allocator);
        errdefer self.writer.deinit();
        self.inbox_storage = try testing.allocator.alloc(u8, test_scratch_size);
        errdefer testing.allocator.free(self.inbox_storage);
        self.decode_storage = try testing.allocator.alloc(u8, test_scratch_size);
        errdefer testing.allocator.free(self.decode_storage);
        self.session = .{
            .gpa = testing.allocator,
            .io = testing.io,
            .owner = &self.owner,
            .inbox_storage = self.inbox_storage,
            .decode_storage = self.decode_storage,
            .inbox = undefined,
            .channel = .init(&self.reader, &self.writer.writer, self.owner.folder),
            .history = null,
            .stamp = null,
            .locked = false,
            .link = .{
                .peer_index_id = 1,
                .peer_max = 0,
                .received_through = 0,
                .sent_through = 0,
                .full_send = true,
                .full_receive = false,
                .full_snapshot = false,
            },
            .local_generation = 0,
            .advertised = .empty,
            .full_batch_pending = false,
            .counts = .{},
            .dirty = false,
            .wake_armed = false,
            .last_message = .zero,
            .last_ping = .zero,
            .fast = .{},
        };
        self.session.inbox.init(testing.io, &self.reader, self.inbox_storage);
    }

    fn enableMonitor(self: *TestWatch) !void {
        var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const length = try self.share.dir.realPath(testing.io, &buffer);
        try self.owner.enableMonitor(buffer[0..length]);
    }

    fn deinit(self: *TestWatch) void {
        self.session.deinit();
        self.owner.deinit();
        self.writer.deinit();
        self.state.cleanup();
        self.share.cleanup();
        self.* = undefined;
    }

    /// Establish the post-ready state of one clean session.
    fn prepareFirstPass(self: *TestWatch) !void {
        const active = &self.session;
        active.history = try self.owner.openHistory(self.owner.work.allocator());
        try self.owner.lock_file.lock(testing.io, .exclusive);
        active.locked = true;
        active.local_generation = try self.owner.generation();
        active.resetWork();
        try active.reconcilePass(.{ .full = null });
        active.counts = .{};
        try testing.expectEqual(@as(usize, 0), self.owner.work.fixed.end_index);
    }

    /// Enable the monitor and complete the first clean baseline scan.
    fn startBaseline(self: *TestWatch, now: Timestamp) !void {
        try self.enableMonitor();
        try self.prepareFirstPass();
        const writer_length = self.writer.written().len;
        const storage_live = self.owner.storage.live;
        try self.session.tickAt(now);
        try testing.expect(!self.session.locked);
        try testing.expect(self.session.history != null);
        try testing.expectEqual(writer_length, self.writer.written().len);
        try testing.expectEqual(@as(usize, 0), self.owner.work.fixed.end_index);
        try testing.expectEqual(storage_live, self.owner.storage.live);
    }

    /// Install matching durable peer rows and reconcile them into a baseline.
    fn seedRemoteBaseline(self: *TestWatch) !void {
        const active = &self.session;
        try active.acquirePass();
        errdefer active.releaseLock();
        active.resetWork();
        const local = try active.currentHistory().load();
        const remote = try active.owner.work.allocator().alloc(FileInfo, local.len);
        for (local, remote, 0..) |row, *copy, index| {
            copy.* = row;
            copy.sequence = @intCast(index + 1);
        }
        const last: i64 = @intCast(remote.len);
        try mirror.replace(active.currentHistory(), 1, last, remote);
        active.link.received_through = last;
        active.link.peer_max = last;
        try active.reconcilePass(.{ .full = null });
        active.counts = .{};
        try testing.expect(active.fast.baseline != null);
        try expectBackingCurrent(active);
    }

    /// Accept the durable peer echo of one current local row.
    fn acceptLocalEcho(self: *TestWatch, name: []const u8) !void {
        const active = &self.session;
        const cursor = mirror.cursor(active.currentHistory()) orelse {
            return error.TestUnexpectedResult;
        };
        const previous: i64 = @intCast(cursor.sequence);
        var echo = (try active.currentHistory().lookup(0, name)) orelse {
            return error.TestUnexpectedResult;
        };
        echo.sequence = previous + 1;
        var messages: std.heap.ArenaAllocator = .init(testing.allocator);
        defer messages.deinit();
        const message = try encodeWatchUpdate(
            messages.allocator(),
            previous,
            echo.sequence,
            &.{echo},
        );
        _ = try active.handleMessage(message, .reject);
    }

    /// Reopen the durable store and verify both selected rows survive.
    fn expectDurableReopen(
        self: *TestWatch,
        name: []const u8,
        local_sequence: i64,
        remote_sequence: i64,
    ) !void {
        const active = &self.session;
        try active.renewHistory();
        defer active.releaseLock();
        const local = (try active.currentHistory().lookup(0, name)) orelse {
            return error.TestUnexpectedResult;
        };
        const remote = (try active.currentHistory().lookup(1, name)) orelse {
            return error.TestUnexpectedResult;
        };
        try testing.expectEqualStrings(name, local.name);
        try testing.expectEqualStrings(name, remote.name);
        try testing.expectEqual(local_sequence, local.sequence);
        try testing.expectEqual(remote_sequence, remote.sequence);
        try scan.validate(local);
        try scan.validate(remote);
    }

    /// Assert one quiet tick leaves the advertised state and lock untouched.
    fn expectQuietTick(self: *TestWatch, now: Timestamp) !void {
        const active = &self.session;
        const writer_length = self.writer.written().len;
        const advertised_count = active.advertised.count();
        const storage_live = active.owner.storage.live;
        const counts = active.counts;
        try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
        const last_scan = if (active.owner.monitor) |*monitor| monitor.last_scan else null;
        try active.tickAt(now);
        try testing.expect(!active.locked);
        try testing.expect(active.history != null);
        try testing.expectEqual(writer_length, self.writer.written().len);
        try testing.expectEqual(advertised_count, active.advertised.count());
        try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
        try testing.expectEqual(storage_live, active.owner.storage.live);
        try testing.expectEqual(counts, active.counts);
        const after_scan = if (active.owner.monitor) |*monitor| monitor.last_scan else null;
        try testing.expect(last_scan != null);
        try testing.expect(after_scan != null);
        try testing.expect(after_scan.?.compare(.eq, last_scan.?));
    }
};

test "fast overwrite and matching echo skip scoped reconciliation" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline_time: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline_time);
    try harness.seedRemoteBaseline();
    try harness.expectQuietTick(baseline_time);
    try testing.expect(active.monitorReadinessFd() != null);
    var old_blocks: [64]bep.messages.BlockInfo = undefined;
    const old = try findAdvertisedRow(&active.advertised, "file.txt", &old_blocks);
    const old_hash: [32]u8 = old.blocks[0].hash[0..32].*;
    const writer_before = harness.writer.written().len;

    try writeTestFile(harness.share.dir, "file.txt", "different");
    try active.tickAt(baseline_time.addDuration(.fromSeconds(2)));
    try testing.expectEqual(@as(u8, 1), active.fast.fast_count);
    try testing.expectEqual(old.sequence + 1, active.fast.baseline.?.sequence);
    try testing.expectEqualStrings("file.txt", active.fast.previousName().?);
    try testing.expect(!active.fast.echo_received);
    try testing.expect(active.wake_armed);
    try testing.expect(active.monitorReadinessFd() == null);
    try testing.expect(!active.dirty);
    try testing.expect(!active.locked);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expectEqual(@as(u64, 1), active.counts.sent);
    try testing.expect(harness.writer.written().len > writer_before);
    var new_blocks: [64]bep.messages.BlockInfo = undefined;
    const current = try findAdvertisedRow(&active.advertised, "file.txt", &new_blocks);
    const new_hash: [32]u8 = current.blocks[0].hash[0..32].*;
    try testing.expectEqual(old.sequence + 1, current.sequence);
    try testing.expectEqual(@as(i64, 9), current.size);
    try testing.expect(!mem.eql(u8, &old_hash, &new_hash));

    // The replacement owns its name and hashes after every work byte is reused.
    @memset(active.owner.work.fixed.buffer, 0xa5);
    var independent_blocks: [64]bep.messages.BlockInfo = undefined;
    const independent = try findAdvertisedRow(
        &active.advertised,
        "file.txt",
        &independent_blocks,
    );
    try testing.expectEqualStrings("file.txt", independent.name);
    try testing.expectEqualSlices(u8, &new_hash, independent.blocks[0].hash);
    const before_echo = active.fast.baseline.?;
    const previous_remote_size = active.fast.previous_remote_size;
    active.counts = .{};
    try harness.acceptLocalEcho("file.txt");
    try testing.expect(active.dirty);
    try testing.expect(active.fast.echo_received);
    try testing.expect(active.monitorReadinessFd() == null);
    const pack_end = active.currentHistory().pack.end;
    const writer_echo = harness.writer.written().len;

    try active.tickAt(baseline_time.addDuration(.fromSeconds(4)));
    try testing.expect(!active.dirty);
    try testing.expect(!active.fast.echo_received);
    try testing.expect(active.fast.previousName() == null);
    try testing.expectEqual(@as(u8, 1), active.fast.fast_count);
    try testing.expectEqual(before_echo.sequence, active.fast.baseline.?.sequence);
    try testing.expectEqual(
        before_echo.remote_bytes - previous_remote_size + @as(u64, 9),
        active.fast.baseline.?.remote_bytes,
    );
    try testing.expectEqual(pack_end, active.currentHistory().pack.end);
    try testing.expectEqual(writer_echo, harness.writer.written().len);
    try testing.expectEqual(@as(u64, 1), active.counts.received);
    try testing.expectEqual(@as(u64, 0), active.counts.sent);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try expectBackingCurrent(active);
    try testing.expect(active.wake_armed);
    try testing.expect(active.monitorReadinessFd() != null);
}

test "wake readiness waits for quiet after ordinary and full work" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline);
    try harness.seedRemoteBaseline();
    try testing.expect(active.monitorReadinessFd() == null);

    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(2)));
    try testing.expect(active.wake_armed);
    try testing.expect(active.monitorReadinessFd() != null);
    active.dirty = true;
    try testing.expect(active.monitorReadinessFd() == null);
    active.dirty = false;
    active.full_batch_pending = true;
    try testing.expect(active.monitorReadinessFd() == null);
    active.full_batch_pending = false;
    try testing.expect(active.monitorReadinessFd() != null);

    try writeTestFile(harness.share.dir, "first.txt", "first");
    try active.tickAt(baseline.addDuration(.fromSeconds(4)));
    try testing.expect(!active.wake_armed);
    try testing.expect(active.monitorReadinessFd() == null);
    try writeTestFile(harness.share.dir, "second.txt", "second");
    try active.tickAt(baseline.addDuration(.fromSeconds(6)));
    try testing.expect(!active.wake_armed);
    try testing.expect(active.monitorReadinessFd() == null);

    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(8)));
    try testing.expect(active.monitorReadinessFd() != null);
    try active.tickAt(baseline.addDuration(.fromSeconds(301)));
    try testing.expect(!active.wake_armed);
    try testing.expect(active.monitorReadinessFd() == null);
    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(302)));
    try testing.expect(active.monitorReadinessFd() != null);
    active.closeHistory();
    try testing.expect(!active.wake_armed);
}

test "one hinted create rejects the overwrite shortcut and uses scoped reconcile" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline_time: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline_time);
    try harness.seedRemoteBaseline();
    const writer_before = harness.writer.written().len;

    try writeTestFile(harness.share.dir, "new.txt", "new contents");
    try active.tickAt(baseline_time.addDuration(.fromSeconds(2)));
    try testing.expectEqual(@as(u8, 0), active.fast.fast_count);
    try testing.expect(active.fast.previousName() == null);
    try testing.expect(active.fast.baseline != null);
    try testing.expectEqual(@as(u64, 1), active.counts.sent);
    try testing.expect(harness.writer.written().len > writer_before);
    try testing.expectEqual(@as(usize, 2), active.advertised.count());
    var blocks_storage: [64]bep.messages.BlockInfo = undefined;
    const created = try findAdvertisedRow(&active.advertised, "new.txt", &blocks_storage);
    try testing.expectEqual(@as(i64, 12), created.size);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try expectBackingCurrent(active);
}

test "a second unrelated inbound batch invalidates echo eligibility" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try writeTestFile(harness.share.dir, "other.txt", "other");
    const active = &harness.session;
    const baseline_time: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline_time);
    try harness.seedRemoteBaseline();
    try writeTestFile(harness.share.dir, "file.txt", "different");
    try active.tickAt(baseline_time.addDuration(.fromSeconds(2)));
    try testing.expectEqual(@as(u8, 1), active.fast.fast_count);
    active.counts = .{};
    const writer_before = harness.writer.written().len;

    try harness.acceptLocalEcho("file.txt");
    try testing.expect(active.fast.echo_received);
    try testing.expect(active.fast.baseline != null);
    try harness.acceptLocalEcho("other.txt");
    try testing.expect(active.dirty);
    try testing.expect(!active.fast.echo_received);
    try testing.expect(active.fast.baseline == null);
    try testing.expect(active.fast.previousName() == null);

    try active.tickAt(baseline_time.addDuration(.fromSeconds(4)));
    try testing.expect(!active.dirty);
    try testing.expect(active.fast.baseline != null);
    try testing.expectEqual(@as(u8, 0), active.fast.fast_count);
    try testing.expectEqual(@as(u64, 2), active.counts.received);
    try testing.expectEqual(@as(u64, 0), active.counts.sent);
    try testing.expectEqual(writer_before, harness.writer.written().len);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try expectBackingCurrent(active);
}

test "a failed fast announcement preserves the previous advertisement" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline_time: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline_time);
    try harness.seedRemoteBaseline();
    var old_blocks: [64]bep.messages.BlockInfo = undefined;
    const old = try findAdvertisedRow(&active.advertised, "file.txt", &old_blocks);
    const old_hash: [32]u8 = old.blocks[0].hash[0..32].*;
    const writer_before = harness.writer.written().len;
    var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var failed_writer: Io.Writer.Allocating = .init(failing.allocator());
    defer failed_writer.deinit();
    const saved_writer = active.channel.writer;
    active.channel.writer = &failed_writer.writer;

    try writeTestFile(harness.share.dir, "file.txt", "different");
    try testing.expectError(
        error.WriteFailed,
        active.tickAt(baseline_time.addDuration(.fromSeconds(2))),
    );
    try testing.expect(failing.has_induced_failure);
    active.channel.writer = saved_writer;
    try testing.expect(!active.locked);
    try testing.expect(active.stamp == null);
    try testing.expect(active.fast.baseline == null);
    try testing.expect(active.fast.previousName() == null);
    try testing.expectEqual(@as(u8, 0), active.fast.fast_count);
    try testing.expectEqual(writer_before, harness.writer.written().len);
    var current_blocks: [64]bep.messages.BlockInfo = undefined;
    const current = try findAdvertisedRow(&active.advertised, "file.txt", &current_blocks);
    try testing.expectEqual(old.sequence, current.sequence);
    try testing.expectEqual(old.size, current.size);
    try testing.expectEqualSlices(u8, &old_hash, current.blocks[0].hash);
    const durable = (try active.currentHistory().lookup(0, "file.txt")).?;
    try testing.expectEqual(old.sequence + 1, durable.sequence);
    try testing.expectEqual(@as(i64, 9), durable.size);
}

test "thirty-second fast echo resumes ordinary reconciliation and sweep" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline_time: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline_time);
    try harness.seedRemoteBaseline();

    for (0..fast_overwrite_max) |index| {
        const payload = if (index % 2 == 0) "a" else "b";
        const seconds: i64 = @intCast(index * 2 + 2);
        const edit_time = baseline_time.addDuration(.fromSeconds(seconds));
        try writeTestFile(harness.share.dir, "file.txt", payload);
        try active.tickAt(edit_time);
        try testing.expectEqual(@as(u8, @intCast(index + 1)), active.fast.fast_count);
        try harness.acceptLocalEcho("file.txt");
        const before_sweep = active.currentHistory().pack.end;
        try active.tickAt(edit_time.addDuration(.fromSeconds(1)));
        if (index + 1 == fast_overwrite_max) {
            try testing.expectEqual(@as(u8, 0), active.fast.fast_count);
            try testing.expect(active.currentHistory().pack.end < before_sweep);
            const view = active.currentHistory().store.view();
            const local_digest = view.get("file.txt", 0).?.revision.block_hash;
            const remote_digest = view.get("file.txt", 1).?.revision.block_hash;
            try testing.expectEqual(local_digest, remote_digest);
            try testing.expectEqual(@as(usize, 1), active.currentHistory().pack.count());
        } else {
            try testing.expectEqual(@as(u8, @intCast(index + 1)), active.fast.fast_count);
        }
    }
    try testing.expect(active.fast.baseline != null);
    try testing.expect(active.fast.previousName() == null);
    try testing.expect(!active.dirty);
    try harness.expectDurableReopen("file.txt", 1 + fast_overwrite_max, 1 + fast_overwrite_max);
}

test "one MiB pack growth forces reconciliation and reclaims the record" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline_time: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline_time);
    try harness.seedRemoteBaseline();
    const payload_size: usize = @intCast(fast_pack_growth_bytes - pack_mod.header_size);
    const payload = try testing.allocator.alloc(u8, payload_size);
    defer testing.allocator.free(payload);
    @memset(payload, 0x5a);
    const baseline_end = active.fast.pack_end;
    const garbage = try active.currentHistory().pack.put(payload);
    try active.currentHistory().pack.sync();
    try testing.expectEqual(
        fast_pack_growth_bytes,
        active.currentHistory().pack.end - baseline_end,
    );
    active.stamp = try .capture(active.io, active.owner.state, active.currentHistory());
    const before_sweep = active.currentHistory().pack.end;

    try writeTestFile(harness.share.dir, "file.txt", "different");
    try active.tickAt(baseline_time.addDuration(.fromSeconds(2)));
    try testing.expectEqual(@as(u8, 0), active.fast.fast_count);
    try testing.expect(active.fast.baseline != null);
    try testing.expect(active.currentHistory().pack.end < before_sweep);
    try testing.expect(!active.currentHistory().pack.contains(garbage));
    try testing.expectEqual(@as(usize, 2), active.currentHistory().pack.count());
    try harness.expectDurableReopen("file.txt", 2, 1);
}

test "pack headroom boundary falls back before writing and then sweeps" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline_time: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline_time);
    try harness.seedRemoteBaseline();
    const garbage_payload: [4096]u8 = @splat(0x5a);
    const garbage = try active.currentHistory().pack.put(&garbage_payload);
    try active.currentHistory().pack.sync();
    active.stamp = try .capture(active.io, active.owner.state, active.currentHistory());
    try writeTestFile(harness.share.dir, "file.txt", "different");
    try active.acquirePass();
    errdefer active.releaseLock();
    active.resetWork();

    {
        const history = active.currentHistory();
        const actual_end = history.pack.end;
        const actual_baseline_end = active.fast.pack_end;
        defer {
            history.pack.end = actual_end;
            active.fast.pack_end = actual_baseline_end;
        }
        history.pack.end = pack_mod.max_bytes - fast_pack_headroom_bytes;
        active.fast.pack_end = history.pack.end;
        try testing.expect(active.fastEligible());
        history.pack.end += 1;
        active.fast.pack_end = history.pack.end;
        try testing.expect(!active.fastEligible());
        try testing.expect(!try active.fastOverwritePass(&.{"file.txt"}));
    }

    try active.reconcilePass(.{ .scoped = &.{"file.txt"} });
    try testing.expectEqual(@as(u8, 0), active.fast.fast_count);
    try testing.expect(active.fast.baseline != null);
    try testing.expect(!active.currentHistory().pack.contains(garbage));
    try testing.expectEqual(@as(usize, 2), active.currentHistory().pack.count());
    try harness.expectDurableReopen("file.txt", 2, 1);
}

test "unchanged idle ticks keep persistent history without work growth" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    const storage_live = active.owner.storage.live;
    const writer_length = harness.writer.written().len;
    const advertised_count = active.advertised.count();

    for (0..2) |_| {
        try active.tick();
        try testing.expect(!active.locked);
        try testing.expect(active.history != null);
        try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
        try testing.expectEqual(storage_live, active.owner.storage.live);
        try testing.expectEqual(writer_length, harness.writer.written().len);
        try testing.expectEqual(advertised_count, active.advertised.count());
        try testing.expectEqual(Counts{}, active.counts);
    }
}

test "scoped pass retains History journal stats across successful passes" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    const journal_bytes = active.currentHistory().store.stats.journal_bytes;
    try testing.expect(journal_bytes > 0);
    try expectBackingCurrent(active);

    // A no-change scoped pass writes no journal records. Retaining the
    // logical write total proves that it did not reopen and reset Store.stats.
    try active.acquirePass();
    errdefer active.releaseLock();
    active.resetWork();
    try active.scopedPass(&.{}, .now(testing.io, .awake));

    try testing.expect(!active.locked);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expectEqual(journal_bytes, active.currentHistory().store.stats.journal_bytes);
    try expectBackingCurrent(active);

    // Without a stamp the same no-change pass conservatively reopens History.
    active.stamp = null;
    try active.acquirePass();
    active.resetWork();
    try active.scopedPass(&.{}, .now(testing.io, .awake));
    try testing.expectEqual(@as(u64, 0), active.currentHistory().store.stats.journal_bytes);
    try expectBackingCurrent(active);
}

test "changed local tick reuses work observation and replaces the snapshot" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    var old_blocks: [64]bep.messages.BlockInfo = undefined;
    const old = try findAdvertisedRow(&active.advertised, "file.txt", &old_blocks);
    try testing.expectEqual(@as(i64, 1), old.sequence);
    const writer_length = harness.writer.written().len;
    try writeTestFile(harness.share.dir, "file.txt", "diff");

    try active.tick();
    try testing.expect(!active.locked);
    try testing.expect(active.history != null);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(usize, 1), active.advertised.count());
    var new_blocks: [64]bep.messages.BlockInfo = undefined;
    const current = try findAdvertisedRow(&active.advertised, "file.txt", &new_blocks);
    try testing.expectEqualStrings("file.txt", current.name);
    try testing.expectEqual(@as(i64, 4), current.size);
    try testing.expectEqual(@as(i64, 2), current.sequence);
    try testing.expectEqual(@as(i64, 2), active.link.sent_through);
    try testing.expectEqual(@as(u64, 1), active.counts.sent);
    try testing.expectEqual(@as(u64, 0), active.counts.received);
    try testing.expectEqual(@as(u64, 0), active.counts.requested);
    try testing.expectEqual(@as(u64, 0), active.counts.reused);
}

test "dirty remote tick stays on the normal path" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    const writer_length = harness.writer.written().len;
    active.dirty = true;

    try active.tick();
    try testing.expect(!active.locked);
    try testing.expect(!active.dirty);
    try testing.expect(active.history != null);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    var blocks_storage: [64]bep.messages.BlockInfo = undefined;
    const current = try findAdvertisedRow(&active.advertised, "file.txt", &blocks_storage);
    try testing.expectEqualStrings("file.txt", current.name);
    try testing.expectEqual(@as(i64, 1), current.sequence);
    try testing.expectEqual(writer_length, harness.writer.written().len);
    try testing.expectEqual(@as(u64, 0), active.counts.sent);
}

test "dirty quiet tick reconciles scoped empty without postponing periodic" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    var external = testing.tmpDir(.{ .access_sub_paths = true });
    defer external.cleanup();
    try writeTestFile(external.dir, "target.txt", "first");
    try external.dir.hardLink(
        "target.txt",
        harness.share.dir,
        "linked.txt",
        testing.io,
        .{ .follow_symlinks = false },
    );
    const active = &harness.session;
    const baseline: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline);
    var advertised_blocks: [64]bep.messages.BlockInfo = undefined;
    const advertised = try findAdvertisedRow(
        &active.advertised,
        "linked.txt",
        &advertised_blocks,
    );
    const first_hash: [32]u8 = advertised.blocks[0].hash[0..32].*;
    const writer_length = harness.writer.written().len;

    // A hardlink write outside the share emits no watcher hint. A dirty quiet
    // tick reconciles the saved rows without scanning the changed link.
    try writeTestFile(external.dir, "target.txt", "other");
    active.dirty = true;
    try active.tickAt(baseline.addDuration(.fromSeconds(2)));
    try testing.expect(!active.locked);
    try testing.expect(!active.dirty);
    try testing.expect(active.history != null);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expectEqual(writer_length, harness.writer.written().len);
    try testing.expectEqual(@as(u64, 0), active.counts.sent);
    var quiet_blocks: [64]bep.messages.BlockInfo = undefined;
    const quiet = try findAdvertisedRow(&active.advertised, "linked.txt", &quiet_blocks);
    try testing.expectEqualSlices(u8, &first_hash, quiet.blocks[0].hash);
    try testing.expectEqual(@as(i64, 1), quiet.sequence);

    // The scoped acknowledgement does not postpone the baseline + 300 s scan.
    try active.tickAt(baseline.addDuration(.fromSeconds(301)));
    try testing.expect(!active.locked);
    try testing.expect(active.history != null);
    var refreshed_blocks: [64]bep.messages.BlockInfo = undefined;
    const refreshed = try findAdvertisedRow(
        &active.advertised,
        "linked.txt",
        &refreshed_blocks,
    );
    try testing.expect(!mem.eql(u8, &first_hash, refreshed.blocks[0].hash));
    try testing.expectEqual(@as(i64, 2), refreshed.sequence);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(u64, 1), active.counts.sent);
}

test "idle tick propagates binding errors and releases the lock" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    try harness.share.dir.deleteDir(testing.io, ".stfolder");

    try testing.expectError(error.FileNotFound, active.tick());
    try testing.expect(!active.locked);
    try testing.expect(active.history != null);
    try testing.expectEqual(@as(usize, 1), active.advertised.count());
}

test "changed tick propagates History reopen errors after releasing the lock" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    try writeTestFile(harness.share.dir, "file.txt", "diff");
    try harness.state.dir.rename(
        "objects",
        harness.state.dir,
        "objects-retired",
        testing.io,
    );

    try testing.expectError(error.FileNotFound, active.tick());
    try testing.expect(!active.locked);
    try testing.expect(active.history == null);
    var blocks_storage: [64]bep.messages.BlockInfo = undefined;
    const previous = try findAdvertisedRow(&active.advertised, "file.txt", &blocks_storage);
    try testing.expectEqual(@as(i64, 1), previous.sequence);
    try testing.expectEqual(@as(i64, 4), previous.size);
}

test "scoped backing failure closes History without announcement" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    const active = &harness.session;
    const baseline: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline);
    const writer_length = harness.writer.written().len;
    // A fresh reopen accepts this metadata, but the retained-handle stamp must not.
    const pack_file = active.currentHistory().pack.file;
    const mode = (try pack_file.stat(testing.io)).permissions.toMode();
    try pack_file.setPermissions(testing.io, .fromMode(mode ^ 0o100));
    try writeTestFile(harness.share.dir, "file.txt", "diff");

    try testing.expectError(
        error.HistoryBackingChanged,
        active.tickAt(baseline.addDuration(.fromSeconds(2))),
    );

    try testing.expect(!active.locked);
    try testing.expect(active.history == null);
    try testing.expect(active.stamp == null);
    try testing.expectEqual(@as(usize, 0), active.owner.storage.live);
    try testing.expectEqual(writer_length, harness.writer.written().len);
    var blocks_storage: [64]bep.messages.BlockInfo = undefined;
    const previous = try findAdvertisedRow(&active.advertised, "file.txt", &blocks_storage);
    try testing.expectEqual(@as(i64, 1), previous.sequence);
    try testing.expectEqual(@as(i64, 4), previous.size);
}

test "snapshot and persistent history survive work overwrite and failed announce" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    var old_blocks: [64]bep.messages.BlockInfo = undefined;
    const old = try findAdvertisedRow(&active.advertised, "file.txt", &old_blocks);
    const old_hash: [32]u8 = old.blocks[0].hash[0..32].*;
    try testing.expectEqual(@as(i64, 1), old.sequence);
    try writeTestFile(harness.share.dir, "file.txt", "different");

    // Store and Pack stay live while every transient work byte is overwritten.
    const storage_live = active.owner.storage.live;
    @memset(active.owner.work.fixed.buffer, 0xa5);
    try testing.expectEqual(storage_live, active.owner.storage.live);
    const saved = try active.currentHistory().load();
    try testing.expectEqual(@as(usize, 1), saved.len);
    try testing.expectEqualStrings("file.txt", saved[0].name);
    try testing.expectEqual(@as(i64, 1), saved[0].sequence);
    try testing.expectEqual(storage_live, active.owner.storage.live);

    // The saved rows are now retired. Reset and overwrite again to prove that
    // the independently advertised view also survives a failed retry.
    active.resetHistoryArena();
    @memset(active.owner.work.fixed.buffer, 0xa5);
    var reset_blocks: [64]bep.messages.BlockInfo = undefined;
    const after_reset = try findAdvertisedRow(&active.advertised, "file.txt", &reset_blocks);
    try testing.expectEqualStrings("file.txt", after_reset.name);
    try testing.expectEqual(@as(i64, 1), after_reset.sequence);
    try testing.expectEqual(@as(i64, 4), after_reset.size);
    try testing.expectEqualSlices(u8, &old_hash, after_reset.blocks[0].hash);

    try active.renewHistory();
    const saved_link = active.link;
    active.link.full_send = false;
    active.link.sent_through = -1;
    const writer_length = harness.writer.written().len;
    try testing.expectError(error.InvalidSequence, active.reconcilePass(.{ .full = null }));
    active.link = saved_link;
    try testing.expect(active.stamp == null);
    try testing.expect(!active.locked);
    try testing.expectEqual(writer_length, harness.writer.written().len);
    var failed_blocks: [64]bep.messages.BlockInfo = undefined;
    const after_failure = try findAdvertisedRow(&active.advertised, "file.txt", &failed_blocks);
    try testing.expectEqual(@as(i64, 1), after_failure.sequence);
    try testing.expectEqual(@as(i64, 4), after_failure.size);
    try testing.expectEqualSlices(u8, &old_hash, after_failure.blocks[0].hash);

    try active.renewHistory();
    try active.reconcileWithRetry(null);
    try expectBackingCurrent(active);
    try testing.expect(!active.locked);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expect(active.owner.storage.live > 0);
    try testing.expect(harness.writer.written().len > writer_length);
    var current_blocks: [64]bep.messages.BlockInfo = undefined;
    const current = try findAdvertisedRow(&active.advertised, "file.txt", &current_blocks);
    try testing.expectEqual(@as(i64, 2), current.sequence);
    try testing.expectEqual(@as(i64, 9), current.size);
    try testing.expect(!mem.eql(u8, &old_hash, current.blocks[0].hash));
}

test "quiet tick skips a missed hardlink write until the periodic rescan" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    var external = testing.tmpDir(.{ .access_sub_paths = true });
    defer external.cleanup();
    try writeTestFile(external.dir, "target.txt", "first");
    try external.dir.hardLink(
        "target.txt",
        harness.share.dir,
        "linked.txt",
        testing.io,
        .{ .follow_symlinks = false },
    );
    const active = &harness.session;
    const baseline: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline);
    var advertised_blocks: [64]bep.messages.BlockInfo = undefined;
    const advertised = try findAdvertisedRow(
        &active.advertised,
        "linked.txt",
        &advertised_blocks,
    );
    try testing.expectEqual(@as(usize, 32), advertised.blocks[0].hash.len);
    const first_hash: [32]u8 = advertised.blocks[0].hash[0..32].*;
    const writer_length = harness.writer.written().len;

    // Writing through a hardlink outside the share emits no event in the
    // watched directory, so only the periodic rescan can observe it.
    try writeTestFile(external.dir, "target.txt", "other");
    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(2)));
    var quiet_blocks: [64]bep.messages.BlockInfo = undefined;
    const quiet = try findAdvertisedRow(&active.advertised, "linked.txt", &quiet_blocks);
    try testing.expectEqualSlices(u8, &first_hash, quiet.blocks[0].hash);
    try testing.expectEqual(@as(i64, 1), quiet.sequence);

    try active.tickAt(baseline.addDuration(.fromSeconds(301)));
    try testing.expect(!active.locked);
    try testing.expect(active.history != null);
    var refreshed_blocks: [64]bep.messages.BlockInfo = undefined;
    const refreshed = try findAdvertisedRow(
        &active.advertised,
        "linked.txt",
        &refreshed_blocks,
    );
    try testing.expect(!mem.eql(u8, &first_hash, refreshed.blocks[0].hash));
    try testing.expectEqual(@as(i64, 2), refreshed.sequence);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(u64, 1), active.counts.sent);
}

test "hinted edit and delete send scoped rows then a quiet tick" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "edit.txt", "old");
    try writeTestFile(harness.share.dir, "gone.txt", "bye");
    const active = &harness.session;
    const baseline: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline);
    const writer_length = harness.writer.written().len;

    try writeTestFile(harness.share.dir, "edit.txt", "new!");
    try harness.share.dir.deleteFile(testing.io, "gone.txt");
    try active.tickAt(baseline.addDuration(.fromSeconds(2)));
    try testing.expect(!active.locked);
    try testing.expect(active.history != null);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(u64, 2), active.counts.sent);
    var edited_blocks: [64]bep.messages.BlockInfo = undefined;
    const edited = try findAdvertisedRow(&active.advertised, "edit.txt", &edited_blocks);
    try testing.expectEqual(@as(i64, 4), edited.size);
    var gone_blocks: [64]bep.messages.BlockInfo = undefined;
    const gone = try findAdvertisedRow(&active.advertised, "gone.txt", &gone_blocks);
    try testing.expect(gone.deleted);

    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(4)));
}

test "hinted hardlink edit falls back to full and replaces the snapshot" {
    try requireLinux();
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "first.txt", "first");
    try harness.share.dir.hardLink(
        "first.txt",
        harness.share.dir,
        "second.txt",
        testing.io,
        .{ .follow_symlinks = false },
    );
    const active = &harness.session;
    const baseline: Timestamp = .now(testing.io, .awake);
    try harness.startBaseline(baseline);
    var old_first_blocks: [64]bep.messages.BlockInfo = undefined;
    const old_first = try findAdvertisedRow(
        &active.advertised,
        "first.txt",
        &old_first_blocks,
    );
    var old_second_blocks: [64]bep.messages.BlockInfo = undefined;
    const old_second = try findAdvertisedRow(
        &active.advertised,
        "second.txt",
        &old_second_blocks,
    );
    try testing.expectEqual(@as(usize, 32), old_first.blocks[0].hash.len);
    const old_hash: [32]u8 = old_first.blocks[0].hash[0..32].*;
    const old_first_sequence = old_first.sequence;
    const old_second_sequence = old_second.sequence;
    const writer_length = harness.writer.written().len;

    try writeTestFile(harness.share.dir, "first.txt", "changed");
    try active.tickAt(baseline.addDuration(.fromSeconds(2)));
    try testing.expect(!active.locked);
    try testing.expect(active.history != null);
    try testing.expectEqual(@as(usize, 0), active.owner.work.fixed.end_index);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(u64, 2), active.counts.sent);
    try expectBackingCurrent(active);

    var new_first_blocks: [64]bep.messages.BlockInfo = undefined;
    const new_first = try findAdvertisedRow(
        &active.advertised,
        "first.txt",
        &new_first_blocks,
    );
    var new_second_blocks: [64]bep.messages.BlockInfo = undefined;
    const new_second = try findAdvertisedRow(
        &active.advertised,
        "second.txt",
        &new_second_blocks,
    );
    try testing.expectEqual(@as(i64, 7), new_first.size);
    try testing.expectEqual(@as(i64, 7), new_second.size);
    try testing.expect(!mem.eql(u8, &old_hash, new_first.blocks[0].hash));
    try testing.expectEqualSlices(u8, new_first.blocks[0].hash, new_second.blocks[0].hash);
    try testing.expect(new_first.sequence > old_first_sequence);
    try testing.expect(new_second.sequence > old_second_sequence);

    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(4)));
}

test "interleaved index accepts preserve caller rows and existing history scratch" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try harness.prepareFirstPass();
    const active = &harness.session;
    active.stamp = null;
    try mirror.replace(active.currentHistory(), 1, 0, &.{});
    active.resetWork();
    active.stamp = try .capture(
        active.io,
        active.owner.state,
        active.currentHistory(),
    );

    const work = active.owner.work.allocator();
    const expected: [64]u8 = @splat(0x5a);
    const caller_rows = try work.dupe(u8, &expected);
    const scratch = try work.alloc(u8, 1024 * 1024);
    active.currentHistory().object_scratch = scratch;
    const caller_end = active.owner.work.fixed.end_index;
    const counters = [_]bep.messages.Counter{.{ .id = 7, .value = 1 }};
    var row: FileInfo = .{
        .name = "remote",
        .deleted = true,
        .version = .{ .counters = &counters },
    };
    var messages: std.heap.ArenaAllocator = .init(testing.allocator);
    defer messages.deinit();

    for (1..3) |sequence| {
        // reconcilePass clears the stamp before any incoming row can interleave.
        if (sequence == 2) active.stamp = null;
        row.sequence = @intCast(sequence);
        const message = try encodeWatchUpdate(
            messages.allocator(),
            @intCast(sequence - 1),
            @intCast(sequence),
            &.{row},
        );
        _ = try active.handleMessage(message, .reject);
        try testing.expectEqual(caller_end, active.owner.work.fixed.end_index);
        try testing.expectEqualSlices(u8, &expected, caller_rows);
        try testing.expectEqual(scratch.ptr, active.currentHistory().object_scratch.?.ptr);
        try testing.expectEqual(scratch.len, active.currentHistory().object_scratch.?.len);
        try testing.expectEqual(@as(i64, @intCast(sequence)), active.link.received_through);
        try testing.expectEqual(@as(u64, @intCast(sequence)), active.counts.received);
        if (sequence == 1) {
            // An accept between passes refreshes the stamp it just validated.
            try expectBackingCurrent(active);
        } else {
            // An interleaved accept leaves capture to the post-sweep pass end.
            try testing.expect(active.stamp == null);
        }
    }
    try testing.expect(active.dirty);
}

test "stock-sized batches extend draining until a later frame or quiet" {
    const full_files: [stock_batch_files]FileInfo = @splat(.{});
    try testing.expect(batchMayContinue(&full_files));
    try testing.expect(!batchMayContinue(full_files[0 .. stock_batch_files - 1]));

    const block_storage: [stock_batch_blocks]bep.messages.BlockInfo = @splat(.{});
    const full_blocks = [_]FileInfo{.{ .blocks = &block_storage }};
    try testing.expect(batchMayContinue(&full_blocks));
    const partial_blocks = [_]FileInfo{.{ .blocks = block_storage[0 .. stock_batch_blocks - 1] }};
    try testing.expect(!batchMayContinue(&partial_blocks));
}

test "unsolicited responses are rejected outside fetchReceive" {
    const message: wire.Message = .{
        .kind = .MESSAGE_TYPE_RESPONSE,
        .body = "abc",
    };
    const delivered = (try ResponseMode.deliver.dispatch(message)) orelse {
        return error.TestUnexpectedResult;
    };
    try testing.expectEqual(.MESSAGE_TYPE_RESPONSE, delivered.kind);
    try testing.expectEqualStrings("abc", delivered.body);
    try testing.expectError(error.ResponseIdMismatch, ResponseMode.reject.dispatch(message));
}

test "wake receive timeout rounds up and avoids zero-duration polls" {
    const deadline: Timestamp = .fromNanoseconds(2_000_000_000);
    try testing.expectEqual(1000, wakeReceiveTimeout(.zero, deadline));
    try testing.expectEqual(1000, wakeReceiveTimeout(.fromNanoseconds(1_000_999_999), deadline));
    try testing.expectEqual(999, wakeReceiveTimeout(.fromNanoseconds(1_001_000_000), deadline));
    try testing.expectEqual(3, wakeReceiveTimeout(.fromNanoseconds(1_997_000_001), deadline));
    try testing.expectEqual(2, wakeReceiveTimeout(.fromNanoseconds(1_998_000_000), deadline));
    try testing.expectEqual(2, wakeReceiveTimeout(.fromNanoseconds(1_999_000_001), deadline));
    try testing.expectEqual(2, wakeReceiveTimeout(deadline, deadline));
}

test "response wait deadline expires at peer_stall_seconds despite traffic" {
    const started: Timestamp = .zero;
    try checkResponseDeadline(started, started.addDuration(.fromSeconds(peer_stall_seconds - 1)));
    try testing.expectError(
        error.PeerStalled,
        checkResponseDeadline(started, started.addDuration(.fromSeconds(peer_stall_seconds))),
    );
    try testing.expectError(
        error.PeerStalled,
        checkResponseDeadline(started, started.addDuration(.fromSeconds(peer_stall_seconds + 1))),
    );
}

test {
    _ = collect;
    _ = Folder;
    _ = inbox;
    _ = mirror;
    _ = watch_protocol;
}
