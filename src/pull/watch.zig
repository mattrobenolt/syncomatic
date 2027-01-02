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

const std = @import("std");
const assert = std.debug.assert;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const Timestamp = Io.Timestamp;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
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
const metadata = @import("metadata.zig");
const FileInfo = metadata.FileInfo;
const mirror = @import("mirror.zig");
const monitor_mod = @import("monitor.zig");
const Plan = monitor_mod.Plan;
const scan = @import("scan.zig");
const session = @import("session.zig");
const sync_engine = @import("sync_engine.zig");
const sync_session = @import("sync_session.zig");
const watch_memory = @import("watch_memory.zig");
const watch_protocol = @import("watch_protocol.zig");
const wire = @import("wire.zig");

const message_memory_size: u32 = 48 * 1024 * 1024;
const receive_poll_ms: u32 = 1000;
const dirty_pass_delay_ms: u32 = 1000;
const idle_pass_delay_ms: u32 = 2000;
const ping_interval_seconds: i64 = 30;
const peer_stall_seconds: i64 = 180;
const pass_retry_wait_ms: u32 = 250;
const pass_retry_timeout_ms: u32 = 30_000;
const stock_batch_files: u32 = 1000;
const stock_batch_blocks: u32 = 5000;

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
    last_message: Timestamp,
    last_ping: Timestamp,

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
            .last_message = .zero,
            .last_ping = .zero,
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
        // Interleaved incoming rows must never be compared with a pre-pass stamp.
        self.stamp = null;
        errdefer self.stamp = null;
        defer self.releaseLock();
        self.dirty = false;
        const remote = try watch_protocol.effective(self.currentHistory());
        const requested_before = self.channel.stats.requested;
        const reused_before = self.channel.stats.reused;
        defer {
            self.counts.requested += self.channel.stats.requested - requested_before;
            self.counts.reused += self.channel.stats.reused - reused_before;
        }
        const files = try self.reconcileInput(input, remote);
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
        self.resetWork();
    }

    fn reconcileInput(self: *Session, input: ReconcileInput, remote: []FileInfo) ![]FileInfo {
        switch (input) {
            .full => |observed| return sync_engine.reconcileObserved(
                self.owner.work.allocator(),
                self.io,
                self.owner.share,
                self.owner.state,
                self.currentHistory(),
                &self.channel,
                self.owner.local_id,
                remote,
                observed,
            ),
            .scoped => |prefixes| {
                const files = try sync_engine.reconcileScoped(
                    self.owner.work.allocator(),
                    self.io,
                    self.owner.share,
                    self.owner.state,
                    self.currentHistory(),
                    &self.channel,
                    self.owner.local_id,
                    remote,
                    prefixes,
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
        errdefer self.stamp = null;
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
        errdefer self.stamp = null;
        if (self.stamp) |*stamp| {
            stamp.check(self.io, self.owner.state, self.currentHistory()) catch |err| {
                self.closeHistory();
                return err;
            };
        } else {
            self.closeHistory();
            self.history = try self.owner.openHistory(self.owner.work.allocator());
        }
        self.reconcilePass(.{ .scoped = prefixes }) catch |err| switch (err) {
            error.FullScanRequired => {
                try self.renewHistory();
                try self.reconcileWithRetry(null);
                if (self.owner.monitor) |*monitor| monitor.scanned(now);
            },
            else => return err,
        };
    }

    fn waitForRetry(self: *Session, retry_deadline: Timestamp) !void {
        const started: Timestamp = .now(self.io, .awake);
        const wait_deadline = started.addDuration(.fromMilliseconds(pass_retry_wait_ms));
        while (true) {
            const now: Timestamp = .now(self.io, .awake);
            if (now.compare(.gte, retry_deadline)) return;
            if (!self.full_batch_pending and now.compare(.gte, wait_deadline)) return;
            const received = try self.serviceOne();
            if (!received and self.full_batch_pending) {
                self.full_batch_pending = false;
                return;
            }
        }
    }

    fn drainBetweenPasses(self: *Session) !void {
        const delay_ms = if (self.dirty) dirty_pass_delay_ms else idle_pass_delay_ms;
        const started: Timestamp = .now(self.io, .awake);
        const deadline = started.addDuration(.fromMilliseconds(delay_ms));
        while (true) {
            if (!self.full_batch_pending) {
                const now: Timestamp = .now(self.io, .awake);
                if (now.compare(.gte, deadline)) return;
            }
            const received = try self.serviceOne();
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
        const message = try self.nextMessage() orelse return null;
        return self.handleMessage(message, mode);
    }

    fn serviceOne(self: *Session) !bool {
        const message = try self.nextMessage() orelse return false;
        _ = try self.handleMessage(message, .reject);
        return true;
    }

    fn nextMessage(self: *Session) !?wire.Message {
        const result = self.inbox.next(receive_poll_ms) catch |err| switch (err) {
            error.EndOfStream => return error.RemoteClosed,
            else => |other| return other,
        };
        const now: Timestamp = .now(self.io, .awake);
        if (result != null) self.last_message = now;
        try self.maintain(now);
        return result;
    }

    fn maintain(self: *Session, now: Timestamp) !void {
        if (self.last_message.durationTo(now).toSeconds() >= peer_stall_seconds) {
            return error.PeerStalled;
        }
        if (self.last_ping.durationTo(now).toSeconds() < ping_interval_seconds) return;
        try wire.send(self.channel.writer, .MESSAGE_TYPE_PING, bep.Ping{});
        self.last_ping = now;
    }

    fn handleMessage(self: *Session, message: wire.Message, mode: ResponseMode) !?wire.Message {
        errdefer self.stamp = null;
        var fixed: FixedBufferAllocator = .init(self.decode_storage);
        const decode = fixed.allocator();
        switch (message.kind) {
            .MESSAGE_TYPE_INDEX, .MESSAGE_TYPE_INDEX_UPDATE => {
                if (self.stamp) |*stamp| {
                    try stamp.check(self.io, self.owner.state, self.currentHistory());
                }
                const view = try sync_session.decodeIndex(message, decode);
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
            _ = try self.serviceOne();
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
        _ = try watch.serviceOne();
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
            .last_message = .zero,
            .last_ping = .zero,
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
