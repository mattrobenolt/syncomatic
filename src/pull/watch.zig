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
//! refresh their prefixes in the spare arena, while ticks with full demand
//! run a complete exact scan. A scoped pass opens a fresh History under the
//! same held lock and falls back to a full reconcile when its scope or remote
//! actions are ambiguous. Unchanged scans keep the open History and advertised
//! snapshot; only changed observations reopen it. Two fixed pass arenas retain
//! the previous advertised snapshot while the next snapshot is built; one
//! borrows the Folder's offline storage because offline scans and connected
//! sessions never overlap. Receive and decode scratch remain separate during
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
const FileInfo = bep.messages.FileInfo;
const stdio = @import("stdx").stdio;
const testingx = @import("testingx");

const blocks = @import("blocks.zig");
const collect = @import("collect.zig");
const Folder = @import("folder.zig").Folder;
const history_mod = @import("history.zig");
const History = history_mod.History;
const idle = @import("idle.zig");
const inbox = @import("inbox.zig");
const Inbox = inbox.Inbox;
const mirror = @import("mirror.zig");
const monitor_mod = @import("monitor.zig");
const Plan = monitor_mod.Plan;
const scan = @import("scan.zig");
const session = @import("session.zig");
const sync_engine = @import("sync_engine.zig");
const sync_session = @import("sync_session.zig");
const watch_protocol = @import("watch_protocol.zig");
const wire = @import("wire.zig");

const pass_memory_size: u32 = 128 * 1024 * 1024;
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

const PassArena = struct {
    storage: []u8,
    fixed: FixedBufferAllocator,
    ownership: Ownership,

    const Ownership = enum { owned, borrowed };

    fn init(gpa: Allocator) !PassArena {
        const storage = try gpa.alloc(u8, pass_memory_size);
        return .{ .storage = storage, .fixed = .init(storage), .ownership = .owned };
    }

    fn borrow(storage: []u8) PassArena {
        return .{ .storage = storage, .fixed = .init(storage), .ownership = .borrowed };
    }

    fn deinit(self: *PassArena, gpa: Allocator) void {
        if (self.ownership == .owned) gpa.free(self.storage);
        self.* = undefined;
    }

    fn reset(self: *PassArena) void {
        self.fixed.reset();
    }

    fn allocator(self: *PassArena) Allocator {
        return self.fixed.allocator();
    }
};

const Session = struct {
    gpa: Allocator,
    io: Io,
    owner: *Folder,
    arenas: [2]PassArena,
    arena_index: u1,
    inbox_storage: []u8,
    decode_storage: []u8,
    inbox: Inbox,
    channel: blocks.Channel,
    history: ?History,
    locked: bool,
    link: watch_protocol.Link,
    local_generation: u64,
    advertised: []const FileInfo,
    current_is_advertised: bool,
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
        var first: PassArena = try .init(gpa);
        errdefer first.deinit(gpa);
        const second: PassArena = .borrow(owner.offline_storage);
        const inbox_storage = try gpa.alloc(u8, message_memory_size);
        errdefer gpa.free(inbox_storage);
        const decode_storage = try gpa.alloc(u8, message_memory_size);
        errdefer gpa.free(decode_storage);
        return .{
            .gpa = gpa,
            .io = io,
            .owner = owner,
            .arenas = .{ first, second },
            .arena_index = 0,
            .inbox_storage = inbox_storage,
            .decode_storage = decode_storage,
            .inbox = undefined,
            .channel = .init(reader, writer, owner.folder),
            .history = null,
            .locked = false,
            .link = undefined,
            .local_generation = 0,
            .advertised = &.{},
            .current_is_advertised = false,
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
        self.releaseLock();
        self.gpa.free(self.decode_storage);
        self.gpa.free(self.inbox_storage);
        self.arenas[1].deinit(self.gpa);
        self.arenas[0].deinit(self.gpa);
        self.* = undefined;
    }

    fn openInitial(self: *Session) !void {
        self.history = try self.owner.openHistory(self.arena());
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
        if (self.current_is_advertised) self.arena_index ^= 1;
        self.current_is_advertised = false;
        // A failed pass reuses its arena; the other retains the live snapshot.
        self.arenas[self.arena_index].reset();
    }

    fn renewHistory(self: *Session) !void {
        self.resetHistoryArena();
        self.history = try self.owner.openHistory(self.arena());
        try self.acquirePass();
    }

    fn reconcilePass(self: *Session, input: ReconcileInput) !void {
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
        _ = try collect.sweep(self.arena(), self.io, self.currentHistory());
        // A blocked peer must not exclude cooperative local writers.
        self.releaseLock();
        const sent = try watch_protocol.announce(
            &self.link,
            self.channel.writer,
            self.owner.folder,
            files,
        );
        self.counts.sent = @intCast(sent);
        self.advertised = files;
        self.current_is_advertised = true;
    }

    fn reconcileInput(self: *Session, input: ReconcileInput, remote: []const FileInfo) ![]FileInfo {
        switch (input) {
            .full => |observed| return sync_engine.reconcileObserved(
                self.arena(),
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
                    self.arena(),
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
        assert(self.current_is_advertised);
        try self.acquirePass();
        errdefer self.releaseLock();
        const spare_index = self.arena_index ^ 1;
        self.arenas[spare_index].reset();
        const spare = self.arenas[spare_index].allocator();
        try history_mod.checkBinding(
            spare,
            self.io,
            self.owner.state,
            self.owner.local_id,
            self.owner.peer_id,
            self.owner.folder,
            self.owner.share,
        );
        const plan: Plan = if (self.owner.monitor) |*monitor|
            try monitor.plan(spare, now)
        else
            .full;
        switch (plan) {
            .quiet => {
                if (!self.dirty) {
                    self.releaseLock();
                    return;
                }
                try self.scopedPass(spare_index, &.{}, now);
            },
            .paths => |prefixes| try self.scopedPass(spare_index, prefixes, now),
            .full => {
                if (self.dirty) {
                    try self.dirtyFullPass(now);
                    return;
                }
                try self.fullPass(spare_index, now);
            },
        }
    }

    fn dirtyFullPass(self: *Session, now: Timestamp) !void {
        self.resetHistoryArena();
        self.releaseLock();
        self.history = try self.owner.openHistory(self.arena());
        try self.acquirePass();
        try self.reconcileWithRetry(null);
        if (self.owner.monitor) |*monitor| monitor.scanned(now);
    }

    fn fullPass(self: *Session, spare_index: u1, now: Timestamp) !void {
        const spare = self.arenas[spare_index].allocator();
        const observed = try scan.snapshot(spare, self.io, self.owner.share);
        if (self.owner.monitor) |*monitor| monitor.scanned(now);
        if (try idle.unchanged(spare, self.advertised, observed)) {
            self.releaseLock();
            return;
        }
        // The scan already lives in the spare arena; open the next History
        // there and reconcile it under this same lock.
        self.arena_index = spare_index;
        self.current_is_advertised = false;
        self.closeHistory();
        self.history = try self.owner.openHistory(spare);
        try self.reconcileWithRetry(observed);
    }

    fn scopedPass(
        self: *Session,
        spare_index: u1,
        prefixes: []const []const u8,
        now: Timestamp,
    ) !void {
        // Invalidate and switch before any path that may release edit.lock.
        self.arena_index = spare_index;
        self.current_is_advertised = false;
        self.closeHistory();
        self.history = try self.owner.openHistory(self.arena());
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
        var fixed: FixedBufferAllocator = .init(self.decode_storage);
        const decode = fixed.allocator();
        switch (message.kind) {
            .MESSAGE_TYPE_INDEX, .MESSAGE_TYPE_INDEX_UPDATE => {
                const view = try sync_session.decodeIndex(message, decode);
                self.full_batch_pending = batchMayContinue(view.files);
                fixed.reset();
                const count = try watch_protocol.accept(
                    &self.link,
                    self.currentHistory(),
                    self.owner.folder,
                    message,
                    fixed.allocator(),
                );
                self.counts.received = math.add(
                    u64,
                    self.counts.received,
                    @intCast(count),
                ) catch return error.StatsOverflow;
                self.dirty = true;
            },
            .MESSAGE_TYPE_REQUEST => {
                const request = try session.decodeBody(bep.Request, decode, message.body);
                try self.channel.serveWatch(
                    decode,
                    self.io,
                    self.owner.share,
                    self.advertised,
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
        if (self.history) |*history| history.deinit();
        self.history = null;
    }

    fn currentHistory(self: *Session) *History {
        return &self.history.?;
    }

    fn arena(self: *Session) Allocator {
        return self.arenas[self.arena_index].allocator();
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

test "borrowed pass storage survives reset and arena deinit" {
    var storage: [16]u8 = undefined;
    var arena: PassArena = .borrow(&storage);
    const first = try arena.allocator().alloc(u8, 8);
    first[0] = 1;
    arena.reset();
    const second = try arena.allocator().alloc(u8, 8);
    second[0] = 2;
    arena.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 2), storage[0]);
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
const test_scratch_size: u32 = 1024;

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
    const offline_storage = try testing.allocator.alloc(u8, 64);
    errdefer testing.allocator.free(offline_storage);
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
        .offline_storage = offline_storage,
        .offline_fixed = .init(offline_storage),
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

fn findAdvertisedRow(rows: []const FileInfo, name: []const u8) !FileInfo {
    for (rows) |row| {
        if (mem.eql(u8, row.name, name)) return row;
    }
    return error.TestUnexpectedResult;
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
    arena_storage: [2][]u8,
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
        self.arena_storage[0] = try testing.allocator.alloc(u8, test_pass_storage_size);
        errdefer testing.allocator.free(self.arena_storage[0]);
        self.arena_storage[1] = try testing.allocator.alloc(u8, test_pass_storage_size);
        errdefer testing.allocator.free(self.arena_storage[1]);
        self.inbox_storage = try testing.allocator.alloc(u8, test_scratch_size);
        errdefer testing.allocator.free(self.inbox_storage);
        self.decode_storage = try testing.allocator.alloc(u8, test_scratch_size);
        errdefer testing.allocator.free(self.decode_storage);
        self.session = .{
            .gpa = testing.allocator,
            .io = testing.io,
            .owner = &self.owner,
            .arenas = .{
                .{
                    .storage = self.arena_storage[0],
                    .fixed = .init(self.arena_storage[0]),
                    .ownership = .owned,
                },
                .{
                    .storage = self.arena_storage[1],
                    .fixed = .init(self.arena_storage[1]),
                    .ownership = .owned,
                },
            },
            .arena_index = 0,
            .inbox_storage = self.inbox_storage,
            .decode_storage = self.decode_storage,
            .inbox = undefined,
            .channel = .init(&self.reader, &self.writer.writer, self.owner.folder),
            .history = null,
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
            .advertised = &.{},
            .current_is_advertised = false,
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
        active.history = try self.owner.openHistory(active.arena());
        const files = blk: {
            try self.owner.lock_file.lock(testing.io, .exclusive);
            defer self.owner.lock_file.unlock(testing.io);
            active.local_generation = try self.owner.generation();
            const rows = try sync_engine.reconcileObserved(
                active.arena(),
                testing.io,
                self.owner.share,
                self.owner.state,
                active.currentHistory(),
                &active.channel,
                self.owner.local_id,
                &.{},
                null,
            );
            _ = try collect.sweep(active.arena(), testing.io, active.currentHistory());
            break :blk rows;
        };
        _ = try watch_protocol.announce(
            &active.link,
            &self.writer.writer,
            self.owner.folder,
            files,
        );
        active.advertised = files;
        active.current_is_advertised = true;
        active.counts = .{};
    }

    /// Enable the monitor and complete the first clean baseline scan.
    fn startBaseline(self: *TestWatch, now: Timestamp) !void {
        try self.enableMonitor();
        try self.prepareFirstPass();
        const writer_length = self.writer.written().len;
        try self.session.tickAt(now);
        try testing.expect(!self.session.locked);
        try testing.expect(self.session.current_is_advertised);
        try testing.expectEqual(writer_length, self.writer.written().len);
    }

    /// Assert one quiet tick leaves the advertised state and lock untouched.
    fn expectQuietTick(self: *TestWatch, now: Timestamp) !void {
        const active = &self.session;
        const writer_length = self.writer.written().len;
        const advertised = active.advertised;
        const arena_index = active.arena_index;
        const history_end = active.arenas[arena_index].fixed.end_index;
        const counts = active.counts;
        const last_scan = if (active.owner.monitor) |*monitor| monitor.last_scan else null;
        try active.tickAt(now);
        try testing.expect(!active.locked);
        try testing.expect(active.current_is_advertised);
        try testing.expect(active.history != null);
        try testing.expectEqual(arena_index, active.arena_index);
        try testing.expectEqual(writer_length, self.writer.written().len);
        try testing.expectEqual(advertised.ptr, active.advertised.ptr);
        try testing.expectEqual(history_end, active.arenas[arena_index].fixed.end_index);
        try testing.expectEqual(counts, active.counts);
        const after_scan = if (active.owner.monitor) |*monitor| monitor.last_scan else null;
        try testing.expect(last_scan != null);
        try testing.expect(after_scan != null);
        try testing.expect(after_scan.?.compare(.eq, last_scan.?));
    }
};

test "unchanged idle tick keeps history arena and resets spare next use" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    const history_end = active.arenas[0].fixed.end_index;
    const writer_length = harness.writer.written().len;
    const advertised = active.advertised;

    try active.tick();
    try testing.expect(!active.locked);
    try testing.expectEqual(@as(u1, 0), active.arena_index);
    try testing.expect(active.current_is_advertised);
    try testing.expect(active.history != null);
    try testing.expectEqual(history_end, active.arenas[0].fixed.end_index);
    try testing.expect(active.arenas[1].fixed.end_index > 0);
    try testing.expectEqual(writer_length, harness.writer.written().len);
    try testing.expectEqual(advertised.ptr, active.advertised.ptr);
    try testing.expectEqual(advertised.len, active.advertised.len);
    try testing.expectEqual(Counts{}, active.counts);

    const spare_end = active.arenas[1].fixed.end_index;
    try active.tick();
    try testing.expectEqual(spare_end, active.arenas[1].fixed.end_index);
    try testing.expectEqual(history_end, active.arenas[0].fixed.end_index);
    try testing.expectEqual(writer_length, harness.writer.written().len);
}

test "changed local tick reuses observed in spare and keeps old advertised arena" {
    var harness: TestWatch = undefined;
    try harness.init();
    defer harness.deinit();
    try writeTestFile(harness.share.dir, "file.txt", "same");
    try harness.prepareFirstPass();
    const active = &harness.session;
    const old_advertised = active.advertised;
    const writer_length = harness.writer.written().len;
    try writeTestFile(harness.share.dir, "file.txt", "diff");

    try active.tick();
    try testing.expect(!active.locked);
    try testing.expectEqual(@as(u1, 1), active.arena_index);
    try testing.expect(active.current_is_advertised);
    try testing.expect(active.arenas[0].fixed.end_index > 0);
    try testing.expectEqualStrings("file.txt", old_advertised[0].name);
    try testing.expectEqual(@as(i64, 1), old_advertised[0].sequence);
    try testing.expect(active.advertised.ptr != old_advertised.ptr);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(usize, 1), active.advertised.len);
    try testing.expectEqualStrings("file.txt", active.advertised[0].name);
    try testing.expectEqual(@as(i64, 4), active.advertised[0].size);
    try testing.expectEqual(@as(i64, 2), active.advertised[0].sequence);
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
    const old_advertised = active.advertised;
    const writer_length = harness.writer.written().len;
    active.dirty = true;

    try active.tick();
    try testing.expect(!active.locked);
    try testing.expect(!active.dirty);
    try testing.expectEqual(@as(u1, 1), active.arena_index);
    try testing.expect(active.current_is_advertised);
    try testing.expect(active.arenas[0].fixed.end_index > 0);
    try testing.expectEqualStrings("file.txt", old_advertised[0].name);
    try testing.expect(active.advertised.ptr != old_advertised.ptr);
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
    const advertised = try findAdvertisedRow(active.advertised, "linked.txt");
    const first_hash: [32]u8 = advertised.blocks[0].hash[0..32].*;
    const writer_length = harness.writer.written().len;

    // A hardlink write outside the share emits no watcher hint. A dirty quiet
    // tick reconciles the saved rows without scanning the changed link.
    try writeTestFile(external.dir, "target.txt", "other");
    active.dirty = true;
    try active.tickAt(baseline.addDuration(.fromSeconds(2)));
    try testing.expect(!active.locked);
    try testing.expect(!active.dirty);
    try testing.expect(active.current_is_advertised);
    try testing.expectEqual(@as(u1, 1), active.arena_index);
    try testing.expectEqual(writer_length, harness.writer.written().len);
    try testing.expectEqual(@as(u64, 0), active.counts.sent);
    const quiet = try findAdvertisedRow(active.advertised, "linked.txt");
    try testing.expectEqualSlices(u8, &first_hash, quiet.blocks[0].hash);
    try testing.expectEqual(@as(i64, 1), quiet.sequence);

    // The scoped acknowledgement does not postpone the baseline + 300 s scan.
    try active.tickAt(baseline.addDuration(.fromSeconds(301)));
    try testing.expect(!active.locked);
    try testing.expect(active.current_is_advertised);
    const refreshed = try findAdvertisedRow(active.advertised, "linked.txt");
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
    try testing.expectEqual(@as(u1, 0), active.arena_index);
    try testing.expect(active.history != null);
    try testing.expect(active.current_is_advertised);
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
    try testing.expectEqual(@as(u1, 1), active.arena_index);
    try testing.expect(!active.current_is_advertised);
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
    const advertised = try findAdvertisedRow(active.advertised, "linked.txt");
    try testing.expectEqual(@as(usize, 32), advertised.blocks[0].hash.len);
    const first_hash: [32]u8 = advertised.blocks[0].hash[0..32].*;
    const writer_length = harness.writer.written().len;

    // Writing through a hardlink outside the share emits no event in the
    // watched directory, so only the periodic rescan can observe it.
    try writeTestFile(external.dir, "target.txt", "other");
    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(2)));
    const quiet = try findAdvertisedRow(active.advertised, "linked.txt");
    try testing.expectEqualSlices(u8, &first_hash, quiet.blocks[0].hash);
    try testing.expectEqual(@as(i64, 1), quiet.sequence);

    try active.tickAt(baseline.addDuration(.fromSeconds(301)));
    try testing.expect(!active.locked);
    try testing.expect(active.current_is_advertised);
    const refreshed = try findAdvertisedRow(active.advertised, "linked.txt");
    try testing.expect(!mem.eql(u8, &first_hash, refreshed.blocks[0].hash));
    try testing.expectEqual(@as(i64, 2), refreshed.sequence);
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
    const old_advertised = active.advertised;
    const writer_length = harness.writer.written().len;

    try writeTestFile(harness.share.dir, "edit.txt", "new!");
    try harness.share.dir.deleteFile(testing.io, "gone.txt");
    try active.tickAt(baseline.addDuration(.fromSeconds(2)));
    try testing.expect(!active.locked);
    try testing.expect(active.current_is_advertised);
    try testing.expectEqual(@as(u1, 1), active.arena_index);
    try testing.expect(active.advertised.ptr != old_advertised.ptr);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(u64, 2), active.counts.sent);
    const edited = try findAdvertisedRow(active.advertised, "edit.txt");
    try testing.expectEqual(@as(i64, 4), edited.size);
    const gone = try findAdvertisedRow(active.advertised, "gone.txt");
    try testing.expect(gone.deleted);

    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(4)));
}

test "hinted hardlink edit falls back to full and keeps old advertised memory" {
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
    const old_advertised = active.advertised;
    const old_first = try findAdvertisedRow(old_advertised, "first.txt");
    const old_second = try findAdvertisedRow(old_advertised, "second.txt");
    try testing.expectEqual(@as(usize, 32), old_first.blocks[0].hash.len);
    const old_hash: [32]u8 = old_first.blocks[0].hash[0..32].*;
    const writer_length = harness.writer.written().len;

    try writeTestFile(harness.share.dir, "first.txt", "changed");
    try active.tickAt(baseline.addDuration(.fromSeconds(2)));
    try testing.expect(!active.locked);
    try testing.expect(active.current_is_advertised);
    try testing.expectEqual(@as(u1, 1), active.arena_index);
    try testing.expect(active.advertised.ptr != old_advertised.ptr);
    try testing.expect(harness.writer.written().len > writer_length);
    try testing.expectEqual(@as(u64, 2), active.counts.sent);

    const new_first = try findAdvertisedRow(active.advertised, "first.txt");
    const new_second = try findAdvertisedRow(active.advertised, "second.txt");
    try testing.expectEqual(@as(i64, 7), new_first.size);
    try testing.expectEqual(@as(i64, 7), new_second.size);
    try testing.expect(!mem.eql(u8, &old_hash, new_first.blocks[0].hash));
    try testing.expectEqualSlices(u8, new_first.blocks[0].hash, new_second.blocks[0].hash);
    try testing.expect(new_first.sequence > old_first.sequence);
    try testing.expect(new_second.sequence > old_second.sequence);

    // The fallback must not reset the old advertised arena before announce.
    const survived_first = try findAdvertisedRow(old_advertised, "first.txt");
    const survived_second = try findAdvertisedRow(old_advertised, "second.txt");
    try testing.expectEqual(@as(i64, 5), survived_first.size);
    try testing.expectEqual(@as(i64, 5), survived_second.size);
    try testing.expectEqualSlices(u8, &old_hash, survived_first.blocks[0].hash);
    try testing.expectEqual(old_first.sequence, survived_first.sequence);
    try testing.expectEqual(old_second.sequence, survived_second.sequence);

    try harness.expectQuietTick(baseline.addDuration(.fromSeconds(4)));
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
