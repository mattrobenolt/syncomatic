//! One Linux watch session over an authenticated BEP connection.
//!
//! The caller's Folder owns identity and lock files across TLS reconnects.
//! Cooperative writers open the existing `STATE_DIR/edit.lock` and hold an
//! exclusive advisory flock across local edits and forced stock scans. Each
//! session holds that lease across generation checks, reconciliation, and
//! incoming transfers, but never while waiting for transport. Concurrent
//! uncooperative writers are not supported.
//!
//! One History remains open between passes so idle updates persist without a
//! reopen per request. Two fixed pass arenas retain the previous advertised
//! snapshot while the next snapshot is built; one borrows the Folder's offline
//! storage because offline scans and connected sessions never overlap. Receive
//! and decode scratch remain separate during interleaved block-fetch traffic.

const std = @import("std");
const assert = std.debug.assert;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const Timestamp = Io.Timestamp;
const math = std.math;
const Allocator = std.mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const FileInfo = bep.messages.FileInfo;
const stdio = @import("stdx").stdio;

const blocks = @import("blocks.zig");
const collect = @import("collect.zig");
const Folder = @import("folder.zig").Folder;
const History = @import("history.zig").History;
const inbox = @import("inbox.zig");
const Inbox = inbox.Inbox;
const mirror = @import("mirror.zig");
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

    fn renewHistory(self: *Session) !void {
        self.closeHistory();
        if (self.current_is_advertised) self.arena_index ^= 1;
        self.current_is_advertised = false;
        // A failed pass reuses its arena; the other retains the live snapshot.
        self.arenas[self.arena_index].reset();
        self.history = try self.owner.openHistory(self.arena());
        try self.acquirePass();
    }

    fn reconcilePass(self: *Session) !void {
        defer self.releaseLock();
        self.dirty = false;
        const remote = try watch_protocol.effective(self.currentHistory());
        const requested_before = self.channel.stats.requested;
        const reused_before = self.channel.stats.reused;
        defer {
            self.counts.requested += self.channel.stats.requested - requested_before;
            self.counts.reused += self.channel.stats.reused - reused_before;
        }
        const files = try sync_engine.reconcile(
            self.arena(),
            self.io,
            self.owner.share,
            self.owner.state,
            self.currentHistory(),
            &self.channel,
            self.owner.local_id,
            remote,
        );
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

    fn reconcileWithRetry(self: *Session) !void {
        var retry_deadline: ?Timestamp = null;
        while (true) {
            self.reconcilePass() catch |err| {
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
    try watch.reconcileWithRetry();
    watch.emit(.ready);

    while (true) {
        try watch.drainBetweenPasses();
        try watch.renewHistory();
        try watch.reconcileWithRetry();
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
    try testing.expect(!isPassRetryable(error.OutOfMemory));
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
