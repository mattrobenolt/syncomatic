//! Watch-only TLS connection setup, bounded BEP I/O, and retry classification.
//!
//! Every operation that can block on the peer has a watchdog. A timeout aborts
//! an established stream and joins the canceled operation before returning;
//! callers must discard the stream. The plain TCP connect remains untimed
//! because Zig's POSIX `IpAddress.connect` does not support a timeout.

const std = @import("std");
const Io = std.Io;
const net = Io.net;
const testing = std.testing;

const tls_std = @import("tls_std");

const handshake_timeout_ms: u32 = 10_000;
const write_timeout_ms: u32 = 10_000;
// watch.zig detects an idle peer at 180 seconds. This outer bound covers the
// initial Hello/ClusterConfig exchange and a read that cannot reach that logic.
const read_timeout_ms: u32 = 190_000;
const io_buffer_size: u32 = 16 * 1024;

pub const Session = struct {
    io: Io,
    connection: *tls_std.Client,
    source: *Io.Reader,
    target: *Io.Writer,
    reader: Io.Reader,
    writer: Io.Writer,
    read_buffer: [io_buffer_size]u8,
    write_buffer: [io_buffer_size]u8,
    // Inbox read and response writes may be concurrent; each side owns its
    // failure slot until run returns and both have joined.
    read_failure: ?anyerror,
    write_failure: ?anyerror,

    pub fn init(
        self: *Session,
        io: Io,
        connection: *tls_std.Client,
        source: *Io.Reader,
        target: *Io.Writer,
    ) void {
        self.* = .{
            .io = io,
            .connection = connection,
            .source = source,
            .target = target,
            .reader = undefined,
            .writer = undefined,
            .read_buffer = undefined,
            .write_buffer = undefined,
            .read_failure = null,
            .write_failure = null,
        };
        self.reader = .{
            .vtable = &.{ .stream = stream },
            .buffer = &self.read_buffer,
            .seek = 0,
            .end = 0,
        };
        self.writer = .{
            .vtable = &.{
                .drain = drain,
                .flush = flush,
            },
            .buffer = &self.write_buffer,
            .end = 0,
        };
    }

    pub fn input(self: *Session) *Io.Reader {
        return &self.reader;
    }

    pub fn output(self: *Session) *Io.Writer {
        return &self.writer;
    }

    /// Preserve watchdog and cancellation causes, and unwrap tls-std's generic
    /// reader/writer errors before the retry policy sees them.
    pub fn normalizeError(self: *const Session, err: anyerror) anyerror {
        if (err == error.EndOfStream) return error.RemoteClosed;
        if (err == error.ReadFailed or err == error.WriteFailed) {
            // A watchdog on either side can abort the other side first. Prefer
            // that cause over cancellation recorded later during teardown.
            if (self.read_failure) |failure| {
                if (failure != error.Canceled) return failure;
            }
            if (self.write_failure) |failure| {
                if (failure != error.Canceled) return failure;
            }
            if (err == error.ReadFailed) {
                if (self.connection.readError()) |cause| return cause;
            } else {
                if (self.connection.writeError()) |cause| return cause;
            }
            if (self.read_failure) |failure| return failure;
            if (self.write_failure) |failure| return failure;
        }
        // Inbox teardown cancels a pending read. That cleanup cancellation
        // must not hide an explicit generation, protocol, or storage error.
        return err;
    }

    fn stream(reader: *Io.Reader, writer: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *Session = @alignCast(@fieldParentPtr("reader", reader));
        return timed(
            self.io,
            read_timeout_ms,
            streamSource,
            .{ self.source, writer, limit },
            abortConnection,
            self.connection,
        ) catch |err| {
            self.recordReadError(err);
            return switch (err) {
                error.EndOfStream => error.EndOfStream,
                error.WriteFailed => error.WriteFailed,
                else => error.ReadFailed,
            };
        };
    }

    fn drain(writer: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Session = @alignCast(@fieldParentPtr("writer", writer));
        const buffered = writer.buffered();
        const consumed = timed(
            self.io,
            write_timeout_ms,
            writeTarget,
            .{ self.target, buffered, data, splat },
            abortConnection,
            self.connection,
        ) catch |err| {
            self.recordWriteError(err);
            return error.WriteFailed;
        };
        if (consumed < writer.end) {
            const remaining = writer.buffer[consumed..writer.end];
            @memmove(writer.buffer[0..remaining.len], remaining);
            writer.end = remaining.len;
            return 0;
        }
        const written = consumed - writer.end;
        writer.end = 0;
        return written;
    }

    fn flush(writer: *Io.Writer) Io.Writer.Error!void {
        const self: *Session = @alignCast(@fieldParentPtr("writer", writer));
        try Io.Writer.defaultFlush(writer);
        timed(
            self.io,
            write_timeout_ms,
            flushTarget,
            .{self.target},
            abortConnection,
            self.connection,
        ) catch |err| {
            self.recordWriteError(err);
            return error.WriteFailed;
        };
    }

    fn recordReadError(self: *Session, err: anyerror) void {
        if (isWatchdogError(err)) self.read_failure = err;
    }

    fn recordWriteError(self: *Session, err: anyerror) void {
        if (isWatchdogError(err)) self.write_failure = err;
    }
};

/// Establish TLS in place. Success transfers cleanup to the caller; every
/// failure either closes the plain socket or deinitializes the TLS wrapper.
pub fn connect(
    connection: *tls_std.Client,
    io: Io,
    socket: net.Stream,
    options: tls_std.Client.Options,
    scratch: *tls_std.Client.Scratch,
) !void {
    var started: std.atomic.Value(bool) = .init(false);
    errdefer if (started.load(.acquire)) {
        connection.deinit();
    } else {
        socket.close(io);
    };
    try timed(
        io,
        handshake_timeout_ms,
        connectClient,
        .{ connection, io, socket, options, scratch, &started },
        null,
        null,
    );
}

fn isWatchdogError(err: anyerror) bool {
    return switch (err) {
        error.PeerStalled, error.ConcurrencyUnavailable, error.Canceled => true,
        else => false,
    };
}

pub const RetryPolicy = struct {
    consecutive_handshake_protocol: u32,

    pub const handshake_protocol_retries_max: u32 = 3;

    pub fn init() RetryPolicy {
        return .{ .consecutive_handshake_protocol = 0 };
    }

    pub fn reset(self: *RetryPolicy) void {
        self.consecutive_handshake_protocol = 0;
    }

    /// Stock can close a just-accepted socket while its listener restarts.
    /// Bound that specific handshake race without making authentication or
    /// other protocol failures retryable.
    pub fn shouldRetry(self: *RetryPolicy, err: anyerror) bool {
        if (err == error.HandshakeProtocolError) {
            if (self.consecutive_handshake_protocol >= handshake_protocol_retries_max) {
                return false;
            }
            self.consecutive_handshake_protocol += 1;
            return true;
        }
        self.reset();
        return isRetryable(err);
    }
};

/// Retry only a lost transport, an explicit watch reconnect signal, or a
/// graceful close. Authentication, protocol, and storage failures stay fatal.
pub fn isRetryable(err: anyerror) bool {
    return switch (err) {
        error.WatchGenerationChanged,
        error.PeerStalled,
        error.RemoteClosed,
        error.EndOfStream,
        error.UnexpectedEof,
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.ConnectionTimedOut,
        error.SocketUnconnected,
        error.HostUnreachable,
        error.NetworkUnreachable,
        error.NetworkDown,
        error.Timeout,
        error.TxPoisoned,
        => true,
        else => false,
    };
}

fn connectClient(
    connection: *tls_std.Client,
    io: Io,
    socket: net.Stream,
    options: tls_std.Client.Options,
    scratch: *tls_std.Client.Scratch,
    started: *std.atomic.Value(bool),
) tls_std.ConnectError!void {
    started.store(true, .release);
    return connection.connect(io, socket, options, scratch);
}

fn streamSource(
    source: *Io.Reader,
    writer: *Io.Writer,
    limit: Io.Limit,
) Io.Reader.StreamError!usize {
    return source.stream(writer, limit);
}

fn writeTarget(
    target: *Io.Writer,
    buffered: []const u8,
    data: []const []const u8,
    splat: usize,
) Io.Writer.Error!usize {
    return target.writeSplatHeader(buffered, data, splat);
}

fn flushTarget(target: *Io.Writer) Io.Writer.Error!void {
    return target.flush();
}

fn abortConnection(context: ?*anyopaque) void {
    const connection: *tls_std.Client = @ptrCast(@alignCast(context.?));
    connection.abort();
}

fn waitForTick(io: Io, timeout_ms: u32) Io.Cancelable!void {
    const duration: Io.Clock.Duration = .{
        .raw = .fromMilliseconds(timeout_ms),
        .clock = .awake,
    };
    try duration.sleep(io);
}

fn timed(
    io: Io,
    timeout_ms: u32,
    comptime operation: anytype,
    args: std.meta.ArgsTuple(@TypeOf(operation)),
    on_timeout: ?*const fn (?*anyopaque) void,
    timeout_context: ?*anyopaque,
) anyerror!@typeInfo(@typeInfo(@TypeOf(operation)).@"fn".return_type.?).error_union.payload {
    const result_type = @typeInfo(@TypeOf(operation)).@"fn".return_type.?;
    const Event = union(enum) {
        result: result_type,
        tick: Io.Cancelable!void,
    };
    var events: [2]Event = undefined;
    var select: Io.Select(Event) = .init(io, &events);
    errdefer select.cancelDiscard();

    try select.concurrent(.result, operation, args);
    try select.concurrent(.tick, waitForTick, .{ io, timeout_ms });
    const event = try select.await();
    switch (event) {
        .result => |result| {
            select.cancelDiscard();
            return try result;
        },
        .tick => |result| {
            try result;
            if (on_timeout) |callback| callback(timeout_context);
            select.cancelDiscard();
            return error.PeerStalled;
        },
    }
}

test "retry policy distinguishes reconnect signals from fatal corruption" {
    const retryable = [_]anyerror{
        error.WatchGenerationChanged,
        error.PeerStalled,
        error.RemoteClosed,
        error.ConnectionRefused,
        error.ConnectionResetByPeer,
        error.ConnectionTimedOut,
        error.SocketUnconnected,
        error.HostUnreachable,
        error.NetworkUnreachable,
        error.NetworkDown,
        error.Timeout,
        error.TxPoisoned,
    };
    for (retryable) |err| try testing.expect(isRetryable(err));

    const fatal = [_]anyerror{
        error.PeerMismatch,
        error.AlpnMismatch,
        error.TlsAlertReceived,
        error.TlsDecryptError,
        error.TlsProtocolError,
        error.HandshakeProtocolError,
        error.ExpectedClusterConfig,
        error.SequenceMismatch,
        error.CorruptGenerationRecord,
        error.OutOfMemory,
        error.Canceled,
    };
    for (fatal) |err| try testing.expect(!isRetryable(err));
}

test "handshake protocol retries have a consecutive bound" {
    var policy: RetryPolicy = .init();
    for (0..RetryPolicy.handshake_protocol_retries_max) |_| {
        try testing.expect(policy.shouldRetry(error.HandshakeProtocolError));
    }
    try testing.expect(!policy.shouldRetry(error.HandshakeProtocolError));

    policy.reset();
    try testing.expect(policy.shouldRetry(error.HandshakeProtocolError));
    try testing.expect(policy.shouldRetry(error.RemoteClosed));
    try testing.expect(policy.shouldRetry(error.HandshakeProtocolError));
}

test "transport EOF remains retryable" {
    var policy: RetryPolicy = .init();
    try testing.expect(policy.shouldRetry(error.EndOfStream));
    try testing.expect(policy.shouldRetry(error.UnexpectedEof));
    try testing.expect(policy.shouldRetry(error.RemoteClosed));
}

test "watchdog returns a completed operation and cancels its timer" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const result = try timed(
        threaded.io(),
        1_000,
        struct {
            fn operation() error{}!u32 {
                return 42;
            }
        }.operation,
        .{},
        null,
        null,
    );
    try testing.expectEqual(@as(u32, 42), result);
}

test "watchdog bounds a stalled operation and joins it" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const result = timed(
        threaded.io(),
        1,
        struct {
            fn operation(io: Io) Io.Cancelable!void {
                const duration: Io.Clock.Duration = .{
                    .raw = .fromSeconds(60),
                    .clock = .awake,
                };
                try duration.sleep(io);
            }
        }.operation,
        .{threaded.io()},
        null,
        null,
    );
    try testing.expectError(error.PeerStalled, result);
}

test "session drain forwards buffered and direct bytes" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    var storage: [128]u8 = undefined;
    var target: Io.Writer = .fixed(&storage);
    var connection: tls_std.Client = undefined;
    var source: Io.Reader = .fixed("");
    var session: Session = undefined;
    // The successful path never dereferences the TLS connection.
    session.init(threaded.io(), &connection, &source, &target);
    try session.output().writeAll("abc");
    try session.output().flush();
    try testing.expectEqualStrings("abc", target.buffered());
}

test "session normalize maps EOF and preserves explicit failures" {
    var connection: tls_std.Client = undefined;
    var source: Io.Reader = .fixed("");
    var target: Io.Writer = .failing;
    var session: Session = undefined;
    session.init(testing.io, &connection, &source, &target);
    try testing.expectEqual(error.RemoteClosed, session.normalizeError(error.EndOfStream));
    session.read_failure = error.PeerStalled;
    try testing.expectEqual(error.PeerStalled, session.normalizeError(error.ReadFailed));
    session.read_failure = error.Canceled;
    try testing.expectEqual(
        error.WatchGenerationChanged,
        session.normalizeError(error.WatchGenerationChanged),
    );
    session.write_failure = error.PeerStalled;
    try testing.expectEqual(error.PeerStalled, session.normalizeError(error.ReadFailed));
}
