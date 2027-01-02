//! One persistent BEP receive with monotonic ticks that do not disturb framing.
//!
//! `scratch` backs one complete frame through a fixed-buffer allocator. It
//! must fit the header, body, and optional expansion, or receive returns
//! `error.OutOfMemory`. The caller must keep it and the reader alive until
//! `deinit`, and must not move the `Inbox` after `init`. Message bytes remain
//! valid until the next `next` or `nextOrReadable` call. After any error, the
//! caller must discard the connection: canceling a partial receive makes its
//! framing state unusable.

const std = @import("std");
const assert = std.debug.assert;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const posix = std.posix;
const testing = std.testing;
const builtin = @import("builtin");

const testingx = @import("testingx");

const wire = @import("wire.zig");

pub const Wake = union(enum) {
    message: wire.Message,
    tick,
    readable,
};

const receive_result = @typeInfo(@TypeOf(wire.receive)).@"fn".return_type.?;
const TimerWake = enum { tick, readable };
const TimerError = Io.OperateTimeoutError || Io.Operation.FileReadStreaming.Error;

const Event = union(enum) {
    message: receive_result,
    timer: TimerError!TimerWake,
};

const Select = Io.Select(Event);
const ReceiveState = enum { idle, pending };

pub const Inbox = struct {
    io: Io,
    reader: *Io.Reader,
    frame: FixedBufferAllocator,
    events: [2]Event,
    select: Select,
    receive_state: ReceiveState,

    pub fn init(self: *Inbox, io: Io, reader: *Io.Reader, scratch: []u8) void {
        self.* = .{
            .io = io,
            .reader = reader,
            .frame = .init(scratch),
            .events = undefined,
            .select = undefined,
            .receive_state = .idle,
        };
        self.select = .init(io, &self.events);
    }

    /// Cancels and joins all outstanding work.
    pub fn deinit(self: *Inbox) void {
        self.select.cancelDiscard();
        self.* = undefined;
    }

    /// Waits for one complete message or a monotonic tick. A tick returns
    /// `null` without canceling or restarting a partially completed receive.
    pub fn next(self: *Inbox, timeout_ms: u32) !?wire.Message {
        const wake = try self.nextInternal(timeout_ms, null);
        switch (wake) {
            .message => |message| return message,
            .tick => return null,
            .readable => unreachable,
        }
    }

    /// Also waits for non-consuming readiness on a borrowed watcher descriptor,
    /// which is never read or closed. Readiness and ticks preserve a partial
    /// receive.
    pub fn nextOrReadable(self: *Inbox, timeout_ms: u32, fd: posix.fd_t) !Wake {
        if (fd < 0) {
            self.cancelTasks();
            return error.InvalidFileDescriptor;
        }
        return self.nextInternal(timeout_ms, fd);
    }

    fn nextInternal(self: *Inbox, timeout_ms: u32, readiness: ?posix.fd_t) !Wake {
        if (self.receive_state == .idle) {
            self.frame.reset();
            self.select.concurrent(
                .message,
                wire.receive,
                .{ self.reader, self.frame.allocator() },
            ) catch |err| {
                self.cancelTasks();
                return err;
            };
            self.receive_state = .pending;
        }

        if (readiness) |fd| {
            self.select.concurrent(
                .timer,
                waitForReadable,
                .{ self.io, timeout_ms, fd },
            ) catch |err| {
                self.cancelTasks();
                return err;
            };
        } else {
            self.select.concurrent(.timer, waitForTick, .{ self.io, timeout_ms }) catch |err| {
                self.cancelTasks();
                return err;
            };
        }

        const event = self.select.await() catch |err| {
            self.cancelTasks();
            return err;
        };
        switch (event) {
            .timer => |result| {
                const wake = result catch |err| {
                    self.cancelTasks();
                    return err;
                };
                if (wake == .readable) return .readable;
                return .tick;
            },
            .message => |result| {
                self.cancelTasks();
                return .{ .message = try result };
            },
        }
    }

    fn cancelTasks(self: *Inbox) void {
        self.select.cancelDiscard();
        self.select = .init(self.io, &self.events);
        self.receive_state = .idle;
    }

    fn waitForTick(io: Io, timeout_ms: u32) TimerError!TimerWake {
        const duration: Io.Clock.Duration = .{
            .raw = .fromMilliseconds(timeout_ms),
            .clock = .awake,
        };
        try duration.sleep(io);
        return .tick;
    }

    fn waitForReadable(io: Io, timeout_ms: u32, fd: posix.fd_t) TimerError!TimerWake {
        const operation: Io.Operation = .{ .file_read_streaming = .{
            .file = .{ .handle = fd, .flags = .{ .nonblocking = true } },
            .data = &.{},
        } };
        const timeout: Io.Timeout = .{ .duration = .{
            .raw = .fromMilliseconds(timeout_ms),
            .clock = .awake,
        } };
        // Pinned Zig 0.17.1 Threaded polls this operation for readiness, then
        // fileReadStreamingPosix returns 0 before readv for empty data. This
        // non-consuming wait depends on that implementation behavior.
        const result = io.operateTimeout(operation, timeout) catch |err| switch (err) {
            error.Timeout => return .tick,
            else => |other| return other,
        };
        const bytes_read = try result.file_read_streaming;
        assert(bytes_read == 0);

        // Let an arriving peer message win and batch nearby watcher hints.
        // This sleep is cancelable, so it never delays a message winner.
        const coalesce: Io.Clock.Duration = .{
            .raw = .fromMilliseconds(20),
            .clock = .awake,
        };
        try coalesce.sleep(io);
        return .readable;
    }
};

fn requireLinux() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
}

const TestPipe = struct {
    read_file: Io.File,
    write_file: Io.File,

    fn init() !TestPipe {
        const descriptors = try Io.Threaded.pipe2(.{ .CLOEXEC = true });
        return .{
            .read_file = .{ .handle = descriptors[0], .flags = .{ .nonblocking = false } },
            .write_file = .{ .handle = descriptors[1], .flags = .{ .nonblocking = false } },
        };
    }

    fn deinit(self: *TestPipe, io: Io) void {
        if (self.read_file.handle >= 0) self.read_file.close(io);
        if (self.write_file.handle >= 0) self.write_file.close(io);
        self.* = undefined;
    }

    fn closeWrite(self: *TestPipe, io: Io) void {
        self.write_file.close(io);
        self.write_file.handle = -1;
    }
};

const ReadinessFixture = struct {
    threaded: Io.Threaded,
    messages: TestPipe,
    readiness: TestPipe,
    read_buffer: [4]u8,
    file_reader: Io.File.Reader,
    scratch: [64]u8,
    inbox: Inbox,

    fn init(self: *ReadinessFixture) !void {
        self.threaded = .init(testing.allocator, .{});
        errdefer self.threaded.deinit();
        const io_ = self.threaded.io();
        self.messages = try .init();
        errdefer self.messages.deinit(io_);
        self.readiness = try .init();
        errdefer self.readiness.deinit(io_);

        self.read_buffer = undefined;
        self.file_reader = self.messages.read_file.readerStreaming(io_, &self.read_buffer);
        self.file_reader.mode = .streaming_simple;
        self.scratch = undefined;
        self.inbox.init(io_, &self.file_reader.interface, &self.scratch);
    }

    fn deinit(self: *ReadinessFixture) void {
        const io_ = self.threaded.io();
        self.inbox.deinit();
        self.readiness.deinit(io_);
        self.messages.deinit(io_);
        self.threaded.deinit();
        self.* = undefined;
    }

    fn io(self: *ReadinessFixture) Io {
        return self.threaded.io();
    }

    fn wait(self: *ReadinessFixture, timeout_ms: u32) !Wake {
        return self.inbox.nextOrReadable(timeout_ms, self.readiness.read_file.handle);
    }

    fn expectReadinessByte(self: *ReadinessFixture, expected: u8) !void {
        var bytes: [1]u8 = undefined;
        const count = try posix.read(self.readiness.read_file.handle, &bytes);
        try testing.expectEqual(@as(usize, 1), count);
        try testing.expectEqual(expected, bytes[0]);
    }
};

test "ticks preserve one fragmented receive until the complete frame arrives" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const descriptors = try Io.Threaded.pipe2(.{ .CLOEXEC = true });
    var read_file: Io.File = .{
        .handle = descriptors[0],
        .flags = .{ .nonblocking = false },
    };
    defer read_file.close(io);
    var write_file: Io.File = .{
        .handle = descriptors[1],
        .flags = .{ .nonblocking = false },
    };
    defer write_file.close(io);

    var read_buffer: [4]u8 = undefined;
    var file_reader = read_file.readerStreaming(io, &read_buffer);
    file_reader.mode = .streaming_simple;
    var scratch: [64]u8 = undefined;
    var inbox: Inbox = undefined;
    inbox.init(io, &file_reader.interface, &scratch);
    defer inbox.deinit();

    try testing.expectEqual(null, try inbox.next(0));
    const frame = testingx.hex("0004 08041001 0000000e 0000000f 3561626303003058595a");
    var message: ?wire.Message = null;
    for (frame, 0..) |byte, index| {
        try write_file.writeStreamingAll(io, &.{byte});
        const current = try inbox.next(0);
        if (index + 1 < frame.len) {
            try testing.expectEqual(null, current);
        } else {
            message = current;
        }
    }
    if (message == null) message = try inbox.next(1_000);

    try testing.expect(message != null);
    try testing.expectEqual(.MESSAGE_TYPE_RESPONSE, message.?.kind);
    try testing.expectEqualStrings("abcabcabcabcXYZ", message.?.body);
}

test "a completed message cancels its timer before the next receive" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const frames = testingx.hex(
        "0002 0806 00000000" ++
            "0004 08041001 0000000e 0000000f 3561626303003058595a",
    );
    var reader: Io.Reader = .fixed(frames);
    var scratch: [64]u8 = undefined;
    var inbox: Inbox = undefined;
    inbox.init(io, &reader, &scratch);
    defer inbox.deinit();

    const ping = try inbox.next(1_000) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(.MESSAGE_TYPE_PING, ping.kind);
    const response = try inbox.next(1_000) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(.MESSAGE_TYPE_RESPONSE, response.kind);
    try testing.expectEqualStrings("abcabcabcabcXYZ", response.body);
}

test "deinit cancels and joins a receive blocked mid-frame" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const descriptors = try Io.Threaded.pipe2(.{ .CLOEXEC = true });
    var read_file: Io.File = .{
        .handle = descriptors[0],
        .flags = .{ .nonblocking = false },
    };
    defer read_file.close(io);
    var write_file: Io.File = .{
        .handle = descriptors[1],
        .flags = .{ .nonblocking = false },
    };
    defer write_file.close(io);

    var read_buffer: [4]u8 = undefined;
    var file_reader = read_file.readerStreaming(io, &read_buffer);
    file_reader.mode = .streaming_simple;
    var scratch: [64]u8 = undefined;
    var inbox: Inbox = undefined;
    inbox.init(io, &file_reader.interface, &scratch);
    defer inbox.deinit();

    try write_file.writeStreamingAll(io, testingx.hex("00"));
    try testing.expectEqual(null, try inbox.next(1));
}

test "unavailable concurrency fails without leaving work behind" {
    var threaded: Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    var reader: Io.Reader = .fixed(testingx.hex("0002 0806 00000000"));
    var scratch: [16]u8 = undefined;
    var inbox: Inbox = undefined;
    inbox.init(io, &reader, &scratch);
    defer inbox.deinit();

    try testing.expectError(error.ConcurrencyUnavailable, inbox.next(0));
}

test "readiness is non-consuming and preserves a partial receive" {
    try requireLinux();
    var fixture: ReadinessFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const io = fixture.io();

    const frame = testingx.hex("0004 08041001 0000000e 0000000f 3561626303003058595a");
    try fixture.messages.write_file.writeStreamingAll(io, frame[0..3]);
    try fixture.readiness.write_file.writeStreamingAll(io, "w");
    const ready = try fixture.wait(1_000);
    try testing.expect(ready == .readable);
    try fixture.expectReadinessByte('w');

    try fixture.messages.write_file.writeStreamingAll(io, frame[3..]);
    const wake = try fixture.wait(1_000);
    switch (wake) {
        .message => |message| {
            try testing.expectEqual(.MESSAGE_TYPE_RESPONSE, message.kind);
            try testing.expectEqualStrings("abcabcabcabcXYZ", message.body);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "a quiet readiness descriptor reaches a finite timer tick" {
    try requireLinux();
    var fixture: ReadinessFixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const wake = try fixture.wait(5);
    try testing.expect(wake == .tick);
}

test "simultaneous message and readiness are both observed without queue loss" {
    try requireLinux();
    var fixture: ReadinessFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const io = fixture.io();

    const frame = testingx.hex("0002 0806 00000000");
    for (0..8) |_| {
        try fixture.messages.write_file.writeStreamingAll(io, frame);
        try fixture.readiness.write_file.writeStreamingAll(io, "r");
        var saw_message = false;
        var saw_readiness = false;
        for (0..4) |_| {
            if (saw_message and saw_readiness) break;
            const wake = try fixture.wait(1_000);
            switch (wake) {
                .message => |message| {
                    try testing.expectEqual(.MESSAGE_TYPE_PING, message.kind);
                    saw_message = true;
                },
                .readable => saw_readiness = true,
                .tick => return error.TestUnexpectedResult,
            }
        }
        try testing.expect(saw_message);
        try testing.expect(saw_readiness);
        try fixture.expectReadinessByte('r');
    }
}

test "a message cancels a quiet five-second readiness wait promptly" {
    try requireLinux();
    var fixture: ReadinessFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const io = fixture.io();

    try fixture.messages.write_file.writeStreamingAll(io, testingx.hex("0002 0806 00000000"));
    var timer: testingx.Timer = .start(io);
    const wake = try fixture.wait(5_000);
    try testing.expect(timer.read() < std.time.ns_per_s);
    switch (wake) {
        .message => |message| try testing.expectEqual(.MESSAGE_TYPE_PING, message.kind),
        else => return error.TestUnexpectedResult,
    }
}

test "cancellation joins a quiet readiness wait promptly" {
    try requireLinux();
    var fixture: ReadinessFixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const io = fixture.io();

    const Task = struct {
        fn run(fixture_: *ReadinessFixture, ready: *Io.Event) !void {
            ready.set(fixture_.io());
            _ = try fixture_.wait(5_000);
        }
    };
    var ready: Io.Event = .unset;
    var future = try io.concurrent(Task.run, .{ &fixture, &ready });
    defer _ = future.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
        else => unreachable,
    };
    const timeout: Io.Timeout = .{ .duration = .{
        .clock = .awake,
        .raw = .fromSeconds(1),
    } };
    try ready.waitTimeout(io, timeout);
    try io.sleep(.fromMilliseconds(25), .awake);
    var timer: testingx.Timer = .start(io);
    try testing.expectError(error.Canceled, future.cancel(io));
    try testing.expect(timer.read() < std.time.ns_per_s);
}

test "readiness reports hangup and rejects a negative descriptor" {
    try requireLinux();
    var fixture: ReadinessFixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    fixture.readiness.closeWrite(fixture.io());
    const wake = try fixture.wait(1_000);
    try testing.expect(wake == .readable);
    try testing.expectError(
        error.InvalidFileDescriptor,
        fixture.inbox.nextOrReadable(0, -1),
    );
}
