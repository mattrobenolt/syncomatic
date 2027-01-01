//! One persistent BEP receive with monotonic ticks that do not disturb framing.
//!
//! `scratch` backs one complete frame through a fixed-buffer allocator. It
//! must fit the header, body, and optional expansion, or receive returns
//! `error.OutOfMemory`. The caller must keep it and the reader alive until
//! `deinit`, and must not move the `Inbox` after `init`. Message bytes remain
//! valid until the next `next`
//! call. After any error, the caller must discard the connection: canceling a
//! partial receive makes its framing state unusable.

const std = @import("std");
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const testing = std.testing;

const testingx = @import("testingx");

const wire = @import("wire.zig");

const receive_result = @typeInfo(@TypeOf(wire.receive)).@"fn".return_type.?;

const Event = union(enum) {
    message: receive_result,
    tick: Io.Cancelable!void,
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

        self.select.concurrent(.tick, waitForTick, .{ self.io, timeout_ms }) catch |err| {
            self.cancelTasks();
            return err;
        };

        const event = self.select.await() catch |err| {
            self.cancelTasks();
            return err;
        };
        return switch (event) {
            .tick => |result| {
                result catch |err| {
                    self.cancelTasks();
                    return err;
                };
                return null;
            },
            .message => |result| {
                self.cancelTasks();
                return try result;
            },
        };
    }

    fn cancelTasks(self: *Inbox) void {
        self.select.cancelDiscard();
        self.select = .init(self.io, &self.events);
        self.receive_state = .idle;
    }

    fn waitForTick(io: Io, timeout_ms: u32) Io.Cancelable!void {
        const duration: Io.Clock.Duration = .{
            .raw = .fromMilliseconds(timeout_ms),
            .clock = .awake,
        };
        try duration.sleep(io);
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
