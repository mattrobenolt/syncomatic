//! Bounded, stateless BEP framing over `std.Io` readers and writers.
//!
//! The caller supplies a per-message arena to read functions. Returned slices
//! and decoded strings borrow that arena until it is reset. Message bodies are
//! limited to 16 MiB both on the wire and after BEP's raw-LZ4 expansion. Writes
//! are always uncompressed and flushed before returning.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const lz4 = @import("compress").lz4;
const pb = @import("protobuf");
const testingx = @import("testingx");

/// Largest compressed or expanded post-Hello body accepted by this module.
pub const max_message_len: u32 = 16 * 1024 * 1024;

/// One post-Hello envelope. `body` is expanded and owned by the caller's arena.
pub const Message = struct {
    kind: bep.messages.MessageType,
    body: []const u8,
};

const hello_prefix_len = 6;
const header_buffer_len = 8;
const expanded_length_len = 4;

/// Encode and flush one pre-authentication Hello frame.
pub fn sendHello(w: *Io.Writer, hello: bep.Hello) !void {
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    const payload_len = pb.encodedSize(bep.Hello, hello, options);
    if (payload_len > bep.frame.max_hello_len) return error.HelloTooLarge;

    const wire_len: u16 = @intCast(payload_len);
    try w.writeInt(u32, bep.frame.hello_magic, .big);
    try w.writeInt(u16, wire_len, .big);
    try pb.encode(bep.Hello, hello, options, w);
    try w.flush();
}

/// Read one Hello frame, borrowing decoded strings from `gpa`.
pub fn readHello(r: *Io.Reader, gpa: Allocator) !bep.Hello {
    var prefix: [hello_prefix_len]u8 = undefined;
    try r.readSliceAll(&prefix);

    // The sans-I/O parser validates current, old, and unknown magic values and
    // the signed-length limit before any payload allocation takes place.
    _ = try bep.frame.readHello(&prefix);
    const payload_len = mem.readInt(u16, prefix[4..hello_prefix_len], .big);
    const payload = try gpa.alloc(u8, payload_len);
    try r.readSliceAll(payload);

    const options: pb.DecodeOptions = .{ .validate_utf8 = true };
    return pb.decodeFromSliceLeaky(bep.Hello, gpa, payload, options);
}

/// Encode and flush one uncompressed post-Hello message.
pub fn send(
    w: *Io.Writer,
    kind: bep.messages.MessageType,
    message: anytype,
) !void {
    const T = @TypeOf(message);
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    const body_len = pb.encodedSize(T, message, options);
    if (body_len > max_message_len) return error.MessageTooLarge;

    const header: bep.Header = .{
        .type = kind,
        .compression = .MESSAGE_COMPRESSION_NONE,
    };
    const header_len = pb.encodedSize(bep.Header, header, options);
    if (header_len > bep.frame.max_header_len) return error.HeaderTooLarge;

    // A valid uncompressed Header is at most two bytes. Keep encoding off the
    // network writer so every local length check finishes before the first write.
    var header_storage: [header_buffer_len]u8 = undefined;
    var header_writer: Io.Writer = .fixed(&header_storage);
    try pb.encode(bep.Header, header, options, &header_writer);

    const wire_header_len: u16 = @intCast(header_len);
    const wire_body_len: u32 = @intCast(body_len);
    try w.writeInt(u16, wire_header_len, .big);
    try w.writeAll(header_writer.buffered());
    try w.writeInt(u32, wire_body_len, .big);
    try pb.encode(T, message, options, w);
    try w.flush();
}

/// Read one post-Hello message and expand its body when necessary.
pub fn receive(r: *Io.Reader, gpa: Allocator) !Message {
    const header_len = try r.takeInt(u16, .big);
    if (header_len > bep.frame.max_header_len) return error.HeaderTooLarge;

    const header_bytes = try gpa.alloc(u8, header_len);
    try r.readSliceAll(header_bytes);
    const decode_options: pb.DecodeOptions = .{ .validate_utf8 = true };
    const header = try pb.decodeFromSliceLeaky(
        bep.Header,
        gpa,
        header_bytes,
        decode_options,
    );

    const body_len = try r.takeInt(u32, .big);
    if (body_len > max_message_len) return error.MessageTooLarge;
    const body = try gpa.alloc(u8, body_len);
    try r.readSliceAll(body);

    return switch (header.compression) {
        .MESSAGE_COMPRESSION_NONE => .{ .kind = header.type, .body = body },
        .MESSAGE_COMPRESSION_LZ4 => .{
            .kind = header.type,
            .body = try expandLz4(gpa, body),
        },
    };
}

/// Expand Syncthing's big-endian uncompressed length plus one raw LZ4 block.
fn expandLz4(gpa: Allocator, compressed: []const u8) ![]const u8 {
    if (compressed.len < expanded_length_len) return error.InvalidCompressedMessage;

    const expanded_len = mem.readInt(u32, compressed[0..expanded_length_len], .big);
    if (expanded_len > max_message_len) return error.MessageTooLarge;
    const expanded = try gpa.alloc(u8, expanded_len);
    const written = try lz4.decode.decompressBlock(
        compressed[expanded_length_len..],
        expanded,
    );
    return expanded[0..written];
}

/// A reader that supplies at most one byte per refill, with enough contiguous
/// buffer for the largest integer prefix used by the framing layer.
const OneByte = struct {
    source: []const u8,
    storage: [4]u8 = undefined,
    reader: Io.Reader,

    fn init(self: *OneByte, source: []const u8) void {
        self.* = .{
            .source = source,
            .reader = .{
                .vtable = &.{ .stream = stream },
                .buffer = &self.storage,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *OneByte = @alignCast(@fieldParentPtr("reader", r));
        if (self.source.len == 0) return error.EndOfStream;
        const written = try w.write(self.source[0..limit.minInt(1)]);
        self.source = self.source[written..];
        return written;
    }
};

const compressed_response = testingx.hex(
    "0004 08041001 0000000e 0000000f 3561626303003058595a",
);

test "Hello round trip survives one-byte fragmentation" {
    const gpa = testing.allocator;
    const hello: bep.Hello = .{
        .device_name = "disposable-pull",
        .client_name = "syncthing",
        .client_version = "v2.2.0",
        .num_connections = 1,
        .timestamp = 1_700_000_000,
    };
    var storage: [256]u8 = undefined;
    var writer: Io.Writer = .fixed(&storage);
    try sendHello(&writer, hello);

    try testing.expectEqualSlices(u8, testingx.hex("2ea7d90b"), writer.buffered()[0..4]);
    var arena: ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var input: OneByte = undefined;
    input.init(writer.buffered());
    const decoded = try readHello(&input.reader, arena.allocator());
    try testing.expectEqualStrings(hello.device_name, decoded.device_name);
    try testing.expectEqualStrings(hello.client_name, decoded.client_name);
    try testing.expectEqualStrings(hello.client_version, decoded.client_version);
    try testing.expectEqual(hello.num_connections, decoded.num_connections);
    try testing.expectEqual(hello.timestamp, decoded.timestamp);
}

test "every truncated Hello prefix fails without a partial value" {
    const hello: bep.Hello = .{ .device_name = "fragmented", .timestamp = 1 };
    var storage: [128]u8 = undefined;
    var writer: Io.Writer = .fixed(&storage);
    try sendHello(&writer, hello);

    for (0..writer.buffered().len) |prefix_len| {
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var input: Io.Reader = .fixed(writer.buffered()[0..prefix_len]);
        try testing.expectError(
            error.EndOfStream,
            readHello(&input, arena.allocator()),
        );
    }
}

test "send writes an uncompressed Ping and receive consumes exactly one frame" {
    var storage: [64]u8 = undefined;
    var writer: Io.Writer = .fixed(&storage);
    try send(&writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try testing.expectEqualSlices(
        u8,
        testingx.hex("0002 0806 00000000"),
        writer.buffered(),
    );

    const response: bep.Response = .{ .id = 9, .data = "block" };
    try send(&writer, .MESSAGE_TYPE_RESPONSE, response);
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var input: Io.Reader = .fixed(writer.buffered());
    const ping = try receive(&input, arena.allocator());
    try testing.expectEqual(bep.messages.MessageType.MESSAGE_TYPE_PING, ping.kind);
    try testing.expectEqual(@as(usize, 0), ping.body.len);
    const reply = try receive(&input, arena.allocator());
    try testing.expectEqual(bep.messages.MessageType.MESSAGE_TYPE_RESPONSE, reply.kind);
    const decoded = try pb.decodeFromSliceLeaky(
        bep.Response,
        arena.allocator(),
        reply.body,
        .{ .validate_utf8 = true },
    );
    try testing.expectEqual(response.id, decoded.id);
    try testing.expectEqualSlices(u8, response.data, decoded.data);
}

test "receive expands an independently composed raw LZ4 block" {
    // The block is three literals "abc", a nine-byte match at offset three,
    // then final literals "XYZ". It does not use this package's LZ4 encoder.
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var input: OneByte = undefined;
    input.init(compressed_response);
    const message = try receive(&input.reader, arena.allocator());
    try testing.expectEqual(bep.messages.MessageType.MESSAGE_TYPE_RESPONSE, message.kind);
    try testing.expectEqualStrings("abcabcabcabcXYZ", message.body);
}

test "receive rejects unknown message types and compression before a body" {
    const cases = [_][]const u8{
        testingx.hex("0002 0863"),
        testingx.hex("0004 08041063"),
    };
    for (cases) |wire| {
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var input: Io.Reader = .fixed(wire);
        try testing.expectError(error.UnknownEnumValue, receive(&input, arena.allocator()));
    }
}

test "receive checks wire lengths before allocation" {
    var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    const gpa = failing.allocator();

    var header_input: Io.Reader = .fixed(testingx.hex("8000"));
    try testing.expectError(error.HeaderTooLarge, receive(&header_input, gpa));

    var body_input: Io.Reader = .fixed(testingx.hex("0000 01000001"));
    try testing.expectError(error.MessageTooLarge, receive(&body_input, gpa));
}

test "receive rejects bad compressed lengths and corrupt blocks" {
    const cases = [_]struct { wire: []const u8, expected: anyerror }{
        .{
            .wire = testingx.hex("0004 08041001 00000003 000000"),
            .expected = error.InvalidCompressedMessage,
        },
        .{
            .wire = testingx.hex("0004 08041001 00000005 0100000100"),
            .expected = error.MessageTooLarge,
        },
        .{
            .wire = testingx.hex("0004 08041001 0000000e 0000000e3561626303003058595a"),
            .expected = error.DecompressionFailed,
        },
        .{
            .wire = testingx.hex("0004 08041001 0000000e 000000103561626303003058595a"),
            .expected = error.DecompressionFailed,
        },
        .{
            .wire = testingx.hex("0004 08041001 0000000e 0000000f3561626300003058595a"),
            .expected = error.DecompressionFailed,
        },
    };
    for (cases) |case| {
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var input: Io.Reader = .fixed(case.wire);
        try testing.expectError(case.expected, receive(&input, arena.allocator()));
    }
}

test "receive rejects a truncated message body" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var input: Io.Reader = .fixed(testingx.hex("0000 00000003 0801"));
    try testing.expectError(error.EndOfStream, receive(&input, arena.allocator()));
}

test "send rejects an oversized body before writing" {
    const gpa = testing.allocator;
    const data = try gpa.alloc(u8, max_message_len + 1);
    defer gpa.free(data);
    const response: bep.Response = .{ .data = data };
    var storage: [1]u8 = undefined;
    var writer: Io.Writer = .fixed(&storage);
    try testing.expectError(
        error.MessageTooLarge,
        send(&writer, .MESSAGE_TYPE_RESPONSE, response),
    );
    try testing.expectEqual(@as(usize, 0), writer.buffered().len);
}
