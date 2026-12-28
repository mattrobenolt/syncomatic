//! BEP envelope frames over borrowed bytes.
//!
//! A pre-authentication Hello frame is a 32-bit magic, a 16-bit payload length,
//! and an opaque Hello payload. A post-authentication frame is a 16-bit Header
//! length, an opaque Header, a 32-bit body length, and an opaque body. Reading
//! and writing never allocate: frame slices borrow the caller's buffer, and
//! `consumed` reports how many bytes the envelope took so coalesced frames can
//! be parsed in order.
//!
//! Limits match stock Syncthing v2.2.0: signed 16-bit lengths must keep their
//! high bit clear (at most 32767 bytes), and message bodies are capped at
//! `protocol.MaxMessageLen` (500,000,000 bytes). The payloads stay opaque here;
//! protobuf and LZ4 belong above this layer.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const testingx = @import("testingx");

/// Current BEP Hello magic; older peers used other values.
pub const hello_magic: u32 = 0x2EA7D90B;

/// Version 13 Hello magic, retained only to classify old peers.
const version13_hello_magic: u32 = 0x9F79BC40;

/// Largest Hello payload length allowed by the signed 16-bit length word.
pub const max_hello_len: u16 = 32767;

/// Largest post-Hello Header length allowed by the signed 16-bit length word.
pub const max_header_len: u16 = 32767;

/// Largest post-Hello body length accepted on the wire.
pub const max_message_len: u32 = 500_000_000;

const magic_len: usize = 4;
const hello_length_len: usize = 2;
const hello_prefix_len: usize = magic_len + hello_length_len;
const header_length_len: usize = 2;
const message_length_len: usize = 4;
const message_overhead_len: u32 = header_length_len + message_length_len;

/// A decoded Hello envelope.
pub const HelloFrame = struct {
    payload: []const u8,
    consumed: u32,
};

/// Result of parsing a Hello envelope from the current input buffer.
pub const HelloRead = union(enum) {
    /// The input is a valid prefix; append more bytes and retry.
    need_more,
    frame: HelloFrame,
};

/// A decoded post-Hello envelope with opaque Header and body bytes.
pub const MessageFrame = struct {
    header: []const u8,
    body: []const u8,
    consumed: u32,
};

/// Result of parsing a post-Hello envelope from the current input buffer.
pub const MessageRead = union(enum) {
    /// The input is a valid prefix; append more bytes and retry.
    need_more,
    frame: MessageFrame,
};

/// Errors reported while parsing an envelope. Malformed frames never wait for
/// bytes beyond the field that proves them invalid.
pub const ReadError = error{
    TooOldVersion,
    UnknownMagic,
    HelloTooLarge,
    HeaderTooLarge,
    MessageTooLarge,
};

/// Errors reported while writing an envelope into a caller-owned buffer.
pub const WriteError = error{
    OutputTooSmall,
    HelloTooLarge,
    HeaderTooLarge,
    MessageTooLarge,
};

/// Parse one Hello frame from the start of `input`.
///
/// Old and unknown magic values are reported as soon as four bytes are
/// available. Length limits are checked as soon as their length word arrives,
/// before waiting for the rest of the frame.
pub fn readHello(input: []const u8) ReadError!HelloRead {
    if (input.len < magic_len) return .need_more;
    const magic = mem.readInt(u32, input[0..magic_len], .big);
    switch (magic) {
        hello_magic => {},
        // Old ClusterConfig first words and the v13 Hello magic are peers too
        // old for stock Syncthing v2.2.0 to speak the current protocol.
        0x00010001, 0x00010000, version13_hello_magic => return error.TooOldVersion,
        else => return error.UnknownMagic,
    }

    if (input.len < hello_prefix_len) return .need_more;
    const payload_len = mem.readInt(u16, input[magic_len..hello_prefix_len], .big);
    if (payload_len > max_hello_len) return error.HelloTooLarge;

    const total = hello_prefix_len + @as(usize, payload_len);
    if (input.len < total) return .need_more;

    return .{ .frame = .{
        .payload = input[hello_prefix_len..total],
        .consumed = @intCast(total),
    } };
}

/// Parse one post-Hello envelope from the start of `input`.
///
/// The Header and body are opaque protobuf or compressed bytes and are
/// returned as slices of `input`. Empty Headers and empty bodies are valid.
pub fn readMessage(input: []const u8) ReadError!MessageRead {
    if (input.len < header_length_len) return .need_more;
    const header_len = mem.readInt(u16, input[0..header_length_len], .big);
    if (header_len > max_header_len) return error.HeaderTooLarge;

    const body_length_offset = header_length_len + @as(usize, header_len);
    const after_body_length = body_length_offset + message_length_len;
    if (input.len < after_body_length) return .need_more;

    const body_len = mem.readInt(
        u32,
        input[body_length_offset..][0..message_length_len],
        .big,
    );
    if (body_len > max_message_len) return error.MessageTooLarge;

    const total = after_body_length + @as(usize, body_len);
    if (input.len < total) return .need_more;

    return .{ .frame = .{
        .header = input[header_length_len..body_length_offset],
        .body = input[after_body_length..total],
        .consumed = @intCast(total),
    } };
}

/// Write one Hello frame into `out`, returning the number of bytes written.
///
/// The buffer is left untouched when an error is returned.
pub fn writeHello(out: []u8, payload: []const u8) WriteError!u32 {
    if (payload.len > max_hello_len) return error.HelloTooLarge;
    const payload_len: u16 = @intCast(payload.len);
    const total = hello_prefix_len + @as(usize, payload_len);
    if (out.len < total) return error.OutputTooSmall;

    mem.writeInt(u32, out[0..magic_len], hello_magic, .big);
    mem.writeInt(u16, out[magic_len..hello_prefix_len], payload_len, .big);
    @memcpy(out[hello_prefix_len..total], payload);
    return @intCast(total);
}

/// Write one post-Hello envelope into `out`, returning bytes written.
///
/// The buffer is left untouched when an error is returned.
pub fn writeMessage(out: []u8, header: []const u8, body: []const u8) WriteError!u32 {
    const sizes = try messageSizes(header.len, body.len);
    const total: usize = @intCast(sizes.total);
    if (out.len < total) return error.OutputTooSmall;

    mem.writeInt(u16, out[0..header_length_len], sizes.header, .big);
    const body_length_offset = header_length_len + @as(usize, sizes.header);
    @memcpy(out[header_length_len..body_length_offset], header);
    mem.writeInt(
        u32,
        out[body_length_offset..][0..message_length_len],
        sizes.body,
        .big,
    );
    const body_offset = body_length_offset + message_length_len;
    @memcpy(out[body_offset..total], body);
    return sizes.total;
}

const MessageSizes = struct {
    header: u16,
    body: u32,
    total: u32,
};

fn messageSizes(header_len: usize, body_len: usize) WriteError!MessageSizes {
    if (header_len > max_header_len) return error.HeaderTooLarge;
    if (body_len > max_message_len) return error.MessageTooLarge;

    const header: u16 = @intCast(header_len);
    const body: u32 = @intCast(body_len);
    const total: u32 = message_overhead_len + @as(u32, header) + body;
    return .{ .header = header, .body = body, .total = total };
}

fn expectHelloFrame(result: HelloRead) !HelloFrame {
    return switch (result) {
        .need_more => error.TestUnexpectedResult,
        .frame => |frame| frame,
    };
}

fn expectHelloNeedMore(result: HelloRead) !void {
    switch (result) {
        .need_more => {},
        .frame => return error.TestUnexpectedResult,
    }
}

fn expectMessageFrame(result: MessageRead) !MessageFrame {
    return switch (result) {
        .need_more => error.TestUnexpectedResult,
        .frame => |frame| frame,
    };
}

fn expectMessageNeedMore(result: MessageRead) !void {
    switch (result) {
        .need_more => {},
        .frame => return error.TestUnexpectedResult,
    }
}

const fixtures = struct {
    const hello = "2ea7d90b 0003 0801ff";
    const hello_empty = "2ea7d90b 0000";
    const hello_old_v12 = "00010001";
    const hello_old_v12_no_compression = "00010000";
    const hello_old_v13 = "9f79bc40";
    const hello_unknown = "12345678";
    const message = "0002 0801 00000003 00ff10";
    const message_empty = "000000000000";
    const message_header_only = "0002 0801 00000000";
    const message_body_only = "0000 00000003 00ff10";
    const header_length_max = "7fff";
    const header_length_too_large = "8000";
    const header_length_all_ones = "ffff";
    const body_length_max = "0000 1dcd6500";
    const body_length_too_large = "0000 1dcd6501";
    const body_length_negative = "0000 80000000";
    const body_length_all_ones = "0000 ffffffff";
};

test "hello round trip matches wire fixtures" {
    const wire = testingx.hex(fixtures.hello);
    const payload = testingx.hex("0801ff");
    var out: [32]u8 = undefined;
    const written = try writeHello(&out, payload);
    try testing.expectEqual(@as(u32, @intCast(wire.len)), written);
    try testing.expectEqualSlices(u8, wire, out[0..@intCast(written)]);

    const frame = try expectHelloFrame(try readHello(wire));
    try testing.expectEqual(@as(u32, @intCast(wire.len)), frame.consumed);
    try testing.expectEqualSlices(u8, payload, frame.payload);
    try testing.expectEqual(
        @intFromPtr(wire[hello_prefix_len..].ptr),
        @intFromPtr(frame.payload.ptr),
    );

    const empty_wire = testingx.hex(fixtures.hello_empty);
    const empty_written = try writeHello(&out, "");
    try testing.expectEqual(@as(u32, @intCast(empty_wire.len)), empty_written);
    try testing.expectEqualSlices(u8, empty_wire, out[0..@intCast(empty_written)]);
    const empty_frame = try expectHelloFrame(try readHello(empty_wire));
    try testing.expectEqual(@as(usize, 0), empty_frame.payload.len);
    try testing.expectEqual(@as(u32, 6), empty_frame.consumed);
}

test "hello splits at every byte" {
    const wires = [_][]const u8{
        testingx.hex(fixtures.hello),
        testingx.hex(fixtures.hello_empty),
    };
    for (wires) |wire| {
        for (0..wire.len) |prefix_len| {
            try expectHelloNeedMore(try readHello(wire[0..prefix_len]));
        }
        const frame = try expectHelloFrame(try readHello(wire));
        try testing.expectEqual(@as(u32, @intCast(wire.len)), frame.consumed);
    }
}

test "hello classifies old and unknown magic" {
    const old = [_][]const u8{
        testingx.hex(fixtures.hello_old_v12),
        testingx.hex(fixtures.hello_old_v12_no_compression),
        testingx.hex(fixtures.hello_old_v13),
    };
    for (old) |wire| {
        try testing.expectError(error.TooOldVersion, readHello(wire));
    }
    try testing.expectError(
        error.UnknownMagic,
        readHello(testingx.hex(fixtures.hello_unknown)),
    );
}

test "hello enforces payload length cap" {
    try expectHelloNeedMore(try readHello(testingx.hex("2ea7d90b 7fff")));
    try testing.expectError(
        error.HelloTooLarge,
        readHello(testingx.hex("2ea7d90b 8000")),
    );
    try testing.expectError(
        error.HelloTooLarge,
        readHello(testingx.hex("2ea7d90b ffff")),
    );

    const max_payload = @as(usize, max_hello_len);
    var payload: [max_payload + 1]u8 = undefined;
    @memset(&payload, 0xA5);
    var wire: [hello_prefix_len + max_payload]u8 = undefined;
    const written = try writeHello(&wire, payload[0..max_payload]);
    try testing.expectEqual(@as(u32, @intCast(wire.len)), written);
    const frame = try expectHelloFrame(try readHello(&wire));
    try testing.expectEqual(@as(u32, @intCast(wire.len)), frame.consumed);
    try testing.expectEqualSlices(u8, payload[0..max_payload], frame.payload);

    var out: [hello_prefix_len]u8 = undefined;
    try testing.expectError(error.HelloTooLarge, writeHello(&out, &payload));
}

test "message round trip matches wire fixture" {
    const wire = testingx.hex(fixtures.message);
    const header = testingx.hex("0801");
    const body = testingx.hex("00ff10");
    var out: [32]u8 = undefined;
    const written = try writeMessage(&out, header, body);
    try testing.expectEqual(@as(u32, @intCast(wire.len)), written);
    try testing.expectEqualSlices(u8, wire, out[0..@intCast(written)]);

    const frame = try expectMessageFrame(try readMessage(wire));
    try testing.expectEqual(@as(u32, @intCast(wire.len)), frame.consumed);
    try testing.expectEqualSlices(u8, header, frame.header);
    try testing.expectEqualSlices(u8, body, frame.body);
    try testing.expectEqual(
        @intFromPtr(wire[header_length_len..].ptr),
        @intFromPtr(frame.header.ptr),
    );
    const body_offset = header_length_len + header.len + message_length_len;
    try testing.expectEqual(
        @intFromPtr(wire[body_offset..].ptr),
        @intFromPtr(frame.body.ptr),
    );
}

test "message accepts empty header and empty body" {
    const empty_wire = testingx.hex(fixtures.message_empty);
    var out: [16]u8 = undefined;
    const empty_written = try writeMessage(&out, "", "");
    try testing.expectEqual(@as(u32, @intCast(empty_wire.len)), empty_written);
    try testing.expectEqualSlices(u8, empty_wire, out[0..@intCast(empty_written)]);
    const empty_frame = try expectMessageFrame(try readMessage(empty_wire));
    try testing.expectEqual(@as(usize, 0), empty_frame.header.len);
    try testing.expectEqual(@as(usize, 0), empty_frame.body.len);
    try testing.expectEqual(@as(u32, 6), empty_frame.consumed);

    const header = testingx.hex("0801");
    const header_wire = testingx.hex(fixtures.message_header_only);
    const header_written = try writeMessage(&out, header, "");
    try testing.expectEqualSlices(u8, header_wire, out[0..@intCast(header_written)]);
    const header_frame = try expectMessageFrame(try readMessage(header_wire));
    try testing.expectEqualSlices(u8, header, header_frame.header);
    try testing.expectEqual(@as(usize, 0), header_frame.body.len);
    try testing.expectEqual(@as(u32, 8), header_frame.consumed);

    const body = testingx.hex("00ff10");
    const body_wire = testingx.hex(fixtures.message_body_only);
    const body_written = try writeMessage(&out, "", body);
    try testing.expectEqualSlices(u8, body_wire, out[0..@intCast(body_written)]);
    const body_frame = try expectMessageFrame(try readMessage(body_wire));
    try testing.expectEqual(@as(usize, 0), body_frame.header.len);
    try testing.expectEqualSlices(u8, body, body_frame.body);
    try testing.expectEqual(@as(u32, 9), body_frame.consumed);
}

test "message splits at every byte" {
    const wires = [_][]const u8{
        testingx.hex(fixtures.message),
        testingx.hex(fixtures.message_empty),
        testingx.hex(fixtures.message_header_only),
        testingx.hex(fixtures.message_body_only),
    };
    for (wires) |wire| {
        for (0..wire.len) |prefix_len| {
            try expectMessageNeedMore(try readMessage(wire[0..prefix_len]));
        }
        const frame = try expectMessageFrame(try readMessage(wire));
        try testing.expectEqual(@as(u32, @intCast(wire.len)), frame.consumed);
    }
}

test "coalesced frames consume exactly one frame each" {
    const hello_payload = testingx.hex("0801ff");
    const first_header = testingx.hex("0801");
    const first_body = testingx.hex("00ff10");
    const second_body = testingx.hex("deadbeef");

    var buffer: [64]u8 = undefined;
    var used: usize = 0;
    const hello_written: u32 = try writeHello(buffer[used..], hello_payload);
    used += @intCast(hello_written);
    const first_written: u32 = try writeMessage(
        buffer[used..],
        first_header,
        first_body,
    );
    used += @intCast(first_written);
    const second_written: u32 = try writeMessage(buffer[used..], "", second_body);
    used += @intCast(second_written);

    var remaining = buffer[0..used];
    const hello = try expectHelloFrame(try readHello(remaining));
    try testing.expectEqualSlices(u8, hello_payload, hello.payload);
    remaining = remaining[@intCast(hello.consumed)..];

    const first = try expectMessageFrame(try readMessage(remaining));
    try testing.expectEqualSlices(u8, first_header, first.header);
    try testing.expectEqualSlices(u8, first_body, first.body);
    remaining = remaining[@intCast(first.consumed)..];

    const second = try expectMessageFrame(try readMessage(remaining));
    try testing.expectEqual(@as(usize, 0), second.header.len);
    try testing.expectEqualSlices(u8, second_body, second.body);
    remaining = remaining[@intCast(second.consumed)..];
    try testing.expectEqual(@as(usize, 0), remaining.len);
}

test "message enforces header length cap" {
    try expectMessageNeedMore(
        try readMessage(testingx.hex(fixtures.header_length_max)),
    );
    try testing.expectError(
        error.HeaderTooLarge,
        readMessage(testingx.hex(fixtures.header_length_too_large)),
    );
    try testing.expectError(
        error.HeaderTooLarge,
        readMessage(testingx.hex(fixtures.header_length_all_ones)),
    );

    const max_header = @as(usize, max_header_len);
    const max_wire_len = header_length_len + max_header + message_length_len;
    var wire: [max_wire_len]u8 = undefined;
    mem.writeInt(u16, wire[0..header_length_len], max_header_len, .big);
    @memset(wire[header_length_len .. header_length_len + max_header], 0xA5);
    mem.writeInt(
        u32,
        wire[header_length_len + max_header ..][0..message_length_len],
        0,
        .big,
    );
    const frame = try expectMessageFrame(try readMessage(&wire));
    try testing.expectEqual(max_header, frame.header.len);
    try testing.expectEqual(@as(usize, 0), frame.body.len);
    try testing.expectEqual(@as(u32, @intCast(wire.len)), frame.consumed);
    try testing.expectEqual(@as(u8, 0xA5), frame.header[0]);
    try testing.expectEqual(@as(u8, 0xA5), frame.header[frame.header.len - 1]);
}

test "message enforces body length cap" {
    try expectMessageNeedMore(
        try readMessage(testingx.hex(fixtures.body_length_max)),
    );
    const too_large = [_][]const u8{
        testingx.hex(fixtures.body_length_too_large),
        testingx.hex(fixtures.body_length_negative),
        testingx.hex(fixtures.body_length_all_ones),
    };
    for (too_large) |wire| {
        try testing.expectError(error.MessageTooLarge, readMessage(wire));
    }
}

test "writer enforces caps and output bounds" {
    const max_header = @as(usize, max_header_len);
    const max_body = @as(usize, max_message_len);
    const sizes = try messageSizes(max_header, max_body);
    try testing.expectEqual(max_header_len, sizes.header);
    try testing.expectEqual(max_message_len, sizes.body);
    try testing.expectEqual(@as(u32, 500_032_773), sizes.total);
    try testing.expectError(
        error.HeaderTooLarge,
        messageSizes(max_header + 1, 0),
    );
    try testing.expectError(
        error.MessageTooLarge,
        messageSizes(0, max_body + 1),
    );

    var out: [5]u8 = undefined;
    @memset(&out, 0xAA);
    const untouched = out;
    try testing.expectError(error.OutputTooSmall, writeHello(&out, ""));
    try testing.expectError(error.OutputTooSmall, writeMessage(&out, "", ""));
    try testing.expectEqualSlices(u8, &untouched, &out);
}
