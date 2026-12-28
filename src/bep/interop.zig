//! Interoperability checks against canonical bytes from the Syncthing Go
//! codecs.
//!
//! Each fixture must decode with the Zig descriptors and re-encode to the same
//! bytes. An encoder that drops or reorders a field, or silently skips an
//! unknown field, fails on the byte comparison.

const std = @import("std");
const print = std.debug.print;
const Io = std.Io;
const testing = std.testing;

const pb = @import("protobuf");
const testingx = @import("testingx");

const messages = @import("messages.zig");

/// One embedded Go fixture and the Zig message that must round-trip it.
const Fixture = struct {
    name: []const u8,
    Message: type,
    bytes: []const u8,
};

const fixtures = [_]Fixture{
    .{
        .name = "Hello",
        .Message = messages.Hello,
        .bytes = testingx.hex(@embedFile("testdata/hello.hex")),
    },
    .{
        .name = "Header",
        .Message = messages.Header,
        .bytes = testingx.hex(@embedFile("testdata/header.hex")),
    },
    .{
        .name = "ClusterConfig",
        .Message = messages.ClusterConfig,
        .bytes = testingx.hex(@embedFile("testdata/clusterconfig.hex")),
    },
    .{
        .name = "Index",
        .Message = messages.Index,
        .bytes = testingx.hex(@embedFile("testdata/index.hex")),
    },
    .{
        .name = "IndexUpdate",
        .Message = messages.IndexUpdate,
        .bytes = testingx.hex(@embedFile("testdata/indexupdate.hex")),
    },
    .{
        .name = "Request",
        .Message = messages.Request,
        .bytes = testingx.hex(@embedFile("testdata/request.hex")),
    },
    .{
        .name = "Response",
        .Message = messages.Response,
        .bytes = testingx.hex(@embedFile("testdata/response.hex")),
    },
    .{
        .name = "DownloadProgress",
        .Message = messages.DownloadProgress,
        .bytes = testingx.hex(@embedFile("testdata/downloadprogress.hex")),
    },
    .{
        .name = "Ping",
        .Message = messages.Ping,
        .bytes = testingx.hex(@embedFile("testdata/ping.hex")),
    },
    .{
        .name = "Close",
        .Message = messages.Close,
        .bytes = testingx.hex(@embedFile("testdata/close.hex")),
    },
};

test "Go canonical fixtures decode and re-encode byte for byte" {
    inline for (fixtures) |fixture| {
        expectRoundTrip(fixture.Message, fixture.bytes) catch |err| {
            print("fixture {s}: {s}\n", .{ fixture.name, @errorName(err) });
            return err;
        };
    }
}

test "unknown fields survive a decode and encode" {
    var suffix_buffer: [64]u8 = undefined;
    const suffix = try unknownSuffix(&suffix_buffer);

    inline for (fixtures) |fixture| {
        const input = try testing.allocator.alloc(u8, fixture.bytes.len + suffix.len);
        defer testing.allocator.free(input);
        @memcpy(input[0..fixture.bytes.len], fixture.bytes);
        @memcpy(input[fixture.bytes.len..], suffix);

        expectRoundTrip(fixture.Message, input) catch |err| {
            print("fixture {s} with unknown fields: {s}\n", .{ fixture.name, @errorName(err) });
            return err;
        };
    }
}

/// Encode the decoded fixture and check both the byte count and the bytes.
fn expectRoundTrip(comptime Message: type, input: []const u8) !void {
    var parsed = try pb.decodeFromSlice(Message, testing.allocator, input, .{});
    defer parsed.deinit();

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try pb.encode(Message, parsed.value, .{}, &out.writer);

    try testing.expectEqual(pb.encodedSize(Message, parsed.value, .{}), out.written().len);
    try testing.expectEqualSlices(u8, input, out.written());
}

/// Four unknown fields, one for each wire type. The field numbers sit above
/// every BEP field number, so a canonical encoder appends them after the
/// declared fields.
fn unknownSuffix(buffer: *[64]u8) ![]const u8 {
    var io: Io.Writer = .fixed(buffer);
    var writer: pb.Writer = .init(&io);
    const base: u32 = 0x1F00_0000;

    try writer.writeTag(try .init(base, .varint));
    try writer.writeScalar(.u64, 300);
    try writer.writeTag(try .init(base + 1, .fixed32));
    try writer.writeScalar(.fixed32, 0xDEAD_BEEF);
    try writer.writeTag(try .init(base + 2, .fixed64));
    try writer.writeScalar(.fixed64, 0x0123_4567_89AB_CDEF);
    try writer.writeTag(try .init(base + 3, .len));
    try writer.writeLen("unknown");

    return io.buffered();
}
