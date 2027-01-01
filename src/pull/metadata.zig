//! Working-memory BEP file metadata with platform data kept out of line.
//!
//! The full protobuf schema remains the only wire and persisted representation.
//! Conversions borrow every nested value; only a present PlatformData struct is
//! copied into the caller's arena so the compact row does not borrow a stack slot.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const WireFileInfo = bep.messages.FileInfo;
const pb = @import("protobuf");
const testingx = @import("testingx");

/// Field defaults mirror the BEP schema; only platform storage differs.
// ast-grep-ignore: public-struct-field-default -- mirrors bep.messages.FileInfo schema defaults
pub const FileInfo = struct {
    name: []const u8 = "",
    type: bep.messages.FileInfoType = .FILE_INFO_TYPE_FILE,
    size: i64 = 0,
    permissions: u32 = 0,
    modified_s: i64 = 0,
    deleted: bool = false,
    invalid: bool = false,
    no_permissions: bool = false,
    version: ?bep.messages.Vector = null,
    sequence: i64 = 0,
    modified_ns: i32 = 0,
    modified_by: u64 = 0,
    block_size: i32 = 0,
    platform: ?*const bep.messages.PlatformData = null,
    blocks: []const bep.messages.BlockInfo = &.{},
    symlink_target: []const u8 = "",
    blocks_hash: []const u8 = "",
    encrypted: []const u8 = "",
    previous_blocks_hash: []const u8 = "",
    /// Host-local flags; Syncthing zeroes this before sending.
    local_flags: u32 = 0,
    /// Host-local legacy version hash; not sent on the wire.
    version_hash: []const u8 = "",
    /// Host-local encrypted trailer length; not sent on the wire.
    encryption_trailer_size: i32 = 0,
    unknown: pb.Unknown = .{},

    pub fn fromWire(arena: Allocator, input: WireFileInfo) !FileInfo {
        var result: FileInfo = .{};
        inline for (@typeInfo(WireFileInfo).@"struct".field_names) |name| {
            if (comptime std.mem.eql(u8, name, "platform")) continue;
            @field(result, name) = @field(input, name);
        }
        if (input.platform) |platform| {
            const copy = try arena.create(bep.messages.PlatformData);
            copy.* = platform;
            result.platform = copy;
        }
        return result;
    }

    pub fn toWire(self: FileInfo) WireFileInfo {
        var result: WireFileInfo = .{
            .platform = if (self.platform) |platform| platform.* else null,
        };
        inline for (@typeInfo(FileInfo).@"struct".field_names) |name| {
            if (comptime std.mem.eql(u8, name, "platform")) continue;
            @field(result, name) = @field(self, name);
        }
        return result;
    }
};

comptime {
    const compact_fields = @typeInfo(FileInfo).@"struct".field_names;
    const wire_fields = @typeInfo(WireFileInfo).@"struct".field_names;
    assert(compact_fields.len == wire_fields.len);
    for (compact_fields) |name| assert(@hasField(WireFileInfo, name));
    for (wire_fields) |name| assert(@hasField(FileInfo, name));
    assert(@sizeOf(FileInfo) <= 240);
}

pub fn fromBatch(arena: Allocator, input: []const WireFileInfo) ![]FileInfo {
    const result = try arena.alloc(FileInfo, input.len);
    for (input, result) |file, *converted| {
        converted.* = try FileInfo.fromWire(arena, file);
    }
    return result;
}

/// Convert one exact-size destination batch without allocating.
pub fn toBatch(dest: []WireFileInfo, input: []const FileInfo) []const WireFileInfo {
    assert(dest.len == input.len);
    for (dest, input) |*converted, file| converted.* = file.toWire();
    return dest;
}

const test_counters = [_]bep.messages.Counter{
    .{ .id = 1, .value = 2 },
    .{ .id = 3, .value = 4 },
};
const test_blocks = [_]bep.messages.BlockInfo{.{
    .offset = 0,
    .size = 131072,
    .hash = testingx.hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
}};
const test_xattrs = [_]bep.messages.Xattr{.{
    .name = "user.origin",
    .value = testingx.hex("00 01 fe ff"),
}};
const test_platform_unknown = [_]pb.Unknown.Record{.{
    .len = .{ .number = 100, .bytes = testingx.hex("ca fe") },
}};
const test_platform: bep.messages.PlatformData = .{
    .unix = .{
        .owner_name = "owner",
        .group_name = "group",
        .uid = 1000,
        .gid = 1001,
    },
    .windows = .{ .owner_name = "DOMAIN\\user", .owner_is_group = true },
    .linux = .{ .xattrs = &test_xattrs },
    .darwin = .{},
    .freebsd = .{ .xattrs = &test_xattrs },
    .netbsd = .{},
    .unknown = .{ .records = &test_platform_unknown },
};
const test_unknown = [_]pb.Unknown.Record{
    .{ .varint = .{ .number = 2000, .value = 99 } },
    .{ .fixed64 = .{ .number = 2001, .value = 0x0102030405060708 } },
    .{ .fixed32 = .{ .number = 2002, .value = 0x0a0b0c0d } },
    .{ .len = .{ .number = 2003, .bytes = testingx.hex("de ad be ef") } },
};

fn fullWireFile() WireFileInfo {
    return .{
        .name = "dir/file.txt",
        .type = .FILE_INFO_TYPE_SYMLINK,
        .size = 123,
        .permissions = 0o640,
        .modified_s = 1_700_000_000,
        .deleted = true,
        .invalid = true,
        .no_permissions = true,
        .version = .{ .counters = &test_counters },
        .sequence = 9,
        .modified_ns = 5,
        .modified_by = 7,
        .block_size = 131072,
        .platform = test_platform,
        .blocks = &test_blocks,
        .symlink_target = "target",
        .blocks_hash = testingx.hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ),
        .encrypted = testingx.hex("01 03 05"),
        .previous_blocks_hash = testingx.hex(
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        ),
        .local_flags = 0xdeadbeef,
        .version_hash = testingx.hex("aa bb cc dd"),
        .encryption_trailer_size = 4096,
        .unknown = .{ .records = &test_unknown },
    };
}

fn encodeWire(arena: Allocator, file: WireFileInfo) ![]u8 {
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    const bytes = try arena.alloc(u8, pb.encodedSize(WireFileInfo, file, options));
    var writer: Io.Writer = .fixed(bytes);
    try pb.encode(WireFileInfo, file, options, &writer);
    assert(writer.buffered().len == bytes.len);
    return bytes;
}

fn expectSameWireBytes(arena: Allocator, expected: WireFileInfo, actual: WireFileInfo) !void {
    const expected_bytes = try encodeWire(arena, expected);
    const actual_bytes = try encodeWire(arena, actual);
    try testing.expectEqualSlices(u8, expected_bytes, actual_bytes);
}

fn expectDecodeRoundTrip(arena: Allocator, input: WireFileInfo) !FileInfo {
    const encoded = try encodeWire(arena, input);
    var reader: Io.Reader = .fixed(encoded);
    const decoded = try pb.decodeLeaky(WireFileInfo, arena, &reader, .{ .validate_utf8 = true });
    const converted: FileInfo = try .fromWire(arena, decoded);
    try expectSameWireBytes(arena, input, converted.toWire());
    return converted;
}

test "working FileInfo fits 240 bytes" {
    try testing.expect(@sizeOf(FileInfo) <= 240);
    try testing.expect(@sizeOf(FileInfo) < @sizeOf(WireFileInfo));
}

test "roundtrip preserves every field, explicit platform, unknowns, local flags, and invalid" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var input = fullWireFile();
    const input_platform = &input.platform.?;
    const direct: FileInfo = try .fromWire(arena, input);
    try testing.expect(direct.platform.? != input_platform);
    try testing.expect(direct.name.ptr == input.name.ptr);
    try testing.expect(direct.version.?.counters.ptr == input.version.?.counters.ptr);
    try testing.expect(direct.blocks.ptr == input.blocks.ptr);
    try testing.expect(direct.unknown.records.ptr == input.unknown.records.ptr);
    try testing.expect(direct.platform.?.linux.?.xattrs.ptr == input.platform.?.linux.?.xattrs.ptr);
    try expectSameWireBytes(arena, input, direct.toWire());

    const decoded = try expectDecodeRoundTrip(arena, input);
    try testing.expect(decoded.invalid);
    try testing.expectEqual(@as(u32, 0xdeadbeef), decoded.local_flags);
    try testing.expectEqual(@as(i32, 1001), decoded.platform.?.unix.?.gid);
    try testing.expect(decoded.platform.?.darwin != null);
    try testing.expectEqual(test_unknown.len, decoded.unknown.records.len);
    try testing.expectEqual(test_platform_unknown.len, decoded.platform.?.unknown.records.len);
}

test "null platform stays absent without allocating" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const defaults: FileInfo = .{};
    try expectSameWireBytes(arena, .{}, defaults.toWire());

    const input: WireFileInfo = .{ .name = "plain", .sequence = 1 };
    var no_storage: [0]u8 = .{};
    var fixed: std.heap.FixedBufferAllocator = .init(&no_storage);
    const compact: FileInfo = try .fromWire(fixed.allocator(), input);
    try testing.expect(compact.platform == null);
    try testing.expectEqual(input, compact.toWire());

    const decoded = try expectDecodeRoundTrip(arena, input);
    try testing.expect(decoded.platform == null);
}

test "multirow batches preserve order and exact wire bytes" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const rows = [_]WireFileInfo{
        fullWireFile(),
        .{ .name = "plain", .sequence = 10 },
        .{
            .name = "future",
            .invalid = true,
            .local_flags = 17,
            .unknown = .{ .records = &test_unknown },
        },
    };

    const compact = try fromBatch(arena, &rows);
    try testing.expectEqual(rows.len, compact.len);
    try testing.expect(compact[0].platform != null);
    try testing.expect(compact[1].platform == null);
    var storage: [rows.len]WireFileInfo = undefined;
    const converted = toBatch(&storage, compact);
    try testing.expectEqual(rows.len, converted.len);
    for (rows, converted) |expected, actual| {
        try testing.expectEqualStrings(expected.name, actual.name);
        try expectSameWireBytes(arena, expected, actual);
    }
}
