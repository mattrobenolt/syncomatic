//! BEP wire messages from Syncthing v2.2.0 `proto/bep/bep.proto`.
//!
//! Each type mirrors one message or enum in the upstream schema. Fields are
//! declared in ascending field-number order because `pb.encode` writes struct
//! fields in declaration order, and the Go codecs write in field-number order.
//! Every message carries an `unknown` collector so fields from a newer peer
//! survive a decode and re-encode.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;

const pb = @import("protobuf");
const testingx = @import("testingx");

// Pre-authentication message.

/// Sent before the peer is authenticated.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Hello = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .device_name = pb.string(1),
        .client_name = pb.string(2),
        .client_version = pb.string(3),
        .num_connections = pb.field(4),
        .timestamp = pb.field(5),
    };

    device_name: []const u8 = "",
    client_name: []const u8 = "",
    client_version: []const u8 = "",
    num_connections: i32 = 0,
    timestamp: i64 = 0,
    unknown: pb.Unknown = .{},
};

/// The type of message in a frame.
pub const MessageType = enum(i32) {
    MESSAGE_TYPE_CLUSTER_CONFIG = 0,
    MESSAGE_TYPE_INDEX = 1,
    MESSAGE_TYPE_INDEX_UPDATE = 2,
    MESSAGE_TYPE_REQUEST = 3,
    MESSAGE_TYPE_RESPONSE = 4,
    MESSAGE_TYPE_DOWNLOAD_PROGRESS = 5,
    MESSAGE_TYPE_PING = 6,
    MESSAGE_TYPE_CLOSE = 7,
};

/// Whether a frame payload is compressed.
pub const MessageCompression = enum(i32) {
    MESSAGE_COMPRESSION_NONE = 0,
    MESSAGE_COMPRESSION_LZ4 = 1,
};

/// The framing header that precedes every non-Hello message.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Header = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .type = pb.field(1),
        .compression = pb.field(2),
    };

    type: MessageType = .MESSAGE_TYPE_CLUSTER_CONFIG,
    compression: MessageCompression = .MESSAGE_COMPRESSION_NONE,
    unknown: pb.Unknown = .{},
};

// Cluster configuration.

/// Shared folder and device configuration for a connection.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const ClusterConfig = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .folders = pb.field(1),
        .secondary = pb.field(2),
    };

    folders: []const Folder = &.{},
    secondary: bool = false,
    unknown: pb.Unknown = .{},
};

/// One shared folder in a `ClusterConfig`.
///
/// Field numbers 4 through 6 are reserved in the upstream schema.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Folder = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .id = pb.string(1),
        .label = pb.string(2),
        .type = pb.field(3),
        .stop_reason = pb.field(7),
        .devices = pb.field(16),
    };

    id: []const u8 = "",
    label: []const u8 = "",
    type: FolderType = .FOLDER_TYPE_SEND_RECEIVE,
    stop_reason: FolderStopReason = .FOLDER_STOP_REASON_RUNNING,
    devices: []const Device = &.{},
    unknown: pb.Unknown = .{},
};

/// A device that shares a folder.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Device = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .id = pb.bytes(1),
        .name = pb.string(2),
        .addresses = pb.string(3),
        .compression = pb.field(4),
        .cert_name = pb.string(5),
        .max_sequence = pb.field(6),
        .introducer = pb.field(7),
        .index_id = pb.field(8),
        .skip_introduction_removals = pb.field(9),
        .encryption_password_token = pb.bytes(10),
    };

    id: []const u8 = "",
    name: []const u8 = "",
    addresses: []const []const u8 = &.{},
    compression: Compression = .COMPRESSION_METADATA,
    cert_name: []const u8 = "",
    max_sequence: i64 = 0,
    introducer: bool = false,
    index_id: u64 = 0,
    skip_introduction_removals: bool = false,
    encryption_password_token: []const u8 = "",
    unknown: pb.Unknown = .{},
};

/// How a device compresses data sent to a peer.
pub const Compression = enum(i32) {
    COMPRESSION_METADATA = 0,
    COMPRESSION_NEVER = 1,
    COMPRESSION_ALWAYS = 2,
};

/// The direction and encryption mode of a shared folder.
pub const FolderType = enum(i32) {
    FOLDER_TYPE_SEND_RECEIVE = 0,
    FOLDER_TYPE_SEND_ONLY = 1,
    FOLDER_TYPE_RECEIVE_ONLY = 2,
    FOLDER_TYPE_RECEIVE_ENCRYPTED = 3,
};

/// Whether a shared folder is paused.
pub const FolderStopReason = enum(i32) {
    FOLDER_STOP_REASON_RUNNING = 0,
    FOLDER_STOP_REASON_PAUSED = 1,
};

// Index messages.

/// The complete index for one folder.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Index = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .folder = pb.string(1),
        .files = pb.field(2),
        .last_sequence = pb.field(3),
    };

    folder: []const u8 = "",
    files: []const FileInfo = &.{},
    /// The highest sequence in this batch.
    last_sequence: i64 = 0,
    unknown: pb.Unknown = .{},
};

/// An incremental update to a folder index.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const IndexUpdate = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .folder = pb.string(1),
        .files = pb.field(2),
        .last_sequence = pb.field(3),
        .prev_sequence = pb.field(4),
    };

    folder: []const u8 = "",
    files: []const FileInfo = &.{},
    /// The highest sequence in this batch.
    last_sequence: i64 = 0,
    /// The highest sequence in the previous batch.
    prev_sequence: i64 = 0,
    unknown: pb.Unknown = .{},
};

/// Metadata and block list for one file, directory, or symlink.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const FileInfo = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .name = pb.string(1),
        .type = pb.field(2),
        .size = pb.field(3),
        .permissions = pb.field(4),
        .modified_s = pb.field(5),
        .deleted = pb.field(6),
        .invalid = pb.field(7),
        .no_permissions = pb.field(8),
        .version = pb.field(9),
        .sequence = pb.field(10),
        .modified_ns = pb.field(11),
        .modified_by = pb.field(12),
        .block_size = pb.field(13),
        .platform = pb.field(14),
        .blocks = pb.field(16),
        .symlink_target = pb.bytes(17),
        .blocks_hash = pb.bytes(18),
        .encrypted = pb.bytes(19),
        .previous_blocks_hash = pb.bytes(20),
        .local_flags = pb.field(1000),
        .version_hash = pb.bytes(1001),
        .encryption_trailer_size = pb.field(1003),
    };

    name: []const u8 = "",
    type: FileInfoType = .FILE_INFO_TYPE_FILE,
    size: i64 = 0,
    permissions: u32 = 0,
    modified_s: i64 = 0,
    deleted: bool = false,
    invalid: bool = false,
    no_permissions: bool = false,
    version: ?Vector = null,
    sequence: i64 = 0,
    modified_ns: i32 = 0,
    modified_by: u64 = 0,
    block_size: i32 = 0,
    platform: ?PlatformData = null,
    blocks: []const BlockInfo = &.{},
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
};

/// The kind of filesystem entry a `FileInfo` describes.
pub const FileInfoType = enum(i32) {
    FILE_INFO_TYPE_FILE = 0,
    FILE_INFO_TYPE_DIRECTORY = 1,
    /// Deprecated upstream; kept for wire compatibility.
    FILE_INFO_TYPE_SYMLINK_FILE = 2,
    /// Deprecated upstream; kept for wire compatibility.
    FILE_INFO_TYPE_SYMLINK_DIRECTORY = 3,
    FILE_INFO_TYPE_SYMLINK = 4,
};

/// One block of a file's content.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const BlockInfo = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .offset = pb.field(1),
        .size = pb.field(2),
        .hash = pb.bytes(3),
    };

    offset: i64 = 0,
    size: i32 = 0,
    /// A 32-byte plaintext hash or a 48-byte encrypted hash.
    hash: []const u8 = "",
    unknown: pb.Unknown = .{},
};

/// A version vector for a file.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Vector = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .counters = pb.field(1),
    };

    counters: []const Counter = &.{},
    unknown: pb.Unknown = .{},
};

/// One device's counter in a version vector.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Counter = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .id = pb.field(1),
        .value = pb.field(2),
    };

    id: u64 = 0,
    value: u64 = 0,
    unknown: pb.Unknown = .{},
};

/// Platform-specific file metadata.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const PlatformData = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .unix = pb.field(1),
        .windows = pb.field(2),
        .linux = pb.field(3),
        .darwin = pb.field(4),
        .freebsd = pb.field(5),
        .netbsd = pb.field(6),
    };

    unix: ?UnixData = null,
    windows: ?WindowsData = null,
    linux: ?XattrData = null,
    darwin: ?XattrData = null,
    freebsd: ?XattrData = null,
    netbsd: ?XattrData = null,
    unknown: pb.Unknown = .{},
};

/// Unix owner and group metadata.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const UnixData = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .owner_name = pb.string(1),
        .group_name = pb.string(2),
        .uid = pb.field(3),
        .gid = pb.field(4),
    };

    owner_name: []const u8 = "",
    group_name: []const u8 = "",
    uid: i32 = 0,
    gid: i32 = 0,
    unknown: pb.Unknown = .{},
};

/// Windows owner metadata.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const WindowsData = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .owner_name = pb.string(1),
        .owner_is_group = pb.field(2),
    };

    owner_name: []const u8 = "",
    owner_is_group: bool = false,
    unknown: pb.Unknown = .{},
};

/// Extended attributes for one platform.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const XattrData = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .xattrs = pb.field(1),
    };

    xattrs: []const Xattr = &.{},
    unknown: pb.Unknown = .{},
};

/// One extended attribute name and value.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Xattr = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .name = pb.string(1),
        .value = pb.bytes(2),
    };

    name: []const u8 = "",
    value: []const u8 = "",
    unknown: pb.Unknown = .{},
};

// Block transfer messages.

/// A request for one block of a file.
///
/// Field number 8 is reserved in the upstream schema.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Request = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .id = pb.field(1),
        .folder = pb.string(2),
        .name = pb.string(3),
        .offset = pb.field(4),
        .size = pb.field(5),
        .hash = pb.bytes(6),
        .from_temporary = pb.field(7),
        .block_no = pb.field(9),
    };

    id: i32 = 0,
    folder: []const u8 = "",
    name: []const u8 = "",
    offset: i64 = 0,
    size: i32 = 0,
    /// Empty, a 32-byte plaintext hash, or a 48-byte encrypted hash.
    hash: []const u8 = "",
    from_temporary: bool = false,
    block_no: i32 = 0,
    unknown: pb.Unknown = .{},
};

/// The response to a block request.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Response = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .id = pb.field(1),
        .data = pb.bytes(2),
        .code = pb.field(3),
    };

    id: i32 = 0,
    data: []const u8 = "",
    code: ErrorCode = .ERROR_CODE_NO_ERROR,
    unknown: pb.Unknown = .{},
};

/// Why a block request failed.
pub const ErrorCode = enum(i32) {
    ERROR_CODE_NO_ERROR = 0,
    ERROR_CODE_GENERIC = 1,
    ERROR_CODE_NO_SUCH_FILE = 2,
    ERROR_CODE_INVALID_FILE = 3,
};

// Download progress messages.

/// Block download progress for one folder.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const DownloadProgress = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .folder = pb.string(1),
        .updates = pb.field(2),
    };

    folder: []const u8 = "",
    updates: []const FileDownloadProgressUpdate = &.{},
    unknown: pb.Unknown = .{},
};

/// Block download progress for one file.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const FileDownloadProgressUpdate = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .update_type = pb.field(1),
        .name = pb.string(2),
        .version = pb.field(3),
        .block_indexes = pb.field(4),
        .block_size = pb.field(5),
    };

    update_type: FileDownloadProgressUpdateType = .FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_APPEND,
    name: []const u8 = "",
    version: ?Vector = null,
    block_indexes: []const i32 = &.{},
    block_size: i32 = 0,
    unknown: pb.Unknown = .{},
};

/// How a download progress update changes the tracked blocks.
pub const FileDownloadProgressUpdateType = enum(i32) {
    FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_APPEND = 0,
    FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_FORGET = 1,
};

// Keepalive and close messages.

/// An empty keepalive message.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Ping = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{};

    unknown: pb.Unknown = .{},
};

/// The reason a peer is closing the connection.
// ast-grep-ignore: public-struct-field-default -- message schema: bep.proto
pub const Close = struct {
    pub const protobuf: pb.Descriptor(@This()) = .{
        .reason = pb.string(1),
    };

    reason: []const u8 = "",
    unknown: pb.Unknown = .{},
};

// Schema verification. The Go interop fixtures live in `interop.zig`; these
// tests check the descriptors, defaults, and unknown-field handling in place.

fn descriptorField(comptime T: type, comptime name: []const u8) pb.proto.Field {
    @setEvalBranchQuota(20_000);
    const fields = comptime pb.proto.info(T).fields;
    inline for (fields) |field| {
        if (comptime std.mem.eql(u8, field.name, name)) return field;
    }
    @compileError(@typeName(T) ++ " has no field named " ++ name);
}

fn fieldCount(comptime T: type) u32 {
    @setEvalBranchQuota(20_000);
    return @intCast(comptime pb.proto.info(T).fields.len);
}

fn expectWire(comptime T: type, value: T, expected: []const u8) !void {
    var buffer: [256]u8 = undefined;
    var writer: Io.Writer = .fixed(&buffer);
    try pb.encode(T, value, .{}, &writer);
    try testing.expectEqual(expected.len, pb.encodedSize(T, value, .{}));
    try testing.expectEqualSlices(u8, expected, writer.buffered());
}

fn expectDefaults(comptime T: type) !void {
    var parsed = try pb.decodeFromSlice(T, testing.allocator, "", .{});
    defer parsed.deinit();
    try testing.expectEqual(pb.proto.init(T), parsed.value);
    try testing.expectEqual(@as(usize, 0), pb.encodedSize(T, parsed.value, .{}));
}

test "enum tags carry the upstream wire values" {
    try testing.expectEqual(@as(i32, 0), @backingInt(MessageType.MESSAGE_TYPE_CLUSTER_CONFIG));
    try testing.expectEqual(@as(i32, 1), @backingInt(MessageType.MESSAGE_TYPE_INDEX));
    try testing.expectEqual(@as(i32, 2), @backingInt(MessageType.MESSAGE_TYPE_INDEX_UPDATE));
    try testing.expectEqual(@as(i32, 3), @backingInt(MessageType.MESSAGE_TYPE_REQUEST));
    try testing.expectEqual(@as(i32, 4), @backingInt(MessageType.MESSAGE_TYPE_RESPONSE));
    try testing.expectEqual(@as(i32, 5), @backingInt(MessageType.MESSAGE_TYPE_DOWNLOAD_PROGRESS));
    try testing.expectEqual(@as(i32, 6), @backingInt(MessageType.MESSAGE_TYPE_PING));
    try testing.expectEqual(@as(i32, 7), @backingInt(MessageType.MESSAGE_TYPE_CLOSE));

    try testing.expectEqual(@as(i32, 0), @backingInt(MessageCompression.MESSAGE_COMPRESSION_NONE));
    try testing.expectEqual(@as(i32, 1), @backingInt(MessageCompression.MESSAGE_COMPRESSION_LZ4));

    try testing.expectEqual(@as(i32, 0), @backingInt(Compression.COMPRESSION_METADATA));
    try testing.expectEqual(@as(i32, 1), @backingInt(Compression.COMPRESSION_NEVER));
    try testing.expectEqual(@as(i32, 2), @backingInt(Compression.COMPRESSION_ALWAYS));

    try testing.expectEqual(@as(i32, 0), @backingInt(FolderType.FOLDER_TYPE_SEND_RECEIVE));
    try testing.expectEqual(@as(i32, 1), @backingInt(FolderType.FOLDER_TYPE_SEND_ONLY));
    try testing.expectEqual(@as(i32, 2), @backingInt(FolderType.FOLDER_TYPE_RECEIVE_ONLY));
    try testing.expectEqual(@as(i32, 3), @backingInt(FolderType.FOLDER_TYPE_RECEIVE_ENCRYPTED));

    try testing.expectEqual(@as(i32, 0), @backingInt(FolderStopReason.FOLDER_STOP_REASON_RUNNING));
    try testing.expectEqual(@as(i32, 1), @backingInt(FolderStopReason.FOLDER_STOP_REASON_PAUSED));

    try testing.expectEqual(@as(i32, 0), @backingInt(FileInfoType.FILE_INFO_TYPE_FILE));
    try testing.expectEqual(@as(i32, 1), @backingInt(FileInfoType.FILE_INFO_TYPE_DIRECTORY));
    try testing.expectEqual(@as(i32, 2), @backingInt(FileInfoType.FILE_INFO_TYPE_SYMLINK_FILE));
    try testing.expectEqual(
        @as(i32, 3),
        @backingInt(FileInfoType.FILE_INFO_TYPE_SYMLINK_DIRECTORY),
    );
    try testing.expectEqual(@as(i32, 4), @backingInt(FileInfoType.FILE_INFO_TYPE_SYMLINK));

    try testing.expectEqual(@as(i32, 0), @backingInt(ErrorCode.ERROR_CODE_NO_ERROR));
    try testing.expectEqual(@as(i32, 1), @backingInt(ErrorCode.ERROR_CODE_GENERIC));
    try testing.expectEqual(@as(i32, 2), @backingInt(ErrorCode.ERROR_CODE_NO_SUCH_FILE));
    try testing.expectEqual(@as(i32, 3), @backingInt(ErrorCode.ERROR_CODE_INVALID_FILE));

    try testing.expectEqual(
        @as(i32, 0),
        @backingInt(FileDownloadProgressUpdateType.FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_APPEND),
    );
    try testing.expectEqual(
        @as(i32, 1),
        @backingInt(FileDownloadProgressUpdateType.FILE_DOWNLOAD_PROGRESS_UPDATE_TYPE_FORGET),
    );
}

test "descriptors declare every upstream field" {
    try testing.expectEqual(@as(u32, 5), fieldCount(Hello));
    try testing.expectEqual(@as(u32, 2), fieldCount(Header));
    try testing.expectEqual(@as(u32, 2), fieldCount(ClusterConfig));
    try testing.expectEqual(@as(u32, 5), fieldCount(Folder));
    try testing.expectEqual(@as(u32, 10), fieldCount(Device));
    try testing.expectEqual(@as(u32, 3), fieldCount(Index));
    try testing.expectEqual(@as(u32, 4), fieldCount(IndexUpdate));
    try testing.expectEqual(@as(u32, 22), fieldCount(FileInfo));
    try testing.expectEqual(@as(u32, 3), fieldCount(BlockInfo));
    try testing.expectEqual(@as(u32, 1), fieldCount(Vector));
    try testing.expectEqual(@as(u32, 2), fieldCount(Counter));
    try testing.expectEqual(@as(u32, 6), fieldCount(PlatformData));
    try testing.expectEqual(@as(u32, 4), fieldCount(UnixData));
    try testing.expectEqual(@as(u32, 2), fieldCount(WindowsData));
    try testing.expectEqual(@as(u32, 1), fieldCount(XattrData));
    try testing.expectEqual(@as(u32, 2), fieldCount(Xattr));
    try testing.expectEqual(@as(u32, 8), fieldCount(Request));
    try testing.expectEqual(@as(u32, 3), fieldCount(Response));
    try testing.expectEqual(@as(u32, 2), fieldCount(DownloadProgress));
    try testing.expectEqual(@as(u32, 5), fieldCount(FileDownloadProgressUpdate));
    try testing.expectEqual(@as(u32, 0), fieldCount(Ping));
    try testing.expectEqual(@as(u32, 1), fieldCount(Close));
}

test "non-contiguous field numbers match bep.proto" {
    try testing.expectEqual(@as(u32, 7), descriptorField(Folder, "stop_reason").number);
    try testing.expectEqual(@as(u32, 16), descriptorField(Folder, "devices").number);
    try testing.expectEqual(@as(u32, 9), descriptorField(FileInfo, "version").number);
    try testing.expectEqual(@as(u32, 16), descriptorField(FileInfo, "blocks").number);
    try testing.expectEqual(@as(u32, 18), descriptorField(FileInfo, "blocks_hash").number);
    try testing.expectEqual(@as(u32, 20), descriptorField(FileInfo, "previous_blocks_hash").number);
    try testing.expectEqual(@as(u32, 1000), descriptorField(FileInfo, "local_flags").number);
    try testing.expectEqual(@as(u32, 1001), descriptorField(FileInfo, "version_hash").number);
    try testing.expectEqual(
        @as(u32, 1003),
        descriptorField(FileInfo, "encryption_trailer_size").number,
    );
    try testing.expectEqual(@as(u32, 7), descriptorField(Device, "introducer").number);
    try testing.expectEqual(
        @as(u32, 9),
        descriptorField(Device, "skip_introduction_removals").number,
    );
    try testing.expectEqual(@as(u32, 9), descriptorField(Request, "block_no").number);
    try testing.expectEqual(
        @as(u32, 4),
        descriptorField(FileDownloadProgressUpdate, "block_indexes").number,
    );
    try testing.expectEqual(@as(u32, 6), descriptorField(PlatformData, "netbsd").number);
}

test "descriptor elements match upstream wire types" {
    const device_id = descriptorField(Device, "id");
    try testing.expect(std.meta.activeTag(device_id.elem) == .bytes);

    const device_name = descriptorField(Hello, "device_name");
    try testing.expect(std.meta.activeTag(device_name.elem) == .string);

    const addresses = descriptorField(Device, "addresses");
    try testing.expect(addresses.repeated);
    try testing.expect(!addresses.is_packed);
    try testing.expect(std.meta.activeTag(addresses.elem) == .string);

    const version = descriptorField(FileInfo, "version");
    try testing.expect(version.optional);
    try testing.expectEqual(Vector, version.elem.message);

    const blocks = descriptorField(FileInfo, "blocks");
    try testing.expect(blocks.repeated);
    try testing.expect(!blocks.is_packed);
    try testing.expectEqual(BlockInfo, blocks.elem.message);

    const block_indexes = descriptorField(FileDownloadProgressUpdate, "block_indexes");
    try testing.expect(block_indexes.repeated);
    try testing.expect(block_indexes.is_packed);
    try testing.expectEqual(pb.wire.Scalar.i32, block_indexes.elem.scalar);

    const header_type = descriptorField(Header, "type");
    try testing.expectEqual(MessageType, header_type.elem.@"enum");
    const folder_type = descriptorField(Folder, "type");
    try testing.expectEqual(FolderType, folder_type.elem.@"enum");
    const error_code = descriptorField(Response, "code");
    try testing.expectEqual(ErrorCode, error_code.elem.@"enum");
}

test "canonical wire bytes match the schema" {
    try expectWire(Hello, .{
        .device_name = "zig",
        .num_connections = 2,
        .timestamp = 150,
    }, testingx.hex("0a 03 7a 69 67 20 02 28 96 01"));
    try expectWire(Header, .{
        .type = .MESSAGE_TYPE_CLOSE,
        .compression = .MESSAGE_COMPRESSION_LZ4,
    }, testingx.hex("08 07 10 01"));
    try expectWire(FileDownloadProgressUpdate, .{
        .block_indexes = &.{ 0, 2, 5 },
    }, testingx.hex("22 03 00 02 05"));
    try expectWire(Ping, .{}, testingx.hex(""));
    try expectWire(Close, .{ .reason = "bye" }, testingx.hex("0a 03 62 79 65"));
}

test "unknown fields survive decode and re-encode" {
    var input_buffer: [64]u8 = undefined;
    var input_io: Io.Writer = .fixed(&input_buffer);
    var writer: pb.Writer = .init(&input_io);

    // Ping has no fields, so both numbers are unknown and kept in arrival order.
    try writer.writeTag(try .init(1, .varint));
    try writer.writeScalar(.u64, 300);
    try writer.writeTag(try .init(2, .len));
    try writer.writeLen("future");

    var parsed = try pb.decodeFromSlice(Ping, testing.allocator, input_io.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 2), parsed.value.unknown.records.len);

    var output_buffer: [64]u8 = undefined;
    var output_io: Io.Writer = .fixed(&output_buffer);
    try pb.encode(Ping, parsed.value, .{}, &output_io);
    try testing.expectEqualSlices(u8, input_io.buffered(), output_io.buffered());
}

test "nested unknown fields survive within a repeated message" {
    var file_buffer: [64]u8 = undefined;
    var file_io: Io.Writer = .fixed(&file_buffer);
    var file_writer: pb.Writer = .init(&file_io);
    try file_writer.writeTag(try .init(1, .len));
    try file_writer.writeLen("x");
    try file_writer.writeTag(try .init(2000, .varint));
    try file_writer.writeScalar(.u64, 99);

    var index_buffer: [128]u8 = undefined;
    var index_io: Io.Writer = .fixed(&index_buffer);
    var index_writer: pb.Writer = .init(&index_io);
    try index_writer.writeTag(try .init(1, .len));
    try index_writer.writeLen("folder");
    try index_writer.writeTag(try .init(2, .len));
    try index_writer.writeLen(file_io.buffered());

    var parsed = try pb.decodeFromSlice(Index, testing.allocator, index_io.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("folder", parsed.value.folder);
    try testing.expectEqual(@as(usize, 1), parsed.value.files.len);
    try testing.expectEqualStrings("x", parsed.value.files[0].name);
    try testing.expectEqual(@as(usize, 1), parsed.value.files[0].unknown.records.len);

    var out_buffer: [128]u8 = undefined;
    var out_io: Io.Writer = .fixed(&out_buffer);
    try pb.encode(Index, parsed.value, .{}, &out_io);
    try testing.expectEqualSlices(u8, index_io.buffered(), out_io.buffered());
}

test "omitted fields decode to proto3 defaults" {
    inline for (.{
        Hello,
        Header,
        ClusterConfig,
        Folder,
        Device,
        Index,
        IndexUpdate,
        FileInfo,
        BlockInfo,
        Vector,
        Counter,
        PlatformData,
        UnixData,
        WindowsData,
        XattrData,
        Xattr,
        Request,
        Response,
        DownloadProgress,
        FileDownloadProgressUpdate,
        Ping,
        Close,
    }) |Message| {
        try expectDefaults(Message);
    }
}

test "present empty submessage keeps presence" {
    var parsed = try pb.decodeFromSlice(FileInfo, testing.allocator, testingx.hex("4a 00"), .{});
    defer parsed.deinit();
    try testing.expect(parsed.value.version != null);

    var buffer: [16]u8 = undefined;
    var io: Io.Writer = .fixed(&buffer);
    try pb.encode(FileInfo, parsed.value, .{}, &io);
    try testing.expectEqualSlices(u8, testingx.hex("4a 00"), io.buffered());
}

test "platform data round-trips every variant" {
    const value: PlatformData = .{
        .unix = .{ .owner_name = "owner", .group_name = "group", .uid = 1000, .gid = 1001 },
        .windows = .{ .owner_name = "DOMAIN\\user", .owner_is_group = true },
        .linux = .{ .xattrs = &.{.{ .name = "user.a", .value = &.{ 1, 2 } }} },
        .darwin = .{ .xattrs = &.{.{ .name = "com.apple.quarantine", .value = "x" }} },
        .freebsd = .{ .xattrs = &.{.{ .name = "freebsd", .value = "v" }} },
        .netbsd = .{ .xattrs = &.{.{ .name = "netbsd", .value = "w" }} },
    };

    var buffer: [256]u8 = undefined;
    var io: Io.Writer = .fixed(&buffer);
    try pb.encode(PlatformData, value, .{}, &io);

    var parsed = try pb.decodeFromSlice(PlatformData, testing.allocator, io.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("owner", parsed.value.unix.?.owner_name);
    try testing.expectEqual(@as(i32, 1001), parsed.value.unix.?.gid);
    try testing.expect(parsed.value.windows.?.owner_is_group);
    try testing.expectEqualStrings("user.a", parsed.value.linux.?.xattrs[0].name);
    try testing.expectEqualStrings("com.apple.quarantine", parsed.value.darwin.?.xattrs[0].name);
    try testing.expectEqualStrings("freebsd", parsed.value.freebsd.?.xattrs[0].name);
    try testing.expectEqualStrings("netbsd", parsed.value.netbsd.?.xattrs[0].name);

    var again_buffer: [256]u8 = undefined;
    var again_io: Io.Writer = .fixed(&again_buffer);
    try pb.encode(PlatformData, parsed.value, .{}, &again_io);
    try testing.expectEqualSlices(u8, io.buffered(), again_io.buffered());
}

test "file info round-trips vector, blocks and platform" {
    const file: FileInfo = .{
        .name = "dir/file.txt",
        .type = .FILE_INFO_TYPE_SYMLINK,
        .size = 123,
        .permissions = 0o640,
        .modified_s = 1700000000,
        .deleted = true,
        .version = .{ .counters = &.{ .{ .id = 1, .value = 2 }, .{ .id = 3, .value = 4 } } },
        .sequence = 9,
        .modified_ns = 5,
        .modified_by = 7,
        .block_size = 131072,
        .platform = .{ .unix = .{ .uid = 1000, .gid = 1001 } },
        .blocks = &.{
            .{ .offset = 0, .size = 131072, .hash = "0123456789abcdef0123456789abcdef" },
            .{ .offset = 131072, .size = 10, .hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
        },
        .symlink_target = "target",
        .blocks_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        .previous_blocks_hash = "cccccccccccccccccccccccccccccccc",
        .encrypted = &.{ 1, 3, 5 },
    };

    var buffer: [512]u8 = undefined;
    var io: Io.Writer = .fixed(&buffer);
    try pb.encode(FileInfo, file, .{}, &io);

    var parsed = try pb.decodeFromSlice(FileInfo, testing.allocator, io.buffered(), .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("dir/file.txt", parsed.value.name);
    try testing.expectEqual(@as(i64, 123), parsed.value.size);
    try testing.expectEqual(@as(usize, 2), parsed.value.blocks.len);
    try testing.expectEqual(@as(i32, 10), parsed.value.blocks[1].size);
    try testing.expectEqual(@as(usize, 2), parsed.value.version.?.counters.len);
    try testing.expectEqual(@as(i32, 1000), parsed.value.platform.?.unix.?.uid);
    try testing.expectEqual(@as(u64, 7), parsed.value.modified_by);

    var again_buffer: [512]u8 = undefined;
    var again_io: Io.Writer = .fixed(&again_buffer);
    try pb.encode(FileInfo, parsed.value, .{}, &again_io);
    try testing.expectEqualSlices(u8, io.buffered(), again_io.buffered());
}
