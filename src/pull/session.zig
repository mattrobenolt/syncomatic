//! One-shot BEP pull session after TLS peer authentication.
//!
//! The session exchanges Hello and ClusterConfig, advertises an empty local
//! index, and waits for the requested file in either kind of remote index.
//! Every received message uses bounded fixed storage. The storage containing
//! the selected FileInfo stays alive until Transfer finishes, while a second
//! fixed buffer bounds each response decode.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const Timestamp = Io.Timestamp;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const pb = @import("protobuf");
const testingx = @import("testingx");

const transfer = @import("transfer.zig");
const Transfer = transfer.Transfer;
const wire = @import("wire.zig");

pub const DeviceIndex = struct {
    index_id: u64,
    max_sequence: i64,

    pub const empty: DeviceIndex = .{ .index_id = 0, .max_sequence = 0 };
};

const Limits = struct {
    message_memory: u32,
    metadata_messages: u32,
    transfer_messages: u32,
};

const default_limits: Limits = .{
    // Wire bodies are capped at 16 MiB. The remaining space covers compressed
    // input, repeated-field arrays, and unknown-field records during decode.
    .message_memory = 48 * 1024 * 1024,
    .metadata_messages = 16 * 1024,
    .transfer_messages = 64 * 1024,
};

/// Pull one file from an authenticated BEP peer into `dir`.
pub fn pull(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    name: []const u8,
    dir: Io.Dir,
) !void {
    return pullWithLimits(
        gpa,
        io,
        reader,
        writer,
        local_id,
        peer_id,
        folder,
        name,
        dir,
        default_limits,
    );
}

fn pullWithLimits(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    name: []const u8,
    dir: Io.Dir,
    limits: Limits,
) !void {
    const scratch = try gpa.alloc(u8, limits.message_memory);
    defer gpa.free(scratch);

    try exchangeHello(io, reader, writer, scratch);
    try sendClusterConfig(io, writer, local_id, peer_id, folder);
    _ = try receiveClusterConfig(reader, local_id, peer_id, folder, scratch);
    try wire.send(writer, .MESSAGE_TYPE_INDEX, bep.Index{ .folder = folder });
    try receiveTarget(
        gpa,
        io,
        reader,
        writer,
        local_id,
        peer_id,
        folder,
        name,
        dir,
        scratch,
        limits,
    );
}

/// Exchange the pre-authentication Hello using bounded caller storage.
pub fn exchangeHello(io: Io, reader: *Io.Reader, writer: *Io.Writer, scratch: []u8) !void {
    const now = Timestamp.now(io, .real).toNanoseconds();
    const timestamp = math.cast(i64, now) orelse return error.InvalidTimestamp;
    const hello: bep.Hello = .{
        .device_name = "syncomatic-pull",
        .client_name = "syncomatic",
        .client_version = "0.0.0",
        .num_connections = 1,
        // Stock v2.2.0 populates Hello.Timestamp with time.Now().UnixNano().
        .timestamp = timestamp,
    };
    try wire.sendHello(writer, hello);

    var fixed: FixedBufferAllocator = .init(scratch);
    _ = try wire.readHello(reader, fixed.allocator());
}

/// Announce one folder with a fresh local index ID and no peer cursor.
pub fn sendClusterConfig(
    io: Io,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
) !void {
    return sendClusterConfigWithIndexes(
        writer,
        local_id,
        peer_id,
        folder,
        .{ .index_id = freshIndexId(io), .max_sequence = 0 },
        .empty,
    );
}

/// Announce stable local and remembered remote cursors without changing the
/// one-shot client's fresh-index policy.
pub fn sendClusterConfigWithIndexes(
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    local: DeviceIndex,
    remote: DeviceIndex,
) !void {
    if (local.index_id == 0) return error.InvalidIndexId;
    if (local.max_sequence < 0 or remote.max_sequence < 0) {
        return error.InvalidSequence;
    }
    const devices = [_]bep.messages.Device{
        .{
            .id = &local_id,
            .name = "syncomatic-pull",
            .compression = .COMPRESSION_METADATA,
            .index_id = local.index_id,
            .max_sequence = local.max_sequence,
        },
        .{
            .id = &peer_id,
            .compression = .COMPRESSION_METADATA,
            .index_id = remote.index_id,
            .max_sequence = remote.max_sequence,
        },
    };
    const folders = [_]bep.messages.Folder{.{
        .id = folder,
        .devices = &devices,
    }};
    try wire.send(
        writer,
        .MESSAGE_TYPE_CLUSTER_CONFIG,
        bep.ClusterConfig{ .folders = &folders },
    );
}

/// Return one authenticated device's advertised index generation and maximum.
pub fn deviceIndex(
    config: *const bep.ClusterConfig,
    folder: []const u8,
    device_id: [32]u8,
) !DeviceIndex {
    for (config.folders) |remote_folder| {
        if (!mem.eql(u8, remote_folder.id, folder)) continue;
        for (remote_folder.devices) |device| {
            if (!mem.eql(u8, device.id, &device_id)) continue;
            if (device.max_sequence < 0) return error.InvalidSequence;
            return .{
                .index_id = device.index_id,
                .max_sequence = device.max_sequence,
            };
        }
    }
    return error.UnauthorizedFolder;
}

fn freshIndexId(io: Io) u64 {
    var bytes: [8]u8 = undefined;
    io.random(&bytes);
    const value = mem.readInt(u64, &bytes, .little);
    return if (value == 0) 1 else value;
}

/// Receive and authorize a ClusterConfig borrowed from `scratch`.
pub fn receiveClusterConfig(
    reader: *Io.Reader,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    scratch: []u8,
) !bep.ClusterConfig {
    var fixed: FixedBufferAllocator = .init(scratch);
    const message_allocator = fixed.allocator();

    const message = try wire.receive(reader, message_allocator);
    if (message.kind == .MESSAGE_TYPE_CLOSE) return error.RemoteClosed;
    if (message.kind != .MESSAGE_TYPE_CLUSTER_CONFIG) {
        return error.ExpectedClusterConfig;
    }
    const config = try decodeBody(bep.ClusterConfig, message_allocator, message.body);
    try authorizeFolder(&config, local_id, peer_id, folder);
    return config;
}

fn receiveTarget(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    name: []const u8,
    dir: Io.Dir,
    scratch: []u8,
    limits: Limits,
) !void {
    var remaining = limits.metadata_messages;
    while (remaining > 0) {
        remaining -= 1;
        var fixed: FixedBufferAllocator = .init(scratch);
        const message_allocator = fixed.allocator();
        const message = try wire.receive(reader, message_allocator);

        switch (message.kind) {
            .MESSAGE_TYPE_CLUSTER_CONFIG => {
                const config = try decodeBody(bep.ClusterConfig, message_allocator, message.body);
                try authorizeFolder(&config, local_id, peer_id, folder);
            },
            .MESSAGE_TYPE_INDEX,
            .MESSAGE_TYPE_INDEX_UPDATE,
            => {
                const file = try targetFromIndex(message, message_allocator, folder, name);
                if (file) |target| {
                    return download(
                        gpa,
                        io,
                        reader,
                        writer,
                        local_id,
                        peer_id,
                        folder,
                        dir,
                        target,
                        limits,
                    );
                }
            },
            .MESSAGE_TYPE_CLOSE => return error.RemoteClosed,
            .MESSAGE_TYPE_PING,
            .MESSAGE_TYPE_REQUEST,
            .MESSAGE_TYPE_RESPONSE,
            .MESSAGE_TYPE_DOWNLOAD_PROGRESS,
            => {},
        }
    }
    return error.TooManyMessages;
}

fn download(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    dir: Io.Dir,
    file: *const bep.messages.FileInfo,
    limits: Limits,
) !void {
    const scratch = try gpa.alloc(u8, limits.message_memory);
    defer gpa.free(scratch);
    var block_transfer: Transfer = try .init(io, dir, folder, file);
    defer block_transfer.deinit();

    var remaining = limits.transfer_messages;
    while (remaining > 0) {
        // Fill the shared window before reading, then refill after every
        // accepted response so the peer always sees a full pipeline.
        try fillRequests(writer, &block_transfer);
        remaining -= 1;
        var fixed: FixedBufferAllocator = .init(scratch);
        const message_allocator = fixed.allocator();
        const message = try wire.receive(reader, message_allocator);

        switch (message.kind) {
            .MESSAGE_TYPE_RESPONSE => {
                const response = try decodeBody(
                    bep.Response,
                    message_allocator,
                    message.body,
                );
                if (try block_transfer.accept(&response)) return;
            },
            .MESSAGE_TYPE_CLUSTER_CONFIG => {
                const config = try decodeBody(
                    bep.ClusterConfig,
                    message_allocator,
                    message.body,
                );
                try authorizeFolder(&config, local_id, peer_id, folder);
            },
            .MESSAGE_TYPE_CLOSE => return error.RemoteClosed,
            .MESSAGE_TYPE_INDEX,
            .MESSAGE_TYPE_INDEX_UPDATE,
            .MESSAGE_TYPE_PING,
            .MESSAGE_TYPE_REQUEST,
            .MESSAGE_TYPE_DOWNLOAD_PROGRESS,
            => {},
        }
    }
    return error.TooManyMessages;
}

fn fillRequests(writer: *Io.Writer, block_transfer: *Transfer) !void {
    while (block_transfer.nextRequest()) |request| {
        try wire.send(writer, .MESSAGE_TYPE_REQUEST, request);
    }
}

fn targetFromIndex(
    message: wire.Message,
    gpa: Allocator,
    folder: []const u8,
    name: []const u8,
) !?*const bep.messages.FileInfo {
    if (message.kind == .MESSAGE_TYPE_INDEX) {
        const index = try decodeBody(bep.Index, gpa, message.body);
        if (!mem.eql(u8, index.folder, folder)) return null;
        return findTarget(index.files, name);
    }
    const index = try decodeBody(bep.IndexUpdate, gpa, message.body);
    if (!mem.eql(u8, index.folder, folder)) return null;
    return findTarget(index.files, name);
}

/// Decode one protobuf body with strict UTF-8 validation.
pub fn decodeBody(comptime T: type, gpa: Allocator, body: []const u8) !T {
    const options: pb.DecodeOptions = .{ .validate_utf8 = true };
    return pb.decodeFromSliceLeaky(T, gpa, body, options);
}

/// Require a running folder shared by both authenticated devices.
pub fn authorizeFolder(
    config: *const bep.ClusterConfig,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
) !void {
    if (config.secondary) return error.UnauthorizedFolder;
    for (config.folders) |remote_folder| {
        if (!mem.eql(u8, remote_folder.id, folder)) continue;
        if (remote_folder.stop_reason != .FOLDER_STOP_REASON_RUNNING) {
            return error.FolderStopped;
        }
        var local_present = false;
        var peer_present = false;
        for (remote_folder.devices) |device| {
            if (mem.eql(u8, device.id, &local_id)) local_present = true;
            if (mem.eql(u8, device.id, &peer_id)) peer_present = true;
        }
        if (local_present and peer_present) return;
        return error.UnauthorizedFolder;
    }
    return error.UnauthorizedFolder;
}

fn findTarget(
    files: []const bep.messages.FileInfo,
    name: []const u8,
) ?*const bep.messages.FileInfo {
    for (files) |*file| {
        if (!mem.eql(u8, file.name, name)) continue;
        if (file.type != .FILE_INFO_TYPE_FILE) continue;
        if (file.deleted or file.invalid) continue;
        return file;
    }
    return null;
}

test "mutual folder authorization requires both devices and a running folder" {
    const local_id: [32]u8 = @splat(1);
    const peer_id: [32]u8 = @splat(2);
    const devices = [_]bep.messages.Device{
        .{ .id = &local_id },
        .{ .id = &peer_id },
    };
    const folders = [_]bep.messages.Folder{.{
        .id = "interop",
        .devices = &devices,
    }};
    const config: bep.ClusterConfig = .{ .folders = &folders };
    try authorizeFolder(&config, local_id, peer_id, "interop");
    try testing.expectError(
        error.UnauthorizedFolder,
        authorizeFolder(&config, local_id, peer_id, "other"),
    );

    const one_sided = [_]bep.messages.Folder{.{
        .id = "interop",
        .devices = devices[0..1],
    }};
    const invalid: bep.ClusterConfig = .{ .folders = &one_sided };
    try testing.expectError(
        error.UnauthorizedFolder,
        authorizeFolder(&invalid, local_id, peer_id, "interop"),
    );

    const stopped_folders = [_]bep.messages.Folder{.{
        .id = "interop",
        .stop_reason = .FOLDER_STOP_REASON_PAUSED,
        .devices = &devices,
    }};
    const stopped: bep.ClusterConfig = .{ .folders = &stopped_folders };
    try testing.expectError(
        error.FolderStopped,
        authorizeFolder(&stopped, local_id, peer_id, "interop"),
    );
}

const test_local_id: [32]u8 = @splat(1);
const test_peer_id: [32]u8 = @splat(2);
const test_limits: Limits = .{
    .message_memory = 1024 * 1024,
    .metadata_messages = 16,
    .transfer_messages = 16,
};

const test_abc_hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const test_def_hash = "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";
const test_g_hash = "cd0aa9856147b6c5b4ff2b7dfee5da20aa38253099ef1b4a64aced233c9afe29";
const test_one_block_map = [_]bep.messages.BlockInfo{.{
    .offset = 0,
    .size = 3,
    .hash = testingx.hex(test_abc_hash),
}};
const test_one_block_file: bep.messages.FileInfo = .{
    .name = "payload.bin",
    .size = 3,
    .block_size = 3,
    .blocks = &test_one_block_map,
};
const test_multi_block_map = [_]bep.messages.BlockInfo{
    .{ .offset = 0, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 3, .size = 3, .hash = testingx.hex(test_def_hash) },
    .{ .offset = 6, .size = 1, .hash = testingx.hex(test_g_hash) },
};
const test_multi_block_file: bep.messages.FileInfo = .{
    .name = "payload.bin",
    .size = 7,
    .block_size = 3,
    .blocks = &test_multi_block_map,
};
const test_nine_block_map = [_]bep.messages.BlockInfo{
    .{ .offset = 0, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 3, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 6, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 9, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 12, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 15, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 18, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 21, .size = 3, .hash = testingx.hex(test_abc_hash) },
    .{ .offset = 24, .size = 1, .hash = testingx.hex(test_g_hash) },
};
const test_nine_block_file: bep.messages.FileInfo = .{
    .name = "payload.bin",
    .size = 25,
    .block_size = 3,
    .blocks = &test_nine_block_map,
};

test "target lookup ignores unauthorized names and unusable entries" {
    const files = [_]bep.messages.FileInfo{
        .{ .name = "other", .blocks = &test_one_block_map },
        .{ .name = "payload.bin", .deleted = true, .blocks = &test_one_block_map },
        .{ .name = "payload.bin", .type = .FILE_INFO_TYPE_DIRECTORY },
        .{ .name = "payload.bin", .blocks = &test_one_block_map },
    };
    const target = findTarget(&files, "payload.bin") orelse return error.TestUnexpectedResult;
    try testing.expect(target == &files[3]);
    try testing.expect(findTarget(&files, "missing") == null);
}

fn appendPeerHello(peer: *Io.Writer.Allocating) !void {
    try wire.sendHello(&peer.writer, .{
        .device_name = "stock-test-peer",
        .client_name = "syncthing",
        .client_version = "v2.2.0",
        .num_connections = 1,
        .timestamp = 1_700_000_000,
    });
}

fn appendMutualConfig(peer: *Io.Writer.Allocating) !void {
    const devices = [_]bep.messages.Device{
        .{ .id = &test_peer_id, .index_id = 42 },
        .{ .id = &test_local_id },
    };
    const folders = [_]bep.messages.Folder{.{
        .id = "interop",
        .devices = &devices,
    }};
    try wire.send(
        &peer.writer,
        .MESSAGE_TYPE_CLUSTER_CONFIG,
        bep.ClusterConfig{ .folders = &folders },
    );
}

fn runPull(
    peer_bytes: []const u8,
    dir: Io.Dir,
    sent: *Io.Writer.Allocating,
    limits: Limits,
) !void {
    var reader: Io.Reader = .fixed(peer_bytes);
    return pullWithLimits(
        testing.allocator,
        testing.io,
        &reader,
        &sent.writer,
        test_local_id,
        test_peer_id,
        "interop",
        "payload.bin",
        dir,
        limits,
    );
}

fn expectClientExchange(bytes: []const u8, expected_requests: ?u32) !void {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    var reader: Io.Reader = .fixed(bytes);

    const hello = try wire.readHello(&reader, gpa);
    try testing.expect(hello.timestamp > 1_000_000_000_000_000_000);
    try testing.expectEqual(@as(i32, 1), hello.num_connections);
    const config_message = try wire.receive(&reader, gpa);
    try testing.expectEqual(.MESSAGE_TYPE_CLUSTER_CONFIG, config_message.kind);
    const config = try decodeBody(bep.ClusterConfig, gpa, config_message.body);
    try testing.expectEqual(@as(usize, 1), config.folders.len);
    try testing.expectEqualStrings("interop", config.folders[0].id);
    var local_seen = false;
    var peer_seen = false;
    for (config.folders[0].devices) |device| {
        if (mem.eql(u8, device.id, &test_local_id)) {
            local_seen = true;
            try testing.expect(device.index_id != 0);
            try testing.expectEqual(@as(i64, 0), device.max_sequence);
        }
        if (mem.eql(u8, device.id, &test_peer_id)) {
            peer_seen = true;
            try testing.expectEqual(@as(u64, 0), device.index_id);
            try testing.expectEqual(@as(i64, 0), device.max_sequence);
        }
    }
    try testing.expect(local_seen);
    try testing.expect(peer_seen);

    const request_count = expected_requests orelse {
        try testing.expectError(error.EndOfStream, wire.receive(&reader, gpa));
        return;
    };
    const index_message = try wire.receive(&reader, gpa);
    try testing.expectEqual(.MESSAGE_TYPE_INDEX, index_message.kind);
    const index = try decodeBody(bep.Index, gpa, index_message.body);
    try testing.expectEqualStrings("interop", index.folder);
    try testing.expectEqual(@as(usize, 0), index.files.len);
    for (0..request_count) |block_no| {
        const request_message = try wire.receive(&reader, gpa);
        try testing.expectEqual(.MESSAGE_TYPE_REQUEST, request_message.kind);
        const request = try decodeBody(bep.Request, gpa, request_message.body);
        try testing.expectEqual(@as(i32, @intCast(block_no)), request.id);
        try testing.expectEqual(@as(i32, @intCast(block_no)), request.block_no);
        try testing.expectEqualStrings("interop", request.folder);
        try testing.expectEqualStrings("payload.bin", request.name);
    }
    try testing.expectError(error.EndOfStream, wire.receive(&reader, gpa));
}

test "pull handles indexes and pings" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{ .folder = "interop" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "other",
        .files = &.{test_multi_block_file},
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{test_multi_block_file},
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 0, .data = "abc" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 1, .data = "def" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 2, .data = "g" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try runPull(peer.written(), temporary.dir, &sent, test_limits);
    const contents = try temporary.dir.readFileAlloc(
        testing.io,
        "payload.bin",
        testing.allocator,
        .limited(16),
    );
    defer testing.allocator.free(contents);
    try testing.expectEqualStrings("abcdefg", contents);
    try expectClientExchange(sent.written(), 3);
}

test "pull accepts a reverse partial tail first and publishes once" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{test_multi_block_file},
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 2, .data = "g" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 0, .data = "abc" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 1, .data = "def" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try runPull(peer.written(), temporary.dir, &sent, test_limits);
    const contents = try temporary.dir.readFileAlloc(
        testing.io,
        "payload.bin",
        testing.allocator,
        .limited(16),
    );
    defer testing.allocator.free(contents);
    try testing.expectEqualStrings("abcdefg", contents);
    try expectClientExchange(sent.written(), 3);
}

test "pull refills the request window and accepts the tail early" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{test_nine_block_file},
    });
    const order = [_]bep.Response{
        .{ .id = 0, .data = "abc" },
        .{ .id = 8, .data = "g" },
        .{ .id = 7, .data = "abc" },
        .{ .id = 6, .data = "abc" },
        .{ .id = 5, .data = "abc" },
        .{ .id = 4, .data = "abc" },
        .{ .id = 3, .data = "abc" },
        .{ .id = 2, .data = "abc" },
        .{ .id = 1, .data = "abc" },
    };
    for (order) |response| {
        try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, response);
    }

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try runPull(peer.written(), temporary.dir, &sent, test_limits);
    const contents = try temporary.dir.readFileAlloc(
        testing.io,
        "payload.bin",
        testing.allocator,
        .limited(64),
    );
    defer testing.allocator.free(contents);
    try testing.expectEqualStrings("abcabcabcabcabcabcabcabcg", contents);
    try expectClientExchange(sent.written(), 9);
}

test "pull rejects a duplicate response ID without publishing" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{test_multi_block_file},
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 0, .data = "abc" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 0, .data = "abc" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try testing.expectError(
        error.ResponseIdMismatch,
        runPull(peer.written(), temporary.dir, &sent, test_limits),
    );
    try expectClientExchange(sent.written(), 3);
    try testing.expectError(
        error.FileNotFound,
        temporary.dir.statFile(testing.io, "payload.bin", .{ .follow_symlinks = false }),
    );
}

test "pull bounds transfer messages without publishing partial data" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{test_multi_block_file},
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 0, .data = "abc" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 1, .data = "def" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 2, .data = "g" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var limits = test_limits;
    limits.transfer_messages = 2;
    try testing.expectError(
        error.TooManyMessages,
        runPull(peer.written(), temporary.dir, &sent, limits),
    );
    try expectClientExchange(sent.written(), 3);
    try testing.expectError(
        error.FileNotFound,
        temporary.dir.statFile(testing.io, "payload.bin", .{ .follow_symlinks = false }),
    );
}

test "pull rejects a one-sided folder before index or block requests" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    const devices = [_]bep.messages.Device{.{ .id = &test_peer_id }};
    const folders = [_]bep.messages.Folder{.{
        .id = "interop",
        .devices = &devices,
    }};
    try wire.send(
        &peer.writer,
        .MESSAGE_TYPE_CLUSTER_CONFIG,
        bep.ClusterConfig{ .folders = &folders },
    );
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{test_one_block_file},
    });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try testing.expectError(
        error.UnauthorizedFolder,
        runPull(peer.written(), temporary.dir, &sent, test_limits),
    );
    try expectClientExchange(sent.written(), null);
    try testing.expectError(
        error.FileNotFound,
        temporary.dir.statFile(testing.io, "payload.bin", .{ .follow_symlinks = false }),
    );
}

test "pull rejects an unknown response ID without publishing" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{test_one_block_file},
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 1, .data = "abc" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try testing.expectError(
        error.ResponseIdMismatch,
        runPull(peer.written(), temporary.dir, &sent, test_limits),
    );
    try expectClientExchange(sent.written(), 1);
    try testing.expectError(
        error.FileNotFound,
        temporary.dir.statFile(testing.io, "payload.bin", .{ .follow_symlinks = false }),
    );
}

test "pull propagates a block hash mismatch without publishing" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{test_one_block_file},
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 0, .data = "abd" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try testing.expectError(
        error.BlockHashMismatch,
        runPull(peer.written(), temporary.dir, &sent, test_limits),
    );
    try expectClientExchange(sent.written(), 1);
    try testing.expectError(
        error.FileNotFound,
        temporary.dir.statFile(testing.io, "payload.bin", .{ .follow_symlinks = false }),
    );
}

test "pull handles a remote close" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try wire.send(&peer.writer, .MESSAGE_TYPE_CLOSE, bep.Close{ .reason = "test complete" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try testing.expectError(
        error.RemoteClosed,
        runPull(peer.written(), temporary.dir, &sent, test_limits),
    );
    try expectClientExchange(sent.written(), 0);
}

test "pull bounds metadata iterations" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    try wire.send(&peer.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try wire.send(&peer.writer, .MESSAGE_TYPE_CLOSE, bep.Close{ .reason = "not reached" });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var limits = test_limits;
    limits.metadata_messages = 1;
    try testing.expectError(
        error.TooManyMessages,
        runPull(peer.written(), temporary.dir, &sent, limits),
    );
    try expectClientExchange(sent.written(), 0);
}

test "pull bounds metadata decode memory" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerHello(&peer);
    try appendMutualConfig(&peer);
    const files: [64]bep.messages.FileInfo = @splat(.{ .name = "other" });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &files,
    });

    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var limits = test_limits;
    limits.message_memory = 4096;
    try testing.expectError(
        error.OutOfMemory,
        runPull(peer.written(), temporary.dir, &sent, limits),
    );
    try expectClientExchange(sent.written(), 0);
}
