//! Black-box pipeline tests for `blocks.Channel.stage`.
//!
//! The peer answers through `ReceiveHook` and decodes the outbound BEP
//! requests from the channel's fixed wire writer. No request window internals
//! are inspected: behavior is proved through requests on the wire, response
//! order, staging contents and byte counters.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");
const pb = @import("protobuf");

const blocks = @import("blocks.zig");
const FileInfo = @import("metadata.zig").FileInfo;
const scan = @import("scan.zig");
const wire = @import("wire.zig");

const test_block_size: usize = 128 * 1024;
const max_requests = 32;

const Pattern = struct {
    byte: u8,
    len: usize,
};

const Observed = struct {
    file: FileInfo,
    data: []const u8,
};

fn buildPayload(allocator: Allocator, patterns: []const Pattern) ![]u8 {
    var total: usize = 0;
    for (patterns) |pattern| total += pattern.len;
    const data = try allocator.alloc(u8, total);
    var offset: usize = 0;
    for (patterns) |pattern| {
        @memset(data[offset..][0..pattern.len], pattern.byte);
        offset += pattern.len;
    }
    return data;
}

fn writeTestFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    try dir.writeFile(testing.io, .{
        .sub_path = name,
        .data = data,
        .flags = .{
            .read = false,
            .truncate = true,
            .exclusive = false,
            .lock = .none,
            .lock_nonblocking = false,
            .permissions = .default_file,
            .resolve_beneath = true,
        },
    });
}

fn observeFile(
    arena: Allocator,
    share: Io.Dir,
    name: []const u8,
    patterns: []const Pattern,
) !Observed {
    const data = try buildPayload(arena, patterns);
    try writeTestFile(share, name, data);
    const file = (try scan.observe(arena, testing.io, share, name)).?;
    return .{ .file = file, .data = data };
}

fn expectContents(dir: Io.Dir, name: []const u8, expected: []const u8) !void {
    const data = try dir.readFileAlloc(
        testing.io,
        name,
        testing.allocator,
        .limited(expected.len + 1),
    );
    defer testing.allocator.free(data);
    try testing.expectEqualSlices(u8, expected, data);
}

/// Scripted peer answering `Channel.stage` through its receive hook.
const Peer = struct {
    const Mode = enum {
        in_order,
        reverse,
        error_then_drain,
        duplicate,
        unknown,
        bad_hash,
        bad_length,
    };

    buffer: [16 * 1024]u8 = undefined,
    writer: Io.Writer = undefined,
    target: FileInfo,
    target_data: []const u8,
    mode: Mode,
    count: usize = 0,
    hook_calls: usize = 0,
    last_id: i32 = -1,
    errored: bool = false,
    duplicate_index: ?usize = null,
    ids: [max_requests]i32 = undefined,
    block_nos: [max_requests]u32 = undefined,
    offsets: [max_requests]usize = undefined,
    sizes: [max_requests]usize = undefined,
    responded: [max_requests]bool = @splat(false),
    observed_requests: [max_requests]usize = undefined,

    fn init(self: *Peer, target: FileInfo, target_data: []const u8, mode: Mode) void {
        self.* = .{
            .target = target,
            .target_data = target_data,
            .mode = mode,
        };
        self.writer = .fixed(&self.buffer);
    }

    fn receive(context: *anyopaque, gpa: Allocator) anyerror!wire.Message {
        const self: *Peer = @ptrCast(@alignCast(context));
        try self.refresh(testing.allocator);
        if (self.hook_calls >= max_requests) return error.TooManyHookCalls;
        self.observed_requests[self.hook_calls] = self.count;
        self.hook_calls += 1;
        return encodeResponse(gpa, try self.nextResponse());
    }

    fn refresh(self: *Peer, allocator: Allocator) !void {
        var arena_state: ArenaAllocator = .init(allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var input: Io.Reader = .fixed(self.writer.buffered());
        var index: usize = 0;
        while (true) {
            const message = wire.receive(&input, arena) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            try testing.expectEqual(.MESSAGE_TYPE_REQUEST, message.kind);
            const request = try pb.decodeFromSliceLeaky(
                bep.Request,
                arena,
                message.body,
                .{ .validate_utf8 = true },
            );
            try self.expectRequest(index, &request);
            index += 1;
        }
        try testing.expectEqual(self.count, index);
    }

    fn expectRequest(self: *Peer, index: usize, request: *const bep.Request) !void {
        if (index < self.count) {
            try testing.expectEqual(self.ids[index], request.id);
            try testing.expectEqual(
                @as(i32, @intCast(self.block_nos[index])),
                request.block_no,
            );
            return;
        }
        try testing.expect(index < max_requests);
        try testing.expectEqualStrings("interop", request.folder);
        try testing.expectEqualStrings(self.target.name, request.name);
        try testing.expect(!request.from_temporary);
        try testing.expect(request.id >= 0);
        try testing.expect(request.id > self.last_id);
        try testing.expect(request.block_no >= 0);
        const block_no: usize = @intCast(request.block_no);
        try testing.expect(block_no < self.target.blocks.len);
        const block = self.target.blocks[block_no];
        try testing.expectEqual(block.offset, request.offset);
        try testing.expectEqual(block.size, request.size);
        try testing.expectEqualSlices(u8, block.hash, request.hash);
        const offset: usize = @intCast(block.offset);
        const size: usize = @intCast(block.size);
        try testing.expect(offset + size <= self.target_data.len);

        self.ids[self.count] = request.id;
        self.block_nos[self.count] = @intCast(request.block_no);
        self.offsets[self.count] = offset;
        self.sizes[self.count] = size;
        self.count += 1;
        self.last_id = request.id;
    }

    fn nextResponse(self: *Peer) !bep.Response {
        return switch (self.mode) {
            .in_order => self.validResponse(try self.takeFirstUnanswered()),
            .reverse => self.validResponse(try self.takeLastUnanswered()),
            .error_then_drain => blk: {
                if (!self.errored) {
                    self.errored = true;
                    const index: usize = if (self.count > 2) 2 else 0;
                    try testing.expect(!self.responded[index]);
                    self.responded[index] = true;
                    break :blk .{
                        .id = self.ids[index],
                        .code = .ERROR_CODE_NO_SUCH_FILE,
                    };
                }
                break :blk self.validResponse(try self.takeFirstUnanswered());
            },
            .duplicate => blk: {
                if (self.duplicate_index) |index| {
                    break :blk self.validResponse(index);
                }
                const index = try self.takeFirstUnanswered();
                self.duplicate_index = index;
                break :blk self.validResponse(index);
            },
            .unknown => .{
                .id = 1_000_000,
                .data = self.target_data[0..@min(3, self.target_data.len)],
            },
            .bad_hash => blk: {
                const index = try self.takeFirstUnanswered();
                break :blk .{ .id = self.ids[index], .data = "abd" };
            },
            .bad_length => blk: {
                const index = try self.takeFirstUnanswered();
                break :blk .{ .id = self.ids[index], .data = "ab" };
            },
        };
    }

    fn takeFirstUnanswered(self: *Peer) !usize {
        for (0..self.count) |index| {
            if (!self.responded[index]) {
                self.responded[index] = true;
                return index;
            }
        }
        return error.TestUnexpectedHookCall;
    }

    fn takeLastUnanswered(self: *Peer) !usize {
        var index = self.count;
        while (index > 0) {
            index -= 1;
            if (!self.responded[index]) {
                self.responded[index] = true;
                return index;
            }
        }
        return error.TestUnexpectedHookCall;
    }

    fn validResponse(self: *const Peer, index: usize) bep.Response {
        const offset = self.offsets[index];
        const size = self.sizes[index];
        return .{
            .id = self.ids[index],
            .data = self.target_data[offset..][0..size],
        };
    }
};

fn encodeResponse(gpa: Allocator, response: bep.Response) !wire.Message {
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    const body = try gpa.alloc(u8, pb.encodedSize(bep.Response, response, options));
    var writer: Io.Writer = .fixed(body);
    try pb.encode(bep.Response, response, options, &writer);
    return .{ .kind = .MESSAGE_TYPE_RESPONSE, .body = body };
}

test "stage fills eight requests and refills after each accepted response" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    const patterns = [_]Pattern{
        .{ .byte = 0x10, .len = test_block_size },
        .{ .byte = 0x11, .len = test_block_size },
        .{ .byte = 0x12, .len = test_block_size },
        .{ .byte = 0x13, .len = test_block_size },
        .{ .byte = 0x14, .len = test_block_size },
        .{ .byte = 0x15, .len = test_block_size },
        .{ .byte = 0x16, .len = test_block_size },
        .{ .byte = 0x17, .len = test_block_size },
        .{ .byte = 0x18, .len = test_block_size },
        .{ .byte = 0x19, .len = test_block_size },
        .{ .byte = 0x1a, .len = test_block_size },
        .{ .byte = 0x1b, .len = test_block_size },
    };
    const target = try observeFile(arena_state.allocator(), share.dir, "remote.bin", &patterns);
    var peer: Peer = undefined;
    peer.init(target.file, target.data, .in_order);
    var reader: Io.Reader = .fixed("");
    var channel: blocks.Channel = .init(&reader, &peer.writer, "interop");
    channel.receive_hook = .{ .context = &peer, .receive = Peer.receive };

    try channel.stage(
        testing.allocator,
        testing.io,
        share.dir,
        state.dir,
        null,
        target.file,
    );

    try testing.expectEqual(@as(usize, 12), peer.count);
    try testing.expectEqual(@as(usize, 12), peer.hook_calls);
    const expected_counts = [_]usize{ 8, 9, 10, 11, 12, 12, 12, 12, 12, 12, 12, 12 };
    try testing.expectEqualSlices(
        usize,
        &expected_counts,
        peer.observed_requests[0..12],
    );
    for (0..12) |index| {
        try testing.expectEqual(@as(u32, @intCast(index)), peer.block_nos[index]);
        if (index != 0) try testing.expect(peer.ids[index] > peer.ids[index - 1]);
    }
    try testing.expectEqual(@as(u64, @intCast(12 * test_block_size)), channel.stats.requested);
    try testing.expectEqual(@as(u64, 0), channel.stats.reused);
    try testing.expectEqual(@as(u64, 0), channel.stats.served);
    try expectContents(state.dir, "incoming", target.data);
}

test "stage accepts reversed replies around reuse holes with a short tail" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const target_patterns = [_]Pattern{
        .{ .byte = 0x10, .len = test_block_size },
        .{ .byte = 0x21, .len = test_block_size },
        .{ .byte = 0x32, .len = test_block_size },
        .{ .byte = 0x43, .len = test_block_size },
        .{ .byte = 0x54, .len = test_block_size },
        .{ .byte = 0x65, .len = 7 },
    };
    const source_patterns = [_]Pattern{
        .{ .byte = 0x21, .len = test_block_size },
        .{ .byte = 0x54, .len = test_block_size },
    };
    const target = try observeFile(arena, share.dir, "remote.bin", &target_patterns);
    const source = try observeFile(arena, share.dir, "source.bin", &source_patterns);
    var peer: Peer = undefined;
    peer.init(target.file, target.data, .reverse);
    var reader: Io.Reader = .fixed("");
    var channel: blocks.Channel = .init(&reader, &peer.writer, "interop");
    channel.receive_hook = .{ .context = &peer, .receive = Peer.receive };

    try channel.stage(
        testing.allocator,
        testing.io,
        share.dir,
        state.dir,
        source.file,
        target.file,
    );

    try testing.expectEqual(@as(usize, 4), peer.count);
    try testing.expectEqual(@as(usize, 4), peer.hook_calls);
    const expected_blocks = [_]u32{ 0, 2, 3, 5 };
    try testing.expectEqualSlices(u32, &expected_blocks, peer.block_nos[0..4]);
    try testing.expectEqual(
        @as(u64, @intCast(3 * test_block_size + 7)),
        channel.stats.requested,
    );
    try testing.expectEqual(
        @as(u64, @intCast(2 * test_block_size)),
        channel.stats.reused,
    );
    try testing.expectEqual(@as(u64, 0), channel.stats.served);
    try expectContents(state.dir, "incoming", target.data);
}

test "stage rejects unknown and duplicate response IDs" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const tiny_patterns = [_]Pattern{.{ .byte = 'a', .len = 3 }};
    const tiny = try observeFile(arena, share.dir, "unknown.bin", &tiny_patterns);
    var unknown_peer: Peer = undefined;
    unknown_peer.init(tiny.file, tiny.data, .unknown);
    var unknown_reader: Io.Reader = .fixed("");
    var unknown_channel: blocks.Channel = .init(
        &unknown_reader,
        &unknown_peer.writer,
        "interop",
    );
    unknown_channel.receive_hook = .{
        .context = &unknown_peer,
        .receive = Peer.receive,
    };
    try testing.expectError(error.ResponseIdMismatch, unknown_channel.stage(
        testing.allocator,
        testing.io,
        share.dir,
        state.dir,
        null,
        tiny.file,
    ));
    try testing.expectEqual(@as(usize, 1), unknown_peer.count);
    try testing.expectEqual(@as(usize, 1), unknown_peer.hook_calls);
    try expectContents(state.dir, "incoming", "");

    const pair_patterns = [_]Pattern{
        .{ .byte = 0x31, .len = test_block_size },
        .{ .byte = 0x32, .len = 3 },
    };
    const pair = try observeFile(arena, share.dir, "duplicate.bin", &pair_patterns);
    var duplicate_peer: Peer = undefined;
    duplicate_peer.init(pair.file, pair.data, .duplicate);
    var duplicate_reader: Io.Reader = .fixed("");
    var duplicate_channel: blocks.Channel = .init(
        &duplicate_reader,
        &duplicate_peer.writer,
        "interop",
    );
    duplicate_channel.receive_hook = .{
        .context = &duplicate_peer,
        .receive = Peer.receive,
    };
    try testing.expectError(error.ResponseIdMismatch, duplicate_channel.stage(
        testing.allocator,
        testing.io,
        share.dir,
        state.dir,
        null,
        pair.file,
    ));
    try testing.expectEqual(@as(usize, 2), duplicate_peer.count);
    try testing.expectEqual(@as(usize, 2), duplicate_peer.hook_calls);
}

test "stage rejects corrupt response length and hash" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    const patterns = [_]Pattern{.{ .byte = 'a', .len = 3 }};
    const target = try observeFile(
        arena_state.allocator(),
        share.dir,
        "remote.bin",
        &patterns,
    );
    const cases = [_]struct { mode: Peer.Mode, expected: anyerror }{
        .{ .mode = .bad_hash, .expected = error.BlockHashMismatch },
        .{ .mode = .bad_length, .expected = error.ResponseLengthMismatch },
    };
    for (cases) |case| {
        var peer: Peer = undefined;
        peer.init(target.file, target.data, case.mode);
        var reader: Io.Reader = .fixed("");
        var channel: blocks.Channel = .init(&reader, &peer.writer, "interop");
        channel.receive_hook = .{ .context = &peer, .receive = Peer.receive };
        try testing.expectError(case.expected, channel.stage(
            testing.allocator,
            testing.io,
            share.dir,
            state.dir,
            null,
            target.file,
        ));
        try testing.expectEqual(@as(usize, 1), peer.count);
        try testing.expectEqual(@as(usize, 1), peer.hook_calls);
        try testing.expectEqual(@as(u64, 0), channel.stats.reused);
        try expectContents(state.dir, "incoming", "");
    }
}

test "remote code error drains replies and retry continues monotonic IDs" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try share.dir.createDir(testing.io, ".stfolder", .default_dir);
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    const patterns = [_]Pattern{
        .{ .byte = 0x10, .len = test_block_size },
        .{ .byte = 0x11, .len = test_block_size },
        .{ .byte = 0x12, .len = test_block_size },
        .{ .byte = 0x13, .len = test_block_size },
        .{ .byte = 0x14, .len = test_block_size },
        .{ .byte = 0x15, .len = test_block_size },
        .{ .byte = 0x16, .len = test_block_size },
        .{ .byte = 0x17, .len = test_block_size },
        .{ .byte = 0x18, .len = test_block_size },
        .{ .byte = 0x19, .len = test_block_size },
    };
    const target = try observeFile(
        arena_state.allocator(),
        share.dir,
        "remote.bin",
        &patterns,
    );
    var peer: Peer = undefined;
    peer.init(target.file, target.data, .error_then_drain);
    var reader: Io.Reader = .fixed("");
    var channel: blocks.Channel = .init(&reader, &peer.writer, "interop");
    channel.receive_hook = .{ .context = &peer, .receive = Peer.receive };

    try testing.expectError(error.ResponseCodeError, channel.stage(
        testing.allocator,
        testing.io,
        share.dir,
        state.dir,
        null,
        target.file,
    ));
    try testing.expectEqual(@as(usize, 8), peer.count);
    try testing.expectEqual(@as(usize, 8), peer.hook_calls);
    for (peer.observed_requests[0..8]) |sent| {
        try testing.expectEqual(@as(usize, 8), sent);
    }
    for (peer.responded[0..8]) |responded| try testing.expect(responded);
    try testing.expectEqual(
        @as(u64, @intCast(8 * test_block_size)),
        channel.stats.requested,
    );
    const first_max = peer.last_id;

    peer.mode = .in_order;
    try channel.stage(
        testing.allocator,
        testing.io,
        share.dir,
        state.dir,
        null,
        target.file,
    );
    try testing.expectEqual(@as(usize, 18), peer.count);
    try testing.expectEqual(@as(usize, 18), peer.hook_calls);
    try testing.expect(peer.ids[8] > first_max);
    for (0..10) |index| {
        try testing.expectEqual(@as(u32, @intCast(index)), peer.block_nos[8 + index]);
    }
    const retry_counts = [_]usize{ 16, 17, 18, 18, 18, 18, 18, 18, 18, 18 };
    try testing.expectEqualSlices(
        usize,
        &retry_counts,
        peer.observed_requests[8..18],
    );
    try testing.expectEqual(
        @as(u64, @intCast(18 * test_block_size)),
        channel.stats.requested,
    );
    try testing.expectEqual(@as(u64, 0), channel.stats.reused);
    try expectContents(state.dir, "incoming", target.data);
}
