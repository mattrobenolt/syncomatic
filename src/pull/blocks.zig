//! Verified block staging and serving for one authenticated BEP round.
//!
//! Downloads are assembled only at `STATE_DIR/incoming`. Local reuse and network
//! responses are hashed before every write, and served requests must exactly
//! match a block in the caller's advertised file list.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const time = std.time;
const builtin = @import("builtin");

const bep = @import("bep");
const BlockInfo = bep.messages.BlockInfo;
const pb = @import("protobuf");
const testingx = @import("testingx");

const max_files = @import("limits.zig").max_files;
const FileInfo = @import("metadata.zig").FileInfo;
const paths = @import("paths.zig");
const publication = @import("publication.zig");
const Window = @import("request_window.zig").Window;
const scan = @import("scan.zig");
const wire = @import("wire.zig");

const max_block_size: i32 = 128 * 1024;
const max_messages_per_block: u32 = 1024;
const pause_poll_count: u32 = 300;
const pause_poll_ns = 100 * time.ns_per_ms;

pub const Stats = struct {
    requested: u64,
    reused: u64,
    served: u64,

    pub const zero: Stats = .{
        .requested = 0,
        .reused = 0,
        .served = 0,
    };
};

pub const ReceiveHook = struct {
    context: *anyopaque,
    receive: *const fn (*anyopaque, Allocator) anyerror!wire.Message,
};

pub const Channel = struct {
    reader: *Io.Reader,
    writer: *Io.Writer,
    folder: []const u8,
    receive_hook: ?ReceiveHook,
    stats: Stats,
    next_request_id: u32,
    network_blocks: u64,

    pub fn init(reader: *Io.Reader, writer: *Io.Writer, folder: []const u8) Channel {
        return .{
            .reader = reader,
            .writer = writer,
            .folder = folder,
            .receive_hook = null,
            .stats = .zero,
            .next_request_id = 0,
            .network_blocks = 0,
        };
    }

    /// Assemble `target` into the private staging file and sync it.
    pub fn stage(
        self: *Channel,
        gpa: Allocator,
        io: Io,
        share: Io.Dir,
        state: Io.Dir,
        source: ?FileInfo,
        target: FileInfo,
    ) !void {
        try validateFile(&target);
        if (source) |info| try validateFile(&info);
        var messages: ArenaAllocator = .init(gpa);
        defer messages.deinit();

        const output = try createPrivateFile(io, state, "incoming");
        defer output.close(io);
        var pipeline: Pipeline = .{
            .channel = self,
            .messages = &messages,
            .io = io,
            .share = share,
            .state = state,
            .output = output,
            .source = source,
            .target = &target,
            .source_handle = null,
            .window = .empty,
            .next_block = 0,
        };
        defer pipeline.close();

        try pipeline.run();
        const expected_size: u64 = @intCast(target.size);
        if (try output.length(io) != expected_size) return error.TransferLengthMismatch;
        try output.sync(io);
    }

    /// Serve one request only when it exactly matches an advertised block.
    pub fn serve(
        self: *Channel,
        gpa: Allocator,
        io: Io,
        share: Io.Dir,
        files: []const FileInfo,
        request: bep.Request,
    ) !void {
        // A bounded stack buffer avoids retaining a response in the round arena.
        _ = gpa;
        if (files.len > max_files) return error.TooManyFiles;
        if (!mem.eql(u8, request.folder, self.folder)) return error.FolderMismatch;
        try scan.validateName(request.name);
        const file = findFile(files, request.name) orelse return error.UnlistedFile;
        try validateFile(file);
        try validateRequest(self.folder, file, &request);

        const input = try openRegular(io, share, file.name, file.size);
        defer input.close(io);
        var storage: [max_block_size]u8 = undefined;
        const data_len: usize = @intCast(request.size);
        const data = storage[0..data_len];
        const offset: u64 = @intCast(request.offset);
        const count = try input.readPositionalAll(io, data, offset);
        if (count != data.len) return error.BlockReadLength;
        try verifyHash(data, request.hash);

        try wire.send(self.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{
            .id = request.id,
            .data = data,
        });
        self.stats.served += @intCast(request.size);
    }

    /// Serve during watch, reporting stale snapshots to the peer without dropping the connection.
    pub fn serveWatch(
        self: *Channel,
        gpa: Allocator,
        io: Io,
        share: Io.Dir,
        files: []const FileInfo,
        request: bep.Request,
    ) !void {
        try validateRequestShape(self.folder, &request);
        if (files.len > max_files) return error.TooManyFiles;
        if (findFile(files, request.name)) |file| {
            try scan.validate(file.*);
            if (file.deleted or file.type != .FILE_INFO_TYPE_FILE) {
                try self.sendStale(request.id, .ERROR_CODE_NO_SUCH_FILE);
                return;
            }
        }
        self.serve(gpa, io, share, files, request) catch |err| switch (err) {
            error.UnlistedFile,
            error.FileNotFound,
            error.NotDir,
            error.NotRegularFile,
            error.SymLinkLoop,
            => try self.sendStale(request.id, .ERROR_CODE_NO_SUCH_FILE),
            error.RequestSizeMismatch,
            error.RequestHashMismatch,
            error.RequestBlockMismatch,
            error.FileLengthMismatch,
            error.BlockReadLength,
            error.BlockHashMismatch,
            => try self.sendStale(request.id, .ERROR_CODE_INVALID_FILE),
            else => return err,
        };
    }

    fn sendStale(self: *Channel, request_id: i32, code: bep.messages.ErrorCode) !void {
        try wire.send(self.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{
            .id = request_id,
            .code = code,
        });
    }

    fn writeReused(
        self: *Channel,
        io: Io,
        output: Io.File,
        source_handle: Io.File,
        source_block: *const BlockInfo,
        target_block: *const BlockInfo,
    ) !void {
        var storage: [max_block_size]u8 = undefined;
        const data_len: usize = @intCast(target_block.size);
        const data = storage[0..data_len];
        const source_offset: u64 = @intCast(source_block.offset);
        const count = try source_handle.readPositionalAll(io, data, source_offset);
        if (count != data.len) return error.BlockReadLength;
        try verifyHash(data, target_block.hash);

        const target_offset: u64 = @intCast(target_block.offset);
        try output.writePositionalAll(io, data, target_offset);
        self.stats.reused += @intCast(target_block.size);
    }

    fn issueRequest(
        self: *Channel,
        window: *Window,
        name: []const u8,
        block: *const BlockInfo,
        block_no: u32,
    ) !void {
        const request_id = try self.takeRequestId();
        try window.issue(request_id, block_no, block.size);
        try wire.send(self.writer, .MESSAGE_TYPE_REQUEST, bep.Request{
            .id = request_id,
            .folder = self.folder,
            .name = name,
            .offset = block.offset,
            .size = block.size,
            .hash = block.hash,
            .from_temporary = false,
            .block_no = @intCast(block_no),
        });
        self.stats.requested += @intCast(block.size);
    }

    fn takeRequestId(self: *Channel) !i32 {
        if (self.next_request_id > math.maxInt(i32)) return error.RequestIdExhausted;
        const id: i32 = @intCast(self.next_request_id);
        self.next_request_id += 1;
        return id;
    }
};

/// Stage local reuse before issuing requests, then fill and refill a bounded
/// request window. Local errors cannot escape with replies outstanding, so a
/// watch retry never leaves stale responses on the connection.
const Pipeline = struct {
    channel: *Channel,
    messages: *ArenaAllocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    output: Io.File,
    source: ?FileInfo,
    target: *const FileInfo,
    source_handle: ?Io.File,
    window: Window,
    next_block: u32,

    fn close(self: *Pipeline) void {
        if (self.source_handle) |file| file.close(self.io);
    }

    fn run(self: *Pipeline) !void {
        try self.stageReused();
        while (true) {
            try self.fill();
            if (!self.window.pending()) return;
            const response = try self.receive();
            try self.accept(&response);
        }
    }

    fn stageReused(self: *Pipeline) !void {
        for (self.target.blocks) |*block| {
            if (block.size == 0) continue;
            if (matchingBlock(self.source, block)) |source_block| {
                try self.writeReused(&source_block, block);
            }
        }
    }

    fn fill(self: *Pipeline) !void {
        const block_count: u32 = @intCast(self.target.blocks.len);
        while (self.next_block < block_count) {
            const index: usize = @intCast(self.next_block);
            const block = &self.target.blocks[index];
            if (block.size == 0) {
                self.next_block += 1;
                continue;
            }
            if (matchingBlock(self.source, block) != null) {
                self.next_block += 1;
                continue;
            }
            if (!self.window.canIssue(block.size)) {
                assert(self.window.pending());
                return;
            }
            try self.channel.issueRequest(&self.window, self.target.name, block, self.next_block);
            self.next_block += 1;
        }
    }

    /// Read one response, allowing keepalives up to the per-response bound.
    /// The arena retains at most the current message and its decoded strings.
    fn receive(self: *Pipeline) !bep.Response {
        var remaining = max_messages_per_block;
        while (remaining > 0) {
            remaining -= 1;
            _ = self.messages.reset(.retain_capacity);
            const message_allocator = self.messages.allocator();
            const message = if (self.channel.receive_hook) |hook|
                try hook.receive(hook.context, message_allocator)
            else
                try wire.receive(self.channel.reader, message_allocator);
            switch (message.kind) {
                .MESSAGE_TYPE_RESPONSE => return decodeBody(
                    bep.Response,
                    message_allocator,
                    message.body,
                ),
                .MESSAGE_TYPE_PING, .MESSAGE_TYPE_DOWNLOAD_PROGRESS => {},
                .MESSAGE_TYPE_CLOSE => return error.RemoteClosed,
                else => return error.UnexpectedMessage,
            }
        }
        return error.TooManyMessages;
    }

    fn accept(self: *Pipeline, response: *const bep.Response) !void {
        const block_no = try self.window.take(response.id);
        if (response.code != .ERROR_CODE_NO_ERROR) {
            try self.drain();
            return error.ResponseCodeError;
        }
        const block = try self.blockFor(block_no);
        try validatePayload(response.data, block);
        const offset: u64 = @intCast(block.offset);
        try self.output.writePositionalAll(self.io, response.data, offset);
        self.channel.network_blocks += 1;
        if (self.channel.network_blocks == 1) {
            try pauseAfterFirstBlock(self.io, self.state);
        }
    }

    /// Stop issuing and consume every outstanding reply before a watch retry.
    fn drain(self: *Pipeline) !void {
        while (self.window.pending()) {
            const response = try self.receive();
            const block_no = try self.window.take(response.id);
            if (response.code != .ERROR_CODE_NO_ERROR) continue;
            const block = try self.blockFor(block_no);
            try validatePayload(response.data, block);
        }
    }

    fn writeReused(
        self: *Pipeline,
        source_block: *const BlockInfo,
        target_block: *const BlockInfo,
    ) !void {
        if (self.source_handle == null) {
            const info = self.source.?;
            self.source_handle = try openRegular(self.io, self.share, info.name, info.size);
        }
        try self.channel.writeReused(
            self.io,
            self.output,
            self.source_handle.?,
            source_block,
            target_block,
        );
    }

    fn blockFor(self: *Pipeline, block_no: u32) !*const BlockInfo {
        const block_count: u32 = @intCast(self.target.blocks.len);
        if (block_no >= block_count) return error.ResponseIdMismatch;
        const index: usize = @intCast(block_no);
        return &self.target.blocks[index];
    }
};

fn validatePayload(data: []const u8, block: *const BlockInfo) !void {
    const expected_len: usize = @intCast(block.size);
    if (data.len != expected_len) return error.ResponseLengthMismatch;
    try verifyHash(data, block.hash);
}

fn matchingBlock(source: ?FileInfo, target: *const BlockInfo) ?BlockInfo {
    const info = source orelse return null;
    for (info.blocks) |block| {
        if (block.size != target.size) continue;
        if (mem.eql(u8, block.hash, target.hash)) return block;
    }
    return null;
}

fn findFile(files: []const FileInfo, name: []const u8) ?*const FileInfo {
    for (files) |*file| {
        if (mem.eql(u8, file.name, name)) return file;
    }
    return null;
}

fn validateRequestShape(folder: []const u8, request: *const bep.Request) !void {
    if (!mem.eql(u8, request.folder, folder)) return error.FolderMismatch;
    try scan.validateName(request.name);
    if (request.from_temporary) return error.TemporaryRequest;
    if (request.offset < 0) return error.InvalidRequest;
    if (request.size < 0) return error.InvalidRequest;
    if (request.size > max_block_size) return error.InvalidRequest;
    if (request.hash.len != Sha256.digest_length) return error.InvalidHash;
}

fn validateRequest(folder: []const u8, file: *const FileInfo, request: *const bep.Request) !void {
    if (!mem.eql(u8, request.folder, folder)) return error.FolderMismatch;
    if (!mem.eql(u8, request.name, file.name)) return error.RequestNameMismatch;
    if (request.from_temporary) return error.TemporaryRequest;
    if (request.offset < 0) return error.InvalidRequest;
    if (request.size < 0) return error.InvalidRequest;
    if (request.size > max_block_size) return error.InvalidRequest;

    for (file.blocks) |block| {
        if (block.offset != request.offset) continue;
        if (block.size != request.size) return error.RequestSizeMismatch;
        if (!mem.eql(u8, block.hash, request.hash)) return error.RequestHashMismatch;
        return;
    }
    return error.RequestBlockMismatch;
}

fn validateFile(file: *const FileInfo) !void {
    try scan.validate(file.*);
    if (file.deleted) return error.UnsupportedFile;
    if (file.type != .FILE_INFO_TYPE_FILE) return error.UnsupportedFile;
}

fn verifyHash(data: []const u8, expected: []const u8) !void {
    if (expected.len != Sha256.digest_length) return error.InvalidHash;
    var actual: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(data, &actual, .{});
    if (!mem.eql(u8, &actual, expected)) return error.BlockHashMismatch;
}

fn openRegular(io: Io, root: Io.Dir, name: []const u8, expected_size: i64) !Io.File {
    try scan.validateName(name);
    if (expected_size < 0) return error.InvalidBlockMap;
    const parent = try paths.parent(io, root, name);
    defer parent.close(io);
    const file = try parent.dir.openFile(io, parent.leaf, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    });
    errdefer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.NotRegularFile;
    const expected: u64 = @intCast(expected_size);
    if (stat.size != expected) return error.FileLengthMismatch;
    return file;
}

fn createPrivateFile(io: Io, state: Io.Dir, name: []const u8) !Io.File {
    state.deleteFile(io, name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
    return state.createFile(io, name, .{
        .read = false,
        .truncate = false,
        .exclusive = true,
        .lock = .none,
        .lock_nonblocking = false,
        .permissions = .default_file,
        .resolve_beneath = true,
    });
}

fn pauseAfterFirstBlock(io: Io, state: Io.Dir) !void {
    if (builtin.mode != .debug) return;
    if (!try pathExists(io, state, "pause-block")) return;

    const marker = try createPrivateFile(io, state, "paused-block");
    defer marker.close(io);
    try marker.sync(io);
    for (0..pause_poll_count) |_| {
        try io.sleep(.{ .nanoseconds = pause_poll_ns }, .awake);
        if (!try pathExists(io, state, "pause-block")) return;
    }
    return error.PauseTimeout;
}

fn pathExists(io: Io, dir: Io.Dir, name: []const u8) !bool {
    dir.access(io, name, .{
        .follow_symlinks = false,
        .read = false,
        .write = false,
        .execute = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

fn decodeBody(comptime T: type, gpa: Allocator, body: []const u8) !T {
    return pb.decodeFromSliceLeaky(T, gpa, body, .{ .validate_utf8 = true });
}

const abc_hash = testingx.hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
const def_hash = testingx.hex("cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34");
const zeros_hash = testingx.hex("fa43239bcee7b97ca62f007cc68487560a39e19f74f3dde7486db3f98df8e471");
const empty_hash = testingx.hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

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

fn expectContents(dir: Io.Dir, name: []const u8, expected: []const u8) !void {
    const data = try dir.readFileAlloc(testing.io, name, testing.allocator, .limited(1024 * 1024));
    defer testing.allocator.free(data);
    try testing.expectEqualSlices(u8, expected, data);
}

fn expectWatchResponse(
    bytes: []const u8,
    request_id: i32,
    code: bep.messages.ErrorCode,
) !void {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var input: Io.Reader = .fixed(bytes);
    const message = try wire.receive(&input, arena.allocator());
    try testing.expectEqual(.MESSAGE_TYPE_RESPONSE, message.kind);
    const response = try decodeBody(bep.Response, arena.allocator(), message.body);
    try testing.expectEqual(request_id, response.id);
    try testing.expectEqual(code, response.code);
    try testing.expectEqual(@as(usize, 0), response.data.len);
}

fn expectServeWatchStale(
    share: Io.Dir,
    files: []const FileInfo,
    request: bep.Request,
    code: bep.messages.ErrorCode,
) !void {
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    try channel.serveWatch(testing.allocator, testing.io, share, files, request);
    try expectWatchResponse(sent.written(), request.id, code);
    try testing.expectEqual(@as(u64, 0), channel.stats.served);
}

test "stage reuses verified blocks across names and offsets" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    const source_data = try testing.allocator.alloc(u8, max_block_size + 3);
    defer testing.allocator.free(source_data);
    @memset(source_data, 0);
    @memcpy(source_data[source_data.len - 3 ..], "abc");
    try writeTestFile(share.dir, "old", source_data);
    try writeTestFile(state.dir, "incoming", "stale data");

    const source_blocks = [_]BlockInfo{
        .{ .offset = 0, .size = max_block_size, .hash = zeros_hash },
        .{ .offset = max_block_size, .size = 3, .hash = abc_hash },
    };
    const target_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const source: FileInfo = .{
        .name = "old",
        .size = @intCast(source_data.len),
        .block_size = max_block_size,
        .blocks = &source_blocks,
    };
    const target: FileInfo = .{
        .name = "new",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &target_blocks,
    };
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    try channel.stage(arena.allocator(), testing.io, share.dir, state.dir, source, target);
    try expectContents(state.dir, "incoming", "abc");
    try expectContents(share.dir, "old", source_data);
    try testing.expectEqual(@as(usize, 0), sent.written().len);
    try testing.expectEqual(@as(u64, 0), channel.stats.requested);
    try testing.expectEqual(@as(u64, 3), channel.stats.reused);
    try testing.expectError(error.FileNotFound, share.dir.statFile(
        testing.io,
        "new",
        .{ .follow_symlinks = false },
    ));
}

test "stage unlinks a stale incoming symlink instead of following it" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try writeTestFile(state.dir, "victim", "original");
    try state.dir.symLink(testing.io, "victim", "incoming", .{ .is_directory = false });
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 0, .hash = empty_hash }};
    const target: FileInfo = .{
        .name = "empty",
        .size = 0,
        .block_size = max_block_size,
        .blocks = &blocks,
    };
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    try channel.stage(arena.allocator(), testing.io, share.dir, state.dir, null, target);
    try expectContents(state.dir, "victim", "original");
    try expectContents(state.dir, "incoming", "");
    const stat = try state.dir.statFile(testing.io, "incoming", .{ .follow_symlinks = false });
    try testing.expectEqual(Io.File.Kind.file, stat.kind);
}

test "stage requests original remote name and permits keepalive messages" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const target: FileInfo = .{
        .name = "remote",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    };
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try wire.send(&peer.writer, .MESSAGE_TYPE_DOWNLOAD_PROGRESS, bep.DownloadProgress{
        .folder = "interop",
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, bep.Response{ .id = 0, .data = "abc" });

    var reader: Io.Reader = .fixed(peer.written());
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try channel.stage(arena.allocator(), testing.io, share.dir, state.dir, null, target);

    try expectContents(state.dir, "incoming", "abc");
    try testing.expectEqual(@as(u64, 3), channel.stats.requested);
    try testing.expectEqual(@as(u64, 0), channel.stats.reused);
    var request_input: Io.Reader = .fixed(sent.written());
    const message = try wire.receive(&request_input, arena.allocator());
    try testing.expectEqual(.MESSAGE_TYPE_REQUEST, message.kind);
    const request = try decodeBody(bep.Request, arena.allocator(), message.body);
    try testing.expectEqual(@as(i32, 0), request.id);
    try testing.expectEqualStrings("interop", request.folder);
    try testing.expectEqualStrings("remote", request.name);
    try testing.expectEqual(@as(i64, 0), request.offset);
    try testing.expectEqual(@as(i32, 3), request.size);
    try testing.expectEqualSlices(u8, abc_hash, request.hash);
}

test "stage receives responses through an installed hook" {
    const Hook = struct {
        calls: u32,

        const Self = @This();

        fn receive(context: *anyopaque, gpa: Allocator) anyerror!wire.Message {
            const self: *Self = @ptrCast(@alignCast(context));
            self.calls += 1;
            const response: bep.Response = .{ .id = 0, .data = "abc" };
            const options: pb.EncodeOptions = .{ .write_defaults = false };
            const body = try gpa.alloc(u8, pb.encodedSize(bep.Response, response, options));
            var body_writer: Io.Writer = .fixed(body);
            try pb.encode(bep.Response, response, options, &body_writer);
            return .{ .kind = .MESSAGE_TYPE_RESPONSE, .body = body };
        }
    };

    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const target: FileInfo = .{
        .name = "remote",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    };
    var hook: Hook = .{ .calls = 0 };
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    try testing.expect(channel.receive_hook == null);
    channel.receive_hook = .{ .context = &hook, .receive = Hook.receive };
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    try channel.stage(arena.allocator(), testing.io, share.dir, state.dir, null, target);

    try expectContents(state.dir, "incoming", "abc");
    try testing.expectEqual(@as(u32, 1), hook.calls);
    try testing.expectEqual(@as(u64, 3), channel.stats.requested);
}

test "stage validates response IDs, codes, lengths, and hashes before writing" {
    const cases = [_]struct {
        response: bep.Response,
        expected: anyerror,
    }{
        .{ .response = .{ .id = 1, .data = "abc" }, .expected = error.ResponseIdMismatch },
        .{
            .response = .{ .id = 0, .data = "abc", .code = .ERROR_CODE_NO_SUCH_FILE },
            .expected = error.ResponseCodeError,
        },
        .{ .response = .{ .id = 0, .data = "ab" }, .expected = error.ResponseLengthMismatch },
        .{ .response = .{ .id = 0, .data = "abd" }, .expected = error.BlockHashMismatch },
    };
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const target: FileInfo = .{
        .name = "remote",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    };

    for (cases) |case| {
        var share = testing.tmpDir(.{ .access_sub_paths = true });
        defer share.cleanup();
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        defer state.cleanup();
        var peer: Io.Writer.Allocating = .init(testing.allocator);
        defer peer.deinit();
        try wire.send(&peer.writer, .MESSAGE_TYPE_RESPONSE, case.response);
        var reader: Io.Reader = .fixed(peer.written());
        var sent: Io.Writer.Allocating = .init(testing.allocator);
        defer sent.deinit();
        var channel: Channel = .init(&reader, &sent.writer, "interop");
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        try testing.expectError(case.expected, channel.stage(
            arena.allocator(),
            testing.io,
            share.dir,
            state.dir,
            null,
            target,
        ));
        try expectContents(state.dir, "incoming", "");
        try testing.expectEqual(@as(u64, 3), channel.stats.requested);
    }
}

test "stage rejects unexpected messages while a request is in flight" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const target: FileInfo = .{
        .name = "remote",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    };
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_REQUEST, bep.Request{});
    var reader: Io.Reader = .fixed(peer.written());
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.UnexpectedMessage, channel.stage(
        arena.allocator(),
        testing.io,
        share.dir,
        state.dir,
        null,
        target,
    ));
}

test "stage verifies reused disk bytes before writing" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try writeTestFile(share.dir, "old", "abd");
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const source: FileInfo = .{
        .name = "old",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    };
    const target: FileInfo = .{
        .name = "new",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    };
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.BlockHashMismatch, channel.stage(
        arena.allocator(),
        testing.io,
        share.dir,
        state.dir,
        source,
        target,
    ));
    try expectContents(state.dir, "incoming", "");
    try testing.expectEqual(@as(u64, 0), channel.stats.reused);
}

test "serve returns only the requested advertised block" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try writeTestFile(share.dir, "payload", "abc");
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const files = [_]FileInfo{.{
        .name = "payload",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    }};
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    try channel.serve(testing.allocator, testing.io, share.dir, &files, .{
        .id = 42,
        .folder = "interop",
        .name = "payload",
        .offset = 0,
        .size = 3,
        .hash = abc_hash,
    });

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var input: Io.Reader = .fixed(sent.written());
    const message = try wire.receive(&input, arena.allocator());
    try testing.expectEqual(.MESSAGE_TYPE_RESPONSE, message.kind);
    const response = try decodeBody(bep.Response, arena.allocator(), message.body);
    try testing.expectEqual(@as(i32, 42), response.id);
    try testing.expectEqualStrings("abc", response.data);
    try testing.expectEqual(@as(u64, 3), channel.stats.served);
}

test "serve accepts 4096 advertised paths and rejects 4097" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try writeTestFile(share.dir, "payload", "abc");
    const block_rows = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const file_count = max_files;
    const files = try testing.allocator.alloc(FileInfo, file_count + 1);
    defer testing.allocator.free(files);
    files[0] = .{
        .name = "payload",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &block_rows,
    };
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    const request: bep.Request = .{
        .id = 42,
        .folder = "interop",
        .name = "payload",
        .offset = 0,
        .size = 3,
        .hash = abc_hash,
    };

    try channel.serve(testing.allocator, testing.io, share.dir, files[0..file_count], request);
    try testing.expect(sent.written().len != 0);
    try testing.expectError(error.TooManyFiles, channel.serve(
        testing.allocator,
        testing.io,
        share.dir,
        files,
        request,
    ));
}

test "serve rejects wrong folder, path, offset, size, and hash without a response" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try writeTestFile(share.dir, "payload", "abc");
    try writeTestFile(share.dir, "secret", "do not serve");
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const files = [_]FileInfo{.{
        .name = "payload",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &blocks,
    }};
    const valid: bep.Request = .{
        .id = 7,
        .folder = "interop",
        .name = "payload",
        .offset = 0,
        .size = 3,
        .hash = abc_hash,
    };
    const cases = [_]struct { request: bep.Request, expected: anyerror }{
        .{ .request = withFolder(valid, "other"), .expected = error.FolderMismatch },
        .{ .request = withName(valid, "secret"), .expected = error.UnlistedFile },
        .{ .request = withName(valid, "../secret"), .expected = error.InvalidName },
        .{ .request = withOffset(valid, 4), .expected = error.RequestBlockMismatch },
        .{ .request = withSize(valid, 2), .expected = error.RequestSizeMismatch },
        .{ .request = withHash(valid, def_hash), .expected = error.RequestHashMismatch },
        .{ .request = withTemporary(valid), .expected = error.TemporaryRequest },
    };
    for (cases) |case| {
        var reader: Io.Reader = .fixed("");
        var sent: Io.Writer.Allocating = .init(testing.allocator);
        defer sent.deinit();
        var channel: Channel = .init(&reader, &sent.writer, "interop");
        try testing.expectError(case.expected, channel.serve(
            testing.allocator,
            testing.io,
            share.dir,
            &files,
            case.request,
        ));
        try testing.expectEqual(@as(usize, 0), sent.written().len);
        try testing.expectEqual(@as(u64, 0), channel.stats.served);
    }
}

test "serveWatch rejects malformed requests before considering an unlisted file" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    const valid: bep.Request = .{
        .id = 7,
        .folder = "interop",
        .name = "missing",
        .size = 3,
        .hash = abc_hash,
    };
    const cases = [_]struct { request: bep.Request, expected: anyerror }{
        .{ .request = withFolder(valid, "other"), .expected = error.FolderMismatch },
        .{ .request = withName(valid, "../secret"), .expected = error.InvalidName },
        .{ .request = withTemporary(valid), .expected = error.TemporaryRequest },
        .{ .request = withOffset(valid, -1), .expected = error.InvalidRequest },
        .{ .request = withSize(valid, -1), .expected = error.InvalidRequest },
        .{ .request = withSize(valid, max_block_size + 1), .expected = error.InvalidRequest },
        .{ .request = withHash(valid, "short"), .expected = error.InvalidHash },
    };
    for (cases) |case| {
        var reader: Io.Reader = .fixed("");
        var sent: Io.Writer.Allocating = .init(testing.allocator);
        defer sent.deinit();
        var channel: Channel = .init(&reader, &sent.writer, "interop");
        try testing.expectError(case.expected, channel.serveWatch(
            testing.allocator,
            testing.io,
            share.dir,
            &.{},
            case.request,
        ));
        try testing.expectEqual(@as(usize, 0), sent.written().len);
    }
}

test "serveWatch does not serve an unlisted path from disk" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try writeTestFile(share.dir, "secret", "abc");
    const request: bep.Request = .{
        .id = 31,
        .folder = "interop",
        .name = "secret",
        .size = 3,
        .hash = abc_hash,
    };

    try expectServeWatchStale(share.dir, &.{}, request, .ERROR_CODE_NO_SUCH_FILE);
    try expectContents(share.dir, "secret", "abc");
}

test "serveWatch reports requests for stale advertised blocks" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    const block_rows = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const files = [_]FileInfo{.{
        .name = "payload",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &block_rows,
    }};
    const valid: bep.Request = .{
        .id = 32,
        .folder = "interop",
        .name = "payload",
        .size = 3,
        .hash = abc_hash,
    };
    const stale = [_]bep.Request{
        withHash(valid, def_hash),
        withOffset(valid, 4),
        withSize(valid, 2),
    };
    for (stale) |request| {
        try expectServeWatchStale(share.dir, &files, request, .ERROR_CODE_INVALID_FILE);
    }
}

test "serveWatch reports local deletion and edits as stale" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    const block_rows = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const files = [_]FileInfo{.{
        .name = "payload",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &block_rows,
    }};
    const request: bep.Request = .{
        .id = 33,
        .folder = "interop",
        .name = "payload",
        .size = 3,
        .hash = abc_hash,
    };

    try expectServeWatchStale(share.dir, &files, request, .ERROR_CODE_NO_SUCH_FILE);
    try writeTestFile(share.dir, "payload", "abcd");
    try expectServeWatchStale(share.dir, &files, request, .ERROR_CODE_INVALID_FILE);
    try writeTestFile(share.dir, "payload", "abd");
    try expectServeWatchStale(share.dir, &files, request, .ERROR_CODE_INVALID_FILE);
}

fn withFolder(request: bep.Request, folder: []const u8) bep.Request {
    var changed = request;
    changed.folder = folder;
    return changed;
}

fn withName(request: bep.Request, name: []const u8) bep.Request {
    var changed = request;
    changed.name = name;
    return changed;
}

fn withOffset(request: bep.Request, offset: i64) bep.Request {
    var changed = request;
    changed.offset = offset;
    return changed;
}

fn withSize(request: bep.Request, size: i32) bep.Request {
    var changed = request;
    changed.size = size;
    return changed;
}

fn withHash(request: bep.Request, hash: []const u8) bep.Request {
    var changed = request;
    changed.hash = hash;
    return changed;
}

fn withTemporary(request: bep.Request) bep.Request {
    var changed = request;
    changed.from_temporary = true;
    return changed;
}

test "empty files stage and serve without network bytes" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try writeTestFile(share.dir, "empty", "");
    const blocks = [_]BlockInfo{.{ .offset = 0, .size = 0, .hash = empty_hash }};
    const files = [_]FileInfo{.{
        .name = "empty",
        .size = 0,
        .block_size = max_block_size,
        .blocks = &blocks,
    }};
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try channel.stage(arena.allocator(), testing.io, share.dir, state.dir, null, files[0]);
    try expectContents(state.dir, "incoming", "");
    try testing.expectEqual(@as(usize, 0), sent.written().len);

    try channel.serve(testing.allocator, testing.io, share.dir, &files, .{
        .id = 9,
        .folder = "interop",
        .name = "empty",
        .offset = 0,
        .size = 0,
        .hash = empty_hash,
    });
    var input: Io.Reader = .fixed(sent.written());
    const message = try wire.receive(&input, arena.allocator());
    const response = try decodeBody(bep.Response, arena.allocator(), message.body);
    try testing.expectEqual(@as(i32, 9), response.id);
    try testing.expectEqual(@as(usize, 0), response.data.len);
    try testing.expectEqual(@as(u64, 0), channel.stats.requested);
    try testing.expectEqual(@as(u64, 0), channel.stats.reused);
    try testing.expectEqual(@as(u64, 0), channel.stats.served);
}

test "block reads reject parent links for local reuse and serving" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
    defer temporary.cleanup();
    try temporary.dir.createDir(testing.io, "share", .default_dir);
    try temporary.dir.createDir(testing.io, "state", .default_dir);
    try temporary.dir.createDir(testing.io, "outside", .default_dir);
    try writeTestFile(temporary.dir, "outside/secret", "abc");
    const share = try temporary.dir.openDir(testing.io, "share", .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = false,
    });
    defer share.close(testing.io);
    const state = try temporary.dir.openDir(testing.io, "state", .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = false,
    });
    defer state.close(testing.io);
    try share.symLink(testing.io, "../outside", "linked", .{ .is_directory = true });

    const source_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const source: FileInfo = .{
        .name = "linked/secret",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &source_blocks,
    };
    const target: FileInfo = .{
        .name = "new",
        .size = 3,
        .block_size = max_block_size,
        .blocks = &source_blocks,
    };
    const files = [_]FileInfo{source};
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    try testing.expectError(error.NotDir, channel.serve(
        testing.allocator,
        testing.io,
        share,
        &files,
        .{
            .folder = "interop",
            .name = source.name,
            .size = 3,
            .hash = abc_hash,
        },
    ));
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.NotDir, channel.stage(
        arena.allocator(),
        testing.io,
        share,
        state,
        source,
        target,
    ));
    try expectContents(temporary.dir, "outside/secret", "abc");
    try testing.expectEqual(@as(usize, 0), sent.written().len);
}

test "regular chmod-only staging reuses local blocks and applies mode" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    try share.dir.createDir(testing.io, "nested", .default_dir);
    try writeTestFile(share.dir, "nested/old", "abc");
    const source_blocks = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = abc_hash }};
    const source: FileInfo = .{
        .name = "nested/old",
        .size = 3,
        .permissions = 0o600,
        .block_size = max_block_size,
        .blocks = &source_blocks,
    };
    const target: FileInfo = .{
        .name = "nested/new",
        .size = 3,
        .permissions = 0o640,
        .block_size = max_block_size,
        .blocks = &source_blocks,
    };
    var reader: Io.Reader = .fixed("");
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: Channel = .init(&reader, &sent.writer, "interop");
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();

    try channel.stage(arena.allocator(), testing.io, share.dir, state.dir, source, target);
    try publication.setStagedMode(testing.io, state.dir, target);
    try publication.install(testing.io, share.dir, state.dir, target.name, false);

    try expectContents(share.dir, "nested/new", "abc");
    const stat = try share.dir.statFile(testing.io, "nested/new", .{ .follow_symlinks = false });
    const mode: u32 = @intCast(@backingInt(stat.permissions) & 0o777);
    try testing.expectEqual(@as(u32, 0o640), mode);
    try testing.expectEqual(@as(u64, 3), channel.stats.reused);
    try testing.expectEqual(@as(u64, 0), channel.stats.requested);
}

test "block stage and serve reject directory and symlink records" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var state = testing.tmpDir(.{ .access_sub_paths = true });
    defer state.cleanup();
    const records = [_]FileInfo{
        .{
            .name = "dir",
            .type = .FILE_INFO_TYPE_DIRECTORY,
            .permissions = 0o700,
        },
        .{
            .name = "link",
            .type = .FILE_INFO_TYPE_SYMLINK,
            .no_permissions = true,
            .symlink_target = "target",
        },
    };

    for (records) |file| {
        var reader: Io.Reader = .fixed("");
        var sent: Io.Writer.Allocating = .init(testing.allocator);
        defer sent.deinit();
        var channel: Channel = .init(&reader, &sent.writer, "interop");
        var arena: ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        try testing.expectError(error.UnsupportedFile, channel.stage(
            arena.allocator(),
            testing.io,
            share.dir,
            state.dir,
            null,
            file,
        ));
        const files = [_]FileInfo{file};
        try testing.expectError(error.UnsupportedFile, channel.serve(
            testing.allocator,
            testing.io,
            share.dir,
            &files,
            .{ .folder = "interop", .name = file.name },
        ));
        try testing.expectEqual(@as(usize, 0), sent.written().len);
    }
}

test {
    _ = @import("pipeline_test.zig");
}
