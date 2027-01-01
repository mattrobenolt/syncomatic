//! Verified, pipelined block transfer into one atomically published basename.
//!
//! The caller keeps the folder and file metadata alive and unchanged for the
//! transfer's lifetime. The shared request window bounds and tracks issued
//! requests, in any response order, without retaining payloads. Each response
//! is checked against its issued block before its bytes are written. The
//! destination appears only after every block has been issued and verified and
//! the final file length matches, and publication never replaces an existing
//! entry.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const Io = std.Io;
const mem = std.mem;
const testing = std.testing;

const bep = @import("bep");
const BlockInfo = bep.messages.BlockInfo;
const FileInfo = bep.messages.FileInfo;
const pb = @import("protobuf");
const testingx = @import("testingx");

const Window = @import("request_window.zig").Window;

const max_response_size: i32 = 16 * 1024 * 1024;
// Reserve protobuf field tags, a four-byte data length, and the largest ID.
const response_overhead_reserve: i32 = 16;
const max_block_size: i32 = max_response_size - response_overhead_reserve;
/// The one-shot pull bounds work per file and matches the session's request budget.
const max_file_size: i64 = 1024 * 1024 * 1024;
const max_blocks: u32 = 65_536;
const max_name_len: u32 = 255;

pub const Transfer = struct {
    io: Io,
    atomic: Io.File.Atomic,
    folder: []const u8,
    file: *const FileInfo,
    window: Window,
    next_block: u32,
    phase: Phase,

    const Phase = enum {
        receiving,
        complete,
        failed,
    };

    /// Validate the borrowed metadata and create an unpublished output file.
    pub fn init(
        io: Io,
        dir: Io.Dir,
        folder: []const u8,
        file: *const FileInfo,
    ) !Transfer {
        try validateName(file.name);
        try validateFile(file);
        const atomic = try dir.createFileAtomic(io, file.name, .{
            .permissions = .default_file,
            .make_path = false,
            .replace = false,
        });
        return .{
            .io = io,
            .atomic = atomic,
            .folder = folder,
            .file = file,
            .window = .empty,
            .next_block = 0,
            .phase = .receiving,
        };
    }

    pub fn deinit(self: *Transfer) void {
        self.atomic.deinit(self.io);
        self.* = undefined;
    }

    /// Issue the next block request that fits the shared window.
    ///
    /// Returns null when every block has been issued or while the window
    /// cannot take another request until an outstanding response is accepted.
    pub fn nextRequest(self: *Transfer) ?bep.Request {
        if (self.phase != .receiving) return null;
        const block_count: u32 = @intCast(self.file.blocks.len);
        if (self.next_block >= block_count) return null;
        const block_no = self.next_block;
        const index: usize = @intCast(block_no);
        const block = &self.file.blocks[index];
        if (!self.window.canIssue(block.size)) return null;

        const id: i32 = @intCast(block_no);
        // Validated block sizes and sequential block numbers satisfy the
        // window's admission checks once canIssue has admitted the size.
        self.window.issue(id, block_no, block.size) catch unreachable;
        self.next_block += 1;
        return .{
            .id = id,
            .folder = self.folder,
            .name = self.file.name,
            .offset = block.offset,
            .size = block.size,
            .hash = block.hash,
            .from_temporary = false,
            .block_no = id,
        };
    }

    /// Verify and write one response, returning true only after publication.
    pub fn accept(self: *Transfer, response: *const bep.Response) !bool {
        if (self.phase == .complete) return error.TransferComplete;
        if (self.phase == .failed) return error.TransferFailed;
        assert(self.phase == .receiving);

        return self.acceptResponse(response) catch |err| {
            // A bad response is not a retryable slot: accepting a later good
            // response would hide the peer's protocol or integrity failure.
            self.phase = .failed;
            return err;
        };
    }

    fn acceptResponse(self: *Transfer, response: *const bep.Response) !bool {
        const block_no = try self.window.take(response.id);
        if (response.code != .ERROR_CODE_NO_ERROR) return error.ResponseCodeError;

        const block_count: u32 = @intCast(self.file.blocks.len);
        if (block_no >= block_count) return error.ResponseIdMismatch;
        const index: usize = @intCast(block_no);
        const block = &self.file.blocks[index];
        const expected_len: usize = @intCast(block.size);
        if (response.data.len != expected_len) return error.ResponseLengthMismatch;

        var actual_hash: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(response.data, &actual_hash, .{});
        if (!mem.eql(u8, &actual_hash, block.hash)) return error.BlockHashMismatch;

        const offset: u64 = @intCast(block.offset);
        try self.atomic.file.writePositionalAll(self.io, response.data, offset);

        if (self.next_block == block_count and !self.window.pending()) {
            try self.publish();
            return true;
        }
        return false;
    }

    fn publish(self: *Transfer) !void {
        const expected_size: u64 = @intCast(self.file.size);
        const actual_size = try self.atomic.file.length(self.io);
        if (actual_size != expected_size) return error.TransferLengthMismatch;
        try self.atomic.file.sync(self.io);

        // Atomic.link uses a non-replacing rename or hard link. In particular,
        // an existing destination symlink is an error, not an overwrite target.
        try self.atomic.link(self.io);
        self.phase = .complete;
    }
};

/// Require one printable ASCII basename accepted by Linux and macOS.
pub fn validateName(name: []const u8) !void {
    if (name.len == 0) return error.InvalidName;
    if (name.len > max_name_len) return error.InvalidName;
    if (mem.eql(u8, name, ".")) return error.InvalidName;
    if (mem.eql(u8, name, "..")) return error.InvalidName;

    for (name) |byte| {
        if (byte < 0x20) return error.InvalidName;
        if (byte > 0x7e) return error.InvalidName;
        if (byte == '/') return error.InvalidName;
        if (byte == '\\') return error.InvalidName;
    }
}

fn validateFile(file: *const FileInfo) !void {
    if (file.type != .FILE_INFO_TYPE_FILE) return error.UnsupportedFile;
    if (file.deleted) return error.UnsupportedFile;
    if (file.invalid) return error.UnsupportedFile;
    if (file.encrypted.len != 0) return error.UnsupportedFile;
    if (file.size < 0) return error.InvalidBlockMap;
    if (file.size > max_file_size) return error.FileTooLarge;
    if (file.blocks.len > max_blocks) return error.TooManyBlocks;
    if (file.block_size < 0) return error.InvalidBlockMap;
    if (file.block_size > max_block_size) return error.InvalidBlockMap;

    if (file.size == 0) return error.UnsupportedEmptyFile;
    if (file.blocks.len == 0) return error.InvalidBlockMap;
    if (file.block_size == 0) return error.InvalidBlockMap;

    var expected_offset: i64 = 0;
    for (file.blocks, 0..) |block, index| {
        try validateBlock(file, &block, index, expected_offset);
        expected_offset += block.size;
    }
    if (expected_offset != file.size) return error.InvalidBlockMap;
}

fn validateBlock(
    file: *const FileInfo,
    block: *const BlockInfo,
    index: usize,
    expected_offset: i64,
) !void {
    if (block.offset != expected_offset) return error.InvalidBlockMap;
    if (block.hash.len != Sha256.digest_length) return error.InvalidBlockMap;
    if (block.size <= 0) return error.InvalidBlockMap;
    if (block.size > max_block_size) return error.InvalidBlockMap;
    if (expected_offset > file.size) return error.InvalidBlockMap;

    const block_size: i64 = block.size;
    if (block_size > file.size - expected_offset) return error.InvalidBlockMap;
    if (index + 1 == file.blocks.len) {
        if (block.size > file.block_size) return error.InvalidBlockMap;
    } else {
        // Syncthing uses the nominal size for every block except the last.
        if (block.size != file.block_size) return error.InvalidBlockMap;
    }
}

const abc_hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const def_hash = "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";
const g_hash = "cd0aa9856147b6c5b4ff2b7dfee5da20aa38253099ef1b4a64aced233c9afe29";

const one_block_map = [_]BlockInfo{.{
    .offset = 0,
    .size = 3,
    .hash = testingx.hex(abc_hash),
}};
const one_block_file: FileInfo = .{
    .name = "payload.bin",
    .size = 3,
    .block_size = 3,
    .blocks = &one_block_map,
};

const multi_block_map = [_]BlockInfo{
    .{ .offset = 0, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 3, .size = 3, .hash = testingx.hex(def_hash) },
    .{ .offset = 6, .size = 1, .hash = testingx.hex(g_hash) },
};
const multi_block_file: FileInfo = .{
    .name = "payload.bin",
    .size = 7,
    .block_size = 3,
    .blocks = &multi_block_map,
};

const ten_block_map = [_]BlockInfo{
    .{ .offset = 0, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 3, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 6, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 9, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 12, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 15, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 18, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 21, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 24, .size = 3, .hash = testingx.hex(abc_hash) },
    .{ .offset = 27, .size = 1, .hash = testingx.hex(g_hash) },
};
const ten_block_file: FileInfo = .{
    .name = "payload.bin",
    .size = 28,
    .block_size = 3,
    .blocks = &ten_block_map,
};

fn expectInitError(dir: Io.Dir, file: *const FileInfo, expected: anyerror) !void {
    const result = Transfer.init(testing.io, dir, "interop", file);
    if (result) |value| {
        var transfer = value;
        transfer.deinit();
        return error.TestExpectedError;
    } else |err| {
        try testing.expectEqual(expected, err);
    }
}

fn expectEntryCount(dir: Io.Dir, expected: u32) !void {
    var iterator = dir.iterate();
    var actual: u32 = 0;
    while (try iterator.next(testing.io)) |_| {
        actual += 1;
        if (actual > expected) return error.TestUnexpectedResult;
    }
    try testing.expectEqual(expected, actual);
}

fn expectFileContents(dir: Io.Dir, name: []const u8, expected: []const u8) !void {
    const gpa = testing.allocator;
    const contents = try dir.readFileAlloc(testing.io, name, gpa, .limited(1024));
    defer gpa.free(contents);
    try testing.expectEqualSlices(u8, expected, contents);
}

fn writeTestFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    try dir.writeFile(testing.io, .{
        .sub_path = name,
        .data = data,
        .flags = .{
            .read = false,
            .truncate = false,
            .exclusive = true,
            .lock = .none,
            .lock_nonblocking = false,
            .permissions = .default_file,
            .resolve_beneath = true,
        },
    });
}

test "validateName accepts only bounded printable ASCII basenames" {
    const valid = [_][]const u8{ "payload.bin", "a", "name with spaces", "~!@#$%^&()" };
    for (valid) |name| try validateName(name);

    const invalid = [_][]const u8{
        "",
        ".",
        "..",
        "/payload.bin",
        "../payload.bin",
        "dir/payload.bin",
        "dir\\payload.bin",
        "payload\n.bin",
        "payload\x00.bin",
        "payload\x7f.bin",
        "caf\u{00e9}",
    };
    for (invalid) |name| try testing.expectError(error.InvalidName, validateName(name));

    var long_name: [256]u8 = undefined;
    @memset(&long_name, 'a');
    try validateName(long_name[0..max_name_len]);
    try testing.expectError(error.InvalidName, validateName(&long_name));
}

test "init rejects non-regular or unavailable files" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();

    var info = one_block_file;
    info.type = .FILE_INFO_TYPE_DIRECTORY;
    try expectInitError(temporary.dir, &info, error.UnsupportedFile);
    info = one_block_file;
    info.type = .FILE_INFO_TYPE_SYMLINK;
    try expectInitError(temporary.dir, &info, error.UnsupportedFile);
    info = one_block_file;
    info.deleted = true;
    try expectInitError(temporary.dir, &info, error.UnsupportedFile);
    info = one_block_file;
    info.invalid = true;
    try expectInitError(temporary.dir, &info, error.UnsupportedFile);
    info = one_block_file;
    info.encrypted = "encrypted";
    try expectInitError(temporary.dir, &info, error.UnsupportedFile);
    info = one_block_file;
    info.name = "../payload.bin";
    try expectInitError(temporary.dir, &info, error.InvalidName);
    try expectEntryCount(temporary.dir, 0);
}

test "init rejects malformed block maps before creating output" {
    const bad_hash = [_]BlockInfo{.{ .offset = 0, .size = 3, .hash = "short" }};
    const bad_offset = [_]BlockInfo{.{ .offset = -1, .size = 3, .hash = testingx.hex(abc_hash) }};
    const zero_size = [_]BlockInfo{.{ .offset = 0, .size = 0, .hash = testingx.hex(abc_hash) }};
    const oversized = [_]BlockInfo{.{
        .offset = 0,
        .size = max_block_size + 1,
        .hash = testingx.hex(abc_hash),
    }};
    const short_nonfinal = [_]BlockInfo{
        .{ .offset = 0, .size = 2, .hash = testingx.hex(abc_hash) },
        .{ .offset = 2, .size = 2, .hash = testingx.hex(def_hash) },
    };
    const gap = [_]BlockInfo{
        .{ .offset = 0, .size = 3, .hash = testingx.hex(abc_hash) },
        .{ .offset = 4, .size = 1, .hash = testingx.hex(g_hash) },
    };
    const trailing = [_]BlockInfo{
        .{ .offset = 0, .size = 3, .hash = testingx.hex(abc_hash) },
        .{ .offset = 3, .size = 1, .hash = testingx.hex(g_hash) },
    };
    const too_long = [_]BlockInfo{.{
        .offset = 0,
        .size = 4,
        .hash = testingx.hex(abc_hash),
    }};
    const cases = [_]FileInfo{
        .{ .name = "payload.bin", .size = -1 },
        .{ .name = "payload.bin", .size = 3, .block_size = 3 },
        .{ .name = "payload.bin", .size = 3, .block_size = 0, .blocks = &one_block_map },
        .{ .name = "payload.bin", .size = 3, .block_size = -1, .blocks = &one_block_map },
        .{
            .name = "payload.bin",
            .size = 3,
            .block_size = max_block_size + 1,
            .blocks = &one_block_map,
        },
        .{ .name = "payload.bin", .size = 3, .block_size = 3, .blocks = &bad_hash },
        .{ .name = "payload.bin", .size = 3, .block_size = 3, .blocks = &bad_offset },
        .{ .name = "payload.bin", .size = 1, .block_size = 3, .blocks = &zero_size },
        .{
            .name = "payload.bin",
            .size = @as(i64, max_block_size) + 1,
            .block_size = max_block_size,
            .blocks = &oversized,
        },
        .{ .name = "payload.bin", .size = 4, .block_size = 3, .blocks = &short_nonfinal },
        .{ .name = "payload.bin", .size = 4, .block_size = 3, .blocks = &gap },
        .{ .name = "payload.bin", .size = 3, .block_size = 3, .blocks = &trailing },
        .{ .name = "payload.bin", .size = 3, .block_size = 4, .blocks = &too_long },
        .{ .name = "payload.bin", .size = 4, .block_size = 3, .blocks = &one_block_map },
    };

    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    for (&cases) |*info| try expectInitError(temporary.dir, info, error.InvalidBlockMap);
    try expectEntryCount(temporary.dir, 0);
}

test "init enforces file size and block count budgets" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();

    const too_large: FileInfo = .{
        .name = "payload.bin",
        .size = max_file_size + 1,
    };
    try expectInitError(temporary.dir, &too_large, error.FileTooLarge);

    const gpa = testing.allocator;
    const blocks = try gpa.alloc(BlockInfo, max_blocks + 1);
    defer gpa.free(blocks);
    for (blocks) |*block| {
        block.* = .{ .offset = 0, .size = 1, .hash = testingx.hex(abc_hash) };
    }
    const too_many: FileInfo = .{
        .name = "payload.bin",
        .size = 1,
        .block_size = 1,
        .blocks = blocks,
    };
    try expectInitError(temporary.dir, &too_many, error.TooManyBlocks);
    try expectEntryCount(temporary.dir, 0);
}

fn expectResponseRejected(response: *const bep.Response, expected: anyerror) !void {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    {
        var transfer: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &one_block_file,
        );
        defer transfer.deinit();
        const request = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(i32, 0), request.id);
        try testing.expectError(expected, transfer.accept(response));
        try testing.expectError(error.TransferFailed, transfer.accept(response));
        try testing.expectError(error.FileNotFound, temporary.dir.statFile(
            testing.io,
            "payload.bin",
            .{ .follow_symlinks = false },
        ));
    }
    try expectEntryCount(temporary.dir, 0);
}

test "accept rejects bad IDs, peer errors, lengths, and hashes with cleanup" {
    var response: bep.Response = .{ .id = 1, .data = "abc" };
    try expectResponseRejected(&response, error.ResponseIdMismatch);
    response = .{ .id = 0, .data = "abc", .code = .ERROR_CODE_NO_SUCH_FILE };
    try expectResponseRejected(&response, error.ResponseCodeError);
    response = .{ .id = 0, .data = "ab" };
    try expectResponseRejected(&response, error.ResponseLengthMismatch);
    response = .{ .id = 0, .data = "abcd" };
    try expectResponseRejected(&response, error.ResponseLengthMismatch);
    response = .{ .id = 0, .data = "abd" };
    try expectResponseRejected(&response, error.BlockHashMismatch);
}

test "valid multi-block transfer publishes the exact bytes" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    {
        var transfer: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &multi_block_file,
        );
        defer transfer.deinit();

        const first = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(i32, 0), first.id);
        try testing.expectEqual(@as(i32, 0), first.block_no);
        try testing.expectEqual(@as(i64, 0), first.offset);
        try testing.expectEqual(@as(i32, 3), first.size);
        try testing.expectEqualStrings("interop", first.folder);
        try testing.expectEqualStrings("payload.bin", first.name);
        try testing.expectEqualSlices(u8, multi_block_map[0].hash, first.hash);
        try testing.expect(!first.from_temporary);

        const second = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(i32, 1), second.id);
        try testing.expectEqual(@as(i32, 1), second.block_no);
        try testing.expectEqual(@as(i64, 3), second.offset);

        const last = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(i32, 2), last.id);
        try testing.expectEqual(@as(i32, 2), last.block_no);
        try testing.expectEqual(@as(i32, 1), last.size);
        try testing.expectEqual(@as(i64, 6), last.offset);
        try testing.expect(transfer.nextRequest() == null);

        var response: bep.Response = .{ .id = first.id, .data = "abc" };
        try testing.expect(!try transfer.accept(&response));
        response = .{ .id = second.id, .data = "def" };
        try testing.expect(!try transfer.accept(&response));
        response = .{ .id = last.id, .data = "g" };
        try testing.expect(try transfer.accept(&response));
        try testing.expectError(error.TransferComplete, transfer.accept(&response));
    }
    try expectFileContents(temporary.dir, "payload.bin", "abcdefg");
    try expectEntryCount(temporary.dir, 1);
}

test "deinit removes verified partial data without publishing" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    {
        var transfer: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &multi_block_file,
        );
        defer transfer.deinit();
        _ = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        const response: bep.Response = .{ .id = 0, .data = "abc" };
        try testing.expect(!try transfer.accept(&response));
        try testing.expectError(error.FileNotFound, temporary.dir.statFile(
            testing.io,
            "payload.bin",
            .{ .follow_symlinks = false },
        ));
    }
    try expectEntryCount(temporary.dir, 0);
}

test "reverse partial tail first publishes only after every block verifies" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    {
        var transfer: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &multi_block_file,
        );
        defer transfer.deinit();
        while (transfer.nextRequest()) |_| {}

        const tail: bep.Response = .{ .id = 2, .data = "g" };
        try testing.expect(!try transfer.accept(&tail));
        try testing.expectError(error.FileNotFound, temporary.dir.statFile(
            testing.io,
            "payload.bin",
            .{ .follow_symlinks = false },
        ));

        const first: bep.Response = .{ .id = 0, .data = "abc" };
        try testing.expect(!try transfer.accept(&first));
        try testing.expectError(error.FileNotFound, temporary.dir.statFile(
            testing.io,
            "payload.bin",
            .{ .follow_symlinks = false },
        ));

        const middle: bep.Response = .{ .id = 1, .data = "def" };
        try testing.expect(try transfer.accept(&middle));
    }
    try expectFileContents(temporary.dir, "payload.bin", "abcdefg");
    try expectEntryCount(temporary.dir, 1);
}

test "fills eight requests and refills with the partial tail after each acceptance" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    {
        var transfer: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &ten_block_file,
        );
        defer transfer.deinit();

        var issued: u32 = 0;
        while (issued < 8) : (issued += 1) {
            const request = transfer.nextRequest() orelse return error.TestUnexpectedResult;
            try testing.expectEqual(@as(i32, @intCast(issued)), request.id);
            try testing.expectEqual(@as(i32, @intCast(issued)), request.block_no);
        }
        try testing.expect(transfer.nextRequest() == null);

        const seventh: bep.Response = .{ .id = 7, .data = "abc" };
        try testing.expect(!try transfer.accept(&seventh));
        const eighth = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(i32, 8), eighth.id);
        try testing.expect(transfer.nextRequest() == null);

        const eighth_response: bep.Response = .{ .id = 8, .data = "abc" };
        try testing.expect(!try transfer.accept(&eighth_response));
        const tail = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(i32, 9), tail.id);
        try testing.expectEqual(@as(i64, 27), tail.offset);
        try testing.expectEqual(@as(i32, 1), tail.size);
        try testing.expect(transfer.nextRequest() == null);

        const tail_response: bep.Response = .{ .id = 9, .data = "g" };
        try testing.expect(!try transfer.accept(&tail_response));
        const order = [_]i32{ 6, 5, 4, 3, 2, 1, 0 };
        for (order, 0..) |response_id, position| {
            const response: bep.Response = .{ .id = response_id, .data = "abc" };
            const published = try transfer.accept(&response);
            const last = position + 1 == order.len;
            try testing.expectEqual(last, published);
            if (!last) {
                try testing.expectError(error.FileNotFound, temporary.dir.statFile(
                    testing.io,
                    "payload.bin",
                    .{ .follow_symlinks = false },
                ));
            }
        }
    }
    try expectFileContents(temporary.dir, "payload.bin", "abcabcabcabcabcabcabcabcabcg");
    try expectEntryCount(temporary.dir, 1);
}

test "unknown and duplicate response IDs fail terminally without publishing" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    {
        var unknown: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &multi_block_file,
        );
        defer unknown.deinit();
        while (unknown.nextRequest()) |_| {}
        const ghost: bep.Response = .{ .id = 99, .data = "abc" };
        try testing.expectError(error.ResponseIdMismatch, unknown.accept(&ghost));
        const valid: bep.Response = .{ .id = 0, .data = "abc" };
        try testing.expectError(error.TransferFailed, unknown.accept(&valid));
    }
    try expectEntryCount(temporary.dir, 0);
    {
        var duplicate: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &multi_block_file,
        );
        defer duplicate.deinit();
        while (duplicate.nextRequest()) |_| {}
        const first: bep.Response = .{ .id = 0, .data = "abc" };
        try testing.expect(!try duplicate.accept(&first));
        try testing.expectError(error.ResponseIdMismatch, duplicate.accept(&first));
        const next: bep.Response = .{ .id = 1, .data = "def" };
        try testing.expectError(error.TransferFailed, duplicate.accept(&next));
        try testing.expectError(error.FileNotFound, temporary.dir.statFile(
            testing.io,
            "payload.bin",
            .{ .follow_symlinks = false },
        ));
    }
    try expectEntryCount(temporary.dir, 0);
}

test "corrupt response after partial writes never publishes" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    {
        var transfer: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &multi_block_file,
        );
        defer transfer.deinit();
        while (transfer.nextRequest()) |_| {}
        const tail: bep.Response = .{ .id = 2, .data = "g" };
        try testing.expect(!try transfer.accept(&tail));
        const corrupt: bep.Response = .{ .id = 0, .data = "abd" };
        try testing.expectError(error.BlockHashMismatch, transfer.accept(&corrupt));
        const valid: bep.Response = .{ .id = 1, .data = "def" };
        try testing.expectError(error.TransferFailed, transfer.accept(&valid));
        try testing.expectError(error.FileNotFound, temporary.dir.statFile(
            testing.io,
            "payload.bin",
            .{ .follow_symlinks = false },
        ));
    }
    try expectEntryCount(temporary.dir, 0);
}

test "init rejects empty files without creating output" {
    const info: FileInfo = .{ .name = "payload.bin" };
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    try expectInitError(temporary.dir, &info, error.UnsupportedEmptyFile);
    try expectEntryCount(temporary.dir, 0);
}

test "largest accepted response fits the 16 MiB wire body budget" {
    const gpa = testing.allocator;
    const data = try gpa.alloc(u8, @intCast(max_block_size));
    defer gpa.free(data);
    @memset(data, 0);

    const response: bep.Response = .{
        .id = @intCast(max_blocks - 1),
        .data = data,
    };
    const options: pb.EncodeOptions = .{ .write_defaults = false };
    const encoded_size = pb.encodedSize(bep.Response, response, options);
    try testing.expect(encoded_size <= max_response_size);
}

const ExistingKind = enum { file, symlink };

fn expectDestinationPreserved(kind: ExistingKind) !void {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    if (kind == .file) {
        try writeTestFile(temporary.dir, "payload.bin", "original");
    } else {
        try writeTestFile(temporary.dir, "target", "original");
        try temporary.dir.symLink(
            testing.io,
            "target",
            "payload.bin",
            .{ .is_directory = false },
        );
    }

    {
        var transfer: Transfer = try .init(
            testing.io,
            temporary.dir,
            "interop",
            &one_block_file,
        );
        defer transfer.deinit();
        _ = transfer.nextRequest() orelse return error.TestUnexpectedResult;
        const response: bep.Response = .{ .id = 0, .data = "abc" };
        try testing.expectError(error.PathAlreadyExists, transfer.accept(&response));
    }

    const stat = try temporary.dir.statFile(
        testing.io,
        "payload.bin",
        .{ .follow_symlinks = false },
    );
    if (kind == .file) {
        try testing.expectEqual(Io.File.Kind.file, stat.kind);
        try expectFileContents(temporary.dir, "payload.bin", "original");
        try expectEntryCount(temporary.dir, 1);
    } else {
        try testing.expectEqual(Io.File.Kind.sym_link, stat.kind);
        try expectFileContents(temporary.dir, "target", "original");
        try expectEntryCount(temporary.dir, 2);
    }
}

test "publication preserves an existing destination" {
    try expectDestinationPreserved(.file);
}

test "publication preserves an existing destination symlink" {
    try expectDestinationPreserved(.symlink);
}
