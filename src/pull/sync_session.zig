//! One bounded two-way BEP round with an authenticated stock peer.
//!
//! The remote index is complete before any local recovery or mutation starts.
//! Round-long metadata and per-message decoding use separate fixed buffers, so
//! neither a sparse sequence space nor a stream of keepalives can grow memory.

const std = @import("std");
const ArrayList = std.ArrayList;
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const StringHashMap = std.StringHashMap;
const testing = std.testing;

const bep = @import("bep");
const stdio = @import("stdx").stdio;
const testingx = @import("testingx");

const blocks = @import("blocks.zig");
const history_mod = @import("history.zig");
const max_files = @import("limits.zig").max_files;
const metadata = @import("metadata.zig");
const FileInfo = metadata.FileInfo;
const scan = @import("scan.zig");
const session = @import("session.zig");
const sync_engine = @import("sync_engine.zig");
const vectors = @import("vectors.zig");
const wire = @import("wire.zig");

pub const max_tree_bytes = 32 * 1024 * 1024;
const stock_batch_files = 1000;
const stock_batch_blocks = 5000;
const max_file_blocks = 64;
// Stock admits one trailing delete after a full batch to keep renames together.
// A block-full batch can likewise include the whole file that crosses the limit.
const max_batch_files = stock_batch_files + 1;
const max_batch_blocks = stock_batch_blocks + max_file_blocks - 1;

const Limits = struct {
    round_memory: u32,
    message_memory: u32,
    metadata_messages: u32,
    serve_messages: u32,
};

const default_limits: Limits = .{
    .round_memory = 128 * 1024 * 1024,
    .message_memory = 16 * 1024 * 1024,
    .metadata_messages = 4096,
    .serve_messages = 64 * 1024,
};

/// Run one reconciliation and announce it before serving requests to stock.
pub fn run(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    share: Io.Dir,
    state: Io.Dir,
) !void {
    return runWithLimits(
        gpa,
        io,
        reader,
        writer,
        local_id,
        peer_id,
        folder,
        share,
        state,
        default_limits,
    );
}

fn runWithLimits(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    share: Io.Dir,
    state: Io.Dir,
    limits: Limits,
) !void {
    const round_storage = try gpa.alloc(u8, limits.round_memory);
    defer gpa.free(round_storage);
    var round_fixed: FixedBufferAllocator = .init(round_storage);
    const arena = round_fixed.allocator();

    const message_storage = try gpa.alloc(u8, limits.message_memory);
    defer gpa.free(message_storage);
    const remote = try receiveRound(
        arena,
        io,
        reader,
        writer,
        local_id,
        peer_id,
        folder,
        message_storage,
        limits.metadata_messages,
    );

    var channel: blocks.Channel = .init(reader, writer, folder);
    const local = try reconcileRound(
        arena,
        io,
        share,
        state,
        local_id,
        peer_id,
        folder,
        remote.files,
        &channel,
    );
    try announce(writer, folder, local);
    stdio.out.print("ready requested={d} reused={d} served={d}\n", .{
        channel.stats.requested,
        channel.stats.reused,
        channel.stats.served,
    });
    stdio.out.flush();

    try serveRequests(
        io,
        reader,
        share,
        local_id,
        peer_id,
        folder,
        remote.max_sequence,
        &channel,
        local,
        message_storage,
        limits.serve_messages,
    );
}

fn reconcileRound(
    arena: Allocator,
    io: Io,
    share: Io.Dir,
    state: Io.Dir,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    remote: []const FileInfo,
    channel: *blocks.Channel,
) ![]FileInfo {
    var history: history_mod.History = try .open(
        arena,
        io,
        state,
        local_id,
        peer_id,
        folder,
        share,
    );
    defer history.deinit();
    return sync_engine.reconcile(
        arena,
        io,
        share,
        state,
        &history,
        channel,
        local_id,
        remote,
    );
}

const RemoteRound = struct {
    files: []FileInfo,
    max_sequence: i64,
};

fn receiveRound(
    arena: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    scratch: []u8,
    message_limit: u32,
) !RemoteRound {
    try session.exchangeHello(io, reader, writer, scratch);
    try session.sendClusterConfig(io, writer, local_id, peer_id, folder);
    const config = try session.receiveClusterConfig(reader, local_id, peer_id, folder, scratch);
    const max_sequence = try remoteMaxSequence(&config, peer_id, folder);
    const files = try receiveRemote(
        arena,
        reader,
        scratch,
        folder,
        max_sequence,
        message_limit,
    );
    return .{ .files = files, .max_sequence = max_sequence };
}

fn remoteMaxSequence(
    config: *const bep.ClusterConfig,
    peer_id: [32]u8,
    folder: []const u8,
) !i64 {
    const remote = try session.deviceIndex(config, folder, peer_id);
    return remote.max_sequence;
}

pub const IndexView = struct {
    folder: []const u8,
    files: []const FileInfo,
    previous_sequence: i64,
    last_sequence: i64,
};

const RemoteReceiver = struct {
    arena: Allocator,
    folder: []const u8,
    max_sequence: i64,
    files: ArrayList(FileInfo),
    // Unknown rows are excluded from files but still occupy this bounded namespace.
    names: StringHashMap(void),
    previous_sequence: i64 = 0,
    live_bytes: u64 = 0,
    phase: Phase = .initial,

    const Phase = enum { initial, updates };

    fn init(arena: Allocator, folder: []const u8, max_sequence: i64) !RemoteReceiver {
        var files: ArrayList(FileInfo) = .empty;
        try files.ensureTotalCapacity(arena, max_files);
        var names: StringHashMap(void) = .init(arena);
        try names.ensureTotalCapacity(max_files);
        return .{
            .arena = arena,
            .folder = folder,
            .max_sequence = max_sequence,
            .files = files,
            .names = names,
        };
    }

    fn accept(self: *RemoteReceiver, message: wire.Message, gpa: Allocator) !void {
        const view = try decodeIndex(message, gpa);
        if (!mem.eql(u8, view.folder, self.folder)) return error.UnexpectedFolder;
        switch (self.phase) {
            .initial => if (message.kind != .MESSAGE_TYPE_INDEX) {
                return error.ExpectedIndex;
            },
            .updates => if (message.kind != .MESSAGE_TYPE_INDEX_UPDATE) {
                return error.ExpectedIndexUpdate;
            },
        }
        try validateBatch(view, self.previous_sequence, self.max_sequence);
        try self.appendBatch(view);
    }

    fn appendBatch(self: *RemoteReceiver, view: IndexView) !void {
        var sequence = self.previous_sequence;
        for (view.files) |file| {
            if (file.sequence <= sequence) return error.NonIncreasingSequence;
            try validateRemoteFile(file);
            try self.recordName(file.name);
            if (!unknownRemote(file)) {
                if (!file.deleted and file.type == .FILE_INFO_TYPE_FILE) {
                    const size: u64 = @intCast(file.size);
                    self.live_bytes = math.add(u64, self.live_bytes, size) catch {
                        return error.TreeTooLarge;
                    };
                    if (self.live_bytes > max_tree_bytes) return error.TreeTooLarge;
                }
                self.files.appendAssumeCapacity(try cloneRemoteFile(self.arena, file));
            }
            sequence = file.sequence;
        }
        self.previous_sequence = view.last_sequence;
        self.phase = .updates;
    }

    fn recordName(self: *RemoteReceiver, name: []const u8) !void {
        if (self.names.contains(name)) return error.DuplicateName;
        if (self.names.count() == max_files) return error.TooManyFiles;
        const owned = try self.arena.dupe(u8, name);
        self.names.putAssumeCapacityNoClobber(owned, {});
    }
};

fn receiveRemote(
    arena: Allocator,
    reader: *Io.Reader,
    scratch: []u8,
    folder: []const u8,
    max_sequence: i64,
    message_limit: u32,
) ![]FileInfo {
    if (max_sequence < 0) return error.InvalidSequence;
    var receiver: RemoteReceiver = try .init(arena, folder, max_sequence);
    var remaining = message_limit;
    while (receiver.previous_sequence < max_sequence) {
        if (remaining == 0) return error.TooManyMessages;
        remaining -= 1;
        var fixed: FixedBufferAllocator = .init(scratch);
        const gpa = fixed.allocator();
        const message = try wire.receive(reader, gpa);
        switch (message.kind) {
            .MESSAGE_TYPE_INDEX, .MESSAGE_TYPE_INDEX_UPDATE => try receiver.accept(message, gpa),
            .MESSAGE_TYPE_PING => _ = try session.decodeBody(bep.Ping, gpa, message.body),
            .MESSAGE_TYPE_CLOSE => return error.RemoteClosed,
            else => return error.UnexpectedMessage,
        }
    }
    return receiver.files.items;
}

pub fn decodeIndex(message: wire.Message, gpa: Allocator) !IndexView {
    if (message.kind == .MESSAGE_TYPE_INDEX) {
        const index = try session.decodeBody(bep.Index, gpa, message.body);
        if (index.files.len > max_batch_files) return error.BatchTooLarge;
        return .{
            .folder = index.folder,
            .files = try metadata.fromBatch(gpa, index.files),
            .previous_sequence = 0,
            .last_sequence = index.last_sequence,
        };
    }
    assert(message.kind == .MESSAGE_TYPE_INDEX_UPDATE);
    const index = try session.decodeBody(bep.IndexUpdate, gpa, message.body);
    if (index.files.len > max_batch_files) return error.BatchTooLarge;
    return .{
        .folder = index.folder,
        .files = try metadata.fromBatch(gpa, index.files),
        .previous_sequence = index.prev_sequence,
        .last_sequence = index.last_sequence,
    };
}

pub fn validateBatch(view: IndexView, previous_sequence: i64, max_sequence: i64) !void {
    if (view.previous_sequence != previous_sequence) return error.SequenceMismatch;
    if (view.last_sequence <= previous_sequence) return error.NonIncreasingSequence;
    if (view.last_sequence > max_sequence) return error.SequenceBeyondAdvertised;
    if (view.files.len == 0) return error.EmptyIndexBatch;
    if (view.files.len > max_batch_files) return error.BatchTooLarge;
    var block_count: u32 = 0;
    for (view.files) |file| {
        if (file.blocks.len > max_batch_blocks) return error.BatchTooLarge;
        block_count = math.add(u32, block_count, @intCast(file.blocks.len)) catch {
            return error.BatchTooLarge;
        };
        if (block_count > max_batch_blocks) return error.BatchTooLarge;
    }
    if (view.files[view.files.len - 1].sequence != view.last_sequence) {
        return error.SequenceMismatch;
    }
}

pub fn validateRemoteFile(file: FileInfo) !void {
    try scan.validateName(file.name);
    const version = file.version orelse return error.MissingVersion;
    // Stock encodes an empty vector as a present message. Only a deletion may
    // use it to say that the peer's version is unknown.
    if (version.counters.len == 0 and !file.deleted) return error.EmptyVersion;
    try vectors.validate(version);
    // Invalid content is not authoritative. Empty-vector deletions still get
    // full validation so only canonical tombstones become unknown rows.
    if (!file.invalid) try scan.validate(canonicalRemoteFile(file));
}

pub fn unknownRemote(file: FileInfo) bool {
    if (file.invalid) return true;
    const version = file.version orelse return false;
    return file.deleted and version.counters.len == 0;
}

fn canonicalRemoteFile(file: FileInfo) FileInfo {
    var result = file;
    // Stock compares only the low permission bits on Unix.
    result.permissions &= 0o777;
    return result;
}

pub fn cloneRemoteFile(arena: Allocator, file: FileInfo) !FileInfo {
    var result = canonicalRemoteFile(file);
    result.name = try arena.dupe(u8, file.name);
    result.blocks = try cloneBlocks(arena, file.blocks);
    result.blocks_hash = try arena.dupe(u8, file.blocks_hash);
    result.previous_blocks_hash = try arena.dupe(u8, file.previous_blocks_hash);
    result.symlink_target = try arena.dupe(u8, file.symlink_target);
    result.encrypted = try arena.dupe(u8, file.encrypted);
    result.version = if (file.version) |version|
        try cloneVector(arena, version)
    else
        null;
    result.platform = null;
    result.local_flags = 0;
    result.version_hash = "";
    result.encryption_trailer_size = 0;
    result.unknown = .{};
    if (!file.invalid and
        !file.deleted and
        result.type == .FILE_INFO_TYPE_FILE and
        result.blocks_hash.len == 0)
    {
        const expected = scan.blocksHash(result.blocks);
        result.blocks_hash = try arena.dupe(u8, &expected);
    }
    return result;
}

fn cloneBlocks(arena: Allocator, source: []const bep.messages.BlockInfo) ![]bep.messages.BlockInfo {
    const result = try arena.alloc(bep.messages.BlockInfo, source.len);
    for (source, result) |block, *copy| {
        copy.* = block;
        copy.hash = try arena.dupe(u8, block.hash);
        copy.unknown = .{};
    }
    return result;
}

fn cloneVector(arena: Allocator, version: bep.messages.Vector) !bep.messages.Vector {
    const counters = try arena.dupe(bep.messages.Counter, version.counters);
    for (counters) |*counter| counter.unknown = .{};
    return .{ .counters = counters };
}

fn announce(writer: *Io.Writer, folder: []const u8, files: []const FileInfo) !void {
    _ = try sendBatches(writer, folder, files, true, 0);
}

/// Send ordered rows in stock-sized batches, starting with either a full
/// Index or a delta from `previous_sequence`. Empty deltas send nothing.
pub fn sendBatches(
    writer: *Io.Writer,
    folder: []const u8,
    files: []const FileInfo,
    full: bool,
    previous_sequence: i64,
) !usize {
    if (previous_sequence < 0) return error.InvalidSequence;
    if (full and previous_sequence != 0) return error.SequenceMismatch;
    var highest_sequence: i64 = 0;
    for (files) |file| {
        if (file.sequence <= highest_sequence) return error.InvalidSequence;
        highest_sequence = file.sequence;
    }
    if (!full and files.len > 0 and files[0].sequence <= previous_sequence) {
        return error.SequenceMismatch;
    }
    if (files.len == 0) {
        if (full) try wire.send(writer, .MESSAGE_TYPE_INDEX, bep.Index{ .folder = folder });
        return 0;
    }

    var start: usize = 0;
    var sent_sequence = previous_sequence;
    var wire_files: [max_batch_files]bep.messages.FileInfo = undefined;
    while (start < files.len) {
        const end = announceBatchEnd(files, start);
        const batch = files[start..end];
        const wire_batch = metadata.toBatch(wire_files[0..batch.len], batch);
        const last_sequence = batch[batch.len - 1].sequence;
        if (full and start == 0) {
            try wire.send(writer, .MESSAGE_TYPE_INDEX, bep.Index{
                .folder = folder,
                .files = wire_batch,
                .last_sequence = last_sequence,
            });
        } else {
            try wire.send(writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
                .folder = folder,
                .files = wire_batch,
                .prev_sequence = sent_sequence,
                .last_sequence = last_sequence,
            });
        }
        sent_sequence = last_sequence;
        start = end;
    }
    return files.len;
}

fn announceBatchEnd(files: []const FileInfo, start: usize) usize {
    var end = start;
    var file_count: u32 = 0;
    var block_count: u32 = 0;
    var previous_was_delete = false;
    while (end < files.len) {
        const file = files[end];
        if (file_count >= stock_batch_files or block_count >= stock_batch_blocks) {
            // Stock keeps an add followed by its delete in one full batch.
            if (!file.deleted or previous_was_delete) break;
        }
        file_count += 1;
        block_count += @intCast(file.blocks.len);
        previous_was_delete = file.deleted;
        end += 1;
    }
    assert(end > start);
    assert(end - start <= max_batch_files);
    return end;
}

fn serveRequests(
    io: Io,
    reader: *Io.Reader,
    share: Io.Dir,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    initial_sequence: i64,
    channel: *blocks.Channel,
    files: []const FileInfo,
    scratch: []u8,
    message_limit: u32,
) !void {
    var remote_sequence = initial_sequence;
    var remaining = message_limit;
    while (remaining > 0) {
        remaining -= 1;
        var fixed: FixedBufferAllocator = .init(scratch);
        const gpa = fixed.allocator();
        const message = wire.receive(reader, gpa) catch |err| {
            if (err == error.EndOfStream) return;
            return err;
        };
        switch (message.kind) {
            .MESSAGE_TYPE_REQUEST => {
                const request = try session.decodeBody(bep.Request, gpa, message.body);
                if (!mem.eql(u8, request.folder, folder)) return error.UnexpectedFolder;
                try channel.serve(gpa, io, share, files, request);
            },
            .MESSAGE_TYPE_INDEX, .MESSAGE_TYPE_INDEX_UPDATE => {
                remote_sequence = try ignoreIndex(message, gpa, folder, remote_sequence);
            },
            .MESSAGE_TYPE_CLUSTER_CONFIG => {
                const config = try session.decodeBody(bep.ClusterConfig, gpa, message.body);
                try session.authorizeFolder(&config, local_id, peer_id, folder);
            },
            .MESSAGE_TYPE_PING => _ = try session.decodeBody(bep.Ping, gpa, message.body),
            .MESSAGE_TYPE_CLOSE => return,
            .MESSAGE_TYPE_RESPONSE, .MESSAGE_TYPE_DOWNLOAD_PROGRESS => {},
        }
    }
    return error.TooManyMessages;
}

fn ignoreIndex(
    message: wire.Message,
    gpa: Allocator,
    folder: []const u8,
    remote_sequence: i64,
) !i64 {
    const view = try decodeIndex(message, gpa);
    if (!mem.eql(u8, view.folder, folder)) return error.UnexpectedFolder;
    const previous = if (message.kind == .MESSAGE_TYPE_INDEX) 0 else remote_sequence;
    try validateBatch(view, previous, math.maxInt(i64));
    var sequence = previous;
    for (view.files) |file| {
        if (file.sequence <= sequence) return error.NonIncreasingSequence;
        try validateRemoteFile(file);
        sequence = file.sequence;
    }
    return view.last_sequence;
}

const test_abc_hash = testingx.hex(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
);
const test_blocks_hash = testingx.hex(
    "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
);
const test_block_map = [_]bep.messages.BlockInfo{.{
    .offset = 0,
    .size = 3,
    .hash = test_abc_hash,
}};
const test_counters = [_]bep.messages.Counter{.{ .id = 7, .value = 1 }};
const test_version: bep.messages.Vector = .{ .counters = &test_counters };
const test_local_id: [32]u8 = @splat(1);
const test_peer_id: [32]u8 = @splat(2);

fn testFile(name: []const u8, sequence: i64) FileInfo {
    return .{
        .name = name,
        .size = 3,
        .modified_s = 10,
        .version = test_version,
        .sequence = sequence,
        .block_size = 128 * 1024,
        .blocks = &test_block_map,
        .blocks_hash = test_blocks_hash,
    };
}

fn testTombstone(name: []const u8, sequence: i64) FileInfo {
    return .{
        .name = name,
        .deleted = true,
        .modified_s = 10,
        .version = test_version,
        .sequence = sequence,
    };
}

fn testDirectory(name: []const u8, sequence: i64) FileInfo {
    return .{
        .name = name,
        .type = .FILE_INFO_TYPE_DIRECTORY,
        .permissions = 0o755,
        .modified_s = 10,
        .version = test_version,
        .sequence = sequence,
    };
}

fn testSymlink(name: []const u8, sequence: i64, target: []const u8) FileInfo {
    return .{
        .name = name,
        .type = .FILE_INFO_TYPE_SYMLINK,
        .no_permissions = true,
        .version = test_version,
        .sequence = sequence,
        .symlink_target = target,
    };
}

fn expectRemoteError(
    bytes: []const u8,
    max_sequence: i64,
    message_limit: u32,
    expected: anyerror,
) !void {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const scratch = try testing.allocator.alloc(u8, default_limits.message_memory);
    defer testing.allocator.free(scratch);
    var reader: Io.Reader = .fixed(bytes);
    try testing.expectError(expected, receiveRemote(
        arena.allocator(),
        &reader,
        scratch,
        "interop",
        max_sequence,
        message_limit,
    ));
}

test "ClusterConfig max sequence comes from the authenticated peer device" {
    const devices = [_]bep.messages.Device{
        .{ .id = &test_local_id, .max_sequence = 99, .index_id = 10 },
        .{ .id = &test_peer_id, .max_sequence = 7, .index_id = 20 },
    };
    const folders = [_]bep.messages.Folder{.{ .id = "interop", .devices = &devices }};
    const config: bep.ClusterConfig = .{ .folders = &folders };
    try testing.expectEqual(@as(i64, 7), try remoteMaxSequence(
        &config,
        test_peer_id,
        "interop",
    ));
    try testing.expectError(
        error.UnauthorizedFolder,
        remoteMaxSequence(&config, test_peer_id, "other"),
    );
}

test "zero remote max sequence needs no index message" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var reader: Io.Reader = .fixed("");
    const files = try receiveRemote(
        arena.allocator(),
        &reader,
        &.{},
        "interop",
        0,
        0,
    );
    try testing.expectEqual(@as(usize, 0), files.len);
}

test "remote index spans batches, permits holes, and normalizes blocks hash" {
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    var first = testFile("a", 1);
    first.blocks_hash = "";
    first.permissions = 0o104755;
    try wire.send(&peer.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{first.toWire()},
        .last_sequence = 1,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{testTombstone("b", 3).toWire()},
        .prev_sequence = 1,
        .last_sequence = 3,
    });

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const scratch = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(scratch);
    var reader: Io.Reader = .fixed(peer.written());
    const files = try receiveRemote(
        arena.allocator(),
        &reader,
        scratch,
        "interop",
        3,
        4,
    );
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqual(@as(i64, 1), files[0].sequence);
    try testing.expectEqual(@as(i64, 3), files[1].sequence);
    try testing.expectEqualSlices(u8, test_blocks_hash, files[0].blocks_hash);
    try testing.expectEqual(@as(u32, 0o755), files[0].permissions);
    try testing.expect(files[1].deleted);
}

test "remote index preserves stock directory and symlink metadata" {
    var directory = testDirectory("dir", 1);
    directory.permissions = 0o104755;
    const link = testSymlink("link", 2, "dir/file");
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{ directory.toWire(), link.toWire() },
        .last_sequence = 2,
    });

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const scratch = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(scratch);
    var reader: Io.Reader = .fixed(peer.written());
    const files = try receiveRemote(
        arena.allocator(),
        &reader,
        scratch,
        "interop",
        2,
        1,
    );
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqual(@as(u32, 0o755), files[0].permissions);
    try testing.expectEqual(@as(i64, 0), files[0].size);
    try testing.expectEqual(@as(usize, 0), files[0].blocks_hash.len);
    try testing.expectEqualStrings("dir/file", files[1].symlink_target);
    try testing.expect(files[1].no_permissions);
    try testing.expectEqual(@as(usize, 0), files[1].blocks_hash.len);
}

test "remote index filters invalid rows without trusting their metadata" {
    var ignored = testFile("x.o", 2);
    ignored.invalid = true;
    ignored.size = -1;
    ignored.permissions = math.maxInt(u32);
    ignored.encrypted = "opaque";
    var invalid_delete = testTombstone("deleted.o", 3);
    invalid_delete.invalid = true;
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{testFile("a", 1).toWire()},
        .last_sequence = 1,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{ ignored.toWire(), invalid_delete.toWire() },
        .prev_sequence = 1,
        .last_sequence = 3,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{testTombstone("b", 4).toWire()},
        .prev_sequence = 3,
        .last_sequence = 4,
    });

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const scratch = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(scratch);
    var reader: Io.Reader = .fixed(peer.written());
    const files = try receiveRemote(
        arena.allocator(),
        &reader,
        scratch,
        "interop",
        4,
        3,
    );
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqualStrings("a", files[0].name);
    try testing.expectEqual(@as(i64, 1), files[0].sequence);
    try testing.expectEqualStrings("b", files[1].name);
    try testing.expectEqual(@as(i64, 4), files[1].sequence);
    try testing.expect(files[1].deleted);
}

test "remote index treats empty-vector tombstones as unknown" {
    var unknown = testTombstone("unignored", 2);
    unknown.version = .{};
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{testFile("a", 1).toWire()},
        .last_sequence = 1,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{unknown.toWire()},
        .prev_sequence = 1,
        .last_sequence = 2,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{testTombstone("b", 3).toWire()},
        .prev_sequence = 2,
        .last_sequence = 3,
    });

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const scratch = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(scratch);
    var reader: Io.Reader = .fixed(peer.written());
    const files = try receiveRemote(
        arena.allocator(),
        &reader,
        scratch,
        "interop",
        3,
        3,
    );
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqualStrings("a", files[0].name);
    try testing.expectEqualStrings("b", files[1].name);
    try testing.expect(files[1].deleted);
    try testing.expect(files[1].version.?.counters.len != 0);
}

test "remote index rejects wrong folder and update ordering" {
    var wrong_folder: Io.Writer.Allocating = .init(testing.allocator);
    defer wrong_folder.deinit();
    try wire.send(&wrong_folder.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "other",
        .files = &.{testFile("a", 1).toWire()},
        .last_sequence = 1,
    });
    try expectRemoteError(wrong_folder.written(), 1, 1, error.UnexpectedFolder);

    var update_first: Io.Writer.Allocating = .init(testing.allocator);
    defer update_first.deinit();
    try wire.send(&update_first.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{testFile("a", 1).toWire()},
        .last_sequence = 1,
    });
    try expectRemoteError(update_first.written(), 1, 1, error.ExpectedIndex);

    var bad_previous: Io.Writer.Allocating = .init(testing.allocator);
    defer bad_previous.deinit();
    try wire.send(&bad_previous.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{testFile("a", 1).toWire()},
        .last_sequence = 1,
    });
    try wire.send(&bad_previous.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{testFile("b", 2).toWire()},
        .prev_sequence = 0,
        .last_sequence = 2,
    });
    try expectRemoteError(bad_previous.written(), 2, 2, error.SequenceMismatch);
}

test "remote index rejects sequence overflow, duplicates, and invalid metadata" {
    var beyond: Io.Writer.Allocating = .init(testing.allocator);
    defer beyond.deinit();
    try wire.send(&beyond.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{testFile("a", 2).toWire()},
        .last_sequence = 2,
    });
    try expectRemoteError(beyond.written(), 1, 1, error.SequenceBeyondAdvertised);

    var duplicate: Io.Writer.Allocating = .init(testing.allocator);
    defer duplicate.deinit();
    try wire.send(&duplicate.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{ testFile("a", 1).toWire(), testFile("a", 2).toWire() },
        .last_sequence = 2,
    });
    try expectRemoteError(duplicate.written(), 2, 1, error.DuplicateName);

    var invalid_file = testFile("a", 1);
    invalid_file.invalid = true;
    var invalid_tombstone = testTombstone("a", 2);
    invalid_tombstone.invalid = true;
    var invalid_duplicate: Io.Writer.Allocating = .init(testing.allocator);
    defer invalid_duplicate.deinit();
    try wire.send(&invalid_duplicate.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{ invalid_file.toWire(), invalid_tombstone.toWire() },
        .last_sequence = 2,
    });
    try expectRemoteError(invalid_duplicate.written(), 2, 1, error.DuplicateName);

    var unknown_duplicate = testTombstone("a", 2);
    unknown_duplicate.version = .{};
    var unknown_name: Io.Writer.Allocating = .init(testing.allocator);
    defer unknown_name.deinit();
    try wire.send(&unknown_name.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{ testTombstone("a", 1).toWire(), unknown_duplicate.toWire() },
        .last_sequence = 2,
    });
    try expectRemoteError(unknown_name.written(), 2, 1, error.DuplicateName);

    var bad_hash = testFile("a", 1);
    const zero_hash: [32]u8 = @splat(0);
    bad_hash.blocks_hash = &zero_hash;
    var hash_peer: Io.Writer.Allocating = .init(testing.allocator);
    defer hash_peer.deinit();
    try wire.send(&hash_peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{bad_hash.toWire()},
        .last_sequence = 1,
    });
    try expectRemoteError(hash_peer.written(), 1, 1, error.InvalidBlockMap);
}

test "remote records require a nonempty sandbox version" {
    var file = testFile("a", 1);
    file.version = null;
    try testing.expectError(error.MissingVersion, validateRemoteFile(file));
    file.version = .{};
    try testing.expectError(error.EmptyVersion, validateRemoteFile(file));
}

test "invalid remote rows require a valid name and version only" {
    var file = testFile("x.o", 1);
    file.invalid = true;
    file.size = -1;
    file.encrypted = "opaque";
    try validateRemoteFile(file);

    file.name = "../escape";
    try testing.expectError(error.InvalidName, validateRemoteFile(file));
    file.name = "x.o";
    file.version = null;
    try testing.expectError(error.MissingVersion, validateRemoteFile(file));
    file.version = .{};
    try testing.expectError(error.EmptyVersion, validateRemoteFile(file));
    file.version = .{ .counters = &.{
        .{ .id = 2, .value = 1 },
        .{ .id = 1, .value = 1 },
    } };
    try testing.expectError(error.InvalidVector, validateRemoteFile(file));
}

test "empty-vector deletions require canonical tombstone fields" {
    var file = testTombstone("gone", 1);
    file.version = .{};
    try validateRemoteFile(file);

    file.version = null;
    try testing.expectError(error.MissingVersion, validateRemoteFile(file));
    file.version = .{};
    file.size = 1;
    try testing.expectError(error.InvalidBlockMap, validateRemoteFile(file));
    file.size = 0;
    file.blocks = &test_block_map;
    try testing.expectError(error.InvalidBlockMap, validateRemoteFile(file));
    file.blocks = &.{};
    file.blocks_hash = test_blocks_hash;
    try testing.expectError(error.InvalidBlockMap, validateRemoteFile(file));
    file.blocks_hash = "";
    file.encrypted = "opaque";
    try testing.expectError(error.UnsupportedFile, validateRemoteFile(file));
    file.encrypted = "";
    file.name = "../escape";
    try testing.expectError(error.InvalidName, validateRemoteFile(file));

    var live = testFile("live", 2);
    live.version = .{};
    try testing.expectError(error.EmptyVersion, validateRemoteFile(live));
}

test "remote index enforces batch and message bounds" {
    var files: [max_batch_files + 1]FileInfo = undefined;
    for (&files, 0..) |*file, index| {
        file.* = testTombstone("same", @intCast(index + 1));
    }
    const view: IndexView = .{
        .folder = "interop",
        .files = &files,
        .previous_sequence = 0,
        .last_sequence = @intCast(files.len),
    };
    try testing.expectError(
        error.BatchTooLarge,
        validateBatch(view, 0, @intCast(files.len)),
    );

    const wire_files = try testing.allocator.alloc(bep.messages.FileInfo, files.len);
    defer testing.allocator.free(wire_files);
    _ = metadata.toBatch(wire_files, &files);
    var too_large: Io.Writer.Allocating = .init(testing.allocator);
    defer too_large.deinit();
    try wire.send(&too_large.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = wire_files,
        .last_sequence = @intCast(files.len),
    });
    try expectRemoteError(too_large.written(), @intCast(files.len), 1, error.BatchTooLarge);

    // Oversized input is rejected before folder validation and projection.
    var wrong_folder: Io.Writer.Allocating = .init(testing.allocator);
    defer wrong_folder.deinit();
    try wire.send(&wrong_folder.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "other",
        .files = wire_files,
        .last_sequence = @intCast(files.len),
    });
    try expectRemoteError(wrong_folder.written(), @intCast(files.len), 1, error.BatchTooLarge);

    var pings: Io.Writer.Allocating = .init(testing.allocator);
    defer pings.deinit();
    try wire.send(&pings.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try expectRemoteError(pings.written(), 1, 1, error.TooManyMessages);
}

test "filtered remote rows still consume the path budget" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const files = try gpa.alloc(FileInfo, max_files + 1);
    for (files, 0..) |*file, index| {
        const name = try gpa.print("ignored-{d}", .{index});
        file.* = testTombstone(name, @intCast(index + 1));
        if (index % 2 == 0) {
            file.deleted = false;
            file.invalid = true;
        } else {
            file.version = .{};
        }
    }
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try announce(&peer.writer, "interop", files);
    try expectRemoteError(peer.written(), max_files + 1, 5, error.TooManyFiles);
}

test "remote receive uses bounded round and per-message storage" {
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{testFile("a", 1).toWire()},
        .last_sequence = 1,
    });

    var round_storage: [16]u8 = undefined;
    var round_fixed: FixedBufferAllocator = .init(&round_storage);
    var message_storage: [64 * 1024]u8 = undefined;
    var reader: Io.Reader = .fixed(peer.written());
    try testing.expectError(error.OutOfMemory, receiveRemote(
        round_fixed.allocator(),
        &reader,
        &message_storage,
        "interop",
        1,
        1,
    ));

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var tiny_message: [2]u8 = undefined;
    reader = .fixed(peer.written());
    try testing.expectError(error.OutOfMemory, receiveRemote(
        arena.allocator(),
        &reader,
        &tiny_message,
        "interop",
        1,
        1,
    ));
}

test "announce emits one strictly ordered final Index" {
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    const files = [_]FileInfo{ testTombstone("a", 2), testTombstone("b", 5) };
    try announce(&sent.writer, "interop", &files);

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var reader: Io.Reader = .fixed(sent.written());
    const message = try wire.receive(&reader, arena.allocator());
    try testing.expectEqual(.MESSAGE_TYPE_INDEX, message.kind);
    const index = try session.decodeBody(bep.Index, arena.allocator(), message.body);
    try testing.expectEqualStrings("interop", index.folder);
    try testing.expectEqual(@as(usize, 2), index.files.len);
    try testing.expectEqual(@as(i64, 5), index.last_sequence);
}

test "maximum tree round trips through stock batches with sequence holes" {
    var paths_arena: ArenaAllocator = .init(testing.allocator);
    defer paths_arena.deinit();
    const files = try paths_arena.allocator().alloc(FileInfo, max_files);
    for (files, 0..) |*file, index| {
        const name = try paths_arena.allocator().print("path-{d}", .{index});
        file.* = testTombstone(name, @intCast(index * 2 + 1));
    }
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try announce(&sent.writer, "interop", files);

    var decode_arena: ArenaAllocator = .init(testing.allocator);
    defer decode_arena.deinit();
    var reader: Io.Reader = .fixed(sent.written());
    var previous_sequence: i64 = 0;
    var start: usize = 0;
    while (start < files.len) {
        const message = try wire.receive(&reader, decode_arena.allocator());
        var batch_files: []const bep.messages.FileInfo = undefined;
        var last_sequence: i64 = undefined;
        if (start == 0) {
            try testing.expectEqual(.MESSAGE_TYPE_INDEX, message.kind);
            const index = try session.decodeBody(bep.Index, decode_arena.allocator(), message.body);
            batch_files = index.files;
            last_sequence = index.last_sequence;
        } else {
            try testing.expectEqual(.MESSAGE_TYPE_INDEX_UPDATE, message.kind);
            const update = try session.decodeBody(
                bep.IndexUpdate,
                decode_arena.allocator(),
                message.body,
            );
            try testing.expectEqual(previous_sequence, update.prev_sequence);
            batch_files = update.files;
            last_sequence = update.last_sequence;
        }
        const end = @min(start + stock_batch_files, files.len);
        try testing.expectEqual(end - start, batch_files.len);
        try testing.expectEqual(files[end - 1].sequence, last_sequence);
        previous_sequence = last_sequence;
        start = end;
    }
    try testing.expectError(error.EndOfStream, wire.receive(&reader, decode_arena.allocator()));

    var round_arena: ArenaAllocator = .init(testing.allocator);
    defer round_arena.deinit();
    const scratch = try testing.allocator.alloc(u8, default_limits.message_memory);
    defer testing.allocator.free(scratch);
    reader = .fixed(sent.written());
    const received = try receiveRemote(
        round_arena.allocator(),
        &reader,
        scratch,
        "interop",
        files[files.len - 1].sequence,
        5,
    );
    try testing.expectEqual(files.len, received.len);
    try testing.expectEqual(files[files.len - 1].sequence, received[received.len - 1].sequence);
    try testing.expectEqualStrings(files[files.len - 1].name, received[received.len - 1].name);
}

test "announce batch boundaries match stock block and rename rules" {
    var block_map: [max_file_blocks]bep.messages.BlockInfo = undefined;
    var block_files: [stock_batch_blocks / max_file_blocks + 2]FileInfo = undefined;
    for (&block_files, 0..) |*file, index| {
        file.* = testFile("block", @intCast(index + 1));
        file.blocks = &block_map;
    }
    try testing.expectEqual(@as(usize, 79), announceBatchEnd(&block_files, 0));
    try testing.expectEqual(@as(usize, 80), announceBatchEnd(&block_files, 79));

    var renames: [stock_batch_files + 2]FileInfo = undefined;
    for (&renames, 0..) |*file, index| {
        file.* = if (index < stock_batch_files)
            testFile("live", @intCast(index + 1))
        else
            testTombstone("gone", @intCast(index + 1));
    }
    try testing.expectEqual(@as(usize, 1001), announceBatchEnd(&renames, 0));
    try testing.expectEqual(@as(usize, 1002), announceBatchEnd(&renames, 1001));
}

test "remote index rejects malformed sequence boundaries across batches" {
    var bad_last: Io.Writer.Allocating = .init(testing.allocator);
    defer bad_last.deinit();
    try wire.send(&bad_last.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{testFile("a", 1).toWire()},
        .last_sequence = 1,
    });
    try wire.send(&bad_last.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{testFile("b", 2).toWire()},
        .prev_sequence = 1,
        .last_sequence = 3,
    });
    try expectRemoteError(bad_last.written(), 3, 2, error.SequenceMismatch);

    var regression: Io.Writer.Allocating = .init(testing.allocator);
    defer regression.deinit();
    try wire.send(&regression.writer, .MESSAGE_TYPE_INDEX, bep.Index{
        .folder = "interop",
        .files = &.{testFile("a", 2).toWire()},
        .last_sequence = 2,
    });
    try wire.send(&regression.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{ testFile("b", 1).toWire(), testFile("c", 3).toWire() },
        .prev_sequence = 2,
        .last_sequence = 3,
    });
    try expectRemoteError(regression.written(), 3, 2, error.NonIncreasingSequence);
}

test "serve ignores sane updates, answers requests, and stops at close" {
    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    try share.dir.writeFile(testing.io, .{
        .sub_path = "a",
        .data = "abc",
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
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_PING, bep.Ping{});
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{testTombstone("b", 2).toWire()},
        .prev_sequence = 1,
        .last_sequence = 2,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_REQUEST, bep.Request{
        .id = 42,
        .folder = "interop",
        .name = "a",
        .size = 3,
        .hash = test_abc_hash,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_CLOSE, bep.Close{ .reason = "done" });

    var reader: Io.Reader = .fixed(peer.written());
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");
    const local = [_]FileInfo{testFile("a", 1)};
    var scratch: [64 * 1024]u8 = undefined;
    try serveRequests(
        testing.io,
        &reader,
        share.dir,
        test_local_id,
        test_peer_id,
        "interop",
        1,
        &channel,
        &local,
        &scratch,
        4,
    );
    try testing.expectEqual(@as(u64, 3), channel.stats.served);

    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var response_reader: Io.Reader = .fixed(sent.written());
    const message = try wire.receive(&response_reader, arena.allocator());
    const response = try session.decodeBody(bep.Response, arena.allocator(), message.body);
    try testing.expectEqual(@as(i32, 42), response.id);
    try testing.expectEqualStrings("abc", response.data);
}

test "serve accepts filtered index updates without applying them" {
    var ignored = testFile("x.o", 2);
    ignored.invalid = true;
    ignored.size = -1;
    var unknown = testTombstone("unignored", 3);
    unknown.version = .{};
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try wire.send(&peer.writer, .MESSAGE_TYPE_INDEX_UPDATE, bep.IndexUpdate{
        .folder = "interop",
        .files = &.{ ignored.toWire(), unknown.toWire() },
        .prev_sequence = 1,
        .last_sequence = 3,
    });
    try wire.send(&peer.writer, .MESSAGE_TYPE_CLOSE, bep.Close{ .reason = "done" });

    var share = testing.tmpDir(.{ .access_sub_paths = true });
    defer share.cleanup();
    var reader: Io.Reader = .fixed(peer.written());
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var channel: blocks.Channel = .init(&reader, &sent.writer, "interop");
    const local = [_]FileInfo{testFile("a", 1)};
    var scratch: [64 * 1024]u8 = undefined;
    try serveRequests(
        testing.io,
        &reader,
        share.dir,
        test_local_id,
        test_peer_id,
        "interop",
        1,
        &channel,
        &local,
        &scratch,
        2,
    );
    try testing.expectEqual(@as(u64, 0), channel.stats.served);
    try testing.expectEqual(@as(usize, 0), sent.written().len);
}
