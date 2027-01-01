//! Cursor-resumable BEP metadata exchange for a persistent watch connection.
//!
//! Every valid remote batch is committed to slot 1 before the in-memory cursor
//! advances. Invalid rows are stripped of content and retained for sequencing;
//! unknown rows are filtered only when a reconciliation loads the mirror.

const std = @import("std");
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const bep = @import("bep");

const History = @import("history.zig").History;
const metadata = @import("metadata.zig");
const FileInfo = metadata.FileInfo;
const mirror = @import("mirror.zig");
const session = @import("session.zig");
const sync_session = @import("sync_session.zig");
const wire = @import("wire.zig");

const remote_slot: u8 = 1;

pub const Link = struct {
    peer_index_id: u64,
    peer_max: i64,
    received_through: i64,
    sent_through: i64,
    full_send: bool,
    // True until the first nonempty replacement arrives. An empty full index
    // leaves stock at sequence zero, so its first later rows are another Index.
    full_receive: bool,
    // Tracks duplicate names only while assembling the initial full snapshot.
    full_snapshot: bool,
};

/// Exchange Hello and authorized ClusterConfig, advertising both durable
/// cursors. An empty full remote view is committed here because stock sends no
/// message for an empty index.
pub fn handshake(
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    scratch: []u8,
    h: *History,
    local_id: [32]u8,
    peer_id: [32]u8,
    folder: []const u8,
    generation: u64,
) !Link {
    if (generation == 0) return error.InvalidIndexId;
    const local_max = try mirror.localSequence(h);
    const remembered = try rememberedRemote(h);
    try session.exchangeHello(io, reader, writer, scratch);
    try session.sendClusterConfigWithIndexes(
        writer,
        local_id,
        peer_id,
        folder,
        .{ .index_id = generation, .max_sequence = local_max },
        remembered,
    );
    const config = try session.receiveClusterConfig(
        reader,
        local_id,
        peer_id,
        folder,
        scratch,
    );
    const remote = try session.deviceIndex(&config, folder, peer_id);
    if (remote.index_id == 0) return error.InvalidIndexId;
    const local = try session.deviceIndex(&config, folder, local_id);

    const resume_receive = canResumeReceive(remote, remembered);
    const resume_send = canResumeSend(local, generation, local_max);
    const link: Link = .{
        .peer_index_id = remote.index_id,
        .peer_max = remote.max_sequence,
        .received_through = if (resume_receive) remembered.max_sequence else 0,
        .sent_through = if (resume_send) local.max_sequence else 0,
        .full_send = !resume_send,
        .full_receive = !resume_receive,
        .full_snapshot = !resume_receive,
    };
    if (link.full_receive and remote.max_sequence == 0) {
        try replaceEmpty(h, remote.index_id);
    }
    return link;
}

/// Validate and persist one remote batch, returning its wire row count.
pub fn accept(
    link: *Link,
    h: *History,
    folder: []const u8,
    message: wire.Message,
    gpa: Allocator,
) !usize {
    if (message.kind != .MESSAGE_TYPE_INDEX and
        message.kind != .MESSAGE_TYPE_INDEX_UPDATE)
    {
        return error.UnexpectedMessage;
    }
    const view = try sync_session.decodeIndex(message, gpa);
    if (!mem.eql(u8, view.folder, folder)) return error.UnexpectedFolder;
    const replacement = link.full_receive;
    if (replacement and message.kind != .MESSAGE_TYPE_INDEX) {
        return error.ExpectedIndex;
    }
    if (!replacement and message.kind != .MESSAGE_TYPE_INDEX_UPDATE) {
        return error.ExpectedIndexUpdate;
    }

    const empty = message.kind == .MESSAGE_TYPE_INDEX and
        view.files.len == 0 and view.last_sequence == 0 and link.peer_max == 0;
    if (!empty) {
        try sync_session.validateBatch(view, link.received_through, math.maxInt(i64));
    }
    var sequence = view.previous_sequence;
    for (view.files) |file| {
        if (file.sequence <= sequence) return error.NonIncreasingSequence;
        try sync_session.validateRemoteFile(file);
        sequence = file.sequence;
    }
    try validateFullSnapshot(link, h, view.files, replacement);
    const durable = try cloneDurableBatch(h.arena, view.files);

    if (replacement) {
        if (empty) {
            try replaceEmpty(h, link.peer_index_id);
        } else {
            try mirror.replace(h, link.peer_index_id, view.last_sequence, durable);
            link.full_receive = false;
        }
    } else {
        try mirror.update(
            h,
            link.peer_index_id,
            view.previous_sequence,
            view.last_sequence,
            durable,
        );
    }
    link.received_through = view.last_sequence;
    if (!link.full_receive and link.received_through >= link.peer_max) {
        link.full_snapshot = false;
    }
    return view.files.len;
}

/// Load the complete durable remote view and exclude non-authoritative rows.
pub fn effective(h: *History) ![]FileInfo {
    // The scan slot allocates fresh storage, so compact the accepted rows in
    // place instead of copying a second pass-wide FileInfo array.
    const files = try mirror.load(h);
    var count: usize = 0;
    var live_bytes: u64 = 0;
    for (files) |file| {
        if (sync_session.unknownRemote(file)) continue;
        try sync_session.validateRemoteFile(file);
        if (!file.deleted and file.type == .FILE_INFO_TYPE_FILE) {
            const size: u64 = @intCast(file.size);
            live_bytes = math.add(u64, live_bytes, size) catch {
                return error.TreeTooLarge;
            };
            if (live_bytes > sync_session.max_tree_bytes) return error.TreeTooLarge;
        }
        files[count] = file;
        count += 1;
    }
    return files[0..count];
}

/// Send only previously unannounced rows and advance after a complete write.
pub fn announce(
    link: *Link,
    writer: *Io.Writer,
    folder: []const u8,
    files: []const FileInfo,
) !usize {
    var start: usize = 0;
    if (!link.full_send) {
        while (start < files.len and files[start].sequence <= link.sent_through) {
            start += 1;
        }
    }
    const pending = files[start..];
    const count = try sync_session.sendBatches(
        writer,
        folder,
        pending,
        link.full_send,
        link.sent_through,
    );
    if (pending.len > 0) link.sent_through = pending[pending.len - 1].sequence;
    link.full_send = false;
    return count;
}

fn rememberedRemote(h: *History) !session.DeviceIndex {
    const current = mirror.cursor(h) orelse return .empty;
    const sequence = math.cast(i64, current.sequence) orelse {
        return error.InvalidSequence;
    };
    return .{ .index_id = current.index_id, .max_sequence = sequence };
}

fn canResumeReceive(remote: session.DeviceIndex, remembered: session.DeviceIndex) bool {
    if (remote.index_id == 0) return false;
    if (remembered.index_id != remote.index_id) return false;
    if (remembered.max_sequence <= 0) return false;
    return remembered.max_sequence <= remote.max_sequence;
}

fn canResumeSend(local: session.DeviceIndex, generation: u64, local_max: i64) bool {
    if (local.index_id != generation) return false;
    if (local.max_sequence <= 0) return false;
    return local.max_sequence <= local_max;
}

fn replaceEmpty(h: *History, id: u64) !void {
    if (id == 0) return error.InvalidIndexId;
    return mirror.replace(h, id, 0, &.{});
}

fn cloneDurableBatch(arena: Allocator, source: []const FileInfo) ![]FileInfo {
    const result = try arena.alloc(FileInfo, source.len);
    for (source, result) |file, *copy| {
        if (!file.invalid) {
            copy.* = try sync_session.cloneRemoteFile(arena, file);
            continue;
        }
        // Invalid content is sequencing evidence only. Keep its identity and
        // version while discarding sizes, blocks, targets, and opaque bodies.
        const stripped: FileInfo = .{
            .name = file.name,
            .type = file.type,
            .deleted = file.deleted,
            .invalid = true,
            .version = file.version,
            .sequence = file.sequence,
        };
        copy.* = try sync_session.cloneRemoteFile(arena, stripped);
    }
    return result;
}

fn validateFullSnapshot(
    link: *const Link,
    h: *History,
    files: []const FileInfo,
    replacement: bool,
) !void {
    if (!link.full_snapshot or replacement) return;
    for (files) |file| {
        if (h.store.view().get(file.name, remote_slot) != null) {
            return error.DuplicateName;
        }
    }
}

const test_local_id: [32]u8 = @splat(1);
const test_peer_id: [32]u8 = @splat(2);
const test_counters = [_]bep.messages.Counter{.{ .id = 7, .value = 1 }};
const test_version: bep.messages.Vector = .{ .counters = &test_counters };
const test_arena_size: u32 = 32 * 1024 * 1024;

const TestTree = struct {
    state: testing.TmpDir,
    share: testing.TmpDir,
    storage: []u8,
    fixed: FixedBufferAllocator,

    fn init() !TestTree {
        var state = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer state.cleanup();
        var share = testing.tmpDir(.{ .access_sub_paths = true });
        errdefer share.cleanup();
        try share.dir.createDirPath(testing.io, ".stfolder");
        const storage = try testing.allocator.alloc(u8, test_arena_size);
        return .{
            .state = state,
            .share = share,
            .storage = storage,
            .fixed = .init(storage),
        };
    }

    fn deinit(self: *TestTree) void {
        self.state.cleanup();
        self.share.cleanup();
        testing.allocator.free(self.storage);
        self.* = undefined;
    }

    fn open(self: *TestTree) !History {
        return .open(
            self.fixed.allocator(),
            testing.io,
            self.state.dir,
            test_local_id,
            test_peer_id,
            "interop",
            self.share.dir,
        );
    }
};

fn testRow(name: []const u8, sequence: i64) FileInfo {
    return .{
        .name = name,
        .deleted = true,
        .modified_s = 10,
        .version = test_version,
        .sequence = sequence,
    };
}

fn appendPeerConfig(
    peer: *Io.Writer.Allocating,
    remote: session.DeviceIndex,
    local: session.DeviceIndex,
) !void {
    try wire.sendHello(&peer.writer, .{
        .device_name = "stock-test",
        .client_name = "syncthing",
        .client_version = "v2.2.0",
        .num_connections = 1,
        .timestamp = 1,
    });
    const devices = [_]bep.messages.Device{
        .{
            .id = &test_peer_id,
            .index_id = remote.index_id,
            .max_sequence = remote.max_sequence,
        },
        .{
            .id = &test_local_id,
            .index_id = local.index_id,
            .max_sequence = local.max_sequence,
        },
    };
    const folders = [_]bep.messages.Folder{.{
        .id = "interop",
        .devices = &devices,
    }};
    try wire.send(&peer.writer, .MESSAGE_TYPE_CLUSTER_CONFIG, bep.ClusterConfig{
        .folders = &folders,
    });
}

fn callHandshake(
    h: *History,
    peer: *Io.Writer.Allocating,
    sent: *Io.Writer.Allocating,
    generation: u64,
) !Link {
    var reader: Io.Reader = .fixed(peer.written());
    var scratch: [64 * 1024]u8 = undefined;
    return handshake(
        testing.io,
        &reader,
        &sent.writer,
        &scratch,
        h,
        test_local_id,
        test_peer_id,
        "interop",
        generation,
    );
}

fn decodeSentConfig(arena: Allocator, bytes: []const u8) !bep.ClusterConfig {
    var reader: Io.Reader = .fixed(bytes);
    _ = try wire.readHello(&reader, arena);
    const message = try wire.receive(&reader, arena);
    if (message.kind != .MESSAGE_TYPE_CLUSTER_CONFIG) return error.TestUnexpectedResult;
    return session.decodeBody(bep.ClusterConfig, arena, message.body);
}

fn encodeBatch(
    arena: Allocator,
    kind: bep.messages.MessageType,
    previous: i64,
    last: i64,
    files: []const FileInfo,
) !wire.Message {
    var encoded: Io.Writer.Allocating = .init(testing.allocator);
    defer encoded.deinit();
    const wire_storage = try testing.allocator.alloc(bep.messages.FileInfo, files.len);
    defer testing.allocator.free(wire_storage);
    const wire_files = metadata.toBatch(wire_storage, files);
    if (kind == .MESSAGE_TYPE_INDEX) {
        try wire.send(&encoded.writer, kind, bep.Index{
            .folder = "interop",
            .files = wire_files,
            .last_sequence = last,
        });
    } else {
        try wire.send(&encoded.writer, kind, bep.IndexUpdate{
            .folder = "interop",
            .files = wire_files,
            .prev_sequence = previous,
            .last_sequence = last,
        });
    }
    var reader: Io.Reader = .fixed(encoded.written());
    return wire.receive(&reader, arena);
}

fn acceptBatch(
    link: *Link,
    h: *History,
    kind: bep.messages.MessageType,
    previous: i64,
    last: i64,
    files: []const FileInfo,
    gpa: Allocator,
) !usize {
    const message = try encodeBatch(gpa, kind, previous, last, files);
    return accept(link, h, "interop", message, gpa);
}

test "handshake resumes both cursors and quiet announces send nothing" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try history.save(testRow("local", 4));
    var ignored = testRow("ignored", 9);
    ignored.invalid = true;
    try history.save(ignored);
    try mirror.replace(&history, 55, 4, &.{testRow("remote", 4)});

    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerConfig(&peer, .{ .index_id = 55, .max_sequence = 7 }, .{
        .index_id = 77,
        .max_sequence = 4,
    });
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var link = try callHandshake(&history, &peer, &sent, 77);
    try testing.expect(!link.full_receive);
    try testing.expect(!link.full_send);
    try testing.expectEqual(@as(i64, 4), link.received_through);
    try testing.expectEqual(@as(i64, 4), link.sent_through);

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const config = try decodeSentConfig(arena.allocator(), sent.written());
    const local = try session.deviceIndex(&config, "interop", test_local_id);
    const remote = try session.deviceIndex(&config, "interop", test_peer_id);
    try testing.expectEqual(@as(u64, 77), local.index_id);
    try testing.expectEqual(@as(i64, 9), local.max_sequence);
    try testing.expectEqual(@as(u64, 55), remote.index_id);
    try testing.expectEqual(@as(i64, 4), remote.max_sequence);

    const before = sent.written().len;
    const rows = [_]FileInfo{ testRow("a", 2), testRow("b", 4) };
    try testing.expectEqual(@as(usize, 0), try announce(&link, &sent.writer, "interop", &rows));
    try testing.expectEqual(before, sent.written().len);
    try testing.expectEqual(@as(usize, 1), (try effective(&history)).len);
}

test "sparse deltas persist unknown rows and announce only new sequences" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try history.save(testRow("local", 9));
    try mirror.replace(&history, 55, 4, &.{testRow("a", 4)});
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerConfig(&peer, .{ .index_id = 55, .max_sequence = 7 }, .{
        .index_id = 77,
        .max_sequence = 4,
    });
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var link = try callHandshake(&history, &peer, &sent, 77);

    var invalid = testRow("invalid", 6);
    invalid.deleted = false;
    invalid.invalid = true;
    invalid.size = -1;
    invalid.encrypted = "opaque";
    var unknown = testRow("unknown", 7);
    unknown.version = .{};
    var scratch: [1024 * 1024]u8 = undefined;
    var fixed: FixedBufferAllocator = .init(&scratch);
    const received = [_]FileInfo{ testRow("b", 5), invalid, unknown };
    try testing.expectEqual(@as(usize, 3), try acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX_UPDATE,
        4,
        7,
        &received,
        fixed.allocator(),
    ));
    try testing.expectEqual(@as(i64, 7), link.received_through);
    try testing.expectEqual(@as(usize, 2), (try effective(&history)).len);
    const durable = try mirror.load(&history);
    try testing.expectEqual(@as(usize, 4), durable.len);
    try testing.expectEqual(@as(i64, 0), durable[2].size);
    try testing.expectEqual(@as(usize, 0), durable[2].encrypted.len);

    const config_end = sent.written().len;
    const local = [_]FileInfo{
        testRow("old", 2),
        testRow("sent", 4),
        testRow("new-a", 6),
        testRow("new-b", 9),
    };
    try testing.expectEqual(@as(usize, 2), try announce(&link, &sent.writer, "interop", &local));
    try testing.expectEqual(@as(i64, 9), link.sent_through);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var reader: Io.Reader = .fixed(sent.written()[config_end..]);
    const message = try wire.receive(&reader, arena.allocator());
    const update = try session.decodeBody(bep.IndexUpdate, arena.allocator(), message.body);
    try testing.expectEqual(@as(i64, 4), update.prev_sequence);
    try testing.expectEqual(@as(i64, 9), update.last_sequence);
    try testing.expectEqual(@as(usize, 2), update.files.len);
    const before = sent.written().len;
    try testing.expectEqual(@as(usize, 0), try announce(&link, &sent.writer, "interop", &local));
    try testing.expectEqual(before, sent.written().len);
}

test "full replacement permits gaps and rejects stale or duplicate rows" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try mirror.replace(&history, 55, 9, &.{testRow("old", 9)});
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerConfig(&peer, .{ .index_id = 66, .max_sequence = 7 }, .empty);
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var link = try callHandshake(&history, &peer, &sent, 77);
    try testing.expect(link.full_receive);
    try testing.expect(link.full_send);
    try testing.expectEqual(@as(i64, 0), link.received_through);

    var scratch: [1024 * 1024]u8 = undefined;
    var fixed: FixedBufferAllocator = .init(&scratch);
    const gpa = fixed.allocator();
    try testing.expectError(error.ExpectedIndex, acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX_UPDATE,
        0,
        2,
        &.{testRow("bad", 2)},
        gpa,
    ));
    const initial = [_]FileInfo{ testRow("a", 2), testRow("b", 5) };
    try testing.expectEqual(@as(usize, 2), try acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX,
        0,
        5,
        &initial,
        gpa,
    ));
    try testing.expectError(error.SequenceMismatch, acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX_UPDATE,
        4,
        6,
        &.{testRow("stale", 6)},
        gpa,
    ));
    try testing.expectError(error.DuplicateName, acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX_UPDATE,
        5,
        6,
        &.{testRow("a", 6)},
        gpa,
    ));
    try testing.expectEqual(@as(i64, 5), link.received_through);
    try testing.expectEqual(@as(usize, 1), try acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX_UPDATE,
        5,
        8,
        &.{testRow("c", 8)},
        gpa,
    ));
    try testing.expectEqual(@as(i64, 8), link.received_through);
    try testing.expect(!link.full_snapshot);
    try testing.expectError(error.ExpectedIndexUpdate, acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX,
        0,
        9,
        &.{testRow("reset", 9)},
        gpa,
    ));
}

test "handshake rejects an unsupported zero peer generation" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerConfig(&peer, .{ .index_id = 0, .max_sequence = 0 }, .empty);
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    try testing.expectError(error.InvalidIndexId, callHandshake(&history, &peer, &sent, 77));
}

test "empty full config clears the mirror and later Index starts deltas" {
    var tree: TestTree = try .init();
    defer tree.deinit();
    var history: History = try tree.open();
    defer history.deinit();
    try mirror.replace(&history, 55, 9, &.{testRow("old", 9)});
    var peer: Io.Writer.Allocating = .init(testing.allocator);
    defer peer.deinit();
    try appendPeerConfig(&peer, .{ .index_id = 66, .max_sequence = 0 }, .empty);
    var sent: Io.Writer.Allocating = .init(testing.allocator);
    defer sent.deinit();
    var link = try callHandshake(&history, &peer, &sent, 77);
    try testing.expect(link.full_receive);
    try testing.expectEqual(@as(usize, 0), (try mirror.load(&history)).len);
    const current = mirror.cursor(&history) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 66), current.index_id);
    try testing.expectEqual(@as(u64, 0), current.sequence);

    var scratch: [1024 * 1024]u8 = undefined;
    var fixed: FixedBufferAllocator = .init(&scratch);
    try testing.expectEqual(@as(usize, 1), try acceptBatch(
        &link,
        &history,
        .MESSAGE_TYPE_INDEX,
        0,
        1,
        &.{testRow("new", 1)},
        fixed.allocator(),
    ));
    try testing.expect(!link.full_receive);
    try testing.expectEqual(@as(usize, 1), (try effective(&history)).len);
}
