//! Go BEP fixture cursor test. Test-only projection keeps path, sequence,
//! tombstone and block hash. Version vectors are ignored; version and other
//! revision fields are zero placeholders.

const std = @import("std");
const testing = std.testing;

const bep = @import("bep");
const FileInfo = bep.messages.FileInfo;
const index = @import("index");
const pb = @import("protobuf");
const testingx = @import("testingx");

const high_bit: u64 = @as(u64, 1) << 63;
const code_index_id: u64 = 0x9e3779b97f4a7c15;
const cluster_bytes = testingx.hex(@embedFile("bep/testdata/clusterconfig.hex"));
const initial_bytes = testingx.hex(@embedFile("bep/testdata/index.hex"));
const update_bytes = testingx.hex(@embedFile("bep/testdata/indexupdate.hex"));

fn projectEntry(file: FileInfo) !index.Entry {
    if (file.sequence < 0) return error.InvalidFixture;
    var revision = std.mem.zeroes(index.Revision);
    revision.deleted = file.deleted;
    if (file.blocks_hash.len != 0) {
        if (file.blocks_hash.len != revision.block_hash.len) return error.InvalidFixture;
        @memcpy(&revision.block_hash, file.blocks_hash);
    }
    return .{ .sequence = @intCast(file.sequence), .revision = revision };
}

fn expectCursor(store: *const index.Store, expected: index.Cursor) !void {
    const actual = store.cursor(0) orelse return error.MissingCursor;
    try testing.expectEqual(expected.index_id, actual.index_id);
    try testing.expectEqual(expected.sequence, actual.sequence);
}

fn expectView(store: *const index.Store, files: []const FileInfo, sequences: []const u64) !void {
    for (files, sequences) |file, sequence| {
        const got = store.view().get(file.name, 0) orelse return error.MissingEntry;
        const want = try projectEntry(file);
        try testing.expectEqual(sequence, got.sequence);
        try testing.expectEqual(want.revision.deleted, got.revision.deleted);
        try testing.expectEqualSlices(u8, &want.revision.block_hash, &got.revision.block_hash);
    }
}

fn expectUpdated(store: *const index.Store, orig: []const FileInfo, files: []const FileInfo) !void {
    try testing.expectEqualStrings("src/main.go", orig[0].name);
    try testing.expectEqualStrings(orig[0].name, files[0].name);
    try expectView(store, files, &.{ 44, 45, 46 });
    try expectView(store, orig[1..], &.{ 42, 43 });
    try testing.expect(!std.mem.eql(u8, orig[0].blocks_hash, files[0].blocks_hash));
    try testing.expect(files[1].deleted and std.mem.eql(u8, files[1].name, "src/old"));
}

test "code folder fixtures commit cursors replace update reject checkpoint" {
    const gpa = testing.allocator;
    var cluster = try pb.decodeFromSlice(bep.ClusterConfig, gpa, cluster_bytes, .{});
    defer cluster.deinit();
    var initial = try pb.decodeFromSlice(bep.Index, gpa, initial_bytes, .{});
    defer initial.deinit();
    var update = try pb.decodeFromSlice(bep.IndexUpdate, gpa, update_bytes, .{});
    defer update.deinit();

    var index_id: u64 = 0;
    for (cluster.value.folders) |folder| {
        if (!std.mem.eql(u8, folder.id, "code")) continue;
        for (folder.devices) |device| {
            if (device.index_id & high_bit != 0) index_id = device.index_id;
        }
    }
    try testing.expect(index_id == code_index_id and index_id & high_bit != 0);
    try testing.expectEqualStrings("code", initial.value.folder);
    try testing.expectEqualStrings("code", update.value.folder);
    try testing.expectEqual(@as(usize, 3), initial.value.files.len);
    try testing.expectEqual(@as(usize, 3), update.value.files.len);

    var initial_changes: [3]index.Change = undefined;
    for (initial.value.files, &initial_changes) |file, *change| {
        change.* = .{ .path = file.name, .device = 0, .value = try projectEntry(file) };
    }
    var update_changes: [3]index.Change = undefined;
    for (update.value.files, &update_changes) |file, *change| {
        change.* = .{ .path = file.name, .device = 0, .value = try projectEntry(file) };
    }

    const start_seq: u64 = @intCast(initial.value.last_sequence);
    const end_seq: u64 = @intCast(update.value.last_sequence);
    const cursor: index.Cursor = .{ .index_id = index_id, .sequence = start_seq };
    const next: index.Cursor = .{ .index_id = index_id, .sequence = end_seq };
    const advance: index.Advance = .{
        .device = 0,
        .index_id = index_id,
        .previous = @intCast(update.value.prev_sequence),
        .sequence = end_seq,
    };

    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    {
        var empty: index.Index = .init(gpa);
        var store: index.Store = try .create(gpa, testing.io, temporary.dir, &empty);
        defer store.deinit();
        try store.replace(0, cursor, &initial_changes);
    }
    {
        var store: index.Store = try .open(gpa, testing.io, temporary.dir);
        defer store.deinit();
        try expectCursor(&store, cursor);
        try expectView(&store, initial.value.files, &.{ 41, 42, 43 });
        try store.update(advance, &update_changes);
    }
    {
        var store: index.Store = try .open(gpa, testing.io, temporary.dir);
        defer store.deinit();
        try expectCursor(&store, next);
        try expectUpdated(&store, initial.value.files, update.value.files);
        try store.checkpoint();
    }
    {
        var store: index.Store = try .open(gpa, testing.io, temporary.dir);
        defer store.deinit();
        try expectCursor(&store, next);
        try expectUpdated(&store, initial.value.files, update.value.files);
        try testing.expectError(error.CursorMismatch, store.update(advance, &update_changes));
    }
}
