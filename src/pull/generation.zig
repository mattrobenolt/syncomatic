//! Persistent local BEP index IDs bound to the raw root `.stignore` bytes.
//!
//! The caller must successfully open `History` and hold `STATE_DIR/edit.lock`
//! before calling `ensure`, both before ClusterConfig and before every watch
//! reconciliation pass. A changed ID requires a fresh connection. The fixed
//! `local-index-generation` record is replaced atomically and synchronized with
//! its containing directory; corruption is an error, never implicit rotation.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const mem = std.mem;
const testing = std.testing;

const readIgnoreFile = @import("ignore.zig").readIgnoreFile;

const record_filename = "local-index-generation";
const record_magic = "syncomatic-pull-generation\x00\x01";
const ignore_file_size_max = 64 * 1024;
// Growth headroom lets the bounded reader distinguish an oversized file.
const ignore_scratch_size = 2 * (ignore_file_size_max + 1);
const Digest = [Sha256.digest_length]u8;
const index_id_offset = record_magic.len;
const ignore_digest_offset = index_id_offset + @sizeOf(u64);
const checksum_offset = ignore_digest_offset + Sha256.digest_length;
const record_size = checksum_offset + Sha256.digest_length;

const Record = struct {
    index_id: u64,
    ignore_digest: Digest,
};

/// Return the persistent nonzero local index ID, rotating it whenever the raw
/// no-follow `.stignore` contents change. Missing and empty files are distinct.
/// Unchanged rules perform no write. The caller owns the History-open and
/// edit-lock preconditions described at module scope.
pub fn ensure(io: Io, state: Io.Dir, share: Io.Dir) !u64 {
    var ignore_scratch: [ignore_scratch_size]u8 = undefined;
    var fixed: FixedBufferAllocator = .init(&ignore_scratch);
    const ignore_bytes = try readIgnoreFile(fixed.allocator(), io, share);
    const ignore_digest = digestIgnore(ignore_bytes);

    const current = try readRecord(io, state);
    if (current) |record| {
        if (mem.eql(u8, &record.ignore_digest, &ignore_digest)) {
            return record.index_id;
        }
    }

    const previous: ?u64 = if (current) |record| record.index_id else null;
    const next: Record = .{
        .index_id = freshIndexId(io, previous),
        .ignore_digest = ignore_digest,
    };
    try writeRecord(io, state, next);
    return next.index_id;
}

fn digestIgnore(bytes: ?[]const u8) Digest {
    var hash: Sha256 = .init(.{});
    if (bytes) |raw| {
        hash.update(&.{1});
        hash.update(raw);
    } else {
        // Domain separation keeps a missing file distinct from an empty one.
        hash.update(&.{0});
    }
    var digest: Digest = undefined;
    hash.final(&digest);
    return digest;
}

fn freshIndexId(io: Io, previous: ?u64) u64 {
    var bytes: [8]u8 = undefined;
    io.random(&bytes);
    var index_id = mem.readInt(u64, &bytes, .little);
    if (index_id == 0) index_id = 1;
    if (previous) |old| {
        if (index_id == old) {
            index_id +%= 1;
            if (index_id == 0) index_id = 1;
        }
    }
    assert(index_id != 0);
    if (previous) |old| assert(index_id != old);
    return index_id;
}

fn readRecord(io: Io, state: Io.Dir) !?Record {
    const file = state.openFile(io, record_filename, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |other| return other,
    };
    defer file.close(io);

    var bytes: [record_size + 1]u8 = undefined;
    const count = try file.readPositionalAll(io, &bytes, 0);
    const record = try decodeRecord(bytes[0..count]);
    return record;
}

fn decodeRecord(bytes: []const u8) !Record {
    if (bytes.len != record_size) return error.CorruptGenerationRecord;
    if (!mem.eql(u8, bytes[0..record_magic.len], record_magic)) {
        return error.CorruptGenerationRecord;
    }

    var expected_checksum: Digest = undefined;
    Sha256.hash(bytes[0..checksum_offset], &expected_checksum, .{});
    if (!mem.eql(u8, bytes[checksum_offset..record_size], &expected_checksum)) {
        return error.CorruptGenerationRecord;
    }

    const index_id = mem.readInt(u64, bytes[index_id_offset..][0..8], .little);
    if (index_id == 0) return error.CorruptGenerationRecord;
    var ignore_digest: Digest = undefined;
    @memcpy(&ignore_digest, bytes[ignore_digest_offset..checksum_offset]);
    return .{ .index_id = index_id, .ignore_digest = ignore_digest };
}

fn encodeRecord(record: Record) [record_size]u8 {
    assert(record.index_id != 0);
    var bytes: [record_size]u8 = undefined;
    @memcpy(bytes[0..record_magic.len], record_magic);
    mem.writeInt(u64, bytes[index_id_offset..][0..8], record.index_id, .little);
    @memcpy(bytes[ignore_digest_offset..checksum_offset], &record.ignore_digest);

    var checksum: Digest = undefined;
    Sha256.hash(bytes[0..checksum_offset], &checksum, .{});
    @memcpy(bytes[checksum_offset..record_size], &checksum);
    return bytes;
}

fn writeRecord(io: Io, state: Io.Dir, record: Record) !void {
    const bytes = encodeRecord(record);
    var atomic = try state.createFileAtomic(io, record_filename, .{
        .permissions = .default_file,
        .make_path = false,
        .replace = true,
    });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, &bytes);
    try atomic.file.sync(io);
    try atomic.replace(io);
    try syncDirectory(io, state);
}

fn syncDirectory(io: Io, state: Io.Dir) !void {
    const directory = try state.openFile(io, ".", .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
    });
    defer directory.close(io);
    try directory.sync(io);
}

fn openTestDir(root: Io.Dir, name: []const u8) !Io.Dir {
    try root.createDirPath(testing.io, name);
    return root.openDir(testing.io, name, .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = false,
    });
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

fn expectCorruptRecord(state: Io.Dir, share: Io.Dir, bytes: []const u8) !void {
    try writeTestFile(state, record_filename, bytes);
    try testing.expectError(
        error.CorruptGenerationRecord,
        ensure(testing.io, state, share),
    );

    const gpa = testing.allocator;
    const actual = try state.readFileAlloc(
        testing.io,
        record_filename,
        gpa,
        .limited(record_size + 2),
    );
    defer gpa.free(actual);
    try testing.expectEqualSlices(u8, bytes, actual);
}

test "missing and empty ignore files have distinct stable generations" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    const state = try openTestDir(temporary.dir, "state");
    defer state.close(testing.io);
    const share = try openTestDir(temporary.dir, "share");
    defer share.close(testing.io);

    const missing_id = try ensure(testing.io, state, share);
    try testing.expect(missing_id != 0);
    try testing.expectEqual(missing_id, try ensure(testing.io, state, share));

    try writeTestFile(share, ".stignore", "");
    const empty_id = try ensure(testing.io, state, share);
    try testing.expect(empty_id != 0);
    try testing.expect(empty_id != missing_id);
    try testing.expectEqual(empty_id, try ensure(testing.io, state, share));

    try share.deleteFile(testing.io, ".stignore");
    const missing_again_id = try ensure(testing.io, state, share);
    try testing.expect(missing_again_id != empty_id);
    try testing.expect(missing_again_id != missing_id);
}

test "raw ignore changes rotate on A to B to A without reusing A" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    const state = try openTestDir(temporary.dir, "state");
    defer state.close(testing.io);
    const share = try openTestDir(temporary.dir, "share");
    defer share.close(testing.io);

    // These rules parse identically, so only binding raw bytes can detect B.
    try writeTestFile(share, ".stignore", "same\n");
    const first_a = try ensure(testing.io, state, share);
    try writeTestFile(share, ".stignore", "same\r\n");
    const generation_b = try ensure(testing.io, state, share);
    try testing.expect(generation_b != first_a);

    try writeTestFile(share, ".stignore", "same\n");
    const second_a = try ensure(testing.io, state, share);
    try testing.expect(second_a != generation_b);
    try testing.expect(second_a != first_a);
    try testing.expectEqual(second_a, try ensure(testing.io, state, share));
}

test "generation persists across directory and process-style reopen" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();

    const initial_id = blk: {
        const state = try openTestDir(temporary.dir, "state");
        defer state.close(testing.io);
        const share = try openTestDir(temporary.dir, "share");
        defer share.close(testing.io);
        try writeTestFile(share, ".stignore", "*.o\n");
        break :blk try ensure(testing.io, state, share);
    };

    const restarted_id = blk: {
        const state = try openTestDir(temporary.dir, "state");
        defer state.close(testing.io);
        const share = try openTestDir(temporary.dir, "share");
        defer share.close(testing.io);
        break :blk try ensure(testing.io, state, share);
    };
    try testing.expectEqual(initial_id, restarted_id);
}

test "corrupt records fail closed without replacing the damaged bytes" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    const state = try openTestDir(temporary.dir, "state");
    defer state.close(testing.io);
    const share = try openTestDir(temporary.dir, "share");
    defer share.close(testing.io);

    const index_id = try ensure(testing.io, state, share);
    const gpa = testing.allocator;
    const original = try state.readFileAlloc(
        testing.io,
        record_filename,
        gpa,
        .limited(record_size + 1),
    );
    defer gpa.free(original);
    try testing.expectEqual(@as(usize, record_size), original.len);

    try expectCorruptRecord(state, share, original[0 .. record_size - 1]);

    var damaged: [record_size + 1]u8 = undefined;
    @memcpy(damaged[0..record_size], original);
    damaged[record_size] = 0;
    try expectCorruptRecord(state, share, &damaged);

    @memcpy(damaged[0..record_size], original);
    damaged[checksum_offset] ^= 1;
    try expectCorruptRecord(state, share, damaged[0..record_size]);

    @memcpy(damaged[0..record_size], original);
    damaged[0] ^= 1;
    try expectCorruptRecord(state, share, damaged[0..record_size]);

    // A zero ID is invalid even when an attacker repairs the checksum.
    @memcpy(damaged[0..record_size], original);
    @memset(damaged[index_id_offset..][0..8], 0);
    var checksum: Digest = undefined;
    Sha256.hash(damaged[0..checksum_offset], &checksum, .{});
    @memcpy(damaged[checksum_offset..record_size], &checksum);
    try expectCorruptRecord(state, share, damaged[0..record_size]);

    try writeTestFile(state, record_filename, original);
    try testing.expectEqual(index_id, try ensure(testing.io, state, share));
}

test "ignore size bound accepts 64 KiB and rejects larger files without rotation" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    const state = try openTestDir(temporary.dir, "state");
    defer state.close(testing.io);
    const share = try openTestDir(temporary.dir, "share");
    defer share.close(testing.io);

    const gpa = testing.allocator;
    const bytes = try gpa.alloc(u8, ignore_file_size_max + 1);
    defer gpa.free(bytes);
    @memset(bytes, 'a');
    try writeTestFile(share, ".stignore", bytes[0..ignore_file_size_max]);
    const index_id = try ensure(testing.io, state, share);

    try writeTestFile(share, ".stignore", bytes);
    try testing.expectError(
        error.IgnoreFileTooLarge,
        ensure(testing.io, state, share),
    );
    try writeTestFile(share, ".stignore", bytes[0..ignore_file_size_max]);
    try testing.expectEqual(index_id, try ensure(testing.io, state, share));
}

test "ignore read failures create no generation state" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    const state = try openTestDir(temporary.dir, "state");
    defer state.close(testing.io);
    const share = try openTestDir(temporary.dir, "share");
    defer share.close(testing.io);

    try writeTestFile(share, "real-rules", "ignored\n");
    try share.symLink(testing.io, "real-rules", ".stignore", .{
        .is_directory = false,
    });
    try testing.expectError(
        error.UnsupportedIgnoreFile,
        ensure(testing.io, state, share),
    );
    try testing.expectError(
        error.FileNotFound,
        state.statFile(testing.io, record_filename, .{ .follow_symlinks = false }),
    );
}
