//! Atomic snapshot publication and bounded journal updates in one active file.
//!
//! The active file starts with a grouped snapshot and continues with ordinary
//! journal records. There is one writer and no manifest or separate log. A
//! publication writes and syncs a fresh exclusive temporary file, closes it,
//! renames it over `filename`, and syncs the containing directory. Temporary
//! files are never recovered. The caller closes every writable active handle
//! before calling `publish`.
//!
//! `open` fails if the active file does not exist. It syncs the directory
//! before recovery can truncate a tail or the caller can append, so a rename
//! that survived a crash is stable before newer suffix records are written.
//! Recovery accepts at most 8 MiB of journal suffix. `apply` enforces the same
//! bound before writing and returns `error.CheckpointRequired` when the next
//! batch would exceed it. The caller then closes the file, publishes the
//! current index, and reopens it. Every other `apply` failure is fatal: a disk
//! append can succeed before an in-memory allocation failure, so continuing to
//! use either object could diverge the recovered and live states.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;

const durability = @import("durability.zig");
const Index = @import("Index.zig");
const journal = @import("journal.zig");
const snapshot = @import("snapshot.zig");
const types = @import("types.zig");
const Change = types.Change;

pub const filename = "index.checkpoint";
pub const suffix_size_max: u64 = 8 * 1024 * 1024;

const temporary_filename = filename ++ ".tmp";

/// Replace the active file with a snapshot of the current in-memory state.
/// A stale temporary file is unlinked, never read or promoted. A stop before
/// rename retains the old active path; a stop after rename exposes the new one.
/// A true sync/writeback error is fatal and cannot prove which state is durable.
pub fn publish(gpa: Allocator, io: Io, dir: Io.Dir, index: *const Index) !void {
    dir.deleteFile(io, temporary_filename) catch |err| switch (err) {
        error.FileNotFound => {},
        else => |delete_error| return delete_error,
    };
    const temporary = try dir.createFile(io, temporary_filename, .{
        .read = false,
        .truncate = false,
        .exclusive = true,
    });
    {
        defer temporary.close(io);
        _ = try snapshot.write(gpa, io, temporary, index);
        try durability.sync(io, temporary);
    }

    try dir.rename(temporary_filename, dir, filename, io);
    try syncDirectory(io, dir);
}

/// Open and recover the existing active file without creating it implicitly.
/// On error the file is closed and the caller discards `out`.
pub fn open(gpa: Allocator, io: Io, dir: Io.Dir, out: *Index) !Io.File {
    const file = try dir.openFile(io, filename, .{
        .mode = .read_write,
        .allow_directory = false,
        .path_only = false,
    });
    errdefer file.close(io);

    try syncDirectory(io, dir);
    const snapshot_end = try snapshot.endOffset(io, file);
    const file_size = try file.length(io);
    assert(file_size >= snapshot_end);
    if (file_size - snapshot_end > suffix_size_max) {
        return error.CheckpointRequired;
    }

    const recovered_end = try snapshot.read(gpa, io, file, out);
    assert(recovered_end == snapshot_end);
    try journal.recoverFrom(gpa, io, file, snapshot_end, out);
    return file;
}

/// Append and apply one batch, provided the suffix remains at most 8 MiB.
/// `file` must come from `open` for `out`, with no intervening writer. Validation
/// and the bound check complete before either state is modified.
pub fn apply(
    gpa: Allocator,
    io: Io,
    file: Io.File,
    out: *Index,
    changes: []const Change,
) !void {
    const record_size = try journal.encodedSize(changes);
    const snapshot_end = try snapshot.endOffset(io, file);
    const file_size = try file.length(io);
    assert(file_size >= snapshot_end);
    const suffix_size = file_size - snapshot_end;
    if (suffix_size > suffix_size_max) return error.CheckpointRequired;
    if (record_size > suffix_size_max - suffix_size) {
        return error.CheckpointRequired;
    }

    try journal.append(gpa, io, file, changes);
    try out.apply(changes);
}

/// Sync directory entries before dependent writes or reclamation.
pub fn syncDirectory(io: Io, dir: Io.Dir) !void {
    // Opening the directory as a regular read-only file works on Linux and
    // macOS. O_PATH must stay disabled because fsync rejects such handles.
    // Darwin dispatches F_FULLFSYNC through the directory vnode as well.
    const directory_file = try dir.openFile(io, ".", .{
        .mode = .read_only,
        .allow_directory = true,
        .path_only = false,
    });
    defer directory_file.close(io);
    try durability.sync(io, directory_file);
}

test {
    _ = @import("checkpoint_test.zig");
}
