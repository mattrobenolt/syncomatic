//! File and directory writeback with Darwin's full media barrier.
//!
//! Every sync goes through `Io.File.sync` first so injected I/O faults retain
//! their meaning. macOS then requires `F_FULLFSYNC`; unsupported filesystems
//! and devices fail closed instead of silently degrading to `fsync`.

const std = @import("std");
const c = std.c;
const Io = std.Io;
const testing = std.testing;
const builtin = @import("builtin");

const testingx = @import("testingx");

/// Sync file contents and metadata, including the device writeback cache on
/// macOS. Directory handles use the same operation to sync directory entries.
pub fn sync(io: Io, file: Io.File) !void {
    try file.sync(io);
    if (builtin.os.tag == .macos) try fullSync(file);
}

fn fullSync(file: Io.File) Io.File.SyncError!void {
    const rc = c.fcntl(file.handle, c.F.FULLFSYNC, @as(c_int, 0));
    switch (c.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.AccessDenied,
        .NOSPC => return error.NoSpaceLeft,
        .DQUOT => return error.DiskQuota,
        else => return error.InputOutput,
    }
}

test "sync flushes a real file" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const file = try temporary.dir.createFile(testing.io, "data", .{
        .read = true,
        .truncate = true,
        .exclusive = true,
    });
    defer file.close(testing.io);

    const fixture = comptime testingx.hex("00 01 fe ff");
    try file.writePositionalAll(testing.io, fixture, 0);
    try sync(testing.io, file);

    var actual: [fixture.len]u8 = undefined;
    try testing.expectEqual(fixture.len, try file.readPositionalAll(testing.io, &actual, 0));
    try testing.expectEqualSlices(u8, fixture, &actual);
}
