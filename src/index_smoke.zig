//! Smoke test for the public store module, without internal or SQLite imports.

const std = @import("std");
const testing = std.testing;

const index = @import("index");
const testingx = @import("testingx");

const fixtures = testingx.fixtures(
    \\Public store smoke fixture.
    \\-- block_hash.hex --
    \\00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
    \\10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f
    \\
);

test "public store create apply checkpoint close reopen and get" {
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    const gpa = testing.allocator;
    var initial: index.Index = .init(gpa);
    defer initial.deinit();

    var block_hash: [32]u8 = undefined;
    @memcpy(&block_hash, fixtures.hex("block_hash.hex"));
    const entry: index.Entry = .{
        .sequence = 7,
        .revision = .{
            .version = 3,
            .size = 91,
            .mtime_ns = 1_700_000_000_000_000_000,
            .mode = 0o644,
            .deleted = false,
            .block_hash = block_hash,
        },
    };
    const changes: [1]index.Change = .{.{
        .path = "smoke",
        .device = 0,
        .value = entry,
    }};

    {
        var store: index.Store = try .create(gpa, testing.io, temporary.dir, &initial);
        defer store.deinit();
        try store.apply(&changes);
        try store.checkpoint();
    }

    var reopened: index.Store = try .open(gpa, testing.io, temporary.dir);
    defer reopened.deinit();
    const actual = reopened.view().get("smoke", 0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(entry.sequence, actual.sequence);
    try testing.expect(entry.revision.eql(&actual.revision));

    try reopened.replace(0, .{ .index_id = 9, .sequence = 7 }, &changes);
    var updated = entry;
    updated.sequence = 8;
    updated.revision.version = 4;
    try reopened.update(.{
        .device = 0,
        .index_id = 9,
        .previous = 7,
        .sequence = 8,
    }, &.{.{
        .path = "smoke",
        .device = 0,
        .value = updated,
    }});
    const advanced = reopened.view().get("smoke", 0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(updated.sequence, advanced.sequence);
    try testing.expect(updated.revision.eql(&advanced.revision));
    try testing.expectEqual(updated.sequence, reopened.cursor(0).?.sequence);
}
