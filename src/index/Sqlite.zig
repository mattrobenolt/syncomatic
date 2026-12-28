//! SQLite baseline for the synthetic three-device index.
//!
//! One WITHOUT ROWID table stores one row per (path, device), with every
//! revision field and the per-device sequence. Statements are prepared once
//! and reused; writes run under WAL with FULL synchronous durability. macOS
//! enables SQLite's fullfsync mode before selecting WAL.

const std = @import("std");
const assert = std.debug.assert;
const page_allocator = std.heap.page_allocator;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const testing = std.testing;
const builtin = @import("builtin");

const c = @import("sqlite");
const testingx = @import("testingx");

const types = @import("types.zig");
const Revision = types.Revision;

pub const Change = types.Change;
pub const Entry = types.Entry;
pub const Visit = types.Visit;

const Sqlite = @This();

comptime {
    if (@bitSizeOf(c.sqlite3_int64) != @bitSizeOf(u64)) {
        @compileError("sqlite3_int64 must hold a u64 bit pattern");
    }
}

const block_hash_len = 32;
const device_count: u8 = 3;
const empty_blob: [1]u8 = .{0};
const open_flags: c_int = c.SQLITE_OPEN_READWRITE | c.SQLITE_OPEN_CREATE;
const prefix_stack_capacity = 4096;

const Error = error{
    Busy,
    Constraint,
    Corrupt,
    Full,
    InvalidDevice,
    Io,
    Locked,
    OutOfMemory,
    PathTooLong,
    ReadOnly,
    Sqlite,
};

const schema_sql: [:0]const u8 =
    \\CREATE TABLE IF NOT EXISTS entries (
    \\    path BLOB NOT NULL,
    \\    device INTEGER NOT NULL,
    \\    version INTEGER NOT NULL,
    \\    size INTEGER NOT NULL,
    \\    mtime_ns INTEGER NOT NULL,
    \\    mode INTEGER NOT NULL,
    \\    deleted INTEGER NOT NULL,
    \\    block_hash BLOB NOT NULL,
    \\    sequence INTEGER NOT NULL,
    \\    PRIMARY KEY (path, device)
    \\) WITHOUT ROWID
;

const upsert_sql: [:0]const u8 =
    \\INSERT INTO entries
    \\    (path, device, version, size, mtime_ns, mode, deleted, block_hash, sequence)
    \\VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
    \\ON CONFLICT (path, device) DO UPDATE SET
    \\    version = excluded.version,
    \\    size = excluded.size,
    \\    mtime_ns = excluded.mtime_ns,
    \\    mode = excluded.mode,
    \\    deleted = excluded.deleted,
    \\    block_hash = excluded.block_hash,
    \\    sequence = excluded.sequence
;

const delete_sql: [:0]const u8 = "DELETE FROM entries WHERE path = ?1 AND device = ?2";

const get_sql: [:0]const u8 =
    \\SELECT version, size, mtime_ns, mode, deleted, block_hash, sequence
    \\FROM entries
    \\WHERE path = ?1 AND device = ?2
;

const scan_all_sql: [:0]const u8 =
    \\SELECT path, device, version, size, mtime_ns, mode, deleted, block_hash, sequence
    \\FROM entries
    \\ORDER BY path, device
;

const scan_range_sql: [:0]const u8 =
    \\SELECT path, device, version, size, mtime_ns, mode, deleted, block_hash, sequence
    \\FROM entries
    \\WHERE path >= ?1 AND path < ?2
    \\ORDER BY path, device
;

const scan_from_sql: [:0]const u8 =
    \\SELECT path, device, version, size, mtime_ns, mode, deleted, block_hash, sequence
    \\FROM entries
    \\WHERE path >= ?1
    \\ORDER BY path, device
;

const Statements = struct {
    upsert: *c.sqlite3_stmt,
    delete: *c.sqlite3_stmt,
    get: *c.sqlite3_stmt,
    scan_all: *c.sqlite3_stmt,
    scan_range: *c.sqlite3_stmt,
    scan_from: *c.sqlite3_stmt,
};

db: *c.sqlite3,
statements: Statements,

pub fn init(filename: [:0]const u8) !Sqlite {
    var handle: ?*c.sqlite3 = null;
    const open_rc = c.sqlite3_open_v2(filename.ptr, &handle, open_flags, null);
    if (open_rc != c.SQLITE_OK) {
        _ = c.sqlite3_close(handle);
        return sqliteError(open_rc);
    }
    const db = handle orelse return error.Sqlite;
    errdefer _ = c.sqlite3_close(db);

    if (builtin.os.tag == .macos) try exec(db, "PRAGMA fullfsync = ON");
    try exec(db, "PRAGMA journal_mode = WAL");
    try exec(db, "PRAGMA synchronous = FULL");
    try exec(db, schema_sql);

    const upsert_stmt = try prepare(db, upsert_sql);
    errdefer _ = c.sqlite3_finalize(upsert_stmt);
    const delete_stmt = try prepare(db, delete_sql);
    errdefer _ = c.sqlite3_finalize(delete_stmt);
    const get_stmt = try prepare(db, get_sql);
    errdefer _ = c.sqlite3_finalize(get_stmt);
    const scan_all_stmt = try prepare(db, scan_all_sql);
    errdefer _ = c.sqlite3_finalize(scan_all_stmt);
    const scan_range_stmt = try prepare(db, scan_range_sql);
    errdefer _ = c.sqlite3_finalize(scan_range_stmt);
    const scan_from_stmt = try prepare(db, scan_from_sql);
    errdefer _ = c.sqlite3_finalize(scan_from_stmt);

    return .{
        .db = db,
        .statements = .{
            .upsert = upsert_stmt,
            .delete = delete_stmt,
            .get = get_stmt,
            .scan_all = scan_all_stmt,
            .scan_range = scan_range_stmt,
            .scan_from = scan_from_stmt,
        },
    };
}

pub fn deinit(self: *Sqlite) void {
    _ = c.sqlite3_finalize(self.statements.upsert);
    _ = c.sqlite3_finalize(self.statements.delete);
    _ = c.sqlite3_finalize(self.statements.get);
    _ = c.sqlite3_finalize(self.statements.scan_all);
    _ = c.sqlite3_finalize(self.statements.scan_range);
    _ = c.sqlite3_finalize(self.statements.scan_from);
    assert(c.sqlite3_close(self.db) == c.SQLITE_OK);
    self.* = undefined;
}

pub fn begin(self: *Sqlite) !void {
    try exec(self.db, "BEGIN IMMEDIATE");
}

pub fn commit(self: *Sqlite) !void {
    try exec(self.db, "COMMIT");
}

/// Replace all three device entries for one path. The caller holds the
/// transaction; a null entry removes that device's row.
pub fn append(self: *Sqlite, path: []const u8, entries: [3]?Entry) !void {
    for (entries, 0..) |maybe_entry, index| {
        const device: u8 = @intCast(index);
        if (maybe_entry) |entry| {
            try self.put(path, device, &entry);
        } else {
            try self.remove(path, device);
        }
    }
}

/// Apply a batch in its own transaction, rolling back on the first failure.
pub fn apply(self: *Sqlite, changes: []const Change) !void {
    try validateChanges(changes);
    try self.begin();
    self.applyChanges(changes) catch |err| {
        self.rollbackIfActive();
        return err;
    };
    self.commit() catch |err| {
        self.rollbackIfActive();
        return err;
    };
}

pub fn get(self: *Sqlite, path: []const u8, device: u8) !?Entry {
    if (device >= device_count) return null;
    const stmt = self.statements.get;
    defer resetStatement(stmt);
    try bindBytes(stmt, 1, path);
    try bindInt(stmt, 2, device);

    const rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_ROW) {
        const entry = try readEntry(stmt, 0);
        return entry;
    }
    if (rc == c.SQLITE_DONE) return null;
    return sqliteError(rc);
}

/// Visit the entries whose paths start with `prefix`, ordered by path and
/// device. A non-empty prefix is a primary-key range scan.
pub fn scan(self: *Sqlite, prefix: []const u8, visit: Visit) !void {
    if (prefix.len == 0) {
        return runScan(self.statements.scan_all, null, null, visit);
    }
    var stack: [prefix_stack_capacity]u8 = undefined;
    if (prefix.len <= stack.len) {
        return self.scanPrefix(prefix, &stack, visit);
    }
    const scratch = try page_allocator.alloc(u8, prefix.len);
    defer page_allocator.free(scratch);
    return self.scanPrefix(prefix, scratch, visit);
}

pub fn checkpoint(self: *Sqlite) !void {
    try check(c.sqlite3_wal_checkpoint_v2(
        self.db,
        null,
        c.SQLITE_CHECKPOINT_TRUNCATE,
        null,
        null,
    ));
}

/// Set SQLite's page cache budget in KiB for comparable benchmark runs.
pub fn setCacheKiB(self: *Sqlite, kib: u32) !void {
    var buffer: [64]u8 = undefined;
    const sql = try mem.printSentinel(&buffer, "PRAGMA cache_size = -{d}", .{kib}, 0);
    try exec(self.db, sql);
}

fn scanPrefix(self: *Sqlite, prefix: []const u8, scratch: []u8, visit: Visit) !void {
    if (prefixUpperBound(prefix, scratch)) |upper| {
        return runScan(self.statements.scan_range, prefix, upper, visit);
    }
    return runScan(self.statements.scan_from, prefix, null, visit);
}

fn runScan(
    stmt: *c.sqlite3_stmt,
    low: ?[]const u8,
    high: ?[]const u8,
    visit: Visit,
) !void {
    defer resetStatement(stmt);
    if (low) |path| try bindBytes(stmt, 1, path);
    if (high) |path| try bindBytes(stmt, 2, path);
    while (true) {
        const rc = c.sqlite3_step(stmt);
        if (rc == c.SQLITE_ROW) {
            const path = try columnBlob(stmt, 0);
            const device = try columnSmall(u8, stmt, 1);
            const entry = try readEntry(stmt, 2);
            visit.call(path, device, &entry);
        } else if (rc == c.SQLITE_DONE) {
            return;
        } else {
            return sqliteError(rc);
        }
    }
}

fn validateChanges(changes: []const Change) Error!void {
    for (changes) |change| {
        if (change.device >= device_count) return error.InvalidDevice;
    }
}

fn applyChanges(self: *Sqlite, changes: []const Change) !void {
    for (changes) |change| {
        if (change.value) |entry| {
            try self.put(change.path, change.device, &entry);
        } else {
            try self.remove(change.path, change.device);
        }
    }
}

fn put(self: *Sqlite, path: []const u8, device: u8, entry: *const Entry) !void {
    const stmt = self.statements.upsert;
    defer resetStatement(stmt);
    try bindBytes(stmt, 1, path);
    try bindInt(stmt, 2, device);
    try bindUnsigned(stmt, 3, entry.revision.version);
    try bindUnsigned(stmt, 4, entry.revision.size);
    try bindInt(stmt, 5, entry.revision.mtime_ns);
    try bindInt(stmt, 6, @intCast(entry.revision.mode));
    try bindInt(stmt, 7, @intFromBool(entry.revision.deleted));
    try bindBytes(stmt, 8, &entry.revision.block_hash);
    try bindUnsigned(stmt, 9, entry.sequence);
    try runDone(stmt);
}

fn remove(self: *Sqlite, path: []const u8, device: u8) !void {
    const stmt = self.statements.delete;
    defer resetStatement(stmt);
    try bindBytes(stmt, 1, path);
    try bindInt(stmt, 2, device);
    try runDone(stmt);
}

/// SQLite auto-rolls back some failures, including SQLITE_FULL. Only issue
/// ROLLBACK when a transaction is still active, and let the original failure
/// win over any secondary rollback error.
fn rollbackIfActive(self: *Sqlite) void {
    if (c.sqlite3_get_autocommit(self.db) == 0) {
        exec(self.db, "ROLLBACK") catch return;
    }
}

fn prepare(db: *c.sqlite3, sql: [:0]const u8) Error!*c.sqlite3_stmt {
    var stmt: ?*c.sqlite3_stmt = null;
    try check(c.sqlite3_prepare_v2(db, sql.ptr, -1, &stmt, null));
    return stmt orelse error.Sqlite;
}

fn exec(db: *c.sqlite3, sql: [:0]const u8) Error!void {
    try check(c.sqlite3_exec(db, sql.ptr, null, null, null));
}

fn check(rc: c_int) Error!void {
    if (rc == c.SQLITE_OK) return;
    return sqliteError(rc);
}

fn sqliteError(rc: c_int) Error {
    const primary: c_int = rc & 0xff;
    return switch (primary) {
        c.SQLITE_BUSY => error.Busy,
        c.SQLITE_LOCKED => error.Locked,
        c.SQLITE_NOMEM => error.OutOfMemory,
        c.SQLITE_READONLY => error.ReadOnly,
        c.SQLITE_IOERR => error.Io,
        c.SQLITE_CORRUPT => error.Corrupt,
        c.SQLITE_FULL => error.Full,
        c.SQLITE_CONSTRAINT => error.Constraint,
        else => error.Sqlite,
    };
}

/// A null destructor is SQLITE_STATIC: the bytes stay alive until the same
/// call steps and resets the statement, so SQLite never needs a copy.
fn bindBytes(stmt: *c.sqlite3_stmt, index: c_int, bytes: []const u8) Error!void {
    const length = math.cast(c_int, bytes.len) orelse return error.PathTooLong;
    const pointer: *const anyopaque = if (bytes.len == 0)
        @ptrCast(&empty_blob)
    else
        @ptrCast(bytes.ptr);
    try check(c.sqlite3_bind_blob(stmt, index, pointer, length, null));
}

fn bindInt(stmt: *c.sqlite3_stmt, index: c_int, value: i64) Error!void {
    const sqlite_value: c.sqlite3_int64 = @intCast(value);
    try check(c.sqlite3_bind_int64(stmt, index, sqlite_value));
}

/// SQLite integers are signed; bitcast keeps the full unsigned range, so
/// values with the high bit set round-trip unchanged.
fn bindUnsigned(stmt: *c.sqlite3_stmt, index: c_int, value: u64) Error!void {
    const bits: c.sqlite3_int64 = @bitCast(value);
    try check(c.sqlite3_bind_int64(stmt, index, bits));
}

fn columnUnsigned(stmt: *c.sqlite3_stmt, index: c_int) u64 {
    return @bitCast(c.sqlite3_column_int64(stmt, index));
}

fn columnSmall(comptime T: type, stmt: *c.sqlite3_stmt, index: c_int) Error!T {
    const value = c.sqlite3_column_int64(stmt, index);
    if (value < 0) return error.Corrupt;
    if (value > math.maxInt(T)) return error.Corrupt;
    return @intCast(value);
}

fn columnBlob(stmt: *c.sqlite3_stmt, index: c_int) Error![]const u8 {
    const length = c.sqlite3_column_bytes(stmt, index);
    if (length < 0) return error.Corrupt;
    if (length == 0) return "";
    const raw = c.sqlite3_column_blob(stmt, index) orelse return error.Corrupt;
    const bytes: [*]const u8 = @ptrCast(raw);
    const size: usize = @intCast(length);
    return bytes[0..size];
}

fn readBlockHash(stmt: *c.sqlite3_stmt, index: c_int, out: *[block_hash_len]u8) Error!void {
    if (c.sqlite3_column_bytes(stmt, index) != block_hash_len) return error.Corrupt;
    const raw = c.sqlite3_column_blob(stmt, index) orelse return error.Corrupt;
    const bytes: [*]const u8 = @ptrCast(raw);
    @memcpy(out[0..block_hash_len], bytes[0..block_hash_len]);
}

fn readEntry(stmt: *c.sqlite3_stmt, first: c_int) Error!Entry {
    var block_hash: [block_hash_len]u8 = undefined;
    try readBlockHash(stmt, first + 5, &block_hash);
    const deleted = switch (c.sqlite3_column_int64(stmt, first + 4)) {
        0 => false,
        1 => true,
        else => return error.Corrupt,
    };
    const revision: Revision = .{
        .version = columnUnsigned(stmt, first),
        .size = columnUnsigned(stmt, first + 1),
        .mtime_ns = @intCast(c.sqlite3_column_int64(stmt, first + 2)),
        .mode = try columnSmall(u32, stmt, first + 3),
        .deleted = deleted,
        .block_hash = block_hash,
    };
    return .{
        .revision = revision,
        .sequence = columnUnsigned(stmt, first + 6),
    };
}

fn runDone(stmt: *c.sqlite3_stmt) Error!void {
    const rc = c.sqlite3_step(stmt);
    if (rc == c.SQLITE_DONE) return;
    return sqliteError(rc);
}

fn resetStatement(stmt: *c.sqlite3_stmt) void {
    _ = c.sqlite3_reset(stmt);
    _ = c.sqlite3_clear_bindings(stmt);
}

/// Exclusive upper bound for a BLOB prefix range. Returns null when every
/// byte is 0xff, where only the lower bound is needed.
fn prefixUpperBound(prefix: []const u8, scratch: []u8) ?[]const u8 {
    assert(prefix.len > 0);
    assert(scratch.len >= prefix.len);
    var index = prefix.len;
    while (index > 0) {
        index -= 1;
        if (prefix[index] == 0xff) continue;
        @memcpy(scratch[0..index], prefix[0..index]);
        scratch[index] = prefix[index] + 1;
        return scratch[0 .. index + 1];
    }
    return null;
}

const test_revision_hash = testingx.hex(
    \\000102030405060708090a0b0c0d0e0f
    \\101112131415161718191a1b1c1d1e1f
);

fn testRevision(version: u64) Revision {
    return .{
        .version = version,
        .size = version * 10,
        .mtime_ns = -@as(i64, @intCast(version)) * 1_000_000,
        .mode = 0o640,
        .deleted = version % 2 == 0,
        .block_hash = test_revision_hash[0..block_hash_len].*,
    };
}

fn testEntry(version: u64, sequence: u64) Entry {
    return .{ .revision = testRevision(version), .sequence = sequence };
}

const ExpectedRow = struct {
    path: []const u8,
    device: u8,
    entry: Entry,
};

const test_paths = struct {
    const a_ff = testingx.hex("61 ff");
    const a_ff_slash = testingx.hex("61 ff 2f 78");
    const a_nul_b = testingx.hex("61 00 62");
    const ff = testingx.hex("ff");
    const ff_ff = testingx.hex("ff ff");
    const ff_ff_x = testingx.hex("ff ff 78");
};

const test_dataset = [_]struct { path: []const u8, entries: [3]?Entry }{
    .{ .path = "", .entries = .{ testEntry(1, 101), null, testEntry(3, 103) } },
    .{ .path = "a", .entries = .{ testEntry(4, 104), testEntry(5, 105), testEntry(6, 106) } },
    .{
        .path = test_paths.a_nul_b,
        .entries = .{ testEntry(7, 107), null, testEntry(9, 109) },
    },
    .{ .path = "a/b", .entries = .{ testEntry(10, 110), null, testEntry(12, 112) } },
    .{ .path = "a/b/c", .entries = .{ testEntry(13, 113), null, null } },
    .{ .path = "ab", .entries = .{ testEntry(16, 116), testEntry(17, 117), null } },
    .{
        .path = test_paths.a_ff,
        .entries = .{ testEntry(19, 119), null, testEntry(21, 121) },
    },
    .{
        .path = test_paths.a_ff_slash,
        .entries = .{ null, testEntry(22, 122), null },
    },
    .{ .path = "b", .entries = .{ testEntry(25, 125), null, null } },
    .{
        .path = test_paths.ff,
        .entries = .{ testEntry(28, 128), testEntry(29, 129), null },
    },
    .{
        .path = test_paths.ff_ff,
        .entries = .{ testEntry(31, 131), null, testEntry(33, 133) },
    },
};

fn tempPath(tmp: *testing.TmpDir, buffer: []u8) ![:0]const u8 {
    var dir_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const length = try tmp.dir.realPath(testing.io, &dir_buffer);
    return mem.printSentinel(buffer, "{s}/index.db", .{dir_buffer[0..length]}, 0);
}

fn openTemp(tmp: *testing.TmpDir) !Sqlite {
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const path = try tempPath(tmp, &path_buffer);
    return Sqlite.init(path);
}

fn expectEntry(want: *const Entry, got: *const Entry) !void {
    try testing.expectEqual(want.sequence, got.sequence);
    try testing.expect(want.revision.eql(&got.revision));
}

fn expectOptionalEntry(want: *const Entry, got: ?Entry) !void {
    const actual = got orelse return error.TestUnexpectedResult;
    try expectEntry(want, &actual);
}

fn collectInitial(db: *Sqlite) !void {
    try db.begin();
    for (test_dataset) |row| {
        try db.append(row.path, row.entries);
    }
    try db.commit();
}

fn buildModel(rows: []ExpectedRow) usize {
    var count: usize = 0;
    for (test_dataset) |row| {
        for (row.entries, 0..) |maybe_entry, index| {
            if (maybe_entry) |entry| {
                rows[count] = .{
                    .path = row.path,
                    .device = @intCast(index),
                    .entry = entry,
                };
                count += 1;
            }
        }
    }
    mem.sort(ExpectedRow, rows[0..count], {}, modelLessThan);
    return count;
}

fn modelLessThan(_: void, a: ExpectedRow, b: ExpectedRow) bool {
    return switch (mem.order(u8, a.path, b.path)) {
        .lt => true,
        .gt => false,
        .eq => a.device < b.device,
    };
}

const Collected = struct {
    path: [64]u8 = undefined,
    path_len: u8 = 0,
    device: u8 = 0,
    entry: Entry = undefined,
};

const Collector = struct {
    items: [32]Collected = undefined,
    count: usize = 0,
    overflow: bool = false,

    fn visit(context: *anyopaque, path: []const u8, device: u8, entry: *const Entry) void {
        const self: *Collector = @ptrCast(@alignCast(context));
        if (self.count == self.items.len or path.len > self.items[0].path.len) {
            self.overflow = true;
            return;
        }
        const item = &self.items[self.count];
        @memcpy(item.path[0..path.len], path);
        item.path_len = @intCast(path.len);
        item.device = device;
        item.entry = entry.*;
        self.count += 1;
    }

    fn expect(self: *const Collector, rows: []const ExpectedRow) !void {
        try testing.expect(!self.overflow);
        try testing.expectEqual(rows.len, self.count);
        for (rows, self.items[0..self.count]) |want, got| {
            try testing.expectEqualStrings(want.path, got.path[0..got.path_len]);
            try testing.expectEqual(want.device, got.device);
            try expectEntry(&want.entry, &got.entry);
        }
    }
};

fn expectScan(db: *Sqlite, prefix: []const u8, model: []const ExpectedRow) !void {
    var collector: Collector = .{};
    const visit: Visit = .{ .context = &collector, .callback = Collector.visit };
    try db.scan(prefix, visit);

    var expected: [32]ExpectedRow = undefined;
    var count: usize = 0;
    for (model) |row| {
        if (mem.startsWith(u8, row.path, prefix)) {
            expected[count] = row;
            count += 1;
        }
    }
    try collector.expect(expected[0..count]);
}

fn pragmaValue(db: *Sqlite, sql: [:0]const u8, out: []u8) ![]const u8 {
    var stmt: ?*c.sqlite3_stmt = null;
    try check(c.sqlite3_prepare_v2(db.db, sql.ptr, -1, &stmt, null));
    const prepared = stmt orelse return error.Sqlite;
    defer _ = c.sqlite3_finalize(prepared);
    if (c.sqlite3_step(prepared) != c.SQLITE_ROW) return error.Sqlite;
    const raw = c.sqlite3_column_text(prepared, 0);
    const length = c.sqlite3_column_bytes(prepared, 0);
    if (raw == null or length < 0) return error.TestUnexpectedResult;
    const bytes: [*]const u8 = @ptrCast(raw);
    const size: usize = @intCast(length);
    const result = out[0..size];
    @memcpy(result, bytes[0..size]);
    return result;
}

test "init enables platform writeback, WAL, and FULL synchronous durability" {
    var tmp: testing.TmpDir = testing.tmpDir(.{});
    defer tmp.cleanup();

    var db = try openTemp(&tmp);
    defer db.deinit();

    var buffer: [32]u8 = undefined;
    const journal = try pragmaValue(&db, "PRAGMA journal_mode", &buffer);
    try testing.expectEqualStrings("wal", journal);
    const synchronous = try pragmaValue(&db, "PRAGMA synchronous", &buffer);
    try testing.expectEqualStrings("2", synchronous);
    if (builtin.os.tag == .macos) {
        const fullfsync = try pragmaValue(&db, "PRAGMA fullfsync", &buffer);
        try testing.expectEqualStrings("1", fullfsync);
    }

    try db.setCacheKiB(512);
    const cache = try pragmaValue(&db, "PRAGMA cache_size", &buffer);
    try testing.expectEqualStrings("-512", cache);
}

test "point reads preserve every field and high-bit unsigned values" {
    var tmp: testing.TmpDir = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const path = try tempPath(&tmp, &path_buffer);

    const high: Entry = .{
        .revision = .{
            .version = 0xffff_ffff_ffff_ffff,
            .size = 0x8000_0000_0000_0001,
            .mtime_ns = -1_234_567_890_123_456_789,
            .mode = 0xffff_ffff,
            .deleted = true,
            .block_hash = test_revision_hash[0..block_hash_len].*,
        },
        .sequence = 0xfedc_ba98_7654_3210,
    };
    const other = testEntry(2, 0x8000_0000_0000_0000);

    {
        var db: Sqlite = try .init(path);
        defer db.deinit();

        try db.begin();
        try db.append("high", .{ high, null, other });
        try db.commit();

        try expectOptionalEntry(&high, try db.get("high", 0));
        try testing.expect((try db.get("high", 1)) == null);
        try expectOptionalEntry(&other, try db.get("high", 2));
        try testing.expect((try db.get("absent", 0)) == null);

        // Re-appending replaces present devices and removes null ones.
        try db.begin();
        try db.append("high", .{ null, other, null });
        try db.commit();
        try testing.expect((try db.get("high", 0)) == null);
        try expectOptionalEntry(&other, try db.get("high", 1));
        try testing.expect((try db.get("high", 2)) == null);
    }

    var reopened: Sqlite = try .init(path);
    defer reopened.deinit();
    try expectOptionalEntry(&other, try reopened.get("high", 1));
    try testing.expect((try reopened.get("high", 0)) == null);
}

test "full scan matches the model and prefix scans use exact ranges" {
    var tmp: testing.TmpDir = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openTemp(&tmp);
    defer db.deinit();
    try collectInitial(&db);

    var model_buffer: [32]ExpectedRow = undefined;
    const count = buildModel(&model_buffer);
    const model = model_buffer[0..count];

    try expectScan(&db, "", model);
    try expectScan(&db, "a", model);
    try expectScan(&db, "a/", model);
    try expectScan(&db, "a/b", model);
    try expectScan(&db, "a\x00", model);
    try expectScan(&db, test_paths.a_ff, model);
    try expectScan(&db, "ab", model);
    try expectScan(&db, "b", model);
    try expectScan(&db, test_paths.ff, model);
    try expectScan(&db, test_paths.ff_ff, model);
    try expectScan(&db, "missing", model);
    try expectScan(&db, test_paths.ff_ff_x, model);
}

test "apply is atomic and rolls back on a failed change" {
    var tmp: testing.TmpDir = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openTemp(&tmp);
    defer db.deinit();

    const keep = testEntry(1, 1);
    const gone = testEntry(2, 2);
    try db.begin();
    try db.append("keep", .{ keep, null, null });
    try db.append("gone", .{ gone, null, null });
    try db.commit();

    try exec(db.db,
        \\CREATE TRIGGER reject_bad BEFORE INSERT ON entries
        \\WHEN NEW.path = X'626164'
        \\BEGIN SELECT RAISE(ABORT, 'rejected'); END
    );

    const updated = testEntry(10, 10);
    const added = testEntry(11, 11);
    const rejected = testEntry(12, 12);
    const changes = [_]Change{
        .{ .path = "keep", .device = 0, .value = updated },
        .{ .path = "gone", .device = 0, .value = null },
        .{ .path = "bad", .device = 0, .value = rejected },
        .{ .path = "after", .device = 0, .value = added },
    };
    try testing.expectError(error.Constraint, db.apply(&changes));

    try expectOptionalEntry(&keep, try db.get("keep", 0));
    try expectOptionalEntry(&gone, try db.get("gone", 0));
    try testing.expect((try db.get("bad", 0)) == null);
    try testing.expect((try db.get("after", 0)) == null);

    try testing.expect((try db.get("keep", device_count)) == null);
    const invalid = [_]Change{
        .{ .path = "keep", .device = device_count, .value = updated },
    };
    try testing.expectError(error.InvalidDevice, db.apply(&invalid));

    try exec(db.db, "DROP TRIGGER reject_bad");
    try db.apply(&changes);

    try expectOptionalEntry(&updated, try db.get("keep", 0));
    try testing.expect((try db.get("gone", 0)) == null);
    try expectOptionalEntry(&rejected, try db.get("bad", 0));
    try expectOptionalEntry(&added, try db.get("after", 0));
}

test "prefix longer than the stack scratch spans the range" {
    var tmp: testing.TmpDir = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openTemp(&tmp);
    defer db.deinit();

    var long_path: [5000]u8 = undefined;
    @memset(&long_path, 'p');
    long_path[long_path.len - 1] = 'x';
    try db.begin();
    try db.append(&long_path, .{ testEntry(1, 1), null, null });
    try db.append("q", .{ testEntry(2, 2), null, null });
    try db.commit();

    const Context = struct {
        const Self = @This();

        path: []const u8,
        matches: usize = 0,
        matched: bool = false,

        fn visit(raw: *anyopaque, path: []const u8, device: u8, entry: *const Entry) void {
            const self: *Self = @ptrCast(@alignCast(raw));
            self.matches += 1;
            if (mem.eql(u8, path, self.path) and device == 0 and entry.sequence == 1) {
                self.matched = true;
            }
        }
    };
    var context: Context = .{ .path = &long_path };
    const visit: Visit = .{ .context = &context, .callback = Context.visit };
    try db.scan(long_path[0..4500], visit);
    try testing.expectEqual(@as(usize, 1), context.matches);
    try testing.expect(context.matched);
}

test "apply preserves SQLITE_FULL when SQLite auto-rolls back" {
    var tmp: testing.TmpDir = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openTemp(&tmp);
    defer db.deinit();

    // A nearly full database makes an oversized batch fail with SQLITE_FULL;
    // SQLite then auto-rolls back, leaving no transaction to roll back again.
    try exec(db.db, "PRAGMA max_page_count = 3");

    var changes: [128]Change = undefined;
    var path_buffers: [128][256]u8 = undefined;
    for (&changes, &path_buffers, 0..) |*change, *path_buffer, index| {
        @memset(path_buffer, 'x');
        mem.writeInt(u32, path_buffer[0..4], @intCast(index), .little);
        change.* = .{
            .path = path_buffer,
            .device = 0,
            .value = testEntry(@intCast(index + 1), @intCast(index + 1)),
        };
    }

    try testing.expectError(error.Full, db.apply(&changes));
    try testing.expect((try db.get("after-full", 0)) == null);
    // The failed transaction is gone, so a new transaction can start.
    try db.begin();
    try db.commit();
}

test "checkpoint flushes the WAL and committed rows survive reopen" {
    var tmp: testing.TmpDir = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const path = try tempPath(&tmp, &path_buffer);

    {
        var db: Sqlite = try .init(path);
        defer db.deinit();
        try collectInitial(&db);

        const wal_before = try tmp.dir.statFile(testing.io, "index.db-wal", .{});
        try testing.expect(wal_before.size > 0);
        try db.checkpoint();
        const wal_after = try tmp.dir.statFile(testing.io, "index.db-wal", .{});
        try testing.expectEqual(@as(u64, 0), wal_after.size);
    }

    var reopened: Sqlite = try .init(path);
    defer reopened.deinit();
    var collector: Collector = .{};
    const visit: Visit = .{ .context = &collector, .callback = Collector.visit };
    try reopened.scan("", visit);
    try testing.expect(collector.count > 0);
    try testing.expect(!collector.overflow);
}
