//! Sustained durable-write comparison for Store, full snapshots, and SQLite.
//!
//! Each run uses a fresh synthetic temporary directory. Setup, teardown, digest
//! verification and the final reopen are outside the one fixed-count testingx
//! write measurement. The reopen has its own fixed-count measurement; SQLite's
//! reopen excludes its digest scan, while its write measurement includes the
//! final WAL checkpoint.

const std = @import("std");
const fmt = std.fmt;
const Io = std.Io;
const math = std.math;
const maxInt = math.maxInt;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const cli = @import("cli");
const stdx = @import("stdx");
const stdio = stdx.stdio;
const testingx = @import("testingx");

const Checksum = @import("bench_checksum.zig").Checksum;
const checkpoint = @import("checkpoint.zig");
const Index = @import("Index.zig");
const journal = @import("journal.zig");
const Sqlite = @import("Sqlite.zig");
const Store = @import("Store.zig");
const trace = @import("trace.zig");
const types = @import("types.zig");
const Change = types.Change;
const Entry = types.Entry;

const batch_changes: u32 = 1024;
const device_count: u8 = 3;
const hot_paths: u32 = 4096;
const default_paths: u32 = 1_000_000;
const default_batches: u32 = 320;
const scatter_stride: u32 = 4099;
const path_buffer_size: u32 = 128;
const sqlite_cache_kib: u32 = 256 * 1024;
const sqlite_filename = "index.sqlite";
const private_directory_permissions: Io.Dir.Permissions = .fromMode(0o700);

const usage =
    \\Usage: write-bench [--engine store|full|sqlite] [--paths N] [--batches N]
    \\                   [--pattern hot|scatter] [--dir PATH]
    \\
    \\Measure N deterministic batches of 1024 durable changes with testingx.
    \\The write and fresh-reopen suites each run exactly once (1x). Setup,
    \\closure, digest verification and cleanup are outside those measurements.
    \\Only synthetic data in a secure, exclusive fresh temporary directory is used.
    \\SQLite uses WAL, FULL durability and a 256 MiB cache. Bulk load is one transaction
    \\followed by an untimed setup checkpoint. Write timing includes the final checkpoint;
    \\reopen timing excludes the full digest scan. SQLite's journal_bytes are the logical
    \\journal-encoded input, not measured SQLite writes.
    \\
    \\Options:
    \\  --engine store|full|sqlite  Overlay store, full checkpoints, or SQLite
    \\                              (default store).
    \\  --paths N             Initial synthetic paths (default 1000000).
    \\  --batches N           Sustained write batches (default 320).
    \\  --pattern hot|scatter 4096 hot paths or a coprime-stride permutation
    \\                        (default scatter).
    \\  --dir PATH            Parent for the fresh temporary directory (default /tmp).
    \\  -h, --help            Show this help.
    \\
;

const Engine = enum { store, full, sqlite };
const Pattern = enum { hot, scatter };
const Operation = enum { edit, tombstone, remove };

const Config = struct {
    engine: Engine = .store,
    paths: u32 = default_paths,
    batches: u32 = default_batches,
    pattern: Pattern = .scatter,
    parent_path: []const u8 = "/tmp",
    help: bool = false,
};

const Stats = struct {
    journal_bytes: u64 = 0,
    base_bytes: u64 = 0,
    overlay_bytes: u64 = 0,
    checkpoints: u64 = 0,
    rebases: u64 = 0,

    fn since(self: Stats, initial: Stats) Stats {
        return .{
            .journal_bytes = self.journal_bytes - initial.journal_bytes,
            .base_bytes = self.base_bytes - initial.base_bytes,
            .overlay_bytes = self.overlay_bytes - initial.overlay_bytes,
            .checkpoints = self.checkpoints - initial.checkpoints,
            .rebases = self.rebases - initial.rebases,
        };
    }
};

const Workload = struct {
    paths: u32,
    batches: u32,
    changes: []Change,
    record_sizes: []u32,
    last_changes: []u32,

    fn batch(self: *const Workload, index: u32) []const Change {
        const start: usize = @as(usize, index) * batch_changes;
        return self.changes[start..][0..batch_changes];
    }

    fn recordSize(self: *const Workload, index: u32) u32 {
        return self.record_sizes[@intCast(index)];
    }
};

const Full = struct {
    index: Index,
    file: ?Io.File = null,
    stats: Stats = .{},

    fn deinit(self: *Full, io: Io) void {
        if (self.file) |file| file.close(io);
        self.index.deinit();
        self.* = undefined;
    }

    fn apply(self: *Full, io: Io, dir: Io.Dir, gpa: Allocator, changes: []const Change) !void {
        checkpoint.apply(io, self.file.?, gpa, &self.index, changes) catch |err| {
            if (err != error.CheckpointRequired) return err;
            try self.replace(io, dir, gpa);
            try checkpoint.apply(io, self.file.?, gpa, &self.index, changes);
        };
    }

    fn replace(self: *Full, io: Io, dir: Io.Dir, gpa: Allocator) !void {
        self.file.?.close(io);
        self.file = null;
        try checkpoint.publish(io, dir, gpa, &self.index);

        // Measure the published file rather than estimating its encoded size.
        const actual_bytes = (try dir.statFile(io, checkpoint.filename, .{})).size;
        self.stats.base_bytes += actual_bytes;
        self.stats.checkpoints += 1;
        self.stats.rebases += 1;

        self.index.deinit();
        self.index = .init(gpa);
        self.file = try checkpoint.open(io, dir, gpa, &self.index);
    }
};

const SqliteBackend = struct {
    db: Sqlite,
    checkpoints: u64 = 0,

    fn finishWrite(self: *SqliteBackend) !void {
        try self.db.checkpoint();
        self.checkpoints += 1;
    }
};

const Backend = union(Engine) {
    store: Store,
    full: Full,
    sqlite: SqliteBackend,

    fn deinit(self: *Backend, io: Io) void {
        switch (self.*) {
            .store => |*store| store.deinit(),
            .full => |*full| full.deinit(io),
            .sqlite => |*sqlite| sqlite.db.deinit(),
        }
        self.* = undefined;
    }

    fn apply(self: *Backend, io: Io, dir: Io.Dir, gpa: Allocator, changes: []const Change) !void {
        switch (self.*) {
            .store => |*store| try store.apply(changes),
            .full => |*full| try full.apply(io, dir, gpa, changes),
            .sqlite => |*sqlite| try sqlite.db.apply(changes),
        }
    }

    fn finishWrite(self: *Backend) !void {
        switch (self.*) {
            .store, .full => {},
            .sqlite => |*sqlite| try sqlite.finishWrite(),
        }
    }

    fn digest(self: *Backend) !Checksum {
        switch (self.*) {
            .store => |*store| return indexDigest(store.view()),
            .full => |*full| return indexDigest(&full.index),
            .sqlite => |*sqlite| {
                var result: Checksum = .empty;
                try sqlite.db.scan("", result.visitor());
                return result;
            },
        }
    }

    fn stats(self: *const Backend, journal_bytes: u64) Stats {
        return switch (self.*) {
            .store => |*store| .{
                .journal_bytes = store.stats.journal_bytes,
                .base_bytes = store.stats.base_bytes,
                .overlay_bytes = store.stats.overlay_bytes,
                .checkpoints = store.stats.checkpoints,
                .rebases = store.stats.rebases,
            },
            .full => |*full| blk: {
                var result = full.stats;
                result.journal_bytes = journal_bytes;
                break :blk result;
            },
            .sqlite => |*sqlite| .{
                .journal_bytes = journal_bytes,
                .checkpoints = sqlite.checkpoints,
            },
        };
    }

    fn diskBytes(self: *Backend, io: Io, dir: Io.Dir) !u64 {
        return switch (self.*) {
            .store => |*store| store.bytes(),
            .full => (try dir.statFile(io, checkpoint.filename, .{})).size,
            .sqlite => sqliteDiskBytes(io, dir),
        };
    }
};

const RunDirectory = struct {
    parent: Io.Dir,
    dir: Io.Dir,
    name: []const u8,
    path: []const u8,

    fn deinit(self: *RunDirectory, io: Io) void {
        self.dir.close(io);
        self.parent.deleteTree(io, self.name) catch |err| {
            stdio.err.print("write-bench: temp cleanup failed: {s}\n", .{@errorName(err)});
        };
        self.parent.close(io);
        self.* = undefined;
    }
};

const Context = struct {
    config: Config,
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    run_path: []const u8,
    dir: Io.Dir,
    workload: Workload,
    backend: ?Backend = null,
    reopened: ?Backend = null,
    initial_stats: Stats = .{},
    stats: Stats = .{},
    journal_bytes: u64 = 0,
    current_journal_bytes: u64 = 0,
    expected_checkpoints: u64 = 0,
    worst_batch_ns: u64 = 0,
    applied_batches: u32 = 0,
};

var benchmark_context: *Context = undefined;

pub fn main(init: std.process.Init) u8 {
    defer stdio.flush();
    return run(init) catch |err| {
        stdio.err.print("write-bench: {s}\n", .{@errorName(err)});
        return 1;
    };
}

fn run(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    var args: cli.Args = .init(init.minimal.args);
    defer args.deinit();
    const config = try parseArgs(&args);
    if (config.help) {
        stdio.out.writeAll(usage);
        return 0;
    }
    return execute(init, config, arena);
}

fn parseArgs(args: *cli.Args) !Config {
    var config: Config = .{};
    while (args.next()) |token| switch (token) {
        .positional => return error.UnexpectedPositional,
        .option => |option| try parseOption(args, &config, option),
    };
    return config;
}

fn parseOption(args: *cli.Args, config: *Config, option: cli.Option) !void {
    if (option.isSwitch("help", 'h')) {
        config.help = true;
        return;
    }
    if (option.isLong("engine")) {
        const raw = args.takeValue(option) orelse return error.MissingValue;
        config.engine = cli.parse(Engine, raw) catch return error.InvalidEngine;
        return;
    }
    if (option.isLong("pattern")) {
        const raw = args.takeValue(option) orelse return error.MissingValue;
        config.pattern = cli.parse(Pattern, raw) catch return error.InvalidPattern;
        return;
    }
    if (option.isLong("paths")) {
        const raw = args.takeValue(option) orelse return error.MissingValue;
        config.paths = cli.parse(u32, raw) catch return error.InvalidPaths;
        if (config.paths == 0) return error.InvalidPaths;
        return;
    }
    if (option.isLong("batches")) {
        const raw = args.takeValue(option) orelse return error.MissingValue;
        config.batches = cli.parse(u32, raw) catch return error.InvalidBatches;
        if (config.batches == 0) return error.InvalidBatches;
        return;
    }
    if (option.isLong("dir")) {
        const raw = args.takeValue(option) orelse return error.MissingValue;
        if (raw.len == 0) return error.InvalidDirectory;
        config.parent_path = raw;
        return;
    }
    return error.UnknownOption;
}

fn createRunDirectory(io: Io, arena: Allocator, parent_path: []const u8) !RunDirectory {
    const parent = try Io.Dir.cwd().openDir(io, parent_path, .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
    errdefer parent.close(io);

    var random_bytes: [16]u8 = undefined;
    try io.randomSecure(&random_bytes);
    const suffix = fmt.bytesToHex(random_bytes, .lower);
    const name = try arena.print("syncomatic-write-bench-{s}", .{&suffix});
    // mkdir is exclusive, and owner-only permissions protect the fresh files.
    try parent.createDir(io, name, private_directory_permissions);
    errdefer parent.deleteTree(io, name) catch |err| {
        stdio.err.print("write-bench: temp cleanup failed: {s}\n", .{@errorName(err)});
    };

    const dir = try parent.openDir(io, name, .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = false,
    });
    errdefer dir.close(io);
    var path_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const path_len = try dir.realPath(io, &path_buffer);
    const path = try arena.dupe(u8, path_buffer[0..path_len]);
    return .{ .parent = parent, .dir = dir, .name = name, .path = path };
}

fn execute(init: std.process.Init, config: Config, arena: Allocator) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    var run_directory = try createRunDirectory(io, arena, config.parent_path);
    defer run_directory.deinit(io);
    const dir = run_directory.dir;

    const workload = try buildWorkload(arena, config);
    var ctx: Context = .{
        .config = config,
        .io = io,
        .gpa = gpa,
        .arena = arena,
        .run_path = run_directory.path,
        .dir = dir,
        .workload = workload,
        .backend = try createBackend(io, dir, gpa, arena, config, run_directory.path),
    };
    defer {
        if (ctx.backend) |*backend| backend.deinit(io);
        if (ctx.reopened) |*backend| backend.deinit(io);
    }
    ctx.initial_stats = ctx.backend.?.stats(0);

    const initial = try ctx.backend.?.digest();
    const expected_initial = try traceDigest(config.paths, null);
    if (!equalDigests(initial, expected_initial)) return error.InitialDigestMismatch;
    stdio.out.print(
        "engine={s} pattern={s} run_dir={s} initial_entries={d} initial_digest=0x{x:0>16}\n",
        .{
            @tagName(config.engine), @tagName(config.pattern), run_directory.path,
            initial.count,           initial.finish(),
        },
    );

    benchmark_context = &ctx;
    if (!try runWriteSuite(arena, io, config)) return error.BenchmarkFailed;
    const live = try ctx.backend.?.digest();
    const reference = try traceDigest(config.paths, workload.last_changes);

    // Close the writer before reopening to release Store's lock and SQLite's WAL.
    ctx.backend.?.deinit(io);
    ctx.backend = null;
    if (!try runReopenSuite(arena, io, config)) return error.BenchmarkFailed;
    const reopened = try ctx.reopened.?.digest();
    const disk_bytes = try ctx.reopened.?.diskBytes(io, dir);

    printResult(&ctx, live, reopened, reference, disk_bytes);
    if (!equalDigests(live, reference)) return error.LiveDigestMismatch;
    if (!equalDigests(reopened, live)) return error.ReopenDigestMismatch;
    try verifyRollovers(config, ctx.stats);
    return 0;
}

fn createBackend(
    io: Io,
    dir: Io.Dir,
    gpa: Allocator,
    arena: Allocator,
    config: Config,
    run_path: []const u8,
) !Backend {
    return switch (config.engine) {
        .store => blk: {
            var initial = try loadInitial(gpa, config.paths);
            defer initial.deinit();
            const store: Store = try .create(io, dir, gpa, &initial);
            break :blk .{ .store = store };
        },
        .full => blk: {
            {
                var initial = try loadInitial(gpa, config.paths);
                defer initial.deinit();
                try checkpoint.publish(io, dir, gpa, &initial);
            }
            var full: Full = .{ .index = .init(gpa) };
            errdefer full.deinit(io);
            full.file = try checkpoint.open(io, dir, gpa, &full.index);
            break :blk .{ .full = full };
        },
        .sqlite => blk: {
            const database = try createSqlite(arena, run_path, config.paths);
            break :blk .{ .sqlite = .{ .db = database } };
        },
    };
}

fn reopenBackend(ctx: *Context) !Backend {
    return switch (ctx.config.engine) {
        .store => .{ .store = try Store.open(ctx.io, ctx.dir, ctx.gpa) },
        .full => blk: {
            var full: Full = .{ .index = .init(ctx.gpa) };
            errdefer full.deinit(ctx.io);
            full.file = try checkpoint.open(ctx.io, ctx.dir, ctx.gpa, &full.index);
            break :blk .{ .full = full };
        },
        .sqlite => blk: {
            const database = try openSqliteAt(ctx.arena, ctx.run_path);
            break :blk .{ .sqlite = .{ .db = database } };
        },
    };
}

fn createSqlite(arena: Allocator, run_path: []const u8, paths: u32) !Sqlite {
    var database = try openSqliteAt(arena, run_path);
    errdefer database.deinit();
    try database.begin();
    var path_buffer: [path_buffer_size]u8 = undefined;
    var path_index: u32 = 0;
    while (path_index < paths) : (path_index += 1) {
        const path = trace.path(&path_buffer, path_index);
        try database.append(path, .{
            trace.initial(path_index, 0),
            trace.initial(path_index, 1),
            trace.initial(path_index, 2),
        });
    }
    try database.commit();
    try database.checkpoint();
    return database;
}

fn openSqliteAt(arena: Allocator, run_path: []const u8) !Sqlite {
    const path = try arena.printSentinel("{s}/{s}", .{ run_path, sqlite_filename }, 0);
    var database: Sqlite = try .init(path);
    errdefer database.deinit();
    try database.setCacheKiB(sqlite_cache_kib);
    return database;
}

fn sqliteDiskBytes(io: Io, dir: Io.Dir) !u64 {
    const database = try dir.statFile(io, sqlite_filename, .{ .follow_symlinks = false });
    // The shared-memory file is transient coordination state, not durable data.
    const wal = try fileSizeIfPresent(io, dir, sqlite_filename ++ "-wal");
    if (wal > maxInt(u64) - database.size) return error.DiskSizeOverflow;
    return database.size + wal;
}

fn fileSizeIfPresent(io: Io, dir: Io.Dir, filename: []const u8) !u64 {
    const stat = dir.statFile(io, filename, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return 0;
        return err;
    };
    return stat.size;
}

fn loadInitial(gpa: Allocator, paths: u32) !Index {
    var index: Index = .init(gpa);
    errdefer index.deinit();
    var path_buffer: [path_buffer_size]u8 = undefined;
    var path_index: u32 = 0;
    while (path_index < paths) : (path_index += 1) {
        const path = trace.path(&path_buffer, path_index);
        try index.append(path, .{
            trace.initial(path_index, 0),
            trace.initial(path_index, 1),
            trace.initial(path_index, 2),
        });
    }
    return index;
}

fn buildWorkload(arena: Allocator, config: Config) !Workload {
    const total_64 = @as(u64, config.batches) * batch_changes;
    if (total_64 > maxInt(u32)) return error.WorkloadTooLarge;
    const total: u32 = @intCast(total_64);
    const path_buffers = try arena.alloc([path_buffer_size]u8, @intCast(total));
    const changes = try arena.alloc(Change, @intCast(total));
    const record_sizes = try arena.alloc(u32, @intCast(config.batches));
    const last_changes = try arena.alloc(u32, @intCast(@as(u64, config.paths) * device_count));
    @memset(last_changes, 0);

    const stride = scatterStride(config.paths);
    var ordinal: u32 = 0;
    while (ordinal < total) : (ordinal += 1) {
        const path_index = pathIndex(config.pattern, config.paths, ordinal, stride);
        const device: u8 = @intCast(ordinal % device_count);
        const path = trace.path(&path_buffers[@intCast(ordinal)], path_index);
        changes[@intCast(ordinal)] = .{
            .path = path,
            .device = device,
            .value = changeValue(path_index, device, ordinal),
        };
        const model_index: usize = @intCast(@as(u64, path_index) * device_count + device);
        last_changes[model_index] = ordinal + 1;
    }

    var batch_index: u32 = 0;
    while (batch_index < config.batches) : (batch_index += 1) {
        const start: usize = @as(usize, batch_index) * batch_changes;
        record_sizes[@intCast(batch_index)] = try journal.encodedSize(
            changes[start..][0..batch_changes],
        );
    }
    return .{
        .paths = config.paths,
        .batches = config.batches,
        .changes = changes,
        .record_sizes = record_sizes,
        .last_changes = last_changes,
    };
}

fn pathIndex(pattern: Pattern, paths: u32, ordinal: u32, stride: u32) u32 {
    return switch (pattern) {
        .hot => ordinal % @min(paths, hot_paths),
        .scatter => @intCast((@as(u64, ordinal) * stride) % paths),
    };
}

fn scatterStride(paths: u32) u32 {
    var stride = scatter_stride;
    while (math.gcd(paths, stride) != 1) : (stride += 1) {}
    return stride;
}

fn changeValue(path_index: u32, device: u8, ordinal: u32) ?Entry {
    const round: u32 = @intCast(@as(u64, ordinal) / batch_changes);
    var entry = trace.edit(path_index, device, round);
    return switch (operation(ordinal)) {
        .edit => entry,
        .tombstone => blk: {
            entry.revision.deleted = true;
            entry.revision.size = 0;
            entry.revision.mode = 0;
            break :blk entry;
        },
        .remove => null,
    };
}

fn operation(ordinal: u32) Operation {
    return switch (ordinal % 16) {
        0 => .remove,
        1 => .tombstone,
        else => .edit,
    };
}

fn runWriteSuite(arena: Allocator, io: Io, config: Config) !bool {
    const name = try arena.print("Write/{s}/{s}", .{
        @tagName(config.engine),
        @tagName(config.pattern),
    });
    return runSuite(arena, io, name, benchmarkWrite, true);
}

fn runReopenSuite(arena: Allocator, io: Io, config: Config) !bool {
    const name = try arena.print("Reopen/{s}/{s}", .{
        @tagName(config.engine),
        @tagName(config.pattern),
    });
    return runSuite(arena, io, name, benchmarkReopen, false);
}

fn runSuite(
    arena: Allocator,
    io: Io,
    name: []const u8,
    function: testingx.Function,
    emit_environment: bool,
) !bool {
    var suite: testingx.B = .init(arena, io, .{
        .benchtime = .{ .count = 1 },
        .count = 1,
        .parallelism = 1,
        .emit_environment = emit_environment,
        .writer = stdio.out.writer(),
    });
    defer suite.deinit();
    try suite.add(name, function);
    return suite.finish();
}

fn benchmarkWrite(b: *testingx.B) !void {
    const ctx = benchmark_context;
    while (try b.loop()) {
        if (ctx.applied_batches != 0) return error.UnexpectedBenchmarkRepeat;
        var timer: testingx.Timer = .start(ctx.io);
        var batch_index: u32 = 0;
        while (batch_index < ctx.config.batches) : (batch_index += 1) {
            timer.reset();
            const changes = ctx.workload.batch(batch_index);
            const record_size: u64 = ctx.workload.recordSize(batch_index);
            if (record_size > checkpoint.suffix_size_max - ctx.current_journal_bytes) {
                ctx.expected_checkpoints += 1;
                ctx.current_journal_bytes = 0;
            }
            try ctx.backend.?.apply(ctx.io, ctx.dir, ctx.gpa, changes);
            ctx.worst_batch_ns = @max(ctx.worst_batch_ns, timer.read());
            ctx.current_journal_bytes += record_size;
            ctx.journal_bytes += record_size;
            ctx.applied_batches += 1;
        }
        try ctx.backend.?.finishWrite();
    }
    if (ctx.applied_batches != ctx.config.batches) return error.IncompleteWorkload;
    ctx.stats = ctx.backend.?.stats(ctx.journal_bytes).since(ctx.initial_stats);
    if (ctx.stats.journal_bytes != ctx.journal_bytes) return error.JournalByteMismatch;
    if (ctx.config.engine == .sqlite) {
        if (ctx.stats.checkpoints != 1) return error.CheckpointCountMismatch;
    } else {
        if (ctx.stats.checkpoints != ctx.expected_checkpoints) return error.CheckpointCountMismatch;
        if (ctx.stats.rebases > ctx.stats.checkpoints) return error.InvalidRebaseCount;
    }
    try reportStats(b, ctx.config.engine, ctx.stats, ctx.worst_batch_ns);
}

fn benchmarkReopen(b: *testingx.B) !void {
    const ctx = benchmark_context;
    while (try b.loop()) {
        if (ctx.reopened != null) return error.UnexpectedBenchmarkRepeat;
        ctx.reopened = try reopenBackend(ctx);
    }
    if (ctx.reopened == null) return error.MissingReopen;
}

fn reportStats(b: *testingx.B, engine: Engine, stats: Stats, worst_batch_ns: u64) !void {
    try b.reportMetric(@floatFromInt(worst_batch_ns), "worst_batch_ns");
    try b.reportMetric(@floatFromInt(stats.journal_bytes), "journal_bytes");
    if (engine == .sqlite) {
        try b.reportMetric(@floatFromInt(stats.checkpoints), "checkpoints");
        return;
    }
    try b.reportMetric(@floatFromInt(stats.base_bytes), "base_bytes");
    try b.reportMetric(@floatFromInt(stats.overlay_bytes), "overlay_bytes");
    try b.reportMetric(@floatFromInt(stats.checkpoints), "checkpoints");
    try b.reportMetric(@floatFromInt(stats.rebases), "rebases");
}

fn indexDigest(index: *const Index) Checksum {
    var result: Checksum = .empty;
    index.scan("", result.visitor());
    return result;
}

fn traceDigest(paths: u32, last_changes: ?[]const u32) !Checksum {
    var result: Checksum = .empty;
    var path_buffer: [path_buffer_size]u8 = undefined;
    var path_index: u32 = 0;
    while (path_index < paths) : (path_index += 1) {
        const path = trace.path(&path_buffer, path_index);
        for (0..device_count) |device_index| {
            const device: u8 = @intCast(device_index);
            const model_index: usize = @intCast(@as(u64, path_index) * device_count + device);
            const last = if (last_changes) |stamps| stamps[model_index] else 0;
            const value = if (last == 0)
                trace.initial(path_index, device)
            else
                changeValue(path_index, device, last - 1);
            if (value) |entry| result.add(path, device, &entry);
        }
    }
    return result;
}

fn equalDigests(a: Checksum, b: Checksum) bool {
    return a.count == b.count and a.finish() == b.finish();
}

fn printSqliteResult(
    ctx: *const Context,
    live: Checksum,
    reopened: Checksum,
    reference: Checksum,
    disk_bytes: u64,
) void {
    stdio.out.print(
        "engine=sqlite pattern={s} paths={d} batches={d} changes={d} journal_bytes={d} " ++
            "sqlite_journal_mode=WAL sqlite_synchronous=FULL sqlite_cache_kib={d} " ++
            "journal_bytes_kind=logical_input_denominator actual_write_bytes=unmeasured " ++
            "base_bytes=unmeasured overlay_bytes=unmeasured replacement_bytes=unmeasured " ++
            "checkpoints={d} rebases=not_applicable final_disk_bytes={d} " ++
            "final_disk_scope=main_plus_wal worst_batch_ns={d}\n",
        .{
            @tagName(ctx.config.pattern), ctx.config.paths,  ctx.config.batches,
            ctx.workload.changes.len,     ctx.journal_bytes, sqlite_cache_kib,
            ctx.stats.checkpoints,        disk_bytes,        ctx.worst_batch_ns,
        },
    );
    stdio.out.writeAll(
        "timing=write_includes_final_checkpoint reopen_excludes_digest_scan " ++
            "worst_batch_excludes_final_checkpoint\n",
    );
    printDigests(live, reopened, reference);
}

fn printResult(
    ctx: *const Context,
    live: Checksum,
    reopened: Checksum,
    reference: Checksum,
    disk_bytes: u64,
) void {
    if (ctx.config.engine == .sqlite) {
        printSqliteResult(ctx, live, reopened, reference, disk_bytes);
        return;
    }
    const stats = ctx.stats;
    const replacement_bytes = stats.base_bytes + stats.overlay_bytes;
    stdio.out.print(
        "engine={s} pattern={s} paths={d} batches={d} changes={d} " ++
            "journal_bytes={d} base_bytes={d} overlay_bytes={d} replacement_bytes={d} " ++
            "checkpoints={d} rebases={d} final_disk_bytes={d} worst_batch_ns={d}\n",
        .{
            @tagName(ctx.config.engine), @tagName(ctx.config.pattern), ctx.config.paths,
            ctx.config.batches,          ctx.workload.changes.len,     stats.journal_bytes,
            stats.base_bytes,            stats.overlay_bytes,          replacement_bytes,
            stats.checkpoints,           stats.rebases,                disk_bytes,
            ctx.worst_batch_ns,
        },
    );
    printDigests(live, reopened, reference);
}

fn printDigests(live: Checksum, reopened: Checksum, reference: Checksum) void {
    stdio.out.print(
        "live_entries={d} live_digest=0x{x:0>16} reopened_entries={d} " ++
            "reopened_digest=0x{x:0>16} reference_entries={d} reference_digest=0x{x:0>16}\n",
        .{
            live.count,      live.finish(),      reopened.count, reopened.finish(),
            reference.count, reference.finish(),
        },
    );
}

fn verifyRollovers(config: Config, stats: Stats) !void {
    if (config.engine != .store) return;
    if (config.pattern == .hot and stats.rebases != 0) return error.UnexpectedRebase;
    if (config.pattern != .scatter or config.paths != default_paths) return;
    if (config.batches >= 320 and stats.rebases < 1) return error.MissingRebase;
    if (config.batches >= 768 and stats.rebases < 2) return error.MissingSecondRebase;
}

test "arguments select the sustained workload" {
    var args: cli.Args = .fromSlice(&.{
        "--engine=sqlite",
        "--paths",
        "4096",
        "--batches=768",
        "--pattern",
        "hot",
        "--dir=/tmp",
    });
    defer args.deinit();
    const config = try parseArgs(&args);
    try testing.expectEqual(Engine.sqlite, config.engine);
    try testing.expectEqual(@as(u32, 4096), config.paths);
    try testing.expectEqual(@as(u32, 768), config.batches);
    try testing.expectEqual(Pattern.hot, config.pattern);
    try testing.expectEqualStrings("/tmp", config.parent_path);
}

test "arguments reject invalid values" {
    var paths: cli.Args = .fromSlice(&.{"--paths=0"});
    defer paths.deinit();
    try testing.expectError(error.InvalidPaths, parseArgs(&paths));

    var batches: cli.Args = .fromSlice(&.{"--batches=0"});
    defer batches.deinit();
    try testing.expectError(error.InvalidBatches, parseArgs(&batches));

    var directory: cli.Args = .fromSlice(&.{"--dir="});
    defer directory.deinit();
    try testing.expectError(error.InvalidDirectory, parseArgs(&directory));

    var unknown: cli.Args = .fromSlice(&.{"--benchtime=1x"});
    defer unknown.deinit();
    try testing.expectError(error.UnknownOption, parseArgs(&unknown));
}

test "scatter visits every path before repeating and hot stays bounded" {
    const paths: u32 = 64;
    const stride = scatterStride(paths);
    try testing.expectEqual(@as(u32, 1), math.gcd(paths, stride));
    var seen: [paths]u32 = @splat(0);
    var ordinal: u32 = 0;
    while (ordinal < paths) : (ordinal += 1) {
        const index = pathIndex(.scatter, paths, ordinal, stride);
        seen[index] += 1;
    }
    for (seen) |count| try testing.expectEqual(@as(u32, 1), count);
    try testing.expectEqual(
        pathIndex(.scatter, paths, 0, stride),
        pathIndex(.scatter, paths, paths, stride),
    );
    try testing.expectEqual(@as(u32, 0), pathIndex(.hot, default_paths, 0, stride));
    try testing.expectEqual(@as(u32, 0), pathIndex(.hot, default_paths, hot_paths, stride));
}

test "workload mixes edits, tombstones and removals" {
    try testing.expect(changeValue(7, 0, 0) == null);
    const tombstone = changeValue(7, 1, 1) orelse return error.TestUnexpectedResult;
    try testing.expect(tombstone.revision.deleted);
    try testing.expectEqual(@as(u64, 0), tombstone.revision.size);
    const edited = changeValue(7, 2, 2) orelse return error.TestUnexpectedResult;
    try testing.expect(!edited.revision.deleted);
    try testing.expectEqual(trace.edit(7, 2, 0).sequence, edited.sequence);
}
