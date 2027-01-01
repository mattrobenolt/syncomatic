//! Reproducible benchmark for the SQLite and journal/index backends.
//!
//! Each process builds the same deterministic synthetic dataset in a fresh
//! temporary directory, verifies the initial full scan against the trace
//! model, measures warm scans, prefix scans before and after sparse edits,
//! point reads, and fixed-size durable transactions with testingx's benchmark
//! engine, then reports file sizes and a final checksum before removing the
//! directory.

const std = @import("std");
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const StaticStringMap = std.StaticStringMap;
const testing = std.testing;

const cli = @import("cli");
const stdx = @import("stdx");
const stdio = stdx.stdio;
const testingx = @import("testingx");

const Checksum = @import("bench_checksum.zig").Checksum;
const checkpoint = @import("checkpoint.zig");
const Index = @import("Index.zig");
const journal = @import("journal.zig");
const snapshot = @import("snapshot.zig");
const Sqlite = @import("Sqlite.zig");
const trace = @import("trace.zig");
const types = @import("types.zig");

const device_count = 3;
const default_paths: u32 = 100_000;
const prefix_path_count: u32 = 64;
const edit_path_count: u32 = 64;
const durable_transactions: u64 = 64;
const sparse_stride: u32 = 100; // 1% of paths get one fixed edit.
const sparse_edit_round: u32 = 0;
const durable_edit_round: u32 = 1;
const final_edit_round: u32 = 2;
const max_point_samples: u32 = 1024;
const journal_batch_paths: u32 = 341; // 341 paths * 3 devices = 1023 changes.
const journal_batch_changes: u32 = 1024;
const journal_filename = "index.log";
const database_filename = "index.sqlite";
const sample_seed: u64 = 0x9E37_79B9_7F4A_7C15;
const sqlite_cache_kib: u32 = 262_144;
// At this cap the 1% sparse edit suffix is 8,301,568 bytes, below 8 MiB.
const checkpoint_paths_max: u32 = 5_000_000;

const usage =
    \\Usage: index-bench [--engine sqlite|index] [--paths N] [testingx options]
    \\
    \\Compare the SQLite and journal/index backends on the same synthetic trace.
    \\Each process creates and deletes its own temporary directory.
    \\
    \\Options:
    \\  --engine sqlite|index   Backend to measure (default: sqlite).
    \\  --paths N               Synthetic paths to create, at least 64 (default: 100000).
    \\  --recover               Initial load, then one fixed 1x journal recover+compact
    \\                          or SQLite reopen+scan; verify and report the digest.
    \\  --checkpoint            With --recover: index publish/reopen with a sparse
    \\                          suffix, or SQLite load, sparse edits, reopen+scan.
    \\  -h, --help              Show this help.
    \\
    \\testingx benchmark options:
    \\  -t, --benchtime D       Duration per benchmark, or Nx iterations (default 1s).
    \\  -c, --count N           Repeat every benchmark N times (default 1).
    \\  -f, --filter P          Run only benchmarks matching P.
    \\  -p, --parallelism N     Accepted; these benchmarks run serially.
    \\  --no-env, --jsonl, --cycles, --config K=V, --disasm P
    \\
    \\Normal suites pass testingx options through; the durable suite overrides
    \\--benchtime with a fixed 64 measured transactions per repeat. --recover
    \\runs one fixed 1x task and ignores --benchtime, --count, --filter,
    \\--parallelism and --disasm. --checkpoint requires --recover and caps
    \\--paths at 5000000 so the sparse suffix stays under 8 MiB.
    \\
;

const Engine = enum { sqlite, index };

const CliOptions = struct {
    engine: Engine = .sqlite,
    paths: u32 = default_paths,
    recover: bool = false,
    checkpoint: bool = false,
    help: bool = false,
    bench_args: std.ArrayList([]const u8) = .empty,
};

const IndexStore = struct {
    index: Index,
    journal: Io.File,
};

const Store = union(Engine) {
    sqlite: Sqlite,
    index: IndexStore,

    fn deinit(self: *Store, io: Io) void {
        switch (self.*) {
            .sqlite => |*sqlite| sqlite.deinit(),
            .index => |*index_store| {
                index_store.journal.close(io);
                index_store.index.deinit();
            },
        }
        self.* = undefined;
    }

    fn append(self: *Store, path: []const u8, entries: [device_count]?types.Entry) !void {
        switch (self.*) {
            .sqlite => |*sqlite| try sqlite.append(path, entries),
            .index => |*index_store| try index_store.index.append(path, entries),
        }
    }

    fn get(self: *Store, path: []const u8, device: u8) !?types.Entry {
        return switch (self.*) {
            .sqlite => |*sqlite| try sqlite.get(path, device),
            .index => |*index_store| index_store.index.get(path, device),
        };
    }

    fn scan(self: *Store, prefix: []const u8, visit: types.Visit) !void {
        switch (self.*) {
            .sqlite => |*sqlite| try sqlite.scan(prefix, visit),
            .index => |*index_store| index_store.index.scan(prefix, visit),
        }
    }

    fn applyDurable(
        self: *Store,
        gpa: Allocator,
        io: Io,
        changes: []const types.Change,
    ) !void {
        switch (self.*) {
            .sqlite => |*sqlite| try sqlite.apply(changes),
            .index => |*index_store| {
                try journal.append(gpa, io, index_store.journal, changes);
                try index_store.index.apply(changes);
            },
        }
    }
};

const Sample = struct {
    path: [128]u8 = undefined,
    path_len: u32 = 0,
    device: u8 = 0,

    fn slice(self: *const Sample) []const u8 {
        return self.path[0..@intCast(self.path_len)];
    }
};

const Context = struct {
    paths: u32,
    io: Io,
    gpa: Allocator,
    store: Store,
    prefix_buf: [128]u8 = undefined,
    prefix_len: u32 = 0,
    samples: []Sample = &.{},
    sample_count: u32 = 0,
    changes: []types.Change = &.{},
    durable_sequences: []u64 = &.{},
    durable_step: u64 = 0,

    fn prefix(self: *const Context) []const u8 {
        return self.prefix_buf[0..@intCast(self.prefix_len)];
    }
};

const Stats = struct {
    database_bytes: u64,
    log_bytes: u64,
};

var benchmark_context: *Context = undefined;

pub fn main(init: std.process.Init) u8 {
    defer stdio.flush();
    return run(init) catch |err| {
        stdio.err.print("index-bench: {s}\n", .{@errorName(err)});
        return 1;
    };
}

fn run(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    var args: cli.Args = .init(init.minimal.args);
    defer args.deinit();

    var parsed: CliOptions = parseArgs(arena, &args) catch |err| {
        stdio.err.print("index-bench: {s}\n", .{@errorName(err)});
        stdio.err.writeAll(usage);
        return 2;
    };
    if (parsed.help) {
        stdio.out.writeAll(usage);
        return 0;
    }
    if (parsed.recover) return executeRecover(init, &parsed, arena);
    return execute(init, &parsed, arena);
}

fn execute(init: std.process.Init, parsed: *const CliOptions, arena: Allocator) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    const cwd: Io.Dir = .cwd();

    var random_bytes: [8]u8 = undefined;
    io.random(&random_bytes);
    const suffix = std.fmt.bytesToHex(random_bytes, .lower);
    const dir_path = try arena.print("/tmp/syncomatic-index-bench-{s}", .{&suffix});
    const dir = try cwd.createDirPathOpen(io, dir_path, .{});
    defer cwd.deleteTree(io, dir_path) catch |err| {
        stdio.err.print("index-bench: temp cleanup failed: {s}\n", .{@errorName(err)});
    };
    defer dir.close(io);

    const db_path = try arena.printSentinel("{s}/{s}", .{ dir_path, database_filename }, 0);
    var ctx: Context = .{
        .paths = parsed.paths,
        .io = io,
        .gpa = gpa,
        .store = undefined,
    };
    switch (parsed.engine) {
        .sqlite => ctx.store = .{ .sqlite = try openSqlite(db_path) },
        .index => ctx.store = .{ .index = .{
            .index = .init(gpa),
            .journal = try dir.createFile(io, journal_filename, .{ .read = true }),
        } },
    }
    defer ctx.store.deinit(io);

    try preparePrefix(&ctx);
    try prepareSamples(&ctx, arena);
    try prepareEdits(&ctx, arena);
    try loadStore(&ctx, arena);

    const initial = try verifyInitial(&ctx);
    stdio.out.print(
        "engine={s} paths={d} initial_checksum=0x{x:0>16} initial_entries={d}\n",
        .{ @tagName(parsed.engine), ctx.paths, initial.finish(), initial.count },
    );

    benchmark_context = &ctx;
    const reads_ok = try runReadSuite(arena, io, parsed.bench_args.items, parsed.engine);
    try applySparseEdits(&ctx, arena);
    const sparse_ok = try runSparseSuite(arena, io, parsed.bench_args.items);
    const durable_ok = try runDurableSuite(arena, io, parsed.bench_args.items);
    try applyFinalEdits(&ctx);
    const stats = try collectStats(&ctx, dir);
    const final = try scanChecksum(&ctx);
    const expected_final = traceFinalChecksum(ctx.paths);
    if (final.count != expected_final.count or final.finish() != expected_final.finish()) {
        return error.FinalChecksumMismatch;
    }
    stdio.out.print(
        "engine={s} database_bytes={d} log_bytes={d} final_checksum=0x{x:0>16} final_entries={d}\n",
        .{
            @tagName(parsed.engine),
            stats.database_bytes,
            stats.log_bytes,
            final.finish(),
            final.count,
        },
    );
    return if (reads_ok and sparse_ok and durable_ok) 0 else 1;
}

fn parseArgs(allocator: Allocator, args: *cli.Args) !CliOptions {
    var parsed: CliOptions = .{};
    try parsed.bench_args.append(allocator, "index-bench");
    while (args.next()) |token| switch (token) {
        .positional => return error.UnexpectedPositional,
        .option => |opt| try parseOption(allocator, args, &parsed, opt),
    };
    if (parsed.checkpoint and !parsed.recover) return error.InvalidCheckpoint;
    if (parsed.checkpoint and parsed.paths > checkpoint_paths_max) {
        return error.InvalidPaths;
    }
    return parsed;
}

fn parseOption(
    allocator: Allocator,
    args: *cli.Args,
    parsed: *CliOptions,
    opt: cli.Option,
) !void {
    if (opt.isLong("engine")) {
        const raw = args.takeValue(opt) orelse return error.MissingValue;
        parsed.engine = cli.parse(Engine, raw) catch return error.InvalidEngine;
        return;
    }
    if (opt.isLong("paths")) {
        const raw = args.takeValue(opt) orelse return error.MissingValue;
        const paths = cli.parse(u32, raw) catch return error.InvalidPaths;
        if (paths < prefix_path_count) return error.InvalidPaths;
        parsed.paths = paths;
        return;
    }
    if (opt.isSwitch("help", 'h')) {
        parsed.help = true;
        return;
    }
    if (opt.isSwitch("recover", null)) {
        parsed.recover = true;
        return;
    }
    if (opt.isSwitch("checkpoint", null)) {
        parsed.checkpoint = true;
        return;
    }
    try appendBenchOption(allocator, args, parsed, opt);
}

const bench_switches = StaticStringMap(void).initComptime(.{
    .{ "no-env", {} },
    .{ "jsonl", {} },
    .{ "cycles", {} },
});

const bench_values = StaticStringMap(void).initComptime(.{
    .{ "benchtime", {} },
    .{ "count", {} },
    .{ "filter", {} },
    .{ "parallelism", {} },
    .{ "config", {} },
    .{ "disasm", {} },
});

fn appendBenchOption(
    allocator: Allocator,
    args: *cli.Args,
    parsed: *CliOptions,
    opt: cli.Option,
) !void {
    return switch (opt.kind) {
        .long => appendLongBench(allocator, args, parsed, opt),
        .short => appendShortBench(allocator, args, parsed, opt),
    };
}

fn appendLongBench(
    allocator: Allocator,
    args: *cli.Args,
    parsed: *CliOptions,
    opt: cli.Option,
) !void {
    if (bench_switches.has(opt.name)) {
        if (opt.inline_value != null) return error.InvalidBenchOption;
        try parsed.bench_args.append(allocator, opt.text);
        return;
    }
    if (!bench_values.has(opt.name)) return error.UnknownOption;
    const value = args.takeValue(opt) orelse return error.MissingValue;
    const flag = try allocator.print("--{s}={s}", .{ opt.name, value });
    try parsed.bench_args.append(allocator, flag);
}

fn appendShortBench(
    allocator: Allocator,
    args: *cli.Args,
    parsed: *CliOptions,
    opt: cli.Option,
) !void {
    if (!opt.isShort('c') and !opt.isShort('t') and !opt.isShort('f') and !opt.isShort('p')) {
        return error.UnknownOption;
    }
    const value = args.takeValue(opt) orelse return error.MissingValue;
    const flag = try allocator.print("-{s}={s}", .{ opt.name, value });
    try parsed.bench_args.append(allocator, flag);
}

fn parseBenchOptions(allocator: Allocator, bench_args: []const []const u8) !testingx.bench.Options {
    var args: testingx.bench.SliceArgs = .init(bench_args);
    var options: testingx.bench.Options = try .parse(allocator, &args, .{});
    options.writer = stdio.out.writer();
    return options;
}

fn runReadSuite(
    allocator: Allocator,
    io: Io,
    bench_args: []const []const u8,
    engine: Engine,
) !bool {
    var options = try parseBenchOptions(allocator, bench_args);
    try addCacheMetadata(allocator, &options, engine);
    var suite: testingx.B = .init(allocator, io, options);
    defer suite.deinit();
    try suite.add("ScanWhole", benchmarkScanWhole);
    try suite.add("ScanPrefix64", benchmarkScanPrefix64);
    try suite.add("PointReadRandom", benchmarkPointReadRandom);
    return suite.finish();
}

fn runSparseSuite(allocator: Allocator, io: Io, bench_args: []const []const u8) !bool {
    var options = try parseBenchOptions(allocator, bench_args);
    options.emit_environment = false;
    var suite: testingx.B = .init(allocator, io, options);
    defer suite.deinit();
    try suite.add("ScanPrefix64AfterSparseEdits", benchmarkScanPrefix64);
    try suite.add("ScanDigestAfterSparseEdits", benchmarkScanDigestAfterSparseEdits);
    return suite.finish();
}

fn runDurableSuite(allocator: Allocator, io: Io, bench_args: []const []const u8) !bool {
    var options = try parseBenchOptions(allocator, bench_args);
    options.benchtime = .{ .count = durable_transactions };
    options.emit_environment = false;
    var suite: testingx.B = .init(allocator, io, options);
    defer suite.deinit();
    try suite.add("DurableTxn64", benchmarkDurableTxn64);
    return suite.finish();
}

fn benchmarkScanWhole(b: *testingx.B) !void {
    const ctx = benchmark_context;
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    const visit: types.Visit = .{ .context = @ptrCast(&sink), .callback = scanVisit };
    while (try b.loop()) {
        try ctx.store.scan("", visit);
    }
}

fn benchmarkScanPrefix64(b: *testingx.B) !void {
    const ctx = benchmark_context;
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    const visit: types.Visit = .{ .context = @ptrCast(&sink), .callback = scanVisit };
    while (try b.loop()) {
        try ctx.store.scan(ctx.prefix(), visit);
    }
}

fn benchmarkScanDigestAfterSparseEdits(b: *testingx.B) !void {
    const ctx = benchmark_context;
    while (try b.loop()) {
        var checksum: Checksum = .empty;
        try ctx.store.scan("", checksum.visitor());
        b.keepAlive(checksum.finish());
    }
}

fn benchmarkPointReadRandom(b: *testingx.B) !void {
    const ctx = benchmark_context;
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    var cursor: u32 = 0;
    while (try b.loop()) {
        const sample = &ctx.samples[cursor];
        const entry = try ctx.store.get(sample.slice(), sample.device) orelse {
            return error.MissingPointRead;
        };
        sink +%= entry.sequence +% entry.revision.version +% entry.revision.size;
        cursor += 1;
        if (cursor == ctx.sample_count) cursor = 0;
    }
}

fn benchmarkDurableTxn64(b: *testingx.B) !void {
    const ctx = benchmark_context;
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    while (try b.loop()) {
        const step = ctx.durable_step;
        ctx.durable_step +%= 1;
        for (ctx.changes, ctx.durable_sequences) |*change, base| {
            change.value.?.sequence = base +% step;
        }
        try ctx.store.applyDurable(ctx.gpa, ctx.io, ctx.changes);
        sink +%= step;
    }
}

fn scanVisit(
    context: *anyopaque,
    path: []const u8,
    device: u8,
    entry: *const types.Entry,
) void {
    const sink: *u64 = @ptrCast(@alignCast(context));
    // Touch every field so the callback cannot be narrowed to a subset.
    var weight: u64 = @intCast(path.len);
    weight +%= device;
    weight +%= entry.sequence;
    weight +%= entry.revision.version;
    weight +%= entry.revision.size;
    weight +%= @bitCast(entry.revision.mtime_ns);
    weight +%= entry.revision.mode;
    weight +%= @intFromBool(entry.revision.deleted);
    weight +%= entry.revision.block_hash[0];
    sink.* +%= weight;
}

fn preparePrefix(ctx: *Context) !void {
    var first_buf: [128]u8 = undefined;
    const first = trace.path(&first_buf, 0);
    const slash = mem.findLast(u8, first, "/") orelse return error.InvalidTracePath;
    const length = slash + 1;
    @memcpy(ctx.prefix_buf[0..length], first[0..length]);
    ctx.prefix_len = @intCast(length);
}

fn prepareSamples(ctx: *Context, arena: Allocator) !void {
    const count = @min(ctx.paths, max_point_samples);
    const samples = try arena.alloc(Sample, @intCast(count));
    var index: u32 = 0;
    while (index < count) : (index += 1) {
        const sample = &samples[index];
        const path_index: u32 = @intCast(mix64(index ^ sample_seed) % ctx.paths);
        const wanted_device: u8 = @intCast(index % device_count);
        const device = if (trace.initial(path_index, wanted_device) != null) wanted_device else 0;
        const path = trace.path(&sample.path, path_index);
        sample.path_len = @intCast(path.len);
        sample.device = device;
    }
    ctx.samples = samples;
    ctx.sample_count = count;
}

fn prepareEdits(ctx: *Context, arena: Allocator) !void {
    const paths = try arena.alloc([128]u8, edit_path_count);
    const changes = try arena.alloc(types.Change, edit_path_count);
    const sequences = try arena.alloc(u64, edit_path_count);
    var index: u32 = 0;
    while (index < edit_path_count) : (index += 1) {
        const device: u8 = @intCast(index % device_count);
        const path = trace.path(&paths[index], index);
        const entry = trace.edit(index, device, durable_edit_round);
        sequences[index] = entry.sequence;
        changes[index] = .{
            .path = path,
            .device = device,
            .value = entry,
        };
    }
    ctx.changes = changes;
    ctx.durable_sequences = sequences;
}

fn mix64(input: u64) u64 {
    var value = input +% 0x9E37_79B9_7F4A_7C15;
    value = (value ^ (value >> 30)) *% 0xBF58_476D_1CE4_E5B9;
    value = (value ^ (value >> 27)) *% 0x94D0_49BB_1331_11EB;
    return value ^ (value >> 31);
}

fn initialEntries(index: u32) [device_count]?types.Entry {
    return .{ trace.initial(index, 0), trace.initial(index, 1), trace.initial(index, 2) };
}

fn loadStore(ctx: *Context, arena: Allocator) !void {
    switch (ctx.store) {
        .sqlite => |*sqlite| try loadSqlite(sqlite, ctx.paths),
        .index => |*index_store| try loadIndex(ctx, index_store, arena),
    }
}

fn loadSqlite(sqlite: *Sqlite, paths: u32) !void {
    var path_buf: [128]u8 = undefined;
    try sqlite.begin();
    var index: u32 = 0;
    while (index < paths) : (index += 1) {
        const path = trace.path(&path_buf, index);
        try sqlite.append(path, initialEntries(index));
    }
    try sqlite.commit();
    try sqlite.checkpoint();
}

fn loadIndex(ctx: *Context, index_store: *IndexStore, arena: Allocator) !void {
    try loadIndexInto(ctx.gpa, arena, ctx.io, &index_store.index, index_store.journal, ctx.paths);
}

fn loadIndexInto(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    index: *Index,
    journal_file: Io.File,
    paths_count: u32,
) !void {
    const paths = try arena.alloc([128]u8, journal_batch_paths);
    const changes = try arena.alloc(types.Change, journal_batch_changes);
    var start: u32 = 0;
    while (start < paths_count) {
        const batch = @min(journal_batch_paths, paths_count - start);
        const change_count = try loadIndexBatch(index, paths, changes, start, batch);
        try journal.append(gpa, io, journal_file, changes[0..change_count]);
        start += batch;
    }
    try journal_file.sync(io);
}

fn loadIndexBase(index: *Index, paths_count: u32) !void {
    var path_buf: [128]u8 = undefined;
    var path_index: u32 = 0;
    while (path_index < paths_count) : (path_index += 1) {
        const path = trace.path(&path_buf, path_index);
        try index.append(path, initialEntries(path_index));
    }
}

fn loadIndexBatch(
    index: *Index,
    paths: [][128]u8,
    changes: []types.Change,
    start: u32,
    count: u32,
) !u32 {
    var change_count: u32 = 0;
    var offset: u32 = 0;
    while (offset < count) : (offset += 1) {
        const path_index = start + offset;
        const path = trace.path(&paths[offset], path_index);
        const entries = initialEntries(path_index);
        try index.append(path, entries);
        for (entries, 0..) |entry_value, device_index| {
            const entry = entry_value orelse continue;
            changes[change_count] = .{
                .path = path,
                .device = @intCast(device_index),
                .value = entry,
            };
            change_count += 1;
        }
    }
    return change_count;
}

fn buildSparseChanges(paths_count: u32, arena: Allocator) ![]types.Change {
    const count: u32 = (paths_count - 1) / sparse_stride + 1;
    const paths = try arena.alloc([128]u8, @intCast(count));
    const changes = try arena.alloc(types.Change, @intCast(count));
    var ordinal: u32 = 0;
    var path_index: u32 = 0;
    while (path_index < paths_count) : (path_index += sparse_stride) {
        const device: u8 = @intCast(ordinal % device_count);
        const path = trace.path(&paths[ordinal], path_index);
        changes[ordinal] = .{
            .path = path,
            .device = device,
            .value = trace.edit(path_index, device, sparse_edit_round),
        };
        ordinal += 1;
    }
    return changes[0..@intCast(ordinal)];
}

fn applySparseEdits(ctx: *Context, arena: Allocator) !void {
    const changes = try buildSparseChanges(ctx.paths, arena);
    switch (ctx.store) {
        .sqlite => |*sqlite| try sqlite.apply(changes),
        .index => |*index_store| try applySparseIndex(ctx, index_store, changes),
    }
}

fn applySparseIndex(
    ctx: *Context,
    index_store: *IndexStore,
    changes: []const types.Change,
) !void {
    var start: u32 = 0;
    const total: u32 = @intCast(changes.len);
    while (start < total) {
        const end = @min(start + journal_batch_changes, total);
        const batch = changes[start..end];
        try journal.append(ctx.gpa, ctx.io, index_store.journal, batch);
        try index_store.index.apply(batch);
        start = end;
    }
}

fn applySparseSqlite(sqlite: *Sqlite, changes: []const types.Change) !void {
    var start: u32 = 0;
    const total: u32 = @intCast(changes.len);
    while (start < total) {
        const end = @min(start + journal_batch_changes, total);
        try sqlite.apply(changes[start..end]);
        start = end;
    }
}

fn applyCheckpointChanges(
    gpa: Allocator,
    io: Io,
    file: Io.File,
    index: *Index,
    changes: []const types.Change,
) !void {
    var start: u32 = 0;
    const total: u32 = @intCast(changes.len);
    while (start < total) {
        const end = @min(start + journal_batch_changes, total);
        try checkpoint.apply(gpa, io, file, index, changes[start..end]);
        start = end;
    }
}

fn applyFinalEdits(ctx: *Context) !void {
    var index: u32 = 0;
    while (index < edit_path_count) : (index += 1) {
        const device: u8 = @intCast(index % device_count);
        ctx.changes[index].value = trace.edit(index, device, final_edit_round);
    }
    try ctx.store.applyDurable(ctx.gpa, ctx.io, ctx.changes);
}

const TraceEdits = enum {
    sparse_only,
    sparse_and_final,
};

fn traceFinalChecksum(paths: u32) Checksum {
    return traceEditedChecksum(paths, .sparse_and_final);
}

fn traceSparseChecksum(paths: u32) Checksum {
    return traceEditedChecksum(paths, .sparse_only);
}

fn traceEditedChecksum(paths: u32, edits: TraceEdits) Checksum {
    var checksum: Checksum = .empty;
    var path_buf: [128]u8 = undefined;
    var index: u32 = 0;
    while (index < paths) : (index += 1) {
        const path = trace.path(&path_buf, index);
        for (0..device_count) |device_index| {
            const device: u8 = @intCast(device_index);
            var entry = trace.initial(index, device);
            if (index % sparse_stride == 0) {
                const ordinal = index / sparse_stride;
                if (device == @as(u8, @intCast(ordinal % device_count))) {
                    entry = trace.edit(index, device, sparse_edit_round);
                }
            }
            if (edits == .sparse_and_final) {
                if (index < edit_path_count and
                    device == @as(u8, @intCast(index % device_count)))
                {
                    entry = trace.edit(index, device, final_edit_round);
                }
            }
            if (entry) |present| checksum.add(path, device, &present);
        }
    }
    return checksum;
}

fn traceChecksum(paths: u32, limit: u32) Checksum {
    var checksum: Checksum = .empty;
    var path_buf: [128]u8 = undefined;
    const end = @min(paths, limit);
    var index: u32 = 0;
    while (index < end) : (index += 1) {
        const path = trace.path(&path_buf, index);
        for (0..device_count) |device_index| {
            const device: u8 = @intCast(device_index);
            if (trace.initial(index, device)) |entry| {
                checksum.add(path, device, &entry);
            }
        }
    }
    return checksum;
}

fn verifyInitial(ctx: *Context) !Checksum {
    var actual: Checksum = .empty;
    try ctx.store.scan("", actual.visitor());
    const expected = traceChecksum(ctx.paths, ctx.paths);
    if (actual.count != expected.count or actual.finish() != expected.finish()) {
        return error.InitialChecksumMismatch;
    }
    var prefix: Checksum = .empty;
    try ctx.store.scan(ctx.prefix(), prefix.visitor());
    const expected_prefix = traceChecksum(ctx.paths, prefix_path_count);
    if (prefix.count != expected_prefix.count or prefix.finish() != expected_prefix.finish()) {
        return error.PrefixChecksumMismatch;
    }
    return actual;
}

fn scanChecksum(ctx: *Context) !Checksum {
    var checksum: Checksum = .empty;
    try ctx.store.scan("", checksum.visitor());
    return checksum;
}

fn collectStats(ctx: *Context, dir: Io.Dir) !Stats {
    return switch (ctx.store) {
        .sqlite => |*sqlite| blk: {
            try sqlite.checkpoint();
            const stat = try dir.statFile(ctx.io, database_filename, .{});
            break :blk .{ .database_bytes = stat.size, .log_bytes = 0 };
        },
        .index => blk: {
            const stat = try dir.statFile(ctx.io, journal_filename, .{});
            break :blk .{ .database_bytes = 0, .log_bytes = stat.size };
        },
    };
}

fn openSqlite(db_path: [:0]const u8) !Sqlite {
    var sqlite: Sqlite = try .init(db_path);
    errdefer sqlite.deinit();
    try sqlite.setCacheKiB(sqlite_cache_kib);
    return sqlite;
}

fn addCacheMetadata(
    allocator: Allocator,
    options: *testingx.bench.Options,
    engine: Engine,
) !void {
    const kib: u32 = if (engine == .sqlite) sqlite_cache_kib else 0;
    const value = try allocator.print("{d}", .{kib});
    errdefer allocator.free(value);
    try options.config.append(allocator, .{ .key = "sqlite_cache_kib", .value = value });
}

fn runRecoverSuite(
    allocator: Allocator,
    io: Io,
    bench_args: []const []const u8,
    engine: Engine,
    name: []const u8,
    func: testingx.Function,
    emit_environment: bool,
) !bool {
    var options = try parseBenchOptions(allocator, bench_args);
    options.benchtime = .{ .count = 1 };
    options.count = 1;
    options.filter = null;
    options.disasm = null;
    options.parallelism = 1;
    if (!emit_environment) options.emit_environment = false;
    try addCacheMetadata(allocator, &options, engine);
    var suite: testingx.B = .init(allocator, io, options);
    defer suite.deinit();
    try suite.add(name, func);
    return suite.finish();
}

const IndexRecoverContext = struct {
    io: Io,
    gpa: Allocator,
    index: Index,
    journal: Io.File,
};

var recover_index_context: *IndexRecoverContext = undefined;
var recover_sqlite_path: [:0]const u8 = undefined;

fn benchmarkRecoverJournal(b: *testingx.B) !void {
    const ctx = recover_index_context;
    while (try b.loop()) {
        try journal.recover(ctx.gpa, ctx.io, ctx.journal, &ctx.index);
        try ctx.index.compact();
    }
}

fn benchmarkReopenSqliteScan(b: *testingx.B) !void {
    var sink: u64 = 0;
    defer b.keepAlive(sink);
    const visit: types.Visit = .{ .context = @ptrCast(&sink), .callback = scanVisit };
    while (try b.loop()) {
        var sqlite: Sqlite = try openSqlite(recover_sqlite_path);
        defer sqlite.deinit();
        try sqlite.scan("", visit);
    }
}

fn executeRecover(init: std.process.Init, parsed: *const CliOptions, arena: Allocator) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    const cwd: Io.Dir = .cwd();

    var random_bytes: [8]u8 = undefined;
    io.random(&random_bytes);
    const suffix = std.fmt.bytesToHex(random_bytes, .lower);
    const dir_path = try arena.print("/tmp/syncomatic-index-bench-{s}", .{&suffix});
    const dir = try cwd.createDirPathOpen(io, dir_path, .{});
    defer cwd.deleteTree(io, dir_path) catch |err| {
        stdio.err.print("index-bench: temp cleanup failed: {s}\n", .{@errorName(err)});
    };
    defer dir.close(io);

    return switch (parsed.engine) {
        .index => if (parsed.checkpoint)
            checkpointIndex(gpa, arena, io, dir, parsed)
        else
            recoverIndex(gpa, arena, io, dir, parsed),
        .sqlite => blk: {
            const db_path = try arena.printSentinel("{s}/{s}", .{ dir_path, database_filename }, 0);
            break :blk if (parsed.checkpoint)
                checkpointSqlite(arena, io, dir, db_path, parsed)
            else
                recoverSqlite(arena, io, dir, db_path, parsed);
        },
    };
}

fn recoverIndex(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    parsed: *const CliOptions,
) !u8 {
    {
        var initial: Index = .init(gpa);
        defer initial.deinit();
        const initial_journal = try dir.createFile(io, journal_filename, .{ .read = true });
        defer initial_journal.close(io);
        try loadIndexInto(gpa, arena, io, &initial, initial_journal, parsed.paths);
    }
    const expected = traceChecksum(parsed.paths, parsed.paths);
    stdio.out.print(
        "engine=index mode=recover paths={d} initial_checksum=0x{x:0>16} initial_entries={d}\n",
        .{ parsed.paths, expected.finish(), expected.count },
    );

    const journal_file = try dir.openFile(io, journal_filename, .{ .mode = .read_write });
    var ctx: IndexRecoverContext = .{
        .io = io,
        .gpa = gpa,
        .index = .init(gpa),
        .journal = journal_file,
    };
    defer ctx.journal.close(io);
    defer ctx.index.deinit();
    recover_index_context = &ctx;

    const ok = try runRecoverSuite(
        arena,
        io,
        parsed.bench_args.items,
        .index,
        "RecoverJournal",
        benchmarkRecoverJournal,
        true,
    );
    var restored: Checksum = .empty;
    ctx.index.scan("", restored.visitor());
    if (restored.count != expected.count or restored.finish() != expected.finish()) {
        return error.RecoveryChecksumMismatch;
    }
    const log_bytes = (try dir.statFile(io, journal_filename, .{})).size;
    stdio.out.print(
        "engine=index mode=recover paths={d} database_bytes=0 " ++
            "log_bytes={d} restored_checksum=0x{x:0>16} restored_entries={d}\n",
        .{ parsed.paths, log_bytes, restored.finish(), restored.count },
    );
    return if (ok) 0 else 1;
}

fn recoverSqlite(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    db_path: [:0]const u8,
    parsed: *const CliOptions,
) !u8 {
    {
        var initial: Sqlite = try openSqlite(db_path);
        defer initial.deinit();
        try loadSqlite(&initial, parsed.paths);
    }
    const expected = traceChecksum(parsed.paths, parsed.paths);
    stdio.out.print(
        "engine=sqlite mode=recover paths={d} initial_checksum=0x{x:0>16} initial_entries={d}\n",
        .{ parsed.paths, expected.finish(), expected.count },
    );

    recover_sqlite_path = db_path;
    const ok = try runRecoverSuite(
        arena,
        io,
        parsed.bench_args.items,
        .sqlite,
        "ReopenSqliteScan",
        benchmarkReopenSqliteScan,
        true,
    );
    var restored: Checksum = .empty;
    {
        var sqlite: Sqlite = try openSqlite(db_path);
        defer sqlite.deinit();
        try sqlite.scan("", restored.visitor());
    }
    if (restored.count != expected.count or restored.finish() != expected.finish()) {
        return error.RecoveryChecksumMismatch;
    }
    const database_bytes = (try dir.statFile(io, database_filename, .{})).size;
    stdio.out.print(
        "engine=sqlite mode=recover paths={d} database_bytes={d} log_bytes=0 " ++
            "restored_checksum=0x{x:0>16} restored_entries={d}\n",
        .{ parsed.paths, database_bytes, restored.finish(), restored.count },
    );
    return if (ok) 0 else 1;
}

const CheckpointPublishContext = struct {
    io: Io,
    gpa: Allocator,
    dir: Io.Dir,
    index: *const Index,
};

const CheckpointOpenContext = struct {
    io: Io,
    gpa: Allocator,
    dir: Io.Dir,
    index: Index,
    file: ?Io.File = null,
};

var checkpoint_publish_context: *CheckpointPublishContext = undefined;
var checkpoint_open_context: *CheckpointOpenContext = undefined;

fn benchmarkCheckpointPublish(b: *testingx.B) !void {
    const ctx = checkpoint_publish_context;
    while (try b.loop()) {
        try checkpoint.publish(ctx.gpa, ctx.io, ctx.dir, ctx.index);
    }
}

fn benchmarkCheckpointOpen(b: *testingx.B) !void {
    const ctx = checkpoint_open_context;
    while (try b.loop()) {
        ctx.file = try checkpoint.open(ctx.gpa, ctx.io, ctx.dir, &ctx.index);
    }
}

fn runCheckpointPublishSuite(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    parsed: *const CliOptions,
    index: *const Index,
    name: []const u8,
    emit_environment: bool,
) !bool {
    var publish_context: CheckpointPublishContext = .{
        .io = io,
        .gpa = gpa,
        .dir = dir,
        .index = index,
    };
    checkpoint_publish_context = &publish_context;
    return runRecoverSuite(
        arena,
        io,
        parsed.bench_args.items,
        .index,
        name,
        benchmarkCheckpointPublish,
        emit_environment,
    );
}

fn verifyCheckpointDigest(index: *const Index, expected: Checksum) !Checksum {
    var restored: Checksum = .empty;
    index.scan("", restored.visitor());
    if (restored.count != expected.count or restored.finish() != expected.finish()) {
        return error.RecoveryChecksumMismatch;
    }
    return restored;
}

fn checkpointSqlite(
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    db_path: [:0]const u8,
    parsed: *const CliOptions,
) !u8 {
    {
        var initial: Sqlite = try openSqlite(db_path);
        defer initial.deinit();
        try loadSqlite(&initial, parsed.paths);
        const changes = try buildSparseChanges(parsed.paths, arena);
        try applySparseSqlite(&initial, changes);
    }
    const initial = traceChecksum(parsed.paths, parsed.paths);
    const expected = traceSparseChecksum(parsed.paths);
    stdio.out.print(
        "engine=sqlite mode=checkpoint paths={d} initial_checksum=0x{x:0>16} initial_entries={d}\n",
        .{ parsed.paths, initial.finish(), initial.count },
    );

    recover_sqlite_path = db_path;
    const ok = try runRecoverSuite(
        arena,
        io,
        parsed.bench_args.items,
        .sqlite,
        "ReopenSqliteScan",
        benchmarkReopenSqliteScan,
        true,
    );
    var restored: Checksum = .empty;
    {
        var sqlite: Sqlite = try openSqlite(db_path);
        defer sqlite.deinit();
        try sqlite.scan("", restored.visitor());
    }
    if (restored.count != expected.count or restored.finish() != expected.finish()) {
        return error.RecoveryChecksumMismatch;
    }
    const database_bytes = (try dir.statFile(io, database_filename, .{})).size;
    stdio.out.print(
        "engine=sqlite mode=checkpoint paths={d} database_bytes={d} log_bytes=0 " ++
            "restored_checksum=0x{x:0>16} restored_entries={d}\n",
        .{ parsed.paths, database_bytes, restored.finish(), restored.count },
    );
    return if (ok) 0 else 1;
}

fn verifyReplacementSnapshot(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    parsed: *const CliOptions,
    expected: Checksum,
    replacement_bytes: u64,
) !void {
    var fresh: Index = .init(gpa);
    defer fresh.deinit();
    const file = try checkpoint.open(gpa, io, dir, &fresh);
    defer file.close(io);
    const snapshot_end = try snapshot.endOffset(io, file);
    if (try file.length(io) != snapshot_end) return error.ReplacementSuffixNotEmpty;
    if (snapshot_end != replacement_bytes) return error.InvalidCheckpointSize;
    const restored = try verifyCheckpointDigest(&fresh, expected);
    stdio.out.print(
        "engine=index mode=checkpoint paths={d} replacement_snapshot_bytes={d} " ++
            "suffix_bytes=0 restored_checksum=0x{x:0>16} restored_entries={d}\n",
        .{ parsed.paths, replacement_bytes, restored.finish(), restored.count },
    );
}

fn openCheckpointResult(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    parsed: *const CliOptions,
    snapshot_bytes: u64,
    suffix_bytes: u64,
    expected: Checksum,
) !bool {
    var open_ok = false;
    var replace_ok = true;
    var replacement_bytes: u64 = 0;
    {
        var open_context: CheckpointOpenContext = .{
            .io = io,
            .gpa = gpa,
            .dir = dir,
            .index = .init(gpa),
        };
        defer {
            if (open_context.file) |file| file.close(io);
            open_context.index.deinit();
        }
        checkpoint_open_context = &open_context;
        open_ok = try runRecoverSuite(
            arena,
            io,
            parsed.bench_args.items,
            .index,
            "CheckpointOpen",
            benchmarkCheckpointOpen,
            false,
        );
        const recovered_file = open_context.file orelse return error.MissingCheckpointFile;
        recovered_file.close(io);
        open_context.file = null;

        const restored = try verifyCheckpointDigest(&open_context.index, expected);
        stdio.out.print(
            "engine=index mode=checkpoint paths={d} snapshot_bytes={d} suffix_bytes={d} " ++
                "restored_checksum=0x{x:0>16} restored_entries={d}\n",
            .{ parsed.paths, snapshot_bytes, suffix_bytes, restored.finish(), restored.count },
        );
        replace_ok = try runCheckpointPublishSuite(
            gpa,
            arena,
            io,
            dir,
            parsed,
            &open_context.index,
            "CheckpointReplace",
            false,
        );
        replacement_bytes = (try dir.statFile(io, checkpoint.filename, .{})).size;
    }
    try verifyReplacementSnapshot(gpa, io, dir, parsed, expected, replacement_bytes);
    return open_ok and replace_ok;
}

fn checkpointIndex(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    dir: Io.Dir,
    parsed: *const CliOptions,
) !u8 {
    const initial = traceChecksum(parsed.paths, parsed.paths);
    const expected = traceSparseChecksum(parsed.paths);
    stdio.out.print(
        "engine=index mode=checkpoint paths={d} initial_checksum=0x{x:0>16} initial_entries={d}\n",
        .{ parsed.paths, initial.finish(), initial.count },
    );

    var ok = true;
    {
        var base: Index = .init(gpa);
        defer base.deinit();
        try loadIndexBase(&base, parsed.paths);
        const published = try runCheckpointPublishSuite(
            gpa,
            arena,
            io,
            dir,
            parsed,
            &base,
            "CheckpointPublish",
            true,
        );
        if (!published) ok = false;
    }
    const snapshot_bytes = (try dir.statFile(io, checkpoint.filename, .{})).size;

    const changes = try buildSparseChanges(parsed.paths, arena);
    {
        var working: Index = .init(gpa);
        defer working.deinit();
        const file = try checkpoint.open(gpa, io, dir, &working);
        defer file.close(io);
        try applyCheckpointChanges(gpa, io, file, &working, changes);
    }
    const active_bytes = (try dir.statFile(io, checkpoint.filename, .{})).size;
    if (active_bytes < snapshot_bytes) return error.InvalidCheckpointSize;
    const suffix_bytes = active_bytes - snapshot_bytes;
    if (suffix_bytes > checkpoint.suffix_size_max) return error.InvalidCheckpointSuffix;
    const open_ok = try openCheckpointResult(
        gpa,
        arena,
        io,
        dir,
        parsed,
        snapshot_bytes,
        suffix_bytes,
        expected,
    );
    if (!open_ok) ok = false;
    return if (ok) 0 else 1;
}

test "parseArgs selects engine and forwards testingx options" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    var args: cli.Args = .fromSlice(&.{
        "--engine",
        "index",
        "--paths=1000",
        "--benchtime=2x",
        "--no-env",
    });
    defer args.deinit();
    const parsed = try parseArgs(allocator, &args);
    try testing.expectEqual(Engine.index, parsed.engine);
    try testing.expectEqual(@as(u32, 1000), parsed.paths);
    try testing.expect(!parsed.recover);
    try testing.expect(!parsed.checkpoint);
    try testing.expect(!parsed.help);
    try testing.expectEqual(@as(usize, 3), parsed.bench_args.items.len);
    try testing.expectEqualStrings("index-bench", parsed.bench_args.items[0]);
    try testing.expectEqualStrings("--benchtime=2x", parsed.bench_args.items[1]);
    try testing.expectEqualStrings("--no-env", parsed.bench_args.items[2]);
}

test "parseArgs rejects unknown, positional and invalid values" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    var bad_engine: cli.Args = .fromSlice(&.{ "--engine", "postgres" });
    defer bad_engine.deinit();
    try testing.expectError(error.InvalidEngine, parseArgs(allocator, &bad_engine));

    var bad_paths: cli.Args = .fromSlice(&.{ "--paths", "0" });
    defer bad_paths.deinit();
    try testing.expectError(error.InvalidPaths, parseArgs(allocator, &bad_paths));

    var tiny_paths: cli.Args = .fromSlice(&.{ "--paths", "10" });
    defer tiny_paths.deinit();
    try testing.expectError(error.InvalidPaths, parseArgs(allocator, &tiny_paths));

    var missing: cli.Args = .fromSlice(&.{"--engine"});
    defer missing.deinit();
    try testing.expectError(error.MissingValue, parseArgs(allocator, &missing));

    var positional: cli.Args = .fromSlice(&.{"extra"});
    defer positional.deinit();
    try testing.expectError(error.UnexpectedPositional, parseArgs(allocator, &positional));

    var unknown: cli.Args = .fromSlice(&.{"--bogus"});
    defer unknown.deinit();
    try testing.expectError(error.UnknownOption, parseArgs(allocator, &unknown));

    var benchmem: cli.Args = .fromSlice(&.{"--benchmem"});
    defer benchmem.deinit();
    try testing.expectError(error.UnknownOption, parseArgs(allocator, &benchmem));

    var short_benchmem: cli.Args = .fromSlice(&.{"-m"});
    defer short_benchmem.deinit();
    try testing.expectError(error.UnknownOption, parseArgs(allocator, &short_benchmem));
}

test "parseArgs accepts help and short bench values" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const allocator = arena_state.allocator();

    var help: cli.Args = .fromSlice(&.{"-h"});
    defer help.deinit();
    const parsed_help = try parseArgs(allocator, &help);
    try testing.expect(parsed_help.help);

    var recover: cli.Args = .fromSlice(&.{"--recover"});
    defer recover.deinit();
    const parsed_recover = try parseArgs(allocator, &recover);
    try testing.expect(parsed_recover.recover);

    var short: cli.Args = .fromSlice(&.{ "-c2", "-t", "5x" });
    defer short.deinit();
    const parsed_short = try parseArgs(allocator, &short);
    try testing.expectEqualStrings("-c=2", parsed_short.bench_args.items[1]);
    try testing.expectEqualStrings("-t=5x", parsed_short.bench_args.items[2]);
}

test "parseArgs accepts checkpoint with recover for both engines" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var index_args: cli.Args = .fromSlice(&.{
        "--checkpoint",
        "--recover",
        "--engine",
        "index",
        "--paths",
        "1000",
    });
    defer index_args.deinit();
    const index_parsed = try parseArgs(arena, &index_args);
    try testing.expect(index_parsed.checkpoint);
    try testing.expect(index_parsed.recover);
    try testing.expectEqual(Engine.index, index_parsed.engine);
    try testing.expectEqual(@as(u32, 1000), index_parsed.paths);

    var sqlite_args: cli.Args = .fromSlice(&.{ "--checkpoint", "--recover", "--engine", "sqlite" });
    defer sqlite_args.deinit();
    const sqlite_parsed = try parseArgs(arena, &sqlite_args);
    try testing.expect(sqlite_parsed.checkpoint);
    try testing.expect(sqlite_parsed.recover);
    try testing.expectEqual(Engine.sqlite, sqlite_parsed.engine);
}

test "parseArgs validates checkpoint mode and caps its paths" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var missing_recover: cli.Args = .fromSlice(&.{"--checkpoint"});
    defer missing_recover.deinit();
    try testing.expectError(error.InvalidCheckpoint, parseArgs(arena, &missing_recover));

    var too_many: cli.Args = .fromSlice(&.{
        "--checkpoint",
        "--recover",
        "--paths",
        "5000001",
    });
    defer too_many.deinit();
    try testing.expectError(error.InvalidPaths, parseArgs(arena, &too_many));

    var at_cap: cli.Args = .fromSlice(&.{
        "--checkpoint",
        "--recover",
        "--paths",
        "5000000",
    });
    defer at_cap.deinit();
    const capped = try parseArgs(arena, &at_cap);
    try testing.expectEqual(@as(u32, 5_000_000), capped.paths);

    // Plain --recover keeps its prior path range.
    var plain: cli.Args = .fromSlice(&.{ "--recover", "--paths", "5000001" });
    defer plain.deinit();
    const plain_parsed = try parseArgs(arena, &plain);
    try testing.expect(!plain_parsed.checkpoint);
    try testing.expectEqual(@as(u32, 5_000_001), plain_parsed.paths);
}
