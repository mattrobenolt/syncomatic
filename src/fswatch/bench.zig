//! Standalone filesystem watcher benchmark over a disposable 10x100 tree.
//!
//! Measures watcher registration plus deinit, idle `next`, and 64 distinct
//! overwrites drained into a bounded full-dirty check through `testingx.bench`.

const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const mem = std.mem;

const fswatch = @import("fswatch");
const Event = fswatch.Event;
const Watcher = fswatch.Watcher;
const stdx = @import("stdx");
const stdio = stdx.stdio;
const testingx = @import("testingx");

const group_count: u32 = 10;
const leaf_count: u32 = 100;
const watch_dirs: u32 = group_count * leaf_count + group_count + 1;
const overwrite_count: u32 = 64;
const drain_events_max: u32 = overwrite_count * 8;
const path_len_max: u32 = 64;
const scratch_name_max: u32 = 64;
const scratch_name_prefix = "syncomatic-watch-bench-";
const scratch_parent_path = "/tmp";
const open_options: Dir.OpenOptions = .{ .access_sub_paths = true, .follow_symlinks = false };

// Distinct payloads make each overwrite observable, decoded at compile time.
const initial_payload = testingx.hex("00 01 02 03 04 05 06 07");
const rewrite_payload = testingx.hex("ff fe fd fc 10 20 30 40 50 60 70 80");

fn cleanupFailed(err: anyerror) void {
    stdio.err.print("watch-bench: temp cleanup failed: {s}\n", .{@errorName(err)});
}

const Scratch = struct {
    name: [scratch_name_max]u8 = undefined,
    parent: Dir = undefined,
    root: Dir = undefined,

    fn init(self: *Scratch, io: Io) !void {
        const parent = try Dir.cwd().openDir(io, scratch_parent_path, open_options);
        errdefer parent.close(io);
        var random_bytes: [8]u8 = undefined;
        try io.randomSecure(&random_bytes);
        const suffix = std.fmt.bytesToHex(random_bytes, .lower);
        const name = try mem.printSentinel(&self.name, scratch_name_prefix ++ "{s}", .{&suffix}, 0);
        // Exclusive create fails on collision; teardown only removes what we own.
        try parent.createDir(io, name, .fromMode(0o700));
        errdefer parent.deleteTree(io, name) catch |err| cleanupFailed(err);
        self.root = try parent.openDir(io, name, open_options);
        self.parent = parent;
    }

    fn deinit(self: *Scratch, io: Io) void {
        self.root.close(io);
        self.parent.deleteTree(io, mem.sliceTo(&self.name, 0)) catch |err| cleanupFailed(err);
        self.parent.close(io);
        self.* = undefined;
    }
};

fn treeFilePath(buffer: []u8, group: u32, leaf: u32) ![]u8 {
    return mem.print(buffer, "group_{d}/leaf_{d}/file.bin", .{ group, leaf });
}

fn populateTree(io: Io, root: Dir) !void {
    var path_buffer: [path_len_max]u8 = undefined;
    var group: u32 = 0;
    while (group < group_count) : (group += 1) {
        var leaf: u32 = 0;
        while (leaf < leaf_count) : (leaf += 1) {
            const dir_path = try mem.print(&path_buffer, "group_{d}/leaf_{d}", .{ group, leaf });
            try root.createDirPath(io, dir_path);
            const file_path = try treeFilePath(&path_buffer, group, leaf);
            try root.writeFile(io, .{ .sub_path = file_path, .data = initial_payload });
        }
    }
}

// Fixed table of the 64 distinct files overwritten and checked each iteration.
const Overwrites = struct {
    paths: [overwrite_count][path_len_max]u8 = undefined,
    lengths: [overwrite_count]u8 = undefined,

    fn init(self: *Overwrites) !void {
        var index: u32 = 0;
        while (index < overwrite_count) : (index += 1) {
            const group = index % group_count;
            const leaf = index / group_count;
            const formatted = try treeFilePath(&self.paths[index], group, leaf);
            self.lengths[index] = @intCast(formatted.len);
        }
    }

    fn find(self: *const Overwrites, candidate: []const u8) ?u32 {
        var index: u32 = 0;
        while (index < overwrite_count) : (index += 1) {
            const expected = self.paths[index][0..self.lengths[index]];
            if (mem.eql(u8, expected, candidate)) return index;
        }
        return null;
    }
};

fn overwriteFiles(io: Io, root: Dir, overwrites: *const Overwrites) !void {
    var index: u32 = 0;
    while (index < overwrite_count) : (index += 1) {
        const path = overwrites.paths[index][0..overwrites.lengths[index]];
        try root.writeFile(io, .{ .sub_path = path, .data = rewrite_payload });
    }
}

fn drainEvents(watcher: *Watcher, overwrites: *const Overwrites) !void {
    var seen: u64 = 0;
    var drained: u32 = 0;
    while (drained < drain_events_max) : (drained += 1) {
        const event: Event = try watcher.next() orelse break;
        switch (event) {
            .dirty => |path| {
                const index = overwrites.find(path) orelse return error.UnexpectedDirtyPath;
                seen |= @as(u64, 1) << @intCast(index);
            },
            .rescan, .root_changed => return error.UnexpectedEvent,
        }
    } else return error.DrainBoundExceeded;
    if (seen != std.math.maxInt(u64)) return error.MissingDirtyPath;
}

fn expectDrained(watcher: *Watcher) !void {
    if (try watcher.next() != null) return error.UnexpectedEvent;
}

fn benchmarkRegisterDeinit(b: *testingx.B) !void {
    const io = b.io;
    var scratch: Scratch = .{};
    try scratch.init(io);
    defer scratch.deinit(io);
    try populateTree(io, scratch.root);

    var watcher: Watcher = undefined;
    while (try b.loop()) {
        try watcher.init(b.allocator, io, scratch.root, watch_dirs);
        watcher.deinit();
    }
}

fn benchmarkIdleNext(b: *testingx.B) !void {
    const io = b.io;
    var scratch: Scratch = .{};
    try scratch.init(io);
    defer scratch.deinit(io);
    try populateTree(io, scratch.root);

    var watcher: Watcher = undefined;
    try watcher.init(b.allocator, io, scratch.root, watch_dirs);
    defer watcher.deinit();
    try expectDrained(&watcher);

    while (try b.loop()) {
        const event = try watcher.next();
        if (event != null) return error.UnexpectedEvent;
    }
}

fn benchmarkOverwriteDrain(b: *testingx.B) !void {
    const io = b.io;
    var scratch: Scratch = .{};
    try scratch.init(io);
    defer scratch.deinit(io);
    try populateTree(io, scratch.root);

    var overwrites: Overwrites = .{};
    try overwrites.init();

    var watcher: Watcher = undefined;
    try watcher.init(b.allocator, io, scratch.root, watch_dirs);
    defer watcher.deinit();
    try expectDrained(&watcher);

    while (try b.loop()) {
        try overwriteFiles(io, scratch.root, &overwrites);
        try drainEvents(&watcher, &overwrites);
    }
}

pub fn main(init: std.process.Init) u8 {
    defer stdio.flush();
    return run(init) catch |err| {
        stdio.err.print("watch-bench: {s}\n", .{@errorName(err)});
        return 1;
    };
}

fn run(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    const argv = try init.minimal.args.toSlice(arena);
    var args: testingx.bench.SliceArgs = .init(argv);
    var options: testingx.bench.Options = try .parse(init.gpa, &args, .{});
    options.writer = stdio.out.writer();

    var suite: testingx.B = .init(init.gpa, init.io, options);
    defer suite.deinit();
    try suite.add("Watch/RegisterDeinit1000", benchmarkRegisterDeinit);
    try suite.add("Watch/IdleNext", benchmarkIdleNext);
    try suite.add("Watch/OverwriteDrain64", benchmarkOverwriteDrain);
    return @intFromBool(!try suite.finish());
}
