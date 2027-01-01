//! Quiet-tick scan planner for a connected watch session. The caller holds
//! edit.lock and owns scan safety. Root-relative path and subtree hints are
//! planned as bounded, deduplicated prefixes; loss or ambiguity falls back to
//! a full scan. Root loss is terminal.

const std = @import("std");
const ArrayList = std.ArrayList;
const heap = std.heap;
const Io = std.Io;
const Timestamp = Io.Timestamp;
const mem = std.mem;
const Allocator = mem.Allocator;
const meta = std.meta;
const StringHashMap = std.StringHashMap;
const testing = std.testing;
const builtin = @import("builtin");

const fswatch = @import("stdx").fswatch;
const testingx = @import("testingx");

const paths = @import("paths.zig");

const scan_interval: Io.Duration = .fromSeconds(300);
const max_drain_batches: u32 = 64;
const max_hints: u32 = 8192;
const max_hint_bytes: u32 = 1024 * 1024;
const watch_options: fswatch.Options = .{
    .max_dirs = fswatch.Options.default.max_dirs,
    .max_changes = max_hints,
    .max_bytes = max_hint_bytes,
};

pub const Plan = union(enum) {
    quiet,
    full,
    paths: []const []const u8,
};

pub const Monitor = struct {
    gpa: Allocator,
    io: Io,
    path: [:0]const u8,
    share: Io.Dir,
    watcher: ?fswatch.Watcher,
    demand: Demand,
    last_scan: ?Timestamp,

    const Demand = enum { satisfied, paths, full };

    /// Copy the absolute path and open the watcher. The borrowed share must
    /// outlive this monitor. Startup or root mismatch is returned, never degraded.
    pub fn init(gpa: Allocator, io: Io, path: []const u8, share: Io.Dir) !Monitor {
        const owned = try gpa.dupeSentinel(u8, path, 0);
        errdefer gpa.free(owned);
        var watcher: fswatch.Watcher = try .init(gpa, io, owned, watch_options);
        errdefer watcher.deinit();
        if (!watcher.checkRoot() or !watcher.matchesRoot(share)) return error.RootChanged;
        return .{
            .gpa = gpa,
            .io = io,
            .path = owned,
            .share = share,
            .watcher = watcher,
            .demand = .full,
            .last_scan = null,
        };
    }

    pub fn deinit(self: *Monitor) void {
        self.stop();
        self.gpa.free(self.path);
        self.* = undefined;
    }

    /// Compare the current path and the borrowed share with the pinned root.
    pub fn checkRoot(self: *Monitor) !void {
        const watcher = if (self.watcher) |*active| active else return error.RootChanged;
        if (!watcher.checkRoot() or !watcher.matchesRoot(self.share)) {
            self.stop();
            return error.RootChanged;
        }
    }

    /// Drain bounded native batches and return the scan scope required now.
    /// Paths are owned by the caller's arena; demand stays latched until
    /// `scanned` records a full scan or `refreshed` acknowledges a scoped scan.
    pub fn plan(self: *Monitor, arena: Allocator, now: Timestamp) !Plan {
        try self.checkRoot();
        const full_required = self.demand != .satisfied or self.periodicDue(now);
        // Latch full while draining so an error after consuming hints cannot
        // turn the next call into a quiet tick.
        self.demand = .full;
        var hints: ArrayList([]const u8) = .empty;
        var seen: StringHashMap(void) = .init(arena);
        defer seen.deinit();
        var hint_bytes: u32 = 0;
        var full = full_required;
        var drained: u32 = 0;
        while (drained < max_drain_batches) : (drained += 1) {
            const batch = self.watcher.?.next() catch |err| switch (err) {
                error.Canceled => {
                    self.stop();
                    return error.Canceled;
                },
                error.ReadFailed => {
                    try self.rebuild();
                    return .full;
                },
            };
            const result = batch orelse break;
            switch (result) {
                .changes => |changes| {
                    if (!full) {
                        const collected = try collectChanges(
                            arena,
                            &hints,
                            &seen,
                            &hint_bytes,
                            changes,
                        );
                        if (!collected) full = true;
                    }
                },
                .rescan => full = true,
                .rebuild => {
                    try self.rebuild();
                    return .full;
                },
                .root_changed => {
                    self.stop();
                    return error.RootChanged;
                },
            }
        } else {
            full = true;
        }
        if (full) return .full;
        if (hints.items.len == 0) {
            self.demand = .satisfied;
            return .quiet;
        }
        self.demand = .paths;
        return .{ .paths = try compactPrefixes(arena, hints.items, &seen) };
    }

    /// Clear the latched demand only after a successful full scan snapshot.
    pub fn scanned(self: *Monitor, now: Timestamp) void {
        self.demand = .satisfied;
        self.last_scan = now;
    }

    /// Acknowledge a successful scoped refresh. A pending full scan stays latched.
    pub fn refreshed(self: *Monitor) void {
        if (self.demand == .paths) self.demand = .satisfied;
    }

    fn periodicDue(self: *const Monitor, now: Timestamp) bool {
        const previous = self.last_scan orelse return false;
        return now.compare(.gte, previous.addDuration(scan_interval));
    }

    fn rebuild(self: *Monitor) !void {
        self.stop();
        const rebuilt = try fswatch.Watcher.init(self.gpa, self.io, self.path, watch_options);
        self.watcher = rebuilt;
        try self.checkRoot();
    }

    fn stop(self: *Monitor) void {
        if (self.watcher) |*watcher| watcher.deinit();
        self.watcher = null;
    }
};

/// Copy validated hints before the next watcher batch invalidates its slices.
/// Return false when a hint is invalid or the bounded storage is exhausted.
fn collectChanges(
    arena: Allocator,
    hints: *ArrayList([]const u8),
    seen: *StringHashMap(void),
    hint_bytes: *u32,
    changes: []const fswatch.Change,
) !bool {
    for (changes) |change| {
        const hint = switch (change) {
            .path => |path| path,
            .subtree => |subtree| subtree,
        };
        if (seen.contains(hint)) continue;
        paths.validate(hint) catch return false;
        if (hints.items.len >= max_hints) return false;
        const bytes: u32 = @intCast(hint.len);
        if (bytes > max_hint_bytes - hint_bytes.*) return false;
        const copy: []const u8 = try arena.dupe(u8, hint);
        try seen.put(copy, {});
        try hints.append(arena, copy);
        hint_bytes.* += bytes;
    }
    return true;
}

/// Remove prefixes covered by an ancestor using one hash lookup per component.
fn compactPrefixes(
    arena: Allocator,
    hints: []const []const u8,
    seen: *const StringHashMap(void),
) ![]const []const u8 {
    var kept: ArrayList([]const u8) = .empty;
    for (hints) |hint| {
        if (hasAncestor(seen, hint)) continue;
        try kept.append(arena, hint);
    }
    return kept.toOwnedSlice(arena);
}

fn hasAncestor(seen: *const StringHashMap(void), hint: []const u8) bool {
    var index: usize = 0;
    while (mem.findScalarPos(u8, hint, index, '/')) |slash| {
        if (seen.contains(hint[0..slash])) return true;
        index = slash + 1;
    }
    return false;
}

fn requireLinux() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
}

const payload = testingx.hex("6f6e65");

fn expectPlanTag(plan: Plan, expected: meta.Tag(Plan)) !void {
    try testing.expectEqual(expected, meta.activeTag(plan));
}

fn expectQuiet(plan: Plan) !void {
    try expectPlanTag(plan, .quiet);
}

fn expectFull(plan: Plan) !void {
    try expectPlanTag(plan, .full);
}

fn expectPaths(plan: Plan, expected: []const []const u8) !void {
    try expectPlanTag(plan, .paths);
    try testing.expectEqual(expected.len, plan.paths.len);
    for (expected) |name| {
        var found = false;
        for (plan.paths) |path| {
            if (mem.eql(u8, path, name)) {
                found = true;
                break;
            }
        }
        try testing.expect(found);
    }
}

fn toggleDirectoryMode(root: Io.Dir, name: []const u8) !void {
    const directory = try root.openDir(testing.io, name, .{ .iterate = true });
    defer directory.close(testing.io);
    const mode = (try directory.stat(testing.io)).permissions.toMode();
    try directory.setPermissions(testing.io, .fromMode(mode ^ 0o040));
}

const Fixture = struct {
    tmp: testing.TmpDir,
    root: Io.Dir,
    path: [:0]u8,

    fn init() !Fixture {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        try tmp.dir.createDirPath(testing.io, "root");
        const root = try tmp.dir.openDir(testing.io, "root", .{ .iterate = true });
        errdefer root.close(testing.io);
        const path = try tmp.dir.realPathFileAlloc(testing.io, "root", testing.allocator);
        return .{ .tmp = tmp, .root = root, .path = path };
    }

    fn deinit(self: *Fixture) void {
        self.root.close(testing.io);
        testing.allocator.free(self.path);
        self.tmp.cleanup();
        self.* = undefined;
    }

    fn monitor(self: *const Fixture) !Monitor {
        return .init(testing.allocator, testing.io, self.path, self.root);
    }

    fn write(self: *const Fixture, name: []const u8, data: []const u8) !void {
        try self.root.writeFile(testing.io, .{ .sub_path = name, .data = data });
    }
};

const TestEnv = struct {
    fx: Fixture,
    monitor: Monitor,
    arena_state: heap.ArenaAllocator,

    fn init() !TestEnv {
        var fx: Fixture = try .init();
        errdefer fx.deinit();
        var monitor: Monitor = try fx.monitor();
        errdefer monitor.deinit();
        return .{
            .fx = fx,
            .monitor = monitor,
            .arena_state = .init(testing.allocator),
        };
    }

    fn deinit(self: *TestEnv) void {
        self.monitor.deinit();
        self.arena_state.deinit();
        self.fx.deinit();
        self.* = undefined;
    }

    fn arena(self: *TestEnv) Allocator {
        return self.arena_state.allocator();
    }
};

test "first call, change hints and the periodic boundary demand a scan" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const arena = env.arena();
    const start: Timestamp = .fromNanoseconds(1_000 * std.time.ns_per_s);

    try expectFull(try env.monitor.plan(arena, start));
    try expectFull(try env.monitor.plan(arena, start));
    env.monitor.scanned(start);
    try expectQuiet(try env.monitor.plan(arena, start));

    try env.fx.write("file.txt", payload);
    try expectPaths(try env.monitor.plan(arena, start), &.{"file.txt"});
    // An unacknowledged scoped plan escalates to a full scan until acknowledged.
    try expectFull(try env.monitor.plan(arena, start));
    env.monitor.refreshed();
    try expectFull(try env.monitor.plan(arena, start));
    env.monitor.scanned(start);
    try expectQuiet(try env.monitor.plan(arena, start));

    try env.fx.root.createDirPath(testing.io, "dir");
    try expectPaths(try env.monitor.plan(arena, start), &.{"dir"});
    env.monitor.refreshed();
    try expectQuiet(try env.monitor.plan(arena, start));

    try expectQuiet(try env.monitor.plan(arena, start.addDuration(.fromSeconds(299))));
    const before = start.addDuration(.fromNanoseconds(300 * std.time.ns_per_s - 1));
    try expectQuiet(try env.monitor.plan(arena, before));
    const boundary = start.addDuration(.fromSeconds(300));
    try expectFull(try env.monitor.plan(arena, boundary));
    try expectFull(try env.monitor.plan(arena, boundary));
    env.monitor.scanned(boundary);
    try expectQuiet(try env.monitor.plan(arena, boundary));
    const next_boundary = boundary.addDuration(.fromSeconds(300));
    try expectFull(try env.monitor.plan(arena, next_boundary));
}

test "partial refresh does not postpone the periodic full scan" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const arena = env.arena();
    const start: Timestamp = .fromNanoseconds(1_000 * std.time.ns_per_s);

    try expectFull(try env.monitor.plan(arena, start));
    env.monitor.scanned(start);
    try env.fx.write("file.txt", payload);
    const changed = try env.monitor.plan(arena, start.addDuration(.fromSeconds(200)));
    try expectPaths(changed, &.{"file.txt"});
    env.monitor.refreshed();
    try expectQuiet(try env.monitor.plan(arena, start.addDuration(.fromSeconds(299))));
    try expectFull(try env.monitor.plan(arena, start.addDuration(.fromSeconds(300))));
}

test "hints coalesce siblings and descendants without naive prefix cuts" {
    try requireLinux();
    var fx: Fixture = try .init();
    defer fx.deinit();
    try fx.root.createDirPath(testing.io, "a");
    try fx.root.createDirPath(testing.io, "a-");
    var monitor: Monitor = try fx.monitor();
    defer monitor.deinit();
    var arena_state: heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try expectFull(try monitor.plan(arena, .zero));
    monitor.scanned(.zero);
    try expectQuiet(try monitor.plan(arena, .zero));

    try fx.write("a/file.txt", payload);
    try fx.write("a-/keep.txt", payload);
    try fx.root.createDirPath(testing.io, "a/b");
    try toggleDirectoryMode(fx.root, "a");
    try toggleDirectoryMode(fx.root, "a-");
    try expectPaths(try monitor.plan(arena, .zero), &.{ "a", "a-" });
    monitor.refreshed();
    try expectQuiet(try monitor.plan(arena, .zero));
}

test "planned paths survive later watcher batch reuse" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const arena = env.arena();

    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);
    try env.fx.write("first.txt", payload);
    const first = try env.monitor.plan(arena, .zero);
    try expectPaths(first, &.{"first.txt"});
    const saved = first.paths[0];
    env.monitor.refreshed();

    try env.fx.write("second-longer-name.txt", payload);
    try expectPaths(try env.monitor.plan(arena, .zero), &.{"second-longer-name.txt"});
    env.monitor.refreshed();
    try env.fx.write("third-longer-name.txt", payload);
    try expectPaths(try env.monitor.plan(arena, .zero), &.{"third-longer-name.txt"});
    env.monitor.refreshed();

    try testing.expectEqualStrings("first.txt", saved);
}

test "bursts above 512 paths stay scoped instead of full scanning" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const arena = env.arena();

    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);
    const file_count: usize = 600;
    var name: [160]u8 = undefined;
    for (0..file_count) |index| {
        @memset(&name, 'x');
        _ = try mem.print(name[0..], "file{d:0>4}-", .{index});
        try env.fx.write(name[0..], payload);
    }
    const burst = try env.monitor.plan(arena, .zero);
    try expectPlanTag(burst, .paths);
    try testing.expectEqual(file_count, burst.paths.len);
}

test "invalid and reserved hint names fall back to a full scan" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const arena = env.arena();

    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);

    try env.fx.write(".stignore", payload);
    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);

    try env.fx.write("cafe\u{0301}", payload);
    try expectFull(try env.monitor.plan(arena, .zero));
}

test "a share on another tree is a root mismatch" {
    try requireLinux();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testing.io, "a");
    try tmp.dir.createDirPath(testing.io, "b");
    const share_b = try tmp.dir.openDir(testing.io, "b", .{});
    defer share_b.close(testing.io);
    const path_a = try tmp.dir.realPathFileAlloc(testing.io, "a", testing.allocator);
    defer testing.allocator.free(path_a);
    const mismatch = Monitor.init(testing.allocator, testing.io, path_a, share_b);
    try testing.expectError(error.RootChanged, mismatch);
}

test "root replacement is terminal" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const arena = env.arena();
    try env.fx.write("old.txt", payload);
    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);
    try expectQuiet(try env.monitor.plan(arena, .zero));

    try env.fx.tmp.dir.rename("root", env.fx.tmp.dir, "old_root", testing.io);
    try env.fx.tmp.dir.createDirPath(testing.io, "root");
    try testing.expectError(error.RootChanged, env.monitor.checkRoot());
    try testing.expectError(error.RootChanged, env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);
    try testing.expectError(error.RootChanged, env.monitor.plan(arena, .zero));
}

test "move-out rebuilds and root metadata demands a rescan" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const arena = env.arena();
    try env.fx.root.createDirPath(testing.io, "sub");
    try env.fx.write("sub/file.txt", payload);
    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);
    try expectQuiet(try env.monitor.plan(arena, .zero));

    try env.fx.tmp.dir.createDirPath(testing.io, "outside");
    try env.fx.tmp.dir.rename("root/sub", env.fx.tmp.dir, "outside/sub", testing.io);
    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);
    // A rebuild drops the sticky loss; a quiet tick skips the scan again.
    try expectQuiet(try env.monitor.plan(arena, .zero));
    try env.fx.write("after.txt", payload);
    try expectPaths(try env.monitor.plan(arena, .zero), &.{"after.txt"});
    env.monitor.refreshed();
    try expectQuiet(try env.monitor.plan(arena, .zero));

    const mode = (try env.fx.root.stat(testing.io)).permissions.toMode();
    try env.fx.root.setPermissions(testing.io, .fromMode(mode ^ 0o040));
    try expectFull(try env.monitor.plan(arena, .zero));
    env.monitor.scanned(.zero);
    try expectQuiet(try env.monitor.plan(arena, .zero));
    try env.fx.root.setPermissions(testing.io, .fromMode(mode));
}

test "cancellation propagates from the drain" {
    try requireLinux();
    var env: TestEnv = try .init();
    defer env.deinit();
    const Task = struct {
        fn run(active: *Monitor, ready: *Io.Event) !void {
            ready.set(testing.io);
            while (true) _ = try active.plan(testing.allocator, .zero);
        }
    };
    var ready: Io.Event = .unset;
    var future = try testing.io.concurrent(Task.run, .{ &env.monitor, &ready });
    defer _ = future.cancel(testing.io) catch |err| {
        if (err != error.Canceled) unreachable;
    };
    const timeout: Io.Timeout = .{
        .duration = .{ .clock = .awake, .raw = .fromSeconds(5) },
    };
    try ready.waitTimeout(testing.io, timeout);
    try testing.expectError(error.Canceled, future.cancel(testing.io));
}
