//! Quiet-tick scan gate for a connected watch session. The caller holds
//! edit.lock and owns scan safety. `.changes` and `.rescan` demand a scan on
//! the same watcher; `.rebuild` and read errors rebuild it first; root loss is
//! terminal.

const std = @import("std");
const Io = std.Io;
const Timestamp = Io.Timestamp;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const builtin = @import("builtin");

const fswatch = @import("stdx").fswatch;
const testingx = @import("testingx");

const scan_interval: Io.Duration = .fromSeconds(300);
const max_drain_batches: u32 = 64;

pub const Monitor = struct {
    gpa: Allocator,
    io: Io,
    path: [:0]const u8,
    share: Io.Dir,
    watcher: ?fswatch.Watcher,
    demand: Demand,
    last_scan: ?Timestamp,

    const Demand = enum { required, satisfied };

    /// Copy the absolute path and open the watcher. The borrowed share must
    /// outlive this monitor. Startup or root mismatch is returned, never degraded.
    pub fn init(gpa: Allocator, io: Io, path: []const u8, share: Io.Dir) !Monitor {
        const owned = try gpa.dupeSentinel(u8, path, 0);
        errdefer gpa.free(owned);
        var watcher: fswatch.Watcher = try .init(gpa, io, owned, .default);
        errdefer watcher.deinit();
        if (!watcher.checkRoot() or !watcher.matchesRoot(share)) return error.RootChanged;
        return .{
            .gpa = gpa,
            .io = io,
            .path = owned,
            .share = share,
            .watcher = watcher,
            .demand = .required,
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

    /// Drain bounded native batches and report whether a full scan is required.
    /// A pending demand stays latched until `scanned` records a successful scan.
    pub fn needsScan(self: *Monitor, now: Timestamp) !bool {
        try self.checkRoot();
        var drained: u32 = 0;
        while (drained < max_drain_batches) : (drained += 1) {
            const batch = self.watcher.?.next() catch |err| switch (err) {
                error.Canceled => {
                    self.stop();
                    return error.Canceled;
                },
                error.ReadFailed => {
                    self.demand = .required;
                    try self.rebuild();
                    return true;
                },
            };
            const result = batch orelse break;
            switch (result) {
                .changes, .rescan => self.demand = .required,
                .rebuild => {
                    self.demand = .required;
                    try self.rebuild();
                    return true;
                },
                .root_changed => {
                    self.stop();
                    return error.RootChanged;
                },
            }
        } else {
            self.demand = .required;
        }
        if (self.periodicDue(now)) self.demand = .required;
        return self.demand == .required;
    }

    /// Clear the latched demand only after a successful clean tick snapshot.
    pub fn scanned(self: *Monitor, now: Timestamp) void {
        self.demand = .satisfied;
        self.last_scan = now;
    }

    fn periodicDue(self: *const Monitor, now: Timestamp) bool {
        const previous = self.last_scan orelse return false;
        return now.compare(.gte, previous.addDuration(scan_interval));
    }

    fn rebuild(self: *Monitor) !void {
        self.stop();
        const rebuilt = try fswatch.Watcher.init(self.gpa, self.io, self.path, .default);
        self.watcher = rebuilt;
        try self.checkRoot();
    }

    fn stop(self: *Monitor) void {
        if (self.watcher) |*watcher| watcher.deinit();
        self.watcher = null;
    }
};

fn requireLinux() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
}

const payload = testingx.hex("6f6e65");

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

test "first call, change hints and the periodic boundary demand a scan" {
    try requireLinux();
    var fx: Fixture = try .init();
    defer fx.deinit();
    var monitor: Monitor = try fx.monitor();
    defer monitor.deinit();
    const start: Timestamp = .fromNanoseconds(1_000 * std.time.ns_per_s);
    try testing.expect(try monitor.needsScan(start));
    monitor.scanned(start);
    try testing.expect(!try monitor.needsScan(start));

    try fx.write("file.txt", payload);
    try testing.expect(try monitor.needsScan(start));
    try testing.expect(try monitor.needsScan(start));
    monitor.scanned(start);
    try testing.expect(!try monitor.needsScan(start));

    try fx.root.createDirPath(testing.io, "dir");
    try testing.expect(try monitor.needsScan(start));
    monitor.scanned(start);
    try testing.expect(!try monitor.needsScan(start));

    try testing.expect(!try monitor.needsScan(start.addDuration(.fromSeconds(299))));
    const before = start.addDuration(.fromNanoseconds(300 * std.time.ns_per_s - 1));
    try testing.expect(!try monitor.needsScan(before));
    const boundary = start.addDuration(.fromSeconds(300));
    try testing.expect(try monitor.needsScan(boundary));
    try testing.expect(try monitor.needsScan(boundary));
    monitor.scanned(boundary);
    try testing.expect(!try monitor.needsScan(boundary));
    const next_boundary = boundary.addDuration(.fromSeconds(300));
    try testing.expect(try monitor.needsScan(next_boundary));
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
    var fx: Fixture = try .init();
    defer fx.deinit();
    try fx.write("old.txt", payload);
    var monitor: Monitor = try fx.monitor();
    defer monitor.deinit();
    try testing.expect(try monitor.needsScan(.zero));
    monitor.scanned(.zero);
    try testing.expect(!try monitor.needsScan(.zero));

    try fx.tmp.dir.rename("root", fx.tmp.dir, "old_root", testing.io);
    try fx.tmp.dir.createDirPath(testing.io, "root");
    try testing.expectError(error.RootChanged, monitor.checkRoot());
    try testing.expectError(error.RootChanged, monitor.needsScan(.zero));
    monitor.scanned(.zero);
    try testing.expectError(error.RootChanged, monitor.needsScan(.zero));
}

test "move-out rebuilds and root metadata demands a rescan" {
    try requireLinux();
    var fx: Fixture = try .init();
    defer fx.deinit();
    try fx.root.createDirPath(testing.io, "sub");
    try fx.write("sub/file.txt", payload);
    var monitor: Monitor = try fx.monitor();
    defer monitor.deinit();
    try testing.expect(try monitor.needsScan(.zero));
    monitor.scanned(.zero);
    try testing.expect(!try monitor.needsScan(.zero));

    try fx.tmp.dir.createDirPath(testing.io, "outside");
    try fx.tmp.dir.rename("root/sub", fx.tmp.dir, "outside/sub", testing.io);
    try testing.expect(try monitor.needsScan(.zero));
    monitor.scanned(.zero);
    // A rebuild drops the sticky loss; a quiet tick skips the scan again.
    try testing.expect(!try monitor.needsScan(.zero));
    try fx.write("after.txt", payload);
    try testing.expect(try monitor.needsScan(.zero));
    monitor.scanned(.zero);
    try testing.expect(!try monitor.needsScan(.zero));

    const mode = (try fx.root.stat(testing.io)).permissions.toMode();
    try fx.root.setPermissions(testing.io, .fromMode(mode ^ 0o040));
    try testing.expect(try monitor.needsScan(.zero));
    monitor.scanned(.zero);
    try testing.expect(!try monitor.needsScan(.zero));
    try fx.root.setPermissions(testing.io, .fromMode(mode));
}

test "cancellation propagates from the drain" {
    try requireLinux();
    var fx: Fixture = try .init();
    defer fx.deinit();
    var monitor: Monitor = try fx.monitor();
    defer monitor.deinit();
    const Task = struct {
        fn run(active: *Monitor, ready: *Io.Event) !void {
            ready.set(testing.io);
            while (true) _ = try active.needsScan(.zero);
        }
    };
    var ready: Io.Event = .unset;
    var future = try testing.io.concurrent(Task.run, .{ &monitor, &ready });
    defer _ = future.cancel(testing.io) catch |err| {
        if (err != error.Canceled) unreachable;
    };
    const timeout: Io.Timeout = .{
        .duration = .{ .clock = .awake, .raw = .fromSeconds(5) },
    };
    try ready.waitTimeout(testing.io, timeout);
    try testing.expectError(error.Canceled, future.cancel(testing.io));
}
