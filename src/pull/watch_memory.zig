//! Bounded persistent allocations and a reusable transient workspace for watch.
//!
//! Storage is a single-owner quota adapter with a Linux small-block pool.
//! Successful frees reclaim quota, and an empty pool returns its lazy backing.
//! Workspace owns one fixed buffer and must outlive its derived allocator and
//! transient data.

const std = @import("std");
const assert = std.debug.assert;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const pageSize = std.heap.pageSize;
const math = std.math;
const mem = std.mem;
const Alignment = mem.Alignment;
const Allocator = mem.Allocator;
const testing = std.testing;
const builtin = @import("builtin");

const stdx = @import("stdx");
const pages = stdx.pages;

const SmallPool = stdx.heap.SizeClassPool(&.{ 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192 });
const small_pool_min_limit: usize = 64 * 1024 * 1024;
const small_pool_backing_cap: usize = 128 * 1024 * 1024;
const small_pool_max_request = SmallPool.sizes[SmallPool.sizes.len - 1];

pub const Storage = struct {
    gpa: Allocator,
    limit: usize,
    live: usize,
    // Null at init, after every last pooled free, and therefore before moves.
    pool: ?SmallPool,

    pub fn init(gpa: Allocator, limit: usize) Storage {
        return .{ .gpa = gpa, .limit = limit, .live = 0, .pool = null };
    }

    pub fn deinit(self: *Storage) void {
        assert(self.live == 0);
        if (self.pool != null) self.reclaimPool();
        self.* = undefined;
    }

    pub fn allocator(self: *Storage) Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = rawAlloc,
                .resize = rawResize,
                .remap = rawRemap,
                .free = rawFree,
            },
        };
    }

    fn rawAlloc(ctx: *anyopaque, len: usize, alignment: Alignment, ret_addr: usize) ?[*]u8 {
        const self: *Storage = @ptrCast(@alignCast(ctx));
        assert(len > 0);
        if (!self.allows(0, len)) return null;
        if (builtin.os.tag == .linux and
            len <= small_pool_max_request and
            alignment.compare(.lte, .@"8") and
            self.limit >= small_pool_min_limit)
        {
            if (self.pool == null) {
                const backing_len = @min(self.limit / 4, small_pool_backing_cap);
                if (pages.allocator.rawAlloc(
                    backing_len,
                    .fromByteUnits(pageSize()),
                    ret_addr,
                )) |backing| {
                    self.pool = .init(backing[0..backing_len]);
                }
            }
            if (self.pool) |*pool| {
                if (pool.create(len)) |memory| {
                    if (alignment.check(@intFromPtr(memory.ptr))) {
                        self.account(0, len);
                        return memory.ptr;
                    }
                    pool.destroy(memory);
                } else |_| {}
                if (pool.live_bytes == 0) self.reclaimPool();
            }
        }
        const result = self.gpa.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.account(0, len);
        return result;
    }

    fn rawResize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *Storage = @ptrCast(@alignCast(ctx));
        assert(memory.len <= self.live);
        if (self.ownsPoolPointer(memory.ptr)) return false;
        if (!self.allows(memory.len, new_len)) return false;
        if (!self.gpa.rawResize(memory, alignment, new_len, ret_addr)) return false;
        self.account(memory.len, new_len);
        return true;
    }

    fn rawRemap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *Storage = @ptrCast(@alignCast(ctx));
        assert(memory.len <= self.live);
        if (self.ownsPoolPointer(memory.ptr)) return null;
        if (!self.allows(memory.len, new_len)) return null;
        const result = self.gpa.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        self.account(memory.len, new_len);
        return result;
    }

    fn rawFree(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
        const self: *Storage = @ptrCast(@alignCast(ctx));
        assert(memory.len <= self.live);
        if (self.ownsPoolPointer(memory.ptr)) {
            self.pool.?.destroy(memory);
            self.live -= memory.len;
            if (self.pool.?.live_bytes == 0) self.reclaimPool();
            return;
        }
        self.gpa.rawFree(memory, alignment, ret_addr);
        self.live -= memory.len;
    }

    fn ownsPoolPointer(self: *const Storage, ptr: [*]u8) bool {
        if (self.pool == null) return false;
        const backing = self.pool.?.backing;
        const start = @intFromPtr(backing.ptr);
        const address = @intFromPtr(ptr);
        return address >= start and address - start < backing.len;
    }

    fn reclaimPool(self: *Storage) void {
        assert(self.pool.?.live_bytes == 0);
        const backing = self.pool.?.backing;
        self.pool.?.deinit();
        self.pool = null;
        if (builtin.os.tag == .linux) {
            pages.unreserve(backing);
        } else unreachable;
    }

    fn allows(self: *const Storage, old_len: usize, new_len: usize) bool {
        assert(self.live <= self.limit);
        if (new_len <= old_len) return true;
        return new_len - old_len <= self.limit - self.live;
    }

    fn account(self: *Storage, old_len: usize, new_len: usize) void {
        assert(old_len <= self.live);
        assert(self.allows(old_len, new_len));
        self.live = (self.live - old_len) + new_len;
    }
};

const warm_prefix_bytes: usize = 2 * 1024 * 1024;

pub const Workspace = struct {
    const vtable: Allocator.VTable = .{
        .alloc = rawAlloc,
        .resize = rawResize,
        .remap = rawRemap,
        .free = rawFree,
    };

    fixed: FixedBufferAllocator,
    peak: usize,

    /// A LIFO scratch phase. Deinit before resetting or deinitializing the
    /// Workspace; every allocation after the mark is then reclaimed.
    pub const Scope = struct {
        workspace: *Workspace,
        end_index: usize,

        pub fn deinit(self: *Scope) void {
            defer self.* = undefined;
            self.workspace.rewind(self.end_index);
        }
    };

    pub fn init(gpa: Allocator, bytes: usize) !Workspace {
        if (bytes == 0) return .{ .fixed = .init(&.{}), .peak = 0 };
        const buffer = if (builtin.os.tag == .linux) blk: {
            const result = pages.allocator.rawAlloc(
                bytes,
                .fromByteUnits(pageSize()),
                @returnAddress(),
            ) orelse return error.OutOfMemory;
            break :blk result[0..bytes];
        } else try gpa.alloc(u8, bytes);
        return .{ .fixed = .init(buffer), .peak = 0 };
    }

    pub fn deinit(self: *Workspace, gpa: Allocator) void {
        defer self.* = undefined;
        const buffer = self.fixed.buffer;
        if (buffer.len == 0) return;
        if (builtin.os.tag == .linux) {
            pages.unreserve(buffer);
        } else {
            gpa.free(buffer);
        }
    }

    pub fn allocator(self: *Workspace) Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    /// Mark a scratch phase only for a Workspace allocator. Other allocators
    /// return null without inspecting or casting their context.
    pub fn scope(arena: Allocator) ?Scope {
        if (arena.vtable != &vtable) return null;
        const workspace: *Workspace = @ptrCast(@alignCast(arena.ptr));
        return .{ .workspace = workspace, .end_index = workspace.fixed.end_index };
    }

    pub fn reset(self: *Workspace) void {
        self.recordPeak();
        self.fixed.reset();
    }

    pub fn trim(self: *Workspace) void {
        assert(self.fixed.end_index == 0);
        if (builtin.os.tag == .linux) {
            const warm_end = @min(warm_prefix_bytes, self.fixed.buffer.len);
            if (self.peak > warm_end) pages.release(self.fixed.buffer[warm_end..self.peak]);
        }
        self.peak = 0;
    }

    pub fn rewind(self: *Workspace, mark: usize) void {
        assert(mark <= self.fixed.end_index);
        self.recordPeak();
        self.fixed.end_index = mark;
    }

    fn rawAlloc(ctx: *anyopaque, len: usize, alignment: Alignment, ret_addr: usize) ?[*]u8 {
        const self: *Workspace = @ptrCast(@alignCast(ctx));
        const remaining = self.fixed.buffer.len - self.fixed.end_index;
        const adjustment = mem.alignPointerOffset(
            self.fixed.buffer.ptr + self.fixed.end_index,
            alignment.toByteUnits(),
        ) orelse return null;
        if (adjustment > remaining) return null;
        if (len > remaining - adjustment) return null;
        const result = FixedBufferAllocator.alloc(
            &self.fixed,
            len,
            alignment,
            ret_addr,
        ) orelse return null;
        self.recordPeak();
        return result;
    }

    fn rawResize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *Workspace = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const growth = new_len - memory.len;
            if (growth > self.fixed.buffer.len - self.fixed.end_index) return false;
        }
        if (!FixedBufferAllocator.resize(
            &self.fixed,
            memory,
            alignment,
            new_len,
            ret_addr,
        )) return false;
        self.recordPeak();
        return true;
    }

    fn rawRemap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        return if (rawResize(ctx, memory, alignment, new_len, ret_addr)) memory.ptr else null;
    }

    fn rawFree(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
        const self: *Workspace = @ptrCast(@alignCast(ctx));
        FixedBufferAllocator.free(&self.fixed, memory, alignment, ret_addr);
    }

    fn recordPeak(self: *Workspace) void {
        self.peak = @max(self.peak, self.fixed.end_index);
    }
};

fn expectStorageAccounting(
    storage: *const Storage,
    child: *const testing.FailingAllocator,
    expected: usize,
) !void {
    try testing.expectEqual(expected, storage.live);
    try testing.expectEqual(expected, child.allocated_bytes - child.freed_bytes);
}

test "Storage enforces its limit and accounts for every allocator operation" {
    const backing = try testing.allocator.alloc(u8, 128);
    defer testing.allocator.free(backing);
    var fixed: FixedBufferAllocator = .init(backing);
    var child: testing.FailingAllocator = .init(fixed.allocator(), .{});
    var storage: Storage = .init(child.allocator(), 64);
    defer storage.deinit();
    const allocator = storage.allocator();

    {
        const initial = allocator.rawAlloc(16, .@"1", 0) orelse return error.OutOfMemory;
        var memory: []u8 = initial[0..16];
        defer allocator.rawFree(memory, .@"1", 0);
        try expectStorageAccounting(&storage, &child, 16);

        const child_allocations = child.allocations;
        try testing.expectError(error.OutOfMemory, allocator.alloc(u8, 49));
        try testing.expect(allocator.rawAlloc(math.maxInt(usize), .@"1", 0) == null);
        try testing.expectEqual(child_allocations, child.allocations);
        try expectStorageAccounting(&storage, &child, 16);

        child.fail_index = child.alloc_index;
        try testing.expect(allocator.rawAlloc(1, .@"1", 0) == null);
        child.fail_index = math.maxInt(usize);
        try expectStorageAccounting(&storage, &child, 16);

        try testing.expect(!allocator.rawResize(memory, .@"1", 65, 0));
        child.resize_fail_index = child.resize_index;
        try testing.expect(!allocator.rawResize(memory, .@"1", 32, 0));
        child.resize_fail_index = math.maxInt(usize);
        try expectStorageAccounting(&storage, &child, 16);

        try testing.expect(allocator.rawResize(memory, .@"1", 32, 0));
        memory = memory.ptr[0..32];
        try expectStorageAccounting(&storage, &child, 32);

        child.resize_fail_index = child.resize_index;
        try testing.expect(!allocator.rawResize(memory, .@"1", 24, 0));
        child.resize_fail_index = math.maxInt(usize);
        try expectStorageAccounting(&storage, &child, 32);
        try testing.expect(allocator.rawResize(memory, .@"1", 24, 0));
        memory = memory.ptr[0..24];
        try expectStorageAccounting(&storage, &child, 24);

        child.resize_fail_index = child.resize_index;
        try testing.expect(allocator.rawRemap(memory, .@"1", 40, 0) == null);
        child.resize_fail_index = math.maxInt(usize);
        try expectStorageAccounting(&storage, &child, 24);

        const grown = allocator.rawRemap(memory, .@"1", 40, 0) orelse return error.OutOfMemory;
        memory = grown[0..40];
        try expectStorageAccounting(&storage, &child, 40);
        const shrunk = allocator.rawRemap(memory, .@"1", 20, 0) orelse return error.OutOfMemory;
        memory = shrunk[0..20];
        try expectStorageAccounting(&storage, &child, 20);
    }
    try expectStorageAccounting(&storage, &child, 0);
}

test "Storage small pool reclaims backing and crosses allocation tiers" {
    var child: testing.FailingAllocator = .init(testing.allocator, .{});
    var storage: Storage = .init(child.allocator(), small_pool_min_limit);
    defer storage.deinit();
    const allocator = storage.allocator();

    if (builtin.os.tag != .linux) {
        const memory = try allocator.alloc(u8, 32);
        defer allocator.free(memory);
        try testing.expect(storage.pool == null);
        try testing.expectEqual(@as(usize, 32), child.allocated_bytes);
        return;
    }

    {
        var memory = try allocator.alignedAlloc(u8, .@"8", 32);
        defer allocator.free(memory);
        @memset(memory, 0x5a);
        try testing.expect(storage.pool != null);
        try testing.expect(storage.ownsPoolPointer(memory.ptr));
        try testing.expectEqual(@as(usize, 0), child.allocated_bytes);
        try testing.expectEqual(small_pool_min_limit / 4, storage.pool.?.backing.len);
        try testing.expectEqual(@as(usize, 32), storage.live);

        try testing.expect(!allocator.resize(memory, 64));
        try testing.expect(allocator.remap(memory, 64) == null);
        memory = try allocator.realloc(memory, 64);
        try testing.expect(storage.ownsPoolPointer(memory.ptr));
        try testing.expectEqual(@as(usize, 64), storage.live);
        try testing.expect(mem.allEqual(u8, memory[0..32], 0x5a));
        @memset(memory, 0x6b);

        memory = try allocator.realloc(memory, small_pool_max_request + 1);
        try testing.expect(!storage.ownsPoolPointer(memory.ptr));
        try testing.expect(storage.pool == null);
        try testing.expectEqual(small_pool_max_request + 1, storage.live);
        try testing.expect(mem.allEqual(u8, memory[0..64], 0x6b));
        try testing.expectEqual(memory.len, child.allocated_bytes - child.freed_bytes);
    }
    try testing.expectEqual(@as(usize, 0), storage.live);
    try testing.expect(storage.pool == null);

    {
        var memory = try allocator.alignedAlloc(u8, .@"16", 32);
        defer allocator.free(memory);
        try testing.expect(storage.pool == null);
        try testing.expect(!storage.ownsPoolPointer(memory.ptr));
        try testing.expectEqual(@as(usize, 32), storage.live);

        memory = try allocator.realloc(memory, 64);
        try testing.expect(storage.pool == null);
        try testing.expect(!storage.ownsPoolPointer(memory.ptr));
        try testing.expectEqual(@as(usize, 64), storage.live);
    }
    try testing.expectEqual(@as(usize, 0), storage.live);
}

test "Storage small pool exhaustion falls back to the child" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var child: testing.FailingAllocator = .init(testing.allocator, .{});
    var storage: Storage = .init(child.allocator(), small_pool_min_limit);
    defer storage.deinit();
    const allocator = storage.allocator();
    var saw_pool = false;
    var saw_fallback = false;

    {
        var blocks: [small_pool_min_limit / 4 / small_pool_max_request][]u8 = undefined;
        var count: usize = 0;
        defer {
            for (blocks[0..count]) |memory| allocator.free(memory);
        }
        while (!saw_fallback and count < blocks.len) {
            const memory = try allocator.alloc(u8, small_pool_max_request);
            blocks[count] = memory;
            count += 1;
            if (storage.ownsPoolPointer(memory.ptr)) {
                saw_pool = true;
            } else {
                saw_fallback = true;
            }
        }
        try testing.expect(saw_pool);
        try testing.expect(saw_fallback);
        try testing.expectEqual(count * small_pool_max_request, storage.live);
        try testing.expectEqual(small_pool_max_request, child.allocated_bytes - child.freed_bytes);
    }
    try testing.expectEqual(@as(usize, 0), storage.live);
    try testing.expect(storage.pool == null);
}

test "Workspace rewind preserves its watermark and trim retains page neighbors" {
    const page = pageSize();
    const dead_len = 2 * page + 100;
    var workspace: Workspace = try .init(testing.allocator, warm_prefix_bytes + dead_len);
    defer workspace.deinit(testing.allocator);
    const allocator = workspace.allocator();

    const warm = allocator.rawAlloc(warm_prefix_bytes, .@"1", 0) orelse return error.OutOfMemory;
    @memset(warm[0..warm_prefix_bytes], 0x11);
    const mark = workspace.fixed.end_index;
    const dead = allocator.rawAlloc(dead_len, .@"1", 0) orelse return error.OutOfMemory;
    @memset(dead[0..dead_len], 0x22);
    const peak = workspace.fixed.end_index;

    workspace.rewind(mark);
    try testing.expectEqual(mark, workspace.fixed.end_index);
    try testing.expectEqual(peak, workspace.peak);
    const reused = allocator.rawAlloc(16, .@"1", 0) orelse return error.OutOfMemory;
    try testing.expect(reused == dead);
    workspace.reset();
    try testing.expectEqual(@as(usize, 0), workspace.fixed.end_index);
    try testing.expectEqual(peak, workspace.peak);

    workspace.trim();
    const buffer = workspace.fixed.buffer;
    try testing.expect(mem.allEqual(u8, buffer[0..warm_prefix_bytes], 0x11));
    if (builtin.os.tag == .linux) {
        const released = buffer[warm_prefix_bytes .. warm_prefix_bytes + 2 * page];
        try testing.expect(mem.allEqual(u8, released, 0));
    }
    try testing.expect(mem.allEqual(u8, buffer[warm_prefix_bytes + 2 * page .. peak], 0x22));

    const again = allocator.rawAlloc(16, .@"1", 0) orelse return error.OutOfMemory;
    try testing.expect(again == buffer.ptr);
    workspace.reset();
}

test "Workspace scopes nest and ignore ordinary allocators" {
    try testing.expect(Workspace.scope(testing.allocator) == null);
    var workspace: Workspace = try .init(testing.allocator, 256);
    defer workspace.deinit(testing.allocator);
    const arena = workspace.allocator();
    const retained = try arena.alloc(u8, 8);
    @memset(retained, 0x11);
    const retained_end = workspace.fixed.end_index;

    var outer = Workspace.scope(arena).?;
    const outer_temporary = try arena.alloc(u8, 16);
    @memset(outer_temporary, 0x22);
    const outer_end = workspace.fixed.end_index;
    var inner = Workspace.scope(arena).?;
    const inner_temporary = try arena.alloc(u8, 16);
    @memset(inner_temporary, 0x33);
    inner.deinit();
    try testing.expectEqual(outer_end, workspace.fixed.end_index);
    outer.deinit();
    try testing.expectEqual(retained_end, workspace.fixed.end_index);
    try testing.expect(mem.allEqual(u8, retained, 0x11));
}

test "Workspace peak survives grow shrink and last-allocation free" {
    const page = pageSize();
    const grown_len = 2 * page + 100;
    var workspace: Workspace = try .init(testing.allocator, warm_prefix_bytes + grown_len);
    defer workspace.deinit(testing.allocator);
    const allocator = workspace.allocator();

    try testing.expect(allocator.rawAlloc(math.maxInt(usize), .@"1", 0) == null);
    const warm = allocator.rawAlloc(warm_prefix_bytes, .@"1", 0) orelse return error.OutOfMemory;
    @memset(warm[0..warm_prefix_bytes], 0x11);
    const initial = allocator.rawAlloc(page, .@"1", 0) orelse return error.OutOfMemory;
    var memory: []u8 = initial[0..page];
    @memset(memory, 0x22);

    try testing.expect(!allocator.rawResize(memory, .@"1", math.maxInt(usize), 0));
    try testing.expect(allocator.rawResize(memory, .@"1", grown_len, 0));
    memory = memory.ptr[0..grown_len];
    @memset(memory, 0x22);
    const peak = workspace.fixed.end_index;
    try testing.expectEqual(peak, workspace.peak);

    const shrunk = allocator.rawRemap(memory, .@"1", page, 0) orelse return error.OutOfMemory;
    memory = shrunk[0..page];
    try testing.expectEqual(warm_prefix_bytes + page, workspace.fixed.end_index);
    try testing.expectEqual(peak, workspace.peak);
    allocator.rawFree(memory, .@"1", 0);
    try testing.expectEqual(warm_prefix_bytes, workspace.fixed.end_index);
    try testing.expectEqual(peak, workspace.peak);

    workspace.reset();
    try testing.expectEqual(peak, workspace.peak);
    workspace.trim();
    const buffer = workspace.fixed.buffer;
    try testing.expect(mem.allEqual(u8, buffer[0..warm_prefix_bytes], 0x11));
    if (builtin.os.tag == .linux) {
        const released = buffer[warm_prefix_bytes .. warm_prefix_bytes + 2 * page];
        try testing.expect(mem.allEqual(u8, released, 0));
    }
    try testing.expect(mem.allEqual(u8, buffer[warm_prefix_bytes + 2 * page .. peak], 0x22));
}
