//! Bounded persistent allocations and a reusable transient workspace for watch.
//!
//! Storage is a single-owner quota adapter, not an arena: every operation is
//! forwarded to its child and successful frees reclaim quota. Workspace owns
//! one fixed buffer and must outlive its derived allocator and transient data.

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

const pages = @import("stdx").pages;

pub const Storage = struct {
    gpa: Allocator,
    limit: usize,
    live: usize,

    pub fn init(gpa: Allocator, limit: usize) Storage {
        return .{ .gpa = gpa, .limit = limit, .live = 0 };
    }

    pub fn deinit(self: *Storage) void {
        assert(self.live == 0);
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
        if (!self.allows(memory.len, new_len)) return null;
        const result = self.gpa.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        self.account(memory.len, new_len);
        return result;
    }

    fn rawFree(ctx: *anyopaque, memory: []u8, alignment: Alignment, ret_addr: usize) void {
        const self: *Storage = @ptrCast(@alignCast(ctx));
        assert(memory.len <= self.live);
        self.gpa.rawFree(memory, alignment, ret_addr);
        self.live -= memory.len;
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
    fixed: FixedBufferAllocator,
    peak: usize,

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
