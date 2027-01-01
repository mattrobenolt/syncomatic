//! Canonical relative paths and no-follow parent resolution for sync trees.
//!
//! Wire and stored names are valid UTF-8 NFC with bounded slash-separated
//! components. Validation never rewrites input. Parent resolution opens every
//! ancestor relative to an existing directory handle and never follows a link.

const std = @import("std");
const ascii = std.ascii;
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Io = std.Io;
const path = Io.Dir.path;
const mem = std.mem;
const Allocator = mem.Allocator;
const StringHashMap = std.StringHashMap;
const testing = std.testing;
const unicode = std.unicode;

const testingx = @import("testingx");
const text = @import("text");
const normalize = text.normalize;
const text_unicode = text.unicode;

const path_length_max = 1024;
const component_length_max = 255;
const component_count_max = 16;
// Canonical decomposition needs temporary code-point storage. Fixed scratch
// makes exhaustion an input failure, never heap growth.
const scratch_length = 32 * 1024;
// One code point folds to at most three code points, each at most four bytes.
// The input bound therefore also bounds materialized folded path keys.
const folded_path_length_max = 12 * path_length_max;

const FoldIterator = struct {
    iterator: unicode.Utf8Iterator,
    pending: [3]u21 = undefined,
    pending_index: u8 = 0,
    pending_length: u8 = 0,

    fn init(input: []const u8) FoldIterator {
        const view: unicode.Utf8View = .initUnchecked(input);
        return .{ .iterator = view.iterator() };
    }

    fn next(self: *FoldIterator) ?u21 {
        if (self.pending_index < self.pending_length) {
            const codepoint = self.pending[self.pending_index];
            self.pending_index += 1;
            return codepoint;
        }
        const codepoint = self.iterator.nextCodepoint() orelse return null;
        const folded = text_unicode.foldFull(codepoint, &self.pending);
        assert(folded.len > 0);
        assert(folded.len <= self.pending.len);
        self.pending_index = 1;
        self.pending_length = @intCast(folded.len);
        return folded[0];
    }
};

pub const Parent = struct {
    dir: Io.Dir,
    leaf: []const u8,

    pub fn close(self: Parent, io: Io) void {
        self.dir.close(io);
    }
};

/// Require a bounded, canonical, non-internal relative path.
pub fn validate(name: []const u8) !void {
    validateSyntax(name) catch return error.InvalidName;
    requireNfc(name) catch return error.InvalidName;
}

/// Require an NFC relative symlink target that cannot escape through `..`.
pub fn validateTarget(target: []const u8) !void {
    validateTargetSyntax(target) catch return error.InvalidTarget;
    requireNfc(target) catch return error.InvalidTarget;
}

/// Report Syncthing marker, metadata, or temporary names in any component.
/// Case variants are internal too, so they cannot alias on folded hosts.
pub fn isInternal(name: []const u8) bool {
    var components = mem.splitScalar(u8, name, '/');
    while (components.next()) |component| {
        if (isInternalComponent(component)) return true;
    }
    return false;
}

/// Compare valid bounded UTF-8 using full Unicode case folding.
pub fn eqlFold(a: []const u8, b: []const u8) bool {
    if (a.len > path_length_max or b.len > path_length_max) return false;
    if (isAscii(a) and isAscii(b)) return ascii.eqlIgnoreCase(a, b);
    if (!unicode.utf8ValidateSlice(a) or !unicode.utf8ValidateSlice(b)) return false;
    var a_folded: FoldIterator = .init(a);
    var b_folded: FoldIterator = .init(b);
    while (true) {
        const a_codepoint = a_folded.next();
        const b_codepoint = b_folded.next();
        if (a_codepoint == null or b_codepoint == null) {
            return a_codepoint == null and b_codepoint == null;
        }
        if (a_codepoint.? != b_codepoint.?) return false;
    }
}

/// Return an owned full-fold key for a bounded UTF-8 path or component.
/// Two passes size the key exactly, so multi-code-point folds cannot truncate it.
pub fn foldKey(arena: Allocator, input: []const u8) ![]const u8 {
    if (input.len > path_length_max) return error.InvalidName;
    if (!unicode.utf8ValidateSlice(input)) return error.InvalidName;

    var length: usize = 0;
    var sizing: FoldIterator = .init(input);
    while (sizing.next()) |codepoint| {
        var encoded: [4]u8 = undefined;
        length += try unicode.utf8Encode(codepoint, &encoded);
    }
    assert(length <= folded_path_length_max);

    const key = try arena.alloc(u8, length);
    var folding: FoldIterator = .init(input);
    var offset: usize = 0;
    while (folding.next()) |codepoint| {
        var encoded: [4]u8 = undefined;
        const encoded_length = try unicode.utf8Encode(codepoint, &encoded);
        @memcpy(key[offset..][0..encoded_length], encoded[0..encoded_length]);
        offset += encoded_length;
    }
    assert(offset == key.len);
    return key;
}

/// Add every ancestor byte prefix of `name` to a folded alias map.
/// `name` must stay valid for the map's lifetime; values borrow its slices.
pub fn addAlias(
    arena: Allocator,
    aliases: *StringHashMap([]const u8),
    name: []const u8,
) !void {
    const folded = try foldKey(arena, name);
    var name_offset: usize = 0;
    var folded_offset: usize = 0;
    while (true) {
        const name_end = mem.findScalarPos(u8, name, name_offset, '/') orelse name.len;
        const folded_end = mem.findScalarPos(u8, folded, folded_offset, '/') orelse folded.len;
        const exact_prefix = name[0..name_end];
        const entry = try aliases.getOrPut(folded[0..folded_end]);
        if (entry.found_existing) {
            if (!mem.eql(u8, entry.value_ptr.*, exact_prefix)) return error.CaseCollision;
        } else {
            entry.value_ptr.* = exact_prefix;
        }
        if (name_end == name.len) {
            assert(folded_end == folded.len);
            break;
        }
        assert(folded_end < folded.len);
        name_offset = name_end + 1;
        folded_offset = folded_end + 1;
    }
}

/// Open the existing parent without following links or creating directories.
/// The returned leaf and all intermediate slices borrow from `name`.
pub fn parent(io: Io, root: Io.Dir, name: []const u8) !Parent {
    try validate(name);
    var current = try root.openDir(io, ".", .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = false,
    });
    errdefer current.close(io);

    var rest = name;
    while (mem.findScalar(u8, rest, '/')) |separator| {
        const next = try current.openDir(io, rest[0..separator], .{
            .access_sub_paths = true,
            .iterate = false,
            .follow_symlinks = false,
        });
        current.close(io);
        current = next;
        rest = rest[separator + 1 ..];
    }
    return .{ .dir = current, .leaf = rest };
}

fn validateSyntax(name: []const u8) !void {
    if (name.len == 0 or name.len > path_length_max) return error.InvalidPath;
    var components = mem.splitScalar(u8, name, '/');
    var count: u32 = 0;
    while (components.next()) |component| {
        count += 1;
        if (count > component_count_max) return error.InvalidPath;
        if (component.len == 0 or component.len > component_length_max) {
            return error.InvalidPath;
        }
        if (mem.eql(u8, component, ".") or mem.eql(u8, component, "..")) {
            return error.InvalidPath;
        }
        if (isInternal(component)) return error.InvalidPath;
        try validateBytes(component);
    }
}

fn validateTargetSyntax(target: []const u8) !void {
    if (target.len == 0 or target.len > path_length_max) return error.InvalidTargetPath;
    if (path.isAbsolute(target)) return error.InvalidTargetPath;
    var components = mem.splitScalar(u8, target, '/');
    var count: u32 = 0;
    while (components.next()) |component| {
        count += 1;
        if (count > component_count_max) return error.InvalidTargetPath;
        if (component.len == 0 or component.len > component_length_max) {
            return error.InvalidTargetPath;
        }
        if (mem.eql(u8, component, "..")) return error.InvalidTargetPath;
        try validateBytes(component);
    }
}

fn validateBytes(bytes: []const u8) !void {
    for (bytes) |byte| {
        if (byte < 0x20 or byte == 0x7f or byte == '\\') return error.InvalidByte;
    }
}

fn requireNfc(input: []const u8) !void {
    if (input.len > path_length_max) return error.PathTooLong;
    var decoded_storage: [path_length_max]u21 = undefined;
    const decoded = try decodeUtf8(input, &decoded_storage);
    var scratch: [scratch_length]u8 = undefined;
    var fixed: FixedBufferAllocator = .init(&scratch);
    const allocator = fixed.allocator();
    const normalized = try normalize.normalize(allocator, .nfc, decoded);
    defer allocator.free(normalized);
    if (!mem.eql(u21, normalized, decoded)) return error.NonCanonical;
}

fn decodeUtf8(input: []const u8, storage: []u21) ![]u21 {
    const view: unicode.Utf8View = try .init(input);
    var iterator = view.iterator();
    var count: usize = 0;
    while (iterator.nextCodepoint()) |codepoint| {
        if (count == storage.len) return error.InvalidUtf8;
        storage[count] = codepoint;
        count += 1;
    }
    return storage[0..count];
}

fn isInternalComponent(component: []const u8) bool {
    if (eqlFold(component, ".stfolder")) return true;
    if (eqlFold(component, ".stignore")) return true;
    if (eqlFold(component, ".stversions")) return true;
    return hasPrefixFold(component, ".syncthing.") or
        hasPrefixFold(component, "~syncthing~");
}

fn hasPrefixFold(input: []const u8, prefix: []const u8) bool {
    if (input.len > path_length_max or prefix.len > path_length_max) return false;
    if (isAscii(input) and isAscii(prefix)) return ascii.startsWithIgnoreCase(input, prefix);
    if (!unicode.utf8ValidateSlice(input) or !unicode.utf8ValidateSlice(prefix)) return false;
    var folded_input: FoldIterator = .init(input);
    var folded_prefix: FoldIterator = .init(prefix);
    while (folded_prefix.next()) |expected| {
        const actual = folded_input.next() orelse return false;
        if (actual != expected) return false;
    }
    return true;
}

fn isAscii(input: []const u8) bool {
    for (input) |byte| {
        if (!ascii.isAscii(byte)) return false;
    }
    return true;
}

test "validate accepts canonical paths at the structural bounds" {
    try validate("plain");
    try validate("nested/ordinary file.txt");
    try validate("nested/caf\u{00e9}/\u{ac00}.txt");
    try validate("a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a");

    var longest: [path_length_max]u8 = @splat('a');
    for ([_]u16{ 255, 511, 767, 1022 }) |separator| longest[separator] = '/';
    try validate(&longest);

    var component: [component_length_max]u8 = @splat('x');
    try validate(&component);
}

test "validate rejects traversal separators controls and excessive bounds" {
    const invalid = [_][]const u8{
        "",
        ".",
        "..",
        "../outside",
        "/absolute",
        "nested/",
        "nested//file",
        "nested/./file",
        "nested/..",
        "back\\slash",
        "line\nfeed",
        "delete\x7f",
        "nul\x00byte",
        "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a",
    };
    for (invalid) |name| try testing.expectError(error.InvalidName, validate(name));

    var long_component: [component_length_max + 1]u8 = @splat('x');
    try testing.expectError(error.InvalidName, validate(&long_component));
    var too_long: [path_length_max + 1]u8 = @splat('a');
    for ([_]u16{ 255, 511, 767, 1022 }) |separator| too_long[separator] = '/';
    try testing.expectError(error.InvalidName, validate(&too_long));
}

test "reserved Syncthing names are internal in every component" {
    const reserved = [_][]const u8{
        ".stfolder",
        ".stignore",
        ".stversions",
        ".syncthing.",
        ".syncthing..tmp",
        ".syncthing.document",
        ".syncthing.notes",
        "~syncthing~",
        "~syncthing~.tmp",
        "~syncthing~document",
        "safe/.stfolder/child",
        "safe/.syncthing.document",
        ".STFOLDER",
        ".Syncthing.Document.TMP",
        "~SYNCTHING~DOCUMENT",
        ".\u{017f}yncthing.document",
    };
    for (reserved) |name| {
        try testing.expect(isInternal(name));
        try testing.expectError(error.InvalidName, validate(name));
    }
    try testing.expect(!isInternal("safe/.syncthing"));
    try testing.expect(!isInternal("safe/~syncthing"));
    try testing.expect(!isInternal("safe/document.tmp"));
    try validate("safe/.syncthing");
}

test "validation requires NFC rather than silently normalizing" {
    try validate("caf\u{00e9}");
    try validate("nested/\u{ac00}/\u{fb01}");
    try testing.expectError(error.InvalidName, validate("cafe\u{0301}"));
    try testing.expectError(error.InvalidName, validate("nested/cafe\u{0301}/file"));
    try testing.expectError(error.InvalidName, validate("\u{212b}"));

    try validateTarget("caf\u{00e9}");
    try testing.expectError(error.InvalidTarget, validateTarget("cafe\u{0301}"));
}

test "validation rejects malformed UTF-8" {
    const invalid = [_][]const u8{
        testingx.hex("ff"),
        testingx.hex("c0 80"),
        testingx.hex("ed a0 80"),
        testingx.hex("f4 90 80 80"),
        testingx.hex("e2 82"),
    };
    for (invalid) |bytes| {
        try testing.expectError(error.InvalidName, validate(bytes));
        try testing.expectError(error.InvalidTarget, validateTarget(bytes));
        try testing.expect(!eqlFold(bytes, "valid"));
    }
}

test "symlink targets stay relative and never contain parent components" {
    const valid = [_][]const u8{
        "target",
        "nested/target",
        ".",
        "./target",
        "nested/./target",
        ".stfolder",
    };
    for (valid) |target| try validateTarget(target);

    const invalid = [_][]const u8{
        "",
        "/absolute",
        "../outside",
        "nested/..",
        "nested/../../outside",
        "nested//target",
        "back\\slash",
        "line\nfeed",
    };
    for (invalid) |target| {
        try testing.expectError(error.InvalidTarget, validateTarget(target));
    }
}

test "full Unicode folding detects case aliases" {
    try testing.expect(eqlFold("Dir/File.txt", "dir/file.TXT"));
    try testing.expect(eqlFold("Stra\u{00df}e", "STRASSE"));
    try testing.expect(eqlFold("\u{03a3}", "\u{03c2}"));
    try testing.expect(eqlFold("\u{0130}", "i\u{0307}"));
    try testing.expect(!eqlFold("file", "files"));
    try testing.expect(!eqlFold(testingx.hex("ff"), testingx.hex("ff")));
}

test "full folding handles bounded names without scratch" {
    var folded_input: [path_length_max]u8 = undefined;
    for (0..path_length_max / 2) |index| {
        folded_input[index * 2] = 0xc3;
        folded_input[index * 2 + 1] = 0x9f;
    }
    var ascii_input: [path_length_max]u8 = @splat('s');
    try testing.expect(eqlFold(&folded_input, &ascii_input));
    ascii_input[path_length_max - 1] = 't';
    try testing.expect(!eqlFold(&folded_input, &ascii_input));
}

test "fold keys preserve every code point from expanding Unicode folds" {
    var arena: ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const key = try foldKey(allocator, "Stra\u{00df}e/\u{0390}");
    try testing.expectEqualStrings("strasse/\u{03b9}\u{0308}\u{0301}", key);

    var longest: [path_length_max]u8 = undefined;
    for (0..path_length_max / 2) |index| {
        var encoded: [4]u8 = undefined;
        const length = try unicode.utf8Encode(0x0390, &encoded);
        @memcpy(longest[index * 2 ..][0..length], encoded[0..length]);
    }
    const expanded = try foldKey(allocator, &longest);
    try testing.expectEqual(@as(usize, 3 * path_length_max), expanded.len);
    const expected = "\u{03b9}\u{0308}\u{0301}";
    for (0..path_length_max / 2) |index| {
        const start = index * expected.len;
        try testing.expectEqualStrings(expected, expanded[start..][0..expected.len]);
    }
    try testing.expectError(error.InvalidName, foldKey(allocator, testingx.hex("ff")));
}

test "parent opens existing ancestors and borrows the leaf" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
    defer temporary.cleanup();
    try temporary.dir.createDir(testing.io, "a", .default_dir);
    try temporary.dir.createDir(testing.io, "a/b", .default_dir);

    const name = "a/b/leaf";
    const result = try parent(testing.io, temporary.dir, name);
    try testing.expectEqualStrings("leaf", result.leaf);
    try testing.expect(result.leaf.ptr == name[4..].ptr);
    try result.dir.createDir(testing.io, "proof", .default_dir);
    result.close(testing.io);
    try temporary.dir.deleteDir(testing.io, "a/b/proof");

    const root_result = try parent(testing.io, temporary.dir, "leaf");
    root_result.close(testing.io);
    const again = try parent(testing.io, temporary.dir, "leaf");
    again.close(testing.io);
}

test "parent never creates missing ancestors" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
    defer temporary.cleanup();

    try testing.expectError(
        error.FileNotFound,
        parent(testing.io, temporary.dir, "missing/leaf"),
    );
    try testing.expectError(error.FileNotFound, temporary.dir.statFile(
        testing.io,
        "missing",
        .{ .follow_symlinks = false },
    ));
    try testing.expectError(
        error.InvalidName,
        parent(testing.io, temporary.dir, "../outside"),
    );
}

test "parent rejects a symlink ancestor escape" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = false,
    });
    defer temporary.cleanup();
    try temporary.dir.createDir(testing.io, "tree", .default_dir);
    try temporary.dir.createDir(testing.io, "outside", .default_dir);
    const root = try temporary.dir.openDir(testing.io, "tree", .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = false,
    });
    defer root.close(testing.io);
    try root.symLink(testing.io, "../outside", "escape", .{ .is_directory = true });

    if (parent(testing.io, root, "escape/new")) |opened| {
        opened.close(testing.io);
        return error.ExpectedSymlinkRejection;
    } else |err| {
        try testing.expect(err == error.NotDir or err == error.SymLinkLoop);
    }
    try testing.expectError(error.FileNotFound, temporary.dir.statFile(
        testing.io,
        "outside/new",
        .{ .follow_symlinks = false },
    ));
}
