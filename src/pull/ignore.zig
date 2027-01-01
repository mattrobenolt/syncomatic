//! A bounded, no-follow subset of Syncthing v2.2.0 `.stignore` rules.
//!
//! The subset supports blank lines, `//` comments, literal UTF-8 components and
//! paths, a leading root `/`, `*` and `?` within components, and trailing `/` or
//! `/**` for descendants only. As in stock, every other rule also ignores
//! descendants of a match, and unrooted rules can start at any component.
//! Matching is case-sensitive. Stock's Unicode whitespace trimming and NFC
//! pattern normalization are applied before parsing; callers supply validated
//! NFC relative paths.
//!
//! Includes, negation, option prefixes, escapes, classes, alternatives, and
//! globstars other than a terminal `/**` are rejected while loading. A file is
//! at most 64 KiB, with 256 rules, 1024 bytes per pattern, 16 components, and
//! 255 bytes per component. The pinned baskingspot dependencies expose no glob
//! matcher, so component matching is an iterative, allocation-free wildcard
//! scan. Matching never follows the filesystem.

const std = @import("std");
const ArrayList = std.ArrayList;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;
const unicode = std.unicode;

const testingx = @import("testingx");
const text_package = @import("text");
const normalize = text_package.normalize;
const text_unicode = text_package.unicode;

const ignore_filename = ".stignore";
const ignore_file_size_max: u64 = 64 * 1024;
const rule_count_max: u32 = 256;
const pattern_size_max: u32 = 1024;
const component_size_max: u32 = 255;
const component_count_max: u32 = 16;

const Pattern = struct {
    text: []const u8,
    rooted: bool,
    subtree_only: bool,

    fn matchesAt(self: *const Pattern, name: []const u8, start: usize) bool {
        var pattern_offset: usize = 0;
        var name_offset = start;
        while (pattern_offset < self.text.len) {
            if (name_offset >= name.len) return false;
            const pattern_end = mem.findScalarPos(u8, self.text, pattern_offset, '/') orelse
                self.text.len;
            const name_end = mem.findScalarPos(u8, name, name_offset, '/') orelse name.len;
            const pattern_component = self.text[pattern_offset..pattern_end];
            const name_component = name[name_offset..name_end];
            if (!componentMatches(pattern_component, name_component)) return false;

            pattern_offset = if (pattern_end < self.text.len) pattern_end + 1 else pattern_end;
            name_offset = if (name_end < name.len) name_end + 1 else name_end;
        }
        return !self.subtree_only or name_offset < name.len;
    }
};

pub const Rules = struct {
    patterns: []const Pattern,

    pub const empty: Rules = .{ .patterns = &.{} };

    /// Load the root's regular `.stignore` without following a final symlink.
    /// A missing file is an empty rule set; all other open and read errors fail.
    pub fn load(arena: Allocator, io: Io, root: Io.Dir) !Rules {
        const bytes = (try readIgnoreFile(arena, io, root)) orelse return .empty;
        return parse(arena, bytes);
    }

    /// Return true when a validated, slash-separated relative name is ignored.
    /// Matching any ancestor is sufficient because stock appends `/**` to
    /// ordinary rules. A subtree-only rule instead requires a proper descendant.
    pub fn matches(self: *const Rules, name: []const u8) bool {
        if (name.len == 0 or name.len > pattern_size_max) return false;
        if (name[0] == '/' or name[name.len - 1] == '/') return false;

        for (self.patterns) |*pattern| {
            var start: usize = 0;
            while (start < name.len) {
                if (pattern.matchesAt(name, start)) return true;
                if (pattern.rooted) break;
                const slash = mem.findScalarPos(u8, name, start, '/') orelse break;
                start = slash + 1;
            }
        }
        return false;
    }
};

pub fn readIgnoreFile(arena: Allocator, io: Io, root: Io.Dir) !?[]u8 {
    // Reject a FIFO before it can block open, then repeat the type check on the
    // no-follow descriptor so a type swap fails closed.
    const path_stat = root.statFile(io, ignore_filename, .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |other| return other,
    };
    if (path_stat.kind != .file) return error.UnsupportedIgnoreFile;
    if (path_stat.size > ignore_file_size_max) return error.IgnoreFileTooLarge;

    const file = root.openFile(io, ignore_filename, .{
        .mode = .read_only,
        .allow_directory = false,
        .path_only = false,
        .lock = .none,
        .lock_nonblocking = false,
        .allow_ctty = false,
        .follow_symlinks = false,
        .resolve_beneath = true,
    }) catch |err| switch (err) {
        error.SymLinkLoop => return error.UnsupportedIgnoreFile,
        else => |other| return other,
    };
    defer file.close(io);

    const stat = try file.stat(io);
    if (stat.kind != .file) return error.UnsupportedIgnoreFile;
    if (stat.size > ignore_file_size_max) return error.IgnoreFileTooLarge;

    var file_reader = file.reader(io, &.{});
    const bytes = file_reader.interface.allocRemaining(
        arena,
        .limited(ignore_file_size_max + 1),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return error.IgnoreFileTooLarge,
        error.ReadFailed => return file_reader.err.?,
    };
    if (bytes.len > ignore_file_size_max) return error.IgnoreFileTooLarge;
    return bytes;
}

fn parse(arena: Allocator, bytes: []const u8) !Rules {
    if (!unicode.utf8ValidateSlice(bytes)) return error.InvalidUtf8;
    var patterns: ArrayList(Pattern) = .empty;
    var lines = mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |raw_line| {
        const line = (try prepareLine(arena, raw_line)) orelse continue;
        if (patterns.items.len == rule_count_max) return error.TooManyRules;
        try patterns.append(arena, try parsePattern(line));
    }
    return .{ .patterns = try patterns.toOwnedSlice(arena) };
}

/// Apply Go strings.TrimSpace's Unicode White_Space policy, then stock's NFC
/// normalization. Null denotes a blank line or a comment.
fn prepareLine(arena: Allocator, raw_line: []const u8) !?[]const u8 {
    var decoded: ArrayList(u21) = .empty;
    const view: unicode.Utf8View = .initUnchecked(raw_line);
    var iterator = view.iterator();
    while (iterator.nextCodepoint()) |codepoint| try decoded.append(arena, codepoint);

    var start: usize = 0;
    while (start < decoded.items.len and text_unicode.isWhiteSpace(decoded.items[start])) {
        start += 1;
    }
    var end = decoded.items.len;
    while (end > start and text_unicode.isWhiteSpace(decoded.items[end - 1])) {
        end -= 1;
    }
    const trimmed = decoded.items[start..end];
    if (trimmed.len == 0) return null;
    if (trimmed.len >= 2 and trimmed[0] == '/' and trimmed[1] == '/') return null;

    const normalized = try normalize.normalize(arena, .nfc, trimmed);
    var bytes: ArrayList(u8) = .empty;
    for (normalized) |codepoint| {
        var encoded: [4]u8 = undefined;
        const length = try unicode.utf8Encode(codepoint, &encoded);
        try bytes.appendSlice(arena, encoded[0..length]);
    }
    const owned = try bytes.toOwnedSlice(arena);
    return owned;
}

fn parsePattern(line: []const u8) !Pattern {
    if (line.len == 0) return error.InvalidPattern;
    if (line.len > pattern_size_max) return error.PatternTooLong;
    if (mem.startsWith(u8, line, "#include")) return error.UnsupportedPattern;
    if (mem.startsWith(u8, line, "#escape")) return error.UnsupportedPattern;
    if (line[0] == '!' or mem.startsWith(u8, line, "(?")) {
        return error.UnsupportedPattern;
    }

    var text = line;
    const rooted = text[0] == '/';
    if (rooted) text = text[1..];

    var subtree_only = false;
    if (mem.endsWith(u8, text, "/")) {
        subtree_only = true;
        text = text[0 .. text.len - 1];
    } else if (mem.endsWith(u8, text, "/**")) {
        subtree_only = true;
        text = text[0 .. text.len - 3];
    }
    if (text.len == 0) return error.InvalidPattern;
    try validatePattern(text);
    return .{ .text = text, .rooted = rooted, .subtree_only = subtree_only };
}

fn validatePattern(text: []const u8) !void {
    var offset: usize = 0;
    var component_count: u32 = 0;
    while (offset < text.len) {
        const end = mem.findScalarPos(u8, text, offset, '/') orelse text.len;
        const component = text[offset..end];
        if (component.len == 0) return error.InvalidPattern;
        if (component.len > component_size_max) return error.ComponentTooLong;
        if (mem.eql(u8, component, ".") or mem.eql(u8, component, "..")) {
            return error.InvalidPattern;
        }
        try validateComponent(component);

        component_count += 1;
        if (component_count > component_count_max) return error.TooManyComponents;
        if (end == text.len) return;
        offset = end + 1;
    }
    return error.InvalidPattern;
}

fn validateComponent(component: []const u8) !void {
    var previous_star = false;
    for (component) |byte| {
        if (byte < 0x20 or byte == 0x7f) return error.InvalidPattern;
        switch (byte) {
            '\\', '[', ']', '{', '}' => return error.UnsupportedPattern,
            '*' => {
                if (previous_star) return error.UnsupportedPattern;
                previous_star = true;
            },
            else => previous_star = false,
        }
    }
}

/// Match one component with a single-star backtrack. A question mark consumes
/// one UTF-8 codepoint, while a star consumes zero or more whole codepoints.
fn componentMatches(pattern: []const u8, name: []const u8) bool {
    var pattern_index: usize = 0;
    var name_index: usize = 0;
    var star_pattern: ?usize = null;
    var star_name: usize = 0;

    while (name_index < name.len) {
        if (pattern_index < pattern.len and pattern[pattern_index] == '*') {
            pattern_index += 1;
            star_pattern = pattern_index;
            star_name = name_index;
            continue;
        }

        if (pattern_index < pattern.len) {
            const name_length = runeLength(name, name_index) orelse return false;
            if (pattern[pattern_index] == '?') {
                pattern_index += 1;
                name_index += name_length;
                continue;
            }

            const pattern_length = runeLength(pattern, pattern_index) orelse return false;
            if (pattern_length == name_length and mem.eql(
                u8,
                pattern[pattern_index .. pattern_index + pattern_length],
                name[name_index .. name_index + name_length],
            )) {
                pattern_index += pattern_length;
                name_index += name_length;
                continue;
            }
        }

        if (star_pattern) |after_star| {
            const name_length = runeLength(name, star_name) orelse return false;
            star_name += name_length;
            name_index = star_name;
            pattern_index = after_star;
            continue;
        }
        return false;
    }

    while (pattern_index < pattern.len and pattern[pattern_index] == '*') {
        pattern_index += 1;
    }
    return pattern_index == pattern.len;
}

fn runeLength(bytes: []const u8, index: usize) ?usize {
    const length: usize = unicode.utf8ByteSequenceLength(bytes[index]) catch return null;
    if (length > bytes.len - index) return null;
    if (!unicode.utf8ValidateSlice(bytes[index..][0..length])) return null;
    return length;
}

fn writeTestFile(dir: Io.Dir, name: []const u8, data: []const u8) !void {
    try dir.writeFile(testing.io, .{
        .sub_path = name,
        .data = data,
        .flags = .{
            .read = false,
            .truncate = true,
            .exclusive = false,
            .lock = .none,
            .lock_nonblocking = false,
            .permissions = .default_file,
            .resolve_beneath = true,
        },
    });
}

fn expectMatch(rules: *const Rules, name: []const u8, expected: bool) !void {
    try testing.expectEqual(expected, rules.matches(name));
}

test "empty and missing rules match nothing" {
    const empty: Rules = .empty;
    try expectMatch(&empty, "ordinary", false);

    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const rules: Rules = try .load(arena_state.allocator(), testing.io, temporary.dir);
    try expectMatch(&rules, "ordinary", false);
}

test "literal paths, comments, and root anchors follow stock expansion" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const rules = try parse(arena_state.allocator(),
        \\  // comment
        \\foo
        \\dir/file
        \\/rooted
        \\#snapshot
        \\
    );
    const cases = .{
        .{ "foo", true },
        .{ "a/foo", true },
        .{ "a/foo/child", true },
        .{ "food", false },
        .{ "dir/file", true },
        .{ "a/dir/file", true },
        .{ "a/dir/file/child", true },
        .{ "dir/other", false },
        .{ "rooted", true },
        .{ "rooted/child", true },
        .{ "a/rooted", false },
        .{ "#snapshot", true },
        .{ "a/#snapshot/child", true },
    };
    inline for (cases) |case| try expectMatch(&rules, case[0], case[1]);
}

test "rooted and unrooted subtree rules distinguish the directory itself" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const rules = try parse(arena_state.allocator(), "/build\ncache/**\ntmp/\n");
    const cases = .{
        .{ "build", true },
        .{ "build/object", true },
        .{ "a/build", false },
        .{ "cache", false },
        .{ "cache/object", true },
        .{ "a/cache", false },
        .{ "a/cache/object", true },
        .{ "tmp", false },
        .{ "tmp/object", true },
        .{ "a/tmp", false },
        .{ "a/tmp/object", true },
    };
    inline for (cases) |case| try expectMatch(&rules, case[0], case[1]);
}

test "wildcards stay in components and honor ignored ancestors" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const rules = try parse(arena, "*.o\nte*ne\n/photo?.png\n");
    const cases = .{
        .{ "main.o", true },
        .{ "dir/main.o", true },
        .{ "dir.o/child", true },
        .{ "main.obj", false },
        .{ "telephone", true },
        .{ "subdir/telephone", true },
        .{ "tele/phone", false },
        .{ "photo1.png", true },
        .{ "photoé.png", true },
        .{ "photo.png", false },
        .{ "subdir/photo1.png", false },
    };
    inline for (cases) |case| try expectMatch(&rules, case[0], case[1]);

    const one_character = try parse(arena, "?");
    try expectMatch(&one_character, "春", true);
    try expectMatch(&one_character, "ab", false);
}

test "wildcard backtracking handles partial suffix matches" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const rules = try parse(arena_state.allocator(), "*ab\na*b?c\n");
    try expectMatch(&rules, "ab", true);
    try expectMatch(&rules, "xxab", true);
    try expectMatch(&rules, "xxac", false);
    try expectMatch(&rules, "a12b3c", true);
    try expectMatch(&rules, "a12b33c", false);
}

test "patterns use stock Unicode trimming and NFC normalization" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const rules = try parse(
        arena_state.allocator(),
        "\u{2000}// comment\u{2001}\n" ++
            "\u{3000}\n" ++
            "\u{00a0}/cafe\u{0301}\u{2003}\n" ++
            "\u{0085}cache\u{202f}\n",
    );
    try testing.expectEqual(@as(usize, 2), rules.patterns.len);
    try expectMatch(&rules, "caf\u{00e9}", true);
    try expectMatch(&rules, "caf\u{00e9}/child", true);
    try expectMatch(&rules, "nested/caf\u{00e9}", false);
    try expectMatch(&rules, "cache", true);
    try expectMatch(&rules, "nested/cache/child", true);
}

test "unsupported Syncthing forms fail before matching" {
    const unsupported = [_][]const u8{
        "#include more-rules",
        "#escape=\\",
        "!foo",
        "(?i)foo",
        "(?d)foo",
        "a[bc]",
        "{a,b}",
        "a\\b",
        "a**b",
        "a/**/b",
        "**",
        "**/a",
        "a/**/",
    };
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    for (unsupported) |text| {
        try testing.expectError(error.UnsupportedPattern, parse(arena_state.allocator(), text));
    }
}

test "malformed paths and controls are invalid patterns" {
    const invalid = [_][]const u8{
        "/",
        "a//b",
        ".",
        "..",
        "a/.",
        "a/..",
        "a\x00b",
        "a\x01b",
    };
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    for (invalid) |text| {
        try testing.expectError(error.InvalidPattern, parse(arena_state.allocator(), text));
    }
}

test "pattern bounds reject oversized components, paths, depth, and rule counts" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var long_component: [component_size_max + 1]u8 = undefined;
    @memset(&long_component, 'a');
    try testing.expectError(error.ComponentTooLong, parse(arena, &long_component));

    var long_pattern: [pattern_size_max + 1]u8 = undefined;
    @memset(&long_pattern, 'a');
    try testing.expectError(error.PatternTooLong, parse(arena, &long_pattern));
    try testing.expectError(
        error.TooManyComponents,
        parse(arena, "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a"),
    );

    var too_many: [(rule_count_max + 1) * 2]u8 = undefined;
    for (0..rule_count_max + 1) |index| {
        too_many[index * 2] = 'a';
        too_many[index * 2 + 1] = '\n';
    }
    try testing.expectError(error.TooManyRules, parse(arena, &too_many));
}

test "invalid UTF-8 is rejected even in a comment" {
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.InvalidUtf8,
        parse(arena_state.allocator(), testingx.hex("2f 2f 20 ff")),
    );
}

test "load rejects a symlink .stignore without following it" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try writeTestFile(temporary.dir, "real-rules", "ignored\n");
    try temporary.dir.symLink(testing.io, "real-rules", ignore_filename, .{
        .is_directory = false,
    });

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.UnsupportedIgnoreFile,
        Rules.load(arena_state.allocator(), testing.io, temporary.dir),
    );
}

test "load rejects a non-regular .stignore" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try temporary.dir.createDir(testing.io, ignore_filename, .default_dir);

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.UnsupportedIgnoreFile,
        Rules.load(arena_state.allocator(), testing.io, temporary.dir),
    );
}

test "load rejects an overlarge .stignore" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    const size: usize = @intCast(ignore_file_size_max + 1);
    const bytes = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(bytes);
    @memset(bytes, 'a');
    try writeTestFile(temporary.dir, ignore_filename, bytes);

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(
        error.IgnoreFileTooLarge,
        Rules.load(arena_state.allocator(), testing.io, temporary.dir),
    );
}

test "load parses a bounded regular file" {
    var temporary = testing.tmpDir(.{ .access_sub_paths = true });
    defer temporary.cleanup();
    try writeTestFile(temporary.dir, ignore_filename, "// local\n*.o\r\n/build\n");

    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const rules: Rules = try .load(arena_state.allocator(), testing.io, temporary.dir);
    try expectMatch(&rules, "dir/object.o", true);
    try expectMatch(&rules, "build/object", true);
    try expectMatch(&rules, "dir/build", false);
}
