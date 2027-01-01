//! Parse canonical Syncthing device IDs into their 32-byte certificate digest.
//!
//! A canonical ID is the unpadded RFC 4648 base32 encoding of the digest,
//! split into four 13-symbol blocks with a check symbol appended to each block
//! and grouped as eight 7-symbol chunks separated by hyphens. Syncthing's own
//! parser also accepts lowercase, ungrouped, typo-corrected and old-style
//! spellings; this parser accepts only the canonical wire form so a peer
//! identifier has one representation.

const std = @import("std");
const assert = std.debug.assert;
const testing = std.testing;

const rfc4648 = @import("stdx").base32.rfc4648;
const testingx = @import("testingx");

const digest_len = 32;
const data_symbols = 52;
const block_data_symbols = 13;
const block_symbols = block_data_symbols + 1;
const blocks = 4;
const checked_symbols = blocks * block_symbols;
const chunk_symbols = 7;
const chunks = 8;
const grouped_len = chunks * chunk_symbols + (chunks - 1);
const separator = '-';

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const radix: u16 = alphabet.len;
const invalid_symbol: u8 = 0xFF;

/// Maps each byte to its 5-bit RFC 4648 value, or `invalid_symbol`.
const symbol_values: [256]u8 = blk: {
    var table: [256]u8 = @splat(invalid_symbol);
    for (alphabet, 0..) |symbol, value| table[symbol] = @intCast(value);
    break :blk table;
};

/// Reasons a peer identifier is not a canonical Syncthing device ID.
pub const Error = error{
    /// The text is not 63 bytes long.
    InvalidLength,
    /// A hyphen is missing, misplaced, or appears inside a chunk.
    InvalidGrouping,
    /// A symbol is outside the uppercase RFC 4648 base32 alphabet.
    InvalidSymbol,
    /// One of the four check symbols does not match its 13-symbol block.
    InvalidCheckDigit,
    /// The final base32 symbol has nonzero unused low bits.
    InvalidPadding,
};

/// Decode a canonical Syncthing device ID into its 32-byte certificate digest.
pub fn parse(text: []const u8) Error![digest_len]u8 {
    if (text.len != grouped_len) return error.InvalidLength;

    const unpacked = try unpack(text);
    const data = try verifyChecks(&unpacked);

    var digest: [digest_len]u8 = undefined;
    try decodeDigest(&digest, &data);
    return digest;
}

/// Remove the display hyphens and validate every symbol and separator.
fn unpack(text: []const u8) Error![checked_symbols]u8 {
    assert(text.len == grouped_len);

    var symbols: [checked_symbols]u8 = undefined;
    for (0..chunks) |chunk| {
        const start = chunk * (chunk_symbols + 1);
        if (chunk > 0) {
            if (text[start - 1] != separator) return error.InvalidGrouping;
        }

        const dest = chunk * chunk_symbols;
        for (0..chunk_symbols) |offset| {
            const symbol = text[start + offset];
            if (symbol == separator) return error.InvalidGrouping;
            if (symbol_values[symbol] == invalid_symbol) return error.InvalidSymbol;
            symbols[dest + offset] = symbol;
        }
    }
    return symbols;
}

/// Verify all four check symbols and strip them from the data symbols.
fn verifyChecks(unpacked: *const [checked_symbols]u8) Error![data_symbols]u8 {
    var data: [data_symbols]u8 = undefined;
    for (0..blocks) |block| {
        const source = block * block_symbols;
        const dest = block * block_data_symbols;
        const block_data = unpacked[source..][0..block_data_symbols];

        @memcpy(data[dest..][0..block_data_symbols], block_data);
        if (unpacked[source + block_data_symbols] != checkDigit(block_data)) {
            return error.InvalidCheckDigit;
        }
    }
    return data;
}

/// Syncthing's base32 check symbol over one 13-symbol block.
///
/// The factor alternates 1, 2, 1, 2; a doubled codepoint folds its carry back
/// into the low five bits, as upstream `luhn32` does.
fn checkDigit(block: []const u8) u8 {
    assert(block.len == block_data_symbols);

    var factor: u16 = 1;
    var sum: u16 = 0;
    for (block) |symbol| {
        const value: u16 = symbol_values[symbol];
        assert(value < radix);

        const addend = factor * value;
        factor = 3 - factor;
        sum += addend / radix + addend % radix;
    }

    const remainder = sum % radix;
    const check_index: usize = @intCast((radix - remainder) % radix);
    return alphabet[check_index];
}

/// Decode the 52 data symbols with the RFC 4648 codec and its tail-bit check.
fn decodeDigest(digest: *[digest_len]u8, data: *const [data_symbols]u8) Error!void {
    const decoded = rfc4648.decode(digest, data) catch |err| switch (err) {
        error.InvalidLength => return error.InvalidLength,
        error.InvalidSymbol => return error.InvalidSymbol,
        error.InvalidPadding => return error.InvalidPadding,
        // A 52-symbol string decodes to exactly 32 bytes, so a 32-byte
        // destination cannot be too small.
        error.NoSpaceLeft => unreachable,
    };
    assert(decoded.len == digest.len);
}

// Canonical vector from Syncthing v2.2.0
// lib/protocol/deviceid_test.go. The docs example exercises a canonical tail
// symbol of 'A' as well as the usual 'Q'.
const upstream_formatted = "P56IOI7-MZJNU2Y-IQGDREY-DM2MGTI-MGL3BXN-PQ6W5BM-TBBZ4TJ-XZWICQ2";
const docs_formatted = "MFZWI3D-BONSGYC-YLTMRWG-C43ENR5-QXGZDMM-FZWI3DP-BONSGYY-LTMRWAD";

const Rejected = struct {
    text: []const u8,
    expected: Error,
};

// Syncthing's lenient parser accepts these as aliases for the canonical ID;
// the strict parser rejects every one of them.
const noncanonical_upstream = [_]Rejected{
    .{
        .text = "P56IOI-7MZJNU-2IQGDR-EYDM2M-GTMGL3-BXNPQ6-W5BTBB-Z4TJXZ-WICQ",
        .expected = error.InvalidLength,
    },
    .{
        .text = "P56IOI-7MZJNU2Y-IQGDR-EYDM2M-GTI-MGL3-BXNPQ6-W5BM-TBB-Z4TJXZ-WICQ2",
        .expected = error.InvalidLength,
    },
    .{
        .text = "P56IOI7 MZJNU2I QGDREYD M2MGTMGL 3BXNPQ6W 5BTB BZ4T JXZWICQ",
        .expected = error.InvalidLength,
    },
    .{
        .text = "P56IOI7 MZJNU2Y IQGDREY DM2MGTI MGL3BXN PQ6W5BM TBBZ4TJ XZWICQ2",
        .expected = error.InvalidGrouping,
    },
    .{
        .text = "P56IOI7MZJNU2IQGDREYDM2MGTMGL3BXNPQ6W5BTBBZ4TJXZWICQ",
        .expected = error.InvalidLength,
    },
    .{
        .text = "p56ioi7mzjnu2iqgdreydm2mgtmgl3bxnpq6w5btbbz4tjxzwicq",
        .expected = error.InvalidLength,
    },
    .{
        .text = "P56IOI7MZJNU2YIQGDREYDM2MGTIMGL3BXNPQ6W5BMTBBZ4TJXZWICQ2",
        .expected = error.InvalidLength,
    },
    .{
        .text = "P561017MZJNU2YIQGDREYDM2MGTIMGL3BXNPQ6W5BMT88Z4TJXZWICQ2",
        .expected = error.InvalidLength,
    },
    .{
        .text = "p56ioi7mzjnu2yiqgdreydm2mgtimgl3bxnpq6w5bmtbbz4tjxzwicq2",
        .expected = error.InvalidLength,
    },
    .{
        .text = "p561017mzjnu2yiqgdreydm2mgtimgl3bxnpq6w5bmt88z4tjxzwicq2",
        .expected = error.InvalidLength,
    },
    .{ .text = "", .expected = error.InvalidLength },
    .{ .text = "a", .expected = error.InvalidLength },
    .{
        .text = "P56IOI7-MZJNU2-IQGDREY-DM2MGT-MGL3BXN-PQ6W5B-TBBZ4TJ-XZWICQ",
        .expected = error.InvalidLength,
    },
    .{
        .text = "P56IOI7MZJNU2IQGDREYDM2MGTMGL3BXNPQ6W5BTBBZ4TJXZWICQCCCC",
        .expected = error.InvalidLength,
    },
    .{
        .text = "p56ioi7mzjnu2iqgdreydm2mgtmgl3bxnpq6w5btbbz4tjxzwicqCCCC",
        .expected = error.InvalidLength,
    },
};

test "canonical upstream vector parses to its 32-byte digest" {
    const expected = testingx.hex(
        \\7f7c8723ecca5b4d22061c4981b34c34
        \\d865ec376be1eb74330873c9a6f9b205
    );
    const actual = try parse(upstream_formatted);
    try testing.expectEqualSlices(u8, expected, &actual);
}

test "canonical docs vector with an A tail parses" {
    const expected = testingx.hex(
        \\6173646c6173646c6173646c6173646c
        \\6173646c6173646c6173646c6173646c
    );
    const actual = try parse(docs_formatted);
    try testing.expectEqualSlices(u8, expected, &actual);
}

test "noncanonical upstream spellings are rejected" {
    for (noncanonical_upstream) |case| {
        try testing.expectError(case.expected, parse(case.text));
    }
}

test "every check digit is verified" {
    const check_positions = [_]usize{ 14, 30, 46, 62 };
    const replacements = [_]u8{ 'Z', 'J', 'N', '3' };
    for (check_positions, replacements) |position, replacement| {
        var corrupted: [grouped_len]u8 = upstream_formatted.*;
        corrupted[position] = replacement;
        try testing.expectError(error.InvalidCheckDigit, parse(&corrupted));
    }
}

test "every block check covers its data symbols" {
    const block_starts = [_]usize{ 0, 16, 32, 48 };
    const replacements = [_]u8{ 'Q', 'J', 'N', 'U' };
    for (block_starts, replacements) |position, replacement| {
        var corrupted: [grouped_len]u8 = upstream_formatted.*;
        corrupted[position] = replacement;
        try testing.expectError(error.InvalidCheckDigit, parse(&corrupted));
    }
}

test "grouping is exact" {
    const dash_positions = [_]usize{ 7, 15, 23, 31, 39, 47, 55 };
    for (dash_positions) |position| {
        var corrupted: [grouped_len]u8 = upstream_formatted.*;
        corrupted[position] = 'A';
        try testing.expectError(error.InvalidGrouping, parse(&corrupted));
    }

    var extra_dash: [grouped_len]u8 = upstream_formatted.*;
    extra_dash[0] = separator;
    try testing.expectError(error.InvalidGrouping, parse(&extra_dash));

    var space_separator: [grouped_len]u8 = upstream_formatted.*;
    space_separator[7] = ' ';
    try testing.expectError(error.InvalidGrouping, parse(&space_separator));
}

test "length is exact" {
    try testing.expectError(error.InvalidLength, parse(""));
    try testing.expectError(error.InvalidLength, parse(upstream_formatted[0..62]));
    try testing.expectError(
        error.InvalidLength,
        parse(upstream_formatted ++ "A"),
    );
    try testing.expectError(
        error.InvalidLength,
        parse("P56IOI7MZJNU2IQGDREYDM2MGTMGL3BXNPQ6W5BTBBZ4TJXZWICQ"),
    );
}

test "canonical tail bits are required" {
    // Both vectors have valid grouping and check digits; only the final base32
    // symbol has nonzero unused low bits.
    try testing.expectError(
        error.InvalidPadding,
        parse("P56IOI7-MZJNU2Y-IQGDREY-DM2MGTI-MGL3BXN-PQ6W5BM-TBBZ4TJ-XZWICRZ"),
    );
    try testing.expectError(
        error.InvalidPadding,
        parse("P56IOI7-MZJNU2Y-IQGDREY-DM2MGTI-MGL3BXN-PQ6W5BM-TBBZ4TJ-XZWICZR"),
    );
}

test "lowercase, padding and typo substitutions are rejected" {
    try testing.expectError(error.InvalidSymbol, parse(
        "p56ioi7-mzjnu2y-iqgdrey-dm2mgti-mgl3bxn-pq6w5bm-tbbz4tj-xzwicq2",
    ));
    try testing.expectError(error.InvalidSymbol, parse(
        "P56I0I7-MZJNU2Y-IQGDREY-DM2MGTI-MGL3BXN-PQ6W5BM-TBBZ4TJ-XZWICQ2",
    ));
    try testing.expectError(error.InvalidSymbol, parse(
        "P561OI7-MZJNU2Y-IQGDREY-DM2MGTI-MGL3BXN-PQ6W5BM-TBBZ4TJ-XZWICQ2",
    ));
    try testing.expectError(error.InvalidSymbol, parse(
        "P56IOI7-MZJNU2Y-IQGDREY-DM2MGTI-MGL38XN-PQ6W5BM-TBBZ4TJ-XZWICQ2",
    ));
    try testing.expectError(
        error.InvalidLength,
        parse(upstream_formatted ++ "===="),
    );

    var lowercase_check: [grouped_len]u8 = upstream_formatted.*;
    lowercase_check[14] = 'y';
    try testing.expectError(error.InvalidSymbol, parse(&lowercase_check));
}
