//! Pull one file from a pinned Syncthing peer over loopback TLS 1.3.

const std = @import("std");
const crypto = std.crypto;
const Sha256 = crypto.hash.sha2.Sha256;
const secureZero = crypto.secureZero;
const assert = std.debug.assert;
const fmt = std.fmt;
const Io = std.Io;
const net = Io.net;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const cli = @import("cli");
const stdio = @import("stdx").stdio;
const testingx = @import("testingx");
const tls_std = @import("tls_std");
const tls = tls_std.core;

const device_id = @import("device_id.zig");
const session = @import("session.zig");
const transfer = @import("transfer.zig");
const wire = @import("wire.zig");

const alpn_protocol = "bep/1.0";
const certificate_pem_limit = 64 * 1024;
const key_pem_limit = 16 * 1024;

const usage =
    \\Usage: syncomatic-pull CERT_PEM KEY_PEM PEER_DEVICE_ID PORT FOLDER NAME OUTPUT_DIR
    \\
;

const Arguments = struct {
    cert_path: []const u8,
    key_path: []const u8,
    peer_device_id: []const u8,
    port: u16,
    folder: []const u8,
    name: []const u8,
    output_path: []const u8,
};

const LoadedCredentials = struct {
    leaf_der: []const u8,
    local_id: [32]u8,
    private_key: tls.signature.PrivateKey,
};

pub fn main(init: std.process.Init) u8 {
    var args: cli.Args = .init(init.minimal.args);
    defer args.deinit();
    defer stdio.flush();

    const arguments = parseArgs(&args) catch {
        stdio.err.writeAll(usage);
        return 2;
    };
    run(init.gpa, init.arena.allocator(), init.io, arguments) catch |err| {
        stdio.err.print("syncomatic-pull: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn run(gpa: Allocator, arena: Allocator, io: Io, arguments: Arguments) !void {
    try transfer.validateName(arguments.name);
    const peer_id = try device_id.parse(arguments.peer_device_id);

    const output_dir = try Io.Dir.cwd().openDir(io, arguments.output_path, .{
        .access_sub_paths = true,
        .iterate = false,
        .follow_symlinks = true,
    });
    defer output_dir.close(io);

    var credentials = try loadCredentials(
        arena,
        io,
        arguments.cert_path,
        arguments.key_path,
    );
    defer credentials.private_key.deinit();
    const cert_chain: [1][]const u8 = .{credentials.leaf_der};

    const address: net.IpAddress = .{ .ip4 = .loopback(arguments.port) };
    const socket = try address.connect(io, .{
        .mode = .stream,
        .protocol = .tcp,
        .timeout = .none,
    });
    var connection: tls_std.Client = undefined;
    var scratch: tls_std.Client.Scratch = .init;
    errdefer connection.deinit();
    try connection.connect(io, socket, .{
        .host = "syncthing",
        .verify = .leaf_fingerprint,
        .alpn = &.{alpn_protocol},
        .hybrid = .recommended,
        .advertised_groups = null,
        .key_share_groups = null,
        .record_size_limit = null,
        .client_credentials = .{
            .cert_chain = &cert_chain,
            .signer = credentials.private_key.signer(),
        },
    }, &scratch);
    defer connection.close();

    const info = connection.info();
    const fingerprint = info.peer_fingerprint orelse return error.PeerMismatch;
    try authorizePeer(&peer_id, &fingerprint, info.alpn);
    try session.pull(
        gpa,
        io,
        connection.reader(),
        connection.writer(),
        credentials.local_id,
        peer_id,
        arguments.folder,
        arguments.name,
        output_dir,
    );
}

fn loadCredentials(
    arena: Allocator,
    io: Io,
    cert_path: []const u8,
    key_path: []const u8,
) !LoadedCredentials {
    const cwd: Io.Dir = .cwd();
    const cert_pem = try cwd.readFileAlloc(
        io,
        cert_path,
        arena,
        .limited(certificate_pem_limit),
    );
    const key_pem = try cwd.readFileAlloc(io, key_path, arena, .limited(key_pem_limit));
    defer secureZero(u8, key_pem);

    const der_storage = try arena.alloc(u8, cert_pem.len);
    var chain_storage: [1][]const u8 = undefined;
    const decoded: tls.CertificateChain = try .fromPem(
        cert_pem,
        der_storage,
        &chain_storage,
    );
    assert(decoded == .slice);
    assert(decoded.slice.len == 1);

    var private_key: tls.signature.PrivateKey = try .fromPemAuto(key_pem);
    errdefer private_key.deinit();
    try private_key.pairsWith(decoded.slice[0]);

    var local_id: [32]u8 = undefined;
    Sha256.hash(decoded.slice[0], &local_id, .{});
    return .{
        .leaf_der = decoded.slice[0],
        .local_id = local_id,
        .private_key = private_key,
    };
}

fn authorizePeer(
    expected: *const [32]u8,
    actual: ?*const tls.certificate.Fingerprint,
    selected_alpn: ?[]const u8,
) error{ PeerMismatch, AlpnMismatch }!void {
    const fingerprint = actual orelse return error.PeerMismatch;
    if (!mem.eql(u8, fingerprint, expected)) return error.PeerMismatch;
    const selected = selected_alpn orelse return error.AlpnMismatch;
    if (!mem.eql(u8, selected, alpn_protocol)) return error.AlpnMismatch;
}

fn parseArgs(args: *cli.Args) error{InvalidArgument}!Arguments {
    const cert_path = try nextPositional(args);
    const key_path = try nextPositional(args);
    const peer_device_id = try nextPositional(args);
    const port_text = try nextPositional(args);
    const folder = try nextPositional(args);
    const name = try nextPositional(args);
    const output_path = try nextPositional(args);
    if (args.next() != null) return error.InvalidArgument;

    return .{
        .cert_path = cert_path,
        .key_path = key_path,
        .peer_device_id = peer_device_id,
        .port = try parsePort(port_text),
        .folder = folder,
        .name = name,
        .output_path = output_path,
    };
}

fn nextPositional(args: *cli.Args) error{InvalidArgument}![]const u8 {
    const token = args.next() orelse return error.InvalidArgument;
    if (token != .positional) return error.InvalidArgument;
    return token.positional;
}

fn parsePort(text: []const u8) error{InvalidArgument}!u16 {
    const port = fmt.parseInt(u16, text, 10) catch return error.InvalidArgument;
    if (port == 0) return error.InvalidArgument;
    return port;
}

test "parseArgs accepts exactly seven positionals" {
    var args: cli.Args = .fromSlice(&.{
        "cert.pem",
        "key.pem",
        "DEVICE-ID",
        "22000",
        "interop",
        "payload.bin",
        "out",
    });
    const parsed = try parseArgs(&args);
    try testing.expectEqualStrings("cert.pem", parsed.cert_path);
    try testing.expectEqualStrings("key.pem", parsed.key_path);
    try testing.expectEqualStrings("DEVICE-ID", parsed.peer_device_id);
    try testing.expectEqual(@as(u16, 22000), parsed.port);
    try testing.expectEqualStrings("interop", parsed.folder);
    try testing.expectEqualStrings("payload.bin", parsed.name);
    try testing.expectEqualStrings("out", parsed.output_path);
}

test "parseArgs rejects options, wrong arity, and invalid ports" {
    var missing: cli.Args = .fromSlice(&.{ "cert.pem", "key.pem" });
    try testing.expectError(error.InvalidArgument, parseArgs(&missing));

    var extra: cli.Args = .fromSlice(&.{
        "c", "k", "p", "1", "f", "n", "o", "extra",
    });
    try testing.expectError(error.InvalidArgument, parseArgs(&extra));

    var option: cli.Args = .fromSlice(&.{
        "c", "k", "p", "1", "f", "n", "--output",
    });
    try testing.expectError(error.InvalidArgument, parseArgs(&option));

    var bad_port: cli.Args = .fromSlice(&.{
        "c", "k", "p", "http", "f", "n", "o",
    });
    try testing.expectError(error.InvalidArgument, parseArgs(&bad_port));

    var zero_port: cli.Args = .fromSlice(&.{
        "c", "k", "p", "0", "f", "n", "o",
    });
    try testing.expectError(error.InvalidArgument, parseArgs(&zero_port));
}

test "peer authorization checks the pin before requiring exact ALPN" {
    const peer: [32]u8 = testingx.hex(
        "0000000000000000000000000000000000000000000000000000000000000000",
    )[0..32].*;
    const other: [32]u8 = testingx.hex(
        "0101010101010101010101010101010101010101010101010101010101010101",
    )[0..32].*;

    try authorizePeer(&peer, &peer, alpn_protocol);
    try testing.expectError(error.PeerMismatch, authorizePeer(&peer, &other, alpn_protocol));
    try testing.expectError(error.PeerMismatch, authorizePeer(&peer, null, alpn_protocol));
    try testing.expectError(error.AlpnMismatch, authorizePeer(&peer, &peer, null));
    try testing.expectError(error.AlpnMismatch, authorizePeer(&peer, &peer, "bep/1.1"));
    try testing.expectError(error.PeerMismatch, authorizePeer(&peer, &other, null));
}

test {
    _ = device_id;
    _ = session;
    _ = wire;
    _ = transfer;
}
