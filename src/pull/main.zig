//! Pull one file, run one bounded two-way round, or keep a Linux watch session over loopback TLS.

const std = @import("std");
const crypto = std.crypto;
const Sha256 = crypto.hash.sha2.Sha256;
const secureZero = crypto.secureZero;
const assert = std.debug.assert;
const fmt = std.fmt;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const path = Io.Dir.path;
const net = Io.net;
const Timestamp = Io.Timestamp;
const math = std.math;
const mem = std.mem;
const Allocator = mem.Allocator;
const linux = std.os.linux;
const posix = std.posix;
const testing = std.testing;
const builtin = @import("builtin");

const cli = @import("cli");
const stdio = @import("stdx").stdio;
const testingx = @import("testingx");
const tls_std = @import("tls_std");
const tls = tls_std.core;

const blocks = @import("blocks.zig");
const device_id = @import("device_id.zig");
const folder_mod = @import("folder.zig");
const Folder = folder_mod.Folder;
const history = @import("history.zig");
const scan = @import("scan.zig");
const session = @import("session.zig");
const sync_engine = @import("sync_engine.zig");
const sync_session = @import("sync_session.zig");
const transfer = @import("transfer.zig");
const vectors = @import("vectors.zig");
const watch = @import("watch.zig");
const watch_transport = @import("watch_transport.zig");
const wire = @import("wire.zig");

const alpn_protocol = "bep/1.0";
const certificate_pem_limit = 64 * 1024;
const key_pem_limit = 16 * 1024;

const usage =
    \\Usage: syncomatic-pull CERT_PEM KEY_PEM PEER_DEVICE_ID PORT FOLDER NAME OUTPUT_DIR
    \\    syncomatic-pull --sync CERT_PEM KEY_PEM PEER_DEVICE_ID PORT FOLDER SHARE_DIR STATE_DIR
    \\    syncomatic-pull --listen CERT_PEM KEY_PEM PEER_DEVICE_ID PORT FOLDER SHARE_DIR STATE_DIR
    \\    syncomatic-pull --watch CERT_PEM KEY_PEM PEER_DEVICE_ID PORT FOLDER SHARE_DIR STATE_DIR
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

const SyncArguments = struct {
    cert_path: []const u8,
    key_path: []const u8,
    peer_device_id: []const u8,
    port: u16,
    folder: []const u8,
    share_path: []const u8,
    state_path: []const u8,
};

const Command = union(enum) {
    pull: Arguments,
    sync: SyncArguments,
    listen: SyncArguments,
    watch: SyncArguments,
};

const RoundMode = enum { dial, listen };

const WatchBackoff = struct {
    failures: u32,

    const initial_ms: u32 = 100;
    const maximum_ms: u32 = 5_000;
    const maximum_doublings: u32 = 6;

    fn init() WatchBackoff {
        return .{ .failures = 0 };
    }

    fn next(self: *WatchBackoff) u32 {
        var delay = initial_ms;
        var remaining = @min(self.failures, maximum_doublings);
        while (remaining > 0) : (remaining -= 1) {
            delay = @min(maximum_ms, delay * 2);
        }
        self.failures +|= 1;
        return delay;
    }

    fn reset(self: *WatchBackoff) void {
        self.failures = 0;
    }
};

const watch_offline_interval_ms = 2_000;
const watch_backoff_reset_ms = 60_000;

const WatchAction = union(enum) {
    offline,
    dial,
    wait: Timestamp,
};

const WatchSchedule = struct {
    backoff: WatchBackoff,
    next_offline: Timestamp,
    retry_deadline: ?Timestamp,

    fn init(now: Timestamp) WatchSchedule {
        return .{
            .backoff = .init(),
            .next_offline = now,
            .retry_deadline = null,
        };
    }

    fn next(self: *const WatchSchedule, now: Timestamp) WatchAction {
        if (self.retry_deadline) |deadline| {
            if (now.compare(.gte, deadline)) return .dial;
            if (now.compare(.gte, self.next_offline)) return .offline;
            const wait_until = if (deadline.compare(.lt, self.next_offline))
                deadline
            else
                self.next_offline;
            return .{ .wait = wait_until };
        }
        if (now.compare(.gte, self.next_offline)) return .offline;
        return .dial;
    }

    fn didOffline(self: *WatchSchedule, now: Timestamp) void {
        // Measuring from completion prevents a slow scan from causing catch-up spins.
        self.next_offline = now.addDuration(.fromMilliseconds(watch_offline_interval_ms));
    }

    fn retry(self: *WatchSchedule, now: Timestamp) u32 {
        const delay_ms = self.backoff.next();
        self.retry_deadline = now.addDuration(.fromMilliseconds(delay_ms));
        return delay_ms;
    }
};

const ConnectionArguments = struct {
    cert_path: []const u8,
    key_path: []const u8,
    peer_id: [32]u8,
    port: u16,
    folder: []const u8,
};

const SyncDirectories = struct {
    share: Io.Dir,
    state: Io.Dir,

    fn close(self: *const SyncDirectories, io: Io) void {
        self.share.close(io);
        self.state.close(io);
    }
};

const SessionTarget = union(enum) {
    pull: struct {
        name: []const u8,
        output_dir: Io.Dir,
    },
    sync: SyncDirectories,
};

const DirectoryIdentity = struct {
    device: u64,
    inode: u64,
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

    const command = parseCommand(&args) catch {
        stdio.err.writeAll(usage);
        return 2;
    };
    runCommand(init.gpa, init.arena.allocator(), init.io, command) catch |err| {
        stdio.err.print("syncomatic-pull: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn runCommand(gpa: Allocator, arena: Allocator, io: Io, command: Command) !void {
    switch (command) {
        .pull => |arguments| try run(gpa, arena, io, arguments),
        .sync => |arguments| try runRound(gpa, arena, io, arguments, .dial),
        .listen => |arguments| try runRound(gpa, arena, io, arguments, .listen),
        .watch => |arguments| try runWatch(gpa, io, arguments),
    }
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

    const connection_arguments: ConnectionArguments = .{
        .cert_path = arguments.cert_path,
        .key_path = arguments.key_path,
        .peer_id = peer_id,
        .port = arguments.port,
        .folder = arguments.folder,
    };
    const target: SessionTarget = .{ .pull = .{
        .name = arguments.name,
        .output_dir = output_dir,
    } };
    return runAuthenticated(gpa, arena, io, connection_arguments, target);
}

fn runRound(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    arguments: SyncArguments,
    mode: RoundMode,
) !void {
    const peer_id = try device_id.parse(arguments.peer_device_id);
    const directories = try openSyncDirectories(io, arguments.share_path, arguments.state_path);
    defer directories.close(io);

    const connection_arguments: ConnectionArguments = .{
        .cert_path = arguments.cert_path,
        .key_path = arguments.key_path,
        .peer_id = peer_id,
        .port = arguments.port,
        .folder = arguments.folder,
    };
    return switch (mode) {
        .dial => runAuthenticated(gpa, arena, io, connection_arguments, .{ .sync = directories }),
        .listen => runListening(gpa, arena, io, connection_arguments, directories),
    };
}

fn runWatch(gpa: Allocator, io: Io, arguments: SyncArguments) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    const peer_id = try device_id.parse(arguments.peer_device_id);
    const directories = try openSyncDirectories(io, arguments.share_path, arguments.state_path);
    defer directories.close(io);

    var arena_state: ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var credentials = try loadCredentials(
        arena,
        io,
        arguments.cert_path,
        arguments.key_path,
    );
    defer credentials.private_key.deinit();

    var owner: Folder = undefined;
    try owner.init(
        gpa,
        io,
        credentials.local_id,
        peer_id,
        arguments.folder,
        directories.share,
        directories.state,
    );
    defer owner.deinit();
    // Register the native watcher before the first offline scan so no change
    // falls between that scan and watch coverage.
    try owner.enableMonitor(arguments.share_path);

    const connection_arguments: ConnectionArguments = .{
        .cert_path = arguments.cert_path,
        .key_path = arguments.key_path,
        .peer_id = peer_id,
        .port = arguments.port,
        .folder = arguments.folder,
    };
    var schedule: WatchSchedule = .init(.now(io, .awake));
    var retry_policy: watch_transport.RetryPolicy = .init();
    while (true) {
        switch (schedule.next(.now(io, .awake))) {
            .offline => {
                try reportWatchOffline(&owner);
                schedule.didOffline(.now(io, .awake));
            },
            .wait => |deadline| try deadline.withClock(.awake).wait(io),
            .dial => try runWatchDial(
                gpa,
                io,
                connection_arguments,
                &credentials,
                &owner,
                &schedule,
                &retry_policy,
            ),
        }
    }
}

fn reportWatchOffline(owner: *Folder) !void {
    const sequence = try owner.offline();
    stdio.err.print("watch offline sequence={d}\n", .{sequence});
    stdio.err.flush();
}

fn runWatchDial(
    gpa: Allocator,
    io: Io,
    arguments: ConnectionArguments,
    credentials: *LoadedCredentials,
    owner: *Folder,
    schedule: *WatchSchedule,
    retry_policy: *watch_transport.RetryPolicy,
) !void {
    const started: Timestamp = .now(io, .awake);
    runWatchAttempt(gpa, io, arguments, credentials, owner) catch |err| {
        if (started.durationTo(.now(io, .awake)).toMilliseconds() >= watch_backoff_reset_ms) {
            schedule.backoff.reset();
            retry_policy.reset();
        }
        if (!retry_policy.shouldRetry(err)) return err;
        const delay_ms = schedule.retry(.now(io, .awake));
        stdio.err.print("syncomatic-pull: watch retrying after {s} in {d}ms\n", .{
            @errorName(err),
            delay_ms,
        });
        stdio.err.flush();
        return;
    };
    return error.RemoteClosed;
}

fn runWatchAttempt(
    gpa: Allocator,
    io: Io,
    arguments: ConnectionArguments,
    credentials: *LoadedCredentials,
    owner: *Folder,
) !void {
    const cert_chain: [1][]const u8 = .{credentials.leaf_der};

    const address: net.IpAddress = .{ .ip4 = .loopback(arguments.port) };
    const socket = try address.connect(io, .{
        .mode = .stream,
        .protocol = .tcp,
        .timeout = .none,
    });
    var connection: tls_std.Client = undefined;
    var scratch: tls_std.Client.Scratch = .init;
    try watch_transport.connect(&connection, io, socket, .{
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
    defer connection.deinit();
    errdefer connection.abort();

    const info = connection.info();
    const fingerprint = info.peer_fingerprint orelse return error.PeerMismatch;
    try authorizePeer(&arguments.peer_id, &fingerprint, info.alpn);
    var guarded: watch_transport.Session = undefined;
    guarded.init(io, &connection, connection.reader(), connection.writer());
    watch.run(
        gpa,
        io,
        guarded.input(),
        guarded.output(),
        owner,
    ) catch |err| return guarded.normalizeError(err);
    return error.RemoteClosed;
}

fn runAuthenticated(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    arguments: ConnectionArguments,
    target: SessionTarget,
) !void {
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
    try authorizePeer(&arguments.peer_id, &fingerprint, info.alpn);
    return runSession(
        gpa,
        io,
        connection.reader(),
        connection.writer(),
        credentials.local_id,
        arguments,
        target,
    );
}

fn runListening(
    gpa: Allocator,
    arena: Allocator,
    io: Io,
    arguments: ConnectionArguments,
    directories: SyncDirectories,
) !void {
    var credentials = try loadCredentials(
        arena,
        io,
        arguments.cert_path,
        arguments.key_path,
    );
    defer credentials.private_key.deinit();
    const cert_chain: [1][]const u8 = .{credentials.leaf_der};

    const address: net.IpAddress = .{ .ip4 = .loopback(arguments.port) };
    var listener = try address.listen(io, .{
        .kernel_backlog = 1,
        .reuse_address = false,
        .mode = .stream,
        .protocol = .tcp,
    });
    defer listener.deinit(io);
    stdio.out.writeAll("listening\n");
    stdio.out.flush();

    const socket = try listener.accept(io);
    var connection: tls_std.Server = undefined;
    var scratch: tls_std.Server.Scratch = .init;
    errdefer connection.deinit();
    try connection.accept(io, socket, .{
        .cert_chain = &cert_chain,
        .signer = credentials.private_key.signer(),
        .alpn = &.{alpn_protocol},
        .hybrid_groups = tls.capabilities.recommended_server_groups,
        .client_auth = .{ .required = .leaf_fingerprint },
        .record_size_limit = null,
    }, &scratch);
    defer connection.close();

    const info = connection.info();
    const fingerprint = info.client_fingerprint orelse return error.PeerMismatch;
    try authorizePeer(&arguments.peer_id, &fingerprint, info.alpn);
    return runSession(
        gpa,
        io,
        connection.reader(),
        connection.writer(),
        credentials.local_id,
        arguments,
        .{ .sync = directories },
    );
}

fn runSession(
    gpa: Allocator,
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    local_id: [32]u8,
    arguments: ConnectionArguments,
    target: SessionTarget,
) !void {
    return switch (target) {
        .pull => |pull| session.pull(
            gpa,
            io,
            reader,
            writer,
            local_id,
            arguments.peer_id,
            arguments.folder,
            pull.name,
            pull.output_dir,
        ),
        .sync => |directories| sync_session.run(
            gpa,
            io,
            reader,
            writer,
            local_id,
            arguments.peer_id,
            arguments.folder,
            directories.share,
            directories.state,
        ),
    };
}

fn openSyncDirectories(io: Io, share_path: []const u8, state_path: []const u8) !SyncDirectories {
    if (!path.isAbsolute(share_path)) return error.DirectoryNotAbsolute;
    if (!path.isAbsolute(state_path)) return error.DirectoryNotAbsolute;

    const share = try Io.Dir.cwd().openDir(io, share_path, .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    errdefer share.close(io);
    const state = try Io.Dir.cwd().openDir(io, state_path, .{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    errdefer state.close(io);

    var share_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    var state_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const share_length = try share.realPath(io, &share_buffer);
    const state_length = try state.realPath(io, &state_buffer);
    const share_identity = try directoryIdentity(share);
    const state_identity = try directoryIdentity(state);
    try validateDirectoryRelation(
        share_buffer[0..share_length],
        state_buffer[0..state_length],
        share_identity,
        state_identity,
    );
    return .{ .share = share, .state = state };
}

fn validateDirectoryRelation(
    share_path: []const u8,
    state_path: []const u8,
    share_identity: DirectoryIdentity,
    state_identity: DirectoryIdentity,
) error{ OverlappingDirectories, DifferentFileSystems }!void {
    if (mem.eql(u8, share_path, state_path)) return error.OverlappingDirectories;
    if (pathIsNested(share_path, state_path)) return error.OverlappingDirectories;
    if (pathIsNested(state_path, share_path)) return error.OverlappingDirectories;
    if (share_identity.device != state_identity.device) return error.DifferentFileSystems;
    if (share_identity.inode == state_identity.inode) return error.OverlappingDirectories;
}

fn pathIsNested(parent: []const u8, child: []const u8) bool {
    if (child.len <= parent.len) return false;
    if (!mem.startsWith(u8, child, parent)) return false;
    if (mem.eql(u8, parent, path.sep_str)) return true;
    return child[parent.len] == path.sep;
}

fn directoryIdentity(dir: Io.Dir) !DirectoryIdentity {
    return switch (builtin.os.tag) {
        .linux => linuxDirectoryIdentity(dir),
        .macos => posixDirectoryIdentity(dir),
        else => error.UnsupportedPlatform,
    };
}

fn linuxDirectoryIdentity(dir: Io.Dir) !DirectoryIdentity {
    var statx: linux.Statx = mem.zeroes(linux.Statx);
    const result = linux.statx(
        dir.handle,
        "",
        linux.AT.EMPTY_PATH,
        linux.STATX.BASIC_STATS,
        &statx,
    );
    if (linux.errno(result) != .SUCCESS) return error.DirectoryStatFailed;
    return .{
        .device = (@as(u64, statx.dev_major) << 32) | @as(u64, statx.dev_minor),
        .inode = statx.ino,
    };
}

fn posixDirectoryIdentity(dir: Io.Dir) !DirectoryIdentity {
    var stat: posix.Stat = mem.zeroes(posix.Stat);
    const result = posix.system.fstat(dir.handle, &stat);
    if (posix.errno(result) != .SUCCESS) return error.DirectoryStatFailed;
    return .{
        .device = math.cast(u64, stat.dev) orelse return error.DirectoryStatFailed,
        .inode = math.cast(u64, stat.ino) orelse return error.DirectoryStatFailed,
    };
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

fn parseCommand(args: *cli.Args) error{InvalidArgument}!Command {
    const first = args.peekRaw() orelse return error.InvalidArgument;
    if (mem.eql(u8, first, "--sync")) {
        _ = args.next();
        return .{ .sync = try parseSyncArgs(args) };
    }
    if (mem.eql(u8, first, "--listen")) {
        _ = args.next();
        return .{ .listen = try parseSyncArgs(args) };
    }
    if (mem.eql(u8, first, "--watch")) {
        _ = args.next();
        return .{ .watch = try parseSyncArgs(args) };
    }
    return .{ .pull = try parseArgs(args) };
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

fn parseSyncArgs(args: *cli.Args) error{InvalidArgument}!SyncArguments {
    const cert_path = try nextPositional(args);
    const key_path = try nextPositional(args);
    const peer_device_id = try nextPositional(args);
    const port_text = try nextPositional(args);
    const folder = try nextPositional(args);
    const share_path = try nextPositional(args);
    const state_path = try nextPositional(args);
    if (args.next() != null) return error.InvalidArgument;

    return .{
        .cert_path = cert_path,
        .key_path = key_path,
        .peer_device_id = peer_device_id,
        .port = try parsePort(port_text),
        .folder = folder,
        .share_path = share_path,
        .state_path = state_path,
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

test "parseCommand preserves standalone pull and selects sync" {
    var pull_args: cli.Args = .fromSlice(&.{ "c", "k", "p", "1", "f", "n", "o" });
    const pull = try parseCommand(&pull_args);
    try testing.expect(pull == .pull);

    var sync_args: cli.Args = .fromSlice(&.{
        "--sync",
        "cert.pem",
        "key.pem",
        "DEVICE-ID",
        "22000",
        "interop",
        "/disposable/share",
        "/disposable/state",
    });
    const command = try parseCommand(&sync_args);
    switch (command) {
        .pull, .listen, .watch => return error.TestUnexpectedResult,
        .sync => |parsed| {
            try testing.expectEqualStrings("cert.pem", parsed.cert_path);
            try testing.expectEqualStrings("key.pem", parsed.key_path);
            try testing.expectEqualStrings("DEVICE-ID", parsed.peer_device_id);
            try testing.expectEqual(@as(u16, 22000), parsed.port);
            try testing.expectEqualStrings("interop", parsed.folder);
            try testing.expectEqualStrings("/disposable/share", parsed.share_path);
            try testing.expectEqualStrings("/disposable/state", parsed.state_path);
        },
    }
}

test "parseCommand selects listen with the sync positionals" {
    var args: cli.Args = .fromSlice(&.{
        "--listen",
        "cert.pem",
        "key.pem",
        "DEVICE-ID",
        "22000",
        "interop",
        "/disposable/share",
        "/disposable/state",
    });
    const command = try parseCommand(&args);
    switch (command) {
        .pull, .sync, .watch => return error.TestUnexpectedResult,
        .listen => |parsed| {
            try testing.expectEqualStrings("cert.pem", parsed.cert_path);
            try testing.expectEqualStrings("key.pem", parsed.key_path);
            try testing.expectEqualStrings("DEVICE-ID", parsed.peer_device_id);
            try testing.expectEqual(@as(u16, 22000), parsed.port);
            try testing.expectEqualStrings("interop", parsed.folder);
            try testing.expectEqualStrings("/disposable/share", parsed.share_path);
            try testing.expectEqualStrings("/disposable/state", parsed.state_path);
        },
    }
}

test "parseCommand selects watch with the sync positionals" {
    var args: cli.Args = .fromSlice(&.{
        "--watch",
        "cert.pem",
        "key.pem",
        "DEVICE-ID",
        "22000",
        "interop",
        "/disposable/share",
        "/disposable/state",
    });
    const command = try parseCommand(&args);
    switch (command) {
        .pull, .sync, .listen => return error.TestUnexpectedResult,
        .watch => |parsed| {
            try testing.expectEqualStrings("cert.pem", parsed.cert_path);
            try testing.expectEqualStrings("key.pem", parsed.key_path);
            try testing.expectEqualStrings("DEVICE-ID", parsed.peer_device_id);
            try testing.expectEqual(@as(u16, 22000), parsed.port);
            try testing.expectEqualStrings("interop", parsed.folder);
            try testing.expectEqualStrings("/disposable/share", parsed.share_path);
            try testing.expectEqualStrings("/disposable/state", parsed.state_path);
        },
    }
}

test "watch backoff is exponential, bounded, and resettable" {
    var backoff: WatchBackoff = .init();
    const expected = [_]u32{ 100, 200, 400, 800, 1600, 3200, 5000, 5000 };
    for (expected) |delay| try testing.expectEqual(delay, backoff.next());
    backoff.reset();
    try testing.expectEqual(@as(u32, 100), backoff.next());
}

fn testWatchTime(milliseconds: i64) Timestamp {
    return Timestamp.zero.addDuration(.fromMilliseconds(milliseconds));
}

fn expectWatchWait(expected: Timestamp, action: WatchAction) !void {
    switch (action) {
        .wait => |deadline| try testing.expectEqual(expected.nanoseconds, deadline.nanoseconds),
        else => return error.TestUnexpectedResult,
    }
}

test "watch schedule scans before dialing and on cadence between retries" {
    var schedule: WatchSchedule = .init(testWatchTime(0));
    try testing.expect(schedule.next(testWatchTime(0)) == .offline);
    schedule.didOffline(testWatchTime(0));
    try testing.expect(schedule.next(testWatchTime(0)) == .dial);

    try testing.expectEqual(@as(u32, 100), schedule.retry(testWatchTime(0)));
    try expectWatchWait(testWatchTime(100), schedule.next(testWatchTime(0)));
    try testing.expect(schedule.next(testWatchTime(100)) == .dial);
    try testing.expectEqual(@as(u32, 200), schedule.retry(testWatchTime(100)));
    try expectWatchWait(testWatchTime(300), schedule.next(testWatchTime(100)));
    try testing.expect(schedule.next(testWatchTime(300)) == .dial);
    try testing.expectEqual(@as(u32, 400), schedule.retry(testWatchTime(300)));
    try expectWatchWait(testWatchTime(700), schedule.next(testWatchTime(300)));
    try testing.expect(schedule.next(testWatchTime(700)) == .dial);
    try testing.expectEqual(@as(u32, 800), schedule.retry(testWatchTime(700)));
    try expectWatchWait(testWatchTime(1500), schedule.next(testWatchTime(700)));
    try testing.expect(schedule.next(testWatchTime(1500)) == .dial);

    try testing.expectEqual(@as(u32, 1600), schedule.retry(testWatchTime(1500)));
    try expectWatchWait(testWatchTime(2000), schedule.next(testWatchTime(1500)));
    try testing.expect(schedule.next(testWatchTime(2000)) == .offline);
    schedule.didOffline(testWatchTime(2000));
    try expectWatchWait(testWatchTime(3100), schedule.next(testWatchTime(2000)));
    try testing.expect(schedule.next(testWatchTime(3100)) == .dial);

    try testing.expectEqual(@as(u32, 3200), schedule.retry(testWatchTime(3100)));
    try expectWatchWait(testWatchTime(4000), schedule.next(testWatchTime(3100)));
    try testing.expect(schedule.next(testWatchTime(4000)) == .offline);
    schedule.didOffline(testWatchTime(4000));
    try expectWatchWait(testWatchTime(6000), schedule.next(testWatchTime(4000)));
    try testing.expect(schedule.next(testWatchTime(6000)) == .offline);
    schedule.didOffline(testWatchTime(6000));
    try expectWatchWait(testWatchTime(6300), schedule.next(testWatchTime(6000)));
    try testing.expect(schedule.next(testWatchTime(6300)) == .dial);
}

test "watch schedule resumes offline scans after an established session" {
    var schedule: WatchSchedule = .init(testWatchTime(0));
    schedule.didOffline(testWatchTime(0));
    try testing.expectEqual(@as(u32, 100), schedule.retry(testWatchTime(60_000)));
    try testing.expect(schedule.next(testWatchTime(60_000)) == .offline);
    schedule.didOffline(testWatchTime(60_000));
    try expectWatchWait(testWatchTime(60_100), schedule.next(testWatchTime(60_000)));
    try testing.expect(schedule.next(testWatchTime(60_100)) == .dial);

    var tied: WatchSchedule = .init(testWatchTime(0));
    tied.didOffline(testWatchTime(0));
    try testing.expectEqual(@as(u32, 100), tied.retry(testWatchTime(1900)));
    try expectWatchWait(testWatchTime(2000), tied.next(testWatchTime(1900)));
    try testing.expect(tied.next(testWatchTime(2000)) == .dial);
}

test "parseCommand rejects invalid sync arity, options, and ports" {
    var missing: cli.Args = .fromSlice(&.{ "--sync", "c", "k", "p", "1", "f", "s" });
    try testing.expectError(error.InvalidArgument, parseCommand(&missing));

    var extra: cli.Args = .fromSlice(&.{
        "--sync", "c", "k", "p", "1", "f", "s", "t", "extra",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&extra));

    var option: cli.Args = .fromSlice(&.{
        "--sync", "c", "k", "p", "1", "f", "s", "--state",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&option));

    var bad_port: cli.Args = .fromSlice(&.{
        "--sync", "c", "k", "p", "http", "f", "s", "t",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&bad_port));

    var sync_value: cli.Args = .fromSlice(&.{
        "--sync=yes", "c", "k", "p", "1", "f", "s", "t",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&sync_value));

    var listen_missing: cli.Args = .fromSlice(&.{
        "--listen", "c", "k", "p", "1", "f", "s",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&listen_missing));

    var listen_value: cli.Args = .fromSlice(&.{
        "--listen=yes", "c", "k", "p", "1", "f", "s", "t",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&listen_value));

    var watch_missing: cli.Args = .fromSlice(&.{
        "--watch", "c", "k", "p", "1", "f", "s",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&watch_missing));

    var watch_value: cli.Args = .fromSlice(&.{
        "--watch=yes", "c", "k", "p", "1", "f", "s", "t",
    });
    try testing.expectError(error.InvalidArgument, parseCommand(&watch_value));
}

test "sync directories are existing absolute disjoint directories" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const root = try temporary.dir.realPathFileAlloc(testing.io, ".", arena);

    try temporary.dir.createDir(testing.io, "share", .default_dir);
    try temporary.dir.createDir(testing.io, "state", .default_dir);
    try temporary.dir.createDir(testing.io, "share/nested", .default_dir);
    const share = try arena.print("{s}/share", .{root});
    const state = try arena.print("{s}/state", .{root});
    const nested = try arena.print("{s}/share/nested", .{root});

    const directories = try openSyncDirectories(testing.io, share, state);
    directories.close(testing.io);
    try testing.expectError(
        error.DirectoryNotAbsolute,
        openSyncDirectories(testing.io, "share", state),
    );
    try testing.expectError(
        error.DirectoryNotAbsolute,
        openSyncDirectories(testing.io, share, "state"),
    );
    try testing.expectError(
        error.OverlappingDirectories,
        openSyncDirectories(testing.io, share, share),
    );
    try testing.expectError(
        error.OverlappingDirectories,
        openSyncDirectories(testing.io, share, nested),
    );
    try testing.expectError(
        error.OverlappingDirectories,
        openSyncDirectories(testing.io, nested, share),
    );
    try testing.expectError(
        error.FileNotFound,
        openSyncDirectories(testing.io, share, try arena.print("{s}/missing", .{root})),
    );
}

test "sync directory overlap checks use resolved symlink paths" {
    var temporary = testing.tmpDir(.{
        .access_sub_paths = true,
        .iterate = true,
        .follow_symlinks = true,
    });
    defer temporary.cleanup();
    var arena_state: ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const root = try temporary.dir.realPathFileAlloc(testing.io, ".", arena);

    try temporary.dir.createDir(testing.io, "share", .default_dir);
    try temporary.dir.createDir(testing.io, "state", .default_dir);
    try temporary.dir.createDir(testing.io, "actual", .default_dir);
    try temporary.dir.createDir(testing.io, "actual/nested", .default_dir);
    try temporary.dir.symLink(testing.io, "share", "share-alias", .{ .is_directory = true });
    try temporary.dir.symLink(testing.io, "actual", "actual-alias", .{ .is_directory = true });
    const share = try arena.print("{s}/share", .{root});
    const share_alias = try arena.print("{s}/share-alias", .{root});
    const actual = try arena.print("{s}/actual", .{root});
    const nested_alias = try arena.print("{s}/actual-alias/nested", .{root});

    try testing.expectError(
        error.OverlappingDirectories,
        openSyncDirectories(testing.io, share, share_alias),
    );
    try testing.expectError(
        error.OverlappingDirectories,
        openSyncDirectories(testing.io, actual, nested_alias),
    );
}

test "directory relations check filesystems, identities, and path boundaries" {
    const first: DirectoryIdentity = .{ .device = 1, .inode = 1 };
    const second: DirectoryIdentity = .{ .device = 1, .inode = 2 };
    try validateDirectoryRelation("/tmp/share", "/tmp/state", first, second);
    try validateDirectoryRelation("/tmp/share", "/tmp/share-state", first, second);
    try testing.expectError(
        error.OverlappingDirectories,
        validateDirectoryRelation("/tmp/share", "/tmp/share/state", first, second),
    );
    try testing.expectError(
        error.OverlappingDirectories,
        validateDirectoryRelation("/tmp/share/state", "/tmp/share", first, second),
    );
    try testing.expectError(
        error.OverlappingDirectories,
        validateDirectoryRelation("/", "/tmp/state", first, second),
    );
    try testing.expectError(
        error.DifferentFileSystems,
        validateDirectoryRelation(
            "/tmp/share",
            "/tmp/state",
            first,
            .{ .device = 2, .inode = 2 },
        ),
    );
    try testing.expectError(
        error.OverlappingDirectories,
        validateDirectoryRelation("/mnt/share", "/mnt/state", first, first),
    );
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
    _ = blocks;
    _ = @import("overwrite_test.zig");
    _ = @import("refresh_test.zig");
    _ = device_id;
    _ = folder_mod;
    _ = history;
    _ = scan;
    _ = session;
    _ = sync_engine;
    _ = sync_session;
    _ = wire;
    _ = transfer;
    _ = vectors;
    _ = watch;
    _ = watch_transport;
}
