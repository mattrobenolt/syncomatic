const std = @import("std");
const Build = std.Build;
const Optimize = std.lang.Optimize;

// Pull builds share one source; generated options set the bounds so the normal
// sandbox and experimental Linux scale clients stay separate binaries.
const PullLimits = struct {
    max_files: u32,
    pass_bytes: u32,
    max_pack_records: usize,
};

const pull_limits: PullLimits = .{
    .max_files = 4096,
    .pass_bytes = 128 * 1024 * 1024,
    .max_pack_records = 32768,
};

const pull_scale_limits: PullLimits = .{
    .max_files = 102400,
    .pass_bytes = 1024 * 1024 * 1024,
    .max_pack_records = 524288,
};

pub fn build(b: *Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const options = .{ .target = target, .optimize = optimize };
    const protobuf = b.dependency("protobuf", options);
    const protobuf_mod = protobuf.module("protobuf");
    const cli = b.dependency("cli", options).module("cli");
    const stdx = b.dependency("stdx", options).module("stdx");
    const index = b.createModule(.{
        .root_source_file = b.path("src/index/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "stdx", .module = stdx }},
    });
    const bep = b.createModule(.{
        .imports = &.{
            .{ .name = "protobuf", .module = protobuf_mod },
        },
        .root_source_file = b.path("src/bep/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const root = b.createModule(.{
        .imports = &.{
            .{ .name = "bep", .module = bep },
            .{ .name = "cli", .module = cli },
            .{ .name = "index", .module = index },
            .{ .name = "stdx", .module = stdx },
        },
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = b.option(bool, "strip", "Omit debug info") orelse (optimize != .debug),
    });
    const exe = b.addExecutable(.{ .name = "syncomatic", .root_module = root });
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    b.step("run", "Run Sync-O-Matic").dependOn(&run.step);

    const testingx_dep = b.dependencyLazy("testingx", .{ .target = target }) catch return;
    const testingx_mod = testingx_dep.module("testingx");
    bep.addImport("testingx", testingx_mod);
    const runner: Build.Step.Compile.TestRunner = .{
        .path = testingx_dep.path("src/runner.zig"),
        .mode = .simple,
    };
    const fswatch = b.addModule("fswatch", .{
        .root_source_file = b.path("src/fswatch/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const tests = b.addTest(.{ .root_module = root, .test_runner = runner });
    const run_tests = b.addRunArtifact(tests);
    run_tests.addPassthruArgs();

    const bep_tests = b.addTest(.{ .root_module = bep, .test_runner = runner });
    const run_bep_tests = b.addRunArtifact(bep_tests);
    run_bep_tests.addPassthruArgs();

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(&run_bep_tests.step);

    addStoreCheck(b, target, optimize, index, testingx_mod, runner, test_step);
    if (target.query.isNative()) {
        addPull(
            b,
            target,
            optimize,
            bep,
            index,
            protobuf_mod,
            cli,
            stdx,
            testingx_mod,
            runner,
            test_step,
        );
        addIndex(b, optimize, testingx_mod, stdx, cli, runner, test_step);
        addFswatch(b, optimize, fswatch, testingx_mod, stdx, runner, test_step);
        addPeerCursor(b, optimize, &.{
            .{ .name = "bep", .module = bep },
            .{ .name = "index", .module = index },
            .{ .name = "protobuf", .module = protobuf_mod },
            .{ .name = "testingx", .module = testingx_mod },
        }, runner, test_step);
    }
}

fn addPull(
    b: *Build,
    target: Build.ResolvedTarget,
    optimize: Optimize,
    bep: *Build.Module,
    index: *Build.Module,
    protobuf: *Build.Module,
    cli: *Build.Module,
    stdx: *Build.Module,
    testingx: *Build.Module,
    runner: Build.Step.Compile.TestRunner,
    test_step: *Build.Step,
) void {
    const options = .{ .target = target, .optimize = optimize };
    const tls = b.dependency("tls", options);
    const compress = b.dependency("compress", options).module("compress");
    const text = b.dependency("text", options).module("text");
    const imports: []const Build.Module.Import = &.{
        .{ .name = "bep", .module = bep },
        .{ .name = "index", .module = index },
        .{ .name = "protobuf", .module = protobuf },
        .{ .name = "cli", .module = cli },
        .{ .name = "stdx", .module = stdx },
        .{ .name = "testingx", .module = testingx },
        .{ .name = "text", .module = text },
        .{ .name = "compress", .module = compress },
        .{ .name = "tls", .module = tls.module("tls") },
        .{ .name = "tls_std", .module = tls.module("tls_std") },
    };
    const pull = addPullModule(b, target, optimize, imports, pull_limits);
    addPullExecutable(
        b,
        pull,
        "syncomatic-pull",
        "pull",
        "Build the standalone BEP pull client",
    );

    const tests = b.addTest(.{
        .name = "pull-test",
        .root_module = pull,
        .test_runner = runner,
    });
    const run_tests = b.addRunArtifact(tests);
    run_tests.addPassthruArgs();
    test_step.dependOn(&run_tests.step);
    b.step("pull-test", "Run only the pull client tests").dependOn(&run_tests.step);

    if (target.result.os.tag == .linux) {
        const scale = addPullModule(b, target, optimize, imports, pull_scale_limits);
        addPullExecutable(
            b,
            scale,
            "syncomatic-pull-scale",
            "pull-scale",
            "Build the experimental Linux 100k-path watch client",
        );
    }
}

fn addPullModule(
    b: *Build,
    target: Build.ResolvedTarget,
    optimize: Optimize,
    imports: []const Build.Module.Import,
    limits: PullLimits,
) *Build.Module {
    const pull = b.createModule(.{
        .root_source_file = b.path("src/pull/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = imports,
    });
    const options = b.addOptions();
    options.addOption(u32, "max_files", limits.max_files);
    options.addOption(u32, "pass_bytes", limits.pass_bytes);
    options.addOption(usize, "max_pack_records", limits.max_pack_records);
    pull.addOptions("pull_options", options);
    return pull;
}

fn addPullExecutable(
    b: *Build,
    root_module: *Build.Module,
    name: []const u8,
    step_name: []const u8,
    description: []const u8,
) void {
    const executable = b.addExecutable(.{
        .name = name,
        .root_module = root_module,
    });
    const install = b.addInstallArtifact(executable, .{});
    b.step(step_name, description).dependOn(&install.step);
}

fn addStoreCheck(
    b: *Build,
    target: Build.ResolvedTarget,
    optimize: Optimize,
    index: *Build.Module,
    testingx: *Build.Module,
    runner: Build.Step.Compile.TestRunner,
    test_step: *Build.Step,
) void {
    const smoke = b.addTest(.{
        .name = "store-smoke",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/index_smoke.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "index", .module = index },
                .{ .name = "testingx", .module = testingx },
            },
        }),
        .test_runner = runner,
    });
    const check_store = b.step("check-store", "Check the public store API without SQLite");
    if (target.query.isNative()) {
        const run_smoke = b.addRunArtifact(smoke);
        run_smoke.addPassthruArgs();
        check_store.dependOn(&run_smoke.step);
        test_step.dependOn(&run_smoke.step);
    } else {
        check_store.dependOn(&smoke.step);
    }
}

fn addFswatch(
    b: *Build,
    optimize: Optimize,
    fswatch: *Build.Module,
    testingx: *Build.Module,
    stdx: *Build.Module,
    runner: Build.Step.Compile.TestRunner,
    test_step: *Build.Step,
) void {
    const test_module = b.createModule(.{
        .root_source_file = b.path("src/fswatch/root.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .imports = &.{.{ .name = "testingx", .module = testingx }},
    });
    const tests = b.addTest(.{
        .name = "watch-test",
        .root_module = test_module,
        .test_runner = runner,
    });
    const run_tests = b.addRunArtifact(tests);
    run_tests.addPassthruArgs();
    test_step.dependOn(&run_tests.step);
    b.step("watch-test", "Run only the filesystem watcher tests").dependOn(&run_tests.step);

    const bench_module = b.createModule(.{
        .root_source_file = b.path("src/fswatch/bench.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "fswatch", .module = fswatch },
            .{ .name = "testingx", .module = testingx },
            .{ .name = "stdx", .module = stdx },
        },
    });
    const bench = b.addExecutable(.{
        .name = "watch-bench",
        .root_module = bench_module,
    });
    const install_bench = b.addInstallArtifact(bench, .{});
    b.step("watch-bench", "Build the filesystem watcher benchmark")
        .dependOn(&install_bench.step);
}

fn addIndex(
    b: *Build,
    optimize: Optimize,
    testingx: *Build.Module,
    stdx: *Build.Module,
    cli: *Build.Module,
    runner: Build.Step.Compile.TestRunner,
    test_step: *Build.Step,
) void {
    const sqlite = addSqliteModule(b, optimize);
    const imports: []const Build.Module.Import = &.{
        .{ .name = "testingx", .module = testingx },
        .{ .name = "stdx", .module = stdx },
        .{ .name = "cli", .module = cli },
        .{ .name = "sqlite", .module = sqlite },
    };
    const index = b.createModule(.{
        .root_source_file = b.path("src/index/test.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .imports = imports,
    });
    const index_tests = b.addTest(.{
        .name = "index-test",
        .root_module = index,
        .test_runner = runner,
    });
    const run_index_tests = b.addRunArtifact(index_tests);
    run_index_tests.addPassthruArgs();
    test_step.dependOn(&run_index_tests.step);

    const bench = b.addExecutable(.{
        .name = "index-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/index/bench.zig"),
            .target = b.graph.host,
            .optimize = optimize,
            .imports = imports,
        }),
    });
    const install_bench = b.addInstallArtifact(bench, .{});
    b.step("index-bench", "Build the index benchmark").dependOn(&install_bench.step);

    const write_bench_module = b.createModule(.{
        .root_source_file = b.path("src/index/write_bench.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .imports = imports,
    });
    const write_bench = b.addExecutable(.{
        .name = "write-bench",
        .root_module = write_bench_module,
    });
    const install_write_bench = b.addInstallArtifact(write_bench, .{});
    b.step("write-bench", "Build the sustained-write benchmark")
        .dependOn(&install_write_bench.step);
}

fn addPeerCursor(
    b: *Build,
    optimize: Optimize,
    imports: []const Build.Module.Import,
    runner: Build.Step.Compile.TestRunner,
    test_step: *Build.Step,
) void {
    const peer_cursor = b.addTest(.{
        .name = "peer-cursor-test",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/peer_cursor_test.zig"),
            .target = b.graph.host,
            .optimize = optimize,
            .imports = imports,
        }),
        .test_runner = runner,
    });
    const run_peer_cursor = b.addRunArtifact(peer_cursor);
    run_peer_cursor.addPassthruArgs();
    test_step.dependOn(&run_peer_cursor.step);
}

fn addSqliteModule(b: *Build, optimize: Optimize) *Build.Module {
    // Zig 0.17 removed @cImport; translate the Nix-provided system header and
    // import the result as `sqlite`.
    const header = b.addWriteFiles().add("sqlite3.h", "#include <sqlite3.h>\n");
    const translate_c = b.addTranslateC(.{
        .root_source_file = header,
        .target = b.graph.host,
        .optimize = optimize,
    });
    // The Nix dev shell supplies sqlite3.h and libsqlite3; pkg-config is not
    // guaranteed to be on PATH.
    translate_c.linkSystemLibrary("sqlite3", .{ .use_pkg_config = .no });
    return translate_c.createModule();
}
