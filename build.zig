const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const options = .{ .target = target, .optimize = optimize };
    const protobuf = b.dependency("protobuf", options);
    const cli = b.dependency("cli", options).module("cli");
    const stdx = b.dependency("stdx", options).module("stdx");
    const bep = b.createModule(.{
        .imports = &.{
            .{ .name = "protobuf", .module = protobuf.module("protobuf") },
        },
        .root_source_file = b.path("src/bep/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const root = b.createModule(.{
        .imports = &.{
            .{ .name = "bep", .module = bep },
            .{ .name = "cli", .module = cli },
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
    const runner: std.Build.Step.Compile.TestRunner = .{
        .path = testingx_dep.path("src/runner.zig"),
        .mode = .simple,
    };

    const tests = b.addTest(.{ .root_module = root, .test_runner = runner });
    const run_tests = b.addRunArtifact(tests);
    run_tests.addPassthruArgs();

    const bep_tests = b.addTest(.{ .root_module = bep, .test_runner = runner });
    const run_bep_tests = b.addRunArtifact(bep_tests);
    run_bep_tests.addPassthruArgs();

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(&run_bep_tests.step);

    if (target.query.isNative()) {
        addIndex(b, optimize, testingx_mod, stdx, cli, runner, test_step);
    }
}

fn addIndex(
    b: *std.Build,
    optimize: std.builtin.Optimize,
    testingx: *std.Build.Module,
    stdx: *std.Build.Module,
    cli: *std.Build.Module,
    runner: std.Build.Step.Compile.TestRunner,
    test_step: *std.Build.Step,
) void {
    const sqlite = addSqliteModule(b, optimize);
    const index = b.createModule(.{
        .root_source_file = b.path("src/index/root.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "testingx", .module = testingx },
            .{ .name = "stdx", .module = stdx },
            .{ .name = "cli", .module = cli },
            .{ .name = "sqlite", .module = sqlite },
        },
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
            .imports = &.{
                .{ .name = "testingx", .module = testingx },
                .{ .name = "stdx", .module = stdx },
                .{ .name = "cli", .module = cli },
                .{ .name = "sqlite", .module = sqlite },
            },
        }),
    });
    const install_bench = b.addInstallArtifact(bench, .{});
    b.step("index-bench", "Build the index benchmark").dependOn(&install_bench.step);

    const write_bench_module = b.createModule(.{
        .root_source_file = b.path("src/index/write_bench.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "testingx", .module = testingx },
            .{ .name = "stdx", .module = stdx },
            .{ .name = "cli", .module = cli },
            .{ .name = "sqlite", .module = sqlite },
        },
    });
    const write_bench = b.addExecutable(.{
        .name = "write-bench",
        .root_module = write_bench_module,
    });
    const install_write_bench = b.addInstallArtifact(write_bench, .{});
    b.step("write-bench", "Build the sustained-write benchmark")
        .dependOn(&install_write_bench.step);
}

fn addSqliteModule(b: *std.Build, optimize: std.builtin.Optimize) *std.Build.Module {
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
