const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const options = .{ .target = target, .optimize = optimize };
    const protobuf = b.dependency("protobuf", options);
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
            .{ .name = "cli", .module = b.dependency("cli", options).module("cli") },
            .{ .name = "stdx", .module = b.dependency("stdx", options).module("stdx") },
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

    const testingx = b.dependencyLazy("testingx", .{ .target = target }) catch return;
    const testingx_mod = testingx.module("testingx");
    bep.addImport("testingx", testingx_mod);
    const runner: std.Build.Step.Compile.TestRunner = .{
        .path = testingx.path("src/runner.zig"),
        .mode = .simple,
    };

    const tests = b.addTest(.{
        .root_module = root,
        .test_runner = runner,
    });
    const run_tests = b.addRunArtifact(tests);
    run_tests.addPassthruArgs();

    const bep_tests = b.addTest(.{
        .root_module = bep,
        .test_runner = runner,
    });
    const run_bep_tests = b.addRunArtifact(bep_tests);
    run_bep_tests.addPassthruArgs();

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(&run_bep_tests.step);
}
