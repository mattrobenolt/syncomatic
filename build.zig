const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const options = .{ .target = target, .optimize = optimize };
    const root = b.createModule(.{
        .imports = &.{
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
    const tests = b.addTest(.{
        .root_module = root,
        .test_runner = .{ .path = testingx.path("src/runner.zig"), .mode = .simple },
    });
    const run_tests = b.addRunArtifact(tests);
    run_tests.addPassthruArgs();
    b.step("test", "Run unit tests").dependOn(&run_tests.step);
}
