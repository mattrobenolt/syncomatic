const std = @import("std");
const testing = std.testing;

const cli = @import("cli");
const stdio = @import("stdx").stdio;

const usage =
    \\ Sync-O-Matic
    \\ 
    \\ Usage: syncomatic [-h | --help]
    \\
;

pub fn main(init: std.process.Init) u8 {
    var args: cli.Args = .init(init.minimal.args);
    defer args.deinit();
    defer stdio.flush();

    parseArgs(&args) catch {
        stdio.err.writeAll(usage);
        return 2;
    };
    stdio.out.writeAll(usage);
    return 0;
}

fn parseArgs(args: *cli.Args) error{InvalidArgument}!void {
    while (args.next()) |token| switch (token) {
        .positional => return error.InvalidArgument,
        .option => |opt| if (!opt.isSwitch("help", 'h')) return error.InvalidArgument,
    };
}

test "help rejects values and unsupported commands" {
    var short: cli.Args = .fromSlice(&.{"-h"});
    try parseArgs(&short);
    var long: cli.Args = .fromSlice(&.{"--help"});
    try parseArgs(&long);
    var value: cli.Args = .fromSlice(&.{"--help=no"});
    try testing.expectError(error.InvalidArgument, parseArgs(&value));
    var command: cli.Args = .fromSlice(&.{ "--help", "serve" });
    try testing.expectError(error.InvalidArgument, parseArgs(&command));
}
