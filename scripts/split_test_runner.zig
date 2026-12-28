// SPDX-License-Identifier: MIT

//! Test runner of a module whose suite is split into parts that run side by
//! side (`test_parts` in `build.zig`, on with `-Dsplit-tests`; `scripts/modtest`
//! asks for it). One test binary, one run step per part: part K of N
//! (`--part=K/N`) has the tests K, K+N, K+2N, ... Round robin, so that the long
//! tests of one file, which are neighbours, land in different parts.
//!
//! It speaks the build system's server protocol, as Zig's default runner does,
//! so counts, skips, leaks, logged errors and failures are reported as they are
//! there, per part; the build summary adds the parts up, and
//! `scripts/lib/dark-tests.sh` holds that sum to the tests on disk.
//!
//! A part that would be empty although there are at least N tests cannot
//! happen (round robin); with fewer tests than parts (`-Dtest-filter`) the
//! later parts have none.
//!
//! Fuzz mode (`--fuzz`) is not supported: `scripts/modtest --fuzz` does not
//! split, and CI runs the default runner.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const testing = std.testing;

pub const std_options: std.Options = .{ .logFn = log };

var log_err_count: usize = 0;
var is_fuzz_test = false;
var stdin_buffer: [4096]u8 = undefined;
var stdout_buffer: [4096]u8 = undefined;
var args_buffer: [8192]u8 = undefined;

pub fn log(
    comptime message_level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    if (@backingInt(message_level) <= @backingInt(std.log.Level.err)) log_err_count +|= 1;
    if (@backingInt(message_level) <= @backingInt(testing.log_level)) {
        std.debug.print("[" ++ @tagName(scope) ++ "] (" ++ @tagName(message_level) ++ "): " ++ format ++ "\n", args);
    }
}

/// `std.testing.fuzz` outside fuzz mode, as the default runner does it: the
/// corpus, then the empty input.
pub fn fuzz(
    context: anytype,
    comptime testOne: fn (context: @TypeOf(context), *testing.Smith) anyerror!void,
    options: testing.FuzzInputOptions,
) anyerror!void {
    is_fuzz_test = true;
    for (options.corpus) |input| {
        var smith: testing.Smith = .{ .in = input };
        try testOne(context, &smith);
    }
    var smith: testing.Smith = .{ .in = "" };
    try testOne(context, &smith);
}

pub fn main(init: std.process.Init.Minimal) void {
    var fba: std.heap.FixedBufferAllocator = .init(&args_buffer);
    const args = init.args.toSlice(fba.allocator()) catch @panic("unable to parse command line args");

    var k: usize = 0;
    var n: usize = 0;
    for (args[1..]) |arg| {
        if (std.mem.cutPrefix(u8, arg, "--part=")) |v| {
            const slash = std.mem.findScalar(u8, v, '/') orelse @panic("bad --part");
            k = std.fmt.parseUnsigned(usize, v[0..slash], 10) catch @panic("bad --part");
            n = std.fmt.parseUnsigned(usize, v[slash + 1 ..], 10) catch @panic("bad --part");
        } else if (std.mem.cutPrefix(u8, arg, "--seed=")) |v| {
            testing.random_seed = std.fmt.parseUnsigned(u32, v, 0) catch @panic("bad --seed");
        } else if (std.mem.eql(u8, arg, "--listen=-") or std.mem.startsWith(u8, arg, "--cache-dir")) {
            // the build system's usual arguments
        } else std.debug.panic("unrecognized command line argument: {s}", .{arg});
    }
    // No silent default: a part that was not told which one it is would run
    // the whole suite or nothing.
    if (n == 0 or k >= n) @panic("split test runner: needs --part=K/N with K < N");

    serve(init, k, n) catch |err| std.debug.panic("split test runner: {t}", .{err});
}

fn serve(init: std.process.Init.Minimal, k: usize, n: usize) !void {
    const single_io = Io.Threaded.global_single_threaded.io();
    var stdin_reader: Io.File.Reader = .initStreaming(.stdin(), single_io, &stdin_buffer);
    var stdout_writer: Io.File.Writer = .initStreaming(.stdout(), single_io, &stdout_buffer);
    var server: std.zig.Server = .{ .in = &stdin_reader.interface, .out = &stdout_writer.interface };
    try server.serveStringMessage(.zig_version, builtin.zig_version_string);

    const all = builtin.test_functions;
    const count = if (all.len > k) (all.len - k - 1) / n + 1 else 0;

    while (true) {
        const hdr = try server.receiveMessage();
        switch (hdr.tag) {
            .exit => std.process.exit(0),
            .query_test_metadata => {
                const gpa = std.heap.page_allocator;
                var string_bytes: std.ArrayList(u8) = .empty;
                defer string_bytes.deinit(gpa);
                try string_bytes.append(gpa, 0); // 0 means "none"
                const names = try gpa.alloc(u32, count);
                defer gpa.free(names);
                const expected_panic_msgs = try gpa.alloc(u32, count);
                defer gpa.free(expected_panic_msgs);
                for (names, expected_panic_msgs, 0..) |*name, *msg, i| {
                    name.* = @intCast(string_bytes.items.len);
                    try string_bytes.appendSlice(gpa, all[k + i * n].name);
                    try string_bytes.append(gpa, 0);
                    msg.* = 0;
                }
                try server.serveTestMetadata(.{
                    .names = names,
                    .expected_panic_msgs = expected_panic_msgs,
                    .string_bytes = string_bytes.items,
                });
            },
            .run_test => {
                testing.environ = init.environ;
                testing.allocator_instance = .init(std.heap.page_allocator, .{
                    .canary = 0xc3a701ba,
                    .check_write_after_free = true,
                });
                testing.io_instance = .init(testing.allocator, .{
                    .argv0 = .init(init.args),
                    .environ = init.environ,
                });
                testing.log_level = .warn;
                log_err_count = 0;
                is_fuzz_test = false;
                // The build system counts within the part.
                const index = try server.receiveBody_u32();
                const test_fn = all[k + index * n];
                try server.serveStringMessage(.test_started, &.{});

                const TestResults = std.zig.Server.Message.TestResults;
                const status: TestResults.Status = if (test_fn.func()) |_| .pass else |err| switch (err) {
                    error.SkipZigTest => .skip,
                    else => failed: {
                        if (@errorReturnTrace()) |trace| std.debug.dumpErrorReturnTrace(trace);
                        break :failed .fail;
                    },
                };
                testing.io_instance.deinit();
                const leak_count = testing.allocator_instance.deinit();
                try server.serveTestResults(.{
                    .index = index,
                    .flags = .{
                        .status = status,
                        .fuzz = is_fuzz_test,
                        .log_err_count = std.math.lossyCast(@FieldType(TestResults.Flags, "log_err_count"), log_err_count),
                        .leak_count = std.math.lossyCast(@FieldType(TestResults.Flags, "leak_count"), leak_count),
                    },
                });
            },
            else => std.debug.panic("unsupported message {x} (--fuzz does not work with a split suite)", .{@backingInt(hdr.tag)}),
        }
    }
}
