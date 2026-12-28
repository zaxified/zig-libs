// SPDX-License-Identifier: MIT
//! Test aids for code that meets `error.Canceled`: a call made by a canceled
//! task, and a cancel request that arrives at one chosen `std.Io` call. Both
//! run on `std.testing.io` (threaded), which must have a unit of concurrency to
//! spare.

const std = @import("std");
const Io = std.Io;

/// Runs `body(args)` in a task whose cancel request is pending: the first
/// cancelation point `body` reaches gives `error.Canceled`.
pub fn inCanceledTask(comptime body: anytype, args: anytype) !void {
    try task(false, body, args);
}

/// `inCanceledTask`, and the request must still be pending when `body` has
/// returned: for a call that reports the cancel under another name.
pub fn keptPending(comptime body: anytype, args: anytype) !void {
    try task(true, body, args);
}

fn task(comptime kept: bool, comptime body: anytype, args: anytype) !void {
    const Task = struct {
        fn run(a: @TypeOf(args)) anyerror!void {
            const io = std.testing.io;
            while (true) io.sleep(.fromSeconds(1), .awake) catch break;
            io.recancel();
            try @call(.auto, body, a);
            if (kept) try std.testing.expectError(error.Canceled, io.checkCancel());
        }
    };
    var t = try std.testing.io.concurrent(Task.run, .{args});
    try t.cancel(std.testing.io);
}

/// An `Io` on which a canceled task's request arrives at one chosen call of the
/// `std.Io.VTable` function `field` (say `"dirRead"`).
pub fn At(comptime field: []const u8) type {
    return struct {
        var skip: usize = 0;
        var armed: bool = false;
        var vtable: Io.VTable = undefined;

        pub fn io() Io {
            vtable = std.testing.io.vtable.*;
            @field(vtable, field) = &hooked;
            return .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
        }

        fn arrive(userdata: ?*anyopaque) void {
            if (!armed) return;
            if (skip > 0) {
                skip -= 1;
                return;
            }
            armed = false;
            std.testing.io.vtable.recancel(userdata);
        }

        const Fn = @typeInfo(@FieldType(Io.VTable, field)).pointer.child;
        const info = @typeInfo(Fn).@"fn";
        const P = info.param_types;
        const R = info.return_type.?;

        const hooked = switch (P.len) {
            2 => struct {
                fn f(u: P[0].?, a: P[1].?) R {
                    arrive(u);
                    return @field(std.testing.io.vtable, field)(u, a);
                }
            }.f,
            3 => struct {
                fn f(u: P[0].?, a: P[1].?, b: P[2].?) R {
                    arrive(u);
                    return @field(std.testing.io.vtable, field)(u, a, b);
                }
            }.f,
            4 => struct {
                fn f(u: P[0].?, a: P[1].?, b: P[2].?, c: P[3].?) R {
                    arrive(u);
                    return @field(std.testing.io.vtable, field)(u, a, b, c);
                }
            }.f,
            5 => struct {
                fn f(u: P[0].?, a: P[1].?, b: P[2].?, c: P[3].?, d: P[4].?) R {
                    arrive(u);
                    return @field(std.testing.io.vtable, field)(u, a, b, c, d);
                }
            }.f,
            6 => struct {
                fn f(u: P[0].?, a: P[1].?, b: P[2].?, c: P[3].?, d: P[4].?, e: P[5].?) R {
                    arrive(u);
                    return @field(std.testing.io.vtable, field)(u, a, b, c, d, e);
                }
            }.f,
            else => @compileError("add an arm for " ++ field),
        };

        /// Runs `body(args)` in a canceled task with the request due again at
        /// call number `n` (from 0) of `field` made through `io()`. The call
        /// must be reached. Unless `body` takes the request itself
        /// (`consumed`), it must still be pending when `body` returns.
        pub fn arrivesAt(n: usize, consumed: bool, comptime body: anytype, args: anytype) !void {
            const Task = struct {
                fn run(k: usize, taken: bool, a: @TypeOf(args)) anyerror!void {
                    const tio = std.testing.io;
                    while (true) tio.sleep(.fromSeconds(1), .awake) catch break;
                    skip = k;
                    armed = true;
                    defer armed = false;
                    try @call(.auto, body, a);
                    try std.testing.expect(!armed);
                    if (!taken) try std.testing.expectError(error.Canceled, tio.checkCancel());
                }
            };
            var t = try std.testing.io.concurrent(Task.run, .{ n, consumed, args });
            try t.cancel(std.testing.io);
        }
    };
}

test "a canceled task: the next cancelation point sees it" {
    const Body = struct {
        fn takes() !void {
            try std.testing.expectError(error.Canceled, std.testing.io.sleep(.fromSeconds(1), .awake));
            std.testing.io.recancel();
        }
    };
    try keptPending(Body.takes, .{});
}

test "a request that arrives at a chosen call" {
    const Sleep = At("sleep");
    const Body = struct {
        fn second(io: Io) !void {
            try io.sleep(.fromNanoseconds(1), .awake);
            try std.testing.expectError(error.Canceled, io.sleep(.fromSeconds(1), .awake));
        }
    };
    try Sleep.arrivesAt(1, true, Body.second, .{Sleep.io()});
}

test "the body runs, and its failure is the caller's" {
    const Body = struct {
        var ran: u32 = 0;
        fn fails() !void {
            ran += 1;
            return error.BodyFailed;
        }
    };
    try std.testing.expectError(error.BodyFailed, inCanceledTask(Body.fails, .{}));
    try std.testing.expectError(error.BodyFailed, keptPending(Body.fails, .{}));
    try std.testing.expectEqual(@as(u32, 2), Body.ran);
}

/// Runs `f` with stderr on /dev/null, for a check that is expected to fail:
/// `expectError` says there what it got, and a lane takes stderr from a passing
/// test for a failure.
fn quietly(f: *const fn () anyerror!void) !void {
    const linux = std.os.linux;
    const saved: i32 = @intCast(linux.dup(2));
    defer _ = linux.close(saved);
    const sink: i32 = @intCast(linux.open("/dev/null", .{ .ACCMODE = .WRONLY }, 0));
    defer _ = linux.close(sink);
    _ = linux.dup2(sink, 2);
    defer _ = linux.dup2(saved, 2);
    return f();
}

test "a request the body takes: inCanceledTask allows it, keptPending fails" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const Body = struct {
        fn consumes() !void {
            try std.testing.expectError(error.Canceled, std.testing.io.checkCancel());
        }
        fn kept() !void {
            try keptPending(consumes, .{});
        }
    };
    try inCanceledTask(Body.consumes, .{});
    try std.testing.expectError(error.TestExpectedError, quietly(Body.kept));
}

test "a chosen call: the body must reach it, and must leave the request unless it takes it" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const Sleep = At("sleep");
    const Body = struct {
        fn once(io: Io) !void {
            try io.sleep(.fromNanoseconds(1), .awake);
        }
        fn takes(io: Io) !void {
            try std.testing.expectError(error.Canceled, io.sleep(.fromSeconds(1), .awake));
        }
        fn notLeft() !void {
            try Sleep.arrivesAt(0, false, takes, .{Sleep.io()});
        }
    };
    // Outside `arrivesAt` nothing is due.
    try Sleep.io().sleep(.fromNanoseconds(1), .awake);
    // The second call never comes, and the request is not left due after that.
    try std.testing.expectError(error.TestUnexpectedResult, Sleep.arrivesAt(1, true, Body.once, .{Sleep.io()}));
    try std.testing.expect(!Sleep.armed);
    try std.testing.expectError(error.TestExpectedError, quietly(Body.notLeft));
}

test "a chosen call of three and of four parameters" {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "f", .data = "x" });
    const Read = At("dirRead");
    const Stat = At("dirStatFile");
    const Body = struct {
        fn read(io: Io, dir: Io.Dir) !void {
            var it = dir.iterate();
            try std.testing.expectError(error.Canceled, it.next(io));
        }
        fn stat(io: Io, dir: Io.Dir) !void {
            try std.testing.expectError(error.Canceled, dir.statFile(io, "f", .{}));
        }
    };
    try Read.arrivesAt(0, true, Body.read, .{ Read.io(), tmp.dir });
    try Stat.arrivesAt(0, true, Body.stat, .{ Stat.io(), tmp.dir });
}
