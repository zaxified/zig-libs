// SPDX-License-Identifier: MIT

//! A call given a deadline: run on a concurrent task, canceled when the
//! deadline passes. Used by `conn` (connect_timeout, per-call timeouts) and
//! `ldapservice` (libpq's two-second LDAP bind).

const std = @import("std");

pub fn BoundedResult(comptime func: anytype) type {
    const eu = @typeInfo(@typeInfo(@TypeOf(func)).@"fn".return_type.?).error_union;
    return (eu.error_set || error{ ConcurrencyUnavailable, Timeout })!eu.payload;
}

/// `func(args)` on a concurrent task, given until `deadline` (null: no
/// bound), then canceled: std's `Io.Threaded` cannot put a timeout on a
/// connect or a read ("TODO implement netConnectIpPosix with timeout"), but
/// it can cancel the task blocked in one. The pattern is `http`'s
/// `runBounded` (SPEC.md, Backlog: one shared helper). A success that lands
/// in the cancelation window is still a success.
pub fn bounded(io: std.Io, deadline: ?std.Io.Clock.Timestamp, comptime func: anytype, args: std.meta.ArgsTuple(@TypeOf(func))) BoundedResult(func) {
    const Result = @typeInfo(@TypeOf(func)).@"fn".return_type.?;
    const Ctx = struct {
        io: std.Io,
        args: std.meta.ArgsTuple(@TypeOf(func)),
        result: Result = undefined,
        /// 0 while the task runs, 1 once `result` is set; the futex word.
        state: std.atomic.Value(u32) = .init(0),

        fn run(ctx: *@This()) void {
            ctx.result = @call(.auto, func, ctx.args);
            ctx.state.store(1, .release);
            ctx.io.futexWake(u32, &ctx.state.raw, 1);
        }
    };
    const d = deadline orelse return @call(.auto, func, args);
    var ctx: Ctx = .{ .io = io, .args = args };
    var future = io.concurrent(Ctx.run, .{&ctx}) catch return error.ConcurrencyUnavailable;
    var expired = false;
    var canceled = false;
    while (ctx.state.load(.acquire) == 0) {
        if (d.durationFromNow(io).raw.nanoseconds <= 0) {
            expired = true;
            break;
        }
        io.futexWaitTimeout(u32, &ctx.state.raw, 0, .{ .deadline = d }) catch {
            canceled = true;
            break;
        };
    }
    if (!expired and !canceled) {
        future.await(io);
        return ctx.result;
    }
    future.cancel(io);
    if (ctx.result) |v| return v else |_| {}
    return if (expired) error.Timeout else error.Canceled;
}
