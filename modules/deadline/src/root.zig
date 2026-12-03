// SPDX-License-Identifier: MIT

//! deadline — a call given a deadline: run on a concurrent `std.Io` task and
//! canceled when the deadline passes.
//!
//! `std.Io.Threaded` cannot put a timeout on a connect or a read ("TODO
//! implement netConnectIpPosix with timeout"), but it can cancel the task
//! blocked in one. `run` is that pattern, once: start `func(args)` on its own
//! concurrent task, park the caller on a futex until the task publishes its
//! result or the deadline passes, and cancel the task in the second case.
//!
//!     const d = deadline.fromMillis(io, 5_000); // null for 0: unbounded
//!     const n = deadline.run(io, d, readReply, .{ conn, &buf }) catch |err| switch (err) {
//!         error.ConcurrencyUnavailable => try readReply(conn, &buf), // no task to give: unbounded
//!         else => |e| return e,
//!     };
//!
//! Before this module `http`, `dns`, `llmclient`, `modbus`, `whois` and `pg`
//! each carried their own copy (`runBounded`, `bounded`).

const std = @import("std");
const Io = std.Io;

pub const meta = .{
    .doc = "A call given a deadline: run on a concurrent std.Io task, canceled when the deadline passes — the connect/read timeout std.Io.Threaded cannot give (Go context.WithDeadline, tokio::time::timeout)",
    .platform_note = "any (a bound needs an Io that grants concurrency; without one the caller gets ConcurrencyUnavailable)",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "Go context.WithDeadline; tokio::time::timeout",
    .deps = .{},
};

/// What `run(io, _, func, _)` returns: `func`'s own result, plus `Timeout`
/// (the deadline passed first), `Canceled` (the caller's own task was
/// canceled while it waited) and `ConcurrencyUnavailable` (the `Io` would
/// not start a concurrent task, so no bound could be put on the call; `func`
/// did not run).
pub fn Result(comptime func: anytype) type {
    const eu = @typeInfo(@typeInfo(@TypeOf(func)).@"fn".return_type.?).error_union;
    return (eu.error_set || error{ Timeout, Canceled, ConcurrencyUnavailable })!eu.payload;
}

/// `func(args)` given until `at` (null: no bound, `func` runs on the
/// caller's task — no concurrency needed).
///
/// With a deadline `func` runs on a concurrent task; the caller parks until
/// the task publishes its result or `at` passes. At the deadline the task is
/// canceled (`Future.cancel`: its blocking call returns `error.Canceled`) and
/// joined, so `func` has returned and its arguments are free again when `run`
/// returns, whatever the outcome. A success that lands while the task is being
/// canceled is still a success: `func` did its work, and discarding the
/// result would lose it (a sent request, a read reply); when the caller's own
/// task was the one canceled, its cancel request is re-armed (`Io.recancel`),
/// so its next cancelation point still returns `error.Canceled`. Otherwise
/// the answer is `Timeout`, or `Canceled` when the caller's own task was
/// canceled while it waited.
///
/// `func` must return an error union (`Result` widens its error set).
///
/// A deadline already passed still starts the task and cancels it at once:
/// a `func` that finishes without blocking returns its result.
pub fn run(io: Io, at: ?Io.Clock.Timestamp, comptime func: anytype, args: std.meta.ArgsTuple(@TypeOf(func))) Result(func) {
    const R = @typeInfo(@TypeOf(func)).@"fn".return_type.?;
    const Ctx = struct {
        io: Io,
        args: std.meta.ArgsTuple(@TypeOf(func)),
        result: R = undefined,
        /// 0 while the task runs, 1 once `result` is published; doubles as
        /// the futex word the waiter parks on, so the in-time path costs one
        /// wake, not a poll.
        state: std.atomic.Value(u32) = .init(0),

        fn task(ctx: *@This()) void {
            ctx.result = @call(.auto, func, ctx.args);
            ctx.state.store(1, .release);
            ctx.io.futexWake(u32, &ctx.state.raw, 1);
        }
    };
    const d = at orelse return @call(.auto, func, args);
    var ctx: Ctx = .{ .io = io, .args = args };
    var future = io.concurrent(Ctx.task, .{&ctx}) catch return error.ConcurrencyUnavailable;
    var expired = false;
    var canceled = false;
    while (ctx.state.load(.acquire) == 0) {
        if (d.durationFromNow(io).raw.nanoseconds <= 0) {
            expired = true;
            break;
        }
        // A spurious or early wake re-reads `state` and the clock.
        io.futexWaitTimeout(u32, &ctx.state.raw, 0, .{ .deadline = d }) catch {
            canceled = true;
            break;
        };
    }
    if (!expired and !canceled) {
        future.await(io);
        return ctx.result;
    }
    // `cancel` joins the task, so `result` is written either way.
    future.cancel(io);
    if (ctx.result) |v| {
        // The wait consumed the caller's own cancel request; re-arm it so the
        // caller's next cancelation point still sees it (as `Future.await`
        // does), instead of carrying on as if never canceled.
        if (canceled) io.recancel();
        return v;
    } else |_| {}
    return if (expired) error.Timeout else error.Canceled;
}

/// A deadline `ms` milliseconds from now on the `.awake` clock (monotonic,
/// not counting suspend), or null for 0 — "no timeout", as `http`'s and
/// `llmclient`'s options, Go's `SetDeadline(time.Time{})` and curl's
/// `--max-time 0` read it. Clamped to 100 years, which keeps the futex
/// timeout `run` derives from it far from any overflow.
pub fn fromMillis(io: Io, ms: u64) ?Io.Clock.Timestamp {
    if (ms == 0) return null;
    return .fromNow(io, .{ .raw = .fromMilliseconds(@intCast(@min(ms, max_millis))), .clock = .awake });
}

/// `fromMillis`'s ceiling: 100 years.
pub const max_millis: u64 = 100 * 365 * std.time.ms_per_day;

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// Blocks in a cancelable sleep for `ms`; records how it ended.
const Sleeper = struct {
    ended: enum { not_run, slept, canceled } = .not_run,

    fn sleep(s: *Sleeper, io: Io, ms: i64) error{ Canceled, Odd }!u32 {
        io.sleep(.fromMilliseconds(ms), .awake) catch {
            s.ended = .canceled;
            return error.Canceled;
        };
        s.ended = .slept;
        return 42;
    }

    /// Sleeps through a cancelation (protected), then returns its value: the
    /// success that lands in the cancelation window.
    fn stubborn(s: *Sleeper, io: Io, ms: i64) error{ Canceled, Odd }!u32 {
        const old = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(old);
        io.sleep(.fromMilliseconds(ms), .awake) catch unreachable;
        s.ended = .slept;
        return 7;
    }

    fn fail(s: *Sleeper) error{ Canceled, Odd }!u32 {
        s.ended = .slept;
        return error.Odd;
    }
};

/// How long a "blocked" call sleeps: far past every deadline here, yet short
/// enough that a `run` which forgets to cancel, to expire or to stop waiting
/// returns the sleeper's value (a wrong answer) instead of hanging the suite.
const blocked_ms = 3_000;

/// The deadline of the calls that finish in time: far above their 1 ms, and
/// short enough that a `run` whose task never publishes its result reaches
/// it (and answers `Timeout` for the failing call) instead of hanging.
const in_time_ms = 5_000;

fn elapsedMs(io: Io, since: Io.Clock.Timestamp) i64 {
    return since.untilNow(io).raw.toMilliseconds();
}

test "run: a call that finishes in time gives its value, its error, and no Timeout" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: Sleeper = .{};
    try testing.expectEqual(@as(u32, 42), try run(io, fromMillis(io, in_time_ms), Sleeper.sleep, .{ &s, io, 1 }));
    try testing.expectEqual(.slept, s.ended);
    s = .{};
    try testing.expectError(error.Odd, run(io, fromMillis(io, in_time_ms), Sleeper.fail, .{&s}));
    try testing.expectEqual(.slept, s.ended);
}

test "run: a call still blocked at the deadline is canceled and joined, and the answer is Timeout" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: Sleeper = .{};
    const t0: Io.Clock.Timestamp = .now(io, .awake);
    try testing.expectError(error.Timeout, run(io, fromMillis(io, 30), Sleeper.sleep, .{ &s, io, blocked_ms }));
    // Joined, and canceled rather than slept out: the task saw its
    // cancelation before `run` returned (no upper bound on measured time —
    // the 60 s sleep would have ended `.slept`).
    try testing.expectEqual(.canceled, s.ended);
    // Not before the deadline.
    try testing.expect(elapsedMs(io, t0) >= 30);
}

test "run: a success that lands while the task is canceled is still a success" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: Sleeper = .{};
    try testing.expectEqual(@as(u32, 7), try run(io, fromMillis(io, 10), Sleeper.stubborn, .{ &s, io, 80 }));
    try testing.expectEqual(.slept, s.ended);
}

test "run: a deadline already passed cancels the task at once" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var s: Sleeper = .{};
    const past: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromMilliseconds(-1), .clock = .awake });
    try testing.expectError(error.Timeout, run(io, past, Sleeper.sleep, .{ &s, io, blocked_ms }));
    try testing.expect(s.ended != .slept);
}

test "run: no deadline runs on the caller's task, even where the Io grants no concurrency" {
    var threaded: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();
    var s: Sleeper = .{};
    try testing.expectEqual(@as(u32, 42), try run(io, null, Sleeper.sleep, .{ &s, io, 1 }));
    try testing.expectEqual(.slept, s.ended);
}

test "run: a deadline where the Io grants no concurrency is ConcurrencyUnavailable, and the call did not run" {
    var threaded: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();
    var s: Sleeper = .{};
    try testing.expectError(error.ConcurrencyUnavailable, run(io, fromMillis(io, in_time_ms), Sleeper.sleep, .{ &s, io, 1 }));
    try testing.expectEqual(.not_run, s.ended);
}

test "run: the caller's own cancelation while it waits is Canceled, not Timeout, and the task is joined" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Outer = struct {
        fn go(i: Io, s: *Sleeper) Result(Sleeper.sleep) {
            return run(i, fromMillis(i, 60_000), Sleeper.sleep, .{ s, i, blocked_ms });
        }
    };
    var s: Sleeper = .{};
    var outer = try io.concurrent(Outer.go, .{ io, &s });
    // Let the inner task start and block before canceling the waiter.
    try io.sleep(.fromMilliseconds(30), .awake);
    try testing.expectError(error.Canceled, outer.cancel(io));
    try testing.expectEqual(.canceled, s.ended);
}

test "run: a success that wins the caller's cancelation is returned, and the cancel is re-armed for the caller's next cancelation point" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Seen = struct { value: u32, recanceled: bool };
    const Outer = struct {
        fn go(i: Io, s: *Sleeper) error{ Canceled, Odd, Timeout, ConcurrencyUnavailable }!Seen {
            const v = try run(i, fromMillis(i, 60_000), Sleeper.stubborn, .{ s, i, 300 });
            i.checkCancel() catch return .{ .value = v, .recanceled = true };
            return .{ .value = v, .recanceled = false };
        }
    };
    var s: Sleeper = .{};
    var outer = try io.concurrent(Outer.go, .{ io, &s });
    try io.sleep(.fromMilliseconds(30), .awake);
    const seen = try outer.cancel(io);
    try testing.expectEqual(@as(u32, 7), seen.value);
    try testing.expect(seen.recanceled);
}

test "fromMillis: 0 is no deadline; anything else is that far ahead on the awake clock; huge values do not overflow" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    try testing.expectEqual(@as(?Io.Clock.Timestamp, null), fromMillis(io, 0));
    const d = fromMillis(io, 1_000).?;
    try testing.expectEqual(Io.Clock.awake, d.clock);
    const left = d.durationFromNow(io).raw.toMilliseconds();
    try testing.expect(left > 0 and left <= 1_000);
    const far = fromMillis(io, std.math.maxInt(u64)).?;
    const far_ms = far.durationFromNow(io).raw.toMilliseconds();
    try testing.expect(far_ms > max_millis - 60_000 and far_ms <= max_millis);
}
