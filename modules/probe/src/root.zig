// SPDX-License-Identifier: MIT

//! probe — a service-reachability prober: TCP-connect probes (up / down +
//! connect latency), fanned out over many targets with bounded concurrency
//! and per-target latency aggregation. It complements the sibling `icmp`
//! (host liveness) and `traceroute` (path) modules with the third
//! network-tail question: *is this service accepting connections, and how
//! fast?*
//!
//! The technique is `nmap -sT` / `fping`-style: attempt a TCP connection to
//! a `host:port`; a completed handshake means the service is `up` (with the
//! measured connect RTT), an actively refused connection is `refused` (a
//! definitive, fast negative — the host is there, the port is closed), no
//! answer within the timeout is `timeout`, a DNS/other failure is `error`,
//! and an attempt cut short by the caller's own `std.Io` cancellation is
//! `canceled` — distinct from `error`, since nothing about the host actually
//! failed. Repeat N times per target to get min/avg/max/loss (via the
//! sibling `latency-stats`), and fan out across a target list with a worker
//! limit.
//!
//! Layers:
//!
//!  * `probeTcp` — one connect attempt → `Result { kind, rtt_ns }`.
//!  * `probeTarget` — N repetitions of a target aggregated into a
//!    `TargetResult { target, samples, stats }`.
//!  * `probeMany` — a target list run with **bounded concurrency**: at most
//!    `Options.max_concurrent` connects are ever in flight at once. Results
//!    are returned in input order.
//!
//! The actual connect goes through an injectable `Connector` seam
//! (`connect(target, timeout_ns) -> ConnectOutcome`), so the fan-out,
//! repetition, aggregation and classification are fully offline-testable
//! against a scripted fake connector with deterministic outcomes and RTTs —
//! the tests never open a socket.
//!
//! Two live connectors ship, and the choice matters:
//!
//!  * **`PosixConnector` — recommended.** Non-blocking connect + `poll`
//!    bounded by the caller's budget + `getsockopt(SO_ERROR)`. `timeout_ns`
//!    is a **real** per-attempt timeout: measured against a black-holed
//!    target, a 200 ms budget returns in 200.3 ms and a 1 000 ms budget in
//!    1 000.9 ms.
//!  * **`LiveConnector`** — the portable `std.Io.net` path. Its
//!    `std.Io.Threaded` backend panics if a connect timeout is passed, so it
//!    cannot abort a connect: `timeout_ns` is applied to the RESULT only and
//!    the attempt still blocks for the OS default. Measured on the same
//!    black hole, same 200 ms budget: **134 367 ms**.
//!
//! Neither bounds name resolution — see `PosixConnector`'s DNS section, and
//! prefer `.literal_only` (plus resolving once, up front) when the wall clock
//! has to be bounded end to end.
//!
//! Nothing here panics on bad input: a malformed `host:port` is a typed
//! `Target.ParseError`; a DNS/connect failure is an `error` `Result`; the
//! target count and repetition count are bounded.
//!
//! Basic usage (live):
//!
//! ```zig
//! const probe = @import("probe");
//! var pc: probe.PosixConnector = .{ .io = io };
//! const results = try probe.probeMany(gpa, &.{
//!     try probe.Target.parse("example.com:443"),
//!     try probe.Target.parse("[::1]:22"),
//! }, .{ .connector = pc.connector(), .count = 3, .max_concurrent = 8 });
//! defer probe.freeResults(gpa, results);
//! for (results) |r| { const s = r.stats; _ = s; } // min/avg/max/loss
//! ```
//!
//! Provenance: clean-room — a TCP-connect reachability probe is a standard,
//! decades-old technique (nmap's `-sT` connect scan; fping's parallel
//! host sweep). Models behavior only; no nmap, fping or other third-party
//! source consulted or copied. See ../../../NOTICE.

const std = @import("std");
const clock_lib = @import("clock");
const builtin = @import("builtin");
const netaddr = @import("netaddr");
const latency = @import("latency-stats");

const net = std.Io.net;
const Allocator = std.mem.Allocator;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "TCP-connect reachability prober — up/refused/timeout + RTT, fan-out with bounded concurrency, latency aggregation",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    // Pure engine; `LiveConnector` is cross-OS via std.Io.net. `PosixConnector`
    // is Linux, but its syscalls are only analysed if it is referenced, so a
    // non-Linux consumer of the engine still builds.
    .targets = .{ .linux64, .linux32 },
    .platform = .any,
    .role = .client,
    .concurrency = .single_owner, // one prober run owns its results; fan-out threads touch disjoint slots
    .model_after = "TCP-connect reachability probe / nmap -sT, fping-style fan-out",
    .deps = .{ "netaddr", "latency-stats", "clock" },
};

// ── result model ────────────────────────────────────────────────────────────

/// Outcome class of a single connect attempt.
///
///  * `up`       — the TCP handshake completed; the service accepts connections.
///  * `refused`  — the peer actively refused (RST / ECONNREFUSED): a definitive
///                 negative (host reachable, port closed) — a fast, useful signal.
///  * `timeout`  — no answer within the timeout (filtered / dropped / slow).
///  * `canceled` — the attempt was interrupted by the caller's `std.Io`
///                 cancellation (`Future.cancel`) before it completed. Distinct
///                 from `error` on purpose: nothing about the host or network
///                 failed, so folding this into `error` would report a live
///                 target as down. `LiveConnector` reports it from the connect,
///                 `PosixConnector` from a `.system` name lookup (its connects
///                 are raw syscalls outside `std.Io`'s cancellation registry),
///                 and an `IoSleeper` interval from the sleep. A canceled
///                 repetition ends the run: every repetition and target not yet
///                 probed is `.canceled` too (see `probeTarget`, `probeMany`).
///  * `error`   — DNS failure, unreachable network, or any other error.
pub const Status = enum { up, refused, timeout, canceled, @"error" };

/// One probe attempt's result. `rtt_ns` is the connect round-trip and is
/// non-null only for `.up`. `errno`/`err_name` carry whichever connector's
/// underlying-error representation produced a non-`.up` `Result` — see
/// `ConnectOutcome` for what each means and when it is set. Both are null
/// for `.up`, and for an `app_check`-downgraded `.error` (the socket
/// connected fine; nothing at the OS/transport level failed).
pub const Result = struct {
    kind: Status,
    rtt_ns: ?u64 = null,
    errno: ?i32 = null,
    err_name: ?[]const u8 = null,
    /// The address that answered (tcping's per-line address, blackbox's
    /// `probe_ip_addr_hash`): the one that completed the handshake for `.up`,
    /// the one that refused for `.refused`; null otherwise, and when the
    /// connector cannot tell (see `ConnectOutcome.addr`).
    addr: ?netaddr.Ip = null,
    /// How long the name lookup of this attempt took, apart from the connect
    /// (tcping's DNS time): tells a slow resolver from a slow connect. Null
    /// when no lookup ran (an IP literal) or the connector cannot separate
    /// the two (see `ConnectOutcome.resolve_ns`).
    resolve_ns: ?u64 = null,
};

/// What a `Connector` reports for one connect attempt. Same shape as `Result`;
/// the prober copies the status through and keeps `rtt_ns` only for `.up`.
pub const ConnectOutcome = struct {
    status: Status,
    rtt_ns: ?u64 = null,
    /// The raw `SO_ERROR`/`connect()` errno behind a non-`.up` outcome from
    /// `PosixConnector` — e.g. `111` = `ECONNREFUSED`, `110` = `ETIMEDOUT`.
    /// `classifyErrno` already folds this into `Status`; this keeps the
    /// value the classification was computed FROM, since distinct errnos can
    /// classify the same way (`EHOSTUNREACH`/`ENETUNREACH`/`EACCES` are all
    /// `.error`). Null for `.up`, and for outcomes `LiveConnector` produced —
    /// see `err_name` for that path.
    errno: ?i32 = null,
    /// The Zig error name behind a non-`.up` outcome from `LiveConnector`
    /// (`std.Io.net` reports an `anyerror`, not an errno, so there is no
    /// numeric code to carry). An `@errorName` result: a static string, never
    /// allocated or freed. Null for `.up`, and for outcomes `PosixConnector`
    /// produced — see `errno` for that path.
    err_name: ?[]const u8 = null,
    /// The address that answered, for `.up` and `.refused`. `PosixConnector`
    /// always knows it (it races the addresses itself). `LiveConnector` knows
    /// it only for an IP-literal target: std's `HostName.connect` does not
    /// report which resolved address won.
    addr: ?netaddr.Ip = null,
    /// Time spent in the name lookup, whatever the verdict. `PosixConnector`
    /// with `resolve == .system` sets it for a name; `LiveConnector` never
    /// does (`HostName.connect` resolves and connects in one call).
    resolve_ns: ?u64 = null,
};

/// A `host:port` target. `host` is borrowed (a name or an IP/`[v6]` literal);
/// the caller owns its storage for the lifetime of any probe using it.
pub const Target = struct {
    host: []const u8,
    port: u16,

    pub const ParseError = error{InvalidHostPort};

    /// Parse `host:port` / `[v6]:port` (Go `net.SplitHostPort` semantics via
    /// `netaddr.parseHostPort`; the port is required). `host` is a slice into
    /// `text` — brackets stripped, not otherwise validated.
    pub fn parse(text: []const u8) ParseError!Target {
        const hp = netaddr.parseHostPort(text) orelse return error.InvalidHostPort;
        return .{ .host = hp.host, .port = hp.port };
    }
};

/// A target's aggregated result over `samples.len` repetitions. `samples` is
/// owned (freed by `deinit`, or by `freeResults` for a `probeMany` batch).
/// `stats` are the `latency-stats` min/avg/max/stddev/jitter over the `.up`
/// samples, with every non-`up` repetition counted as a loss.
pub const TargetResult = struct {
    target: Target,
    samples: []Result,
    stats: latency.Stats,

    /// Repetitions that never ran to a verdict because the caller cancelled
    /// its own `std.Io` task. Excluded from `stats` entirely — they are not
    /// evidence about the host, and counting them as loss is exactly the
    /// "dead host" report the `.canceled` status was added to remove
    ///(`probe` F2).
    pub fn canceledCount(self: TargetResult) usize {
        var n: usize = 0;
        for (self.samples) |s| {
            if (s.kind == .canceled) n += 1;
        }
        return n;
    }

    /// True if at least one repetition connected.
    ///
    /// `false` does **not** mean "host down" on its own: check
    /// `canceledCount()` first. A run every repetition of which was cancelled
    /// has no verdict at all, and says so — `stats.sent == 0`.
    pub fn reachable(self: TargetResult) bool {
        return self.stats.received > 0;
    }

    /// Packet-loss percentage over the repetitions that produced a verdict
    /// (non-`up` = loss). Cancelled repetitions are not in the denominator.
    pub fn lossPct(self: TargetResult) f64 {
        return self.stats.lossPct();
    }

    pub fn deinit(self: TargetResult, gpa: Allocator) void {
        gpa.free(self.samples);
    }
};

// ── injectable transport seam ───────────────────────────────────────────────

/// The connect seam. `connectFn` performs one TCP connect to `target` with a
/// budget of `timeout_ns` and reports the classified outcome (plus the RTT on
/// success). Injecting a fake here makes the whole engine offline-testable.
pub const Connector = struct {
    ctx: *anyopaque,
    connectFn: *const fn (ctx: *anyopaque, target: Target, timeout_ns: u64) ConnectOutcome,

    pub fn connect(c: Connector, target: Target, timeout_ns: u64) ConnectOutcome {
        return c.connectFn(c.ctx, target, timeout_ns);
    }
};

/// Optional caller-provided post-connect application check. Called only after
/// an `.up` connect; returning `false` downgrades that repetition to `.error`
/// (the socket opened but the service failed an app-level check). Keep it
/// cheap — it runs on the fan-out worker threads.
pub const AppCheck = struct {
    ctx: *anyopaque,
    checkFn: *const fn (ctx: *anyopaque, target: Target) bool,

    fn check(self: AppCheck, target: Target) bool {
        return self.checkFn(self.ctx, target);
    }
};

/// Probe knobs. `connector` is required (use `LiveConnector.connector()` for
/// the real path, or a fake in tests).
pub const Options = struct {
    /// The connect transport. Required.
    connector: Connector,
    /// Per-attempt connect timeout budget, milliseconds. Passed to the
    /// connector as nanoseconds.
    ///
    /// **0 means NO budget** — block until the OS gives up, which on Linux is
    /// `tcp_syn_retries` and about two minutes. It does not mean "do not
    /// wait". The convention lived only in two private doc comments while
    /// this, the public knob, said nothing
    ///(`probe` F3).
    timeout_ms: u32 = 1000,
    /// Repetitions per target (clamped to `[1, max_repetitions]`). Each
    /// `probeMany` target holds `count` `Result` slots, so the batch allocates
    /// `targets.len * count * @sizeOf(Result)` bytes up front and makes that
    /// many connects: both factors are the caller's; `max_attempts` caps
    /// their product.
    count: u16 = 1,
    /// Upper bound on connects in flight at once during `probeMany`.
    /// Effectively `max(1, min(max_concurrent, targets, 256))` — 0 does not
    /// mean "no probes", it means one at a time (F7).
    max_concurrent: u32 = 16,
    /// Reject a `probeMany` list longer than this.
    max_targets: usize = 65_536,
    /// Reject a `probeMany` batch whose `targets.len * count` (after the
    /// `count` clamp) exceeds this: each attempt is a connect and a `Result`
    /// slot allocated up front, and the two separate caps alone allowed
    /// ~268 M of them (sweep PR-2, owner).
    max_attempts: usize = 1 << 20,
    /// Optional post-connect application check.
    app_check: ?AppCheck = null,
    /// Pause between the repetitions of ONE target (tcping's `-i`); null
    /// (the default) keeps them back to back. See `Interval`.
    interval: ?Interval = null,
};

/// `Options.interval`: a pause *between* the repetitions of one target -- none
/// before the first, none after the last (so `count = 1` never sleeps), none
/// between targets. The pause and the way to sleep come as one value, so an
/// interval that would silently not happen cannot be configured. In
/// `probeMany` each worker sleeps only inside its own target: a sleeping
/// target holds its worker slot (the pause counts against `max_concurrent`)
/// but blocks no other worker.
pub const Interval = struct {
    ms: u32,
    /// Build one from an `std.Io` with `IoSleeper`. Must be callable from
    /// the fan-out worker threads.
    sleeper: Sleeper,
};

/// A sleep seam, same shape as `Connector`/`AppCheck`, so the engine stays
/// free of `std.Io` and tests never sleep: the engine calls `sleepFn(ctx, ns)`
/// between repetitions (`Options.interval`). `error.Canceled` ends the run
/// (the remaining repetitions and targets are `.canceled`).
pub const Sleeper = struct {
    ctx: *anyopaque,
    sleepFn: *const fn (ctx: *anyopaque, ns: u64) error{Canceled}!void,

    fn sleep(self: Sleeper, ns: u64) error{Canceled}!void {
        return self.sleepFn(self.ctx, ns);
    }
};

/// `Sleeper` over `std.Io`: `io.sleep` on the monotonic (`.awake`) clock. Hold
/// one and hand `sleeper()` to `Options`; it must outlive any probe using it.
/// A canceled sleep answers `error.Canceled` and re-arms the cancelation
/// (`io.recancel()`), so the run stops and the caller's next cancelation point
/// still sees it.
pub const IoSleeper = struct {
    io: std.Io,

    pub fn sleeper(self: *IoSleeper) Sleeper {
        return .{ .ctx = self, .sleepFn = sleepImpl };
    }

    fn sleepImpl(ctx: *anyopaque, ns: u64) error{Canceled}!void {
        const self: *IoSleeper = @ptrCast(@alignCast(ctx));
        self.io.sleep(.fromNanoseconds(ns), .awake) catch {
            self.io.recancel();
            return error.Canceled;
        };
    }
};

/// Hard cap on repetitions per target, independent of `Options.count`.
pub const max_repetitions: u16 = 4096;

/// Hard ceiling on the workers `probeMany` will use, independent of
/// `Options.max_concurrent` — same shape as `max_repetitions`, and for the
/// same reason: a knob a caller can set to anything should not be the only
/// thing standing between the module and its resource use.
///
/// Without it, `max_concurrent` sized the helper-thread count directly, so an
/// aggressive config (a large `max_concurrent` over a target list up to
/// `max_targets` = 65 536) asked the OS for tens of thousands of threads. It
/// never crashed — a failed `Thread.spawn` breaks the loop and the remainder
/// runs inline, and in-flight connects stayed bounded either way — but
/// "degrades gracefully once the OS says no" is a different property from
/// "never asks".
///
/// `max_concurrent` therefore remains an upper bound on connects in flight,
/// now clamped by this one: past 256 workers a probe sweep is limited by the
/// network and the peer, not by local parallelism.
pub const max_workers: u32 = 256;

/// Total workers (calling thread included) `probeMany` uses for `targets`
/// targets at `max_concurrent`. Split out as a pure function so the three
/// bounds it composes — the caller's knob, this module's ceiling, and "never
/// more workers than targets" — are testable without spawning anything.
pub fn workerCount(max_concurrent: u32, targets: usize) usize {
    const requested: usize = @min(@as(usize, max_concurrent), @as(usize, max_workers));
    return @max(1, @min(requested, targets));
}

pub const ManyError = error{ TooManyTargets, TooManyAttempts, OutOfMemory };

fn effectiveCount(opts: Options) u16 {
    return @max(1, @min(opts.count, max_repetitions));
}

// ── single-attempt + single-target ──────────────────────────────────────────

/// One connect attempt to `target`. Never allocates, never panics.
pub fn probeTcp(target: Target, opts: Options) Result {
    const timeout_ns: u64 = @as(u64, opts.timeout_ms) * std.time.ns_per_ms;
    const out = opts.connector.connect(target, timeout_ns);
    if (out.status == .up) {
        if (opts.app_check) |ac| {
            // Nothing at the OS level failed here — the handshake completed
            // and the app-level check is what rejected it — so there is no
            // underlying errno/err_name to carry.
            if (!ac.check(target)) return .{ .kind = .@"error", .rtt_ns = null, .resolve_ns = out.resolve_ns };
        }
        return .{ .kind = .up, .rtt_ns = out.rtt_ns, .addr = out.addr, .resolve_ns = out.resolve_ns };
    }
    const addr = if (out.status == .refused) out.addr else null;
    return .{ .kind = out.status, .rtt_ns = null, .errno = out.errno, .err_name = out.err_name, .addr = addr, .resolve_ns = out.resolve_ns };
}

/// Run `effectiveCount(opts)` repetitions of one target and aggregate. The
/// returned `TargetResult` owns `samples`; free it with `deinit`.
pub fn probeTarget(gpa: Allocator, target: Target, opts: Options) Allocator.Error!TargetResult {
    const count = effectiveCount(opts);
    var r: TargetResult = .{
        .target = target,
        .samples = try gpa.alloc(Result, count),
        .stats = undefined,
    };
    var stop: std.atomic.Value(bool) = .init(false);
    probeInto(&r, opts, &stop);
    return r;
}

/// Fill `r.samples` and compute `r.stats`. Pure w.r.t. allocation (samples
/// already allocated) — safe to call from a worker thread. A cancelation (a
/// `.canceled` sample, or the interval sleep answering `error.Canceled`)
/// sets `stop`; once it is set, no further connect is made, here or in any
/// other worker of the batch, and the repetitions left are `.canceled`.
fn probeInto(r: *TargetResult, opts: Options, stop: *std.atomic.Value(bool)) void {
    for (r.samples, 0..) |*s, i| {
        if (stop.load(.acquire)) {
            for (r.samples[i..]) |*rest| rest.* = .{ .kind = .canceled };
            break;
        }
        // Between repetitions only: not before the first, not after the last.
        if (i > 0) if (opts.interval) |iv| if (iv.ms != 0) {
            iv.sleeper.sleep(@as(u64, iv.ms) * std.time.ns_per_ms) catch {
                stop.store(true, .release);
                for (r.samples[i..]) |*rest| rest.* = .{ .kind = .canceled };
                break;
            };
        };
        s.* = probeTcp(r.target, opts);
        if (s.kind == .canceled) stop.store(true, .release);
    }
    var acc = latency.Accumulator.init();
    for (r.samples) |s| {
        // A cancellation is the caller's own doing and is evidence about
        // nothing. `Status.canceled` was added so the *sample* stopped saying
        // "dead"; the aggregate went on saying it — `received = 0`,
        // `reachable() = false`, `lossPct() = 100` — which is what a consumer
        // actually reads (F2).
        if (s.kind == .canceled) continue;
        // An `.up` with no round-trip is a broken `Connector`, not a 0 ns
        // connect: `Connector` is a public seam and `rtt_ns orelse 0` folded
        // the two together into a fabricated latency floor (F5).
        if (s.kind == .up) {
            if (s.rtt_ns) |rtt| acc.addSample(rtt) else acc.addLoss();
        } else acc.addLoss();
    }
    r.stats = acc.snapshot();
}

// ── fan-out with bounded concurrency ────────────────────────────────────────

/// Probe every target with at most `opts.max_concurrent` connects in flight.
/// Results are returned in the same order as `targets`. Free the whole batch
/// with `freeResults`.
///
/// Concurrency model: work is dealt out by an atomic next-target counter; the
/// calling thread plus up to `max_concurrent - 1` spawned worker threads each
/// grab targets and run all their repetitions. Each worker touches only its
/// own `TargetResult` slot, so no locking is needed and the number of
/// simultaneous in-flight connects never exceeds `max_concurrent`. If thread
/// spawning is unavailable it degrades to running inline on one thread.
pub fn probeMany(gpa: Allocator, targets: []const Target, opts: Options) ManyError![]TargetResult {
    if (targets.len > opts.max_targets) return error.TooManyTargets;
    const count = effectiveCount(opts);
    if (targets.len > opts.max_attempts / count) return error.TooManyAttempts;

    const results = try gpa.alloc(TargetResult, targets.len);
    errdefer gpa.free(results);

    var made: usize = 0;
    errdefer for (results[0..made]) |r| gpa.free(r.samples);
    for (results, targets) |*r, t| {
        r.* = .{ .target = t, .samples = try gpa.alloc(Result, count), .stats = undefined };
        made += 1;
    }

    runFanout(gpa, results, opts);
    return results;
}

/// Free a `probeMany` result batch.
pub fn freeResults(gpa: Allocator, results: []TargetResult) void {
    for (results) |r| gpa.free(r.samples);
    gpa.free(results);
}

const FanCtx = struct {
    results: []TargetResult,
    opts: Options,
    next: *std.atomic.Value(usize),
    /// Set by the first cancelation any worker sees; see `probeInto`.
    stop: std.atomic.Value(bool) = .init(false),
};

fn runInline(ctx: *FanCtx) void {
    const n = ctx.results.len;
    while (true) {
        const i = ctx.next.fetchAdd(1, .monotonic);
        if (i >= n) break;
        probeInto(&ctx.results[i], ctx.opts, &ctx.stop);
    }
}

fn workerMain(ctx: *FanCtx) void {
    runInline(ctx);
}

fn runFanout(gpa: Allocator, results: []TargetResult, opts: Options) void {
    const n = results.len;
    if (n == 0) return;

    var next = std.atomic.Value(usize).init(0);
    var ctx: FanCtx = .{ .results = results, .opts = opts, .next = &next };

    // At most `max_concurrent` connects in flight = the calling thread plus
    // `max_concurrent - 1` helpers, never more workers than targets, and never
    // more than `max_workers` no matter what the caller asked for.
    const total: usize = workerCount(opts.max_concurrent, n);
    const helpers = total - 1;
    if (helpers == 0) {
        runInline(&ctx);
        return;
    }

    const threads = gpa.alloc(std.Thread, helpers) catch {
        runInline(&ctx); // OOM for the handle array → just run on this thread
        return;
    };
    defer gpa.free(threads);

    var spawned: usize = 0;
    for (threads) |*t| {
        t.* = std.Thread.spawn(.{}, workerMain, .{&ctx}) catch break;
        spawned += 1;
    }
    // The calling thread is one of the `total` workers.
    runInline(&ctx);
    for (threads[0..spawned]) |t| t.join();
}

// ── portable live connector (std.Io.net) ────────────────────────────────────

/// Monotonic clock in nanoseconds (std.time.Instant was removed in 0.16;
/// mirror the repo's proven CLOCK_MONOTONIC pattern). Linux, like the socket.
fn monoNs() u64 {
    return clock_lib.monotonicNs();
}

/// The monotonic clock of `io`: a simulated `Io` has its own virtual time.
fn ioNs(io: std.Io) u64 {
    return @intCast(@max(std.Io.Timestamp.now(io, .awake).nanoseconds, 0));
}

/// Classify a *successful* connect against the caller's budget. Shared by
/// both live connectors, for two different reasons.
///
/// For `LiveConnector` it is the only budget there is: std cannot abort the
/// syscall (see the NOTE above), so the connect runs to the OS default no
/// matter what `timeout_ns` says, and only the RESULT can respect the budget.
/// A prober asked for "up within 1 s" learns nothing useful from a connect
/// that succeeded after 30; the code before `6f94fac` discarded `timeout_ns`
/// entirely and reported `.up`.
///
/// For `PosixConnector` the wall clock is already bounded, and this closes the
/// remaining gap: a connect that completed synchronously **after** a slow
/// name resolution is still a budget miss.
///
/// The rtt is kept on the timeout outcome — how long it actually took is the
/// interesting part of a budget miss.
fn overBudget(rtt: u64, timeout_ns: u64) ConnectOutcome {
    if (timeout_ns != 0 and rtt > timeout_ns)
        return .{ .status = .timeout, .rtt_ns = rtt };
    return .{ .status = .up, .rtt_ns = rtt };
}

/// The portable connect path, over `std.Io.net`. Hold one and hand
/// `connector()` to `Options`; it must outlive any probe using it.
///
/// **Prefer `PosixConnector` on Linux.** `std.Io.Threaded` in Zig 0.16 panics
/// ("TODO implement netConnectIpPosix with timeout") if a connect timeout is
/// passed, so this path cannot abort a connect: the OS default governs how
/// long an attempt BLOCKS, and only the RESULT respects the budget
/// (`overBudget` — a connect that succeeds after the budget is `.timeout`,
/// not `.up`). Measured against a black-holed loopback target with a 200 ms
/// budget: `error.Timeout` after **134 367 ms** (`tcp_syn_retries` = 6).
///
/// This is a limitation of one `std.Io` *backend*, not of `probe` and not of
/// `std.Io.net`'s API — and it never justified an unbounded probe. `probe`
/// owns the `Connector` seam, so `PosixConnector` simply does not go through
/// that backend. Kept here because it is the portable path (it is not tied to
/// Linux syscalls) and because the budget-on-the-result rule it introduced is
/// still needed by both connectors.
pub const LiveConnector = struct {
    io: std.Io,
    /// Pass the attempt's budget to the connect itself (`ConnectOptions.timeout`),
    /// so a connect that gets no answer ends at the budget as `.timeout`. Only for
    /// an `Io` that implements connect timeouts -- a simulated one does;
    /// `std.Io.Threaded` panics on any timeout (see above), which is why this is
    /// off by default. The round trip is read from `io`'s own monotonic clock
    /// either way.
    bounded: bool = false,

    pub fn connector(self: *LiveConnector) Connector {
        return .{ .ctx = self, .connectFn = connectImpl };
    }

    fn connectImpl(ctx: *anyopaque, target: Target, timeout_ns: u64) ConnectOutcome {
        const self: *LiveConnector = @ptrCast(@alignCast(ctx));
        const io = self.io;
        var copts: net.IpAddress.ConnectOptions = .{ .mode = .stream };
        if (self.bounded and timeout_ns != 0) copts.timeout = .{ .duration = .{
            .raw = .fromNanoseconds(timeout_ns),
            .clock = .awake,
        } };

        const start = ioNs(io);
        const literal = netaddr.parseIp(target.host);
        var stream: net.Stream = blk: {
            if (literal != null) {
                var addr = net.IpAddress.parse(target.host, target.port) catch
                    return .{ .status = .@"error" };
                break :blk addr.connect(io, copts) catch |e| {
                    var out = classifyErr(e);
                    if (out.status == .refused) out.addr = literal;
                    return out;
                };
            }
            const host_name = net.HostName.init(target.host) catch
                return .{ .status = .@"error" };
            break :blk host_name.connect(io, target.port, copts) catch |e| return classifyErr(e);
        };
        const rtt: u64 = ioNs(io) -| start;
        stream.close(io);
        var out = overBudget(rtt, timeout_ns);
        if (out.status == .up) out.addr = literal;
        return out;
    }

    fn classifyErr(e: anyerror) ConnectOutcome {
        const status: Status = switch (e) {
            error.ConnectionRefused => .refused,
            error.Timeout => .timeout,
            // `std.Io.net`'s `ConnectError` includes `Io.Cancelable` (i.e.
            // `error.Canceled`) — a caller that canceled the sweep, not a
            // failure of this connect attempt. Must be checked explicitly:
            // an `else` here would silently fold it into `.@"error"` and
            // report a canceled probe as a dead host.
            error.Canceled => .canceled,
            else => .@"error",
        };
        // The classification above is unchanged; this only adds what
        // produced it. `@errorName` is a static, program-lifetime string —
        // nothing to allocate or free.
        return .{ .status = status, .err_name = @errorName(e) };
    }
};

// ── PosixConnector: a real per-attempt connect timeout ──────────────────────

/// How `PosixConnector` turns a `Target.host` that is **not** an IP literal
/// into an address.
pub const Resolve = enum {
    /// Never consult a resolver: a host that is not an IP literal is
    /// `.error`, immediately. This is the only mode whose **wall clock** is
    /// bounded by `timeout_ns` end to end, and it is the right one for a
    /// health checker over a fixed backend set — resolve once at
    /// configuration time, then probe literals on every tick.
    literal_only,
    /// Resolve names through `std.Io.net.HostName.lookup` (requires `io`).
    /// The lookup is bounded by the *system resolver's* timeout, not by
    /// `timeout_ns`. See the DNS section on `PosixConnector`.
    system,
};

/// Which address families `PosixConnector` may connect over, and in what
/// order. Names follow blackbox_exporter's `tcp` prober:
/// `preferred_ip_protocol` + `ip_protocol_fallback: true` is `prefer_ip4`/
/// `prefer_ip6`; `ip_protocol_fallback: false` is `ip4`/`ip6`.
pub const IpProtocol = enum {
    /// Every address, in the resolver's order (the default).
    any,
    /// IPv4 only. A name's IPv6 addresses are dropped; an IPv6 literal is an
    /// `.error` outcome (no usable address), not a connect attempt.
    ip4,
    /// IPv6 only; the mirror of `ip4`.
    ip6,
    /// IPv4 addresses first, IPv6 as fallback; relative order kept per family.
    prefer_ip4,
    /// IPv6 addresses first, IPv4 as fallback.
    prefer_ip6,
};

/// Interface names are at most `IFNAMSIZ - 1` = 15 bytes (`<net/if.h>`).
const ifname_max = 15;

/// A name `SO_BINDTODEVICE` could meaningfully take: 1..15 bytes, no NUL and
/// no `/` (the kernel treats neither as part of an interface name). Empty is
/// rejected on purpose: an empty option value *removes* a binding.
fn validDeviceName(name: []const u8) bool {
    if (name.len == 0 or name.len > ifname_max) return false;
    for (name) |c| if (c == 0 or c == '/') return false;
    return true;
}

/// Filter and order `addrs[0..n]` in place by `proto`; returns the new count.
/// Stable within each family. Pure, so every policy is testable without a
/// resolver that returns both families.
fn selectAddresses(addrs: *[PosixConnector.max_addresses]netaddr.Ip, n: usize, proto: IpProtocol) usize {
    // `.any` keeps the resolver's order (RFC 6724 destination selection
    // already happened there); only the other policies regroup by family.
    if (proto == .any) return n;
    const keep_v4 = proto != .ip6;
    const keep_v6 = proto != .ip4;
    const v6_first = proto == .prefer_ip6;
    var tmp: [PosixConnector.max_addresses]netaddr.Ip = undefined;
    var m: usize = 0;
    // Two passes over the same list: the preferred family, then the other.
    for ([2]bool{ v6_first, !v6_first }) |want_v6| {
        if (want_v6 and !keep_v6) continue;
        if (!want_v6 and !keep_v4) continue;
        for (addrs[0..n]) |ip| {
            if ((ip == .v6) == want_v6) {
                tmp[m] = ip;
                m += 1;
            }
        }
    }
    @memcpy(addrs[0..m], tmp[0..m]);
    return m;
}

/// The recommended live connector: a **real** per-attempt connect timeout.
///
/// Prefer this over `LiveConnector` on Linux. `LiveConnector` goes through
/// `std.Io.net`, whose `std.Io.Threaded` backend panics if a connect timeout
/// is passed ("TODO implement netConnectIpPosix with timeout"), so it cannot
/// abort a connect early: against a black-holed target one attempt blocks for
/// the OS default. Measured here, on a listener whose accept queue is full:
/// `std.Io.net` returned `error.Timeout` after **134 367 ms** for a 200 ms
/// budget; this connector returns in ~200 ms.
///
/// That is not an upstream block, and it never was: `std.Io.net` is an *API*
/// and `std.Io.Threaded` is one *implementation* behind it. `probe` owns the
/// `Connector` seam, so nothing forces the attempt through that layer.
///
/// ## How the budget is enforced
///
/// Non-blocking socket → `connect()` → `poll(POLLOUT)` bounded by the
/// caller's remaining budget → `getsockopt(SO_ERROR)` for the verdict.
///
///  * **Immediate success.** `connect()` returning 0 (loopback often
///    completes synchronously) is `.up` without polling.
///  * **Immediate failure.** `connect()` returning `ECONNREFUSED` is
///    `.refused` at once — the fast definitive negative, never `.timeout`.
///  * **`EINPROGRESS`** hands over to the poll loop. `EINTR` from `connect()`
///    does the same: POSIX says the handshake continues asynchronously and
///    the caller must poll, not re-`connect`.
///  * **`SO_ERROR` is authoritative.** A writable socket is *not* a
///    successful connect. Measured on this kernel, a refusal arrives as
///    `revents = 0x1c` (`POLLOUT|POLLERR|POLLHUP`) with `SO_ERROR = 111`;
///    a real success is `revents = 0x4` with `SO_ERROR = 0`. Reading
///    `POLLOUT` alone would call every refusal `.up`.
///  * **`POLLERR`/`POLLHUP` are distinct from `POLLOUT`.** `SO_ERROR` decides
///    first; if it is clear but `POLLOUT` is absent, the handshake did not
///    complete and the result is `.error`, not `.up`. `POLLNVAL` is
///    `.error` (unreachable — this code owns the descriptor).
///  * **`EINTR` and short polls recompute the REMAINING budget** from the
///    monotonic clock on every iteration. Restarting the full timeout after
///    each interruption would multiply the budget by the signal rate on a
///    signal-heavy host — the exact "1 s timeout that waits 10 s" this
///    connector exists to remove.
///  * **IPv4 and IPv6** both work (`Target.parse` accepts `[v6]:port`); the
///    socket family follows the address. IPv6 scope/zone ids are not carried
///    (`sin6_scope_id = 0`), so a link-local literal needing a zone is out of
///    scope.
///  * **Source binding.** `source` binds the socket to that local address
///    (port 0) before `connect()`; `device` sets `SO_BINDTODEVICE`. Both are
///    per-attempt and per-address: a `source` whose family differs from the
///    address being tried makes THAT address an `.error` (no errno: nothing
///    reached the kernel) and the next address is tried, so a v4 `source`
///    with `ip_protocol = .any` still probes a name's v4 address. A kernel
///    refusal (`EADDRNOTAVAIL` from `bind`, `EPERM`/`ENODEV` from the device
///    option) is `.error` carrying that errno, never a panic. An invalid
///    device name (empty, over 15 bytes, containing NUL or `/`) is `.error`
///    without a syscall.
///  * **The descriptor is closed on every path** — success, refusal,
///    timeout, socket error, resolver failure — by a single `defer` placed
///    immediately after the successful `socket()`.
///
/// ## DNS — what the budget does NOT cover
///
/// `poll` bounds the connect. It does nothing for name resolution, which is
/// the *other* place a `host:port` attempt can block.
///
/// What the current path does: `std.Io.Threaded`'s resolver on Linux is
/// pure-Zig (it deliberately bypasses libc's `getaddrinfo`). It short-circuits
/// IP literals, then `/etc/hosts`, then RFC 6761 `localhost`, and only then
/// sends DNS queries — bounded by its own deadline, `options timeout:` from
/// `/etc/resolv.conf`, **default 5 s** (`attempts` divides that span into
/// retries; it does not multiply it). So the resolver is bounded, but by a
/// budget that has nothing to do with `timeout_ns`: a 1 s probe of a name
/// whose nameserver is dark blocks ~5 s.
///
/// This connector therefore states the boundary rather than hiding it:
///
///  * `.literal_only` (bounded): no resolver call ever happens, so the wall
///    clock is `timeout_ns`. An IP literal takes this path in **either**
///    mode — `netaddr.parseIp` runs first, so a literal never reaches the
///    resolver even under `.system`.
///  * `.system` (not bounded): resolution time is **charged against the
///    budget** — it is measured, subtracted, and the connect gets only what
///    is left; a lookup that alone exceeds the budget returns `.timeout`
///    without connecting. That makes the *classification* honest. It does not
///    make the wall clock honest, and no amount of `poll` can: the wall clock
///    of a `.system` attempt is `timeout_ns` **plus** up to the resolver's own
///    timeout.
///
/// `rtt_ns` of an `.up` is the winning address's own connect time: the name
/// resolution and the other addresses' attempts are charged against the
/// budget but are not in it (fping/nmap time the connect alone; until
/// earlier it was the whole attempt, so a cold resolver skewed min/avg/max).
/// `LiveConnector` cannot split them: its `rtt_ns` stays the whole attempt.
/// A `.timeout`'s `rtt_ns` is the whole attempt.
///
/// Several addresses (a `.system` name) race, RFC 8305 style: see
/// `connectRace`. At most `max_addresses` of them are tried.
///
/// ## Platform
///
/// Linux. Zig 0.16 removed the socket wrappers from `std.posix` (they moved
/// behind `std.Io.net`), so a libc-free build reaches `socket`/`connect`/
/// `poll`/`getsockopt` only through `std.os.linux` — the same raw-syscall
/// pattern the sibling `netaddr`, `icmp` and `rawsock` modules use. The
/// technique is plain POSIX; only the syscall bindings are Linux-specific.
pub const PosixConnector = struct {
    /// Required only when `resolve == .system`; ignored otherwise.
    io: ?std.Io = null,
    /// Name-resolution policy. `.system` matches `LiveConnector`'s behaviour;
    /// `.literal_only` is the fully bounded one.
    resolve: Resolve = .system,
    /// Address-family restriction / preference; see `IpProtocol`. Applies to
    /// IP literals too: a literal of an excluded family is `.error` (no usable
    /// address), the same outcome as a name that resolves to nothing.
    ip_protocol: IpProtocol = .any,
    /// Local address to bind before connecting (blackbox_exporter's
    /// `source_ip_address`): probe from a chosen uplink on a multi-homed host.
    source: ?netaddr.Ip = null,
    /// Interface to pin the socket to (`SO_BINDTODEVICE`), name at most 15
    /// bytes. The slice must outlive any probe using this connector. On kernels
    /// before 5.7 setting it needs `CAP_NET_RAW`; without it the attempt is an
    /// `.error` with `errno = EPERM`.
    device: ?[]const u8 = null,

    pub fn connector(self: *PosixConnector) Connector {
        return .{ .ctx = self, .connectFn = connectImpl };
    }

    fn connectImpl(ctx: *anyopaque, target: Target, timeout_ns: u64) ConnectOutcome {
        const self: *PosixConnector = @ptrCast(@alignCast(ctx));
        var resolve_ns: ?u64 = null;
        var out = self.lookupAndRace(target, timeout_ns, &resolve_ns);
        out.resolve_ns = resolve_ns;
        return out;
    }

    /// One attempt; `resolve_ns` receives the lookup time when one ran.
    fn lookupAndRace(self: *PosixConnector, target: Target, timeout_ns: u64, resolve_ns: *?u64) ConnectOutcome {
        const start = monoNs();

        // An IP literal never reaches a resolver, in either mode.
        var addrs: [max_addresses]netaddr.Ip = undefined;
        var n: usize = 1;
        if (netaddr.parseIp(target.host)) |literal| {
            addrs[0] = literal;
        } else switch (self.resolve) {
            .literal_only => return .{ .status = .@"error" },
            .system => {
                const io = self.io orelse return .{ .status = .@"error" };
                n = resolveAll(io, target.host, target.port, &addrs) catch
                    return .{ .status = .canceled };
                resolve_ns.* = monoNs() -| start;
                if (n == 0) return .{ .status = .@"error" };
            },
        }

        // The family policy applies to literals and resolved names alike; an
        // empty result is the same "no usable address" `.error` as a lookup
        // that returned nothing.
        n = selectAddresses(&addrs, n, self.ip_protocol);
        if (n == 0) return .{ .status = .@"error" };

        // Resolution is charged against the budget: the race gets what is
        // left, and nothing is attempted once it is gone.
        const spent = monoNs() -| start;
        const remaining: u64 = if (timeout_ns == 0)
            0 // 0 == "no budget", same convention as `overBudget`
        else if (spent >= timeout_ns)
            return .{ .status = .timeout, .rtt_ns = spent }
        else
            timeout_ns - spent;

        const race = connectRace(addrs[0..n], target.port, remaining, self.source, self.device);
        const v = race.verdict;
        const total = monoNs() -| start;
        return switch (v.status) {
            // The budget still guards the success path: a connect that
            // completed after a slow resolution is a budget miss, not an
            // OS-level error -- no errno to carry either way. The RTT is the
            // winning attempt's own connect, not resolution or the losers.
            .up => if (timeout_ns != 0 and total > timeout_ns)
                .{ .status = .timeout, .rtt_ns = total }
            else
                .{ .status = .up, .rtt_ns = race.connect_ns, .addr = race.addr },
            .timeout => .{ .status = .timeout, .rtt_ns = total, .errno = v.errno },
            .refused => .{ .status = .refused, .errno = v.errno, .addr = race.addr },
            .@"error" => .{ .status = .@"error", .errno = v.errno },
            // No attempt reports it: the race is plain `std.os.linux`
            // syscalls, outside `std.Io`'s cancellation registry. (A canceled
            // `.system` lookup returned above, before the race.)
            .canceled => unreachable,
        };
    }

    /// One attempt's verdict: the classified `Status` plus the raw errno
    /// it was classified FROM, when one is known. `null` on `.up` (nothing
    /// failed) and on the handful of exits with no specific errno to name
    /// (`POLLNVAL`, "writable check came back clear but not writable").
    const Verdict = struct { status: Status, errno: ?i32 = null };

    /// How `connectImpl` turns the per-address verdicts of one attempt into
    /// its answer -- the loop's decision logic on its own, a pure value, so
    /// every sequence of outcomes can be tested without a resolver that
    /// returns several addresses (the only way the loop sees more than one).
    /// Extracted with the verdict for every sequence unchanged:
    ///
    ///  * an `.up` decides at once (`add` returns true: try no further address);
    ///  * `.refused` outranks every later non-`.up` verdict -- it is the
    ///    definitive negative the caller is promised;
    ///  * a per-address `.timeout`, or the budget running out before the next
    ///    address (`budgetGone`), makes a non-`.refused` answer `.timeout`.
    const VerdictFold = struct {
        best: Verdict = .{ .status = .@"error" },
        ran_out: bool = false,

        /// Feed one address's verdict. True when the attempt is decided.
        fn add(f: *VerdictFold, attempt: Verdict) bool {
            if (attempt.status == .up) {
                f.best = attempt;
                return true;
            }
            if (attempt.status == .timeout) f.ran_out = true;
            if (f.best.status != .refused) f.best = attempt;
            return false;
        }

        /// The budget was gone before the next address could be tried.
        fn budgetGone(f: *VerdictFold) void {
            f.ran_out = true;
        }

        fn result(f: VerdictFold) Verdict {
            if (f.best.status != .up and f.ran_out and f.best.status != .refused)
                return .{ .status = .timeout, .errno = f.best.errno };
            return f.best;
        }
    };

    /// RFC 8305's "Connection Attempt Delay", at its recommended value: how
    /// long a still-pending attempt runs alone before the next address starts
    /// beside it.
    pub const attempt_delay_ns: u64 = 250 * std.time.ns_per_ms;

    const Started = union(enum) { done: Verdict, pending: i32 };

    /// Open a non-blocking socket to `ip:port` and start the handshake. A
    /// verdict when it is decided at once (a synchronous connect, a refusal,
    /// a setup failure: the descriptor is closed), else the pending fd, which
    /// the caller owns.
    fn startAttempt(ip: netaddr.Ip, port: u16, source: ?netaddr.Ip, device: ?[]const u8) Started {
        if (comptime builtin.os.tag != .linux)
            @compileError("probe.PosixConnector is Linux-only (raw socket syscalls, no libc)");
        const linux = std.os.linux;

        // Checked before any descriptor exists: nothing to close, no syscall.
        if (source) |src| {
            if ((src == .v6) != (ip == .v6)) return .{ .done = .{ .status = .@"error" } };
        }
        if (device) |d| {
            if (!validDeviceName(d)) return .{ .done = .{ .status = .@"error" } };
        }

        const family: u32 = switch (ip) {
            .v4 => linux.AF.INET,
            .v6 => linux.AF.INET6,
        };
        const sock_rc = linux.socket(
            family,
            linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
            0,
        );
        // The errno says WHY (EMFILE under fd exhaustion is a local limit,
        // not a dead host); earlier it was dropped here.
        if (linux.errno(sock_rc) != .SUCCESS)
            return .{ .done = .{ .status = .@"error", .errno = @backingInt(linux.errno(sock_rc)) } };
        const fd: i32 = @intCast(sock_rc);
        var keep = false;
        defer if (!keep) {
            _ = linux.close(fd);
        };

        if (device) |d| {
            // NUL-terminated copy: the kernel reads `optlen` bytes into its own
            // IFNAMSIZ buffer, and the length we pass includes the terminator.
            var name: [ifname_max + 1]u8 = @as([ifname_max + 1]u8, @splat(0));
            @memcpy(name[0..d.len], d);
            const rc = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.BINDTODEVICE, &name, @intCast(d.len + 1));
            if (linux.errno(rc) != .SUCCESS)
                return .{ .done = .{ .status = .@"error", .errno = @backingInt(linux.errno(rc)) } };
        }
        if (source) |src| {
            const bind_rc = switch (src) {
                .v4 => |q| blk: {
                    const sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &q) };
                    break :blk linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
                },
                .v6 => |b| blk: {
                    const sa: linux.sockaddr.in6 = .{ .port = 0, .flowinfo = 0, .addr = b, .scope_id = 0 };
                    break :blk linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in6));
                },
            };
            if (linux.errno(bind_rc) != .SUCCESS)
                return .{ .done = .{ .status = .@"error", .errno = @backingInt(linux.errno(bind_rc)) } };
        }

        const be_port = std.mem.nativeToBig(u16, port);
        var sa4: linux.sockaddr.in = undefined;
        var sa6: linux.sockaddr.in6 = undefined;
        const conn_rc = switch (ip) {
            .v4 => |q| blk: {
                sa4 = .{ .port = be_port, .addr = std.mem.bytesToValue(u32, &q) };
                break :blk linux.connect(fd, @ptrCast(&sa4), @sizeOf(linux.sockaddr.in));
            },
            .v6 => |b| blk: {
                // No zone/scope support: a link-local literal needing one is
                // outside this module's `Target` grammar anyway.
                sa6 = .{ .port = be_port, .flowinfo = 0, .addr = b, .scope_id = 0 };
                break :blk linux.connect(fd, @ptrCast(&sa6), @sizeOf(linux.sockaddr.in6));
            },
        };
        switch (linux.errno(conn_rc)) {
            // Loopback and same-host connects frequently complete right here.
            .SUCCESS => return .{ .done = if (selfConnected(fd)) self_connect_verdict else .{ .status = .up } },
            // The handshake is under way; EINTR means the same thing — POSIX
            // requires polling for completion, NOT a second connect().
            .INPROGRESS, .INTR => {
                keep = true;
                return .{ .pending = fd };
            },
            // Everything definitive arrives synchronously, ECONNREFUSED included.
            else => |e| return .{ .done = .{ .status = classifyErrno(@backingInt(e)), .errno = @backingInt(e) } },
        }
    }

    /// The verdict of a pending attempt `poll` reported on. Does not close.
    fn finishAttempt(fd: i32, revents: i16) Verdict {
        const linux = std.os.linux;
        if (revents & linux.POLL.NVAL != 0) return .{ .status = .@"error" };

        // SO_ERROR decides, not POLLOUT: a refusal is POLLOUT|POLLERR|POLLHUP
        // with SO_ERROR = ECONNREFUSED (measured: revents 0x1c, SO_ERROR 111).
        var so_error: i32 = 0;
        var so_len: linux.socklen_t = @sizeOf(i32);
        const opt_rc = linux.getsockopt(
            fd,
            linux.SOL.SOCKET,
            linux.SO.ERROR,
            @ptrCast(&so_error),
            &so_len,
        );
        if (linux.errno(opt_rc) != .SUCCESS)
            return .{ .status = .@"error", .errno = @backingInt(linux.errno(opt_rc)) };
        // No pending error and not writable: POLLERR/POLLHUP on their own do
        // not mean a completed handshake.
        if (so_error == 0 and revents & linux.POLL.OUT == 0) return .{ .status = .@"error" };
        if (so_error == 0 and selfConnected(fd)) return self_connect_verdict;
        return .{ .status = classifyErrno(so_error), .errno = so_error };
    }

    /// Nothing listens: the connect met itself (see `selfConnected`).
    const self_connect_verdict: Verdict = .{
        .status = .refused,
        .errno = @backingInt(std.os.linux.E.CONNREFUSED),
    };

    /// TCP simultaneous open: a connect to a local port in the ephemeral range
    /// can draw that very port as its source and succeed against itself. Both
    /// ends then have the same address and port.
    fn selfConnected(fd: i32) bool {
        const linux = std.os.linux;
        var local: linux.sockaddr.storage = undefined;
        var peer: linux.sockaddr.storage = undefined;
        var local_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        var peer_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&local), &local_len)) != .SUCCESS) return false;
        if (linux.errno(linux.getpeername(fd, @ptrCast(&peer), &peer_len)) != .SUCCESS) return false;
        if (local.family != peer.family) return false;
        if (local.family == linux.AF.INET) {
            const a: *const linux.sockaddr.in = @ptrCast(&local);
            const b: *const linux.sockaddr.in = @ptrCast(&peer);
            return a.port == b.port and a.addr == b.addr;
        }
        const a: *const linux.sockaddr.in6 = @ptrCast(&local);
        const b: *const linux.sockaddr.in6 = @ptrCast(&peer);
        return a.port == b.port and std.mem.eql(u8, &a.addr, &b.addr);
    }

    const RaceResult = struct {
        verdict: Verdict,
        /// The winning attempt's own connect time, for an `.up`.
        connect_ns: ?u64 = null,
        /// The winner's address for an `.up`; the first refusing address
        /// for a `.refused` (the fold keeps the first refusal).
        addr: ?netaddr.Ip = null,
    };

    /// Connect to the first of `addrs` that answers, within `budget_ns`
    /// (0 = unbounded): RFC 8305 Happy Eyeballs. The first address starts at
    /// once; each next one starts `attempt_delay_ns` after the previous, or
    /// at once when every started attempt has failed, while the earlier ones
    /// keep running; one `poll` waits on all of them and the first completed
    /// handshake wins. The verdicts fold as `VerdictFold` describes.
    ///
    /// `LiveConnector` (std's `HostName.connect`) races the addresses too.
    ///
    /// Never allocates; every descriptor it opened is closed on return.
    fn connectRace(addrs: []const netaddr.Ip, port: u16, budget_ns: u64, source: ?netaddr.Ip, device: ?[]const u8) RaceResult {
        var sys: RealSys = .{ .source = source, .device = device };
        return connectRaceWith(RealSys, &sys, addrs, port, budget_ns);
    }

    /// The system calls `connectRaceWith` makes, as a value: the real ones
    /// here, a scripted one with a virtual clock in the tests -- the race's
    /// timing and bookkeeping are only reachable that way (on loopback a
    /// refusal and a success both complete inside `connect`, and an
    /// asynchronous failure arrives with the first SYN retransmit, >= 1 s).
    const RealSys = struct {
        source: ?netaddr.Ip,
        device: ?[]const u8,

        fn now(_: *RealSys) u64 {
            return monoNs();
        }
        fn start(self: *RealSys, ip: netaddr.Ip, port: u16) Started {
            return startAttempt(ip, port, self.source, self.device);
        }
        fn finish(_: *RealSys, fd: i32, revents: i16) Verdict {
            return finishAttempt(fd, revents);
        }
        fn close(_: *RealSys, fd: i32) void {
            _ = std.os.linux.close(fd);
        }
        /// `poll(2)`: the ready count, or the errno.
        fn poll(_: *RealSys, pfds: []std.os.linux.pollfd, wait_ms: i32) union(enum) { ready: usize, err: std.os.linux.E } {
            const linux = std.os.linux;
            const rc = linux.poll(pfds.ptr, @intCast(pfds.len), wait_ms);
            return switch (linux.errno(rc)) {
                .SUCCESS => .{ .ready = rc },
                else => |e| .{ .err = e },
            };
        }
    };

    fn connectRaceWith(comptime Sys: type, sys: *Sys, addrs: []const netaddr.Ip, port: u16, budget_ns: u64) RaceResult {
        const linux = std.os.linux;
        var fold: VerdictFold = .{};
        var pfds: [max_addresses]linux.pollfd = undefined;
        var began: [max_addresses]u64 = undefined;
        var ips: [max_addresses]netaddr.Ip = undefined;
        var refused_at: ?netaddr.Ip = null;
        var open: usize = 0;
        defer for (pfds[0..open]) |pf| sys.close(pf.fd);
        var next: usize = 0;
        const t0 = sys.now();
        // Saturating: `Connector.connect` takes an arbitrary u64 from the
        // caller, and a plain `+` on a maxInt budget would trap in Debug.
        const deadline: ?u64 = if (budget_ns == 0) null else t0 +| budget_ns;
        var next_start = t0;

        while (true) {
            const now = sys.now();
            if (deadline) |d| if (now >= d) {
                fold.budgetGone();
                break;
            };
            if (next < addrs.len and (open == 0 or now >= next_start)) {
                const ip = addrs[next];
                next += 1;
                next_start = now +| attempt_delay_ns;
                switch (sys.start(ip, port)) {
                    .done => |v| {
                        if (fold.add(v)) return .{ .verdict = v, .connect_ns = sys.now() -| now, .addr = ip };
                        if (v.status == .refused and refused_at == null) refused_at = ip;
                    },
                    .pending => |fd| {
                        pfds[open] = .{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 };
                        began[open] = now;
                        ips[open] = ip;
                        open += 1;
                    },
                }
                continue;
            }
            if (open == 0) break; // every address tried and decided

            // Recomputed from the clock every iteration: a signal storm must
            // not extend the budget, and a short poll must not shorten it.
            var wait_ns: ?u64 = if (deadline) |d| d - now else null;
            if (next < addrs.len) {
                const until_next = next_start -| now;
                wait_ns = if (wait_ns) |w| @min(w, until_next) else until_next;
            }
            // Saturating round-up: with a maxInt budget `w` is within a
            // millisecond of maxInt(u64) whenever the clock reads under 1 ms
            // (a virtual clock, a time namespace), and a plain `+` overflows.
            const wait_ms: i32 = if (wait_ns) |w|
                @intCast(@min((w +| (std.time.ns_per_ms - 1)) / std.time.ns_per_ms, @as(u64, std.math.maxInt(i32))))
            else
                -1;
            for (pfds[0..open]) |*pf| pf.revents = 0;
            switch (sys.poll(pfds[0..open], wait_ms)) {
                .ready => |ready| if (ready == 0) continue, // timed out (or short) — the top decides
                .err => |e| switch (e) {
                    .INTR => continue, // budget recomputed at the top of the loop
                    else => {
                        _ = fold.add(.{ .status = .@"error", .errno = @backingInt(e) });
                        break;
                    },
                },
            }
            var i: usize = 0;
            while (i < open) {
                if (pfds[i].revents == 0) {
                    i += 1;
                    continue;
                }
                const v = sys.finish(pfds[i].fd, pfds[i].revents);
                const took = sys.now() -| began[i];
                const ip = ips[i];
                sys.close(pfds[i].fd);
                open -= 1;
                pfds[i] = pfds[open];
                began[i] = began[open];
                ips[i] = ips[open];
                if (fold.add(v)) return .{ .verdict = v, .connect_ns = took, .addr = ip };
                if (v.status == .refused and refused_at == null) refused_at = ip;
                // A failed attempt lets the next address start at once (RFC 8305 §5).
                next_start = sys.now();
            }
        }
        const verdict = fold.result();
        return .{ .verdict = verdict, .addr = if (verdict.status == .refused) refused_at else null };
    }

    /// How many resolved addresses one `.system` probe will try. std's
    /// resolver has already ordered them; this bounds the work, not the
    /// choice.
    pub const max_addresses = 8;

    /// Every address `std.Io.net`'s resolver returns for `host`, in std's own
    /// order, up to `max_addresses`. Returns how many were written.
    ///
    /// This used to be `resolveFirst`, taking the head of the list and
    /// stopping — while `LiveConnector` (via `net.HostName.connect`) races
    /// *every* resolved address. Same target, opposite verdicts: on a
    /// dual-stack host whose service listens only on the second address,
    /// `PosixConnector` reported `.refused` — documented as "a definitive,
    /// fast negative" — where `LiveConnector` reported `.up`. Worse, with the
    /// first address black-holed it burned the whole budget and reported
    /// `.timeout`. `.system` is the default and `PosixConnector` is the
    /// recommended connector, so that is a false "service down" on the health
    /// checker this module exists for(`probe` F1).
    ///
    /// `error.Canceled` when the caller's task was canceled during the lookup
    /// (re-armed with `io.recancel()` for the caller's next cancelation
    /// point): earlier it was swallowed into "0 addresses", and a
    /// canceled probe reported `.error` -- the live-target-reported-dead
    /// shape `.canceled` exists to prevent.
    fn resolveAll(io: std.Io, host: []const u8, port: u16, out: *[max_addresses]netaddr.Ip) error{Canceled}!usize {
        const host_name = net.HostName.init(host) catch return 0;
        // `lookup` is documented not to block with capacity >= 16.
        var buf: [32]net.HostName.LookupResult = undefined;
        var queue: std.Io.Queue(net.HostName.LookupResult) = .init(&buf);
        host_name.lookup(io, &queue, .{ .port = port }) catch |err| switch (err) {
            error.Canceled => {
                io.recancel();
                return error.Canceled;
            },
            else => return 0,
        };
        var n: usize = 0;
        while (queue.getOne(io)) |res| switch (res) {
            .address => |addr| {
                out[n] = netaddr.Ip.fromStd(addr);
                n += 1;
                if (n == max_addresses) return n;
            },
            .canonical_name => continue,
        } else |err| switch (err) {
            error.Canceled => {
                io.recancel();
                return error.Canceled;
            },
            else => return n,
        }
        return n;
    }
};

/// Map a raw `errno` value — including 0, the success case — to a `Status`.
///
/// Taken as an integer rather than a `linux.E` on purpose: `SO_ERROR` yields
/// whatever the kernel put there, and `@enumFromInt` on a value outside the
/// enum is illegal behaviour. `refused` must never collapse into `timeout` —
/// it is the fast definitive negative a prober most wants to distinguish.
fn classifyErrno(code: i32) Status {
    const E = std.os.linux.E;
    if (code == 0) return .up;
    if (code == @backingInt(E.CONNREFUSED)) return .refused;
    if (code == @backingInt(E.TIMEDOUT)) return .timeout;
    // EHOSTUNREACH / ENETUNREACH / ENETDOWN / EACCES and the rest are neither
    // "the port is closed" nor "no answer in time".
    return .@"error";
}

// ── tests: scripted fake connector (fully offline) ──────────────────────────

const testing = std.testing;
const testkit = @import("testkit");

/// A deterministic connector for tests. Each host maps to a cyclic script of
/// outcomes (RTTs come straight from the script — a virtual clock). It also
/// tracks the concurrent in-flight count so tests can assert the fan-out never
/// exceeds `max_concurrent`.
const FakeConnector = struct {
    const Script = struct {
        host: []const u8,
        outcomes: []const ConnectOutcome,
        idx: usize = 0,
    };

    scripts: []Script,
    in_flight: std.atomic.Value(u32) = .init(0),
    max_in_flight: std.atomic.Value(u32) = .init(0),
    total_calls: std.atomic.Value(u32) = .init(0),
    /// Busy-spin count inside connect to widen the overlap window so the
    /// concurrency assertion is meaningful with real threads.
    spins: usize = 20_000,
    /// When non-zero, hold inside `connect` until this many calls are in
    /// flight at once (or the budget below runs out). Turns "the threads
    /// happened to overlap" into "every worker that exists is inside connect
    /// together", which is what makes an upper-bound assertion on
    /// `max_in_flight` able to FAIL when the bound is not enforced. Without
    /// it, spawn latency (~10 us/thread) outruns a fixed spin and the early
    /// workers finish before the late ones start — verified: a fault-injected
    /// `runFanout` that ignored the ceiling still passed.
    hold_until_in_flight: u32 = 0,
    /// Spin budget for the hold above, so a bound that IS enforced (and can
    /// therefore never reach the target) still terminates.
    hold_budget: usize = 50_000,

    fn connector(self: *FakeConnector) Connector {
        return .{ .ctx = self, .connectFn = connectImpl };
    }

    fn connectImpl(ctx: *anyopaque, target: Target, timeout_ns: u64) ConnectOutcome {
        _ = timeout_ns;
        const self: *FakeConnector = @ptrCast(@alignCast(ctx));

        const cur = self.in_flight.fetchAdd(1, .acq_rel) + 1;
        _ = self.max_in_flight.fetchMax(cur, .acq_rel);
        _ = self.total_calls.fetchAdd(1, .monotonic);

        if (self.hold_until_in_flight != 0) {
            // YIELD, do not spin: the workers are spawned one at a time by a
            // thread that needs CPU to finish the loop, and a few hundred
            // busy-spinning holders starve it — measured, the peak stalled at
            // 119 of 264 workers and the fault injection below passed.
            var waited: usize = 0;
            while (waited < self.hold_budget) : (waited += 1) {
                if (self.in_flight.load(.acquire) >= self.hold_until_in_flight) break;
                std.Thread.yield() catch std.atomic.spinLoopHint();
            }
            _ = self.max_in_flight.fetchMax(self.in_flight.load(.acquire), .acq_rel);
        }

        var i: usize = 0;
        while (i < self.spins) : (i += 1) std.atomic.spinLoopHint();

        const out: ConnectOutcome = for (self.scripts) |*s| {
            if (std.mem.eql(u8, s.host, target.host)) {
                const o = s.outcomes[s.idx % s.outcomes.len];
                s.idx += 1;
                break o;
            }
        } else .{ .status = .@"error" };

        _ = self.in_flight.fetchSub(1, .acq_rel);
        return out;
    }
};

test "LiveConnector.classifyErr: refused/timeout/canceled/other map to distinct Status" {
    // Only the `.up` path is reachable from the hermetic live test below (a
    // bound-but-not-accepting listener never actually refuses or times out),
    // so the connect-error classification is exercised directly here.
    try testing.expectEqual(Status.refused, LiveConnector.classifyErr(error.ConnectionRefused).status);
    try testing.expectEqual(Status.timeout, LiveConnector.classifyErr(error.Timeout).status);
    try testing.expectEqual(Status.@"error", LiveConnector.classifyErr(error.NameResolutionFailed).status);
    // `std.Io.net`'s `ConnectError` includes `Io.Cancelable` (`error.Canceled`)
    // — a caller-initiated cancelation, not a transport/DNS failure. Before
    // this it fell into the `else` arm above and was reported as `.@"error"`,
    // making a canceled probe indistinguishable from a dead host.
    try testing.expectEqual(Status.canceled, LiveConnector.classifyErr(error.Canceled).status);
    // None of the four collapse into each other.
    try testing.expect(LiveConnector.classifyErr(error.ConnectionRefused).status !=
        LiveConnector.classifyErr(error.Timeout).status);
    try testing.expect(LiveConnector.classifyErr(error.Canceled).status !=
        LiveConnector.classifyErr(error.NameResolutionFailed).status);
}

test "LiveConnector.classifyErr carries the Zig error name, not just the Status" {
    // The classification (asserted above) is unchanged; this pins that the
    // underlying error survives alongside it instead of being discarded.
    try testing.expectEqualStrings(
        "ConnectionRefused",
        LiveConnector.classifyErr(error.ConnectionRefused).err_name.?,
    );
    try testing.expectEqualStrings("Timeout", LiveConnector.classifyErr(error.Timeout).err_name.?);
    try testing.expectEqualStrings(
        "NameResolutionFailed",
        LiveConnector.classifyErr(error.NameResolutionFailed).err_name.?,
    );
    // `PosixConnector`'s side of the same contract, not `LiveConnector`'s:
    // this outcome never went through `classifyErr`, so `err_name` must stay
    // null even though `errno` is set.
    try testing.expectEqual(@as(?[]const u8, null), (ConnectOutcome{
        .status = .refused,
        .errno = 111,
    }).err_name);
}

test "probeTcp carries the lookup time into the Result, up, down and app-rejected" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "up", .outcomes = &.{.{ .status = .up, .rtt_ns = 1, .resolve_ns = 700 }} },
        .{ .host = "refused", .outcomes = &.{.{ .status = .refused, .resolve_ns = 800 }} },
        .{ .host = "literal", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    var opts: Options = .{ .connector = fake.connector() };
    try testing.expectEqual(@as(?u64, 700), probeTcp(.{ .host = "up", .port = 1 }, opts).resolve_ns);
    try testing.expectEqual(@as(?u64, 800), probeTcp(.{ .host = "refused", .port = 1 }, opts).resolve_ns);
    try testing.expectEqual(@as(?u64, null), probeTcp(.{ .host = "literal", .port = 1 }, opts).resolve_ns);
    const Reject = struct {
        fn check(_: *anyopaque, _: Target) bool {
            return false;
        }
    };
    var dummy: u8 = 0;
    opts.app_check = .{ .ctx = &dummy, .checkFn = Reject.check };
    scripts[0].idx = 0;
    const rejected = probeTcp(.{ .host = "up", .port = 1 }, opts);
    try testing.expectEqual(Status.@"error", rejected.kind);
    try testing.expectEqual(@as(?u64, 700), rejected.resolve_ns);
}

test "live: PosixConnector times the lookup of a name, and reports none for a literal" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const server = try listenLoopback(false, 8);
    defer _ = tl.close(server.fd);

    var pc: PosixConnector = .{ .io = threaded.io(), .ip_protocol = .ip4 };
    // `localhost` comes from /etc/hosts or RFC 6761: no resolver traffic.
    const named = pc.connector().connect(.{ .host = "localhost", .port = server.port }, 5 * std.time.ns_per_s);
    try testing.expectEqual(Status.up, named.status);
    // The lookup is not part of the connect time, and neither swallows the other.
    try testing.expect(named.resolve_ns.? > 0);
    try testing.expect(named.resolve_ns.? < 5 * std.time.ns_per_s);
    const literal = pc.connector().connect(.{ .host = "127.0.0.1", .port = server.port }, 5 * std.time.ns_per_s);
    try testing.expectEqual(Status.up, literal.status);
    try testing.expectEqual(@as(?u64, null), literal.resolve_ns);
}

test "Target.parse KATs" {
    {
        const t = try Target.parse("example.com:443");
        try testing.expectEqualStrings("example.com", t.host);
        try testing.expectEqual(@as(u16, 443), t.port);
    }
    {
        const t = try Target.parse("[::1]:443");
        try testing.expectEqualStrings("::1", t.host);
        try testing.expectEqual(@as(u16, 443), t.port);
    }
    {
        const t = try Target.parse("192.0.2.7:22");
        try testing.expectEqualStrings("192.0.2.7", t.host);
        try testing.expectEqual(@as(u16, 22), t.port);
    }
    // bad inputs → typed error, never a panic
    try testing.expectError(error.InvalidHostPort, Target.parse(""));
    try testing.expectError(error.InvalidHostPort, Target.parse("host-no-port"));
    try testing.expectError(error.InvalidHostPort, Target.parse("host:"));
    try testing.expectError(error.InvalidHostPort, Target.parse("host:99999")); // > u16
    try testing.expectError(error.InvalidHostPort, Target.parse("::1:443")); // ambiguous unbracketed v6
    try testing.expectError(error.InvalidHostPort, Target.parse("host:80:extra"));
}

test "probeTcp classifies each outcome" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "up", .outcomes = &.{.{ .status = .up, .rtt_ns = 1234 }} },
        .{ .host = "refused", .outcomes = &.{.{ .status = .refused }} },
        .{ .host = "timeout", .outcomes = &.{.{ .status = .timeout }} },
        .{ .host = "err", .outcomes = &.{.{ .status = .@"error" }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const opts: Options = .{ .connector = fake.connector() };

    const up = probeTcp(.{ .host = "up", .port = 80 }, opts);
    try testing.expectEqual(Status.up, up.kind);
    try testing.expectEqual(@as(?u64, 1234), up.rtt_ns);

    const ref = probeTcp(.{ .host = "refused", .port = 80 }, opts);
    try testing.expectEqual(Status.refused, ref.kind);
    try testing.expectEqual(@as(?u64, null), ref.rtt_ns);

    try testing.expectEqual(Status.timeout, probeTcp(.{ .host = "timeout", .port = 80 }, opts).kind);
    try testing.expectEqual(Status.@"error", probeTcp(.{ .host = "err", .port = 80 }, opts).kind);
    // unknown host → error (script fallthrough)
    try testing.expectEqual(Status.@"error", probeTcp(.{ .host = "nope", .port = 80 }, opts).kind);
}

test "probeTcp carries the connector's underlying error through to Result, unclassified" {
    // Before this, ConnectOutcome's errno/err_name never reached probeTcp's
    // Result at all — the classification into Status was right, but a caller
    // that wanted to know WHY (not just THAT) a connect was refused had
    // nothing to read. This pins that the value survives the copy, and that
    // it does so without changing which Status it carries.
    const E = std.os.linux.E;
    var scripts = [_]FakeConnector.Script{
        .{ .host = "refused", .outcomes = &.{.{ .status = .refused, .errno = @backingInt(E.CONNREFUSED) }} },
        .{ .host = "posix-timeout", .outcomes = &.{.{ .status = .timeout, .errno = @backingInt(E.TIMEDOUT) }} },
        .{ .host = "live-refused", .outcomes = &.{.{ .status = .refused, .err_name = "ConnectionRefused" }} },
        .{ .host = "up", .outcomes = &.{.{ .status = .up, .rtt_ns = 5 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const opts: Options = .{ .connector = fake.connector() };

    const ref = probeTcp(.{ .host = "refused", .port = 80 }, opts);
    try testing.expectEqual(Status.refused, ref.kind); // classification unchanged
    try testing.expectEqual(@as(?i32, @backingInt(E.CONNREFUSED)), ref.errno);
    try testing.expectEqual(@as(?[]const u8, null), ref.err_name);

    const to = probeTcp(.{ .host = "posix-timeout", .port = 80 }, opts);
    try testing.expectEqual(Status.timeout, to.kind);
    try testing.expectEqual(@as(?i32, @backingInt(E.TIMEDOUT)), to.errno);

    const live_ref = probeTcp(.{ .host = "live-refused", .port = 80 }, opts);
    try testing.expectEqual(Status.refused, live_ref.kind);
    try testing.expectEqual(@as(?i32, null), live_ref.errno);
    try testing.expectEqualStrings("ConnectionRefused", live_ref.err_name.?);

    // `.up` never carries either field, whatever the connector set — probeTcp
    // only reaches for rtt_ns on that path.
    const up = probeTcp(.{ .host = "up", .port = 80 }, opts);
    try testing.expectEqual(Status.up, up.kind);
    try testing.expectEqual(@as(?i32, null), up.errno);
    try testing.expectEqual(@as(?[]const u8, null), up.err_name);
}

test "N repetitions aggregate to min/avg/max and loss%" {
    // 4 reps: up(10ms), timeout, up(20ms), up(30ms) → 3 up, 1 loss = 25%
    const ms = std.time.ns_per_ms;
    var scripts = [_]FakeConnector.Script{
        .{ .host = "svc", .outcomes = &.{
            .{ .status = .up, .rtt_ns = 10 * ms },
            .{ .status = .timeout },
            .{ .status = .up, .rtt_ns = 20 * ms },
            .{ .status = .up, .rtt_ns = 30 * ms },
        } },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };

    const r = try probeTarget(testing.allocator, .{ .host = "svc", .port = 443 }, .{
        .connector = fake.connector(),
        .count = 4,
    });
    defer r.deinit(testing.allocator);

    try testing.expectEqual(@as(u64, 4), r.stats.sent);
    try testing.expectEqual(@as(u64, 3), r.stats.received);
    try testing.expectEqual(@as(u64, 10 * ms), r.stats.min_ns);
    try testing.expectEqual(@as(u64, 30 * ms), r.stats.max_ns);
    try testing.expectEqual(@as(f64, @floatFromInt(20 * ms)), r.stats.mean_ns);
    try testing.expectEqual(@as(f64, 25.0), r.lossPct());
    try testing.expect(r.reachable());
}

test "count is clamped to [1, max_repetitions]" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "svc", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };

    // count = 0 clamps up to 1, not 0 (which would allocate an empty, useless sample set).
    {
        const r = try probeTarget(testing.allocator, .{ .host = "svc", .port = 1 }, .{
            .connector = fake.connector(),
            .count = 0,
        });
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 1), r.samples.len);
    }
    // count above the hard cap clamps down to `max_repetitions`, not the caller's value.
    {
        const r = try probeTarget(testing.allocator, .{ .host = "svc", .port = 1 }, .{
            .connector = fake.connector(),
            .count = max_repetitions + 1000,
        });
        defer r.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, max_repetitions), r.samples.len);
    }
}

test "app_check downgrades an up connect to error" {
    const Checker = struct {
        fn reject(_: *anyopaque, _: Target) bool {
            return false;
        }
    };
    var reject_ctx: u8 = 0;
    var scripts = [_]FakeConnector.Script{
        .{ .host = "up", .outcomes = &.{.{ .status = .up, .rtt_ns = 5 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const opts: Options = .{
        .connector = fake.connector(),
        .app_check = .{ .ctx = &reject_ctx, .checkFn = Checker.reject },
    };
    try testing.expectEqual(Status.@"error", probeTcp(.{ .host = "up", .port = 80 }, opts).kind);
}

test "probeMany over many targets: all returned, order stable, concurrency bounded" {
    const ms = std.time.ns_per_ms;
    const n = 50;
    var targets: [n]Target = undefined;
    var scripts: [n]FakeConnector.Script = undefined;
    var host_bufs: [n][16]u8 = undefined;

    for (0..n) |i| {
        const host = std.mem.print(&host_bufs[i], "h{d}", .{i}) catch unreachable;
        // even → up with distinct rtt, odd → timeout
        const outcome: ConnectOutcome = if (i % 2 == 0)
            .{ .status = .up, .rtt_ns = @as(u64, i + 1) * ms }
        else
            .{ .status = .timeout };
        // store each host's single outcome in a stable static-ish slot
        scripts[i] = .{ .host = host, .outcomes = outcomes_slot(i, outcome) };
        targets[i] = .{ .host = host, .port = 80 };
    }

    var fake: FakeConnector = .{ .scripts = &scripts };
    const max_conc = 5;
    const results = try probeMany(testing.allocator, &targets, .{
        .connector = fake.connector(),
        .count = 1,
        .max_concurrent = max_conc,
    });
    defer freeResults(testing.allocator, results);

    try testing.expectEqual(@as(usize, n), results.len);
    // Order stable: results[i] corresponds to targets[i].
    for (0..n) |i| {
        try testing.expectEqualStrings(targets[i].host, results[i].target.host);
        if (i % 2 == 0) {
            try testing.expectEqual(Status.up, results[i].samples[0].kind);
            try testing.expectEqual(@as(u64, @as(u64, i + 1) * ms), results[i].stats.min_ns);
        } else {
            try testing.expectEqual(Status.timeout, results[i].samples[0].kind);
            try testing.expect(!results[i].reachable());
        }
    }
    // Every target was probed exactly once.
    try testing.expectEqual(@as(u32, n), fake.total_calls.load(.acquire));
    // Concurrency bound respected.
    try testing.expect(fake.max_in_flight.load(.acquire) <= max_conc);
    try testing.expect(fake.max_in_flight.load(.acquire) >= 1);
}

// Backing storage for per-host single-outcome slices used by the fan-out test.
var outcome_store: [max_workers + 8]ConnectOutcome = undefined;
fn outcomes_slot(i: usize, o: ConnectOutcome) []const ConnectOutcome {
    outcome_store[i] = o;
    return outcome_store[i .. i + 1];
}

test "probeMany rejects an over-long target list" {
    var scripts = [_]FakeConnector.Script{};
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    var one = [_]Target{.{ .host = "x", .port = 1 }};
    try testing.expectError(error.TooManyTargets, probeMany(testing.allocator, &one, .{
        .connector = fake.connector(),
        .max_targets = 0,
    }));
}

test "probeMany rejects a batch whose targets x count exceeds max_attempts (sweep PR-2)" {
    var scripts = [_]FakeConnector.Script{};
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const four = [_]Target{
        .{ .host = "x", .port = 1 }, .{ .host = "y", .port = 1 },
        .{ .host = "z", .port = 1 }, .{ .host = "w", .port = 1 },
    };
    try testing.expectError(error.TooManyAttempts, probeMany(testing.allocator, &four, .{
        .connector = fake.connector(),
        .count = 3,
        .max_attempts = 11,
    }));
    try testing.expectEqual(@as(usize, 0), fake.total_calls.load(.monotonic));
    // Exactly at the cap runs: 4 x 3 = 12.
    const results = try probeMany(testing.allocator, &four, .{
        .connector = fake.connector(),
        .count = 3,
        .max_attempts = 12,
        .max_concurrent = 1,
    });
    freeResults(testing.allocator, results);
    try testing.expectEqual(@as(usize, 12), fake.total_calls.load(.monotonic));
    // The clamped count is what counts: 0 means 1 attempt per target.
    try testing.expectError(error.TooManyAttempts, probeMany(testing.allocator, &four, .{
        .connector = fake.connector(),
        .count = 0,
        .max_attempts = 3,
    }));
}

test "probeMany with a single target and no helpers runs inline" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "solo", .outcomes = &.{.{ .status = .up, .rtt_ns = 7 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const results = try probeMany(testing.allocator, &.{.{ .host = "solo", .port = 22 }}, .{
        .connector = fake.connector(),
        .max_concurrent = 1,
    });
    defer freeResults(testing.allocator, results);
    try testing.expectEqual(@as(usize, 1), results.len);
    try testing.expectEqual(Status.up, results[0].samples[0].kind);
    try testing.expectEqual(@as(u32, 1), fake.max_in_flight.load(.acquire));
}

// ── live test (hermetic, self-bound listener) — skipped on any error ────────

test "live: probe a self-bound TCP listener → up" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr = net.IpAddress.parse("127.0.0.1", 0) catch return error.SkipZigTest;
    var server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer server.socket.close(io);
    const bound = server.socket.address;
    const port = bound.ip4.port;

    var host_buf: [24]u8 = undefined;
    const spec = std.mem.print(&host_buf, "127.0.0.1:{d}", .{port}) catch
        return error.SkipZigTest;
    const target = Target.parse(spec) catch return error.SkipZigTest;

    var lc: LiveConnector = .{ .io = io };
    const r = probeTcp(target, .{ .connector = lc.connector(), .timeout_ms = 500 });
    // A bound-but-not-accepting listener still completes the handshake (backlog).
    try testing.expectEqual(Status.up, r.kind);
    try testing.expect(r.rtt_ns != null);
    try testing.expect(r.addr.?.eql(.{ .v4 = .{ 127, 0, 0, 1 } }));
}

test "mutation 2026-11-25: LiveConnector, bounded, passes no timeout for a zero budget; a host name std refuses is .error" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr = net.IpAddress.parse("127.0.0.1", 0) catch return error.SkipZigTest;
    var server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    defer server.socket.close(io);
    const port = server.socket.address.ip4.port;

    // `bounded` hands the budget to the connect, but a zero budget means "no
    // budget": no `ConnectOptions.timeout` at all. `std.Io.Threaded` panics on
    // any timeout (see `LiveConnector`), so a timeout set here would abort.
    var lc: LiveConnector = .{ .io = io, .bounded = true };
    const up = LiveConnector.connectImpl(&lc, .{ .host = "127.0.0.1", .port = port }, 0);
    try testing.expectEqual(Status.up, up.status);

    // A name `net.HostName.init` refuses (longer than a DNS name) is `.error`,
    // decided before any lookup or connect; `.refused` is the definitive
    // negative and must not be claimed for it.
    const long: [300]u8 = @splat('a');
    const bad = LiveConnector.connectImpl(&lc, .{ .host = &long, .port = port }, std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", bad.status);
}

test "overBudget: a slow success is a timeout, not an up" {
    // `LiveConnector` cannot abort the connect syscall, so the budget is
    // enforced on the outcome. Before this, `timeout_ns` was discarded and a
    // 30s connect under a 1s budget reported `.up`. `PosixConnector` shares
    // the rule for the case its `poll` cannot bound: a slow name resolution
    // followed by an instant connect.
    const ms = std.time.ns_per_ms;
    try testing.expectEqual(Status.up, overBudget(5 * ms, 100 * ms).status);
    try testing.expectEqual(Status.up, overBudget(100 * ms, 100 * ms).status); // exactly on budget
    try testing.expectEqual(Status.timeout, overBudget(101 * ms, 100 * ms).status);

    // The measured rtt survives on both outcomes — how long a budget miss took
    // is the useful part.
    try testing.expectEqual(@as(u64, 101 * ms), overBudget(101 * ms, 100 * ms).rtt_ns);

    // A zero budget means "no budget", not "everything times out".
    try testing.expectEqual(Status.up, overBudget(30 * std.time.ns_per_s, 0).status);
}

test "worker count is bounded by the module, not only by the caller's knob" {
    // Audit finding probe-F1: helper threads were sized straight from
    // `Options.max_concurrent`, so an aggressive config over a `max_targets`
    // list asked the OS for tens of thousands of spawns. It degraded
    // gracefully (spawn failure → run inline), but nothing stopped it asking.
    //
    // Three bounds compose here, and each is pinned separately because each
    // has its own failure mode: the caller's knob (too many workers), the
    // target count (idle workers), and this module's ceiling (the finding).

    // The caller's knob decides while it is below the ceiling…
    try testing.expectEqual(@as(usize, 1), workerCount(1, 1000));
    try testing.expectEqual(@as(usize, 16), workerCount(16, 1000)); // the default
    try testing.expectEqual(@as(usize, 255), workerCount(255, 1000));
    // …and stops deciding at it. Literal values on both sides of the boundary.
    try testing.expectEqual(@as(usize, 256), workerCount(256, 1000));
    try testing.expectEqual(@as(usize, 256), workerCount(257, 1000));
    try testing.expectEqual(@as(usize, 256), workerCount(65_536, 100_000));
    try testing.expectEqual(
        @as(usize, 256),
        workerCount(std.math.maxInt(u32), std.math.maxInt(usize)),
    );
    // Never more workers than there is work…
    try testing.expectEqual(@as(usize, 3), workerCount(1000, 3));
    try testing.expectEqual(@as(usize, 1), workerCount(1000, 1));
    // …and never fewer than the calling thread, even for a degenerate config.
    try testing.expectEqual(@as(usize, 1), workerCount(0, 10));
    try testing.expectEqual(@as(usize, 1), workerCount(0, 0));

    // The ceiling itself, pinned — every assertion above is written against
    // this value, so this is what stops it drifting.
    try testing.expectEqual(@as(u32, 256), max_workers);
    // It must sit under `max_targets`, or it would never bind on a real sweep.
    try testing.expect(@as(usize, max_workers) < (Options{ .connector = undefined }).max_targets);
}

test "probeMany honors the ceiling end to end, not just in the arithmetic" {
    // The same claim through the real fanout: a caller asking for far more
    // concurrency than the module allows gets the module's number, and every
    // target is still probed exactly once.
    //
    // The target count deliberately EXCEEDS `max_workers`. At n < max_workers
    // the "never more workers than targets" bound already caps the fanout, so
    // a `runFanout` that computed its own count and skipped the ceiling would
    // pass — that exact fault injection was run and did pass, which is why the
    // list is this long.
    const n = max_workers + 8;
    var targets: [n]Target = undefined;
    var scripts: [n]FakeConnector.Script = undefined;
    var host_bufs: [n][16]u8 = undefined;
    for (0..n) |i| {
        const host = std.mem.print(&host_bufs[i], "c{d}", .{i}) catch unreachable;
        scripts[i] = .{ .host = host, .outcomes = outcomes_slot(i, .{ .status = .up, .rtt_ns = 1 }) };
        targets[i] = .{ .host = host, .port = 80 };
    }

    // Hold every call inside `connect` until one MORE than the ceiling is in
    // flight. Correct code can never reach that (only `max_workers` workers
    // exist), so the hold falls through its budget; code that ignored the
    // ceiling has `n` workers, they all pile up, and `max_in_flight` blows
    // past the bound asserted below.
    var fake: FakeConnector = .{
        .scripts = &scripts,
        .spins = 0,
        .hold_until_in_flight = max_workers + 1,
    };
    const results = try probeMany(testing.allocator, &targets, .{
        .connector = fake.connector(),
        .count = 1,
        .max_concurrent = 100_000, // absurd on purpose
    });
    defer freeResults(testing.allocator, results);

    try testing.expectEqual(@as(usize, n), results.len);
    try testing.expectEqual(@as(u32, n), fake.total_calls.load(.acquire));
    // In flight never exceeded what the module permits, even though both the
    // caller's knob (100 000) and the target count are far above it.
    try testing.expect(fake.max_in_flight.load(.acquire) <= max_workers);
    try testing.expect(fake.max_in_flight.load(.acquire) >= 1);
}

// ── live tests for the bounded connector (hermetic: loopback only) ──────────
//
// These do open sockets, but never leave the host: every address is loopback,
// no name is ever sent to a resolver, and `probe` needs no network namespace
// (a fresh netns starts with `lo` down, which would turn all of this from pass
// into failure — the same reason `icmp` and `traceroute` are excluded from
// `NETNS_MODULES`).

const tl = std.os.linux;

fn sleepMs(ms: u64) void {
    var req: tl.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    var rem: tl.timespec = undefined;
    while (tl.errno(tl.nanosleep(&req, &rem)) == .INTR) req = rem;
}

const TestListener = struct { fd: i32, port: u16 };

/// Bind and listen on loopback, ephemeral port. Returns a typed error rather
/// than skipping: on Linux this cannot legitimately fail for IPv4, and the
/// one case that can (no IPv6 on the host) is skipped LOUDLY at its call site.
fn listenLoopback(v6: bool, backlog: u32) error{ListenSetup}!TestListener {
    const fd: i32 = blk: {
        const rc = tl.socket(
            if (v6) tl.AF.INET6 else tl.AF.INET,
            tl.SOCK.STREAM | tl.SOCK.CLOEXEC,
            0,
        );
        if (tl.errno(rc) != .SUCCESS) return error.ListenSetup;
        break :blk @intCast(rc);
    };
    errdefer _ = tl.close(fd);

    const port: u16 = if (v6) p: {
        var sa: tl.sockaddr.in6 = .{
            .port = 0,
            .flowinfo = 0,
            .addr = @as([15]u8, @splat(0)) ++ [_]u8{1}, // ::1
            .scope_id = 0,
        };
        if (tl.errno(tl.bind(fd, @ptrCast(&sa), @sizeOf(tl.sockaddr.in6))) != .SUCCESS)
            return error.ListenSetup;
        var alen: tl.socklen_t = @sizeOf(tl.sockaddr.in6);
        if (tl.errno(tl.getsockname(fd, @ptrCast(&sa), &alen)) != .SUCCESS)
            return error.ListenSetup;
        break :p std.mem.bigToNative(u16, sa.port);
    } else p: {
        var sa: tl.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, 1 }) };
        if (tl.errno(tl.bind(fd, @ptrCast(&sa), @sizeOf(tl.sockaddr.in))) != .SUCCESS)
            return error.ListenSetup;
        var alen: tl.socklen_t = @sizeOf(tl.sockaddr.in);
        if (tl.errno(tl.getsockname(fd, @ptrCast(&sa), &alen)) != .SUCCESS)
            return error.ListenSetup;
        break :p std.mem.bigToNative(u16, sa.port);
    };

    if (tl.errno(tl.listen(fd, backlog)) != .SUCCESS) return error.ListenSetup;
    return .{ .fd = fd, .port = port };
}

/// A loopback destination that neither completes a connection nor refuses one.
///
/// `listen(fd, 1)` gives a one-slot accept queue; connections that are never
/// `accept`ed fill it, after which Linux **drops the incoming SYN**
/// (`sk_acceptq_is_full`) rather than answering it. The client then retries
/// SYN with exponential backoff for `tcp_syn_retries` rounds — 6 by default,
/// so ~127 s — which is exactly the unbounded wait `PosixConnector` removes.
///
/// This was measured on this kernel before being relied on, not assumed: a
/// closed port answered in 0.1 ms with `revents = 0x1c` / `SO_ERROR = 111`, an
/// empty accept queue in 0.1 ms with `revents = 0x4`, and a full accept queue
/// hung through both a 200 ms and a 3 000 ms poll. The tests re-assert that
/// property every run: a full-second budget that still returns `.timeout` is
/// something neither a listening peer nor a closed port can produce on
/// loopback, so a black hole that silently stopped being one fails the test
/// instead of quietly weakening it.
const BlackHole = struct {
    listener: i32,
    fillers: [16]i32,
    port: u16,

    fn init() error{BlackHoleSetup}!BlackHole {
        const ln = listenLoopback(false, 1) catch return error.BlackHoleSetup;
        var bh: BlackHole = .{ .listener = ln.fd, .fillers = @splat(-1), .port = ln.port };
        for (&bh.fillers) |*f| {
            const rc = tl.socket(tl.AF.INET, tl.SOCK.STREAM | tl.SOCK.NONBLOCK | tl.SOCK.CLOEXEC, 0);
            if (tl.errno(rc) != .SUCCESS) {
                bh.deinit();
                return error.BlackHoleSetup;
            }
            f.* = @intCast(rc);
            var sa: tl.sockaddr.in = .{
                .port = std.mem.nativeToBig(u16, bh.port),
                .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, 1 }),
            };
            // Non-blocking and never awaited: whichever of these fit into the
            // one-slot accept queue is enough to close it.
            _ = tl.connect(f.*, @ptrCast(&sa), @sizeOf(tl.sockaddr.in));
        }
        sleepMs(250); // let the handshakes that DO fit settle into the queue
        return bh;
    }

    fn deinit(self: *BlackHole) void {
        for (self.fillers) |f| if (f >= 0) {
            _ = tl.close(f);
        };
        _ = tl.close(self.listener);
    }

    fn target(self: *const BlackHole, buf: []u8) !Target {
        return Target.parse(try std.mem.print(buf, "127.0.0.1:{d}", .{self.port}));
    }
};

/// `PosixConnector.connectRaceWith`'s system calls, scripted, on a virtual
/// clock: address `10.0.0.k` follows `plans[k]`. `poll` jumps the clock to
/// the earliest completion (or to its own timeout); a descriptor already
/// closed reports `POLLNVAL`, as a stale entry would.
const FakeSys = struct {
    const ms = std.time.ns_per_ms;
    const Plan = union(enum) {
        /// Decided inside `start` (a synchronous connect / refusal).
        done: PosixConnector.Verdict,
        /// Completes `after_ns` after its start; `never` for a black hole.
        pending: struct { after_ns: u64, verdict: PosixConnector.Verdict = .{ .status = .up } },
    };
    const never = std.math.maxInt(u64);

    plans: []const Plan,
    clock: u64 = 1000 * ms,
    began: [8]u64 = @splat(0),
    started: [8]?u64 = @splat(null),
    closed: [8]bool = @splat(false),
    closes: usize = 0,
    /// `poll` bookkeeping: how often it ran and the last timeout it was given
    /// (-1 = wait forever); a runaway loop of zero-wait polls panics instead of
    /// hanging the suite. `poll_err` makes every poll fail with that errno.
    polls: usize = 0,
    last_wait_ms: i32 = 0,
    poll_err: ?tl.E = null,

    fn index(fd: i32) usize {
        return @intCast(fd - 100);
    }
    fn now(self: *FakeSys) u64 {
        return self.clock;
    }
    fn start(self: *FakeSys, ip: netaddr.Ip, port: u16) PosixConnector.Started {
        _ = port;
        const k = ip.v4[3];
        self.started[k] = self.clock;
        return switch (self.plans[k]) {
            .done => |v| .{ .done = v },
            .pending => {
                self.began[k] = self.clock;
                return .{ .pending = 100 + @as(i32, k) };
            },
        };
    }
    fn finish(self: *FakeSys, fd: i32, revents: i16) PosixConnector.Verdict {
        if (revents & tl.POLL.NVAL != 0) return .{ .status = .@"error" };
        return self.plans[index(fd)].pending.verdict;
    }
    fn close(self: *FakeSys, fd: i32) void {
        self.closed[index(fd)] = true;
        self.closes += 1;
    }
    fn due(self: *const FakeSys, k: usize) u64 {
        const after = self.plans[k].pending.after_ns;
        return if (after == never) never else self.began[k] + after;
    }
    fn poll(self: *FakeSys, pfds: []tl.pollfd, wait_ms: i32) union(enum) { ready: usize, err: tl.E } {
        self.polls += 1;
        self.last_wait_ms = wait_ms;
        if (self.polls > 10_000) @panic("FakeSys: poll spun");
        if (self.poll_err) |e| return .{ .err = e };
        var ready: usize = 0;
        for (pfds) |*pf| if (self.closed[index(pf.fd)]) {
            pf.revents = tl.POLL.NVAL;
            ready += 1;
        };
        if (ready != 0) return .{ .ready = ready };
        var best: u64 = never;
        for (pfds) |pf| best = @min(best, self.due(index(pf.fd)));
        const limit: u64 = if (wait_ms < 0) never else self.clock + @as(u64, @intCast(wait_ms)) * ms;
        if (best == never and limit == never) @panic("FakeSys: poll would wait forever");
        if (best <= limit) {
            self.clock = best;
            for (pfds) |*pf| if (self.due(index(pf.fd)) == best) {
                pf.revents = tl.POLL.OUT;
                ready += 1;
            };
            return .{ .ready = ready };
        }
        self.clock = limit;
        return .{ .ready = 0 };
    }
};

fn fakeAddrs(comptime n: u8) [n]netaddr.Ip {
    var a: [n]netaddr.Ip = undefined;
    for (&a, 0..) |*x, k| x.* = .{ .v4 = .{ 10, 0, 0, @intCast(k) } };
    return a;
}

test "race (scripted): a failure while pending starts the next address at once, not after the delay" {
    const ms = FakeSys.ms;
    // 0: a black hole, still pending throughout; 1 starts at 250 ms and is
    // refused at 300; 2 must start then, not at 500 (250 after 1).
    var sys: FakeSys = .{ .plans = &.{
        .{ .pending = .{ .after_ns = FakeSys.never } },
        .{ .pending = .{ .after_ns = 50 * ms, .verdict = .{ .status = .refused, .errno = 111 } } },
        .{ .pending = .{ .after_ns = 10 * ms } },
    } };
    const addrs = fakeAddrs(3);
    const t0 = sys.clock;
    const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.time.ns_per_s);
    try testing.expectEqual(Status.up, r.verdict.status);
    try testing.expectEqual(@as(u64, 300 * ms), sys.started[2].? - t0); // at the failure, not at 500 ms
    try testing.expectEqual(@as(u64, 10 * ms), r.connect_ns.?);
    // The address is the winner's, not the first one tried nor the refuser.
    try testing.expect(r.addr.?.eql(addrs[2]));
    try testing.expectEqual(@as(usize, 3), sys.closes); // the black hole too, by the defer
}

test "race (scripted): a maxInt budget on a clock reading under 1 ms does not overflow the poll timeout (sweep PR-1)" {
    const ms = FakeSys.ms;
    // The saturated deadline is maxInt(u64), so the first wait is maxInt(u64) - 0
    // ns; rounding it up to whole milliseconds with a plain `+` overflowed.
    var sys: FakeSys = .{ .clock = 0, .plans = &.{
        .{ .pending = .{ .after_ns = 5 * ms } },
    } };
    const addrs = fakeAddrs(1);
    const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.math.maxInt(u64));
    try testing.expectEqual(Status.up, r.verdict.status);
    try testing.expectEqual(@as(u64, 5 * ms), r.connect_ns.?);
    try testing.expectEqual(@as(usize, 1), sys.closes);
}

test "race (scripted): a failure in the middle of the open set does not lose the attempts after it" {
    const ms = FakeSys.ms;
    var sys: FakeSys = .{
        .plans = &.{
            .{ .pending = .{ .after_ns = 400 * ms, .verdict = .{ .status = .refused, .errno = 111 } } },
            .{ .pending = .{ .after_ns = 350 * ms } }, // starts at 250, up at 600
        },
    };
    const addrs = fakeAddrs(2);
    const t0 = sys.clock;
    const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.time.ns_per_s);
    try testing.expectEqual(Status.up, r.verdict.status);
    try testing.expectEqual(@as(u64, 600 * ms), sys.clock - t0);
    try testing.expectEqual(@as(u64, 350 * ms), r.connect_ns.?);
    try testing.expectEqual(@as(usize, 2), sys.closes);
}

test "race (scripted): black holes start one delay apart, the budget ends them all, every descriptor closed" {
    const ms = FakeSys.ms;
    const hole: FakeSys.Plan = .{ .pending = .{ .after_ns = FakeSys.never } };
    var sys: FakeSys = .{ .plans = &.{ hole, hole, hole, hole, hole } };
    const addrs = fakeAddrs(5);
    const t0 = sys.clock;
    const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 600 * ms);
    try testing.expectEqual(Status.timeout, r.verdict.status);
    try testing.expectEqual(@as(?netaddr.Ip, null), r.addr); // nobody answered
    try testing.expectEqual(@as(u64, 0), sys.started[0].? - t0);
    try testing.expectEqual(@as(u64, 250 * ms), sys.started[1].? - t0);
    try testing.expectEqual(@as(u64, 500 * ms), sys.started[2].? - t0);
    try testing.expect(sys.started[3] == null); // the budget ran out first
    try testing.expectEqual(@as(u64, 600 * ms), sys.clock - t0);
    try testing.expectEqual(@as(usize, 3), sys.closes);
}

test "race (scripted): a synchronous refusal moves on at once; refused outranks a later timeout" {
    const ms = FakeSys.ms;
    var sys: FakeSys = .{ .plans = &.{
        .{ .done = .{ .status = .refused, .errno = 111 } },
        .{ .pending = .{ .after_ns = FakeSys.never } },
    } };
    const addrs = fakeAddrs(2);
    const t0 = sys.clock;
    const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 300 * ms);
    try testing.expectEqual(@as(u64, 0), sys.started[1].? - t0);
    try testing.expectEqual(Status.refused, r.verdict.status);
    try testing.expectEqual(@as(?i32, 111), r.verdict.errno);
    try testing.expect(r.addr.?.eql(addrs[0])); // the refuser, not the black hole
}

/// A listener on `ip:port` (IPv4); any failure is the caller's skip.
fn listenAt4(ip: [4]u8, port: u16, backlog: u32) ?i32 {
    const rc = tl.socket(tl.AF.INET, tl.SOCK.STREAM | tl.SOCK.CLOEXEC, 0);
    if (tl.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    var sa: tl.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.bytesToValue(u32, &ip) };
    if (tl.errno(tl.bind(fd, @ptrCast(&sa), @sizeOf(tl.sockaddr.in))) != .SUCCESS or
        tl.errno(tl.listen(fd, backlog)) != .SUCCESS)
    {
        _ = tl.close(fd);
        return null;
    }
    return fd;
}

test "race: a black-holed first address does not starve a listening second one (RFC 8305)" {
    var bh = try BlackHole.init(); // 127.0.0.1:P neither answers nor refuses
    defer bh.deinit();
    // The same port on 127.0.0.2 (all of 127/8 is local) listens.
    const live = listenAt4(.{ 127, 0, 0, 2 }, bh.port, 8) orelse return error.SkipZigTest;
    defer _ = tl.close(live);
    const addrs = [_]netaddr.Ip{ .{ .v4 = .{ 127, 0, 0, 1 } }, .{ .v4 = .{ 127, 0, 0, 2 } } };

    const t0 = monoNs();
    const r = PosixConnector.connectRace(&addrs, bh.port, 2 * std.time.ns_per_s, null, null);
    const el = monoNs() -| t0;
    try testing.expectEqual(Status.up, r.verdict.status);
    try testing.expect(el >= PosixConnector.attempt_delay_ns); // the second started after the delay
    try testing.expect(el < std.time.ns_per_s);
    // The RTT is the winning attempt's own connect, not the 250 ms it waited.
    try testing.expect(r.connect_ns.? < PosixConnector.attempt_delay_ns);

    // A refused first address lets the second start at once.
    const closed = listenAt4(.{ 127, 0, 0, 3 }, bh.port, 1) orelse return error.SkipZigTest;
    _ = tl.close(closed); // nothing listens on 127.0.0.3:P now: refused
    const addrs2 = [_]netaddr.Ip{ .{ .v4 = .{ 127, 0, 0, 3 } }, .{ .v4 = .{ 127, 0, 0, 2 } } };
    const t1 = monoNs();
    const r2 = PosixConnector.connectRace(&addrs2, bh.port, 2 * std.time.ns_per_s, null, null);
    try testing.expectEqual(Status.up, r2.verdict.status);
    try testing.expect(monoNs() -| t1 < PosixConnector.attempt_delay_ns);

    // Both black-holed: the budget decides, `.timeout`.
    const addrs3 = [_]netaddr.Ip{ .{ .v4 = .{ 127, 0, 0, 1 } }, .{ .v4 = .{ 127, 0, 0, 1 } } };
    const r3 = PosixConnector.connectRace(&addrs3, bh.port, 400 * std.time.ns_per_ms, null, null);
    try testing.expectEqual(Status.timeout, r3.verdict.status);
}

test "race: the reported RTT is the winning connect, not the wait behind a black hole" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var addrs: [PosixConnector.max_addresses]netaddr.Ip = undefined;
    const n = try PosixConnector.resolveAll(io, "localhost", 0, &addrs);
    // Needs localhost = [127.0.0.1, ::1] in that order (glibc's default).
    if (n < 2 or addrs[0] != .v4 or addrs[1] != .v6) return error.SkipZigTest;
    var bh = try BlackHole.init();
    defer bh.deinit();
    const ln6 = blk: {
        const rc = tl.socket(tl.AF.INET6, tl.SOCK.STREAM | tl.SOCK.CLOEXEC, 0);
        if (tl.errno(rc) != .SUCCESS) return error.SkipZigTest;
        const fd: i32 = @intCast(rc);
        var sa: tl.sockaddr.in6 = .{ .port = std.mem.nativeToBig(u16, bh.port), .flowinfo = 0, .addr = @as([15]u8, @splat(0)) ++ [_]u8{1}, .scope_id = 0 };
        if (tl.errno(tl.bind(fd, @ptrCast(&sa), @sizeOf(tl.sockaddr.in6))) != .SUCCESS or tl.errno(tl.listen(fd, 8)) != .SUCCESS) {
            _ = tl.close(fd);
            return error.SkipZigTest;
        }
        break :blk fd;
    };
    defer _ = tl.close(ln6);
    var pc: PosixConnector = .{ .io = io, .resolve = .system };
    const t0 = monoNs();
    const out = pc.connector().connect(.{ .host = "localhost", .port = bh.port }, 2 * std.time.ns_per_s);
    const el = monoNs() -| t0;
    try testing.expectEqual(Status.up, out.status);
    try testing.expect(el >= PosixConnector.attempt_delay_ns);
    try testing.expect(out.rtt_ns.? < PosixConnector.attempt_delay_ns);
    // The address that answered is the second one, not the black hole.
    try testing.expect(out.addr.?.eql(.{ .v6 = @as([15]u8, @splat(0)) ++ [_]u8{1} }));
}

fn probeTargetTask(io: std.Io, target: Target, opts: Options, block_first: bool) Allocator.Error!TargetResult {
    if (block_first) io.sleep(.fromSeconds(10), .awake) catch io.recancel();
    return probeTarget(testing.allocator, target, opts);
}

test "cancel: a canceled interval sleep ends the run -- no connect after it" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var scripts = [_]FakeConnector.Script{
        .{ .host = "svc", .outcomes = &.{.{ .status = .up, .rtt_ns = 7 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    var sl: IoSleeper = .{ .io = io };
    const opts: Options = .{
        .connector = fake.connector(),
        .count = 5,
        .interval = .{ .ms = 10_000, .sleeper = sl.sleeper() },
    };
    var fut = io.concurrent(probeTargetTask, .{ io, Target{ .host = "svc", .port = 1 }, opts, false }) catch
        return error.SkipZigTest;
    sleepMs(100); // the first connect is done, the first sleep has begun
    const r = try fut.cancel(io);
    defer r.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 1), fake.total_calls.load(.monotonic));
    try testing.expectEqual(Status.up, r.samples[0].kind);
    try testing.expectEqual(@as(usize, 4), r.canceledCount());
}

fn probeManyTask(targets: []const Target, opts: Options) ManyError![]TargetResult {
    return probeMany(testing.allocator, targets, opts);
}

test "cancel: a canceled interval sleep in probeMany ends the whole batch" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var scripts = [_]FakeConnector.Script{
        .{ .host = "a", .outcomes = &.{.{ .status = .up, .rtt_ns = 7 }} },
        .{ .host = "b", .outcomes = &.{.{ .status = .up, .rtt_ns = 7 }} },
        .{ .host = "c", .outcomes = &.{.{ .status = .up, .rtt_ns = 7 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    var sl: IoSleeper = .{ .io = io };
    const targets = [_]Target{ .{ .host = "a", .port = 1 }, .{ .host = "b", .port = 1 }, .{ .host = "c", .port = 1 } };
    const opts: Options = .{
        .connector = fake.connector(),
        .count = 3,
        .max_concurrent = 1, // one worker: the calling task, which sees the cancel
        .interval = .{ .ms = 10_000, .sleeper = sl.sleeper() },
    };
    var fut = io.concurrent(probeManyTask, .{ &targets, opts }) catch return error.SkipZigTest;
    sleepMs(100);
    const rs = try fut.cancel(io);
    defer freeResults(testing.allocator, rs);
    try testing.expectEqual(@as(u32, 1), fake.total_calls.load(.monotonic));
    try testing.expectEqual(@as(usize, 2), rs[0].canceledCount());
    try testing.expectEqual(@as(usize, 3), rs[1].canceledCount());
    try testing.expectEqual(@as(usize, 3), rs[2].canceledCount());
}

test "cancel: a .system lookup canceled by the caller is .canceled, not .error" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var pc: PosixConnector = .{ .io = io, .resolve = .system };
    const opts: Options = .{ .connector = pc.connector(), .count = 2 };
    // The task blocks in a sleep, the cancel lands there, `recancel` re-arms
    // it: the lookup is the next cancelation point and sees it.
    var fut = io.concurrent(probeTargetTask, .{ io, Target{ .host = "localhost", .port = 1 }, opts, true }) catch
        return error.SkipZigTest;
    sleepMs(50);
    const r = try fut.cancel(io);
    defer r.deinit(testing.allocator);
    try testing.expectEqual(Status.canceled, r.samples[0].kind);
    try testing.expectEqual(@as(usize, 2), r.canceledCount()); // and the run ended there
}

test "cancel: one worker's cancelation stops every worker of a probeMany batch" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "c", .outcomes = &.{.{ .status = .canceled }} },
        .{ .host = "a", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
        .{ .host = "b", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
        .{ .host = "d", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
    };
    // Slow connects, so the other workers are mid-run when "c" cancels.
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 2_000_000 };
    const targets = [_]Target{
        .{ .host = "c", .port = 1 }, .{ .host = "a", .port = 1 },
        .{ .host = "b", .port = 1 }, .{ .host = "d", .port = 1 },
    };
    const rs = try probeMany(testing.allocator, &targets, .{ .connector = fake.connector(), .count = 200, .max_concurrent = 4 });
    defer freeResults(testing.allocator, rs);
    for (rs) |r| try testing.expect(r.canceledCount() > 0);
    try testing.expect(fake.total_calls.load(.monotonic) < 4 * 200);
}

test "live: a black hole returns on the budget, and the budget is what decides" {
    var bh = try BlackHole.init();
    defer bh.deinit();

    var pc: PosixConnector = .{ .resolve = .literal_only };
    const c = pc.connector();
    var buf: [24]u8 = undefined;
    const t = try bh.target(&buf);
    const ms = std.time.ns_per_ms;

    // 200 ms budget.
    const t0 = monoNs();
    const short = c.connect(t, 200 * ms);
    const short_el = monoNs() -| t0;
    try testing.expectEqual(Status.timeout, short.status);
    try testing.expect(short_el >= 190 * ms);
    // Generous on purpose (CI is loaded) — and still ~3 orders of magnitude
    // under the OS default measured on this same black hole: `std.Io.net`
    // took 134 367 ms for the same 200 ms budget.
    try testing.expect(short_el < 2 * std.time.ns_per_s);

    // 1 s budget on the same destination. Two things at once: it re-proves the
    // destination is a real black hole (a listening peer completes and a closed
    // port refuses, both in microseconds on loopback — neither can time out at
    // one second), and it proves the wall clock follows the BUDGET rather than
    // being some fixed internal constant.
    const t1 = monoNs();
    const long = c.connect(t, std.time.ns_per_s);
    const long_el = monoNs() -| t1;
    try testing.expectEqual(Status.timeout, long.status);
    try testing.expect(long_el >= 990 * ms);
    try testing.expect(long_el < 4 * std.time.ns_per_s);
    try testing.expect(long_el > short_el);
}

/// Context for the abandoned `LiveConnector` thread in the contrast test.
/// File-scope rather than allocated: the thread outlives the test by design,
/// so its context must outlive the test too — and a static has no owner to
/// leak from.
const LiveRace = struct {
    port: u16 = 0,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *LiveRace) void {
        // page_allocator, not `testing.allocator`: this thread is abandoned
        // mid-syscall and never joined, so nothing may be checked for leaks
        // against it, and `threaded` is deliberately never deinitialized.
        var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{}); // global-alloc-ok: abandoned test-only thread, never joined, never deinit'd (see doc comment above)
        var lc: LiveConnector = .{ .io = threaded.io() };
        var buf: [24]u8 = undefined;
        const text = std.mem.print(&buf, "127.0.0.1:{d}", .{self.port}) catch return;
        const t = Target.parse(text) catch return;
        _ = lc.connector().connect(t, 200 * std.time.ns_per_ms);
        self.done.store(true, .release);
    }
};

var live_race: LiveRace = .{};

test "live: the std path ignores the same budget — the contrast that makes this load-bearing" {
    // A green test on the new path alone would prove nothing: it has to be
    // shown that the OLD path, against the SAME destination with the SAME
    // budget, does not come back.
    var bh = try BlackHole.init();
    // Closing the listener at the end turns the abandoned thread's pending SYN
    // retries into an RST, so that thread finishes on its own moments later
    // instead of lingering for two minutes.
    defer bh.deinit();

    live_race = .{ .port = bh.port };
    var th = try std.Thread.spawn(.{}, LiveRace.run, .{&live_race});
    th.detach(); // it cannot be joined: it is stuck for ~134 s by construction

    // The new connector, same black hole, same 200 ms budget.
    var pc: PosixConnector = .{ .resolve = .literal_only };
    var buf: [24]u8 = undefined;
    const t = try bh.target(&buf);
    const t0 = monoNs();
    const out = pc.connector().connect(t, 200 * std.time.ns_per_ms);
    const el = monoNs() -| t0;
    try testing.expectEqual(Status.timeout, out.status);
    try testing.expect(el < 2 * std.time.ns_per_s);

    // Give `LiveConnector` ten times its own budget…
    sleepMs(2000);
    // …and it is still inside the connect. Run to completion once outside the
    // gate, it returned `error.Timeout` after 134 367 ms (tcp_syn_retries = 6).
    // The gate asserts the shape, not the two minutes.
    try testing.expect(!live_race.done.load(.acquire));
}

test "canceledCount counts only cancellations; one up repetition is reachable" {
    // `canceledCount`: repetitions that "never ran to a verdict because the
    // caller cancelled" -- a timeout is a verdict. `reachable`: "True if at
    // least one repetition connected" -- one is enough. Mutation:
    // counting timeouts as cancelled, and needing two ups, both survived.
    var scripts = [_]FakeConnector.Script{
        .{
            .host = "mix",
            .outcomes = &.{
                .{ .status = .timeout },
                .{ .status = .up, .rtt_ns = 5 },
                .{ .status = .canceled },
                .{ .status = .up, .rtt_ns = 5 }, // never reached: the cancel ends the run
            },
        },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const r = try probeTarget(testing.allocator, .{ .host = "mix", .port = 1 }, .{ .connector = fake.connector(), .count = 5 });
    defer r.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), r.canceledCount()); // the canceled one and the two after it
    try testing.expectEqual(@as(u32, 3), fake.total_calls.load(.monotonic)); // no connect after the cancel
    try testing.expectEqual(@as(u64, 1), r.stats.received);
    try testing.expectEqual(@as(u64, 2), r.stats.sent);
    try testing.expect(r.reachable());
}

test "PosixConnector.VerdictFold: every multi-address rule, one sequence each" {
    // The fold is `connectImpl`'s per-address logic extracted unchanged
    // so these sequences -- reachable live only through a name
    // resolving to several addresses -- can be pinned. WHY each expectation
    // is right: the doc of `connectImpl`/`VerdictFold` -- `.refused` is the
    // definitive negative and outranks a later error; a timeout (per address
    // or budget) turns a non-refused answer into `.timeout`; `.up` wins.
    const F = PosixConnector.VerdictFold;
    const V = PosixConnector.Verdict;
    const ecr: i32 = @backingInt(std.os.linux.E.CONNREFUSED);
    {
        // refused, then an error from the next address: still refused.
        var f: F = .{};
        try testing.expect(!f.add(V{ .status = .refused, .errno = ecr }));
        try testing.expect(!f.add(V{ .status = .@"error", .errno = 113 }));
        try testing.expectEqual(Status.refused, f.result().status);
        try testing.expectEqual(@as(?i32, ecr), f.result().errno);
    }
    {
        // a timeout, then an error: the budget-miss is the answer.
        var f: F = .{};
        _ = f.add(V{ .status = .timeout });
        _ = f.add(V{ .status = .@"error", .errno = 113 });
        try testing.expectEqual(Status.timeout, f.result().status);
    }
    {
        // refused, then the budget runs out before the next address: refused.
        var f: F = .{};
        _ = f.add(V{ .status = .refused, .errno = ecr });
        f.budgetGone();
        try testing.expectEqual(Status.refused, f.result().status);
    }
    {
        // an error, then up: up decides and stops the walk.
        var f: F = .{};
        try testing.expect(!f.add(V{ .status = .@"error" }));
        try testing.expect(f.add(V{ .status = .up }));
        try testing.expectEqual(Status.up, f.result().status);
    }
}

test "PosixConnector: a budget already spent before the connect is a timeout, and nothing is attempted" {
    // `connectImpl`: each connect gets the REMAINDER of the budget, "and once
    // it is gone nothing more is attempted"; with nothing tried and the budget
    // gone the verdict is `.timeout`. A 1 ns budget is spent by the time the
    // literal has been parsed. (A closed port proves no connect ran: it would
    // have answered `.refused` at once.) Mutation: dropping the
    // check survived -- and underflowed `timeout_ns - spent_now`.
    const ln = try listenLoopback(false, 8);
    _ = tl.close(ln.fd);
    var pc: PosixConnector = .{ .resolve = .literal_only };
    var buf: [24]u8 = undefined;
    const tgt = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    try testing.expectEqual(Status.timeout, pc.connector().connect(tgt, 1).status);
}

test "live: a closed loopback port is refused fast, and is never reported as a timeout" {
    // Bind to learn a port, then close it: nothing is listening there.
    const ln = try listenLoopback(false, 8);
    _ = tl.close(ln.fd);

    var pc: PosixConnector = .{ .resolve = .literal_only };
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));

    // A five-second budget it must not spend: `refused` is the fast definitive
    // negative. It arrives through `poll` as POLLOUT|POLLERR|POLLHUP with
    // SO_ERROR = ECONNREFUSED, so reading POLLOUT alone would call this `.up`
    // and mapping every non-writable wake to `.timeout` would call it that.
    const t0 = monoNs();
    const out = pc.connector().connect(t, 5 * std.time.ns_per_s);
    const el = monoNs() -| t0;
    try testing.expectEqual(Status.refused, out.status);
    try testing.expect(el < std.time.ns_per_s);
    // The classification is `.refused`, and the concrete errno it was
    // classified from also survives — measured on this kernel as SO_ERROR
    // 111 (see `classifyErrno`'s own pinned constant test).
    try testing.expectEqual(@as(?i32, @backingInt(std.os.linux.E.CONNREFUSED)), out.errno);
}

test "live: a listening loopback port is up, with a measured rtt" {
    const ln = try listenLoopback(false, 16);
    defer _ = tl.close(ln.fd);

    var pc: PosixConnector = .{ .resolve = .literal_only };
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    const out = pc.connector().connect(t, 5 * std.time.ns_per_s);
    try testing.expectEqual(Status.up, out.status);
    try testing.expect(out.rtt_ns != null);
    // Loopback frequently completes inside connect() itself; either way the
    // classification must be `.up`, not "writable, therefore unknown".
    try testing.expect(out.rtt_ns.? < std.time.ns_per_s);

    // A zero budget means "no budget", not "instant timeout" — the branch that
    // makes `poll` wait indefinitely, and the only one no other test reaches.
    try testing.expectEqual(Status.up, pc.connector().connect(t, 0).status);
}

/// The lowest free descriptor number, obtained by taking one and giving it
/// straight back. POSIX requires `dup` to return the LOWEST available number,
/// so this is a total order on "how many descriptors are held" without reading
/// `/proc` or depending on `std.fs`, whose API moved in 0.16. The absolute
/// value is uninteresting; the DIFFERENCE across a batch is the oracle.
fn lowestFreeFd() !i32 {
    const rc = tl.dup(0);
    // `dup` returns `usize`, so on failure `rc` is `@bitCast(-EMFILE)` — a
    // huge positive number. `@intCast` to `i32` therefore panics before the
    // `fd < 0` guard can ever be true, and the guard was dead code. This is
    // the descriptor-leak oracle, i.e. exactly the test that runs when
    // descriptors are scarce(`probe` F6).
    if (tl.errno(rc) != .SUCCESS) return error.DupFailed;
    const fd: i32 = @intCast(rc);
    _ = tl.close(fd);
    return fd;
}

test "live: attempts do not leak a descriptor, on any outcome" {
    // The failure this exists to catch is invisible to every other test in this
    // file: a connector that never closes its socket passes all of them, and
    // then exhausts the process in production. That is not hypothetical for the
    // consumer this module exists for — `upstream`'s health checker probes the
    // same targets on a timer, forever, with up to 256 workers, so one leaked
    // descriptor per attempt is an outage on a clock.
    const up = try listenLoopback(false, 16);
    defer _ = tl.close(up.fd);
    const closed = try listenLoopback(false, 8);
    _ = tl.close(closed.fd);
    var hole = try BlackHole.init();
    defer hole.deinit();

    var pc: PosixConnector = .{ .resolve = .literal_only };
    var b1: [24]u8 = undefined;
    var b2: [24]u8 = undefined;
    var b3: [24]u8 = undefined;
    const t_up = try Target.parse(try std.mem.print(&b1, "127.0.0.1:{d}", .{up.port}));
    const t_refused = try Target.parse(try std.mem.print(&b2, "127.0.0.1:{d}", .{closed.port}));
    const t_hole = try hole.target(&b3);

    // One of each first, so any one-off allocation of a descriptor by the
    // machinery below (not by the connector) is already paid for and cannot be
    // mistaken for a leak.
    _ = pc.connector().connect(t_up, std.time.ns_per_s);
    _ = pc.connector().connect(t_refused, std.time.ns_per_s);
    _ = pc.connector().connect(t_hole, 20 * std.time.ns_per_ms);

    const before = try lowestFreeFd();
    const rounds = 12;
    for (0..rounds) |_| {
        try testing.expectEqual(Status.up, pc.connector().connect(t_up, std.time.ns_per_s).status);
        try testing.expectEqual(Status.refused, pc.connector().connect(t_refused, std.time.ns_per_s).status);
        try testing.expectEqual(Status.timeout, pc.connector().connect(t_hole, 20 * std.time.ns_per_ms).status);
    }
    const after = try lowestFreeFd();

    // Exact equality, not a threshold: the three outcomes take three different
    // exits out of the connector, and a leak on any ONE of them would show up
    // as `rounds` descriptors' worth of drift. A tolerance here would hide
    // exactly that.
    try testing.expectEqual(before, after);
}

test "live: IPv6 loopback works end to end through [v6]:port" {
    const ln = listenLoopback(true, 16) catch
        return testkit.skip("no IPv6 loopback here: bind([::1]:0) failed", .{});
    defer _ = tl.close(ln.fd);

    var pc: PosixConnector = .{ .resolve = .literal_only };
    var buf: [32]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "[::1]:{d}", .{ln.port}));
    try testing.expectEqualStrings("::1", t.host); // brackets stripped by Target.parse
    const out = pc.connector().connect(t, 5 * std.time.ns_per_s);
    try testing.expectEqual(Status.up, out.status);
    try testing.expect(out.rtt_ns != null);
}

test "live: the documented DNS boundary — a literal never reaches a resolver" {
    const ms = std.time.ns_per_ms;
    const name = try Target.parse("no-such-host.invalid:80");

    // `.literal_only`: a name is a typed negative, immediately, with no
    // resolver call. The timing is the assertion that matters — std's resolver
    // is bounded by /etc/resolv.conf `options timeout:` (default 5 s), which
    // this budget has no influence over, so anything that actually consulted
    // it could not come back in under 50 ms.
    var strict: PosixConnector = .{ .resolve = .literal_only };
    const t0 = monoNs();
    const out = strict.connector().connect(name, 200 * ms);
    const el = monoNs() -| t0;
    try testing.expectEqual(Status.@"error", out.status);
    try testing.expect(el < 50 * ms);

    // `.system` without an `io` is a configuration error, not a hang.
    var loose: PosixConnector = .{ .resolve = .system, .io = null };
    try testing.expectEqual(Status.@"error", loose.connector().connect(name, 200 * ms).status);

    // …and the same `.system` connector, still with no `io`, probes an IP
    // literal perfectly well: `netaddr.parseIp` runs before the policy, so a
    // literal never enters the resolver in EITHER mode. A definitive refusal
    // (not merely "no error") proves the connect really ran.
    const ln = try listenLoopback(false, 8);
    _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const lit = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    try testing.expectEqual(Status.refused, loose.connector().connect(lit, 200 * ms).status);
}

test "live: system resolution does resolve a name, without leaving the host" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();

    // RFC 6761 §6.3: `localhost` is answered from /etc/hosts or from std's own
    // special case, so no packet leaves the machine and the test stays
    // hermetic — while still exercising the real `HostName.lookup` path that
    // `.system` uses.
    var addrs: [PosixConnector.max_addresses]netaddr.Ip = undefined;
    const n = try PosixConnector.resolveAll(threaded.io(), "localhost", 0, &addrs);
    if (n == 0) return error.LocalhostDidNotResolve;
    for (addrs[0..n]) |ip| {
        const loopback = switch (ip) {
            .v4 => |q| q[0] == 127,
            .v6 => |b| std.mem.eql(u8, &b, &(@as([15]u8, @splat(0)) ++ [_]u8{1})),
        };
        try testing.expect(loopback);
    }

    // ⚠ `localhost` resolves to BOTH 127.0.0.1 and ::1 on a normal host, and
    // taking only the head of that list is what made `PosixConnector` report
    // a service listening on the second address as `.refused` — a definitive
    // negative — where `LiveConnector` reported `.up`
    //(`probe` F1).
    if (n < 2) std.debug.print(
        "\nnote: localhost resolved to {d} address(es) here, so the multi-address path is untested on this host\n",
        .{n},
    );
}

test "system resolution tries every address, not just the first" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addrs: [PosixConnector.max_addresses]netaddr.Ip = undefined;
    const n = try PosixConnector.resolveAll(io, "localhost", 0, &addrs);
    if (n < 2) return error.SkipZigTest; // single-stack host: nothing to prove

    // A listener on the SECOND resolved address only. Before the fix this was
    // reported `.refused` (or `.timeout`, burning the whole budget) because
    // only the head of the list was ever tried.
    const second = addrs[1];
    const is_v6 = second == .v6;
    const ln = listenLoopback(is_v6, 16) catch return error.SkipZigTest;
    defer _ = std.os.linux.close(ln.fd);

    var buf: [40]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "localhost:{d}", .{ln.port}));
    var pc: PosixConnector = .{ .resolve = .system, .io = io };
    const out = pc.connector().connect(t, 3 * std.time.ns_per_s);
    try testing.expectEqual(Status.up, out.status);
}

test "live: a fan-out over black-holed targets finishes on the budget" {
    // The `upstream` health-checker shape, which is why this module is being
    // fixed now: several dark backends, one small budget, workers that must
    // come back. With `LiveConnector` these eight attempts would hold their
    // workers for ~134 s each.
    var bh = try BlackHole.init();
    defer bh.deinit();

    var buf: [24]u8 = undefined;
    const t = try bh.target(&buf);
    const targets = @as([8]Target, @splat(t));

    var pc: PosixConnector = .{ .resolve = .literal_only };
    const t0 = monoNs();
    const results = try probeMany(testing.allocator, &targets, .{
        .connector = pc.connector(),
        .timeout_ms = 200,
        .count = 1,
        .max_concurrent = 8,
    });
    defer freeResults(testing.allocator, results);
    const el = monoNs() -| t0;

    for (results) |r| {
        try testing.expectEqual(Status.timeout, r.samples[0].kind);
        try testing.expect(!r.reachable());
    }
    try testing.expect(el < 3 * std.time.ns_per_s);
}

test "classifyErrno keeps refused, timeout and error distinct" {
    const E = std.os.linux.E;
    try testing.expectEqual(Status.refused, classifyErrno(@backingInt(E.CONNREFUSED)));
    try testing.expectEqual(Status.timeout, classifyErrno(@backingInt(E.TIMEDOUT)));
    try testing.expectEqual(Status.@"error", classifyErrno(@backingInt(E.HOSTUNREACH)));
    try testing.expectEqual(Status.@"error", classifyErrno(@backingInt(E.NETUNREACH)));
    try testing.expectEqual(Status.@"error", classifyErrno(@backingInt(E.ACCES)));
    try testing.expectEqual(Status.up, classifyErrno(0));
    // Not an errno at all: taken as an integer precisely so this cannot be
    // illegal behaviour, and it must not be mistaken for a known code.
    try testing.expectEqual(Status.@"error", classifyErrno(0x7fff_ffff));
    try testing.expectEqual(Status.@"error", classifyErrno(-1));
    // The two that must never collapse into each other.
    try testing.expect(classifyErrno(@backingInt(E.CONNREFUSED)) !=
        classifyErrno(@backingInt(E.TIMEDOUT)));
    // The CONSTANTS, not just the mechanism: a mapping written in terms of
    // `E.CONNREFUSED` still passes if the enum is re-spelled, so pin the wire
    // values Linux actually reports through SO_ERROR.
    try testing.expectEqual(@as(i32, 111), @as(i32, @backingInt(E.CONNREFUSED)));
    try testing.expectEqual(@as(i32, 110), @as(i32, @backingInt(E.TIMEDOUT)));
    try testing.expectEqual(Status.refused, classifyErrno(111));
    try testing.expectEqual(Status.timeout, classifyErrno(110));
}

// ── EINTR: the budget must survive interruption without being restarted ─────

var eintr_seen: std.atomic.Value(u32) = .init(0);

fn eintrHandler(_: tl.SIG) callconv(.c) void {
    _ = eintr_seen.fetchAdd(1, .monotonic);
}

/// Interrupt one specific thread every 10 ms until `done` is set AND at
/// least `min_signals` have landed — not for a fixed wall-clock duration.
/// A fixed duration decouples "signals delivered" from how much CPU this
/// thread actually gets: under contention (the full gate runs 217 modules
/// in parallel) this thread can be scheduled so rarely that a fixed window
/// produces far fewer than `min_signals` even though nothing is broken.
/// `done` must not be set before the operation under test has returned, so
/// the storm is guaranteed to still be live for its whole duration.
/// `hang_guard_ns` is a hang guard only (a healthy run finishes in a few
/// hundred ms), never the pass/fail measure — self-terminating on purpose,
/// since a storm that ran until the probe itself returned could never fail
/// a connector that never returns.
fn eintrStorm(tgid: tl.pid_t, tid: tl.pid_t, done: *const std.atomic.Value(bool), min_signals: u32) void {
    const start = monoNs();
    const hang_guard_ns: u64 = 10 * std.time.ns_per_s;
    while ((!done.load(.acquire) or eintr_seen.load(.acquire) < min_signals) and
        monoNs() -| start < hang_guard_ns)
    {
        _ = tl.tgkill(tgid, tid, .URG);
        sleepMs(10);
    }
}

test "live: a signal storm interrupts poll without extending the budget" {
    // The failure this pins is silent by construction: a connector that
    // restarts its full timeout after each EINTR is correct-looking, passes
    // every other test here, and multiplies the budget by the host's signal
    // rate in production.
    var bh = try BlackHole.init();
    defer bh.deinit();

    // SIGURG: unused here, and its default disposition is "ignore", so a
    // straggler arriving after the handler is restored does nothing. No
    // SA_RESTART — poll must come back EINTR.
    var saved: std.posix.Sigaction = undefined;
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = eintrHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.URG, &act, &saved);
    defer std.posix.sigaction(.URG, &saved, null);

    eintr_seen.store(0, .release);
    var connect_done: std.atomic.Value(bool) = .init(false);
    const storm = try std.Thread.spawn(.{}, eintrStorm, .{ tl.getpid(), tl.gettid(), &connect_done, 5 });
    defer storm.join();

    var pc: PosixConnector = .{ .resolve = .literal_only };
    var buf: [24]u8 = undefined;
    const t = try bh.target(&buf);
    const t0 = monoNs();
    const out = pc.connector().connect(t, 200 * std.time.ns_per_ms);
    const el = monoNs() -| t0;
    // Only now may the storm stop on account of `done` — it must have been
    // live for the entire connect() call above, or the interruption this
    // test exists to exercise might never have overlapped it.
    connect_done.store(true, .release);

    // Without this the test asserts nothing: if no signal ever landed, the
    // "budget was not extended" claim is about a code path that never ran.
    try testing.expect(eintr_seen.load(.acquire) >= 5);
    try testing.expectEqual(Status.timeout, out.status);
    try testing.expect(el >= 190 * std.time.ns_per_ms);
    // The storm is guaranteed to still be interrupting every ~10 ms for as
    // long as connect() is blocked (it only learns connect() has returned
    // afterwards). A connector that recomputes the remaining budget on each
    // EINTR returns close to the original ~200 ms regardless; one that
    // restarts its full budget instead would never see a gap long enough to
    // return and would only be released once the storm's own hang guard
    // ends — nowhere near 500 ms.
    try testing.expect(el < 500 * std.time.ns_per_ms);
}

// ── cancelation: a canceled connect must not be reported as a dead host ─────

const CancelTask = struct {
    fn run(c: Connector, target: Target) ConnectOutcome {
        // 0 = no budget: `LiveConnector` cannot abort the connect syscall
        // itself anyway (see "the std path ignores the same budget" above),
        // so the only thing that ends this attempt is the cancelation
        // delivered below.
        return c.connect(target, 0);
    }
};

test "live: canceling a blocked connect surfaces .canceled, not .error" {
    // Same black hole as the earlier `LiveConnector` tests, but this time the
    // connect is canceled through the real `std.Io` protocol (`io.concurrent`
    // + `Future.cancel`) instead of being abandoned. Before the `classifyErr`
    // fix, `std.Io.net`'s `ConnectError` (which carries `Io.Cancelable`) fell
    // into the `else => .@"error"` arm, so a caller that canceled a fan-out
    // mid-sweep saw a live-but-unprobed target reported exactly like a dead
    // one — the defect this test pins.
    //
    // Deliberately placed last in the file, not next to its thematic sibling
    // "the std path ignores the same budget": that test detaches a
    // `LiveConnector` thread whose black hole only turns into an RST (and the
    // thread only then closes its socket) when ITS `bh.deinit()` runs, with
    // no guarantee of when after that the detached thread actually observes
    // it — measured: placing this test immediately afterward let that
    // trailing cleanup land inside "attempts do not leak a descriptor"'s own
    // before/after window and fail it on an fd neither test touched.
    var bh = try BlackHole.init();
    defer bh.deinit();

    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var lc: LiveConnector = .{ .io = io };
    var buf: [24]u8 = undefined;
    const t = try bh.target(&buf);

    var fut = try io.concurrent(CancelTask.run, .{ lc.connector(), t });
    // Give the connect syscall time to actually block before canceling it —
    // a black hole never answers, so this is well inside the attempt.
    try io.sleep(.fromMilliseconds(300), .awake);
    const out = fut.cancel(io);

    try testing.expectEqual(Status.canceled, out.status);
    // The underlying Zig error name survives too, same contract as every
    // other `LiveConnector` classification.
    try testing.expectEqualStrings("Canceled", out.err_name.?);
}

test "a cancelled run is not a dead host, and an .up with no rtt is not a 0 ns connect" {
    const gpa = testing.allocator;
    {
        // `Status.canceled` was added because "a caller that cancelled its own
        // `std.Io` task saw the targets it never finished probing reported as
        // dead hosts". The sample said `canceled`; the aggregate — which is
        // what a consumer reads — still said received=0, reachable=false,
        // loss=100%(`probe` F2).
        var scripts = [_]FakeConnector.Script{
            .{ .host = "svc", .outcomes = &.{.{ .status = .canceled, .err_name = "Canceled" }} },
        };
        var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
        const r = try probeTarget(gpa, .{ .host = "svc", .port = 443 }, .{
            .connector = fake.connector(),
            .count = 4,
        });
        defer r.deinit(gpa);
        try testing.expectEqual(@as(usize, 4), r.canceledCount());
        try testing.expectEqual(@as(u64, 0), r.stats.sent);
        try testing.expectEqual(@as(u64, 0), r.stats.received);
        try testing.expect(!r.reachable());
        // The key line: no verdict was reached, so no loss is claimed either.
        try testing.expectEqual(@as(f64, 0), r.lossPct());
    }
    {
        // `Connector` is a public seam (the shipped example implements one),
        // and `Result`'s doc reads as a guarantee that `rtt_ns` is non-null
        // for `.up`. It was not enforced: `rtt_ns orelse 0` turned a broken
        // connector into a fabricated 0 ns latency floor (F5).
        var scripts = [_]FakeConnector.Script{
            .{ .host = "svc", .outcomes = &.{.{ .status = .up }} },
        };
        var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
        const r = try probeTarget(gpa, .{ .host = "svc", .port = 1 }, .{
            .connector = fake.connector(),
            .count = 3,
        });
        defer r.deinit(gpa);
        try testing.expectEqual(@as(u64, 3), r.stats.sent);
        try testing.expectEqual(@as(u64, 0), r.stats.received);
        try testing.expectEqual(@as(u64, 0), r.stats.min_ns);
        try testing.expect(!r.reachable());
    }
}

test "a non-up outcome may carry neither errno nor err_name" {
    // SPEC said "exactly one of the two is ever set", which invites
    // `r.errno.?` — a panic in Debug, illegal behaviour in ReleaseFast. Six
    // live `.error` exits carry neither (F4). Pinned so the doc cannot drift
    // back to the absolute.
    var pc: PosixConnector = .{ .resolve = .literal_only };
    const name = try Target.parse("no-such-host.invalid:80");
    const o = pc.connector().connect(name, 200 * std.time.ns_per_ms);
    try testing.expectEqual(Status.@"error", o.status);
    try testing.expect(o.errno == null);
    try testing.expect(o.err_name == null);
}

// ── model-based differential: probeTarget / probeMany vs a naive model ─────
//
// Seeded random scripts of connect outcomes per target (up with an RTT, up
// with NO RTT — a broken connector —, refused, timeout, canceled, error), a
// random app check, count (incl. 0 and past `max_repetitions` via the clamp
// on smaller values) and concurrency. `ProbeModel` restates the documented
// rules on its own: each repetition takes the target's next outcome; an `up`
// rejected by the app check is `error` with no RTT; the RTT survives only on
// `up`; cancelled repetitions are left out of the statistics entirely; an
// `up` without an RTT is a loss; min/max/mean/population stddev over the
// RTTs (two-pass, not Welford) and RFC 3550 §6.4.1 jitter over consecutive
// received RTTs.

const ProbeModel = struct {
    fn sample(o: ConnectOutcome, app_ok: bool) Result {
        if (o.status == .up) {
            if (!app_ok) return .{ .kind = .@"error" };
            return .{ .kind = .up, .rtt_ns = o.rtt_ns };
        }
        return .{ .kind = o.status, .errno = o.errno, .err_name = o.err_name };
    }

    fn check(samples: []const Result, stats: latency.Stats) !void {
        var sent: u64 = 0;
        var rtts: [64]u64 = undefined;
        var n: usize = 0;
        for (samples) |s| switch (s.kind) {
            .canceled => {},
            .up => {
                sent += 1;
                if (s.rtt_ns) |r| {
                    rtts[n] = r;
                    n += 1;
                }
            },
            else => sent += 1,
        };
        try testing.expectEqual(sent, stats.sent);
        try testing.expectEqual(@as(u64, n), stats.received);
        if (n == 0) {
            try testing.expectEqual(@as(u64, 0), stats.min_ns);
            try testing.expectEqual(@as(u64, 0), stats.max_ns);
            try testing.expectEqual(@as(f64, 0), stats.mean_ns);
            return;
        }
        var lo: u64 = std.math.maxInt(u64);
        var hi: u64 = 0;
        var sum: f64 = 0;
        for (rtts[0..n]) |r| {
            lo = @min(lo, r);
            hi = @max(hi, r);
            sum += @floatFromInt(r);
        }
        const mean = sum / @as(f64, @floatFromInt(n));
        var sq: f64 = 0;
        for (rtts[0..n]) |r| sq += (@as(f64, @floatFromInt(r)) - mean) * (@as(f64, @floatFromInt(r)) - mean);
        const stddev = @sqrt(sq / @as(f64, @floatFromInt(n)));
        var jitter: f64 = 0;
        for (1..n) |i| {
            const d = @abs(@as(f64, @floatFromInt(rtts[i])) - @as(f64, @floatFromInt(rtts[i - 1])));
            jitter += (d - jitter) / 16.0;
        }
        try testing.expectEqual(lo, stats.min_ns);
        try testing.expectEqual(hi, stats.max_ns);
        try testing.expectApproxEqRel(mean, stats.mean_ns, 1e-9);
        try testing.expectApproxEqAbs(stddev, stats.stddev_ns, 1e-6 * @max(1.0, stddev));
        try testing.expectApproxEqAbs(jitter, stats.jitter_ns, 1e-6 * @max(1.0, jitter));
        const loss = @as(f64, @floatFromInt(sent - n)) / @as(f64, @floatFromInt(sent)) * 100.0;
        try testing.expectApproxEqRel(loss, stats.lossPct(), 1e-12);
    }
};

const ProbeReach = enum { up, up_no_rtt, refused, timeout, canceled, err, app_rejected, all_canceled, unreachable_host, many };

const AppRejectOdd = struct {
    fn check(_: *anyopaque, target: Target) bool {
        return target.port % 2 == 0;
    }
};

test "model: probeTarget and probeMany agree with a naive model on random outcome scripts" {
    var reach: [@typeInfo(ProbeReach).@"enum".field_names.len]usize = @splat(0);
    var dummy: u8 = 0;
    const seeds = if (@import("builtin").mode == .debug) 80 else 300;
    for (0..seeds) |case_seed| {
        errdefer std.debug.print("probe model: seed={d}\n", .{case_seed});
        var prng = std.Random.DefaultPrng.init(case_seed);
        const rnd = prng.random();
        const n_targets = 1 + rnd.uintLessThan(usize, 12);
        const count: u16 = switch (rnd.uintLessThan(u8, 8)) {
            0 => 0, // clamps to 1
            1 => 1,
            else => 1 + rnd.uintLessThan(u16, 40),
        };
        const eff: usize = @max(1, count);
        const use_app = rnd.uintLessThan(u8, 3) == 0;
        const errnos = [_]i32{ 110, 111, 113, 101 };
        const names = [_][]const u8{ "ConnectionRefused", "Timeout", "NetworkUnreachable" };

        var hosts: [12][8]u8 = undefined;
        var outcomes: [12][40]ConnectOutcome = undefined;
        var scripts: [12]FakeConnector.Script = undefined;
        var targets: [12]Target = undefined;
        for (0..n_targets) |t| {
            const host = std.mem.print(&hosts[t], "h{d}", .{t}) catch unreachable;
            const mode = rnd.uintLessThan(u8, 6); // per-target bias: some all-down, some all-canceled
            for (0..eff) |i| {
                const pick: u8 = switch (mode) {
                    0 => 4, // all canceled
                    1 => 2 + rnd.uintLessThan(u8, 2), // never up
                    else => rnd.uintLessThan(u8, 7),
                };
                outcomes[t][i] = switch (pick) {
                    0, 6 => .{ .status = .up, .rtt_ns = 1 + rnd.uintLessThan(u64, 5_000_000) },
                    1 => .{ .status = .up, .rtt_ns = if (rnd.uintLessThan(u8, 4) == 0) null else rnd.uintLessThan(u64, 3) },
                    2 => .{ .status = .refused, .errno = errnos[rnd.uintLessThan(usize, errnos.len)] },
                    3 => .{ .status = .timeout, .err_name = names[rnd.uintLessThan(usize, names.len)] },
                    4 => .{ .status = .canceled },
                    else => .{ .status = .@"error", .errno = errnos[rnd.uintLessThan(usize, errnos.len)] },
                };
            }
            scripts[t] = .{ .host = host, .outcomes = outcomes[t][0..eff] };
            targets[t] = .{ .host = host, .port = @intCast(t) };
        }

        var fake: FakeConnector = .{ .scripts = scripts[0..n_targets], .spins = 0 };
        const opts: Options = .{
            .connector = fake.connector(),
            .count = count,
            .max_concurrent = rnd.uintLessThan(u32, 6),
            .app_check = if (use_app) .{ .ctx = &dummy, .checkFn = AppRejectOdd.check } else null,
        };
        const many = rnd.boolean();
        if (many) reach[@backingInt(ProbeReach.many)] += 1;
        const results: []TargetResult = if (many)
            try probeMany(testing.allocator, targets[0..n_targets], opts)
        else blk: {
            const rs = try testing.allocator.alloc(TargetResult, n_targets);
            for (rs, targets[0..n_targets]) |*r, t| r.* = try probeTarget(testing.allocator, t, opts);
            break :blk rs;
        };
        defer freeResults(testing.allocator, results);

        // A cancelation ends the run (`probeInto`): per target, the scripted
        // outcomes up to the first `.canceled`, then `.canceled` to the end.
        // `probeTarget` stops only its own target; `probeMany` stops the whole
        // batch -- in order on one worker, at a scheduling-dependent point on
        // several, so there only "a prefix, then canceled" is pinned, and the
        // prefix is whole when no script cancels at all.
        const workers = workerCount(opts.max_concurrent, n_targets);
        var any_cancel = false;
        for (0..n_targets) |t| {
            for (outcomes[t][0..eff]) |o| if (o.status == .canceled) {
                any_cancel = true;
            };
        }
        var batch_stopped = false;
        for (results, 0..) |r, t| {
            try testing.expectEqualStrings(targets[t].host, r.target.host);
            try testing.expectEqual(eff, r.samples.len);
            var first_c: usize = eff;
            for (outcomes[t][0..eff], 0..) |o, i| if (o.status == .canceled) {
                first_c = i;
                break;
            };
            // How many samples ran to their scripted outcome.
            const ran: usize = if (!many) first_c else if (workers == 1) (if (batch_stopped) 0 else first_c) else blk: {
                var k: usize = 0;
                while (k < eff and r.samples[k].kind != .canceled) k += 1;
                try testing.expect(k <= first_c);
                if (!any_cancel) try testing.expectEqual(eff, k);
                break :blk k;
            };
            if (many and workers == 1 and first_c < eff) batch_stopped = true;
            var canceled: usize = 0;
            for (r.samples, outcomes[t][0..eff], 0..) |got, o, i| {
                const app_ok = !use_app or targets[t].port % 2 == 0;
                const want = if (i < ran) ProbeModel.sample(o, app_ok) else Result{ .kind = .canceled };
                try testing.expectEqual(want.kind, got.kind);
                try testing.expectEqual(want.rtt_ns, got.rtt_ns);
                try testing.expectEqual(want.errno, got.errno);
                try testing.expectEqual(want.err_name, got.err_name);
                if (want.kind == .canceled) canceled += 1;
                reach[
                    @backingInt(switch (o.status) {
                        .up => if (!app_ok) ProbeReach.app_rejected else if (o.rtt_ns == null) ProbeReach.up_no_rtt else ProbeReach.up,
                        .refused => ProbeReach.refused,
                        .timeout => ProbeReach.timeout,
                        .canceled => ProbeReach.canceled,
                        .@"error" => ProbeReach.err,
                    })
                ] += 1;
            }
            try ProbeModel.check(r.samples, r.stats);
            try testing.expectEqual(canceled, r.canceledCount());
            try testing.expectEqual(r.stats.received > 0, r.reachable());
            if (canceled == eff) reach[@backingInt(ProbeReach.all_canceled)] += 1;
            if (canceled < eff and !r.reachable()) reach[@backingInt(ProbeReach.unreachable_host)] += 1;
        }
    }
    for (reach, 0..) |n, i| if (n == 0) {
        std.debug.print("model reach: {t} never hit\n", .{@as(ProbeReach, @fromBackingInt(@intCast(i)))});
        return error.ModelDoesNotReach;
    };
}

// ── interval between repetitions (Options.interval / Sleeper) ────────────

/// Records every sleep and, for each, how many connects had happened by then —
/// which pins WHERE the pause sits (between repetitions), not just how often.
const SleepRec = struct {
    fake: *FakeConnector,
    calls: std.atomic.Value(u32) = .init(0),
    wrong_ns: std.atomic.Value(u32) = .init(0),
    expect_ns: u64,
    /// Connect count seen at each of the first 8 sleeps (single-thread tests).
    connects_at: [8]u32 = @as([8]u32, @splat(0)),

    fn sleeper(self: *SleepRec) Sleeper {
        return .{ .ctx = self, .sleepFn = sleepImpl };
    }

    fn sleepImpl(ctx: *anyopaque, ns: u64) error{Canceled}!void {
        const self: *SleepRec = @ptrCast(@alignCast(ctx));
        const i = self.calls.fetchAdd(1, .monotonic);
        if (ns != self.expect_ns) _ = self.wrong_ns.fetchAdd(1, .monotonic);
        if (i < self.connects_at.len) self.connects_at[i] = self.fake.total_calls.load(.monotonic);
    }
};

test "interval: count-1 sleeps of interval_ns, each between two connects; none for count = 1" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "svc", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    var rec: SleepRec = .{ .fake = &fake, .expect_ns = 250 * std.time.ns_per_ms };
    const target: Target = .{ .host = "svc", .port = 1 };

    const r = try probeTarget(testing.allocator, target, .{
        .connector = fake.connector(),
        .count = 4,
        .interval = .{ .ms = 250, .sleeper = rec.sleeper() },
    });
    defer r.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 3), rec.calls.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), rec.wrong_ns.load(.monotonic));
    // Sleep k happens after connect k and before connect k+1: never first,
    // never after the last.
    try testing.expectEqualSlices(u32, &.{ 1, 2, 3 }, rec.connects_at[0..3]);

    // count = 1: no repetition to separate, so no sleep.
    var rec1: SleepRec = .{ .fake = &fake, .expect_ns = 250 * std.time.ns_per_ms };
    const r1 = try probeTarget(testing.allocator, target, .{
        .connector = fake.connector(),
        .count = 1,
        .interval = .{ .ms = 250, .sleeper = rec1.sleeper() },
    });
    defer r1.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0), rec1.calls.load(.monotonic));

    // `ms = 0` never calls the sleeper.
    var rec0: SleepRec = .{ .fake = &fake, .expect_ns = 0 };
    const r0 = try probeTarget(testing.allocator, target, .{
        .connector = fake.connector(),
        .count = 4,
        .interval = .{ .ms = 0, .sleeper = rec0.sleeper() },
    });
    defer r0.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0), rec0.calls.load(.monotonic));
}

test "interval: probeMany pauses inside each target only, never between targets" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "a", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
        .{ .host = "b", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
        .{ .host = "c", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    var rec: SleepRec = .{ .fake = &fake, .expect_ns = 3 * std.time.ns_per_ms };
    const targets = [_]Target{ .{ .host = "a", .port = 1 }, .{ .host = "b", .port = 1 }, .{ .host = "c", .port = 1 } };

    // 3 targets x 3 repetitions: 3 x (3-1) = 6 sleeps, whatever the worker count.
    inline for (.{ 1, 3 }) |workers| {
        rec.calls.store(0, .monotonic);
        const res = try probeMany(testing.allocator, &targets, .{
            .connector = fake.connector(),
            .count = 3,
            .interval = .{ .ms = 3, .sleeper = rec.sleeper() },
            .max_concurrent = workers,
        });
        defer freeResults(testing.allocator, res);
        try testing.expectEqual(@as(u32, 6), rec.calls.load(.monotonic));
        try testing.expectEqual(@as(u32, 0), rec.wrong_ns.load(.monotonic));
    }
}

test "IoSleeper sleeps for the requested time on the std.Io clock" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var s: IoSleeper = .{ .io = threaded.io() };
    const t0 = monoNs();
    try s.sleeper().sleep(20 * std.time.ns_per_ms);
    // A lower bound only: an upper bound on a sleep flakes under load.
    try testing.expect(monoNs() -| t0 >= 20 * std.time.ns_per_ms);
}

// ── PosixConnector: family policy, source address, device ───────────────────

test "selectAddresses: every IpProtocol, order within a family kept" {
    const v4a: netaddr.Ip = .{ .v4 = .{ 10, 0, 0, 1 } };
    const v4b: netaddr.Ip = .{ .v4 = .{ 10, 0, 0, 2 } };
    const v6a: netaddr.Ip = .{ .v6 = @as([15]u8, @splat(0)) ++ [_]u8{1} };
    const v6b: netaddr.Ip = .{ .v6 = @as([15]u8, @splat(0)) ++ [_]u8{2} };
    const mixed = [_]netaddr.Ip{ v6a, v4a, v6b, v4b };

    const Case = struct { p: IpProtocol, want: []const netaddr.Ip };
    const cases = [_]Case{
        .{ .p = .any, .want = &mixed },
        .{ .p = .ip4, .want = &.{ v4a, v4b } },
        .{ .p = .ip6, .want = &.{ v6a, v6b } },
        .{ .p = .prefer_ip4, .want = &.{ v4a, v4b, v6a, v6b } },
        .{ .p = .prefer_ip6, .want = &.{ v6a, v6b, v4a, v4b } },
    };
    for (cases) |c| {
        var addrs: [PosixConnector.max_addresses]netaddr.Ip = undefined;
        @memcpy(addrs[0..mixed.len], &mixed);
        const m = selectAddresses(&addrs, mixed.len, c.p);
        try testing.expectEqual(c.want.len, m);
        for (c.want, addrs[0..m]) |w, got| try testing.expect(w.eql(got));
    }

    // A restriction can leave nothing; a preference never does.
    var only4 = [_]netaddr.Ip{v4a} ++ @as([PosixConnector.max_addresses - 1]netaddr.Ip, @splat(v4a));
    try testing.expectEqual(@as(usize, 0), selectAddresses(&only4, 1, .ip6));
    try testing.expectEqual(@as(usize, 1), selectAddresses(&only4, 1, .prefer_ip6));
}

test "validDeviceName: 1..15 bytes, no NUL, no slash" {
    try testing.expect(validDeviceName("lo"));
    try testing.expect(validDeviceName("eth0.100"));
    try testing.expect(validDeviceName("123456789012345")); // 15 = IFNAMSIZ - 1
    try testing.expect(!validDeviceName("1234567890123456")); // 16
    try testing.expect(!validDeviceName("")); // empty would UNBIND
    try testing.expect(!validDeviceName("a\x00b"));
    try testing.expect(!validDeviceName("../lo"));
}

test "live: ip_protocol restricts IP literals — an excluded family is an error, no connect" {
    // The listener is up: were the literal attempted, the answer would be `.up`.
    const ln = try listenLoopback(false, 8);
    defer _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));

    var pc: PosixConnector = .{ .resolve = .literal_only, .ip_protocol = .ip6 };
    const out = pc.connector().connect(t, 2 * std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", out.status);
    try testing.expectEqual(@as(?i32, null), out.errno);

    // The allowed family and the preferences still reach the listener.
    for ([_]IpProtocol{ .any, .ip4, .prefer_ip4, .prefer_ip6 }) |p| {
        pc.ip_protocol = p;
        try testing.expectEqual(Status.up, pc.connector().connect(t, 2 * std.time.ns_per_s).status);
    }

    // And the mirror: an IPv6 literal under `.ip4`.
    const t6 = try Target.parse("[::1]:9");
    pc.ip_protocol = .ip4;
    try testing.expectEqual(Status.@"error", pc.connector().connect(t6, 2 * std.time.ns_per_s).status);
}

test "live: source binds the local address — the peer sees 127.0.0.2" {
    const ln = try listenLoopback(false, 8);
    defer _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));

    var pc: PosixConnector = .{ .resolve = .literal_only, .source = .{ .v4 = .{ 127, 0, 0, 2 } } };
    const out = pc.connector().connect(t, 2 * std.time.ns_per_s);
    try testing.expectEqual(Status.up, out.status);

    // The handshake is complete, so the connection is in the accept queue.
    var peer: tl.sockaddr.in = undefined;
    var plen: tl.socklen_t = @sizeOf(tl.sockaddr.in);
    const arc = tl.accept4(ln.fd, @ptrCast(&peer), &plen, tl.SOCK.CLOEXEC);
    try testing.expectEqual(tl.E.SUCCESS, tl.errno(arc));
    defer _ = tl.close(@intCast(arc));
    try testing.expectEqual([4]u8{ 127, 0, 0, 2 }, std.mem.toBytes(peer.addr));
}

test "live: a source of the wrong family or not on this host is an error Result, never a panic" {
    const ln = try listenLoopback(false, 8);
    defer _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));

    // v6 source, v4 target: the family check fires before any syscall.
    var pc: PosixConnector = .{ .resolve = .literal_only, .source = .{ .v6 = @as([15]u8, @splat(0)) ++ [_]u8{1} } };
    var out = pc.connector().connect(t, 2 * std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", out.status);
    try testing.expectEqual(@as(?i32, null), out.errno);

    // 203.0.113.1 (TEST-NET-3) is not assigned here: bind() says EADDRNOTAVAIL.
    pc.source = .{ .v4 = .{ 203, 0, 113, 1 } };
    out = pc.connector().connect(t, 2 * std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", out.status);
    try testing.expectEqual(@as(?i32, @backingInt(tl.E.ADDRNOTAVAIL)), out.errno);
}

test "live: device — lo works, an unknown or malformed name is an error Result" {
    const ln = try listenLoopback(false, 8);
    defer _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));

    var pc: PosixConnector = .{ .resolve = .literal_only, .device = "lo" };
    const lo = pc.connector().connect(t, 2 * std.time.ns_per_s);
    // Before Linux 5.7 SO_BINDTODEVICE needs CAP_NET_RAW; an EPERM is the
    // documented error Result, and then the positive half cannot be shown.
    if (lo.status == .@"error" and lo.errno == @as(?i32, @backingInt(tl.E.PERM)))
        return testkit.skip("SO_BINDTODEVICE needs CAP_NET_RAW on this kernel", .{});
    try testing.expectEqual(Status.up, lo.status);

    // No such interface: the kernel's ENODEV, as a classified error.
    pc.device = "nosuchif0";
    const bad = pc.connector().connect(t, 2 * std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", bad.status);

    // Malformed names never reach the kernel (no errno to carry).
    for ([_][]const u8{ "", "0123456789abcdef", "a/b" }) |name| {
        pc.device = name;
        const o = pc.connector().connect(t, 2 * std.time.ns_per_s);
        try testing.expectEqual(Status.@"error", o.status);
        try testing.expectEqual(@as(?i32, null), o.errno);
    }
}

test "delta audit: Result.addr is set for up and refused only, whatever the connector reports" {
    const a: netaddr.Ip = .{ .v4 = .{ 192, 0, 2, 9 } };
    var scripts = [_]FakeConnector.Script{
        .{ .host = "up", .outcomes = &.{.{ .status = .up, .rtt_ns = 5, .addr = a }} },
        .{ .host = "up-blind", .outcomes = &.{.{ .status = .up, .rtt_ns = 5 }} },
        .{ .host = "refused", .outcomes = &.{.{ .status = .refused, .addr = a }} },
        .{ .host = "timeout", .outcomes = &.{.{ .status = .timeout, .addr = a }} },
        .{ .host = "err", .outcomes = &.{.{ .status = .@"error", .addr = a }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const opts: Options = .{ .connector = fake.connector() };
    try testing.expect(probeTcp(.{ .host = "up", .port = 80 }, opts).addr.?.eql(a));
    try testing.expect(probeTcp(.{ .host = "up-blind", .port = 80 }, opts).addr == null);
    try testing.expect(probeTcp(.{ .host = "refused", .port = 80 }, opts).addr.?.eql(a));
    try testing.expect(probeTcp(.{ .host = "timeout", .port = 80 }, opts).addr == null);
    try testing.expect(probeTcp(.{ .host = "err", .port = 80 }, opts).addr == null);
}

test "delta audit: race addr after a swap-removal, and the first refuser is kept" {
    const ms = FakeSys.ms;
    {
        // 0 is refused at 400 ms and leaves the open set while 1 is still in it:
        // 1 moves into slot 0 and must keep its own address.
        var sys: FakeSys = .{ .plans = &.{
            .{ .pending = .{ .after_ns = 400 * ms, .verdict = .{ .status = .refused, .errno = 111 } } },
            .{ .pending = .{ .after_ns = 350 * ms } },
        } };
        const addrs = fakeAddrs(2);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.time.ns_per_s);
        try testing.expectEqual(Status.up, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[1]));
    }
    {
        // Three in flight, the first fails, the LAST wins (it moves into slot 0).
        var sys: FakeSys = .{ .plans = &.{
            .{ .pending = .{ .after_ns = 600 * ms, .verdict = .{ .status = .@"error", .errno = 101 } } },
            .{ .pending = .{ .after_ns = FakeSys.never } },
            .{ .pending = .{ .after_ns = 300 * ms } },
        } };
        const addrs = fakeAddrs(3);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 2 * std.time.ns_per_s);
        try testing.expectEqual(Status.up, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[2]));
    }
    {
        // A refusal that arrives through poll is remembered; a later synchronous
        // refusal of another address does not replace it; the black hole times out.
        var sys: FakeSys = .{ .plans = &.{
            .{ .pending = .{ .after_ns = 100 * ms, .verdict = .{ .status = .refused, .errno = 111 } } },
            .{ .done = .{ .status = .refused, .errno = 111 } },
            .{ .pending = .{ .after_ns = FakeSys.never } },
        } };
        const addrs = fakeAddrs(3);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 500 * ms);
        try testing.expectEqual(Status.refused, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[0]));
    }
    {
        // Refused first, then a plain error: still refused, still the refuser.
        var sys: FakeSys = .{ .plans = &.{
            .{ .done = .{ .status = .refused, .errno = 111 } },
            .{ .done = .{ .status = .@"error", .errno = 101 } },
        } };
        const addrs = fakeAddrs(2);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 500 * ms);
        try testing.expectEqual(Status.refused, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[0]));
    }
    {
        // A connect decided inside `start` reports its own address.
        var sys: FakeSys = .{ .plans = &.{
            .{ .done = .{ .status = .@"error", .errno = 101 } },
            .{ .done = .{ .status = .up } },
        } };
        const addrs = fakeAddrs(2);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 500 * ms);
        try testing.expectEqual(Status.up, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[1]));
    }
    {
        // Two polled refusals: the one seen first (address 1, at 300 ms) is kept,
        // not the one seen last (address 0, at 400 ms).
        var sys: FakeSys = .{ .plans = &.{
            .{ .pending = .{ .after_ns = 400 * ms, .verdict = .{ .status = .refused, .errno = 111 } } },
            .{ .pending = .{ .after_ns = 50 * ms, .verdict = .{ .status = .refused, .errno = 111 } } },
        } };
        const addrs = fakeAddrs(2);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.time.ns_per_s);
        try testing.expectEqual(Status.refused, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[1]));
    }
    {
        // An error first, then a refusal (both decided inside `start`): the
        // refuser's address, not the first failure's.
        var sys: FakeSys = .{ .plans = &.{
            .{ .done = .{ .status = .@"error", .errno = 101 } },
            .{ .done = .{ .status = .refused, .errno = 111 } },
        } };
        const addrs = fakeAddrs(2);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 500 * ms);
        try testing.expectEqual(Status.refused, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[1]));
    }
    {
        // The same through poll: an error at 100 ms, a refusal at 300 ms.
        var sys: FakeSys = .{ .plans = &.{
            .{ .pending = .{ .after_ns = 100 * ms, .verdict = .{ .status = .@"error", .errno = 101 } } },
            .{ .pending = .{ .after_ns = 300 * ms, .verdict = .{ .status = .refused, .errno = 111 } } },
        } };
        const addrs = fakeAddrs(2);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.time.ns_per_s);
        try testing.expectEqual(Status.refused, r.verdict.status);
        try testing.expect(r.addr.?.eql(addrs[1]));
    }
    {
        // Only errors: nothing answered.
        var sys: FakeSys = .{ .plans = &.{
            .{ .done = .{ .status = .@"error", .errno = 101 } },
            .{ .done = .{ .status = .@"error", .errno = 101 } },
        } };
        const addrs = fakeAddrs(2);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 500 * ms);
        try testing.expectEqual(Status.@"error", r.verdict.status);
        try testing.expect(r.addr == null);
    }
}

test "delta audit: the connectors report the refuser's and the winner's address on loopback" {
    const ln = try listenLoopback(false, 8);
    _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    const lo: netaddr.Ip = .{ .v4 = .{ 127, 0, 0, 1 } };

    var pc: PosixConnector = .{ .resolve = .literal_only };
    const p = pc.connector().connect(t, 5 * std.time.ns_per_s);
    try testing.expectEqual(Status.refused, p.status);
    try testing.expect(p.addr.?.eql(lo));

    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var lc: LiveConnector = .{ .io = threaded.io() };
    const l = lc.connector().connect(t, 5 * std.time.ns_per_s);
    try testing.expectEqual(Status.refused, l.status);
    try testing.expect(l.addr.?.eql(lo));
    // A handshake that completes but over the budget is a timeout: no address.
    const ln2 = try listenLoopback(false, 8);
    defer _ = tl.close(ln2.fd);
    var buf2: [24]u8 = undefined;
    const t2 = try Target.parse(try std.mem.print(&buf2, "127.0.0.1:{d}", .{ln2.port}));
    const slow = lc.connector().connect(t2, 1);
    try testing.expect(slow.status != .up);
    try testing.expect(slow.addr == null);
    // A refusal that is not a refusal carries no address.
    const bad = lc.connector().connect(.{ .host = "127.0.0.1", .port = 0 }, std.time.ns_per_s);
    try testing.expect(bad.status != .up);
    if (bad.status != .refused) try testing.expect(bad.addr == null);
    // A literal that fails to connect without being refused (the limited
    // broadcast address: EACCES, or ENETUNREACH without a route) carries no address.
    const bcast = lc.connector().connect(.{ .host = "255.255.255.255", .port = 9 }, std.time.ns_per_s);
    try testing.expect(bcast.status != .up and bcast.status != .refused);
    try testing.expect(bcast.addr == null);
}

// ── whole-module mutation run: tests for the survivors ───────────

test "mutation: probeTcp drops the rtt of every non-up outcome; max_targets is the largest accepted list" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "slow", .outcomes = &.{.{ .status = .timeout, .rtt_ns = 999 }} },
        .{ .host = "ref", .outcomes = &.{.{ .status = .refused, .rtt_ns = 999 }} },
        .{ .host = "err", .outcomes = &.{.{ .status = .@"error", .rtt_ns = 999 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const opts: Options = .{ .connector = fake.connector() };
    // A connector may keep the rtt of a budget miss (LiveConnector does); the
    // prober's Result carries an rtt for `.up` only.
    for ([_][]const u8{ "slow", "ref", "err" }) |h| {
        try testing.expectEqual(@as(?u64, null), probeTcp(.{ .host = h, .port = 1 }, opts).rtt_ns);
    }
    const one = [_]Target{.{ .host = "slow", .port = 1 }};
    const rs = try probeMany(testing.allocator, &one, .{ .connector = fake.connector(), .max_targets = 1 });
    freeResults(testing.allocator, rs);
}

test "mutation: probeMany frees everything on an allocation failure at any step; a failed handle array runs inline" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "a", .outcomes = &.{.{ .status = .up, .rtt_ns = 5 }} },
    };
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
    const targets = [_]Target{ .{ .host = "a", .port = 1 }, .{ .host = "a", .port = 2 }, .{ .host = "a", .port = 3 } };
    // Allocation 0 is the results array, 1..3 the sample slice of each target.
    // A leak is reported by `testing.allocator` when the test ends.
    for (0..4) |k| {
        var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = k });
        try testing.expectError(error.OutOfMemory, probeMany(fa.allocator(), &targets, .{
            .connector = fake.connector(),
            .max_concurrent = 1,
        }));
    }
    // Allocation 4 is the thread-handle array: its failure is not an error, the
    // calling thread runs every target.
    var fa = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 4 });
    const before = fake.total_calls.load(.monotonic);
    const rs = try probeMany(fa.allocator(), &targets, .{ .connector = fake.connector(), .max_concurrent = 3 });
    defer freeResults(fa.allocator(), rs);
    try testing.expect(fa.has_induced_failure);
    try testing.expectEqual(@as(u32, 3), fake.total_calls.load(.monotonic) - before);
    for (rs) |r| try testing.expectEqual(Status.up, r.samples[0].kind);
}

test "mutation: probeMany's calling thread is a worker -- max_concurrent connects can all be in flight" {
    var scripts = [_]FakeConnector.Script{
        .{ .host = "a", .outcomes = &.{.{ .status = .up, .rtt_ns = 1 }} },
    };
    // Every connect holds until four are inside at once: reached only if the
    // calling thread works beside the three helpers.
    var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0, .hold_until_in_flight = 4, .hold_budget = 4_000_000 };
    const targets: [4]Target = @splat(.{ .host = "a", .port = 1 });
    const rs = try probeMany(testing.allocator, &targets, .{ .connector = fake.connector(), .max_concurrent = 4 });
    defer freeResults(testing.allocator, rs);
    try testing.expectEqual(@as(u32, 4), fake.max_in_flight.load(.acquire));
}

test "mutation: VerdictFold -- up after a timeout is up, a timeout keeps its errno" {
    const F = PosixConnector.VerdictFold;
    const V = PosixConnector.Verdict;
    const etimedout: i32 = @backingInt(std.os.linux.E.TIMEDOUT);
    {
        var f: F = .{};
        try testing.expect(!f.add(V{ .status = .timeout }));
        try testing.expect(f.add(V{ .status = .up }));
        try testing.expectEqual(Status.up, f.result().status);
    }
    {
        // A per-address timeout with its errno, then a later error.
        var f: F = .{};
        _ = f.add(V{ .status = .timeout, .errno = etimedout });
        try testing.expectEqual(@as(?i32, etimedout), f.result().errno);
        try testing.expectEqual(Status.timeout, f.result().status);
    }
    {
        // The budget running out over a failed address keeps that address's errno.
        var f: F = .{};
        _ = f.add(V{ .status = .@"error", .errno = 113 });
        f.budgetGone();
        try testing.expectEqual(Status.timeout, f.result().status);
        try testing.expectEqual(@as(?i32, 113), f.result().errno);
    }
}

test "race (scripted): saturating arithmetic near the top of the clock; budget 0 polls without a timeout" {
    const ms = FakeSys.ms;
    // maxInt budget on a clock reading 1 s: `t0 + budget` must saturate, not wrap
    // to a deadline already in the past.
    {
        var sys: FakeSys = .{ .plans = &.{.{ .pending = .{ .after_ns = 5 * ms } }} };
        const addrs = fakeAddrs(1);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.math.maxInt(u64));
        try testing.expectEqual(Status.up, r.verdict.status);
        try testing.expectEqual(@as(?u64, 5 * ms), r.connect_ns);
    }
    // A clock 10 ms below maxInt: the next-start time `now + 250 ms` saturates.
    {
        var sys: FakeSys = .{ .clock = std.math.maxInt(u64) - 10 * ms, .plans = &.{.{ .pending = .{ .after_ns = 5 * ms } }} };
        const addrs = fakeAddrs(1);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 0);
        try testing.expectEqual(Status.up, r.verdict.status);
        try testing.expectEqual(@as(?u64, 5 * ms), r.connect_ns);
    }
    // Budget 0 = no budget: poll with -1 (wait for the handshake), never 0.
    {
        var sys: FakeSys = .{ .plans = &.{.{ .pending = .{ .after_ns = 5 * ms } }} };
        const addrs = fakeAddrs(1);
        const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 0);
        try testing.expectEqual(Status.up, r.verdict.status);
        try testing.expectEqual(@as(i32, -1), sys.last_wait_ms);
    }
}

test "race (scripted): a connect decided inside start reports a connect time of zero and its own address" {
    var sys: FakeSys = .{ .plans = &.{.{ .done = .{ .status = .up } }} };
    const addrs = fakeAddrs(1);
    const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, std.time.ns_per_s);
    try testing.expectEqual(Status.up, r.verdict.status);
    try testing.expectEqual(@as(?u64, 0), r.connect_ns); // not the absolute clock reading
    try testing.expect(r.addr.?.eql(addrs[0]));
}

test "race (scripted): a failing poll is the verdict, with its errno, and the descriptor is closed" {
    const ms = FakeSys.ms;
    var sys: FakeSys = .{
        .plans = &.{.{ .pending = .{ .after_ns = FakeSys.never } }},
        .poll_err = .INVAL,
    };
    const addrs = fakeAddrs(1);
    const r = PosixConnector.connectRaceWith(FakeSys, &sys, &addrs, 1, 500 * ms);
    try testing.expectEqual(Status.@"error", r.verdict.status);
    try testing.expectEqual(@as(?i32, @backingInt(tl.E.INVAL)), r.verdict.errno);
    try testing.expectEqual(@as(usize, 1), sys.closes);
}

test "PosixConnector: an excluded family is an error before the budget is looked at; a spent budget keeps its rtt" {
    const ln = try listenLoopback(false, 8);
    _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t4 = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    // 1 ns of budget is gone by the time the literal is parsed, but a literal
    // of the excluded family has no usable address: an `.error`, not a
    // `.timeout` (the no-address guard comes first).
    var pc: PosixConnector = .{ .resolve = .literal_only, .ip_protocol = .ip6 };
    const out = pc.connector().connect(t4, 1);
    try testing.expectEqual(Status.@"error", out.status);
    try testing.expectEqual(@as(?i32, null), out.errno);
    // And the budget miss of a usable address reports how long it took.
    pc.ip_protocol = .any;
    const miss = pc.connector().connect(t4, 1);
    try testing.expectEqual(Status.timeout, miss.status);
    try testing.expect(miss.rtt_ns != null);
}

test "live: a black-holed attempt that ends on the budget reports how long it took" {
    var bh = try BlackHole.init();
    defer bh.deinit();
    var buf: [24]u8 = undefined;
    const t = try bh.target(&buf);
    var pc: PosixConnector = .{ .resolve = .literal_only };
    const out = pc.connector().connect(t, 100 * std.time.ns_per_ms);
    try testing.expectEqual(Status.timeout, out.status);
    try testing.expect(out.rtt_ns.? >= 90 * std.time.ns_per_ms);
    try testing.expect(out.rtt_ns.? < 5 * std.time.ns_per_s);
}

test "live: startAttempt opens a non-blocking, close-on-exec socket" {
    var bh = try BlackHole.init();
    defer bh.deinit();
    const st = PosixConnector.startAttempt(.{ .v4 = .{ 127, 0, 0, 1 } }, bh.port, null, null);
    const fd = switch (st) {
        .pending => |fd| fd,
        .done => return testkit.skip("the black hole did not leave the connect pending", .{}),
    };
    defer _ = tl.close(fd);
    const fl = tl.fcntl(fd, tl.F.GETFL, 0);
    try testing.expect(fl & tl.SOCK.NONBLOCK != 0);
    const fdfl = tl.fcntl(fd, tl.F.GETFD, 0);
    try testing.expect(fdfl & tl.FD_CLOEXEC != 0);
}

test "live: startAttempt carries the errno when socket() itself fails" {
    const L = try lowestFreeFd();
    var orig: tl.rlimit = undefined;
    if (tl.errno(tl.getrlimit(.NOFILE, &orig)) != .SUCCESS) return testkit.skip("getrlimit failed", .{});
    if (orig.cur <= @as(u64, @intCast(L))) return testkit.skip("descriptor limit already reached", .{});
    // Descriptors numbered >= the soft limit cannot be opened: the next one is `L`.
    var lim = orig;
    lim.cur = @intCast(L);
    if (tl.errno(tl.setrlimit(.NOFILE, &lim)) != .SUCCESS) return testkit.skip("setrlimit failed", .{});
    const st = PosixConnector.startAttempt(.{ .v4 = .{ 127, 0, 0, 1 } }, 1, null, null);
    _ = tl.setrlimit(.NOFILE, &orig);
    switch (st) {
        .done => |v| {
            try testing.expectEqual(Status.@"error", v.status);
            try testing.expectEqual(@as(?i32, @backingInt(tl.E.MFILE)), v.errno);
        },
        .pending => |fd| {
            _ = tl.close(fd);
            return error.TestUnexpectedResult;
        },
    }
}

test "live: attempts that fail before the connect do not leak a descriptor" {
    const ln = try listenLoopback(false, 8);
    defer _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    var bind_fail: PosixConnector = .{ .resolve = .literal_only, .source = .{ .v4 = .{ 203, 0, 113, 1 } } };
    var dev_fail: PosixConnector = .{ .resolve = .literal_only, .device = "nosuchif0" };
    _ = bind_fail.connector().connect(t, std.time.ns_per_s);
    _ = dev_fail.connector().connect(t, std.time.ns_per_s);
    const before = try lowestFreeFd();
    for (0..12) |_| {
        try testing.expectEqual(Status.@"error", bind_fail.connector().connect(t, std.time.ns_per_s).status);
        try testing.expectEqual(Status.@"error", dev_fail.connector().connect(t, std.time.ns_per_s).status);
    }
    try testing.expectEqual(before, try lowestFreeFd());
}

test "live: an unknown device name carries the kernel's errno; a synchronous connect failure carries its errno" {
    const ln = try listenLoopback(false, 8);
    defer _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    var pc: PosixConnector = .{ .resolve = .literal_only, .device = "nosuchif0" };
    const bad = pc.connector().connect(t, std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", bad.status);
    // ENODEV; before Linux 5.7 the unprivileged call is refused with EPERM first.
    const e = bad.errno orelse return error.TestUnexpectedResult;
    try testing.expect(e == @backingInt(tl.E.NODEV) or e == @backingInt(tl.E.PERM));

    // The limited broadcast address fails inside connect() (ENETUNREACH, or
    // EACCES with a route): an error with its errno, not a bare error.
    var pc2: PosixConnector = .{ .resolve = .literal_only };
    const bcast = pc2.connector().connect(.{ .host = "255.255.255.255", .port = 9 }, std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", bcast.status);
    try testing.expect(bcast.errno != null);
    try testing.expect(bcast.addr == null);
}

test "finishAttempt: POLLNVAL, an unreadable SO_ERROR and a hang-up without a completed handshake are errors" {
    const rc = tl.socket(tl.AF.INET, tl.SOCK.STREAM | tl.SOCK.NONBLOCK | tl.SOCK.CLOEXEC, 0);
    try testing.expect(tl.errno(rc) == .SUCCESS);
    const fd: i32 = @intCast(rc);
    defer _ = tl.close(fd);
    // POLLNVAL wins even when the socket looks writable.
    const nval = PosixConnector.finishAttempt(fd, tl.POLL.NVAL | tl.POLL.OUT);
    try testing.expectEqual(Status.@"error", nval.status);
    // No pending error and no POLLOUT: POLLHUP alone is not a handshake.
    const hup = PosixConnector.finishAttempt(fd, tl.POLL.HUP);
    try testing.expectEqual(Status.@"error", hup.status);
    // POLLOUT with no pending error is the success the poll loop waits for.
    try testing.expectEqual(Status.up, PosixConnector.finishAttempt(fd, tl.POLL.OUT).status);
    // getsockopt failing (bad descriptor) is an error carrying EBADF, whatever the revents say.
    const bad = PosixConnector.finishAttempt(-1, tl.POLL.OUT);
    try testing.expectEqual(Status.@"error", bad.status);
    try testing.expectEqual(@as(?i32, @backingInt(tl.E.BADF)), bad.errno);
}

test "live: a literal's family must match the policy before the attempt; an invalid host name is an error, not a cancelation" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var pc: PosixConnector = .{ .io = threaded.io(), .resolve = .system };
    const out = pc.connector().connect(.{ .host = "not a host name", .port = 80 }, std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", out.status);
    const name300: [300]u8 = @splat('a');
    const long = pc.connector().connect(.{ .host = &name300, .port = 80 }, std.time.ns_per_s);
    try testing.expectEqual(Status.@"error", long.status);
}

const RearmResult = struct { r: TargetResult, rearmed: bool };

/// `probeTargetTask` that also reports whether the cancelation is still armed
/// when the run is over (a connector or sleeper that swallowed it says no).
fn probeTargetRearmTask(io: std.Io, target: Target, opts: Options, block_first: bool) Allocator.Error!RearmResult {
    if (block_first) io.sleep(.fromSeconds(10), .awake) catch io.recancel();
    const r = try probeTarget(testing.allocator, target, opts);
    const rearmed = if (io.checkCancel()) |_| false else |_| true;
    return .{ .r = r, .rearmed = rearmed };
}

test "cancel: a canceled .system lookup and a canceled interval sleep leave the cancelation armed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var pc: PosixConnector = .{ .io = io, .resolve = .system };
        const opts: Options = .{ .connector = pc.connector(), .count = 2 };
        var fut = io.concurrent(probeTargetRearmTask, .{ io, Target{ .host = "localhost", .port = 1 }, opts, true }) catch
            return error.SkipZigTest;
        sleepMs(50);
        const res = try fut.cancel(io);
        defer res.r.deinit(testing.allocator);
        try testing.expectEqual(Status.canceled, res.r.samples[0].kind);
        try testing.expect(res.rearmed);
    }
    {
        var scripts = [_]FakeConnector.Script{
            .{ .host = "svc", .outcomes = &.{.{ .status = .up, .rtt_ns = 7 }} },
        };
        var fake: FakeConnector = .{ .scripts = &scripts, .spins = 0 };
        var sl: IoSleeper = .{ .io = io };
        const opts: Options = .{
            .connector = fake.connector(),
            .count = 5,
            .interval = .{ .ms = 10_000, .sleeper = sl.sleeper() },
        };
        var fut = io.concurrent(probeTargetRearmTask, .{ io, Target{ .host = "svc", .port = 1 }, opts, false }) catch
            return error.SkipZigTest;
        sleepMs(100);
        const res = try fut.cancel(io);
        defer res.r.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 4), res.r.canceledCount());
        try testing.expect(res.rearmed);
    }
}

test "live: LiveConnector closes the stream of every successful connect" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var lc: LiveConnector = .{ .io = threaded.io() };
    const ln = try listenLoopback(false, 64);
    defer _ = tl.close(ln.fd);
    var buf: [24]u8 = undefined;
    const t = try Target.parse(try std.mem.print(&buf, "127.0.0.1:{d}", .{ln.port}));
    try testing.expectEqual(Status.up, lc.connector().connect(t, 5 * std.time.ns_per_s).status);
    const before = try lowestFreeFd();
    for (0..12) |_| try testing.expectEqual(Status.up, lc.connector().connect(t, 5 * std.time.ns_per_s).status);
    try testing.expectEqual(before, try lowestFreeFd());
}

test "PosixConnector: a socket connected to itself is a refused port, not an open one" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const sock_rc = tl.socket(tl.AF.INET, tl.SOCK.STREAM | tl.SOCK.CLOEXEC, 0);
    try testing.expectEqual(.SUCCESS, tl.errno(sock_rc));
    const fd: i32 = @intCast(sock_rc);
    defer _ = tl.close(fd);
    var sa: tl.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, 1 }) };
    try testing.expectEqual(.SUCCESS, tl.errno(tl.bind(fd, @ptrCast(&sa), @sizeOf(tl.sockaddr.in))));
    var alen: tl.socklen_t = @sizeOf(tl.sockaddr.in);
    try testing.expectEqual(.SUCCESS, tl.errno(tl.getsockname(fd, @ptrCast(&sa), &alen)));
    // No listen(): the handshake completes against the socket itself.
    try testing.expectEqual(.SUCCESS, tl.errno(tl.connect(fd, @ptrCast(&sa), @sizeOf(tl.sockaddr.in))));
    const v = PosixConnector.finishAttempt(fd, tl.POLL.OUT);
    try testing.expectEqual(Status.refused, v.status);
    try testing.expectEqual(@as(?i32, @backingInt(tl.E.CONNREFUSED)), v.errno);
}

test "selfConnected: only a connect that met itself, both the address and the port equal" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const S = struct {
        /// A blocking stream socket bound to `addr`; `addr` gets the port.
        fn bound(comptime A: type, addr: *A) !i32 {
            const rc = linux.socket(addr.family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
            if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
            const fd: i32 = @intCast(rc);
            errdefer _ = linux.close(fd);
            var len: linux.socklen_t = @sizeOf(A);
            if (linux.errno(linux.bind(fd, @ptrCast(addr), len)) != .SUCCESS) return error.SkipZigTest;
            if (linux.errno(linux.getsockname(fd, @ptrCast(addr), &len)) != .SUCCESS) return error.SkipZigTest;
            return fd;
        }

        /// `from` to `to` on one port: itself when they are one address.
        fn check(comptime A: type, from: A, to: A) !void {
            var there = to;
            const listener = try bound(A, &there);
            defer _ = linux.close(listener);
            if (std.mem.eql(u8, std.mem.asBytes(&from), std.mem.asBytes(&to))) {
                // Not listening: the connect can only meet itself.
                try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(listener, @ptrCast(&there), @sizeOf(A))));
                try testing.expect(PosixConnector.selfConnected(listener));
                return;
            }
            try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.listen(listener, 1)));
            var here = from;
            here.port = there.port;
            const client = try bound(A, &here);
            defer _ = linux.close(client);
            try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(client, @ptrCast(&there), @sizeOf(A))));
            try testing.expect(!PosixConnector.selfConnected(client));
        }
    };
    const In = linux.sockaddr.in;
    const In6 = linux.sockaddr.in6;
    const v4 = struct {
        fn of(last: u8) In {
            return .{ .port = 0, .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, last }) };
        }
    };
    const mapped = struct {
        fn of(last: u8) In6 {
            return .{ .port = 0, .flowinfo = 0, .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, last }, .scope_id = 0 };
        }
    };
    try S.check(In, v4.of(1), v4.of(1));
    try S.check(In, v4.of(1), v4.of(2));
    try S.check(In6, mapped.of(1), mapped.of(1));
    try S.check(In6, mapped.of(1), mapped.of(2));
}
