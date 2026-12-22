// SPDX-License-Identifier: MIT
//! liveness-hyst — BFD-like link-liveness estimator with hysteresis.
//!
//! Built for an encrypted L2VPN fabric over WireGuard:
//! WireGuard has no fast liveness and internet paths (LTE/satellite) flap, so a naive
//! BFD timer turns a degraded link into fabric-wide oscillation. This estimator combines
//! echo-probe timing with jitter/loss statistics (`latency-stats`) and Babel-style metric
//! smoothing as an *input filter* to the link-state metric: fast detection (bounded
//! latency) without flap-driven churn. Scored against a replayable trace corpus in
//! `netsim` for detection-latency vs spurious-failover trade-off.
//!
//! This file is the fully-built shell: the `Estimator` type (probe ingestion, cumulative
//! `latency-stats` accumulation, a fixed-capacity recent-probe ring, verdict accessors).
//! The trace corpus lives in `trace.zig`; the scoring + property harness lives in
//! `scoring.zig` and `property.zig`. The ONE irreducible piece — the hysteresis decision
//! itself (combine probe timing + jitter/loss into an up/suspect/down verdict + a smoothed
//! metric, with asymmetric thresholds/damping) — is `core.decide` (`src/core.zig`), which
//! also documents the adjudicated monotonicity contract: order paths by `pathCost()`
//! (monotone), treat `state()` as the damped transition-timing signal.
//!
//! `pathCost()` combines the smoothed loss with the smoothed RTT (and, opt-in,
//! jitter) per `Config.path_cost`; `Selector` picks among several paths with
//! margin + hold hysteresis. Both live in `cost.zig`.

const std = @import("std");
const netsim = @import("netsim");
const latency_stats = @import("latency-stats");
const core = @import("core.zig");
const cost = @import("cost.zig");

pub const PathCostConfig = cost.PathCostConfig;
pub const CostInputs = cost.CostInputs;
pub const CostFn = cost.CostFn;
pub const defaultCost = cost.defaultCost;
pub const lossOnlyCost = cost.lossOnlyCost;
pub const rttPenalty = cost.rttPenalty;
pub const jitterPenalty = cost.jitterPenalty;
pub const Selector = cost.Selector;
pub const SelectorConfig = cost.SelectorConfig;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "BFD-like link-liveness estimator with EWMA hysteresis — echo-probe timing + jitter/loss stats, Babel-style metric smoothing; fast detection without flap-driven oscillation",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .single_owner,
    .model_after = "BFD (RFC 5880) liveness + Babel-style metric hysteresis",
    .deps = .{ "netsim", "latency-stats" },
};

/// Simulated time, in abstract ticks — the same unit as `netsim.Time` (the trace
/// corpus drives an `Estimator` directly off a `netsim.Sim`'s clock). The Estimator
/// never reads a wall clock; every `now` is caller-supplied. Convention adopted by
/// this module's trace corpus and scoring harness (see `trace.zig` / `scoring.zig`):
/// **1 tick = 1 millisecond**, so the ≤1.5s detection-latency target is literally
/// 1500 ticks and "a simulated week" is 604_800_000 ticks — the Estimator itself is
/// agnostic to what a tick means.
pub const Time = netsim.Time;

/// The liveness verdict. `rank()` gives the informal "up-ness" order
/// (`up` > `suspect` > `down`) for tests and display, but it is NOT monotone in
/// stream quality inside {`.suspect`, `.down`} (a degraded-but-usable link is
/// deliberately harder to fail over than a clean one — see `core.decide`'s
/// contract) and MUST NOT be used to order paths for forwarding preference —
/// use `Estimator.pathCost()` for that.
pub const LinkState = enum {
    up,
    suspect,
    down,

    /// `up` = 2 (most "up"), `down` = 0 (least "up"). Display/test ordering
    /// only — see the type doc for why this is not a forwarding-preference key.
    pub fn rank(self: LinkState) u8 {
        return switch (self) {
            .down => 0,
            .suspect => 1,
            .up => 2,
        };
    }
};

/// Hysteresis knobs. All fields here are consumed entirely by `core.decide` — this
/// struct just declares and documents the shape of the tuning surface; the semantics
/// (how a threshold is actually applied) are the hysteresis core's (`core.zig`) to define.
pub const Config = struct {
    /// Nominal echo-probe cadence the caller intends to drive `onProbeReply` /
    /// `onProbeTimeout` at. The Estimator does not schedule probes itself (the
    /// caller's clock drives it) — this is a hint the hysteresis core may use to
    /// interpret the threshold fields below in probe-count-equivalent terms.
    probe_interval: Time = 200,

    /// Target maximum time (same unit as `Time`) to declare `.down` after a
    /// genuine, sustained failure begins. Ties to this module's scoring-harness
    /// bound (`scoring.DETECTION_LATENCY_TARGET`).
    down_threshold: Time = 1500,

    /// Minimum sustained good-probe evidence required to climb back from
    /// `.suspect` / `.down` to `.up` — the "slow to trust recovery" half of the
    /// asymmetric hysteresis: a flapping link must not oscillate the verdict as
    /// fast as it oscillates itself.
    up_threshold: Time = 5000,

    /// EWMA smoothing weight in (0, 1] for the Babel-style smoothed link metric
    /// (input filter): smaller = more damping, larger = more reactive.
    metric_smoothing: f64 = 0.25,

    /// Loss fraction (0..1, as read from the internal `latency_stats.Accumulator`)
    /// above which a link should be treated as merely "degraded" rather than
    /// failed — the boundary the flap-damping logic must respect so a
    /// merely-lossy-but-usable link is not flushed to `.down`.
    degraded_loss_threshold: f64 = 0.30,

    /// How `Estimator.pathCost()` combines smoothed loss, RTT and jitter —
    /// see `PathCostConfig` and `cost.zig`'s module doc. Does not affect
    /// `state()` or `metric()`.
    path_cost: PathCostConfig = .{},
};

/// A liveness verdict at a point in time.
pub const Verdict = struct {
    state: LinkState = .up,
    /// Smoothed link metric (Babel-style input-filter output): an EWMA of
    /// per-probe loss cost in [0, 1], lower is better. The loss input of
    /// `Estimator.pathCost`.
    metric: f64 = 0,
    /// Smoothed RTT (same EWMA weight as `metric`): replies clamped at
    /// `Config.path_cost.rtt_max`, timeouts counted as `rtt_max`, seeded by
    /// the first probe. 0 before any probe. The RTT input of `pathCost`.
    srtt: f64 = 0,
    /// Caller-clock time of the most recent state transition (dwell-time /
    /// anti-flap accounting, if a caller wants it).
    since: Time = 0,
};

/// One probe outcome, as stored in the Estimator's bounded recent-probe ring.
pub const Probe = struct {
    at: Time,
    /// RTT of a reply, or `null` for an unanswered probe (timeout).
    rtt: ?Time,
};

/// Fixed capacity of `Estimator.history`. Bounded by construction — the
/// Estimator's memory footprint does not grow with the length of the probe
/// stream (see `property.zig`'s bounded-memory test). 64 gives the hysteresis core a
/// hysteresis window of many probe intervals without needing an allocator.
pub const history_capacity: usize = 64;

/// Ingests per-probe observations on a caller-supplied clock and exposes the
/// current liveness verdict. All bookkeeping in THIS type is mechanical (stats
/// accumulation, ring-buffer history, consecutive-timeout streak); the actual
/// up/suspect/down decision + metric smoothing is delegated to `core.decide` —
/// see that function's doc for the design contract it must satisfy.
pub const Estimator = struct {
    cfg: Config,
    /// Cumulative RTT/jitter/loss statistics since `init` (see `latency-stats`);
    /// read via `snapshot()`. The hysteresis core may also read this directly.
    stats: latency_stats.Accumulator = latency_stats.Accumulator.init(),
    /// The current (and, between calls, the previous — see `core.decide`'s doc)
    /// verdict. This is the ONLY place damping/smoothing state may persist
    /// between probe events.
    verdict: Verdict = .{},
    /// Recent-probe ring buffer, fixed capacity — see `recentProbes`.
    history: [history_capacity]Probe = undefined,
    history_len: usize = 0,
    history_head: usize = 0,
    /// Consecutive unanswered probes since the last reply (resets to 0 on any
    /// reply) — mechanical bookkeeping the hysteresis core may use directly instead
    /// of re-deriving it from `history`.
    consecutive_timeouts: u32 = 0,
    /// Total probes observed (replies + timeouts).
    probes_total: u64 = 0,

    pub fn init(cfg: Config) Estimator {
        return .{ .cfg = cfg };
    }

    /// Record a reply with round-trip time `rtt` at caller-clock `now`.
    pub fn onProbeReply(self: *Estimator, now: Time, rtt: Time) void {
        self.stats.addSample(rtt);
        self.pushHistory(.{ .at = now, .rtt = rtt });
        self.consecutive_timeouts = 0;
        self.probes_total += 1;
        self.verdict = core.decide(self, now);
    }

    /// Record an unanswered probe (timeout) at caller-clock `now`.
    pub fn onProbeTimeout(self: *Estimator, now: Time) void {
        self.stats.addLoss();
        self.pushHistory(.{ .at = now, .rtt = null });
        self.consecutive_timeouts += 1;
        self.probes_total += 1;
        self.verdict = core.decide(self, now);
    }

    /// The current up/suspect/down verdict.
    pub fn state(self: *const Estimator) LinkState {
        return self.verdict.state;
    }

    /// The current smoothed link metric (EWMA loss cost in [0, 1]; lower is
    /// better — see `core.decide`). Loss only; order paths by `pathCost()`.
    pub fn metric(self: *const Estimator) f64 {
        return self.verdict.metric;
    }

    /// The MONOTONE failover-ordering key: when choosing which of several
    /// paths to prefer for forwarding, order by ascending `pathCost()` (lower
    /// = better), NOT by `state().rank()`. Contract (enforced by
    /// `property.zig`): for two estimators fed paired probe streams where one
    /// stream is pointwise worse-or-equal (every reply as slow or slower, or
    /// degraded to a timeout; every timeout kept), the worse stream's
    /// `pathCost()` is never lower — so a strictly-worse path is never
    /// strictly preferred. `state()` deliberately does NOT have this property
    /// inside {`.suspect`, `.down`} (anti-flap damping — see `core.decide`'s
    /// adjudicated contract), which is exactly why forwarding preference must
    /// key off this cost instead.
    ///
    /// The value is `Config.path_cost.cost_fn` (default `defaultCost`) applied
    /// to `costInputs()`: ETX − 1 of the smoothed loss plus a Babel-style
    /// (RFC 9616) RTT penalty, in nominal link costs — 0 for a clean path at
    /// or under `rtt_min`. The monotone contract holds for the default and for
    /// any `cost_fn` non-decreasing in loss and RTT with `jitter_weight = 0`.
    /// To pick among paths without flapping use `Selector`, which adds the
    /// margin + hold hysteresis this value deliberately does not carry.
    pub fn pathCost(self: *const Estimator) f64 {
        const pc = self.cfg.path_cost;
        const f = pc.cost_fn orelse &defaultCost;
        return f(self.costInputs(), pc);
    }

    /// The smoothed inputs `pathCost()` is computed from.
    pub fn costInputs(self: *const Estimator) CostInputs {
        return .{
            .loss = self.verdict.metric,
            .srtt = self.verdict.srtt,
            .jitter = self.stats.snapshot().jitter_ns,
            .state = self.verdict.state,
        };
    }

    /// Smoothed RTT in ticks — see `Verdict.srtt`.
    pub fn smoothedRtt(self: *const Estimator) f64 {
        return self.verdict.srtt;
    }

    /// Snapshot of the cumulative RTT/jitter/loss statistics.
    pub fn snapshot(self: *const Estimator) latency_stats.Stats {
        return self.stats.snapshot();
    }

    /// Copy up to `out.len` of the most recent probes, oldest first, into `out`.
    /// Returns the number written (`<= history_capacity`, `<= out.len`).
    pub fn recentProbes(self: *const Estimator, out: []Probe) usize {
        const n = @min(self.history_len, out.len);
        var i: usize = 0;
        while (i < n) : (i += 1) {
            const idx = (self.history_head + history_capacity - n + i) % history_capacity;
            out[i] = self.history[idx];
        }
        return n;
    }

    fn pushHistory(self: *Estimator, p: Probe) void {
        self.history[self.history_head] = p;
        self.history_head = (self.history_head + 1) % history_capacity;
        if (self.history_len < history_capacity) self.history_len += 1;
    }
};

// ── smoke: the shell works WITHOUT ever touching the hysteresis core ─────────────

test "sweep: a threshold at the end of the range, and a clock that runs backwards" {
    var est = Estimator.init(.{ .down_threshold = std.math.maxInt(Time), .up_threshold = std.math.maxInt(Time) });
    est.onProbeReply(1000, 10);
    est.onProbeTimeout(500); // earlier than the reply
    est.onProbeTimeout(400);
    try std.testing.expect(est.state() != .down); // the silence floor is never reached
    est.onProbeReply(300, 10);
    try std.testing.expect(est.state() == .suspect);
}

test "sweep: the silence floor is two thirds of the down threshold" {
    // floor(2 * 11 / 3) == 7: not silent at 6 ticks, silent at 7.
    const cases = [_]struct { now: Time, down: bool }{ .{ .now = 6, .down = false }, .{ .now = 7, .down = true } };
    for (cases) |c| {
        var est = Estimator.init(.{ .down_threshold = 11, .metric_smoothing = 1.0, .degraded_loss_threshold = 1.0 });
        est.onProbeReply(0, 1);
        est.onProbeTimeout(1);
        est.onProbeTimeout(c.now);
        try std.testing.expectEqual(c.down, est.state() == .down);
    }
}

test "sweep: a negative or NaN max_loss does not assert" {
    const in: CostInputs = .{ .loss = 0.5, .srtt = 0, .jitter = 0, .state = .up };
    try std.testing.expectEqual(@as(f64, 0), defaultCost(in, .{ .max_loss = -1 }));
    try std.testing.expectEqual(@as(f64, 0), defaultCost(in, .{ .max_loss = std.math.nan(f64) }));
}

test "smoke: Estimator constructs with defaults and starts .up with no history" {
    const est = Estimator.init(.{});
    try std.testing.expectEqual(LinkState.up, est.state());
    try std.testing.expectApproxEqAbs(@as(f64, 0), est.metric(), 1e-9);
    try std.testing.expectEqual(@as(u64, 0), est.probes_total);
    var buf: [4]Probe = undefined;
    try std.testing.expectEqual(@as(usize, 0), est.recentProbes(&buf));
    const s = est.snapshot();
    try std.testing.expectEqual(@as(u64, 0), s.sent);
    try std.testing.expectEqual(@as(u64, 0), s.received);
}

test "recentProbes: returns the most recent probes, oldest-first, across a wraparound" {
    var est = Estimator.init(.{});
    // Push more than history_capacity so the ring wraps at least once, then
    // request fewer than the full window: `recentProbes` must hand back
    // exactly the LAST `out.len` probes, oldest-first, not an off-by-one
    // rotation of them.
    const total = history_capacity + 5;
    var i: Time = 0;
    while (i < total) : (i += 1) {
        est.onProbeReply(i, 20);
    }
    var buf: [10]Probe = undefined;
    const n = est.recentProbes(&buf);
    try std.testing.expectEqual(@as(usize, 10), n);
    var j: usize = 0;
    while (j < 10) : (j += 1) {
        // The most recent probe was fed at `at == total - 1`; the window of
        // the last 10 is oldest-first, so buf[j].at == total - 10 + j.
        try std.testing.expectEqual(@as(Time, total - 10 + j), buf[j].at);
    }
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("core.zig");
    _ = @import("cost.zig");
    _ = @import("trace.zig");
    _ = @import("scoring.zig");
    _ = @import("property.zig");
}
