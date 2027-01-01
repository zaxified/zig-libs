// SPDX-License-Identifier: MIT

//! BBR version 3 (draft-ietf-ccwg-bbr), ported from ngtcp2 1.27 (`ngtcp2_bbr.c`, `ngtcp2_wf.c`,
//! `ngtcp2_pcg.c`; MIT, the notices are in the module's NOTICE): constants, state machine and
//! arithmetic are the same, so that the two can be held against each other (`tools/ngtcp2-bbr`).
//!
//! CUBIC fills the queue of the bottleneck until a packet is dropped and takes that as its signal.
//! BBR keeps a model of the path instead: the highest rate at which it has seen data delivered
//! (`max_bw`, from `delivery_rate`) and the shortest round trip (`min_rtt`). It paces at that rate
//! and keeps about two round trips of it in flight. To learn whether the path has changed it leaves
//! the model on purpose, in turns: a quarter faster for a round trip to see whether more goes
//! through (ProbeBW up), slower to empty what that queued (down), then at the rate itself (cruise);
//! and every ten seconds, unless a shorter round trip showed by itself, down to half a round trip's
//! worth for 200 ms to see the round trip without its own queue (ProbeRTT). Loss is a signal too,
//! but a bounded one: more than 2 % of a flight lost says that so much in flight is too much
//! (`inflight_longterm`), and a round trip with loss lowers what the next ones may use to 70 %
//! (`bw_shortterm`, `inflight_shortterm`) until the next probe.
//!
//! One thing here is not ngtcp2's: with `congestion.Marks.l4s` (`Model.by_share`) a CE mark bounds
//! nothing by itself. The marks of a round trip are counted against the packets the peer counted
//! (`onCounts`), and when a round trip begins the bound on what may be in flight falls by a third
//! of their smoothed share (`roundOfMarks`): a queue that marks from a millisecond of waiting marks
//! often, and each mark says little. Where the queue turns out to be a classic one (`classic_queue`), each
//! mark is answered as without the option. Off, the model is ngtcp2's to the octet.
//!
//! The state is 536 octets, and a connection has it only when it runs BBR: `Bbr`, the arm of
//! `congestion.Controller`, is a window and a pointer.

const std = @import("std");
const types = @import("types.zig");
const congestion = @import("congestion.zig");
const delivery_rate = @import("delivery_rate.zig");
const ClassicQueue = @import("classic_queue.zig").ClassicQueue;
const Instant = types.Instant;
const Sample = delivery_rate.Sample;
const mulDiv = delivery_rate.mulDiv;

/// Gains, in hundredths.
const startup_pacing_gain = 277;
const drain_pacing_gain = 50;
const down_pacing_gain = 90;
const cruise_pacing_gain = 100;
const up_pacing_gain = 125;
const window_gain = 200;
const up_window_gain = 225;
const probe_rtt_window_gain = 50;

/// What a round trip with loss leaves of the short-term bounds, and a mark of the window.
const beta_num = 7;
const beta_den = 10;
/// More than this part of a flight lost: so much in flight is too much.
const loss_num = 2;
const loss_den = 100;
/// Left free below `inflight_longterm` while cruising, for others to take.
const headroom_num = 15;
const headroom_den = 100;
/// The pacer runs this much below the rate, so that no queue builds from rounding.
const pacing_margin_percent = 1;

/// How long a shortest round trip is believed.
const min_rtt_window = 10 * std.time.ns_per_s;
const probe_rtt_duration = 200 * std.time.ns_per_ms;
/// The highest rate of this many ProbeBW cycles is the rate.
const max_bw_cycles = 2;
/// The largest clump of acknowledgements of this many round trips is allowed for in the window.
const extra_acked_rounds = 10;
const max_drain_rounds = 3;
/// Startup also ends on a round trip with this many losses and more than 2 % lost.
const startup_full_loss_count = 6;
/// Startup ends when three round trips in a row brought less than a quarter more.
const full_bw_rounds = 3;

// The answer to the share of CE marks (`Model.by_share`). Not in ngtcp2 nor in the draft: the constants are
// those of BBR version 2 as its authors presented it (alpha gain 1/16, ecn_factor 1/3, ecn_thresh 1/2,
// full_ecn_cnt 2).
const share_one = 1024;
/// The smoothed share moves a sixteenth of the way to each round trip's.
const share_gain_den = 16;
/// A round trip with marks lowers what may be in flight by a third of the smoothed share.
const share_cut_den = 3;
/// Half the packets of a round trip marked while probing: so much in flight is too much.
const share_high_num = 1;
const share_high_den = 2;
/// Startup ends on this many such round trips in a row.
const startup_full_mark_rounds = 2;

const unbounded = std.math.maxInt(u64);
const unknown = std.math.maxInt(u64);

pub const State = enum { startup, drain, probe_bw_down, probe_bw_cruise, probe_bw_refill, probe_bw_up, probe_rtt };

/// The largest of the values of the last `window` ticks, in three places (Kathleen Nichols'
/// windowed maximum, as `ngtcp2_wf.c` has it).
const MaxFilter = struct {
    s: [3]Entry = @splat(.{}),

    const Entry = struct { value: u64 = 0, at: u64 = 0 };

    fn update(f: *MaxFilter, window: u64, value: u64, at: u64) void {
        const new: Entry = .{ .value = value, .at = at };
        // Ticks only go up.
        if (f.s[0].value <= value or at -| f.s[2].at > window) {
            f.s = @splat(new);
            return;
        }
        if (f.s[1].value <= value) {
            f.s[1] = new;
            f.s[2] = new;
        } else if (f.s[2].value <= value) {
            f.s[2] = new;
        }
        if (at -| f.s[1].at > window) {
            f.s[0] = f.s[2];
            f.s[1] = new;
            f.s[2] = new;
            return;
        }
        if (at -| f.s[0].at > window) {
            f.s[0] = f.s[1];
            f.s[1] = f.s[2];
            f.s[2] = new;
            return;
        }
        if (f.s[0].value == f.s[1].value and at -| f.s[0].at > window / 4) {
            f.s[1] = new;
            f.s[2] = new;
            return;
        }
        if (f.s[1].value == f.s[2].value and at -| f.s[0].at > window / 2) f.s[2] = new;
    }

    fn best(f: *const MaxFilter) u64 {
        return f.s[0].value;
    }
};

/// PCG32 (XSH RR 64/32, one sequence), for the waits between probes: flows that all probed at the
/// same moment would see each other's probes as the path. Not a secret.
pub const Pcg32 = struct {
    state: u64,

    const multiplier = 6364136223846793005;
    const increment = 1442695040888963407;

    pub fn init(seed: u64) Pcg32 {
        var p: Pcg32 = .{ .state = 0 };
        p.step();
        p.state +%= seed;
        p.step();
        return p;
    }

    fn step(p: *Pcg32) void {
        p.state = p.state *% multiplier +% increment;
    }

    fn next(p: *Pcg32) u32 {
        const old = p.state;
        p.step();
        const mixed: u32 = @truncate(((old >> 18) ^ old) >> 27);
        return std.math.rotr(u32, mixed, @as(u5, @intCast(old >> 59)));
    }

    /// 0 to `n - 1`.
    pub fn below(p: *Pcg32, n: u32) u32 {
        return @intCast((@as(u64, p.next()) * n) >> 32);
    }
};

pub const Model = struct {
    window: u64,
    initial_window: u64,
    max_datagram: u16,
    state: State = .startup,
    pacing_gain: u16 = startup_pacing_gain,
    window_gain: u16 = window_gain,
    sampler: delivery_rate.Sampler = .{},
    rng: Pcg32,

    /// Octets per second for the pacer; 0 until `initPacing`.
    pacing_rate: u64 = 0,
    /// What may leave at once; the window is never smaller.
    send_quantum: u64,

    // ── The model of the path ───────────────────────────────────────────────
    max_bw_filter: MaxFilter = .{},
    /// The highest delivery rate of the last two cycles, and what is used of it: `bw_shortterm`
    /// bounds it after loss.
    max_bw: u64 = 0,
    bw: u64 = 0,
    /// The highest rate and the most delivered by one sample in the round trip under way.
    bw_latest: u64 = 0,
    inflight_latest: u64 = 0,
    /// What a round trip with loss allows the next ones; `unbounded` from a probe on until then.
    bw_shortterm: u64 = unbounded,
    inflight_shortterm: u64 = unbounded,
    /// The most in flight that did not lose more than 2 %, as far as probed; `unbounded` until a
    /// probe was too much.
    inflight_longterm: u64 = unbounded,
    /// `bw * min_rtt`, at most `congestion.max_window`.
    bdp: u64 = 0,
    max_inflight: u64 = 0,
    extra_acked_filter: MaxFilter = .{},
    /// What came acknowledged in a clump beyond what the rate explains: the window allows for it.
    extra_acked: u64 = 0,
    extra_acked_since: Instant,
    extra_acked_delivered: u64 = 0,
    min_rtt: u64 = unknown,
    min_rtt_at: Instant,
    min_rtt_expired: bool = false,

    // ── Round trips, counted in octets delivered ────────────────────────────
    next_round_delivered: u64 = 0,
    round_start: bool = false,
    round_count: u64 = 0,
    loss_round_delivered: u64 = 0,
    loss_round_start: bool = false,
    loss_in_round: bool = false,
    loss_events_in_round: u32 = 0,
    rounds_since_probe_up: u32 = 0,
    /// Ticks of `max_bw_filter`.
    cycle_count: u64 = 0,

    // ── Startup ─────────────────────────────────────────────────────────────
    full_bw: u64 = 0,
    full_bw_count: u8 = 0,
    full_bw_now: bool = false,
    /// Startup is over: the pipe was found full once.
    full_bw_reached: bool = false,
    /// The low half of `round_count` when Drain began.
    drain_from_round: u32 = 0,

    // ── ProbeBW ─────────────────────────────────────────────────────────────
    cycle_at: Instant = 0,
    /// Nanoseconds, two to three seconds.
    probe_wait: u32 = 0,
    /// A loss now is looked at: is so much in flight too much?
    check_probe_loss: bool = false,
    probe_stopping: bool = false,
    prev_probe_too_high: bool = false,
    prev_probe_precautionary: bool = false,
    probe_up_rounds: u8 = 0,
    probe_up_acked: u64 = 0,
    probe_up_acked_per_step: u64 = unbounded,
    /// The window was in full use since the round trip began.
    window_limited: bool = false,

    // ── ProbeRTT ────────────────────────────────────────────────────────────
    probe_rtt_done: ?Instant = null,
    probe_rtt_round_done: bool = false,
    probe_rtt_window: u64 = unbounded,
    idle_restart: bool = false,

    // ── Loss recovery and what it takes to take it back ─────────────────────
    in_loss_recovery: bool = false,
    recovery_start: ?Instant = null,
    /// The last reduction for a mark; one per round trip.
    mark_at: ?Instant = null,
    /// A mark that the next `onAcked` has to answer, and when the packet it came with was sent.
    marked: ?Instant = null,
    /// Marks are answered by their share of a round trip's packets (`roundOfMarks`), not one by one.
    by_share: bool = false,
    /// Packets acknowledged that had left marked as capable, and the CE marks reported with them, in the
    /// round trip under way.
    capable_in_round: u32 = 0,
    ce_in_round: u32 = 0,
    /// The share of packets that came marked, smoothed over round trips, in `share_one`ths. It begins at
    /// all of them: the first marks of a path are answered in full.
    mark_share: u16 = share_one,
    /// Round trips of Startup in a row with half the packets marked or more.
    startup_mark_rounds: u8 = 0,
    /// With `by_share`: whether the queue that marks is of the kind that wants the other answer.
    queue: ClassicQueue = .{},
    prior_window: u64 = 0,
    undo_state: ?State = null,
    undo_bw_shortterm: u64 = 0,
    undo_inflight_shortterm: u64 = 0,
    undo_inflight_longterm: u64 = 0,

    pub fn init(now: Instant, initial_window: u64, max_datagram: u16, seed: u64) Model {
        return .{
            .window = initial_window,
            .initial_window = initial_window,
            .max_datagram = max_datagram,
            .rng = .init(seed),
            .send_quantum = 10 * @as(u64, max_datagram),
            .extra_acked_since = now,
            .min_rtt_at = now,
        };
    }

    /// The rate of the pacer before anything was measured: the initial window in one round trip,
    /// with the gain of Startup.
    pub fn initPacing(m: *Model, smoothed_rtt: u64) void {
        m.pacing_rate = @max(1, mulDiv(m.initial_window * startup_pacing_gain, std.time.ns_per_s, @max(1, smoothed_rtt) *| 100));
    }

    fn minPipe(m: *const Model) u64 {
        return 4 * @as(u64, m.max_datagram);
    }

    fn inProbeBw(m: *const Model) bool {
        return switch (m.state) {
            .probe_bw_down, .probe_bw_cruise, .probe_bw_refill, .probe_bw_up => true,
            .startup, .drain, .probe_rtt => false,
        };
    }

    /// The states that send more than the model says, to see what happens.
    fn isProbing(m: *const Model) bool {
        return switch (m.state) {
            .startup, .probe_bw_refill, .probe_bw_up => true,
            .drain, .probe_bw_down, .probe_bw_cruise, .probe_rtt => false,
        };
    }

    fn tooHigh(lost: u64, in_flight: u64) bool {
        return lost *| loss_den > in_flight *| loss_num;
    }

    // ── Events ──────────────────────────────────────────────────────────────

    /// A packet of `size` octets leaves; `in_flight` counts it.
    pub fn sent(m: *Model, now: Instant, in_flight: u64, size: u16) delivery_rate.Snapshot {
        // The first packet after a pause of a sender without data.
        if (in_flight <= size and m.sampler.app_limited != 0) {
            m.idle_restart = true;
            m.extra_acked_since = now;
            m.extra_acked_delivered = 0;
            if (m.inProbeBw()) {
                m.setPacingRate(cruise_pacing_gain);
            } else if (m.state == .probe_rtt) {
                m.checkProbeRttDone(now);
            }
        }
        return m.sampler.sent(now, in_flight, size);
    }

    /// Before the first packet of a new loss recovery period is reported with `onPacketLost`.
    pub fn lossBegins(m: *Model) void {
        m.saveWindow();
        m.undo_state = null;
        m.undo_bw_shortterm = m.bw_shortterm;
        m.undo_inflight_shortterm = m.inflight_shortterm;
        m.undo_inflight_longterm = m.inflight_longterm;
    }

    pub fn onPacketLost(m: *Model, now: Instant, snapshot: *const delivery_rate.Snapshot, size: u16) void {
        m.sampler.onLost(size);
        if (!m.loss_in_round) m.loss_round_delivered = m.sampler.delivered;
        m.loss_in_round = true;
        m.loss_events_in_round +|= 1;
        if (!m.check_probe_loss) return;

        const lost = m.sampler.lost - snapshot.lost;
        if (!tooHigh(lost, snapshot.in_flight)) return;
        // Where in the flight of this packet the 2 % were passed: so much was still fine.
        const before = snapshot.in_flight -| size;
        const lost_before = lost -| size;
        const fine = if (before * loss_num < lost_before *| loss_den)
            before
        else
            before + (before * loss_num - lost_before * loss_den) / (loss_den - loss_num);
        m.inflightTooHigh(now, fine, snapshot.app_limited);
    }

    fn inflightTooHigh(m: *Model, now: Instant, in_flight: u64, app_limited: bool) void {
        m.prev_probe_too_high = true;
        m.check_probe_loss = false;
        if (!app_limited) m.inflight_longterm = @max(in_flight, m.targetInflight() * beta_num / beta_den);
        if (m.state == .probe_bw_up) {
            if (m.undo_state == null) m.undo_state = .probe_bw_up;
            m.startProbeBwDown(now);
        }
    }

    /// A loss recovery period begins. The window is not reduced for it: what the loss says about
    /// the path is in the bounds.
    pub fn onCongestion(m: *Model, now: Instant) void {
        m.in_loss_recovery = true;
        m.recovery_start = now;
    }

    pub fn onPersistentCongestion(m: *Model, in_flight: u64) void {
        m.in_loss_recovery = false;
        m.recovery_start = null;
        m.window = @max(in_flight +| m.max_datagram, m.minPipe());
    }

    /// The losses of the last recovery period were none (RFC 9438 §4.9.2 in spirit): what they
    /// lowered comes back, and a Startup or a probe that they ended goes on.
    pub fn spurious(m: *Model) void {
        m.in_loss_recovery = false;
        m.recovery_start = null;
        m.restoreWindow();
        m.loss_in_round = false;
        m.loss_events_in_round = 0;
        m.resetFullBw();
        m.bw_shortterm = @max(m.bw_shortterm, m.undo_bw_shortterm);
        m.inflight_shortterm = @max(m.inflight_shortterm, m.undo_inflight_shortterm);
        m.inflight_longterm = @max(m.inflight_longterm, m.undo_inflight_longterm);
        if (m.undo_state) |undo| {
            if (undo == .startup and m.state != .startup) {
                m.full_bw_reached = false;
                if (m.state != .probe_rtt) m.enterStartup();
            } else if (undo == .probe_bw_up and m.state != .probe_bw_up) {
                if (m.state != .probe_rtt) m.startProbeBwRefill();
            }
        }
        m.undo_state = null;
    }

    /// The frame that `onAcked` is about to hear of reports a CE mark; `sent_at`: when the newest
    /// packet it acknowledges left.
    pub fn onMark(m: *Model, sent_at: Instant) void {
        m.marked = sent_at;
    }

    /// With `by_share`: a frame acknowledged `capable` packets that had left marked as capable, and
    /// reported `ce` more of them marked CE than the one before.
    pub fn onCounts(m: *Model, capable: u32, ce: u32) void {
        m.queue.counts(capable, ce);
        m.capable_in_round +|= capable;
        m.ce_in_round +|= ce;
    }

    /// A round trip is over: what its marks say. While the model probes, half the packets marked say
    /// what a loss of 2 % says; otherwise any mark lowers what may be in flight until the next probe,
    /// by a third of the smoothed share.
    fn roundOfMarks(m: *Model, now: Instant, in_flight: u64, app_limited: bool) void {
        const capable = m.capable_in_round;
        const ce = @min(m.ce_in_round, capable);
        m.capable_in_round = 0;
        m.ce_in_round = 0;
        if (capable == 0) return;
        const share: u32 = @intCast(@as(u64, ce) * share_one / capable);
        m.mark_share = @intCast((@as(u32, m.mark_share) * (share_gain_den - 1) + share) / share_gain_den);
        const high = @as(u64, ce) * share_high_den >= @as(u64, capable) * share_high_num;
        if (m.state == .startup and high) m.startup_mark_rounds += 1 else m.startup_mark_rounds = 0;
        // Each mark was answered by itself (`handleMark`).
        if (ce == 0 or m.queue.classic) return;
        if (m.isProbing()) {
            if (!high) return;
            if (m.state == .startup) {
                if (m.startup_mark_rounds >= startup_full_mark_rounds) m.full_bw_reached = true;
            } else if (m.state == .probe_bw_up) m.inflightTooHigh(now, in_flight, app_limited);
            return;
        }
        if (m.inflight_shortterm == unbounded) m.inflight_shortterm = m.window;
        const cut = mulDiv(m.inflight_shortterm, m.mark_share, share_one * share_cut_den);
        m.inflight_shortterm = @max(m.inflight_shortterm - cut, m.minPipe());
    }

    /// One reaction per round trip: 70 % of the window before this frame is the most that may be in
    /// flight until the next probe.
    fn handleMark(m: *Model, now: Instant, sent_at: Instant, prior_window: u64) void {
        if (m.by_share and !m.queue.classic) return;
        if (m.mark_at) |at| if (sent_at <= at) return;
        m.mark_at = now;
        m.inflight_shortterm = @min(m.inflight_shortterm, @max(prior_window * beta_num / beta_den, m.minPipe()));
    }

    /// The window cannot take one more datagram.
    pub fn windowLimited(m: *Model) void {
        m.window_limited = true;
    }

    /// The sender has nothing more to send, and neither window nor pacer was in its way.
    pub fn appLimited(m: *Model, in_flight: u64) void {
        m.sampler.appLimited(in_flight);
    }

    pub fn onAcked(m: *Model, a: *const congestion.Acked) void {
        m.max_datagram = a.max_datagram;
        const prior_window = m.window;
        const mark = m.marked;
        m.marked = null;
        const newest = if (a.delivered != 0) a.newest else null;
        const n = newest orelse {
            m.leaveRecovery(a.newest_sent);
            if (mark) |sent_at| {
                m.handleMark(a.now, sent_at, prior_window);
                m.boundWindowForModel();
            }
            return;
        };
        const s = m.sampler.acked(a.now, a.delivered, &n, a.min_rtt);
        if (m.pacing_rate == 0) m.initPacing(a.smoothed_rtt);

        m.updateLatestDeliverySignals(&s);
        m.updateCongestionSignals(&s);
        if (m.by_share) {
            // Against the shortest round trip the path ever had: the model's own is of the last ten seconds, and a
            // queue that others keep standing is part of it by then.
            m.queue.frame(
                if (a.path_rtt) |t| t -| a.min_rtt else null,
                @as(u64, m.max_datagram) * std.time.ns_per_s / @max(1, m.bw),
            );
            if (m.round_start) m.roundOfMarks(a.now, a.in_flight, s.app_limited);
        }
        m.updateAckAggregation(a.now, a.delivered);
        m.checkFullBwReached(&s);
        m.checkStartupHighLoss(&s, n.sent);
        if (m.state == .startup and m.full_bw_reached) m.enterDrain();
        if (m.state == .drain and (a.in_flight <= m.inflight(100) or @as(u32, @truncate(m.round_count)) -% m.drain_from_round > max_drain_rounds)) m.startProbeBwDown(a.now);
        m.updateProbeBwCyclePhase(&s, a);
        if (m.round_start) m.window_limited = false;
        m.updateMinRtt(a.now, @max(1, a.now -| n.sent));
        m.checkProbeRtt(a.now, &s, a.in_flight);
        if (m.loss_round_start) {
            m.bw_latest = s.rate;
            m.inflight_latest = s.delivered;
            m.loss_events_in_round = 0;
        }
        m.bw = @min(m.max_bw, m.bw_shortterm);

        m.leaveRecovery(n.sent);
        if (mark) |sent_at| m.handleMark(a.now, sent_at, prior_window);
        // Judged when the marks of the round trip are answered, so that each is answered once: the judgement is for
        // those to come.
        if (m.by_share and m.round_start) m.queue.round();

        m.setPacingRate(m.pacing_gain);
        m.send_quantum = @max(@min(64 * 1024, m.pacing_rate / std.time.ms_per_s), 2 * @as(u64, m.max_datagram));
        m.setWindow(a.delivered);
    }

    // ── The model ───────────────────────────────────────────────────────────

    fn updateLatestDeliverySignals(m: *Model, s: *const Sample) void {
        m.loss_round_start = false;
        m.bw_latest = @max(m.bw_latest, s.rate);
        m.inflight_latest = @max(m.inflight_latest, s.delivered);
        if (s.prior_delivered >= m.loss_round_delivered) {
            m.loss_round_delivered = m.sampler.delivered;
            m.loss_round_start = true;
        }
    }

    fn updateCongestionSignals(m: *Model, s: *const Sample) void {
        // A round trip is over when a packet is acknowledged that left after the last one began.
        if (s.prior_delivered >= m.next_round_delivered) {
            m.next_round_delivered = m.sampler.delivered;
            m.round_count += 1;
            m.rounds_since_probe_up +|= 1;
            m.round_start = true;
        } else m.round_start = false;

        // A sender without data shows what it offered: that counts only where it is a new high.
        if (s.rate != 0 and (s.rate >= m.max_bw or !s.app_limited)) {
            m.max_bw_filter.update(max_bw_cycles - 1, s.rate, m.cycle_count);
            m.max_bw = m.max_bw_filter.best();
        }

        if (!m.loss_round_start) return;
        // A round trip with loss, outside a probe: the next ones use 70 % of what was allowed, and
        // no less than this one got through.
        if (!m.isProbing() and m.loss_in_round) {
            if (m.bw_shortterm == unbounded) m.bw_shortterm = m.max_bw;
            if (m.inflight_shortterm == unbounded) m.inflight_shortterm = m.window;
            m.bw_shortterm = @max(m.bw_latest, mulDiv(m.bw_shortterm, beta_num, beta_den));
            m.inflight_shortterm = @max(m.inflight_latest, mulDiv(m.inflight_shortterm, beta_num, beta_den));
        }
        m.loss_in_round = false;
    }

    fn updateAckAggregation(m: *Model, now: Instant, delivered: u64) void {
        var expected = @min(mulDiv(m.bw, now -| m.extra_acked_since, std.time.ns_per_s), m.extra_acked_delivered);
        if (m.extra_acked_delivered <= expected) {
            m.extra_acked_delivered = 0;
            m.extra_acked_since = now;
            expected = 0;
        }
        m.extra_acked_delivered += delivered;
        const extra = if (m.extra_acked_delivered <= expected) 0 else @min(m.extra_acked_delivered - expected, m.window);
        m.extra_acked_filter.update(if (m.full_bw_reached) extra_acked_rounds - 1 else 0, extra, m.round_count);
        m.extra_acked = m.extra_acked_filter.best();
    }

    fn resetFullBw(m: *Model) void {
        m.full_bw = 0;
        m.full_bw_count = 0;
        m.full_bw_now = false;
    }

    fn checkFullBwReached(m: *Model, s: *const Sample) void {
        if (m.full_bw_now or !m.round_start or s.app_limited) return;
        // A quarter more than the last high: still growing.
        if (std.math.mulWide(u64, s.rate, 100) >= std.math.mulWide(u64, m.full_bw, 125)) {
            m.resetFullBw();
            m.full_bw = s.rate;
            return;
        }
        m.full_bw_count += 1;
        m.full_bw_now = m.full_bw_count >= full_bw_rounds;
        if (m.full_bw_now) m.full_bw_reached = true;
    }

    /// Startup on a path that loses before the rate stops growing: a shallow buffer.
    fn checkStartupHighLoss(m: *Model, s: *const Sample, newest_sent: Instant) void {
        if (m.full_bw_reached or !m.loss_round_start or !m.in_loss_recovery) return;
        // Only a round trip that began in the recovery period says how the path is now.
        const start = m.recovery_start orelse return;
        if (newest_sent <= start) return;
        if (m.loss_events_in_round < startup_full_loss_count) return;
        if (!tooHigh(s.lost, s.in_flight)) return;
        m.undo_state = .startup;
        m.full_bw_reached = true;
        m.inflight_longterm = @max(m.bdp, m.inflight_latest);
    }

    fn updateMinRtt(m: *Model, now: Instant, latest: u64) void {
        m.min_rtt_expired = now > m.min_rtt_at +| min_rtt_window;
        if (m.min_rtt_expired) m.probe_rtt_window = m.bdpMultiple(probe_rtt_window_gain);
        if (latest < m.min_rtt or m.min_rtt_expired) {
            m.min_rtt = latest;
            m.min_rtt_at = now;
        }
    }

    /// Sets `bdp` too.
    fn bdpMultiple(m: *Model, gain: u64) u64 {
        if (m.min_rtt == unknown) return m.initial_window;
        m.bdp = @max(1, @min(congestion.max_window, mulDiv(m.bw, m.min_rtt, std.time.ns_per_s)));
        return m.bdp * gain / 100;
    }

    /// No window is smaller than what leaves at once, or than four datagrams; while probing upward
    /// two more, so that the probe is not lost in rounding.
    fn quantized(m: *const Model, in_flight: u64) u64 {
        const least = @max(in_flight, m.send_quantum, m.minPipe());
        return if (m.state == .probe_bw_up) least + 2 * @as(u64, m.max_datagram) else least;
    }

    fn inflight(m: *Model, gain: u64) u64 {
        return m.quantized(m.bdpMultiple(gain));
    }

    fn targetInflight(m: *const Model) u64 {
        return @min(m.bdp, m.window);
    }

    fn inflightWithHeadroom(m: *const Model) u64 {
        if (m.inflight_longterm == unbounded) return unbounded;
        const headroom = @max(m.max_datagram, mulDiv(m.inflight_longterm, headroom_num, headroom_den));
        return @max(m.inflight_longterm -| headroom, m.minPipe());
    }

    // ── States ──────────────────────────────────────────────────────────────

    fn enterStartup(m: *Model) void {
        m.state = .startup;
        m.pacing_gain = startup_pacing_gain;
        m.window_gain = window_gain;
    }

    fn enterDrain(m: *Model) void {
        m.state = .drain;
        m.pacing_gain = drain_pacing_gain;
        m.window_gain = window_gain;
        m.drain_from_round = @truncate(m.round_count);
    }

    fn startRound(m: *Model) void {
        m.next_round_delivered = m.sampler.delivered;
    }

    fn startProbeBwDown(m: *Model, now: Instant) void {
        m.loss_in_round = false;
        m.loss_events_in_round = 0;
        m.bw_latest = 0;
        m.inflight_latest = 0;
        m.probe_up_acked_per_step = unbounded;
        // When the next probe comes: after 2 to 3 seconds, or as many round trips as Reno would take
        // to grow by what a probe adds, whichever is first.
        m.rounds_since_probe_up = m.rng.below(2);
        m.probe_wait = 2 * std.time.ns_per_s + m.rng.below(std.time.ns_per_s + 1);
        m.cycle_at = now;
        m.probe_stopping = true;
        m.startRound();
        m.state = .probe_bw_down;
        m.pacing_gain = down_pacing_gain;
        m.window_gain = window_gain;
    }

    fn startProbeBwCruise(m: *Model) void {
        m.state = .probe_bw_cruise;
        m.pacing_gain = cruise_pacing_gain;
        m.window_gain = window_gain;
    }

    /// One round trip at the rate itself with the short-term bounds lifted, so that the probe
    /// after it begins from a full pipe.
    fn startProbeBwRefill(m: *Model) void {
        m.bw_shortterm = unbounded;
        m.inflight_shortterm = unbounded;
        m.probe_up_rounds = 0;
        m.probe_up_acked = 0;
        m.prev_probe_precautionary = false;
        m.probe_stopping = false;
        m.startRound();
        m.state = .probe_bw_refill;
        m.pacing_gain = cruise_pacing_gain;
        m.window_gain = window_gain;
    }

    fn startProbeBwUp(m: *Model, s: *const Sample) void {
        m.startRound();
        m.resetFullBw();
        m.full_bw = s.rate;
        m.state = .probe_bw_up;
        m.pacing_gain = up_pacing_gain;
        m.window_gain = up_window_gain;
        m.raiseInflightSlope();
    }

    /// `inflight_longterm` grows by one datagram per so many octets acknowledged, twice as fast
    /// each round trip of the probe.
    fn raiseInflightSlope(m: *Model) void {
        const growth = @as(u64, 1) << @intCast(m.probe_up_rounds);
        m.probe_up_rounds = @min(m.probe_up_rounds + 1, 30);
        m.probe_up_acked_per_step = @max(m.window / growth, m.max_datagram);
    }

    fn updateProbeBwCyclePhase(m: *Model, s: *const Sample, a: *const congestion.Acked) void {
        if (!m.full_bw_reached) return;
        if (m.adaptLongtermModel(s, a.delivered)) return;
        switch (m.state) {
            .probe_bw_down => {
                if (m.isTimeToProbeBw(a.now)) return;
                // Down to where others have room, and to no more than the path holds.
                if (a.in_flight <= @min(m.inflightWithHeadroom(), m.inflight(100))) m.startProbeBwCruise();
            },
            .probe_bw_cruise => _ = m.isTimeToProbeBw(a.now),
            .probe_bw_refill => if (m.round_start) {
                m.check_probe_loss = true;
                m.startProbeBwUp(s);
            },
            .probe_bw_up => if (m.isTimeToGoDown(s, a.in_flight)) {
                m.prev_probe_too_high = false;
                m.startProbeBwDown(a.now);
            },
            .startup, .drain, .probe_rtt => {},
        }
    }

    fn isTimeToGoDown(m: *Model, s: *const Sample, in_flight: u64) bool {
        // The last probe lost too much, and this one is where it did: far enough.
        if (m.prev_probe_too_high and in_flight >= m.inflight_longterm) {
            m.prev_probe_precautionary = true;
            return true;
        }
        // Still held by the bound that the probe is raising: the rate cannot have shown yet.
        if (m.window_limited and m.window >= m.inflight_longterm) {
            m.resetFullBw();
            m.full_bw = s.rate;
            return false;
        }
        return m.full_bw_now;
    }

    fn isTimeToProbeBw(m: *Model, now: Instant) bool {
        const reno_rounds = m.targetInflight() / m.max_datagram;
        if (now > m.cycle_at +| m.probe_wait or m.rounds_since_probe_up >= @min(reno_rounds, 63)) {
            m.startProbeBwRefill();
            return true;
        }
        return false;
    }

    /// True: a probe was begun, and the phase is decided.
    fn adaptLongtermModel(m: *Model, s: *const Sample, delivered: u64) bool {
        if (m.probe_stopping and m.round_start) {
            m.check_probe_loss = false;
            m.probe_stopping = false;
            if (m.inProbeBw() and !s.app_limited) m.cycle_count += 1;
            // A probe that stopped at the old bound out of caution, and lost nothing there: once more.
            if (m.inProbeBw() and m.prev_probe_precautionary and !m.prev_probe_too_high) {
                m.startProbeBwRefill();
                return true;
            }
        }
        if (!tooHigh(s.lost, s.in_flight)) {
            if (m.inflight_longterm == unbounded) return false;
            if (s.in_flight > m.inflight_longterm) m.inflight_longterm = s.in_flight;
            if (m.state == .probe_bw_up) {
                if (!m.window_limited or m.window < m.inflight_longterm) return false;
                m.probe_up_acked += delivered;
                if (m.probe_up_acked >= m.probe_up_acked_per_step) {
                    const steps = m.probe_up_acked / m.probe_up_acked_per_step;
                    m.probe_up_acked -= steps * m.probe_up_acked_per_step;
                    m.inflight_longterm +|= steps * m.max_datagram;
                }
                if (m.round_start) m.raiseInflightSlope();
            }
        }
        return false;
    }

    fn checkProbeRtt(m: *Model, now: Instant, s: *const Sample, in_flight: u64) void {
        if (m.state != .probe_rtt and m.min_rtt_expired and !m.idle_restart) {
            m.saveWindow();
            m.state = .probe_rtt;
            m.pacing_gain = cruise_pacing_gain;
            m.window_gain = probe_rtt_window_gain;
            m.probe_rtt_done = null;
            m.probe_stopping = true;
            m.startRound();
        }
        if (m.state == .probe_rtt) {
            // What is measured meanwhile says nothing about the rate of the path.
            m.sampler.appLimited(in_flight);
            if (m.probe_rtt_done == null) {
                if (in_flight <= m.probeRttWindow()) {
                    m.probe_rtt_done = now +| probe_rtt_duration;
                    m.probe_rtt_round_done = false;
                    m.startRound();
                }
            } else {
                if (m.round_start) m.probe_rtt_round_done = true;
                if (m.probe_rtt_round_done) m.checkProbeRttDone(now);
            }
        }
        if (s.delivered != 0) m.idle_restart = false;
    }

    fn checkProbeRttDone(m: *Model, now: Instant) void {
        const done = m.probe_rtt_done orelse return;
        if (now <= done) return;
        m.min_rtt_at = now;
        m.restoreWindow();
        m.bw_shortterm = unbounded;
        m.inflight_shortterm = unbounded;
        if (m.full_bw_reached) {
            m.startProbeBwDown(now);
            m.startProbeBwCruise();
        } else m.enterStartup();
    }

    fn probeRttWindow(m: *Model) u64 {
        return @max(@min(m.bdpMultiple(probe_rtt_window_gain), m.probe_rtt_window), m.minPipe());
    }

    // ── Window and pacing ───────────────────────────────────────────────────

    fn saveWindow(m: *Model) void {
        m.prior_window = if (!m.in_loss_recovery and m.state != .probe_rtt) m.window else @max(m.prior_window, m.window);
    }

    fn restoreWindow(m: *Model) void {
        m.window = @max(m.window, m.prior_window);
    }

    /// The recovery period ends with the first acknowledgement of a packet sent in it.
    fn leaveRecovery(m: *Model, newest_sent: Instant) void {
        if (!m.in_loss_recovery) return;
        if (m.recovery_start) |start| if (newest_sent <= start) return;
        m.in_loss_recovery = false;
        m.restoreWindow();
    }

    fn setPacingRate(m: *Model, gain: u64) void {
        if (m.bw == 0) return;
        const r = @max(1, mulDiv(m.bw, gain * (100 - pacing_margin_percent), 100 * 100));
        // Until the pipe was found full the rate only rises: a low first sample must not slow Startup.
        if (m.full_bw_reached or r > m.pacing_rate) m.pacing_rate = r;
    }

    fn setWindow(m: *Model, delivered: u64) void {
        m.max_inflight = m.quantized(m.bdpMultiple(m.window_gain) +| m.extra_acked);
        if (m.full_bw_reached) {
            m.window = @min(m.window +| delivered, m.max_inflight);
        } else if (m.window < m.max_inflight or m.sampler.delivered < m.initial_window) {
            m.window +|= delivered;
        }
        m.window = @max(m.window, m.minPipe());
        if (m.state == .probe_rtt) m.window = @min(m.window, m.probeRttWindow());
        m.boundWindowForModel();
    }

    fn boundWindowForModel(m: *Model) void {
        var cap: u64 = switch (m.state) {
            .probe_bw_down, .probe_bw_refill, .probe_bw_up => m.inflight_longterm,
            .probe_rtt, .probe_bw_cruise => m.inflightWithHeadroom(),
            .startup, .drain => unbounded,
        };
        cap = @max(@min(cap, m.inflight_shortterm), m.minPipe());
        m.window = @min(m.window, cap, congestion.max_window);
    }
};

/// The arm of `congestion.Controller`. `model` is the memory of whoever made the controller
/// (`recovery`); without it the window stays what it is.
pub const Bbr = struct {
    window: u64,
    model: ?*Model = null,

    pub fn attach(b: *Bbr, m: *Model) void {
        b.model = m;
        b.window = m.window;
    }

    pub fn sent(b: *Bbr, now: Instant, in_flight: u64, size: u16) delivery_rate.Snapshot {
        const m = b.model.?;
        const snapshot = m.sent(now, in_flight, size);
        // The first packet after a pause may end ProbeRTT, which gives the window back.
        b.window = m.window;
        return snapshot;
    }

    pub fn onAcked(b: *Bbr, a: *const congestion.Acked) void {
        const m = b.model orelse return;
        m.onAcked(a);
        b.window = m.window;
    }

    pub fn lossBegins(b: *Bbr) void {
        if (b.model) |m| m.lossBegins();
    }

    /// A recovery period is under way: no packet sent in it was acknowledged yet.
    pub fn inLossRecovery(b: *const Bbr) bool {
        const m = b.model orelse return false;
        return m.in_loss_recovery;
    }

    /// The window is not changed by it.
    pub fn onPacketLost(b: *Bbr, now: Instant, snapshot: *const delivery_rate.Snapshot, size: u16) void {
        if (b.model) |m| m.onPacketLost(now, snapshot, size);
    }

    pub fn onCongestion(b: *Bbr, now: Instant) void {
        if (b.model) |m| m.onCongestion(now);
    }

    pub fn onMark(b: *Bbr, sent_at: Instant) void {
        if (b.model) |m| m.onMark(sent_at);
    }

    /// What a frame says of the marks: so many packets acknowledged that had left marked as capable,
    /// so many more reported as marked CE.
    pub fn onCounts(b: *Bbr, capable: u32, ce: u32) void {
        if (b.model) |m| m.onCounts(capable, ce);
    }

    pub fn onPersistentCongestion(b: *Bbr, max_datagram: u16, in_flight: u64) void {
        const m = b.model orelse return;
        m.max_datagram = max_datagram;
        m.onPersistentCongestion(in_flight);
        b.window = m.window;
    }

    pub fn spurious(b: *Bbr) void {
        const m = b.model orelse return;
        m.spurious();
        b.window = m.window;
    }

    pub fn raiseToMinimum(b: *Bbr, max_datagram: u16) void {
        b.window = @max(b.window, congestion.minimumWindow(max_datagram));
        const m = b.model orelse return;
        m.max_datagram = max_datagram;
        m.window = @max(m.window, m.minPipe());
        b.window = m.window;
    }

    pub fn inStartup(b: *const Bbr) bool {
        return if (b.model) |m| m.state == .startup else true;
    }

    /// What the model takes the path to carry, in octets per second; null until it has a sample.
    pub fn deliveryRate(b: *const Bbr) ?u64 {
        const m = b.model orelse return null;
        return if (m.bw == 0) null else m.bw;
    }

    /// Octets per second; null until something was acknowledged, and the pacer goes by window and
    /// round trip as with the other controllers.
    pub fn pacingRate(b: *const Bbr) ?u64 {
        const m = b.model orelse return null;
        return if (m.pacing_rate == 0) null else m.pacing_rate;
    }

    /// What may leave at once at that rate: a millisecond of it, two datagrams at least and 64 KiB
    /// at most. Null with `pacingRate`, and where marks are answered by their share: there the
    /// pacer lets a millisecond of the rate leave and never two datagrams for the sake of two.
    pub fn sendQuantum(b: *const Bbr) ?u64 {
        const m = b.model orelse return null;
        return if (m.pacing_rate == 0 or m.by_share) null else m.send_quantum;
    }
};

test "the model is what a BBR path costs beside its packets" {
    try std.testing.expectEqual(@as(usize, 536), @sizeOf(Model));
    // The arm itself is two words, so a path with another controller pays nothing for this one.
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(Bbr));
}

test "the windowed maximum holds the highest value of the window, then the next highest after it" {
    var f: MaxFilter = .{};
    f.update(10, 100, 0);
    try std.testing.expectEqual(@as(u64, 100), f.best());
    // A second place is kept from a quarter of the window on, a third from half of it.
    f.update(10, 80, 2);
    f.update(10, 60, 3);
    f.update(10, 40, 6);
    try std.testing.expectEqual(@as(u64, 100), f.best());
    // At the end of the window still.
    f.update(10, 20, 10);
    try std.testing.expectEqual(@as(u64, 100), f.best());
    // One tick past it: the second place moves up, not the 80 that came too early to be kept.
    f.update(10, 10, 11);
    try std.testing.expectEqual(@as(u64, 60), f.best());
    f.update(10, 10, 14);
    try std.testing.expectEqual(@as(u64, 40), f.best());
    // A new high replaces everything.
    f.update(10, 70, 15);
    try std.testing.expectEqual(@as(u64, 70), f.best());
    // Nothing for longer than the window: what comes then is all there is.
    f.update(10, 5, 40);
    try std.testing.expectEqual(@as(u64, 5), f.best());
}

test "the windowed maximum of falling values goes down a place at a time" {
    var f: MaxFilter = .{};
    f.update(8, 50, 0);
    f.update(8, 30, 3);
    f.update(8, 20, 5);
    f.update(8, 10, 9);
    try std.testing.expectEqual(@as(u64, 30), f.best());
    f.update(8, 10, 12);
    try std.testing.expectEqual(@as(u64, 20), f.best());
}

test "a window of no ticks is the last value" {
    var f: MaxFilter = .{};
    f.update(0, 100, 0);
    f.update(0, 40, 0);
    try std.testing.expectEqual(@as(u64, 100), f.best());
    f.update(0, 40, 1);
    try std.testing.expectEqual(@as(u64, 40), f.best());
}

test "the generator gives every value below the bound, and the same ones for the same seed" {
    var a: Pcg32 = .init(7);
    var b: Pcg32 = .init(7);
    var other: Pcg32 = .init(8);
    var seen: [5]u32 = @splat(0);
    var differs = false;
    for (0..1000) |_| {
        const x = a.below(5);
        try std.testing.expectEqual(x, b.below(5));
        if (x != other.below(5)) differs = true;
        seen[x] += 1;
    }
    try std.testing.expect(differs);
    // 200 each on average.
    for (seen) |n| try std.testing.expect(n > 150 and n < 250);
    try std.testing.expectEqual(@as(u32, 0), a.below(1));
}

// ── The rules of the model one by one, where the scripted links do not come by them ──

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const test_ms = std.time.ns_per_ms;

/// Datagrams of 1200 octets, a window of ten.
fn fresh() Model {
    return .init(0, 12000, 1200, 1);
}

/// An acknowledgement whose sample has no rate, because no round trip is known: the rates of the
/// model stay what the test set.
fn rateless(now: Instant, delivered: u64, in_flight: u64) congestion.Acked {
    return .{
        .now = now,
        .octets = 0,
        .sent = 0,
        .newest_sent = now -| 1,
        .last_sent = now -| 1,
        .rtt = null,
        .smoothed_rtt = 100 * test_ms,
        .idle = false,
        .max_datagram = 1200,
        .delivered = delivered,
        .newest = .{ .sent = now -| 1, .snapshot = .{ .delivered = 0, .delivered_at = 0, .first_sent = 0, .lost = 0, .in_flight = 1200, .app_limited = false } },
        .in_flight = in_flight,
    };
}

test "the windowed maximum: a value above the third place takes it" {
    var f: MaxFilter = .{};
    f.update(1, 5, 2);
    f.update(1, 4, 3);
    f.update(1, 1, 4);
    f.update(1, 3, 5);
    try expectEqual(@as(u64, 3), f.best());
}

test "the windowed maximum: a value equal to the second place renews it" {
    var f: MaxFilter = .{};
    f.update(1, 5, 1);
    f.update(1, 3, 2);
    f.update(1, 3, 3);
    f.update(1, 2, 3);
    f.update(1, 2, 4);
    // The 3 of tick 2 would be out of the window by now.
    try expectEqual(@as(u64, 3), f.best());
}

test "the windowed maximum: when the second place has left the window too, the newest value is the best" {
    var f: MaxFilter = .{};
    f.update(1, 4, 5);
    f.update(1, 3, 6);
    f.update(1, 2, 7);
    f.update(1, 2, 8);
    try expectEqual(@as(u64, 2), f.best());
}

test "the first packet after a pause of a sender that had run out of data goes at the rate itself; any other pause changes nothing" {
    var m = fresh();
    m.state = .probe_bw_down;
    m.pacing_gain = down_pacing_gain;
    m.full_bw_reached = true;
    m.bw = 1_000_000;
    m.pacing_rate = 891_000;
    m.extra_acked_delivered = 5000;
    // It had data all along: nothing was in flight because the path took it all.
    _ = m.sent(10 * test_ms, 1200, 1200);
    try expect(!m.idle_restart);
    try expectEqual(@as(u64, 891_000), m.pacing_rate);
    try expectEqual(@as(u64, 5000), m.extra_acked_delivered);
    // Out of data, with something still in flight: no pause yet.
    m.sampler.app_limited = 1;
    _ = m.sent(20 * test_ms, 2400, 1200);
    try expect(!m.idle_restart);
    try expectEqual(@as(u64, 891_000), m.pacing_rate);
    _ = m.sent(30 * test_ms, 1200, 1200);
    try expect(m.idle_restart);
    try expectEqual(@as(u64, 990_000), m.pacing_rate);
    try expectEqual(@as(u64, 0), m.extra_acked_delivered);
}

test "a loss taken back gives back the bounds as they were before its first packet, and nothing an earlier period left" {
    var m = fresh();
    m.state = .probe_bw_cruise;
    m.full_bw_reached = true;
    m.inflight_longterm = 50_000;
    m.bw_shortterm = 900_000;
    m.inflight_shortterm = 40_000;
    m.undo_state = .startup;
    m.lossBegins();
    m.inflight_longterm = 30_000;
    m.bw_shortterm = 600_000;
    m.inflight_shortterm = 20_000;
    m.full_bw = 5;
    m.full_bw_count = 2;
    m.full_bw_now = true;
    m.spurious();
    try expectEqual(@as(u64, 50_000), m.inflight_longterm);
    try expectEqual(@as(u64, 900_000), m.bw_shortterm);
    try expectEqual(@as(u64, 40_000), m.inflight_shortterm);
    // The Startup of long ago is not gone back to.
    try expect(m.state == .probe_bw_cruise and m.full_bw_reached and m.undo_state == null);
    // Whether the pipe is full is asked anew.
    try expect(m.full_bw == 0 and m.full_bw_count == 0 and !m.full_bw_now);
    // A bound that rose meanwhile is not lowered.
    m.lossBegins();
    m.inflight_longterm = 80_000;
    m.spurious();
    try expectEqual(@as(u64, 80_000), m.inflight_longterm);
}

test "a probe that a loss ended goes on from a refill when the loss was none" {
    var m = fresh();
    m.full_bw_reached = true;
    m.state = .probe_bw_down;
    m.lossBegins();
    m.undo_state = .probe_bw_up;
    m.probe_up_rounds = 3;
    m.spurious();
    try expect(m.state == .probe_bw_refill and m.probe_up_rounds == 0 and m.undo_state == null);
    // ProbeRTT is not left for it.
    m.state = .probe_rtt;
    m.undo_state = .probe_bw_up;
    m.spurious();
    try expect(m.state == .probe_rtt);
    // A probe still under way is not begun again.
    m.state = .probe_bw_up;
    m.undo_state = .probe_bw_up;
    m.probe_up_rounds = 3;
    m.spurious();
    try expect(m.state == .probe_bw_up and m.probe_up_rounds == 3);
}

test "a probe that loses more than 2 % of a flight ends where the 2 % were passed, and no lower than 70 % of what the path holds" {
    const snapshot: delivery_rate.Snapshot = .{ .delivered = 0, .delivered_at = 0, .first_sent = 0, .lost = 0, .in_flight = 12000, .app_limited = false };
    var m = fresh();
    m.state = .probe_bw_up;
    m.check_probe_loss = true;
    m.onPacketLost(test_ms, &snapshot, 1200);
    // The 10,800 octets before the lost packet were fine, and of the packet itself as much as keeps
    // the loss at 2 %: 10,800 * 2 / 98.
    try expectEqual(@as(u64, 11020), m.inflight_longterm);
    try expect(m.prev_probe_too_high and !m.check_probe_loss);
    // The probe is over, and remembered for the case that the loss was none.
    try expect(m.state == .probe_bw_down and m.undo_state == .probe_bw_up);

    // 70 % of the product of the path, or of the window where that is smaller.
    for ([_][3]u64{ .{ 100_000, 100_000, 70_000 }, .{ 100_000, 50_000, 35_000 }, .{ 20_000, 100_000, 14_000 } }) |c| {
        m = fresh();
        m.state = .probe_bw_up;
        m.check_probe_loss = true;
        m.bdp = c[0];
        m.window = c[1];
        m.onPacketLost(test_ms, &snapshot, 1200);
        try expectEqual(c[2], m.inflight_longterm);
    }

    // A flight of a sender without data says nothing about how much the path holds, but the probe ends.
    var limited = snapshot;
    limited.app_limited = true;
    m = fresh();
    m.state = .probe_bw_up;
    m.check_probe_loss = true;
    m.onPacketLost(test_ms, &limited, 1200);
    try expectEqual(unbounded, m.inflight_longterm);
    try expect(m.state == .probe_bw_down and m.prev_probe_too_high);

    // What an earlier loss of the period remembered stays.
    m = fresh();
    m.state = .probe_bw_up;
    m.check_probe_loss = true;
    m.undo_state = .startup;
    m.onPacketLost(test_ms, &snapshot, 1200);
    try expect(m.undo_state == .startup);
}

test "marks: one reaction per round trip, counted from the moment of the last one, and never below four datagrams" {
    var m = fresh();
    m.handleMark(100, 50, 100_000);
    try expectEqual(@as(u64, 70_000), m.inflight_shortterm);
    // A packet that left at the instant of that reaction left before it took effect.
    m.handleMark(200, 100, 50_000);
    try expectEqual(@as(u64, 70_000), m.inflight_shortterm);
    m.handleMark(300, 101, 50_000);
    try expectEqual(@as(u64, 35_000), m.inflight_shortterm);
    m.handleMark(400, 301, 1000);
    try expectEqual(@as(u64, 4800), m.inflight_shortterm);
}

test "a mark on a frame that acknowledges nothing new is answered all the same, and once" {
    var m = fresh();
    m.window = 100_000;
    m.onMark(5 * test_ms);
    var a = rateless(10 * test_ms, 0, 50_000);
    a.newest = null;
    m.onAcked(&a);
    try expect(m.marked == null);
    try expectEqual(@as(u64, 70_000), m.inflight_shortterm);
    try expectEqual(@as(u64, 70_000), m.window);
}

test "marks by their share: the smoothed share moves a sixteenth of the way each round trip, and marks outside a probe lower what may be in flight by a third of it" {
    var m = fresh();
    m.by_share = true;
    m.state = .probe_bw_cruise;
    m.window = 96_000;
    // No packet that had left as capable was acknowledged: the round trip says nothing.
    m.onCounts(0, 5);
    m.roundOfMarks(0, 0, false);
    try expect(m.mark_share == share_one and m.inflight_shortterm == unbounded and m.ce_in_round == 0);
    // A round trip without a mark: the share falls, and nothing is bound.
    m.onCounts(100, 0);
    m.roundOfMarks(0, 0, false);
    try expectEqual(@as(u16, 960), m.mark_share);
    try expectEqual(unbounded, m.inflight_shortterm);
    try expectEqual(@as(u32, 0), m.capable_in_round);
    // A quarter marked, told in two frames: (15 * 960 + 256) / 16, and the window less a third of that share.
    m.onCounts(60, 10);
    m.onCounts(40, 15);
    m.roundOfMarks(0, 0, false);
    try expectEqual(@as(u16, 916), m.mark_share);
    try expectEqual(@as(u64, 96_000 - 28_625), m.inflight_shortterm);
    try expect(m.capable_in_round == 0 and m.ce_in_round == 0);
    // More marks than packets (the peer counts those with nothing but an ACK too): all of them, no more.
    m.onCounts(10, 50);
    m.roundOfMarks(0, 0, false);
    try expectEqual(@as(u16, 922), m.mark_share);
    try expectEqual(@as(u64, 67_375 - 20_221), m.inflight_shortterm);
    // Never below four datagrams.
    m.inflight_shortterm = 5000;
    m.onCounts(10, 10);
    m.roundOfMarks(0, 0, false);
    try expectEqual(@as(u16, 928), m.mark_share);
    try expectEqual(@as(u64, 4800), m.inflight_shortterm);
    // The share can fall to nothing.
    for (0..200) |_| {
        m.onCounts(1, 0);
        m.roundOfMarks(0, 0, false);
    }
    try expectEqual(@as(u16, 0), m.mark_share);
    // And the counts do not wrap.
    m.onCounts(std.math.maxInt(u32), std.math.maxInt(u32));
    m.onCounts(1, 1);
    try expect(m.capable_in_round == std.math.maxInt(u32) and m.ce_in_round == std.math.maxInt(u32));
    m.roundOfMarks(0, 0, false);
    try expectEqual(@as(u16, 64), m.mark_share);
}

test "marks by their share: while the model probes, half the packets marked say that so much in flight is too much; Startup ends on two such round trips in a row" {
    var m = fresh();
    m.by_share = true;
    m.state = .probe_bw_up;
    m.window = 96_000;
    m.bdp = 50_000;
    // One short of half.
    m.onCounts(100, 49);
    m.roundOfMarks(7, 60_000, false);
    try expect(m.inflight_shortterm == unbounded and m.inflight_longterm == unbounded and m.state == .probe_bw_up);
    m.onCounts(100, 50);
    m.roundOfMarks(7, 60_000, false);
    // What is in flight, which is more than 70 % of what the path holds; and the probe is over.
    try expectEqual(@as(u64, 60_000), m.inflight_longterm);
    try expect(m.state == .probe_bw_down and m.prev_probe_too_high and m.inflight_shortterm == unbounded);
    try expectEqual(@as(Instant, 7), m.cycle_at);
    // A sender without data learns no bound from it.
    m = fresh();
    m.by_share = true;
    m.state = .probe_bw_up;
    m.onCounts(4, 4);
    m.roundOfMarks(7, 60_000, true);
    try expect(m.inflight_longterm == unbounded and m.state == .probe_bw_down);

    // The round trip of the refill says nothing either way.
    m = fresh();
    m.by_share = true;
    m.state = .probe_bw_refill;
    m.onCounts(100, 100);
    m.roundOfMarks(7, 60_000, false);
    try expect(m.inflight_shortterm == unbounded and m.inflight_longterm == unbounded and m.state == .probe_bw_refill);

    // Startup: one such round trip is not enough, nor two with one between them that had fewer.
    m = fresh();
    m.by_share = true;
    m.onCounts(10, 5);
    m.roundOfMarks(0, 0, false);
    try expect(!m.full_bw_reached and m.startup_mark_rounds == 1);
    m.onCounts(10, 4);
    m.roundOfMarks(0, 0, false);
    try expect(!m.full_bw_reached and m.startup_mark_rounds == 0 and m.inflight_shortterm == unbounded);
    m.onCounts(10, 5);
    m.roundOfMarks(0, 0, false);
    try expect(!m.full_bw_reached);
    m.onCounts(10, 10);
    m.roundOfMarks(0, 0, false);
    try expect(m.full_bw_reached and m.startup_mark_rounds == 2);
    // A round trip without a capable packet between two of them is no round trip with fewer.
    m = fresh();
    m.by_share = true;
    m.onCounts(10, 5);
    m.roundOfMarks(0, 0, false);
    m.roundOfMarks(0, 0, false);
    m.onCounts(10, 5);
    m.roundOfMarks(0, 0, false);
    try expect(m.full_bw_reached);
    // Out of Startup the count is not kept.
    m.state = .drain;
    m.onCounts(10, 10);
    m.roundOfMarks(0, 0, false);
    try expectEqual(@as(u8, 0), m.startup_mark_rounds);
}

test "marks by their share are looked at when a round trip begins, in place of the answer to each mark" {
    var m = fresh();
    m.by_share = true;
    m.state = .drain;
    m.window = 90_000;
    m.onMark(5 * test_ms);
    m.onCounts(10, 10);
    m.onAcked(&rateless(10 * test_ms, 1200, 50_000));
    try expect(m.round_start and m.capable_in_round == 0);
    try expectEqual(@as(u64, 60_000), m.inflight_shortterm);
    // The answer to the single mark was not given: it would have left its instant.
    try expect(m.mark_at == null and m.marked == null);
    // Within the round trip the counts wait.
    m.onCounts(10, 10);
    var a = rateless(11 * test_ms, 1200, 50_000);
    a.newest.?.snapshot.delivered = 0;
    m.next_round_delivered = 5000;
    m.onAcked(&a);
    try expect(!m.round_start and m.capable_in_round == 10 and m.ce_in_round == 10);
    try expectEqual(@as(u64, 60_000), m.inflight_shortterm);
    // A frame that acknowledges nothing new answers no mark either.
    m.onMark(12 * test_ms);
    a.newest = null;
    a.delivered = 0;
    m.onAcked(&a);
    try expect(m.mark_at == null and m.inflight_shortterm == 60_000);

    // Without the option the counts are not looked at, and each mark is answered as before.
    var c = fresh();
    c.state = .drain;
    c.window = 90_000;
    c.onMark(5 * test_ms);
    c.onCounts(10, 10);
    c.onAcked(&rateless(10 * test_ms, 1200, 50_000));
    try expect(c.mark_share == share_one and c.capable_in_round == 10);
    try expectEqual(@as(u64, 63_000), c.inflight_shortterm);
    try expectEqual(@as(?Instant, 10 * test_ms), c.mark_at);
}

test "marks by their share: at a queue judged classic each mark is answered by itself, and the share is kept for later" {
    for ([_]State{ .drain, .probe_bw_up, .startup }) |state| {
        var m = fresh();
        m.by_share = true;
        m.queue.classic = true;
        m.queue.score = 2000;
        m.state = state;
        m.startup_mark_rounds = 1;
        m.window = 90_000;
        m.onMark(5 * test_ms);
        m.onCounts(10, 10);
        m.onAcked(&rateless(10 * test_ms, 1200, 50_000));
        // 70 % of the window, not two thirds of it.
        try expectEqual(@as(u64, 63_000), m.inflight_shortterm);
        try expectEqual(@as(?Instant, 10 * test_ms), m.mark_at);
        try expectEqual(@as(u16, share_one), m.mark_share);
        // Nor does a round trip full of marks say that so much in flight is too much.
        try expect(!m.prev_probe_too_high and m.inflight_longterm == unbounded);
        // The round trip spoke against it: ten marks of ten packets.
        try expectEqual(@as(i16, 2000 - 256), m.queue.score);
    }
}

test "marks by their share: the marks of a round trip are answered once, also when the judgement changes at its end" {
    // Nine of ten packets waited long and came without a mark: from here on classic. This round trip's mark was
    // answered by nobody yet, so the share answers it.
    var m = fresh();
    m.by_share = true;
    m.state = .drain;
    m.window = 90_000;
    m.queue.score = 200;
    var a = rateless(10 * test_ms, 1200, 50_000);
    a.path_rtt = 30 * test_ms;
    a.min_rtt = 20 * test_ms;
    m.onMark(5 * test_ms);
    m.onCounts(10, 1);
    m.onAcked(&a);
    try expect(m.round_start and m.queue.classic);
    try expect(m.mark_at == null and m.mark_share < share_one);
    try expectEqual(90_000 - mulDiv(90_000, m.mark_share, share_one * share_cut_den), m.inflight_shortterm);
    // The next one is answered by itself, in the frame that brings it.
    const before = m.inflight_shortterm;
    m.window = 50_000;
    a.now = 20 * test_ms;
    m.next_round_delivered = 1 << 40;
    m.onMark(15 * test_ms);
    m.onCounts(1, 1);
    m.onAcked(&a);
    try expect(!m.round_start and before > 35_000);
    try expectEqual(@as(u64, 35_000), m.inflight_shortterm);
    try expectEqual(@as(?Instant, 20 * test_ms), m.mark_at);

    // And back: the mark was answered by itself, and the share does not cut a second time.
    var b = fresh();
    b.by_share = true;
    b.state = .drain;
    b.window = 90_000;
    b.queue.score = 100;
    b.queue.classic = true;
    b.onMark(5 * test_ms);
    b.onCounts(10, 10);
    b.onAcked(&rateless(10 * test_ms, 1200, 50_000));
    try expect(b.round_start and !b.queue.classic);
    try expectEqual(@as(u64, 63_000), b.inflight_shortterm);
    try expectEqual(@as(?Instant, 10 * test_ms), b.mark_at);
}

test "the queue is judged by what each frame waited beyond the shortest round trip, a round trip at a time" {
    var m = fresh();
    m.by_share = true;
    m.state = .probe_bw_cruise;
    // The model's own, of the last ten seconds, has a queue in it that others keep standing; the path's does not.
    m.min_rtt = 44 * test_ms;
    m.min_rtt_at = 0;
    // 1200 octets take a millisecond.
    m.max_bw = 1_200_000;
    m.bw = 1_200_000;
    m.bw_shortterm = 1_200_000;
    var a = rateless(50 * test_ms, 2400, 50_000);
    a.newest.?.sent = 5 * test_ms;
    a.min_rtt = 40 * test_ms;
    // So that the sample's rate leaves the model's where it is.
    a.newest.?.snapshot.app_limited = true;
    m.next_round_delivered = 1 << 40;
    // At two and a half milliseconds it is what the packets themselves take; above it they waited.
    a.path_rtt = 42 * test_ms + test_ms / 2;
    m.onCounts(3, 0);
    m.onAcked(&a);
    try expect(m.queue.packets == 3 and m.queue.long_unmarked == 0);
    a.path_rtt = 42 * test_ms + test_ms / 2 + 1;
    m.onCounts(4, 1);
    m.onAcked(&a);
    try expect(m.queue.packets == 7 and m.queue.marks == 1 and m.queue.long_unmarked == 3);
    // Shorter than the shortest (the peer's delay is taken off here and not there), or not known: it did not wait.
    a.path_rtt = 30 * test_ms;
    m.onCounts(2, 0);
    m.onAcked(&a);
    a.path_rtt = null;
    m.onCounts(1, 0);
    m.onAcked(&a);
    try expect(m.queue.packets == 10 and m.queue.marks == 1 and m.queue.long_unmarked == 3);
    // The round trip ends: (3 - 1) / 10.
    m.next_round_delivered = 0;
    m.onAcked(&a);
    try expect(m.round_start and m.queue.packets == 0);
    try expectEqual(@as(i16, -2048 + 51), m.queue.score);

    // Without the option nobody asks.
    var c = fresh();
    c.onCounts(4, 1);
    a.path_rtt = 90 * test_ms;
    c.onAcked(&a);
    try expect(c.queue.packets == 0 and c.queue.score == -2048);
}

test "Drain ends after its third round trip even when what is in flight has not come down, also where the 32 bits of the count wrap" {
    for ([_]u64{ 10, (1 << 32) - 2 }) |from| {
        var m = fresh();
        m.state = .drain;
        m.window = 90_000;
        m.drain_from_round = @truncate(from);
        // No round trip begins with these: the count is what the test sets.
        var a = rateless(10 * test_ms, 1200, 50_000);
        m.next_round_delivered = 5000;
        m.round_count = from + max_drain_rounds;
        m.onAcked(&a);
        try expect(!m.round_start);
        try expectEqual(State.drain, m.state);
        m.round_count = from + max_drain_rounds + 1;
        a.now = 11 * test_ms;
        m.onAcked(&a);
        try expectEqual(State.probe_bw_down, m.state);
    }
}

test "what leaves at once is a millisecond of the pacing rate, two datagrams at least and 64 KiB at most" {
    for ([_][2]u64{ .{ 1_000_000, 2400 }, .{ 10_000_000, 9900 }, .{ 100_000_000, 65536 } }) |c| {
        var m = fresh();
        m.pacing_gain = cruise_pacing_gain;
        m.max_bw = c[0];
        m.onAcked(&rateless(test_ms, 1200, 0));
        try expectEqual(c[0] / 100 * 99, m.pacing_rate);
        try expectEqual(c[1], m.send_quantum);
    }
}

test "the rate of a sender without data counts only where it is no lower than the highest seen" {
    var m = fresh();
    m.max_bw_filter.update(max_bw_cycles - 1, 1000, 0);
    m.max_bw = 1000;
    m.cycle_count = 2;
    m.updateCongestionSignals(&.{ .rate = 500, .app_limited = true });
    try expectEqual(@as(u64, 1000), m.max_bw);
    // As high as the highest: it is that high still, and is kept for the cycles to come.
    m.updateCongestionSignals(&.{ .rate = 1000, .app_limited = true });
    m.cycle_count = 3;
    m.updateCongestionSignals(&.{ .rate = 500 });
    try expectEqual(@as(u64, 1000), m.max_bw);
}

test "what came acknowledged in a clump counts for no more than the window" {
    var m = fresh();
    m.updateAckAggregation(test_ms, 5000);
    try expectEqual(@as(u64, 5000), m.extra_acked);
    m = fresh();
    m.updateAckAggregation(test_ms, 50_000);
    try expectEqual(@as(u64, 12_000), m.extra_acked);
}

test "round trips of a sender without data do not say that the pipe is full" {
    var m = fresh();
    m.round_start = true;
    m.full_bw = 1000;
    for (0..3) |_| m.checkFullBwReached(&.{ .rate = 1000, .app_limited = true });
    try expect(m.full_bw_count == 0 and !m.full_bw_reached);
    for (0..3) |_| m.checkFullBwReached(&.{ .rate = 1000 });
    try expect(m.full_bw_count == 3 and m.full_bw_reached);
}

/// In Startup, in a recovery period that began at 100, at the start of a round trip with six losses.
fn lossy() Model {
    var m = fresh();
    m.loss_round_start = true;
    m.in_loss_recovery = true;
    m.recovery_start = 100;
    m.loss_events_in_round = startup_full_loss_count;
    m.bdp = 10_000;
    m.inflight_latest = 50_000;
    return m;
}

test "Startup ends on a round trip of the recovery period with six losses and more than 2 % lost, and on nothing less" {
    // 2.5 % of the flight.
    const high: Sample = .{ .lost = 300, .in_flight = 12_000 };
    var m = lossy();
    m.checkStartupHighLoss(&high, 101);
    try expect(m.full_bw_reached and m.undo_state == .startup);
    // What the last round trip delivered is the most that is known to fit, or the product of the path.
    try expectEqual(@as(u64, 50_000), m.inflight_longterm);
    m = lossy();
    m.bdp = 60_000;
    m.checkStartupHighLoss(&high, 101);
    try expectEqual(@as(u64, 60_000), m.inflight_longterm);

    // The period is over.
    m = lossy();
    m.in_loss_recovery = false;
    m.checkStartupHighLoss(&high, 101);
    try expect(!m.full_bw_reached);
    // Five losses.
    m = lossy();
    m.loss_events_in_round = startup_full_loss_count - 1;
    m.checkStartupHighLoss(&high, 101);
    try expect(!m.full_bw_reached);
    // 2 % and no more.
    m = lossy();
    m.checkStartupHighLoss(&.{ .lost = 240, .in_flight = 12_000 }, 101);
    try expect(!m.full_bw_reached);
    // The newest packet left at the instant the period began: the round trip is not of the period.
    m = lossy();
    m.checkStartupHighLoss(&high, 100);
    try expect(!m.full_bw_reached);
    // Not the start of a round trip.
    m = lossy();
    m.loss_round_start = false;
    m.checkStartupHighLoss(&high, 101);
    try expect(!m.full_bw_reached and m.undo_state == null and m.inflight_longterm == unbounded);
}

test "the shortest round trip is believed for ten seconds, the last instant of them included" {
    var m = fresh();
    m.min_rtt = 40 * test_ms;
    m.min_rtt_at = 5;
    m.updateMinRtt(5 + min_rtt_window, 50 * test_ms);
    try expect(!m.min_rtt_expired);
    try expectEqual(@as(u64, 40 * test_ms), m.min_rtt);
    m.updateMinRtt(6 + min_rtt_window, 50 * test_ms);
    try expect(m.min_rtt_expired);
    try expectEqual(@as(u64, 50 * test_ms), m.min_rtt);
    try expectEqual(@as(Instant, 6 + min_rtt_window), m.min_rtt_at);
}

test "before a round trip is known, any multiple of the path's product is the initial window" {
    var m = fresh();
    m.bw = 1_000_000;
    try expectEqual(@as(u64, 12_000), m.bdpMultiple(50));
    try expectEqual(@as(u64, 0), m.bdp);
    m.min_rtt = 40 * test_ms;
    try expectEqual(@as(u64, 20_000), m.bdpMultiple(50));
    try expectEqual(@as(u64, 40_000), m.bdp);
}

test "no window is below what leaves at once; the headroom is 15 %, one datagram at least, and leaves four" {
    var m = fresh();
    m.send_quantum = 30_000;
    try expectEqual(@as(u64, 30_000), m.quantized(100));
    m.state = .probe_bw_up;
    try expectEqual(@as(u64, 32_400), m.quantized(100));

    try expectEqual(unbounded, m.inflightWithHeadroom());
    m.inflight_longterm = 100_000;
    try expectEqual(@as(u64, 85_000), m.inflightWithHeadroom());
    // 15 % would be 900 octets.
    m.inflight_longterm = 6000;
    try expectEqual(@as(u64, 4800), m.inflightWithHeadroom());
    m.inflight_longterm = 5000;
    try expectEqual(@as(u64, 4800), m.inflightWithHeadroom());
}

test "going down, what a round trip delivers is counted anew" {
    var m = fresh();
    m.bw_latest = 5;
    m.inflight_latest = 7;
    m.loss_in_round = true;
    m.loss_events_in_round = 3;
    m.startProbeBwDown(test_ms);
    try expect(m.bw_latest == 0 and m.inflight_latest == 0 and !m.loss_in_round and m.loss_events_in_round == 0);
    try expect(m.state == .probe_bw_down and m.probe_stopping);
    try expectEqual(@as(Instant, test_ms), m.cycle_at);
    try expect(m.probe_wait >= 2 * std.time.ns_per_s and m.probe_wait <= 3 * std.time.ns_per_s);
}

test "a probe after one that lost too much stops where that one did, and is tried once more unless it lost too much there as well" {
    const s: Sample = .{};
    var m = fresh();
    m.full_bw_reached = true;
    m.state = .probe_bw_up;
    m.inflight_longterm = 20_000;
    m.prev_probe_too_high = true;
    // Below the old bound it is a probe like any other: down when the rate has stopped growing.
    try expect(!m.isTimeToGoDown(&s, 19_999));
    try expect(!m.prev_probe_precautionary);
    try expect(m.isTimeToGoDown(&s, 20_000));
    try expect(m.prev_probe_precautionary);

    // The round trip after it: lost too much again, so no more of it.
    m.state = .probe_bw_down;
    m.probe_stopping = true;
    m.round_start = true;
    try expect(!m.adaptLongtermModel(&s, 0));
    try expect(m.state == .probe_bw_down and !m.probe_stopping);
    // Lost nothing: once more, and that one is no longer out of caution.
    m.probe_stopping = true;
    m.prev_probe_too_high = false;
    try expect(m.adaptLongtermModel(&s, 0));
    try expect(m.state == .probe_bw_refill and !m.prev_probe_precautionary);
}

test "a probe that ends because the rate has stopped growing was not too high" {
    var m = fresh();
    m.full_bw_reached = true;
    m.state = .probe_bw_up;
    m.inflight_longterm = 20_000;
    m.prev_probe_too_high = true;
    m.full_bw_now = true;
    m.updateProbeBwCyclePhase(&.{}, &rateless(test_ms, 1200, 10_000));
    try expect(m.state == .probe_bw_down and !m.prev_probe_too_high and !m.prev_probe_precautionary);
}

test "the bound of a probe grows only while the window is held by it" {
    var m = fresh();
    m.full_bw_reached = true;
    m.state = .probe_bw_up;
    m.inflight_longterm = 20_000;
    m.probe_up_acked_per_step = 1200;
    m.window_limited = true;
    // The window is in full use, but below the bound: something else holds it.
    m.window = 10_000;
    try expect(!m.adaptLongtermModel(&.{}, 2400));
    try expectEqual(@as(u64, 20_000), m.inflight_longterm);
    try expectEqual(@as(u64, 0), m.probe_up_acked);
    // At the bound: a datagram more for each step acknowledged.
    m.window = 20_000;
    try expect(!m.adaptLongtermModel(&.{}, 3000));
    try expectEqual(@as(u64, 22_400), m.inflight_longterm);
    try expectEqual(@as(u64, 600), m.probe_up_acked);
    // Not in full use.
    m.window_limited = false;
    m.window = 22_400;
    try expect(!m.adaptLongtermModel(&.{}, 3000));
    try expectEqual(@as(u64, 22_400), m.inflight_longterm);
}

/// Cruising with a window of 50,000 when the round trip is found ten seconds old, and then in
/// ProbeRTT with little enough in flight at 3 ms.
fn probingRtt() !Model {
    const none: Sample = .{};
    var m = fresh();
    m.state = .probe_bw_cruise;
    m.full_bw_reached = true;
    m.window = 50_000;
    m.min_rtt_expired = true;
    // Just back from a pause: the round trip without a queue was seen there.
    m.idle_restart = true;
    m.checkProbeRtt(test_ms, &none, 30_000);
    try expect(m.state == .probe_bw_cruise);
    m.idle_restart = false;
    m.checkProbeRtt(test_ms, &none, 30_000);
    try expect(m.state == .probe_rtt and m.probe_rtt_done == null);
    try expectEqual(@as(u64, 50_000), m.prior_window);
    // No round trip is known to this model, so half the product of the path is the initial window.
    m.checkProbeRtt(2 * test_ms, &none, 12_001);
    try expect(m.probe_rtt_done == null);
    m.checkProbeRtt(3 * test_ms, &none, 12_000);
    try expectEqual(@as(?Instant, 3 * test_ms + probe_rtt_duration), m.probe_rtt_done);
    try expect(!m.probe_rtt_round_done);
    return m;
}

test "ProbeRTT lasts 200 ms and a round trip from when little enough is in flight, then the window comes back" {
    const none: Sample = .{};
    const done = 3 * test_ms + probe_rtt_duration;
    // The time is over, the round trip is not.
    var m = try probingRtt();
    m.round_start = false;
    m.checkProbeRtt(done + 100 * test_ms, &none, 12_000);
    try expect(m.state == .probe_rtt);
    // The round trip is over, at the last instant of the time.
    m = try probingRtt();
    m.round_start = true;
    m.checkProbeRtt(done, &none, 12_000);
    try expect(m.state == .probe_rtt and m.probe_rtt_round_done);
    m.round_start = false;
    m.checkProbeRtt(done + 1, &none, 12_000);
    try expect(m.state == .probe_bw_cruise);
    try expectEqual(@as(u64, 50_000), m.window);
    try expectEqual(@as(Instant, done + 1), m.min_rtt_at);

    // A Startup that it interrupted goes on.
    m = try probingRtt();
    m.full_bw_reached = false;
    m.round_start = true;
    m.checkProbeRtt(done + 1, &none, 12_000);
    try expect(m.state == .startup and m.pacing_gain == startup_pacing_gain);
}

test "the recovery period ends with a packet sent after it began, not with one of that instant" {
    var m = fresh();
    m.window = 5000;
    m.prior_window = 9000;
    m.onCongestion(100);
    m.leaveRecovery(100);
    try expect(m.in_loss_recovery);
    try expectEqual(@as(u64, 5000), m.window);
    m.leaveRecovery(101);
    try expect(!m.in_loss_recovery);
    try expectEqual(@as(u64, 9000), m.window);
}

test "the least window follows the size of the datagrams" {
    var m = fresh();
    m.window = 4800;
    m.max_datagram = 9000;
    m.setWindow(1200);
    try expectEqual(@as(u64, 36_000), m.window);

    var of_arm = fresh();
    var b: Bbr = .{ .window = 12_000 };
    b.attach(&of_arm);
    b.onPersistentCongestion(1452, 0);
    try expectEqual(@as(u16, 1452), of_arm.max_datagram);
    try expectEqual(@as(u64, 4 * 1452), b.window);
}

test {
    _ = @import("congestion_bbr_test.zig");
    _ = @import("congestion_bbr_vectors_test.zig");
}
