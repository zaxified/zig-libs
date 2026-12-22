// SPDX-License-Identifier: MIT

//! The deterministic discrete-event network engine.
//!
//! A `Sim` holds a topology (nodes + directed links with per-link latency /
//! jitter / loss / dup / reorder / bandwidth), a seeded message-mechanics PRNG,
//! and a single event queue ordered by (simulated time, insertion sequence) —
//! so same-time events break ties FIFO and a run replays byte-for-byte. The
//! algorithm under test is a caller-supplied `Protocol` (a small vtable of
//! start / message / timer hooks plus an invariant `check`); the engine never
//! bakes in any fabric specifics. Faults from a `fault.FaultTrace` are injected
//! as ordinary timed events, so connectivity/crash/partition changes interleave
//! with message delivery on the same clock.
//!
//! After EVERY event the engine runs the protocol's invariant `check`; the first
//! violation is captured (error + time) and the run stops with `.violated`,
//! returning the exact fault trace + event log as a reproducer. `replay` re-runs
//! a concrete trace (the deterministic oracle the shrinker calls in a tight
//! loop); `run` fuzzes a trace from the seed first, then replays it.
//!
//! Provenance: the VOPR approach — deterministic simulation, seeded fault
//! injection, invariant model-checking, reproduce-from-seed + delta-debug shrink
//! — is modeled after TigerBeetle's VOPR (design reference only; no code
//! consulted or copied) and generalized here from kv's single-store harness to a
//! message-passing network.

const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const fault = @import("fault.zig");
const Prng = @import("prng.zig").Prng;
const Allocator = std.mem.Allocator;

pub const NodeId = types.NodeId;
pub const Time = types.Time;

// ── topology configuration ───────────────────────────────────────────────────

pub const LinkConfig = struct {
    /// Base one-way latency in ticks.
    latency: Time = 1,
    /// Uniform extra delay drawn in [0, jitter].
    jitter: Time = 0,
    /// Per-message drop probability, parts per mille.
    loss_permille: u16 = 0,
    /// Per-message duplicate probability, parts per mille.
    dup_permille: u16 = 0,
    /// Probability (parts per mille) a message gets `reorder_extra` extra delay.
    reorder_permille: u16 = 0,
    reorder_extra: Time = 0,
    /// Optional serialization delay: +`payload.len / bandwidth` ticks. null = infinite.
    bandwidth: ?u64 = null,
};

pub const LinkConfigError = error{
    /// A `_permille` field of `LinkConfig` exceeded 1000 (100%) — see
    /// `Sim.addLink` (audit F13).
    InvalidPermille,
    /// An end of the link is not a node of the simulation.
    UnknownNode,
};

pub const NodeConfig = struct {
    /// Constant offset added to the node's observed clock (see `Sim.clock`).
    clock_skew: i64 = 0,
};

// ── event log (human-readable trace + determinism fingerprint) ───────────────

pub const LogEntry = struct {
    time: Time = 0,
    seq: u64 = 0,
    tag: Tag,
    a: i64 = 0,
    b: i64 = 0,
    c: i64 = 0,

    pub const Tag = enum {
        start,
        deliver,
        drop,
        dup,
        timer,
        fault,
        crash,
        restart,
        violation,
    };
};

/// Test-only counter (audit F10 regression guard): how many `LogEntry`
/// records have actually been stored via `Sim.append` since the last
/// `resetLogEntriesStoredForTesting()`. A stopwatch is the wrong oracle for
/// "did a disabled log actually stay empty" -- flaky under full-gate load,
/// since a defect that makes the two arms cost the SAME (rather than one
/// costing strictly less) can pass a loose `<=` timing check by luck. This
/// counts the one thing `want_log` is actually supposed to gate: `Counter`
/// is `void` outside a test build, so the increment compiles to nothing
/// there (see `whois`'s `lines_scanned` / `bitcointx`'s `instrument.zig` for
/// the same pattern elsewhere in this repo).
const LogStoreCounter = if (builtin.is_test) usize else void;
const log_store_counter_init: LogStoreCounter = if (builtin.is_test) 0 else {};
var log_entries_stored_for_testing: LogStoreCounter = log_store_counter_init;

/// Reset the log-store counter. Test builds only.
pub fn resetLogEntriesStoredForTesting() void {
    if (builtin.is_test) log_entries_stored_for_testing = 0;
}

/// Entries actually stored (past the `want_log` gate) since the last reset
/// (always 0 outside a test build). Test builds only.
pub fn logEntriesStoredForTesting() usize {
    return if (builtin.is_test) log_entries_stored_for_testing else 0;
}

/// Ordered record of everything the engine did, plus a rolling fingerprint of
/// it (the determinism witness: identical runs ⇒ identical fingerprint & log).
pub const Log = struct {
    entries: std.ArrayList(LogEntry) = .empty,

    pub fn deinit(self: *Log, gpa: Allocator) void {
        self.entries.deinit(gpa);
        self.* = undefined;
    }

    pub fn copyFrom(self: *Log, gpa: Allocator, other: *const Log) Allocator.Error!void {
        self.entries.clearRetainingCapacity();
        try self.entries.appendSlice(gpa, other.entries.items);
    }

    /// Structural equality — used by determinism tests.
    pub fn eql(x: *const Log, y: *const Log) bool {
        if (x.entries.items.len != y.entries.items.len) return false;
        for (x.entries.items, y.entries.items) |ex, ey| {
            if (!std.meta.eql(ex, ey)) return false;
        }
        return true;
    }
};

const fp_prime: u64 = 0x100000001b3; // FNV-ish odd multiplier

fn foldFingerprint(fp: u64, e: LogEntry) u64 {
    var h = fp;
    h = h *% fp_prime +% @backingInt(e.tag);
    h = h *% fp_prime +% e.time;
    h = h *% fp_prime +% e.seq;
    h = h *% fp_prime +% @as(u64, @bitCast(e.a));
    h = h *% fp_prime +% @as(u64, @bitCast(e.b));
    h = h *% fp_prime +% @as(u64, @bitCast(e.c));
    return h;
}

// ── the protocol seam (the algorithm under test) ─────────────────────────────

/// The caller's algorithm, as a small vtable over an opaque context. Every hook
/// receives the live `*Sim` so it can `send`, `setTimer`, and read the topology
/// and clocks. The engine owns topology + scheduling; the protocol owns all of
/// its own per-node state (in `ctx`).
pub const Protocol = struct {
    ctx: *anyopaque,
    /// Called for every non-crashed node at t=0, and again for a node when it
    /// restarts. Optional (a protocol may bootstrap purely reactively).
    onStartFn: ?*const fn (ctx: *anyopaque, sim: *Sim, node: NodeId) anyerror!void = null,
    /// Called when a message is delivered to `node` from `from`.
    onMessageFn: *const fn (ctx: *anyopaque, sim: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void,
    /// Called when a timer fires on a non-crashed node.
    onTimerFn: ?*const fn (ctx: *anyopaque, sim: *Sim, node: NodeId, timer_id: u64) anyerror!void = null,
    /// The invariant predicate, checked after EVERY event. Returning an error is
    /// an invariant violation: the engine captures it and stops the run.
    checkFn: ?*const fn (ctx: *anyopaque, sim: *const Sim) anyerror!void = null,
    /// Clear all per-node state to its t=0 baseline. Called at the start of
    /// every drive so a ctx can be reused across many replays (the shrinker
    /// re-runs the same ctx thousands of times).
    ///
    /// audit F3 (HIGH): this used to be `?*const fn (...) void = null`,
    /// documented as "Optional but recommended" -- but `build` constructs a
    /// fresh `Sim` on every call while `case.protocol.ctx` is the SAME
    /// pointer every time, so a protocol without a reset silently leaks
    /// state across runs (measured: one `Case`, three `replay`s, no
    /// `resetFn` -> fingerprints `1573edbee379c84c` / `449c13c4c38d15d6` /
    /// `223351334e2663c3`, outcomes `ok` -> `violated` -> `violated`, while
    /// the SAME case WITH a `resetFn` gives the same fingerprint all three
    /// times). Determinism is this module's headline guarantee, and a
    /// missing reset is exactly the kind of mistake a shrinker running the
    /// same ctx thousands of times turns into a false "minimal" reproducer.
    /// All 7 in-repo consumers already supply one, so making it mandatory
    /// costs them nothing; a caller with genuinely no per-node state to
    /// clear supplies a no-op function, which is one line and puts the
    /// "no reset needed" decision in the diff instead of in an omission.
    resetFn: *const fn (ctx: *anyopaque) void,
};

/// Build a fresh topology and (optionally) any initial state. Called with an
/// empty `*Sim`; must add nodes/links deterministically (no unseeded randomness).
pub const Scenario = *const fn (sim: *Sim) anyerror!void;

/// The invariant-independent inputs of a run: what to build, which algorithm,
/// how long to run. Copyable — the shrinker clones it with a different seed.
pub const Case = struct {
    seed: u64,
    scenario: Scenario,
    protocol: Protocol,
    /// Stop once the earliest queued event is past this time.
    until: Time,
    /// Hard backstop on processed events (guards a mis-specified invariant from
    /// spinning forever on a live-locked protocol).
    max_events_cap: u64 = 5_000_000,
    /// Optional cap on cumulative delivered-payload bytes for the run — see
    /// `Sim.max_live_bytes` (audit F11). `null` (the default) is today's
    /// behaviour, unbounded; a caller building a `Sim` directly instead of
    /// through `build`/`replay`/`run` sets `sim.max_live_bytes` the same way
    /// `want_log` is set post-init.
    max_live_bytes: ?usize = null,
};

/// audit F2 (HIGH): `.ok` used to mean two different things -- "the run
/// finished (queue drained or `until` reached)" and "the run hit
/// `Case.max_events_cap` and was cut off" -- and `RunResult` had no field to
/// tell them apart. `Case.max_events_cap`'s own doc calls it a backstop
/// against "a mis-specified invariant... spinning forever on a live-locked
/// protocol", but a caller reading `.ok` cannot distinguish that from a
/// protocol that legitimately ran to completion: measured with a protocol
/// whose `onTimer` reschedules itself at the same tick forever (a live-lock)
/// and `max_events_cap = 10_000` -- `outcome = .ok`, `events_processed =
/// 10_000`, `violation = null`, identical in shape to a clean finish.
/// `isis-sim` already worked around this by re-deriving the same condition
/// itself (`events_processed >= case.max_events_cap`) outside the engine;
/// `.cap_exceeded` moves that check to where the authoritative state already
/// lives, for isis-sim and the other 6 consumers alike.
pub const RunOutcome = enum { ok, violated, cap_exceeded };

pub const Violation = struct {
    err: anyerror,
    time: Time,
    events_processed: u64,
};

pub const RunResult = struct {
    outcome: RunOutcome,
    events_processed: u64,
    fingerprint: u64,
    violation: ?Violation = null,
};

pub const TopoOwned = struct {
    node_count: usize,
    /// gpa-owned — free with `gpa.free(links)`.
    links: []fault.Link,
};

pub const GenResult = struct {
    result: RunResult,
    /// The fuzzed schedule the run used — the reproducer. Owned; call `deinit`.
    trace: fault.FaultTrace,
};

// ── internal records ─────────────────────────────────────────────────────────

const NodeRec = struct {
    clock_offset: i64,
    crashed: bool = false,
};

const LinkRec = struct {
    a: NodeId,
    b: NodeId,
    cfg: LinkConfig,
    up: bool = true,
    drop_pending: u32 = 0,
    dup_pending: u32 = 0,
    delay_pending: Time = 0,
};

const ActivePartition = struct {
    id: u32,
    cut: []NodeId, // owned by sim.arena -- kept for the log's `.c = cut.len`
    /// `cut` as a bitset over node ids, owned by sim.arena (audit F15:
    /// `severed()` used to do two `indexOfScalar` scans of `cut` -- O(|cut|)
    /// each -- for EVERY active partition on EVERY delivery. Membership is
    /// now O(1). `bit_length` is the node count as of this fault's apply time
    /// (topology is always built before any fault, so this equals
    /// `nodes.items.len` for the run's whole remaining lifetime in every
    /// known caller) -- `isNodeInCut` below still checks against it rather
    /// than assuming, so a node id added afterward reads as "not cut" instead
    /// of tripping `DynamicBitSetUnmanaged.isSet`'s bounds assert.
    cut_set: std.DynamicBitSetUnmanaged,
};

fn isNodeInCut(set: *const std.DynamicBitSetUnmanaged, node: NodeId) bool {
    const idx: usize = node;
    return idx < set.bit_length and set.isSet(idx);
}

const EKind = union(enum) {
    deliver: struct { from: NodeId, to: NodeId, payload: []const u8 },
    timer: struct { node: NodeId, timer_id: u64 },
    fault: fault.FaultKind,
};

const Event = struct {
    time: Time,
    seq: u64,
    kind: EKind,
};

fn eventLess(x: Event, y: Event) bool {
    if (x.time != y.time) return x.time < y.time;
    return x.seq < y.seq;
}

/// Binary min-heap over (time, seq). Hand-rolled so ordering is fully explicit
/// and deterministic.
const EventHeap = struct {
    items: std.ArrayList(Event) = .empty,

    fn deinit(self: *EventHeap, gpa: Allocator) void {
        self.items.deinit(gpa);
    }

    fn push(self: *EventHeap, gpa: Allocator, ev: Event) Allocator.Error!void {
        try self.items.append(gpa, ev);
        var i = self.items.items.len - 1;
        while (i > 0) {
            const parent = (i - 1) / 2;
            if (eventLess(self.items.items[i], self.items.items[parent])) {
                std.mem.swap(Event, &self.items.items[i], &self.items.items[parent]);
                i = parent;
            } else break;
        }
    }

    fn peekTime(self: *const EventHeap) ?Time {
        if (self.items.items.len == 0) return null;
        return self.items.items[0].time;
    }

    fn pop(self: *EventHeap) Event {
        const s = &self.items;
        const root = s.items[0];
        const last = s.items[s.items.len - 1];
        s.items.len -= 1;
        if (s.items.len > 0) {
            s.items[0] = last;
            var i: usize = 0;
            const n = s.items.len;
            while (true) {
                const l = 2 * i + 1;
                const r = 2 * i + 2;
                var smallest = i;
                if (l < n and eventLess(s.items[l], s.items[smallest])) smallest = l;
                if (r < n and eventLess(s.items[r], s.items[smallest])) smallest = r;
                if (smallest == i) break;
                std.mem.swap(Event, &s.items[i], &s.items[smallest]);
                i = smallest;
            }
        }
        return root;
    }
};

// ── the engine ───────────────────────────────────────────────────────────────

pub const Sim = struct {
    gpa: Allocator,
    /// Owns message payloads + partition cuts for the duration of a run.
    arena: std.heap.ArenaAllocator,
    prng: Prng,
    protocol: Protocol,
    nodes: std.ArrayList(NodeRec) = .empty,
    links: std.ArrayList(LinkRec) = .empty,
    /// Per-node out-adjacency: `out_adj.items[a]` holds the indices into
    /// `links` of every link whose `a` is that node.
    ///
    /// Without it both `findLink` and `neighbors` scan EVERY link. `findLink`
    /// runs on every `send`, and consumers call `neighbors` per received
    /// message (`df-elect` does), so a run cost O(messages x links) — the
    /// reason a 1000-node fleet sim was out of reach. Links are append-only,
    /// so keeping this current is one append per `addLink`.
    out_adj: std.ArrayList(std.ArrayList(u32)) = .empty,
    partitions: std.ArrayList(ActivePartition) = .empty,
    queue: EventHeap = .{},
    now: Time = 0,
    seq: u64 = 0,
    events_processed: u64 = 0,
    fingerprint: u64 = 0,
    until: Time,
    max_events_cap: u64,
    log: *Log,
    /// audit F10: `replay` built a full `Log` (including the tight ddmin
    /// shrink loop, which calls it with `log_out = null` thousands of times)
    /// even when nothing ever reads it — measured ~40% of a replay's time.
    /// `log_out` is consulted only AFTER the run finishes, so `replay` now
    /// sets this to `false` up front when it has nowhere to put the log.
    /// Default `true`: every direct `Sim.init` caller (3 in-repo consumers
    /// construct a `Sim` themselves and read `.log` afterward) is unaffected
    /// — only `replay`'s own internal `Sim` ever turns this off. The
    /// fingerprint is unaffected either way: `append` folds it unconditionally.
    want_log: bool = true,
    violation: ?Violation = null,
    /// audit F11: cumulative bytes ever handed to `send`'s payload copies
    /// (the arena that backs them is freed only at `deinit`, not as messages
    /// are delivered) — a running total across the WHOLE run, not a live/
    /// in-flight count. `null` (the default) is today's behaviour, unbounded:
    /// measured at 20 000 sends of 64 KiB, `VmHWM` grows by the full
    /// 1250 MiB, identically in Debug/ReleaseSafe/ReleaseFast/ReleaseSmall.
    /// Set to bound a long or adversarial run instead of discovering the
    /// limit as an OOM kill outside the process's own control.
    max_live_bytes: ?usize = null,
    live_bytes: usize = 0,

    pub fn init(gpa: Allocator, seed: u64, protocol: Protocol, log: *Log, until: Time, cap: u64) Sim {
        return .{
            .gpa = gpa,
            .arena = std.heap.ArenaAllocator.init(gpa),
            .prng = Prng.init(seed),
            .protocol = protocol,
            .until = until,
            .max_events_cap = cap,
            .log = log,
        };
    }

    pub fn deinit(self: *Sim) void {
        self.nodes.deinit(self.gpa);
        self.links.deinit(self.gpa);
        for (self.out_adj.items) |*a| a.deinit(self.gpa);
        self.out_adj.deinit(self.gpa);
        self.partitions.deinit(self.gpa);
        self.queue.deinit(self.gpa);
        self.arena.deinit();
        self.* = undefined;
    }

    // ── topology building (called from a Scenario) ───────────────────────────

    pub fn addNode(self: *Sim, cfg: NodeConfig) Allocator.Error!NodeId {
        const id: NodeId = @intCast(self.nodes.items.len);
        try self.nodes.append(self.gpa, .{ .clock_offset = cfg.clock_skew });
        errdefer _ = self.nodes.pop();
        try self.out_adj.append(self.gpa, .empty);
        return id;
    }

    pub fn addLink(self: *Sim, a: NodeId, b: NodeId, cfg: LinkConfig) (Allocator.Error || LinkConfigError)!void {
        // audit F13: `Prng.permille(rate)` is `below(1000) < rate`, which for
        // any `rate > 1000` is trivially true every time — a caller who
        // mistypes "5%" as `loss_permille = 5000` (instead of `50`) gets a
        // permanently dead link, not a config error, and the protocol under
        // test then passes trivially because nothing is ever delivered.
        // Rejected at the boundary where the value enters, mirroring
        // `fault.ConfigError.ZeroHorizon`.
        if (cfg.loss_permille > 1000 or cfg.dup_permille > 1000 or cfg.reorder_permille > 1000)
            return error.InvalidPermille;
        if (!self.hasNode(a) or !self.hasNode(b)) return error.UnknownNode;
        const idx: u32 = @intCast(self.links.items.len);
        try self.links.append(self.gpa, .{ .a = a, .b = b, .cfg = cfg });
        errdefer _ = self.links.pop();
        try self.out_adj.items[a].append(self.gpa, idx);
    }

    fn hasNode(self: *const Sim, node: NodeId) bool {
        return node < self.nodes.items.len;
    }

    /// Add both directions with the same config. `error.UnknownNode` and
    /// `error.InvalidPermille` are raised before either direction is added.
    pub fn addBiLink(self: *Sim, a: NodeId, b: NodeId, cfg: LinkConfig) (Allocator.Error || LinkConfigError)!void {
        try self.addLink(a, b, cfg);
        try self.addLink(b, a, cfg);
    }

    // ── protocol-facing API (used inside hooks) ──────────────────────────────

    pub fn timeNow(self: *const Sim) Time {
        return self.now;
    }

    pub fn nodeCount(self: *const Sim) usize {
        return self.nodes.items.len;
    }

    /// The node's OWN observed clock (global time + its skew/jump offset); the
    /// global time for an id that is not a node.
    pub fn clock(self: *const Sim, node: NodeId) i64 {
        if (!self.hasNode(node)) return self.now_as_i64();
        return self.now_as_i64() +| self.nodes.items[node].clock_offset;
    }

    /// Fill `out` with `node`'s out-neighbors; returns how many were written.
    /// Fails closed rather than silently truncating (audit F2): a node with
    /// more out-neighbors than `out` can hold previously dropped the excess
    /// with no signal, which could mask (or fabricate) a protocol bug under
    /// a scenario the caller never sized its buffer for — exactly the class
    /// of failure this simulator exists to catch, not hide.
    pub fn neighbors(self: *const Sim, node: NodeId, out: []NodeId) error{ TooManyNeighbors, UnknownNode }!usize {
        if (!self.hasNode(node)) return error.UnknownNode;
        const adj = self.out_adj.items[node].items;
        if (adj.len > out.len) return error.TooManyNeighbors;
        for (adj, 0..) |idx, n| out[n] = self.links.items[idx].b;
        return adj.len;
    }

    /// Failures `send` can report on top of `Allocator.Error`.
    pub const SendError = Allocator.Error || error{
        /// `max_live_bytes` is set and this payload copy would push the
        /// run's cumulative delivered-byte count over it (audit F11).
        LiveBytesExceeded,
    };

    /// Charge `n` bytes against `max_live_bytes`, loudly, BEFORE the
    /// allocation that would spend them — a caller who set the cap gets
    /// `error.LiveBytesExceeded` instead of an unbounded arena silently
    /// growing past whatever budget they had in mind.
    fn chargeLiveBytes(self: *Sim, n: usize) error{LiveBytesExceeded}!void {
        if (self.max_live_bytes) |max| {
            if (self.live_bytes + n > max) return error.LiveBytesExceeded;
        }
        self.live_bytes += n;
    }

    /// Schedule delivery of `payload` (copied) from `from` to `to`, subject to
    /// the link's latency/jitter/loss/dup/reorder and any one-shot fault armed
    /// on it. Connectivity (link-down / partition / crashed receiver) is checked
    /// at DELIVERY time, so a link that fails after send drops the in-flight message.
    /// Without a link (an id that is not a node has none) the message is logged
    /// as dropped: a protocol may well follow an address out of a hostile packet.
    pub fn send(self: *Sim, from: NodeId, to: NodeId, payload: []const u8) SendError!void {
        const link = self.findLink(from, to) orelse {
            self.append(.{ .tag = .drop, .a = from, .b = to });
            return;
        };
        if (link.drop_pending > 0) {
            link.drop_pending -= 1;
            self.append(.{ .tag = .drop, .a = from, .b = to });
            return;
        }
        if (self.prng.permille(link.cfg.loss_permille)) {
            self.append(.{ .tag = .drop, .a = from, .b = to });
            return;
        }

        var delay: Time = link.cfg.latency;
        if (link.cfg.jitter > 0) delay +|= self.prng.belowWide(link.cfg.jitter +| 1);
        if (link.cfg.bandwidth) |bw| {
            if (bw > 0) delay +|= payload.len / bw;
        }
        if (link.cfg.reorder_extra > 0 and self.prng.permille(link.cfg.reorder_permille))
            delay +|= self.prng.belowWide(link.cfg.reorder_extra +| 1);
        if (link.delay_pending > 0) {
            delay +|= link.delay_pending;
            link.delay_pending = 0;
        }

        try self.chargeLiveBytes(payload.len);
        const buf = try self.arena.allocator().dupe(u8, payload);
        try self.pushDeliver(from, to, buf, self.now +| delay);

        const dup_cfg = self.prng.permille(link.cfg.dup_permille);
        if (link.dup_pending > 0 or dup_cfg) {
            if (link.dup_pending > 0) link.dup_pending -= 1;
            try self.chargeLiveBytes(payload.len);
            const buf2 = try self.arena.allocator().dupe(u8, payload);
            // +1 tick so the copy is distinguishable and ordering stays total.
            try self.pushDeliver(from, to, buf2, self.now +| delay +| 1);
            self.append(.{ .tag = .dup, .a = from, .b = to });
        }
    }

    /// Fires at `timeNow() + delay`, saturating at the end of the time range.
    pub fn setTimer(self: *Sim, node: NodeId, delay: Time, timer_id: u64) (Allocator.Error || error{UnknownNode})!void {
        if (!self.hasNode(node)) return error.UnknownNode;
        try self.queue.push(self.gpa, .{
            .time = self.now +| delay,
            .seq = self.nextSeq(),
            .kind = .{ .timer = .{ .node = node, .timer_id = timer_id } },
        });
    }

    // ── internals ────────────────────────────────────────────────────────────

    fn nextSeq(self: *Sim) u64 {
        const s = self.seq;
        self.seq += 1;
        return s;
    }

    fn findLink(self: *Sim, a: NodeId, b: NodeId) ?*LinkRec {
        if (a >= self.out_adj.items.len) return null;
        for (self.out_adj.items[a].items) |idx| {
            const l = &self.links.items[idx];
            if (l.b == b) return l;
        }
        return null;
    }

    fn pushDeliver(self: *Sim, from: NodeId, to: NodeId, payload: []const u8, at: Time) Allocator.Error!void {
        try self.queue.push(self.gpa, .{
            .time = at,
            .seq = self.nextSeq(),
            .kind = .{ .deliver = .{ .from = from, .to = to, .payload = payload } },
        });
    }

    fn append(self: *Sim, partial: LogEntry) void {
        var e = partial;
        e.time = self.now;
        e.seq = self.nextSeq();
        self.fingerprint = foldFingerprint(self.fingerprint, e);
        if (!self.want_log) return; // audit F10: nothing will ever read this entry
        if (builtin.is_test) log_entries_stored_for_testing += 1;
        // Best-effort: a log OOM must not corrupt the deterministic fingerprint,
        // which is already folded above.
        self.log.entries.append(self.gpa, e) catch {};
    }

    /// Is a → b currently severed (no link, link down, or a partition cuts it)?
    fn severed(self: *Sim, a: NodeId, b: NodeId) bool {
        const link = self.findLink(a, b) orelse return true;
        if (!link.up) return true;
        for (self.partitions.items) |p| {
            const in_a = isNodeInCut(&p.cut_set, a);
            const in_b = isNodeInCut(&p.cut_set, b);
            if (in_a != in_b) return true;
        }
        return false;
    }

    fn apply(self: *Sim, ev: Event) anyerror!void {
        switch (ev.kind) {
            .deliver => |d| {
                if (self.nodes.items[d.to].crashed or self.severed(d.from, d.to)) {
                    self.append(.{ .tag = .drop, .a = d.from, .b = d.to });
                    return;
                }
                self.append(.{ .tag = .deliver, .a = d.from, .b = d.to, .c = @intCast(d.payload.len) });
                self.protocol.onMessageFn(self.protocol.ctx, self, d.to, d.from, d.payload) catch |e| try self.hookErr(e);
            },
            .timer => |t| {
                if (self.nodes.items[t.node].crashed) return;
                // @bitCast, not @intCast: timer ids are arbitrary u64s (the API
                // contract of `setTimer`), including sentinels near maxInt(u64),
                // and the log field only needs a lossless, deterministic image.
                self.append(.{ .tag = .timer, .a = t.node, .b = @bitCast(t.timer_id) });
                if (self.protocol.onTimerFn) |f| f(self.protocol.ctx, self, t.node, t.timer_id) catch |e| try self.hookErr(e);
            },
            .fault => |fk| try self.applyFault(fk),
        }
    }

    /// Errors that stay a distinct, raw-propagated Zig error instead of
    /// being folded into a `RunResult.violation` by `hookErr` below -- each
    /// is a deliberate, already-designed engine signal a direct caller of
    /// `replay`/`run` handles explicitly, not a protocol-correctness
    /// finding for `findFailing`/`shrink` to report:
    ///   - `OutOfMemory`: genuine allocator exhaustion; there is nothing
    ///     about the PROTOCOL to report.
    ///   - `LiveBytesExceeded` (audit F11): the run hit the resource cap the
    ///     caller configured via `Sim.max_live_bytes` on purpose, to be told
    ///     "this run grew too large" -- not "the protocol is broken".
    fn isEngineSignal(e: anyerror) bool {
        return e == error.OutOfMemory or e == error.LiveBytesExceeded;
    }

    /// audit F8 (MED): a hook (`onStart`/`onMessage`/`onTimer`) that returns
    /// an error instead of tripping the invariant `check` used to propagate
    /// raw out of `drive` -- and the two callers that matter disagreed about
    /// what that meant. `findFailing` let it kill the WHOLE seed sweep via
    /// `try sim.run(...)` (measured: a protocol that throws
    /// `error.ProtocolBlewUp` on its third message makes `findFailing`
    /// propagate that error with no seed, no trace, nothing to reproduce).
    /// `shrink`'s `Ctx.keeps` caught the identical shape of failure and
    /// silently read it as "not reproduced" (`catch return false`) -- so the
    /// one case that needs a reproducer most (the protocol crashing outright
    /// rather than failing an invariant) got the least support from either
    /// half of the harness. Capturing it HERE, uniformly, as a violation
    /// (same representation `checkInvariant` already uses) means BOTH
    /// `findFailing` (checks `outcome == .violated`) and `Ctx.keeps` (checks
    /// `outcome == .violated and violation.?.err == target`) already handle
    /// it correctly with no changes of their own -- the ambiguity was never
    /// really in shrink.zig, it was in what `drive` handed both of them.
    fn hookErr(self: *Sim, e: anyerror) anyerror!void {
        if (isEngineSignal(e)) return e;
        if (self.violation == null) {
            self.violation = .{ .err = e, .time = self.now, .events_processed = self.events_processed };
            self.append(.{ .tag = .violation, .a = self.now_as_i64() });
        }
    }

    fn applyFault(self: *Sim, fk: fault.FaultKind) anyerror!void {
        switch (fk) {
            .link_down => |l| {
                if (self.findLink(l.a, l.b)) |link| link.up = false;
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = l.a, .c = l.b });
            },
            .link_up => |l| {
                if (self.findLink(l.a, l.b)) |link| link.up = true;
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = l.a, .c = l.b });
            },
            .partition => |p| {
                const cut = try self.arena.allocator().dupe(NodeId, p.cut);
                var cut_set = try std.DynamicBitSetUnmanaged.initEmpty(self.arena.allocator(), self.nodes.items.len);
                for (cut) |n| if (n < self.nodes.items.len) cut_set.set(n);
                try self.partitions.append(self.gpa, .{ .id = p.id, .cut = cut, .cut_set = cut_set });
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = p.id, .c = @intCast(p.cut.len) });
            },
            .heal => |h| {
                var i: usize = 0;
                while (i < self.partitions.items.len) {
                    if (self.partitions.items[i].id == h.id) {
                        _ = self.partitions.orderedRemove(i);
                    } else i += 1;
                }
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = h.id });
            },
            .crash_node => |c| {
                // audit F1: `replay` is public and takes a trace from
                // anywhere (a hand-edited reproducer, a shrunk trace applied
                // to a smaller topology, ...) — unlike `fault.generate`,
                // which only ever draws ids bounded by its own topology. An
                // unchecked index here panicked in Debug and wrote past the
                // array in ReleaseFast while still reporting `outcome = .ok`.
                if (c.node >= self.nodes.items.len) return error.UnknownNode;
                self.nodes.items[c.node].crashed = true;
                self.append(.{ .tag = .crash, .a = c.node });
            },
            .restart_node => |r| {
                if (r.node >= self.nodes.items.len) return error.UnknownNode;
                self.nodes.items[r.node].crashed = false;
                self.append(.{ .tag = .restart, .a = r.node });
                if (self.protocol.onStartFn) |f| f(self.protocol.ctx, self, r.node) catch |e| try self.hookErr(e);
            },
            .clock_jump => |j| {
                if (j.node >= self.nodes.items.len) return error.UnknownNode;
                self.nodes.items[j.node].clock_offset +|= j.delta;
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = j.node, .c = j.delta });
            },
            .drop_once => |l| {
                if (self.findLink(l.a, l.b)) |link| link.drop_pending += 1;
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = l.a, .c = l.b });
            },
            .dup_once => |l| {
                if (self.findLink(l.a, l.b)) |link| link.dup_pending += 1;
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = l.a, .c = l.b });
            },
            .delay_once => |d| {
                if (self.findLink(d.a, d.b)) |link| link.delay_pending +|= d.extra;
                self.append(.{ .tag = .fault, .a = @backingInt(std.meta.activeTag(fk)), .b = d.a, .c = d.b });
            },
        }
    }

    fn checkInvariant(self: *Sim) void {
        if (self.violation != null) return;
        const f = self.protocol.checkFn orelse return;
        f(self.protocol.ctx, self) catch |e| {
            self.violation = .{ .err = e, .time = self.now, .events_processed = self.events_processed };
            self.append(.{ .tag = .violation, .a = self.now_as_i64() });
        };
    }

    fn now_as_i64(self: *const Sim) i64 {
        return std.math.cast(i64, self.now) orelse std.math.maxInt(i64);
    }

    fn injectFaults(self: *Sim, trace: []const fault.FaultEvent) Allocator.Error!void {
        for (trace) |fe| {
            try self.queue.push(self.gpa, .{
                .time = fe.time,
                .seq = self.nextSeq(),
                .kind = .{ .fault = fe.kind },
            });
        }
    }

    fn drive(self: *Sim) anyerror!RunOutcome {
        // audit F3: no longer optional -- see `Protocol.resetFn`'s doc.
        self.protocol.resetFn(self.protocol.ctx);

        // Bootstrap: start every non-crashed node at t=0.
        if (self.protocol.onStartFn) |f| {
            var i: NodeId = 0;
            while (i < self.nodes.items.len) : (i += 1) {
                if (!self.nodes.items[i].crashed) f(self.protocol.ctx, self, i) catch |e| try self.hookErr(e);
                if (self.violation != null) break; // audit F8: don't keep bootstrapping past a captured crash
            }
        }
        self.append(.{ .tag = .start, .a = @intCast(self.nodes.items.len) });
        self.checkInvariant();
        if (self.violation != null) return .violated;

        while (self.queue.peekTime()) |t| {
            if (t > self.until) break;
            // audit F2: report the cap distinctly instead of falling through
            // to the same `.ok` a clean finish returns below -- see
            // `RunOutcome.cap_exceeded`'s doc.
            if (self.events_processed >= self.max_events_cap) return .cap_exceeded;
            const ev = self.queue.pop();
            self.now = ev.time;
            try self.apply(ev);
            self.events_processed += 1;
            self.checkInvariant();
            if (self.violation != null) return .violated;
        }
        return .ok;
    }
};

// ── top-level drivers ────────────────────────────────────────────────────────

fn build(gpa: Allocator, case: Case, log: *Log) anyerror!Sim {
    var sim = Sim.init(gpa, case.seed, case.protocol, log, case.until, case.max_events_cap);
    errdefer sim.deinit();
    sim.max_live_bytes = case.max_live_bytes; // audit F11, additive: null preserves today's unbounded behaviour
    try case.scenario(&sim);
    return sim;
}

/// Snapshot the topology a `Case` builds (node count + directed links), so the
/// fault fuzzer has valid targets. Caller frees `.links`.
pub fn snapshotTopo(gpa: Allocator, case: Case) anyerror!TopoOwned {
    var log = Log{};
    defer log.deinit(gpa);
    var sim = try build(gpa, case, &log);
    defer sim.deinit();
    const links = try gpa.alloc(fault.Link, sim.links.items.len);
    for (sim.links.items, links) |lr, *l| l.* = .{ .a = lr.a, .b = lr.b };
    return .{ .node_count = sim.nodes.items.len, .links = links };
}

/// Run `case` against a CONCRETE fault trace — the deterministic oracle. If
/// `log_out` is non-null, the full event log is copied into it before teardown.
pub fn replay(gpa: Allocator, case: Case, trace: []const fault.FaultEvent, log_out: ?*Log) anyerror!RunResult {
    var log = Log{};
    defer log.deinit(gpa);
    var sim = try build(gpa, case, &log);
    defer sim.deinit();
    // audit F10: nothing reads `log` unless the caller asked for it — the
    // ddmin shrink loop calls `replay` with `log_out = null` thousands of
    // times, and building the log was ~40% of that time.
    sim.want_log = (log_out != null);
    try sim.injectFaults(trace);
    const outcome = try sim.drive();
    if (log_out) |lo| try lo.copyFrom(gpa, &log);
    return .{
        .outcome = outcome,
        .events_processed = sim.events_processed,
        .fingerprint = sim.fingerprint,
        .violation = sim.violation,
    };
}

/// Fuzz a fault schedule from `case.seed`, then replay it. Returns the result
/// AND the schedule it used (the reproducer) — call `.trace.deinit()`.
///
/// audit F9: this used to build the topology TWICE — once via `snapshotTopo`
/// (which builds a whole `Sim`, running `case.scenario`, just to copy out the
/// node count and link list before throwing the `Sim` away) and once more
/// inside `replay`, which builds its own fresh `Sim` and runs the SAME
/// `case.scenario` again. Measured (ReleaseFast, ring topology, 200 reps):
/// `snapshotTopo` + `build`'s own topology construction was **~50% of a
/// `run()` call** across every size tried (32/256/2048 nodes, two independent
/// sessions). `Scenario`'s own contract ("add nodes/links deterministically,
/// no unseeded randomness") is exactly what makes the second build
/// redundant: it can only ever reproduce the first one. Now the topology is
/// built ONCE and the same `Sim` both supplies it to `fault.generate` and
/// then drives the trace — the two builds collapse into one without
/// changing what either half sees.
pub fn run(gpa: Allocator, case: Case, fault_cfg: fault.Config) anyerror!GenResult {
    var log = Log{};
    defer log.deinit(gpa);
    var sim = try build(gpa, case, &log);
    defer sim.deinit();
    // `run` never asks `replay` for a log either (it always passed
    // `log_out = null`), so this preserves today's behaviour exactly.
    sim.want_log = false;

    const links = try gpa.alloc(fault.Link, sim.links.items.len);
    defer gpa.free(links);
    for (sim.links.items, links) |lr, *l| l.* = .{ .a = lr.a, .b = lr.b };

    var trace = try fault.generate(gpa, case.seed, .{ .node_count = sim.nodes.items.len, .links = links }, fault_cfg);
    errdefer trace.deinit();
    try sim.injectFaults(trace.events);
    const outcome = try sim.drive();
    const result: RunResult = .{
        .outcome = outcome,
        .events_processed = sim.events_processed,
        .fingerprint = sim.fingerprint,
        .violation = sim.violation,
    };
    return .{ .result = result, .trace = trace };
}

// ── engine smoke tests (protocol-level tests live in root.zig) ───────────────

const testing = std.testing;

/// audit F3: `Protocol.resetFn` is mandatory now. Every test fixture below
/// that has no per-node state worth clearing (each builds a fresh `Sim`/ctx
/// per test and drives it once) uses this instead of hand-rolling a no-op.
fn noReset(_: *anyopaque) void {}

test "drive: an event scheduled exactly at `until` is still processed (inclusive boundary)" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var fired: usize = 0;

    const Hooks = struct {
        fn onMessage(ctx: *anyopaque, s: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
            _ = ctx;
            _ = s;
            _ = node;
            _ = from;
            _ = payload;
        }
        fn onTimer(ctx: *anyopaque, s: *Sim, node: NodeId, timer_id: u64) anyerror!void {
            _ = s;
            _ = node;
            _ = timer_id;
            const count: *usize = @ptrCast(@alignCast(ctx));
            count.* += 1;
        }
    };
    const protocol = Protocol{
        .ctx = &fired,
        .onMessageFn = Hooks.onMessage,
        .onTimerFn = Hooks.onTimer,
        .resetFn = noReset,
    };

    var sim = Sim.init(gpa, 1, protocol, &log, 100, 1000);
    defer sim.deinit();
    _ = try sim.addNode(.{});
    try sim.setTimer(0, 100, 0); // fires at exactly `until` == 100
    _ = try sim.drive();

    try testing.expectEqual(@as(usize, 1), fired);
}

test "drive: an event scheduled AFTER `until` is never processed (audit F4 teeth)" {
    // The companion to the boundary test above: `[0, until]` is inclusive on
    // the near end (pinned above) but must be exclusive past it, or a mutant
    // that deletes `if (t > self.until) break;` sails through unnoticed — the
    // audit's own mutate.sh found exactly that ("mez until smazána" survived
    // the pre-fix suite).
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var fired: usize = 0;

    const Hooks = struct {
        fn onMessage(ctx: *anyopaque, s: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
            _ = .{ ctx, s, node, from, payload };
        }
        fn onTimer(ctx: *anyopaque, s: *Sim, node: NodeId, timer_id: u64) anyerror!void {
            _ = .{ s, node, timer_id };
            const count: *usize = @ptrCast(@alignCast(ctx));
            count.* += 1;
        }
    };
    const protocol = Protocol{
        .ctx = &fired,
        .onMessageFn = Hooks.onMessage,
        .onTimerFn = Hooks.onTimer,
        .resetFn = noReset,
    };

    var sim = Sim.init(gpa, 1, protocol, &log, 100, 1000);
    defer sim.deinit();
    _ = try sim.addNode(.{});
    try sim.setTimer(0, 100, 0); // at `until` — must fire
    try sim.setTimer(0, 101, 1); // past `until` — must NOT fire
    _ = try sim.drive();

    try testing.expectEqual(@as(usize, 1), fired);
}

test "drive: max_events_cap actually backstops a live-locked protocol (audit F4 teeth)" {
    // `Case.max_events_cap` exists specifically to bound a protocol that
    // reschedules itself forever (a live-lock) — the audit's mutate.sh found
    // that deleting `if (self.events_processed >= self.max_events_cap)
    // break;` survives the pre-fix suite untouched.
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var fired: usize = 0;

    const Hooks = struct {
        fn onMessage(ctx: *anyopaque, s: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
            _ = .{ ctx, s, node, from, payload };
        }
        fn onTimer(ctx: *anyopaque, s: *Sim, node: NodeId, timer_id: u64) anyerror!void {
            _ = timer_id;
            const count: *usize = @ptrCast(@alignCast(ctx));
            count.* += 1;
            try s.setTimer(node, 0, 0); // reschedule at the SAME tick: live-lock
        }
    };
    const protocol = Protocol{
        .ctx = &fired,
        .onMessageFn = Hooks.onMessage,
        .onTimerFn = Hooks.onTimer,
        .resetFn = noReset,
    };

    // `until` set absurdly high so only the cap, not the clock, can stop this.
    var sim = Sim.init(gpa, 1, protocol, &log, 1_000_000, 50);
    defer sim.deinit();
    _ = try sim.addNode(.{});
    try sim.setTimer(0, 0, 0);
    const outcome = try sim.drive();

    // audit F2: hitting the cap is no longer reported as `.ok` — see the
    // dedicated distinguishability test right below for the RED this
    // guards against.
    try testing.expectEqual(RunOutcome.cap_exceeded, outcome);
    try testing.expectEqual(@as(u64, 50), sim.events_processed);
    try testing.expectEqual(@as(usize, 50), fired);
}

test "drive: hitting max_events_cap is DISTINGUISHABLE from a clean finish (audit F2/F4 last gap)" {
    // Before F2, both a live-locked protocol cut off by the cap and a
    // protocol that legitimately ran out of events returned the identical
    // `.ok` with no signal telling them apart — `RunResult` had nowhere to
    // put one. This is the test the earlier F4 pass could not write yet
    // (it could only show the cap backstop FIRES, not that its outcome is
    // told apart from success): a positive control (finishes cleanly, well
    // under the cap) and the live-locked case side by side.
    const gpa = testing.allocator;

    const OneShot = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    var log1 = Log{};
    defer log1.deinit(gpa);
    var clean_sim = Sim.init(gpa, 1, .{ .ctx = undefined, .onMessageFn = OneShot.onMessage, .resetFn = noReset }, &log1, 1_000_000, 50);
    defer clean_sim.deinit();
    _ = try clean_sim.addNode(.{});
    // No timers armed at all: the queue drains immediately, nowhere near
    // the cap of 50 -- a genuinely clean finish.
    const clean_outcome = try clean_sim.drive();
    try testing.expectEqual(RunOutcome.ok, clean_outcome);
    try testing.expect(clean_sim.events_processed < 50);

    const LiveLock = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
        fn onTimer(_: *anyopaque, s: *Sim, node: NodeId, _: u64) anyerror!void {
            try s.setTimer(node, 0, 0); // reschedule at the SAME tick: live-lock
        }
    };
    var log2 = Log{};
    defer log2.deinit(gpa);
    var lock_sim = Sim.init(gpa, 1, .{ .ctx = undefined, .onMessageFn = LiveLock.onMessage, .onTimerFn = LiveLock.onTimer, .resetFn = noReset }, &log2, 1_000_000, 50);
    defer lock_sim.deinit();
    _ = try lock_sim.addNode(.{});
    try lock_sim.setTimer(0, 0, 0);
    const lock_outcome = try lock_sim.drive();
    try testing.expectEqual(RunOutcome.cap_exceeded, lock_outcome);
    try testing.expectEqual(@as(u64, 50), lock_sim.events_processed);

    // The whole point of F2: these two MUST NOT collapse to the same tag.
    try testing.expect(clean_outcome != lock_outcome);
}

test "applyFault: an out-of-range node id is rejected, not indexed unchecked (audit F1)" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    const Noop = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    var unused: usize = 0;
    var sim = Sim.init(gpa, 1, .{ .ctx = &unused, .onMessageFn = Noop.onMessage, .resetFn = noReset }, &log, 100, 1000);
    defer sim.deinit();
    _ = try sim.addNode(.{});
    _ = try sim.addNode(.{});
    _ = try sim.addNode(.{});
    _ = try sim.addNode(.{}); // 4 nodes, valid ids 0..3

    try testing.expectError(error.UnknownNode, sim.applyFault(.{ .crash_node = .{ .node = 99 } }));
    try testing.expectError(error.UnknownNode, sim.applyFault(.{ .restart_node = .{ .node = 99 } }));
    try testing.expectError(error.UnknownNode, sim.applyFault(.{ .clock_jump = .{ .node = 99, .delta = 5 } }));

    // Positive control: a valid node id still works exactly as before.
    try sim.applyFault(.{ .crash_node = .{ .node = 2 } });
    try testing.expect(sim.nodes.items[2].crashed);
    try sim.applyFault(.{ .clock_jump = .{ .node = 1, .delta = 7 } });
    try testing.expectEqual(@as(i64, 7), sim.nodes.items[1].clock_offset);
}

test "drive: a hook error is captured as a violation instead of propagating raw (audit F8)" {
    // Before F8, a hook (`onMessage` here) that returns an error instead of
    // failing the invariant `check` propagated raw out of `drive` — which
    // `findFailing` treated as fatal (kills the whole seed sweep) and
    // `shrink`'s `Ctx.keeps` treated as "not reproduced" (see shrink.zig's
    // dedicated end-to-end test for that half). This is the engine-level
    // guarantee both of those rely on: the SAME hook error, seen directly
    // through `drive`, comes back as `.violated` with the error attached —
    // not a propagated Zig error.
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var calls: usize = 0;

    const Crashy = struct {
        fn onMessage(ctx: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {
            const n: *usize = @ptrCast(@alignCast(ctx));
            n.* += 1;
            if (n.* == 3) return error.ProtocolBlewUp; // audit's own repro shape: "after the 3rd message"
        }
    };
    var sim = Sim.init(gpa, 1, .{ .ctx = &calls, .onMessageFn = Crashy.onMessage, .resetFn = noReset }, &log, 1000, 1000);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});
    try sim.addLink(a, b, .{ .latency = 1 });
    try sim.send(a, b, "1");
    try sim.send(a, b, "2");
    try sim.send(a, b, "3");
    try sim.send(a, b, "4");

    // RED (pre-F8 shape): this used to be `try sim.drive()` propagating
    // `error.ProtocolBlewUp` straight out, so `expectError` was the only
    // assertion that could even be written here. GREEN: `drive` returns
    // normally with the error captured.
    const outcome = try sim.drive();
    try testing.expectEqual(RunOutcome.violated, outcome);
    try testing.expectEqual(error.ProtocolBlewUp, sim.violation.?.err);
    try testing.expectEqual(@as(usize, 3), calls); // the 4th send never got a chance to run
}

test "drive: OutOfMemory and LiveBytesExceeded stay raw-propagated, NOT folded into a violation (audit F8 exceptions)" {
    // The exemption in `Sim.isEngineSignal`: these two are deliberate engine
    // signals a direct caller handles itself (already-tested contracts —
    // audit F11's own test expects `LiveBytesExceeded` to propagate through
    // `replay`), not protocol-correctness findings for `findFailing`/
    // `shrink` to report. Positive control for the F8 fix above: it must
    // NOT swallow every hook error, just the ones that are actual bugs.
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);

    const CapBreaker = struct {
        fn onStart(_: *anyopaque, s: *Sim, node: NodeId) anyerror!void {
            if (node == 0) try s.send(0, 1, "0123456789"); // 10 bytes, cap is 3
        }
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    var unused: usize = 0;
    var sim = Sim.init(gpa, 1, .{ .ctx = &unused, .onStartFn = CapBreaker.onStart, .onMessageFn = CapBreaker.onMessage, .resetFn = noReset }, &log, 100, 1000);
    defer sim.deinit();
    _ = try sim.addNode(.{});
    _ = try sim.addNode(.{});
    try sim.addBiLink(0, 1, .{});
    sim.max_live_bytes = 3;

    try testing.expectError(error.LiveBytesExceeded, sim.drive());
    try testing.expectEqual(@as(?Violation, null), sim.violation); // NOT captured as a violation
}

test "event heap: pops in (time, seq) order" {
    var h = EventHeap{};
    defer h.deinit(testing.allocator);
    const times = [_]Time{ 5, 1, 3, 1, 4, 1 };
    var seq: u64 = 0;
    for (times) |t| {
        try h.push(testing.allocator, .{ .time = t, .seq = seq, .kind = .{ .timer = .{ .node = 0, .timer_id = 0 } } });
        seq += 1;
    }
    // Expect ascending time, FIFO within equal time (the three t=1 in insert order).
    var prev_time: Time = 0;
    var prev_seq: u64 = 0;
    var first = true;
    while (h.peekTime() != null) {
        const ev = h.pop();
        if (!first) {
            try testing.expect(ev.time > prev_time or (ev.time == prev_time and ev.seq > prev_seq));
        }
        prev_time = ev.time;
        prev_seq = ev.seq;
        first = false;
    }
}

test "adjacency index stays in agreement with the link list" {
    // The index is a second representation of `links`, so the failure mode is
    // that they drift: a link present in one and missing from the other makes
    // `send` silently drop or `neighbors` under-report, and the simulation
    // still "runs". This checks them against each other by brute force —
    // exactly the linear scan the index replaced.
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    const Noop = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
        fn onTimer(_: *anyopaque, _: *Sim, _: NodeId, _: u64) anyerror!void {}
    };
    var unused: usize = 0;
    var sim = Sim.init(gpa, 1, .{
        .ctx = &unused,
        .onMessageFn = Noop.onMessage,
        .onTimerFn = Noop.onTimer,
        .resetFn = noReset,
    }, &log, 100, 1000);
    defer sim.deinit();

    var ids: [6]NodeId = undefined;
    for (&ids) |*id| id.* = try sim.addNode(.{});

    // A deliberately uneven shape: one hub, one isolated node, one self-loop.
    try sim.addBiLink(ids[0], ids[1], .{});
    try sim.addBiLink(ids[0], ids[2], .{});
    try sim.addBiLink(ids[0], ids[3], .{});
    try sim.addLink(ids[4], ids[0], .{}); // one-way
    try sim.addLink(ids[0], ids[0], .{}); // self-loop
    // ids[5] stays isolated.

    for (0..sim.nodes.items.len) |a| {
        // Every link with this source must be in the node's adjacency list.
        var expected: usize = 0;
        for (sim.links.items) |l| {
            if (l.a == a) expected += 1;
        }
        try testing.expectEqual(expected, sim.out_adj.items[a].items.len);

        // And findLink must agree with a brute-force scan for every target.
        for (0..sim.nodes.items.len) |b| {
            var brute: ?*LinkRec = null;
            for (sim.links.items) |*l| {
                if (l.a == a and l.b == b) {
                    brute = l;
                    break;
                }
            }
            const via_index = sim.findLink(@intCast(a), @intCast(b));
            try testing.expectEqual(brute, via_index);
        }

        var out: [8]NodeId = undefined;
        try testing.expectEqual(expected, try sim.neighbors(@intCast(a), &out));
    }

    // The isolated node has no out-neighbors and no links.
    var out: [8]NodeId = undefined;
    try testing.expectEqual(@as(usize, 0), try sim.neighbors(ids[5], &out));

    // audit F2: `neighbors` now fails closed instead of silently truncating.
    // `ids[0]` has 4 real out-neighbors (to ids[1]/ids[2]/ids[3] via the
    // bi-links above, plus the self-loop) — a buffer that can hold only 2
    // must be refused, not quietly handed the first 2 and no signal.
    var tiny: [2]NodeId = undefined;
    try testing.expectError(error.TooManyNeighbors, sim.neighbors(ids[0], &tiny));
    // A buffer sized to fit exactly is fine, and `out` past the written
    // count is untouched (unlike the old always-fill-what-fits behavior,
    // there is no partial write to be careful about on error, but pin it
    // anyway as a contract, not an accident of the current implementation).
    var exact: [4]NodeId = undefined;
    try testing.expectEqual(@as(usize, 4), try sim.neighbors(ids[0], &exact));
}

test "addLink: a _permille field above 1000 is rejected, not silently saturated to certainty (audit F13)" {
    // `Prng.permille(rate)` is `below(1000) < rate`, which for ANY
    // `rate > 1000` is trivially true on every call — a caller who mistypes
    // "5%" as `loss_permille = 5000` gets a permanently dead link with no
    // config error, and the protocol under test then passes trivially
    // because nothing is ever delivered.
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    const Noop = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    var unused: usize = 0;
    var sim = Sim.init(gpa, 1, .{ .ctx = &unused, .onMessageFn = Noop.onMessage, .resetFn = noReset }, &log, 100, 1000);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});

    try testing.expectError(error.InvalidPermille, sim.addLink(a, b, .{ .loss_permille = 5000 }));
    try testing.expectError(error.InvalidPermille, sim.addLink(a, b, .{ .dup_permille = 1001 }));
    try testing.expectError(error.InvalidPermille, sim.addLink(a, b, .{ .reorder_permille = 65535 }));
    try testing.expectEqual(@as(usize, 0), sim.links.items.len); // none of the above were added

    // Positive control: the documented range (0..=1000) still works,
    // INCLUDING the boundary value 1000 itself — fleetsim relies on exactly
    // `reorder_permille = 1000` / `dup_permille = 1000` in its own tests.
    try sim.addLink(a, b, .{ .loss_permille = 1000 });
    try testing.expectEqual(@as(usize, 1), sim.links.items.len);
}

// ── F4 teeth: the five LinkConfig properties `mutate.sh` found untested ──────
//
// `drop_once`/`link_down`/`crash_node`/`restart_node`/`delay_once` (one-shot
// faults, tested above in `root.zig`) and `dup_once` (the one one-shot fault
// that already had teeth, per the audit) all have a single deterministic
// trace to test against. These five are different: `loss_permille`,
// `dup_permille`, `jitter`, `reorder_extra` and `bandwidth` are STATIC
// per-message properties of `LinkConfig` applied by `Sim.send` itself
// (`:420-447`), not one-shot faults from a trace — a mutation that turns any
// one of them into a no-op still produces a legally-shaped run, so the right
// check is "N sends, then a statistical property of the log", not "one trace,
// one exact outcome". A test whose sends land 0% of the time on the
// mutated behaviour would be worthless (indistinguishable from the mutant);
// every test below is sized so it fails hard, not flakily, against a no-op.

fn statNoopSim(gpa: Allocator, log: *Log, seed: u64) Sim {
    const Noop = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    return Sim.init(gpa, seed, .{ .ctx = undefined, .onMessageFn = Noop.onMessage, .resetFn = noReset }, log, 1_000_000, 1_000_000);
}

test "F4 teeth: loss_permille actually drops messages at roughly the configured rate" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var sim = statNoopSim(gpa, &log, 7);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});
    try sim.addLink(a, b, .{ .loss_permille = 300 });

    const n = 4000;
    var i: usize = 0;
    while (i < n) : (i += 1) try sim.send(a, b, "x");

    var drops: usize = 0;
    for (log.entries.items) |e| {
        if (e.tag == .drop) drops += 1;
    }
    // Expected ~1200/4000 (30%). A no-op mutation gives 0; a mutation that
    // drops unconditionally gives ~4000. Both are far outside this band.
    try testing.expect(drops > 800 and drops < 1600);
}

test "F4 teeth: dup_permille actually duplicates messages at roughly the configured rate" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var sim = statNoopSim(gpa, &log, 11);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});
    try sim.addLink(a, b, .{ .dup_permille = 300 });

    const n = 4000;
    var i: usize = 0;
    while (i < n) : (i += 1) try sim.send(a, b, "x");

    var dups: usize = 0;
    for (log.entries.items) |e| {
        if (e.tag == .dup) dups += 1;
    }
    try testing.expect(dups > 800 and dups < 1600);
}

test "F4 teeth: jitter actually varies the per-message delay, not a fixed offset" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var sim = statNoopSim(gpa, &log, 13);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});
    try sim.addLink(a, b, .{ .latency = 10, .jitter = 50 });

    const n = 2000;
    var i: usize = 0;
    while (i < n) : (i += 1) try sim.send(a, b, "x");

    // Nothing drove the queue, so `sim.now` never moved: every queued
    // deliver event's absolute time IS its delay.
    var min_delay: Time = std.math.maxInt(Time);
    var max_delay: Time = 0;
    i = 0;
    while (i < n) : (i += 1) {
        const ev = sim.queue.pop();
        try testing.expect(ev.kind == .deliver);
        try testing.expect(ev.time >= 10 and ev.time <= 60); // latency + [0, jitter]
        min_delay = @min(min_delay, ev.time);
        max_delay = @max(max_delay, ev.time);
    }
    // A no-op mutation collapses every delay to exactly 10 (min == max).
    // Over 2000 draws of `belowWide(51)` the observed range should come
    // close to both ends; this is a loose band, not a distribution check
    // (`prng.zig` already owns the distribution itself).
    try testing.expect(min_delay <= 12);
    try testing.expect(max_delay >= 58);
}

test "F4 teeth: reorder_extra actually delays a fraction of messages further, not just the ones that got it in the trace" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var sim = statNoopSim(gpa, &log, 17);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});
    try sim.addLink(a, b, .{ .latency = 10, .reorder_permille = 300, .reorder_extra = 1000 });

    const n = 2000;
    var i: usize = 0;
    while (i < n) : (i += 1) try sim.send(a, b, "x");

    var reordered: usize = 0;
    i = 0;
    while (i < n) : (i += 1) {
        const ev = sim.queue.pop();
        try testing.expect(ev.kind == .deliver);
        try testing.expect(ev.time == 10 or (ev.time > 10 and ev.time <= 1010));
        if (ev.time > 10) reordered += 1;
    }
    // Expected ~600/2000 (30%). A no-op mutation (either the trigger or the
    // extra-delay draw silenced) gives 0.
    try testing.expect(reordered > 350 and reordered < 850);
}

test "F4 teeth: bandwidth actually adds a payload-size-dependent serialization delay" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var sim = statNoopSim(gpa, &log, 19);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});
    try sim.addLink(a, b, .{ .latency = 5, .bandwidth = 100 });

    var small_payload: [250]u8 = @splat('x');
    try sim.send(a, b, &small_payload);
    var large_payload: [1000]u8 = @splat('y');
    try sim.send(a, b, &large_payload);

    const ev1 = sim.queue.pop();
    const ev2 = sim.queue.pop();
    // Deterministic (no PRNG involved): latency + payload.len / bandwidth.
    try testing.expectEqual(@as(Time, 5 + 250 / 100), ev1.time); // 7
    try testing.expectEqual(@as(Time, 5 + 1000 / 100), ev2.time); // 15
}

test "send: max_live_bytes bounds cumulative delivered payload bytes (audit F11)" {
    // Unlike the five properties above, this isn't a per-message coin flip —
    // it's a running total, so a single deterministic sequence is enough.
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var sim = statNoopSim(gpa, &log, 23);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{});
    try sim.addLink(a, b, .{});

    // Positive control first: the default (null) is genuinely unbounded —
    // many sends that would trip a 100-byte cap must all succeed with it
    // left at its default.
    try testing.expectEqual(@as(?usize, null), sim.max_live_bytes);
    var i: usize = 0;
    while (i < 10) : (i += 1) try sim.send(a, b, "0123456789"); // 100 bytes total
    try testing.expectEqual(@as(usize, 100), sim.live_bytes);

    sim.max_live_bytes = 150;
    i = 0;
    while (i < 4) : (i += 1) try sim.send(a, b, "0123456789"); // +40 -> 140, still under
    try testing.expectEqual(@as(usize, 140), sim.live_bytes);
    // The 5th 10-byte send would land on exactly 150 -- at the cap, not over
    // it, so it must still be accepted (a boundary-off-by-one would refuse
    // this one instead of the next).
    try sim.send(a, b, "0123456789");
    try testing.expectEqual(@as(usize, 150), sim.live_bytes);
    try testing.expectError(error.LiveBytesExceeded, sim.send(a, b, "0123456789"));
    // A refused send must not have charged anything -- the total stays put,
    // not silently grown past the cap it just enforced.
    try testing.expectEqual(@as(usize, 150), sim.live_bytes);
}

test "build: Case.max_live_bytes reaches the Sim it builds (audit F11)" {
    // The Sim-level field is covered above directly; this is the OTHER half
    // -- that `replay`/`run` (the entry points nearly every consumer uses,
    // not raw `Sim.init`) actually plumb `Case.max_live_bytes` through
    // `build` rather than leaving it stranded on the `Case` value.
    const gpa = testing.allocator;
    const OneShotSender = struct {
        fn onStart(_: *anyopaque, sim: *Sim, node: NodeId) anyerror!void {
            if (node == 0) try sim.send(0, 1, "hello"); // 5 bytes
        }
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    const scenario = struct {
        fn build2(sim: *Sim) anyerror!void {
            _ = try sim.addNode(.{});
            _ = try sim.addNode(.{});
            try sim.addBiLink(0, 1, .{ .latency = 5 });
        }
    }.build2;
    var unused: usize = 0;
    const case = Case{
        .seed = 1,
        .scenario = scenario,
        .protocol = .{ .ctx = &unused, .onStartFn = OneShotSender.onStart, .onMessageFn = OneShotSender.onMessage, .resetFn = noReset },
        .until = 100,
        .max_live_bytes = 3, // "hello" is 5 bytes -- too small on purpose
    };
    try testing.expectError(error.LiveBytesExceeded, replay(gpa, case, &.{}, null));

    // Positive control: the same scenario with room to spare succeeds.
    const roomy_case = Case{
        .seed = 1,
        .scenario = scenario,
        .protocol = .{ .ctx = &unused, .onStartFn = OneShotSender.onStart, .onMessageFn = OneShotSender.onMessage, .resetFn = noReset },
        .until = 100,
        .max_live_bytes = 1000,
    };
    const result = try replay(gpa, roomy_case, &.{}, null);
    try testing.expectEqual(RunOutcome.ok, result.outcome);
}

// ── whole-module mutation audit 2026-11: engine details the survivors asked for ──

const Rec = struct {
    started: usize = 0,
    timers: usize = 0,
    delivered: usize = 0,
    times: [64]Time = undefined,
    nt: usize = 0,
    sends_at: Time = 1,
    sends: usize = 2,
    fail_start_at: ?NodeId = null,
    msg_fails: bool = false,
    check_after_delivery_fails: bool = false,

    fn self(ctx: *anyopaque) *Rec {
        return @ptrCast(@alignCast(ctx));
    }
    fn onStart(ctx: *anyopaque, s: *Sim, node: NodeId) anyerror!void {
        const r = self(ctx);
        r.started += 1;
        if (node == 0) try s.setTimer(0, r.sends_at, 0);
        if (r.fail_start_at == node) return error.StartBroken;
    }
    fn onTimer(ctx: *anyopaque, s: *Sim, node: NodeId, _: u64) anyerror!void {
        const r = self(ctx);
        r.timers += 1;
        for (0..r.sends) |_| try s.send(node, 1, "x");
    }
    fn onMessage(ctx: *anyopaque, s: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {
        const r = self(ctx);
        r.delivered += 1;
        if (r.nt < r.times.len) {
            r.times[r.nt] = s.now;
            r.nt += 1;
        }
        if (r.msg_fails) return error.MsgBroken;
    }
    fn check(ctx: *anyopaque, _: *const Sim) anyerror!void {
        const r = self(ctx);
        if (r.check_after_delivery_fails and r.delivered >= 1) return error.CheckBroken;
    }
    fn protocol(r: *Rec) Protocol {
        return .{ .ctx = r, .onStartFn = onStart, .onMessageFn = onMessage, .onTimerFn = onTimer, .checkFn = check, .resetFn = noReset };
    }
};

fn mkSim(gpa: Allocator, log: *Log, r: *Rec, link: LinkConfig) !Sim {
    var s = Sim.init(gpa, 1, r.protocol(), log, 1000, 100_000);
    errdefer s.deinit();
    _ = try s.addNode(.{});
    _ = try s.addNode(.{});
    try s.addBiLink(0, 1, link);
    return s;
}

fn fev(time: Time, kind: fault.FaultKind) fault.FaultEvent {
    return .{ .time = time, .kind = kind };
}

test "Log: eql compares the length and every entry; copyFrom replaces the previous content" {
    const gpa = testing.allocator;
    var a = Log{};
    defer a.deinit(gpa);
    var b = Log{};
    defer b.deinit(gpa);
    try a.entries.append(gpa, .{ .tag = .start, .a = 1 });
    try b.entries.append(gpa, .{ .tag = .start, .a = 1 });
    try testing.expect(a.eql(&b));
    try b.entries.append(gpa, .{ .tag = .drop });
    try testing.expect(!a.eql(&b));
    try a.entries.append(gpa, .{ .tag = .deliver });
    try testing.expect(!a.eql(&b)); // same length, different second entry
    var c = Log{};
    defer c.deinit(gpa);
    try c.copyFrom(gpa, &a);
    try c.copyFrom(gpa, &b);
    try testing.expectEqual(@as(usize, 2), c.entries.items.len);
    try testing.expect(c.eql(&b));
}

test "foldFingerprint: every field of an entry moves the fingerprint" {
    const base: LogEntry = .{ .time = 1, .seq = 2, .tag = .deliver, .a = 3, .b = 4, .c = 5 };
    const f0 = foldFingerprint(7, base);
    inline for (.{ "tag", "time", "seq", "a", "b", "c" }) |field| {
        var e = base;
        if (comptime std.mem.eql(u8, field, "tag")) e.tag = .drop else @field(e, field) += 9;
        try testing.expect(foldFingerprint(7, e) != f0);
    }
}

test "addLink: permille 1000 is valid, 1001 is not, for loss, duplication and reordering" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var r: Rec = .{};
    var s = try mkSim(gpa, &log, &r, .{});
    defer s.deinit();
    try s.addLink(0, 1, .{ .loss_permille = 1000 });
    try s.addLink(0, 1, .{ .dup_permille = 1000 });
    try s.addLink(0, 1, .{ .reorder_permille = 1000 });
    try testing.expectError(error.InvalidPermille, s.addLink(0, 1, .{ .loss_permille = 1001 }));
    try testing.expectError(error.InvalidPermille, s.addLink(0, 1, .{ .dup_permille = 1001 }));
    try testing.expectError(error.InvalidPermille, s.addLink(0, 1, .{ .reorder_permille = 1001 }));
}

test "isNodeInCut: out-of-range nodes are never in the cut; clock adds the skew" {
    const gpa = testing.allocator;
    var set = try std.DynamicBitSetUnmanaged.initEmpty(gpa, 4);
    defer set.deinit(gpa);
    set.set(3);
    try testing.expect(isNodeInCut(&set, 3));
    try testing.expect(!isNodeInCut(&set, 4) and !isNodeInCut(&set, 100));
    var log = Log{};
    defer log.deinit(gpa);
    var r: Rec = .{};
    var s = try mkSim(gpa, &log, &r, .{});
    defer s.deinit();
    _ = try s.addNode(.{ .clock_skew = -3 });
    s.nodes.items[0].clock_offset = 10;
    s.now = 5;
    try testing.expectEqual(@as(i64, 15), s.clock(0));
    try testing.expectEqual(@as(i64, 2), s.clock(2));
}

test "EventHeap: pops in (time, seq) order after random pushes" {
    const gpa = testing.allocator;
    var h: EventHeap = .{};
    defer h.deinit(gpa);
    var prng = Prng.init(77);
    for (0..300) |i| try h.push(gpa, .{ .time = prng.belowWide(40), .seq = i, .kind = .{ .timer = .{ .node = 0, .timer_id = 0 } } });
    var prev: ?Event = null;
    while (h.items.items.len > 0) {
        const ev = h.pop();
        if (prev) |p| try testing.expect(eventLess(p, ev));
        prev = ev;
    }
}

test "once-faults act once: drop, duplicate and delay" {
    const gpa = testing.allocator;
    // drop_once: the first of two sends is lost
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{};
        var s = try mkSim(gpa, &log, &r, .{ .latency = 3 });
        defer s.deinit();
        try s.injectFaults(&.{fev(0, .{ .drop_once = .{ .a = 0, .b = 1 } })});
        _ = try s.drive();
        try testing.expectEqual(@as(usize, 1), r.delivered);
    }
    // dup_once: the first of two sends arrives twice, the copy one tick after the original
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{};
        var s = try mkSim(gpa, &log, &r, .{ .latency = 3 });
        defer s.deinit();
        try s.injectFaults(&.{fev(0, .{ .dup_once = .{ .a = 0, .b = 1 } })});
        _ = try s.drive();
        try testing.expectEqual(@as(usize, 3), r.delivered);
        try testing.expectEqual(@as(Time, 4), r.times[0]);
        try testing.expectEqual(@as(Time, 4), r.times[1]);
        try testing.expectEqual(@as(Time, 5), r.times[2]);
    }
    // delay_once: only the first send is late; the log carries the arrival time and the length
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{};
        var s = try mkSim(gpa, &log, &r, .{ .latency = 3 });
        defer s.deinit();
        try s.injectFaults(&.{fev(0, .{ .delay_once = .{ .a = 0, .b = 1, .extra = 1 } })});
        _ = try s.drive();
        try testing.expectEqual(@as(usize, 2), r.nt);
        try testing.expectEqual(@as(Time, 4), r.times[0]);
        try testing.expectEqual(@as(Time, 5), r.times[1]);
        var seen = false;
        for (log.entries.items) |e| if (e.tag == .deliver) {
            seen = true;
            try testing.expectEqual(@as(Time, 4), e.time);
            try testing.expectEqual(@as(i64, 1), e.c);
            break;
        };
        try testing.expect(seen);
    }
}

test "link and node faults: link_up restores a link, a crashed node has no timers, restart starts it again" {
    const gpa = testing.allocator;
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{ .sends_at = 10, .sends = 1 };
        var s = try mkSim(gpa, &log, &r, .{});
        defer s.deinit();
        try s.injectFaults(&.{ fev(0, .{ .link_down = .{ .a = 0, .b = 1 } }), fev(5, .{ .link_up = .{ .a = 0, .b = 1 } }) });
        _ = try s.drive();
        try testing.expectEqual(@as(usize, 1), r.delivered);
    }
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{ .sends_at = 10 };
        var s = try mkSim(gpa, &log, &r, .{});
        defer s.deinit();
        try s.injectFaults(&.{fev(5, .{ .crash_node = .{ .node = 0 } })});
        _ = try s.drive();
        try testing.expectEqual(@as(usize, 0), r.timers);
    }
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{};
        var s = try mkSim(gpa, &log, &r, .{});
        defer s.deinit();
        try s.injectFaults(&.{ fev(2, .{ .crash_node = .{ .node = 1 } }), fev(4, .{ .restart_node = .{ .node = 1 } }) });
        _ = try s.drive();
        try testing.expectEqual(@as(usize, 3), r.started);
    }
}

test "faults naming a node that does not exist are errors, an out-of-range cut member is ignored" {
    const gpa = testing.allocator;
    const bad = [_]fault.FaultKind{
        .{ .crash_node = .{ .node = 2 } },
        .{ .restart_node = .{ .node = 2 } },
        .{ .clock_jump = .{ .node = 2, .delta = 1 } },
    };
    for (bad) |k| {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{};
        var s = try mkSim(gpa, &log, &r, .{});
        defer s.deinit();
        try s.injectFaults(&.{fev(1, k)});
        try testing.expectError(error.UnknownNode, s.drive());
    }
    var log = Log{};
    defer log.deinit(gpa);
    var r: Rec = .{};
    var s = try mkSim(gpa, &log, &r, .{});
    defer s.deinit();
    try s.injectFaults(&.{fev(1, .{ .partition = .{ .id = 0, .cut = &.{ 0, 2, 99 } } })});
    _ = try s.drive();
    try testing.expectEqual(@as(usize, 0), r.delivered); // 0 is cut from 1
}

test "start and checks: a crashed node is not started, a start failure stops the bootstrap, the first violation stays" {
    const gpa = testing.allocator;
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{};
        var s = try mkSim(gpa, &log, &r, .{});
        defer s.deinit();
        s.nodes.items[1].crashed = true;
        _ = try s.drive();
        try testing.expectEqual(@as(usize, 1), r.started);
    }
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{ .fail_start_at = 0 };
        var s = try mkSim(gpa, &log, &r, .{});
        defer s.deinit();
        try testing.expectEqual(RunOutcome.violated, try s.drive());
        try testing.expectEqual(@as(usize, 1), r.started);
    }
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{ .msg_fails = true, .check_after_delivery_fails = true, .sends = 1 };
        var s = try mkSim(gpa, &log, &r, .{});
        defer s.deinit();
        try testing.expectEqual(RunOutcome.violated, try s.drive());
        try testing.expectEqual(error.MsgBroken, s.violation.?.err);
        var violations: usize = 0;
        for (log.entries.items) |e| {
            if (e.tag == .violation) violations += 1;
        }
        try testing.expectEqual(@as(usize, 1), violations);
    }
}

test "send: no PRNG draw for a plain link, jitter and reorder reach their top value, bandwidth 0 is no limit, dup is charged" {
    const gpa = testing.allocator;
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{};
        var s = try mkSim(gpa, &log, &r, .{ .bandwidth = 0 });
        defer s.deinit();
        const before = s.prng.state;
        try s.send(0, 1, "x");
        try testing.expectEqual(before, s.prng.state);
        for ([_][2]NodeId{ .{ 2, 0 }, .{ 0, 2 }, .{ 7, 7 } }) |p| { // an end just outside the topology: logged as a drop, not a crash
            const logged = log.entries.items.len;
            try s.send(p[0], p[1], "x");
            try testing.expectEqual(logged + 1, log.entries.items.len);
            try testing.expectEqual(LogEntry.Tag.drop, log.entries.items[logged].tag);
        }
    }
    const cfgs = [_]LinkConfig{ .{ .latency = 3, .jitter = 1 }, .{ .latency = 3, .reorder_extra = 1, .reorder_permille = 1000 } };
    for (cfgs) |cfg| {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{ .sends = 50 };
        var s = try mkSim(gpa, &log, &r, cfg);
        defer s.deinit();
        _ = try s.drive();
        var top: Time = 0;
        for (r.times[0..r.nt]) |t| top = @max(top, t);
        try testing.expectEqual(@as(Time, 5), top); // 1 + latency + 1
    }
    {
        var log = Log{};
        defer log.deinit(gpa);
        var r: Rec = .{ .sends = 1 };
        var s = try mkSim(gpa, &log, &r, .{ .dup_permille = 1000 });
        defer s.deinit();
        s.max_live_bytes = 1;
        try testing.expectError(error.LiveBytesExceeded, s.drive());
    }
}

test "run: the generating run keeps no log" {
    const gpa = testing.allocator;
    var r: Rec = .{};
    const Sc = struct {
        fn build(s: *Sim) anyerror!void {
            _ = try s.addNode(.{});
            _ = try s.addNode(.{});
            try s.addBiLink(0, 1, .{});
        }
    };
    resetLogEntriesStoredForTesting();
    var gr = try run(gpa, .{ .seed = 3, .scenario = Sc.build, .protocol = r.protocol(), .until = 100 }, .{});
    defer gr.trace.deinit();
    try testing.expectEqual(@as(usize, 0), logEntriesStoredForTesting());
}

test "sweep: a node id that was never added is UnknownNode, and leaves no half link" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var ctx: u8 = 0;
    const H = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    var sim = Sim.init(gpa, 0, .{ .ctx = &ctx, .onMessageFn = H.onMessage, .resetFn = noReset }, &log, 10, 10);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    for ([_][2]NodeId{ .{ a, 1 }, .{ 1, a }, .{ 7, 7 } }) |p| {
        try testing.expectError(error.UnknownNode, sim.addLink(p[0], p[1], .{}));
        try testing.expectError(error.UnknownNode, sim.addBiLink(p[0], p[1], .{}));
    }
    try testing.expectError(error.InvalidPermille, sim.addBiLink(a, a, .{ .loss_permille = 1001 }));
    try testing.expectEqual(@as(usize, 0), sim.links.items.len);
    var nb: [1]NodeId = undefined;
    try testing.expectError(error.UnknownNode, sim.neighbors(1, &nb));
    try testing.expectError(error.UnknownNode, sim.setTimer(1, 0, 0));
    try testing.expectEqual(@as(i64, 0), sim.clock(1));
    try testing.expectEqual(@as(i64, 0), sim.clock(std.math.maxInt(NodeId)));
    try testing.expectEqual(@as(usize, 0), try sim.neighbors(a, &nb));
    try testing.expectEqual(@as(usize, 0), sim.queue.items.items.len);
}

test "sweep: delays and clock jumps at the end of the range saturate" {
    const gpa = testing.allocator;
    var log = Log{};
    defer log.deinit(gpa);
    var ctx: u8 = 0;
    const H = struct {
        fn onMessage(_: *anyopaque, _: *Sim, _: NodeId, _: NodeId, _: []const u8) anyerror!void {}
    };
    const end = std.math.maxInt(Time);
    var sim = Sim.init(gpa, 0, .{ .ctx = &ctx, .onMessageFn = H.onMessage, .resetFn = noReset }, &log, end, 100);
    defer sim.deinit();
    const a = try sim.addNode(.{});
    const b = try sim.addNode(.{ .clock_skew = 5 });
    try sim.addLink(a, b, .{ .latency = end, .jitter = end, .bandwidth = 1, .reorder_permille = 1000, .reorder_extra = end, .dup_permille = 1000 });
    sim.now = end - 1;
    try sim.applyFault(.{ .delay_once = .{ .a = a, .b = b, .extra = end } });
    try sim.applyFault(.{ .delay_once = .{ .a = a, .b = b, .extra = end } });
    try sim.send(a, b, "payload");
    try sim.setTimer(a, end, 0);
    for (sim.queue.items.items) |ev| try testing.expectEqual(@as(Time, end), ev.time);
    try testing.expectEqual(@as(usize, 3), sim.queue.items.items.len);
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), sim.clock(b));
    try sim.applyFault(.{ .clock_jump = .{ .node = b, .delta = std.math.maxInt(i64) } });
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), sim.clock(a));
    try sim.applyFault(.{ .clock_jump = .{ .node = b, .delta = std.math.minInt(i64) } });
    try sim.applyFault(.{ .clock_jump = .{ .node = b, .delta = std.math.minInt(i64) } });
    sim.now = 0;
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), sim.clock(b));
}
