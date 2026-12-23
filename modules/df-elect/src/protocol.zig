// SPDX-License-Identifier: MIT

//! protocol — the `netsim.Protocol` consumers.
//!
//!  - `DfElect` is the real thing: a link-state Hello flood (liveness) and a
//!    BUM flood; each segment member keeps, per Ethernet tag, an
//!    `election.Role` driven by `election.designatedForwarder` over the
//!    members it currently sees, and delivers a frame to its segment only as
//!    the DF for the frame's tag and only past split-horizon.
//!  - `BrokenAlwaysDf` is the POSITIVE CONTROL: every member delivers every
//!    frame for a tag its segment carries, with no split-horizon. It reuses
//!    `checks.DeliveryChecker` verbatim, so what it trips is the same check.
//!
//! Both share one topology (`scenario`): a 3-node core triangle and two
//! multihomed segments whose members hang off DIFFERENT core nodes, so a core
//! partition can separate a segment's own members from each other.
//!
//! ```text
//!             core0 ──── core1 ──── core2      (core0─core2 also linked)
//!               │        │   │      │   │
//!              A3       A4   B6    A5   B7
//!   segment A = {3, 4, 5}, tags 10..15      segment B = {6, 7}, tags 10, 11, 20
//! ```
//!
//! Tags 10 and 11 exist on both segments, so a network-side frame on tag 10
//! is delivered twice — once per segment, both legitimate — and a CE-side
//! frame from segment B on tag 10 must reach segment A but never B again.

const std = @import("std");
const netsim = @import("netsim");
const types = @import("types.zig");
const checks = @import("checks.zig");
const election = @import("election.zig");
const gate = @import("gate.zig");

const Allocator = std.mem.Allocator;
const NodeId = netsim.NodeId;
const Time = netsim.Time;
const Sim = netsim.Sim;
const Protocol = netsim.Protocol;
const LinkConfig = netsim.LinkConfig;

const SegmentId = types.SegmentId;
const Tag = types.Tag;
const Member = types.Member;
const EdgeSegment = types.EdgeSegment;
const ElectConfig = types.ElectConfig;

// ── shared topology ──────────────────────────────────────────────────────

pub const NODE_N = 8;
pub const CORE0: NodeId = 0;
pub const CORE1: NodeId = 1;
pub const CORE2: NodeId = 2;
pub const NETWORK_ORIGIN: NodeId = CORE0;

/// Most tags any segment here carries; sizes the per-node role table.
pub const MAX_TAGS = 8;

const members_a = [_]Member{
    .{ .node = 3, .addr = 0x0a00_0003 },
    .{ .node = 4, .addr = 0x0a00_0004 },
    .{ .node = 5, .addr = 0x0a00_0005 },
};
const members_b = [_]Member{
    .{ .node = 6, .addr = 0x0a00_0006 },
    .{ .node = 7, .addr = 0x0a00_0007 },
};

pub const SEG_A = EdgeSegment{
    .id = 1,
    .esi = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x01 },
    .members = &members_a,
    .tags = &.{ 10, 11, 12, 13, 14, 15 },
};
pub const SEG_B = EdgeSegment{
    .id = 2,
    .esi = .{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x02 },
    .members = &members_b,
    .tags = &.{ 10, 11, 20 },
};
pub const segments = [_]EdgeSegment{ SEG_A, SEG_B };

/// Every tag some segment carries, in the order the network origin cycles
/// through them.
const all_tags = [_]Tag{ 10, 11, 12, 13, 14, 15, 20 };

pub fn scenario(sim: *Sim) anyerror!void {
    var i: usize = 0;
    while (i < NODE_N) : (i += 1) _ = try sim.addNode(.{});
    const core_cfg = LinkConfig{ .latency = 5, .jitter = 2 };
    try sim.addBiLink(CORE0, CORE1, core_cfg);
    try sim.addBiLink(CORE1, CORE2, core_cfg);
    try sim.addBiLink(CORE0, CORE2, core_cfg);
    const edge_cfg = LinkConfig{ .latency = 3, .jitter = 1 };
    try sim.addBiLink(CORE0, 3, edge_cfg);
    try sim.addBiLink(CORE1, 4, edge_cfg);
    try sim.addBiLink(CORE2, 5, edge_cfg);
    try sim.addBiLink(CORE1, 6, edge_cfg);
    try sim.addBiLink(CORE2, 7, edge_cfg);
}

fn memberMask(seg: EdgeSegment) u32 {
    return if (seg.members.len >= 32) std.math.maxInt(u32) else (@as(u32, 1) << @intCast(seg.members.len)) - 1;
}

/// The members of `seg` whose bits are set in `view`, in address order.
fn membersIn(seg: EdgeSegment, view: u32, buf: *[types.max_members]Member) []Member {
    var n: usize = 0;
    for (seg.members, 0..) |m, i| {
        if (view & (@as(u32, 1) << @intCast(i)) != 0) {
            buf[n] = m;
            n += 1;
        }
    }
    return buf[0..n];
}

fn nodeBit(n: NodeId) u32 {
    return @as(u32, 1) << @intCast(n);
}

/// The ids a `Hello.heard` of a fabric with `n` nodes may carry.
fn fabricMask(n: usize) u32 {
    return if (n >= types.max_fabric_nodes) std.math.maxInt(u32) else (@as(u32, 1) << @intCast(n)) - 1;
}

/// The directed fabric graph one node assembles from adjacency LSPs
/// (`Hello.heard`): `in[v]` = the nodes `v` hears, `out[u]` = the nodes that
/// hear `u`; an edge u -> v means traffic of `u` crosses one link to `v`.
const Graph = struct {
    /// Nodes whose adjacency is current (the node itself included).
    known: u32,
    in: [types.max_fabric_nodes]u32 = @splat(0),
    out: [types.max_fabric_nodes]u32 = @splat(0),

    /// Every node reached from `s` (itself included).
    fn forward(self: *const Graph, s: NodeId) u32 {
        return closure(&self.out, nodeBit(s));
    }

    /// Every node whose traffic reaches `me` (itself included).
    fn backward(self: *const Graph, me: NodeId) u32 {
        return closure(&self.in, nodeBit(me));
    }

    fn closure(adj: *const [types.max_fabric_nodes]u32, start: u32) u32 {
        var seen = start;
        var frontier = start;
        while (frontier != 0) {
            const u = @ctz(frontier);
            frontier &= frontier - 1;
            const fresh = adj[u] & ~seen;
            seen |= fresh;
            frontier |= fresh;
        }
        return seen;
    }

    /// The nodes every BUM source that reaches `me` also reaches: the sources
    /// are the nodes whose traffic reaches `me`, less the members of `me`'s
    /// own segment (their frames ingress from that very segment and are never
    /// delivered to it). A member outside this set cannot be served by the
    /// same sources as the rest, so it is no candidate. `me` itself is never
    /// tested (a node cannot judge whether it is heard, only the peers can).
    fn commonReach(self: *const Graph, me: NodeId, seg: EdgeSegment) u32 {
        var sources = self.backward(me);
        for (seg.members) |m| sources &= ~nodeBit(m.node);
        var common: u32 = std.math.maxInt(u32);
        while (sources != 0) {
            const s: NodeId = @intCast(@ctz(sources));
            sources &= sources - 1;
            common &= self.forward(s);
        }
        return common;
    }
};

fn segmentIndexOf(node: NodeId) ?usize {
    for (segments, 0..) |s, i| if (s.indexOf(node) != null) return i;
    return null;
}

/// The DF each tag should settle on when every member is up and connected.
pub fn settledDf(algorithm: types.Algorithm, seg: EdgeSegment, tag: Tag) NodeId {
    return election.designatedForwarder(algorithm, seg.esi, seg.members, tag).?;
}

// ── DfElect: the real protocol ───────────────────────────────────────────

/// Hello flag bit 1: a Don't Preempt member that has not yet frozen its
/// operational preference; peers leave it out of the candidates.
const flag_unready: u8 = 2;

const HELLO_TIMER: u64 = 0;
const BUM_CE_TIMER: u64 = 1;
const BUM_NET_TIMER: u64 = 2;
const DFW_TIMER: u64 = 3;

/// Timer ids carry the node's start epoch above the kind, so a timer armed
/// before a crash that comes due after the restart is recognised as stale
/// instead of doubling the new chain.
fn timerId(kind: u64, epoch: u32) u64 {
    return kind | (@as(u64, epoch) << 8);
}

/// The node's own clock, as the protocol would read it: global time plus the
/// node's skew/jump offset (netsim's `clock_jump` fault), clamped at 0.
/// Liveness and `df_wait` are measured on it, so a clock jump exercises the
/// DF wait exactly as a real skewed PE would.
fn localTime(sim: *const Sim, node: NodeId) Time {
    return @intCast(@max(0, sim.clock(node)));
}

/// `bum_seen`/`hello_last_seq` dedup a flooded message per (node, origin)
/// with a bitmask / monotonic counter respectively — see their field docs.
pub const DfElect = struct {
    gpa: Allocator,
    node_count: usize,
    cfg: ElectConfig,

    /// hello_last_seq[node*node_count + origin] = highest Hello `seq` `node`
    /// has accepted-and-forwarded from `origin` (supersede flooding). 0 =
    /// never; real sequence numbers start at 1.
    hello_last_seq: []u32,
    /// bum_seen[node*node_count + origin], bit `seq` = "`node` has processed
    /// BUM frame `seq` from `origin`". A bitmask, since every distinct BUM
    /// frame must reach every node; it bounds each origin to fewer than 64
    /// originations per run (asserted in `originateBum`).
    bum_seen: []u64,
    /// last_seen[node*node_count + member] = the local time until which
    /// `node` counts `member` of its own segment alive: the arrival time of
    /// its last fresh Hello plus the lifetime that Hello advertised.
    last_seen: []?Time,
    /// The preference, flag octet and AC-down mask `member` last advertised
    /// to `node`, indexed like `last_seen`.
    last_pref: []u16,
    last_flags: []u8,
    last_ac: []u8,
    /// Per node: its own AC-down mask, whether it has been alive for
    /// `df_wait` (`ready`: it has heard its peers, so its operational
    /// preference may be frozen), that frozen advert, and the global time of
    /// the pending DF-wait timer (null: none armed).
    own_ac: []u8,
    ready: []bool,
    op_pref: []u16,
    op_dp: []bool,
    start_at: []Time,
    dfw_due: []?Time,
    /// Which `cfg.ac_events` have been applied.
    ac_applied: []bool,
    /// last_view[node*node_count + member] = the `Hello.view` `member` last
    /// advertised to `node` (meaningful while `last_seen` says alive).
    last_view: []u32,
    /// last_heard[node] = the local time until which `node` counts the fabric
    /// as heard: the latest arrival plus lifetime of a fresh Hello from ANY
    /// other fabric node; `null` = never since its start.
    last_heard: []?Time,
    /// nbr_until[node*node_count + nbr] = the local time until which `node`
    /// counts its link neighbour `nbr` as heard: the arrival of the last
    /// Hello that came over that link plus `stale_after`. `node`'s own
    /// adjacency LSP (`Hello.heard`) is the set of neighbours still heard.
    nbr_until: []?Time,
    /// The adjacency LSP `origin` last advertised to `node` (`Hello.heard`) and
    /// the local time until which it is current (arrival plus the Hello's
    /// lifetime), indexed like `last_seen` but kept for EVERY fabric node,
    /// member or not: together they are the directed fabric graph `node` sees.
    lsp_in: []u32,
    lsp_until: []?Time,
    /// roles[node*MAX_TAGS + i] = `node`'s standing for its segment's
    /// `tags[i]`.
    roles: []election.Role,
    hello_seq: []u32,
    bum_seq: []u32,
    /// Incremented by every `onStart`; see `timerId`.
    epoch: []u32,
    tag_cursor: []u32,

    delivery: checks.DeliveryChecker = .{},
    transitions: std.ArrayList(checks.DfTransition) = .empty,
    /// Every BUM frame put on the fabric, for `checks.firstUnexplainedLoss`.
    originated: std.ArrayList(checks.Origination) = .empty,

    /// Frames dropped because they did not decode, or because `origin`/`seq`
    /// fell outside what this node's dedup state can represent. Every frame
    /// in this harness comes from our own `encode`, so it must stay 0.
    malformed_dropped: u64 = 0,
    /// Frames a DF did not deliver because `claimedBeyondGraph` said a member
    /// outside its carve claims the tag for them.
    suppressed: u64 = 0,

    pub const InitError = Allocator.Error || error{InvalidConfig} || EdgeSegment.Error;

    pub fn init(gpa: Allocator, node_count: usize, cfg: ElectConfig) InitError!DfElect {
        return initUnchecked(gpa, node_count, cfg, true);
    }

    /// `check_config = false` admits a `df_wait` too short to cover the
    /// first Hello round — only the negative control uses it.
    pub fn initUnchecked(gpa: Allocator, node_count: usize, cfg: ElectConfig, check_config: bool) InitError!DfElect {
        if (check_config and cfg.df_wait <= cfg.hello_period) return error.InvalidConfig;
        // A Hello timer of period 0 re-arms at the same instant: simulated
        // time never advances and the run ends only at the event cap.
        if (cfg.hello_period == 0) return error.InvalidConfig;
        if (node_count > types.max_fabric_nodes) return error.InvalidConfig; // `Hello.heard` is a 32-bit set
        // The per-node tables are indexed by the node ids of `segments`, which
        // name nodes up to `NODE_N - 1`.
        if (node_count < NODE_N) return error.InvalidConfig;
        // `tag_index` is a bit of the `ac_down` octet (one per tag).
        for (cfg.ac_events) |ev| if (ev.tag_index >= MAX_TAGS) return error.InvalidConfig;
        for (segments) |s| {
            try s.validate();
            if (s.tags.len > MAX_TAGS) return error.InvalidConfig;
        }
        const hello_last_seq = try gpa.alloc(u32, node_count * node_count);
        errdefer gpa.free(hello_last_seq);
        const bum_seen = try gpa.alloc(u64, node_count * node_count);
        errdefer gpa.free(bum_seen);
        const last_seen = try gpa.alloc(?Time, node_count * node_count);
        errdefer gpa.free(last_seen);
        const last_view = try gpa.alloc(u32, node_count * node_count);
        errdefer gpa.free(last_view);
        const last_heard = try gpa.alloc(?Time, node_count);
        errdefer gpa.free(last_heard);
        const nbr_until = try gpa.alloc(?Time, node_count * node_count);
        errdefer gpa.free(nbr_until);
        const lsp_in = try gpa.alloc(u32, node_count * node_count);
        errdefer gpa.free(lsp_in);
        const lsp_until = try gpa.alloc(?Time, node_count * node_count);
        errdefer gpa.free(lsp_until);
        const last_pref = try gpa.alloc(u16, node_count * node_count);
        errdefer gpa.free(last_pref);
        const last_flags = try gpa.alloc(u8, node_count * node_count);
        errdefer gpa.free(last_flags);
        const last_ac = try gpa.alloc(u8, node_count * node_count);
        errdefer gpa.free(last_ac);
        const own_ac = try gpa.alloc(u8, node_count);
        errdefer gpa.free(own_ac);
        const ready = try gpa.alloc(bool, node_count);
        errdefer gpa.free(ready);
        const op_pref = try gpa.alloc(u16, node_count);
        errdefer gpa.free(op_pref);
        const op_dp = try gpa.alloc(bool, node_count);
        errdefer gpa.free(op_dp);
        const start_at = try gpa.alloc(Time, node_count);
        errdefer gpa.free(start_at);
        const dfw_due = try gpa.alloc(?Time, node_count);
        errdefer gpa.free(dfw_due);
        const ac_applied = try gpa.alloc(bool, cfg.ac_events.len);
        errdefer gpa.free(ac_applied);
        const roles = try gpa.alloc(election.Role, node_count * MAX_TAGS);
        errdefer gpa.free(roles);
        const hello_seq = try gpa.alloc(u32, node_count);
        errdefer gpa.free(hello_seq);
        const bum_seq = try gpa.alloc(u32, node_count);
        errdefer gpa.free(bum_seq);
        const epoch = try gpa.alloc(u32, node_count);
        errdefer gpa.free(epoch);
        const tag_cursor = try gpa.alloc(u32, node_count);
        var self: DfElect = .{
            .gpa = gpa,
            .node_count = node_count,
            .cfg = cfg,
            .hello_last_seq = hello_last_seq,
            .bum_seen = bum_seen,
            .last_seen = last_seen,
            .last_view = last_view,
            .last_heard = last_heard,
            .nbr_until = nbr_until,
            .lsp_in = lsp_in,
            .lsp_until = lsp_until,
            .last_pref = last_pref,
            .last_flags = last_flags,
            .last_ac = last_ac,
            .own_ac = own_ac,
            .ready = ready,
            .op_pref = op_pref,
            .op_dp = op_dp,
            .start_at = start_at,
            .dfw_due = dfw_due,
            .ac_applied = ac_applied,
            .roles = roles,
            .hello_seq = hello_seq,
            .bum_seq = bum_seq,
            .epoch = epoch,
            .tag_cursor = tag_cursor,
        };
        self.clearState();
        return self;
    }

    pub fn deinit(self: *DfElect, gpa: Allocator) void {
        gpa.free(self.hello_last_seq);
        gpa.free(self.bum_seen);
        gpa.free(self.last_seen);
        gpa.free(self.last_view);
        gpa.free(self.last_heard);
        gpa.free(self.nbr_until);
        gpa.free(self.lsp_in);
        gpa.free(self.lsp_until);
        gpa.free(self.last_pref);
        gpa.free(self.last_flags);
        gpa.free(self.last_ac);
        gpa.free(self.own_ac);
        gpa.free(self.ready);
        gpa.free(self.op_pref);
        gpa.free(self.op_dp);
        gpa.free(self.start_at);
        gpa.free(self.dfw_due);
        gpa.free(self.ac_applied);
        gpa.free(self.roles);
        gpa.free(self.hello_seq);
        gpa.free(self.bum_seq);
        gpa.free(self.epoch);
        gpa.free(self.tag_cursor);
        self.delivery.deinit(gpa);
        self.transitions.deinit(gpa);
        self.originated.deinit(gpa);
        self.* = undefined;
    }

    fn clearState(self: *DfElect) void {
        @memset(self.hello_last_seq, 0);
        @memset(self.bum_seen, 0);
        @memset(self.last_seen, null);
        @memset(self.last_view, 0);
        @memset(self.last_heard, null);
        @memset(self.nbr_until, null);
        @memset(self.lsp_in, 0);
        @memset(self.lsp_until, null);
        @memset(self.last_pref, 0);
        @memset(self.last_flags, 0);
        @memset(self.last_ac, 0);
        @memset(self.own_ac, 0);
        @memset(self.ready, false);
        @memset(self.op_pref, 0);
        @memset(self.op_dp, false);
        @memset(self.start_at, 0);
        @memset(self.dfw_due, null);
        @memset(self.ac_applied, false);
        @memset(self.roles, .{});
        @memset(self.hello_seq, 0);
        @memset(self.bum_seq, 0);
        @memset(self.epoch, 0);
        @memset(self.tag_cursor, 0);
    }

    pub fn protocol(self: *DfElect) Protocol {
        return .{
            .ctx = self,
            .onStartFn = onStart,
            .onMessageFn = onMessage,
            .onTimerFn = onTimer,
            .checkFn = check,
            .resetFn = reset,
        };
    }

    fn cast(ctx: *anyopaque) *DfElect {
        return @ptrCast(@alignCast(ctx));
    }

    fn reset(ctx: *anyopaque) void {
        const self = cast(ctx);
        self.clearState();
        self.delivery.reset();
        self.transitions.clearRetainingCapacity();
        self.originated.clearRetainingCapacity();
        self.malformed_dropped = 0;
        self.suppressed = 0;
    }

    /// Start or RESTART: a restarted member comes back with an empty view and
    /// no role (RFC 7432 §8.5 step 2: a PE starts blocked and waits), so any
    /// role it held before the crash is logged as given up now. Every node,
    /// member or not, floods Hellos.
    fn onStart(ctx: *anyopaque, sim: *Sim, node: NodeId) anyerror!void {
        const self = cast(ctx);
        // A scenario with more nodes than this protocol was sized for.
        if (node >= self.node_count) return error.InvalidConfig;
        self.epoch[node] += 1;
        const e = self.epoch[node];
        self.last_heard[node] = null;
        @memset(self.nbr_until[node * self.node_count ..][0..self.node_count], null);
        @memset(self.lsp_in[node * self.node_count ..][0..self.node_count], 0);
        @memset(self.lsp_until[node * self.node_count ..][0..self.node_count], null);
        self.own_ac[node] = 0;
        self.ready[node] = false;
        self.start_at[node] = localTime(sim, node);
        self.dfw_due[node] = null;
        try sim.setTimer(node, self.cfg.hello_period, timerId(HELLO_TIMER, e));
        if (segmentIndexOf(node)) |si| {
            const seg = segments[si];
            for (seg.tags, 0..) |tag, ti| {
                const r = &self.roles[node * MAX_TAGS + ti];
                if (r.is_df) self.logTransition(sim, seg, tag, node, false);
                r.* = .{};
            }
            @memset(self.last_seen[node * self.node_count ..][0..self.node_count], null);
            @memset(self.last_view[node * self.node_count ..][0..self.node_count], 0);
            @memset(self.last_pref[node * self.node_count ..][0..self.node_count], 0);
            @memset(self.last_flags[node * self.node_count ..][0..self.node_count], 0);
            @memset(self.last_ac[node * self.node_count ..][0..self.node_count], 0);
            if (seg.members[0].node == node) try sim.setTimer(node, self.cfg.bum_period, timerId(BUM_CE_TIMER, e));
        }
        if (node == NETWORK_ORIGIN) try sim.setTimer(node, self.cfg.bum_period, timerId(BUM_NET_TIMER, e));
    }

    fn onTimer(ctx: *anyopaque, sim: *Sim, node: NodeId, timer_id: u64) anyerror!void {
        const self = cast(ctx);
        const e = self.epoch[node];
        if (timer_id >> 8 != e) return; // armed before a restart
        switch (timer_id & 0xff) {
            HELLO_TIMER => {
                const si = segmentIndexOf(node);
                if (si) |i| self.tickState(sim, node, i);
                try self.originateHello(sim, node, si);
                // Staleness and isolation are only noticed on a tick.
                if (si) |i| try self.refreshRoles(sim, node, i);
                try sim.setTimer(node, self.cfg.hello_period, timerId(HELLO_TIMER, e));
            },
            DFW_TIMER => {
                self.dfw_due[node] = null;
                if (segmentIndexOf(node)) |si| try self.refreshRoles(sim, node, si);
            },
            BUM_CE_TIMER => if (segmentIndexOf(node)) |si| {
                const seg = segments[si];
                const tag = seg.tags[self.tag_cursor[node] % seg.tags.len];
                self.tag_cursor[node] += 1;
                try self.originateBum(sim, node, seg.id, tag);
                try sim.setTimer(node, self.cfg.bum_period, timerId(BUM_CE_TIMER, e));
            },
            BUM_NET_TIMER => {
                const tag = all_tags[self.tag_cursor[node] % all_tags.len];
                self.tag_cursor[node] += 1;
                try self.originateBum(sim, node, types.no_ingress, tag);
                try sim.setTimer(node, self.cfg.bum_period, timerId(BUM_NET_TIMER, e));
            },
            else => {},
        }
    }

    fn onMessage(ctx: *anyopaque, sim: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
        const self = cast(ctx);
        if (node >= self.node_count) return error.InvalidConfig;
        const tag = types.tagOf(payload) catch {
            self.malformed_dropped += 1;
            return;
        };
        switch (tag) {
            .hello => try self.handleHello(sim, node, from, payload),
            .bum => try self.handleBum(sim, node, from, payload),
        }
    }

    fn check(ctx: *anyopaque, sim: *const Sim) anyerror!void {
        _ = sim;
        try cast(ctx).delivery.check();
    }

    fn floodFrom(sim: *Sim, node: NodeId, payload: []const u8, exclude: ?NodeId) anyerror!void {
        var nb: [16]NodeId = undefined;
        const n = try sim.neighbors(node, &nb);
        for (nb[0..n]) |peer| {
            if (exclude) |ex| if (peer == ex) continue;
            try sim.send(node, peer, payload);
        }
    }

    fn originateHello(self: *DfElect, sim: *Sim, node: NodeId, si: ?usize) anyerror!void {
        self.hello_seq[node] += 1;
        var buf: [types.Hello.wire_len]u8 = undefined;
        const segment = if (si) |i| segments[i].id else types.no_segment;
        const view = if (si) |i| self.viewOf(sim, node, i) else 0;
        const adv = self.advertOf(node);
        (types.Hello{
            .origin = node,
            .seq = self.hello_seq[node],
            .segment = segment,
            .view = view,
            .pref = adv.pref,
            .flags = (if (adv.dp) types.Hello.flag_dp else 0) | (if (self.dpMember(node) and !self.ready[node]) flag_unready else 0),
            .ac_down = self.own_ac[node],
            .lifetime = @intCast(@min(self.cfg.stale_after, std.math.maxInt(u32))),
            .heard = self.heardMask(localTime(sim, node), node),
        }).encode(&buf);
        self.hello_last_seq[node * self.node_count + node] = self.hello_seq[node];
        try floodFrom(sim, node, &buf, null);
    }

    fn originateBum(self: *DfElect, sim: *Sim, node: NodeId, ingress_segment: SegmentId, tag: Tag) anyerror!void {
        // `bum_seen` holds one bit per sequence number: after 63 frames a node
        // originates no more.
        if (self.bum_seq[node] >= @bitSizeOf(u64) - 1) return;
        self.bum_seq[node] += 1;
        var buf: [types.BumFrame.wire_len]u8 = undefined;
        const frame = types.BumFrame{ .origin = node, .seq = self.bum_seq[node], .ingress_segment = ingress_segment, .tag = tag };
        frame.encode(&buf);
        self.bum_seen[node * self.node_count + node] |= @as(u64, 1) << @intCast(self.bum_seq[node]);
        try self.originated.append(self.gpa, .{ .time = sim.timeNow(), .origin = node, .frame_id = frame.id(), .tag = tag, .ingress_segment = ingress_segment });
        try floodFrom(sim, node, &buf, null);
    }

    fn handleHello(self: *DfElect, sim: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
        const h = types.Hello.decode(payload) catch {
            self.malformed_dropped += 1;
            return;
        };
        // `origin` indexes node_count*node_count arrays: a well-formed Hello
        // claiming origin 0xFFFFFFFF would write far out of bounds. The
        // decoder does not know the topology, so the check lives here.
        if (h.origin >= self.node_count) {
            self.malformed_dropped += 1;
            return;
        }
        const idx = node * self.node_count + h.origin;
        const now = localTime(sim, node);
        // Adjacency: anything that arrives over the link from `from` shows
        // that `from` is heard, whether or not the Hello it carries is new.
        if (from < self.node_count) self.nbr_until[node * self.node_count + from] = now +| self.cfg.stale_after;
        if (h.seq <= self.hello_last_seq[idx]) return; // stale or duplicate
        self.hello_last_seq[idx] = h.seq;
        const member_si = segmentIndexOf(node);
        const view_before: u32 = if (member_si) |i| self.viewOf(sim, node, i) else 0;
        if (h.origin != node) {
            // The sender's adjacency LSP; a purge (lifetime 0) forgets it too.
            self.lsp_in[idx] = h.heard & fabricMask(self.node_count);
            self.lsp_until[idx] = if (h.lifetime == 0) null else now +| h.lifetime;
        }
        if (h.origin != node) {
            const until = now +| h.lifetime;
            self.last_heard[node] = if (self.last_heard[node]) |old| @max(old, until) else until;
        }

        if (segmentIndexOf(node)) |si| {
            const seg = segments[si];
            if (h.origin != node and h.segment == seg.id and seg.indexOf(h.origin) != null) {
                // Lifetime 0 is a purge: the origin is forgotten at once.
                self.last_seen[idx] = if (h.lifetime == 0) null else now +| h.lifetime;
                // Bits past the member list mean nothing; drop them.
                self.last_view[idx] = h.view & memberMask(seg);
                self.last_pref[idx] = h.pref;
                self.last_flags[idx] = h.flags;
                self.last_ac[idx] = h.ac_down;
                try self.refreshRoles(sim, node, si);
            } else if (h.origin != node and self.viewOf(sim, node, si) != view_before) {
                // A Hello of another node changed the fabric graph so that
                // the candidates changed: re-run now, not on the next tick.
                try self.refreshRoles(sim, node, si);
            }
        }
        try floodFrom(sim, node, payload, from);
    }

    fn handleBum(self: *DfElect, sim: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
        const f = types.BumFrame.decode(payload) catch {
            self.malformed_dropped += 1;
            return;
        };
        // Two untrusted VALUES a length check cannot catch: `origin` indexes
        // `bum_seen`, and `seq` is a shift amount into a u64.
        if (f.origin >= self.node_count or f.seq >= @bitSizeOf(u64)) {
            self.malformed_dropped += 1;
            return;
        }
        const idx = node * self.node_count + f.origin;
        const bit = @as(u64, 1) << @intCast(f.seq);
        if (self.bum_seen[idx] & bit != 0) return;
        self.bum_seen[idx] |= bit;

        if (segmentIndexOf(node)) |si| {
            const seg = segments[si];
            if (seg.tagIndex(f.tag)) |ti| {
                try self.refreshRoles(sim, node, si);
                if (self.roles[node * MAX_TAGS + ti].is_df and election.allowForward(f.ingress_segment, seg.id)) {
                    if (self.claimedBeyondGraph(sim, node, si, f.origin, ti)) {
                        self.suppressed += 1;
                        return floodFrom(sim, node, payload, from);
                    }
                    try self.delivery.recordDelivery(self.gpa, sim.timeNow(), seg.id, f.tag, f.id(), f.ingress_segment);
                }
            }
        }
        try floodFrom(sim, node, payload, from);
    }

    /// Is peer `member` (whose bit in a view is `bit`) alive in `node`'s
    /// view: a fresh Hello from it, and that Hello does not declare it
    /// isolated (its own bit set).
    fn sees(self: *const DfElect, now: Time, node: NodeId, member: NodeId, bit: u32) bool {
        const idx = node * self.node_count + member;
        const until = self.last_seen[idx] orelse return false;
        if (now > until) return false;
        return self.last_view[idx] & bit != 0;
    }

    /// Core isolation: `node` has heard no fabric node for `stale_after`
    /// (or not yet since it started). Such a member most likely receives no
    /// frame either, so it must neither hold a role nor be deferred to — the
    /// rule FRRouting applies as EVPN-MH "core isolation" (access ports go
    /// protodown once every uplink is gone).
    fn isolated(self: *const DfElect, now: Time, node: NodeId) bool {
        const until = self.last_heard[node] orelse return true;
        return now > until;
    }

    /// `node`'s current view of its segment as a member bitmask (the value
    /// its Hellos advertise): itself and the peers it `sees` AND that the
    /// BUM sources reach (`unreachedMembers`), or 0 — without even its own
    /// bit — while it is `isolated`.
    fn viewOf(self: *const DfElect, sim: *const Sim, node: NodeId, si: usize) u32 {
        const now = localTime(sim, node);
        if (self.isolated(now, node)) return 0;
        const g = self.graphOf(now, node);
        const common = g.commonReach(node, segments[si]);
        var mask: u32 = 0;
        for (segments[si].members, 0..) |m, i| {
            const bit = @as(u32, 1) << @intCast(i);
            if (m.node == node) {
                mask |= bit;
            } else if (self.sees(now, node, m.node, bit) and common & nodeBit(m.node) != 0) {
                mask |= bit;
            }
        }
        return mask;
    }

    /// The link neighbours `node` currently hears: its adjacency LSP.
    fn heardMask(self: *const DfElect, now: Time, node: NodeId) u32 {
        var mask: u32 = 0;
        for (0..self.node_count) |n| {
            if (self.nbr_until[node * self.node_count + n]) |until| {
                if (now <= until) mask |= nodeBit(@intCast(n));
            }
        }
        return mask;
    }

    /// The directed fabric graph as `node` knows it: its own adjacency and
    /// every fresh adjacency LSP it holds.
    fn graphOf(self: *const DfElect, now: Time, node: NodeId) Graph {
        var g: Graph = .{ .known = nodeBit(node) };
        g.in[node] = self.heardMask(now, node);
        for (0..self.node_count) |o| {
            if (o == node) continue;
            const idx = node * self.node_count + o;
            const until = self.lsp_until[idx] orelse continue;
            if (now > until) continue;
            g.known |= nodeBit(@intCast(o));
            g.in[o] = self.lsp_in[idx];
        }
        // An edge u -> v needs both ends known: a source nobody heard lately
        // is not a source.
        var out: [types.max_fabric_nodes]u32 = @splat(0);
        for (0..self.node_count) |v| {
            if (g.known & nodeBit(@intCast(v)) == 0) continue;
            g.in[v] &= g.known;
            var m = g.in[v];
            while (m != 0) {
                const u = @ctz(m);
                m &= m - 1;
                out[u] |= nodeBit(@intCast(v));
            }
        }
        g.out = out;
        return g;
    }

    /// Does a frame of the BUM source `origin`, delivered over a link
    /// to `node`, make a member of its segment that `node`'s view does NOT
    /// count claim the frame's tag? Then `node` must not deliver: that member
    /// (which the graph says the other sources cannot reach, and which cannot
    /// hear `node` either) delivers every frame that reaches it, and a second
    /// copy would be a duplicate. A per-ingress filter, the family of EVPN
    /// split-horizon / local bias (RFC 8365 section 8.3.1): the origin of the
    /// frame is known. When the graph cannot place the origin the answer is
    /// "claimed": bounded loss is preferred to a duplicate.
    fn claimedBeyondGraph(self: *const DfElect, sim: *const Sim, node: NodeId, si: usize, origin: NodeId, ti: usize) bool {
        const seg = segments[si];
        const now = localTime(sim, node);
        const eff = self.viewOf(sim, node, si);
        const g = self.graphOf(now, node);
        const reach: u32 = if (origin < self.node_count and g.known & nodeBit(origin) != 0) g.forward(origin) else std.math.maxInt(u32);
        for (seg.members, 0..) |x, xi| {
            if (x.node == node or eff & (@as(u32, 1) << @intCast(xi)) != 0) continue;
            if (reach & nodeBit(x.node) == 0) continue;
            const until = self.last_seen[node * self.node_count + x.node] orelse continue;
            if (now > until) continue; // not alive in my view: nothing to defer to
            if (self.claims(now, node, seg, xi, ti, eff)) return true;
        }
        return false;
    }

    /// Would member `xi`, which `node` sees but does not count, hold the role
    /// for tag index `ti`: the DF function over the view it advertised names
    /// it, and so does the view of every peer it sees (`node`'s own included).
    /// Its own `refreshRoles` rule, evaluated from `node`'s tables.
    fn claims(self: *const DfElect, now: Time, node: NodeId, seg: EdgeSegment, xi: usize, ti: usize, eff: u32) bool {
        const x = seg.members[xi];
        const alg = types.algorithmFor(self.cfg, seg.tags[ti]);
        const xview = self.last_view[node * self.node_count + x.node];
        var buf: [types.max_members]Member = undefined;
        if (election.designatedForwarder(alg, seg.esi, self.candidatesFor(node, seg, xview, ti, &buf), seg.tags[ti]) != x.node) return false;
        for (seg.members, 0..) |q, qi| {
            if (q.node == x.node or xview & (@as(u32, 1) << @intCast(qi)) == 0) continue;
            var qview: u32 = eff;
            if (q.node != node) {
                const until = self.last_seen[node * self.node_count + q.node] orelse continue;
                if (now > until) continue;
                qview = self.last_view[node * self.node_count + q.node];
            }
            var qbuf: [types.max_members]Member = undefined;
            if (election.designatedForwarder(alg, seg.esi, self.candidatesFor(node, seg, qview, ti, &qbuf), seg.tags[ti]) != x.node) return false;
        }
        return true;
    }

    /// Per-tick local state: apply due scripted AC events and, once the member
    /// has been alive for `df_wait`, freeze its operational preference.
    fn tickState(self: *DfElect, sim: *const Sim, node: NodeId, si: usize) void {
        _ = si;
        const now = localTime(sim, node);
        for (self.cfg.ac_events, 0..) |ev, k| {
            if (ev.node != node or self.ac_applied[k] or now < ev.time) continue;
            self.ac_applied[k] = true;
            const bit = @as(u8, 1) << @intCast(ev.tag_index);
            if (ev.down) self.own_ac[node] |= bit else self.own_ac[node] &= ~bit;
        }
        if (!self.ready[node] and now -| self.start_at[node] >= self.cfg.df_wait) {
            const seg = segments[segmentIndexOf(node).?];
            const admin = self.adminOf(node);
            // The peers' adverts as received: members this node sees and
            // that are themselves ready.
            var peers: [types.max_members]Member = undefined;
            var n: usize = 0;
            for (seg.members) |m| {
                if (m.node == node) continue;
                const idx = node * self.node_count + m.node;
                const bit = @as(u32, 1) << @intCast(seg.indexOf(m.node).?);
                if (!self.sees(now, node, m.node, bit) or self.last_flags[idx] & flag_unready != 0) continue;
                peers[n] = .{ .node = m.node, .addr = m.addr, .pref = self.last_pref[idx], .dp = self.last_flags[idx] & types.Hello.flag_dp != 0 };
                n += 1;
            }
            const op = election.operationalPref(admin, peers[0..n]);
            self.op_pref[node] = op.pref;
            self.op_dp[node] = op.dp;
            self.ready[node] = true;
        }
    }

    /// The configured preference of `node`.
    fn adminOf(self: *const DfElect, node: NodeId) election.Advert {
        for (self.cfg.prefs) |p| if (p.node == node) return .{ .pref = p.pref, .dp = p.dp };
        const seg = segments[segmentIndexOf(node).?];
        const m = seg.members[seg.indexOf(node).?];
        return .{ .pref = m.pref, .dp = m.dp };
    }

    /// Does `node` run Don't Preempt?
    fn dpMember(self: *const DfElect, node: NodeId) bool {
        if (segmentIndexOf(node) == null) return false;
        return self.adminOf(node).dp;
    }

    /// What `node` advertises: its configured value until it is ready, the
    /// frozen operational one after. A DP member that is not yet ready also
    /// sets `flag_unready` so that peers leave it out of the candidates.
    fn advertOf(self: *const DfElect, node: NodeId) election.Advert {
        if (segmentIndexOf(node) == null) return .{ .pref = 0, .dp = false };
        if (!self.ready[node]) return self.adminOf(node);
        return .{ .pref = self.op_pref[node], .dp = self.op_dp[node] };
    }

    /// The candidate list for `tag` under the member set `view`, as `node`
    /// knows it: the members in `view`, each with the preference it last
    /// advertised, less those whose attachment circuit for the tag is down
    /// (RFC 8584 section 4) and, for DP members, those not yet ready.
    fn candidatesFor(self: *const DfElect, node: NodeId, seg: EdgeSegment, view: u32, ti: usize, buf: *[types.max_members]Member) []Member {
        var n: usize = 0;
        const tag_bit = @as(u8, 1) << @intCast(ti);
        for (seg.members, 0..) |m, i| {
            if (view & (@as(u32, 1) << @intCast(i)) == 0) continue;
            var c = m;
            if (m.node == node) {
                if (self.own_ac[node] & tag_bit != 0) continue;
                if (self.dpMember(node) and !self.ready[node]) continue;
                const adv = self.advertOf(node);
                c.pref = adv.pref;
                c.dp = adv.dp;
            } else {
                const idx = node * self.node_count + m.node;
                if (self.last_ac[idx] & tag_bit != 0) continue;
                if (self.last_flags[idx] & flag_unready != 0) continue;
                c.pref = self.last_pref[idx];
                c.dp = self.last_flags[idx] & types.Hello.flag_dp != 0;
            }
            buf[n] = c;
            n += 1;
        }
        return buf[0..n];
    }

    /// Re-run the election for every tag of `node`'s segment.
    ///
    /// `node` is NAMED for a tag when the DF function over its own view picks
    /// it AND the view each peer it sees last advertised picks it too. An
    /// isolated node's view is empty, so it is named for nothing. The
    /// second half is what makes a one-way failure safe: a member whose
    /// outbound path died still hears its peers, but they no longer see it
    /// and carve its tags among themselves; their advertised views say so,
    /// and it yields instead of delivering alongside them. (netsim's
    /// `link_down` is directional, and the fuzzer found exactly this.) EVPN
    /// gets the same property from BGP sessions being two-way.
    ///
    /// A role gain that is pending arms one DF-wait timer for the moment its
    /// wait ends, so the role is taken then and not on the next tick.
    fn refreshRoles(self: *DfElect, sim: *Sim, node: NodeId, si: usize) anyerror!void {
        const seg = segments[si];
        const now = localTime(sim, node);
        const my_view = self.viewOf(sim, node, si);
        var next_due: ?Time = null; // earliest pending end of a DF wait, local time
        for (seg.tags, 0..) |tag, ti| {
            const alg = types.algorithmFor(self.cfg, tag);
            var mine_buf: [types.max_members]Member = undefined;
            const mine = self.candidatesFor(node, seg, my_view, ti, &mine_buf);
            var named = election.designatedForwarder(alg, seg.esi, mine, tag) == node;
            if (named) for (seg.members, 0..) |peer, pi| {
                if (peer.node == node or my_view & (@as(u32, 1) << @intCast(pi)) == 0) continue;
                var theirs_buf: [types.max_members]Member = undefined;
                const theirs = self.candidatesFor(node, seg, self.last_view[node * self.node_count + peer.node], ti, &theirs_buf);
                if (election.designatedForwarder(alg, seg.esi, theirs, tag) != node) {
                    named = false;
                    break;
                }
            };
            const r = &self.roles[node * MAX_TAGS + ti];
            const next = election.stepRole(r.*, named, now, self.cfg.df_wait);
            if (next.is_df != r.is_df) self.logTransition(sim, seg, tag, node, next.is_df);
            r.* = next;
            if (next.want_since) |since| {
                const due = since +| self.cfg.df_wait;
                next_due = if (next_due) |d| @min(d, due) else due;
            }
        }
        if (next_due) |due| {
            const global_due = sim.timeNow() +| @max(1, due -| now);
            const armed = self.dfw_due[node];
            if (armed == null or armed.? > global_due) {
                self.dfw_due[node] = global_due;
                try sim.setTimer(node, global_due - sim.timeNow(), timerId(DFW_TIMER, self.epoch[node]));
            }
        }
    }

    fn logTransition(self: *DfElect, sim: *Sim, seg: EdgeSegment, tag: Tag, node: NodeId, is_df: bool) void {
        self.transitions.append(self.gpa, .{
            .time = sim.timeNow(),
            .segment = seg.id,
            .tag = tag,
            .node = node,
            .is_df = is_df,
        }) catch {}; // best-effort log, mirrors netsim's own Log.append
    }

    /// Who holds the role for `<seg, tag>` according to this node table.
    pub fn holders(self: *const DfElect, seg: EdgeSegment, tag: Tag, out: []NodeId) []NodeId {
        const ti = seg.tagIndex(tag) orelse return out[0..0];
        if (ti >= MAX_TAGS) return out[0..0];
        var n: usize = 0;
        for (seg.members) |m| {
            if (n == out.len) break;
            if (m.node < self.node_count and self.roles[m.node * MAX_TAGS + ti].is_df) {
                out[n] = m.node;
                n += 1;
            }
        }
        return out[0..n];
    }
};

// ── BrokenAlwaysDf: the positive control ────────────────────────────────

/// Deliberately WRONG: every member delivers every frame whose tag its
/// segment carries, with no election and no split-horizon. It trips
/// `checks.DeliveryChecker` (with `duplicates_fatal`) two ways: a
/// network-side frame reaching two members of one segment is a duplicate,
/// and a CE-side frame reaching another member of its own segment is a
/// split-horizon violation.
pub const BrokenAlwaysDf = struct {
    gpa: Allocator,
    node_count: usize,
    cfg: ElectConfig,

    bum_seen: []u64,
    bum_seq: []u32,
    tag_cursor: []u32,

    delivery: checks.DeliveryChecker = .{ .duplicates_fatal = true },

    pub fn init(gpa: Allocator, node_count: usize, cfg: ElectConfig) Allocator.Error!BrokenAlwaysDf {
        const cells = std.math.mul(usize, node_count, node_count) catch return error.OutOfMemory;
        const bum_seen = try gpa.alloc(u64, cells);
        errdefer gpa.free(bum_seen);
        const bum_seq = try gpa.alloc(u32, node_count);
        errdefer gpa.free(bum_seq);
        const tag_cursor = try gpa.alloc(u32, node_count);
        @memset(bum_seen, 0);
        @memset(bum_seq, 0);
        @memset(tag_cursor, 0);
        return .{ .gpa = gpa, .node_count = node_count, .cfg = cfg, .bum_seen = bum_seen, .bum_seq = bum_seq, .tag_cursor = tag_cursor };
    }

    pub fn deinit(self: *BrokenAlwaysDf, gpa: Allocator) void {
        gpa.free(self.bum_seen);
        gpa.free(self.bum_seq);
        gpa.free(self.tag_cursor);
        self.delivery.deinit(gpa);
        self.* = undefined;
    }

    pub fn protocol(self: *BrokenAlwaysDf) Protocol {
        return .{
            .ctx = self,
            .onStartFn = onStart,
            .onMessageFn = onMessage,
            .onTimerFn = onTimer,
            .checkFn = check,
            .resetFn = reset,
        };
    }

    fn cast(ctx: *anyopaque) *BrokenAlwaysDf {
        return @ptrCast(@alignCast(ctx));
    }

    fn reset(ctx: *anyopaque) void {
        const self = cast(ctx);
        @memset(self.bum_seen, 0);
        @memset(self.bum_seq, 0);
        @memset(self.tag_cursor, 0);
        self.delivery.reset();
    }

    fn onStart(ctx: *anyopaque, sim: *Sim, node: NodeId) anyerror!void {
        const self = cast(ctx);
        if (node >= self.node_count) return error.InvalidConfig;
        if (segmentIndexOf(node)) |si| {
            if (segments[si].members[0].node == node) try sim.setTimer(node, self.cfg.bum_period, BUM_CE_TIMER);
        }
        if (node == NETWORK_ORIGIN) try sim.setTimer(node, self.cfg.bum_period, BUM_NET_TIMER);
    }

    fn onTimer(ctx: *anyopaque, sim: *Sim, node: NodeId, timer_id: u64) anyerror!void {
        const self = cast(ctx);
        switch (timer_id) {
            BUM_CE_TIMER => if (segmentIndexOf(node)) |si| {
                const seg = segments[si];
                const tag = seg.tags[self.tag_cursor[node] % seg.tags.len];
                self.tag_cursor[node] += 1;
                try self.originateBum(sim, node, seg.id, tag);
                try sim.setTimer(node, self.cfg.bum_period, BUM_CE_TIMER);
            },
            BUM_NET_TIMER => {
                const tag = all_tags[self.tag_cursor[node] % all_tags.len];
                self.tag_cursor[node] += 1;
                try self.originateBum(sim, node, types.no_ingress, tag);
                try sim.setTimer(node, self.cfg.bum_period, BUM_NET_TIMER);
            },
            else => {},
        }
    }

    fn onMessage(ctx: *anyopaque, sim: *Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
        const self = cast(ctx);
        // Wrong about the ELECTION, not about parsing: a decode panic must
        // never masquerade as the checker firing.
        const tag = types.tagOf(payload) catch return;
        if (tag != .bum) return; // this broken protocol never sends Hellos
        const f = types.BumFrame.decode(payload) catch return;
        if (f.origin >= self.node_count or f.seq >= @bitSizeOf(u64)) return;
        const idx = node * self.node_count + f.origin;
        const bit = @as(u64, 1) << @intCast(f.seq);
        if (self.bum_seen[idx] & bit != 0) return;
        self.bum_seen[idx] |= bit;

        if (segmentIndexOf(node)) |si| {
            const seg = segments[si];
            // THE BUG: no election, no split-horizon gate.
            if (seg.tagIndex(f.tag) != null)
                try self.delivery.recordDelivery(self.gpa, sim.timeNow(), seg.id, f.tag, f.id(), f.ingress_segment);
        }
        try DfElect.floodFrom(sim, node, payload, from);
    }

    fn check(ctx: *anyopaque, sim: *const Sim) anyerror!void {
        _ = sim;
        try cast(ctx).delivery.check();
    }

    fn originateBum(self: *BrokenAlwaysDf, sim: *Sim, node: NodeId, ingress_segment: SegmentId, tag: Tag) anyerror!void {
        if (self.bum_seq[node] >= @bitSizeOf(u64) - 1) return; // as `DfElect.originateBum`
        self.bum_seq[node] += 1;
        var buf: [types.BumFrame.wire_len]u8 = undefined;
        (types.BumFrame{ .origin = node, .seq = self.bum_seq[node], .ingress_segment = ingress_segment, .tag = tag }).encode(&buf);
        self.bum_seen[node * self.node_count + node] |= @as(u64, 1) << @intCast(self.bum_seq[node]);
        try DfElect.floodFrom(sim, node, &buf, null);
    }
};

// ── tests: the positive control proves the checker has teeth ────────────

const testing = std.testing;

const DEFAULT_CFG = ElectConfig{};
const UNTIL: Time = 1500;

test "positive control: BrokenAlwaysDf trips a zero-tolerance invariant" {
    const gpa = testing.allocator;
    var broken = try BrokenAlwaysDf.init(gpa, NODE_N, DEFAULT_CFG);
    defer broken.deinit(gpa);
    const case = netsim.Case{ .seed = 1, .scenario = scenario, .protocol = broken.protocol(), .until = UNTIL };

    const r = try netsim.replay(gpa, case, &.{}, null);
    try testing.expectEqual(netsim.RunOutcome.violated, r.outcome);
    const err = r.violation.?.err;
    try testing.expect(err == error.DuplicateDelivery or err == error.SplitHorizonViolation);
}

test "teeth: BrokenAlwaysDf trips the checker across a seed sweep, including under partition/heal fuzzing" {
    const gpa = testing.allocator;
    var broken = try BrokenAlwaysDf.init(gpa, NODE_N, DEFAULT_CFG);
    defer broken.deinit(gpa);
    const template = netsim.Case{ .seed = 0, .scenario = scenario, .protocol = broken.protocol(), .until = UNTIL };

    var caught: usize = 0;
    var seed: u64 = 1;
    while (seed <= 100) : (seed += 1) {
        var case = template;
        case.seed = seed;
        var gr = try netsim.run(gpa, case, .{});
        defer gr.trace.deinit();
        if (gr.result.outcome == .violated) caught += 1;
    }
    try testing.expect(caught > 0);
}

test "shrink: a fuzzed failing schedule against BrokenAlwaysDf minimizes to a still-reproducing core" {
    const gpa = testing.allocator;
    var broken = try BrokenAlwaysDf.init(gpa, NODE_N, DEFAULT_CFG);
    defer broken.deinit(gpa);
    const template = netsim.Case{ .seed = 0, .scenario = scenario, .protocol = broken.protocol(), .until = UNTIL };

    var failing = (try netsim.findFailing(gpa, template, .{}, 1, 200)) orelse return error.NoFailingSeed;
    defer failing.deinit();

    var res = try netsim.shrinkTrace(gpa, &failing);
    defer res.deinit();
    try testing.expect(res.after <= res.before);
    // netsim audit F6: the control breaks from its own traffic alone, so the
    // true minimal reproducer is the EMPTY fault set.
    try testing.expectEqual(@as(usize, 0), res.after);

    const r = try netsim.replay(gpa, failing.case, res.trace.events, null);
    try testing.expectEqual(netsim.RunOutcome.violated, r.outcome);
    try testing.expectEqual(failing.err, r.violation.?.err);
}

test "smoke: scenario topology matches the declared segment membership" {
    const gpa = testing.allocator;
    var b = try BrokenAlwaysDf.init(gpa, NODE_N, DEFAULT_CFG);
    defer b.deinit(gpa);
    const topo = try netsim.snapshotTopo(gpa, .{ .seed = 0, .scenario = scenario, .protocol = b.protocol(), .until = UNTIL });
    defer gpa.free(topo.links);
    try testing.expectEqual(@as(usize, NODE_N), topo.node_count);
    try testing.expectEqual(@as(?usize, 0), segmentIndexOf(4));
    try testing.expectEqual(@as(?usize, 1), segmentIndexOf(7));
    try testing.expectEqual(@as(?usize, null), segmentIndexOf(CORE0));
    for (segments) |s| try s.validate();
}

// ── the real DfElect ──────────────────────────────────────────────────────

const algorithms = [_]types.Algorithm{ .modulo, .hrw, .preference, .preference_lowest };

/// The final role table must be the RFC assignment over all members: one
/// holder per tag, the one `settledDf` names.
fn expectSettled(df: *const DfElect, algorithm: types.Algorithm) !void {
    for (segments) |seg| for (seg.tags) |tag| {
        var buf: [types.max_members]NodeId = undefined;
        const h = df.holders(seg, tag, &buf);
        try testing.expectEqual(@as(usize, 1), h.len);
        try testing.expectEqual(settledDf(algorithm, seg, tag), h[0]);
    };
}

/// The first frame a segment should have received and did not
/// (`checks.firstUnexplainedLoss` with this module's windows).
fn firstLoss(df: *const DfElect, case: netsim.Case, links: []const netsim.Link, trace: []const netsim.FaultEvent) !?checks.Loss {
    return checks.firstUnexplainedLoss(testing.allocator, df.originated.items, &df.delivery, &segments, trace, links, NODE_N, checks.maxZeroDfWindow(df.cfg), checks.maxDuplicateWindow(df.cfg), case.until);
}

fn worstZeroDf(df: *const DfElect, case: netsim.Case, trace: []const netsim.FaultEvent) !Time {
    const topo = try netsim.snapshotTopo(testing.allocator, case);
    defer testing.allocator.free(topo.links);
    return (try checks.worstZeroDfWindow(testing.allocator, df.transitions.items, &segments, trace, topo.links, NODE_N, case.until)).len;
}

fn expectNoLoss(df: *const DfElect, case: netsim.Case, trace: []const netsim.FaultEvent) !void {
    const topo = try netsim.snapshotTopo(testing.allocator, case);
    defer testing.allocator.free(topo.links);
    if (try firstLoss(df, case, topo.links, trace)) |l| {
        std.debug.print("lost: frame {x} tag {} for segment {} sent at t={}\n", .{ l.frame_id, l.tag, l.segment, l.time });
        return error.UnexplainedLoss;
    }
}

test "real: fault-free — no duplicate at all, settles on the RFC assignment, startup zero-DF within the bound" {
    const gpa = testing.allocator;
    for (algorithms) |alg| {
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg });
        defer df.deinit(gpa);
        df.delivery.duplicates_fatal = true;
        const case = netsim.Case{ .seed = 7, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
        const r = try netsim.replay(gpa, case, &.{}, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
        try expectSettled(&df, alg);
        const worst = try worstZeroDf(&df, case, &.{});
        try testing.expect(worst > 0); // startup is a real window: df_wait is observed
        try testing.expect(worst <= checks.maxZeroDfWindow(df.cfg));
        try testing.expect(df.delivery.delivered.count() > 0);
        try expectNoLoss(&df, case, &.{});
    }
}

test "real: both RFC algorithms really differ on this segment (the HRW path is not the modulo path)" {
    var differ: usize = 0;
    for (SEG_A.tags) |tag| {
        if (settledDf(.modulo, SEG_A, tag) != settledDf(.hrw, SEG_A, tag)) differ += 1;
    }
    try testing.expect(differ > 0);
}

test "negative control: df_wait = 0 duplicates at startup, with no fault to explain it" {
    const gpa = testing.allocator;
    var df = try DfElect.initUnchecked(gpa, NODE_N, .{ .df_wait = 0 }, false);
    defer df.deinit(gpa);
    const case = netsim.Case{ .seed = 7, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
    const r = try netsim.replay(gpa, case, &.{}, null);
    try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
    // Every member's first view holds only itself, so each names itself DF
    // for every tag and, without the wait, takes the roles at once.
    try testing.expect(df.delivery.duplicates.items.len > 0);
    try testing.expect(checks.firstUnexplainedDuplicate(df.delivery.duplicates.items, &.{}, checks.maxDuplicateWindow(df.cfg)) != null);
    // The config check refuses the same setting.
    try testing.expectError(error.InvalidConfig, DfElect.init(gpa, NODE_N, .{ .df_wait = 0 }));
}

test "real: failover — the DF of a tag crashes, a survivor takes over within the bound; after restart the RFC assignment returns" {
    const gpa = testing.allocator;
    for (algorithms) |alg| {
        const victim = settledDf(alg, SEG_A, 10);
        const trace = [_]netsim.FaultEvent{
            .{ .time = 400, .kind = .{ .crash_node = .{ .node = victim } } },
            .{ .time = 1000, .kind = .{ .restart_node = .{ .node = victim } } },
        };
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg });
        defer df.deinit(gpa);
        df.delivery.duplicates_fatal = true; // no heal race here: a restart starts blocked
        const case = netsim.Case{ .seed = 3, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
        const r = try netsim.replay(gpa, case, &trace, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);

        // A survivor held tag 10 while the victim was down.
        var took_over = false;
        for (df.transitions.items) |t| {
            if (t.segment == SEG_A.id and t.tag == 10 and t.is_df and t.node != victim and t.time > 400 and t.time < 1000) took_over = true;
        }
        try testing.expect(took_over);
        const worst = try worstZeroDf(&df, case, &trace);
        try testing.expect(worst <= checks.maxZeroDfWindow(df.cfg));
        try expectNoLoss(&df, case, &trace);
        try expectSettled(&df, alg);
    }
}

test "real: partition and heal — each side serves its own members, duplicates only right after the heal" {
    const gpa = testing.allocator;
    // Cut {core0, A3} from the rest: segment A splits into {3} and {4, 5}.
    const cut = [_]NodeId{ CORE0, 3 };
    const trace = [_]netsim.FaultEvent{
        .{ .time = 300, .kind = .{ .partition = .{ .id = 1, .cut = &cut } } },
        .{ .time = 900, .kind = .{ .heal = .{ .id = 1 } } },
    };
    for (algorithms) |alg| {
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg });
        defer df.deinit(gpa);
        const case = netsim.Case{ .seed = 5, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
        const r = try netsim.replay(gpa, case, &trace, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
        try testing.expectEqual(@as(?checks.Duplicate, null), checks.firstUnexplainedDuplicate(df.delivery.duplicates.items, &trace, checks.maxDuplicateWindow(df.cfg)));
        const worst = try worstZeroDf(&df, case, &trace);
        try testing.expect(worst <= checks.maxZeroDfWindow(df.cfg));
        // During the partition node 3 carved every tag for itself.
        var isolated_took_all = true;
        for (SEG_A.tags) |tag| {
            var held = false;
            for (df.transitions.items) |t| {
                if (t.segment == SEG_A.id and t.tag == tag and t.node == 3 and t.is_df and t.time < 900) held = true;
            }
            if (!held) isolated_took_all = false;
        }
        try testing.expect(isolated_took_all);
        try expectNoLoss(&df, case, &trace);
        try expectSettled(&df, alg);
    }
}

test "real: a member cut off INBOUND (it hears nothing) gives its roles up and the segment keeps receiving" {
    // Found by review 2026-10-01: with only the view consensus, member 4 kept
    // every role of segment A (its view held only itself, and the peers that
    // still heard it deferred to that view) while it received no frame at all
    // — every network-side frame for segment A was lost for good, and the
    // zero-DF check, which counts role holders, saw nothing wrong.
    const gpa = testing.allocator;
    const cuts = [_]netsim.Link{ .{ .a = CORE1, .b = 4 }, .{ .a = CORE2, .b = 7 } };
    for (cuts) |cut| for (algorithms) |alg| {
        const trace = [_]netsim.FaultEvent{.{ .time = 200, .kind = .{ .link_down = cut } }};
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg });
        defer df.deinit(gpa);
        const case = netsim.Case{ .seed = 5, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
        const r = try netsim.replay(gpa, case, &trace, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
        try expectNoLoss(&df, case, &trace);
        try testing.expectEqual(@as(?checks.Duplicate, null), checks.firstUnexplainedDuplicate(df.delivery.duplicates.items, &trace, checks.maxDuplicateWindow(df.cfg)));
        const worst = try worstZeroDf(&df, case, &trace);
        try testing.expect(worst <= checks.maxZeroDfWindow(df.cfg));
        // The deaf member ends with no role.
        for (segments) |seg| if (seg.indexOf(cut.b) != null) for (seg.tags) |tag| {
            var buf: [types.max_members]NodeId = undefined;
            for (df.holders(seg, tag, &buf)) |h| try testing.expect(h != cut.b);
        };
    };
}

test "real: a member cut off OUTBOUND (nobody hears it) yields to the peers' carving, no duplicates" {
    const gpa = testing.allocator;
    const cuts = [_]netsim.Link{ .{ .a = 4, .b = CORE1 }, .{ .a = 7, .b = CORE2 } };
    for (cuts) |cut| for (algorithms) |alg| {
        const trace = [_]netsim.FaultEvent{.{ .time = 200, .kind = .{ .link_down = cut } }};
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg });
        defer df.deinit(gpa);
        df.delivery.duplicates_fatal = true;
        const case = netsim.Case{ .seed = 5, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
        const r = try netsim.replay(gpa, case, &trace, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
        try expectNoLoss(&df, case, &trace);
        const worst = try worstZeroDf(&df, case, &trace);
        try testing.expect(worst <= checks.maxZeroDfWindow(df.cfg));
    };
}

/// core1 stops hearing core0 and core2 (they still hear it): member 4, behind
/// core1, hears core1 only, so its view is {4}; it claims every tag of
/// segment A and nothing from core0 ever reaches it. Segment B's member 6 is
/// in the same position.
const one_way_core = [_]netsim.FaultEvent{
    .{ .time = 200, .kind = .{ .link_down = .{ .a = CORE0, .b = CORE1 } } },
    .{ .time = 200, .kind = .{ .link_down = .{ .a = CORE2, .b = CORE1 } } },
};

test "directed graph: a one-way failure deeper in the core — core0 frames reach segment A through 3 and 5, frames sourced behind the cut only through 4, no loss, no duplicate" {
    // This was the "known limit" until 2026-12-16: 3 and 5 deferred to the
    // single-member view of 4, which received nothing from core0, so every
    // network-side frame for segment A was lost for good (`firstLoss` found
    // one). The adjacency LSPs show them that 4 is unreachable from core0.
    const gpa = testing.allocator;
    for (algorithms) |alg| {
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg });
        defer df.deinit(gpa);
        df.delivery.duplicates_fatal = true; // not one duplicate, anywhere
        const case = netsim.Case{ .seed = 5, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
        const r = try netsim.replay(gpa, case, &one_way_core, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
        try expectNoLoss(&df, case, &one_way_core);
        try testing.expectEqual(@as(usize, 0), df.delivery.duplicates.items.len);
        try testing.expect(try worstZeroDf(&df, case, &one_way_core) <= checks.maxZeroDfWindow(df.cfg));

        // Settled roles: 4 claims every tag of A (it hears no peer), 3 and 5
        // carve the tags among themselves; B: 6 claims all, 7 holds all.
        const carve_a = [_]Member{ members_a[0], members_a[2] };
        for (SEG_A.tags) |tag| {
            var buf: [types.max_members]NodeId = undefined;
            const h = df.holders(SEG_A, tag, &buf);
            try testing.expectEqual(@as(usize, 2), h.len);
            try testing.expect(h[0] == 4 or h[1] == 4);
            try testing.expectEqual(election.designatedForwarder(alg, SEG_A.esi, &carve_a, tag).?, if (h[0] == 4) h[1] else h[0]);
        }
        for (SEG_B.tags) |tag| {
            var buf: [types.max_members]NodeId = undefined;
            try testing.expectEqual(@as(usize, 2), df.holders(SEG_B, tag, &buf).len);
        }

        // The frames sourced behind the cut (node 6) that segment A carries
        // were delivered — once (the run is duplicate-fatal), so by 4 alone:
        // the guard held 3 and 5 back (`suppressed`).
        var from_behind: usize = 0;
        for (df.originated.items) |o| {
            if (o.origin != 6 or o.time < 700 or o.time + 100 > UNTIL or SEG_A.tagIndex(o.tag) == null) continue;
            from_behind += 1;
            try testing.expect(df.delivery.delivered.contains(.{ .frame_id = o.frame_id, .segment = SEG_A.id }));
        }
        try testing.expect(from_behind > 0);
        try testing.expect(df.suppressed > 0);
    }
}

test "directed graph: the fully deaf member still black-holes until its peers carve around it — bounded, and never a duplicate" {
    // Member 4 hears nothing from 3 and 5 and keeps claiming every tag
    // (owner decision 2026-12-11: the bounded black hole stays, as EVPN's DF
    // wait does). Network frames of the tags it held before the cut are lost
    // until 3 and 5 have heard of the cut (adjacency LSP) and waited
    // `df_wait`: with `modulo`, tag 10 and 13 were 4's. After that none is.
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = .modulo });
    defer df.deinit(gpa);
    df.delivery.duplicates_fatal = true;
    const case = netsim.Case{ .seed = 5, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
    _ = try netsim.replay(gpa, case, &one_way_core, null);
    var lost_inside = false;
    var last_lost: Time = 0;
    for (df.originated.items) |o| {
        if (o.origin != CORE0 or o.time <= 200 or SEG_A.tagIndex(o.tag) == null) continue;
        if (df.delivery.delivered.contains(.{ .frame_id = o.frame_id, .segment = SEG_A.id })) continue;
        if (o.time + 100 > UNTIL) continue; // still in flight at the end
        lost_inside = true;
        last_lost = o.time;
    }
    try testing.expect(lost_inside); // the black hole is real
    // ... and bounded by the zero-DF bound after the cut.
    try testing.expect(last_lost <= 200 + checks.maxZeroDfWindow(df.cfg));
}

test "directed graph: where the graph cannot place a frame's origin the DF holds back (bounded loss, not a duplicate); a placed origin outside the member's reach is delivered" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 100;
    // Node 3 hears core0; core0 hears 3. Member 4 is alive in 3's tables with
    // a view that holds only itself, and no source known to 3 reaches it.
    df.nbr_until[3 * NODE_N + CORE0] = 1000;
    df.lsp_until[3 * NODE_N + CORE0] = 1000;
    df.lsp_in[3 * NODE_N + CORE0] = nodeBit(3);
    df.last_heard[3] = 1000;
    df.last_seen[3 * NODE_N + 4] = 1000;
    df.last_view[3 * NODE_N + 4] = 0b010;
    df.lsp_until[3 * NODE_N + 4] = 1000;
    df.lsp_in[3 * NODE_N + 4] = nodeBit(CORE1);
    try testing.expectEqual(@as(u32, 0b001), df.viewOf(&fx.sim, 3, 0)); // 4 is not a candidate: core0 does not reach it
    // Origin core1 is not in 3's graph: cannot decide, so 3 does not deliver.
    try testing.expect(df.claimedBeyondGraph(&fx.sim, 3, 0, CORE1, 0));
    // Origin core0 is placed and does not reach 4: 4 cannot get this frame.
    try testing.expect(!df.claimedBeyondGraph(&fx.sim, 3, 0, CORE0, 0));
    // 4's Hello is old: it is no longer a member to defer to.
    df.last_seen[3 * NODE_N + 4] = 50;
    try testing.expect(!df.claimedBeyondGraph(&fx.sim, 3, 0, CORE1, 0));
    // 4 hears 3 (its view holds 3) but 3 does not count 4: 4 yields to 3's
    // view, it does not claim.
    df.last_seen[3 * NODE_N + 4] = 1000;
    df.last_view[3 * NODE_N + 4] = 0b011;
    try testing.expect(!df.claimedBeyondGraph(&fx.sim, 3, 0, CORE1, 1)); // tag 11: over {3, 4} the DF is 4, over 3's view {3} it is 3
}

test "directed graph: adjacency is recorded per link, aged like a Hello, and an LSP is stored and purged" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 100;
    var buf: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = CORE1, .seq = 1, .segment = types.no_segment, .view = 0, .lifetime = 170, .heard = 0b1_0000 }).encode(&buf);
    try df.handleHello(&fx.sim, 3, CORE0, &buf);
    // The link neighbour that delivered it (core0) is heard until now + stale_after.
    try testing.expectEqual(@as(?Time, 100 + 170), df.nbr_until[3 * NODE_N + CORE0]);
    try testing.expectEqual(@as(u32, 0b1_0000), df.lsp_in[3 * NODE_N + CORE1]);
    try testing.expectEqual(@as(?Time, 270), df.lsp_until[3 * NODE_N + CORE1]);
    try testing.expectEqual(nodeBit(CORE0), df.heardMask(270, 3));
    try testing.expectEqual(@as(u32, 0), df.heardMask(271, 3));
    // A duplicate still refreshes the link, a purge forgets the LSP, and bits
    // past the fabric are dropped.
    fx.sim.now = 150;
    try df.handleHello(&fx.sim, 3, CORE0, &buf);
    try testing.expectEqual(@as(?Time, 320), df.nbr_until[3 * NODE_N + CORE0]);
    (types.Hello{ .origin = CORE2, .seq = 1, .segment = types.no_segment, .view = 0, .lifetime = 170, .heard = 0xffff_ffff }).encode(&buf);
    try df.handleHello(&fx.sim, 3, CORE0, &buf);
    try testing.expectEqual(fabricMask(NODE_N), df.lsp_in[3 * NODE_N + CORE2]);
    (types.Hello{ .origin = CORE2, .seq = 2, .segment = types.no_segment, .view = 0, .lifetime = 0, .heard = 1 }).encode(&buf);
    try df.handleHello(&fx.sim, 3, CORE0, &buf);
    try testing.expectEqual(@as(?Time, null), df.lsp_until[3 * NODE_N + CORE2]);
}

test "directed graph: reachability and the common-reach set of the sources" {
    // 0 -> 1 -> 2 and 3 <-> 1 (edges from `in`: v hears u). Node 2 is the
    // observer; the sources reaching it are 0, 1, 3 (and itself).
    var g: Graph = .{ .known = 0b1111 };
    g.in[1] = nodeBit(0) | nodeBit(3);
    g.in[2] = nodeBit(1);
    g.in[3] = nodeBit(1);
    var out: [types.max_fabric_nodes]u32 = @splat(0);
    out[0] = nodeBit(1);
    out[1] = nodeBit(2) | nodeBit(3);
    out[3] = nodeBit(1);
    g.out = out;
    try testing.expectEqual(@as(u32, 0b1111), g.backward(2));
    try testing.expectEqual(@as(u32, 0b1110), g.forward(1));
    try testing.expectEqual(@as(u32, 0b1111), g.forward(0));
    const seg = EdgeSegment{ .id = 1, .esi = @splat(0), .members = &.{ .{ .node = 2, .addr = 1 }, .{ .node = 3, .addr = 2 } }, .tags = &.{} };
    // Sources: 0, 1 (members 2 and 3 are the segment's own). 0 reaches all,
    // 1 does not reach 0: common = {1, 2, 3}.
    try testing.expectEqual(@as(u32, 0b1110), g.commonReach(2, seg));
}

test "directed graph: the fabric id set is exact at its edges, and a fabric of max_fabric_nodes is the largest accepted" {
    try testing.expectEqual(@as(u32, 1), nodeBit(0));
    try testing.expectEqual(@as(u32, 0x8000_0000), nodeBit(31));
    try testing.expectEqual(@as(u32, 0x20), nodeBit(5));
    try testing.expectEqual(@as(u32, 1), fabricMask(1));
    try testing.expectEqual(@as(u32, 0xff), fabricMask(8));
    try testing.expectEqual(@as(u32, 0x7fff_ffff), fabricMask(31));
    try testing.expectEqual(@as(u32, 0xffff_ffff), fabricMask(32));
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, types.max_fabric_nodes, .{});
    df.deinit(gpa);
    try testing.expectError(error.InvalidConfig, DfElect.init(gpa, types.max_fabric_nodes + 1, .{}));
    try testing.expectError(error.InvalidConfig, DfElect.initUnchecked(gpa, types.max_fabric_nodes + 1, .{}, false));
}

test "directed graph: the common reach leaves out every member of the observer's own segment, not just the observer" {
    // 0 -> 1, 0 -> 2, 0 -> 3; node 3 (a member) hears 0 only and reaches nobody
    // else. Observer 2 (a member too) hears 0 and 3. Sources reaching 2: 0, 3
    // (and itself); the members 2 and 3 are not sources, so only 0 counts and
    // it reaches all four. Were 3 a source, `common` would shrink to {3}.
    var g: Graph = .{ .known = 0b1111 };
    g.in[1] = nodeBit(0);
    g.in[2] = nodeBit(0) | nodeBit(3);
    g.in[3] = nodeBit(0);
    var out: [types.max_fabric_nodes]u32 = @splat(0);
    out[0] = nodeBit(1) | nodeBit(2) | nodeBit(3);
    out[3] = nodeBit(2);
    g.out = out;
    const seg = EdgeSegment{ .id = 1, .esi = @splat(0), .members = &.{ .{ .node = 2, .addr = 1 }, .{ .node = 3, .addr = 2 } }, .tags = &.{} };
    try testing.expectEqual(@as(u32, 0b1111), g.commonReach(2, seg));
    // No source at all (the observer hears nobody): every node is common.
    var lone: Graph = .{ .known = 0b100 };
    lone.in[2] = 0;
    try testing.expectEqual(@as(u32, 0xffff_ffff), lone.commonReach(2, seg));
}

test "directed graph: graphOf takes the observer's adjacency and the fresh LSPs, drops edges from nodes it has no LSP of, and an LSP is current AT its deadline" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 100;
    // Node 3 hears core0.
    df.nbr_until[3 * NODE_N + CORE0] = 1000;
    // core0: LSP current exactly now; it hears 3 and core1 (core1 has no LSP).
    df.lsp_until[3 * NODE_N + CORE0] = 100;
    df.lsp_in[3 * NODE_N + CORE0] = nodeBit(3) | nodeBit(CORE1);
    // 4: current; it hears core0 and 5 (5 has no LSP).
    df.lsp_until[3 * NODE_N + 4] = 1000;
    df.lsp_in[3 * NODE_N + 4] = nodeBit(CORE0) | nodeBit(5);
    // core2: LSP one tick old: not part of the graph, whatever it says.
    df.lsp_until[3 * NODE_N + CORE2] = 99;
    df.lsp_in[3 * NODE_N + CORE2] = 0xff;
    const g = df.graphOf(100, 3);
    try testing.expectEqual(nodeBit(3) | nodeBit(CORE0) | nodeBit(4), g.known);
    try testing.expectEqual(nodeBit(CORE0), g.in[3]);
    try testing.expectEqual(nodeBit(3), g.in[CORE0]); // core1 has no LSP: no edge core1 -> core0
    try testing.expectEqual(nodeBit(CORE0), g.in[4]); // nor 5 -> 4
    try testing.expectEqual(@as(u32, 0), g.in[CORE2]);
    try testing.expectEqual(nodeBit(3) | nodeBit(4), g.out[CORE0]); // 3 and 4 hear core0
    try testing.expectEqual(nodeBit(CORE0), g.out[3]); // core0 hears 3
    try testing.expectEqual(@as(u32, 0), g.out[4]);
    try testing.expectEqual(@as(u32, 0), g.out[CORE1]);
    try testing.expectEqual(@as(u32, 0), g.out[5]);
    // One tick later core0's LSP is gone and so is everything it carried.
    const late = df.graphOf(101, 3);
    try testing.expectEqual(nodeBit(3) | nodeBit(4), late.known);
    try testing.expectEqual(@as(u32, 0), late.in[CORE0]);
    // The observer still hears core0 (until 1000), but an edge needs both ends known.
    try testing.expectEqual(@as(u32, 0), late.in[3]);
    try testing.expectEqual(@as(u32, 0), late.in[4]);
}

fn tagWithDf(cands: []const Member, want: NodeId) !usize {
    for (SEG_A.tags, 0..) |t, i| {
        if (election.designatedForwarder(.modulo, SEG_A.esi, cands, t).? == want) return i;
    }
    return error.NoSuchTag;
}

test "directed graph: a peer that is not in my view yields in viewOf, however well the graph reaches it" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 100;
    df.last_heard[3] = 1000;
    // Nobody is seen: the view is the node itself, though no source is known
    // that would exclude 4 and 5.
    try testing.expectEqual(@as(u32, 0b001), df.viewOf(&fx.sim, 3, 0));
    df.last_seen[3 * NODE_N + 4] = 1000;
    df.last_view[3 * NODE_N + 4] = 0b011;
    try testing.expectEqual(@as(u32, 0b011), df.viewOf(&fx.sim, 3, 0));
}

test "directed graph: a member the view counts is never claimed beyond the graph; a Hello is alive AT its deadline" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 100;
    df.last_heard[3] = 1000;
    // Counted: 4 advertises itself and 3; 4 is the DF of this tag over {3, 4}.
    const ti = try tagWithDf(&.{ members_a[0], members_a[1] }, 4);
    df.last_seen[3 * NODE_N + 4] = 1000;
    df.last_view[3 * NODE_N + 4] = 0b011;
    try testing.expectEqual(@as(u32, 0b011), df.viewOf(&fx.sim, 3, 0));
    try testing.expect(!df.claimedBeyondGraph(&fx.sim, 3, 0, CORE1, ti));
    // core0 hears 3 and nothing else is known: nothing reaches 4, so 3 does
    // not count it. 4 sees only itself, so it claims the tag it is the DF of
    // over {4} (origin core1 is outside the graph: unplaced, hence "reaches").
    df.nbr_until[3 * NODE_N + CORE0] = 1000;
    df.lsp_until[3 * NODE_N + CORE0] = 1000;
    df.lsp_in[3 * NODE_N + CORE0] = nodeBit(3);
    df.last_view[3 * NODE_N + 4] = 0b010;
    try testing.expectEqual(@as(u32, 0b001), df.viewOf(&fx.sim, 3, 0));
    // Its Hello is current exactly now ...
    df.last_seen[3 * NODE_N + 4] = 100;
    try testing.expect(df.claimedBeyondGraph(&fx.sim, 3, 0, CORE1, ti));
    // ... and one tick later it is not.
    df.last_seen[3 * NODE_N + 4] = 99;
    try testing.expect(!df.claimedBeyondGraph(&fx.sim, 3, 0, CORE1, ti));
}

test "directed graph: claims needs the DF function over the member's own view to name it, and every peer of that view to agree" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 100;
    df.last_heard[3] = 1000;
    const eff: u32 = 0b001; // node 3 counts nobody else
    const x = 1; // member 4
    // 4 sees {4, 5}; the DF over that is 5 for this tag: 4 does not claim it,
    // even though 5 (which sees only 4) would agree it is 4's.
    const t5 = try tagWithDf(&.{ members_a[1], members_a[2] }, 5);
    df.last_seen[3 * NODE_N + 4] = 1000;
    df.last_view[3 * NODE_N + 4] = 0b110;
    df.last_seen[3 * NODE_N + 5] = 1000;
    df.last_view[3 * NODE_N + 5] = 0b010;
    try testing.expect(!df.claims(100, 3, SEG_A, x, t5, eff));
    // The DF over {4, 5} is 4 for this tag: 4 claims it when 5's view agrees ...
    const t4 = try tagWithDf(&.{ members_a[1], members_a[2] }, 4);
    df.last_view[3 * NODE_N + 5] = 0b110;
    try testing.expect(df.claims(100, 3, SEG_A, x, t4, eff));
    // ... not when 5's view is {5} alone ...
    df.last_view[3 * NODE_N + 5] = 0b100;
    try testing.expect(!df.claims(100, 3, SEG_A, x, t4, eff));
    // ... unless 5's Hello is too old to be weighed.
    df.last_seen[3 * NODE_N + 5] = 99;
    try testing.expect(df.claims(100, 3, SEG_A, x, t4, eff));
}

test "directed graph: a Hello of a node outside the segment that changes the view re-runs the roles at once, not on the next tick" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 100;
    df.last_heard[3] = 1000;
    df.last_seen[3 * NODE_N + 4] = 1000;
    df.last_view[3 * NODE_N + 4] = 0b011;
    // The tag whose DF over {3, 4} is 4 and over {3} alone is 3.
    const ti = try tagWithDf(&.{ members_a[0], members_a[1] }, 4);
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(?Time, null), df.roles[3 * MAX_TAGS + ti].want_since);
    // core0 hears 3 and nothing else: from it nothing reaches 4, so 3 drops 4
    // from its view and is the DF of the tag over {3}: the wait starts now.
    var buf: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = CORE0, .seq = 1, .segment = types.no_segment, .view = 0, .lifetime = 170, .heard = nodeBit(3) }).encode(&buf);
    try df.handleHello(&fx.sim, 3, CORE0, &buf);
    try testing.expectEqual(@as(u32, 0b001), df.viewOf(&fx.sim, 3, 0));
    try testing.expectEqual(@as(?Time, 100), df.roles[3 * MAX_TAGS + ti].want_since);
}

/// Print the fault schedule and one `<segment, tag>`'s DF transitions — the
/// reproducer a failing sweep leaves behind.
fn dumpReproducer(trace: []const netsim.FaultEvent, transitions: []const checks.DfTransition, segment: SegmentId, tag: Tag) void {
    for (trace) |e| std.debug.print("  fault t={} {any}\n", .{ e.time, e.kind });
    for (transitions) |t| {
        if (t.segment == segment and t.tag == tag) std.debug.print("  df t={} node {} -> {}\n", .{ t.time, t.node, t.is_df });
    }
}

/// The fuzz sweep's verdict for one run, plus the worst numbers it saw.
const SweepStats = struct {
    runs: usize = 0,
    duplicates: usize = 0,
    worst_dup_delay: Time = 0,
    worst_zero: Time = 0,
};

fn dupDelay(d: checks.Duplicate, trace: []const netsim.FaultEvent) Time {
    var best: Time = std.math.maxInt(Time);
    for (trace) |e| switch (e.kind) {
        .heal, .link_up, .restart_node => if (e.time <= d.time) {
            best = @min(best, d.time - e.time);
        },
        else => {},
    };
    return best;
}

test "real: fuzzed partitions, cuts, crashes, clock jumps — split-horizon never, duplicates only in the heal window, zero-DF bounded" {
    if (!gate.fable_core_implemented) return error.SkipZigTest;
    const gpa = testing.allocator;
    const seeds: u64 = if (@import("builtin").mode == .debug) 120 else 400;
    for (algorithms) |alg| {
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg });
        defer df.deinit(gpa);
        const template = netsim.Case{ .seed = 0, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
        const topo = try netsim.snapshotTopo(gpa, template);
        defer gpa.free(topo.links);
        var stats: SweepStats = .{};
        var seed: u64 = 1;
        while (seed <= seeds) : (seed += 1) {
            var case = template;
            case.seed = seed;
            var gr = try netsim.run(gpa, case, .{});
            defer gr.trace.deinit();
            const trace = gr.trace.events;
            stats.runs += 1;
            if (gr.result.outcome != .ok) {
                std.debug.print("df-elect {s}: seed {} tripped {s}\n", .{ @tagName(alg), seed, if (gr.result.violation) |v| @errorName(v.err) else "a non-ok outcome" });
                return error.HardInvariantViolated;
            }
            const window = checks.maxDuplicateWindow(df.cfg);
            if (checks.firstUnexplainedDuplicate(df.delivery.duplicates.items, trace, window)) |d| {
                std.debug.print("df-elect {s}: seed {} unexplained duplicate at t={} seg {} tag {}\n", .{ @tagName(alg), seed, d.time, d.segment, d.tag });
                dumpReproducer(trace, df.transitions.items, d.segment, d.tag);
                return error.UnexplainedDuplicate;
            }
            for (df.delivery.duplicates.items) |d| stats.worst_dup_delay = @max(stats.worst_dup_delay, dupDelay(d, trace));
            stats.duplicates += df.delivery.duplicates.items.len;
            const zw = try checks.worstZeroDfWindow(gpa, df.transitions.items, &segments, trace, topo.links, NODE_N, case.until);
            stats.worst_zero = @max(stats.worst_zero, zw.len);
            if (zw.len > checks.maxZeroDfWindow(df.cfg)) {
                std.debug.print("df-elect {s}: seed {} zero-DF window {} (seg {} tag {} from t={}) > bound {}\n", .{ @tagName(alg), seed, zw.len, zw.segment, zw.tag, zw.start, checks.maxZeroDfWindow(df.cfg) });
                dumpReproducer(trace, df.transitions.items, zw.segment, zw.tag);
                return error.ZeroDfWindowExceeded;
            }
            if (try firstLoss(&df, case, topo.links, trace)) |l| {
                std.debug.print("df-elect {s}: seed {} lost frame {x} (tag {}) for segment {} sent at t={}\n", .{ @tagName(alg), seed, l.frame_id, l.tag, l.segment, l.time });
                dumpReproducer(trace, df.transitions.items, l.segment, l.tag);
                return error.UnexplainedLoss;
            }
            try testing.expectEqual(@as(u64, 0), df.malformed_dropped);
        }
        // Measured 2026-10-01 with core isolation, per algorithm: Debug (120
        // seeds) 7 duplicates, worst 44 ticks after a heal (bound 100), worst
        // zero-DF 362-363 ticks (bound 470); ReleaseSafe (400 seeds) 23-24
        // duplicates, worst 44, worst zero-DF 390-409. Not printed: the test
        // lanes treat any stderr on a passing run as a FAIL. The bounds are asserted per run above;
        // these keep the sweep honest: the heal race really happens.
        try testing.expect(stats.duplicates > 0);
        try testing.expect(stats.worst_dup_delay <= checks.maxDuplicateWindow(df.cfg));
        try testing.expect(stats.worst_zero > 0);
    }
}

// ── malformed inbound frames: dropped, counted, never fatal ─────────────────
//
// `origin` indexes a NODE_N*NODE_N array and `seq` is a shift into a u64
// bitmask, so a PERFECTLY WELL-FORMED frame carrying `origin = 0xFFFFFFFF` or
// `seq = 64` was an out-of-bounds write / a `@intCast` panic — neither of
// which a bounds-checked decoder can catch. Those checks live in the handlers.

fn feedFrames(df: *DfElect, payloads: []const []const u8) !void {
    const gpa = testing.allocator;
    var log: netsim.Log = .{};
    defer log.deinit(gpa);
    var sim = netsim.Sim.init(gpa, 0, df.protocol(), &log, UNTIL, 10_000);
    defer sim.deinit();
    try scenario(&sim);
    const p = df.protocol();
    // Node 3 (a member of segment A) receiving from its core neighbour.
    for (payloads) |payload| try p.onMessageFn(p.ctx, &sim, 3, CORE0, payload);
}

test "malformed inbound frames are dropped and counted, and never crash the node" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);

    var wild_origin: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 0xFFFF_FFFF, .seq = 1, .segment = SEG_A.id, .view = 1 }).encode(&wild_origin);
    var wild_bum_origin: [types.BumFrame.wire_len]u8 = undefined;
    (types.BumFrame{ .origin = 0xFFFF_FFFF, .seq = 1, .ingress_segment = types.no_ingress, .tag = 10 }).encode(&wild_bum_origin);
    // seq = 64 is exactly the first shift amount a u64 bitmask cannot hold.
    var wild_seq: [types.BumFrame.wire_len]u8 = undefined;
    (types.BumFrame{ .origin = 1, .seq = 64, .ingress_segment = types.no_ingress, .tag = 10 }).encode(&wild_seq);

    const cases = [_][]const u8{
        &.{}, // empty: tagOf out of bounds
        &.{7}, // undefined tag byte: "invalid enum value"
        &.{@backingInt(types.MsgTag.hello)}, // the reported reproducer
        &.{@backingInt(types.MsgTag.bum)},
        &wild_origin,
        &wild_bum_origin,
        &wild_seq,
    };
    try feedFrames(&df, &cases);

    try testing.expectEqual(@as(u64, cases.len), df.malformed_dropped);
    for (df.hello_last_seq) |s| try testing.expectEqual(@as(u32, 0), s);
    for (df.bum_seen) |s| try testing.expectEqual(@as(u64, 0), s);
}

test "a well-formed frame is still accepted (the guard is not over-tight)" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);

    var buf: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 4, .seq = 9, .segment = SEG_A.id, .view = 0b111 }).encode(&buf);
    try feedFrames(&df, &.{&buf});

    try testing.expectEqual(@as(u64, 0), df.malformed_dropped);
    try testing.expectEqual(@as(u32, 9), df.hello_last_seq[3 * NODE_N + 4]);
    try testing.expect(df.last_seen[3 * NODE_N + 4] != null);
    try testing.expectEqual(@as(u32, 0b111), df.last_view[3 * NODE_N + 4]);
}

test "a Hello naming another segment does not make its origin a member" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var buf: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 6, .seq = 1, .segment = SEG_B.id, .view = 0b11 }).encode(&buf);
    try feedFrames(&df, &.{&buf});
    try testing.expectEqual(@as(?Time, null), df.last_seen[3 * NODE_N + 6]);
}

// ── found by the 2026-10-01 mutation run: guards no test had pinned ─────────

test "a timer armed before a crash does not double the Hello chain after the restart" {
    // Member 3's Hello timer is due at t=150; it crashes at 120 and restarts
    // at 130 (new chain: 180, 230, …). The old timer still comes due at 150,
    // after the restart; without the start-epoch check it would run a second
    // chain beside the new one.
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    const trace = [_]netsim.FaultEvent{
        .{ .time = 120, .kind = .{ .crash_node = .{ .node = 3 } } },
        .{ .time = 130, .kind = .{ .restart_node = .{ .node = 3 } } },
    };
    const case = netsim.Case{ .seed = 1, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
    _ = try netsim.replay(gpa, case, &trace, null);
    // Two Hellos before the crash (50, 100), then one per period from 180.
    const one_chain: u32 = 2 + (UNTIL - 180) / DEFAULT_CFG.hello_period + 1;
    try testing.expectEqual(one_chain, df.hello_seq[3]);
}

test "a Hello's view bits past the member list are dropped" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var buf: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 4, .seq = 1, .segment = SEG_A.id, .view = 0xFFFF_FFFF }).encode(&buf);
    try feedFrames(&df, &.{&buf});
    try testing.expectEqual(@as(u32, 0b111), df.last_view[3 * NODE_N + 4]);
}

test "a member's Hello that names another segment, or none, does not count as its peer's" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var other: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 4, .seq = 1, .segment = SEG_B.id, .view = 0b111 }).encode(&other);
    var none: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 5, .seq = 1, .segment = types.no_segment, .view = 0b111 }).encode(&none);
    try feedFrames(&df, &.{ &other, &none });
    try testing.expectEqual(@as(?Time, null), df.last_seen[3 * NODE_N + 4]);
    try testing.expectEqual(@as(?Time, null), df.last_seen[3 * NODE_N + 5]);
    // Both still prove the fabric is audible.
    try testing.expect(df.last_heard[3] != null);
}

test "the config check refuses df_wait == hello_period, the edge the wait must clear" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidConfig, DfElect.init(gpa, NODE_N, .{ .hello_period = 50, .df_wait = 50 }));
    var ok = try DfElect.init(gpa, NODE_N, .{ .hello_period = 50, .df_wait = 51 });
    ok.deinit(gpa);
}

// ── RFC 8584 section 4, RFC 9785, lifetime ───────────────────────────────

fn holderOf(df: *const DfElect, seg: EdgeSegment, tag: Tag) !NodeId {
    var buf: [types.max_members]NodeId = undefined;
    const h = df.holders(seg, tag, &buf);
    try testing.expectEqual(@as(usize, 1), h.len);
    return h[0];
}

test "AC-influenced DF: a member whose AC for one tag is down drops out of that tag only, and returns when it is up" {
    const gpa = testing.allocator;
    // Preference with default values: node 3 (least address) is DF of every tag.
    // Modulo: tag 10 mod 3 = 1, node 4 is its DF; pruning 4 leaves {3, 5}, 10 mod 2 = 0.
    const cases = [_]struct { alg: types.Algorithm, victim: NodeId, expect_down: NodeId }{
        .{ .alg = .preference, .victim = 3, .expect_down = 4 },
        .{ .alg = .modulo, .victim = 4, .expect_down = 3 },
        .{ .alg = .hrw, .victim = settledDf(.hrw, SEG_A, 10), .expect_down = 0 },
    };
    for (cases) |c| {
        const events = [_]types.AcEvent{.{ .time = 400, .node = c.victim, .tag_index = 0, .down = true }};
        var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = c.alg, .ac_events = &events });
        defer df.deinit(gpa);
        const case = netsim.Case{ .seed = 3, .scenario = scenario, .protocol = df.protocol(), .until = 1000 };
        const r = try netsim.replay(gpa, case, &.{}, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
        // Tag 10 (index 0) left the victim; tag 11 did not move.
        try testing.expect(try holderOf(&df, SEG_A, 10) != c.victim);
        if (c.expect_down != 0) try testing.expectEqual(c.expect_down, try holderOf(&df, SEG_A, 10));
        try testing.expectEqual(settledDf(c.alg, SEG_A, 11), try holderOf(&df, SEG_A, 11));
        try testing.expectEqual(@as(usize, 0), df.delivery.duplicates.items.len);
    }
    // Repair: the AC comes back and the RFC assignment returns.
    const events = [_]types.AcEvent{
        .{ .time = 400, .node = 3, .tag_index = 0, .down = true },
        .{ .time = 800, .node = 3, .tag_index = 0, .down = false },
    };
    var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = .preference, .ac_events = &events });
    defer df.deinit(gpa);
    const case = netsim.Case{ .seed = 3, .scenario = scenario, .protocol = df.protocol(), .until = 1400 };
    _ = try netsim.replay(gpa, case, &.{}, null);
    try expectSettled(&df, .preference);
}

test "Don't Preempt: a returning higher-preference member does not take the role back; without DP it does" {
    const gpa = testing.allocator;
    const trace = [_]netsim.FaultEvent{
        .{ .time = 500, .kind = .{ .crash_node = .{ .node = 3 } } },
        .{ .time = 1100, .kind = .{ .restart_node = .{ .node = 3 } } },
    };
    for ([_]bool{ true, false }) |dp| {
        const prefs = [_]types.NodePref{
            .{ .node = 3, .pref = 500, .dp = dp },
            .{ .node = 4, .pref = 100, .dp = dp },
            .{ .node = 5, .pref = 50, .dp = dp },
        };
        for ([_]types.Algorithm{ .preference, .preference_lowest }) |alg| {
            var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = alg, .prefs = &prefs });
            defer df.deinit(gpa);
            const case = netsim.Case{ .seed = 3, .scenario = scenario, .protocol = df.protocol(), .until = 2200 };
            _ = try netsim.replay(gpa, case, &trace, null);
            // Highest: 3 first, 4 while 3 is down. Lowest: 5 first (50), and
            // the crash of 3 changes nothing, so the returning 3 (500) is not
            // a better choice either way; check the highest direction only.
            if (alg == .preference) {
                try testing.expectEqual(if (dp) @as(NodeId, 4) else 3, try holderOf(&df, SEG_A, 10));
            } else {
                try testing.expectEqual(@as(NodeId, 5), try holderOf(&df, SEG_A, 10));
            }
        }
    }
}

test "tag policy: a tag range runs another algorithm than the segment default" {
    const gpa = testing.allocator;
    const policy = [_]types.TagPolicy{.{ .first = 12, .last = 13, .algorithm = .preference }};
    var df = try DfElect.init(gpa, NODE_N, .{ .algorithm = .modulo, .tag_policy = &policy });
    defer df.deinit(gpa);
    const case = netsim.Case{ .seed = 3, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
    _ = try netsim.replay(gpa, case, &.{}, null);
    for (SEG_A.tags) |tag| {
        const alg = types.algorithmFor(df.cfg, tag);
        try testing.expectEqual(settledDf(alg, SEG_A, tag), try holderOf(&df, SEG_A, tag));
    }
    // 12 mod 3 = 0 is also node 3, so pick the tags where the two differ.
    try testing.expectEqual(@as(NodeId, 3), try holderOf(&df, SEG_A, 13)); // preference: least address
    try testing.expect(settledDf(.modulo, SEG_A, 13) != 3);
}

test "lifetime: a Hello advertising lifetime 0 purges its origin at once; a longer lifetime outlives stale_after" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var log: netsim.Log = .{};
    defer log.deinit(gpa);
    var sim = netsim.Sim.init(gpa, 0, df.protocol(), &log, UNTIL, 10_000);
    defer sim.deinit();
    try scenario(&sim);
    const p = df.protocol();
    var buf: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 4, .seq = 1, .segment = SEG_A.id, .view = 0b111, .lifetime = 1000 }).encode(&buf);
    try p.onMessageFn(p.ctx, &sim, 3, CORE0, &buf);
    try testing.expectEqual(@as(?Time, 1000), df.last_seen[3 * NODE_N + 4]);
    (types.Hello{ .origin = 4, .seq = 2, .segment = SEG_A.id, .view = 0b111, .lifetime = 0 }).encode(&buf);
    try p.onMessageFn(p.ctx, &sim, 3, CORE0, &buf);
    try testing.expectEqual(@as(?Time, null), df.last_seen[3 * NODE_N + 4]);
}

// ── found by the 2026-12-16 whole-module mutation run ──────────────────────

test "reset: every table, log and counter returns to its initial value" {
    const gpa = testing.allocator;
    const events = [_]types.AcEvent{.{ .time = 1, .node = 3, .tag_index = 0, .down = true }};
    var df = try DfElect.init(gpa, NODE_N, .{ .ac_events = &events });
    defer df.deinit(gpa);
    @memset(df.hello_last_seq, 7);
    @memset(df.bum_seen, 7);
    @memset(df.last_seen, @as(?Time, 7));
    @memset(df.last_view, 7);
    @memset(df.last_heard, @as(?Time, 7));
    @memset(df.last_pref, 7);
    @memset(df.last_flags, 7);
    @memset(df.last_ac, 7);
    @memset(df.own_ac, 7);
    @memset(df.ready, true);
    @memset(df.op_pref, 7);
    @memset(df.op_dp, true);
    @memset(df.start_at, 7);
    @memset(df.dfw_due, @as(?Time, 7));
    @memset(df.ac_applied, true);
    @memset(df.roles, .{ .is_df = true, .want_since = 7 });
    @memset(df.hello_seq, 7);
    @memset(df.bum_seq, 7);
    @memset(df.epoch, 7);
    @memset(df.tag_cursor, 7);
    @memset(df.nbr_until, @as(?Time, 7));
    @memset(df.lsp_in, 7);
    @memset(df.lsp_until, @as(?Time, 7));
    df.suppressed = 7;
    try df.delivery.recordDelivery(gpa, 1, 1, 10, 100, types.no_ingress);
    try df.delivery.recordDelivery(gpa, 2, 1, 10, 100, types.no_ingress);
    df.delivery.violation = error.DuplicateDelivery;
    try df.transitions.append(gpa, .{ .time = 1, .segment = 1, .tag = 10, .node = 3, .is_df = true });
    try df.originated.append(gpa, .{ .time = 1, .origin = 3, .frame_id = 1, .tag = 10, .ingress_segment = 1 });
    df.malformed_dropped = 7;

    const p = df.protocol();
    p.resetFn(p.ctx);

    for (df.hello_last_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (df.bum_seen) |v| try testing.expectEqual(@as(u64, 0), v);
    for (df.last_seen) |v| try testing.expectEqual(@as(?Time, null), v);
    for (df.last_view) |v| try testing.expectEqual(@as(u32, 0), v);
    for (df.last_heard) |v| try testing.expectEqual(@as(?Time, null), v);
    for (df.last_pref) |v| try testing.expectEqual(@as(u16, 0), v);
    for (df.last_flags) |v| try testing.expectEqual(@as(u8, 0), v);
    for (df.last_ac) |v| try testing.expectEqual(@as(u8, 0), v);
    for (df.own_ac) |v| try testing.expectEqual(@as(u8, 0), v);
    for (df.ready) |v| try testing.expect(!v);
    for (df.op_pref) |v| try testing.expectEqual(@as(u16, 0), v);
    for (df.op_dp) |v| try testing.expect(!v);
    for (df.start_at) |v| try testing.expectEqual(@as(Time, 0), v);
    for (df.dfw_due) |v| try testing.expectEqual(@as(?Time, null), v);
    for (df.ac_applied) |v| try testing.expect(!v);
    for (df.roles) |v| {
        try testing.expect(!v.is_df);
        try testing.expectEqual(@as(?Time, null), v.want_since);
    }
    for (df.hello_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (df.bum_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (df.epoch) |v| try testing.expectEqual(@as(u32, 0), v);
    for (df.tag_cursor) |v| try testing.expectEqual(@as(u32, 0), v);
    try testing.expectEqual(@as(u32, 0), df.delivery.delivered.count());
    try testing.expectEqual(@as(usize, 0), df.delivery.duplicates.items.len);
    try df.delivery.check();
    try testing.expectEqual(@as(usize, 0), df.transitions.items.len);
    try testing.expectEqual(@as(usize, 0), df.originated.items.len);
    try testing.expectEqual(@as(u64, 0), df.malformed_dropped);
    try testing.expectEqual(@as(u64, 0), df.suppressed);
    for (df.nbr_until) |v| try testing.expectEqual(@as(?Time, null), v);
    for (df.lsp_in) |v| try testing.expectEqual(@as(u32, 0), v);
    for (df.lsp_until) |v| try testing.expectEqual(@as(?Time, null), v);
}

test "restart: a started node clears its own rows only and logs the roles it gives up" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var log: netsim.Log = .{};
    defer log.deinit(gpa);
    var sim = netsim.Sim.init(gpa, 0, df.protocol(), &log, UNTIL, 10_000);
    defer sim.deinit();
    try scenario(&sim);
    const p = df.protocol();

    for ([_]NodeId{ 3, 4 }) |n| {
        df.last_heard[n] = 999;
        df.own_ac[n] = 3;
        df.ready[n] = true;
        df.start_at[n] = 99;
        df.dfw_due[n] = 123;
        @memset(df.last_seen[n * NODE_N ..][0..NODE_N], @as(?Time, 55));
        @memset(df.last_view[n * NODE_N ..][0..NODE_N], 5);
        @memset(df.last_pref[n * NODE_N ..][0..NODE_N], 9);
        @memset(df.last_flags[n * NODE_N ..][0..NODE_N], 9);
        @memset(df.last_ac[n * NODE_N ..][0..NODE_N], 9);
        @memset(df.nbr_until[n * NODE_N ..][0..NODE_N], @as(?Time, 55));
        @memset(df.lsp_in[n * NODE_N ..][0..NODE_N], 5);
        @memset(df.lsp_until[n * NODE_N ..][0..NODE_N], @as(?Time, 55));
        df.roles[n * MAX_TAGS + 0] = .{ .is_df = true };
        df.roles[n * MAX_TAGS + 1] = .{ .want_since = 5 };
    }
    try p.onStartFn.?(p.ctx, &sim, 4);

    try testing.expectEqual(@as(u32, 1), df.epoch[4]);
    try testing.expectEqual(@as(?Time, null), df.last_heard[4]);
    try testing.expectEqual(@as(u8, 0), df.own_ac[4]);
    try testing.expect(!df.ready[4]);
    try testing.expectEqual(@as(Time, 0), df.start_at[4]); // the node's own clock now, 0 in a fresh sim
    try testing.expectEqual(@as(?Time, null), df.dfw_due[4]);
    for (0..NODE_N) |m| {
        try testing.expectEqual(@as(?Time, null), df.last_seen[4 * NODE_N + m]);
        try testing.expectEqual(@as(u32, 0), df.last_view[4 * NODE_N + m]);
        try testing.expectEqual(@as(u16, 0), df.last_pref[4 * NODE_N + m]);
        try testing.expectEqual(@as(u8, 0), df.last_flags[4 * NODE_N + m]);
        try testing.expectEqual(@as(u8, 0), df.last_ac[4 * NODE_N + m]);
        try testing.expectEqual(@as(?Time, null), df.nbr_until[4 * NODE_N + m]);
        try testing.expectEqual(@as(u32, 0), df.lsp_in[4 * NODE_N + m]);
        try testing.expectEqual(@as(?Time, null), df.lsp_until[4 * NODE_N + m]);
    }
    for (0..SEG_A.tags.len) |ti| {
        try testing.expect(!df.roles[4 * MAX_TAGS + ti].is_df);
        try testing.expectEqual(@as(?Time, null), df.roles[4 * MAX_TAGS + ti].want_since);
    }
    // The role it held is logged as given up, once; nothing else.
    try testing.expectEqual(@as(usize, 1), df.transitions.items.len);
    const t = df.transitions.items[0];
    try testing.expectEqual(DfTransitionLite{ .segment = SEG_A.id, .tag = SEG_A.tags[0], .node = 4, .is_df = false }, DfTransitionLite{ .segment = t.segment, .tag = t.tag, .node = t.node, .is_df = t.is_df });
    // Node 3 was not touched.
    try testing.expectEqual(@as(?Time, 999), df.last_heard[3]);
    try testing.expectEqual(@as(u8, 3), df.own_ac[3]);
    try testing.expect(df.ready[3]);
    try testing.expectEqual(@as(?Time, 55), df.last_seen[3 * NODE_N + 4]);
    try testing.expectEqual(@as(?Time, 55), df.nbr_until[3 * NODE_N + 4]);
    try testing.expectEqual(@as(u32, 5), df.lsp_in[3 * NODE_N + 4]);
    try testing.expectEqual(@as(?Time, 55), df.lsp_until[3 * NODE_N + 4]);
    try testing.expect(df.roles[3 * MAX_TAGS + 0].is_df);
}

const DfTransitionLite = struct { segment: SegmentId, tag: Tag, node: NodeId, is_df: bool };

test "BUM origination: the network origin and the first member of each segment, cycling their tags in order" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    const case = netsim.Case{ .seed = 7, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL };
    _ = try netsim.replay(gpa, case, &.{}, null);
    var next: [NODE_N]usize = @splat(0);
    for (df.originated.items) |o| {
        const k = next[o.origin];
        switch (o.origin) {
            CORE0 => {
                try testing.expectEqual(all_tags[k % all_tags.len], o.tag);
                try testing.expectEqual(types.no_ingress, o.ingress_segment);
            },
            3 => {
                try testing.expectEqual(SEG_A.tags[k % SEG_A.tags.len], o.tag);
                try testing.expectEqual(SEG_A.id, o.ingress_segment);
            },
            6 => {
                try testing.expectEqual(SEG_B.tags[k % SEG_B.tags.len], o.tag);
                try testing.expectEqual(SEG_B.id, o.ingress_segment);
            },
            else => return error.UnexpectedOrigin,
        }
        next[o.origin] += 1;
    }
    // bum_period 40 over UNTIL 1500: every originator cycled through its tags more than once.
    try testing.expect(next[CORE0] > all_tags.len);
    try testing.expect(next[3] > SEG_A.tags.len);
    try testing.expect(next[6] > SEG_B.tags.len);
}

test "the DF-wait timer clears its pending mark; the protocol's check reports a recorded violation" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var log: netsim.Log = .{};
    defer log.deinit(gpa);
    var sim = netsim.Sim.init(gpa, 0, df.protocol(), &log, UNTIL, 10_000);
    defer sim.deinit();
    try scenario(&sim);
    const p = df.protocol();
    df.dfw_due[3] = 123;
    try p.onTimerFn.?(p.ctx, &sim, 3, timerId(DFW_TIMER, df.epoch[3]));
    try testing.expectEqual(@as(?Time, null), df.dfw_due[3]);

    try p.checkFn.?(p.ctx, &sim);
    df.delivery.violation = error.SplitHorizonViolation;
    try testing.expectError(error.SplitHorizonViolation, p.checkFn.?(p.ctx, &sim));
}

test "a Hello advertising a huge lifetime budget does not overflow the wire field" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, .{ .stale_after = 1 << 40 });
    defer df.deinit(gpa);
    var log: netsim.Log = .{};
    defer log.deinit(gpa);
    var sim = netsim.Sim.init(gpa, 0, df.protocol(), &log, UNTIL, 10_000);
    defer sim.deinit();
    try scenario(&sim);
    const p = df.protocol();
    // The HELLO timer of node 3 originates a Hello whose lifetime is `stale_after` capped at the u32 wire field.
    try p.onTimerFn.?(p.ctx, &sim, 3, timerId(HELLO_TIMER, df.epoch[3]));
    try testing.expectEqual(@as(u32, 1), df.hello_seq[3]);
}

test "Hello edges: origin == node_count is malformed, a member's own Hello and a non-member's claim are not peers, last_heard keeps the longest" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var edge: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = NODE_N, .seq = 1, .segment = SEG_A.id, .view = 0b111 }).encode(&edge);
    var bum_edge: [types.BumFrame.wire_len]u8 = undefined;
    (types.BumFrame{ .origin = NODE_N, .seq = 1, .ingress_segment = types.no_ingress, .tag = 10 }).encode(&bum_edge);
    try feedFrames(&df, &.{ &edge, &bum_edge });
    try testing.expectEqual(@as(u64, 2), df.malformed_dropped);
    for (df.hello_last_seq) |s| try testing.expectEqual(@as(u32, 0), s);
    for (df.bum_seen) |s| try testing.expectEqual(@as(u64, 0), s);

    // Its own Hello coming back, and a segment B member claiming segment A.
    var own: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 3, .seq = 1, .segment = SEG_A.id, .view = 0b111 }).encode(&own);
    var claim: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 6, .seq = 1, .segment = SEG_A.id, .view = 0b111 }).encode(&claim);
    try feedFrames(&df, &.{&own});
    // Hearing itself is neither a peer nor proof that the fabric is alive.
    try testing.expectEqual(@as(?Time, null), df.last_seen[3 * NODE_N + 3]);
    try testing.expectEqual(@as(?Time, null), df.last_heard[3]);
    try feedFrames(&df, &.{&claim});
    // Segment B's node 6 is not a member of segment A, whatever the Hello says: no peer record...
    try testing.expectEqual(@as(?Time, null), df.last_seen[3 * NODE_N + 6]);
    // ...but it is another fabric node speaking, so the fabric counts as heard.
    try testing.expect(df.last_heard[3] != null);
}

test "last_heard is the latest arrival plus lifetime: a later Hello with a shorter lifetime does not shorten it" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var long: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 4, .seq = 1, .segment = SEG_A.id, .view = 0b111, .lifetime = 1000 }).encode(&long);
    var short: [types.Hello.wire_len]u8 = undefined;
    (types.Hello{ .origin = 5, .seq = 1, .segment = SEG_A.id, .view = 0b111, .lifetime = 10 }).encode(&short);
    try feedFrames(&df, &.{ &long, &short });
    try testing.expectEqual(@as(?Time, 1000), df.last_heard[3]);
}

/// Node 3's table as if it had heard the whole fabric and both peers (4, 5) of segment A, each
/// advertising the full view, until `until`.
fn hearEveryone(df: *DfElect, until: Time) void {
    df.last_heard[3] = until;
    for ([_]NodeId{ 4, 5 }) |m| {
        df.last_seen[3 * NODE_N + m] = until;
        df.last_view[3 * NODE_N + m] = 0b111;
    }
}

const Fixture = struct {
    df: DfElect,
    log: netsim.Log = .{},
    sim: Sim = undefined,

    fn start(self: *Fixture, cfg: ElectConfig) !void {
        self.df = try DfElect.init(testing.allocator, NODE_N, cfg);
        self.log = .{};
        self.sim = netsim.Sim.init(testing.allocator, 0, self.df.protocol(), &self.log, UNTIL, 10_000);
        try scenario(&self.sim);
    }

    fn stop(self: *Fixture) void {
        self.sim.deinit();
        self.log.deinit(testing.allocator);
        self.df.deinit(testing.allocator);
    }
};

test "liveness is closed at its deadline: a peer or the fabric is alive AT `until`, gone after" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    df.last_seen[3 * NODE_N + 4] = 100;
    df.last_view[3 * NODE_N + 4] = 0b010;
    try testing.expect(df.sees(100, 3, 4, 0b010));
    try testing.expect(!df.sees(101, 3, 4, 0b010));
    try testing.expect(!df.sees(100, 3, 4, 0b100)); // its advertised view does not contain the asker
    try testing.expect(!df.sees(0, 3, 5, 0b100)); // never heard
    try testing.expect(df.isolated(0, 3)); // nothing heard yet
    df.last_heard[3] = 100;
    try testing.expect(!df.isolated(100, 3));
    try testing.expect(df.isolated(101, 3));
}

test "a node is ready after exactly df_wait, advertising its configured values until then" {
    var fx: Fixture = undefined;
    try fx.start(.{ .prefs = &.{.{ .node = 3, .pref = 100, .dp = true }} });
    defer fx.stop();
    const df = &fx.df;
    df.op_pref[3] = 5;
    df.op_dp[3] = true;
    fx.sim.now = 149;
    df.tickState(&fx.sim, 3, 0);
    try testing.expect(!df.ready[3]);
    try testing.expectEqual(election.Advert{ .pref = 100, .dp = true }, df.advertOf(3));
    fx.sim.now = 150;
    df.tickState(&fx.sim, 3, 0);
    try testing.expect(df.ready[3]);
    // Admin 100 with no peer heard: unchanged.
    try testing.expectEqual(@as(u16, 100), df.op_pref[3]);
    try testing.expect(df.op_dp[3]);
    df.op_pref[3] = 5;
    try testing.expectEqual(election.Advert{ .pref = 5, .dp = true }, df.advertOf(3));
    try testing.expectEqual(election.Advert{ .pref = 0, .dp = false }, df.advertOf(CORE0));
}

test "ready: the operational preference looks at the peers it sees and that are themselves ready, not at the others" {
    var fx: Fixture = undefined;
    try fx.start(.{ .prefs = &.{.{ .node = 3, .pref = 100, .dp = true }} });
    defer fx.stop();
    const df = &fx.df;
    df.last_seen[3 * NODE_N + 4] = 10_000;
    df.last_view[3 * NODE_N + 4] = 0b111;
    df.last_pref[3 * NODE_N + 4] = 300;
    // Node 5 advertised 50 once but is no longer seen: it does not count (else admin 100 would sit
    // between worst 50 and best 300 and stay 100).
    df.last_pref[3 * NODE_N + 5] = 50;
    fx.sim.now = 150;
    df.tickState(&fx.sim, 3, 0);
    // Admin 100 <= the only peer's 300 (RFC 9785 section 4.3: at most the worst): advertise 300, DP off.
    try testing.expectEqual(@as(u16, 300), df.op_pref[3]);
    try testing.expect(!df.op_dp[3]);

    // Now node 5 is seen but flagged not-ready: it does not count either.
    df.ready[3] = false;
    df.last_seen[3 * NODE_N + 5] = 10_000;
    df.last_view[3 * NODE_N + 5] = 0b111;
    df.last_flags[3 * NODE_N + 5] = flag_unready;
    df.tickState(&fx.sim, 3, 0);
    try testing.expectEqual(@as(u16, 300), df.op_pref[3]);
    // Ready and seen, 50 is the worst and 300 the best: admin 100 lies between, unchanged and still DP.
    df.ready[3] = false;
    df.last_flags[3 * NODE_N + 5] = 0;
    df.tickState(&fx.sim, 3, 0);
    try testing.expectEqual(@as(u16, 100), df.op_pref[3]);
    try testing.expect(df.op_dp[3]);
}

test "scripted AC events apply once, at their time, to their own node" {
    var fx: Fixture = undefined;
    try fx.start(.{ .ac_events = &.{
        .{ .time = 100, .node = 3, .tag_index = 1, .down = true },
        .{ .time = 100, .node = 4, .tag_index = 0, .down = true },
    } });
    defer fx.stop();
    const df = &fx.df;
    fx.sim.now = 99;
    df.tickState(&fx.sim, 3, 0);
    try testing.expectEqual(@as(u8, 0), df.own_ac[3]);
    fx.sim.now = 100;
    df.tickState(&fx.sim, 3, 0);
    try testing.expectEqual(@as(u8, 0b10), df.own_ac[3]);
    try testing.expectEqual(@as(u8, 0), df.own_ac[4]); // not its event
    try testing.expect(df.ac_applied[0] and !df.ac_applied[1]);
    // Applied once: a later tick does not redo it.
    df.own_ac[3] = 0;
    fx.sim.now = 120;
    df.tickState(&fx.sim, 3, 0);
    try testing.expectEqual(@as(u8, 0), df.own_ac[3]);
}

test "the candidate list leaves out a member whose AC is down for the tag, a not-ready peer, and a not-yet-ready DP self" {
    var fx: Fixture = undefined;
    try fx.start(.{ .prefs = &.{.{ .node = 3, .pref = 100, .dp = true }} });
    defer fx.stop();
    const df = &fx.df;
    const seg = SEG_A;
    var buf: [types.max_members]Member = undefined;
    df.ready[3] = true;
    df.last_pref[3 * NODE_N + 4] = 77;
    df.last_flags[3 * NODE_N + 4] = types.Hello.flag_dp;
    var c = df.candidatesFor(3, seg, 0b111, 0, &buf);
    try testing.expectEqual(@as(usize, 3), c.len);
    try testing.expectEqual(@as(NodeId, 4), c[1].node);
    try testing.expectEqual(@as(u16, 77), c[1].pref);
    try testing.expect(c[1].dp);
    try testing.expect(!c[2].dp);
    // A peer that has not frozen its preference is left out.
    df.last_flags[3 * NODE_N + 4] = flag_unready;
    c = df.candidatesFor(3, seg, 0b111, 0, &buf);
    try testing.expectEqual(@as(usize, 2), c.len);
    try testing.expectEqual(@as(NodeId, 5), c[1].node);
    // A peer whose AC for tag index 0 is down: out for that tag only.
    df.last_flags[3 * NODE_N + 4] = 0;
    df.last_ac[3 * NODE_N + 5] = 0b1;
    c = df.candidatesFor(3, seg, 0b111, 0, &buf);
    try testing.expectEqual(@as(usize, 2), c.len);
    c = df.candidatesFor(3, seg, 0b111, 1, &buf);
    try testing.expectEqual(@as(usize, 3), c.len);
    // Own AC down: self out.
    df.own_ac[3] = 0b1;
    c = df.candidatesFor(3, seg, 0b111, 0, &buf);
    try testing.expectEqual(@as(usize, 1), c.len);
    // A DP member that is not ready is out of its own list; a non-DP one is in.
    df.own_ac[3] = 0;
    df.ready[3] = false;
    c = df.candidatesFor(3, seg, 0b111, 1, &buf);
    try testing.expectEqual(@as(usize, 2), c.len);
    try testing.expectEqual(@as(NodeId, 4), c[0].node);
    df.ready[4] = false; // node 4 is not node 3's concern; node 4 is a non-DP member
    c = df.candidatesFor(4, seg, 0b111, 1, &buf);
    try testing.expectEqual(@as(usize, 3), c.len);
    try testing.expectEqual(@as(NodeId, 4), c[1].node);
}

test "roles: an unnamed node gains nothing; a named one takes the role after exactly df_wait and logs it once" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    // Isolated (heard nothing): the view is empty, nobody is named, nothing is pending.
    try df.refreshRoles(&fx.sim, 3, 0);
    for (0..SEG_A.tags.len) |ti| {
        try testing.expect(!df.roles[3 * MAX_TAGS + ti].is_df);
        try testing.expectEqual(@as(?Time, null), df.roles[3 * MAX_TAGS + ti].want_since);
    }
    try testing.expectEqual(@as(?Time, null), df.dfw_due[3]);

    // Everyone heard: modulo over the three members (addresses ascending 3, 4, 5) names node 3 for the
    // tags with tag mod 3 == 0, i.e. 12 and 15 (RFC 7432 section 8.5).
    hearEveryone(df, 100_000);
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(usize, 0), df.transitions.items.len);
    try testing.expectEqual(@as(?Time, 0), df.roles[3 * MAX_TAGS + 2].want_since);
    try testing.expectEqual(@as(?Time, 0), df.roles[3 * MAX_TAGS + 5].want_since);
    try testing.expectEqual(@as(?Time, null), df.roles[3 * MAX_TAGS + 0].want_since);
    // The DF-wait timer is armed for the moment the wait ends: 0 + df_wait.
    try testing.expectEqual(@as(?Time, 150), df.dfw_due[3]);

    fx.sim.now = 149;
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(usize, 0), df.transitions.items.len);
    fx.sim.now = 150;
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(usize, 2), df.transitions.items.len);
    try testing.expectEqual(DfTransitionLite{ .segment = 1, .tag = 12, .node = 3, .is_df = true }, litOf(df.transitions.items[0]));
    try testing.expectEqual(DfTransitionLite{ .segment = 1, .tag = 15, .node = 3, .is_df = true }, litOf(df.transitions.items[1]));
    try testing.expectEqual(@as(Time, 150), df.transitions.items[0].time);
    // Nothing changed: no further entries.
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(usize, 2), df.transitions.items.len);
}

fn litOf(t: checks.DfTransition) DfTransitionLite {
    return .{ .segment = t.segment, .tag = t.tag, .node = t.node, .is_df = t.is_df };
}

test "the DF-wait timer is armed for the earliest pending end, and only moved earlier" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    hearEveryone(df, 100_000);
    // Tag 12 pending since 0, tag 15 since 40 (index 2 and 5): at 60 both still wait; earliest end 150.
    df.roles[3 * MAX_TAGS + 2] = .{ .want_since = 0 };
    df.roles[3 * MAX_TAGS + 5] = .{ .want_since = 40 };
    fx.sim.now = 60;
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(?Time, 150), df.dfw_due[3]);
    // Armed earlier already: kept.
    df.dfw_due[3] = 100;
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(?Time, 100), df.dfw_due[3]);
    // Armed later: moved earlier.
    df.dfw_due[3] = 400;
    try df.refreshRoles(&fx.sim, 3, 0);
    try testing.expectEqual(@as(?Time, 150), df.dfw_due[3]);
}

test "a BUM frame refreshes the roles first and is delivered only by a DF, never back onto its ingress segment" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    hearEveryone(df, 100_000);
    df.roles[3 * MAX_TAGS + 2] = .{ .want_since = 0 };
    fx.sim.now = 150;
    const p = df.protocol();
    var from_ingress: [types.BumFrame.wire_len]u8 = undefined;
    (types.BumFrame{ .origin = 4, .seq = 1, .ingress_segment = SEG_A.id, .tag = 12 }).encode(&from_ingress);
    try p.onMessageFn(p.ctx, &fx.sim, 3, CORE0, &from_ingress);
    // Node 3 became DF for tag 12 by that very frame, but the frame came from its own segment.
    try testing.expect(df.roles[3 * MAX_TAGS + 2].is_df);
    try testing.expectEqual(@as(u32, 0), df.delivery.delivered.count());
    var from_net: [types.BumFrame.wire_len]u8 = undefined;
    (types.BumFrame{ .origin = 0, .seq = 2, .ingress_segment = types.no_ingress, .tag = 12 }).encode(&from_net);
    try p.onMessageFn(p.ctx, &fx.sim, 3, CORE0, &from_net);
    try testing.expectEqual(@as(u32, 1), df.delivery.delivered.count());
    // A tag the segment does not carry changes nothing, and a frame seen twice is dropped.
    var other: [types.BumFrame.wire_len]u8 = undefined;
    (types.BumFrame{ .origin = 0, .seq = 3, .ingress_segment = types.no_ingress, .tag = 99 }).encode(&other);
    try p.onMessageFn(p.ctx, &fx.sim, 3, CORE0, &other);
    try p.onMessageFn(p.ctx, &fx.sim, 3, CORE0, &from_net);
    try testing.expectEqual(@as(u32, 1), df.delivery.delivered.count());
    try df.delivery.check();
}

test "the DF-wait timer itself re-runs the election: the role is taken when the wait ends, without another frame" {
    var fx: Fixture = undefined;
    try fx.start(.{});
    defer fx.stop();
    const df = &fx.df;
    hearEveryone(df, 100_000);
    df.roles[3 * MAX_TAGS + 2] = .{ .want_since = 0 };
    df.dfw_due[3] = 150;
    fx.sim.now = 150;
    const p = df.protocol();
    try p.onTimerFn.?(p.ctx, &fx.sim, 3, timerId(DFW_TIMER, df.epoch[3]));
    try testing.expect(df.roles[3 * MAX_TAGS + 2].is_df);
    // Tag 15 (also node 3's, by tag mod 3) starts its own wait now and is armed for 150 + df_wait.
    try testing.expectEqual(@as(?Time, null), df.roles[3 * MAX_TAGS + 2].want_since);
    try testing.expectEqual(@as(?Time, 150), df.roles[3 * MAX_TAGS + 5].want_since);
    try testing.expectEqual(@as(?Time, 300), df.dfw_due[3]);
}

test "sweep: a node count smaller than the segments' node ids, and a tag index past the octet, are refused" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidConfig, DfElect.init(gpa, NODE_N - 1, DEFAULT_CFG));
    const events = [_]types.AcEvent{.{ .time = 1, .node = 3, .tag_index = MAX_TAGS, .down = true }};
    try testing.expectError(error.InvalidConfig, DfElect.init(gpa, NODE_N, .{ .ac_events = &events }));
    const last = [_]types.AcEvent{.{ .time = 1, .node = 3, .tag_index = MAX_TAGS - 1, .down = true }};
    var df = try DfElect.init(gpa, NODE_N, .{ .ac_events = &last });
    df.deinit(gpa);
}

fn crowdedScenario(sim: *Sim) anyerror!void {
    try scenario(sim);
    const extra = try sim.addNode(.{});
    try sim.addBiLink(CORE0, extra, .{ .latency = 1 });
}

test "sweep: a scenario with more nodes than the protocol holds is a violation, not an overrun" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var broken = try BrokenAlwaysDf.init(gpa, NODE_N, DEFAULT_CFG);
    defer broken.deinit(gpa);
    for ([_]Protocol{ df.protocol(), broken.protocol() }) |p| {
        const r = try netsim.replay(gpa, .{ .seed = 1, .scenario = crowdedScenario, .protocol = p, .until = 100 }, &.{}, null);
        try testing.expectEqual(netsim.RunOutcome.violated, r.outcome);
        try testing.expectEqual(@as(anyerror, error.InvalidConfig), r.violation.?.err);
    }
}

test "sweep: a run longer than the BUM sequence window stops originating" {
    const gpa = testing.allocator;
    // 64 periods of 40 ticks and more: every originator passes sequence 63.
    const until: Time = 80 * 40;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var broken = try BrokenAlwaysDf.init(gpa, NODE_N, DEFAULT_CFG);
    defer broken.deinit(gpa);
    // The broken protocol violates split horizon by design; without its check
    // the run goes on to the window as the correct one does.
    var unchecked = broken.protocol();
    unchecked.checkFn = null;
    for ([_]Protocol{ df.protocol(), unchecked }) |p| {
        const r = try netsim.replay(gpa, .{ .seed = 1, .scenario = scenario, .protocol = p, .until = until }, &.{}, null);
        try testing.expectEqual(netsim.RunOutcome.ok, r.outcome);
    }
    try testing.expectEqual(@as(u32, 63), df.bum_seq[NETWORK_ORIGIN]);
    try testing.expectEqual(@as(u32, 63), broken.bum_seq[NETWORK_ORIGIN]);
}

test "sweep: holders with an unknown tag, a short buffer and a member outside the fabric" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    _ = try netsim.replay(gpa, .{ .seed = 1, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL }, &.{}, null);
    var buf: [types.max_members]NodeId = undefined;
    try testing.expectEqual(@as(usize, 0), df.holders(SEG_A, 999, &buf).len);
    try testing.expectEqual(@as(usize, 1), df.holders(SEG_A, 10, &buf).len);
    try testing.expectEqual(@as(usize, 0), df.holders(SEG_A, 10, buf[0..0]).len);
    var far = SEG_A;
    far.members = &.{.{ .node = 1000, .addr = 1 }};
    try testing.expectEqual(@as(usize, 0), df.holders(far, 10, &buf).len);
    far.tags = &.{ 0, 1, 2, 3, 4, 5, 6, 7, 8 };
    try testing.expectEqual(@as(usize, 0), df.holders(far, 8, &buf).len);
}

test "sweep: a message for a node outside the protocol is refused before it is read" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var sim: Sim = undefined; // not touched: the node is refused first
    const p = df.protocol();
    try testing.expectError(error.InvalidConfig, p.onMessageFn(p.ctx, &sim, NODE_N, 0, ""));
}

test "sweep: a DF wait at the end of the time range with a clock behind saturates" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, .{ .df_wait = std.math.maxInt(Time) });
    defer df.deinit(gpa);
    const behind = [_]netsim.FaultEvent{.{ .time = 1, .kind = .{ .clock_jump = .{ .node = 3, .delta = -1000 } } }};
    const r = try netsim.replay(gpa, .{ .seed = 1, .scenario = scenario, .protocol = df.protocol(), .until = UNTIL }, &behind, null);
    try testing.expect(r.outcome != .violated);
}

test "sweep: holders of a tag past the role table is empty" {
    const gpa = testing.allocator;
    var df = try DfElect.init(gpa, NODE_N, DEFAULT_CFG);
    defer df.deinit(gpa);
    var tags: [MAX_TAGS + 1]Tag = undefined;
    for (&tags, 0..) |*t, i| t.* = @intCast(i + 1);
    const members = [_]Member{.{ .node = NODE_N - 1, .addr = 1 }};
    const seg: EdgeSegment = .{ .id = 1, .esi = @splat(0), .members = &members, .tags = &tags };
    var buf: [types.max_members]NodeId = undefined;
    try testing.expectEqual(@as(usize, 0), df.holders(seg, MAX_TAGS + 1, &buf).len);
}

test "a Hello period of 0 is refused, and a node count whose table size overflows is OutOfMemory" {
    const gpa = std.testing.allocator;
    var cfg = DEFAULT_CFG;
    cfg.hello_period = 0;
    try std.testing.expectError(error.InvalidConfig, DfElect.init(gpa, NODE_N, cfg));
    try std.testing.expectError(error.InvalidConfig, DfElect.initUnchecked(gpa, NODE_N, cfg, false));
    // Refused before anything is allocated.
    var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    // The smallest count whose square overflows: every other table would fit.
    const too_many = @as(usize, 1) << (@bitSizeOf(usize) / 2);
    try std.testing.expectError(error.OutOfMemory, BrokenAlwaysDf.init(failing.allocator(), too_many, DEFAULT_CFG));
    try std.testing.expect(!failing.has_induced_failure);
}
