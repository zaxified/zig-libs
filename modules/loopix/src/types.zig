// SPDX-License-Identifier: MIT

//! types — the Loopix configuration, the message-kind taxonomy, the stratified
//! node-numbering scheme, and the fixed-size in-sim mix header. Pure data +
//! mechanical (de)serialization only — the mixing strategy lives in
//! `mixing.zig` (the gated Fable core) and the anonymity measurement in
//! `adversary.zig`.
//!
//! **Node numbering (stratified topology).** A Loopix mixnet is `layers`
//! cascades of `width` mixes each, plus a handful of client nodes that both
//! originate and receive traffic:
//!
//! ```text
//!   clients        layer 0        layer 1        layer 2      clients
//!   c0 ───┬──────▶ m(0,0) ──┬───▶ m(1,0) ──┬───▶ m(2,0) ──┬──▶ c0
//!   c1 ───┼──────▶ m(0,1) ──┼───▶ m(1,1) ──┼───▶ m(2,1) ──┼──▶ c1
//!   c2 ───┴──────▶ m(0,2) ──┴───▶ m(1,2) ──┴───▶ m(2,2) ──┴──▶ c2
//! ```
//!
//! Mix `(layer, w)` gets node id `layer*width + w`; client `c` gets id
//! `layers*width + c`. Adjacent layers are fully connected (a message may take
//! any mix per layer), which is what a *stratified* mixnet means — every
//! message traverses exactly one mix per layer, so all messages share the same
//! set of relays and are mutually indistinguishable at the link level.

const std = @import("std");
const netsim = @import("netsim");

const NodeId = netsim.NodeId;
const Time = netsim.Time;

/// Hard ceiling on `layers`, so the wire header is a fixed size (a real Sphinx
/// packet is likewise fixed-length regardless of route — see `routing.zig`).
pub const max_layers = 6;
/// Route slots = one mix per layer + the final destination client.
pub const max_hops = max_layers + 1;

/// What a packet actually is — indistinguishable to the adversary (Sphinx
/// bit-unlinkability + constant length hide this), but ground truth to the
/// harness. `real` is application traffic (the only thing anonymity is
/// measured for); the two cover kinds are the Poisson chaff Loopix injects to
/// keep every mix's anonymity set large and to detect active (n−1) attacks.
pub const MsgKind = enum(u8) {
    /// Application payload — the target class the adversary tries to link.
    real,
    /// A message a client routes back to ITSELF through the mixnet; used in
    /// full Loopix to detect n−1 attacks (a dropped loop is evidence of an
    /// active adversary). Here it is Poisson chaff that inflates mix pools.
    loop_cover,
    /// A message routed to a random destination that silently discards it —
    /// pure Poisson chaff, the bulk of the cover volume.
    drop_cover,
};

/// How the mixes are wired and how a sender picks a route (Piotrowska 2021,
/// arXiv 2107.12172, §3: cascade, multi-cascade, stratified, free-route / P2P).
/// Node numbering is the same for all: mix `(layer, w)` is `layer*width + w`,
/// and a route always has `layers` mix hops.
pub const Topology = enum {
    /// `layers` layers of `width` mixes, adjacent layers fully connected; the
    /// sender picks one mix per layer (Loopix / Nym).
    stratified,
    /// One chain of `layers` mixes (`width` must be 1); every packet takes
    /// the whole chain in order (Chaum-style cascade; Elixxir's cMix).
    cascade,
    /// `width` independent chains of `layers` mixes; the sender picks one
    /// chain and the packet stays in it. No link joins two chains.
    multi_cascade,
    /// All `layers * width` mixes are interconnected and the sender picks
    /// `layers` distinct mixes from all of them, in any order (a peer-to-peer
    /// net such as HOPR). Any mix can be the first or the last hop.
    free_route,
};

/// What a mix does with the packets it holds.
pub const MixStrategy = enum {
    /// Continuous time: every arrival is held an independent exponential
    /// delay (Loopix). The default.
    poisson,
    /// Batch-and-reorder, threshold: the mix collects `threshold` packets,
    /// then releases all of them at once in a random order (a Chaum /
    /// cMix-style batch).
    threshold,
    /// Batch-and-reorder, timed: every `batch_period` ticks the mix releases
    /// everything it holds, in a random order (empty rounds send nothing).
    timed,
};

/// Static parameters of the mixnet + the harness's test-traffic generators.
/// The delay/rate fields drive the (gated) Poisson mixing core; the `_period`
/// fields drive the deterministic test-traffic timers (not part of the mixing
/// strategy itself, exactly like `df-elect`'s `bum_period`).
///
/// The accessors and the routing functions expect a config that passed
/// `validate()` and ids it produced. An unvalidated one (width 0, over 6 layers),
/// or a `dest` that is not a client when there are providers, divides by zero or
/// indexes past the route.
pub const LoopixConfig = struct {
    /// L — number of stratified mix layers a message traverses.
    layers: u8 = 3,
    /// W — number of mixes per layer.
    width: u8 = 3,
    /// Number of client nodes (each both sends and receives).
    clients: u8 = 3,
    /// 1/μ — the MEAN hold delay (ticks) of the Poisson mix. Each mix holds an
    /// arriving packet an independent Exp(1/mean_delay) time before releasing
    /// it. The memoryless exponential is the whole reason the mix is
    /// unlinkable against a global passive adversary (see `SPEC.md`).
    mean_delay: Time = 40,
    /// Deterministic period at which each client originates a REAL message
    /// (test traffic — a real deployment's send rate is application-driven).
    real_period: Time = 30,
    /// 1/λ — mean inter-arrival time of the Poisson COVER process each node
    /// runs (loop + drop chaff). Lower = more cover = larger anonymity sets.
    cover_mean_interval: Time = 15,
    /// Constant hold used by the `FifoMix` positive control (a mix that does
    /// NOT sample an exponential delay — it forwards after a fixed wait,
    /// preserving arrival order, which is exactly what breaks anonymity).
    fifo_delay: Time = 40,

    /// Providers (Loopix §3: the clients' access points, each holding its
    /// clients' MAILBOXES). 0 = the Phase-1 topology, clients attached straight
    /// to layer 0 and receiving straight from the last layer. With N > 0, client
    /// `c` sends through and receives at provider `c % N`: the ingress provider
    /// forwards to the first mix, the egress provider stores the packet in the
    /// recipient's mailbox, and the recipient pulls every `fetch_period`.
    providers: u8 = 0,
    /// A client pulls its mailbox this often (provider topology only).
    fetch_period: Time = 20,
    /// Every pull answers EXACTLY this many slots, real packets padded with
    /// dummies — so the size and timing of what a client downloads say nothing
    /// about whether anyone wrote to it (receiver unobservability).
    fetch_batch: u8 = 8,
    /// Loopix as deployed: the SENDER draws every hop's hold and writes it into
    /// the packet; a mix just obeys it (stateless mixes). `false` = each mix
    /// draws its own hold (the Phase-1 variant). Same law, same anonymity —
    /// but only sender-chosen delays let a client know when its own loop cover
    /// must come back, which is what n−1 detection runs on.
    sender_chosen_delays: bool = false,
    /// n−1 detection: a loop cover packet still missing this long after its
    /// latest possible return (sum of its own hop delays + worst-case link
    /// latency + one fetch period) counts as LOST.
    loop_slack: Time = 60,
    /// ...and a client raises an alarm once this many of its loops are lost.
    loop_alarm_lost: u32 = 2,

    /// How the mixes are wired and how routes are picked.
    topology: Topology = .stratified,
    /// What a mix does with the packets it holds. Batch strategies ignore
    /// `mean_delay` and `sender_chosen_delays`.
    mix_strategy: MixStrategy = .poisson,
    /// `threshold` strategy: packets collected before a batch is released.
    threshold: u16 = 10,
    /// `timed` strategy: ticks between two releases.
    batch_period: Time = 40,
    /// Mix-originated cover: when non-zero, every mix sends a loop through
    /// the network back to itself with this mean inter-arrival time (a Poisson
    /// process, like a client's cover). 0 = only clients send cover. The mixes
    /// get links to every first- and last-hop mix their loops use (an overlay
    /// leg: a mix's own loop starts and ends outside the layered wiring).
    mix_loop_interval: Time = 0,
    /// A mix raises its alarm once this many of its own loops are lost
    /// (`loop_slack` applies as for clients).
    mix_loop_alarm_lost: u32 = 2,

    pub const ConfigError = error{InvalidConfig};

    /// The ranges every field must be in for the header, the casts and the
    /// mailboxes to be sound (review, L-14).
    pub fn validate(self: LoopixConfig) ConfigError!void {
        if (self.layers == 0 or self.layers > max_layers) return error.InvalidConfig;
        if (self.width == 0 or self.clients == 0) return error.InvalidConfig;
        if (self.providers > self.clients) return error.InvalidConfig;
        if (self.fetch_batch == 0 or self.fetch_batch > 16) return error.InvalidConfig; // protocol.max_fetch_batch
        if (self.fetch_period == 0 or self.real_period == 0 or self.cover_mean_interval == 0) return error.InvalidConfig;
        // Periods are added to the clock and sampled as delays: bounded, so neither overflows.
        const periods = [_]Time{ self.real_period, self.cover_mean_interval, self.fifo_delay, self.fetch_period, self.loop_slack, self.mix_loop_interval };
        for (periods) |p| if (p > 1 << 20) return error.InvalidConfig;
        // Holds are carried as u32 and drawn through f64; keep the mean far
        // from where either stops being exact.
        if (self.mean_delay > 1 << 20) return error.InvalidConfig;
        if (self.loop_alarm_lost == 0 or self.mix_loop_alarm_lost == 0) return error.InvalidConfig;
        if (self.topology == .cascade and self.width != 1) return error.InvalidConfig;
        if (self.topology == .free_route and self.mixCount() < self.layers) return error.InvalidConfig;
        if (self.threshold == 0 or self.batch_period == 0 or self.batch_period > 1 << 20) return error.InvalidConfig;
        if (self.nodeCount() > 255) return error.InvalidConfig;
    }

    pub fn mixCount(self: LoopixConfig) usize {
        return @as(usize, self.layers) * @as(usize, self.width);
    }

    pub fn nodeCount(self: LoopixConfig) usize {
        return self.mixCount() + @as(usize, self.clients) + @as(usize, self.providers);
    }

    /// Node id of mix `(layer, w)`.
    pub fn mixNode(self: LoopixConfig, layer: u8, w: u8) NodeId {
        return @intCast(@as(usize, layer) * @as(usize, self.width) + @as(usize, w));
    }

    /// Node id of client `c`.
    pub fn clientNode(self: LoopixConfig, c: u8) NodeId {
        return @intCast(self.mixCount() + @as(usize, c));
    }

    /// Which layer a mix node sits in, or `null` if `node` is a client.
    pub fn layerOf(self: LoopixConfig, node: NodeId) ?u8 {
        if (node >= self.mixCount()) return null;
        return @intCast(node / self.width);
    }

    /// Is `node` a mix?
    pub fn isMix(self: LoopixConfig, node: NodeId) bool {
        return node < self.mixCount();
    }

    /// May `node` be the last mix of a route (the one that hands a packet to
    /// its recipient or the recipient's provider)? The last layer in the
    /// layered topologies, any mix in a free route.
    pub fn isExitMix(self: LoopixConfig, node: NodeId) bool {
        if (!self.isMix(node)) return false;
        return self.topology == .free_route or self.layerOf(node).? == self.layers - 1;
    }

    /// Per node, the receiver the adversary can read off the link a last-hop
    /// packet takes (row `node * clients ..` of the result): a client node is
    /// its own receiver; with providers, a provider is every client it serves,
    /// uniformly (a mailbox pull is padded, so which of them is not
    /// observable). All other rows are 0. Caller frees.
    pub fn exitRows(self: LoopixConfig, gpa: std.mem.Allocator) std.mem.Allocator.Error![]f64 {
        const c: usize = self.clients;
        const rows = try gpa.alloc(f64, self.nodeCount() * c);
        @memset(rows, 0);
        if (self.providers == 0) {
            for (0..c) |i| rows[@as(usize, self.clientNode(@intCast(i))) * c + i] = 1;
        } else {
            for (0..self.providers) |p| {
                const node: usize = self.providerNode(@intCast(p));
                var k: f64 = 0;
                for (0..c) |i| k += @floatFromInt(@intFromBool(i % self.providers == p));
                for (0..c) |i| {
                    if (i % self.providers == p) rows[node * c + i] = 1.0 / k;
                }
            }
        }
        return rows;
    }

    /// Is `node` a client (traffic source/sink)?
    pub fn isClient(self: LoopixConfig, node: NodeId) bool {
        return node >= self.mixCount() and node < self.mixCount() + @as(usize, self.clients);
    }

    /// Client index of client node `node`.
    pub fn clientIndex(self: LoopixConfig, node: NodeId) u8 {
        return @intCast(node - self.mixCount());
    }

    /// Node id of provider `p` (after the mixes and the clients).
    pub fn providerNode(self: LoopixConfig, p: u8) NodeId {
        return @intCast(self.mixCount() + @as(usize, self.clients) + @as(usize, p));
    }

    pub fn isProvider(self: LoopixConfig, node: NodeId) bool {
        return node >= self.mixCount() + @as(usize, self.clients) and node < self.nodeCount();
    }

    /// The provider client `c` is registered with (provider topology only).
    pub fn providerOf(self: LoopixConfig, c: u8) NodeId {
        return self.providerNode(c % self.providers);
    }
};

/// Anonymity invariant the harness enforces (see `adversary.zig` for how each
/// field is measured). Two independent guarantees, both required — this is the
/// Loopix property stated measurably:
///
///  - `min_effective_set` — EVERY real target must, at every mix it transits,
///    hide inside an effective anonymity set (Serjantov–Danezis `2^H`) of at
///    least this size. This is the guarantee COVER TRAFFIC buys: without chaff
///    the pool empties and the set collapses to 1. A FIFO mix also collapses
///    it (the adversary's posterior is a spike). Measured as a WORST-case min
///    over all targets, so a single pinned message fails it.
///  - `max_link_prob` — the adversary's posterior mass on any target's TRUE
///    output must stay below this. This is the guarantee the POISSON MIXING
///    STRATEGY buys: the memoryless hold makes output timing independent of
///    input timing, so the adversary cannot concentrate probability on the
///    real match. A FIFO mix pins it to 1.0.
///
/// Defaults RETUNED against the real Poisson core's measured behaviour (Part 2,
/// like `df-elect`'s `maxBadDfWindow`). Measurement basis: a clean (fault-free,
/// global-PASSIVE-adversary) run of the real `Loopix` mix over 50 seeds, each
/// mix scored with its OWN delay law, over the steady-state window (targets that
/// arrived early enough to clear before the finite horizon — see
/// `protocol.zig`'s cooldown note). On that basis the worst-case measured across
/// all ~24.5k real targets was (re-measured after the release-by-own-timer fix
/// in `protocol.zig` — releasing the queue front on every timer had paired each
/// arrival with its maximum-likelihood departure, inflating link_prob to 0.77):
///
///     correct Poisson mix : min_effective_set 3.88 , max_link_prob 0.63
///     FIFO control        : min_effective_set 1.00 , max_link_prob 1.00
///     no-cover control    : min_effective_set 1.06 , max_link_prob 0.99
///
/// The bound sits with genuine margin below the correct mix and far above both
/// broken controls on BOTH clauses — it is NOT tuned to let the correct mix
/// squeak by. `min_effective_set` (the cover-traffic guarantee) is the binding,
/// robustly-separating clause (3.88 vs 1.00/1.06); `max_link_prob` (the
/// memoryless-hold guarantee) is a second guard both controls also violate.
pub const AnonymityBound = struct {
    min_effective_set: f64 = 2.0,
    max_link_prob: f64 = 0.9,
};

/// The END-TO-END invariant (`adversary.measureEndToEnd`): for every real
/// packet leaving the last mix layer, the adversary's posterior over WHICH
/// CLIENT sent it must stay spread over at least `min_sender_set` clients
/// (Serjantov–Danezis `2^H`, at most the client count) and put at most
/// `max_link_prob` on the true sender. Tuned like `AnonymityBound`, against
/// `PROVIDER_CFG` (8 clients) over 20 clean seeds, steady-state window,
/// measured — worst real packet over all seeds:
///
///     correct Poisson mix : min_sender_set 5.78 of 8, max_link_prob 0.286
///     FIFO control        : max_link_prob 1.00 (traced straight back)
///     no-cover control    : min_sender_set 2.00
///
/// so both clauses sit with margin on both sides.
pub const SenderBound = struct {
    min_sender_set: f64 = 4.0,
    max_link_prob: f64 = 0.5,
};

/// The RECEIVER-side invariant (`adversary.measureReceiver`): for every real
/// packet, the adversary's posterior over WHICH CLIENT it is for stays spread
/// over at least `min_receiver_set` clients and puts at most `max_link_prob`
/// on the true recipient. Defaults are set against `PROVIDER_CFG`
/// (8 clients behind 2 providers: the receiver is only readable down to a
/// provider's 4 clients, so the set is at most 4 there).
pub const ReceiverBound = struct {
    min_receiver_set: f64 = 2.0,
    max_link_prob: f64 = 0.5,
};

/// Third-party sender–receiver unlinkability (`SenderResult.mean_epsilon`):
/// the mean leakage `ε` (nats) between the true sender of a packet and any
/// other client must stay at or below this.
pub const UnlinkBound = struct {
    max_mean_epsilon: f64 = 1.0,
};

// ── the in-sim mix header ────────────────────────────────────────────────────
//
// In production this is an encrypted, fixed-length Sphinx onion (see
// `routing.zig`, which exercises the REAL `sphinx` packet). In the netsim hot
// loop we carry a modeled, fixed-length header instead: the anonymity property
// is purely about TIMING, and the adversary is denied packet CONTENT by
// construction (it is never handed `id`/`kind`), so modeling the onion's
// observable behaviour — constant length, one-mix-per-layer route, per-hop
// unlinkability — is faithful and keeps runs fast and deterministic.

/// Sentinel next-hop meaning "you are the final mix; deliver to the client in
/// the last route slot" is not needed: `hop == n_hops` is the terminal test.
pub const MixHeader = struct {
    kind: MsgKind,
    /// God's-eye packet identity — the harness label the adversary NEVER sees.
    id: u64,
    /// How many mixes this packet has already cleared (0 at the source).
    hop: u8,
    /// Number of mix hops in the route (`= layers`); `route[n_hops]` is the
    /// destination client.
    n_hops: u8,
    /// `route[0..n_hops]` = the chosen mix per layer; `route[n_hops]` = dest
    /// (the recipient's provider, in the provider topology).
    route: [max_hops]NodeId,
    /// Sender-chosen holds: `delays[i]` is what mix `route[i]` must hold the
    /// packet for. Only meaningful when `has_delays` — otherwise each mix
    /// draws its own.
    has_delays: bool = false,
    delays: [max_hops]u32 = @splat(0),
    /// The client whose mailbox the packet ends in (== `route[n_hops]` in the
    /// direct topology).
    recipient: NodeId = 0,

    pub const wire_len = 1 + 8 + 1 + 1 + max_hops * 4 + 1 + max_hops * 4 + 4;

    pub fn encode(self: MixHeader, buf: *[wire_len]u8) void {
        buf[0] = @backingInt(self.kind);
        std.mem.writeInt(u64, buf[1..9], self.id, .little);
        buf[9] = self.hop;
        buf[10] = self.n_hops;
        var off: usize = 11;
        for (self.route) |r| {
            std.mem.writeInt(u32, buf[off..][0..4], r, .little);
            off += 4;
        }
        buf[off] = @intFromBool(self.has_delays);
        off += 1;
        for (self.delays) |d| {
            std.mem.writeInt(u32, buf[off..][0..4], d, .little);
            off += 4;
        }
        std.mem.writeInt(u32, buf[off..][0..4], self.recipient, .little);
    }

    pub const DecodeError = error{MalformedMixHeader};

    /// Fail-closed decode: validate every length/field against the buffer
    /// BEFORE indexing, so a hostile or truncated payload yields a clean error
    /// instead of an out-of-bounds read / UB. In the sim `decode` only ever
    /// sees self-encoded buffers, but a mixnet header is exactly the kind of
    /// attacker-controlled input that must never be trusted blindly.
    pub fn decode(payload: []const u8) DecodeError!MixHeader {
        if (payload.len < wire_len) return error.MalformedMixHeader;
        const kind: MsgKind = switch (payload[0]) {
            @backingInt(MsgKind.real) => .real,
            @backingInt(MsgKind.loop_cover) => .loop_cover,
            @backingInt(MsgKind.drop_cover) => .drop_cover,
            else => return error.MalformedMixHeader,
        };
        const hop = payload[9];
        const n_hops = payload[10];
        // `route[0..n_hops]` are the mixes and `route[n_hops]` is the
        // destination client, so `n_hops` must leave room for the destination
        // (`n_hops <= max_layers`, i.e. `< max_hops`) and `hop` must not run
        // past the last mix — otherwise `currentMix`/`nextHop` would index the
        // fixed route array out of range.
        if (n_hops > max_layers) return error.MalformedMixHeader;
        if (hop > n_hops) return error.MalformedMixHeader;

        var h = MixHeader{
            .kind = kind,
            .id = std.mem.readInt(u64, payload[1..9], .little),
            .hop = hop,
            .n_hops = n_hops,
            .route = undefined,
        };
        var off: usize = 11;
        for (&h.route) |*r| {
            r.* = std.mem.readInt(u32, payload[off..][0..4], .little);
            off += 4;
        }
        h.has_delays = switch (payload[off]) {
            0 => false,
            1 => true,
            else => return error.MalformedMixHeader,
        };
        off += 1;
        for (&h.delays) |*d| {
            d.* = std.mem.readInt(u32, payload[off..][0..4], .little);
            off += 4;
        }
        h.recipient = std.mem.readInt(u32, payload[off..][0..4], .little);
        return h;
    }

    /// The mix this packet should be AT right now (valid while `hop < n_hops`).
    pub fn currentMix(self: MixHeader) NodeId {
        return self.route[@min(self.hop, max_hops - 1)];
    }

    /// Where this packet goes next: the next mix, or the destination client
    /// once the last mix has been cleared.
    pub fn nextHop(self: MixHeader) NodeId {
        return self.route[@min(@as(usize, self.hop) + 1, max_hops - 1)];
    }

    pub fn atLastMix(self: MixHeader) bool {
        return @as(u16, self.hop) + 1 == self.n_hops;
    }
};

const testing = std.testing;

test "LoopixConfig node numbering: mixes then clients, no overlap" {
    const cfg = LoopixConfig{ .layers = 3, .width = 3, .clients = 3 };
    try testing.expectEqual(@as(usize, 9), cfg.mixCount());
    try testing.expectEqual(@as(usize, 12), cfg.nodeCount());
    try testing.expectEqual(@as(NodeId, 0), cfg.mixNode(0, 0));
    try testing.expectEqual(@as(NodeId, 4), cfg.mixNode(1, 1));
    try testing.expectEqual(@as(NodeId, 8), cfg.mixNode(2, 2));
    try testing.expectEqual(@as(NodeId, 9), cfg.clientNode(0));
    try testing.expectEqual(@as(NodeId, 11), cfg.clientNode(2));
    try testing.expectEqual(@as(?u8, 0), cfg.layerOf(0));
    try testing.expectEqual(@as(?u8, 2), cfg.layerOf(8));
    try testing.expectEqual(@as(?u8, null), cfg.layerOf(9));
    try testing.expect(!cfg.isClient(8));
    try testing.expect(cfg.isClient(9));
    try testing.expect(!cfg.isClient(12));

    const pc = LoopixConfig{ .layers = 3, .width = 3, .clients = 4, .providers = 2 };
    try testing.expectEqual(@as(usize, 15), pc.nodeCount());
    try testing.expectEqual(@as(NodeId, 13), pc.providerNode(0));
    try testing.expectEqual(@as(NodeId, 14), pc.providerOf(1));
    try testing.expectEqual(@as(NodeId, 13), pc.providerOf(2));
    try testing.expect(pc.isProvider(13) and !pc.isClient(13) and pc.isClient(12));
}

test "MixHeader round-trips through its fixed-size wire encoding" {
    var h = MixHeader{
        .kind = .loop_cover,
        .id = 0xDEADBEEFCAFE,
        .hop = 2, // sitting at the last mix (layer 2 of 3)
        .n_hops = 3,
        .route = undefined,
    };
    @memset(&h.route, 0);
    h.route[0] = 2;
    h.route[1] = 4;
    h.route[2] = 7;
    h.route[3] = 11; // dest client
    h.has_delays = true;
    h.delays = .{ 33, 12, 51, 0, 0, 0, 0 };
    h.recipient = 11;
    var buf: [MixHeader.wire_len]u8 = undefined;
    h.encode(&buf);
    const g = try MixHeader.decode(&buf);
    try testing.expect(g.has_delays);
    try testing.expectEqual(@as(u32, 12), g.delays[1]);
    try testing.expectEqual(@as(NodeId, 11), g.recipient);
    try testing.expectEqual(MsgKind.loop_cover, g.kind);
    try testing.expectEqual(@as(u64, 0xDEADBEEFCAFE), g.id);
    try testing.expectEqual(@as(u8, 2), g.hop);
    try testing.expectEqual(@as(u8, 3), g.n_hops);
    try testing.expectEqual(@as(NodeId, 7), g.currentMix()); // route[2]
    try testing.expectEqual(@as(NodeId, 11), g.nextHop()); // route[3] = dest
    try testing.expect(g.atLastMix());
}

test "MixHeader.decode fails closed on truncated / malformed input, never OOB" {
    // Every buffer shorter than the wire size is rejected cleanly — no
    // out-of-bounds read / panic on hostile bytes (checked under ReleaseSafe).
    var full: [MixHeader.wire_len]u8 = undefined;
    @memset(&full, 0);
    full[0] = @backingInt(MsgKind.real);
    var i: usize = 0;
    while (i < MixHeader.wire_len) : (i += 1) {
        try testing.expectError(error.MalformedMixHeader, MixHeader.decode(full[0..i]));
    }

    // Full length but an invalid message-kind byte.
    var bad_kind: [MixHeader.wire_len]u8 = undefined;
    @memset(&bad_kind, 0);
    bad_kind[0] = 0x7F; // not a valid MsgKind
    try testing.expectError(error.MalformedMixHeader, MixHeader.decode(&bad_kind));

    // n_hops past the route capacity would let currentMix/nextHop over-index.
    var bad_nhops: [MixHeader.wire_len]u8 = undefined;
    @memset(&bad_nhops, 0);
    bad_nhops[0] = @backingInt(MsgKind.real);
    bad_nhops[10] = max_layers + 1;
    try testing.expectError(error.MalformedMixHeader, MixHeader.decode(&bad_nhops));

    // hop running past n_hops is likewise rejected.
    var bad_hop: [MixHeader.wire_len]u8 = undefined;
    @memset(&bad_hop, 0);
    bad_hop[0] = @backingInt(MsgKind.real);
    bad_hop[10] = 3; // n_hops
    bad_hop[9] = 4; // hop > n_hops
    try testing.expectError(error.MalformedMixHeader, MixHeader.decode(&bad_hop));

    // A delays flag that is neither 0 nor 1.
    var bad_flag: [MixHeader.wire_len]u8 = undefined;
    @memset(&bad_flag, 0);
    bad_flag[39] = 2;
    try testing.expectError(error.MalformedMixHeader, MixHeader.decode(&bad_flag));

    // A well-formed header still decodes at the boundary (n_hops == max_layers).
    var h = MixHeader{ .kind = .real, .id = 42, .hop = max_layers, .n_hops = max_layers, .route = undefined };
    @memset(&h.route, 0);
    var buf: [MixHeader.wire_len]u8 = undefined;
    h.encode(&buf);
    const g = try MixHeader.decode(&buf);
    try testing.expectEqual(MsgKind.real, g.kind);
    try testing.expectEqual(@as(u8, max_layers), g.n_hops);
}

// ── fuzz: mix header decode off the wire, never panics ──────────────────────
//
// `MixHeader.decode`'s doc already flags itself as the boundary that must
// never trust a mixnet header blindly (each hop only sees what the previous
// hop forwarded, which — outside the sim — is an untrusted peer's bytes).
// The manual truncation/malformed sweep above is example-based; this adds
// `Smith` corpus-guided coverage of the same function.

/// `testkit.fuzz.seed`: a corpus entry is NOT the header. `Smith.slice` reads
/// a little-endian `u32` length first, so a raw 72-octet header handed to the
/// corpus would arrive with its kind byte and half its id shorn off.
const seed = @import("testkit").fuzz.seed;

/// One `MixHeader`, encoded through the module's own `encode`, as a comptime
/// byte array — the corpus cannot quote a header, only build one.
fn encodedHeader(comptime kind: MsgKind, comptime id: u64, comptime hop: u8, comptime n_hops: u8, comptime route: [max_hops]NodeId) [MixHeader.wire_len]u8 {
    comptime {
        var h = MixHeader{ .kind = kind, .id = id, .hop = hop, .n_hops = n_hops, .route = route };
        var buf: [MixHeader.wire_len]u8 = undefined;
        h.encode(&buf);
        return buf;
    }
}

const valid_header = encodedHeader(.loop_cover, 0xDEADBEEFCAFE, 2, 3, .{ 2, 4, 7, 11, 0, 0, 0 });
const boundary_header = encodedHeader(.real, 42, max_layers, max_layers, @splat(0));

/// The three malformed shapes `MixHeader.decode fails closed on truncated /
/// malformed input` builds at run time, lifted to comptime for the corpus.
const bad_kind_header = blk: {
    var b = valid_header;
    b[0] = 0x7F; // not a valid MsgKind
    const out = b;
    break :blk out;
};
const bad_nhops_header = blk: {
    var b = valid_header;
    b[10] = max_layers + 1; // n_hops past the route capacity
    const out = b;
    break :blk out;
};
const bad_hop_header = blk: {
    var b = valid_header;
    b[9] = 4; // hop > n_hops (3)
    const out = b;
    break :blk out;
};
const long_header = valid_header ++ @as([8]u8, @splat(0xAA));
const delays_header = blk: {
    var h = MixHeader{ .kind = .real, .id = 5, .hop = 1, .n_hops = 3, .route = .{ 1, 4, 7, 13, 0, 0, 0 } };
    h.has_delays = true;
    h.delays = .{ 33, 12, 51, 0, 0, 0, 0 };
    h.recipient = 10;
    var buf: [MixHeader.wire_len]u8 = undefined;
    h.encode(&buf);
    const out = buf;
    break :blk out;
};
const bad_flag_header = blk: {
    var b = valid_header;
    b[39] = 0xFF; // has_delays neither 0 nor 1
    const out = b;
    break :blk out;
};

/// Headers in the format `Smith.slice` reads (see `testkit.fuzz`).
///
/// `decode` demands a valid `MsgKind` in octet 0 and `hop <= n_hops <=
/// max_layers` in octets 9 and 10, over exactly `wire_len` octets. Uniform
/// random bytes clear all of that with probability well under 2^-10 per draw
/// AND have to land on the exact length, so without these the target proved
/// only that the length check rejects noise.
const header_seeds = [_][]const u8{
    seed(&valid_header), // the round-trip header from the value test: decodes
    seed(&boundary_header), // n_hops == max_layers, hop == n_hops: the boundary, decodes
    seed(valid_header[0 .. MixHeader.wire_len - 1]), // one octet short
    seed(valid_header[0..11]), // truncated just past the fixed fields
    seed(&bad_kind_header), // MalformedMixHeader: not a valid MsgKind
    seed(&bad_nhops_header), // MalformedMixHeader: n_hops past the route capacity
    seed(&bad_hop_header), // MalformedMixHeader: hop > n_hops
    seed(&long_header), // longer than wire_len: still decodes
    seed(&delays_header), // sender-chosen delays + a recipient: decodes
    seed(&bad_flag_header), // MalformedMixHeader: has_delays neither 0 nor 1
    seed(&@as([MixHeader.wire_len]u8, @splat(0))), // all zeros: kind .real, hop 0, n_hops 0
    seed(""), // the ONE input the collapsed harness ever ran
};

const fz = @import("fuzz_test.zig");
const HeaderMark = fz.Marker(enum { decoded, refused, with_delays, full_route, refused_kind, refused_hops });

test "fuzz: MixHeader.decode never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzMixHeaderDecodeSmith, .{ .corpus = &header_seeds });
}

test "fuzz driver: LOOPIX_FUZZ (header)" {
    try fz.fuzz_driver.run(fuzzMixHeaderDecode, .{ .prefix = "LOOPIX_FUZZ", .name = "loopix-header" });
}

test "fuzz harness: header decode, 500 seeds, reaches every outcome" {
    try HeaderMark.reach(fuzzMixHeaderDecode, "loopix-header", 500);
}

fn fuzzMixHeaderDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzMixHeaderDecode(std.testing.Smith, smith, testing.allocator);
}

fn fuzzMixHeaderDecode(comptime S: type, smith: *S, _: std.mem.Allocator) anyerror!void {
    var buf: [128]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM —
    // so `len` was 0 for every input and `decode` refused on its
    // `payload.len < wire_len` line before reading a field, with the header
    // sitting unread in `buf`. Measured over the corpus above:
    // **0 of 10 seeds non-empty and 0 headers decoded before, 9 of 10
    // non-empty (one seed IS the empty payload) and 4 decoded after.**
    const len: usize = fz.drawInput(S, smith, &buf, &header_seeds);
    const h = MixHeader.decode(buf[0..len]) catch {
        HeaderMark.mark(.refused);
        if (len >= wire_len_min and buf[0] > @backingInt(MsgKind.drop_cover)) HeaderMark.mark(.refused_kind);
        if (len >= wire_len_min and buf[10] > max_layers) HeaderMark.mark(.refused_hops);
        return;
    };
    HeaderMark.mark(.decoded);
    if (h.has_delays) HeaderMark.mark(.with_delays);
    if (h.n_hops == max_layers) HeaderMark.mark(.full_route);
    // What decodes is within the route's bounds, and encodes back to a header
    // that decodes to the same value (the encoding is canonical).
    if (h.n_hops > max_layers or h.hop > h.n_hops) return error.DecodedOutOfBounds;
    var again: [MixHeader.wire_len]u8 = undefined;
    h.encode(&again);
    if (!std.mem.eql(u8, &again, buf[0..MixHeader.wire_len])) return error.NonCanonicalHeaderAccepted;
}

const wire_len_min = MixHeader.wire_len;

test "corpus: every header reaches decode, and the decoded count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. A seed
    // longer than the harness's buffer reads back EMPTY (`Smith.slice` falls
    // back to the range minimum) and nothing else would notice.
    //
    // `hops` is pinned beside `decoded`: the empty payload cannot yield a
    // single routed hop, so it is a statement about reach rather than about
    // what `decode` considers legal (an all-zero header IS legal here — kind
    // `.real`, hop 0, n_hops 0 — which is exactly the trap a bare
    // `decoded > 0` guard would walk into).
    var nonempty: usize = 0;
    var decoded: usize = 0;
    var hops: usize = 0;
    for (header_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [128]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const h = MixHeader.decode(buf[0..len]) catch continue;
        decoded += 1;
        hops += h.n_hops;
    }
    // One seed IS the empty payload, a legal member of a refusal corpus.
    try testing.expectEqual(header_seeds.len - 1, nonempty);
    // Measured: with the collapsing draw, 0 non-empty, 0 decoded
    // and 0 hops — the same empty slice ten times. After:
    try testing.expectEqual(@as(usize, 5), decoded);
    try testing.expectEqual(@as(usize, 15), hops);
}

test "sweep: every period in the config is bounded" {
    const huge: Time = (1 << 20) + 1;
    const fields = [_][]const u8{ "real_period", "cover_mean_interval", "fifo_delay", "fetch_period", "loop_slack", "mix_loop_interval" };
    inline for (fields) |name| {
        var cfg: LoopixConfig = .{};
        @field(cfg, name) = 1 << 20;
        try cfg.validate();
        @field(cfg, name) = huge;
        try testing.expectError(error.InvalidConfig, cfg.validate());
    }
}

test "sweep: the hop accessors stay inside the route" {
    var h: MixHeader = .{ .kind = .real, .id = 1, .hop = max_layers, .n_hops = max_layers, .route = .{ 1, 2, 3, 4, 5, 6, 7 } };
    try testing.expectEqual(@as(NodeId, 7), h.currentMix());
    try testing.expectEqual(@as(NodeId, 7), h.nextHop());
    h.hop = 255;
    h.n_hops = 0;
    try testing.expectEqual(@as(NodeId, 7), h.currentMix());
    try testing.expectEqual(@as(NodeId, 7), h.nextHop());
    try testing.expect(!h.atLastMix());
}
