// SPDX-License-Identifier: MIT

//! The IS-IS fabric harness: a `netsim.Protocol` whose opaque context is a
//! `Fabric` holding per-node isis control-plane state (an `isis-lsdb.Lsdb`, an
//! `isis-flood.Scheduler`, the node's own LSP sequence number, and its static
//! neighbour list), plus the small driver that runs it to convergence.
//!
//! ## How the isis stack plugs into netsim's Protocol vtable
//! netsim owns topology + scheduling and calls four hooks; the `Fabric` owns all
//! per-node isis state in `ctx`:
//!   - **onStart(node)** — the node originates its own LSP (Extended IS
//!     Reachability #22 to each currently-up neighbour, sequence 1), inserts it
//!     self-originated (`arrival_iface = null` → SRM set on every circuit), arms
//!     the first flooding poll, and arms one timer per *scheduled link failure*
//!     it is an endpoint of.
//!   - **onMessage(node, from, payload)** — decode the PDU (`isis.decode`): an
//!     LSP is `lsdb.insert`ed on its arrival interface (sets SRM to flood onward
//!     + SSN to ack), a CSNP/PSNP is `reconcileCsnp`/`reconcilePsnp`d. A flooding
//!     poll is then armed so the next `poll` drains the freshly-set flags.
//!   - **onTimer(node, id)** — id 0 = "poll the flooding scheduler now": call
//!     `isis-flood.poll`, `sim.send` each effect (LSP/PSNP/CSNP) to the neighbour
//!     on its interface, and re-arm while work remains. id 1 = "you cold-
//!     restarted": drop this node's LSDB and flooding state and re-originate
//!     (`coldRestart` — the only divergence a P2P fabric cannot repair by
//!     retransmission, and hence the one that measures the CSNP resync path).
//!     id ≥ `fail_timer_base` = "a link you are an endpoint of just failed":
//!     mark that circuit down, then re-originate this node's LSP without the
//!     lost neighbour at a bumped sequence number, and flood.
//!   - **check** — the safety invariants checked after every event: (1) no
//!     node's LSDB ever holds more than `node_count` distinct LSP-IDs (plus one
//!     pseudonode LSP per LAN member; a runaway/corruption tripwire; correct flooding stores exactly one LSP per
//!     originator), and (2) no node's stored sequence number for an originator
//!     ever decreases, and no LSP it already holds ever disappears — unless aging
//!     is on (`Options.aging`) and the LSP was a purge first. Both have a permanent positive control in the tests,
//!     so each is known to be capable of firing — see `extra_fragments` and
//!     `broken_wipe_node`. A violation is recorded in `Fabric.violation` as well
//!     as stopping the run.
//!
//! ## Why link-state changes are driven by a timer, not observed
//! netsim delivers no fault notification to the protocol (its `neighbors` view
//! ignores `link.up`, and there is no adjacency FSM here), so a topology change
//! is modelled as a **scheduled re-origination**: `runToConvergence` injects a
//! netsim `link_down` fault (severing transport) *and* the two endpoints hold a
//! pre-armed timer at the same simulated time that re-originates their LSPs. The
//! pair together models "hello-timeout detected the adjacency down; the LSP was
//! re-originated" without an `isis-adj` FSM. See `SPEC.md`.
//!
//! ## Node ↔ system-id mapping
//! netsim `NodeId` *n* maps to the 6-octet IS-IS system-id `00:00:00:00:HH:LL`
//! of `n + 1` (deterministic, dense, never all-zero). One LSP per node
//! (LSP-number 0), plus the pseudonode LSP of every LAN the node is the DIS of
//! (`Topology.lans`: DIS election, pseudonode LSPs, CSNP/PSNP repair; SPEC §12).
//!
//! ## Convergence, quiescence, and termination
//! `runToConvergence` drives `netsim.replay` under a hard step cap (`until` time
//! bound + `max_events_cap` event bound → guaranteed termination). Afterwards it
//! inspects the ctx: the fabric is **quiescent** iff no node has any SRM (flood)
//! or SSN (ack) flag set — i.e. flooding has drained and a further poll would
//! send nothing. Quiescence within the cap ⇒ `.converged`; otherwise
//! `.safety_violated` / `.event_cap_exceeded` / `.not_quiescent` (see
//! `Outcome`). Database *agreement* (`lsdbsAgree`) and route
//! consistency (`routes`/`reaches`) are separate assertions the caller makes on
//! the converged state — a partition quiesces too, and is then detected as an
//! unreachable destination in SPF rather than as a hang.

const std = @import("std");
const Allocator = std.mem.Allocator;

const netsim = @import("netsim");
const isis = @import("isis");
const isis_lsdb = @import("isis-lsdb");
const isis_flood = @import("isis-flood");
const isis_spf = @import("isis-spf");
const isis_dis = @import("isis-dis");
const isis_adj = @import("isis-adj");

const NodeId = netsim.NodeId;
const Time = netsim.Time;

/// A 6-octet IS-IS system-id — the node identity in the topology.
pub const SystemId = [6]u8;

/// The deterministic node ↔ system-id map: netsim node *n* ⇒ system-id of
/// `n + 1`, so node 0 is `…:00:01` (never the all-zero id).
pub fn systemIdForNode(node: NodeId) SystemId {
    var id: SystemId = undefined;
    std.mem.writeInt(u48, &id, @as(u48, node) + 1, .big);
    return id;
}

fn lspIdOf(sys: SystemId, lsp_num: u8) isis_lsdb.LspId {
    return .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0, lsp_num };
}

fn neighbourId7(sys: SystemId) [7]u8 {
    return .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0 };
}

// ── topology description (the harness input) ─────────────────────────────────

/// One undirected, symmetric-metric adjacency between two nodes.
pub const Edge = struct {
    a: NodeId,
    b: NodeId,
    /// The IS-IS metric advertised in both directions (SPB requires symmetric
    /// metrics). Clamped to ≥ 1 by `isis-spf`.
    metric: u24 = 10,
};

/// The most routers one LAN segment may have (a comptime bound on the per-node
/// view arrays; real LANs are larger, the harness needs a handful).
pub const max_lan_members = 8;

/// One router attached to a LAN.
pub const LanMember = struct {
    node: NodeId,
    /// The LAN priority this router advertises (DIS election, ISO 10589 §8.4.5).
    priority: u7 = 64,
    /// The router's MAC on the LAN — the election's tie-break. Default: a
    /// locally administered address derived from the node number, so a higher
    /// node number wins a priority tie.
    snpa: ?[6]u8 = null,
};

/// A broadcast segment: a set of routers that see each other's frames. See
/// SPEC §12 for how it is modelled on `netsim`'s point-to-point links.
pub const Lan = struct {
    members: []const LanMember,
    /// The metric every member advertises toward the pseudonode (the
    /// pseudonode's own arcs back cost 0).
    metric: u24 = 10,
    /// The medium between every pair of members; `null` = `Options.link`.
    /// Individual member pairs are overridden through `Options.link_overrides`.
    link: ?netsim.LinkConfig = null,
};

/// A small fabric: how many nodes, the weighted point-to-point adjacency list,
/// and (optionally) LAN segments. A pair of nodes may be connected by at most
/// one of {an edge, one LAN} — asserted at `init`.
pub const Topology = struct {
    node_count: u32,
    edges: []const Edge,
    lans: []const Lan = &.{},
};

/// The result of `runToConvergence`. F5: this used to collapse three distinct
/// causes into one `.step_cap_exceeded` value ("invariant violated", "event
/// cap hit", "did not quiesce") — reported to the caller under a name that
/// says only "needed more steps", even for a genuine safety violation. Split
/// so a caller (and a test) can tell them apart without also having to check
/// `violation`.
pub const Outcome = enum {
    /// The fabric reached a quiesced steady state within the step cap (no SRM/SSN
    /// flag set anywhere). Inspect `lsdbsAgree`/`routes` for the resulting state.
    converged,
    /// `check`'s per-event safety invariant tripped during the run. See
    /// `violation` for the specific error.
    safety_violated,
    /// The hard event-count ceiling (`Case.max_events_cap`) was hit before the
    /// fabric quiesced — a runaway/non-terminating condition, not a mere
    /// under-convergence within the simulated-time horizon.
    event_cap_exceeded,
    /// The simulated-time horizon (`max_steps`) elapsed with SRM/SSN still set
    /// somewhere — simple non-quiescence, no safety invariant tripped and the
    /// event-count ceiling was not reached.
    not_quiescent,
};

// ── timing knobs (abstract netsim ticks) ─────────────────────────────────────

const link_latency: Time = 2;
/// Delay from an onStart / a receive to the flooding poll that drains the flags.
const poll_delay: Time = 1;
/// Larger than any run horizon: since the medium is lossless every flooded LSP is
/// acknowledged (SRM cleared) long before this fires, so retransmission is inert.
/// This makes flooding purely event-driven — the onMessage-armed poll is the sole
/// drain path, which is exactly what the positive control breaks.
const min_lsp_interval: Time = 10_000_000_000;
/// Larger than any run horizon: exactly one (initial) CSNP per circuit fires;
/// convergence is proven by SRM/SSN flooding, with the one CSNP exercising the
/// SNP reconcile path. No periodic CSNP churn to spoil the quiescence proof.
const csnp_interval: Time = 1_000_000_000;
/// Remaining Lifetime stamped into every originated LSP. The harness never
/// `tick`s the LSDBs, so nothing ages; this only has to stay non-zero.
const lsp_lifetime: u16 = 65_535;

/// The most circuits (point-to-point plus LAN) one node may have.
const max_circuits = 256;

const timer_poll: u64 = 0;
/// "This node cold-restarted": drop its LSDB and its flooding state and
/// re-originate (see `Fabric.restart`).
const timer_restart: u64 = 1;
/// "Age this node's LSDB now" (`Options.aging`): `tick` the database, refresh the
/// node's own LSP if it is due, and re-arm.
const timer_age: u64 = 2;
/// "Run this node's adjacency timers" (`Options.adjacency`): hold-timer
/// expiry and the periodic hellos.
const timer_hello: u64 = 3;
/// "Retire this node gracefully now" (`Fabric.shutdown`).
const timer_shutdown: u64 = 4;
/// End of a sequence-exhaustion wait (§7.3.16.1): restart at sequence 1.
const timer_resume: u64 = 5;
/// Ticks between a graceful shutdown's purges and its links going down.
pub const shutdown_grace: Time = 10;
/// Failure-reaction timer ids start here (distinct from `timer_poll`); the
/// failure index is added on.
const fail_timer_base: u64 = 1 << 32;
/// LAN-event timer ids (a member's priority change, a member declared dead)
/// start here; the index into `Fabric.lan_run` is added on.
const lan_timer_base: u64 = 1 << 40;

// ── per-node state ───────────────────────────────────────────────────────────

const Neighbour = struct {
    /// The netsim node on the other end of this circuit.
    node: NodeId,
    metric: u24,
};

/// One node's attachment to one LAN: its view of the segment and its DIS state.
/// The LAN circuit's `iface` follows the point-to-point ones.
const LanCircuit = struct {
    /// Index into `Fabric.lans`; the pseudonode id is `lan + 1`.
    lan: u16,
    iface: u8,
    /// This node's slot among the LAN's members.
    slot: u8,
    /// This node's view of which members are alive and of their priorities. There
    /// is no hello exchange (SPEC §8), so the view changes only through the
    /// scheduled LAN events.
    alive: [max_lan_members]bool,
    prio: [max_lan_members]u7,
    election: isis_dis.Election,
    /// Whether this node is the DIS in its own view, and the DIS's slot.
    is_dis: bool = false,
    dis_slot: u8 = 0,
    /// This node currently originates the LAN's pseudonode LSP.
    pn_live: bool = false,
    /// Sequence number of the pseudonode LSP (kept across a resignation, so a
    /// later re-election lands above the purge it left behind).
    pn_seq: u32 = 0,
};

const NodeState = struct {
    system_id: SystemId,
    /// One entry per point-to-point circuit; the circuit index is the array
    /// index and is the `iface` used throughout the isis stack.
    neighbours: []Neighbour,
    /// One entry per LAN this node is on; its `iface` is `neighbours.len + k`.
    lan_circuits: []LanCircuit,
    /// Per-circuit (P2P and LAN) "this link has failed" flag, mutated during a
    /// run by the failure-reaction timer. Reset to all-false each drive. A LAN
    /// circuit never fails.
    link_failed: []bool,
    lsdb: isis_lsdb.Lsdb,
    sched: isis_flood.Scheduler,
    /// `Options.adjacency`: one adjacency machine per point-to-point circuit.
    adjs: []isis_adj.Adjacency = &.{},
    /// Time of the flooding poll armed for this node, if any (`setPoll`).
    poll_due: ?Time = null,
    /// Sequence number of this node's own LSP; bumped on each (re-)origination.
    seq: u32,
    /// The keys this node signs with (`[0]`) and verifies against; empty = no authentication.
    auth_keys: []const isis.auth.Key = &.{},

    /// First TLV of an LSP this node originates: the Authentication TLV for
    /// `auth_keys[0]` (digest still to be filled by `finishLsp`), if keyed.
    fn addAuth(ns: *const NodeState, t: *isis.tlv.Builder) !void {
        if (ns.auth_keys.len != 0) try isis.auth.addPlaceholder(t, ns.auth_keys[0]);
    }

    /// Finish and checksum-stamp an LSP built in `buf`, then sign it when keyed
    /// (the signature re-stamps the checksum, which covers it).
    fn finishLsp(ns: *const NodeState, b: *isis.pdu.LspBuilder, buf: []u8) ![]const u8 {
        const wire = b.finishStamped();
        if (ns.auth_keys.len == 0) return wire;
        try isis.auth.sign(buf[0..wire.len], ns.auth_keys[0]);
        return buf[0..wire.len];
    }

    fn ifaceCount(ns: *const NodeState) usize {
        return ns.neighbours.len + ns.lan_circuits.len;
    }

    fn lanByIface(ns: *NodeState, iface: u8) ?*LanCircuit {
        if (iface < ns.neighbours.len) return null;
        return &ns.lan_circuits[iface - ns.neighbours.len];
    }
};

/// One LAN's static description with the defaults resolved.
const LanState = struct {
    members: [max_lan_members]LanMember,
    count: u8,
    metric: u24,
    link: ?netsim.LinkConfig,

    fn slotOf(l: *const LanState, node: NodeId) ?u8 {
        for (l.members[0..l.count], 0..) |m, i| {
            if (m.node == node) return @intCast(i);
        }
        return null;
    }
};

/// A scheduled change on one LAN, seen by every member at `time`.
const LanEvent = struct {
    time: Time,
    lan: u16,
    /// The member (slot) concerned.
    slot: u8,
    kind: union(enum) { priority: u7, down },
};

const Failure = struct { time: Time, a: NodeId, b: NodeId };

/// How the run is configured beyond the topology. The defaults reproduce the
/// original harness exactly — a **perfect** medium with retransmission switched
/// off — so every pre-existing test is unaffected. The wave-2 audit's HIGH
/// finding was that this was the *only* configuration ever exercised, i.e. the
/// one condition under which IS-IS flooding is trivially correct.
pub const Options = struct {
    /// The per-link medium handed to `netsim`. `netsim` models loss,
    /// duplication, reordering and jitter on every link; turning them on is
    /// what makes the flooding result mean something.
    link: netsim.LinkConfig = .{ .latency = link_latency },
    /// `isis-flood`'s minimum LSP transmission interval — the **retransmit**
    /// timer. The default is larger than any run horizon, so retransmission is
    /// inert; that is only sound on a lossless medium. Any run with
    /// `link.loss_permille > 0` (or a `drop_once` fault) MUST lower this, or a
    /// dropped LSP is never resent and the fabric provably cannot converge.
    retransmit_interval: Time = min_lsp_interval,
    /// `isis-flood`'s periodic CSNP interval. Lowering it turns the
    /// database-summary resync path from a single startup event into a live
    /// repair mechanism — which is what actually recovers a database after
    /// loss.
    csnp_interval: Time = csnp_interval,
    /// The hard event-count ceiling handed to `netsim.Case.max_events_cap`. A
    /// ≤6-node fabric processes a few hundred events, so the default is three
    /// orders of magnitude of headroom and bounds memory against a
    /// non-terminating bug rather than against a slow run.
    ///
    /// It is an option, not a constant, so that `.event_cap_exceeded` is
    /// reachable from a test at all: with the default no scenario here comes
    /// near it, and `runToConvergence`'s documented precedence over
    /// `.not_quiescent` — a runaway is a different diagnosis from mere
    /// under-convergence — was consequently pinned by nothing.
    max_events_cap: u64 = 200_000,
    /// Per-link overrides of `link`: the impairments of one specific undirected
    /// link (both directions), everything else keeping `link`. Every entry must
    /// name an existing edge (asserted at `init`, so a typo cannot be a silently
    /// perfect link).
    link_overrides: []const LinkOverride = &.{},
    /// LSP aging, refresh and purge in the run (SPEC §11). `null` (the default)
    /// is the original harness: lifetimes stamped high and never `tick`ed, so
    /// nothing ages.
    aging: ?Aging = null,
    /// How long after a LAN member crashes its peers declare it dead — the
    /// hello holding time the harness does not simulate (SPEC §12). Only used
    /// for a `Fabric.crash` of a LAN member.
    lan_hold_time: Time = 30,
    /// `false` is the negative control of the LAN path: the DIS never transmits a
    /// CSNP on a LAN circuit, so a database summary can no longer repair loss.
    lan_csnp: bool = true,
    /// Run the `isis-adj` point-to-point adjacency machine on every circuit
    /// (SPEC §14): a circuit carries no LSP, SNP or neighbour entry until its
    /// adjacency is Up, and a severed link is noticed when the hold timer runs
    /// out instead of by a scheduled re-origination. `null` (the default) is
    /// the harness where a netsim link IS the adjacency.
    adjacency: ?AdjOptions = null,
    /// IS-IS authentication (RFC 5304 / RFC 5310) on every circuit: every node
    /// signs what it originates (LSPs, pseudonode LSPs, purges) and its CSNPs/
    /// PSNPs with `keys[0]` and its `isis-lsdb` verifies what it receives.
    /// `null` (the default) is the unauthenticated fabric, byte for byte.
    auth: ?Auth = null,
};

/// See `Options.adjacency`.
pub const AdjOptions = struct {
    /// Hello cadence and timer granularity, in netsim ticks.
    hello_interval: Time = 10,
    /// The holding time advertised is `hello_interval * hold_multiplier`.
    hold_multiplier: u16 = 3,
};

/// See `Options.auth`.
pub const Auth = struct {
    keys: []const isis.auth.Key,
    /// Sign and verify CSNP/PSNP too (`isis-lsdb`'s and `isis-flood`'s
    /// `auth_snp`); `false` is an FRR-default fabric where only LSPs are keyed.
    auth_snp: bool = true,
    /// Negative control: this node is configured with other keys, so it and
    /// every neighbour refuse each other's PDUs (the harness has no hellos —
    /// SPEC §8 — so "adjacency refused" shows as refused LSPs/SNPs: the node
    /// stays isolated). `null` = a correctly keyed fabric.
    mismatched: ?Mismatched = null,

    pub const Mismatched = struct { node: NodeId, keys: []const isis.auth.Key };
};

/// One link's medium, replacing `Options.link` for the undirected edge `a`-`b`.
pub const LinkOverride = struct {
    a: NodeId,
    b: NodeId,
    link: netsim.LinkConfig,
};

/// LSP aging in the simulated run. One netsim tick stands for one second of
/// protocol time, so the defaults are ISO/IEC 10589's own numbers — MaxAge 1200,
/// `maximumLSPGenerationInterval` 900 (refresh when 300 remain), ZeroAgeLifetime
/// 60 — and it is the *network* that is scaled: a link takes 2 ticks (2 s, not
/// milliseconds), which only makes every race in the aging path easier to hit.
pub const Aging = struct {
    /// Remaining Lifetime (MaxAge) stamped into every originated LSP.
    lifetime: u16 = 1200,
    /// The originator re-originates its LSP once its Remaining Lifetime has fallen
    /// to this (`isis-lsdb`'s `refresh_threshold`). Must be below `lifetime`.
    refresh_threshold: u16 = 300,
    /// ZeroAgeLifetime: how long a purge is held (and flooded) before removal.
    zero_age_lifetime: u16 = 60,
    /// The period of each node's aging timer (`Lsdb.tick`). Refresh happens on the
    /// first tick at or after the threshold, so this is the refresh granularity;
    /// it must be shorter than `zero_age_lifetime` or a purge could enter and
    /// leave the database between two ticks.
    tick_interval: Time = 10,
    /// `false` is the negative control: a node never re-originates because its
    /// LSP is ageing (nor because a neighbour challenged it), so every LSP must
    /// eventually be purged by the rest of the fabric — which proves the aging
    /// path is live rather than merely never triggered.
    refresh: bool = true,
};

/// Counters for the last `runToConvergence`. Everything measured by the
/// `MEASURED:` tests comes from here.
pub const Stats = struct {
    /// PDUs handed to the medium (`sim.send`), by kind.
    lsp_tx: u64 = 0,
    snp_tx: u64 = 0,
    /// From the netsim event log: deliveries, drops (probabilistic loss, a
    /// `drop_once`, and messages arriving over a severed link or at a crashed
    /// node — all are `drop` in the log) and duplicate copies injected.
    net_delivered: u64 = 0,
    net_dropped: u64 = 0,
    net_duplicated: u64 = 0,
    /// The simulated time of the last event that changed any LSDB (an LSP stored
    /// anywhere, or originated) — the convergence time of the run.
    last_change: Time = 0,
    /// Aging: own-LSP refreshes, purges entered by aging, purges removed after
    /// ZeroAgeLifetime — summed over all nodes.
    refreshes: u64 = 0,
    purges_entered: u64 = 0,
    purges_removed: u64 = 0,
    /// Nodes that ran out of sequence numbers (§7.3.16.1) and went silent.
    sequence_exhaustions: u64 = 0,
    /// PDUs a node's `isis-lsdb` refused for authentication (`Options.auth`):
    /// LSPs and SNPs with a missing or wrong #10.
    auth_refused: u64 = 0,
    /// `Options.adjacency`: hellos handed to the medium, and adjacencies that
    /// reached Up / left Up (summed over all nodes).
    hello_tx: u64 = 0,
    adj_up: u64 = 0,
    adj_down: u64 = 0,
};

// ── the Fabric (the Protocol context) ────────────────────────────────────────

/// A small IS-IS/SPB fabric and the state to run it through netsim. Single-owner;
/// build with `init`, drive with `runToConvergence`, tear down with `deinit`.
pub const Fabric = struct {
    gpa: Allocator,
    nodes: []NodeState,
    seed: u64,
    opts: Options = .{},
    failures: std.ArrayListUnmanaged(Failure) = .empty,
    /// Extra one-shot / partition fault events merged into the trace built by
    /// `runToConvergence`, on top of the `link_down` pairs `failures` produces.
    /// `netsim` has always supported these; nothing used to add any.
    extra_faults: std.ArrayListUnmanaged(netsim.FaultEvent) = .empty,
    /// The current run's time horizon (`until`), so a hook never arms a timer
    /// past the end of the run. Set by `runToConvergence`.
    horizon: Time = 0,
    /// Positive control: when true, `onMessage` inserts the LSP but does NOT arm
    /// the drain poll, so SRM is never flooded onward and far nodes stay ignorant
    /// — deliberately breaks convergence (a permanent test flips it on).
    broken_no_drain: bool = false,

    /// Per-(node, originator) high-water mark of the stored sequence number,
    /// `nodes.len * nodes.len` entries indexed `node * n + origin`. Zero means
    /// "never seen". Maintained by `check` after every event so a *transient*
    /// regression — one that self-heals before the run ends and is therefore
    /// invisible to every end-of-run assertion — is still caught.
    seen_seq: []u32,

    /// The first safety-invariant `check` raised during the last run, or null.
    /// Recorded here as well as inside netsim as the specific error behind a
    /// `.safety_violated` outcome (`Outcome` distinguishes it from an event-cap
    /// hit or simple non-quiescence — see there).
    violation: ?anyerror = null,

    /// Positive control for the LSDB-count tripwire: originate this many extra
    /// LSP fragments (LSP-numbers 1..n) alongside the real LSP-number 0. Every
    /// fragment is a distinct LSP-ID, so each node's database grows past the
    /// "exactly one LSP per originator" bound that `check` asserts. Zero (the
    /// default) is the normal, correct fabric.
    extra_fragments: u8 = 0,

    /// Positive control for the sequence-monotonicity invariant: the first time
    /// this node receives a message while already holding ≥ 2 LSPs, its whole
    /// LSDB is dropped and re-initialised — the shape of a store that loses
    /// entries. `null` (the default) is the normal fabric.
    broken_wipe_node: ?NodeId = null,
    wipe_done: bool = false,

    /// A scheduled **cold restart**: at `time`, `node` loses its whole LSDB and
    /// its flooding state and re-originates its own LSP (see `coldRestart`).
    ///
    /// This is the one divergence a point-to-point fabric cannot repair by
    /// retransmission, and therefore the only way to measure the CSNP resync
    /// path at all. On P2P, `isis-lsdb` clears SRM only when the neighbour has
    /// demonstrably got the LSP (a PSNP ack, or a summary that compares
    /// `.same`), so *every* undelivered LSP leaves SRM set at the sender and the
    /// retransmit timer alone repairs it — a CSNP can only ever re-set an SRM
    /// that is already set. After a restart the opposite holds: the neighbours
    /// were acked long ago, hold no SRM toward the restarted node, and nothing
    /// but a database summary can discover that it is missing anything.
    restart: ?struct { node: NodeId, time: Time } = null,

    /// A scheduled **crash**: at `time`, netsim stops `node` (`crash_node`) — no
    /// message is delivered to it, no timer fires, and it never comes back. The
    /// neighbours are NOT told (there is no hello / hold timer here, SPEC §8), so
    /// the only thing that can remove the dead node's LSP from the fabric is
    /// aging: this is what makes the MaxAge purge path observable.
    crash: ?struct { node: NodeId, time: Time } = null,
    /// The crashed node comes back at this time (netsim `restart_node`) with its
    /// whole control-plane state lost: empty database, adjacencies down, its own
    /// LSP originated at sequence 1 and raised above the copy its neighbours still
    /// hold when they challenge it (ISO 10589 §7.3.16.1). SPEC §15.
    restart_crashed: ?Time = null,
    /// A graceful shutdown: at `time` the node purges its own LSP (and its
    /// pseudonode LSPs), floods the purges and stops originating; `shutdown_grace`
    /// ticks later its links go down. SPEC §15.
    shutdown: ?struct { node: NodeId, time: Time } = null,
    /// Per node: it has been gracefully retired (originates nothing), or was
    /// restarted after a crash.
    retired: []bool = &.{},
    rebooted: []bool = &.{},
    /// Per node: its own LSP's sequence-number space is exhausted and it is
    /// waiting out MaxAge + ZeroAgeLifetime (ISO 10589 §7.3.16.1, SPEC §15): it is
    /// silent, like a crashed node, until `resume_due`, then restarts at sequence 1.
    dormant: []bool = &.{},
    resume_due: []Time = &.{},
    /// The `timer_resume` of the current wait has been set.
    resume_armed: []bool = &.{},
    /// Negative control: the length of the sequence-exhaustion wait, instead of
    /// MaxAge + ZeroAgeLifetime + one aging tick. A node that restarts before
    /// the stale copies of its LSP have aged out is challenged by them and
    /// exhausts again (`Stats.sequence_exhaustions`).
    exhaustion_wait: ?Time = null,
    /// Scenario knob: `node`'s own LSP starts counting at `sequence`, so its
    /// first origination is `sequence + 1` (ISO 10589 §7.3.16.1 needs 2^32 real
    /// originations otherwise). Applied at the node's first start only.
    preset_sequence: ?struct { node: NodeId, sequence: u32 } = null,

    /// Counters of the last run (see `Stats`); zeroed at the top of every drive.
    stats: Stats = .{},
    /// The netsim event log of the last run, kept so a test can ask a question the
    /// counters do not answer (`dropsBetween`).
    last_log: netsim.Log = .{},

    /// Per-(node, originator): the last stored copy was a purge. The only way an
    /// LSP a node holds may disappear when aging is on is to be purged first.
    seen_purge: []bool,

    /// Positive control for the SNP path: when true, `onMessage` drops every
    /// CSNP and PSNP, so `reconcileCsnp`/`reconcilePsnp` never run. Flooding
    /// (LSP + SRM + retransmit) is untouched. Every lossy test in this module
    /// repaired itself by retransmission, so the SNP path had no control of its
    /// own and no test would have noticed it doing nothing.
    ignore_snp: bool = false,

    /// The LAN segments (SPEC §12), resolved from `Topology.lans`.
    lans: []LanState,
    /// Extra per-LAN capacity every LSDB is given for pseudonode LSPs (one per
    /// potential DIS — an old one may still be held next to its successor).
    lsdb_capacity: u32,
    /// LAN events registered by the caller (`setLanPriorityAt`).
    lan_events: std.ArrayListUnmanaged(LanEvent) = .empty,
    /// The events of the current run: the caller's plus, for a crashed LAN
    /// member, the "declared dead" event `lan_hold_time` after the crash.
    lan_run: std.ArrayListUnmanaged(LanEvent) = .empty,
    /// Whether a run's `check` has to consider more than `nodes.len` LSPs: the
    /// bound on one LSDB's size (`nodes.len` + every possible pseudonode LSP).
    count_bound: usize,
    /// `check`'s per-(node, LAN, DIS-node) sequence high-water mark and
    /// last-was-a-purge flag for pseudonode LSPs, `nodes × lans × nodes` entries.
    seen_pn_seq: []u32,
    seen_pn_purge: []bool,

    // The LAN circuits of the last `runToConvergence` that were DIS at the end
    // are read through `disOf`/`isDis`.

    pub const InitError = Allocator.Error || error{ InvalidTopology, InvalidOptions };

    /// The rules of `initWithOptions`; reads only, allocates nothing.
    fn validate(topo: Topology, opts: Options) error{ InvalidTopology, InvalidOptions }!void {
        const n = topo.node_count;
        if (n > std.math.maxInt(u16) or topo.lans.len > 254) return error.InvalidTopology;
        for (topo.edges) |e| {
            if (e.a >= n or e.b >= n or e.a == e.b) return error.InvalidTopology;
        }
        for (topo.lans, 0..) |l, li| {
            if (l.members.len == 0 or l.members.len > max_lan_members) return error.InvalidTopology;
            for (l.members, 0..) |m, i| {
                if (m.node >= n) return error.InvalidTopology;
                for (l.members[i + 1 ..]) |o| {
                    if (o.node == m.node) return error.InvalidTopology;
                    for (topo.edges) |e| {
                        if (joins(e.a, e.b, m.node, o.node)) return error.InvalidTopology;
                    }
                    for (topo.lans[li + 1 ..]) |l2| {
                        if (onLan(l2, m.node) and onLan(l2, o.node)) return error.InvalidTopology;
                    }
                }
            }
        }
        var node: NodeId = 0;
        while (node < n) : (node += 1) {
            var circuits: usize = 0;
            for (topo.edges) |e| {
                if (e.a == node or e.b == node) circuits += 1;
            }
            for (topo.lans) |l| {
                if (onLan(l, node)) circuits += 1;
            }
            if (circuits > isis_lsdb.max_interfaces) return error.InvalidTopology;
        }

        if (opts.aging) |a| {
            if (a.refresh_threshold >= a.lifetime) return error.InvalidOptions;
            if (a.tick_interval == 0 or a.tick_interval >= a.zero_age_lifetime) return error.InvalidOptions;
        }
        if (opts.adjacency) |a| {
            if (a.hello_interval *| a.hold_multiplier > std.math.maxInt(u16)) return error.InvalidOptions;
        }
        for (opts.link_overrides) |o| {
            var found = false;
            for (topo.edges) |e| {
                if (joins(e.a, e.b, o.a, o.b)) found = true;
            }
            for (topo.lans) |l| {
                if (o.a != o.b and onLan(l, o.a) and onLan(l, o.b)) found = true;
            }
            if (!found) return error.InvalidOptions;
        }
    }

    fn joins(a: NodeId, b: NodeId, x: NodeId, y: NodeId) bool {
        return (a == x and b == y) or (a == y and b == x);
    }

    fn onLan(l: Lan, node: NodeId) bool {
        for (l.members) |m| {
            if (m.node == node) return true;
        }
        return false;
    }

    /// `initWithOptions` with the default options.
    pub fn init(gpa: Allocator, topo: Topology, seed: u64) InitError!Fabric {
        return initWithOptions(gpa, topo, seed, .{});
    }

    /// `error.InvalidTopology` unless all of:
    ///   - `node_count <= 65535` (a system-id holds `node + 1` in two octets);
    ///   - every edge joins two different nodes below `node_count`;
    ///   - at most 254 LANs, each of 1 to `max_lan_members` distinct nodes
    ///     below `node_count`;
    ///   - no two nodes of a LAN also joined by an edge or by a second LAN;
    ///   - no node with more than `isis_lsdb.max_interfaces` circuits.
    ///
    /// `error.InvalidOptions` unless all of:
    ///   - with `aging`: `refresh_threshold < lifetime` and
    ///     `0 < tick_interval < zero_age_lifetime`;
    ///   - with `adjacency`: `hello_interval * hold_multiplier <= 65535`;
    ///   - every `link_overrides` entry names an edge or two members of a LAN.
    pub fn initWithOptions(
        gpa: Allocator,
        topo: Topology,
        seed: u64,
        opts: Options,
    ) InitError!Fabric {
        try validate(topo, opts);
        const nodes = try gpa.alloc(NodeState, topo.node_count);
        errdefer gpa.free(nodes);

        // Count each node's degree first so we can size its neighbour list.
        var initialized: usize = 0;
        errdefer for (nodes[0..initialized]) |*ns| {
            ns.lsdb.deinit();
            ns.sched.deinit();
            gpa.free(ns.neighbours);
            gpa.free(ns.lan_circuits);
            gpa.free(ns.link_failed);
            gpa.free(ns.adjs);
        };

        const lans = try gpa.alloc(LanState, topo.lans.len);
        errdefer gpa.free(lans);
        var total_members: usize = 0;
        for (topo.lans, lans) |l, *ls| {
            ls.* = .{ .members = undefined, .count = @intCast(l.members.len), .metric = l.metric, .link = l.link };
            for (l.members, 0..) |m, i| {
                var mm = m;
                if (mm.snpa == null) {
                    const v: u16 = @intCast(m.node + 1);
                    mm.snpa = .{ 0x02, 0, 0, 0, @intCast(v >> 8), @intCast(v & 0xFF) };
                }
                ls.members[i] = mm;
            }
            total_members += l.members.len;
        }
        const lsdb_capacity: u32 = topo.node_count + 8 + @as(u32, @intCast(total_members));

        for (nodes, 0..) |*ns, i| {
            const node: NodeId = @intCast(i);
            var degree: usize = 0;
            for (topo.edges) |e| {
                if (e.a == node or e.b == node) degree += 1;
            }
            var lan_count: usize = 0;
            for (topo.lans) |l| {
                for (l.members) |m| {
                    if (m.node == node) lan_count += 1;
                }
            }

            const neighbours = try gpa.alloc(Neighbour, degree);
            errdefer gpa.free(neighbours);
            var k: usize = 0;
            for (topo.edges) |e| {
                if (e.a == node) {
                    neighbours[k] = .{ .node = e.b, .metric = e.metric };
                    k += 1;
                } else if (e.b == node) {
                    neighbours[k] = .{ .node = e.a, .metric = e.metric };
                    k += 1;
                }
            }

            const lan_circuits = try gpa.alloc(LanCircuit, lan_count);
            errdefer gpa.free(lan_circuits);
            var lk: usize = 0;
            for (lans, 0..) |*ls, li| {
                const slot = ls.slotOf(node) orelse continue;
                var c: LanCircuit = .{
                    .lan = @intCast(li),
                    .iface = @intCast(degree + lk),
                    .slot = slot,
                    .alive = @splat(false),
                    .prio = @splat(0),
                    .election = undefined,
                };
                for (ls.members[0..ls.count], 0..) |m, mi| {
                    c.alive[mi] = true;
                    c.prio[mi] = m.priority;
                }
                c.election = isis_dis.Election.init(candidateOf(ls, slot, @intCast(li), c.prio[slot]));
                lan_circuits[lk] = c;
                lk += 1;
            }

            const link_failed = try gpa.alloc(bool, degree + lan_count);
            errdefer gpa.free(link_failed);
            @memset(link_failed, false);
            const adjs = try gpa.alloc(isis_adj.Adjacency, if (opts.adjacency != null) degree else 0);
            errdefer gpa.free(adjs);

            const sys = systemIdForNode(node);
            ns.* = .{
                .system_id = sys,
                .neighbours = neighbours,
                .lan_circuits = lan_circuits,
                .link_failed = link_failed,
                .adjs = adjs,
                .lsdb = undefined,
                .sched = undefined,
                .seq = 0,
                .auth_keys = keysOf(opts, node),
            };
            ns.sched = isis_flood.Scheduler.init(gpa, schedConfig(ns, opts));
            ns.lsdb = isis_lsdb.Lsdb.init(gpa, lsdbConfig(ns, lsdb_capacity, opts));
            resetAdjacencies(ns, opts);
            initialized += 1;
        }

        // Sized n×n; the `initialized`/`nodes` errdefers above still cover a
        // failure here, so no extra unwind is needed.
        const seen_seq = try gpa.alloc(u32, @as(usize, topo.node_count) * topo.node_count);
        errdefer gpa.free(seen_seq);
        @memset(seen_seq, 0);
        const seen_purge = try gpa.alloc(bool, @as(usize, topo.node_count) * topo.node_count);
        errdefer gpa.free(seen_purge);
        @memset(seen_purge, false);
        const pn_slots = @as(usize, topo.node_count) * topo.node_count * topo.lans.len;
        const seen_pn_seq = try gpa.alloc(u32, pn_slots);
        errdefer gpa.free(seen_pn_seq);
        @memset(seen_pn_seq, 0);
        const seen_pn_purge = try gpa.alloc(bool, pn_slots);
        @memset(seen_pn_purge, false);
        const retired = try gpa.alloc(bool, topo.node_count);
        errdefer gpa.free(retired);
        @memset(retired, false);
        const rebooted = try gpa.alloc(bool, topo.node_count);
        errdefer gpa.free(rebooted);
        @memset(rebooted, false);
        const dormant = try gpa.alloc(bool, topo.node_count);
        errdefer gpa.free(dormant);
        @memset(dormant, false);
        const resume_due = try gpa.alloc(Time, topo.node_count);
        errdefer gpa.free(resume_due);
        @memset(resume_due, 0);
        const resume_armed = try gpa.alloc(bool, topo.node_count);
        @memset(resume_armed, false);

        return .{
            .gpa = gpa,
            .nodes = nodes,
            .seed = seed,
            .opts = opts,
            .seen_seq = seen_seq,
            .seen_purge = seen_purge,
            .lans = lans,
            .lsdb_capacity = lsdb_capacity,
            .count_bound = topo.node_count + total_members,
            .seen_pn_seq = seen_pn_seq,
            .seen_pn_purge = seen_pn_purge,
            .retired = retired,
            .rebooted = rebooted,
            .dormant = dormant,
            .resume_due = resume_due,
            .resume_armed = resume_armed,
        };
    }

    pub fn deinit(self: *Fabric) void {
        for (self.nodes) |*ns| {
            ns.lsdb.deinit();
            ns.sched.deinit();
            self.gpa.free(ns.neighbours);
            self.gpa.free(ns.lan_circuits);
            self.gpa.free(ns.link_failed);
            self.gpa.free(ns.adjs);
        }
        self.gpa.free(self.seen_seq);
        self.gpa.free(self.seen_purge);
        self.gpa.free(self.seen_pn_seq);
        self.gpa.free(self.seen_pn_purge);
        self.gpa.free(self.retired);
        self.gpa.free(self.rebooted);
        self.gpa.free(self.dormant);
        self.gpa.free(self.resume_due);
        self.gpa.free(self.resume_armed);
        self.gpa.free(self.lans);
        self.lan_events.deinit(self.gpa);
        self.lan_run.deinit(self.gpa);
        self.gpa.free(self.nodes);
        self.last_log.deinit(self.gpa);
        self.failures.deinit(self.gpa);
        self.extra_faults.deinit(self.gpa);
        self.* = undefined;
    }

    /// The candidate a LAN member presents to the election. The pseudonode id is
    /// the same static value (`lan + 1`) for everyone — in the real protocol a
    /// neighbour's is read from its hello; the harness has no hellos.
    fn candidateOf(ls: *const LanState, slot: u8, lan: u16, prio: u7) isis_dis.Candidate {
        const m = ls.members[slot];
        return .{
            .system_id = systemIdForNode(m.node),
            .priority = prio,
            .snpa = m.snpa.?,
            .pseudonode_id = @intCast(lan + 1),
        };
    }

    /// `Options.adjacency`: a fresh machine per point-to-point circuit, every
    /// circuit counted as down until its adjacency reaches Up.
    fn resetAdjacencies(ns: *NodeState, opts: Options) void {
        const a = opts.adjacency orelse return;
        for (ns.adjs, 0..) |*adj, i| {
            adj.* = isis_adj.Adjacency.init(.{
                .system_id = ns.system_id,
                .extended_local_circuit_id = @intCast(i + 1),
                .local_circuit_id = @intCast(i + 1),
                .circuit_type = .level1,
                .holding_time = @intCast(a.hello_interval * a.hold_multiplier),
                .hello_interval = a.hello_interval,
                .auth_keys = ns.auth_keys,
            });
            ns.link_failed[i] = true;
        }
    }

    fn lsdbConfig(ns: *const NodeState, capacity: u32, opts: Options) isis_lsdb.Config {
        var bcast = isis_lsdb.InterfaceSet.empty;
        for (ns.lan_circuits) |c| bcast.set(c.iface);
        var cfg: isis_lsdb.Config = .{
            .local_system_id = ns.system_id,
            .interface_count = @intCast(ns.ifaceCount()),
            // One LSP per originator + slack (+ pseudonode LSPs); bounds the
            // store, never hit here.
            .capacity = capacity,
            .broadcast_interfaces = bcast,
            .auth_keys = ns.auth_keys,
            .auth_snp = if (opts.auth) |a| a.auth_snp else true,
        };
        if (opts.aging) |a| {
            cfg.zero_age_lifetime = a.zero_age_lifetime;
            cfg.refresh_threshold = a.refresh_threshold;
        }
        return cfg;
    }

    /// The keys `node` is configured with under `opts.auth` (none without it).
    fn keysOf(opts: Options, node: NodeId) []const isis.auth.Key {
        const a = opts.auth orelse return &.{};
        if (a.mismatched) |m| if (m.node == node) return m.keys;
        return a.keys;
    }

    fn schedConfig(ns: *const NodeState, opts: Options) isis_flood.Config {
        var bcast = isis_flood.InterfaceSet.empty;
        for (ns.lan_circuits) |c| bcast.set(c.iface);
        return .{
            .broadcast_interfaces = bcast,
            .local_system_id = ns.system_id,
            .auth_keys = ns.auth_keys,
            .auth_snp = if (opts.auth) |a| a.auth_snp else true,
            .min_lsp_transmission_interval = opts.retransmit_interval,
            .complete_snp_interval = opts.csnp_interval,
        };
    }

    // ── topology-change registration ─────────────────────────────────────────

    /// Register a link failure to inject partway through the next
    /// `runToConvergence`, at a default time comfortably after initial
    /// convergence.
    /// Retire `node` gracefully at `time`: it purges its LSPs and floods the
    /// purges, and `shutdown_grace` ticks later its links go down, which its
    /// neighbours react to like any link failure (SPEC §15).
    pub fn shutdownAt(self: *Fabric, node: NodeId, time: Time) (Allocator.Error || error{UnknownNode})!void {
        if (!self.known(node)) return error.UnknownNode;
        self.shutdown = .{ .node = node, .time = time };
        for (self.nodes[node].neighbours) |nb| try self.failLinkAt(node, nb.node, time +| shutdown_grace);
    }

    pub fn failLink(self: *Fabric, a: NodeId, b: NodeId) Allocator.Error!void {
        try self.failLinkAt(a, b, 5_000);
    }

    /// Register a link failure at an explicit simulated time.
    pub fn failLinkAt(self: *Fabric, a: NodeId, b: NodeId, time: Time) Allocator.Error!void {
        try self.failures.append(self.gpa, .{ .time = time, .a = a, .b = b });
    }

    /// Schedule `node` (a member of `lan`) to start advertising `priority` at
    /// `time`; every member re-elects at that time, so a higher priority preempts
    /// the DIS immediately (ISO 10589 §8.4.5).
    pub fn setLanPriorityAt(
        self: *Fabric,
        lan: u16,
        node: NodeId,
        priority: u7,
        time: Time,
    ) (Allocator.Error || error{ NoSuchLan, NotALanMember })!void {
        if (lan >= self.lans.len) return error.NoSuchLan;
        const slot = self.lans[lan].slotOf(node) orelse return error.NotALanMember;
        try self.lan_events.append(self.gpa, .{ .time = time, .lan = lan, .slot = slot, .kind = .{ .priority = priority } });
    }

    // ── the netsim Protocol vtable ───────────────────────────────────────────

    fn protocol(self: *Fabric) netsim.Protocol {
        return .{
            .ctx = self,
            .onStartFn = onStart,
            .onMessageFn = onMessage,
            .onTimerFn = onTimer,
            .checkFn = check,
            .resetFn = reset,
        };
    }

    fn cast(ctx: *anyopaque) *Fabric {
        return @ptrCast(@alignCast(ctx));
    }

    /// Clear every node's LSDB/scheduler/sequence/link state to the t=0 baseline
    /// so the ctx can be replayed repeatedly. Allocation-free: `deinit` frees, the
    /// re-`init`s allocate nothing.
    fn reset(ctx: *anyopaque) void {
        const self = cast(ctx);
        for (self.nodes) |*ns| {
            ns.lsdb.deinit();
            ns.lsdb = isis_lsdb.Lsdb.init(self.gpa, lsdbConfig(ns, self.lsdb_capacity, self.opts));
            ns.sched.deinit();
            ns.sched = isis_flood.Scheduler.init(self.gpa, schedConfig(ns, self.opts));
            ns.seq = 0;
            ns.poll_due = null;
            @memset(ns.link_failed, false);
            resetAdjacencies(ns, self.opts);
            for (ns.lan_circuits) |*c| self.resetLanCircuit(c);
        }
        // Per-run invariant state (netsim calls `reset` at the top of every
        // drive, so this is the run's baseline).
        @memset(self.seen_seq, 0);
        @memset(self.seen_purge, false);
        @memset(self.seen_pn_seq, 0);
        @memset(self.seen_pn_purge, false);
        self.violation = null;
        @memset(self.retired, false);
        @memset(self.rebooted, false);
        @memset(self.dormant, false);
        @memset(self.resume_armed, false);
        self.wipe_done = false;
        self.stats = .{};
    }

    /// Back to the t=0 LAN view: everyone alive at its configured priority, no
    /// DIS elected yet, no pseudonode LSP originated.
    fn resetLanCircuit(self: *Fabric, c: *LanCircuit) void {
        const ls = &self.lans[c.lan];
        for (ls.members[0..ls.count], 0..) |m, i| {
            c.alive[i] = true;
            c.prio[i] = m.priority;
        }
        c.election = isis_dis.Election.init(candidateOf(ls, c.slot, c.lan, c.prio[c.slot]));
        c.is_dis = false;
        c.dis_slot = 0;
        c.pn_live = false;
        c.pn_seq = 0;
    }

    fn onStart(ctx: *anyopaque, sim: *netsim.Sim, node: NodeId) anyerror!void {
        const self = cast(ctx);
        const now = sim.timeNow();
        // netsim starts a restarted node again: a crashed node that comes back has
        // lost its control-plane state (SPEC §15).
        const is_reboot = self.resume_armed[node] or if (self.crash) |c| c.node == node and now > c.time else false;
        if (is_reboot) {
            self.wipeState(node);
            resetAdjacencies(&self.nodes[node], self.opts);
            self.nodes[node].poll_due = null;
            self.rebooted[node] = true;
            for (self.nodes[node].lan_circuits) |*c| self.resetLanCircuit(c);
        }
        // Initial DIS election on every LAN circuit (and the pseudonode LSP of
        // the ones this node wins), before the node's own LSP names the DIS.
        for (self.nodes[node].lan_circuits) |*c| {
            _ = self.runElection(node, c, now);
            if (c.is_dis) {
                c.pn_live = true;
                try self.originatePseudonode(node, c, now);
            }
        }
        if (self.preset_sequence) |ps| if (ps.node == node and !is_reboot) {
            const ns = &self.nodes[node];
            var pbuf: [256]u8 = undefined;
            var pb = try isis.pdu.LspBuilder.init(&pbuf, .{
                .remaining_lifetime = self.stampedLifetime(),
                .lsp_id = lspIdOf(ns.system_id, 0),
                .sequence_number = ps.sequence,
                .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
            });
            try ns.addAuth(&pb.tlvs);
            _ = try ns.lsdb.insert(try ns.finishLsp(&pb, &pbuf), null, now);
        };
        try self.originate(node, now);
        if (self.opts.adjacency) |a| {
            for (self.nodes[node].adjs, 0..) |*adj, iface| {
                const eff = adj.start(now);
                try self.applyAdjEffect(sim, node, @intCast(iface), eff, now);
            }
            if (a.hello_interval <= self.horizon) try sim.setTimer(node, a.hello_interval, timer_hello);
        }
        for (self.lan_run.items, 0..) |ev, k| {
            if (ev.time > self.horizon) continue;
            for (self.nodes[node].lan_circuits) |c| {
                if (c.lan == ev.lan) try sim.setTimer(node, ev.time, lan_timer_base + k);
            }
        }
        try self.setPoll(sim, node, poll_delay);
        if (self.opts.aging) |a| {
            if (a.tick_interval <= self.horizon) try sim.setTimer(node, a.tick_interval, timer_age);
        }
        if (self.shutdown) |sd| {
            if (sd.node == node and !is_reboot and sd.time <= self.horizon) try sim.setTimer(node, sd.time, timer_shutdown);
        }
        if (is_reboot) return try self.setPoll(sim, node, poll_delay);
        // Pre-arm the failure-reaction timers for links this node terminates.
        for (self.failures.items, 0..) |f, k| {
            // With adjacencies the hold timer notices the severed link itself.
            if (self.opts.adjacency != null) break;
            if (f.a == node or f.b == node) {
                try sim.setTimer(node, f.time, fail_timer_base + k);
            }
        }
        // Pre-arm the cold restart, if this is the node that suffers one.
        if (self.restart) |r| {
            if (r.node == node and r.time <= self.horizon) try sim.setTimer(node, r.time, timer_restart);
        }
    }

    /// Drop a node's database, flooding state and invariant high-water marks.
    fn wipeState(self: *Fabric, node: NodeId) void {
        const ns = &self.nodes[node];
        const n = self.nodes.len;
        ns.lsdb.deinit();
        ns.lsdb = isis_lsdb.Lsdb.init(self.gpa, lsdbConfig(ns, self.lsdb_capacity, self.opts));
        ns.sched.deinit();
        ns.sched = isis_flood.Scheduler.init(self.gpa, schedConfig(ns, self.opts));
        // `check`'s monotonicity invariant is "no stored sequence goes backwards
        // *absent a restart*". This is the restart, and it clears the high-water
        // marks of the restarting node only — every other node's row, and this
        // node's own future, stay under the invariant.
        @memset(self.seen_seq[node * n ..][0..n], 0);
        @memset(self.seen_purge[node * n ..][0..n], false);
        const lc = self.lans.len;
        @memset(self.seen_pn_seq[node * lc * n ..][0 .. lc * n], 0);
        @memset(self.seen_pn_purge[node * lc * n ..][0 .. lc * n], false);
    }

    /// A cold restart of `node`: its link-state database and its whole flooding
    /// state (SRM/SSN, the last-sent pacing map, the CSNP cadence) are gone, and
    /// it re-originates its own LSP at a bumped sequence number — ISO/IEC 10589
    /// §7.3.16.1 forbids it from adopting the copy its neighbours still hold.
    ///
    /// Its neighbours are unaffected and, crucially, hold **no SRM** toward it:
    /// they were acked before the restart. So nothing they do on their own will
    /// re-send it anything, and the LSPs it lost come back only if a database
    /// summary discovers the divergence.
    fn coldRestart(self: *Fabric, node: NodeId, now: Time) anyerror!void {
        self.wipeState(node);
        try self.originate(node, now);
        // A DIS re-asserts its pseudonode LSP too (the sequence number lives in
        // the circuit state, which the restart does not clear — SPEC §12).
        for (self.nodes[node].lan_circuits) |*c| {
            if (c.pn_live) try self.originatePseudonode(node, c, now);
        }
    }

    fn onMessage(ctx: *anyopaque, sim: *netsim.Sim, node: NodeId, from: NodeId, payload: []const u8) anyerror!void {
        const self = cast(ctx);
        // A node waiting out sequence exhaustion hears nothing (§7.3.16.1).
        if (self.dormant[node]) return;
        const ns = &self.nodes[node];
        const iface = self.ifaceOf(node, from) orelse return; // not a known neighbour
        const lan = ns.lanByIface(iface);
        const now = sim.timeNow();

        const pdu = isis.decode(payload) catch return; // hostile/short bytes: ignore
        if (self.opts.adjacency != null and iface < ns.neighbours.len) {
            // A point-to-point circuit speaks hellos, and nothing else until its
            // adjacency is Up.
            switch (pdu) {
                .p2p_hello => {
                    const eff = ns.adjs[iface].rxHelloBytes(payload, now) catch return;
                    try self.applyAdjEffect(sim, node, iface, eff, now);
                    // A hello that changes nothing needs no flooding poll; one
                    // poll chain per message would multiply without bound.
                    if (eff.adjacency_up or eff.adjacency_down != null) try self.armPoll(sim, node);
                    return;
                },
                .lsp, .csnp, .psnp => if (ns.link_failed[iface]) return,
                else => {},
            }
        }
        switch (pdu) {
            .lsp => {
                const r = ns.lsdb.insert(payload, iface, now) catch |e| switch (e) {
                    // `Options.auth`: a missing / wrong #10 is a refused PDU, not a
                    // harness failure (the lsdb is untouched).
                    error.AuthMissing, error.AuthFailed => {
                        self.stats.auth_refused += 1;
                        return;
                    },
                    else => return e,
                };
                if (r.stored) self.stats.last_change = now;
                // A challenge to a pseudonode LSP this node originates (§7.3.16.1).
                if (r.self_challenge) |ch| {
                    if (r.lsp_id[6] != 0) {
                        if (self.challengeEnabled(node)) {
                            for (ns.lan_circuits) |*c| {
                                if (c.pn_live and r.lsp_id[6] == c.lan + 1) {
                                    c.pn_seq = @max(c.pn_seq, ch);
                                    try self.originatePseudonode(node, c, now);
                                }
                            }
                        }
                        return try self.armPoll(sim, node);
                    }
                }
                // ISO 10589 §7.3.16.1: a neighbour holds a NEWER copy of (or a
                // purge for) OUR LSP. It was refused and flagged; the owner
                // re-originates above the challenger so the fabric re-learns it.
                if (r.self_challenge) |ch| {
                    if (self.challengeEnabled(node)) {
                        ns.seq = @max(ns.seq, ch);
                        try self.originate(node, now);
                    }
                }
            },
            // The SNP positive control: drop the summary rather than reconcile
            // it, leaving flooding as the only mechanism in the fabric.
            .csnp => {
                if (self.ignore_snp) return;
                // On a LAN only the DIS's summary counts (§7.3.15.2); anyone
                // else's is not part of the protocol here.
                if (lan) |lc| {
                    if (lc.is_dis or self.lans[lc.lan].members[lc.dis_slot].node != from) return;
                }
                // Bytes form: it verifies the #10 when the lsdb is keyed.
                ns.lsdb.reconcileCsnpBytes(payload, iface, now) catch |e| switch (e) {
                    error.AuthMissing, error.AuthFailed => {
                        self.stats.auth_refused += 1;
                        return;
                    },
                    else => return,
                };
            },
            .psnp => {
                if (self.ignore_snp) return;
                // On a LAN a PSNP is a request / ack to the DIS; other members
                // hear it (it is multicast) and ignore it.
                if (lan) |lc| {
                    if (!lc.is_dis) return;
                }
                ns.lsdb.reconcilePsnpBytes(payload, iface, now) catch |e| switch (e) {
                    error.AuthMissing, error.AuthFailed => {
                        self.stats.auth_refused += 1;
                        return;
                    },
                    else => return,
                };
            },
            else => return,
        }

        // Positive control for `check`'s monotonicity invariant: drop this
        // node's whole database once it has learned something. Nothing in the
        // end-of-run assertions would notice (the fabric re-floods and
        // re-converges); only a per-event hook can.
        if (self.broken_wipe_node) |wn| {
            if (!self.wipe_done and node == wn and ns.lsdb.count() >= 2) {
                self.wipe_done = true;
                ns.lsdb.deinit();
                ns.lsdb = isis_lsdb.Lsdb.init(self.gpa, lsdbConfig(ns, self.lsdb_capacity, self.opts));
            }
        }

        try self.armPoll(sim, node);
    }

    /// Act on what an adjacency machine returned: send its hello, count an
    /// authentication refusal, and on a state change re-originate the node's LSP
    /// (the circuit's neighbour appears or disappears) and let flooding resume.
    fn applyAdjEffect(self: *Fabric, sim: *netsim.Sim, node: NodeId, iface: u8, eff: isis_adj.Effect, now: Time) anyerror!void {
        const ns = &self.nodes[node];
        if (eff.rejected) |r| switch (r) {
            .auth_missing, .auth_failed => self.stats.auth_refused += 1,
            else => {},
        };
        if (eff.send_hello) |hf| {
            var buf: [256]u8 = undefined;
            const bytes = try isis_adj.buildHello(&buf, hf);
            self.stats.hello_tx += 1;
            try sim.send(node, ns.neighbours[iface].node, bytes);
        }
        if (eff.adjacency_up) {
            ns.link_failed[iface] = false;
            self.stats.adj_up += 1;
            try self.originate(node, now);
        }
        if (eff.adjacency_down != null) {
            ns.link_failed[iface] = true;
            self.stats.adj_down += 1;
            try self.originate(node, now);
        }
    }

    /// Arm a flooding poll `delay` ticks from now unless one is already armed for
    /// that time or earlier: every message used to start its own poll chain, and
    /// the chains never merged (each re-arms itself while work remains), so a run
    /// with many messages ended with thousands of them.
    fn setPoll(self: *Fabric, sim: *netsim.Sim, node: NodeId, delay: Time) anyerror!void {
        const due = sim.timeNow() +| delay;
        const ns = &self.nodes[node];
        if (ns.poll_due) |d| {
            if (d >= sim.timeNow() and d <= due) return;
        }
        ns.poll_due = due;
        try sim.setTimer(node, delay, timer_poll);
    }

    /// Does `node` answer a neighbour's newer copy of its own LSP by
    /// re-originating above it? With aging on that is `Aging.refresh`; a node
    /// that restarted after a crash (SPEC §15) always does, it is how it learns
    /// the sequence number it must exceed.
    fn challengeEnabled(self: *const Fabric, node: NodeId) bool {
        if (self.rebooted[node]) return true;
        const a = self.opts.aging orelse return false;
        return a.refresh;
    }

    fn armPoll(self: *Fabric, sim: *netsim.Sim, node: NodeId) anyerror!void {
        // Positive control: skipping this arm leaves SRM/SSN undrained forever.
        if (self.broken_no_drain) return;
        try self.setPoll(sim, node, poll_delay);
    }

    fn onTimer(ctx: *anyopaque, sim: *netsim.Sim, node: NodeId, timer_id: u64) anyerror!void {
        const self = cast(ctx);
        const now = sim.timeNow();
        if (self.dormant[node]) {
            // Silent: only the end of the wait is acted on; every other timer chain
            // (poll, aging, hellos) lapses and is re-armed by the restart.
            try self.armResume(sim, node, now);
            if (timer_id != timer_resume) return;
        }
        if (timer_id == timer_poll) {
            // Only the poll `setPoll` armed runs; a stale one (armed before a
            // restart, or a duplicate at the same time) must not start a chain.
            const due = self.nodes[node].poll_due orelse return;
            if (due != now) return;
            self.nodes[node].poll_due = null;
        }
        if (timer_id == timer_shutdown) {
            self.retired[node] = true;
            const ns = &self.nodes[node];
            var scratch: [isis_lsdb.generate.min_buffer_size]u8 = undefined;
            _ = try isis_lsdb.generate.purgeFragments(&ns.lsdb, 0, false, 0, now, &scratch);
            for (ns.lan_circuits) |*c| {
                if (!c.pn_live) continue;
                c.pn_live = false;
                try self.purgePseudonode(node, c, now);
            }
            self.stats.last_change = now;
        }

        if (timer_id >= lan_timer_base) {
            try self.onLanEvent(node, self.lan_run.items[@intCast(timer_id - lan_timer_base)], now);
        } else if (timer_id == timer_restart) {
            try self.coldRestart(node, now);
        } else if (timer_id == timer_resume) {
            // End of the wait: a cold start (SPEC §15) from an empty database, at
            // sequence 1. Every copy of the old LSP has aged out of the fabric.
            self.dormant[node] = false;
            self.stats.last_change = now;
            try onStart(ctx, sim, node);
            self.resume_armed[node] = false;
            return;
        } else if (timer_id == timer_age) {
            try self.ageNode(sim, node, now);
        } else if (timer_id == timer_hello) {
            const a = self.opts.adjacency.?;
            for (self.nodes[node].adjs, 0..) |*adj, iface| {
                try self.applyAdjEffect(sim, node, @intCast(iface), adj.tick(now), now);
            }
            if (now +| a.hello_interval <= self.horizon) try sim.setTimer(node, a.hello_interval, timer_hello);
        } else if (timer_id >= fail_timer_base) {
            const ns = &self.nodes[node];
            // `timer_id` is `u64` because `fail_timer_base = 1 << 32` is used
            // as a tag bit to distinguish this timer class from `timer_poll`/
            // `timer_restart`, but the recovered index `k` is bounded by
            // `self.failures.items.len` — a scenario-authored list of link
            // failures this same process appended via `failLinkAt`, never an
            // externally supplied count. It cannot reach anywhere near
            // `usize`'s range on any host without first exhausting memory to
            // grow `failures` that large, so the cast is safe; not a checked
            // boundary that can plausibly fail at runtime.
            const k: usize = @intCast(timer_id - fail_timer_base);
            const f = self.failures.items[k];
            const other = if (f.a == node) f.b else f.a;
            if (self.ifaceOf(node, other)) |iface| ns.link_failed[iface] = true;
            // Re-originate without the lost neighbour, at a higher sequence.
            try self.originate(node, now);
        }
        try self.pollAndSend(sim, node, now);
    }

    /// One aging pass for `node` (`Options.aging`): advance its LSDB to `now`
    /// (`Lsdb.tick` — ages every stored LSP, purges a non-self one whose Remaining
    /// Lifetime reached zero and floods the purge, removes a purge after
    /// ZeroAgeLifetime), then — ISO 10589 §7.3.16.4 — re-originate the node's OWN
    /// LSP at a bumped sequence number if `tick` flagged it for refresh, and re-arm.
    fn ageNode(self: *Fabric, sim: *netsim.Sim, node: NodeId, now: Time) anyerror!void {
        const a = self.opts.aging.?;
        const ns = &self.nodes[node];
        const rep = ns.lsdb.tick(now);
        self.stats.purges_entered += rep.entered_purge;
        self.stats.purges_removed += rep.removed;
        const own = lspIdOf(ns.system_id, 0);
        if (a.refresh and ns.lsdb.refreshPending(own)) {
            // A challenge (a neighbour's newer copy) also sets `refresh_pending`;
            // land above it, not merely above our own last sequence number.
            if (ns.lsdb.get(own, now)) |v| ns.seq = @max(ns.seq, v.challenge_sequence);
            try self.originate(node, now);
            self.stats.refreshes += 1;
        }
        // The pseudonode LSPs this node originates age and refresh like its own.
        if (a.refresh) {
            for (ns.lan_circuits) |*c| {
                if (!c.pn_live) continue;
                const id = self.pseudonodeId(node, c.lan);
                if (ns.lsdb.refreshPending(id)) {
                    if (ns.lsdb.get(id, now)) |v| c.pn_seq = @max(c.pn_seq, v.challenge_sequence);
                    try self.originatePseudonode(node, c, now);
                    self.stats.refreshes += 1;
                }
            }
        }
        if (now +| a.tick_interval <= self.horizon) try sim.setTimer(node, a.tick_interval, timer_age);
    }

    // ── LAN: DIS election, pseudonode LSP, LAN events ────────────────────────

    /// The LSP-ID of the pseudonode LSP that `dis_node` originates for `lan`.
    fn pseudonodeId(self: *const Fabric, dis_node: NodeId, lan: u16) isis_lsdb.LspId {
        _ = self;
        const sys = systemIdForNode(dis_node);
        return .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], @intCast(lan + 1), 0 };
    }

    /// Recompute the DIS of one LAN circuit over this node's view of the segment
    /// (`isis-dis`). Returns whether the elected DIS changed.
    fn runElection(self: *Fabric, node: NodeId, c: *LanCircuit, now: Time) bool {
        const ls = &self.lans[c.lan];
        var cands: [max_lan_members]isis_dis.Candidate = undefined;
        var n: usize = 0;
        for (ls.members[0..ls.count], 0..) |_, i| {
            if (i == c.slot or !c.alive[i]) continue;
            cands[n] = candidateOf(ls, @intCast(i), c.lan, c.prio[i]);
            n += 1;
        }
        c.election.local.priority = c.prio[c.slot];
        const eff = c.election.recompute(cands[0..n], now);
        c.is_dis = eff.result.is_local_dis;
        self.nodes[node].sched.setDis(c.iface, c.is_dis);
        for (ls.members[0..ls.count], 0..) |m, i| {
            if (std.mem.eql(u8, &systemIdForNode(m.node), &eff.result.dis_system_id)) c.dis_slot = @intCast(i);
        }
        return eff.change != null;
    }

    /// One scheduled LAN event, as seen by `node` (a member of that LAN): update
    /// the view, re-elect, and act on the outcome — resign (purge the pseudonode
    /// LSP), become DIS (originate it), and re-originate the node's own LSP when
    /// the DIS it names changed.
    fn onLanEvent(self: *Fabric, node: NodeId, ev: LanEvent, now: Time) anyerror!void {
        const ns = &self.nodes[node];
        for (ns.lan_circuits) |*c| {
            if (c.lan != ev.lan) continue;
            var membership_changed = false;
            switch (ev.kind) {
                .priority => |p| c.prio[ev.slot] = p,
                .down => {
                    membership_changed = c.alive[ev.slot];
                    c.alive[ev.slot] = false;
                },
            }
            const changed = self.runElection(node, c, now);
            if (c.pn_live and !c.is_dis) {
                c.pn_live = false;
                try self.purgePseudonode(node, c, now);
            } else if (c.is_dis and !c.pn_live) {
                c.pn_live = true;
                try self.originatePseudonode(node, c, now);
            } else if (c.is_dis and membership_changed) {
                try self.originatePseudonode(node, c, now);
            }
            if (changed) try self.originate(node, now);
        }
    }

    /// (Re-)originate the pseudonode LSP of `c`'s LAN: every member this node
    /// believes alive (itself included) at metric 0, ISO 10589 §7.2.5.
    fn originatePseudonode(self: *Fabric, node: NodeId, c: *LanCircuit, now: Time) anyerror!void {
        if (self.retired[node]) return;
        const ns = &self.nodes[node];
        const ls = &self.lans[c.lan];
        self.stats.last_change = now;
        var members: [max_lan_members]isis_lsdb.generate.Neighbour = undefined;
        var n: usize = 0;
        for (ls.members[0..ls.count], 0..) |m, i| {
            if (!c.alive[i]) continue;
            members[n] = .{ .id = neighbourId7(systemIdForNode(m.node)), .metric = 0 };
            n += 1;
        }
        var scratch: [isis_lsdb.generate.default_buffer_size]u8 = undefined;
        // Always written: a membership change is a content change, and a
        // re-election after a resignation lands above the purge it left.
        _ = try isis_lsdb.generate.generate(&ns.lsdb, .{
            .pseudonode = @intCast(c.lan + 1),
            .lifetime = self.stampedLifetime(),
            .neighbours = members[0..n],
            .force = true,
        }, now, &scratch);
        if (ns.lsdb.get(self.pseudonodeId(node, c.lan), now)) |v| c.pn_seq = v.sequence_number;
    }

    /// A resigning DIS purges the pseudonode LSP it had been originating
    /// (§7.3.16.4: header-only, zero Remaining Lifetime, a higher sequence number)
    /// and floods the purge.
    fn purgePseudonode(self: *Fabric, node: NodeId, c: *LanCircuit, now: Time) anyerror!void {
        const ns = &self.nodes[node];
        self.stats.last_change = now;
        var scratch: [isis_lsdb.generate.min_buffer_size]u8 = undefined;
        _ = try isis_lsdb.generate.purgeFragments(&ns.lsdb, @intCast(c.lan + 1), false, 0, now, &scratch);
        if (ns.lsdb.get(self.pseudonodeId(node, c.lan), now)) |v| c.pn_seq = v.sequence_number;
    }

    /// Record and raise a safety-invariant violation. `check` never overwrites
    /// an earlier one (netsim stops the run on the first).
    fn violate(self: *Fabric, e: anyerror) anyerror!void {
        if (self.violation == null) self.violation = e;
        return e;
    }

    /// The per-event safety hook — netsim calls this after EVERY event, so it is
    /// the harness's only continuous oracle. Everything else (`lsdbsAgree`,
    /// routes, quiescence) is asserted once, at the end, and therefore cannot
    /// see a violation that repairs itself before the run finishes.
    ///
    /// Both invariants below have a permanent positive control in the tests
    /// (`extra_fragments` for the first, `broken_wipe_node` for the second), so
    /// each is known to be *capable* of firing and its bound is known to be
    /// tight. An invariant that has never been watched fire is decoration.
    fn check(ctx: *anyopaque, sim: *const netsim.Sim) anyerror!void {
        _ = sim;
        const self = cast(ctx);
        const n = self.nodes.len;
        for (self.nodes, 0..) |*ns, node| {
            // (1) Correct flooding stores exactly one LSP per originator;
            // anything beyond the node count is a runaway/corruption bug.
            if (ns.lsdb.count() > self.count_bound) return self.violate(error.LsdbOverflow);

            // (2) A stored sequence number never goes backwards, and an LSP a
            // node already holds never disappears (this harness never ticks
            // lifetimes, so nothing ages out and nothing is purged). Absence is
            // modelled as sequence 0, so "held, then gone" is caught by the
            // same comparison as "held, then rolled back".
            var origin: usize = 0;
            while (origin < n) : (origin += 1) {
                const id = lspIdOf(systemIdForNode(@intCast(origin)), 0);
                const view = ns.lsdb.get(id, 0);
                const cur: u32 = if (view) |v| v.sequence_number else 0;
                const slot = &self.seen_seq[node * n + origin];
                const purged = &self.seen_purge[node * n + origin];
                if (cur < slot.*) {
                    // With aging on, an LSP may legitimately leave the database —
                    // but only by the road ISO 10589 §7.3.16.4 gives it: it was
                    // observed as a purge first, and only then removed. A LIVE
                    // copy vanishing is still a violation.
                    if (self.opts.aging == null or cur != 0 or !purged.*) return self.violate(error.SequenceRegression);
                }
                slot.* = cur;
                purged.* = if (view) |v| v.is_purge else false;
            }

            // (3) The same two rules for every pseudonode LSP any node could
            // originate on any LAN.
            for (0..self.lans.len) |lan| {
                origin = 0;
                while (origin < n) : (origin += 1) {
                    const id = self.pseudonodeId(@intCast(origin), @intCast(lan));
                    const view = ns.lsdb.get(id, 0);
                    const cur: u32 = if (view) |v| v.sequence_number else 0;
                    const at = (node * self.lans.len + lan) * n + origin;
                    if (cur < self.seen_pn_seq[at]) {
                        if (self.opts.aging == null or cur != 0 or !self.seen_pn_purge[at]) return self.violate(error.SequenceRegression);
                    }
                    self.seen_pn_seq[at] = cur;
                    self.seen_pn_purge[at] = if (view) |v| v.is_purge else false;
                }
            }
        }
    }

    // ── hook helpers ─────────────────────────────────────────────────────────

    /// (Re-)originate `node`'s own LSP: one Extended IS Reachability #22 entry per
    /// currently-up neighbour, at a freshly bumped sequence number, inserted
    /// self-originated (floods out every circuit).
    fn originate(self: *Fabric, node: NodeId, now: Time) anyerror!void {
        if (self.retired[node] or self.dormant[node]) return;
        const ns = &self.nodes[node];
        self.stats.last_change = now;
        // The neighbours as `isis-lsdb`'s generator takes them: one Extended IS
        // Reachability entry per up circuit, and on a LAN the pseudonode instead
        // of every other member (ISO 10589 §7.2.5).
        var nbrs: [max_circuits]isis_lsdb.generate.Neighbour = undefined;
        var n: usize = 0;
        for (ns.neighbours, 0..) |nb, iface| {
            if (ns.link_failed[iface]) continue;
            nbrs[n] = .{ .id = neighbourId7(self.nodes[nb.node].system_id), .metric = nb.metric };
            n += 1;
        }
        for (ns.lan_circuits) |c| {
            const dis = systemIdForNode(self.lans[c.lan].members[c.dis_slot].node);
            var id7 = neighbourId7(dis);
            id7[6] = @intCast(c.lan + 1);
            nbrs[n] = .{ .id = id7, .metric = self.lans[c.lan].metric };
            n += 1;
        }
        // The generator owns the sequence number: `max(stored, challenge) + 1`
        // for a changed, challenged or due fragment, nothing for an unchanged
        // one. It also stamps the checksum (§7.3.11) and signs when keyed.
        var scratch: [isis_lsdb.generate.default_buffer_size]u8 = undefined;
        _ = isis_lsdb.generate.generate(&ns.lsdb, .{
            .lifetime = self.stampedLifetime(),
            .neighbours = nbrs[0..n],
        }, now, &scratch) catch |e| switch (e) {
            error.SequenceExhausted => {
                // §7.3.16.1: a copy at the top of the space can never be superseded.
                // The node stops — originates nothing, hears and sends nothing —
                // and restarts at sequence 1 once every copy has aged out.
                if (!self.dormant[node]) {
                    self.dormant[node] = true;
                    self.resume_due[node] = now +| self.exhaustionWait();
                    self.stats.sequence_exhaustions += 1;
                    self.stats.last_change = now;
                }
                return;
            },
            else => return e,
        };
        if (ns.lsdb.get(lspIdOf(ns.system_id, 0), now)) |v| ns.seq = v.sequence_number;

        // Positive control for `check`'s LSDB-count tripwire: emit additional
        // LSP fragments for this system. Each is a distinct LSP-ID, so the
        // "exactly one LSP per originator" bound is exceeded within a couple of
        // flooding hops — at a count just above `node_count`, not orders of
        // magnitude above it.
        var frag: u8 = 1;
        while (frag <= self.extra_fragments) : (frag += 1) {
            var fbuf: [1024]u8 = undefined;
            var fb = try isis.pdu.LspBuilder.init(&fbuf, .{
                .remaining_lifetime = self.stampedLifetime(),
                .lsp_id = lspIdOf(ns.system_id, frag),
                .sequence_number = ns.seq,
                .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
            });
            try ns.addAuth(&fb.tlvs);
            _ = try ns.lsdb.insert(try ns.finishLsp(&fb, &fbuf), null, now);
        }
    }

    /// Set the end-of-wait timer of a node that has just gone dormant.
    fn armResume(self: *Fabric, sim: *netsim.Sim, node: NodeId, now: Time) anyerror!void {
        if (!self.dormant[node] or self.resume_armed[node]) return;
        self.resume_armed[node] = true;
        try sim.setTimer(node, self.resume_due[node] - now, timer_resume);
    }

    /// MaxAge + ZeroAgeLifetime (+ one aging tick, the granularity at which a
    /// purge is entered and removed).
    fn exhaustionWait(self: *const Fabric) Time {
        if (self.exhaustion_wait) |w| return w;
        const a = self.opts.aging orelse return 1_260;
        return @as(Time, a.lifetime) + a.zero_age_lifetime + a.tick_interval;
    }

    /// The Remaining Lifetime an originated LSP carries: MaxAge when aging is on,
    /// otherwise "high enough that nothing ever ages" (the harness never ticks).
    fn stampedLifetime(self: *const Fabric) u16 {
        return if (self.opts.aging) |a| a.lifetime else lsp_lifetime;
    }

    /// Run one flooding poll for `node` and physically send every effect to the
    /// neighbour on its circuit; re-arm the poll while flooding work remains.
    fn pollAndSend(self: *Fabric, sim: *netsim.Sim, node: NodeId, now: Time) anyerror!void {
        try self.armResume(sim, node, now);
        if (self.dormant[node]) return;
        const ns = &self.nodes[node];
        const up = self.upInterfaces(node);

        var out: [64]isis_flood.Effect = undefined;
        var scratch: [4096]u8 = undefined;
        const r = ns.sched.poll(now, up, &ns.lsdb, &out, &scratch);

        for (r.effects) |e| {
            if (ns.lanByIface(e.iface)) |c| {
                try self.sendOnLan(sim, node, c, e);
                continue;
            }
            switch (e.kind) {
                .lsp => self.stats.lsp_tx += 1,
                .psnp, .csnp => self.stats.snp_tx += 1,
            }
            const nbr = ns.neighbours[e.iface].node;
            try sim.send(node, nbr, e.bytes);
        }

        // Self-terminating: re-arm only while flooding work remains, and never
        // past the run horizon.
        //
        // The `effects.len > 0` clause used to guard this, which quietly made
        // **retransmission unreachable**: a poll whose LSP was dropped by the
        // medium emits nothing (the pacing gate holds it) yet reports a
        // `next_wakeup` at the retransmit deadline — and with no timer armed
        // for it, the node parked forever with SRM still set. Honouring
        // `next_wakeup` regardless of the effect count is what lets the
        // retransmit path run at all, and it is still self-terminating because
        // `poll` returns `next_wakeup == null` once SRM/SSN have drained.
        if (r.truncated) {
            if (now < self.horizon) try self.setPoll(sim, node, 1);
        } else if (r.next_wakeup) |w| {
            if (w > now and w <= self.horizon) try self.setPoll(sim, node, w - now);
        }
    }

    /// Transmit one flooding effect on a LAN circuit: a frame on a broadcast
    /// segment reaches every member, so it is sent to each one this node believes
    /// alive (each copy is impaired by its own member-pair link). The broadcast
    /// rules (SRM cleared on transmission, CSNP only from the DIS, PSNP only from
    /// a non-DIS, the PSNP request from a CSNP) are `isis-flood`'s and
    /// `isis-lsdb`'s; `Options.lan_csnp = false` is the negative control that
    /// swallows the DIS's CSNPs here.
    fn sendOnLan(self: *Fabric, sim: *netsim.Sim, node: NodeId, c: *LanCircuit, e: isis_flood.Effect) anyerror!void {
        if (e.kind == .csnp and !self.opts.lan_csnp) return;
        const ls = &self.lans[c.lan];
        for (ls.members[0..ls.count], 0..) |m, i| {
            if (i == c.slot or !c.alive[i]) continue;
            switch (e.kind) {
                .lsp => self.stats.lsp_tx += 1,
                .psnp, .csnp => self.stats.snp_tx += 1,
            }
            try sim.send(node, m.node, e.bytes);
        }
    }

    /// The circuit a frame from `neighbour` arrives on: the point-to-point circuit
    /// to it, else the LAN circuit both nodes are attached to.
    fn ifaceOf(self: *const Fabric, node: NodeId, neighbour: NodeId) ?u8 {
        for (self.nodes[node].neighbours, 0..) |nb, i| {
            if (nb.node == neighbour) return @intCast(i);
        }
        for (self.nodes[node].lan_circuits) |c| {
            if (self.lans[c.lan].slotOf(neighbour) != null) return c.iface;
        }
        return null;
    }

    fn upInterfaces(self: *const Fabric, node: NodeId) isis_flood.InterfaceSet {
        var s = isis_flood.InterfaceSet.empty;
        const ns = &self.nodes[node];
        for (ns.link_failed, 0..) |failed, i| {
            if (!failed) s.set(@intCast(i));
        }
        return s;
    }

    // ── the driver ───────────────────────────────────────────────────────────

    /// Drive the fabric through `netsim.replay` until it quiesces or the hard step
    /// cap is hit. `max_steps` bounds both the simulated-time horizon and (× a
    /// small factor) the processed-event count — so this ALWAYS terminates.
    pub fn runToConvergence(self: *Fabric, max_steps: Time) anyerror!Outcome {
        self.horizon = max_steps;

        // Build the fault trace: sever each scheduled link (both directions) at
        // its time. The endpoints' pre-armed timers re-originate in lock-step.
        var trace: std.ArrayListUnmanaged(netsim.FaultEvent) = .empty;
        defer trace.deinit(self.gpa);
        for (self.failures.items) |f| {
            try trace.append(self.gpa, .{ .time = f.time, .kind = .{ .link_down = .{ .a = f.a, .b = f.b } } });
            try trace.append(self.gpa, .{ .time = f.time, .kind = .{ .link_down = .{ .a = f.b, .b = f.a } } });
        }
        // One-shot drops / duplications / delays and partition+heal pairs the
        // caller registered. `netsim.replay` sorts by time, so append order
        // does not matter.
        try trace.appendSlice(self.gpa, self.extra_faults.items);
        if (self.crash) |c| {
            try trace.append(self.gpa, .{ .time = c.time, .kind = .{ .crash_node = .{ .node = c.node } } });
            if (self.restart_crashed) |r| try trace.append(self.gpa, .{ .time = r, .kind = .{ .restart_node = .{ .node = c.node } } });
        }

        const case = netsim.Case{
            .seed = self.seed,
            .scenario = buildScenario,
            .protocol = self.protocol(),
            .until = max_steps,
            // A ≤6-node lossless fabric processes a few hundred events; this hard
            // ceiling bounds memory even against a non-terminating bug.
            .max_events_cap = self.opts.max_events_cap,
        };

        self.lan_run.clearRetainingCapacity();
        try self.lan_run.appendSlice(self.gpa, self.lan_events.items);
        if (self.crash) |c| {
            // The crashed router's LAN peers notice after the hello holding time.
            for (self.lans, 0..) |ls, li| {
                const slot = ls.slotOf(c.node) orelse continue;
                try self.lan_run.append(self.gpa, .{ .time = c.time +| self.opts.lan_hold_time, .lan = @intCast(li), .slot = slot, .kind = .down });
            }
        }

        g_active_fabric = self;
        defer g_active_fabric = null;

        const result = try netsim.replay(self.gpa, case, trace.items, &self.last_log);
        self.countLog();
        if (result.outcome == .violated) return .safety_violated;
        // netsim audit F2: the engine itself now distinguishes "hit the
        // event-count backstop" from a clean finish (`RunOutcome
        // .cap_exceeded`, previously indistinguishable from `.ok`) — this
        // used to re-derive the identical condition by hand
        // (`result.events_processed >= case.max_events_cap`) because that
        // was the only signal available.
        if (result.outcome == .cap_exceeded) return .event_cap_exceeded;
        if (!self.allQuiescent()) return .not_quiescent;
        return .converged;
    }

    /// Fill the network counters of `stats` from the last run's event log.
    fn countLog(self: *Fabric) void {
        for (self.last_log.entries.items) |e| switch (e.tag) {
            .deliver => self.stats.net_delivered += 1,
            .drop => self.stats.net_dropped += 1,
            .dup => self.stats.net_duplicated += 1,
            else => {},
        };
    }

    /// How many messages the medium dropped on the directed hop `from → to` in
    /// the last run (loss, `drop_once`, or a dead link/node — see `Stats`).
    pub fn dropsBetween(self: *const Fabric, from: NodeId, to: NodeId) u64 {
        var n: u64 = 0;
        for (self.last_log.entries.items) |e| {
            if (e.tag == .drop and e.a == from and e.b == to) n += 1;
        }
        return n;
    }

    /// Whether `node` has been crashed by `Fabric.crash` by the end of the run, or
    /// is silent waiting out sequence-number exhaustion.
    fn isDead(self: *const Fabric, node: NodeId) bool {
        // A node waiting out sequence exhaustion is silent like a crashed one.
        if (self.dormant[node]) return true;
        const c = self.crash orelse return false;
        if (self.restart_crashed) |r| if (r <= self.horizon) return false;
        return c.node == node and c.time <= self.horizon;
    }

    /// The time at which the LSDBs are read back: the end of the run when LSPs
    /// age (a copy must be judged by what remains of its lifetime *then*), and 0
    /// otherwise (lifetimes are stamped so high that nothing ever ages).
    fn readTime(self: *const Fabric) Time {
        return if (self.opts.aging != null) self.horizon else 0;
    }

    // ── convergence / quiescence inspection ──────────────────────────────────

    /// A node is quiescent when it has nothing left to flood (no SRM) and nothing
    /// left to acknowledge (no SSN) on any *up* circuit — a further poll would send
    /// nothing. SRM/SSN left set on a *failed* circuit is intentionally ignored: a
    /// down link never acks, so the re-origination that set SRM on it can never
    /// clear it, and that circuit is never polled.
    fn quiescent(self: *const Fabric, node: NodeId) bool {
        // A crashed node has stopped; a circuit toward it never acks (nothing
        // tells its neighbours it is gone — SPEC §8), so like a failed circuit it
        // is ignored rather than counted as pending work.
        if (self.isDead(node)) return true;
        const ns = &self.nodes[node];
        var up = self.upInterfaces(node);
        for (ns.neighbours, 0..) |nb, i| {
            if (self.isDead(nb.node)) up.unset(i);
        }
        var srm = ns.lsdb.interfacesWithSrm();
        srm.setIntersection(up);
        if (srm.count() != 0) return false;
        var iface: u8 = 0;
        while (iface < ns.ifaceCount()) : (iface += 1) {
            if (!up.isSet(iface)) continue;
            var it = ns.lsdb.ssnIterator(iface);
            if (it.next() != null) return false;
        }
        return true;
    }

    fn allQuiescent(self: *const Fabric) bool {
        var node: NodeId = 0;
        while (node < self.nodes.len) : (node += 1) {
            if (!self.quiescent(node)) return false;
        }
        return true;
    }

    /// Whether every node's LSDB agrees on the stored `(originator → sequence)`
    /// for every originator — the convergence invariant. Compares each node to
    /// node 0 over all originators; a partitioned fabric will NOT agree (use the
    /// SPF-reachability accessors there instead).
    pub fn lsdbsAgree(self: *const Fabric) bool {
        // A crashed node's frozen database is not part of the fabric any more.
        var first: NodeId = 0;
        while (first < self.nodes.len and self.isDead(first)) first += 1;
        if (first == self.nodes.len) return true;
        var origin: NodeId = 0;
        while (origin < self.nodes.len) : (origin += 1) {
            if (!self.agreeOn(first, lspIdOf(systemIdForNode(origin), 0))) return false;
            // ... and on every pseudonode LSP a node could have originated.
            for (0..self.lans.len) |lan| {
                if (!self.agreeOn(first, self.pseudonodeId(origin, @intCast(lan)))) return false;
            }
        }
        return true;
    }

    /// Whether every live node holds the same copy of `id` as node `first`.
    fn agreeOn(self: *const Fabric, first: NodeId, id: isis_lsdb.LspId) bool {
        const now: Time = 0;
        const ref = self.nodes[first].lsdb.get(id, now);
        var node: NodeId = first + 1;
        while (node < self.nodes.len) : (node += 1) {
            if (self.isDead(node)) continue;
            const got = self.nodes[node].lsdb.get(id, now);
            if ((ref == null) != (got == null)) return false;
            if (ref) |rv| {
                if (rv.sequence_number != got.?.sequence_number) return false;
                // F4: sequence-number parity alone lets two nodes "agree"
                // while holding different LSP bodies for the same
                // originator/sequence — exactly what a mis-ordered or
                // partially-applied update looks like. `originate` now
                // stamps a real ISO 10589 §7.3.11 checksum (no longer
                // `checksum = 0`), so the stored bytes are a real,
                // content-sensitive oracle: compare them in full.
                if (!std.mem.eql(u8, rv.bytes, got.?.bytes)) return false;
            }
        }
        return true;
    }

    /// The stored sequence number a given node holds for `origin`'s LSP, or `null`
    /// if it holds none.
    pub fn storedSequence(self: *const Fabric, node: NodeId, origin: NodeId) ?u32 {
        if (!self.known(node) or !self.known(origin)) return null;
        const id = lspIdOf(systemIdForNode(origin), 0);
        const v = self.nodes[node].lsdb.get(id, 0) orelse return null;
        return v.sequence_number;
    }

    /// Whether `node`'s database holds an LSP for `origin` in any form (an active
    /// copy or a purge awaiting removal).
    pub fn holds(self: *const Fabric, node: NodeId, origin: NodeId) bool {
        if (!self.known(node) or !self.known(origin)) return false;
        return self.nodes[node].lsdb.get(lspIdOf(systemIdForNode(origin), 0), 0) != null;
    }

    /// Whether `node` holds `origin`'s LSP as a purge (zero lifetime, retained
    /// header only, waiting out ZeroAgeLifetime).
    pub fn holdsPurge(self: *const Fabric, node: NodeId, origin: NodeId) bool {
        if (!self.known(node) or !self.known(origin)) return false;
        const v = self.nodes[node].lsdb.get(lspIdOf(systemIdForNode(origin), 0), 0) orelse return false;
        return v.is_purge;
    }

    /// The Remaining Lifetime `node` reads for `origin`'s LSP at the end of the
    /// run, or null when it holds none.
    pub fn remainingLifetime(self: *const Fabric, node: NodeId, origin: NodeId) ?u16 {
        if (!self.known(node) or !self.known(origin)) return null;
        return self.nodes[node].lsdb.remainingLifetime(lspIdOf(systemIdForNode(origin), 0), self.readTime());
    }

    fn known(self: *const Fabric, node: NodeId) bool {
        return node < self.nodes.len;
    }

    // ── LAN inspection ───────────────────────────────────────────────────────

    /// The router `node` currently regards as the DIS of `lan`, or null when
    /// `node` is not on that LAN.
    pub fn disOf(self: *const Fabric, node: NodeId, lan: u16) ?NodeId {
        if (!self.known(node)) return null;
        for (self.nodes[node].lan_circuits) |c| {
            if (c.lan == lan) return self.lans[lan].members[c.dis_slot].node;
        }
        return null;
    }

    /// Whether `node` is (in its own view) the DIS of `lan`.
    pub fn isDis(self: *const Fabric, node: NodeId, lan: u16) bool {
        if (!self.known(node)) return false;
        for (self.nodes[node].lan_circuits) |c| {
            if (c.lan == lan) return c.is_dis;
        }
        return false;
    }

    /// The stored sequence number `node` holds for the pseudonode LSP that
    /// `dis` originates for `lan`, or null if it holds none.
    pub fn pseudonodeSequence(self: *const Fabric, node: NodeId, lan: u16, dis: NodeId) ?u32 {
        if (!self.known(node) or !self.known(dis) or lan >= self.lans.len) return null;
        const v = self.nodes[node].lsdb.get(self.pseudonodeId(dis, lan), 0) orelse return null;
        return v.sequence_number;
    }

    /// Whether `node` holds that pseudonode LSP as a purge.
    pub fn holdsPseudonodePurge(self: *const Fabric, node: NodeId, lan: u16, dis: NodeId) bool {
        if (!self.known(node) or !self.known(dis) or lan >= self.lans.len) return false;
        const v = self.nodes[node].lsdb.get(self.pseudonodeId(dis, lan), 0) orelse return false;
        return v.is_purge;
    }

    /// The members (node ids) that pseudonode LSP lists in `node`'s database,
    /// written into `out`; the count, or null if `node` holds no live copy.
    pub fn pseudonodeMembers(self: *const Fabric, node: NodeId, lan: u16, dis: NodeId, out: []NodeId) ?usize {
        if (!self.known(node) or !self.known(dis) or lan >= self.lans.len) return null;
        const v = self.nodes[node].lsdb.get(self.pseudonodeId(dis, lan), self.readTime()) orelse return null;
        if (v.is_purge) return null;
        const lsp = isis.Lsp.decode(v.bytes) catch return null;
        var n: usize = 0;
        var tlv_it = lsp.tlvIterator();
        while (tlv_it.next() catch return null) |t| {
            if (t.code != isis.tlvs.code.extended_is_reachability) continue;
            var eit = isis.tlvs.ExtIsReachIterator.init(t.value);
            while (eit.next() catch return null) |e| {
                if (n == out.len) return n;
                out[n] = @as(u32, e.neighbour_id[4]) * 256 + e.neighbour_id[5] - 1;
                n += 1;
            }
        }
        return n;
    }

    /// The current sequence number of `node`'s own LSP (how many times it has
    /// originated).
    pub fn selfSequence(self: *const Fabric, node: NodeId) u32 {
        if (!self.known(node)) return 0;
        return self.nodes[node].seq;
    }

    /// The system-id `node` was assigned; all zero (no node's id) for a node
    /// outside the fabric.
    pub fn systemIdOf(self: *const Fabric, node: NodeId) SystemId {
        if (!self.known(node)) return @splat(0);
        return self.nodes[node].system_id;
    }

    /// Compute `node`'s SPF forwarding table from its (converged) LSDB. Caller
    /// owns the result — call `.deinit()`.
    pub fn routes(
        self: *const Fabric,
        gpa: Allocator,
        node: NodeId,
    ) (Allocator.Error || error{UnknownNode})!isis_spf.RouteTable {
        if (!self.known(node)) return error.UnknownNode;
        return isis_spf.compute(gpa, &self.nodes[node].lsdb, self.nodes[node].system_id, self.readTime());
    }

    /// Whether `from` can reach `to` in its SPF table, and if so the next-hop
    /// system-id — a one-call reachability probe.
    pub fn reaches(self: *const Fabric, gpa: Allocator, from: NodeId, to: NodeId) Allocator.Error!?SystemId {
        if (!self.known(from) or !self.known(to)) return null;
        var table = try isis_spf.compute(gpa, &self.nodes[from].lsdb, self.nodes[from].system_id, self.readTime());
        defer table.deinit();
        return table.nextHop(systemIdForNode(to));
    }
};

// ── the netsim Scenario seam ─────────────────────────────────────────────────
//
// netsim's `Scenario` is a bare `fn (*Sim)` with no context, so the active
// Fabric is handed in through a thread-local set by `runToConvergence` around
// the single-threaded `replay`. This is the only way to parameterise the
// topology the engine builds; it is deterministic because the sim is driven on
// one thread and the pointer is set before, and cleared after, each replay.
threadlocal var g_active_fabric: ?*Fabric = null;

fn buildScenario(sim: *netsim.Sim) anyerror!void {
    const fab = g_active_fabric orelse return error.NoActiveFabric;
    var i: usize = 0;
    while (i < fab.nodes.len) : (i += 1) _ = try sim.addNode(.{});
    // One bidirectional link per neighbour pair. Iterate node 0's view and add
    // each undirected edge once (a < b) to avoid double links.
    for (fab.nodes, 0..) |ns, a| {
        for (ns.neighbours) |nb| {
            if (@as(usize, nb.node) > a) {
                var cfg = fab.opts.link;
                for (fab.opts.link_overrides) |o| {
                    if ((o.a == a and o.b == nb.node) or (o.b == a and o.a == nb.node)) cfg = o.link;
                }
                try sim.addBiLink(@intCast(a), nb.node, cfg);
            }
        }
    }
    // A LAN is modelled as a full mesh of member-to-member links (SPEC §12), so a
    // frame reaches every member and each copy is impaired on its own link.
    for (fab.lans) |ls| {
        for (ls.members[0..ls.count], 0..) |ma, mi| {
            for (ls.members[mi + 1 .. ls.count]) |mb| {
                var cfg = ls.link orelse fab.opts.link;
                for (fab.opts.link_overrides) |o| {
                    if ((o.a == ma.node and o.b == mb.node) or (o.b == ma.node and o.a == mb.node)) cfg = o.link;
                }
                try sim.addBiLink(ma.node, mb.node, cfg);
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// tests
// ─────────────────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A ≤6-node fabric runs to convergence well within this many ticks.
const step_cap: Time = 100_000;

fn lineTopology(edges: *[3]Edge) Topology {
    // A(0)—B(1)—C(2)—D(3), metric 10 each.
    edges.* = .{
        .{ .a = 0, .b = 1, .metric = 10 },
        .{ .a = 1, .b = 2, .metric = 10 },
        .{ .a = 2, .b = 3, .metric = 10 },
    };
    return .{ .node_count = 4, .edges = edges };
}

test "convergence: a 4-node line synchronises every LSDB to all 4 originators" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 0xA11CE);
    defer fab.deinit();

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect(fab.lsdbsAgree());

    // Every node holds every originator's LSP at sequence 1.
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        var origin: NodeId = 0;
        while (origin < 4) : (origin += 1) {
            try testing.expectEqual(@as(?u32, 1), fab.storedSequence(node, origin));
        }
    }
}

test "convergence: a 5-node topology with a cycle converges; all DBs agree" {
    // A square A-B-C-D-A (cycle) plus a stub E hanging off C.
    const edges = [_]Edge{
        .{ .a = 0, .b = 1, .metric = 10 },
        .{ .a = 1, .b = 2, .metric = 10 },
        .{ .a = 2, .b = 3, .metric = 10 },
        .{ .a = 3, .b = 0, .metric = 10 },
        .{ .a = 2, .b = 4, .metric = 10 },
    };
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 5, .edges = &edges }, 0xC0FFEE);
    defer fab.deinit();

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect(fab.lsdbsAgree());
    var origin: NodeId = 0;
    while (origin < 5) : (origin += 1) {
        try testing.expectEqual(@as(?u32, 1), fab.storedSequence(0, origin));
    }
}

test "SPF consistency: on the line every node reaches every other, with exact next-hops" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 1);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));

    // Every node reaches every other.
    var from: NodeId = 0;
    while (from < 4) : (from += 1) {
        var to: NodeId = 0;
        while (to < 4) : (to += 1) {
            if (from == to) continue;
            try testing.expect((try fab.reaches(testing.allocator, from, to)) != null);
        }
    }

    // D(3) toward A(0): next hop is C(2). A(0) toward D(3): next hop is B(1).
    try testing.expectEqual(systemIdForNode(2), (try fab.reaches(testing.allocator, 3, 0)).?);
    try testing.expectEqual(systemIdForNode(1), (try fab.reaches(testing.allocator, 0, 3)).?);

    // Exact metric A→D over three hops of 10.
    var ta = try fab.routes(testing.allocator, 0);
    defer ta.deinit();
    try testing.expectEqual(@as(u64, 30), ta.lookup(systemIdForNode(3)).?.metric);
}

test "reconvergence: failing A-B on a square reroutes A→B the long way, seqs bumped" {
    // Square A(0)-B(1)-C(2)-D(3)-A, all metric 10. An alternate path A-D-C-B
    // exists, so failing A-B reroutes rather than partitions.
    const edges = [_]Edge{
        .{ .a = 0, .b = 1, .metric = 10 },
        .{ .a = 1, .b = 2, .metric = 10 },
        .{ .a = 2, .b = 3, .metric = 10 },
        .{ .a = 3, .b = 0, .metric = 10 },
    };
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 4, .edges = &edges }, 42);
    defer fab.deinit();

    // Pre-failure: A reaches B directly (metric 10).
    try fab.failLinkAt(0, 1, 5_000);
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));

    // After the mid-run failure the fabric re-converged: databases agree again,
    // and A and B re-originated (their own LSPs are at sequence 2).
    try testing.expect(fab.lsdbsAgree());
    try testing.expectEqual(@as(u32, 2), fab.selfSequence(0));
    try testing.expectEqual(@as(u32, 2), fab.selfSequence(1));

    // A now reaches B via D (the long way A-D-C-B), metric 30, next-hop D.
    var ta = try fab.routes(testing.allocator, 0);
    defer ta.deinit();
    const rb = ta.lookup(systemIdForNode(1)).?;
    try testing.expectEqual(systemIdForNode(3), rb.next_hop); // via D
    try testing.expectEqual(@as(u64, 30), rb.metric);
}

test "partition: failing a leaf's only link makes it unreachable everywhere, not a hang" {
    // Line A(0)-B(1)-C(2)-D(3); D is a leaf. Failing C-D partitions D.
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 7);
    defer fab.deinit();

    try fab.failLinkAt(2, 3, 5_000);
    // Still returns .converged (both sides quiesce — a partition is a steady
    // state, not a spin).
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));

    // D is unreachable from every node on the main side (A, B, C).
    var from: NodeId = 0;
    while (from < 3) : (from += 1) {
        try testing.expect((try fab.reaches(testing.allocator, from, 3)) == null);
    }
    // And the main side is still fully connected among itself.
    try testing.expect((try fab.reaches(testing.allocator, 0, 2)) != null);
}

test "quiescence: a converged fabric has no pending SRM/SSN and would send nothing more" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 3);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));

    // No SRM (flood) or SSN (ack) flag remains set on any node — flooding fully
    // drained; a further poll on any circuit would emit nothing.
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        try testing.expect(fab.quiescent(node));
    }
    try testing.expect(fab.allQuiescent());
}

test "TEETH: a run stopped by the event ceiling is a RUNAWAY, not mere non-quiescence" {
    // `Outcome` documents `.event_cap_exceeded` and `.not_quiescent` as different
    // diagnoses — "a runaway/non-terminating condition, NOT a mere
    // under-convergence within the simulated-time horizon". Both conditions hold
    // at once on any run the ceiling stops (a run cut short has obviously not
    // drained), so the distinction is carried entirely by the order of the two
    // checks in `runToConvergence`, and nothing pinned that order: with the
    // default ceiling of 200_000 no scenario in this file comes within three
    // orders of magnitude of it, so the branch was unreachable from the suite and
    // swapping the two lines left 20/20 green.
    //
    // Lowering the ceiling is what makes the branch reachable. Eight events is
    // fewer than a 4-node line spends on its opening flood, so the run is cut off
    // mid-flight with SRM still set everywhere.
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);

    var starved = try Fabric.initWithOptions(testing.allocator, topo, 3, .{ .max_events_cap = 8 });
    defer starved.deinit();
    try testing.expectEqual(Outcome.event_cap_exceeded, try starved.runToConvergence(step_cap));
    // The premise: it is NOT quiescent either, so `.not_quiescent` would also be a
    // true statement about this run. Precedence is the whole content of the check.
    try testing.expect(!starved.allQuiescent());

    // Control — the identical fabric under the default ceiling converges, so the
    // outcome above is the ceiling talking and not a broken topology.
    var free = try Fabric.init(testing.allocator, topo, 3);
    defer free.deinit();
    try testing.expectEqual(Outcome.converged, try free.runToConvergence(step_cap));

    // And the horizon is the other axis: a fabric given no simulated time at all
    // has processed far too few events to trip the ceiling, so it must come back
    // as plain non-quiescence. This is the arm that goes green under a swap only
    // if the ceiling is genuinely not the reason.
    var rushed = try Fabric.init(testing.allocator, topo, 3);
    defer rushed.deinit();
    try testing.expectEqual(Outcome.not_quiescent, try rushed.runToConvergence(1));
}

test "determinism: identical fabric + fault schedule yields identical final LSDBs" {
    const Build = struct {
        fn run(gpa: Allocator) !Fabric {
            const edges = [_]Edge{
                .{ .a = 0, .b = 1, .metric = 10 },
                .{ .a = 1, .b = 2, .metric = 10 },
                .{ .a = 2, .b = 3, .metric = 10 },
                .{ .a = 3, .b = 0, .metric = 10 },
            };
            var fab = try Fabric.init(gpa, .{ .node_count = 4, .edges = &edges }, 0xD37);
            errdefer fab.deinit();
            try fab.failLinkAt(0, 1, 5_000);
            _ = try fab.runToConvergence(step_cap);
            return fab;
        }
    };
    var f1 = try Build.run(testing.allocator);
    defer f1.deinit();
    var f2 = try Build.run(testing.allocator);
    defer f2.deinit();

    // Every node holds the identical (originator → sequence) map in both runs.
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        var origin: NodeId = 0;
        while (origin < 4) : (origin += 1) {
            try testing.expectEqual(f1.storedSequence(node, origin), f2.storedSequence(node, origin));
        }
        try testing.expectEqual(f1.selfSequence(node), f2.selfSequence(node));
    }
}

// ── TEETH for the per-event safety hook (`check`) ───────────────────────────
//
// `check` is the only oracle that runs *during* a simulation; everything else
// is asserted once, at the end. It used to assert a single bound
// (`lsdb.count() > node_count`) that no test came anywhere near, so the bound
// could be loosened a thousandfold and the whole suite stayed green: the
// tripwire had never fired and was not known to be able to. These two tests
// make each invariant fire on demand, and pin the bound tight enough that
// loosening it is caught.

test "TEETH: the LSDB-count tripwire fires, and its bound is tight" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 0x1CE);
    defer fab.deinit();

    // Each node now originates three distinct LSP-IDs instead of one, so the
    // "exactly one LSP per originator" bound is breached during flooding.
    fab.extra_fragments = 2;

    // The run must STOP on the invariant — not merely fail to converge.
    try testing.expectEqual(Outcome.safety_violated, try fab.runToConvergence(step_cap));
    try testing.expectEqual(@as(?anyerror, error.LsdbOverflow), fab.violation);

    // Tightness: the hook must catch this while the database is barely over the
    // bound. Any loosening of `count() > nodes.len` — the exact mutation that
    // previously left 9/9 green — pushes the trip point past this window and
    // the assertions above stop holding.
    var max_count: usize = 0;
    for (fab.nodes) |*ns| max_count = @max(max_count, ns.lsdb.count());
    try testing.expect(max_count > topo.node_count);
    try testing.expect(max_count <= topo.node_count * 2);
}

test "TEETH: a stored sequence that goes backwards is caught during the run" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 0x5E9);
    defer fab.deinit();

    // C (node 2) loses its whole database once it has learned two LSPs. The
    // fabric would re-flood and re-converge, so no end-of-run assertion would
    // ever see it; only the per-event hook can.
    fab.broken_wipe_node = 2;

    try testing.expectEqual(Outcome.safety_violated, try fab.runToConvergence(step_cap));
    try testing.expectEqual(@as(?anyerror, error.SequenceRegression), fab.violation);
}

test "TEETH: lsdbsAgree catches a byte-level body divergence at matching sequence numbers" {
    // F4: sequence-number parity alone lets two nodes "agree" while holding
    // different LSP bodies for the same originator at the same sequence
    // number — exactly the shape a mis-ordered or partially-applied update
    // produces. Insert directly into two nodes' LSDBs (bypassing
    // `originate`) two LSPs for the same origin/sequence but different
    // reachability TLVs, so their checksums (real, per ISO 10589 §7.3.11 —
    // `originate` no longer stamps `checksum = 0`) and bytes differ too.
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 0x7EE7);
    defer fab.deinit();

    const origin_sys = systemIdForNode(0);
    const id = lspIdOf(origin_sys, 0);

    var buf_a: [256]u8 = undefined;
    var b_a = try isis.pdu.LspBuilder.init(&buf_a, .{
        .remaining_lifetime = 900,
        .lsp_id = id,
        .sequence_number = 1,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    });
    try isis.tlvs.addExtendedIsReach(&b_a.tlvs, neighbourId7(systemIdForNode(1)), 10, &.{});
    const lsp_a_bytes = b_a.finishStamped();
    _ = try fab.nodes[0].lsdb.insert(lsp_a_bytes, null, 0);

    var buf_b: [256]u8 = undefined;
    var b_b = try isis.pdu.LspBuilder.init(&buf_b, .{
        .remaining_lifetime = 900,
        .lsp_id = id,
        .sequence_number = 1, // same sequence number as node 0's copy
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    });
    // Different reachability TLV -> different bytes and a different real
    // checksum, but the same (id, sequence_number).
    try isis.tlvs.addExtendedIsReach(&b_b.tlvs, neighbourId7(systemIdForNode(2)), 99, &.{});
    _ = try fab.nodes[1].lsdb.insert(b_b.finishStamped(), null, 0);

    // Nodes 2 and 3 hold node 0's ORIGINAL bytes (not the divergent copy),
    // so the only discrepancy in the whole fabric is node 1's body — this
    // isolates the byte-comparison check from the (already-covered)
    // presence-parity check just above it.
    _ = try fab.nodes[2].lsdb.insert(lsp_a_bytes, null, 0);
    _ = try fab.nodes[3].lsdb.insert(lsp_a_bytes, null, 0);

    // Sequence numbers alone would call this "agreement"; node 1's body differs.
    try testing.expect(!fab.lsdbsAgree());
}

test "control: a correct run trips neither invariant" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 0xA11CE);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expectEqual(@as(?anyerror, null), fab.violation);

    // And the monotonicity high-water marks match the final state, i.e. the
    // hook really did observe every node's database, not an empty one.
    var node: usize = 0;
    while (node < topo.node_count) : (node += 1) {
        var origin: usize = 0;
        while (origin < topo.node_count) : (origin += 1) {
            try testing.expectEqual(
                @as(u32, 1),
                fab.seen_seq[node * topo.node_count + origin],
            );
        }
    }
}

test "positive control: breaking the flood-drain leaves far nodes ignorant (RED)" {
    // With drain armed (correct) the line converges — asserted above. Break it:
    // onMessage inserts but never floods onward, so 2+-hop LSPs never propagate.
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 99);
    defer fab.deinit();
    fab.broken_no_drain = true;

    // F5: the outcome used to be discarded (`_ = try …`), so if breaking the
    // flood-drain had ALSO tripped the per-event safety invariant — a
    // different, unintended defect from the one this positive control means
    // to demonstrate — nothing here would have said so. Assert the specific
    // outcome: this break causes simple non-quiescence (some SRM never
    // drains because the far side never acks), not a safety violation.
    const outcome = try fab.runToConvergence(step_cap);
    try testing.expectEqual(Outcome.not_quiescent, outcome);
    try testing.expectEqual(@as(?anyerror, null), fab.violation);

    // The databases do NOT agree: D (node 3) never learns A (node 0), two hops
    // away. This is the sentinel that the flood-propagation wiring is required.
    try testing.expect(!fab.lsdbsAgree());
    try testing.expect(fab.storedSequence(3, 0) == null); // D lacks A's LSP
}

// ── the imperfect medium (wave-2 W2-54) ──────────────────────────────────────
//
// Everything above this line runs over a perfect network: no loss, no
// duplication, no reordering, and `min_lsp_transmission_interval` set past the
// horizon so the retransmit path is dead code. That is the one condition under
// which IS-IS flooding is trivially correct. The tests below turn on the
// medium `netsim` has always modelled.

/// Retransmit + CSNP intervals for the lossy runs. Both must be well inside the
/// run horizon or a dropped LSP is never resent and a diverged database is
/// never resynchronised — the two mechanisms that make flooding robust.
/// Only the retransmit timer is restored; the periodic CSNP is left inert (its
/// module default), so **retransmission** is the sole repair path in every test
/// below. Measured, not assumed — 16 seeds, 200%o loss, 20 000 ticks:
///
///   * `retransmit_interval = 40`, CSNP inert  → converged **16/16**
///   * CSNP at 400, `retransmit_interval` inert → converged **0/16**
///
/// The second row is not evidence that CSNP resync is broken: this knob is
/// `isis-flood`'s `min_lsp_transmission_interval`, which paces *every* LSP
/// transmission on a circuit, so while it sits past the run horizon no
/// mechanism can re-send a dropped LSP — a CSNP-driven PSNP request included.
///
/// The CSNP path is no longer unmeasured (audit BD-16). It is measured by the
/// `MEASURED:` tests at the bottom of this file, on the divergence a P2P fabric
/// cannot retransmit its way out of — a **restart**, where the sender holds no
/// SRM at all — with the retransmit interval left inert in every run:
///
///   * restart, SNPs dropped      → the restarted node recovers **1 of 4**
///     originators (only the one it re-originates itself)
///   * restart, SNPs reconciled   → **4 of 4**, databases agree
///   * restart, SNPs reconciled, periodic CSNP *also* inert → **4 of 4**
///     (the single adjacency-up CSNP the restarted node emits is enough)
///
/// So the answer to "does CSNP resync repair a loss on its own" is yes, by two
/// independent sub-paths: the restarted node's own CSNP claims the whole LSP-ID
/// space while listing almost nothing, and each neighbour's §7.3.15.2
/// completeness sweep floods the difference back; and, when a cadence is
/// running, the neighbours' CSNPs make the restarted node *request* what it
/// lacks by PSNP. Disabling the completeness sweep alone kills the first but not
/// the second — verified by mutation.
const lossy_opts_base = Options{
    .retransmit_interval = 40,
};

/// A shorter horizon than `step_cap`, because a retransmit timer that keeps
/// re-arming spends `netsim`'s 200 000-event ceiling on steady-state churn long
/// after the fabric has converged — and `runToConvergence` reports the event cap
/// as `.event_cap_exceeded` even when the fabric is quiesced and agreeing (the
/// event-cap check runs before the quiescence check). 20 000 ticks is ~500
/// retransmit periods, far more than convergence needs.
const lossy_step_cap: Time = 20_000;

test "lossy medium: a 4-node line still converges when 20% of messages are dropped" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var opts = lossy_opts_base;
    opts.link = .{ .latency = link_latency, .loss_permille = 200 };

    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xA11CE, opts);
    defer fab.deinit();

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lossy_step_cap));
    try testing.expect(fab.lsdbsAgree());
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        var origin: NodeId = 0;
        while (origin < 4) : (origin += 1) {
            try testing.expectEqual(@as(?u32, 1), fab.storedSequence(node, origin));
        }
    }
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
}

test "lossy medium: duplication, reordering and jitter do not corrupt any LSDB" {
    const edges = [_]Edge{
        .{ .a = 0, .b = 1, .metric = 10 },
        .{ .a = 1, .b = 2, .metric = 10 },
        .{ .a = 2, .b = 3, .metric = 10 },
        .{ .a = 3, .b = 0, .metric = 10 },
        .{ .a = 2, .b = 4, .metric = 10 },
    };
    var opts = lossy_opts_base;
    opts.link = .{
        .latency = link_latency,
        .jitter = 3,
        .loss_permille = 100,
        .dup_permille = 250,
        .reorder_permille = 250,
        .reorder_extra = 7,
    };
    var fab = try Fabric.initWithOptions(
        testing.allocator,
        .{ .node_count = 5, .edges = &edges },
        0xC0FFEE,
        opts,
    );
    defer fab.deinit();

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lossy_step_cap));
    try testing.expect(fab.lsdbsAgree());
    // The per-event invariants (no sequence regression, no LSDB overflow) held
    // throughout, not just at the end.
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
    var origin: NodeId = 0;
    while (origin < 5) : (origin += 1) {
        try testing.expectEqual(@as(?u32, 1), fab.storedSequence(0, origin));
    }
}

test "lossy medium: a seed sweep, not one hard-coded draw" {
    // The audit's F1: every result above rested on a single fixed seed. Sweep
    // instead — each seed is a different loss/duplication/reorder schedule, and
    // convergence must hold on all of them.
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var opts = lossy_opts_base;
    opts.link = .{
        .latency = link_latency,
        .loss_permille = 150,
        .dup_permille = 150,
        .reorder_permille = 150,
        .reorder_extra = 5,
    };

    var seed: u64 = 1;
    while (seed <= 32) : (seed += 1) {
        var fab = try Fabric.initWithOptions(testing.allocator, topo, seed *% 0x9E3779B97F4A7C15, opts);
        defer fab.deinit();
        const outcome = try fab.runToConvergence(lossy_step_cap);
        if (outcome != .converged or !fab.lsdbsAgree()) {
            std.debug.print(
                "seed {d} did not converge: outcome={t} agree={} violation={?}\n",
                .{ seed, outcome, fab.lsdbsAgree(), fab.violation },
            );
            return error.LossySeedDidNotConverge;
        }
    }
}

test "one-shot faults: a dropped first LSP is repaired by retransmission" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    // No probabilistic loss at all — the single scheduled `drop_once` is the
    // whole fault, so if this converges it is retransmission (or CSNP resync)
    // that did it, not luck.
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 4242, lossy_opts_base);
    defer fab.deinit();
    try fab.extra_faults.append(testing.allocator, .{
        .time = 0,
        .kind = .{ .drop_once = .{ .a = 0, .b = 1 } },
    });
    try fab.extra_faults.append(testing.allocator, .{
        .time = 0,
        .kind = .{ .dup_once = .{ .a = 1, .b = 2 } },
    });
    try fab.extra_faults.append(testing.allocator, .{
        .time = 0,
        .kind = .{ .delay_once = .{ .a = 2, .b = 3, .extra = 37 } },
    });

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lossy_step_cap));
    try testing.expect(fab.lsdbsAgree());
    try testing.expectEqual(@as(?u32, 1), fab.storedSequence(3, 0)); // A's LSP reached D
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
}

// ── the CSNP resync path, MEASURED (audit BD-16) ────────────────────────────
//
// Every lossy test above repairs itself by **retransmission**: on a P2P circuit
// `isis-lsdb` clears SRM only once the neighbour demonstrably holds the LSP (a
// PSNP ack, or a summary comparing `.same`), so an undelivered LSP always leaves
// SRM set at the sender and the retransmit timer alone brings it back. A CSNP in
// that situation can only re-set an SRM that is already set — which is why the
// audit's sweep with the retransmit interval left inert converged 0/16 and the
// CSNP path's own repair ability stayed unmeasured. (`min_lsp_transmission_
// interval` paces *every* transmission on a circuit, so parking it past the run
// horizon stops the send whatever set the flag.)
//
// The divergence a P2P fabric cannot retransmit its way out of is one where the
// sender holds no SRM at all: a **restart**. `Fabric.restart` builds it, and the
// two runs below differ in exactly one thing — whether CSNP/PSNP PDUs are
// reconciled — with the retransmit interval left at its inert default in BOTH,
// so retransmission cannot be what repaired anything.

const restart_node: NodeId = 2;
const restart_time: Time = 5_000;

/// Run the line topology with node 2 cold-restarting mid-run, and report how
/// many of the four originators it holds at the end.
fn runRestart(ignore_snp: bool, csnp_interval_ticks: Time) !struct { held: usize, agree: bool, violation: ?anyerror } {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    // Retransmission is INERT (the module default): whatever repairs the
    // restarted database, it is not the retransmit timer.
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xB16, .{
        .csnp_interval = csnp_interval_ticks,
    });
    defer fab.deinit();
    fab.restart = .{ .node = restart_node, .time = restart_time };
    fab.ignore_snp = ignore_snp;

    _ = try fab.runToConvergence(lossy_step_cap);

    var held: usize = 0;
    var origin: NodeId = 0;
    while (origin < 4) : (origin += 1) {
        if (fab.storedSequence(restart_node, origin) != null) held += 1;
    }
    return .{ .held = held, .agree = fab.lsdbsAgree(), .violation = fab.violation };
}

test "MEASURED: the CSNP path repairs a restarted database that retransmission cannot" {
    // Control: SNPs dropped. The restarted node re-originates its own LSP and
    // that is all it ever holds again — its neighbours have no SRM toward it, so
    // nothing re-floods them and no timer can help.
    const without = try runRestart(true, 400);
    try testing.expectEqual(@as(usize, 1), without.held); // its own LSP only
    try testing.expect(!without.agree);
    try testing.expectEqual(@as(?anyerror, null), without.violation);

    // The measurement: with SNPs reconciled — same topology, same seed, same
    // inert retransmit interval — the database comes back in full.
    const with = try runRestart(false, 400);
    try testing.expectEqual(@as(usize, 4), with.held);
    try testing.expect(with.agree);
    try testing.expectEqual(@as(?anyerror, null), with.violation);
}

test "MEASURED: the repair survives an inert CSNP cadence (the adjacency-up CSNP does it)" {
    // ISO §7.3.15.2 has a P2P circuit send a CSNP when the adjacency comes up,
    // not only on a cadence. The restarted node's fresh scheduler emits exactly
    // that one CSNP; it claims the whole LSP-ID space while listing only its own
    // LSP, so each neighbour's completeness sweep flags everything else for
    // flooding back. Measured with the periodic cadence parked past the horizon.
    const with = try runRestart(false, csnp_interval);
    try testing.expectEqual(@as(usize, 4), with.held);
    try testing.expect(with.agree);
}

test "one-shot faults: a partition that heals re-synchronises both sides" {
    const edges = [_]Edge{
        .{ .a = 0, .b = 1, .metric = 10 },
        .{ .a = 1, .b = 2, .metric = 10 },
        .{ .a = 2, .b = 3, .metric = 10 },
    };
    const topo = Topology{ .node_count = 4, .edges = &edges };
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0x5EED, lossy_opts_base);
    defer fab.deinit();

    // Cut {0,1} from {2,3} before anything has flooded, then heal well before
    // the horizon. A partition is not a `link_down`: it is applied by netsim as
    // a cut across the whole graph and reversed by id, and nothing in this
    // module used it.
    const cut = [_]NodeId{ 0, 1 };
    try fab.extra_faults.append(testing.allocator, .{
        .time = 0,
        .kind = .{ .partition = .{ .id = 1, .cut = &cut } },
    });
    try fab.extra_faults.append(testing.allocator, .{
        .time = 300,
        .kind = .{ .heal = .{ .id = 1 } },
    });

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lossy_step_cap));
    // After the heal every node must hold every originator again — the state a
    // partition-only run (which the harness used to stop at) cannot reach.
    try testing.expect(fab.lsdbsAgree());
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        var origin: NodeId = 0;
        while (origin < 4) : (origin += 1) {
            try testing.expect(fab.storedSequence(node, origin) != null);
        }
    }
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
}

// ── the lossy medium, MEASURED ───────────────────────────────────────────────
//
// The tests above show that flooding converges over an imperfect medium; these
// say how much the imperfection costs. Each run is one deterministic seed, the
// numbers are sums over a fixed seed set, and every setting has a control: a
// medium whose loss is silently ignored would show zero drops and the same
// convergence time as a perfect one, and the positive controls below fail on
// exactly that.

const Sweep = struct {
    converged: u32 = 0,
    agreed: u32 = 0,
    drops: u64 = 0,
    lsp_tx: u64 = 0,
    /// Sum and worst case of `Stats.last_change` over the seeds.
    change_sum: Time = 0,
    change_max: Time = 0,
};

/// Run the 4-node line over `link` for seeds 1..=`seeds` and total the outcome.
fn sweepLine(link: netsim.LinkConfig, overrides: []const LinkOverride, seeds: u64) !Sweep {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var opts = lossy_opts_base;
    opts.link = link;
    opts.link_overrides = overrides;
    var out: Sweep = .{};
    var seed: u64 = 1;
    while (seed <= seeds) : (seed += 1) {
        var fab = try Fabric.initWithOptions(testing.allocator, topo, seed *% 0x9E3779B97F4A7C15, opts);
        defer fab.deinit();
        const outcome = try fab.runToConvergence(lossy_step_cap);
        if (outcome == .converged) out.converged += 1;
        if (fab.lsdbsAgree()) out.agreed += 1;
        out.drops += fab.stats.net_dropped;
        out.lsp_tx += fab.stats.lsp_tx;
        out.change_sum += fab.stats.last_change;
        out.change_max = @max(out.change_max, fab.stats.last_change);
    }
    return out;
}

test "MEASURED: convergence time and LSP retransmissions grow with the loss rate" {
    const seeds: u64 = 16;
    // Measured (Debug, 16 seeds; permille: drops / lsp_tx /
    // last_change mean / max): 0: 0/192/9/9 · 50: 32/220/35/86 ·
    // 100: 91/269/67/129 · 200: 167/338/84/129 · 300: 209/363/92/129.
    // Not printed: the test lanes treat any stderr on a passing run as a FAIL.
    const rates = [_]u16{ 0, 50, 100, 200, 300 };
    var pts: [rates.len]Sweep = undefined;
    for (rates, 0..) |permille, i| {
        pts[i] = try sweepLine(.{ .latency = link_latency, .loss_permille = permille }, &.{}, seeds);
    }

    // Flooding converges at every rate, on every seed — the claim under test.
    for (pts) |p| {
        try testing.expectEqual(@as(u32, seeds), p.converged);
        try testing.expectEqual(@as(u32, seeds), p.agreed);
    }

    // Positive control 1: loss really happens. A perfect medium drops nothing
    // (no fault is scheduled), every lossy one does, and more loss drops more.
    try testing.expectEqual(@as(u64, 0), pts[0].drops);
    var i: usize = 1;
    while (i < rates.len) : (i += 1) {
        try testing.expect(pts[i].drops > 0);
        try testing.expect(pts[i].drops > pts[i - 1].drops);
    }

    // Positive control 2: the cost shows up where it should. With no loss the
    // fabric settles at once; with loss it waits out retransmit timers, so it is
    // strictly slower, and sends more LSPs than the lossless minimum.
    try testing.expect(pts[0].change_sum < pts[2].change_sum);
    try testing.expect(pts[2].change_sum < pts[4].change_sum);
    try testing.expect(pts[0].lsp_tx < pts[4].lsp_tx);
    // Bound: measured worst case over 16 seeds at 30% loss is 129 ticks (three
    // 40-tick retransmit periods after the ~9-tick lossless settle); 400 leaves
    // headroom for a different seed set without hiding a real regression.
    try testing.expect(pts[4].change_max <= 400);
}

test "lossy medium: a per-link override impairs exactly that link" {
    // Only the middle link B-C is lossy; A-B and C-D stay perfect.
    const only_bc = [_]LinkOverride{
        .{ .a = 1, .b = 2, .link = .{ .latency = link_latency, .loss_permille = 500 } },
    };
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var opts = lossy_opts_base;
    opts.link_overrides = &only_bc;
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xB0B, opts);
    defer fab.deinit();

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lossy_step_cap));
    try testing.expect(fab.lsdbsAgree());
    // The impaired link lost messages; the perfect ones lost none.
    try testing.expect(fab.dropsBetween(1, 2) + fab.dropsBetween(2, 1) > 0);
    try testing.expectEqual(@as(u64, 0), fab.dropsBetween(0, 1) + fab.dropsBetween(1, 0));
    try testing.expectEqual(@as(u64, 0), fab.dropsBetween(2, 3) + fab.dropsBetween(3, 2));

    // Control: the same seed with no override drops nothing anywhere.
    var clean = try Fabric.initWithOptions(testing.allocator, topo, 0xB0B, lossy_opts_base);
    defer clean.deinit();
    try testing.expectEqual(Outcome.converged, try clean.runToConvergence(lossy_step_cap));
    try testing.expectEqual(@as(u64, 0), clean.stats.net_dropped);
}

test "lossy medium: duplication alone is counted and harmless" {
    // Duplication alone (no loss): the medium injects duplicates (seen in the
    // counters) and the fabric still settles with one LSP per originator.
    const s = try sweepLine(.{ .latency = link_latency, .dup_permille = 300 }, &.{}, 8);
    try testing.expectEqual(@as(u32, 8), s.converged);
    try testing.expectEqual(@as(u32, 8), s.agreed);
    try testing.expectEqual(@as(u64, 0), s.drops);
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 5, .{
        .retransmit_interval = 40,
        .link = .{ .latency = link_latency, .dup_permille = 300 },
    });
    defer fab.deinit();
    _ = try fab.runToConvergence(lossy_step_cap);
    try testing.expect(fab.stats.net_duplicated > 0);
}

test "determinism: a lossy run replays byte-for-byte, and a re-run of the same Fabric matches" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var opts = lossy_opts_base;
    opts.link = .{ .latency = link_latency, .jitter = 2, .loss_permille = 200, .dup_permille = 100, .reorder_permille = 100, .reorder_extra = 5 };

    var f1 = try Fabric.initWithOptions(testing.allocator, topo, 0xD1CE, opts);
    defer f1.deinit();
    var f2 = try Fabric.initWithOptions(testing.allocator, topo, 0xD1CE, opts);
    defer f2.deinit();
    _ = try f1.runToConvergence(lossy_step_cap);
    _ = try f2.runToConvergence(lossy_step_cap);
    try testing.expect(std.meta.eql(f1.stats, f2.stats));
    try testing.expect(f1.last_log.eql(&f2.last_log));
    try testing.expect(f1.stats.net_dropped > 0);

    // The reset contract: the very same Fabric driven again starts from the t=0
    // baseline (netsim calls `reset`), so it reproduces its own first run.
    const first = f1.stats;
    _ = try f1.runToConvergence(lossy_step_cap);
    try testing.expect(std.meta.eql(first, f1.stats));
    try testing.expect(f1.last_log.eql(&f2.last_log));
}

// ── LSP aging, refresh and purge in the run ─────────────────────────────────
//
// `Options.aging` drives `isis-lsdb`'s `tick` from the simulated clock on every
// node. Defaults are ISO's own numbers at one tick = one second: MaxAge 1200, an
// originator refreshes when 300 remain (i.e. at age 900), ZeroAgeLifetime 60,
// aging timer every 10 ticks.

const age_ring = [_]Edge{
    .{ .a = 0, .b = 1, .metric = 10 },
    .{ .a = 1, .b = 2, .metric = 10 },
    .{ .a = 2, .b = 3, .metric = 10 },
    .{ .a = 3, .b = 0, .metric = 10 },
};

test "aging: steady state over several lifetimes — every LSP refreshed, none purged" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xA6E, .{ .aging = .{} });
    defer fab.deinit();

    // 4 000 ticks = 3.3 MaxAges. Refreshes fall at ages 900, 1800, 2700, 3600.
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(4_000));
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
    try testing.expect(fab.lsdbsAgree());

    // Nothing was purged or removed — while the aging path demonstrably ran: 4
    // nodes × 4 refreshes, so every originator is at sequence 1 + 4 everywhere.
    try testing.expectEqual(@as(u64, 0), fab.stats.purges_entered);
    try testing.expectEqual(@as(u64, 0), fab.stats.purges_removed);
    try testing.expectEqual(@as(u64, 16), fab.stats.refreshes);
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        try testing.expectEqual(@as(u32, 5), fab.selfSequence(node));
        var origin: NodeId = 0;
        while (origin < 4) : (origin += 1) {
            try testing.expectEqual(@as(?u32, 5), fab.storedSequence(node, origin));
            // Refreshed at age 3 600, so ~600 of 1 200 remain at the end, never 0.
            const rem = fab.remainingLifetime(node, origin).?;
            try testing.expect(rem > 300 and rem <= 1_200);
        }
    }
    // SPF still routes over the aged database.
    try testing.expectEqual(systemIdForNode(1), (try fab.reaches(testing.allocator, 0, 3)).?);
}

test "aging: refresh survives a lossy medium" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var seed: u64 = 1;
    var refreshes: u64 = 0;
    var drops: u64 = 0;
    while (seed <= 8) : (seed += 1) {
        var fab = try Fabric.initWithOptions(testing.allocator, topo, seed *% 0x9E3779B97F4A7C15, .{
            .aging = .{},
            .retransmit_interval = 40,
            .link = .{ .latency = link_latency, .loss_permille = 200 },
        });
        defer fab.deinit();
        try testing.expectEqual(Outcome.converged, try fab.runToConvergence(4_000));
        try testing.expectEqual(@as(?anyerror, null), fab.violation);
        try testing.expect(fab.lsdbsAgree());
        try testing.expectEqual(@as(u64, 0), fab.stats.purges_entered);
        refreshes += fab.stats.refreshes;
        drops += fab.stats.net_dropped;
    }
    try testing.expectEqual(@as(u64, 8 * 16), refreshes);
    try testing.expect(drops > 0); // the loss was real
}

test "aging: an originator that dies is purged everywhere, then removed, and SPF drops it" {
    // Ring A-B-C-D-A; C (node 2) crashes at t = 1000, after its refresh at 900.
    // Nobody is told — only aging can remove its LSP: the copies last refreshed
    // at ~902-906 reach Remaining Lifetime 0 at ~2102-2106 (first tick: 2110).
    const dead: NodeId = 2;
    const Run = struct {
        fn go(horizon: Time) !Fabric {
            var fab = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &age_ring }, 0xDEAD, .{ .aging = .{} });
            errdefer fab.deinit();
            fab.crash = .{ .node = dead, .time = 1_000 };
            try testing.expectEqual(Outcome.converged, try fab.runToConvergence(horizon));
            try testing.expectEqual(@as(?anyerror, null), fab.violation);
            return fab;
        }
    };
    const alive = [_]NodeId{ 0, 1, 3 };

    // Before MaxAge: the dead node's LSP is still there and still routed to.
    {
        var fab = try Run.go(1_500);
        defer fab.deinit();
        for (alive) |n| {
            try testing.expect(fab.holds(n, dead) and !fab.holdsPurge(n, dead));
            try testing.expect(fab.remainingLifetime(n, dead).? > 0);
        }
        try testing.expect((try fab.reaches(testing.allocator, 0, dead)) != null);
        try testing.expectEqual(@as(u64, 0), fab.stats.purges_entered);
    }
    // Just after MaxAge: the purge is in every alive database (flooded as a
    // header-only zero-lifetime LSP), held for ZeroAgeLifetime, and SPF has
    // already stopped using the dead node.
    {
        var fab = try Run.go(2_130);
        defer fab.deinit();
        for (alive) |n| try testing.expect(fab.holdsPurge(n, dead));
        try testing.expect(fab.stats.purges_entered >= 1);
        try testing.expectEqual(@as(u64, 0), fab.stats.purges_removed);
        try testing.expect((try fab.reaches(testing.allocator, 0, dead)) == null);
        try testing.expect((try fab.reaches(testing.allocator, 0, 1)) != null);
    }
    // After ZeroAgeLifetime: removed everywhere; the survivors agree and their own
    // LSPs kept refreshing throughout.
    {
        var fab = try Run.go(3_000);
        defer fab.deinit();
        for (alive) |n| {
            try testing.expect(!fab.holds(n, dead));
            try testing.expect(fab.holds(n, n));
            try testing.expect(fab.selfSequence(n) >= 3);
        }
        try testing.expectEqual(@as(u64, 3), fab.stats.purges_removed);
        try testing.expect(fab.lsdbsAgree());
        try testing.expect((try fab.reaches(testing.allocator, 0, dead)) == null);
        try testing.expect((try fab.reaches(testing.allocator, 0, 1)) != null);
        // Nothing but the dead node's LSP was ever purged.
        try testing.expect(fab.stats.purges_entered <= 3);
    }
}

test "aging: NEGATIVE CONTROL — with refresh disabled every LSP is purged in steady state" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);

    // Control: with refresh the identical fabric, same horizon, purges nothing.
    var live = try Fabric.initWithOptions(testing.allocator, topo, 0xC0DE, .{ .aging = .{} });
    defer live.deinit();
    try testing.expectEqual(Outcome.converged, try live.runToConvergence(1_230));
    try testing.expectEqual(@as(u64, 0), live.stats.purges_entered);
    try testing.expectEqual(@as(u64, 4), live.stats.refreshes);

    // Refresh off: at ~1206-1209 every copy of another node's LSP reaches
    // Remaining Lifetime 0 (first tick after: 1210), so at 1230 all 12 foreign
    // copies are purges, while each node's own LSP is never purged by its own
    // aging (it is flagged for refresh — and ignored).
    var dead = try Fabric.initWithOptions(testing.allocator, topo, 0xC0DE, .{ .aging = .{ .refresh = false } });
    defer dead.deinit();
    _ = try dead.runToConvergence(1_230);
    try testing.expectEqual(@as(?anyerror, null), dead.violation);
    try testing.expectEqual(@as(u64, 0), dead.stats.refreshes);
    try testing.expect(dead.stats.purges_entered >= 12);
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        var origin: NodeId = 0;
        while (origin < 4) : (origin += 1) {
            if (origin == node) {
                try testing.expect(!dead.holdsPurge(node, origin));
            } else {
                try testing.expect(dead.holdsPurge(node, origin));
            }
        }
    }
    // And the fabric no longer agrees on live topology: nobody can route.
    try testing.expect((try dead.reaches(testing.allocator, 0, 3)) == null);
    try testing.expect((try live.reaches(testing.allocator, 0, 3)) != null);
}

test "aging: replaying an aging run reproduces it (reset restores the aging state)" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0x5EED, .{ .aging = .{} });
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(2_000));
    const first = fab.stats;
    const seq = fab.selfSequence(0);
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(2_000));
    try testing.expect(std.meta.eql(first, fab.stats));
    try testing.expectEqual(seq, fab.selfSequence(0));
    try testing.expect(fab.stats.refreshes > 0);
}

test "TEETH: a live LSP vanishing during an aging run is still a violation" {
    // With aging on the sequence invariant must still catch an LSP that leaves
    // the database WITHOUT having been purged first (a purge-then-remove is the
    // only legal exit). `broken_wipe_node` drops a whole database mid-run.
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0x5E9, .{ .aging = .{} });
    defer fab.deinit();
    fab.broken_wipe_node = 2;
    try testing.expectEqual(Outcome.safety_violated, try fab.runToConvergence(2_000));
    try testing.expectEqual(@as(?anyerror, error.SequenceRegression), fab.violation);
}

// ── LAN (broadcast) circuits ─────────────────────────────────────────────────
//
// SPEC §12. One LAN of four routers (nodes 0..3) with a point-to-point tail
// 0 — 4 — 5 hanging off member 0. The default SNPAs order the members by node
// number, so with equal priorities node 3 is the DIS.

const lan_members = [_]LanMember{ .{ .node = 0 }, .{ .node = 1 }, .{ .node = 2 }, .{ .node = 3 } };
const lan_segments = [_]Lan{.{ .members = &lan_members, .metric = 10 }};
const lan_tail = [_]Edge{
    .{ .a = 0, .b = 4, .metric = 10 },
    .{ .a = 4, .b = 5, .metric = 10 },
};
const lan_topo = Topology{ .node_count = 6, .edges = &lan_tail, .lans = &lan_segments };

/// An LSP's #22 neighbour ids as `holder` stores them for `origin`'s own LSP.
fn neighbourIdsOf(fab: *const Fabric, holder: NodeId, origin: NodeId, out: *[8][7]u8) !usize {
    const v = fab.nodes[holder].lsdb.get(lspIdOf(systemIdForNode(origin), 0), 0) orelse return error.NotHeld;
    const lsp = try isis.Lsp.decode(v.bytes);
    var n: usize = 0;
    var tlv_it = lsp.tlvIterator();
    while (try tlv_it.next()) |t| {
        if (t.code != isis.tlvs.code.extended_is_reachability) continue;
        var eit = isis.tlvs.ExtIsReachIterator.init(t.value);
        while (try eit.next()) |e| {
            out[n] = e.neighbour_id;
            n += 1;
        }
    }
    return n;
}

test "LAN: 4 routers + a P2P tail converge; the DIS originates the pseudonode; members list it, not each other" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 0x1A4);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect(fab.lsdbsAgree());

    // Everyone on the LAN elected node 3 (equal priority, highest SNPA); the
    // tail nodes are not on it.
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        try testing.expectEqual(@as(?NodeId, 3), fab.disOf(node, 0));
        try testing.expectEqual(node == 3, fab.isDis(node, 0));
    }
    try testing.expectEqual(@as(?NodeId, null), fab.disOf(4, 0));

    // Every node — LAN or tail — holds the pseudonode LSP at sequence 1 and all
    // six router LSPs; nobody holds a pseudonode LSP of any other DIS.
    node = 0;
    while (node < 6) : (node += 1) {
        try testing.expectEqual(@as(?u32, 1), fab.pseudonodeSequence(node, 0, 3));
        try testing.expectEqual(@as(?u32, null), fab.pseudonodeSequence(node, 0, 2));
        var origin: NodeId = 0;
        while (origin < 6) : (origin += 1) try testing.expect(fab.storedSequence(node, origin) != null);
    }

    // The pseudonode LSP lists the four members.
    var members: [8]NodeId = undefined;
    try testing.expectEqual(@as(?usize, 4), fab.pseudonodeMembers(5, 0, 3, &members));
    try testing.expectEqualSlices(NodeId, &.{ 0, 1, 2, 3 }, members[0..4]);

    // A LAN-only member lists exactly one neighbour — the pseudonode (DIS
    // system-id ++ circuit id 1), metric-carrying entry, NOT the other three.
    var ids: [8][7]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try neighbourIdsOf(&fab, 5, 1, &ids));
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 4, 1 }, &ids[0]);
    // The member with the tail lists the pseudonode and its P2P neighbour.
    try testing.expectEqual(@as(usize, 2), try neighbourIdsOf(&fab, 5, 0, &ids));

    // Quiescent, and nothing was lost: the LAN needed no repair.
    try testing.expect(fab.allQuiescent());
    try testing.expectEqual(@as(u64, 0), fab.stats.net_dropped);
}

test "LAN: SPF routes through the pseudonode and composes with the P2P tail" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 0x1A5);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));

    // The point-to-point part: the tail reaches the LAN member it hangs off.
    try testing.expectEqual(systemIdForNode(4), (try fab.reaches(testing.allocator, 5, 4)).?);
    try testing.expectEqual(systemIdForNode(4), (try fab.reaches(testing.allocator, 0, 5)).?);
    var t5 = try fab.routes(testing.allocator, 5);
    defer t5.deinit();
    try testing.expectEqual(@as(u64, 20), t5.lookup(systemIdForNode(0)).?.metric);

    // LAN transit (isis-spf,): members reach each other in
    // one LAN hop at their own metric toward the pseudonode (10), and the tail
    // reaches the far members through member 0: 5 → 4 → 0 → 3 = 30. Until
    // isis-spf gained pseudonode transit this test pinned the opposite (the
    // LAN members were unreachable from one another).
    try testing.expectEqual(systemIdForNode(2), (try fab.reaches(testing.allocator, 1, 2)).?);
    var t1 = try fab.routes(testing.allocator, 1);
    defer t1.deinit();
    try testing.expectEqual(@as(u64, 10), t1.lookup(systemIdForNode(2)).?.metric);
    try testing.expectEqual(systemIdForNode(4), (try fab.reaches(testing.allocator, 5, 3)).?);
    try testing.expectEqual(@as(u64, 30), t5.lookup(systemIdForNode(3)).?.metric);
    try testing.expectEqual(systemIdForNode(0), (try fab.reaches(testing.allocator, 3, 5)).?);
    // The pseudonode is never a destination.
    try testing.expectEqual(@as(usize, 6), t5.routes.len);
}

const lan_failover_step: Time = 20_000;

test "LAN: DIS preemption — a raised priority takes the DIS, the old pseudonode LSP is purged, the new one floods" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 0xFA11);
    defer fab.deinit();
    // Node 1 raises its priority at t=5000: every member re-elects at once
    // (ISO 10589 §8.4.5: immediate preemption, no hold-down).
    try fab.setLanPriorityAt(0, 1, 100, 5_000);
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lan_failover_step));
    try testing.expect(fab.lsdbsAgree());

    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        try testing.expectEqual(@as(?NodeId, 1), fab.disOf(node, 0));
    }
    // The old DIS resigned: its pseudonode LSP is a purge (sequence 2) at EVERY
    // node, the new DIS's LSP is live (sequence 1) and lists all four members.
    node = 0;
    while (node < 6) : (node += 1) {
        try testing.expectEqual(@as(?u32, 2), fab.pseudonodeSequence(node, 0, 3));
        try testing.expect(fab.holdsPseudonodePurge(node, 0, 3));
        try testing.expectEqual(@as(?u32, 1), fab.pseudonodeSequence(node, 0, 1));
        try testing.expect(!fab.holdsPseudonodePurge(node, 0, 1));
    }
    var members: [8]NodeId = undefined;
    try testing.expectEqual(@as(?usize, 4), fab.pseudonodeMembers(5, 0, 1, &members));
    // Every member re-originated once, naming the new pseudonode.
    var ids: [8][7]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try neighbourIdsOf(&fab, 5, 2, &ids));
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 2, 1 }, &ids[0]);
    try testing.expectEqual(@as(u32, 2), fab.selfSequence(2));
    // The tail node never re-originated: it is not on the LAN.
    try testing.expectEqual(@as(u32, 1), fab.selfSequence(5));
}

test "LAN: DIS crash — peers declare it dead, elect the next, the dead pseudonode LSP ages out" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 0xDEAD, .{ .aging = .{} });
    defer fab.deinit();
    // The DIS (node 3) dies at t=1000, after its refresh at 900. Nobody is told;
    // its peers notice `lan_hold_time` (30) later.
    fab.crash = .{ .node = 3, .time = 1_000 };

    // Just after detection: node 2 (next-highest SNPA) is DIS in every survivor's
    // view and its pseudonode LSP lists the three survivors; the dead DIS's
    // pseudonode LSP is still held live (it can only age out).
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(1_500));
    var node: NodeId = 0;
    while (node < 3) : (node += 1) try testing.expectEqual(@as(?NodeId, 2), fab.disOf(node, 0));
    var members: [8]NodeId = undefined;
    try testing.expectEqual(@as(?usize, 3), fab.pseudonodeMembers(5, 0, 2, &members));
    try testing.expectEqualSlices(NodeId, &.{ 0, 1, 2 }, members[0..3]);
    try testing.expect(fab.pseudonodeSequence(0, 0, 3) != null);
    try testing.expect(!fab.holdsPseudonodePurge(0, 0, 3));

    // Long after: the dead DIS's pseudonode LSP and router LSP were purged and
    // removed everywhere alive, the survivors agree, and the new DIS keeps
    // refreshing its own pseudonode LSP.
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(4_000));
    try testing.expect(fab.lsdbsAgree());
    for ([_]NodeId{ 0, 1, 2, 4, 5 }) |n| {
        try testing.expectEqual(@as(?u32, null), fab.pseudonodeSequence(n, 0, 3));
        try testing.expect(!fab.holds(n, 3));
        try testing.expect(fab.pseudonodeSequence(n, 0, 2).? > 1);
    }
    try testing.expect(fab.stats.purges_removed > 0);
}

const LanRun = struct { agree: usize, converged: usize, dropped: u64, snp_tx: u64, last_change_sum: Time };

fn runLossyLan(seeds: u64, loss: u16, lan_csnp: bool) !LanRun {
    var r: LanRun = .{ .agree = 0, .converged = 0, .dropped = 0, .snp_tx = 0, .last_change_sum = 0 };
    var seed: u64 = 1;
    while (seed <= seeds) : (seed += 1) {
        var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, seed, .{
            .link = .{ .latency = link_latency, .loss_permille = loss },
            .retransmit_interval = 40,
            .csnp_interval = 20,
            .lan_csnp = lan_csnp,
        });
        defer fab.deinit();
        const out = try fab.runToConvergence(2_000);
        if (out == .converged) r.converged += 1;
        if (fab.lsdbsAgree()) r.agree += 1;
        r.dropped += fab.stats.net_dropped;
        r.snp_tx += fab.stats.snp_tx;
        r.last_change_sum += fab.stats.last_change;
    }
    return r;
}

test "MEASURED: a lossy LAN converges through the DIS's CSNPs; without them it stays behind" {
    // 48 LAN runs take ~47 s in Debug and well under a second optimized; the
    // Debug lane keeps 4 seeds, which still show every property below (the
    // CSNP-off control agreed on 0 of 16).
    const seeds: usize = if (@import("builtin").mode == .debug) 4 else 16;
    // Lossless control: nothing dropped, every seed agrees.
    const clean = try runLossyLan(seeds, 0, true);
    try testing.expectEqual(@as(u64, 0), clean.dropped);
    try testing.expectEqual(@as(usize, seeds), clean.agree);

    // 20 % loss, CSNPs on: loss really happened, and every seed still converges
    // and agrees — on the LAN an LSP is sent once (SRM is cleared on
    // transmission), so only the CSNP/PSNP exchange can have repaired it.
    const with = try runLossyLan(seeds, 200, true);
    try testing.expect(with.dropped > 0);
    try testing.expectEqual(@as(usize, seeds), with.converged);
    try testing.expectEqual(@as(usize, seeds), with.agree);
    // ... and it took longer than the clean run.
    try testing.expect(with.last_change_sum > clean.last_change_sum);

    // NEGATIVE CONTROL: the identical runs with the DIS's CSNPs switched off.
    // Loss is the same, so lost LSPs are simply never repaired: some LSDB stays
    // behind. If the LAN path passed by accident (e.g. through the P2P
    // retransmission of the tail), this would agree everywhere.
    const without = try runLossyLan(seeds, 200, false);
    try testing.expect(without.dropped > 0);
    try testing.expect(without.agree < seeds);
    try testing.expect(with.agree > without.agree);
}

test "LAN: a per-member-pair override impairs exactly that pair; the other pairs stay clean" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 0x0FF, .{
        .link_overrides = &.{.{ .a = 1, .b = 2, .link = .{ .latency = link_latency, .loss_permille = 500 } }},
        .csnp_interval = 20,
        .retransmit_interval = 40,
    });
    defer fab.deinit();
    _ = try fab.runToConvergence(2_000);
    try testing.expect(fab.lsdbsAgree());
    try testing.expect(fab.dropsBetween(1, 2) + fab.dropsBetween(2, 1) > 0);
    try testing.expectEqual(@as(u64, 0), fab.dropsBetween(0, 1) + fab.dropsBetween(1, 0));
    try testing.expectEqual(@as(u64, 0), fab.dropsBetween(2, 3) + fab.dropsBetween(3, 2));
}

test "determinism: a LAN run with a preemption replays byte-for-byte and a re-run matches" {
    const Build = struct {
        fn make(gpa: Allocator) !Fabric {
            var fab = try Fabric.initWithOptions(gpa, lan_topo, 0xBEEF, .{
                .link = .{ .latency = link_latency, .loss_permille = 100 },
                .retransmit_interval = 40,
                .csnp_interval = 20,
            });
            errdefer fab.deinit();
            try fab.setLanPriorityAt(0, 0, 90, 600);
            return fab;
        }
    };
    var f1 = try Build.make(testing.allocator);
    defer f1.deinit();
    var f2 = try Build.make(testing.allocator);
    defer f2.deinit();
    _ = try f1.runToConvergence(2_000);
    _ = try f2.runToConvergence(2_000);
    try testing.expect(std.meta.eql(f1.stats, f2.stats));
    try testing.expect(f1.last_log.eql(&f2.last_log));
    try testing.expectEqual(@as(?NodeId, 0), f1.disOf(2, 0));

    // Reset restores t=0 (elections, views, pseudonode sequence): the same Fabric
    // driven again reproduces its first run.
    const first = f1.stats;
    _ = try f1.runToConvergence(2_000);
    try testing.expect(std.meta.eql(first, f1.stats));
    try testing.expect(f1.last_log.eql(&f2.last_log));
    try testing.expectEqual(@as(?u32, 1), f1.pseudonodeSequence(2, 0, 0));
}

// ── direct-drive tests: the handlers called one PDU at a time ──────────────
//
// Some paths no scenario reaches on its own (no node in a scenario ever loses
// its sequence number, so nobody is ever challenged) or reaches only as a
// difference in traffic. These drive the protocol callbacks directly against a
// real `netsim.Sim` holding the same nodes and links a run would.

const Direct = struct {
    log: netsim.Log = .{},
    sim: netsim.Sim = undefined,

    /// Build the fabric's nodes and links in `d.sim` and start every node at t=0.
    fn start(d: *Direct, fab: *Fabric) !void {
        d.sim = netsim.Sim.init(testing.allocator, 1, fab.protocol(), &d.log, 10_000, 100_000);
        g_active_fabric = fab;
        defer g_active_fabric = null;
        try buildScenario(&d.sim);
        var n: NodeId = 0;
        while (n < fab.nodes.len) : (n += 1) try Fabric.onStart(fab, &d.sim, n);
    }

    fn deinit(d: *Direct) void {
        d.sim.deinit();
        d.log.deinit(testing.allocator);
    }
};

/// A well-formed, checksummed copy of LSP `id` at `seq`, as a peer would send it.
fn foreignCopy(buf: []u8, id: isis_lsdb.LspId, seq: u32) ![]const u8 {
    var b = try isis.pdu.LspBuilder.init(buf, .{
        .remaining_lifetime = 1_200,
        .lsp_id = id,
        .sequence_number = seq,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    });
    return b.finishStamped();
}

test "LAN: a CSNP from a non-DIS member, and a PSNP sent to a non-DIS member, are ignored" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 1);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    try testing.expectEqual(@as(?NodeId, 3), fab.disOf(2, 0));

    const unknown = lspIdOf(systemIdForNode(42), 0);
    const entries = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1_000, .lsp_id = unknown, .sequence_number = 5, .checksum = 0x5555 }};
    var scratch: [512]u8 = undefined;
    const from1 = neighbourId7(systemIdForNode(1));
    try Fabric.onMessage(&fab, &d.sim, 2, 1, try isis_flood.snp.buildCsnp(&scratch, from1, false, @splat(0), @splat(0xFF), &entries));
    try testing.expect(fab.nodes[2].lsdb.get(unknown, 0) == null);
    try Fabric.onMessage(&fab, &d.sim, 2, 1, try isis_flood.snp.buildPsnp(&scratch, from1, false, &entries));
    try testing.expect(fab.nodes[2].lsdb.get(unknown, 0) == null);

    // Control: the same CSNP from the DIS is acted on (the LSP is requested).
    const from3 = neighbourId7(systemIdForNode(3));
    try Fabric.onMessage(&fab, &d.sim, 2, 3, try isis_flood.snp.buildCsnp(&scratch, from3, false, @splat(0), @splat(0xFF), &entries));
    try testing.expect(fab.nodes[2].lsdb.get(unknown, 0).?.is_request);
}

test "challenges (§7.3.16.1): a newer copy of our LSP or pseudonode LSP is out-originated, by LSP or by SNP" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 2, .{ .aging = .{} });
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    var buf: [128]u8 = undefined;
    var scratch: [512]u8 = undefined;
    try testing.expectEqual(@as(u32, 1), fab.selfSequence(4));

    // Router LSP, challenged by an LSP: the owner lands above the challenger.
    try Fabric.onMessage(&fab, &d.sim, 4, 0, try foreignCopy(&buf, lspIdOf(systemIdForNode(4), 0), 10));
    try testing.expectEqual(@as(u32, 11), fab.selfSequence(4));
    try testing.expectEqual(@as(?u32, 11), fab.storedSequence(4, 4));

    // Router LSP, challenged by an SNP: the next aging pass lands above it.
    const own4 = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1_000, .lsp_id = lspIdOf(systemIdForNode(4), 0), .sequence_number = 20, .checksum = 0x2020 }};
    try Fabric.onMessage(&fab, &d.sim, 4, 0, try isis_flood.snp.buildCsnp(&scratch, neighbourId7(systemIdForNode(0)), false, @splat(0), @splat(0xFF), &own4));
    try fab.ageNode(&d.sim, 4, 0);
    try testing.expectEqual(@as(u32, 21), fab.selfSequence(4));

    // The DIS's pseudonode LSP, challenged by an LSP.
    try testing.expect(fab.isDis(3, 0));
    try Fabric.onMessage(&fab, &d.sim, 3, 0, try foreignCopy(&buf, fab.pseudonodeId(3, 0), 10));
    try testing.expectEqual(@as(?u32, 11), fab.pseudonodeSequence(3, 0, 3));
    // A challenge naming a circuit it is not DIS of leaves that one alone.
    var elsewhere = fab.pseudonodeId(3, 0);
    elsewhere[6] = 2;
    try Fabric.onMessage(&fab, &d.sim, 3, 0, try foreignCopy(&buf, elsewhere, 30));
    try testing.expectEqual(@as(?u32, 11), fab.pseudonodeSequence(3, 0, 3));

    // ...and by a PSNP to the DIS, re-originated on the next aging pass.
    const pn = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1_000, .lsp_id = fab.pseudonodeId(3, 0), .sequence_number = 20, .checksum = 0x2020 }};
    try Fabric.onMessage(&fab, &d.sim, 3, 0, try isis_flood.snp.buildPsnp(&scratch, neighbourId7(systemIdForNode(0)), false, &pn));
    try fab.ageNode(&d.sim, 3, 0);
    try testing.expectEqual(@as(?u32, 21), fab.pseudonodeSequence(3, 0, 3));
}

test "LAN sends: the scheduler is told who the DIS is; a member asks only for what it lacks" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 3);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    const member = &fab.nodes[1].lan_circuits[0];
    const dis = &fab.nodes[3].lan_circuits[0];
    try testing.expect(!member.is_dis and dis.is_dis);
    try testing.expect(fab.nodes[3].sched.dis.isSet(dis.iface) and !fab.nodes[1].sched.dis.isSet(member.iface));

    // A CSNP from the DIS listing exactly what member 1 holds requests nothing...
    var scratch: [2048]u8 = undefined;
    const held = fab.nodes[1].lsdb.get(lspIdOf(systemIdForNode(1), 0), 0).?;
    const same = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = held.remaining_lifetime, .lsp_id = held.lsp_id, .sequence_number = held.sequence_number, .checksum = held.checksum }};
    const from3 = neighbourId7(systemIdForNode(3));
    const before = fab.stats.snp_tx;
    try Fabric.onMessage(&fab, &d.sim, 1, 3, try isis_flood.snp.buildCsnp(&scratch, from3, false, @splat(0), @splat(0xFF), &same));
    fab.horizon = 1_000;
    try fab.pollAndSend(&d.sim, 1, 0);
    try testing.expectEqual(before, fab.stats.snp_tx); // a member sends no CSNP, and asks for nothing

    // ...and 8 unknown LSPs are requested in one PSNP, sent to the three other
    // members (the 15-per-PDU split is `isis-flood`'s own test; the database holds
    // a bounded number of request placeholders).
    var many: [8]isis.tlvs.LspEntry = undefined;
    for (&many, 0..) |*e, i| e.* = .{ .remaining_lifetime = 1_000, .lsp_id = lspIdOf(systemIdForNode(@intCast(100 + i)), 0), .sequence_number = 1, .checksum = 0x0101 };
    var cbuf: [1024]u8 = undefined;
    var cb = try isis.pdu.CsnpBuilder.init(&cbuf, .{ .source_id = from3, .start_lsp_id = @splat(0), .end_lsp_id = @splat(0xFF) });
    try isis.tlvs.addLspEntries(&cb.tlvs, &many);
    try Fabric.onMessage(&fab, &d.sim, 1, 3, cb.finish());
    // The PSNP waits `partialSNPInterval` (2) after the first request.
    try fab.pollAndSend(&d.sim, 1, 1);
    try fab.pollAndSend(&d.sim, 1, 3);
    try testing.expectEqual(before + 3, fab.stats.snp_tx);
    // The DIS itself sends no PSNP, whatever it lacks.
    const dis_before = fab.stats.snp_tx;
    try fab.pollAndSend(&d.sim, 3, 3);
    try testing.expectEqual(dis_before + 3, fab.stats.snp_tx); // its CSNP to 3 members, no PSNP
}

test "TEETH: a pseudonode sequence that goes backwards is caught; isDead honours the horizon; every extra fragment is originated" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 4);
    defer fab.deinit();

    // Node 0 once saw DIS 3's pseudonode LSP at 4 and now holds none.
    fab.seen_pn_seq[(0 * fab.lans.len + 0) * fab.nodes.len + 3] = 4;
    var log: netsim.Log = .{};
    defer log.deinit(testing.allocator);
    var sim = netsim.Sim.init(testing.allocator, 1, fab.protocol(), &log, 0, 1);
    defer sim.deinit();
    try testing.expectError(error.SequenceRegression, Fabric.check(&fab, &sim));

    // A crash scheduled past the horizon has not happened yet.
    fab.crash = .{ .node = 1, .time = 5_000 };
    fab.horizon = 1_000;
    try testing.expect(!fab.isDead(1));
    fab.horizon = 5_000;
    try testing.expect(fab.isDead(1));

    // `extra_fragments = 2` means fragments 1 AND 2, besides fragment 0.
    fab.extra_fragments = 2;
    try fab.originate(4, 0);
    try testing.expectEqual(@as(usize, 3), fab.nodes[4].lsdb.count());
    try testing.expect(fab.nodes[4].lsdb.get(lspIdOf(systemIdForNode(4), 2), 0) != null);
}

test "LAN: a non-DIS member crash — noticed after lan_hold_time, dropped from the pseudonode, sent nothing afterwards" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 0xC0DE, .{ .csnp_interval = 20 });
    defer fab.deinit();
    fab.crash = .{ .node = 1, .time = 1_000 };
    var members: [8]NodeId = undefined;

    // 20 ticks after the crash nobody has noticed (the hold is 30).
    _ = try fab.runToConvergence(1_020);
    try testing.expectEqual(@as(?usize, 4), fab.pseudonodeMembers(0, 0, 3, &members));

    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(2_000));
    try testing.expectEqual(@as(?usize, 3), fab.pseudonodeMembers(5, 0, 3, &members));
    try testing.expectEqualSlices(NodeId, &.{ 0, 2, 3 }, members[0..3]);
    // Once it is declared dead nothing is addressed to it — the DIS's periodic
    // CSNPs included.
    var late_drops: usize = 0;
    for (fab.last_log.entries.items) |e| {
        if (e.tag == .drop and e.b == 1 and e.time > 1_040) late_drops += 1;
    }
    try testing.expectEqual(@as(usize, 0), late_drops);
}

test "the horizon is inclusive: an aging tick and a flooding wakeup due exactly at it both fire" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);

    // Aging ticks every 10: one is due at 100 on every node.
    {
        var fab = try Fabric.initWithOptions(testing.allocator, topo, 5, .{ .aging = .{} });
        defer fab.deinit();
        _ = try fab.runToConvergence(100);
        var ticks_at_100: usize = 0;
        for (fab.last_log.entries.items) |e| {
            if (e.tag == .timer and e.b == timer_age and e.time == 100) ticks_at_100 += 1;
        }
        try testing.expectEqual(@as(usize, 4), ticks_at_100);
    }

    // A scheduler wakeup (here: node 0's periodic CSNP) that no message
    // triggered: find one in a long run, then end a run exactly on it.
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 6, .{ .csnp_interval = 50 });
    defer fab.deinit();
    _ = try fab.runToConvergence(1_000);
    var due: ?Time = null;
    for (fab.last_log.entries.items) |e| {
        if (e.tag != .timer or e.a != 0 or e.b != timer_poll or e.time < 500) continue;
        var triggered = false;
        for (fab.last_log.entries.items) |m| {
            if (m.tag == .deliver and m.b == 0 and m.time + poll_delay == e.time) triggered = true;
        }
        if (!triggered) {
            due = e.time;
            break;
        }
    }
    const t = due orelse return error.NoUntriggeredWakeup;
    _ = try fab.runToConvergence(t);
    var fired = false;
    for (fab.last_log.entries.items) |e| {
        if (e.tag == .timer and e.a == 0 and e.b == timer_poll and e.time == t) fired = true;
    }
    try testing.expect(fired);
}

test "a poll truncated at 64 effects re-arms itself one tick later" {
    // A hub with 20 circuits and 4 LSPs to flood on each: 80 effects, more
    // than one poll's 64. Nothing else may be relied on to poll again (in a
    // scenario the acks it draws usually do), so the hub must.
    var edges: [20]Edge = undefined;
    for (&edges, 0..) |*e, i| e.* = .{ .a = 0, .b = @intCast(i + 1) };
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 21, .edges = &edges }, 7);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    var buf: [128]u8 = undefined;
    for ([_]NodeId{ 1, 2, 3 }) |o| _ = try fab.nodes[0].lsdb.insert(try foreignCopy(&buf, lspIdOf(systemIdForNode(o), 0), 1), null, 0);

    const Count = struct {
        fn hubPollsAt1(sim: *const netsim.Sim) usize {
            var n: usize = 0;
            for (sim.queue.items.items) |ev| switch (ev.kind) {
                .timer => |t| if (t.node == 0 and t.timer_id == timer_poll and ev.time == 1) {
                    n += 1;
                },
                else => {},
            };
            return n;
        }
    };
    const before = Count.hubPollsAt1(&d.sim); // the one `onStart` armed
    fab.horizon = 1_000;
    // The poll `onStart` armed would absorb the re-arm (`setPoll` keeps one per
    // node); forget it so the truncation's own re-arm is what is counted.
    fab.nodes[0].poll_due = null;
    try fab.pollAndSend(&d.sim, 0, 0);
    try testing.expectEqual(before + 1, Count.hubPollsAt1(&d.sim));
}

test "quiescence: an unacknowledged SSN alone keeps a node busy" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 8);
    defer fab.deinit();
    // Leaf 0 has one circuit: an LSP arriving on it sets SSN there and SRM
    // nowhere.
    var buf: [128]u8 = undefined;
    _ = try fab.nodes[0].lsdb.insert(try foreignCopy(&buf, lspIdOf(systemIdForNode(1), 0), 1), 0, 0);
    try testing.expectEqual(@as(usize, 0), fab.nodes[0].lsdb.interfacesWithSrm().count());
    try testing.expect(!fab.quiescent(0));
}

// ── authentication (RFC 5304 / RFC 5310, `Options.auth`) ─────────────────────

const auth_key: isis.auth.Key = .{ .algorithm = .hmac_sha256, .id = 9, .secret = "fabric-secret" };
const auth_keys = [_]isis.auth.Key{auth_key};
const wrong_keys = [_]isis.auth.Key{.{ .algorithm = .hmac_sha256, .id = 9, .secret = "other-secret" }};

test "auth: a keyed 4-node line converges with every LSP verifying and nothing refused" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xA11CE, .{ .auth = .{ .keys = &auth_keys } });
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect(fab.lsdbsAgree());
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
    // The SNP path really ran (one initial CSNP per circuit + the acks) and was
    // accepted by the verifying receivers.
    try testing.expect(fab.stats.snp_tx > 0);
    var node: NodeId = 0;
    while (node < 4) : (node += 1) {
        var origin: NodeId = 0;
        while (origin < 4) : (origin += 1) try testing.expectEqual(@as(?u32, 1), fab.storedSequence(node, origin));
    }
    try testing.expectEqual(systemIdForNode(1), (try fab.reaches(testing.allocator, 0, 3)).?);
    // What a node stores carries the originator's signature (not a re-signed copy).
    const stored = fab.nodes[0].lsdb.get(lspIdOf(systemIdForNode(3), 0), 0).?;
    try testing.expectEqual(@as(usize, 0), try isis.auth.verify(stored.bytes, &auth_keys));
}

test "auth: auth_snp = false (LSPs keyed, SNPs unsigned) converges too" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xA11CE, .{ .auth = .{ .keys = &auth_keys, .auth_snp = false } });
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect(fab.lsdbsAgree());
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
    try testing.expect(fab.stats.snp_tx > 0);
}

test "auth: a node with the wrong key is kept apart — every PDU to and from it is refused" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    // Node 3 (D) is the line's end: its only neighbour is C.
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xA11CE, .{ .auth = .{
        .keys = &auth_keys,
        .mismatched = .{ .node = 3, .keys = &wrong_keys },
    } });
    defer fab.deinit();
    _ = try fab.runToConvergence(step_cap);
    try testing.expect(fab.stats.auth_refused > 0);
    try testing.expect(!fab.lsdbsAgree());
    // D never learns anyone else's LSP and nobody learns D's ...
    var node: NodeId = 0;
    while (node < 3) : (node += 1) {
        try testing.expect(!fab.holds(3, node));
        try testing.expect(!fab.holds(node, 3));
    }
    // ... while the correctly keyed nodes A, B, C still converge among themselves.
    node = 0;
    while (node < 3) : (node += 1) {
        var origin: NodeId = 0;
        while (origin < 3) : (origin += 1) try testing.expect(fab.holds(node, origin));
    }
    try testing.expect((try fab.reaches(testing.allocator, 0, 3)) == null);
    try testing.expect((try fab.reaches(testing.allocator, 0, 2)) != null);
}

test "auth: CONTROL — the same wrong-key node, fabric unkeyed, converges (the refusal is the keys')" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.init(testing.allocator, topo, 0xA11CE);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect(fab.lsdbsAgree());
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
    try testing.expect(fab.holds(3, 0) and fab.holds(0, 3));
}

test "auth: aging with keys — refreshes are signed, steady state refuses nothing" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xA6E, .{ .aging = .{}, .auth = .{ .keys = &auth_keys } });
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(4_000));
    try testing.expect(fab.lsdbsAgree());
    try testing.expectEqual(@as(u64, 16), fab.stats.refreshes);
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
    try testing.expectEqual(@as(?u32, 5), fab.storedSequence(0, 3));
}

test "auth: aging with keys — a dead originator's purge is signed, floods, and is removed everywhere" {
    var fab = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &age_ring }, 0xDEAD, .{ .aging = .{}, .auth = .{ .keys = &auth_keys } });
    defer fab.deinit();
    fab.crash = .{ .node = 2, .time = 1_000 };
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(2_130));
    // Each survivor purged the dead node's LSP by aging and its neighbours accepted
    // the flooded copy: a purge without a valid #10 would be refused.
    for ([_]NodeId{ 0, 1, 3 }) |n| try testing.expect(fab.holdsPurge(n, 2));
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
    const purge = fab.nodes[0].lsdb.get(lspIdOf(systemIdForNode(2), 0), 2_130).?;
    try testing.expect(purge.is_purge);
    try testing.expect((try isis.auth.find(purge.bytes)) != null);
    try testing.expectEqual(@as(usize, 0), try isis.auth.verify(purge.bytes, &auth_keys));
}

test "auth: a keyed LAN — DIS preemption, pseudonode purge and PSNP requests all verify" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 0xFA11, .{ .auth = .{ .keys = &auth_keys } });
    defer fab.deinit();
    try fab.setLanPriorityAt(0, 1, 100, 5_000);
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lan_failover_step));
    try testing.expect(fab.lsdbsAgree());
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
    var node: NodeId = 0;
    while (node < 6) : (node += 1) {
        try testing.expect(fab.holdsPseudonodePurge(node, 0, 3));
        try testing.expectEqual(@as(?u32, 1), fab.pseudonodeSequence(node, 0, 1));
    }
}

test "auth: the keyed extra-fragment control still trips the count tripwire (fragments are signed too)" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0x1CE, .{ .auth = .{ .keys = &auth_keys } });
    defer fab.deinit();
    fab.extra_fragments = 2;
    // Unsigned fragments would be refused on arrival and the database would never overflow.
    try testing.expectEqual(Outcome.safety_violated, try fab.runToConvergence(step_cap));
    try testing.expectEqual(@as(?anyerror, error.LsdbOverflow), fab.violation);
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
}

test "auth: the wrong-key node is the configured one, and its refusals are counted exactly" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xA11CE, .{ .auth = .{
        .keys = &auth_keys,
        .mismatched = .{ .node = 3, .keys = &wrong_keys },
    } });
    defer fab.deinit();
    for (fab.nodes, 0..) |ns, n| {
        const want: []const u8 = if (n == 3) "other-secret" else "fabric-secret";
        try testing.expectEqualStrings(want, ns.auth_keys[0].secret);
    }
    _ = try fab.runToConvergence(step_cap);
    // C refuses D's LSP; D refuses C's own LSP and C's re-flood of A's and B's
    // (3 LSPs); and the one initial CSNP per circuit is refused both ways: 1 + 3 + 2.
    try testing.expectEqual(@as(u64, 6), fab.stats.auth_refused);
}

test "auth: a CSNP or PSNP with no #10 or the wrong key is refused and changes nothing" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var fab = try Fabric.initWithOptions(testing.allocator, topo, 5, .{ .auth = .{ .keys = &auth_keys } });
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    const entries = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 900, .lsp_id = lspIdOf(systemIdForNode(1), 0), .sequence_number = 4, .checksum = 1 }};
    const src: [7]u8 = systemIdForNode(1) ++ [1]u8{0};
    var buf: [256]u8 = undefined;
    const bad = isis.auth.Key{ .algorithm = .hmac_sha256, .id = 9, .secret = "nope" };
    const snp = isis_flood.snp;
    const before = fab.nodes[0].lsdb.count();
    try Fabric.onMessage(&fab, &d.sim, 0, 1, try snp.buildPsnp(&buf, src, false, &entries));
    try testing.expectEqual(@as(u64, 1), fab.stats.auth_refused);
    var buf2: [256]u8 = undefined;
    try Fabric.onMessage(&fab, &d.sim, 0, 1, try snp.buildPsnpSigned(&buf2, src, false, &entries, bad));
    try testing.expectEqual(@as(u64, 2), fab.stats.auth_refused);
    try Fabric.onMessage(&fab, &d.sim, 0, 1, try snp.buildCsnp(&buf2, src, false, snp.min_lsp_id, snp.max_lsp_id, &entries));
    try testing.expectEqual(@as(u64, 3), fab.stats.auth_refused);
    try Fabric.onMessage(&fab, &d.sim, 0, 1, try snp.buildCsnpSigned(&buf2, src, false, snp.min_lsp_id, snp.max_lsp_id, &entries, bad));
    try testing.expectEqual(@as(u64, 4), fab.stats.auth_refused);
    // Nothing was requested from the refused summaries (no placeholder entry added).
    try testing.expectEqual(before, fab.nodes[0].lsdb.count());
    // The right key is accepted: the same CSNP now makes node 0 request the LSP it lacks.
    try Fabric.onMessage(&fab, &d.sim, 0, 1, try snp.buildCsnpSigned(&buf2, src, false, snp.min_lsp_id, snp.max_lsp_id, &entries, auth_key));
    try testing.expectEqual(@as(u64, 4), fab.stats.auth_refused);
    try testing.expectEqual(before + 1, fab.nodes[0].lsdb.count());
}

/// Delivery events in `sim`'s queue whose payload carries a #10 / carries none.
const AuthCount = struct { signed: usize, unsigned: usize };

fn queuedAuth(sim: *const netsim.Sim) AuthCount {
    var r: AuthCount = .{ .signed = 0, .unsigned = 0 };
    for (sim.queue.items.items) |ev| switch (ev.kind) {
        .deliver => |d| if ((isis.auth.find(d.payload) catch null) != null) {
            r.signed += 1;
        } else {
            r.unsigned += 1;
        },
        else => {},
    };
    return r;
}

test "auth: a LAN member's PSNP request is signed, and unsigned when auth_snp is off" {
    const entries = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 900, .lsp_id = lspIdOf(systemIdForNode(1), 0), .sequence_number = 4, .checksum = 1 }};
    for ([_]bool{ true, false }) |snp_on| {
        var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 1, .{ .auth = .{ .keys = &auth_keys, .auth_snp = snp_on } });
        defer fab.deinit();
        var d: Direct = .{};
        try d.start(&fab);
        defer d.deinit();
        // Member 0 sees a CSNP entry it lacks at a newer sequence: SSN, then a PSNP.
        var scratch: [512]u8 = undefined;
        const from3 = neighbourId7(systemIdForNode(3));
        const csnp = try isis.Csnp.decode(try isis_flood.snp.buildCsnp(&scratch, from3, false, @splat(0), @splat(0xFF), &entries));
        fab.nodes[0].lsdb.reconcileCsnp(csnp, fab.nodes[0].lan_circuits[0].iface, 0);
        const before = queuedAuth(&d.sim);
        fab.horizon = 1_000;
        try fab.pollAndSend(&d.sim, 0, 0);
        try fab.pollAndSend(&d.sim, 0, 2); // the PSNP waits partialSNPInterval
        const after = queuedAuth(&d.sim);
        // The PSNP to the other 3 members and the initial CSNP on the P2P tail
        // circuit; LSPs are always signed, SNPs only with auth_snp.
        try testing.expectEqual(if (snp_on) @as(usize, 0) else 4, after.unsigned - before.unsigned);
    }
}

test "auth: with auth_snp off a node's CSNPs leave unsigned while its LSPs stay signed" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    for ([_]bool{ true, false }) |snp_on| {
        var fab = try Fabric.initWithOptions(testing.allocator, topo, 2, .{ .auth = .{ .keys = &auth_keys, .auth_snp = snp_on } });
        defer fab.deinit();
        var d: Direct = .{};
        try d.start(&fab);
        defer d.deinit();
        const before = queuedAuth(&d.sim);
        fab.horizon = 1_000;
        // Node 1 has two circuits: its poll sends its LSP and one initial CSNP on each.
        try fab.pollAndSend(&d.sim, 1, 0);
        const after = queuedAuth(&d.sim);
        try testing.expectEqual(@as(usize, 4), (after.signed + after.unsigned) - (before.signed + before.unsigned));
        try testing.expectEqual(if (snp_on) @as(usize, 4) else 2, after.signed - before.signed);
    }
}

// ── Options.adjacency: the isis-adj machine in the run (SPEC §14) ───────────

const adj_opts: Options = .{ .adjacency = .{} };

test "adjacency: a 4-node line forms every adjacency by hello exchange and converges" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 5, adj_opts);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect(fab.lsdbsAgree());
    // Three links, two ends each, each brought Up once.
    try testing.expectEqual(@as(u64, 6), fab.stats.adj_up);
    try testing.expectEqual(@as(u64, 0), fab.stats.adj_down);
    try testing.expect(fab.stats.hello_tx > 6);
    try testing.expectEqual(isis_adj.State.up, fab.nodes[1].adjs[0].currentState());
    try testing.expectEqual(isis_adj.State.up, fab.nodes[1].adjs[1].currentState());
    // Every node reaches every other, with the exact next hops of the static run.
    var from: NodeId = 0;
    while (from < 4) : (from += 1) {
        var to: NodeId = 0;
        while (to < 4) : (to += 1) {
            if (from != to) try testing.expect((try fab.reaches(testing.allocator, from, to)) != null);
        }
    }
    // The LSPs list a neighbour only once its adjacency is Up: the first copy of
    // each is the empty one, so every node re-originated at least once.
    try testing.expect(fab.selfSequence(1) >= 2);
}

test "adjacency: a severed link is noticed by the hold timer, not by a scheduled re-origination" {
    const edges = [_]Edge{
        .{ .a = 0, .b = 1 }, .{ .a = 1, .b = 2 }, .{ .a = 2, .b = 3 }, .{ .a = 3, .b = 0 },
    };
    const topo = Topology{ .node_count = 4, .edges = &edges };
    // The shim run: both ends re-originate at the failure time itself.
    var shim = try Fabric.init(testing.allocator, topo, 42);
    defer shim.deinit();
    try shim.failLinkAt(0, 1, 5_000);
    try testing.expectEqual(Outcome.converged, try shim.runToConvergence(step_cap));
    try testing.expect(shim.stats.last_change < 5_020);

    var fab = try Fabric.initWithOptions(testing.allocator, topo, 42, adj_opts);
    defer fab.deinit();
    try fab.failLinkAt(0, 1, 5_000);
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    // Hold = 3 x 10: the adjacency expires between 20 and 40 ticks after the cut
    // (the last hello may have arrived just before it, and the timer is polled on
    // the hello interval).
    try testing.expect(fab.stats.last_change >= 5_020);
    try testing.expect(fab.stats.last_change <= 5_060);
    try testing.expectEqual(@as(u64, 2), fab.stats.adj_down);
    try testing.expect(fab.lsdbsAgree());
    // The same reroute as the shim run: A reaches B the long way, metric 30.
    var ta = try fab.routes(testing.allocator, 0);
    defer ta.deinit();
    const rb = ta.lookup(systemIdForNode(1)).?;
    try testing.expectEqual(systemIdForNode(3), rb.next_hop);
    try testing.expectEqual(@as(u64, 30), rb.metric);
}

test "adjacency: a crashed router is detected by its neighbours and drops out of SPF; the static harness never notices" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var stat = try Fabric.init(testing.allocator, topo, 8);
    defer stat.deinit();
    stat.crash = .{ .node = 2, .time = 3_000 };
    _ = try stat.runToConvergence(step_cap);
    // Nobody tells B that C is gone: it still lists C, so A still "reaches" C.
    try testing.expect((try stat.reaches(testing.allocator, 0, 2)) != null);

    var fab = try Fabric.initWithOptions(testing.allocator, topo, 8, adj_opts);
    defer fab.deinit();
    fab.crash = .{ .node = 2, .time = 3_000 };
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));
    try testing.expect((try fab.reaches(testing.allocator, 0, 2)) == null);
    try testing.expect((try fab.reaches(testing.allocator, 0, 1)) != null);
    try testing.expect(fab.stats.adj_down >= 2); // B and D each lost C
}

test "adjacency: a lossy medium still forms every adjacency and converges, across seeds" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var seed: u64 = 1;
    while (seed <= 8) : (seed += 1) {
        // A lossy medium drops hellos now and then, so an adjacency can flap in
        // any window; a flap in the last hold time + retransmit interval of a run
        // leaves its resynchronisation cut off by the horizon, and that run ends
        // with work pending (a property of the cut, not of the protocol). The
        // claim is that the fabric settles once it is given time: a longer run of
        // the same seed (the same trace up to the old horizon) must end converged.
        var settled = false;
        var horizon: Time = 3_000;
        while (!settled and horizon <= 3_000 + 4 * 200) : (horizon += 200) {
            var fab = try Fabric.initWithOptions(testing.allocator, topo, seed, .{
                .adjacency = .{},
                .link = .{ .latency = link_latency, .loss_permille = 100 },
                .retransmit_interval = 40,
                .csnp_interval = 20,
            });
            defer fab.deinit();
            if (try fab.runToConvergence(horizon) != .converged) continue;
            try testing.expect(fab.lsdbsAgree());
            try testing.expect(fab.stats.adj_up >= 6);
            settled = true;
        }
        try testing.expect(settled);
    }
}

test "adjacency: a wrong key refuses the HELLO — the adjacency never forms, and no LSP crosses the link" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 0xA11CE, .{
        .adjacency = .{},
        .auth = .{ .keys = &auth_keys, .mismatched = .{ .node = 3, .keys = &wrong_keys } },
    });
    defer fab.deinit();
    _ = try fab.runToConvergence(step_cap);
    try testing.expect(fab.stats.auth_refused > 0);
    // The two links among A, B, C came up (4 ends); C-D never did.
    try testing.expectEqual(@as(u64, 4), fab.stats.adj_up);
    try testing.expectEqual(isis_adj.State.down, fab.nodes[3].adjs[0].currentState());
    try testing.expect(!fab.holds(3, 0) and !fab.holds(0, 3));
    try testing.expect((try fab.reaches(testing.allocator, 0, 3)) == null);
    try testing.expect((try fab.reaches(testing.allocator, 0, 2)) != null);
    // Nothing but hellos was refused: no node ever saw an LSP of the other key.
    try testing.expect(fab.stats.lsp_tx > 0);
}

test "adjacency: a run replays byte for byte and a re-run of the same Fabric matches" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var a = try Fabric.initWithOptions(testing.allocator, topo, 77, adj_opts);
    defer a.deinit();
    var b = try Fabric.initWithOptions(testing.allocator, topo, 77, adj_opts);
    defer b.deinit();
    _ = try a.runToConvergence(step_cap);
    _ = try b.runToConvergence(step_cap);
    try testing.expectEqual(a.stats.hello_tx, b.stats.hello_tx);
    try testing.expectEqual(a.stats.last_change, b.stats.last_change);
    const first = a.stats;
    _ = try a.runToConvergence(step_cap);
    try testing.expectEqual(first.hello_tx, a.stats.hello_tx);
    try testing.expectEqual(first.adj_up, a.stats.adj_up);
}

test "adjacency: LSPs from a circuit whose adjacency is not Up are ignored" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 9, adj_opts);
    defer fab.deinit();
    // Hand a well-formed foreign LSP to node 0 before any hello: refused.
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    var buf: [128]u8 = undefined;
    var b = try isis.pdu.LspBuilder.init(&buf, .{
        .remaining_lifetime = 1000,
        .lsp_id = lspIdOf(systemIdForNode(1), 0),
        .sequence_number = 5,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    });
    const wire = b.finishStamped();
    try Fabric.onMessage(&fab, &d.sim, 0, 1, wire);
    try testing.expect(!fab.holds(0, 1));
}

// ── node lifecycle: graceful shutdown, crash and restart, sequence exhaustion ─

const square = [_]Edge{ .{ .a = 0, .b = 1 }, .{ .a = 1, .b = 2 }, .{ .a = 2, .b = 3 }, .{ .a = 3, .b = 0 } };

test "lifecycle: a gracefully shut down node purges its LSP everywhere and drops out of SPF" {
    for ([_]Options{ .{}, adj_opts }) |opts| {
        var edges: [3]Edge = undefined;
        var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 12, opts);
        defer fab.deinit();
        try fab.shutdownAt(3, 2_000);
        try testing.expectEqual(Outcome.converged, try fab.runToConvergence(4_000));
        var n: NodeId = 0;
        while (n < 4) : (n += 1) try testing.expect(fab.holdsPurge(n, 3));
        // The retired node's links are down: it no longer hears the survivors.
        try testing.expectEqual(fab.storedSequence(0, 2), fab.storedSequence(1, 2));
        try testing.expectEqual(fab.storedSequence(0, 2), fab.storedSequence(2, 2));
        try testing.expect((try fab.reaches(testing.allocator, 0, 3)) == null);
        try testing.expect((try fab.reaches(testing.allocator, 0, 2)) != null);
        // The retired node never re-originated after the purge.
        try testing.expectEqual(fab.storedSequence(0, 3), fab.storedSequence(3, 3));
    }
}

test "lifecycle: NEGATIVE CONTROL — a crash (no purge) leaves the stale LSP live where a shutdown purges it" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 12);
    defer fab.deinit();
    fab.crash = .{ .node = 3, .time = 2_000 };
    _ = try fab.runToConvergence(4_000);
    try testing.expect(fab.holds(0, 3) and !fab.holdsPurge(0, 3));
}

test "lifecycle: a crashed node that restarts has lost its state, is challenged by its neighbours' newer copy and re-originates above it" {
    var fab = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &square }, 21, .{ .adjacency = .{}, .retransmit_interval = 40, .csnp_interval = 20 });
    defer fab.deinit();
    // Node 2 re-originates once (its link to 3 fails), so its neighbours hold a
    // copy newer than the sequence 1 a restarted node starts from.
    try fab.failLinkAt(2, 3, 500);
    fab.crash = .{ .node = 2, .time = 1_500 };
    fab.restart_crashed = 3_500;
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(8_000));
    try testing.expect(fab.lsdbsAgree());
    try testing.expect(fab.nodes[2].adjs[0].currentState() == .up);
    try testing.expect(fab.selfSequence(2) >= 3);
    try testing.expect((try fab.reaches(testing.allocator, 0, 2)) != null);
    // The severed 2-3 link is still unused: 2 reaches 3 around the ring.
    try testing.expectEqual(systemIdForNode(1), (try fab.reaches(testing.allocator, 2, 3)).?);
    try testing.expect(fab.rebooted[2]);
}

// ── sequence-number exhaustion (ISO 10589 §7.3.16.1) ─────────────────────────
//
// Node 1 of a ring starts its own LSP two below the top of the space, so its
// first origination (t = 0) is `max - 1` and the refresh at t = 900 would be
// `max`: exhausted. Its neighbours' copies expire at t ≈ 1200 (MaxAge from the
// last origination, which was t = 0), the purge is removed ≈ 60 later, and the
// wait that starts at the exhaustion is MaxAge + ZeroAgeLifetime = 1260.

const exhaust_top = isis_lsdb.max_sequence_number - 2;

fn exhaustionRun(opts: Options, horizon: Time, wait: ?Time) !Fabric {
    var fab = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &age_ring }, 0x5E9, opts);
    errdefer fab.deinit();
    fab.preset_sequence = .{ .node = 1, .sequence = exhaust_top };
    fab.exhaustion_wait = wait;
    _ = try fab.runToConvergence(horizon);
    return fab;
}

test "exhaustion: a node at the top of the sequence space stops, waits MaxAge + ZeroAgeLifetime and restarts at sequence 1" {
    // Mid-wait (t = 1 400): the copies of node 1's LSP have aged out of the other
    // three nodes, which no longer route to it; node 1 is silent.
    {
        var fab = try exhaustionRun(.{ .aging = .{}, .retransmit_interval = 40, .csnp_interval = 20 }, 1_400, null);
        defer fab.deinit();
        try testing.expectEqual(@as(?anyerror, null), fab.violation);
        try testing.expectEqual(@as(u64, 1), fab.stats.sequence_exhaustions);
        try testing.expect(fab.dormant[1]);
        try testing.expect(fab.selfSequence(1) == exhaust_top + 1);
        for ([_]NodeId{ 0, 2, 3 }) |n| {
            try testing.expect(!fab.holds(n, 1));
            try testing.expect((try fab.reaches(testing.allocator, n, 1)) == null);
        }
        try testing.expect((try fab.reaches(testing.allocator, 0, 3)) != null);
    }
    // After the restart (t = 2 160 + a tick) and several refreshes: converged,
    // every node holds node 1's LSP at the sequence node 1 itself is on, which
    // started again from 1 (restart, then refreshes at +900, +1800, +2700).
    var fab = try exhaustionRun(.{ .aging = .{}, .retransmit_interval = 40, .csnp_interval = 20 }, 5_000, null);
    defer fab.deinit();
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
    try testing.expectEqual(@as(u64, 1), fab.stats.sequence_exhaustions);
    try testing.expect(!fab.dormant[1] and fab.rebooted[1]);
    try testing.expectEqual(@as(u32, 4), fab.selfSequence(1));
    try testing.expect(fab.lsdbsAgree());
    var n: NodeId = 0;
    while (n < 4) : (n += 1) {
        try testing.expectEqual(@as(?u32, 4), fab.storedSequence(n, 1));
        try testing.expect((try fab.reaches(testing.allocator, n, 1)) != null);
    }
    // Node 1's neighbours purged and removed its old LSP on the way (3 nodes).
    try testing.expectEqual(@as(u64, 3), fab.stats.purges_entered);
    try testing.expectEqual(@as(u64, 3), fab.stats.purges_removed);
}

test "exhaustion: the same run with adjacencies (the neighbours find the silent node by their hold timers)" {
    var fab = try exhaustionRun(.{ .aging = .{}, .adjacency = .{}, .retransmit_interval = 40, .csnp_interval = 20 }, 5_000, null);
    defer fab.deinit();
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
    try testing.expectEqual(@as(u64, 1), fab.stats.sequence_exhaustions);
    try testing.expect(!fab.dormant[1] and fab.lsdbsAgree());
    try testing.expect(fab.nodes[1].adjs[0].currentState() == .up);
    try testing.expect((try fab.reaches(testing.allocator, 0, 1)) != null);
}

test "exhaustion: NEGATIVE CONTROL — a restart before the old copies have aged out is challenged by them and exhausts again" {
    // The cause of the first attempt's non-quiescent run. Restart 100 ticks after
    // the exhaustion (t = 1 000): the neighbours still hold the old LSP at `max - 1`
    // (live until ≈ 1 200). It outranks the restarted sequence 1, it is flooded
    // back, the node must re-originate above it (§7.3.16.1) — which is `max` —
    // and runs out again. With the full wait this never happens.
    var early = try exhaustionRun(.{ .aging = .{}, .retransmit_interval = 40, .csnp_interval = 20 }, 5_000, 100);
    defer early.deinit();
    try testing.expect(early.stats.sequence_exhaustions >= 2);
    var full = try exhaustionRun(.{ .aging = .{}, .retransmit_interval = 40, .csnp_interval = 20 }, 5_000, null);
    defer full.deinit();
    try testing.expectEqual(@as(u64, 1), full.stats.sequence_exhaustions);
}

test "exhaustion: a neighbour's claim at the top of the space (a forged copy of our own LSP) exhausts the node the same way" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 3, .{ .aging = .{} });
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    var buf: [128]u8 = undefined;
    const wire = try foreignCopy(&buf, lspIdOf(systemIdForNode(1), 0), isis_lsdb.max_sequence_number);
    try Fabric.onMessage(&fab, &d.sim, 1, 0, wire);
    try testing.expect(fab.dormant[1]);
    try testing.expectEqual(@as(u64, 1), fab.stats.sequence_exhaustions);
    // Silent from now on: a message is ignored, not stored.
    var b2: [128]u8 = undefined;
    const other = try foreignCopy(&b2, lspIdOf(systemIdForNode(3), 0), 7);
    try Fabric.onMessage(&fab, &d.sim, 1, 0, other);
    try testing.expect(!fab.holds(1, 3));
}

// ── mutation debt (2026-12-16): the counters, the lifecycle guards and the boundaries of the run ──

test "stats.last_change: an origination, a pseudonode origination and a pseudonode purge each stamp the tick they happen at" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 0x1C);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    try testing.expectEqual(@as(Time, 0), fab.stats.last_change);

    // The tail node loses its only circuit: its re-originated LSP changes its LSDB at t = 777.
    fab.nodes[4].link_failed[0] = true;
    try fab.originate(4, 777);
    try testing.expectEqual(@as(Time, 777), fab.stats.last_change);
    try testing.expectEqual(@as(?u32, 2), fab.storedSequence(4, 4));

    // The DIS drops member 0 from its view: the pseudonode LSP changes at t = 888 (the DIS itself
    // does not change, so no router LSP is re-originated).
    const dis = &fab.nodes[3].lan_circuits[0];
    try testing.expect(dis.is_dis);
    try fab.onLanEvent(3, .{ .time = 0, .lan = 0, .slot = 0, .kind = .down }, 888);
    try testing.expectEqual(@as(Time, 888), fab.stats.last_change);
    try testing.expectEqual(@as(?u32, 2), fab.pseudonodeSequence(3, 0, 3));
    var members: [8]NodeId = undefined;
    try testing.expectEqual(@as(?usize, 3), fab.pseudonodeMembers(3, 0, 3, &members));

    // A resigning DIS purges it at t = 999.
    try fab.purgePseudonode(3, dis, 999);
    try testing.expectEqual(@as(Time, 999), fab.stats.last_change);
    try testing.expect(fab.holdsPseudonodePurge(3, 0, 3));
    try testing.expectEqual(@as(?u32, 3), fab.pseudonodeSequence(3, 0, 3));
}

test "a retired node and a dormant node originate nothing" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 0x2C);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();

    // Retired DIS: no pseudonode LSP, however the call is reached.
    fab.retired[3] = true;
    try fab.originatePseudonode(3, &fab.nodes[3].lan_circuits[0], 50);
    try testing.expectEqual(@as(?u32, 1), fab.pseudonodeSequence(3, 0, 3));
    try testing.expectEqual(@as(Time, 0), fab.stats.last_change);

    // Dormant node: its circuit changed, its LSP did not follow.
    fab.dormant[4] = true;
    fab.nodes[4].link_failed[0] = true;
    try fab.originate(4, 60);
    try testing.expectEqual(@as(?u32, 1), fab.storedSequence(4, 4));
    try testing.expectEqual(@as(Time, 0), fab.stats.last_change);
}

test "shutdown: an isolated node's purge is the last change at the tick of the shutdown" {
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 1, .edges = &.{} }, 0x3C);
    defer fab.deinit();
    try fab.shutdownAt(0, 2_000);
    _ = try fab.runToConvergence(4_000);
    try testing.expect(fab.holdsPurge(0, 0));
    try testing.expectEqual(@as(Time, 2_000), fab.stats.last_change);
}

test "shutdown: only a DIS purges a pseudonode LSP, and does so once" {
    // A member that is not the DIS has no pseudonode LSP to purge and must not invent one.
    {
        var fab = try Fabric.init(testing.allocator, lan_topo, 0x4C);
        defer fab.deinit();
        try fab.shutdownAt(1, 2_000);
        _ = try fab.runToConvergence(lan_failover_step);
        var n: NodeId = 0;
        while (n < 6) : (n += 1) {
            try testing.expectEqual(@as(?u32, null), fab.pseudonodeSequence(n, 0, 1));
            try testing.expectEqual(@as(?u32, 1), fab.pseudonodeSequence(n, 0, 3));
            try testing.expect(!fab.holdsPseudonodePurge(n, 0, 3));
        }
    }
    // The DIS shuts down at 2000: its pseudonode LSP is purged everywhere (sequence 2). Node 1 takes the
    // DIS at 5000; the retired node resigns nothing a second time.
    var fab = try Fabric.init(testing.allocator, lan_topo, 0x5C);
    defer fab.deinit();
    try fab.shutdownAt(3, 2_000);
    try fab.setLanPriorityAt(0, 1, 100, 5_000);
    _ = try fab.runToConvergence(lan_failover_step);
    var n: NodeId = 0;
    while (n < 6) : (n += 1) {
        try testing.expectEqual(@as(?u32, 2), fab.pseudonodeSequence(n, 0, 3));
        try testing.expect(fab.holdsPseudonodePurge(n, 0, 3));
    }
    for ([_]NodeId{ 0, 1, 2, 4, 5 }) |m| try testing.expectEqual(@as(?u32, 1), fab.pseudonodeSequence(m, 0, 1));
}

test "LAN: a DIS that resigns and wins the election back originates its pseudonode LSP again, above the purge" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 0x6C);
    defer fab.deinit();
    try fab.setLanPriorityAt(0, 1, 100, 5_000);
    try fab.setLanPriorityAt(0, 1, 0, 8_000);
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(lan_failover_step));
    var n: NodeId = 0;
    while (n < 4) : (n += 1) try testing.expectEqual(@as(?NodeId, 3), fab.disOf(n, 0));
    n = 0;
    while (n < 6) : (n += 1) {
        try testing.expect(fab.pseudonodeSequence(n, 0, 3).? >= 3);
        try testing.expect(!fab.holdsPseudonodePurge(n, 0, 3));
        try testing.expect(fab.holdsPseudonodePurge(n, 0, 1));
    }
}

test "cold restart: a DIS re-asserts its pseudonode LSP, a member invents none" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 0x7C);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    try fab.coldRestart(3, 50);
    try testing.expect(fab.pseudonodeSequence(3, 0, 3) != null);
    try testing.expect(!fab.holdsPseudonodePurge(3, 0, 3));
    try testing.expect(fab.holds(3, 3));
    try fab.coldRestart(1, 50);
    try testing.expectEqual(@as(?u32, null), fab.pseudonodeSequence(1, 0, 1));
    try testing.expect(fab.holds(1, 1));
}

test "aging: a refresh covers the node's own pseudonode LSP only while it is the DIS" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 0x8C, .{ .aging = .{} });
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    // 950 ticks on: remaining lifetime 250, below the refresh threshold 300. The DIS refreshes both its router
    // LSP and its pseudonode LSP, a member only its router LSP.
    try fab.ageNode(&d.sim, 3, 950);
    try testing.expectEqual(@as(u64, 2), fab.stats.refreshes);
    try testing.expectEqual(@as(u32, 2), fab.selfSequence(3));
    try testing.expectEqual(@as(?u32, 2), fab.pseudonodeSequence(3, 0, 3));
    try fab.ageNode(&d.sim, 1, 950);
    try testing.expectEqual(@as(u64, 3), fab.stats.refreshes);
    try testing.expectEqual(@as(?u32, null), fab.pseudonodeSequence(1, 0, 1));
}

test "aging: a challenge to a pseudonode LSP the node no longer originates is not answered at the next tick" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 0x9C, .{ .aging = .{} });
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    // Node 1 is a plain member; a peer claims a pseudonode LSP of node 1 at sequence 9.
    var buf: [128]u8 = undefined;
    const claim = try foreignCopy(&buf, fab.pseudonodeId(1, 0), 9);
    try Fabric.onMessage(&fab, &d.sim, 1, 0, claim);
    try fab.ageNode(&d.sim, 1, 10);
    try testing.expectEqual(@as(u64, 0), fab.stats.refreshes);
    try testing.expectEqual(@as(?u32, null), fab.pseudonodeSequence(1, 0, 1));
}

test "challenges: with refresh off a newer copy of our LSP is not answered, with refresh on it is" {
    for ([_]bool{ false, true }) |refresh| {
        var edges: [3]Edge = undefined;
        var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 0xAC, .{ .aging = .{ .refresh = refresh } });
        defer fab.deinit();
        var d: Direct = .{};
        try d.start(&fab);
        defer d.deinit();
        var buf: [128]u8 = undefined;
        try Fabric.onMessage(&fab, &d.sim, 1, 0, try foreignCopy(&buf, lspIdOf(systemIdForNode(1), 0), 9));
        try testing.expectEqual(@as(u32, if (refresh) 10 else 1), fab.selfSequence(1));
    }
}

test "check: the aging allowance covers only a purge that was observed and then removed" {
    var edges: [3]Edge = undefined;
    const topo = lineTopology(&edges);
    var log: netsim.Log = .{};
    defer log.deinit(testing.allocator);
    // Without aging nothing may disappear, purged or not.
    {
        var fab = try Fabric.init(testing.allocator, topo, 0xBC);
        defer fab.deinit();
        var sim = netsim.Sim.init(testing.allocator, 1, fab.protocol(), &log, 0, 1);
        defer sim.deinit();
        fab.seen_seq[0 * 4 + 3] = 4;
        fab.seen_purge[0 * 4 + 3] = true;
        try testing.expectError(error.SequenceRegression, Fabric.check(&fab, &sim));
    }
    // With aging: removal after a purge is legitimate; a roll-back to a live lower sequence is not.
    {
        var fab = try Fabric.initWithOptions(testing.allocator, topo, 0xBD, .{ .aging = .{} });
        defer fab.deinit();
        var sim = netsim.Sim.init(testing.allocator, 1, fab.protocol(), &log, 0, 1);
        defer sim.deinit();
        fab.seen_seq[0 * 4 + 3] = 4;
        fab.seen_purge[0 * 4 + 3] = true;
        try Fabric.check(&fab, &sim);
        var buf: [128]u8 = undefined;
        _ = try fab.nodes[0].lsdb.insert(try foreignCopy(&buf, lspIdOf(systemIdForNode(3), 0), 2), null, 0);
        fab.seen_seq[0 * 4 + 3] = 4;
        fab.seen_purge[0 * 4 + 3] = true;
        try testing.expectError(error.SequenceRegression, Fabric.check(&fab, &sim));
    }
}

test "check: the pseudonode rules are the same, and the highest sequence seen is remembered" {
    const topo = lan_topo;
    var log: netsim.Log = .{};
    defer log.deinit(testing.allocator);
    var fab = try Fabric.init(testing.allocator, topo, 0xBE);
    defer fab.deinit();
    var sim = netsim.Sim.init(testing.allocator, 1, fab.protocol(), &log, 0, 1);
    defer sim.deinit();
    const at = (0 * fab.lans.len + 0) * fab.nodes.len + 3; // node 0, LAN 0, origin 3
    var buf: [128]u8 = undefined;
    _ = try fab.nodes[0].lsdb.insert(try foreignCopy(&buf, fab.pseudonodeId(3, 0), 5), null, 0);
    try Fabric.check(&fab, &sim);
    try testing.expectEqual(@as(u32, 5), fab.seen_pn_seq[at]);
    // Without aging a pseudonode LSP seen at 4 and now absent is a regression even when it was a purge.
    var fab2 = try Fabric.init(testing.allocator, topo, 0xBF);
    defer fab2.deinit();
    var sim2 = netsim.Sim.init(testing.allocator, 1, fab2.protocol(), &log, 0, 1);
    defer sim2.deinit();
    fab2.seen_pn_seq[at] = 4;
    fab2.seen_pn_purge[at] = true;
    try testing.expectError(error.SequenceRegression, Fabric.check(&fab2, &sim2));
}

test "setPoll: an earlier request replaces a later armed poll, a later one does not replace an earlier" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 0xCC);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    fab.nodes[1].poll_due = null;
    try fab.setPoll(&d.sim, 1, 10);
    try testing.expectEqual(@as(?Time, 10), fab.nodes[1].poll_due);
    try fab.setPoll(&d.sim, 1, 3);
    try testing.expectEqual(@as(?Time, 3), fab.nodes[1].poll_due);
    try fab.setPoll(&d.sim, 1, 10);
    try testing.expectEqual(@as(?Time, 3), fab.nodes[1].poll_due);
}

test "setPoll: a poll armed next to the end of the time range is due at its last tick" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 0xCC);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    d.sim.now = std.math.maxInt(Time) - 1;
    fab.nodes[1].poll_due = null;
    try fab.setPoll(&d.sim, 1, 10);
    try testing.expectEqual(@as(?Time, std.math.maxInt(Time)), fab.nodes[1].poll_due);
}

test "systemIdForNode is total, and numbers the nodes of a fabric as before" {
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 0, 1 }, systemIdForNode(0));
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 1, 0 }, systemIdForNode(255));
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 0xFF, 0xFF }, systemIdForNode(65534));
    try testing.expectEqual(SystemId{ 0, 0, 0, 1, 0, 0 }, systemIdForNode(65535));
    try testing.expectEqual(SystemId{ 0, 1, 0, 0, 0, 0 }, systemIdForNode(std.math.maxInt(NodeId)));
}

test "the hello timer re-arms for a tick due exactly at the horizon" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 0xDC, .{ .adjacency = .{ .hello_interval = 10 } });
    defer fab.deinit();
    _ = try fab.runToConvergence(100);
    var at_100: usize = 0;
    for (fab.last_log.entries.items) |e| {
        if (e.tag == .timer and e.b == timer_hello and e.time == 100) at_100 += 1;
    }
    try testing.expectEqual(@as(usize, 4), at_100);
}

test "exhaustionWait: MaxAge + ZeroAgeLifetime + one aging tick" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 0xEC, .{ .aging = .{ .lifetime = 100, .zero_age_lifetime = 7, .tick_interval = 3, .refresh_threshold = 50 } });
    defer fab.deinit();
    try testing.expectEqual(@as(Time, 110), fab.exhaustionWait());
    var fab2 = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 0xED, .{ .aging = .{} });
    defer fab2.deinit();
    try testing.expectEqual(@as(Time, 1_270), fab2.exhaustionWait());
}

test "a dormant node sends nothing when polled, a live one does" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 0xFC);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    fab.horizon = 1_000;
    fab.dormant[1] = true;
    fab.resume_due[1] = 2_000;
    try fab.pollAndSend(&d.sim, 1, 10);
    try testing.expectEqual(@as(u64, 0), fab.stats.lsp_tx);
    fab.dormant[1] = false;
    try fab.pollAndSend(&d.sim, 1, 10);
    try testing.expect(fab.stats.lsp_tx > 0);
}

test "a truncated poll re-arms for a tick that falls exactly on the horizon" {
    var edges: [20]Edge = undefined;
    for (&edges, 0..) |*e, i| e.* = .{ .a = 0, .b = @intCast(i + 1) };
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 21, .edges = &edges }, 7);
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    var buf: [128]u8 = undefined;
    for ([_]NodeId{ 1, 2, 3 }) |o| _ = try fab.nodes[0].lsdb.insert(try foreignCopy(&buf, lspIdOf(systemIdForNode(o), 0), 1), null, 0);
    fab.horizon = 1;
    fab.nodes[0].poll_due = null;
    try fab.pollAndSend(&d.sim, 0, 0);
    try testing.expectEqual(@as(?Time, 1), fab.nodes[0].poll_due);
}

test "a PSNP is dropped like a CSNP when the SNP positive control is on, and acted on otherwise" {
    for ([_]bool{ true, false }) |ignore| {
        var edges: [3]Edge = undefined;
        var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 0x1D);
        defer fab.deinit();
        var d: Direct = .{};
        try d.start(&fab);
        defer d.deinit();
        fab.ignore_snp = ignore;
        const own = lspIdOf(systemIdForNode(1), 0);
        // Node 1 has flooded its LSP to node 0 (circuit 0) and has nothing left to send there.
        fab.nodes[1].lsdb.clearSrm(own, 0);
        try testing.expect(!fab.nodes[1].lsdb.srmIsSet(own, 0));
        // Node 0 asks for it (sequence 0 = "send me yours"): the request sets SRM again, unless ignored.
        const entries = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 0, .lsp_id = own, .sequence_number = 0, .checksum = 0 }};
        var scratch: [512]u8 = undefined;
        try Fabric.onMessage(&fab, &d.sim, 1, 0, try isis_flood.snp.buildPsnp(&scratch, neighbourId7(systemIdForNode(0)), false, &entries));
        try testing.expectEqual(!ignore, fab.nodes[1].lsdb.srmIsSet(own, 0));
    }
}

test "exhaustion: a node that restarts into a second exhaustion is woken again, every time" {
    var early = try exhaustionRun(.{ .aging = .{}, .retransmit_interval = 40, .csnp_interval = 20 }, 5_000, 100);
    defer early.deinit();
    try testing.expect(early.stats.sequence_exhaustions >= 3);
}

test "aging: a challenge to the pseudonode LSP of a node that resigned the DIS is not answered by re-originating it" {
    var fab = try Fabric.initWithOptions(testing.allocator, lan_topo, 0xA2, .{ .aging = .{} });
    defer fab.deinit();
    var d: Direct = .{};
    try d.start(&fab);
    defer d.deinit();
    // Node 3 resigns at t = 10 (node 1 takes the DIS): its pseudonode LSP is a purge now.
    try fab.onLanEvent(3, .{ .time = 0, .lan = 0, .slot = 1, .kind = .{ .priority = 100 } }, 10);
    try testing.expect(fab.holdsPseudonodePurge(3, 0, 3));
    // A peer still holds a newer copy and floods it back: the challenge is recorded, not answered.
    var buf: [128]u8 = undefined;
    try Fabric.onMessage(&fab, &d.sim, 3, 0, try foreignCopy(&buf, fab.pseudonodeId(3, 0), 9));
    try fab.ageNode(&d.sim, 3, 20);
    try testing.expectEqual(@as(u64, 0), fab.stats.refreshes);
    try testing.expect(fab.holdsPseudonodePurge(3, 0, 3));
}

// ── mutation debt (2026-12-16, whole run): construction, registration, reset, inspection ──
//
// Expected values here come from the SPEC / ISO 10589 / arithmetic by hand, not
// from a run: system-ids are `node + 1` big-endian, a run ends at its horizon
// (inclusive), a reset returns every piece of per-run state to its t=0 value.

const two_lan_a = [_]LanMember{ .{ .node = 0 }, .{ .node = 1 } };
const two_lan_b = [_]LanMember{ .{ .node = 1 }, .{ .node = 2 } };
const two_lans = [_]Lan{ .{ .members = &two_lan_a }, .{ .members = &two_lan_b } };
const lan3_a = [_]LanMember{ .{ .node = 0 }, .{ .node = 1 } };
const lan3_b = [_]LanMember{ .{ .node = 2 }, .{ .node = 3 }, .{ .node = 4 } };
const lan3_lans = [_]Lan{ .{ .members = &lan3_a }, .{ .members = &lan3_b } };

fn timersAt(fab: *const Fabric, id: u64, at: Time) usize {
    var n: usize = 0;
    for (fab.last_log.entries.items) |e| {
        if (e.tag == .timer and e.b == id and e.time == at) n += 1;
    }
    return n;
}

test "systemIdForNode: node + 1, big-endian in the last two octets" {
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 0, 1 }, systemIdForNode(0));
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 0, 0x80 }, systemIdForNode(127));
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 1, 0 }, systemIdForNode(255));
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 1, 0x2C }, systemIdForNode(299));
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 0xFF, 0xFF }, systemIdForNode(65_534));
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
    defer fab.deinit();
    try testing.expectEqual(SystemId{ 0, 0, 0, 0, 0, 3 }, fab.systemIdOf(2));
}

test "a new Fabric: nothing has run, every flag and high-water mark is clear and every per-node array has one slot per node" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 1);
    defer fab.deinit();
    const n = 6;
    try testing.expectEqual(@as(usize, n), fab.retired.len);
    try testing.expectEqual(@as(usize, n), fab.rebooted.len);
    try testing.expectEqual(@as(usize, n), fab.dormant.len);
    try testing.expectEqual(@as(usize, n), fab.resume_due.len);
    try testing.expectEqual(@as(usize, n), fab.resume_armed.len);
    try testing.expectEqual(@as(usize, n * n), fab.seen_seq.len);
    try testing.expectEqual(@as(usize, n * n), fab.seen_purge.len);
    try testing.expectEqual(@as(usize, n * n * 1), fab.seen_pn_seq.len);
    for (0..n) |i| {
        try testing.expect(!fab.retired[i] and !fab.rebooted[i] and !fab.dormant[i] and !fab.resume_armed[i]);
        try testing.expectEqual(@as(Time, 0), fab.resume_due[i]);
        try testing.expectEqual(@as(u32, 0), fab.selfSequence(@intCast(i)));
        try testing.expect(!fab.holdsPurge(@intCast(i), 0));
    }
    for (fab.seen_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (fab.seen_pn_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (fab.seen_purge) |v| try testing.expect(!v);
    for (fab.seen_pn_purge) |v| try testing.expect(!v);
    // capacity: one slot per node, 8 spare, one per LAN member (4); the count bound is nodes + members.
    try testing.expectEqual(@as(u32, 6 + 8 + 4), fab.lsdb_capacity);
    try testing.expectEqual(@as(usize, 10), fab.count_bound);
    try testing.expect(!fab.holdsPseudonodePurge(0, 0, 3));
}

test "init: a node on two LANs gets two distinct circuits, and a LAN's own link and priorities are used" {
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 3, .edges = &.{}, .lans = &two_lans }, 1);
    defer fab.deinit();
    try testing.expectEqual(@as(u8, 0), fab.nodes[1].lan_circuits[0].iface);
    try testing.expectEqual(@as(u8, 1), fab.nodes[1].lan_circuits[1].iface);
    try testing.expectEqual(@as(usize, 2), fab.nodes[1].link_failed.len);
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(2_000));
    try testing.expect(fab.lsdbsAgree());
    var n: NodeId = 0;
    while (n < 3) : (n += 1) {
        var o: NodeId = 0;
        while (o < 3) : (o += 1) try testing.expect((try fab.reaches(testing.allocator, n, o)) != null or n == o);
    }

    // The member with the highest priority is the DIS, whatever its node number.
    const prio = [_]LanMember{ .{ .node = 0, .priority = 100 }, .{ .node = 1 }, .{ .node = 2 } };
    const lans = [_]Lan{.{ .members = &prio }};
    var p = try Fabric.init(testing.allocator, .{ .node_count = 3, .edges = &.{}, .lans = &lans }, 1);
    defer p.deinit();
    try testing.expectEqual(Outcome.converged, try p.runToConvergence(2_000));
    try testing.expectEqual(@as(?NodeId, 0), p.disOf(1, 0));
    try testing.expect(p.isDis(0, 0));

    // A LAN's own `link` impairs every pair on it: here it drops everything.
    const dead_lan = [_]Lan{.{ .members = &two_lan_a, .link = .{ .latency = 2, .loss_permille = 1000 } }};
    var l = try Fabric.init(testing.allocator, .{ .node_count = 2, .edges = &.{}, .lans = &dead_lan }, 1);
    defer l.deinit();
    _ = try l.runToConvergence(300);
    try testing.expectEqual(@as(u64, 0), l.stats.net_delivered);
    try testing.expect(l.stats.net_dropped > 0);
}

test "a LAN with a member numbered above 255: its pseudonode LSP lists it by its real node number" {
    const members = [_]LanMember{ .{ .node = 299 }, .{ .node = 300 } };
    const lans = [_]Lan{.{ .members = &members }};
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 301, .edges = &.{}, .lans = &lans }, 1);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(2_000));
    var out: [8]NodeId = undefined;
    try testing.expectEqual(@as(?usize, 2), fab.pseudonodeMembers(299, 0, 300, &out));
    try testing.expectEqualSlices(NodeId, &.{ 299, 300 }, out[0..2]);
}

test "capacity: one LSDB holds every node's LSP plus a pseudonode LSP per LAN" {
    // 12 nodes, each the only member (so the DIS) of its own LAN: 24 LSPs everywhere,
    // more than nodes + 8 = 20, so the per-member allowance is what lets it fit.
    var members: [12][1]LanMember = undefined;
    var lans: [12]Lan = undefined;
    var edges: [11]Edge = undefined;
    for (0..12) |i| {
        members[i] = .{.{ .node = @intCast(i) }};
        lans[i] = .{ .members = &members[i] };
        if (i > 0) edges[i - 1] = .{ .a = @intCast(i - 1), .b = @intCast(i) };
    }
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 12, .edges = &edges, .lans = &lans }, 3);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(5_000));
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
    try testing.expect(fab.lsdbsAgree());
}

test "registration: failLinkAt, failLink, shutdownAt and setLanPriorityAt record exactly what they were given" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
    defer fab.deinit();
    // The default failure time is after the fabric has converged on its own.
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(5_000));
    const converged_at = fab.stats.last_change;
    try fab.failLinkAt(1, 2, 777);
    try testing.expectEqual(@as(Time, 777), fab.failures.items[0].time);
    try testing.expectEqual(@as(NodeId, 1), fab.failures.items[0].a);
    try testing.expectEqual(@as(NodeId, 2), fab.failures.items[0].b);
    try fab.failLink(0, 1);
    try testing.expect(fab.failures.items[1].time > converged_at);
    try fab.shutdownAt(1, 300);
    try testing.expectEqual(@as(NodeId, 1), fab.shutdown.?.node);
    try testing.expectEqual(@as(Time, 300), fab.shutdown.?.time);
    try testing.expectEqual(@as(usize, 2 + 2), fab.failures.items.len);
    try testing.expectEqual(@as(Time, 300 + shutdown_grace), fab.failures.items[2].time);

    var lan = try Fabric.init(testing.allocator, .{ .node_count = 5, .edges = &.{}, .lans = &lan3_lans }, 1);
    defer lan.deinit();
    try lan.setLanPriorityAt(1, 3, 90, 123);
    const ev = lan.lan_events.items[0];
    try testing.expectEqual(@as(Time, 123), ev.time);
    try testing.expectEqual(@as(u16, 1), ev.lan);
    try testing.expectEqual(@as(u8, 1), ev.slot);
    try testing.expectEqual(@as(u7, 90), ev.kind.priority);
}

test "reset: every piece of per-run state goes back to its t=0 baseline" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 1);
    defer fab.deinit();
    for (fab.nodes) |*ns| {
        ns.seq = 9;
        ns.poll_due = 77;
        @memset(ns.link_failed, true);
        for (ns.lan_circuits) |*c| {
            _ = fab.runElection(0, c, 0);
            c.is_dis = true;
            c.dis_slot = 2;
            c.pn_live = true;
            c.pn_seq = 5;
            c.alive[0] = false;
            c.prio[0] = 1;
        }
    }
    @memset(fab.seen_seq, 3);
    @memset(fab.seen_purge, true);
    @memset(fab.seen_pn_seq, 3);
    @memset(fab.seen_pn_purge, true);
    @memset(fab.retired, true);
    @memset(fab.rebooted, true);
    @memset(fab.dormant, true);
    @memset(fab.resume_armed, true);
    fab.violation = error.Dirty;
    fab.wipe_done = true;
    fab.stats.hello_tx = 5;
    Fabric.reset(&fab);
    for (fab.nodes) |*ns| {
        try testing.expectEqual(@as(u32, 0), ns.seq);
        try testing.expectEqual(@as(?Time, null), ns.poll_due);
        for (ns.link_failed) |f| try testing.expect(!f);
        for (ns.lan_circuits) |*c| {
            try testing.expect(!c.is_dis and !c.pn_live and c.election.current == null);
            try testing.expectEqual(@as(u8, 0), c.dis_slot);
            try testing.expectEqual(@as(u32, 0), c.pn_seq);
            try testing.expect(c.alive[0]);
            try testing.expectEqual(@as(u7, 64), c.prio[0]);
        }
    }
    for (fab.seen_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (fab.seen_pn_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (fab.seen_purge) |v| try testing.expect(!v);
    for (fab.seen_pn_purge) |v| try testing.expect(!v);
    for (0..6) |i| try testing.expect(!fab.retired[i] and !fab.rebooted[i] and !fab.dormant[i] and !fab.resume_armed[i]);
    try testing.expectEqual(@as(?anyerror, null), fab.violation);
    try testing.expect(!fab.wipe_done);
    try testing.expectEqual(@as(u64, 0), fab.stats.hello_tx);
}

test "wipeState clears the high-water marks of the restarting node, and only its" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 1);
    defer fab.deinit();
    @memset(fab.seen_seq, 7);
    @memset(fab.seen_purge, true);
    @memset(fab.seen_pn_seq, 7);
    @memset(fab.seen_pn_purge, true);
    fab.wipeState(2);
    for (0..6) |node| {
        const gone = node == 2;
        for (0..6) |o| {
            try testing.expectEqual(if (gone) @as(u32, 0) else 7, fab.seen_seq[node * 6 + o]);
            try testing.expectEqual(!gone, fab.seen_purge[node * 6 + o]);
        }
        for (0..6) |k| {
            try testing.expectEqual(if (gone) @as(u32, 0) else 7, fab.seen_pn_seq[node * 6 + k]);
            try testing.expectEqual(!gone, fab.seen_pn_purge[node * 6 + k]);
        }
    }
}

test "isDead: a crash counts from its time, a restart inside the horizon undoes it, a dormant node is dead" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
    defer fab.deinit();
    fab.horizon = 1_000;
    try testing.expect(!fab.isDead(1));
    fab.crash = .{ .node = 1, .time = 1_000 };
    try testing.expect(fab.isDead(1) and !fab.isDead(0));
    fab.crash = .{ .node = 1, .time = 1_001 };
    try testing.expect(!fab.isDead(1));
    fab.crash = .{ .node = 1, .time = 500 };
    fab.restart_crashed = 1_000;
    try testing.expect(!fab.isDead(1));
    fab.restart_crashed = 1_001;
    try testing.expect(fab.isDead(1));
    fab.crash = null;
    fab.restart_crashed = null;
    fab.dormant[2] = true;
    try testing.expect(fab.isDead(2));
    // Every node dead: nothing left to disagree.
    @memset(fab.dormant, true);
    try testing.expect(fab.lsdbsAgree());
}

test "lsdbsAgree: a difference at the last originator, or in a sequence number, is a disagreement" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(5_000));
    try testing.expect(fab.lsdbsAgree());
    var buf: [128]u8 = undefined;
    _ = try fab.nodes[0].lsdb.insert(try foreignCopy(&buf, lspIdOf(systemIdForNode(3), 0), 99), null, 0);
    try testing.expect(!fab.lsdbsAgree());
}

test "verify: a described fabric whose databases differ is lsdbs_disagree; a crash is judged on the survivors" {
    const spec_mod = @import("spec.zig");
    var s = try spec_mod.parse(testing.allocator, "nodes 4\nedge 0 1\nedge 1 2\nedge 2 3\n");
    defer s.deinit();
    var r = try s.run(testing.allocator, .{}, 1);
    defer r.fab.deinit();
    try testing.expectEqual(spec_mod.Spec.Verdict.ok, try s.verify(testing.allocator, &r.fab, r.outcome));
    var buf: [128]u8 = undefined;
    _ = try r.fab.nodes[0].lsdb.insert(try foreignCopy(&buf, lspIdOf(systemIdForNode(3), 0), 99), null, 0);
    try testing.expectEqual(spec_mod.Spec.Verdict.lsdbs_disagree, try s.verify(testing.allocator, &r.fab, r.outcome));

    var c = try spec_mod.parse(testing.allocator, "nodes 4\nedge 0 1\nedge 1 2\nedge 2 3\nedge 3 0\ncrash 2000 1\n");
    defer c.deinit();
    var cr = try c.run(testing.allocator, .{}, 2);
    defer cr.fab.deinit();
    try testing.expectEqual(spec_mod.Spec.Verdict.ok, try c.verify(testing.allocator, &cr.fab, cr.outcome));
}

test "the run ends at its horizon: an event one tick after it does not happen, one at it does" {
    var edges: [3]Edge = undefined;
    var late = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
    defer late.deinit();
    try late.failLinkAt(1, 2, 3_001);
    _ = try late.runToConvergence(3_000);
    try testing.expectEqual(@as(u32, 1), late.selfSequence(1));
    var on = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
    defer on.deinit();
    try on.failLinkAt(1, 2, 3_000);
    _ = try on.runToConvergence(3_000);
    try testing.expectEqual(@as(u32, 2), on.selfSequence(1));
}

test "timers armed at start are inclusive of the horizon: hello, aging tick, LAN event, shutdown, restart" {
    var edges: [3]Edge = undefined;
    {
        var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .adjacency = .{} });
        defer fab.deinit();
        _ = try fab.runToConvergence(10);
        try testing.expectEqual(@as(usize, 4), timersAt(&fab, timer_hello, 10));
        // ... and the first hello of every circuit goes out at start.
        var early = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .adjacency = .{} });
        defer early.deinit();
        _ = try early.runToConvergence(5);
        try testing.expect(early.stats.hello_tx > 0);
    }
    {
        var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .aging = .{} });
        defer fab.deinit();
        _ = try fab.runToConvergence(10);
        try testing.expectEqual(@as(usize, 4), timersAt(&fab, timer_age, 10));
    }
    {
        var fab = try Fabric.init(testing.allocator, lan_topo, 1);
        defer fab.deinit();
        try fab.setLanPriorityAt(0, 0, 127, 100);
        _ = try fab.runToConvergence(100);
        try testing.expectEqual(@as(usize, 4), timersAt(&fab, lan_timer_base, 100));
        try testing.expect(fab.isDis(0, 0));
    }
    {
        var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
        defer fab.deinit();
        try fab.shutdownAt(1, 100);
        _ = try fab.runToConvergence(100);
        try testing.expectEqual(@as(usize, 1), timersAt(&fab, timer_shutdown, 100));
        try testing.expect(fab.holdsPurge(1, 1));
    }
    {
        var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 1);
        defer fab.deinit();
        fab.restart = .{ .node = 1, .time = 100 };
        _ = try fab.runToConvergence(100);
        try testing.expectEqual(@as(usize, 1), timersAt(&fab, timer_restart, 100));
    }
}

test "preset_sequence on a keyed fabric: the preset copy carries the authentication TLV, nothing is refused" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .auth = .{ .keys = &auth_keys } });
    defer fab.deinit();
    fab.preset_sequence = .{ .node = 1, .sequence = 5 };
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(5_000));
    try testing.expectEqual(@as(u32, 6), fab.selfSequence(1));
    try testing.expectEqual(@as(u64, 0), fab.stats.auth_refused);
    try testing.expect(fab.lsdbsAgree());
}

test "extra faults: a registered drop_once is applied, once, on its hop" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 4242, lossy_opts_base);
    defer fab.deinit();
    try fab.extra_faults.append(testing.allocator, .{ .time = 0, .kind = .{ .drop_once = .{ .a = 0, .b = 1 } } });
    _ = try fab.runToConvergence(lossy_step_cap);
    try testing.expectEqual(@as(u64, 1), fab.dropsBetween(0, 1));
    try testing.expectEqual(@as(u64, 0), fab.dropsBetween(1, 0));
}

test "stats: the network counters are the event log's delivered, dropped and duplicated entries" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 7, .{
        .link = .{ .latency = link_latency, .loss_permille = 200, .dup_permille = 200 },
        .retransmit_interval = 40,
        .csnp_interval = 20,
    });
    defer fab.deinit();
    _ = try fab.runToConvergence(2_000);
    var deliver: u64 = 0;
    var drop: u64 = 0;
    var dup: u64 = 0;
    for (fab.last_log.entries.items) |e| switch (e.tag) {
        .deliver => deliver += 1,
        .drop => drop += 1,
        .dup => dup += 1,
        else => {},
    };
    try testing.expect(deliver > 0 and drop > 0 and dup > 0);
    try testing.expectEqual(deliver, fab.stats.net_delivered);
    try testing.expectEqual(drop, fab.stats.net_dropped);
    try testing.expectEqual(dup, fab.stats.net_duplicated);
}

test "link overrides: only the named link or pair is impaired, though it shares an endpoint with others" {
    const star = [_]Edge{ .{ .a = 0, .b = 1 }, .{ .a = 0, .b = 2 }, .{ .a = 0, .b = 3 } };
    const only01 = [_]LinkOverride{.{ .a = 0, .b = 1, .link = .{ .latency = link_latency, .loss_permille = 1000 } }};
    var opts = lossy_opts_base;
    opts.link_overrides = &only01;
    var fab = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &star }, 3, opts);
    defer fab.deinit();
    _ = try fab.runToConvergence(2_000);
    try testing.expect(fab.dropsBetween(0, 1) + fab.dropsBetween(1, 0) > 0);
    for ([_]NodeId{ 2, 3 }) |o| try testing.expectEqual(@as(u64, 0), fab.dropsBetween(0, o) + fab.dropsBetween(o, 0));

    const members = [_]LanMember{ .{ .node = 0 }, .{ .node = 1 }, .{ .node = 2 } };
    const lans = [_]Lan{.{ .members = &members }};
    var lopts = lossy_opts_base;
    lopts.link_overrides = &only01;
    var l = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 3, .edges = &.{}, .lans = &lans }, 3, lopts);
    defer l.deinit();
    _ = try l.runToConvergence(2_000);
    try testing.expect(l.dropsBetween(0, 1) + l.dropsBetween(1, 0) > 0);
    try testing.expectEqual(@as(u64, 0), l.dropsBetween(0, 2) + l.dropsBetween(2, 0) + l.dropsBetween(1, 2) + l.dropsBetween(2, 1));
}

test "aging: remaining lifetime is read at the end of the run; a crashed node's frozen database has expired by then" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .aging = .{} });
    defer fab.deinit();
    _ = try fab.runToConvergence(500);
    // Originated at t = 0 with MaxAge 1200: 700 remain at t = 500.
    try testing.expectEqual(@as(?u16, 700), fab.remainingLifetime(0, 0));

    var ring = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &age_ring }, 1, .{ .aging = .{} });
    defer ring.deinit();
    ring.crash = .{ .node = 1, .time = 100 };
    _ = try ring.runToConvergence(1_500);
    // Node 1 never ticked again: every copy in its database ran out of lifetime at ~1 200.
    try testing.expect((try ring.reaches(testing.allocator, 1, 0)) == null);

    var lan = try Fabric.initWithOptions(testing.allocator, lan_topo, 1, .{ .aging = .{} });
    defer lan.deinit();
    lan.crash = .{ .node = 2, .time = 100 };
    _ = try lan.runToConvergence(1_500);
    var out: [8]NodeId = undefined;
    try testing.expect(lan.pseudonodeMembers(0, 0, 3, &out) != null);
}

test "aging: Options.aging's refresh_threshold and zero_age_lifetime are the database's" {
    var edges: [3]Edge = undefined;
    const aging: Aging = .{ .lifetime = 400, .refresh_threshold = 100, .zero_age_lifetime = 20, .tick_interval = 10 };
    // Refresh at 100 remaining = age 300: about 5 refreshes per node in 1 500 ticks (a threshold of 300 would give 14).
    {
        var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .aging = aging });
        defer fab.deinit();
        _ = try fab.runToConvergence(1_500);
        try testing.expect(fab.stats.refreshes >= 12 and fab.stats.refreshes <= 24);
    }
    // A purge is held for 20 ticks, not the default 60.
    var held = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .aging = aging });
    defer held.deinit();
    held.crash = .{ .node = 3, .time = 50 };
    _ = try held.runToConvergence(425);
    for ([_]NodeId{ 0, 1, 2 }) |n| try testing.expect(held.holdsPurge(n, 3));
    var gone = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .aging = aging });
    defer gone.deinit();
    gone.crash = .{ .node = 3, .time = 50 };
    _ = try gone.runToConvergence(450);
    for ([_]NodeId{ 0, 1, 2 }) |n| try testing.expect(!gone.holds(n, 3));
}

test "reboot: a restarted node starts with every adjacency down; a crash is judged by the tick it happens at" {
    {
        var fab = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &square }, 21, .{ .adjacency = .{}, .retransmit_interval = 40, .csnp_interval = 20 });
        defer fab.deinit();
        fab.crash = .{ .node = 2, .time = 1_500 };
        fab.restart_crashed = 3_500;
        _ = try fab.runToConvergence(3_500);
        var ids: [8][7]u8 = undefined;
        // At the restart tick nothing has been heard yet: no circuit is Up, so the new LSP names nobody.
        try testing.expectEqual(@as(usize, 0), try neighbourIdsOf(&fab, 2, 2, &ids));
    }
    {
        // A crash in the first ticks, before the node has flooded anything, then a restart.
        var edges: [3]Edge = undefined;
        var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 6, lossy_opts_base);
        defer fab.deinit();
        fab.crash = .{ .node = 1, .time = 1 };
        fab.restart_crashed = 400;
        try testing.expectEqual(Outcome.converged, try fab.runToConvergence(5_000));
        try testing.expect(fab.lsdbsAgree() and fab.rebooted[1]);
    }
    {
        // A crash at the very tick the node starts: it started normally, it was not rebooted.
        var edges: [3]Edge = undefined;
        var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 6, lossy_opts_base);
        defer fab.deinit();
        fab.crash = .{ .node = 1, .time = 0 };
        _ = try fab.runToConvergence(200);
        try testing.expect(!fab.rebooted[1]);
    }
    {
        // A node that is an endpoint of a failing link and crashes later still reacts to the failure.
        var edges: [3]Edge = undefined;
        var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 7);
        defer fab.deinit();
        try fab.failLinkAt(1, 2, 1_000);
        fab.crash = .{ .node = 2, .time = 3_000 };
        _ = try fab.runToConvergence(4_000);
        try testing.expectEqual(@as(u32, 2), fab.selfSequence(2));
    }
}

test "init: every per-run flag array starts all-zero bytes (allocations come back 0xAA in safe builds)" {
    // A bool read from a 0xAA byte is not a defined value, so the bytes are what
    // is checked, not `!flag`. `lan_topo` has LANs, so the pseudonode table is not empty.
    var fab = try Fabric.init(testing.allocator, lan_topo, 3);
    defer fab.deinit();
    const arrays = [_][]const u8{
        std.mem.sliceAsBytes(fab.seen_purge),
        std.mem.sliceAsBytes(fab.seen_pn_purge),
        std.mem.sliceAsBytes(fab.retired),
        std.mem.sliceAsBytes(fab.rebooted),
        std.mem.sliceAsBytes(fab.dormant),
        std.mem.sliceAsBytes(fab.resume_armed),
    };
    for (arrays) |bytes| {
        try testing.expect(bytes.len > 0);
        for (bytes) |b| try testing.expectEqual(@as(u8, 0), b);
    }
}

test "reboot: a crash with adjacencies Up loses them without a down event, and a poll armed before the crash does not suppress the new one" {
    {
        // Square, node 2 crashes at 1500 and restarts at 3500. Its two neighbours
        // each notice the crash through the hold timer: 2 adjacency-down events.
        // The restarted node starts every circuit Down (SPEC §15, control-plane
        // state lost), so its own start reports no further event: still 2.
        var fab = try Fabric.initWithOptions(testing.allocator, .{ .node_count = 4, .edges = &square }, 21, .{ .adjacency = .{}, .retransmit_interval = 40, .csnp_interval = 20 });
        defer fab.deinit();
        fab.crash = .{ .node = 2, .time = 1_500 };
        fab.restart_crashed = 3_500;
        _ = try fab.runToConvergence(3_500);
        try testing.expect(fab.rebooted[2]);
        try testing.expectEqual(@as(u64, 2), fab.stats.adj_down);
    }
    {
        // A poll armed for this very tick (due 0) whose timer died with the crash must not
        // make the restarted node believe one is pending: its first poll is armed
        // `poll_delay` (1) after the restart, so poll_due ends at 1, not at the stale 0.
        var edges: [3]Edge = undefined;
        var fab = try Fabric.init(testing.allocator, lineTopology(&edges), 5);
        defer fab.deinit();
        var d: Direct = .{};
        try d.start(&fab);
        defer d.deinit();
        fab.resume_armed[1] = true; // makes the next start of node 1 a reboot
        fab.nodes[1].poll_due = 0; // >= now (0) and <= now + poll_delay: `setPoll` would keep it
        try Fabric.onStart(&fab, &d.sim, 1);
        try testing.expectEqual(@as(?Time, d.sim.timeNow() + poll_delay), fab.nodes[1].poll_due);
        try testing.expect(fab.rebooted[1]);
    }
}

test "quiescence: a request pending on a LAN circuit alone keeps a member busy" {
    var fab = try Fabric.init(testing.allocator, lan_topo, 8);
    defer fab.deinit();
    try testing.expect(fab.quiescent(2));
    const unknown = lspIdOf(systemIdForNode(42), 0);
    const entries = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1_000, .lsp_id = unknown, .sequence_number = 5, .checksum = 0x5555 }};
    var scratch: [512]u8 = undefined;
    // Node 2's only circuit is the LAN (iface 0): the DIS's CSNP makes it ask for the LSP it lacks.
    try fab.nodes[2].lsdb.reconcileCsnpBytes(try isis_flood.snp.buildCsnp(&scratch, neighbourId7(systemIdForNode(3)), false, @splat(0), @splat(0xFF), &entries), 0, 0);
    var it = fab.nodes[2].lsdb.ssnIterator(0);
    try testing.expect(it.next() != null);
    try testing.expect(!fab.quiescent(2));
}

/// An allocator that hands out 0xFF-filled memory (non-zero, and a set low bit, so a `bool` reads as
/// true): a field the code under test forgets to initialise shows up as garbage instead of a lucky zero page.
const PoisonAllocator = struct {
    child: Allocator,

    fn allocator(self: *PoisonAllocator) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        const p = s.child.rawAlloc(len, a, ra) orelse return null;
        @memset(p[0..len], 0xFF);
        return p;
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const s: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        return s.child.rawResize(m, a, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const s: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        return s.child.rawRemap(m, a, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *PoisonAllocator = @ptrCast(@alignCast(ctx));
        s.child.rawFree(m, a, ra);
    }
};

test "a new Fabric on an allocator that poisons its memory: every flag and mark still starts clear" {
    var poison: PoisonAllocator = .{ .child = testing.allocator };
    var fab = try Fabric.init(poison.allocator(), lan_topo, 1);
    defer fab.deinit();
    for (0..6) |i| {
        try testing.expect(!fab.retired[i] and !fab.rebooted[i] and !fab.dormant[i] and !fab.resume_armed[i]);
        try testing.expectEqual(@as(Time, 0), fab.resume_due[i]);
    }
    for (fab.seen_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (fab.seen_pn_seq) |v| try testing.expectEqual(@as(u32, 0), v);
    for (fab.seen_purge) |v| try testing.expect(!v);
    for (fab.seen_pn_purge) |v| try testing.expect(!v);
}

test "adjacency circuits: every point-to-point circuit gets its own non-zero circuit ids" {
    var edges: [3]Edge = undefined;
    var fab = try Fabric.initWithOptions(testing.allocator, lineTopology(&edges), 1, .{ .adjacency = .{} });
    defer fab.deinit();
    const a = fab.nodes[1].adjs;
    try testing.expectEqual(@as(usize, 2), a.len);
    try testing.expect(a[0].cfg.extended_local_circuit_id != 0 and a[1].cfg.extended_local_circuit_id != 0);
    try testing.expect(a[0].cfg.extended_local_circuit_id != a[1].cfg.extended_local_circuit_id);
    try testing.expect(a[0].cfg.local_circuit_id != 0 and a[1].cfg.local_circuit_id != 0);
    try testing.expect(a[0].cfg.local_circuit_id != a[1].cfg.local_circuit_id);
}

test "LAN crash: a member of the second LAN is declared dead on that LAN, the first is untouched" {
    var fab = try Fabric.init(testing.allocator, .{ .node_count = 5, .edges = &.{}, .lans = &lan3_lans }, 4);
    defer fab.deinit();
    // Node 4 is the DIS of LAN 1 (highest SNPA); its peers drop it after `lan_hold_time`.
    fab.crash = .{ .node = 4, .time = 100 };
    _ = try fab.runToConvergence(600);
    try testing.expectEqual(@as(?NodeId, 3), fab.disOf(2, 1));
    try testing.expectEqual(@as(?NodeId, 3), fab.disOf(3, 1));
    try testing.expect(fab.isDis(3, 1));
    // LAN 0 saw nothing: node 1 still leads it in every member's view.
    try testing.expectEqual(@as(?NodeId, 1), fab.disOf(0, 0));
    try testing.expectEqual(@as(?NodeId, 1), fab.disOf(1, 0));
}

test "verify: a connected survivor set whose routes are gone is unreachable_pair" {
    const spec_mod = @import("spec.zig");
    var s = try spec_mod.parse(testing.allocator, "nodes 4\nedge 0 1\nedge 1 2\nedge 2 3\ncrash 2000 3\n");
    defer s.deinit();
    var r = try s.run(testing.allocator, .{}, 1);
    defer r.fab.deinit();
    try testing.expectEqual(spec_mod.Spec.Verdict.ok, try s.verify(testing.allocator, &r.fab, r.outcome));
    // Node 0 loses its database but keeps its own LSP: it still has a route to itself, none to anyone else.
    const own = r.fab.nodes[1].lsdb.get(lspIdOf(systemIdForNode(0), 0), 0).?;
    r.fab.wipeState(0);
    _ = try r.fab.nodes[0].lsdb.insert(own.bytes, null, 0);
    try testing.expectEqual(spec_mod.Spec.Verdict.unreachable_pair, try s.verify(testing.allocator, &r.fab, r.outcome));
}

test "sweep: init refuses every topology and option its rules name" {
    const gpa = testing.allocator;
    const pair = [_]Edge{.{ .a = 0, .b = 1, .metric = 10 }};
    const out_of_range = [_]Edge{.{ .a = 0, .b = 2, .metric = 10 }};
    const out_of_range_a = [_]Edge{.{ .a = 2, .b = 0, .metric = 10 }};
    const self_loop = [_]Edge{.{ .a = 1, .b = 1, .metric = 10 }};
    const m01 = [_]LanMember{ .{ .node = 0 }, .{ .node = 1 } };
    const m23 = [_]LanMember{ .{ .node = 2 }, .{ .node = 3 } };
    const dup = [_]LanMember{ .{ .node = 0 }, .{ .node = 0 } };
    const far = [_]LanMember{.{ .node = 4 }};
    var many: [max_lan_members + 1]LanMember = undefined;
    for (&many, 0..) |*m, i| m.* = .{ .node = @intCast(i) };
    const lan_empty = [_]Lan{.{ .members = &.{} }};
    const lan_big = [_]Lan{.{ .members = &many }};
    const lan_dup = [_]Lan{.{ .members = &dup }};
    const lan_far = [_]Lan{.{ .members = &far }};
    const lan01 = [_]Lan{.{ .members = &m01 }};
    const lan_twice = [_]Lan{ .{ .members = &m01 }, .{ .members = &m01 } };
    const lan_apart = [_]Lan{ .{ .members = &m01 }, .{ .members = &m23 } };
    var lan_crowd: [255]Lan = @splat(.{ .members = &far });
    var star: [256]Edge = undefined;
    for (&star, 1..) |*e, i| e.* = .{ .a = 0, .b = @intCast(i), .metric = 10 };

    const topologies = [_]Topology{
        .{ .node_count = 65536, .edges = &.{} },
        .{ .node_count = 2, .edges = &out_of_range },
        .{ .node_count = 2, .edges = &out_of_range_a },
        .{ .node_count = 2, .edges = &self_loop },
        .{ .node_count = 9, .edges = &.{}, .lans = &lan_empty },
        .{ .node_count = 9, .edges = &.{}, .lans = &lan_big },
        .{ .node_count = 2, .edges = &.{}, .lans = &lan_dup },
        .{ .node_count = 4, .edges = &.{}, .lans = &lan_far },
        .{ .node_count = 2, .edges = &pair, .lans = &lan01 },
        .{ .node_count = 2, .edges = &.{}, .lans = &lan_twice },
        .{ .node_count = 5, .edges = &.{}, .lans = &lan_crowd },
        .{ .node_count = 257, .edges = &star },
    };
    for (topologies) |t| try testing.expectError(error.InvalidTopology, Fabric.init(gpa, t, 1));

    const two: Topology = .{ .node_count = 2, .edges = &pair };
    const link: netsim.LinkConfig = .{};
    const not_a_link = [_]LinkOverride{.{ .a = 0, .b = 0, .link = link }};
    const no_such_edge = [_]LinkOverride{.{ .a = 1, .b = 2, .link = link }};
    const options = [_]Options{
        .{ .aging = .{ .lifetime = 300, .refresh_threshold = 300 } },
        .{ .aging = .{ .tick_interval = 0 } },
        .{ .aging = .{ .tick_interval = 60, .zero_age_lifetime = 60 } },
        .{ .adjacency = .{ .hello_interval = 21846, .hold_multiplier = 3 } },
        .{ .adjacency = .{ .hello_interval = std.math.maxInt(Time) } },
        .{ .link_overrides = &not_a_link },
        .{ .link_overrides = &no_such_edge },
    };
    for (options) |o| try testing.expectError(error.InvalidOptions, Fabric.initWithOptions(gpa, two, 1, o));

    // The limits themselves are accepted.
    var ok = try Fabric.initWithOptions(gpa, two, 1, .{
        .aging = .{ .lifetime = 301, .refresh_threshold = 300, .tick_interval = 59, .zero_age_lifetime = 60 },
        .adjacency = .{ .hello_interval = 21845, .hold_multiplier = 3 },
    });
    ok.deinit();
    var lans = try Fabric.init(gpa, .{ .node_count = 4, .edges = &.{}, .lans = &lan_apart }, 1);
    lans.deinit();
    var hub = try Fabric.init(gpa, .{ .node_count = 256, .edges = star[0..255] }, 1);
    hub.deinit();
}

test "sweep: an unknown node or LAN is refused, or reads as nothing there" {
    const gpa = testing.allocator;
    const members = [_]LanMember{ .{ .node = 0 }, .{ .node = 1 } };
    const lans = [_]Lan{.{ .members = &members }};
    const edges = [_]Edge{.{ .a = 1, .b = 2, .metric = 10 }};
    var fab = try Fabric.init(gpa, .{ .node_count = 3, .edges = &edges, .lans = &lans }, 1);
    defer fab.deinit();
    try testing.expectEqual(Outcome.converged, try fab.runToConvergence(step_cap));

    try testing.expectError(error.UnknownNode, fab.shutdownAt(3, 10));
    try testing.expect(fab.shutdown == null);
    try testing.expectError(error.NoSuchLan, fab.setLanPriorityAt(1, 0, 1, 10));
    try testing.expectError(error.NotALanMember, fab.setLanPriorityAt(0, 2, 1, 10));
    try testing.expectEqual(@as(usize, 0), fab.lan_events.items.len);

    var out: [4]NodeId = undefined;
    for ([_]NodeId{ 3, 65535, std.math.maxInt(NodeId) }) |bad| {
        try testing.expect(fab.storedSequence(bad, 0) == null and fab.storedSequence(0, bad) == null);
        try testing.expect(!fab.holds(bad, 0) and !fab.holds(0, bad));
        try testing.expect(!fab.holdsPurge(bad, 0) and !fab.holdsPurge(0, bad));
        try testing.expect(fab.remainingLifetime(bad, 0) == null and fab.remainingLifetime(0, bad) == null);
        try testing.expect(fab.disOf(bad, 0) == null);
        try testing.expect(!fab.isDis(bad, 0));
        try testing.expect(fab.pseudonodeSequence(bad, 0, 0) == null and fab.pseudonodeSequence(0, 0, bad) == null);
        try testing.expect(!fab.holdsPseudonodePurge(bad, 0, 0) and !fab.holdsPseudonodePurge(0, 0, bad));
        try testing.expect(fab.pseudonodeMembers(bad, 0, 0, &out) == null);
        try testing.expect(fab.pseudonodeMembers(0, 0, bad, &out) == null);
        try testing.expectEqual(@as(u32, 0), fab.selfSequence(bad));
        try testing.expectEqual(@as(SystemId, @splat(0)), fab.systemIdOf(bad));
        try testing.expectError(error.UnknownNode, fab.routes(gpa, bad));
        try testing.expect((try fab.reaches(gpa, bad, 0)) == null);
        try testing.expect((try fab.reaches(gpa, 0, bad)) == null);
    }
    try testing.expect(fab.pseudonodeSequence(0, 255, 0) == null);
    try testing.expect(!fab.holdsPseudonodePurge(0, 255, 0));
    try testing.expect(fab.pseudonodeMembers(0, 255, 0, &out) == null);
}

test "sweep: timers at the end of the time range saturate" {
    const gpa = testing.allocator;
    const edges = [_]Edge{.{ .a = 0, .b = 1, .metric = 10 }};
    var fab = try Fabric.init(gpa, .{ .node_count = 2, .edges = &edges }, 1);
    defer fab.deinit();
    const end = std.math.maxInt(Time);
    try fab.shutdownAt(0, end);
    try testing.expectEqual(@as(Time, end), fab.failures.items[0].time);
}

test "sweep: a flooding poll, a LAN crash and an exhaustion wait at the end of the time range saturate" {
    const gpa = testing.allocator;
    const end = std.math.maxInt(Time);
    const edges = [_]Edge{.{ .a = 0, .b = 1, .metric = 10 }};
    var fab = try Fabric.init(gpa, .{ .node_count = 2, .edges = &edges }, 1);
    defer fab.deinit();
    try fab.shutdownAt(0, end);
    _ = try fab.runToConvergence(end);
    try testing.expectEqual(@as(?anyerror, null), fab.violation);

    // A link cut at the very end: the third node still hears the news there
    // and arms its flooding poll.
    const ring = [_]Edge{ .{ .a = 0, .b = 1, .metric = 10 }, .{ .a = 1, .b = 2, .metric = 10 }, .{ .a = 0, .b = 2, .metric = 10 } };
    var cut = try Fabric.init(gpa, .{ .node_count = 3, .edges = &ring }, 1);
    defer cut.deinit();
    try cut.failLinkAt(0, 1, end);
    _ = try cut.runToConvergence(end);
    try testing.expectEqual(@as(?anyerror, null), cut.violation);

    const members = [_]LanMember{ .{ .node = 0 }, .{ .node = 1 } };
    const lans = [_]Lan{.{ .members = &members }};
    var lan = try Fabric.init(gpa, .{ .node_count = 2, .edges = &.{}, .lans = &lans }, 1);
    defer lan.deinit();
    lan.crash = .{ .node = 0, .time = end };
    _ = try lan.runToConvergence(end);
    try testing.expectEqual(@as(?anyerror, null), lan.violation);

    var dormant = try exhaustionRun(.{ .aging = .{}, .retransmit_interval = 40, .csnp_interval = 20 }, 1_400, end);
    defer dormant.deinit();
    try testing.expectEqual(@as(?anyerror, null), dormant.violation);
    try testing.expect(dormant.dormant[1]);
    try testing.expectEqual(@as(Time, end), dormant.resume_due[1]);
}
