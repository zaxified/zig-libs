// SPDX-License-Identifier: MIT
//! l2forward — the E-LAN edge forwarding table for a multi-tenant L2VPN fabric.
//!
//! This is the forwarding *brain* a provider edge (PE) runs: given a customer
//! Ethernet frame's `{ I-SID, destination MAC, ingress }` it decides **where to
//! send it into the fabric** — to one remote PE (a learned unicast), replicated
//! to the I-SID's member PEs (a BUM/unknown flood), or **nowhere at all** when
//! the frame came out of the core. It pairs with the sibling `l2encap` codec,
//! which builds the actual on-wire frame: `l2encap` carries the tenant tag / TTL
//! / split-horizon *fields*; `l2forward` owns the *state* (per-tenant MAC
//! learning + membership) those fields are computed from. The two agree by
//! construction — same 24-bit **I-SID**, same 16-bit **PE id**, same full-mesh
//! split-horizon rule.
//!
//! ## Full-mesh split horizon (RFC 4762 §4.4, RFC 7432 §8.3.1)
//! Members are the **remote** PEs, and the PE-to-PE mesh is full: every PE is
//! reachable from every other in one hop. So a frame that arrived **from the
//! core** must never be sent back into the core — not to the PE it came from,
//! and not to any other PE either, because that PE received its own copy
//! directly from the ingress PE. Sending "members − source" is therefore not a
//! weaker version of the rule, it is the replication storm the rule exists to
//! prevent: with N members each relay produces N−2 further copies, i.e.
//! `(N−1)(N−2)^(k−1)` frames at hop k, bounded only by `l2encap`'s TTL.
//! `forward` takes the missing input — `Ingress` — so that this decision is
//! expressible at all; excluding a source PE from a member set never was.
//!
//! Pure, deterministic, **time-injected** and **bounded**:
//!   * no clock — every entry point that ages state takes a caller-supplied
//!     monotonic `now: Time` (abstract ticks in the caller's own unit), so the
//!     same `(ops, now)` stream yields the same decisions on every run;
//!   * no sockets, no threads, no owned timers — the caller drives all I/O and
//!     the ageing tick;
//!   * every table is capacity-capped (see `Options`): a MAC-flooding attacker
//!     cannot grow the learning table without limit (see the DoS note below).
//!
//! ## Data model
//! Two independent per-tenant structures, keyed by I-SID (tenant isolation is
//! the top-level key — the same MAC in two I-SIDs is two unrelated entries):
//!   1. **Membership** — the set of remote PEs participating in an I-SID, which
//!      the caller populates from the control plane (SPB I-SID TLVs / EVPN
//!      route imports). `addMember` / `removeMember` / `isMember`. This module
//!      never learns membership from data-plane frames; it is control-plane
//!      state the caller owns. **So is the tenant slot itself**: only the
//!      control-plane entry points (`addIsid`, `addMember`, `learnStatic`)
//!      create an I-SID. `learn` — the data-plane one — refuses an I-SID the
//!      caller never configured (`error.UnknownIsid`) and allocates nothing, so
//!      received traffic can never spend the `max_isids` budget.
//!   2. **FDB** (802.1D-style forwarding database) — customer MAC → remote PE,
//!      learned from received frames (`learn`), each entry carrying the `now`
//!      it was last (re)learned at so ageing is a comparison, not an owned
//!      countdown. A `static` variant (`learnStatic`) is never aged and is not
//!      overwritten by dynamic learning.
//!
//! ## Forward decision
//! `forward(isid, dst_mac, ingress, now, out)` classifies `dst_mac` and returns:
//!   * `.core` ingress → **`Decision.local_only`**: a frame received from the
//!     core is delivered to local access circuits and never re-enters the
//!     fabric (the split-horizon rule above). The one refinement is a unicast
//!     to a MAC learned behind a local access port (`learnPort`):
//!     `Decision.local_port`. A MAC bound to a remote PE is never consulted.
//!   * `.access` / `.access_port` ingress, known unicast behind a **local
//!     port** → `Decision.local_port(port)`, or `Decision.filtered` when it is
//!     the ingress port itself.
//!   * `.access` ingress, **known unicast** — `dst_mac` is a fresh FDB hit in
//!     `isid` → `Decision.unicast(pe)`: send to that one remote PE.
//!   * `.access` ingress, **BUM** (Broadcast, Unknown-unicast, or Multicast) →
//!     `Decision.flood(set)`: the I-SID's member PEs — all of them, since the
//!     local PE is by definition not in its own member set — written into the
//!     caller-supplied `out` buffer in ascending PE-id order (deterministic).
//!     `dst_mac` is BUM when it is the broadcast address (all-ones), a
//!     multicast/group address (the I/G bit — the LSB of the first octet — is
//!     set), or a unicast that misses the FDB.
//!
//! ## MAC mobility / hijack (EVPN RFC 7432 §15)
//! A source MAC arriving from a different PE is a **move**, and the frame that
//! causes one is unauthenticated: a spoofed source MAC redirects a station's
//! entire unicast flow to whoever sent it. Two properties keep that bounded:
//!   * **it is never silent** — `learn` returns a `LearnOutcome`, so `.moved`
//!     is a signal the caller can alarm on, rate-limit or answer with a
//!     `learnStatic` pin. A table that accepts moves without telling anyone is
//!     a traffic-redirection primitive;
//!   * **it is counted** — `Options.max_mac_moves` moves inside
//!     `Options.mac_move_window` trip duplicate-MAC detection: that move is
//!     refused and the MAC is **quarantined**, meaning no binding is trusted
//!     and the MAC floods to every member PE (which still reaches the real
//!     station) until the window lapses. Flooding, not freezing on whichever
//!     party won the last race — a freeze would let the attacker lock in the
//!     binding it stole. `forget` / `learnStatic` clear a quarantine early.
//!
//! ## Ageing
//! `tick(now)` reclaims dynamic FDB entries older than `Options.aging_ticks`;
//! an expired entry's MAC reverts to unknown-unicast (floods again until
//! relearned). Because `forward`/`lookup` already treat an over-age entry as a
//! miss, `tick` is *memory reclamation only* — forwarding is correct between
//! ticks and `tick` may safely no-op under allocator pressure.
//!
//! ## DoS bound (the central threat of a learning FDB)
//! A source-MAC flood (an attacker spraying novel source MACs to blow up the
//! learning table) is bounded per tenant by `Options.max_macs_per_isid`. When a
//! tenant's FDB is full, `learn` first reclaims that tenant's already-expired
//! entries; if it is still full, a **new** MAC is rejected (`error.FdbFull`) —
//! learning fails closed, existing entries are untouched, and the unlearned MAC
//! simply forwards as unknown-unicast (floods) exactly as a real bridge degrades
//! to flooding when its CAM is full. The per-tenant cap means a flood in one
//! I-SID can never evict another tenant's entries. Total worst-case memory is
//! `max_isids × max_macs_per_isid` FDB entries plus `max_isids ×
//! max_pes_per_isid` membership entries — and that ceiling is reachable only by
//! the **control plane**, because `learn` cannot create a tenant (see the data
//! model above): an attacker with no control-plane access is confined to the
//! I-SIDs the operator actually provisioned.
//!
//! Provenance: clean-room from public specifications (IEEE 802.1D MAC learning /
//! ageing FDB, IEEE 802.1ah PBB I-SID service scoping, IEEE 802.1aq SPB / EVPN
//! RFC 7432 ingress replication + split-horizon). A public spec is not a
//! copyrightable work and no third-party source was ported — see `/NOTICE` (no
//! entry required).

const std = @import("std");
const Allocator = std.mem.Allocator;
const keyedhash = @import("keyedhash");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "E-LAN edge forwarding table — per-I-SID customer-MAC learning (MAC→remote PE) with aging + BUM ingress-replication set + split-horizon; pairs with `l2encap`",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    // One thread/loop owns it, lock-free by design — no cross-thread scaling
    // over one shared `Table` (unlike the RCU'd Linux bridge FDB this module
    // is modelled after). See SPEC.md "Concurrency ceiling" for the accepted
    // production shape (one forwarding thread per PE) and what a multi-core-
    // per-PE consumer would need instead.
    .concurrency = .single_owner,
    .model_after = "802.1D MAC-learning/ageing FDB + EVPN/SPB ingress replication with split-horizon, per-I-SID",
    .deps = .{"keyedhash"}, // the FDB's hash, under a secret key
};

// ── plain field types (match l2encap's conventions exactly) ──────────────────

/// Tenant service identifier — 24-bit, the same width and tenant-isolation role
/// as `l2encap.Fields.isid`. Two I-SIDs never share a MAC-learning domain.
pub const Isid = u24;

/// Fabric-scoped remote-PE id — 16-bit, the same width as `l2encap`'s ingress
/// PE id (its SPB source nickname / EVPN ingress-PE identity).
pub const PeId = u16;

/// Opaque id of a local access circuit (a customer-facing port of this PE), chosen by the caller. The table
/// never interprets it; it is what `learnPort` binds a MAC to and what `Decision.local_port` hands back.
pub const Port = u16;

/// Where a customer MAC sits: behind a remote PE (learned from a core frame) or behind one of this PE's own
/// access circuits (learned from an access frame, as a bridge learns the source port).
pub const Location = union(enum) {
    pe: PeId,
    port: Port,
};

/// A customer Ethernet MAC address (6 octets, on-wire order). The I/G bit — the
/// least-significant bit of the first octet — distinguishes group (multicast)
/// from individual (unicast) addresses.
pub const Mac = [6]u8;

/// Abstract monotonic time. The caller chooses the unit (seconds, milliseconds,
/// frames — whatever it also expresses `Options.aging_ticks` in); this module
/// never interprets it beyond ordering and subtraction.
pub const Time = u64;

/// The broadcast destination — all ones. Also matches the multicast predicate
/// (its I/G bit is set), so it is a strict subset of BUM.
pub const broadcast: Mac = .{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

// ── BUM classification (pure, exposed for callers/tests) ─────────────────────

/// True iff `mac` is the all-ones broadcast address.
pub fn isBroadcast(mac: Mac) bool {
    return std.mem.allEqual(u8, &mac, 0xFF);
}

/// True iff `mac` is a group (multicast) address: the I/G bit — the LSB of the
/// first octet — is set. Broadcast is the all-ones special case and also
/// satisfies this predicate.
pub fn isMulticast(mac: Mac) bool {
    return mac[0] & 0x01 != 0;
}

/// True iff a frame to `dst` must be treated as BUM purely from the destination
/// address itself (broadcast or multicast). An *unknown-unicast* is also BUM but
/// only relative to a given FDB, so it is decided inside `forward`, not here.
/// The all-zero address: not a group address, but not a valid source either
/// (IEEE 802-2014 §9.2, and `is_valid_ether_addr` refuses it).
pub fn isZeroMac(mac: Mac) bool {
    return std.mem.allEqual(u8, &mac, 0);
}

pub fn isBumAddress(dst: Mac) bool {
    return isMulticast(dst); // broadcast ⊂ multicast (I/G bit set)
}

// ── configuration ────────────────────────────────────────────────────────────

/// Capacity caps + ageing time, fixed at `init`. Every cap is a hard DoS bound;
/// the defaults are generous but finite. Units of `aging_ticks` are the caller's
/// (see `Time`); the 802.1D default ageing time is 300 seconds.
pub const Options = struct {
    /// Max number of distinct I-SIDs that may hold membership or FDB state.
    max_isids: usize = 4096,
    /// Max member PEs per I-SID — also the maximum size of any flood
    /// replication set, so the caller sizes its `forward` buffer to this.
    max_pes_per_isid: usize = 256,
    /// Max learned MACs per I-SID — the per-tenant MAC-flood bound. Static
    /// entries count against it too.
    max_macs_per_isid: usize = 8192,
    /// A dynamic FDB entry older than this (in `Time` units) is expired: treated
    /// as a miss by `forward`/`lookup` and reclaimed by `tick`. Static entries
    /// ignore it. ⚠ `0` does **not** mean "immediately stale", as this line
    /// used to say: expiry is `age > aging_ticks`, so at `now == learned_at`
    /// the entry is still fresh. `0` means an entry expires one tick after it
    /// was learned.
    aging_ticks: Time = 300,
    /// MAC-mobility limit (EVPN RFC 7432 §15.1 duplicate-MAC detection): the
    /// number of moves of the *same* MAC inside `mac_move_window` that trips
    /// duplicate detection. The move that reaches this count is **refused** and
    /// the MAC is quarantined (see `LearnOutcome.duplicate_detected`). `0`
    /// disables move acceptance entirely — the first move quarantines.
    max_mac_moves: u8 = 5,
    /// The window (in `Time` units) `max_mac_moves` is counted over, and
    /// also how long a quarantine holds. RFC 7432 §15.1 (verified against the
    /// RFC text, 2026-08-07): "a PE that detects a MAC mobility event via local
    /// learning starts an M-second timer (with a default value of M = 180), and
    /// if it detects N MAC moves before the timer expires (with a default value
    /// of N = 5), it concludes that a duplicate-MAC situation has occurred."
    ///
    /// **Deliberate deviation:** the same clause says the PE "MUST alert the
    /// operator and stop … until a corrective action is taken by the operator".
    /// That is a BGP-EVPN control-plane rule about withdrawing MAC/IP
    /// Advertisement routes; this module is a local FDB with no control plane to
    /// alert, so a quarantine instead lapses with the window. A deployment that
    /// wants the RFC's operator-clears-it behaviour sets `mac_move_window` to
    /// something long and calls `forget` as the corrective action.
    mac_move_window: Time = 180,
    /// The secret every FDB of the table hashes under (SipHash-1-3, or AES
    /// rounds for a key made with `.aes()`; see `keyedhash`). `null`: `init`
    /// takes `keyedhash.Key.local()`, a key of this process's own that needs
    /// no `Io`. An application with an `Io` at hand passes
    /// `keyedhash.Key.random(io)`. Hosts choose the addresses the table is
    /// keyed by, so the key must not be one they can learn.
    hash_key: ?keyedhash.Key = null,
};

// ── decisions & errors ───────────────────────────────────────────────────────

/// Where a frame entered this PE. This is the input the full-mesh split-horizon
/// rule is decided from; without it the rule is not expressible (see the module
/// header). The caller knows it from the port the frame arrived on: a customer
/// access circuit, or the fabric-facing core (in which case `l2encap.decode`
/// already yielded the `ingress_pe` that replicated it).
pub const Ingress = union(enum) {
    /// A local access circuit (customer-facing port), not identified. The frame may be
    /// replicated into the fabric.
    access,
    /// A local access circuit, identified by `Port`. Same as `.access`, and in addition `forward` can tell
    /// that the destination sits behind the very port the frame came in on (`Decision.filtered`).
    access_port: Port,
    /// The core, ingress-replicated by remote PE `pe`. RFC 4762 §4.4 /
    /// RFC 7432 §8.3.1: it must not be forwarded back into the fabric at all.
    core: PeId,
};

/// The forward decision for one frame.
pub const Decision = union(enum) {
    /// Known unicast: send to exactly this one remote PE.
    unicast: PeId,
    /// BUM / unknown-unicast from an access circuit: replicate to these member
    /// PEs. The slice is a prefix of the caller's `out` buffer, ascending by PE
    /// id (deterministic). May be empty (the I-SID has no members, or is
    /// unknown).
    flood: []const PeId,
    /// The frame arrived from the core: deliver it to local access circuits
    /// only and put **nothing** back into the fabric — full-mesh split horizon
    /// (RFC 4762 §4.4, RFC 7432 §8.3.1). Local delivery is the caller's job;
    /// this module models the fabric side, and the fabric side is empty.
    local_only,
    /// Known unicast to a MAC learned behind a local access circuit (`learnPort` / `learnStaticPort`): deliver
    /// to that one port; nothing goes into the fabric. Given for `.access`, `.access_port` and (instead of
    /// `local_only`) `.core` ingress, so a PE with several customer ports need not deliver to all of them.
    local_port: Port,
    /// The destination MAC is learned behind the very access port the frame arrived on
    /// (`Ingress.access_port`): forward nowhere, as a bridge does for a frame whose destination port equals
    /// its source port.
    filtered,
};

pub const AddMemberError = error{
    /// A new I-SID would exceed `Options.max_isids`.
    TooManyIsids,
    /// This I-SID already has `Options.max_pes_per_isid` members.
    TooManyMembers,
    OutOfMemory,
};

pub const AddIsidError = error{
    /// A new I-SID would exceed `Options.max_isids`.
    TooManyIsids,
    OutOfMemory,
};

/// Errors of the **data-plane** entry point `learn`. Note what is *not* here:
/// `TooManyIsids`. A received frame can never create a tenant, so it can never
/// consume the I-SID budget either — it is refused with `UnknownIsid` first.
pub const LearnError = error{
    /// The frame's SOURCE address is a group (I/G set, incl. broadcast) or
    /// all-zero address. IEEE 802.1D's learning process refuses it and the
    /// Linux bridge drops the frame outright; such an entry could never be
    /// reached by `forward` anyway, so learning it only spends the tenant's
    /// FDB cap. The caller should drop the frame.
    InvalidSourceMac,
    /// No such tenant. `learn` is the data-plane entry point and the tenant slot
    /// is control-plane state (`addIsid` / `addMember` / `learnStatic` create
    /// it), so a frame carrying an I-SID the control plane never configured is
    /// refused outright — it does not allocate anything. Fail closed: the caller
    /// should drop the frame.
    UnknownIsid,
    /// This I-SID's FDB is full (`Options.max_macs_per_isid`) and no expired
    /// entry could be reclaimed to make room — the new MAC is not learned and
    /// forwards as unknown-unicast (floods). Existing entries are untouched.
    FdbFull,
    OutOfMemory,
};

/// Errors of the **control-plane** pinning entry point `learnStatic`, which
/// (like `addMember`) may create the tenant slot and therefore can hit the
/// I-SID cap.
pub const LearnStaticError = error{
    /// A new I-SID would exceed `Options.max_isids`.
    TooManyIsids,
    /// See `LearnError.FdbFull`.
    FdbFull,
    OutOfMemory,
};

/// What a `learn` call actually did. `learn` returns this instead of `void`
/// because a **move is a security event**: the frame that causes one is
/// unauthenticated data-plane input (see the module header), and a move
/// silently redirects a station's entire unicast flow to whoever sent it. The
/// caller — not this table — owns the policy response (alarm, ACL, pin the MAC
/// with `learnStatic`), and it cannot exercise any policy over an event it is
/// never told about.
pub const LearnOutcome = enum {
    /// The MAC was not in the FDB (or its quarantine had lapsed): a fresh
    /// binding was installed.
    learned,
    /// The MAC was already bound to this same PE: only its age was refreshed.
    /// Nothing about the forwarding decision changed.
    refreshed,
    /// **The MAC moved**: it was bound to a different PE and is now bound to
    /// `src_pe`. Legitimate station mobility looks exactly like a hijack here;
    /// the move counter (`moveCount`) is how the caller tells them apart.
    moved,
    /// This move reached `Options.max_mac_moves` inside
    /// `Options.mac_move_window` — RFC 7432 §15 duplicate-MAC detection. The
    /// move is **refused**, and the MAC is quarantined: `lookup`/`forward` now
    /// report it as unknown so it floods to every member PE (which still
    /// reaches the real station) instead of being unicast to whichever party
    /// won the last race. The quarantine lapses `mac_move_window` after it
    /// started, or immediately on `forget` / `learnStatic`.
    duplicate_detected,
    /// Refused: this MAC is quarantined and the window has not lapsed. Nothing
    /// changed — in particular a quarantine cannot be *extended* by continuing
    /// to send, so an attacker cannot hold a MAC in quarantine indefinitely.
    denied_duplicate,
    /// The MAC is administratively pinned by `learnStatic`; dynamic learning
    /// leaves it alone (no error, no change).
    static_pinned,
};

pub const ForwardError = error{
    /// `out` is smaller than this I-SID's split-horizon replication set. Size
    /// `out` to `Options.max_pes_per_isid` to make this unreachable.
    BufferTooSmall,
};

// ── table ─────────────────────────────────────────────────────────────────────

const FdbEntry = struct {
    loc: Location,
    /// The `now` this entry was last learned/refreshed at; ageing is
    /// `now - learned_at > aging_ticks`. Ignored when `static`.
    learned_at: Time,
    /// Start of the current MAC-mobility window: the `now` of the first move
    /// counted in `moves`, or — once `duplicate` is set — the instant the
    /// quarantine began. Never advanced while quarantined.
    move_window_start: Time = 0,
    /// Moves of this MAC counted inside the current window (saturating).
    moves: u8 = 0,
    /// Administratively pinned: never aged, never overwritten by dynamic
    /// `learn`. Installed by `learnStatic`, removed only by `forget`/`deinit`.
    static: bool = false,
    /// Quarantined by duplicate-MAC detection: the binding is not trusted by
    /// anybody, so `lookup`/`forward` report a miss (the MAC floods) until the
    /// window lapses and a fresh `learn` re-establishes it.
    duplicate: bool = false,
};

const PeSet = std.AutoHashMapUnmanaged(PeId, void);
/// The FDB of one I-SID. Its keys are MAC addresses the tenant's hosts
/// choose and it sits on the data path, so it hashes under the table's
/// secret key (CONVENTIONS §2.3): no set of addresses computed in advance
/// shares a probe chain. An array map, because entries come and go for as
/// long as the table lives: a removal moves the last entry into the hole and
/// leaves nothing behind. `std.HashMap` leaves a tombstone there and never
/// rehashes, so a table that only aged and relearned ended with every miss
/// walking all of it (SPEC § "The FDB under churn").
const Fdb = keyedhash.AutoArrayHashMap(Mac, FdbEntry);
const FdbContext = keyedhash.AutoArrayContext(Mac);

const IsidEntry = struct {
    members: PeSet = .empty,
    fdb: Fdb = .empty,
    /// The tick at which `pruneIsid` last ran on a full table and reclaimed
    /// **nothing**. Expiry is a function of `now` and `learned_at` alone, and
    /// `learned_at` only moves forward, so a second sweep within the same tick
    /// cannot find anything the first did not — the repeat is pure cost.
    ///
    /// That cost was the attacker's: a full tenant made every frame carrying a
    /// novel source MAC pay a complete O(table) scan that reclaimed nothing and
    /// still returned `FdbFull`, which is exactly the path a source-MAC flood
    /// drives. Measured at the shipped 8192-entry default: **77.6 us per
    /// rejected frame against 21 ns for a normal one**, so 6.6 Mbit/s of
    /// 64-byte frames saturated one core — and with `.single_owner` that is
    /// the one thread forwarding for every other tenant on the PE.
    last_futile_prune: ?Time = null,

    fn deinit(self: *IsidEntry, alloc: Allocator) void {
        self.members.deinit(alloc);
        self.fdb.deinit(alloc);
    }
};

/// Running totals of `Table.learn`'s outcomes and refusals — what a bridge or
/// EVPN daemon exports as FDB-change counters (learn, move, duplicate-MAC
/// quarantine), for an operator who does not log every `LearnOutcome`.
/// Saturating; `Table.resetLearnStats` zeroes them.
pub const LearnStats = struct {
    outcomes: std.enums.EnumArray(LearnOutcome, u64) = .initFill(0),
    invalid_source_mac: u64 = 0,
    unknown_isid: u64 = 0,
    fdb_full: u64 = 0,
    out_of_memory: u64 = 0,

    /// How many `learn` calls ended in `outcome`.
    pub fn count(s: LearnStats, outcome: LearnOutcome) u64 {
        return s.outcomes.get(outcome);
    }
};

/// The per-PE E-LAN forwarding table. `single_owner`: one thread/loop owns an
/// instance; it holds no internal lock. Create with `init`, free with `deinit`.
pub const Table = struct {
    /// Diagnostic: how many times `pruneIsid` has swept a tenant's FDB. The
    /// sweep is O(table), so this is the quantity a source-MAC flood used to
    /// drive once per frame — a test asserts on it rather than on a wall-clock
    /// ratio, which reads much the same with and without the fix.
    prune_sweeps: u64 = 0,
    /// See `LearnStats`; read with `learnStats`.
    learn_stats: LearnStats = .{},
    alloc: Allocator,
    options: Options,
    isids: std.AutoHashMapUnmanaged(Isid, IsidEntry) = .empty,
    /// The secret every FDB of this table hashes under (`Fdb`):
    /// `Options.hash_key`, or the one `init` drew. One table, one key.
    hash_key: keyedhash.Key,

    pub fn init(alloc: Allocator, options: Options) Table {
        return .{ .alloc = alloc, .options = options, .hash_key = options.hash_key orelse .local() };
    }

    fn fdbContext(self: *const Table) FdbContext {
        return .{ .key = self.hash_key };
    }

    pub fn deinit(self: *Table) void {
        var it = self.isids.iterator();
        while (it.next()) |kv| kv.value_ptr.deinit(self.alloc);
        self.isids.deinit(self.alloc);
    }

    // ── membership (control-plane populated) ─────────────────────────────────

    /// **Provision a tenant** (idempotent): create `isid`'s (empty) state so
    /// that the data plane may learn in it. This is the control-plane act that
    /// `learn` deliberately cannot perform — see `LearnError.UnknownIsid`. It
    /// exists as its own entry point because a tenant is legitimately
    /// member-less (a single-PE I-SID with only local access circuits), so
    /// `addMember` is not a sufficient provisioning path.
    pub fn addIsid(self: *Table, isid: Isid) AddIsidError!void {
        _ = try self.getOrCreateIsid(isid);
    }

    /// Deprovision a tenant: drop its membership *and* its FDB. Returns true if
    /// the I-SID existed. After this, `learn` on `isid` fails with
    /// `UnknownIsid` again.
    pub fn removeIsid(self: *Table, isid: Isid) bool {
        const kv = self.isids.fetchRemove(isid) orelse return false;
        var ie = kv.value;
        ie.deinit(self.alloc);
        return true;
    }

    /// Add `pe` to `isid`'s member set (idempotent). Creating the I-SID counts
    /// against `max_isids`; a brand-new I-SID starts with zero members, so
    /// `TooManyMembers` can only arise on an already-populated I-SID.
    pub fn addMember(self: *Table, isid: Isid, pe: PeId) AddMemberError!void {
        const created = !self.isids.contains(isid);
        const ie = try self.getOrCreateIsid(isid);
        // A refused or failed call leaves no I-SID behind that it made itself.
        errdefer if (created) {
            ie.members.deinit(self.alloc);
            _ = self.isids.remove(isid);
        };
        if (!ie.members.contains(pe) and ie.members.count() >= self.options.max_pes_per_isid)
            return error.TooManyMembers;
        try ie.members.put(self.alloc, pe, {});
    }

    /// Remove `pe` from `isid`'s member set. No-op if the I-SID or PE is
    /// absent. Also purges every FDB entry (static or dynamic) still pointing
    /// at `pe` (F8): left alone, known-unicast frames for those MACs would
    /// keep being sent to a non-member for up to `aging_ticks` (default 300 s)
    /// — a black-hole window the caller had no way to shorten. Purging here
    /// instead makes those MACs immediately unknown, so the next frame for
    /// them floods to the remaining members (the correct fallback) rather
    /// than being silently dropped by forwarding to a PE that is no longer
    /// there. Allocates nothing, so the purge is always complete.
    pub fn removeMember(self: *Table, isid: Isid, pe: PeId) void {
        const ie = self.isids.getPtr(isid) orelse return;
        _ = ie.members.remove(pe);

        removeEntries(&ie.fdb, self.fdbContext(), pe, struct {
            fn match(gone: PeId, entry: FdbEntry) bool {
                return entry.loc == .pe and entry.loc.pe == gone;
            }
        }.match);
    }

    /// True iff `pe` is a member of `isid`.
    pub fn isMember(self: *const Table, isid: Isid, pe: PeId) bool {
        const ie = self.isids.getPtr(isid) orelse return false;
        return ie.members.contains(pe);
    }

    /// Number of member PEs in `isid` (0 if the I-SID is unknown).
    pub fn memberCount(self: *const Table, isid: Isid) usize {
        const ie = self.isids.getPtr(isid) orelse return 0;
        return ie.members.count();
    }

    // ── learning (data-plane) ────────────────────────────────────────────────

    /// Learn (or refresh) that customer MAC `src_mac` in tenant `isid` is
    /// reachable behind remote PE `src_pe`, as of `now`. **Data plane**: the
    /// argument values come from a received frame and are not authenticated, so
    /// this entry point is the module's whole attack surface and is deliberately
    /// the most constrained one.
    ///
    ///   * `isid` must already exist (`addIsid` / `addMember` / `learnStatic`).
    ///     A frame carrying an unconfigured I-SID is refused with `UnknownIsid`
    ///     and allocates nothing — a received frame never creates tenant state.
    ///   * A *move* (the MAC was bound to another PE) is accepted but **counted
    ///     and reported**: `LearnOutcome.moved`. `max_mac_moves` moves inside
    ///     `mac_move_window` trip RFC 7432 §15 duplicate-MAC detection — that
    ///     move is refused and the MAC is quarantined (floods) until the window
    ///     lapses.
    ///   * A MAC pinned by `learnStatic` is not overwritten (`static_pinned`).
    ///   * New MACs beyond the per-tenant cap are rejected (`FdbFull`) after a
    ///     reclaim attempt — see the module DoS note.
    ///
    /// The returned `LearnOutcome` is the caller's only notification of a MAC
    /// hijack; ignoring it (`_ = try …`) is choosing to run without one.
    pub fn learn(self: *Table, isid: Isid, src_mac: Mac, src_pe: PeId, now: Time) LearnError!LearnOutcome {
        return self.learnLocation(isid, src_mac, .{ .pe = src_pe }, now);
    }

    /// `learn` for a frame received on a local access circuit: MAC `src_mac` in `isid` is behind `port`. Same
    /// rules, outcomes, counters and caps as `learn`; a MAC that changes between a remote PE and a port, or
    /// between two ports, is a move (`LearnOutcome.moved`, counted for duplicate-MAC detection). `forward`
    /// then answers a unicast to it with `Decision.local_port`.
    pub fn learnPort(self: *Table, isid: Isid, src_mac: Mac, port: Port, now: Time) LearnError!LearnOutcome {
        return self.learnLocation(isid, src_mac, .{ .port = port }, now);
    }

    fn learnLocation(self: *Table, isid: Isid, src_mac: Mac, loc: Location, now: Time) LearnError!LearnOutcome {
        const st = &self.learn_stats;
        const outcome = self.learnInner(isid, src_mac, loc, now) catch |e| {
            switch (e) {
                error.InvalidSourceMac => st.invalid_source_mac +|= 1,
                error.UnknownIsid => st.unknown_isid +|= 1,
                error.FdbFull => st.fdb_full +|= 1,
                error.OutOfMemory => st.out_of_memory +|= 1,
            }
            return e;
        };
        st.outcomes.set(outcome, st.outcomes.get(outcome) +| 1);
        return outcome;
    }

    /// Totals of every `learn` since `init` or the last `resetLearnStats`.
    pub fn learnStats(self: *const Table) LearnStats {
        return self.learn_stats;
    }

    pub fn resetLearnStats(self: *Table) void {
        self.learn_stats = .{};
    }

    fn learnInner(self: *Table, isid: Isid, src_mac: Mac, loc: Location, now: Time) LearnError!LearnOutcome {
        // IEEE 802.1D's learning process, and the Linux bridge
        // (`is_valid_ether_addr` in `br_handle_frame`), both refuse a frame
        // whose SOURCE is a group or all-zero address — the kernel drops it
        // outright, verified here: of four broadcast-destination frames with
        // sources 02:.., 01:.., ff:.. and 00:.., exactly one was forwarded and
        // none was learned. Such an entry is structurally unreachable by
        // `forward` (a group destination is classified BUM *before* the
        // lookup), so it is pure dead weight against `max_macs_per_isid` — a
        // free route to the full-table state — and it is what would let a
        // learned broadcast address collapse the tenant's broadcast domain if
        // the BUM-before-lookup ordering ever changed.
        if (isBumAddress(src_mac) or isZeroMac(src_mac)) return error.InvalidSourceMac;
        // Data-plane frames do not provision tenants: no getOrCreateIsid here.
        const ie = self.isids.getPtr(isid) orelse return error.UnknownIsid;
        if (ie.fdb.getPtrContext(src_mac, self.fdbContext())) |e| {
            if (e.static) return .static_pinned; // administratively pinned
            if (e.duplicate) {
                // Quarantined. A lapsed window lets the MAC be re-established
                // from scratch; an unlapsed one refuses without touching a
                // thing, so the quarantine cannot be extended by sending more.
                if (!self.quarantineLapsed(e.*, now)) return .denied_duplicate;
                e.* = .{ .loc = loc, .learned_at = now };
                return .learned;
            }
            if (std.meta.eql(e.loc, loc)) {
                e.learned_at = now;
                return .refreshed;
            }
            // A move. Count it inside the mobility window.
            if (!self.inMoveWindow(e.*, now)) {
                e.move_window_start = now;
                e.moves = 0;
            }
            e.moves +|= 1;
            if (e.moves >= self.options.max_mac_moves) {
                // RFC 7432 §15: too many moves in the window. Refuse THIS move
                // and trust neither binding — the MAC floods until the
                // quarantine lapses, which still reaches the real station.
                e.duplicate = true;
                e.move_window_start = now;
                return .duplicate_detected;
            }
            e.loc = loc;
            e.learned_at = now;
            return .moved;
        }
        try self.insertNewMac(ie, src_mac, .{ .loc = loc, .learned_at = now }, now);
        return .learned;
    }

    /// Install a **static** entry: MAC `mac` in `isid` is pinned behind `pe`,
    /// never aged, never overwritten by dynamic `learn`, and never quarantined.
    /// Overwrites whatever (static, dynamic or quarantined) was there. Still
    /// counts against the per-tenant cap. Control plane: unlike `learn` it may
    /// create the I-SID, and so can fail with `TooManyIsids`.
    ///
    /// `now` is the caller's current time. A static entry's own
    /// `learned_at` is irrelevant (it is never aged), but `now` still has to
    /// be the REAL current time because a full FDB is pruned of expired
    /// *dynamic* entries before this insert is rejected — hard-coding `now =
    /// 0` here made every dynamic entry look age-0 to that prune, so it
    /// reclaimed nothing and a full-of-stale-junk FDB rejected an
    /// administrative pin with `FdbFull` even when a `learn` at the same
    /// instant would have reclaimed the space and succeeded.
    pub fn learnStatic(self: *Table, isid: Isid, mac: Mac, pe: PeId, now: Time) LearnStaticError!void {
        return self.learnStaticLocation(isid, mac, .{ .pe = pe }, now);
    }

    /// `learnStatic` for a MAC pinned behind a local access circuit `port` (a static `bridge fdb` entry on a
    /// port).
    pub fn learnStaticPort(self: *Table, isid: Isid, mac: Mac, port: Port, now: Time) LearnStaticError!void {
        return self.learnStaticLocation(isid, mac, .{ .port = port }, now);
    }

    fn learnStaticLocation(self: *Table, isid: Isid, mac: Mac, loc: Location, now: Time) LearnStaticError!void {
        const ie = try self.getOrCreateIsid(isid);
        if (ie.fdb.getPtrContext(mac, self.fdbContext())) |e| {
            e.* = .{ .loc = loc, .learned_at = 0, .static = true };
            return;
        }
        try self.insertNewMac(ie, mac, .{ .loc = loc, .learned_at = 0, .static = true }, now);
    }

    /// Delete a learned MAC (static or dynamic) from `isid`. Returns true if an
    /// entry was removed.
    pub fn forget(self: *Table, isid: Isid, mac: Mac) bool {
        const ie = self.isids.getPtr(isid) orelse return false;
        return ie.fdb.swapRemoveContext(mac, self.fdbContext());
    }

    // ── lookup & the forward decision ────────────────────────────────────────

    /// The remote PE a fresh, known unicast to `dst_mac` in `isid` would go to,
    /// or null (unknown, expired, or quarantined by duplicate-MAC detection).
    /// Read-only: does not mutate or reclaim (an expired entry is simply
    /// reported as a miss; `tick` reclaims it later).
    pub fn lookup(self: *const Table, isid: Isid, dst_mac: Mac, now: Time) ?PeId {
        const loc = self.lookupLocation(isid, dst_mac, now) orelse return null;
        return switch (loc) {
            .pe => |pe| pe,
            .port => null,
        };
    }

    /// `lookup` that also reports a MAC learned behind a local access port: the fresh `Location` of `dst_mac`
    /// in `isid`, or null (unknown, expired, quarantined). Read-only.
    pub fn lookupLocation(self: *const Table, isid: Isid, dst_mac: Mac, now: Time) ?Location {
        const ie = self.isids.getPtr(isid) orelse return null;
        const e = ie.fdb.getPtrContext(dst_mac, self.fdbContext()) orelse return null;
        // A quarantined MAC has no trusted binding: report a miss so the frame
        // floods to every member (which still reaches the real station) rather
        // than being unicast to whoever won the last move race.
        if (e.duplicate) return null;
        if (self.isExpired(e.*, now)) return null;
        return e.loc;
    }

    /// Moves of `mac` counted in the current mobility window (0 if unknown).
    /// The caller's hijack signal alongside `LearnOutcome.moved`.
    ///
    /// ⚠ It is **latched, not live**: `moves` is reset only by the next move
    /// that starts a new window, so once a window lapses this keeps returning
    /// the lapsed window's count indefinitely. A caller polling it as a
    /// current-rate signal reads a value that never decays. `LearnOutcome` is
    /// the edge-triggered signal; this is the level.
    pub fn moveCount(self: *const Table, isid: Isid, mac: Mac) u8 {
        const ie = self.isids.getPtr(isid) orelse return 0;
        const e = ie.fdb.getPtrContext(mac, self.fdbContext()) orelse return 0;
        return e.moves;
    }

    /// True iff `mac` is currently quarantined by duplicate-MAC detection (it
    /// floods instead of being unicast). Cleared by `forget` / `learnStatic`,
    /// or by a `learn` after `Options.mac_move_window` has lapsed.
    pub fn isQuarantined(self: *const Table, isid: Isid, mac: Mac) bool {
        const ie = self.isids.getPtr(isid) orelse return false;
        const e = ie.fdb.getPtrContext(mac, self.fdbContext()) orelse return false;
        return e.duplicate;
    }

    /// Decide where a frame `{ isid, dst_mac, ingress }` goes as of `now`.
    /// `.core` ingress → `local_only` (never back into the fabric — RFC 4762
    /// §4.4 / RFC 7432 §8.3.1); `.access` ingress: a known unicast →
    /// `unicast(pe)`, and broadcast / multicast / unknown-unicast →
    /// `flood(set)` where `set` is `isid`'s members, written into `out`
    /// (ascending, deterministic). Size `out` to `max_pes_per_isid`.
    /// Read-only (no mutation, no reclamation).
    pub fn forward(self: *const Table, isid: Isid, dst_mac: Mac, ingress: Ingress, now: Time, out: []PeId) ForwardError!Decision {
        // Full-mesh split horizon, decided BEFORE any table lookup: every other
        // PE already received its own copy from the ingress PE, so relaying —
        // unicast or BUM — would multiply the frame, not deliver it.
        if (ingress == .core) {
            // Nothing re-enters the fabric, but a unicast to a MAC learned behind a local port is delivered to
            // that port alone instead of to every access circuit. A MAC bound to a remote PE is not consulted.
            if (!isBumAddress(dst_mac)) {
                if (self.lookupLocation(isid, dst_mac, now)) |loc| {
                    if (loc == .port) return .{ .local_port = loc.port };
                }
            }
            return .local_only;
        }
        if (!isBumAddress(dst_mac)) {
            const loc = self.lookupLocation(isid, dst_mac, now);
            if (loc) |l| switch (l) {
                .port => |port| {
                    if (ingress == .access_port and ingress.access_port == port) return .filtered;
                    return .{ .local_port = port };
                },
                .pe => |pe| {
                    // The learned PE must still be a member of this I-SID. `src_pe`
                    // reaches `learn` from `l2encap`'s `ingress_pe` — a plain
                    // unauthenticated header field this module already refuses to
                    // trust in `replicationSet` — so one spoofed frame could
                    // otherwise point a victim's entire unicast flow at a PE
                    // outside the tenant for a full `aging_ticks`, and if that id
                    // named a real PE the customer's frame left the I-SID's member
                    // set entirely. Membership is control-plane, so `learn` stays
                    // permissive (an entry may be learned before membership
                    // converges); the binding happens here, at the decision. A
                    // non-member answer is treated as unknown-unicast, which
                    // floods — and flooding still reaches the real station.
                    if (self.isMember(isid, pe)) return .{ .unicast = pe };
                },
            };
            // fall through: unknown unicast is BUM relative to this FDB
        }
        return .{ .flood = try self.replicationSet(isid, ingress, out) };
    }

    /// The replication set for a BUM frame with the given `ingress`, ascending
    /// by PE id, into `out`. Exposed directly for callers that have already
    /// classified the frame as BUM.
    ///
    /// * `.core` → **empty**, always. Full-mesh split horizon (RFC 4762 §4.4:
    ///   a PE must not forward a frame received on one mesh PW onto another;
    ///   RFC 7432 §8.3.1 for EVPN ingress replication). Members are the remote
    ///   PEs and the mesh is full, so every one of them already got its own copy
    ///   from the ingress PE — "members − src_pe" would be a relay, and relays
    ///   compound: `(N−1)(N−2)^(k−1)` copies at hop k.
    /// * `.access` → every member of `isid` (the local PE is never in its own
    ///   member set, so there is nothing to exclude).
    pub fn replicationSet(self: *const Table, isid: Isid, ingress: Ingress, out: []PeId) ForwardError![]const PeId {
        if (ingress == .core) return out[0..0];
        const ie = self.isids.getPtr(isid) orelse return out[0..0];
        var n: usize = 0;
        var it = ie.members.keyIterator();
        while (it.next()) |pe_ptr| {
            if (n >= out.len) return error.BufferTooSmall;
            out[n] = pe_ptr.*;
            n += 1;
        }
        std.mem.sort(PeId, out[0..n], {}, std.sort.asc(PeId));
        return out[0..n];
    }

    // ── ageing ───────────────────────────────────────────────────────────────

    /// Reclaim every dynamic FDB entry older than `Options.aging_ticks` across
    /// all I-SIDs. Static entries are kept. Memory reclamation only —
    /// `forward`/`lookup` already treat an over-age entry as a miss, so nothing
    /// depends on when it runs. Allocates nothing.
    pub fn tick(self: *Table, now: Time) void {
        var it = self.isids.iterator();
        while (it.next()) |kv| self.pruneIsid(kv.value_ptr, now);
    }

    /// Number of FDB entries currently held for `isid` (0 if unknown). Counts
    /// entries still physically present, including over-age ones not yet
    /// reclaimed by `tick`.
    pub fn fdbCount(self: *const Table, isid: Isid) usize {
        const ie = self.isids.getPtr(isid) orelse return 0;
        return ie.fdb.count();
    }

    /// One FDB entry as reported by `fdbIterator`.
    pub const FdbInfo = struct {
        mac: Mac,
        /// The remote PE or local access port the MAC is bound to.
        location: Location,
        /// `now - learned_at` as of the iterator's `now`, clamped to 0 for a
        /// non-monotonic clock; always 0 for a static entry (never aged).
        age: Time,
        /// Pinned by `learnStatic`.
        static: bool,
        /// Quarantined by duplicate-MAC detection (`lookup` reports a miss).
        quarantined: bool,
        /// Over-age as of `now` and not yet reclaimed by `tick`: `lookup`
        /// already reports a miss for it. False for static and live-quarantined.
        expired: bool,
    };

    /// Allocation-free walk over one I-SID's FDB, in unspecified order. Every
    /// entry physically present (including over-age ones not yet reclaimed and
    /// quarantined ones; see `FdbInfo`) is reported exactly once. Read-only.
    /// Mutating the table (`learn`, `learnStatic`, `forget`, `tick`,
    /// `removeMember`, `removeIsid`, ...) while an iterator is live invalidates
    /// it: do not call `next` afterwards, restart with `fdbIterator`.
    pub const FdbIterator = struct {
        table: *const Table,
        inner: ?Fdb.Iterator,
        now: Time,

        pub fn next(self: *FdbIterator) ?FdbInfo {
            const it = &(self.inner orelse return null);
            const kv = it.next() orelse return null;
            const e = kv.value_ptr.*;
            return .{
                .mac = kv.key_ptr.*,
                .location = e.loc,
                .age = if (e.static or self.now < e.learned_at) 0 else self.now - e.learned_at,
                .static = e.static,
                .quarantined = e.duplicate,
                .expired = self.table.isExpired(e, self.now),
            };
        }
    };

    /// Enumerate `isid`'s FDB as of `now` (the `bridge fdb show` equivalent).
    /// An unknown I-SID yields an empty walk. See `FdbIterator`.
    pub fn fdbIterator(self: *const Table, isid: Isid, now: Time) FdbIterator {
        const ie = self.isids.getPtr(isid) orelse return .{ .table = self, .inner = null, .now = now };
        return .{ .table = self, .inner = ie.fdb.iterator(), .now = now };
    }

    /// Number of I-SIDs currently holding any membership or FDB state.
    pub fn isidCount(self: *const Table) usize {
        return self.isids.count();
    }

    // ── internals ────────────────────────────────────────────────────────────

    fn isExpired(self: *const Table, e: FdbEntry, now: Time) bool {
        if (e.static) return false;
        // A live quarantine outlives ageing: reclaiming the entry would erase
        // the duplicate flag and hand the MAC straight back to the attacker.
        if (e.duplicate and !self.quarantineLapsed(e, now)) return false;
        const age = if (now >= e.learned_at) now - e.learned_at else 0;
        return age > self.options.aging_ticks;
    }

    /// Ticks elapsed since `e.move_window_start`, clamped to 0 for a
    /// non-monotonic `now` exactly as `isExpired` clamps ageing.
    fn sinceWindowStart(e: FdbEntry, now: Time) Time {
        return if (now >= e.move_window_start) now - e.move_window_start else 0;
    }

    /// True iff a move at `now` still falls inside `e`'s current move window.
    fn inMoveWindow(self: *const Table, e: FdbEntry, now: Time) bool {
        return e.moves > 0 and sinceWindowStart(e, now) <= self.options.mac_move_window;
    }

    /// True iff a quarantine started at `e.move_window_start` has expired.
    fn quarantineLapsed(self: *const Table, e: FdbEntry, now: Time) bool {
        return sinceWindowStart(e, now) > self.options.mac_move_window;
    }

    fn getOrCreateIsid(self: *Table, isid: Isid) error{ TooManyIsids, OutOfMemory }!*IsidEntry {
        if (self.isids.getPtr(isid)) |ie| return ie;
        if (self.isids.count() >= self.options.max_isids) return error.TooManyIsids;
        const gop = try self.isids.getOrPut(self.alloc, isid);
        // Not found (we just checked getPtr) — initialize the empty maps.
        gop.value_ptr.* = .{};
        return gop.value_ptr;
    }

    /// Insert a MAC not currently present, enforcing the per-tenant cap: when
    /// full, reclaim this I-SID's expired dynamic entries first; if still full,
    /// reject with `FdbFull`.
    fn insertNewMac(self: *Table, ie: *IsidEntry, mac: Mac, entry: FdbEntry, now: Time) error{ FdbFull, OutOfMemory }!void {
        if (ie.fdb.count() >= self.options.max_macs_per_isid) {
            // See `IsidEntry.last_futile_prune`: at most one sweep per tick,
            // so the reject path costs O(1) rather than O(table) per frame.
            if (ie.last_futile_prune == null or ie.last_futile_prune.? != now) {
                const before = ie.fdb.count();
                self.pruneIsid(ie, now);
                ie.last_futile_prune = if (ie.fdb.count() == before) now else null;
            }
            if (ie.fdb.count() >= self.options.max_macs_per_isid) return error.FdbFull;
        }
        try ie.fdb.putContext(self.alloc, mac, entry, self.fdbContext());
    }

    /// Remove `ie`'s expired dynamic entries.
    fn pruneIsid(self: *Table, ie: *IsidEntry, now: Time) void {
        self.prune_sweeps += 1;
        const At = struct { table: *const Table, now: Time };
        removeEntries(&ie.fdb, self.fdbContext(), At{ .table = self, .now = now }, struct {
            fn match(at: At, entry: FdbEntry) bool {
                return at.table.isExpired(entry, at.now);
            }
        }.match);
    }

    /// Remove every entry `match` selects, without allocating, in one pass
    /// from the last entry down: a removal moves the last entry into the
    /// hole, and that one has been looked at already.
    fn removeEntries(fdb: *Fdb, hash: FdbContext, context: anytype, comptime match: fn (@TypeOf(context), FdbEntry) bool) void {
        var i = fdb.count();
        while (i > 0) {
            i -= 1;
            if (match(context, fdb.values()[i])) fdb.swapRemoveAtContext(i, hash);
        }
    }
};

// ── tests (deterministic: injected `now`, no real clock) ─────────────────────

const testing = std.testing;

fn macOf(last: u8) Mac {
    return .{ 0x02, 0, 0, 0, 0, last }; // locally-administered, unicast (I/G=0)
}

fn testTable() Table {
    return Table.init(testing.allocator, .{
        .max_isids = 64,
        .max_pes_per_isid = 16,
        .max_macs_per_isid = 8,
        .aging_ticks = 100,
    });
}

/// The `x`-th unicast, locally administered address (40 bits of `x`).
fn macSeq(x: u64) Mac {
    var m: Mac = undefined;
    std.mem.writeInt(u48, &m, @as(u48, 0x02) << 40 | @as(u40, @truncate(x)), .big);
    return m;
}

test "FDB under churn: after 100 000 addresses came and went, a miss compares no key and a hit one, as in a fresh table" {
    const n = 1024;
    var t = Table.init(testing.allocator, .{ .max_macs_per_isid = n, .aging_ticks = 1_000_000 });
    defer t.deinit();
    try t.addMember(10, 2);
    var next: u64 = 0;
    while (next < n) : (next += 1) _ = try t.learn(10, macSeq(next), 2, 0);

    const Work = struct {
        fn misses(table: *const Table) !usize {
            keyedhash.test_compares = 0;
            var i: u64 = 0;
            while (i < 4096) : (i += 1) try testing.expectEqual(null, table.lookup(10, macSeq((1 << 39) + i), 0));
            return keyedhash.test_compares;
        }
        fn hits(table: *const Table, first: u64) !usize {
            keyedhash.test_compares = 0;
            var i: u64 = first;
            while (i < first + n) : (i += 1) try testing.expectEqual(@as(?PeId, 2), table.lookup(10, macSeq(i), 0));
            return keyedhash.test_compares;
        }
    };
    // A fresh table: a miss meets a stored 32-bit hash equal to its own
    // about once in four million lookups, a hit compares its own key. The
    // lower bound is the control: a table that does not count (any map
    // without `keyedhash`'s context) reports 0 and fails here.
    try testing.expect(try Work.misses(&t) <= 8);
    const fresh_hits = try Work.hits(&t, 0);
    try testing.expect(fresh_hits >= n and fresh_hits <= n + 8);

    // The oldest address leaves, a new one comes, a hundred times the table.
    var gone: u64 = 0;
    while (gone < 100_000) : (gone += 1) {
        try testing.expect(t.forget(10, macSeq(gone)));
        _ = try t.learn(10, macSeq(n + gone), 2, 0);
    }
    try testing.expectEqual(@as(usize, n), t.fdbCount(10));
    // What this guards (computed, not run): a `std.HashMap` under the same
    // counting context keeps a mark where an entry was and has no free slot
    // left by now, so a miss walks all of it, past 1024 stored keys of which
    // one in 128 shares its 7-bit tag: about 8 compares a miss, 32 000 here.
    // The walk itself is what costs (SPEC § "The FDB under churn"); the
    // count is its shadow, and a walk over marks alone it does not see.
    try testing.expect(try Work.misses(&t) <= 8);
    const churned_hits = try Work.hits(&t, gone);
    try testing.expect(churned_hits >= n and churned_hits <= n + 8);
    // And the table did not grow to make room for what left.
    const ie = t.isids.getPtr(10).?;
    try testing.expect(ie.fdb.capacity() <= 2 * n);
}

test "FDB: tables under different keys, a given one and the AES hash, learn, find, forget and age the same addresses" {
    const given: keyedhash.Key = .{ .bytes = @splat(0x5a) };
    const keys = [_]?keyedhash.Key{ null, null, given, given.aes() };
    var tables: [keys.len]Table = undefined;
    for (&tables, keys) |*t, k| {
        t.* = Table.init(testing.allocator, .{ .max_macs_per_isid = 64, .aging_ticks = 10, .hash_key = k });
        try t.addMember(7, 1);
        try t.addMember(7, 2);
    }
    defer for (&tables) |*t| t.deinit();
    // Two tables with no key given do not share one.
    try testing.expect(!std.mem.eql(u8, &tables[0].hash_key.bytes, &tables[1].hash_key.bytes));
    try testing.expectEqualSlices(u8, &given.bytes, &tables[2].hash_key.bytes);
    // And the FDB hashes under the table's key (mutation 2026-12-30: with a
    // fixed key in its place every address was still found).
    const probe = macSeq(1);
    const fixed: FdbContext = .{ .key = .{ .bytes = @splat(0) } };
    try testing.expectEqual((FdbContext{ .key = given }).hash(probe), tables[2].fdbContext().hash(probe));
    try testing.expect(tables[2].fdbContext().hash(probe) != fixed.hash(probe));

    for (&tables) |*t| {
        var x: u64 = 0;
        while (x < 64) : (x += 1) _ = try t.learn(7, macSeq(x), if (x % 2 == 0) 1 else 2, x / 8);
        try testing.expectError(error.FdbFull, t.learn(7, macSeq(64), 1, 8));
        x = 0;
        while (x < 64) : (x += 1) try testing.expectEqual(@as(?PeId, if (x % 2 == 0) 1 else 2), t.lookup(7, macSeq(x), 8));
        // Every third address is forgotten; the others are still found.
        x = 0;
        while (x < 64) : (x += 3) try testing.expect(t.forget(7, macSeq(x)));
        x = 0;
        while (x < 64) : (x += 1) {
            const want: ?PeId = if (x % 3 == 0) null else if (x % 2 == 0) 1 else 2;
            try testing.expectEqual(want, t.lookup(7, macSeq(x), 8));
        }
        try testing.expectEqual(@as(usize, 42), t.fdbCount(7));
        // PE 1 leaves: its addresses go, in one pass over a table that
        // moves entries as it removes them.
        t.removeMember(7, 1);
        x = 0;
        while (x < 64) : (x += 1) {
            const want: ?PeId = if (x % 3 == 0 or x % 2 == 0) null else 2;
            try testing.expectEqual(want, t.lookup(7, macSeq(x), 8));
        }
        try testing.expectEqual(@as(usize, 21), t.fdbCount(7));
        // Ageing: learned at x / 8, limit 10; at 14 those learned before 4 are
        // gone (x < 32), the rest stay.
        t.tick(14);
        x = 0;
        while (x < 64) : (x += 1) {
            const want: ?PeId = if (x % 3 == 0 or x % 2 == 0 or x < 32) null else 2;
            try testing.expectEqual(want, t.lookup(7, macSeq(x), 14));
        }
        try testing.expectEqual(@as(usize, 10), t.fdbCount(7));
    }
}

test "BUM classification: broadcast, multicast, unicast" {
    try testing.expect(isBroadcast(broadcast));
    try testing.expect(isMulticast(broadcast)); // broadcast ⊂ multicast
    try testing.expect(isBumAddress(broadcast));

    const group: Mac = .{ 0x01, 0x00, 0x5E, 0, 0, 1 }; // IPv4 multicast OUI, I/G set
    try testing.expect(!isBroadcast(group));
    try testing.expect(isMulticast(group));
    try testing.expect(isBumAddress(group));

    const uni = macOf(9); // 0x02… I/G bit clear
    try testing.expect(!isBroadcast(uni));
    try testing.expect(!isMulticast(uni));
    try testing.expect(!isBumAddress(uni));
}

test "known unicast: learn then forward returns the single PE; a different MAC floods" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(10, 2);
    try t.addMember(10, 5);
    _ = try t.learn(10, macOf(0xAA), 2, 0); // M behind PE 2

    var buf: [16]PeId = undefined;
    const d = try t.forward(10, macOf(0xAA), .access, 0, &buf);
    try testing.expectEqual(Decision{ .unicast = 2 }, d);

    // An unlearned unicast in the same I-SID is unknown → flood to every member.
    const d2 = try t.forward(10, macOf(0xBB), .access, 0, &buf);
    try testing.expectEqualSlices(PeId, &.{ 2, 5 }, d2.flood);
}

test "full-mesh split horizon: access BUM floods every member; core BUM floods nobody" {
    var t = testTable();
    defer t.deinit();
    // Insert members out of order to prove the output ordering is sorted, not
    // insertion/hash order.
    try t.addMember(7, 4);
    try t.addMember(7, 2);
    try t.addMember(7, 3);

    var buf: [16]PeId = undefined;
    // From a local access circuit: ingress-replicate to all members, ascending.
    // Members are the REMOTE PEs, so there is nothing here to exclude.
    const d = try t.forward(7, broadcast, .access, 0, &buf);
    try testing.expectEqualSlices(PeId, &.{ 2, 3, 4 }, d.flood);

    // RFC 4762 §4.4 / RFC 7432 §8.3.1: a BUM frame that arrived from the core
    // is never put back into the fabric — not to the PE it came from, and not
    // to the other members either (they got their own copy from the ingress
    // PE). "Members − src_pe" here is precisely the relay that storms.
    try testing.expectEqual(Decision.local_only, try t.forward(7, broadcast, .{ .core = 3 }, 0, &buf));
    try testing.expectEqual(@as(usize, 0), (try t.replicationSet(7, .{ .core = 3 }, &buf)).len);
}

test "hostile peer: a lying ingress_pe cannot buy a relay — every core BUM replicates to nobody" {
    // The frame's claimed ingress PE is attacker-controlled: it rides in
    // `l2encap`'s header and nothing authenticates it. Under the old
    // "members − src_pe" rule a peer that stamped a NON-member id (or another
    // member's id) got its frame relayed to 3 or 2 further PEs, each of which
    // relayed again. The rule must not depend on that field's value at all.
    var t = testTable();
    defer t.deinit();
    try t.addMember(7, 2);
    try t.addMember(7, 3);
    try t.addMember(7, 4);

    var buf: [16]PeId = undefined;
    const claims = [_]PeId{ 2, 3, 4, 99, 0, std.math.maxInt(PeId) }; // members, non-members, edges
    for (claims) |claimed| {
        const ingress: Ingress = .{ .core = claimed };
        try testing.expectEqual(@as(usize, 0), (try t.replicationSet(7, ingress, &buf)).len);
        try testing.expectEqual(Decision.local_only, try t.forward(7, broadcast, ingress, 0, &buf));
        // A known unicast from the core is not relayed either: the destination
        // PE already had its own copy delivered directly (full mesh).
        _ = try t.learn(7, macOf(0xC1), 2, 0);
        try testing.expectEqual(Decision.local_only, try t.forward(7, macOf(0xC1), ingress, 0, &buf));
    }
}

test "no BUM storm: a relayed copy in a converged 4-PE fabric dies at hop 1" {
    // Faithful composition of the module's own decisions across a full mesh:
    // PE 1 receives one broadcast on an access port; every PE that receives a
    // core copy asks this table what to do with it. Before the fix each of the
    // 3 first-hop copies produced 2 more, and those 2 each produced 2 more —
    // `(N-1)(N-2)^(k-1)` copies at hop k, stopped only by l2encap's TTL 64.
    const pes = [_]PeId{ 1, 2, 3, 4 };
    var tables: [4]Table = undefined;
    for (&tables) |*tbl| tbl.* = testTable();
    defer for (&tables) |*tbl| tbl.deinit();
    for (&tables, 0..) |*tbl, i| {
        for (pes) |pe| if (pe != pes[i]) try tbl.addMember(11, pe); // members = the OTHER PEs
    }

    var buf: [16]PeId = undefined;
    var copies: usize = 0;
    // Hop 0: the access-ingress replication at PE 1.
    var queue: [64]PeId = undefined;
    var q_len: usize = 0;
    const first = try tables[0].forward(11, broadcast, .access, 0, &buf);
    for (first.flood) |pe| {
        copies += 1;
        queue[q_len] = pe;
        q_len += 1;
    }
    try testing.expectEqual(@as(usize, 3), copies); // 2, 3, 4 — one copy each

    // Hops 1..8: every PE holding a core-received copy consults its own table.
    var hop: usize = 0;
    while (hop < 8 and q_len > 0) : (hop += 1) {
        var next: [64]PeId = undefined;
        var n_len: usize = 0;
        for (queue[0..q_len]) |pe| {
            const d = try tables[pe - 1].forward(11, broadcast, .{ .core = 1 }, 0, &buf);
            switch (d) {
                .local_only => {}, // delivered to local ACs; nothing re-enters the fabric
                // The queue is capped so a regression storms the COUNT rather
                // than overrunning this test's own buffer.
                .flood => |set| for (set) |to| {
                    copies += 1;
                    if (n_len < next.len) {
                        next[n_len] = to;
                        n_len += 1;
                    }
                },
                .unicast => |to| {
                    copies += 1;
                    if (n_len < next.len) {
                        next[n_len] = to;
                        n_len += 1;
                    }
                },
                .local_port, .filtered => {}, // delivered to one local port (or dropped); nothing re-enters the fabric
            }
        }
        @memcpy(queue[0..n_len], next[0..n_len]);
        q_len = n_len;
    }
    try testing.expectEqual(@as(usize, 0), q_len); // the frame stops after hop 0
    try testing.expectEqual(@as(usize, 3), copies); // exactly one copy per remote PE
}

test "tenant isolation: a MAC learned in I-SID A does not affect I-SID B" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(100, 2);
    try t.addMember(200, 8);
    _ = try t.learn(100, macOf(0x11), 2, 0); // M behind PE 2, only in A

    var buf: [16]PeId = undefined;
    // In A: known unicast to PE 2.
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(100, macOf(0x11), .access, 0, &buf));
    // In B: the very same MAC is unknown → floods B's members, never unicast(2).
    const d = try t.forward(200, macOf(0x11), .access, 0, &buf);
    try testing.expectEqualSlices(PeId, &.{8}, d.flood);
    try testing.expect(t.lookup(200, macOf(0x11), 0) == null);
    try testing.expect(t.lookup(100, macOf(0x11), 0) != null);
}

test "BUM classification drives flood: broadcast, multicast, unknown-unicast flood; known unicast does not" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(1, 2);
    try t.addMember(1, 3);
    _ = try t.learn(1, macOf(0x55), 2, 0);

    var buf: [16]PeId = undefined;
    // known unicast → unicast, NOT flood
    try testing.expect((try t.forward(1, macOf(0x55), .access, 0, &buf)) == .unicast);
    // broadcast → flood
    try testing.expect((try t.forward(1, broadcast, .access, 0, &buf)) == .flood);
    // multicast → flood
    const group: Mac = .{ 0x33, 0x33, 0, 0, 0, 1 }; // IPv6 multicast, I/G set
    try testing.expect((try t.forward(1, group, .access, 0, &buf)) == .flood);
    // unknown unicast → flood
    try testing.expect((try t.forward(1, macOf(0x66), .access, 0, &buf)) == .flood);
}

test "a rejected learn on a full tenant sweeps at most once per tick (re-audit F-A)" {
    // The attacker's own path was the expensive one: on a full tenant with
    // nothing expired, EVERY frame carrying a novel source MAC paid a complete
    // O(table) `pruneIsid` scan that reclaimed nothing and still returned
    // `FdbFull` — which is exactly the path a source-MAC flood drives.
    // Measured at the shipped 8192-entry default: 77.6 us per rejected frame
    // against 21 ns for a normal one, so 6.6 Mbit/s of 64-byte frames
    // saturated one core. With `.single_owner` that is the one thread
    // forwarding for every other tenant on the PE, so SPEC's "a flood in one
    // tenant can never starve another tenant" was true of entries and false of
    // the forwarding thread.
    //
    // Asserted on the sweep COUNT rather than on elapsed time: a wall-clock
    // ratio in the Debug lane reads much the same with and without the fix,
    // and the count is the quantity that actually changed.
    var t = Table.init(testing.allocator, .{ .max_macs_per_isid = 64, .aging_ticks = 1_000_000 });
    defer t.deinit();
    try t.addIsid(1);
    var i: u8 = 0;
    while (i < 64) : (i += 1) _ = try t.learn(1, macOf(i), 2, 0);
    try testing.expectEqual(@as(usize, 64), t.fdbCount(1));

    // 400 rejected frames within one tick: one sweep, not four hundred.
    const before = t.prune_sweeps;
    var j: usize = 0;
    while (j < 400) : (j += 1) {
        // 0x06 prefix so these cannot collide with `macOf`'s 0x02 space.
        const mac: Mac = .{ 0x06, 0, 0, 0, @intCast(j >> 8), @intCast(j & 0xFF) };
        try testing.expectError(error.FdbFull, t.learn(1, mac, 2, 5));
    }
    try testing.expectEqual(@as(u64, 1), t.prune_sweeps - before);

    // The tick moving on earns exactly one more sweep, because that is when
    // something could newly have expired.
    const mac2: Mac = .{ 0x06, 0, 0, 0, 0xFF, 0xFF };
    try testing.expectError(error.FdbFull, t.learn(1, mac2, 2, 6));
    try testing.expectEqual(@as(u64, 2), t.prune_sweeps - before);
    try testing.expectError(error.FdbFull, t.learn(1, mac2, 2, 6));
    try testing.expectEqual(@as(u64, 2), t.prune_sweeps - before);

    // ...and reclamation still works: once entries expire, the next rejected
    // frame's sweep frees them and the learn succeeds.
    var t3 = Table.init(testing.allocator, .{ .max_macs_per_isid = 2, .aging_ticks = 10 });
    defer t3.deinit();
    try t3.addIsid(1);
    _ = try t3.learn(1, macOf(1), 2, 0);
    _ = try t3.learn(1, macOf(2), 2, 0);
    try testing.expectError(error.FdbFull, t3.learn(1, macOf(3), 2, 5)); // nothing expired yet
    _ = try t3.learn(1, macOf(3), 2, 100); // both expired: reclaimed, room made
    try testing.expectEqual(@as(usize, 1), t3.fdbCount(1));
}

test "a group or all-zero SOURCE address is never learned (re-audit F-D)" {
    // IEEE 802.1D's learning process refuses it, and the Linux bridge drops
    // the frame outright — verified live in a netns: of four
    // broadcast-destination frames with sources 02:.., 01:.., ff:.. and 00:..,
    // exactly one was forwarded and none was learned. Here all five were
    // learned, and every one is structurally unreachable by `forward` (a group
    // destination is classified BUM before the lookup), so they were pure dead
    // weight against the tenant's cap — a free route to `FdbFull`.
    var t = Table.init(testing.allocator, .{ .max_macs_per_isid = 8 });
    defer t.deinit();
    try t.addIsid(1);
    for ([_]Mac{
        .{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, // broadcast
        .{ 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 }, // IPv4 multicast
        .{ 0x33, 0x33, 0x00, 0x00, 0x00, 0x01 }, // IPv6 multicast
        .{ 0x01, 0x80, 0xc2, 0x00, 0x00, 0x00 }, // 802.1D reserved / BPDU
        .{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, // all-zero
    }) |bad| {
        try testing.expectError(error.InvalidSourceMac, t.learn(1, bad, 2, 0));
    }
    try testing.expectEqual(@as(usize, 0), t.fdbCount(1));
    // An ordinary unicast source still learns, so this is a shape check and
    // not a blanket refusal.
    _ = try t.learn(1, macOf(1), 2, 0);
    try testing.expectEqual(@as(usize, 1), t.fdbCount(1));
}

test "a destination is BUM by SHAPE, before any table lookup (re-audit F-E)" {
    // `SPEC.md` states this ordering as load-bearing, and nothing in the suite
    // would have noticed its removal: consulting the FDB for a group
    // destination stayed 28/28 green. It was invisible because no test ever
    // put a group address into the FDB — which is F-D. `learnStatic` is the
    // control-plane route that still can, so it is what pins the ordering.
    var t = testTable();
    defer t.deinit();
    try t.addIsid(1);
    try t.addMember(1, 1);
    try t.addMember(1, 3);
    var buf: [16]PeId = undefined;

    const bcast: Mac = broadcast;
    const v6mcast: Mac = .{ 0x33, 0x33, 0x00, 0x00, 0x00, 0x01 };
    try t.learnStatic(1, bcast, 3, 0);
    try t.learnStatic(1, v6mcast, 3, 0);
    // Both are in the FDB and would resolve...
    try testing.expect(t.lookup(1, bcast, 0) != null);
    try testing.expect(t.lookup(1, v6mcast, 0) != null);
    // ...and `forward` must still flood them to the whole member set. Reading
    // the table here would collapse the tenant's broadcast domain into a
    // unicast to one PE: no other site would see ARP or ND again.
    try testing.expect((try t.forward(1, bcast, .access, 0, &buf)) == .flood);
    try testing.expectEqualSlices(PeId, &.{ 1, 3 }, (try t.forward(1, bcast, .access, 0, &buf)).flood);
    try testing.expect((try t.forward(1, v6mcast, .access, 0, &buf)) == .flood);
}

test "a unicast decision names a MEMBER of the I-SID (re-audit F-B)" {
    // `src_pe` reaches `learn` from `l2encap`'s unauthenticated `ingress_pe`
    // header field — which this module already refuses to trust in
    // `replicationSet`. One spoofed frame could point a victim's whole unicast
    // flow at a PE outside the tenant for a full `aging_ticks`, and if the id
    // named a real PE the customer's frame left the member set entirely. The
    // outcome was a bare `.moved`, indistinguishable from real mobility.
    var t = testTable();
    defer t.deinit();
    try t.addIsid(1);
    try t.addMember(1, 2);
    try t.addMember(1, 3);
    var buf: [16]PeId = undefined;

    _ = try t.learn(1, macOf(0x77), 2, 0);
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(1, macOf(0x77), .access, 1, &buf));

    // A spoofed ingress PE outside the tenant. Learning still succeeds —
    // membership is control-plane and may converge later — but the decision
    // does not hand the frame to a non-member.
    _ = try t.learn(1, macOf(0x77), 60000, 2);
    try testing.expect(!t.isMember(1, 60000));
    const d = try t.forward(1, macOf(0x77), .access, 3, &buf);
    try testing.expect(d == .flood);
    try testing.expectEqualSlices(PeId, &.{ 2, 3 }, d.flood);

    // Once the control plane really does admit that PE, the same entry
    // resolves — so this is a membership binding, not a blanket refusal.
    try t.addMember(1, 60000);
    try testing.expectEqual(Decision{ .unicast = 60000 }, try t.forward(1, macOf(0x77), .access, 4, &buf));
}

test "the move-window boundary is inclusive (re-audit F-G)" {
    // `inMoveWindow`'s `<=` could be changed to `<` with 28/28 green, unlike
    // the quarantine and ageing boundaries, which are both pinned.
    var t = Table.init(testing.allocator, .{ .mac_move_window = 10, .max_mac_moves = 3 });
    defer t.deinit();
    try t.addIsid(1);
    try t.addMember(1, 2);
    try t.addMember(1, 3);
    _ = try t.learn(1, macOf(1), 2, 0);
    // First move opens the window at t=1.
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, macOf(1), 3, 1));
    try testing.expectEqual(@as(u8, 1), t.moveCount(1, macOf(1)));
    // EXACTLY at the window edge (1 + 10) the move is still counted in it.
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, macOf(1), 2, 11));
    try testing.expectEqual(@as(u8, 2), t.moveCount(1, macOf(1)));
    // One tick past it, the window restarts and the count resets to 1.
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, macOf(1), 3, 22));
    try testing.expectEqual(@as(u8, 1), t.moveCount(1, macOf(1)));
}

test "MAC move: relearn behind a new PE updates the decision (last-writer-wins)" {
    var t = testTable();
    defer t.deinit();
    var buf: [16]PeId = undefined;
    try t.addIsid(3); // the tenant is control-plane state; the data plane fills it
    // Both PEs must be members: a unicast decision names a member, or the
    // frame floods (see `forward`). Learning stays permissive; the decision
    // is where membership binds.
    try t.addMember(3, 2);
    try t.addMember(3, 7);
    _ = try t.learn(3, macOf(0x77), 2, 0);
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(3, macOf(0x77), .access, 5, &buf));
    _ = try t.learn(3, macOf(0x77), 7, 10); // same MAC, now seen from PE 7
    try testing.expectEqual(Decision{ .unicast = 7 }, try t.forward(3, macOf(0x77), .access, 20, &buf));
    try testing.expectEqual(@as(usize, 1), t.fdbCount(3)); // a move, not a second entry
}

// Regression (audit F5 / P-09): a MAC move is unauthenticated data-plane
// traffic redirection. Before the fix `learn` was plain last-writer-wins with
// no counter, no limit and no return value, so one hostile frame with a spoofed
// source MAC silently pointed a station's entire unicast flow at the attacker's
// PE and kept it there for as long as the attacker refreshed it. The contract
// now is: every move is REPORTED to the caller and COUNTED, and a MAC that
// flaps `max_mac_moves` times inside `mac_move_window` is quarantined — no
// binding is trusted, the MAC floods (which still reaches the real station),
// and the refused move is not installed (EVPN RFC 7432 §15).
test "MAC hijack: a move is reported and counted, and a flapping MAC is quarantined, not stolen" {
    var t = Table.init(testing.allocator, .{
        .max_isids = 64,
        .max_pes_per_isid = 16,
        .max_macs_per_isid = 8,
        .aging_ticks = 10,
        .max_mac_moves = 3,
        .mac_move_window = 50,
    });
    defer t.deinit();
    try t.addMember(1, 2); // the victim station's real PE
    try t.addMember(1, 9); // the attacker's PE
    var buf: [16]PeId = undefined;
    const victim = macOf(0x42);

    // Normal learning: no move, nothing to report.
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, victim, 2, 0));
    try testing.expectEqual(LearnOutcome.refreshed, try t.learn(1, victim, 2, 1));
    try testing.expectEqual(@as(u8, 0), t.moveCount(1, victim));
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(1, victim, .access, 1, &buf));

    // ONE hostile frame steals the entry. The steal is still accepted — real
    // mobility is indistinguishable from it — but it is no longer SILENT: the
    // caller is told it happened and the move is counted.
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 9, 2));
    try testing.expectEqual(@as(u8, 1), t.moveCount(1, victim));
    try testing.expectEqual(@as(?PeId, 9), t.lookup(1, victim, 2));

    // The victim answers, the attacker steals again: the flap is now bounded.
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 2, 3));
    try testing.expectEqual(@as(u8, 2), t.moveCount(1, victim));
    try testing.expectEqual(LearnOutcome.duplicate_detected, try t.learn(1, victim, 9, 4));
    try testing.expect(t.isQuarantined(1, victim));

    // The refused move did not install the attacker, and the frame floods to
    // every member instead of being unicast to whoever won the last race.
    try testing.expect(t.lookup(1, victim, 4) == null);
    try testing.expectEqualSlices(PeId, &.{ 2, 9 }, (try t.forward(1, victim, .access, 4, &buf)).flood);

    // Nothing the attacker sends re-opens the entry, and sending does not
    // EXTEND the quarantine either (its window start is pinned at detection).
    var k: Time = 5;
    while (k < 50) : (k += 5) {
        try testing.expectEqual(LearnOutcome.denied_duplicate, try t.learn(1, victim, 9, k));
        try testing.expect(t.lookup(1, victim, k) == null);
    }
    // Nor does ageing quietly reclaim the entry and hand the MAC straight back:
    // at t=54 the entry is 51 ticks old against aging_ticks=10, yet the live
    // quarantine outlives it.
    t.tick(54);
    try testing.expectEqual(@as(usize, 1), t.fdbCount(1));
    try testing.expect(t.isQuarantined(1, victim));

    // Past the window the MAC is learnable again, from scratch (self-healing —
    // a quarantine is not a permanent black hole for a legitimate station).
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, victim, 2, 56));
    try testing.expect(!t.isQuarantined(1, victim));
    try testing.expectEqual(@as(u8, 0), t.moveCount(1, victim));
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(1, victim, .access, 56, &buf));

    // A static pin is above all of this: it is neither moved nor quarantined.
    try t.learnStatic(1, victim, 2, 60);
    try testing.expectEqual(LearnOutcome.static_pinned, try t.learn(1, victim, 9, 60));
    try testing.expectEqual(@as(?PeId, 2), t.lookup(1, victim, 60));
}

// A1 l2forward F-C/F-F: SPEC.md ("The quarantine's cost is the operator's to
// weigh", "a live quarantine also survives ageing/tick") already names both
// properties these findings describe -- flood amplification during a
// quarantine, and the FDB slot it occupies surviving `aging_ticks` for the
// full window -- and the test above pins one cycle of each. What neither
// pinned explicitly is the word "indefinitely": that the attacker can drive
// a SECOND full cycle back-to-back at the same per-window frame cost, with
// no cumulative discount or penalty and no extra entry. This is that measure,
// not a different behaviour: two full hijack-then-quarantine cycles, same
// `max_mac_moves`/`mac_move_window` cost each time, one FDB slot throughout.
test "quarantine cost is flat and repeatable: two cycles cost the same N frames each (A1 F-C/F-F)" {
    var t = Table.init(testing.allocator, .{
        .max_isids = 64,
        .max_pes_per_isid = 16,
        .max_macs_per_isid = 8,
        .aging_ticks = 10,
        .max_mac_moves = 3,
        .mac_move_window = 50,
    });
    defer t.deinit();
    try t.addMember(1, 2); // victim
    try t.addMember(1, 9); // attacker
    try t.addMember(1, 77); // a third, uninvolved member -- it eats the flood too
    var buf: [16]PeId = undefined;
    const victim = macOf(0x42);

    // Cycle 1: exactly `max_mac_moves` (3) frames from the attacker's PE bring
    // the MAC under quarantine. `.moved, .moved, .duplicate_detected` is the
    // fixed cost -- not decreasing, not increasing.
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, victim, 2, 0));
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 9, 1));
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 2, 2));
    try testing.expectEqual(LearnOutcome.duplicate_detected, try t.learn(1, victim, 9, 3));
    try testing.expect(t.isQuarantined(1, victim));
    // While quarantined: every member floods, including the uninvolved one --
    // this is the amplification F-C names (2-way here, N-way at N members).
    try testing.expectEqualSlices(PeId, &.{ 2, 9, 77 }, (try t.forward(1, victim, .access, 3, &buf)).flood);
    // The slot survives past `aging_ticks` (10) while quarantined -- F-F.
    t.tick(20);
    try testing.expectEqual(@as(usize, 1), t.fdbCount(1));
    try testing.expect(t.isQuarantined(1, victim));

    // The window (50, opened at t=3) lapses; the MAC self-heals, exactly the
    // same as cycle 1's own test above.
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, victim, 2, 54));
    try testing.expect(!t.isQuarantined(1, victim));

    // Cycle 2, immediately: the SAME three frames reproduce the SAME outcome
    // sequence and the SAME flood set. No backoff, no rising cost, no second
    // entry -- `fdbCount` never left 1 across either cycle.
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 9, 55));
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 2, 56));
    try testing.expectEqual(LearnOutcome.duplicate_detected, try t.learn(1, victim, 9, 57));
    try testing.expect(t.isQuarantined(1, victim));
    try testing.expectEqualSlices(PeId, &.{ 2, 9, 77 }, (try t.forward(1, victim, .access, 57, &buf)).flood);
    try testing.expectEqual(@as(usize, 1), t.fdbCount(1));

    // A third cycle costs the same again -- this is the "indefinitely" in
    // SPEC.md's own words, not a two-cycle coincidence.
    t.tick(104); // t=104: past cycle 2's window (opened at 57, lapses at 107)... still quarantined
    try testing.expect(t.isQuarantined(1, victim));
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, victim, 2, 108));
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 9, 109));
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, victim, 2, 110));
    try testing.expectEqual(LearnOutcome.duplicate_detected, try t.learn(1, victim, 9, 111));
    try testing.expectEqual(@as(usize, 1), t.fdbCount(1));
}

// Regression (audit F3 / P-10): the module documents tenant state as
// "control-plane state the caller owns", but `learn` called `getOrCreateIsid`
// unconditionally, so a data-plane frame carrying an I-SID nobody configured
// allocated a fresh tenant slot (two hash maps). An attacker with no
// control-plane access could therefore walk `max_isids` — the documented
// worst-case footprint — entirely from received frames. The pre-fix test suite
// only ever pinned the *cap*, never that an unconfigured I-SID is refused.
test "data plane cannot create tenants: learn on an unconfigured I-SID is refused, not allocated" {
    var t = Table.init(testing.allocator, .{ .max_isids = 4, .max_pes_per_isid = 4, .max_macs_per_isid = 4 });
    defer t.deinit();

    // The walk an attacker performs: novel I-SIDs, one frame each. Every one is
    // refused, and — the part that matters — nothing is allocated for any of
    // them. Before the fix the first 4 silently provisioned tenants and the
    // rest failed with TooManyIsids, i.e. the budget was spent by traffic.
    var isid: Isid = 1;
    while (isid <= 100) : (isid += 1) {
        try testing.expectError(error.UnknownIsid, t.learn(isid, macOf(@truncate(isid)), 7, 0));
        try testing.expectEqual(@as(usize, 0), t.isidCount());
    }
    try testing.expectEqual(@as(usize, 0), t.fdbCount(1));
    try testing.expectEqual(@as(usize, 0), t.memberCount(1));

    // The control plane provisions; only then does the data plane learn. All
    // three control-plane entry points create the slot.
    try t.addIsid(1);
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, macOf(1), 7, 0));
    try t.addMember(2, 5);
    try testing.expectEqual(LearnOutcome.learned, try t.learn(2, macOf(2), 5, 0));
    try t.learnStatic(3, macOf(3), 6, 0);
    try testing.expectEqual(LearnOutcome.learned, try t.learn(3, macOf(4), 6, 0));
    try testing.expectEqual(@as(usize, 3), t.isidCount());

    // Deprovisioning closes the door again (and frees the tenant's FDB).
    try testing.expect(t.removeIsid(1));
    try testing.expect(!t.removeIsid(1)); // idempotent
    try testing.expectEqual(@as(usize, 2), t.isidCount());
    try testing.expectError(error.UnknownIsid, t.learn(1, macOf(1), 7, 0));
}

test "ageing: fresh → unicast; past aging_ticks the entry is gone → flood; relearn refreshes" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(4, 8);
    try t.addMember(4, 2);
    _ = try t.learn(4, macOf(0x88), 2, 1000); // learned at t=1000, aging=100

    var buf: [16]PeId = undefined;
    // t=1100: age exactly 100 == aging_ticks → still fresh (boundary).
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(4, macOf(0x88), .access, 1100, &buf));
    // t=1101: age 101 > 100 → expired, treated as unknown → flood (lazy).
    try testing.expect((try t.forward(4, macOf(0x88), .access, 1101, &buf)) == .flood);
    // The stale entry lingers until a tick reclaims it.
    try testing.expectEqual(@as(usize, 1), t.fdbCount(4));
    t.tick(1101);
    try testing.expectEqual(@as(usize, 0), t.fdbCount(4));
    // Relearn refreshes the age: fresh again well past the original expiry.
    _ = try t.learn(4, macOf(0x88), 2, 1101);
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(4, macOf(0x88), .access, 1200, &buf));
}

test "fdbIterator: every entry exactly once with pe/age/static; empty and unknown isid" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(4, 8);
    try t.addMember(4, 2);
    // Unknown and known-but-empty I-SIDs both yield nothing.
    var e0 = t.fdbIterator(99, 0);
    try testing.expect(e0.next() == null);
    var e1 = t.fdbIterator(4, 0);
    try testing.expect(e1.next() == null);
    _ = try t.learn(4, macOf(1), 2, 1000);
    _ = try t.learn(4, macOf(2), 8, 1050);
    try t.learnStatic(4, macOf(3), 8, 1000);
    try t.addMember(5, 1);
    _ = try t.learn(5, macOf(9), 1, 1000); // other tenant: must not appear
    var seen: [4]u8 = @splat(0);
    var it = t.fdbIterator(4, 1101); // aging_ticks = 100
    while (it.next()) |f| {
        const k = f.mac[5];
        seen[k] += 1;
        switch (k) {
            1 => {
                try testing.expectEqual(@as(PeId, 2), f.location.pe);
                try testing.expectEqual(@as(Time, 101), f.age);
                try testing.expect(!f.static and f.expired and !f.quarantined);
            },
            2 => {
                try testing.expectEqual(@as(PeId, 8), f.location.pe);
                try testing.expectEqual(@as(Time, 51), f.age);
                try testing.expect(!f.static and !f.expired);
            },
            3 => {
                try testing.expectEqual(@as(Time, 0), f.age);
                try testing.expect(f.static and !f.expired);
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try testing.expectEqual([_]u8{ 0, 1, 1, 1 }, seen);
    // Exhausted iterator stays exhausted.
    try testing.expect(it.next() == null);
    // Clock before learned_at clamps age to 0 (as isExpired does).
    var sk = t.fdbIterator(4, 0);
    while (sk.next()) |f| try testing.expectEqual(@as(Time, 0), f.age);
    // Aged boundary: exactly aging_ticks is still fresh, as for `lookup`.
    var bd = t.fdbIterator(4, 1100);
    while (bd.next()) |f| if (f.mac[5] == 1) try testing.expect(!f.expired and f.age == 100);
    // After tick the expired entry is gone from the walk.
    t.tick(1101);
    var n: usize = 0;
    var af = t.fdbIterator(4, 1101);
    while (af.next()) |_| n += 1;
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(t.fdbCount(4), n);
}

test "static entry is never aged and not overwritten by dynamic learn" {
    var t = testTable();
    defer t.deinit();
    try t.learnStatic(5, macOf(0x99), 2, 0);
    try t.addMember(5, 2);
    var buf: [16]PeId = undefined;
    // Never expires, even far past any aging window.
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(5, macOf(0x99), .access, std.math.maxInt(Time), &buf));
    t.tick(std.math.maxInt(Time));
    try testing.expectEqual(@as(usize, 1), t.fdbCount(5));
    // Dynamic learn does not move a static entry.
    _ = try t.learn(5, macOf(0x99), 7, 10);
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(5, macOf(0x99), .access, 10, &buf));
    // forget removes it.
    try testing.expect(t.forget(5, macOf(0x99)));
    try testing.expect(t.lookup(5, macOf(0x99), 10) == null);
}

test "learnStatic pins an already-dynamic entry: it stops ageing after the upgrade" {
    var t = testTable(); // aging_ticks = 100
    defer t.deinit();
    try t.addIsid(6);
    _ = try t.learn(6, macOf(0xAA), 2, 0); // dynamic, learned at t=0
    // Still dynamic: it would expire past the aging window.
    try testing.expect(t.lookup(6, macOf(0xAA), 1000) == null);

    // Re-learn at t=0 doesn't matter here; pin it via learnStatic instead.
    try t.learnStatic(6, macOf(0xAA), 3, 0);
    // Now pinned behind PE 3, and never expires — even far past the window
    // that would have aged out the original dynamic entry.
    try testing.expectEqual(@as(?PeId, 3), t.lookup(6, macOf(0xAA), 1000));
    try testing.expectEqual(@as(?PeId, 3), t.lookup(6, macOf(0xAA), std.math.maxInt(Time)));
    t.tick(std.math.maxInt(Time));
    try testing.expectEqual(@as(usize, 1), t.fdbCount(6)); // not reclaimed
}

test "isExpired clock-skew clamp: now before learned_at is treated as age 0 (fresh), not a crash" {
    var t = testTable(); // aging_ticks = 100
    defer t.deinit();
    // Learn "in the future" relative to a later query with a smaller `now`
    // (e.g. a clock adjustment). age must clamp to 0, never underflow.
    try t.addIsid(7);
    try t.addMember(7, 2);
    _ = try t.learn(7, macOf(0xBB), 2, 1_000);
    var buf: [16]PeId = undefined;
    const d = try t.forward(7, macOf(0xBB), .access, 10, &buf); // now(10) < learned_at(1000)
    try testing.expectEqual(Decision{ .unicast = 2 }, d);
    try testing.expectEqual(@as(?PeId, 2), t.lookup(7, macOf(0xBB), 0));
}

test "capacity: per-tenant MAC-flood is bounded; existing entries unaffected; reclaim on ageing" {
    var t = testTable(); // max_macs_per_isid = 8, aging = 100
    defer t.deinit();
    // Fill the FDB to its cap with fresh entries at t=0.
    try t.addIsid(6);
    var i: u8 = 0;
    while (i < 8) : (i += 1) _ = try t.learn(6, macOf(i), 2, 0);
    try testing.expectEqual(@as(usize, 8), t.fdbCount(6));

    // A 9th novel MAC while full and nothing expired → rejected, not grown.
    try testing.expectError(error.FdbFull, t.learn(6, macOf(200), 2, 0));
    try testing.expectEqual(@as(usize, 8), t.fdbCount(6));
    // An existing MAC is still refreshable while full (a move/refresh, no growth).
    _ = try t.learn(6, macOf(0), 3, 0);
    try testing.expectEqual(@as(usize, 8), t.fdbCount(6));
    try testing.expectEqual(@as(?PeId, 3), t.lookup(6, macOf(0), 0));

    // Once the table has aged out, learning reclaims and admits the new MAC.
    _ = try t.learn(6, macOf(201), 2, 1000); // at full + all others expired (age 1000>100)
    // insertNewMac pruned the 8 expired entries, then inserted 201.
    try testing.expectEqual(@as(usize, 1), t.fdbCount(6));
    try testing.expectEqual(@as(?PeId, 2), t.lookup(6, macOf(201), 1000));
}

test "F4: learnStatic reclaims expired dynamic entries too, not just dynamic learn" {
    // learnStatic hard-coded now=0 into insertNewMac's prune call, so
    // pruneIsid(ie, 0) computed age 0 for every entry (the clock-skew clamp
    // turns `now < learned_at` into age 0) and reclaimed nothing — an
    // operator's administrative MAC pin was rejected with FdbFull even
    // though a dynamic `learn` at the very same instant would have reclaimed
    // the space and succeeded. Same scenario as the dynamic-path capacity
    // test above, but through learnStatic.
    var t = testTable(); // max_macs_per_isid = 8, aging = 100
    defer t.deinit();
    try t.addIsid(6);
    var i: u8 = 0;
    while (i < 8) : (i += 1) _ = try t.learn(6, macOf(i), 2, 0);
    try testing.expectEqual(@as(usize, 8), t.fdbCount(6));

    // Well past the aging window: every dynamic entry above is expired
    // (age 1000 > 100). A static pin passing the real current time must
    // reclaim them, exactly as the dynamic path does.
    try t.learnStatic(6, macOf(201), 2, 1000);
    try testing.expectEqual(@as(usize, 1), t.fdbCount(6));
    try testing.expectEqual(@as(?PeId, 2), t.lookup(6, macOf(201), 1000));
}

test "capacity: I-SID and member caps are enforced" {
    var t = Table.init(testing.allocator, .{ .max_isids = 2, .max_pes_per_isid = 2, .max_macs_per_isid = 4 });
    defer t.deinit();
    try t.addMember(1, 10);
    try t.addMember(2, 10);
    try testing.expectError(error.TooManyIsids, t.addMember(3, 10)); // 3rd I-SID
    try testing.expectError(error.TooManyIsids, t.addIsid(3)); // ditto, explicit
    try testing.expectError(error.TooManyIsids, t.learnStatic(3, macOf(1), 10, 0)); // ditto, control plane
    // The data plane never gets as far as the I-SID cap: an unconfigured I-SID
    // is refused before anything is allocated (it cannot create a tenant at all,
    // so it cannot consume the budget either).
    try testing.expectError(error.UnknownIsid, t.learn(3, macOf(1), 10, 0));
    // Member cap within an existing I-SID.
    try t.addMember(1, 11); // 2nd member of I-SID 1 (at cap now)
    try testing.expectError(error.TooManyMembers, t.addMember(1, 12));
    try t.addMember(1, 10); // re-adding an existing member is fine (idempotent)
    try testing.expectEqual(@as(usize, 2), t.memberCount(1));
}

test "membership: add/remove/isMember; removeMember purges the FDB entries behind that PE (F8)" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(9, 4);
    try t.addMember(9, 5);
    _ = try t.learn(9, macOf(0x01), 4, 0); // behind the PE about to be removed
    _ = try t.learn(9, macOf(0x02), 5, 0); // behind a DIFFERENT, still-member PE
    try testing.expect(t.isMember(9, 4));
    t.removeMember(9, 4);
    try testing.expect(!t.isMember(9, 4));
    // F8: previously "still in the FDB until it ages" (up to `aging_ticks`,
    // 300s at production defaults) — a black-hole window with no API to
    // shorten it. `removeMember` now purges FDB entries pointing at the
    // removed PE immediately, so the MAC is unknown again and the next frame
    // floods to the remaining members instead of being sent nowhere.
    try testing.expectEqual(@as(?PeId, null), t.lookup(9, macOf(0x01), 0));
    // A MAC behind a DIFFERENT, still-current member must be untouched.
    try testing.expectEqual(@as(?PeId, 5), t.lookup(9, macOf(0x02), 0));
}

test "determinism: identical (ops, now) streams produce identical decisions" {
    const Run = struct {
        fn drive() [4]PeId {
            var t = Table.init(testing.allocator, .{});
            defer t.deinit();
            // Add members in a scrambled order; the sorted flood set must be
            // insertion-order-independent.
            t.addMember(1, 40) catch unreachable;
            t.addMember(1, 10) catch unreachable;
            t.addMember(1, 30) catch unreachable;
            t.addMember(1, 20) catch unreachable;
            var buf: [8]PeId = undefined;
            const d = t.forward(1, broadcast, .access, 0, &buf) catch unreachable;
            var out: [4]PeId = undefined;
            @memcpy(&out, d.flood[0..4]);
            return out;
        }
    };
    try testing.expectEqual([4]PeId{ 10, 20, 30, 40 }, Run.drive());
    try testing.expectEqual(Run.drive(), Run.drive());
}

// Permanent positive control (CONVENTIONS/brief): prove the split-horizon
// assertion has teeth. This control was rewritten with the fix for the
// full-mesh rule (RFC 4762 §4.4 / RFC 7432 §8.3.1): it used to pin
// "members − src_pe" as *correct* and the full member set as *broken*, when in
// fact BOTH relay a core-received frame back into the fabric and both storm.
// The genuinely broken variant is now the one this module used to compute.
test "positive control: 'members − src_pe' is a relay, and it is what storms the fabric" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(1, 2);
    try t.addMember(1, 3);
    try t.addMember(1, 4);
    const src: PeId = 3;
    const ingress: Ingress = .{ .core = src };

    var buf: [16]PeId = undefined;
    // The correct set for a core-received BUM frame is EMPTY — nothing at all
    // goes back into the fabric.
    const correct = try t.replicationSet(1, ingress, &buf);
    try testing.expectEqual(@as(usize, 0), correct.len);

    // The broken variant: the old rule, every member except the source. It is
    // non-empty, so each of the N−1 PEs that received the ingress replication
    // would relay to N−2 more, and so on — the storm. If `replicationSet` ever
    // regressed to this, the split-horizon and no-storm tests above go RED.
    var broken: [16]PeId = undefined;
    var n: usize = 0;
    var it = t.isids.getPtr(1).?.members.keyIterator();
    while (it.next()) |pe_ptr| {
        if (pe_ptr.* == src) continue;
        broken[n] = pe_ptr.*;
        n += 1;
    }
    std.mem.sort(PeId, broken[0..n], {}, std.sort.asc(PeId));
    try testing.expectEqualSlices(PeId, &.{ 2, 4 }, broken[0..n]);
    try testing.expect(!std.mem.eql(PeId, correct, broken[0..n]));
    // Each relayed copy is itself relayable → unbounded but for l2encap's TTL.
    try testing.expect(broken[0..n].len > 0);
}

test "forward: BufferTooSmall when out cannot hold the replication set" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(1, 2);
    try t.addMember(1, 3);
    try t.addMember(1, 4);
    var tiny: [1]PeId = undefined; // room for 1, need 2 after excluding src
    try testing.expectError(error.BufferTooSmall, t.forward(1, broadcast, .access, 0, &tiny));
}

test "forward on an unknown I-SID floods to an empty set" {
    var t = testTable();
    defer t.deinit();
    var buf: [16]PeId = undefined;
    const d = try t.forward(12345, broadcast, .access, 0, &buf);
    try testing.expectEqual(@as(usize, 0), d.flood.len);
}

test "deinit frees all nested membership + FDB maps (leak check via testing.allocator)" {
    var t = testTable();
    defer t.deinit();
    var isid: Isid = 0;
    while (isid < 5) : (isid += 1) {
        try t.addMember(isid, 1);
        try t.addMember(isid, 2);
        var m: u8 = 0;
        while (m < 4) : (m += 1) _ = try t.learn(isid, macOf(m), 1, 0);
        try t.learnStatic(isid, macOf(0xFE), 2, 0);
    }
    try testing.expectEqual(@as(usize, 5), t.isidCount());
    // No explicit frees here: testing.allocator asserts no leak at deinit.
}

// External anchor (2026-08-01): a real Linux bridge, `bridge fdb show`.
//
// `Options.aging_ticks`'s default (300) is documented above as "the 802.1D
// default ageing time is 300 seconds" — a claim read from the spec until now.
// It was checked once against a REAL kernel bridge in a throwaway unprivileged
// namespace (`unshare --user --net`, a plain 3-port `br0` over veth pairs, no
// `-Z`/tcpdump involved — a Python `AF_PACKET` socket and `ip`/`bridge` did the
// observing): `ip -d link show br0` reported `ageing_time 30000` — centiseconds,
// i.e. exactly 300 s — confirming the constant this module ships is the real
// 802.1D default, not merely the spec's stated one. Frozen here as a literal;
// this test does not touch a socket or a namespace, it only pins the number.
//
// The same live bridge also confirmed, qualitatively (see SPEC.md — not
// wired in as an automated assertion, because it is either not expressible in
// this module's abstract {Isid, PeId, Mac, Time} terms, or genuinely
// timing-dependent and therefore flake-prone, exactly the class of test this
// audit was told to avoid):
//   - learn-on-receipt: a frame's source MAC appeared in `bridge fdb show`
//     against its ingress port immediately, before any forwarding decision;
//   - flood-on-unknown-dst: a frame to an unlearned/broadcast destination
//     reached every other port;
//   - learned-unicast is NOT flooded: once a destination MAC was learned
//     behind one port, a frame to it reached only that port, not the third;
//   - age-out: with `ageing_time` lowered to 2 s, the dynamic entry vanished
//     from `bridge fdb show` after the ageing window elapsed.
// All four match this module's documented learn/flood/forward/tick semantics.
test "external anchor: our default aging_ticks matches a live kernel bridge's default ageing_time" {
    // Captured 2026-08-01: `ip -d link show br0` on a freshly created bridge
    // (no explicit ageing_time set) reported `ageing_time 30000` (centiseconds).
    const kernel_bridge_default_ageing_time_centiseconds: u64 = 30000;
    const kernel_bridge_default_ageing_time_seconds = kernel_bridge_default_ageing_time_centiseconds / 100;
    const default_options = Options{};
    try testing.expectEqual(kernel_bridge_default_ageing_time_seconds, default_options.aging_ticks);
}

test "local port: a MAC learned behind an access port is delivered to that port, never into the fabric" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(5, 2);
    try t.addMember(5, 3);
    var buf: [16]PeId = undefined;
    try testing.expectEqual(LearnOutcome.learned, try t.learnPort(5, macOf(0x10), 7, 0));
    try testing.expectEqual(LearnOutcome.refreshed, try t.learnPort(5, macOf(0x10), 7, 1));
    try testing.expectEqual(Location{ .port = 7 }, t.lookupLocation(5, macOf(0x10), 2).?);
    try testing.expectEqual(@as(?PeId, null), t.lookup(5, macOf(0x10), 2)); // not a PE destination
    // From another access port, from an unidentified access ingress and from the core: that one port.
    try testing.expectEqual(Decision{ .local_port = 7 }, try t.forward(5, macOf(0x10), .{ .access_port = 8 }, 2, &buf));
    try testing.expectEqual(Decision{ .local_port = 7 }, try t.forward(5, macOf(0x10), .access, 2, &buf));
    try testing.expectEqual(Decision{ .local_port = 7 }, try t.forward(5, macOf(0x10), .{ .core = 2 }, 2, &buf));
    // Same port in and out: filtered, as a bridge does.
    try testing.expectEqual(Decision.filtered, try t.forward(5, macOf(0x10), .{ .access_port = 7 }, 2, &buf));
    // An unknown MAC and a broadcast still flood the members; a core frame to a PE-bound MAC stays local_only.
    try testing.expectEqual(@as(usize, 2), (try t.forward(5, macOf(0x11), .{ .access_port = 7 }, 2, &buf)).flood.len);
    try testing.expectEqual(@as(usize, 2), (try t.forward(5, broadcast, .{ .access_port = 7 }, 2, &buf)).flood.len);
    _ = try t.learn(5, macOf(0x12), 2, 0);
    try testing.expectEqual(Decision.local_only, try t.forward(5, macOf(0x12), .{ .core = 2 }, 2, &buf));
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(5, macOf(0x12), .{ .access_port = 7 }, 2, &buf));
    // Ageing: an over-age port binding floods again; a static one never ages.
    try testing.expectEqual(@as(usize, 2), (try t.forward(5, macOf(0x10), .{ .access_port = 8 }, 500, &buf)).flood.len);
    try t.learnStaticPort(5, macOf(0x13), 9, 0);
    try testing.expectEqual(Decision{ .local_port = 9 }, try t.forward(5, macOf(0x13), .access, 100000, &buf));
    // A group source address is refused as for `learn`.
    try testing.expectError(error.InvalidSourceMac, t.learnPort(5, broadcast, 1, 0));
    try testing.expectError(error.UnknownIsid, t.learnPort(6, macOf(0x20), 1, 0));
}

test "local port: moves between ports and PEs are counted; the FDB iterator reports the location" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(5, 2);
    var buf: [16]PeId = undefined;
    _ = try t.learnPort(5, macOf(0x10), 7, 0);
    try testing.expectEqual(LearnOutcome.moved, try t.learnPort(5, macOf(0x10), 8, 1)); // port -> port
    try testing.expectEqual(LearnOutcome.moved, try t.learn(5, macOf(0x10), 2, 2)); // port -> PE
    try testing.expectEqual(@as(u8, 2), t.moveCount(5, macOf(0x10)));
    try testing.expectEqual(Decision{ .unicast = 2 }, try t.forward(5, macOf(0x10), .{ .access_port = 8 }, 3, &buf));
    _ = try t.learnPort(5, macOf(0x11), 4, 0);
    var seen_port = false;
    var seen_pe = false;
    var it = t.fdbIterator(5, 3);
    while (it.next()) |f| switch (f.location) {
        .port => |p| {
            seen_port = p == 4;
        },
        .pe => |pe| {
            seen_pe = pe == 2;
        },
    };
    try testing.expect(seen_port and seen_pe);
    // Quarantine floods a port-bound MAC like any other.
    var q = Table.init(testing.allocator, .{ .max_isids = 4, .max_pes_per_isid = 4, .max_macs_per_isid = 4, .aging_ticks = 100, .max_mac_moves = 2 });
    defer q.deinit();
    try q.addMember(1, 2);
    _ = try q.learnPort(1, macOf(0x30), 1, 0);
    _ = try q.learnPort(1, macOf(0x30), 2, 1);
    try testing.expectEqual(LearnOutcome.duplicate_detected, try q.learnPort(1, macOf(0x30), 1, 2));
    try testing.expectEqual(@as(usize, 1), (try q.forward(1, macOf(0x30), .access, 3, &buf)).flood.len);
}

test {
    std.testing.refAllDecls(@This());
}

test "SELF: default FDB memory footprint is documented in bytes, not just entry count" {
    // SPEC.md's "Deliberately generous defaults" section already documented
    // the entry-count product (4096 x 8192 FDB entries) as "large by
    // construction", but not what that costs in actual memory an operator
    // has to provision for -- an entry count alone under-communicates the
    // risk on an edge PE with a modest memory budget. This pins the byte
    // estimate SPEC.md/README.md now state, so a future `FdbEntry`/`Mac`
    // size change re-triggers a doc check here instead of the docs quietly
    // drifting stale (the pattern noted by the audit for the entry-count
    // number itself).
    const raw_bytes_per_entry = @sizeOf(Mac) + @sizeOf(FdbEntry);
    const default_options = Options{};
    const worst_case_entries = default_options.max_isids * default_options.max_macs_per_isid;
    const worst_case_bytes = worst_case_entries * raw_bytes_per_entry;
    // Lower bound: the map's own bookkeeping (a stored hash per entry, the
    // index, growth headroom) adds more on top, not less -- this is a floor,
    // and the documented figure says so.
    try testing.expect(worst_case_bytes >= 500 * 1024 * 1024); // ~500 MiB floor, matches SPEC.md
}

// ── fuzz: a random op stream over the whole public API (F6) ────────────────
//
// Wave-2 audit F6: `l2forward` has no `pub fn` taking `[]const u8`/`Reader`
// (build.zig's `checkFuzz` correctly does not obligate it — it is an FSM over
// already-typed `Isid`/`Mac`/`PeId`/`Time` values, not a wire decoder), so it
// is invisible to `scripts/fuzz-sweep.sh`'s target list. But those typed
// values are still attacker-influenced (a received frame's I-SID/MAC and the
// PE that claims to have sent it), and this is the module with the most
// interesting *state* — the cap/prune/quarantine/split-horizon interaction is
// exactly where a stateful fuzz harness earns its keep even without a byte
// decoder to drive. This harness synthesizes a random sequence of every
// mutating/reading operation from fuzzer bytes and checks, after every step,
// the three invariants a caller actually depends on: the caps never break,
// `deinit` never leaks (via `testing.allocator`), and a core-ingress frame
// never gets relayed back into the fabric (F1's whole point).
const FuzzOp = enum {
    learn,
    learn_static,
    forget,
    add_member,
    remove_member,
    add_isid,
    remove_isid,
    tick,
    forward_access,
    forward_core,
};

/// `testkit.fuzz`: `seedHex` for the op scripts and `Cursor` to read them.
///
/// ⚠ `check-fuzz-reach` called this target R1 because its first draw was
/// `smith.valueRangeAtMost(u16, 0, 300)`, and the consequence was total: a
/// ranged `Smith` draw reads eight octets as a little-endian u64 and returns
/// the range MINIMUM unless the whole word lands inside the range, and after
/// the first short read `Smith` discards the rest of the input. With no corpus
/// at all, the one input this harness ever ran was empty — so `n_ops` was **0**
/// and the loop body, i.e. the entire harness, never executed once. The caps it
/// claims to press on, the `CoreIngressWasRelayed` invariant that is "F1's whole
/// point", the quarantine interaction: none of it ran, ever.
///
/// The choices now come out of a `testkit.fuzz.Cursor` over one `smith.slice`
/// draw, so a seed is a readable op script and the fuzzer still drives every
/// choice under `--fuzz`, because it drives the slice.
const testkit = @import("testkit");
const seed = testkit.fuzz.seedHex;

/// Op scripts. Each op consumes five octets: op selector, I-SID index, PE index,
/// MAC index, and a time advance. A short script cycles rather than running out.
const op_seeds = [_][]const u8{
    // Fill one I-SID past every cap: four members and four MACs into I-SID 1,
    // then forward from the access side.
    seed("03" ++ "00" ++ "00" ++ "00" ++ "00" ++ "03" ++ "00" ++ "01" ++ "00" ++ "00" ++
        "03" ++ "00" ++ "02" ++ "00" ++ "00" ++ "03" ++ "00" ++ "03" ++ "00" ++ "00" ++
        "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "01" ++ "01" ++ "00" ++
        "00" ++ "00" ++ "02" ++ "02" ++ "00" ++ "00" ++ "00" ++ "03" ++ "03" ++ "00" ++
        "08" ++ "00" ++ "00" ++ "00" ++ "00" ++ "08" ++ "00" ++ "00" ++ "04" ++ "00"),
    // Four I-SIDs against `max_isids` = 3, then a core-ingress forward on each:
    // the split-horizon invariant, on a table that refused one of the adds.
    seed("05" ++ "00" ++ "00" ++ "00" ++ "00" ++ "05" ++ "01" ++ "00" ++ "00" ++ "00" ++
        "05" ++ "02" ++ "00" ++ "00" ++ "00" ++ "05" ++ "03" ++ "00" ++ "00" ++ "00" ++
        "03" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++
        "09" ++ "00" ++ "00" ++ "00" ++ "00" ++ "09" ++ "01" ++ "01" ++ "01" ++ "00" ++
        "09" ++ "02" ++ "02" ++ "02" ++ "00" ++ "09" ++ "03" ++ "03" ++ "04" ++ "00"),
    // The MAC-move / quarantine path: one MAC relearned from four different PEs
    // inside the move window, then forwarded.
    seed("03" ++ "00" ++ "00" ++ "00" ++ "00" ++ "03" ++ "00" ++ "01" ++ "00" ++ "00" ++
        "03" ++ "00" ++ "02" ++ "00" ++ "00" ++
        "00" ++ "00" ++ "00" ++ "00" ++ "01" ++ "00" ++ "00" ++ "01" ++ "00" ++ "01" ++
        "00" ++ "00" ++ "02" ++ "00" ++ "01" ++ "00" ++ "00" ++ "00" ++ "00" ++ "01" ++
        "00" ++ "00" ++ "01" ++ "00" ++ "01" ++ "08" ++ "00" ++ "00" ++ "00" ++ "01"),
    // Aging and removal: learn, advance time past `aging_ticks`, tick, then
    // remove the members and the I-SID under a forward.
    seed("03" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++
        "01" ++ "00" ++ "01" ++ "01" ++ "00" ++ "07" ++ "00" ++ "00" ++ "00" ++ "0A" ++
        "07" ++ "00" ++ "00" ++ "00" ++ "0A" ++ "07" ++ "00" ++ "00" ++ "00" ++ "0A" ++
        "02" ++ "00" ++ "00" ++ "00" ++ "00" ++ "04" ++ "00" ++ "00" ++ "00" ++ "00" ++
        "06" ++ "00" ++ "00" ++ "00" ++ "00" ++ "08" ++ "00" ++ "00" ++ "00" ++ "00"),
    // The degenerate script: every choice at its cursor minimum. This is
    // EXACTLY what the collapsed harness ran — kept so the "before" stays
    // executable rather than remembered.
    seed(""),
};

const fz = @import("fuzz_test.zig");
const OpsMark = fz.Marker(enum {
    learned,
    refreshed,
    moved,
    duplicate_detected,
    denied_duplicate,
    static_pinned,
    learn_refused,
    unicast,
    flood,
    local_only,
    cap_refused,
});

test "fuzz: a random op stream never breaks a cap, never leaks, and a core frame never relays" {
    try std.testing.fuzz({}, fuzzOpsSmith, .{ .corpus = &op_seeds });
}

test "fuzz driver: L2FORWARD_FUZZ (ops)" {
    try fz.fuzz_driver.run(fuzzOps, .{ .prefix = "L2FORWARD_FUZZ", .name = "l2forward-ops" });
}

test "fuzz harness: ops, 300 seeds, reaches every outcome" {
    try OpsMark.reach(fuzzOps, "l2forward-ops", 300);
}

fn fuzzOpsSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzOps(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzOps(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    // Every choice is a Cursor read, so under the driver's `Rng` a script of
    // random octets is as good as any.
    var script: [512 + 64]u8 = undefined;
    var at: usize = 0;
    // Structure-aware prelude (driver only): configure I-SID 1 and one member,
    // then relearn MAC 2 (the first unicast one in the pool) from alternating PEs a tick apart, which is how the
    // duplicate-MAC quarantine (RFC 7432 s.15) is reached; a random op stream
    // almost never relearns one (I-SID, MAC) pair often enough inside the
    // window. The rest of the script is random as before.
    if (S == fz.fuzz_driver.Rng and src.value(bool)) {
        const add_isid = [_]u8{ 5, 0, 0, 0, 0 };
        @memcpy(script[0..5], &add_isid);
        at = 5;
        for (0..src.valueRangeAtMost(u8, 4, 9)) |k| {
            const learn = [_]u8{ 0, 0, @intCast(k % 3), 1, 1 };
            @memcpy(script[at..][0..5], &learn);
            at += 5;
        }
    }
    const n: usize = src.slice(script[at .. at + 512][0..512]);
    var cur: testkit.fuzz.Cursor = .{ .bytes = script[0 .. at + n] };
    _ = try driveOpsWith(gpa, &cur);
}

/// The op stream itself, returned as the number of ops actually executed so a
/// guard can pin it. Shared with the corpus guard below, so the guard drives the
/// same code the harness does.
fn driveOps(cur: *testkit.fuzz.Cursor) !usize {
    return driveOpsWith(testing.allocator, cur);
}

fn driveOpsWith(gpa: std.mem.Allocator, cur: *testkit.fuzz.Cursor) !usize {
    // Small caps and a small pool of IDs so a bounded op stream actually
    // presses on `TooManyIsids`/`TooManyMembers`/`FdbFull`/quarantine, not
    // just the happy path.
    const opts: Options = .{
        .max_isids = 3,
        .max_pes_per_isid = 3,
        .max_macs_per_isid = 3,
        .aging_ticks = 20,
        .max_mac_moves = 3,
        .mac_move_window = 20,
    };
    var t = Table.init(gpa, opts);
    defer t.deinit();

    const isid_pool = [_]Isid{ 1, 2, 3, 4 }; // one more than max_isids
    const pe_pool = [_]PeId{ 10, 11, 12, 13, 14 };
    const mac_pool = [_]Mac{
        .{ 1, 1, 1, 1, 1, 1 },
        .{ 2, 2, 2, 2, 2, 2 },
        .{ 3, 3, 3, 3, 3, 3 },
        .{ 4, 4, 4, 4, 4, 4 },
        .{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, // broadcast — a BUM address
    };
    var out: [opts.max_pes_per_isid]PeId = undefined;
    var now: Time = 0;

    // One op per five script octets, capped at 300 as before. An empty script
    // yields zero ops, which is what the collapsed harness ran.
    const n_ops: usize = @min(cur.bytes.len / 5, 300);
    var executed: usize = 0;
    var i: usize = 0;
    while (i < n_ops) : (i += 1) {
        const op: FuzzOp = @fromBackingInt(@intCast(cur.ranged(0, @typeInfo(FuzzOp).@"enum".field_names.len - 1)));
        const isid = isid_pool[cur.ranged(0, isid_pool.len - 1)];
        const pe = pe_pool[cur.ranged(0, pe_pool.len - 1)];
        const mac = mac_pool[cur.ranged(0, mac_pool.len - 1)];
        now += cur.ranged(0, 10);
        executed += 1;

        switch (op) {
            .learn => {
                const before_lookup = t.lookup(isid, mac, now);
                if (t.learn(isid, mac, pe, now)) |outcome| {
                    // What each outcome promises about the binding afterwards.
                    switch (outcome) {
                        .learned, .refreshed, .moved => {
                            if (t.lookup(isid, mac, now) != pe) return error.LearnedBindingNotVisible;
                        },
                        .duplicate_detected, .denied_duplicate => {
                            if (t.lookup(isid, mac, now) != null) return error.QuarantinedMacStillResolves;
                        },
                        .static_pinned => {
                            if (t.lookup(isid, mac, now) != before_lookup) return error.PinnedBindingChanged;
                        },
                    }
                    switch (outcome) {
                        .learned => OpsMark.mark(.learned),
                        .refreshed => OpsMark.mark(.refreshed),
                        .moved => OpsMark.mark(.moved),
                        .duplicate_detected => OpsMark.mark(.duplicate_detected),
                        .denied_duplicate => OpsMark.mark(.denied_duplicate),
                        .static_pinned => OpsMark.mark(.static_pinned),
                    }
                } else |_| OpsMark.mark(.learn_refused);
            },
            .learn_static => t.learnStatic(isid, mac, pe, now) catch OpsMark.mark(.cap_refused),
            .forget => _ = t.forget(isid, mac),
            .add_member => t.addMember(isid, pe) catch OpsMark.mark(.cap_refused),
            .remove_member => t.removeMember(isid, pe),
            .add_isid => t.addIsid(isid) catch OpsMark.mark(.cap_refused),
            .remove_isid => _ = t.removeIsid(isid),
            .tick => t.tick(now),
            .forward_access => {
                const d = t.forward(isid, mac, .access, now, &out) catch continue;
                switch (d) {
                    .unicast => |dst| {
                        OpsMark.mark(.unicast);
                        if (t.lookup(isid, mac, now) != dst or !t.isMember(isid, dst) or isBumAddress(mac))
                            return error.UnicastNotTheLearnedMember;
                    },
                    .flood => |set| {
                        OpsMark.mark(.flood);
                        if (set.len != t.memberCount(isid)) return error.FloodSetNotAllMembers;
                        for (set, 0..) |m, k| {
                            if (!t.isMember(isid, m)) return error.FloodedToNonMember;
                            if (k > 0 and set[k - 1] >= m) return error.FloodSetNotAscending;
                        }
                        // A known, in-member unicast never floods.
                        if (!isBumAddress(mac)) if (t.lookup(isid, mac, now)) |dst| {
                            if (t.isMember(isid, dst)) return error.KnownUnicastFlooded;
                        };
                    },
                    .local_only, .local_port, .filtered => return error.AccessFrameLocalOnly,
                }
            },
            .forward_core => {
                // The invariant: a frame that arrived from the core is NEVER
                // relayed back into the fabric, on ANY table state this
                // random walk can reach — not just the hand-written scenarios
                // in the tests above. `local_only` carries an empty forward
                // set by construction (the module's fabric side is empty),
                // so this also structurally cannot contain `pe`.
                const decision = t.forward(isid, mac, .{ .core = pe }, now, &out) catch continue;
                if (decision != .local_only) return error.CoreIngressWasRelayed;
                OpsMark.mark(.local_only);
            },
        }

        // Caps hold after every mutating op, on every I-SID this run touched.
        if (t.isidCount() > opts.max_isids) return error.TooManyIsidsAdmitted;
        for (isid_pool) |check_isid| {
            if (t.memberCount(check_isid) > opts.max_pes_per_isid) return error.TooManyMembersAdmitted;
            if (t.fdbCount(check_isid) > opts.max_macs_per_isid) return error.FdbOverCap;
        }
    }
    return executed;
}

test "corpus: every op script actually runs its ops, and the totals are pinned" {
    // Two numbers, from the same `driveOps` the harness runs. `ops` is the
    // reach claim and the discriminating one at once: the collapsed harness
    // executed **zero** ops on the single empty input it ever ran, and returned
    // cleanly, so "the fuzz target passed" said nothing whatsoever about the
    // caps, the quarantine, or the core-ingress invariant. `scripts` pins that
    // every non-degenerate seed contributes.
    var ops: usize = 0;
    var scripts: usize = 0;
    for (op_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [256]u8 = undefined;
        const n: usize = smith.slice(&script);
        var cur: testkit.fuzz.Cursor = .{ .bytes = script[0..n] };
        const executed = try driveOps(&cur);
        ops += executed;
        if (executed != 0) scripts += 1;
    }
    try testing.expectEqual(@as(usize, 39), ops);
    try testing.expectEqual(op_seeds.len - 1, scripts); // the degenerate script is deliberate

    // The "before", executable rather than written in a comment.
    var empty: testkit.fuzz.Cursor = .{ .bytes = "" };
    try testing.expectEqual(@as(usize, 0), try driveOps(&empty));
}

test "external anchor: our MAC-move defaults are RFC 7432 §15.1's stated N and M" {
    // Not a style assertion. Every duplicate-MAC test below configures its own
    // small N so it can trip the limit in a few calls, which leaves the shipped
    // defaults pinned by nothing: raising `max_mac_moves` to 255 keeps the whole
    // suite green while making the hijack refusal practically unreachable.
    // RFC 7432 §15.1 states M = 180 and N = 5; those are the numbers a reader of
    // the doc comment above is entitled to get.
    const d: Options = .{};
    try testing.expectEqual(@as(u8, 5), d.max_mac_moves);
    try testing.expectEqual(@as(Time, 180), d.mac_move_window);
}

test "learnStats counts every learn outcome and refusal" {
    var t = Table.init(testing.allocator, .{ .max_mac_moves = 2, .mac_move_window = 100, .max_macs_per_isid = 1 });
    defer t.deinit();
    try t.addIsid(1);
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, macOf(1), 2, 0));
    try testing.expectEqual(LearnOutcome.refreshed, try t.learn(1, macOf(1), 2, 1));
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, macOf(1), 3, 2));
    try testing.expectEqual(LearnOutcome.duplicate_detected, try t.learn(1, macOf(1), 2, 3));
    try testing.expectEqual(LearnOutcome.denied_duplicate, try t.learn(1, macOf(1), 3, 4));
    try testing.expectError(error.FdbFull, t.learn(1, macOf(2), 2, 5));
    try testing.expectError(error.UnknownIsid, t.learn(9, macOf(1), 2, 5));
    try testing.expectError(error.InvalidSourceMac, t.learn(1, .{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, 2, 5));

    const s = t.learnStats();
    try testing.expectEqual(@as(u64, 1), s.count(.learned));
    try testing.expectEqual(@as(u64, 1), s.count(.refreshed));
    try testing.expectEqual(@as(u64, 1), s.count(.moved));
    try testing.expectEqual(@as(u64, 1), s.count(.duplicate_detected));
    try testing.expectEqual(@as(u64, 1), s.count(.denied_duplicate));
    try testing.expectEqual(@as(u64, 0), s.count(.static_pinned));
    try testing.expectEqual(@as(u64, 1), s.fdb_full);
    try testing.expectEqual(@as(u64, 1), s.unknown_isid);
    try testing.expectEqual(@as(u64, 1), s.invalid_source_mac);
    t.resetLearnStats();
    try testing.expectEqual(@as(u64, 0), t.learnStats().count(.learned));
}

// ── whole-module mutation audit 2026-11-17: boundary and edge cases ──────────

test "address predicates read every octet, not the first one" {
    try testing.expect(!isBroadcast(.{ 0xFF, 0, 0, 0, 0, 0 }));
    try testing.expect(!isBroadcast(.{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE }));
    try testing.expect(!isZeroMac(.{ 0, 0, 0, 0, 0, 1 }));
    try testing.expect(!isZeroMac(.{ 0, 0x80, 0, 0, 0, 0 }));
    try testing.expect(isZeroMac(.{ 0, 0, 0, 0, 0, 0 }));
}

test "max_mac_moves = 0: the very first move is refused and quarantines (documented)" {
    var t = Table.init(testing.allocator, .{ .max_mac_moves = 0, .mac_move_window = 100 });
    defer t.deinit();
    try t.addIsid(1);
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, macOf(1), 2, 0));
    try testing.expectEqual(LearnOutcome.duplicate_detected, try t.learn(1, macOf(1), 3, 1));
    try testing.expect(t.isQuarantined(1, macOf(1)));
}

fn addMemberUnderFailure(a: std.mem.Allocator) !void {
    var t = Table.init(a, .{});
    defer t.deinit();
    t.addMember(1, 2) catch |err| {
        try testing.expectEqual(@as(usize, 0), t.isids.count());
        return err;
    };
    try testing.expectEqual(@as(usize, 1), t.memberCount(1));
}

test "addMember that fails leaves no I-SID it created" {
    try testing.checkAllAllocationFailures(testing.allocator, addMemberUnderFailure, .{});

    var none = Table.init(testing.allocator, .{ .max_pes_per_isid = 0 });
    defer none.deinit();
    try testing.expectError(error.TooManyMembers, none.addMember(1, 2));
    try testing.expectEqual(@as(usize, 0), none.isids.count());
    // One that was there before stays.
    try none.addIsid(1);
    try testing.expectError(error.TooManyMembers, none.addMember(1, 2));
    try testing.expectEqual(@as(usize, 1), none.isids.count());
}

test "removeMember and tick remove every entry without allocating, over several batches" {
    var fa = testing.FailingAllocator.init(testing.allocator, .{});
    var t = Table.init(fa.allocator(), .{ .max_macs_per_isid = 1000, .aging_ticks = 10 });
    defer t.deinit();
    try t.addMember(1, 2);
    try t.addMember(1, 3);
    var i: u16 = 0;
    while (i < 600) : (i += 1) {
        const mac: Mac = .{ 0x02, 0, 0, 0, @intCast(i >> 8), @truncate(i) };
        _ = try t.learn(1, mac, if (i % 2 == 0) 2 else 3, 0);
    }
    fa.fail_index = fa.alloc_index;
    fa.resize_fail_index = fa.resize_index;
    t.removeMember(1, 2);
    try testing.expectEqual(@as(usize, 300), t.fdbCount(1));
    t.tick(100);
    try testing.expectEqual(@as(usize, 0), t.fdbCount(1));
}

test "learn counts an allocator failure and reports it" {
    var fa = testing.FailingAllocator.init(testing.allocator, .{});
    var t = Table.init(fa.allocator(), .{});
    defer t.deinit();
    try t.addIsid(1);
    fa.fail_index = fa.alloc_index; // the next allocation (the FDB insert) fails
    try testing.expectError(error.OutOfMemory, t.learn(1, macOf(1), 2, 0));
    try testing.expectEqual(@as(u64, 1), t.learnStats().out_of_memory);
    try testing.expectEqual(@as(usize, 0), t.fdbCount(1));
}

test "forget on an unknown I-SID is false; learnStatic over an existing MAC at the cap succeeds" {
    var t = testTable(); // max_macs_per_isid = 8
    defer t.deinit();
    try testing.expect(!t.forget(99, macOf(1)));
    try t.addIsid(1);
    var i: u8 = 1;
    while (i <= 8) : (i += 1) _ = try t.learn(1, macOf(i), 2, 0);
    try testing.expectEqual(@as(usize, 8), t.fdbCount(1));
    // a new MAC is refused at the cap, but pinning one that is already present
    // is an overwrite, not an insert, so it must not hit FdbFull
    try testing.expectError(error.FdbFull, t.learnStatic(1, macOf(9), 3, 0));
    try t.learnStatic(1, macOf(3), 7, 0);
    try testing.expectEqual(@as(usize, 8), t.fdbCount(1));
    try testing.expectEqual(@as(?PeId, 7), t.lookup(1, macOf(3), 1_000_000)); // static: never ages
    try testing.expect(t.forget(1, macOf(3)));
}

test "a move at a clock earlier than the window start stays inside the window (no underflow)" {
    var t = Table.init(testing.allocator, .{ .max_mac_moves = 5, .mac_move_window = 100 });
    defer t.deinit();
    try t.addIsid(1);
    try testing.expectEqual(LearnOutcome.learned, try t.learn(1, macOf(1), 2, 0));
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, macOf(1), 3, 500)); // window starts at 500
    try testing.expectEqual(LearnOutcome.moved, try t.learn(1, macOf(1), 2, 100)); // clock went back
    try testing.expectEqual(@as(u8, 2), t.moveCount(1, macOf(1)));
}

test "mutation 2026-11-25: removeMember purges only the PE-bound MACs and keeps the port-bound ones" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(5, 2);
    try t.addMember(5, 3);
    var buf: [16]PeId = undefined;
    _ = try t.learnPort(5, macOf(0x10), 2, 0); // port number 2 equals the PE id 2 on purpose
    _ = try t.learn(5, macOf(0x11), 2, 0);
    _ = try t.learn(5, macOf(0x12), 3, 0);
    t.removeMember(5, 2);
    try testing.expectEqual(@as(?Location, .{ .port = 2 }), t.lookupLocation(5, macOf(0x10), 1));
    try testing.expectEqual(@as(?Location, null), t.lookupLocation(5, macOf(0x11), 1));
    try testing.expectEqual(@as(?Location, .{ .pe = 3 }), t.lookupLocation(5, macOf(0x12), 1));
    try testing.expectEqual(Decision{ .local_port = 2 }, try t.forward(5, macOf(0x10), .access, 1, &buf));
}

test "mutation 2026-11-25: a core frame to a group address stays local_only even if the FDB holds a port entry for it" {
    var t = testTable();
    defer t.deinit();
    try t.addMember(5, 2);
    var buf: [16]PeId = undefined;
    // `learn` refuses a group source, but `learnStaticPort` pins whatever the operator gives it.
    try t.learnStaticPort(5, broadcast, 9, 0);
    try testing.expectEqual(Decision.local_only, try t.forward(5, broadcast, .{ .core = 2 }, 1, &buf));
    try testing.expectEqual(@as(usize, 1), (try t.forward(5, broadcast, .access, 1, &buf)).flood.len);
}
