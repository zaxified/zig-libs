// SPDX-License-Identifier: MIT

//! The IS-IS link-state database for ONE level (ISO/IEC 10589 §7.3): a store
//! keyed by LSP-ID, the update process (`insert` → newer-comparison → SRM/SSN
//! flooding flags), time-injected aging + `MaxAge`/`ZeroAgeLifetime` purge, and
//! the CSNP/PSNP database-synchronisation reconcile. Pure and single-owner: no
//! threads, no owned timers, no sockets — the caller supplies `now` and drives
//! all I/O. Builds on the sibling `isis` codec for LSP + LSP-Entries wire bytes;
//! the flooding transmit loop and SPF are later consumers of the flags this
//! maintains.
//!
//! The newer-LSP comparison itself lives in `compare.zig` (the correctness
//! core). This file owns the store, the flag sets, aging, and SNP handling.
//!
//! ## Time-injection contract
//! Identical convention to the sibling `isis-adj` FSM: the store never reads a
//! wall clock. Every entry point that cares about time takes a caller-supplied
//! monotonic `now: Time` (abstract ticks in the caller's own unit); a stored
//! LSP's Remaining Lifetime is *derived* from the `now` at which it was set, so
//! aging is a comparison, never an owned countdown. Given the same `(ops, now)`
//! stream the database and its flag state are fully deterministic.
//!
//! ## Capacity / DoS bound
//! The store never grows without limit. A new distinct LSP-ID is admitted only
//! while `count() < capacity`; past that, `insert` returns `error.DatabaseFull`
//! (the store is left unchanged) rather than evicting a valid link-state record.
//! An adversary flooding distinct LSP-IDs is therefore bounded by `capacity`.
//! (ISO's LSPDBOverload response is `Lsdb.isOverloaded`, which `generate.zig`
//! turns into the overload bit of our own LSP.)

const std = @import("std");
const isis = @import("isis");
const compare_mod = @import("compare.zig");

pub const Ordering = compare_mod.Ordering;
pub const LspVersion = compare_mod.LspVersion;
pub const compare = compare_mod.compare;

/// A caller-supplied monotonic timestamp — abstract ticks in the caller's own
/// unit (same convention as `isis-adj`). Lifetimes/thresholds are in that same
/// unit.
pub const Time = u64;

/// An 8-octet LSP-ID: system-id (6) + pseudonode-id (1) + LSP-number (1).
pub const LspId = [8]u8;

/// The ceiling on the number of circuits (interfaces) a store tracks SRM/SSN
/// flags for: 255, the most a one-octet circuit index can name (ISO/IEC 10589
/// §7.2.8.1 Local Circuit ID is one octet, 0 reserved). An interface index is
/// a `u8 < interface_count <= max_interfaces`. The per-circuit flag queues are
/// allocated on first use, so a store with 4 circuits pays for 4.
pub const max_interfaces: u8 = 255;

/// The per-interface flag bitset (SRM or SSN), one bit per circuit index.
pub const InterfaceSet = std.bit_set.IntegerBitSet(256);

/// ISO 10589 default `ZeroAgeLifetime` (60 s in the reference unit): how long a
/// purged (zero-lifetime) header is retained so the purge floods before removal.
pub const default_zero_age_lifetime: u16 = 60;

/// Default capacity — the DoS bound on distinct stored LSPs. Modest by default;
/// a real deployment sizes it to the fabric.
pub const default_capacity: usize = 4096;

/// Default self-refresh threshold: when a self-originated LSP's Remaining
/// Lifetime falls to/below this, `tick` flags it for refresh rather than letting
/// it expire. ISO's relationship is refresh (`maximumLSPGenerationInterval`,
/// ~900 s) well before `MaxAge` (~1200 s); 300 is the corresponding headroom.
pub const default_refresh_threshold: u16 = 300;

/// How long a request placeholder (see `Config.request_timeout`) is retained
/// before `tick` drops it. ISO 10589's `completeSNPInterval` default is 10 s, so
/// 60 covers several CSNP retries of a genuinely-slow neighbour while still
/// bounding how long a fabricated SNP entry can occupy the request budget.
pub const default_request_timeout: u16 = 60;

/// The top of ISO/IEC 10589's LSP sequence space. The space is the **linear**
/// range `[1, 2^32-1]` (§7.3.16.1 — there is no wrap-around); a system that
/// would need to exceed it must purge the LSP and wait `MaxAge` before
/// restarting at 1. See `Lsdb.insert`'s `error.SequenceExhausted`.
pub const max_sequence_number: u32 = 0xFFFF_FFFF;

/// Static per-database configuration. Immutable for the life of the `Lsdb`.
pub const Config = struct {
    /// Our own 6-octet system id. An LSP whose LSP-ID begins with these six
    /// octets is *self-originated* — aged toward refresh, never purged by aging.
    local_system_id: [6]u8,
    /// How many circuits this store maintains flooding flags for
    /// (`<= max_interfaces`). Bounds the SRM/SSN "set on all" loops.
    interface_count: u8 = 4,
    /// The set of circuits that are **broadcast** (LAN). On these, receipt of an
    /// LSP is *not* acknowledged with an SSN/PSNP (the DIS's periodic CSNP does
    /// the sync); on point-to-point circuits (the default — empty set) it is.
    /// This is the only ISO LAN-vs-P2P distinction the flag matrix needs.
    broadcast_interfaces: InterfaceSet = InterfaceSet.empty,
    /// The DoS bound on distinct stored LSPs (see the file-level Capacity note).
    capacity: usize = default_capacity,
    /// `ZeroAgeLifetime`: purge-hold duration, in `Time` units.
    zero_age_lifetime: u16 = default_zero_age_lifetime,
    /// Self-originated refresh threshold, in `Time` units.
    refresh_threshold: u16 = default_refresh_threshold,
    /// The sub-budget, inside `capacity`, for **request placeholders** — the
    /// zero-sequence stubs `reconcileCsnp`/`reconcilePsnp` create for LSPs a
    /// neighbour advertised that we lack. `null` ⇒ `max(1, capacity / 4)`.
    /// Placeholders are created from unauthenticated SNP bytes, so they are
    /// budgeted *separately* from real LSPs: an SNP listing fabricated LSP-IDs
    /// can consume at most this many entries and can therefore never deny
    /// admission to a genuine LSP. See `requestBudget`.
    request_capacity: ?usize = null,
    /// How long, in `Time` units, a request placeholder is retained before
    /// `tick` drops it (the next CSNP re-creates it if the LSP is still wanted).
    /// Without this a placeholder for an LSP that never arrives is immortal.
    request_timeout: u16 = default_request_timeout,
    /// LSP and SNP authentication (TLV #10; RFC 5304 / RFC 5310): this
    /// level's keys — the "Area Authentication string" for a Level 1 database,
    /// the domain one for Level 2 (RFC 5310 §3.2; one `Lsdb` holds one level).
    /// Empty (the default): nothing is checked, byte-for-byte the behaviour
    /// before this field existed. Non-empty:
    /// - `insert` refuses a **received** LSP (`arrival_iface != null`) without
    ///   a #10 (`error.AuthMissing`) or one that verifies against none of
    ///   these keys (`error.AuthFailed`), before anything else; a received
    ///   purge must also carry only TLVs allowed in a purge (`error.InvalidPurge`,
    ///   RFC 5304 §2 as updated by RFC 6233). A local origination is not
    ///   checked (the store is the generator's sink, as for the checksum).
    /// - a purge is retained WITH its TLVs (it carries the #10 every
    ///   authenticated peer requires), and a purge this store makes by aging
    ///   is signed with `auth_keys[0]` (RFC 5304 §2: "MUST remove the body of
    ///   the LSP and add the authentication TLV").
    /// - `reconcileCsnpBytes` / `reconcilePsnpBytes` verify an SNP the same
    ///   way before reconciling it (holo-isis validates every SNP when a key
    ///   is set). `reconcileCsnp`/`reconcilePsnp` take an already-decoded SNP
    ///   and check nothing.
    /// Several keys allow a rollover (each verifies, the first signs).
    /// Borrowed: the slice and every `secret` must outlive the `Lsdb`, and
    /// the caller wipes the secrets (`isis.auth.Key`).
    auth_keys: []const isis.auth.Key = &.{},
    /// Whether CSNP/PSNP take part in authentication when `auth_keys` is set
    /// (default `true`: holo-isis, Junos and IOS sign and verify SNPs with the
    /// LSP keys). `false`: SNPs are neither signed nor verified — FRR isisd's
    /// default (SNP authentication is opt-in there) and Junos
    /// `no-csnp-authentication` / `no-psnp-authentication` — so
    /// `reconcileCsnpBytes` / `reconcilePsnpBytes` accept an unsigned SNP (a
    /// signed one is accepted unchecked) and a sender that builds SNPs for
    /// this level must leave out the #10. LSPs are unaffected. Ignored
    /// without `auth_keys`.
    auth_snp: bool = true,
    /// RFC 7987 minimum remaining lifetime: when non-zero, a received LSP
    /// of another system that is stored (newer, or new) with a Remaining
    /// Lifetime below this value is stored with this value instead (RFC 7987
    /// §2 action vi: "If the Remaining Lifetime of the new LSP is less than
    /// MaxAge, it is set to MaxAge"), so a lifetime corrupted in flight can
    /// not age the LSP out before its originator's refresh. RFC 7987 §3.1:
    /// the value must be at least the locally configured MaxAge (1200 in
    /// ISO/IEC 10589). `0` (the default) switches the rule off. Purges and
    /// the system's own LSPs are never raised. The PDU copy the store keeps
    /// gets the raised lifetime too (it is outside the checksum and the
    /// authentication digest).
    lifetime_floor: u16 = 0,
    /// RFC 6232 Purge Originator Identification: add a #13 TLV carrying this
    /// system's id to a purge this store makes by aging an LSP out
    /// (RFC 6232 §3: a system that generates a purge SHOULD include it).
    /// Off by default, as in holo-isis, where it is an option. A purge
    /// received from a neighbour is stored as it came and is not given a #13
    /// naming the neighbour: the store does not know the neighbour's system
    /// id, and the flooding layer re-sends the stored bytes unchanged.
    purge_originator: bool = false,
    /// ISO/IEC 10589 §7.3.19 LSPDBOverload: `insert` of a new LSP-ID that
    /// does not fit (`error.DatabaseFull`) puts the store in the overloaded
    /// state, readable with `Lsdb.isOverloaded`, which the LSP generator
    /// turns into the overload bit of its LSP 0. `false` keeps the state
    /// permanently clear (the error is still returned).
    lspdb_overload: bool = true,
    /// How long, in `Time` units, the store must have stayed below `capacity`
    /// before `tick` clears the overloaded state again. Any `DatabaseFull`
    /// during the wait restarts it. ISO/IEC 10589 §7.3.19 leaves the wait to
    /// the implementation; a minute covers several CSNP rounds.
    overload_recovery: u16 = 60,
};

/// TLV codes a purge may carry when authentication is in use: Authentication
/// (#10), Purge Originator Identification (#13, RFC 6232) and Dynamic
/// Hostname (#137). RFC 5304 §2: "ISes MUST NOT accept purges that contain
/// TLVs other than the authentication TLV"; RFC 6233 §3 replaces that with
/// the IANA registry's "Purge" column, which marks exactly these three
/// (holo-isis `valid_purge_tlvs` accepts the same set).
pub const purge_allowed_tlvs = [_]u8{ isis.auth.tlv_code, purge_originator_tlv, isis.tlvs.code.dynamic_hostname };

/// TLV 13, Purge Originator Identification (RFC 6232).
const purge_originator_tlv: u8 = 13;

pub const InsertError = error{
    /// The store is at `capacity` and this is a new distinct LSP-ID.
    DatabaseFull,
    /// ISO/IEC 10589 §7.3.16.1 sequence exhaustion: a **locally originated**
    /// LSP was offered at `max_sequence_number`. Originating there would leave
    /// the LSP impossible to supersede, so the store refuses it; the owner must
    /// purge the LSP and wait `MaxAge` before restarting at sequence 1.
    SequenceExhausted,
    /// ISO/IEC 10589 §7.3.14.2 e): an LSP **received from a circuit** whose ISO
    /// Fletcher checksum does not check out. The standard's `corruptedLSPReceived`
    /// circuit event; the PDU is discarded and the store is left unchanged. Also
    /// returned for a live LSP carrying a zero checksum (RFC 3719 §7). See
    /// `insert`'s "§7.3.14.2 receive validation" note.
    CorruptedLsp,
    /// `Config.auth_keys` is set and a received LSP carries no Authentication
    /// TLV (#10). Discarded, store unchanged (RFC 5304 §2: "MUST NOT accept
    /// unauthenticated purges"; holo-isis `AuthTypeMismatch`).
    AuthMissing,
    /// `Config.auth_keys` is set and a received LSP's #10 does not verify:
    /// wrong digest or password, no key for its type or (RFC 5310) Key ID,
    /// an unknown authentication type, a malformed #10, or a TLV stream that
    /// breaks before #10 is found. Discarded, store unchanged (RFC 5304 §2,
    /// RFC 5310 §3.5).
    AuthFailed,
    /// `Config.auth_keys` is set and a received purge carries a TLV outside
    /// `purge_allowed_tlvs` (RFC 5304 §2 / RFC 6233), or a TLV stream that
    /// does not walk. Discarded, store unchanged.
    InvalidPurge,
} || std.mem.Allocator.Error || isis.pdu.DecodeError;

/// What `reconcileCsnpBytes` / `reconcilePsnpBytes` can refuse.
pub const SnpError = error{
    /// See `InsertError.AuthMissing`.
    AuthMissing,
    /// See `InsertError.AuthFailed`.
    AuthFailed,
} || isis.pdu.DecodeError;

/// The outcome of an `insert`.
pub const InsertResult = struct {
    /// How the incoming LSP compared to the stored copy (or `.newer` for a
    /// brand-new one). A purge received for an unknown LSP — which is ignored,
    /// see `insert` — reports `.same` with `stored = false`.
    ordering: Ordering,
    /// Whether the incoming LSP was stored (a strictly newer copy, or new).
    stored: bool,
    lsp_id: LspId,
    /// Non-`null` when a **received** LSP carried our own system-id and would
    /// otherwise have been accepted (ISO/IEC 10589 §7.3.16.1 own-LSP rule): the
    /// challenger's sequence number. Nothing was stored. The owner must
    /// re-originate that LSP at `self_challenge + 1` (or purge it, if it is no
    /// longer relevant) — this is the receive-side counterpart of
    /// `refresh_pending`, which only fires on natural aging.
    self_challenge: ?u32 = null,
};

/// What one `tick` changed, in counts (the per-LSP effects are recorded on the
/// entries themselves — read them via the flag queries and `entriesNeedingRefresh`).
pub const AgeReport = struct {
    /// Entries whose Remaining Lifetime reached zero this tick and entered the
    /// purge hold (their SRM was set on every interface to flood the purge).
    entered_purge: usize = 0,
    /// Purge-hold entries whose `ZeroAgeLifetime` elapsed and were removed.
    removed: usize = 0,
    /// Self-originated entries newly flagged for refresh this tick.
    refresh_flagged: usize = 0,
    /// Request placeholders whose `Config.request_timeout` elapsed without the
    /// requested LSP ever arriving, and which were dropped this tick.
    requests_expired: usize = 0,
    /// The LSPDBOverload state ended this tick (`Lsdb.isOverloaded` is now
    /// false): the LSP generator clears the overload bit it set.
    overload_cleared: bool = false,
};

/// A read-only view of a stored entry, aged to the `now` passed to the query.
pub const EntryView = struct {
    lsp_id: LspId,
    sequence_number: u32,
    /// Remaining Lifetime aged down to `now` (0 for a purge or a request
    /// placeholder).
    remaining_lifetime: u16,
    checksum: u16,
    flags: isis.pdu.LspFlags,
    self_originated: bool,
    /// In the `ZeroAgeLifetime` purge hold (a zero-lifetime header awaiting
    /// removal).
    is_purge: bool,
    /// A zero-sequence placeholder created to *request* an LSP a neighbour's SNP
    /// advertised that we lack; carries no PDU bytes yet.
    is_request: bool,
    /// The highest sequence number a **peer** has claimed for this
    /// self-originated LSP-ID (ISO/IEC 10589 §7.3.16.1 own-LSP rule). `0` when
    /// unchallenged. The owner must re-originate above this value.
    challenge_sequence: u32,
    /// The owned raw PDU bytes (empty for a request placeholder). Valid until
    /// this LSP is replaced, removed, or the store is deinit'd.
    ///
    /// **For a purge (`is_purge`) these are the LSP header alone** — ISO/IEC
    /// 10589 §7.3.16.4 b). Whatever TLV body the zero-lifetime PDU arrived with
    /// is not retained and is therefore not observable by any reader, and not
    /// re-flooded: `isis.Lsp.decode(bytes).tlv_bytes` is empty and
    /// `pdu_length == isis.pdu.lsp_fixed_len`. See `Lsdb.retainHeaderOnly`.
    /// With `Config.auth_keys` set, a purge keeps its (verified) TLVs — only
    /// #10, #13 and #137 can be there — and an aged one carries our own
    /// signed #10 (`Lsdb.retainSignedPurge`).
    bytes: []const u8,
};

/// One stored LSP. Owns its PDU bytes (copied on insert). Remaining Lifetime is
/// derived: `remainingLifetime(now)` ages `initial_lifetime` down from `set_now`.
const Entry = struct {
    sequence_number: u32,
    /// The Remaining Lifetime value captured when this copy was set.
    initial_lifetime: u16,
    checksum: u16,
    flags: isis.pdu.LspFlags,
    /// The `now` at which this copy was set — the anchor age is derived from.
    set_now: Time,
    /// Once the LSP is a purge (received with, or aged to, zero lifetime), the
    /// `now` at/after which it is removed from the database. `null` while active.
    purge_deadline: ?Time,
    self_originated: bool,
    /// Set by `tick` when a self-originated LSP nears expiry; cleared when the
    /// owner re-inserts a fresher copy.
    refresh_pending: bool,
    /// A zero-sequence request placeholder (no PDU bytes) created from an SNP for
    /// an LSP we lack. Skipped by aging; dropped by `tick` once
    /// `Config.request_timeout` elapses (`set_now` is the creation instant);
    /// replaced when the real LSP arrives.
    is_request: bool,
    /// The highest sequence number a peer has claimed for this self-originated
    /// LSP-ID; `0` when unchallenged. Set by `insert`'s §7.3.16.1 own-LSP rule,
    /// cleared when the owner re-originates.
    challenge_seq: u32,
    /// Transient mark used by the CSNP completeness sweep — do not read outside a
    /// single `reconcileCsnp` call.
    snp_seen: bool,
    /// Owned raw PDU bytes (the LSP as `[0..pdu_length]`); empty for a request
    /// placeholder.
    bytes: []u8,
    /// SRM ("must be flooded out these circuits") and SSN ("a PSNP entry must
    /// be sent out these circuits") are **not** stored here. They live
    /// exclusively in `Lsdb.srm_queue`/`ssn_queue` — see the note there for
    /// why keeping a second, per-entry copy of the same fact was the bug.
    fn remainingLifetime(e: *const Entry, now: Time) u16 {
        if (e.purge_deadline != null or e.is_request) return 0;
        const elapsed: Time = if (now > e.set_now) now - e.set_now else 0;
        if (elapsed >= e.initial_lifetime) return 0;
        return e.initial_lifetime - @as(u16, @intCast(elapsed));
    }

    fn versionAt(e: *const Entry, now: Time) LspVersion {
        return .{
            .sequence_number = e.sequence_number,
            .remaining_lifetime = e.remainingLifetime(now),
            .checksum = e.checksum,
        };
    }
};

const EntryMap = std.AutoHashMapUnmanaged(LspId, Entry);

/// A per-interface flooding-flag queue: the *set* of LSP-IDs currently
/// flagged (SRM or SSN) on one circuit, in the order they were flagged. Dense
/// (`.keys()` is a contiguous slice), O(1) amortized insert/remove/contains
/// (`std.AutoArrayHashMapUnmanaged`) — this is what makes `srmIterator` /
/// `ssnIterator` / `interfacesWithSrm` O(#queued) / O(interface_count)
/// instead of a full-database scan. See `Lsdb.srm_queue`/`ssn_queue`.
const FlagQueue = std.AutoArrayHashMapUnmanaged(LspId, void);

/// The per-circuit queues of one flag kind (SRM or SSN), indexed by circuit.
/// The list grows on the first `put` for a circuit, so a store pays only for
/// the circuits that were ever flagged; an index past the end reads as empty.
const FlagQueues = struct {
    list: std.ArrayList(FlagQueue) = .empty,

    fn deinit(self: *FlagQueues, alloc: std.mem.Allocator) void {
        for (self.list.items) |*q| q.deinit(alloc);
        self.list.deinit(alloc);
    }

    /// Best-effort under allocator failure, as `Lsdb.queueSrm` documents.
    fn put(self: *FlagQueues, alloc: std.mem.Allocator, iface: u8, id: LspId) void {
        while (self.list.items.len <= iface) self.list.append(alloc, .empty) catch return;
        self.list.items[iface].put(alloc, id, {}) catch {};
    }

    fn remove(self: *FlagQueues, iface: u8, id: LspId) void {
        if (iface < self.list.items.len) _ = self.list.items[iface].swapRemove(id);
    }

    fn contains(self: *const FlagQueues, iface: u8, id: LspId) bool {
        return iface < self.list.items.len and self.list.items[iface].contains(id);
    }

    fn len(self: *const FlagQueues, iface: u8) usize {
        return if (iface < self.list.items.len) self.list.items[iface].count() else 0;
    }

    fn keys(self: *const FlagQueues, iface: u8) []const LspId {
        return if (iface < self.list.items.len) self.list.items[iface].keys() else &.{};
    }
};

/// The link-state database. Single-owner: one caller/loop drives it; it holds no
/// shared state and takes a lock nowhere.
pub const Lsdb = struct {
    alloc: std.mem.Allocator,
    cfg: Config,
    map: EntryMap = .empty,
    /// How many entries in `map` are request placeholders — the quantity the
    /// separate request budget is enforced against (kept incrementally so
    /// `requestMissing` stays O(1); an SNP with `n` entries must not cost O(n²)).
    request_count: usize = 0,
    /// Scratch buffer for `tick`'s removal pass — retained across calls so a
    /// steady-state tick allocates nothing once it has warmed up to the
    /// high-water mark of entries removed in one tick.
    tick_victims: std.ArrayList(LspId) = .empty,
    /// ISO/IEC 10589 §7.3.19 LSPDBOverload state, see `isOverloaded`.
    overloaded: bool = false,
    /// While overloaded and below capacity: when `tick` may clear the state.
    overload_clear_at: ?Time = null,
    /// The SRM/SSN flooding-flag queues, one per circuit — the **sole**
    /// record of which LSP-IDs are flagged on which interface (audit F7). The
    /// previous shape stored an `InterfaceSet` bitset *per Entry* and
    /// answered `srmIterator`/`ssnIterator`/`interfacesWithSrm` by scanning
    /// every entry in the database checking that bitset, i.e. O(n) — or
    /// O(n·I) for one flooding pass over `I` circuits — even when nothing at
    /// all was queued. Reference implementations (FRR's `isis_circuit`
    /// `lsp_queue`) keep a per-circuit send queue instead; this is that queue.
    ///
    /// There is deliberately **no** per-Entry bitset alongside this. Two
    /// representations of the same fact (a bit AND a queue entry) can only be
    /// kept in agreement by remembering to update both at every one of the
    /// dozen SRM/SSN mutation sites in this file — exactly the class of bug
    /// this finding was filed to prevent, not fix once and re-risk. With the
    /// queue as the only representation there is nothing for it to disagree
    /// with: `srmSet`/`ssnSet` (single-entry, all-interfaces) and
    /// `interfacesWithSrm` (all-entries, single-fact) are both *derived* from
    /// these queues on demand, not read from a second copy. See the
    /// `"a removed entry's SRM/SSN queue membership does not survive it"`
    /// test for the failure mode this closes: an entry removed from `map`
    /// without also being removed from every queue it was flagged in would
    /// leak a phantom "something queued" signal on `interfacesWithSrm`
    /// forever (the entry itself was never observable this way, since
    /// `FlagIterator` cross-checks against `map` — but the *union* query
    /// was not, before that test).
    srm_queue: FlagQueues = .{},
    /// SSN counterpart of `srm_queue`. See there.
    ssn_queue: FlagQueues = .{},

    pub fn init(alloc: std.mem.Allocator, cfg: Config) Lsdb {
        std.debug.assert(cfg.interface_count <= max_interfaces);
        return .{ .alloc = alloc, .cfg = cfg };
    }

    pub fn deinit(self: *Lsdb) void {
        var it = self.map.iterator();
        while (it.next()) |kv| {
            if (kv.value_ptr.bytes.len > 0) self.alloc.free(kv.value_ptr.bytes);
        }
        self.map.deinit(self.alloc);
        self.tick_victims.deinit(self.alloc);
        self.srm_queue.deinit(self.alloc);
        self.ssn_queue.deinit(self.alloc);
    }

    /// Number of stored LSP-IDs (includes request placeholders).
    pub fn count(self: *const Lsdb) usize {
        return self.map.count();
    }

    // ── the update process (ISO 10589 §7.3.15) ──────────────────────────────

    /// Apply a received (or locally generated) LSP. `bytes` is decoded with the
    /// `isis` codec first — a malformed PDU is a typed error and the store is
    /// left **unchanged** (nothing is mutated before the decode succeeds).
    ///
    /// `arrival_iface` is the circuit the LSP arrived on, or `null` for a
    /// locally-originated LSP (which floods out every circuit and is never
    /// acked). The SRM/SSN outcome per comparison result (see SPEC §SRM/SSN):
    ///
    /// - **newer / new** — store it; set SRM on every interface *except* the
    ///   arrival one (flood onward), clear SRM on arrival, set SSN on arrival iff
    ///   it is point-to-point (ack via PSNP), clear SSN elsewhere.
    /// - **same** — clear SRM on arrival (the sender has it), set SSN on arrival
    ///   iff point-to-point.
    /// - **older** — set SRM on arrival (re-send our newer copy), clear SSN on
    ///   arrival.
    ///
    /// A purge (zero Remaining Lifetime) for an LSP **not** in the database is
    /// ignored — there is nothing to purge, and it is deliberately not stored so
    /// a zero-lifetime flood cannot grow the database.
    ///
    /// ## The own-LSP rule (ISO/IEC 10589 §7.3.16.1)
    /// An LSP **received from a circuit** (`arrival_iface != null`) whose LSP-ID
    /// carries our own system-id is *never* accepted, however "newer" it
    /// compares. Only this system may originate its own LSPs; a neighbour's copy
    /// is at best stale and at worst hostile (a zero-lifetime purge of our own
    /// LSP, or a `max_sequence_number` injection that would lock us out of the
    /// sequence space forever). The standard's remedy — mirrored by FRRouting's
    /// `own_lsp` branch in `isis_pdu.c:process_lsp`, which calls `lsp_inc_seqno`
    /// and re-floods — is to **re-originate at the challenger's sequence + 1**.
    /// The store only reports the challenge; `generate.zig` re-originates from it (SPEC §9):
    ///   - keeps its own copy untouched,
    ///   - sets `refresh_pending` and records `challenge_sequence` on it,
    ///   - sets SRM on **every** circuit (FRR floods the corrected LSP on all,
    ///     including the arrival one — the sender's copy is wrong), and
    ///   - reports `self_challenge = <their sequence>` in the `InsertResult`.
    /// If we hold no copy of that LSP-ID at all, it is likewise refused (FRR
    /// purges such an LSP rather than adopting it) and reported the same way.
    ///
    /// ## Sequence exhaustion (ISO/IEC 10589 §7.3.16.1)
    /// The sequence space is linear `[1, 2^32-1]`. A **local** origination
    /// (`arrival_iface == null`) at `max_sequence_number` is refused with
    /// `error.SequenceExhausted` rather than stored: a copy at the top of the
    /// space can never be superseded, so the owner must purge it and wait
    /// `MaxAge` before restarting at 1. (Refusing *at* the top rather than
    /// beyond it is deliberate — there is no "beyond" to detect.)
    ///
    /// ## §7.3.14.2 receive validation (the ISO Fletcher checksum)
    /// ISO/IEC 10589 §7.3.14.2 e): "An IS receiving a LSP with an incorrect LSP
    /// Checksum or with an invalid PDU syntax shall 1) generate a
    /// corruptedLSPReceived circuit event, 2) discard the PDU." That discard is
    /// what makes the §7.3.16.1(d) checksum tie-break safe, so it runs **first**,
    /// before any comparison — see `compare.zig`. A failure is
    /// `error.CorruptedLsp` and the store is untouched.
    ///
    /// Three cases are deliberately *not* validated, each because validating
    /// them would break a conformant network:
    /// 1. **A locally originated LSP** (`arrival_iface == null`). §7.3.14.2 is a
    ///    receive rule; §7.3.11 makes stamping the generator's job
    ///    (`isis.pdu.LspBuilder.finishStamped`), and this store is the generator's
    ///    sink, not its auditor.
    /// 2. **A purge** (zero Remaining Lifetime). §7.3.16.4 b) keeps only the LSP
    ///    header, so the body the checksum covered is gone; §7.3.16.4's note 36
    ///    states that a check of a zero-Remaining-Lifetime LSP "succeeds even
    ///    though the data portion is not present", and
    ///    `draft-li-isis-error-lsp-processing` §4 Figure 1 makes it explicit —
    ///    test Remaining Lifetime **first**, and never checksum a purge. This
    ///    exemption does not re-open the content-replacement hole *because*
    ///    §7.3.16.4 b) is enforced on the store side: a purge is retained as its
    ///    header alone (`dupeRetainedBytes`), so an attacker who sends one
    ///    replaces content with **no** content however many TLVs the PDU
    ///    carried. Without that retention rule the exemption would be exactly a
    ///    content-injection path no checksum defends (audit BD-20). A purge a
    ///    peer can send at all is then the unauthenticated-IS-IS exposure RFC
    ///    5304/5310 addresses, not one a checksum ever defended.
    /// 3. Nothing else. In particular a **zero checksum** on a live LSP is
    ///    *rejected*, not waved through: a correctly computed ISO 8473 checksum
    ///    can never be zero (RFC 3719 §7), so zero means "not computed", and
    ///    RFC 3719 §7 directs that such an LSP be treated as a checksum error and
    ///    discarded (revising §7.3.14.2(i)'s purge-instead behaviour, which "has
    ///    proved to be disruptive in practice"). Accepting it would leave clause
    ///    (d) reachable with `checksum = 0`, i.e. the whole hole still open.
    ///
    /// **What this does and does not buy.** Fletcher is unkeyed, so it stops
    /// corruption, not an adversary: an on-link attacker can compute a valid
    /// checksum for forged content as easily as we can. What it removes is the
    /// specific primitive where *arbitrary* checksum bytes at an *equal*
    /// sequence number sufficed. Authentication (RFC 5304/5310, `Config.auth_keys`, `SPEC.md` §8a)
    /// remains the only defence against a deliberate on-link forger.
    pub fn insert(self: *Lsdb, bytes: []const u8, arrival_iface: ?u8, now: Time) InsertError!InsertResult {
        const lsp = try isis.Lsp.decode(bytes);
        const id = lsp.lsp_id;
        const is_self = std.mem.eql(u8, id[0..6], &self.cfg.local_system_id);

        // RFC 5304 §2 / RFC 5310 §3.5 — a received LSP that does not verify is
        // discarded before anything else, purges included.
        if (arrival_iface != null and self.cfg.auth_keys.len != 0) {
            try self.authenticate(bytes);
            if (lsp.remaining_lifetime == 0 and !purgeTlvsAllowed(lsp)) return error.InvalidPurge;
        }

        // §7.3.14.2 e) — before the §7.3.16.1 comparison, before the own-LSP
        // rule, before any mutation.
        if (arrival_iface != null and lsp.remaining_lifetime != 0) {
            switch (try isis.pdu.checkLspChecksum(bytes)) {
                .good => {},
                .bad, .not_present => return error.CorruptedLsp,
            }
        }

        // §7.3.16.1 sequence exhaustion — checked before any mutation.
        if (is_self and arrival_iface == null and lsp.sequence_number == max_sequence_number)
            return error.SequenceExhausted;

        const incoming: LspVersion = .{
            .sequence_number = lsp.sequence_number,
            .remaining_lifetime = lsp.remaining_lifetime,
            .checksum = lsp.checksum,
        };

        // §7.3.16.1 own-LSP rule: a received copy of OUR LSP is never accepted.
        const from_peer = arrival_iface != null;
        if (is_self and from_peer) {
            if (self.map.getPtr(id)) |e| {
                const ord = if (e.is_request) Ordering.newer else compare(incoming, e.versionAt(now));
                if (ord != .newer) {
                    // Stale or identical: the ordinary matrix is right (and does
                    // not touch the stored copy).
                    if (ord == .same) self.applySame(id, arrival_iface) else self.applyOlder(id, arrival_iface);
                    return .{ .ordering = ord, .stored = false, .lsp_id = id };
                }
                e.refresh_pending = true;
                e.challenge_seq = @max(e.challenge_seq, lsp.sequence_number);
                // Only a real copy can be re-asserted; a placeholder has no
                // bytes to flood (see `reconcileOne`, which never creates one
                // for a self LSP-ID).
                if (!e.is_request) {
                    self.setSrmAll(id);
                    var i: u8 = 0;
                    while (i < self.cfg.interface_count) : (i += 1) self.ssn_queue.remove(i, id);
                }
                return .{ .ordering = ord, .stored = false, .lsp_id = id, .self_challenge = lsp.sequence_number };
            }
            // We hold no copy of an LSP-ID that is ours to originate. Refuse it
            // (FRR purges rather than adopts) and tell the owner.
            return .{ .ordering = .newer, .stored = false, .lsp_id = id, .self_challenge = lsp.sequence_number };
        }

        if (self.map.getPtr(id)) |e| {
            // A placeholder is a request (sequence 0) — any real LSP is newer.
            const ord = if (e.is_request) Ordering.newer else compare(incoming, e.versionAt(now));
            switch (ord) {
                .newer => {
                    try self.fillEntry(e, lsp, bytes, now, from_peer);
                    self.applyNewer(id, arrival_iface);
                },
                .same => self.applySame(id, arrival_iface),
                .older => self.applyOlder(id, arrival_iface),
            }
            return .{ .ordering = ord, .stored = ord == .newer, .lsp_id = id };
        }

        // No stored copy.
        if (lsp.remaining_lifetime == 0) {
            // Purge for an unknown LSP → ignore (nothing to purge; not stored).
            return .{ .ordering = .same, .stored = false, .lsp_id = id };
        }
        if (self.map.count() >= self.cfg.capacity) {
            if (self.cfg.lspdb_overload) {
                self.overloaded = true;
                self.overload_clear_at = null;
            }
            return error.DatabaseFull;
        }
        // The entry is built first: a slot taken before the copy of the PDU
        // could be allocated would stay in the map uninitialised.
        const entry = try self.newEntry(lsp, bytes, now, from_peer);
        errdefer self.alloc.free(entry.bytes);
        try self.map.put(self.alloc, id, entry);
        self.applyNewer(id, arrival_iface);
        return .{ .ordering = .newer, .stored = true, .lsp_id = id };
    }

    /// ISO/IEC 10589 §7.3.16.4 b): **"retain only the LSP header"**. The octets
    /// this store keeps for a copy of `lsp` — the whole PDU while it is active,
    /// the 27-octet LSP header alone once it is a purge (zero Remaining
    /// Lifetime).
    ///
    /// ## Why a purge is stored header-only, and why not simply rejected
    /// A purge is deliberately exempt from the §7.3.14.2 e) checksum discard
    /// (`insert`, exemption 2): its body is gone by definition, so the carried
    /// checksum cannot cover it. That exemption is only sound while the body
    /// really is discarded. Storing a zero-lifetime PDU's TLVs would make the
    /// purge a **content-injection path that no checksum defends** — an on-link
    /// party could replace a stored LSP's body with arbitrary TLVs simply by
    /// stamping Remaining Lifetime 0 (bounded, but only by `ZeroAgeLifetime`).
    /// Retaining the header closes it: `EntryView.bytes` for a purge decodes to
    /// an empty TLV region, so no reader — SPF, hostname lookup, the flooding
    /// layer that re-transmits these very bytes — can observe the injected body.
    ///
    /// A full-bodied purge is **accepted and truncated**, not discarded. ISO's
    /// purger transmits header-only, so a body means a non-conformant (or
    /// hostile) sender; but discarding it would let anyone *block* a legitimate
    /// purge from propagating by appending one octet to it. Liberal in what we
    /// accept, strict in what we retain.
    ///
    /// The header is kept **verbatim** apart from the two fields that describe
    /// the truncation itself (PDU Length, and Remaining Lifetime for the aging
    /// path — see `retainHeaderOnly`). In particular the Checksum field is left
    /// as it arrived: §7.3.16.4's note 36 has the check "succeed even though the
    /// data portion is not present", i.e. the field survives the purge and is
    /// simply not re-verified.
    ///
    /// **With `Config.auth_keys` set** a purge is retained whole: an
    /// authenticated peer refuses a purge without its #10 (RFC 5304 §2), so
    /// the header alone could not be flooded on. The content-injection hole
    /// above stays closed because `insert` has then already verified the
    /// purge's digest and refused any TLV outside `purge_allowed_tlvs`.
    fn dupeRetainedBytes(self: *Lsdb, lsp: isis.Lsp, bytes: []const u8) ![]u8 {
        if (lsp.remaining_lifetime != 0 or self.cfg.auth_keys.len != 0)
            return self.alloc.dupe(u8, bytes[0..lsp.pdu_length]);
        const hdr = try self.alloc.dupe(u8, bytes[0..isis.pdu.lsp_fixed_len]);
        stampPurgeHeader(hdr);
        return hdr;
    }

    /// Build a fresh owned entry from a decoded LSP (dupes the PDU bytes).
    fn newEntry(self: *Lsdb, lsp: isis.Lsp, bytes: []const u8, now: Time, from_peer: bool) !Entry {
        const owned = try self.dupeRetainedBytes(lsp, bytes);
        return .{
            .sequence_number = lsp.sequence_number,
            .initial_lifetime = self.floored(lsp, owned, from_peer),
            .checksum = lsp.checksum,
            .flags = lsp.flags,
            .set_now = now,
            .purge_deadline = if (lsp.remaining_lifetime == 0) now +| self.cfg.zero_age_lifetime else null,
            .self_originated = std.mem.eql(u8, lsp.lsp_id[0..6], &self.cfg.local_system_id),
            .refresh_pending = false,
            .is_request = false,
            .challenge_seq = 0,
            .snp_seen = false,
            .bytes = owned,
        };
    }

    /// The Remaining Lifetime a stored copy of `lsp` starts aging from:
    /// `lsp.remaining_lifetime`, raised to `Config.lifetime_floor` for a live
    /// LSP of another system received from a circuit (RFC 7987 §2 action vi).
    /// The raised value is written into `owned` (the stored PDU copy) too.
    fn floored(self: *const Lsdb, lsp: isis.Lsp, owned: []u8, from_peer: bool) u16 {
        const floor = self.cfg.lifetime_floor;
        if (floor == 0 or !from_peer or lsp.remaining_lifetime == 0 or lsp.remaining_lifetime >= floor) return lsp.remaining_lifetime;
        if (std.mem.eql(u8, lsp.lsp_id[0..6], &self.cfg.local_system_id)) return lsp.remaining_lifetime;
        std.mem.writeInt(u16, owned[10..12], floor, .big);
        return floor;
    }

    /// Replace an existing entry's contents with a newer decoded LSP (frees the
    /// old bytes, dupes the new). Resets purge/refresh/request state; the caller
    /// then re-applies the flooding flags.
    fn fillEntry(self: *Lsdb, e: *Entry, lsp: isis.Lsp, bytes: []const u8, now: Time, from_peer: bool) !void {
        const owned = try self.dupeRetainedBytes(lsp, bytes);
        if (e.bytes.len > 0) self.alloc.free(e.bytes);
        // The placeholder is being satisfied — give its slot back to the budget.
        if (e.is_request) self.request_count -= 1;
        e.bytes = owned;
        e.sequence_number = lsp.sequence_number;
        e.initial_lifetime = self.floored(lsp, owned, from_peer);
        e.checksum = lsp.checksum;
        e.flags = lsp.flags;
        e.set_now = now;
        e.purge_deadline = if (lsp.remaining_lifetime == 0) now +| self.cfg.zero_age_lifetime else null;
        e.self_originated = std.mem.eql(u8, lsp.lsp_id[0..6], &self.cfg.local_system_id);
        e.refresh_pending = false;
        e.is_request = false;
        e.challenge_seq = 0;
    }

    /// Add `id` to interface `iface`'s SRM queue (idempotent). Best-effort
    /// under allocator failure: on OOM the id is simply not queued this time
    /// (matches the drop-under-OOM convention already used for
    /// `tick_victims`/`requestMissing` elsewhere in this file) — a later
    /// comparison event re-attempts it, so nothing is silently lost forever,
    /// only deferred.
    fn queueSrm(self: *Lsdb, id: LspId, iface: u8) void {
        // A circuit that does not exist is never drained, and `dequeueAll`
        // does not reach it: its queue would only grow.
        if (iface >= self.cfg.interface_count) return;
        self.srm_queue.put(self.alloc, iface, id);
    }

    /// Add `id` to interface `iface`'s SSN queue. See `queueSrm`.
    fn queueSsn(self: *Lsdb, id: LspId, iface: u8) void {
        if (iface >= self.cfg.interface_count) return;
        self.ssn_queue.put(self.alloc, iface, id);
    }

    fn setSsnIfP2p(self: *Lsdb, id: LspId, iface: u8) void {
        if (!self.cfg.broadcast_interfaces.isSet(iface)) self.queueSsn(id, iface);
    }

    /// Remove `id` from every interface's SRM and SSN queue — the queue
    /// counterpart of resetting an `InterfaceSet` bitset to empty. Bounded by
    /// `interface_count` (<= `max_interfaces` = 255), not by database size.
    fn dequeueAll(self: *Lsdb, id: LspId) void {
        var i: u8 = 0;
        while (i < self.cfg.interface_count) : (i += 1) {
            self.srm_queue.remove(i, id);
            self.ssn_queue.remove(i, id);
        }
    }

    fn applyNewer(self: *Lsdb, id: LspId, arrival_iface: ?u8) void {
        self.dequeueAll(id);
        var i: u8 = 0;
        while (i < self.cfg.interface_count) : (i += 1) {
            if (arrival_iface) |a| if (i == a) continue;
            self.queueSrm(id, i);
        }
        if (arrival_iface) |a| self.setSsnIfP2p(id, a);
    }

    fn applySame(self: *Lsdb, id: LspId, arrival_iface: ?u8) void {
        if (arrival_iface) |a| {
            self.srm_queue.remove(a, id);
            self.setSsnIfP2p(id, a);
        }
    }

    fn applyOlder(self: *Lsdb, id: LspId, arrival_iface: ?u8) void {
        if (arrival_iface) |a| {
            self.queueSrm(id, a);
            self.ssn_queue.remove(a, id);
        }
    }

    /// ISO/IEC 10589 §7.3.19 LSPDBOverload: `true` from the moment an
    /// `insert` of a new LSP-ID fails with `error.DatabaseFull` (the LSP is
    /// shed: discarded, store unchanged) until `tick` has seen the store
    /// below `capacity` for `Config.overload_recovery`. While it is `true`
    /// the LSP generator advertises the overload bit in its LSP 0 so other
    /// systems stop routing transit traffic through this one. Always `false`
    /// with `Config.lspdb_overload = false`.
    pub fn isOverloaded(self: *const Lsdb) bool {
        return self.overloaded;
    }

    // ── aging + purge (ISO 10589 §7.3.16.4) ─────────────────────────────────

    /// Advance database aging to `now`. Each active entry's Remaining Lifetime is
    /// re-derived; on reaching zero a **non-self** LSP enters the purge hold
    /// (retained as a zero-lifetime header, SRM set on every interface to flood
    /// the purge) and is removed after `ZeroAgeLifetime`. A **self-originated**
    /// LSP is never purged by aging — nearing/reaching expiry it is flagged for
    /// refresh (the owner must re-originate it with a higher sequence number).
    pub fn tick(self: *Lsdb, now: Time) AgeReport {
        var rep: AgeReport = .{};

        // Pass 1: age active entries; enter purge or flag refresh. No removals
        // here, so the iterator is not invalidated.
        var it = self.map.iterator();
        while (it.next()) |kv| {
            const e = kv.value_ptr;
            if (e.is_request or e.purge_deadline != null) continue;
            const rem = e.remainingLifetime(now);
            if (e.self_originated) {
                if (rem <= self.cfg.refresh_threshold and !e.refresh_pending) {
                    e.refresh_pending = true;
                    rep.refresh_flagged += 1;
                }
                continue;
            }
            if (rem == 0) {
                e.purge_deadline = now +| self.cfg.zero_age_lifetime;
                self.retainHeaderOnly(e);
                self.setSrmAll(kv.key_ptr.*);
                rep.entered_purge += 1;
            }
        }

        // Pass 2: remove purge-hold entries whose ZeroAgeLifetime elapsed, and
        // request placeholders whose `request_timeout` elapsed. Collected in
        // one scan (removing mid-iteration is not safe: `EntryMap` is open
        // addressing, and a removal can backward-shift a not-yet-visited
        // entry into an already-visited slot, silently skipping it), then
        // removed in a second pass with no rescans. At `capacity` (default
        // 4096) a neighbour-death storm that flags many entries in the same
        // tick no longer costs O(n·k) probes — one scan plus one bounded
        // removal pass, however many victims there are.
        self.tick_victims.clearRetainingCapacity();
        {
            var rit = self.map.iterator();
            while (rit.next()) |kv| {
                const e = kv.value_ptr;
                // ISO/IEC 10589 §7.3.15.2: an SNP entry for an LSP we lack
                // makes us *request* it; the request is re-established by
                // the neighbour's next periodic CSNP. Holding the
                // placeholder past that window serves nothing and lets one
                // SNP full of fabricated LSP-IDs occupy the database
                // forever, so it is timed out.
                if (e.is_request) {
                    if (now >= e.set_now +| self.cfg.request_timeout) {
                        self.tick_victims.append(self.alloc, kv.key_ptr.*) catch break;
                    }
                    continue;
                }
                if (e.purge_deadline) |dl| {
                    if (now >= dl) self.tick_victims.append(self.alloc, kv.key_ptr.*) catch break;
                }
            }
        }
        // A collection-time OOM (never observed at realistic `capacity`
        // sizes) just leaves the remaining victims for next tick — the
        // conditions that qualified them persist, so nothing is lost, only
        // deferred by one tick.
        for (self.tick_victims.items) |key| {
            var was_request = false;
            if (self.map.getPtr(key)) |e| {
                if (e.bytes.len > 0) self.alloc.free(e.bytes);
                was_request = e.is_request;
            }
            _ = self.map.remove(key);
            // The entry is gone; its SRM/SSN queue membership must not
            // outlive it (F7 — see `Lsdb.srm_queue`'s doc comment on why a
            // phantom queue entry for a removed LSP is exactly the drift a
            // second state representation would risk).
            self.dequeueAll(key);
            if (was_request) {
                self.request_count -= 1;
                rep.requests_expired += 1;
            } else {
                rep.removed += 1;
            }
        }

        // LSPDBOverload recovery (§7.3.19): clear once the store has stayed
        // below capacity for `overload_recovery`.
        if (self.overloaded) {
            if (self.map.count() >= self.cfg.capacity) {
                self.overload_clear_at = null;
            } else if (self.overload_clear_at) |at| {
                if (now >= at) {
                    self.overloaded = false;
                    self.overload_clear_at = null;
                    rep.overload_cleared = true;
                }
            } else {
                self.overload_clear_at = now +| self.cfg.overload_recovery;
            }
        }

        return rep;
    }

    fn setSrmAll(self: *Lsdb, id: LspId) void {
        var i: u8 = 0;
        while (i < self.cfg.interface_count) : (i += 1) self.queueSrm(id, i);
    }

    /// ISO/IEC 10589 §7.3.16.4 b) for the **aging** path: an entry whose
    /// Remaining Lifetime has just reached zero becomes a purge, so the body it
    /// was holding must go the same way a received purge's does
    /// (`dupeRetainedBytes`) — these are the very octets `srmIterator` hands the
    /// flooding layer to re-transmit, and a purge is flooded as a header.
    ///
    /// It also stamps Remaining Lifetime 0 into the retained header. Without
    /// that the "purge" this store floods would carry the lifetime the LSP was
    /// *originated* with, i.e. it would not be a purge at all and the removal
    /// would never propagate.
    ///
    /// Unlike the receive path this cannot report an error (`tick` has no error
    /// union), so the shrink is best-effort: if reallocation fails the body is
    /// still erased in place and PDU Length still says "header only", so no
    /// reader and no re-flood can observe it — only the allocation stays larger
    /// than it needs to be.
    ///
    /// With `Config.auth_keys` set the purge is the header plus an
    /// Authentication TLV signed with `auth_keys[0]` (`retainSignedPurge`;
    /// RFC 5304 §2). If that cannot be built (no memory, a cleartext password
    /// too long for a TLV) it falls back to the header alone, which
    /// authenticated peers will drop: the LSP then leaves their databases by
    /// their own aging instead of by this purge.
    fn retainHeaderOnly(self: *Lsdb, e: *Entry) void {
        if (e.bytes.len < isis.pdu.lsp_fixed_len) return; // request placeholder
        if ((self.cfg.auth_keys.len != 0 or self.cfg.purge_originator) and self.retainSignedPurge(e)) return;
        if (e.bytes.len > isis.pdu.lsp_fixed_len) {
            if (self.alloc.realloc(e.bytes, isis.pdu.lsp_fixed_len)) |shrunk| {
                e.bytes = shrunk;
            } else |_| {
                @memset(e.bytes[isis.pdu.lsp_fixed_len..], 0);
            }
        }
        stampPurgeHeader(e.bytes);
    }

    /// The aging purge with authentication: the 27-octet header (Remaining
    /// Lifetime 0, PDU Length covering the new TLV) and one #10 signed with
    /// `auth_keys[0]`. The Checksum field is put back as it was after
    /// signing, like the header-only purge keeps it (§7.3.16.4 note 36); the
    /// digest does not cover it (RFC 5304 §2). Returns false, leaving `e`
    /// untouched, when the TLV does not fit or the allocation fails.
    fn retainSignedPurge(self: *Lsdb, e: *Entry) bool {
        const hl = isis.pdu.lsp_fixed_len;
        var tmp: [hl + 2 + isis.tlv.max_value_len + 2 + 7]u8 = undefined;
        @memcpy(tmp[0..hl], e.bytes[0..hl]);
        const carried = tmp[isis.pdu.lsp_checksum_off..][0..2].*;
        stampPurgeHeader(tmp[0..hl]);
        var tb = isis.tlv.Builder.init(tmp[hl..]);
        const keyed = self.cfg.auth_keys.len != 0;
        if (keyed) isis.auth.addPlaceholder(&tb, self.cfg.auth_keys[0]) catch return false;
        if (self.cfg.purge_originator) {
            // RFC 6232 §3: one system id, our own.
            var poi: [7]u8 = undefined;
            poi[0] = 1;
            @memcpy(poi[1..], &self.cfg.local_system_id);
            tb.addTlv(purge_originator_tlv, &poi) catch return false;
        }
        const n = hl + tb.pos;
        std.mem.writeInt(u16, tmp[8..10], @intCast(n), .big);
        if (keyed) isis.auth.sign(tmp[0..n], self.cfg.auth_keys[0]) catch return false;
        tmp[isis.pdu.lsp_checksum_off..][0..2].* = carried;
        const resized = self.alloc.realloc(e.bytes, n) catch return false;
        @memcpy(resized, tmp[0..n]);
        e.bytes = resized;
        return true;
    }

    /// `isis.auth.verify` against `Config.auth_keys`, folded to the two
    /// outcomes a caller acts on. Every refusal except a missing #10 is
    /// `AuthFailed`, including a TLV stream that breaks before #10 is found.
    fn authenticate(self: *const Lsdb, bytes: []const u8) error{ AuthMissing, AuthFailed }!void {
        _ = isis.auth.verify(bytes, self.cfg.auth_keys) catch |e| switch (e) {
            error.AuthMissing => return error.AuthMissing,
            else => return error.AuthFailed,
        };
    }

    // ── flooding-flag queries (the flooding layer's read/clear surface) ─────
    //
    // audit F7: every query here used to be a full `self.map.iterator()` scan
    // (O(n), or O(n·I) for one flooding pass over `I` circuits) even when
    // nothing at all was queued, because the only record of "is SRM/SSN set"
    // was a bitset buried inside each of the n entries. They now read
    // `srm_queue`/`ssn_queue` directly: `interfacesWithSrm` is
    // O(interface_count), and `srmIterator`/`ssnIterator` are O(#queued) on
    // that one circuit — matching the reference implementation's per-circuit
    // send queue (see `srm_queue`'s doc comment).

    /// The set of interfaces that have something queued to flood (SRM
    /// non-empty on that circuit).
    pub fn interfacesWithSrm(self: *const Lsdb) InterfaceSet {
        var acc = InterfaceSet.empty;
        var i: u8 = 0;
        while (i < self.cfg.interface_count) : (i += 1) {
            if (self.srm_queue.len(i) != 0) acc.set(i);
        }
        return acc;
    }

    /// The SRM flag set for one LSP, or `null` if it is not stored.
    pub fn srmSet(self: *const Lsdb, id: LspId) ?InterfaceSet {
        if (!self.map.contains(id)) return null;
        var acc = InterfaceSet.empty;
        var i: u8 = 0;
        while (i < self.cfg.interface_count) : (i += 1) {
            if (self.srm_queue.contains(i, id)) acc.set(i);
        }
        return acc;
    }

    /// Whether SRM is set for `id` on `iface` alone.
    ///
    /// `srmSet(id).?.isSet(iface)` answers the same question by building the
    /// whole per-interface set first -- `interface_count` hash lookups to read
    /// one bit. `isis-flood.prune` asks it once per tracked `(lsp, iface)` pair
    /// on **every** poll, where that factor is the difference between a sweep
    /// and a stall (measured there at 15 ms per prune over 28 672 pairs at
    /// `interface_count = 32`). Two lookups, whatever the circuit count.
    ///
    /// `false` for an LSP that is not stored, matching `srmSet`'s `null`.
    pub fn srmIsSet(self: *const Lsdb, id: LspId, iface: u8) bool {
        if (iface >= self.cfg.interface_count) return false;
        if (!self.map.contains(id)) return false;
        return self.srm_queue.contains(iface, id);
    }

    /// The SSN flag set for one LSP, or `null` if it is not stored.
    pub fn ssnSet(self: *const Lsdb, id: LspId) ?InterfaceSet {
        if (!self.map.contains(id)) return null;
        var acc = InterfaceSet.empty;
        var i: u8 = 0;
        while (i < self.cfg.interface_count) : (i += 1) {
            if (self.ssn_queue.contains(i, id)) acc.set(i);
        }
        return acc;
    }

    /// Clear the SRM flag for `id` on `iface` — the flooding layer calls this
    /// after transmitting the LSP out that circuit.
    pub fn clearSrm(self: *Lsdb, id: LspId, iface: u8) void {
        self.srm_queue.remove(iface, id);
    }

    /// Clear the SSN flag for `id` on `iface` — called after the PSNP ack for it
    /// has been sent out that circuit.
    pub fn clearSsn(self: *Lsdb, id: LspId, iface: u8) void {
        self.ssn_queue.remove(iface, id);
    }

    /// Iterate the LSPs with SRM set on `iface` — the flooding loop for one
    /// circuit. Read `bytes` to transmit, then `clearSrm`. Do not mutate the
    /// store (in particular, do not `clearSrm`/`clearSsn` on this same
    /// interface) while iterating — same contract as before, now because it
    /// walks `srm_queue`'s queue for `iface`'s dense array directly rather than the whole
    /// map.
    ///
    /// **Iteration order changed by this fix.** It used to be
    /// `self.map.iterator()`'s bucket order (a function of the whole
    /// database's insertion/rehash history) filtered down to the flagged
    /// subset; it is now `srm_queue`'s queue for `iface`'s own insertion order — the order
    /// in which SRM was most recently *set* on this circuit for each id
    /// (FIFO, matching the reference per-circuit send queue). Both are
    /// deterministic for a given operation sequence (which is what
    /// `isis-flood`'s determinism test actually pins), but the specific
    /// sequence differs from before this commit.
    pub fn srmIterator(self: *const Lsdb, iface: u8) FlagIterator {
        return .{ .ids = self.srm_queue.keys(iface), .idx = 0, .map = &self.map };
    }

    /// Iterate the LSPs with SSN set on `iface` — to build a PSNP for one
    /// circuit. Same order note as `srmIterator`.
    pub fn ssnIterator(self: *const Lsdb, iface: u8) FlagIterator {
        return .{ .ids = self.ssn_queue.keys(iface), .idx = 0, .map = &self.map };
    }

    pub const FlagIterator = struct {
        ids: []const LspId,
        idx: usize,
        map: *const EntryMap,

        /// Yields the LSP-ID and owned PDU bytes of the next flagged LSP.
        /// Defensively re-resolves each id against `map` rather than trusting
        /// the queue's bytes are still there — belt-and-braces should the
        /// queue and the map ever disagree despite `dequeueAll` (see
        /// `Lsdb.srm_queue`).
        pub fn next(fi: *FlagIterator) ?struct { lsp_id: LspId, bytes: []const u8 } {
            while (fi.idx < fi.ids.len) {
                const id = fi.ids[fi.idx];
                fi.idx += 1;
                if (fi.map.getPtr(id)) |e| return .{ .lsp_id = id, .bytes = e.bytes };
            }
            return null;
        }
    };

    // ── read access ─────────────────────────────────────────────────────────

    /// A read-only view of the stored LSP `id` aged to `now`, or `null`.
    pub fn get(self: *const Lsdb, id: LspId, now: Time) ?EntryView {
        const e = self.map.getPtr(id) orelse return null;
        return viewOf(id, e, now);
    }

    /// The current (aged) Remaining Lifetime of `id`, or `null` if not stored.
    pub fn remainingLifetime(self: *const Lsdb, id: LspId, now: Time) ?u16 {
        const e = self.map.getPtr(id) orelse return null;
        return e.remainingLifetime(now);
    }

    fn viewOf(id: LspId, e: *const Entry, now: Time) EntryView {
        return .{
            .lsp_id = id,
            .sequence_number = e.sequence_number,
            .remaining_lifetime = e.remainingLifetime(now),
            .checksum = e.checksum,
            .flags = e.flags,
            .self_originated = e.self_originated,
            .is_purge = e.purge_deadline != null,
            .is_request = e.is_request,
            .challenge_sequence = e.challenge_seq,
            .bytes = e.bytes,
        };
    }

    /// Iterate every stored entry (including purges and request placeholders) as
    /// an `EntryView` aged to `now`. Used to find refresh-pending self LSPs and
    /// for diagnostics.
    pub fn iterator(self: *const Lsdb, now: Time) ViewIterator {
        return .{ .it = self.map.iterator(), .now = now };
    }

    pub const ViewIterator = struct {
        it: EntryMap.Iterator,
        now: Time,

        pub fn next(vi: *ViewIterator) ?EntryView {
            const kv = vi.it.next() orelse return null;
            return viewOf(kv.key_ptr.*, kv.value_ptr, vi.now);
        }
    };

    /// Whether the self-originated LSP `id` has been flagged for refresh by
    /// `tick` (the owner should re-originate it with a higher sequence number).
    pub fn refreshPending(self: *const Lsdb, id: LspId) bool {
        const e = self.map.getPtr(id) orelse return false;
        return e.refresh_pending;
    }

    // ── CSNP / PSNP database sync (ISO 10589 §7.3.15.2) ─────────────────────

    /// Summarise the database into LSP-Entries for a CSNP covering the inclusive
    /// LSP-ID range `[start_id, end_id]`. Request placeholders are skipped (we do
    /// not advertise LSPs we do not actually hold). Lifetimes are aged to `now`.
    ///
    /// **Ordered, prefix truncation.** `out` is filled with the numerically
    /// **smallest** in-range LSP-IDs, in **ascending LSP-ID order**, and the
    /// count written is returned. When the range holds more entries than `out`
    /// can carry, what is dropped is the **tail** of the ID range — never an
    /// arbitrary subset.
    ///
    /// That distinction is the whole contract, because ISO/IEC 10589 §7.3.15.2
    /// makes a CSNP a *complete* summary of the range it advertises, and
    /// `reconcileCsnp` (below) implements exactly that receive rule: every
    /// in-range LSP the CSNP omitted gets SRM set and is flooded back. Under the
    /// previous hash-order truncation an undersized `out` therefore turned into a
    /// self-inflicted flood of an arbitrary, run-dependent subset of the database,
    /// repeated on every cadence tick — and "paginate it" was not even expressible,
    /// since "the first N of the range" had no definition. With ascending order it
    /// is: a return of `n` entries provably enumerates the whole of
    /// `[start_id, out[n-1].lsp_id]`, so a caller advertises **that** range and
    /// resumes the next page at its successor. A return of `n < out.len` proves
    /// `[start_id, end_id]` was enumerated completely.
    pub fn summarise(self: *const Lsdb, out: []isis.tlvs.LspEntry, start_id: LspId, end_id: LspId, now: Time) usize {
        if (out.len == 0) return 0;
        var n: usize = 0;
        var it = self.map.iterator();
        while (it.next()) |kv| {
            const e = kv.value_ptr;
            if (e.is_request) continue;
            const id = kv.key_ptr.*;
            if (!inRange(id, start_id, end_id)) continue;
            // Full and this id sorts at/after the current largest kept entry →
            // it belongs to the dropped tail. O(1), so a huge database costs one
            // compare per out-of-window entry.
            if (n == out.len and std.mem.order(u8, &id, &out[n - 1].lsp_id) != .lt) continue;
            // Insertion sort into the kept prefix; when full the largest kept
            // entry falls off the end.
            var i: usize = n;
            while (i > 0 and std.mem.order(u8, &out[i - 1].lsp_id, &id) == .gt) : (i -= 1) {}
            var j: usize = if (n < out.len) n else out.len - 1;
            while (j > i) : (j -= 1) out[j] = out[j - 1];
            out[i] = .{
                .remaining_lifetime = e.remainingLifetime(now),
                .lsp_id = id,
                .sequence_number = e.sequence_number,
                .checksum = e.checksum,
            };
            if (n < out.len) n += 1;
        }
        return n;
    }

    /// Reconcile a received **PSNP** on `iface`: process each advertised
    /// LSP-Entry against the store, setting SRM (we hold a newer copy → flood it)
    /// or SSN (they hold a newer copy, or we lack it → request via PSNP) per the
    /// per-entry matrix. A PSNP is a *partial* summary, so no completeness
    /// inference is made (unlike `reconcileCsnp`). A malformed LSP-Entries TLV
    /// terminates the walk safely (no over-read); entries parsed before it are
    /// applied.
    pub fn reconcilePsnp(self: *Lsdb, psnp: isis.Psnp, iface: u8, now: Time) void {
        _ = self.reconcileEntriesMarking(psnp.tlv_bytes, iface, now);
    }

    /// Decode a received PSNP, verify its authentication when
    /// `Config.auth_keys` is set and `Config.auth_snp` is true (RFC 5304 §2 / RFC 5310 §3.5), then
    /// `reconcilePsnp`. A refused SNP changes nothing.
    pub fn reconcilePsnpBytes(self: *Lsdb, bytes: []const u8, iface: u8, now: Time) SnpError!void {
        const psnp = try isis.Psnp.decode(bytes);
        if (self.cfg.auth_keys.len != 0 and self.cfg.auth_snp) try self.authenticate(bytes);
        self.reconcilePsnp(psnp, iface, now);
    }

    /// Decode a received CSNP, verify its authentication when
    /// `Config.auth_keys` is set and `Config.auth_snp` is true, then `reconcileCsnp`. A refused SNP changes
    /// nothing (no request placeholder, no completeness re-flood).
    pub fn reconcileCsnpBytes(self: *Lsdb, bytes: []const u8, iface: u8, now: Time) SnpError!void {
        const csnp = try isis.Csnp.decode(bytes);
        if (self.cfg.auth_keys.len != 0 and self.cfg.auth_snp) try self.authenticate(bytes);
        self.reconcileCsnp(csnp, iface, now);
    }

    /// Reconcile a received **CSNP** on `iface`. A CSNP is a *complete* summary
    /// of the inclusive range `[start_lsp_id, end_lsp_id]`, so beyond the
    /// per-entry matrix it also drives **completeness**: any LSP we hold in that
    /// range that the CSNP did *not* list — the neighbour lacks it — gets SRM set
    /// on `iface` (we flood it to them). If the TLV walk hits malformed bytes the
    /// completeness sweep is skipped (a corrupt CSNP must not trigger a mass
    /// re-flood).
    pub fn reconcileCsnp(self: *Lsdb, csnp: isis.Csnp, iface: u8, now: Time) void {
        const start = csnp.start_lsp_id;
        const end = csnp.end_lsp_id;

        // Clear the transient "seen" mark on our in-range entries.
        var it = self.map.iterator();
        while (it.next()) |kv| {
            if (inRange(kv.key_ptr.*, start, end)) kv.value_ptr.snp_seen = false;
        }

        const clean = self.reconcileEntriesMarking(csnp.tlv_bytes, iface, now);

        // Completeness: our in-range, real (non-request) LSPs the CSNP omitted →
        // the neighbour lacks them → flood (SRM on this circuit).
        if (clean) {
            var it2 = self.map.iterator();
            while (it2.next()) |kv| {
                const e = kv.value_ptr;
                if (e.is_request) continue;
                if (!inRange(kv.key_ptr.*, start, end)) continue;
                if (!e.snp_seen) self.queueSrm(kv.key_ptr.*, iface);
            }
        }
    }

    /// Shared walk: for each LSP-Entries (#9) TLV in `tlv_bytes`, apply the
    /// per-entry reconcile and set the `snp_seen` mark on matched entries.
    /// Returns whether the whole TLV region parsed cleanly.
    fn reconcileEntriesMarking(self: *Lsdb, tlv_bytes: []const u8, iface: u8, now: Time) bool {
        var tlv_it = isis.tlv.TlvIterator.init(tlv_bytes);
        while (tlv_it.next() catch return false) |t| {
            if (t.code != isis.tlvs.code.lsp_entries) continue;
            var ei = isis.tlvs.LspEntryIterator.init(t.value);
            while (ei.next() catch return false) |entry| {
                self.reconcileOne(entry, iface, now);
            }
        }
        return true;
    }

    fn reconcileOne(self: *Lsdb, entry: isis.tlvs.LspEntry, iface: u8, now: Time) void {
        const their: LspVersion = .{
            .sequence_number = entry.sequence_number,
            .remaining_lifetime = entry.remaining_lifetime,
            .checksum = entry.checksum,
        };
        // ISO/IEC 10589 §7.3.16.1 own-LSP rule, SNP side: we never *request* an
        // LSP that is ours to originate, so a summary entry for our own
        // system-id can only ever mean "flood ours" or "the owner must
        // re-originate" — never SSN, and never a placeholder.
        const is_self = std.mem.eql(u8, entry.lsp_id[0..6], &self.cfg.local_system_id);
        if (is_self) {
            const e = self.map.getPtr(entry.lsp_id) orelse return;
            e.snp_seen = true;
            if (e.is_request) return;
            switch (compare(their, e.versionAt(now))) {
                // They claim a newer copy of our own LSP → assert ownership
                // (flood ours) and tell the owner to re-originate above it.
                .newer => {
                    e.refresh_pending = true;
                    e.challenge_seq = @max(e.challenge_seq, entry.sequence_number);
                    self.queueSrm(entry.lsp_id, iface);
                },
                // Ours is newer → flood it to them.
                .older => self.queueSrm(entry.lsp_id, iface),
                // In sync → stop flooding it to them.
                .same => self.srm_queue.remove(iface, entry.lsp_id),
            }
            return;
        }
        if (self.map.getPtr(entry.lsp_id)) |e| {
            e.snp_seen = true;
            if (e.is_request) {
                // We already want it — keep requesting.
                self.queueSsn(entry.lsp_id, iface);
                return;
            }
            switch (compare(their, e.versionAt(now))) {
                // Their copy is newer → request it (SSN → PSNP). On a broadcast
                // circuit too: the PSNP is how a member asks the DIS for what its
                // CSNP shows it lacks (ISO 10589 §7.3.15.2).
                .newer => self.queueSsn(entry.lsp_id, iface),
                // Ours is newer → flood ours to them (SRM).
                .older => self.queueSrm(entry.lsp_id, iface),
                // In sync → stop flooding it to them (implicit ack).
                .same => self.srm_queue.remove(iface, entry.lsp_id),
            }
        } else {
            // We lack it. A summary entry that is itself an all-zero purge for an
            // unknown LSP carries nothing to request → ignore.
            if (entry.sequence_number == 0 and entry.remaining_lifetime == 0 and entry.checksum == 0) return;
            self.requestMissing(entry.lsp_id, iface, now);
        }
    }

    /// The ceiling on concurrently-held request placeholders — `capacity / 4` by
    /// default, never above `capacity`. Placeholders are minted from
    /// *unauthenticated* SNP bytes, so they get a budget of their own: however
    /// many LSP-IDs a hostile SNP fabricates, at least `capacity - budget` slots
    /// stay available to genuine LSPs.
    fn requestBudget(self: *const Lsdb) usize {
        return @min(self.cfg.capacity, self.cfg.request_capacity orelse @max(1, self.cfg.capacity / 4));
    }

    /// Create a zero-sequence request placeholder for an LSP a neighbour listed
    /// that we lack, and set SSN so a PSNP request is emitted. Bounded twice:
    /// by `capacity` (the store never grows without limit) and by
    /// `requestBudget` (placeholders never crowd out real LSPs). Over either
    /// bound the request is dropped — a later CSNP retries — rather than
    /// admitted. An allocation failure likewise drops the request. The
    /// placeholder's `set_now` is the creation instant, from which `tick` times
    /// it out after `Config.request_timeout`.
    fn requestMissing(self: *Lsdb, id: LspId, iface: u8, now: Time) void {
        if (self.map.getPtr(id) == null) {
            if (self.map.count() >= self.cfg.capacity) return;
            if (self.request_count >= self.requestBudget()) return;
        }
        const gop = self.map.getOrPut(self.alloc, id) catch return;
        if (!gop.found_existing) {
            gop.value_ptr.* = .{
                .sequence_number = 0,
                .initial_lifetime = 0,
                .checksum = 0,
                .flags = isis.pdu.LspFlags.fromByte(0),
                .set_now = now,
                .purge_deadline = null,
                .self_originated = false,
                .refresh_pending = false,
                .is_request = true,
                .challenge_seq = 0,
                .snp_seen = true,
                .bytes = &.{},
            };
            self.request_count += 1;
        }
        // A request, unlike an acknowledgement, is also sent on a broadcast
        // circuit (ISO 10589 §7.3.15.2).
        self.queueSsn(id, iface);
    }
};

/// Rewrite the two header fields that describe a §7.3.16.4 b) truncation: PDU
/// Length becomes the header length (so the TLV region a decoder derives is
/// empty), and Remaining Lifetime becomes 0 (so the retained header *is* a
/// purge on the wire). Offsets per ISO 10589 §9.8 / `isis.Lsp.decode`. Every
/// other header octet — LSP-ID, Sequence Number, Checksum, flags — is left as it
/// stood; those are what §7.3.16.1 and the CSNP summary still reason over.
fn stampPurgeHeader(hdr: []u8) void {
    std.debug.assert(hdr.len >= isis.pdu.lsp_fixed_len);
    std.mem.writeInt(u16, hdr[8..10], @intCast(isis.pdu.lsp_fixed_len), .big);
    std.mem.writeInt(u16, hdr[10..12], 0, .big);
}

/// Every TLV of a purge is one `purge_allowed_tlvs` names, and the stream
/// walks to its end.
fn purgeTlvsAllowed(lsp: isis.Lsp) bool {
    var it = lsp.tlvIterator();
    while (true) {
        const t = (it.next() catch return false) orelse return true;
        if (std.mem.indexOfScalar(u8, &purge_allowed_tlvs, t.code) == null) return false;
    }
}

/// Inclusive byte-wise (lexicographic) LSP-ID range test — the ordering a CSNP's
/// `[start, end]` uses.
fn inRange(id: LspId, start: LspId, end: LspId) bool {
    return std.mem.order(u8, &id, &start) != .lt and std.mem.order(u8, &id, &end) != .gt;
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

const sys_local: [6]u8 = .{ 0, 0, 0, 0, 0, 0xA };
const sys_other: [6]u8 = .{ 0, 0, 0, 0, 0, 0xB };

fn testCfg() Config {
    return .{ .local_system_id = sys_local, .interface_count = 4, .capacity = 8 };
}

/// Build an LSP PDU for `sys` into `buf` and return the wire slice, carrying the
/// ISO 10589 §7.3.11 checksum a conformant originator stamps. Fixtures used to
/// pass a hand-picked placeholder here (`0x1111`, `0x9999`, …); those PDUs were
/// simply invalid — Wireshark grades them "Bad" (see `goldens.zig`) — and only
/// went unnoticed because no layer checked. They are corrected, not exempted:
/// `insert` now enforces §7.3.14.2 on the receive path.
fn buildLsp(buf: []u8, sys: [6]u8, lsp_num: u8, seq: u32, life: u16) []const u8 {
    var b = lspBuilder(buf, sys, lsp_num, seq, life);
    return b.finishStamped();
}

fn lspBuilder(buf: []u8, sys: [6]u8, lsp_num: u8, seq: u32, life: u16) isis.pdu.LspBuilder {
    return isis.pdu.LspBuilder.init(buf, .{
        .remaining_lifetime = life,
        .lsp_id = .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0, lsp_num },
        .sequence_number = seq,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    }) catch unreachable;
}

/// Build an LSP carrying `csum` verbatim — a wire image only a corrupt or
/// hostile sender produces. Used by the §7.3.14.2 regression tests below.
fn buildLspRawCsum(buf: []u8, sys: [6]u8, lsp_num: u8, seq: u32, life: u16, csum: u16) []const u8 {
    var b = isis.pdu.LspBuilder.init(buf, .{
        .remaining_lifetime = life,
        .lsp_id = .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0, lsp_num },
        .sequence_number = seq,
        .checksum = csum,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    }) catch unreachable;
    return b.finish();
}

fn idOf(sys: [6]u8, lsp_num: u8) LspId {
    return .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0, lsp_num };
}

test "insert of a new LSP stores it and sets the newer SRM/SSN matrix" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();

    var buf: [128]u8 = undefined;
    const wire = buildLsp(&buf, sys_other, 0, 1, 1000);
    const r = try db.insert(wire, 2, 0);
    try testing.expect(r.stored);
    try testing.expectEqual(Ordering.newer, r.ordering);

    const id = idOf(sys_other, 0);
    const srm = db.srmSet(id).?;
    // SRM on {0,1,3}, NOT on arrival iface 2.
    try testing.expect(srm.isSet(0) and srm.isSet(1) and srm.isSet(3));
    try testing.expect(!srm.isSet(2));
    // SSN only on arrival iface 2 (point-to-point).
    const ssn = db.ssnSet(id).?;
    try testing.expect(ssn.isSet(2));
    try testing.expectEqual(@as(usize, 1), ssn.count());
}

test "srmIsSet answers exactly what srmSet does, for every circuit and for an LSP we do not hold" {
    // The cheap single-bit form exists because `isis-flood.prune` asks this
    // question once per tracked pair on every poll. It must not become a
    // subtly different question: `srmSet` returns `null` for an LSP we do not
    // store, and a stale `srm_queue` entry for a removed LSP must not read as
    // set here while `srmSet` says otherwise.
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();

    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 2, 0);
    const id = idOf(sys_other, 0);

    const srm = db.srmSet(id).?;
    var i: u8 = 0;
    while (i < db.cfg.interface_count) : (i += 1) {
        try testing.expectEqual(srm.isSet(i), db.srmIsSet(id, i));
    }
    // Out of range, and an id we never stored: both `false`, matching
    // `srmSet`'s `null`.
    try testing.expect(!db.srmIsSet(id, db.cfg.interface_count));
    const absent = idOf(sys_other, 99);
    try testing.expect(db.srmSet(absent) == null);
    try testing.expect(!db.srmIsSet(absent, 0));
}

test "duplicate (same) insert: SSN on arrival, no SRM" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const wire = buildLsp(&buf, sys_other, 0, 5, 1000);
    _ = try db.insert(wire, 1, 0); // first time (newer)
    const id = idOf(sys_other, 0);
    db.clearSrm(id, 0);
    db.clearSrm(id, 2);
    db.clearSrm(id, 3); // pretend we flooded it everywhere

    // Same LSP arrives again on iface 3.
    const r = try db.insert(wire, 3, 1);
    try testing.expectEqual(Ordering.same, r.ordering);
    try testing.expect(!r.stored);
    const srm = db.srmSet(id).?;
    try testing.expectEqual(@as(usize, 0), srm.count()); // no new SRM
    try testing.expect(db.ssnSet(id).?.isSet(3)); // SSN (ack) on arrival
}

test "older insert: SRM on arrival only" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf1: [128]u8 = undefined;
    var buf2: [128]u8 = undefined;
    const newer = buildLsp(&buf1, sys_other, 0, 10, 1000);
    _ = try db.insert(newer, 1, 0);
    const id = idOf(sys_other, 0);
    db.clearSrm(id, 0);
    db.clearSrm(id, 2);
    db.clearSrm(id, 3);

    // An older sequence arrives on iface 3.
    const older = buildLsp(&buf2, sys_other, 0, 4, 1000);
    const r = try db.insert(older, 3, 1);
    try testing.expectEqual(Ordering.older, r.ordering);
    try testing.expect(!r.stored);
    const srm = db.srmSet(id).?;
    try testing.expect(srm.isSet(3)); // re-send our newer copy out arrival
    try testing.expectEqual(@as(usize, 1), srm.count());
    // Stored copy is still the newer sequence.
    try testing.expectEqual(@as(u32, 10), db.get(id, 1).?.sequence_number);
}

test "newer sequence replaces and re-floods" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf1: [128]u8 = undefined;
    var buf2: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf1, sys_other, 0, 1, 1000), 0, 0);
    const id = idOf(sys_other, 0);
    // A newer sequence on iface 1.
    const r = try db.insert(buildLsp(&buf2, sys_other, 0, 2, 1000), 1, 5);
    try testing.expect(r.stored);
    try testing.expectEqual(@as(u32, 2), db.get(id, 5).?.sequence_number);
    const srm = db.srmSet(id).?;
    try testing.expect(srm.isSet(0) and srm.isSet(2) and srm.isSet(3) and !srm.isSet(1));
}

test "locally-originated LSP (null arrival) floods every interface, no SSN" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const wire = buildLsp(&buf, sys_local, 0, 1, 1200);
    _ = try db.insert(wire, null, 0);
    const id = idOf(sys_local, 0);
    const srm = db.srmSet(id).?;
    try testing.expectEqual(@as(usize, 4), srm.count());
    try testing.expectEqual(@as(usize, 0), db.ssnSet(id).?.count());
    try testing.expect(db.get(id, 0).?.self_originated);
}

test "malformed LSP bytes are a typed error, store unchanged" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    try testing.expectError(error.BadDiscriminator, db.insert(&(@as([30]u8, @splat(0xFF))), 0, 0));
    try testing.expectEqual(@as(usize, 0), db.count());
}

test "capacity bound: a flood of distinct LSP-IDs is refused, not grown" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 3 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var i: u8 = 0;
    while (i < 3) : (i += 1) {
        _ = try db.insert(buildLsp(&buf, sys_other, i, 1, 1000), 0, 0);
    }
    try testing.expectEqual(@as(usize, 3), db.count());
    // The 4th distinct LSP-ID is refused.
    try testing.expectError(error.DatabaseFull, db.insert(buildLsp(&buf, sys_other, 9, 1, 1000), 0, 0));
    try testing.expectEqual(@as(usize, 3), db.count());
    // But updating an existing LSP-ID still works at capacity.
    const r = try db.insert(buildLsp(&buf, sys_other, 0, 2, 1000), 0, 1);
    try testing.expect(r.stored);
    try testing.expectEqual(@as(usize, 3), db.count());
}

test "purge for an unknown LSP is ignored (not stored)" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const purge = buildLsp(&buf, sys_other, 0, 3, 0); // zero lifetime
    const r = try db.insert(purge, 1, 0);
    try testing.expect(!r.stored);
    try testing.expectEqual(@as(usize, 0), db.count());
}

test "aging: keeps before expiry, purges at expiry, removes after ZeroAge" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .zero_age_lifetime = 60 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 100), 0, 0);
    const id = idOf(sys_other, 0);

    // Just before expiry (t=99): still present, lifetime 1.
    _ = db.tick(99);
    try testing.expectEqual(@as(u16, 1), db.remainingLifetime(id, 99).?);
    try testing.expect(!db.get(id, 99).?.is_purge);

    // At expiry (t=100): enters purge, lifetime 0, SRM set on all interfaces.
    const r1 = db.tick(100);
    try testing.expectEqual(@as(usize, 1), r1.entered_purge);
    try testing.expect(db.get(id, 100).?.is_purge);
    try testing.expectEqual(@as(u16, 0), db.remainingLifetime(id, 100).?);
    try testing.expectEqual(@as(usize, 2), db.srmSet(id).?.count());

    // Before ZeroAge hold ends (t=159): still held.
    _ = db.tick(159);
    try testing.expect(db.get(id, 159) != null);
    // After ZeroAge (t=160 = 100+60): removed.
    const r2 = db.tick(160);
    try testing.expectEqual(@as(usize, 1), r2.removed);
    try testing.expect(db.get(id, 160) == null);
}

// audit F7 regression: `srmIterator`/`ssnIterator`/`interfacesWithSrm` used to
// scan the whole database per call; they now read per-interface queues
// (`Lsdb.srm_queue`/`ssn_queue`) that are the *only* record of which LSP-IDs
// are flagged. That shape removes the "flag says set, queue says something
// else" class of bug by construction (there is only one representation to
// read) — but it introduces a different way for it to drift: an entry
// removed from `map` (purge-hold expiry, request timeout) must *also* be
// removed from every queue it was in, or `interfacesWithSrm` keeps reporting
// "something queued" on that circuit forever for an LSP that is gone. This
// pins that cleanup. It goes RED without `tick`'s `self.dequeueAll(key)`
// call: commenting that line out (verified by hand this session) makes
// `interfacesWithSrm()` after full removal still report both interfaces set,
// failing the final assertion below — `scripts/lib/capped zig build
// test-isis-lsdb` went from 0 to a failing test with that one line removed,
// reverted immediately after.
test "a removed entry's SRM/SSN queue membership does not survive it" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .zero_age_lifetime = 60 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 100), 0, 0);
    const id = idOf(sys_other, 0);

    // Reaches ZeroAge purge-hold: `setSrmAll` queues SRM on every interface
    // for this entry (the purge must be flooded).
    _ = db.tick(100);
    try testing.expect(db.get(id, 100).?.is_purge);
    try testing.expectEqual(@as(usize, 2), db.interfacesWithSrm().count());
    var sit = db.srmIterator(0);
    try testing.expect(sit.next() != null);

    // Past ZeroAgeLifetime: the entry is removed from `map` entirely. This is
    // the ONLY entry that ever queued anything, on either interface.
    const r = db.tick(160);
    try testing.expectEqual(@as(usize, 1), r.removed);
    try testing.expect(db.get(id, 160) == null);

    // The queues must have been cleaned up along with the entry — not just
    // filtered out at read time (`FlagIterator.next` already does that
    // defensively, which would otherwise mask exactly this leak).
    try testing.expectEqual(@as(usize, 0), db.interfacesWithSrm().count());
    var sit2 = db.srmIterator(0);
    try testing.expect(sit2.next() == null);
    var sit3 = db.srmIterator(1);
    try testing.expect(sit3.next() == null);
}

// W-B/isis-lsdb-F6 regression: `tick`'s removal pass used to collect victims
// into a scratch buffer that was only cleared implicitly by the old
// scan-per-removal loop. The collect-then-remove rewrite MUST clear that
// scratch buffer at the start of every `tick` call — otherwise a key removed
// in one tick lingers in the buffer and gets "removed" again (a no-op on the
// map, but `rep.removed` still counts it) the next time `tick` runs, even
// though nothing new actually left the store.
test "tick: a removal from an earlier tick does not phantom-inflate a later tick's report" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .zero_age_lifetime = 60 });
    defer db.deinit();
    var buf_a: [128]u8 = undefined;
    var buf_b: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf_a, sys_other, 0, 1, 100), 0, 0); // LSP A: expires at t=100
    _ = try db.insert(buildLsp(&buf_b, sys_other, 1, 1, 200), 0, 0); // LSP B: expires at t=200
    const id_a = idOf(sys_other, 0);
    const id_b = idOf(sys_other, 1);

    // t=100: A enters purge (dl=160). B is untouched.
    const r0 = db.tick(100);
    try testing.expectEqual(@as(usize, 1), r0.entered_purge);

    // t=160: A is actually removed. This is the tick whose scratch buffer
    // must not leak into the next call.
    const r1 = db.tick(160);
    try testing.expectEqual(@as(usize, 1), r1.removed);
    try testing.expect(db.get(id_a, 160) == null);

    // t=200: B enters purge — nothing is actually removed yet (B's ZeroAge
    // hold ends at 260). A correct report says `removed == 0` here; a stale
    // scratch buffer re-processing A's already-gone key would wrongly say 1.
    const r2 = db.tick(200);
    try testing.expectEqual(@as(usize, 1), r2.entered_purge);
    try testing.expectEqual(@as(usize, 0), r2.removed);
    try testing.expect(db.get(id_b, 200) != null);
}

test "self-originated near expiry is flagged for refresh, never purged" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .refresh_threshold = 50 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_local, 0, 1, 100), null, 0);
    const id = idOf(sys_local, 0);

    // t=49: lifetime 51 > threshold 50 → not yet flagged.
    _ = db.tick(49);
    try testing.expect(!db.refreshPending(id));
    // t=60: lifetime 40 <= threshold → refresh flagged, NOT purged.
    const r = db.tick(60);
    try testing.expectEqual(@as(usize, 1), r.refresh_flagged);
    try testing.expectEqual(@as(usize, 0), r.entered_purge);
    try testing.expect(db.refreshPending(id));
    // Even past its lifetime, a self LSP is not removed by aging.
    _ = db.tick(500);
    try testing.expect(db.get(id, 500) != null);
    try testing.expect(!db.get(id, 500).?.is_purge);
}

test "CSNP reconcile: lack→SSN, we-newer→SRM, they-newer→SSN, complete-missing→SRM" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var buf: [128]u8 = undefined;

    // We hold LSP #0 seq 10 (we are newer than the CSNP's seq 5) and LSP #1
    // seq 1 (the CSNP is newer, seq 9). We LACK #2 (the CSNP lists it). We hold
    // #3 which the CSNP does NOT list at all (completeness → flood).
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 10, 1000), 0, 0);
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 1000), 0, 0);
    _ = try db.insert(buildLsp(&buf, sys_other, 3, 7, 1000), 0, 0);
    // Clear the SRM the inserts set so the CSNP effect is what we assert.
    for ([_]u8{ 0, 1, 3 }) |n| {
        db.clearSrm(idOf(sys_other, n), 0);
        db.clearSrm(idOf(sys_other, n), 1);
    }

    // Build a CSNP covering the whole range listing #0(seq5), #1(seq9), #2(seq3).
    var cbuf: [256]u8 = undefined;
    var cb = isis.pdu.CsnpBuilder.init(&cbuf, .{
        .source_id = .{ sys_other[0], sys_other[1], sys_other[2], sys_other[3], sys_other[4], sys_other[5], 0 },
        .start_lsp_id = @splat(0),
        .end_lsp_id = @splat(0xFF),
    }) catch unreachable;
    const entries = [_]isis.tlvs.LspEntry{
        .{ .remaining_lifetime = 1000, .lsp_id = idOf(sys_other, 0), .sequence_number = 5, .checksum = 0x1111 },
        .{ .remaining_lifetime = 1000, .lsp_id = idOf(sys_other, 1), .sequence_number = 9, .checksum = 0x9999 },
        .{ .remaining_lifetime = 1000, .lsp_id = idOf(sys_other, 2), .sequence_number = 3, .checksum = 0x3333 },
    };
    isis.tlvs.addLspEntries(&cb.tlvs, &entries) catch unreachable;
    const cwire = cb.finish();
    const csnp = try isis.Csnp.decode(cwire);

    db.reconcileCsnp(csnp, 1, 0);

    // #0: ours (seq10) newer than CSNP (seq5) → SRM on iface 1.
    try testing.expect(db.srmSet(idOf(sys_other, 0)).?.isSet(1));
    // #1: CSNP (seq9) newer than ours (seq1) → SSN on iface 1.
    try testing.expect(db.ssnSet(idOf(sys_other, 1)).?.isSet(1));
    // #2: we lack it → a request placeholder with SSN on iface 1.
    try testing.expect(db.get(idOf(sys_other, 2), 0).?.is_request);
    try testing.expect(db.ssnSet(idOf(sys_other, 2)).?.isSet(1));
    // #3: we hold it but the CSNP omitted it → completeness → SRM on iface 1.
    try testing.expect(db.srmSet(idOf(sys_other, 3)).?.isSet(1));
}

test "summarise fills LSP-Entries for the range, skipping request placeholders" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 4, 900), 0, 0);
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 6, 900), 0, 0);

    var out: [8]isis.tlvs.LspEntry = undefined;
    const n = db.summarise(&out, @splat(0), @splat(0xFF), 0);
    try testing.expectEqual(@as(usize, 2), n);
    // Both entries present with their sequence numbers, in ascending LSP-ID
    // order (fragment 0 before fragment 1).
    try testing.expectEqual(idOf(sys_other, 0), out[0].lsp_id);
    try testing.expectEqual(@as(u32, 4), out[0].sequence_number);
    try testing.expectEqual(idOf(sys_other, 1), out[1].lsp_id);
    try testing.expectEqual(@as(u32, 6), out[1].sequence_number);
}

// Regression (audit W2 `isis-lsdb` F5; the mechanism behind `isis-flood` F1).
// `summarise` used to truncate at `out.len` in the hash map's ARBITRARY
// iteration order, while its doc told callers to "paginate" — which is not
// definable without an order. A caller with an undersized `out` therefore
// emitted a CSNP claiming completeness over `[start, end]` while omitting a
// run-dependent subset, and the peer's `reconcileCsnp` (ISO/IEC 10589 §7.3.15.2:
// a CSNP is authoritative-complete for its range) flooded every omitted LSP back
// at us — an undersized buffer converted into a self-inflicted flood rather than
// a truncation error. The contract is now: ascending LSP-ID order, and
// truncation drops the TAIL of the range.
test "summarise truncates as an ordered prefix, not an arbitrary hash-order subset" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 64 });
    defer db.deinit();
    var buf: [128]u8 = undefined;

    // 32 fragments, inserted in a scrambled order so hash-order != ID order and
    // != insertion order. Fragment number IS the low octet of the LSP-ID, so the
    // expected ordered prefix is exactly fragments 0..k-1.
    const scramble = [_]u8{ 17, 3, 28, 9, 0, 31, 12, 5, 22, 1, 30, 8, 19, 2, 26, 14, 6, 23, 11, 29, 4, 16, 25, 7, 20, 13, 27, 10, 24, 15, 21, 18 };
    for (scramble) |frag| _ = try db.insert(buildLsp(&buf, sys_other, frag, 1, 900), 0, 0);
    try testing.expectEqual(@as(usize, 32), db.count());

    // Undersized buffer: 8 slots for 32 in-range entries.
    var out: [8]isis.tlvs.LspEntry = undefined;
    const n = db.summarise(&out, @splat(0), @splat(0xFF), 0);
    try testing.expectEqual(@as(usize, 8), n);
    // The kept set is the 8 SMALLEST LSP-IDs, ascending — the range's prefix.
    for (out[0..n], 0..) |e, k| {
        try testing.expectEqual(idOf(sys_other, @intCast(k)), e.lsp_id);
        if (k > 0) try testing.expect(std.mem.order(u8, &out[k - 1].lsp_id, &e.lsp_id) == .lt);
    }

    // Because the prefix is ordered, the range the caller may honestly advertise
    // is computable — `[start, out[n-1].lsp_id]` — and re-summarising exactly
    // that window returns the same n entries and nothing more. That is what
    // makes a CSNP's completeness claim truthful under truncation.
    var out2: [8]isis.tlvs.LspEntry = undefined;
    const n2 = db.summarise(&out2, @splat(0), out[n - 1].lsp_id, 0);
    try testing.expectEqual(n, n2);
    try testing.expectEqualSlices(isis.tlvs.LspEntry, out[0..n], out2[0..n2]);

    // The next page resumes at the successor and is likewise a prefix.
    var next_start = out[n - 1].lsp_id;
    next_start[7] += 1;
    const n3 = db.summarise(&out2, next_start, @splat(0xFF), 0);
    try testing.expectEqual(@as(usize, 8), n3);
    for (out2[0..n3], 0..) |e, k| try testing.expectEqual(idOf(sys_other, @intCast(8 + k)), e.lsp_id);

    // A buffer that is big enough returns the whole range, still ascending.
    var big: [64]isis.tlvs.LspEntry = undefined;
    const nb = db.summarise(&big, @splat(0), @splat(0xFF), 0);
    try testing.expectEqual(@as(usize, 32), nb);
    for (big[0..nb], 0..) |e, k| try testing.expectEqual(idOf(sys_other, @intCast(k)), e.lsp_id);
}

test "determinism: identical (ops, now) streams yield identical flag state" {
    const Run = struct {
        fn drive(alloc: std.mem.Allocator) !struct { srm0: usize, ssn0: usize, cnt: usize } {
            var db = Lsdb.init(alloc, testCfg());
            defer db.deinit();
            var buf: [128]u8 = undefined;
            _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 2, 0);
            _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 1000), 1, 0);
            _ = try db.insert(buildLsp(&buf, sys_other, 0, 2, 1000), 0, 5);
            _ = db.tick(10);
            return .{
                .srm0 = db.srmSet(idOf(sys_other, 0)).?.count(),
                .ssn0 = db.ssnSet(idOf(sys_other, 0)).?.count(),
                .cnt = db.count(),
            };
        }
    };
    const a = try Run.drive(testing.allocator);
    const b = try Run.drive(testing.allocator);
    try testing.expectEqual(a.srm0, b.srm0);
    try testing.expectEqual(a.ssn0, b.ssn0);
    try testing.expectEqual(a.cnt, b.cnt);
}

test "broadcast interface: newer LSP received on it is not SSN-acked" {
    var bcast = InterfaceSet.empty;
    bcast.set(2);
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 4, .capacity = 8, .broadcast_interfaces = bcast });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 2, 0);
    const id = idOf(sys_other, 0);
    // Arrived on broadcast iface 2 → no SSN anywhere.
    try testing.expectEqual(@as(usize, 0), db.ssnSet(id).?.count());
    // SRM still set on the other circuits.
    try testing.expect(db.srmSet(id).?.isSet(0));
}

test "broadcast interface: a CSNP entry newer than ours, or one we lack, is requested with SSN on it" {
    var bcast = InterfaceSet.empty;
    bcast.set(2);
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 4, .capacity = 8, .broadcast_interfaces = bcast });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 0, 0);
    const held = idOf(sys_other, 0);
    const lacking = idOf(sys_other, 1);
    const entries = [_]isis.tlvs.LspEntry{
        .{ .remaining_lifetime = 1000, .lsp_id = held, .sequence_number = 5, .checksum = 0x1111 },
        .{ .remaining_lifetime = 1000, .lsp_id = lacking, .sequence_number = 1, .checksum = 0x2222 },
    };
    var cbuf: [256]u8 = undefined;
    const csnp = try isis.Csnp.decode(buildCsnp(&cbuf, &entries));
    db.reconcileCsnp(csnp, 2, 0);
    // The DIS's CSNP is answered with a request on the broadcast circuit...
    try testing.expect(db.ssnSet(held).?.isSet(2));
    try testing.expect(db.ssnSet(lacking).?.isSet(2));
    // ...and a second CSNP keeps asking for the placeholder.
    db.clearSsn(lacking, 2);
    db.reconcileCsnp(csnp, 2, 1);
    try testing.expect(db.ssnSet(lacking).?.isSet(2));
}

// ── regression: ISO 10589 receive-side self-defences (hostile on-link peer) ───
//
// IS-IS in this deployment model is unauthenticated (SPEC §8 defers RFC
// 5304/5310), so every input below is one an on-link party can simply send.

/// Build a CSNP over the whole LSP-ID range listing `entries`.
fn buildCsnp(buf: []u8, entries: []const isis.tlvs.LspEntry) []const u8 {
    var cb = isis.pdu.CsnpBuilder.init(buf, .{
        .source_id = .{ 0xDE, 0xAD, 0, 0, 0, 0, 0 },
        .start_lsp_id = @splat(0),
        .end_lsp_id = @splat(0xFF),
    }) catch unreachable;
    isis.tlvs.addLspEntries(&cb.tlvs, entries) catch unreachable;
    return cb.finish();
}

/// `n` LSP-Entries for LSP-IDs that do not exist anywhere and never will.
fn fabricatedEntries(comptime n: u8) [n]isis.tlvs.LspEntry {
    var out: [n]isis.tlvs.LspEntry = undefined;
    for (&out, 0..) |*e, i| e.* = .{
        .remaining_lifetime = 1000,
        .lsp_id = idOf(.{ 0xDE, 0xAD, 0, 0, 0, @intCast(i) }, 0),
        .sequence_number = 1,
        .checksum = 0x4242,
    };
    return out;
}

test "hostile CSNP: fabricated LSP-IDs cannot starve genuine LSPs (request budget)" {
    // capacity 8 ⇒ default request budget max(1, 8/4) = 2.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();

    var cbuf: [512]u8 = undefined;
    const entries = fabricatedEntries(8);
    const csnp = try isis.Csnp.decode(buildCsnp(&cbuf, &entries));
    db.reconcileCsnp(csnp, 1, 0);

    // Placeholders are budgeted separately, not admitted wholesale.
    try testing.expectEqual(@as(usize, 2), db.count());

    // ...so genuine LSPs still get in — the availability property the module's
    // capacity note claims (root.zig:29-33) and which F1 showed was false.
    var buf: [128]u8 = undefined;
    var n: u8 = 0;
    while (n < 6) : (n += 1) {
        const r = try db.insert(buildLsp(&buf, sys_other, n, 1, 1000), 0, 0);
        try testing.expect(r.stored);
    }
    try testing.expectEqual(@as(usize, 8), db.count());
}

test "request placeholders are not immortal: they time out and return their slot" {
    var db = Lsdb.init(testing.allocator, .{
        .local_system_id = sys_local,
        .interface_count = 2,
        .capacity = 8,
        .request_capacity = 4,
        .request_timeout = 60,
    });
    defer db.deinit();

    var cbuf: [512]u8 = undefined;
    const entries = fabricatedEntries(4);
    const csnp = try isis.Csnp.decode(buildCsnp(&cbuf, &entries));
    db.reconcileCsnp(csnp, 1, 0);
    try testing.expectEqual(@as(usize, 4), db.count());

    // Just inside the request window: still requested.
    const r1 = db.tick(59);
    try testing.expectEqual(@as(usize, 0), r1.requests_expired);
    try testing.expectEqual(@as(usize, 4), db.count());

    // At the window: dropped (a later CSNP re-requests, as the code anticipates).
    const r2 = db.tick(60);
    try testing.expectEqual(@as(usize, 4), r2.requests_expired);
    try testing.expectEqual(@as(usize, 0), r2.removed);
    try testing.expectEqual(@as(usize, 0), db.count());

    // The budget came back with them.
    db.reconcileCsnp(csnp, 1, 60);
    try testing.expectEqual(@as(usize, 4), db.count());
}

test "request placeholders: the SHIPPED default timeout (Config omits request_timeout) is 60, not just 'the configured value'" {
    // F9 (2026-08-11 re-audit): the test above sets `.request_timeout = 60`
    // explicitly in its own `Config`, so it re-asserts its own literal and
    // never touches the shipped default. This test omits the field —
    // exercising `Config.request_timeout`'s default (`default_request_timeout`)
    // — and writes the boundary as the literal 60 directly, so a change to
    // the constant moves these numbers out from under the test instead of
    // moving with it.
    var db = Lsdb.init(testing.allocator, .{
        .local_system_id = sys_local,
        .interface_count = 2,
        .capacity = 8,
        .request_capacity = 4,
        // request_timeout: deliberately NOT set — this is the point.
    });
    defer db.deinit();

    var cbuf: [512]u8 = undefined;
    const entries = fabricatedEntries(4);
    const csnp = try isis.Csnp.decode(buildCsnp(&cbuf, &entries));
    db.reconcileCsnp(csnp, 1, 0);
    try testing.expectEqual(@as(usize, 4), db.count());

    // Just inside the shipped default window: still requested.
    const r1 = db.tick(59);
    try testing.expectEqual(@as(usize, 0), r1.requests_expired);
    try testing.expectEqual(@as(usize, 4), db.count());

    // At the shipped default window: dropped.
    const r2 = db.tick(60);
    try testing.expectEqual(@as(usize, 4), r2.requests_expired);
    try testing.expectEqual(@as(usize, 0), r2.removed);
    try testing.expectEqual(@as(usize, 0), db.count());
}

test "own LSP (§7.3.16.1): a peer's purge of our self-originated LSP is refused" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 4, .capacity = 8, .zero_age_lifetime = 60 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var pbuf: [128]u8 = undefined;

    _ = try db.insert(buildLsp(&buf, sys_local, 0, 5, 1200), null, 0);
    const id = idOf(sys_local, 0);
    for ([_]u8{ 0, 1, 2, 3 }) |i| db.clearSrm(id, i);

    // The attack: a lifetime-0, seq-6 header for OUR LSP-ID arrives on iface 1.
    const r = try db.insert(buildLsp(&pbuf, sys_local, 0, 6, 0), 1, 1);
    try testing.expect(!r.stored);
    try testing.expectEqual(@as(?u32, 6), r.self_challenge);

    // Our copy is untouched and is NOT in the purge hold.
    const v = db.get(id, 1).?;
    try testing.expectEqual(@as(u32, 5), v.sequence_number);
    try testing.expect(!v.is_purge);
    try testing.expectEqual(@as(u32, 6), v.challenge_sequence);
    // The owner is signalled, and we re-assert on every circuit (FRR's own_lsp
    // branch floods the corrected LSP on all circuits, arrival included).
    try testing.expect(db.refreshPending(id));
    try testing.expectEqual(@as(usize, 4), db.srmSet(id).?.count());
    try testing.expectEqual(@as(usize, 0), db.ssnSet(id).?.count());

    // Far past ZeroAgeLifetime our own LSP is still there (F2: it was deleted).
    _ = db.tick(500);
    try testing.expect(db.get(id, 500) != null);
}

test "own LSP (§7.3.16.1): a peer cannot claim the top of our sequence space" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const id = idOf(sys_local, 1);

    // An LSP-ID of ours that we are not currently originating.
    const r = try db.insert(buildLsp(&buf, sys_local, 1, max_sequence_number, 1000), 2, 0);
    try testing.expect(!r.stored);
    try testing.expectEqual(@as(?u32, max_sequence_number), r.self_challenge);
    try testing.expect(db.get(id, 0) == null);

    // We can still originate it — the lockout (F3) is gone.
    const own = try db.insert(buildLsp(&buf, sys_local, 1, 7, 1000), null, 1);
    try testing.expect(own.stored);
    try testing.expectEqual(@as(u32, 7), db.get(id, 1).?.sequence_number);
}

test "sequence exhaustion (§7.3.16.1): originating at the top of the space is a typed error" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;

    // A copy at 2^32-1 could never be superseded → refuse to originate it; ISO
    // requires purge-and-wait-MaxAge instead.
    try testing.expectError(
        error.SequenceExhausted,
        db.insert(buildLsp(&buf, sys_local, 0, max_sequence_number, 1000), null, 0),
    );
    try testing.expectEqual(@as(usize, 0), db.count());

    // A *neighbour's* LSP at the top of the space is unaffected — the rule is
    // about our own origination, not about what we may store for others.
    const r = try db.insert(buildLsp(&buf, sys_other, 0, max_sequence_number, 1000), 0, 0);
    try testing.expect(r.stored);
}

test "own LSP: purge AND sequence-lockout together still leave us able to re-originate" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .zero_age_lifetime = 60 });
    defer db.deinit();
    var b0: [128]u8 = undefined;
    var b1: [128]u8 = undefined;
    const id0 = idOf(sys_local, 0);
    const id1 = idOf(sys_local, 1);

    _ = try db.insert(buildLsp(&b0, sys_local, 0, 5, 1200), null, 0);

    // The whole attack in one pass on one circuit: purge the live fragment,
    // and claim 2^32-1 for a fragment we hold none of.
    _ = try db.insert(buildLsp(&b0, sys_local, 0, 6, 0), 1, 1);
    _ = try db.insert(buildLsp(&b1, sys_local, 1, max_sequence_number, 1000), 1, 1);

    _ = db.tick(500); // far past ZeroAgeLifetime

    try testing.expectEqual(@as(u32, 5), db.get(id0, 500).?.sequence_number);
    try testing.expect(db.get(id1, 500) == null);

    // The owner re-originates above the recorded challenge; both land.
    const challenge = db.get(id0, 500).?.challenge_sequence;
    try testing.expectEqual(@as(u32, 6), challenge);
    try testing.expect((try db.insert(buildLsp(&b0, sys_local, 0, challenge + 1, 1200), null, 501)).stored);
    try testing.expect((try db.insert(buildLsp(&b1, sys_local, 1, 7, 1200), null, 501)).stored);
    try testing.expectEqual(@as(u32, 7), db.get(id0, 501).?.sequence_number);
    try testing.expectEqual(@as(u32, 7), db.get(id1, 501).?.sequence_number);
    // Re-origination clears the challenge record.
    try testing.expectEqual(@as(u32, 0), db.get(id0, 501).?.challenge_sequence);
    try testing.expect(!db.refreshPending(id0));
}

test "own LSP: an SNP never makes us request our own LSP-ID" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var cbuf: [512]u8 = undefined;

    _ = try db.insert(buildLsp(&buf, sys_local, 0, 5, 1200), null, 0);
    const id0 = idOf(sys_local, 0);
    const id1 = idOf(sys_local, 1);
    db.clearSrm(id0, 0);
    db.clearSrm(id0, 1);

    // A neighbour summarises OUR LSP-IDs: fragment 0 at a higher sequence than
    // ours, fragment 1 which we do not originate at all.
    const entries = [_]isis.tlvs.LspEntry{
        .{ .remaining_lifetime = 1000, .lsp_id = id0, .sequence_number = 99, .checksum = 0x9999 },
        .{ .remaining_lifetime = 1000, .lsp_id = id1, .sequence_number = 99, .checksum = 0x9999 },
    };
    const csnp = try isis.Csnp.decode(buildCsnp(&cbuf, &entries));
    db.reconcileCsnp(csnp, 1, 0);

    // No placeholder for an LSP-ID that is ours to originate, and no SSN: we
    // never ask a neighbour for our own LSP.
    try testing.expect(db.get(id1, 0) == null);
    try testing.expectEqual(@as(usize, 1), db.count());
    try testing.expectEqual(@as(usize, 0), db.ssnSet(id0).?.count());
    // Instead: assert ownership (SRM) and tell the owner to re-originate.
    try testing.expect(db.srmSet(id0).?.isSet(1));
    try testing.expect(db.refreshPending(id0));
    try testing.expectEqual(@as(u32, 99), db.get(id0, 0).?.challenge_sequence);
}

// ── regression: ISO 10589 §7.3.14.2 e) — discard a bad-checksum LSP on receipt ─
//
// The clause the §7.3.16.1(d) tie-break presupposes. Without it, an equal
// sequence number plus an arbitrary checksum byte-pair is enough to replace a
// stored LSP's content and have us re-flood it (audit W2-28 / `isis` F3).

/// Build an LSP carrying a Dynamic Hostname (#137) TLV, so a replacement is
/// observable as *content*, not just as header fields.
fn buildNamedLsp(buf: []u8, sys: [6]u8, lsp_num: u8, seq: u32, life: u16, name: []const u8, overload: bool) []const u8 {
    var b = isis.pdu.LspBuilder.init(buf, .{
        .remaining_lifetime = life,
        .lsp_id = .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0, lsp_num },
        .sequence_number = seq,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = overload, .is_type = 1 },
    }) catch unreachable;
    isis.tlvs.addHostname(&b.tlvs, name) catch unreachable;
    return b.finishStamped();
}

fn hostnameOf(db: *Lsdb, id: LspId, now: Time) ?[]const u8 {
    const view = db.get(id, now) orelse return null;
    const lsp = isis.Lsp.decode(view.bytes) catch return null;
    return isis.tlv.findFirst(lsp.tlv_bytes, isis.tlvs.code.dynamic_hostname) catch null;
}

test "§7.3.14.2: equal sequence + forged checksum can no longer replace an LSP's content" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    const id = idOf(sys_other, 0);

    // The legitimate LSP, as a conformant neighbour originates it.
    var good: [128]u8 = undefined;
    const legit = buildNamedLsp(&good, sys_other, 0, 9, 1000, "legit", false);
    try testing.expect((try db.insert(legit, 2, 0)).stored);
    for ([_]u8{ 0, 1, 3 }) |i| db.clearSrm(id, i);

    // The attack (audit PROBE-B): the SAME LSP-ID at the SAME sequence number,
    // different content, and an arbitrary checksum. §7.3.16.1(d) would have
    // called it `.newer`; §7.3.14.2 discards it before the comparison runs.
    var evil: [128]u8 = undefined;
    var eb = isis.pdu.LspBuilder.init(&evil, .{
        .remaining_lifetime = 1000,
        .lsp_id = id,
        .sequence_number = 9,
        .checksum = 0xDEAD,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = true, .is_type = 1 },
    }) catch unreachable;
    try isis.tlvs.addHostname(&eb.tlvs, "EVIL!");
    try testing.expectError(error.CorruptedLsp, db.insert(eb.finish(), 1, 1));

    // Nothing moved: content, flags, sequence, and the flooding flags.
    try testing.expectEqualStrings("legit", hostnameOf(&db, id, 1).?);
    try testing.expect(!db.get(id, 1).?.flags.overload);
    try testing.expectEqual(@as(u32, 9), db.get(id, 1).?.sequence_number);
    try testing.expectEqual(@as(usize, 0), db.srmSet(id).?.count());
    try testing.expectEqual(@as(usize, 1), db.count());
}

test "§7.3.14.2: a zero checksum on a live LSP is a checksum error (RFC 3719 §7)" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    const id = idOf(sys_other, 0);

    var good: [128]u8 = undefined;
    _ = try db.insert(buildNamedLsp(&good, sys_other, 0, 9, 1000, "legit", false), 2, 0);

    // Zero is the "not computed" marker, not a value — waving it through would
    // leave clause (d) reachable with `checksum = 0`, i.e. the hole still open.
    var evil: [128]u8 = undefined;
    var eb = isis.pdu.LspBuilder.init(&evil, .{
        .remaining_lifetime = 1000,
        .lsp_id = id,
        .sequence_number = 9,
        .checksum = 0,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = true, .is_type = 1 },
    }) catch unreachable;
    try isis.tlvs.addHostname(&eb.tlvs, "EVIL!");
    try testing.expectError(error.CorruptedLsp, db.insert(eb.finish(), 1, 1));
    try testing.expectEqualStrings("legit", hostnameOf(&db, id, 1).?);

    // Same for a brand-new LSP-ID: a live LSP with no checksum never enters.
    var fresh: [128]u8 = undefined;
    try testing.expectError(
        error.CorruptedLsp,
        db.insert(buildLspRawCsum(&fresh, sys_other, 5, 1, 1000, 0), 1, 1),
    );
    try testing.expectEqual(@as(usize, 1), db.count());
}

test "§7.3.14.2: one flipped body octet is discarded, the stored copy survives" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    const id = idOf(sys_other, 0);

    var good: [128]u8 = undefined;
    const legit = buildNamedLsp(&good, sys_other, 0, 9, 1000, "legit", false);
    _ = try db.insert(legit, 2, 0);

    // Corrupt exactly one octet of the covered region, keeping the checksum —
    // the memory-corruption case §7.3.11 exists to detect.
    var corrupt: [128]u8 = undefined;
    @memcpy(corrupt[0..legit.len], legit);
    corrupt[legit.len - 1] ^= 0x01;
    try testing.expectError(error.CorruptedLsp, db.insert(corrupt[0..legit.len], 1, 1));
    try testing.expectEqualStrings("legit", hostnameOf(&db, id, 1).?);
}

test "§7.3.14.2 exemptions: purge, local origination, and in-transit aging still pass" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 4, .capacity = 8 });
    defer db.deinit();

    // (1) Local origination is not a receive path: the generation layer stamps
    // (`LspBuilder.finishStamped`), so an unstamped local insert is accepted.
    var lbuf: [128]u8 = undefined;
    try testing.expect((try db.insert(buildLspRawCsum(&lbuf, sys_local, 0, 1, 1200, 0), null, 0)).stored);

    // (2) A purge keeps only the header (§7.3.16.4 b), so its checksum cannot
    // match the body it was computed over. `draft-li-isis-error-lsp-processing`
    // §4 Fig 1: test Remaining Lifetime first, never checksum a purge.
    var obuf: [128]u8 = undefined;
    const other_id = idOf(sys_other, 0);
    _ = try db.insert(buildNamedLsp(&obuf, sys_other, 0, 4, 1000, "peer", false), 1, 0);
    var pbuf: [128]u8 = undefined;
    const purge = buildLspRawCsum(&pbuf, sys_other, 0, 5, 0, 0xBEEF); // stale checksum
    const pr = try db.insert(purge, 1, 1);
    try testing.expect(pr.stored);
    try testing.expect(db.get(other_id, 1).?.is_purge);
    // ...and the zero-checksum form some implementations send is equally fine.
    var p2: [128]u8 = undefined;
    _ = try db.insert(buildLspRawCsum(&p2, sys_other, 1, 5, 0, 0), 1, 1);

    // (3) §7.3.16.3 requires a transit IS to DECREMENT Remaining Lifetime
    // without recomputing the checksum — §7.3.11 excludes that field precisely
    // so it can. An LSP aged in flight must still be accepted.
    var abuf: [128]u8 = undefined;
    const fresh = buildNamedLsp(&abuf, sys_other, 2, 2, 1200, "aged", false);
    var aged: [128]u8 = undefined;
    @memcpy(aged[0..fresh.len], fresh);
    std.mem.writeInt(u16, aged[10..12], 137, .big); // as a neighbour would
    try testing.expect((try db.insert(aged[0..fresh.len], 1, 2)).stored);
    try testing.expectEqual(@as(u16, 137), db.get(idOf(sys_other, 2), 2).?.remaining_lifetime);
}

// ── regression: ISO 10589 §7.3.16.4 b) — a purge is retained as a HEADER ─────
//
// The purge is exempt from the §7.3.14.2 e) checksum discard above (its body is
// gone by definition, so the carried checksum cannot cover it). That exemption
// is sound only while the body really is discarded — otherwise "zero Remaining
// Lifetime" is a content-injection primitive that no checksum defends, which is
// exactly what the checksum work was meant to close. Audit BD-20.

/// Build a zero-lifetime LSP that nevertheless carries a full TLV body, with a
/// checksum of the sender's choosing: the wire image of a hostile purge. No
/// conformant IS emits this — §7.3.16.4 b) makes the purger send the header —
/// and an on-link party needs nothing but a socket to send it.
fn buildFatPurge(buf: []u8, sys: [6]u8, lsp_num: u8, seq: u32, name: []const u8, csum: u16) []const u8 {
    var b = isis.pdu.LspBuilder.init(buf, .{
        .remaining_lifetime = 0,
        .lsp_id = .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0, lsp_num },
        .sequence_number = seq,
        .checksum = csum,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = true, .is_type = 1 },
    }) catch unreachable;
    isis.tlvs.addHostname(&b.tlvs, name) catch unreachable;
    return b.finish();
}

test "§7.3.16.4 b): a hostile purge's TLV body is not retained and not re-flooded" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    const id = idOf(sys_other, 0);

    // A conformant neighbour's LSP, whose content a reader can observe.
    var good: [128]u8 = undefined;
    _ = try db.insert(buildNamedLsp(&good, sys_other, 0, 4, 1000, "legit", false), 1, 0);
    try testing.expectEqualStrings("legit", hostnameOf(&db, id, 0).?);

    // The attack: a zero-lifetime PDU for the same LSP-ID at a higher sequence,
    // carrying a body and any checksum at all. It IS a valid purge (§7.3.16.1 —
    // a higher sequence wins) and is stored as one; what must not survive is the
    // body it smuggled.
    var evil: [128]u8 = undefined;
    const r = try db.insert(buildFatPurge(&evil, sys_other, 0, 5, "EVIL!", 0xBEEF), 1, 1);
    try testing.expect(r.stored);
    const v = db.get(id, 1).?;
    try testing.expect(v.is_purge);

    // §7.3.16.4 b): only the header is retained.
    try testing.expectEqual(@as(usize, isis.pdu.lsp_fixed_len), v.bytes.len);
    const stored = try isis.Lsp.decode(v.bytes);
    try testing.expectEqual(@as(u16, isis.pdu.lsp_fixed_len), stored.pdu_length);
    try testing.expectEqual(@as(usize, 0), stored.tlv_bytes.len);
    // Nothing a reader can observe — not the injected name, not the old one.
    try testing.expect(hostnameOf(&db, id, 1) == null);
    // The header fields the comparison and the CSNP summary still need survive.
    try testing.expectEqual(@as(u32, 5), stored.sequence_number);
    try testing.expectEqual(@as(u16, 0), stored.remaining_lifetime);

    // And the flooding layer re-transmits exactly those header octets: the
    // purge is SRM-flagged on every circuit, and what it hands out is a header.
    var it = db.srmIterator(0);
    const queued = it.next().?;
    try testing.expectEqual(@as(usize, isis.pdu.lsp_fixed_len), queued.bytes.len);
    try testing.expectEqual(@as(usize, 0), (try isis.Lsp.decode(queued.bytes)).tlv_bytes.len);

    // Truncation is per-copy, not sticky: the next legitimate LSP for this
    // LSP-ID is stored with its body intact and is observable again.
    var back: [128]u8 = undefined;
    try testing.expect((try db.insert(buildNamedLsp(&back, sys_other, 0, 6, 1000, "back", false), 1, 2)).stored);
    try testing.expect(!db.get(id, 2).?.is_purge);
    try testing.expectEqualStrings("back", hostnameOf(&db, id, 2).?);
}

test "§7.3.16.4 b): an LSP that AGES into the purge hold is flooded as a header, lifetime 0" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .zero_age_lifetime = 60 });
    defer db.deinit();
    const id = idOf(sys_other, 0);

    var buf: [128]u8 = undefined;
    _ = try db.insert(buildNamedLsp(&buf, sys_other, 0, 4, 100, "peer", false), 1, 0);
    try testing.expectEqualStrings("peer", hostnameOf(&db, id, 0).?);

    // At expiry the entry enters the purge hold with SRM set on every circuit
    // "to flood the purge" — so the bytes it hands out must BE a purge.
    try testing.expectEqual(@as(usize, 1), db.tick(100).entered_purge);
    const v = db.get(id, 100).?;
    try testing.expect(v.is_purge);
    const stored = try isis.Lsp.decode(v.bytes);
    try testing.expectEqual(@as(usize, 0), stored.tlv_bytes.len);
    // Remaining Lifetime 0 on the wire, not the 100 it was originated with —
    // otherwise the "purge" we flood is an ordinary LSP and the removal never
    // propagates.
    try testing.expectEqual(@as(u16, 0), stored.remaining_lifetime);
    try testing.expectEqual(@as(u16, isis.pdu.lsp_fixed_len), stored.pdu_length);

    // A neighbour receiving those exact octets records a purge, not a live LSP.
    var peer = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer peer.deinit();
    _ = try peer.insert(buildNamedLsp(&buf, sys_other, 0, 4, 100, "peer", false), 1, 0);
    _ = try peer.insert(v.bytes, 0, 1);
    try testing.expect(peer.get(id, 1).?.is_purge);
    try testing.expect(hostnameOf(&peer, id, 1) == null);
}

// ── regression: §7.3.16.4 b) retains the header's CHECKSUM verbatim ──────────
//
// `stampPurgeHeader` rewrites exactly two fields (PDU Length, Remaining
// Lifetime). Leaving the Checksum field alone is a decision, not an oversight:
// note 36 has the check "succeed even though the data portion is not present",
// i.e. the field survives a purge and is simply not re-verified. Nothing pinned
// it — the audit zeroed the checksum in `dupeRetainedBytes` and all three
// dependent suites stayed green (BD-25). The consequence a zeroing would have is
// not local: the retained octets are what `srmIterator` re-floods, and a peer
// holding the same purge compares the incoming checksum against its own under
// §7.3.16.1 — with the stored copy a purge, clause (d) does not apply, so an
// altered checksum makes an identical purge compare `.older` and the peer
// re-sends its copy back at us. A purge ping-pong, from one zeroed field.

test "§7.3.16.4 b): the retained purge header keeps its Checksum verbatim, on both paths" {
    const id = idOf(sys_other, 0);

    // (1) Receive path (`dupeRetainedBytes`): a purge arriving with a body is
    // truncated to its header, and that header carries the checksum it arrived
    // with — the same value the entry reports to `summarise`.
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var good: [128]u8 = undefined;
    _ = try db.insert(buildNamedLsp(&good, sys_other, 0, 4, 1000, "legit", false), 1, 0);
    var evil: [128]u8 = undefined;
    _ = try db.insert(buildFatPurge(&evil, sys_other, 0, 5, "EVIL!", 0xBEEF), 1, 1);
    const v = db.get(id, 1).?;
    try testing.expect(v.is_purge);
    try testing.expectEqual(@as(u16, 0xBEEF), (try isis.Lsp.decode(v.bytes)).checksum);
    // The flooded octets and the CSNP summary must agree, or a neighbour's SNP
    // reconciliation sees a difference that does not exist.
    try testing.expectEqual(v.checksum, (try isis.Lsp.decode(v.bytes)).checksum);

    // (2) Aging path (`retainHeaderOnly`): an LSP that ages into the purge hold
    // keeps the checksum of the copy that expired.
    var aged = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .zero_age_lifetime = 60 });
    defer aged.deinit();
    var abuf: [128]u8 = undefined;
    const live = buildNamedLsp(&abuf, sys_other, 0, 4, 100, "peer", false);
    const live_csum = (try isis.Lsp.decode(live)).checksum;
    try testing.expect(live_csum != 0); // §7.3.11 never yields zero (RFC 3719 §7)
    _ = try aged.insert(live, 1, 0);
    try testing.expectEqual(@as(usize, 1), aged.tick(100).entered_purge);
    try testing.expectEqual(live_csum, (try isis.Lsp.decode(aged.get(id, 100).?.bytes)).checksum);

    // (3) The consequence, end to end: a peer that already holds this purge must
    // recognise our re-flooded header as IDENTICAL (§7.3.16.1(a)) and stay
    // quiet. If the retained header's checksum were rewritten, clause (a) would
    // miss, clause (d) would not fire (the stored copy is a purge), and the peer
    // would grade it `.older` and re-send its copy back out the arrival circuit.
    var peer = Lsdb.init(testing.allocator, testCfg());
    defer peer.deinit();
    var pgood: [128]u8 = undefined;
    _ = try peer.insert(buildNamedLsp(&pgood, sys_other, 0, 4, 1000, "legit", false), 1, 0);
    var pevil: [128]u8 = undefined;
    _ = try peer.insert(buildFatPurge(&pevil, sys_other, 0, 5, "EVIL!", 0xBEEF), 1, 1);
    var i: u8 = 0;
    while (i < 4) : (i += 1) peer.clearSrm(id, i); // that flood already happened
    const r = try peer.insert(v.bytes, 0, 2);
    try testing.expectEqual(Ordering.same, r.ordering);
    try testing.expect(!peer.srmSet(id).?.isSet(0));
}

test "same/older arrivals: same acks (clears SRM there), older clears a pending SSN there" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var obuf: [128]u8 = undefined;
    const wire = buildLsp(&buf, sys_other, 0, 5, 1000);
    const id = idOf(sys_other, 0);

    // Locally injected: SRM on every circuit. The same copy arriving on 1 is
    // an implicit ack there and nowhere else.
    _ = try db.insert(wire, null, 0);
    try testing.expectEqual(Ordering.same, (try db.insert(wire, 1, 1)).ordering);
    try testing.expect(!db.srmIsSet(id, 1));
    try testing.expect(db.srmIsSet(id, 0) and db.srmIsSet(id, 2));

    // SSN pending on 1 (from that same arrival); an OLDER copy then arrives
    // on 1: we flood ours there instead of acknowledging.
    try testing.expect(db.ssnSet(id).?.isSet(1));
    try testing.expectEqual(Ordering.older, (try db.insert(buildLsp(&obuf, sys_other, 0, 4, 1000), 1, 2)).ordering);
    try testing.expect(db.srmIsSet(id, 1));
    try testing.expect(!db.ssnSet(id).?.isSet(1));
}

test "own LSP: an identical echo is an ack, not a challenge; challenge_sequence only rises" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var pbuf: [128]u8 = undefined;
    const wire = buildLsp(&buf, sys_local, 0, 5, 1000);
    const id = idOf(sys_local, 0);
    _ = try db.insert(wire, null, 0);

    const echo = try db.insert(wire, 1, 1);
    try testing.expectEqual(Ordering.same, echo.ordering);
    try testing.expectEqual(@as(?u32, null), echo.self_challenge);
    try testing.expect(!db.refreshPending(id));
    try testing.expect(!db.srmIsSet(id, 1));
    try testing.expect(db.ssnSet(id).?.isSet(1));

    // Two challenges, the second lower: the highest one is what we must beat.
    // The first also withdraws the pending ack on 1: we re-flood instead.
    _ = try db.insert(buildLsp(&pbuf, sys_local, 0, 10, 1000), 2, 2);
    try testing.expectEqual(@as(usize, 0), db.ssnSet(id).?.count());
    _ = try db.insert(buildLsp(&pbuf, sys_local, 0, 7, 1000), 2, 3);
    try testing.expectEqual(@as(u32, 10), db.get(id, 3).?.challenge_sequence);
    // The same through an SNP: a lower newer entry does not lower it either.
    var cbuf: [256]u8 = undefined;
    const lower = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1000, .lsp_id = id, .sequence_number = 8, .checksum = 0x4242 }};
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &lower)), 1, 4);
    try testing.expectEqual(@as(u32, 10), db.get(id, 4).?.challenge_sequence);
}

test "own LSP: an SNP entry identical to ours clears SRM on that circuit" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const wire = buildLsp(&buf, sys_local, 0, 5, 1000);
    const id = idOf(sys_local, 0);
    _ = try db.insert(wire, null, 0);
    const v = db.get(id, 0).?;
    var cbuf: [256]u8 = undefined;
    const same = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1000, .lsp_id = id, .sequence_number = 5, .checksum = v.checksum }};
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &same)), 1, 0);
    try testing.expect(!db.srmIsSet(id, 1));
    try testing.expect(db.srmIsSet(id, 0));
}

test "CSNP completeness: a listed-identical LSP gets no SRM, and a request placeholder is never flooded" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 5, 1000), 0, 0);
    const id = idOf(sys_other, 0);
    db.clearSrm(id, 1);
    const csum = db.get(id, 0).?.checksum;

    // First CSNP: lists our LSP identically and asks for one we lack.
    var cbuf: [256]u8 = undefined;
    const want = idOf(sys_other, 9);
    const first = [_]isis.tlvs.LspEntry{
        .{ .remaining_lifetime = 1000, .lsp_id = id, .sequence_number = 5, .checksum = csum },
        .{ .remaining_lifetime = 1000, .lsp_id = want, .sequence_number = 3, .checksum = 0x3333 },
    };
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &first)), 1, 0);
    try testing.expect(!db.srmIsSet(id, 1));
    try testing.expect(db.get(want, 0).?.is_request);

    // Second CSNP omits the requested one: it is a placeholder, nothing to send.
    const second = [_]isis.tlvs.LspEntry{first[0]};
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &second)), 1, 1);
    try testing.expect(!db.srmIsSet(want, 1));
    try testing.expect(!db.srmIsSet(id, 1));
}

test "CSNP completeness is skipped when the entry stream is malformed" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 3, 7, 1000), 0, 0);
    const id = idOf(sys_other, 3);
    db.clearSrm(id, 1);

    // A CSNP that does not list #3, followed by a TLV header claiming 200
    // octets with none behind it (PDU length patched to include it).
    var cbuf: [256]u8 = undefined;
    const listed = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1000, .lsp_id = idOf(sys_other, 1), .sequence_number = 1, .checksum = 0x1111 }};
    const good = buildCsnp(&cbuf, &listed);
    cbuf[good.len] = isis.tlvs.code.lsp_entries;
    cbuf[good.len + 1] = 200;
    const total = good.len + 2;
    std.mem.writeInt(u16, cbuf[8..10], @intCast(total), .big);
    db.reconcileCsnp(try isis.Csnp.decode(cbuf[0..total]), 1, 0);
    // Not a complete summary, so its silence about #3 proves nothing.
    try testing.expect(!db.srmIsSet(id, 1));
    // The same CSNP without the trailer is complete: #3 is flooded.
    std.mem.writeInt(u16, cbuf[8..10], @intCast(good.len), .big);
    db.reconcileCsnp(try isis.Csnp.decode(good), 1, 0);
    try testing.expect(db.srmIsSet(id, 1));
}

test "SNP: an all-zero entry for an unknown LSP requests nothing; a full store requests nothing" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 2, .request_capacity = 2 });
    defer db.deinit();
    var cbuf: [256]u8 = undefined;
    const zero = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 0, .lsp_id = idOf(sys_other, 7), .sequence_number = 0, .checksum = 0 }};
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &zero)), 1, 0);
    try testing.expectEqual(@as(usize, 0), db.count());

    // Fill to capacity with real LSPs; a request then has no room.
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 0, 0);
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 1000), 0, 0);
    const ask = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1000, .lsp_id = idOf(sys_other, 8), .sequence_number = 1, .checksum = 0x4242 }};
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &ask)), 1, 0);
    try testing.expectEqual(@as(usize, 2), db.count());
    try testing.expect(db.get(idOf(sys_other, 8), 0) == null);
}

test "request placeholder: any real copy fills it (even seq 0) and returns its budget slot" {
    // capacity 8, request budget 1.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .request_capacity = 1 });
    defer db.deinit();
    var cbuf: [256]u8 = undefined;
    const a = idOf(sys_other, 1);
    const b = idOf(sys_other, 2);
    const ask_a = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1000, .lsp_id = a, .sequence_number = 3, .checksum = 0x3333 }};
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &ask_a)), 1, 0);
    try testing.expect(db.get(a, 0).?.is_request);

    var buf: [128]u8 = undefined;
    const r = try db.insert(buildLsp(&buf, sys_other, 1, 0, 1000), 1, 0);
    try testing.expect(r.stored);
    try testing.expect(!db.get(a, 0).?.is_request);

    // The single request slot is free again.
    const ask_b = [_]isis.tlvs.LspEntry{.{ .remaining_lifetime = 1000, .lsp_id = b, .sequence_number = 3, .checksum = 0x3333 }};
    db.reconcileCsnp(try isis.Csnp.decode(buildCsnp(&cbuf, &ask_b)), 1, 0);
    try testing.expect(db.get(b, 0).?.is_request);
}

test "refresh: flagged exactly at the threshold, and counted once" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .refresh_threshold = 50 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_local, 0, 1, 100), null, 0);
    // t=50: remaining 50 == threshold → flagged.
    try testing.expectEqual(@as(usize, 1), db.tick(50).refresh_flagged);
    // Still pending at the next tick: not counted again.
    try testing.expectEqual(@as(usize, 0), db.tick(51).refresh_flagged);
}

test "an aged-out purge reads lifetime 0 at any query time; srmIsSet past the circuit table is false" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 10), 0, 0);
    const id = idOf(sys_other, 0);
    _ = db.tick(10);
    try testing.expect(db.get(id, 10).?.is_purge);
    // A reader that asks at an earlier time (isis-sim reads at 0) still sees
    // the purge's zero lifetime, not the pre-expiry countdown.
    try testing.expectEqual(@as(?u16, 0), db.remainingLifetime(id, 0));
    try testing.expect(!db.srmIsSet(id, max_interfaces));
    try testing.expect(!db.srmIsSet(id, 255));
}

test "srmIterator walks the LSPs queued for one circuit" {
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), null, 0);
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 1000), null, 0);
    var it = db.srmIterator(0);
    var n: usize = 0;
    while (it.next()) |item| {
        try testing.expect(item.bytes.len > 0);
        n += 1;
    }
    try testing.expectEqual(@as(usize, 2), n);
}

test "a store with more than 32 circuits floods on every one and reads past the last flagged circuit as empty" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = max_interfaces, .capacity = 8 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 200, 0);
    const id = idOf(sys_other, 0);
    // Newer from circuit 200: SRM on every circuit but 200, SSN on 200.
    const srm = db.srmSet(id).?;
    try testing.expectEqual(@as(usize, max_interfaces - 1), srm.count());
    try testing.expect(!srm.isSet(200) and srm.isSet(0) and srm.isSet(254));
    try testing.expect(db.ssnSet(id).?.isSet(200));
    try testing.expect(db.srmIsSet(id, 254));
    db.clearSrm(id, 254);
    try testing.expect(!db.srmIsSet(id, 254));
    var it = db.srmIterator(100);
    try testing.expect(it.next() != null);
    // A circuit nothing was ever flagged on (queue never allocated) is empty.
    var small = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer small.deinit();
    var it2 = small.srmIterator(40);
    try testing.expect(it2.next() == null);
    small.clearSrm(id, 40);
    small.clearSsn(id, 40);
}

test "LSPDBOverload: DatabaseFull sets the state; tick clears it after the recovery wait below capacity" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 2, .overload_recovery = 30, .zero_age_lifetime = 10 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    try testing.expect(!db.isOverloaded());
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 20), 0, 0);
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 1000), 0, 0);
    try testing.expect(!db.isOverloaded()); // exactly full is not overload
    // An update of a stored LSP-ID at capacity is not a shed.
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 2, 1000), 0, 0);
    try testing.expect(!db.isOverloaded());
    try testing.expectError(error.DatabaseFull, db.insert(buildLsp(&buf, sys_other, 2, 1, 1000), 0, 1));
    try testing.expect(db.isOverloaded());
    try testing.expectEqual(@as(usize, 2), db.count()); // shed: store unchanged
    // Still full: no recovery timer.
    try testing.expect(!db.tick(5).overload_cleared);
    try testing.expect(db.isOverloaded());
    // LSP 0 ages out (t=20), purge hold 10 -> removed at t=30: room again.
    _ = db.tick(20);
    const r = db.tick(30);
    try testing.expectEqual(@as(usize, 1), r.removed);
    try testing.expect(db.isOverloaded()); // the wait starts now
    try testing.expect(!db.tick(59).overload_cleared);
    try testing.expect(db.isOverloaded());
    // A DatabaseFull during the wait restarts it.
    _ = try db.insert(buildLsp(&buf, sys_other, 3, 1, 1000), 0, 60);
    try testing.expectError(error.DatabaseFull, db.insert(buildLsp(&buf, sys_other, 4, 1, 1000), 0, 60));
    try testing.expect(!db.tick(61).overload_cleared);
}

test "LSPDBOverload: recovery clears exactly at the end of the wait; the switch keeps the state clear" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1, .overload_recovery = 30, .zero_age_lifetime = 10 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 5), 0, 0);
    try testing.expectError(error.DatabaseFull, db.insert(buildLsp(&buf, sys_other, 1, 1, 1000), 0, 0));
    try testing.expect(db.isOverloaded());
    _ = db.tick(5); // purge hold until 15
    _ = db.tick(15); // removed; recovery wait starts: clears at 45
    try testing.expect(db.isOverloaded());
    try testing.expect(!db.tick(44).overload_cleared);
    const r = db.tick(45);
    try testing.expect(r.overload_cleared);
    try testing.expect(!db.isOverloaded());
    try testing.expect(!db.tick(46).overload_cleared);

    var off = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1, .lspdb_overload = false });
    defer off.deinit();
    _ = try off.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 0, 0);
    try testing.expectError(error.DatabaseFull, off.insert(buildLsp(&buf, sys_other, 1, 1, 1000), 0, 0));
    try testing.expect(!off.isOverloaded());
}

test "RFC 7987 lifetime floor: a received live LSP below the floor is stored and aged from the floor" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .lifetime_floor = 1200 });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 5), 0, 0);
    const id = idOf(sys_other, 0);
    try testing.expectEqual(@as(?u16, 1195), db.remainingLifetime(id, 5));
    // The stored PDU carries the raised lifetime.
    const l = try isis.Lsp.decode(db.get(id, 0).?.bytes);
    try testing.expectEqual(@as(u16, 1200), l.remaining_lifetime);
    // Not purged at its received lifetime.
    try testing.expectEqual(@as(usize, 0), db.tick(6).entered_purge);
    // A value at or above the floor is kept; a newer LSP is floored again.
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 1300), 0, 0);
    try testing.expectEqual(@as(?u16, 1300), db.remainingLifetime(idOf(sys_other, 1), 0));
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 2, 100), 0, 10);
    try testing.expectEqual(@as(?u16, 1200), db.remainingLifetime(id, 10));
    // A purge is not raised; a locally originated LSP is not raised.
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 3, 0), 0, 11);
    try testing.expect(db.get(id, 11).?.is_purge);
    _ = try db.insert(buildLsp(&buf, sys_local, 0, 1, 50), null, 0);
    try testing.expectEqual(@as(?u16, 50), db.remainingLifetime(idOf(sys_local, 0), 0));
    // Off (the default): the received lifetime is kept.
    var plain = Lsdb.init(testing.allocator, testCfg());
    defer plain.deinit();
    _ = try plain.insert(buildLsp(&buf, sys_other, 0, 1, 5), 0, 0);
    try testing.expectEqual(@as(?u16, 5), plain.remainingLifetime(id, 0));
}

test "RFC 6232: an aged-out purge carries our system id in a #13 TLV when purge_originator is set" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .purge_originator = true });
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const orig = buildLsp(&buf, sys_other, 0, 7, 10);
    const orig_csum = (try isis.Lsp.decode(orig)).checksum;
    _ = try db.insert(orig, 0, 0);
    try testing.expectEqual(@as(usize, 1), db.tick(10).entered_purge);
    const bytes = db.get(idOf(sys_other, 0), 10).?.bytes;
    const p = try isis.Lsp.decode(bytes);
    try testing.expectEqual(@as(u16, 0), p.remaining_lifetime);
    try testing.expectEqual(orig_csum, p.checksum);
    try testing.expectEqual(isis.pdu.lsp_fixed_len + 2 + 7, bytes.len);
    var it = p.tlvIterator();
    const t = (try it.next()).?;
    try testing.expectEqual(@as(u8, 13), t.code);
    try testing.expectEqualSlices(u8, &([_]u8{1} ++ sys_local), t.value);
    try testing.expect((try it.next()) == null);
    // Default off: the header alone, as before.
    var plain = Lsdb.init(testing.allocator, testCfg());
    defer plain.deinit();
    _ = try plain.insert(orig, 0, 0);
    _ = plain.tick(10);
    try testing.expectEqual(isis.pdu.lsp_fixed_len, plain.get(idOf(sys_other, 0), 10).?.bytes.len);
}

test "panic sweep: an allocation failure while storing a new LSP leaves the database unchanged" {
    var buf: [128]u8 = undefined;
    const wire = buildLsp(&buf, sys_other, 0, 1, 1000);
    // Not `checkAllAllocationFailures`: the flag queues drop an id under
    // memory pressure on purpose, so an induced failure may be swallowed.
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        var db = Lsdb.init(failing.allocator(), testCfg());
        defer db.deinit();
        if (db.insert(wire, 0, 0)) |r| {
            try testing.expect(r.stored);
            try testing.expectEqual(@as(usize, 1), db.count());
        } else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            try testing.expectEqual(@as(usize, 0), db.count());
            try testing.expect(db.get(idOf(sys_other, 0), 0) == null);
        }
        if (!failing.has_induced_failure) break;
    }
    // The PDU copy and the map's table are the two the insert cannot go without.
    try testing.expect(fail_index >= 2);
}

test "panic sweep: deadlines at the end of the clock saturate" {
    const end = std.math.maxInt(Time);
    var cfg = testCfg();
    cfg.capacity = 2;
    var db = Lsdb.init(testing.allocator, cfg);
    defer db.deinit();
    var buf: [128]u8 = undefined;
    // A new LSP, a purge of it, and a second one that ages out.
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 1000), 0, end - 2000);
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 2, 0), 0, end - 1);
    try testing.expect(db.get(idOf(sys_other, 0), end - 1).?.is_purge);
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 1), 0, end - 30);
    // The store is full: the next LSP-ID puts it into overload.
    try testing.expectError(error.DatabaseFull, db.insert(buildLsp(&buf, sys_other, 2, 1, 1000), 0, end - 30));
    const rep = db.tick(end - 2);
    try testing.expectEqual(@as(usize, 1), rep.entered_purge);
    try testing.expectEqual(@as(usize, 0), rep.removed);
    // Both purge holds reach to the end of the clock, not past it.
    try testing.expectEqual(@as(usize, 2), db.tick(end).removed);
    // The recovery deadline was set by that tick; the next one reaches it.
    try testing.expect(db.tick(end).overload_cleared);
}

test "panic sweep: a request placeholder made at the end of the clock still times out there" {
    const end = std.math.maxInt(Time);
    var db = Lsdb.init(testing.allocator, testCfg());
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var psnp = try isis.pdu.PsnpBuilder.init(&buf, .{ .source_id = .{ 0, 0, 0, 0, 0, 0xB, 0 } });
    try isis.tlvs.addLspEntries(&psnp.tlvs, &.{.{ .remaining_lifetime = 100, .lsp_id = idOf(sys_other, 0), .sequence_number = 1, .checksum = 1 }});
    db.reconcilePsnp(try isis.Psnp.decode(psnp.finish()), 0, end - 1);
    try testing.expectEqual(@as(usize, 0), db.tick(end - 1).requests_expired);
    try testing.expectEqual(@as(usize, 1), db.tick(end).requests_expired);
}

test "a circuit index past interface_count queues nothing" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    const id: LspId = .{ 1, 2, 3, 4, 5, 6, 0, 0 };
    db.queueSrm(id, 1);
    db.queueSsn(id, 2);
    db.queueSrm(id, 200);
    try testing.expectEqual(@as(usize, 1), db.srm_queue.len(1));
    try testing.expectEqual(@as(usize, 0), db.srm_queue.len(200));
    try testing.expectEqual(@as(usize, 0), db.ssn_queue.len(2));
}
