// SPDX-License-Identifier: MIT

//! The IS-IS flooding transmit scheduler (ISO/IEC 10589 §7.3.15 + §7.3.16.3/.4)
//! for point-to-point circuits: turn the `isis-lsdb` per-interface SRM (flood an
//! LSP) and SSN (acknowledge/request via a PSNP) flag sets into the concrete,
//! ordered PDUs to transmit, with correct pacing, and update the LSDB flags as it
//! goes.
//!
//! Pure and time-injected, exactly like the sibling `isis-adj` FSM and the
//! `isis-lsdb` store: the scheduler owns no clock, no timer, and no socket. The
//! caller supplies a monotonic `now`, the set of interfaces that currently hold
//! an Up adjacency (derived from `isis-adj`, an INPUT here — this module does not
//! depend on `isis-adj`), a caller-owned `out` slice for the effects and a
//! caller-owned `scratch` byte buffer to serialise SNP PDUs into, and calls
//! `poll`. It then physically sends the returned effects. Determinism: the same
//! `(lsdb OPERATION SEQUENCE, now sequence, up set)` yields the same effects.
//! Not the same lsdb *state*: LSP transmit order comes from `db.srmIterator`,
//! which `isis-lsdb` defines as `srm_queue[iface]`'s insertion order — the
//! order SRM was most recently set on that circuit, i.e. a function of
//! history. Two stores with identical content built by different operation
//! sequences flood the same LSPs in different orders (probed: the same six
//! LSPs inserted forward vs reverse come out reversed). Content-determinism
//! would need a sorted walk and is not what this provides.
//!
//! ## The retransmit / pacing model (P2P) — where SRM is *actually* cleared
//! On a point-to-point circuit an LSP is flooded and then **retransmitted** every
//! `minimum_lsp_transmission_interval` (ISO `minimumLSPTransmissionInterval`,
//! default 5) until the neighbour **acknowledges** it with a PSNP. Sending the LSP
//! does **not** clear its SRM flag — the `isis-lsdb` clears SRM only on the ack
//! path (`reconcilePsnp`, whose per-entry `same` result unsets SRM on the circuit)
//! or on a superseding update. So this scheduler never clears SRM itself; it only
//! tracks a per-`(lsp, iface)` **last-sent time** and re-emits an SRM-flagged LSP
//! once `now - last_sent >= interval`. (The broadcast/LAN rule — SRM cleared on
//! send, the DIS's CSNP doing the sync — is deliberately out of scope; see
//! `../SPEC.md`.)
//!
//! ## The CSNP series (ISO/IEC 10589 §7.3.15.2) — a range is a *claim*
//! A CSNP asserts that it lists **every** LSP the sender holds in the inclusive
//! `[Start, End]` range it carries; a receiver that holds an in-range LSP the
//! CSNP omitted concludes the sender lacks it and floods it back. So a summary
//! that does not fit one buffer may never round its last range up to
//! `FF…FF` — it advertises only the sub-range it actually enumerated, sets
//! `truncated`, and resumes from `End + 1` on the next `poll` (per circuit).
//! The cadence timer is re-armed only when a series reaches the top of the
//! space. See `emitCsnp`.
//!
//! The last-sent map is bounded by the number of currently-SRM-flagged
//! `(lsp, iface)` pairs — itself bounded by the LSDB's own capacity — because each
//! `poll` first prunes entries whose SRM is no longer set (acked, cleared, or the
//! LSP removed). Nothing grows without limit. The map keeps no mark where an
//! entry was removed and hashes under a key of this scheduler's own, so neither
//! hours of flooding nor LSP ids chosen by a neighbour make a lookup slower
//! (`../SPEC.md` § 7).

const std = @import("std");
const keyedhash = @import("keyedhash");
const isis = @import("isis");
const lsdb_mod = @import("isis-lsdb");
const snp = @import("snp.zig");

/// Caller-supplied monotonic tick — same abstract unit as `isis-lsdb`/`isis-adj`.
/// The intervals below are in this same unit.
pub const Time = lsdb_mod.Time;
pub const LspId = lsdb_mod.LspId;
pub const InterfaceSet = lsdb_mod.InterfaceSet;
pub const Lsdb = lsdb_mod.Lsdb;
pub const LspEntry = isis.tlvs.LspEntry;

/// The comptime ceiling on circuits, inherited from `isis-lsdb` (the flag bitset
/// width). An interface index is a `u8 < max_interfaces`.
pub const max_interfaces = lsdb_mod.max_interfaces;

/// ISO 10589 `minimumLSPTransmissionInterval` (§7.3.16.3/.4): the minimum gap
/// between retransmissions of one LSP on a circuit. Default 5 (seconds, in the
/// reference unit).
pub const default_min_lsp_transmission_interval: Time = 5;

/// ISO 10589 `completeSNPInterval` (§7.3.15.2): the periodic CSNP cadence on a
/// circuit. Default 10 (seconds).
pub const default_complete_snp_interval: Time = 10;

/// ISO 10589 `partialSNPInterval` (§7.3.15.4): how long a circuit's pending
/// acknowledgements and requests wait before one PSNP carries them all. Default 2
/// (seconds), RFC 9681 §3's "reasonable value" and FRR's default; no jitter.
pub const default_partial_snp_interval: Time = 2;

/// Default per-PDU entry cap = one #9 TLV (see `snp.max_entries_per_pdu`).
pub const default_lsp_entries_per_pdu: usize = snp.max_entries_per_pdu;

/// The comptime ceiling on entries collected for one interface's PSNP/CSNP
/// summary in a single `poll` (a stack buffer, no allocation). A DB larger than
/// this is summarised in **several** polls for that circuit: each poll advertises
/// a narrower `[start, end]` window that it can enumerate completely, and the
/// next poll resumes at the following LSP-ID (see `emitCsnp` and `../SPEC.md`).
/// A CSNP never claims a range whose contents it did not list.
pub const max_summary_entries: usize = 256;

/// The kind of PDU an `Effect` tells the caller to transmit.
pub const PduKind = enum { lsp, psnp, csnp };

/// One thing to physically send: the circuit, the PDU kind, and the bytes. For a
/// `.lsp` the bytes point into the LSDB's owned copy (zero-copy); for `.psnp` /
/// `.csnp` they point into the caller's `scratch` buffer. Both are valid until
/// the next `poll` or the next mutation of the LSDB — read/send them before then.
pub const Effect = struct {
    iface: u8,
    kind: PduKind,
    bytes: []const u8,
};

/// The outcome of a `poll`.
pub const PollResult = struct {
    /// The ordered effects to transmit — a prefix of the caller's `out` slice.
    effects: []const Effect,
    /// The absolute time (in `now` units) at which the caller should next `poll`:
    /// the minimum over the next paced LSP retransmit and the next periodic CSNP.
    /// `null` when there is nothing pending (no Up interface). When `truncated`,
    /// this is `now` (poll again immediately to make progress).
    next_wakeup: ?Time,
    /// The `out` slice, the `scratch` buffer, or a per-interface burst budget
    /// filled before all pending work was emitted — or a CSNP series that has
    /// not yet advertised the top of the LSP-ID space (§7.3.15.2, see the file
    /// header). The caller should send what it got and `poll` again immediately
    /// (`next_wakeup == now`).
    truncated: bool,
};

/// Static per-scheduler configuration. Immutable for the life of the `Scheduler`.
pub const Config = struct {
    /// Our 6-octet system id — stamped into the source-id of the CSNP/PSNP we
    /// generate (system-id ++ a zero circuit-id octet).
    local_system_id: [6]u8,
    /// Emit L2 (else L1) CSNP/PSNP PDU types. One `Scheduler` serves one level.
    is_l2: bool = false,
    /// `minimumLSPTransmissionInterval`: the per-`(lsp, iface)` retransmit gate.
    min_lsp_transmission_interval: Time = default_min_lsp_transmission_interval,
    /// `completeSNPInterval`: the periodic CSNP cadence per circuit.
    complete_snp_interval: Time = default_complete_snp_interval,
    /// `partialSNPInterval`: the first SSN flag set on a circuit starts this timer
    /// and the PSNP that clears the flags goes out when it runs out, so a burst of
    /// received LSPs is acknowledged by one PSNP instead of one per poll. 0 sends
    /// PSNPs on the first poll that sees a flag.
    partial_snp_interval: Time = default_partial_snp_interval,
    /// Entries packed into each generated PSNP/CSNP (`1..=snp.max_entries_per_pdu`).
    /// Set small in tests to force chunking; a real deployment leaves it at the
    /// one-TLV maximum.
    lsp_entries_per_pdu: usize = default_lsp_entries_per_pdu,
    /// The maximum LSP transmit effects emitted for one circuit in one `poll` — a
    /// simple burst/output bound standing in for ISO's fine-grained inter-LSP
    /// transmit pacing (see `../SPEC.md §pacing`). Hitting it sets `truncated`.
    max_lsps_per_iface_per_poll: usize = 64,
    /// Pace LSP retransmission by `min_lsp_transmission_interval`. `false` disables
    /// the last-sent gate (re-send an SRM-flagged LSP on every poll) — this is the
    /// module's **positive control**: a test flips it off to prove the pacing gate
    /// has teeth (without it the pace-boundary test would go RED).
    pace_lsp_retransmit: bool = true,
    /// Authentication keys of the circuits (RFC 5304 / RFC 5310; same shape and
    /// meaning as `isis-lsdb`'s `Config.auth_keys`, pass the same slice). When
    /// non-empty, every CSNP and PSNP this scheduler generates is signed with
    /// `auth_keys[0]` (`snp.buildCsnpSigned`); the rest are for the receive
    /// side (rollover) and are not used here. LSPs are NOT touched: they are
    /// flooded as stored, byte for byte, with their originator's #10 — a
    /// forwarder never re-signs (RFC 5304 §2: the digest is the originator's;
    /// lifetime and checksum are outside it so ageing needs no new signature).
    /// Borrowed: must outlive the `Scheduler`. Empty = unauthenticated (the
    /// default; output is byte-identical to a build without this field).
    auth_keys: []const isis.auth.Key = &.{},
    /// Whether SNPs are signed when `auth_keys` is set (default `true`: holo,
    /// Junos and IOS sign SNPs). `false` = unsigned SNPs for a peer that does
    /// not use SNP authentication (FRR isisd default); set it to the same value
    /// as `isis-lsdb`'s `Config.auth_snp`. Ignored without `auth_keys`.
    auth_snp: bool = true,
    /// Largest SNP PDU to build, in octets (the link's MTU less its framing,
    /// e.g. 1492 on Ethernet): the entries of a CSNP or PSNP are packed into as
    /// many #9 TLVs as fit, as FRR does, so a 4096-LSP database takes about 47
    /// CSNPs instead of 274. 0 (the default) keeps one #9 TLV per PDU, byte for
    /// byte what this scheduler always built; `lsp_entries_per_pdu` then sets
    /// the count and is ignored when this is non-zero.
    snp_pdu_len: u16 = 0,
    /// The circuits that are **broadcast** (LAN); pass the same set as `isis-lsdb`'s
    /// `Config.broadcast_interfaces`. On these SRM is cleared when the LSP is sent
    /// (there is no per-neighbour acknowledgement: ISO 10589 §7.3.15.1, RFC 8405
    /// §2), and the periodic CSNP goes out only while this system is the DIS of
    /// the circuit (`setDis`); every other system learns what it lacks from the
    /// DIS's CSNP and asks for it with a PSNP.
    broadcast_interfaces: InterfaceSet = InterfaceSet.empty,
    /// The circuits on which LSPs are never flooded out (RFC 2973 `mesh-group
    /// blocked`): their SRM flags stay set and nothing is sent. CSNPs and PSNPs
    /// are not affected.
    blocked_interfaces: InterfaceSet = InterfaceSet.empty,
    /// `minimumLSPTransmissionInterval` of ISO 10589 §7.3.15.1: the gap between two
    /// LSPs sent on one circuit, in the caller's `Time` unit (33 ms by default in
    /// the standard, so a unit coarser than that needs the burst cap instead). With
    /// a non-zero gap a poll sends at most one LSP per circuit and `next_wakeup`
    /// names the instant the next may go. 0 (the default) keeps the burst cap,
    /// `max_lsps_per_iface_per_poll`, as the only bound.
    lsp_transmit_gap: Time = 0,
};

/// The per-`(lsp, iface)` key of the last-sent map.
const Key = struct { id: LspId, iface: u8 };

/// An array hash map, not `std.HashMap`: every poll removes the pairs whose
/// SRM cleared, and `std.HashMap` leaves a mark in each such slot that later
/// lookups of an absent pair walk over (measured in `l2forward`, SPEC § "The
/// FDB under churn"). Removal here moves the last entry into the hole. The
/// hash is keyed because LSP ids are chosen by neighbours.
const LastSent = keyedhash.AutoArrayHashMap(Key, Time);
const LastSentContext = keyedhash.AutoArrayContext(Key);

/// The point-to-point flooding transmit scheduler. Single-owner: one caller/loop
/// drives it; it holds no shared state and takes a lock nowhere. Allocator-backed
/// only for the bounded last-sent map (see the file header for the bound).
pub const Scheduler = struct {
    alloc: std.mem.Allocator,
    cfg: Config,
    /// Last transmit time per SRM-flagged `(lsp, iface)`. Pruned every `poll`.
    last_sent: LastSent = .empty,
    /// The key `last_sent` hashes under: this scheduler's own, never shown.
    hash_key: keyedhash.Key,
    /// Reusable scratch of the transmit pass: the pairs whose SRM a broadcast
    /// circuit clears once its burst is out (no per-poll allocation after warmup).
    victims: std.ArrayListUnmanaged(Key) = .empty,
    /// Absolute next-CSNP time per circuit, and whether it has been primed.
    csnp_next: [max_interfaces]Time = @splat(0),
    csnp_primed: [max_interfaces]bool = @splat(false),
    /// Resume point of an in-progress CSNP series per circuit: the LSP-ID the
    /// next CSNP's advertised range must start at. `min_lsp_id` means no series
    /// is in progress (the next cadence tick starts a fresh one). A database
    /// larger than one summary buffer is advertised across several polls; until
    /// the series reaches `max_lsp_id` the cadence timer is not re-armed.
    csnp_cursor: [max_interfaces]LspId = @splat(snp.min_lsp_id),
    /// When the PSNP for a circuit's pending SSN flags is due; null while none is
    /// pending. Started by the first poll that sees a flag.
    psnp_due: [max_interfaces]?Time = @splat(null),
    /// The broadcast circuits on which this system is the DIS (`setDis`).
    dis: InterfaceSet = InterfaceSet.empty,
    /// Earliest instant the next LSP may leave each circuit (`lsp_transmit_gap`).
    lsp_next: [max_interfaces]Time = @splat(0),

    /// The `up` set the previous `poll` saw, so this one can spot the Down->Up
    /// edge. Per-circuit scheduling state describes an ADJACENCY, and an
    /// adjacency that went Down and came back is a different one: it has seen
    /// none of our database. Without the edge, `csnp_primed` fired once per
    /// circuit for the life of the process and a flap mid-series left
    /// `csnp_cursor` parked, so the new neighbour's first CSNP started
    /// somewhere in the middle of the ID space and the bottom of it went
    /// unadvertised for a full `complete_snp_interval`.
    prev_up: InterfaceSet = InterfaceSet.empty,

    pub fn init(alloc: std.mem.Allocator, cfg: Config) Scheduler {
        return .{ .alloc = alloc, .cfg = cfg, .hash_key = .local() };
    }

    fn lastSentContext(self: *const Scheduler) LastSentContext {
        return .{ .key = self.hash_key };
    }

    /// Remove every last-sent entry `drop` names, in one pass from the end:
    /// `swapRemoveAt` moves the last entry into the hole, and that one was
    /// already looked at.
    fn dropLastSent(self: *Scheduler, context: anytype, comptime drop: fn (@TypeOf(context), Key) bool) void {
        var i = self.last_sent.count();
        while (i > 0) {
            i -= 1;
            if (drop(context, self.last_sent.keys()[i])) self.last_sent.swapRemoveAtContext(i, self.lastSentContext());
        }
    }

    pub fn deinit(self: *Scheduler) void {
        self.last_sent.deinit(self.alloc);
        self.victims.deinit(self.alloc);
    }

    /// Tell the scheduler this system became (or stopped being) the DIS of a
    /// broadcast circuit, from the election in `isis-dis`. The first periodic CSNP
    /// of a new DIS goes out on the next poll, then every `complete_snp_interval`;
    /// a system that is not the DIS sends none on that circuit. No effect on a
    /// point-to-point circuit.
    pub fn setDis(self: *Scheduler, iface: u8, is_dis: bool) void {
        if (iface >= max_interfaces) return; // no such circuit: `poll` visits 0..254
        if (is_dis == self.dis.isSet(iface)) return;
        if (is_dis) {
            self.dis.set(iface);
            self.csnp_primed[iface] = false;
            self.csnp_cursor[iface] = snp.min_lsp_id;
        } else self.dis.unset(iface);
    }

    /// The key CSNPs/PSNPs are signed with, or null for unsigned SNPs.
    /// Entries per generated SNP: what fits `snp_pdu_len`, else the configured
    /// count clamped to one #9 TLV (see the clamp comments at the callers).
    fn entriesPerPdu(self: *const Scheduler, kind: snp.SnpKind) usize {
        if (self.cfg.snp_pdu_len != 0) return snp.entriesFitting(self.cfg.snp_pdu_len, kind, self.snpKey());
        return std.math.clamp(self.cfg.lsp_entries_per_pdu, 1, snp.max_entries_per_pdu);
    }

    fn snpKey(self: *const Scheduler) ?isis.auth.Key {
        if (self.cfg.auth_keys.len == 0 or !self.cfg.auth_snp) return null;
        return self.cfg.auth_keys[0];
    }

    fn sourceId(self: *const Scheduler) [7]u8 {
        var s: [7]u8 = undefined;
        @memcpy(s[0..6], &self.cfg.local_system_id);
        s[6] = 0; // circuit-id octet (P2P: zero)
        return s;
    }

    /// Drop last-sent entries whose SRM is no longer set — the map's bound.
    /// Allocates nothing, so no entry outlives its flag for want of memory.
    fn prune(self: *Scheduler, db: *Lsdb) void {
        self.dropLastSent(db, struct {
            fn drop(d: *Lsdb, k: Key) bool {
                // `srmIsSet`, not `srmSet(...).?.isSet(...)`: the latter builds the
                // whole per-interface set (one hash lookup per circuit) to read one
                // bit, once per tracked pair, on every poll.
                return !d.srmIsSet(k.id, k.iface);
            }
        }.drop);
    }

    /// One scheduling pass. Emits (into `out`) the LSP/PSNP/CSNP effects due at
    /// `now` for every interface in `up`, updating the LSDB flags (clearing SSN as
    /// PSNPs are produced) and the internal pacing/CSNP timers. Returns the effect
    /// prefix, the next-wakeup deadline, and whether output was truncated.
    ///
    /// `scratch` holds the serialised PSNP/CSNP bytes; size it for the SNP PDUs of
    /// one poll (a few hundred bytes per PDU). `out` bounds the effect count.
    pub fn poll(self: *Scheduler, now: Time, up: InterfaceSet, db: *Lsdb, out: []Effect, scratch: []u8) PollResult {
        self.prune(db);

        // An interface that has gone Down loses every piece of state that
        // described its adjacency: the CSNP priming and resume cursor (so the
        // next adjacency is re-synchronised from the bottom of the ID space,
        // not from wherever the last series happened to stop) and its pacing
        // records (whose "we already sent this recently" refers to a peer that
        // is no longer there). The Up edge is then handled by the existing
        // first-sight priming below, which this restores rather than
        // duplicates.
        var i_down: u8 = 0;
        while (i_down < max_interfaces) : (i_down += 1) {
            if (!self.prev_up.isSet(i_down) or up.isSet(i_down)) continue;
            self.csnp_primed[i_down] = false;
            self.csnp_cursor[i_down] = snp.min_lsp_id;
            self.csnp_next[i_down] = 0;
            self.psnp_due[i_down] = null;
            self.lsp_next[i_down] = 0;
            self.dropLastSent(i_down, struct {
                fn drop(iface: u8, k: Key) bool {
                    return k.iface == iface;
                }
            }.drop);
        }
        self.prev_up = up;

        var n_eff: usize = 0;
        var scratch_used: usize = 0;
        var truncated = false;
        var wake: ?Time = null;

        var iface: u8 = 0;
        outer: while (iface < max_interfaces) : (iface += 1) {
            if (!up.isSet(iface)) continue;

            if (!self.csnp_primed[iface]) {
                self.csnp_next[iface] = now; // fire an initial CSNP on first sight
                self.csnp_primed[iface] = true;
            }

            // ── 1. LSP transmit + retransmit pacing (SRM) ───────────────────────
            var sent_this_iface: usize = 0;
            const broadcast = self.cfg.broadcast_interfaces.isSet(iface);
            // SRM flags to clear once the walk is over (a broadcast circuit clears
            // on send; the walk reads the queue the clear would change).
            self.victims.clearRetainingCapacity();
            var sit = db.srmIterator(iface);
            while (sit.next()) |item| {
                // Mesh-group blocked: nothing is flooded here, SRM stays set.
                if (self.cfg.blocked_interfaces.isSet(iface)) break;
                // Inter-LSP gap: the next LSP of this circuit is not due yet.
                if (now < self.lsp_next[iface]) {
                    wake = minOpt(wake, self.lsp_next[iface]);
                    break;
                }
                const key: Key = .{ .id = item.lsp_id, .iface = iface };
                const last = self.last_sent.getContext(key, self.lastSentContext());
                const eligible = !self.cfg.pace_lsp_retransmit or last == null or
                    now >= last.? +| self.cfg.min_lsp_transmission_interval;
                if (eligible) {
                    if (sent_this_iface >= self.cfg.max_lsps_per_iface_per_poll) {
                        truncated = true;
                        wake = minOpt(wake, now);
                        break; // per-iface burst cap: stop LSPs on this circuit
                    }
                    if (n_eff >= out.len) {
                        truncated = true;
                        wake = minOpt(wake, now);
                        for (self.victims.items) |k| db.clearSrm(k.id, k.iface);
                        self.victims.clearRetainingCapacity();
                        break :outer;
                    }
                    out[n_eff] = .{ .iface = iface, .kind = .lsp, .bytes = item.bytes };
                    n_eff += 1;
                    sent_this_iface += 1;
                    const gapped = self.cfg.lsp_transmit_gap != 0;
                    if (gapped) {
                        self.lsp_next[iface] = now +| self.cfg.lsp_transmit_gap;
                        wake = minOpt(wake, self.lsp_next[iface]);
                    }
                    if (broadcast) {
                        // Broadcast: sent once, no acknowledgement to wait for. On OOM
                        // the flag stays and the LSP is sent again, never lost.
                        self.victims.append(self.alloc, key) catch {};
                        if (gapped) break;
                        continue;
                    }
                    // Best-effort pacing record; on OOM we simply may re-send next
                    // poll (bounded by out.len), never a crash.
                    self.last_sent.putContext(self.alloc, key, now, self.lastSentContext()) catch {};
                    // P2P: SRM stays set — cleared by the ack path in isis-lsdb.
                    wake = minOpt(wake, now +| self.cfg.min_lsp_transmission_interval);
                    if (gapped) break;
                } else {
                    wake = minOpt(wake, last.? +| self.cfg.min_lsp_transmission_interval);
                }
            }

            for (self.victims.items) |k| db.clearSrm(k.id, k.iface);
            self.victims.clearRetainingCapacity();

            // ── 2. PSNP acks / requests (SSN) — chunked, after partialSNPInterval ─
            var ssn_probe = db.ssnIterator(iface);
            // ISO 10589 §7.3.15.2: the DIS of a broadcast circuit sends no PSNP.
            if ((broadcast and self.dis.isSet(iface)) or ssn_probe.next() == null) {
                self.psnp_due[iface] = null;
            } else {
                const due = self.psnp_due[iface] orelse now +| self.cfg.partial_snp_interval;
                self.psnp_due[iface] = due;
                if (now >= due) {
                    const more = self.emitPsnp(now, iface, db, out, &n_eff, scratch, &scratch_used);
                    self.psnp_due[iface] = if (more) now else null;
                    if (more) {
                        truncated = true;
                        wake = minOpt(wake, now);
                        break :outer;
                    }
                } else wake = minOpt(wake, due);
            }

            // ── 3. Periodic CSNP (§7.3.15.2); on a broadcast circuit only the DIS ──
            if (broadcast and !self.dis.isSet(iface)) continue;
            if (now >= self.csnp_next[iface]) {
                const r = self.emitCsnp(now, iface, db, out, &n_eff, scratch, &scratch_used);
                if (r.more) {
                    // The series has not yet reached max_lsp_id: the caller must
                    // poll again immediately so the rest of the database is
                    // advertised. The cadence timer stays un-armed (it is still
                    // in the past) until the series completes.
                    truncated = true;
                    wake = minOpt(wake, now);
                } else {
                    self.csnp_next[iface] = now +| self.cfg.complete_snp_interval;
                }
                if (r.out_of_room) {
                    truncated = true;
                    wake = minOpt(wake, now);
                    break :outer;
                }
            }
            wake = minOpt(wake, self.csnp_next[iface]);
        }

        return .{
            .effects = out[0..n_eff],
            .next_wakeup = if (truncated) now else wake,
            .truncated = truncated,
        };
    }

    /// Emit the PSNP PDUs for one circuit: drain the SSN-flagged LSPs, chunked,
    /// clearing SSN as each PDU is produced. Returns `true` iff work remains
    /// this instant: it ran out of `out` room or `scratch` space, **or** more
    /// than `max_summary_entries` circuits' worth of flags were pending and
    /// the summary buffer capped the drain.
    fn emitPsnp(
        self: *Scheduler,
        now: Time,
        iface: u8,
        db: *Lsdb,
        out: []Effect,
        n_eff: *usize,
        scratch: []u8,
        scratch_used: *usize,
    ) bool {
        var entries: [max_summary_entries]LspEntry = undefined;
        var m: usize = 0;

        // `db.get(item.lsp_id, now) orelse continue` below can only skip an
        // entry `ssnIterator` cannot re-resolve if `Lsdb` ever yields a
        // flagged id it does not also hold — audited as W2 `isis-flood` F4 on
        // the theory that this could strand the SSN flag forever. Traced
        // against `Lsdb`: `FlagIterator.next` walks the SAME
        // live `self.map` that `get` looks up (`store.zig` `ssnIterator` /
        // `get`), so any id it yields is by construction present; the only
        // removal path (`Lsdb.tick`'s `self.map.remove`, `store.zig:634`)
        // deletes the entry from every future iteration too, so a removed
        // id is never yielded to begin with. There is no interleaving inside
        // one synchronous `emitPsnp` call (single-owner, no concurrency) that
        // could desync the two. The `orelse continue` is therefore
        // unreachable dead code under `Lsdb`'s current invariants, not a live
        // stranded-flag bug — left as defensive fail-safety rather than
        // `unreachable`, since that invariant lives in a different module.
        // Set when the summary buffer fills before the SSN queue is drained.
        // Without it the leftover flags are invisible to the caller: this
        // returns "not truncated", `poll` computes `next_wakeup` as if no acks
        // were pending, and the caller sleeps up to `complete_snp_interval`
        // with acks and requests outstanding -- while SPEC section 6 says PSNP
        // acks are unpaced and contribute to the wakeup precisely via
        // `truncated`. Reachable without a malformed packet: request
        // placeholders are minted up to `request_capacity` (default
        // `capacity / 4` = 1024 at stock settings), four times this buffer.
        var capped = false;
        var qit = db.ssnIterator(iface);
        while (qit.next()) |item| {
            if (m >= entries.len) {
                capped = true;
                break;
            }
            const v = db.get(item.lsp_id, now) orelse continue;
            entries[m] = .{
                .remaining_lifetime = v.remaining_lifetime,
                .lsp_id = item.lsp_id,
                .sequence_number = v.sequence_number,
                .checksum = v.checksum,
            };
            m += 1;
        }
        if (m == 0) return false; // nothing to ack

        snp.sortEntries(entries[0..m]);

        // `Config.lsp_entries_per_pdu` is caller-supplied, so `entriesPerPdu`
        // clamps BOTH ends: `0` makes `j == i` forever. Above
        // `snp.max_entries_per_pdu` the clamp only keeps the value in the
        // field's documented range (one #9 TLV); a longer chunk would still be
        // built, split over several TLVs by `snp.addEntriesPacked`, so it is
        // not a livelock guard. See CHANGELOG.
        const per = self.entriesPerPdu(.psnp);
        const src = self.sourceId();
        var i: usize = 0;
        while (i < m) {
            const j = @min(i + per, m);
            if (n_eff.* >= out.len) return true;
            const built = snp.buildPsnpSigned(scratch[scratch_used.*..], src, self.cfg.is_l2, entries[i..j], self.snpKey()) catch return true;

            out[n_eff.*] = .{ .iface = iface, .kind = .psnp, .bytes = built };
            n_eff.* += 1;
            scratch_used.* += built.len;

            // A PSNP has now acknowledged/requested these LSPs → clear SSN.
            for (entries[i..j]) |e| db.clearSsn(e.lsp_id, iface);
            i = j;
        }
        return capped;
    }

    /// The outcome of one circuit's CSNP burst.
    const CsnpProgress = struct {
        /// `out`/`scratch` filled before the window's PDUs were all emitted.
        out_of_room: bool,
        /// The series has not yet advertised up to `max_lsp_id`; the caller must
        /// poll again (the cursor holds the resume point).
        more: bool,
    };

    /// Emit the CSNP PDUs for one circuit.
    ///
    /// **ISO/IEC 10589 §7.3.15.2**: a CSNP is a *complete* summary of the
    /// inclusive `[Start LSP ID, End LSP ID]` range it advertises. A receiver
    /// that holds an LSP inside that range which the CSNP did **not** list
    /// concludes the sender lacks it and floods it back (sets SRM); the sibling
    /// `isis-lsdb.reconcileCsnp` implements exactly that receive rule. So the
    /// advertised range is a *claim* about coverage, and this function may only
    /// claim what it actually enumerated.
    ///
    /// The summary buffer is finite (`max_summary_entries`), so a window may
    /// hold more than we can enumerate. **`isis-lsdb.summarise` returns the
    /// numerically smallest in-range LSP-IDs in ascending order, truncating the
    /// TAIL** — so a return of `n` entries provably enumerates the whole of
    /// `[start, out[n-1].lsp_id]`, and that is the range this advertises. Ask
    /// for one slot more than we will advertise: a return of
    /// `max_summary_entries + 1` proves the window is over-full and
    /// `entries[max_summary_entries - 1].lsp_id` is the largest end we can
    /// honestly claim; anything less proves `[start, max_lsp_id]` was
    /// enumerated completely. The cursor then moves to `end + 1` and the rest
    /// of the database follows on the next poll(s).
    ///
    /// ⚠ **This rests on the sibling's ordering contract**, and used not to.
    /// When `summarise` filled the buffer in hash order, "the first N of the
    /// range" had no definition, so this function binary-searched the 64-bit
    /// LSP-ID space for the largest enumerable end — ~64 extra full-database
    /// passes per window, i.e. per poll, quadratic in database size for a
    /// paginated series. `isis-lsdb` gave `summarise` the ascending,
    /// tail-truncating contract (and documented this exact pagination
    /// protocol) and this module was never updated; its comment and SPEC still
    /// asserted the old behaviour as the justification. The dependency is now
    /// explicit and pinned by "SIBLING CONTRACT" below, so losing it upstream
    /// turns this module red rather than silently over-claiming a range.
    ///
    /// The behaviour before either fix — emit the first 256 entries and still
    /// stamp `max_lsp_id` on the last chunk — made every omitted LSP look
    /// absent to the peer, which re-flooded them on every cadence tick forever.
    fn emitCsnp(
        self: *Scheduler,
        now: Time,
        iface: u8,
        db: *Lsdb,
        out: []Effect,
        n_eff: *usize,
        scratch: []u8,
        scratch_used: *usize,
    ) CsnpProgress {
        // One slot more than we will ever advertise: a return of
        // `max_summary_entries + 1` proves the window holds more than we can
        // enumerate; anything less proves the window is complete.
        var entries: [max_summary_entries + 1]LspEntry = undefined;

        const start = self.csnp_cursor[iface];
        var end = snp.max_lsp_id;
        var m = db.summarise(&entries, start, end, now);
        // `summarise`'s ascending order is what makes a prefix meaningful, and
        // it is a contract of a DIFFERENT module. Check it here rather than
        // trust it: the failure mode is an over-claimed CSNP range, which the
        // peer answers by flooding back every LSP we did not list.
        for (1..@max(m, 1)) |k| std.debug.assert(std.mem.lessThan(u8, &entries[k - 1].lsp_id, &entries[k].lsp_id)); // @max: `1..0` panics when m == 0
        if (m > max_summary_entries) {
            // Over-full. The smallest `max_summary_entries` ids are exactly
            // what came back first, so `[start, entries[255].lsp_id]` is
            // enumerated completely and is the largest end we may claim. One
            // pass, not sixty-five: no re-query is needed, because the entries
            // for the narrowed window are already the prefix in hand.
            m = max_summary_entries;
            end = entries[m - 1].lsp_id;
        }

        // See the identical clamp + comment in `emitPsnp`. Here the gap is
        // sharper than a stalled loop: with `per == 0` and `m > 0`, `j ==
        // i == 0` on the first pass, `j >= m` is false, and `chunk_end =
        // entries[j - 1]` underflows `j - 1` (`usize` 0 - 1). In
        // Debug/ReleaseSafe that is a caught "integer overflow" panic; in
        // ReleaseFast — where safety checks are compiled out — it is an out-of-bounds read at an
        // address `usize.max` slots past `entries`, undefined behaviour on
        // a public function driven entirely by caller-supplied `Config`.
        const per = self.entriesPerPdu(.csnp);
        const src = self.sourceId();
        var i: usize = 0;
        var advertised_to: ?LspId = null;
        // A CSNP with no entries still emits exactly one PDU covering its window.
        var first = true;
        while (i < m or first) {
            first = false;
            const j = @min(i + per, m);
            if (n_eff.* >= out.len) return self.csnpDone(iface, advertised_to, true);

            // The first chunk starts at the cursor; each later chunk starts one
            // past the previous chunk's last entry, so the chunks tile the
            // window with no gap and no overlap. The final chunk ends at the
            // window's proven end — never at a value we did not enumerate.
            const chunk_start = if (i == 0) start else snp.successor(entries[i - 1].lsp_id);
            const chunk_end = if (j >= m) end else entries[j - 1].lsp_id;
            const built = snp.buildCsnpSigned(scratch[scratch_used.*..], src, self.cfg.is_l2, chunk_start, chunk_end, entries[i..j], self.snpKey()) catch
                return self.csnpDone(iface, advertised_to, true);

            out[n_eff.*] = .{ .iface = iface, .kind = .csnp, .bytes = built };
            n_eff.* += 1;
            scratch_used.* += built.len;
            advertised_to = chunk_end;
            i = j;
        }
        return self.csnpDone(iface, advertised_to, false);
    }

    /// Park the CSNP series cursor after a burst: `advertised_to` is the highest
    /// LSP-ID actually covered by an emitted PDU (null if none was emitted). The
    /// series is complete only once it has covered `max_lsp_id`.
    fn csnpDone(self: *Scheduler, iface: u8, advertised_to: ?LspId, out_of_room: bool) CsnpProgress {
        const to = advertised_to orelse
            return .{ .out_of_room = out_of_room, .more = true }; // cursor unchanged: retry
        if (std.mem.eql(u8, &to, &snp.max_lsp_id)) {
            self.csnp_cursor[iface] = snp.min_lsp_id; // series complete
            return .{ .out_of_room = out_of_room, .more = false };
        }
        self.csnp_cursor[iface] = snp.successor(to);
        return .{ .out_of_room = out_of_room, .more = true };
    }
};

fn minOpt(a: ?Time, b: Time) ?Time {
    return if (a) |x| @min(x, b) else b;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

const sys_local: [6]u8 = .{ 0, 0, 0, 0, 0, 0xA };
const sys_other: [6]u8 = .{ 0, 0, 0, 0, 0, 0xB };

fn idOf(sys: [6]u8, lsp_num: u8) LspId {
    return .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], 0, lsp_num };
}

/// Build an LSP the way a conformant originator does: ISO 10589 §7.3.11 makes
/// computing the Checksum the generating IS's job, so these fixtures stamp it.
/// They used to pass a `csum` argument of hand-picked filler (0x1111, 0x2222,
/// 0x1000+n) — values Wireshark grades "Bad" — which every test below then fed
/// to `Lsdb.insert` on an *arrival* interface. That is a receive, so ISO 10589
/// §7.3.14.2 e) discards it; the fixtures were modelling a PDU no IS-IS
/// implementation would accept. No test here asserts a particular checksum
/// *value*, so nothing is lost by computing it — the one place that needed the
/// value to match (the PSNP ack below) now derives it from the LSP itself.
fn buildLsp(buf: []u8, sys: [6]u8, lsp_num: u8, seq: u32, life: u16) []const u8 {
    return buildLspId(buf, idOf(sys, lsp_num), seq, life);
}

/// Build an LSP with an explicit 8-octet LSP-ID (the `sys ++ pseudonode ++
/// fragment` split matters when a test needs more than 256 distinct ids).
fn buildLspId(buf: []u8, id: LspId, seq: u32, life: u16) []const u8 {
    var b = isis.pdu.LspBuilder.init(buf, .{
        .remaining_lifetime = life,
        .lsp_id = id,
        .sequence_number = seq,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    }) catch unreachable;
    return b.finishStamped();
}

/// The `n`-th distinct LSP-ID of `sys`: pseudonode byte + fragment byte together
/// give 65536 ids, so a test can exceed `max_summary_entries`.
fn idNth(sys: [6]u8, n: u16) LspId {
    return .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], @intCast(n >> 8), @truncate(n) };
}

fn oneUp(iface: u8) InterfaceSet {
    var s = InterfaceSet.empty;
    s.set(iface);
    return s;
}

/// The circuit the tests below receive another system's LSPs on.
///
/// Six fixtures used to insert `sys_other`'s LSP with `arrival_iface = null` —
/// the **local-origination** path — purely because that arms SRM on every
/// circuit in one call. No such state exists on a real box: an LSP whose LSP-ID
/// does not carry our system-id always arrived on some circuit, and arriving is
/// what the flooding matrix is defined over. The shortcut also hid the ISO
/// §7.3.15 split-horizon rule (SRM on every circuit *except* the arrival one)
/// behind a state where there is no arrival circuit to except.
///
/// Receiving on circuit 1 while every test polls `oneUp(0)` keeps every expected
/// count identical and makes the SRM set the real one: `{0}` rather than
/// `{0, 1}`. `arrivalDb` asserts exactly that, so the difference cannot go
/// unnoticed if the matrix changes.
const arrival: u8 = 1;

/// A 2-circuit store holding `sys_other`'s LSP as **received on `arrival`**,
/// with the resulting flag set asserted: SRM on circuit 0 only (split horizon),
/// SSN on the arrival circuit only (the P2P ack, which no test below polls for
/// since none brings circuit 1 Up).
fn arrivalDb(db: *Lsdb, wire: []const u8, id: LspId) !void {
    _ = try db.insert(wire, arrival, 0);
    const srm = db.srmSet(id).?;
    try testing.expect(srm.isSet(0) and !srm.isSet(arrival));
    try testing.expectEqual(@as(usize, 1), srm.count());
    try testing.expect(db.ssnSet(id).?.isSet(arrival));
}

fn countKind(effects: []const Effect, kind: PduKind) usize {
    var n: usize = 0;
    for (effects) |e| if (e.kind == kind) {
        n += 1;
    };
    return n;
}

fn testCfg() Config {
    return .{ .local_system_id = sys_local, .partial_snp_interval = 0 };
}

test "SRM drain + pace: one send, no re-send within the interval, re-send after" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5 });
    defer sched.deinit();

    var lbuf: [128]u8 = undefined;
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), idOf(sys_other, 0));
    const up = oneUp(0);

    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    // First poll: the LSP is flooded on iface 0.
    const r0 = sched.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r0.effects, .lsp));

    // Immediate re-poll within the interval: no re-send (SRM still set = P2P).
    const r1 = sched.poll(1, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 0), countKind(r1.effects, .lsp));

    // Just before the boundary (t=4 < 0+5): still no re-send.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(4, up, &db, &out, &scratch).effects, .lsp));

    // At the boundary (t=5 >= 0+5): retransmit (SRM never cleared by us on P2P).
    const r5 = sched.poll(5, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r5.effects, .lsp));
}

test "positive control: unpaced re-sends every poll; the pace-boundary test needs the gate" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), idOf(sys_other, 0));
    const up = oneUp(0);
    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    // Paced scheduler: second poll within the interval emits nothing.
    var paced = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .pace_lsp_retransmit = true });
    defer paced.deinit();
    _ = paced.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 0), countKind(paced.poll(1, up, &db, &out, &scratch).effects, .lsp));

    // Unpaced scheduler (gate disabled): second poll re-sends immediately — this
    // is what the pacing gate prevents. If pacing regressed to this, the boundary
    // test above would go RED.
    var unpaced = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .pace_lsp_retransmit = false });
    defer unpaced.deinit();
    _ = unpaced.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(unpaced.poll(1, up, &db, &out, &scratch).effects, .lsp));
}

test "ack clears retransmit: a PSNP that reconciles SRM stops the re-send" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5 });
    defer sched.deinit();

    var lbuf: [128]u8 = undefined;
    const lsp = buildLsp(&lbuf, sys_other, 0, 1, 1000);
    const id = idOf(sys_other, 0);
    try arrivalDb(&db, lsp, id);
    const up = oneUp(0);
    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    _ = sched.poll(0, up, &db, &out, &scratch); // flooded on iface 0, SRM still set
    try testing.expect(db.srmSet(id).?.isSet(0));

    // The neighbour ACKs with a PSNP echoing the same (seq, life, csum) → isis-lsdb
    // clears SRM on the ack path (per-entry `same` ⇒ unset SRM).
    var pbuf: [128]u8 = undefined;
    // The checksum is the one the LSP actually carries (§7.3.11), not a literal:
    // `same` requires all three of (seq, life, csum) to match, so a stale literal
    // here would make the ack a no-op and quietly disarm this test.
    const ack = [_]LspEntry{.{
        .remaining_lifetime = 1000,
        .lsp_id = id,
        .sequence_number = 1,
        .checksum = try isis.pdu.computeLspChecksum(lsp),
    }};
    const pw = try snp.buildPsnp(&pbuf, .{ 0, 0, 0, 0, 0, 0xB, 0 }, false, &ack);
    db.reconcilePsnp(try isis.Psnp.decode(pw), 0, 1);
    try testing.expect(!db.srmSet(id).?.isSet(0)); // acked

    // After the interval, no re-send — the ack cleared SRM.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(10, up, &db, &out, &scratch).effects, .lsp));
}

test "SSN -> PSNP: exactly the flagged LSPs, decoded, and SSN cleared" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();

    // Two LSPs arrive on P2P iface 0 → SSN set on iface 0 for both (ack pending).
    var b0: [128]u8 = undefined;
    var b1: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&b0, sys_other, 0, 3, 900), 0, 0);
    _ = try db.insert(buildLsp(&b1, sys_other, 1, 7, 800), 0, 0);
    const id0 = idOf(sys_other, 0);
    const id1 = idOf(sys_other, 1);
    try testing.expect(db.ssnSet(id0).?.isSet(0) and db.ssnSet(id1).?.isSet(0));

    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);

    // One PSNP on iface 0 carrying exactly the two entries.
    try testing.expectEqual(@as(usize, 1), countKind(r.effects, .psnp));
    var seen0 = false;
    var seen1 = false;
    for (r.effects) |e| {
        if (e.kind != .psnp) continue;
        const ps = try isis.Psnp.decode(e.bytes);
        var it = isis.tlvs.LspEntryIterator.init((try isis.tlv.findFirst(ps.tlv_bytes, isis.tlvs.code.lsp_entries)).?);
        while (try it.next()) |entry| {
            if (std.mem.eql(u8, &entry.lsp_id, &id0)) {
                seen0 = true;
                try testing.expectEqual(@as(u32, 3), entry.sequence_number);
                try testing.expectEqual(@as(u16, 900), entry.remaining_lifetime);
            }
            if (std.mem.eql(u8, &entry.lsp_id, &id1)) {
                seen1 = true;
                try testing.expectEqual(@as(u32, 7), entry.sequence_number);
            }
        }
    }
    try testing.expect(seen0 and seen1);
    // SSN cleared on iface 0 (the ack has been produced).
    try testing.expect(!db.ssnSet(id0).?.isSet(0));
    try testing.expect(!db.ssnSet(id1).?.isSet(0));
}

test "periodic CSNP: emitted on cadence, not every poll, summarising the DB" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 10 });
    defer sched.deinit();

    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 4, 900), 0, 0);
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 6, 900), 0, 0);
    // Clear SRM so only the CSNP is under test on iface 0.
    for ([_]u8{ 0, 1 }) |n| db.clearSrm(idOf(sys_other, n), 0);
    // These arrived on iface 0 → SSN on iface 0; clear it too.
    for ([_]u8{ 0, 1 }) |n| db.clearSsn(idOf(sys_other, n), 0);

    const up = oneUp(0);
    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    // t=0: initial CSNP fires; it summarises both LSPs.
    const r0 = sched.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r0.effects, .csnp));
    var seen0 = false;
    var seen1 = false;
    for (r0.effects) |e| {
        if (e.kind != .csnp) continue;
        const cs = try isis.Csnp.decode(e.bytes);
        var it = isis.tlvs.LspEntryIterator.init((try isis.tlv.findFirst(cs.tlv_bytes, isis.tlvs.code.lsp_entries)).?);
        while (try it.next()) |entry| {
            if (entry.lsp_id[7] == 0) seen0 = true;
            if (entry.lsp_id[7] == 1) seen1 = true;
        }
    }
    try testing.expect(seen0 and seen1);

    // t=5: within the interval → no CSNP.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(5, up, &db, &out, &scratch).effects, .csnp));
    // t=9: still within → none.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(9, up, &db, &out, &scratch).effects, .csnp));
    // t=10: cadence → CSNP again.
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(10, up, &db, &out, &scratch).effects, .csnp));
}

test "CSNP chunking: contiguous [start,end] ranges tile the DB with no gap/overlap" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    // Tiny per-PDU cap forces chunking with only a few LSPs.
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 2 });
    defer sched.deinit();

    var buf: [128]u8 = undefined;
    var n: u8 = 0;
    while (n < 5) : (n += 1) {
        _ = try db.insert(buildLsp(&buf, sys_other, n, 1, 900), 0, 0);
        db.clearSrm(idOf(sys_other, n), 0);
        db.clearSsn(idOf(sys_other, n), 0);
    }

    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);

    // 5 entries, 2 per PDU → 3 CSNPs.
    try testing.expectEqual(@as(usize, 3), countKind(r.effects, .csnp));

    // Ranges tile [00…00, FF…FF] contiguously: each start == previous end + 1,
    // first start == min, last end == max; every LSP falls in exactly one range.
    var prev_end: ?LspId = null;
    var total_entries: usize = 0;
    var idx: usize = 0;
    for (r.effects) |e| {
        if (e.kind != .csnp) continue;
        const cs = try isis.Csnp.decode(e.bytes);
        if (idx == 0) {
            try testing.expectEqual(snp.min_lsp_id, cs.start_lsp_id);
        } else {
            try testing.expectEqual(snp.successor(prev_end.?), cs.start_lsp_id); // no gap/overlap
        }
        prev_end = cs.end_lsp_id;
        var it = isis.tlvs.LspEntryIterator.init((try isis.tlv.findFirst(cs.tlv_bytes, isis.tlvs.code.lsp_entries)).?);
        while (try it.next()) |entry| {
            // Every entry lies within its CSNP's advertised range.
            try testing.expect(std.mem.order(u8, &entry.lsp_id, &cs.start_lsp_id) != .lt);
            try testing.expect(std.mem.order(u8, &entry.lsp_id, &cs.end_lsp_id) != .gt);
            total_entries += 1;
        }
        idx += 1;
    }
    try testing.expectEqual(snp.max_lsp_id, prev_end.?); // last range ends at the top
    try testing.expectEqual(@as(usize, 5), total_entries); // full coverage, no loss
}

test "lsp_transmit_gap sends one LSP per circuit per poll and names when the next may go" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 100, .complete_snp_interval = 1000, .lsp_transmit_gap = 2 });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    for (0..3) |n| _ = try db.insert(buildLsp(&buf, sys_other, @intCast(n), 1, 900), null, 0);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r0 = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r0.effects, .lsp));
    try testing.expectEqual(@as(?Time, 2), r0.next_wakeup);
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(1, oneUp(0), &db, &out, &scratch).effects, .lsp));
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(2, oneUp(0), &db, &out, &scratch).effects, .lsp));
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(4, oneUp(0), &db, &out, &scratch).effects, .lsp));
    // All three have gone out once; the retransmit interval is far off.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(6, oneUp(0), &db, &out, &scratch).effects, .lsp));
}

test "broadcast circuit: an LSP is sent once and SRM cleared; a point-to-point circuit keeps retransmitting" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var bc = InterfaceSet.empty;
    bc.set(1);
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .complete_snp_interval = 1000, .broadcast_interfaces = bc });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    // Arrives on circuit 2: SRM on 0 (point to point) and 1 (broadcast).
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 2, 0);
    var up = InterfaceSet.empty;
    up.set(0);
    up.set(1);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r0 = sched.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 2), countKind(r0.effects, .lsp));
    // Past the retransmit interval: circuit 0 sends again, circuit 1 never does.
    const r1 = sched.poll(10, up, &db, &out, &scratch);
    var on0: usize = 0;
    var on1: usize = 0;
    for (r1.effects) |e| {
        if (e.kind != .lsp) continue;
        if (e.iface == 0) on0 += 1 else on1 += 1;
    }
    try testing.expectEqual(@as(usize, 1), on0);
    try testing.expectEqual(@as(usize, 0), on1);
    try testing.expect(!db.interfacesWithSrm().isSet(1));
}

test "broadcast circuit: the periodic CSNP is the DIS's alone" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var bc = InterfaceSet.empty;
    bc.set(1);
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 10, .broadcast_interfaces = bc });
    defer sched.deinit();
    var up = InterfaceSet.empty;
    up.set(0);
    up.set(1);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    // Not the DIS: only the point-to-point circuit sends its CSNP, now and later.
    const r0 = sched.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r0.effects, .csnp));
    try testing.expectEqual(@as(u8, 0), r0.effects[0].iface);
    for ([_]Time{ 10, 20, 30 }) |t| {
        for (sched.poll(t, up, &db, &out, &scratch).effects) |e| try testing.expectEqual(@as(u8, 0), e.iface);
    }
    // Elected DIS: the next poll sends it, then every interval.
    sched.setDis(1, true);
    var on1: usize = 0;
    for (sched.poll(31, up, &db, &out, &scratch).effects) |e| {
        if (e.kind == .csnp and e.iface == 1) on1 += 1;
    }
    try testing.expectEqual(@as(usize, 1), on1);
    on1 = 0;
    for (sched.poll(42, up, &db, &out, &scratch).effects) |e| {
        if (e.kind == .csnp and e.iface == 1) on1 += 1;
    }
    try testing.expectEqual(@as(usize, 1), on1);
    // Resigning stops them.
    sched.setDis(1, false);
    for (sched.poll(60, up, &db, &out, &scratch).effects) |e| try testing.expect(e.iface != 1);
}

test "a blocked circuit floods no LSP and keeps its SRM flags; SNPs are unaffected" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var blocked = InterfaceSet.empty;
    blocked.set(1);
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 10, .blocked_interfaces = blocked });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 2, 0);
    var up = InterfaceSet.empty;
    up.set(0);
    up.set(1);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r = sched.poll(0, up, &db, &out, &scratch);
    var lsps = [_]usize{ 0, 0 };
    var csnps = [_]usize{ 0, 0 };
    for (r.effects) |e| {
        if (e.kind == .lsp) lsps[e.iface] += 1;
        if (e.kind == .csnp) csnps[e.iface] += 1;
    }
    try testing.expectEqualSlices(usize, &.{ 1, 0 }, &lsps);
    try testing.expectEqualSlices(usize, &.{ 1, 1 }, &csnps);
    try testing.expect(db.interfacesWithSrm().isSet(1));
}

test "partial_snp_interval batches the acknowledgements of a burst into one PSNP" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 2, .complete_snp_interval = 1000 });
    defer sched.deinit();

    var buf: [128]u8 = undefined;
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    // Three LSPs arrive on circuit 0 over two time units: each sets SSN there.
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 0, 0);
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(0, oneUp(0), &db, &out, &scratch).effects, .psnp));
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 900), 0, 1);
    const r1 = sched.poll(1, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 0), countKind(r1.effects, .psnp));
    // The timer started at the first sight of a flag: due at 2, and the caller is told.
    try testing.expect(r1.next_wakeup.? <= 2);
    _ = try db.insert(buildLsp(&buf, sys_other, 2, 1, 900), 0, 1);
    const r2 = sched.poll(2, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r2.effects, .psnp));
    for (r2.effects) |e| {
        if (e.kind != .psnp) continue;
        const p = try isis.Psnp.decode(e.bytes);
        var it = isis.tlvs.LspEntryIterator.init((try isis.tlv.findFirst(p.tlv_bytes, isis.tlvs.code.lsp_entries)).?);
        var n: usize = 0;
        while (try it.next()) |_| n += 1;
        try testing.expectEqual(@as(usize, 3), n);
    }
    // Nothing is pending afterwards, so nothing more goes out.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(3, oneUp(0), &db, &out, &scratch).effects, .psnp));
}

test "snp_pdu_len packs several #9 TLVs per CSNP and the ranges still tile" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 300 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .snp_pdu_len = 1492 });
    defer sched.deinit();

    var buf: [128]u8 = undefined;
    var n: usize = 0;
    while (n < 200) : (n += 1) {
        const id: u8 = @intCast(n % 250);
        const sys: [6]u8 = .{ 0x02, 0, 0, 0, @intCast(n / 250), id };
        _ = try db.insert(buildLsp(&buf, sys, 0, 1, 900), 0, 0);
        db.clearSrm(idOf(sys, 0), 0);
        db.clearSsn(idOf(sys, 0), 0);
    }

    var out: [16]Effect = undefined;
    var scratch: [8192]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);
    // 200 entries at 88 per 1492-octet PDU (6 TLVs: 5 x 15 + 13): three PDUs
    // where one TLV per PDU needs fourteen.
    try testing.expectEqual(@as(usize, 3), countKind(r.effects, .csnp));
    var prev_end: ?LspId = null;
    var total: usize = 0;
    var tlv_count: usize = 0;
    for (r.effects) |e| {
        if (e.kind != .csnp) continue;
        try testing.expect(e.bytes.len <= 1492);
        const cs = try isis.Csnp.decode(e.bytes);
        if (prev_end) |pe| {
            try testing.expectEqual(snp.successor(pe), cs.start_lsp_id);
        } else try testing.expectEqual(snp.min_lsp_id, cs.start_lsp_id);
        prev_end = cs.end_lsp_id;
        var tit = isis.tlv.TlvIterator.init(cs.tlv_bytes);
        while (try tit.next()) |t| {
            if (t.code != isis.tlvs.code.lsp_entries) continue;
            tlv_count += 1;
            var it = isis.tlvs.LspEntryIterator.init(t.value);
            while (try it.next()) |entry| {
                try testing.expect(std.mem.order(u8, &entry.lsp_id, &cs.start_lsp_id) != .lt);
                try testing.expect(std.mem.order(u8, &entry.lsp_id, &cs.end_lsp_id) != .gt);
                total += 1;
            }
        }
    }
    try testing.expectEqual(snp.max_lsp_id, prev_end.?);
    try testing.expectEqual(@as(usize, 200), total);
    try testing.expect(tlv_count > 3);
}

test "broadcast circuit: an LSP is sent once and SRM cleared; CSNP only from the DIS; PSNP only from a non-DIS" {
    var bcast = InterfaceSet.empty;
    bcast.set(0);
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8, .broadcast_interfaces = bcast });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .broadcast_interfaces = bcast });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    // Received on iface 1: SRM on the broadcast iface 0, and SSN toward 1.
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), 1, 0);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    // A request SSN on the broadcast circuit: what a CSNP entry we lack leaves.
    var cbuf: [256]u8 = undefined;
    const lacking = [_]LspEntry{.{ .remaining_lifetime = 1000, .lsp_id = idOf(sys_other, 1), .sequence_number = 1, .checksum = 0x2222 }};
    const csnp = try isis.Csnp.decode(try snp.buildCsnp(&cbuf, .{ 0xDE, 0xAD, 0, 0, 0, 0, 0 }, false, @splat(0), @splat(0xFF), &lacking));
    db.reconcileCsnp(csnp, 0, 0);
    const up = oneUp(0);

    // Not the DIS: the LSP goes out once and SRM is cleared (no retransmit);
    // the PSNP request goes out; no CSNP.
    var r = sched.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r.effects, .lsp));
    try testing.expectEqual(@as(usize, 1), countKind(r.effects, .psnp));
    try testing.expectEqual(@as(usize, 0), countKind(r.effects, .csnp));
    try testing.expect(!db.srmIsSet(idOf(sys_other, 0), 0));
    r = sched.poll(100, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 0), countKind(r.effects, .lsp));
    try testing.expectEqual(@as(usize, 0), countKind(r.effects, .csnp));

    // The DIS: CSNPs on the cadence, never a PSNP.
    sched.setDis(0, true);
    r = sched.poll(200, up, &db, &out, &scratch);
    try testing.expect(countKind(r.effects, .csnp) >= 1);
    try testing.expectEqual(@as(usize, 0), countKind(r.effects, .psnp));
}

test "up-interface gating: SRM on a down iface is not sent; sent once it is Up" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 4, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();

    var lbuf: [128]u8 = undefined;
    // Arrives on iface 2 → SRM on {0,1,3}, none on 2.
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), 2, 0);

    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    // Only iface 2 Up — but SRM is not set on 2, so nothing to flood there.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(0, oneUp(2), &db, &out, &scratch).effects, .lsp));
    // Bring iface 1 Up (SRM is set there) → it floods.
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(0, oneUp(1), &db, &out, &scratch).effects, .lsp));
}

test "next-wakeup is the min of the next paced retransmit and the next CSNP" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), idOf(sys_other, 0));
    const up = oneUp(0);
    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    // interval 5, csnp 10 → after sending, retransmit gate (now+5) is the min.
    var s1 = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .complete_snp_interval = 10 });
    defer s1.deinit();
    const r0 = s1.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(?Time, 5), r0.next_wakeup); // min(0+5 LSP, 10 CSNP)

    // interval 100, csnp 10 → the CSNP cadence is the min.
    var s2 = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 100, .complete_snp_interval = 10 });
    defer s2.deinit();
    const r1 = s2.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(?Time, 10), r1.next_wakeup); // min(0+100 LSP, 10 CSNP)

    // No Up interface → nothing pending.
    try testing.expectEqual(@as(?Time, null), s2.poll(0, InterfaceSet.empty, &db, &out, &scratch).next_wakeup);
}

/// A full ordered snapshot of one `poll`'s effects — (iface, kind, bytes) per
/// entry, in the order emitted — so two runs can be compared for byte-exact
/// determinism, not just per-kind counts. Owns its `bytes` copies; call
/// `deinit`.
const EffectItem = struct { iface: u8, kind: PduKind, bytes: []u8 };

const EffectSnapshot = struct {
    items: std.ArrayList(EffectItem),

    fn capture(alloc: std.mem.Allocator, effects: []const Effect) !EffectSnapshot {
        var items: std.ArrayList(EffectItem) = .empty;
        errdefer {
            for (items.items) |it| alloc.free(it.bytes);
            items.deinit(alloc);
        }
        for (effects) |e| {
            const owned = try alloc.dupe(u8, e.bytes);
            try items.append(alloc, .{ .iface = e.iface, .kind = e.kind, .bytes = owned });
        }
        return .{ .items = items };
    }

    fn deinit(self: *EffectSnapshot, alloc: std.mem.Allocator) void {
        for (self.items.items) |it| alloc.free(it.bytes);
        self.items.deinit(alloc);
    }

    fn expectEqual(a: EffectSnapshot, b: EffectSnapshot) !void {
        try testing.expectEqual(a.items.items.len, b.items.items.len);
        for (a.items.items, b.items.items) |x, y| {
            try testing.expectEqual(x.iface, y.iface);
            try testing.expectEqual(x.kind, y.kind);
            try testing.expectEqualSlices(u8, x.bytes, y.bytes);
        }
    }
};

test "determinism: identical (lsdb ops, now, up) yield identical effects, order and bytes included" {
    // F2: the previous version of this test compared only three per-kind
    // COUNTS (lsp/psnp/csnp) and next_wakeup between two runs, never the
    // Effect order or bytes. But LSP transmit order comes from
    // `db.srmIterator`, whose order is `srm_queue[iface]`'s insertion order —
    // a function of history (probed: the same LSP IDs inserted forward vs.
    // reverse DO come out in a different order). The file header's contract
    // is therefore stated over the OPERATION SEQUENCE, not over lsdb state;
    // this test drives the same script
    // twice (identical insertion order both times, so this specific
    // scenario IS expected to be byte-identical) and asserts the full
    // ordered (iface, kind, bytes) sequence, not just counts.
    const Run = struct {
        fn drive(alloc: std.mem.Allocator) !struct { snap: EffectSnapshot, wake: ?Time } {
            var db = Lsdb.init(alloc, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
            defer db.deinit();
            var sched = Scheduler.init(alloc, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 2 });
            defer sched.deinit();
            var buf: [128]u8 = undefined;
            // Arrive on iface 0; flood out iface 1 (up) so split horizon
            // doesn't suppress every .lsp send, leaving a non-trivial
            // sequence to compare.
            _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 0, 0);
            _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 900), 0, 0);
            _ = try db.insert(buildLsp(&buf, sys_other, 2, 1, 900), 0, 0);
            var out: [32]Effect = undefined;
            var scratch: [1024]u8 = undefined;
            const r = sched.poll(0, oneUp(1), &db, &out, &scratch);
            return .{ .snap = try EffectSnapshot.capture(alloc, r.effects), .wake = r.next_wakeup };
        }
    };
    var a = try Run.drive(testing.allocator);
    defer a.snap.deinit(testing.allocator);
    var b = try Run.drive(testing.allocator);
    defer b.snap.deinit(testing.allocator);

    try testing.expect(a.snap.items.items.len > 0); // teeth: something was actually emitted
    try a.snap.expectEqual(b.snap);
    try testing.expectEqual(a.wake, b.wake);
}

test "truncation: a full out slice reports truncated and next_wakeup == now" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    var n: u8 = 0;
    while (n < 4) : (n += 1) {
        try arrivalDb(&db, buildLsp(&buf, sys_other, n, 1, 900), idOf(sys_other, n));
    }
    // out holds only 2 effects but 4 LSPs want flooding on iface 0.
    var out: [2]Effect = undefined;
    var scratch: [512]u8 = undefined;
    const r = sched.poll(7, oneUp(0), &db, &out, &scratch);
    try testing.expect(r.truncated);
    try testing.expectEqual(@as(usize, 2), r.effects.len);
    try testing.expectEqual(@as(?Time, 7), r.next_wakeup); // == now: poll again immediately
}

// ── ISO/IEC 10589 §7.3.15.2: an advertised CSNP range is a COVERAGE CLAIM ────
//
// The hostile input needs no malformed packet: a neighbour merely floods more
// LSPs into the area than one summary buffer holds. The stock `isis-lsdb`
// capacity is 4096 and `max_summary_entries` is 256, so a 257-LSP area — an
// ordinary IS-IS deployment — reaches this. §7.3.15.2 makes a receiver treat an
// LSP it holds inside a CSNP's `[Start, End]` range that the CSNP did not list
// as one the sender lacks, and flood it back (`isis-lsdb.reconcileCsnp`
// implements that rule). The defect these two tests pin: the last chunk's End
// was unconditionally FF…FF, so the series claimed the entire LSP-ID space
// while listing only the first 256 entries `summarise` happened to return in
// hash order — and reported `truncated = false`, so the caller never polled for
// the rest. The result was a permanent re-flood of (DB − 256) LSPs per cadence
// tick, per circuit, forever.

const hostile_lsp_count: u16 = 300; // the audit's reproducer size (> 256)

fn fillHostileDb(db: *Lsdb, arrival_iface: ?u8) !void {
    var buf: [128]u8 = undefined;
    var n: u16 = 0;
    while (n < hostile_lsp_count) : (n += 1) {
        _ = try db.insert(buildLspId(&buf, idNth(sys_other, n), 1 + @as(u32, n), 900), arrival_iface, 0);
    }
}

test "hostile peer: a >256-LSP CSNP series never claims a range it did not enumerate" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 512 });
    defer db.deinit();
    try fillHostileDb(&db, 0); // arrived on iface 0 → no SRM there; SSN cleared below
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var k: u16 = 0;
    while (k < hostile_lsp_count) : (k += 1) db.clearSsn(idNth(sys_other, k), 0);

    var out: [64]Effect = undefined;
    var scratch: [16 * 1024]u8 = undefined;

    var covered: std.AutoHashMapUnmanaged(LspId, void) = .empty;
    defer covered.deinit(testing.allocator);

    var prev_end: ?LspId = null;
    var first_truncated = false;
    var completed = false;
    var polls: usize = 0;
    while (polls < 64) : (polls += 1) {
        const r = sched.poll(0, oneUp(0), &db, &out, &scratch);
        if (polls == 0) first_truncated = r.truncated;
        for (r.effects) |e| {
            if (e.kind != .csnp) continue;
            const cs = try isis.Csnp.decode(e.bytes);

            // The whole (multi-poll) series still tiles the space contiguously.
            if (prev_end) |p| {
                try testing.expectEqual(snp.successor(p), cs.start_lsp_id);
            } else {
                try testing.expectEqual(snp.min_lsp_id, cs.start_lsp_id);
            }
            prev_end = cs.end_lsp_id;

            var listed: std.AutoHashMapUnmanaged(LspId, void) = .empty;
            defer listed.deinit(testing.allocator);
            if (try isis.tlv.findFirst(cs.tlv_bytes, isis.tlvs.code.lsp_entries)) |tlv| {
                var it = isis.tlvs.LspEntryIterator.init(tlv);
                while (try it.next()) |entry| {
                    try listed.put(testing.allocator, entry.lsp_id, {});
                    try covered.put(testing.allocator, entry.lsp_id, {});
                }
            }

            // THE RULE (§7.3.15.2): every LSP we hold inside the advertised
            // range must appear in this CSNP. One omission = one re-flood.
            var j: u16 = 0;
            while (j < hostile_lsp_count) : (j += 1) {
                const id = idNth(sys_other, j);
                const in_range = std.mem.order(u8, &id, &cs.start_lsp_id) != .lt and
                    std.mem.order(u8, &id, &cs.end_lsp_id) != .gt;
                if (in_range and !listed.contains(id)) return error.CsnpClaimedAnLspItDidNotList;
            }
        }
        if (!r.truncated) {
            completed = true;
            break;
        }
    }

    try testing.expect(first_truncated); // the caller is TOLD there is more
    try testing.expect(completed); // the series terminates …
    try testing.expectEqual(snp.max_lsp_id, prev_end.?); // … having reached the top
    try testing.expectEqual(@as(usize, hostile_lsp_count), covered.count()); // all of it
}

test "hostile peer: a >256-LSP CSNP series makes a peer holding the same DB re-flood nothing" {
    // The receive-side oracle: `isis-lsdb.reconcileCsnp` is an independent
    // implementation of the §7.3.15.2 completeness rule, written for the
    // opposite direction — exactly what a real IS-IS neighbour (e.g. FRR
    // isisd) does with our PDUs. Feed our series to a peer that already holds
    // every LSP we hold: it must ask for nothing and re-flood nothing.
    var mine = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 512 });
    defer mine.deinit();
    // A third router: the LSPs are sys_other's, so neither DB owns them.
    const sys_peer: [6]u8 = .{ 0, 0, 0, 0, 0, 0xC };
    var peer = Lsdb.init(testing.allocator, .{ .local_system_id = sys_peer, .interface_count = 2, .capacity = 512 });
    defer peer.deinit();
    try fillHostileDb(&mine, 0);
    try fillHostileDb(&peer, 0); // identical contents, arrived on iface 0 → no SRM there

    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var k: u16 = 0;
    while (k < hostile_lsp_count) : (k += 1) {
        mine.clearSsn(idNth(sys_other, k), 0);
        peer.clearSsn(idNth(sys_other, k), 0);
    }

    var out: [64]Effect = undefined;
    var scratch: [16 * 1024]u8 = undefined;
    var polls: usize = 0;
    while (polls < 64) : (polls += 1) {
        const r = sched.poll(0, oneUp(0), &mine, &out, &scratch);
        for (r.effects) |e| {
            if (e.kind != .csnp) continue;
            peer.reconcileCsnp(try isis.Csnp.decode(e.bytes), 0, 0);
        }
        if (!r.truncated) break;
    }

    // Not one LSP is marked for re-flood back at us, and none is requested.
    var reflooded: usize = 0;
    var requested: usize = 0;
    k = 0;
    while (k < hostile_lsp_count) : (k += 1) {
        const id = idNth(sys_other, k);
        if (peer.srmSet(id).?.isSet(0)) reflooded += 1;
        if (peer.ssnSet(id).?.isSet(0)) requested += 1;
    }
    try testing.expectEqual(@as(usize, 0), reflooded);
    try testing.expectEqual(@as(usize, 0), requested);
}

test "split horizon: a received LSP is never scheduled back out its arrival circuit" {
    // What the six `arrival_iface = null` fixtures could not state. With no
    // arrival circuit there is no circuit to except, so SRM was set on all of
    // them and "does the scheduler respect the exception" was untestable here.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5 });
    defer sched.deinit();

    var lbuf: [128]u8 = undefined;
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), idOf(sys_other, 0));

    // Both circuits Up, polled across several retransmit periods: the LSP is
    // transmitted repeatedly on circuit 0 and not once on the arrival circuit.
    var both = oneUp(0);
    both.set(arrival);
    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;
    var on_zero: usize = 0;
    var on_arrival: usize = 0;
    for ([_]Time{ 0, 5, 10, 15 }) |t| {
        for (sched.poll(t, both, &db, &out, &scratch).effects) |e| {
            if (e.kind != .lsp) continue;
            if (e.iface == arrival) on_arrival += 1 else on_zero += 1;
        }
    }
    try testing.expectEqual(@as(usize, 4), on_zero);
    try testing.expectEqual(@as(usize, 0), on_arrival);
}

test "last-sent map is pruned when SRM clears (bounded by the SRM-flagged set)" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    const id = idOf(sys_other, 0);
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), id);
    var out: [8]Effect = undefined;
    var scratch: [256]u8 = undefined;

    _ = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), sched.last_sent.count()); // tracked

    // Ack clears SRM; the next poll prunes the now-stale last-sent entry.
    db.clearSrm(id, 0);
    _ = sched.poll(1, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 0), sched.last_sent.count()); // pruned
}

// ── fail-open guard: Config.lsp_entries_per_pdu is caller-supplied ──────────
// Found while building `example/main.zig`: the value was kept in range by a
// constructor-time assert alone, which ReleaseFast removes. Fixed where it is
// used (`entriesPerPdu`), not only where it is declared — see CHANGELOG.

test "fail-open guard: lsp_entries_per_pdu == 0 does not underflow emitCsnp / stall emitPsnp" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    // SSN lands on `arrival` (1), which is also the interface polled below —
    // exercises emitPsnp's chunker. The DB being non-empty also makes the
    // very first poll's periodic CSNP non-trivial (m > 0) — exercises
    // emitCsnp's chunker, where the underflow actually lived.
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), idOf(sys_other, 0));

    // Built as a struct literal: the clamp at the use site alone is under test.
    var sched: Scheduler = .{
        .alloc = testing.allocator,
        .cfg = .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 0 },
        .hash_key = .local(),
    };
    defer sched.deinit();

    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    // Must terminate and make real progress (not underflow, not spin
    // emitting zero-entry PDUs forever) on the very first call — the
    // underflow this guards against fired on emitCsnp's first pass.
    const r0 = sched.poll(0, oneUp(arrival), &db, &out, &scratch);
    try testing.expect(countKind(r0.effects, .psnp) >= 1); // the SSN entry was drained
    try testing.expect(!db.ssnSet(idOf(sys_other, 0)).?.isSet(arrival)); // actually acked, not spun on
    _ = sched.poll(1, oneUp(arrival), &db, &out, &scratch); // a second poll: still terminates
}

test "SIBLING CONTRACT: isis-lsdb.summarise returns an ASCENDING, tail-truncated prefix" {
    // `emitCsnp` advertises `[cursor, entries[n-1].lsp_id]` after ONE
    // `summarise` call. That is only honest because the sibling returns the
    // numerically smallest in-range ids in ascending order, truncating the
    // tail -- so the entries in hand provably enumerate that range completely.
    // The property lives in another module and the failure mode here is an
    // over-claimed CSNP range, which the peer answers by flooding back
    // everything we did not list. Pin it where it is depended on, not only
    // where it is declared: if `isis-lsdb` ever loses the ordering, this test
    // is what says so.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1024 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    const total = max_summary_entries + 30;
    // Inserted in an order that is NOT ascending, so a pass-through of
    // insertion order would show up here.
    var n: u16 = @intCast(total);
    while (n > 0) {
        n -= 1;
        _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, n), 1, 1000), arrival, 0);
    }

    var entries: [max_summary_entries + 1]LspEntry = undefined;
    const m = db.summarise(&entries, snp.min_lsp_id, snp.max_lsp_id, 0);
    try testing.expectEqual(max_summary_entries + 1, m); // over-full, as set up
    for (1..m) |k| {
        try testing.expect(std.mem.lessThan(u8, &entries[k - 1].lsp_id, &entries[k].lsp_id));
    }
    // Tail truncation, not an arbitrary subset: what came back is the SMALLEST
    // `m` ids, so re-asking for exactly the prefix range returns exactly the
    // prefix -- which is the claim `emitCsnp` puts on the wire.
    const prefix_end = entries[max_summary_entries - 1].lsp_id;
    var again: [max_summary_entries + 1]LspEntry = undefined;
    try testing.expectEqual(max_summary_entries, db.summarise(&again, snp.min_lsp_id, prefix_end, 0));
    for (0..max_summary_entries) |k| {
        try testing.expectEqual(entries[k].lsp_id, again[k].lsp_id);
    }
}

test "a circuit that flaps is re-primed and re-synchronised from the bottom of the ID space" {
    // `csnp_primed[i]` was set on first sight and never cleared, so only the
    // FIRST adjacency ever seen on a circuit got its initial CSNP; every
    // later one waited out `complete_snp_interval`. Worse, a flap in the
    // middle of a paginated series left `csnp_cursor[i]` parked, so the new
    // neighbour's first CSNP advertised a window starting somewhere in the
    // middle of the ID space and the bottom of it went unadvertised -- to a
    // peer that has seen none of our database.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1024 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    // More than one summary window, so the first poll leaves a series in
    // progress and the cursor parked away from `min_lsp_id`.
    for (0..max_summary_entries + 10) |n| {
        _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, @intCast(n)), 1, 1000), arrival, 0);
    }

    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0 });
    defer sched.deinit();
    var out: [128]Effect = undefined;
    var scratch: [65536]u8 = undefined;

    const r0 = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expect(countKind(r0.effects, .csnp) >= 1);
    try testing.expect(r0.truncated); // series in progress
    try testing.expect(!std.mem.eql(u8, &sched.csnp_cursor[0], &snp.min_lsp_id));

    // The circuit goes Down mid-series...
    _ = sched.poll(1, InterfaceSet.empty, &db, &out, &scratch);
    try testing.expectEqual(snp.min_lsp_id, sched.csnp_cursor[0]);

    // ...and comes back. A CSNP must fire at once, from the bottom.
    const r2 = sched.poll(2, oneUp(0), &db, &out, &scratch);
    try testing.expect(countKind(r2.effects, .csnp) >= 1);
    var first_start: ?LspId = null;
    for (r2.effects) |e| {
        if (e.kind != .csnp) continue;
        first_start = (try isis.Csnp.decode(e.bytes)).start_lsp_id;
        break;
    }
    try testing.expectEqual(snp.min_lsp_id, first_start.?);
}

test "more than max_summary_entries pending SSN flags reports truncated, not a full sleep" {
    // `emitPsnp`'s drain stops at the 256-entry summary buffer. It used to
    // return `false` (not truncated) when it did, so `poll` computed
    // `next_wakeup` as if nothing were pending and the caller slept up to
    // `complete_snp_interval` with acks and requests outstanding -- against
    // SPEC section 6, which says PSNP acks are unpaced and reach the wakeup
    // exactly via `truncated`. No fixture exceeded 256, so nothing was red.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1024 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    const over = max_summary_entries + 44;
    for (0..over) |n| _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, @intCast(n)), 1, 1000), arrival, 0);

    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0 });
    defer sched.deinit();

    // Driven directly rather than through `poll`, so the periodic CSNP's own
    // truncation over the same 300-entry database cannot supply the `true`
    // this test is looking for. `out`/`scratch` are sized well past what the
    // 256 drained entries need (18 PSNPs at 15 entries each), so neither of
    // the OTHER two truncation causes can fire either -- what is left is the
    // buffer cap.
    var out: [128]Effect = undefined;
    var scratch: [65536]u8 = undefined;
    var n_eff: usize = 0;
    var scratch_used: usize = 0;
    const truncated = sched.emitPsnp(0, arrival, &db, &out, &n_eff, &scratch, &scratch_used);
    try testing.expect(n_eff < out.len); // out did not fill
    try testing.expect(scratch_used < scratch.len); // scratch did not fill
    try testing.expect(truncated);

    // And the flags that did not fit are still set -- the work the caller is
    // being told to come back for.
    var still: usize = 0;
    for (0..over) |n| {
        if (db.ssnSet(idNth(sys_other, @intCast(n))).?.isSet(arrival)) still += 1;
    }
    try testing.expectEqual(@as(usize, over - max_summary_entries), still);

    // Under the cap, the same call reports no truncation: the flag means
    // "work remains", not "there were many entries".
    var db2 = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1024 });
    defer db2.deinit();
    for (0..max_summary_entries - 1) |n| _ = try db2.insert(buildLspId(&lbuf, idNth(sys_other, @intCast(n)), 1, 1000), arrival, 0);
    n_eff = 0;
    scratch_used = 0;
    try testing.expect(!sched.emitPsnp(0, arrival, &db2, &out, &n_eff, &scratch, &scratch_used));
}

test "CSNP chunks tile a SPARSE id space with no gap — the successor rule, on ids that can tell the two candidates apart" {
    // SPEC section 5's tiling rule is `chunk_start = successor(previous
    // chunk's last id)`. Every other chunking fixture in this file and every
    // Wireshark golden uses CONSECUTIVE LSP-IDs, and on consecutive ids
    // `successor(entries[i-1].lsp_id)` and `entries[i].lsp_id` are the SAME
    // VALUE — so the rule was replaceable by the wrong expression with all
    // 30 tests and all 5 goldens green. The corpus is genuine and
    // byte-verified and simply cannot express the input the rule refuses;
    // genuineness and discrimination are separate properties.
    //
    // Sparse ids separate them. The consequence of getting it wrong is not
    // cosmetic: an uncovered gap between two advertised ranges means a peer
    // holding an LSP we lack in that gap never floods it to us (ISO 10589
    // section 7.3.15.2 reasons about the advertised RANGE, not the listed
    // entries), i.e. permanent database desync.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    const sparse = [_]LspId{
        .{ 0x11, 0, 0, 0, 0, 0x0B, 0, 0 },
        .{ 0x22, 0, 0, 0, 0, 0x0B, 0, 0 },
        .{ 0x33, 0, 0, 0, 0, 0x0B, 0, 0 },
        .{ 0x44, 0, 0, 0, 0, 0x0B, 0, 0 },
    };
    for (sparse) |id| _ = try db.insert(buildLspId(&lbuf, id, 1, 1000), arrival, 0);

    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 2 });
    defer sched.deinit();

    var out: [32]Effect = undefined;
    var scratch: [4096]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);

    var prev_end: ?LspId = null;
    var seen: usize = 0;
    for (r.effects) |e| {
        if (e.kind != .csnp) continue;
        const c = try isis.Csnp.decode(e.bytes);
        if (prev_end) |pe| {
            // Contiguity: this chunk starts exactly one past the last one.
            // With the wrong expression this is `entries[i].lsp_id`, which
            // on sparse ids leaves everything between `pe` and that id
            // advertised by nobody.
            try testing.expectEqual(snp.successor(pe), c.start_lsp_id);
        } else {
            try testing.expectEqual(snp.min_lsp_id, c.start_lsp_id);
        }
        prev_end = c.end_lsp_id;
        seen += 1;
    }
    try testing.expect(seen >= 2); // more than one chunk, or the rule is untested
    try testing.expectEqual(snp.max_lsp_id, prev_end.?); // and the series covers the top
}

test "fail-open guard: lsp_entries_per_pdu ABOVE snp.max_entries_per_pdu is clamped and the backlog drains" {
    // `entriesPerPdu` clamps the caller-supplied `lsp_entries_per_pdu` to
    // `1..=snp.max_entries_per_pdu` (one #9 TLV, the field's documented
    // range), where the value is used. Above the
    // ceiling the builders would now split the entries over several TLVs, so
    // the clamp is a range rule, not a livelock guard; what stays checked is
    // that a config typo of 100 still makes progress: PDUs out, flags
    // cleared, the backlog drained in a bounded number of polls.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 64 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    // More than the 15-entry ceiling, so a single PDU cannot hold them all
    // and the chunker is what has to make progress.
    for (0..20) |n| {
        try arrivalDb(&db, buildLsp(&lbuf, sys_other, @intCast(n), 1, 1000), idOf(sys_other, @intCast(n)));
    }

    // Built as a struct literal, as in the sibling tests above.
    var sched: Scheduler = .{
        .alloc = testing.allocator,
        .cfg = .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 100 },
        .hash_key = .local(),
    };
    defer sched.deinit();

    var out: [64]Effect = undefined;
    var scratch: [4096]u8 = undefined;
    const r0 = sched.poll(0, oneUp(arrival), &db, &out, &scratch);
    // Progress, on the first poll: PDUs out and flags actually cleared.
    try testing.expect(countKind(r0.effects, .psnp) >= 1);
    try testing.expect(!db.ssnSet(idOf(sys_other, 0)).?.isSet(arrival));

    // ...and the whole backlog drains in a bounded number of polls rather
    // than spinning forever. 20 entries at 15 per PDU is 2 PDUs' worth; ten
    // polls is generous and still finite, which is the point.
    var polls: usize = 0;
    while (polls < 10) : (polls += 1) {
        var any = false;
        for (0..20) |n| {
            if (db.ssnSet(idOf(sys_other, @intCast(n))).?.isSet(arrival)) any = true;
        }
        if (!any) break;
        _ = sched.poll(@intCast(polls + 1), oneUp(arrival), &db, &out, &scratch);
    }
    try testing.expect(polls < 10);

    // The periodic CSNP half of the same gap: an interface with no SSN
    // pending reaches `emitCsnp`, which must also emit rather than report
    // `truncated` forever.
    const r1 = sched.poll(100, oneUp(0), &db, &out, &scratch);
    try testing.expect(countKind(r1.effects, .csnp) >= 1);
}

test "fail-open guard: lsp_entries_per_pdu == 0 does not underflow emitCsnp's entries[j-1]" {
    // The sibling test above polls the interface carrying the pending SSN,
    // so `emitPsnp`'s own `per == 0` stall (bounded by `out.len`) fills
    // `out` and the outer loop breaks before ever reaching `emitCsnp` for
    // that interface — it proves emitPsnp's half of the gap, not
    // emitCsnp's. This test polls iface 0 instead, which has NO SSN
    // pending (arrivalDb only sets SSN on `arrival`), so `emitPsnp` returns
    // immediately ("nothing to ack") and control reaches the periodic CSNP
    // — which fires unconditionally on an interface's first poll — with a
    // non-empty database (`m == 1`) and `per == 0`. That is exactly the
    // `entries[j - 1]` underflow this test guards.
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), idOf(sys_other, 0));
    try testing.expect(db.ssnSet(idOf(sys_other, 0)).?.count() == 1); // only on `arrival`, not iface 0

    var sched: Scheduler = .{
        .alloc = testing.allocator,
        .cfg = .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 0 },
        .hash_key = .local(),
    };
    defer sched.deinit();

    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r0 = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expect(countKind(r0.effects, .csnp) >= 1); // the periodic CSNP still fired
}

// ── whole-module mutation audit ───────────────────────────────────

/// All LSP-Entries of a decoded CSNP or PSNP payload, in wire order.
fn entriesOf(tlv_bytes: []const u8, out: []LspEntry) !usize {
    const tlv = (try isis.tlv.findFirst(tlv_bytes, isis.tlvs.code.lsp_entries)) orelse return 0;
    var it = isis.tlvs.LspEntryIterator.init(tlv);
    var n: usize = 0;
    while (try it.next()) |e| : (n += 1) out[n] = e;
    return n;
}

test "last-sent sweeps over many pairs: the prune drops exactly the acked ones, a circuit going Down exactly its own" {
    const n_lsps = 40;
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 64 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 1000, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    var n: u16 = 0;
    while (n < n_lsps) : (n += 1) _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, n), 1, 1000), 2, 0); // SRM on circuits 0 and 1
    var up01 = oneUp(0);
    up01.set(1);
    var out: [512]Effect = undefined;
    var scratch: [16384]u8 = undefined;

    try testing.expectEqual(@as(usize, 2 * n_lsps), countKind(sched.poll(0, up01, &db, &out, &scratch).effects, .lsp));
    try testing.expectEqual(@as(usize, 2 * n_lsps), sched.last_sent.count());

    // Every third LSP is acked on circuit 0, every second on circuit 1.
    // The sweep removes while it walks a table that moves its last entry
    // into each hole, and here the entries it moves are themselves acked
    // ones as often as not: a pass that skipped the moved entry would
    // leave acked pairs behind.
    n = 0;
    while (n < n_lsps) : (n += 3) db.clearSrm(idNth(sys_other, n), 0);
    n = 0;
    while (n < n_lsps) : (n += 2) db.clearSrm(idNth(sys_other, n), 1);
    _ = sched.poll(1, up01, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 2 * n_lsps - 14 - 20), sched.last_sent.count());
    n = 0;
    while (n < n_lsps) : (n += 1) {
        const id = idNth(sys_other, n);
        try testing.expectEqual(n % 3 != 0, sched.last_sent.containsContext(.{ .id = id, .iface = 0 }, sched.lastSentContext()));
        try testing.expectEqual(n % 2 != 0, sched.last_sent.containsContext(.{ .id = id, .iface = 1 }, sched.lastSentContext()));
    }

    // Circuit 1 goes Down: its 20 records go, circuit 0's 26 stay.
    _ = sched.poll(2, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, n_lsps - 14), sched.last_sent.count());
    n = 0;
    while (n < n_lsps) : (n += 1) {
        const id = idNth(sys_other, n);
        try testing.expectEqual(n % 3 != 0, sched.last_sent.containsContext(.{ .id = id, .iface = 0 }, sched.lastSentContext()));
        try testing.expect(!sched.last_sent.containsContext(.{ .id = id, .iface = 1 }, sched.lastSentContext()));
    }
    // Still paced on circuit 0: nothing is sent again.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(3, oneUp(0), &db, &out, &scratch).effects, .lsp));
}

test "last-sent map after 200 rounds of ack and re-flood: a pair not there compares no key, one there its own; two schedulers hash under different keys" {
    const n_lsps = 32;
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 64 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 100_000 });
    defer sched.deinit();
    var other = Scheduler.init(testing.allocator, testCfg());
    defer other.deinit();
    try testing.expect(!std.mem.eql(u8, &sched.hash_key.bytes, &other.hash_key.bytes));
    // And the map hashes under the scheduler's key (mutation 2026-12-30: with
    // a fixed key in its place every pair was still found).
    {
        var keyed = Scheduler.init(testing.allocator, testCfg());
        defer keyed.deinit();
        keyed.hash_key = .{ .bytes = @splat(0x5a) };
        const probe: Key = .{ .id = idNth(sys_other, 1), .iface = 0 };
        const fixed: LastSentContext = .{ .key = .{ .bytes = @splat(0) } };
        try testing.expectEqual((LastSentContext{ .key = keyed.hash_key }).hash(probe), keyed.lastSentContext().hash(probe));
        try testing.expect(keyed.lastSentContext().hash(probe) != fixed.hash(probe));
    }

    var lbuf: [128]u8 = undefined;
    var out: [128]Effect = undefined;
    var scratch: [4096]u8 = undefined;
    var round: u32 = 1;
    while (round <= 200) : (round += 1) {
        // A newer version of every LSP arrives (SRM on circuit 0), is
        // flooded and recorded, then acked, and the next poll prunes.
        var n: u16 = 0;
        while (n < n_lsps) : (n += 1) _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, n), round, 1000), arrival, round);
        try testing.expectEqual(@as(usize, n_lsps), countKind(sched.poll(round, oneUp(0), &db, &out, &scratch).effects, .lsp));
        try testing.expectEqual(@as(usize, n_lsps), sched.last_sent.count());
        if (round == 200) break;
        n = 0;
        while (n < n_lsps) : (n += 1) db.clearSrm(idNth(sys_other, n), 0);
        _ = sched.poll(round, oneUp(0), &db, &out, &scratch);
        try testing.expectEqual(@as(usize, 0), sched.last_sent.count());
    }

    // 6400 pairs came and went. Pairs not in the map: no key compared (a
    // stored 32-bit hash equal to the probe's is one in four million).
    keyedhash.test_compares = 0;
    var n: u16 = 0;
    while (n < 1024) : (n += 1) {
        try testing.expect(!sched.last_sent.containsContext(.{ .id = idNth(sys_local, n), .iface = 0 }, sched.lastSentContext()));
    }
    try testing.expect(keyedhash.test_compares <= 2);
    // Pairs in the map: each compares its own key. The lower bound is the
    // control: a map that does not go through `keyedhash` counts nothing.
    keyedhash.test_compares = 0;
    n = 0;
    while (n < n_lsps) : (n += 1) {
        try testing.expect(sched.last_sent.containsContext(.{ .id = idNth(sys_other, n), .iface = 0 }, sched.lastSentContext()));
    }
    try testing.expect(keyedhash.test_compares >= n_lsps and keyedhash.test_compares <= n_lsps + 2);
    try testing.expect(sched.last_sent.capacity() <= 4 * n_lsps);
}

test "last-sent pruning never resurrects a stale victim: a re-armed LSP stays paced" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    const id = idOf(sys_other, 0);
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), id);
    const up = oneUp(0);
    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(0, up, &db, &out, &scratch).effects, .lsp));
    db.clearSrm(id, 0); // acked
    _ = sched.poll(1, up, &db, &out, &scratch); // prunes the record
    // a newer version arrives: SRM is armed again
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 2, 1000), arrival, 1);
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(2, up, &db, &out, &scratch).effects, .lsp));
    // paced again: nothing at 3, and the record of the send at 2 was not pruned away
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(3, up, &db, &out, &scratch).effects, .lsp));
    try testing.expectEqual(@as(usize, 1), sched.last_sent.count());
}

test "a circuit that goes Down loses its own pacing records and no other circuit's" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), 2, 0); // SRM on circuits 0 and 1
    var up01 = oneUp(0);
    up01.set(1);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;

    try testing.expectEqual(@as(usize, 2), countKind(sched.poll(0, up01, &db, &out, &scratch).effects, .lsp));
    // circuit 0 goes Down, circuit 1 stays Up (still paced)
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(1, oneUp(1), &db, &out, &scratch).effects, .lsp));
    // circuit 0 comes back: a new adjacency, flooded at once; circuit 1 is still paced
    const r = sched.poll(2, up01, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r.effects, .lsp));
    for (r.effects) |e| if (e.kind == .lsp) try testing.expectEqual(@as(u8, 0), e.iface);
}

test "the per-circuit burst cap sends exactly that many LSPs, reports truncated and asks to be polled again at once" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .max_lsps_per_iface_per_poll = 2 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    for (0..3) |n| _ = try db.insert(buildLsp(&lbuf, sys_other, @intCast(n), 1, 1000), arrival, 0);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r = sched.poll(3, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 2), countKind(r.effects, .lsp));
    try testing.expect(r.truncated);
    try testing.expectEqual(@as(?Time, 3), r.next_wakeup);
}

test "pacing is measured from the real send time, and the wakeup names the retransmit" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 5, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    try arrivalDb(&db, buildLsp(&lbuf, sys_other, 0, 1, 1000), idOf(sys_other, 0));
    const up = oneUp(0);
    var out: [16]Effect = undefined;
    var scratch: [512]u8 = undefined;

    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(100, up, &db, &out, &scratch).effects, .lsp));
    const r1 = sched.poll(101, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 0), countKind(r1.effects, .lsp));
    try testing.expectEqual(@as(?Time, 105), r1.next_wakeup); // last send + interval, not the CSNP cadence
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(104, up, &db, &out, &scratch).effects, .lsp));
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(105, up, &db, &out, &scratch).effects, .lsp));
}

test "an unfinished CSNP series asks to be polled again NOW, not at its stale cadence time" {
    // three windows: the second poll is still mid-series
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1024 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    for (0..600) |k| _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, @intCast(k)), 1, 1000), 0, 0);
    for (0..600) |k| db.clearSsn(idNth(sys_other, @intCast(k)), 0);
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var out: [64]Effect = undefined;
    var scratch: [16 * 1024]u8 = undefined;
    const r0 = sched.poll(100, oneUp(0), &db, &out, &scratch);
    try testing.expect(r0.truncated);
    // the cadence timer is still the 100 it was primed with: a later poll must not echo it
    const r1 = sched.poll(107, oneUp(0), &db, &out, &scratch);
    try testing.expect(r1.truncated);
    try testing.expectEqual(@as(?Time, 107), r1.next_wakeup);
}

test "a PSNP that cannot get an effect slot is reported truncated even when no CSNP is due" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), arrival, 0);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    _ = sched.poll(0, oneUp(arrival), &db, &out, &scratch); // PSNP + the initial CSNP; the next CSNP is at 1000
    _ = try db.insert(buildLsp(&lbuf, sys_other, 1, 1, 1000), arrival, 1); // a new ack is due
    const r = sched.poll(1, oneUp(arrival), &db, out[0..0], &scratch);
    try testing.expectEqual(@as(usize, 0), r.effects.len);
    try testing.expect(r.truncated);
    try testing.expectEqual(@as(?Time, 1), r.next_wakeup);
    try testing.expect(db.ssnSet(idOf(sys_other, 1)).?.isSet(arrival)); // still owed
}

test "a PSNP that cannot get scratch space ends the pass: nothing else is served, truncated is reported" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    var up01 = oneUp(0);
    up01.set(1);
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), 0, 0); // SSN on 0, SRM on 1 and 2
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    _ = sched.poll(0, up01, &db, &out, &scratch); // PSNP, LSP, and the initial CSNPs (next at 1000)
    _ = try db.insert(buildLsp(&lbuf, sys_other, 1, 1, 1000), 0, 1); // SSN on 0 again, SRM on 1 again
    var tiny: [8]u8 = undefined;
    const r = sched.poll(1, up01, &db, &out, &tiny);
    try testing.expectEqual(@as(usize, 0), r.effects.len); // circuit 1 is not served after the failure
    try testing.expect(r.truncated);
}

test "a CSNP that cannot get scratch space ends the pass: later circuits are not served, truncated is reported" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    var up01 = oneUp(0);
    up01.set(1);
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), 2, 0); // SRM on circuits 0 and 1
    var out: [16]Effect = undefined;
    var tiny: [8]u8 = undefined;
    const r = sched.poll(0, up01, &db, &out, &tiny);
    // circuit 0 floods its LSP, then its CSNP finds no scratch room and the pass ends
    try testing.expectEqual(@as(usize, 1), r.effects.len);
    try testing.expectEqual(@as(u8, 0), r.effects[0].iface);
    try testing.expectEqual(PduKind.lsp, r.effects[0].kind);
    try testing.expect(r.truncated);
}

test "several PSNPs keep their own bytes and list the acknowledged LSPs in ascending LSP-ID order" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 2 });
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    var n: u8 = 5;
    while (n > 0) { // inserted in DESCENDING order, so the SSN queue is too
        n -= 1;
        _ = try db.insert(buildLsp(&lbuf, sys_other, n, 1, 1000), 0, 0);
    }
    var out: [16]Effect = undefined;
    var scratch: [4096]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 3), countKind(r.effects, .psnp));
    var seen: [5]u8 = undefined;
    var k: usize = 0;
    var ents: [16]LspEntry = undefined;
    for (r.effects) |e| {
        if (e.kind != .psnp) continue;
        const cnt = try entriesOf((try isis.Psnp.decode(e.bytes)).tlv_bytes, &ents);
        try testing.expect(cnt <= 2);
        for (ents[0..cnt]) |en| {
            seen[k] = en.lsp_id[7];
            k += 1;
        }
    }
    try testing.expectEqualSlices(u8, &.{ 0, 1, 2, 3, 4 }, seen[0..k]);
}

test "SNP entries carry the Remaining Lifetime aged to the poll time" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), arrival, 0);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r = sched.poll(100, oneUp(arrival), &db, &out, &scratch);
    var ents: [4]LspEntry = undefined;
    var psnps: usize = 0;
    var csnps: usize = 0;
    for (r.effects) |e| switch (e.kind) {
        .psnp => {
            const cnt = try entriesOf((try isis.Psnp.decode(e.bytes)).tlv_bytes, &ents);
            try testing.expectEqual(@as(usize, 1), cnt);
            try testing.expectEqual(@as(u16, 900), ents[0].remaining_lifetime);
            psnps += 1;
        },
        .csnp => {
            const cnt = try entriesOf((try isis.Csnp.decode(e.bytes)).tlv_bytes, &ents);
            try testing.expectEqual(@as(usize, 1), cnt);
            try testing.expectEqual(@as(u16, 900), ents[0].remaining_lifetime);
            csnps += 1;
        },
        .lsp => {},
    };
    try testing.expectEqual(@as(usize, 1), psnps);
    try testing.expectEqual(@as(usize, 1), csnps);
}

test "a window of exactly max_summary_entries is summarised complete; one more is cut at the 256th id" {
    var out: [64]Effect = undefined;
    var scratch: [16 * 1024]u8 = undefined;
    var ents: [16]LspEntry = undefined;
    for ([_]u16{ max_summary_entries, max_summary_entries + 44 }) |total| {
        var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 512 });
        defer db.deinit();
        var lbuf: [128]u8 = undefined;
        for (0..total) |k| _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, @intCast(k)), 1, 1000), 0, 0);
        for (0..total) |k| db.clearSsn(idNth(sys_other, @intCast(k)), 0);
        var sched = Scheduler.init(testing.allocator, testCfg());
        defer sched.deinit();
        const r = sched.poll(0, oneUp(0), &db, &out, &scratch);
        var listed: usize = 0;
        var last_end: LspId = snp.min_lsp_id;
        for (r.effects) |e| {
            if (e.kind != .csnp) continue;
            const cs = try isis.Csnp.decode(e.bytes);
            listed += try entriesOf(cs.tlv_bytes, &ents);
            last_end = cs.end_lsp_id;
        }
        try testing.expectEqual(@as(usize, max_summary_entries), listed);
        if (total == max_summary_entries) {
            try testing.expect(!r.truncated);
            try testing.expectEqual(snp.max_lsp_id, last_end);
            try testing.expectEqual(snp.min_lsp_id, sched.csnp_cursor[0]);
        } else {
            try testing.expect(r.truncated);
            try testing.expectEqual(idNth(sys_other, max_summary_entries - 1), last_end);
        }
    }
}

test "an empty database still emits one CSNP covering the whole ID space" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var out: [4]Effect = undefined;
    var scratch: [256]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), r.effects.len);
    try testing.expectEqual(PduKind.csnp, r.effects[0].kind);
    const cs = try isis.Csnp.decode(r.effects[0].bytes);
    try testing.expectEqual(snp.min_lsp_id, cs.start_lsp_id);
    try testing.expectEqual(snp.max_lsp_id, cs.end_lsp_id);
    try testing.expectEqual(@as(?[]const u8, null), try isis.tlv.findFirst(cs.tlv_bytes, isis.tlvs.code.lsp_entries));
    try testing.expect(!r.truncated);
}

test "a CSNP that found no effect slot is retried on the next poll, not deferred a whole interval" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var lbuf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&lbuf, sys_other, 0, 1, 1000), 0, 0);
    db.clearSsn(idOf(sys_other, 0), 0);
    var out: [4]Effect = undefined;
    var scratch: [512]u8 = undefined;
    const r0 = sched.poll(0, oneUp(0), &db, out[0..0], &scratch);
    try testing.expectEqual(@as(usize, 0), r0.effects.len);
    try testing.expect(r0.truncated);
    const r1 = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r1.effects, .csnp));
}

test "a finished CSNP series starts the next cycle from the bottom of the ID space" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 512 });
    defer db.deinit();
    try fillHostileDb(&db, 0);
    for (0..hostile_lsp_count) |k| db.clearSsn(idNth(sys_other, @intCast(k)), 0);
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var out: [64]Effect = undefined;
    var scratch: [16 * 1024]u8 = undefined;
    var polls: usize = 0;
    while (polls < 8) : (polls += 1) {
        if (!sched.poll(0, oneUp(0), &db, &out, &scratch).truncated) break;
    }
    try testing.expect(polls < 8);
    try testing.expectEqual(snp.min_lsp_id, sched.csnp_cursor[0]);
    const r = sched.poll(10, oneUp(0), &db, &out, &scratch);
    for (r.effects) |e| {
        if (e.kind != .csnp) continue;
        try testing.expectEqual(snp.min_lsp_id, (try isis.Csnp.decode(e.bytes)).start_lsp_id);
        break;
    }
}

// ── whole-module mutation audit 2026-12 ─────────────────────────────────────

/// The number of LSP-Entries in a CSNP or PSNP, over every #9 TLV.
fn entryCountOf(tlv_bytes: []const u8) !usize {
    var tit = isis.tlv.TlvIterator.init(tlv_bytes);
    var n: usize = 0;
    while (try tit.next()) |t| {
        if (t.code != isis.tlvs.code.lsp_entries) continue;
        var it = isis.tlvs.LspEntryIterator.init(t.value);
        while (try it.next()) |_| n += 1;
    }
    return n;
}

fn firstCsnpStart(effects: []const Effect, iface: u8) !?LspId {
    for (effects) |e| {
        if (e.kind != .csnp or e.iface != iface) continue;
        return (try isis.Csnp.decode(e.bytes)).start_lsp_id;
    }
    return null;
}

test "setDis: a repeated election changes nothing; a new election fires a CSNP at once from the bottom" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 16 });
    defer db.deinit();
    var bc = InterfaceSet.empty;
    bc.set(1);
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 10, .lsp_entries_per_pdu = 1, .broadcast_interfaces = bc });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    for (0..3) |n| {
        _ = try db.insert(buildLsp(&buf, sys_other, @intCast(n), 1, 900), 2, 0);
        db.clearSrm(idOf(sys_other, @intCast(n)), 0);
        db.clearSrm(idOf(sys_other, @intCast(n)), 1);
    }
    const up = oneUp(1);
    var out: [8]Effect = undefined;
    var scratch: [2048]u8 = undefined;

    // One entry per CSNP, room for two effects: the series of three stops after two.
    sched.setDis(1, true);
    const r0 = sched.poll(0, up, &db, out[0..2], &scratch);
    try testing.expectEqual(@as(usize, 2), countKind(r0.effects, .csnp));
    try testing.expect(r0.truncated);
    try testing.expectEqual(snp.min_lsp_id, (try firstCsnpStart(r0.effects, 1)).?);

    // The same election again is not a new DIS: the series goes on after the
    // second entry, it does not restart.
    sched.setDis(1, true);
    const r1 = sched.poll(1, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r1.effects, .csnp));
    try testing.expectEqual(snp.successor(idOf(sys_other, 1)), (try firstCsnpStart(r1.effects, 1)).?);
    try testing.expect(!r1.truncated);

    // Resign and win again before the cadence (next at 11): the new DIS sends at once.
    sched.setDis(1, false);
    sched.setDis(1, true);
    const r2 = sched.poll(3, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 3), countKind(r2.effects, .csnp));
    try testing.expectEqual(snp.min_lsp_id, (try firstCsnpStart(r2.effects, 1)).?);

    // A series parked half way is dropped by a new election.
    const r3 = sched.poll(13, up, &db, out[0..2], &scratch);
    try testing.expect(r3.truncated);
    sched.setDis(1, false);
    sched.setDis(1, true);
    const r4 = sched.poll(14, up, &db, &out, &scratch);
    try testing.expectEqual(snp.min_lsp_id, (try firstCsnpStart(r4.effects, 1)).?);
}

test "a DIS bit set on a point-to-point circuit changes nothing there: its PSNP still goes out" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 0, 0); // SSN on circuit 0
    sched.setDis(0, true);
    var out: [8]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r.effects, .psnp));
}

test "snp_pdu_len leaves room for the Authentication TLV of the key; lsp_entries_per_pdu is cut to one TLV" {
    const md5: isis.auth.Key = .{ .algorithm = .hmac_md5, .id = 1, .secret = "k" };
    const keys = [_]isis.auth.Key{md5};
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 128 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    for (0..100) |n| {
        const id = idNth(sys_other, @intCast(n));
        _ = try db.insert(buildLspId(&lbuf, id, 1, 900), 0, 0);
        db.clearSrm(id, 0);
        db.clearSsn(id, 0);
    }
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .snp_pdu_len = 1492, .auth_keys = &keys });
    defer sched.deinit();
    var out: [8]Effect = undefined;
    var scratch: [8192]u8 = undefined;
    const r = sched.poll(0, oneUp(0), &db, &out, &scratch);
    // 1492 - 33 (header) - 19 (HMAC-MD5 TLV #10) = 1440 = 5 x 242 + 230: 75 entries
    // in five full TLVs and 14 in the sixth (2 + 224); a 90th would not fit.
    try testing.expectEqual(@as(usize, 2), countKind(r.effects, .csnp));
    const c0 = firstOf(r.effects, .csnp).?;
    try testing.expect(c0.bytes.len <= 1492);
    try testing.expectEqual(@as(usize, 89), try entryCountOf((try isis.Csnp.decode(c0.bytes)).tlv_bytes));

    // `lsp_entries_per_pdu` above 15 is clamped to one TLV (set on the struct, past `init`).
    var db2 = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 64 });
    defer db2.deinit();
    for (0..20) |n| _ = try db2.insert(buildLsp(&lbuf, sys_other, @intCast(n), 1, 1000), arrival, 0);
    var s2: Scheduler = .{ .alloc = testing.allocator, .cfg = .{ .local_system_id = sys_local, .partial_snp_interval = 0, .lsp_entries_per_pdu = 40 }, .hash_key = .local() };
    defer s2.deinit();
    const r2 = s2.poll(0, oneUp(arrival), &db2, &out, &scratch);
    const p0 = firstOf(r2.effects, .psnp).?;
    try testing.expectEqual(@as(usize, 15), try entryCountOf((try isis.Psnp.decode(p0.bytes)).tlv_bytes));
}

fn firstOf(effects: []const Effect, kind: PduKind) ?Effect {
    for (effects) |e| if (e.kind == kind) return e;
    return null;
}

test "a circuit that comes back after Down restarts its PSNP timer and its inter-LSP gap" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 10, .lsp_transmit_gap = 5, .min_lsp_transmission_interval = 100, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 0, 0); // acknowledged on circuit 0 (SSN)
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 900), 1, 0); // flooded on circuit 0 (SRM)
    var out: [8]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r0 = sched.poll(0, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r0.effects, .lsp)); // the gap starts: next at 5
    try testing.expectEqual(@as(usize, 0), countKind(r0.effects, .psnp)); // the PSNP timer starts: due at 10

    _ = sched.poll(1, InterfaceSet.empty, &db, &out, &scratch); // Down
    // Up again at once: a new adjacency has not been waiting for our gap or PSNP timer.
    const r1 = sched.poll(1, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r1.effects, .lsp));
    // The PSNP timer restarted at 1: due at 11, not at the old 10.
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(10, oneUp(0), &db, &out, &scratch).effects, .psnp));
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(11, oneUp(0), &db, &out, &scratch).effects, .psnp));
}

test "inter-LSP gap: while the circuit is held back the wakeup names when it may send again" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .min_lsp_transmission_interval = 100, .complete_snp_interval = 1000, .lsp_transmit_gap = 2 });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    for (0..3) |n| _ = try db.insert(buildLsp(&buf, sys_other, @intCast(n), 1, 900), null, 0);
    var out: [16]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    _ = sched.poll(0, oneUp(0), &db, &out, &scratch);
    const r1 = sched.poll(1, oneUp(0), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 0), countKind(r1.effects, .lsp));
    try testing.expectEqual(@as(?Time, 2), r1.next_wakeup);
}

test "broadcast circuit: every pending LSP goes out in one poll and SRM is cleared even when the out slice fills" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var bc = InterfaceSet.empty;
    bc.set(1);
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 1000, .broadcast_interfaces = bc });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    for (0..3) |n| _ = try db.insert(buildLsp(&buf, sys_other, @intCast(n), 1, 900), 2, 0);
    var out: [8]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r = sched.poll(0, oneUp(1), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 3), countKind(r.effects, .lsp));
    try testing.expect(!db.interfacesWithSrm().isSet(1));

    // Room for two: the two that went out are cleared, the third goes next poll, and none twice.
    var db2 = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db2.deinit();
    for (0..3) |n| _ = try db2.insert(buildLsp(&buf, sys_other, @intCast(n), 1, 900), 2, 0);
    var s2 = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 0, .complete_snp_interval = 1000, .broadcast_interfaces = bc });
    defer s2.deinit();
    const r1 = s2.poll(0, oneUp(1), &db2, out[0..2], &scratch);
    try testing.expectEqual(@as(usize, 2), countKind(r1.effects, .lsp));
    try testing.expect(r1.truncated);
    const r2 = s2.poll(1, oneUp(1), &db2, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r2.effects, .lsp));
    try testing.expect(!db2.interfacesWithSrm().isSet(1));
}

test "partialSNPInterval: the timer starts at the first flag, restarts after each PSNP and after the flags vanish" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 16 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 5, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    var out: [8]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const up = oneUp(0);

    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 0, 0);
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(0, up, &db, &out, &scratch).effects, .psnp)); // due at 5
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(5, up, &db, &out, &scratch).effects, .psnp));
    // A new flag at 6 waits its own five units: due at 11, not at the old 5.
    _ = try db.insert(buildLsp(&buf, sys_other, 1, 1, 900), 0, 6);
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(6, up, &db, &out, &scratch).effects, .psnp));
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(11, up, &db, &out, &scratch).effects, .psnp));

    // A flag cleared by someone else before its PSNP: the timer is dropped.
    _ = try db.insert(buildLsp(&buf, sys_other, 2, 1, 900), 0, 12);
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(12, up, &db, &out, &scratch).effects, .psnp)); // due at 17
    db.clearSsn(idOf(sys_other, 2), 0);
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(13, up, &db, &out, &scratch).effects, .psnp));
    _ = try db.insert(buildLsp(&buf, sys_other, 3, 1, 900), 0, 14);
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(14, up, &db, &out, &scratch).effects, .psnp)); // due at 19
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(17, up, &db, &out, &scratch).effects, .psnp));
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(19, up, &db, &out, &scratch).effects, .psnp));
}

test "a PSNP drain cut by the summary buffer continues at once, not after another partialSNPInterval" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 1024 });
    defer db.deinit();
    var lbuf: [128]u8 = undefined;
    for (0..max_summary_entries + 44) |n| _ = try db.insert(buildLspId(&lbuf, idNth(sys_other, @intCast(n)), 1, 1000), arrival, 0);
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 5, .complete_snp_interval = 1000 });
    defer sched.deinit();
    var out: [64]Effect = undefined;
    var scratch: [65536]u8 = undefined;
    const up = oneUp(arrival);
    _ = sched.poll(0, up, &db, &out, &scratch);
    // 256 entries at 15 per PDU: 18 PSNPs, and the caller is told to come back now.
    const r1 = sched.poll(5, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 18), countKind(r1.effects, .psnp));
    try testing.expect(r1.truncated);
    // The remaining 44 entries: three PDUs, at the same instant.
    const r2 = sched.poll(5, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 3), countKind(r2.effects, .psnp));
}

test "a CSNP that fills the out slice ends the pass: a later circuit's PSNP timer has not started" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 2, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, .{ .local_system_id = sys_local, .partial_snp_interval = 5, .complete_snp_interval = 1000, .lsp_entries_per_pdu = 1 });
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    for (0..2) |n| {
        _ = try db.insert(buildLsp(&buf, sys_other, @intCast(n), 1, 900), 1, 0); // SSN on circuit 1 only
        db.clearSrm(idOf(sys_other, @intCast(n)), 0);
    }
    var up = InterfaceSet.empty;
    up.set(0);
    up.set(1);
    var out: [1]Effect = undefined;
    var scratch: [2048]u8 = undefined;
    // Circuit 0's CSNP needs two PDUs, there is room for one: the pass ends there.
    const r0 = sched.poll(0, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r0.effects, .csnp));
    try testing.expect(r0.truncated);
    // The second PDU completes the series; circuit 1's timer starts only now (due at 6).
    const r1 = sched.poll(1, up, &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r1.effects, .csnp));
    try testing.expectEqual(@as(usize, 0), countKind(sched.poll(5, up, &db, &out, &scratch).effects, .psnp));
    try testing.expectEqual(@as(usize, 1), countKind(sched.poll(6, up, &db, &out, &scratch).effects, .psnp));
}

test "every SNP effect names the circuit it is for" {
    var db = Lsdb.init(testing.allocator, .{ .local_system_id = sys_local, .interface_count = 3, .capacity = 8 });
    defer db.deinit();
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(buildLsp(&buf, sys_other, 0, 1, 900), 2, 0); // SSN on circuit 2
    var out: [8]Effect = undefined;
    var scratch: [1024]u8 = undefined;
    const r = sched.poll(0, oneUp(2), &db, &out, &scratch);
    try testing.expectEqual(@as(usize, 1), countKind(r.effects, .psnp));
    try testing.expectEqual(@as(usize, 1), countKind(r.effects, .csnp));
    for (r.effects) |e| try testing.expectEqual(@as(u8, 2), e.iface);
}

test "panic sweep: setDis takes any circuit index" {
    var sched = Scheduler.init(testing.allocator, testCfg());
    defer sched.deinit();
    sched.setDis(255, true);
    sched.setDis(255, false);
    sched.setDis(254, true);
    try testing.expect(sched.dis.isSet(254));
    try testing.expect(!sched.dis.isSet(255));
}

test "panic sweep: init takes any lsp_entries_per_pdu and the chunkers clamp it" {
    for ([_]usize{ 0, snp.max_entries_per_pdu + 1, std.math.maxInt(usize) }) |n| {
        var cfg = testCfg();
        cfg.lsp_entries_per_pdu = n;
        var sched = Scheduler.init(testing.allocator, cfg);
        defer sched.deinit();
        const per = sched.entriesPerPdu(.csnp);
        try testing.expect(per >= 1 and per <= snp.max_entries_per_pdu);
    }
}
