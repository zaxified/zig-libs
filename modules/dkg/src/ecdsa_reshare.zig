// SPDX-License-Identifier: MIT

//! Redistribution of a `threshold_ecdsa.cggmp24` key to a new committee `(t', n')` that
//! ends with everything the new committee needs to sign: a `CoreKeyShare` of the same key
//! and a fresh `AuxInfo`. **OUR OWN COMPOSITION** — CGGMP24 has no resharing and the
//! cggmp24 crate offers none; the structure follows tss-lib's resharing (the old committee
//! deals, the new one proves its Paillier keys among itself and acknowledges, the old
//! committee erases after the acknowledgement):
//!
//! * the old committee's dealers run `ReshareDealer` and every new party
//!   `ReshareReceiver` (`reshare.zig`: Desmedt–Jajodia redistribution with Feldman
//!   commitments, own composition);
//! * the new committee runs `threshold_ecdsa.cggmp24.aux_info` (cggmp24 0.7.0) among
//!   itself with fresh primes, refusing moduli of the old committee where they are known;
//! * every new party confirms the same digest of the parameters, the dealings and the new
//!   public-share table; old-only processes check the confirmations too.
//!
//! A process is an OLD dealer (it holds a `CoreKeyShare` of the old key), a NEW party (it
//! has a seat: new index and fresh primes), or both. Old parties that are not dealers do
//! not take part.
//!
//! ```text
//!            old (dealer)                         new
//! init       ReshareDealer.init                   ReshareReceiver.init, aux_info init
//!                                                 own N / N̂ an old modulus → ReusedModulus
//! round1     deal: broadcast B_i (Dealing),       broadcast aux V_j
//!            p2p s_ij to every new j (secret)
//! echo                                            broadcast aux echo
//! round2                                          broadcast aux decommitment
//! round3                                          a peer's opened N or N̂ an old modulus →
//!                                                 ReusedModulus (blame); aux round 3 (p2p)
//! finish     the new public-share table from      ReshareReceiver.finish, aux finish;
//!            every Dealing                        broadcast Confirmation
//! confirm    every new party's Confirmation = the own digest        (both roles)
//! take                                            takeKeyShare → CoreKeyShare + AuxInfo
//! ```
//!
//! Received slices: dealings and dealt shares by OLD index (`old_n` slots, non-dealer slots
//! ignored), aux messages and confirmations by NEW index (`new_n` slots, own slot ignored).
//! A process in both committees gets its own dealing and its own share from itself: its
//! slots in the received slices are ignored.
//!
//! **Erase the old share only at `.done`.** Every process — old-only ones included —
//! reaches `.done` only when all `n'` new parties confirmed the digest it computed itself:
//! the new committee holds shares that fit together, of the old key. A confirmation that
//! has not arrived yet is `ConfirmationMissing`, not an end: never treat a timeout as
//! final, and never erase on it. On an abort the old shares still form the key.
//!
//! **The caller's duty** (as for `EcdsaRefresh`): while the resharing runs, nothing else
//! uses the key — no presigning, no signing, no refresh. Presignatures of the old shares
//! must not be used after (and cannot combine with new shares): discard them, or with
//! `threshold_ecdsa.cggmp24.presignature_store` bind presignatures to
//! `keyEpoch(new share)`. `NewSeat.primes` is borrowed by `init` only: the party copies
//! `p` and `q` (and wipes its copies), not `hat_p` / `hat_q`, so the caller wipes its
//! `Primes` (`Primes.wipe`) after `init`.
//!
//! **Abort.** Every protocol error is final: secrets wiped, `stage = .failed`,
//! `failed_part` names the part, `blame_old` the dealers (old indices) and `blame_new` the
//! new parties. `InvalidInput`, `WrongStage` and `ConfirmationMissing` leave the stage as
//! it was. `OutOfMemory` can come only from `init` (`out` untouched) and `finish` (what is
//! done is kept; retry `finish`): the sub-protocols' `echo`, `round2`, `round3` and the
//! dealer's `deal` do not allocate.
//!
//! **Binding.** The aux part runs under `aux_sid_label ++ paramsDigest ++ sid`, so its
//! proofs bind the resharing's parameters; the confirmation hashes `sid` and the
//! parameters. `sid` must be unique per run. `Dealing` and `DealtShare` carry no session
//! id: the transport must authenticate each sender AND bind each message to this session
//! (a stale dealing from another run fails the checks and blames an honest dealer — a
//! denial of service, not a key compromise). Transport: reliable broadcast, a confidential
//! channel for the dealt shares (the aux p2p messages carry proofs, nothing secret).

const std = @import("std");
const tecdsa = @import("threshold_ecdsa");
const burn = @import("burn.zig");
const reshare = @import("reshare.zig");
const refresh = @import("ecdsa_refresh.zig");
const c24 = tecdsa.cggmp24;
const protocol = c24.protocol;
const aux_info = c24.aux_info;
const common = c24.common;
const Int = c24.num.Int;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;

pub const CoreKeyShare = protocol.CoreKeyShare;
pub const AuxInfo = protocol.AuxInfo;
pub const Primes = aux_info.Primes;
pub const Blame = protocol.Blame;
pub const OldModuli = refresh.OldModuli;
pub const Dealing = reshare.Dealing;
pub const DealtShare = reshare.DealtShare;

pub const aux_sid_label = "zig-libs dkg ecdsa_reshare aux_info v1|";

const stack_burn = common.prove_stack_burn;

pub const Error = reshare.Error || aux_info.Error || error{
    /// A new party's Paillier or ring-Pedersen modulus is one of the old committee's (this
    /// party's own at `init`, a peer's in `round3`, blamed in `blame_new`).
    ReusedModulus,
    /// A new party's confirmation differs from this process's own digest (blamed in
    /// `blame_new`; it names the disagreeing party, not necessarily the one that
    /// equivocated). Terminal.
    ConfirmationMismatch,
    /// Some new party's confirmation has not arrived (named in `blame_new`). Not an abort:
    /// the stage stays `.finished`; call `confirm` again when it arrives.
    ConfirmationMissing,
};

/// Which part of the composition failed.
pub const Part = enum { dealing, aux_info, reused_modulus, confirmation };

/// `round1` for every process; `echo`, `round2`, `round3` only for a new party (an
/// old-only process goes from `round1` to `finish`); then `finish`, `confirm`.
pub const Stage = enum { init, round1, echoed, decommitted, proved, finished, done, failed };

/// What every process of one resharing is configured with — public, the same everywhere.
pub const Params = struct {
    reshare: reshare.Params,
    /// The old committee's moduli (`OldModuli.of(&old_aux)` at any old party), when known:
    /// a new party presenting one of them is refused. Null: no check (an old committee
    /// that never had aux info).
    old_moduli: ?OldModuli = null,
};

/// This process's seat in the new committee: its new index and its FRESH primes
/// (borrowed for `init`; the caller wipes them after).
pub const NewSeat = struct {
    index: u16,
    primes: *const Primes,
    /// A process that is also an old party: its own old aux info, if it has one. Its old
    /// Paillier primes `p`, `q` are then refused as new primes (`ReusedModulus`), as
    /// `EcdsaRefresh` does. Borrowed for `init`.
    old_aux: ?*const AuxInfo = null,
};

pub const Round1 = struct {
    /// Broadcast to every process (null: not a dealer).
    dealing: ?Dealing,
    /// Broadcast to the new committee (null: not a new party).
    aux: ?aux_info.Round1,
};

/// A new party's acknowledgement, broadcast to every process.
pub const Confirmation = struct {
    digest: [32]u8,
};

/// SHA-256 over the parameters (the aux part's session binding and the confirmation's).
/// Total over any `Params` (lengths are hashed as u64; nothing is indexed), so it is safe
/// on unvalidated input; `init` validates before it uses it.
pub fn paramsDigest(p: *const reshare.Params) [32]u8 {
    var h = Sha256.init(.{});
    h.update("zig-libs dkg ecdsa_reshare params v2");
    putU16(&h, p.old_t);
    putU64(&h, p.old_public_shares.len);
    for (p.old_public_shares) |*x| h.update(x);
    h.update(&p.shared_public_key);
    if (p.chain_code) |*c| {
        h.update(&.{1});
        h.update(c);
    } else h.update(&.{0});
    putU64(&h, p.dealers.len);
    for (p.dealers) |d| putU16(&h, d);
    putU16(&h, p.new_t);
    putU16(&h, p.new_n);
    return h.finalResult();
}

/// The confirmation digest: `sid`, the parameters, every dealer's commitments (in dealer
/// order) and the new public-share table. Internal: `p` validated, `dealings.len == old_n`
/// (`finish` checks both).
fn confirmationDigest(sid: []const u8, p: *const reshare.Params, dealings: []const Dealing, new_public_shares: []const [33]u8) [32]u8 {
    var h = Sha256.init(.{});
    h.update("zig-libs dkg ecdsa_reshare confirm v1");
    putU64(&h, sid.len);
    h.update(sid);
    h.update(&paramsDigest(p));
    for (p.dealers) |d| for (dealings[d].commitments) |*c| h.update(c);
    for (new_public_shares) |*x| h.update(x);
    return h.finalResult();
}

fn putU64(h: *Sha256, x: u64) void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, x, .big);
    h.update(&b);
}

fn putU16(h: *Sha256, x: u16) void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, x, .big);
    h.update(&b);
}

/// One process of a resharing.
pub const EcdsaReshare = struct {
    allocator: Allocator,
    /// Owned copies of `Params.reshare`'s slices.
    params: reshare.Params,
    sid: []u8,
    aux_sid: []u8,
    old_moduli: []Int,
    old_index: ?u16,
    new_index: ?u16,
    dealer: ?reshare.ReshareDealer,
    receiver: ?reshare.ReshareReceiver,
    aux: ?aux_info.Party,
    stage: Stage,
    /// Dealers (bit i = old index i) / new parties (bit j = new index j) the last failed
    /// check blamed.
    blame_old: Blame,
    blame_new: Blame,
    failed_part: ?Part,
    /// The own dealer's share for the own new seat (both roles; secret).
    self_share: ?DealtShare,
    /// The digest every confirmation must carry.
    expected: [32]u8,
    new_share: ?CoreKeyShare,
    new_aux: ?AuxInfo,

    /// `old_share` (an old dealer's share, `CoreKeyShare.validate`d and checked against
    /// `params`) and/or `seat`; at least one. `random` is a CSPRNG. Copies what it needs;
    /// `sid` is copied. On error `out` is untouched; do not `deinit` it.
    pub fn init(allocator: Allocator, params: *const Params, sid: []const u8, old_share: ?*const CoreKeyShare, seat: ?NewSeat, random: std.Random, out: *EcdsaReshare) Error!void {
        const r = initBody(allocator, params, sid, old_share, seat, random, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn initBody(allocator: Allocator, params: *const Params, sid: []const u8, old_share: ?*const CoreKeyShare, seat: ?NewSeat, random: std.Random, out: *EcdsaReshare) Error!void {
        if (old_share == null and seat == null) return error.InvalidInput;
        const rp = &params.reshare;
        try rp.validate();
        const old = if (params.old_moduli) |m| try m.flatten(allocator) else try allocator.alloc(Int, 0);
        errdefer allocator.free(old);
        if (seat) |s| {
            if (s.index >= rp.new_n) return error.InvalidInput;
            const old_p: ?*const Int = if (s.old_aux) |a| &a.p else null;
            const old_q: ?*const Int = if (s.old_aux) |a| &a.q else null;
            if (refresh.ownReuse(s.primes, old, old_p, old_q)) return error.ReusedModulus;
        }
        const shares = try allocator.dupe([33]u8, rp.old_public_shares);
        errdefer allocator.free(shares);
        const dealers = try allocator.dupe(u16, rp.dealers);
        errdefer allocator.free(dealers);
        const sid_copy = try allocator.dupe(u8, sid);
        errdefer allocator.free(sid_copy);
        const aux_sid = try std.mem.concat(allocator, u8, &.{ aux_sid_label, &paramsDigest(rp), sid });
        errdefer allocator.free(aux_sid);
        var p = rp.*;
        p.old_public_shares = shares;
        p.dealers = dealers;

        var dealer: ?reshare.ReshareDealer = null;
        if (old_share) |s| {
            var d: reshare.ReshareDealer = undefined;
            try reshare.ReshareDealer.init(allocator, s, &p, random, &d);
            dealer = d;
        }
        errdefer if (dealer) |*d| d.deinit();
        var receiver: ?reshare.ReshareReceiver = null;
        var aux: ?aux_info.Party = null;
        if (seat) |s| {
            var r: reshare.ReshareReceiver = undefined;
            try reshare.ReshareReceiver.init(allocator, &p, s.index, &r);
            errdefer r.deinit();
            var x: aux_info.Party = undefined;
            try aux_info.Party.init(allocator, s.index, rp.new_n, aux_sid, s.primes, random, &x);
            receiver = r;
            aux = x;
        }
        out.* = .{
            .allocator = allocator,
            .params = p,
            .sid = sid_copy,
            .aux_sid = aux_sid,
            .old_moduli = old,
            .old_index = if (old_share) |s| s.i else null,
            .new_index = if (seat) |s| s.index else null,
            .dealer = dealer,
            .receiver = receiver,
            .aux = aux,
            .stage = .init,
            .blame_old = 0,
            .blame_new = 0,
            .failed_part = null,
            .self_share = null,
            .expected = undefined,
            .new_share = null,
            .new_aux = null,
        };
    }

    pub fn deinit(self: *EcdsaReshare) void {
        self.wipe();
        const a = self.allocator;
        if (self.dealer) |*d| d.deinit();
        if (self.receiver) |*r| r.deinit();
        if (self.aux) |*x| x.deinit();
        a.free(self.params.old_public_shares);
        a.free(self.params.dealers);
        a.free(self.sid);
        a.free(self.aux_sid);
        a.free(self.old_moduli);
        self.* = undefined;
    }

    fn wipe(self: *EcdsaReshare) void {
        if (self.dealer) |*d| std.crypto.secureZero(u8, std.mem.sliceAsBytes(d.coefs));
        if (self.aux) |*x| {
            x.p.wipe();
            x.q.wipe();
        }
        if (self.self_share) |*s| std.crypto.secureZero(u8, &s.s);
        self.self_share = null;
        if (self.new_share) |*s| s.deinit();
        if (self.new_aux) |*x| x.deinit();
        self.new_share = null;
        self.new_aux = null;
    }

    fn abort(self: *EcdsaReshare, part: Part, e: Error) Error {
        self.failed_part = part;
        self.wipe();
        self.stage = .failed;
        return e;
    }

    /// Round 1. A dealer deals: `out_shares[j]` is the share for new party j (`new_n`
    /// slots; SECRET — send each over a confidential channel, then wipe; the own seat's
    /// slot, if any, is kept internally too). A new party commits to its aux info.
    /// `out_shares` is ignored by a process that does not deal.
    pub fn round1(self: *EcdsaReshare, out_shares: []DealtShare) Error!Round1 {
        const r = self.round1Body(out_shares);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn round1Body(self: *EcdsaReshare, out_shares: []DealtShare) Error!Round1 {
        if (self.stage != .init) return error.WrongStage;
        if (self.dealer != null and out_shares.len != self.params.new_n) return error.InvalidInput;
        var out: Round1 = .{ .dealing = null, .aux = null };
        if (self.dealer) |*d| {
            out.dealing = d.deal(out_shares) catch unreachable; // stage and length checked
            if (self.new_index) |j| self.self_share = out_shares[j];
        }
        if (self.aux) |*x| out.aux = x.round1();
        self.stage = if (self.aux != null) .round1 else .proved;
        return out;
    }

    /// New party: the echo of every new party's aux commitment (`new_n` slots).
    pub fn echo(self: *EcdsaReshare, received: []const aux_info.Round1) Error!aux_info.Echo {
        if (self.stage != .round1) return error.WrongStage;
        if (received.len != self.params.new_n) return error.InvalidInput;
        const e = self.aux.?.echo(received) catch |err| return self.abortAux(err);
        self.stage = .echoed;
        return e;
    }

    /// New party: checks the echoes and returns the aux decommitment to broadcast.
    pub fn round2(self: *EcdsaReshare, echoes: []const aux_info.Echo) Error!*const aux_info.Round2 {
        if (self.stage != .echoed) return error.WrongStage;
        if (echoes.len != self.params.new_n) return error.InvalidInput;
        const d = self.aux.?.round2(echoes) catch |err| return self.abortAux(err);
        self.stage = .decommitted;
        return d;
    }

    /// New party: the reused-modulus check on every opened aux decommitment, then the aux
    /// round 3 (`out[j]` is the message to new party j). `random` is a CSPRNG.
    pub fn round3(self: *EcdsaReshare, decommitments: []const *const aux_info.Round2, random: std.Random, out: []const *aux_info.Round3) Error!void {
        const r = self.round3Body(decommitments, random, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn round3Body(self: *EcdsaReshare, decommitments: []const *const aux_info.Round2, random: std.Random, out: []const *aux_info.Round3) Error!void {
        if (self.stage != .decommitted) return error.WrongStage;
        const n = self.params.new_n;
        if (decommitments.len != n or out.len != n) return error.InvalidInput;
        const x = &self.aux.?;
        const reused = refresh.peerReuse(x, decommitments, self.old_moduli);
        if (reused != 0) {
            self.blame_new = reused;
            return self.abort(.reused_modulus, error.ReusedModulus);
        }
        x.round3(decommitments, random, out) catch |err| return self.abortAux(err);
        self.stage = .proved;
    }

    fn abortAux(self: *EcdsaReshare, e: Error) Error {
        self.blame_new = self.aux.?.blame;
        return self.abort(.aux_info, e);
    }

    /// Every process: `dealings` (old index, `old_n` slots) is what each dealer broadcast.
    /// A new party also passes its dealt shares (`shares`, old index, `old_n` slots;
    /// secret: wipe them after) and the aux round-3 messages addressed to it
    /// (`aux_received`, new index, `new_n` slots); an old-only process passes empty slices.
    /// A new party gets its new key share and aux info (held until `confirm`) and returns
    /// the `Confirmation` to broadcast; an old-only process computes the table the new
    /// committee must confirm and returns null.
    pub fn finish(self: *EcdsaReshare, dealings: []const Dealing, shares: []const DealtShare, aux_received: []const *const aux_info.Round3) Error!?Confirmation {
        const r = self.finishBody(dealings, shares, aux_received);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn finishBody(self: *EcdsaReshare, dealings: []const Dealing, shares: []const DealtShare, aux_received: []const *const aux_info.Round3) Error!?Confirmation {
        if (self.stage != .proved) return error.WrongStage;
        const p = &self.params;
        const old_n = p.old_public_shares.len;
        if (dealings.len != old_n) return error.InvalidInput;
        if (self.new_index != null and (shares.len != old_n or aux_received.len != p.new_n)) return error.InvalidInput;
        // own dealing and own share from this process
        var view: [protocol.max_parties]Dealing = undefined;
        @memcpy(view[0..old_n], dealings);
        if (self.dealer) |*d| view[d.i] = d.dealing();

        if (self.new_index == null) {
            var table: [protocol.max_parties][33]u8 = undefined;
            reshare.newPublicShares(p, view[0..old_n], &self.blame_old, table[0..p.new_n]) catch |e| return self.abort(.dealing, e);
            self.expected = confirmationDigest(self.sid, p, view[0..old_n], table[0..p.new_n]);
            self.stage = .finished;
            return null;
        }

        if (self.new_share == null) {
            var mine: [protocol.max_parties]DealtShare = undefined;
            defer std.crypto.secureZero(u8, std.mem.sliceAsBytes(mine[0..old_n]));
            @memcpy(mine[0..old_n], shares);
            if (self.dealer) |*d| mine[d.i] = self.self_share.?;
            var s: CoreKeyShare = undefined;
            const rx = &self.receiver.?;
            rx.finish(view[0..old_n], mine[0..old_n], &s) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => {
                    self.blame_old = rx.blame;
                    return self.abort(.dealing, e);
                },
            };
            self.new_share = s;
            if (self.self_share) |*own| std.crypto.secureZero(u8, &own.s);
            self.self_share = null;
        }
        if (self.new_aux == null) {
            var a: AuxInfo = undefined;
            self.aux.?.finish(aux_received, &a) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => return self.abortAux(e),
            };
            self.new_aux = a;
            self.aux.?.p.wipe();
            self.aux.?.q.wipe();
        }
        self.expected = confirmationDigest(self.sid, p, view[0..old_n], self.new_share.?.public_shares);
        self.stage = .finished;
        return .{ .digest = self.expected };
    }

    /// Every process: `confirmations[j]` is what new party j sent (`new_n` slots, own slot
    /// ignored; null: nothing arrived yet). A present confirmation that differs from this
    /// process's digest is terminal (`ConfirmationMismatch`, abort). If none differs but
    /// some are null, returns `ConfirmationMissing` (`blame_new` names them) and changes
    /// nothing: call `confirm` again with the full set when they arrive. A timeout is NOT a
    /// reason to treat the resharing as final. Only at `.done` (all `n'` confirmations
    /// equal) may an old party erase its old share; a new party then takes its outputs.
    pub fn confirm(self: *EcdsaReshare, confirmations: []const ?Confirmation) Error!void {
        if (self.stage != .finished) return error.WrongStage;
        if (confirmations.len != self.params.new_n) return error.InvalidInput;
        var bent: Blame = 0;
        var missing: Blame = 0;
        for (confirmations, 0..) |c, j| {
            if (self.new_index != null and j == self.new_index.?) continue;
            if (c) |x| {
                if (!std.mem.eql(u8, &x.digest, &self.expected)) bent |= protocol.bit(j);
            } else missing |= protocol.bit(j);
        }
        if (bent != 0) {
            self.blame_new = bent;
            return self.abort(.confirmation, error.ConfirmationMismatch);
        }
        if (missing != 0) {
            self.blame_new = missing;
            return error.ConfirmationMissing;
        }
        self.blame_new = 0;
        self.stage = .done;
    }

    /// New party, after `confirm`: hands over the new key share and aux info (the caller
    /// `deinit`s both). Once.
    pub fn takeKeyShare(self: *EcdsaReshare, out_share: *CoreKeyShare, out_aux: *AuxInfo) Error!void {
        const r = self.takeBody(out_share, out_aux);
        burn.stack(2 * 1024);
        return r;
    }

    noinline fn takeBody(self: *EcdsaReshare, out_share: *CoreKeyShare, out_aux: *AuxInfo) Error!void {
        if (self.stage != .done or self.new_share == null) return error.WrongStage;
        out_share.* = self.new_share.?;
        out_aux.* = self.new_aux.?;
        self.new_share = null;
        self.new_aux = null;
    }
};
