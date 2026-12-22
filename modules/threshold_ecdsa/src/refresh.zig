// SPDX-License-Identifier: MIT

//! `threshold_ecdsa.refresh`: full proactive refresh of a key: new shares of the same key
//! AND new Paillier / ring-Pedersen aux info, over the same committee. **OUR OWN
//! COMPOSITION** of two protocols run side by side, round for round:
//!
//! * `refresh.shares` (`share_refresh.zig`) — the threshold share refresh of the upstream crate
//!   `cggmp24-key-refresh` 0.7.0-alpha.4, labelled UPSTREAM WIP (its README: not
//!   validated, not for production; see `share_refresh.zig`);
//! * `aux_info` — the aux-info generation of cggmp24 0.7.0, with
//!   fresh primes;
//!
//! plus a refusal of reused moduli and a closing confirmation round (`confirmation.zig`).
//! Upstream has no driver that composes the two (its
//! non-threshold `key_refresh` does both in one protocol, for additive shares only), so
//! this composition is not byte-exact against anything; each part is.
//!
//! ```text
//! init      share_refresh.Party.init, then aux_info.Party.init (draws in that order)
//!           own new primes / N / N̂ equal to an old prime / modulus → ReusedModulus
//! round1    broadcast {share V_i, aux V_i}
//! echo      broadcast {share echo, aux echo}
//! round2    broadcast {share decommitment, aux decommitment}
//! round3    a peer's opened aux decommitment whose N or N̂ equals ANY old modulus (N_k or
//!           N̂_k of any old party) → ReusedModulus, blame; share round 3; aux round 3
//!           broadcast  ψ̂ (share Schnorr proofs)
//!           p2p        c_ji (share), {Πmod, Πfac} (aux)
//! finish    share finish, aux finish → CoreKeyShare + AuxInfo (and the epoch id rid)
//!           digest = H(aux session id, rid, new public shares, every new N, N̂, s, t)
//!           broadcast  Confirmation {digest, proof that the sender holds its new share}
//! confirm   every party's Confirmation verifies against the own digest and table → done
//! ```
//!
//! The confirmation round is ours; the crates' own rounds keep their bytes.
//!
//! Each part runs under its own session id derived from the caller's `sid`, which must be
//! unique per run: the share part under `share_sid_label ++ sid` (what a Rust party
//! running the crate `cggmp24-key-refresh` uses as its execution id to interoperate with
//! that part), the aux part under `aux_sid_label ++ keyDigest(share) ++ sid`, so its
//! proofs also bind the key being refreshed (threshold, public-share table, key, chain
//! code). No upstream driver composes the two, so no interop claim covers the aux id.
//! Neither part's messages replay from or into a standalone run with that `sid`.
//!
//! **Abort.** Every protocol error is final for the whole refresh: both parts' secrets
//! are wiped, `stage` is `failed`, `failed_part` names the part, `blame` the parties
//! (bit j = party j; a local accusation where the crate's is). `InvalidInput` and
//! `WrongStage` are caller errors checked before any part moves, and leave the stage as
//! it was. `OutOfMemory` can come only from `init` (`out` untouched) and `finish` (what is
//! done is kept; retry `finish`): neither part allocates in `echo`, `round2` or `round3`.
//!
//! `primes` is borrowed by `init` only: the aux part copies `p` and `q` (wiped at the end
//! or on abort), not `hat_p` / `hat_q`, so the caller wipes its `Primes` (`Primes.wipe`)
//! after `init`.
//!
//! **The caller's duty** (as `share_refresh`): while the refresh runs, nothing else uses
//! the key — no presigning, no signing, no second refresh. Presignatures made before it
//! belong to the old shares and must not be used after: with
//! `presignature_store`, bind presignatures to
//! `keyEpoch(new share)` (the epoch hashes the public shares, which the refresh
//! changes, so the store refuses one bound to the old epoch); a presignature kept outside
//! the store carries no epoch and is the caller's to discard. When every party holds its
//! new share and aux info, erase the old ones (the old Paillier primes included); on an
//! abort, keep them.
//!
//! **Until `.done`.** `finish` succeeding here says nothing about the others: a party whose
//! last messages are lost, or one a malicious party sent a bad masked share or proof, aborts
//! while the others finish. A party confirms only what it holds, so the invariant of the last
//! round is: **if any party is `.done`, every party had produced its new share before it
//! confirmed.** Hence, in this order:
//!
//! 1. After `finish`, write the new share, the new aux info and the own confirmation to
//!    durable storage BESIDE the old share. Only then send the confirmation: from that moment
//!    others may erase, and a party that then loses its new share is out of the key.
//! 2. Before `.done` neither erase the old share nor sign with the new one.
//! 3. At `.done` the new share is the key share: erase the old one. Keep the set of
//!    confirmations and give it to every party that asks; one that got none, or a bent one,
//!    from a malicious party can check a forwarded one itself.
//! 4. After a restart `checkConfirmations` gives the verdict of `confirm` from the persisted
//!    share and confirmation.
//!
//! `ConfirmationMissing` and `ConfirmationMismatch` are not aborts: nothing is wiped and
//! `confirm` can be called again. They cannot tell a slow party from one that aborted, and the
//! blame on a missing confirmation is a local accusation. **The price** is that both shares
//! exist until `.done`, so a party that stalls this round lengthens the time in which the old
//! share can be stolen. The caller needs a deadline (its own; none is final by itself) and
//! then one of two decisions: pass on the confirmations others hold, or give the refresh up
//! and repeat it from the old shares. Give up only when EVERY party has said that it is not
//! `.done` and will not become so (each then erases its new share): one that is `.done` may
//! have erased its old share already, and it has the confirmations that bring the rest there.
//! With a party that will say neither, keep both shares; if it is lost for good, the others
//! reshare to a committee without it.
//!
//! Transport: every broadcast reaches every party unchanged (both parts' echo rounds
//! detect a split but do not repair it); `Round3Unicast` needs an authenticated channel,
//! the aux p2p messages too (they carry proofs, nothing secret).

const std = @import("std");
const burn = @import("burn.zig");
const sr = @import("share_refresh.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const confirmation = @import("confirmation.zig");
const common = @import("common.zig");
const Int = @import("num.zig").Int;
const Allocator = std.mem.Allocator;

/// Threshold share refresh alone (shares, no aux info): byte-exact against the UPSTREAM
/// WORK-IN-PROGRESS crate `cggmp24-key-refresh` 0.7.0-alpha.4 at a pinned commit
/// (`shares.upstream_rev`); upstream says not to use it in production yet. See
/// `share_refresh.zig`.
pub const shares = sr;

pub const CoreKeyShare = protocol.CoreKeyShare;
pub const AuxInfo = protocol.AuxInfo;
pub const Primes = aux_info.Primes;
pub const Blame = protocol.Blame;

pub const share_sid_label = "zig-libs dkg ecdsa_refresh share_refresh v1|";
pub const aux_sid_label = "zig-libs dkg ecdsa_refresh aux_info v2|";

/// The wrappers' own stack burn (their bodies hold the sub-protocols' frames).
const stack_burn = common.prove_stack_burn;

pub const Error = sr.Error || aux_info.Error || error{
    /// A new Paillier or ring-Pedersen modulus equals an old one (this party's own at
    /// `init`, a peer's in `round3`, blamed), or a new prime equals one of this party's
    /// old Paillier primes (`init`).
    ReusedModulus,
    /// A confirmation that is present is not that party's for this run: another digest, or its
    /// proof does not verify (`blame`; it names whose slot it is, not who bent it on the way).
    /// Not an abort: the stage stays `.finished`.
    ConfirmationMismatch,
    /// Some party's confirmation has not arrived (named in `blame`). Not an abort: call
    /// `confirm` again when it does.
    ConfirmationMissing,
};

/// "I hold my new share of this refresh", broadcast after `finish`. Public.
pub const Confirmation = confirmation.Confirmation;

/// The verdict of `Party.confirm` without a `Party`, for a process that restarted after
/// `finish`: `checkConfirmations(&own.digest, new_share.public_shares, new_share.i, set,
/// &blame)`. The same code as `confirm`.
pub const checkConfirmations = confirmation.check;

/// Which part of the composition failed.
pub const Part = enum { share_refresh, aux_info, reused_modulus };

/// `finished`: the new share is out, the others' confirmations are not all in. `done`: they
/// are, and the old share may be erased.
pub const Stage = enum { round1, echoed, decommitted, sent, finished, done, failed };

pub const Round1 = struct {
    share: sr.Round1,
    aux: aux_info.Round1,
};

pub const Echo = struct {
    share: sr.Echo,
    aux: aux_info.Echo,
};

/// The two decommitments; `share`'s slices and `aux` borrow the sender's party (own
/// message) or the caller's buffers (received ones).
pub const Round2 = struct {
    share: sr.Round2,
    aux: *const aux_info.Round2,
};

/// Every old modulus of a committee: `N_k` and `N̂_k` of every old party, from any old
/// party's `AuxInfo` (public). The slices are borrowed.
pub const OldModuli = struct {
    n: []const Int,
    pedersen: []const protocol.PedersenParams,

    pub fn of(aux: *const AuxInfo) OldModuli {
        return .{ .n = aux.n, .pedersen = aux.pedersen };
    }

    /// The moduli as one list (`2·len`), copied.
    pub fn flatten(self: OldModuli, allocator: Allocator) error{OutOfMemory}![]Int {
        const out = try allocator.alloc(Int, self.n.len + self.pedersen.len);
        for (self.n, out[0..self.n.len]) |*x, *o| o.* = x.*;
        for (self.pedersen, out[self.n.len..]) |*p, *o| o.* = p.hat_n;
        return out;
    }
};

pub fn isOld(old: []const Int, m: *const Int) bool {
    for (old) |*o| if (o.eql(m)) return true;
    return false;
}

/// SHA-256 over the public key data being refreshed — `t`, `n`, the key, the public-share
/// table and the chain code — the same at every party (the aux part's session binding).
pub fn keyDigest(share: *const CoreKeyShare) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zig-libs dkg ecdsa_refresh key v1");
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, share.t, .big);
    h.update(&b);
    std.mem.writeInt(u64, &b, share.public_shares.len, .big);
    h.update(&b);
    h.update(&share.shared_public_key);
    for (share.public_shares) |*x| h.update(x);
    if (share.chain_code) |*c| {
        h.update(&.{1});
        h.update(c);
    } else h.update(&.{0});
    return h.finalResult();
}

/// `label ++ sid`, owned.
pub fn deriveSid(allocator: Allocator, comptime label: []const u8, sid: []const u8) error{OutOfMemory}![]u8 {
    return std.mem.concat(allocator, u8, &.{ label, sid });
}

/// This party's new primes against the old moduli and its own old primes: a new modulus
/// that is old, or a new prime that is one of its old Paillier primes.
pub fn ownReuse(primes: *const Primes, old: []const Int, old_p: ?*const Int, old_q: ?*const Int) bool {
    const n = primes.p.mul(&primes.q);
    const hat_n = primes.hat_p.mul(&primes.hat_q);
    if (isOld(old, &n) or isOld(old, &hat_n)) return true;
    for ([_]*const Int{ &primes.p, &primes.q, &primes.hat_p, &primes.hat_q }) |x| {
        if (old_p) |p| if (x.eql(p)) return true;
        if (old_q) |q| if (x.eql(q)) return true;
    }
    return false;
}

/// Peers (bit j) whose aux decommitment opens its round-1 commitment and carries an old
/// `N` or `N̂`. A decommitment that does not open is left to `aux_info.Party.round3`; slots past
/// the party's `n` belong to nobody and are ignored.
pub fn peerReuse(aux: *const aux_info.Party, decommitments: []const *const aux_info.Round2, old: []const Int) Blame {
    var blame: Blame = 0;
    for (decommitments, 0..) |d, j| {
        if (j >= aux.commitments.len) break;
        if (j == aux.i) continue;
        const opens = std.mem.eql(u8, &aux_info.hashCommitment(aux.sid, @intCast(j), d), &aux.commitments[j].commitment);
        if (opens and (isOld(old, &d.n) or isOld(old, &d.hat_n))) blame |= protocol.bit(j);
    }
    return blame;
}

/// What every confirmation of one refresh carries: SHA-256 over a label, the aux part's session
/// id (the label of that part, `keyDigest` of the old share and the caller's `sid`), the epoch
/// id `rid`, the new public-share table and every party's new aux parameters. Public values.
fn confirmationDigest(aux_sid: []const u8, rid: *const [32]u8, share: *const CoreKeyShare, aux: *const AuxInfo) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zig-libs threshold_ecdsa refresh confirm v1");
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, aux_sid.len, .big);
    h.update(&b);
    h.update(aux_sid);
    h.update(rid);
    std.mem.writeInt(u64, &b, share.public_shares.len, .big);
    h.update(&b);
    for (share.public_shares) |*x| h.update(x);
    var m: [384]u8 = undefined;
    for (aux.n, aux.pedersen) |*n, *p| for ([_]*const Int{ n, &p.hat_n, &p.s, &p.t }) |x| {
        x.toBytesBE(&m) catch unreachable; // below a 3072-bit modulus: `aux_info` checked it
        h.update(&m);
    };
    return h.finalResult();
}

/// One party of a refresh. `init`, `round1`, `echo`, `round2`, `round3`, `finish`, `confirm`; every
/// received slice is indexed by party (`n` slots, the own one ignored).
pub const Party = struct {
    allocator: Allocator,
    i: u16,
    t: u16,
    n: u16,
    stage: Stage,
    share_sid: []u8,
    aux_sid: []u8,
    share: sr.Party,
    aux: aux_info.Party,
    /// Every old `N_k` and `N̂_k`.
    old_moduli: []Int,
    /// Parties the last failed check blamed (bit j = party j).
    blame: Blame,
    /// The part that aborted the refresh, when `stage == .failed`.
    failed_part: ?Part,
    /// Outputs held between a part's finish and the hand-over (an `OutOfMemory` retry).
    new_share: ?CoreKeyShare,
    new_aux: ?AuxInfo,
    /// The epoch id, from `finish` on.
    rid: [32]u8,
    /// The digest every confirmation must carry, and the new public-share table its proof is
    /// checked against (`n` entries). Set by `finish`; public.
    expected: [32]u8,
    new_table: [][33]u8,

    /// `share` (validated, `CoreKeyShare.validate`) and `old_aux` are this party's current
    /// key share and aux info (`old_aux.n.len` = the share's `n`); `primes` its FRESH primes
    /// (`aux_info.Primes.generate`, ahead of time). `random` is a CSPRNG. Copies what it
    /// needs; the caller keeps owning the arguments (`sid` is copied into the derived
    /// ids). On error `out` is untouched; do not `deinit` it.
    pub fn init(allocator: Allocator, share: *const CoreKeyShare, old_aux: *const AuxInfo, primes: *const Primes, sid: []const u8, random: std.Random, out: *Party) Error!void {
        const r = initBody(allocator, share, old_aux, primes, sid, random, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn initBody(allocator: Allocator, share: *const CoreKeyShare, old_aux: *const AuxInfo, primes: *const Primes, sid: []const u8, random: std.Random, out: *Party) Error!void {
        const n = share.public_shares.len;
        // `sr.Party.init` validates the share; the count must fit `u16` before it gets there
        if (n > protocol.max_parties) return error.InvalidKeyShare;
        if (old_aux.n.len != n or old_aux.pedersen.len != n) return error.InvalidInput;
        const old = try OldModuli.of(old_aux).flatten(allocator);
        errdefer allocator.free(old);
        if (ownReuse(primes, old, &old_aux.p, &old_aux.q)) return error.ReusedModulus;
        const share_sid = try deriveSid(allocator, share_sid_label, sid);
        errdefer allocator.free(share_sid);
        const aux_sid = try std.mem.concat(allocator, u8, &.{ aux_sid_label, &keyDigest(share), sid });
        errdefer allocator.free(aux_sid);
        const new_table = try allocator.alloc([33]u8, n);
        errdefer allocator.free(new_table);
        out.* = .{
            .allocator = allocator,
            .i = share.i,
            .t = share.t,
            .n = @intCast(n),
            .stage = .round1,
            .share_sid = share_sid,
            .aux_sid = aux_sid,
            .share = undefined,
            .aux = undefined,
            .old_moduli = old,
            .blame = 0,
            .failed_part = null,
            .new_share = null,
            .new_aux = null,
            .rid = undefined,
            .expected = undefined,
            .new_table = new_table,
        };
        sr.Party.init(allocator, share, share_sid, random, &out.share) catch |e| {
            out.* = undefined;
            return e;
        };
        aux_info.Party.init(allocator, share.i, @intCast(n), aux_sid, primes, random, &out.aux) catch |e| {
            out.share.deinit();
            out.* = undefined;
            return e;
        };
    }

    pub fn deinit(self: *Party) void {
        self.share.deinit();
        self.aux.deinit();
        if (self.new_share) |*s| s.deinit();
        if (self.new_aux) |*a| a.deinit();
        self.allocator.free(self.share_sid);
        self.allocator.free(self.aux_sid);
        self.allocator.free(self.old_moduli);
        self.allocator.free(self.new_table);
        self.* = undefined;
    }

    /// Final: wipes both parts and any output held, `stage = .failed`.
    fn abort(self: *Party, part: Part, blame: Blame, e: Error) Error {
        self.failed_part = part;
        self.blame = blame;
        if (self.share.stage != .failed) self.share.abandon();
        self.aux.p.wipe();
        self.aux.q.wipe();
        if (self.new_share) |*s| s.deinit();
        if (self.new_aux) |*a| a.deinit();
        self.new_share = null;
        self.new_aux = null;
        self.stage = .failed;
        return e;
    }

    pub fn round1(self: *const Party) Round1 {
        return .{ .share = self.share.round1(), .aux = self.aux.round1() };
    }

    pub fn echo(self: *Party, received: []const Round1) Error!Echo {
        if (self.stage != .round1) return error.WrongStage;
        if (received.len != self.n) return error.InvalidInput;
        var s: [protocol.max_parties]sr.Round1 = undefined;
        var a: [protocol.max_parties]aux_info.Round1 = undefined;
        for (received, s[0..self.n], a[0..self.n]) |r, *x, *y| {
            x.* = r.share;
            y.* = r.aux;
        }
        const se = self.share.echo(s[0..self.n]) catch |e| return self.abort(.share_refresh, self.share.blame, e);
        const ae = self.aux.echo(a[0..self.n]) catch |e| return self.abort(.aux_info, self.aux.blame, e);
        self.stage = .echoed;
        return .{ .share = se, .aux = ae };
    }

    /// Checks both parts' echoes and returns the two decommitments to broadcast.
    pub fn round2(self: *Party, echoes: []const Echo) Error!Round2 {
        if (self.stage != .echoed) return error.WrongStage;
        if (echoes.len != self.n) return error.InvalidInput;
        var s: [protocol.max_parties]sr.Echo = undefined;
        var a: [protocol.max_parties]aux_info.Echo = undefined;
        for (echoes, s[0..self.n], a[0..self.n]) |r, *x, *y| {
            x.* = r.share;
            y.* = r.aux;
        }
        const sd = self.share.round2(s[0..self.n]) catch |e| return self.abort(.share_refresh, self.share.blame, e);
        const ad = self.aux.round2(a[0..self.n]) catch |e| return self.abort(.aux_info, self.aux.blame, e);
        self.stage = .decommitted;
        return .{ .share = sd, .aux = ad };
    }

    /// Round 3: the reused-modulus check on every opened aux decommitment (first, so
    /// nothing is written when it fails), the share part's round 3 (Schnorr proofs into
    /// `out_proofs`, `t − 1` of them, masked shares into `out_uni[j]`) and the aux part's
    /// round 3 (`out_aux[j]`, the message to party j). `random` is a CSPRNG (the aux
    /// proofs). On error every `out_*` is invalid: send nothing.
    pub fn round3(self: *Party, decommitments: []const Round2, random: std.Random, out_proofs: [][32]u8, out_uni: []sr.Round3Unicast, out_aux: []const *aux_info.Round3) Error!void {
        const r = self.round3Body(decommitments, random, out_proofs, out_uni, out_aux);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn round3Body(self: *Party, decommitments: []const Round2, random: std.Random, out_proofs: [][32]u8, out_uni: []sr.Round3Unicast, out_aux: []const *aux_info.Round3) Error!void {
        if (self.stage != .decommitted) return error.WrongStage;
        const n = self.n;
        if (decommitments.len != n or out_uni.len != n or out_aux.len != n or out_proofs.len != self.t - 1) return error.InvalidInput;
        var s: [protocol.max_parties]sr.Round2 = undefined;
        var a: [protocol.max_parties]*const aux_info.Round2 = undefined;
        for (decommitments, s[0..n], a[0..n]) |r, *x, *y| {
            x.* = r.share;
            y.* = r.aux;
        }
        const reused = peerReuse(&self.aux, a[0..n], self.old_moduli);
        if (reused != 0) return self.abort(.reused_modulus, reused, error.ReusedModulus);
        self.share.round3(s[0..n], out_proofs, out_uni) catch |e| return self.abort(.share_refresh, self.share.blame, e);
        self.aux.round3(a[0..n], random, out_aux) catch |e| return self.abort(.aux_info, self.aux.blame, e);
        self.stage = .sent;
    }

    /// Output: the share part's finish (`broadcasts`, `unis` as in `share_refresh`), the aux
    /// part's (`aux_received[j]` = what party j sent), then hands over the new key share
    /// and aux info (the caller `deinit`s both) and returns the confirmation to broadcast once
    /// both are in durable storage (see "Until `.done`"). `random` is a CSPRNG (the nonce of the
    /// confirmation's proof). `rid` is the epoch id from here on. On error the outputs are
    /// untouched.
    pub fn finish(self: *Party, broadcasts: []const sr.Round3Broadcast, unis: []const sr.Round3Unicast, aux_received: []const *const aux_info.Round3, random: std.Random, out_share: *CoreKeyShare, out_aux: *AuxInfo) Error!Confirmation {
        const r = self.finishBody(broadcasts, unis, aux_received, random, out_share, out_aux);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn finishBody(self: *Party, broadcasts: []const sr.Round3Broadcast, unis: []const sr.Round3Unicast, aux_received: []const *const aux_info.Round3, random: std.Random, out_share: *CoreKeyShare, out_aux: *AuxInfo) Error!Confirmation {
        if (self.stage != .sent) return error.WrongStage;
        const n = self.n;
        if (broadcasts.len != n or unis.len != n or aux_received.len != n) return error.InvalidInput;
        if (self.new_share == null) {
            var s: CoreKeyShare = undefined;
            self.rid = self.share.finish(broadcasts, unis, &s) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => return self.abort(.share_refresh, self.share.blame, e),
            };
            self.new_share = s;
        }
        if (self.new_aux == null) {
            var a: AuxInfo = undefined;
            self.aux.finish(aux_received, &a) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => return self.abort(.aux_info, self.aux.blame, e),
            };
            self.new_aux = a;
        }
        const s = &self.new_share.?;
        @memcpy(self.new_table, s.public_shares);
        self.expected = confirmationDigest(self.aux_sid, &self.rid, s, &self.new_aux.?);
        var out: Confirmation = undefined;
        // the share part validated the share
        confirmation.make(&self.expected, n, self.i, &s.x, &self.new_table[self.i], random, &out) catch unreachable;
        out_share.* = self.new_share.?;
        out_aux.* = self.new_aux.?;
        self.new_share = null;
        self.new_aux = null;
        // the aux party keeps a copy of p, q until deinit: wipe it now
        self.aux.p.wipe();
        self.aux.q.wipe();
        self.stage = .finished;
        return out;
    }

    /// `confirmations[j]` is what party j sent (`n` slots, the own one ignored; null: nothing
    /// arrived yet). All right: `.done`, and only now may the old share be erased and the new
    /// one be used. Otherwise `ConfirmationMismatch` (some present one is wrong) or
    /// `ConfirmationMissing`, `blame` naming the slots; nothing is wiped and the stage stays
    /// `.finished`: call again with a fuller set. See "Until `.done`".
    pub fn confirm(self: *Party, confirmations: []const ?Confirmation) Error!void {
        if (self.stage != .finished) return error.WrongStage;
        try confirmation.check(&self.expected, self.new_table, self.i, confirmations, &self.blame);
        self.stage = .done;
    }
};

// ── tests ────────────────────────────────────────────────────────────────────────────

test "refresh: the confirmation digest, computed independently, and every input counts" {
    const testing = std.testing;
    var table = [2][33]u8{ @splat(2), @splat(3) };
    const share: CoreKeyShare = .{ .allocator = testing.allocator, .i = 0, .t = 2, .shared_public_key = @splat(2), .public_shares = &table, .x = @splat(1) };
    var n = [2]Int{ Int.fromU64(0x0102), Int.fromU64(0x0304) };
    var ped: [2]protocol.PedersenParams = undefined;
    for (&ped, 0..) |*p, j| p.* = .{ .hat_n = Int.fromU64(0x10 + j), .s = Int.fromU64(0x20 + j), .t = Int.fromU64(0x30 + j) };
    const aux: AuxInfo = .{ .allocator = testing.allocator, .p = Int.zero, .q = Int.zero, .n = &n, .pedersen = &ped };
    const rid: [32]u8 = @splat(7);
    const base = confirmationDigest("aux", &rid, &share, &aux);

    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zig-libs threshold_ecdsa refresh confirm v1");
    h.update(&.{ 0, 0, 0, 0, 0, 0, 0, 3 });
    h.update("aux");
    h.update(&rid);
    h.update(&.{ 0, 0, 0, 0, 0, 0, 0, 2 });
    h.update(&table[0]);
    h.update(&table[1]);
    const low = [2][4]u16{ .{ 0x0102, 0x10, 0x20, 0x30 }, .{ 0x0304, 0x11, 0x21, 0x31 } };
    for (low) |party| for (party) |x| {
        h.update(&@as([382]u8, @splat(0)));
        h.update(&.{ @intCast(x >> 8), @truncate(x) });
    };
    try testing.expectEqualSlices(u8, &h.finalResult(), &base);
}
