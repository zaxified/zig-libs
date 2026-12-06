// SPDX-License-Identifier: MIT

//! In-process lockstep driver: runs every party of a protocol in one process, round by
//! round, delivering each round's messages to every recipient — the analogue of the
//! crate's `round_based::sim` (tests and examples), not a deployment shape. Every party's
//! secrets live in this one process, so the result has the single point of failure the
//! protocols exist to avoid; it is for tests, examples, benchmarks and simulations.
//!
//! ```text
//! auxInfo   aux_info.Party × n      → AuxInfo × n
//! keygen    keygen.Party × n        → CoreKeyShare × n
//! presign   signing.Signer × t      → Presignature × t + PresignaturePublicData
//!           signWithPresignatures   → issuePartialSignature × t, combine → Signature
//! sign      signing.Signer × t      → Signature (full 4-round signing)
//! ```
//!
//! Randomness is the caller's `std.Random`, drawn party by party in index order within each
//! round, so a seeded generator reproduces a run. Parties are honest; a failing round
//! returns its error and `Sim.failure` names the party whose round function failed first
//! and the parties it blamed.
//!
//! Memory: lockstep holds a round's messages of all parties at once — aux info's round 3
//! is `n·(n−1)` messages of ≈ 280 KB (n = 3: 1.7 MB; n = 8: 16 MB) and signing's round 2
//! `t·(t−1)` of ≈ 32 KB. Time: aux info dominates (Πprm, Πmod, Πfac over 3072-bit moduli).

const std = @import("std");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const kg = @import("keygen.zig");
const signing = @import("signing.zig");
const Allocator = std.mem.Allocator;
const Blame = protocol.Blame;
const CoreKeyShare = protocol.CoreKeyShare;
const AuxInfo = protocol.AuxInfo;

pub const Error = aux_info.Error || kg.Error || signing.Error;

/// Which party failed and whom it blamed (bit j = party j: keygen index in `auxInfo` and
/// `keygen`, signer position in `presign` and `sign`).
pub const Failure = struct {
    party: u16,
    blame: Blame,
};

pub const Sim = struct {
    allocator: Allocator,
    /// Every party's randomness (CSPRNG unless the run is a reproducible test).
    random: std.Random,
    /// Set by a failed run; null after a successful one.
    failure: ?Failure = null,

    fn fail(self: *Sim, party: usize, blame: Blame, err: anytype) @TypeOf(err) {
        self.failure = .{ .party = @intCast(party), .blame = blame };
        return err;
    }

    /// Aux-info generation for `primes.len` parties (`primes[i]` is party i's
    /// `aux_info.Primes`), session id `sid`. Writes party i's output to `out[i]`
    /// (`out.len == primes.len`); the caller `deinit`s each. On error nothing is left in
    /// `out`.
    pub fn auxInfo(self: *Sim, sid: []const u8, primes: []const aux_info.Primes, out: []AuxInfo) Error!void {
        self.failure = null;
        const n = primes.len;
        if (n < 2 or n > protocol.max_parties or out.len != n) return error.InvalidInput;
        const a = self.allocator;
        const parties = try a.alloc(aux_info.Party, n);
        defer a.free(parties);
        var inited: usize = 0;
        defer for (parties[0..inited]) |*p| p.deinit();
        for (parties, 0..) |*p, i| {
            aux_info.Party.init(a, @intCast(i), @intCast(n), sid, &primes[i], self.random, p) catch |e| return self.fail(i, 0, e);
            inited += 1;
        }
        const r1 = try a.alloc(aux_info.Round1, n);
        defer a.free(r1);
        for (parties, r1) |*p, *m| m.* = p.round1();
        const ec = try a.alloc(aux_info.Echo, n);
        defer a.free(ec);
        for (parties, ec, 0..) |*p, *m, i| m.* = p.echo(r1) catch |e| return self.fail(i, p.blame, e);
        const r2 = try a.alloc(*const aux_info.Round2, n);
        defer a.free(r2);
        for (parties, r2, 0..) |*p, *m, i| m.* = p.round2(ec) catch |e| return self.fail(i, p.blame, e);
        // r3[from * n + to]
        const r3 = try a.alloc(aux_info.Round3, n * n);
        defer a.free(r3);
        const ptrs = try a.alloc(*aux_info.Round3, n);
        defer a.free(ptrs);
        for (parties, 0..) |*p, i| {
            for (ptrs, 0..) |*o, k| o.* = &r3[i * n + k];
            p.round3(r2, self.random, ptrs) catch |e| return self.fail(i, p.blame, e);
        }
        const recv = try a.alloc(*const aux_info.Round3, n);
        defer a.free(recv);
        var done: usize = 0;
        errdefer for (out[0..done]) |*o| o.deinit();
        for (parties, out, 0..) |*p, *o, i| {
            for (recv, 0..) |*m, k| m.* = &r3[k * n + i];
            p.finish(recv, o) catch |e| return self.fail(i, p.blame, e);
            done += 1;
        }
    }

    /// Threshold keygen for `out.len` parties, threshold `t`, session id `sid`, with
    /// `options` for every party. Writes party i's key share to `out[i]`; the caller
    /// `deinit`s each. On error nothing is left in `out`.
    pub fn keygen(self: *Sim, sid: []const u8, t: u16, options: kg.KeygenOptions, out: []CoreKeyShare) Error!void {
        self.failure = null;
        const n = out.len;
        if (n < 2 or n > protocol.max_parties) return error.InvalidInput;
        const a = self.allocator;
        const parties = try a.alloc(kg.Party, n);
        defer a.free(parties);
        var inited: usize = 0;
        defer for (parties[0..inited]) |*p| p.deinit();
        for (parties, 0..) |*p, i| {
            kg.Party.initWith(a, @intCast(i), t, @intCast(n), sid, options, self.random, p) catch |e| return self.fail(i, 0, e);
            inited += 1;
        }
        const r1 = try a.alloc(kg.Round1, n);
        defer a.free(r1);
        for (parties, r1) |*p, *m| m.* = p.round1();
        const ec = try a.alloc(kg.Echo, n);
        defer a.free(ec);
        for (parties, ec, 0..) |*p, *m, i| m.* = p.echo(r1) catch |e| return self.fail(i, p.blame, e);
        const bro = try a.alloc(kg.Round2Broad, n);
        defer a.free(bro);
        // unis[from * n + to]: σ_ij, secret — wiped before it is freed
        const unis = try a.alloc(kg.Round2Uni, n * n);
        defer {
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(unis));
            a.free(unis);
        }
        for (parties, bro, 0..) |*p, *m, i| m.* = p.round2(ec, unis[i * n ..][0..n]) catch |e| return self.fail(i, p.blame, e);
        const r3 = try a.alloc(kg.Round3, n);
        defer a.free(r3);
        const recv = try a.alloc(kg.Round2Uni, n);
        defer {
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(recv));
            a.free(recv);
        }
        for (parties, r3, 0..) |*p, *m, i| {
            for (recv, 0..) |*u, k| u.* = unis[k * n + i];
            p.round3(bro, recv, m) catch |e| return self.fail(i, p.blame, e);
        }
        var done: usize = 0;
        errdefer for (out[0..done]) |*o| o.deinit();
        for (parties, out, 0..) |*p, *o, i| {
            p.finish(r3, o) catch |e| return self.fail(i, p.blame, e);
            done += 1;
        }
    }

    /// Presigning by the parties `signers` (keygen indices, `t` of them, any order; signer
    /// k is `signers[k]`), from `shares` and `aux` indexed by keygen index. Writes signer
    /// k's presignature to `out_presigs[k]` (`out_presigs.len == signers.len`) and the
    /// public data (identical at every signer, checked) to `out_public`. The caller sends
    /// each presignature to its signer's `issuePartialSignature` (or calls
    /// `signWithPresignatures`) and `deinit`s `out_public`. On error the presignatures are
    /// wiped and `out_public` is invalid.
    pub fn presign(
        self: *Sim,
        sid: []const u8,
        signers: []const u16,
        shares: []const CoreKeyShare,
        aux: []const AuxInfo,
        options: signing.SignOptions,
        out_presigs: []signing.Presignature,
        out_public: *signing.PresignaturePublicData,
    ) Error!void {
        self.failure = null;
        if (out_presigs.len != signers.len) return error.InvalidInput;
        errdefer for (out_presigs) |*p| p.wipe();
        _ = try self.runSigning(sid, signers, shares, aux, null, options, out_presigs, out_public);
    }

    /// Full 4-round signing of `message` by the parties `signers` (keygen indices), from
    /// `shares` and `aux` indexed by keygen index. Returns the signature every signer
    /// computed (checked equal). It verifies under the shared key, or with
    /// `options.derivation_path` under `CoreKeyShare.deriveChildPublicKey(path)`.
    pub fn sign(
        self: *Sim,
        sid: []const u8,
        signers: []const u16,
        shares: []const CoreKeyShare,
        aux: []const AuxInfo,
        message: signing.AnyDataToSign,
        options: signing.SignOptions,
    ) Error!signing.Signature {
        var public: signing.PresignaturePublicData = undefined;
        const sig = try self.runSigning(sid, signers, shares, aux, message, options, &.{}, &public);
        public.deinit();
        return sig.?;
    }

    fn runSigning(
        self: *Sim,
        sid: []const u8,
        signers: []const u16,
        shares: []const CoreKeyShare,
        aux: []const AuxInfo,
        message: ?signing.AnyDataToSign,
        options: signing.SignOptions,
        out_presigs: []signing.Presignature,
        out_public: *signing.PresignaturePublicData,
    ) Error!?signing.Signature {
        self.failure = null;
        const t = signers.len;
        if (t < 2 or t > protocol.max_parties or shares.len != aux.len) return error.InvalidInput;
        for (signers) |s| if (s >= shares.len) return error.InvalidInput;
        const a = self.allocator;
        const sg = try a.alloc(signing.Signer, t);
        defer a.free(sg);
        var inited: usize = 0;
        defer for (sg[0..inited]) |*s| s.deinit();
        const r1a = try a.alloc(signing.Round1a, t);
        defer a.free(r1a);
        // r1b[from * t + to], r2[from * t + to]
        const r1b = try a.alloc(signing.Round1b, t * t);
        defer a.free(r1b);
        const r2 = try a.alloc(signing.Round2, t * t);
        defer a.free(r2);
        const r3 = try a.alloc(signing.Round3, t);
        defer a.free(r3);
        const out_ptrs = try a.alloc(*signing.Round1b, t);
        defer a.free(out_ptrs);
        for (sg, r1a, 0..) |*s, *m, k| {
            for (out_ptrs, 0..) |*o, j| o.* = &r1b[k * t + j];
            const ks = signers[k];
            signing.Signer.initWith(a, @intCast(k), signers, &shares[ks], &aux[ks], sid, message, options, self.random, s, m, out_ptrs) catch |e| return self.fail(k, 0, e);
            inited += 1;
        }
        const r1a_p = try a.alloc(*const signing.Round1a, t);
        defer a.free(r1a_p);
        for (r1a_p, r1a) |*p, *m| p.* = m;
        const ec = try a.alloc(signing.Echo, t);
        defer a.free(ec);
        for (sg, ec, 0..) |*s, *m, k| m.* = s.echo(r1a_p) catch |e| return self.fail(k, s.blame, e);
        const recv1b = try a.alloc(*const signing.Round1b, t);
        defer a.free(recv1b);
        const out2 = try a.alloc(*signing.Round2, t);
        defer a.free(out2);
        for (sg, 0..) |*s, k| {
            for (0..t) |j| {
                recv1b[j] = &r1b[j * t + k];
                out2[j] = &r2[k * t + j];
            }
            s.round2(recv1b, ec, self.random, out2) catch |e| return self.fail(k, s.blame, e);
        }
        const recv2 = try a.alloc(*const signing.Round2, t);
        defer a.free(recv2);
        for (sg, r3, 0..) |*s, *m, k| {
            for (recv2, 0..) |*p, j| p.* = &r2[j * t + k];
            s.round3(recv2, self.random, m) catch |e| return self.fail(k, s.blame, e);
        }
        const r3_p = try a.alloc(*const signing.Round3, t);
        defer a.free(r3_p);
        for (r3_p, r3) |*p, *m| p.* = m;
        const publics = try a.alloc(signing.PresignaturePublicData, t);
        defer a.free(publics);
        var presigned: usize = 0;
        // publics[0] goes to the caller on success; everything else is freed here
        var handed_out = false;
        defer for (publics[0..presigned], 0..) |*p, k| {
            if (k > 0 or !handed_out) p.deinit();
        };
        for (sg, publics, 0..) |*s, *pd, k| {
            const presig: ?*signing.Presignature = if (message == null) &out_presigs[k] else null;
            s.presign(r3_p, presig, pd) catch |e| return self.fail(k, s.blame, e);
            presigned += 1;
        }
        // every signer derived the same public data
        for (publics[1..]) |*pd| {
            if (!std.mem.eql(u8, &pd.gamma, &publics[0].gamma)) return error.InternalError;
            for (pd.commitments, publics[0].commitments) |x, y| {
                if (!std.mem.eql(u8, &x.tilde_delta, &y.tilde_delta) or !std.mem.eql(u8, &x.tilde_s, &y.tilde_s)) return error.InternalError;
            }
        }
        if (message == null) {
            out_public.* = publics[0];
            handed_out = true;
            return null;
        }

        const r4 = try a.alloc(signing.Round4, t);
        defer a.free(r4);
        for (sg, r4, 0..) |*s, *m, k| s.round4(m) catch |e| return self.fail(k, s.blame, e);
        var sig: ?signing.Signature = null;
        for (sg, 0..) |*s, k| {
            const got = s.finishSign(r4, &publics[0]) catch |e| return self.fail(k, s.blame, e);
            if (sig) |x| {
                if (!std.meta.eql(x, got)) return error.InternalError;
            } else sig = got;
        }
        out_public.* = publics[0];
        handed_out = true;
        return sig;
    }
};

/// The non-interactive end of presigning: every signer's `issuePartialSignature` over
/// `data` (consuming its presignature) and `combine`. `error.SignatureInvalid` if the
/// partial signatures do not combine (`blame`, when given, names the failing signers).
pub fn signWithPresignatures(presigs: []signing.Presignature, public: *const signing.PresignaturePublicData, data: signing.DataToSign, blame: ?*Blame) (signing.Error || error{PresignatureUsed})!signing.Signature {
    if (presigs.len == 0 or presigs.len > protocol.max_parties) return error.InvalidInput;
    // a failure leaves no usable presignature behind
    errdefer for (presigs) |*p| p.wipe();
    var partials: [protocol.max_parties][32]u8 = undefined;
    for (presigs, partials[0..presigs.len]) |*p, *o| try signing.issuePartialSignature(p, data, o);
    return signing.combine(partials[0..presigs.len], public, data, blame) orelse error.SignatureInvalid;
}
