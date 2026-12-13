// SPDX-License-Identifier: MIT

//! ctgrind_harness — measures where the module's own code branches on secrets. The rows and
//! the classes of what remains are in `scripts/checks/ctgrind-expected.tsv`, the claim they
//! support in `SPEC.md` (Threat model, "Constant time").
//!
//! Run via `zig build ctgrind -Dctgrind-module=threshold_ecdsa -Dctgrind-valgrind=true
//! -Doptimize=ReleaseFast` (`-Dctgrind-valgrind=false` for the trap row), then
//! `valgrind --tool=memcheck --error-exitcode=99 --num-callers=20
//! zig-out/ctgrind/ctgrind-threshold_ecdsa <target> <taint>`. NOT wired into
//! `zig build test-threshold_ecdsa`. `zig build check-ctgrind` compiles it as a rot guard only.
//!
//! ## Targets
//!
//! **`reshare`** — the Feldman resharing layer (`reshare_feldman.zig`, public as
//! `reshare.feldman`) on `CoreKeyShare`s: three old shares (trusted dealer, `t = 2`) whose
//! secret `x` is marked undefined, and every 48-byte draw of the dealers' coefficient
//! randomness, go through `Dealer.init` / `deal` (Horner evaluation of the dealing
//! polynomial, `x·G` of every coefficient) and `Receiver.finish` (share checks `s·G`, the
//! Lagrange combination) to the new shares. Witness: the new shares, printed. The composed
//! drivers' aux-info parts (3072-bit Paillier / ring-Pedersen proofs) are left out: they
//! handle no share.
//!
//! The protocol targets run one party with its secrets and every byte it draws marked
//! undefined (the TAINTED party, index 0) against honest clean peers. What that party sends
//! is marked defined when it leaves the call, as the wire makes it public; unicasts that are
//! themselves secrets (keygen's σ_ij) stay undefined up to the peer. So a context is a branch
//! or an index INSIDE the tainted party's own call.
//!
//! **`prims`** — the big-integer layer under every proof, alone: `num.powSecret`,
//! `Aux.combineSecret`, `PaillierKey.encrypt`, `PaillierSecret.decrypt`, `common.intToScalar`,
//! `common.absAtMost`, `num.reduce`, over tainted exponents, plaintexts, nonces and φ.
//!
//! **`keygen`** — `keygen.Party` (3, 2): polynomial, Schnorr nonce, σ_ij, x_0 (with `pi_sch`).
//!
//! **`refresh`** — `refresh.shares.Party` (3, 2): x_0, y_0j, s_0k, τ_0k, the DH masks.
//!
//! **`sign`** — `signing.Signer`, two signers, full signing: x_0, the Paillier primes, k, γ,
//! a, b, ν, ρ, the MtA values, the presignature (with `pi_enc_elg`, `pi_aff_g`, `pi_elog`).
//!
//! **`aux`** — everything one `aux_info.Party` computes from a secret, without the peer's
//! public work: `Party.init` (p, q, p̂, q̂, λ, φ, `pi_prm`), then `pi_mod.prove` and
//! `pi_fac.prove` as round 3 calls them. `pi_enc` is used by no protocol and has no target.
//!
//! **`confirm`** — `confirmation.make`: the new share x*_j and the nonce of the proof that ends
//! a `refresh.Party` or `reshare.Party` run. Verification takes public values only.
//!
//! **`auxparty`** — two whole `aux_info.Party`s, every round. Most of it is the clean peer
//! and the verification of public proofs, over 20 min under valgrind: run by hand
//! (`<harness> auxparty yes`), not a row of `ctgrind-expected.tsv`.
//!
//! The composed `refresh.Party` / `reshare.Party` have none of their own: they run the
//! `refresh` / `reshare` layer beside an `aux_info.Party`, then `confirm`.
//!
//! ## Rows
//!
//! CLAIM (`taint=yes`, built `-fvalgrind`), UNTAINTED negative control (`taint=no`, same
//! build), no-`-fvalgrind` TRAP (`taint=yes`, built without the switch). A zero in the
//! claim row means nothing unless control and trap are also zero and the total is
//! non-zero somewhere; the printed witness makes the total non-zero.

const std = @import("std");
const protocol = @import("protocol.zig");
const spof = @import("spof.zig");
const builtin = @import("builtin");
const feldman = @import("reshare_feldman.zig");
const CoreKeyShare = protocol.CoreKeyShare;
const num = @import("num.zig");
const common = @import("common.zig");
const limits = @import("params.zig");
const encode = @import("encode.zig");
const confirmation = @import("confirmation.zig");
const keygen = @import("keygen.zig");
const pi_fac = @import("pi_fac.zig");
const pi_mod = @import("pi_mod.zig");
const aux_info = @import("aux_info.zig");
const signing = @import("signing.zig");
const share_refresh = @import("share_refresh.zig");
const Int = num.Int;

const spof_json = @embedFile("testdata/spof.json");

/// Wraps a real PRNG. Every `.bytes()` call is served genuine random bytes first, then —
/// if `tainted` — the whole buffer is marked undefined before the caller reads it.
const TaintAll = struct {
    inner: std.Random,
    tainted: bool,

    fn fill(ptr: *anyopaque, buf: []u8) void {
        const self: *TaintAll = @ptrCast(@alignCast(ptr));
        self.inner.bytes(buf);
        if (self.tainted) std.valgrind.memcheck.makeMemUndefined(buf);
    }

    fn random(self: *TaintAll) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

fn runReshare(allocator: std.mem.Allocator, tainted: bool) !void {
    var old: [3]CoreKeyShare = undefined;
    {
        var prng = std.Random.DefaultPrng.init(0x646b675f727368); // "dkg_rsh"
        const dealer: spof.TrustedDealer = .{ .n = 3, .t = 2 };
        try dealer.generateCoreShares(allocator, prng.random(), &old);
    }
    defer for (&old) |*s| s.deinit();
    for (&old) |*s| if (tainted) std.valgrind.memcheck.makeMemUndefined(&s.x);

    const dealer_ids = [_]u16{ 0, 1, 2 };
    const params: feldman.Params = .{
        .old_t = 2,
        .old_public_shares = old[0].public_shares,
        .shared_public_key = old[0].shared_public_key,
        .dealers = &dealer_ids,
        .new_t = 2,
        .new_n = 3,
    };
    var inner_prng = std.Random.DefaultPrng.init(0x646b675f726e64); // "dkg_rnd"
    var wrapper: TaintAll = .{ .inner = inner_prng.random(), .tainted = tainted };

    var dealers: [3]feldman.Dealer = undefined;
    var made: usize = 0;
    defer for (dealers[0..made]) |*d| d.deinit();
    var shares: [3][3]feldman.DealtShare = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shares));
    var dealings: [3]feldman.Dealing = undefined;
    while (made < 3) : (made += 1) {
        // the old share's x passes CoreKeyShare.validate inside init (x·G = X_i, x ≠ 0)
        try feldman.Dealer.init(allocator, &old[made], &params, "ctgrind reshare", wrapper.random(), &dealers[made]);
        dealings[made] = try dealers[made].deal(&shares[made]);
    }
    for (0..3) |j| {
        var r: feldman.Receiver = undefined;
        try feldman.Receiver.init(allocator, &params, "ctgrind reshare", @intCast(j), &r);
        defer r.deinit();
        var mine: [3]feldman.DealtShare = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mine));
        for (&mine, 0..) |*m, i| m.* = shares[i][j];
        var out: CoreKeyShare = undefined;
        try r.finish(&dealings, &mine, &out);
        defer out.deinit();
        std.debug.print("ctgrind_result={x}\n", .{out.x});
    }
}

fn runConfirm(tainted: bool) !void {
    var prng = std.Random.DefaultPrng.init(0x636f6e66); // "conf"
    var wrapper: TaintAll = .{ .inner = prng.random(), .tainted = tainted };
    var x = common.sampleScalar(prng.random());
    var big_x = common.toSec1(common.mulSecret(common.Secp256k1.basePoint, &x));
    secret(tainted, &x);
    const digest: [32]u8 = @splat(0x5a);
    var c: confirmation.Confirmation = undefined;
    try confirmation.make(&digest, 3, 1, &x, &big_x, wrapper.random(), &c);
    sent(&c);
    if (!confirmation.verify(&digest, 3, 1, &big_x, &c)) return error.ConfirmationInvalid;
    std.debug.print("ctgrind_result={x}\n", .{c.z});
}

/// Marks `*x` undefined if `on`.
fn secret(on: bool, x: anytype) void {
    if (on) std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(x));
}

/// Marks `*x` defined: the party has sent it, the wire is public.
fn sent(x: anytype) void {
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(x));
}

fn sentSlice(x: anytype) void {
    std.valgrind.memcheck.makeMemDefined(std.mem.sliceAsBytes(x));
}

/// The committed test primes of parties 0 .. out.len (public test data, never a key).
fn loadPrimes(allocator: std.mem.Allocator, out: []aux_info.Primes) !void {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, spof_json, .{});
    defer parsed.deinit();
    for (out, parsed.value.object.get("primes").?.array.items[0..out.len]) |*p, v| p.* = .{
        .p = try Int.fromHex(v.object.get("p").?.string),
        .q = try Int.fromHex(v.object.get("q").?.string),
        .hat_p = try Int.fromHex(v.object.get("hat_p").?.string),
        .hat_q = try Int.fromHex(v.object.get("hat_q").?.string),
    };
}

fn runPrims(allocator: std.mem.Allocator, tainted: bool) !void {
    var pr: [2]aux_info.Primes = undefined;
    try loadPrimes(allocator, &pr);
    const n = pr[0].p.mul(&pr[0].q);
    const hat_n = pr[1].p.mul(&pr[1].q);
    const key = try num.PaillierKey.fromInt(&n);
    const aux = try common.Aux.init(&hat_n, &Int.fromU64(4), &Int.fromU64(9));
    var sk: protocol.PaillierSecret = undefined;
    try protocol.PaillierSecret.init(&pr[0].p, &pr[0].q, &sk);
    defer sk.wipe();

    var prng = std.Random.DefaultPrng.init(0x7072696d73); // "prims"
    // Sampled clean, tainted afterwards: the samplers' rejection loops belong to the
    // protocol targets.
    var x = common.sampleHalfPm(prng.random(), &Int.pow2(limits.ell + limits.epsilon));
    var y = common.sampleHalfPm(prng.random(), &hat_n);
    const r = common.sampleUnit(prng.random(), &key.n);
    var re = try r.toElem();
    secret(tainted, &x);
    secret(tainted, &y);
    secret(tainted, &re);

    var c = Int.fromElem(&key.encrypt(&x, &re));
    std.debug.print("ctgrind_result={x}\n", .{c.v[0]});
    sent(&c);
    secret(tainted, &sk.phi);
    secret(tainted, &sk.mu);
    var m: Int = undefined;
    try sk.decrypt(&c, &m);
    std.debug.print("ctgrind_result={x}\n", .{m.v[0]});
    const com = try aux.combineSecret(&x, limits.ell + limits.epsilon, &y, limits.modulus_bits_max);
    std.debug.print("ctgrind_result={x}\n", .{com[0]});
    const s = common.intToScalar(&x);
    const red = num.reduce(&key.n, &y);
    std.debug.print("ctgrind_result={x} {x}\n", .{ s, red[0] });
    const ok = common.absAtMost(&x, &Int.pow2(limits.ell + limits.epsilon));
    std.debug.print("ctgrind_result={}\n", .{@as(u8, @intFromBool(ok))});
}

fn runKeygen(allocator: std.mem.Allocator, tainted: bool) !void {
    const n = 3;
    var prng = std.Random.DefaultPrng.init(0x6b657967656e); // "keygen"
    var wrapper: TaintAll = .{ .inner = prng.random(), .tainted = tainted };
    var p: [n]keygen.Party = undefined;
    var made: usize = 0;
    defer for (p[0..made]) |*q| q.deinit();
    while (made < n) : (made += 1) {
        try keygen.Party.init(allocator, @intCast(made), 2, n, "ctgrind keygen", if (made == 0) wrapper.random() else prng.random(), &p[made]);
    }
    var r1: [n]keygen.Round1 = undefined;
    for (&r1, &p) |*m, *q| m.* = q.round1();
    sent(&r1);
    var ec: [n]keygen.Echo = undefined;
    for (&ec, &p) |*m, *q| m.* = try q.echo(&r1);
    sent(&ec);
    var r2: [n]keygen.Round2Broad = undefined;
    var uni: [n][n]keygen.Round2Uni = undefined;
    for (&r2, &p, 0..) |*m, *q, i| m.* = try q.round2(&ec, &uni[i]);
    sent(&r2);
    for (&r2) |*m| sentSlice(m.f);
    // the tainted party's own copies of what it has broadcast
    sent(&p[0].own);
    sentSlice(p[0].sch_commits);
    sentSlice(p[0].commitments);
    // the clean peers get a clean σ (their own calls are not what is measured)
    for (uni[0][1..]) |*u| sent(u);
    var r3: [n]keygen.Round3 = undefined;
    for (&r3, &p, 0..) |*m, *q, i| {
        var mine: [n]keygen.Round2Uni = undefined;
        for (&mine, 0..) |*u, j| if (j != i) {
            u.* = uni[j][i];
        };
        if (i == 0) secret(tainted, &mine);
        try q.round3(&r2, &mine, m);
    }
    sent(&r3);
    for (&p, 0..) |*q, i| {
        var share: CoreKeyShare = undefined;
        try q.finish(&r3, &share);
        defer share.deinit();
        if (i == 0) std.debug.print("ctgrind_result={x}\n", .{share.x});
    }
}

fn runRefresh(allocator: std.mem.Allocator, tainted: bool) !void {
    const n = 3;
    var prng = std.Random.DefaultPrng.init(0x72656672657368); // "refresh"
    var old: [n]CoreKeyShare = undefined;
    const dealer: spof.TrustedDealer = .{ .n = n, .t = 2 };
    try dealer.generateCoreShares(allocator, prng.random(), &old);
    defer for (&old) |*s| s.deinit();
    secret(tainted, &old[0].x);
    var wrapper: TaintAll = .{ .inner = prng.random(), .tainted = tainted };
    var p: [n]share_refresh.Party = undefined;
    var made: usize = 0;
    defer for (p[0..made]) |*q| q.deinit();
    while (made < n) : (made += 1) {
        try share_refresh.Party.init(allocator, &old[made], "ctgrind refresh", if (made == 0) wrapper.random() else prng.random(), &p[made]);
    }
    var r1: [n]share_refresh.Round1 = undefined;
    for (&r1, &p) |*m, *q| m.* = q.round1();
    sent(&r1);
    var ec: [n]share_refresh.Echo = undefined;
    for (&ec, &p) |*m, *q| m.* = try q.echo(&r1);
    sent(&ec);
    var r2: [n]share_refresh.Round2 = undefined;
    for (&r2, &p) |*m, *q| m.* = try q.round2(&ec);
    sent(&r2);
    for (&r2) |*m| {
        sentSlice(m.s_points);
        sentSlice(m.y_points);
        sentSlice(m.sch_commits);
    }
    // the tainted party's own copies of what it has broadcast
    sent(&p[0].own);
    sentSlice(p[0].commitments);
    sentSlice(p[0].s_all);
    sentSlice(p[0].a_all);
    var proofs: [n][1][32]u8 = undefined;
    var uni: [n][n]share_refresh.Round3Unicast = undefined;
    for (&p, 0..) |*q, i| try q.round3(&r2, &proofs[i], &uni[i]);
    sent(&proofs);
    sent(&uni);
    var r3: [n]share_refresh.Round3Broadcast = undefined;
    for (&r3, &proofs) |*m, *z| m.* = .{ .sch_proofs = z };
    for (&p, 0..) |*q, i| {
        var mine: [n]share_refresh.Round3Unicast = undefined;
        for (&mine, 0..) |*u, j| u.* = uni[j][i];
        var share: CoreKeyShare = undefined;
        _ = try q.finish(&r3, &mine, &share);
        defer share.deinit();
        if (i == 0) std.debug.print("ctgrind_result={x}\n", .{share.x});
    }
}

fn runSign(allocator: std.mem.Allocator, tainted: bool) !void {
    const n = 2;
    var prng = std.Random.DefaultPrng.init(0x7369676e); // "sign"
    var shares: [n]CoreKeyShare = undefined;
    var aux: [n]protocol.AuxInfo = undefined;
    {
        var pr: [n]aux_info.Primes = undefined;
        try loadPrimes(allocator, &pr);
        const dealer: spof.TrustedDealer = .{ .n = n, .t = n };
        try dealer.generateKeyShares(allocator, &pr, prng.random(), &shares, &aux);
    }
    defer for (&shares, &aux) |*s, *a| {
        s.deinit();
        a.deinit();
    };
    secret(tainted, &shares[0].x);
    secret(tainted, &aux[0].p);
    secret(tainted, &aux[0].q);
    var wrapper: TaintAll = .{ .inner = prng.random(), .tainted = tainted };
    const rnd = [n]std.Random{ wrapper.random(), prng.random() };
    const data = signing.DataToSign.digest("ctgrind sign");

    const r1b = try allocator.create([n][n]signing.Round1b);
    defer allocator.destroy(r1b);
    const r2 = try allocator.create([n][n]signing.Round2);
    defer allocator.destroy(r2);
    var s: [n]signing.Signer = undefined;
    var made: usize = 0;
    defer for (s[0..made]) |*q| q.deinit();
    var r1a: [n]signing.Round1a = undefined;
    while (made < n) : (made += 1) {
        const out = [n]*signing.Round1b{ &r1b[made][0], &r1b[made][1] };
        try signing.Signer.init(allocator, @intCast(made), &.{ 0, 1 }, &shares[made], &aux[made], "ctgrind sign", .{ .data = data }, rnd[made], &s[made], &r1a[made], &out);
    }
    sent(&r1a);
    sent(r1b);
    // the party's own copy of what it broadcast
    sent(&s[0].r1a[0]);
    var ec: [n]signing.Echo = undefined;
    for (&ec, &s) |*m, *q| m.* = try q.echo(&.{ &r1a[0], &r1a[1] });
    for (&s, 0..) |*q, i| {
        const in = [n]*const signing.Round1b{ &r1b[0][i], &r1b[1][i] };
        const out = [n]*signing.Round2{ &r2[i][0], &r2[i][1] };
        try q.round2(&in, &ec, rnd[i], &out);
    }
    sent(r2);
    var r3: [n]signing.Round3 = undefined;
    for (&s, &r3, 0..) |*q, *m, i| try q.round3(&.{ &r2[0][i], &r2[1][i] }, rnd[i], m);
    sent(&r3);
    sent(&s[0].r3[0]);
    sent(&s[0].big_gamma);
    var pd: [n]signing.PresignaturePublicData = undefined;
    var got: usize = 0;
    defer for (pd[0..got]) |*d| d.deinit();
    while (got < n) : (got += 1) try s[got].presign(&.{ &r3[0], &r3[1] }, null, &pd[got]);
    std.debug.print("ctgrind_result={x}\n", .{s[0].presig.tilde_chi});
    sent(&pd);
    sentSlice(pd[0].commitments);
    var r4: [n]signing.Round4 = undefined;
    for (&s, &r4) |*q, *m| try q.round4(m);
    std.debug.print("ctgrind_result={x}\n", .{r4[0].sigma});
    sent(&r4);
    sent(&s[0].sigma_i);
    const sig = try s[0].finishSign(&r4, &pd[0]);
    if (!signing.verify(&shares[0].shared_public_key, .{ .data = data }, &sig)) return error.SignatureInvalid;
}

fn runAux(allocator: std.mem.Allocator, tainted: bool) !void {
    var prng = std.Random.DefaultPrng.init(0x617578); // "aux"
    var wrapper: TaintAll = .{ .inner = prng.random(), .tainted = tainted };
    const rnd = wrapper.random();
    var pr: [1]aux_info.Primes = undefined;
    try loadPrimes(allocator, &pr);
    secret(tainted, &pr[0]);
    const sid = "ctgrind aux";
    var p: aux_info.Party = undefined;
    try aux_info.Party.init(allocator, 0, 2, sid, &pr[0], rnd, &p);
    defer p.deinit();
    sent(p.own); // the party's own decommitment: public from round 2 on
    const rho: [32]u8 = @splat(0x5a); // public: the XOR of every party's contribution

    const ss_mod = try encode.auxProofMod(sid, &rho, 0);
    var mod_proof: pi_mod.Proof = undefined;
    try pi_mod.prove(ss_mod.slice(), &.{ .n = p.own.n }, &.{}, &.{ .p = p.p, .q = p.q }, rnd, &mod_proof);
    std.debug.print("ctgrind_result={x}\n", .{mod_proof.commitment.w.v[0]});
    const ss_fac = try encode.auxProofFac(sid, &rho, 0);
    const aux = try p.own.pedersen().aux(); // public parameters; a peer's in the protocol
    const data = try pi_fac.Data.init(&p.own.n);
    var fac_proof: pi_fac.Proof = undefined;
    try pi_fac.prove(ss_fac.slice(), &aux, &data, &.{}, &.{ .p = p.p, .q = p.q }, rnd, &fac_proof);
    std.debug.print("ctgrind_result={x}\n", .{fac_proof.v.v[0]});
}

fn runAuxParty(allocator: std.mem.Allocator, tainted: bool) !void {
    const n = 2;
    var prng = std.Random.DefaultPrng.init(0x617578); // "aux"
    var wrapper: TaintAll = .{ .inner = prng.random(), .tainted = tainted };
    const rnd = [n]std.Random{ wrapper.random(), prng.random() };
    var pr: [n]aux_info.Primes = undefined;
    try loadPrimes(allocator, &pr);
    secret(tainted, &pr[0]);
    var p: [n]aux_info.Party = undefined;
    var made: usize = 0;
    defer for (p[0..made]) |*q| q.deinit();
    while (made < n) : (made += 1) {
        try aux_info.Party.init(allocator, @intCast(made), n, "ctgrind aux", &pr[made], rnd[made], &p[made]);
    }
    var r1: [n]aux_info.Round1 = undefined;
    for (&r1, &p) |*m, *q| m.* = q.round1();
    sent(&r1);
    sent(&p[0].commitments[0]);
    var ec: [n]aux_info.Echo = undefined;
    for (&ec, &p) |*m, *q| m.* = try q.echo(&r1);
    var r2: [n]*const aux_info.Round2 = undefined;
    for (&r2, &p) |*m, *q| m.* = try q.round2(&ec);
    sent(r2[0]); // the party's own decommitment, broadcast now
    const r3 = try allocator.create([n][n]aux_info.Round3);
    defer allocator.destroy(r3);
    for (&p, 0..) |*q, i| try q.round3(&r2, rnd[i], &.{ &r3[i][0], &r3[i][1] });
    std.debug.print("ctgrind_result={x}\n", .{r3[0][1].fac_proof.v.v[0]});
    sent(r3);
    for (&p, 0..) |*q, i| {
        var out: protocol.AuxInfo = undefined;
        try q.finish(&.{ &r3[0][i], &r3[1][i] }, &out);
        defer out.deinit();
    }
}

const Target = enum { prims, keygen, refresh, sign, aux, auxparty, reshare, confirm };
const Taint = enum { yes, no };

fn parseTarget(s: []const u8) !Target {
    return std.meta.stringToEnum(Target, s) orelse error.UnknownTarget;
}

fn parseTaint(s: []const u8) !Taint {
    if (std.mem.eql(u8, s, "yes")) return .yes;
    if (std.mem.eql(u8, s, "no")) return .no;
    return error.UnknownTaint;
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = try parseTarget(it.next() orelse return error.MissingTarget);
    const tainted = (try parseTaint(it.next() orelse return error.MissingTaint)) == .yes;

    std.debug.print("valgrind_support={}\n", .{builtin.valgrind_support});

    var da: std.heap.DebugAllocator(.{}) = .init; // global-alloc-ok: one-shot ctgrind diagnostic binary, no caller to take one from
    defer _ = da.deinit();
    const gpa = da.allocator();
    try switch (target) {
        .prims => runPrims(gpa, tainted),
        .keygen => runKeygen(gpa, tainted),
        .refresh => runRefresh(gpa, tainted),
        .sign => runSign(gpa, tainted),
        .aux => runAux(gpa, tainted),
        .auxparty => runAuxParty(gpa, tainted),
        .reshare => runReshare(gpa, tainted),
        .confirm => runConfirm(tainted),
    };
}
