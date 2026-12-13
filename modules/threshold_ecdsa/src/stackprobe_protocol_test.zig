// SPDX-License-Identifier: MIT

//! Dead-stack residue probe for the three protocol parties and the trusted dealer:
//! `keygen.Party`, `aux_info.Party`, `signing.Signer` (+ `issuePartialSignature`) and
//! `spof.TrustedDealer`. Method, controls, residue rule and burn-presence check are those of
//! `stackprobe_test.zig`, whose machinery (recorder, needles, `measure`, `analyse`,
//! `probePublic`) this file imports; read its header first.
//!
//! One three-party (n = 3, t = 2) run per protocol in lockstep, every call of party i that
//! touches a secret measured on its own (`measure` + needle scan + residue rule + burn
//! presence). Signing runs twice: full four-round signing (signers 0 and 2, `round4`,
//! `finishSign`) and presigning (`presign` hands the presignature out, its storage record is
//! written and read back, `issuePartialSignature`, `combine`). The storage codecs of a key share
//! (`codec` and `interop`) have a test of their own at the end. Calls on public data only are not measured: `round1`, `echo`, `round2` of
//! `aux_info.Party`, `round1`, `echo` of `keygen.Party`, `Signer.echo`, `Signer.verifyRound2`,
//! `Signer.finishSign`, `signing.combine`, `verify`, `rerandomizer`.
//!
//! Needles: the call's own RNG stream, plus the named secrets, each in big-endian, little-endian
//! and in-memory (`Fq` / `Int` limb) form: keygen sigma_ij, polynomial coefficients (recovered
//! from the sigmas), Schnorr nonce, x_i; aux info the four primes, phi(N), phi(N^); signing the core x_j, additive x_i, k_i, gamma_i, the ElGamal nonces a, b, beta and
//! beta^ (recovered by decrypting the peer's `D`), alpha and alpha^, chi_i, the Paillier phi and
//! mu, the presignature k~ and chi~. The values that are only ever local (nonces nu, rho, the
//! Paillier randomness, Pi proof nonces, the Pi-prm lambda) are in the RNG stream: the sampler
//! (`hashrng`) writes the stream verbatim, little-endian, into the limbs.
//!
//! PUBLIC vs SECRET: a draw that the call publishes (keygen `rid`, `decommit`, chain code; aux
//! `rho_bytes`, `decommit`) and the memory image of every message the call writes for the
//! network (Fiat-Shamir responses such as Pi-fac's `z1 = alpha + e p` carry the top bytes of the
//! mask verbatim, Pi-prm's `z_i = a_i` for a zero challenge bit) are removed from the RNG
//! needles (`dropPublic` in the `public` callback of `probePublic`) because a published value
//! on the stack is not a leak. Secrets are never dropped. `delta_i` is published by round 3
//! in the same call and is therefore not a needle.
//!
//! ReleaseFast/ReleaseSmall only (a runtime skip otherwise), as the model.

const std = @import("std");
const builtin = @import("builtin");
const sp = @import("stackprobe_test.zig");
const protocol = @import("protocol.zig");
const keygen = @import("keygen.zig");
const aux_info = @import("aux_info.zig");
const signing = @import("signing.zig");
const spof = @import("spof.zig");
const common = @import("common.zig");
const num = @import("num.zig");
const pt = @import("protocol_test.zig");
const presig_store = @import("presig_store.zig");
const codec = @import("codec.zig");
const interop = @import("interop.zig");
const Shapes = @import("shapes_test.zig").Shapes;
const Needles = sp.Needles;
const Fq = protocol.Fq;
const Int = num.Int;
const CoreKeyShare = protocol.CoreKeyShare;
const AuxInfo = protocol.AuxInfo;
const Primes = aux_info.Primes;
const alloc = std.testing.allocator;

// ── helpers ──────────────────────────────────────────────────────────────────

fn optimized() bool {
    return !(builtin.mode == .debug or builtin.mode == .safe);
}

/// The recorder's logs live outside the allocator of the call under test.
fn endRecorder() void {
    sp.recorder.log.deinit(std.heap.page_allocator); // global-alloc-ok: the probe's recorder must not allocate from the allocator of the call it measures (testing.allocator), and lives outside any test block
    sp.recorder.draws.deinit(std.heap.page_allocator); // global-alloc-ok: the probe's recorder must not allocate from the allocator of the call it measures (testing.allocator), and lives outside any test block
}

fn startRecorder(seed: u8) void {
    sp.recorder = .{ .csprng = .init(@splat(seed)) };
}

/// The residue rule's failure counter belongs to `stackprobe_test.zig`'s last test; this file
/// asserts and then hands the counter back, so the two files do not judge each other's calls.
fn residueBase() usize {
    return sp.residue_failures;
}

fn residueEnd(base: usize) !void {
    const mine = sp.residue_failures - base;
    sp.residue_failures = base;
    try std.testing.expectEqual(@as(usize, 0), mine);
}

fn nm(nd: *Needles, comptime fmt: []const u8, args: anytype) []const u8 {
    return nd.arena.allocator().print(fmt, args) catch @panic("probe OOM");
}

/// `x` as `nbytes` of little-endian two's complement (the in-memory image, and of `-x` for the
/// other sign) and as big-endian magnitude padded to `nbytes`.
fn addIntN(nd: *Needles, name: []const u8, x: *const Int, nbytes: usize) void {
    const a = nd.arena.allocator();
    nd.add(name, a.dupe(u8, std.mem.asBytes(&x.v)[0..nbytes]) catch @panic("probe OOM"));
    const ng = x.negate();
    nd.add(name, a.dupe(u8, std.mem.asBytes(&ng.v)[0..nbytes]) catch @panic("probe OOM"));
    const be = a.alloc(u8, nbytes) catch @panic("probe OOM");
    x.abs().toBytesBE(be) catch return;
    nd.add(name, be);
}

/// A scalar secret: `addSecret` (BE, LE, `Fq` limbs) plus its centred `Int` image (`scalarToPm`).
fn addScalar(nd: *Needles, name: []const u8, be: *const [32]u8) void {
    nd.addSecret(name, be);
    const pm = protocol.scalarToPm(be);
    addIntN(nd, name, &pm, 33);
}

/// An `Int` secret that also exists reduced mod q (`to_scalar`).
fn addIntScalar(nd: *Needles, name: []const u8, x: *const Int, nbytes: usize) void {
    addIntN(nd, name, x, nbytes);
    const s = common.intToScalar(x);
    addScalar(nd, name, &s);
}

fn addPrimes(nd: *Needles, k: usize, pr: *const Primes) void {
    sp.addInt(nd, nm(nd, "p[{d}]", .{k}), &pr.p);
    sp.addInt(nd, nm(nd, "q[{d}]", .{k}), &pr.q);
    sp.addInt(nd, nm(nd, "hat_p[{d}]", .{k}), &pr.hat_p);
    sp.addInt(nd, nm(nd, "hat_q[{d}]", .{k}), &pr.hat_q);
    const one = Int.fromU64(1);
    const phi_n = pr.p.sub(&one).mul(&pr.q.sub(&one));
    const phi_hat = pr.hat_p.sub(&one).mul(&pr.hat_q.sub(&one));
    addIntN(nd, nm(nd, "phi(N)[{d}]", .{k}), &phi_n, 384);
    addIntN(nd, nm(nd, "phi(N^)[{d}]", .{k}), &phi_hat, 384);
}

fn addAuxPq(nd: *Needles, k: usize, a: *const AuxInfo) void {
    sp.addInt(nd, nm(nd, "aux p[{d}]", .{k}), &a.p);
    sp.addInt(nd, nm(nd, "aux q[{d}]", .{k}), &a.q);
    const one = Int.fromU64(1);
    addIntN(nd, nm(nd, "aux phi(N)[{d}]", .{k}), &a.p.sub(&one).mul(&a.q.sub(&one)), 384);
}

/// t = 2: f(1) = s0 = c0 + c1, f(2) = s1 = c0 + 2 c1.
fn coefs2(s0: *const [32]u8, s1: *const [32]u8, out: *[2][32]u8) void {
    const a = Fq.fromBytes(s0.*, .big) catch Fq.zero;
    const b = Fq.fromBytes(s1.*, .big) catch Fq.zero;
    const c1 = b.sub(a);
    out[0] = a.sub(c1).toBytes(.big);
    out[1] = c1.toBytes(.big);
}

fn row(
    total: *usize,
    lb: []u8,
    comptime call: fn () void,
    comptime fill: fn (*Needles) void,
    comptime public: fn (*Needles) void,
    comptime fmt: []const u8,
    args: anytype,
) !void {
    total.* += sp.probePublic(try std.mem.print(lb, fmt, args), call, fill, public);
}

/// NEG and POS control, after the first call (needles = the secrets captured so far).
fn controls(comptime fill: fn (*Needles) void, leak: *const [32]u8) !void {
    var nd = Needles.init();
    defer nd.deinit();
    fill(&nd);
    sp.region_lo = sp.stackHere() - sp.PAD - sp.WINDOW;
    sp.measure(sp.callInnocent);
    try std.testing.expectEqual(@as(usize, 0), sp.analyse("NEG control", &nd).copies);
    sp.leak_src = leak.*;
    sp.measure(sp.callLeaky);
    sp.quiet = true;
    defer sp.quiet = false;
    try std.testing.expect(sp.analyse("POS control", &nd).copies >= 1);
}

// ── keygen.Party ─────────────────────────────────────────────────────────────

const Kg = struct {
    const n = 3;
    const t = 2;
    const sid = "zig-libs stackprobe: keygen";
    var parties: [n]keygen.Party = undefined;
    var r1: [n]keygen.Round1 = undefined;
    var ec: [n]keygen.Echo = undefined;
    var broad: [n]keygen.Round2Broad = undefined;
    var out_uni: [n][n]keygen.Round2Uni = @splat(@splat(.{ .sigma = @splat(0) }));
    var in_uni: [n]keygen.Round2Uni = @splat(.{ .sigma = @splat(0) });
    var r3: [n]keygen.Round3 = undefined;
    var keys: [n]CoreKeyShare = undefined;
    var cur: usize = 0;
    var sig: [n][n][32]u8 = @splat(@splat(@splat(0)));
    var rr: [n][32]u8 = @splat(@splat(0));
    var cf: [n][t][32]u8 = @splat(@splat(@splat(0)));
    var xs: [n][32]u8 = @splat(@splat(0));

    noinline fn initCall() void {
        keygen.Party.initWith(alloc, @intCast(cur), t, n, sid, .{ .hd_wallet = .on }, sp.recorder.random(), &parties[cur]) catch @panic("keygen.Party.initWith");
    }
    noinline fn round2Call() void {
        broad[cur] = parties[cur].round2(&ec, &out_uni[cur]) catch @panic("keygen round2");
    }
    noinline fn round3Call() void {
        parties[cur].round3(&broad, &in_uni, &r3[cur]) catch @panic("keygen round3");
    }
    noinline fn finishCall() void {
        parties[cur].finish(&r3, &keys[cur]) catch @panic("keygen finish");
    }
    noinline fn deinitCall() void {
        parties[cur].deinit();
    }

    fn captureInit(i: usize) void {
        for (parties[i].sigmas, 0..) |s, j| sig[i][j] = s;
        rr[i] = parties[i].r;
        coefs2(&sig[i][0], &sig[i][1], &cf[i]);
    }

    fn deriveX() void {
        for (0..n) |i| {
            var acc = Fq.zero;
            for (0..n) |j| acc = acc.add(Fq.fromBytes(sig[j][i], .big) catch Fq.zero);
            xs[i] = acc.toBytes(.big);
        }
    }

    fn fillAll(nd: *Needles) void {
        for (&sig) |*r| for (r) |*s| nd.addSecret("sigma_ij", s);
        for (&rr) |*s| nd.addSecret("Schnorr nonce r_i", s);
        for (&cf) |*r| for (r) |*s| nd.addSecret("polynomial coefficient", s);
        for (&xs) |*s| nd.addSecret("x_i", s);
    }

    fn fillInit(nd: *Needles) void {
        captureInit(cur);
        fillAll(nd);
    }

    /// `rid`, the decommitment nonce and the chain code are broadcast in round 2.
    fn publicInit(nd: *Needles) void {
        const o = &parties[cur].own;
        nd.dropPublic(&o.rid);
        nd.dropPublic(&o.decommit);
        if (o.chain_code) |*c| nd.dropPublic(c);
    }

    const no_burn = [_]*const fn () void{ round2Call, deinitCall };
};

test "STACKPROBE-PROTO: no secret on the dead stack after any keygen.Party call" {
    if (!optimized()) return error.SkipZigTest;
    const R = Kg;
    const base = residueBase();
    sp.no_burn_calls = &R.no_burn;
    defer sp.no_burn_calls = &.{};
    startRecorder(0x41);
    defer endRecorder();

    var total: usize = 0;
    var lb: [96]u8 = undefined;
    var built: usize = 0;
    defer for (R.parties[0..built]) |*p| p.deinit();
    for (0..R.n) |i| {
        R.cur = i;
        try row(&total, &lb, R.initCall, R.fillInit, R.publicInit, "keygen init {d}", .{i});
        built += 1;
        R.r1[i] = R.parties[i].round1();
    }
    R.deriveX();
    try controls(R.fillAll, &R.sig[0][1]);

    // echo: public data only, not measured
    for (&R.parties, &R.ec) |*p, *e| e.* = try p.echo(&R.r1);
    for (0..R.n) |i| {
        R.cur = i;
        try row(&total, &lb, R.round2Call, R.fillAll, sp.noPublic, "keygen round2 {d}", .{i});
    }
    var done: usize = 0;
    defer for (R.keys[0..done]) |*k| k.deinit();
    for (0..R.n) |i| {
        R.cur = i;
        for (0..R.n) |j| R.in_uni[j] = R.out_uni[j][i];
        try row(&total, &lb, R.round3Call, R.fillAll, sp.noPublic, "keygen round3 {d}", .{i});
        try std.testing.expectEqualSlices(u8, &R.xs[i], &R.parties[i].x);
    }
    for (0..R.n) |i| {
        R.cur = i;
        try row(&total, &lb, R.finishCall, R.fillAll, sp.noPublic, "keygen finish {d}", .{i});
        done += 1;
    }
    for (&R.keys, 0..) |*k, i| {
        try k.validate();
        try std.testing.expectEqualSlices(u8, &R.xs[i], &k.x);
    }
    // deinit last: it wipes the parties' secrets, whose copies are the needles
    for (0..R.n) |i| {
        R.cur = i;
        try row(&total, &lb, R.deinitCall, R.fillAll, sp.noPublic, "keygen deinit {d}", .{i});
    }
    built = 0;
    if (sp.verbose or total != 0) std.debug.print("TOTAL residue copies (keygen): {d}\n", .{total});
    try std.testing.expectEqual(@as(usize, 0), total);
    try residueEnd(base);
}

// ── aux_info.Party ───────────────────────────────────────────────────────────

const Ax = struct {
    const n = 3;
    const sid = "zig-libs stackprobe: aux info";
    var primes: [n]Primes = undefined;
    var parties: [n]aux_info.Party = undefined;
    var r1: [n]aux_info.Round1 = undefined;
    var ec: [n]aux_info.Echo = undefined;
    var r2: [n]*const aux_info.Round2 = undefined;
    var r3buf: []aux_info.Round3 = &.{};
    var outs: [n][n]*aux_info.Round3 = undefined;
    var recv: [n]*const aux_info.Round3 = undefined;
    var res: [n]AuxInfo = undefined;
    var cur: usize = 0;
    var leak: [32]u8 = @splat(0);

    noinline fn initCall() void {
        aux_info.Party.init(alloc, @intCast(cur), n, sid, &primes[cur], sp.recorder.random(), &parties[cur]) catch @panic("aux_info.Party.init");
    }
    noinline fn round3Call() void {
        parties[cur].round3(&r2, sp.recorder.random(), &outs[cur]) catch @panic("aux_info round3");
    }
    noinline fn finishCall() void {
        parties[cur].finish(&recv, &res[cur]) catch @panic("aux_info finish");
    }
    noinline fn deinitCall() void {
        parties[cur].deinit();
    }

    fn fillAll(nd: *Needles) void {
        for (&primes, 0..) |*p, k| addPrimes(nd, k, p);
    }

    /// The decommitment's two draws and the image of the whole round-2 message (Pi-prm's z_i).
    fn publicInit(nd: *Needles) void {
        const o = parties[cur].own;
        nd.dropPublic(&o.rho_bytes);
        nd.dropPublic(&o.decommit);
        nd.dropPublic(std.mem.asBytes(o));
    }

    fn publicRound3(nd: *Needles) void {
        for (0..n) |j| {
            if (j != cur) nd.dropPublic(std.mem.asBytes(outs[cur][j]));
        }
    }

    const no_burn = [_]*const fn () void{deinitCall};
};

test "STACKPROBE-PROTO: no secret on the dead stack after any aux_info.Party call" {
    if (!optimized()) return error.SkipZigTest;
    const R = Ax;
    const base = residueBase();
    sp.no_burn_calls = &R.no_burn;
    defer sp.no_burn_calls = &.{};
    startRecorder(0x42);
    defer endRecorder();
    var d = try Shapes.committed(alloc);
    defer d.deinit();
    for (&R.primes, 0..) |*p, k| p.* = pt.primes(d.root(), k);
    defer for (&R.primes) |*p| p.wipe();
    R.r3buf = try alloc.alloc(aux_info.Round3, R.n * R.n);
    defer alloc.free(R.r3buf);
    for (&R.outs, 0..) |*r, i| for (r, 0..) |*o, k| {
        o.* = &R.r3buf[i * R.n + k];
    };

    var total: usize = 0;
    var lb: [96]u8 = undefined;
    var built: usize = 0;
    defer for (R.parties[0..built]) |*p| p.deinit();
    for (0..R.n) |i| {
        R.cur = i;
        try row(&total, &lb, R.initCall, R.fillAll, R.publicInit, "aux init {d}", .{i});
        built += 1;
        R.r1[i] = R.parties[i].round1();
    }
    R.leak = std.mem.asBytes(&R.primes[0].p.v)[0..32].*;
    try controls(R.fillAll, &R.leak);

    // echo / round2: public data only, not measured
    for (&R.parties, &R.ec) |*p, *e| e.* = try p.echo(&R.r1);
    for (&R.parties, &R.r2) |*p, *m| m.* = try p.round2(&R.ec);
    for (0..R.n) |i| {
        R.cur = i;
        try row(&total, &lb, R.round3Call, R.fillAll, R.publicRound3, "aux round3 {d}", .{i});
    }
    var done: usize = 0;
    defer for (R.res[0..done]) |*a| a.deinit();
    for (0..R.n) |i| {
        R.cur = i;
        for (0..R.n) |k| R.recv[k] = &R.r3buf[k * R.n + i];
        try row(&total, &lb, R.finishCall, R.fillAll, sp.noPublic, "aux finish {d}", .{i});
        done += 1;
    }
    for (&R.res) |*a| try a.validate();
    for (0..R.n) |i| {
        R.cur = i;
        try row(&total, &lb, R.deinitCall, R.fillAll, sp.noPublic, "aux deinit {d}", .{i});
    }
    built = 0;
    if (sp.verbose or total != 0) std.debug.print("TOTAL residue copies (aux_info): {d}\n", .{total});
    try std.testing.expectEqual(@as(usize, 0), total);
    try residueEnd(base);
}

// ── signing.Signer ───────────────────────────────────────────────────────────

fn Sg(comptime full: bool) type {
    return struct {
        const n = 3;
        const t = 2;
        const signers = [_]u16{ 0, 2 };
        const sid = if (full) "zig-libs stackprobe: sign" else "zig-libs stackprobe: presign";
        var data: signing.DataToSign = undefined;

        var core: [n]CoreKeyShare = undefined;
        var auxs: [n]AuxInfo = undefined;
        var sg: [t]signing.Signer = undefined;
        var m1a: [t]signing.Round1a = undefined;
        var m1b: [t][t]signing.Round1b = undefined;
        var m2: [t][t]signing.Round2 = undefined;
        var m3: [t]signing.Round3 = undefined;
        var m4: [t]signing.Round4 = undefined;
        var presigs: [t]signing.Presignature = undefined;
        var pubs: [t]signing.PresignaturePublicData = undefined;
        var partial: [t][32]u8 = undefined;
        var ec: [t]signing.Echo = undefined;
        var p1a: [t]*const signing.Round1a = undefined;
        var out1b: [t][t]*signing.Round1b = undefined;
        var in1b: [t][t]*const signing.Round1b = undefined;
        var out2: [t][t]*signing.Round2 = undefined;
        var in2: [t][t]*const signing.Round2 = undefined;
        var p3: [t]*const signing.Round3 = undefined;
        var cur: usize = 0;
        /// The stored presignature (secret; a global, so not on the probed stack).
        var record: [presig_store.max_record_len]u8 = undefined;
        var record_len: usize = 0;

        fn binding() presig_store.Binding {
            return .{ .shared_public_key = core[0].shared_public_key, .key_epoch = @splat(0x21), .i = @intCast(cur), .signers = &signers };
        }

        // secrets captured from the signers' state (every one is zero until captured)
        var x_i: [t][32]u8 = @splat(@splat(0));
        var gamma: [t][32]u8 = @splat(@splat(0));
        var k: [t][32]u8 = @splat(@splat(0));
        var el_a: [t][32]u8 = @splat(@splat(0));
        var el_b: [t][32]u8 = @splat(@splat(0));
        var beta_sum: [t][32]u8 = @splat(@splat(0));
        var hat_beta_sum: [t][32]u8 = @splat(@splat(0));
        var chi: [t][32]u8 = @splat(@splat(0));
        var tk: [t][32]u8 = @splat(@splat(0));
        var tc: [t][32]u8 = @splat(@splat(0));
        var phi_n: [t]Int = @splat(Int.zero);
        var mu: [t]num.Elem = @splat(@splat(0));
        var neg_beta: [t]Int = @splat(Int.zero);
        var neg_hat_beta: [t]Int = @splat(Int.zero);
        var alpha: [t]Int = @splat(Int.zero);
        var hat_alpha: [t]Int = @splat(Int.zero);

        noinline fn initCall() void {
            const msg: ?signing.AnyDataToSign = if (full) .{ .data = data } else null;
            const s = signers[cur];
            signing.Signer.init(alloc, @intCast(cur), &signers, &core[s], &auxs[s], sid, msg, sp.recorder.random(), &sg[cur], &m1a[cur], &out1b[cur]) catch @panic("Signer.init");
        }
        noinline fn round2Call() void {
            sg[cur].round2(&in1b[cur], &ec, sp.recorder.random(), &out2[cur]) catch @panic("Signer.round2");
        }
        noinline fn round3Call() void {
            sg[cur].round3(&in2[cur], sp.recorder.random(), &m3[cur]) catch @panic("Signer.round3");
        }
        noinline fn presignCall() void {
            sg[cur].presign(&p3, if (full) null else &presigs[cur], &pubs[cur]) catch @panic("Signer.presign");
        }
        noinline fn round4Call() void {
            sg[cur].round4(&m4[cur]) catch @panic("Signer.round4");
        }
        noinline fn storeCall() void {
            const b = binding();
            const out = presig_store.dangerousToBytes(&presigs[cur], &b, &record) catch @panic("dangerousToBytes");
            record_len = out.len;
        }
        noinline fn restoreCall() void {
            const b = binding();
            presig_store.dangerousFromBytes(record[0..record_len], &pubs[cur], &b, &presigs[cur]) catch @panic("dangerousFromBytes");
        }
        noinline fn issueCall() void {
            signing.issuePartialSignature(&presigs[cur], data, &partial[cur]) catch @panic("issuePartialSignature");
        }
        noinline fn deinitCall() void {
            sg[cur].deinit();
        }

        fn scalarOf(x: *const Int) [32]u8 {
            return common.intToScalar(x);
        }

        fn captureInit(i: usize) void {
            x_i[i] = sg[i].x_i;
            gamma[i] = sg[i].gamma;
            k[i] = sg[i].k;
            el_a[i] = sg[i].a;
            el_b[i] = sg[i].b;
            phi_n[i] = sg[i].dec.phi;
            mu[i] = sg[i].dec.mu;
        }

        /// beta, beta^ of i -> j from the peer's decryption of `D`, `D^` (t = 2: one peer):
        /// Dec(D) = k_j gamma_i + y with y = -beta.
        fn captureRound2(i: usize) void {
            const j = 1 - i;
            beta_sum[i] = sg[i].beta_sum;
            hat_beta_sum[i] = sg[i].hat_beta_sum;
            var plain: Int = undefined;
            sg[j].dec.decrypt(&m2[i][j].d, &plain) catch @panic("decrypt D");
            neg_beta[i] = plain.sub(&protocol.scalarToPm(&gamma[i]).mul(&protocol.scalarToPm(&k[j])));
            sg[j].dec.decrypt(&m2[i][j].hat_d, &plain) catch @panic("decrypt D^");
            neg_hat_beta[i] = plain.sub(&protocol.scalarToPm(&x_i[i]).mul(&protocol.scalarToPm(&k[j])));
            plain.wipe();
        }

        /// alpha, alpha^ received by i from j (needs both round-2 messages).
        fn deriveAlpha() !void {
            for (0..t) |i| {
                const j = 1 - i;
                sg[i].dec.decrypt(&m2[j][i].d, &alpha[i]) catch @panic("decrypt alpha");
                sg[i].dec.decrypt(&m2[j][i].hat_d, &hat_alpha[i]) catch @panic("decrypt alpha^");
            }
        }

        /// The derived needles are the real values: beta_sum = -(-beta) and delta_i / chi_i.
        fn checkDerivation(i: usize) !void {
            try std.testing.expectEqualSlices(u8, &beta_sum[i], &scalarOf(&neg_beta[i].negate()));
            try std.testing.expectEqualSlices(u8, &hat_beta_sum[i], &scalarOf(&neg_hat_beta[i].negate()));
            const gs = Fq.fromBytes(gamma[i], .big) catch unreachable;
            const ks = Fq.fromBytes(k[i], .big) catch unreachable;
            const xs = Fq.fromBytes(x_i[i], .big) catch unreachable;
            const al = Fq.fromBytes(scalarOf(&alpha[i]), .big) catch unreachable;
            const hal = Fq.fromBytes(scalarOf(&hat_alpha[i]), .big) catch unreachable;
            const bs = Fq.fromBytes(beta_sum[i], .big) catch unreachable;
            const hbs = Fq.fromBytes(hat_beta_sum[i], .big) catch unreachable;
            try std.testing.expectEqualSlices(u8, &sg[i].delta_i, &gs.mul(ks).add(al).add(bs).toBytes(.big));
            try std.testing.expectEqualSlices(u8, &sg[i].chi_i, &xs.mul(ks).add(hal).add(hbs).toBytes(.big));
        }

        fn fillAll(nd: *Needles) void {
            for (&core, 0..) |*c, j| nd.addSecret(nm(nd, "core x_{d}", .{j}), &c.x);
            for (&auxs, 0..) |*a, j| addAuxPq(nd, j, a);
            for (0..t) |i| {
                addScalar(nd, "additive x_i", &x_i[i]);
                addScalar(nd, "gamma_i", &gamma[i]);
                addScalar(nd, "k_i", &k[i]);
                addScalar(nd, "ElGamal nonce a", &el_a[i]);
                addScalar(nd, "ElGamal nonce b", &el_b[i]);
                addScalar(nd, "sum beta", &beta_sum[i]);
                addScalar(nd, "sum beta^", &hat_beta_sum[i]);
                addScalar(nd, "chi_i", &chi[i]);
                addScalar(nd, "presig k~", &tk[i]);
                addScalar(nd, "presig chi~", &tc[i]);
                addIntN(nd, "Paillier phi(N)", &phi_n[i], 384);
                nd.addRaw("Paillier mu", std.mem.asBytes(&mu[i]));
                addIntN(nd, "beta", &neg_beta[i], 168);
                addIntN(nd, "beta^", &neg_hat_beta[i], 168);
                addIntScalar(nd, "alpha", &alpha[i], 168);
                addIntScalar(nd, "alpha^", &hat_alpha[i], 168);
            }
        }

        fn fillInit(nd: *Needles) void {
            captureInit(cur);
            fillAll(nd);
        }
        fn fillRound2(nd: *Needles) void {
            captureRound2(cur);
            fillAll(nd);
        }
        fn fillRound3(nd: *Needles) void {
            chi[cur] = sg[cur].chi_i;
            fillAll(nd);
        }
        fn fillPresign(nd: *Needles) void {
            tk[cur] = if (full) sg[cur].presig.tilde_k else presigs[cur].tilde_k;
            tc[cur] = if (full) sg[cur].presig.tilde_chi else presigs[cur].tilde_chi;
            fillAll(nd);
        }

        fn publicInit(nd: *Needles) void {
            nd.dropPublic(std.mem.asBytes(&m1a[cur]));
            for (0..t) |j| if (j != cur) nd.dropPublic(std.mem.asBytes(&m1b[cur][j]));
        }
        fn publicRound2(nd: *Needles) void {
            for (0..t) |j| if (j != cur) nd.dropPublic(std.mem.asBytes(&m2[cur][j]));
        }
        fn publicRound3(nd: *Needles) void {
            nd.dropPublic(std.mem.asBytes(&m3[cur]));
        }

        const no_burn = [_]*const fn () void{deinitCall};

        fn run() !void {
            const base = residueBase();
            sp.no_burn_calls = &no_burn;
            defer sp.no_burn_calls = &.{};
            startRecorder(if (full) 0x43 else 0x44);
            defer endRecorder();
            data = signing.DataToSign.digest("zig-libs stackprobe message");
            var d = try Shapes.committed(alloc);
            defer d.deinit();
            var primes: [n]Primes = undefined;
            for (&primes, 0..) |*p, i| p.* = pt.primes(d.root(), i);
            {
                var prng = std.Random.DefaultPrng.init(0x7e_5a_77);
                const dealer: spof.TrustedDealer = .{ .n = n, .t = 2 };
                try dealer.generateKeyShares(alloc, &primes, prng.random(), &core, &auxs);
            }
            for (&primes) |*p| p.wipe();
            defer for (&core, &auxs) |*c, *a| {
                c.deinit();
                a.deinit();
            };
            for (0..t) |i| {
                for (0..t) |j| {
                    out1b[i][j] = &m1b[i][j];
                    in1b[i][j] = &m1b[j][i];
                    out2[i][j] = &m2[i][j];
                    in2[i][j] = &m2[j][i];
                }
                p1a[i] = &m1a[i];
                p3[i] = &m3[i];
            }

            var total: usize = 0;
            var lb: [96]u8 = undefined;
            var built: usize = 0;
            defer for (sg[0..built]) |*s| s.deinit();
            for (0..t) |i| {
                cur = i;
                try row(&total, &lb, initCall, fillInit, publicInit, "sign init {d}", .{i});
                built += 1;
            }
            try controls(fillAll, &x_i[0]);

            // echo: public data only, not measured
            for (&sg, &ec) |*s, *e| e.* = try s.echo(&p1a);
            for (0..t) |i| {
                cur = i;
                try row(&total, &lb, round2Call, fillRound2, publicRound2, "sign round2 {d}", .{i});
            }
            try deriveAlpha();
            for (0..t) |i| {
                cur = i;
                try row(&total, &lb, round3Call, fillRound3, publicRound3, "sign round3 {d}", .{i});
                try checkDerivation(i);
            }
            var npub: usize = 0;
            defer for (pubs[0..npub]) |*p| p.deinit();
            for (0..t) |i| {
                cur = i;
                try row(&total, &lb, presignCall, fillPresign, sp.noPublic, "sign presign {d}", .{i});
                npub += 1;
            }
            var sig: signing.Signature = undefined;
            if (full) {
                for (0..t) |i| {
                    cur = i;
                    try row(&total, &lb, round4Call, fillAll, sp.noPublic, "sign round4 {d}", .{i});
                }
                // finishSign: public data only (partial signatures), not measured
                sig = try sg[0].finishSign(&m4, &pubs[0]);
            } else {
                for (0..t) |i| {
                    cur = i;
                    try row(&total, &lb, storeCall, fillAll, sp.noPublic, "presignature dangerousToBytes {d}", .{i});
                    try std.testing.expect(presigs[i].used);
                    try row(&total, &lb, restoreCall, fillAll, sp.noPublic, "presignature dangerousFromBytes {d}", .{i});
                    std.crypto.secureZero(u8, &record);
                }
                for (0..t) |i| {
                    cur = i;
                    try row(&total, &lb, issueCall, fillAll, sp.noPublic, "issuePartialSignature {d}", .{i});
                }
                // combine: public data only, not measured
                sig = signing.combine(&partial, &pubs[0], data, null) orelse return error.TestUnexpectedResult;
            }
            try std.testing.expect(signing.verify(&core[0].shared_public_key, .{ .data = data }, &sig));
            for (0..t) |i| {
                cur = i;
                try row(&total, &lb, deinitCall, fillAll, sp.noPublic, "sign deinit {d}", .{i});
            }
            built = 0;
            if (sp.verbose or total != 0) std.debug.print("TOTAL residue copies (signing, {s}): {d}\n", .{ if (full) "full" else "presign", total });
            try std.testing.expectEqual(@as(usize, 0), total);
            try residueEnd(base);
        }
    };
}

test "STACKPROBE-PROTO: no secret on the dead stack after any signing.Signer call (full signing)" {
    if (!optimized()) return error.SkipZigTest;
    try Sg(true).run();
}

test "STACKPROBE-PROTO: no secret on the dead stack after any signing.Signer call and issuePartialSignature (presigning)" {
    if (!optimized()) return error.SkipZigTest;
    try Sg(false).run();
}

// ── spof.TrustedDealer ───────────────────────────────────────────────────────

const Dl = struct {
    const n = 3;
    var primes: [n]Primes = undefined;
    var core: [n]CoreKeyShare = undefined;
    var shares: [n]CoreKeyShare = undefined;
    var auxs: [n]AuxInfo = undefined;
    var xs: [n][32]u8 = @splat(@splat(0));
    var cf: [2][32]u8 = @splat(@splat(0));
    var with_primes = false;
    const dealer: spof.TrustedDealer = .{ .n = n, .t = 2, .hd_wallet = true };

    noinline fn coreCall() void {
        dealer.generateCoreShares(alloc, sp.recorder.random(), &core) catch @panic("generateCoreShares");
    }
    noinline fn fullCall() void {
        dealer.generateKeyShares(alloc, &primes, sp.recorder.random(), &shares, &auxs) catch @panic("generateKeyShares");
    }

    fn fillCore(nd: *Needles) void {
        for (&core, &xs) |*c, *x| x.* = c.x;
        coefs2(&xs[0], &xs[1], &cf);
        fillBase(nd);
    }
    fn fillFull(nd: *Needles) void {
        for (&shares, &xs) |*c, *x| x.* = c.x;
        coefs2(&xs[0], &xs[1], &cf);
        fillBase(nd);
    }
    fn fillBase(nd: *Needles) void {
        for (&xs) |*x| addScalar(nd, "dealt x_i", x);
        addScalar(nd, "dealer polynomial f(0) = sk", &cf[0]);
        addScalar(nd, "dealer polynomial a_1", &cf[1]);
        if (with_primes) {
            for (&primes, 0..) |*p, k| addPrimes(nd, k, p);
        }
    }
    /// The chain code is public (`CoreKeyShare.chain_code`).
    fn publicCore(nd: *Needles) void {
        if (core[0].chain_code) |*c| nd.dropPublic(c);
    }
    fn publicFull(nd: *Needles) void {
        if (shares[0].chain_code) |*c| nd.dropPublic(c);
    }
};

test "STACKPROBE-PROTO: no secret on the dead stack after TrustedDealer.generateCoreShares / generateKeyShares" {
    if (!optimized()) return error.SkipZigTest;
    const R = Dl;
    const base = residueBase();
    startRecorder(0x45);
    defer endRecorder();
    var d = try Shapes.committed(alloc);
    defer d.deinit();
    for (&R.primes, 0..) |*p, k| p.* = pt.primes(d.root(), k);
    defer for (&R.primes) |*p| p.wipe();

    var total: usize = 0;
    var lb: [96]u8 = undefined;
    R.with_primes = false;
    try row(&total, &lb, R.coreCall, R.fillCore, R.publicCore, "dealer generateCoreShares", .{});
    defer for (&R.core) |*c| c.deinit();
    for (&R.core) |*c| try c.validate();
    try controls(R.fillCore, &R.xs[0]);

    R.with_primes = true;
    try row(&total, &lb, R.fullCall, R.fillFull, R.publicFull, "dealer generateKeyShares", .{});
    defer for (&R.shares, &R.auxs) |*c, *a| {
        c.deinit();
        a.deinit();
    };
    for (&R.shares, &R.auxs) |*c, *a| {
        try c.validate();
        try a.validate();
    }
    if (sp.verbose or total != 0) std.debug.print("TOTAL residue copies (TrustedDealer): {d}\n", .{total});
    try std.testing.expectEqual(@as(usize, 0), total);
    try residueEnd(base);
}

// ── storage of a key share: codec (binary) and interop (the crate's JSON) ────────────────────

const St = struct {
    const n = 3;
    var core: [n]CoreKeyShare = undefined;
    var back: CoreKeyShare = undefined;
    var bin: [4096]u8 = undefined;
    var bin_len: usize = 0;
    var text: [16 * 1024]u8 = undefined;
    var text_len: usize = 0;
    var doc: std.json.Value = undefined;

    noinline fn encodeCall() void {
        const out = codec.encodeSecret(&core[0], &bin) catch @panic("encodeSecret");
        bin_len = out.len;
    }
    noinline fn decodeCall() void {
        codec.decodeSecret(CoreKeyShare, alloc, bin[0..bin_len], &back) catch @panic("decodeSecret");
    }
    noinline fn writeCall() void {
        var w: std.Io.Writer = .fixed(&text);
        interop.writeSecret(&w, &core[0]) catch @panic("writeSecret");
        text_len = w.end;
    }
    noinline fn readCall() void {
        interop.readSecret(CoreKeyShare, alloc, doc, &back) catch @panic("readSecret");
    }
    fn fill(nd: *Needles) void {
        addScalar(nd, "core x_0", &core[0].x);
        var hex: [64]u8 = undefined;
        _ = std.mem.print(&hex, "{x}", .{&core[0].x}) catch unreachable;
        nd.addRaw("core x_0 hex", &hex);
    }
};

test "STACKPROBE-PROTO: no secret on the dead stack after writing or reading a key share (codec, interop)" {
    if (!optimized()) return error.SkipZigTest;
    const R = St;
    const base = residueBase();
    startRecorder(0x46);
    defer endRecorder();
    {
        var prng = std.Random.DefaultPrng.init(0x7e_5a_78);
        const dealer: spof.TrustedDealer = .{ .n = R.n, .t = 2, .hd_wallet = true };
        try dealer.generateCoreShares(alloc, prng.random(), &R.core);
    }
    defer for (&R.core) |*c| c.deinit();
    defer std.crypto.secureZero(u8, &R.bin);
    defer std.crypto.secureZero(u8, &R.text);

    var total: usize = 0;
    var lb: [96]u8 = undefined;
    try row(&total, &lb, R.encodeCall, R.fill, sp.noPublic, "codec encodeSecret", .{});
    try controls(R.fill, &R.core[0].x);
    try row(&total, &lb, R.decodeCall, R.fill, sp.noPublic, "codec decodeSecret", .{});
    try std.testing.expectEqualSlices(u8, &R.core[0].x, &R.back.x);
    R.back.deinit();
    try row(&total, &lb, R.writeCall, R.fill, sp.noPublic, "interop writeSecret", .{});
    const doc = try std.json.parseFromSlice(std.json.Value, alloc, R.text[0..R.text_len], .{});
    defer doc.deinit();
    R.doc = doc.value;
    try row(&total, &lb, R.readCall, R.fill, sp.noPublic, "interop readSecret", .{});
    try std.testing.expectEqualSlices(u8, &R.core[0].x, &R.back.x);
    R.back.deinit();
    if (sp.verbose or total != 0) std.debug.print("TOTAL residue copies (storage): {d}\n", .{total});
    try std.testing.expectEqual(@as(usize, 0), total);
    try residueEnd(base);
}
