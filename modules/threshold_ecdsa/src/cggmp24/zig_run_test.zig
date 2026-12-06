// SPDX-License-Identifier: MIT

//! Direction 2 of the cggmp24 interop (Zig → crate). Runs aux-info generation (n = 3),
//! threshold keygen (t = 2), presigning with signers [0, 2] plus partial signatures and
//! full signing with signers [1, 2] with Zig parties only, checks the outputs agree and
//! the signatures verify, and serialises every message and output in the crate's own
//! serde JSON (the shape of the oracle's `fixtures/full/*.json`). When the environment
//! variable `CGGMP24_ZIG_TRANSCRIPT` names an existing directory, the four runs are
//! written there as `zig_{aux_info,keygen,presign,sign}.json` for
//! `cggmp24-oracle reverse <dir>`, which deserialises them into the crate's types and
//! checks them with the crate (see `tools/cggmp24/README.md`).

const std = @import("std");
const testkit = @import("testkit");
const common = @import("common.zig");
const num = @import("num.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const keygen = @import("keygen.zig");
const signing = @import("signing.zig");
const pi_prm = @import("pi_prm.zig");
const pi_mod = @import("pi_mod.zig");
const pi_fac = @import("pi_fac.zig");
const pi_enc_elg = @import("pi_enc_elg.zig");
const pi_elog = @import("pi_elog.zig");
const pi_aff_g = @import("pi_aff_g.zig");
const pt = @import("protocol_test.zig");
const hd = @import("hd.zig");
const tv = @import("testvec_test.zig");
const Int = num.Int;
const Writer = std.Io.Writer;
const Secp256k1 = protocol.Secp256k1;
const Sha256 = std.crypto.hash.sha2.Sha256;
const testing = std.testing;

const n_parties = 3;
const threshold = 2;
const eid_aux = "zig-libs threshold_ecdsa cggmp24 zig run: aux info";
const eid_keygen = "zig-libs threshold_ecdsa cggmp24 zig run: keygen";
const eid_presign = "zig-libs threshold_ecdsa cggmp24 zig run: presign";
const eid_sign = "zig-libs threshold_ecdsa cggmp24 zig run: sign";
/// The oracle's MESSAGE (`DataToSign::digest`).
const message = "zig-libs threshold_ecdsa / cggmp24 interop v1";
const presign_signers = [_]u16{ 0, 2 };
const sign_signers = [_]u16{ 1, 2 };
const seed: u64 = 0x6367_676d_7024_5a00;

// ── crate serde JSON ─────────────────────────────────────────────────────────────────

/// Writes values the way the crate's serde derives do: `Integer` as
/// `{"radix":16,"value":"<hex>"}`, `Point` as uncompressed SEC1 hex, `Scalar` as 32-byte
/// hex, digests as arrays of numbers, `rid`/`decommit`/`rho_bytes` as hex strings.
const Json = struct {
    w: *Writer,

    const digits = "0123456789abcdef";

    fn raw(j: Json, s: []const u8) !void {
        try j.w.writeAll(s);
    }

    fn hex(j: Json, b: []const u8) !void {
        for (b) |x| {
            try j.w.writeByte(digits[x >> 4]);
            try j.w.writeByte(digits[x & 15]);
        }
    }

    fn hexStr(j: Json, b: []const u8) !void {
        try j.w.writeByte('"');
        try j.hex(b);
        try j.w.writeByte('"');
    }

    fn bytesArray(j: Json, b: []const u8) !void {
        try j.w.writeByte('[');
        for (b, 0..) |x, k| {
            if (k > 0) try j.w.writeByte(',');
            try j.w.print("{d}", .{x});
        }
        try j.w.writeByte(']');
    }

    fn int(j: Json, x: *const Int) !void {
        var buf: [num.bits / 8]u8 = undefined;
        const mag = x.magnitudeBE(&buf);
        try j.raw("{\"radix\":16,\"value\":\"");
        if (x.isNeg()) try j.w.writeByte('-');
        if (mag[0] < 16) {
            try j.w.writeByte(digits[mag[0]]);
        } else try j.hex(mag[0..1]);
        try j.hex(mag[1..]);
        try j.raw("\"}");
    }

    fn point(j: Json, p: *const [33]u8) !void {
        const q = common.pointFromSec1(p) catch unreachable;
        try j.raw("{\"curve\":\"secp256k1\",\"point\":\"");
        try j.hex(&q.toUncompressedSec1());
        try j.raw("\"}");
    }

    fn scalar(j: Json, s: *const [32]u8) !void {
        try j.raw("{\"curve\":\"secp256k1\",\"scalar\":\"");
        try j.hex(s);
        try j.raw("\"}");
    }

    /// One value by pointer type: `*const Int`, `*const [33]u8` (point), `*const [32]u8`
    /// (scalar), `bool`.
    fn any(j: Json, v: anytype) !void {
        const P = @TypeOf(v);
        if (P == bool) {
            try j.raw(if (v) "true" else "false");
        } else switch (std.meta.Child(P)) {
            Int => try j.int(v),
            [33]u8 => try j.point(v),
            [32]u8 => try j.scalar(v),
            else => @compileError("Json.any: " ++ @typeName(P)),
        }
    }

    /// `{"name": value, ...}` from a tuple of `.{ name, value }` pairs.
    fn obj(j: Json, fields: anytype) !void {
        try j.w.writeByte('{');
        inline for (fields, 0..) |f, k| {
            if (k > 0) try j.w.writeByte(',');
            try j.w.print("\"{s}\":", .{f[0]});
            try j.any(f[1]);
        }
        try j.w.writeByte('}');
    }

    fn ints(j: Json, xs: []const Int) !void {
        try j.w.writeByte('[');
        for (xs, 0..) |*x, k| {
            if (k > 0) try j.w.writeByte(',');
            try j.int(x);
        }
        try j.w.writeByte(']');
    }

    // paillier-zk `NiProof { commitment, proof }` and the bare Πprm proof.

    fn prm(j: Json, p: *const pi_prm.Proof) !void {
        try j.raw("{\"commitment\":");
        try j.ints(&p.commitment);
        try j.raw(",\"zs\":");
        try j.ints(&p.zs);
        try j.raw("}");
    }

    fn mod(j: Json, p: *const pi_mod.Proof) !void {
        try j.raw("{\"commitment\":");
        try j.obj(.{.{ "w", &p.commitment.w }});
        try j.raw(",\"proof\":{\"points\":[");
        for (&p.points, 0..) |*x, k| {
            if (k > 0) try j.w.writeByte(',');
            try j.obj(.{ .{ "x", &x.x }, .{ "a", x.a }, .{ "b", x.b }, .{ "z", &x.z } });
        }
        try j.raw("]}}");
    }

    fn fac(j: Json, p: *const pi_fac.Proof) !void {
        const c = &p.commitment;
        try j.raw("{\"commitment\":");
        try j.obj(.{ .{ "p", &c.p }, .{ "q", &c.q }, .{ "a", &c.a }, .{ "b", &c.b }, .{ "t", &c.t } });
        try j.raw(",\"proof\":");
        try j.obj(.{ .{ "z1", &p.z1 }, .{ "z2", &p.z2 }, .{ "w1", &p.w1 }, .{ "w2", &p.w2 }, .{ "v", &p.v } });
        try j.raw("}");
    }

    fn encElg(j: Json, p: *const pi_enc_elg.Proof) !void {
        const c = &p.commitment;
        try j.raw("{\"commitment\":");
        try j.obj(.{ .{ "s", &c.s }, .{ "t", &c.t }, .{ "d", &c.d }, .{ "y", &c.y }, .{ "z", &c.z } });
        try j.raw(",\"proof\":");
        try j.obj(.{ .{ "z1", &p.z1 }, .{ "z2", &p.z2 }, .{ "z3", &p.z3 }, .{ "w", &p.w } });
        try j.raw("}");
    }

    fn elog(j: Json, p: *const pi_elog.Proof) !void {
        const c = &p.commitment;
        try j.raw("{\"commitment\":");
        try j.obj(.{ .{ "a", &c.a }, .{ "n", &c.n }, .{ "b", &c.b } });
        try j.raw(",\"proof\":");
        try j.obj(.{ .{ "z", &p.z }, .{ "u", &p.u } });
        try j.raw("}");
    }

    fn affG(j: Json, p: *const pi_aff_g.Proof) !void {
        const c = &p.commitment;
        try j.raw("{\"commitment\":");
        try j.obj(.{ .{ "a", &c.a }, .{ "b_x", &c.b_x }, .{ "b_y", &c.b_y }, .{ "e", &c.e }, .{ "s", &c.s }, .{ "f", &c.f }, .{ "t", &c.t } });
        try j.raw(",\"proof\":");
        try j.obj(.{ .{ "z1", &p.z1 }, .{ "z2", &p.z2 }, .{ "z3", &p.z3 }, .{ "z4", &p.z4 }, .{ "w", &p.w }, .{ "w_y", &p.w_y } });
        try j.raw("}");
    }
};

/// A run's JSON file: header fields, then `"transcript": [{seq, from, to, msg}, ...]`
/// (the oracle's `transcript_json`), then outputs written by the caller.
const Run = struct {
    aw: Writer.Allocating,
    seq: usize = 0,

    fn init(alloc: std.mem.Allocator, what: []const u8, eid: []const u8) !Run {
        var r: Run = .{ .aw = .init(alloc) };
        try r.aw.writer.print("{{\"generator\":\"modules/threshold_ecdsa src/cggmp24/zig_run_test.zig\",\"what\":\"{s}\",\"execution_id\":\"{s}\",\"transcript\":[", .{ what, eid });
        return r;
    }

    fn deinit(r: *Run) void {
        r.aw.deinit();
    }

    fn j(r: *Run) Json {
        return .{ .w = &r.aw.writer };
    }

    /// Opens one transcript entry; the caller writes `{"<Variant>": ...}` and calls `end`.
    fn msg(r: *Run, from: usize, to: ?usize) !Json {
        const w = &r.aw.writer;
        if (r.seq > 0) try w.writeByte(',');
        try w.print("{{\"seq\":{d},\"from\":{d},\"to\":", .{ r.seq, from });
        if (to) |t| try w.print("{d}", .{t}) else try w.writeAll("\"all\"");
        try w.writeAll(",\"msg\":");
        r.seq += 1;
        return r.j();
    }

    fn end(r: *Run) !void {
        try r.aw.writer.writeByte('}');
    }

    /// Closes the transcript array; the caller continues with `,"key": value` pairs.
    fn closeTranscript(r: *Run) !void {
        try r.aw.writer.writeByte(']');
    }

    fn finish(r: *Run) ![]const u8 {
        try r.aw.writer.writeByte('}');
        return r.aw.written();
    }
};

fn echoMsg(r: *Run, from: usize, hash: *const [32]u8) !void {
    const j = try r.msg(from, null);
    try j.raw("{\"ReliabilityCheck\":");
    try j.bytesArray(hash);
    try j.raw("}");
    try r.end();
}

fn commitmentMsg(r: *Run, from: usize, c: *const [32]u8) !void {
    const j = try r.msg(from, null);
    try j.raw("{\"Round1\":{\"commitment\":");
    try j.bytesArray(c);
    try j.raw("}}");
    try r.end();
}

// ── the runs ─────────────────────────────────────────────────────────────────────────

const Outputs = struct {
    aux: [n_parties]protocol.AuxInfo = undefined,
    shares: [n_parties]protocol.CoreKeyShare = undefined,
    aux_done: usize = 0,
    shares_done: usize = 0,

    fn deinit(o: *Outputs) void {
        for (o.aux[0..o.aux_done]) |*a| a.deinit();
        for (o.shares[0..o.shares_done]) |*s| s.deinit();
    }
};

fn runAux(alloc: std.mem.Allocator, root: std.json.Value, rnd: std.Random, out: *Outputs, file: *Run) !void {
    const n = n_parties;
    var parties: [n]aux_info.Party = undefined;
    var inited: usize = 0;
    defer for (parties[0..inited]) |*p| p.deinit();
    for (0..n) |i| {
        const pr = pt.primes(root, i);
        try aux_info.Party.init(alloc, @intCast(i), n, eid_aux, &pr, rnd, &parties[i]);
        inited += 1;
    }
    var r1: [n]aux_info.Round1 = undefined;
    for (&parties, 0..) |*p, i| {
        r1[i] = p.round1();
        try commitmentMsg(file, i, &r1[i].commitment);
    }
    var ec: [n]aux_info.Echo = undefined;
    for (&parties, 0..) |*p, i| {
        ec[i] = try p.echo(&r1);
        try echoMsg(file, i, &ec[i].hash);
    }
    var r2: [n]*const aux_info.Round2 = undefined;
    for (&parties, 0..) |*p, i| {
        r2[i] = try p.round2(&ec);
        const m = r2[i];
        const j = try file.msg(i, null);
        try j.raw("{\"Round2\":{");
        try j.raw("\"N\":");
        try j.int(&m.n);
        try j.raw(",\"hat_N\":");
        try j.int(&m.hat_n);
        try j.raw(",\"s\":");
        try j.int(&m.s);
        try j.raw(",\"t\":");
        try j.int(&m.t);
        try j.raw(",\"params_proof\":");
        try j.prm(&m.params_proof);
        try j.raw(",\"rho_bytes\":");
        try j.hexStr(&m.rho_bytes);
        try j.raw(",\"decommit\":");
        try j.hexStr(&m.decommit);
        try j.raw("}}");
        try file.end();
    }
    const r3 = try alloc.alloc(aux_info.Round3, n * n);
    defer alloc.free(r3);
    for (&parties, 0..) |*p, i| {
        var outs: [n]*aux_info.Round3 = undefined;
        for (&outs, 0..) |*o, k| o.* = &r3[i * n + k];
        try p.round3(&r2, rnd, &outs);
        for (0..n) |k| {
            if (k == i) continue;
            const m = &r3[i * n + k];
            const j = try file.msg(i, k);
            try j.raw("{\"Round3\":{\"mod_proof\":");
            try j.mod(&m.mod_proof);
            try j.raw(",\"fac_proof\":");
            try j.fac(&m.fac_proof);
            try j.raw("}}");
            try file.end();
        }
    }
    for (&parties, 0..) |*p, i| {
        var recv: [n]*const aux_info.Round3 = undefined;
        for (&recv, 0..) |*o, k| o.* = &r3[k * n + i];
        try p.finish(&recv, &out.aux[i]);
        out.aux_done += 1;
    }
    // every party holds the same public part
    for (out.aux[1..]) |*a| {
        for (a.n, a.pedersen, out.aux[0].n, out.aux[0].pedersen) |*x, *pp, *x0, *pp0| {
            try testing.expect(x.eql(x0));
            try testing.expect(pp.hat_n.eql(&pp0.hat_n) and pp.s.eql(&pp0.s) and pp.t.eql(&pp0.t));
        }
    }

    try file.closeTranscript();
    const j = file.j();
    try j.raw(",\"outputs\":[");
    for (&out.aux, 0..) |*a, i| {
        if (i > 0) try j.raw(",");
        try j.raw("{\"p\":");
        try j.int(&a.p);
        try j.raw(",\"q\":");
        try j.int(&a.q);
        try j.raw(",\"N\":");
        try j.ints(a.n);
        try j.raw(",\"pedersen_params\":[");
        for (a.pedersen, 0..) |*pp, k| {
            if (k > 0) try j.raw(",");
            try j.obj(.{ .{ "hat_N", &pp.hat_n }, .{ "s", &pp.s }, .{ "t", &pp.t } });
        }
        try j.raw("]}");
    }
    try j.raw("]");
}

fn runKeygen(alloc: std.mem.Allocator, eid: []const u8, mode: keygen.HdWallet, rnd: std.Random, out: *Outputs, file: *Run) !void {
    const n = n_parties;
    var parties: [n]keygen.Party = undefined;
    var inited: usize = 0;
    defer for (parties[0..inited]) |*p| p.deinit();
    for (0..n) |i| {
        try keygen.Party.initWith(alloc, @intCast(i), threshold, n, eid, .{ .hd_wallet = mode }, rnd, &parties[i]);
        inited += 1;
    }
    var r1: [n]keygen.Round1 = undefined;
    for (&parties, 0..) |*p, i| {
        r1[i] = p.round1();
        try commitmentMsg(file, i, &r1[i].commitment);
    }
    var ec: [n]keygen.Echo = undefined;
    for (&parties, 0..) |*p, i| {
        ec[i] = try p.echo(&r1);
        try echoMsg(file, i, &ec[i].hash);
    }
    var bro: [n]keygen.Round2Broad = undefined;
    var unis: [n][n]keygen.Round2Uni = undefined;
    for (&parties, 0..) |*p, i| {
        bro[i] = try p.round2(&ec, &unis[i]);
        const m = &bro[i];
        const j = try file.msg(i, null);
        try j.raw("{\"Round2Broad\":{\"rid\":");
        try j.hexStr(&m.rid);
        try j.raw(",\"F\":[");
        for (m.f, 0..) |*c, k| {
            if (k > 0) try j.raw(",");
            try j.point(c);
        }
        try j.raw("],\"sch_commit\":");
        try j.point(&m.sch_commit);
        // the hd-wallet build's `Option<HexOrBin>` field (serialised even when None)
        if (mode != .off) {
            try j.raw(",\"chain_code\":");
            if (m.chain_code) |*c| try j.hexStr(c) else try j.raw("null");
        }
        try j.raw(",\"decommit\":");
        try j.hexStr(&m.decommit);
        try j.raw("}}");
        try file.end();
        for (0..n) |k| {
            if (k == i) continue;
            const ju = try file.msg(i, k);
            try ju.raw("{\"Round2Uni\":");
            try ju.obj(.{.{ "sigma", &unis[i][k].sigma }});
            try ju.raw("}");
            try file.end();
        }
    }
    var r3: [n]keygen.Round3 = undefined;
    for (&parties, 0..) |*p, i| {
        var recv: [n]keygen.Round2Uni = undefined;
        for (&recv, 0..) |*u, k| u.* = unis[k][i];
        try p.round3(&bro, &recv, &r3[i]);
        const j = try file.msg(i, null);
        try j.raw("{\"Round3\":");
        try j.obj(.{.{ "sch_proof", &r3[i].sch_proof }});
        try j.raw("}");
        try file.end();
    }
    for (&parties, 0..) |*p, i| {
        try p.finish(&r3, &out.shares[i]);
        out.shares_done += 1;
    }
    for (out.shares[1..]) |*s| {
        try testing.expectEqualSlices(u8, &out.shares[0].shared_public_key, &s.shared_public_key);
        for (s.public_shares, out.shares[0].public_shares) |*a, *b| try testing.expectEqualSlices(u8, b, a);
    }

    try file.closeTranscript();
    const j = file.j();
    try j.raw(",\"outputs_secret_test_shares\":[");
    for (&out.shares, 0..) |*s, i| {
        if (i > 0) try j.raw(",");
        try j.w.print("{{\"curve\":\"secp256k1\",\"i\":{d},\"shared_public_key\":", .{s.i});
        try j.hexStr(&s.shared_public_key);
        try j.raw(",\"public_shares\":[");
        for (s.public_shares, 0..) |*x, k| {
            if (k > 0) try j.raw(",");
            try j.hexStr(x);
        }
        try j.raw("],\"vss_setup\":{\"I\":[");
        for (0..n) |k| {
            if (k > 0) try j.raw(",");
            try j.hexStr(&protocol.scalarFromU64(k + 1).toBytes(.big));
        }
        try j.w.print("],\"min_signers\":{d}}},\"x\":", .{s.t});
        try j.hexStr(&s.x);
        if (s.chain_code) |*c| {
            try j.raw(",\"chain_code\":");
            try j.hexStr(c);
        }
        try j.raw("}");
    }
    try j.raw("]");
}

/// Presigning (`data == null`: then partial signatures + `combine`) or full signing.
fn runSigning(
    alloc: std.mem.Allocator,
    signers: *const [threshold]u16,
    data: *const [32]u8,
    full: bool,
    eid: []const u8,
    options: signing.SignOptions,
    rnd: std.Random,
    out: *const Outputs,
    file: *Run,
) !signing.Signature {
    const t = threshold;
    var sg: [t]signing.Signer = undefined;
    var inited: usize = 0;
    defer for (sg[0..inited]) |*s| s.deinit();
    const r1a = try alloc.alloc(signing.Round1a, t);
    defer alloc.free(r1a);
    const r1b = try alloc.alloc(signing.Round1b, t * t);
    defer alloc.free(r1b);
    const r2 = try alloc.alloc(signing.Round2, t * t);
    defer alloc.free(r2);
    var r3: [t]signing.Round3 = undefined;

    for (0..t) |k| {
        var outs: [t]*signing.Round1b = undefined;
        for (&outs, 0..) |*o, m| o.* = &r1b[k * t + m];
        const s = signers[k];
        try signing.Signer.initWith(alloc, @intCast(k), signers, &out.shares[s], &out.aux[s], eid, if (full) data else null, options, rnd, &sg[k], &r1a[k], &outs);
        inited += 1;
        const m = &r1a[k];
        const j = try file.msg(k, null);
        try j.raw("{\"Round1a\":");
        try j.obj(.{ .{ "K", &m.k }, .{ "G", &m.g }, .{ "Y", &m.y }, .{ "A1", &m.a1 }, .{ "A2", &m.a2 }, .{ "B1", &m.b1 }, .{ "B2", &m.b2 } });
        try j.raw("}");
        try file.end();
        for (0..t) |to| {
            if (to == k) continue;
            const b = &r1b[k * t + to];
            const jb = try file.msg(k, to);
            try jb.raw("{\"Round1b\":{\"psi0\":");
            try jb.encElg(&b.psi0);
            try jb.raw(",\"psi1\":");
            try jb.encElg(&b.psi1);
            try jb.raw("}}");
            try file.end();
        }
    }
    var r1a_p: [t]*const signing.Round1a = undefined;
    for (&r1a_p, 0..) |*p, k| p.* = &r1a[k];
    var ec: [t]signing.Echo = undefined;
    for (&sg, 0..) |*s, k| {
        ec[k] = try s.echo(&r1a_p);
        try echoMsg(file, k, &ec[k].hash);
    }
    for (&sg, 0..) |*s, k| {
        var recv: [t]*const signing.Round1b = undefined;
        var outs: [t]*signing.Round2 = undefined;
        for (0..t) |m| {
            recv[m] = &r1b[m * t + k];
            outs[m] = &r2[k * t + m];
        }
        try s.round2(&recv, &ec, rnd, &outs);
        for (0..t) |to| {
            if (to == k) continue;
            const m = &r2[k * t + to];
            const j = try file.msg(k, to);
            try j.raw("{\"Round2\":{");
            try j.raw("\"Gamma\":");
            try j.point(&m.gamma);
            try j.raw(",\"D\":");
            try j.int(&m.d);
            try j.raw(",\"F\":");
            try j.int(&m.f);
            try j.raw(",\"hat_D\":");
            try j.int(&m.hat_d);
            try j.raw(",\"hat_F\":");
            try j.int(&m.hat_f);
            try j.raw(",\"tilde_psi\":");
            try j.elog(&m.tilde_psi);
            try j.raw(",\"psi_j\":");
            try j.affG(&m.psi);
            try j.raw(",\"hat_psi_j\":");
            try j.affG(&m.hat_psi);
            try j.raw("}}");
            try file.end();
        }
    }
    for (&sg, 0..) |*s, k| {
        var recv: [t]*const signing.Round2 = undefined;
        for (&recv, 0..) |*p, m| p.* = &r2[m * t + k];
        try s.round3(&recv, rnd, &r3[k]);
        const m = &r3[k];
        const j = try file.msg(k, null);
        try j.raw("{\"Round3\":{");
        try j.raw("\"delta\":");
        try j.scalar(&m.delta);
        try j.raw(",\"S\":");
        try j.point(&m.s);
        try j.raw(",\"Delta\":");
        try j.point(&m.big_delta);
        try j.raw(",\"psi_prime\":");
        try j.elog(&m.psi_prime);
        try j.raw("}}");
        try file.end();
    }
    var r3_p: [t]*const signing.Round3 = undefined;
    for (&r3_p, 0..) |*p, k| p.* = &r3[k];
    var presig: [t]signing.Presignature = undefined;
    var public: [t]signing.PresignaturePublicData = undefined;
    var presigned: usize = 0;
    defer for (public[0..presigned]) |*p| p.deinit();
    defer if (!full) for (presig[0..presigned]) |*p| p.wipe();
    for (&sg, 0..) |*s, k| {
        try s.presign(&r3_p, if (full) null else &presig[k], &public[k]);
        presigned += 1;
    }
    for (public[1..]) |*p| {
        try testing.expectEqualSlices(u8, &public[0].gamma, &p.gamma);
        for (p.commitments, public[0].commitments) |a, b| {
            try testing.expectEqualSlices(u8, &b.tilde_delta, &a.tilde_delta);
            try testing.expectEqualSlices(u8, &b.tilde_s, &a.tilde_s);
        }
    }

    var sig: signing.Signature = undefined;
    var partials: [t][32]u8 = undefined;
    if (full) {
        var r4: [t]signing.Round4 = undefined;
        for (&sg, 0..) |*s, k| {
            try s.round4(&r4[k]);
            const j = try file.msg(k, null);
            try j.raw("{\"Round4\":{\"partial_sig\":");
            try j.obj(.{.{ "sigma", &r4[k].sigma }});
            try j.raw("}}");
            try file.end();
        }
        for (&sg, 0..) |*s, k| {
            const got = try s.finishSign(&r4, &public[k]);
            if (k == 0) sig = got else try testing.expect(std.meta.eql(sig, got));
        }
    } else {
        for (&presig, &partials) |*p, *o| try signing.issuePartialSignature(p, data, o);
        sig = signing.combine(&partials, &public[0], data, null) orelse return error.TestUnexpectedResult;
    }
    var derived: ?hd.DerivedShift = null;
    if (options.derivation_path) |p| {
        derived = try hd.deriveShift(&out.shares[0].extendedPublicKey().?, p);
        try testing.expectEqualSlices(u8, &derived.?.child.public_key, &sg[0].pk);
        try testing.expect(signing.verify(&derived.?.child.public_key, data, &sig));
        try testing.expect(!signing.verify(&out.shares[0].shared_public_key, data, &sig));
    } else try testing.expect(signing.verify(&out.shares[0].shared_public_key, data, &sig));

    try file.closeTranscript();
    const j = file.j();
    if (derived) |dv| {
        try j.raw(",\"derivation_path\":[");
        for (options.derivation_path.?, 0..) |x, k| {
            if (k > 0) try j.raw(",");
            try j.w.print("{d}", .{x});
        }
        try j.raw("],\"child_public_key\":");
        try j.hexStr(&dv.child.public_key);
        try j.raw(",\"additive_shift\":");
        try j.hexStr(&dv.shift);
    }
    try j.raw(",\"signers_keygen_indices\":[");
    for (signers, 0..) |s, k| {
        if (k > 0) try j.raw(",");
        try j.w.print("{d}", .{s});
    }
    try j.raw("],\"data_to_sign_scalar\":");
    try j.hexStr(data);
    try j.raw(",\"presignature_public_data_serde\":{\"Gamma\":");
    try j.point(&public[0].gamma);
    try j.raw(",\"commitments\":[");
    for (public[0].commitments, 0..) |*c, k| {
        if (k > 0) try j.raw(",");
        try j.obj(.{ .{ "tilde_Delta", &c.tilde_delta }, .{ "tilde_S", &c.tilde_s } });
    }
    try j.raw("]}");
    if (!full) {
        try j.raw(",\"partial_signatures\":[");
        for (&partials, 0..) |*p, k| {
            if (k > 0) try j.raw(",");
            try j.hexStr(p);
        }
        try j.raw("]");
    }
    try j.raw(",\"signature\":{\"r\":");
    try j.hexStr(&sig.r);
    try j.raw(",\"s\":");
    try j.hexStr(&sig.s);
    try j.raw("}");
    return sig;
}

fn writeOut(dir: ?std.Io.Dir, name: []const u8, data: []const u8) !void {
    // Parses as JSON either way: the writer is exercised in every run.
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, data, .{});
    parsed.deinit();
    if (dir) |d| try d.writeFile(testing.io, .{ .sub_path = name, .data = data });
}

test "cggmp24 zig-only run: aux info, keygen, presign, sign (crate serde transcripts for the oracle's reverse mode)" {
    const alloc = testing.allocator;
    var d = try pt.Data.load(alloc);
    defer d.deinit();
    const root = d.root();

    var dir: ?std.Io.Dir = null;
    defer if (dir) |x| x.close(testing.io);
    if (testkit.getEnv("CGGMP24_ZIG_TRANSCRIPT")) |path| {
        dir = try std.Io.Dir.cwd().openDir(testing.io, path, .{});
    }

    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();
    var out: Outputs = .{};
    defer out.deinit();

    // DataToSign::digest(MESSAGE): SHA-256 reduced mod q — the oracle's value
    var data: [32]u8 = undefined;
    {
        var wide: [64]u8 = @splat(0);
        Sha256.hash(message, wide[32..], .{});
        data = Secp256k1.scalar.reduce64(wide, .big);
        try testing.expectEqualSlices(u8, &pt.hex32(tv.str(root, &.{ "sign", "data_to_sign" })), &data);
    }

    {
        var f = try Run.init(alloc, "aux info generation, n = 3 (Zig parties)", eid_aux);
        defer f.deinit();
        try runAux(alloc, root, rnd, &out, &f);
        try writeOut(dir, "zig_aux_info.json", try f.finish());
    }
    {
        var f = try Run.init(alloc, "threshold keygen, n = 3, t = 2 (Zig parties)", eid_keygen);
        defer f.deinit();
        try runKeygen(alloc, eid_keygen, .off, rnd, &out, &f);
        try writeOut(dir, "zig_keygen.json", try f.finish());
    }
    {
        var f = try Run.init(alloc, "presigning with signers [0, 2], partial signatures, combine (Zig parties)", eid_presign);
        defer f.deinit();
        _ = try runSigning(alloc, &presign_signers, &data, false, eid_presign, .{}, rnd, &out, &f);
        try writeOut(dir, "zig_presign.json", try f.finish());
    }
    {
        var f = try Run.init(alloc, "full 4-round signing with signers [1, 2] (Zig parties)", eid_sign);
        defer f.deinit();
        _ = try runSigning(alloc, &sign_signers, &data, true, eid_sign, .{}, rnd, &out, &f);
        try writeOut(dir, "zig_sign.json", try f.finish());
    }
}

// ── hd wallet (P5) ───────────────────────────────────────────────────────────────────

const eid_hd_keygen = "zig-libs threshold_ecdsa cggmp24 zig run: hd keygen";
const eid_hd_off_keygen = "zig-libs threshold_ecdsa cggmp24 zig run: hd-off keygen";
const eid_hd_presign = "zig-libs threshold_ecdsa cggmp24 zig run: hd presign";
const eid_hd_sign = "zig-libs threshold_ecdsa cggmp24 zig run: hd sign";
/// The oracle's `PATH_PRESIGN` / `PATH_SIGN` (`tools/cggmp24/src/hd.rs`).
const hd_path_presign = [_]u32{7};
const hd_path_sign = [_]u32{ 1, 999, 0x7fff_ffff };

test "cggmp24 zig-only hd run: keygen with chain code (and feature-on hd off), presign and sign with derivation paths (for the oracle's hd-reverse mode)" {
    const alloc = testing.allocator;
    var d = try pt.Data.load(alloc);
    defer d.deinit();
    const root = d.root();

    var dir: ?std.Io.Dir = null;
    defer if (dir) |x| x.close(testing.io);
    if (testkit.getEnv("CGGMP24_ZIG_TRANSCRIPT")) |path| {
        dir = try std.Io.Dir.cwd().openDir(testing.io, path, .{});
    }

    var prng = std.Random.DefaultPrng.init(seed + 0x4844);
    const rnd = prng.random();
    // the crate's aux info (`protocols.json`): the hd-wallet feature does not touch aux info,
    // and `hd-reverse` builds the crate's key shares from it
    var out: Outputs = .{};
    defer out.deinit();
    for (0..n_parties) |i| {
        try pt.auxInfo(alloc, root, i, &out.aux[i]);
        out.aux_done += 1;
    }
    var data: [32]u8 = undefined;
    {
        var wide: [64]u8 = @splat(0);
        Sha256.hash(message, wide[32..], .{});
        data = Secp256k1.scalar.reduce64(wide, .big);
    }

    {
        // HdWallet.off_with_field: a separate key set, only for the transcript
        var off: Outputs = .{};
        defer off.deinit();
        var f = try Run.init(alloc, "threshold keygen, hd-wallet feature on, hd off: chain_code None (Zig parties)", eid_hd_off_keygen);
        defer f.deinit();
        try runKeygen(alloc, eid_hd_off_keygen, .off_with_field, rnd, &off, &f);
        for (&off.shares) |*s| try testing.expect(s.chain_code == null);
        try writeOut(dir, "zig_hd_off_keygen.json", try f.finish());
    }
    {
        var f = try Run.init(alloc, "threshold keygen with chain code, n = 3, t = 2 (Zig parties)", eid_hd_keygen);
        defer f.deinit();
        try runKeygen(alloc, eid_hd_keygen, .on, rnd, &out, &f);
        for (&out.shares) |*s| try testing.expectEqualSlices(u8, &out.shares[0].chain_code.?, &s.chain_code.?);
        try writeOut(dir, "zig_hd_keygen.json", try f.finish());
    }
    {
        var f = try Run.init(alloc, "hd presigning with signers [0, 2], path [7], partial signatures, combine (Zig parties)", eid_hd_presign);
        defer f.deinit();
        _ = try runSigning(alloc, &presign_signers, &data, false, eid_hd_presign, .{ .derivation_path = &hd_path_presign }, rnd, &out, &f);
        try writeOut(dir, "zig_hd_presign.json", try f.finish());
    }
    {
        var f = try Run.init(alloc, "hd full signing with signers [1, 2], path [1, 999, 2^31-1] (Zig parties)", eid_hd_sign);
        defer f.deinit();
        _ = try runSigning(alloc, &sign_signers, &data, true, eid_hd_sign, .{ .derivation_path = &hd_path_sign }, rnd, &out, &f);
        try writeOut(dir, "zig_hd_sign.json", try f.finish());
    }
}
