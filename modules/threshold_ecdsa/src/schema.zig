// SPDX-License-Identifier: MIT

//! The field layout of every cggmp24 value that crosses a wire, written once and walked
//! by both codecs: the strict binary one (`codec.zig`) and the crate's serde JSON
//! (`interop.zig`). Field order and names are the crate's struct fields (cggmp24 0.7.0
//! `signing.rs` `msg`, `key_refresh/aux_only.rs`, cggmp24-keygen `threshold.rs`,
//! paillier-zk `NiProof { commitment, proof }`, key-share's `CoreKeyShare` serde, the
//! crate's `DirtyAuxInfo`), so both codecs list fields in the same order.
//!
//! A visitor `v` implements the methods called below; `name` is the serde field name, or
//! null for a list element or a newtype body. Integer fields carry a `Class`: the fixed
//! binary width and the bound the crate's verifiers apply (`params` defaults: ℓ = 256,
//! ε = 512, ℓ′ = 1280, moduli of at most 3072 bits), so a value that does not fit would be
//! refused by the verifier anyway.

const std = @import("std");
const num = @import("num.zig");
const params = @import("params.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const keygen = @import("keygen.zig");
const signing = @import("signing.zig");
const pi_enc_elg = @import("pi_enc_elg.zig");
const pi_elog = @import("pi_elog.zig");
const pi_aff_g = @import("pi_aff_g.zig");
const pi_mod = @import("pi_mod.zig");
const pi_fac = @import("pi_fac.zig");
const pi_prm = @import("pi_prm.zig");
const Int = num.Int;

/// Bytes of a residue mod `N` or `N̂` (both below 2^3072).
pub const res_len = params.modulus_bits_max / 8;
/// Bytes of a Paillier ciphertext, `< N² < 2^6144`.
pub const ct_len = 2 * res_len;
/// Bytes of a secret prime (1536 bits).
pub const prime_len = params.prime_bits / 8;
const le = params.ell + params.epsilon; // 768

/// An integer field: `bytes` of big-endian magnitude, a leading sign octet when `signed`,
/// and, where the verifier's bound is a power of two, `|x| ≤ 2^max_log2`.
pub const Class = struct {
    bytes: usize,
    signed: bool = false,
    max_log2: ?usize = null,

    pub fn encodedLen(comptime c: Class) usize {
        return c.bytes + @intFromBool(c.signed);
    }
};

/// `0 ≤ x < N²`.
pub const ct: Class = .{ .bytes = ct_len };
/// `0 ≤ x < N` or `< N̂`.
pub const res: Class = .{ .bytes = res_len };
/// A 1536-bit secret prime (`isSecretPrimeSize` is checked by the decoders).
pub const prime: Class = .{ .bytes = prime_len };
/// Πenc-elg / Πaff-g `z1`: `|z1| ≤ 2^(ℓ+ε−1)` (`is_in_half_pm(2^(ℓ+ε))`).
pub const z_le: Class = .{ .bytes = le / 8, .signed = true, .max_log2 = le - 1 };
/// Πaff-g `z2`: `|z2| ≤ 2^(ℓ′+ε−1)`.
pub const z_lpe: Class = .{ .bytes = (params.ell_prime + params.epsilon) / 8, .signed = true, .max_log2 = params.ell_prime + params.epsilon - 1 };
/// Πenc-elg `z3`, Πaff-g `z3`/`z4`, Πfac `w1`/`w2`: `|x| ≤ 2^(ℓ+ε)·N̂ < 2^3840`.
pub const z_hat: Class = .{ .bytes = (le + params.modulus_bits_max) / 8, .signed = true };
/// Πfac `z1`/`z2`: `|z| ≤ 2^(ℓ+ε−1)·√N < 2^2303`.
pub const z_root: Class = .{ .bytes = (le + params.modulus_bits_max / 2) / 8, .signed = true };
/// Πfac `v`: `|v| ≤ 2^(ℓ+ε)·N·N̂ < 2^6912`.
pub const z_nn: Class = .{ .bytes = (le + 2 * params.modulus_bits_max) / 8, .signed = true };

pub const PointOpts = struct {
    /// The crate's `NonZero<Point>`: the identity is refused.
    nonzero: bool = false,
    /// JSON only: generic-ec's `Compact` (a bare compressed hex string, key-share fields)
    /// instead of `{"curve", "point"}` with uncompressed SEC1.
    compact: bool = false,
};

pub const ScalarOpts = struct {
    nonzero: bool = false,
    /// JSON only: a bare hex string instead of `{"curve", "scalar"}`.
    compact: bool = false,
};

/// How 32 raw bytes appear in JSON: a hex string (`KappaBytes`, `HexOrBin`) or an array of
/// numbers (a `digest::Output`).
pub const BytesStyle = enum { hex, array };

pub const max_parties: usize = protocol.max_parties;
pub const point_len = 33;
pub const scalar_len = 32;

// ── proofs ───────────────────────────────────────────────────────────────────────────

fn encElg(v: anytype, p: *pi_enc_elg.Proof) !void {
    try v.begin("commitment");
    try v.int(&p.commitment.s, res, "s");
    try v.int(&p.commitment.t, res, "t");
    try v.int(&p.commitment.d, ct, "d");
    try v.point(&p.commitment.y, .{}, "y");
    try v.point(&p.commitment.z, .{}, "z");
    try v.end();
    try v.begin("proof");
    try v.int(&p.z1, z_le, "z1");
    try v.int(&p.z2, res, "z2");
    try v.int(&p.z3, z_hat, "z3");
    try v.scalar(&p.w, .{}, "w");
    try v.end();
}

fn elog(v: anytype, p: *pi_elog.Proof) !void {
    try v.begin("commitment");
    try v.point(&p.commitment.a, .{}, "a");
    try v.point(&p.commitment.n, .{}, "n");
    try v.point(&p.commitment.b, .{}, "b");
    try v.end();
    try v.begin("proof");
    try v.scalar(&p.z, .{}, "z");
    try v.scalar(&p.u, .{}, "u");
    try v.end();
}

fn affG(v: anytype, p: *pi_aff_g.Proof) !void {
    const c = &p.commitment;
    try v.begin("commitment");
    try v.int(&c.a, ct, "a");
    try v.point(&c.b_x, .{}, "b_x");
    try v.int(&c.b_y, ct, "b_y");
    try v.int(&c.e, res, "e");
    try v.int(&c.s, res, "s");
    try v.int(&c.f, res, "f");
    try v.int(&c.t, res, "t");
    try v.end();
    try v.begin("proof");
    try v.int(&p.z1, z_le, "z1");
    try v.int(&p.z2, z_lpe, "z2");
    try v.int(&p.z3, z_hat, "z3");
    try v.int(&p.z4, z_hat, "z4");
    try v.int(&p.w, res, "w");
    try v.int(&p.w_y, res, "w_y");
    try v.end();
}

fn modProof(v: anytype, p: *pi_mod.Proof) !void {
    try v.begin("commitment");
    try v.int(&p.commitment.w, res, "w");
    try v.end();
    try v.begin("proof");
    try v.fixedList("points", params.m);
    for (&p.points) |*pt| {
        try v.begin(null);
        try v.int(&pt.x, res, "x");
        try v.boolean(&pt.a, "a");
        try v.boolean(&pt.b, "b");
        try v.int(&pt.z, res, "z");
        try v.end();
    }
    try v.endList();
    try v.end();
}

fn facProof(v: anytype, p: *pi_fac.Proof) !void {
    const c = &p.commitment;
    try v.begin("commitment");
    try v.int(&c.p, res, "p");
    try v.int(&c.q, res, "q");
    try v.int(&c.a, res, "a");
    try v.int(&c.b, res, "b");
    try v.int(&c.t, res, "t");
    try v.end();
    try v.begin("proof");
    try v.int(&p.z1, z_root, "z1");
    try v.int(&p.z2, z_root, "z2");
    try v.int(&p.w1, z_hat, "w1");
    try v.int(&p.w2, z_hat, "w2");
    try v.int(&p.v, z_nn, "v");
    try v.end();
}

fn prmProof(v: anytype, p: *pi_prm.Proof) !void {
    try v.fixedList("commitment", params.m);
    for (&p.commitment) |*a| try v.int(a, res, null);
    try v.endList();
    try v.fixedList("zs", params.m);
    for (&p.zs) |*z| try v.int(z, res, null);
    try v.endList();
}

// ── messages and outputs ─────────────────────────────────────────────────────────────

/// The serde variant name of a message type (`{"<variant>": body}`), null for a type that
/// is not a protocol message.
pub fn variant(comptime T: type) ?[]const u8 {
    return switch (T) {
        aux_info.Round1, keygen.Round1 => "Round1",
        aux_info.Echo, keygen.Echo, signing.Echo => "ReliabilityCheck",
        aux_info.Round2, signing.Round2 => "Round2",
        aux_info.Round3, keygen.Round3, signing.Round3 => "Round3",
        keygen.Round2Broad => "Round2Broad",
        keygen.Round2Uni => "Round2Uni",
        signing.Round1a => "Round1a",
        signing.Round1b => "Round1b",
        signing.Round4 => "Round4",
        else => null,
    };
}

/// Whether `T` holds a secret: encoded only through the codecs' `*Secret` functions.
pub fn isSecret(comptime T: type) bool {
    return T == protocol.CoreKeyShare or T == protocol.AuxInfo or T == aux_info.Primes;
}

/// Walks `x`'s fields in the crate's order. `hd` is the keygen shape (only
/// `keygen.Round2Broad` looks at it: `.off` has no `chain_code` field in JSON).
pub fn visit(v: anytype, comptime T: type, x: *T, hd: keygen.HdWallet) !void {
    switch (T) {
        aux_info.Round1, keygen.Round1 => try v.bytes32(&x.commitment, .array, "commitment"),
        aux_info.Echo, keygen.Echo, signing.Echo => try v.bytes32(&x.hash, .array, null),
        aux_info.Round2 => {
            try v.int(&x.n, res, "N");
            try v.int(&x.hat_n, res, "hat_N");
            try v.int(&x.s, res, "s");
            try v.int(&x.t, res, "t");
            try v.begin("params_proof");
            try prmProof(v, &x.params_proof);
            try v.end();
            try v.bytes32(&x.rho_bytes, .hex, "rho_bytes");
            try v.bytes32(&x.decommit, .hex, "decommit");
        },
        aux_info.Round3 => {
            try v.begin("mod_proof");
            try modProof(v, &x.mod_proof);
            try v.end();
            try v.begin("fac_proof");
            try facProof(v, &x.fac_proof);
            try v.end();
        },
        keygen.Round2Broad => {
            try v.bytes32(&x.rid, .hex, "rid");
            const f = try v.list([33]u8, &x.f, "F", 2, max_parties, point_len);
            for (f) |*p| try v.point(p, .{}, null);
            try v.endList();
            try v.point(&x.sch_commit, .{}, "sch_commit");
            try v.optBytes32(&x.chain_code, "chain_code", hd != .off);
            try v.bytes32(&x.decommit, .hex, "decommit");
        },
        keygen.Round2Uni => try v.scalar(&x.sigma, .{}, "sigma"),
        keygen.Round3 => try v.scalar(&x.sch_proof, .{}, "sch_proof"),
        signing.Round1a => {
            try v.int(&x.k, ct, "K");
            try v.int(&x.g, ct, "G");
            try v.point(&x.y, .{}, "Y");
            try v.point(&x.a1, .{}, "A1");
            try v.point(&x.a2, .{}, "A2");
            try v.point(&x.b1, .{}, "B1");
            try v.point(&x.b2, .{}, "B2");
        },
        signing.Round1b => {
            try v.begin("psi0");
            try encElg(v, &x.psi0);
            try v.end();
            try v.begin("psi1");
            try encElg(v, &x.psi1);
            try v.end();
        },
        signing.Round2 => {
            try v.point(&x.gamma, .{}, "Gamma");
            try v.int(&x.d, ct, "D");
            try v.int(&x.f, ct, "F");
            try v.int(&x.hat_d, ct, "hat_D");
            try v.int(&x.hat_f, ct, "hat_F");
            try v.begin("tilde_psi");
            try elog(v, &x.tilde_psi);
            try v.end();
            try v.begin("psi_j");
            try affG(v, &x.psi);
            try v.end();
            try v.begin("hat_psi_j");
            try affG(v, &x.hat_psi);
            try v.end();
        },
        signing.Round3 => {
            try v.scalar(&x.delta, .{}, "delta");
            try v.point(&x.s, .{}, "S");
            try v.point(&x.big_delta, .{}, "Delta");
            try v.begin("psi_prime");
            try elog(v, &x.psi_prime);
            try v.end();
        },
        signing.Round4 => {
            try v.begin("partial_sig");
            try v.scalar(&x.sigma, .{}, "sigma");
            try v.end();
        },
        signing.PresignaturePublicData => {
            try v.point(&x.gamma, .{ .nonzero = true }, "Gamma");
            const cs = try v.list(signing.PresignatureCommitment, &x.commitments, "commitments", 2, max_parties, 2 * point_len);
            for (cs) |*c| {
                try v.begin(null);
                try v.point(&c.tilde_delta, .{}, "tilde_Delta");
                try v.point(&c.tilde_s, .{}, "tilde_S");
                try v.end();
            }
            try v.endList();
        },
        protocol.CoreKeyShare => {
            // key-share's serde_fix::CoreKeyShare order; `I` is always 1..n here
            try v.curve();
            try v.uint16(&x.i, "i");
            try v.point(&x.shared_public_key, .{ .nonzero = true, .compact = true }, "shared_public_key");
            const shares = try v.list([33]u8, &x.public_shares, "public_shares", 2, max_parties, point_len);
            for (shares) |*p| try v.point(p, .{ .nonzero = true, .compact = true }, null);
            try v.endList();
            try v.begin("vss_setup");
            try v.uint16(&x.t, "min_signers");
            try v.shareIndices("I", shares.len);
            try v.end();
            try v.optBytes32(&x.chain_code, "chain_code", false);
            try v.scalar(&x.x, .{ .nonzero = true, .compact = true }, "x");
        },
        protocol.AuxInfo => {
            try v.int(&x.p, prime, "p");
            try v.int(&x.q, prime, "q");
            try auxPublic(v, x);
        },
        aux_info.Primes => {
            // not a crate serde type (`PregeneratedPrimes` has no serde): binary only
            try v.int(&x.p, prime, "p");
            try v.int(&x.q, prime, "q");
            try v.int(&x.hat_p, prime, "hat_p");
            try v.int(&x.hat_q, prime, "hat_q");
        },
        else => @compileError("cggmp24 schema: no layout for " ++ @typeName(T)),
    }
}

/// The public part of `AuxInfo` (every `N_j` and `(N̂_j, s_j, t_j)`).
pub fn auxPublic(v: anytype, x: anytype) !void {
    const ns = try v.list(Int, &x.n, "N", 2, max_parties, res.encodedLen());
    for (ns) |*n| try v.int(n, res, null);
    try v.endList();
    const ps = try v.list(protocol.PedersenParams, &x.pedersen, "pedersen_params", 2, max_parties, 3 * res.encodedLen());
    for (ps) |*p| {
        try v.begin(null);
        try v.int(&p.hat_n, res, "hat_N");
        try v.int(&p.s, res, "s");
        try v.int(&p.t, res, "t");
        // the crate's optional precomputations, serialised as null; ignored when read
        try v.ignored("multiexp");
        try v.ignored("crt");
        try v.end();
    }
    try v.endList();
    if (ns.len != ps.len) return error.Malformed;
}

/// The public part of `CoreKeyShare`: everything but `i` and `x`.
pub fn keyInfo(v: anytype, x: anytype) !void {
    try v.curve();
    try v.point(&x.shared_public_key, .{ .nonzero = true, .compact = true }, "shared_public_key");
    const shares = try v.list([33]u8, &x.public_shares, "public_shares", 2, max_parties, point_len);
    for (shares) |*p| try v.point(p, .{ .nonzero = true, .compact = true }, null);
    try v.endList();
    try v.begin("vss_setup");
    try v.uint16(&x.t, "min_signers");
    try v.shareIndices("I", shares.len);
    try v.end();
    try v.optBytes32(&x.chain_code, "chain_code", false);
}

/// Frees the slices `visit` allocated into a decoded `x` (empty slices are no-ops) after
/// a failed decode; secrets are the caller's to wipe first.
pub fn releaseSlices(comptime T: type, allocator: std.mem.Allocator, x: *T) void {
    if (@hasField(T, "f")) {
        if (@TypeOf(x.f) == []const [33]u8) allocator.free(x.f);
    }
    if (@hasField(T, "public_shares")) allocator.free(x.public_shares);
    if (@hasField(T, "commitments")) {
        if (@TypeOf(x.commitments) == []signing.PresignatureCommitment or @TypeOf(x.commitments) == []const [33]u8) allocator.free(x.commitments);
    }
    if (@hasField(T, "pedersen")) {
        if (@TypeOf(x.pedersen) == []protocol.PedersenParams) {
            allocator.free(x.n);
            allocator.free(x.pedersen);
        }
    }
}

/// Sets every slice `visit` may allocate to empty, so `releaseSlices` is safe at any point.
pub fn clearSlices(comptime T: type, x: *T) void {
    if (@hasField(T, "f")) {
        if (@TypeOf(x.f) == []const [33]u8) x.f = &.{};
    }
    if (@hasField(T, "public_shares")) x.public_shares = &.{};
    if (@hasField(T, "commitments")) {
        if (@TypeOf(x.commitments) == []signing.PresignatureCommitment or @TypeOf(x.commitments) == []const [33]u8) x.commitments = &.{};
    }
    if (@hasField(T, "pedersen")) {
        if (@TypeOf(x.pedersen) == []protocol.PedersenParams) {
            x.n = &.{};
            x.pedersen = &.{};
        }
    }
}
