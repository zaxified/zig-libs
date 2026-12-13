// SPDX-License-Identifier: MIT

//! This module's own wire format: a strict, versioned binary codec for every protocol
//! message, the key share, the aux info, the presignature public data and the primes.
//!
//! ```text
//! value   = version (u8, 1) ‖ kind (u8, `Kind`) ‖ fields
//! fields  = the crate's struct fields in declaration order (`schema.zig`)
//! integer = fixed width, big-endian; a signed field has a sign octet first (0 = ≥ 0,
//!           1 = < 0; a negative zero is refused). Widths from the bounds the crate's
//!           verifiers apply: residues mod N or N̂ 384 bytes, ciphertexts 768, primes
//!           192, proof responses per `schema.Class`
//! point   = 33 bytes, compressed SEC1; the identity is 33 zero bytes (generic-ec's
//!           encoding) and refused where the crate's type is `NonZero<Point>`
//! scalar  = 32 bytes big-endian, canonical (< q)
//! bool    = one octet, 0 or 1
//! list    = u16 count, then the elements (counts bounded by `protocol.max_parties`)
//! option  = one octet, 0 (none) or 1 followed by the value
//! ```
//!
//! Decoders check the length against the kind's bound before anything else, check that
//! the count of every list fits the bytes that remain before they allocate, refuse
//! trailing bytes, a wrong version or kind, an integer wider than its field or above its
//! power-of-two bound, a non-canonical scalar, a point off the curve, a bool other than
//! 0/1. They do not verify proofs or check a value against a peer's modulus: that is the
//! protocol's job (it does, on receipt). `KeyInfo`, `PublicAuxInfo` and
//! `PresignaturePublicData` are validated after parsing (their `validate` functions). The
//! encoders refuse whatever the decoders would. The largest encoding of each kind is
//! `maxLen(T)` (the `max_*` constants below).
//!
//! The secret types — `protocol.CoreKeyShare` (x), `protocol.AuxInfo` (p, q) and
//! `aux_info.Primes` — go only through `encodeSecret` / `decodeSecret`; `encode` refuses
//! them at compile time. Their public parts have their own kinds: `KeyInfo` and
//! `PublicAuxInfo`. `keygen.Round2Uni` (σ_ij) is a message and goes through `encode`, but it
//! is a secret share: send it only over a private channel and wipe the bytes. So is
//! `reshare.DealtShare` (s_ij).
//!
//! The three kinds from 0x51 on are messages of our own key-maintenance protocols (the
//! crates have none of them); their fields are listed at `maintenance` below.
//!
//! Byte-level pieces are std (`std.mem.readInt`/`writeInt`); no sibling module has a
//! fixed-width bignum codec (`keycodec` is DER/PEM key files, `cbor`/`protobuf` are
//! self-describing formats).

const std = @import("std");
const num = @import("num.zig");
const common = @import("common.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const keygen = @import("keygen.zig");
const signing = @import("signing.zig");
const confirmation = @import("confirmation.zig");
const feldman = @import("reshare_feldman.zig");
const schema = @import("schema.zig");
const burn = @import("burn.zig");
const Int = num.Int;
const Allocator = std.mem.Allocator;

pub const version: u8 = 1;

/// The second octet of every encoding.
pub const Kind = enum(u8) {
    aux_round1 = 0x01,
    aux_echo = 0x02,
    aux_round2 = 0x03,
    aux_round3 = 0x04,
    keygen_round1 = 0x11,
    keygen_echo = 0x12,
    keygen_round2_broad = 0x13,
    keygen_round2_uni = 0x14,
    keygen_round3 = 0x15,
    signing_round1a = 0x21,
    signing_round1b = 0x22,
    signing_echo = 0x23,
    signing_round2 = 0x24,
    signing_round3 = 0x25,
    signing_round4 = 0x26,
    presignature_public_data = 0x31,
    key_info = 0x32,
    public_aux_info = 0x33,
    core_key_share_secret = 0x41,
    aux_info_secret = 0x42,
    primes_secret = 0x43,
    /// `refresh.Confirmation` = `reshare.Confirmation`.
    confirmation = 0x51,
    reshare_dealing = 0x52,
    reshare_dealt_share = 0x53,
};

/// The public part of a `CoreKeyShare` (the crate's `KeyInfo`): what every party of the
/// key knows. `of` gives a VIEW of a key share (borrowed slices: never `deinit` it);
/// `decode` gives an owned one (`deinit`).
pub const KeyInfo = struct {
    allocator: Allocator,
    t: u16,
    shared_public_key: [33]u8,
    public_shares: [][33]u8,
    chain_code: ?[32]u8 = null,

    pub fn of(share: *const protocol.CoreKeyShare) KeyInfo {
        return .{ .allocator = share.allocator, .t = share.t, .shared_public_key = share.shared_public_key, .public_shares = share.public_shares, .chain_code = share.chain_code };
    }

    /// `CoreKeyShare.validate` without the secret part (the crate's
    /// `validate_vss_key_info`): `2 ≤ t ≤ n ≤ max_parties`, the key and every share a
    /// non-identity point, the key equal to the first t shares interpolated at 0 and the
    /// other n − t shares on the same polynomial (`t·(n − t + 1)` public point
    /// multiplications). `decode` runs it.
    pub fn validate(self: *const KeyInfo) error{InvalidValue}!void {
        const n = self.public_shares.len;
        const t: usize = self.t;
        if (n < 2 or n > protocol.max_parties or t < 2 or t > n) return error.InvalidValue;
        var ys: [protocol.max_parties]common.Secp256k1 = undefined;
        for (self.public_shares, ys[0..n]) |*b, *y| {
            y.* = protocol.point(b) catch return error.InvalidValue;
            if (common.isIdentity(y.*)) return error.InvalidValue;
        }
        const pk = protocol.point(&self.shared_public_key) catch return error.InvalidValue;
        if (common.isIdentity(pk)) return error.InvalidValue;
        var xs: [protocol.max_parties]common.Fq = undefined;
        for (xs[0..t], 0..) |*xk, k| xk.* = protocol.scalarFromU64(k + 1);
        const at0 = protocol.interpolate(ys[0..t], xs[0..t], common.Fq.zero) orelse return error.InvalidValue;
        if (!common.pointEql(at0, pk)) return error.InvalidValue;
        for (t..n) |m| {
            const ym = protocol.interpolate(ys[0..t], xs[0..t], protocol.scalarFromU64(m + 1)) orelse return error.InvalidValue;
            if (!common.pointEql(ym, ys[m])) return error.InvalidValue;
        }
    }

    pub fn deinit(self: *KeyInfo) void {
        self.allocator.free(self.public_shares);
        self.* = undefined;
    }
};

/// The public part of an `AuxInfo`: every `N_j` and `(N̂_j, s_j, t_j)`. `of` gives a VIEW
/// (never `deinit` it); `decode` gives an owned one (`deinit`).
pub const PublicAuxInfo = struct {
    allocator: Allocator,
    n: []Int,
    pedersen: []protocol.PedersenParams,

    pub fn of(aux: *const protocol.AuxInfo) PublicAuxInfo {
        return .{ .allocator = aux.allocator, .n = aux.n, .pedersen = aux.pedersen };
    }

    /// `AuxInfo.validate` without the secret part: `n.len == pedersen.len` in
    /// `2..max_parties`, every `N_j` and `N̂_j` odd 3071–3072-bit, every `s_j`, `t_j` a
    /// unit of `Z*_{N̂_j}` and `≠ ±1` (one gcd-class check each). `decode` runs it. What
    /// it cannot check — that `N̂_j`, `s_j`, `t_j` are well formed — is Πprm's and Πmod's
    /// job, verified once when aux info is generated.
    pub fn validate(self: *const PublicAuxInfo) error{InvalidValue}!void {
        const n = self.n.len;
        if (n != self.pedersen.len or n < 2 or n > protocol.max_parties) return error.InvalidValue;
        const one = Int.fromU64(1);
        for (self.n, self.pedersen) |*nj, *pp| {
            if (!num.inModulusRange(nj)) return error.InvalidValue;
            const m = common.modulusDm(&pp.hat_n) orelse return error.InvalidValue;
            if (!num.inMultGroup(&m, &pp.s) or !num.inMultGroup(&m, &pp.t)) return error.InvalidValue;
            const minus_one = pp.hat_n.sub(&one);
            if (pp.s.eql(&one) or pp.t.eql(&one) or pp.s.eql(&minus_one) or pp.t.eql(&minus_one)) return error.InvalidValue;
        }
    }

    pub fn deinit(self: *PublicAuxInfo) void {
        self.allocator.free(self.n);
        self.allocator.free(self.pedersen);
        self.* = undefined;
    }
};

/// The checks a `signing.PresignaturePublicData` can carry on its own: 2..max_parties
/// commitments, Γ and every `Δ̃_j`, `S̃_j` a non-identity point. `decode` and
/// `interop.read` run it. That the count equals the signer count, and each commitment
/// matches its signer's secret part, needs the signer set and the presignature: that is
/// `signing.combine`'s and `presignature_store.dangerousFromBytes`'s job.
pub fn validatePresignaturePublicData(pd: *const signing.PresignaturePublicData) error{InvalidValue}!void {
    if (pd.commitments.len < 2 or pd.commitments.len > protocol.max_parties) return error.InvalidValue;
    try nonIdentity(&pd.gamma);
    for (pd.commitments) |*c| {
        try nonIdentity(&c.tilde_delta);
        try nonIdentity(&c.tilde_s);
    }
}

fn nonIdentity(b: *const [33]u8) error{InvalidValue}!void {
    const p = common.pointFromSec1(b) catch return error.InvalidValue;
    if (common.isIdentity(p)) return error.InvalidValue;
}

/// The semantic check `decode` runs after parsing, for the types that have one.
fn validateDecoded(comptime T: type, x: *const T) error{InvalidValue}!void {
    switch (T) {
        KeyInfo, PublicAuxInfo => try x.validate(),
        signing.PresignaturePublicData => try validatePresignaturePublicData(x),
        else => {},
    }
}

const hdr = 2;
const res = schema.res.encodedLen();
const ct = schema.ct.encodedLen();
const pt = schema.point_len;
const sc = schema.scalar_len;
const enc_elg_len = 2 * res + ct + 2 * pt + schema.z_le.encodedLen() + res + schema.z_hat.encodedLen() + sc;
const elog_len = 3 * pt + 2 * sc;
const aff_len = 2 * ct + pt + 4 * res + schema.z_le.encodedLen() + schema.z_lpe.encodedLen() + 2 * schema.z_hat.encodedLen() + 2 * res;
const mod_len = res + 128 * (2 * res + 2);
const fac_len = 5 * res + 2 * schema.z_root.encodedLen() + 2 * schema.z_hat.encodedLen() + schema.z_nn.encodedLen();
const prm_len = 2 * 128 * res;
const mp = schema.max_parties;

pub const max_aux_round1 = hdr + 32;
pub const max_aux_echo = hdr + 32;
pub const max_aux_round2 = hdr + 4 * res + prm_len + 64;
pub const max_aux_round3 = hdr + mod_len + fac_len;
pub const max_keygen_round1 = hdr + 32;
pub const max_keygen_echo = hdr + 32;
pub const max_keygen_round2_broad = hdr + 32 + 2 + mp * pt + pt + 1 + 32 + 32;
pub const max_keygen_round2_uni = hdr + sc;
pub const max_keygen_round3 = hdr + sc;
pub const max_signing_round1a = hdr + 2 * ct + 5 * pt;
pub const max_signing_round1b = hdr + 2 * enc_elg_len;
pub const max_signing_echo = hdr + 32;
pub const max_signing_round2 = hdr + pt + 4 * ct + elog_len + 2 * aff_len;
pub const max_signing_round3 = hdr + sc + 2 * pt + elog_len;
pub const max_signing_round4 = hdr + sc;
pub const max_presignature_public_data = hdr + pt + 2 + mp * 2 * pt;
pub const max_key_info = hdr + pt + 2 + mp * pt + 2 + 1 + 32;
pub const max_public_aux_info = hdr + 2 + mp * res + 2 + mp * 3 * res;
pub const max_core_key_share_secret = hdr + 2 + max_key_info - hdr + sc;
pub const max_aux_info_secret = max_public_aux_info + 2 * schema.prime.encodedLen();
pub const max_primes_secret = hdr + 4 * schema.prime.encodedLen();
pub const max_confirmation = hdr + 32 + pt + sc;
pub const max_reshare_dealing = hdr + 32 + 2 + mp * pt;
pub const max_reshare_dealt_share = hdr + 32 + sc;

fn kindOf(comptime T: type) Kind {
    return switch (T) {
        aux_info.Round1 => .aux_round1,
        aux_info.Echo => .aux_echo,
        aux_info.Round2 => .aux_round2,
        aux_info.Round3 => .aux_round3,
        keygen.Round1 => .keygen_round1,
        keygen.Echo => .keygen_echo,
        keygen.Round2Broad => .keygen_round2_broad,
        keygen.Round2Uni => .keygen_round2_uni,
        keygen.Round3 => .keygen_round3,
        signing.Round1a => .signing_round1a,
        signing.Round1b => .signing_round1b,
        signing.Echo => .signing_echo,
        signing.Round2 => .signing_round2,
        signing.Round3 => .signing_round3,
        signing.Round4 => .signing_round4,
        signing.PresignaturePublicData => .presignature_public_data,
        KeyInfo => .key_info,
        PublicAuxInfo => .public_aux_info,
        protocol.CoreKeyShare => .core_key_share_secret,
        protocol.AuxInfo => .aux_info_secret,
        aux_info.Primes => .primes_secret,
        confirmation.Confirmation => .confirmation,
        feldman.Dealing => .reshare_dealing,
        feldman.DealtShare => .reshare_dealt_share,
        else => @compileError("cggmp24 codec: no encoding for " ++ @typeName(T)),
    };
}

/// The largest encoding of a `T` (with t, n = `protocol.max_parties` where they vary).
pub fn maxLen(comptime T: type) usize {
    return switch (kindOf(T)) {
        .aux_round1 => max_aux_round1,
        .aux_echo => max_aux_echo,
        .aux_round2 => max_aux_round2,
        .aux_round3 => max_aux_round3,
        .keygen_round1 => max_keygen_round1,
        .keygen_echo => max_keygen_echo,
        .keygen_round2_broad => max_keygen_round2_broad,
        .keygen_round2_uni => max_keygen_round2_uni,
        .keygen_round3 => max_keygen_round3,
        .signing_round1a => max_signing_round1a,
        .signing_round1b => max_signing_round1b,
        .signing_echo => max_signing_echo,
        .signing_round2 => max_signing_round2,
        .signing_round3 => max_signing_round3,
        .signing_round4 => max_signing_round4,
        .presignature_public_data => max_presignature_public_data,
        .key_info => max_key_info,
        .public_aux_info => max_public_aux_info,
        .core_key_share_secret => max_core_key_share_secret,
        .aux_info_secret => max_aux_info_secret,
        .primes_secret => max_primes_secret,
        .confirmation => max_confirmation,
        .reshare_dealing => max_reshare_dealing,
        .reshare_dealt_share => max_reshare_dealt_share,
    };
}

pub const EncodeError = error{
    /// `out` is shorter than `encodedLen(value)`.
    BufferTooSmall,
    /// A field does not fit its encoding: an integer wider than its field or above its
    /// bound, a negative value in an unsigned field, a list count out of range, lists of
    /// different lengths that must match, a point off the curve or not SEC1 (or the
    /// identity where the crate's type is `NonZero`), a non-canonical (or, for `NonZero`,
    /// zero) scalar — whatever `decode` would refuse.
    InvalidValue,
};

pub const DecodeError = error{
    /// Anything but a well-formed version-1 encoding of the requested kind (see the file
    /// comment for the rules). On this error `out` is invalid and holds no allocation.
    InvalidEncoding,
    /// The value parses but fails its validation: `CoreKeyShare.validate`,
    /// `AuxInfo.validate`, primes that are not odd 1536-bit and pairwise distinct,
    /// `KeyInfo.validate`, `PublicAuxInfo.validate`, `validatePresignaturePublicData`.
    InvalidValue,
    OutOfMemory,
};

/// The kind an encoding claims (its second octet), null for an unknown kind or version.
/// A dispatcher for incoming bytes; `decode` still checks everything.
pub fn peekKind(bytes: []const u8) ?Kind {
    if (bytes.len < hdr or bytes[0] != version) return null;
    return std.enums.fromInt(Kind, bytes[1]);
}

fn walk(v: anytype, comptime T: type, x: *T) !void {
    switch (T) {
        KeyInfo => try schema.keyInfo(v, x),
        PublicAuxInfo => try schema.auxPublic(v, x),
        confirmation.Confirmation, feldman.Dealing, feldman.DealtShare => try maintenance(v, T, x),
        // the binary option octet carries the chain code's presence in every keygen shape
        else => try schema.visit(v, T, x, .off),
    }
}

/// The layouts of our own messages (not in `schema.zig`, which is the crate's).
fn maintenance(v: anytype, comptime T: type, x: *T) !void {
    switch (T) {
        confirmation.Confirmation => {
            try v.bytes32(&x.digest, .hex, "digest");
            try v.point(&x.r, .{ .nonzero = true }, "r");
            try v.scalar(&x.z, .{}, "z");
        },
        feldman.Dealing => {
            try v.bytes32(&x.session, .hex, "session");
            // any point: whether B_0 = X_i and how many there must be is `Receiver.finish`'s check
            const c = try v.list([33]u8, &x.commitments, "commitments", 2, mp, pt);
            for (c) |*p| try v.point(p, .{}, null);
            try v.endList();
        },
        feldman.DealtShare => {
            try v.bytes32(&x.session, .hex, "session");
            try v.scalar(&x.s, .{}, "s");
        },
        else => comptime unreachable,
    }
}

fn Child(comptime P: type) type {
    return switch (@typeInfo(P)) {
        .pointer => |p| p.child,
        else => @compileError("cggmp24 codec: pass a pointer, got " ++ @typeName(P)),
    };
}

/// The length of `value`'s encoding (`value`: a pointer to a non-secret type).
pub fn encodedLen(value: anytype) usize {
    const T = Child(@TypeOf(value));
    var m: Measure = .{};
    // a list-length mismatch is reported by the writer, not here
    walk(&m, T, @constCast(value)) catch {};
    return hdr + m.len;
}

/// Encodes `value` (a pointer to a message, `PresignaturePublicData`, `KeyInfo` or
/// `PublicAuxInfo`) into `out`; returns the written part.
pub fn encode(value: anytype, out: []u8) EncodeError![]u8 {
    const T = Child(@TypeOf(value));
    if (comptime schema.isSecret(T)) @compileError("cggmp24 codec: " ++ @typeName(T) ++ " holds a secret: use encodeSecret");
    // what `decode` validates is refused here too
    try validateDecoded(T, value);
    return encodeAny(T, value, out);
}

/// `encode` into a new buffer of exactly `encodedLen(value)` bytes.
pub fn encodeAlloc(allocator: Allocator, value: anytype) (EncodeError || error{OutOfMemory})![]u8 {
    const buf = try allocator.alloc(u8, encodedLen(value));
    errdefer allocator.free(buf);
    return encode(value, buf);
}

/// Encodes a SECRET value — `*const protocol.CoreKeyShare` (with x), `*const
/// protocol.AuxInfo` (with p, q) or `*const aux_info.Primes` — into `out`. The bytes are
/// secret: keep them encrypted at rest and wipe the buffer (`std.crypto.secureZero`) when
/// done. The value must pass the validation `decodeSecret` applies (`error.InvalidValue`
/// otherwise). On error `out` is zeroed.
pub fn encodeSecret(value: anytype, out: []u8) EncodeError![]u8 {
    const T = Child(@TypeOf(value));
    if (comptime !schema.isSecret(T)) @compileError("cggmp24 codec: encodeSecret is for CoreKeyShare, AuxInfo, Primes");
    const r = encodeSecretBody(T, value, out);
    burn.stack(stack_burn);
    return r;
}

noinline fn encodeSecretBody(comptime T: type, value: *const T, out: []u8) EncodeError![]u8 {
    if (!secretValid(T, value)) {
        std.crypto.secureZero(u8, out);
        return error.InvalidValue;
    }
    return encodeAny(T, value, out) catch |e| {
        std.crypto.secureZero(u8, out);
        return e;
    };
}

/// The length of a secret value's encoding.
pub fn encodedSecretLen(value: anytype) usize {
    const T = Child(@TypeOf(value));
    if (comptime !schema.isSecret(T)) @compileError("cggmp24 codec: encodedSecretLen is for CoreKeyShare, AuxInfo, Primes");
    var m: Measure = .{};
    // a list-length mismatch is reported by the writer, not here
    walk(&m, T, @constCast(value)) catch {};
    return hdr + m.len;
}

fn encodeAny(comptime T: type, value: *const T, out: []u8) EncodeError![]u8 {
    var m: Measure = .{};
    // a list-length mismatch is reported by the writer, not here
    walk(&m, T, @constCast(value)) catch {};
    const len = hdr + m.len;
    if (out.len < len) return error.BufferTooSmall;
    out[0] = version;
    out[1] = @backingInt(kindOf(T));
    var w: Writer = .{ .buf = out[0..len], .pos = hdr };
    walk(&w, T, @constCast(value)) catch |e| return switch (e) {
        error.InvalidValue, error.Malformed => error.InvalidValue,
    };
    std.debug.assert(w.pos == len);
    return out[0..len];
}

/// Decodes `bytes` as a `T` into `out` (`T` a message, `PresignaturePublicData`, `KeyInfo`
/// or `PublicAuxInfo`). Slices (`Round2Broad.f`, a `Dealing`'s commitments, the public data's commitments, the key
/// info's shares, the aux info's lists) are allocated with `allocator`: `deinit` the
/// types that have it; free `Round2Broad.f` and `Dealing.commitments` with `allocator`. `KeyInfo`, `PublicAuxInfo`
/// and `PresignaturePublicData` are then validated (`KeyInfo.validate`,
/// `PublicAuxInfo.validate`, `validatePresignaturePublicData`; `error.InvalidValue`).
/// Messages are not: their proofs and the values a peer's modulus bounds are the
/// protocol's to check on receipt. On error nothing is left allocated.
pub fn decode(comptime T: type, allocator: Allocator, bytes: []const u8, out: *T) DecodeError!void {
    if (comptime schema.isSecret(T)) @compileError("cggmp24 codec: " ++ @typeName(T) ++ " holds a secret: use decodeSecret");
    try decodeAny(T, allocator, bytes, out);
    validateDecoded(T, out) catch |e| {
        schema.releaseSlices(T, allocator, out);
        return e;
    };
}

/// Decodes a SECRET value (`protocol.CoreKeyShare`, `protocol.AuxInfo`, `aux_info.Primes`)
/// into `out`, then validates it: `CoreKeyShare.validate` (t·(n − t + 1) point
/// multiplications), `AuxInfo.validate` (2n unit checks), or for primes odd 1536-bit
/// values with p ≠ q and p̂ ≠ q̂ (primality is not re-tested). `deinit` (key share, aux
/// info) or `wipe` (primes) the result. On error `out` is zeroed and holds no allocation.
pub fn decodeSecret(comptime T: type, allocator: Allocator, bytes: []const u8, out: *T) DecodeError!void {
    if (comptime !schema.isSecret(T)) @compileError("cggmp24 codec: decodeSecret is for CoreKeyShare, AuxInfo, Primes");
    const r = decodeSecretBody(T, allocator, bytes, out);
    burn.stack(stack_burn);
    return r;
}

noinline fn decodeSecretBody(comptime T: type, allocator: Allocator, bytes: []const u8, out: *T) DecodeError!void {
    decodeAny(T, allocator, bytes, out) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
    if (!secretValid(T, out)) {
        wipeSecret(T, out);
        return error.InvalidValue;
    }
}

/// The validation of a secret value, the same on both sides of the codec (only the
/// verdict is public).
fn secretValid(comptime T: type, x: *const T) bool {
    return switch (T) {
        protocol.CoreKeyShare => if (x.validate()) |_| true else |_| false,
        protocol.AuxInfo => if (x.validate()) |_| true else |_| false,
        aux_info.Primes => num.isSecretPrimeSize(&x.p) and num.isSecretPrimeSize(&x.q) and
            num.isSecretPrimeSize(&x.hat_p) and num.isSecretPrimeSize(&x.hat_q) and
            !x.p.eql(&x.q) and !x.hat_p.eql(&x.hat_q),
        else => unreachable,
    };
}

fn wipeSecret(comptime T: type, x: *T) void {
    switch (T) {
        protocol.CoreKeyShare, protocol.AuxInfo => {
            const a = x.allocator;
            if (T == protocol.AuxInfo) {
                for (x.n) |*n| n.wipe();
                for (x.pedersen) |*p| std.crypto.secureZero(u8, std.mem.asBytes(p));
            }
            schema.releaseSlices(T, a, x);
        },
        else => {},
    }
    std.crypto.secureZero(u8, std.mem.asBytes(x));
}

/// Stack burn of the secret entry points (one key share or aux info of locals).
const stack_burn = 16 * 1024;

fn decodeAny(comptime T: type, allocator: Allocator, bytes: []const u8, out: *T) DecodeError!void {
    if (bytes.len < hdr or bytes.len > maxLen(T)) return error.InvalidEncoding;
    if (bytes[0] != version or bytes[1] != @backingInt(kindOf(T))) return error.InvalidEncoding;
    if (@hasField(T, "allocator")) out.allocator = allocator;
    if (T == protocol.CoreKeyShare) out.chain_code = null;
    schema.clearSlices(T, out);
    var r: Reader = .{ .buf = bytes, .pos = hdr, .allocator = allocator };
    walk(&r, T, out) catch |e| {
        if (T == protocol.AuxInfo) for (out.n) |*n| n.wipe();
        schema.releaseSlices(T, allocator, out);
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Malformed => error.InvalidEncoding,
        };
    };
    if (r.pos != bytes.len) {
        schema.releaseSlices(T, allocator, out);
        return error.InvalidEncoding;
    }
}

// ── the three visitors ───────────────────────────────────────────────────────────────

/// Counts bytes (any value; lists by their current length).
const Measure = struct {
    len: usize = 0,

    pub fn int(m: *Measure, _: *Int, comptime class: schema.Class, comptime _: ?[]const u8) error{}!void {
        m.len += class.encodedLen();
    }
    pub fn point(m: *Measure, _: *[33]u8, comptime _: schema.PointOpts, comptime _: ?[]const u8) error{}!void {
        m.len += 33;
    }
    pub fn scalar(m: *Measure, _: *[32]u8, comptime _: schema.ScalarOpts, comptime _: ?[]const u8) error{}!void {
        m.len += 32;
    }
    pub fn bytes32(m: *Measure, _: *[32]u8, comptime _: schema.BytesStyle, comptime _: ?[]const u8) error{}!void {
        m.len += 32;
    }
    pub fn optBytes32(m: *Measure, b: *?[32]u8, comptime _: []const u8, _: bool) error{}!void {
        m.len += if (b.* != null) 33 else 1;
    }
    pub fn boolean(m: *Measure, _: *bool, comptime _: []const u8) error{}!void {
        m.len += 1;
    }
    pub fn uint16(m: *Measure, _: *u16, comptime _: []const u8) error{}!void {
        m.len += 2;
    }
    pub fn list(m: *Measure, comptime E: type, slot: anytype, comptime _: []const u8, comptime _: usize, comptime _: usize, comptime _: usize) error{}![]E {
        m.len += 2;
        return @constCast(slot.*);
    }
    pub fn fixedList(_: *Measure, comptime _: []const u8, comptime _: usize) error{}!void {}
    pub fn endList(_: *Measure) error{}!void {}
    pub fn begin(_: *Measure, comptime _: ?[]const u8) error{}!void {}
    pub fn end(_: *Measure) error{}!void {}
    pub fn curve(_: *Measure) error{}!void {}
    pub fn shareIndices(_: *Measure, comptime _: []const u8, _: usize) error{}!void {}
    pub fn ignored(_: *Measure, comptime _: []const u8) error{}!void {}
};

const WriteErr = error{ InvalidValue, Malformed };

const Writer = struct {
    buf: []u8,
    pos: usize,

    fn put(w: *Writer, b: []const u8) void {
        @memcpy(w.buf[w.pos..][0..b.len], b);
        w.pos += b.len;
    }

    pub fn int(w: *Writer, x: *Int, comptime class: schema.Class, comptime _: ?[]const u8) WriteErr!void {
        if (!intFits(x, class)) return error.InvalidValue;
        if (class.signed) {
            w.buf[w.pos] = @intFromBool(x.isNeg());
            w.pos += 1;
        }
        x.toBytesBE(w.buf[w.pos..][0..class.bytes]) catch return error.InvalidValue;
        w.pos += class.bytes;
    }
    // the encoder refuses what the decoder would (as the JSON writer does)
    pub fn point(w: *Writer, p: *[33]u8, comptime opts: schema.PointOpts, comptime _: ?[]const u8) WriteErr!void {
        const q = common.pointFromSec1(p) catch return error.InvalidValue;
        if (opts.nonzero and common.isIdentity(q)) return error.InvalidValue;
        w.put(p);
    }
    pub fn scalar(w: *Writer, s: *[32]u8, comptime opts: schema.ScalarOpts, comptime _: ?[]const u8) WriteErr!void {
        const f = protocol.scalar(s) catch return error.InvalidValue;
        if (opts.nonzero and f.isZero()) return error.InvalidValue;
        w.put(s);
    }
    pub fn bytes32(w: *Writer, b: *[32]u8, comptime _: schema.BytesStyle, comptime _: ?[]const u8) WriteErr!void {
        w.put(b);
    }
    pub fn optBytes32(w: *Writer, b: *?[32]u8, comptime _: []const u8, _: bool) WriteErr!void {
        if (b.*) |*v| {
            w.put(&.{1});
            w.put(v);
        } else w.put(&.{0});
    }
    pub fn boolean(w: *Writer, b: *bool, comptime _: []const u8) WriteErr!void {
        w.put(&.{@intFromBool(b.*)});
    }
    pub fn uint16(w: *Writer, x: *u16, comptime _: []const u8) WriteErr!void {
        std.mem.writeInt(u16, w.buf[w.pos..][0..2], x.*, .big);
        w.pos += 2;
    }
    pub fn list(w: *Writer, comptime E: type, slot: anytype, comptime _: []const u8, comptime min: usize, comptime max: usize, comptime _: usize) WriteErr![]E {
        const n = slot.*.len;
        if (n < min or n > max) return error.InvalidValue;
        std.mem.writeInt(u16, w.buf[w.pos..][0..2], @intCast(n), .big);
        w.pos += 2;
        return @constCast(slot.*);
    }
    pub fn fixedList(_: *Writer, comptime _: []const u8, comptime _: usize) WriteErr!void {}
    pub fn endList(_: *Writer) WriteErr!void {}
    pub fn begin(_: *Writer, comptime _: ?[]const u8) WriteErr!void {}
    pub fn end(_: *Writer) WriteErr!void {}
    pub fn curve(_: *Writer) WriteErr!void {}
    pub fn shareIndices(_: *Writer, comptime _: []const u8, _: usize) WriteErr!void {}
    pub fn ignored(_: *Writer, comptime _: []const u8) WriteErr!void {}
};

/// Whether `x` fits `class`: the sign, the width and the power-of-two bound. Public
/// values; for a secret class (`prime`) only the width, without a branch on the value
/// beyond the verdict.
pub fn intFits(x: *const Int, comptime class: schema.Class) bool {
    if (!class.signed and x.isNeg()) return false;
    if (class.max_log2) |k| {
        if (x.cmpAbs(&Int.pow2(k)) == .gt) return false;
    }
    var tmp: [num.bits / 8]u8 = undefined;
    x.toBytesBE(tmp[0..class.bytes]) catch return false;
    return true;
}

const ReadErr = error{ Malformed, OutOfMemory };

const Reader = struct {
    buf: []const u8,
    pos: usize,
    allocator: Allocator,

    fn take(r: *Reader, n: usize) ReadErr![]const u8 {
        if (r.buf.len - r.pos < n) return error.Malformed;
        r.pos += n;
        return r.buf[r.pos - n ..][0..n];
    }

    pub fn int(r: *Reader, x: *Int, comptime class: schema.Class, comptime _: ?[]const u8) ReadErr!void {
        var neg = false;
        if (class.signed) {
            const s = (try r.take(1))[0];
            if (s > 1) return error.Malformed;
            neg = s == 1;
        }
        const mag = try r.take(class.bytes);
        x.* = Int.fromMagnitudeBE(neg, mag) catch return error.Malformed;
        if (neg and x.isZero()) return error.Malformed;
        if (class.max_log2) |k| {
            if (x.cmpAbs(&Int.pow2(k)) == .gt) return error.Malformed;
        }
    }
    pub fn point(r: *Reader, p: *[33]u8, comptime opts: schema.PointOpts, comptime _: ?[]const u8) ReadErr!void {
        p.* = (try r.take(33))[0..33].*;
        const q = common.pointFromSec1(p) catch return error.Malformed;
        if (opts.nonzero and common.isIdentity(q)) return error.Malformed;
    }
    pub fn scalar(r: *Reader, s: *[32]u8, comptime opts: schema.ScalarOpts, comptime _: ?[]const u8) ReadErr!void {
        s.* = (try r.take(32))[0..32].*;
        const f = protocol.scalar(s) catch return error.Malformed;
        if (opts.nonzero and f.isZero()) return error.Malformed;
    }
    pub fn bytes32(r: *Reader, b: *[32]u8, comptime _: schema.BytesStyle, comptime _: ?[]const u8) ReadErr!void {
        b.* = (try r.take(32))[0..32].*;
    }
    pub fn optBytes32(r: *Reader, b: *?[32]u8, comptime _: []const u8, _: bool) ReadErr!void {
        switch ((try r.take(1))[0]) {
            0 => b.* = null,
            1 => b.* = (try r.take(32))[0..32].*,
            else => return error.Malformed,
        }
    }
    pub fn boolean(r: *Reader, b: *bool, comptime _: []const u8) ReadErr!void {
        const x = (try r.take(1))[0];
        if (x > 1) return error.Malformed;
        b.* = x == 1;
    }
    pub fn uint16(r: *Reader, x: *u16, comptime _: []const u8) ReadErr!void {
        x.* = std.mem.readInt(u16, (try r.take(2))[0..2], .big);
    }
    pub fn list(r: *Reader, comptime E: type, slot: anytype, comptime _: []const u8, comptime min: usize, comptime max: usize, comptime elem_len: usize) ReadErr![]E {
        const n = std.mem.readInt(u16, (try r.take(2))[0..2], .big);
        if (n < min or n > max) return error.Malformed;
        // the count must fit the bytes that remain before anything is allocated
        if (r.buf.len - r.pos < n * elem_len) return error.Malformed;
        const items = try r.allocator.alloc(E, n);
        slot.* = items;
        return items;
    }
    pub fn fixedList(_: *Reader, comptime _: []const u8, comptime _: usize) ReadErr!void {}
    pub fn endList(_: *Reader) ReadErr!void {}
    pub fn begin(_: *Reader, comptime _: ?[]const u8) ReadErr!void {}
    pub fn end(_: *Reader) ReadErr!void {}
    pub fn curve(_: *Reader) ReadErr!void {}
    pub fn shareIndices(_: *Reader, comptime _: []const u8, _: usize) ReadErr!void {}
    pub fn ignored(_: *Reader, comptime _: []const u8) ReadErr!void {}
};
