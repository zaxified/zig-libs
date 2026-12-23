// SPDX-License-Identifier: MIT

//! `Encode[tag]` of the spec, instantiated as the crate does it: `udigest` 0.2.4
//! (`udigest/src/encoding.rs:92-184`). A post-order encoding — the value first, then its
//! length and kind — so it streams: lengths are written after the bytes they count, and
//! an encoder can feed SHA-256 directly with no buffer.
//!
//! ```text
//! leaf      = bytes ‖ len(bytes) ‖ 0x03
//! leaf_ctx  = bytes ‖ len(bytes) ‖ tag ‖ len(tag) ‖ 0x04
//! list      = item_1 … item_k ‖ len(k) ‖ 0x01
//! list_ctx  = item_1 … item_k ‖ len(k) ‖ tag ‖ len(tag) ‖ 0x02
//! len(n)    = u32_be(n) ‖ 0x05
//! ```
//!
//! A struct is a list of `name, value` pairs (k = 2 × fields), tagged when the Rust type
//! carries `#[udigest(tag)]`; integers are big-endian with leading zeros stripped (0 is
//! the empty leaf); a `paillier_zk` Integer is the leaf `[sign] ‖ magnitude` (sign `01`
//! for x ≥ 0, `00` for x < 0; zero is `01 00`). See `tools/cggmp24/README.md` §1.
//!
//! A length is a `u32`, so nothing of 4 GiB or more has an encoding: the hash helpers
//! built on this (`echoHash`, `hashCommitment` and the like) panic for such a `sid`, in
//! every build mode. The protocols never get there, their `init` refuses a long `sid`
//! with `error.InvalidInput`; a caller of the helpers bounds it itself.

const std = @import("std");
const num = @import("num.zig");
const Int = num.Int;
const Sha256 = std.crypto.hash.sha2.Sha256;

const kind_list: u8 = 0x01;
const kind_list_ctx: u8 = 0x02;
const kind_leaf: u8 = 0x03;
const kind_leaf_ctx: u8 = 0x04;
const kind_len: u8 = 0x05;

/// An encoder writing to a sink: SHA-256 (`hashing`) or a byte buffer (`Buffer`).
pub const Encoder = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, bytes: []const u8) void,

    pub fn hashing(h: *Sha256) Encoder {
        return .{ .ctx = h, .writeFn = hashWrite };
    }

    fn hashWrite(ctx: *anyopaque, bytes: []const u8) void {
        const h: *Sha256 = @ptrCast(@alignCast(ctx));
        h.update(bytes);
    }

    pub fn raw(self: Encoder, bytes: []const u8) void {
        self.writeFn(self.ctx, bytes);
    }

    /// `len(n)`. A length above `u32` cannot be encoded and is never truncated: the sink
    /// interface is infallible (it streams into SHA-256), so this traps in every build mode
    /// instead of wrapping. Only a caller-supplied slice (`shared_state`, `sid`) can be that
    /// long; every other length here is a protocol constant or an `Int` below 2^8192.
    fn len(self: Encoder, n: usize) void {
        if (n > std.math.maxInt(u32)) @panic("udigest: length does not fit u32");
        var b: [5]u8 = undefined;
        std.mem.writeInt(u32, b[0..4], @intCast(n), .big);
        b[4] = kind_len;
        self.raw(&b);
    }

    /// A leaf of `bytes`.
    pub fn leaf(self: Encoder, bytes: []const u8) void {
        self.raw(bytes);
        self.len(bytes.len);
        self.raw(&.{kind_leaf});
    }

    /// A leaf whose bytes are written in two parts (`a ‖ b`).
    pub fn leaf2(self: Encoder, a: []const u8, b: []const u8) void {
        self.raw(a);
        self.raw(b);
        self.len(a.len + b.len);
        self.raw(&.{kind_leaf});
    }

    /// A tagged leaf (`leaf_ctx`).
    pub fn leafTagged(self: Encoder, bytes: []const u8, tag: []const u8) void {
        self.raw(bytes);
        self.len(bytes.len);
        self.raw(tag);
        self.len(tag.len);
        self.raw(&.{kind_leaf_ctx});
    }

    /// Closes a list of `k` items (written before this call).
    pub fn listEnd(self: Encoder, k: usize) void {
        self.len(k);
        self.raw(&.{kind_list});
    }

    /// Closes a tagged list (`list_ctx`) of `k` items.
    pub fn listEndTagged(self: Encoder, k: usize, tag: []const u8) void {
        self.len(k);
        self.raw(tag);
        self.len(tag.len);
        self.raw(&.{kind_list_ctx});
    }

    /// Closes a struct of `fields` fields (`2·fields` items), tagged when `tag` is given.
    pub fn structEnd(self: Encoder, fields: usize, tag: ?[]const u8) void {
        if (tag) |t| self.listEndTagged(2 * fields, t) else self.listEnd(2 * fields);
    }

    /// An unsigned integer (`u8`…`u64`, `usize`, `bool`): big-endian, leading zeros
    /// stripped, 0 = the empty leaf.
    pub fn uint(self: Encoder, x: u64) void {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, x, .big);
        const n = (64 - @clz(x) + 7) / 8;
        self.leaf(b[8 - n ..]);
    }

    pub fn boolean(self: Encoder, x: bool) void {
        self.uint(@intFromBool(x));
    }

    /// A Rust signed primitive (`i8`…`i64`): 0 = the empty leaf, else
    /// `[1 if positive else 0] ‖ stripped |x|`.
    pub fn sint(self: Encoder, x: i64) void {
        if (x == 0) return self.leaf(&.{});
        var b: [9]u8 = undefined;
        b[0] = @intFromBool(x > 0);
        const m = @abs(x);
        std.mem.writeInt(u64, b[1..9], m, .big);
        const n = (64 - @clz(m) + 7) / 8;
        self.leaf2(b[0..1], b[9 - n ..]);
    }

    /// A `paillier_zk` / `cggmp24` Integer: leaf `[sign] ‖ minimal magnitude`. Public
    /// values only (the length depends on the value).
    pub fn int(self: Encoder, x: *const Int) void {
        var buf: [num.bits / 8]u8 = undefined;
        const mag = x.magnitudeBE(&buf);
        self.leaf2(&.{@intFromBool(!x.isNeg())}, mag);
    }

    /// `generic_ec::Point<Secp256k1>`: struct `{curve: "secp256k1", point: <33-byte
    /// compressed SEC1; the identity is 33 zero bytes>}`.
    pub fn point(self: Encoder, sec1: *const [33]u8) void {
        self.leaf("curve");
        self.leaf("secp256k1");
        self.leaf("point");
        self.leaf(sec1);
        self.structEnd(2, null);
    }

    /// `generic_ec::NonZero<Point>` — a derived tuple struct `{"0": point}`.
    pub fn nonZeroPoint(self: Encoder, sec1: *const [33]u8) void {
        self.leaf("0");
        self.point(sec1);
        self.structEnd(1, null);
    }

    /// `generic_ec::Scalar<Secp256k1>`: struct `{curve: "secp256k1", scalar: <32 bytes BE>}`.
    pub fn scalar(self: Encoder, s: *const [32]u8) void {
        self.leaf("curve");
        self.leaf("secp256k1");
        self.leaf("scalar");
        self.leaf(s);
        self.structEnd(2, null);
    }

    /// `cggmp24::ExecutionId` — struct `{id: <bytes>}` (field `as_bytes`).
    pub fn executionId(self: Encoder, sid: []const u8) void {
        self.leaf("id");
        self.leaf(sid);
        self.structEnd(1, null);
    }
};

/// A fixed-capacity byte sink (tests, small pre-encoded values such as a shared state).
pub fn Buffer(comptime cap: usize) type {
    return struct {
        const Self = @This();
        buf: [cap]u8 = undefined,
        len: usize = 0,
        overflow: bool = false,

        pub fn encoder(self: *Self) Encoder {
            return .{ .ctx = self, .writeFn = write };
        }

        fn write(ctx: *anyopaque, bytes: []const u8) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            if (self.len + bytes.len > cap) {
                self.overflow = true;
                return;
            }
            @memcpy(self.buf[self.len..][0..bytes.len], bytes);
            self.len += bytes.len;
        }

        /// The bytes written. Traps (every build mode) if a write was dropped: a truncated
        /// encoding must never be used.
        pub fn slice(self: *const Self) []const u8 {
            if (self.overflow) @panic("encode.Buffer: overflow");
            return self.buf[0..self.len];
        }

        /// `slice()` as an error, for callers that size the buffer from untrusted input.
        pub fn finish(self: *const Self) error{SharedStateTooLong}![]const u8 {
            if (self.overflow) return error.SharedStateTooLong;
            return self.buf[0..self.len];
        }
    };
}

/// SHA-256 of a value written by `f(ctx, encoder)` — `udigest::hash::<Sha256>`.
pub fn hash(ctx: anytype, comptime f: fn (@TypeOf(ctx), Encoder) void) [32]u8 {
    var h = Sha256.init(.{});
    f(ctx, Encoder.hashing(&h));
    return h.finalResult();
}

// ── the cggmp24 shared states (`tools/cggmp24/README.md` §2) ─────────────────────────

/// Pre-encoded shared states: a proof takes its `shared_state` as an encoded udigest
/// value, so the protocol layer (P3) owns its structs; these are the ones cggmp24 0.7.0
/// uses. Capacity covers an execution id of up to 256 bytes.
pub const SharedState = Buffer(512);

pub const SharedStateError = error{
    /// The execution id does not fit `SharedState`: the encoding would be truncated and
    /// two different ids could then hash to the same challenge.
    SharedStateTooLong,
};

fn sealed(b: SharedState) SharedStateError!SharedState {
    if (b.overflow) return error.SharedStateTooLong;
    return b;
}

/// `dfns.cggmp24.signing.proof_enc {sid, prover: u16, num: u8}` (ψ⁰: num 0, ψ¹: num 1).
pub fn proofEnc(sid: []const u8, prover: u16, num_: u8) SharedStateError!SharedState {
    var b: SharedState = .{};
    const e = b.encoder();
    e.leaf("sid");
    e.executionId(sid);
    e.leaf("prover");
    e.uint(prover);
    e.leaf("num");
    e.uint(num_);
    e.structEnd(3, "dfns.cggmp24.signing.proof_enc");
    return sealed(b);
}

/// `dfns.cggmp24.signing.proof_psi {sid, prover, hat: bool}`.
pub fn proofPsi(sid: []const u8, prover: u16, hat: bool) SharedStateError!SharedState {
    var b: SharedState = .{};
    const e = b.encoder();
    e.leaf("sid");
    e.executionId(sid);
    e.leaf("prover");
    e.uint(prover);
    e.leaf("hat");
    e.boolean(hat);
    e.structEnd(3, "dfns.cggmp24.signing.proof_psi");
    return sealed(b);
}

/// `dfns.cggmp24.signing.proof_elog {sid, prover, prime: bool}`.
pub fn proofElog(sid: []const u8, prover: u16, prime: bool) SharedStateError!SharedState {
    var b: SharedState = .{};
    const e = b.encoder();
    e.leaf("sid");
    e.executionId(sid);
    e.leaf("prover");
    e.uint(prover);
    e.leaf("prime");
    e.boolean(prime);
    e.structEnd(3, "dfns.cggmp24.signing.proof_elog");
    return sealed(b);
}

/// `dfns.cggmp24.aux_gen.proof_prm {sid, prover}`.
pub fn auxProofPrm(sid: []const u8, prover: u16) SharedStateError!SharedState {
    var b: SharedState = .{};
    const e = b.encoder();
    e.leaf("sid");
    e.executionId(sid);
    e.leaf("prover");
    e.uint(prover);
    e.structEnd(2, "dfns.cggmp24.aux_gen.proof_prm");
    return sealed(b);
}

fn auxProofRho(sid: []const u8, rho: *const [32]u8, prover: u16, tag: []const u8) SharedStateError!SharedState {
    var b: SharedState = .{};
    const e = b.encoder();
    e.leaf("sid");
    e.executionId(sid);
    e.leaf("rho");
    e.leaf(rho);
    e.leaf("prover");
    e.uint(prover);
    e.structEnd(3, tag);
    return sealed(b);
}

/// `dfns.cggmp24.aux_gen.proof_mod {sid, rho (bytes), prover}`.
pub fn auxProofMod(sid: []const u8, rho: *const [32]u8, prover: u16) SharedStateError!SharedState {
    return auxProofRho(sid, rho, prover, "dfns.cggmp24.aux_gen.proof_mod");
}

/// `dfns.cggmp24.aux_gen.proof_fac {sid, rho (bytes), prover}`.
pub fn auxProofFac(sid: []const u8, rho: *const [32]u8, prover: u16) SharedStateError!SharedState {
    return auxProofRho(sid, rho, prover, "dfns.cggmp24.aux_gen.proof_fac");
}
