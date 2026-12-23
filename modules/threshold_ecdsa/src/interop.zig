// SPDX-License-Identifier: MIT

//! The crate's own serde JSON (cggmp24 0.7.0 with `serde_json`), written and read: for a
//! mixed session with Rust parties, or to move key material between the two
//! implementations. The layer's own wire format is the binary `codec`; this one exists for
//! interoperability.
//!
//! Shapes (as the crate's serde derives produce them): an `Integer` is
//! `{"radix":16,"value":"<hex>"}` (fast-paillier; minimal lowercase hex, `-` for a negative
//! value); a `Point` is `{"curve":"secp256k1","point":"<SEC1 hex>"}` (uncompressed when
//! written, the identity as `"00"`); a `Scalar` is `{"curve":"secp256k1","scalar":"<64
//! hex>"}`; key-share fields use generic-ec's `Compact` (a bare compressed-point or
//! scalar hex string); `rid`, `decommit`, `rho_bytes`, `chain_code` are hex strings; a
//! commitment or echo digest is an array of 32 numbers; a protocol message is the
//! externally tagged enum `{"Round1a": {...}}` (`writeMessage` / `readMessage`). Field order
//! when written is the crate's declaration order, so the output equals `serde_json`'s
//! byte for byte (`interop_test.zig` checks it against the oracle's transcripts after
//! sorting keys, as the fixtures are stored sorted).
//!
//! Reading follows serde's rules where they matter for interop — unknown fields are
//! ignored, a missing `Option` is `None`, a point in either SEC1 form is accepted — and is
//! otherwise strict: every integer is held to the binary codec's field bounds
//! (`schema.Class`), every scalar must be canonical, every point on the curve, every list
//! within `protocol.max_parties`, and `vss_setup.I` must be 1..n (the only share indices
//! this layer has). So whatever `read` accepts, `codec.encode` can encode. `parse` refuses
//! more than `max_json_len` bytes before parsing. Reading is not constant time (neither is
//! `serde_json`): parse secret key material on a machine that owns it, and free the
//! parsed tree with `deinitSecret`, which wipes its strings first.
//! A negative zero (`"-0"`) is refused, as the binary codec refuses it; the crate's
//! serde (`fast-paillier`, GMP's `to_string_radix`) never writes one.
//!
//! The secret types (`CoreKeyShare` with x, `AuxInfo` with p, q, and the crate's complete
//! `KeyShare` = `{"core", "aux"}`) go only through `writeSecret` / `readSecret`.

const std = @import("std");
const num = @import("num.zig");
const common = @import("common.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const keygen = @import("keygen.zig");
const signing = @import("signing.zig");
const schema = @import("schema.zig");
const codec = @import("codec.zig");
const jsontext = @import("jsontext");
const burn = @import("burn.zig");
const Int = num.Int;
const Value = std.json.Value;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

/// Largest JSON text `parse` accepts. The largest crate value is an aux-info round-2 or
/// round-3 message (about 210 KB); an `AuxInfo` of 64 parties is about 230 KB.
pub const max_json_len: usize = 1 << 20;

/// Deepest nesting of arrays and objects `parse` accepts (the crate's types stay below 10).
/// It bounds the recursion of `deinitSecret`.
pub const max_json_depth: usize = 64;

pub const Options = struct {
    /// The keygen shape (`keygen.Round2Broad` only): `.off` writes no `chain_code` field
    /// (the crate without its `hd-wallet` feature), the other shapes write it, `null` when
    /// there is none (`.off_with_field`).
    hd_wallet: keygen.HdWallet = .off,
};

/// The crate's complete `KeyShare` (`DirtyKeyShare { core, aux }`), as two pointers: the
/// value written by `writeSecret`, or where `readSecret` puts what it reads.
pub const KeyShare = struct {
    core: *protocol.CoreKeyShare,
    aux: *protocol.AuxInfo,
};

pub const WriteError = Writer.Error || error{
    /// A value the crate's types cannot hold, or the codec's bounds refuse: an integer
    /// out of its field's range, an invalid point (or the identity where the crate's type
    /// is `NonZero`), a list count out of range.
    InvalidValue,
};

pub const ReadError = error{
    /// Not JSON, longer than `max_json_len`, nested deeper than `max_json_depth`, an object with too many members, or not the crate's shape of the requested
    /// type (a missing field, a wrong type, a value out of range — see the file comment).
    InvalidJson,
    /// A value that parses but fails validation: a secret type (`readSecret`), or the
    /// presignature public data (`read`).
    InvalidValue,
    OutOfMemory,
};

/// Parses `json` (at most `max_json_len` bytes, `max_json_depth` levels, `jsontext.default_max_members` members in
/// one object) into a `std.json.Value` tree owned by the
/// result. Duplicate object keys are refused. Every string of the tree is a copy in the
/// result's arena (std's `Value` parser always copies), which `deinit` frees WITHOUT
/// wiping: after reading key material (`readSecret`), free it with `deinitSecret`.
pub fn parse(allocator: Allocator, json: []const u8) ReadError!std.json.Parsed(Value) {
    if (json.len > max_json_len or tooDeep(json)) return error.InvalidJson;
    // The text is a co-signer's and std's object map has a fixed hash seed:
    // bound the members before it hashes them.
    jsontext.checkLimits(json, .{}) catch return error.InvalidJson;
    return std.json.parseFromSlice(Value, allocator, json, .{ .duplicate_field_behavior = .@"error" }) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidJson,
    };
}

/// Whether `json` nests more than `max_json_depth` arrays and objects. Brackets inside
/// strings do not count; on text that is not JSON the answer does not matter, the parser
/// refuses it.
fn tooDeep(json: []const u8) bool {
    var depth: usize = 0;
    var in_string = false;
    var i: usize = 0;
    while (i < json.len) : (i += 1) {
        const c = json[i];
        if (in_string) {
            if (c == '\\') i += 1 else if (c == '"') in_string = false;
            continue;
        }
        switch (c) {
            '"' => in_string = true,
            '[', '{' => {
                depth += 1;
                if (depth > max_json_depth) return true;
            },
            ']', '}' => depth -|= 1,
            else => {},
        }
    }
    return false;
}

/// Wipes every string of a `parse` result (keys and values: the hex of x, p, q sits in
/// them), then frees it. Numbers are not wiped (no secret field of the crate's types is a
/// JSON number). The text passed to `parse` is the caller's to wipe.
pub fn deinitSecret(parsed: *std.json.Parsed(Value)) void {
    wipeStrings(&parsed.value);
    parsed.deinit();
}

fn wipeStrings(v: *Value) void {
    switch (v.*) {
        .string, .number_string => |str| std.crypto.secureZero(u8, @constCast(str)),
        .array => |*a| for (a.items) |*x| wipeStrings(x),
        .object => |*o| {
            for (o.keys()) |k| std.crypto.secureZero(u8, @constCast(k));
            for (o.values()) |*x| wipeStrings(x);
        },
        else => {},
    }
}

fn Child(comptime P: type) type {
    return switch (@typeInfo(P)) {
        .pointer => |p| p.child,
        else => @compileError("cggmp24 interop: pass a pointer, got " ++ @typeName(P)),
    };
}

fn isNewtype(comptime T: type) bool {
    return T == aux_info.Echo or T == keygen.Echo or T == signing.Echo;
}

fn checkPublic(comptime T: type) void {
    if (comptime schema.isSecret(T) or T == KeyShare) @compileError("cggmp24 interop: " ++ @typeName(T) ++ " holds a secret: use writeSecret/readSecret");
    if (T == aux_info.Primes) @compileError("cggmp24 interop: the crate has no serde form for PregeneratedPrimes");
}

/// Writes the serde JSON of `value` (a pointer to a message body or a
/// `signing.PresignaturePublicData`) without the message envelope.
pub fn write(w: *Writer, value: anytype, options: Options) WriteError!void {
    const T = Child(@TypeOf(value));
    comptime checkPublic(T);
    return writeBody(w, T, @constCast(value), options);
}

/// Writes a protocol message as the crate's `Msg` enum: `{"<variant>": <body>}`.
pub fn writeMessage(w: *Writer, value: anytype, options: Options) WriteError!void {
    const T = Child(@TypeOf(value));
    const name = comptime schema.variant(T) orelse @compileError("cggmp24 interop: not a protocol message: " ++ @typeName(T));
    try w.writeAll("{\"" ++ name ++ "\":");
    try writeBody(w, T, @constCast(value), options);
    try w.writeByte('}');
}

/// Writes a SECRET value: `*const protocol.CoreKeyShare` (the crate's
/// `IncompleteKeyShare`, with x), `*const protocol.AuxInfo` (with p, q) or `*const
/// KeyShare` (`{"core", "aux"}`). Whatever buffers `w` holds now contain the secret.
pub fn writeSecret(w: *Writer, value: anytype) WriteError!void {
    const T = Child(@TypeOf(value));
    if (comptime !(T == protocol.CoreKeyShare or T == protocol.AuxInfo or T == KeyShare)) @compileError("cggmp24 interop: writeSecret is for CoreKeyShare, AuxInfo, KeyShare");
    const r = writeSecretBody(T, w, value);
    burn.stack(stack_burn);
    return r;
}

noinline fn writeSecretBody(comptime T: type, w: *Writer, value: *const T) WriteError!void {
    if (T == KeyShare) {
        try w.writeAll("{\"core\":");
        try writeBody(w, protocol.CoreKeyShare, value.core, .{});
        try w.writeAll(",\"aux\":");
        try writeBody(w, protocol.AuxInfo, value.aux, .{});
        try w.writeByte('}');
    } else try writeBody(w, T, @constCast(value), .{});
}

const stack_burn = common.point_stack_burn;

fn writeBody(w: *Writer, comptime T: type, x: *T, options: Options) WriteError!void {
    var o: Out = .{ .w = w };
    const r = blk: {
        if (isNewtype(T)) break :blk schema.visit(&o, T, x, options.hd_wallet);
        o.begin(null) catch |e| break :blk e;
        schema.visit(&o, T, x, options.hd_wallet) catch |e| break :blk e;
        break :blk o.end();
    };
    r catch |e| return switch (e) {
        error.Malformed => error.InvalidValue,
        error.InvalidValue => error.InvalidValue,
        error.WriteFailed => error.WriteFailed,
    };
}

/// The variant name of a message envelope (`{"Round2": {...}}` → `"Round2"`), null if `v`
/// is not an object with exactly one key.
pub fn messageVariant(v: Value) ?[]const u8 {
    if (v != .object or v.object.count() != 1) return null;
    return v.object.keys()[0];
}

/// Reads the serde JSON of a `T` (a message body or `signing.PresignaturePublicData`) from
/// `v` into `out`. Slices are allocated with `allocator` (`deinit` the public data; free
/// `keygen.Round2Broad.f` with `allocator`). The public data is then validated
/// (`codec.validatePresignaturePublicData`, `error.InvalidValue`). On error nothing is
/// left allocated.
pub fn read(comptime T: type, allocator: Allocator, v: Value, out: *T) ReadError!void {
    comptime checkPublic(T);
    try readBody(T, allocator, v, out);
    if (T == signing.PresignaturePublicData) {
        codec.validatePresignaturePublicData(out) catch |e| {
            out.deinit();
            return e;
        };
    }
}

/// Reads a protocol message envelope `{"<variant>": <body>}` whose variant must be `T`'s.
pub fn readMessage(comptime T: type, allocator: Allocator, v: Value, out: *T) ReadError!void {
    const name = comptime schema.variant(T) orelse @compileError("cggmp24 interop: not a protocol message: " ++ @typeName(T));
    const got = messageVariant(v) orelse return error.InvalidJson;
    if (!std.mem.eql(u8, got, name)) return error.InvalidJson;
    return readBody(T, allocator, v.object.values()[0], out);
}

/// Reads a SECRET value: `protocol.CoreKeyShare` (the crate's `IncompleteKeyShare` /
/// `CoreKeyShare`), `protocol.AuxInfo`, or `KeyShare` (into `out.core.*`, `out.aux.*`), then
/// validates it as the crate's `Valid<…>` deserialisation does (`CoreKeyShare.validate`,
/// `AuxInfo.validate`; for `KeyShare` also `N_i = p·q`, as `KeyShare::from_parts`).
/// `deinit` what it wrote. On error nothing is left allocated and the outputs are zeroed.
pub fn readSecret(comptime T: type, allocator: Allocator, v: Value, out: *T) ReadError!void {
    if (comptime !(T == protocol.CoreKeyShare or T == protocol.AuxInfo or T == KeyShare)) @compileError("cggmp24 interop: readSecret is for CoreKeyShare, AuxInfo, KeyShare");
    const r = readSecretBody(T, allocator, v, out);
    burn.stack(stack_burn);
    return r;
}

noinline fn readSecretBody(comptime T: type, allocator: Allocator, v: Value, out: *T) ReadError!void {
    if (T == KeyShare) {
        if (v != .object) return error.InvalidJson;
        const core = v.object.get("core") orelse return error.InvalidJson;
        const aux = v.object.get("aux") orelse return error.InvalidJson;
        try readSecretBody(protocol.CoreKeyShare, allocator, core, out.core);
        errdefer wipeOut(protocol.CoreKeyShare, out.core);
        try readSecretBody(protocol.AuxInfo, allocator, aux, out.aux);
        errdefer wipeOut(protocol.AuxInfo, out.aux);
        const i = out.core.i;
        if (out.aux.n.len != out.core.public_shares.len) return error.InvalidValue;
        if (!out.aux.n[i].eql(&out.aux.p.mul(&out.aux.q))) return error.InvalidValue;
        return;
    }
    readBody(T, allocator, v, out) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
    const ok = if (out.validate()) |_| true else |_| false;
    if (!ok) {
        wipeOut(T, out);
        return error.InvalidValue;
    }
}

fn wipeOut(comptime T: type, x: *T) void {
    if (T == protocol.AuxInfo) for (x.n) |*n| n.wipe();
    schema.releaseSlices(T, x.allocator, x);
    std.crypto.secureZero(u8, std.mem.asBytes(x));
}

fn readBody(comptime T: type, allocator: Allocator, v: Value, out: *T) ReadError!void {
    if (@hasField(T, "allocator")) out.allocator = allocator;
    if (@hasField(T, "chain_code")) out.chain_code = null;
    schema.clearSlices(T, out);
    var in: In = .{ .allocator = allocator };
    in.stack[0] = .{ .v = v, .whole = true };
    in.depth = 1;
    const r = blk: {
        if (isNewtype(T)) break :blk schema.visit(&in, T, out, .on);
        in.begin(null) catch |e| break :blk e;
        schema.visit(&in, T, out, .on) catch |e| break :blk e;
        break :blk in.end();
    };
    r catch |e| {
        if (T == protocol.AuxInfo) for (out.n) |*n| n.wipe();
        schema.releaseSlices(T, allocator, out);
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Malformed => error.InvalidJson,
        };
    };
}

// ── the writer ───────────────────────────────────────────────────────────────────────

const hex_digits = "0123456789abcdef";

const Out = struct {
    w: *Writer,
    stack: [16]Frame = undefined,
    depth: usize = 0,

    const Frame = struct { obj: bool, n: usize = 0 };
    const E = WriteError || error{Malformed};

    fn key(o: *Out, comptime name: ?[]const u8) E!void {
        if (o.depth == 0) return;
        const f = &o.stack[o.depth - 1];
        if (f.n > 0) try o.w.writeByte(',');
        f.n += 1;
        if (f.obj) try o.w.writeAll("\"" ++ name.? ++ "\":");
    }

    fn push(o: *Out, obj: bool) void {
        o.stack[o.depth] = .{ .obj = obj };
        o.depth += 1;
    }

    fn hex(o: *Out, b: []const u8) E!void {
        for (b) |x| {
            try o.w.writeByte(hex_digits[x >> 4]);
            try o.w.writeByte(hex_digits[x & 15]);
        }
    }

    pub fn int(o: *Out, x: *Int, comptime class: schema.Class, comptime name: ?[]const u8) E!void {
        if (!codec.intFits(x, class)) return error.InvalidValue;
        try o.key(name);
        var buf: [num.bits / 8]u8 = undefined;
        const mag = x.magnitudeBE(&buf);
        try o.w.writeAll("{\"radix\":16,\"value\":\"");
        if (x.isNeg()) try o.w.writeByte('-');
        if (mag[0] < 16) try o.w.writeByte(hex_digits[mag[0]]) else try o.hex(mag[0..1]);
        try o.hex(mag[1..]);
        try o.w.writeAll("\"}");
    }

    pub fn point(o: *Out, p: *[33]u8, comptime opts: schema.PointOpts, comptime name: ?[]const u8) E!void {
        const q = common.pointFromSec1(p) catch return error.InvalidValue;
        const ident = common.isIdentity(q);
        if (opts.nonzero and ident) return error.InvalidValue;
        try o.key(name);
        if (opts.compact) {
            try o.w.writeByte('"');
            try o.hex(p);
            try o.w.writeByte('"');
            return;
        }
        try o.w.writeAll("{\"curve\":\"secp256k1\",\"point\":\"");
        if (ident) try o.w.writeAll("00") else try o.hex(&q.toUncompressedSec1());
        try o.w.writeAll("\"}");
    }

    pub fn scalar(o: *Out, s: *[32]u8, comptime opts: schema.ScalarOpts, comptime name: ?[]const u8) E!void {
        const f = protocol.scalar(s) catch return error.InvalidValue;
        if (opts.nonzero and f.isZero()) return error.InvalidValue;
        try o.key(name);
        if (opts.compact) {
            try o.w.writeByte('"');
            try o.hex(s);
            try o.w.writeByte('"');
            return;
        }
        try o.w.writeAll("{\"curve\":\"secp256k1\",\"scalar\":\"");
        try o.hex(s);
        try o.w.writeAll("\"}");
    }

    pub fn bytes32(o: *Out, b: *[32]u8, comptime style: schema.BytesStyle, comptime name: ?[]const u8) E!void {
        try o.key(name);
        switch (style) {
            .hex => {
                try o.w.writeByte('"');
                try o.hex(b);
                try o.w.writeByte('"');
            },
            .array => {
                try o.w.writeByte('[');
                for (b, 0..) |x, k| {
                    if (k > 0) try o.w.writeByte(',');
                    try o.w.print("{d}", .{x});
                }
                try o.w.writeByte(']');
            },
        }
    }

    pub fn optBytes32(o: *Out, b: *?[32]u8, comptime name: []const u8, null_field: bool) E!void {
        if (b.*) |*v| return o.bytes32(v, .hex, name);
        if (!null_field) return;
        try o.key(name);
        try o.w.writeAll("null");
    }

    pub fn boolean(o: *Out, b: *bool, comptime name: []const u8) E!void {
        try o.key(name);
        try o.w.writeAll(if (b.*) "true" else "false");
    }

    pub fn uint16(o: *Out, x: *u16, comptime name: []const u8) E!void {
        try o.key(name);
        try o.w.print("{d}", .{x.*});
    }

    pub fn list(o: *Out, comptime T: type, slot: anytype, comptime name: []const u8, comptime min: usize, comptime max: usize, comptime _: usize) E![]T {
        const n = slot.*.len;
        if (n < min or n > max) return error.InvalidValue;
        try o.key(name);
        try o.w.writeByte('[');
        o.push(false);
        return @constCast(slot.*);
    }

    pub fn fixedList(o: *Out, comptime name: []const u8, comptime _: usize) E!void {
        try o.key(name);
        try o.w.writeByte('[');
        o.push(false);
    }

    pub fn endList(o: *Out) E!void {
        try o.w.writeByte(']');
        o.depth -= 1;
    }

    pub fn begin(o: *Out, comptime name: ?[]const u8) E!void {
        try o.key(name);
        try o.w.writeByte('{');
        o.push(true);
    }

    pub fn end(o: *Out) E!void {
        try o.w.writeByte('}');
        o.depth -= 1;
    }

    pub fn curve(o: *Out) E!void {
        try o.key("curve");
        try o.w.writeAll("\"secp256k1\"");
    }

    pub fn shareIndices(o: *Out, comptime name: []const u8, n: usize) E!void {
        try o.key(name);
        try o.w.writeByte('[');
        for (0..n) |k| {
            if (k > 0) try o.w.writeByte(',');
            try o.w.writeByte('"');
            try o.hex(&protocol.scalarFromU64(k + 1).toBytes(.big));
            try o.w.writeByte('"');
        }
        try o.w.writeByte(']');
    }

    pub fn ignored(o: *Out, comptime name: []const u8) E!void {
        try o.key(name);
        try o.w.writeAll("null");
    }
};

// ── the reader ───────────────────────────────────────────────────────────────────────

const In = struct {
    allocator: Allocator,
    stack: [16]Frame = undefined,
    depth: usize = 0,

    /// `whole`: the value being read itself (the outermost frame), handed out once by
    /// `get(null)`; otherwise an object (fields by name) or an array (elements in order).
    const Frame = struct { v: Value, idx: usize = 0, whole: bool = false };
    const E = error{ Malformed, OutOfMemory };

    /// The field `name` of the current object, the next element of the current array, or
    /// (name null, outermost frame) the value being read itself, once.
    fn get(i: *In, comptime name: ?[]const u8) E!Value {
        const f = &i.stack[i.depth - 1];
        if (name) |n| {
            if (f.v != .object) return error.Malformed;
            return f.v.object.get(n) orelse error.Malformed;
        }
        if (f.whole) {
            if (f.idx != 0) return error.Malformed;
            f.idx = 1;
            return f.v;
        }
        if (f.v != .array) return error.Malformed;
        const a = f.v.array;
        if (f.idx >= a.items.len) return error.Malformed;
        f.idx += 1;
        return a.items[f.idx - 1];
    }

    fn push(i: *In, v: Value) E!void {
        if (i.depth == i.stack.len) return error.Malformed;
        i.stack[i.depth] = .{ .v = v };
        i.depth += 1;
    }

    fn str(v: Value) E![]const u8 {
        return switch (v) {
            .string => |s| s,
            else => error.Malformed,
        };
    }

    fn hexInto(s: []const u8, out: []u8) E!void {
        if (s.len != 2 * out.len) return error.Malformed;
        _ = std.fmt.hexToBytes(out, s) catch return error.Malformed;
    }

    fn curveField(v: Value) E!void {
        if (v != .object) return error.Malformed;
        const c = v.object.get("curve") orelse return error.Malformed;
        if (!std.mem.eql(u8, try str(c), "secp256k1")) return error.Malformed;
    }

    pub fn int(i: *In, x: *Int, comptime class: schema.Class, comptime name: ?[]const u8) E!void {
        const v = try i.get(name);
        if (v != .object) return error.Malformed;
        const radix = v.object.get("radix") orelse return error.Malformed;
        if (radix != .integer or radix.integer != 16) return error.Malformed;
        var s = try str(v.object.get("value") orelse return error.Malformed);
        const neg = s.len > 0 and s[0] == '-';
        if (neg) s = s[1..];
        if (s.len == 0 or s.len > 2 * num.bits / 8) return error.Malformed;
        // num-bigint accepts leading zeros: drop them, then the digits must fit the field
        const digits = std.mem.trimStart(u8, s, "0");
        if (digits.len > 2 * class.bytes) return error.Malformed;
        var mag: [num.bits / 8]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &mag);
        const m = mag[0..class.bytes];
        var k: usize = 0;
        while (k < digits.len) : (k += 1) {
            const d = std.fmt.charToDigit(digits[digits.len - 1 - k], 16) catch return error.Malformed;
            m[class.bytes - 1 - k / 2] |= @as(u8, d) << @intCast(4 * (k % 2));
        }
        x.* = Int.fromMagnitudeBE(neg, m) catch return error.Malformed;
        // "-0": refused, as the binary codec refuses a negative zero
        if (neg and x.isZero()) return error.Malformed;
        if (!codec.intFits(x, class)) return error.Malformed;
    }

    fn pointBytes(s: []const u8, comptime opts: schema.PointOpts, p: *[33]u8) E!void {
        if (std.mem.eql(u8, s, "00")) {
            if (opts.nonzero) return error.Malformed;
            p.* = common.identity_sec1;
            return;
        }
        switch (s.len) {
            66 => {
                try hexInto(s, p);
                _ = common.pointFromSec1(p) catch return error.Malformed;
                if (std.mem.allEqual(u8, p, 0)) return error.Malformed;
            },
            130 => {
                var u: [65]u8 = undefined;
                try hexInto(s, &u);
                const q = common.Secp256k1.fromSec1(&u) catch return error.Malformed;
                p.* = common.toSec1(q);
            },
            else => return error.Malformed,
        }
    }

    pub fn point(i: *In, p: *[33]u8, comptime opts: schema.PointOpts, comptime name: ?[]const u8) E!void {
        const v = try i.get(name);
        if (opts.compact) return pointBytes(try str(v), opts, p);
        try curveField(v);
        try pointBytes(try str(v.object.get("point") orelse return error.Malformed), opts, p);
    }

    pub fn scalar(i: *In, s: *[32]u8, comptime opts: schema.ScalarOpts, comptime name: ?[]const u8) E!void {
        const v = try i.get(name);
        const h = if (opts.compact) try str(v) else blk: {
            try curveField(v);
            break :blk try str(v.object.get("scalar") orelse return error.Malformed);
        };
        try hexInto(h, s);
        const f = protocol.scalar(s) catch return error.Malformed;
        if (opts.nonzero and f.isZero()) return error.Malformed;
    }

    pub fn bytes32(i: *In, b: *[32]u8, comptime style: schema.BytesStyle, comptime name: ?[]const u8) E!void {
        const v = try i.get(name);
        switch (style) {
            .hex => try hexInto(try str(v), b),
            .array => {
                if (v != .array or v.array.items.len != 32) return error.Malformed;
                for (v.array.items, b) |x, *o| {
                    if (x != .integer or x.integer < 0 or x.integer > 255) return error.Malformed;
                    o.* = @intCast(x.integer);
                }
            },
        }
    }

    pub fn optBytes32(i: *In, b: *?[32]u8, comptime name: []const u8, _: bool) E!void {
        const f = &i.stack[i.depth - 1];
        if (f.v != .object) return error.Malformed;
        const v = f.v.object.get(name) orelse {
            b.* = null;
            return;
        };
        if (v == .null) {
            b.* = null;
            return;
        }
        var x: [32]u8 = undefined;
        try hexInto(try str(v), &x);
        b.* = x;
    }

    pub fn boolean(i: *In, b: *bool, comptime name: []const u8) E!void {
        const v = try i.get(name);
        if (v != .bool) return error.Malformed;
        b.* = v.bool;
    }

    pub fn uint16(i: *In, x: *u16, comptime name: []const u8) E!void {
        const v = try i.get(name);
        if (v != .integer or v.integer < 0 or v.integer > std.math.maxInt(u16)) return error.Malformed;
        x.* = @intCast(v.integer);
    }

    pub fn list(i: *In, comptime T: type, slot: anytype, comptime name: []const u8, comptime min: usize, comptime max: usize, comptime _: usize) E![]T {
        const v = try i.get(name);
        if (v != .array) return error.Malformed;
        const n = v.array.items.len;
        if (n < min or n > max) return error.Malformed;
        const items = try i.allocator.alloc(T, n);
        slot.* = items;
        try i.push(v);
        return items;
    }

    pub fn fixedList(i: *In, comptime name: []const u8, comptime len: usize) E!void {
        const v = try i.get(name);
        if (v != .array or v.array.items.len != len) return error.Malformed;
        try i.push(v);
    }

    pub fn endList(i: *In) E!void {
        i.depth -= 1;
    }

    pub fn begin(i: *In, comptime name: ?[]const u8) E!void {
        const v = try i.get(name);
        if (v != .object) return error.Malformed;
        try i.push(v);
    }

    pub fn end(i: *In) E!void {
        i.depth -= 1;
    }

    pub fn curve(i: *In) E!void {
        if (!std.mem.eql(u8, try str(try i.get("curve")), "secp256k1")) return error.Malformed;
    }

    pub fn shareIndices(i: *In, comptime name: []const u8, n: usize) E!void {
        const v = try i.get(name);
        if (v != .array or v.array.items.len != n) return error.Malformed;
        for (v.array.items, 0..) |x, k| {
            var s: [32]u8 = undefined;
            try hexInto(try str(x), &s);
            if (!std.mem.eql(u8, &s, &protocol.scalarFromU64(k + 1).toBytes(.big))) return error.Malformed;
        }
    }

    pub fn ignored(_: *In, comptime _: []const u8) E!void {}
};

test "cggmp24 interop: parse refuses JSON nested deeper than max_json_depth" {
    const a = std.testing.allocator;
    const open: [max_json_depth + 1]u8 = @splat('[');
    const close: [max_json_depth + 1]u8 = @splat(']');
    // at the bound: accepted, and deinitSecret walks it
    var p = try parse(a, open[1..] ++ close[1..]);
    deinitSecret(&p);
    try std.testing.expectError(error.InvalidJson, parse(a, &(open ++ close)));
    // objects count too
    const objs = "{\"k\":" ++ open[1..] ++ close[1..] ++ "}";
    try std.testing.expectError(error.InvalidJson, parse(a, objs));
    // siblings do not add up, and brackets in strings (also after an escaped quote) are text
    const pairs: [4 * (max_json_depth + 1)]u8 = @bitCast(@as([max_json_depth + 1][4]u8, @splat("[ ],".*)));
    var q = try parse(a, "[" ++ pairs ++ "\"\\\"" ++ open ++ "\"]");
    deinitSecret(&q);
}

test "cggmp24 interop: deinitSecret wipes every parsed string" {
    const json = "{\"x\":\"00ab\",\"l\":[\"cd\",{\"y\":\"ef\"}]}";
    var p = try parse(std.testing.allocator, json);
    const x = p.value.object.get("x").?.string;
    const y = p.value.object.get("l").?.array.items[1].object.get("y").?.string;
    // copies, not slices of the (read-only) input
    try std.testing.expect(@intFromPtr(x.ptr) < @intFromPtr(json.ptr) or @intFromPtr(x.ptr) >= @intFromPtr(json.ptr) + json.len);
    wipeStrings(&p.value);
    try std.testing.expect(std.mem.allEqual(u8, x, 0) and std.mem.allEqual(u8, y, 0));
    p.deinit();
    var q = try parse(std.testing.allocator, json);
    deinitSecret(&q);
}
