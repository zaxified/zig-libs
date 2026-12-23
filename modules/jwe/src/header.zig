// SPDX-License-Identifier: MIT

//! jwe.header — the JWE Protected Header (RFC 7516 §4): build it for
//! `encryptCompact` and parse it for `decryptCompact`. Pure wire-format code,
//! no crypto — `std.json` for the object, `std.base64.url_safe_no_pad` for
//! the byte-carrying members (`iv`/`tag`/`p2s`).
//!
//! `zip` (Compression Algorithm, RFC 7516 §4.1.3) is REJECTED whenever
//! present, encode or decode: this module implements no decompression, and
//! "decrypt untrusted ciphertext, then decompress the result" is exactly the
//! shape of a compression/zip-bomb amplification attack (also the CRIME/BREACH
//! family's root cause when compression crosses a trust boundary) — refusing
//! it outright is cheaper and safer than bounding it. See SPEC.md.
//!
//! ECDH-ES (RFC 7518 §4.6.1) adds three params: `epk` (the ephemeral public
//! key as a nested JWK object — `kty`/`crv` strings plus base64url `x` and,
//! for EC curves, `y`) and the optional `apu`/`apv` PartyUInfo/PartyVInfo
//! values (base64url). This file only moves their bytes; curve validation
//! and the Concat KDF live in `ecdhes.zig`.

const std = @import("std");
const jsontext = @import("jsontext");
const b64 = std.base64.url_safe_no_pad;

const root = @import("root.zig");
const Alg = root.Alg;
const Enc = root.Enc;

/// Conservative cap on the ENCODED (base64url) header segment length this
/// module will parse. Bounds the allocation a decrypt call performs on
/// attacker-controlled input before any crypto has run — part of the
/// "don't let untrusted framing dictate unbounded work" posture (see
/// SPEC.md threat model). 16 KiB is generous for every legitimate header
/// this module writes (a few dozen bytes) plus a large `kid`/`cty`.
pub const max_header_b64_len: usize = 16 * 1024;

/// Largest JOSE header this module's own `encode` will produce. Callers
/// supply `kid`/`cty`; oversized values fail closed with
/// `error.BufferTooSmall` rather than truncating.
pub const max_header_json_len: usize = 2048;

/// Largest base64url-decoded value for `iv`/`tag`/`p2s` this module accepts.
/// GCM tags/IVs are tiny (<=16B); PBES2 salts are conventionally 8-64B. A
/// generous ceiling still bounds decode-side allocation.
pub const max_member_len: usize = 128;

pub const ParseError = error{
    OutOfMemory,
    /// Not valid base64url-without-padding.
    InvalidBase64,
    /// Not valid JSON.
    InvalidJson,
    /// Valid JSON but not an object.
    NotAnObject,
    /// `alg` is absent or not a string (REQUIRED, RFC 7516 §4.1.1).
    MissingAlg,
    /// `enc` is absent or not a string (REQUIRED, RFC 7516 §4.1.2).
    MissingEnc,
    /// `crit` is present. RFC 7516 §5.2 step 5: a recipient MUST understand
    /// and process every header parameter listed there, and MUST reject the
    /// JWE otherwise. This module implements no extensions, so the only
    /// conformant answer to any `crit` at all is refusal — it was previously
    /// parsed past and ignored, which meant a sender's "you must understand
    /// this or fail" was silently answered "understood".
    UnsupportedCrit,
    /// `zip` is present — always rejected (see module doc comment).
    UnsupportedZip,
    /// A known member has the wrong JSON type, or a base64 member decodes
    /// to more than `max_member_len` bytes.
    InvalidHeaderField,
};

/// The subset of RFC 7516 §4.1 / RFC 7518 §4.7/§4.8 header parameters this
/// module understands. Slices/decoded bytes are owned by the caller's arena
/// (see `parse`).
pub const Parsed = struct {
    alg: Alg,
    enc: Enc,
    kid: ?[]const u8 = null,
    cty: ?[]const u8 = null,
    /// AxxxGCMKW wrap IV (RFC 7518 §4.7.1.1) — always 12 bytes when present.
    iv: ?[]const u8 = null,
    /// AxxxGCMKW wrap tag (§4.7.1.2) — always 16 bytes when present.
    tag: ?[]const u8 = null,
    /// PBES2 salt input (§4.8.1.1), the raw `p2s` bytes (NOT yet prefixed
    /// with `Alg || 0x00` — `alg.pbes2DeriveKek` does that).
    p2s: ?[]const u8 = null,
    /// PBES2 iteration count (§4.8.1.2).
    p2c: ?u32 = null,
    /// ECDH-ES ephemeral public key (RFC 7518 §4.6.1.1) — decoded
    /// coordinates, curve NOT yet validated (that's `ecdhes.zig`'s job).
    epk: ?ParsedEpk = null,
    /// ECDH-ES Agreement PartyUInfo (§4.6.1.2), base64url-DECODED bytes.
    apu: ?[]const u8 = null,
    /// ECDH-ES Agreement PartyVInfo (§4.6.1.3), base64url-DECODED bytes.
    apv: ?[]const u8 = null,
};

/// The `epk` JWK as parsed off the wire: `crv` verbatim, coordinates
/// base64url-decoded. `y` is absent for OKP (X25519) keys.
pub const ParsedEpk = struct {
    crv: []const u8,
    x: []const u8,
    y: ?[]const u8 = null,
};

/// Parse a JWE Protected Header JSON object. `arena` owns every returned
/// slice; the caller frees them together (typically an arena scoped to one
/// `decryptCompact` call). Malformed input never panics — everything maps to
/// a `ParseError`.
pub fn parse(arena: std.mem.Allocator, header_json: []const u8) ParseError!Parsed {
    // std.json's object map cannot be seeded: bound the members before it
    // hashes a sender's keys (`jsontext.checkLimits`).
    jsontext.checkLimits(header_json, .{}) catch return error.InvalidJson;
    const val = std.json.parseFromSliceLeaky(std.json.Value, arena, header_json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
    if (val != .object) return error.NotAnObject;
    const obj = val.object;

    if (obj.get("zip") != null) return error.UnsupportedZip;
    // RFC 7516 §5.2 step 5. Rejected before its SHAPE is examined: a malformed
    // `crit` (a string rather than an array, say) is no more understandable
    // than a well-formed one naming an extension we do not implement, and a
    // parser that inspects the shape first has already accepted the premise
    // that some `crit` values are fine.
    if (obj.get("crit") != null) return error.UnsupportedCrit;

    const alg_str = try requiredString(obj, "alg") orelse return error.MissingAlg;
    const enc_str = try requiredString(obj, "enc") orelse return error.MissingEnc;

    return .{
        .alg = Alg.fromString(alg_str),
        .enc = Enc.fromString(enc_str),
        .kid = try optionalString(obj, "kid"),
        .cty = try optionalString(obj, "cty"),
        .iv = try optionalBase64(arena, obj, "iv"),
        .tag = try optionalBase64(arena, obj, "tag"),
        .p2s = try optionalBase64(arena, obj, "p2s"),
        .p2c = try optionalUint(obj, "p2c"),
        .epk = try optionalEpk(arena, obj),
        .apu = try optionalBase64(arena, obj, "apu"),
        .apv = try optionalBase64(arena, obj, "apv"),
    };
}

fn optionalEpk(
    arena: std.mem.Allocator,
    obj: std.json.ObjectMap,
) (error{OutOfMemory} || error{InvalidHeaderField})!?ParsedEpk {
    const v = obj.get("epk") orelse return null;
    if (v != .object) return error.InvalidHeaderField;
    const jwk = v.object;
    // RFC 7518 §4.6.1.1: epk MUST be a public JWK — `crv` and `x` are the
    // members every supported curve requires; `y` only exists for EC keys.
    const crv = (try optionalString(jwk, "crv")) orelse return error.InvalidHeaderField;
    const x = (try optionalBase64(arena, jwk, "x")) orelse return error.InvalidHeaderField;
    return .{
        .crv = crv,
        .x = x,
        .y = try optionalBase64(arena, jwk, "y"),
    };
}

fn requiredString(obj: std.json.ObjectMap, name: []const u8) error{InvalidHeaderField}!?[]const u8 {
    const v = obj.get(name) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => error.InvalidHeaderField,
    };
}

fn optionalString(obj: std.json.ObjectMap, name: []const u8) error{InvalidHeaderField}!?[]const u8 {
    return requiredString(obj, name);
}

fn optionalUint(obj: std.json.ObjectMap, name: []const u8) error{InvalidHeaderField}!?u32 {
    const v = obj.get(name) orelse return null;
    return switch (v) {
        .integer => |i| std.math.cast(u32, i) orelse error.InvalidHeaderField,
        else => error.InvalidHeaderField,
    };
}

fn optionalBase64(
    arena: std.mem.Allocator,
    obj: std.json.ObjectMap,
    name: []const u8,
) (error{OutOfMemory} || error{InvalidHeaderField})!?[]const u8 {
    const s = (try optionalString(obj, name)) orelse return null;
    const n = b64.Decoder.calcSizeForSlice(s) catch return error.InvalidHeaderField;
    if (n > max_member_len) return error.InvalidHeaderField;
    const buf = try arena.alloc(u8, n);
    b64.Decoder.decode(buf, s) catch return error.InvalidHeaderField;
    return buf;
}

/// What `encode` writes — the fields an `encryptCompact` call has decided on
/// (the raw `alg`/`enc` JOSE names plus whichever wrap/KDF params that
/// algorithm produced).
pub const EncodeParams = struct {
    alg: []const u8,
    /// Null leaves `enc` out: the per-recipient header of a JSON serialization (its `enc` is in the protected header).
    enc: ?[]const u8,
    kid: ?[]const u8 = null,
    cty: ?[]const u8 = null,
    iv: ?[]const u8 = null,
    tag: ?[]const u8 = null,
    p2s: ?[]const u8 = null,
    p2c: ?u32 = null,
    epk: ?EpkParams = null,
    /// Raw PartyUInfo/PartyVInfo bytes — base64url encoding happens here.
    apu: ?[]const u8 = null,
    apv: ?[]const u8 = null,
};

/// What `encode` writes as the nested `epk` JWK. Coordinates are RAW bytes
/// (base64url encoding happens inside `encode`); `y` is null for OKP
/// (X25519) keys.
pub const EpkParams = struct {
    kty: []const u8,
    crv: []const u8,
    x: []const u8,
    y: ?[]const u8 = null,
};

pub const EncodeError = error{BufferTooSmall};

/// Serialize `params` as a compact JOSE header JSON object into `buf`.
/// Returns the written prefix (`buf` must be at least
/// `max_header_json_len` to guarantee success for any legitimate input this
/// module produces). Field order: `alg`, `enc`, then the rest in the order
/// listed on `EncodeParams` — stable but not meaningful (JOSE consumers must
/// not depend on member order).
pub fn encode(buf: []u8, params: EncodeParams) EncodeError![]const u8 {
    // Every byte-carrying member is base64url-encoded into a fixed scratch
    // sized for `max_member_len` raw bytes; a longer one would run off its end.
    // `BufferTooSmall`, like any header that does not fit (sweep JWE-1).
    inline for (.{ params.iv, params.tag, params.p2s, params.apu, params.apv }) |m| {
        if (m) |v| if (v.len > max_member_len) return error.BufferTooSmall;
    }
    if (params.epk) |e| {
        if (e.x.len > max_member_len) return error.BufferTooSmall;
        if (e.y) |y| if (y.len > max_member_len) return error.BufferTooSmall;
    }
    var fw = std.Io.Writer.fixed(buf);
    var js: std.json.Stringify = .{ .writer = &fw, .options = .{} };
    writeAll(&js, params) catch |err| switch (err) {
        error.WriteFailed => return error.BufferTooSmall,
    };
    return fw.buffered();
}

fn writeAll(js: *std.json.Stringify, params: EncodeParams) std.Io.Writer.Error!void {
    var iv_b64_buf: [b64.Encoder.calcSize(max_member_len)]u8 = undefined;
    var tag_b64_buf: [b64.Encoder.calcSize(max_member_len)]u8 = undefined;
    var p2s_b64_buf: [b64.Encoder.calcSize(max_member_len)]u8 = undefined;
    var epk_b64_buf: [b64.Encoder.calcSize(max_member_len)]u8 = undefined;
    var apu_b64_buf: [b64.Encoder.calcSize(max_member_len)]u8 = undefined;
    var apv_b64_buf: [b64.Encoder.calcSize(max_member_len)]u8 = undefined;

    try js.beginObject();
    try js.objectField("alg");
    try js.write(params.alg);
    if (params.enc) |e| {
        try js.objectField("enc");
        try js.write(e);
    }
    if (params.kid) |v| {
        try js.objectField("kid");
        try js.write(v);
    }
    if (params.cty) |v| {
        try js.objectField("cty");
        try js.write(v);
    }
    if (params.iv) |v| {
        try js.objectField("iv");
        try js.write(b64.Encoder.encode(&iv_b64_buf, v));
    }
    if (params.tag) |v| {
        try js.objectField("tag");
        try js.write(b64.Encoder.encode(&tag_b64_buf, v));
    }
    if (params.p2s) |v| {
        try js.objectField("p2s");
        try js.write(b64.Encoder.encode(&p2s_b64_buf, v));
    }
    if (params.p2c) |v| {
        try js.objectField("p2c");
        try js.write(v);
    }
    if (params.epk) |e| {
        try js.objectField("epk");
        try js.beginObject();
        try js.objectField("kty");
        try js.write(e.kty);
        try js.objectField("crv");
        try js.write(e.crv);
        try js.objectField("x");
        try js.write(b64.Encoder.encode(&epk_b64_buf, e.x));
        if (e.y) |y| {
            try js.objectField("y");
            try js.write(b64.Encoder.encode(&epk_b64_buf, y));
        }
        try js.endObject();
    }
    if (params.apu) |v| {
        try js.objectField("apu");
        try js.write(b64.Encoder.encode(&apu_b64_buf, v));
    }
    if (params.apv) |v| {
        try js.objectField("apv");
        try js.write(b64.Encoder.encode(&apv_b64_buf, v));
    }
    try js.endObject();
}

test "encode + parse round-trip: plain alg/enc" {
    var buf: [max_header_json_len]u8 = undefined;
    const json = try encode(&buf, .{ .alg = "dir", .enc = "A256GCM" });
    try std.testing.expectEqualStrings("{\"alg\":\"dir\",\"enc\":\"A256GCM\"}", json);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try parse(arena.allocator(), json);
    try std.testing.expectEqual(Alg.dir, parsed.alg);
    try std.testing.expectEqual(Enc.A256GCM, parsed.enc);
    try std.testing.expectEqual(@as(?[]const u8, null), parsed.kid);
}

test "encode + parse round-trip: GCMKW iv/tag + kid" {
    var buf: [max_header_json_len]u8 = undefined;
    const iv = @as([12]u8, @splat(1));
    const tag = @as([16]u8, @splat(2));
    const json = try encode(&buf, .{
        .alg = "A128GCMKW",
        .enc = "A128GCM",
        .kid = "key-1",
        .iv = &iv,
        .tag = &tag,
    });

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try parse(arena.allocator(), json);
    try std.testing.expectEqual(Alg.A128GCMKW, parsed.alg);
    try std.testing.expectEqualStrings("key-1", parsed.kid.?);
    try std.testing.expectEqualSlices(u8, &iv, parsed.iv.?);
    try std.testing.expectEqualSlices(u8, &tag, parsed.tag.?);
}

test "encode + parse round-trip: PBES2 p2s/p2c" {
    var buf: [max_header_json_len]u8 = undefined;
    const salt = @as([16]u8, @splat(9));
    const json = try encode(&buf, .{
        .alg = "PBES2-HS256+A128KW",
        .enc = "A128CBC-HS256",
        .p2s = &salt,
        .p2c = 600_000,
    });

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try parse(arena.allocator(), json);
    try std.testing.expectEqual(Alg.@"PBES2-HS256+A128KW", parsed.alg);
    try std.testing.expectEqualSlices(u8, &salt, parsed.p2s.?);
    try std.testing.expectEqual(@as(?u32, 600_000), parsed.p2c);
}

test "encode + parse round-trip: ECDH-ES epk/apu/apv (EC and OKP shapes)" {
    var buf: [max_header_json_len]u8 = undefined;
    const x = @as([32]u8, @splat(0xaa));
    const y = @as([32]u8, @splat(0xbb));
    const json = try encode(&buf, .{
        .alg = "ECDH-ES",
        .enc = "A128GCM",
        .epk = .{ .kty = "EC", .crv = "P-256", .x = &x, .y = &y },
        .apu = "Alice",
        .apv = "Bob",
    });

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try parse(arena.allocator(), json);
    try std.testing.expectEqual(Alg.@"ECDH-ES", parsed.alg);
    try std.testing.expectEqualStrings("P-256", parsed.epk.?.crv);
    try std.testing.expectEqualSlices(u8, &x, parsed.epk.?.x);
    try std.testing.expectEqualSlices(u8, &y, parsed.epk.?.y.?);
    try std.testing.expectEqualStrings("Alice", parsed.apu.?);
    try std.testing.expectEqualStrings("Bob", parsed.apv.?);

    // OKP shape: no y, apu/apv absent.
    const json2 = try encode(&buf, .{
        .alg = "ECDH-ES+A256KW",
        .enc = "A256GCM",
        .epk = .{ .kty = "OKP", .crv = "X25519", .x = &x },
    });
    const parsed2 = try parse(arena.allocator(), json2);
    try std.testing.expectEqualStrings("X25519", parsed2.epk.?.crv);
    try std.testing.expectEqual(@as(?[]const u8, null), parsed2.epk.?.y);
    try std.testing.expectEqual(@as(?[]const u8, null), parsed2.apu);
}

test "parse rejects malformed epk: non-object, missing crv/x, wrong types" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"ECDH-ES\",\"enc\":\"A128GCM\",\"epk\":\"notanobject\"}"));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"ECDH-ES\",\"enc\":\"A128GCM\",\"epk\":{\"kty\":\"EC\",\"x\":\"AAAA\"}}"));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"ECDH-ES\",\"enc\":\"A128GCM\",\"epk\":{\"kty\":\"EC\",\"crv\":\"P-256\"}}"));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"ECDH-ES\",\"enc\":\"A128GCM\",\"epk\":{\"crv\":\"P-256\",\"x\":\"not base64!\"}}"));
}

test "parse rejects zip" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.UnsupportedZip, parse(arena.allocator(), "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"zip\":\"DEF\"}"));
}

test "parse rejects missing alg/enc, non-object, bad json" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(error.MissingAlg, parse(a, "{\"enc\":\"A128GCM\"}"));
    try std.testing.expectError(error.MissingEnc, parse(a, "{\"alg\":\"dir\"}"));
    try std.testing.expectError(error.NotAnObject, parse(a, "[1,2,3]"));
    try std.testing.expectError(error.InvalidJson, parse(a, "{not json"));
}

test "parse maps unknown alg/enc names to .unknown, not an error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try parse(arena.allocator(), "{\"alg\":\"bogus\",\"enc\":\"bogus\"}");
    try std.testing.expectEqual(Alg.unknown, parsed.alg);
    try std.testing.expectEqual(Enc.unknown, parsed.enc);
}

const fuzzseed = @import("testkit").fuzz;

/// One octet of flags, then the member payload.
const header_fuzz_buf_len = 1 + 64;

/// ⛔ The comment this replaces recorded a previous fix — "build a
/// syntactically valid header and let the fuzzer choose its member VALUES
/// instead" — and that fix bought nothing, because every knob it added was a
/// `smith.value(bool)` drawn AFTER `smith.bytes(&raw)`. `bytes` consumes
/// `@min(buf.len, in.len)` octets, so on the one input the ordinary test lane
/// runs, `n` was 0 and every `bool` was false. The header actually parsed was
/// `{"alg":"PBES2-HS256+A128KW","enc":"A128GCM"}` with **no optional members
/// at all** — so `optionalBase64`, `optionalUint` and `optionalEpk`, named in
/// that same comment as "the paths where the parse errors actually live",
/// were still never entered. Measured: 0 of 1 inputs carried a
/// `p2s`, a `p2c`, a `kid` or an `epk`.
///
/// Octet 0 is a bitmask over the optional members; the rest is the payload
/// they are built from, and also the non-JSON blob handed to `parse` directly.
const HeaderFlags = struct {
    const pbes2: u8 = 0x01;
    const p2c: u8 = 0x02;
    const p2s: u8 = 0x04;
    const kid: u8 = 0x08;
    const epk: u8 = 0x10;
};

const header_seeds = [_][]const u8{
    fuzzseed.seed(""), // the empty seed: no flags and no payload, which is what the old harness ran for ever
    fuzzseed.seed("\x00"), // A128KW, no optional members
    fuzzseed.seed("\x01"), // the PBES2 alg name, no optional members
    fuzzseed.seed("\x02" ++ "\x00\x00\x27\x10"), // ⭐ p2c = 10000, a plausible iteration count
    fuzzseed.seed("\x02" ++ "\xff\xff\xff\xff"), // ⭐ p2c = 4294967295: the `optionalUint` ceiling
    fuzzseed.seed("\x04" ++ strRepeat("\x00", 8)), // ⭐ an 8-octet p2s, the conventional PBES2 salt size
    fuzzseed.seed("\x04" ++ strRepeat("\xab", 64)), // a 64-octet p2s
    fuzzseed.seed("\x08" ++ "identity-key-1"), // a kid
    fuzzseed.seed("\x10"), // ⭐ an epk, the `optionalEpk` path
    fuzzseed.seed("\x1f" ++ "\x00\x00\x00\x01" ++ "salt-and-kid"), // every optional member at once, PBES2 alg
    fuzzseed.seed("\x06" ++ "\x00\x00\x00\x00" ++ "\x01\x02\x03\x04"), // ⭐ p2c = 0 alongside a p2s
    fuzzseed.seed("\x00" ++ "{not json"), // the blob half: `parse` is also called on the payload directly
    fuzzseed.seed("\x00" ++ "[1,2,3]"), // JSON, but not an object
    fuzzseed.seed("\x00" ++ "{\"alg\":\"dir\",\"enc\":\"A128GCM\"}"), // ⭐ a complete header as the blob
    fuzzseed.seed("\x00" ++ "\xff\xfe\x00\x80"), // bytes that are not text at all
};

const fz = @import("fuzz_test.zig");
const HeaderMark = fz.Marker(enum { assembled_parsed, blob_parsed, blob_refused, optional_member });

test "fuzz: parse never panics on arbitrary header JSON bytes" {
    try std.testing.fuzz({}, fuzzParseSmith, .{ .corpus = &header_seeds });
}

test "fuzz driver: JWE_FUZZ (header)" {
    try fz.fuzz_driver.run(fuzzParse, .{ .prefix = "JWE_FUZZ", .name = "jwe-header" });
}

test "fuzz harness: header, 400 seeds, reaches every outcome" {
    try HeaderMark.reach(fuzzParse, "jwe-header", 400);
}

fn fuzzParseSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParse(std.testing.Smith, smith, std.testing.allocator);
}

/// Lowercase hex of up to `out.len / 2` payload octets. Hand-rolled because
/// `std.fmt.bytesToHex` sizes its result from a comptime length, and the
/// payload's length comes out of the seed.
fn hexOf(payload: []const u8, out: []u8) []const u8 {
    const digits = "0123456789abcdef";
    const n = @min(payload.len, out.len / 2);
    for (payload[0..n], 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0x0f];
    }
    return out[0 .. n * 2];
}

/// Assemble the header the flags describe, into `out`, and return it. Shared
/// with the corpus guard, so the guard measures the same headers the harness
/// builds rather than a second construction of its own.
fn buildHeaderJson(a: std.mem.Allocator, seed: []const u8) ?[]const u8 {
    var json: std.ArrayList(u8) = .empty;
    const flags: u8 = if (seed.len > 0) seed[0] else 0;
    const payload = if (seed.len > 1) seed[1..] else seed[0..0];

    json.print(a, "{{\"alg\":\"{s}\",\"enc\":\"{s}\"", .{
        if (flags & HeaderFlags.pbes2 != 0) "PBES2-HS256+A128KW" else "A128KW",
        "A128GCM",
    }) catch return null;
    if (flags & HeaderFlags.p2c != 0) {
        var v: u32 = 0;
        for (payload[0..@min(payload.len, 4)]) |b| v = (v << 8) | b;
        json.print(a, ",\"p2c\":{d}", .{v}) catch return null;
    }
    var hex_buf: [64]u8 = undefined;
    const hex = hexOf(payload, &hex_buf);
    if (flags & HeaderFlags.p2s != 0)
        json.print(a, ",\"p2s\":\"{s}\"", .{hex}) catch return null;
    if (flags & HeaderFlags.kid != 0)
        json.print(a, ",\"kid\":\"{s}\"", .{hex}) catch return null;
    if (flags & HeaderFlags.epk != 0)
        json.appendSlice(a, ",\"epk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\"}") catch return null;
    json.append(a, '}') catch return null;
    return json.items;
}

fn fuzzParse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    // ⚠ ONE byte-first draw, and every knob read out of the drawn octets.
    // See `header_seeds` for what the `smith.value(bool)` knobs after
    // `smith.bytes` were worth on a corpus replay.
    var raw: [header_fuzz_buf_len]u8 = undefined;
    // Under the driver's `Rng` half of the draws are a corpus entry (the
    // flag octet and payload of a seed) with 0-3 octets damaged.
    const n: usize = fz.drawInput(S, src, &raw, &header_seeds);
    const seed = raw[0..n];

    if (buildHeaderJson(a, seed)) |json| {
        if (parse(a, json)) |h| {
            HeaderMark.mark(.assembled_parsed);
            if (h.p2c != null or h.p2s != null or h.kid != null or h.epk != null) HeaderMark.mark(.optional_member);
        } else |_| {}
    }
    // The raw-bytes case still gets a share of the draws — it is what proves
    // the parser survives non-JSON at all.
    if (parse(a, if (n > 1) seed[1..] else seed[0..0])) |_| HeaderMark.mark(.blob_parsed) else |_| HeaderMark.mark(.blob_refused);
}

test "corpus: every header seed reaches the parser, and the optional members decoded are pinned" {
    // ⭐ `accepted > 0` is worthless here: the assembled header ALWAYS carries
    // a valid `alg` and `enc`, so it always parses, which is exactly how the
    // previous fix looked green while decoding no optional member at all. The
    // numbers pinned are the members that reached `optionalUint`,
    // `optionalBase64` and `optionalEpk`.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var nonempty: usize = 0;
    var parsed_headers: usize = 0;
    var with_p2c: usize = 0;
    var with_p2s: usize = 0;
    var with_kid: usize = 0;
    var with_epk: usize = 0;
    var blob_parsed: usize = 0;
    for (header_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [header_fuzz_buf_len]u8 = undefined;
        const n: usize = smith.slice(&raw);
        if (n != 0) nonempty += 1;
        const seed = raw[0..n];

        if (buildHeaderJson(a, seed)) |json| {
            if (parse(a, json)) |h| {
                parsed_headers += 1;
                if (h.p2c != null) with_p2c += 1;
                if (h.p2s != null) with_p2s += 1;
                if (h.kid != null) with_kid += 1;
                if (h.epk != null) with_epk += 1;
            } else |_| {}
        }
        const blob = if (n > 1) seed[1..] else seed[0..0];
        if (parse(a, blob)) |_| blob_parsed += 1 else |_| {}
    }
    // One seed is deliberately empty.
    try std.testing.expectEqual(header_seeds.len - 1, nonempty);
    // Measured. The one input the old harness ran produced a
    // header with 0 of each optional member, and parsed 0 blobs.
    try std.testing.expectEqual(@as(usize, 15), parsed_headers);
    try std.testing.expectEqual(@as(usize, 4), with_p2c);
    try std.testing.expectEqual(@as(usize, 4), with_p2s);
    try std.testing.expectEqual(@as(usize, 2), with_kid);
    try std.testing.expectEqual(@as(usize, 2), with_epk);
    try std.testing.expectEqual(@as(usize, 1), blob_parsed);
}

test "TEETH: any crit header is refused (RFC 7516 s5.2 step 5)" {
    // `crit` means "reject this JWE unless you understand every parameter I
    // list". It was parsed past and ignored, so six different shapes — including
    // a spec-forbidden `crit:["alg"]` and a malformed `crit:"notanarray"` —
    // were all accepted on genuine, correctly-tagged tokens. Silence is the
    // one answer the parameter forbids.
    // `parse` takes an arena and leaks into it by design.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();
    for ([_][]const u8{
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"crit\":[\"exp\"]}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"crit\":[]}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"crit\":[\"alg\"]}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"crit\":\"notanarray\"}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"crit\":null}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"crit\":{\"a\":1}}",
    }) |json| {
        try std.testing.expectError(error.UnsupportedCrit, parse(gpa, json));
    }
    // The same header without `crit` still parses, so this is not rejecting
    // everything.
    const ok = try parse(gpa, "{\"alg\":\"dir\",\"enc\":\"A128GCM\"}");
    try std.testing.expectEqual(Alg.dir, ok.alg);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "parse: a member of the wrong JSON type is refused, never read as absent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":5,\"enc\":\"A128GCM\"}"));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"dir\",\"enc\":[]}"));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"kid\":5}"));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"cty\":{}}"));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, "{\"alg\":\"A128GCMKW\",\"enc\":\"A128GCM\",\"iv\":7}"));
}

test "parse: p2c is an unsigned 32-bit integer or the token is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fmt = "{{\"alg\":\"PBES2-HS256+A128KW\",\"enc\":\"A128GCM\",\"p2c\":{s}}}";
    const top = try parse(a, try a.print(fmt, .{"4294967295"}));
    try std.testing.expectEqual(@as(?u32, std.math.maxInt(u32)), top.p2c);
    for ([_][]const u8{ "4294967296", "-1", "1.5", "\"1000\"", "true", "[]", "1e3" }) |bad| {
        try std.testing.expectError(error.InvalidHeaderField, parse(a, try a.print(fmt, .{bad})));
    }
}

test "parse: a base64url member of impossible length or alphabet is refused, never read as absent" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fmt = "{{\"alg\":\"A128GCMKW\",\"enc\":\"A128GCM\",\"iv\":\"{s}\"}}";
    // One character is no base64url string at all (length 1 mod 4).
    try std.testing.expectError(error.InvalidHeaderField, parse(a, try a.print(fmt, .{"A"})));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, try a.print(fmt, .{"AAAAA"})));
    // Standard-alphabet and padding characters are not base64url without padding.
    try std.testing.expectError(error.InvalidHeaderField, parse(a, try a.print(fmt, .{"AA+/"})));
    try std.testing.expectError(error.InvalidHeaderField, parse(a, try a.print(fmt, .{"AAA="})));
}

test "encode: epk coordinates and members of exactly max_member_len octets are written, one more is refused" {
    var buf: [max_header_json_len]u8 = undefined;
    const full = @as([max_member_len]u8, @splat(0x42));
    const over = @as([max_member_len + 1]u8, @splat(0x42));
    const json = try encode(&buf, .{ .alg = "ECDH-ES", .enc = "A128GCM", .epk = .{ .kty = "EC", .crv = "P-256", .x = &full, .y = &full }, .apu = &full, .apv = &full });
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try parse(arena.allocator(), json);
    try std.testing.expectEqualSlices(u8, &full, parsed.epk.?.x);
    try std.testing.expectEqualSlices(u8, &full, parsed.epk.?.y.?);
    try std.testing.expectEqualSlices(u8, &full, parsed.apu.?);
    try std.testing.expectEqualSlices(u8, &full, parsed.apv.?);
    try std.testing.expectError(error.BufferTooSmall, encode(&buf, .{ .alg = "ECDH-ES", .enc = "A128GCM", .epk = .{ .kty = "EC", .crv = "P-256", .x = &over } }));
    try std.testing.expectError(error.BufferTooSmall, encode(&buf, .{ .alg = "ECDH-ES", .enc = "A128GCM", .epk = .{ .kty = "EC", .crv = "P-256", .x = &full, .y = &over } }));
}

test "encode: a buffer too small for the header is BufferTooSmall, never a truncated header; cty round-trips" {
    var small: [10]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, encode(&small, .{ .alg = "dir", .enc = "A128GCM" }));
    var buf: [max_header_json_len]u8 = undefined;
    const json = try encode(&buf, .{ .alg = "dir", .enc = "A128GCM", .cty = "jwk+json" });
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const parsed = try parse(arena.allocator(), json);
    try std.testing.expectEqualStrings("jwk+json", parsed.cty.?);
}
