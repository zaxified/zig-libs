// SPDX-License-Identifier: MIT

//! Signed JSON (Matrix specification, appendix "Signing JSON"): an object
//! carries its signatures in itself, under `signatures.<entity>.<key id>`, over
//! the canonical form of everything but `signatures` and `unsigned`.
//!
//! No private key enters this module: `sign` hands the bytes to the caller's
//! signer.

const std = @import("std");
const ct25519 = @import("ct25519");
const canonical = @import("canonical.zig");
const ids = @import("ids.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

pub const signature_length = 64;
pub const public_key_length = 32;

/// The members a signature does not cover.
pub const uncovered = [_][]const u8{ "signatures", "unsigned" };

pub const BytesError = canonical.ValueError || Allocator.Error || error{NotAnObject};

/// The bytes a signature of `object` is computed over; the caller frees them.
pub fn signedBytes(gpa: Allocator, object: Value) BytesError![]u8 {
    if (object != .object) return error.NotAnObject;
    return canonical.toOwnedSlice(gpa, object, .{ .omit = &uncovered });
}

pub const AddError = Allocator.Error || error{
    NotAnObject,
    /// `signatures`, or the entity's entry in it, is not an object.
    MalformedSignatures,
    /// `key_id` is not `ed25519:<name>`.
    UnsupportedAlgorithm,
};

/// Put `signature` under `signatures.<entity>.<key_id>` of `object`, keeping
/// every other signature and replacing one by the same key. What is added is
/// allocated from `arena`, which must be the one `object` lives in. An
/// allocation failure may leave an empty `signatures` or entity object behind.
pub fn addSignature(arena: Allocator, object: *Value, entity: []const u8, key_id: []const u8, signature: *const [signature_length]u8) AddError!void {
    if (object.* != .object) return error.NotAnObject;
    if (!isEd25519(key_id)) return error.UnsupportedAlgorithm;
    const encoded = try arena.dupe(u8, &encodeBase64(signature_length, signature));
    const signatures = try childObject(arena, &object.object, "signatures");
    const own = try childObject(arena, signatures, try arena.dupe(u8, entity));
    try own.put(arena, try arena.dupe(u8, key_id), .{ .string = encoded });
}

fn childObject(arena: Allocator, parent: *std.json.ObjectMap, name: []const u8) AddError!*std.json.ObjectMap {
    const entry = try parent.getOrPut(arena, name);
    if (!entry.found_existing) entry.value_ptr.* = .{ .object = .empty };
    if (entry.value_ptr.* != .object) return error.MalformedSignatures;
    return &entry.value_ptr.object;
}

/// Sign `object` as `entity` and add the signature (see `addSignature`).
///
/// `signer` is anything with `sign(message: []const u8, out: *[64]u8) void`
/// making an Ed25519 signature with the key `key_id` names: an
/// `olm.Account` for a device, the caller's own type for a cross-signing key.
pub fn sign(arena: Allocator, object: *Value, entity: []const u8, key_id: []const u8, signer: anytype) (BytesError || AddError)!void {
    const message = try signedBytes(arena, object.*);
    defer arena.free(message);
    var signature: [signature_length]u8 = undefined;
    signer.sign(message, &signature);
    try addSignature(arena, object, entity, key_id, &signature);
}

pub const VerifyError = BytesError || error{
    UnsupportedAlgorithm,
    /// The object carries no signature by this entity and key.
    MissingSignature,
    /// The entry is there but is not the base64 of 64 bytes.
    MalformedSignature,
    /// The signature is not the key's over this object, or the key itself is unusable.
    InvalidSignature,
};

/// Check that `entity` signed `object` with the key `key_id`, whose public half
/// is `public_key`. The caller has established that the key belongs to the
/// entity; a key read from `object` itself proves only possession of it.
///
/// The check is vodozemac's strict one (`ct25519.verifyEd25519Dalek`): no
/// small-order key or commitment, no malleable scalar.
pub fn verify(gpa: Allocator, object: Value, entity: []const u8, key_id: []const u8, public_key: *const [public_key_length]u8) VerifyError!void {
    const signature = try signatureBy(object, entity, key_id);
    const message = try signedBytes(gpa, object);
    defer gpa.free(message);
    ct25519.verifyEd25519Dalek(signature, message, public_key.*) catch return error.InvalidSignature;
}

pub const SignatureError = error{ NotAnObject, UnsupportedAlgorithm, MissingSignature, MalformedSignature };

/// The signature `object` carries by `entity` and `key_id`, unchecked.
pub fn signatureBy(object: Value, entity: []const u8, key_id: []const u8) SignatureError![signature_length]u8 {
    if (object != .object) return error.NotAnObject;
    if (!isEd25519(key_id)) return error.UnsupportedAlgorithm;
    const signatures = object.object.get("signatures") orelse return error.MissingSignature;
    if (signatures != .object) return error.MalformedSignature;
    const own = signatures.object.get(entity) orelse return error.MissingSignature;
    if (own != .object) return error.MalformedSignature;
    const encoded = own.object.get(key_id) orelse return error.MissingSignature;
    if (encoded != .string) return error.MalformedSignature;
    return decodeBase64(signature_length, encoded.string) orelse error.MalformedSignature;
}

fn isEd25519(key_id: []const u8) bool {
    const parsed = ids.KeyId.parse(key_id) catch return false;
    return std.mem.eql(u8, parsed.algorithm, "ed25519");
}

/// Unpadded base64 of `bytes`, the form of every binary value in Matrix JSON.
/// For public values: the encoder is not constant-time.
pub fn encodeBase64(comptime n: usize, bytes: *const [n]u8) [std.base64.standard_no_pad.Encoder.calcSize(n)]u8 {
    var out: [std.base64.standard_no_pad.Encoder.calcSize(n)]u8 = undefined;
    _ = std.base64.standard_no_pad.Encoder.encode(&out, bytes);
    return out;
}

/// Exactly `n` bytes from base64 with or without padding, or null. Non-zero
/// trailing bits are refused, which leaves a value two spellings, padded and
/// unpadded: compare the decoded bytes, not the text. For public values: the
/// decoder is not constant-time.
pub fn decodeBase64(comptime n: usize, text: []const u8) ?[n]u8 {
    const codecs = std.base64.standard;
    const padded = codecs.Encoder.calcSize(n);
    const bare = std.base64.standard_no_pad.Encoder.calcSize(n);
    var out: [n]u8 = undefined;
    if (text.len == bare) {
        std.base64.standard_no_pad.Decoder.decode(&out, text) catch return null;
    } else if (text.len == padded) {
        // The length does not say how many of the last characters are padding:
        // without any, the text decodes to more than `n` bytes, past `out`;
        // with one too many, to fewer, and the last byte of `out` stays
        // undefined.
        if ((codecs.Decoder.calcSizeForSlice(text) catch return null) != n) return null;
        codecs.Decoder.decode(&out, text) catch return null;
    } else return null;
    return out;
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;

/// The specification's test key ("Cryptographic Test Vectors", "Signing Key").
/// The published text ends in `XA1`, whose spare bits are not zero and which
/// `decodeBase64` therefore refuses; this is the same 32 bytes.
const SpecSigner = struct {
    pair: Ed25519.KeyPair,

    fn init() !SpecSigner {
        const text = "YJDBA9Xnr2sVqXD9Vj7XVUnmFZcZrlw8Md7kMW+3XA0";
        return .{ .pair = try Ed25519.KeyPair.generateDeterministic(decodeBase64(32, text).?) };
    }

    // secret-api-ok: test helper, the key is the specification's published test key
    pub fn sign(s: *const SpecSigner, message: []const u8, out: *[64]u8) void {
        out.* = (s.pair.sign(message, null) catch unreachable).toBytes();
    }
};

fn expectSigned(want: []const u8, text: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const signer: SpecSigner = try .init();
    var object = try canonical.parse(a, text, .{});
    try sign(a, &object, "domain", "ed25519:1", &signer);
    const got = object.object.get("signatures").?.object.get("domain").?.object.get("ed25519:1").?.string;
    try testing.expectEqualStrings(want, got);
    try verify(testing.allocator, object, "domain", "ed25519:1", &signer.pair.public_key.toBytes());
}

test "the specification's JSON signing vectors" {
    try expectSigned("K8280/U9SSy9IVtjBuVeLr+HpOB4BQFWbg+UZaADMtTdGYI7Geitb76LTrr5QV/7Xg4ahLwYGYZzuHGZKM5ZAQ", "{}");
    try expectSigned("KqmLSbO39/Bzb0QIYE82zqLwsA+PDzYIpIRA2sRQ4sL53+sN6/fpNSoqE7BP7vBZhG6kYdD13EIMJpvhJI+6Bw", "{\"one\":1,\"two\":\"Two\"}");
}

test "signatures and unsigned are not covered, everything else is" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const signer: SpecSigner = try .init();
    const key = signer.pair.public_key.toBytes();
    var object = try canonical.parse(a, "{\"one\":1,\"unsigned\":{\"age\":0.5}}", .{});
    try sign(a, &object, "domain", "ed25519:1", &signer);

    object.object.getPtr("unsigned").?.* = .{ .bool = true };
    try object.object.getPtr("signatures").?.object.put(a, "other", .{ .integer = 1 });
    try verify(testing.allocator, object, "domain", "ed25519:1", &key);

    object.object.getPtr("one").?.* = .{ .integer = 2 };
    try testing.expectError(error.InvalidSignature, verify(testing.allocator, object, "domain", "ed25519:1", &key));
    object.object.getPtr("one").?.* = .{ .integer = 1 };
    try object.object.put(a, "two", .null);
    try testing.expectError(error.InvalidSignature, verify(testing.allocator, object, "domain", "ed25519:1", &key));
}

test "addSignature keeps other signatures and replaces its own" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var object = try canonical.parse(a, "{\"signatures\":{\"x\":{\"ed25519:a\":\"old\",\"ed25519:b\":\"kept\"},\"y\":{\"ed25519:c\":\"kept\"}}}", .{});
    try addSignature(a, &object, "x", "ed25519:a", &@as([64]u8, @splat(0)));
    try addSignature(a, &object, "z", "ed25519:d", &@as([64]u8, @splat(0xff)));
    const got = try canonical.toOwnedSlice(testing.allocator, object, .{});
    defer testing.allocator.free(got);
    const zeros = encodeBase64(64, &@as([64]u8, @splat(0)));
    const ones = encodeBase64(64, &@as([64]u8, @splat(0xff)));
    const want = try a.print("{{\"signatures\":{{\"x\":{{\"ed25519:a\":\"{s}\",\"ed25519:b\":\"kept\"}},\"y\":{{\"ed25519:c\":\"kept\"}},\"z\":{{\"ed25519:d\":\"{s}\"}}}}}}", .{ &zeros, &ones });
    try testing.expectEqualStrings(want, got);
}

test "addSignature keeps nothing of the caller's names" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var entity = "domain".*;
    var key_id = "ed25519:1".*;
    var object = try canonical.parse(arena.allocator(), "{}", .{});
    try addSignature(arena.allocator(), &object, &entity, &key_id, &@splat(0));
    @memset(&entity, 'x');
    @memset(&key_id, 'x');
    const added = object.object.get("signatures").?.object;
    try testing.expectEqualStrings("domain", added.keys()[0]);
    try testing.expectEqualStrings("ed25519:1", added.values()[0].object.keys()[0]);
}

test "every refusal of signatureBy, addSignature and verify has its own error" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig: [64]u8 = @splat(0);
    const cases = [_]struct { []const u8, SignatureError }{
        .{ "[]", error.NotAnObject },
        .{ "{}", error.MissingSignature },
        .{ "{\"signatures\":{}}", error.MissingSignature },
        .{ "{\"signatures\":{\"d\":{}}}", error.MissingSignature },
        .{ "{\"signatures\":{\"d\":{\"ed25519:2\":\"x\"}}}", error.MissingSignature },
        .{ "{\"signatures\":[]}", error.MalformedSignature },
        .{ "{\"signatures\":{\"d\":1}}", error.MalformedSignature },
        .{ "{\"signatures\":{\"d\":{\"ed25519:1\":1}}}", error.MalformedSignature },
        .{ "{\"signatures\":{\"d\":{\"ed25519:1\":\"AAAA\"}}}", error.MalformedSignature },
    };
    for (cases) |c| {
        const object = try canonical.parse(a, c[0], .{});
        try testing.expectError(c[1], signatureBy(object, "d", "ed25519:1"));
        try testing.expectError(c[1], verify(testing.allocator, object, "d", "ed25519:1", &@splat(0)));
    }
    var empty = try canonical.parse(a, "{}", .{});
    for ([_][]const u8{ "curve25519:1", "ed25519", ":1", "" }) |key_id| {
        try testing.expectError(error.UnsupportedAlgorithm, signatureBy(empty, "d", key_id));
        try testing.expectError(error.UnsupportedAlgorithm, addSignature(a, &empty, "d", key_id, &sig));
    }
    var array = try canonical.parse(a, "[]", .{});
    try testing.expectError(error.NotAnObject, addSignature(a, &array, "d", "ed25519:1", &sig));
    try testing.expectError(error.NotAnObject, signedBytes(a, array));
    for ([_][]const u8{ "{\"signatures\":1}", "{\"signatures\":{\"d\":1}}" }) |text| {
        var object = try canonical.parse(a, text, .{});
        try testing.expectError(error.MalformedSignatures, addSignature(a, &object, "d", "ed25519:1", &sig));
    }
}

test "verify is strict: the identity key with the identity signature is refused" {
    // Any message verifies under a small-order key without the strict check.
    // `ct25519` tests the other refusals (small-order R, non-canonical scalar).
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var object = try canonical.parse(arena.allocator(), "{}", .{});
    var weak: [64]u8 = @splat(0);
    weak[0] = 1; // R = identity, s = 0
    try addSignature(arena.allocator(), &object, "d", "ed25519:1", &weak);
    const identity: [32]u8 = [_]u8{1} ++ @as([31]u8, @splat(0));
    try testing.expectError(error.InvalidSignature, verify(testing.allocator, object, "d", "ed25519:1", &identity));
}

test "base64: both paddings in, unpadded out, no spare bits" {
    try testing.expectEqualStrings("Zm9vYg", &encodeBase64(4, "foob"));
    try testing.expectEqualStrings("foob", &decodeBase64(4, "Zm9vYg").?);
    try testing.expectEqualStrings("foob", &decodeBase64(4, "Zm9vYg==").?);
    for ([_][]const u8{ "Zm9vYg=", "Zm9vYh", "Zm9vYh==", "Zm9vY-", "Zm9v", "Zm9vYmE", "" }) |bad| {
        try testing.expect(decodeBase64(4, bad) == null);
    }
}

test "base64: a text of the padded length that decodes to another size" {
    // More bytes than asked for, which were written past the output.
    try testing.expect(decodeBase64(4, "Zm9vYmFy") == null);
    try testing.expect(decodeBase64(32, &@as([44]u8, @splat('A'))) == null); // a key
    try testing.expect(decodeBase64(64, &@as([88]u8, @splat('A'))) == null); // a signature
    try testing.expect(decodeBase64(64, &(@as([87]u8, @splat('A')) ++ "=".*)) == null);
    // Fewer, which left the last byte undefined.
    try testing.expect(decodeBase64(2, "QQ==") == null);
    try testing.expect(decodeBase64(32, &(@as([42]u8, @splat('A')) ++ "==".*)) == null);
    // The right ones.
    try testing.expect(decodeBase64(32, &(@as([43]u8, @splat('A')) ++ "=".*)) != null);
    try testing.expect(decodeBase64(64, &(@as([86]u8, @splat('A')) ++ "==".*)) != null);
}

test "a key or a signature of the padded length without padding is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const object = try canonical.parse(arena.allocator(), "{\"signatures\":{\"d\":{\"ed25519:1\":\"" ++ &@as([88]u8, @splat('A')) ++ "\"}}}", .{});
    try testing.expectError(error.MalformedSignature, signatureBy(object, "d", "ed25519:1"));
}

test "sign and verify under allocation failure" {
    const run = struct {
        fn run(gpa: Allocator) !void {
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const signer: SpecSigner = try .init();
            var object = try canonical.parse(arena.allocator(), "{\"b\":1,\"a\":2}", .{});
            try sign(arena.allocator(), &object, "domain", "ed25519:1", &signer);
            try verify(gpa, object, "domain", "ed25519:1", &signer.pair.public_key.toBytes());
        }
    }.run;
    try testing.checkAllAllocationFailures(testing.allocator, run, .{});
}
