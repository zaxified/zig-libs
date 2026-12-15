// SPDX-License-Identifier: MIT

//! Tests that the 2026-12-15 whole-module mutation run asked for: the JSON
//! serialization's guards and header members (RFC 7516 §7.2), the `epk` JWK
//! members (RFC 7518 §6.2.1, RFC 8037 §2), the CEK draw of the key-wrapping
//! algorithms, the scalar checks of the NIST curves and the `kid` / `cty`
//! header members. Expected values come from the RFCs and from arithmetic, not
//! from what the module prints.

const std = @import("std");
const jwe = @import("root.zig");

const ecdhes = jwe.ecdhes;
const aeskw = jwe.aeskw;
const b64 = std.base64.url_safe_no_pad;
const gpa = std.testing.allocator;

fn entropy(gen: *std.Random.DefaultCsprng) jwe.Entropy {
    return .{ .fixed_for_test = gen.random() };
}

fn decodeAlloc(s: []const u8) ![]u8 {
    const n = try b64.Decoder.calcSizeForSlice(s);
    const buf = try gpa.alloc(u8, n);
    errdefer gpa.free(buf);
    try b64.Decoder.decode(buf, s);
    return buf;
}

fn headerOf(token: []const u8) !std.json.Parsed(std.json.Value) {
    var it = std.mem.splitScalar(u8, token, '.');
    const raw = try decodeAlloc(it.next().?);
    defer gpa.free(raw);
    return std.json.parseFromSlice(std.json.Value, gpa, raw, .{});
}

test "compact header carries kid and cty when given (RFC 7515 §4.1.4 and §4.1.10 names)" {
    const key: [16]u8 = @splat(7);
    var gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(1)));
    const token = try jwe.encryptCompact(gpa, .dir, .A128GCM, .{ .symmetric = &key }, "x", "", entropy(&gen), .{ .kid = "key-1", .cty = "JWT" });
    defer gpa.free(token);
    const h = try headerOf(token);
    defer h.deinit();
    try std.testing.expectEqualStrings("key-1", h.value.object.get("kid").?.string);
    try std.testing.expectEqualStrings("JWT", h.value.object.get("cty").?.string);
    try std.testing.expectEqualStrings("dir", h.value.object.get("alg").?.string);
    try std.testing.expectEqualStrings("A128GCM", h.value.object.get("enc").?.string);
}

test "the ECDH-ES epk is a public JWK: kty EC with crv and x, y of the field width, kty OKP without y for X25519" {
    var gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(2)));
    inline for (.{ .p256, .p384, .p521, .x25519 }, .{ "P-256", "P-384", "P-521", "X25519" }, .{ 32, 48, 66, 32 }) |crv, name, width| {
        var recipient: ecdhes.EphemeralKeyPair = undefined;
        ecdhes.generateEphemeral(&recipient, crv, entropy(&gen));
        const token = try jwe.encryptCompact(gpa, .@"ECDH-ES", .A128GCM, .{ .ec_public = recipient.public }, "pt", "", entropy(&gen), .{});
        defer gpa.free(token);
        const h = try headerOf(token);
        defer h.deinit();
        const epk = h.value.object.get("epk").?.object;
        try std.testing.expectEqualStrings(if (crv == .x25519) "OKP" else "EC", epk.get("kty").?.string);
        try std.testing.expectEqualStrings(name, epk.get("crv").?.string);
        const x = try decodeAlloc(epk.get("x").?.string);
        defer gpa.free(x);
        try std.testing.expectEqual(@as(usize, width), x.len);
        if (crv == .x25519) {
            try std.testing.expect(epk.get("y") == null);
        } else {
            const y = try decodeAlloc(epk.get("y").?.string);
            defer gpa.free(y);
            try std.testing.expectEqual(@as(usize, width), y.len);
        }
        const plain = try jwe.decryptCompact(gpa, .{ .ec_private = &recipient.private }, token, .{});
        defer gpa.free(plain);
        try std.testing.expectEqualStrings("pt", plain);
    }
}

test "Curve.coordinateLen is the JWK coordinate width (RFC 7518 §6.2.1.2: the full field width; RFC 8037 §2: 32)" {
    try std.testing.expectEqual(@as(usize, 32), ecdhes.Curve.p256.coordinateLen());
    try std.testing.expectEqual(@as(usize, 48), ecdhes.Curve.p384.coordinateLen());
    try std.testing.expectEqual(@as(usize, 66), ecdhes.Curve.p521.coordinateLen());
    try std.testing.expectEqual(@as(usize, 32), ecdhes.Curve.x25519.coordinateLen());
}

test "deriveZ refuses a scalar of 0 or above the group order on every NIST curve, and zeroes its output" {
    var gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(3)));
    inline for (.{ .p256, .p384, .p521 }) |crv| {
        var peer: ecdhes.EphemeralKeyPair = undefined;
        ecdhes.generateEphemeral(&peer, crv, entropy(&gen));
        const curve: ecdhes.Curve = crv;
        const n = comptime curve.coordinateLen();
        var bad: [2]ecdhes.PrivateKey = undefined;
        bad[0] = @unionInit(ecdhes.PrivateKey, @tagName(crv), @as([n]u8, @splat(0)));
        bad[1] = @unionInit(ecdhes.PrivateKey, @tagName(crv), @as([n]u8, @splat(0xff)));
        for (&bad) |*sk| {
            var out: [ecdhes.max_z_len]u8 = @splat(0xaa);
            try std.testing.expectError(error.InvalidKey, ecdhes.deriveZ(sk, peer.public, &out));
            try std.testing.expect(std.mem.allEqual(u8, &out, 0));
        }
    }
}

test "ECDH-ES+A128KW draws the random CEK from the entropy, right after the ephemeral scalar" {
    // A dropped draw still round-trips (the wrapped CEK is whatever the stack held); the content key shows it.
    var seed_gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(4)));
    var recipient: ecdhes.EphemeralKeyPair = undefined;
    ecdhes.generateEphemeral(&recipient, .p256, entropy(&seed_gen));
    var gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x5c)));
    const token = try jwe.encryptCompact(gpa, .@"ECDH-ES+A128KW", .A128GCM, .{ .ec_public = recipient.public }, "cek draw", "", entropy(&gen), .{});
    defer gpa.free(token);

    var it = std.mem.splitScalar(u8, token, '.');
    const header_b64 = it.next().?;
    _ = it.next().?;
    var iv: [12]u8 = undefined;
    try b64.Decoder.decode(&iv, it.next().?);
    var ct: [8]u8 = undefined;
    try b64.Decoder.decode(&ct, it.next().?);
    var tag: [16]u8 = undefined;
    try b64.Decoder.decode(&tag, it.next().?);

    var expect = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x5c)));
    var scalar: [32]u8 = undefined;
    expect.random().bytes(&scalar); // the ephemeral private scalar
    var cek: [16]u8 = undefined;
    expect.random().bytes(&cek);
    var back: [8]u8 = undefined;
    _ = try jwe.enc.decrypt(.A128GCM, &cek, &iv, header_b64, &ct, &tag, &back);
    try std.testing.expectEqualStrings("cek draw", &back);
}

fn jsonRecipientEk(doc: []const u8, index: usize) ![]u8 {
    const v = try std.json.parseFromSlice(std.json.Value, gpa, doc, .{});
    defer v.deinit();
    const r = v.value.object.get("recipients").?.array.items[index].object;
    return decodeAlloc(r.get("encrypted_key").?.string);
}

test "a general JWE with GCMKW, AxxxKW and PBES2 recipients opens for each key; the CEK is one draw, the first of the entropy" {
    const kek_a: [16]u8 = @splat(0x11);
    const kek_b: [16]u8 = @splat(0x22);
    const recipients = [_]jwe.JsonRecipient{
        .{ .key_alg = .A128GCMKW, .key = .{ .symmetric = &kek_a } },
        .{ .key_alg = .A128KW, .key = .{ .symmetric = &kek_b } },
        .{ .key_alg = .@"PBES2-HS256+A128KW", .key = .{ .password = "hunter2" }, .opts = .{ .pbes2_iterations = 1000 } },
    };
    var gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x61)));
    const doc = try jwe.encryptJsonRecipients(gpa, .general, .A128GCM, &recipients, "three recipients", entropy(&gen), .{});
    defer gpa.free(doc);

    const keys = [_]jwe.KeyMaterial{ .{ .symmetric = &kek_a }, .{ .symmetric = &kek_b }, .{ .password = "hunter2" } };
    for (keys) |k| {
        const plain = try jwe.decryptJson(gpa, k, doc, .{});
        defer gpa.free(plain);
        try std.testing.expectEqualStrings("three recipients", plain);
    }

    // The shared CEK is the first 16 octets of the entropy (RFC 7516 §11.5: random, from the CSPRNG), and every
    // AxxxKW recipient wraps that one key (RFC 3394).
    var expect = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x61)));
    var want: [16]u8 = undefined;
    expect.random().bytes(&want);
    const ek_b = try jsonRecipientEk(doc, 1);
    defer gpa.free(ek_b);
    var got: [16]u8 = undefined;
    _ = try aeskw.unwrap(&kek_b, ek_b, &got);
    try std.testing.expectEqualSlices(u8, &want, &got);
}

test "encryptJsonRecipients: 32 recipients are accepted, 33 are not; an unknown alg and direct ECDH-ES next to another recipient are refused" {
    const kek: [16]u8 = @splat(0x33);
    const one = jwe.JsonRecipient{ .key_alg = .A128KW, .key = .{ .symmetric = &kek } };
    var many: [33]jwe.JsonRecipient = @splat(one);
    var gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x62)));
    const doc = try jwe.encryptJsonRecipients(gpa, .general, .A128GCM, many[0..32], "thirty-two", entropy(&gen), .{});
    defer gpa.free(doc);
    const plain = try jwe.decryptJson(gpa, .{ .symmetric = &kek }, doc, .{});
    defer gpa.free(plain);
    try std.testing.expectEqualStrings("thirty-two", plain);
    try std.testing.expectError(error.InvalidRecipients, jwe.encryptJsonRecipients(gpa, .general, .A128GCM, many[0..33], "x", entropy(&gen), .{}));

    const unknown = [_]jwe.JsonRecipient{.{ .key_alg = .unknown, .key = .{ .symmetric = &kek } }};
    try std.testing.expectError(error.UnsupportedAlg, jwe.encryptJsonRecipients(gpa, .general, .A128GCM, &unknown, "x", entropy(&gen), .{}));

    var peer: ecdhes.EphemeralKeyPair = undefined;
    ecdhes.generateEphemeral(&peer, .p256, entropy(&gen));
    const mixed = [_]jwe.JsonRecipient{ one, .{ .key_alg = .@"ECDH-ES", .key = .{ .ec_public = peer.public } } };
    try std.testing.expectError(error.UnsupportedAlg, jwe.encryptJsonRecipients(gpa, .general, .A128GCM, &mixed, "x", entropy(&gen), .{}));
    many[1] = .{ .key_alg = .@"ECDH-ES", .key = .{ .ec_public = peer.public } };
    try std.testing.expectError(error.UnsupportedAlg, jwe.encryptJsonRecipients(gpa, .general, .A128GCM, many[0..2], "x", entropy(&gen), .{}));
}

test "JSON serialization: cty in the protected header, no encrypted_key member for dir (RFC 7516 §7.2.1), CBC-HMAC with a block-multiple plaintext" {
    const key32: [32]u8 = @splat(0x44);
    const dir = [_]jwe.JsonRecipient{.{ .key_alg = .dir, .key = .{ .symmetric = &key32 } }};
    var gen = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x63)));
    const pt: [32]u8 = @splat('p'); // two whole blocks: PKCS#7 adds a third
    const doc = try jwe.encryptJsonRecipients(gpa, .flattened, .@"A128CBC-HS256", &dir, &pt, entropy(&gen), .{ .cty = "JWT" });
    defer gpa.free(doc);
    try std.testing.expect(std.mem.find(u8, doc, "encrypted_key") == null);
    const v = try std.json.parseFromSlice(std.json.Value, gpa, doc, .{});
    defer v.deinit();
    const prot = try decodeAlloc(v.value.object.get("protected").?.string);
    defer gpa.free(prot);
    const ph = try std.json.parseFromSlice(std.json.Value, gpa, prot, .{});
    defer ph.deinit();
    try std.testing.expectEqualStrings("JWT", ph.value.object.get("cty").?.string);
    try std.testing.expectEqualStrings("A128CBC-HS256", ph.value.object.get("enc").?.string);
    const plain = try jwe.decryptJson(gpa, .{ .symmetric = &key32 }, doc, .{});
    defer gpa.free(plain);
    try std.testing.expectEqualSlices(u8, &pt, plain);
}

/// A JSON JWE under `key` (A128GCM, `dir`): `protected_json` is the protected header as written,
/// `extra_top` extra top-level members (a leading comma included), `pad_to` pads the document with
/// trailing spaces to that length.
fn jsonDoc(protected_json: []const u8, header_member: []const u8, extra_top: []const u8, key: *const [16]u8, pad_to: usize) ![]u8 {
    const iv: [12]u8 = @splat(0x24);
    const protected_b64 = try gpa.alloc(u8, b64.Encoder.calcSize(protected_json.len));
    defer gpa.free(protected_b64);
    _ = b64.Encoder.encode(protected_b64, protected_json);
    const pt = "limits";
    var ct: [pt.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    _ = try jwe.enc.encrypt(.A128GCM, key, &iv, protected_b64, pt, &ct, &tag);
    var iv_b64: [16]u8 = undefined;
    var ct_b64: [8]u8 = undefined;
    var tag_b64: [22]u8 = undefined;
    _ = b64.Encoder.encode(&iv_b64, &iv);
    _ = b64.Encoder.encode(&ct_b64, &ct);
    _ = b64.Encoder.encode(&tag_b64, &tag);
    const base = try std.fmt.allocPrint(gpa, "{{\"protected\":\"{s}\"{s}{s},\"iv\":\"{s}\",\"ciphertext\":\"{s}\",\"tag\":\"{s}\"}}", .{ protected_b64, header_member, extra_top, iv_b64[0..], ct_b64[0..], tag_b64[0..] });
    defer gpa.free(base);
    const out = try gpa.alloc(u8, @max(base.len, pad_to));
    @memcpy(out[0..base.len], base);
    @memset(out[base.len..], ' ');
    return out;
}

test "decryptJson: the document is bounded at max_json_len, the protected header at max_header_b64_len, both exactly" {
    const key: [16]u8 = @splat(0x55);
    const hdr = ",\"header\":{\"alg\":\"dir\"}";
    const prot = "{\"enc\":\"A128GCM\"}";

    const at = try jsonDoc(prot, hdr, "", &key, jwe.max_json_len);
    defer gpa.free(at);
    try std.testing.expectEqual(jwe.max_json_len, at.len);
    const ok = try jwe.decryptJson(gpa, .{ .symmetric = &key }, at, .{});
    defer gpa.free(ok);
    try std.testing.expectEqualStrings("limits", ok);
    const over = try jsonDoc(prot, hdr, "", &key, jwe.max_json_len + 1);
    defer gpa.free(over);
    try std.testing.expectError(error.MalformedToken, jwe.decryptJson(gpa, .{ .symmetric = &key }, over, .{}));

    // A protected header of 12288 octets is exactly 16384 base64url characters.
    const raw_max = jwe.header.max_header_b64_len / 4 * 3;
    var big: [raw_max + 3]u8 = undefined;
    for ([_]usize{ raw_max, raw_max + 3 }) |n| {
        @memset(big[0..n], ' ');
        @memcpy(big[0 .. prot.len - 1], prot[0 .. prot.len - 1]);
        big[n - 1] = '}';
        const doc = try jsonDoc(big[0..n], hdr, "", &key, 0);
        defer gpa.free(doc);
        if (n == raw_max) {
            const p = try jwe.decryptJson(gpa, .{ .symmetric = &key }, doc, .{});
            defer gpa.free(p);
            try std.testing.expectEqualStrings("limits", p);
        } else {
            try std.testing.expectError(error.HeaderTooLarge, jwe.decryptJson(gpa, .{ .symmetric = &key }, doc, .{}));
        }
    }
}

test "decryptJson: a missing iv, ciphertext or tag is MalformedToken; aad must be base64url" {
    const k: jwe.KeyMaterial = .{ .symmetric = &@as([16]u8, @splat(0)) };
    const docs = [_][]const u8{
        "{\"protected\":\"e30\",\"ciphertext\":\"AAAA\",\"tag\":\"AAAA\"}",
        "{\"protected\":\"e30\",\"iv\":\"AAAA\",\"tag\":\"AAAA\"}",
        "{\"protected\":\"e30\",\"iv\":\"AAAA\",\"ciphertext\":\"AAAA\"}",
    };
    for (docs) |d| try std.testing.expectError(error.MalformedToken, jwe.decryptJson(gpa, k, d, .{}));
    try std.testing.expectError(error.InvalidBase64, jwe.decryptJson(gpa, k, "{\"protected\":\"e30\",\"aad\":\"!!!\",\"iv\":\"AAAA\",\"ciphertext\":\"AAAA\",\"tag\":\"AAAA\"}", .{}));
}

test "decryptJson: the shared unprotected header counts, an unknown alg is UnsupportedAlg, expect_enc pins the enc" {
    const key: [16]u8 = @splat(0x56);
    const prot = "{\"enc\":\"A128GCM\"}";

    // `alg` only in the shared unprotected header (RFC 7516 §7.2.1).
    const shared = try jsonDoc(prot, "", ",\"unprotected\":{\"alg\":\"dir\"}", &key, 0);
    defer gpa.free(shared);
    const p = try jwe.decryptJson(gpa, .{ .symmetric = &key }, shared, .{});
    defer gpa.free(p);
    try std.testing.expectEqualStrings("limits", p);

    const unknown = try jsonDoc(prot, ",\"header\":{\"alg\":\"bogus\"}", "", &key, 0);
    defer gpa.free(unknown);
    try std.testing.expectError(error.UnsupportedAlg, jwe.decryptJson(gpa, .{ .symmetric = &key }, unknown, .{}));

    const dir = try jsonDoc(prot, ",\"header\":{\"alg\":\"dir\"}", "", &key, 0);
    defer gpa.free(dir);
    try std.testing.expectError(error.EncMismatch, jwe.decryptJson(gpa, .{ .symmetric = &key }, dir, .{ .expect_enc = .A256GCM }));
    try std.testing.expectError(error.AlgMismatch, jwe.decryptJson(gpa, .{ .symmetric = &key }, dir, .{ .expect_alg = .A128KW }));
}

test "decryptJson: 32 recipients are read, 33 are MalformedToken" {
    const key: [16]u8 = @splat(0x57);
    const prot = "{\"enc\":\"A128GCM\"}";
    // 31 AES-KW recipients whose Encrypted Key is 24 zero octets (the RFC 3394 integrity check refuses it), then dir.
    var members: std.ArrayList(u8) = .empty;
    defer members.deinit(gpa);
    for (0..31) |_| try members.appendSlice(gpa, "{\"header\":{\"alg\":\"A128KW\"},\"encrypted_key\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"},");
    const dir_member = "{\"header\":{\"alg\":\"dir\"}}";
    const extra32 = try std.fmt.allocPrint(gpa, ",\"recipients\":[{s}{s}]", .{ members.items, dir_member });
    defer gpa.free(extra32);
    const d32 = try jsonDoc(prot, "", extra32, &key, 0);
    defer gpa.free(d32);
    const p = try jwe.decryptJson(gpa, .{ .symmetric = &key }, d32, .{});
    defer gpa.free(p);
    try std.testing.expectEqualStrings("limits", p);

    const extra33 = try std.fmt.allocPrint(gpa, ",\"recipients\":[{s}{s},{s}]", .{ members.items, dir_member, dir_member });
    defer gpa.free(extra33);
    const d33 = try jsonDoc(prot, "", extra33, &key, 0);
    defer gpa.free(d33);
    try std.testing.expectError(error.MalformedToken, jwe.decryptJson(gpa, .{ .symmetric = &key }, d33, .{}));
}
