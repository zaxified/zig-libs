// SPDX-License-Identifier: MIT
//! Tests of `dpop.zig`: the RFC's own examples, one test per check of RFC 9449
//! §4.3 (its name starts with "§4.3 check N"), and the guard over `router`.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const router = @import("router");
const jwt = @import("root.zig");
const fz = @import("fuzz_test.zig");
const v9964 = @import("rfc9964_vectors.zig");
const v7520 = @import("rfc7520_vectors.zig");
const dpop = jwt.dpop;

const gpa = testing.allocator;
const b64 = std.base64.url_safe_no_pad.Encoder;

// ── the RFC's examples ──────────────────────────────────────────────────────

const rfc_head = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik" ++
    "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR" ++
    "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE" ++
    "QSIsImNydiI6IlAtMjU2In19.";
/// Figure 2 / 5: POST https://server.example.com/token at 1562262616.
const rfc_token_proof = rfc_head ++ "eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVy" ++
    "LmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj" ++
    "8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg";
/// Figure 13: GET https://resource.example.org/protectedresource with `ath`.
const rfc_resource_proof = rfc_head ++ "eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIj" ++
    "oiR0VUIiwiaHR1IjoiaHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0Z" ++
    "WRyZXNvdXJjZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNF" ++
    "c05yV0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9.2oW9RP35yRqzhrtNP86L-Ey71E" ++
    "OptxRimPPToA1plemAgR6pxHF8y6-yqyVnmcw6Fy1dqd-jfxSYoMxhAJpLjA";
const rfc_access_token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
const rfc_ath = "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo";
const rfc_jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

test "RFC 9449 §4.1, §7.1: the published proofs pass every check, and `ath` and `jkt` are the published ones" {
    const v = try dpop.Verifier.init(.{ .replay = .unchecked });
    const p = try v.verify(gpa, .{
        .fields = &.{rfc_token_proof},
        .method = "POST",
        .url = "https://server.example.com/token",
        .binding = .none,
    }, 1562262616);
    try testing.expectEqualStrings(rfc_jkt, &p.jkt);
    try testing.expectEqual(1562262616, p.iat);

    try testing.expectEqualStrings(rfc_ath, &dpop.accessTokenHash(rfc_access_token));
    _ = try v.verify(gpa, .{
        .fields = &.{rfc_resource_proof},
        .method = "GET",
        .url = "https://resource.example.org/protectedresource",
        .binding = .{ .access_token = .{ .token = rfc_access_token, .jkt = rfc_jkt } },
    }, 1562262618);
    // Its signature covers the claims: the same proof elsewhere is no proof.
    try testing.expectError(error.UrlMismatch, v.verify(gpa, .{
        .fields = &.{rfc_resource_proof},
        .method = "GET",
        .url = "https://resource.example.org/other",
        .binding = .{ .access_token = .{ .token = rfc_access_token, .jkt = rfc_jkt } },
    }, 1562262618));
}

test "RFC 8037 A.3, RFC 9964: thumbprints of the published Ed25519 and ML-DSA keys" {
    // RFC 8037 A.1's private key.
    var seed: [32]u8 = undefined;
    try std.base64.url_safe_no_pad.Decoder.decode(&seed, "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A");
    const kp = try jwt.Ed25519.KeyPair.generateDeterministic(seed);
    try testing.expectEqualStrings("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", &try dpop.thumbprint(.{ .ed25519 = &kp }));
    try testing.expectError(error.InvalidKey, dpop.thumbprint(.{ .hs256 = &@as([64]u8, @splat(1)) }));
}

// ── a hand-made proof ───────────────────────────────────────────────────────

const now: i64 = 1_800_000_000;
const url = "https://api.example.com/things/7";
const access_token = "token-1";

fn es256(out: *jwt.EcdsaP256Sha256.KeyPair, fill: u8) !jwt.SigningKey {
    const seed: [32]u8 = @splat(fill);
    try jwt.EcdsaP256Sha256.KeyPair.generateDeterministicInto(out, &seed);
    return .{ .es256 = out };
}

/// A proof given as text, so a test can say what is wrong with it.
const Raw = struct {
    typ: []const u8 = "\"dpop+jwt\"",
    alg: []const u8 = "ES256",
    /// Null: the signer's public JWK.
    jwk: ?[]const u8 = null,
    /// Put before the closing brace of the signer's JWK.
    jwk_more: []const u8 = "",
    header_more: []const u8 = "",
    claims: []const u8 = good_claims,
};
const good_claims = std.fmt.comptimePrint(
    \\{{"jti":"id-1","htm":"GET","htu":"{s}","iat":{d}}}
, .{ url, now });

fn mint(arena: std.mem.Allocator, key: jwt.SigningKey, r: Raw) ![]const u8 {
    var jwk: std.Io.Writer.Allocating = .init(arena);
    if (r.jwk) |j| try jwk.writer.writeAll(j) else {
        try dpop.writePublicJwk(&jwk.writer, key);
        jwk.writer.end -= 1;
        try jwk.writer.print("{s}}}", .{r.jwk_more});
    }
    const header = try arena.print("{{\"typ\":{s},\"alg\":\"{s}\",\"jwk\":{s}{s}}}", .{ r.typ, r.alg, jwk.written(), r.header_more });
    var out: std.Io.Writer.Allocating = .init(arena);
    try b64.encodeWriter(&out.writer, header);
    try out.writer.writeByte('.');
    try b64.encodeWriter(&out.writer, r.claims);
    var sig_buf: [jwt.SigningKey.max_signature_len]u8 = undefined;
    const sig = try key.sign(out.written(), &sig_buf);
    try out.writer.writeByte('.');
    try b64.encodeWriter(&out.writer, sig);
    return out.written();
}

const Bench = struct {
    arena: std.heap.ArenaAllocator,
    kp: jwt.EcdsaP256Sha256.KeyPair,
    verifier: dpop.Verifier,

    fn init(b: *Bench, options: dpop.Verifier.Options) !void {
        b.arena = .init(gpa);
        b.verifier = try .init(options);
        _ = try es256(&b.kp, 7);
    }
    fn deinit(b: *Bench) void {
        b.arena.deinit();
    }
    fn key(b: *const Bench) jwt.SigningKey {
        return .{ .es256 = &b.kp };
    }
    fn proof(b: *Bench, r: Raw) ![]const u8 {
        return mint(b.arena.allocator(), b.key(), r);
    }
    fn check(b: *Bench, r: Raw) !dpop.Proof {
        return b.checkText(try b.proof(r));
    }
    fn checkText(b: *Bench, text: []const u8) !dpop.Proof {
        return b.verifier.verify(gpa, .{ .fields = &.{text}, .method = "GET", .url = url, .binding = .none }, now);
    }
};

test "§4.3 check 1: exactly one DPoP field" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    const p = try b.proof(.{});
    var req: dpop.Request = .{ .fields = &.{p}, .method = "GET", .url = url, .binding = .none };
    _ = try b.verifier.verify(gpa, req, now);
    req.fields = &.{};
    try testing.expectError(error.MissingProof, b.verifier.verify(gpa, req, now));
    req.fields = &.{ p, p };
    try testing.expectError(error.MultipleProofs, b.verifier.verify(gpa, req, now));
}

test "§4.3 check 2: one well-formed JWT, within the length limit" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    const good = try b.proof(.{});
    for ([_][]const u8{ "", "a.b", "a.b.c", "e30.e30.", good[1..], "not a proof" }) |bad|
        try testing.expectError(error.MalformedProof, b.checkText(bad));
    // Two values joined with a comma, as some intermediaries do, are not one.
    try testing.expectError(error.MalformedProof, b.checkText(try b.arena.allocator().print("{s}, {s}", .{ good, good })));
    // A header the RFC says must be understood, a repeated member, wrong types.
    try testing.expectError(error.MalformedProof, b.check(.{ .header_more = ",\"crit\":[\"x\"],\"x\":1" }));
    try testing.expectError(error.MalformedProof, b.check(.{ .claims = "{\"jti\":\"a\",\"jti\":\"b\"}" }));
    try testing.expectError(error.MalformedProof, b.check(.{ .claims = "{\"jti\":\"a\",\"htm\":1,\"htu\":\"u\",\"iat\":1}" }));
    // The length limit is on the field, and exact.
    b.verifier.options.max_proof_len = good.len;
    _ = try b.checkText(good);
    b.verifier.options.max_proof_len = good.len - 1;
    try testing.expectError(error.MalformedProof, b.checkText(good));
}

test "§4.3 check 3: jti, htm, htu and iat are required; jti is bounded" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked, .max_jti_len = 8 });
    defer b.deinit();
    const members = [_][]const u8{ "\"jti\":\"id-1\"", "\"htm\":\"GET\"", "\"htu\":\"" ++ url ++ "\"", std.fmt.comptimePrint("\"iat\":{d}", .{now}) };
    for (0..members.len) |without| {
        var claims: std.Io.Writer.Allocating = .init(b.arena.allocator());
        try claims.writer.writeAll("{\"x\":0");
        for (members, 0..) |m, i| if (i != without) try claims.writer.print(",{s}", .{m});
        try claims.writer.writeByte('}');
        try testing.expectError(error.MissingClaim, b.check(.{ .claims = claims.written() }));
    }
    const with_jti = "{{\"jti\":\"{s}\",\"htm\":\"GET\",\"htu\":\"" ++ url ++ "\",\"iat\":{d}}}";
    _ = try b.check(.{ .claims = try b.arena.allocator().print(with_jti, .{ "12345678", now }) });
    try testing.expectError(error.InvalidJti, b.check(.{ .claims = try b.arena.allocator().print(with_jti, .{ "123456789", now }) }));
    try testing.expectError(error.InvalidJti, b.check(.{ .claims = try b.arena.allocator().print(with_jti, .{ "", now }) }));
}

test "§4.3 check 4: typ is dpop+jwt" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    for ([_][]const u8{ "\"JWT\"", "\"at+jwt\"", "null", "\"dpop+jwt \"", "\"\"" }) |typ| {
        if (b.check(.{ .typ = typ })) |_| return error.TestUnexpectedResult else |err| try testing.expect(err == error.WrongType or (err == error.MalformedProof and typ[0] == 'n'));
    }
}

test "§4.3 check 5: alg is asymmetric and in the policy" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    for ([_][]const u8{ "none", "HS256", "ES384", "RS256", "es256", "ES256K" }) |alg|
        try testing.expectError(error.UnacceptableAlg, b.check(.{ .alg = alg }));
    // A policy cannot allow what §4.2 forbids.
    for ([_]jwt.Alg{ .none, .unknown, .HS256, .HS384, .HS512 }) |alg|
        try testing.expectError(error.InvalidOptions, dpop.Verifier.init(.{ .replay = .unchecked, .algs = &.{ .ES256, alg } }));
    try testing.expectError(error.InvalidOptions, dpop.Verifier.init(.{ .replay = .unchecked, .algs = &.{} }));
    // Policy, not capability: ES256 itself is refused where only EdDSA is allowed.
    b.verifier = try .init(.{ .replay = .unchecked, .algs = &.{.EdDSA} });
    try testing.expectError(error.UnacceptableAlg, b.check(.{}));
}

test "§4.3 check 6: the signature verifies under the key in jwk" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    var other_kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    const other = try es256(&other_kp, 8);
    var jwk: std.Io.Writer.Allocating = .init(b.arena.allocator());
    try dpop.writePublicJwk(&jwk.writer, other);
    try testing.expectError(error.BadSignature, b.check(.{ .jwk = jwk.written() }));
    // Changed claims under the old signature.
    const good = try b.proof(.{});
    const later = try b.proof(.{ .claims = "{\"jti\":\"id-2\",\"htm\":\"GET\",\"htu\":\"" ++ url ++ "\",\"iat\":1800000000}" });
    const cut = std.mem.findScalarLast(u8, good, '.').?;
    const cut2 = std.mem.findScalarLast(u8, later, '.').?;
    try testing.expectError(error.BadSignature, b.checkText(try std.mem.concat(b.arena.allocator(), u8, &.{ good[0..cut], later[cut2..] })));
    // No key, or none that fits `alg`.
    for ([_][]const u8{
        "null",                                                             "\"x\"",                                                                                       "[]",
        "{}",                                                               "{\"kty\":\"EC\"}",                                                                            "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\"}",
        "{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"AA\",\"y\":\"AA\"}", "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}",
    }) |bad| try testing.expectError(error.InvalidJwk, b.check(.{ .jwk = bad }));
    // A key marked for something else.
    for ([_][]const u8{ ",\"use\":\"enc\"", ",\"key_ops\":[\"sign\"]", ",\"alg\":\"ES384\"" }) |more|
        try testing.expectError(error.InvalidJwk, b.check(.{ .jwk_more = more }));
    for ([_][]const u8{ ",\"use\":\"sig\"", ",\"key_ops\":[\"verify\"]", ",\"alg\":\"ES256\",\"kid\":\"k\"" }) |more| {
        const p = try b.check(.{ .jwk_more = more });
        try testing.expectEqualStrings(&try dpop.thumbprint(b.key()), &p.jkt); // members that are not in it change nothing
    }
}

test "limits: a jwk with too many members is refused before any key work" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    // The EC key has four.
    var more: std.Io.Writer.Allocating = .init(b.arena.allocator());
    for (4..dpop.max_jwk_members) |i| try more.writer.print(",\"m{d}\":0", .{i});
    _ = try b.check(.{ .jwk_more = more.written() });
    try more.writer.writeAll(",\"last\":0");
    try testing.expectError(error.InvalidJwk, b.check(.{ .jwk_more = more.written() }));
}

test "§4.3 check 7: no private or symmetric key in jwk" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    inline for (.{ "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv" }) |m|
        try testing.expectError(error.PrivateKeyInProof, b.check(.{ .jwk_more = ",\"" ++ m ++ "\":\"AA\"" }));
    try testing.expectError(error.PrivateKeyInProof, b.check(.{ .jwk = "{\"kty\":\"oct\"}" }));
}

test "§4.3 check 8: htm is the method, case included" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    const p = try b.proof(.{});
    for ([_][]const u8{ "POST", "get", "GETX", "" }) |method|
        try testing.expectError(error.MethodMismatch, b.verifier.verify(gpa, .{ .fields = &.{p}, .method = method, .url = url, .binding = .none }, now));
}

test "§4.3 check 9: htu is the URL without query and fragment, after normalization" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    const p = try b.proof(.{});
    for ([_][]const u8{ url ++ "?a=1", "HTTPS://API.example.com:443/things/7", "https://api.example.com/x/../things/%37" }) |same|
        _ = try b.verifier.verify(gpa, .{ .fields = &.{p}, .method = "GET", .url = same, .binding = .none }, now);
    for ([_][]const u8{
        "http://api.example.com/things/7",   "https://api.example.com:8443/things/7", "https://api.example.org/things/7",
        "https://api.example.com/things/8",  "https://api.example.com/things/7/",     "https://api.example.com/Things/7",
        "https://api.example.com//things/7", "/things/7",                             "",
        // A request URL with a `#` is not one: a router reads what follows it as path.
        url ++ "#f",                         url ++ "#",                              url ++ "?a=1#f",
        url ++ "#/../7",
    }) |other|
        try testing.expectError(error.UrlMismatch, b.verifier.verify(gpa, .{ .fields = &.{p}, .method = "GET", .url = other, .binding = .none }, now));
}

fn claimsWithNonce(arena: std.mem.Allocator, nonce: []const u8, iat: i64) ![]const u8 {
    return arena.print("{{\"jti\":\"id-1\",\"htm\":\"GET\",\"htu\":\"" ++ url ++ "\",\"iat\":{d},\"nonce\":\"{s}\"}}", .{ iat, nonce });
}

test "§4.3 check 10: the server's nonce, when it hands them out" {
    var nonces: dpop.StatelessNonces = undefined;
    nonces.init(&@as([32]u8, @splat(3)), 100);
    defer nonces.deinit();
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked, .nonces = &nonces });
    defer b.deinit();
    const arena = b.arena.allocator();
    try testing.expectError(error.NonceRequired, b.check(.{}));
    const cur = nonces.current(now);
    try testing.expectEqual(null, (try b.check(.{ .claims = try claimsWithNonce(arena, &cur, now) })).next_nonce);
    // The previous one still passes, and the client is told the new one.
    const old = nonces.current(now - 100);
    const p = try b.check(.{ .claims = try claimsWithNonce(arena, &old, now) });
    try testing.expectEqualStrings(&cur, &p.next_nonce.?);
    for ([_][]const u8{ &nonces.current(now - 200), &nonces.current(now + 200), "", "x", cur[0..23] }) |bad|
        try testing.expectError(error.NonceMismatch, b.check(.{ .claims = try claimsWithNonce(arena, bad, now) }));
    // Another server's key makes other nonces.
    var foreign: dpop.StatelessNonces = undefined;
    foreign.init(&@as([32]u8, @splat(4)), 100);
    defer foreign.deinit();
    try testing.expectError(error.NonceMismatch, b.check(.{ .claims = try claimsWithNonce(arena, &foreign.current(now), now) }));
}

test "§4.3 check 11: iat within the window, to the second; or the age of the nonce" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked, .max_age_s = 60, .max_future_s = 30 });
    defer b.deinit();
    const p = try b.proof(.{});
    const req: dpop.Request = .{ .fields = &.{p}, .method = "GET", .url = url, .binding = .none };
    _ = try b.verifier.verify(gpa, req, now + 60);
    try testing.expectError(error.ProofExpired, b.verifier.verify(gpa, req, now + 61));
    _ = try b.verifier.verify(gpa, req, now - 30);
    try testing.expectError(error.ProofFromFuture, b.verifier.verify(gpa, req, now - 31));
    // The ends of the number range do not wrap.
    try testing.expectError(error.ProofExpired, b.verifier.verify(gpa, req, std.math.maxInt(i64)));
    try testing.expectError(error.ProofFromFuture, b.verifier.verify(gpa, req, std.math.minInt(i64)));

    try testing.expectError(error.InvalidOptions, dpop.Verifier.init(.{ .replay = .unchecked, .time = .nonce }));
    var nonces: dpop.StatelessNonces = undefined;
    nonces.init(&@as([32]u8, @splat(3)), 100);
    defer nonces.deinit();
    b.verifier = try .init(.{ .replay = .unchecked, .nonces = &nonces, .time = .nonce });
    // The client's clock is a year off; the nonce is what is judged.
    const claims = try claimsWithNonce(b.arena.allocator(), &nonces.current(now), now - 31_536_000);
    _ = try b.check(.{ .claims = claims });
    b.verifier.options.time = .iat;
    try testing.expectError(error.ProofExpired, b.check(.{ .claims = claims }));
}

fn claimsWithAth(arena: std.mem.Allocator, ath: []const u8) ![]const u8 {
    return arena.print("{{\"jti\":\"id-1\",\"htm\":\"GET\",\"htu\":\"" ++ url ++ "\",\"iat\":{d},\"ath\":\"{s}\"}}", .{ now, ath });
}

test "§4.3 check 12: ath is the token's hash, and the key is the bound one" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    const arena = b.arena.allocator();
    const jkt = try dpop.thumbprint(b.key());
    const with = try b.proof(.{ .claims = try claimsWithAth(arena, &dpop.accessTokenHash(access_token)) });
    const without = try b.proof(.{});
    var other_kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    const other_jkt = try dpop.thumbprint(try es256(&other_kp, 8));

    var req: dpop.Request = .{ .fields = &.{with}, .method = "GET", .url = url, .binding = .{ .access_token = .{ .token = access_token, .jkt = &jkt } } };
    _ = try b.verifier.verify(gpa, req, now);
    req.binding.access_token.jkt = &other_jkt;
    try testing.expectError(error.KeyMismatch, b.verifier.verify(gpa, req, now));
    req.binding = .{ .access_token = .{ .token = "token-2", .jkt = &jkt } };
    try testing.expectError(error.TokenHashMismatch, b.verifier.verify(gpa, req, now));
    req.binding = .{ .access_token = .{ .token = access_token, .jkt = &jkt } };
    req.fields = &.{without};
    try testing.expectError(error.TokenHashMismatch, b.verifier.verify(gpa, req, now));
    // §7: a proof made for an access token, where there is none.
    req = .{ .fields = &.{with}, .method = "GET", .url = url, .binding = .none };
    try testing.expectError(error.TokenHashMismatch, b.verifier.verify(gpa, req, now));
    // §5, §10: the token endpoint with a key known before.
    req = .{ .fields = &.{without}, .method = "GET", .url = url, .binding = .{ .key = &jkt } };
    _ = try b.verifier.verify(gpa, req, now);
    req.binding = .{ .key = &other_jkt };
    try testing.expectError(error.KeyMismatch, b.verifier.verify(gpa, req, now));
}

test "§11.1: a proof is good once; a refused one leaves no trace; the key is part of the id" {
    var store: dpop.MemoryReplayStore = try .init(gpa, testing.io, 4);
    defer store.deinit();
    var b: Bench = undefined;
    try b.init(.{ .replay = .{ .store = store.store() } });
    defer b.deinit();
    // Refused for another reason: not remembered.
    const p = try b.proof(.{});
    try testing.expectError(error.MethodMismatch, b.verifier.verify(gpa, .{ .fields = &.{p}, .method = "PUT", .url = url, .binding = .none }, now));
    try testing.expectEqual(0, store.count());
    _ = try b.checkText(p);
    try testing.expectError(error.Replayed, b.checkText(p));
    // The same jti in another proof of the same key is a replay as well.
    try testing.expectError(error.Replayed, b.check(.{ .header_more = ",\"kid\":\"x\"" }));
    // Another client may use the same jti.
    var other_kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    _ = try b.checkText(try mint(b.arena.allocator(), try es256(&other_kp, 8), .{}));
    try testing.expectEqual(2, store.count());
    // To the last second it would be accepted, it is refused as used.
    const req: dpop.Request = .{ .fields = &.{p}, .method = "GET", .url = url, .binding = .none };
    try testing.expectError(error.Replayed, b.verifier.verify(gpa, req, now + 60));
    try testing.expectError(error.ProofExpired, b.verifier.verify(gpa, req, now + 61));

    const Down = struct {
        fn claim(_: *anyopaque, _: *const dpop.ReplayId, _: i64, _: i64) dpop.ReplayStore.Verdict {
            return .unavailable;
        }
    };
    b.verifier.options.replay = .{ .store = .{ .ctx = undefined, .claimFn = Down.claim } };
    try testing.expectError(error.ReplayStoreUnavailable, b.checkText(p));
}

// ── replay store ────────────────────────────────────────────────────────────

fn idOf(n: u64) dpop.ReplayId {
    var id: dpop.ReplayId = @splat(0);
    std.mem.writeInt(u64, id[0..8], n, .little);
    return id;
}

test "MemoryReplayStore: full refuses and keeps what it has; expiry makes room" {
    try testing.expectError(error.InvalidCapacity, dpop.MemoryReplayStore.init(gpa, testing.io, 0));
    var s: dpop.MemoryReplayStore = try .init(gpa, testing.io, 3);
    defer s.deinit();
    for ([_]i64{ 30, 10, 20 }, 0..) |expires, i| try testing.expectEqual(.fresh, s.claim(&idOf(i), expires, 0));
    try testing.expectEqual(.full, s.claim(&idOf(9), 40, 0));
    for (0..3) |i| try testing.expectEqual(.replayed, s.claim(&idOf(i), 40, 0));
    // Good through its last second, room the second after.
    try testing.expectEqual(.full, s.claim(&idOf(9), 40, 10));
    try testing.expectEqual(.fresh, s.claim(&idOf(9), 40, 11));
    try testing.expectEqual(3, s.count());
    // The clock steps back: entry 1 (expiry 10) is gone, so what may be it is refused.
    try testing.expectEqual(.replayed, s.claim(&idOf(1), 10, 5));
}

test "MemoryReplayStore: a proof is refused again through the last second it is accepted" {
    var store: dpop.MemoryReplayStore = try .init(gpa, testing.io, 4);
    defer store.deinit();
    var b: Bench = undefined;
    try b.init(.{ .replay = .{ .store = store.store() } });
    defer b.deinit();
    const req: dpop.Request = .{ .fields = &.{try b.proof(.{})}, .method = "GET", .url = url, .binding = .none };
    _ = try b.verifier.verify(gpa, req, now);
    // `iat` is `now`, so `max_age_s` later is the last second.
    const last = now + b.verifier.options.max_age_s;
    try testing.expectError(error.Replayed, b.verifier.verify(gpa, req, last));
    try testing.expectError(error.ProofExpired, b.verifier.verify(gpa, req, last + 1));
}

test "MemoryReplayStore: many ids against a plain model" {
    var s: dpop.MemoryReplayStore = try .init(gpa, testing.io, 50);
    defer s.deinit();
    var model: std.AutoHashMapUnmanaged(u64, i64) = .empty;
    defer model.deinit(gpa);
    var prng = std.Random.DefaultPrng.init(1);
    const random = prng.random();
    var t: i64 = 0;
    var seen: std.EnumArray(dpop.ReplayStore.Verdict, usize) = .initFill(0);
    for (0..20_000) |_| {
        if (random.uintLessThan(u8, 10) == 0) t += 1;
        const n = random.uintLessThan(u64, 400);
        const expires = t + random.intRangeAtMost(i64, 5, 15);
        const got = s.claim(&idOf(n), expires, t);
        seen.getPtr(got).* += 1;
        if (model.get(n)) |until| if (until >= t) {
            try testing.expectEqual(.replayed, got); // never forgotten while good
            continue;
        };
        switch (got) {
            .fresh => try model.put(gpa, n, expires),
            .full => {
                var live: usize = 0;
                var it = model.valueIterator();
                while (it.next()) |e| live += @intFromBool(e.* >= t);
                try testing.expect(live + 8 >= 50 or live == 50); // full of good ones, up to one call's worth of expired
            },
            .replayed => return error.TestUnexpectedResult, // a stale entry must not stand in the way
            .unavailable => unreachable,
        }
    }
    for ([_]dpop.ReplayStore.Verdict{ .fresh, .replayed, .full }) |k| try testing.expect(seen.get(k) > 100);
}

test "MemoryReplayStore: of several threads with one id exactly one is first" {
    var s: dpop.MemoryReplayStore = try .init(gpa, testing.io, 1000);
    defer s.deinit();
    const Worker = struct {
        fn run(store: *dpop.MemoryReplayStore, first: *std.atomic.Value(u32)) void {
            for (0..1000) |i| if (store.claim(&idOf(i), 10, 0) == .fresh) {
                _ = first.fetchAdd(1, .monotonic);
            };
        }
    };
    var first: std.atomic.Value(u32) = .init(0);
    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Worker.run, .{ &s, &first });
    for (threads) |t| t.join();
    try testing.expectEqual(1000, first.load(.monotonic));
}

// ── nonces ──────────────────────────────────────────────────────────────────

test "StatelessNonces: accepted for one more step, and `check` says until when" {
    var n: dpop.StatelessNonces = undefined;
    n.init(&@as([32]u8, @splat(9)), 60);
    defer n.deinit();
    const issued = n.current(120); // step 2: 120..179
    try testing.expectEqualStrings(&issued, &n.current(179));
    try testing.expect(!std.mem.eql(u8, &issued, &n.current(180)));
    try testing.expectEqual(239, n.check(&issued, 120));
    try testing.expectEqual(239, n.check(&issued, 239));
    try testing.expectEqual(null, n.check(&issued, 240));
    try testing.expectEqual(239, n.check(&issued, 60)); // from a peer one step ahead
    try testing.expectEqual(null, n.check(&issued, 59));
    for ([_]i64{ std.math.minInt(i64), -1, 0, std.math.maxInt(i64) }) |t| try testing.expect(n.check(&n.current(t), t) != null);

    var random: dpop.StatelessNonces = undefined;
    try random.initRandom(testing.io, 0);
    defer random.deinit();
    try testing.expectEqual(1, random.step_s);
    try testing.expect(!std.mem.allEqual(u8, &random.key, 0));
}

// ── client ──────────────────────────────────────────────────────────────────

test "createProof: every algorithm round-trips through the verifier; the header holds the public half only" {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const seed: [32]u8 = @splat(5);
    var p256: jwt.EcdsaP256Sha256.KeyPair = undefined;
    var p384: jwt.EcdsaP384Sha384.KeyPair = undefined;
    var p521: jwt.EcdsaP521Sha512.KeyPair = undefined;
    try jwt.EcdsaP256Sha256.KeyPair.generateDeterministicInto(&p256, &seed);
    try jwt.EcdsaP384Sha384.KeyPair.generateDeterministicInto(&p384, &@splat(5));
    try jwt.EcdsaP521Sha512.KeyPair.generateDeterministicInto(&p521, &@splat(5));
    const ed = try jwt.Ed25519.KeyPair.generateDeterministic(seed);
    const m44 = try jwt.MlDsa44.KeyPair.generateDeterministic(seed);
    const m65 = try jwt.MlDsa65.KeyPair.generateDeterministic(seed);
    const m87 = try jwt.MlDsa87.KeyPair.generateDeterministic(seed);
    const rsa = try arena.create(jwt.rsa.KeyPair);
    try v7520.keyPair(rsa);
    var prng = std.Random.DefaultPrng.init(1);
    const keys = [_]jwt.SigningKey{
        .{ .es256 = &p256 },                                    .{ .es384 = &p384 },    .{ .es512 = &p521 },
        .{ .ed25519 = &ed },                                    .{ .ml_dsa_44 = &m44 }, .{ .ml_dsa_65 = &m65 },
        .{ .ml_dsa_87 = &m87 },                                 .{ .rs256 = rsa },      .{ .rs512 = rsa },
        .{ .ps256 = .{ .key = rsa, .random = prng.random() } },
    };
    for (keys) |key| {
        const proof = try dpop.createProof(gpa, testing.io, key, .{ .method = "GET", .url = url ++ "?q=1#f", .now_s = now, .access_token = access_token, .nonce = "n-1" });
        defer gpa.free(proof);
        const jkt = try dpop.thumbprint(key);
        const v = try dpop.Verifier.init(.{ .replay = .unchecked, .algs = &.{key.alg()}, .max_proof_len = jwt.max_token_len });
        const p = try v.verify(gpa, .{ .fields = &.{proof}, .method = "GET", .url = url, .binding = .{ .access_token = .{ .token = access_token, .jkt = &jkt } } }, now);
        try testing.expectEqualStrings(&jkt, &p.jkt);

        var t = try jwt.parse(gpa, proof);
        defer t.deinit();
        try testing.expectEqual(3, t.header.raw.object.count()); // typ, alg, jwk
        for (t.header.param("jwk").?.object.keys()) |m| {
            for ([_][]const u8{ "kty", "crv", "x", "y", "n", "e", "alg", "pub" }) |ok| {
                if (std.mem.eql(u8, m, ok)) break;
            } else return error.TestUnexpectedResult;
        }
        try testing.expectEqualStrings(url, t.claims.claimStr("htu").?);
        try testing.expectEqualStrings("n-1", t.claims.claimStr("nonce").?);
        try testing.expectEqual(22, t.claims.jti.?.len);
    }
    // One policy names both of EdDSA's names; the RFC 9864 one verifies.
    const v = try dpop.Verifier.init(.{ .replay = .unchecked });
    const named = try mint(arena, .{ .ed25519 = &ed }, .{ .alg = "Ed25519" });
    _ = try v.verify(gpa, .{ .fields = &.{named}, .method = "GET", .url = url, .binding = .none }, now);

    try testing.expectError(error.InvalidKey, dpop.createProof(gpa, testing.io, .{ .hs256 = &@as([64]u8, @splat(1)) }, .{ .method = "GET", .url = url, .now_s = now }));
    try testing.expectError(error.UnacceptableAlg, dpop.Verifier.verify(&v, gpa, .{ .fields = &.{try mint(arena, .{ .es384 = &p384 }, .{ .alg = "ES384" })}, .method = "GET", .url = url, .binding = .none }, now));
}

test "thumbprint: an RSA key below 2048 bits has none" {
    var small: jwt.rsa.KeyPair = undefined;
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(9)));
    try jwt.rsa.generate(&small, csprng.random(), 1024, 65537);
    defer small.secret_key.deinit();
    try testing.expectError(error.InvalidKey, dpop.thumbprint(.{ .rs256 = &small }));
}

test "RFC 9964 Appendix A: the ML-DSA thumbprints are the published key ids" {
    inline for (.{ jwt.MlDsa44, jwt.MlDsa65, jwt.MlDsa87 }, .{ "ml_dsa_44", "ml_dsa_65", "ml_dsa_87" }, 0..) |S, tag, i| {
        var kp: S.KeyPair = undefined;
        var raw: [S.PublicKey.encoded_length]u8 = undefined;
        try std.base64.url_safe_no_pad.Decoder.decode(&raw, v9964.vectors[i].pub_b64);
        kp.public_key = try S.PublicKey.fromBytes(raw);
        try testing.expectEqualStrings(v9964.vectors[i].kid, &try dpop.thumbprint(@unionInit(jwt.SigningKey, tag, &kp)));
    }
}

test "createProof: two proofs of one request differ; htu and refusals" {
    var kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    try dpop.generateEs256(&kp, testing.io);
    const key: jwt.SigningKey = .{ .es256 = &kp };
    var ids: [2][22]u8 = undefined;
    for (&ids) |*id| {
        const proof = try dpop.createProof(gpa, testing.io, key, .{ .method = "GET", .url = "HTTPS://Api.Example.com:443", .now_s = now });
        defer gpa.free(proof);
        var t = try jwt.parse(gpa, proof);
        defer t.deinit();
        id.* = t.claims.jti.?[0..22].*;
        try testing.expectEqualStrings("https://api.example.com/", t.claims.claimStr("htu").?);
        try testing.expectEqual(null, t.claims.claim("ath"));
        try testing.expectEqual(null, t.claims.claim("nonce"));
    }
    try testing.expect(!std.mem.eql(u8, &ids[0], &ids[1]));

    const Case = struct { dpop.CreateProofError, dpop.ProofOptions };
    for ([_]Case{
        .{ error.InvalidUrl, .{ .method = "GET", .url = "/things", .now_s = now } },
        .{ error.InvalidUrl, .{ .method = "GET", .url = "https://u:p@api.example.com/", .now_s = now } },
        .{ error.InvalidMethod, .{ .method = "", .url = url, .now_s = now } },
        .{ error.InvalidMethod, .{ .method = "GET\r\n", .url = url, .now_s = now } },
        .{ error.InvalidNonce, .{ .method = "GET", .url = url, .now_s = now, .nonce = "" } },
        .{ error.InvalidNonce, .{ .method = "GET", .url = url, .now_s = now, .nonce = "a\"b" } },
        .{ error.InvalidNonce, .{ .method = "GET", .url = url, .now_s = now, .jti = "a\nb" } },
    }) |c| try testing.expectError(c[0], dpop.createProof(gpa, testing.io, key, c[1]));

    var ed_a: jwt.Ed25519.KeyPair = undefined;
    var ed_b: jwt.Ed25519.KeyPair = undefined;
    try dpop.generateEd25519(&ed_a, testing.io);
    try dpop.generateEd25519(&ed_b, testing.io);
    try testing.expect(!std.mem.eql(u8, &ed_a.public_key.toBytes(), &ed_b.public_key.toBytes()));
}

test "authorizationValue: the scheme, and no way out of the field" {
    const v = try dpop.authorizationValue(gpa, rfc_access_token);
    defer gpa.free(v);
    try testing.expectEqualStrings("DPoP " ++ rfc_access_token, v);
    for ([_][]const u8{ "", "=", "a b", "a\r\nX: y", "a=b", "é" }) |bad| try testing.expectError(error.InvalidToken, dpop.authorizationValue(gpa, bad));
}

test "RFC 9449 §8, §9: the nonce of an answer, and when to try again" {
    const ok = try http.h1.ResponseHead.parse("HTTP/1.1 401 Unauthorized\r\ndpop-nonce: eyJ7S_zG.eyJH0-Z.HX4w-7v\r\n\r\n");
    try testing.expectEqualStrings("eyJ7S_zG.eyJH0-Z.HX4w-7v", dpop.responseNonce(&ok).?);
    for ([_][]const u8{
        "HTTP/1.1 200 OK\r\nX: y\r\n\r\n",
        "HTTP/1.1 200 OK\r\nDPoP-Nonce: a\r\nDPoP-Nonce: a\r\n\r\n",
        "HTTP/1.1 200 OK\r\nDPoP-Nonce: a b\r\n\r\n",
        "HTTP/1.1 200 OK\r\nDPoP-Nonce:\r\n\r\n",
    }) |none| try testing.expectEqual(null, dpop.responseNonce(&try http.h1.ResponseHead.parse(none)));

    for ([_][]const u8{
        // Figure 24.
        "DPoP error=\"use_dpop_nonce\", error_description=\"Resource server requires nonce in DPoP proof\"",
        "Bearer realm=\"DPoP\", dpop algs=\"ES256\", ERROR = use_dpop_nonce",
        "Bearer error=\"invalid_token\", DPoP error=\"use_dpop_nonce\"",
        "Basic, DPoP realm=\"a\\\"b, Bearer\", error=\"use_dpop_nonce\"",
    }) |yes| try testing.expect(dpop.challengeWantsNonce(yes));
    for ([_][]const u8{
        "",
        "DPoP",
        "DPoP error=\"invalid_token\"",
        "DPoP error=\"invalid_dpop_proof\", error_description=\"use_dpop_nonce\"",
        "Bearer error=\"use_dpop_nonce\"",
        "DPoP algs=\"ES256\", Bearer error=\"use_dpop_nonce\"",
        "DPoP realm=\"error=use_dpop_nonce",
        "DPoP error=\"use_dpop_nonce\\",
        "DPoP error=\"use_dpop_noncex",
        "DPoP error=",
        "DPoP error=\"",
    }) |no| try testing.expect(!dpop.challengeWantsNonce(no));

    var err = try jwt.parseOAuthError(gpa, "{\"error\":\"use_dpop_nonce\",\"error_description\":\"Authorization server requires nonce in DPoP proof\"}");
    defer err.deinit();
    try testing.expect(dpop.oauthErrorWantsNonce(&err));
}

test "NonceJar: one nonce per origin, the oldest origin makes room" {
    var jar: dpop.NonceJar = .{};
    var out: [dpop.max_nonce_len]u8 = undefined;
    try testing.expectEqual(null, jar.get(url, &out));
    jar.put(url, "n1");
    try testing.expectEqualStrings("n1", jar.get("https://API.example.com:443/other?x", &out).?);
    for ([_][]const u8{ "http://api.example.com/", "https://api.example.com:444/", "https://example.com/", "nonsense" }) |other|
        try testing.expectEqual(null, jar.get(other, &out));
    jar.put(url, "n2");
    jar.put(url, "bad nonce");
    jar.put(url, &@as([dpop.max_nonce_len + 1]u8, @splat('a')));
    try testing.expectEqualStrings("n2", jar.get(url, &out).?);
    jar.observe(url, &try http.h1.ResponseHead.parse("HTTP/1.1 200 OK\r\nDPoP-Nonce: n3\r\n\r\n"));
    var buf: [40]u8 = undefined;
    for (1..dpop.NonceJar.max_origins) |i| jar.put(try std.mem.print(&buf, "https://h{d}.example", .{i}), "x");
    try testing.expectEqualStrings("n3", jar.get(url, &out).?); // used just now, so h1 is the oldest
    jar.put("https://one.more", "y");
    try testing.expectEqualStrings("n3", jar.get(url, &out).?);
    try testing.expectEqual(null, jar.get("https://h1.example", &out));
    try testing.expectEqualStrings("x", jar.get("https://h2.example", &out).?);
}

test "AuthorizationRequest.dpop_jkt: sent when given" {
    var req: jwt.AuthorizationRequest = .{ .client_id = "c", .redirect_uri = "https://a/cb", .state = "s", .nonce = "n", .code_challenge = "cc", .code_challenge_method = .S256 };
    const without = try jwt.buildAuthorizationUrl(gpa, "https://as/authorize", req);
    defer gpa.free(without);
    try testing.expect(std.mem.find(u8, without, "dpop_jkt") == null);
    req.dpop_jkt = rfc_jkt;
    const with = try jwt.buildAuthorizationUrl(gpa, "https://as/authorize", req);
    defer gpa.free(with);
    try testing.expect(std.mem.endsWith(u8, with, "&dpop_jkt=" ++ rfc_jkt));
}

test "normalizeUrl: RFC 3986 §6.2.2 and §6.2.3" {
    var buf: [dpop.url_buf_len]u8 = undefined;
    for ([_][2][]const u8{
        .{ "HTTP://Example.COM", "http://example.com/" },
        .{ "http://example.com:/", "http://example.com/" },
        .{ "http://example.com:80/", "http://example.com/" },
        .{ "https://example.com:80/", "https://example.com:80/" },
        .{ "https://[2001:DB8::1]:443/a", "https://[2001:db8::1]/a" },
        .{ "https://e/?a#b", "https://e/" },
        .{ "https://e?a/b", "https://e/" },
        .{ "https://e/a%7eb%2fC%c3%a9", "https://e/a~b%2FC%C3%A9" },
        .{ "https://e/a/./b/../c", "https://e/a/c" },
        .{ "https://e/a/..", "https://e/" },
        .{ "https://e/a/.", "https://e/a/" },
        .{ "https://e/../../a", "https://e/a" },
        .{ "https://e/a//b/", "https://e/a//b/" },
        .{ "https://e/a//../b", "https://e/a/b" },
        .{ "https://e/...", "https://e/..." },
    }) |c| {
        const got = try dpop.normalizeUrl(&buf, c[0]);
        try testing.expectEqualStrings(c[1], got);
        var again: [dpop.url_buf_len]u8 = undefined;
        try testing.expectEqualStrings(c[1], try dpop.normalizeUrl(&again, got));
    }
    for ([_][]const u8{
        "",               "e/a",             "ftp://e/",         "https://",         "https:///a",                                "https://u@e/",
        "https://e/%",    "https://e/%4",    "https://e/%4g",    "https://e/ a",     "https://e/\xc3",                            "https://e/%2e%2e/a",
        "https://e/\x7f", "https://e/a/%2E", "https://e/a/.%2e", "https://e:99999/", &@as([dpop.max_url_len + 1]u8, @splat('a')),
    }) |bad| try testing.expectError(error.InvalidUrl, dpop.normalizeUrl(&buf, bad));
    // One past the limit is refused, well formed or not.
    var over: [dpop.max_url_len + 1]u8 = @splat('a');
    @memcpy(over[0.."https://e/".len], "https://e/");
    try testing.expectError(error.InvalidUrl, dpop.normalizeUrl(&buf, &over));
    // The longest URL fits the buffer.
    var long: [dpop.max_url_len]u8 = @splat('a');
    @memcpy(long[0.."https://e/".len], "https://e/");
    try testing.expectEqual(dpop.max_url_len, (try dpop.normalizeUrl(&buf, &long)).len);
}

// ── the guard ───────────────────────────────────────────────────────────────

const FixedClock = struct {
    fn read(_: ?*anyopaque) i64 {
        return now;
    }
};

const Site = struct {
    arena: std.heap.ArenaAllocator,
    issuer_kp: jwt.EcdsaP256Sha256.KeyPair,
    client_kp: jwt.EcdsaP256Sha256.KeyPair,
    jwks: jwt.JwkSet,
    tokens: jwt.Guard,
    store: dpop.MemoryReplayStore,
    verifier: dpop.Verifier,
    guard: dpop.Guard,
    router: router.Router,
    out: [4096]u8,

    fn init(s: *Site, options: struct { bearer: dpop.Guard.Bearer = .refused, nonces: ?*const dpop.StatelessNonces = null, capacity: usize = 100, protect: jwt.Protect = .all, origin: []const u8 = "https://api.example.com" }) !void {
        s.arena = .init(gpa);
        const arena = s.arena.allocator();
        const issuer = try es256(&s.issuer_kp, 1);
        _ = try es256(&s.client_kp, 2);
        var doc: std.Io.Writer.Allocating = .init(arena);
        try doc.writer.writeAll("{\"keys\":[");
        try dpop.writePublicJwk(&doc.writer, issuer);
        try doc.writer.writeAll("]}");
        s.jwks = try jwt.parseJwks(gpa, doc.written());
        s.tokens = try .init(gpa, .{
            .jwks = &s.jwks,
            .claim_opts = .{ .issuer = .any, .audience = .{ .required = "api" } },
            .required_scopes = &.{"read"},
            .clock = .{ .nowFn = FixedClock.read },
        });
        s.store = try .init(gpa, testing.io, options.capacity);
        s.verifier = try .init(.{ .replay = .{ .store = s.store.store() }, .nonces = options.nonces });
        s.guard = try .init(gpa, .{ .tokens = &s.tokens, .verifier = &s.verifier, .origin = options.origin, .bearer = options.bearer, .protect = options.protect });
        s.router = .init(gpa);
        try s.router.use(s.guard.middleware());
        try s.router.get("/things/:id", handler);
        try s.router.post("/things/:id", handler);
    }

    fn deinit(s: *Site) void {
        s.router.deinit();
        s.guard.deinit();
        s.store.deinit();
        s.tokens.deinit();
        s.jwks.deinit();
        s.arena.deinit();
    }

    fn handler(ctx: *router.Ctx) anyerror!void {
        const id = jwt.identityOf(ctx) orelse return ctx.res.writeAll("anonymous");
        try ctx.res.writeAll(id.subject() orelse "?");
    }

    fn token(s: *Site, comptime more: []const u8, args: anytype) ![]const u8 {
        const claims = try s.arena.allocator().print("{{\"sub\":\"alice\",\"aud\":\"api\",\"exp\":1900000000" ++ more ++ "}}", args);
        return jwt.encodeJson(s.arena.allocator(), claims, .{ .es256 = &s.issuer_kp }, .{});
    }
    fn boundToken(s: *Site) ![]const u8 {
        return s.token(",\"scope\":\"read\",\"cnf\":{{\"jkt\":\"{s}\"}}", .{try dpop.thumbprint(.{ .es256 = &s.client_kp })});
    }
    fn proof(s: *Site, tok: []const u8, nonce: ?[]const u8) ![]const u8 {
        return dpop.createProof(s.arena.allocator(), testing.io, .{ .es256 = &s.client_kp }, .{ .method = "GET", .url = url, .now_s = now, .access_token = tok, .nonce = nonce });
    }

    /// One request with these header lines; the whole answer.
    fn send(s: *Site, request_line: []const u8, comptime lines: []const u8, args: anytype) ![]const u8 {
        const bytes = try s.arena.allocator().print("{s} HTTP/1.1\r\nHost: internal:8080\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: http\r\n" ++ lines ++ "Connection: close\r\n\r\n", .{request_line} ++ args);
        var in: std.Io.Reader = .fixed(bytes);
        var out: std.Io.Writer = .fixed(&s.out);
        var head: [4096]u8 = undefined;
        var request_body: [256]u8 = undefined;
        var response_body: [512]u8 = undefined;
        var chunk: [128]u8 = undefined;
        http.Server.serveStream(.{ .handler = s.router.handler(), .context = &s.router, .server_name = null, .peer = null }, &in, &out, .{ .head = &head, .request_body = &request_body, .response_body = &response_body, .chunk = &chunk });
        return out.buffered();
    }
    fn expect(answer: []const u8, status: []const u8, challenge: ?[]const u8) !void {
        errdefer std.debug.print("{s}\n", .{answer});
        const head = try http.h1.ResponseHead.parse(answer[0 .. std.mem.find(u8, answer, "\r\n\r\n").? + 4]);
        try testing.expectEqualStrings(status, answer["HTTP/1.1 ".len..][0..3]);
        if (challenge) |c| {
            try testing.expectEqualStrings(c, head.header("WWW-Authenticate").?);
            try testing.expectEqualStrings("no-store", head.header("Cache-Control").?);
        } else try testing.expect(head.header("WWW-Authenticate") == null);
    }
};

const site_algs = "algs=\"ES256 EdDSA Ed25519\"";

test "Guard: a bound token with its proof gets in, once; Host and X-Forwarded-* are not read" {
    var s: Site = undefined;
    try s.init(.{});
    defer s.deinit();
    const tok = try s.boundToken();
    const p = try s.proof(tok, null);
    const answer = try s.send("GET /things/7?x=1", "Authorization: dpop {s}\r\nDPoP: {s}\r\n", .{ tok, p });
    try Site.expect(answer, "200", null);
    try testing.expect(std.mem.endsWith(u8, answer, "alice"));
    try Site.expect(try s.send("GET /things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, p }), "401", "DPoP error=\"invalid_dpop_proof\", " ++ site_algs);
    // The absolute form's authority is the sender's word, like Host: only its path counts.
    const p2 = try s.proof(tok, null);
    try Site.expect(try s.send("GET http://internal:8080/things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, p2 }), "200", null);
    const p3 = try s.proof(tok, null);
    try Site.expect(try s.send("GET /things/8", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, p3 }), "401", "DPoP error=\"invalid_dpop_proof\", " ++ site_algs);
    // A proof made for the name in X-Forwarded-Host does not pass.
    const evil = try dpop.createProof(s.arena.allocator(), testing.io, .{ .es256 = &s.client_kp }, .{ .method = "GET", .url = "http://evil.example/things/7", .now_s = now, .access_token = tok });
    try Site.expect(try s.send("GET /things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, evil }), "401", "DPoP error=\"invalid_dpop_proof\", " ++ site_algs);
}

test "Guard: RFC 9449 Figures 15 to 19, and a bound token is refused as Bearer" {
    var only: Site = undefined;
    try only.init(.{});
    defer only.deinit();
    var both: Site = undefined;
    try both.init(.{ .bearer = .unbound_tokens });
    defer both.deinit();
    const bound = try both.boundToken();
    const unbound = try both.token(",\"scope\":\"read\"", .{});
    const p = try both.proof(bound, null);

    // Figures 15 and 17: nothing presented, nothing explained.
    try Site.expect(try only.send("GET /things/7", "", .{}), "401", "DPoP " ++ site_algs);
    try Site.expect(try both.send("GET /things/7", "", .{}), "401", "Bearer, DPoP " ++ site_algs);
    // §7.2, Figure 18.
    try Site.expect(try both.send("GET /things/7", "Authorization: Bearer {s}\r\nDPoP: {s}\r\n", .{ bound, p }), "401", "Bearer error=\"invalid_token\", DPoP " ++ site_algs);
    try Site.expect(try only.send("GET /things/7", "Authorization: Bearer {s}\r\n", .{bound}), "401", "DPoP " ++ site_algs);
    // Figure 19.
    try Site.expect(try both.send("GET /things/7", "Authorization: Bearer {s}\r\nAuthorization: DPoP {s}\r\n", .{ unbound, bound }), "400", "Bearer error=\"invalid_request\", DPoP error=\"invalid_request\", " ++ site_algs);
    // An unbound token: in as Bearer where that is allowed, never as DPoP.
    try Site.expect(try both.send("GET /things/7", "Authorization: Bearer {s}\r\n", .{unbound}), "200", null);
    try Site.expect(try only.send("GET /things/7", "Authorization: Bearer {s}\r\n", .{unbound}), "401", "DPoP " ++ site_algs);
    try Site.expect(try only.send("GET /things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ unbound, try only.proof(unbound, null) }), "401", "DPoP error=\"invalid_token\", " ++ site_algs);
    // A `cnf` that cannot be read is not "unbound".
    for ([_][]const u8{ "1", "{\"jkt\":1}", "{\"jkt\":\"short\"}" }) |cnf| {
        const odd = try both.token(",\"scope\":\"read\",\"cnf\":{s}", .{cnf});
        try Site.expect(try both.send("GET /things/7", "Authorization: Bearer {s}\r\n", .{odd}), "401", "Bearer error=\"invalid_token\", DPoP " ++ site_algs);
    }
    // Figure 16: somebody else's token.
    const foreign = try only.token(",\"scope\":\"read\",\"cnf\":{{\"jkt\":\"{s}\"}}", .{rfc_jkt});
    try Site.expect(try only.send("GET /things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ foreign, try only.proof(foreign, null) }), "401", "DPoP error=\"invalid_token\", " ++ site_algs);
    // No proof, two proofs.
    try Site.expect(try only.send("GET /things/7", "Authorization: DPoP {s}\r\n", .{bound}), "401", "DPoP error=\"invalid_dpop_proof\", " ++ site_algs);
    try Site.expect(try only.send("GET /things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\nDPoP: {s}\r\n", .{ bound, p, p }), "401", "DPoP error=\"invalid_dpop_proof\", " ++ site_algs);
    // A token that does not verify; its proof is not looked at.
    try Site.expect(try only.send("GET /things/7", "Authorization: DPoP {s}x\r\n", .{bound}), "401", "DPoP error=\"invalid_token\", " ++ site_algs);
    try testing.expectEqual(0, only.store.count());
}

test "Guard: scopes, protect, a full store" {
    var s: Site = undefined;
    try s.init(.{ .bearer = .unbound_tokens, .capacity = 1, .protect = .mutations });
    defer s.deinit();
    try testing.expect(std.mem.endsWith(u8, try s.send("GET /things/7", "", .{}), "anonymous"));
    try Site.expect(try s.send("POST /things/7", "", .{}), "401", "Bearer, DPoP " ++ site_algs);
    s.guard.protect = .all;
    const jkt = try dpop.thumbprint(.{ .es256 = &s.client_kp });
    const poor = try s.token(",\"cnf\":{{\"jkt\":\"{s}\"}}", .{jkt});
    try Site.expect(try s.send("GET /things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ poor, try s.proof(poor, null) }), "403", "Bearer, DPoP error=\"insufficient_scope\", scope=\"read\", " ++ site_algs);
    try Site.expect(try s.send("GET /things/7", "Authorization: Bearer {s}\r\n", .{try s.token("", .{})}), "403", "Bearer error=\"insufficient_scope\", scope=\"read\", DPoP " ++ site_algs);
    // That one proof took the only place: the next is refused, not the old one forgotten.
    const tok = try s.boundToken();
    try Site.expect(try s.send("GET /things/7", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, try s.proof(tok, null) }), "503", null);
}

fn echoPath(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll(ctx.req.path);
}

test "Guard: a request-target with `#` or a dot segment is refused, whatever the router does with it" {
    for ([_]bool{ false, true }) |raw_paths| {
        var s: Site = undefined;
        try s.init(.{});
        defer s.deinit();
        if (raw_paths) s.router.normalize_path = .off;
        try s.router.get("/public", echoPath);
        try s.router.get("/admin", echoPath);
        try s.router.get("/files/*rest", echoPath);
        const tok = try s.boundToken();
        // What the proof was made for, and what is asked with it.
        const cases = [_][2][]const u8{
            .{ "/public", "/public#/../admin" },
            .{ "/things/1", "/things/1#2" },
            .{ "/admin", "/admin#" },
            .{ "/admin", "/admin?x=1#y" },
            .{ "/admin", "/files/../admin" },
            .{ "/admin", "/files/%2E%2e/admin" },
            .{ "/admin", "/admin/." },
            .{ "/admin", "http://internal:8080/files/../admin" },
        };
        for (cases) |c| {
            const proof = try dpop.createProof(s.arena.allocator(), testing.io, .{ .es256 = &s.client_kp }, .{
                .method = "GET",
                .url = try s.arena.allocator().print("https://api.example.com{s}", .{c[0]}),
                .now_s = now,
                .access_token = tok,
            });
            const line = try s.arena.allocator().print("GET {s}", .{c[1]});
            // A `#` does not reach the guard: `http.Server` answers it. The guard's
            // own rule for another front is tested beside `Guard.plainTarget`.
            const challenge: ?[]const u8 = if (std.mem.findScalar(u8, c[1], '#') != null) null else "DPoP error=\"invalid_request\", " ++ site_algs;
            try Site.expect(try s.send(line, "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, proof }), "400", challenge);
        }
        // Dots that are no dot segment, and dots in the query, are not refused.
        for ([_][2][]const u8{ .{ "/files/...", "/files/..." }, .{ "/files/.a", "/files/.a" }, .{ "/admin", "/admin?next=/a/../b" } }) |c| {
            const proof = try dpop.createProof(s.arena.allocator(), testing.io, .{ .es256 = &s.client_kp }, .{
                .method = "GET",
                .url = try s.arena.allocator().print("https://api.example.com{s}", .{c[0]}),
                .now_s = now,
                .access_token = tok,
            });
            const line = try s.arena.allocator().print("GET {s}", .{c[1]});
            try Site.expect(try s.send(line, "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, proof }), "200", null);
        }
    }
}

test "Guard: nonces, from the first refusal to the next one with a 200" {
    var nonces: dpop.StatelessNonces = undefined;
    nonces.init(&@as([32]u8, @splat(3)), 100);
    defer nonces.deinit();
    var s: Site = undefined;
    try s.init(.{ .nonces = &nonces });
    defer s.deinit();
    const tok = try s.boundToken();
    var jar: dpop.NonceJar = .{};
    var buf: [dpop.max_nonce_len]u8 = undefined;
    const line = "Authorization: DPoP {s}\r\nDPoP: {s}\r\n";

    const first = try s.send("GET /things/7", line, .{ tok, try s.proof(tok, jar.get(url, &buf)) });
    try Site.expect(first, "401", "DPoP error=\"use_dpop_nonce\", " ++ site_algs);
    const head = try http.h1.ResponseHead.parse(first[0 .. std.mem.find(u8, first, "\r\n\r\n").? + 4]);
    try testing.expect(dpop.challengeWantsNonce(head.header("WWW-Authenticate").?));
    jar.observe(url, &head);
    const second = try s.send("GET /things/7", line, .{ tok, try s.proof(tok, jar.get(url, &buf)) });
    try Site.expect(second, "200", null);
    try testing.expect(std.mem.find(u8, second, "DPoP-Nonce") == null); // it has the newest
    const old = try s.send("GET /things/7", line, .{ tok, try s.proof(tok, &nonces.current(now - 100)) });
    try Site.expect(old, "200", null);
    try testing.expect(std.mem.find(u8, old, "DPoP-Nonce: " ++ "") != null);
    try testing.expect(std.mem.find(u8, old, &nonces.current(now)) != null);
    try testing.expect(std.mem.find(u8, old, "Cache-Control: no-store") != null);
}

test "Guard: a path prefix the proxy strips; origins that are none; realm" {
    var s: Site = undefined;
    try s.init(.{ .origin = "HTTPS://Api.Example.com/things/" });
    defer s.deinit();
    try testing.expectEqualStrings("https://api.example.com/things", s.guard.base);
    var req = s.guard;
    var options: dpop.Guard.Options = .{ .tokens = &s.tokens, .verifier = &s.verifier, .origin = undefined };
    for ([_][]const u8{ "", "api.example.com", "https://e/?a", "https://e/#a", "https://u@e", "ftp://e" }) |bad| {
        options.origin = bad;
        try testing.expectError(error.InvalidOrigin, dpop.Guard.init(gpa, options));
    }
    options.origin = "https://e";
    options.realm = "a\"b";
    try testing.expectError(error.InvalidRealm, dpop.Guard.init(gpa, options));
    options.realm = "things";
    req = try dpop.Guard.init(gpa, options);
    defer req.deinit();
    try testing.expectEqualStrings("DPoP realm=\"things\", " ++ site_algs, req.challenges.get(.none));
}

test "writeChallenge: every parameter; oauthErrorCode" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    // Figure 16.
    try dpop.writeChallenge(&w, .{ .error_code = "invalid_token", .error_description = "Invalid DPoP key binding", .algs = &.{.ES256} });
    try testing.expectEqualStrings("DPoP error=\"invalid_token\", error_description=\"Invalid DPoP key binding\", algs=\"ES256\"", w.buffered());
    w = .fixed(&buf);
    try dpop.writeChallenge(&w, .{ .realm = "r", .scopes = &.{ "a", "b" }, .algs = &.{ .ES256, .PS256 } });
    try testing.expectEqualStrings("DPoP realm=\"r\", scope=\"a b\", algs=\"ES256 PS256\"", w.buffered());
    try testing.expectEqualStrings("use_dpop_nonce", dpop.oauthErrorCode(error.NonceMismatch).?);
    try testing.expectEqualStrings("invalid_dpop_proof", dpop.oauthErrorCode(error.Replayed).?);
    try testing.expectEqual(null, dpop.oauthErrorCode(error.ReplayStoreFull));
}

// ── edges the delta mutation run of 2026-12-26 asked for ────────────────────

test "createProof: htm is the method given and iat the time given" {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    const key = try es256(&kp, 7);
    const proof = try dpop.createProof(arena_state.allocator(), testing.io, key, .{ .method = "PATCH", .url = url, .now_s = now });
    var t = try jwt.parse(gpa, proof);
    defer t.deinit();
    try testing.expectEqualStrings("PATCH", t.claims.claimStr("htm").?);
    try testing.expectEqual(now, t.claims.iat.?);
}

test "RFC 9449 §8, §9: stray quotes, tabs, other errors, and the edges of the character sets" {
    try testing.expect(!dpop.challengeWantsNonce("DPoP , \"error=use_dpop_nonce\""));
    try testing.expect(dpop.challengeWantsNonce("DPoP error\t= \"use_dpop_nonce\""));
    var err = try jwt.parseOAuthError(gpa, "{\"error\":\"invalid_grant\"}");
    defer err.deinit();
    try testing.expect(!dpop.oauthErrorWantsNonce(&err));
    const head = try http.h1.ResponseHead.parse("HTTP/1.1 200 OK\r\nDPoP-Nonce: a!b\r\n\r\n");
    try testing.expectEqualStrings("a!b", dpop.responseNonce(&head).?);
    const v = try dpop.authorizationValue(gpa, "a+b/c==");
    defer gpa.free(v);
    try testing.expectEqualStrings("DPoP a+b/c==", v);
}

test "StatelessNonces: a step of 0 counts as 1, times before 1970 floor, deinit wipes the key" {
    var n: dpop.StatelessNonces = undefined;
    n.init(&@as([32]u8, @splat(3)), 0);
    const cur = n.current(10);
    try testing.expectEqual(@as(?i64, 11), n.check(&cur, 10));
    n.init(&@as([32]u8, @splat(3)), 10);
    try testing.expect(!std.mem.eql(u8, &n.current(-1), &n.current(1)));
    n.deinit();
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), &n.key);
}

test "§4.3 check 8: an empty method matches no proof, not even one with an empty htm" {
    var b: Bench = undefined;
    try b.init(.{ .replay = .unchecked });
    defer b.deinit();
    const p = try b.proof(.{ .claims = "{\"jti\":\"id-1\",\"htm\":\"\",\"htu\":\"" ++ url ++ "\",\"iat\":1800000000}" });
    try testing.expectError(error.MethodMismatch, b.verifier.verify(gpa, .{ .fields = &.{p}, .method = "", .url = url, .binding = .none }, now));
}

test "§11.1: with time = .nonce a proof is remembered as long as its nonce passes" {
    var nonces: dpop.StatelessNonces = undefined;
    nonces.init(&@as([32]u8, @splat(3)), 100);
    defer nonces.deinit();
    var store: dpop.MemoryReplayStore = try .init(gpa, testing.io, 4);
    defer store.deinit();
    var b: Bench = undefined;
    try b.init(.{ .replay = .{ .store = store.store() }, .nonces = &nonces, .time = .nonce });
    defer b.deinit();
    const p = try b.proof(.{ .claims = try claimsWithNonce(b.arena.allocator(), &nonces.current(now), now) });
    const req: dpop.Request = .{ .fields = &.{p}, .method = "GET", .url = url, .binding = .none };
    _ = try b.verifier.verify(gpa, req, now);
    try testing.expectError(error.Replayed, b.verifier.verify(gpa, req, now + 150));
}

test "§11.1: the store is told the time, so expired proofs make room" {
    var store: dpop.MemoryReplayStore = try .init(gpa, testing.io, 1);
    defer store.deinit();
    var b: Bench = undefined;
    try b.init(.{ .replay = .{ .store = store.store() } });
    defer b.deinit();
    const first = try b.proof(.{});
    _ = try b.verifier.verify(gpa, .{ .fields = &.{first}, .method = "GET", .url = url, .binding = .none }, now);
    const later = try b.proof(.{ .claims = "{\"jti\":\"id-2\",\"htm\":\"GET\",\"htu\":\"" ++ url ++ "\",\"iat\":1800001000}" });
    _ = try b.verifier.verify(gpa, .{ .fields = &.{later}, .method = "GET", .url = url, .binding = .none }, now + 1000);
}

test "§4.3: a jwk that names Ed25519, and RSA integers padded with a zero octet" {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const ed = try jwt.Ed25519.KeyPair.generateDeterministic(@splat(5));
    const v = try dpop.Verifier.init(.{ .replay = .unchecked, .algs = &.{ .EdDSA, .RS256 } });
    const req = struct {
        fn of(p: *const []const u8) dpop.Request {
            return .{ .fields = p[0..1], .method = "GET", .url = url, .binding = .none };
        }
    };
    const named: []const u8 = try mint(arena, .{ .ed25519 = &ed }, .{ .alg = "EdDSA", .jwk_more = ",\"alg\":\"Ed25519\"" });
    _ = try v.verify(gpa, req.of(&named), now);

    const rsa = try arena.create(jwt.rsa.KeyPair);
    try v7520.keyPair(rsa);
    const key: jwt.SigningKey = .{ .rs256 = rsa };
    var jwk: std.Io.Writer.Allocating = .init(arena);
    try dpop.writePublicJwk(&jwk.writer, key);
    const plain = jwk.written();
    const good: []const u8 = try mint(arena, key, .{ .alg = "RS256", .jwk = plain });
    _ = try v.verify(gpa, req.of(&good), now);
    const padded_e = try std.mem.replaceOwned(u8, arena, plain, "\"AQAB\"", "\"AAEAAQ\"");
    const bad_e: []const u8 = try mint(arena, key, .{ .alg = "RS256", .jwk = padded_e });
    try testing.expectError(error.InvalidJwk, v.verify(gpa, req.of(&bad_e), now));
    const at = std.mem.find(u8, plain, "\"n\":\"").? + 5;
    const end = std.mem.findScalarPos(u8, plain, at, '"').?;
    const dec = std.base64.url_safe_no_pad.Decoder;
    var raw: [513]u8 = undefined;
    raw[0] = 0;
    const len = try dec.calcSizeForSlice(plain[at..end]);
    try dec.decode(raw[1..][0..len], plain[at..end]);
    var n_text: [700]u8 = undefined;
    const padded_n = try arena.print("{s}{s}{s}", .{ plain[0..at], b64.encode(&n_text, raw[0 .. len + 1]), plain[end..] });
    const bad_n: []const u8 = try mint(arena, key, .{ .alg = "RS256", .jwk = padded_n });
    try testing.expectError(error.InvalidJwk, v.verify(gpa, req.of(&bad_n), now));
}

test "boundThumbprint: a jkt of the wrong length is not a binding" {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    const key = try es256(&kp, 7);
    const token = try jwt.encodeJson(arena_state.allocator(), "{\"cnf\":{\"jkt\":\"short\"}}", key, .{});
    var t = try jwt.parse(gpa, token);
    defer t.deinit();
    try testing.expectError(error.InvalidConfirmation, dpop.boundThumbprint(t.claims));
}

test "Guard: a realm with a line break or a NUL is refused" {
    var s: Site = undefined;
    try s.init(.{});
    defer s.deinit();
    for ([_][]const u8{ "a\rb", "a\nb", "a\x00b" }) |realm|
        try testing.expectError(error.InvalidRealm, dpop.Guard.init(gpa, .{ .tokens = &s.tokens, .verifier = &s.verifier, .origin = "https://e", .realm = realm }));
}

test "Guard: spaces after the scheme, the proved key, Bearer on any path, a long query" {
    var s: Site = undefined;
    try s.init(.{ .bearer = .unbound_tokens });
    defer s.deinit();
    const tok = try s.boundToken();
    try Site.expect(try s.send("GET /things/7", "Authorization: DPoP   {s}\r\nDPoP: {s}\r\n", .{ tok, try s.proof(tok, null) }), "200", null);
    const unbound = try s.token(",\"scope\":\"read\"", .{});
    try s.router.get("/files/*rest", echoPath);
    s.router.normalize_path = .off;
    try Site.expect(try s.send("GET /files/../x", "Authorization: Bearer {s}\r\n", .{unbound}), "200", null);

    var long: [dpop.max_url_len]u8 = @splat('q');
    const arena = s.arena.allocator();
    for ([_][]const u8{ "/things/7", "http://internal:8080/things/7" }) |target| {
        const line = try arena.print("GET {s}?{s}", .{ target, &long });
        try Site.expect(try s.send(line, "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, try s.proof(tok, null) }), "200", null);
    }
}

var probe_guard: *dpop.Guard = undefined;
var probe_jkt: ?dpop.HashText = null;
var probe_restored: ?bool = null;
var probe_sentinel: u8 = 0;

fn probeAuthenticate(ctx: *router.Ctx) anyerror!void {
    var outcome = try probe_guard.authenticate(gpa, ctx.req);
    switch (outcome) {
        .granted => |*a| {
            probe_jkt = a.jkt;
            a.deinit();
            try ctx.res.writeAll("in");
        },
        .denied => |*d| try d.write(ctx.res),
    }
}

fn probeOuter(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    ctx.data = &probe_sentinel;
    try next.run(ctx);
    probe_restored = ctx.data == @as(?*anyopaque, &probe_sentinel) and ctx.getTyped(jwt.Identity) == null;
}

test "Guard: the granted access names the key the client proved; the middleware leaves the context as it was" {
    var s: Site = undefined;
    try s.init(.{});
    defer s.deinit();
    const tok = try s.boundToken();
    const line = "Authorization: DPoP {s}\r\nDPoP: {s}\r\n";

    s.router.deinit();
    s.router = .init(gpa);
    probe_guard = &s.guard;
    try s.router.get("/things/:id", probeAuthenticate);
    probe_jkt = null;
    try Site.expect(try s.send("GET /things/7", line, .{ tok, try s.proof(tok, null) }), "200", null);
    const want = try dpop.thumbprint(.{ .es256 = &s.client_kp });
    try testing.expectEqualStrings(&want, &probe_jkt.?);

    s.router.deinit();
    s.router = .init(gpa);
    try s.router.use(.{ .run = probeOuter });
    try s.router.use(s.guard.middleware());
    try s.router.get("/things/:id", Site.handler);
    probe_restored = null;
    try Site.expect(try s.send("GET /things/7", line, .{ tok, try s.proof(tok, null) }), "200", null);
    try testing.expectEqual(@as(?bool, true), probe_restored);
}

test "Guard: an absolute-form target without a path is the origin's prefix itself" {
    var s: Site = undefined;
    try s.init(.{ .origin = "https://api.example.com/p" });
    defer s.deinit();
    try s.router.get("/", echoPath);
    const tok = try s.boundToken();
    const proof = try dpop.createProof(s.arena.allocator(), testing.io, .{ .es256 = &s.client_kp }, .{ .method = "GET", .url = "https://api.example.com/p/", .now_s = now, .access_token = tok });
    try Site.expect(try s.send("GET http://internal:8080", "Authorization: DPoP {s}\r\nDPoP: {s}\r\n", .{ tok, proof }), "200", null);
}

// ── allocation failures ─────────────────────────────────────────────────────

fn verifyAllocs(a: std.mem.Allocator) !void {
    const v = try dpop.Verifier.init(.{ .replay = .unchecked });
    _ = try v.verify(a, .{
        .fields = &.{rfc_resource_proof},
        .method = "GET",
        .url = "https://resource.example.org/protectedresource",
        .binding = .{ .access_token = .{ .token = rfc_access_token, .jkt = rfc_jkt } },
    }, 1562262618);
}
fn createAllocs(a: std.mem.Allocator, key: jwt.SigningKey) !void {
    a.free(try dpop.createProof(a, testing.io, key, .{ .method = "GET", .url = url, .now_s = now, .access_token = "t" }));
}
fn guardAllocs(a: std.mem.Allocator, s: *Site) !void {
    var g = try dpop.Guard.init(a, .{ .tokens = &s.tokens, .verifier = &s.verifier, .origin = "https://e", .bearer = .unbound_tokens });
    g.deinit();
}
fn storeAllocs(a: std.mem.Allocator) !void {
    var s: dpop.MemoryReplayStore = try .init(a, testing.io, 10);
    s.deinit();
}

test "out of memory is an error everywhere, and nothing leaks" {
    var kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    var s: Site = undefined;
    try s.init(.{});
    defer s.deinit();
    try testing.checkAllAllocationFailures(gpa, verifyAllocs, .{});
    try testing.checkAllAllocationFailures(gpa, createAllocs, .{try es256(&kp, 7)});
    try testing.checkAllAllocationFailures(gpa, guardAllocs, .{&s});
    try testing.checkAllAllocationFailures(gpa, storeAllocs, .{});
}

test "no entropy: no proof, no key, no store" {
    var kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    const key = try es256(&kp, 7);
    const io: std.Io = .failing;
    try testing.expectError(error.EntropyUnavailable, dpop.createProof(gpa, io, key, .{ .method = "GET", .url = url, .now_s = now }));
    var out: jwt.EcdsaP256Sha256.KeyPair = undefined;
    try testing.expectError(error.EntropyUnavailable, dpop.generateEs256(&out, io));
    var ed: jwt.Ed25519.KeyPair = undefined;
    try testing.expectError(error.EntropyUnavailable, dpop.generateEd25519(&ed, io));
    try testing.expectError(error.EntropyUnavailable, dpop.MemoryReplayStore.init(gpa, io, 1));
    var n: dpop.StatelessNonces = undefined;
    try testing.expectError(error.EntropyUnavailable, n.initRandom(io, 1));
}

// ── fuzz ────────────────────────────────────────────────────────────────────

const Mark = fz.Marker(enum { accepted, signed_refused, damaged_refused, url_ok, url_refused });

test "fuzz: dpop proofs and URLs" {
    try testing.fuzz({}, fuzzSmith, .{});
}
test "fuzz driver: JWT_FUZZ (dpop)" {
    try fz.fuzz_driver.run(fuzzDpop, .{ .prefix = "JWT_FUZZ", .name = "jwt-dpop" });
}
test "fuzz harness: dpop, 300 seeds, reaches every outcome" {
    try Mark.reach(fuzzDpop, "jwt-dpop", 300);
}
fn fuzzSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDpop(std.testing.Smith, smith, gpa);
}

/// Every choice comes out of the one slice that is drawn, so that a seed picks
/// the same case under `Smith` and under the driver; 0 once it is used up.
const Pick = struct {
    bytes: []const u8,

    fn below(p: *Pick, n: usize) usize {
        if (p.bytes.len < 2) return 0;
        defer p.bytes = p.bytes[2..];
        return std.mem.readInt(u16, p.bytes[0..2], .little) % n;
    }
};

/// Claims and header a client signs but the server never asked for, then damage
/// to the signed bytes. What passes must carry exactly the honest values, and
/// nothing damaged passes. The same bytes go through the other parsers.
fn fuzzDpop(comptime S: type, src: *S, a: std.mem.Allocator) !void {
    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var raw: [96]u8 = undefined;
    const noise = raw[0..src.slice(&raw)];
    var pick: Pick = .{ .bytes = noise };

    var kp: jwt.EcdsaP256Sha256.KeyPair = undefined;
    const key = try es256(&kp, 7);
    const Claim = struct { []const u8, []const []const u8 };
    const claims = [_]Claim{
        .{ "jti", &.{ "\"id-1\"", "\"\"", "7", "null" } },
        .{ "htm", &.{ "\"GET\"", "\"POST\"", "[]" } },
        .{ "htu", &.{ "\"" ++ url ++ "\"", "\"" ++ url ++ "?q\"", "\"https://api.example.com/things/%\"", "{}" } },
        .{ "iat", &.{ "1800000000", "1800000060", "9223372036854775807", "-9223372036854775808", "1e300", "\"1\"" } },
    };
    var honest = true;
    var body: std.Io.Writer.Allocating = .init(arena);
    try body.writer.writeAll("{\"x\":0");
    for (claims) |c| {
        const i = if (pick.below(2) == 0) 0 else pick.below(c[1].len + 1); // the last: absent
        if (i != 0 and !(i == 1 and std.mem.eql(u8, c[0], "htu"))) honest = false;
        if (i < c[1].len) try body.writer.print(",\"{s}\":{s}", .{ c[0], c[1][i] });
    }
    try body.writer.writeByte('}');
    const more = [_][]const u8{ "", ",\"d\":\"AA\"", ",\"use\":3", ",\"key_ops\":[1]", ",\"alg\":{}", ",\"kty\":\"RSA\"" };
    const m = if (pick.below(2) == 0) 0 else pick.below(more.len);
    if (m != 0) honest = false;
    const proof = try mint(arena, key, .{ .jwk_more = more[m], .claims = body.written() });

    const v = try dpop.Verifier.init(.{ .replay = .unchecked });
    if (verifyText(&v, a, proof)) |_| {
        try testing.expect(honest);
        Mark.mark(.accepted);
    } else |err| {
        if (err == error.OutOfMemory) return err;
        try testing.expect(!honest);
        Mark.mark(.signed_refused);
    }
    const damaged = try arena.dupe(u8, proof);
    const at = pick.below(damaged.len);
    damaged[at] ^= @intCast(1 + pick.below(255));
    if (verifyText(&v, a, damaged)) |_| return error.DamagedProofAccepted else |_| Mark.mark(.damaged_refused);
    _ = verifyText(&v, a, noise) catch {};

    _ = dpop.challengeWantsNonce(noise);
    _ = dpop.challengeWantsNonce(try std.mem.concat(arena, u8, &.{ "DPoP error=\"", noise }));
    var one: [dpop.url_buf_len]u8 = undefined;
    var two: [dpop.url_buf_len]u8 = undefined;
    const text = try std.mem.concat(arena, u8, &.{ "https://e/a/../", if (pick.below(2) == 0) "b/%41/..//./c" else noise });
    if (dpop.normalizeUrl(&one, text)) |n| {
        try testing.expectEqualStrings(n, try dpop.normalizeUrl(&two, n));
        Mark.mark(.url_ok);
    } else |_| Mark.mark(.url_refused);
}

fn verifyText(v: *const dpop.Verifier, a: std.mem.Allocator, text: []const u8) !dpop.Proof {
    return v.verify(a, .{ .fields = &.{text}, .method = "GET", .url = url, .binding = .none }, now);
}
