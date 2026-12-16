// SPDX-License-Identifier: MIT

//! jwe.kat_rfc7516 — the two RFC 7516 Appendix A worked, full-compact-token
//! examples, transcribed verbatim from the RFC text.
//!
//! - **A.1** (RSA-OAEP + A256GCM): both `alg` (RSA-OAEP, SHA-1) and `enc`
//!   (A256GCM) are REAL in this module, so this test runs for real — but
//!   only the DECRYPT direction, since RSA-OAEP encryption is randomized
//!   (a fresh OAEP seed each time means re-encrypting never reproduces the
//!   RFC's exact ciphertext bytes; the RFC says as much in its own §A.1.8).
//! - **A.2** (RSA1_5 + A128CBC-HS256): decrypt only, behind `allow_rsa1_5`; see the tests at the end.
//! - **A.3** (A128KW + A128CBC-HS256): everything here is deterministic
//!   (RFC §A.3.8 notes both AES Key Wrap and the CBC-HMAC construction are
//!   deterministic given these inputs), so this asserts byte-exact in BOTH
//!   directions — decrypt recovers the exact plaintext, and encrypt (with
//!   the RFC's CEK + IV pinned through a fixed-stream `random`) reproduces
//!   the RFC's exact compact token.

const std = @import("std");
const rsa = @import("rsa");
const root = @import("root.zig");

// RFC 7516 §A.1 — RSAES-OAEP (SHA-1) key wrap + A256GCM content encryption.
// Plaintext: "The true sign of intelligence is not knowledge but
// imagination."
test "RFC 7516 A.1: RSA-OAEP + A256GCM — decrypt direction, byte-exact plaintext" {
    // JWK n/e/p/q from §A.1.3 (2048-bit RSA key), base64url, line breaks
    // removed. `rsa.SecretKey.fromPrimes` re-derives d/dP/dQ/qInv itself —
    // only p, q, e are needed.
    const p_b64 = "1r52Xk46c-LsfB5P442p7atdPUrxQSy4mti_tZI3Mgf2EuFVbUoDBvaRQ-" ++
        "SWxkbkmoEzL7JXroSBjSrK3YIQgYdMgyAEPTPjXv_hI2_1eTSPVZfzL0lf" ++
        "fNn03IXqWF5MDFuoUYE0hzb2vhrlN_rKrbfDIwUbTrjjgieRbwC6Cl0";
    const q_b64 = "wLb35x7hmQWZsWJmB_vle87ihgZ19S8lBEROLIsZG4ayZVe9Hi9gDVCOBm" ++
        "UDdaDYVTSNx_8Fyw1YYa9XGrGnDew00J28cRUoeBB_jKI1oma0Orv1T9aX" ++
        "IWxKwd4gvxFImOWr3QRL9KEBRzk2RatUBnmDZJTIAfwTs0g68UZHvtc";
    const e_b64 = "AQAB";

    const dec = std.base64.url_safe_no_pad.Decoder;
    var p_buf: [150]u8 = undefined;
    var q_buf: [150]u8 = undefined;
    var e_buf: [8]u8 = undefined;
    const p = p_buf[0..try dec.calcSizeForSlice(p_b64)];
    try dec.decode(p, p_b64);
    const q = q_buf[0..try dec.calcSizeForSlice(q_b64)];
    try dec.decode(q, q_b64);
    const e = e_buf[0..try dec.calcSizeForSlice(e_b64)];
    try dec.decode(e, e_b64);

    var sk: rsa.SecretKey = undefined;
    try rsa.SecretKey.fromPrimes(&sk, p, q, e);

    // The full compact token from §A.1.7, line breaks removed.
    const token = "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ." ++
        "OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGe" ++
        "ipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDb" ++
        "Sv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaV" ++
        "mqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je8" ++
        "1860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi" ++
        "6UklfCpIMfIjf7iGdXKHzg." ++
        "48V1_ALb6US04U3b." ++
        "5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6ji" ++
        "SdiwkIr3ajwQzaBtQD_A." ++
        "XFBoMYUZodetZdvTiFvSkQ";

    const plaintext = try root.decryptCompact(std.testing.allocator, .{ .rsa_private = &sk }, token, .{
        .expect_alg = .@"RSA-OAEP",
        .expect_enc = .A256GCM,
    });
    defer std.testing.allocator.free(plaintext);
    try std.testing.expectEqualStrings(
        "The true sign of intelligence is not knowledge but imagination.",
        plaintext,
    );
}

// RFC 7516 §A.3 — A128KW key wrap + A128CBC-HS256 content encryption.
// Plaintext: "Live long and prosper." Both halves (`aeskw`, `enc.cbc_hmac`)
// are deterministic given the published CEK + IV (the RFC says as much in
// its own §A.3.8), so unlike A.1 this asserts BOTH directions byte-exact —
// the integration proof that the two careful cores compose correctly through
// `root.zig`'s dispatch.
test "RFC 7516 A.3: A128KW + A128CBC-HS256 — byte-exact, both directions" {
    // Shared KEK (JWK oct, §A.3.3): base64url "GawgguFyGrWKav7AX4VKUg".
    const kek_b64 = "GawgguFyGrWKav7AX4VKUg";
    var kek: [16]u8 = undefined;
    try std.base64.url_safe_no_pad.Decoder.decode(&kek, kek_b64);
    // CEK (256-bit, §A.3.2): MAC_KEY = first 16 bytes, ENC_KEY = last 16.
    const cek = [_]u8{
        4,   211, 31,  197, 84,  157, 252, 254, 11,  100, 157, 250, 63,  170, 106, 206,
        107, 124, 212, 45,  111, 107, 9,   219, 200, 177, 0,   240, 143, 156, 44,  207,
    };
    // JWE Encrypted Key (§A.3.3): AES128-KW-wrapped CEK under the KEK above.
    const encrypted_key = [_]u8{
        232, 160, 123, 211, 183, 76,  245, 132, 200, 128, 123, 75,
        190, 216, 22,  67,  201, 138, 193, 186, 9,   91,  122, 31,
        246, 90,  28,  139, 57,  3,   76,  124, 193, 11,  98,  37,
        173, 61,  104, 57,
    };
    // JWE Initialization Vector (§A.3.4).
    const iv = [_]u8{ 3, 22, 60, 12, 43, 67, 104, 105, 108, 108, 105, 99, 111, 116, 104, 101 };
    // The full compact token from §A.3.7, line breaks removed.
    const token = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0." ++
        "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ." ++
        "AxY8DCtDaGlsbGljb3RoZQ." ++
        "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY." ++
        "U0m_YmjN04DJvceFICbCVQ";

    // Decrypt direction: the full token must authenticate and recover the
    // exact plaintext.
    const plaintext = try root.decryptCompact(std.testing.allocator, .{ .symmetric = &kek }, token, .{
        .expect_alg = .A128KW,
        .expect_enc = .@"A128CBC-HS256",
    });
    defer std.testing.allocator.free(plaintext);
    try std.testing.expectEqualStrings("Live long and prosper.", plaintext);

    // The key wrap itself, byte-exact against §A.3.3's Encrypted Key.
    var ek_buf: [40]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &encrypted_key, try root.aeskw.wrap(&kek, &cek, &ek_buf));

    // Encrypt direction: `encryptCompact` draws the CEK first, then the
    // content IV, from its `random` — feed it the RFC's exact CEK ‖ IV via a
    // fixed byte stream and the whole token must reproduce byte-exact
    // (deterministic per §A.3.8; the header JSON this module writes is
    // byte-identical to §A.3.1's).
    var fixed = FixedStream{ .data = &(cek ++ iv) };
    const re_encrypted = try root.encryptCompact(
        std.testing.allocator,
        .A128KW,
        .@"A128CBC-HS256",
        .{ .symmetric = &kek },
        "Live long and prosper.",
        "",
        .{ .fixed_for_test = std.Random.init(&fixed, FixedStream.fill) },
        .{},
    );
    defer std.testing.allocator.free(re_encrypted);
    try std.testing.expectEqualStrings(token, re_encrypted);
}

/// Test-only "random" that replays a fixed byte stream — how the A.3 encrypt
/// direction pins the RFC's published CEK and IV. Never a pattern for
/// production callers (encryptCompact's `random` MUST be a real CSPRNG).
const FixedStream = struct {
    data: []const u8,
    pos: usize = 0,

    fn fill(self: *FixedStream, buf: []u8) void {
        std.debug.assert(self.pos + buf.len <= self.data.len);
        @memcpy(buf, self.data[self.pos..][0..buf.len]);
        self.pos += buf.len;
    }
};

// ── RFC 7516 §A.2 and the RSA1_5 opt-in ─────────────────────────────────────

// RFC 7516 §A.2 — RSAES-PKCS1-v1_5 (`RSA1_5`) + A128CBC-HS256, transcribed from the RFC text by script.
// Plaintext "Live long and prosper.". Decrypt direction only: this module never encrypts with RSA1_5, and the
// RFC's own ciphertext is the only fixed vector (v1.5 encryption is randomized).
const a2_p_b64 = "9gY2w6I6S6L0juEKsbeDAwpd9WMfgqFoeA9vEyEUuk4kLwBKcoe1x4HG68ik" ++
    "918hdDSE9vDQSccA3xXHOAFOPJ8R9EeIAbTi1VwBYnbTp87X-xcPWlEPkrdo" ++
    "UKW60tgs1aNd_Nnc9LEVVPMS390zbFxt8TN_biaBgelNgbC95sM";
const a2_q_b64 = "uKlCKvKv_ZJMVcdIs5vVSU_6cPtYI1ljWytExV_skstvRSNi9r66jdd9-yBh" ++
    "VfuG4shsp2j7rGnIio901RBeHo6TPKWVVykPu1iYhQXw1jIABfw-MVsN-3bQ" ++
    "76WLdt2SDxsHs7q7zPyUyHXmps7ycZ5c72wGkUwNOjYelmkiNS0";
const a2_e_b64 = "AQAB";
const a2_token = "eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.UGhIOguC" ++
    "7IuEvf_NPVaXsGMoLOmwvc1GyqlIKOK1nN94nHPoltGRhWhw7Zx0-kFm1NJn" ++
    "8LE9XShH59_i8J0PH5ZZyNfGy2xGdULU7sHNF6Gp2vPLgNZ__deLKxGHZ7Pc" ++
    "HALUzoOegEI-8E66jX2E4zyJKx-YxzZIItRzC5hlRirb6Y5Cl_p-ko3Yvkky" ++
    "sZIFNPccxRU7qve1WYPxqbb2Yw8kZqa2rMWI5ng8OtvzlV7elprCbuPhcCdZ" ++
    "6XDP0_F8rkXds2vE4X-ncOIM8hAYHHi29NX0mcKiRaD0-D-ljQTP-cFPgwCp" ++
    "6X-nZZd9OHBv-B3oWh2TbqmScqXMR4gp_A.AxY8DCtDaGlsbGljb3RoZQ.KD" ++
    "lTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.9hH0vgRfYgPnAHOd8s" ++
    "tkvw";

fn a2Key(sk: *rsa.SecretKey) !void {
    const dec = std.base64.url_safe_no_pad.Decoder;
    var p_buf: [150]u8 = undefined;
    var q_buf: [150]u8 = undefined;
    var e_buf: [8]u8 = undefined;
    const p = p_buf[0..try dec.calcSizeForSlice(a2_p_b64)];
    try dec.decode(p, a2_p_b64);
    const q = q_buf[0..try dec.calcSizeForSlice(a2_q_b64)];
    try dec.decode(q, a2_q_b64);
    const e = e_buf[0..try dec.calcSizeForSlice(a2_e_b64)];
    try dec.decode(e, a2_e_b64);
    try rsa.SecretKey.fromPrimes(sk, p, q, e);
}

test "RFC 7516 A.2: RSA1_5 + A128CBC-HS256 decrypts with the opt-in, byte-exact plaintext" {
    var sk: rsa.SecretKey = undefined;
    try a2Key(&sk);
    defer sk.deinit();
    const plaintext = try root.decryptCompact(std.testing.allocator, .{ .rsa_private = &sk }, a2_token, .{
        .allow_rsa1_5 = true,
        .expect_alg = .RSA1_5,
        .expect_enc = .@"A128CBC-HS256",
    });
    defer std.testing.allocator.free(plaintext);
    try std.testing.expectEqualStrings("Live long and prosper.", plaintext);
}

test "RFC 7516 A.2: RSA1_5 is refused without the opt-in, and never offered for encryption" {
    var sk: rsa.SecretKey = undefined;
    try a2Key(&sk);
    defer sk.deinit();
    try std.testing.expectError(error.UnsupportedAlg, root.decryptCompact(std.testing.allocator, .{ .rsa_private = &sk }, a2_token, .{}));
    try std.testing.expectError(error.UnsupportedAlg, root.decryptCompact(std.testing.allocator, .{ .rsa_private = &sk }, a2_token, .{ .allow_rsa1_5 = false, .expect_alg = .RSA1_5 }));
    var prng = std.Random.DefaultPrng.init(1);
    try std.testing.expectError(error.UnsupportedAlg, root.encryptCompact(
        std.testing.allocator,
        .RSA1_5,
        .A128GCM,
        .{ .rsa_public = sk.publicKey() },
        "x",
        "",
        .{ .fixed_for_test = prng.random() },
        .{},
    ));
}

/// `b0 || b1 || PS(ps_len nonzero) || 00 || M(msg_len)` of exactly 256 bytes (the A.2 key's modulus size);
/// `terminate = false` leaves no 0x00 separator at all.
fn a2Em(b1: u8, ps_len: usize, msg_len: usize, terminate: bool) [256]u8 {
    var em: [256]u8 = @splat(0xBB);
    em[0] = 0;
    em[1] = b1;
    if (terminate) {
        std.debug.assert(2 + ps_len + 1 + msg_len == 256);
        em[2 + ps_len] = 0;
        for (em[2 + ps_len + 1 ..], 0..) |*b, i| b.* = @intCast(i % 251 + 1);
    }
    return em;
}

test "RSA1_5 implicit rejection: bad padding, wrong-length CEK, wrong key length and a wrong tag all end in AuthenticationFailed" {
    const gpa = std.testing.allocator;
    var sk: rsa.SecretKey = undefined;
    try a2Key(&sk);
    defer sk.deinit();
    const pk = sk.publicKey();
    const b64 = std.base64.url_safe_no_pad;

    var it = std.mem.splitScalar(u8, a2_token, '.');
    const hdr = it.next().?;
    _ = it.next().?; // the RFC's Encrypted Key
    const iv = it.next().?;
    const ct = it.next().?;
    const tag = it.next().?;

    const opts: root.DecryptOptions = .{ .allow_rsa1_5 = true };

    // Control: the genuine token decrypts, so every failure below is the unwrap's, not the fixture's.
    {
        const pt = try root.decryptCompact(gpa, .{ .rsa_private = &sk }, a2_token, opts);
        gpa.free(pt);
    }

    // The RFC's Encrypted Key with the last byte flipped: a random-looking block, padding invalid with
    // overwhelming probability.
    var ek_ok: [256]u8 = undefined;
    {
        var it2 = std.mem.splitScalar(u8, a2_token, '.');
        _ = it2.next();
        try b64.Decoder.decode(&ek_ok, it2.next().?);
    }
    var flipped = ek_ok;
    flipped[255] ^= 1;

    const cases = [_][256]u8{
        flipped,
        try rsa.rsaep(256, a2Em(0x01, 221, 32, true), pk), // block type 1
        try rsa.rsaep(256, a2Em(0x02, 221, 32, false), pk), // no separator
        try rsa.rsaep(256, a2Em(0x02, 7, 246, true), pk), // PS shorter than 8
        try rsa.rsaep(256, a2Em(0x02, 221, 32, true), pk), // conforming, right length, wrong CEK for this content
        try rsa.rsaep(256, a2Em(0x02, 229, 24, true), pk), // conforming, 24-byte CEK for a 32-byte enc
        try rsa.rsaep(256, a2Em(0x02, 237, 16, true), pk), // conforming, 16-byte CEK
        try rsa.rsaep(256, a2Em(0x02, 253, 0, true), pk), // conforming, empty message
    };
    for (cases, 0..) |ek, i| {
        var eb: [342]u8 = undefined;
        const ek_b64 = b64.Encoder.encode(&eb, &ek);
        const tok = try std.mem.join(gpa, ".", &.{ hdr, ek_b64, iv, ct, tag });
        defer gpa.free(tok);
        std.testing.expectError(error.AuthenticationFailed, root.decryptCompact(gpa, .{ .rsa_private = &sk }, tok, opts)) catch |e| {
            std.debug.print("case {d}\n", .{i});
            return e;
        };
    }

    // An Encrypted Key that is not the modulus length is a public property and collapses the same way.
    {
        const tok = try std.mem.join(gpa, ".", &.{ hdr, "AAAA", iv, ct, tag });
        defer gpa.free(tok);
        try std.testing.expectError(error.AuthenticationFailed, root.decryptCompact(gpa, .{ .rsa_private = &sk }, tok, opts));
    }

    // The same token with a wrong tag: the error every case above must be indistinguishable from.
    {
        var bad_tag: [16]u8 = undefined;
        try b64.Decoder.decode(&bad_tag, tag);
        bad_tag[0] ^= 1;
        var tb: [24]u8 = undefined;
        const tok = try std.mem.join(gpa, ".", &.{ hdr, a2_token[hdr.len + 1 ..][0..342], iv, ct, b64.Encoder.encode(&tb, &bad_tag) });
        defer gpa.free(tok);
        try std.testing.expectError(error.AuthenticationFailed, root.decryptCompact(gpa, .{ .rsa_private = &sk }, tok, opts));
    }
}

/// RFC 7516 §A.2's token re-serialized as a flattened JWE JSON document (RFC 7516 §7.2.2): the same five members.
fn a2Flattened(gpa: std.mem.Allocator) ![]u8 {
    var it = std.mem.splitScalar(u8, a2_token, '.');
    const hdr = it.next().?;
    const ek = it.next().?;
    const iv = it.next().?;
    const ct = it.next().?;
    const tag = it.next().?;
    return gpa.print("{{\"protected\":\"{s}\",\"encrypted_key\":\"{s}\",\"iv\":\"{s}\",\"ciphertext\":\"{s}\",\"tag\":\"{s}\"}}", .{ hdr, ek, iv, ct, tag });
}

test "RFC 7516 A.2 in JSON serialization: RSA1_5 decrypts with the opt-in and is refused without it" {
    const gpa = std.testing.allocator;
    var sk: rsa.SecretKey = undefined;
    try a2Key(&sk);
    defer sk.deinit();
    const doc = try a2Flattened(gpa);
    defer gpa.free(doc);
    const pt = try root.decryptJson(gpa, .{ .rsa_private = &sk }, doc, .{ .allow_rsa1_5 = true });
    defer gpa.free(pt);
    try std.testing.expectEqualStrings("Live long and prosper.", pt);
    try std.testing.expectError(error.UnsupportedAlg, root.decryptJson(gpa, .{ .rsa_private = &sk }, doc, .{}));
    try std.testing.expectError(error.UnsupportedAlg, root.decryptJson(gpa, .{ .rsa_private = &sk }, doc, .{ .allow_rsa1_5 = false }));
}

test "RSA1_5 is never offered as a recipient algorithm in JSON serialization, and a non-RSA key is a mismatch" {
    const gpa = std.testing.allocator;
    var sk: rsa.SecretKey = undefined;
    try a2Key(&sk);
    defer sk.deinit();
    const recipients = [_]root.JsonRecipient{.{ .key_alg = .RSA1_5, .key = .{ .rsa_public = sk.publicKey() } }};
    var prng = std.Random.DefaultPrng.init(2);
    try std.testing.expectError(error.UnsupportedAlg, root.encryptJsonRecipients(gpa, .flattened, .A128GCM, &recipients, "x", .{ .fixed_for_test = prng.random() }, .{}));

    // A symmetric key under `RSA1_5` is a configuration error (KeyMaterialMismatch), not a collapsed unwrap failure.
    const sym: [16]u8 = @splat(7);
    try std.testing.expectError(error.KeyMaterialMismatch, root.decryptCompact(gpa, .{ .symmetric = &sym }, a2_token, .{ .allow_rsa1_5 = true }));
}

test "RSA1_5 refusal comes before every other check of the header" {
    // The opt-in gate is the first judgement on `alg` (DecryptOptions.allow_rsa1_5: "refused with UnsupportedAlg before
    // anything else is read"): a mismatching `expect_alg` / `expect_enc` does not change the answer.
    const gpa = std.testing.allocator;
    var sk: rsa.SecretKey = undefined;
    try a2Key(&sk);
    defer sk.deinit();
    try std.testing.expectError(error.UnsupportedAlg, root.decryptCompact(gpa, .{ .rsa_private = &sk }, a2_token, .{ .expect_alg = .dir }));
    try std.testing.expectError(error.UnsupportedAlg, root.decryptCompact(gpa, .{ .rsa_private = &sk }, a2_token, .{ .expect_enc = .A128GCM }));
}
