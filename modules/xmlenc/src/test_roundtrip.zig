// SPDX-License-Identifier: MIT
//! Round-trip + teeth tests for xmlenc decryption.
//!
//! Fixtures are CONSTRUCTED locally: we generate an RSA keypair, encrypt a CEK
//! (RSAES-OAEP or RSAES-PKCS1-v1_5), encrypt a plaintext `<saml:Assertion>`
//! with AES-GCM/CBC, wrap the two ciphertexts in the standard xmlenc XML, then
//! assert exact plaintext recovery through the public `decryptData` path. These
//! are self-consistency + interop-shape tests, NOT external byte-exact KATs —
//! the byte-exact anchors are the CBC core (NIST SP800-38A) and AES key unwrap
//! (RFC 3394) in root.zig, plus the sibling `rsa` module's own OAEP/OpenSSL
//! KATs. No real external SAML EncryptedAssertion fixture was available.

const std = @import("std");
const xml = @import("xml");
const rsa = @import("rsa");
const xmlenc = @import("root.zig");
const testing = std.testing;

const aes = std.crypto.core.aes;
const Sha1 = std.crypto.hash.Sha1;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const Sha512 = std.crypto.hash.sha2.Sha512;
const Aes256Gcm = @import("aesgcm").Aes256Gcm;
const Aes128Gcm = @import("aesgcm").Aes128Gcm;
const Aes192 = @import("aes192").Aes192;
const Aes192Gcm = @import("aesgcm").Aes192Gcm;

const xenc_ns = "http://www.w3.org/2001/04/xmlenc#";
const xenc11_ns = "http://www.w3.org/2009/xmlenc11#";
const ds_ns = "http://www.w3.org/2000/09/xmldsig#";

const plaintext_assertion =
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" " ++
    "ID=\"_a1b2\" Version=\"2.0\">the recovered assertion body</saml:Assertion>";

// A single 1024-bit key, generated once per test run with a fixed seed (test
// keys only — deterministic generation is explicitly allowed for tests).
fn makeKey() !rsa.KeyPair {
    var prng = std.Random.DefaultPrng.init(0x5A_11_E0_DE);
    var kp: rsa.KeyPair = undefined;
    try rsa.generate(&kp, prng.random(), 1024, 65537);
    return kp;
}

fn b64(alloc: std.mem.Allocator, data: []const u8) ![]u8 {
    const enc = std.base64.standard.Encoder;
    const out = try alloc.alloc(u8, enc.calcSize(data.len));
    _ = enc.encode(out, data);
    return out;
}

// AES-CBC encrypt with XML-Enc padding: prepend a fixed IV, pad to the block
// size (final byte = pad length), CBC-encrypt.
fn cbcEncrypt(alloc: std.mem.Allocator, comptime Aes: type, key: anytype, msg: []const u8) ![]u8 {
    const bs = 16;
    const pad = bs - (msg.len % bs); // 1..bs
    const total = bs + msg.len + pad;
    const out = try alloc.alloc(u8, total);
    const iv = @as([bs]u8, @splat(0x11));
    @memcpy(out[0..bs], &iv);
    @memcpy(out[bs .. bs + msg.len], msg);
    // pad bytes: arbitrary except the last is the count.
    for (out[bs + msg.len .. total - 1]) |*p| p.* = 0;
    out[total - 1] = @intCast(pad);

    const ctx = Aes.initEnc(key);
    var prev = iv;
    var i: usize = bs;
    while (i < total) : (i += bs) {
        var block: [bs]u8 = out[i..][0..bs].*;
        for (0..bs) |j| block[j] ^= prev[j];
        var c: [bs]u8 = undefined;
        ctx.encrypt(&c, &block);
        @memcpy(out[i..][0..bs], &c);
        prev = c;
    }
    return out;
}

fn gcmEncrypt(alloc: std.mem.Allocator, comptime Gcm: type, key: anytype, msg: []const u8) ![]u8 {
    const iv = @as([12]u8, @splat(0x22));
    const total = 12 + msg.len + 16;
    const out = try alloc.alloc(u8, total);
    @memcpy(out[0..12], &iv);
    var tag: [16]u8 = undefined;
    Gcm.encrypt(out[12 .. 12 + msg.len], &tag, msg, "", iv, key);
    @memcpy(out[12 + msg.len ..], &tag);
    return out;
}

fn oaepWrapCek(alloc: std.mem.Allocator, comptime Hash: type, pk: rsa.PublicKey, cek: []const u8) ![]u8 {
    var prng = std.Random.DefaultPrng.init(0xABCDEF);
    const k = (pk.n.bits() + 7) / 8;
    const buf = try alloc.alloc(u8, k);
    defer alloc.free(buf);
    const ct = try rsa.encryptOaep(pk, Hash, prng.random(), cek, "", buf);
    return alloc.dupe(u8, ct);
}

fn buildEncryptedData(
    alloc: std.mem.Allocator,
    content_alg: []const u8,
    key_alg: []const u8,
    wrapped_cek_b64: []const u8,
    content_b64: []const u8,
) ![]u8 {
    return alloc.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}" xmlns:x11="{s}" Type="http://www.w3.org/2001/04/xmlenc#Element">
        \\  <xenc:EncryptionMethod Algorithm="{s}"/>
        \\  <ds:KeyInfo>
        \\    <xenc:EncryptedKey>
        \\      <xenc:EncryptionMethod Algorithm="{s}"/>
        \\      <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\    </xenc:EncryptedKey>
        \\  </ds:KeyInfo>
        \\  <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns, xenc11_ns, content_alg, key_alg, wrapped_cek_b64, content_b64 });
}

// End-to-end helper: build the doc, parse, decrypt, return owned plaintext.
fn roundTrip(
    alloc: std.mem.Allocator,
    content_alg: []const u8,
    key_alg: []const u8,
    wrapped_cek: []const u8,
    content: []const u8,
    sk: rsa.SecretKey,
    options: xmlenc.Options,
) ![]u8 {
    const cek_b64 = try b64(alloc, wrapped_cek);
    defer alloc.free(cek_b64);
    const content_b64 = try b64(alloc, content);
    defer alloc.free(content_b64);
    const doc_src = try buildEncryptedData(alloc, content_alg, key_alg, cek_b64, content_b64);
    defer alloc.free(doc_src);
    var doc = try xml.parse(alloc, doc_src, .{});
    defer doc.deinit();
    return xmlenc.decryptData(alloc, doc.root, &sk, options);
}

test "round-trip: OAEP-mgf1p (SHA1) + AES-256-GCM" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0xC5));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);

    const out = try roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "round-trip: OAEP-mgf1p (SHA1) + AES-128-GCM" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([16]u8, @splat(0x7A));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes128Gcm, cek, plaintext_assertion);
    defer a.free(content);

    const out = try roundTrip(a, xenc11_ns ++ "aes128-gcm", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "round-trip: OAEP-mgf1p (SHA1) + AES-256-CBC" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try cbcEncrypt(a, aes.Aes256, cek, plaintext_assertion);
    defer a.free(content);

    const out = try roundTrip(a, xenc_ns ++ "aes256-cbc", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "round-trip: OAEP-mgf1p (SHA1) + AES-128-CBC" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([16]u8, @splat(0x9F));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try cbcEncrypt(a, aes.Aes128, cek, plaintext_assertion);
    defer a.free(content);

    const out = try roundTrip(a, xenc_ns ++ "aes128-cbc", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "round-trip: xenc11 rsa-oaep (SHA256) + AES-256-GCM" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x42));
    const wrapped = try oaepWrapCek(a, Sha256, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);

    // rsa-oaep with explicit SHA-256 DigestMethod + mgf1sha256 MGF.
    const key_alg = xenc11_ns ++ "rsa-oaep";
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const doc_src = try a.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}" xmlns:x11="{s}">
        \\  <xenc:EncryptionMethod Algorithm="{s}aes256-gcm"/>
        \\  <ds:KeyInfo>
        \\    <xenc:EncryptedKey>
        \\      <xenc:EncryptionMethod Algorithm="{s}">
        \\        <ds:DigestMethod Algorithm="{s}sha256"/>
        \\        <x11:MGF Algorithm="{s}mgf1sha256"/>
        \\      </xenc:EncryptionMethod>
        \\      <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\    </xenc:EncryptedKey>
        \\  </ds:KeyInfo>
        \\  <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns, xenc11_ns, xenc11_ns, key_alg, xenc_ns, xenc11_ns, cek_b64, content_b64 });
    defer a.free(doc_src);
    var doc = try xml.parse(a, doc_src, .{});
    defer doc.deinit();
    const out = try xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "round-trip: xenc11 rsa-oaep, digest SHA-256 != MGF1-SHA1 (previously UnsupportedAlgorithm, now decoupled-OAEP)" {
    // Before the `rsa` module gained `decryptOaepH` (decoupled label-hash /
    // MGF1-hash), xmlenc rejected any OAEP config where DigestMethod != MGF
    // with `error.UnsupportedAlgorithm` (the `rsa` module only exposed a
    // single coupled `Hash`). This is a real-world xenc11 `rsa-oaep` shape
    // (digest=SHA-256, MGF1=SHA-1) that must now decrypt successfully.
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x5E));

    // Wrap the CEK with the mismatched-hash OAEP encrypt side.
    var prng = std.Random.DefaultPrng.init(0xFEEDFACE);
    const k = (kp.public_key.n.bits() + 7) / 8;
    var wrap_buf: [256]u8 = undefined;
    const wrapped = try rsa.encryptOaepH(kp.public_key, Sha256, Sha1, prng.random(), &cek, "", wrap_buf[0..k]);

    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);

    const key_alg = xenc11_ns ++ "rsa-oaep";
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const doc_src = try a.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}" xmlns:x11="{s}">
        \\  <xenc:EncryptionMethod Algorithm="{s}aes256-gcm"/>
        \\  <ds:KeyInfo>
        \\    <xenc:EncryptedKey>
        \\      <xenc:EncryptionMethod Algorithm="{s}">
        \\        <ds:DigestMethod Algorithm="{s}sha256"/>
        \\        <x11:MGF Algorithm="{s}mgf1sha1"/>
        \\      </xenc:EncryptionMethod>
        \\      <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\    </xenc:EncryptedKey>
        \\  </ds:KeyInfo>
        \\  <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns, xenc11_ns, xenc11_ns, key_alg, xenc_ns, xenc11_ns, cek_b64, content_b64 });
    defer a.free(doc_src);
    var doc = try xml.parse(a, doc_src, .{});
    defer doc.deinit();
    const out = try xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "teeth: xenc11 rsa-oaep with a genuinely unrecognized MGF algorithm -> UnsupportedAlgorithm (positive control for the digest!=MGF test above)" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x5E));
    var prng = std.Random.DefaultPrng.init(0xFEEDFACE);
    const k = (kp.public_key.n.bits() + 7) / 8;
    var wrap_buf: [256]u8 = undefined;
    const wrapped = try rsa.encryptOaepH(kp.public_key, Sha256, Sha1, prng.random(), &cek, "", wrap_buf[0..k]);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);

    const key_alg = xenc11_ns ++ "rsa-oaep";
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    // An MGF URI outside mgf1sha1/256/384/512 must still be refused,
    // confirming the allow-list gate still works.
    const doc_src = try a.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}" xmlns:x11="{s}">
        \\  <xenc:EncryptionMethod Algorithm="{s}aes256-gcm"/>
        \\  <ds:KeyInfo>
        \\    <xenc:EncryptedKey>
        \\      <xenc:EncryptionMethod Algorithm="{s}">
        \\        <ds:DigestMethod Algorithm="{s}sha256"/>
        \\        <x11:MGF Algorithm="{s}mgf1sha999"/>
        \\      </xenc:EncryptionMethod>
        \\      <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\    </xenc:EncryptedKey>
        \\  </ds:KeyInfo>
        \\  <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns, xenc11_ns, xenc11_ns, key_alg, xenc_ns, xenc11_ns, cek_b64, content_b64 });
    defer a.free(doc_src);
    var doc = try xml.parse(a, doc_src, .{});
    defer doc.deinit();
    try std.testing.expectError(error.UnsupportedAlgorithm, xmlenc.decryptData(a, doc.root, &kp.secret_key, .{}));
}

test "round-trip via EncryptedAssertion wrapper convenience" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x11));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const ed = try buildEncryptedData(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", cek_b64, content_b64);
    defer a.free(ed);
    const wrapper = try a.print("<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{s}</saml:EncryptedAssertion>", .{ed});
    defer a.free(wrapper);
    var doc = try xml.parse(a, wrapper, .{});
    defer doc.deinit();
    const out = try xmlenc.decryptAssertion(a, doc.root, &kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "round-trip: kw-aes256 symmetric key wrap + AES-256-GCM" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const kek = @as([32]u8, @splat(0x5A));
    const cek = @as([32]u8, @splat(0x99));
    // Wrap the CEK with RFC 3394 under the KEK (build the wrapped blob directly).
    var wrapped: [40]u8 = undefined;
    kwWrap(&kek, &cek, &wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const out = try roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "kw-aes256", &wrapped, content, kp.secret_key, .{ .kek = &kek });
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "round-trip: RSAES-PKCS1-v1_5 gated by allow_weak_rsa15" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x77));
    const wrapped = try v15WrapCek(a, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);

    // Without opt-in -> refused.
    try std.testing.expectError(error.WeakRsa15NotAllowed, roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-1_5", wrapped, content, kp.secret_key, .{}));

    // With opt-in -> recovers.
    const out = try roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-1_5", wrapped, content, kp.secret_key, .{ .allow_weak_rsa15 = true });
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

// ── teeth (with positive controls above) ────────────────────────────────────

/// Peak LIVE bytes, not a cumulative total. A cumulative counter cannot tell
/// "one copy of the input at a time" from "three at once", which is exactly the
/// distinction a work bound is about.
const PeakAllocator = struct {
    child: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,

    fn alloc(ctx: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(n, a, ra) orelse return null;
        self.live += n;
        self.peak = @max(self.peak, self.live);
        return p;
    }
    fn resize(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(buf, a, n, ra)) return false;
        self.live = self.live - buf.len + n;
        self.peak = @max(self.peak, self.live);
        return true;
    }
    fn remap(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawRemap(buf, a, n, ra) orelse return null;
        self.live = self.live - buf.len + n;
        self.peak = @max(self.peak, self.live);
        return p;
    }
    fn free(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(buf, a, ra);
        self.live -= buf.len;
    }
    fn allocator(self: *PeakAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
};

fn hugeCipherValueDoc(alloc: std.mem.Allocator, chars: usize, on_key: bool) ![]u8 {
    const junk = try alloc.alloc(u8, chars);
    defer alloc.free(junk);
    @memset(junk, 'A');
    const small = "QUFB";
    return buildEncryptedData(
        alloc,
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
        "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
        if (on_key) junk else small,
        if (on_key) small else junk,
    );
}

test "TEETH (F2): the CipherValue caps bound the WORK, not just the decoded size" {
    // The caps were real and enforced and bounded the wrong quantity. The route
    // used to be `textContent(alloc)` — one full copy of the attacker's text —
    // then an ArrayList grown byte by byte — a second — and only THEN the size
    // check. Measured before the fix: the EncryptedKey's 1024-byte ceiling
    // admitted 191,005,769 bytes of peak live allocation and 474 ms from one
    // 64 MB unauthenticated document, 186,000x the stated bound, all of it
    // before the private key is touched. `saml`'s EncryptedAssertion path
    // reaches here pre-authentication.
    var kp = try makeKey();
    defer kp.secret_key.deinit();

    const chars = 1 << 21; // 2 MiB of base64, ~2048x the key cap
    for ([_]bool{ true, false }) |on_key| {
        const doc_src = try hugeCipherValueDoc(testing.allocator, chars, on_key);
        defer testing.allocator.free(doc_src);

        var tracker = PeakAllocator{ .child = testing.allocator };
        const a = tracker.allocator();
        var doc = try xml.parse(a, doc_src, .{});
        defer doc.deinit();

        // Measure only what decryptData ADDS on top of the parsed document —
        // those bytes are the caller's own input and are already resident.
        const after_parse = tracker.live;
        tracker.peak = tracker.live;
        // A small content cap so BOTH arms are over their bound; the point is
        // that a cap is a bound on work, whatever its value. (At the 4 MiB
        // default a 2 MiB content CipherValue is legitimately under the cap and
        // is supposed to be decoded.)
        const r = xmlenc.decryptData(a, doc.root, &kp.secret_key, .{
            .allow_weak_rsa15 = true,
            .max_ciphertext_len = 4096,
        });
        if (r) |p| a.free(p) else |_| {}
        const added = tracker.peak - after_parse;

        // Generous: the key path now adds a handful of bytes and the content
        // path refuses before allocating. Anything approaching the input size
        // means the source is being copied before it is bounded again.
        if (added > chars / 8) {
            std.debug.print(
                "{s} CipherValue: {d} base64 chars added {d} peak live bytes — the cap is not bounding the work\n",
                .{ if (on_key) "KEY" else "CONTENT", chars, added },
            );
            return error.CapDoesNotBoundTheWork;
        }
    }
}

test "TEETH (F5): a second CipherData or CipherValue is refused, as xmlsec1 refuses it" {
    // Measured against the C reference: `xmlsec1 --decrypt` fails on a document
    // with two CipherData or two CipherValue children, while a first-match
    // search here decrypted the first one happily. Two implementations reading
    // the same document and disagreeing about whether it is valid at all is
    // signature wrapping's shape one layer down.
    var kp = try makeKey();
    defer kp.secret_key.deinit();

    const dup_cipher_data = try testing.allocator.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}">
        \\  <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
        \\  <ds:KeyInfo><xenc:EncryptedKey>
        \\    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>
        \\    <xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
        \\  </xenc:EncryptedKey></ds:KeyInfo>
        \\  <xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
        \\  <xenc:CipherData><xenc:CipherValue>QkJC</xenc:CipherValue></xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns });
    defer testing.allocator.free(dup_cipher_data);

    const dup_cipher_value = try testing.allocator.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}">
        \\  <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
        \\  <ds:KeyInfo><xenc:EncryptedKey>
        \\    <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>
        \\    <xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
        \\  </xenc:EncryptedKey></ds:KeyInfo>
        \\  <xenc:CipherData>
        \\    <xenc:CipherValue>QUFB</xenc:CipherValue>
        \\    <xenc:CipherValue>QkJC</xenc:CipherValue>
        \\  </xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns });
    defer testing.allocator.free(dup_cipher_value);

    for ([_][]const u8{ dup_cipher_data, dup_cipher_value }) |src| {
        var doc = try xml.parse(testing.allocator, src, .{});
        defer doc.deinit();
        try testing.expectError(
            error.MalformedStructure,
            xmlenc.decryptData(testing.allocator, doc.root, &kp.secret_key, .{ .allow_weak_rsa15 = true }),
        );
    }
}

test "TEETH (F1): the structural refusals nothing used to reach" {
    // Nine `return error.…` guards in this module could each be deleted with
    // the whole suite green, four of them memory-safety bounds on lengths the
    // peer chooses. The reason is the one the prior audit already wrote down
    // about this file: a corpus of VALID documents cannot exercise a refusal.
    // These are the shapes, one per guard.
    var kp = try makeKey();
    defer kp.secret_key.deinit();
    const opts: xmlenc.Options = .{ .allow_weak_rsa15 = true };

    const Case = struct { name: []const u8, src: []const u8, want: anyerror, kek_len: usize = 32 };
    const cases = [_]Case{
        .{
            .name = "the root element is not EncryptedData",
            .want = error.MalformedStructure,
            .src =
            \\<xenc:NotEncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>
            ,
        },
        .{
            .name = "AES-KW blob under 24 bytes (the usize-underflow bound)",
            .want = error.DecryptionError,
            .src =
            \\<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
            \\<ds:KeyInfo><xenc:EncryptedKey>
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes256"/>
            \\<xenc:CipherData><xenc:CipherValue>QQ==</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedKey></ds:KeyInfo>
            \\<xenc:CipherData><xenc:CipherValue>QUFBQUFBQUFBQUFBQUFBQQ==</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedData>
            ,
        },
        .{
            .name = "GCM content shorter than IV+tag",
            .want = error.DecryptionError,
            .src =
            \\<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
            \\<ds:KeyInfo><xenc:EncryptedKey>
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>
            \\<xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedKey></ds:KeyInfo>
            \\<xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedData>
            ,
        },
        .{
            .name = "CBC content that is not a whole number of blocks",
            .want = error.DecryptionError,
            .src =
            \\<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
            \\<ds:KeyInfo><xenc:EncryptedKey>
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>
            \\<xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedKey></ds:KeyInfo>
            \\<xenc:CipherData><xenc:CipherValue>QUFBQUFBQUFBQUFBQUFBQUFBQQ==</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedData>
            ,
        },
        .{
            .name = "an unrecognised OAEP DigestMethod is refused, not defaulted",
            .want = error.UnsupportedAlgorithm,
            .src =
            \\<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
            \\<ds:KeyInfo><xenc:EncryptedKey>
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">
            \\<ds:DigestMethod Algorithm="http://example.invalid/not-a-digest"/>
            \\</xenc:EncryptionMethod>
            \\<xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedKey></ds:KeyInfo>
            \\<xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedData>
            ,
        },
        .{
            .name = "a KEK of the wrong length for the declared kw algorithm",
            .want = error.UnsupportedAlgorithm,
            .kek_len = 16,
            .src =
            \\<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
            \\<ds:KeyInfo><xenc:EncryptedKey>
            \\<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes256"/>
            \\<xenc:CipherData><xenc:CipherValue>QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedKey></ds:KeyInfo>
            \\<xenc:CipherData><xenc:CipherValue>QUFB</xenc:CipherValue></xenc:CipherData>
            \\</xenc:EncryptedData>
            ,
        },
    };

    for (cases) |c| {
        var doc = try xml.parse(testing.allocator, c.src, .{});
        defer doc.deinit();
        // Two of the cases are about AES-KW and need a KEK present: one with
        // the right length (so the blob's own length is the only thing that can
        // reject it) and one with the wrong one.
        const kek = @as([32]u8, @splat(0));
        var o = opts;
        o.kek = kek[0..c.kek_len];
        const r = xmlenc.decryptData(testing.allocator, doc.root, &kp.secret_key, o);
        testing.expectError(c.want, r) catch |e| {
            std.debug.print("xmlenc did not refuse: {s}\n", .{c.name});
            if (r) |p| testing.allocator.free(p) else |_| {}
            return e;
        };
    }
}

test "TEETH (F1): the content EncryptionMethod really does bind the recovered key length" {
    // `cek.len != content.key_len` used to be a separate check one frame up in
    // `decryptData`; it is now folded into the unwrap's validity mask, which is
    // where the anti-oracle work needed it. Either way nothing exercised it: a
    // valid-only corpus never presents an AES-128 key under an AES-256 content
    // algorithm.
    var kp = try makeKey();
    defer kp.secret_key.deinit();

    const cek16 = @as([16]u8, @splat(0xAB));
    const wrapped = try oaepWrapCek(testing.allocator, Sha1, kp.public_key, &cek16);
    defer testing.allocator.free(wrapped);

    // A 16-byte CEK offered to AES-256-GCM. Whatever the content bytes are, the
    // answer must be the generic error and never a decryption with a short key.
    const content = @as([64]u8, @splat(0));
    try testing.expectError(error.DecryptionError, roundTrip(
        testing.allocator,
        "http://www.w3.org/2009/xmlenc11#aes256-gcm",
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
        wrapped,
        &content,
        kp.secret_key,
        .{},
    ));
}

test "teeth: GCM tag tampering -> DecryptionError" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0xC5));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    content[content.len - 1] ^= 0x80; // flip a tag bit
    try std.testing.expectError(error.DecryptionError, roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{}));
}

test "teeth: CBC bad padding -> DecryptionError" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try cbcEncrypt(a, aes.Aes256, cek, plaintext_assertion);
    defer a.free(content);
    // Corrupt the final ciphertext block so the recovered pad length is invalid
    // with overwhelming probability.
    content[content.len - 1] ^= 0xFF;
    content[content.len - 2] ^= 0xAA;
    try std.testing.expectError(error.DecryptionError, roundTrip(a, xenc_ns ++ "aes256-cbc", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{}));
}

test "teeth: unknown content algorithm -> UnsupportedAlgorithm" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0xC5));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    try std.testing.expectError(error.UnsupportedAlgorithm, roundTrip(a, "http://example.com/aes999", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{}));
}

test "teeth: unknown key-transport algorithm -> UnsupportedAlgorithm" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0xC5));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    try std.testing.expectError(error.UnsupportedAlgorithm, roundTrip(a, xenc11_ns ++ "aes256-gcm", "http://example.com/kt", wrapped, content, kp.secret_key, .{}));
}

// Was "teeth: AES-192 content algorithm -> UnsupportedAlgorithm (std gap)"
// until 2026-10-10.
test "round-trip: AES-192 everywhere — aes192-cbc and aes192-gcm content, kw-aes192 and rsa-oaep key transport" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([24]u8, @splat(0xC5));
    const kek = @as([24]u8, @splat(0x6B));
    var kw_wrapped: [32]u8 = undefined;
    kwWrap(&kek, &cek, &kw_wrapped);
    const oaep_wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(oaep_wrapped);
    const cbc = try cbcEncrypt(a, Aes192, cek, plaintext_assertion);
    defer a.free(cbc);
    const gcm = try gcmEncrypt(a, Aes192Gcm, cek, plaintext_assertion);
    defer a.free(gcm);
    for ([_][]const u8{ xenc_ns ++ "aes192-cbc", xenc11_ns ++ "aes192-gcm" }, [_][]const u8{ cbc, gcm }) |alg, content| {
        const o1 = try roundTrip(a, alg, xenc_ns ++ "kw-aes192", &kw_wrapped, content, kp.secret_key, .{ .kek = &kek });
        defer a.free(o1);
        try std.testing.expectEqualStrings(plaintext_assertion, o1);
        const o2 = try roundTrip(a, alg, xenc_ns ++ "rsa-oaep-mgf1p", oaep_wrapped, content, kp.secret_key, .{});
        defer a.free(o2);
        try std.testing.expectEqualStrings(plaintext_assertion, o2);
    }
    // A 24-byte KEK is still refused for kw-aes256 (the length must match the algorithm).
    try std.testing.expectError(error.UnsupportedAlgorithm, roundTrip(a, xenc11_ns ++ "aes192-gcm", xenc_ns ++ "kw-aes256", &kw_wrapped, gcm, kp.secret_key, .{ .kek = &kek }));
}

test "teeth: wrong private key -> DecryptionError" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    // A different key (different seed) whose modulus differs.
    var prng = std.Random.DefaultPrng.init(0xDEADBEEF);
    var other: rsa.KeyPair = undefined;
    try rsa.generate(&other, prng.random(), 1024, 65537);
    const cek = @as([32]u8, @splat(0xC5));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    try std.testing.expectError(error.DecryptionError, roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, other.secret_key, .{}));
}

test "teeth: CipherReference rejected" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const doc_src =
        "<xenc:EncryptedData xmlns:xenc=\"" ++ xenc_ns ++ "\" xmlns:ds=\"" ++ ds_ns ++ "\">" ++
        "<xenc:EncryptionMethod Algorithm=\"" ++ xenc11_ns ++ "aes256-gcm\"/>" ++
        "<ds:KeyInfo><xenc:EncryptedKey>" ++
        "<xenc:EncryptionMethod Algorithm=\"" ++ xenc_ns ++ "rsa-oaep-mgf1p\"/>" ++
        "<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>" ++
        "</xenc:EncryptedKey></ds:KeyInfo>" ++
        "<xenc:CipherData><xenc:CipherReference URI=\"http://evil/\"/></xenc:CipherData>" ++
        "</xenc:EncryptedData>";
    var doc = try xml.parse(a, doc_src, .{});
    defer doc.deinit();
    try std.testing.expectError(error.CipherReferenceUnsupported, xmlenc.decryptData(a, doc.root, &kp.secret_key, .{}));
}

test "teeth: truncated CipherValue (not base64) -> MalformedStructure" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const doc_src =
        "<xenc:EncryptedData xmlns:xenc=\"" ++ xenc_ns ++ "\" xmlns:ds=\"" ++ ds_ns ++ "\">" ++
        "<xenc:EncryptionMethod Algorithm=\"" ++ xenc11_ns ++ "aes256-gcm\"/>" ++
        "<ds:KeyInfo><xenc:EncryptedKey>" ++
        "<xenc:EncryptionMethod Algorithm=\"" ++ xenc_ns ++ "rsa-oaep-mgf1p\"/>" ++
        "<xenc:CipherData><xenc:CipherValue>@@@notbase64@@@</xenc:CipherValue></xenc:CipherData>" ++
        "</xenc:EncryptedKey></ds:KeyInfo>" ++
        "<xenc:CipherData><xenc:CipherValue>QUJD</xenc:CipherValue></xenc:CipherData>" ++
        "</xenc:EncryptedData>";
    var doc = try xml.parse(a, doc_src, .{});
    defer doc.deinit();
    try std.testing.expectError(error.MalformedStructure, xmlenc.decryptData(a, doc.root, &kp.secret_key, .{}));
}

test "teeth: kw-aes* without kek -> KekNotProvided" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const kek = @as([32]u8, @splat(0x5A));
    const cek = @as([32]u8, @splat(0x99));
    var wrapped: [40]u8 = undefined;
    kwWrap(&kek, &cek, &wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    try std.testing.expectError(error.KekNotProvided, roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "kw-aes256", &wrapped, content, kp.secret_key, .{}));
}

// ── local encryption helpers for the v1.5 and key-wrap fixtures ─────────────

fn v15WrapCek(alloc: std.mem.Allocator, pk: rsa.PublicKey, cek: []const u8) ![]u8 {
    // RSAES-PKCS1-v1_5 encode: EM = 0x00 02 PS(nonzero,>=8) 00 M, then RSAEP.
    const k = (pk.n.bits() + 7) / 8;
    std.debug.assert(k == 128); // 1024-bit test key
    var em: [128]u8 = undefined;
    em[0] = 0x00;
    em[1] = 0x02;
    const ps_len = k - cek.len - 3;
    var prng = std.Random.DefaultPrng.init(0x1234);
    for (em[2 .. 2 + ps_len]) |*p| {
        var v: u8 = 0;
        while (v == 0) v = prng.random().int(u8);
        p.* = v;
    }
    em[2 + ps_len] = 0x00;
    @memcpy(em[2 + ps_len + 1 ..], cek);
    const ct = try rsa.rsaep(128, em, pk);
    return alloc.dupe(u8, &ct);
}

// RFC 3394 wrap (encrypt side, mirror of root.zig's unwrap core) — test-only.
fn kwWrap(kek: []const u8, plaintext: []const u8, out: []u8) void {
    const n = plaintext.len / 8;
    var a: [8]u8 = .{ 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };
    @memcpy(out[8..], plaintext);
    const r = out[8..];
    var j: usize = 0;
    while (j < 6) : (j += 1) {
        var i: usize = 0;
        while (i < n) : (i += 1) {
            var block: [16]u8 = undefined;
            @memcpy(block[0..8], &a);
            @memcpy(block[8..16], r[i * 8 ..][0..8]);
            switch (kek.len) {
                16 => aes.Aes128.initEnc(kek[0..16].*).encrypt(&block, &block),
                24 => Aes192.initEnc(kek[0..24].*).encrypt(&block, &block),
                32 => aes.Aes256.initEnc(kek[0..32].*).encrypt(&block, &block),
                else => unreachable,
            }
            const t: u64 = @as(u64, n) * @as(u64, j) + @as(u64, i) + 1;
            @memcpy(&a, block[0..8]);
            var tb: [8]u8 = undefined;
            std.mem.writeInt(u64, &tb, t, .big);
            for (&a, tb) |*x, y| x.* ^= y;
            @memcpy(r[i * 8 ..][0..8], block[8..16]);
        }
    }
    @memcpy(out[0..8], &a);
}

// ════════════════════════════════════════════════════════════════════════════
// fuzz: the `<xenc:EncryptedData>` surface
// ════════════════════════════════════════════════════════════════════════════
//
// `decryptData` parses an attacker-supplied `EncryptedData` element and
// base64-decodes both CipherValues BEFORE the private key is ever applied, and
// on the SAML path (`saml`'s `EncryptedAssertion`) it is reached
// pre-authentication — an unauthenticated peer chooses every byte. Until this
// harness existed the module had no `testing.fuzz` target at all, so
// `scripts/fuzz-sweep.sh`, whose module list is derived from exactly that
// grep, had never covered it once.
//
// The bytes are wrapped in real structure rather than fed raw: an XML-Enc
// document, algorithm URIs off the module's own allow-lists, and base64 text
// of the right length to reach the RSA private operation. Raw entropy dies at
// `xml.parse` and never reaches `readCipherValue`, `unwrapCek`,
// `rsaPkcs1v15Unwrap`, `aesGcmDecrypt` or `aesCbcDecrypt` — the functions the
// finding names. `fuzzKeyPairReaches` (below) is the standing proof that a
// document from this builder really does traverse the whole path.

/// One deterministic 1024-bit test key, generated once and reused: key
/// generation costs far more than the decrypt under test, and `makeKey` is
/// seeded, so caching changes nothing but the budget.
var fuzz_kp_cache: ?rsa.KeyPair = null;

fn fuzzKeyPair() !rsa.KeyPair {
    if (fuzz_kp_cache) |kp| return kp;
    const kp = try makeKey();
    fuzz_kp_cache = kp;
    return kp;
}

const fuzz_content_algs = [_][]const u8{
    xenc_ns ++ "aes128-cbc",
    xenc_ns ++ "aes256-cbc",
    xenc11_ns ++ "aes128-gcm",
    xenc11_ns ++ "aes256-gcm",
    xenc_ns ++ "aes192-cbc", // refused until 2026-10-10 (no AES-192 in std); now the aes192 module
    "urn:not-an-algorithm",
    xenc11_ns ++ "aes192-gcm", // appended, so the corpus seeds' indices above keep their meaning
};

const fuzz_key_algs = [_][]const u8{
    xenc_ns ++ "rsa-oaep-mgf1p",
    xenc11_ns ++ "rsa-oaep",
    xenc_ns ++ "rsa-1_5",
    xenc_ns ++ "kw-aes128",
    xenc_ns ++ "kw-aes256",
    "urn:not-an-algorithm",
    xenc_ns ++ "kw-aes192", // appended (see fuzz_content_algs)
};

const fuzz_digest_algs = [_][]const u8{
    ds_ns ++ "sha1",
    xenc_ns ++ "sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    xenc_ns ++ "sha512",
    "urn:not-a-digest",
};

const fuzz_mgf_algs = [_][]const u8{
    xenc11_ns ++ "mgf1sha1",
    xenc11_ns ++ "mgf1sha256",
    xenc11_ns ++ "mgf1sha384",
    xenc11_ns ++ "mgf1sha512",
    "urn:not-an-mgf",
};

/// The parts of an `EncryptedData` document a hostile IdP controls.
const EncShape = struct {
    content_alg: []const u8,
    key_alg: []const u8,
    /// `<ds:DigestMethod>` / `<x11:MGF>` inside the EncryptedKey's
    /// EncryptionMethod (xenc11 rsa-oaep parameters), when present.
    digest_alg: ?[]const u8 = null,
    mgf_alg: ?[]const u8 = null,
    /// `<xenc:OAEPparams>` text (the OAEP label), when present.
    oaep_params: ?[]const u8 = null,
    /// Text placed inside the EncryptedKey's `<xenc:CipherValue>`.
    key_cipher_text: []const u8,
    /// Text placed inside the EncryptedData's `<xenc:CipherValue>`.
    content_cipher_text: []const u8,
    /// Emit a `<xenc:CipherReference>` instead of a `<xenc:CipherValue>` for
    /// the content (must be refused before any key use).
    cipher_reference: bool = false,
    /// Drop the `<ds:KeyInfo>` subtree entirely.
    omit_key_info: bool = false,
};

fn buildFuzzDoc(alloc: std.mem.Allocator, s: EncShape) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.print(
        alloc,
        "<xenc:EncryptedData xmlns:xenc=\"{s}\" xmlns:ds=\"{s}\" xmlns:x11=\"{s}\" " ++
            "Type=\"http://www.w3.org/2001/04/xmlenc#Element\">",
        .{ xenc_ns, ds_ns, xenc11_ns },
    );
    try out.print(alloc, "<xenc:EncryptionMethod Algorithm=\"{s}\"/>", .{s.content_alg});
    if (!s.omit_key_info) {
        try out.appendSlice(alloc, "<ds:KeyInfo><xenc:EncryptedKey>");
        try out.print(alloc, "<xenc:EncryptionMethod Algorithm=\"{s}\">", .{s.key_alg});
        if (s.digest_alg) |d| try out.print(alloc, "<ds:DigestMethod Algorithm=\"{s}\"/>", .{d});
        if (s.mgf_alg) |m| try out.print(alloc, "<x11:MGF Algorithm=\"{s}\"/>", .{m});
        if (s.oaep_params) |p| try out.print(alloc, "<xenc:OAEPparams>{s}</xenc:OAEPparams>", .{p});
        try out.appendSlice(alloc, "</xenc:EncryptionMethod>");
        try out.print(
            alloc,
            "<xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>",
            .{s.key_cipher_text},
        );
        try out.appendSlice(alloc, "</xenc:EncryptedKey></ds:KeyInfo>");
    }
    if (s.cipher_reference) {
        try out.appendSlice(alloc, "<xenc:CipherData><xenc:CipherReference URI=\"http://evil.example/x\"/></xenc:CipherData>");
    } else {
        try out.print(
            alloc,
            "<xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>",
            .{s.content_cipher_text},
        );
    }
    try out.appendSlice(alloc, "</xenc:EncryptedData>");
    return out.toOwnedSlice(alloc);
}

/// Parse + decrypt one built document. Split out so the reachability test
/// drives exactly what the fuzzer drives.
fn fuzzDecryptDoc(alloc: std.mem.Allocator, doc_src: []const u8, sk: rsa.SecretKey, options: xmlenc.Options) !void {
    var doc = xml.parse(alloc, doc_src, .{ .id_attr_names = &.{"ID"} }) catch {
        FzMark.mark(.unparsed);
        return;
    };
    defer doc.deinit();
    const plain = xmlenc.decryptData(alloc, doc.root, &sk, options) catch {
        FzMark.mark(.refused);
        return;
    };
    alloc.free(plain);
}

const fz = @import("fuzz_test.zig");
const FzMark = fz.Marker(enum { unparsed, refused, genuine_accepted, flipped_refused });

/// The genuine encrypted documents the oracle damages, built once per process
/// (an RSA-OAEP wrap and an AES encryption each) and held in the page
/// allocator: they outlive every test's allocator.
const GenuineDocs = struct {
    gcm: []u8,
    cbc: []u8,
};
var fuzz_genuine: ?GenuineDocs = null;

fn fuzzGenuine() !GenuineDocs {
    if (fuzz_genuine) |g| return g;
    const a = std.heap.page_allocator; // global-alloc-ok: process-lifetime fuzz fixture, outlives testing.allocator's per-test teardown
    const kp = try fuzzKeyPair();
    const cek = @as([32]u8, @splat(0x5A));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    const wrapped_b64 = try b64(a, wrapped);
    const gcm_ct = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    const cbc_ct = try cbcEncrypt(a, aes.Aes256, cek, plaintext_assertion);
    fuzz_genuine = .{
        .gcm = try buildFuzzDoc(a, .{
            .content_alg = xenc11_ns ++ "aes256-gcm",
            .key_alg = xenc_ns ++ "rsa-oaep-mgf1p",
            .key_cipher_text = wrapped_b64,
            .content_cipher_text = try b64(a, gcm_ct),
        }),
        .cbc = try buildFuzzDoc(a, .{
            .content_alg = xenc_ns ++ "aes256-cbc",
            .key_alg = xenc_ns ++ "rsa-oaep-mgf1p",
            .key_cipher_text = wrapped_b64,
            .content_cipher_text = try b64(a, cbc_ct),
        }),
    };
    return fuzz_genuine.?;
}

/// The oracle: a genuine document, untouched, decrypts to exactly the
/// plaintext; the AES-GCM one with 1-3 octets flipped anywhere either fails
/// or (the damage fell on markup nothing reads, or on base64 whitespace and
/// padding) decrypts to exactly the SAME plaintext -- never to another. The
/// CBC document is only run untouched: CBC carries no integrity of its own.
fn fuzzGenuineOracle(a: std.mem.Allocator, sk: rsa.SecretKey, script_bytes: []const u8) !void {
    const g = try fuzzGenuine();
    var c: fuzzseed.Cursor = .{ .bytes = script_bytes };
    const use_gcm = c.byte() & 1 == 0;
    const base = if (use_gcm) g.gcm else g.cbc;
    const doc_src = try a.dupe(u8, base);
    if (use_gcm) {
        for (0..c.ranged(0, 3)) |_| doc_src[@as(usize, c.word()) % doc_src.len] ^= @intCast(c.ranged(1, 255));
    }
    const changed = !std.mem.eql(u8, doc_src, base);

    var doc = xml.parse(a, doc_src, .{ .id_attr_names = &.{"ID"} }) catch {
        if (!changed) return error.GenuineDocumentUnparsed;
        FzMark.mark(.flipped_refused);
        return;
    };
    defer doc.deinit();
    const plain = xmlenc.decryptData(a, doc.root, &sk, .{}) catch {
        if (!changed) return error.GenuineDocumentRefused;
        FzMark.mark(.flipped_refused);
        return;
    };
    defer a.free(plain);
    if (!std.mem.eql(u8, plain, plaintext_assertion)) return error.AlteredCiphertextDecryptedToOtherPlaintext;
    if (changed) fz.fuzz_driver.hit("flipped_benign") else FzMark.mark(.genuine_accepted);
}

/// XML-text-safe alphabet: base64's own characters plus whitespace and a few
/// non-base64 bytes, so the decoder's reject path is exercised too, without
/// `<`/`&` turning every iteration into an `xml.parse` failure.
const fuzzseed = @import("testkit").fuzz;

const b64ish = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \n\t!*.";

fn toB64ish(buf: []u8) void {
    for (buf) |*c| c.* = b64ish[c.* % b64ish.len];
}

/// A 16-octet script prefix, then the payload every text field is built from.
const xmlenc_script_len = 16;
const xmlenc_payload_len = 512;

/// ⛔ This harness had no corpus, so the ordinary test lane ran exactly one
/// round of `in = ""` and every draw returned its minimum. `smith.bytes(&raw)`
/// consumed nothing, `raw_len` was 0, and every knob after it collapsed:
/// `content_alg` and `key_alg` were both index 0, `digest_alg`/`mgf_alg`/
/// `oaep_params` were all null, `cipher_reference` and `omit_key_info` were
/// false, `allow_weak_rsa15` was false and `kek_len` was 16 zero octets. **One
/// document, built the same way for ever** — and the unstructured direction
/// underneath it, the one whose comment says it exists "so the XML framing
/// itself is fuzzed", was handed the EMPTY string. Measured 2026-09-07: 1
/// document, 1 of the 6 content algorithms, 1 of the 6 key algorithms, and 0
/// octets of unstructured XML.
///
/// The knobs now come out of one `smith.slice`: the first 16 octets are a
/// script and the rest is the payload the base64 fields are cut from.
const XmlEncScript = struct {
    content_alg: usize,
    key_alg: usize,
    digest: ?usize,
    mgf: ?usize,
    oaep_params: bool,
    key_text_kind: u32,
    content_text_kind: u32,
    cipher_reference: bool,
    omit_key_info: bool,
    allow_weak_rsa15: bool,
    kek_kind: u32,

    fn read(script_bytes: []const u8) XmlEncScript {
        var c: fuzzseed.Cursor = .{ .bytes = script_bytes };
        return .{
            .content_alg = c.ranged(0, fuzz_content_algs.len - 1),
            .key_alg = c.ranged(0, fuzz_key_algs.len - 1),
            .digest = blk: {
                const b = c.byte();
                break :blk if (b & 1 == 0) null else @as(usize, b % fuzz_digest_algs.len);
            },
            .mgf = blk: {
                const b = c.byte();
                break :blk if (b & 1 == 0) null else @as(usize, b % fuzz_mgf_algs.len);
            },
            .oaep_params = c.byte() & 1 == 1,
            .key_text_kind = c.ranged(0, 3),
            .content_text_kind = c.ranged(0, 2),
            .cipher_reference = c.byte() & 1 == 1,
            .omit_key_info = c.byte() & 1 == 1,
            .allow_weak_rsa15 = c.byte() & 1 == 1,
            .kek_kind = c.ranged(0, 2),
        };
    }
};

const xmlenc_seeds = [_][]const u8{
    fuzzseed.seed(""), // the empty seed: every knob at its minimum, which is exactly what this target ran
    fuzzseed.seed("\x00\x00" ++ strRepeat("\x00", 14)), // the same, spelled out
    fuzzseed.seed("\x00\x00\x01\x01\x01\x00\x00\x01\x01\x01\x00" ++ strRepeat("\x00", 5) ++ "AAAABBBBCCCCDDDD"), // ⭐ digest, MGF and OAEP params all present
    fuzzseed.seed("\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01" ++ strRepeat("\x00", 5) ++ strRepeat("\xaa", 200)), // aes256-cbc + rsa-oaep, a 32-octet KEK
    fuzzseed.seed("\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++ strRepeat("\x00", 5) ++ strRepeat("\x5a", 300)), // ⭐ aes256-gcm, the exact RSA block for the key text
    fuzzseed.seed("\x02\x04\x00\x00\x00\x01\x01\x00\x00\x00\x00" ++ strRepeat("\x00", 5) ++ strRepeat("\x11", 64)), // ⭐ kw-aes256: the symmetric key-wrap arm, not the RSA one
    fuzzseed.seed("\x04\x02\x00\x00\x00\x00\x00\x00\x00\x01\x02" ++ strRepeat("\x00", 5) ++ strRepeat("\x22", 128)), // ⭐ aes192-cbc and rsa-1_5 with `allow_weak_rsa15` set
    fuzzseed.seed("\x05\x05\x00\x00\x00\x03\x02\x00\x00\x00\x00" ++ strRepeat("\x00", 5)), // ⭐ both algorithms unrecognised, both cipher texts empty
    fuzzseed.seed("\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00" ++ strRepeat("\x00", 5) ++ strRepeat("\x33", 32)), // ⭐ `cipher_reference`: a CipherReference instead of a CipherValue
    fuzzseed.seed("\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00" ++ strRepeat("\x00", 5) ++ strRepeat("\x44", 32)), // ⭐ `omit_key_info`: no EncryptedKey at all
    fuzzseed.seed("\x03\x00\x00\x00\x00\x02\x01\x00\x00\x00\x00" ++ strRepeat("\x00", 5) ++ "<EncryptedData>not really</EncryptedData>"), // the b64ish texts, and XML in the payload
    fuzzseed.seed("\x01\x01\x00\x00\x00\x02\x01\x00\x00\x00\x00" ++ strRepeat("\x00", 5) ++ "<?xml version=\"1.0\"?><a><b/></a>"), // ⭐ the unstructured direction gets a real XML document
    fuzzseed.seed("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" ++ strRepeat("\x00", 5) ++ strRepeat("\xff", 512)), // the payload filling the buffer
};

test "fuzz: decryptData never panics on a hostile EncryptedData" {
    try std.testing.fuzz({}, fuzzDecryptDataSmith, .{ .corpus = &xmlenc_seeds });
}

/// Assemble the document and the options one seed describes. Shared with the
/// corpus guard, so the guard measures the documents the harness builds.
fn buildFuzzCase(
    a: std.mem.Allocator,
    seed: []const u8,
    k: usize,
    kek: *[32]u8,
) !struct { []const u8, []const u8, xmlenc.Options } {
    var raw: [xmlenc_payload_len]u8 = @splat(0);
    const payload = if (seed.len > xmlenc_script_len) seed[xmlenc_script_len..] else seed[0..0];
    const raw_len = @min(payload.len, raw.len);
    @memcpy(raw[0..raw_len], payload[0..raw_len]);
    const sc = XmlEncScript.read(if (seed.len < xmlenc_script_len) seed else seed[0..xmlenc_script_len]);

    // The wrapped-CEK text. Length `k` is the only one `rsa.decryptPkcs1v15NoFail`
    // accepts, so give the fuzzer that shape explicitly as well as free rein.
    const key_text: []const u8 = switch (sc.key_text_kind) {
        0 => try b64(a, raw[0..k]), // exact RSA block: reaches the private op
        1 => try b64(a, raw[0..@min(raw_len, 40)]), // AES-KW-ish blob
        2 => blk: {
            const t = try a.dupe(u8, raw[0..raw_len]);
            toB64ish(t);
            break :blk t;
        },
        else => "",
    };

    const content_text: []const u8 = switch (sc.content_text_kind) {
        0 => try b64(a, raw[0..raw_len]),
        1 => blk: {
            const t = try a.dupe(u8, raw[0..raw_len]);
            toB64ish(t);
            break :blk t;
        },
        else => "",
    };

    const shape: EncShape = .{
        .content_alg = fuzz_content_algs[sc.content_alg],
        .key_alg = fuzz_key_algs[sc.key_alg],
        .digest_alg = if (sc.digest) |i| fuzz_digest_algs[i] else null,
        .mgf_alg = if (sc.mgf) |i| fuzz_mgf_algs[i] else null,
        .oaep_params = if (sc.oaep_params) content_text else null,
        .key_cipher_text = key_text,
        .content_cipher_text = content_text,
        .cipher_reference = sc.cipher_reference,
        .omit_key_info = sc.omit_key_info,
    };

    @memcpy(kek[0..@min(raw_len, 32)], raw[0..@min(raw_len, 32)]);
    const kek_len: usize = switch (sc.kek_kind) {
        // kw-aes192 (2026-10-10) takes a 24-octet KEK; every other choice
        // keeps the 16 it always had, so the existing seeds read the same.
        0 => if (std.mem.endsWith(u8, fuzz_key_algs[sc.key_alg], "kw-aes192")) 24 else 16,
        1 => 32,
        else => 0,
    };
    const options: xmlenc.Options = .{
        .allow_weak_rsa15 = sc.allow_weak_rsa15,
        .kek = if (kek_len == 0) null else kek[0..kek_len],
        .max_ciphertext_len = 4 << 20,
    };

    const doc_src = try buildFuzzDoc(a, shape);
    const unstructured = try a.dupe(u8, raw[0..raw_len]);
    return .{ doc_src, unstructured, options };
}

fn fuzzDecryptDataSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecryptData(std.testing.Smith, smith, std.testing.allocator);
}

test "fuzz driver: XMLENC_FUZZ (decrypt: genuine decrypts, flipped fails)" {
    if (fz.driverRequested("XMLENC_FUZZ")) {
        _ = try fuzzKeyPair();
        _ = try fuzzGenuine();
    }
    try fz.fuzz_driver.run(fuzzDecryptData, .{ .prefix = "XMLENC_FUZZ", .name = "decrypt" });
}

test "fuzz harness: 300 seeds of decryptData in every test run, genuine decrypts and flipped fails" {
    try FzMark.reach(fuzzDecryptData, "xmlenc-decrypt", 300);
}

fn fuzzDecryptData(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const kp = try fuzzKeyPair();
    const k = (kp.public_key.n.bits() + 7) / 8; // exact RSA block length

    // ⚠ ONE byte-first draw. See `xmlenc_seeds` for what the eleven knobs
    // after `smith.bytes(&raw)` were worth with no corpus at all.
    var seed_buf: [xmlenc_script_len + xmlenc_payload_len]u8 = undefined;
    const n: usize = smith.slice(&seed_buf);
    var kek: [32]u8 = @splat(0);
    const case = try buildFuzzCase(a, seed_buf[0..n], k, &kek);

    try fuzzDecryptDoc(a, case[0], kp.secret_key, case[2]);

    // Also the unstructured direction, so the XML framing itself is fuzzed and
    // not only the fields inside a fixed template.
    try fuzzDecryptDoc(a, case[1], kp.secret_key, case[2]);

    // And the oracle, on a script read from the same draw (after the fields
    // above, so the seeds' meaning is unchanged).
    try fuzzGenuineOracle(a, kp.secret_key, seed_buf[0..n]);
}

test "corpus: every seed builds a distinct document, and the algorithm spread is pinned" {
    // ⭐ Nothing in this corpus is expected to decrypt — the payloads are not
    // real ciphertexts — so acceptance says nothing at all here. What is
    // pinned is the SPREAD: how many of the six content algorithms and six key
    // algorithms the corpus actually selects, and how many distinct documents
    // it builds. All three were 1 before.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const kp = try fuzzKeyPair();
    const k = (kp.public_key.n.bits() + 7) / 8;

    var content_seen = @as([fuzz_content_algs.len]bool, @splat(false));
    var key_seen = @as([fuzz_key_algs.len]bool, @splat(false));
    var docs: std.ArrayList([]const u8) = .empty;
    var unstructured_octets: usize = 0;
    var with_kek: usize = 0;
    for (xmlenc_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var seed_buf: [xmlenc_script_len + xmlenc_payload_len]u8 = undefined;
        const n: usize = smith.slice(&seed_buf);
        const seed = seed_buf[0..n];
        const sc = XmlEncScript.read(if (n < xmlenc_script_len) seed else seed[0..xmlenc_script_len]);
        content_seen[sc.content_alg] = true;
        key_seen[sc.key_alg] = true;

        var kek: [32]u8 = @splat(0);
        const case = try buildFuzzCase(a, seed, k, &kek);
        if (case[2].kek != null) with_kek += 1;
        unstructured_octets += case[1].len;
        var already = false;
        for (docs.items) |d| {
            if (std.mem.eql(u8, d, case[0])) already = true;
        }
        if (!already) try docs.append(a, case[0]);
    }

    var content_n: usize = 0;
    for (content_seen) |v| {
        if (v) content_n += 1;
    }
    var key_n: usize = 0;
    for (key_seen) |v| {
        if (v) key_n += 1;
    }
    // Measured 2026-09-07. Before: 1 content algorithm, 1 key algorithm, 1
    // document, 0 octets of unstructured XML.
    try std.testing.expectEqual(@as(usize, 6), content_n);
    try std.testing.expectEqual(@as(usize, 5), key_n);
    try std.testing.expectEqual(@as(usize, 12), docs.items.len);
    try std.testing.expectEqual(@as(usize, 1357), unstructured_octets);
    try std.testing.expectEqual(@as(usize, 12), with_kek);
}

test "the xmlenc fuzz harness reaches decryptData's crypto path (reachability)" {
    // The class-B defect this guards against is a harness that cannot reach
    // the code it appears to cover. Two directions, both through the *same*
    // `buildFuzzDoc` the fuzzer uses:
    const a = std.testing.allocator;
    const kp = try fuzzKeyPair();
    const k = (kp.public_key.n.bits() + 7) / 8;

    // 1. A document from the builder decrypts end to end — so the framing is
    //    right all the way through `unwrapCek` and `aesGcmDecrypt`.
    {
        const cek = @as([32]u8, @splat(0x5A));
        const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
        defer a.free(wrapped);
        const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
        defer a.free(content);
        const wrapped_b64 = try b64(a, wrapped);
        defer a.free(wrapped_b64);
        const content_b64 = try b64(a, content);
        defer a.free(content_b64);

        const doc_src = try buildFuzzDoc(a, .{
            .content_alg = xenc11_ns ++ "aes256-gcm",
            .key_alg = xenc_ns ++ "rsa-oaep-mgf1p",
            .key_cipher_text = wrapped_b64,
            .content_cipher_text = content_b64,
        });
        defer a.free(doc_src);
        var doc = try xml.parse(a, doc_src, .{ .id_attr_names = &.{"ID"} });
        defer doc.deinit();
        const plain = try xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
        defer a.free(plain);
        try std.testing.expectEqualStrings(plaintext_assertion, plain);
    }

    // 2. Junk of exactly the RSA block length reaches the private operation
    //    and the v1.5 unpadding: `DecryptionError` is only produced downstream
    //    of `rsaRawPrivate`, never by the structural checks above it.
    {
        var junk: [512]u8 = undefined;
        for (&junk, 0..) |*c, i| c.* = @truncate(i *% 7 +% 3);
        const junk_b64 = try b64(a, junk[0..k]);
        defer a.free(junk_b64);
        const doc_src = try buildFuzzDoc(a, .{
            .content_alg = xenc11_ns ++ "aes256-gcm",
            .key_alg = xenc_ns ++ "rsa-1_5",
            .key_cipher_text = junk_b64,
            .content_cipher_text = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        });
        defer a.free(doc_src);
        var doc = try xml.parse(a, doc_src, .{ .id_attr_names = &.{"ID"} });
        defer doc.deinit();
        try std.testing.expectError(
            error.DecryptionError,
            xmlenc.decryptData(a, doc.root, &kp.secret_key, .{ .allow_weak_rsa15 = true }),
        );
    }

    // 3. And the harness body itself runs to completion on fixed input.
    var smith: std.testing.Smith = .{ .in = &(@as([32]u8, @splat(0x02)) ++ @as([2048]u8, @splat(0x00))) };
    try fuzzDecryptData(std.testing.Smith, &smith, a);
}

// ── CONVENTIONS §2.1 Z1: nothing this module frees may still hold plaintext ──

/// An allocator wrapper that inspects every block handed to `free` and records
/// whether `needle` was still present in it. This is the only way to observe a
/// Z1 heap wipe: after `free` the bytes belong to the allocator again, so the
/// check has to happen at the moment of release.
const FreeScanner = struct {
    child: std.mem.Allocator,
    needle: []const u8,
    /// Set when a block containing `needle` was released without being wiped.
    leaked_plaintext: bool = false,
    /// How many blocks large enough to hold `needle` were released at all —
    /// the positive control that the scanner is looking at something.
    frees_seen: usize = 0,

    fn allocator(self: *FreeScanner) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = remap,
            .free = free,
        } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *FreeScanner = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *FreeScanner = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(m, a, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *FreeScanner = @ptrCast(@alignCast(ctx));
        return self.child.rawRemap(m, a, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *FreeScanner = @ptrCast(@alignCast(ctx));
        if (m.len >= self.needle.len) {
            self.frees_seen += 1;
            if (std.mem.find(u8, m, self.needle) != null) self.leaked_plaintext = true;
        }
        self.child.rawFree(m, a, ra);
    }
};

test "Z1: the CBC plaintext scratch is wiped before it goes back to the allocator" {
    // ReleaseFast ONLY, and the reason is the whole point of the test.
    // `std.mem.Allocator.free` runs `@memset(bytes, undefined)` before it calls
    // the vtable, so in Debug/ReleaseSafe every freed block is already scrubbed
    // to 0xaa and a scanner sees nothing whatever the module does. In
    // ReleaseFast that memset is a no-op — which is precisely the mode where
    // our own `secureZero` is load-bearing, and the mode this repo builds as a
    // CI lane (CONVENTIONS §7.1). A skip here is honest coverage reporting, not
    // a silent pass.
    if (@import("builtin").mode != .fast) return error.SkipZigTest;

    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try cbcEncrypt(a, aes.Aes256, cek, plaintext_assertion);
    defer a.free(content);

    // The needle is a distinctive slice of the recovered assertion body. The
    // CBC path allocates a plaintext-plus-padding scratch buffer, copies the
    // unpadded plaintext into a right-sized block, and frees the scratch — that
    // free is what this scanner watches.
    const needle = "the recovered assertion body";
    var scan = FreeScanner{ .child = a, .needle = needle };
    const sa = scan.allocator();

    const out = try roundTrip(sa, xenc_ns ++ "aes256-cbc", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{});
    try std.testing.expectEqualStrings(plaintext_assertion, out);

    // Positive control first: if the scanner never saw a qualifying free, the
    // assertion below would pass without proving anything.
    try std.testing.expect(scan.frees_seen > 0);
    try std.testing.expect(!scan.leaked_plaintext);

    // The caller's own copy is the caller's to destroy (§2.1 Z2) — do it here
    // so this test does not itself hand the plaintext back unwiped.
    std.crypto.secureZero(u8, out);
    sa.free(out);
}

test "Z1: decryptDataToDocument wipes the plaintext IT frees, not just the ones decryptData does" {
    // Same reasoning and the same ReleaseFast gate as the test above.
    //
    // `decryptDataToDocument` allocates the recovered assertion, parses it, and
    // FREES it itself — it never hands it to the caller, so wiping it is this
    // function's job, not the caller's. The repo-wide zeroization pass that put
    // the wipes inside `decryptData` (and wrote the paragraph on its doc comment
    // saying "every buffer *this* module frees on the way there ... is wiped
    // here") walked past this sibling three lines below it. Measured before the
    // fix: 1 of 12 released blocks still held the whole assertion.
    if (@import("builtin").mode != .fast) return error.SkipZigTest;

    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try cbcEncrypt(a, aes.Aes256, cek, plaintext_assertion);
    defer a.free(content);
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const doc_src = try buildEncryptedData(a, xenc_ns ++ "aes256-cbc", xenc_ns ++ "rsa-oaep-mgf1p", cek_b64, content_b64);
    defer a.free(doc_src);

    var outer = try xml.parse(a, doc_src, .{});
    defer outer.deinit();

    var scan = FreeScanner{ .child = a, .needle = "the recovered assertion body" };
    const sa = scan.allocator();
    var inner = try xmlenc.decryptDataToDocument(sa, outer.root, &kp.secret_key, .{});
    // The returned value holds the assertion until its `deinit` (§2.1 Z2), which
    // wipes the plaintext before the block goes back, so the scan covers it.
    inner.deinit(sa);
    const frees_seen = scan.frees_seen;
    const leaked = scan.leaked_plaintext;

    try std.testing.expect(frees_seen > 0);
    if (leaked) {
        std.debug.print("decryptDataToDocument released a block still holding the recovered assertion\n", .{});
        return error.PlaintextSurvivedFree;
    }
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── sweep 2026-11-13 (XEN) ──────────────────────────────────────────────────

test "decryptData: a CipherValue nested past any native stack is decoded, not a SIGSEGV (sweep XEN-1)" {
    // `xml.Options.max_depth` is the caller's knob and `xml`'s own parser keeps
    // its stack on the heap, so a document parsed with a large limit reaches
    // xmlenc. The base64 text walk used to recurse once per nesting level.
    const a = testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x5C));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);

    const depth = 1_000_000;
    var nested: std.ArrayList(u8) = .empty;
    defer nested.deinit(a);
    for (0..depth) |_| try nested.appendSlice(a, "<x>");
    try nested.appendSlice(a, content_b64);
    for (0..depth) |_| try nested.appendSlice(a, "</x>");

    const doc_src = try buildEncryptedData(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", cek_b64, nested.items);
    defer a.free(doc_src);
    var doc = try xml.parse(a, doc_src, .{ .max_depth = depth + 16 });
    defer doc.deinit();
    const out = try xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
    defer a.free(out);
    try testing.expectEqualStrings(plaintext_assertion, out);
}

test "decryptDataToDocument: the recovered plaintext is parsed under an element cap (sweep XEN-2)" {
    const a = testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x6D));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);

    // 70 000 elements: past the 65 536 default, nowhere near max_ciphertext_len.
    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(a);
    try big.appendSlice(a, "<r>");
    for (0..70_000) |_| try big.appendSlice(a, "<a/>");
    try big.appendSlice(a, "</r>");
    const content = try gcmEncrypt(a, Aes256Gcm, cek, big.items);
    defer a.free(content);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const doc_src = try buildEncryptedData(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", cek_b64, content_b64);
    defer a.free(doc_src);
    var outer = try xml.parse(a, doc_src, .{});
    defer outer.deinit();

    try testing.expectError(error.TooManyElements, xmlenc.decryptDataToDocument(a, outer.root, &kp.secret_key, .{}));
    // The cap is an Option: raised, the same document parses (positive control,
    // so a cap of zero cannot pass the refusal alone).
    var inner = try xmlenc.decryptDataToDocument(a, outer.root, &kp.secret_key, .{ .max_elements = 70_100 });
    defer inner.deinit(a);
    try testing.expectEqual(@as(usize, 70_000), inner.doc.root.children.len);
}

test "decryptDataToDocument: the returned document does not point into freed memory (sweep XEN-3)" {
    // `xml.parse` borrows its input. The plaintext used to be freed on return,
    // so every name and value slice of the returned tree dangled: reading
    // `root.local` of a 280 KB recovered document was a SIGSEGV (the freed block
    // is unmapped); small plaintexts only survived because their block stayed
    // mapped.
    const a = testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x7E));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(a);
    try big.appendSlice(a, "<root-with-a-name>");
    for (0..60_000) |_| try big.appendSlice(a, "<a/>");
    try big.appendSlice(a, "</root-with-a-name>");
    const content = try gcmEncrypt(a, Aes256Gcm, cek, big.items);
    defer a.free(content);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const doc_src = try buildEncryptedData(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", cek_b64, content_b64);
    defer a.free(doc_src);
    var outer = try xml.parse(a, doc_src, .{});
    defer outer.deinit();

    var inner = try xmlenc.decryptDataToDocument(a, outer.root, &kp.secret_key, .{});
    defer inner.deinit(a);
    try testing.expectEqualStrings("root-with-a-name", inner.doc.root.local);
    try testing.expectEqualStrings(big.items, inner.doc.source);
}

// OAEP with SHA-384/512 digest and MGF1-SHA384/512 (all 16 digest x MGF
// pairings). No external vector: keys and ciphertexts are generated in-test
// through `rsa.encryptOaepH`.
fn oaepDoc(a: std.mem.Allocator, digest_uri: []const u8, mgf_uri: []const u8, cek_b64: []const u8, content_b64: []const u8) ![]u8 {
    return a.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}" xmlns:x11="{s}">
        \\  <xenc:EncryptionMethod Algorithm="{s}aes256-gcm"/>
        \\  <ds:KeyInfo>
        \\    <xenc:EncryptedKey>
        \\      <xenc:EncryptionMethod Algorithm="{s}rsa-oaep">
        \\        <ds:DigestMethod Algorithm="{s}"/>
        \\        <x11:MGF Algorithm="{s}"/>
        \\      </xenc:EncryptionMethod>
        \\      <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\    </xenc:EncryptedKey>
        \\  </ds:KeyInfo>
        \\  <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns, xenc11_ns, xenc11_ns, xenc11_ns, digest_uri, mgf_uri, cek_b64, content_b64 });
}

test "round-trip: xenc11 rsa-oaep, every SHA-1/256/384/512 digest x MGF1 pairing" {
    const a = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x384_512);
    var kp: rsa.KeyPair = undefined;
    // 2048 bits: OAEP-SHA-512 needs k >= 2*64+2 (a 1024-bit key is refused, see below).
    try rsa.generate(&kp, prng.random(), 2048, 65537);
    const cek = @as([32]u8, @splat(0x77));
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);

    const digest_uris = [_][]const u8{ ds_ns ++ "sha1", xenc_ns ++ "sha256", "http://www.w3.org/2001/04/xmldsig-more#sha384", xenc_ns ++ "sha512" };
    const mgf_uris = [_][]const u8{ xenc11_ns ++ "mgf1sha1", xenc11_ns ++ "mgf1sha256", xenc11_ns ++ "mgf1sha384", xenc11_ns ++ "mgf1sha512" };
    const types = .{ Sha1, Sha256, Sha384, Sha512 };
    var wrap_buf: [256]u8 = undefined;
    inline for (types, 0..) |D, di| {
        inline for (types, 0..) |M, mi| {
            const wrapped = try rsa.encryptOaepH(kp.public_key, D, M, prng.random(), &cek, "", wrap_buf[0..256]);
            const cek_b64 = try b64(a, wrapped);
            defer a.free(cek_b64);
            const doc_src = try oaepDoc(a, digest_uris[di], mgf_uris[mi], cek_b64, content_b64);
            defer a.free(doc_src);
            var doc = try xml.parse(a, doc_src, .{});
            defer doc.deinit();
            const out = try xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
            defer a.free(out);
            try std.testing.expectEqualStrings(plaintext_assertion, out);

            // Teeth: a wrapped key made for a different (digest, MGF) pairing
            // must not decrypt under this document's declaration.
            const other_d = (di + 1) % 4;
            const doc2 = try oaepDoc(a, digest_uris[other_d], mgf_uris[mi], cek_b64, content_b64);
            defer a.free(doc2);
            var d2 = try xml.parse(a, doc2, .{});
            defer d2.deinit();
            try std.testing.expectError(error.DecryptionError, xmlenc.decryptData(a, d2.root, &kp.secret_key, .{}));
        }
    }
}

test "teeth: OAEP-SHA-512 on a 1024-bit key (k < 2*hLen+2) -> DecryptionError, no panic" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x78));
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    // Any 128-byte block: the size precondition fires before the RSA operation.
    const cek_b64 = try b64(a, &@as([128]u8, @splat(1)));
    defer a.free(cek_b64);
    const doc_src = try oaepDoc(a, xenc_ns ++ "sha512", xenc11_ns ++ "mgf1sha512", cek_b64, content_b64);
    defer a.free(doc_src);
    var doc = try xml.parse(a, doc_src, .{});
    defer doc.deinit();
    try std.testing.expectError(error.DecryptionError, xmlenc.decryptData(a, doc.root, &kp.secret_key, .{}));
}

// ════════════════════════════════════════════════════════════════════════════
// whole-module mutation 2026-11-17: refusals and exact boundaries that the
// earlier suites left unobserved (see SPEC.md "Audit 2026-11-17")
// ════════════════════════════════════════════════════════════════════════════

/// Replace every occurrence of each `from` by its `to`, in order. Owned result.
fn rewrite(a: std.mem.Allocator, src: []const u8, pairs: []const [2][]const u8) ![]u8 {
    var cur = try a.dupe(u8, src);
    for (pairs) |p| {
        const next = try std.mem.replaceOwned(u8, a, cur, p[0], p[1]);
        a.free(cur);
        cur = next;
    }
    return cur;
}

/// Insert a rotating run of XML whitespace (space, tab, CR, LF) every three
/// characters, and at both ends. Owned result.
fn sprinkle(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const ws = [_][]const u8{ " ", "\t", "\r", "\n", " \t\r\n" };
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.appendSlice(a, "\n  ");
    var i: usize = 0;
    var k: usize = 0;
    while (i < s.len) : (i += 3) {
        try out.appendSlice(a, s[i..@min(i + 3, s.len)]);
        try out.appendSlice(a, ws[k % ws.len]);
        k += 1;
    }
    try out.appendSlice(a, "\t\r\n");
    return out.toOwnedSlice(a);
}

/// A genuine OAEP-mgf1p + AES-256-GCM EncryptedData for `plaintext_assertion`.
fn genuineDoc(a: std.mem.Allocator, kp: rsa.KeyPair) ![]u8 {
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    return buildEncryptedData(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", cek_b64, content_b64);
}

test "decryptData refuses a root of another name or namespace and an EncryptedKey of another namespace" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const good = try genuineDoc(a, kp);
    defer a.free(good);
    {
        var doc = try xml.parse(a, good, .{});
        defer doc.deinit();
        const out = try xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
        defer a.free(out);
        try std.testing.expectEqualStrings(plaintext_assertion, out);
    }
    const cases = [_][]const [2][]const u8{
        &.{.{ "xenc:EncryptedData", "xenc:Other" }},
        &.{ .{ "<xenc:EncryptedData ", "<ev:EncryptedData xmlns:ev=\"urn:evil\" " }, .{ "</xenc:EncryptedData>", "</ev:EncryptedData>" } },
        &.{ .{ "<xenc:EncryptedKey>", "<ev:EncryptedKey xmlns:ev=\"urn:evil\">" }, .{ "</xenc:EncryptedKey>", "</ev:EncryptedKey>" } },
        &.{ .{ "<ds:KeyInfo>", "<ev:KeyInfo xmlns:ev=\"urn:evil\">" }, .{ "</ds:KeyInfo>", "</ev:KeyInfo>" } },
    };
    for (cases) |pairs| {
        const bad = try rewrite(a, good, pairs);
        defer a.free(bad);
        var doc = try xml.parse(a, bad, .{});
        defer doc.deinit();
        try std.testing.expectError(error.MalformedStructure, xmlenc.decryptData(a, doc.root, &kp.secret_key, .{}));
    }
}

test "decryptAssertion refuses a wrapper that is not an EncryptedAssertion" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const good = try genuineDoc(a, kp);
    defer a.free(good);
    const saml = "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"";
    const right = try std.fmt.allocPrint(a, "<saml:EncryptedAssertion {s}>{s}</saml:EncryptedAssertion>", .{ saml, good });
    defer a.free(right);
    const wrong = try std.fmt.allocPrint(a, "<saml:Assertion {s}>{s}</saml:Assertion>", .{ saml, good });
    defer a.free(wrong);
    {
        var doc = try xml.parse(a, right, .{});
        defer doc.deinit();
        const out = try xmlenc.decryptAssertion(a, doc.root, &kp.secret_key, .{});
        defer a.free(out);
        try std.testing.expectEqualStrings(plaintext_assertion, out);
    }
    var doc = try xml.parse(a, wrong, .{});
    defer doc.deinit();
    try std.testing.expectError(error.MalformedStructure, xmlenc.decryptAssertion(a, doc.root, &kp.secret_key, .{}));
}

test "the content ciphertext cap and the EncryptedKey cap are exact" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const alg_c = xenc11_ns ++ "aes256-gcm";
    const alg_k = xenc_ns ++ "rsa-oaep-mgf1p";

    // Exactly as many octets as the cap: accepted. One more than the cap: refused.
    const out = try roundTrip(a, alg_c, alg_k, wrapped, content, kp.secret_key, .{ .max_ciphertext_len = content.len });
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
    try std.testing.expectError(error.CiphertextTooLarge, roundTrip(a, alg_c, alg_k, wrapped, content, kp.secret_key, .{ .max_ciphertext_len = content.len - 1 }));

    // The EncryptedKey blob: 1024 octets reach the RSA length check, 1025 do not.
    const k1024: [1024]u8 = @splat(0x11);
    const k1025: [1025]u8 = @splat(0x11);
    try std.testing.expectError(error.DecryptionError, roundTrip(a, alg_c, alg_k, &k1024, content, kp.secret_key, .{}));
    try std.testing.expectError(error.CiphertextTooLarge, roundTrip(a, alg_c, alg_k, &k1025, content, kp.secret_key, .{}));
}

test "the character cap is cap = ceil(max/3)*4 + 4: past it CiphertextTooLarge, below it the base64 length decides" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const Case = struct { max: usize, text: []const u8, want: anyerror };
    const cases = [_]Case{
        // cap = 8: five characters are not a base64 length, nine are past the cap.
        .{ .max = 3, .text = "AAAAA", .want = error.MalformedStructure },
        .{ .max = 3, .text = "AAAAAAAAA", .want = error.CiphertextTooLarge },
        // cap = 12 (4 octets round UP to two groups): nine characters are within it.
        .{ .max = 4, .text = "AAAAAAAAA", .want = error.MalformedStructure },
    };
    for (cases) |c| {
        const src = try buildEncryptedData(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", "AAAA", c.text);
        defer a.free(src);
        var doc = try xml.parse(a, src, .{});
        defer doc.deinit();
        try std.testing.expectError(c.want, xmlenc.decryptData(a, doc.root, &kp.secret_key, .{ .max_ciphertext_len = c.max }));
    }
}

test "every XML whitespace octet inside a CipherValue is skipped" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const cek_b64 = try b64(a, wrapped);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const cek_ws = try sprinkle(a, cek_b64);
    defer a.free(cek_ws);
    const content_ws = try sprinkle(a, content_b64);
    defer a.free(content_ws);
    const src = try buildEncryptedData(a, xenc11_ns ++ "aes256-gcm", xenc_ns ++ "rsa-oaep-mgf1p", cek_ws, content_ws);
    defer a.free(src);
    var doc = try xml.parse(a, src, .{});
    defer doc.deinit();
    const out = try xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

test "AES-GCM content: an empty plaintext decrypts, a 27-octet blob is refused" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const empty = try gcmEncrypt(a, Aes256Gcm, cek, "");
    defer a.free(empty);
    try std.testing.expectEqual(@as(usize, 28), empty.len);
    const alg_c = xenc11_ns ++ "aes256-gcm";
    const alg_k = xenc_ns ++ "rsa-oaep-mgf1p";
    const out = try roundTrip(a, alg_c, alg_k, wrapped, empty, kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqual(@as(usize, 0), out.len);
    const short: [27]u8 = @splat(7);
    try std.testing.expectError(error.DecryptionError, roundTrip(a, alg_c, alg_k, wrapped, &short, kp.secret_key, .{}));
}

test "AES-CBC content: a one-block ciphertext (IV plus 16 octets) decrypts" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    const wrapped = try oaepWrapCek(a, Sha1, kp.public_key, &cek);
    defer a.free(wrapped);
    const content = try cbcEncrypt(a, aes.Aes256, cek, "short");
    defer a.free(content);
    try std.testing.expectEqual(@as(usize, 32), content.len);
    const out = try roundTrip(a, xenc_ns ++ "aes256-cbc", xenc_ns ++ "rsa-oaep-mgf1p", wrapped, content, kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings("short", out);
}

test "key wrap: kw-aes128 round-trips and every kw algorithm refuses a KEK of another length" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const kek16 = @as([16]u8, @splat(0x5A));
    const cek16 = @as([16]u8, @splat(0x99));
    var w24: [24]u8 = undefined;
    kwWrap(&kek16, &cek16, &w24);
    const content = try gcmEncrypt(a, Aes128Gcm, cek16, plaintext_assertion);
    defer a.free(content);
    const out = try roundTrip(a, xenc11_ns ++ "aes128-gcm", xenc_ns ++ "kw-aes128", &w24, content, kp.secret_key, .{ .kek = &kek16 });
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);

    const k24: [24]u8 = @splat(0x5A);
    const k32: [32]u8 = @splat(0x5A);
    const blob: [40]u8 = @splat(0);
    const Case = struct { alg: []const u8, kek: []const u8 };
    const cases = [_]Case{
        .{ .alg = "kw-aes128", .kek = &k24 },
        .{ .alg = "kw-aes128", .kek = &k32 },
        .{ .alg = "kw-aes192", .kek = &kek16 },
        .{ .alg = "kw-aes192", .kek = &k32 },
        .{ .alg = "kw-aes256", .kek = &kek16 },
        .{ .alg = "kw-aes256", .kek = &k24 },
    };
    for (cases) |c| {
        const alg = try std.fmt.allocPrint(a, "{s}{s}", .{ xenc_ns, c.alg });
        defer a.free(alg);
        try std.testing.expectError(error.UnsupportedAlgorithm, roundTrip(a, xenc11_ns ++ "aes256-gcm", alg, &blob, content, kp.secret_key, .{ .kek = c.kek }));
    }
}

test "xenc11 rsa-oaep without DigestMethod and MGF means a SHA-256 digest with MGF1-SHA1" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const cek = @as([32]u8, @splat(0x3B));
    var prng = std.Random.DefaultPrng.init(0x0DEF_A017);
    var ct_buf: [rsa.max_modulus_len]u8 = undefined;
    const ct = try rsa.encryptOaepH(kp.public_key, Sha256, Sha1, prng.random(), &cek, "", &ct_buf);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const out = try roundTrip(a, xenc11_ns ++ "aes256-gcm", xenc11_ns ++ "rsa-oaep", ct, content, kp.secret_key, .{});
    defer a.free(out);
    try std.testing.expectEqualStrings(plaintext_assertion, out);
}

fn labelDoc(a: std.mem.Allocator, label_text: []const u8, cek_b64: []const u8, content_b64: []const u8) ![]u8 {
    return a.print(
        \\<xenc:EncryptedData xmlns:xenc="{s}" xmlns:ds="{s}">
        \\  <xenc:EncryptionMethod Algorithm="{s}aes256-gcm"/>
        \\  <ds:KeyInfo>
        \\    <xenc:EncryptedKey>
        \\      <xenc:EncryptionMethod Algorithm="{s}rsa-oaep-mgf1p"><xenc:OAEPparams>{s}</xenc:OAEPparams></xenc:EncryptionMethod>
        \\      <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\    </xenc:EncryptedKey>
        \\  </ds:KeyInfo>
        \\  <xenc:CipherData><xenc:CipherValue>{s}</xenc:CipherValue></xenc:CipherData>
        \\</xenc:EncryptedData>
    , .{ xenc_ns, ds_ns, xenc11_ns, xenc_ns, label_text, cek_b64, content_b64 });
}

/// Encrypt under `label`, publish `label_text` as the OAEPparams, decrypt.
fn labelRoundTrip(a: std.mem.Allocator, kp: rsa.KeyPair, label: []const u8, label_text: []const u8) ![]u8 {
    const cek = @as([32]u8, @splat(0x3B));
    var prng = std.Random.DefaultPrng.init(0x1ABE1);
    var ct_buf: [rsa.max_modulus_len]u8 = undefined;
    const ct = try rsa.encryptOaepH(kp.public_key, Sha1, Sha1, prng.random(), &cek, label, &ct_buf);
    const content = try gcmEncrypt(a, Aes256Gcm, cek, plaintext_assertion);
    defer a.free(content);
    const cek_b64 = try b64(a, ct);
    defer a.free(cek_b64);
    const content_b64 = try b64(a, content);
    defer a.free(content_b64);
    const src = try labelDoc(a, label_text, cek_b64, content_b64);
    defer a.free(src);
    var doc = try xml.parse(a, src, .{});
    defer doc.deinit();
    return xmlenc.decryptData(a, doc.root, &kp.secret_key, .{});
}

test "rsa-oaep-mgf1p: OAEPparams is the OAEP label, decoded from base64 with any XML whitespace, up to 256 octets" {
    const a = std.testing.allocator;
    const kp = try makeKey();

    const one = try labelRoundTrip(a, kp, "L", "TA==");
    defer a.free(one);
    try std.testing.expectEqualStrings(plaintext_assertion, one);
    // A different published label is a different key transport.
    try std.testing.expectError(error.DecryptionError, labelRoundTrip(a, kp, "L", "TQ=="));

    // Whitespace of every kind inside the label text.
    const ws = try labelRoundTrip(a, kp, "label", " bGFi\tZW\r\nw =");
    defer a.free(ws);
    try std.testing.expectEqualStrings(plaintext_assertion, ws);

    // Labels up to the 256-octet decode buffer pass (the text is gathered
    // from the text nodes, not through `textContent`, whose list growth in a
    // fixed buffer refused 128 octets); 257 are refused, never overrun.
    const l64: [64]u8 = @splat(0x4C);
    const l200: [200]u8 = @splat(0x4D);
    const l256: [256]u8 = @splat(0x4C);
    const l257: [257]u8 = @splat(0x4C);
    inline for (.{ &l64, &l200, &l256 }) |l| {
        const t = try b64(a, l);
        defer a.free(t);
        const got = try labelRoundTrip(a, kp, l, t);
        defer a.free(got);
        try std.testing.expectEqualStrings(plaintext_assertion, got);
    }
    const t257 = try b64(a, &l257);
    defer a.free(t257);
    try std.testing.expectError(error.MalformedStructure, labelRoundTrip(a, kp, &l257, t257));
    // A long label split over whitespace lines decodes the same.
    const t256 = try b64(a, &l256);
    defer a.free(t256);
    const split = try std.mem.concat(a, u8, &.{ t256[0..100], "\n  ", t256[100..200], "\r\n\t", t256[200..] });
    defer a.free(split);
    const got_split = try labelRoundTrip(a, kp, &l256, split);
    defer a.free(got_split);
    try std.testing.expectEqualStrings(plaintext_assertion, got_split);
}

test "decryptDataToDocument: the recovered tree indexes ID attributes" {
    const a = std.testing.allocator;
    const kp = try makeKey();
    const src = try genuineDoc(a, kp);
    defer a.free(src);
    var outer = try xml.parse(a, src, .{});
    defer outer.deinit();
    var inner = try xmlenc.decryptDataToDocument(a, outer.root, &kp.secret_key, .{});
    defer inner.deinit(a);
    try std.testing.expect(inner.doc.getElementById("_a1b2") != null);
}

test "encryptData: every content algorithm and key delivery round-trips through decryptData" {
    const alloc = std.testing.allocator;
    const kp = try makeKey();
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3c)));
    const random = prng.random();
    const kek16: [16]u8 = @splat(0x11);
    const kek24: [24]u8 = @splat(0x22);
    const kek32: [32]u8 = @splat(0x33);
    const keys = [_]xmlenc.EncryptKey{
        .{ .rsa_oaep = .{ .key = kp.public_key } },
        .{ .rsa_oaep = .{ .key = kp.public_key, .digest = .sha1, .mgf = .sha1 } },
        .{ .rsa_oaep = .{ .key = kp.public_key, .digest = .sha256, .mgf = .sha1 } },
        .{ .aes_kw = &kek16 },
        .{ .aes_kw = &kek24 },
        .{ .aes_kw = &kek32 },
    };
    const lens = [_]usize{ 0, 1, 15, 16, 17, 255 };
    for (std.enums.values(xmlenc.ContentEnc)) |content| {
        for (keys) |key| {
            for (lens) |n| {
                var msg: [255]u8 = undefined;
                for (msg[0..n], 0..) |*b, i| b.* = @intCast((i * 7 + n) & 0xff);
                const xml_text = try xmlenc.encryptData(alloc, msg[0..n], key, random, .{ .content = content });
                defer alloc.free(xml_text);
                var doc = try xml.parse(alloc, xml_text, .{});
                defer doc.deinit();
                const kek: ?[]const u8 = switch (key) {
                    .aes_kw => |k| k,
                    else => null,
                };
                const plain = try xmlenc.decryptData(alloc, doc.root, &kp.secret_key, .{ .kek = kek });
                defer alloc.free(plain);
                try std.testing.expectEqualSlices(u8, msg[0..n], plain);
            }
        }
    }
}

test "encryptData: fresh key and IV per call; a wrong KEK and a flipped ciphertext byte fail closed" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3d)));
    const random = prng.random();
    const kek: [16]u8 = @splat(0x44);
    const a = try xmlenc.encryptData(alloc, "same message", .{ .aes_kw = &kek }, random, .{});
    defer alloc.free(a);
    const b = try xmlenc.encryptData(alloc, "same message", .{ .aes_kw = &kek }, random, .{});
    defer alloc.free(b);
    try std.testing.expect(!std.mem.eql(u8, a, b));
    const kp = try makeKey();
    var doc = try xml.parse(alloc, a, .{});
    defer doc.deinit();
    const wrong: [16]u8 = @splat(0x45);
    try std.testing.expectError(error.DecryptionError, xmlenc.decryptData(alloc, doc.root, &kp.secret_key, .{ .kek = &wrong }));
    try std.testing.expectError(error.UnsupportedAlgorithm, xmlenc.encryptData(alloc, "x", .{ .aes_kw = "short" }, random, .{}));
}

// ── ECDH-ES (XML Encryption 1.1 §5.6.4) ─────────────────────────────────────────────────────────────────────────

fn ecKeyPair(comptime curve: xmlenc.EcCurve, fill: u8) !struct { sk: xmlenc.EcPrivateKey, pk: xmlenc.EcPublicKey } {
    const jwe = @import("jwe");
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(fill)));
    var pair: jwe.ecdhes.EphemeralKeyPair = undefined;
    jwe.ecdhes.generateEphemeral(&pair, curve, .{ .fixed_for_test = prng.random() });
    return .{ .sk = pair.private, .pk = pair.public };
}

test "ECDH-ES: encryptData round-trips through decryptData on every curve, wrap size, KDF digest and content" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x51)));
    const random = prng.random();
    const msg = "<a:Doc xmlns:a=\"urn:x\">ecdh round trip</a:Doc>";
    inline for (.{ xmlenc.EcCurve.p256, xmlenc.EcCurve.p384, xmlenc.EcCurve.p521 }, 0..) |curve, ci| {
        const kp = try ecKeyPair(curve, 0x60 + @as(u8, @intCast(ci)));
        for ([_]u16{ 128, 192, 256 }) |wrap| {
            for (std.enums.values(xmlenc.OaepDigest)) |digest| {
                for ([_]xmlenc.ContentEnc{ .aes128_cbc, .aes256_gcm }) |content| {
                    const xml_text = try xmlenc.encryptData(alloc, msg, .{ .ecdh_es = .{
                        .recipient = kp.pk,
                        .wrap_bits = wrap,
                        .digest = digest,
                        .party_u_info = "alice",
                        .party_v_info = if (ci == 1) "" else "bob",
                    } }, random, .{ .content = content });
                    defer alloc.free(xml_text);
                    var doc = try xml.parse(alloc, xml_text, .{});
                    defer doc.deinit();
                    const plain = try xmlenc.decryptData(alloc, doc.root, &(try makeKey()).secret_key, .{ .ec_private_key = &kp.sk });
                    defer alloc.free(plain);
                    try std.testing.expectEqualStrings(msg, plain);
                }
            }
        }
    }
}

test "ECDH-ES: the writer's document names the method, the KDF parameters and the ephemeral key" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x52)));
    const kp = try ecKeyPair(.p256, 0x70);
    const xml_text = try xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk, .wrap_bits = 128, .party_u_info = "AB", .recipient_key_name = "rcpt-1" } }, prng.random(), .{});
    defer alloc.free(xml_text);
    const must = [_][]const u8{
        "Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"",
        "Algorithm=\"http://www.w3.org/2009/xmlenc11#ECDH-ES\"",
        "Algorithm=\"http://www.w3.org/2009/xmlenc11#ConcatKDF\"",
        "PartyUInfo=\"004142\"",
        "PartyVInfo=\"00\"",
        "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>",
        "<dsig11:NamedCurve URI=\"urn:oid:1.2.840.10045.3.1.7\"/>",
        "<xenc:RecipientKeyInfo><ds:KeyName>rcpt-1</ds:KeyName></xenc:RecipientKeyInfo>",
    };
    for (must) |m| try std.testing.expect(std.mem.indexOf(u8, xml_text, m) != null);
    // AlgorithmID defaults to the kw-aes128 URI in hex, behind the padding-bits octet.
    var id_hex: [2 * 100]u8 = undefined;
    const want_id = try std.fmt.bufPrint(&id_hex, "AlgorithmID=\"00{x}\"", .{"http://www.w3.org/2001/04/xmlenc#kw-aes128"});
    try std.testing.expect(std.mem.indexOf(u8, xml_text, want_id) != null);
    // A fresh ephemeral key per message.
    const again = try xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk, .wrap_bits = 128, .party_u_info = "AB" } }, prng.random(), .{});
    defer alloc.free(again);
    try std.testing.expect(!std.mem.eql(u8, xml_text, again));
}

test "ECDH-ES: wrong recipient key, other curve, no key, off-curve originator point and bad parameters fail closed" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x53)));
    const random = prng.random();
    const rsa_sk = (try makeKey()).secret_key;
    const kp = try ecKeyPair(.p256, 0x71);
    const other = try ecKeyPair(.p256, 0x72);
    const p384 = try ecKeyPair(.p384, 0x73);
    const xml_text = try xmlenc.encryptData(alloc, "secret", .{ .ecdh_es = .{ .recipient = kp.pk } }, random, .{});
    defer alloc.free(xml_text);
    var doc = try xml.parse(alloc, xml_text, .{});
    defer doc.deinit();

    const plain = try xmlenc.decryptData(alloc, doc.root, &rsa_sk, .{ .ec_private_key = &kp.sk });
    alloc.free(plain);
    try std.testing.expectError(error.DecryptionError, xmlenc.decryptData(alloc, doc.root, &rsa_sk, .{ .ec_private_key = &other.sk }));
    try std.testing.expectError(error.DecryptionError, xmlenc.decryptData(alloc, doc.root, &rsa_sk, .{ .ec_private_key = &p384.sk }));
    try std.testing.expectError(error.KekNotProvided, xmlenc.decryptData(alloc, doc.root, &rsa_sk, .{}));
    // A symmetric KEK does not stand in for the agreement.
    const kek: [32]u8 = @splat(1);
    try std.testing.expectError(error.KekNotProvided, xmlenc.decryptData(alloc, doc.root, &rsa_sk, .{ .kek = &kek }));

    // Edits of the document: each must be refused with the matching error.
    const Edit = struct { from: []const u8, to: []const u8, err: anyerror };
    const edits = [_]Edit{
        .{ .from = "xmlenc11#ECDH-ES", .to = "xmlenc11#ECDH-XX", .err = error.UnsupportedAlgorithm },
        .{ .from = "xmlenc11#ConcatKDF", .to = "xmlenc11#PBKDF2", .err = error.UnsupportedAlgorithm },
        .{ .from = "urn:oid:1.2.840.10045.3.1.7", .to = "urn:oid:1.3.132.0.10", .err = error.UnsupportedAlgorithm },
        .{ .from = "xmlenc#sha256\"/></xenc11:ConcatKDFParams>", .to = "xmlenc#ripemd160\"/></xenc11:ConcatKDFParams>", .err = error.UnsupportedAlgorithm },
        .{ .from = "PartyUInfo=\"00\"", .to = "PartyUInfo=\"0300\"", .err = error.UnsupportedAlgorithm }, // padding bits: not whole octets
        .{ .from = "PartyUInfo=\"00\"", .to = "PartyUInfo=\"0\"", .err = error.MalformedStructure },
        .{ .from = "PartyUInfo=\"00\"", .to = "PartyUInfo=\"zz\"", .err = error.MalformedStructure },
    };
    for (edits) |e| {
        const at = std.mem.indexOf(u8, xml_text, e.from) orelse return error.EditNotFound;
        const edited = try std.mem.concat(alloc, u8, &.{ xml_text[0..at], e.to, xml_text[at + e.from.len ..] });
        defer alloc.free(edited);
        var d2 = try xml.parse(alloc, edited, .{});
        defer d2.deinit();
        try std.testing.expectError(@as(anyerror, e.err), @as(anyerror!void, if (xmlenc.decryptData(alloc, d2.root, &rsa_sk, .{ .ec_private_key = &kp.sk })) |p| alloc.free(p) else |err| err));
    }

    // An originator point that is not on the curve: the last byte of the point flipped.
    const key_at = std.mem.indexOf(u8, xml_text, "<dsig11:PublicKey>").? + "<dsig11:PublicKey>".len;
    const end = std.mem.indexOfPos(u8, xml_text, key_at, "</dsig11:PublicKey>").?;
    var point: [65]u8 = undefined;
    try std.base64.standard.Decoder.decode(&point, xml_text[key_at..end]);
    point[64] ^= 1;
    var point_b64: [std.base64.standard.Encoder.calcSize(65)]u8 = undefined;
    const bad_point = std.base64.standard.Encoder.encode(&point_b64, &point);
    const bad_doc = try std.mem.concat(alloc, u8, &.{ xml_text[0..key_at], bad_point, xml_text[end..] });
    defer alloc.free(bad_doc);
    var d3 = try xml.parse(alloc, bad_doc, .{});
    defer d3.deinit();
    try std.testing.expectError(error.DecryptionError, xmlenc.decryptData(alloc, d3.root, &rsa_sk, .{ .ec_private_key = &kp.sk }));

    // Writer-side refusals: an empty OtherInfo (xmlsec1 refuses it), an unknown wrap size, X25519.
    try std.testing.expectError(error.UnsupportedAlgorithm, xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk, .algorithm_id = "" } }, random, .{}));
    try std.testing.expectError(error.UnsupportedAlgorithm, xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk, .wrap_bits = 100 } }, random, .{}));
    try std.testing.expectError(error.UnsupportedAlgorithm, xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk, .recipient_key_name = "a<b" } }, random, .{}));
    const x = xmlenc.EcPublicKey{ .x25519 = @splat(9) };
    try std.testing.expectError(error.UnsupportedAlgorithm, xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = x } }, random, .{}));
}

test "mutation 2026-11-25: RSA-OAEP with SHA-256 and MGF1-SHA-1 names both; ECDH-ES parameters up to 128 octets; the originator point is checked" {
    const alloc = std.testing.allocator;
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x5a)));
    const random = prng.random();
    const rsa_kp = try makeKey();
    const rsa_sk = rsa_kp.secret_key;
    // digest SHA-256 with MGF1-SHA-1 is not the short "rsa-oaep-mgf1p" form
    const oaep = try xmlenc.encryptData(alloc, "m", .{ .rsa_oaep = .{ .key = rsa_kp.public_key, .digest = .sha256, .mgf = .sha1 } }, random, .{});
    defer alloc.free(oaep);
    try std.testing.expect(std.mem.find(u8, oaep, "xmlenc11#mgf1sha1") != null);
    try std.testing.expect(std.mem.find(u8, oaep, "xmlenc#sha256") != null);
    var odoc = try xml.parse(alloc, oaep, .{});
    defer odoc.deinit();
    alloc.free(try xmlenc.decryptData(alloc, odoc.root, &rsa_sk, .{}));
    // and digest SHA-1 with MGF1-SHA-256 neither
    const oaep2 = try xmlenc.encryptData(alloc, "m", .{ .rsa_oaep = .{ .key = rsa_kp.public_key, .digest = .sha1, .mgf = .sha256 } }, random, .{});
    defer alloc.free(oaep2);
    try std.testing.expect(std.mem.find(u8, oaep2, "xmlenc11#mgf1sha256") != null);
    var odoc2 = try xml.parse(alloc, oaep2, .{});
    defer odoc2.deinit();
    alloc.free(try xmlenc.decryptData(alloc, odoc2.root, &rsa_sk, .{}));

    // parameters of exactly 128 octets are accepted (and read back), 129 are not
    const kp = try ecKeyPair(.p256, 0x74);
    const p128: [128]u8 = @splat('p');
    const p129: [129]u8 = @splat('p');
    const Set = struct { id: ?[]const u8 = null, u: []const u8 = "", v: []const u8 = "" };
    const ok = [_]Set{ .{ .id = &p128 }, .{ .u = &p128 }, .{ .v = &p128 } };
    for (ok) |p| {
        const t = try xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk, .algorithm_id = p.id, .party_u_info = p.u, .party_v_info = p.v } }, random, .{});
        defer alloc.free(t);
        var d = try xml.parse(alloc, t, .{});
        defer d.deinit();
        alloc.free(try xmlenc.decryptData(alloc, d.root, &rsa_sk, .{ .ec_private_key = &kp.sk }));
    }
    const bad = [_]Set{ .{ .id = &p129 }, .{ .u = &p129 }, .{ .v = &p129 } };
    for (bad) |p| try std.testing.expectError(error.UnsupportedAlgorithm, xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk, .algorithm_id = p.id, .party_u_info = p.u, .party_v_info = p.v } }, random, .{}));

    // the originator point: first octet 0x04 and exactly 1 + 2 * width octets
    const t = try xmlenc.encryptData(alloc, "x", .{ .ecdh_es = .{ .recipient = kp.pk } }, random, .{});
    defer alloc.free(t);
    const open_tag = "<dsig11:PublicKey>";
    const at = (std.mem.find(u8, t, open_tag) orelse return error.EditNotFound) + open_tag.len;
    const end = std.mem.findPos(u8, t, at, "</dsig11:PublicKey>") orelse return error.EditNotFound;
    var raw: [66]u8 = undefined;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(t[at..end]);
    try std.base64.standard.Decoder.decode(raw[0..n], t[at..end]);
    for ([_]u8{ 0, 1 }) |variant| {
        var pt: [66]u8 = raw;
        var len = n;
        if (variant == 0) pt[0] = 0x03 else {
            pt[len] = 0;
            len += 1;
        }
        var enc: [96]u8 = undefined;
        const text = std.base64.standard.Encoder.encode(&enc, pt[0..len]);
        const edited = try std.mem.concat(alloc, u8, &.{ t[0..at], text, t[end..] });
        defer alloc.free(edited);
        var d = try xml.parse(alloc, edited, .{});
        defer d.deinit();
        try std.testing.expectError(error.MalformedStructure, xmlenc.decryptData(alloc, d.root, &rsa_sk, .{ .ec_private_key = &kp.sk }));
    }
}
