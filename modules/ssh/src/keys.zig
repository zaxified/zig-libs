// SPDX-License-Identifier: MIT

//! Public keys as values: the wire blob → typed key layer that `known_hosts`,
//! `authorized_keys`, fingerprints and certificates all hang on (Go's
//! `ssh.ParsePublicKey` / `ParseAuthorizedKey` / `MarshalAuthorizedKey` /
//! `FingerprintSHA256` / `FingerprintLegacyMD5`).
//!
//! Before this file a key existed only as the raw bytes of `HostKeyInfo.key_blob`
//! or the `publickey` request, and every caller re-parsed it by hand.
//!
//! Formats:
//!   - wire blob — RFC 4253 §6.6 (`ssh-rsa`), RFC 8709 §4 (`ssh-ed25519`),
//!     RFC 5656 §3.1 (`ecdsa-sha2-nistp256/384/521`),
//!     draft-miller-sshm-mldsa44-ed25519-composite-sigs-00 as OpenSSH
//!     implements it (`ssh-mldsa44-ed25519`, see `mldsa_ed25519.zig`);
//!   - `authorized_keys` line — sshd(8) "AUTHORIZED_KEYS FILE FORMAT":
//!     `[options] keytype base64-blob [comment]`, options comma-separated with
//!     double-quoted values that may contain `\"`;
//!   - SHA-256 fingerprint — `SHA256:` + unpadded base64 of SHA-256(blob), as
//!     `ssh-keygen -l` prints it; MD5 — colon-separated hex of MD5(blob), Go's
//!     `FingerprintLegacyMD5` shape (`ssh-keygen -E md5` prefixes `MD5:`).
//!
//! Every slice a parsed value carries is borrowed: `PublicKey.blob` from the
//! buffer it was parsed from, an `AuthorizedKey`'s strings from the input text.
//! Nothing here allocates.

const std = @import("std");
const messages = @import("messages.zig");
const transport = @import("transport.zig");
const rsa = @import("rsa");
const p521 = @import("p521");
const mldsa_ed25519 = @import("mldsa_ed25519.zig");
const mldsa_p384 = @import("mldsa_p384.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const EcdsaP521 = p521.EcdsaP521Sha512;
const Cursor = messages.Cursor;
const b64 = std.base64.standard;

/// The key types this module can parse and verify with.
pub const KeyType = enum {
    ed25519,
    rsa,
    ecdsa_p256,
    ecdsa_p384,
    ecdsa_p521,
    /// `ssh-mldsa44-ed25519`, the ML-DSA-44 + Ed25519 composite.
    mldsa44_ed25519,
    /// `ssh-mldsa87-p384`, the ML-DSA-87 + ECDSA P-384 composite.
    mldsa87_p384,

    /// The key-type string inside the blob and in the second field of a
    /// `known_hosts` line (`ssh-rsa` for RSA, whatever hash signs with it).
    pub fn name(self: KeyType) []const u8 {
        return switch (self) {
            .ed25519 => "ssh-ed25519",
            .rsa => "ssh-rsa",
            .ecdsa_p256 => "ecdsa-sha2-nistp256",
            .ecdsa_p384 => "ecdsa-sha2-nistp384",
            .ecdsa_p521 => "ecdsa-sha2-nistp521",
            .mldsa44_ed25519 => mldsa_ed25519.name,
            .mldsa87_p384 => mldsa_p384.name,
        };
    }

    /// The inverse of `name`; null for any other string (certificates,
    /// `sk-*` security keys and `ssh-dss` are not supported).
    pub fn fromName(s: []const u8) ?KeyType {
        inline for (@typeInfo(KeyType).@"enum".field_values) |f_value| {
            const k: KeyType = @fromBackingInt(@intCast(f_value));
            if (std.mem.eql(u8, s, k.name())) return k;
        }
        return null;
    }
};

/// Largest blob `PublicKey.parse` accepts: an RSA key at the `rsa` module's
/// modulus cap (`string "ssh-rsa"`, `mpint e` of at most 4 bytes plus a sign
/// byte, `mpint n` with its sign byte) or the 2717-byte `ssh-mldsa87-p384`
/// blob, whichever is larger (RSA at the default 8192-bit cap: 1049).
pub const max_blob_len = @max((4 + 7) + (4 + 5) + (4 + 1 + rsa.max_modulus_len), mldsa87_blob_len);

/// `string "ssh-mldsa44-ed25519" || string(1344-byte composite key)`.
pub const mldsa_blob_len = (4 + mldsa_ed25519.name.len) + (4 + mldsa_ed25519.public_length);

/// `string "ssh-mldsa87-p384" || string(2693-byte composite key)`.
pub const mldsa87_blob_len = (4 + mldsa_p384.name.len) + (4 + mldsa_p384.public_length);

/// Length of `PublicKey.fingerprintSha256`'s result: `SHA256:` + 43.
pub const fingerprint_sha256_len = 7 + 43;
/// Length of `PublicKey.fingerprintMd5`'s result: 16 hex pairs, 15 colons.
pub const fingerprint_md5_len = 16 * 3 - 1;

pub const ParseError = error{
    /// The blob is malformed: truncated, trailing bytes, a wrong-length
    /// field, a curve name that is not the type's, a point not on the curve,
    /// an RSA modulus or exponent the `rsa` module refuses.
    InvalidKey,
    /// Well-formed framing, but a key type this module does not support.
    UnsupportedKeyType,
};

pub const VerifyError = error{
    /// The signature blob is malformed, names an algorithm that does not
    /// belong to this key's type, or does not verify.
    InvalidSignature,
    /// The signature algorithm is not one this module can verify (e.g. the
    /// SHA-1 `ssh-rsa` signature).
    UnsupportedAlgorithm,
};

/// A parsed, validated public key. `blob` is the canonical wire encoding —
/// what `known_hosts`' base64 field decodes to, what the fingerprints hash and
/// what two keys are compared by — borrowed from the caller's buffer.
pub const PublicKey = struct {
    kind: KeyType,
    blob: []const u8,

    /// Parse and validate a wire blob (Go's `ParsePublicKey`). Refuses
    /// trailing bytes after the key's last field, as Go does; checks every
    /// field the verification path would reject later (point on the curve,
    /// curve name = type, RSA bounds), so a key that parses can be used.
    pub fn parse(blob: []const u8) ParseError!PublicKey {
        if (blob.len > max_blob_len) return error.InvalidKey;
        var c = Cursor{ .b = blob };
        const type_name = c.string() catch return error.InvalidKey;
        const kind = KeyType.fromName(type_name) orelse return error.UnsupportedKeyType;
        switch (kind) {
            .ed25519 => {
                const pk = c.string() catch return error.InvalidKey;
                if (pk.len != Ed25519.PublicKey.encoded_length) return error.InvalidKey;
                _ = Ed25519.PublicKey.fromBytes(pk[0..32].*) catch return error.InvalidKey;
            },
            .rsa => {
                const e = c.string() catch return error.InvalidKey;
                const n = c.string() catch return error.InvalidKey;
                // mpints: a set top bit is a negative number (RFC 4251 §5).
                if (e.len == 0 or n.len == 0 or e[0] & 0x80 != 0 or n[0] & 0x80 != 0) return error.InvalidKey;
                _ = rsa.PublicKey.fromBytes(n, e) catch return error.InvalidKey;
            },
            .ecdsa_p256 => try parseEcdsa(EcdsaP256, "nistp256", &c),
            .ecdsa_p384 => try parseEcdsa(EcdsaP384, "nistp384", &c),
            .ecdsa_p521 => try parseEcdsa(EcdsaP521, "nistp521", &c),
            .mldsa44_ed25519 => try parseHybrid(mldsa_ed25519, &c),
            .mldsa87_p384 => try parseHybrid(mldsa_p384, &c),
        }
        if (!c.atEnd()) return error.InvalidKey;
        return .{ .kind = kind, .blob = blob };
    }

    /// Two keys are the same key when their canonical blobs are equal.
    pub fn eql(a: PublicKey, b: PublicKey) bool {
        return std.mem.eql(u8, a.blob, b.blob);
    }

    /// Verify an SSH signature blob (`string algorithm || string signature`)
    /// over `data` (Go's `PublicKey.Verify`). The algorithm must belong to
    /// this key's type: `rsa-sha2-256`/`-512` for `ssh-rsa`, the type name
    /// itself for the others.
    pub fn verify(self: PublicKey, sig_blob: []const u8, data: []const u8) VerifyError!void {
        var c = Cursor{ .b = sig_blob };
        const algorithm = c.string() catch return error.InvalidSignature;
        _ = c.string() catch return error.InvalidSignature;
        if (!c.atEnd()) return error.InvalidSignature;
        const blob_type = transport.keyBlobTypeFor(algorithm) orelse return error.UnsupportedAlgorithm;
        if (!std.mem.eql(u8, blob_type, self.kind.name())) return error.InvalidSignature;
        transport.verifySignature(self.kind.name(), self.blob, sig_blob, data) catch |e| return switch (e) {
            error.UnsupportedAlgorithm => error.UnsupportedAlgorithm,
            else => error.InvalidSignature,
        };
    }

    /// `SHA256:<unpadded base64>` — what `ssh-keygen -l` and OpenSSH's
    /// "host key fingerprint is" line print (Go's `FingerprintSHA256`).
    pub fn fingerprintSha256(self: PublicKey, out: *[fingerprint_sha256_len]u8) []const u8 {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(self.blob, &digest, .{});
        @memcpy(out[0..7], "SHA256:");
        _ = std.base64.standard_no_pad.Encoder.encode(out[7..], &digest);
        return out;
    }

    /// Colon-separated lowercase hex of MD5(blob), Go's
    /// `FingerprintLegacyMD5` (`ssh-keygen -E md5` prints it after `MD5:`).
    pub fn fingerprintMd5(self: PublicKey, out: *[fingerprint_md5_len]u8) []const u8 {
        var digest: [16]u8 = undefined;
        std.crypto.hash.Md5.hash(self.blob, &digest, .{});
        const hex = "0123456789abcdef";
        for (digest, 0..) |byte, i| {
            out[i * 3] = hex[byte >> 4];
            out[i * 3 + 1] = hex[byte & 0xf];
            if (i != 15) out[i * 3 + 2] = ':';
        }
        return out;
    }
};

fn parseHybrid(comptime M: type, c: *Cursor) ParseError!void {
    const pk = c.string() catch return error.InvalidKey;
    if (pk.len != M.public_length or !M.validPublic(pk[0..M.public_length])) return error.InvalidKey;
}

fn parseEcdsa(comptime E: type, comptime curve: []const u8, c: *Cursor) ParseError!void {
    const curve_name = c.string() catch return error.InvalidKey;
    if (!std.mem.eql(u8, curve_name, curve)) return error.InvalidKey;
    const q = c.string() catch return error.InvalidKey;
    // SEC1 uncompressed or compressed; never the one-byte identity encoding.
    if (q.len == 0 or (q[0] != 0x02 and q[0] != 0x03 and q[0] != 0x04)) return error.InvalidKey;
    _ = E.PublicKey.fromSec1(q) catch return error.InvalidKey;
}

/// Write `key` as an `authorized_keys` / `known_hosts` key field:
/// `type base64[ comment]\n` (Go's `MarshalAuthorizedKey`, which has no
/// comment; pass `""` for the same bytes).
pub fn writeAuthorizedKey(w: *std.Io.Writer, key: PublicKey, comment: []const u8) std.Io.Writer.Error!void {
    var buf: [b64.Encoder.calcSize(max_blob_len)]u8 = undefined;
    try w.writeAll(key.kind.name());
    try w.writeByte(' ');
    try w.writeAll(b64.Encoder.encode(buf[0..b64.Encoder.calcSize(key.blob.len)], key.blob));
    if (comment.len != 0) {
        try w.writeByte(' ');
        try w.writeAll(comment);
    }
    try w.writeByte('\n');
}

/// One parsed `authorized_keys` line.
pub const AuthorizedKey = struct {
    key: PublicKey,
    /// The raw options field (`from="10.0.0.0/8",no-pty`), `""` if none.
    /// Walk it with `optionIterator`. Interpreting options is the caller's
    /// job, as in Go and OpenSSH's own library layer.
    options: []const u8,
    /// Everything after the base64 field, leading blanks stripped; may be `""`.
    comment: []const u8,

    pub fn optionIterator(self: AuthorizedKey) OptionIterator {
        return .{ .rest = self.options };
    }
};

/// Splits an options field on the commas that are outside double quotes.
/// Each item is returned raw (`command="echo \"hi\""` keeps its quotes and
/// escapes), as Go's `ParseAuthorizedKey` returns them.
pub const OptionIterator = struct {
    rest: []const u8,

    pub fn next(self: *OptionIterator) ?[]const u8 {
        if (self.rest.len == 0) return null;
        var in_quote = false;
        var i: usize = 0;
        while (i < self.rest.len) : (i += 1) {
            const ch = self.rest[i];
            if (ch == '"' and !(i > 0 and self.rest[i - 1] == '\\')) in_quote = !in_quote;
            if (ch == ',' and !in_quote) break;
        }
        const item = self.rest[0..i];
        self.rest = if (i < self.rest.len) self.rest[i + 1 ..] else self.rest[self.rest.len..];
        return item;
    }
};

pub const LineError = ParseError || error{
    /// Not of the shape `[options] keytype base64 [comment]`: an empty line,
    /// a comment, bad base64, an unterminated quote, or a type field that
    /// disagrees with the type inside the blob.
    InvalidLine,
    /// The decoded blob does not fit `blob_buf` (size it `max_blob_len`).
    NoSpaceLeft,
};

fn isBlank(ch: u8) bool {
    return ch == ' ' or ch == '\t';
}

fn trimBlanks(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

/// Parse one `authorized_keys` line. The decoded blob goes into `blob_buf`
/// (`max_blob_len` bytes always suffice); `key.blob` points into it. Tries
/// the line as `keytype base64 …` first and only then as `options keytype
/// base64 …`, the order sshd and Go use, so an option list can never be
/// mistaken for a key.
pub fn parseAuthorizedKeyLine(line_in: []const u8, blob_buf: []u8) LineError!AuthorizedKey {
    const line = trimBlanks(line_in);
    if (line.len == 0 or line[0] == '#') return error.InvalidLine;
    const first_err = if (parseKeyFields(line, blob_buf)) |r| {
        return .{ .key = r.key, .options = "", .comment = r.comment };
    } else |e| e;

    // The options field ends at the first blank outside double quotes.
    var in_quote = false;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const ch = line[i];
        if (!in_quote and isBlank(ch)) break;
        if (ch == '"' and !(i > 0 and line[i - 1] == '\\')) in_quote = !in_quote;
    }
    if (in_quote or i == line.len) return first_err;
    const r = parseKeyFields(trimBlanks(line[i..]), blob_buf) catch return first_err;
    return .{ .key = r.key, .options = line[0..i], .comment = r.comment };
}

const KeyFields = struct { key: PublicKey, comment: []const u8 };

/// `keytype base64[ comment]` with `line` already trimmed.
fn parseKeyFields(line: []const u8, blob_buf: []u8) LineError!KeyFields {
    const type_end = std.mem.findAny(u8, line, " \t") orelse return error.InvalidLine;
    const type_name = line[0..type_end];
    const rest = std.mem.trimStart(u8, line[type_end..], " \t");
    const b64_end = std.mem.findAny(u8, rest, " \t") orelse rest.len;
    const text = rest[0..b64_end];
    const n = b64.Decoder.calcSizeForSlice(text) catch return error.InvalidLine;
    if (n > blob_buf.len) return error.NoSpaceLeft;
    b64.Decoder.decode(blob_buf[0..n], text) catch return error.InvalidLine;
    const key = try PublicKey.parse(blob_buf[0..n]);
    // sshd refuses a line whose type field names another type than the blob.
    if (!std.mem.eql(u8, type_name, key.kind.name())) return error.InvalidLine;
    return .{ .key = key, .comment = std.mem.trimStart(u8, rest[b64_end..], " \t") };
}

/// Walks an `authorized_keys` file, skipping blank lines, comments and lines
/// it cannot use (unsupported key types, malformed lines) the way sshd does
/// — `skipped` counts the last two, so a caller can log that a file holds
/// entries this module ignored.
pub const AuthorizedKeysIterator = struct {
    rest: []const u8,
    /// 1-based number of the line `next` last returned.
    line_number: usize = 0,
    /// Non-blank, non-comment lines skipped so far.
    skipped: usize = 0,

    pub fn init(text: []const u8) AuthorizedKeysIterator {
        return .{ .rest = text };
    }

    /// The next usable entry; its `key.blob` points into `blob_buf`, which
    /// the following call overwrites.
    pub fn next(self: *AuthorizedKeysIterator, blob_buf: []u8) ?AuthorizedKey {
        while (self.rest.len != 0) {
            const end = std.mem.findScalar(u8, self.rest, '\n') orelse self.rest.len;
            const line = self.rest[0..end];
            self.rest = if (end < self.rest.len) self.rest[end + 1 ..] else self.rest[self.rest.len..];
            self.line_number += 1;
            const t = trimBlanks(line);
            if (t.len == 0 or t[0] == '#') continue;
            if (parseAuthorizedKeyLine(t, blob_buf)) |entry| return entry else |_| self.skipped += 1;
        }
        return null;
    }
};

/// The first entry of `authorized_keys` text whose key is `blob` — the check
/// a server's `AuthorizedKeyCheck` makes (`userauth.zig`) — or null. The
/// entry's options are returned so the caller can enforce them.
pub fn findAuthorizedKey(text: []const u8, blob: []const u8, blob_buf: []u8) ?AuthorizedKey {
    var it = AuthorizedKeysIterator.init(text);
    while (it.next(blob_buf)) |entry| {
        if (std.mem.eql(u8, entry.key.blob, blob)) return entry;
    }
    return null;
}

// ── tests ──────────────────────────────────────────────────────────────────

const hv = @import("hostkey_vectors.zig");
const server = @import("server.zig");

fn decodeB64(buf: []u8, text: []const u8) []u8 {
    const n = b64.Decoder.calcSizeForSlice(text) catch unreachable;
    b64.Decoder.decode(buf[0..n], text) catch unreachable;
    return buf[0..n];
}

/// Fingerprints printed by OpenSSH 10.2's `ssh-keygen -lf` (`-E sha256` and
/// `-E md5`) for the fixture keys of `hostkey_vectors.zig`.
const fingerprint_vectors = [_]struct { b64: []const u8, kind: KeyType, sha256: []const u8, md5: []const u8 }{
    .{ .b64 = hv.ed25519_pub_b64, .kind = .ed25519, .sha256 = "SHA256:iL8zJBKxvwD8D8mh37xpHo+AJmjAkl0P7cxIPSRvS/k", .md5 = "5b:75:48:da:48:9f:5d:97:fa:e8:7b:b6:06:f5:8b:70" },
    .{ .b64 = hv.rsa_pub_b64, .kind = .rsa, .sha256 = "SHA256:JFma1K0t5v4k6tBK/MtiIddBR3ENmI9L6ruNbfLCWT8", .md5 = "da:e9:88:ae:04:26:c3:66:38:6b:f8:b5:c5:bb:99:cf" },
    .{ .b64 = hv.ecdsa_p256_pub_b64, .kind = .ecdsa_p256, .sha256 = "SHA256:Jhhstfiy9S+p3EG2Xrv4K4Qk4stfxsk9UpX2bOut+Yc", .md5 = "4b:1e:1d:40:83:db:c9:5f:8b:03:34:47:9a:87:38:36" },
    .{ .b64 = hv.ecdsa_p384_pub_b64, .kind = .ecdsa_p384, .sha256 = "SHA256:Ygebt15qWfTetHAwC2+1STLRqmFzq2ILHxndacKfasw", .md5 = "39:4f:86:72:1b:33:8a:c3:16:0d:f6:79:33:b4:4f:3f" },
    .{ .b64 = hv.ecdsa_p521_pub_b64, .kind = .ecdsa_p521, .sha256 = "SHA256:XjX6I4hiSnTUr7TU6LzIjULW/41S2BuJOAqfLtMePYM", .md5 = "90:dc:9f:a1:87:87:7c:01:04:e6:ae:04:40:12:00:9a" },
};

test "parse + fingerprints match ssh-keygen for every supported type" {
    const t = std.testing;
    for (fingerprint_vectors) |v| {
        var buf: [max_blob_len]u8 = undefined;
        const key = try PublicKey.parse(decodeB64(&buf, v.b64));
        try t.expectEqual(v.kind, key.kind);
        var fs: [fingerprint_sha256_len]u8 = undefined;
        try t.expectEqualStrings(v.sha256, key.fingerprintSha256(&fs));
        var fm: [fingerprint_md5_len]u8 = undefined;
        try t.expectEqualStrings(v.md5, key.fingerprintMd5(&fm));
    }
}

test "parse refuses truncation, trailing bytes and foreign types at every length" {
    const t = std.testing;
    for (fingerprint_vectors) |v| {
        var buf: [max_blob_len + 1]u8 = undefined;
        const blob = decodeB64(&buf, v.b64);
        for (0..blob.len) |n| {
            if (PublicKey.parse(blob[0..n])) |_| return error.TestUnexpectedResult else |_| {}
        }
        buf[blob.len] = 0;
        try t.expectError(error.InvalidKey, PublicKey.parse(buf[0 .. blob.len + 1]));
    }
    // A well-framed but unsupported type, and a certificate type.
    const dss = "\x00\x00\x00\x07ssh-dss";
    try t.expectError(error.UnsupportedKeyType, PublicKey.parse(dss));
    const cert = "\x00\x00\x00\x1cssh-ed25519-cert-v01@openssh.com";
    try t.expectError(error.UnsupportedKeyType, PublicKey.parse(cert));
}

test "parse refuses a curve name that is not the type's and an off-curve point" {
    const t = std.testing;
    var buf: [max_blob_len]u8 = undefined;
    const blob = decodeB64(&buf, hv.ecdsa_p256_pub_b64);
    // `string "ecdsa-sha2-nistp256"` (4+19), then `string "nistp256"`.
    var bad: [max_blob_len]u8 = undefined;
    @memcpy(bad[0..blob.len], blob);
    bad[4 + 19 + 4 + 7] = '4'; // "nistp254"
    try t.expectError(error.InvalidKey, PublicKey.parse(bad[0..blob.len]));
    @memcpy(bad[0..blob.len], blob);
    bad[blob.len - 1] ^= 1; // y off the curve
    try t.expectError(error.InvalidKey, PublicKey.parse(bad[0..blob.len]));
}

test "verify accepts the key's own signature, refuses another type's algorithm" {
    const t = std.testing;
    const gpa = t.allocator;
    const pems = [_][]const u8{ hv.ed25519_key, hv.rsa_key, hv.ecdsa_p256_key, hv.ecdsa_p384_key, hv.ecdsa_p521_key };
    for (pems) |pem| {
        var hk: server.HostKey = undefined;
        try hk.fromOpenSSH(pem, null);
        const blob = try hk.publicBlob(gpa);
        defer gpa.free(blob);
        const key = try PublicKey.parse(blob);
        const sig = try hk.sign(gpa, "data to sign");
        defer gpa.free(sig);
        try key.verify(sig, "data to sign");
        try t.expectError(error.InvalidSignature, key.verify(sig, "data to sigN"));

        // Same signature bytes relabelled with another type's algorithm.
        var c = Cursor{ .b = sig };
        _ = try c.string();
        const raw = try c.string();
        var relabelled: std.Io.Writer.Allocating = .init(gpa);
        defer relabelled.deinit();
        const other = if (key.kind == .ed25519) "ecdsa-sha2-nistp256" else "ssh-ed25519";
        try messages.writeString(&relabelled.writer, other);
        try messages.writeString(&relabelled.writer, raw);
        try t.expectError(error.InvalidSignature, key.verify(relabelled.written(), "data to sign"));
    }
}

test "verify: the SHA-1 ssh-rsa signature algorithm is unsupported" {
    const t = std.testing;
    var buf: [max_blob_len]u8 = undefined;
    const key = try PublicKey.parse(decodeB64(&buf, hv.rsa_pub_b64));
    const sig = "\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x01\x00";
    try t.expectError(error.UnsupportedAlgorithm, key.verify(sig, "x"));
}

test "writeAuthorizedKey round-trips through parseAuthorizedKeyLine" {
    const t = std.testing;
    for (fingerprint_vectors) |v| {
        var buf: [max_blob_len]u8 = undefined;
        const key = try PublicKey.parse(decodeB64(&buf, v.b64));
        var out: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try writeAuthorizedKey(&w, key, "user@host");
        const line = w.buffered();
        try t.expect(std.mem.startsWith(u8, line, v.kind.name()));
        try t.expect(std.mem.endsWith(u8, line, " user@host\n"));
        var buf2: [max_blob_len]u8 = undefined;
        const entry = try parseAuthorizedKeyLine(line, &buf2);
        try t.expect(entry.key.eql(key));
        try t.expectEqualStrings("user@host", entry.comment);
        try t.expectEqualStrings("", entry.options);
    }
}

test "authorized_keys: options with quoted commas and blanks, escaped quotes" {
    const t = std.testing;
    var buf: [max_blob_len]u8 = undefined;
    const line = "from=\"10.0.0.1, 10.0.0.2\",command=\"echo \\\"a b\\\"\",no-pty ssh-ed25519 " ++ hv.ed25519_pub_b64 ++ " alice laptop";
    const e = try parseAuthorizedKeyLine(line, &buf);
    try t.expectEqual(KeyType.ed25519, e.key.kind);
    try t.expectEqualStrings("alice laptop", e.comment);
    var it = e.optionIterator();
    try t.expectEqualStrings("from=\"10.0.0.1, 10.0.0.2\"", it.next().?);
    try t.expectEqualStrings("command=\"echo \\\"a b\\\"\"", it.next().?);
    try t.expectEqualStrings("no-pty", it.next().?);
    try t.expect(it.next() == null);
}

test "authorized_keys: refusals" {
    const t = std.testing;
    var buf: [max_blob_len]u8 = undefined;
    try t.expectError(error.InvalidLine, parseAuthorizedKeyLine("", &buf));
    try t.expectError(error.InvalidLine, parseAuthorizedKeyLine("# ssh-ed25519 " ++ hv.ed25519_pub_b64, &buf));
    // Type field disagrees with the blob.
    try t.expectError(error.InvalidLine, parseAuthorizedKeyLine("ssh-rsa " ++ hv.ed25519_pub_b64, &buf));
    // Unterminated quote in the options.
    try t.expectError(error.InvalidLine, parseAuthorizedKeyLine("command=\"x ssh-ed25519 " ++ hv.ed25519_pub_b64, &buf));
    // Too small a buffer.
    var small: [16]u8 = undefined;
    try t.expectError(error.NoSpaceLeft, parseAuthorizedKeyLine("ssh-ed25519 " ++ hv.ed25519_pub_b64, &small));
}

test "AuthorizedKeysIterator skips what sshd skips and findAuthorizedKey matches by blob" {
    const t = std.testing;
    const text =
        "# comment\n" ++
        "\n" ++
        "ssh-ed25519 " ++ hv.ed25519_pub_b64 ++ " first\r\n" ++
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t x\n" ++
        "garbage line\n" ++
        "no-pty ecdsa-sha2-nistp256 " ++ hv.ecdsa_p256_pub_b64 ++ "\n" ++
        "ecdsa-sha2-nistp521 " ++ hv.ecdsa_p521_pub_b64;
    var buf: [max_blob_len]u8 = undefined;
    var it = AuthorizedKeysIterator.init(text);
    try t.expectEqual(KeyType.ed25519, it.next(&buf).?.key.kind);
    try t.expectEqual(@as(usize, 3), it.line_number);
    const e2 = it.next(&buf).?;
    try t.expectEqual(KeyType.ecdsa_p256, e2.key.kind);
    try t.expectEqualStrings("no-pty", e2.options);
    try t.expectEqual(@as(usize, 6), it.line_number);
    try t.expectEqual(KeyType.ecdsa_p521, it.next(&buf).?.key.kind);
    try t.expect(it.next(&buf) == null);
    try t.expectEqual(@as(usize, 2), it.skipped);

    var wanted: [max_blob_len]u8 = undefined;
    const blob = decodeB64(&wanted, hv.ecdsa_p256_pub_b64);
    const hit = findAuthorizedKey(text, blob, &buf).?;
    try t.expectEqualStrings("no-pty", hit.options);
    var other: [max_blob_len]u8 = undefined;
    try t.expect(findAuthorizedKey(text, decodeB64(&other, hv.ecdsa_p384_pub_b64), &buf) == null);
}

// ── whole-module mutation audit: tests for what survived ─────────

test "PublicKey.parse: an ed25519 key of 31 or 33 bytes is InvalidKey" {
    var b: [64]u8 = undefined;
    for ([_]usize{ 31, 33 }) |n| {
        var w: std.Io.Writer = .fixed(&b);
        try messages.writeString(&w, "ssh-ed25519");
        const kp = try Ed25519.KeyPair.generateDeterministic(@splat(4));
        const k = kp.public_key.toBytes() ++ [_]u8{1};
        try messages.writeString(&w, k[0..n]);
        try std.testing.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
}

test "PublicKey.parse: rsa e or n empty or negative, ecdsa Q empty, or trailing bytes are InvalidKey" {
    const t = std.testing;
    const vectors = @import("hostkey_vectors.zig");
    var fb: [1024]u8 = undefined;
    const good = fb[0..try std.base64.standard.Decoder.calcSizeForSlice(vectors.rsa_pub_b64)];
    try std.base64.standard.Decoder.decode(good, vectors.rsa_pub_b64);
    _ = try PublicKey.parse(good);
    var c = Cursor{ .b = good };
    _ = try c.string();
    const e = try c.string();
    const n = try c.string();
    var b: [1100]u8 = undefined;
    // n's sign pad stripped: the same modulus, read as negative.
    try t.expect(n[0] == 0 and n[1] & 0x80 != 0);
    for ([_][2][]const u8{ .{ "", n }, .{ e, "" }, .{ "\x81\x00\x01", n }, .{ e, n[1..] } }) |en| {
        var w: std.Io.Writer = .fixed(&b);
        try messages.writeString(&w, "ssh-rsa");
        try messages.writeString(&w, en[0]);
        try messages.writeString(&w, en[1]);
        try t.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
    {
        var w: std.Io.Writer = .fixed(&b);
        try w.writeAll(good);
        try w.writeByte(0);
        try t.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
    {
        var w: std.Io.Writer = .fixed(&b);
        try messages.writeString(&w, "ecdsa-sha2-nistp256");
        try messages.writeString(&w, "nistp256");
        try messages.writeString(&w, "");
        try t.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
    {
        // The one-byte SEC1 identity encoding is not a public key.
        var w: std.Io.Writer = .fixed(&b);
        try messages.writeString(&w, "ecdsa-sha2-nistp256");
        try messages.writeString(&w, "nistp256");
        try messages.writeString(&w, "\x00");
        try t.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
}

test "OptionIterator: an escaped quote does not end the quoted value" {
    var it: OptionIterator = .{ .rest = "command=\"a\\\",b\",no-pty" };
    try std.testing.expectEqualStrings("command=\"a\\\",b\"", it.next().?);
    try std.testing.expectEqualStrings("no-pty", it.next().?);
    try std.testing.expect(it.next() == null);
}

test "verify: a signature blob with trailing bytes is InvalidSignature" {
    const t = std.testing;
    const gpa = t.allocator;
    var hk: server.HostKey = undefined;
    try hk.fromOpenSSH(hv.ed25519_key, null);
    const blob = try hk.publicBlob(gpa);
    defer gpa.free(blob);
    const key = try PublicKey.parse(blob);
    const sig = try hk.sign(gpa, "data to sign");
    defer gpa.free(sig);
    try key.verify(sig, "data to sign");
    const longer = try std.mem.concat(gpa, u8, &.{ sig, "\x00" });
    defer gpa.free(longer);
    try t.expectError(error.InvalidSignature, key.verify(longer, "data to sign"));
}

test "parseAuthorizedKeyLine: a blob buffer of exactly the blob's size is enough" {
    const t = std.testing;
    var buf: [51]u8 = undefined; // string "ssh-ed25519" (4 + 11) || string key (4 + 32)
    const r = try parseAuthorizedKeyLine("ssh-ed25519 " ++ hv.ed25519_pub_b64, &buf);
    try t.expectEqual(@as(usize, 51), r.key.blob.len);
    var short: [50]u8 = undefined;
    try t.expectError(error.NoSpaceLeft, parseAuthorizedKeyLine("ssh-ed25519 " ++ hv.ed25519_pub_b64, &short));
}

test "PublicKey.parse: a blob of exactly max_blob_len is parsed, one byte more is refused unread" {
    const t = std.testing;
    var buf: [max_blob_len + 1]u8 = @splat(0);
    var w: std.Io.Writer = .fixed(&buf);
    try messages.writeString(&w, "ssh-foo");
    // At the bound the type is read (and is unknown); past it nothing is.
    try t.expectError(error.UnsupportedKeyType, PublicKey.parse(buf[0..max_blob_len]));
    try t.expectError(error.InvalidKey, PublicKey.parse(&buf));
}

// ── ssh-mldsa44-ed25519 ─────────────────────────────────────────────────────

test "the ML-DSA hybrids: OpenSSH's own signatures (ssh-keygen -Y sign) verify; a changed message does not" {
    try sshsigVerifies(.mldsa44_ed25519, hv.mldsa44_ed25519_sshsig, hv.mldsa44_ed25519_pub_line, hv.mldsa44_ed25519_sshsig_msg);
    try sshsigVerifies(.mldsa87_p384, hv.mldsa87_p384_sshsig, hv.mldsa87_p384_pub_line, hv.mldsa87_p384_sshsig_msg);
}

fn sshsigVerifies(kind: KeyType, armored: []const u8, pub_line: []const u8, message: []const u8) !void {
    // SSHSIG (OpenSSH `PROTOCOL.sshsig`): "SSHSIG" || uint32 1 || string
    // publickey || string namespace || string reserved || string hash ||
    // string signature, over "SSHSIG" || string namespace || string reserved
    // || string hash || string H(message).
    const t = std.testing;
    const begin = "-----BEGIN SSH SIGNATURE-----\n";
    const end = "-----END SSH SIGNATURE-----";
    const body_end = std.mem.find(u8, armored, end).?;
    var b64buf: [12 * 1024]u8 = undefined;
    var n: usize = 0;
    for (armored[begin.len..body_end]) |ch| {
        if (ch == '\n') continue;
        b64buf[n] = ch;
        n += 1;
    }
    var bin: [9 * 1024]u8 = undefined;
    const bin_len = try b64.Decoder.calcSizeForSlice(b64buf[0..n]);
    try b64.Decoder.decode(bin[0..bin_len], b64buf[0..n]);
    try t.expectEqualStrings("SSHSIG", bin[0..6]);
    var c = Cursor{ .b = bin[0..bin_len], .i = 10 };
    const pk_blob = try c.string();
    const namespace = try c.string();
    const reserved = try c.string();
    const hash_alg = try c.string();
    const sig = try c.string();
    try t.expect(c.atEnd());
    try t.expectEqualStrings("zig-ssh-kat", namespace);
    try t.expectEqualStrings("sha512", hash_alg);

    const key = try PublicKey.parse(pk_blob);
    try t.expectEqual(kind, key.kind);
    // The key in the signature is the fixture's `.pub` key.
    var line_buf: [max_blob_len]u8 = undefined;
    const line = try parseAuthorizedKeyLine(pub_line, &line_buf);
    try t.expect(line.key.eql(key));
    try t.expectEqualStrings("zig-ssh-kat", line.comment);

    var signed_buf: [256]u8 = undefined;
    const signed = struct {
        fn f(buf: []u8, ns: []const u8, rsv: []const u8, h: []const u8, msg: []const u8) ![]const u8 {
            var digest: [64]u8 = undefined;
            std.crypto.hash.sha2.Sha512.hash(msg, &digest, .{});
            var w: std.Io.Writer = .fixed(buf);
            try w.writeAll("SSHSIG");
            try messages.writeString(&w, ns);
            try messages.writeString(&w, rsv);
            try messages.writeString(&w, h);
            try messages.writeString(&w, &digest);
            return w.buffered();
        }
    }.f;
    try key.verify(sig, try signed(&signed_buf, namespace, reserved, hash_alg, message));
    var other_buf: [256]u8 = undefined;
    try t.expectError(error.InvalidSignature, key.verify(sig, try signed(&other_buf, namespace, reserved, hash_alg, "another message\n")));
    try t.expectError(error.InvalidSignature, key.verify(sig, try signed(&other_buf, "other-namespace", reserved, hash_alg, message)));
}

test "ssh-mldsa44-ed25519: PublicKey.parse refuses wrong lengths, trailing bytes and a non-canonical Ed25519 half" {
    const t = std.testing;
    var good_buf: [max_blob_len]u8 = undefined;
    const good = (try parseAuthorizedKeyLine(hv.mldsa44_ed25519_pub_line, &good_buf)).key.blob;
    try t.expectEqual(mldsa_blob_len, good.len);
    const inner = good[4 + mldsa_ed25519.name.len + 4 ..];

    var buf: [max_blob_len + 8]u8 = undefined;
    for ([_]usize{ 0, 1, mldsa_ed25519.public_length - 1, mldsa_ed25519.public_length + 1 }) |len| {
        var w: std.Io.Writer = .fixed(&buf);
        try messages.writeString(&w, mldsa_ed25519.name);
        var body: [mldsa_ed25519.public_length + 1]u8 = @splat(0x11);
        @memcpy(body[0..@min(len, inner.len)], inner[0..@min(len, inner.len)]);
        try messages.writeString(&w, body[0..len]);
        try t.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
    {
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeAll(good);
        try w.writeByte(0);
        try t.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
    {
        // Ed25519 half = p (2^255 - 19) little-endian: non-canonical.
        var bad = good_buf;
        const ed = bad[good.len - 32 ..][0..32];
        ed.* = @as([32]u8, @splat(0xff));
        ed[0] = 0xed;
        ed[31] = 0x7f;
        try t.expectError(error.InvalidKey, PublicKey.parse(bad[0..good.len]));
    }
}

test "ssh-mldsa44-ed25519: a signature blob whose halves come from two keys is refused by PublicKey.verify" {
    const t = std.testing;
    const gpa = t.allocator;
    const a: server.HostKey = .{ .mldsa44_ed25519 = try .fromSeed(&@as([64]u8, @splat(0xa1))) };
    const b: server.HostKey = .{ .mldsa44_ed25519 = try .fromSeed(&@as([64]u8, @splat(0xb2))) };
    const blob = try a.publicBlob(gpa);
    defer gpa.free(blob);
    const key = try PublicKey.parse(blob);
    const sa = try a.sign(gpa, "data");
    defer gpa.free(sa);
    const sb = try b.sign(gpa, "data");
    defer gpa.free(sb);
    try key.verify(sa, "data");
    const head = 4 + mldsa_ed25519.name.len + 4;
    const ml = mldsa_ed25519.MlDsa44.Signature.encoded_length;
    const mixed = try gpa.dupe(u8, sa);
    defer gpa.free(mixed);
    @memcpy(mixed[head + ml ..], sb[head + ml ..]); // b's Ed25519 half
    try t.expectError(error.InvalidSignature, key.verify(mixed, "data"));
    @memcpy(mixed, sa);
    @memcpy(mixed[head .. head + ml], sb[head .. head + ml]); // b's ML-DSA half
    try t.expectError(error.InvalidSignature, key.verify(mixed, "data"));
    // A signature one byte short (its inner length says so) is refused.
    const short = try gpa.dupe(u8, sa[0 .. sa.len - 1]);
    defer gpa.free(short);
    std.mem.writeInt(u32, short[head - 4 ..][0..4], @intCast(short.len - head), .big);
    try t.expectError(error.InvalidSignature, key.verify(short, "data"));
}

test "ssh-mldsa87-p384: PublicKey.parse refuses wrong lengths, trailing bytes and a Q that is no uncompressed point" {
    const t = std.testing;
    var line_buf: [max_blob_len]u8 = undefined;
    const good = (try parseAuthorizedKeyLine(hv.mldsa87_p384_pub_line, &line_buf)).key.blob;
    try t.expectEqual(mldsa87_blob_len, good.len);
    const pk = good[4 + mldsa_p384.name.len + 4 ..];
    var body: [mldsa_p384.public_length + 1]u8 = @splat(0);
    @memcpy(body[0..pk.len], pk);
    var buf: [max_blob_len + 8]u8 = undefined;
    for ([_]usize{ 0, pk.len - 1, pk.len + 1 }) |n| {
        var w: std.Io.Writer = .fixed(&buf);
        try messages.writeString(&w, mldsa_p384.name);
        try messages.writeString(&w, body[0..n]);
        try t.expectError(error.InvalidKey, PublicKey.parse(w.buffered()));
    }
    // Q's length field, its form byte and its last byte.
    for ([_]usize{ 2595, 2596, pk.len - 1 }) |pos| {
        @memcpy(buf[0..good.len], good);
        buf[good.len - pk.len + pos] ^= 1;
        try t.expectError(error.InvalidKey, PublicKey.parse(buf[0..good.len]));
    }
    _ = try PublicKey.parse(good);
}
