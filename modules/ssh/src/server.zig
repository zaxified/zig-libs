// SPDX-License-Identifier: MIT

//! SSH-2.0 SERVER (responder) transport layer (RFC 4253) — the crypto mirror
//! of the client side in `transport.zig`.
//!
//! This file deliberately does NOT re-implement anything role-symmetric — it
//! imports and reuses `transport.zig`'s packet codec (`readPacket`/
//! `writePacket`), `KexInit` encode/decode + `TransportError`, `deriveKeys`'
//! KDF formula, the two `CipherState` variants, `exchangeVersions`, and the
//! `Transport` struct's steady-state `sendPacket`/`recvPacket`. What is new
//! here is purely the responder-role KEX exchange (receiving the client's
//! ephemeral public value instead of sending one) and host-key signing
//! (instead of the client's host-key signature *verification*), plus loading
//! host private keys from OpenSSH `PROTOCOL.key` files.
//!
//! A few small private helpers of `transport.zig` (`hashString`/
//! `encodeMpint`, the per-letter `deriveKeyBytes` and the cipher-install
//! `buildCipher`, `pickFirst`) are not `pub` there and
//! `transport.zig` is off-limits to this pass, so byte-identical local
//! mirrors live here — each is marked "mirrors transport.zig".
//!
//! Scope: transport/KEX handshake only, ending with the responder side of
//! SSH_MSG_SERVICE_REQUEST → SSH_MSG_SERVICE_ACCEPT. Userauth (RFC 4252,
//! SSH_MSG_USERAUTH_*) and connection-protocol channels (RFC 4254,
//! SSH_MSG_CHANNEL_*) are out of scope in THIS FILE — they are implemented,
//! for both roles, in the sibling `userauth.zig` (`serveUserauth`) and
//! `connection.zig` (`serveSession`), which `root.zig` re-exports as real
//! (not placeholder) entry points: `authenticate`/`openSession`/`exec`. See
//! `root.zig`'s module doc comment and the full-stack loopback self-interop
//! test at the bottom of `connection.zig`.
//!
//! Provenance: clean-room from RFC 4253/4251/8731 (+ RFC 8332/8709/5656 for
//! the host-key algorithms and OpenSSH `PROTOCOL.key`/
//! `PROTOCOL.chacha20poly1305` for the container/cipher formats); crypto from
//! `std.crypto` plus the sibling `rsa` module.

const std = @import("std");
const builtin = @import("builtin");
const transport = @import("transport.zig");
const messages = @import("messages.zig");
const rsa = @import("rsa");
const keycodec = @import("keycodec");
const burn = @import("burn.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const p256_mod = @import("p256");
const p384_mod = @import("p384");
const EcdsaP521 = @import("p521").EcdsaP521Sha512;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha512 = std.crypto.hash.sha2.Sha512;
const X25519 = std.crypto.dh.X25519;
const MLKem768 = @import("mlkem").MLKem768;
const mldsa_ed25519 = @import("mldsa_ed25519.zig");
const mldsa_p384 = @import("mldsa_p384.zig");
const certs = @import("certs.zig");

// ── small wire/hash helpers (mirror transport.zig privates) ─────────────────

/// A non-allocating cursor over an SSH wire blob (`uint32 len || bytes`).
/// Single shared definition in `messages.zig` (was a local mirror of
/// `transport.zig`'s private `SliceReader`; both are now the same type).
const WireCursor = messages.Cursor;

/// `update` with a `string`-framed (uint32 length-prefixed) value — the RFC
/// 4253 §8 exchange-hash convention. Mirrors transport.zig's `hashString`.
fn hashString(sh: *Sha256, data: []const u8) void {
    var lb: [4]u8 = undefined;
    std.mem.writeInt(u32, &lb, @intCast(data.len), .big);
    sh.update(&lb);
    sh.update(data);
}

/// Encode a non-negative big-endian magnitude as an SSH mpint into `out`,
/// returning the written slice. Mirrors transport.zig's `encodeMpint`.
fn encodeMpint(out: []u8, magnitude: []const u8) []const u8 {
    var w: std.Io.Writer = .fixed(out);
    messages.writeMpint(&w, magnitude) catch unreachable;
    return w.buffered();
}

fn msgType(p: transport.Packet) u8 {
    return if (p.payload.len == 0) 0 else p.payload[0];
}

// ── host key (signing side) ─────────────────────────────────────────────────

/// A loaded server host private key, tagged by key type. The client-side
/// counterpart of each variant is verified in `transport.zig`'s
/// `verifySignature` — this is the signing mirror of that function, one
/// variant per host-key algorithm the server can offer in `KexInit`'s
/// `server_host_key_algorithms`.
///
/// A `HostKey` holds the private key BY VALUE (the `rsa` variant is ~12 KiB),
/// so it lives in one place — the caller's storage, `ServerConfig.host_keys`
/// — and everything here takes `*const HostKey`: a by-value pass copied the
/// whole key into every frame on the way, and nothing ever wiped those
/// copies (stack probe). `sign` and `fromOpenSSH` run one frame
/// down and zero the stack they dirtied (`burn.zig`).
pub const HostKey = union(enum) {
    /// `ssh-ed25519` (RFC 8709). Signing is `std.crypto.sign.Ed25519` — no
    /// wire-format parsing needed once the `KeyPair` is in memory.
    ed25519: Ed25519.KeyPair,
    /// `rsa-sha2-256` / `rsa-sha2-512` (RFC 8332). Carries the RSA secret key
    /// plus which digest variant this host key signs with (a single RSA key
    /// could in principle offer either/both algorithm names, but this module
    /// pins one hash per loaded `HostKey` value for simplicity — a caller
    /// wanting both loads the same key twice under two `HostKey` values).
    /// `public_key` carries the matching (n, e) pair for building `K_S`
    /// (`rsa.SecretKey` does not store the public exponent `e`).
    rsa: struct {
        secret_key: rsa.SecretKey,
        public_key: rsa.PublicKey,
        hash: RsaHash,
    },
    /// `ecdsa-sha2-nistp256` (RFC 5656). Included because
    /// `std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair` already exists and the
    /// shape mirrors `ed25519` exactly — no extra parsing machinery needed.
    /// The type is std's, the secret work is not: loading and signing go
    /// through the `p256` / `p384` modules, because std's base-point
    /// multiplication can branch on the secret (see `ecdsaPairFromScalar`).
    /// A caller that builds the pair itself with std's
    /// `KeyPair.fromSecretKey` / `generate` has that branch in its own
    /// program; `ecdsaPairFromScalar` is the way around it.
    ecdsa_p256: EcdsaP256.KeyPair,
    /// `ecdsa-sha2-nistp384` (RFC 5656), the same shape on P-384 / SHA-384.
    ecdsa_p384: EcdsaP384.KeyPair,
    /// `ecdsa-sha2-nistp521` (RFC 5656), on this collection's `p521` module
    /// (std 0.16 has no P-521) with SHA-512.
    ecdsa_p521: EcdsaP521.KeyPair,
    /// `ssh-mldsa44-ed25519`, the ML-DSA-44 + Ed25519 composite
    /// (`mldsa_ed25519.zig`): the two 32-byte seeds and the 1344-byte public
    /// key; the ML-DSA secret key is expanded per signature.
    ///
    /// **Stack:** signing (`sign`, `signWithHash`) zeroes 256 KiB of stack
    /// below its frames (`burn.sign_mldsa_burn`, a local array) and loading
    /// (`fromOpenSSH`, `parseMldsa44Ed25519OpenSSH`) 320 KiB
    /// (`burn.load_mldsa_burn`); std's ML-DSA frames reach about as deep.
    /// A thread, fiber or `std.Io` task that serves or loads a hybrid key
    /// needs at least 512 KiB of free stack for either call (every other key
    /// type stays under 130 KiB); on a smaller stack it overflows instead of
    /// failing with an error.
    mldsa44_ed25519: mldsa_ed25519.KeyPair,
    /// `ssh-mldsa87-p384`, the ML-DSA-87 + ECDSA P-384 composite
    /// (`mldsa_p384.zig`): the ML-DSA seed, the ECDSA scalar and the
    /// 2693-byte public key.
    ///
    /// **Stack:** as `mldsa44_ed25519`, but deeper: signing and loading each
    /// zero 768 KiB (`burn.sign_mldsa87_burn`, `burn.load_mldsa87_burn`), so
    /// a thread, fiber or `std.Io` task needs at least 1 MiB of free stack
    /// (2 MiB in Debug). Verifying one takes 370 KiB (1.5 MiB in Debug).
    mldsa87_p384: mldsa_p384.KeyPair,

    pub const RsaHash = enum { sha2_256, sha2_512 };

    /// The IANA/RFC algorithm name this host key signs with (matches an
    /// entry in `transport.server_host_key_algorithms`), and the wire
    /// key-type name embedded in `K_S` (RFC 4253 §7.1's "server_host_key
    /// algorithms" name-list intentionally equals the key-blob type name for
    /// every algorithm this module offers, except rsa-sha2-* whose key blob
    /// is still typed `"ssh-rsa"` per RFC 8332 §3).
    pub fn algorithmName(self: *const HostKey) []const u8 {
        return self.algorithmNameFor(null);
    }

    /// `algorithmName`, with an rsa key named for `rsa_hash` instead of its
    /// own `.hash` (`null`: its own). Other key types ignore `rsa_hash`.
    pub fn algorithmNameFor(self: *const HostKey, rsa_hash: ?RsaHash) []const u8 {
        return switch (self.*) {
            .ed25519 => "ssh-ed25519",
            .rsa => |*r| switch (rsa_hash orelse r.hash) {
                .sha2_256 => "rsa-sha2-256",
                .sha2_512 => "rsa-sha2-512",
            },
            .ecdsa_p256 => "ecdsa-sha2-nistp256",
            .ecdsa_p384 => "ecdsa-sha2-nistp384",
            .ecdsa_p521 => "ecdsa-sha2-nistp521",
            .mldsa44_ed25519 => mldsa_ed25519.name,
            .mldsa87_p384 => mldsa_p384.name,
        };
    }

    pub const FromOpenSSHError = rsa.FromOpenSSHError || error{
        /// The container parsed structurally but names a key type this
        /// module does not load (only `ssh-rsa`, `ssh-ed25519`,
        /// `ecdsa-sha2-nistp256`/`-nistp384`/`-nistp521` and
        /// `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384` — also covers an ecdsa container whose
        /// curve is not the one its type names).
        UnsupportedKeyType,
    };

    /// Load a host private key from OpenSSH `PROTOCOL.key` text
    /// (`-----BEGIN OPENSSH PRIVATE KEY-----`). `passphrase` is `null` for an
    /// unencrypted key.
    ///
    /// Dispatch: the openssh-key-v1 container's public-key blob names the key
    /// type. `"ssh-rsa"` routes to the sibling `rsa` module's
    /// `rsa.fromOpenSSH` for the secret key (which handles bcrypt-pbkdf +
    /// AES for encrypted keys) plus a local parse of the container's public
    /// blob for (e, n); the result is pinned to `.sha2_256` (RFC 8332 leaves
    /// the rsa-sha2-* variant to negotiation, the container does not encode
    /// it — flip `.hash` after loading for `rsa-sha2-512`). `"ssh-ed25519"`
    /// routes to `parseEd25519OpenSSH`, `"ecdsa-sha2-nistp256"` to
    /// `parseEcdsaP256OpenSSH`; all three key types read plain and
    /// passphrase-protected containers (bcrypt rounds capped at
    /// `rsa.max_openssh_kdf_rounds`, as in Go's x/crypto/ssh).
    ///
    /// The key is written to `out` (no copy of it is returned through the
    /// stack); on error `out` is zeroed.
    pub fn fromOpenSSH(out: *HostKey, text: []const u8, passphrase: ?[]const u8) FromOpenSSHError!void {
        burn.run(burn.load_burn, FromOpenSSHError!void, fromOpenSSHBody, .{ out, text, passphrase }) catch |e| {
            std.crypto.secureZero(u8, std.mem.asBytes(out));
            return e;
        };
    }

    fn fromOpenSSHBody(out: *HostKey, text: []const u8, passphrase: ?[]const u8) FromOpenSSHError!void {
        var bin_buf: [16 * 1024]u8 = undefined;
        defer std.crypto.secureZero(u8, &bin_buf);
        const bin = try pemDecodeOpensshBlock(text, &bin_buf);
        const hdr = try parseContainerHeader(bin);

        var pk_cur = WireCursor{ .b = hdr.public_blob };
        const key_type = pk_cur.string() catch return error.InvalidOpenSSH;

        if (std.mem.eql(u8, key_type, "ssh-rsa")) {
            out.* = .{ .rsa = undefined };
            const r = &out.rsa;
            const sk = &r.secret_key;
            try rsa.fromOpenSSH(sk, text, passphrase orelse "");
            // Public (e, n) from the container's (always-plaintext) public
            // blob: string "ssh-rsa" || mpint e || mpint n.
            const e_wire = pk_cur.string() catch return error.InvalidOpenSSH;
            const n_wire = pk_cur.string() catch return error.InvalidOpenSSH;
            const pk = rsa.PublicKey.fromBytes(n_wire, e_wire) catch return error.InvalidOpenSSH;
            // Cross-check: the public blob's (n, e) must be the secret key's.
            // Checking `n` alone is not enough: SSH_FUZZ `ssh-keyload`
            // found a container whose public `e` was damaged (65537 ->
            // 0x018101) load as a host key advertising a public key its own
            // signatures do not verify under.
            var n_sk: [rsa.max_modulus_len]u8 = undefined;
            sk.n.toBytes(&n_sk, .big) catch return error.InvalidPrivateKey;
            if (!std.mem.eql(u8, std.mem.trimStart(u8, &n_sk, &.{0}), std.mem.trimStart(u8, n_wire, &.{0})))
                return error.InvalidPrivateKey;
            var e_sk: [rsa.max_modulus_len]u8 = undefined;
            sk.e.toBytes(&e_sk, .big) catch return error.InvalidPrivateKey;
            if (!std.mem.eql(u8, std.mem.trimStart(u8, &e_sk, &.{0}), std.mem.trimStart(u8, e_wire, &.{0})))
                return error.InvalidPrivateKey;
            r.public_key = pk;
            r.hash = .sha2_256;
            return;
        }
        if (std.mem.eql(u8, key_type, "ssh-ed25519")) {
            out.* = .{ .ed25519 = undefined };
            return parseEd25519Body(&out.ed25519, bin, passphrase orelse "");
        }
        if (std.mem.eql(u8, key_type, "ecdsa-sha2-nistp256")) {
            out.* = .{ .ecdsa_p256 = undefined };
            return parseEcdsaP256Body(&out.ecdsa_p256, bin, passphrase orelse "");
        }
        if (std.mem.eql(u8, key_type, "ecdsa-sha2-nistp384")) {
            out.* = .{ .ecdsa_p384 = undefined };
            return parseEcdsaP384Body(&out.ecdsa_p384, bin, passphrase orelse "");
        }
        if (std.mem.eql(u8, key_type, "ecdsa-sha2-nistp521")) {
            out.* = .{ .ecdsa_p521 = undefined };
            return parseEcdsaBody(EcdsaP521, "ecdsa-sha2-nistp521", "nistp521", &out.ecdsa_p521, bin, passphrase orelse "");
        }
        if (std.mem.eql(u8, key_type, mldsa_ed25519.name)) {
            out.* = .{ .mldsa44_ed25519 = undefined };
            // Its own, deeper burn below this frame: the ML-DSA key
            // derivation runs far below the other parsers' depth, and every
            // other key type should not pay for zeroing it.
            return burn.run(burn.load_mldsa_burn, FromOpenSSHError!void, parseHybridBody, .{ mldsa_ed25519, &out.mldsa44_ed25519, bin, passphrase orelse "" });
        }
        if (std.mem.eql(u8, key_type, mldsa_p384.name)) {
            out.* = .{ .mldsa87_p384 = undefined };
            return burn.run(burn.load_mldsa87_burn, FromOpenSSHError!void, parseHybridBody, .{ mldsa_p384, &out.mldsa87_p384, bin, passphrase orelse "" });
        }
        return error.UnsupportedKeyType;
    }

    /// Build the SSH wire-format host-key blob `K_S` (RFC 4253 §7.1 / RFC
    /// 4251 §5): `string(key-type-name) || <type-specific material>`.
    ///   - ed25519: `string("ssh-ed25519") || string(32-byte pubkey)`
    ///     (RFC 8709 §4).
    ///   - rsa: `string("ssh-rsa") || mpint(e) || mpint(n)` (RFC 4253 §6.6 —
    ///     note the blob type name is always `"ssh-rsa"` here, never
    ///     `"rsa-sha2-*"`; only the *signature* blob's algorithm name differs,
    ///     per RFC 8332 §3).
    ///   - ecdsa_p256: `string("ecdsa-sha2-nistp256") ||
    ///     string("nistp256") || string(SEC1 uncompressed point Q)`
    ///     (RFC 5656 §3.1).
    ///   - mldsa44_ed25519: `string("ssh-mldsa44-ed25519") ||
    ///     string(mldsa_pk[1312] || ed25519_pk[32])` (1371 bytes).
    ///   - mldsa87_p384: `string("ssh-mldsa87-p384") ||
    ///     string(mldsa_pk[2592] || string(Q))` (2717 bytes).
    pub fn publicBlob(self: *const HostKey, gpa: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        var buf: [3072]u8 = undefined; // ssh-mldsa87-p384 K_S is 2717 bytes, rsa-8192 ~1049
        var w: std.Io.Writer = .fixed(&buf);
        switch (self.*) {
            .ed25519 => |*kp| {
                messages.writeString(&w, "ssh-ed25519") catch unreachable;
                messages.writeString(&w, &kp.public_key.toBytes()) catch unreachable;
            },
            .rsa => |*r| {
                var eb: [rsa.max_modulus_len]u8 = undefined;
                var nb: [rsa.max_modulus_len]u8 = undefined;
                r.public_key.e.toBytes(&eb, .big) catch unreachable;
                r.public_key.n.toBytes(&nb, .big) catch unreachable;
                messages.writeString(&w, "ssh-rsa") catch unreachable;
                messages.writeMpint(&w, &eb) catch unreachable;
                messages.writeMpint(&w, &nb) catch unreachable;
            },
            .ecdsa_p256 => |*kp| {
                const q = kp.public_key.toUncompressedSec1();
                messages.writeString(&w, "ecdsa-sha2-nistp256") catch unreachable;
                messages.writeString(&w, "nistp256") catch unreachable;
                messages.writeString(&w, &q) catch unreachable;
            },
            .ecdsa_p384 => |*kp| {
                const q = kp.public_key.toUncompressedSec1();
                messages.writeString(&w, "ecdsa-sha2-nistp384") catch unreachable;
                messages.writeString(&w, "nistp384") catch unreachable;
                messages.writeString(&w, &q) catch unreachable;
            },
            .ecdsa_p521 => |*kp| {
                const q = kp.public_key.toUncompressedSec1();
                messages.writeString(&w, "ecdsa-sha2-nistp521") catch unreachable;
                messages.writeString(&w, "nistp521") catch unreachable;
                messages.writeString(&w, &q) catch unreachable;
            },
            .mldsa44_ed25519 => |*kp| {
                messages.writeString(&w, mldsa_ed25519.name) catch unreachable;
                messages.writeString(&w, &kp.public_key) catch unreachable;
            },
            .mldsa87_p384 => |*kp| {
                messages.writeString(&w, mldsa_p384.name) catch unreachable;
                messages.writeString(&w, &kp.public_key) catch unreachable;
            },
        }
        return gpa.dupe(u8, w.buffered());
    }

    /// Sign `exchange_hash` (`H`) with this host key, returning the SSH
    /// signature wire blob `string(sig-type-name) || string(raw-signature-
    /// bytes)` (RFC 4253 §6.6):
    ///   - ed25519: `sig-type-name = "ssh-ed25519"`, raw bytes = the 64-byte
    ///     `std.crypto.sign.Ed25519` signature (no domain-separation context
    ///     per RFC 8709).
    ///   - rsa: `sig-type-name = "rsa-sha2-256"` or `"rsa-sha2-512"` (per
    ///     `self.rsa.hash`), raw bytes = `rsa.signPkcs1v15(secret_key,
    ///     Sha256|Sha512, exchange_hash, out)` (RFC 8332 §3).
    ///   - ecdsa_p256: `sig-type-name = "ecdsa-sha2-nistp256"`, raw bytes =
    ///     `mpint(r) || mpint(s)` (RFC 5656 §3.1.2 — NOT the raw 64-byte
    ///     fixed-width form; `transport.zig`'s `verifySignature` decodes this
    ///     mpint pair back out on the client side).
    ///
    /// A key that `fromOpenSSH` loaded always signs. One put together by
    /// hand may not: `error.InvalidPrivateKey` (see `SignError`), where it
    /// used to panic.
    pub fn sign(self: *const HostKey, gpa: std.mem.Allocator, exchange_hash: []const u8) SignError![]u8 {
        return self.signWithHash(gpa, exchange_hash, null);
    }

    pub const SignError = std.mem.Allocator.Error || SignBodyError;

    const SignBodyError = error{
        /// The key cannot sign: an ed25519 pair whose public half is not
        /// the one inside its secret key (halves of two pairs), a private
        /// scalar outside [1, n - 1], an rsa key the `rsa` module refuses.
        /// Only a key assembled by hand gets here; `check` tells before
        /// the first signature.
        InvalidPrivateKey,
    };

    /// `sign`, with an rsa key signing under `rsa_hash` instead of its own
    /// `.hash` (`null`: its own) — how `userauth` honours RFC 8308
    /// `server-sig-algs` without copying the key. Other key types ignore it.
    pub fn signWithHash(self: *const HostKey, gpa: std.mem.Allocator, data: []const u8, rsa_hash: ?RsaHash) SignError![]u8 {
        var buf: [sig_blob_buf_len]u8 = undefined;
        // std's ML-DSA keeps its expanded key, matrix and masking vectors on
        // the stack: the hybrid key types get deeper burns, so an ed25519 or
        // ecdsa signature does not pay for zeroing it.
        const R = SignBodyError![]const u8;
        const blob = try switch (self.*) {
            .mldsa44_ed25519 => burn.run(burn.sign_mldsa_burn, R, signBody, .{ self, data, rsa_hash, &buf }),
            .mldsa87_p384 => burn.run(burn.sign_mldsa87_burn, R, signBody, .{ self, data, rsa_hash, &buf }),
            else => burn.run(burn.sign_burn, R, signBody, .{ self, data, rsa_hash, &buf }),
        };
        return gpa.dupe(u8, blob);
    }

    pub const CheckError = error{
        /// The private half does not give the stored public half (ed25519, ecdsa, the hybrid keys), or its
        /// signature does not verify under it (rsa).
        InvalidPrivateKey,
        /// rsa only: no randomness to blind the trial signature.
        EntropyFailure,
    };

    /// Whether the two halves of this key belong together, for every key type: the public half is derived again from
    /// the private one and compared; an rsa key, which has no such derivation, compares (n, e) and makes and verifies
    /// one signature. For a program to call once when it starts, on each key it serves: `serverHandshake` only
    /// compares what is stored (an ed25519 or rsa mismatch), because this costs a key generation or a signature.
    ///
    /// A key that `fromOpenSSH` loaded passes; this is for one assembled by hand or read from somewhere else.
    ///
    /// **Stack:** as loading the same key type (see `HostKey.mldsa44_ed25519` and `mldsa87_p384`).
    // burn-arms-ok: `setFromSeed` in the hybrid arm burns its own frames, and `derived` is wiped.
    pub fn check(self: *const HostKey) CheckError!void {
        return switch (self.*) {
            // Burns its own frames, deeper than the others need (`setFromSeed`).
            .mldsa44_ed25519 => |*kp| checkHybrid(mldsa_ed25519, kp),
            .mldsa87_p384 => |*kp| checkHybrid(mldsa_p384, kp),
            else => burn.run(burn.load_burn, CheckError!void, checkBody, .{self}),
        };
    }

    fn checkBody(self: *const HostKey) CheckError!void {
        checkHostKeyHalves(self) catch return error.InvalidPrivateKey;
        switch (self.*) {
            .ed25519 => |*kp| {
                var derived = Ed25519.KeyPair.generateDeterministic(kp.secret_key.bytes[0..Ed25519.KeyPair.seed_length].*) catch
                    return error.InvalidPrivateKey;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&derived));
                if (!std.mem.eql(u8, &derived.public_key.toBytes(), &kp.public_key.toBytes())) return error.InvalidPrivateKey;
            },
            .rsa => |*r| {
                const probe = "ssh host key check";
                var buf: [rsa.max_modulus_len]u8 = undefined;
                const sig = rsa.signPkcs1v15(&r.secret_key, Sha256, probe, &buf) catch |e| return switch (e) {
                    error.EntropyFailure => error.EntropyFailure,
                    else => error.InvalidPrivateKey,
                };
                rsa.verifyPkcs1v15(r.public_key, Sha256, probe, sig) catch return error.InvalidPrivateKey;
            },
            .ecdsa_p256 => |*kp| try checkEcdsa(EcdsaP256, kp),
            .ecdsa_p384 => |*kp| try checkEcdsa(EcdsaP384, kp),
            .ecdsa_p521 => |*kp| {
                var derived = EcdsaP521.KeyPair.fromSecretKey(kp.secret_key) catch return error.InvalidPrivateKey;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&derived));
                if (!std.mem.eql(u8, &derived.public_key.toUncompressedSec1(), &kp.public_key.toUncompressedSec1()))
                    return error.InvalidPrivateKey;
            },
            .mldsa44_ed25519, .mldsa87_p384 => unreachable, // `check`
        }
    }

    fn checkEcdsa(comptime E: type, kp: *const E.KeyPair) CheckError!void {
        var derived: E.KeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&derived));
        ecdsaPairBody(E, &derived, &kp.secret_key.bytes) catch return error.InvalidPrivateKey;
        if (!std.mem.eql(u8, &derived.public_key.toUncompressedSec1(), &kp.public_key.toUncompressedSec1()))
            return error.InvalidPrivateKey;
    }

    fn checkHybrid(comptime M: type, kp: *const M.KeyPair) CheckError!void {
        var derived: M.KeyPair = undefined;
        defer derived.zeroize();
        derived.setFromSeed(&kp.seed) catch return error.InvalidPrivateKey;
        if (!std.mem.eql(u8, &derived.public_key, &kp.public_key)) return error.InvalidPrivateKey;
    }

    /// The longest signature blob: `ssh-mldsa87-p384`'s
    /// `string name || string(at most 4733 bytes)`; `ssh-mldsa44-ed25519`'s
    /// is 2511, rsa-8192's ~1044.
    const sig_blob_buf_len = 4 + mldsa_p384.name.len + 4 + mldsa_p384.max_signature_length;

    /// A key the caller built can be refused by any signer below (a pair
    /// of two halves, a scalar out of range): that is an error for the
    /// caller, never a panic. Nothing is written to `buf` for such a key
    /// but the signer's own scratch, which the burn above covers.
    fn signBody(self: *const HostKey, data: []const u8, rsa_hash: ?RsaHash, buf: *[sig_blob_buf_len]u8) SignBodyError![]const u8 {
        var w: std.Io.Writer = .fixed(buf);
        switch (self.*) {
            .ed25519 => |*kp| {
                // std compares the two stored public halves first
                // (`error.KeyMismatch`).
                const sig = kp.sign(data, null) catch return error.InvalidPrivateKey;
                messages.writeString(&w, "ssh-ed25519") catch unreachable;
                messages.writeString(&w, &sig.toBytes()) catch unreachable;
            },
            .rsa => |*r| {
                var sbuf: [rsa.max_modulus_len]u8 = undefined;
                const raw = (switch (rsa_hash orelse r.hash) {
                    .sha2_256 => rsa.signPkcs1v15(&r.secret_key, Sha256, data, &sbuf),
                    .sha2_512 => rsa.signPkcs1v15(&r.secret_key, Sha512, data, &sbuf),
                    // Every error here is the key's: a CRT half that does not
                    // belong (`FaultDetected`), a modulus too short for the
                    // hash. `EntropyFailure` is in the set for the blinded
                    // form only; this one draws nothing.
                }) catch return error.InvalidPrivateKey;
                messages.writeString(&w, self.algorithmNameFor(rsa_hash)) catch unreachable;
                messages.writeString(&w, raw) catch unreachable;
            },
            .ecdsa_p256 => |*kp| try signEcdsa(p256_mod.EcdsaP256Sha256, &kp.secret_key.bytes, "ecdsa-sha2-nistp256", data, &w),
            .ecdsa_p384 => |*kp| try signEcdsa(p384_mod.EcdsaP384Sha384, &kp.secret_key.bytes, "ecdsa-sha2-nistp384", data, &w),
            .ecdsa_p521 => |*kp| {
                const sig = kp.sign(data, null) catch return error.InvalidPrivateKey;
                writeEcdsaSig("ecdsa-sha2-nistp521", &sig.r, &sig.s, &w);
            },
            .mldsa44_ed25519 => |*kp| try signHybrid(kp, data, &w),
            .mldsa87_p384 => |*kp| try signHybrid87(kp, data, &w),
        }
        return w.buffered();
    }
};

/// `string "ssh-mldsa44-ed25519" || string(mldsa_sig || ed25519_sig)`.
/// `noinline`: inlined, its 2.4 KiB signature and the ML-DSA frames it
/// pulls in widened `signBody`'s frame for every key type (the ecdsa-p384
/// signature then ran past `sign_burn`, stack probe 2026-12-04).
noinline fn signHybrid(kp: *const mldsa_ed25519.KeyPair, data: []const u8, w: *std.Io.Writer) error{InvalidPrivateKey}!void {
    var sig: [mldsa_ed25519.signature_length]u8 = undefined;
    kp.sign(data, &sig) catch return error.InvalidPrivateKey;
    messages.writeString(w, mldsa_ed25519.name) catch unreachable;
    messages.writeString(w, &sig) catch unreachable;
}

/// `string "ssh-mldsa87-p384" || string(mldsa_sig || mpint r || mpint s)`.
/// `noinline` for `signHybrid`'s reason.
noinline fn signHybrid87(kp: *const mldsa_p384.KeyPair, data: []const u8, w: *std.Io.Writer) error{InvalidPrivateKey}!void {
    var buf: [mldsa_p384.max_signature_length]u8 = undefined;
    const sig = kp.sign(data, &buf) catch return error.InvalidPrivateKey;
    messages.writeString(w, mldsa_p384.name) catch unreachable;
    messages.writeString(w, sig) catch unreachable;
}

/// Signs through the sibling curve module `S` with the scalar of a std pair.
fn signEcdsa(comptime S: type, scalar: *const [S.SecretKey.encoded_length]u8, comptime name: []const u8, data: []const u8, w: *std.Io.Writer) error{InvalidPrivateKey}!void {
    var sk: S.SecretKey = .{ .bytes = scalar.* };
    defer std.crypto.secureZero(u8, &sk.bytes);
    var sig: S.Signature = undefined;
    S.signWithSecretKey(&sig, &sk, data, null) catch return error.InvalidPrivateKey;
    writeEcdsaSig(name, &sig.r, &sig.s, w);
}

/// The std ECDSA key pair `E.KeyPair` (P-256 or P-384) of the big-endian
/// private scalar `scalar`, its public point computed by the `p256` / `p384`
/// module. Use this instead of `E.KeyPair.fromSecretKey`: in a program that
/// multiplies only the base point, std's field addition is compiled to a
/// branch on a borrow bit of the unblinded intermediate point.
/// `error.InvalidPrivateKey` for a scalar outside [1, n - 1]; `out` is then
/// zeroed.
pub fn ecdsaPairFromScalar(comptime E: type, out: *E.KeyPair, scalar: *const [E.SecretKey.encoded_length]u8) error{InvalidPrivateKey}!void {
    burn.run(burn.sign_burn, error{InvalidPrivateKey}!void, ecdsaPairBody, .{ E, out, scalar }) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
}

fn ecdsaPairBody(comptime E: type, out: *E.KeyPair, scalar: *const [E.SecretKey.encoded_length]u8) error{InvalidPrivateKey}!void {
    const S, const order = switch (E) {
        EcdsaP256 => .{ p256_mod.EcdsaP256Sha256, p256_mod.P256.scalar },
        EcdsaP384 => .{ p384_mod.EcdsaP384Sha384, p384_mod.P384.scalar },
        else => @compileError("ecdsaPairFromScalar: std's ECDSA P-256 or P-384"),
    };
    // p256 and std take a scalar >= n here and refuse it only when signing.
    order.rejectNonCanonical(scalar.*, .big) catch return error.InvalidPrivateKey;
    var sk: S.SecretKey = .{ .bytes = scalar.* };
    defer std.crypto.secureZero(u8, &sk.bytes);
    var pair: S.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    S.KeyPair.fromSecretKeyInto(&pair, &sk) catch return error.InvalidPrivateKey;
    out.secret_key.bytes = scalar.*;
    const sec1 = pair.public_key.toUncompressedSec1();
    std.valgrind.memcheck.makeMemDefined(&sec1); // ctgrind: the public key is public
    out.public_key = E.PublicKey.fromSec1(&sec1) catch return error.InvalidPrivateKey;
}

/// RFC 5656 §3.1.2 signature blob: `string name || string(mpint r || mpint s)`
/// (NOT the fixed-width form; `transport.verifyEcdsa` reads it back).
fn writeEcdsaSig(name: []const u8, r: []const u8, s: []const u8, w: *std.Io.Writer) void {
    var inner_buf: [160]u8 = undefined; // P-521: 2 x (4 + 1 + 66)
    var iw: std.Io.Writer = .fixed(&inner_buf);
    messages.writeMpint(&iw, r) catch unreachable;
    messages.writeMpint(&iw, s) catch unreachable;
    messages.writeString(w, name) catch unreachable;
    messages.writeString(w, iw.buffered()) catch unreachable;
}

// ── openssh-key-v1 container parsing (ed25519 + type dispatch) ──────────────

/// Decode the base64 body of the first `-----BEGIN OPENSSH PRIVATE KEY-----`
/// PEM block in `text` into `out`, through `keycodec.pem`: a body is crossed by a
/// scan for its END line's first '-', never a Boyer-Moore-Horspool search
/// over key text, and decoded by `b64ct` in constant time straight into
/// `out` (the caller wipes it). `InvalidPem` for a missing or garbled END
/// line, a body that is not padded base64 (whitespace ignored), or one that
/// decodes to more than `out` holds.
fn pemDecodeOpensshBlock(text: []const u8, out: []u8) HostKey.FromOpenSSHError![]u8 {
    // A malformed block of another label BEFORE the key (a BEGIN line without
    // its END) is walked past, as the literal-marker search before keycodec
    // did and as Go's `pem.Decode` does (delta audit F F1). After
    // an error the iterator stands just past that block's BEGIN, so the walk
    // always moves on. A broken OPENSSH block itself stays `InvalidPem`, even
    // when a good one follows.
    var it: keycodec.pem.Iterator = .init(text);
    var broken = false;
    while (true) {
        const block = (it.next() catch {
            // `it.pos` is at the broken block's label: a broken OPENSSH
            // block is the error, never skipped for a later good one.
            if (std.mem.startsWith(u8, text[it.pos..], "OPENSSH PRIVATE KEY-----")) return error.InvalidPem;
            broken = true;
            continue;
        }) orelse break;
        if (std.mem.eql(u8, block.label, "OPENSSH PRIVATE KEY")) return block.decode(out) catch error.InvalidPem;
    }
    return if (broken) error.InvalidPem else error.MissingPemBlock;
}

const ContainerHeader = struct {
    ciphername: []const u8,
    kdfname: []const u8,
    kdfoptions: []const u8,
    /// Public-key blob #1 — always plaintext, even in an encrypted container.
    public_blob: []const u8,
    /// The (possibly encrypted) private-keys section.
    private_section: []const u8,
};

/// Parse the openssh-key-v1 container framing (OpenSSH `PROTOCOL.key`):
/// magic `"openssh-key-v1\x00"`, cipher/kdf strings, nkeys (must be 1), the
/// public-key blob and the private-keys section.
fn parseContainerHeader(bin: []const u8) HostKey.FromOpenSSHError!ContainerHeader {
    const magic = "openssh-key-v1\x00";
    if (bin.len < magic.len or !std.mem.eql(u8, bin[0..magic.len], magic))
        return error.InvalidOpenSSH;
    var cur = WireCursor{ .b = bin, .i = magic.len };
    const ciphername = cur.string() catch return error.InvalidOpenSSH;
    const kdfname = cur.string() catch return error.InvalidOpenSSH;
    const kdfoptions = cur.string() catch return error.InvalidOpenSSH;
    if (cur.i + 4 > bin.len) return error.InvalidOpenSSH;
    const nkeys = std.mem.readInt(u32, bin[cur.i..][0..4], .big);
    cur.i += 4;
    if (nkeys != 1) return error.InvalidOpenSSH;
    const public_blob = cur.string() catch return error.InvalidOpenSSH;
    const private_section = cur.string() catch return error.InvalidOpenSSH;
    if (cur.i != bin.len) return error.InvalidOpenSSH;
    return .{
        .ciphername = ciphername,
        .kdfname = kdfname,
        .kdfoptions = kdfoptions,
        .public_blob = public_blob,
        .private_section = private_section,
    };
}

/// Parse an ed25519 private key from an openssh-key-v1 container, plain
/// (cipher/kdf `"none"`, what deployed host keys like
/// `/etc/ssh/ssh_host_ed25519_key` use) or passphrase-protected (bcrypt +
/// aes256-ctr/-cbc, `ssh-keygen -N`;, decrypted by the sibling `rsa`
/// module's `opensshDecryptSection` as Go's x/crypto/ssh does for every
/// key type). A wrong or empty passphrase is `error.IncorrectPassphrase`.
///
/// Private-keys section layout (all RFC 4251 §5 primitives): `uint32`
/// checkint1 == `uint32` checkint2, `string` keytype `"ssh-ed25519"`,
/// `string` 32-byte pubkey, `string` 64-byte (seed || pubkey) — exactly the
/// `std.crypto.sign.Ed25519.SecretKey` encoding — `string` comment, then
/// deterministic padding bytes `0x01, 0x02, ...`.
///
/// The key pair is written to `out`; on error `out` is zeroed.
pub fn parseEd25519OpenSSH(out: *Ed25519.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    burn.run(burn.load_burn, HostKey.FromOpenSSHError!void, parseEd25519Body, .{ out, bin, passphrase }) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
}

fn parseEd25519Body(out: *Ed25519.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    const hdr = try parseContainerHeader(bin);
    var dec_buf: [16 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &dec_buf);
    const sec = try rsa.opensshDecryptSection(&dec_buf, hdr.ciphername, hdr.kdfname, hdr.kdfoptions, hdr.private_section, passphrase);

    var cur = WireCursor{ .b = sec.plain };
    if (cur.b.len < 8) return error.InvalidOpenSSH;
    const check1 = std.mem.readInt(u32, cur.b[0..4], .big);
    const check2 = std.mem.readInt(u32, cur.b[4..8], .big);
    cur.i = 8;
    // Matching checkints are how OpenSSH detects a good passphrase; in a
    // plain container a mismatch can only be corruption.
    if (check1 != check2) return if (sec.encrypted) error.IncorrectPassphrase else error.InvalidOpenSSH;

    const keytype = cur.string() catch return error.InvalidOpenSSH;
    if (!std.mem.eql(u8, keytype, "ssh-ed25519")) return error.UnsupportedKeyType;
    const pub_bytes = cur.string() catch return error.InvalidOpenSSH;
    const priv_bytes = cur.string() catch return error.InvalidOpenSSH;
    _ = cur.string() catch return error.InvalidOpenSSH; // comment
    if (pub_bytes.len != 32 or priv_bytes.len != 64) return error.InvalidPrivateKey;
    // priv = 32-byte seed || 32-byte public key; the copies must agree.
    if (!std.mem.eql(u8, priv_bytes[32..64], pub_bytes)) return error.InvalidPrivateKey;
    // Deterministic padding to the cipher block size (8 for "none", 16 for AES).
    const pad = cur.b[cur.i..];
    if (pad.len >= sec.block_len) return error.InvalidOpenSSH;
    for (pad, 0..) |b, i| {
        if (b != @as(u8, @intCast(i + 1))) return error.InvalidOpenSSH;
    }

    // Derive the pair from the seed and require the container's public key
    // to match. Not `KeyPair.fromSecretKey`: std 0.16 re-derives the public
    // key there only under runtime safety (ed25519.zig:358), so in
    // ReleaseFast/ReleaseSmall it took the container's copy and this check
    // compared that copy with itself — a seed/public mismatch loaded and
    // advertised a key its own signatures do not verify under.
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    out.* = Ed25519.KeyPair.generateDeterministic(priv_bytes[0..32].*) catch return error.InvalidPrivateKey;
    if (!std.mem.eql(u8, &out.public_key.toBytes(), pub_bytes)) return error.InvalidPrivateKey;
}

test "parseEd25519Body: a seed that does not derive the container's public key is refused in every mode" {
    // Container whose two public copies agree with each other but belong to
    // ANOTHER seed.
    const t = std.testing;
    const kp_a = try Ed25519.KeyPair.generateDeterministic(@splat(0xa1));
    const kp_b = try Ed25519.KeyPair.generateDeterministic(@splat(0xb2));
    const pub_b = kp_b.public_key.toBytes();
    var priv64: [64]u8 = undefined;
    @memcpy(priv64[0..32], kp_a.secret_key.seed()[0..]);
    @memcpy(priv64[32..], &pub_b);

    var priv_buf: [256]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&priv_buf);
    try pw.writeAll(&[_]u8{ 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 });
    try messages.writeString(&pw, "ssh-ed25519");
    try messages.writeString(&pw, &pub_b);
    try messages.writeString(&pw, &priv64);
    try messages.writeString(&pw, ""); // comment
    var i: u8 = 1;
    while (pw.end % 8 != 0) : (i += 1) try pw.writeByte(i); // "none" pads to 8

    var bin: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&bin);
    try w.writeAll("openssh-key-v1\x00");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "");
    try w.writeAll(&[_]u8{ 0, 0, 0, 1 });
    try messages.writeString(&w, ""); // public blob (not consulted by this parser)
    try messages.writeString(&w, pw.buffered());

    var kp: Ed25519.KeyPair = undefined;
    try t.expectError(error.InvalidPrivateKey, parseEd25519Body(&kp, w.buffered(), ""));
    // The consistent container (seed A, public A) still loads.
    const off = std.mem.find(u8, w.buffered(), &pub_b).?;
    @memcpy(bin[off..][0..32], &kp_a.public_key.toBytes());
    const off2 = std.mem.findPos(u8, w.buffered(), off + 32, &pub_b).?;
    @memcpy(bin[off2..][0..32], &kp_a.public_key.toBytes());
    try parseEd25519Body(&kp, w.buffered(), "");
    try t.expectEqualSlices(u8, &kp_a.public_key.toBytes(), &kp.public_key.toBytes());
}

/// Parse an `ecdsa-sha2-nistp256` private key from an openssh-key-v1
/// container, plain or passphrase-protected — same container handling as
/// `parseEd25519OpenSSH` right above.
///
/// Private-keys section layout (RFC 5656 §3.1 + OpenSSH `PROTOCOL.key`):
/// `uint32` checkint1 == `uint32` checkint2, `string` keytype
/// `"ecdsa-sha2-nistp256"`, `string` curve name `"nistp256"`, `string` Q
/// (uncompressed SEC1 public point — re-derived from `d` below and checked
/// against this, not trusted directly), `string` d (the private scalar, big
/// -endian mpint-style with an optional leading zero byte), `string`
/// comment, then deterministic padding.
///
/// A1 audit sibling finding — this is A1 audit S4+S5: `HostKey`
/// already has the `.ecdsa_p256` variant and `publicBlob`/`sign` already
/// implement it; the loader was the only gap. `example-apps/ssh-demo` grew
/// its own copy of exactly this parser to work around it (`main.zig`'s
/// `parseEcdsaP256OpenSSH`, marked "MODULE GAP, worked around here rather
/// than fought") — this closes the gap at its source instead.
///
/// The key pair is written to `out`; on error `out` is zeroed.
pub fn parseEcdsaP256OpenSSH(out: *EcdsaP256.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    burn.run(burn.load_burn, HostKey.FromOpenSSHError!void, parseEcdsaP256Body, .{ out, bin, passphrase }) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
}

/// `parseEcdsaP256OpenSSH` for `ecdsa-sha2-nistp384`.
pub fn parseEcdsaP384OpenSSH(out: *EcdsaP384.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    burn.run(burn.load_burn, HostKey.FromOpenSSHError!void, parseEcdsaP384Body, .{ out, bin, passphrase }) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
}

fn parseEcdsaP256Body(out: *EcdsaP256.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    return parseEcdsaBody(EcdsaP256, "ecdsa-sha2-nistp256", "nistp256", out, bin, passphrase);
}

fn parseEcdsaP384Body(out: *EcdsaP384.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    return parseEcdsaBody(EcdsaP384, "ecdsa-sha2-nistp384", "nistp384", out, bin, passphrase);
}

fn parseEcdsaBody(
    comptime E: type,
    comptime key_name: []const u8,
    comptime curve_name: []const u8,
    out: *E.KeyPair,
    bin: []const u8,
    passphrase: []const u8,
) HostKey.FromOpenSSHError!void {
    const hdr = try parseContainerHeader(bin);
    var dec_buf: [16 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &dec_buf);
    const sec = try rsa.opensshDecryptSection(&dec_buf, hdr.ciphername, hdr.kdfname, hdr.kdfoptions, hdr.private_section, passphrase);

    var cur = WireCursor{ .b = sec.plain };
    if (cur.b.len < 8) return error.InvalidOpenSSH;
    const check1 = std.mem.readInt(u32, cur.b[0..4], .big);
    const check2 = std.mem.readInt(u32, cur.b[4..8], .big);
    cur.i = 8;
    if (check1 != check2) return if (sec.encrypted) error.IncorrectPassphrase else error.InvalidOpenSSH;

    const keytype = cur.string() catch return error.InvalidOpenSSH;
    if (!std.mem.eql(u8, keytype, key_name)) return error.UnsupportedKeyType;
    const curve = cur.string() catch return error.InvalidOpenSSH;
    // The curve must be the one the type names — same "unsupported, not
    // malformed" verdict the type dispatch above uses.
    if (!std.mem.eql(u8, curve, curve_name)) return error.UnsupportedKeyType;
    _ = cur.string() catch return error.InvalidOpenSSH; // Q — rebuilt from d below, not trusted
    const d_wire = cur.string() catch return error.InvalidOpenSSH;
    _ = cur.string() catch return error.InvalidOpenSSH; // comment
    // Deterministic padding to the cipher block size — same check as
    // parseEd25519OpenSSH above.
    const pad = cur.b[cur.i..];
    if (pad.len >= sec.block_len) return error.InvalidOpenSSH;
    for (pad, 0..) |b, i| {
        if (b != @as(u8, @intCast(i + 1))) return error.InvalidOpenSSH;
    }

    // `d` is mpint-encoded: big-endian magnitude, with a leading zero byte
    // only when the top bit would otherwise read as a sign bit. Strip it and
    // right-align into the fixed-width scalar `SecretKey.fromBytes` wants.
    var scalar: [E.SecretKey.encoded_length]u8 = @splat(0);
    const trimmed = std.mem.trimStart(u8, d_wire, &.{0});
    if (trimmed.len > scalar.len or trimmed.len == 0) return error.InvalidPrivateKey;
    @memcpy(scalar[scalar.len - trimmed.len ..], trimmed);
    defer std.crypto.secureZero(u8, &scalar);

    if (E == EcdsaP521) {
        const sk = E.SecretKey.fromBytes(scalar) catch return error.InvalidPrivateKey;
        out.* = E.KeyPair.fromSecretKey(sk) catch return error.InvalidPrivateKey;
    } else try ecdsaPairBody(E, out, &scalar);
    // Do not trust the parsed `d` (or the container's own `Q`, which is never
    // even read into a value above): rebuild K_S through publicBlob and
    // require it to equal the container's plaintext public blob byte for
    // byte, the same cross-check `fromOpenSSH`'s rsa branch already does for
    // (e, n) and this file's own `parseEd25519OpenSSH` does for the seed.
    var pb_buf: [1024]u8 = undefined;
    var pb_w: std.Io.Writer = .fixed(&pb_buf);
    messages.writeString(&pb_w, key_name) catch unreachable;
    messages.writeString(&pb_w, curve_name) catch unreachable;
    messages.writeString(&pb_w, &out.public_key.toUncompressedSec1()) catch unreachable;
    if (!std.mem.eql(u8, pb_w.buffered(), hdr.public_blob)) return error.InvalidPrivateKey;
}

/// Parse an `ssh-mldsa44-ed25519` private key from an openssh-key-v1
/// container, plain or passphrase-protected — the container handling of
/// `parseEd25519OpenSSH`.
///
/// Needs at least 512 KiB of free stack (`burn.load_mldsa_burn` is a 320 KiB
/// local array and std's ML-DSA frames reach about as deep; see
/// `HostKey.mldsa44_ed25519`).
///
/// Private-keys section layout (draft-miller-sshm-mldsa44-ed25519-
/// composite-sigs-00 §4.2, OpenSSH `ssh-mldsa-eddsa.c`
/// `ssh_mldsa44_ed25519_serialize_private`): `uint32` checkint1 == `uint32`
/// checkint2, `string` keytype `"ssh-mldsa44-ed25519"`, `string` the
/// 1344-byte public key, `string` the 64-byte `mldsa_seed || ed25519_seed`,
/// `string` comment, then deterministic padding. The pair is re-derived from
/// the seeds and its public key must equal the section's copy and the
/// container's plaintext public blob, as for the other key types.
///
/// The key pair is written to `out`; on error `out` is zeroed.
pub fn parseMldsa44Ed25519OpenSSH(out: *mldsa_ed25519.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    burn.run(burn.load_mldsa_burn, HostKey.FromOpenSSHError!void, parseHybridBody, .{ mldsa_ed25519, out, bin, passphrase }) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
}

/// `parseMldsa44Ed25519OpenSSH` for `ssh-mldsa87-p384` (OpenSSH
/// `ssh_mldsa87_p384_serialize_private`): the public key string is 2693
/// bytes, the private one `mldsa_seed[32] || mpint d`. For the stack it needs
/// see `HostKey.mldsa87_p384`.
pub fn parseMldsa87P384OpenSSH(out: *mldsa_p384.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    burn.run(burn.load_mldsa87_burn, HostKey.FromOpenSSHError!void, parseHybridBody, .{ mldsa_p384, out, bin, passphrase }) catch |e| {
        std.crypto.secureZero(u8, std.mem.asBytes(out));
        return e;
    };
}

fn parseHybridBody(comptime M: type, out: *M.KeyPair, bin: []const u8, passphrase: []const u8) HostKey.FromOpenSSHError!void {
    const hdr = try parseContainerHeader(bin);
    var dec_buf: [16 * 1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &dec_buf);
    const sec = try rsa.opensshDecryptSection(&dec_buf, hdr.ciphername, hdr.kdfname, hdr.kdfoptions, hdr.private_section, passphrase);

    var cur = WireCursor{ .b = sec.plain };
    if (cur.b.len < 8) return error.InvalidOpenSSH;
    const check1 = std.mem.readInt(u32, cur.b[0..4], .big);
    const check2 = std.mem.readInt(u32, cur.b[4..8], .big);
    cur.i = 8;
    if (check1 != check2) return if (sec.encrypted) error.IncorrectPassphrase else error.InvalidOpenSSH;

    const keytype = cur.string() catch return error.InvalidOpenSSH;
    if (!std.mem.eql(u8, keytype, M.name)) return error.UnsupportedKeyType;
    const pub_bytes = cur.string() catch return error.InvalidOpenSSH;
    const private = cur.string() catch return error.InvalidOpenSSH;
    _ = cur.string() catch return error.InvalidOpenSSH; // comment
    var seed: [M.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    if (pub_bytes.len != M.public_length or !M.privateFromWire(&seed, private))
        return error.InvalidPrivateKey;
    const pad = cur.b[cur.i..];
    if (pad.len >= sec.block_len) return error.InvalidOpenSSH;
    for (pad, 0..) |b, i| {
        if (b != @as(u8, @intCast(i + 1))) return error.InvalidOpenSSH;
    }

    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    out.setFromSeed(&seed) catch return error.InvalidPrivateKey;
    if (!std.mem.eql(u8, &out.public_key, pub_bytes)) return error.InvalidPrivateKey;
    var pb_buf: [3072]u8 = undefined;
    var pb_w: std.Io.Writer = .fixed(&pb_buf);
    messages.writeString(&pb_w, M.name) catch unreachable;
    messages.writeString(&pb_w, &out.public_key) catch unreachable;
    if (!std.mem.eql(u8, pb_w.buffered(), hdr.public_blob)) return error.InvalidPrivateKey;
}

/// The identity a server key exchange signs as: a host key, and optionally
/// an OpenSSH host certificate for it (`certs`; `K_S` is then the
/// certificate, the exchange hash still signed by the key under the plain
/// algorithm). Borrowed for the exchange.
pub const HostIdentity = struct {
    key: *const HostKey,
    certificate: ?[]const u8 = null,

    pub fn of(key: *const HostKey) HostIdentity {
        return .{ .key = key };
    }

    /// `K_S`, allocated with `gpa`.
    pub fn publicBlob(self: HostIdentity, gpa: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        if (self.certificate) |c| return gpa.dupe(u8, c);
        return self.key.publicBlob(gpa);
    }
};

// The plain-key entry points (no certificate): `…As` with `HostIdentity.of(host_key)`.

pub fn curve25519KexServer(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host_key: *const HostKey,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    return curve25519KexServerAs(out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, .of(host_key), gpa);
}

pub fn ecdhNistKexServer(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host_key: *const HostKey,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    return ecdhNistKexServerAs(out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, .of(host_key), gpa, kex_name);
}

pub fn dhGroupKexServer(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host_key: *const HostKey,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    return dhGroupKexServerAs(out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, .of(host_key), gpa, kex_name);
}

pub fn dhGexKexServer(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host_key: *const HostKey,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    return dhGexKexServerAs(out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, .of(host_key), gpa);
}

pub fn mlkem768x25519KexServer(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host_key: *const HostKey,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    return mlkem768x25519KexServerAs(out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, .of(host_key), gpa);
}

/// A host certificate the server presents for one of its host keys
/// (`ServerConfig.host_certificates`).
pub const HostCertificate = struct {
    /// The key the certificate certifies; an element of
    /// `ServerConfig.host_keys` (compared by address).
    key: *const HostKey,
    /// The certificate blob (`ssh-keygen -s` output, base64-decoded), borrowed.
    certificate: []const u8,
};

// ── server configuration ────────────────────────────────────────────────────

/// Server-side handshake configuration, the responder-role counterpart of
/// what the client passes inline to `transport.Transport.clientHandshake`
/// (a `HostKeyVerifier` callback) — the server instead offers a fixed set of
/// host keys it can sign with.
pub const ServerConfig = struct {
    /// Host keys this server can authenticate itself with, most-preferred
    /// first. `serverHandshake` picks the first algorithm on the *client's*
    /// `server_host_key_algorithms` name-list for which a key is loaded
    /// here (RFC 4253 §7.1 negotiation is client-preference-ordered).
    ///
    /// An ed25519 or rsa key whose public and secret halves are not of one
    /// pair is refused by `serverHandshake` with `error.UnsupportedAlgorithm`.
    host_keys: []const HostKey,
    /// OpenSSH host certificates (`certs`, `ssh-keygen -s -h`) for keys in
    /// `host_keys`, offered ahead of the plain keys (OpenSSH's order) to a
    /// client that lists the certificate algorithm. Each must certify an
    /// element of `host_keys` (by address) or `serverHandshake` refuses the
    /// configuration with `error.UnsupportedAlgorithm`; like `host_keys`
    /// they must outlive the transport. A certificate is sent as `K_S`, so a
    /// KEX reply carrying it must fit one packet frame
    /// (`transport.max_large_payload`): of any key type it does, up to about
    /// 13 KiB (`certs` takes 16 KiB). One longer than that, by hundreds of
    /// principals, ends each handshake in `error.PacketTooLarge`.
    host_certificates: []const HostCertificate = &.{},
    /// Our identification `softwareversion` (RFC 4253 §4.2) — same field
    /// name/shape as `transport.IdentificationString.softwareversion`.
    /// Defaults to the client's own constant so a server and client built
    /// from this same module advertise consistent software; a real server
    /// deployment will usually want to override it.
    server_software: []const u8 = transport.software_version,
    /// RFC 8308 §3.1 `server-sig-algs`: the public-key signature algorithms
    /// this server will accept for RFC 4252 `publickey` authentication, sent
    /// in SSH_MSG_EXT_INFO to any client that advertised `ext-info-c`.
    ///
    /// The default is everything `userauth.serveUserauth` can verify. Narrow
    /// it — do not widen it — when the caller's own `AuthorizedKeyCheck`
    /// refuses some of them: §3.1 says the server "MUST enumerate all public
    /// key algorithms it might accept", and a name here that the hook then
    /// refuses is worse than silence, because a client that owns only such a
    /// key will offer it, be rejected, and have no second choice. A server
    /// whose policy is "rsa-sha2-512 only" sets this to that one name and an
    /// OpenSSH client signs with SHA-512 the first time.
    ///
    /// Set to an empty slice to suppress the extension entirely (no
    /// SSH_MSG_EXT_INFO is sent at all — an empty `server-sig-algs` would
    /// claim this server accepts no public key, which is a different and
    /// false statement).
    server_sig_algs: []const []const u8 = &transport.public_key_algorithms,
    /// KEX methods, ciphers and MACs this server offers, most-preferred first
    /// (Go `ServerConfig.Config`); `serverHandshake` installs it as
    /// `Transport.algorithms`. `host_keys` in it is ignored here — the server
    /// offers the algorithms of the keys in `host_keys` above.
    algorithms: transport.Algorithms = .{},
};

// ── server-side (responder-role) key exchange ───────────────────────────────

/// curve25519-sha256 server side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it, std's
/// X25519 / ML-KEM / modexp frames included.
pub fn curve25519KexServerAs(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    try checkHostKeyHalves(host.key);
    return burn.run(burn.kex_x25519_burn, transport.TransportError!void, curve25519KexServerInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa });
}

fn curve25519KexServerInto(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    out.* = try curve25519KexServerBody(r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa);
}

/// Run the server side of curve25519-sha256 key exchange (RFC 8731): receive
/// SSH_MSG_KEX_ECDH_INIT (`Q_C`, the client's ephemeral public value),
/// generate our own ephemeral keypair (`Q_S`, seeded from `entropy`),
/// compute the shared secret `K` and exchange hash `H`
/// (identical SHA-256 formula/field order to `transport.zig`'s
/// `curve25519Kex`: `H = SHA256(V_C || V_S || I_C || I_S || K_S || Q_C ||
/// Q_S || K)` with every field `string`-framed except `K`, which is an
/// mpint), sign `H` with `host_key`, then send SSH_MSG_KEX_ECDH_REPLY
/// (`K_S`, `Q_S`, signature).
///
/// This is the genuinely new, server-only half of KEX — the client-side
/// counterpart (`transport.curve25519Kex`) sends `Q_C` first and then
/// verifies the reply's signature; this function receives `Q_C` first and
/// then produces the signature. Everything downstream of having `K`/`H`
/// (key derivation, cipher construction, the Binary Packet Protocol) is
/// reused from `transport.zig`, not reimplemented.
fn curve25519KexServerBody(
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!transport.KexResult {
    // SSH_MSG_KEX_ECDH_INIT: byte || string Q_C.
    var buf: [16384]u8 = undefined;
    const pkt = try transport.readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) return error.KexFailed;
    var cur = WireCursor{ .b = pkt.payload[1..] };
    const q_c = try cur.string();
    if (q_c.len != 32) return error.KexFailed;
    var q_c_arr: [32]u8 = undefined;
    @memcpy(&q_c_arr, q_c);

    // Our ephemeral X25519 keypair (seed from the OS CSPRNG, zeroed after).
    var seed: [32]u8 = undefined;
    entropy.fill(&seed);
    defer std.crypto.secureZero(u8, &seed);
    const kp = X25519.KeyPair.generateDeterministic(seed);
    const q_s = kp.public_key;

    var shared = X25519.scalarmult(kp.secret_key, q_c_arr) catch return error.KexFailed;
    defer std.crypto.secureZero(u8, &shared);

    var kmbuf: [4 + 33]u8 = undefined;
    defer std.crypto.secureZero(u8, &kmbuf);
    const k_mpint = encodeMpint(&kmbuf, &shared);

    const k_s = try host.publicBlob(gpa);
    defer gpa.free(k_s);

    // H = SHA256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K).
    var h: [32]u8 = undefined;
    {
        var sh = Sha256.init(.{});
        hashString(&sh, client_id);
        hashString(&sh, server_id);
        hashString(&sh, client_kexinit_payload);
        hashString(&sh, server_kexinit_payload);
        hashString(&sh, k_s);
        hashString(&sh, q_c);
        hashString(&sh, &q_s);
        sh.update(k_mpint); // K, already mpint-encoded
        sh.final(&h);
    }

    const sig = try signExchangeHash(host.key, gpa, &h);
    defer gpa.free(sig);

    // SSH_MSG_KEX_ECDH_REPLY: byte || string K_S || string Q_S || string sig.
    const obuf = try gpa.alloc(u8, 256 + 8 + k_s.len + sig.len);
    defer gpa.free(obuf);
    var ow: std.Io.Writer = .fixed(obuf);
    try ow.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&ow, k_s);
    try messages.writeString(&ow, &q_s);
    try messages.writeString(&ow, sig);
    try transport.writePacket(w, ciphers.w, entropy, ow.buffered());

    // Legacy path: `k_enc_len == 0` makes `buildCipher` mpint-encode the raw
    // shared secret (byte-identical to the pre-widening result).
    var res = transport.KexResult{ .shared_secret = shared, .hash_len = 32 };
    @memcpy(res.exchange_hash[0..32], &h);
    return res;
}

/// True for either negotiated curve25519 KEX name. Mirrors transport.zig's
/// private `isCurve25519Kex`.
fn isCurve25519Kex(name: []const u8) bool {
    return std.mem.eql(u8, name, "curve25519-sha256") or
        std.mem.eql(u8, name, "curve25519-sha256@libssh.org");
}

/// ecdh-sha2-nistp256 / -nistp384 server side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it.
pub fn ecdhNistKexServerAs(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    try checkHostKeyHalves(host.key);
    return burn.run(burn.kex_ecdh_burn, transport.TransportError!void, ecdhNistKexServerInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa, kex_name });
}

fn ecdhNistKexServerInto(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    switch (transport.EcdhNist.forName(kex_name) orelse return error.UnsupportedAlgorithm) {
        inline else => |c| try ecdhNistKexServerBody(c, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa),
    }
}

/// Run the server side of RFC 5656 §4 ECDH: receive SSH_MSG_KEX_ECDH_INIT
/// (`Q_C`), validate it, generate our ephemeral pair (`Q_S`), compute `K` and
/// `H` (`transport.ecdhNistFinish`, the client's formula), sign `H` with
/// `host_key`, send SSH_MSG_KEX_ECDH_REPLY (`K_S`, `Q_S`, signature).
fn ecdhNistKexServerBody(
    comptime c: transport.EcdhNist,
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    // SSH_MSG_KEX_ECDH_INIT: byte || string Q_C.
    var buf: [16384]u8 = undefined;
    const pkt = try transport.readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) return error.KexFailed;
    var cur = WireCursor{ .b = pkt.payload[1..] };
    const q_c = try cur.string();

    var kp = try transport.EcdhNistKeyPair(c).generate(entropy);
    defer kp.zeroize();
    var shared = try transport.ecdhNistShared(c, &kp.secret, q_c);
    defer std.crypto.secureZero(u8, &shared);

    const k_s = try host.publicBlob(gpa);
    defer gpa.free(k_s);

    out.* = .{};
    try transport.ecdhNistFinish(c, out, &shared, client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, q_c, &kp.public);

    // From here on a failure returns: the shared secret does not stay in
    // the result (a failed signature was a panic before 2026-12-30).
    errdefer out.zeroize();
    const sig = try signExchangeHash(host.key, gpa, out.hash());
    defer gpa.free(sig);

    // SSH_MSG_KEX_ECDH_REPLY: byte || string K_S || string Q_S || string sig.
    const obuf = try gpa.alloc(u8, 256 + 8 + k_s.len + sig.len);
    defer gpa.free(obuf);
    var ow: std.Io.Writer = .fixed(obuf);
    try ow.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&ow, k_s);
    try messages.writeString(&ow, &kp.public);
    try messages.writeString(&ow, sig);
    try transport.writePacket(w, ciphers.w, entropy, ow.buffered());
}

/// diffie-hellman-group14/16 server side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it, std's
/// X25519 / ML-KEM / modexp frames included.
pub fn dhGroupKexServerAs(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    try checkHostKeyHalves(host.key);
    return burn.run(burn.kex_dh_burn, transport.TransportError!void, dhGroupKexServerInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa, kex_name });
}

fn dhGroupKexServerInto(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    out.* = try dhGroupKexServerBody(r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa, kex_name);
}

/// Responder side of classic MODP Diffie-Hellman key exchange (RFC 4253 §8.1,
/// RFC 3526 groups `diffie-hellman-group14-sha256` /
/// `diffie-hellman-group16-sha512`), the server-role mirror of
/// `transport.dhGroupKex`: receive SSH_MSG_KEXDH_INIT (`e = g^x mod p`),
/// generate our own `y`/`f = g^y mod p`, compute `K = e^y mod p`, hash
/// `H = HASH(V_C‖V_S‖I_C‖I_S‖K_S‖e‖f‖K)` (SHA-256 group14 / SHA-512 group16),
/// sign `H`, and send SSH_MSG_KEXDH_REPLY (`K_S`, `f`, signature). The RFC 3526
/// primes + digest choice + modexp are reused from `transport.zig` (`DhGroup`,
/// `dhPowModPrime`) — not re-embedded here.
fn dhGroupKexServerBody(
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!transport.KexResult {
    const group = transport.DhGroup.forName(kex_name) orelse return error.UnsupportedAlgorithm;
    const g = [_]u8{2};

    // SSH_MSG_KEXDH_INIT: byte || mpint e.
    var buf: [16384]u8 = undefined;
    const pkt = try transport.readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) return error.KexFailed;
    var cur = WireCursor{ .b = pkt.payload[1..] };
    const e = std.mem.trimStart(u8, try cur.string(), &.{0});
    // 1 < e < p-1 (reject degenerate peer values — RFC 4253 §8. `e == p`
    // or `e == p-1` would force a known K on these safe-prime groups).
    if (group.rejectsDegeneratePeerValue(e)) return error.KexFailed;

    // Secret exponent y (constant-time modexp).
    var y: [transport.dh_exponent_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &y);
    transport.dhSecretExponent(entropy, &y);

    // f = g^y mod p, K = e^y mod p.
    var fbuf: [transport.dh_max_prime_len]u8 = undefined;
    const f = try transport.dhPowModPrime(group.prime, &g, &y, &fbuf);
    var kbuf: [transport.dh_max_prime_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &kbuf);
    const k_mag = try transport.dhPowModPrime(group.prime, e, &y, &kbuf);

    const k_s = try host.publicBlob(gpa);
    defer gpa.free(k_s);

    var res = transport.KexResult{};
    transport.dhGroupExchangeHash(&res, group.digest(), client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, e, f, k_mag);
    {
        var kw: std.Io.Writer = .fixed(&res.k_enc);
        messages.writeMpint(&kw, k_mag) catch return error.KexFailed;
        res.k_enc_len = @intCast(kw.buffered().len);
    }

    // From here on a failure returns: the shared secret does not stay in
    // the result (a failed signature was a panic before 2026-12-30).
    errdefer res.zeroize();
    const sig = try signExchangeHash(host.key, gpa, res.hash());
    defer gpa.free(sig);

    // SSH_MSG_KEXDH_REPLY: byte || string K_S || mpint f || string sig.
    const obuf = try gpa.alloc(u8, 8 + transport.dh_max_prime_len + 8 + k_s.len + sig.len);
    defer gpa.free(obuf);
    var ow: std.Io.Writer = .fixed(obuf);
    try ow.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&ow, k_s);
    try messages.writeMpint(&ow, f);
    try messages.writeString(&ow, sig);
    try transport.writePacket(w, ciphers.w, entropy, ow.buffered());

    return res;
}

/// diffie-hellman-group-exchange-sha256 server side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it.
pub fn dhGexKexServerAs(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    return dhGexKexServerDigest(.sha256, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa);
}

/// `dhGexKexServerAs` for the method digest `d` (`transport.gexDigest`).
fn dhGexKexServerDigest(
    d: transport.KexDigest,
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    try checkHostKeyHalves(host.key);
    return burn.run(burn.kex_gex_burn, transport.TransportError!void, dhGexKexServerBody, .{ d, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa });
}

/// Which of this module's fixed groups answers a GEX_REQUEST (min, n, max):
/// the RFC 3526 group14 (2048) or group16 (4096) prime, whichever the
/// request admits and lies closer to `n` (RFC 4419 §3: "the server should
/// select a group that best matches the client's request"). No moduli file:
/// like Go's server, this one offers fixed, well-known safe primes only.
pub fn gexServerGroup(min: u32, n: u32, max: u32) ?transport.DhGroup {
    if (min > n or n > max) return null;
    const g14 = transport.DhGroup.forName("diffie-hellman-group14-sha256").?;
    const g16 = transport.DhGroup.forName("diffie-hellman-group16-sha512").?;
    const ok14 = min <= 2048 and 2048 <= max;
    const ok16 = min <= 4096 and 4096 <= max;
    if (ok14 and (!ok16 or n <= 3072)) return g14;
    if (ok16) return g16;
    return null;
}

/// RFC 4419 §3 server: GEX_REQUEST → GEX_GROUP(p, 2) → GEX_INIT(e), checked
/// `1 < e < p-1` → GEX_REPLY(K_S, f, sig over H).
fn dhGexKexServerBody(
    d: transport.KexDigest,
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    const g = [_]u8{2};

    // SSH_MSG_KEX_DH_GEX_REQUEST: byte || uint32 min || uint32 n || uint32 max.
    var rbuf: [256]u8 = undefined;
    const rpkt = try transport.readKexPacket(r, ciphers, &rbuf);
    if (msgType(rpkt) != transport.msg_kex_dh_gex_request) return error.KexFailed;
    var rcur = WireCursor{ .b = rpkt.payload[1..] };
    const req = [3]u32{ try rcur.uint32(), try rcur.uint32(), try rcur.uint32() };
    const group = gexServerGroup(req[0], req[1], req[2]) orelse return error.KexFailed;

    // SSH_MSG_KEX_DH_GEX_GROUP: byte || mpint p || mpint g.
    {
        var gbuf: [16 + transport.dh_max_prime_len]u8 = undefined;
        var gw: std.Io.Writer = .fixed(&gbuf);
        try gw.writeByte(transport.msg_kex_dh_gex_group);
        try messages.writeMpint(&gw, group.prime);
        try messages.writeMpint(&gw, &g);
        try transport.writePacket(w, ciphers.w, entropy, gw.buffered());
    }

    // SSH_MSG_KEX_DH_GEX_INIT: byte || mpint e.
    var buf: [16384]u8 = undefined;
    const pkt = try transport.readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != transport.msg_kex_dh_gex_init) return error.KexFailed;
    var cur = WireCursor{ .b = pkt.payload[1..] };
    const e = std.mem.trimStart(u8, try cur.string(), &.{0});
    if (group.rejectsDegeneratePeerValue(e)) return error.KexFailed;

    // Secret y, f = g^y, K = e^y (the fixed groups' constant-time modexp).
    var y: [transport.dh_exponent_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &y);
    transport.dhSecretExponent(entropy, &y);
    var fbuf: [transport.dh_max_prime_len]u8 = undefined;
    const f = try transport.dhPowModPrime(group.prime, &g, &y, &fbuf);
    var kbuf: [transport.dh_max_prime_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &kbuf);
    const k_mag = try transport.dhPowModPrime(group.prime, e, &y, &kbuf);

    const k_s = try host.publicBlob(gpa);
    defer gpa.free(k_s);

    out.* = .{};
    try transport.gexFinishDigest(d, out, client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, req, group.prime, &g, e, f, k_mag);

    // From here on a failure returns: the shared secret does not stay in
    // the result (a failed signature was a panic before 2026-12-30).
    errdefer out.zeroize();
    const sig = try signExchangeHash(host.key, gpa, out.hash());
    defer gpa.free(sig);

    // SSH_MSG_KEX_DH_GEX_REPLY: byte || string K_S || mpint f || string sig.
    const obuf = try gpa.alloc(u8, 8 + transport.dh_max_prime_len + 8 + k_s.len + sig.len);
    defer gpa.free(obuf);
    var ow: std.Io.Writer = .fixed(obuf);
    try ow.writeByte(transport.msg_kex_dh_gex_reply);
    try messages.writeString(&ow, k_s);
    try messages.writeMpint(&ow, f);
    try messages.writeString(&ow, sig);
    try transport.writePacket(w, ciphers.w, entropy, ow.buffered());
}

/// mlkem768x25519-sha256 server side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it, std's
/// X25519 / ML-KEM / modexp frames included.
pub fn mlkem768x25519KexServerAs(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    try checkHostKeyHalves(host.key);
    return burn.run(burn.kex_mlkem_burn, transport.TransportError!void, mlkem768x25519KexServerInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa });
}

fn mlkem768x25519KexServerInto(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    out.* = try mlkem768x25519KexServerBody(r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa);
}

/// Responder side of `mlkem768x25519-sha256` (OpenSSH's post-quantum hybrid),
/// the server-role mirror of `transport.mlkem768x25519Kex`: receive
/// SSH_MSG_KEX_ECDH_INIT with blob `C = ML-KEM_encaps_key(1184) ‖ X25519_pub`,
/// ML-KEM-`encaps` against the client's key + generate our X25519 ephemeral,
/// compute `K = SHA256(K_MLKEM ‖ K_X25519)` (string-encoded), hash
/// `H = SHA256(V_C‖V_S‖I_C‖I_S‖K_S‖C‖S‖string(K))`, sign it, and send the
/// reply with blob `S = ML-KEM_ciphertext(1088) ‖ X25519_server_pub`.
fn mlkem768x25519KexServerBody(
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!transport.KexResult {
    // SSH_MSG_KEX_ECDH_INIT: byte || string C.
    var buf: [16384]u8 = undefined;
    const pkt = try transport.readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) return error.KexFailed;
    var cur = WireCursor{ .b = pkt.payload[1..] };
    const cinit = try cur.string();
    if (cinit.len != transport.mlkem_cinit_len) return error.KexFailed;

    // ML-KEM encapsulate against the client's encapsulation key.
    var kem_pk_bytes: [transport.mlkem_pk_len]u8 = undefined;
    @memcpy(&kem_pk_bytes, cinit[0..transport.mlkem_pk_len]);
    const kem_pk = MLKem768.PublicKey.fromBytes(&kem_pk_bytes) catch return error.KexFailed;
    var kem_seed: [MLKem768.encaps_seed_length]u8 = undefined;
    entropy.fill(&kem_seed);
    defer std.crypto.secureZero(u8, &kem_seed);
    const enc = kem_pk.encapsDeterministic(&kem_seed);
    var kem_shared = enc.shared_secret;
    defer std.crypto.secureZero(u8, &kem_shared);

    // Our X25519 ephemeral + shared with the client's X25519 public.
    var x_client: [32]u8 = undefined;
    @memcpy(&x_client, cinit[transport.mlkem_pk_len..transport.mlkem_cinit_len]);
    var x_seed: [32]u8 = undefined;
    entropy.fill(&x_seed);
    defer std.crypto.secureZero(u8, &x_seed);
    const x_kp = X25519.KeyPair.generateDeterministic(x_seed);
    var x_shared = X25519.scalarmult(x_kp.secret_key, x_client) catch return error.KexFailed;
    defer std.crypto.secureZero(u8, &x_shared);

    // S = ML-KEM_ciphertext(1088) || X25519_server_pub(32).
    var sreply: [transport.mlkem_sreply_len]u8 = undefined;
    @memcpy(sreply[0..transport.mlkem_ct_len], &enc.ciphertext);
    @memcpy(sreply[transport.mlkem_ct_len..transport.mlkem_sreply_len], &x_kp.public_key);

    const k_s = try host.publicBlob(gpa);
    defer gpa.free(k_s);

    var res = transport.KexResult{ .hash_len = 32 };
    const k_raw = transport.mlkemSharedK(&res, kem_shared, x_shared);

    // H = SHA256(V_C || V_S || I_C || I_S || K_S || C || S || string(K)).
    {
        var sh = Sha256.init(.{});
        hashString(&sh, client_id);
        hashString(&sh, server_id);
        hashString(&sh, client_kexinit_payload);
        hashString(&sh, server_kexinit_payload);
        hashString(&sh, k_s);
        hashString(&sh, cinit);
        hashString(&sh, &sreply);
        hashString(&sh, &k_raw);
        sh.final(res.exchange_hash[0..32]);
    }

    // From here on a failure returns: the shared secret does not stay in
    // the result (a failed signature was a panic before 2026-12-30).
    errdefer res.zeroize();
    const sig = try signExchangeHash(host.key, gpa, res.hash());
    defer gpa.free(sig);

    // SSH_MSG_KEX_ECDH_REPLY: byte || string K_S || string S || string sig.
    const obuf = try gpa.alloc(u8, 16 + transport.mlkem_sreply_len + 8 + k_s.len + sig.len);
    defer gpa.free(obuf);
    var ow: std.Io.Writer = .fixed(obuf);
    try ow.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&ow, k_s);
    try messages.writeString(&ow, &sreply);
    try messages.writeString(&ow, sig);
    try transport.writePacket(w, ciphers.w, entropy, ow.buffered());

    return res;
}

/// Server side of `mlkem768nistp256-sha256` / `mlkem1024nistp384-sha384`
/// (RFC 10042), the mirror of `transport.mlkemNistKex`; `kex_name` names which.
pub fn mlkemNistKexServer(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host_key: *const HostKey,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    return mlkemNistKexServerAs(out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, .of(host_key), gpa, kex_name);
}

fn mlkemNistKexServerAs(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    try checkHostKeyHalves(host.key);
    return burn.run(burn.kex_mlkem_burn, transport.TransportError!void, mlkemNistKexServerInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa, kex_name });
}

fn mlkemNistKexServerInto(
    out: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
    kex_name: []const u8,
) transport.TransportError!void {
    switch (transport.MlkemNist.forName(kex_name) orelse return error.UnsupportedAlgorithm) {
        inline else => |m| try mlkemNistKexServerBody(m, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, host, gpa),
    }
}

fn mlkemNistKexServerBody(
    comptime m: transport.MlkemNist,
    res: *transport.KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: transport.CipherPair,
    entropy: transport.Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    host: HostIdentity,
    gpa: std.mem.Allocator,
) transport.TransportError!void {
    const Kem = m.Kem();
    const curve = comptime m.curve();
    const pk_len = Kem.PublicKey.encoded_length;
    const ct_len = Kem.ciphertext_length;

    var buf: [16384]u8 = undefined;
    const pkt = try transport.readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) return error.KexFailed;
    var cur = WireCursor{ .b = pkt.payload[1..] };
    const cinit = try cur.string();
    // RFC 10042 §2.1: the length, then FIPS 203 §7.2's encapsulation key
    // check (`fromBytes`), before anything is encapsulated.
    if (cinit.len != m.cinitLen()) return error.KexFailed;
    const kem_pk = Kem.PublicKey.fromBytes(cinit[0..pk_len]) catch return error.KexFailed;

    // The client's point, by RFC 5656 §4 (refused before we spend on a reply).
    var ec = try transport.EcdhNistKeyPair(curve).generate(entropy);
    defer ec.zeroize();
    var ec_shared = try transport.ecdhNistShared(curve, &ec.secret, cinit[pk_len..]);
    defer std.crypto.secureZero(u8, &ec_shared);

    var kem_seed: [Kem.encaps_seed_length]u8 = undefined;
    entropy.fill(&kem_seed);
    defer std.crypto.secureZero(u8, &kem_seed);
    var enc = kem_pk.encapsDeterministic(&kem_seed);
    defer std.crypto.secureZero(u8, &enc.shared_secret);

    // S_REPLY = S_CT2 || S_PK1 (§2.1).
    var sreply: [m.sreplyLen()]u8 = undefined;
    sreply[0..ct_len].* = enc.ciphertext;
    sreply[ct_len..].* = ec.public;

    const k_s = try host.publicBlob(gpa);
    defer gpa.free(k_s);

    var k_raw = transport.mlkemNistSharedK(m, res, &enc.shared_secret, &ec_shared);
    defer std.crypto.secureZero(u8, &k_raw);
    transport.mlkemNistExchangeHash(m, res, client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, cinit, &sreply, &k_raw);

    // From here on a failure returns: the shared secret does not stay in
    // the result (a failed signature was a panic before 2026-12-30).
    errdefer res.zeroize();
    const sig = try signExchangeHash(host.key, gpa, res.hash());
    defer gpa.free(sig);

    const obuf = try gpa.alloc(u8, 16 + sreply.len + 8 + k_s.len + sig.len);
    defer gpa.free(obuf);
    var ow: std.Io.Writer = .fixed(obuf);
    try ow.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&ow, k_s);
    try messages.writeString(&ow, &sreply);
    try messages.writeString(&ow, sig);
    try transport.writePacket(w, ciphers.w, entropy, ow.buffered());
}

/// First name on `preferred` that `available` also lists (RFC 4253 §7.1 —
/// the *client's* list is the preference order, so the server passes the
/// client's list first). Mirrors transport.zig's private `pickFirst`, with
/// one deliberate difference: this always returns the matching entry FROM
/// `available`, never from `preferred`.
///
/// `preferred` is always `client_kex`'s freshly-`decode`d, `gpa`-owned
/// name-list here (`serverHandshake` frees it via `client_kex.deinit(gpa)`
/// before returning), while `available` is always one of this module's own
/// `pub const` static arrays (or, for the host-key case, a
/// `HostKey.algorithmName()` literal). Returning from `preferred` would hand
/// back a pointer into memory `serverHandshake` frees before the caller ever
/// sees it — exactly what `NegotiatedAlgorithms` on `Transport` cannot
/// tolerate, since it must stay valid for the connection's lifetime.
/// Returning from `available` instead costs nothing (the two strings are
/// byte-identical by construction — `std.mem.eql` just confirmed it) and
/// makes every negotiated name here `'static`-equivalent for free.
fn pickFirst(preferred: []const []const u8, available: []const []const u8) ?[]const u8 {
    for (preferred) |p| {
        for (available) |a| {
            if (std.mem.eql(u8, p, a)) return a;
        }
    }
    return null;
}

/// `pickFirst` from the client's list against ours (`t.algorithms`, a
/// caller-owned list), returned as the module's own constant so it may be
/// kept in `Transport.negotiated`.
fn pickTheirs(client: []const []const u8, ours: []const []const u8, supported: []const []const u8) transport.TransportError![]const u8 {
    const name = pickFirst(client, ours) orelse return error.UnsupportedAlgorithm;
    return transport.canonicalName(supported, name) orelse error.UnsupportedAlgorithm;
}

// ── full server handshake ───────────────────────────────────────────────────

/// Full server (responder) handshake — the mirror of
/// `transport.Transport.clientHandshake`, taking a `ServerConfig` instead of
/// a `HostKeyVerifier`. Operates on an already-`transport.Transport.init`-ed
/// connection (same struct the client side uses — NOT duplicated here).
///
/// Sequence: version exchange (reused `transport.exchangeVersions` —
/// role-symmetric) → `serverKexRound` (KEXINIT exchange with our host-key
/// list built from `config.host_keys`, plus RFC 8308's `ext-info-s` and
/// strict KEX's `kex-strict-s-v00@openssh.com` → client-preference
/// negotiation → responder KEX → NEWKEYS both ways → cipher install with the
/// server direction mapping, write = s2c, read = c2s) → RFC 8308
/// SSH_MSG_EXT_INFO with `server-sig-algs`, if the client advertised
/// `ext-info-c` → respond to the client's SSH_MSG_SERVICE_REQUEST
/// `"ssh-userauth"` with SSH_MSG_SERVICE_ACCEPT.
///
/// ⚠ `config.host_keys` must outlive `t`: a key re-exchange (RFC 4253 §9),
/// which the client may start at any time, signs with them again.
///
/// After this returns, `t` is an encrypted transport ready for userauth —
/// out of scope in THIS FILE, but implemented server-side by
/// `userauth.serveUserauth` (real, not a placeholder; see `root.zig`'s
/// module doc comment).
pub fn serverHandshake(t: *transport.Transport, gpa: std.mem.Allocator, config: ServerConfig) transport.TransportError!void {
    if (config.host_keys.len == 0) return error.UnsupportedAlgorithm;
    t.role = .server;
    t.gpa = gpa;
    for (config.host_keys) |*key| try checkHostKeyHalves(key);
    t.server_host_keys = config.host_keys;
    for (config.host_certificates) |hc| try checkHostCertificate(gpa, config.host_keys, hc);
    t.server_host_certificates = config.host_certificates;
    t.algorithms = config.algorithms;
    try t.algorithms.validate(); // before the version exchange: nothing sent yet

    // 1. Version exchange (role-symmetric; we speak first, which is the
    // conventional server behavior anyway).
    const local_id = transport.IdentificationString{ .softwareversion = config.server_software };
    const v_c = try transport.exchangeVersions(gpa, t.reader, t.writer, local_id);
    defer gpa.free(v_c);
    try t.v_c.set(v_c);
    var vsbuf: [255]u8 = undefined;
    try t.v_s.set(std.mem.print(&vsbuf, "SSH-2.0-{s}", .{config.server_software}) catch
        return error.VersionExchangeFailed);

    // 2-6. The initial key exchange.
    const outcome = try serverKexRound(t, gpa, .initial, null, null);
    t.finishKex();

    // 6b. RFC 8308 §2.4, the server's FIRST opportunity: SSH_MSG_EXT_INFO
    // "following the server's first SSH_MSG_NEWKEYS message", i.e. the first
    // packet we encrypt. It has to be here and not later: `server-sig-algs`
    // is what tells a client which signature algorithm to use for a key whose
    // blob type does not name one, and an OpenSSH client decides that before
    // it sends its first SSH_MSG_USERAUTH_REQUEST — without this it logs
    // "send_pubkey_test: no mutual signature algorithm" and never offers an
    // RSA key at all. The RFC's second opportunity (immediately before
    // SSH_MSG_USERAUTH_SUCCESS) exists for extensions that only make sense
    // once the user is known; `server-sig-algs` is not one, so we use the
    // first and only the first.
    if (outcome.client_wants_ext_info and config.server_sig_algs.len > 0) {
        var ebuf: [1024]u8 = undefined;
        var ew: std.Io.Writer = .fixed(&ebuf);
        try transport.encodeServerSigAlgs(&ew, config.server_sig_algs);
        try t.sendPacket(ew.buffered());
    }

    // 7. SSH_MSG_SERVICE_REQUEST "ssh-userauth" → SSH_MSG_SERVICE_ACCEPT
    // (responder mirror of `transport.Transport.requestService`).
    const scratch = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(scratch);
    t.refuse_peer_rekey = true;
    defer t.refuse_peer_rekey = false;
    while (true) {
        const pkt = try t.recvPacket(scratch);
        switch (@as(messages.MessageType, @fromBackingInt(@intCast(msgType(pkt))))) {
            // The client's own RFC 8308 §2.4 opportunity — OpenSSH always
            // takes it once we advertise `ext-info-s`, sending
            // `publickey-hostbound@openssh.com` and `ping@openssh.com`. This
            // module implements no client-sent extension, and §2.5 says to
            // ignore what we do not recognize; what it must NOT do is treat
            // the message as a protocol error, which is what having promised
            // `ext-info-s` and then refusing the reply would be.
            .SSH_MSG_EXT_INFO => continue,
            .SSH_MSG_SERVICE_REQUEST => {
                var cur = WireCursor{ .b = pkt.payload[1..] };
                const service = try cur.string();
                if (!std.mem.eql(u8, service, "ssh-userauth")) return error.ProtocolError;
                var abuf: [64]u8 = undefined;
                var aw: std.Io.Writer = .fixed(&abuf);
                try aw.writeByte(@backingInt(messages.MessageType.SSH_MSG_SERVICE_ACCEPT));
                try messages.writeString(&aw, service);
                try t.sendPacket(aw.buffered());
                return;
            },
            else => return error.ProtocolError,
        }
    }
}

/// The exchange hash signed by the host key. A key that cannot sign (one
/// assembled by hand with a private scalar out of range; `checkHostKeyHalves`
/// has refused the mismatches it can see before any packet) is the same
/// fault of the caller's configuration, under the same name.
fn signExchangeHash(key: *const HostKey, gpa: std.mem.Allocator, hash: []const u8) transport.TransportError![]u8 {
    return key.sign(gpa, hash) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidPrivateKey => error.UnsupportedAlgorithm,
    };
}

/// Refuse a key assembled by hand from halves of two pairs, where comparing
/// stored bytes can tell: an ed25519 key would not sign
/// (`error.InvalidPrivateKey`, after the exchange had begun), an rsa key
/// would advertise a key its signatures do not verify under. For
/// ecdsa and the hybrid key only deriving the public half again could tell, at
/// the cost of a signature per handshake; a mismatch there signs, and the
/// client refuses the signature. `HostKey.check` does derive it, for a caller
/// to run once.
fn checkHostKeyHalves(key: *const HostKey) transport.TransportError!void {
    switch (key.*) {
        // The secret key's second half is the public key it belongs to
        // (compared in place: `publicKeyBytes` would copy the seed).
        .ed25519 => |*kp| if (!std.mem.eql(u8, kp.secret_key.bytes[32..], &kp.public_key.toBytes()))
            return error.UnsupportedAlgorithm,
        .rsa => |*r| {
            var a: [rsa.max_modulus_len]u8 = undefined;
            var b: [rsa.max_modulus_len]u8 = undefined;
            r.secret_key.n.toBytes(&a, .big) catch return error.UnsupportedAlgorithm;
            r.public_key.n.toBytes(&b, .big) catch return error.UnsupportedAlgorithm;
            if (!std.mem.eql(u8, &a, &b)) return error.UnsupportedAlgorithm;
            r.secret_key.e.toBytes(&a, .big) catch return error.UnsupportedAlgorithm;
            r.public_key.e.toBytes(&b, .big) catch return error.UnsupportedAlgorithm;
            if (!std.mem.eql(u8, &a, &b)) return error.UnsupportedAlgorithm;
        },
        .ecdsa_p256, .ecdsa_p384, .ecdsa_p521, .mldsa44_ed25519, .mldsa87_p384 => {},
    }
}

/// `hc` must be a certificate whose key is one of `host_keys` (`hc.key`
/// pointing into the slice) and certifies exactly that key.
fn checkHostCertificate(gpa: std.mem.Allocator, host_keys: []const HostKey, hc: HostCertificate) transport.TransportError!void {
    const in_list = for (host_keys) |*k| {
        if (k == hc.key) break true;
    } else false;
    if (!in_list) return error.UnsupportedAlgorithm;
    var cert: certs.Certificate = undefined;
    cert.parse(hc.certificate) catch return error.UnsupportedAlgorithm;
    if (cert.cert_type != .host) return error.UnsupportedAlgorithm;
    const blob = try hc.key.publicBlob(gpa);
    defer gpa.free(blob);
    if (!std.mem.eql(u8, blob, cert.key().blob)) return error.UnsupportedAlgorithm;
}

/// What the initial exchange learned that the handshake still needs.
pub const ServerKexOutcome = struct {
    /// The client advertised RFC 8308 `ext-info-c`.
    client_wants_ext_info: bool,
};

/// One complete responder key exchange over `t` with `t.server_host_keys`:
/// the initial one, or a re-exchange (`peer_kexinit` already received;
/// `ours` set when we sent our KEXINIT first, i.e. `Transport.rekey`).
/// Called by `serverHandshake` and by `transport.Transport` for a rekey.
pub fn serverKexRound(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    round: transport.KexRound,
    peer_kexinit: ?[]const u8,
    ours: ?[]const u8,
) transport.TransportError!ServerKexOutcome {
    // Body one frame down, its stack (`K`, derived keys, std's frames) zeroed
    // after it.
    return burn.run(burn.round_burn, transport.TransportError!ServerKexOutcome, serverKexRoundBody, .{ t, gpa, round, peer_kexinit, ours });
}

fn serverKexRoundBody(
    t: *transport.Transport,
    gpa: std.mem.Allocator,
    round: transport.KexRound,
    peer_kexinit: ?[]const u8,
    ours: ?[]const u8,
) transport.TransportError!ServerKexOutcome {
    if (t.server_host_keys.len == 0) return error.UnsupportedAlgorithm;
    const scratch = try gpa.alloc(u8, 64 * 1024);
    defer {
        // A re-exchange may queue channel data through it.
        std.crypto.secureZero(u8, scratch);
        gpa.free(scratch);
    }
    const ciphers = transport.CipherPair{ .r = &t.read_cipher, .w = &t.write_cipher, .skip_generic = round == .rekey };

    // 2. Our KEXINIT (I_S): host-key algorithms restricted to keys we hold.
    var i_s_owned: ?[]u8 = null;
    defer if (i_s_owned) |b| gpa.free(b);
    const i_s = ours orelse blk: {
        const b = try t.buildKexInit(gpa, round);
        i_s_owned = b;
        try transport.writePacket(t.writer, ciphers.w, t.entropy, b);
        break :blk b;
    };

    // The client's KEXINIT (I_C).
    var i_c_owned: ?[]u8 = null;
    defer if (i_c_owned) |b| gpa.free(b);
    const i_c = peer_kexinit orelse blk: {
        const cpkt = try transport.readKexPacket(t.reader, ciphers, scratch);
        if (msgType(cpkt) != @backingInt(messages.MessageType.SSH_MSG_KEXINIT)) return error.ProtocolError;
        const b = try gpa.dupe(u8, cpkt.payload);
        i_c_owned = b;
        break :blk b;
    };

    var creader: std.Io.Reader = .fixed(i_c[1..]);
    var client_kex = try transport.KexInit.decode(gpa, &creader);
    defer client_kex.deinit(gpa);

    // RFC 8308 §2.2: SSH_MSG_EXT_INFO may be sent ONLY to a peer that
    // advertised the indicator for its role. A client that did not must see
    // no EXT_INFO at all — not an empty one — because to such a client
    // message 7 is an unknown transport message it would answer
    // SSH_MSG_UNIMPLEMENTED.
    const client_wants_ext_info = transport.offersExtInfo(client_kex.kex_algorithms, transport.ext_info_c);
    if (round == .initial) t.strict_kex = t.offer_strict_kex and transport.offersExtInfo(client_kex.kex_algorithms, transport.kex_strict_c);

    // 3. Negotiate (client-preference order per RFC 4253 §7.1) against
    // `t.algorithms` (validated by `buildKexInit` above or by the round that
    // sent `ours`).
    const algs = t.algorithms;
    const kex_name = try pickTheirs(client_kex.kex_algorithms, algs.kex, &transport.supported_kex_algorithms);
    var identity: ?HostIdentity = null;
    var hk_name: []const u8 = undefined;
    outer: for (client_kex.server_host_key_algorithms) |name| {
        if (certs.algorithmFor(name)) |ca| {
            for (t.server_host_certificates) |hc| {
                if (std.mem.eql(u8, ca.plain, hc.key.algorithmName())) {
                    identity = .{ .key = hc.key, .certificate = hc.certificate };
                    hk_name = ca.name;
                    break :outer;
                }
            }
            continue;
        }
        for (t.server_host_keys) |*key| {
            if (std.mem.eql(u8, name, key.algorithmName())) {
                identity = .of(key);
                hk_name = key.algorithmName();
                break :outer;
            }
        }
    }
    const hk = identity orelse return error.UnsupportedAlgorithm;
    const cipher_c2s = try pickTheirs(client_kex.encryption_algorithms_client_to_server, algs.ciphers, &transport.supported_encryption_algorithms);
    const cipher_s2c = try pickTheirs(client_kex.encryption_algorithms_server_to_client, algs.ciphers, &transport.supported_encryption_algorithms);
    // MAC only matters for a non-AEAD cipher (mirrors the client's policy),
    // and the name (previously discarded to `_`) is kept for diagnostics.
    const mac_c2s: ?[]const u8 = if (transport.isAeadCipher(cipher_c2s))
        null
    else
        try pickTheirs(client_kex.mac_algorithms_client_to_server, algs.macs, &transport.supported_mac_algorithms);
    const mac_s2c: ?[]const u8 = if (transport.isAeadCipher(cipher_s2c))
        null
    else
        try pickTheirs(client_kex.mac_algorithms_server_to_client, algs.macs, &transport.supported_mac_algorithms);
    // RFC 4253 §7.1 negotiates compression the same as every other
    // name-list and requires a disconnect on no overlap — mirrors the
    // client-side fix in `transport.negotiate`.
    const comp_c2s = pickFirst(client_kex.compression_algorithms_client_to_server, &transport.compression_algorithms) orelse
        return error.UnsupportedAlgorithm;
    const comp_s2c = pickFirst(client_kex.compression_algorithms_server_to_client, &transport.compression_algorithms) orelse
        return error.UnsupportedAlgorithm;

    // Record what got negotiated (RFC 4253 §7.1) on `t` — see
    // `transport.NegotiatedAlgorithms` for why every field here (`kex_name`/
    // `hk.algorithmName()`/`cipher_c2s`/`cipher_s2c` all resolve to a
    // `pickFirst`-returned-from-`available` or static-literal string) is safe
    // to keep past this function returning and freeing `client_kex`.
    t.negotiated = .{
        .kex = kex_name,
        .host_key = hk_name,
        .cipher_c2s = cipher_c2s,
        .cipher_s2c = cipher_s2c,
        .mac_c2s = mac_c2s,
        .mac_s2c = mac_s2c,
        .compression_c2s = comp_c2s,
        .compression_s2c = comp_s2c,
    };

    // RFC 4253 §7: a wrongly-guessed first KEX packet must be discarded
    // (OpenSSH never guesses; this is spec completeness). It still advances
    // the read sequence number.
    if (client_kex.first_kex_packet_follows) {
        const guess_ok = client_kex.kex_algorithms.len > 0 and
            std.mem.eql(u8, client_kex.kex_algorithms[0], kex_name) and
            client_kex.server_host_key_algorithms.len > 0 and
            std.mem.eql(u8, client_kex.server_host_key_algorithms[0], hk_name);
        if (!guess_ok) {
            _ = try transport.readKexPacket(t.reader, ciphers, scratch);
        }
    }

    // 4. Responder-side KEX (reads KEX_ECDH_INIT, writes KEX_ECDH_REPLY).
    // `kex_name` only ever comes from `transport.kex_algorithms`; every one of
    // those dispatches to a working responder implementation here.
    var v_c_copy = t.v_c;
    var v_s_copy = t.v_s;
    const v_c = v_c_copy.slice();
    const v_s = v_s_copy.slice();
    var kex_result: transport.KexResult = .{};
    defer kex_result.zeroize();
    if (transport.isMlkemKex(kex_name))
        try mlkem768x25519KexServerAs(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, hk, gpa)
    else if (transport.MlkemNist.forName(kex_name) != null)
        try mlkemNistKexServerAs(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, hk, gpa, kex_name)
    else if (isCurve25519Kex(kex_name))
        try curve25519KexServerAs(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, hk, gpa)
    else if (transport.isEcdhNistKex(kex_name))
        try ecdhNistKexServerAs(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, hk, gpa, kex_name)
    else if (transport.isDhGexKex(kex_name))
        try dhGexKexServerDigest(transport.gexDigest(kex_name), &kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, hk, gpa)
    else
        try dhGroupKexServerAs(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, hk, gpa, kex_name);

    if (t.session_id == null) t.session_id = transport.SessionId.from(kex_result.hash());

    // 5-6. NEWKEYS both ways; SERVER direction mapping: we ENCRYPT with the
    // server-to-client keys ('B'/'D'/'F') and DECRYPT with the
    // client-to-server keys ('A'/'C'/'E'), the exact swap of the client's.
    try transport.writePacket(t.writer, ciphers.w, t.entropy, &[_]u8{@backingInt(messages.MessageType.SSH_MSG_NEWKEYS)});
    try t.installCipher(.write, cipher_s2c, mac_s2c, .s2c, &kex_result);
    const nk = try transport.readKexPacket(t.reader, ciphers, scratch);
    if (msgType(nk) != @backingInt(messages.MessageType.SSH_MSG_NEWKEYS)) return error.ProtocolError;
    try t.installCipher(.read, cipher_c2s, mac_c2s, .c2s, &kex_result);

    return .{ .client_wants_ext_info = client_wants_ext_info };
}

/// Convenience: `transport.Transport.init` followed by `serverHandshake` —
/// the responder-side mirror of `transport.connect`.
// secret-api-ok: thin wrapper of Transport.init + serverHandshake (kex and round burns); ServerConfig holds slices of the host keys, so a by-value copy copies pointers only.
pub fn accept(
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    gpa: std.mem.Allocator,
    config: ServerConfig,
) transport.TransportError!transport.Transport {
    var t = transport.Transport.init(reader, writer);
    try serverHandshake(&t, gpa, config);
    return t;
}

// ── tests ──────────────────────────────────────────────────────────────────

fn testFillRandom(buf: []u8) void {
    const os: transport.Entropy = .os;
    os.fill(buf);
}

test "HostKey type compiles" {
    const t = std.testing;
    var seed: [32]u8 = @as([32]u8, @splat(0));
    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
    const hk: HostKey = .{ .ed25519 = kp };
    try t.expectEqualStrings("ssh-ed25519", hk.algorithmName());

    const rsa_hk: HostKey = .{ .rsa = .{
        .secret_key = undefined,
        .public_key = undefined,
        .hash = .sha2_256,
    } };
    try t.expectEqualStrings("rsa-sha2-256", rsa_hk.algorithmName());
    const rsa_hk512: HostKey = .{ .rsa = .{
        .secret_key = undefined,
        .public_key = undefined,
        .hash = .sha2_512,
    } };
    try t.expectEqualStrings("rsa-sha2-512", rsa_hk512.algorithmName());

    _ = &seed;
}

test "every per-method kex entry point refuses a host key whose halves do not match" {
    const t = std.testing;
    const gpa = t.allocator;
    const one = try Ed25519.KeyPair.generateDeterministic(@splat(1));
    const two = try Ed25519.KeyPair.generateDeterministic(@splat(2));
    const key: HostKey = .{ .ed25519 = .{ .public_key = two.public_key, .secret_key = one.secret_key } };

    const Method = enum { x25519, p256, group14, gex, mlkem768x25519, mlkem768nistp256 };
    for (std.enums.values(Method)) |method| {
        // Nothing to read and room to write: the refusal comes before either.
        var r: std.Io.Reader = .fixed("");
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        var none: transport.CipherState = .plaintext;
        var kr: transport.KexResult = .{};
        const res = switch (method) {
            .x25519 => curve25519KexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &key, gpa),
            .p256 => ecdhNistKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &key, gpa, "ecdh-sha2-nistp256"),
            .group14 => dhGroupKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &key, gpa, "diffie-hellman-group14-sha256"),
            .gex => dhGexKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &key, gpa),
            .mlkem768x25519 => mlkem768x25519KexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &key, gpa),
            .mlkem768nistp256 => mlkemNistKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &key, gpa, "mlkem768nistp256-sha256"),
        };
        try t.expectError(error.UnsupportedAlgorithm, res);
        try t.expectEqual(@as(usize, 0), w.end);
    }
}

test "serverHandshake refuses a host key whose halves do not match, before any byte" {
    const t = std.testing;
    const gpa = t.allocator;
    const one = try Ed25519.KeyPair.generateDeterministic(@splat(1));
    const two = try Ed25519.KeyPair.generateDeterministic(@splat(2));

    var rsa_key: HostKey = undefined;
    try HostKey.fromOpenSSH(&rsa_key, fixture_rsa_key, null);
    var rsa_other_e = rsa_key;
    var n: [rsa.max_modulus_len]u8 = undefined;
    try rsa_key.rsa.public_key.n.toBytes(&n, .big);
    rsa_other_e.rsa.public_key = try rsa.PublicKey.fromBytes(std.mem.trimStart(u8, &n, &.{0}), &.{3});

    // Another modulus (still odd), the same public exponent.
    var rsa_other_n = rsa_key;
    var e: [rsa.max_modulus_len]u8 = undefined;
    try rsa_key.rsa.public_key.e.toBytes(&e, .big);
    var n_other = n;
    n_other[n_other.len - 1] ^= 2;
    rsa_other_n.rsa.public_key = try rsa.PublicKey.fromBytes(std.mem.trimStart(u8, &n_other, &.{0}), std.mem.trimStart(u8, &e, &.{0}));

    const bad = [_]HostKey{
        .{ .ed25519 = .{ .public_key = two.public_key, .secret_key = one.secret_key } },
        rsa_other_e,
        rsa_other_n,
    };
    for (bad) |key| {
        // A good key first: every loaded key is looked at, not only the one used.
        const keys = [_]HostKey{ .{ .ed25519 = one }, key };
        var in: std.Io.Reader = .fixed("");
        var buf: [256]u8 = undefined;
        var out: std.Io.Writer = .fixed(&buf);
        var tr = transport.Transport.init(&in, &out);
        try t.expectError(error.UnsupportedAlgorithm, serverHandshake(&tr, gpa, .{ .host_keys = &keys }));
        try t.expectEqual(@as(usize, 0), out.end);
    }
}

test "HostKey.check: every key type passes as loaded and fails with another key's public half" {
    const t = std.testing;
    const texts = [_][]const u8{
        fixture_ed25519_key,
        fixture_rsa_key,
        fixture_ecdsa_p256_key,
        fixture_ecdsa_p384_key,
        fixture_ecdsa_p521_key,
        vectors.mldsa44_ed25519_key,
        vectors.mldsa87_p384_key,
    };
    for (texts) |text| {
        var key: HostKey = undefined;
        try HostKey.fromOpenSSH(&key, text, null);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        try key.check();

        var bad = key;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&bad));
        switch (bad) {
            .ed25519 => |*kp| {
                // Both stored copies of the public key replaced: only deriving it from the seed can tell.
                const other = try Ed25519.KeyPair.generateDeterministic(@splat(2));
                kp.public_key = other.public_key;
                kp.secret_key.bytes[32..].* = other.public_key.toBytes();
                try checkHostKeyHalves(&bad);
            },
            .rsa => |*r| {
                // Same (n, e), a CRT exponent that is not this key's: only the trial signature can tell.
                r.secret_key.dp = r.secret_key.dq;
                try checkHostKeyHalves(&bad);
            },
            .ecdsa_p256 => |*kp| kp.public_key = (try EcdsaP256.KeyPair.generateDeterministic(@splat(5))).public_key,
            .ecdsa_p384 => |*kp| kp.public_key = (try EcdsaP384.KeyPair.generateDeterministic(@splat(5))).public_key,
            .ecdsa_p521 => |*kp| {
                var scalar: [EcdsaP521.SecretKey.encoded_length]u8 = @splat(0);
                scalar[scalar.len - 1] = 5;
                kp.public_key = (try EcdsaP521.KeyPair.fromSecretKey(try EcdsaP521.SecretKey.fromBytes(scalar))).public_key;
            },
            .mldsa44_ed25519 => |*kp| kp.public_key[0] ^= 1,
            .mldsa87_p384 => |*kp| kp.public_key[0] ^= 1,
        }
        try t.expectError(error.InvalidPrivateKey, bad.check());
        // Only the copy of the public key behind the seed: nothing signs with it here.
        if (key == .ed25519) {
            var tail = key;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&tail));
            tail.ed25519.secret_key.bytes[32] ^= 1;
            try t.expectError(error.InvalidPrivateKey, tail.check());
        }
    }
}

test "HostKey.sign: a key put together by hand that cannot sign is error.InvalidPrivateKey, where it panicked" {
    const t = std.testing;
    const gpa = t.allocator;
    const texts = [_][]const u8{
        fixture_ed25519_key,
        fixture_ecdsa_p256_key,
        fixture_ecdsa_p384_key,
        fixture_ecdsa_p521_key,
        vectors.mldsa87_p384_key,
        fixture_rsa_key,
    };
    for (texts) |text| {
        var key: HostKey = undefined;
        try HostKey.fromOpenSSH(&key, text, null);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        // As loaded it signs.
        gpa.free(try key.sign(gpa, "exchange hash"));
        switch (key) {
            // One CRT exponent off by one: the modulus and the public
            // exponent still agree with the public half, so nothing before
            // the signature sees it; `rsa` checks its result and refuses.
            .rsa => |*r| r.secret_key.dp = r.secret_key.p.add(r.secret_key.dp, r.secret_key.p.one()),
            // The public half of another pair beside this pair's secret
            // key: std compares the two before it signs.
            .ed25519 => |*kp| kp.public_key = (try Ed25519.KeyPair.generateDeterministic(@splat(2))).public_key,
            // A private scalar of all ones is past every group order here.
            .ecdsa_p256 => |*kp| kp.secret_key.bytes = @splat(0xff),
            .ecdsa_p384 => |*kp| kp.secret_key.bytes = @splat(0xff),
            .ecdsa_p521 => |*kp| kp.secret_key.bytes = @splat(0xff),
            // `mldsa_seed || d`: the P-384 scalar is the tail.
            .mldsa87_p384 => |*kp| @memset(kp.seed[kp.seed.len - 48 ..], 0xff),
            else => unreachable,
        }
        try t.expectError(error.InvalidPrivateKey, key.sign(gpa, "exchange hash"));
        try t.expectError(error.InvalidPrivateKey, key.signWithHash(gpa, "exchange hash", null));
        // A certificate authority is such a key too.
        var ok: HostKey = undefined;
        try HostKey.fromOpenSSH(&ok, fixture_ed25519_key, null);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ok));
        const blob = try ok.publicBlob(gpa);
        defer gpa.free(blob);
        try t.expectError(error.InvalidPrivateKey, certs.sign(gpa, try @import("keys.zig").PublicKey.parse(blob), .{ .nonce = "n", .cert_type = .host, .principals = &.{"p"} }, &key, null));
    }
}

test "signExchangeHash (every key exchange's signature): a host key whose scalar is out of range is UnsupportedAlgorithm, not a panic" {
    const t = std.testing;
    var key: HostKey = undefined;
    try HostKey.fromOpenSSH(&key, fixture_ecdsa_p256_key, null);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    key.ecdsa_p256.secret_key.bytes = @splat(0xff);
    try t.expectError(error.UnsupportedAlgorithm, signExchangeHash(&key, t.allocator, "exchange hash"));
    var good: HostKey = undefined;
    try HostKey.fromOpenSSH(&good, fixture_ecdsa_p256_key, null);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&good));
    t.allocator.free(try signExchangeHash(&good, t.allocator, "exchange hash"));
    // No memory for the signature is the allocator's failure, under its name.
    try t.expectError(error.OutOfMemory, signExchangeHash(&good, t.failing_allocator, "exchange hash"));
}

test "ServerConfig is constructible with a default server_software" {
    const t = std.testing;
    var seed: [32]u8 = @as([32]u8, @splat(1));
    const kp = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
    const keys = [_]HostKey{.{ .ed25519 = kp }};
    const cfg = ServerConfig{ .host_keys = &keys };
    try t.expectEqualStrings(transport.software_version, cfg.server_software);
    try t.expectEqual(@as(usize, 1), cfg.host_keys.len);
    _ = &seed;
}

// Host-key fixtures, shared with `stackprobe_test.zig`.
const vectors = @import("hostkey_vectors.zig");
const fixture_ed25519_key = vectors.ed25519_key;
const fixture_ed25519_pub_b64 = vectors.ed25519_pub_b64;
const fixture_rsa_key = vectors.rsa_key;
const fixture_rsa_pub_b64 = vectors.rsa_pub_b64;
const fixture_ecdsa_p256_key = vectors.ecdsa_p256_key;
const fixture_ecdsa_p256_pub_b64 = vectors.ecdsa_p256_pub_b64;
const fixture_ecdsa_p384_key = vectors.ecdsa_p384_key;
const fixture_ecdsa_p384_pub_b64 = vectors.ecdsa_p384_pub_b64;
const fixture_ecdsa_p521_key = vectors.ecdsa_p521_key;
const fixture_ecdsa_p521_pub_b64 = vectors.ecdsa_p521_pub_b64;

fn decodeFixturePub(b64: []const u8, buf: []u8) ![]u8 {
    const dec = std.base64.standard.Decoder;
    const n = try dec.calcSizeForSlice(b64);
    try dec.decode(buf[0..n], b64);
    return buf[0..n];
}

test "HostKey.fromOpenSSH: ed25519 fixture parses; K_S matches ssh-keygen's .pub blob" {
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    try t.expectEqualStrings("ssh-ed25519", hk.algorithmName());

    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var pubbuf: [128]u8 = undefined;
    const expected = try decodeFixturePub(fixture_ed25519_pub_b64, &pubbuf);
    try t.expectEqualSlices(u8, expected, blob);

    // Sign + verify round-trip through the wire blob.
    const h = @as([32]u8, @splat(0x5A));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    var cur = WireCursor{ .b = sig_blob };
    try t.expectEqualStrings("ssh-ed25519", try cur.string());
    const sig_bytes = try cur.string();
    try t.expectEqual(@as(usize, 64), sig_bytes.len);
    var sig_arr: [64]u8 = undefined;
    @memcpy(&sig_arr, sig_bytes);
    try Ed25519.Signature.fromBytes(sig_arr).verify(&h, hk.ed25519.public_key);
}

test "HostKey.fromOpenSSH: rsa fixture parses; K_S matches .pub; sha2-256 and sha2-512 signatures verify" {
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_rsa_key, null);
    try t.expectEqualStrings("rsa-sha2-256", hk.algorithmName());

    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var pubbuf: [1024]u8 = undefined;
    const expected = try decodeFixturePub(fixture_rsa_pub_b64, &pubbuf);
    try t.expectEqualSlices(u8, expected, blob);

    const h = @as([32]u8, @splat(0xA5));
    inline for (.{ HostKey.RsaHash.sha2_256, HostKey.RsaHash.sha2_512 }) |hash| {
        hk.rsa.hash = hash;
        const sig_blob = try hk.sign(t.allocator, &h);
        defer t.allocator.free(sig_blob);
        var cur = WireCursor{ .b = sig_blob };
        const algo = try cur.string();
        const sig_bytes = try cur.string();
        switch (hash) {
            .sha2_256 => {
                try t.expectEqualStrings("rsa-sha2-256", algo);
                try rsa.verifyPkcs1v15(hk.rsa.public_key, Sha256, &h, sig_bytes);
            },
            .sha2_512 => {
                try t.expectEqualStrings("rsa-sha2-512", algo);
                try rsa.verifyPkcs1v15(hk.rsa.public_key, Sha512, &h, sig_bytes);
            },
        }
    }
}

test "HostKey.fromOpenSSH: ecdsa-p256 fixture parses; K_S matches ssh-keygen's .pub blob (A1/examples/ssh.md S4+S5)" {
    // Before this fix, `HostKey.fromOpenSSH` returned `error.UnsupportedKeyType`
    // on exactly this fixture (an `ssh-keygen -t ecdsa -b 256` container) even
    // though `HostKey.ecdsa_p256`, `publicBlob`, and `sign` already handled
    // the variant fully -- the loader was the only gap. `example-apps/ssh-demo`
    // carried its own copy of this parser to work around it.
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ecdsa_p256_key, null);
    try t.expectEqualStrings("ecdsa-sha2-nistp256", hk.algorithmName());

    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var pubbuf: [256]u8 = undefined;
    const expected = try decodeFixturePub(fixture_ecdsa_p256_pub_b64, &pubbuf);
    try t.expectEqualSlices(u8, expected, blob);

    // Sign + verify round-trip through the wire blob, same mpint(r)||mpint(s)
    // decode the "wire shape verifies" test below uses.
    const pk = hk.ecdsa_p256.public_key;
    const h = @as([32]u8, @splat(0x3C));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    var scur = WireCursor{ .b = sig_blob };
    try t.expectEqualStrings("ecdsa-sha2-nistp256", try scur.string());
    const inner = try scur.string();
    var icur = WireCursor{ .b = inner };
    const r_m = std.mem.trimStart(u8, try icur.string(), &.{0});
    const s_m = std.mem.trimStart(u8, try icur.string(), &.{0});
    try t.expect(r_m.len <= 32 and s_m.len <= 32);
    var rs = @as([64]u8, @splat(0));
    @memcpy(rs[32 - r_m.len .. 32], r_m);
    @memcpy(rs[64 - s_m.len .. 64], s_m);
    try EcdsaP256.Signature.fromBytes(rs).verify(&h, pk);
}

test "HostKey.fromOpenSSH: ecdsa-p384 fixture parses; K_S matches ssh-keygen's .pub blob; signature verifies via transport" {
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ecdsa_p384_key, null);
    try t.expectEqualStrings("ecdsa-sha2-nistp384", hk.algorithmName());

    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var pubbuf: [256]u8 = undefined;
    const expected = try decodeFixturePub(fixture_ecdsa_p384_pub_b64, &pubbuf);
    try t.expectEqualSlices(u8, expected, blob);

    // The client's verifier accepts it, and refuses it under the wrong curve
    // name, a flipped octet of H, and as a P-256 key.
    const h = @as([48]u8, @splat(0x3C));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    try transport.verifySignature("ecdsa-sha2-nistp384", blob, sig_blob, &h);
    var h2 = h;
    h2[0] ^= 1;
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ecdsa-sha2-nistp384", blob, sig_blob, &h2));
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ecdsa-sha2-nistp256", blob, sig_blob, &h));
}

test "HostKey.fromOpenSSH: ecdsa-p521 fixture parses; K_S matches ssh-keygen's .pub blob; signature verifies via transport" {
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ecdsa_p521_key, null);
    try t.expectEqualStrings("ecdsa-sha2-nistp521", hk.algorithmName());
    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var pubbuf: [256]u8 = undefined;
    const expected = try decodeFixturePub(fixture_ecdsa_p521_pub_b64, &pubbuf);
    try t.expectEqualSlices(u8, expected, blob);
    const h = @as([64]u8, @splat(0x3C));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    try transport.verifySignature("ecdsa-sha2-nistp521", blob, sig_blob, &h);
    var h2 = h;
    h2[63] ^= 1;
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ecdsa-sha2-nistp521", blob, sig_blob, &h2));
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ecdsa-sha2-nistp384", blob, sig_blob, &h));
}

test "parseEcdsaP256OpenSSH: a curve other than nistp256 is UnsupportedKeyType, not accepted" {
    // Synthetic container (same construction style as the "rejects a key
    // type none of the three loaders handle" test above), naming a curve
    // this module has no `HostKey` variant for. `HostKey` only carries
    // `ecdsa_p256`, so nistp384/521 must be refused, not silently truncated
    // or misread as p256.
    const t = std.testing;
    var priv_buf: [256]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&priv_buf);
    try pw.writeAll(&[_]u8{ 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 }); // checkint1 == checkint2
    try messages.writeString(&pw, "ecdsa-sha2-nistp256");
    try messages.writeString(&pw, "nistp384"); // wrong curve, same key-type string
    try messages.writeString(&pw, "");
    try messages.writeString(&pw, "");
    try messages.writeString(&pw, ""); // comment
    // No padding needed: "none" cipher block size is 8, and this body's
    // length already lands on an 8-byte boundary by construction below.

    var bin: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&bin);
    try w.writeAll("openssh-key-v1\x00");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "");
    try w.writeAll(&[_]u8{ 0, 0, 0, 1 });
    try messages.writeString(&w, ""); // public blob (unchecked before the curve check)
    try messages.writeString(&w, pw.buffered());

    var kp: EcdsaP256.KeyPair = undefined;
    try t.expectError(error.UnsupportedKeyType, parseEcdsaP256OpenSSH(&kp, w.buffered(), ""));
}

test "HostKey.sign/publicBlob: ecdsa-p256 mpint(r)||mpint(s) wire shape verifies" {
    const t = std.testing;
    var seed: [32]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i + 7);
    const kp = try EcdsaP256.KeyPair.generateDeterministic(seed);
    const hk: HostKey = .{ .ecdsa_p256 = kp };

    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var kcur = WireCursor{ .b = blob };
    try t.expectEqualStrings("ecdsa-sha2-nistp256", try kcur.string());
    try t.expectEqualStrings("nistp256", try kcur.string());
    const q = try kcur.string();
    const pk = try EcdsaP256.PublicKey.fromSec1(q);

    const h = @as([32]u8, @splat(0x3C));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    var scur = WireCursor{ .b = sig_blob };
    try t.expectEqualStrings("ecdsa-sha2-nistp256", try scur.string());
    const inner = try scur.string();
    var icur = WireCursor{ .b = inner };
    const r_m = std.mem.trimStart(u8, try icur.string(), &.{0});
    const s_m = std.mem.trimStart(u8, try icur.string(), &.{0});
    try t.expect(r_m.len <= 32 and s_m.len <= 32);
    var rs = @as([64]u8, @splat(0));
    @memcpy(rs[32 - r_m.len .. 32], r_m);
    @memcpy(rs[64 - s_m.len .. 64], s_m);
    try EcdsaP256.Signature.fromBytes(rs).verify(&h, pk);
}

test "parseEd25519OpenSSH: a cipher OpenSSH keys do not use is UnsupportedCipher" {
    const t = std.testing;
    // aes128-ctr is a transport cipher, never a private-key one (OpenSSH and
    // Go's x/crypto/ssh read aes256-ctr and aes256-cbc only).
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeAll("openssh-key-v1\x00");
    try messages.writeString(&w, "aes128-ctr");
    try messages.writeString(&w, "bcrypt");
    try messages.writeString(&w, "\x00\x00\x00\x04salt\x00\x00\x00\x04");
    try w.writeAll(&[_]u8{ 0, 0, 0, 1 }); // nkeys
    try messages.writeString(&w, ""); // public blob
    try messages.writeString(&w, "0123456789abcdef"); // private section
    var kp: Ed25519.KeyPair = undefined;
    try t.expectError(error.UnsupportedCipher, parseEd25519OpenSSH(&kp, w.buffered(), "pw"));
}

test "HostKey.fromOpenSSH: passphrase-protected ed25519 (ctr, cbc) and ecdsa-p256 load; wrong or no passphrase refused" {
    const t = std.testing;
    const v = @import("hostkey_vectors.zig");
    const Case = struct { text: []const u8, pub_b64: []const u8 };
    const cases = [_]Case{
        .{ .text = v.ed25519_enc_ctr_key, .pub_b64 = v.ed25519_enc_ctr_pub_b64 },
        .{ .text = v.ed25519_enc_cbc_key, .pub_b64 = v.ed25519_enc_cbc_pub_b64 },
        .{ .text = v.ecdsa_p256_enc_ctr_key, .pub_b64 = v.ecdsa_p256_enc_ctr_pub_b64 },
    };
    for (cases) |c| {
        var hk: HostKey = undefined;
        try HostKey.fromOpenSSH(&hk, c.text, v.enc_passphrase);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&hk));
        const blob = try hk.publicBlob(t.allocator);
        defer t.allocator.free(blob);
        var want_buf: [256]u8 = undefined;
        const dec = std.base64.standard.Decoder;
        const want = want_buf[0..try dec.calcSizeForSlice(c.pub_b64)];
        try dec.decode(want, c.pub_b64);
        try t.expectEqualSlices(u8, want, blob);

        var bad: HostKey = undefined;
        try t.expectError(error.IncorrectPassphrase, HostKey.fromOpenSSH(&bad, c.text, "not the passphrase"));
        try t.expectError(error.IncorrectPassphrase, HostKey.fromOpenSSH(&bad, c.text, null));
    }
}

/// The `.pub` line's blob (`ssh-mldsa44-ed25519 <base64> comment`).
fn mldsaFixtureBlob(buf: *[1371]u8) ![]const u8 {
    const line = vectors.mldsa44_ed25519_pub_line;
    var it = std.mem.tokenizeAny(u8, line, " \n");
    _ = it.next();
    const b64 = it.next().?;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(b64);
    if (n != buf.len) return error.BadFixture;
    try std.base64.standard.Decoder.decode(buf, b64);
    return buf;
}

test "HostKey.fromOpenSSH: ssh-mldsa44-ed25519 (OpenSSH 10.6p2 ssh-keygen) loads; K_S is the .pub blob; signatures verify" {
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, vectors.mldsa44_ed25519_key, null);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hk));
    try t.expectEqualStrings("ssh-mldsa44-ed25519", hk.algorithmName());
    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var want_buf: [1371]u8 = undefined;
    try t.expectEqualSlices(u8, try mldsaFixtureBlob(&want_buf), blob);

    const h = @as([32]u8, @splat(0x5D));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    try t.expectEqual(@as(usize, 4 + 19 + 4 + 2484), sig_blob.len);
    try transport.verifySignature("ssh-mldsa44-ed25519", blob, sig_blob, &h);
    var h2 = h;
    h2[31] ^= 0x80;
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ssh-mldsa44-ed25519", blob, sig_blob, &h2));
    // The same signature under the blob read as another type is refused.
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ssh-ed25519", blob, sig_blob, &h));

    // The passphrase-protected twin (ssh-keygen -p) is the same key.
    var enc: HostKey = undefined;
    try HostKey.fromOpenSSH(&enc, vectors.mldsa44_ed25519_enc_key, vectors.mldsa44_ed25519_enc_passphrase);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&enc));
    try t.expectEqualSlices(u8, &hk.mldsa44_ed25519.seed, &enc.mldsa44_ed25519.seed);
    var bad: HostKey = undefined;
    try t.expectError(error.IncorrectPassphrase, HostKey.fromOpenSSH(&bad, vectors.mldsa44_ed25519_enc_key, "not the passphrase"));
    try t.expectError(error.IncorrectPassphrase, HostKey.fromOpenSSH(&bad, vectors.mldsa44_ed25519_enc_key, null));
}

test "HostKey.fromOpenSSH: ssh-mldsa87-p384 (OpenSSH ssh-keygen) loads; K_S is the .pub blob; signatures verify" {
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, vectors.mldsa87_p384_key, null);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hk));
    try t.expectEqualStrings("ssh-mldsa87-p384", hk.algorithmName());
    try hk.check();
    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var line_buf: [2717]u8 = undefined;
    const line = try @import("keys.zig").parseAuthorizedKeyLine(vectors.mldsa87_p384_pub_line, &line_buf);
    try t.expectEqualSlices(u8, line.key.blob, blob);

    const h = @as([32]u8, @splat(0x5D));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    try transport.verifySignature("ssh-mldsa87-p384", blob, sig_blob, &h);
    var h2 = h;
    h2[31] ^= 0x80;
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ssh-mldsa87-p384", blob, sig_blob, &h2));
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ssh-mldsa44-ed25519", blob, sig_blob, &h));
    // The key string one byte short and one byte long.
    for ([_]usize{ mldsa_p384.public_length - 1, mldsa_p384.public_length + 1 }) |n| {
        var pk: [mldsa_p384.public_length + 1]u8 = @splat(0);
        pk[0..mldsa_p384.public_length].* = hk.mldsa87_p384.public_key;
        var buf: [3072]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try messages.writeString(&w, mldsa_p384.name);
        try messages.writeString(&w, pk[0..n]);
        try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature(mldsa_p384.name, w.buffered(), sig_blob, &h));
    }

    var enc: HostKey = undefined;
    try HostKey.fromOpenSSH(&enc, vectors.mldsa87_p384_enc_key, vectors.mldsa44_ed25519_enc_passphrase);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&enc));
    try t.expectEqualSlices(u8, &hk.mldsa87_p384.seed, &enc.mldsa87_p384.seed);
    var bad: HostKey = undefined;
    try t.expectError(error.IncorrectPassphrase, HostKey.fromOpenSSH(&bad, vectors.mldsa87_p384_enc_key, "not the passphrase"));
}

test "parseMldsa44Ed25519Body: a seed that does not derive the public key, and wrong field lengths, are refused; out is zeroed" {
    const t = std.testing;
    var bin_buf: [8192]u8 = undefined;
    const bin = try pemDecodeOpensshBlock(vectors.mldsa44_ed25519_key, &bin_buf);
    var kp: mldsa_ed25519.KeyPair = undefined;
    try parseHybridBody(mldsa_ed25519, &kp, bin, "");
    const seed = kp.seed;

    // Locate the seed string in the plain section: it follows the second
    // copy of the public key.
    const seed_off = std.mem.findLast(u8, bin, &kp.public_key).? + kp.public_key.len + 4;
    try t.expectEqualSlices(u8, &seed, bin[seed_off..][0..64]);

    // Each seed half flipped: the derived key is another key.
    for ([_]usize{ 0, 32 }) |half| {
        var copy_buf: [8192]u8 = undefined;
        const copy = copy_buf[0..bin.len];
        @memcpy(copy, bin);
        copy[seed_off + half] ^= 1;
        var out: mldsa_ed25519.KeyPair = undefined;
        try t.expectError(error.InvalidPrivateKey, parseMldsa44Ed25519OpenSSH(&out, copy, ""));
        try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&out), 0));
    }
    // The section's public key copy disagreeing with the container's.
    {
        var copy_buf: [8192]u8 = undefined;
        const copy = copy_buf[0..bin.len];
        @memcpy(copy, bin);
        copy[seed_off - 4 - 1] ^= 1; // last byte of the section's public key
        var out: mldsa_ed25519.KeyPair = undefined;
        try t.expectError(error.InvalidPrivateKey, parseMldsa44Ed25519OpenSSH(&out, copy, ""));
    }
    // A seed string one byte short (its length field says 63): the framing
    // after it no longer parses or the length is refused, never a panic.
    {
        var copy_buf: [8192]u8 = undefined;
        const copy = copy_buf[0..bin.len];
        @memcpy(copy, bin);
        std.mem.writeInt(u32, copy[seed_off - 4 ..][0..4], 63, .big);
        var out: mldsa_ed25519.KeyPair = undefined;
        if (parseMldsa44Ed25519OpenSSH(&out, copy, "")) |_| return error.TestUnexpectedResult else |e| try t.expect(e == error.InvalidPrivateKey or e == error.InvalidOpenSSH);
    }
    std.crypto.secureZero(u8, std.mem.asBytes(&kp));
}

test "transport.verifySignature: ssh-mldsa44-ed25519 refuses a key or signature of the wrong length, whatever follows" {
    const t = std.testing;
    const hk: HostKey = .{ .mldsa44_ed25519 = try .fromSeed(&@as([64]u8, @splat(0x37))) };
    const kp = &hk.mldsa44_ed25519;
    const h = @as([32]u8, @splat(0x21));
    const sig_blob = try hk.sign(t.allocator, &h);
    defer t.allocator.free(sig_blob);
    const sig = sig_blob[4 + mldsa_ed25519.name.len + 4 ..];
    try t.expectEqual(@as(usize, mldsa_ed25519.signature_length), sig.len);

    var kbuf: [2048]u8 = undefined;
    var sbuf: [4096]u8 = undefined;
    const pk_ok = try hk.publicBlob(t.allocator);
    defer t.allocator.free(pk_ok);
    try transport.verifySignature(mldsa_ed25519.name, pk_ok, sig_blob, &h);

    // The key string one byte short, and one byte long (the extra byte is a
    // valid-looking continuation: only the length check refuses it).
    for ([_]usize{ mldsa_ed25519.public_length - 1, mldsa_ed25519.public_length + 1 }) |n| {
        var pk_arr: [mldsa_ed25519.public_length + 1]u8 = @splat(0);
        @memcpy(pk_arr[0..mldsa_ed25519.public_length], &kp.public_key);
        var kw: std.Io.Writer = .fixed(&kbuf);
        try messages.writeString(&kw, mldsa_ed25519.name);
        try messages.writeString(&kw, pk_arr[0..n]);
        try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature(mldsa_ed25519.name, kw.buffered(), sig_blob, &h));
    }
    // The signature string one byte short, and one byte long.
    for ([_]usize{ mldsa_ed25519.signature_length - 1, mldsa_ed25519.signature_length + 1 }) |n| {
        var sig_arr: [mldsa_ed25519.signature_length + 1]u8 = @splat(0);
        @memcpy(sig_arr[0..mldsa_ed25519.signature_length], sig);
        var sw: std.Io.Writer = .fixed(&sbuf);
        try messages.writeString(&sw, mldsa_ed25519.name);
        try messages.writeString(&sw, sig_arr[0..n]);
        try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature(mldsa_ed25519.name, pk_ok, sw.buffered(), &h));
    }
}

test "transport.verifySignature: ssh-mldsa87-p384 refuses a longer key string and a changed signature" {
    const t = std.testing;
    const gpa = t.allocator;
    const hk: HostKey = .{ .mldsa87_p384 = try .fromSeed(&@as([mldsa_p384.seed_length]u8, @splat(0x37))) };
    const h = @as([32]u8, @splat(0x21));
    const sig_blob = try hk.sign(gpa, &h);
    defer gpa.free(sig_blob);
    const pk_ok = try hk.publicBlob(gpa);
    defer gpa.free(pk_ok);
    try transport.verifySignature(mldsa_p384.name, pk_ok, sig_blob, &h);

    var pk_arr: [mldsa_p384.public_length + 1]u8 = @splat(0);
    @memcpy(pk_arr[0..mldsa_p384.public_length], &hk.mldsa87_p384.public_key);
    var kbuf: [3072]u8 = undefined;
    var kw: std.Io.Writer = .fixed(&kbuf);
    try messages.writeString(&kw, mldsa_p384.name);
    try messages.writeString(&kw, &pk_arr);
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature(mldsa_p384.name, kw.buffered(), sig_blob, &h));

    const other = @as([32]u8, @splat(0x22));
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature(mldsa_p384.name, pk_ok, sig_blob, &other));
}

/// The client's half of one RFC 10042 exchange over `port`, against whatever answers.
const MlkemNistClient = struct {
    port: u16,
    name: []const u8,
    policy: transport.HostKeyPolicy,
    result: transport.KexResult = .{},
    err: ?anyerror = null,

    fn run(self: *MlkemNistClient) void {
        self.runInner() catch |e| {
            self.err = e;
        };
    }

    fn runInner(self: *MlkemNistClient) !void {
        var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
        defer threaded.deinit();
        const io = threaded.io();
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        var stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [8192]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var none: transport.CipherState = .plaintext;
        try transport.mlkemNistKex(&self.result, &sr.interface, &sw.interface, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", self.policy, self.name, "ssh-ed25519");
    }
};

test "RFC 10042 client: the reply's message number, the host-key policy and the key's digest" {
    const t = std.testing;
    const gpa = t.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hk: HostKey = .{ .ed25519 = try Ed25519.KeyPair.generateDeterministic(@splat(9)) };
    const k_s = try HostIdentity.of(&hk).publicBlob(gpa);
    defer gpa.free(k_s);

    const Refuse = struct {
        fn f(_: *anyopaque, _: transport.HostKeyInfo) transport.HostKeyVerdict {
            return .{ .reject = .unknown_host };
        }
    };
    const Case = enum { accepted, refused, other_message };
    for ([_][]const u8{ "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384" }) |name| {
        for (std.enums.values(Case)) |case| {
            var port: u16 = 0;
            var listener = try listenLoopback(io, &port);
            defer listener.deinit(io);
            var client: MlkemNistClient = .{
                .port = port,
                .name = name,
                .policy = if (case == .refused) .{ .verifier = .{ .verifyFn = Refuse.f } } else accept_any_host_key,
            };
            const th = try std.Thread.spawn(.{}, MlkemNistClient.run, .{&client});
            var joined = false;
            defer if (!joined) th.join();
            var stream = try acceptBounded(io, &listener, accept_timeout_ms);
            defer stream.close(io);
            var rbuf: [8192]u8 = undefined;
            var wbuf: [32 * 1024]u8 = undefined;
            var sr = stream.reader(io, &rbuf);
            var sw = stream.writer(io, &wbuf);

            // The server's reply goes to a buffer first, so it can be changed.
            var reply_buf: [32 * 1024]u8 = undefined;
            var reply: std.Io.Writer = .fixed(&reply_buf);
            var none: transport.CipherState = .plaintext;
            var kr: transport.KexResult = .{};
            try mlkemNistKexServer(&kr, &sr.interface, &reply, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &hk, gpa, name);
            var rr: std.Io.Reader = .fixed(reply.buffered());
            var pbuf: [32 * 1024]u8 = undefined;
            const pkt = try transport.readPacket(&rr, &none, &pbuf);
            var payload: [32 * 1024]u8 = undefined;
            @memcpy(payload[0..pkt.payload.len], pkt.payload);
            if (case == .other_message) payload[0] = @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT);
            var clear: transport.CipherState = .plaintext;
            try transport.writePacket(&sw.interface, &clear, .os, payload[0..pkt.payload.len]);
            th.join();
            joined = true;

            switch (case) {
                .accepted => {
                    try t.expectEqual(@as(?anyerror, null), client.err);
                    try t.expectEqualSlices(u8, kr.hash(), client.result.hash());
                    var digest: [32]u8 = undefined;
                    Sha256.hash(k_s, &digest, .{});
                    try t.expectEqualSlices(u8, &digest, &client.result.host_key_digest);
                },
                .refused => try t.expectEqual(@as(?anyerror, error.HostKeyVerificationFailed), client.err),
                .other_message => try t.expectEqual(@as(?anyerror, error.KexFailed), client.err),
            }
        }
    }
}

/// A client that asks for a re-exchange before it asks for the userauth service.
const EarlyKexinitClient = struct {
    port: u16,
    err: ?anyerror = null,

    fn run(self: *EarlyKexinitClient) void {
        self.runInner() catch |e| {
            self.err = e;
        };
    }

    fn runInner(self: *EarlyKexinitClient) !void {
        const gpa = std.testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        var stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = transport.Transport.init(&sr.interface, &sw.interface);
        defer t.deinit();
        try t.clientHandshake(gpa, accept_any_host_key);
        try t.sendPacket(&.{@backingInt(messages.MessageType.SSH_MSG_KEXINIT)});
        var pbuf: [8192]u8 = undefined;
        try t.requestService("ssh-userauth", &pbuf);
    }
};

test "serverHandshake refuses a re-exchange asked for before the userauth service" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const keys = [_]HostKey{.{ .ed25519 = try Ed25519.KeyPair.generateDeterministic(@splat(9)) }};
    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);
    var client: EarlyKexinitClient = .{ .port = port };
    const th = try std.Thread.spawn(.{}, EarlyKexinitClient.run, .{&client});
    var joined = false;
    defer if (!joined) th.join();
    var stream = try acceptBounded(io, &listener, accept_timeout_ms);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var tr = try accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &keys });
    defer tr.deinit();
    th.join();
    joined = true;
    try std.testing.expectEqual(@as(?anyerror, null), client.err);
}

const MldsaContainerCase = struct {
    check2: u32 = 0x1122_3344,
    /// `M.name` unless set.
    keytype: ?[]const u8 = null,
    /// The section's copy of the public key: as is, one byte flipped, or one byte too long.
    section_pub: enum { same, flipped, extra } = .same,
    private_long: bool = false,
    comment_len: usize = 5,
    pad: []const u8 = "",
    container_pub_flipped: bool = false,
    empty_section: bool = false,
};

/// A plain (`none`/`none`) openssh-key-v1 container for `kp`, laid out as
/// `ssh_mldsa44_ed25519_serialize_private` (or `ssh_mldsa87_p384_…`) does, with one deviation per `c`.
fn mldsaContainer(comptime M: type, buf: []u8, kp: *const M.KeyPair, c: MldsaContainerCase) []const u8 {
    var sec_buf: [4096]u8 = undefined;
    var sw: std.Io.Writer = .fixed(&sec_buf);
    if (!c.empty_section) {
        sw.writeInt(u32, 0x1122_3344, .big) catch unreachable;
        sw.writeInt(u32, c.check2, .big) catch unreachable;
        messages.writeString(&sw, c.keytype orelse M.name) catch unreachable;
        var pub_arr: [M.public_length + 1]u8 = @splat(0);
        @memcpy(pub_arr[0..M.public_length], &kp.public_key);
        if (c.section_pub == .flipped) pub_arr[M.public_length - 1] ^= 1;
        messages.writeString(&sw, pub_arr[0 .. M.public_length + @intFromBool(c.section_pub == .extra)]) catch unreachable;
        var priv_arr: [128]u8 = @splat(0);
        var pw: std.Io.Writer = .fixed(&priv_arr);
        M.writePrivate(&pw, &kp.seed) catch unreachable;
        messages.writeString(&sw, priv_arr[4 .. pw.end + @intFromBool(c.private_long)]) catch unreachable;
        messages.writeString(&sw, "comment-text"[0..c.comment_len]) catch unreachable;
        sw.writeAll(c.pad) catch unreachable;
    }

    var blob_buf: [3072]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&blob_buf);
    messages.writeString(&bw, M.name) catch unreachable;
    var cpub = kp.public_key;
    if (c.container_pub_flipped) cpub[M.public_length - 1] ^= 1;
    messages.writeString(&bw, &cpub) catch unreachable;

    var w: std.Io.Writer = .fixed(buf);
    w.writeAll("openssh-key-v1\x00") catch unreachable;
    messages.writeString(&w, "none") catch unreachable;
    messages.writeString(&w, "none") catch unreachable;
    messages.writeString(&w, "") catch unreachable;
    w.writeInt(u32, 1, .big) catch unreachable;
    messages.writeString(&w, bw.buffered()) catch unreachable;
    messages.writeString(&w, sw.buffered()) catch unreachable;
    return w.buffered();
}

test "the hybrid key parsers: every container guard refuses its own deviation, and out is zeroed on each" {
    try containerGuards(mldsa_ed25519, parseMldsa44Ed25519OpenSSH);
    try containerGuards(mldsa_p384, parseMldsa87P384OpenSSH);
}

fn containerGuards(comptime M: type, comptime parse: anytype) !void {
    const t = std.testing;
    const kp = try M.KeyPair.fromSeed(&@splat(0x5A));
    var buf: [8192]u8 = undefined;

    // Positive controls: no padding, and the 1..7 padding OpenSSH writes.
    {
        var out: M.KeyPair = undefined;
        try parse(&out, mldsaContainer(M, &buf, &kp, .{}), "");
        try t.expectEqualSlices(u8, &kp.seed, &out.seed);
        try t.expectEqualSlices(u8, &kp.public_key, &out.public_key);
        try parse(&out, mldsaContainer(M, &buf, &kp, .{ .comment_len = 6, .pad = &.{ 1, 2, 3, 4, 5, 6, 7 } }), "");
        try t.expectEqualSlices(u8, &kp.seed, &out.seed);
    }

    const Case = struct { c: MldsaContainerCase, want: HostKey.FromOpenSSHError };
    const cases = [_]Case{
        .{ .c = .{ .empty_section = true }, .want = error.InvalidOpenSSH }, // shorter than the two check ints
        .{ .c = .{ .check2 = 0x1122_3345 }, .want = error.InvalidOpenSSH }, // check ints differ
        .{ .c = .{ .keytype = "ssh-mldsa44-ed25518" }, .want = error.UnsupportedKeyType },
        .{ .c = .{ .section_pub = .extra }, .want = error.InvalidPrivateKey }, // one byte too many
        .{ .c = .{ .private_long = true }, .want = error.InvalidPrivateKey }, // one byte after the private field
        .{ .c = .{ .comment_len = 6, .pad = &.{ 1, 2, 3, 4, 5, 6, 8 } }, .want = error.InvalidOpenSSH }, // padding byte wrong
        .{ .c = .{ .pad = &.{ 1, 2, 3, 4, 5, 6, 7, 8 } }, .want = error.InvalidOpenSSH }, // a whole block of padding
        .{ .c = .{ .section_pub = .flipped }, .want = error.InvalidPrivateKey }, // section's key is not the seeds' key
        .{ .c = .{ .container_pub_flipped = true }, .want = error.InvalidPrivateKey }, // container's key is not the seeds' key
    };
    for (cases, 0..) |case, i| {
        const bin = mldsaContainer(M, &buf, &kp, case.c);
        var out: M.KeyPair = .{ .seed = @splat(0xEE), .public_key = @splat(0xEE) };
        t.expectError(case.want, parse(&out, bin, "")) catch |e| {
            std.debug.print("container case {d}\n", .{i});
            return e;
        };
        try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&out), 0));
    }

    // The body itself wipes `out` once the seeds were expanded and a later
    // comparison fails (its callers wipe too; this is the body's own guarantee).
    var out: M.KeyPair = undefined;
    try t.expectError(error.InvalidPrivateKey, parseHybridBody(M, &out, mldsaContainer(M, &buf, &kp, .{ .container_pub_flipped = true }), ""));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&out), 0));
    // A private field that is refused must not leave a zero seed to be used: a
    // file whose public key is the zero seed's is refused all the same.
    const zero = M.KeyPair.fromSeed(&@splat(0)) catch return; // no key for a P-384 scalar of 0
    try t.expectError(error.InvalidPrivateKey, parse(&out, mldsaContainer(M, &buf, &zero, .{ .private_long = true }), ""));
}

test "a hybrid host key through every KEX method: the reply buffers hold K_S and the 2.5 and 4.7 KiB signatures" {
    for ([_]HostKey{
        .{ .mldsa44_ed25519 = try .fromSeed(&@splat(0x42)) },
        .{ .mldsa87_p384 = try .fromSeed(&@splat(0x42)) },
    }) |hk| try everyKex(&hk);
}

fn everyKex(hk: *const HostKey) !void {
    const t = std.testing;
    for (transport.kex_algorithms ++ transport.optional_kex_algorithms) |name| {
        const only = [_][]const u8{name};
        const neg = selfConsistencyWith(hk, .{ .kex = &only }, .{ .kex = &only }) catch |e| {
            std.debug.print("kex {s}: {t}\n", .{ name, e });
            return e;
        };
        try t.expectEqualStrings(name, neg.kex);
        try t.expectEqualStrings(hk.algorithmName(), neg.host_key);
    }
}

test "pemDecodeOpensshBlock: a body made of the END line's letters decodes; END found as the first '-' after the body" {
    const t = std.testing;
    // "ENDOPENSSHPRIVATEKEY" is 20 valid base64 characters (15 bytes): the END
    // line's own letters inside the body must not end it.
    const body = "ENDOPENSSHPRIVATEKEY";
    var want: [15]u8 = undefined;
    try std.base64.standard.Decoder.decode(&want, body);
    var out: [64]u8 = undefined;
    const got = try pemDecodeOpensshBlock("-----BEGIN OPENSSH PRIVATE KEY-----\r\n  " ++ body ++
        "\r\n-----END OPENSSH PRIVATE KEY-----\r\n", &out);
    try t.expectEqualSlices(u8, &want, got);
    // A body that decodes to more than `out` holds is refused, not truncated.
    try t.expectError(error.InvalidPem, pemDecodeOpensshBlock("-----BEGIN OPENSSH PRIVATE KEY-----\n" ++ body ++
        "\n-----END OPENSSH PRIVATE KEY-----\n", out[0..14]));
    // A '-' inside the body is where the END line must start.
    try t.expectError(error.InvalidPem, pemDecodeOpensshBlock("-----BEGIN OPENSSH PRIVATE KEY-----\nENDO-PENS\n" ++
        "-----END OPENSSH PRIVATE KEY-----\n", &out));
    // No BEGIN line at all.
    try t.expectError(error.MissingPemBlock, pemDecodeOpensshBlock(body, &out));
}

test "pemDecodeOpensshBlock through keycodec: other labels before are skipped, a later block is never walked, empty body refused" {
    const t = std.testing;
    const key = fixture_ed25519_key;
    var want: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &want);
    const ref = try pemDecodeOpensshBlock(key, &want);
    var out: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &out);
    var text: [8192]u8 = undefined;

    const cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    const after_cert = try std.mem.print(&text, "{s}{s}", .{ cert, key });
    try t.expectEqualSlices(u8, ref, try pemDecodeOpensshBlock(after_cert, &out));

    // A block that is not the wanted one and is not closed: refused, never
    // a key found past it by accident of the layout.
    const stray = try std.mem.print(&text, "see -----BEGIN the docs\n{s}", .{key});
    try t.expectEqualSlices(u8, ref, try pemDecodeOpensshBlock(stray, &out));

    // The wanted block is returned at once: a broken block after it is not read.
    const broken_after = try std.mem.print(&text, "{s}-----BEGIN CERTIFICATE-----\nAAAA\n", .{key});
    try t.expectEqualSlices(u8, ref, try pemDecodeOpensshBlock(broken_after, &out));

    // Two OPENSSH blocks: the first.
    const two = try std.mem.print(&text, "{s}-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", .{key});
    try t.expectEqualSlices(u8, ref, try pemDecodeOpensshBlock(two, &out));

    // A broken block of another label BEFORE the key is walked past (delta
    // audit F F1); a broken OPENSSH block alone is a PEM error.
    const broken_before = try std.mem.print(&text, "-----BEGIN CERTIFICATE-----\nAAAA\n{s}", .{key});
    try t.expectEqualSlices(u8, ref, try pemDecodeOpensshBlock(broken_before, &out));
    try t.expectError(error.InvalidPem, pemDecodeOpensshBlock("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n", &out));

    // An empty body is a PEM error; no OPENSSH block at all is a missing one.
    try t.expectError(error.InvalidPem, pemDecodeOpensshBlock("-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n", &out));
    try t.expectError(error.MissingPemBlock, pemDecodeOpensshBlock(cert, &out));
}

test "HostKey.fromOpenSSH: END-line letters in the body load; truncated or garbled END refused; the first block is used" {
    const t = std.testing;
    const end_line = "-----END OPENSSH PRIVATE KEY-----";
    const ei = std.mem.find(u8, fixture_ed25519_key, end_line).?;
    const body_part = fixture_ed25519_key[0..ei]; // BEGIN line + body
    // The fixture's body carries letters of the END line (BMH skipped by
    // them); D and P do not occur in it, the decoder test above covers them.
    for ("ENOSHRIVATKY") |c| try t.expect(std.mem.findScalar(u8, body_part["-----BEGIN".len..], c) != null);

    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    try t.expectEqualStrings("ssh-ed25519", hk.algorithmName());

    // Truncated, garbled or missing END line.
    const bad_ends = [_][]const u8{
        "-----END OPENSSH PRIVATE KE",
        "-----END OPENSSH PUBLIC KEY-----",
        "----END OPENSSH PRIVATE KEY-----",
        "",
    };
    for (bad_ends) |e| {
        const text = try std.mem.concat(t.allocator, u8, &.{ body_part, e });
        defer t.allocator.free(text);
        try t.expectError(error.InvalidPem, HostKey.fromOpenSSH(&hk, text, null));
    }

    // Two blocks: the first one is loaded, whichever key it holds.
    {
        const text = try std.mem.concat(t.allocator, u8, &.{ fixture_ed25519_key, "\n", vectors.ecdsa_p256_key });
        defer t.allocator.free(text);
        try HostKey.fromOpenSSH(&hk, text, null);
        try t.expectEqualStrings("ssh-ed25519", hk.algorithmName());
    }
    {
        const text = try std.mem.concat(t.allocator, u8, &.{ vectors.ecdsa_p256_key, "\n", fixture_ed25519_key });
        defer t.allocator.free(text);
        try HostKey.fromOpenSSH(&hk, text, null);
        try t.expectEqualStrings("ecdsa-sha2-nistp256", hk.algorithmName());
    }
    // A first block with a broken END is refused even when a good one follows.
    {
        const text = try std.mem.concat(t.allocator, u8, &.{ body_part, "-----END OPENSSH PRIVATE KE\n", fixture_ed25519_key });
        defer t.allocator.free(text);
        try t.expectError(error.InvalidPem, HostKey.fromOpenSSH(&hk, text, null));
    }
}

test "HostKey.fromOpenSSH rejects a key type none of the three loaders handle" {
    // `ssh-dss` (DSA) is a real OpenSSH container key-type name this module
    // has never implemented for any of the three loaders (rsa, ed25519,
    // ecdsa-p256) -- unlike `ecdsa-sha2-nistp256`, which used to be this
    // test's example before `parseEcdsaP256OpenSSH` closed A1 audit
    // S4+S5 (that type now has to route to a *different* error than this
    // one, see the fixture/mutation tests above).
    const t = std.testing;
    var bin: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&bin);
    try w.writeAll("openssh-key-v1\x00");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "");
    try w.writeAll(&[_]u8{ 0, 0, 0, 1 });
    var pb: [64]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&pb);
    try messages.writeString(&pw, "ssh-dss");
    try messages.writeString(&w, pw.buffered());
    try messages.writeString(&w, "");
    // Wrap as PEM.
    var b64buf: [512]u8 = undefined;
    const enc = std.base64.standard.Encoder;
    const body = enc.encode(&b64buf, w.buffered());
    const text = try t.allocator.print(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{s}\n-----END OPENSSH PRIVATE KEY-----\n",
        .{body},
    );
    defer t.allocator.free(text);
    var hk: HostKey = undefined;
    try t.expectError(error.UnsupportedKeyType, HostKey.fromOpenSSH(&hk, text, null));
}

// ── self-consistency: our client ↔ our server over loopback TCP ─────────────

/// These tests dial our OWN server, whose host key the test itself
/// generated, so the trust decision is already discharged by construction.
/// Never a template for real code — see `transport.HostKeyPolicy`.
const accept_any_host_key: transport.HostKeyPolicy = .{ .verifier = .{ .verifyFn = struct {
    fn f(_: *anyopaque, _: transport.HostKeyInfo) transport.HostKeyVerdict {
        return .accept;
    }
}.f }, .host = "127.0.0.1" };

/// A listener on a loopback port the kernel picks. Not a random one with
/// `reuse_address`: that sets SO_REUSEPORT too, so two test processes could
/// share a port, and a client of one reached the listener of the other.
fn listenLoopback(io: std.Io, port_out: *u16) !std.Io.net.Server {
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const listener = addr.listen(io, .{}) catch return error.SkipZigTest;
    port_out.* = listener.socket.address.getPort();
    return listener;
}

/// ⭐ `accept`, but it cannot wait forever. Every accept in this module's tests
/// goes through here.
///
/// THE FAILURE MODE IS NOT A SLOW PEER, IT IS A PEER THAT ALREADY GAVE UP. The
/// live tests below spawn a real `/usr/bin/ssh` and then block in `accept`
/// waiting for it. A client that exits before connecting — a version that
/// rejects one of our `-o` options, a key it declines to load, anything —
/// leaves nobody to connect, and a bare `accept` then blocks for as long as the
/// process lives. That is not a hypothetical: `ssh` was the only
/// module still running in every CI lane, alone for 23 to 64 minutes, and took
/// the six-hour job limit and every other lane's verdict with it. The same
/// tests pass locally in four seconds.
///
/// ⛔ `SO_RCVTIMEO` is NOT the way to do this, though it is the obvious one:
/// `accept` honours it, but `std.Io.Threaded` treats the resulting `EAGAIN` as
/// impossible and panics with "programmer bug caused syscall error: AGAIN".
/// Measured, not guessed. `poll(2)` on the raw handle stays outside `std.Io`
/// entirely, which is why it works — and it is what `opcua`'s interop driver
/// already uses for the same reason.
///
/// Staying outside `std.Io` cuts both ways: `std.posix.poll` also is not a
/// cancellation point. It retries on `EINTR`, and a thread parked in it is
/// never signalled by `Threaded` at all, so the wait runs to its full
/// `timeout_ms` regardless of a pending `Future.cancel` — which would
/// otherwise come back as an ordinary `error.AcceptPollFailed` or, worse, as
/// `error.PeerNeverConnected` indistinguishable from a peer that genuinely
/// never showed up. `checkCanceled` recovers it once the wait ends, on both
/// exit paths.
fn checkCanceled(io: std.Io) error{Canceled}!void {
    // `Io.checkCancel` acknowledges the request and reports it exactly once;
    // the answer has to be converted into an error right here, not asked for
    // again.
    io.checkCancel() catch return error.Canceled;
}

fn acceptBounded(io: std.Io, listener: *std.Io.net.Server, timeout_ms: i32) !std.Io.net.Stream {
    var fds = [_]std.posix.pollfd{.{
        .fd = listener.socket.handle,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const n = std.posix.poll(&fds, timeout_ms) catch {
        try checkCanceled(io);
        return error.AcceptPollFailed;
    };
    if (n == 0) {
        try checkCanceled(io);
        // A connection that never arrives is a FAILURE, not a skip: the peer
        // was present enough to be spawned, so "it did not connect" is a
        // finding.
        return error.PeerNeverConnected;
    }
    return listener.accept(io);
}

test "acceptBounded: a canceled wait surfaces Canceled, not an idle poll timeout" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);

    // Nobody connects: the poll inside `acceptBounded` is genuinely parked
    // for the whole of this timeout, exactly like the accept wait a real
    // caller would cancel on shutdown.
    var fut = try io.concurrent(acceptBounded, .{ io, &listener, @as(i32, 5000) });
    try io.sleep(.fromMilliseconds(100), .awake);
    try std.testing.expectError(error.Canceled, fut.cancel(io));
}

/// How long any test here waits for a peer it has already started. Generous
/// against a loaded runner, and still four orders of magnitude below the wall
/// this replaces.
const accept_timeout_ms: i32 = 30_000;

/// Does the LOCAL OpenSSH client know this key-exchange algorithm?
///
/// `ssh -Q kex` lists exactly what the installed client can negotiate, so this
/// asks the peer rather than assuming a version. Answering `false` on any
/// hiccup is deliberate: a probe that cannot run is not evidence the algorithm
/// is present, and skipping is the honest verdict.
fn opensshKnowsKex(io: std.Io, gpa: std.mem.Allocator, kex_name: []const u8) bool {
    var child = std.process.spawn(io, .{
        .argv = &.{ "/usr/bin/ssh", "-Q", "kex" },
        .stdout = .pipe,
        .stderr = .ignore,
    }) catch return false;
    var out_reader = child.stdout.?.readerStreaming(io, &.{});
    const listing = out_reader.interface.allocRemaining(gpa, .limited(64 * 1024)) catch {
        _ = child.wait(io) catch {};
        return false;
    };
    defer gpa.free(listing);
    _ = child.wait(io) catch return false;
    // Whole-line match: `ssh -Q kex` prints one algorithm per line, and a
    // substring test would accept `sntrup761x25519-sha512` as evidence for
    // `sntrup761x25519-sha512@openssh.com`.
    var it = std.mem.tokenizeAny(u8, listing, "\r\n");
    while (it.next()) |line| if (std.mem.eql(u8, std.mem.trim(u8, line, " \t"), kex_name)) return true;
    return false;
}

const SelfTestClient = struct {
    port: u16,
    algs: transport.Algorithms = .{},
    err: ?anyerror = null,
    session_id: ?transport.SessionId = null,
    negotiated: ?transport.NegotiatedAlgorithms = null,
    /// `Transport.keep_session_bind`; the kept values are copied out here
    /// (testing allocator, freed by the test).
    keep_bind: bool = false,
    bind_host_key: ?[]u8 = null,
    bind_signature: ?[]u8 = null,

    fn run(self: *SelfTestClient) void {
        self.runInner() catch |e| {
            self.err = e;
        };
    }

    fn runInner(self: *SelfTestClient) !void {
        const gpa = std.testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();

        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        var stream: std.Io.net.Stream = blk: {
            var tries: usize = 0;
            while (tries < 60) : (tries += 1) {
                if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
                var ts = std.os.linux.timespec{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
                _ = std.os.linux.nanosleep(&ts, null);
            }
            return error.ConnectionRefused;
        };
        defer stream.close(io);

        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = transport.Transport.init(&sr.interface, &sw.interface);
        defer t.deinit();
        t.algorithms = self.algs;
        t.keep_session_bind = self.keep_bind;
        try t.clientHandshake(gpa, accept_any_host_key);
        self.negotiated = t.negotiated;
        if (t.sessionBind()) |b| {
            self.bind_host_key = try gpa.dupe(u8, b.host_key);
            self.bind_signature = try gpa.dupe(u8, b.signature);
        }

        var pbuf: [8192]u8 = undefined;
        try t.requestService("ssh-userauth", &pbuf);

        // Encrypted c2s probe: a marker no layer acts on. Not SSH_MSG_IGNORE —
        // `recvPacket` absorbs transport-generic messages — but a
        // want_reply=false SSH_MSG_GLOBAL_REQUEST, which reaches the caller.
        var mb: [64]u8 = undefined;
        var mw: std.Io.Writer = .fixed(&mb);
        try mw.writeByte(@backingInt(messages.MessageType.SSH_MSG_GLOBAL_REQUEST));
        try messages.writeString(&mw, "probe-c2s");
        try mw.writeByte(0);
        try t.sendPacket(mw.buffered());

        // Encrypted s2c probe back from the server.
        const pkt = try t.recvPacket(&pbuf);
        if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_GLOBAL_REQUEST)) return error.ProtocolError;
        if (std.mem.find(u8, pkt.payload, "probe-s2c") == null) return error.ProtocolError;

        self.session_id = t.session_id;
    }
};

test "Transport.keep_session_bind: the client keeps the server's host-key blob and its signature over the session id (ed25519, P-256); off, nothing" {
    const gpa = std.testing.allocator;
    const keys_mod = @import("keys.zig");
    const hks = [_]HostKey{
        .{ .ed25519 = try Ed25519.KeyPair.generateDeterministic(@splat(0x71)) },
        .{ .ecdsa_p256 = try EcdsaP256.KeyPair.generateDeterministic(@splat(0x72)) },
    };
    for (&hks) |*hk| for ([_]bool{ true, false }) |keep| {
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();
        var port: u16 = 0;
        var listener = try listenLoopback(io, &port);
        defer listener.deinit(io);
        var client = SelfTestClient{ .port = port, .keep_bind = keep };
        const th = try std.Thread.spawn(.{}, SelfTestClient.run, .{&client});
        var joined = false;
        defer if (!joined) th.join();
        defer if (client.bind_host_key) |b| gpa.free(b);
        defer if (client.bind_signature) |b| gpa.free(b);
        var stream = try acceptBounded(io, &listener, accept_timeout_ms);
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = try accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = hk[0..1] });
        var pbuf: [8192]u8 = undefined;
        _ = try t.recvPacket(&pbuf);
        var mb: [64]u8 = undefined;
        var mw: std.Io.Writer = .fixed(&mb);
        try mw.writeByte(@backingInt(messages.MessageType.SSH_MSG_GLOBAL_REQUEST));
        try messages.writeString(&mw, "probe-s2c");
        try mw.writeByte(0);
        try t.sendPacket(mw.buffered());
        th.join();
        joined = true;
        if (client.err) |e| return e;
        if (!keep) {
            try std.testing.expect(client.bind_host_key == null and client.bind_signature == null);
            continue;
        }
        const blob = try hk.publicBlob(gpa);
        defer gpa.free(blob);
        try std.testing.expectEqualSlices(u8, blob, client.bind_host_key.?);
        const pk = try keys_mod.PublicKey.parse(blob);
        try pk.verify(client.bind_signature.?, t.session_id.?.slice());
    };
}

fn selfConsistency(host_key: *const HostKey) !void {
    _ = try selfConsistencyWith(host_key, .{}, .{});
}

/// `selfConsistency` with each side's `Algorithms`; returns what the server
/// negotiated after checking the client recorded the same names.
fn selfConsistencyWith(host_key: *const HostKey, client_algs: transport.Algorithms, server_algs: transport.Algorithms) !transport.NegotiatedAlgorithms {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);

    var client = SelfTestClient{ .port = port, .algs = client_algs };
    const th = try std.Thread.spawn(.{}, SelfTestClient.run, .{&client});
    var joined = false;
    defer if (!joined) th.join(); // runs after stream.close -> client unblocks

    var stream = try acceptBounded(io, &listener, accept_timeout_ms);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    const keys: []const HostKey = host_key[0..1];
    var t = try accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = keys, .algorithms = server_algs });

    // The client's encrypted probe must decrypt on our side...
    var pbuf: [8192]u8 = undefined;
    const pkt = try t.recvPacket(&pbuf);
    try std.testing.expectEqual(@backingInt(messages.MessageType.SSH_MSG_GLOBAL_REQUEST), msgType(pkt));
    try std.testing.expect(std.mem.find(u8, pkt.payload, "probe-c2s") != null);

    // ...and ours on the client's.
    var mb: [64]u8 = undefined;
    var mw: std.Io.Writer = .fixed(&mb);
    try mw.writeByte(@backingInt(messages.MessageType.SSH_MSG_GLOBAL_REQUEST));
    try messages.writeString(&mw, "probe-s2c");
    try mw.writeByte(0);
    try t.sendPacket(mw.buffered());

    th.join();
    joined = true;
    if (client.err) |e| return e;

    // Both sides must have derived the same session id (= exchange hash H).
    try std.testing.expect(t.session_id != null and client.session_id != null);
    try std.testing.expectEqualSlices(u8, t.session_id.?.slice(), client.session_id.?.slice());
    const ours = t.negotiated.?;
    const theirs = client.negotiated.?;
    try std.testing.expectEqualStrings(ours.kex, theirs.kex);
    try std.testing.expectEqualStrings(ours.cipher_c2s, theirs.cipher_c2s);
    try std.testing.expectEqualStrings(ours.cipher_s2c, theirs.cipher_s2c);
    return ours;
}

test "transport.verifySignature: an ssh-rsa (SHA-1) signature by the fixture RSA key" {
    const t = std.testing;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_rsa_key, null);
    const blob = try hk.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    const h = @as([20]u8, @splat(0x5a));
    var sbuf: [rsa.max_modulus_len]u8 = undefined;
    const raw = try rsa.signPkcs1v15(&hk.rsa.secret_key, std.crypto.hash.Sha1, &h, &sbuf);
    var bb: [rsa.max_modulus_len + 32]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&bb);
    try messages.writeString(&bw, "ssh-rsa");
    try messages.writeString(&bw, raw);
    try transport.verifySignature("ssh-rsa", blob, bw.buffered(), &h);
    var h2 = h;
    h2[19] ^= 1;
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ssh-rsa", blob, bw.buffered(), &h2));
    // The same SHA-1 signature under an rsa-sha2-256 label fails.
    var cb: [rsa.max_modulus_len + 32]u8 = undefined;
    var cw: std.Io.Writer = .fixed(&cb);
    try messages.writeString(&cw, "rsa-sha2-256");
    try messages.writeString(&cw, raw);
    try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ssh-rsa", blob, cw.buffered(), &h));
}

test "Algorithms: legacy opt-ins (SHA-1 KEX, CBC, 3DES, hmac-sha1) negotiate end to end when both sides name them" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    for (transport.insecure_kex_algorithms) |kex| {
        const k = [_][]const u8{kex};
        const c = [_][]const u8{"aes128-cbc"};
        const m = [_][]const u8{"hmac-sha1"};
        const neg = try selfConsistencyWith(&hk, .{ .kex = &k, .ciphers = &c, .macs = &m }, .{ .kex = &k, .ciphers = &c, .macs = &m });
        try std.testing.expectEqualStrings(kex, neg.kex);
    }
    for (transport.insecure_encryption_algorithms) |cipher| {
        for (transport.insecure_mac_algorithms) |mac| {
            const c = [_][]const u8{cipher};
            const m = [_][]const u8{mac};
            const neg = try selfConsistencyWith(&hk, .{ .ciphers = &c, .macs = &m }, .{ .ciphers = &c, .macs = &m });
            try std.testing.expectEqualStrings(cipher, neg.cipher_c2s);
            try std.testing.expectEqualStrings(cipher, neg.cipher_s2c);
            try std.testing.expectEqualStrings(mac, neg.mac_s2c.?);
        }
    }
}

test "Algorithms: a legacy name on one side only is never negotiated" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    // The client opts in, the server keeps its defaults: no common cipher.
    const c = [_][]const u8{"3des-cbc"};
    try std.testing.expectError(error.UnsupportedAlgorithm, selfConsistencyWith(&hk, .{ .ciphers = &c }, .{}));
    // The server opts in to a SHA-1 KEX; the default client never offers it.
    const k = [_][]const u8{"diffie-hellman-group14-sha1"};
    try std.testing.expectError(error.UnsupportedAlgorithm, selfConsistencyWith(&hk, .{}, .{ .kex = &k }));
}

test "self-consistency: our client ↔ our server (ed25519 host key)" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    try selfConsistency(&hk);
}

test "self-consistency: our client ↔ our server (rsa host key)" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_rsa_key, null);
    try selfConsistency(&hk);
}

test "Algorithms: the client's order decides, the server's list restricts; negotiated names are the module's constants" {
    const gpa = std.testing.allocator;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);

    // The server's lists live in caller memory freed right after the
    // handshake: `Transport.negotiated` must not point into them.
    const kex0 = try gpa.dupe(u8, "curve25519-sha256");
    defer gpa.free(kex0);
    const c0 = try gpa.dupe(u8, "chacha20-poly1305@openssh.com");
    defer gpa.free(c0);
    const c1 = try gpa.dupe(u8, "aes128-gcm@openssh.com");
    defer gpa.free(c1);
    const server_kex = [_][]const u8{kex0};
    const server_ciphers = [_][]const u8{ c0, c1 };
    const client_ciphers = [_][]const u8{ "aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com" };

    const neg = try selfConsistencyWith(
        &hk,
        .{ .ciphers = &client_ciphers },
        .{ .kex = &server_kex, .ciphers = &server_ciphers },
    );
    // The client prefers mlkem768x25519 by default; the server only allows
    // curve25519-sha256.
    try std.testing.expectEqualStrings("curve25519-sha256", neg.kex);
    // Client order wins over the server's (RFC 4253 §7.1).
    try std.testing.expectEqualStrings("aes128-gcm@openssh.com", neg.cipher_c2s);
    try std.testing.expectEqualStrings("aes128-gcm@openssh.com", neg.cipher_s2c);
    try std.testing.expect(neg.kex.ptr != kex0.ptr);
    try std.testing.expect(neg.cipher_c2s.ptr == transport.canonicalName(&transport.supported_encryption_algorithms, "aes128-gcm@openssh.com").?.ptr);
}

test "Algorithms: a client restricted to a non-AEAD cipher negotiates its MAC" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    const only_ctr = [_][]const u8{"aes256-ctr"};
    const neg = try selfConsistencyWith(&hk, .{ .ciphers = &only_ctr }, .{});
    try std.testing.expectEqualStrings("aes256-ctr", neg.cipher_c2s);
    try std.testing.expectEqualStrings(transport.mac_algorithms[0], neg.mac_c2s.?);
    try std.testing.expectEqualStrings(transport.mac_algorithms[0], neg.mac_s2c.?);
}

test "Algorithms REJECT: disjoint cipher lists end the handshake with UnsupportedAlgorithm" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    const client_ciphers = [_][]const u8{"chacha20-poly1305@openssh.com"};
    const server_ciphers = [_][]const u8{"aes256-gcm@openssh.com"};
    try std.testing.expectError(error.UnsupportedAlgorithm, selfConsistencyWith(
        &hk,
        .{ .ciphers = &client_ciphers },
        .{ .ciphers = &server_ciphers },
    ));
}

test "serverHandshake REJECT: an unsupported configured name is refused before anything is sent" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    var rbuf: [16]u8 = undefined;
    var r: std.Io.Reader = .fixed(rbuf[0..0]);
    var wbuf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wbuf);
    var t = transport.Transport.init(&r, &w);
    const bogus = [_][]const u8{"arcfour"};
    try std.testing.expectError(error.UnsupportedAlgorithm, serverHandshake(&t, std.testing.allocator, .{
        .host_keys = (&hk)[0..1],
        .algorithms = .{ .ciphers = &bogus },
    }));
    try std.testing.expectEqual(@as(usize, 0), w.end);
}

// The default handshake above negotiates `mlkem768x25519-sha256` (first in
// `transport.kex_algorithms`) + `chacha20-poly1305@openssh.com`, so those two
// self-consistency tests already exercise our client's + server's post-quantum
// hybrid KEX end-to-end. The direct-KEX tests below force each classic MODP DH
// group (which negotiation never picks over mlkem/curve25519) by calling the
// role-paired KEX functions directly over a loopback socket with a plaintext
// (`.none`) cipher — exactly the pre-NEWKEYS transport state — and assert both
// sides derive the same exchange hash `H` and the same encoded shared secret.

const dkx_v_c = "SSH-2.0-zig_dkx_client";
const dkx_v_s = "SSH-2.0-zig_dkx_server";
const dkx_i_c = "I_C direct-kex client kexinit payload (opaque here)";
const dkx_i_s = "I_S direct-kex server kexinit payload (opaque here)";

const DirectKexClient = struct {
    port: u16,
    kex_name: []const u8,
    /// What the client claims it negotiated for the host-key algorithm.
    /// Defaults to the algorithm `directDhConsistency`'s server side
    /// actually signs with (`fixture_ed25519_key`); a test that wants to
    /// exercise a MISMATCH (server signs one algorithm, client claims it
    /// negotiated another) overrides this.
    negotiated_host_key_algorithm: []const u8 = "ssh-ed25519",
    err: ?anyerror = null,
    hash: [64]u8 = undefined,
    hash_len: u8 = 0,
    k_enc: [transport.max_k_enc_len]u8 = undefined,
    k_enc_len: u16 = 0,

    fn run(self: *DirectKexClient) void {
        self.runInner() catch |e| {
            self.err = e;
        };
    }

    fn runInner(self: *DirectKexClient) !void {
        const gpa = std.testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();

        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        var stream: std.Io.net.Stream = blk: {
            var tries: usize = 0;
            while (tries < 60) : (tries += 1) {
                if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
                var ts = std.os.linux.timespec{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
                _ = std.os.linux.nanosleep(&ts, null);
            }
            return error.ConnectionRefused;
        };
        defer stream.close(io);

        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var none: transport.CipherState = .plaintext;
        var res: transport.KexResult = .{};
        if (transport.isDhGexKex(self.kex_name))
            try transport.dhGexKexDigest(transport.gexDigest(self.kex_name), &res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, accept_any_host_key, self.negotiated_host_key_algorithm)
        else if (transport.isEcdhNistKex(self.kex_name))
            try transport.ecdhNistKex(&res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, accept_any_host_key, self.kex_name, self.negotiated_host_key_algorithm)
        else
            try transport.dhGroupKex(&res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, accept_any_host_key, self.kex_name, self.negotiated_host_key_algorithm);
        defer res.zeroize();
        self.hash_len = res.hash_len;
        @memcpy(self.hash[0..res.hash_len], res.hash());
        self.k_enc_len = res.k_enc_len;
        @memcpy(self.k_enc[0..res.k_enc_len], res.k_enc[0..res.k_enc_len]);
    }
};

fn directDhConsistency(kex_name: []const u8) !void {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);

    var client = DirectKexClient{ .port = port, .kex_name = kex_name };
    const th = try std.Thread.spawn(.{}, DirectKexClient.run, .{&client});
    var joined = false;
    defer if (!joined) th.join();

    var stream = try acceptBounded(io, &listener, accept_timeout_ms);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var hk: HostKey = undefined;

    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    var none: transport.CipherState = .plaintext;
    var res: transport.KexResult = .{};
    if (transport.isDhGexKex(kex_name))
        try dhGexKexServerDigest(transport.gexDigest(kex_name), &res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, .of(&hk), gpa)
    else if (transport.isEcdhNistKex(kex_name))
        try ecdhNistKexServer(&res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, &hk, gpa, kex_name)
    else
        try dhGroupKexServer(&res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, &hk, gpa, kex_name);
    defer res.zeroize();

    th.join();
    joined = true;
    if (client.err) |e| return e;

    // Both roles must derive the same H and the same encoded K.
    try std.testing.expectEqual(res.hash_len, client.hash_len);
    try std.testing.expectEqualSlices(u8, res.hash(), client.hash[0..client.hash_len]);
    try std.testing.expectEqualSlices(u8, res.k_enc[0..res.k_enc_len], client.k_enc[0..client.k_enc_len]);
}

test "self-consistency (direct KEX): diffie-hellman-group14-sha256" {
    try directDhConsistency("diffie-hellman-group14-sha256");
}

test "self-consistency (direct KEX): diffie-hellman-group16-sha512" {
    try directDhConsistency("diffie-hellman-group16-sha512");
}

test "self-consistency (direct KEX): diffie-hellman-group-exchange-sha256" {
    try directDhConsistency("diffie-hellman-group-exchange-sha256");
}

test "self-consistency (direct KEX): the legacy SHA-1 methods (group1, group14, GEX) agree on a 20-byte H" {
    for (transport.insecure_kex_algorithms) |name| try directDhConsistency(name);
}

test "gexServerGroup: picks the fixed group closest to n inside [min, max], or none" {
    const t = std.testing;
    try t.expectEqual(@as(usize, 256), gexServerGroup(2048, 2048, 8192).?.prime.len);
    try t.expectEqual(@as(usize, 256), gexServerGroup(1024, 3072, 8192).?.prime.len);
    try t.expectEqual(@as(usize, 512), gexServerGroup(2048, 4096, 8192).?.prime.len);
    try t.expectEqual(@as(usize, 512), gexServerGroup(3072, 3072, 8192).?.prime.len);
    try t.expect(gexServerGroup(6144, 7680, 8192) == null);
    try t.expect(gexServerGroup(4096, 2048, 8192) == null); // min > n
}

test "self-consistency (direct KEX): ecdh-sha2-nistp256" {
    try directDhConsistency("ecdh-sha2-nistp256");
}

test "self-consistency (direct KEX): ecdh-sha2-nistp384" {
    try directDhConsistency("ecdh-sha2-nistp384");
}

// Mutation 2026-12-30: the wipe on the way out of an exchange whose signature
// failed, in the three methods that compute into the caller's result.
test "a host key that cannot sign: the key exchange is UnsupportedAlgorithm and leaves no secret in the caller's result (ECDH, GEX, ML-KEM with a NIST curve)" {
    const t = std.testing;
    const gpa = t.allocator;
    // Its halves agree as stored, so nothing refuses it before the exchange:
    // the scalar is past the group's order and fails at the signature.
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ecdsa_p256_key, null);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hk));
    hk.ecdsa_p256.secret_key.bytes = @splat(0xff);

    for ([_][]const u8{ "ecdh-sha2-nistp256", "diffie-hellman-group-exchange-sha256", "mlkem768nistp256-sha256" }) |kex_name| {
        errdefer std.debug.print("kex: {s}\n", .{kex_name});
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();
        var port: u16 = 0;
        var listener = try listenLoopback(io, &port);
        defer listener.deinit(io);

        const gex = transport.isDhGexKex(kex_name);
        const ecdh = transport.isEcdhNistKex(kex_name);
        var direct: DirectKexClient = .{ .port = port, .kex_name = kex_name, .negotiated_host_key_algorithm = "ecdsa-sha2-nistp256" };
        var hybrid: MlkemNistClient = .{ .port = port, .name = kex_name, .policy = accept_any_host_key };
        const th = if (gex or ecdh)
            try std.Thread.spawn(.{}, DirectKexClient.run, .{&direct})
        else
            try std.Thread.spawn(.{}, MlkemNistClient.run, .{&hybrid});
        // After the stream is closed: the client is then told and ends.
        defer th.join();
        var stream = try acceptBounded(io, &listener, accept_timeout_ms);
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var none: transport.CipherState = .plaintext;

        var res: transport.KexResult = .{};
        const got = if (gex)
            dhGexKexServerDigest(transport.gexDigest(kex_name), &res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, .of(&hk), gpa)
        else if (ecdh)
            ecdhNistKexServer(&res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, &hk, gpa, kex_name)
        else
            mlkemNistKexServer(&res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, &hk, gpa, kex_name);
        try t.expectError(error.UnsupportedAlgorithm, got);
        // The exchange was computed (the encoded K has its length) and wiped.
        try t.expect(res.k_enc_len != 0);
        try t.expect(std.mem.allEqual(u8, &res.k_enc, 0));
        try t.expect(std.mem.allEqual(u8, &res.shared_secret, 0));
    }
}

test "dhGroupKex (client): rejects a genuine rsa-sha2-256 host-key signature when rsa-sha2-512 was negotiated (RFC 8332 three-way check)" {
    // End-to-end proof, not just a unit test of the helper: the server here
    // signs with its real, correctly-typed `rsa-sha2-256` key — nothing on
    // the wire is forged. The only thing "wrong" is what the CLIENT claims
    // it negotiated. Before `checkHostKeyAlgorithmAgreement` existed,
    // `dhGroupKex` never looked at the negotiated name at all, so this
    // handshake would have completed "successfully" while silently
    // accepting a weaker hash than the one supposedly agreed in KEXINIT.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);

    const kex_name = "diffie-hellman-group14-sha256";
    var client = DirectKexClient{
        .port = port,
        .kex_name = kex_name,
        .negotiated_host_key_algorithm = "rsa-sha2-512",
    };
    const th = try std.Thread.spawn(.{}, DirectKexClient.run, .{&client});
    var joined = false;
    defer if (!joined) th.join();

    var stream = try acceptBounded(io, &listener, accept_timeout_ms);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    // Freshly loaded, `.hash` is pinned to `.sha2_256` (see `HostKey.
    // fromOpenSSH`'s doc comment) — this key signs "rsa-sha2-256", never
    // "rsa-sha2-512".
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_rsa_key, null);
    try std.testing.expectEqualStrings("rsa-sha2-256", hk.algorithmName());
    var none: transport.CipherState = .plaintext;
    var res: transport.KexResult = .{};
    try dhGroupKexServer(&res, &sr.interface, &sw.interface, .single(&none), .os, dkx_i_c, dkx_i_s, dkx_v_c, dkx_v_s, &hk, gpa, kex_name);
    defer res.zeroize();

    th.join();
    joined = true;
    try std.testing.expectEqual(@as(?anyerror, error.HostKeyVerificationFailed), client.err);
}

/// Builds a raw (unencrypted, `.none` cipher) `SSH_MSG_KEXDH_INIT` packet
/// carrying `e_mag` as the peer's DH public value, written into `out` — the
/// server-role mirror of `transport.zig`'s `fakeKexdhReply` test helper.
fn fakeKexdhInit(e_mag: []const u8, out: []u8) ![]const u8 {
    var payload_buf: [4096 + 64]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT));
    try messages.writeMpint(&pw, e_mag);

    var none: transport.CipherState = .plaintext;
    var w: std.Io.Writer = .fixed(out);
    try transport.writePacket(&w, &none, .os, pw.buffered());
    return w.buffered();
}

test "dhGroupKexServer: rejects a KEXDH_INIT carrying e == p or e == p-1 (F1 regression)" {
    const kex_name = "diffie-hellman-group14-sha256";
    const group = transport.DhGroup.forName(kex_name).?;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    const gpa = std.testing.allocator;

    for ([_][]const u8{ group.prime, group.prime_minus_1 }) |degenerate_e| {
        var init_buf: [1024]u8 = undefined;
        const init_pkt = try fakeKexdhInit(degenerate_e, &init_buf);

        var r: std.Io.Reader = .fixed(init_pkt);
        var out_scratch: [8192]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_scratch);
        var none: transport.CipherState = .plaintext;
        var kr: transport.KexResult = .{};

        try std.testing.expectError(
            error.KexFailed,
            dhGroupKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &hk, gpa, kex_name),
        );
    }
}

// ── RFC 4253 §7 wrongly-guessed first KEX packet (client side) ─────────────

const GuessingClient = struct {
    port: u16,
    err: ?anyerror = null,
    got_probe: bool = false,
    negotiated_kex: [64]u8 = undefined,
    negotiated_kex_len: usize = 0,

    fn run(self: *GuessingClient) void {
        self.runInner() catch |e| {
            self.err = e;
        };
    }

    fn runInner(self: *GuessingClient) !void {
        const gpa = std.testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();

        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        var stream: std.Io.net.Stream = blk: {
            var tries: usize = 0;
            while (tries < 60) : (tries += 1) {
                if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
                var ts = std.os.linux.timespec{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
                _ = std.os.linux.nanosleep(&ts, null);
            }
            return error.ConnectionRefused;
        };
        defer stream.close(io);

        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = try transport.connect(&sr.interface, &sw.interface, gpa, accept_any_host_key);
        if (t.negotiated) |neg| {
            self.negotiated_kex_len = @min(neg.kex.len, self.negotiated_kex.len);
            @memcpy(self.negotiated_kex[0..self.negotiated_kex_len], neg.kex[0..self.negotiated_kex_len]);
        }
        // The first encrypted packet: decrypts only if the read sequence
        // number counted the discarded guess.
        var pbuf: [1024]u8 = undefined;
        const pkt = try t.recvPacket(&pbuf);
        if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_GLOBAL_REQUEST)) return error.ProtocolError;
        self.got_probe = std.mem.find(u8, pkt.payload, "after-guess") != null;
    }
};

// Regression for the `ssh` A1 audit finding "`clientHandshake` ignores the
// server's `first_kex_packet_follows`" (RFC 4253 §7): a server may set that
// flag on its KEXINIT and immediately follow it with an optimistically
// "guessed" first KEX packet. When the guess is WRONG (the negotiated
// algorithm differs from what the server assumed), RFC 4253 §7 requires
// that guessed packet be silently discarded — otherwise it sits on the wire
// exactly where the client's real KEX reply belongs, and the KEX function
// reads garbage instead.
//
// This drives a hand-rolled "server" (not `serverHandshake`, which never
// guesses) through the real client entry point `transport.connect` →
// `clientHandshake`. The server offers `diffie-hellman-group16-sha512`
// FIRST and `diffie-hellman-group14-sha256` second, with no mlkem/curve25519
// at all; the client's OWN preference order (mlkem > curve25519 >
// curve25519@libssh.org > group14 > group16) then negotiates group14 — so a
// `first_kex_packet_follows` guess of group16 is wrong by construction, and
// the server sends one throwaway `SSH_MSG_IGNORE` as that "guessed" packet
// before performing the REAL group14 KEX honestly.
test "clientHandshake discards a server's wrongly-guessed first KEX packet instead of desyncing on it (RFC 4253 §7)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);

    var client = GuessingClient{ .port = port };
    const th = try std.Thread.spawn(.{}, GuessingClient.run, .{&client});
    var joined = false;
    defer if (!joined) th.join();

    var stream = try acceptBounded(io, &listener, accept_timeout_ms);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    // 1. Version exchange (server speaks first, as `serverHandshake` does).
    const local_id = transport.IdentificationString{ .softwareversion = "zig_ssh_guess_test_srv" };
    const v_c = try transport.exchangeVersions(gpa, &sr.interface, &sw.interface, local_id);
    defer gpa.free(v_c);
    const v_s = "SSH-2.0-zig_ssh_guess_test_srv";

    var scratch: [64 * 1024]u8 = undefined;
    var none_r: transport.CipherState = .plaintext;
    var none_w: transport.CipherState = .plaintext;

    // 2. Read the client's real KEXINIT.
    const cpkt = try transport.readPacket(&sr.interface, &none_r, &scratch);
    const i_c = try gpa.dupe(u8, cpkt.payload);
    defer gpa.free(i_c);

    // 3. Spoofed server KEXINIT: wrong guess, as described above.
    var cookie: [16]u8 = undefined;
    testFillRandom(&cookie);
    const empty: []const []const u8 = &.{};
    const wrong_guess_kex = [_][]const u8{ "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256" };
    const host_key_names = [_][]const u8{"ssh-ed25519"};
    const spoofed_kex = transport.KexInit{
        .cookie = cookie,
        .kex_algorithms = &wrong_guess_kex,
        .server_host_key_algorithms = &host_key_names,
        .encryption_algorithms_client_to_server = &transport.encryption_algorithms,
        .encryption_algorithms_server_to_client = &transport.encryption_algorithms,
        .mac_algorithms_client_to_server = &transport.mac_algorithms,
        .mac_algorithms_server_to_client = &transport.mac_algorithms,
        .compression_algorithms_client_to_server = &transport.compression_algorithms,
        .compression_algorithms_server_to_client = &transport.compression_algorithms,
        .languages_client_to_server = empty,
        .languages_server_to_client = empty,
        .first_kex_packet_follows = true,
        .reserved = 0,
    };
    var isbuf: [2048]u8 = undefined;
    var isw: std.Io.Writer = .fixed(&isbuf);
    try spoofed_kex.encode(&isw);
    const i_s = try gpa.dupe(u8, isw.buffered());
    defer gpa.free(i_s);
    try transport.writePacket(&sw.interface, &none_w, .os, i_s);

    // 4. The "guessed" first KEX packet — under the WRONG algorithm, so a
    // spec-correct client discards it sight unseen. Anything left unconsumed
    // here sits exactly where the real KEXDH_REPLY belongs in step 5.
    var junk_buf: [16]u8 = undefined;
    var jw: std.Io.Writer = .fixed(&junk_buf);
    try jw.writeByte(@backingInt(messages.MessageType.SSH_MSG_IGNORE));
    try messages.writeString(&jw, "x");
    try transport.writePacket(&sw.interface, &none_w, .os, jw.buffered());

    // 5. The REAL KEX, honestly, under group14 — the algorithm the client
    // actually negotiates. Proves the discard ate exactly one packet, not
    // zero and not two.
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    var res: transport.KexResult = .{};
    try dhGroupKexServer(&res, &sr.interface, &sw.interface, .{ .r = &none_r, .w = &none_w }, .os, i_c, i_s, v_c, v_s, &hk, gpa, "diffie-hellman-group14-sha256");
    defer res.zeroize();

    // 6. NEWKEYS both ways.
    try transport.writePacket(&sw.interface, &none_w, .os, &[_]u8{@backingInt(messages.MessageType.SSH_MSG_NEWKEYS)});
    const nk = try transport.readPacket(&sr.interface, &none_r, &scratch);
    try std.testing.expectEqual(@backingInt(messages.MessageType.SSH_MSG_NEWKEYS), msgType(nk));

    // 7. One encrypted packet. This server sent FOUR plaintext packets
    // (KEXINIT, the guess, KEXDH_REPLY, NEWKEYS) and no strict-KEX
    // indicator, so its first encrypted packet carries sequence number 4
    // (RFC 4253 §6.4: every packet counts, a discarded one too). The client
    // used to seed its read cipher with a fixed 3 and failed this packet's
    // MAC; nothing before this step encrypted anything, so it went unseen.
    var st = transport.Transport.init(&sr.interface, &sw.interface);
    st.write_cipher = none_w;
    try std.testing.expectEqual(@as(u32, 4), st.write_cipher.sequenceNumber());
    st.session_id = transport.SessionId.from(res.hash());
    try st.installCipher(.write, "chacha20-poly1305@openssh.com", null, .s2c, &res);
    var probe: [32]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&probe);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_GLOBAL_REQUEST));
    try messages.writeString(&pw, "after-guess");
    try pw.writeByte(0);
    try st.sendPacket(pw.buffered());

    th.join();
    joined = true;
    // Before the fix: `client.err` is `error.KexFailed` (`dhGroupKex` reads
    // the leftover `SSH_MSG_IGNORE` back as its KEXDH_REPLY and rejects the
    // message type) — a full handshake never completes at all. After the
    // fix: no error, and the negotiated algorithm really is group14 — the
    // client never entertained the server's group16 guess.
    try std.testing.expectEqual(@as(?anyerror, null), client.err);
    try std.testing.expectEqualStrings("diffie-hellman-group14-sha256", client.negotiated_kex[0..client.negotiated_kex_len]);
    try std.testing.expect(client.got_probe);
}

// ── live interop: real OpenSSH `ssh` client → our server (gated) ────────────

/// Spawn the system OpenSSH client against our in-process server on a
/// loopback port and prove KEX + KDF + cipher + MAC interop: the handshake
/// completes (which includes decrypting the client's encrypted
/// SSH_MSG_SERVICE_REQUEST "ssh-userauth") and the client's subsequent
/// SSH_MSG_USERAUTH_REQUEST decrypts too. The client then fails auth (we
/// never implement userauth in part 1) — that is expected and not asserted.
fn liveOpensshClient(keygen_type: []const u8, hostkey_algo: []const u8, kex_name: []const u8, cipher_name: []const u8) !void {
    return liveOpensshClientMac(keygen_type, hostkey_algo, kex_name, cipher_name, "hmac-sha2-256");
}

/// `liveOpensshClient` with the client forced to `MACs=<mac_name>` (only
/// meaningful for a non-AEAD cipher).
fn liveOpensshClientMac(keygen_type: []const u8, hostkey_algo: []const u8, kex_name: []const u8, cipher_name: []const u8, mac_name: []const u8) !void {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const cwd = std.Io.Dir.cwd();

    // Gate on a runnable OpenSSH client.
    cwd.access(io, "/usr/bin/ssh", .{}) catch return error.SkipZigTest;

    // ⭐ …AND on that client actually knowing the algorithm under test. This is
    // not defensive tidiness: `mlkem768x25519-sha256` arrived in OpenSSH 9.9,
    // this host runs 10.2p1 and the GitHub ubuntu-24.04 runner runs 9.6, so on
    // The runner's `ssh` refused the `-o KexAlgorithms` line and
    // exited before opening a socket. Four sibling tests naming other KEX
    // algorithms passed on that same runner, which is what isolates the cause.
    //
    // The old shape then blocked in `accept` for the life of the process: it
    // was the whole reason every CI lane ran into the six-hour job limit. The
    // bounded accept turns that into a failure, but a failure is still the
    // wrong verdict — an algorithm the local client cannot speak is an
    // ENVIRONMENT gap, not a defect in our server. Ask, and skip loudly.
    if (!opensshKnowsKex(io, gpa, kex_name)) return error.SkipZigTest;

    // Throwaway temp dir (same pattern as transport.zig's sshd interop test).
    var rnd: [8]u8 = undefined;
    testFillRandom(&rnd);
    const hex = std.fmt.bytesToHex(&rnd, .lower);
    const dir_path = try gpa.print("/tmp/zig_ssh_srv_test_{s}", .{&hex});
    defer gpa.free(dir_path);
    var work = cwd.createDirPathOpen(io, dir_path, .{}) catch return error.SkipZigTest;
    defer {
        work.close(io);
        cwd.deleteTree(io, dir_path) catch {};
    }

    // Generate an ephemeral unencrypted host key with the real ssh-keygen.
    const hk_path = try gpa.print("{s}/hk", .{dir_path});
    defer gpa.free(hk_path);
    {
        var child = std.process.spawn(io, .{
            .argv = if (std.mem.eql(u8, keygen_type, "ecdsa384"))
                &.{ "ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "zig-ssh-live-test", "-f", hk_path }
            else if (std.mem.eql(u8, keygen_type, "ecdsa521"))
                &.{ "ssh-keygen", "-q", "-t", "ecdsa", "-b", "521", "-N", "", "-C", "zig-ssh-live-test", "-f", hk_path }
            else
                &.{ "ssh-keygen", "-q", "-t", keygen_type, "-N", "", "-C", "zig-ssh-live-test", "-f", hk_path },
            .stdout = .ignore,
            .stderr = .ignore,
        }) catch return error.SkipZigTest;
        const term = child.wait(io) catch return error.SkipZigTest;
        switch (term) {
            .exited => |c| if (c != 0) return error.SkipZigTest,
            else => return error.SkipZigTest,
        }
    }

    const key_text = try cwd.readFileAlloc(io, hk_path, gpa, .limited(16384));
    defer gpa.free(key_text);
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, key_text, null);
    if (std.mem.eql(u8, hostkey_algo, "rsa-sha2-512")) hk.rsa.hash = .sha2_512;
    try std.testing.expectEqualStrings(hostkey_algo, hk.algorithmName());

    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);

    // Spawn the real ssh client. PreferredAuthentications=none + BatchMode
    // make it send exactly one "none" userauth attempt after the handshake.
    const port_str = try gpa.print("{d}", .{port});
    defer gpa.free(port_str);
    const ciphers_opt = try gpa.print("Ciphers={s}", .{cipher_name});
    defer gpa.free(ciphers_opt);
    const hka_opt = try gpa.print("HostKeyAlgorithms={s}", .{hostkey_algo});
    defer gpa.free(hka_opt);
    const kex_opt = try gpa.print("KexAlgorithms={s}", .{kex_name});
    defer gpa.free(kex_opt);
    const macs_opt = try gpa.print("MACs={s}", .{mac_name});
    defer gpa.free(macs_opt);
    var ssh_child = std.process.spawn(io, .{
        .argv = &.{
            "/usr/bin/ssh",                  "-p",             port_str,                         "-F",
            "/dev/null",                     "-o",             "StrictHostKeyChecking=no",       "-o",
            "UserKnownHostsFile=/dev/null",  "-o",             "GlobalKnownHostsFile=/dev/null", "-o",
            "PreferredAuthentications=none", "-o",             "BatchMode=yes",                  "-o",
            macs_opt,                        "-o",             "ConnectTimeout=10",              "-o",
            ciphers_opt,                     "-o",             hka_opt,                          "-o",
            kex_opt,                         "test@127.0.0.1", "true",
        },
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return error.SkipZigTest;
    defer ssh_child.kill(io);

    var stream = try acceptBounded(io, &listener, accept_timeout_ms);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    // serverHandshake ends by decrypting the client's SERVICE_REQUEST
    // "ssh-userauth" and answering SERVICE_ACCEPT — the KEX/KDF/cipher/MAC
    // proof against the real OpenSSH client.
    const keys = [_]HostKey{hk};
    var t = try accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &keys });

    // Confirm the cipher we forced is what got installed, both directions.
    inline for (.{ t.read_cipher, t.write_cipher }) |c| {
        switch (c) {
            .chacha20_poly1305 => try std.testing.expectEqualStrings("chacha20-poly1305@openssh.com", cipher_name),
            .aes_ctr_hmac => try std.testing.expect(std.mem.endsWith(u8, cipher_name, "-ctr")),
            .aes_gcm => |st| switch (st.ctx) {
                .aes256 => try std.testing.expectEqualStrings("aes256-gcm@openssh.com", cipher_name),
                .aes128 => try std.testing.expectEqualStrings("aes128-gcm@openssh.com", cipher_name),
            },
            .none => return error.ProtocolError,
        }
    }

    // `Transport.negotiated` must report exactly what the real `ssh` client
    // was forced (via `-o KexAlgorithms=.../-o Ciphers=.../-o
    // HostKeyAlgorithms=...`) to negotiate — the server-side counterpart of
    // the client-side check in transport.zig's `liveInterop`, and likewise
    // checked against a real independent SSH implementation.
    const neg = t.negotiated orelse return error.TestExpectedEqual;
    try std.testing.expectEqualStrings(kex_name, neg.kex);
    try std.testing.expectEqualStrings(hostkey_algo, neg.host_key);
    try std.testing.expectEqualStrings(cipher_name, neg.cipher_c2s);
    try std.testing.expectEqualStrings(cipher_name, neg.cipher_s2c);
    if (transport.isAeadCipher(cipher_name)) {
        try std.testing.expect(neg.mac_c2s == null);
        try std.testing.expect(neg.mac_s2c == null);
    } else {
        try std.testing.expectEqualStrings(mac_name, neg.mac_c2s.?);
        try std.testing.expectEqualStrings(mac_name, neg.mac_s2c.?);
    }

    // The client's next encrypted packet must decrypt to its userauth
    // request (SSH_MSG_USERAUTH_REQUEST = 50, RFC 4252 — not in this part's
    // MessageType enum, compared numerically).
    var pbuf: [8192]u8 = undefined;
    while (true) {
        const pkt = try t.recvPacket(&pbuf);
        switch (msgType(pkt)) {
            @backingInt(messages.MessageType.SSH_MSG_IGNORE),
            @backingInt(messages.MessageType.SSH_MSG_DEBUG),
            => continue,
            50 => break, // SSH_MSG_USERAUTH_REQUEST decrypted successfully
            else => return error.ProtocolError,
        }
    }
}

test "live interop: OpenSSH ssh client → our server — curve25519 + ed25519 + chacha20-poly1305" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "curve25519-sha256", "chacha20-poly1305@openssh.com");
}

test "live interop: OpenSSH ssh client → our server — curve25519 + ed25519 + aes256-ctr" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "curve25519-sha256", "aes256-ctr");
}

test "live interop: OpenSSH ssh client → our server — aes128-ctr × every MAC (EtM and not)" {
    for (transport.mac_algorithms) |mac| {
        try liveOpensshClientMac("ed25519", "ssh-ed25519", "curve25519-sha256", "aes128-ctr", mac);
    }
}

test "live interop: OpenSSH ssh client → our server — aes256-ctr + hmac-sha2-512-etm@openssh.com" {
    try liveOpensshClientMac("ed25519", "ssh-ed25519", "curve25519-sha256", "aes256-ctr", "hmac-sha2-512-etm@openssh.com");
}

test "live interop: OpenSSH ssh client → our server — curve25519 + rsa-sha2-256 + chacha20-poly1305" {
    try liveOpensshClient("rsa", "rsa-sha2-256", "curve25519-sha256", "chacha20-poly1305@openssh.com");
}

test "live interop: OpenSSH ssh client → our server — curve25519 + rsa-sha2-512 + aes256-ctr" {
    try liveOpensshClient("rsa", "rsa-sha2-512", "curve25519-sha256", "aes256-ctr");
}

test "live interop: OpenSSH ssh client → our server — diffie-hellman-group14-sha256" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "diffie-hellman-group14-sha256", "aes256-ctr");
}

test "live interop: OpenSSH ssh client → our server — diffie-hellman-group16-sha512" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "diffie-hellman-group16-sha512", "aes256-ctr");
}

test "live interop: OpenSSH ssh client → our server — ecdsa-sha2-nistp384 host key" {
    try liveOpensshClient("ecdsa384", "ecdsa-sha2-nistp384", "ecdh-sha2-nistp384", "aes256-gcm@openssh.com");
}

test "live interop: OpenSSH ssh client → our server — diffie-hellman-group-exchange-sha256" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "diffie-hellman-group-exchange-sha256", "aes256-ctr");
}

test "live interop: OpenSSH ssh client → our server — aes192-ctr" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "curve25519-sha256", "aes192-ctr");
}

test "live interop: OpenSSH ssh client → our server — ecdh-sha2-nistp521 + ecdsa-sha2-nistp521 host key" {
    try liveOpensshClient("ecdsa521", "ecdsa-sha2-nistp521", "ecdh-sha2-nistp521", "chacha20-poly1305@openssh.com");
}

test "self-consistency (direct KEX): ecdh-sha2-nistp521" {
    try directDhConsistency("ecdh-sha2-nistp521");
}

test "live interop: OpenSSH ssh client → our server — ecdh-sha2-nistp256" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "ecdh-sha2-nistp256", "aes256-ctr");
}

test "live interop: OpenSSH ssh client → our server — ecdh-sha2-nistp384" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "ecdh-sha2-nistp384", "chacha20-poly1305@openssh.com");
}

test "live interop: OpenSSH ssh client → our server — mlkem768x25519-sha256" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "mlkem768x25519-sha256", "chacha20-poly1305@openssh.com");
}

test "live interop: OpenSSH ssh client → our server — aes256-gcm@openssh.com" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "curve25519-sha256", "aes256-gcm@openssh.com");
}

test "live interop: OpenSSH ssh client → our server — aes128-gcm@openssh.com" {
    try liveOpensshClient("ed25519", "ssh-ed25519", "curve25519-sha256", "aes128-gcm@openssh.com");
}

// ── whole-module mutation audit: tests for what survived ─────────

test "server msgType: an empty payload is message 0" {
    try std.testing.expectEqual(@as(u8, 0), msgType(.{ .packet_length = 5, .padding_length = 4, .payload = "", .padding = "", .mac = "" }));
}

test "pemDecodeOpensshBlock: a broken block of another label and no key is InvalidPem, not MissingPemBlock" {
    var out: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidPem, pemDecodeOpensshBlock("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n", &out));
    try std.testing.expectError(error.MissingPemBlock, pemDecodeOpensshBlock("no pem here\n", &out));
}

test "parseContainerHeader: input shorter than the magic is InvalidOpenSSH" {
    try std.testing.expectError(error.InvalidOpenSSH, parseContainerHeader("openssh-key"));
    try std.testing.expectError(error.InvalidOpenSSH, parseContainerHeader(""));
}

test "HostKey.fromOpenSSH: an rsa key is pinned to rsa-sha2-256 whatever the slot held before" {
    var hk: HostKey = undefined;
    @memset(std.mem.asBytes(&hk), 0xff);
    try HostKey.fromOpenSSH(&hk, fixture_rsa_key, null);
    try std.testing.expectEqual(HostKey.RsaHash.sha2_256, hk.rsa.hash);
}

/// Test-only: an openssh-key-v1 container (cipher/kdf "none") holding an
/// ed25519 or ecdsa-p256 key, with the pieces a test wants to break.
const ContainerParts = struct {
    kind: enum { ed25519, p256 } = .ed25519,
    magic: []const u8 = "openssh-key-v1\x00",
    nkeys: u32 = 1,
    keytype: ?[]const u8 = null, // the private section's own type string
    section_len: ?usize = null, // cut the private section to this length
    trailing: []const u8 = "",
    cut_after_kdfoptions: ?usize = null, // bytes of the nkeys field kept
    priv_extra: []const u8 = "", // ed25519: appended to the 64-byte (seed || pub)
    priv_pub_flip: bool = false, // ed25519: damage the public half of priv
    pad: enum { normal, full_block, bad_byte } = .normal,
    d: ?[]const u8 = null, // p256: the private scalar's wire bytes
    q_of: [32]u8 = @splat(0x42), // p256: the scalar the public point belongs to

    fn build(p: ContainerParts, bin: *[1024]u8) ![]const u8 {
        var pub_blob_buf: [256]u8 = undefined;
        var pbw: std.Io.Writer = .fixed(&pub_blob_buf);
        var priv_buf: [512]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&priv_buf);
        try pw.writeAll(&@as([8]u8, @splat(0x11)));
        switch (p.kind) {
            .ed25519 => {
                const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0xa1));
                const pub_a = kp.public_key.toBytes();
                var priv: [80]u8 = undefined;
                @memcpy(priv[0..32], kp.secret_key.seed()[0..]);
                @memcpy(priv[32..64], &pub_a);
                if (p.priv_pub_flip) priv[63] ^= 1;
                @memcpy(priv[64..][0..p.priv_extra.len], p.priv_extra);
                try messages.writeString(&pbw, "ssh-ed25519");
                try messages.writeString(&pbw, &pub_a);
                try messages.writeString(&pw, p.keytype orelse "ssh-ed25519");
                try messages.writeString(&pw, &pub_a);
                try messages.writeString(&pw, priv[0 .. 64 + p.priv_extra.len]);
            },
            .p256 => {
                const d = p.q_of;
                const kp = try EcdsaP256.KeyPair.fromSecretKey(try EcdsaP256.SecretKey.fromBytes(d));
                const q = kp.public_key.toUncompressedSec1();
                try messages.writeString(&pbw, "ecdsa-sha2-nistp256");
                try messages.writeString(&pbw, "nistp256");
                try messages.writeString(&pbw, &q);
                try messages.writeString(&pw, p.keytype orelse "ecdsa-sha2-nistp256");
                try messages.writeString(&pw, "nistp256");
                try messages.writeString(&pw, &q);
                try messages.writeString(&pw, p.d orelse &d);
            },
        }
        // The comment's length sets how much padding follows it: none
        // (normal, already aligned or not), exactly one block, or one byte.
        const after = pw.end + 4; // the comment's length field
        const comment_len: usize = switch (p.pad) {
            .normal => 0,
            .full_block => (8 - after % 8) % 8,
            .bad_byte => (15 - after % 8) % 8,
        };
        try messages.writeString(&pw, ("cccccccc")[0..comment_len]);
        var i: u8 = 1;
        while (pw.end % 8 != 0) : (i += 1) try pw.writeByte(i);
        switch (p.pad) {
            .normal => {},
            .full_block => {
                for (1..9) |k| try pw.writeByte(@intCast(k));
            },
            .bad_byte => priv_buf[pw.end - 1] = 0x7f,
        }
        const section = pw.buffered()[0 .. p.section_len orelse pw.end];

        var w: std.Io.Writer = .fixed(bin);
        try w.writeAll(p.magic);
        try messages.writeString(&w, "none");
        try messages.writeString(&w, "none");
        try messages.writeString(&w, "");
        var nk: [4]u8 = undefined;
        std.mem.writeInt(u32, &nk, p.nkeys, .big);
        if (p.cut_after_kdfoptions) |n| {
            try w.writeAll(nk[0..n]);
            return w.buffered();
        }
        try w.writeAll(&nk);
        try messages.writeString(&w, pbw.buffered());
        try messages.writeString(&w, section);
        try w.writeAll(p.trailing);
        return w.buffered();
    }
};

test "parseContainerHeader / parseEd25519Body / parseEcdsaBody: each framing rule of PROTOCOL.key refuses its own break" {
    const t = std.testing;
    var bin: [1024]u8 = undefined;
    var kp: Ed25519.KeyPair = undefined;
    var ep: EcdsaP256.KeyPair = undefined;
    // The well-formed containers load (positive controls).
    try parseEd25519Body(&kp, try (ContainerParts{}).build(&bin), "");
    try parseEcdsaP256Body(&ep, try (ContainerParts{ .kind = .p256 }).build(&bin), "");
    const long_d = [_]u8{1} ++ @as([32]u8, @splat(0x42)); // 33 bytes, no leading zero
    const Case = struct { p: ContainerParts, err: HostKey.FromOpenSSHError };
    for ([_]Case{
        .{ .p = .{ .magic = "openssh-key-v2\x00" }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .cut_after_kdfoptions = 2 }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .nkeys = 2 }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .trailing = "x" }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .section_len = 0 }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .keytype = "ssh-ed25519x" }, .err = error.UnsupportedKeyType },
        .{ .p = .{ .priv_extra = "\x00" }, .err = error.InvalidPrivateKey },
        .{ .p = .{ .priv_pub_flip = true }, .err = error.InvalidPrivateKey },
        .{ .p = .{ .pad = .full_block }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .pad = .bad_byte }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .kind = .p256, .section_len = 0 }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .kind = .p256, .keytype = "ecdsa-sha2-nistp256x" }, .err = error.UnsupportedKeyType },
        .{ .p = .{ .kind = .p256, .pad = .full_block }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .kind = .p256, .pad = .bad_byte }, .err = error.InvalidOpenSSH },
        .{ .p = .{ .kind = .p256, .d = &long_d }, .err = error.InvalidPrivateKey },
        .{ .p = .{ .kind = .p256, .d = "\x00" }, .err = error.InvalidPrivateKey },
    }) |c| {
        const b = try c.p.build(&bin);
        switch (c.p.kind) {
            .ed25519 => try t.expectError(c.err, parseEd25519Body(&kp, b, "")),
            .p256 => try t.expectError(c.err, parseEcdsaP256Body(&ep, b, "")),
        }
    }
}

test "ecdsa host key: a scalar >= n is refused at load, even when its public point matches" {
    const t = std.testing;
    var bin: [1024]u8 = undefined;
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    // d = n + 1 gives the same point as d = 1, so only the range tells them apart.
    // Accepted here, it would stop the first signature with a panic.
    var d: [32]u8 = undefined;
    std.mem.writeInt(u256, &d, p256_mod.P256.scalar.field_order + 1, .big);
    var ep: EcdsaP256.KeyPair = undefined;
    const good = try (ContainerParts{ .kind = .p256, .d = &one, .q_of = one }).build(&bin);
    try parseEcdsaP256Body(&ep, good, "");
    try t.expectEqualSlices(u8, &one, &ep.secret_key.bytes);
    const bad = try (ContainerParts{ .kind = .p256, .d = &d, .q_of = one }).build(&bin);
    try t.expectError(error.InvalidPrivateKey, parseEcdsaP256Body(&ep, bad, ""));
}

test "ecdsaPairFromScalar: std's own pair on P-256 and P-384; 0, n and n + 1 refused, out zeroed" {
    const t = std.testing;
    var prng: std.Random.DefaultPrng = .init(0x5fa1);
    inline for (.{ EcdsaP256, EcdsaP384 }, .{ p256_mod.P256, p384_mod.P384 }) |E, C| {
        const N = E.SecretKey.encoded_length;
        for (0..8) |_| {
            var d: [N]u8 = undefined;
            prng.random().bytes(&d);
            d[0] &= 0x7f;
            const want = try E.KeyPair.fromSecretKey(try E.SecretKey.fromBytes(d));
            var got: E.KeyPair = undefined;
            try ecdsaPairFromScalar(E, &got, &d);
            try t.expectEqualSlices(u8, &want.secret_key.bytes, &got.secret_key.bytes);
            try t.expectEqualSlices(u8, &want.public_key.toUncompressedSec1(), &got.public_key.toUncompressedSec1());
        }
        var n: [N]u8 = undefined;
        std.mem.writeInt(@Int(.unsigned, 8 * N), &n, C.scalar.field_order, .big);
        var n1 = n; // n + 1 (n is odd): a valid point, so only the range tells it from 1
        n1[N - 1] += 1;
        for ([_][N]u8{ @splat(0), n, n1 }) |bad| {
            var got: E.KeyPair = undefined;
            @memset(std.mem.asBytes(&got), 0xaa);
            try t.expectError(error.InvalidPrivateKey, ecdsaPairFromScalar(E, &got, &bad));
            try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&got), 0));
        }
    }
}

test "ecdsa host-key signatures: P-256 byte-identical to std's, P-384 the p384 module's RFC 6979 one, both verify under std" {
    const t = std.testing;
    inline for (.{ fixture_ecdsa_p256_key, fixture_ecdsa_p384_key }, .{ "ecdsa_p256", "ecdsa_p384" }, .{ EcdsaP256, EcdsaP384 }) |text, field, E| {
        var hk: HostKey = undefined;
        try HostKey.fromOpenSSH(&hk, text, null);
        const kp = &@field(hk, field);
        for ([_][]const u8{ "", "exchange hash", &@as([200]u8, @splat(0xc3)) }) |msg| {
            const blob = try hk.sign(t.allocator, msg);
            defer t.allocator.free(blob);
            const want: E.Signature = if (E == EcdsaP256) try kp.sign(msg, null) else blk: {
                const pair = try p384_mod.EcdsaP384Sha384.KeyPair.fromSecretKey(.{ .bytes = kp.secret_key.bytes });
                break :blk .fromBytes((try pair.sign(msg, null)).toBytes());
            };
            try want.verify(msg, kp.public_key);
            var buf: [256]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            writeEcdsaSig(hk.algorithmName(), &want.r, &want.s, &w);
            try t.expectEqualSlices(u8, w.buffered(), blob);
        }
    }
}

test "server KEX: an init under another message number, or a wrong-size Q_C, is KexFailed" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    const gpa = std.testing.allocator;
    var p256 = try transport.EcdhNistKeyPair(.p256).generate(.os);
    defer p256.zeroize();
    var q25519: [32]u8 = @splat(0);
    q25519[0] = 9;
    const reply = @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY);
    const init = @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT);
    const Case = struct { kind: enum { x25519, p256, dh14 }, msg: u8, q: []const u8 };
    for ([_]Case{
        .{ .kind = .x25519, .msg = reply, .q = &q25519 },
        .{ .kind = .x25519, .msg = init, .q = q25519[0..31] },
        .{ .kind = .p256, .msg = reply, .q = &p256.public },
        .{ .kind = .dh14, .msg = reply, .q = &[_]u8{ 0, 0, 0, 1, 2 } },
    }) |c| {
        var pb: [256]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(c.msg);
        if (c.kind == .dh14) try pw.writeAll(c.q) else try messages.writeString(&pw, c.q);
        var none_w: transport.CipherState = .plaintext;
        var in_buf: [512]u8 = undefined;
        var iw: std.Io.Writer = .fixed(&in_buf);
        try transport.writePacket(&iw, &none_w, .os, pw.buffered());
        var r: std.Io.Reader = .fixed(iw.buffered());
        var out_scratch: [8192]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_scratch);
        var none: transport.CipherState = .plaintext;
        var kr: transport.KexResult = .{};
        const res = switch (c.kind) {
            .x25519 => curve25519KexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &hk, gpa),
            .p256 => ecdhNistKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &hk, gpa, "ecdh-sha2-nistp256"),
            .dh14 => dhGroupKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &hk, gpa, "diffie-hellman-group14-sha256"),
        };
        try std.testing.expectError(error.KexFailed, res);
    }
}

fn fillEntropyIo(vt: *std.Io.VTable, comptime byte: u8) std.Io {
    vt.* = std.Io.failing.vtable.*;
    vt.randomSecure = struct {
        fn f(_: ?*anyopaque, buf: []u8) std.Io.RandomSecureError!void {
            @memset(buf, byte);
        }
    }.f;
    return .{ .userdata = null, .vtable = vt };
}

/// Test-only: run a DH-family server exchange over canned client packets
/// (plaintext); the server's packets are left in `sink`.
fn serverDhScript(comptime gex: bool, entropy: transport.Entropy, payloads: []const []const u8, sink: *std.Io.Writer) transport.TransportError!void {
    var hk: HostKey = undefined;
    HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null) catch unreachable;
    var in_buf: [2048]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&in_buf);
    var none_w: transport.CipherState = .plaintext;
    for (payloads) |p| transport.writePacket(&iw, &none_w, .os, p) catch unreachable;
    var r: std.Io.Reader = .fixed(iw.buffered());
    var none: transport.CipherState = .plaintext;
    var kr: transport.KexResult = .{};
    const gpa = std.testing.allocator;
    if (gex) return dhGexKexServer(&kr, &r, sink, .single(&none), entropy, "I_C", "I_S", "V_C", "V_S", &hk, gpa);
    return dhGroupKexServer(&kr, &r, sink, .single(&none), entropy, "I_C", "I_S", "V_C", "V_S", &hk, gpa, "diffie-hellman-group14-sha256");
}

/// The `f` of the last packet in `sink` (a KEXDH_REPLY / GEX_REPLY).
fn replyF(sink: []const u8) ![]const u8 {
    var r: std.Io.Reader = .fixed(sink);
    var rc: transport.CipherState = .plaintext;
    const S = struct {
        var buf: [4096]u8 = undefined;
    };
    var last: []const u8 = "";
    while (r.bufferedLen() > 0) last = (try transport.readPacket(&r, &rc, &S.buf)).payload;
    var cur = WireCursor{ .b = last[1..] };
    _ = try cur.string(); // K_S
    return try cur.string();
}

test "DH servers: the secret y has its top bit clear and its low bit set (group14 and group exchange)" {
    const t = std.testing;
    const p = transport.DhGroup.forName("diffie-hellman-group14-sha256").?.prime;
    const init_e = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), 0, 0, 0, 1, 2 };
    const gex_req = [_]u8{ transport.msg_kex_dh_gex_request, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 0x20, 0 };
    const gex_init = [_]u8{ transport.msg_kex_dh_gex_init, 0, 0, 0, 1, 2 };
    inline for (.{ false, true }) |gex| {
        const script: []const []const u8 = if (gex) &.{ &gex_req, &gex_init } else &.{&init_e};
        // All-zero entropy: y = 1, so f = g = 2.
        {
            var vt: std.Io.VTable = undefined;
            var out: [8192]u8 = undefined;
            var sink: std.Io.Writer = .fixed(&out);
            try serverDhScript(gex, .{ .io = fillEntropyIo(&vt, 0) }, script, &sink);
            try t.expectEqualSlices(u8, &[_]u8{2}, try replyF(sink.buffered()));
        }
        // All-ones entropy: y = 2^512 - 1, whatever the prime.
        {
            var vt: std.Io.VTable = undefined;
            var out: [8192]u8 = undefined;
            var sink: std.Io.Writer = .fixed(&out);
            try serverDhScript(gex, .{ .io = fillEntropyIo(&vt, 0xff) }, script, &sink);
            const y: [64]u8 = @splat(0xff);
            var want_buf: [256]u8 = undefined;
            const want = try transport.dhPowModPrime(p, &[_]u8{2}, &y, &want_buf);
            // (as an mpint: a sign octet before a set top bit)
            try t.expectEqualSlices(u8, want, std.mem.trimStart(u8, try replyF(sink.buffered()), &.{0}));
        }
    }
}

test "DH servers: a request or init under another message number is KexFailed; n above max picks no group" {
    const t = std.testing;
    try t.expect(gexServerGroup(2048, 9000, 8192) == null);
    const gex_req = [_]u8{ transport.msg_kex_dh_gex_request, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 0x20, 0 };
    var bad_req = gex_req;
    bad_req[0] += 1;
    const bad_init = [_]u8{ transport.msg_kex_dh_gex_init + 1, 0, 0, 0, 1, 2 };
    for ([_][]const []const u8{ &.{&bad_req}, &.{ &gex_req, &bad_init } }) |script| {
        var out: [8192]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&out);
        try t.expectError(error.KexFailed, serverDhScript(true, .os, script, &sink));
    }
}

test "gex server: a degenerate e is KexFailed" {
    const gex_req = [_]u8{ transport.msg_kex_dh_gex_request, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 0x20, 0 };
    const e_one = [_]u8{ transport.msg_kex_dh_gex_init, 0, 0, 0, 1, 1 };
    var out: [8192]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&out);
    try std.testing.expectError(error.KexFailed, serverDhScript(true, .os, &.{ &gex_req, &e_one }, &sink));
}

test "mlkem768x25519 server: an init under another message number, or C one byte too long, is KexFailed" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    const gpa = std.testing.allocator;
    const kem = MLKem768.KeyPair.generateDeterministic(@splat(7));
    var c: [transport.mlkem_cinit_len + 1]u8 = undefined;
    @memcpy(c[0 .. transport.mlkem_cinit_len - 32], &kem.public_key.toBytes());
    @memset(c[transport.mlkem_cinit_len - 32 ..], 0);
    c[transport.mlkem_cinit_len - 32] = 9; // the X25519 base point
    const Case = struct { msg: u8, len: usize };
    for ([_]Case{
        .{ .msg = @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY), .len = transport.mlkem_cinit_len },
        .{ .msg = @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), .len = transport.mlkem_cinit_len + 1 },
    }) |cs| {
        var pb: [transport.mlkem_cinit_len + 64]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(cs.msg);
        try messages.writeString(&pw, c[0..cs.len]);
        var none_w: transport.CipherState = .plaintext;
        var in_buf: [transport.mlkem_cinit_len + 128]u8 = undefined;
        var iw: std.Io.Writer = .fixed(&in_buf);
        try transport.writePacket(&iw, &none_w, .os, pw.buffered());
        var r: std.Io.Reader = .fixed(iw.buffered());
        var out_scratch: [8192]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_scratch);
        var none: transport.CipherState = .plaintext;
        var kr: transport.KexResult = .{};
        try std.testing.expectError(error.KexFailed, mlkem768x25519KexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", &hk, gpa));
    }
}

test "RFC 10042 server: the valid C_INIT is answered; a wrong length, key, point or message is KexFailed" {
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ed25519_key, null);
    for (transport.optional_kex_algorithms) |name| switch (transport.MlkemNist.forName(name).?) {
        inline else => |m| try mlkemNistServerCases(m, name, &hk),
    };
}

fn mlkemNistServerCases(comptime m: transport.MlkemNist, name: []const u8, hk: *const HostKey) !void {
    const gpa = std.testing.allocator;
    const Kem = m.Kem();
    const pk_len = Kem.PublicKey.encoded_length;
    const n = comptime m.cinitLen();
    const kem = Kem.KeyPair.generateDeterministic(@splat(7));
    const point = (try transport.EcdhNistKeyPair(comptime m.curve()).generate(.os)).public;
    var good: [n + 1]u8 = @splat(0);
    good[0..pk_len].* = kem.public_key.toBytes();
    good[pk_len..n].* = point;

    const Case = enum { valid, other_message, too_long, too_short, bad_kem_key, off_curve };
    for (std.enums.values(Case)) |case| {
        var c = good;
        var len: usize = n;
        var msg: u8 = @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT);
        switch (case) {
            .valid => {},
            .other_message => msg = @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY),
            .too_long => len = n + 1,
            .too_short => len = n - 1,
            // FIPS 203 §7.2: a coefficient of q or more.
            .bad_kem_key => @memset(c[0..3], 0xff),
            .off_curve => c[n - 1] ^= 1,
        }
        var pb: [n + 64]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(msg);
        try messages.writeString(&pw, c[0..len]);
        var none_w: transport.CipherState = .plaintext;
        var in_buf: [n + 128]u8 = undefined;
        var iw: std.Io.Writer = .fixed(&in_buf);
        try transport.writePacket(&iw, &none_w, .os, pw.buffered());
        var r: std.Io.Reader = .fixed(iw.buffered());
        var out_scratch: [8192]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_scratch);
        var none: transport.CipherState = .plaintext;
        var kr: transport.KexResult = .{};
        const res = mlkemNistKexServer(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", hk, gpa, name);
        if (case == .valid) {
            try res;
            try std.testing.expectEqual(@as(u8, m.Hash().digest_length), kr.hash_len);
            try std.testing.expect(w.end > m.sreplyLen());
        } else {
            try std.testing.expectError(error.KexFailed, res);
            try std.testing.expectEqual(@as(usize, 0), w.end);
        }
    }
}

test "serverHandshake / serverKexRound: no host key is refused before anything is sent" {
    const gpa = std.testing.allocator;
    var r: std.Io.Reader = .fixed("SSH-2.0-client\r\n");
    var out: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&out);
    var t = transport.Transport.init(&r, &sink);
    defer t.deinit();
    try std.testing.expectError(error.UnsupportedAlgorithm, serverHandshake(&t, gpa, .{ .host_keys = &.{} }));
    try std.testing.expectEqual(@as(usize, 0), sink.buffered().len);
    t.server_host_keys = &.{};
    try std.testing.expectError(error.UnsupportedAlgorithm, serverKexRound(&t, gpa, .initial, null, null));
    try std.testing.expectEqual(@as(usize, 0), sink.buffered().len);
}

// ── a whole handshake in memory, replayed with deterministic entropy ────────
//
// Each side's output depends only on what it has read and on its entropy, so
// with a constant entropy source both sides can be run one after the other
// over fixed buffers: the server's opening, then the client against it, then
// the server against the client's packets, and so on. A test then edits one
// plaintext packet of the initial exchange and replays the side under test.

const Replay = struct {
    key_text: []const u8 = fixture_ed25519_key,
    hk: HostKey = undefined,
    vt_c: std.Io.VTable = undefined,
    vt_s: std.Io.VTable = undefined,
    srv2: [16384]u8 = undefined,
    srv2_len: usize = 0,
    cli3: [16384]u8 = undefined,
    cli3_len: usize = 0,
    /// What the client asks for; null = its defaults.
    client_host_keys: ?[]const []const u8 = null,

    fn server(self: *Replay, input: []const u8, out: *std.Io.Writer, sig_algs: ?[]const []const u8) transport.TransportError!void {
        var r: std.Io.Reader = .fixed(input);
        var t = transport.Transport.init(&r, out);
        defer t.deinit();
        t.entropy = .{ .io = fillEntropyIo(&self.vt_s, 0x33) };
        var cfg: ServerConfig = .{ .host_keys = (&self.hk)[0..1] };
        if (sig_algs) |s| cfg.server_sig_algs = s;
        return serverHandshake(&t, std.testing.allocator, cfg);
    }

    fn client(self: *Replay, input: []const u8, out: *std.Io.Writer, service: ?[]const u8) transport.TransportError!void {
        var r: std.Io.Reader = .fixed(input);
        var t = transport.Transport.init(&r, out);
        defer t.deinit();
        t.entropy = .{ .io = fillEntropyIo(&self.vt_c, 0x44) };
        if (self.client_host_keys) |names| t.algorithms.host_keys = names;
        try t.clientHandshake(std.testing.allocator, accept_any_host_key);
        if (service) |s| {
            var pbuf: [8192]u8 = undefined;
            try t.requestService(s, &pbuf);
        }
    }

    /// Run passes 0-3: `srv2` = the server's whole initial exchange, `cli3`
    /// = the client's, NEWKEYS included.
    fn init(self: *Replay) !void {
        try HostKey.fromOpenSSH(&self.hk, self.key_text, null);
        var b0: [16384]u8 = undefined;
        var w0: std.Io.Writer = .fixed(&b0);
        try std.testing.expectError(error.EndOfStream, self.server("SSH-2.0-replay\r\n", &w0, null));
        var b1: [16384]u8 = undefined;
        var w1: std.Io.Writer = .fixed(&b1);
        try std.testing.expectError(error.EndOfStream, self.client(w0.buffered(), &w1, null));
        var w2: std.Io.Writer = .fixed(&self.srv2);
        try std.testing.expectError(error.EndOfStream, self.server(w1.buffered(), &w2, null));
        self.srv2_len = w2.end;
        var w3: std.Io.Writer = .fixed(&self.cli3);
        try self.client(w2.buffered(), &w3, null);
        self.cli3_len = w3.end;
    }
};

/// Offsets of the plaintext packets after the identification line.
fn plainPackets(wire: []const u8, starts: []usize, types: []u8) !usize {
    const nl = std.mem.findScalar(u8, wire, '\n').? + 1;
    var r: std.Io.Reader = .fixed(wire[nl..]);
    var rc: transport.CipherState = .plaintext;
    var buf: [16384]u8 = undefined;
    var n: usize = 0;
    while (r.bufferedLen() > 0 and n < starts.len) : (n += 1) {
        starts[n] = nl + r.seek;
        const p = transport.readPacket(&r, &rc, &buf) catch break;
        types[n] = msgType(p);
        if (types[n] == @backingInt(messages.MessageType.SSH_MSG_NEWKEYS)) {
            n += 1;
            starts[n] = nl + r.seek;
            return n;
        }
    }
    return error.TestUnexpectedResult;
}

/// `wire` with its plaintext packet `idx` replaced by `payload`, into `out`.
fn replacePacket(wire: []const u8, idx: usize, payload: []const u8, out: []u8) ![]const u8 {
    var starts: [16]usize = undefined;
    var types: [16]u8 = undefined;
    _ = try plainPackets(wire, &starts, &types);
    var w: std.Io.Writer = .fixed(out);
    try w.writeAll(wire[0..starts[idx]]);
    var c: transport.CipherState = .plaintext;
    try transport.writePacket(&w, &c, .os, payload);
    try w.writeAll(wire[starts[idx + 1]..]);
    return w.buffered();
}

test "in-memory handshake: NEWKEYS is required by both sides; the service must be ssh-userauth" {
    const t = std.testing;
    var rp: Replay = .{};
    try rp.init();
    const srv2 = rp.srv2[0..rp.srv2_len];
    const cli3 = rp.cli3[0..rp.cli3_len];
    var starts: [16]usize = undefined;
    var types: [16]u8 = undefined;
    const ns = try plainPackets(srv2, &starts, &types);
    const nc = try plainPackets(cli3, &starts, &types);
    const ignore = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_IGNORE), 0, 0, 0, 0 };
    var edited: [16384]u8 = undefined;
    var sink_buf: [16384]u8 = undefined;
    {
        // The server's NEWKEYS replaced: the client refuses.
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.ProtocolError, rp.client(try replacePacket(srv2, ns - 1, &ignore, &edited), &sink, null));
    }
    {
        // The client's NEWKEYS replaced: the server refuses.
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.ProtocolError, rp.server(try replacePacket(cli3, nc - 1, &ignore, &edited), &sink, null));
    }
    {
        // A request for another service: the client sends it encrypted, the
        // server refuses it.
        var cbuf: [16384]u8 = undefined;
        var cw: std.Io.Writer = .fixed(&cbuf);
        try t.expectError(error.EndOfStream, rp.client(srv2, &cw, "ssh-bogus"));
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.ProtocolError, rp.server(cw.buffered(), &sink, null));
    }
}

test "in-memory handshake: EXT_INFO only to a client that asked, and only with algorithms to name" {
    const t = std.testing;
    var rp: Replay = .{};
    try rp.init();
    const cli3 = rp.cli3[0..rp.cli3_len];
    var sink_buf: [16384]u8 = undefined;
    var starts: [16]usize = undefined;
    var types: [16]u8 = undefined;
    {
        // Positive control: asked for, and sent (one encrypted packet after NEWKEYS).
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.EndOfStream, rp.server(cli3, &sink, null));
        const n = try plainPackets(sink.buffered(), &starts, &types);
        try t.expect(starts[n] < sink.buffered().len);
    }
    {
        // An empty server-sig-algs: nothing after NEWKEYS.
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.EndOfStream, rp.server(cli3, &sink, &.{}));
        const n = try plainPackets(sink.buffered(), &starts, &types);
        try t.expectEqual(sink.buffered().len, starts[n]);
    }
    {
        // A client KEXINIT without ext-info-c (renamed in place, same length):
        // nothing after NEWKEYS.
        var edited: [16384]u8 = undefined;
        @memcpy(edited[0..cli3.len], cli3);
        const at = std.mem.find(u8, cli3, transport.ext_info_c).?;
        edited[at + transport.ext_info_c.len - 1] = 'x';
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.EndOfStream, rp.server(edited[0..cli3.len], &sink, null));
        const n = try plainPackets(sink.buffered(), &starts, &types);
        try t.expectEqual(sink.buffered().len, starts[n]);
    }
}

/// The payload of plaintext packet `idx` of `wire`, copied into `out`.
fn packetPayload(wire: []const u8, idx: usize, out: []u8) ![]u8 {
    var starts: [16]usize = undefined;
    var types: [16]u8 = undefined;
    _ = try plainPackets(wire, &starts, &types);
    var r: std.Io.Reader = .fixed(wire[starts[idx]..]);
    var rc: transport.CipherState = .plaintext;
    var buf: [16384]u8 = undefined;
    const p = try transport.readPacket(&r, &rc, &buf);
    @memcpy(out[0..p.payload.len], p.payload);
    return out[0..p.payload.len];
}

test "in-memory handshake: the client's KEXINIT must be one; a wrong first-KEX guess is skipped, a right one is not" {
    const t = std.testing;
    var sink_buf: [16384]u8 = undefined;
    var kbuf: [4096]u8 = undefined;
    var edited: [16384]u8 = undefined;
    {
        // The client names the server's one key first, so its guess can be right.
        var rp: Replay = .{ .client_host_keys = &.{ "ssh-ed25519", "ecdsa-sha2-nistp384" } };
        try rp.init();
        const cli3 = rp.cli3[0..rp.cli3_len];
        const ki = try packetPayload(cli3, 0, &kbuf);
        // Another message number on the KEXINIT body.
        ki[0] = @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.ProtocolError, rp.server(try replacePacket(cli3, 0, ki, &edited), &sink, null));
        // first_kex_packet_follows with a RIGHT guess (mlkem, ssh-ed25519):
        // the next packet is the exchange itself and is used.
        ki[0] = @backingInt(messages.MessageType.SSH_MSG_KEXINIT);
        ki[ki.len - 5] = 1;
        sink = .fixed(&sink_buf);
        try t.expectError(error.EndOfStream, rp.server(try replacePacket(cli3, 0, ki, &edited), &sink, null));
    }
    {
        // An ecdsa host key of P-256: the client's first host-key algorithm (a
        // hybrid) is not it, so a guess is wrong and the packet after KEXINIT
        // is discarded (RFC 4253 §7).
        var rp: Replay = .{ .key_text = fixture_ecdsa_p256_key };
        try rp.init();
        const cli3 = rp.cli3[0..rp.cli3_len];
        const ki = try packetPayload(cli3, 0, &kbuf);
        ki[ki.len - 5] = 1;
        var with_flag: [16384]u8 = undefined;
        const w1 = try replacePacket(cli3, 0, ki, &with_flag);
        // Insert the throwaway guess right after the KEXINIT.
        var starts: [16]usize = undefined;
        var types: [16]u8 = undefined;
        _ = try plainPackets(w1, &starts, &types);
        var ew: std.Io.Writer = .fixed(&edited);
        try ew.writeAll(w1[0..starts[1]]);
        var c: transport.CipherState = .plaintext;
        try transport.writePacket(&ew, &c, .os, &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), 0, 0, 0, 1, 0xee });
        try ew.writeAll(w1[starts[1]..]);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try t.expectError(error.EndOfStream, rp.server(ew.buffered(), &sink, null));
    }
}

test "ecdsa verify: an s longer than the curve order is refused even when its low bytes would verify" {
    // A valid (r, s) re-encoded with s = r's last byte ‖ s (33 bytes): the
    // low 32 bytes are the genuine s, so a check that only looked at them
    // would accept a non-canonical, malleated signature.
    const t = std.testing;
    const gpa = t.allocator;
    var hk: HostKey = undefined;
    try HostKey.fromOpenSSH(&hk, fixture_ecdsa_p256_key, null);
    const blob = try hk.publicBlob(gpa);
    defer gpa.free(blob);
    var msg: [32]u8 = @splat(0x5a);
    var tries: u8 = 0;
    while (tries < 32) : (tries += 1) {
        msg[0] = tries;
        const sig = try hk.sign(gpa, &msg);
        defer gpa.free(sig);
        try transport.verifySignature("ecdsa-sha2-nistp256", blob, sig, &msg);
        var c = WireCursor{ .b = sig };
        _ = try c.string();
        var ic = WireCursor{ .b = try c.string() };
        const r = std.mem.trimStart(u8, try ic.string(), &.{0});
        const s = std.mem.trimStart(u8, try ic.string(), &.{0});
        if (r.len != 32 or s.len != 32 or r[31] == 0) continue;
        var inner: [128]u8 = undefined;
        var iw: std.Io.Writer = .fixed(&inner);
        try messages.writeString(&iw, r);
        var s33: [33]u8 = undefined;
        s33[0] = r[31];
        @memcpy(s33[1..], s);
        try messages.writeString(&iw, &s33);
        var outer: [256]u8 = undefined;
        var ow: std.Io.Writer = .fixed(&outer);
        try messages.writeString(&ow, "ecdsa-sha2-nistp256");
        try messages.writeString(&ow, iw.buffered());
        try t.expectError(error.HostKeyVerificationFailed, transport.verifySignature("ecdsa-sha2-nistp256", blob, ow.buffered(), &msg));
        return;
    }
    return error.TestUnexpectedResult;
}

test "fromOpenSSH and the container parsers leave `out` zeroed on every error" {
    const t = std.testing;
    var hk: HostKey = undefined;
    @memset(std.mem.asBytes(&hk), 0x5a);
    try t.expectError(error.MissingPemBlock, HostKey.fromOpenSSH(&hk, "not a key", null));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&hk), 0));

    // The pub parsers, called directly on a container they refuse at once.
    const junk = "openssh-key-v1\x00";
    var ed: Ed25519.KeyPair = undefined;
    @memset(std.mem.asBytes(&ed), 0x5a);
    if (parseEd25519OpenSSH(&ed, junk, "")) |_| return error.TestUnexpectedResult else |_| {}
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&ed), 0));
    var p256: EcdsaP256.KeyPair = undefined;
    @memset(std.mem.asBytes(&p256), 0x5a);
    if (parseEcdsaP256OpenSSH(&p256, junk, "")) |_| return error.TestUnexpectedResult else |_| {}
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&p256), 0));
    var p384: EcdsaP384.KeyPair = undefined;
    @memset(std.mem.asBytes(&p384), 0x5a);
    if (parseEcdsaP384OpenSSH(&p384, junk, "")) |_| return error.TestUnexpectedResult else |_| {}
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&p384), 0));
}

test "parseEd25519Body: a pair refused after it was derived is zeroed in `out`" {
    // As the seed/public mismatch test above: seed A, both public copies B.
    // The pair is written to `out` before the compare refuses it.
    const t = std.testing;
    const kp_a = try Ed25519.KeyPair.generateDeterministic(@splat(0xa1));
    const kp_b = try Ed25519.KeyPair.generateDeterministic(@splat(0xb2));
    const pub_b = kp_b.public_key.toBytes();
    var priv64: [64]u8 = undefined;
    @memcpy(priv64[0..32], kp_a.secret_key.seed()[0..]);
    @memcpy(priv64[32..], &pub_b);
    var priv_buf: [256]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&priv_buf);
    try pw.writeAll(&[_]u8{ 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 });
    try messages.writeString(&pw, "ssh-ed25519");
    try messages.writeString(&pw, &pub_b);
    try messages.writeString(&pw, &priv64);
    try messages.writeString(&pw, "");
    var i: u8 = 1;
    while (pw.end % 8 != 0) : (i += 1) try pw.writeByte(i);
    var bin: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&bin);
    try w.writeAll("openssh-key-v1\x00");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "none");
    try messages.writeString(&w, "");
    try w.writeAll(&[_]u8{ 0, 0, 0, 1 });
    try messages.writeString(&w, "");
    try messages.writeString(&w, pw.buffered());

    var kp: Ed25519.KeyPair = undefined;
    @memset(std.mem.asBytes(&kp), 0x5a);
    try t.expectError(error.InvalidPrivateKey, parseEd25519Body(&kp, w.buffered(), ""));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&kp), 0));
}

// Dead-stack probe of the three container parsers as entry points of their
// own (`pub`; `stackprobe_test.zig` reaches them only through
// `HostKey.fromOpenSSH`, whose burn covers them there). Whole-module mutation
// audit.
const load_probe = struct {
    const sp = @import("testkit").stackprobe;
    const P = sp.Probe(.{ .window = 256 * 1024 });
    var bin_buf: [3][16 * 1024]u8 = undefined;
    var bin: [3][]const u8 = undefined;
    var ed: Ed25519.KeyPair = undefined;
    var p256: EcdsaP256.KeyPair = undefined;
    var p384: EcdsaP384.KeyPair = undefined;
    fn ed25519() HostKey.FromOpenSSHError!void {
        return parseEd25519OpenSSH(&ed, bin[0], "");
    }
    fn ecdsa256() HostKey.FromOpenSSHError!void {
        return parseEcdsaP256OpenSSH(&p256, bin[1], "");
    }
    fn ecdsa384() HostKey.FromOpenSSHError!void {
        return parseEcdsaP384OpenSSH(&p384, bin[2], "");
    }
    var scalar: [48]u8 = undefined;
    fn pair256() void {
        ecdsaPairFromScalar(EcdsaP256, &p256, scalar[0..32]) catch unreachable;
    }
    fn pair384() void {
        ecdsaPairFromScalar(EcdsaP384, &p384, &scalar) catch unreachable;
    }
};

test "STACKPROBE: the container parsers, called directly, leave no key residue" {
    try load_probe.sp.skipUnlessOptimized();
    const texts = [_][]const u8{ vectors.ed25519_key, vectors.ecdsa_p256_key, vectors.ecdsa_p384_key };
    for (texts, 0..) |text, i| load_probe.bin[i] = try pemDecodeOpensshBlock(text, &load_probe.bin_buf[i]);
    // Positive control: each loads.
    try load_probe.ed25519();
    try load_probe.ecdsa256();
    try load_probe.ecdsa384();
    _ = try load_probe.P.run("parseEd25519OpenSSH", load_probe.ed25519, .{}, &.{&load_probe.ed.secret_key.bytes}, .{});
    _ = try load_probe.P.run("parseEcdsaP256OpenSSH", load_probe.ecdsa256, .{}, &.{&load_probe.p256.secret_key.bytes}, .{});
    _ = try load_probe.P.run("parseEcdsaP384OpenSSH", load_probe.ecdsa384, .{}, &.{&load_probe.p384.secret_key.bytes}, .{});
}

test "STACKPROBE: ecdsaPairFromScalar leaves no scalar on the dead stack" {
    try load_probe.sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("ssh probe scalar", &load_probe.scalar, .{});
    _ = try load_probe.P.run("ecdsaPairFromScalar p256", load_probe.pair256, .{}, &.{load_probe.scalar[0..32]}, .{});
    _ = try load_probe.P.run("ecdsaPairFromScalar p384", load_probe.pair384, .{}, &.{&load_probe.scalar}, .{});
}

test "checkHostCertificate: the key must be one of host_keys (by address), the certificate a host certificate for it" {
    const t = std.testing;
    const gpa = t.allocator;
    const ca: HostKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x71)) };
    const host_keys = [_]HostKey{.{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x72)) }};
    const hb = try host_keys[0].publicBlob(gpa);
    defer gpa.free(hb);
    const pk = try @import("keys.zig").PublicKey.parse(hb);
    const host_cert = try certs.sign(gpa, pk, .{ .nonce = "n", .cert_type = .host, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(host_cert);
    const user_cert = try certs.sign(gpa, pk, .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(user_cert);
    try checkHostCertificate(gpa, &host_keys, .{ .key = &host_keys[0], .certificate = host_cert });
    // The same key VALUE, but not an element of host_keys.
    const copy = host_keys[0];
    try t.expectError(error.UnsupportedAlgorithm, checkHostCertificate(gpa, &host_keys, .{ .key = &copy, .certificate = host_cert }));
    try t.expectError(error.UnsupportedAlgorithm, checkHostCertificate(gpa, &host_keys, .{ .key = &host_keys[0], .certificate = user_cert }));
    try t.expectError(error.UnsupportedAlgorithm, checkHostCertificate(gpa, &host_keys, .{ .key = &host_keys[0], .certificate = host_cert[0 .. host_cert.len - 1] }));
}
