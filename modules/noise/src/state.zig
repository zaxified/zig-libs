// SPDX-License-Identifier: MIT
//! Noise Protocol Framework cryptographic state objects (spec rev 34 §5):
//! `CipherState` (§5.1), `SymmetricState` (§5.2), `HandshakeState` (§5.3).
//!
//! Clean-room implementation from the spec text (noiseprotocol.org, revision
//! 34). Pure `std.crypto`, zero dependencies. Verified byte-exact against the
//! official Noise test vectors (rweather/noise-c `tests/vector/
//! noise-c-basic.txt`, the "cacophony" JSON vector format) — see the KAT
//! tests at the bottom of this file.

const std = @import("std");
const chachapoly = @import("chachapoly");
const aesgcm = @import("aesgcm");
const mlkem = @import("mlkem");
const patterns = @import("patterns.zig");
const Token = @import("token.zig").Token;

// ── protocol-name fragments (spec §8) ────────────────────────────────────

// A primitive type outside `std` (X448 from the `ed448` sibling, a
// secp256k1 adapter, a hardware-backed AEAD) joins a suite by declaring its
// spec §8 name: `pub const noise_name = "448";`. The `std` types below are
// named here because `std` cannot carry the declaration.

fn dhName(comptime T: type) []const u8 {
    if (@hasDecl(T, "noise_name")) return T.noise_name;
    if (T == std.crypto.dh.X25519) return "25519";
    @compileError("noise: no spec §8 protocol name for DH type " ++ @typeName(T) ++ " (declare `pub const noise_name`)");
}

/// Spec §8's `ChaChaPoly`/`AESGCM` cipher-name fragment. BOTH
/// ChaCha20-Poly1305 implementations map to the SAME name: the `chachapoly`
/// sibling is byte-exact to `std.crypto.aead.chacha_poly.ChaCha20Poly1305`
/// (differentially anchored in that module over every block-boundary edge
/// length), so which one a suite is bound with is an implementation choice
/// that must NOT reach the wire. The protocol name is hashed into the
/// initial chaining key, so returning two different strings here would fork
/// the handshake transcript and silently break interop.
fn cipherName(comptime T: type) []const u8 {
    if (@hasDecl(T, "noise_name")) return T.noise_name;
    if (T == chachapoly.ChaCha20Poly1305) return "ChaChaPoly";
    if (T == std.crypto.aead.chacha_poly.ChaCha20Poly1305) return "ChaChaPoly";
    if (T == aesgcm.Aes256Gcm or T == std.crypto.aead.aes_gcm.Aes256Gcm) return "AESGCM";
    @compileError("noise: no spec §8 protocol name for AEAD type " ++ @typeName(T) ++ " (declare `pub const noise_name`)");
}

/// The KEM-name fragment of a hybrid suite (Noise HFS §5: `25519+<KEM>`).
/// The `mlkem` types are spelled `MLKEM512`/`MLKEM768`/`MLKEM1024`, the
/// spelling of the libp2p HFS specification and its interop vectors.
fn kemName(comptime T: type) []const u8 {
    if (@hasDecl(T, "noise_name")) return T.noise_name;
    if (T == mlkem.MLKem512) return "MLKEM512";
    if (T == mlkem.MLKem768) return "MLKEM768";
    if (T == mlkem.MLKem1024) return "MLKEM1024";
    @compileError("noise: no HFS protocol name for KEM type " ++ @typeName(T) ++ " (declare `pub const noise_name`)");
}

fn hashName(comptime T: type) []const u8 {
    if (@hasDecl(T, "noise_name")) return T.noise_name;
    if (T == std.crypto.hash.sha2.Sha256) return "SHA256";
    if (T == std.crypto.hash.sha2.Sha512) return "SHA512";
    if (T == std.crypto.hash.blake2.Blake2s256) return "BLAKE2s";
    if (T == std.crypto.hash.blake2.Blake2b512) return "BLAKE2b";
    @compileError("noise: no spec §8 protocol name for hash type " ++ @typeName(T) ++ " (declare `pub const noise_name`)");
}

// ── stack depth per primitive (sizes the dead-stack burns per suite) ─────
//
// The deepest stack a primitive's own calls dirty (ReleaseFast): the DH's
// `generateDeterministic` / `scalarmult`, the AEAD's `encrypt` / `decrypt`,
// `Hmac(Hash).create`. Measured 2026-10-09 (ReleaseFast, x86_64): X25519 1.8 KiB,
// std ChaChaPoly 0.5 KiB, AES-256-GCM 1.4 KiB, HMAC-SHA256 0.8 KiB,
// HMAC-SHA512 1.5 KiB, HMAC-BLAKE2s 0.6 KiB, HMAC-BLAKE2b 1.0 KiB.
// A primitive outside `std` (and `chachapoly`) declares
// its own, `pub const noise_stack_bytes = 12 * 1024;`; without it the burn
// assumes `unknown_*_stack`. The `std` values are upper bounds checked by
// `stackprobe_test.zig` (red when a std release outgrows them).
//
// A build for size keeps more on the stack (ReleaseSmall, 2026-12-25, x86_64 /
// arm64 Cortex-A72): X25519 2616 / 2392 B, std ChaChaPoly 1360 / 1968 B. The
// hashes and AES-256-GCM stay within the sizes of the other builds.

/// Assumed for a DH that declares no `noise_stack_bytes`: over three times
/// std's P-384 (`mul` dirties 11.3 KiB, ReleaseFast 2026-10-09). Burned once
/// per handshake message (~1.6 us at this size).
const unknown_dh_stack = 40 * 1024;
/// Assumed for an AEAD that declares none: twice std's deepest AEAD. Runs per
/// transport message, so it is kept small.
const unknown_cipher_stack = 4 * 1024;
/// Assumed for a hash that declares none: twice std's deepest HMAC.
const unknown_hash_stack = 4 * 1024;
/// Assumed for a KEM that declares none and does not burn its own stack:
/// over twice `mlkem`'s deepest entry point (decapsulation of ML-KEM-1024,
/// 28 KiB burn).
const unknown_kem_stack = 64 * 1024;

const small = @import("builtin").mode == .small;

pub const stack_bytes = struct {
    pub fn dh(comptime T: type) usize {
        if (@hasDecl(T, "noise_stack_bytes")) return T.noise_stack_bytes;
        if (T == std.crypto.dh.X25519) return if (small) 3072 else 2048;
        return unknown_dh_stack;
    }

    /// 0 for `chachapoly`: it burns its own tree, so the stack it dirties is
    /// already zero when it returns.
    pub fn cipher(comptime T: type) usize {
        if (@hasDecl(T, "noise_stack_bytes")) return T.noise_stack_bytes;
        if (T == chachapoly.ChaCha20Poly1305) return 0;
        if (T == std.crypto.aead.chacha_poly.ChaCha20Poly1305) return if (small) 2048 else 1024;
        if (T == aesgcm.Aes256Gcm or T == std.crypto.aead.aes_gcm.Aes256Gcm) return 2048;
        return unknown_cipher_stack;
    }

    /// What a KEM's calls dirty below the caller's frame. The `mlkem` types
    /// zero their own tree, but that zeroed band still lies below this
    /// module's frame and the handshake burn must reach past it (else the
    /// frames between the two are left; stack probe 2026-12-09): their
    /// deepest self-burn (`mlkem` `burn.zig`: decapsulation 20/24/28 KiB for
    /// k = 2/3/4) plus 4 KiB for their entry frames.
    pub fn kem(comptime T: type) usize {
        if (@hasDecl(T, "noise_stack_bytes")) return T.noise_stack_bytes;
        if (T == mlkem.MLKem512) return 24 * 1024;
        if (T == mlkem.MLKem768) return 28 * 1024;
        if (T == mlkem.MLKem1024) return 32 * 1024;
        return unknown_kem_stack;
    }

    pub fn hash(comptime T: type) usize {
        if (@hasDecl(T, "noise_stack_bytes")) return T.noise_stack_bytes;
        if (T == std.crypto.hash.sha2.Sha256) return 1024;
        if (T == std.crypto.hash.sha2.Sha512) return 2048;
        if (T == std.crypto.hash.blake2.Blake2s256) return 1024;
        if (T == std.crypto.hash.blake2.Blake2b512) return 2048;
        return unknown_hash_stack;
    }
};

const burn = @import("burn.zig");

/// Bind a Noise cipher suite: `DH` (spec §4.1, e.g. `std.crypto.dh.X25519`),
/// `Cipher` (spec §4.2 AEAD, e.g.
/// `std.crypto.aead.chacha_poly.ChaCha20Poly1305` or
/// `aesgcm.Aes256Gcm`), `Hash` (spec §4.3, e.g.
/// `std.crypto.hash.sha2.Sha256`, `.Sha512`, `std.crypto.hash.blake2.
/// Blake2s256`, `.Blake2b512`). Returns a namespace holding `CipherState`/
/// `SymmetricState`/`HandshakeState` (spec §5) parameterized on that
/// choice, plus the suite's DH/hash byte widths.
///
/// Any other primitive plugs in by shape plus a `pub const noise_name`
/// (spec §8 fragment): a DH type needs `public_length`, `seed_length`,
/// `KeyPair` (`.public_key`, `.secret_key`, `generateDeterministic(seed)`)
/// and `scalarmult(secret, public) ![shared]u8`; an AEAD the std AEAD shape
/// with a 32-byte key, 12-byte nonce and 16-byte tag (its nonce counter is
/// big-endian iff its name is `AESGCM`, spec §12); a hash the std hash
/// shape with a 32- or 64-byte digest. Such a type should also declare
/// `pub const noise_stack_bytes` (the stack its calls dirty, ReleaseFast) so
/// the dead-stack burns fit it; without it they assume `unknown_*_stack`.
pub fn Suite(comptime DH: type, comptime Cipher: type, comptime Hash: type) type {
    return HybridSuite(DH, void, Cipher, Hash);
}

/// A suite for the Noise HFS extension (hybrid forward secrecy, `noise_hfs`
/// rev 1): `Suite` plus a KEM for the `e1`/`ekem1` tokens that the `hfs`
/// pattern modifier adds (`patterns.withHfs`). The protocol name's DH section
/// becomes `25519+MLKEM768` (HFS §5). `Kem` has the `mlkem` module's shape:
/// `PublicKey.encoded_length`/`fromBytes`/`toBytes`/`encapsDeterministicInto`,
/// `ciphertext_length`, `shared_length`, `seed_length`, `EncapsulatedSecret`,
/// `KeyPair.generateDeterministicInto` and `SecretKey.decapsInto`.
/// `Kem = void` is the classical `Suite`; its patterns must not carry the
/// KEM tokens (`init` refuses them).
///
/// The session is as strong as the stronger of the DH and the KEM for
/// forward secrecy: a recorded handshake needs both broken. Authentication
/// stays classical (the static keys are DH keys).
pub fn HybridSuite(comptime DH: type, comptime Kem: type, comptime Cipher: type, comptime Hash: type) type {
    return struct {
        /// The DH function type this suite was bound with (spec §4.1).
        pub const Dh = DH;
        /// The KEM type of a hybrid suite (`void` for a classical one).
        pub const KemFn = Kem;
        /// Whether this suite carries a KEM (Noise HFS).
        pub const has_kem = Kem != void;
        /// HFS §3 `KEMPUBLICKEYLEN` (0 without a KEM).
        pub const KEMPUBLEN = if (has_kem) Kem.PublicKey.encoded_length else 0;
        /// HFS §3 `KEMCIPHERTEXTLEN` (0 without a KEM).
        pub const KEMCTLEN = if (has_kem) Kem.ciphertext_length else 0;
        /// The ephemeral KEM key pair type (`void` without a KEM).
        pub const KemKeyPair = if (has_kem) Kem.KeyPair else void;
        /// The AEAD cipher type this suite was bound with (spec §4.2).
        pub const AeadCipher = Cipher;
        /// The hash function type this suite was bound with (spec §4.3).
        pub const HashFn = Hash;

        /// DH public-key / output length in bytes (spec §4.1's `DHLEN`).
        pub const DHLEN = DH.public_length;
        /// Hash digest / chaining-key / transcript-hash width in bytes
        /// (spec §4.3's `HASHLEN`).
        pub const HASHLEN = Hash.digest_length;
        /// AEAD authentication-tag length (16 for every spec-named AEAD).
        pub const TAGLEN = Cipher.tag_length;
        /// The spec §8 name suffix this suite contributes:
        /// `"_25519_ChaChaPoly_SHA256"`.
        pub const name_suffix = "_" ++ dh_section ++ "_" ++ cipherName(Cipher) ++ "_" ++ hashName(Hash);
        /// The DH section of the name: `25519`, or `25519+MLKEM768` (HFS §5).
        const dh_section = if (has_kem) dhName(DH) ++ "+" ++ kemName(Kem) else dhName(DH);

        /// Whether a parsed protocol name (`patterns.parseProtocolName`)
        /// names this suite's algorithms.
        pub fn matches(p: patterns.ProtocolName) bool {
            return std.mem.eql(u8, p.dh, dh_section) and
                std.mem.eql(u8, p.cipher, cipherName(Cipher)) and
                std.mem.eql(u8, p.hash, hashName(Hash));
        }
        /// A DH keypair (spec §4.1's abstract `GENERATE_KEYPAIR()` result).
        pub const KeyPair = DH.KeyPair;

        comptime {
            // Spec §4.2: every named AEAD takes a 32-byte key, a 96-bit
            // nonce and produces a 16-byte tag; §4.3 names only 32/64-byte
            // hashes. §5.2's MixKey truncates HKDF output to 32 bytes.
            std.debug.assert(Cipher.key_length == 32);
            std.debug.assert(Cipher.nonce_length == 12);
            std.debug.assert(Cipher.tag_length == 16);
            std.debug.assert(HASHLEN == 32 or HASHLEN == 64);
            std.debug.assert(Hmac.mac_length == HASHLEN);
        }

        const Hmac = std.crypto.auth.hmac.Hmac(Hash);

        /// `Cipher` carries a keyed `Context` (the `aesgcm` types): `CipherState`
        /// then keeps the expanded key schedule next to `k`.
        const keyed_cipher = @hasDecl(Cipher, "Context") and @hasDecl(Cipher.Context, "initInto") and
            @hasDecl(Cipher.Context, "encrypt") and @hasDecl(Cipher.Context, "decrypt");

        /// This suite's dead-stack burn sizes (`burn.Sizes`), from the stack
        /// its three primitives dirty (`stack_bytes`).
        pub const burns = if (has_kem)
            burn.Sizes.of(stack_bytes.dh(DH), stack_bytes.cipher(Cipher), stack_bytes.hash(Hash)).withKem(kem_burn)
        else
            burn.Sizes.of(stack_bytes.dh(DH), stack_bytes.cipher(Cipher), stack_bytes.hash(Hash));
        /// The burn of one KEM step: the parsed public key, the
        /// encapsulation result and the ciphertext live in that step's frame.
        const kem_burn = if (has_kem) burn.Sizes.kemBurn(@sizeOf(Kem.PublicKey) +
            @sizeOf(Kem.EncapsulatedSecret) + Kem.ciphertext_length + stack_bytes.kem(Kem)) else 0;

        /// Review 2026-10-08 (found through `bolt8`'s transport probe).
        /// `Cipher`'s encrypt/decrypt take the key BY VALUE (std's AEAD
        /// shape), so every `CipherState` call copies `k` into its own frame
        /// to pass it. The three keyed calls therefore run one frame down and
        /// zero `burns.cipher` bytes at that depth: this module's frame plus
        /// what the AEAD dirties (nothing for `chachapoly`, which burns its own
        /// tree; std's AEADs do not).
        fn burnStack() void {
            burn.stack(burns.cipher);
        }
        const max_nonce: u64 = std.math.maxInt(u64);

        /// Spec §5.1 nonce encoding into the AEAD's 96-bit nonce: 4 zero
        /// bytes then the 64-bit counter — little-endian for ChaChaPoly,
        /// big-endian for AESGCM (spec §12.3/§12.4).
        fn nonceBytes(n: u64) [Cipher.nonce_length]u8 {
            const big = comptime std.mem.eql(u8, cipherName(Cipher), "AESGCM");
            var npub = @as([Cipher.nonce_length]u8, @splat(0));
            std.mem.writeInt(u64, npub[4..12], n, if (big) .big else .little);
            return npub;
        }

        /// Noise `HKDF(chaining_key, input_key_material, num_outputs)`
        /// (spec §4.3): `temp_key = HMAC(ck, ikm)`, then
        /// `output_i = HMAC(temp_key, output_{i-1} || i)`.
        fn noiseHkdf(
            comptime num_outputs: usize,
            chaining_key: *const [HASHLEN]u8,
            input_key_material: []const u8,
        ) [num_outputs][HASHLEN]u8 {
            comptime std.debug.assert(num_outputs >= 1 and num_outputs <= 3);
            var temp_key: [HASHLEN]u8 = undefined;
            Hmac.create(&temp_key, input_key_material, chaining_key);
            defer std.crypto.secureZero(u8, &temp_key);

            var out: [num_outputs][HASHLEN]u8 = undefined;
            Hmac.create(&out[0], &[_]u8{1}, &temp_key);
            comptime var i: usize = 1;
            inline while (i < num_outputs) : (i += 1) {
                var msg: [HASHLEN + 1]u8 = undefined;
                @memcpy(msg[0..HASHLEN], &out[i - 1]);
                msg[HASHLEN] = @intCast(i + 1);
                Hmac.create(&out[i], &msg, &temp_key);
                std.crypto.secureZero(u8, &msg);
            }
            return out;
        }

        /// Spec §5.1: an AEAD key `k` (or "empty") plus an 8-byte nonce
        /// counter `n`. `k` is all-zero while conceptually "empty" —
        /// callers must consult `hasKey()` rather than inspecting `k`
        /// directly, matching the spec's explicit empty/non-empty state.
        pub const CipherState = struct {
            k: [32]u8 = @as([32]u8, @splat(0)),
            n: u64 = 0,
            has_key: bool = false,
            /// For an AEAD with a keyed `Context` (the `aesgcm` types): the key
            /// schedule, expanded by `initializeKey` / `rekey` so a message
            /// skips the AES key expansion and the GHASH key setup. A secret
            /// like `k`: wipe a `CipherState` with `wipe()`, not by zeroing
            /// `k` alone. `void` for the other AEADs.
            ctx: if (keyed_cipher) Cipher.Context else void = if (keyed_cipher) undefined else {},

            /// §5.1 `InitializeKey(key)`: sets `k = key`, `n = 0`. The key is
            /// taken by pointer so the call leaves no copy in a dead frame.
            // secret-api-ok: the key schedule is expanded in place by the AEAD's own `Context.initInto`, which burns (aesgcm); otherwise a plain copy into `self`. Probed: stackprobe2_test.zig.
            pub fn initializeKey(self: *CipherState, key: *const [32]u8) void {
                self.k = key.*;
                self.n = 0;
                self.has_key = true;
                if (keyed_cipher) Cipher.Context.initInto(&self.ctx, &self.k);
            }

            /// Zero the key, its expanded schedule and the nonce; the state is
            /// "empty" afterwards (`hasKey()` false).
            pub fn wipe(self: *CipherState) void {
                std.crypto.secureZero(u8, &self.k);
                if (keyed_cipher) std.crypto.secureZero(u8, std.mem.asBytes(&self.ctx));
                self.n = 0;
                self.has_key = false;
            }

            /// §5.1 `HasKey()`: true unless `k` is still "empty".
            pub fn hasKey(self: *const CipherState) bool {
                return self.has_key;
            }

            /// §5.1 `SetNonce(n)`: an implementation-defined extension
            /// point (spec explicitly permits this for retry/rekey flows).
            pub fn setNonce(self: *CipherState, n: u64) void {
                self.n = n;
            }

            /// The ciphertext expansion the next `encryptWithAd` will add:
            /// `TAGLEN` once a key is present, 0 while "empty".
            pub fn overhead(self: *const CipherState) usize {
                return if (self.has_key) TAGLEN else 0;
            }

            /// §5.1 `EncryptWithAd(ad, plaintext)`: AEAD-encrypts under key
            /// `k` and nonce `n` (then increments `n`), writing
            /// `plaintext.len + overhead()` bytes into `out`. Per the spec,
            /// if `k` is "empty" this returns the plaintext unmodified (and
            /// leaves `n` untouched). Fails with `error.NonceExhausted`
            /// once `n` reaches 2^64-1 (that value is reserved for
            /// `rekey`). `out` must not partially overlap `plaintext`.
            pub fn encryptWithAd(
                self: *CipherState,
                ad: []const u8,
                plaintext: []const u8,
                out: []u8,
            ) error{ NonceExhausted, BufferTooSmall }!void {
                defer burnStack();
                return self.encryptWithAdBody(ad, plaintext, out);
            }

            noinline fn encryptWithAdBody(
                self: *CipherState,
                ad: []const u8,
                plaintext: []const u8,
                out: []u8,
            ) error{ NonceExhausted, BufferTooSmall }!void {
                if (!self.has_key) {
                    if (out.len < plaintext.len) return error.BufferTooSmall;
                    @memcpy(out[0..plaintext.len], plaintext);
                    return;
                }
                if (self.n == max_nonce) return error.NonceExhausted;
                if (out.len < plaintext.len + TAGLEN) return error.BufferTooSmall;
                if (keyed_cipher) {
                    self.ctx.encrypt(out[0..plaintext.len], out[plaintext.len..][0..TAGLEN], plaintext, ad, nonceBytes(self.n));
                } else {
                    Cipher.encrypt(
                        out[0..plaintext.len],
                        out[plaintext.len..][0..TAGLEN],
                        plaintext,
                        ad,
                        nonceBytes(self.n),
                        self.k,
                    );
                }
                self.n += 1;
            }

            /// §5.1 `DecryptWithAd(ad, ciphertext)`: AEAD-decrypts under
            /// key `k` and nonce `n` (then increments `n`), writing
            /// `ciphertext.len - overhead()` bytes into `out`. Per the
            /// spec, if `k` is "empty" this returns the ciphertext
            /// unmodified. Returns `error.DecryptionFailed` on an
            /// authentication failure, in which case `n` is NOT
            /// incremented — never panics on attacker-controlled input.
            pub fn decryptWithAd(
                self: *CipherState,
                ad: []const u8,
                ciphertext: []const u8,
                out: []u8,
            ) error{ DecryptionFailed, NonceExhausted, BufferTooSmall }!void {
                defer burnStack();
                return self.decryptWithAdBody(ad, ciphertext, out);
            }

            noinline fn decryptWithAdBody(
                self: *CipherState,
                ad: []const u8,
                ciphertext: []const u8,
                out: []u8,
            ) error{ DecryptionFailed, NonceExhausted, BufferTooSmall }!void {
                if (!self.has_key) {
                    if (out.len < ciphertext.len) return error.BufferTooSmall;
                    @memcpy(out[0..ciphertext.len], ciphertext);
                    return;
                }
                if (ciphertext.len < TAGLEN) return error.DecryptionFailed;
                if (self.n == max_nonce) return error.NonceExhausted;
                const msg_len = ciphertext.len - TAGLEN;
                if (out.len < msg_len) return error.BufferTooSmall;
                const r = if (keyed_cipher)
                    self.ctx.decrypt(out[0..msg_len], ciphertext[0..msg_len], ciphertext[msg_len..][0..TAGLEN].*, ad, nonceBytes(self.n))
                else
                    Cipher.decrypt(
                        out[0..msg_len],
                        ciphertext[0..msg_len],
                        ciphertext[msg_len..][0..TAGLEN].*,
                        ad,
                        nonceBytes(self.n),
                        self.k,
                    );
                r catch return error.DecryptionFailed;
                self.n += 1;
            }

            /// §5.1 `Rekey()`: `k = ENCRYPT(k, 2^64-1, zerolen, zeros[32])`
            /// truncated to 32 bytes — the optional key-update procedure.
            ///
            /// Only with a key installed (Noise makes that the precondition).
            /// Without one it asserts, which in ReleaseFast derives from zeros
            /// and installs nothing.
            pub fn rekey(self: *CipherState) void {
                defer burnStack();
                self.rekeyBody();
            }

            noinline fn rekeyBody(self: *CipherState) void {
                std.debug.assert(self.has_key);
                var ct: [32 + TAGLEN]u8 = undefined;
                Cipher.encrypt(
                    ct[0..32],
                    ct[32..][0..TAGLEN],
                    &(@as([32]u8, @splat(0))),
                    "",
                    nonceBytes(max_nonce),
                    self.k,
                );
                self.k = ct[0..32].*;
                std.crypto.secureZero(u8, &ct);
                if (keyed_cipher) Cipher.Context.initInto(&self.ctx, &self.k);
            }
        };

        /// Spec §5.2: a chaining key `ck`, a running transcript hash `h`,
        /// and an embedded `CipherState` used to en/decrypt handshake
        /// payloads once a key has been mixed in.
        pub const SymmetricState = struct {
            ck: [HASHLEN]u8 = @as([HASHLEN]u8, @splat(0)),
            h: [HASHLEN]u8 = @as([HASHLEN]u8, @splat(0)),
            cipher_state: CipherState = .{},

            /// §5.2 `InitializeSymmetric(protocol_name)`: sets
            /// `h = protocol_name` zero-padded if it fits in `HASHLEN`,
            /// else `h = HASH(protocol_name)`; then `ck = h` and clears
            /// the embedded `CipherState`.
            pub fn initializeSymmetric(self: *SymmetricState, protocol_name: []const u8) void {
                if (protocol_name.len <= HASHLEN) {
                    self.h = @as([HASHLEN]u8, @splat(0));
                    @memcpy(self.h[0..protocol_name.len], protocol_name);
                } else {
                    Hash.hash(protocol_name, &self.h, .{});
                }
                self.ck = self.h;
                self.cipher_state = .{};
            }

            /// §5.2 `MixKey(input_key_material)`: `HKDF(ck, ikm, 2)` →
            /// new `ck` plus `temp_k`; re-initializes the embedded
            /// `CipherState` with `temp_k` truncated to 32 bytes.
            pub fn mixKey(self: *SymmetricState, input_key_material: []const u8) void {
                burn.run(burns.hkdf, void, mixKeyBody, .{ self, input_key_material });
            }

            fn mixKeyBody(self: *SymmetricState, input_key_material: []const u8) void {
                var out = noiseHkdf(2, &self.ck, input_key_material);
                self.ck = out[0];
                self.cipher_state.initializeKey(out[1][0..32]);
                std.crypto.secureZero(u8, std.mem.asBytes(&out));
            }

            /// §5.2 `MixHash(data)`: extends the transcript hash,
            /// `h := HASH(h || data)`.
            pub fn mixHash(self: *SymmetricState, data: []const u8) void {
                var hasher = Hash.init(.{});
                hasher.update(&self.h);
                hasher.update(data);
                hasher.final(&self.h);
            }

            /// §5.2 `MixKeyAndHash(input_key_material)`: the three-output
            /// `HKDF(ck, ikm, 3)` used only by PSK handshakes — ratchets
            /// `ck`, mixes the middle output into `h`, and re-initializes
            /// the `CipherState` key from the third output (truncated to
            /// 32 bytes).
            pub fn mixKeyAndHash(self: *SymmetricState, input_key_material: []const u8) void {
                burn.run(burns.hkdf, void, mixKeyAndHashBody, .{ self, input_key_material });
            }

            fn mixKeyAndHashBody(self: *SymmetricState, input_key_material: []const u8) void {
                var out = noiseHkdf(3, &self.ck, input_key_material);
                self.ck = out[0];
                self.mixHash(&out[1]);
                self.cipher_state.initializeKey(out[2][0..32]);
                std.crypto.secureZero(u8, std.mem.asBytes(&out));
            }

            /// §5.2 `GetHandshakeHash()`: returns `h`, the final
            /// channel-binding value once the handshake completes.
            pub fn getHandshakeHash(self: *const SymmetricState) [HASHLEN]u8 {
                return self.h;
            }

            /// §5.2 `EncryptAndHash(plaintext)`: `EncryptWithAd(h,
            /// plaintext)` on the embedded `CipherState`, then `MixHash` of
            /// the resulting ciphertext. `out.len` must be exactly
            /// `plaintext.len + cipher_state.overhead()`.
            pub fn encryptAndHash(
                self: *SymmetricState,
                plaintext: []const u8,
                out: []u8,
            ) error{ NonceExhausted, BufferTooSmall }!void {
                if (out.len != plaintext.len + self.cipher_state.overhead())
                    return error.BufferTooSmall;
                try self.cipher_state.encryptWithAd(&self.h, plaintext, out);
                self.mixHash(out);
            }

            /// §5.2 `DecryptAndHash(ciphertext)`: `DecryptWithAd(h,
            /// ciphertext)` on the embedded `CipherState`, then `MixHash`
            /// of the (still-encrypted) input. `out.len` must be exactly
            /// `ciphertext.len - cipher_state.overhead()`. On an
            /// authentication failure neither `h` nor `n` advances.
            pub fn decryptAndHash(
                self: *SymmetricState,
                ciphertext: []const u8,
                out: []u8,
            ) error{ DecryptionFailed, NonceExhausted, BufferTooSmall }!void {
                if (ciphertext.len < self.cipher_state.overhead())
                    return error.BufferTooSmall;
                if (out.len != ciphertext.len - self.cipher_state.overhead())
                    return error.BufferTooSmall;
                try self.cipher_state.decryptWithAd(&self.h, ciphertext, out);
                self.mixHash(ciphertext);
            }

            /// §5.2 `Split()`: derives the pair of transport `CipherState`s
            /// (`[0]` = initiator-to-responder, `[1]` = the reverse) via
            /// `HKDF(ck, zerolen, 2)`, ending the handshake phase. The pair is
            /// written to `out` (not returned: a returned pair of transport
            /// keys is a copy in the caller's dead frame).
            pub fn split(self: *SymmetricState, out: *[2]CipherState) void {
                burn.run(burns.hkdf, void, splitBody, .{ self, out });
            }

            fn splitBody(self: *SymmetricState, pair: *[2]CipherState) void {
                var out = noiseHkdf(2, &self.ck, "");
                pair.* = .{ .{}, .{} };
                pair[0].initializeKey(out[0][0..32]);
                pair[1].initializeKey(out[1][0..32]);
                std.crypto.secureZero(u8, std.mem.asBytes(&out));
            }
        };

        /// Spec §5.3: the full handshake driver — static/ephemeral/remote
        /// keypairs, the embedded `SymmetricState`, the negotiated
        /// `HandshakePattern` plus a cursor into its `message_patterns`,
        /// and (for PSK patterns) the pre-shared keys to mix in.
        pub const HandshakeState = struct {
            /// This party's static keypair, if the pattern uses one.
            s: ?KeyPair = null,
            /// This party's ephemeral keypair. Normally left `null` and
            /// generated by `writeMessage`'s `e` token from its `random`
            /// argument; pre-setting it (via `initialize`'s `e` parameter,
            /// the spec's own testing hook) makes `writeMessage` emit the
            /// injected ephemeral instead — used by the KAT vectors.
            e: ?KeyPair = null,
            /// The remote party's static public key, once known.
            rs: ?[DHLEN]u8 = null,
            /// The remote party's ephemeral public key, once known.
            re: ?[DHLEN]u8 = null,
            /// HFS: this party's ephemeral KEM key pair (`e1`). Like `e`,
            /// normally generated by `writeMessage` and pre-set only by the
            /// vectors (`Keys.e1`). Wiped as soon as `ekem1` is decapsulated.
            e1: if (has_kem) ?Kem.KeyPair else void = if (has_kem) null else {},
            /// HFS: the remote party's ephemeral KEM public key, once known.
            re1: if (has_kem) ?[KEMPUBLEN]u8 else void = if (has_kem) null else {},
            /// The embedded `SymmetricState` (spec §5.2).
            symmetric_state: SymmetricState = .{},
            /// `true` if this `HandshakeState` is the pattern's initiator.
            initiator: bool = false,
            /// The negotiated handshake pattern (spec §7/§9).
            pattern: patterns.HandshakePattern = patterns.NN,
            /// Index into `pattern.message_patterns` for the next
            /// `writeMessage`/`readMessage` call.
            message_index: usize = 0,
            /// Pre-shared symmetric keys for PSK-modified patterns (spec
            /// §9), consumed in order as `psk` tokens are processed.
            psks: []const [32]u8 = &.{},
            /// Next index into `psks` (advanced per `psk` token).
            psk_index: usize = 0,
            /// Whether `pattern` contains any `psk` token (spec §9.1: such
            /// patterns additionally `MixKey` every `e` public key).
            has_psk: bool = false,

            /// Errors `writeMessage` can produce. After `BufferTooSmall` the
            /// state is unchanged (retry with a larger `out`); after any
            /// other error the handshake is over: `abort` it.
            pub const WriteError = error{
                /// The handshake already returned its transport states.
                HandshakeComplete,
                /// `out` cannot hold this handshake message.
                BufferTooSmall,
                /// A DH produced an all-zero/identity output (spec §4.1
                /// allows rejecting these); in a hybrid suite also: the
                /// peer's `e1` key fails the KEM's key check (FIPS 203 §7.2).
                DhFailed,
                /// A `CipherState` nonce counter hit 2^64-1.
                NonceExhausted,
                /// The handshake was driven on after an earlier error (it must
                /// be aborted then): the `psk` tokens already outran `psks`.
                InvalidState,
            };

            /// Errors `readMessage` can produce.
            pub const ReadError = error{
                HandshakeComplete,
                /// `message` is shorter than the pattern requires.
                MessageTooShort,
                /// `out` cannot hold the decrypted payload.
                BufferTooSmall,
                DhFailed,
                NonceExhausted,
                /// AEAD authentication failed (tampered/corrupt message).
                DecryptionFailed,
                /// The handshake was driven on after an earlier error (it must
                /// be aborted then): the `psk` tokens already outran `psks`.
                InvalidState,
            };

            /// Result of one `writeMessage`/`readMessage` step: how many
            /// bytes were produced in `out`, and whether the final message
            /// pattern has just been processed. When `complete`, `Split()`'s
            /// two transport `CipherState`s (`[0]` = initiator→responder,
            /// `[1]` = the reverse; both parties receive the same pair and pick
            /// their sending direction by role) were written to the call's
            /// `transport` out-parameter; while more messages remain, that
            /// parameter is left untouched. (The pair is an out-parameter, not
            /// a field here: a secret returned by value inside an error union
            /// is a copy in the caller's dead frame.)
            pub const Step = struct {
                len: usize,
                complete: bool,
            };

            /// The keys `init` takes. `e` is the spec's testing hook (leave
            /// it null: `writeMessage` generates the ephemeral); `psks` holds
            /// one 32-byte key per `psk` token, in order. The private key
            /// pairs are POINTERS to the caller's storage: a `Keys` literal
            /// built with `s = my_pair` by value would be one more copy of
            /// the private key in the caller's frame, which no burn here can
            /// reach.
            pub const Keys = struct {
                s: ?*const KeyPair = null,
                e: ?*const KeyPair = null,
                /// HFS: the ephemeral KEM key pair, the testing hook like `e`.
                e1: if (has_kem) ?*const Kem.KeyPair else void = if (has_kem) null else {},
                rs: ?[DHLEN]u8 = null,
                re: ?[DHLEN]u8 = null,
                psks: []const [32]u8 = &.{},
            };

            pub const InitError = error{
                /// The pattern needs a key this party was not given: its own
                /// static (`s`) or a pre-message key (`rs`, `re`, `e`).
                MissingKey,
                /// `psks.len` is not the number of `psk` tokens.
                PskCountMismatch,
                /// The pattern breaks spec §7.3: a key sent twice, a DH
                /// before both of its keys exist, no messages, a pre-message
                /// token other than `e`/`s`, or a name too long for the
                /// protocol-name buffer. Also: an HFS token in a suite
                /// without a KEM, `e1` sent twice by one side, or `ekem1`
                /// without the peer's `e1` before it (or twice).
                InvalidPattern,
            };

            /// The checked `initialize`: validates `pattern` (spec §7.3)
            /// against the keys this party holds before anything is
            /// processed, so that `writeMessage`/`readMessage` can never
            /// reach a missing key or PSK (which `initialize` alone would
            /// meet as a null unwrap or an out-of-bounds index). Use this
            /// for any pattern built or parsed at run time.
            ///
            /// Initializes `self` in place and takes the keys by pointer
            /// (neither a `HandshakeState` nor a `KeyPair` is returned or
            /// passed by value, so no copy of a private key stays in a dead
            /// frame). `keys` itself is the caller's: wipe it when done.
            pub fn init(
                self: *HandshakeState,
                pattern: patterns.HandshakePattern,
                initiator: bool,
                prologue: []const u8,
                keys: *const Keys,
            ) InitError!void {
                try checkPattern(pattern, initiator, keys);
                self.initialize(pattern, initiator, prologue, keys);
            }

            fn checkPattern(pattern: patterns.HandshakePattern, initiator: bool, keys: *const Keys) InitError!void {
                if (pattern.message_patterns.len == 0) return error.InvalidPattern;
                if (pattern.name.len + 6 + name_suffix.len > 128) return error.InvalidPattern;
                // Which public keys exist so far: [0] initiator, [1] responder.
                var has_e = [2]bool{ false, false };
                var has_s = [2]bool{ false, false };
                const me: usize = if (initiator) 0 else 1;
                const pre = [2][]const Token{ pattern.pre_message_initiator, pattern.pre_message_responder };
                for (pre, 0..) |toks, side| for (toks) |t| switch (t) {
                    .e => {
                        if (has_e[side]) return error.InvalidPattern;
                        has_e[side] = true;
                        if (side == me and keys.e == null) return error.MissingKey;
                        if (side != me and keys.re == null) return error.MissingKey;
                    },
                    .s => {
                        if (has_s[side]) return error.InvalidPattern;
                        has_s[side] = true;
                        if (side == me and keys.s == null) return error.MissingKey;
                        if (side != me and keys.rs == null) return error.MissingKey;
                    },
                    else => return error.InvalidPattern,
                };
                var psk_count: usize = 0;
                var has_e1 = [2]bool{ false, false };
                var has_ekem1 = false;
                for (pattern.message_patterns, 0..) |mp, m| {
                    const sender: usize = m % 2;
                    for (mp) |t| switch (t) {
                        .e1 => {
                            if (!has_kem or has_e1[sender]) return error.InvalidPattern;
                            has_e1[sender] = true;
                        },
                        .ekem1 => {
                            if (!has_kem or has_ekem1 or !has_e1[1 - sender]) return error.InvalidPattern;
                            has_ekem1 = true;
                        },
                        .e => {
                            if (has_e[sender]) return error.InvalidPattern;
                            has_e[sender] = true;
                        },
                        .s => {
                            if (has_s[sender]) return error.InvalidPattern;
                            has_s[sender] = true;
                            if (sender == me and keys.s == null) return error.MissingKey;
                        },
                        .ee, .es, .se, .ss => {
                            // Which key of each side: es = initiator e,
                            // responder s; se = initiator s, responder e.
                            const i_static = t == .se or t == .ss;
                            const r_static = t == .es or t == .ss;
                            const i_ok = if (i_static) has_s[0] else has_e[0];
                            const r_ok = if (r_static) has_s[1] else has_e[1];
                            // A DH on this party's static needs `has_s[me]`,
                            // which the pre-message or `s` check above only
                            // grants with `keys.s` present.
                            if (!i_ok or !r_ok) return error.InvalidPattern;
                        },
                        .psk => psk_count += 1,
                    };
                }
                if (psk_count != keys.psks.len) return error.PskCountMismatch;
            }

            /// §5.3 `Initialize(handshake_pattern, initiator, prologue,
            /// s, e, rs, re)` (the keys travel in `keys`, by pointer): derives the protocol name (spec §8,
            /// `"Noise_" ++ pattern.name ++ "_25519_ChaChaPoly_SHA256"`
            /// etc.) into `SymmetricState.initializeSymmetric`, mixes in
            /// `prologue`, records the known keys, and processes the
            /// pattern's pre-message tokens (mixing the already-known
            /// public keys into the transcript hash, initiator's first).
            /// `e` is normally `null` (see the `e` field doc); `psks` must
            /// hold one 32-byte key per `psk` token in the pattern.
            /// Unchecked: a missing key or PSK is a null unwrap / bounds
            /// panic later (undefined behaviour in ReleaseFast) — `init`
            /// validates first. So do a protocol name over the buffer and an
            /// `e1` token on a suite without a KEM. For patterns known at
            /// compile time.
            pub fn initialize(
                self: *HandshakeState,
                pattern: patterns.HandshakePattern,
                initiator: bool,
                prologue: []const u8,
                keys: *const Keys,
            ) void {
                burn.run(burns.init, void, initializeBody, .{ self, pattern, initiator, prologue, keys });
            }

            fn initializeBody(
                self: *HandshakeState,
                pattern: patterns.HandshakePattern,
                initiator: bool,
                prologue: []const u8,
                keys: *const Keys,
            ) void {
                self.* = .{
                    .s = if (keys.s) |p| p.* else null,
                    .e = if (keys.e) |p| p.* else null,
                    .rs = keys.rs,
                    .re = keys.re,
                    .initiator = initiator,
                    .pattern = pattern,
                    .psks = keys.psks,
                };
                if (has_kem) if (keys.e1) |p| {
                    // Byte copy into place: no temporary of the secret key
                    // in this frame.
                    self.e1 = @as(Kem.KeyPair, undefined);
                    @memcpy(std.mem.asBytes(&self.e1.?), std.mem.asBytes(p));
                };
                outer: for (pattern.message_patterns) |mp| for (mp) |t| {
                    if (t == .psk) {
                        self.has_psk = true;
                        break :outer;
                    }
                };

                const suffix = name_suffix;
                var name_buf: [128]u8 = undefined;
                std.debug.assert(pattern.name.len + 6 + suffix.len <= name_buf.len);
                const protocol_name = std.mem.print(
                    &name_buf,
                    "Noise_{s}" ++ suffix,
                    .{pattern.name},
                ) catch unreachable;
                self.symmetric_state.initializeSymmetric(protocol_name);
                self.symmetric_state.mixHash(prologue);

                // Pre-messages (§7.2): initiator's key(s) first, then the
                // responder's, each seen from this party's perspective.
                for (pattern.pre_message_initiator) |t| {
                    const pk: [DHLEN]u8 = switch (t) {
                        .e => if (initiator) self.e.?.public_key else self.re.?,
                        .s => if (initiator) self.s.?.public_key else self.rs.?,
                        else => unreachable,
                    };
                    self.symmetric_state.mixHash(&pk);
                }
                for (pattern.pre_message_responder) |t| {
                    const pk: [DHLEN]u8 = switch (t) {
                        .e => if (initiator) self.re.? else self.e.?.public_key,
                        .s => if (initiator) self.rs.? else self.s.?.public_key,
                        else => unreachable,
                    };
                    self.symmetric_state.mixHash(&pk);
                }
            }

            /// §5.3's DH tokens with the role asymmetry made explicit:
            /// `es` is always DH(initiator ephemeral, responder static)
            /// and `se` always DH(initiator static, responder ephemeral),
            /// so which *local* key participates depends on `initiator`.
            /// Identical for writing and reading.
            fn mixDh(self: *HandshakeState, token: Token) error{DhFailed}!void {
                const local: *const KeyPair, const remote_pub: [DHLEN]u8 = switch (token) {
                    .ee => .{ &self.e.?, self.re.? },
                    .ss => .{ &self.s.?, self.rs.? },
                    .es => if (self.initiator)
                        .{ &self.e.?, self.rs.? }
                    else
                        .{ &self.s.?, self.re.? },
                    .se => if (self.initiator)
                        .{ &self.s.?, self.re.? }
                    else
                        .{ &self.e.?, self.rs.? },
                    else => unreachable,
                };
                var shared = DH.scalarmult(local.secret_key, remote_pub) catch
                    return error.DhFailed;
                self.symmetric_state.mixKey(&shared);
                std.crypto.secureZero(u8, &shared);
            }

            /// Wipe key material once the handshake has produced its
            /// transport states (the transcript hash `h` stays available
            /// for `getHandshakeHash`).
            fn wipe(self: *HandshakeState) void {
                if (self.e != null) std.crypto.secureZero(u8, &self.e.?.secret_key);
                if (has_kem) self.wipeE1();
                std.crypto.secureZero(u8, &self.symmetric_state.ck);
                self.symmetric_state.cipher_state.wipe();
            }

            fn wipeE1(self: *HandshakeState) void {
                if (self.e1 != null) {
                    std.crypto.secureZero(u8, std.mem.asBytes(&self.e1.?));
                    self.e1 = null;
                }
            }

            /// HFS §4 `ekem1` (sender): encapsulate to the peer's `e1` key
            /// with 32 bytes of `random` (FIPS 203's `m`), send the
            /// ciphertext with `EncryptAndHash`, then `MixKey` the KEM output.
            fn kemEncapBody(self: *HandshakeState, random: std.Random, out: []u8) WriteError!void {
                const pk = Kem.PublicKey.fromBytes(&self.re1.?) catch return error.DhFailed;
                var m: [Kem.encaps_seed_length]u8 = undefined;
                defer std.crypto.secureZero(u8, &m);
                random.bytes(&m);
                var es: Kem.EncapsulatedSecret = undefined;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&es));
                pk.encapsDeterministicInto(&m, &es);
                try self.symmetric_state.encryptAndHash(&es.ciphertext, out);
                self.symmetric_state.mixKey(&es.shared_secret);
            }

            /// HFS §4 `ekem1` (recipient): `DecryptAndHash` the ciphertext,
            /// decapsulate with this party's `e1` key, `MixKey` the output;
            /// the `e1` secret key is no longer needed and is wiped.
            fn kemDecapBody(self: *HandshakeState, in: []const u8) ReadError!void {
                var ct: [KEMCTLEN]u8 = undefined;
                try self.symmetric_state.decryptAndHash(in, &ct);
                var ss: [Kem.shared_length]u8 = undefined;
                defer std.crypto.secureZero(u8, &ss);
                self.e1.?.secret_key.decapsInto(&ct, &ss);
                self.symmetric_state.mixKey(&ss);
                self.wipeE1();
            }

            /// The FIPS 203 §7.2 check of a received `e1` key, so a bad key
            /// fails the message that carried it.
            fn kemCheckBody(pk_bytes: *const [KEMPUBLEN]u8) error{DhFailed}!void {
                _ = Kem.PublicKey.fromBytes(pk_bytes) catch return error.DhFailed;
            }

            /// The length of the next message with a `payload_len`-byte
            /// payload: each key is sent encrypted (tag included) once a key
            /// exists, which a DH, a `psk`, an `ekem1` or, in a PSK pattern,
            /// an `e` brings about.
            fn messageLen(self: *const HandshakeState, payload_len: usize) usize {
                var keyed = self.symmetric_state.cipher_state.hasKey();
                const tag: usize = TAGLEN;
                var n: usize = 0;
                for (self.pattern.message_patterns[self.message_index]) |token| switch (token) {
                    .e => {
                        n += DHLEN;
                        if (self.has_psk) keyed = true;
                    },
                    .s => n += DHLEN + if (keyed) tag else 0,
                    .ee, .es, .se, .ss, .psk => keyed = true,
                    .e1 => n += KEMPUBLEN + if (keyed) tag else 0,
                    .ekem1 => {
                        n += KEMCTLEN + if (keyed) tag else 0;
                        keyed = true;
                    },
                };
                return n + payload_len + if (keyed) tag else 0;
            }

            /// Abandon a handshake: zero the whole state, the ephemeral DH
            /// and KEM key pairs and the chaining key included. Call it after
            /// any `writeMessage`/`readMessage` error (the state is not
            /// usable afterwards, spec §5.3) or to drop an unfinished
            /// handshake; a completed one already wiped its key material.
            pub fn abort(self: *HandshakeState) void {
                std.crypto.secureZero(u8, std.mem.asBytes(self));
                self.* = .{};
            }

            /// §5.3 `WriteMessage(payload)`: processes the next message
            /// pattern's tokens — `e` generates (from `random`; 32 bytes
            /// per attempt) or reuses a pre-set ephemeral, appends it and
            /// mixes it into the transcript (also into the chaining key
            /// for PSK patterns); `s` appends the encrypted static key;
            /// `ee`/`es`/`se`/`ss` mix the corresponding DH output; `psk`
            /// mixes the next pre-shared key — then appends
            /// `EncryptAndHash(payload)`. Returns the message length and
            /// whether the final message pattern has just been processed; if
            /// so, `Split()`'s transport pair was written to `transport`
            /// (otherwise `transport` is untouched). `random` must be
            /// cryptographically secure in production (e.g.
            /// `std.Random.IoSource`); it is only drawn from when an `e`
            /// token fires with no pre-set ephemeral.
            ///
            /// Noise's 65535-byte message limit (rev 34 §3) is not checked here,
            /// in `readMessage` or in the cipher calls: the transport that
            /// frames the messages enforces it.
            pub fn writeMessage(
                self: *HandshakeState,
                random: std.Random,
                payload: []const u8,
                out: []u8,
                transport: *[2]CipherState,
            ) WriteError!Step {
                return burn.run(burns.hs, WriteError!Step, writeMessageBody, .{ self, random, payload, out, transport });
            }

            fn writeMessageBody(
                self: *HandshakeState,
                random: std.Random,
                payload: []const u8,
                out: []u8,
                transport: *[2]CipherState,
            ) WriteError!Step {
                if (self.message_index >= self.pattern.message_patterns.len)
                    return error.HandshakeComplete;
                // The whole message's size first, so `BufferTooSmall` leaves
                // the state untouched and a retry with a larger `out` is the
                // same message (review 2026-12-09: a token-by-token check
                // mixed `e` into `h` twice on a retry).
                if (out.len < self.messageLen(payload.len)) return error.BufferTooSmall;
                var w: usize = 0;
                for (self.pattern.message_patterns[self.message_index]) |token| {
                    switch (token) {
                        .e => {
                            if (self.e == null) {
                                var seed: [DH.seed_length]u8 = undefined;
                                defer std.crypto.secureZero(u8, &seed);
                                self.e = while (true) {
                                    random.bytes(&seed);
                                    break @as(anyerror!KeyPair, KeyPair.generateDeterministic(seed)) catch continue;
                                };
                            }
                            const pk = self.e.?.public_key;
                            if (out.len < w + DHLEN) return error.BufferTooSmall;
                            @memcpy(out[w..][0..DHLEN], &pk);
                            w += DHLEN;
                            self.symmetric_state.mixHash(&pk);
                            if (self.has_psk) self.symmetric_state.mixKey(&pk);
                        },
                        .s => {
                            const n = DHLEN + self.symmetric_state.cipher_state.overhead();
                            if (out.len < w + n) return error.BufferTooSmall;
                            try self.symmetric_state.encryptAndHash(
                                &self.s.?.public_key,
                                out[w..][0..n],
                            );
                            w += n;
                        },
                        .ee, .es, .se, .ss => try self.mixDh(token),
                        .psk => {
                            if (self.psk_index >= self.psks.len) return error.InvalidState;
                            self.symmetric_state.mixKeyAndHash(&self.psks[self.psk_index]);
                            self.psk_index += 1;
                        },
                        .e1 => if (has_kem) {
                            if (self.e1 == null) {
                                var seed: [Kem.seed_length]u8 = undefined;
                                defer std.crypto.secureZero(u8, &seed);
                                random.bytes(&seed);
                                self.e1 = @as(Kem.KeyPair, undefined);
                                Kem.KeyPair.generateDeterministicInto(&self.e1.?, &seed);
                            }
                            const n = KEMPUBLEN + self.symmetric_state.cipher_state.overhead();
                            if (out.len < w + n) return error.BufferTooSmall;
                            const pk = self.e1.?.public_key.toBytes();
                            try self.symmetric_state.encryptAndHash(&pk, out[w..][0..n]);
                            w += n;
                        } else unreachable,
                        .ekem1 => if (has_kem) {
                            const n = KEMCTLEN + self.symmetric_state.cipher_state.overhead();
                            if (out.len < w + n) return error.BufferTooSmall;
                            try burn.run(kem_burn, WriteError!void, kemEncapBody, .{ self, random, out[w..][0..n] });
                            w += n;
                        } else unreachable,
                    }
                }
                const n = payload.len + self.symmetric_state.cipher_state.overhead();
                if (out.len < w + n) return error.BufferTooSmall;
                try self.symmetric_state.encryptAndHash(payload, out[w..][0..n]);
                w += n;

                self.message_index += 1;
                if (self.message_index == self.pattern.message_patterns.len) {
                    self.symmetric_state.split(transport);
                    self.wipe();
                    return .{ .len = w, .complete = true };
                }
                return .{ .len = w, .complete = false };
            }

            /// §5.3 `ReadMessage(message)`: the mirror of `writeMessage` —
            /// consumes the next message pattern's tokens from `message`
            /// (`e`/`s` from the wire, DH/psk tokens from state) and
            /// decrypts the trailing payload into `out` (the whole
            /// `message` slice is one handshake message; the payload is
            /// whatever follows the tokens). Returns the payload length and
            /// whether the final message pattern has just been processed; if
            /// so, `Split()`'s transport pair was written to `transport`
            /// (otherwise `transport` is untouched). On any error the message must
            /// be discarded and the handshake aborted.
            pub fn readMessage(
                self: *HandshakeState,
                message: []const u8,
                out: []u8,
                transport: *[2]CipherState,
            ) ReadError!Step {
                return burn.run(burns.hs, ReadError!Step, readMessageBody, .{ self, message, out, transport });
            }

            fn readMessageBody(
                self: *HandshakeState,
                message: []const u8,
                out: []u8,
                transport: *[2]CipherState,
            ) ReadError!Step {
                if (self.message_index >= self.pattern.message_patterns.len)
                    return error.HandshakeComplete;
                var r: usize = 0;
                for (self.pattern.message_patterns[self.message_index]) |token| {
                    switch (token) {
                        .e => {
                            if (message.len < r + DHLEN) return error.MessageTooShort;
                            const pk: [DHLEN]u8 = message[r..][0..DHLEN].*;
                            r += DHLEN;
                            self.re = pk;
                            self.symmetric_state.mixHash(&pk);
                            if (self.has_psk) self.symmetric_state.mixKey(&pk);
                        },
                        .s => {
                            const n = DHLEN + self.symmetric_state.cipher_state.overhead();
                            if (message.len < r + n) return error.MessageTooShort;
                            var pk: [DHLEN]u8 = undefined;
                            try self.symmetric_state.decryptAndHash(message[r..][0..n], &pk);
                            r += n;
                            self.rs = pk;
                        },
                        .ee, .es, .se, .ss => try self.mixDh(token),
                        .psk => {
                            if (self.psk_index >= self.psks.len) return error.InvalidState;
                            self.symmetric_state.mixKeyAndHash(&self.psks[self.psk_index]);
                            self.psk_index += 1;
                        },
                        .e1 => if (has_kem) {
                            const n = KEMPUBLEN + self.symmetric_state.cipher_state.overhead();
                            if (message.len < r + n) return error.MessageTooShort;
                            var pk: [KEMPUBLEN]u8 = undefined;
                            try self.symmetric_state.decryptAndHash(message[r..][0..n], &pk);
                            r += n;
                            try burn.run(kem_burn, error{DhFailed}!void, kemCheckBody, .{&pk});
                            self.re1 = pk;
                        } else unreachable,
                        .ekem1 => if (has_kem) {
                            const n = KEMCTLEN + self.symmetric_state.cipher_state.overhead();
                            if (message.len < r + n) return error.MessageTooShort;
                            try burn.run(kem_burn, ReadError!void, kemDecapBody, .{ self, message[r..][0..n] });
                            r += n;
                        } else unreachable,
                    }
                }
                const rest = message[r..];
                if (rest.len < self.symmetric_state.cipher_state.overhead())
                    return error.MessageTooShort;
                const payload_len = rest.len - self.symmetric_state.cipher_state.overhead();
                if (out.len < payload_len) return error.BufferTooSmall;
                try self.symmetric_state.decryptAndHash(rest, out[0..payload_len]);

                self.message_index += 1;
                if (self.message_index == self.pattern.message_patterns.len) {
                    self.symmetric_state.split(transport);
                    self.wipe();
                    return .{ .len = payload_len, .complete = true };
                }
                return .{ .len = payload_len, .complete = false };
            }
        };
    };
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

/// The default binding: the `chachapoly` sibling's AEAD. Several tests below
/// recompute their expectation with `std.crypto.aead.chacha_poly.
/// ChaCha20Poly1305` directly, which makes them differential — the suite runs
/// `chachapoly`, the oracle is std, and the bytes must match.
const TestSuite = Suite(
    std.crypto.dh.X25519,
    chachapoly.ChaCha20Poly1305,
    std.crypto.hash.sha2.Sha256,
);

/// Both byte-exact ChaCha20-Poly1305 implementations. Every official-vector
/// KAT below is run under BOTH: the vectors are the wire format, so a suite
/// bound with `chachapoly` and one bound with std must produce identical
/// bytes at every step. Ordered `chachapoly` first so the default is the one
/// a failure names first.
const chacha_aeads = [_]type{
    chachapoly.ChaCha20Poly1305,
    std.crypto.aead.chacha_poly.ChaCha20Poly1305,
};

test "Suite(X25519, ChaCha20Poly1305, SHA256): DHLEN/HASHLEN + zero-value defaults" {
    const S = TestSuite;
    try testing.expectEqual(@as(usize, 32), S.DHLEN);
    try testing.expectEqual(@as(usize, 32), S.HASHLEN);

    const cs: S.CipherState = .{};
    try testing.expectEqual(@as(u64, 0), cs.n);
    try testing.expectEqual(@as([32]u8, @splat(0)), cs.k);
    try testing.expectEqual(false, cs.hasKey());

    const ss: S.SymmetricState = .{};
    try testing.expectEqual(@as([32]u8, @splat(0)), ss.ck);
    try testing.expectEqual(@as([32]u8, @splat(0)), ss.h);

    const hs: S.HandshakeState = .{};
    try testing.expectEqual(false, hs.initiator);
    try testing.expectEqual(@as(usize, 0), hs.message_index);
    try testing.expectEqual(@as(usize, 0), hs.psks.len);
    try testing.expectEqual(@as(?S.KeyPair, null), hs.s);
}

test "Suite: HASHLEN tracks the bound Hash, not a fixed constant" {
    const S256 = Suite(std.crypto.dh.X25519, std.crypto.aead.chacha_poly.ChaCha20Poly1305, std.crypto.hash.sha2.Sha256);
    const S512 = Suite(std.crypto.dh.X25519, std.crypto.aead.chacha_poly.ChaCha20Poly1305, std.crypto.hash.sha2.Sha512);
    const SBlake2s = Suite(std.crypto.dh.X25519, std.crypto.aead.chacha_poly.ChaCha20Poly1305, std.crypto.hash.blake2.Blake2s256);
    const SBlake2b = Suite(std.crypto.dh.X25519, std.crypto.aead.chacha_poly.ChaCha20Poly1305, std.crypto.hash.blake2.Blake2b512);
    try testing.expectEqual(@as(usize, 32), S256.HASHLEN);
    try testing.expectEqual(@as(usize, 64), S512.HASHLEN);
    try testing.expectEqual(@as(usize, 32), SBlake2s.HASHLEN);
    try testing.expectEqual(@as(usize, 64), SBlake2b.HASHLEN);
}

test "Suite: alternate AEAD (Aes256Gcm) reserved and selectable" {
    const S = Suite(std.crypto.dh.X25519, aesgcm.Aes256Gcm, std.crypto.hash.sha2.Sha256);
    try testing.expectEqual(aesgcm.Aes256Gcm, S.AeadCipher);
    const cs: S.CipherState = .{};
    try testing.expectEqual(@as(u64, 0), cs.n);
}

test "Suite: std's Aes256Gcm is still identified (same name, same stack bound as aesgcm's)" {
    const Std = std.crypto.aead.aes_gcm.Aes256Gcm;
    const S = Suite(std.crypto.dh.X25519, Std, std.crypto.hash.sha2.Sha256);
    try testing.expectEqual(Std, S.AeadCipher);
    try testing.expectEqualStrings(cipherName(aesgcm.Aes256Gcm), cipherName(Std));
    try testing.expectEqual(stack_bytes.cipher(aesgcm.Aes256Gcm), stack_bytes.cipher(Std));
}

test "Suite: HandshakeState defaults to the NN pattern until initialize() is called" {
    const S = Suite(std.crypto.dh.X25519, std.crypto.aead.chacha_poly.ChaCha20Poly1305, std.crypto.hash.sha2.Sha256);
    const hs: S.HandshakeState = .{};
    try testing.expectEqualStrings("NN", hs.pattern.name);
}

// ── CipherState unit tests ───────────────────────────────────────────────

test "CipherState: no key = identity passthrough, n untouched" {
    var cs: TestSuite.CipherState = .{};
    var out: [5]u8 = undefined;
    try cs.encryptWithAd("ad", "hello", &out);
    try testing.expectEqualStrings("hello", &out);
    try testing.expectEqual(@as(u64, 0), cs.n);
    try cs.decryptWithAd("ad", "hello", &out);
    try testing.expectEqualStrings("hello", &out);
    try testing.expectEqual(@as(u64, 0), cs.n);
}

test "CipherState: nonce = 4 zero bytes || LE64(n) for ChaChaPoly; n increments" {
    const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
    const key = @as([32]u8, @splat(0xab));
    var cs: TestSuite.CipherState = .{};
    cs.initializeKey(&key);
    cs.setNonce(7);

    var got: [9 + 16]u8 = undefined;
    try cs.encryptWithAd("assoc", "plaintext", &got);
    try testing.expectEqual(@as(u64, 8), cs.n);

    var npub = @as([12]u8, @splat(0));
    std.mem.writeInt(u64, npub[4..12], 7, .little);
    var want: [9 + 16]u8 = undefined;
    Aead.encrypt(want[0..9], want[9..25], "plaintext", "assoc", npub, key);
    try testing.expectEqualSlices(u8, &want, &got);

    var back: [9]u8 = undefined;
    cs.setNonce(7);
    try cs.decryptWithAd("assoc", &got, &back);
    try testing.expectEqualStrings("plaintext", &back);
    try testing.expectEqual(@as(u64, 8), cs.n);
}

test "CipherState: auth failure leaves n unchanged; nonce 2^64-1 exhausts" {
    var cs: TestSuite.CipherState = .{};
    cs.initializeKey(&(@as([32]u8, @splat(1))));
    var ct: [3 + 16]u8 = undefined;
    try cs.encryptWithAd("", "abc", &ct);
    ct[0] ^= 1;
    var pt: [3]u8 = undefined;
    cs.setNonce(0);
    try testing.expectError(error.DecryptionFailed, cs.decryptWithAd("", &ct, &pt));
    try testing.expectEqual(@as(u64, 0), cs.n);
    try testing.expectError(error.DecryptionFailed, cs.decryptWithAd("", ct[0..8], &pt));

    cs.setNonce(std.math.maxInt(u64));
    try testing.expectError(error.NonceExhausted, cs.encryptWithAd("", "abc", &ct));
    try testing.expectError(error.NonceExhausted, cs.decryptWithAd("", &ct, &pt));
}

test "CipherState: rekey matches spec formula and keeps both directions in sync" {
    const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
    const key = @as([32]u8, @splat(0x42));
    var a: TestSuite.CipherState = .{};
    var b: TestSuite.CipherState = .{};
    a.initializeKey(&key);
    b.initializeKey(&key);

    a.rekey();
    // Spec §4.2: REKEY(k) = ENCRYPT(k, 2^64-1, zerolen, zeros[32])[0..32].
    var npub = @as([12]u8, @splat(0));
    std.mem.writeInt(u64, npub[4..12], std.math.maxInt(u64), .little);
    var want: [48]u8 = undefined;
    Aead.encrypt(want[0..32], want[32..48], &(@as([32]u8, @splat(0))), "", npub, key);
    try testing.expectEqualSlices(u8, want[0..32], &a.k);
    try testing.expect(!std.mem.eql(u8, &a.k, &key));

    b.rekey();
    var ct: [4 + 16]u8 = undefined;
    var pt: [4]u8 = undefined;
    try a.encryptWithAd("", "ping", &ct);
    try b.decryptWithAd("", &ct, &pt);
    try testing.expectEqualStrings("ping", &pt);
}

// ── SymmetricState unit tests ────────────────────────────────────────────

test "SymmetricState: initializeSymmetric pads short names, hashes long ones" {
    var ss: TestSuite.SymmetricState = .{};
    const name = "Noise_XX_25519_ChaChaPoly_SHA256"; // exactly 32 bytes
    ss.initializeSymmetric(name);
    try testing.expectEqualSlices(u8, name, &ss.h);
    try testing.expectEqual(ss.h, ss.ck);
    try testing.expect(!ss.cipher_state.hasKey());

    const long = "Noise_XXfallback_25519_ChaChaPoly_SHA256"; // 40 bytes > HASHLEN
    ss.initializeSymmetric(long);
    var want: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(long, &want, .{});
    try testing.expectEqual(want, ss.h);

    const short = "Noise_NN_25519";
    ss.initializeSymmetric(short);
    try testing.expectEqualSlices(u8, short, ss.h[0..short.len]);
    try testing.expectEqualSlices(u8, &(@as([32 - short.len]u8, @splat(0))), ss.h[short.len..]);
}

test "SymmetricState: Noise HKDF == RFC 5869 HKDF with empty info (mixKey/mixKeyAndHash/split)" {
    // Noise's HMAC chain (temp = HMAC(ck, ikm); o1 = HMAC(temp, 0x01);
    // o2 = HMAC(temp, o1||0x02); o3 = HMAC(temp, o2||0x03)) is exactly
    // HKDF-Extract(salt=ck, ikm) + HKDF-Expand(prk, info="", 96) — use
    // std's independent implementation as the oracle.
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    const ck = @as([32]u8, @splat(0x11));
    const ikm = @as([32]u8, @splat(0x22));
    const prk = Hkdf.extract(&ck, &ikm);
    var okm: [96]u8 = undefined;
    Hkdf.expand(&okm, "", prk);

    var ss: TestSuite.SymmetricState = .{};
    ss.ck = ck;
    ss.mixKey(&ikm);
    try testing.expectEqualSlices(u8, okm[0..32], &ss.ck);
    try testing.expectEqualSlices(u8, okm[32..64], &ss.cipher_state.k);
    try testing.expectEqual(@as(u64, 0), ss.cipher_state.n);
    try testing.expect(ss.cipher_state.hasKey());

    ss = .{};
    ss.ck = ck;
    const h_before = ss.h;
    ss.mixKeyAndHash(&ikm);
    try testing.expectEqualSlices(u8, okm[0..32], &ss.ck);
    try testing.expectEqualSlices(u8, okm[64..96], &ss.cipher_state.k);
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(&h_before);
    hasher.update(okm[32..64]);
    var want_h: [32]u8 = undefined;
    hasher.final(&want_h);
    try testing.expectEqual(want_h, ss.h);

    ss = .{};
    ss.ck = ck;
    const prk2 = Hkdf.extract(&ck, "");
    var okm2: [64]u8 = undefined;
    Hkdf.expand(&okm2, "", prk2);
    var pair: [2]TestSuite.CipherState = undefined;
    ss.split(&pair);
    try testing.expectEqualSlices(u8, okm2[0..32], &pair[0].k);
    try testing.expectEqualSlices(u8, okm2[32..64], &pair[1].k);
    try testing.expectEqual(@as(u64, 0), pair[0].n);
    try testing.expectEqual(@as(u64, 0), pair[1].n);
}

test "SymmetricState: encryptAndHash/decryptAndHash roundtrip and transcript advance" {
    var a: TestSuite.SymmetricState = .{};
    var b: TestSuite.SymmetricState = .{};
    a.initializeSymmetric("Noise_NN_25519_ChaChaPoly_SHA256");
    b.initializeSymmetric("Noise_NN_25519_ChaChaPoly_SHA256");

    // Keyless phase: ciphertext == plaintext, but h still advances.
    var out0: [5]u8 = undefined;
    try a.encryptAndHash("hello", &out0);
    try testing.expectEqualStrings("hello", &out0);
    var pt0: [5]u8 = undefined;
    try b.decryptAndHash(&out0, &pt0);
    try testing.expectEqual(a.h, b.h);

    const ikm = @as([32]u8, @splat(0x77));
    a.mixKey(&ikm);
    b.mixKey(&ikm);
    var out1: [5 + 16]u8 = undefined;
    try a.encryptAndHash("world", &out1);
    var pt1: [5]u8 = undefined;
    try b.decryptAndHash(&out1, &pt1);
    try testing.expectEqualStrings("world", &pt1);
    try testing.expectEqual(a.h, b.h);
    try testing.expectEqual(a.getHandshakeHash(), a.h);

    // Tampered ciphertext: DecryptionFailed and h does not advance.
    var out2: [3 + 16]u8 = undefined;
    try a.encryptAndHash("abc", &out2);
    out2[1] ^= 0x80;
    const h_before = b.h;
    var pt2: [3]u8 = undefined;
    try testing.expectError(error.DecryptionFailed, b.decryptAndHash(&out2, &pt2));
    try testing.expectEqual(h_before, b.h);
}

// ── HandshakeState: official KAT vectors ─────────────────────────────────
//
// Source: the official Noise test vectors from rweather/noise-c,
// `tests/vector/noise-c-basic.txt` (cacophony JSON vector format). Each
// vector fixes the prologue, both parties' static/ephemeral private keys
// and lists every handshake + transport message byte-exactly. The fixed
// ephemerals are injected through `initialize`'s `e` parameter (the spec's
// own testing hook); `no_random` panics if `writeMessage` ever tries to
// draw randomness during a KAT.

fn hx(comptime s: []const u8) *const [s.len / 2]u8 {
    comptime {
        @setEvalBranchQuota(1 << 20);
        var out: [s.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, s) catch unreachable;
        const frozen = out;
        return &frozen;
    }
}

fn noRandomFill(_: *anyopaque, _: []u8) void {
    @panic("KAT handshake must not draw randomness (ephemeral injected)");
}
const no_random = std.Random{ .ptr = undefined, .fillFn = noRandomFill };

const KatMsg = struct { payload: []const u8, ciphertext: []const u8 };

const Kat = struct {
    pattern: patterns.HandshakePattern,
    prologue: []const u8,
    init_static: ?[]const u8 = null,
    init_ephemeral: []const u8,
    init_remote_static: ?[]const u8 = null,
    resp_static: ?[]const u8 = null,
    resp_ephemeral: []const u8,
    msgs: []const KatMsg,
    handshake_hash: []const u8,
};

fn katKeyPair(comptime S: type, priv: ?[]const u8) ?S.KeyPair {
    const p = priv orelse return null;
    return @as(anyerror!S.KeyPair, S.KeyPair.generateDeterministic(p[0..32].*)) catch unreachable;
}

fn katPub(comptime S: type, pubkey: ?[]const u8) ?[S.DHLEN]u8 {
    const p = pubkey orelse return null;
    return p[0..S.DHLEN].*;
}

/// Run one official ChaChaPoly vector under BOTH byte-exact ChaCha20-Poly1305
/// implementations (`chachapoly` sibling and std). The vectors ARE the wire
/// format, so this is the differential that keeps the AEAD swap inert: if the
/// two disagree anywhere — ciphertext, tag, or the final handshake hash — one
/// of the two runs goes red against the SAME published bytes.
fn runKatBothChaChaAeads(comptime Hash: type, comptime v: Kat) !void {
    inline for (chacha_aeads) |Aead| {
        try runKat(Suite(std.crypto.dh.X25519, Aead, Hash), v);
    }
}

fn runKat(comptime S: type, comptime v: Kat) !void {
    var ini: S.HandshakeState = .{};
    var rsp: S.HandshakeState = .{};
    const init_s = katKeyPair(S, v.init_static);
    const init_e = katKeyPair(S, v.init_ephemeral);
    const resp_s = katKeyPair(S, v.resp_static);
    const resp_e = katKeyPair(S, v.resp_ephemeral);
    ini.initialize(
        v.pattern,
        true,
        v.prologue,
        &.{
            .s = if (init_s) |*k| k else null,
            .e = if (init_e) |*k| k else null,
            .rs = katPub(S, v.init_remote_static),
        },
    );
    rsp.initialize(
        v.pattern,
        false,
        v.prologue,
        &.{
            .s = if (resp_s) |*k| k else null,
            .e = if (resp_e) |*k| k else null,
        },
    );

    const n_hs = v.pattern.message_patterns.len;
    var t_ini: [2]S.CipherState = undefined;
    var t_rsp: [2]S.CipherState = undefined;

    for (v.msgs, 0..) |m, i| {
        // Even message index = initiator sends (handshake and transport
        // alike — the cacophony vector convention).
        const from_initiator = (i % 2 == 0);
        if (i < n_hs) {
            const writer = if (from_initiator) &ini else &rsp;
            const reader = if (from_initiator) &rsp else &ini;
            var wire: [512]u8 = undefined;
            var plain: [512]u8 = undefined;
            var wt: [2]S.CipherState = undefined;
            var rt: [2]S.CipherState = undefined;
            const wr = try writer.writeMessage(no_random, m.payload, &wire, &wt);
            try testing.expectEqualSlices(u8, m.ciphertext, wire[0..wr.len]);
            const rr = try reader.readMessage(m.ciphertext, &plain, &rt);
            try testing.expectEqualSlices(u8, m.payload, plain[0..rr.len]);
            if (i == n_hs - 1) {
                if (!wr.complete or !rr.complete) return error.TestExpectedTransport;
                try testing.expectEqualSlices(u8, &wt[0].k, &rt[0].k);
                try testing.expectEqualSlices(u8, &wt[1].k, &rt[1].k);
                t_ini = if (from_initiator) wt else rt;
                t_rsp = if (from_initiator) rt else wt;
            } else {
                try testing.expect(!wr.complete and !rr.complete);
            }
        } else {
            // Transport phase: [0] carries initiator→responder.
            const send_cs = if (from_initiator) &t_ini[0] else &t_rsp[1];
            const recv_cs = if (from_initiator) &t_rsp[0] else &t_ini[1];
            var wire: [512]u8 = undefined;
            var plain: [512]u8 = undefined;
            try send_cs.encryptWithAd("", m.payload, wire[0..m.ciphertext.len]);
            try testing.expectEqualSlices(u8, m.ciphertext, wire[0..m.ciphertext.len]);
            try recv_cs.decryptWithAd("", m.ciphertext, plain[0..m.payload.len]);
            try testing.expectEqualSlices(u8, m.payload, plain[0..m.payload.len]);
        }
    }

    try testing.expectEqualSlices(
        u8,
        v.handshake_hash,
        &ini.symmetric_state.getHandshakeHash(),
    );
    try testing.expectEqualSlices(
        u8,
        v.handshake_hash,
        &rsp.symmetric_state.getHandshakeHash(),
    );
}

// Shared fixtures across the noise-c basic vectors.
const kat_prologue = hx("50726f6c6f677565313233"); // "Prologue123"
const kat_init_static = hx("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1");
const kat_init_ephemeral = hx("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a");
const kat_resp_static = hx("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893");
const kat_resp_ephemeral = hx("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b");
const kat_resp_static_pub = hx("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62");
const kat_p0 = hx("4c756477696720766f6e204d69736573"); // "Ludwig von Mises"
const kat_p1 = hx("4d757272617920526f746862617264"); // "Murray Rothbard"
const kat_p2 = hx("462e20412e20486179656b"); // "F. A. Hayek"
const kat_p3 = hx("4361726c204d656e676572"); // "Carl Menger"
const kat_p4 = hx("4a65616e2d426170746973746520536179"); // "Jean-Baptiste Say"
const kat_p5 = hx("457567656e2042f6686d20766f6e2042617765726b"); // "Eugen Böhm von Bawerk"

test "KAT: Noise_NN_25519_ChaChaPoly_SHA256 (official noise-c vector)" {
    try runKatBothChaChaAeads(std.crypto.hash.sha2.Sha256, .{
        .pattern = patterns.NN,
        .prologue = kat_prologue,
        .init_ephemeral = kat_init_ephemeral,
        .resp_ephemeral = kat_resp_ephemeral,
        .msgs = &.{
            .{ .payload = kat_p0, .ciphertext = hx("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573") },
            .{ .payload = kat_p1, .ciphertext = hx("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843a0ff96bdf86b579ef7dbf94e812a7481d8f4c68907c4aa441057a30cebc1b0") },
            .{ .payload = kat_p2, .ciphertext = hx("eb1a3e3d80c1792b1bb9cb0e1382f8d8322bfb1ca7c4c8517bb686") },
            .{ .payload = kat_p3, .ciphertext = hx("c781b198d2a974eb1da2c7d518c000cf6396de87ca540963c03713") },
            .{ .payload = kat_p4, .ciphertext = hx("c77048eb6919fdfe8fe45842bfc5b8d1ff50d1e20c717453ccdfe6176d805b996d") },
            .{ .payload = kat_p5, .ciphertext = hx("61834d7069dcfb7a1adf8d5ac910f83fa04c73a67789895c6f5f995c5db2ce88e49b124178") },
        },
        .handshake_hash = hx("ac2ae5a7e8ea36ee502bf8647fda092657082519fdae56dd8014684cfca9fe96"),
    });
}

test "KAT: Noise_NK_25519_ChaChaPoly_SHA256 (official noise-c vector)" {
    try runKatBothChaChaAeads(std.crypto.hash.sha2.Sha256, .{
        .pattern = patterns.NK,
        .prologue = kat_prologue,
        .init_ephemeral = kat_init_ephemeral,
        .init_remote_static = kat_resp_static_pub,
        .resp_static = kat_resp_static,
        .resp_ephemeral = kat_resp_ephemeral,
        .msgs = &.{
            .{ .payload = kat_p0, .ciphertext = hx("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79448134d00711fdb390a0d178fa008f6d47f49a76e297aa164052a3d842aa8ff7d8") },
            .{ .payload = kat_p1, .ciphertext = hx("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088438ea16e3701bc0d77744f117bee22451628b075da65d4114bd343e2d93006c4") },
            .{ .payload = kat_p2, .ciphertext = hx("a62de29ce27cb80245d440d986ed816c156e9d757d7008df2198b0") },
            .{ .payload = kat_p3, .ciphertext = hx("174a35f11c689f4530d7208618e0564ae12f2f50ba8eb4df5382ff") },
            .{ .payload = kat_p4, .ciphertext = hx("337e475ebb8eae60f91974c4e455a5af38d1d8628d1803b160d60442874b0a1777") },
            .{ .payload = kat_p5, .ciphertext = hx("047e80e060b7bb08b53c5a23dfe9920cae135b9d1dc6302fc475003062723700366346ac9d") },
        },
        .handshake_hash = hx("d5c4ce9ffe8bcd940aa50f842a5d4d90d3f7163f4b3916deb87a5d747712d718"),
    });
}

test "KAT: Noise_XX_25519_ChaChaPoly_SHA256 (official noise-c vector; covers es+se both roles)" {
    try runKatBothChaChaAeads(std.crypto.hash.sha2.Sha256, .{
        .pattern = patterns.XX,
        .prologue = kat_prologue,
        .init_static = kat_init_static,
        .init_ephemeral = kat_init_ephemeral,
        .resp_static = kat_resp_static,
        .resp_ephemeral = kat_resp_ephemeral,
        .msgs = &.{
            .{ .payload = kat_p0, .ciphertext = hx("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573") },
            .{ .payload = kat_p1, .ciphertext = hx("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f14480884381cbad1f276e038c48378ffce2b65285e08d6b68aaa3629a5a8639392490e5b94a6d8798832d5372f220f161d9c2df035528f8982ffe09be9b5c412f8a0db5d21351f20af1370d0bf8ef1a8c59a30e") },
            .{ .payload = kat_p2, .ciphertext = hx("c7195ffacac1307ff99046f219750fc47693e23c3cb08b89c2af808b444850a8589981dfbd651e6ff4724a781cc2aa6158c9fea0d4ec82a286427484c5b8c8123a7a6002b1de9f9775fc97") },
            .{ .payload = kat_p3, .ciphertext = hx("96763ed773f8e47bb3712f0e29b3060ffc956ffc146cee53d5e1df") },
            .{ .payload = kat_p4, .ciphertext = hx("3e40f15f6f3a46ae446b253bf8b1d9ffb6ed9b174d272328ff91a7e2e5c79c07f5") },
            .{ .payload = kat_p5, .ciphertext = hx("eb3f3515110702e047a6c9da4478b6ead94873c11c0f2d710ddb3f09fce024b3a58502ae3f") },
        },
        .handshake_hash = hx("852a28d2146785c54bd8334f4e460c80d7fe4fd0cc5bc0abef2a24a3c4d44d5f"),
    });
}

test "KAT: Noise_IK_25519_ChaChaPoly_SHA256 (official noise-c vector; covers es+ss+se)" {
    try runKatBothChaChaAeads(std.crypto.hash.sha2.Sha256, .{
        .pattern = patterns.IK,
        .prologue = kat_prologue,
        .init_static = kat_init_static,
        .init_ephemeral = kat_init_ephemeral,
        .init_remote_static = kat_resp_static_pub,
        .resp_static = kat_resp_static,
        .resp_ephemeral = kat_resp_ephemeral,
        .msgs = &.{
            .{ .payload = kat_p0, .ciphertext = hx("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944718da798efbcd91528520204f904b9bd6c7413dccdc214d951e15253e39987f1508bfd10ad143e921328082a3c3b9e50c289f0294b29960a72f48e0b7bba2e89f20d17ed0e4dcf718749c95a941a620e") },
            .{ .payload = kat_p1, .ciphertext = hx("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088435361e70b2ed446e6c9ec387d1d6b3b3380e00f0055bd7b310e12947fbab8e7") },
            .{ .payload = kat_p2, .ciphertext = hx("050e9f3c8fac16b68dbce8f8c4bfbf6617c897f9ada4aa29aa19c8") },
            .{ .payload = kat_p3, .ciphertext = hx("344233a6cabb7141d80f3da2fedc311d9646bbb0f505afe403a667") },
            .{ .payload = kat_p4, .ciphertext = hx("62cdeeb172ad7ade7aa7d9e069da5790f12331bfa00177787a1d0810c67dc3b2b4") },
            .{ .payload = kat_p5, .ciphertext = hx("029bead1b40992327044d409d9a1f3ad8f36c3c452775d557e18bbeb2e8dfcead32d514024") },
        },
        .handshake_hash = hx("3d8748e8f966293aeab5cd9a2e42ad0e8d0ebd83fa78957c4664bc6718613eeb"),
    });
}

test "KAT: Noise_XX_25519_ChaChaPoly_BLAKE2s (official noise-c vector; second hash)" {
    try runKatBothChaChaAeads(std.crypto.hash.blake2.Blake2s256, .{
        .pattern = patterns.XX,
        .prologue = kat_prologue,
        .init_static = kat_init_static,
        .init_ephemeral = kat_init_ephemeral,
        .resp_static = kat_resp_static,
        .resp_ephemeral = kat_resp_ephemeral,
        .msgs = &.{
            .{ .payload = kat_p0, .ciphertext = hx("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573") },
            .{ .payload = kat_p1, .ciphertext = hx("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f1448088437c365eb362a1c991b0557fe8a7fb187d99346765d93ec63db6c1b01504ebeec5a11745edbea05ef4097ca82afe861d8aa196a6cead1e11b2bb13e336fa13614136f53e3d34be699da5983876f700ff") },
            .{ .payload = kat_p2, .ciphertext = hx("46c3307de83b014258717d97781c1f50936d8b7d50c0722a1739654d10392d4176a11f5a0f70968037b0e0bedf68d18d802efa4220cff733e7b566970e749fef06ea55e598cdb819d0a33e") },
            .{ .payload = kat_p3, .ciphertext = hx("d5e83adfaac5dc324a68f1862df54549e56d209fba707205f328b2") },
            .{ .payload = kat_p4, .ciphertext = hx("d102c9029b1f55c788f561ba7737afbccef9c9f1bf2f238167fd40ba9c1c134867") },
            .{ .payload = kat_p5, .ciphertext = hx("cb1ce80960382c6d5d5e740ffb724d1432f0310b200fb6f8424120f506092744baa415e155") },
        },
        .handshake_hash = hx("ff2542ab6833ab2243a6a19599fde5e2b2ac5a6dc4f34a9be3046233fd790d41"),
    });
}

test "KAT: Noise_IK_25519_ChaChaPoly_SHA512 (official noise-c vector; HASHLEN=64 truncation)" {
    try runKatBothChaChaAeads(std.crypto.hash.sha2.Sha512, .{
        .pattern = patterns.IK,
        .prologue = kat_prologue,
        .init_static = kat_init_static,
        .init_ephemeral = kat_init_ephemeral,
        .init_remote_static = kat_resp_static_pub,
        .resp_static = kat_resp_static,
        .resp_ephemeral = kat_resp_ephemeral,
        .msgs = &.{
            .{ .payload = kat_p0, .ciphertext = hx("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79447a2281c0f1aee0c48c41333a1abbb349ee4bf12e09f8c4fd66635aabbb7dad345826d359e4bd6ebee659f5c6cb3d2d4ed12f7c7ffc9fe5513818d9cf9b8778d1502f90649c42ab4a1e3df7199a3d6a13") },
            .{ .payload = kat_p1, .ciphertext = hx("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843f58050451a0edd2a40bb8b0f6b51ea63e1f1f429f1afd583e5d6e53f44da1e") },
            .{ .payload = kat_p2, .ciphertext = hx("cae0b6af5460d026e80e22c27572a92048176872538f91a056a8df") },
            .{ .payload = kat_p3, .ciphertext = hx("ab1440d2b5892c638a11a7fa6412beaea5cee62342147f02d75a68") },
            .{ .payload = kat_p4, .ciphertext = hx("0263ed778a193155c9947202e0b9d35eb46581a902449d091e1b6575a9a59fbeff") },
            .{ .payload = kat_p5, .ciphertext = hx("95aedd9192351379cb063c8d5827d5529c7f2c8929552dd64c57029734737ea2a405255dcf") },
        },
        .handshake_hash = hx("48d8b650f042c4767cf1f3c26b22ccdd4bc8cff341166603109954eab8a9bd20915d284b6b618a325e93a8e949a23f4b62ba3094aad0b640c14cbd4f14ccd1e1"),
    });
}

// ── HandshakeState: self-consistency with generated ephemerals ──────────

fn selfConsistency(
    comptime pat: patterns.HandshakePattern,
    comptime init_has_s: bool,
    comptime resp_has_s: bool,
    comptime init_knows_rs: bool,
    random: std.Random,
) !void {
    const S = TestSuite;
    var seed: [32]u8 = undefined;

    random.bytes(&seed);
    const init_s = try @as(anyerror!S.KeyPair, S.KeyPair.generateDeterministic(seed));
    random.bytes(&seed);
    const resp_s = try @as(anyerror!S.KeyPair, S.KeyPair.generateDeterministic(seed));

    var ini: S.HandshakeState = .{};
    var rsp: S.HandshakeState = .{};
    ini.initialize(
        pat,
        true,
        "prologue",
        &.{
            .s = if (init_has_s) &init_s else null,
            .rs = if (init_knows_rs) resp_s.public_key else null,
        },
    );
    rsp.initialize(
        pat,
        false,
        "prologue",
        &.{ .s = if (resp_has_s) &resp_s else null },
    );

    var transport: [2]S.CipherState = undefined;
    inline for (0..pat.message_patterns.len) |i| {
        const writer = if (i % 2 == 0) &ini else &rsp;
        const reader = if (i % 2 == 0) &rsp else &ini;
        var wire: [512]u8 = undefined;
        var plain: [64]u8 = undefined;
        const payload = "handshake payload";
        var wt: [2]S.CipherState = undefined;
        var rt: [2]S.CipherState = undefined;
        const wr = try writer.writeMessage(random, payload, &wire, &wt);
        const rr = try reader.readMessage(wire[0..wr.len], &plain, &rt);
        try testing.expectEqualSlices(u8, payload, plain[0..rr.len]);
        if (i == pat.message_patterns.len - 1) {
            if (!wr.complete or !rr.complete) return error.TestExpectedTransport;
            try testing.expectEqualSlices(u8, &wt[0].k, &rt[0].k);
            try testing.expectEqualSlices(u8, &wt[1].k, &rt[1].k);
            transport = wt;
        }
    }
    try testing.expectEqual(
        ini.symmetric_state.getHandshakeHash(),
        rsp.symmetric_state.getHandshakeHash(),
    );

    // Transport both ways off the split pair (each side owns a copy; the
    // keys are identical, so one pair suffices for the roundtrip check).
    var pair = transport;
    var wire: [64 + 16]u8 = undefined;
    var plain: [64]u8 = undefined;
    try pair[0].encryptWithAd("", "initiator->responder", wire[0..36]);
    pair[0].setNonce(0);
    try pair[0].decryptWithAd("", wire[0..36], plain[0..20]);
    try testing.expectEqualStrings("initiator->responder", plain[0..20]);
    try pair[1].encryptWithAd("", "responder->initiator", wire[0..36]);
    pair[1].setNonce(0);
    try pair[1].decryptWithAd("", wire[0..36], plain[0..20]);
    try testing.expectEqualStrings("responder->initiator", plain[0..20]);
}

test "self-consistency: NN/NK/XX/IK full handshakes with generated ephemerals" {
    var prng = std.Random.DefaultPrng.init(0x6e6f697365);
    const random = prng.random();
    try selfConsistency(patterns.NN, false, false, false, random);
    try selfConsistency(patterns.NK, false, true, true, random);
    try selfConsistency(patterns.XX, true, true, false, random);
    try selfConsistency(patterns.IK, true, true, true, random);
}

test "self-consistency: tampered handshake message fails authentication" {
    const S = TestSuite;
    var prng = std.Random.DefaultPrng.init(0xbadc0de);
    const random = prng.random();

    var ini: S.HandshakeState = .{};
    var rsp: S.HandshakeState = .{};
    ini.initialize(patterns.NN, true, "", &.{});
    rsp.initialize(patterns.NN, false, "", &.{});

    var m0: [64]u8 = undefined;
    var m1: [64]u8 = undefined;
    var plain: [64]u8 = undefined;
    var tp: [2]S.CipherState = undefined;
    const w0 = try ini.writeMessage(random, "", &m0, &tp);
    _ = try rsp.readMessage(m0[0..w0.len], &plain, &tp);
    const w1 = try rsp.writeMessage(random, "hello", &m1, &tp);

    // Message 2 of NN carries an AEAD-protected payload — flip one bit.
    m1[w1.len - 1] ^= 0x01;
    try testing.expectError(
        error.DecryptionFailed,
        ini.readMessage(m1[0..w1.len], &plain, &tp),
    );
}

test "HandshakeState: reading a truncated message fails cleanly" {
    const S = TestSuite;
    var rsp: S.HandshakeState = .{};
    rsp.initialize(patterns.NN, false, "", &.{});
    var plain: [64]u8 = undefined;
    // First NN message needs at least DHLEN bytes for the `e` token.
    var tp: [2]S.CipherState = undefined;
    try testing.expectError(error.MessageTooShort, rsp.readMessage(&@as([16]u8, @splat(1)), &plain, &tp));
}

test "HandshakeState: identity-point remote static key is rejected (invalid-point DH)" {
    // Spec §4.1 explicitly allows rejecting DH outputs that are the
    // all-zero identity element — the classic small-subgroup attack
    // where an attacker plants a low-order public key so every party's
    // DH computation collapses to the same known value regardless of
    // its own secret. Nothing else in this suite ever hands mixDh() an
    // invalid remote key, so this reject path (error.DhFailed) had no
    // test at all before this one.
    const S = TestSuite;
    var prng = std.Random.DefaultPrng.init(0x1d1d1d);
    const random = prng.random();
    var ini: S.HandshakeState = .{};
    const zero_rs: [S.DHLEN]u8 = @as([S.DHLEN]u8, @splat(0));
    // NK's pre-message gives the initiator the responder's static key
    // out of band; plant the identity element there so message 1's
    // `es` token (DH(e, rs)) computes against it.
    ini.initialize(patterns.NK, true, "", &.{ .rs = zero_rs });
    var m: [64]u8 = undefined;
    var tp: [2]S.CipherState = undefined;
    try testing.expectError(error.DhFailed, ini.writeMessage(random, "", &m, &tp));
}

// ⚠ And it never read a message. The harness opened `smith.bytes(&msg)` and
// then drew the length with `smith.valueRangeAtMost`; `bytes` consumes
// `@min(msg.len, in.len)` octets and a ranged draw reads EIGHT more as a
// little-endian `u64`, returning the range MINIMUM when fewer remain, so the
// length was 0 for every input a corpus can carry — and the target had no
// corpus, so the one input it ever ran was empty. `readMessage("")` fails on
// the `e` token's length check before a single byte of transcript is mixed.
// Measured 2026-09-07: 1 round, 0 non-empty inputs, 0 payload octets
// recovered, 0 handshake messages accepted.

/// The corpus, built at run time: the only genuine NN message-1 this module
/// owns comes out of its own `writeMessage`, and a hand-pasted 32-octet
/// ephemeral would be a fabricated anchor rather than one the encoder
/// produces.
///
/// ⭐ The harness and the guard below both build it from HERE.
const ReadCorpus = struct {
    const cap = 256;

    stores: [7][4 + cap]u8 = undefined,
    entries: [7][]const u8 = undefined,

    fn build(self: *ReadCorpus) ![]const []const u8 {
        const kit = @import("testkit").fuzz;
        const S = TestSuite;
        var prng = std.Random.DefaultPrng.init(0x0f0f_1234);

        // A real NN message 1, from an initiator initialized exactly the way
        // the harness's responder is: `e || payload`, no AEAD yet, which is
        // why the responder accepts it without knowing the initiator.
        var ini: S.HandshakeState = .{};
        ini.initialize(patterns.NN, true, "", &.{});
        var m: [cap]u8 = undefined;
        var tp: [2]S.CipherState = undefined;
        const step = try ini.writeMessage(prng.random(), "hello noise", &m, &tp);
        const real = m[0..step.len];

        var t: [cap]u8 = undefined;
        var n: usize = 0;

        // 0: the genuine message, payload and all.
        self.entries[n] = kit.seedInto(&self.stores[n], real);
        n += 1;
        // 1: the same ephemeral with an EMPTY payload — the shortest message
        //    the responder accepts, which is `DHLEN` octets exactly.
        self.entries[n] = kit.seedInto(&self.stores[n], real[0..S.DHLEN]);
        n += 1;
        // 2: one octet short of `DHLEN` — the `e` token's length refusal.
        self.entries[n] = kit.seedInto(&self.stores[n], real[0 .. S.DHLEN - 1]);
        n += 1;
        // 3: the ephemeral replaced by the all-zero point. NN message 1 has no
        //    DH token, so this is accepted here and only bites later — which
        //    is the interesting half.
        @memcpy(t[0..real.len], real);
        @memset(t[0..S.DHLEN], 0);
        self.entries[n] = kit.seedInto(&self.stores[n], t[0..real.len]);
        n += 1;
        // 4: the ephemeral with every octet set.
        @memcpy(t[0..real.len], real);
        @memset(t[0..S.DHLEN], 0xFF);
        self.entries[n] = kit.seedInto(&self.stores[n], t[0..real.len]);
        n += 1;
        // 5: a 256-octet message — the buffer exactly, and `out` is the same
        //    size, so this is where an off-by-one in the payload copy shows.
        @memcpy(t[0..real.len], real);
        @memset(t[real.len..cap], 'p');
        self.entries[n] = kit.seedInto(&self.stores[n], t[0..cap]);
        n += 1;
        // 6: the empty message, which is what an empty corpus produced.
        self.entries[n] = kit.seedInto(&self.stores[n], t[0..0]);
        n += 1;

        std.debug.assert(n == self.entries.len);
        return &self.entries;
    }
};

fn fuzzReadMessage(_: void, smith: *std.testing.Smith) !void {
    // ⚠ One byte-first draw. Never `bytes` then a ranged length.
    var msg: [ReadCorpus.cap]u8 = undefined;
    const len: usize = smith.slice(&msg);
    const S = TestSuite;
    var rsp: S.HandshakeState = .{};
    rsp.initialize(patterns.NN, false, "", &.{});
    var out: [256]u8 = undefined;
    // The wire-facing decoder for an in-progress handshake: arbitrary bytes
    // must only ever yield a typed error (short message / bad auth tag /
    // handshake already complete), never a panic or OOB write into `out`.
    var tp: [2]S.CipherState = undefined;
    _ = rsp.readMessage(msg[0..len], &out, &tp) catch return;
}

test "fuzz: HandshakeState.readMessage never panics on arbitrary bytes" {
    var corpus: ReadCorpus = .{};
    try testing.fuzz({}, fuzzReadMessage, .{ .corpus = try corpus.build() });
}

test "corpus: every handshake seed reaches readMessage, and the payload recovered is pinned" {
    // ⭐ The measurement, executable. `payload_octets` is the second number
    // and it is the load-bearing one: a message of exactly `DHLEN` octets is
    // ACCEPTED with a zero-length payload, so "accepted > 0" would say nothing
    // about whether any payload ever crossed the boundary. Payload octets
    // copied into `out` cannot come from an empty input.
    var corpus: ReadCorpus = .{};
    const seeds = try corpus.build();

    var nonempty: usize = 0;
    var accepted: usize = 0;
    var payload_octets: usize = 0;
    for (seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var msg: [ReadCorpus.cap]u8 = undefined;
        const len: usize = smith.slice(&msg);
        if (len != 0) nonempty += 1;
        const S = TestSuite;
        var rsp: S.HandshakeState = .{};
        rsp.initialize(patterns.NN, false, "", &.{});
        var out: [256]u8 = undefined;
        var tp: [2]S.CipherState = undefined;
        const step = rsp.readMessage(msg[0..len], &out, &tp) catch continue;
        accepted += 1;
        payload_octets += step.len;
    }
    // Measured 2026-09-07. Before: 1 round, `readMessage("")`, 0 accepted.
    try testing.expectEqual(seeds.len - 1, nonempty); // the deliberate empty seed
    try testing.expectEqual(@as(usize, 5), accepted); // all but the DHLEN-1 truncation and the empty seed
    try testing.expectEqual(@as(usize, 257), payload_octets); // 11 + 0 + 11 + 11 + 224
}

test "CipherState over aesgcm (cached key schedule) is byte for byte the stateless std AES-256-GCM, across rekey; wipe clears it" {
    const Keyed = Suite(std.crypto.dh.X25519, aesgcm.Aes256Gcm, std.crypto.hash.sha2.Sha256);
    const Plain = Suite(std.crypto.dh.X25519, std.crypto.aead.aes_gcm.Aes256Gcm, std.crypto.hash.sha2.Sha256);
    comptime std.debug.assert(Keyed.keyed_cipher and !Plain.keyed_cipher);
    var key: [32]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @intCast(i * 5 + 1);
    var a: Keyed.CipherState = .{};
    var b: Plain.CipherState = .{};
    a.initializeKey(&key);
    b.initializeKey(&key);
    var pt: [1500]u8 = undefined;
    for (&pt, 0..) |*x, i| x.* = @truncate(i *% 13);
    for (0..3) |round| {
        for ([_]usize{ 0, 1, 64, 1024, 1500 }) |len| {
            var ca: [1500 + 16]u8 = undefined;
            var cb: [1500 + 16]u8 = undefined;
            try a.encryptWithAd("ad", pt[0..len], ca[0 .. len + 16]);
            try b.encryptWithAd("ad", pt[0..len], cb[0 .. len + 16]);
            try std.testing.expectEqualSlices(u8, cb[0 .. len + 16], ca[0 .. len + 16]);
            // the receiving side, through a second keyed state on the same key
            var r: Keyed.CipherState = .{};
            r.initializeKey(&a.k);
            r.setNonce(a.n - 1);
            var back: [1500]u8 = undefined;
            try r.decryptWithAd("ad", ca[0 .. len + 16], back[0..len]);
            try std.testing.expectEqualSlices(u8, pt[0..len], back[0..len]);
            ca[0] ^= 1;
            r.setNonce(a.n - 1);
            try std.testing.expectError(error.DecryptionFailed, r.decryptWithAd("ad", ca[0 .. len + 16], back[0..len]));
            r.wipe();
        }
        _ = round;
        a.rekey();
        b.rekey();
        try std.testing.expectEqualSlices(u8, &b.k, &a.k);
    }
    a.wipe();
    try std.testing.expect(!a.hasKey());
    try std.testing.expect(std.mem.allEqual(u8, &a.k, 0));
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&a.ctx), 0));
}
