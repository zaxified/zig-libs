// SPDX-License-Identifier: MIT
//! Double Ratchet (signal.org/docs/specifications/doubleratchet). Where a
//! key agreement such as the `x3dh` module produces a single shared secret
//! `SK` (+ associated data `AD`) from an asynchronous prekey handshake,
//! the Double Ratchet turns that ONE secret into an endless stream of
//! per-message keys with **forward secrecy** (a compromise of current
//! state does not expose past messages) and **post-compromise security**
//! (the session heals after a compromise as soon as one fresh DH ratchet
//! from each side goes through). `SK` seeds the ratchet's initial root
//! key `RK`; `AD` is mixed into every message's AEAD associated data.
//!
//! **Status: COMPLETE.** State, both `KDF_RK`/`KDF_CK`, the symmetric-key
//! and DH ratchets, `MAX_SKIP`-bounded skipped-message handling, a
//! transactional (fail-closed) `decrypt`, and the header codec are all
//! real and tested. The spec, like X3DH/XEdDSA, publishes no numeric worked
//! example, and no whole-MESSAGE interop vector can exist for this
//! instantiation (see the AEAD note below) — but the ratchet's KDF core is
//! externally anchored: `interop_vectors.zig` freezes chain-ratchet ladders
//! and root-ratchet steps captured from **libsignal**, and the tests at the
//! foot of this file assert `kdfCk` and `KDF_RK`'s spec-fixed part
//! byte-for-byte against them. See "Test vectors" in `../NOTICE`.
//!
//! ## The two ratchets (spec §3)
//!
//! - **Symmetric-key ratchet** — each sending/receiving *chain* is a
//!   sequence of chain keys advanced by `KDF_CK` (HMAC-SHA256), each step
//!   also emitting a single-use *message key* `MK`. This alone gives
//!   forward secrecy WITHIN a chain but not healing.
//! - **DH ratchet** — every time a party observes a NEW remote ratchet
//!   public key in a message header, both sides perform an X25519 DH and
//!   feed it through `KDF_RK` (HKDF-SHA256) to re-key the root and start a
//!   fresh chain. This is what heals the session (post-compromise
//!   security): new DH entropy the attacker never saw re-randomizes `RK`.
//!
//! ## Instantiation chosen by this module (the spec leaves these to the
//! application — see SPEC.md for the full rationale):
//!
//! - `KDF_RK(RK, dh_out)` = HKDF-SHA256, `salt = RK`, `ikm = dh_out`,
//!   `info = kdf_rk_info`, 64-byte output split `RK' ‖ CK` (spec §5.2).
//! - `KDF_CK(CK)` = HMAC-SHA256 keyed by `CK`; `HMAC(CK, 0x01) -> MK`,
//!   `HMAC(CK, 0x02) -> CK'` (spec §5.2, the exact recommended constants).
//! - **AEAD = ChaCha20-Poly1305** (the `chachapoly` sibling; byte-exact to
//!   `std.crypto.aead.chacha_poly.ChaCha20Poly1305`). The
//!   spec's OWN example is AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC),
//!   but it explicitly permits "an AEAD encryption scheme"; a real AEAD is
//!   simpler and less error-prone than hand-rolled EtM, and ChaCha20-
//!   Poly1305's 32-byte key lines up with our `MK`. The per-message AEAD
//!   key+nonce are HKDF-Expand'd from `MK` (`aead_info`), so `MK` itself is
//!   never used as a raw cipher key. Nonce reuse is structurally
//!   impossible: every `MK` is derived once and used for exactly one
//!   message, so a per-message fixed-derived nonce is safe. AEAD
//!   associated data = `AD ‖ serialize(header)` (spec §3.4), binding the
//!   ciphertext to the sender's ratchet key + message counters.
//!
//! ## Suites
//!
//! Everything above describes `default_suite`. The engine itself is
//! `Session(suite)`; a `Suite` changes the `KDF_RK` `info`, the protection
//! (ChaCha20-Poly1305, or AES-256-CBC + truncated HMAC-SHA256 as Olm and OMEMO
//! use it), the associated-data length and the receive model (Signal's
//! skipped-key store, or vodozemac's bounded receiver chains). `State` is
//! `Session(default_suite)` and is byte-identical to the module before suites.
//! Wire framing is never the engine's: a profile supplies `Suite.mac_input`.
//!
//! ## Out of scope (deferred — see README.md / SPEC.md)
//!
//! - **Header encryption (HE, spec §4)** — headers here are sent in the
//!   clear (the DH pub + counters are visible). The HE variant (encrypting
//!   the header under a separate header key so the ratchet public key is
//!   not observable) is NOT implemented.
//! - **Post-quantum ratcheting (SPQR)** — the ratchet is classical (X25519);
//!   a post-quantum initial agreement (PQXDH) protects only the seed.
//! - **Interop of the persisted state** — `State.toBytes`/`fromBytes` is a
//!   versioned format of THIS module (see `State.format_version`); it is not
//!   libsignal's `SessionStructure` protobuf and does not read or write it.
//!
//! Provenance: clean-room from the public Double Ratchet specification
//! (Signal Foundation / Trevor Perrin, Moxie Marlinspike). See `../NOTICE`.

const std = @import("std");
const chachapoly = @import("chachapoly");
const aescbc = @import("aescbc");
const entropy = @import("entropy");
const burn = @import("burn.zig");

const X25519 = std.crypto.dh.X25519;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Aes256 = std.crypto.core.aes.Aes256;
/// The ratchet AEAD — the SIMD `chachapoly` sibling, byte-exact to
/// `StdChaCha20Poly1305` below. A Double Ratchet message is one AEAD call over
/// a chat-sized payload, so this is uniformity with the rest of the repo far
/// more than it is a throughput win here (see README); the reason to do it
/// anyway is that there is then exactly ONE ChaCha20-Poly1305 implementation
/// that consumers audit, fuzz and keep constant-time.
const ChaCha20Poly1305 = chachapoly.ChaCha20Poly1305;
/// `std`'s AEAD. Not used on any production path — kept reachable so the
/// tests can assert the swap moved no ciphertext byte.
const StdChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const key_length: usize = 32; // an X25519 key
pub const chain_key_length: usize = 32;
pub const root_key_length: usize = 32;
pub const message_key_length: usize = 32;
pub const shared_secret_length: usize = 32; // `SK` of the key agreement that seeds the ratchet
pub const associated_data_length: usize = 64; // `AD`: IK_A || IK_B in X3DH
pub const tag_length: usize = ChaCha20Poly1305.tag_length; // 16
const aead_key_length: usize = ChaCha20Poly1305.key_length; // 32
const aead_nonce_length: usize = ChaCha20Poly1305.nonce_length; // 12

/// A fresh X25519 ratchet keypair. Byte-identical to the `x3dh` module's
/// `generateKeyPair` (the two modules do not depend on each other, so each
/// carries its own copy): the seed comes from `entropy.fill` rather than
/// `io.random`, whose contract permits a silent degrade (CONVENTIONS.md
/// §2.2). For X25519 the seed IS the secret key, so a weak draw here is a
/// weak ratchet key with nothing to report it. The key pair goes through
/// `out`; the stack the draw used is burned before the call returns.
fn generateKeyPair(io: std.Io, out: *X25519.KeyPair) void {
    burn.run(burn.key_burn, void, generateKeyPairBody, .{ io, out });
}

fn generateKeyPairBody(io: std.Io, out: *X25519.KeyPair) void {
    var seed: [X25519.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    entropy.fill(io, &seed);
    // zig 0.17: std's generateDeterministic is infallible (no IdentityElementError).
    out.* = X25519.KeyPair.generateDeterministic(seed);
}

/// Max message keys skippable within a SINGLE receiving chain in one
/// `decrypt` call — spec §6's DoS mitigation ("reasonable per-session
/// limits ... e.g. 1000"). A header claiming a message number this far
/// ahead of our position is rejected (`error.TooManySkippedMessages`)
/// BEFORE any key derivation or allocation, so a forged giant `N` cannot
/// cause CPU/OOM blowup.
pub const max_skip: u32 = 1000;

/// Upper bound on the total number of skipped message keys retained in a
/// `State`'s store across all chains (spec §6's second limit). Refuses to
/// grow the store past this (`error.TooManySkippedMessages`) rather than
/// silently evicting — a bounded store cannot be pumped to exhaust memory.
pub const max_skip_store: usize = 2000;

/// `info` for `KDF_RK`'s HKDF-Expand (spec §5.2 leaves it
/// application-defined — this is zig-libs' choice, matching the `x3dh`
/// module's own `x3dh_info` practice).
pub const kdf_rk_info = "zig-libs/signal/ratchet/rk/v1";

/// `info` for expanding a message key `MK` into the AEAD key+nonce.
pub const aead_info = "zig-libs/signal/ratchet/aead/v1";

// ── message header (spec §3.4) ──────────────────────────────────────────

/// The cleartext header prepended to every ciphertext: the sender's
/// CURRENT ratchet public key, the length of the sender's PREVIOUS sending
/// chain (`pn`, so the receiver knows how many trailing keys of the old
/// chain to skip before ratcheting), and this message's number within the
/// current sending chain (`n`). Header encryption (spec §4) is out of
/// scope — these three fields travel in the clear.
pub const Header = struct {
    dh: [key_length]u8,
    pn: u32,
    n: u32,

    /// `dh(32) ‖ pn(4 LE) ‖ n(4 LE)`.
    pub const encoded_length: usize = key_length + 4 + 4; // 40

    pub const DecodeError = error{InvalidHeader};

    pub fn toBytes(h: Header) [encoded_length]u8 {
        var out: [encoded_length]u8 = undefined;
        out[0..key_length].* = h.dh;
        std.mem.writeInt(u32, out[key_length..][0..4], h.pn, .little);
        std.mem.writeInt(u32, out[key_length + 4 ..][0..4], h.n, .little);
        return out;
    }

    /// Fail-closed on any length other than exactly `encoded_length`
    /// (truncated/oversized headers are rejected, never partially parsed).
    pub fn fromBytes(bytes: []const u8) DecodeError!Header {
        if (bytes.len != encoded_length) return error.InvalidHeader;
        return .{
            .dh = bytes[0..key_length].*,
            .pn = std.mem.readInt(u32, bytes[key_length..][0..4], .little),
            .n = std.mem.readInt(u32, bytes[key_length + 4 ..][0..4], .little),
        };
    }
};

/// What `encrypt` produces / `decrypt` consumes: a cleartext `header` plus
/// the `ciphertext`. AEAD suites (the default): raw ciphertext followed by the
/// 16-byte Poly1305 tag, `mac` empty. CBC-HMAC suites: the padded AES-CBC
/// ciphertext, with the truncated HMAC in `mac` (the profile frames both).
/// `ciphertext` and `mac` are heap-owned by the caller (`deinit`).
pub const Message = struct {
    header: Header,
    ciphertext: []u8,
    mac: []const u8 = &.{},

    pub fn deinit(m: Message, allocator: std.mem.Allocator) void {
        allocator.free(m.ciphertext);
        if (m.mac.len != 0) allocator.free(m.mac);
    }
};

// ── skipped-message-key store (spec §2.6 MKSKIPPED) ─────────────────────

/// Keyed by the sender's ratchet public key + message number, per spec —
/// a message key skipped over (received out of order) is retained here so
/// the delayed message can still be decrypted later.
const SkippedKey = struct {
    dh: [key_length]u8,
    n: u32,
};

const SkippedEntry = struct {
    key: SkippedKey,
    mk: [message_key_length]u8,
};

// ── errors ──────────────────────────────────────────────────────────────

pub const AgreementError = error{
    /// An `X25519.scalarmult` in the DH ratchet landed on the identity
    /// element (only possible with a pathological low-order remote
    /// ratchet key). Mirrors the `x3dh` module's `AgreementError.KeyAgreementFailed`.
    KeyAgreementFailed,
};

pub const EncryptError = error{
    /// `encrypt` was called before this party has a sending chain. Bob's
    /// `State` has no `CKs` until his first `decrypt` performs the DH
    /// ratchet — in the normal Signal flow Alice always sends first, so a
    /// correct session never hits this; it fails closed rather than
    /// sending under an undefined key.
    NotInitializedForSending,
    /// The sending chain has carried 2^32 - 1 messages: the next `n` would be
    /// 0xFFFFFFFF (which `.chains` receivers refuse), and the counter would wrap. A real
    /// session performs a DH ratchet (the peer answers) long before this.
    ChainExhausted,
} || std.mem.Allocator.Error;

pub const DecryptError = error{
    /// The header asks us to skip more than the suite's limit: `max_skip` in
    /// one chain or `max_skip_store` in the store (`.spec` receive model), or
    /// a message index more than `max_gap` ahead of the chain (`.chains`).
    /// Rejected before any derivation/allocation (DoS guard).
    TooManySkippedMessages,
    /// Authentication failed (tampered ciphertext / wrong associated data /
    /// truncated ciphertext or MAC / malformed padding behind a valid MAC).
    /// Fail-closed; no state is mutated.
    MessageAuthenticationFailed,
    /// The message names a position whose key is no longer derivable (a
    /// replayed/duplicate message whose one-time key was already consumed,
    /// a key evicted from a bounded store, or a message that arrived before
    /// its chain could be established).
    MessageKeyNotAvailable,
} || AgreementError || std.mem.Allocator.Error;

// ── the suite ───────────────────────────────────────────────────────────

/// A profile's serializer of the authenticated bytes: from the header and the
/// ciphertext it returns the heap-owned (`allocator`) byte string that the
/// MAC covers after the associated data. Olm: the whole wire message without
/// its MAC (`0x03 ‖ fields`); OMEMO: the serialized `OMEMOMessage`. The engine
/// never frames wire messages itself. Only used by `.aes256cbc_hmac_sha256`.
/// The bytes are public; the engine frees them with `allocator.free`.
pub const MacInputFn = *const fn (
    allocator: std.mem.Allocator,
    header: Header,
    ciphertext: []const u8,
) std.mem.Allocator.Error![]u8;

/// How a message key `MK` becomes a protected message.
pub const Protection = union(enum) {
    /// This module's default: `key ‖ nonce` = HKDF-Expand(PRK = MK, `info`),
    /// ChaCha20-Poly1305 over `AD ‖ Header.toBytes()` as associated data; the
    /// 16-byte tag trails the ciphertext, `Message.mac` stays empty.
    chacha20poly1305: struct { info: []const u8 },
    /// Olm / OMEMO: `enc_key(32) ‖ auth_key(32) ‖ iv(16)` = HKDF-SHA256(salt =
    /// 32 zero bytes, ikm = MK, `info`, 80 bytes); ciphertext = AES-256-CBC
    /// with PKCS#7 padding; `mac` = HMAC-SHA256(auth_key, AD ‖
    /// `suite.mac_input(header, ciphertext)`) cut to `mac_length` bytes. The
    /// MAC is verified in constant time BEFORE anything is decrypted or
    /// unpadded (no padding oracle).
    aes256cbc_hmac_sha256: struct { info: []const u8, mac_length: usize },
};

/// What `decrypt` does with a message from a chain it has not (or no longer)
/// got in order.
pub const Receive = union(enum) {
    /// Signal's model (spec §2.6/§3.5): `pn` on the wire; on a new remote
    /// ratchet key the tail of the old receiving chain (up to `pn`) is
    /// skipped into one store of at most `max_skip_store` keys, at most
    /// `max_skip` per call. A full store REFUSES (`evict_oldest = false`, the
    /// default) or, with `evict_oldest = true`, discards its oldest keys in
    /// insertion order to make room (XEP-0384 §4.3 "discarded on a FIFO basis";
    /// python-doubleratchet `max_num_per_session_skipped_keys`). `max_skip`
    /// per call refuses either way.
    spec: struct { max_skip: u32, max_skip_store: usize, evict_oldest: bool = false },
    /// vodozemac's Olm model: no `pn`; the old receiving chain is KEPT (the
    /// oldest of `max_chains` is evicted), each chain keeps at most
    /// `max_keys_per_chain` skipped keys (the oldest is dropped), and a
    /// header more than `max_gap` ahead of its chain is rejected before any
    /// derivation.
    chains: struct { max_chains: usize, max_keys_per_chain: usize, max_gap: u32 },
};

/// Everything a profile chooses. `name` is the suite's identity: it is part
/// of every non-default state encoding (its SHA-256 prefix), so a state
/// cannot be loaded into a different suite — give every parameter set its
/// own name and never reuse one for different parameters.
pub const Suite = struct {
    name: []const u8,
    /// HKDF `info` of `KDF_RK`. `KDF_RK` = HKDF-SHA256(salt = RK, ikm = DH),
    /// 64 bytes = `RK' ‖ CK`; `KDF_CK` = HMAC(CK, 0x01) → MK, HMAC(CK, 0x02)
    /// → CK' — in all three instantiations (default, Olm, OMEMO).
    kdf_rk_info: []const u8,
    protection: Protection,
    /// Length of the associated data `AD` the key agreement hands over.
    ad_length: usize,
    receive: Receive,
    /// Required by `.aes256cbc_hmac_sha256`, ignored otherwise.
    mac_input: ?MacInputFn = null,
};

/// This module's own instantiation — the behaviour before `Suite` existed,
/// byte for byte (KATs, interop vectors, the version-1 state encoding).
pub const default_suite: Suite = .{
    .name = "zig-libs/doubleratchet/default/v1",
    .kdf_rk_info = kdf_rk_info,
    .protection = .{ .chacha20poly1305 = .{ .info = aead_info } },
    .ad_length = associated_data_length,
    .receive = .{ .spec = .{ .max_skip = max_skip, .max_skip_store = max_skip_store } },
};

fn suiteTag(comptime name: []const u8) [8]u8 {
    @setEvalBranchQuota(100_000);
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(name, &h, .{});
    return h[0..8].*;
}

fn checkSuite(comptime suite: Suite) void {
    if (suite.name.len == 0) @compileError("doubleratchet: Suite.name must not be empty");
    if (suite.kdf_rk_info.len == 0) @compileError("doubleratchet: Suite.kdf_rk_info must not be empty");
    switch (suite.protection) {
        .chacha20poly1305 => |p| if (p.info.len == 0) @compileError("doubleratchet: the AEAD info must not be empty"),
        .aes256cbc_hmac_sha256 => |p| {
            if (p.info.len == 0) @compileError("doubleratchet: the CBC key-material info must not be empty");
            if (p.mac_length == 0 or p.mac_length > HmacSha256.mac_length)
                @compileError("doubleratchet: mac_length must be in 1...32");
            if (suite.mac_input == null) @compileError("doubleratchet: a CBC-HMAC suite needs Suite.mac_input");
        },
    }
    switch (suite.receive) {
        .spec => |r| if (r.max_skip_store == 0 or r.max_skip_store > 1 << 20)
            @compileError("doubleratchet: max_skip_store must be in 1...2^20"),
        .chains => |r| {
            if (r.max_chains == 0 or r.max_chains > 255)
                @compileError("doubleratchet: max_chains must be in 1...255");
            if (r.max_keys_per_chain == 0 or r.max_keys_per_chain > 4096)
                @compileError("doubleratchet: max_keys_per_chain must be in 1...4096");
        },
    }
    // The default name selects the legacy (version 1) encoding, which has no
    // room for parameters: it is only valid for the default parameters.
    if (std.mem.eql(u8, suite.name, default_suite.name)) {
        const same = suite.ad_length == associated_data_length and
            std.mem.eql(u8, suite.kdf_rk_info, kdf_rk_info) and
            suite.protection == .chacha20poly1305 and
            std.mem.eql(u8, suite.protection.chacha20poly1305.info, aead_info) and
            suite.receive == .spec and
            suite.receive.spec.max_skip == max_skip and
            suite.receive.spec.max_skip_store == max_skip_store and
            !suite.receive.spec.evict_oldest;
        if (!same) @compileError("doubleratchet: the name of default_suite is reserved for its parameters");
    }
}

// ── Session: the engine, generic over a Suite ───────────────────────────

/// A live Double Ratchet session (one party's view) for `suite`. Owns a
/// heap-backed skipped-key store — **the caller MUST call `deinit` exactly
/// once**, which frees that store AND `secureZero`s every secret the state
/// holds (root key, both chain keys, the local DH secret key, every stored
/// message key, every receiver chain).
///
/// **One live copy.** A struct copy (or one state restored twice) derives the
/// same message keys and nonces as the original, and sealing from both exposes
/// the two plaintexts. Nothing here can detect a copy: pass the state by
/// pointer, and see the README for what a restored state must not do.
pub fn Session(comptime suite: Suite) type {
    comptime checkSuite(suite);
    return struct {
        const Self = @This();

        /// The suite this type was instantiated with.
        pub const config: Suite = suite;
        pub const ad_length: usize = suite.ad_length;

        const is_chains = suite.receive == .chains;
        const has_mac = suite.protection == .aes256cbc_hmac_sha256;
        const legacy = std.mem.eql(u8, suite.name, default_suite.name);
        const n_chains: usize = if (is_chains) suite.receive.chains.max_chains else 0;
        const n_keys: usize = if (is_chains) suite.receive.chains.max_keys_per_chain else 0;
        const store_cap: usize = if (is_chains) 0 else suite.receive.spec.max_skip_store;
        /// `.spec` with `evict_oldest`: `skip_order` tracks insertion order.
        const evicts = !is_chains and suite.receive.spec.evict_oldest;
        const name_tag = suiteTag(suite.name);

        const ChainKey = struct { n: u32, mk: [message_key_length]u8 };

        /// One receiving chain of the `.chains` model (inline, no allocation):
        /// the sender's ratchet key, our chain key, the next index, and the
        /// skipped keys oldest-first.
        const Chain = struct {
            dh: [key_length]u8,
            ck: [chain_key_length]u8,
            n: u32,
            nkeys: u32,
            keys: [n_keys]ChainKey,

            fn zeroize(c: *Chain) void {
                std.crypto.secureZero(u8, std.mem.asBytes(c));
            }

            fn findKey(c: *const Chain, n: u32) ?usize {
                for (c.keys[0..c.nkeys], 0..) |k, i| if (k.n == n) return i;
                return null;
            }

            /// `ArrayVec::push` with the oldest key dropped when full
            /// (vodozemac receiver_chain.rs `MessageKeyStore::push`).
            fn pushKey(c: *Chain, n: u32, mk: [message_key_length]u8) void {
                if (c.nkeys == n_keys) {
                    std.crypto.secureZero(u8, &c.keys[0].mk);
                    std.mem.copyForwards(ChainKey, c.keys[0 .. n_keys - 1], c.keys[1..n_keys]);
                    c.nkeys -= 1;
                }
                c.keys[c.nkeys] = .{ .n = n, .mk = mk };
                c.nkeys += 1;
            }

            /// `retain(|k| k.chain_index() != n)`: order of the others kept.
            fn removeKeyAt(c: *Chain, i: usize) void {
                std.crypto.secureZero(u8, &c.keys[i].mk);
                std.mem.copyForwards(ChainKey, c.keys[i .. c.nkeys - 1], c.keys[i + 1 .. c.nkeys]);
                std.crypto.secureZero(u8, std.mem.asBytes(&c.keys[c.nkeys - 1]));
                c.nkeys -= 1;
            }

            /// vodozemac receiver_chain.rs:`find_message_key`, the `New` arm:
            /// advance to `target`; when still more than `n_keys` away only the
            /// chain key moves (the key is never expanded), otherwise the key
            /// is stored. The result is identical to building a fresh store
            /// and merging it, because `merge` is a sequence of `push`.
            fn advanceTo(c: *Chain, target: u32) void {
                while (c.n < target) {
                    if (target - c.n > n_keys) {
                        var next: [chain_key_length]u8 = undefined;
                        HmacSha256.create(&next, &[_]u8{0x02}, &c.ck);
                        c.ck = next;
                    } else {
                        var step = kdfCk(c.ck);
                        c.pushKey(c.n, step.mk);
                        std.crypto.secureZero(u8, &step.mk);
                        c.ck = step.ck;
                    }
                    c.n += 1;
                }
            }
        };

        /// `DHs` — our current ratchet keypair.
        dhs: X25519.KeyPair,
        /// `DHr` — the remote party's current ratchet public key (`null` for
        /// Bob until his first `decrypt`). In the `.chains` model: the newest
        /// receiving chain's key.
        dhr: ?[key_length]u8,
        /// `RK` — root key.
        rk: [root_key_length]u8,
        /// `CKs` — sending chain key (`null` until a sending chain exists).
        cks: ?[chain_key_length]u8,
        /// `CKr` — receiving chain key (`null` until a receiving chain exists;
        /// always `null` in the `.chains` model, whose chains are in `chains`).
        ckr: ?[chain_key_length]u8,
        /// `Ns`/`Nr` — message numbers in the current sending/receiving chain.
        ns: u32,
        nr: u32,
        /// `PN` — length of the previous sending chain (always 0 in the
        /// `.chains` model, which has no `pn` on the wire).
        pn: u32,
        /// `AD` from the key agreement — mixed into every message's
        /// authentication.
        ad: [suite.ad_length]u8,
        /// `MKSKIPPED` — out-of-order message keys awaiting their message
        /// (`.spec` model; stays empty in `.chains`).
        mkskipped: std.AutoHashMapUnmanaged(SkippedKey, [message_key_length]u8),
        /// The keys of `mkskipped`, oldest first (`.spec` with `evict_oldest`
        /// only; stays empty otherwise). Public data: ratchet key + index.
        skip_order: std.ArrayListUnmanaged(SkippedKey),
        /// Receiving chains, oldest first (`.chains` model; zero-length else).
        chains: [n_chains]Chain,
        chain_count: u32,

        /// `comptime`: at run time a build for size makes the table in the nested frames of
        /// `std.mem.zeroes`, up to 19 KiB below the caller, past what the callers clear.
        fn emptyChains() [n_chains]Chain {
            return comptime std.mem.zeroes([n_chains]Chain);
        }

        /// Alice's side (spec `RatchetInitAlice`): she already knows Bob's
        /// initial ratchet public key (his signed prekey's public half from
        /// the X3DH bundle), so she immediately performs the first DH + root
        /// KDF and can send right away. `sk`/`ad` come from the key agreement (e.g. `x3dh.initiate`).
        ///
        /// `sk` by pointer, the state through `out` (written only on success);
        /// stack burned before return.
        pub fn initAlice(
            sk: *const [shared_secret_length]u8,
            ad: [suite.ad_length]u8,
            bob_ratchet_pub: [key_length]u8,
            io: std.Io,
            out: *Self,
        ) AgreementError!void {
            return burn.run(burn.ratchet_burn, AgreementError!void, initAliceBody, .{ sk, ad, bob_ratchet_pub, io, out });
        }

        fn initAliceBody(
            sk: *const [shared_secret_length]u8,
            ad: [suite.ad_length]u8,
            bob_ratchet_pub: [key_length]u8,
            io: std.Io,
            out: *Self,
        ) AgreementError!void {
            // Alice's first sending ratchet key. Everything after it is derived
            // from a chain this DH seeds, so a weak draw here is not recovered
            // by any later ratchet step.
            var dhs: X25519.KeyPair = undefined;
            generateKeyPair(io, &dhs);
            const dh_out = X25519.scalarmult(dhs.secret_key, bob_ratchet_pub) catch
                return error.KeyAgreementFailed;
            const derived = kdfRkWithInfo(suite.kdf_rk_info, sk.*, dh_out);
            out.* = .{
                .dhs = dhs,
                .dhr = bob_ratchet_pub,
                .rk = derived.rk,
                .cks = derived.ck,
                .ckr = null,
                .ns = 0,
                .nr = 0,
                .pn = 0,
                .ad = ad,
                .mkskipped = .empty,
                .skip_order = .empty,
                .chains = emptyChains(),
                .chain_count = 0,
            };
        }

        /// Bob's side (spec `RatchetInitBob`): his ratchet keypair IS his
        /// signed-prekey keypair (the DH key Alice already mixed into X3DH),
        /// the root key starts as `SK`, and he has NO sending chain yet — his
        /// first `decrypt` triggers the DH ratchet that gives him one. `sk`/
        /// `ad` come from the key agreement (e.g. `x3dh.respond`; identical to Alice's).
        ///
        /// `sk` and the ratchet key pair by pointer, the state through `out`.
        // secret-api-ok: struct copy of the pointer arguments into `out`, no computation; listed in no_burn_by_design (stackprobe_test.zig).
        pub fn initBob(
            sk: *const [shared_secret_length]u8,
            ad: [suite.ad_length]u8,
            bob_ratchet_keypair: *const X25519.KeyPair,
            out: *Self,
        ) void {
            out.* = .{
                .dhs = bob_ratchet_keypair.*,
                .dhr = null,
                .rk = sk.*,
                .cks = null,
                .ckr = null,
                .ns = 0,
                .nr = 0,
                .pn = 0,
                .ad = ad,
                .mkskipped = .empty,
                .skip_order = .empty,
                .chains = emptyChains(),
                .chain_count = 0,
            };
        }

        /// For profiles whose key agreement yields the first chain directly
        /// (Olm: `R0 ‖ C0` = HKDF(0, S, "OLM_ROOT", 64)). The sender side
        /// (Olm's Alice): `rk` is the root key, `ck` her first SENDING chain
        /// key, `own_ratchet_keypair` her first ratchet key `T0`; no remote key
        /// yet (`dhr = null`), no receiving chain. Her first `decrypt`
        /// (a reply under Bob's new ratchet key) performs the DH ratchet with
        /// `T0` against `R0`, exactly as libolm/vodozemac do.
        // secret-api-ok: struct copy of the pointer arguments into `out`, no computation (same shape as initBob, which stackprobe_test.zig lists in no_burn_by_design).
        pub fn initSenderFromChain(
            rk: *const [root_key_length]u8,
            ck: *const [chain_key_length]u8,
            ad: [suite.ad_length]u8,
            own_ratchet_keypair: *const X25519.KeyPair,
            out: *Self,
        ) void {
            out.* = .{
                .dhs = own_ratchet_keypair.*,
                .dhr = null,
                .rk = rk.*,
                .cks = ck.*,
                .ckr = null,
                .ns = 0,
                .nr = 0,
                .pn = 0,
                .ad = ad,
                .mkskipped = .empty,
                .skip_order = .empty,
                .chains = emptyChains(),
                .chain_count = 0,
            };
        }

        /// The receiver side (Olm's Bob): `rk` the root key, `ck` the sender's
        /// first chain key (his receiving chain under `remote_ratchet_pub`,
        /// the sender's `T0`). The sending half is performed EAGERLY: a fresh
        /// ratchet key is drawn and `KDF_RK(rk, DH(DHs, remote))` gives the
        /// root key and the sending chain, so the receiver can reply at once.
        /// This is byte-equivalent to Olm/vodozemac's lazy "inactive" ratchet,
        /// which runs the very same `KDF_RK(R, DH(T_new, T_remote))` at the
        /// first send (vodozemac session/root_key.rs `RemoteRootKey::advance`,
        /// double_ratchet.rs `InactiveDoubleRatchet::activate`): only the
        /// moment the new key is drawn differs, not one derived byte.
        pub fn initReceiverFromChain(
            rk: *const [root_key_length]u8,
            ck: *const [chain_key_length]u8,
            ad: [suite.ad_length]u8,
            remote_ratchet_pub: [key_length]u8,
            io: std.Io,
            out: *Self,
        ) AgreementError!void {
            return burn.run(burn.ratchet_burn, AgreementError!void, initReceiverBody, .{ rk, ck, ad, remote_ratchet_pub, io, out });
        }

        fn initReceiverBody(
            rk: *const [root_key_length]u8,
            ck: *const [chain_key_length]u8,
            ad: [suite.ad_length]u8,
            remote_ratchet_pub: [key_length]u8,
            io: std.Io,
            out: *Self,
        ) AgreementError!void {
            var dhs: X25519.KeyPair = undefined;
            generateKeyPair(io, &dhs);
            const dh_out = X25519.scalarmult(dhs.secret_key, remote_ratchet_pub) catch {
                std.crypto.secureZero(u8, &dhs.secret_key);
                return error.KeyAgreementFailed;
            };
            const derived = kdfRkWithInfo(suite.kdf_rk_info, rk.*, dh_out);
            out.* = .{
                .dhs = dhs,
                .dhr = remote_ratchet_pub,
                .rk = derived.rk,
                .cks = derived.ck,
                .ckr = if (is_chains) null else ck.*,
                .ns = 0,
                .nr = 0,
                .pn = 0,
                .ad = ad,
                .mkskipped = .empty,
                .skip_order = .empty,
                .chains = emptyChains(),
                .chain_count = 0,
            };
            if (is_chains) {
                out.chains[0] = .{ .dh = remote_ratchet_pub, .ck = ck.*, .n = 0, .nkeys = 0, .keys = comptime std.mem.zeroes([n_keys]ChainKey) };
                out.chain_count = 1;
            }
        }

        /// Frees the skipped-key store and zeroes all secret material.
        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            var it = self.mkskipped.valueIterator();
            while (it.next()) |mk| std.crypto.secureZero(u8, mk);
            self.mkskipped.deinit(allocator);
            self.skip_order.deinit(allocator);
            std.crypto.secureZero(u8, &self.rk);
            if (self.cks) |*ck| std.crypto.secureZero(u8, ck);
            if (self.ckr) |*ck| std.crypto.secureZero(u8, ck);
            std.crypto.secureZero(u8, &self.dhs.secret_key);
            std.crypto.secureZero(u8, std.mem.asBytes(&self.chains));
            self.* = undefined;
        }

        /// Advance the sending chain and seal `plaintext` under the fresh
        /// message key (spec `RatchetEncrypt`). The returned `Message.header`
        /// carries our current ratchet public key + `PN` + `Ns`; `Ns` is then
        /// incremented. `CKs` is advanced by `KDF_CK` (forward secrecy). The
        /// message key is `secureZero`d before return. For a MAC suite
        /// `Message.mac` is the truncated HMAC (the profile frames it).
        pub fn encrypt(
            self: *Self,
            allocator: std.mem.Allocator,
            plaintext: []const u8,
        ) EncryptError!Message {
            return burn.run(burn.ratchet_burn, EncryptError!Message, encryptBody, .{ self, allocator, plaintext });
        }

        fn encryptBody(
            self: *Self,
            allocator: std.mem.Allocator,
            plaintext: []const u8,
        ) EncryptError!Message {
            const cks = self.cks orelse return error.NotInitializedForSending;
            if (self.ns == std.math.maxInt(u32)) return error.ChainExhausted;
            const step = kdfCk(cks);
            var mk = step.mk;
            defer std.crypto.secureZero(u8, &mk);

            const header: Header = .{ .dh = self.dhs.public_key, .pn = self.pn, .n = self.ns };
            const sealed = try seal(allocator, mk, header, plaintext, &self.ad);

            // Commit only after the (infallible-past-alloc) seal succeeded.
            self.cks = step.ck;
            self.ns += 1;
            return .{ .header = header, .ciphertext = sealed.ct, .mac = sealed.mac };
        }

        /// Decrypt a message (spec `RatchetDecrypt`), **transactionally**: all
        /// ratchet advancement is computed on a working copy and committed to
        /// `self` ONLY after authentication succeeds. A forged/tampered message
        /// therefore never mutates, advances, or corrupts the session
        /// (fail-closed) — it returns `error.MessageAuthenticationFailed` and
        /// leaves `self` untouched. Returns heap-owned plaintext
        /// (`allocator.free`).
        ///
        /// AEAD suites: `decrypt(allocator, header, ciphertext, io)`. MAC
        /// suites: `decrypt(allocator, header, ciphertext, mac, io)`.
        pub const decrypt = if (has_mac) decryptWithMac else decryptWithoutMac;

        fn decryptWithoutMac(
            self: *Self,
            allocator: std.mem.Allocator,
            header: Header,
            ciphertext: []const u8,
            io: std.Io,
        ) DecryptError![]u8 {
            return burn.run(burn.decrypt_burn, DecryptError![]u8, decryptBody, .{ self, allocator, header, ciphertext, no_mac, io });
        }

        fn decryptWithMac(
            self: *Self,
            allocator: std.mem.Allocator,
            header: Header,
            ciphertext: []const u8,
            mac: []const u8,
            io: std.Io,
        ) DecryptError![]u8 {
            return burn.run(burn.decrypt_burn, DecryptError![]u8, decryptBody, .{ self, allocator, header, ciphertext, mac, io });
        }

        fn decryptBody(
            self: *Self,
            allocator: std.mem.Allocator,
            header: Header,
            ciphertext: []const u8,
            mac: []const u8,
            io: std.Io,
        ) DecryptError![]u8 {
            if (comptime is_chains) {
                return decryptChains(self, allocator, header, ciphertext, mac, io);
            } else {
                return decryptSpec(self, allocator, header, ciphertext, mac, io);
            }
        }

        /// The `.spec` receive model — Signal's `RatchetDecrypt` with MKSKIPPED.
        fn decryptSpec(
            self: *Self,
            allocator: std.mem.Allocator,
            header: Header,
            ciphertext: []const u8,
            mac: []const u8,
            io: std.Io,
        ) DecryptError![]u8 {
            const limits = suite.receive.spec;
            // With `evict_oldest` a full store makes room at commit instead of refusing.
            const store_limit: usize = if (evicts) std.math.maxInt(usize) else limits.max_skip_store;
            // `nr` would have to count past this one.
            if (header.n == std.math.maxInt(u32)) return error.MessageKeyNotAvailable;
            // 1. Already skipped? Try that stored key first (spec
            //    TrySkippedMessageKeys). Only remove it on a successful open,
            //    so a tampered replay does not consume a still-valid key.
            if (self.mkskipped.get(.{ .dh = header.dh, .n = header.n })) |stored| {
                var mk = stored;
                defer std.crypto.secureZero(u8, &mk);
                const pt = open(allocator, mk, header, ciphertext, mac, &self.ad) catch |e| return e;
                self.removeSkipped(.{ .dh = header.dh, .n = header.n });
                return pt;
            }

            // Work on copies so nothing commits until the tag verifies. The
            // working copy holds secret material (root/chain keys + any freshly
            // ratcheted DH secret); zero it on exit — after a successful commit
            // `self` holds its own independent copy, so this never clobbers
            // committed state.
            var work: Scalars = .from(self);
            defer work.zeroize();
            var pending: std.ArrayList(SkippedEntry) = .empty;
            defer {
                for (pending.items) |*e| std.crypto.secureZero(u8, &e.mk);
                pending.deinit(allocator);
            }

            const need_ratchet = self.dhr == null or
                !std.mem.eql(u8, &header.dh, &self.dhr.?);
            if (need_ratchet) {
                // Finish the current receiving chain (skip up to header.pn),
                // then step the DH ratchet into the sender's new chain.
                try skipMessageKeys(limits.max_skip, store_limit, &work, allocator, &pending, self.mkskipped.count(), header.pn);
                work.pn = work.ns;
                try dhRatchet(suite.kdf_rk_info, &work, header.dh, io);
            }
            // Skip within the (possibly new) receiving chain up to header.n.
            try skipMessageKeys(limits.max_skip, store_limit, &work, allocator, &pending, self.mkskipped.count(), header.n);

            const ckr = work.ckr orelse return error.MessageKeyNotAvailable;
            const step = kdfCk(ckr);
            var mk = step.mk;
            defer std.crypto.secureZero(u8, &mk);

            // Reserve store space BEFORE opening so the post-open commit of
            // skipped keys cannot fail (keeps commit infallible/atomic).
            try self.reserveSkippedWiping(allocator, pending.items.len);
            if (evicts) try self.skip_order.ensureUnusedCapacity(allocator, pending.items.len);

            const pt = open(allocator, mk, header, ciphertext, mac, &self.ad) catch |e| return e;

            // Tag verified → commit everything atomically.
            work.ckr = step.ck;
            work.nr += 1;
            work.commitTo(self);
            if (evicts) {
                self.commitEvicting(pending.items);
            } else {
                for (pending.items) |e| self.mkskipped.putAssumeCapacity(e.key, e.mk);
            }
            return pt;
        }

        /// The `.chains` receive model — vodozemac 0.12.0 `Session::decrypt_decoded`
        /// (session/mod.rs:487) over `ReceiverChain::decrypt`
        /// (session/receiver_chain.rs `find_message_key`/`decrypt`):
        ///
        /// - the chain is looked up by the header's ratchet key; found → decrypt
        ///   in it, otherwise one DH ratchet step creates a new chain, pushed
        ///   at the back with the oldest evicted beyond `max_chains`
        ///   (mod.rs `ChainStore::push`);
        /// - `gap = n - chain.n` (saturating) above `max_gap` → rejected before
        ///   any derivation (`TooBigMessageGap`); `n < chain.n` → only a stored
        ///   key can open it, else `MissingMessageKey`; beyond that the chain
        ///   advances, storing at most the last `max_keys_per_chain` keys
        ///   before `n` (older ones are dropped unexpanded), oldest evicted
        ///   from a full per-chain store;
        /// - everything is committed only after the MAC verifies; the stored
        ///   key of an out-of-order message is removed only on success.
        ///
        /// Deviations, all fail-closed: counters are `u32` (a header with
        /// `n = 0xFFFFFFFF` is refused), and for a NEW chain the gap check
        /// runs before the DH step instead of after it (the same rejection,
        /// only the error that wins when both a gap and a low-order key are
        /// present differs). No `pn`: it is ignored.
        fn decryptChains(
            self: *Self,
            allocator: std.mem.Allocator,
            header: Header,
            ciphertext: []const u8,
            mac: []const u8,
            io: std.Io,
        ) DecryptError![]u8 {
            const max_gap = suite.receive.chains.max_gap;
            if (header.n == std.math.maxInt(u32)) return error.MessageKeyNotAvailable;

            var found: ?usize = null;
            for (self.chains[0..self.chain_count], 0..) |*c, i| {
                if (std.mem.eql(u8, &c.dh, &header.dh)) {
                    found = i;
                    break;
                }
            }

            if (found) |ci| {
                const c = &self.chains[ci];
                if (header.n -| c.n > max_gap) return error.TooManySkippedMessages;
                if (c.n > header.n) {
                    const ki = c.findKey(header.n) orelse return error.MessageKeyNotAvailable;
                    var mk = c.keys[ki].mk;
                    defer std.crypto.secureZero(u8, &mk);
                    const pt = try open(allocator, mk, header, ciphertext, mac, &self.ad);
                    c.removeKeyAt(ki);
                    return pt;
                }
                var w = c.*;
                defer w.zeroize();
                w.advanceTo(header.n);
                const step = kdfCk(w.ck);
                var mk = step.mk;
                defer std.crypto.secureZero(u8, &mk);
                w.ck = step.ck;
                w.n += 1;
                const pt = try open(allocator, mk, header, ciphertext, mac, &self.ad);
                c.* = w;
                return pt;
            }

            // A new remote ratchet key.
            if (header.n > max_gap) return error.TooManySkippedMessages;
            var work: Scalars = .from(self);
            defer work.zeroize();
            try dhRatchet(suite.kdf_rk_info, &work, header.dh, io);
            var w: Chain = comptime std.mem.zeroes(Chain);
            defer w.zeroize();
            w.dh = header.dh;
            w.ck = work.ckr.?;
            work.ckr = null;
            w.advanceTo(header.n);
            const step = kdfCk(w.ck);
            var mk = step.mk;
            defer std.crypto.secureZero(u8, &mk);
            w.ck = step.ck;
            w.n += 1;
            const pt = try open(allocator, mk, header, ciphertext, mac, &self.ad);

            // MAC verified → commit: the scalars and the new chain.
            work.commitTo(self);
            if (self.chain_count == n_chains) {
                self.chains[0].zeroize();
                std.mem.copyForwards(Chain, self.chains[0 .. n_chains - 1], self.chains[1..n_chains]);
                self.chain_count -= 1;
            }
            self.chains[self.chain_count] = w;
            self.chain_count += 1;
            return pt;
        }

        // ── protection ──────────────────────────────────────────────────

        const Sealed = struct { ct: []u8, mac: []const u8 };

        fn seal(
            allocator: std.mem.Allocator,
            mk: [message_key_length]u8,
            header: Header,
            plaintext: []const u8,
            ad: *const [suite.ad_length]u8,
        ) std.mem.Allocator.Error!Sealed {
            if (comptime !has_mac) {
                const p = suite.protection.chacha20poly1305;
                const ct = try aeadSealWith(p.info, suite.ad_length, allocator, mk, header, plaintext, ad.*);
                return .{ .ct = ct, .mac = no_mac };
            } else {
                const p = suite.protection.aes256cbc_hmac_sha256;
                var keys = cbcKeys(p.info, mk);
                defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
                const ct = try allocator.alloc(u8, aescbc.paddedLenPkcs7(plaintext.len));
                errdefer allocator.free(ct);
                _ = aescbc.padPkcs7(plaintext, ct) catch unreachable;
                // In place: `aescbc.encrypt` reads each block before it writes it.
                _ = aescbc.encrypt(Aes256, &keys.enc, keys.iv, ct, ct) catch unreachable;
                const tag = try allocator.alloc(u8, p.mac_length);
                errdefer allocator.free(tag);
                const full = try cbcMac(allocator, &keys.auth, ad, header, ct);
                tag[0..p.mac_length].* = full[0..p.mac_length].*;
                return .{ .ct = ct, .mac = tag };
            }
        }

        /// Fail-closed: a bad tag/MAC, wrong AD, or a too-short buffer all
        /// return `error.MessageAuthenticationFailed` and leak no partial
        /// plaintext. CBC: the MAC is checked (constant time) before the first
        /// block is decrypted, so padding is never judged on unauthenticated
        /// bytes.
        fn open(
            allocator: std.mem.Allocator,
            mk: [message_key_length]u8,
            header: Header,
            ciphertext: []const u8,
            mac: []const u8,
            ad: *const [suite.ad_length]u8,
        ) DecryptError![]u8 {
            if (comptime !has_mac) {
                const p = suite.protection.chacha20poly1305;
                return aeadOpenWith(p.info, suite.ad_length, allocator, mk, header, ciphertext, ad.*);
            } else {
                const p = suite.protection.aes256cbc_hmac_sha256;
                if (mac.len != p.mac_length) return error.MessageAuthenticationFailed;
                var keys = cbcKeys(p.info, mk);
                defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
                const full = try cbcMac(allocator, &keys.auth, ad, header, ciphertext);
                const want: [p.mac_length]u8 = full[0..p.mac_length].*;
                if (!std.crypto.timing_safe.eql([p.mac_length]u8, want, mac[0..p.mac_length].*))
                    return error.MessageAuthenticationFailed;
                if (ciphertext.len == 0 or ciphertext.len % aescbc.block_len != 0)
                    return error.MessageAuthenticationFailed;
                const buf = try allocator.alloc(u8, ciphertext.len);
                defer {
                    std.crypto.secureZero(u8, buf);
                    allocator.free(buf);
                }
                _ = aescbc.decrypt(Aes256, &keys.enc, keys.iv, ciphertext, buf) catch unreachable;
                const n = aescbc.unpadPkcs7(buf) catch return error.MessageAuthenticationFailed;
                const pt = try allocator.alloc(u8, n);
                @memcpy(pt, buf[0..n]);
                return pt;
            }
        }

        fn cbcMac(
            allocator: std.mem.Allocator,
            auth_key: *const [32]u8,
            ad: *const [suite.ad_length]u8,
            header: Header,
            ciphertext: []const u8,
        ) std.mem.Allocator.Error![HmacSha256.mac_length]u8 {
            const input = try suite.mac_input.?(allocator, header, ciphertext);
            defer allocator.free(input);
            var h = HmacSha256.init(auth_key);
            h.update(ad);
            h.update(input);
            var out: [HmacSha256.mac_length]u8 = undefined;
            h.final(&out);
            return out;
        }

        // ── persistence (versioned byte format of this module) ──────────

        /// First octet of an encoded state. A decoder refuses any other value, so
        /// a future layout change bumps this and old readers fail closed.
        /// `1` for `default_suite` (the layout this module always had); `2` for
        /// every other suite, which has the 8-octet name tag after it.
        pub const format_version: u8 = if (legacy) 1 else 2;

        /// One skipped-key entry: `dh(32) || n(4 LE) || mk(32)`.
        const skipped_entry_length: usize = key_length + 4 + message_key_length; // 68

        /// `.chains`: one chain's head `dh(32) || ck(32) || n(4) || nkeys(4)`,
        /// then `nkeys` × `n(4) || mk(32)`.
        const chain_head_length: usize = key_length + chain_key_length + 8;
        const chain_key_entry_length: usize = 4 + message_key_length;

        /// The fields every encoding has: `version(1) [|| suite_tag(8)] ||
        /// flags(1) || dhs_secret(32) || rk(32) || ad || ns(4) || nr(4) || pn(4)`,
        /// then the optional `dhr`/`cks`/`ckr` (32 each), then `count(4)` (the
        /// skipped keys, or the receiver chains) and the entries. For the
        /// default suite this is 146.
        const fixed_length: usize = (if (legacy) 0 else 8) + 2 + key_length + root_key_length + suite.ad_length + 12 + 4;

        /// Largest possible encoding: all three optional keys present and a full
        /// skipped-key store / every chain full. Size `toBytes`' buffer
        /// with this, or with `encodedLength`.
        pub const max_encoded_length: usize = fixed_length + 3 * key_length + if (is_chains)
            n_chains * (chain_head_length + n_keys * chain_key_entry_length)
        else
            store_cap * skipped_entry_length; // default suite: 136242

        const flag_dhr: u8 = 1;
        const flag_cks: u8 = 2;
        const flag_ckr: u8 = 4;

        pub const EncodeError = error{
            /// `out` is shorter than `encodedLength()`.
            NoSpaceLeft,
        };

        pub const DecodeError = error{
            /// Not a state this suite wrote: wrong version or suite tag,
            /// reserved flag bits, truncated, trailing bytes, a count above the
            /// suite's limit or not matching the length, a duplicate skipped
            /// key / chain, a chain key without a remote ratchet key, or a
            /// `.chains` state that is internally inconsistent.
            InvalidState,
        } || std.mem.Allocator.Error;

        /// Exact length `toBytes` writes for the current state.
        pub fn encodedLength(self: *const Self) usize {
            var n = fixed_length;
            if (comptime is_chains) {
                for (self.chains[0..self.chain_count]) |c| n += chain_head_length + c.nkeys * chain_key_entry_length;
            } else {
                n += self.mkskipped.count() * skipped_entry_length;
            }
            if (self.dhr != null) n += key_length;
            if (self.cks != null) n += chain_key_length;
            if (self.ckr != null) n += chain_key_length;
            return n;
        }

        /// Writes the state into `out` and returns the used prefix. The bytes are
        /// SECRET (root key, chain keys, the DH secret, every skipped message
        /// key): protect them like the state itself and `secureZero` the buffer
        /// when done. Only the DH secret key is stored, the public half is
        /// re-derived on load. The order of the skipped-key entries is
        /// unspecified (two encodings of one state may differ); a decoder accepts
        /// any order. No allocation.
        pub fn toBytes(self: *const Self, out: []u8) EncodeError![]u8 {
            return burn.run(burn.ratchet_burn, EncodeError![]u8, toBytesBody, .{ self, out });
        }

        fn toBytesBody(self: *const Self, out: []u8) EncodeError![]u8 {
            const total = self.encodedLength();
            if (out.len < total) return error.NoSpaceLeft;
            var off: usize = 0;
            out[0] = format_version;
            off = 1;
            if (comptime !legacy) {
                out[off..][0..8].* = name_tag;
                off += 8;
            }
            out[off] = (if (self.dhr != null) flag_dhr else 0) |
                (if (self.cks != null) flag_cks else 0) |
                (if (self.ckr != null) flag_ckr else 0);
            off += 1;
            out[off..][0..key_length].* = self.dhs.secret_key;
            off += key_length;
            out[off..][0..root_key_length].* = self.rk;
            off += root_key_length;
            out[off..][0..suite.ad_length].* = self.ad;
            off += suite.ad_length;
            std.mem.writeInt(u32, out[off..][0..4], self.ns, .little);
            std.mem.writeInt(u32, out[off + 4 ..][0..4], self.nr, .little);
            std.mem.writeInt(u32, out[off + 8 ..][0..4], self.pn, .little);
            off += 12;
            if (self.dhr) |k| {
                out[off..][0..key_length].* = k;
                off += key_length;
            }
            if (self.cks) |k| {
                out[off..][0..chain_key_length].* = k;
                off += chain_key_length;
            }
            if (self.ckr) |k| {
                out[off..][0..chain_key_length].* = k;
                off += chain_key_length;
            }
            if (comptime is_chains) {
                std.mem.writeInt(u32, out[off..][0..4], self.chain_count, .little);
                off += 4;
                for (self.chains[0..self.chain_count]) |*c| {
                    out[off..][0..key_length].* = c.dh;
                    out[off + key_length ..][0..chain_key_length].* = c.ck;
                    std.mem.writeInt(u32, out[off + 64 ..][0..4], c.n, .little);
                    std.mem.writeInt(u32, out[off + 68 ..][0..4], c.nkeys, .little);
                    off += chain_head_length;
                    for (c.keys[0..c.nkeys]) |k| {
                        std.mem.writeInt(u32, out[off..][0..4], k.n, .little);
                        out[off + 4 ..][0..message_key_length].* = k.mk;
                        off += chain_key_entry_length;
                    }
                }
            } else {
                const count = self.mkskipped.count();
                std.debug.assert(count <= store_cap);
                std.mem.writeInt(u32, out[off..][0..4], @intCast(count), .little);
                off += 4;
                if (evicts) {
                    // Oldest first: the order is state (it decides what is evicted next).
                    std.debug.assert(self.skip_order.items.len == count);
                    for (self.skip_order.items) |k| {
                        out[off..][0..key_length].* = k.dh;
                        std.mem.writeInt(u32, out[off + key_length ..][0..4], k.n, .little);
                        out[off + key_length + 4 ..][0..message_key_length].* = self.mkskipped.get(k).?;
                        off += skipped_entry_length;
                    }
                } else {
                    var it = self.mkskipped.iterator();
                    while (it.next()) |e| {
                        out[off..][0..key_length].* = e.key_ptr.dh;
                        std.mem.writeInt(u32, out[off + key_length ..][0..4], e.key_ptr.n, .little);
                        out[off + key_length + 4 ..][0..message_key_length].* = e.value_ptr.*;
                        off += skipped_entry_length;
                    }
                }
            }
            std.debug.assert(off == total);
            return out[0..total];
        }

        /// Rebuilds a state from `toBytes` output into `out` (written only on
        /// success; the caller then owns it and calls `deinit`). Every length is
        /// checked before anything is read or allocated; the allocation is the
        /// skipped-key table sized from a count already proved to fit `bytes`
        /// and the suite's limit (`.chains`: no allocation at all). On every error
        /// path the partially built table is zeroed and freed. The caller's
        /// `bytes` (secret) stay the caller's to zero. The DH public key is
        /// re-derived from the stored secret.
        pub fn fromBytes(allocator: std.mem.Allocator, bytes: []const u8, out: *Self) DecodeError!void {
            return burn.run(burn.ratchet_burn, DecodeError!void, fromBytesBody, .{ allocator, bytes, out });
        }

        fn take(bytes: []const u8, off: *usize, n: usize) error{InvalidState}![]const u8 {
            if (bytes.len - off.* < n) return error.InvalidState;
            const s = bytes[off.*..][0..n];
            off.* += n;
            return s;
        }

        fn fromBytesBody(allocator: std.mem.Allocator, bytes: []const u8, out: *Self) DecodeError!void {
            var off: usize = 0;
            const head = try take(bytes, &off, 1);
            if (head[0] != format_version) return error.InvalidState;
            if (comptime !legacy) {
                const t = try take(bytes, &off, 8);
                if (!std.mem.eql(u8, t, &name_tag)) return error.InvalidState;
            }
            const flags = (try take(bytes, &off, 1))[0];
            if (flags & ~(flag_dhr | flag_cks | flag_ckr) != 0) return error.InvalidState;

            var sk: [key_length]u8 = (try take(bytes, &off, key_length))[0..key_length].*;
            var rk: [root_key_length]u8 = (try take(bytes, &off, root_key_length))[0..root_key_length].*;
            const ad: [suite.ad_length]u8 = (try take(bytes, &off, suite.ad_length))[0..suite.ad_length].*;
            const counters = try take(bytes, &off, 12);
            var dhr: ?[key_length]u8 = null;
            var cks: ?[chain_key_length]u8 = null;
            var ckr: ?[chain_key_length]u8 = null;
            var chains_local: [n_chains]Chain = emptyChains();
            defer {
                std.crypto.secureZero(u8, &sk);
                std.crypto.secureZero(u8, &rk);
                if (cks) |*k| std.crypto.secureZero(u8, k);
                if (ckr) |*k| std.crypto.secureZero(u8, k);
                std.crypto.secureZero(u8, std.mem.asBytes(&chains_local));
            }
            if (flags & flag_dhr != 0) dhr = (try take(bytes, &off, key_length))[0..key_length].*;
            if (flags & flag_cks != 0) cks = (try take(bytes, &off, chain_key_length))[0..chain_key_length].*;
            if (flags & flag_ckr != 0) ckr = (try take(bytes, &off, chain_key_length))[0..chain_key_length].*;
            // A RECEIVING chain is keyed to a remote ratchet key, so `CKr` without
            // `DHr` is not a state `decrypt` can have produced. A sending chain
            // without one is: `initSenderFromChain` (Olm's Alice before her first
            // reply) has `CKs` and no `DHr`, and its encoding must load again.
            if (dhr == null and ckr != null) return error.InvalidState;

            const count_raw = std.mem.readInt(u32, (try take(bytes, &off, 4))[0..4], .little);

            if (comptime is_chains) {
                // No `CKr` in this model, and the newest chain IS `DHr`.
                if (ckr != null) return error.InvalidState;
                if (count_raw > n_chains) return error.InvalidState;
                const count: usize = count_raw;
                for (0..count) |i| {
                    const h = try take(bytes, &off, chain_head_length);
                    const c = &chains_local[i];
                    c.dh = h[0..key_length].*;
                    c.ck = h[key_length..][0..chain_key_length].*;
                    c.n = std.mem.readInt(u32, h[64..][0..4], .little);
                    const nk = std.mem.readInt(u32, h[68..][0..4], .little);
                    if (nk > n_keys) return error.InvalidState;
                    c.nkeys = nk;
                    for (0..nk) |j| {
                        const e = try take(bytes, &off, chain_key_entry_length);
                        const idx = std.mem.readInt(u32, e[0..4], .little);
                        // A stored key is one that was skipped: it lies behind `n`.
                        if (idx >= c.n) return error.InvalidState;
                        for (c.keys[0..j]) |prev| if (prev.n == idx) return error.InvalidState;
                        c.keys[j] = .{ .n = idx, .mk = e[4..][0..message_key_length].* };
                    }
                    for (chains_local[0..i]) |prev| if (std.mem.eql(u8, &prev.dh, &c.dh)) return error.InvalidState;
                }
                if (off != bytes.len) return error.InvalidState;
                if (count > 0 and (dhr == null or !std.mem.eql(u8, &dhr.?, &chains_local[count - 1].dh)))
                    return error.InvalidState;
                out.* = .{
                    .dhs = .{ .secret_key = sk, .public_key = X25519.recoverPublicKey(sk) },
                    .dhr = dhr,
                    .rk = rk,
                    .cks = cks,
                    .ckr = null,
                    .ns = std.mem.readInt(u32, counters[0..4], .little),
                    .nr = std.mem.readInt(u32, counters[4..8], .little),
                    .pn = std.mem.readInt(u32, counters[8..12], .little),
                    .ad = ad,
                    .mkskipped = .empty,
                    .skip_order = .empty,
                    .chains = chains_local,
                    .chain_count = count_raw,
                };
                return;
            }

            if (count_raw > store_cap) return error.InvalidState;
            const count: usize = count_raw;
            // Exactly the entries and nothing after them (`count` is capped, no overflow).
            if (bytes.len - off != count * skipped_entry_length) return error.InvalidState;

            var map: std.AutoHashMapUnmanaged(SkippedKey, [message_key_length]u8) = .empty;
            errdefer {
                var it = map.valueIterator();
                while (it.next()) |mk| std.crypto.secureZero(u8, mk);
                map.deinit(allocator);
            }
            try map.ensureTotalCapacity(allocator, count_raw);
            var order: std.ArrayListUnmanaged(SkippedKey) = .empty;
            errdefer order.deinit(allocator);
            if (evicts) try order.ensureTotalCapacity(allocator, count);
            for (0..count) |_| {
                const e = try take(bytes, &off, skipped_entry_length);
                const key: SkippedKey = .{
                    .dh = e[0..key_length].*,
                    .n = std.mem.readInt(u32, e[key_length..][0..4], .little),
                };
                const gop = map.getOrPutAssumeCapacity(key);
                if (gop.found_existing) return error.InvalidState;
                gop.value_ptr.* = e[key_length + 4 ..][0..message_key_length].*;
                if (evicts) order.appendAssumeCapacity(key);
            }

            out.* = .{
                .dhs = .{ .secret_key = sk, .public_key = X25519.recoverPublicKey(sk) },
                .dhr = dhr,
                .rk = rk,
                .cks = cks,
                .ckr = ckr,
                .ns = std.mem.readInt(u32, counters[0..4], .little),
                .nr = std.mem.readInt(u32, counters[4..8], .little),
                .pn = std.mem.readInt(u32, counters[8..12], .little),
                .ad = ad,
                .mkskipped = map,
                .skip_order = order,
                .chains = chains_local,
                .chain_count = 0,
            };
        }

        /// `evict_oldest` commit: the newest `store_cap` of the old and new keys
        /// survive, the rest are zeroed and dropped oldest first — the same end
        /// state as python-doubleratchet adding the keys one by one and
        /// discarding its oldest on overflow. Infallible: capacity was reserved.
        fn commitEvicting(self: *Self, pending: []const SkippedEntry) void {
            // More new keys than the store holds: only the newest `store_cap` stay
            // (the older pending ones are zeroed by the caller's defer).
            const start = pending.len -| store_cap;
            const fresh = pending[start..];
            // A peer that reuses a ratchet key makes us skip the same (key, n)
            // again: the older entry goes, from the table and from the order,
            // which must stay one entry per stored key.
            var repeated = false;
            for (fresh) |e| if (self.mkskipped.contains(e.key)) {
                self.dropSkipped(e.key);
                repeated = true;
            };
            if (repeated) {
                var kept: usize = 0;
                for (self.skip_order.items) |k| if (self.mkskipped.contains(k)) {
                    self.skip_order.items[kept] = k;
                    kept += 1;
                };
                self.skip_order.shrinkRetainingCapacity(kept);
            }
            const overflow = (self.mkskipped.count() + fresh.len) -| store_cap;
            for (self.skip_order.items[0..overflow]) |old| self.dropSkipped(old);
            if (overflow > 0) self.skip_order.replaceRangeAssumeCapacity(0, overflow, &.{});
            for (fresh) |e| {
                self.mkskipped.putAssumeCapacity(e.key, e.mk);
                self.skip_order.appendAssumeCapacity(e.key);
            }
        }

        /// Removes a stored key and zeroes its slot IN the table first: the map's
        /// own removal only marks the slot as a tombstone and leaves the bytes.
        fn dropSkipped(self: *Self, key: SkippedKey) void {
            if (self.mkskipped.getPtr(key)) |mk| {
                std.crypto.secureZero(u8, mk);
                _ = self.mkskipped.remove(key);
            }
        }

        /// `ensureUnusedCapacity` for the skipped-key table without leaving live
        /// keys in a freed table: when the table must grow, the keys move into a
        /// new one and the old one is zeroed before it is freed.
        fn reserveSkippedWiping(self: *Self, allocator: std.mem.Allocator, additional: usize) std.mem.Allocator.Error!void {
            if (additional <= self.mkskipped.available) return;
            var bigger: std.AutoHashMapUnmanaged(SkippedKey, [message_key_length]u8) = .empty;
            try bigger.ensureTotalCapacity(allocator, @intCast(self.mkskipped.count() + additional));
            var it = self.mkskipped.iterator();
            while (it.next()) |kv| {
                bigger.putAssumeCapacity(kv.key_ptr.*, kv.value_ptr.*);
                std.crypto.secureZero(u8, kv.value_ptr);
            }
            self.mkskipped.deinit(allocator);
            self.mkskipped = bigger;
        }

        fn removeSkipped(self: *Self, key: SkippedKey) void {
            self.dropSkipped(key);
            if (evicts) {
                for (self.skip_order.items, 0..) |k, i| {
                    if (std.meta.eql(k, key)) {
                        _ = self.skip_order.orderedRemove(i);
                        break;
                    }
                }
            }
        }
    };
}

/// The default suite's session — this module's original API, unchanged.
pub const State = Session(default_suite);

const no_mac: []const u8 = &.{};

// ── the mutable scalar state, copied for transactional decrypt ──────────

const Scalars = struct {
    dhs: X25519.KeyPair,
    dhr: ?[key_length]u8,
    rk: [root_key_length]u8,
    cks: ?[chain_key_length]u8,
    ckr: ?[chain_key_length]u8,
    ns: u32,
    nr: u32,
    pn: u32,

    fn from(s: anytype) Scalars {
        return .{
            .dhs = s.dhs,
            .dhr = s.dhr,
            .rk = s.rk,
            .cks = s.cks,
            .ckr = s.ckr,
            .ns = s.ns,
            .nr = s.nr,
            .pn = s.pn,
        };
    }

    fn zeroize(w: *Scalars) void {
        std.crypto.secureZero(u8, &w.rk);
        std.crypto.secureZero(u8, &w.dhs.secret_key);
        if (w.cks) |*ck| std.crypto.secureZero(u8, ck);
        if (w.ckr) |*ck| std.crypto.secureZero(u8, ck);
    }

    fn commitTo(w: *const Scalars, s: anytype) void {
        s.dhs = w.dhs;
        s.dhr = w.dhr;
        s.rk = w.rk;
        s.cks = w.cks;
        s.ckr = w.ckr;
        s.ns = w.ns;
        s.nr = w.nr;
        s.pn = w.pn;
    }
};

/// Skip (and stash) message keys of the CURRENT receiving chain up to
/// `until` (spec SkipMessageKeys). Fails closed if `until` is behind our
/// position with no derivable key, if it would exceed `max_skip_v` in one
/// step, or if the store would exceed `max_store`. The DoS caps are
/// checked before any `KDF_CK`/allocation.
fn skipMessageKeys(
    comptime max_skip_v: u32,
    comptime max_store: usize,
    work: *Scalars,
    allocator: std.mem.Allocator,
    pending: *std.ArrayList(SkippedEntry),
    store_len: usize,
    until: u32,
) DecryptError!void {
    if (work.ckr == null) {
        // No receiving chain yet: the only non-skip case is "nothing to
        // skip" (until == nr, e.g. header.pn == 0 on the very first
        // receive). Anything else means the key is unavailable.
        if (until == work.nr) return;
        return error.MessageKeyNotAvailable;
    }
    if (until < work.nr) return error.MessageKeyNotAvailable; // replay / consumed
    if (until - work.nr > max_skip_v) return error.TooManySkippedMessages;
    while (work.nr < until) : (work.nr += 1) {
        if (store_len + pending.items.len >= max_store) return error.TooManySkippedMessages;
        const step = kdfCk(work.ckr.?);
        try appendWiping(pending, allocator, .{
            .key = .{ .dh = work.dhr.?, .n = work.nr },
            .mk = step.mk,
        });
        work.ckr = step.ck;
    }
}

/// `pending.append` that never frees a buffer holding message keys unzeroed:
/// on growth the entries move to a new buffer and the old one is zeroed first.
fn appendWiping(pending: *std.ArrayList(SkippedEntry), allocator: std.mem.Allocator, e: SkippedEntry) std.mem.Allocator.Error!void {
    if (pending.items.len == pending.capacity) {
        const new_cap = @max(16, pending.capacity * 2);
        const buf = try allocator.alloc(SkippedEntry, new_cap);
        @memcpy(buf[0..pending.items.len], pending.items);
        const old = pending.allocatedSlice();
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(old));
        allocator.free(old);
        pending.items = buf[0..pending.items.len];
        pending.capacity = new_cap;
    }
    pending.appendAssumeCapacity(e);
}

/// DH ratchet step (spec DHRatchet): reset counters, adopt the sender's new
/// ratchet public key, derive the new RECEIVING chain from a DH with our
/// current key, then generate a fresh sending keypair and derive the new
/// SENDING chain. The caller rotates `PN` first where the model has one.
fn dhRatchet(comptime info: []const u8, work: *Scalars, remote_dh: [key_length]u8, io: std.Io) DecryptError!void {
    work.ns = 0;
    work.nr = 0;
    work.dhr = remote_dh;

    const dh_recv = X25519.scalarmult(work.dhs.secret_key, remote_dh) catch
        return error.KeyAgreementFailed;
    // The post-compromise-security half of the ratchet: this is the key
    // whose freshness is supposed to lock an attacker who learned the old
    // state back out. Drawn from a degraded seed it locks nobody out.
    var new_dhs: X25519.KeyPair = undefined;
    generateKeyPair(io, &new_dhs);
    defer std.crypto.secureZero(u8, &new_dhs.secret_key);
    const dh_send = X25519.scalarmult(new_dhs.secret_key, remote_dh) catch
        return error.KeyAgreementFailed;

    const step = rootRatchetWithInfo(info, work.rk, dh_recv, dh_send);
    work.dhs = new_dhs;
    work.rk = step.rk;
    work.ckr = step.ckr;
    work.cks = step.cks;
}

// ── KDFs (spec §5.2) ────────────────────────────────────────────────────

const RkStep = struct { rk: [root_key_length]u8, ck: [chain_key_length]u8 };
const CkStep = struct { ck: [chain_key_length]u8, mk: [message_key_length]u8 };

/// `KDF_RK` with the HKDF `info` left open. The spec makes `info`
/// application-defined, so it is the ONE part of `KDF_RK` on which two
/// correct implementations legitimately differ — everything else (root key as
/// the Extract SALT and the DH output as the IKM, **not** the reverse; a
/// 64-byte Expand; the `RK' ‖ CK` split in that order) is fixed by §5.2 and is
/// exactly where a self-consistent implementation can diverge invisibly.
/// Parameterising `info` is what lets `interop_vectors.zig`'s libsignal bytes
/// check that fixed part byte-for-byte against the real production code path;
/// `kdfRk` below pins this module's own constant.
fn kdfRkWithInfo(comptime info: []const u8, rk: [root_key_length]u8, dh_out: [key_length]u8) RkStep {
    const prk = HkdfSha256.extract(&rk, &dh_out);
    var okm: [root_key_length + chain_key_length]u8 = undefined;
    HkdfSha256.expand(&okm, info, prk);
    const result: RkStep = .{ .rk = okm[0..root_key_length].*, .ck = okm[root_key_length..].* };
    std.crypto.secureZero(u8, &okm);
    return result;
}

/// `KDF_RK(RK, dh_out)` = HKDF-SHA256(salt = RK, ikm = dh_out,
/// info = kdf_rk_info) -> 64 bytes -> `RK' ‖ CK`.
fn kdfRk(rk: [root_key_length]u8, dh_out: [key_length]u8) RkStep {
    return kdfRkWithInfo(kdf_rk_info, rk, dh_out);
}

const RootRatchetStep = struct {
    rk: [root_key_length]u8,
    ckr: [chain_key_length]u8,
    cks: [chain_key_length]u8,
};

/// The ROOT half of a DH ratchet step: two chained `KDF_RK` calls, the
/// receiving chain first, with the root key threaded from the first into the
/// second. The ORDER matters and is not observable from a self-consistent
/// round trip — swapping the two DH outputs, or feeding the original `RK`
/// into the second call instead of the freshly derived one, leaves Alice and
/// Bob agreeing with each other while diverging from every other
/// implementation. `interop_vectors.zig` anchors it against libsignal's
/// `RootKey::create_chain` pair. (For Olm the same two calls are what
/// vodozemac's `RootKey::advance` on receive and `RemoteRootKey::advance` on
/// the next send compute, one after the other.)
fn rootRatchetWithInfo(
    comptime info: []const u8,
    rk: [root_key_length]u8,
    dh_recv: [key_length]u8,
    dh_send: [key_length]u8,
) RootRatchetStep {
    const recv = kdfRkWithInfo(info, rk, dh_recv);
    const send = kdfRkWithInfo(info, recv.rk, dh_send);
    return .{ .rk = send.rk, .ckr = recv.ck, .cks = send.ck };
}

fn rootRatchet(
    rk: [root_key_length]u8,
    dh_recv: [key_length]u8,
    dh_send: [key_length]u8,
) RootRatchetStep {
    return rootRatchetWithInfo(kdf_rk_info, rk, dh_recv, dh_send);
}

/// `KDF_CK(CK)` = HMAC-SHA256 keyed by `CK`: `HMAC(CK, 0x01) -> MK`,
/// `HMAC(CK, 0x02) -> CK'` (spec's exact recommended constants).
fn kdfCk(ck: [chain_key_length]u8) CkStep {
    var mk: [message_key_length]u8 = undefined;
    var next: [chain_key_length]u8 = undefined;
    HmacSha256.create(&mk, &[_]u8{0x01}, &ck);
    HmacSha256.create(&next, &[_]u8{0x02}, &ck);
    return .{ .ck = next, .mk = mk };
}

// ── AEAD (ChaCha20-Poly1305 over an MK-derived key/nonce) ───────────────

const KeyNonce = struct { key: [aead_key_length]u8, nonce: [aead_nonce_length]u8 };

/// Expand `MK` into an AEAD key + nonce (never uses `MK` as a raw cipher
/// key). `MK` is a uniform HMAC output, so it serves directly as the
/// HKDF PRK for a single Expand.
fn aeadKeyNonceWith(comptime info: []const u8, mk: [message_key_length]u8) KeyNonce {
    var okm: [aead_key_length + aead_nonce_length]u8 = undefined;
    HkdfSha256.expand(&okm, info, mk);
    const result: KeyNonce = .{
        .key = okm[0..aead_key_length].*,
        .nonce = okm[aead_key_length..].*,
    };
    std.crypto.secureZero(u8, &okm);
    return result;
}

fn aeadKeyNonce(mk: [message_key_length]u8) KeyNonce {
    return aeadKeyNonceWith(aead_info, mk);
}

fn aeadAadFor(comptime ad_len: usize, header: Header, ad: [ad_len]u8) [ad_len + Header.encoded_length]u8 {
    var aad: [ad_len + Header.encoded_length]u8 = undefined;
    aad[0..ad_len].* = ad;
    aad[ad_len..].* = header.toBytes();
    return aad;
}

fn aeadAad(header: Header, ad: [associated_data_length]u8) [associated_data_length + Header.encoded_length]u8 {
    return aeadAadFor(associated_data_length, header, ad);
}

/// Returns `ciphertext ‖ tag` (heap-owned).
fn aeadSealWith(
    comptime info: []const u8,
    comptime ad_len: usize,
    allocator: std.mem.Allocator,
    mk: [message_key_length]u8,
    header: Header,
    plaintext: []const u8,
    ad: [ad_len]u8,
) std.mem.Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, plaintext.len + tag_length);
    var kn = aeadKeyNonceWith(info, mk);
    defer std.crypto.secureZero(u8, &kn.key);
    const aad = aeadAadFor(ad_len, header, ad);
    var tag: [tag_length]u8 = undefined;
    ChaCha20Poly1305.encrypt(out[0..plaintext.len], &tag, plaintext, &aad, kn.nonce, kn.key);
    out[plaintext.len..][0..tag_length].* = tag;
    return out;
}

fn aeadSeal(
    allocator: std.mem.Allocator,
    mk: [message_key_length]u8,
    header: Header,
    plaintext: []const u8,
    ad: [associated_data_length]u8,
) std.mem.Allocator.Error![]u8 {
    return aeadSealWith(aead_info, associated_data_length, allocator, mk, header, plaintext, ad);
}

/// Opens `ciphertext ‖ tag`. Fail-closed: a bad tag, wrong AD, or a
/// too-short buffer all return `error.MessageAuthenticationFailed` and
/// leak no partial plaintext.
fn aeadOpenWith(
    comptime info: []const u8,
    comptime ad_len: usize,
    allocator: std.mem.Allocator,
    mk: [message_key_length]u8,
    header: Header,
    ciphertext: []const u8,
    ad: [ad_len]u8,
) DecryptError![]u8 {
    if (ciphertext.len < tag_length) return error.MessageAuthenticationFailed;
    const ct_len = ciphertext.len - tag_length;
    const tag: [tag_length]u8 = ciphertext[ct_len..][0..tag_length].*;

    var kn = aeadKeyNonceWith(info, mk);
    defer std.crypto.secureZero(u8, &kn.key);
    const aad = aeadAadFor(ad_len, header, ad);

    const pt = try allocator.alloc(u8, ct_len);
    ChaCha20Poly1305.decrypt(pt, ciphertext[0..ct_len], tag, &aad, kn.nonce, kn.key) catch {
        allocator.free(pt);
        return error.MessageAuthenticationFailed;
    };
    return pt;
}

fn aeadOpen(
    allocator: std.mem.Allocator,
    mk: [message_key_length]u8,
    header: Header,
    ciphertext: []const u8,
    ad: [associated_data_length]u8,
) DecryptError![]u8 {
    return aeadOpenWith(aead_info, associated_data_length, allocator, mk, header, ciphertext, ad);
}

// ── AES-256-CBC + HMAC-SHA256 key material (Olm, OMEMO) ─────────────────

/// `enc_key(32) ‖ auth_key(32) ‖ iv(16)` = HKDF-SHA256(salt = 32 zero bytes,
/// ikm = MK, `info`, 80 bytes) — Olm spec "Message encryption" (`"OLM_KEYS"`),
/// XEP-0384 `ENCRYPT` (`"OMEMO Message Key Material"`).
const CbcKeys = struct { enc: [32]u8, auth: [32]u8, iv: [16]u8 };

fn cbcKeys(comptime info: []const u8, mk: [message_key_length]u8) CbcKeys {
    const zero_salt: [32]u8 = @splat(0);
    var prk = HkdfSha256.extract(&zero_salt, &mk);
    defer std.crypto.secureZero(u8, &prk);
    var okm: [80]u8 = undefined;
    defer std.crypto.secureZero(u8, &okm);
    HkdfSha256.expand(&okm, info, prk);
    return .{ .enc = okm[0..32].*, .auth = okm[32..64].*, .iv = okm[64..80].* };
}

// ═══════════════════════════════════════════════════════════════════════
// tests
// ═══════════════════════════════════════════════════════════════════════

const testing = std.testing;
const shim = @import("test_shim.zig");

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(testing.allocator, .{});
}

/// Seed a fresh Alice/Bob ratchet pair from a shared secret and associated
/// data, as a key agreement would hand them over. Bob's ratchet keypair is
/// his signed-prekey keypair (the standard Signal binding: the Double
/// Ratchet's initial DH key is the X3DH signed prekey). The tests here use
/// plain random bytes for `SK`/`AD`; `end_to_end_test.zig` drives the same
/// ratchet from a live X3DH agreement.
fn seedSession(io: std.Io) !struct { alice: State, bob: State } {
    var sk: [shared_secret_length]u8 = undefined;
    var ad: [associated_data_length]u8 = undefined;
    io.random(&sk);
    io.random(&ad);
    const bob_spk_kp = X25519.KeyPair.generate(io);

    const alice = try shim.State.initAlice(sk, ad, bob_spk_kp.public_key, io);
    const bob = shim.State.initBob(sk, ad, bob_spk_kp);
    return .{ .alice = alice, .bob = bob };
}

/// Send `plaintext` from `sender` to `receiver`, asserting round-trip.
fn sendRecv(sender: *State, receiver: *State, plaintext: []const u8, io: std.Io) !void {
    const alloc = testing.allocator;
    var msg = try sender.encrypt(alloc, plaintext);
    defer msg.deinit(alloc);
    const pt = try receiver.decrypt(alloc, msg.header, msg.ciphertext, io);
    defer alloc.free(pt);
    try testing.expectEqualSlices(u8, plaintext, pt);
}

// ── differential: swapping std's AEAD for `chachapoly` moved nothing ─────
//
// The ratchet's ciphertext format is `AEAD(k, n, plaintext, AD ‖ header)`
// with the key/nonce HKDF-expanded from the message key. There is no
// published vector for it (the Double Ratchet spec leaves the AEAD to the
// application), so the anchor for the swap has to be the OTHER implementation
// of the same function: recompute `aeadSeal`'s exact output with std's AEAD
// and require byte-identity, over every length that crosses a ChaCha block
// boundary and over the associated data the header actually contributes.
test "differential: aeadSeal/aeadOpen are byte-identical under chachapoly and std" {
    try testing.expectEqual(StdChaCha20Poly1305.key_length, ChaCha20Poly1305.key_length);
    try testing.expectEqual(StdChaCha20Poly1305.nonce_length, ChaCha20Poly1305.nonce_length);
    try testing.expectEqual(StdChaCha20Poly1305.tag_length, ChaCha20Poly1305.tag_length);

    const mk: [message_key_length]u8 = @splat(0x5A);
    const ad: [associated_data_length]u8 = @splat(0x3C);
    const header: Header = .{ .dh = @splat(0x77), .pn = 4321, .n = 1234 };

    var plaintext: [600]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x516E_A100);
    prng.random().bytes(&plaintext);

    var theirs: [600 + tag_length]u8 = undefined;

    for ([_]usize{ 0, 1, 15, 63, 64, 65, 127, 128, 511, 512, 513, 600 }) |len| {
        const ours = try aeadSeal(testing.allocator, mk, header, plaintext[0..len], ad);
        defer testing.allocator.free(ours);

        // The std-side recomputation mirrors `aeadSeal` exactly: same derived
        // key/nonce, same AAD assembly, tag appended after the ciphertext.
        var kn = aeadKeyNonce(mk);
        defer std.crypto.secureZero(u8, &kn.key);
        const aad = aeadAad(header, ad);
        var tag: [tag_length]u8 = undefined;
        StdChaCha20Poly1305.encrypt(theirs[0..len], &tag, plaintext[0..len], &aad, kn.nonce, kn.key);
        theirs[len..][0..tag_length].* = tag;

        try testing.expectEqualSlices(u8, theirs[0 .. len + tag_length], ours);

        // …and `aeadOpen` (chachapoly) accepts the ciphertext std produced.
        const back = try aeadOpen(testing.allocator, mk, header, theirs[0 .. len + tag_length], ad);
        defer testing.allocator.free(back);
        try testing.expectEqualSlices(u8, plaintext[0..len], back);
    }
}

test "header codec round-trips; fromBytes rejects wrong length" {
    const h: Header = .{ .dh = @as([32]u8, @splat(0xAB)), .pn = 7, .n = 42 };
    const bytes = h.toBytes();
    try testing.expectEqual(@as(usize, 40), bytes.len);
    const back = try Header.fromBytes(&bytes);
    try testing.expectEqual(h.pn, back.pn);
    try testing.expectEqual(h.n, back.n);
    try testing.expectEqualSlices(u8, &h.dh, &back.dh);
    // Truncated / oversized headers fail closed (parse error).
    try testing.expectError(error.InvalidHeader, Header.fromBytes(bytes[0..39]));
    try testing.expectError(error.InvalidHeader, Header.fromBytes(&(@as([41]u8, @splat(0)))));
}

test "KDF_CK uses distinct 0x01/0x02 constants (MK != CK', both != input)" {
    const ck: [32]u8 = @as([32]u8, @splat(0x11));
    const step = kdfCk(ck);
    try testing.expect(!std.mem.eql(u8, &step.mk, &step.ck));
    try testing.expect(!std.mem.eql(u8, &step.mk, &ck));
    try testing.expect(!std.mem.eql(u8, &step.ck, &ck));
}

test "full interleaved session seeded from X3DH forces repeated DH ratchets" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(testing.allocator);
    defer bob.deinit(testing.allocator);

    // Alice must send first (Bob has no sending chain until he receives).
    try testing.expectError(error.NotInitializedForSending, bob.encrypt(testing.allocator, "nope"));

    // Alternate directions repeatedly — every direction switch is a fresh
    // DH ratchet on both sides, plus several messages within each chain.
    try sendRecv(&alice, &bob, "a0", io);
    try sendRecv(&alice, &bob, "a1", io);
    try sendRecv(&bob, &alice, "b0", io); // Bob ratchets in, then sends
    try sendRecv(&bob, &alice, "b1", io);
    try sendRecv(&alice, &bob, "a2", io); // Alice ratchets
    try sendRecv(&bob, &alice, "b2", io); // Bob ratchets
    try sendRecv(&alice, &bob, "a3", io);
    try sendRecv(&alice, &bob, "a4", io);
    try sendRecv(&bob, &alice, "b3", io);

    // Both stores should have drained back to empty (all in-order).
    try testing.expectEqual(@as(usize, 0), alice.mkskipped.count());
    try testing.expectEqual(@as(usize, 0), bob.mkskipped.count());
}

test "out-of-order within a chain: later message decrypts, earlier ones from store" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    // Alice produces three messages in one chain.
    var m0 = try alice.encrypt(alloc, "m0");
    defer m0.deinit(alloc);
    var m1 = try alice.encrypt(alloc, "m1");
    defer m1.deinit(alloc);
    var m2 = try alice.encrypt(alloc, "m2");
    defer m2.deinit(alloc);

    // Deliver 2, 0, 1.
    const p2 = try bob.decrypt(alloc, m2.header, m2.ciphertext, io);
    defer alloc.free(p2);
    try testing.expectEqualSlices(u8, "m2", p2);
    try testing.expectEqual(@as(usize, 2), bob.mkskipped.count()); // m0, m1 stashed

    const p0 = try bob.decrypt(alloc, m0.header, m0.ciphertext, io);
    defer alloc.free(p0);
    try testing.expectEqualSlices(u8, "m0", p0);

    const p1 = try bob.decrypt(alloc, m1.header, m1.ciphertext, io);
    defer alloc.free(p1);
    try testing.expectEqualSlices(u8, "m1", p1);
    try testing.expectEqual(@as(usize, 0), bob.mkskipped.count()); // drained
}

test "out-of-order across a DH-ratchet boundary" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    try sendRecv(&alice, &bob, "a0", io); // chain 1
    try sendRecv(&bob, &alice, "b0", io); // Bob ratchets & replies; Alice ratchets

    // Alice's NEW chain (chain 2): two messages n=0, n=1.
    var a1 = try alice.encrypt(alloc, "a1");
    defer a1.deinit(alloc);
    var a2 = try alice.encrypt(alloc, "a2");
    defer a2.deinit(alloc);

    // Deliver a2 (n=1) first: Bob must DH-ratchet into chain 2 AND skip
    // n=0 within it, stashing a1's key across the ratchet boundary.
    const p2 = try bob.decrypt(alloc, a2.header, a2.ciphertext, io);
    defer alloc.free(p2);
    try testing.expectEqualSlices(u8, "a2", p2);
    try testing.expectEqual(@as(usize, 1), bob.mkskipped.count());

    const p1 = try bob.decrypt(alloc, a1.header, a1.ciphertext, io);
    defer alloc.free(p1);
    try testing.expectEqualSlices(u8, "a1", p1);
    try testing.expectEqual(@as(usize, 0), bob.mkskipped.count());
}

test "MAX_SKIP: a header claiming a huge N is rejected without OOM" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    // Establish Bob's receiving chain (dhr + ckr set, nr = 1).
    try sendRecv(&alice, &bob, "a0", io);

    // Forge a header in the SAME chain but far beyond max_skip.
    const forged: Header = .{ .dh = bob.dhr.?, .pn = 0, .n = max_skip + 2 };
    var dummy_ct: [tag_length + 4]u8 = @as([tag_length + 4]u8, @splat(0));
    try testing.expectError(
        error.TooManySkippedMessages,
        bob.decrypt(alloc, forged, &dummy_ct, io),
    );
    // State untouched: still no skipped keys, nr unchanged.
    try testing.expectEqual(@as(usize, 0), bob.mkskipped.count());
    try testing.expectEqual(@as(u32, 1), bob.nr);
}

/// Encrypt `count` messages from `sender` and return only the last one.
fn sendMany(sender: *State, count: usize) !Message {
    const alloc = testing.allocator;
    for (0..count - 1) |_| (try sender.encrypt(alloc, "x")).deinit(alloc);
    return sender.encrypt(alloc, "x");
}

test "MAX_SKIP: the skipped-key store holds exactly max_skip_store keys, not one more" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    // Two chains, each delivering only message n = max_skip: 2 * 1000 keys
    // stored, which is exactly the cap.
    for (0..2) |_| {
        const last = try sendMany(&alice, max_skip + 1);
        defer last.deinit(alloc);
        alloc.free(try bob.decrypt(alloc, last.header, last.ciphertext, io));
        try sendRecv(&bob, &alice, "turn", io);
    }
    try testing.expectEqual(max_skip_store, bob.mkskipped.count());

    // One more skipped key would be key number 2001.
    const over = try sendMany(&alice, 2);
    defer over.deinit(alloc);
    try testing.expectError(error.TooManySkippedMessages, bob.decrypt(alloc, over.header, over.ciphertext, io));
}

test "a receiving chain that does not exist yet is MessageKeyNotAvailable, not a zero key" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    // Alice already knows Bob's ratchet key but has no receiving chain under
    // it: a message claiming to come from that key has nothing to decrypt it.
    const header: Header = .{ .dh = alice.dhr.?, .pn = 0, .n = 0 };
    var ct: [tag_length + 4]u8 = @splat(0);
    try testing.expectError(error.MessageKeyNotAvailable, alice.decrypt(alloc, header, &ct, io));
}

test "tamper: flipped ciphertext, wrong AD, and truncated buffer all fail closed" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    var msg = try alice.encrypt(alloc, "secret payload");
    defer msg.deinit(alloc);

    // (a) Flipped ciphertext byte → auth fails, Bob's state untouched.
    {
        var tampered = try alloc.dupe(u8, msg.ciphertext);
        defer alloc.free(tampered);
        tampered[0] ^= 0x01;
        try testing.expectError(
            error.MessageAuthenticationFailed,
            bob.decrypt(alloc, msg.header, tampered, io),
        );
        try testing.expectEqual(@as(u32, 0), bob.nr); // no advance
        try testing.expectEqual(@as(?[key_length]u8, null), bob.dhr); // no ratchet
    }

    // (b) Wrong associated data (AD mixed into the AEAD tag).
    {
        var bob_bad_ad = bob;
        bob_bad_ad.ad[0] ^= 0xFF;
        // (bob and bob_bad_ad share the same mkskipped map handle; the
        // decrypt fails before touching it, so no double-free — bob.deinit
        // frees it once.)
        try testing.expectError(
            error.MessageAuthenticationFailed,
            bob_bad_ad.decrypt(alloc, msg.header, msg.ciphertext, io),
        );
    }

    // (c) Truncated ciphertext (shorter than the AEAD tag).
    {
        try testing.expectError(
            error.MessageAuthenticationFailed,
            bob.decrypt(alloc, msg.header, msg.ciphertext[0 .. tag_length - 1], io),
        );
    }

    // After all tampering, the genuine message still decrypts (state was
    // never corrupted by the failed attempts).
    const pt = try bob.decrypt(alloc, msg.header, msg.ciphertext, io);
    defer alloc.free(pt);
    try testing.expectEqualSlices(u8, "secret payload", pt);

    // (d) The header is authenticated too: in the same chain PN selects no
    // key, so only the AEAD's associated data can notice it was rewritten.
    {
        const msg2 = try alice.encrypt(alloc, "second");
        defer msg2.deinit(alloc);
        var header = msg2.header;
        header.pn +%= 1;
        try testing.expectError(
            error.MessageAuthenticationFailed,
            bob.decrypt(alloc, header, msg2.ciphertext, io),
        );
    }
}

test "replay of a consumed in-order message is not decryptable" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    var msg = try alice.encrypt(alloc, "once");
    defer msg.deinit(alloc);
    const pt = try bob.decrypt(alloc, msg.header, msg.ciphertext, io);
    defer alloc.free(pt);
    try testing.expectEqualSlices(u8, "once", pt);

    // Re-delivering the same message: its key was consumed (not stashed),
    // n is now behind nr with nothing in the store → not available.
    try testing.expectError(
        error.MessageKeyNotAvailable,
        bob.decrypt(alloc, msg.header, msg.ciphertext, io),
    );
}

const fuzzseed = @import("testkit").fuzz;

/// `Header.fromBytes` is an EXACT-length gate at `encoded_length` (40), so a
/// corpus of short strings only ever reaches `error.InvalidHeader`. These
/// seeds are 40 octets unless they are deliberately testing the gate itself.
const header_seeds = [_][]const u8{
    fuzzseed.seedHex(""), // the empty slice: exactly what the collapsed draw ran, for ever
    fuzzseed.seedHex(strRepeat("00", 40)), // all zeroes: a valid header naming dh = 0, pn = 0, n = 0
    fuzzseed.seedHex(strRepeat("ff", 40)), // ⭐ pn and n both 0xffffffff — the far end of `skipMessageKeys`'s arithmetic
    fuzzseed.seedHex(strRepeat("00", 32) ++ "00000000" ++ "01000000"), // n = 1, little-endian
    fuzzseed.seedHex(strRepeat("00", 32) ++ "01000000" ++ "00000000"), // pn = 1, n = 0
    fuzzseed.seedHex(strRepeat("00", 32) ++ "e8030000" ++ "e8030000"), // ⭐ pn = n = 1000 = `max_skip` exactly
    fuzzseed.seedHex(strRepeat("00", 32) ++ "e9030000" ++ "e9030000"), // ⭐ 1001: one past `max_skip`
    fuzzseed.seedHex(strRepeat("09", 32) ++ "ffffffff" ++ "00000000"), // pn saturated, n zero
    fuzzseed.seedHex(strRepeat("00", 39)), // 39 octets: one short of the gate
    fuzzseed.seedHex(strRepeat("00", 41)), // 41 octets: one over
    fuzzseed.seedHex(strRepeat("00", 48)), // the whole buffer, well over the gate
    fuzzseed.seedHex("2a"), // a single octet
};

test "fuzz: Header.fromBytes never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzHeaderFromBytes, .{ .corpus = &header_seeds });
}

fn fuzzHeaderFromBytes(_: void, smith: *std.testing.Smith) !void {
    var buf: [Header.encoded_length + 8]u8 = undefined;
    // ⚠ One `smith.slice`, never `bytes` then a ranged draw. `bytes` consumes
    // `@min(buf.len, in.len)` octets, so the ranged length that followed found
    // fewer than the eight it reads as a little-endian `u64` and returned the
    // range MINIMUM: `len` was 0 for every input this lane can carry, and
    // `fromBytes` refused it on the `bytes.len != encoded_length` line without
    // reading an octet. Measured over the corpus: 0 of 12 seeds
    // arrived non-empty and 0 headers decoded before; 11 and 8 after.
    const len: usize = smith.slice(&buf);
    const h = Header.fromBytes(buf[0..len]) catch return;
    _ = h;
}

test "corpus: every header seed reaches fromBytes, and the fields decoded are pinned" {
    // ⭐ `accepted > 0` would be a weak guard here and a pinned count is not
    // much better on its own: an all-zero 40-octet buffer is a perfectly legal
    // header, so a corpus that decoded nothing but zeroes would still score
    // full marks. The number the degenerate input cannot produce is the sum of
    // the `pn`/`n` counters actually read out of the octets.
    var nonempty: usize = 0;
    var decoded: usize = 0;
    var counter_sum: u64 = 0;
    var over_max_skip: usize = 0;
    for (header_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [Header.encoded_length + 8]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const h = Header.fromBytes(buf[0..len]) catch continue;
        decoded += 1;
        counter_sum += @as(u64, h.pn) + @as(u64, h.n);
        if (h.n > max_skip) over_max_skip += 1;
    }
    // One seed is deliberately the empty slice.
    try testing.expectEqual(header_seeds.len - 1, nonempty);
    // Measured. Before the draw was restructured all four were 0 —
    // the only input this target ever handed `fromBytes` was the empty slice.
    try testing.expectEqual(@as(usize, 7), decoded);
    try testing.expectEqual(@as(u64, 12884905889), counter_sum);
    try testing.expectEqual(@as(usize, 2), over_max_skip);
}

/// The whole wire message: the 40-octet header followed by the ciphertext.
/// One draw covers both, because two `smith.bytes` calls plus a ranged length
/// meant the ciphertext length was always 0 (see `fuzzDecrypt`).
const decrypt_buf_len = Header.encoded_length + 256;

/// `header ‖ ciphertext`. `Smith.slice` memsets the tail of the buffer to
/// zero, so a seed shorter than 40 octets still yields a well-formed header —
/// which is what makes the short seeds here about `decrypt` and not about
/// `Header.fromBytes`.
/// ⭐ The X25519 base point. An all-zero `dh` is a low-order point, so
/// `dhRatchet` refuses it with `error.IdentityElement` before the skip
/// counters are ever consulted — a corpus of zero headers cannot reach
/// `skipMessageKeys` at all, which is exactly what the measurement showed.
const base_point_hex = "09" ++ strRepeat("00", 31);

const decrypt_seeds = [_][]const u8{
    fuzzseed.seedHex(""), // exactly what the collapsed draws ran: a zero header and an empty ciphertext
    fuzzseed.seedHex(strRepeat("00", 40) ++ strRepeat("00", 16)), // a bare 16-octet Poly1305 tag, zero plaintext length
    fuzzseed.seedHex(strRepeat("00", 40) ++ strRepeat("ff", 16)), // the same length, all-ones tag
    fuzzseed.seedHex(strRepeat("00", 40) ++ strRepeat("00", 15)), // ⭐ one octet SHORT of a tag: the truncation branch of `aeadOpen`
    fuzzseed.seedHex(strRepeat("00", 32) ++ "00000000" ++ "01000000" ++ strRepeat("41", 32)), // n = 1: one key skipped before the open
    fuzzseed.seedHex(base_point_hex ++ "00000000" ++ "e8030000" ++ strRepeat("41", 32)), // ⭐ n = 1000 = `max_skip`: the largest skip that is allowed
    fuzzseed.seedHex(base_point_hex ++ "00000000" ++ "e9030000" ++ strRepeat("41", 32)), // ⭐ n = 1001: one past `max_skip` → `TooManySkippedMessages`
    fuzzseed.seedHex(strRepeat("00", 32) ++ "ffffffff" ++ "ffffffff" ++ strRepeat("41", 32)), // both counters saturated
    fuzzseed.seedHex(base_point_hex ++ "00000000" ++ "00000000" ++ strRepeat("41", 32)), // ⭐ a usable `dh`: the DH ratchet actually steps, instead of failing on an identity element
    fuzzseed.seedHex(base_point_hex ++ "01000000" ++ "02000000" ++ strRepeat("41", 32)), // a ratchet step that also skips in the previous chain
    fuzzseed.seedHex(strRepeat("00", 40) ++ strRepeat("41", 256)), // the ciphertext filling the buffer
    fuzzseed.seedHex(strRepeat("00", 40)), // header only: a zero-length ciphertext, which cannot even hold a tag
    fuzzseed.seedHex(strRepeat("ff", 40) ++ strRepeat("00", 16)), // an all-ones header
};

test "fuzz: decrypt (wire header+ciphertext) never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzDecrypt, .{ .corpus = &decrypt_seeds });
}

fn fuzzDecrypt(_: void, smith: *std.testing.Smith) !void {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    // A live, X3DH-seeded receiver session — `decrypt`'s untrusted-wire
    // surface is `header`/`ciphertext`, not the session setup itself.
    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    // ⚠ ONE draw for the whole wire message. It used to be three:
    // `smith.bytes(&header_bytes)`, then `smith.bytes(&ct_buf)`, then
    // `ct_len = smith.valueRangeAtMost(u16, 0, ct_buf.len)`. `bytes` consumes
    // `@min(buf.len, in.len)` octets, so by the time the ranged draw ran the
    // input was gone and it returned the range MINIMUM: **`ct_len` was 0 for
    // every input this lane can carry**, and `aeadOpen` — named in the comment
    // this replaces as the thing arbitrary ciphertext drives — was handed an
    // empty slice on every round, which it refuses for being shorter than the
    // 16-octet tag. `Smith.slice` memsets the tail, so the leading 40 octets
    // are always a well-formed header and the remainder is the ciphertext.
    // Measured over the corpus: 0 of 13 seeds carried a ciphertext
    // octet before, 11 after, and the `TooManySkippedMessages` guard had never
    // been reached.
    var raw: [decrypt_buf_len]u8 = undefined;
    const n: usize = smith.slice(&raw);
    const header = Header.fromBytes(raw[0..Header.encoded_length]) catch return;
    const ct = raw[Header.encoded_length..@max(n, Header.encoded_length)];

    // Arbitrary header.pn/header.n drive `skipMessageKeys`/`dhRatchet`;
    // arbitrary ciphertext drives `aeadOpen`. Every failure mode here must
    // be a typed `DecryptError`, never a panic/OOB — `self` (bob) is left
    // untouched on any error per `decrypt`'s transactional-commit doc.
    const pt = bob.decrypt(alloc, header, ct, io) catch return;
    alloc.free(pt);
}

test "corpus: every decrypt seed reaches decrypt, and the refusals it draws are pinned" {
    // ⭐ There is no accepting path to pin here and that is not a gap: a
    // frozen seed CANNOT produce a decryptable message, because `seedSession`
    // generates fresh X25519 keypairs on every round, so no ciphertext
    // written down today authenticates against tomorrow's session. What the
    // guard pins instead is that the corpus reaches distinct REFUSALS — the
    // empty-ciphertext round the collapsed harness ran could only ever produce
    // `MessageAuthenticationFailed`, so a second error kind is proof the
    // harness walked somewhere new.
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);

    var nonempty: usize = 0;
    var ct_octets: usize = 0;
    var too_many_skipped: usize = 0;
    var auth_failed: usize = 0;
    var accepted: usize = 0;
    for (decrypt_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [decrypt_buf_len]u8 = undefined;
        const n: usize = smith.slice(&raw);
        if (n != 0) nonempty += 1;
        const header = try Header.fromBytes(raw[0..Header.encoded_length]);
        const ct = raw[Header.encoded_length..@max(n, Header.encoded_length)];
        ct_octets += ct.len;
        if (bob.decrypt(alloc, header, ct, io)) |pt| {
            accepted += 1;
            alloc.free(pt);
        } else |e| switch (e) {
            error.TooManySkippedMessages => too_many_skipped += 1,
            error.MessageAuthenticationFailed => auth_failed += 1,
            else => {},
        }
    }
    // One seed is deliberately empty.
    try testing.expectEqual(decrypt_seeds.len - 1, nonempty);
    // Measured. Before the draws were restructured `ct_octets` was
    // 0 across the whole corpus, `TooManySkippedMessages` had never fired, and
    // `aeadOpen` was handed an empty slice every round — so the only refusal
    // this target had ever produced was the "shorter than the 16-octet tag"
    // one.
    try testing.expectEqual(@as(usize, 511), ct_octets);
    try testing.expectEqual(@as(usize, 1), too_many_skipped);
    try testing.expectEqual(@as(usize, 2), auth_failed);
    // No frozen seed can authenticate against a freshly generated session.
    try testing.expectEqual(@as(usize, 0), accepted);
}

// ── EXTERNAL interop: libsignal-captured KDF vectors ────────────────────
//
// Everything above this line is anchored by self-consistency and spec
// adherence: Alice and Bob agreeing with each other. That proves they share a
// convention, not that the convention is the Double Ratchet's (audit finding
// `signal` F1). The tests below are the first oracle in this file that fails
// INDEPENDENTLY of its author — the bytes come from libsignal. See
// `interop_vectors.zig` for provenance, licence reasoning, and why full
// per-message interop is deliberately out of scope.
//
// Frozen bytes: these run offline, need no Rust toolchain, and never skip.

const interop = @import("interop_vectors.zig");

fn hex32(hex_str: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex_str) catch unreachable;
    return out;
}

test "interop corpus is present and non-degenerate" {
    // A corpus that quietly shrank to nothing would leave every assertion
    // below vacuously green.
    try testing.expect(interop.chain_ladders.len >= 3);
    try testing.expect(interop.root_ratchets.len >= 3);
    for (interop.chain_ladders) |ladder| {
        try testing.expect(ladder.steps.len >= 5);
        // The ladder really is a chain: step 0 starts at the declared key and
        // each step's `ck` is the previous step's `next_ck`.
        try testing.expectEqualStrings(ladder.start_ck, ladder.steps[0].ck);
        for (ladder.steps[1..], ladder.steps[0 .. ladder.steps.len - 1]) |cur, prev| {
            try testing.expectEqualStrings(prev.next_ck, cur.ck);
        }
    }
}

test "interop (libsignal): kdfCk reproduces libsignal's chain ratchet BYTE-EXACTLY" {
    // `KDF_CK` is spec-FIXED, not application-defined, so this is a true
    // byte-exact cross-implementation anchor. It pins the two things a
    // self-consistent ratchet can get wrong without ever noticing: which
    // constant yields the message key vs the next chain key (0x01/0x02), and
    // which operand of the HMAC the chain key is (key, not message).
    for (interop.chain_ladders) |ladder| {
        var ck = hex32(ladder.start_ck);
        for (ladder.steps) |st| {
            try testing.expectEqualSlices(u8, &hex32(st.ck), &ck);
            const step = kdfCk(ck);
            try testing.expectEqualSlices(u8, &hex32(st.mk), &step.mk);
            try testing.expectEqualSlices(u8, &hex32(st.next_ck), &step.ck);
            ck = step.ck;
        }
    }
}

test "interop (libsignal): KDF_RK's fixed part matches RootKey::create_chain BYTE-EXACTLY" {
    // Driven with libsignal's own `info`, since that one field is
    // application-defined by the spec (ours is pinned by literal below).
    // Everything this asserts IS fixed by §5.2: root key as Extract salt and
    // DH output as IKM (swapping them is the classic HKDF inversion, and it
    // round-trips perfectly between two copies of the same bug), the 64-byte
    // Expand, and the `RK' ‖ CK` split order.
    for (interop.root_ratchets) |rr| {
        const first = kdfRkWithInfo(interop.libsignal_kdf_rk_info, hex32(rr.rk), hex32(rr.dh_recv));
        try testing.expectEqualSlices(u8, &hex32(rr.rk1), &first.rk);
        try testing.expectEqualSlices(u8, &hex32(rr.ckr), &first.ck);
    }
}

test "interop (libsignal): the two-step DH-ratchet root composition matches libsignal" {
    // `rootRatchetWithInfo` is the exact function `dhRatchet` calls in
    // production. This pins the COMPOSITION as well as each step: receiving
    // chain first, then the sending chain re-keyed from the root the first
    // call produced (not from the original root, and not in the other order).
    for (interop.root_ratchets) |rr| {
        const step = rootRatchetWithInfo(
            interop.libsignal_kdf_rk_info,
            hex32(rr.rk),
            hex32(rr.dh_recv),
            hex32(rr.dh_send),
        );
        try testing.expectEqualSlices(u8, &hex32(rr.ckr), &step.ckr);
        try testing.expectEqualSlices(u8, &hex32(rr.cks), &step.cks);
        try testing.expectEqualSlices(u8, &hex32(rr.rk2), &step.rk);
    }
}

test "interop: this module's own KDF_RK info is a pinned literal, and is NOT libsignal's" {
    // Two separate jobs. (1) Pin the CONSTANT by literal: the test above is
    // written in terms of `interop.libsignal_kdf_rk_info`, so on its own it
    // would survive someone editing `kdf_rk_info` — it checks the mechanism,
    // not the value. (2) Prove the `info` parameter is genuinely wired
    // through: if `kdfRkWithInfo` ignored its argument and hardcoded
    // `kdf_rk_info`, or if `kdfRk` were changed to libsignal's string, the
    // inequality below would fail.
    try testing.expectEqualStrings("zig-libs/signal/ratchet/rk/v1", kdf_rk_info);
    try testing.expectEqualStrings("zig-libs/signal/ratchet/aead/v1", aead_info);
    try testing.expect(!std.mem.eql(u8, kdf_rk_info, interop.libsignal_kdf_rk_info));

    const rr = interop.root_ratchets[0];
    const ours = kdfRk(hex32(rr.rk), hex32(rr.dh_recv));
    try testing.expect(!std.mem.eql(u8, &ours.rk, &hex32(rr.rk1)));
    try testing.expect(!std.mem.eql(u8, &ours.ck, &hex32(rr.ckr)));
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

// ── persistence: State.toBytes / fromBytes ─────────────────────────────────

/// Alice and Bob mid-conversation with a skipped key on each side: Alice sent
/// a0..a2 and Bob took only a2 (a0, a1 skipped), Bob replied b0, b1 and Alice
/// took only b1 (b0 skipped). The undelivered messages are returned.
const MidConversation = struct {
    alice: State,
    bob: State,
    a0: Message,
    a1: Message,
    b0: Message,

    fn deinit(m: *MidConversation) void {
        m.alice.deinit(testing.allocator);
        m.bob.deinit(testing.allocator);
        m.a0.deinit(testing.allocator);
        m.a1.deinit(testing.allocator);
        m.b0.deinit(testing.allocator);
    }
};

fn midConversation(io: std.Io) !MidConversation {
    const alloc = testing.allocator;
    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    errdefer alice.deinit(alloc);
    errdefer bob.deinit(alloc);
    const a0 = try alice.encrypt(alloc, "a0");
    errdefer a0.deinit(alloc);
    const a1 = try alice.encrypt(alloc, "a1");
    errdefer a1.deinit(alloc);
    const a2 = try alice.encrypt(alloc, "a2");
    defer a2.deinit(alloc);
    alloc.free(try bob.decrypt(alloc, a2.header, a2.ciphertext, io));
    const b0 = try bob.encrypt(alloc, "b0");
    errdefer b0.deinit(alloc);
    const b1 = try bob.encrypt(alloc, "b1");
    defer b1.deinit(alloc);
    alloc.free(try alice.decrypt(alloc, b1.header, b1.ciphertext, io));
    try testing.expectEqual(@as(usize, 2), bob.mkskipped.count());
    try testing.expectEqual(@as(usize, 1), alice.mkskipped.count());
    return .{ .alice = alice, .bob = bob, .a0 = a0, .a1 = a1, .b0 = b0 };
}

fn encodeAlloc(state: *const State) ![]u8 {
    const buf = try testing.allocator.alloc(u8, state.encodedLength());
    errdefer testing.allocator.free(buf);
    const got = try state.toBytes(buf);
    try testing.expectEqual(buf.len, got.len);
    return buf;
}

fn freeSecret(buf: []u8) void {
    std.crypto.secureZero(u8, buf);
    testing.allocator.free(buf);
}

test "persistence: a mid-conversation round trip continues the conversation identically" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    var m = try midConversation(io);
    defer m.deinit();

    const alice_bytes = try encodeAlloc(&m.alice);
    defer freeSecret(alice_bytes);
    const bob_bytes = try encodeAlloc(&m.bob);
    defer freeSecret(bob_bytes);
    try testing.expect(alice_bytes.len <= State.max_encoded_length);
    try testing.expectEqual(State.format_version, alice_bytes[0]);

    var alice2: State = undefined;
    try State.fromBytes(alloc, alice_bytes, &alice2);
    defer alice2.deinit(alloc);
    var bob2: State = undefined;
    try State.fromBytes(alloc, bob_bytes, &bob2);
    defer bob2.deinit(alloc);

    // Every field survived, including the re-derived public key.
    try testing.expectEqualSlices(u8, &m.alice.dhs.secret_key, &alice2.dhs.secret_key);
    try testing.expectEqualSlices(u8, &m.alice.dhs.public_key, &alice2.dhs.public_key);
    try testing.expectEqualSlices(u8, &m.bob.rk, &bob2.rk);
    try testing.expectEqualSlices(u8, &m.bob.dhr.?, &bob2.dhr.?);
    try testing.expectEqualSlices(u8, &m.bob.cks.?, &bob2.cks.?);
    try testing.expectEqualSlices(u8, &m.bob.ckr.?, &bob2.ckr.?);
    try testing.expectEqualSlices(u8, &m.bob.ad, &bob2.ad);
    try testing.expectEqual(m.bob.ns, bob2.ns);
    try testing.expectEqual(m.bob.nr, bob2.nr);
    try testing.expectEqual(m.bob.pn, bob2.pn);
    try testing.expectEqual(m.alice.ns, alice2.ns);
    try testing.expectEqual(m.alice.nr, alice2.nr);
    try testing.expectEqual(m.alice.pn, alice2.pn);
    try testing.expectEqualSlices(u8, &m.alice.rk, &alice2.rk);
    try testing.expectEqualSlices(u8, &m.alice.ad, &alice2.ad);
    try testing.expectEqualSlices(u8, &m.alice.cks.?, &alice2.cks.?);
    try testing.expectEqualSlices(u8, &m.alice.ckr.?, &alice2.ckr.?);
    try testing.expectEqualSlices(u8, &m.alice.dhr.?, &alice2.dhr.?);
    try testing.expectEqual(m.bob.mkskipped.count(), bob2.mkskipped.count());
    var it = m.bob.mkskipped.iterator();
    while (it.next()) |e| try testing.expectEqualSlices(u8, e.value_ptr, bob2.mkskipped.getPtr(e.key_ptr.*).?);

    // The original and the restored state seal the same bytes.
    const o = try m.alice.encrypt(alloc, "same");
    defer o.deinit(alloc);
    const r = try alice2.encrypt(alloc, "same");
    defer r.deinit(alloc);
    try testing.expectEqualSlices(u8, &o.header.toBytes(), &r.header.toBytes());
    try testing.expectEqualSlices(u8, o.ciphertext, r.ciphertext);

    // The restored sides take the delayed messages from the stored keys ...
    inline for (.{ &m.a0, &m.a1 }, .{ "a0", "a1" }) |msg, want| {
        const p = try bob2.decrypt(alloc, msg.header, msg.ciphertext, io);
        defer alloc.free(p);
        try testing.expectEqualSlices(u8, want, p);
    }
    {
        const p = try alice2.decrypt(alloc, m.b0.header, m.b0.ciphertext, io);
        defer alloc.free(p);
        try testing.expectEqualSlices(u8, "b0", p);
    }
    try testing.expectEqual(@as(usize, 0), bob2.mkskipped.count());
    try testing.expectEqual(@as(usize, 0), alice2.mkskipped.count());
    // ... and keep ratcheting together, with each other (r was a restored-side
    // message, so Bob2 can read it; o is the same bytes).
    {
        const p = try bob2.decrypt(alloc, r.header, r.ciphertext, io);
        defer alloc.free(p);
        try testing.expectEqualSlices(u8, "same", p);
    }
    for (0..4) |i| {
        try sendRecv(&bob2, &alice2, "ping", io);
        try sendRecv(&alice2, &bob2, "pong", io);
        _ = i;
    }
    // The restored state re-encodes to a state of the same length.
    try testing.expectEqual(@as(usize, State.fixed_length + 3 * 32), alice2.encodedLength());
}

test "persistence: states with absent keys round trip (Bob before his first receive, Alice before a reply)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);
    try testing.expect(bob.dhr == null and bob.cks == null and bob.ckr == null);
    try testing.expect(alice.dhr != null and alice.cks != null and alice.ckr == null);

    for ([_]*const State{ &alice, &bob }) |st| {
        const bytes = try encodeAlloc(st);
        defer freeSecret(bytes);
        var back: State = undefined;
        try State.fromBytes(alloc, bytes, &back);
        defer back.deinit(alloc);
        try testing.expectEqual(st.dhr == null, back.dhr == null);
        try testing.expectEqual(st.cks == null, back.cks == null);
        try testing.expectEqual(st.ckr == null, back.ckr == null);
        const again = try encodeAlloc(&back);
        defer freeSecret(again);
        try testing.expectEqualSlices(u8, bytes, again);
    }
    // Bob (restored) takes Alice's first message.
    const bytes = try encodeAlloc(&bob);
    defer freeSecret(bytes);
    var bob2: State = undefined;
    try State.fromBytes(alloc, bytes, &bob2);
    defer bob2.deinit(alloc);
    try sendRecv(&alice, &bob2, "first", io);
    try sendRecv(&bob2, &alice, "reply", io);
}

test "persistence: a full skipped-key store is exactly max_encoded_length" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;

    const s = try seedSession(io);
    var alice = s.alice;
    var bob = s.bob;
    defer alice.deinit(alloc);
    defer bob.deinit(alloc);
    for (0..2) |_| {
        const last = try sendMany(&alice, max_skip + 1);
        defer last.deinit(alloc);
        alloc.free(try bob.decrypt(alloc, last.header, last.ciphertext, io));
        try sendRecv(&bob, &alice, "turn", io);
    }
    try testing.expectEqual(max_skip_store, bob.mkskipped.count());
    try testing.expectEqual(State.max_encoded_length, bob.encodedLength());

    const bytes = try encodeAlloc(&bob);
    defer freeSecret(bytes);
    var back: State = undefined;
    try State.fromBytes(alloc, bytes, &back);
    defer back.deinit(alloc);
    try testing.expectEqual(max_skip_store, back.mkskipped.count());
    var it = bob.mkskipped.iterator();
    while (it.next()) |e| try testing.expectEqualSlices(u8, e.value_ptr, back.mkskipped.getPtr(e.key_ptr.*).?);
    // One entry more than the cap is refused (count and length both updated).
    const bigger = try alloc.alloc(u8, bytes.len + State.skipped_entry_length);
    defer freeSecret(bigger);
    @memcpy(bigger[0..bytes.len], bytes);
    @memset(bigger[bytes.len..], 0x11);
    const count_at = State.fixed_length - 4 + 3 * 32;
    std.mem.writeInt(u32, bigger[count_at..][0..4], max_skip_store + 1, .little);
    var sink: State = undefined;
    try testing.expectError(error.InvalidState, State.fromBytes(alloc, bigger, &sink));
}

test "persistence: toBytes refuses a short buffer at every length" {
    var threaded = testIo();
    defer threaded.deinit();
    var m = try midConversation(threaded.io());
    defer m.deinit();
    const need = m.bob.encodedLength();
    var buf: [State.max_encoded_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    for (0..need) |len| try testing.expectError(error.NoSpaceLeft, m.bob.toBytes(buf[0..len]));
    try testing.expectEqual(need, (try m.bob.toBytes(buf[0..need])).len);
    // A larger buffer: the returned slice is still exactly the encoding.
    try testing.expectEqual(need, (try m.bob.toBytes(&buf)).len);
}

test "persistence: fromBytes rejects every truncation, a bad version, reserved flags, trailing bytes, a wrong count" {
    var threaded = testIo();
    defer threaded.deinit();
    const alloc = testing.allocator;
    var m = try midConversation(threaded.io());
    defer m.deinit();
    const good = try encodeAlloc(&m.bob);
    defer freeSecret(good);
    var sink: State = undefined;

    for (0..good.len) |len| {
        try testing.expectError(error.InvalidState, State.fromBytes(alloc, good[0..len], &sink));
    }
    // Every version byte but the right one.
    const bad = try alloc.dupe(u8, good);
    defer freeSecret(bad);
    for (0..256) |v| {
        if (v == State.format_version) continue;
        bad[0] = @intCast(v);
        try testing.expectError(error.InvalidState, State.fromBytes(alloc, bad, &sink));
    }
    bad[0] = State.format_version;
    // Reserved flag bits.
    const flags = good[1];
    for (3..8) |bit| {
        bad[1] = flags | (@as(u8, 1) << @intCast(bit));
        try testing.expectError(error.InvalidState, State.fromBytes(alloc, bad, &sink));
    }
    // Dropping an optional key flag shifts the layout: never a valid state.
    bad[1] = flags & ~State.flag_ckr;
    try testing.expectError(error.InvalidState, State.fromBytes(alloc, bad, &sink));
    bad[1] = flags;
    // A trailing byte.
    const longer = try alloc.alloc(u8, good.len + 1);
    defer freeSecret(longer);
    @memcpy(longer[0..good.len], good);
    longer[good.len] = 0;
    try testing.expectError(error.InvalidState, State.fromBytes(alloc, longer, &sink));
    // The count off by one either way.
    const count_at = State.fixed_length - 4 + 3 * 32;
    const count = std.mem.readInt(u32, bad[count_at..][0..4], .little);
    try testing.expectEqual(@as(u32, 2), count);
    for ([_]u32{ 0, 1, 3, 0xffff_ffff, max_skip_store + 1 }) |c| {
        std.mem.writeInt(u32, bad[count_at..][0..4], c, .little);
        try testing.expectError(error.InvalidState, State.fromBytes(alloc, bad, &sink));
    }
    std.mem.writeInt(u32, bad[count_at..][0..4], count, .little);
    // The unmodified copy still decodes (the above all failed for their own reason).
    try State.fromBytes(alloc, bad, &sink);
    sink.deinit(alloc);
}

test "persistence: fromBytes rejects a duplicate skipped key and a receiving chain without a remote key" {
    var threaded = testIo();
    defer threaded.deinit();
    const alloc = testing.allocator;
    var m = try midConversation(threaded.io());
    defer m.deinit();
    const good = try encodeAlloc(&m.bob);
    defer freeSecret(good);
    var sink: State = undefined;

    // Entry 1 := entry 0.
    const entries_at = good.len - 2 * State.skipped_entry_length;
    const dup = try alloc.dupe(u8, good);
    defer freeSecret(dup);
    @memcpy(dup[entries_at + State.skipped_entry_length ..][0..State.skipped_entry_length], good[entries_at..][0..State.skipped_entry_length]);
    try testing.expectError(error.InvalidState, State.fromBytes(alloc, dup, &sink));

    // A RECEIVING chain without a remote key is refused; build it by hand:
    // version, flags = ckr only (one 32-byte chain key, no dhr).
    var raw: [State.fixed_length + 32]u8 = @splat(0x42);
    raw[0] = State.format_version;
    raw[1] = State.flag_ckr;
    std.mem.writeInt(u32, raw[State.fixed_length + 32 - 4 ..][0..4], 0, .little);
    // Not a curve concern: the secret key is any 32 bytes.
    try testing.expectError(error.InvalidState, State.fromBytes(alloc, &raw, &sink));
    // A SENDING chain without one decodes: it is a fresh `initSenderFromChain`
    // sender (2026-12-06; this test refused it before Olm needed it).
    raw[1] = State.flag_cks;
    try State.fromBytes(alloc, &raw, &sink);
    sink.deinit(alloc);
    // The same bytes with dhr + cks (flags 3 and 32 more bytes) decode.
    var ok: [State.fixed_length + 64]u8 = @splat(0x42);
    ok[0] = State.format_version;
    ok[1] = State.flag_dhr | State.flag_cks;
    std.mem.writeInt(u32, ok[State.fixed_length + 64 - 4 ..][0..4], 0, .little);
    try State.fromBytes(alloc, &ok, &sink);
    sink.deinit(alloc);
}

test "persistence: fromBytes frees everything on an allocation failure and on a late rejection" {
    var threaded = testIo();
    defer threaded.deinit();
    var m = try midConversation(threaded.io());
    defer m.deinit();
    const good = try encodeAlloc(&m.bob);
    defer freeSecret(good);
    const Probe = struct {
        fn run(a: std.mem.Allocator, bytes: []const u8) !void {
            var st: State = undefined;
            try State.fromBytes(a, bytes, &st);
            st.deinit(a);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Probe.run, .{good});

    // A duplicate in the LAST entry: the table is built, then thrown away.
    const dup = try testing.allocator.dupe(u8, good);
    defer freeSecret(dup);
    const e = State.skipped_entry_length;
    @memcpy(dup[good.len - e ..][0..e], good[good.len - 2 * e ..][0..e]);
    try testing.expectError(error.InvalidState, Probe.run(testing.allocator, dup));
}

test "persistence: a restored state refuses the messages a replay of the original would (consumed keys stay consumed)" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    const alloc = testing.allocator;
    var m = try midConversation(io);
    defer m.deinit();

    // Consume a0 on the original, THEN persist: the restored state must not
    // resurrect a0's key.
    alloc.free(try m.bob.decrypt(alloc, m.a0.header, m.a0.ciphertext, io));
    const bytes = try encodeAlloc(&m.bob);
    defer freeSecret(bytes);
    var back: State = undefined;
    try State.fromBytes(alloc, bytes, &back);
    defer back.deinit(alloc);
    try testing.expectEqual(@as(usize, 1), back.mkskipped.count());
    try testing.expectError(error.MessageKeyNotAvailable, back.decrypt(alloc, m.a0.header, m.a0.ciphertext, io));
    alloc.free(try back.decrypt(alloc, m.a1.header, m.a1.ciphertext, io));
}

/// Passes everything to `backing` and records whether any freed block still
/// held `needle` (a secret that should have been wiped before the free).
const ScanAllocator = struct {
    backing: std.mem.Allocator,
    needle: []const u8,
    saw_needle_on_free: bool = false,

    fn allocator(self: *ScanAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *ScanAllocator = @ptrCast(@alignCast(ctx));
        return self.backing.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *ScanAllocator = @ptrCast(@alignCast(ctx));
        return self.backing.rawResize(m, a, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const self: *ScanAllocator = @ptrCast(@alignCast(ctx));
        return self.backing.rawRemap(m, a, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *ScanAllocator = @ptrCast(@alignCast(ctx));
        if (std.mem.indexOf(u8, m, self.needle) != null) self.saw_needle_on_free = true;
        self.backing.rawFree(m, a, ra);
    }
};

test "persistence: a decode that fails after building the table wipes the message keys before freeing it" {
    // `Allocator.free` overwrites the block with 0xaa in the safe modes before
    // the allocator sees it, so a scan on free is only meaningful (and its
    // positive control only passes) in the unchecked modes.
    if (@import("builtin").mode == .debug or @import("builtin").mode == .safe) return error.SkipZigTest;
    var threaded = testIo();
    defer threaded.deinit();
    var m = try midConversation(threaded.io());
    defer m.deinit();
    const good = try encodeAlloc(&m.bob);
    defer freeSecret(good);
    const e = State.skipped_entry_length;
    // The last entry repeats the first one: the table holds entry 0's key
    // (mk at +36) when the duplicate is found.
    const dup = try testing.allocator.dupe(u8, good);
    defer freeSecret(dup);
    @memcpy(dup[good.len - e ..][0..e], good[good.len - 2 * e ..][0..e]);
    const mk0 = good[good.len - 2 * e + key_length + 4 ..][0..message_key_length];

    var scan: ScanAllocator = .{ .backing = testing.allocator, .needle = mk0 };
    var st: State = undefined;
    try testing.expectError(error.InvalidState, State.fromBytes(scan.allocator(), dup, &st));
    try testing.expect(!scan.saw_needle_on_free);

    // Positive control: the scanner does see an unwiped secret.
    var ctl: ScanAllocator = .{ .backing = testing.allocator, .needle = mk0 };
    const block = try ctl.allocator().alloc(u8, 80);
    @memset(block, 0);
    @memcpy(block[7..][0..message_key_length], mk0);
    ctl.allocator().free(block);
    try testing.expect(ctl.saw_needle_on_free);
}

test "persistence: the skipped count is checked against the input before anything is allocated" {
    // A header that claims a full store but carries no entries: refused as
    // InvalidState even from an allocator that never succeeds.
    var raw: [State.fixed_length]u8 = @splat(0x42);
    raw[0] = State.format_version;
    raw[1] = 0;
    std.mem.writeInt(u32, raw[State.fixed_length - 4 ..][0..4], max_skip_store, .little);
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var st: State = undefined;
    try testing.expectError(error.InvalidState, State.fromBytes(failing.allocator(), &raw, &st));
    // The same header with a count the input does carry would need the allocation.
    std.mem.writeInt(u32, raw[State.fixed_length - 4 ..][0..4], 0, .little);
    try testing.expectEqual(@as(usize, 0), failing.allocations);
    try State.fromBytes(failing.allocator(), &raw, &st); // count 0: the empty table never allocates
    st.deinit(failing.allocator());
}

test "persistence: a receiving chain key without a remote ratchet key is refused too" {
    var raw: [State.fixed_length + 32]u8 = @splat(0x42);
    raw[0] = State.format_version;
    raw[1] = State.flag_ckr;
    std.mem.writeInt(u32, raw[State.fixed_length + 32 - 4 ..][0..4], 0, .little);
    var st: State = undefined;
    try testing.expectError(error.InvalidState, State.fromBytes(testing.allocator, &raw, &st));
}

test "sweep: a message numbered 2^32 - 1 is refused, not counted past the counter" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var p = try seedSession(io);
    defer p.alice.deinit(testing.allocator);
    defer p.bob.deinit(testing.allocator);
    try sendRecv(&p.alice, &p.bob, "first", io);

    // A peer holding the chain key can seal any number; `encrypt` will not.
    const step = kdfCk(p.alice.cks.?);
    const header: Header = .{ .dh = p.alice.dhs.public_key, .pn = 0, .n = std.math.maxInt(u32) };
    const sealed = try State.seal(testing.allocator, step.mk, header, "last", &p.alice.ad);
    defer testing.allocator.free(sealed.ct);
    p.bob.ckr = p.alice.cks;
    p.bob.nr = std.math.maxInt(u32);
    try testing.expectError(error.MessageKeyNotAvailable, p.bob.decrypt(testing.allocator, header, sealed.ct, io));
}
