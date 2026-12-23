// SPDX-License-Identifier: MIT
//! X3DH (Extended Triple Diffie-Hellman, signal.org/docs/specifications/x3dh)
//! — the Signal Protocol's asynchronous initial key-agreement: Alice
//! fetches a "prekey bundle" Bob published to a server while offline, and
//! from it alone derives a shared secret `SK` (plus associated data `AD`)
//! that gives mutual authentication and forward secrecy of the FIRST
//! message, without either party needing to be online at the same time.
//!
//! **Status: COMPLETE.** The four-DH + HKDF composition
//! (`initiateUnverified`, `respond`), every wire codec (`PreKeyBundle`,
//! `InitialMessage`), and the XEdDSA-backed entry points (`initiate`,
//! `generateSignedPreKey` — see the sibling `xeddsa` module) are all real and tested. `initiateUnverified` remains so
//! the DH/HKDF agreement stays testable in isolation from signature
//! verification — but `initiate` is the entry point a real caller should
//! use (see the threat model in `SPEC.md`).
//!
//! Four Diffie-Hellman computations (spec § "X3DH key agreement", step 3):
//!
//! ```text
//! DH1 = DH(IKA,  SPKB)      DH2 = DH(EKA, IKB)
//! DH3 = DH(EKA,  SPKB)      DH4 = DH(EKA, OPKB)   [only if Bob published an OPK]
//! SK  = KDF(F || DH1 || DH2 || DH3 || DH4)
//! ```
//!
//! `IK*` = long-term identity key, `SPKB` = Bob's signed prekey, `EKA` =
//! Alice's fresh ephemeral key, `OPKB` = one of Bob's one-time prekeys
//! (optional — Bob's bundle may have run out; DH4/its term is then simply
//! omitted, per spec). All four are `std.crypto.dh.X25519` keys; DH itself
//! is `X25519.scalarmult`, symmetric in the usual Diffie-Hellman sense
//! (`DH(a_priv, b_pub) == DH(b_priv, a_pub)`), which is exactly what lets
//! `initiateUnverified` (Alice's side) and `respond` (Bob's side) land on
//! the identical `SK` from their own, disjoint private-key material.
//!
//! `F` is the spec's fixed domain-separation prefix: for a Montgomery
//! curve whose field elements can collide with low-order points (X25519's
//! documented "contributory behavior" caveat), the spec prepends a
//! constant so an all-identity DH output can never accidentally look like
//! a valid `KM` prefix from a different key size/curve. For X25519, `F` is
//! 32 bytes of `0xFF` (`f_constant` below).
//!
//! `KDF(KM)` = HKDF (spec § "KDF"): `HKDF-Extract(salt = zeroes(hash_len),
//! IKM = KM)` then `HKDF-Expand(PRK, info, hash_len)`. This module uses
//! HKDF-SHA256 (32-byte output, matching X25519's 32-byte field — the same
//! curve/hash pairing this repo's `noise.DefaultSuite`/`spake2plus` use for
//! their own 25519-scale constructions); the spec also permits SHA-512 for
//! larger curves (X448) — out of scope here. `info` is an
//! application-specific constant the spec leaves undefined; this module
//! picks its own (`x3dh_info` below), like `bolt8`/`noise` pick their own
//! protocol-name strings for an analogous Noise `info` parameter.
//!
//! Associated data `AD = Encode(IKA) || Encode(IKB)` (spec § "Sending the
//! initial message") — for X25519, `Encode()` is simply the raw 32-byte
//! public key, so `AD` is the 64-byte concatenation of both parties'
//! identity public keys. A higher-level protocol MAY append more data (the
//! spec explicitly allows this); this module returns exactly the spec's
//! own 64-byte core so a caller can extend it.
//!
//! **Boundary (Double Ratchet, not part of this module):** X3DH's
//! output IS `SK`/`AD` — nothing more. The spec explicitly hands off to
//! "a post-X3DH protocol" for actually encrypting messages; the usual
//! choice — implemented in the sibling `doubleratchet` module, which takes
//! these two values as plain bytes — is the Double Ratchet, seeded with `SK`
//! as its initial root key. The spec's own initial ciphertext IS produced here, though:
//! `initiate` seals the caller's `initial_plaintext` under a key derived from
//! `SK` with `AD` as associated data, and `respond` opens it and fails with
//! `error.InitialMessageAuthenticationFailed` (after zeroing `SK`) when it does
//! not authenticate — spec § "Receiving the initial message": "Bob aborts the
//! protocol and deletes SK". See `initial_message.zig` and `README.md`.

const std = @import("std");
const initial_message = @import("initial_message.zig");
const xeddsa = @import("xeddsa");
const ct25519 = @import("ct25519");
const entropy = @import("entropy");
const burn = @import("burn.zig");
const X25519 = std.crypto.dh.X25519;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

pub const key_length: usize = X25519.public_length; // 32
pub const shared_secret_length: usize = 32;
pub const associated_data_length: usize = key_length * 2; // 64
pub const signature_length: usize = 64; // xeddsa.Signature

/// Spec § "KDF": the fixed 32-byte `0xFF` domain-separation prefix for
/// X25519 (a 57-byte `0xFF` prefix is specified for X448 — not implemented
/// here).
pub const f_constant = @as([32]u8, @splat(0xFF));

/// This module's own `info` constant for the final HKDF-Expand step
/// (spec § "KDF": "An application-specific byte sequence" — the spec
/// deliberately leaves this undefined; this is zig-libs' choice, not a
/// value from the spec text itself).
pub const x3dh_info = "zig-libs/signal/x3dh/v1";

// ── key types (spec § "X3DH parties") ───────────────────────────────────
//
// Every key in X3DH is a plain X25519 keypair; the spec distinguishes
// them only by ROLE (identity / signed-prekey / one-time-prekey /
// ephemeral), not by wire shape. These aliases exist so call sites read
// like the spec's own vocabulary rather than a bag of `X25519.KeyPair`s.

/// `IKA`/`IKB` — a party's long-term identity keypair. Also the signing
/// key XEdDSA (`xeddsa.zig`) uses to sign a `SignedPreKey` — spec: "Bob's
/// identity key IK_B ... is also used ... to sign SPK_B".
pub const IdentityKey = X25519.KeyPair;

/// `EKA` — Alice's single-use ephemeral keypair, freshly generated per
/// X3DH run (`initiateUnverified` draws one via `io`).
pub const EphemeralKey = X25519.KeyPair;

/// `SPKB` — Bob's medium-term signed prekey: an X25519 keypair plus the
/// XEdDSA signature (`sig.zig`) Bob's identity key produced over the
/// PUBLIC half, and the numeric id Bob's bundle publishes it under (so
/// Alice's `InitialMessage` can tell a later Bob which SPK she used, after
/// Bob has rotated to a newer one).
pub const SignedPreKey = struct {
    key_pair: X25519.KeyPair,
    signature: xeddsa.Signature,
    id: u32,
};

/// `OPKB` — one of Bob's one-time prekeys: a plain X25519 keypair plus its
/// id. Consumed (deleted server-side) after one use — spec: "Bob can also
/// upload a queue of one-time prekeys... A one-time prekey is deleted when
/// used, or after some interval". Not signed directly (only `SPKB` is
/// signed) — Bob's `IKB` signature over `SPKB` is what anchors trust for
/// the WHOLE bundle, per spec.
pub const OneTimePreKey = struct {
    key_pair: X25519.KeyPair,
    id: u32,
};

/// A fresh X25519 keypair for ANY of the four roles above — the one place
/// this module mints private keys (`doubleratchet` has its own copy of this draw).
///
/// Body-identical to `std.crypto.dh.X25519.KeyPair.generate`, with one
/// substitution: the seed comes from `entropy.fill` rather than
/// `io.random`, whose contract permits a silent degrade (CONVENTIONS.md
/// §2.2). For X25519 the seed IS the secret key, so a weak draw here is a
/// weak identity/prekey/ephemeral/ratchet key with nothing to report it.
/// The retry loop is std's and is kept for the same reason std keeps it:
/// `generateDeterministic` rejects a seed whose public key is the identity
/// element, and the answer is another draw, not a failure.
///
/// This is the module's fail-closed key source and is deliberately NOT the
/// seam the KAT tests drive. Those pass their randomness in as a value —
/// `xeddsa.sign`'s `z` parameter — which is why `CONVENTIONS.md` §2.2 can
/// name xeddsa's KAT seam an `io.random` exception without that exception
/// reaching any key minted here.
///
/// The key pair goes through `out`, not a return value; the stack the draw
/// used (the seed is the secret key) is burned before the call returns.
pub fn generateKeyPair(io: std.Io, out: *X25519.KeyPair) void {
    burn.run(burn.key_burn, void, generateKeyPairBody, .{ io, out });
}

fn generateKeyPairBody(io: std.Io, out: *X25519.KeyPair) void {
    var seed: [X25519.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    while (true) {
        entropy.fill(io, &seed);
        // zig 0.17: std's generateDeterministic is infallible (no IdentityElementError).
        out.* = X25519.KeyPair.generateDeterministic(seed);
        return;
    }
}

// ── PreKeyBundle (what Bob publishes) — REAL codec ──────────────────────

/// What Bob publishes to the server for Alice to fetch (spec §
/// "Publishing keys"): his identity key, one signed prekey (plus its
/// signature and id), and OPTIONALLY one one-time prekey (plus its id) —
/// the server hands out (and deletes) one OPK per fetch until it runs out,
/// at which point `one_time_prekey`/`one_time_prekey_id` are `null` and
/// X3DH degrades gracefully to three DHs instead of four (spec explicitly
/// allows this, at a documented forward-secrecy cost for that one
/// session).
///
/// The two one-time fields are set together or not at all, as `fromBytes` always
/// makes them. Nothing checks it in a bundle built by hand: a key without its id is
/// used in the agreement but not named in the message (and `toBytes` writes id 0),
/// so Bob derives another secret and `respond` fails with
/// `InitialMessageAuthenticationFailed`; an id without a key is ignored.
pub const PreKeyBundle = struct {
    identity_key: [key_length]u8,
    signed_prekey: [key_length]u8,
    signed_prekey_id: u32,
    signed_prekey_signature: xeddsa.Signature,
    one_time_prekey: ?[key_length]u8 = null,
    one_time_prekey_id: ?u32 = null,

    /// `identity_key(32) || signed_prekey(32) || signed_prekey_id(4 LE) ||
    /// signed_prekey_signature(64) || has_opk(1) || one_time_prekey_id(4
    /// LE, 0 if absent) || one_time_prekey(32, zero-filled if absent)`.
    pub const encoded_length: usize = key_length + key_length + 4 + signature_length + 1 + 4 + key_length; // 169

    pub const DecodeError = error{InvalidPreKeyBundle};

    // secret-api-ok: PreKeyBundle is Bob's PUBLISHED bundle (public keys, id, public signature); the lint reads the field name identity_key as secret.
    pub fn toBytes(b: PreKeyBundle) [encoded_length]u8 {
        var out: [encoded_length]u8 = undefined;
        var off: usize = 0;
        out[off..][0..key_length].* = b.identity_key;
        off += key_length;
        out[off..][0..key_length].* = b.signed_prekey;
        off += key_length;
        std.mem.writeInt(u32, out[off..][0..4], b.signed_prekey_id, .little);
        off += 4;
        out[off..][0..signature_length].* = b.signed_prekey_signature;
        off += signature_length;
        const has_opk = b.one_time_prekey != null;
        out[off] = @intFromBool(has_opk);
        off += 1;
        std.mem.writeInt(u32, out[off..][0..4], b.one_time_prekey_id orelse 0, .little);
        off += 4;
        out[off..][0..key_length].* = b.one_time_prekey orelse @as([key_length]u8, @splat(0));
        off += key_length;
        std.debug.assert(off == encoded_length);
        return out;
    }

    // secret-api-ok: PreKeyBundle is Bob's PUBLISHED bundle (public keys, id, public signature); the lint reads the field name identity_key as secret.
    pub fn fromBytes(bytes: [encoded_length]u8) DecodeError!PreKeyBundle {
        var off: usize = 0;
        const identity_key = bytes[off..][0..key_length].*;
        off += key_length;
        const signed_prekey = bytes[off..][0..key_length].*;
        off += key_length;
        const signed_prekey_id = std.mem.readInt(u32, bytes[off..][0..4], .little);
        off += 4;
        const signed_prekey_signature = bytes[off..][0..signature_length].*;
        off += signature_length;
        const has_opk_byte = bytes[off];
        off += 1;
        if (has_opk_byte > 1) return error.InvalidPreKeyBundle;
        const has_opk = has_opk_byte == 1;
        const opk_id = std.mem.readInt(u32, bytes[off..][0..4], .little);
        off += 4;
        const opk_bytes = bytes[off..][0..key_length].*;
        off += key_length;
        std.debug.assert(off == encoded_length);
        return .{
            .identity_key = identity_key,
            .signed_prekey = signed_prekey,
            .signed_prekey_id = signed_prekey_id,
            .signed_prekey_signature = signed_prekey_signature,
            .one_time_prekey = if (has_opk) opk_bytes else null,
            .one_time_prekey_id = if (has_opk) opk_id else null,
        };
    }
};

// ── InitialMessage (what Alice sends) — REAL codec ──────────────────────

/// What Alice sends Bob to complete the handshake (spec § "Sending the
/// initial message"): her identity + ephemeral public keys, which of
/// Bob's (signed / one-time) prekeys she used, and the initial ciphertext
/// (`initial_plaintext` sealed under `SK` with `AD` — `ciphertext ‖ tag`,
/// see `initial_message.zig`).
pub const InitialMessage = struct {
    identity_key: [key_length]u8,
    ephemeral_key: [key_length]u8,
    signed_prekey_id: u32,
    one_time_prekey_id: ?u32,
    ciphertext: []const u8,

    pub const DecodeError = error{InvalidInitialMessage} || std.mem.Allocator.Error;

    /// `toBytes` writes the ciphertext length as 4 bytes.
    pub const EncodeError = error{CiphertextTooLong} || std.mem.Allocator.Error;

    /// Fixed header size, NOT counting the variable-length `ciphertext`:
    /// `identity_key(32) || ephemeral_key(32) || signed_prekey_id(4 LE) ||
    /// has_opk(1) || one_time_prekey_id(4 LE) || ciphertext_len(4 LE)`.
    pub const header_length: usize = key_length + key_length + 4 + 1 + 4 + 4; // 77

    /// Caller owns the returned slice (`allocator.free`).
    // secret-api-ok: InitialMessage is Alice's wire message (public keys, ids, ciphertext); the lint reads the field name identity_key as secret.
    pub fn toBytes(m: InitialMessage, allocator: std.mem.Allocator) EncodeError![]u8 {
        const ct_len = std.math.cast(u32, m.ciphertext.len) orelse return error.CiphertextTooLong;
        const out = try allocator.alloc(u8, header_length + m.ciphertext.len);
        var off: usize = 0;
        out[off..][0..key_length].* = m.identity_key;
        off += key_length;
        out[off..][0..key_length].* = m.ephemeral_key;
        off += key_length;
        std.mem.writeInt(u32, out[off..][0..4], m.signed_prekey_id, .little);
        off += 4;
        const has_opk = m.one_time_prekey_id != null;
        out[off] = @intFromBool(has_opk);
        off += 1;
        std.mem.writeInt(u32, out[off..][0..4], m.one_time_prekey_id orelse 0, .little);
        off += 4;
        std.mem.writeInt(u32, out[off..][0..4], ct_len, .little);
        off += 4;
        std.debug.assert(off == header_length);
        @memcpy(out[off..], m.ciphertext);
        return out;
    }

    /// Caller owns the returned `ciphertext` slice (`allocator.free`).
    // secret-api-ok: InitialMessage is Alice's wire message (public keys, ids, ciphertext); the lint reads the field name identity_key as secret.
    pub fn fromBytes(allocator: std.mem.Allocator, bytes: []const u8) DecodeError!InitialMessage {
        if (bytes.len < header_length) return error.InvalidInitialMessage;
        var off: usize = 0;
        const identity_key = bytes[off..][0..key_length].*;
        off += key_length;
        const ephemeral_key = bytes[off..][0..key_length].*;
        off += key_length;
        const signed_prekey_id = std.mem.readInt(u32, bytes[off..][0..4], .little);
        off += 4;
        const has_opk_byte = bytes[off];
        off += 1;
        if (has_opk_byte > 1) return error.InvalidInitialMessage;
        const has_opk = has_opk_byte == 1;
        const opk_id = std.mem.readInt(u32, bytes[off..][0..4], .little);
        off += 4;
        const ciphertext_len = std.mem.readInt(u32, bytes[off..][0..4], .little);
        off += 4;
        std.debug.assert(off == header_length);
        if (bytes.len - off != ciphertext_len) return error.InvalidInitialMessage;
        const ciphertext = try allocator.dupe(u8, bytes[off..]);
        return .{
            .identity_key = identity_key,
            .ephemeral_key = ephemeral_key,
            .signed_prekey_id = signed_prekey_id,
            .one_time_prekey_id = if (has_opk) opk_id else null,
            .ciphertext = ciphertext,
        };
    }

    pub fn deinit(m: InitialMessage, allocator: std.mem.Allocator) void {
        allocator.free(m.ciphertext);
    }
};

// ── DH + HKDF composition — REAL ────────────────────────────────────────

pub const AgreementError = error{
    /// One of the four `X25519.scalarmult` calls landed on the identity
    /// element (`std.crypto.errors.IdentityElementError`) — only possible
    /// with a maliciously/pathologically chosen (low-order) public key;
    /// never happens for honestly-generated keys.
    KeyAgreementFailed,
};

pub const Agreement = struct {
    shared_secret: [shared_secret_length]u8,
    associated_data: [associated_data_length]u8,
};

fn dh(secret_key: [key_length]u8, public_key: [key_length]u8) AgreementError![key_length]u8 {
    return X25519.scalarmult(secret_key, public_key) catch error.KeyAgreementFailed;
}

/// `SK = KDF(F || DH1 || DH2 || DH3 [|| DH4])` — shared by both
/// `initiateUnverified` and `respond` so the two sides can never drift
/// (one HKDF call site, not two independently-written ones).
fn deriveSharedSecret(dh1: [key_length]u8, dh2: [key_length]u8, dh3: [key_length]u8, dh4: ?[key_length]u8) [shared_secret_length]u8 {
    return deriveSharedSecretInfo(x3dh_info, dh1, dh2, dh3, dh4);
}

/// The one HKDF call site; `info` is the `Profile`'s (default: `x3dh_info`).
fn deriveSharedSecretInfo(info: []const u8, dh1: [key_length]u8, dh2: [key_length]u8, dh3: [key_length]u8, dh4: ?[key_length]u8) [shared_secret_length]u8 {
    var km_buf: [f_constant.len + key_length * 4]u8 = undefined;
    defer std.crypto.secureZero(u8, &km_buf); // holds every DH output
    var len: usize = 0;
    km_buf[len..][0..f_constant.len].* = f_constant;
    len += f_constant.len;
    km_buf[len..][0..key_length].* = dh1;
    len += key_length;
    km_buf[len..][0..key_length].* = dh2;
    len += key_length;
    km_buf[len..][0..key_length].* = dh3;
    len += key_length;
    if (dh4) |d4| {
        km_buf[len..][0..key_length].* = d4;
        len += key_length;
    }
    const km = km_buf[0..len];

    const salt = @as([HkdfSha256.prk_length]u8, @splat(0));
    const prk = HkdfSha256.extract(&salt, km);
    var sk: [shared_secret_length]u8 = undefined;
    HkdfSha256.expand(&sk, info, prk);
    return sk;
}

/// `AD = Encode(IKA) || Encode(IKB)` (spec § "Sending the initial
/// message") — the raw 32-byte X25519 public keys, concatenated.
fn associatedData(ik_a_pub: [key_length]u8, ik_b_pub: [key_length]u8) [associated_data_length]u8 {
    var ad: [associated_data_length]u8 = undefined;
    ad[0..key_length].* = ik_a_pub;
    ad[key_length..].* = ik_b_pub;
    return ad;
}

pub const InitiateError = AgreementError || error{
    /// `initiate` only: `bob_bundle.signed_prekey_signature` failed
    /// `xeddsa.verify` under `bob_bundle.identity_key` — fail-closed, spec
    /// § "X3DH key agreement" step 2 ("Verifies the prekey signature").
    /// Never returned by `initiateUnverified`, which skips this check —
    /// see this file's module doc comment.
    SignedPreKeyVerificationFailed,
};

pub const InitiateOutput = struct {
    agreement: Agreement,
    /// Caller owns `message.ciphertext` (`message.deinit(allocator)`).
    message: InitialMessage,
};

/// Alice's side of X3DH, WITHOUT verifying `bob_bundle`'s XEdDSA
/// signature first — exists so the DH+HKDF agreement is testable in
/// isolation from `xeddsa.verify`. **Not the fail-closed entry point** —
/// real callers should use `initiate` (skipping verification breaks
/// X3DH's mutual authentication — see `SPEC.md`'s threat model).
///
/// Spec § "X3DH key agreement" steps 3-5 (verification, step 2, is
/// deliberately skipped here):
///
/// 1. Generate a fresh ephemeral keypair `EKA` (`X25519.KeyPair.generate(io)`).
/// 2. `DH1 = DH(IKA, SPKB)`, `DH2 = DH(EKA, IKB)`, `DH3 = DH(EKA, SPKB)`,
///    and `DH4 = DH(EKA, OPKB)` iff `bob_bundle.one_time_prekey` is set.
/// 3. `SK = KDF(F || DH1 || DH2 || DH3 [|| DH4])` (`deriveSharedSecret`).
/// 4. `AD = Encode(IKA) || Encode(IKB)` (`associatedData`).
/// 5. Seal `initial_plaintext` under a key derived from `SK`, with `AD` as
///    associated data, and package `(IKA_pub, EKA_pub, SPKB's id, OPKB's id
///    if used, that ciphertext)` into the `InitialMessage` Alice sends Bob.
///
/// `alice_ik` by pointer; the output (whose `agreement.shared_secret` is the
/// session secret) through `out`, written only on success. The stack the
/// handshake used is burned before the call returns.
// secret-api-ok: PreKeyBundle is Bob's PUBLISHED bundle (public keys, id, public signature); the lint reads the field name identity_key as secret.
pub fn initiateUnverified(
    allocator: std.mem.Allocator,
    alice_ik: *const IdentityKey,
    bob_bundle: PreKeyBundle,
    initial_plaintext: []const u8,
    io: std.Io,
    out: *InitiateOutput,
) (AgreementError || std.mem.Allocator.Error)!void {
    return burn.run(burn.x3dh_burn, (AgreementError || std.mem.Allocator.Error)!void, initiateUnverifiedBody, .{ allocator, alice_ik, bob_bundle, initial_plaintext, io, out });
}

fn initiateUnverifiedBody(
    allocator: std.mem.Allocator,
    alice_ik: *const IdentityKey,
    bob_bundle: PreKeyBundle,
    initial_plaintext: []const u8,
    io: std.Io,
    out: *InitiateOutput,
) (AgreementError || std.mem.Allocator.Error)!void {
    // `EKA` is single-use and feeds three of the four DHs — it is the only
    // secret Alice contributes to this session that is not her long-term
    // identity key, so it carries the run's forward secrecy on its own.
    var ek: X25519.KeyPair = undefined;
    generateKeyPair(io, &ek);

    const dh1 = try dh(alice_ik.secret_key, bob_bundle.signed_prekey);
    const dh2 = try dh(ek.secret_key, bob_bundle.identity_key);
    const dh3 = try dh(ek.secret_key, bob_bundle.signed_prekey);
    const dh4: ?[key_length]u8 = if (bob_bundle.one_time_prekey) |opk_pub|
        try dh(ek.secret_key, opk_pub)
    else
        null;

    const shared_secret = deriveSharedSecret(dh1, dh2, dh3, dh4);
    const ad = associatedData(alice_ik.public_key, bob_bundle.identity_key);

    const ciphertext_owned = try initial_message.seal(allocator, shared_secret, &ad, initial_plaintext);
    out.* = .{
        .agreement = .{ .shared_secret = shared_secret, .associated_data = ad },
        .message = .{
            .identity_key = alice_ik.public_key,
            .ephemeral_key = ek.public_key,
            .signed_prekey_id = bob_bundle.signed_prekey_id,
            .one_time_prekey_id = if (bob_bundle.one_time_prekey != null) bob_bundle.one_time_prekey_id else null,
            .ciphertext = ciphertext_owned,
        },
    };
}

/// Alice's side of X3DH, FAIL-CLOSED (the entry point a real caller
/// should use): verifies `bob_bundle`'s XEdDSA signature under
/// `xeddsa.verify` first (spec § "X3DH key agreement" step 2) and only
/// then defers to `initiateUnverified`.
// secret-api-ok: PreKeyBundle is Bob's PUBLISHED bundle (public keys, id, public signature); the lint reads the field name identity_key as secret.
pub fn initiate(
    allocator: std.mem.Allocator,
    alice_ik: *const IdentityKey,
    bob_bundle: PreKeyBundle,
    initial_plaintext: []const u8,
    io: std.Io,
    out: *InitiateOutput,
) (InitiateError || std.mem.Allocator.Error)!void {
    if (!xeddsa.verify(bob_bundle.identity_key, &bob_bundle.signed_prekey, bob_bundle.signed_prekey_signature))
        return error.SignedPreKeyVerificationFailed;
    return initiateUnverified(allocator, alice_ik, bob_bundle, initial_plaintext, io, out);
}

pub const RespondError = AgreementError || initial_message.OpenError;

pub const RespondOutput = struct {
    agreement: Agreement,
    /// The initial message's plaintext. Caller owns it (`allocator.free`).
    plaintext: []u8,
};

/// Bob's side of X3DH (spec § "Receiving the initial message" steps
/// 1-2): recomputes the SAME four DHs from Bob's own private material +
/// Alice's `InitialMessage`, landing on the identical `SK`/`AD`
/// `initiateUnverified` derived (X25519 DH is symmetric:
/// `DH(a_priv, b_pub) == DH(b_priv, a_pub)`, so Bob needs no data Alice
/// didn't already send).
///
/// `bob_opk` MUST be provided iff `alice_initial.one_time_prekey_id` is
/// non-null (the specific one-time prekey Alice's message names) —
/// callers look it up by id from local storage; a mismatch (Alice named
/// an id Bob no longer has, or Bob has one but Alice's message says
/// `null`) is a caller-side bug this function does not itself detect
/// (it only uses whichever of the two `?` values it is given — see
/// `SPEC.md` for the id-mismatch caveat a production integration must
/// check).
///
/// Then spec § "Receiving the initial message" step 3: open the initial
/// ciphertext under `SK` and `AD`. If it does not authenticate, `SK` is zeroed
/// and `error.InitialMessageAuthenticationFailed` returned — no `Agreement`
/// escapes a handshake whose first message did not verify.
///
/// Bob's keys by pointer; the output (the session secret) through `out`,
/// written only on success. Stack burned before the call returns.
// secret-api-ok: alice_initial is the received wire message (public keys, ids, ciphertext); Bob's secret keys are passed by pointer.
pub fn respond(
    allocator: std.mem.Allocator,
    bob_ik: *const IdentityKey,
    bob_spk: *const SignedPreKey,
    bob_opk: ?*const OneTimePreKey,
    alice_initial: InitialMessage,
    out: *RespondOutput,
) RespondError!void {
    return burn.run(burn.x3dh_burn, RespondError!void, respondBody, .{ allocator, bob_ik, bob_spk, bob_opk, alice_initial, out });
}

fn respondBody(
    allocator: std.mem.Allocator,
    bob_ik: *const IdentityKey,
    bob_spk: *const SignedPreKey,
    bob_opk: ?*const OneTimePreKey,
    alice_initial: InitialMessage,
    out: *RespondOutput,
) RespondError!void {
    const dh1 = try dh(bob_spk.key_pair.secret_key, alice_initial.identity_key);
    const dh2 = try dh(bob_ik.secret_key, alice_initial.ephemeral_key);
    const dh3 = try dh(bob_spk.key_pair.secret_key, alice_initial.ephemeral_key);
    const dh4: ?[key_length]u8 = if (bob_opk) |opk|
        try dh(opk.key_pair.secret_key, alice_initial.ephemeral_key)
    else
        null;

    var shared_secret = deriveSharedSecret(dh1, dh2, dh3, dh4);
    const ad = associatedData(alice_initial.identity_key, bob_ik.public_key);
    const plaintext = initial_message.open(allocator, shared_secret, &ad, alice_initial.ciphertext) catch |err| {
        std.crypto.secureZero(u8, &shared_secret);
        return err;
    };
    out.* = .{
        .agreement = .{ .shared_secret = shared_secret, .associated_data = ad },
        .plaintext = plaintext,
    };
}

/// Generates a fresh `SignedPreKey`: a new X25519 keypair plus Bob's
/// XEdDSA signature over its PUBLIC half, under `bob_ik` (spec: "SPK_B ...
/// signed ... with IK_B"). `z` is the 64 bytes of signing randomness
/// `xeddsa.sign` consumes — fill from `io.random`, like the callers in
/// `kat_test.zig` do.
///
/// Note the asymmetry between the two sources of randomness here, and that
/// it is deliberate: the KEYPAIR is drawn fail-closed below, while `z`
/// stays a caller-supplied parameter (XEdDSA tolerates a weak `z` — it is
/// hashed together with the secret scalar and the message, never used
/// alone — and passing it in is what makes the published vectors
/// reproducible).
///
/// `bob_ik` by pointer; the new prekey (a secret key inside) through `out`.
/// Stack burned before the call returns.
pub fn generateSignedPreKey(bob_ik: *const IdentityKey, id: u32, z: xeddsa.RandomData, io: std.Io, out: *SignedPreKey) void {
    burn.run(burn.sign_burn, void, generateSignedPreKeyBody, .{ bob_ik, id, z, io, out });
}

fn generateSignedPreKeyBody(bob_ik: *const IdentityKey, id: u32, z: xeddsa.RandomData, io: std.Io, out: *SignedPreKey) void {
    // `SPKB` is medium-term: it signs Bob's bundle for every session opened
    // between two rotations, so one weak draw compromises all of them.
    var kp: X25519.KeyPair = undefined;
    generateKeyPair(io, &kp);
    const sig = xeddsa.sign(&bob_ik.secret_key, &kp.public_key, z);
    out.* = .{ .key_pair = kp, .signature = sig, .id = id };
}

// ── profiles (OMEMO 2 and other deployments of X3DH) ────────────────────
//
// The functions above are the module's own instantiation (`default_profile`):
// X25519 identity keys on the wire, XEdDSA signed prekeys, `x3dh_info`, an
// optional one-time prekey, a sealed initial message. A deployment that fixes
// other parameters (OMEMO 2, XEP-0384 4.2: info "OMEMO X3DH", one-time prekey
// MANDATORY, identity key transferred in Ed25519 form, the signed prekey signed
// with plain Ed25519, no initial ciphertext because the first Double Ratchet
// message travels in the key exchange) picks them in a comptime `Profile` and
// uses `Protocol(profile)`. The agreement itself (four DHs, `F`, HKDF-SHA256
// with a zero salt, `AD = Encode(IK_A) || Encode(IK_B)`) is the same code the
// default entry points run: `deriveSharedSecretInfo`.

/// How identity public keys are encoded on the wire (X3DH `Encode(PK)`), which
/// also fixes the signature scheme of the signed prekey.
pub const IdentityEncoding = enum {
    /// Raw Curve25519 `u` (32 bytes); the signed prekey carries an XEdDSA signature
    /// (`xeddsa.sign`, the spec variant: sign bit forced to 0).
    x25519,
    /// RFC 8032 Ed25519 public key (32 bytes); the signed prekey carries a plain
    /// Ed25519 signature. The Curve25519 key used for the DHs is the birational
    /// image (RFC 7748 section 4.1; `std.crypto.dh.X25519.publicKeyFromEd25519`).
    ed25519,
};

pub const Profile = struct {
    /// HKDF `info` of the key derivation.
    info: []const u8 = x3dh_info,
    /// Refuse bundles and key exchanges without a one-time prekey.
    require_one_time_prekey: bool = false,
    identity_encoding: IdentityEncoding = .x25519,
};

/// The behaviour of the functions at the top of this file.
pub const default_profile: Profile = .{};

/// OMEMO 2 (XEP-0384 0.9.1, `urn:xmpp:omemo:2`).
pub const omemo_profile: Profile = .{
    .info = "OMEMO X3DH",
    .require_one_time_prekey = true,
    .identity_encoding = .ed25519,
};

/// `Protocol(profile).signPreKey` / `generateSignedPreKey` on an `Identity` that cannot sign.
pub const SignPreKeyError = error{
    /// `.ed25519` profiles: the identity's Ed25519 key pair is unusable, because its public key is not the one of its
    /// secret key or the key is degenerate (identity element, non-canonical or weak public key). `Identity.fromSeed`
    /// never builds one; a hand-assembled `Identity` can.
    KeyMismatch,
};

pub const ProfileError = error{
    /// The bundle or key exchange has no one-time prekey and the profile requires one.
    OneTimePreKeyRequired,
    /// A wire identity key that is not a valid point of the profile's curve encoding.
    InvalidIdentityKey,
};

/// The key agreement of one party's side, without the sealed initial message: what a
/// protocol that carries its first message itself (the Double Ratchet's) needs.
pub const RawAgreement = struct {
    agreement: Agreement,
    /// Active side only: the ephemeral public key (`EK_A`) to send.
    ephemeral_key: [key_length]u8 = @splat(0),
};

pub fn Protocol(comptime profile: Profile) type {
    return struct {
        pub const config: Profile = profile;

        /// A party's identity: the Curve25519 keypair of the DHs, the public key as
        /// it travels (`Encode(IK)`) and, for `.ed25519`, the signing keypair.
        pub const Identity = struct {
            dh: X25519.KeyPair,
            wire_public: [key_length]u8,
            ed25519: if (profile.identity_encoding == .ed25519) std.crypto.sign.Ed25519.KeyPair else void,

            /// `.x25519` profiles: wrap a Curve25519 identity keypair.
            /// On the other profile the decl is `{}` (void), not a @compileError: the
            /// check-testonly probe analyzes every pub decl, so a @compileError there (in
            /// the value or in a fn body) breaks it; calling the void is still a compile error.
            pub const fromX25519 = if (profile.identity_encoding == .x25519) fromX25519Impl else {};
            /// `.ed25519` profiles: the identity of an Ed25519 seed (RFC 8032: the DH scalar
            /// is the clamped first half of SHA-512(seed)).
            pub const fromSeed = if (profile.identity_encoding == .ed25519) fromSeedImpl else {};

            fn fromX25519Impl(kp: X25519.KeyPair) Identity {
                return .{ .dh = kp, .wire_public = kp.public_key, .ed25519 = {} };
            }

            fn fromSeedImpl(seed: [32]u8) error{InvalidIdentityKey}!Identity {
                return burn.run(burn.key_burn, error{InvalidIdentityKey}!Identity, fromSeedBody, .{&seed});
            }

            fn fromSeedBody(seed: *const [32]u8) error{InvalidIdentityKey}!Identity {
                const ed = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed.*) catch return error.InvalidIdentityKey;
                const dh_kp = X25519.KeyPair.fromEd25519(ed) catch return error.InvalidIdentityKey;
                return .{ .dh = dh_kp, .wire_public = ed.public_key.toBytes(), .ed25519 = ed };
            }

            pub fn deinit(self: *Identity) void {
                std.crypto.secureZero(u8, &self.dh.secret_key);
                if (profile.identity_encoding == .ed25519) std.crypto.secureZero(u8, std.mem.asBytes(&self.ed25519));
            }
        };

        /// The Curve25519 form of a wire identity key.
        pub fn identityToX25519(wire: [key_length]u8) ProfileError![key_length]u8 {
            switch (profile.identity_encoding) {
                .x25519 => return wire,
                .ed25519 => {
                    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(wire) catch return error.InvalidIdentityKey;
                    return X25519.publicKeyFromEd25519(pk) catch error.InvalidIdentityKey;
                },
            }
        }

        /// `Sig(IK, spk_pub)`. `z` is XEdDSA's randomness (ignored for `.ed25519`, whose
        /// signatures are deterministic, RFC 8032).
        /// Stack burned before the call returns (the `.ed25519` arm runs std's
        /// Ed25519 signing, whose expanded key and nonce stay on the stack).
        ///
        /// `.ed25519` profiles: an `Identity` assembled by hand whose Ed25519 key pair is not
        /// usable (see `SignPreKeyError`) is `error.KeyMismatch`.
        pub fn signPreKey(identity: *const Identity, spk_public: *const [key_length]u8, z: xeddsa.RandomData) SignPreKeyError!xeddsa.Signature {
            return burn.run(burn.sign_burn, SignPreKeyError!xeddsa.Signature, signPreKeyBody, .{ identity, spk_public, &z });
        }

        fn signPreKeyBody(identity: *const Identity, spk_public: *const [key_length]u8, z: *const xeddsa.RandomData) SignPreKeyError!xeddsa.Signature {
            switch (profile.identity_encoding) {
                .x25519 => return xeddsa.sign(&identity.dh.secret_key, spk_public, z.*),
                .ed25519 => {
                    const sig = identity.ed25519.sign(spk_public, null) catch return error.KeyMismatch;
                    return sig.toBytes();
                },
            }
        }

        /// Verifies `sig` as `Sig(IK, spk_public)` under the wire identity key.
        pub fn verifyPreKey(wire_identity: [key_length]u8, spk_public: *const [key_length]u8, sig: xeddsa.Signature) bool {
            switch (profile.identity_encoding) {
                .x25519 => return xeddsa.verify(wire_identity, spk_public, sig),
                // Strict rule (cofactorless, small-order key or R refused, canonical key), as libsodium's
                // crypto_sign_verify_detached and ed25519-dalek's verify_strict; honest signatures all pass.
                .ed25519 => {
                    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(wire_identity) catch return false;
                    ct25519.verifyEd25519Dalek(sig, spk_public, pk.bytes) catch return false;
                    return true;
                },
            }
        }

        /// A fresh signed prekey under `identity` (see `generateSignedPreKey` and `signPreKey` for the errors).
        /// `out` is written only on success. Stack burned before the call returns.
        pub fn generateSignedPreKey(identity: *const Identity, id: u32, z: xeddsa.RandomData, io: std.Io, out: *SignedPreKey) SignPreKeyError!void {
            return burn.run(burn.sign_burn, SignPreKeyError!void, profileGenerateSignedPreKeyBody, .{ identity, id, &z, io, out });
        }

        fn profileGenerateSignedPreKeyBody(identity: *const Identity, id: u32, z: *const xeddsa.RandomData, io: std.Io, out: *SignedPreKey) SignPreKeyError!void {
            var kp: X25519.KeyPair = undefined;
            generateKeyPair(io, &kp);
            errdefer std.crypto.secureZero(u8, &kp.secret_key);
            out.* = .{ .key_pair = kp, .signature = try signPreKeyBody(identity, &kp.public_key, z), .id = id };
        }

        /// Alice's side, fail-closed: the profile's one-time prekey rule, the signed
        /// prekey signature, then the four DHs. No initial message is sealed: the caller
        /// sends `ephemeral_key`, `bob_bundle`'s prekey ids and its own first message.
        // secret-api-ok: PreKeyBundle is Bob's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
        pub fn initiate(
            alice: *const Identity,
            bob_bundle: PreKeyBundle,
            io: std.Io,
            out: *RawAgreement,
        ) (AgreementError || ProfileError || error{SignedPreKeyVerificationFailed})!void {
            return burn.run(burn.x3dh_burn, (AgreementError || ProfileError || error{SignedPreKeyVerificationFailed})!void, profileInitiateBody, .{ alice, bob_bundle, io, out });
        }

        fn profileInitiateBody(
            alice: *const Identity,
            bob_bundle: PreKeyBundle,
            io: std.Io,
            out: *RawAgreement,
        ) (AgreementError || ProfileError || error{SignedPreKeyVerificationFailed})!void {
            if (profile.require_one_time_prekey and bob_bundle.one_time_prekey == null) return error.OneTimePreKeyRequired;
            if (!verifyPreKey(bob_bundle.identity_key, &bob_bundle.signed_prekey, bob_bundle.signed_prekey_signature))
                return error.SignedPreKeyVerificationFailed;
            const bob_ik_dh = try identityToX25519(bob_bundle.identity_key);
            var ek: X25519.KeyPair = undefined;
            defer std.crypto.secureZero(u8, &ek.secret_key);
            generateKeyPair(io, &ek);
            const dh1 = try dh(alice.dh.secret_key, bob_bundle.signed_prekey);
            const dh2 = try dh(ek.secret_key, bob_ik_dh);
            const dh3 = try dh(ek.secret_key, bob_bundle.signed_prekey);
            const dh4: ?[key_length]u8 = if (bob_bundle.one_time_prekey) |opk| try dh(ek.secret_key, opk) else null;
            out.* = .{
                .agreement = .{
                    .shared_secret = deriveSharedSecretInfo(profile.info, dh1, dh2, dh3, dh4),
                    .associated_data = associatedData(alice.wire_public, bob_bundle.identity_key),
                },
                .ephemeral_key = ek.public_key,
            };
        }

        /// Bob's side: the same DHs from his private keys and Alice's wire identity key
        /// and ephemeral key. `bob_opk` must be non-null iff Alice used one; a profile that
        /// requires one refuses `null`.
        pub fn respond(
            bob: *const Identity,
            bob_spk: *const SignedPreKey,
            bob_opk: ?*const OneTimePreKey,
            alice_identity: [key_length]u8,
            alice_ephemeral: [key_length]u8,
            out: *Agreement,
        ) (AgreementError || ProfileError)!void {
            return burn.run(burn.x3dh_burn, (AgreementError || ProfileError)!void, profileRespondBody, .{ bob, bob_spk, bob_opk, alice_identity, alice_ephemeral, out });
        }

        fn profileRespondBody(
            bob: *const Identity,
            bob_spk: *const SignedPreKey,
            bob_opk: ?*const OneTimePreKey,
            alice_identity: [key_length]u8,
            alice_ephemeral: [key_length]u8,
            out: *Agreement,
        ) (AgreementError || ProfileError)!void {
            if (profile.require_one_time_prekey and bob_opk == null) return error.OneTimePreKeyRequired;
            const alice_ik_dh = try identityToX25519(alice_identity);
            const dh1 = try dh(bob_spk.key_pair.secret_key, alice_ik_dh);
            const dh2 = try dh(bob.dh.secret_key, alice_ephemeral);
            const dh3 = try dh(bob_spk.key_pair.secret_key, alice_ephemeral);
            const dh4: ?[key_length]u8 = if (bob_opk) |opk| try dh(opk.key_pair.secret_key, alice_ephemeral) else null;
            out.* = .{
                .shared_secret = deriveSharedSecretInfo(profile.info, dh1, dh2, dh3, dh4),
                .associated_data = associatedData(alice_identity, bob.wire_public),
            };
        }
    };
}

// ── tests ────────────────────────────────────────────────────────────

test "encoded_length / header_length constants match this file's wire layout" {
    try std.testing.expectEqual(@as(usize, 169), PreKeyBundle.encoded_length);
    try std.testing.expectEqual(@as(usize, 77), InitialMessage.header_length);
}

test "f_constant is 32 bytes of 0xFF (X25519 domain-separation prefix, spec sec KDF)" {
    try std.testing.expectEqual(@as(usize, 32), f_constant.len);
    for (f_constant) |b| try std.testing.expectEqual(@as(u8, 0xFF), b);
}

test "the one-time prekey's DH is mixed into SK (DH4 is not optional decoration)" {
    const a: [key_length]u8 = @splat(1);
    const b: [key_length]u8 = @splat(2);
    const c: [key_length]u8 = @splat(3);
    const without = deriveSharedSecret(a, b, c, null);
    const with = deriveSharedSecret(a, b, c, @as([key_length]u8, @splat(4)));
    try std.testing.expect(!std.mem.eql(u8, &without, &with));
}

// ── no-panic sweep 2026-12-22 ─────────────────────────────────────────

/// `r` must be an error union holding the error named `name` (by name, so the test
/// also compiles against a build whose function does not return that error).
fn expectErrName(comptime name: []const u8, r: anytype) !void {
    if (comptime @typeInfo(@TypeOf(r)) != .error_union) return error.TestUnexpectedResult;
    if (r) |_| return error.TestUnexpectedResult else |e| try std.testing.expectEqualStrings(name, @errorName(e));
}

test "sweep: InitialMessage.toBytes refuses a ciphertext whose length does not fit the 4-byte field" {
    // A slice header over memory that is never read, and an allocator that refuses (an unfixed build asked it for 4 GiB): the length alone is under test.
    const huge = @as([*]const u8, @ptrFromInt(0x1000))[0 .. @as(usize, std.math.maxInt(u32)) + 1];
    const m: InitialMessage = .{
        .identity_key = @splat(1),
        .ephemeral_key = @splat(2),
        .signed_prekey_id = 3,
        .one_time_prekey_id = null,
        .ciphertext = huge,
    };
    try expectErrName("CiphertextTooLong", m.toBytes(std.testing.failing_allocator));
}

test "sweep: signPreKey and generateSignedPreKey on an Ed25519 identity with a mismatched key pair are errors" {
    const P = Protocol(omemo_profile);
    var id = try P.Identity.fromSeed(@splat(0x31));
    defer id.deinit();
    const other = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x32));
    id.ed25519.public_key = other.public_key; // hand-built: the public key is not the secret key's
    const spk_pub: [key_length]u8 = @splat(7);
    try expectErrName("KeyMismatch", P.signPreKey(&id, &spk_pub, @splat(0)));
    var out: SignedPreKey = undefined;
    try expectErrName("KeyMismatch", P.generateSignedPreKey(&id, 1, @splat(0), std.testing.io, &out));
}
