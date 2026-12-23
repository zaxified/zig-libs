// SPDX-License-Identifier: MIT
//! oscore — OSCORE (Object Security for Constrained RESTful Environments,
//! RFC 8613): end-to-end application-layer security for CoAP (and
//! CoAP-mappable HTTP), built on a COSE_Encrypt0 wrapper around an AEAD.
//! This module targets the MANDATORY-to-implement ciphersuite only:
//! **AES-CCM-16-64-128** (COSE algorithm 10, RFC 8152 §10.2 — 128-bit key,
//! 13-byte nonce, 64-bit/8-byte tag) for the AEAD, and **HKDF-SHA-256**
//! (RFC 5869) for §3.2.1 context derivation.
//!
//! **Status: complete** — all six crypto cores implemented and KAT-validated,
//! green in Debug + ReleaseFast. REAL pure-bookkeeping pieces: the
//! §3.2.1 `info` CBOR encoder (`encodeInfo`), the §5.4 `aad_array`/
//! `Enc_structure` CBOR encoders (`encodeAadArray`, `encodeEncStructure`),
//! the §6.1 compressed COSE option codec (`OscoreOption`), and the §3.2.2
//! anti-replay sliding window (`ReplayWindow`). The six crypto CORES —
//! `deriveKey`/`deriveContext` (§3.2.1 HKDF-SHA-256 context derivation),
//! `computeNonce` (§5.2 partial-IV/ID nonce XOR), `buildAad` (§5.4 AAD
//! composition), `protect`/`unprotect` (§8 AES-CCM-16-64-128 seal/open with
//! nonce+AAD construction and, on the receive path, fail-closed AEAD +
//! replay-window enforcement) — reproduce RFC 8613 Appendix C byte-exact.
//! `kat_vectors.zig` carries RFC 8613 Appendix C's OFFICIAL test vectors
//! (all six C.1-C.3 key-derivation vectors, client AND server directions,
//! plus all five C.4-C.8 protected-message vectors) byte-exact, transcribed
//! from the RFC text — see `NOTICE`. `kat_test.zig` asserts them all: the
//! REAL encoders against every `info`/`aad_array`/option field, and the
//! cores' Sender/Recipient Key + Common IV + nonce + AAD + ciphertext +
//! tamper-rejection + replay-rejection + an end-to-end round-trip. (NB: C.7
//! is a RESPONSE reusing the REQUEST's nonce — not a `protect` output — so
//! the protect-reproduces test skips it; it is still covered byte-exact by
//! the `unprotect` round-trip, which reconstructs the reused nonce.)
//!
//! ## Zig std recon (verify against std 0.16 source before relying on it)
//!
//! - `aesccm.Aes128Ccm8Nonce13` (sibling module; std's `Aes128Ccm8` was the
//!   AEAD until 2026-12-12) is `Ccm(Aes128, tag_len=8, nonce_len=13)` —
//!   **exactly** OSCORE's AES-CCM-16-64-128: 128-bit key, 13-byte nonce,
//!   8-byte/64-bit tag. Its API — `encrypt(c, tag: *[8]u8, m, ad, npub: [13]u8,
//!   key: [16]u8) Error!void` / `decrypt(m, c, tag: [8]u8, ad, npub: [13]u8,
//!   key: [16]u8) OpenError!void` — is a SEPARATE-tag-out-param shape (not
//!   ciphertext-appended-tag internally; `protect`/`unprotect` below are
//!   responsible for the COSE ciphertext-then-tag wire convention, RFC
//!   8152 §5.2). So the AEAD itself is NOT a gap — the crypto work this
//!   module supplies is the OSCORE CONSTRUCTION around it (context
//!   derivation, the nonce, the AAD, the compressed-option wire format,
//!   replay protection).
//! - `std.crypto.kdf.hkdf.HkdfSha256` supplies `extract(salt, ikm) -> [32]u8`
//!   and `expand(out, ctx, prk) void` — exactly RFC 5869's two-phase HKDF
//!   that §3.2.1 specifies (`ctx` there is OSCORE's own `info`).
//! - `std.crypto.hash.sha2.Sha256` (used internally by the above; this
//!   module never calls it directly).
//! - Zig std GAP: yes — std has no CBOR encoder/decoder and no OSCORE/COSE
//!   layer of any kind; both the CBOR primitives and the whole OSCORE
//!   construction (security context, nonce, AAD, compressed option,
//!   replay window) are this module's own, clean-room from RFC 8613's
//!   public text (see `NOTICE`).
//!
//! ## Scope / non-goals
//!
//! This module is **CoAP-agnostic by design**: it never imports the
//! sibling `coap` module (no build dep — `meta.deps = .{}`) and never
//! parses/serializes a CoAP message itself. `protect`/`unprotect` operate
//! on the RFC 8613 §5.3 "plaintext" (CoAP Code + Class E options + payload
//! marker + payload) and the §5.4 "options" (Class I options) as OPAQUE
//! byte strings the CALLER assembles — that assembly is the intended job
//! of the sibling `coap` module (RFC 7252 message codec, already in this
//! repository), wiring OSCORE in as its object-security layer. Likewise,
//! per-exchange bookkeeping (matching a response's Token back to the
//! request that generated it, so a response protector knows whether to
//! reuse the request's nonce per §5.2) is the CALLER's job — this module
//! takes whichever `(id, Partial IV)` pair the caller supplies.
//!
//! Only AES-CCM-16-64-128 (COSE alg 10) + HKDF-SHA-256 is implemented.
//! RFC 8613 §3.2 also permits other COSE AEAD/HKDF algorithm pairs by
//! agreement — out of scope for this pass (`Algorithm` has exactly one
//! member).

const std = @import("std");
const aesccm = @import("aesccm");
const burn = @import("burn.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "OSCORE (RFC 8613) — end-to-end object security for CoAP: HKDF context derivation, AES-CCM AEAD, anti-replay sliding window.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation over caller-supplied bytes — no I/O, no CoAP framing of its own
    // A `SecurityContext` is mutable per-connection state (the Sender
    // Sequence Number increments on every `protect`; the Recipient's
    // `ReplayWindow` slides on every accepted `unprotect`) that ONE
    // caller owns and mutates via `*SecurityContext` — the same shape as
    // `bolt8.Transport`, not the fully-immutable-value shape of
    // `bip340`/`adaptor`'s keys.
    .concurrency = .single_owner,
    .model_after = "RFC 8613 (OSCORE) \u{2014} AES-CCM-16-64-128 (COSE algorithm 10, RFC 8152 \u{a7}10.2) mandatory-to-implement AEAD + HKDF-SHA-256 (RFC 5869) context derivation; the sibling aesccm module (Aes128Ccm8Nonce13) supplies the exact AEAD, std.crypto.kdf.hkdf.HkdfSha256 the KDF",
    .deps = .{"aesccm"}, // aesccm (the AEAD) and std — deliberately NOT depending on the sibling `coap` module, see the module doc comment's "Scope / non-goals"
};

/// AES-CCM-16-64-128 from the sibling `aesccm` module (13-byte nonce, 8-byte tag).
const Ccm = aesccm.Aes128Ccm8Nonce13;

// ── algorithm constants (AES-CCM-16-64-128 only — RFC 8613 §3.2's default) ──

/// COSE algorithm 10 (RFC 8152 §10.2): the only AEAD this module
/// implements — RFC 8613 §3.2's mandatory-to-implement default.
pub const Algorithm = enum(i16) {
    aes_ccm_16_64_128 = 10,
};

/// `aesccm.Aes128Ccm8Nonce13.key_length` — 128-bit AEAD key.
pub const key_length: usize = 16;
/// `aesccm.Aes128Ccm8Nonce13.nonce_length` — 13-byte AEAD nonce.
pub const nonce_length: usize = 13;
/// `aesccm.Aes128Ccm8Nonce13.tag_length` — 8-byte/64-bit AEAD tag.
pub const tag_length: usize = 8;

/// §5.2 Figure 8's "nonce length minus 6 bytes" ID_PIV field width — at
/// `nonce_length == 13`, that is 7 bytes. A Sender/Recipient ID longer
/// than this cannot be used to generate a nonce at this algorithm
/// (`computeNonce` rejects it).
pub const id_piv_field_width: usize = nonce_length - 6;

/// The Partial IV / Sender Sequence Number's maximum value: it must fit
/// in the AEAD nonce's 5-byte PIV field (§5.2), i.e. `< 2^40`. Enforced
/// at EVERY place a Partial IV enters a nonce — `protect` (as
/// `error.SequenceNumberExhausted`) and `computeNonce`/`unprotect` (as
/// `error.PartialIvTooLarge`) — not only on the sending side: a
/// `partial_iv >= 2^40` silently truncated to its low 5 bytes would
/// collide with the nonce of `partial_iv mod 2^40`.
pub const max_partial_iv: u64 = (1 << 40) - 1;

/// AES-CCM-16-64-128's per-message plaintext ceiling. CCM (RFC 3610 §2)
/// spends `L = 15 - nonce_length` bytes of its B_0 block on the message
/// length; at `nonce_length == 13` that is `L = 2`, so ONE AEAD invocation
/// covers at most `2^16 - 1 = 65 535` bytes of plaintext. `std`'s
/// std's `Aes128Ccm8` stated this bound only as a debug `assert` on the
/// ENCRYPT path (nothing at all on decrypt), so `protect`/`unprotect`
/// enforce it themselves, before any AEAD work: in Debug/ReleaseSafe the
/// unguarded decrypt path panicked in `formatB0Block`'s `@intCast` BEFORE
/// the tag was checked (a pre-authentication remote crash), and in
/// ReleaseFast the encrypt path emitted a message whose length field was
/// `len mod 2^16` — bytes no conformant CCM implementation can verify.
/// A CoAP stack that assembles a block-wise (RFC 7959) body MUST protect
/// each block separately; OSCORE itself never protects more than one
/// CoAP message per AEAD call.
pub const max_plaintext_len: usize = (1 << 16) - 1;
/// `max_plaintext_len + tag_length`: the longest OSCORE payload
/// (ciphertext-then-tag) `unprotect` will accept.
pub const max_ciphertext_len: usize = max_plaintext_len + tag_length;

// ── security context (RFC 8613 §3.1) ────────────────────────────────────

/// The Common Context (§3.1): parameters shared by both the Sender and
/// Recipient side of one endpoint's security context.
pub const CommonContext = struct {
    algorithm: Algorithm = .aes_ccm_16_64_128,
    /// Derived from Master Secret/Salt/ID Context by `deriveKey`/
    /// `deriveContext` (§3.2.1) — used to generate the AEAD nonce (§5.2).
    common_iv: [nonce_length]u8,
};

/// The Sender Context (§3.1): this endpoint's OWN identity + key, used to
/// PROTECT (encrypt) messages it sends.
pub const SenderContext = struct {
    /// Sender ID (SID). MUST be `<= id_piv_field_width` (7) bytes at this
    /// algorithm for `computeNonce` to accept it.
    id: []const u8,
    /// Derived via `deriveKey(..., id = sender_id, label = .key)`.
    key: [key_length]u8,
    /// The Sender Sequence Number (§3.1/§3.2.2): starts at 0, incremented
    /// by `protect` on every successful call. Used as this endpoint's own
    /// Partial IV.
    ///
    /// ⚠ This is RAM state (§7.5): it does NOT survive a reboot on its
    /// own, and re-deriving the context restarts it at 0 — which reuses
    /// every `(key, nonce)` pair already spent, a full AES-CCM break (the
    /// second plaintext falls out of the XOR of two ciphertexts, no key
    /// needed). A caller whose Security Context outlives the process MUST
    /// checkpoint it (`needsCheckpoint`) and resume it after a restart
    /// (`resumeAfterRestart`) per Appendix B.1.1, or establish a fresh
    /// context (§7.5 alternatives 2-4) instead.
    sequence_number: u64 = 0,

    /// RFC 8613 Appendix B.1.1, the write side: "Before using a Sender
    /// Sequence Number that is evenly divisible by K ... store the Sender
    /// Sequence Number (SSN1) in nonvolatile memory." Returns `true` when
    /// the NEXT `protect` call will consume a sequence number that is a
    /// multiple of `k` — the caller then persists `sequence_number`
    /// BEFORE calling `protect`. `k` trades storage writes for burned
    /// sequence numbers (a restart skips up to `2k + f` of them). `k == 0`
    /// answers `true`: persist before every message.
    pub fn needsCheckpoint(sc: SenderContext, k: u64) bool {
        return k == 0 or sc.sequence_number % k == 0;
    }

    /// RFC 8613 Appendix B.1.1, the read side after a reboot: "SSN2 =
    /// SSN1 + K + F", where `stored` is the last value `needsCheckpoint`
    /// had the caller persist, `k` is the SAME step it was persisted
    /// with, and `f` (positive) covers the nonvolatile write's own delay
    /// or failure — B.1.1: "F MUST be set so that the last Sender
    /// Sequence Number used before reboot is never larger than SSN2", and
    /// if no such `f` can be guaranteed for the storage at hand, this
    /// method MUST NOT be used (re-derive with fresh randomness instead,
    /// Appendix B.2). The result is rounded up to a multiple of `k`, so
    /// that `needsCheckpoint(k)` fires before the first message after the
    /// restart: without that, a second restart before the next multiple
    /// would resume at the same number again and reuse nonces. Fails with
    /// `error.SequenceNumberExhausted` when the resumed value would exceed
    /// `max_partial_iv`, or when `k` or `f` is zero (no safe number can be
    /// derived): the context must then be re-established (§7.2.1), never
    /// resumed.
    pub fn resumeAfterRestart(sc: *SenderContext, stored: u64, k: u64, f: u64) error{SequenceNumberExhausted}!void {
        if (k == 0 or f == 0) return error.SequenceNumberExhausted;
        const step = std.math.add(u64, k, f) catch return error.SequenceNumberExhausted;
        const lowest = std.math.add(u64, stored, step) catch return error.SequenceNumberExhausted;
        const past = lowest % k;
        const resumed = if (past == 0) lowest else std.math.add(u64, lowest, k - past) catch
            return error.SequenceNumberExhausted;
        if (resumed > max_partial_iv) return error.SequenceNumberExhausted;
        sc.sequence_number = resumed;
    }
};

/// The Recipient Context (§3.1): the OTHER endpoint's identity + key,
/// used to UNPROTECT (verify + decrypt) messages received from it, plus
/// the replay-protection state for that direction.
pub const RecipientContext = struct {
    /// Recipient ID (RID) — the peer's Sender ID. Same length ceiling as
    /// `SenderContext.id`.
    id: []const u8,
    /// Derived via `deriveKey(..., id = recipient_id, label = .key)`.
    key: [key_length]u8,
    /// §3.2.2/§7.4's sliding anti-replay window — REAL, see
    /// `ReplayWindow` below. Server-only per §3.1 ("Replay Window
    /// (Server only)"), but harmless to carry on a client too (a client
    /// that never receives Observe-style repeated requests simply never
    /// exercises it).
    ///
    /// ⚠ RAM state (§7.5): a re-derived context starts with an EMPTY
    /// window that accepts any Partial IV, so every request captured
    /// before the restart replays cleanly. A server whose context
    /// outlives the process MUST NOT trust a fresh window — see
    /// `ReplayWindow.resumeAtLowerLimit` for Appendix B.1.2's recovery.
    replay_window: ReplayWindow = .{},
};

/// A full OSCORE security context for one endpoint (§3.1's three-part
/// Common/Sender/Recipient split, bundled together as `deriveContext`
/// returns it). `sender`/`recipient` are NOT symmetric with the peer's own
/// context — see the module-level `Figure 4` cross-reference in RFC
/// 8613 §3.1: this endpoint's `sender` mirrors the peer's `recipient`,
/// and vice versa.
pub const SecurityContext = struct {
    common: CommonContext,
    sender: SenderContext,
    recipient: RecipientContext,
};

// ── ReplayWindow (RFC 8613 §3.2.2 / §7.4) — REAL, pure bookkeeping ─────
//
// A sliding anti-replay window (RFC 6347 §4.1.2.6-style, the mechanism
// §3.2.2 names as its default), backed by a u64 bitmap. NOT a crypto
// core: this is pure integer/bit bookkeeping over PUBLIC sequence
// numbers (the AEAD tag is what actually authenticates a message; the
// replay window only decides whether to bother verifying one a second
// time), so it is implemented for real here rather than left for the
// crypto-specialist pass.

/// RFC 8613 §3.2.2's stated default window size.
pub const default_replay_window_size: u7 = 32;

/// A per-Recipient-Context sliding anti-replay window over Partial IV
/// values (§3.2.2, §7.4). Tracks the highest sequence number seen plus a
/// bitmap of which of the `window_size` sequence numbers just below it
/// have already been seen. `window_size` is bounded to 64 by the `u64`
/// bitmap backing (RFC 8613 does not mandate a specific size — "may be
/// different in the two endpoints", §3.2 — 64 comfortably covers the
/// §3.2.2 default of 32 and any deployment-specific widening within a
/// single AEAD-tag's worth of reordering tolerance).
pub const ReplayWindow = struct {
    highest_seen: u64 = 0,
    /// Bit `i` (0-indexed) set means `highest_seen - (i + 1)` has been
    /// seen. Only the low `window_size` bits are meaningful.
    mask: u64 = 0,
    /// False until the first `update` — before that, `check` accepts
    /// anything (there is nothing yet to compare against; the OSCORE
    /// Recipient Context has no notion of an a-priori "expected first
    /// sequence number").
    initialized: bool = false,
    window_size: u7 = default_replay_window_size,

    /// Effective window size. The u64 `mask` can track at most 64 sequence
    /// numbers below the high-water mark, so the window never exceeds 64 even if
    /// a caller sets a larger `window_size` (a `u7`, up to 127) — without this
    /// clamp a `diff`/`shift` of 64..126 would `@intCast` to `u6` and panic
    /// (config-gated latent panic on a hostile `partial_iv`).
    fn effWindow(rw: ReplayWindow) u7 {
        return @min(rw.window_size, 64);
    }

    /// Returns `true` if `seq` would be ACCEPTED right now (not an exact
    /// duplicate, not outside the window, not already recorded) —
    /// read-only, does not mutate `rw`. Callers MUST call `update` only
    /// AFTER independently verifying `seq`'s message (i.e. after the AEAD
    /// tag check succeeds) — see `update`'s own doc comment for why.
    pub fn check(rw: ReplayWindow, seq: u64) bool {
        if (!rw.initialized) return true;
        if (seq > rw.highest_seen) return true;
        const diff = rw.highest_seen - seq;
        if (diff == 0) return false; // exact duplicate of the highest seen sequence number
        if (diff > rw.effWindow()) return false; // too old — fell off the trailing edge of the window
        const bit: u64 = @as(u64, 1) << @intCast(diff - 1);
        return (rw.mask & bit) == 0;
    }

    /// Records `seq` as seen, sliding the window forward if `seq` is a
    /// new high-water mark. MUST only be called for a `seq` that has
    /// ALREADY passed AEAD verification (i.e. call `check` first, verify
    /// the message, and only then `update`) — recording an unverified
    /// sequence number here would let an on-path attacker "burn" a
    /// legitimate future replay-window slot by replaying (or forging)
    /// a garbage message with that sequence number before the real one
    /// arrives, causing the real message to be rejected as a replay
    /// it never was.
    pub fn update(rw: *ReplayWindow, seq: u64) void {
        if (!rw.initialized) {
            rw.highest_seen = seq;
            rw.mask = 0;
            rw.initialized = true;
            return;
        }
        if (seq > rw.highest_seen) {
            const shift = seq - rw.highest_seen;
            if (shift > rw.effWindow()) {
                rw.mask = 0;
            } else if (shift == 64) {
                // The old highest_seen sits exactly at the trailing edge (diff
                // == window == 64), which `check` still treats as in range, so
                // it must stay marked; `<< 64` is not expressible on u64. Same
                // defect as `aeadframe`'s window, found there by its mutation
                // run.
                rw.mask = @as(u64, 1) << 63;
            } else {
                const shift_amt: u6 = @intCast(shift);
                // The old highest_seen now sits at bit (shift - 1) in the
                // re-based window; the rest of the old mask shifts up
                // alongside it.
                rw.mask = (rw.mask << shift_amt) | (@as(u64, 1) << @intCast(shift - 1));
            }
            rw.highest_seen = seq;
        } else if (seq < rw.highest_seen) {
            const diff = rw.highest_seen - seq;
            if (diff <= rw.effWindow()) {
                rw.mask |= @as(u64, 1) << @intCast(diff - 1);
            }
        }
        // seq == highest_seen: already implicitly "seen" (check's diff==0
        // branch); nothing further to record.
    }

    /// RFC 8613 Appendix B.1.2, after a reboot lost the window: "the
    /// Partial IV of the second request is set as the lower limit of the
    /// Replay Window". Re-initializes the window so that `lower_limit`
    /// AND EVERY Partial IV below it are rejected as replays, and only
    /// `lower_limit + 1` onwards is accepted — the window is
    /// `initialized` with `highest_seen = lower_limit` and a fully SET
    /// mask (nothing below the mark is "unseen"), so genuinely reordered
    /// older requests are lost too. That is the fail-closed side §7.5
    /// mandates ("MUST NOT accept previously received messages").
    ///
    /// The ONLY safe sources of `lower_limit` are (a) B.1.2's own: the
    /// Partial IV of a request the server has just verified FRESH via the
    /// Echo option (RFC 9175) after the reboot — the caller does that
    /// exchange, this module has no CoAP layer; or (b) a persisted
    /// high-water mark that was written to nonvolatile memory BEFORE the
    /// message carrying it was accepted (write-ahead), never after. A
    /// value persisted lazily is a replay hole exactly as wide as the
    /// messages accepted between the last write and the crash — do NOT
    /// simply store and reload `highest_seen`/`mask`.
    pub fn resumeAtLowerLimit(rw: *ReplayWindow, lower_limit: u64) void {
        rw.highest_seen = lower_limit;
        rw.mask = std.math.maxInt(u64);
        rw.initialized = true;
    }
};

// ── CBOR primitives (RFC 7049) — REAL, generic, no OSCORE-specific shape ──
//
// Minimal major-type-header encoder covering exactly what §3.2.1's `info`
// and §5.4's `aad_array`/`Enc_structure` need: array/bstr/text-string
// headers and small non-negative integers. Not a general CBOR library
// (no maps, no negative ints, no floats/tags) — OSCORE's own fixed shapes
// never need those.

fn cborHead(list: *std.ArrayList(u8), allocator: std.mem.Allocator, major: u3, arg: u64) std.mem.Allocator.Error!void {
    const mt: u8 = @as(u8, major) << 5;
    if (arg < 24) {
        try list.append(allocator, mt | @as(u8, @intCast(arg)));
    } else if (arg <= 0xFF) {
        try list.append(allocator, mt | 24);
        try list.append(allocator, @intCast(arg));
    } else if (arg <= 0xFFFF) {
        try list.append(allocator, mt | 25);
        var buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &buf, @intCast(arg), .big);
        try list.appendSlice(allocator, &buf);
    } else if (arg <= 0xFFFFFFFF) {
        try list.append(allocator, mt | 26);
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &buf, @intCast(arg), .big);
        try list.appendSlice(allocator, &buf);
    } else {
        try list.append(allocator, mt | 27);
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, arg, .big);
        try list.appendSlice(allocator, &buf);
    }
}

fn cborArrayHeader(list: *std.ArrayList(u8), allocator: std.mem.Allocator, count: u64) std.mem.Allocator.Error!void {
    try cborHead(list, allocator, 4, count);
}

fn cborUint(list: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u64) std.mem.Allocator.Error!void {
    try cborHead(list, allocator, 0, value);
}

fn cborBstr(list: *std.ArrayList(u8), allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error!void {
    try cborHead(list, allocator, 2, bytes.len);
    try list.appendSlice(allocator, bytes);
}

fn cborTextString(list: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) std.mem.Allocator.Error!void {
    try cborHead(list, allocator, 3, s.len);
    try list.appendSlice(allocator, s);
}

/// CBOR `null` (major type 7, simple value 22) — a single `0xf6` byte.
fn cborNull(list: *std.ArrayList(u8), allocator: std.mem.Allocator) std.mem.Allocator.Error!void {
    try cborHead(list, allocator, 7, 22);
}

// ── §3.2.1 `info` CBOR array — REAL, validated byte-exact against Appendix C ──

/// The Sender/Recipient/Common-IV distinction §3.2.1's `info.type` field
/// encodes (`"Key"` or `"IV"`).
pub const KeyLabel = enum {
    key,
    iv,

    pub fn text(label: KeyLabel) []const u8 {
        return switch (label) {
            .key => "Key",
            .iv => "IV",
        };
    }
};

/// RFC 8613 §3.2.1's `info` CBOR array:
///
/// ```text
/// info = [
///   id : bstr,
///   id_context : bstr / nil,
///   alg_aead : int,
///   type : tstr,
///   L : uint,
/// ]
/// ```
///
/// `id` is the Sender ID or Recipient ID when `label == .key`, and MUST
/// be the empty slice `&.{}` when `label == .iv` (deriving the Common
/// IV) — §3.2.1: "the empty byte string when deriving the Common IV".
/// This function does not itself enforce that convention (it just
/// encodes whatever `id`/`label` it is given); `deriveContext` is the
/// caller responsible for getting it right by construction.
///
/// REAL — pure CBOR assembly, no secret-touching arithmetic. Byte-exact
/// against every one of Appendix C.1-C.3's six `info (for Sender/
/// Recipient Key)` and three `info (for Common IV)` fields (`kat_test.zig`).
pub fn encodeInfo(
    allocator: std.mem.Allocator,
    id: []const u8,
    id_context: ?[]const u8,
    algorithm: Algorithm,
    label: KeyLabel,
    length: u16,
) std.mem.Allocator.Error![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try cborArrayHeader(&list, allocator, 5);
    try cborBstr(&list, allocator, id);
    if (id_context) |ctx| {
        try cborBstr(&list, allocator, ctx);
    } else {
        try cborNull(&list, allocator);
    }
    try cborUint(&list, allocator, @intCast(@backingInt(algorithm)));
    try cborTextString(&list, allocator, label.text());
    try cborUint(&list, allocator, length);
    return list.toOwnedSlice(allocator);
}

// ── §5.4 AAD (Enc_structure / aad_array) — REAL sub-encoders + STUBBED buildAad ──

/// The pieces `encodeAadArray`/`buildAad` need beyond the
/// `SecurityContext` itself — RFC 8613 §5.4's `aad_array` fields.
pub const AadParams = struct {
    /// §5.4: "Implementations of this specification MUST set this field
    /// to 1."
    oscore_version: u8 = 1,
    algorithm: Algorithm = .aes_ccm_16_64_128,
    /// The 'kid' of the COSE object of the ORIGINAL REQUEST — even when
    /// building the AAD for a RESPONSE (§5.4: "request_kid: contains the
    /// value of the 'kid' in the COSE object of the request").
    request_kid: []const u8,
    /// The 'Partial IV' of the COSE object of the ORIGINAL REQUEST — same
    /// caveat as `request_kid`.
    request_piv: []const u8,
    /// The Class I options (§4.1.2) of the original message, RFC 7252
    /// §3.1 delta-encoded — `&.{}` when there are none (every Appendix C
    /// vector has none).
    options: []const u8 = &.{},
};

/// RFC 8613 §5.4's `aad_array`:
///
/// ```text
/// aad_array = [
///   oscore_version : uint,
///   algorithms : [ alg_aead : int ],
///   request_kid : bstr,
///   request_piv : bstr,
///   options : bstr,
/// ]
/// ```
///
/// REAL — pure CBOR assembly (the same shape of work as `encodeInfo`).
/// Byte-exact against every one of Appendix C.4-C.8's `aad_array` fields
/// (`kat_test.zig`).
pub fn encodeAadArray(allocator: std.mem.Allocator, params: AadParams) std.mem.Allocator.Error![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try cborArrayHeader(&list, allocator, 5);
    try cborUint(&list, allocator, params.oscore_version);
    try cborArrayHeader(&list, allocator, 1);
    try cborUint(&list, allocator, @intCast(@backingInt(params.algorithm)));
    try cborBstr(&list, allocator, params.request_kid);
    try cborBstr(&list, allocator, params.request_piv);
    try cborBstr(&list, allocator, params.options);
    return list.toOwnedSlice(allocator);
}

/// RFC 8152 §5.3's generic COSE `Enc_structure`, specialized to OSCORE's
/// always-empty "protected" header (§5.4: `AAD = Enc_structure = [
/// "Encrypt0", h'', external_aad ]`):
///
/// ```text
/// Enc_structure = [
///   context : "Encrypt0",
///   protected : h'',
///   external_aad : bstr,
/// ]
/// ```
///
/// `external_aad` here is the RAW `aad_array` bytes (`encodeAadArray`'s
/// output) — this function wraps them as the CBOR bstr that is
/// `Enc_structure`'s third array element (matching §5.4's own notation,
/// `external_aad = bstr .cbor aad_array`: the wrapping bstr IS this
/// function's job, not `encodeAadArray`'s).
///
/// REAL — pure CBOR assembly + concatenation, no OSCORE-specific
/// judgment (this is plain RFC 8152 COSE, reusable by any COSE_Encrypt0
/// consumer). Byte-exact against every one of Appendix C.4-C.8's `AAD`
/// fields when composed with `encodeAadArray`'s output (`kat_test.zig`,
/// via `buildAad`).
pub fn encodeEncStructure(allocator: std.mem.Allocator, external_aad: []const u8) std.mem.Allocator.Error![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try cborArrayHeader(&list, allocator, 3);
    try cborTextString(&list, allocator, "Encrypt0");
    try cborBstr(&list, allocator, &.{}); // protected header — always empty for OSCORE, §5.4
    try cborBstr(&list, allocator, external_aad);
    return list.toOwnedSlice(allocator);
}

pub const BuildAadError = error{
    /// `dst` is not big enough to hold the encoded AAD. Call
    /// `buildAadLen(params)` first to size a buffer exactly, or pass a
    /// buffer at least `buildAadLen(params)` bytes long.
    BufferTooSmall,
};

fn cborHeadLen(arg: u64) usize {
    if (arg < 24) return 1;
    if (arg <= 0xFF) return 2;
    if (arg <= 0xFFFF) return 3;
    if (arg <= 0xFFFFFFFF) return 5;
    return 9;
}

/// Write a CBOR head (major type + argument) at `dst[i.*..]`, advancing
/// `i.*` by however many bytes it took — the buffer-writing twin of
/// `cborHead` above (same encoding, `error.BufferTooSmall` instead of
/// `Allocator.Error` when `dst` runs out).
fn cborHeadInto(dst: []u8, i: *usize, major: u3, arg: u64) BuildAadError!void {
    const mt: u8 = @as(u8, major) << 5;
    const len = cborHeadLen(arg);
    if (dst.len - i.* < len) return error.BufferTooSmall;
    switch (len) {
        1 => dst[i.*] = mt | @as(u8, @intCast(arg)),
        2 => {
            dst[i.*] = mt | 24;
            dst[i.* + 1] = @intCast(arg);
        },
        3 => {
            dst[i.*] = mt | 25;
            std.mem.writeInt(u16, dst[i.* + 1 ..][0..2], @intCast(arg), .big);
        },
        5 => {
            dst[i.*] = mt | 26;
            std.mem.writeInt(u32, dst[i.* + 1 ..][0..4], @intCast(arg), .big);
        },
        else => {
            dst[i.*] = mt | 27;
            std.mem.writeInt(u64, dst[i.* + 1 ..][0..8], arg, .big);
        },
    }
    i.* += len;
}

fn cborBstrInto(dst: []u8, i: *usize, bytes: []const u8) BuildAadError!void {
    try cborHeadInto(dst, i, 2, bytes.len);
    if (dst.len - i.* < bytes.len) return error.BufferTooSmall;
    @memcpy(dst[i.*..][0..bytes.len], bytes);
    i.* += bytes.len;
}

/// The exact size of `encodeAadArray(params)`'s output (RFC 8613 §5.4's
/// `aad_array`) — the piece `buildAadLen` wraps as `Enc_structure`'s
/// `external_aad` bstr.
fn aadArrayLen(params: AadParams) usize {
    return 1 // array header, 5 elements
    + cborHeadLen(params.oscore_version) + 1 // algorithms array header (1 element)
    + cborHeadLen(@as(u64, @intCast(@backingInt(params.algorithm)))) + cborHeadLen(params.request_kid.len) + params.request_kid.len + cborHeadLen(params.request_piv.len) + params.request_piv.len + cborHeadLen(params.options.len) + params.options.len;
}

/// The exact number of bytes `buildAad(dst, params)` writes — size a
/// buffer with this (or `max_aad_len` for a fixed-size stack buffer that
/// covers any realistic `options` length; see its doc comment) before
/// calling `buildAad`.
pub fn buildAadLen(params: AadParams) usize {
    const external_aad_len = aadArrayLen(params);
    return 1 // Enc_structure array header, 3 elements
    + 1 + 8 // "Encrypt0" text string header (always 1 byte, len 8 < 24) + bytes
    + 1 // empty "protected" bstr header (len 0 < 24)
    + cborHeadLen(external_aad_len) + external_aad_len;
}

/// RFC 8613 §5.4's full AAD: `AAD = Enc_structure = ["Encrypt0", h'',
/// external_aad]` where `external_aad` is `encodeAadArray(params)`,
/// written directly into caller-supplied `dst` — no allocation (audit
/// finding F13: the old `encodeAadArray`/`encodeEncStructure`-composing
/// version allocated twice per sub-call — growable `ArrayList` plus
/// `toOwnedSlice` each — for a message whose AAD, in every real Appendix C
/// vector, is under 40 bytes; measured at +150% over the bare AEAD for a
/// 16-byte payload, almost all of it allocator overhead, not encoding
/// work). `encodeAadArray`/`encodeEncStructure` above are UNCHANGED and
/// still the ones `kat_test.zig` pins byte-exact against Appendix
/// C.4-C.8's `aad_array`/`AAD` fields directly; this function encodes the
/// same bytes by a different, allocation-free route (also covered by its
/// own direct KAT assertion).
///
/// Returns `error.BufferTooSmall` if `dst.len < buildAadLen(params)`,
/// rather than writing a truncated AAD.
pub fn buildAad(dst: []u8, params: AadParams) BuildAadError![]u8 {
    const total = buildAadLen(params);
    if (dst.len < total) return error.BufferTooSmall;
    var i: usize = 0;
    try cborHeadInto(dst, &i, 4, 3); // Enc_structure: array of 3
    try cborHeadInto(dst, &i, 3, 8); // "Encrypt0" text string
    @memcpy(dst[i..][0..8], "Encrypt0");
    i += 8;
    try cborBstrInto(dst, &i, &.{}); // protected header: always empty
    try cborHeadInto(dst, &i, 2, aadArrayLen(params)); // external_aad bstr header
    // aad_array, written straight into the same buffer as external_aad's payload.
    try cborHeadInto(dst, &i, 4, 5); // array of 5
    try cborHeadInto(dst, &i, 0, params.oscore_version);
    try cborHeadInto(dst, &i, 4, 1); // algorithms: array of 1
    try cborHeadInto(dst, &i, 0, @as(u64, @intCast(@backingInt(params.algorithm))));
    try cborBstrInto(dst, &i, params.request_kid);
    try cborBstrInto(dst, &i, params.request_piv);
    try cborBstrInto(dst, &i, params.options);
    std.debug.assert(i == total);
    return dst[0..i];
}

/// Headroom for `buildAad`'s scratch buffer inside `protect`/`unprotect`:
/// covers the largest realistic `aad_array` — CBOR overhead, an
/// `id_piv_field_width`-bounded (7 B) `request_kid`/`request_piv`, and up
/// to 128 bytes of Class I CoAP options (every RFC 8613 Appendix C vector
/// has none at all; `kat_test.zig` pins those byte-exact). A deployment
/// whose Class I options routinely exceed this should call `buildAad`
/// directly with its own larger buffer instead of going through
/// `protect`/`unprotect`.
pub const max_aad_len: usize = 192;

// ── §6.1 compressed COSE option value — REAL codec ──────────────────────

/// The RFC 8613 §6.1 compressed COSE_Encrypt0 header, as carried in the
/// OSCORE CoAP option value:
///
/// ```text
///  0 1 2 3 4 5 6 7 <------------- n bytes -------------->
/// +-+-+-+-+-+-+-+-+--------------------------------------
/// |0 0 0|h|k|  n  |       Partial IV (if any) ...
/// +-+-+-+-+-+-+-+-+--------------------------------------
///
///  <- 1 byte -> <----- s bytes ------>
/// +------------+----------------------+------------------+
/// | s (if any) | kid context (if any) | kid (if any) ... |
/// +------------+----------------------+------------------+
/// ```
///
/// `partial_iv`/`kid`/`kid_context` are `null` exactly when ABSENT
/// (flag bits `n == 0` / `k == 0` / `h == 0`). A `kid`/`kid_context` that
/// is PRESENT but zero-length (e.g. Appendix C.4's client, whose own
/// Sender ID is the empty byte string) is `.{}` — an EMPTY, non-null
/// slice — not `null`: the distinction is exactly the `k`/`h` flag bit,
/// which is independent of the field's encoded LENGTH.
pub const OscoreOption = struct {
    partial_iv: ?u64 = null,
    kid_context: ?[]const u8 = null,
    kid: ?[]const u8 = null,

    /// The Partial IV field's max width — bounded by `max_partial_iv`
    /// (5 bytes), and §6.1's own reserved `n` values (6, 7 forbidden).
    pub const max_partial_iv_bytes: usize = 5;

    pub const EncodeError = error{ OutOfMemory, PartialIvTooLarge, KidContextTooLong };

    /// §6.1 encoding, minimal-length Partial IV (the fewest bytes that
    /// hold the value, 1..5, no leading zero byte unless the value
    /// itself is 0 — in which case exactly 1 zero byte is emitted; every
    /// published Appendix C example follows this rule, e.g. `Partial IV:
    /// 0x14` is 1 byte for value 20, and C.8's `Partial IV: 0x00` is 1
    /// byte for value 0, not 0 bytes).
    ///
    /// When EVERY field is absent (`partial_iv == null`, `kid == null`,
    /// `kid_context == null` — so the flag byte would be all-zero), the
    /// output is the TRULY EMPTY byte string (0 bytes total, omitting
    /// even the zero flag byte), NOT a single `0x00` byte: Appendix
    /// C.7's response option value is published as `0x (0 bytes)`, and
    /// `decode`'s own `bytes.len == 0` special case treats an empty
    /// input identically to an all-zero flag byte, so this is a
    /// lossless (and RFC-matching) shortest-encoding choice.
    pub fn encode(opt: OscoreOption, allocator: std.mem.Allocator) EncodeError![]u8 {
        var list: std.ArrayList(u8) = .empty;
        errdefer list.deinit(allocator);

        var piv_wide: [max_partial_iv_bytes]u8 = undefined;
        var piv_bytes: []const u8 = &.{};
        if (opt.partial_iv) |piv| {
            piv_bytes = try encodePartialIv(piv, &piv_wide);
        }
        if (opt.kid_context) |kc| {
            if (kc.len > 255) return error.KidContextTooLong;
        }

        var flag: u8 = @intCast(piv_bytes.len);
        if (opt.kid != null) flag |= 0x08;
        if (opt.kid_context != null) flag |= 0x10;
        if (flag == 0) return list.toOwnedSlice(allocator); // nothing to convey — see doc comment

        try list.append(allocator, flag);
        try list.appendSlice(allocator, piv_bytes);
        if (opt.kid_context) |kc| {
            try list.append(allocator, @intCast(kc.len));
            try list.appendSlice(allocator, kc);
        }
        if (opt.kid) |kid| {
            try list.appendSlice(allocator, kid); // MUST be the last field, §6.1
        }
        return list.toOwnedSlice(allocator);
    }

    fn pivEncodedLen(piv: u64) usize {
        if (piv == 0) return 1;
        var n: usize = 0;
        var v = piv;
        while (v != 0) : (v >>= 8) n += 1;
        return n;
    }

    /// Encodes `piv` in the same minimal-length, big-endian, no-superfluous-
    /// leading-zero-byte form `encode` uses for the Partial IV field of the
    /// compressed COSE option (§6.1) — and the SAME form `AadParams.
    /// request_piv` (§5.4) must carry, since that field is defined as "the
    /// value of the 'Partial IV' in the COSE object of the request".
    ///
    /// A caller protecting its OWN request must build that request's AAD
    /// with `request_piv` set to the SAME sequence number `protect` is
    /// about to consume as `ctx.sender.sequence_number` — before `protect`
    /// returns, there is no `Protected.option.partial_iv` bstr to read it
    /// back from, and hand-rolling `&.{@intCast(piv)}` (as earlier versions
    /// of this module's own README usage sample did) truncates and panics
    /// for any `piv >= 256`. This is the one export this module was
    /// missing to make that call correctly without duplicating `encode`'s
    /// private minimal-encoding rule.
    ///
    /// Returns a slice into `buf` (`max_partial_iv_bytes` long); `buf` may
    /// be undefined on entry. A `piv` above `max_partial_iv` needs more than
    /// those bytes and is `error.PartialIvTooLarge`.
    pub fn encodePartialIv(piv: u64, buf: *[max_partial_iv_bytes]u8) error{PartialIvTooLarge}![]const u8 {
        if (piv > max_partial_iv) return error.PartialIvTooLarge;
        const n = pivEncodedLen(piv);
        var wide: [8]u8 = undefined;
        std.mem.writeInt(u64, &wide, piv, .big);
        @memcpy(buf[0..n], wide[8 - n ..]);
        return buf[0..n];
    }

    pub const DecodeError = error{ ReservedPartialIvLength, ReservedFlagBits, Truncated };

    /// §6.1 decoding. An EMPTY `bytes` slice is valid and decodes to
    /// `.{}` (every field absent) — Appendix C.7's response, which omits
    /// the OSCORE option value entirely (nonce/kid both implied by the
    /// request). Returned `kid`/`kid_context` slices BORROW `bytes`.
    ///
    /// With the `k` flag clear nothing should follow the last field; bytes
    /// that do are ignored, not refused. The option is not covered by the
    /// AAD, so nothing may be concluded from the option value as a whole.
    pub fn decode(bytes: []const u8) DecodeError!OscoreOption {
        if (bytes.len == 0) return .{};
        const flag = bytes[0];
        if (flag & 0xE0 != 0) return error.ReservedFlagBits; // bits 5-7 MUST be zero, §6.1
        const n = flag & 0x07;
        if (n == 6 or n == 7) return error.ReservedPartialIvLength;
        const k = flag & 0x08 != 0;
        const h = flag & 0x10 != 0;

        var offset: usize = 1;
        var partial_iv: ?u64 = null;
        if (n > 0) {
            if (bytes.len < offset + n) return error.Truncated;
            var v: u64 = 0;
            for (bytes[offset .. offset + n]) |b| v = (v << 8) | b;
            partial_iv = v;
            offset += n;
        }

        var kid_context: ?[]const u8 = null;
        if (h) {
            if (bytes.len < offset + 1) return error.Truncated;
            const s = bytes[offset];
            offset += 1;
            if (bytes.len < offset + s) return error.Truncated;
            kid_context = bytes[offset .. offset + s];
            offset += s;
        }

        var kid: ?[]const u8 = null;
        if (k) {
            kid = bytes[offset..]; // "the 'kid' MUST be the last field", §6.1 — everything remaining
        }

        return .{ .partial_iv = partial_iv, .kid_context = kid_context, .kid = kid };
    }
};

// ── crypto cores (RFC 8613 §3.2.1 / §5.2 / §8) ───────────────────────────

pub const DeriveKeyError = std.mem.Allocator.Error || error{
    /// `out` is longer than HKDF-SHA-256 can produce (`max_derived_len`).
    OutputTooLong,
};

/// The longest output of one `deriveKey`: 255 HMAC-SHA-256 blocks (RFC 5869 §2.3).
pub const max_derived_len: usize = 255 * 32;

/// RFC 8613 §3.2.1: `output = HKDF-Expand(HKDF-Extract(salt, ikm), info,
/// L)`. `out.len` IS this call's `L` (16 for a Sender/Recipient Key, 13
/// for the Common IV, at this module's only algorithm) — there is no
/// separate length parameter. `id` is the Sender ID or Recipient ID when
/// `label == .key`, and MUST be `&.{}` when `label == .iv` (deriving the
/// Common IV) — see `encodeInfo`'s doc comment; this function does not
/// itself enforce that calling convention, `deriveContext` does by
/// construction.
///
/// Construction:
/// 1. `info = encodeInfo(allocator, id, id_context, algorithm, label,
///    @intCast(out.len))` — already REAL, see its own doc comment
///    (validated byte-exact against Appendix C.1-C.3's `info` fields).
/// 2. `prk = std.crypto.kdf.hkdf.HkdfSha256.extract(master_salt,
///    master_secret)`. Per RFC 5869 §2.2 ("if not provided, salt is set
///    to a string of HashLen zeros") and §3.2's own restatement ("OSCORE
///    sets the salt default value to empty byte string, which is
///    converted to a string of zeroes"): passing an EMPTY `master_salt`
///    slice to `HkdfSha256.extract` (which HMACs with it as the HMAC
///    key) already produces exactly this zero-padded behavior — no
///    special-casing needed here, an empty `master_salt` slice is the
///    correct call for "no Master Salt was configured".
/// 3. `std.crypto.kdf.hkdf.HkdfSha256.expand(out, info, prk)`.
/// 4. Free `info` (allocated in step 1).
///
/// Byte-exact target: Appendix C.1-C.3's Sender Key / Recipient Key /
/// Common IV outputs, client AND server directions (`kat_test.zig`, via
/// `deriveContext`).
pub fn deriveKey(
    allocator: std.mem.Allocator,
    master_secret: []const u8,
    master_salt: []const u8,
    id: []const u8,
    id_context: ?[]const u8,
    algorithm: Algorithm,
    label: KeyLabel,
    out: []u8,
) DeriveKeyError!void {
    if (out.len > max_derived_len) return error.OutputTooLong;
    return burn.run(burn.derive_burn, DeriveContextError!void, deriveKeyBody, .{ allocator, master_secret, master_salt, id, id_context, algorithm, label, out });
}

fn deriveKeyBody(
    allocator: std.mem.Allocator,
    master_secret: []const u8,
    master_salt: []const u8,
    id: []const u8,
    id_context: ?[]const u8,
    algorithm: Algorithm,
    label: KeyLabel,
    out: []u8,
) DeriveContextError!void {
    const info = try encodeInfo(allocator, id, id_context, algorithm, label, @intCast(out.len));
    defer allocator.free(info);
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    const prk = Hkdf.extract(master_salt, master_secret);
    Hkdf.expand(out, info, prk);
}

pub const DeriveContextError = std.mem.Allocator.Error;

/// Fills a full `SecurityContext` from RFC 8613 §3.2's input parameters —
/// the usual entry point (rather than calling `deriveKey` three times by
/// hand). Per §3.2.1's own worked example: derives the Sender Key
/// (`deriveKey(..., id = sender_id, label = .key, out = &key[0..16])`),
/// the Recipient Key (`id = recipient_id, label = .key`), and the Common
/// IV (`id = &.{}` — ALWAYS empty, regardless of either endpoint's actual
/// Sender/Recipient ID, `label = .iv, out = &common_iv[0..13]`).
/// `sender.sequence_number` starts at 0 (§3.2.2); `recipient.replay_window`
/// starts at its zero value (`.initialized == false`).
///
/// ⚠ Both of those are the "rapidly changing parts of the context" RFC
/// 8613 §7.5 warns about: deriving the SAME context a second time (after
/// a reboot, say) restarts the nonce sequence at 0 and forgets every
/// request already accepted. Calling this twice with the same inputs is
/// therefore safe only when the FIRST context never protected anything;
/// otherwise resume the mutable state per Appendix B.1
/// (`SenderContext.resumeAfterRestart`, `ReplayWindow.resumeAtLowerLimit`)
/// or derive a fresh context from new randomness (Appendix B.2). SPEC.md
/// "Persistence" spells out the procedure.
///
/// Byte-exact target: the SAME Appendix C.1-C.3 vectors as `deriveKey`,
/// but exercised through this composed entry point.
// secret-api-ok: the documented by-value constructor (the caller owns the result); `deriveContextInto` is the out-param twin
pub fn deriveContext(
    allocator: std.mem.Allocator,
    master_secret: []const u8,
    master_salt: []const u8,
    id_context: ?[]const u8,
    sender_id: []const u8,
    recipient_id: []const u8,
    algorithm: Algorithm,
) DeriveContextError!SecurityContext {
    return burn.run(burn.derive_burn, DeriveContextError!SecurityContext, deriveContextBody, .{ allocator, master_secret, master_salt, id_context, sender_id, recipient_id, algorithm });
}

/// `deriveContext`, writing the context into `out` instead of returning it by
/// value: the keys then exist only in the caller's slot, never in a result
/// temporary. `out` is zeroed on error.
pub fn deriveContextInto(
    out: *SecurityContext,
    allocator: std.mem.Allocator,
    master_secret: []const u8,
    master_salt: []const u8,
    id_context: ?[]const u8,
    sender_id: []const u8,
    recipient_id: []const u8,
    algorithm: Algorithm,
) DeriveContextError!void {
    return burn.run(burn.derive_burn, DeriveContextError!void, deriveContextIntoBody, .{ out, allocator, master_secret, master_salt, id_context, sender_id, recipient_id, algorithm });
}

fn deriveContextIntoBody(
    out: *SecurityContext,
    allocator: std.mem.Allocator,
    master_secret: []const u8,
    master_salt: []const u8,
    id_context: ?[]const u8,
    sender_id: []const u8,
    recipient_id: []const u8,
    algorithm: Algorithm,
) DeriveContextError!void {
    errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
    out.* = .{
        .common = .{ .algorithm = algorithm, .common_iv = undefined },
        .sender = .{ .id = sender_id, .key = undefined },
        .recipient = .{ .id = recipient_id, .key = undefined },
    };
    try deriveKeyBody(allocator, master_secret, master_salt, sender_id, id_context, algorithm, .key, &out.sender.key);
    try deriveKeyBody(allocator, master_secret, master_salt, recipient_id, id_context, algorithm, .key, &out.recipient.key);
    try deriveKeyBody(allocator, master_secret, master_salt, &.{}, id_context, algorithm, .iv, &out.common.common_iv);
}

fn deriveContextBody(
    allocator: std.mem.Allocator,
    master_secret: []const u8,
    master_salt: []const u8,
    id_context: ?[]const u8,
    sender_id: []const u8,
    recipient_id: []const u8,
    algorithm: Algorithm,
) DeriveContextError!SecurityContext {
    var sender_key: [key_length]u8 = undefined;
    try deriveKeyBody(allocator, master_secret, master_salt, sender_id, id_context, algorithm, .key, &sender_key);

    var recipient_key: [key_length]u8 = undefined;
    try deriveKeyBody(allocator, master_secret, master_salt, recipient_id, id_context, algorithm, .key, &recipient_key);

    // Common IV: id is ALWAYS the empty byte string (§3.2.1), regardless
    // of either endpoint's Sender/Recipient ID.
    var common_iv: [nonce_length]u8 = undefined;
    try deriveKeyBody(allocator, master_secret, master_salt, &.{}, id_context, algorithm, .iv, &common_iv);

    // The three derived values are copied into the returned context; the
    // stack locals must not stay behind as a second, unowned copy of key
    // material. The frames `deriveKeyBody` -> HKDF -> HMAC just vacated BELOW
    // this one are zeroed by the entry point's burn (audit F7 read the dead
    // stack and found the Sender Key 2-4x there; every copy sat in std's frames).
    defer std.crypto.secureZero(u8, &sender_key);
    defer std.crypto.secureZero(u8, &recipient_key);
    defer std.crypto.secureZero(u8, &common_iv);

    return .{
        .common = .{ .algorithm = algorithm, .common_iv = common_iv },
        .sender = .{ .id = sender_id, .key = sender_key },
        .recipient = .{ .id = recipient_id, .key = recipient_key },
    };
}

pub const ComputeNonceError = error{
    IdTooLong,
    /// `partial_iv > max_partial_iv` — it does not fit the 5-byte PIV
    /// field and would silently collide with `partial_iv mod 2^40`'s
    /// nonce if truncated. On the receive path this reaches `unprotect`
    /// through `request_nonce_source.partial_iv` (an unbounded `u64` the
    /// caller tracked from an earlier request); `OscoreOption.decode`
    /// itself can never yield one (its Partial IV field is at most 5
    /// bytes wide by §6.1).
    PartialIvTooLarge,
};

/// RFC 8613 §5.2's AEAD nonce construction, Figure 8, byte-exact:
///
/// ```text
///  <- nonce_length-6 bytes -> <-- 5 bytes -->
/// +---+-------------------+--------+---------+-----+
/// | S |   zero padding    | ID_PIV | zero pad| PIV |----+
/// +---+-------------------+--------+---------+-----+    |
///                                                       |
///  <---------------- nonce_length ----------------->    |
/// +------------------------------------------------+    |
/// |                   Common IV                    |->(XOR)
/// +------------------------------------------------+    |
///                                                       |
///  <---------------- nonce_length ----------------->    |
/// +------------------------------------------------+    |
/// |                     Nonce                       |<---+
/// +------------------------------------------------+
/// ```
///
/// 1. `S = id_piv.len` (as a single byte) — fail (`error.IdTooLong`) if
///    `id_piv.len > id_piv_field_width` (7 bytes at this algorithm): the
///    ID_PIV field is left-padded INTO, never truncated to fit.
/// 2. `id_piv_padded`: `id_piv_field_width` bytes, `id_piv` right-aligned,
///    LEFT-padded with zero bytes (e.g. a 1-byte ID `0x01` becomes
///    `0x00000000000001` at `id_piv_field_width == 7`).
/// 3. `piv_padded`: 5 bytes, `partial_iv` (big-endian) right-aligned,
///    LEFT-padded with zero bytes — fail (`error.PartialIvTooLarge`) if
///    `partial_iv > max_partial_iv` (`>= 2^40`): the field is never
///    truncated to fit, because the low 5 bytes of a larger value are
///    exactly the nonce of a smaller one.
/// 4. `block = [S] || id_piv_padded || piv_padded` — exactly
///    `nonce_length` (13) bytes.
/// 5. `nonce[i] = block[i] ^ common_iv[i]` for every byte.
///
/// Byte-exact target: Appendix C.1's `sender nonce` (`id_piv` = the empty
/// client Sender ID, `S = 0`, an all-zero `block`, so the sender nonce
/// equals `common_iv` unchanged) and `recipient nonce` (`id_piv` = the
/// 1-byte Recipient ID `0x01`, `S = 1`) at `partial_iv = 0`, PLUS
/// Appendix C.4/C.6's message-vector nonces at `partial_iv = 0x14`
/// (`kat_test.zig`).
pub fn computeNonce(common_iv: [nonce_length]u8, id_piv: []const u8, partial_iv: u64) ComputeNonceError![nonce_length]u8 {
    if (id_piv.len > id_piv_field_width) return error.IdTooLong;
    if (partial_iv > max_partial_iv) return error.PartialIvTooLarge;

    var block = @as([nonce_length]u8, @splat(0));
    // Step 1: S, a single byte.
    block[0] = @intCast(id_piv.len);
    // Step 2: id_piv right-aligned (LEFT-zero-padded) into the
    // id_piv_field_width-byte field at bytes 1..1+id_piv_field_width.
    @memcpy(block[1 + (id_piv_field_width - id_piv.len) ..][0..id_piv.len], id_piv);
    // Step 3: partial_iv as 5 big-endian bytes, right-aligned in the
    // trailing 5-byte PIV field (fits: partial_iv <= max_partial_iv was
    // checked above, so the three high bytes dropped here are zero).
    var piv_wide: [8]u8 = undefined;
    std.mem.writeInt(u64, &piv_wide, partial_iv, .big);
    @memcpy(block[nonce_length - 5 ..], piv_wide[3..8]);
    // Steps 4+5: XOR the whole block with the Common IV.
    var nonce: [nonce_length]u8 = undefined;
    for (&nonce, block, common_iv) |*n, b, c| n.* = b ^ c;
    return nonce;
}

/// For a RESPONSE whose own OSCORE option omits the Partial IV (§5.2:
/// "If the Partial IV is not present in a response, the nonce from the
/// request is used"), the (id, Partial IV) pair the ORIGINAL REQUEST
/// used — supplied by the CALLER (per-exchange bookkeeping is the
/// sibling `coap` module's job, not this one's; see the module doc
/// comment's "Scope / non-goals").
pub const NonceSource = struct {
    id: []const u8,
    partial_iv: u64,
};

pub const ProtectError = error{
    OutOfMemory,
    IdTooLong,
    /// `plaintext.len > max_plaintext_len` (65 535 B): AES-CCM-16-64-128
    /// cannot express the length in its 2-byte B_0 length field. Protect
    /// the CoAP message block-wise (RFC 7959) instead.
    MessageTooLong,
    /// `ctx.sender.sequence_number` would exceed `max_partial_iv`
    /// (`>= 2^40`) — the Sender Context has exhausted every nonce this
    /// algorithm can safely generate and MUST be re-established (§7.2.1)
    /// before protecting another message.
    SequenceNumberExhausted,
    /// The AAD (`aad.options`, almost always) does not fit in
    /// `max_aad_len` bytes — see `buildAad`'s doc comment (F13).
    AadTooLarge,
};

/// The result of `protect`: the compressed COSE option value to carry in
/// the CoAP OSCORE option, plus the AEAD output to carry as the CoAP
/// payload (ciphertext-then-tag, RFC 8152 §5.2's own wire convention —
/// `ciphertext.len == plaintext.len + tag_length`).
pub const Protected = struct {
    option: OscoreOption,
    ciphertext: []u8,
};

/// Protects `plaintext` (the caller-assembled §5.3 plaintext: CoAP Code +
/// Class E options + optional `0xff`-marked payload — an OPAQUE byte
/// string to this function, see the module doc comment's "Scope /
/// non-goals") into an OSCORE-protected ciphertext + compressed COSE
/// option.
///
/// `ctx.sender.sequence_number` is read as THIS message's Partial IV,
/// then incremented on success (§3.2.2/§7.2.1: "the Sender Sequence
/// Number is incremented by 1 for each message protected using the
/// Sender Context") — covering both the universal REQUEST-protection
/// case and the minority "fresh-PIV response" case (§5.2 — e.g. an
/// Observe notification, or Appendix B.1.2's replay-less server). For the
/// OTHER, MAJORITY response case — reusing the ORIGINAL REQUEST's nonce
/// verbatim, emitting NO Partial IV in the response's own option (§5.2's
/// "typically... the same nonce to reduce message overhead") — the
/// caller does not call `protect` at all for the nonce; it calls
/// `computeNonce`/`buildAad`/the AEAD directly with the request's own
/// `(id, partial_iv)` (`protect` always consumes a fresh sequence
/// number, by design, so it cannot express "reuse an old nonce").
///
/// `aad.request_kid`/`aad.request_piv` MUST be the ORIGINAL REQUEST's kid
/// / Partial IV even when protecting a RESPONSE (§5.4).
///
/// `include_kid`: whether the option carries this message's own `kid`
/// (`ctx.sender.id`) — true for every request (§6.1's `k` flag), normally
/// false for a response.
///
/// `kid_context`: this message's own `kid context`, if the deployment
/// wants it carried (§5.1) — a policy decision, not derived from any
/// other parameter here. At most 255 bytes, what the option can carry;
/// a longer one is `error.IdTooLong` and consumes no sequence number.
///
/// Construction (RFC 8613 §8.1/§8.3, "Protecting the Request"/
/// "Protecting the Response"):
/// 0. Fail (`error.MessageTooLong`) if `plaintext.len > max_plaintext_len`
///    — the AEAD's own per-message ceiling, checked before a sequence
///    number is looked at so a rejected call burns nothing.
/// 1. `piv = ctx.sender.sequence_number`; fail
///    (`error.SequenceNumberExhausted`) if `piv > max_partial_iv`.
/// 2. `nonce = computeNonce(ctx.common.common_iv, ctx.sender.id, piv)`
///    (propagates `error.IdTooLong`).
/// 3. `full_aad = buildAad(&aad_buf, aad)` (audit finding F13: into a
///    fixed-size stack buffer, `error.AadTooLarge` if it does not fit —
///    no allocation, unlike the rest of this function).
/// 4. `ciphertext`: allocate `plaintext.len + tag_length` bytes;
///    `aesccm.Aes128Ccm8Nonce13.encrypt(ciphertext[0..plaintext.len],
///    ciphertext[plaintext.len..][0..tag_length], plaintext, full_aad,
///    nonce, ctx.sender.key)` — this module's target AEAD (see the
///    module doc comment's std-recon finding); tag appended after the
///    ciphertext (COSE's own convention, RFC 8152 §5.2).
/// 5. `ctx.sender.sequence_number += 1` (only after a successful
///    encrypt — a failure before this point must not burn a nonce).
/// 6. Build the `OscoreOption`: `.partial_iv = piv`, `.kid = if
///    (include_kid) ctx.sender.id else null`, `.kid_context =
///    kid_context`.
pub fn protect(
    allocator: std.mem.Allocator,
    ctx: *SecurityContext,
    plaintext: []const u8,
    aad: AadParams,
    include_kid: bool,
    kid_context: ?[]const u8,
) ProtectError!Protected {
    return burn.run(burn.msg_burn, ProtectError!Protected, protectBody, .{ allocator, ctx, plaintext, aad, include_kid, kid_context });
}

fn protectBody(
    allocator: std.mem.Allocator,
    ctx: *SecurityContext,
    plaintext: []const u8,
    aad: AadParams,
    include_kid: bool,
    kid_context: ?[]const u8,
) ProtectError!Protected {
    if (plaintext.len > max_plaintext_len) return error.MessageTooLong;
    // The option has one octet for the context's length (§6.1).
    if (kid_context) |kc| if (kc.len > 255) return error.IdTooLong;

    const piv = ctx.sender.sequence_number;
    if (piv > max_partial_iv) return error.SequenceNumberExhausted;

    const nonce = computeNonce(ctx.common.common_iv, ctx.sender.id, piv) catch |err| switch (err) {
        error.IdTooLong => return error.IdTooLong,
        // Same condition as the check just above, seen from inside the
        // nonce construction; one name for one cause on this path.
        error.PartialIvTooLarge => return error.SequenceNumberExhausted,
    };

    var aad_buf: [max_aad_len]u8 = undefined;
    const full_aad = buildAad(&aad_buf, aad) catch return error.AadTooLarge;

    const ciphertext = try allocator.alloc(u8, plaintext.len + tag_length);
    // The plaintext bound was checked above, so the only error `aesccm` has is out of reach.
    Ccm.encrypt(
        ciphertext[0..plaintext.len],
        ciphertext[plaintext.len..][0..tag_length],
        plaintext,
        full_aad,
        nonce,
        ctx.sender.key,
    ) catch unreachable;

    // Only after a successful encrypt — a failure before this point must
    // not burn a nonce (§3.2.2/§7.2.1).
    ctx.sender.sequence_number += 1;

    return .{
        .option = .{
            .partial_iv = piv,
            .kid = if (include_kid) ctx.sender.id else null,
            .kid_context = kid_context,
        },
        .ciphertext = ciphertext,
    };
}

pub const UnprotectError = error{
    OutOfMemory,
    IdTooLong,
    /// `ciphertext.len > max_ciphertext_len` (65 543 B): longer than any
    /// AES-CCM-16-64-128 output can be, so it cannot authenticate — and
    /// must be rejected BEFORE the AEAD is asked, which would otherwise
    /// panic in Debug/ReleaseSafe ahead of the tag check.
    MessageTooLong,
    /// Neither `option.partial_iv` nor `request_nonce_source` supplied a
    /// Partial IV to build the nonce from (§5.2's two sources).
    MissingPartialIv,
    /// `request_nonce_source.partial_iv > max_partial_iv` — see
    /// `ComputeNonceError.PartialIvTooLarge`.
    PartialIvTooLarge,
    /// `ctx.recipient.replay_window.check` rejected `piv` — a request
    /// only (§8.4: a response is never replay-checked).
    Replayed,
    /// The AEAD tag did not verify
    /// (`std.crypto.errors.AuthenticationError`).
    AuthenticationFailed,
    /// See `ProtectError.AadTooLarge` (F13) — same buffer, same cause.
    AadTooLarge,
};

/// Verifies + decrypts an OSCORE-protected message back to its §5.3
/// plaintext. `option` is the ALREADY-DECODED compressed COSE option
/// (`OscoreOption.decode`, already REAL); `ciphertext` is the OSCORE
/// CoAP payload, ciphertext-then-tag (`tag_length` trailing bytes).
///
/// `request_nonce_source`: required (non-`null`) exactly when
/// `option.partial_iv == null` AND this is a RESPONSE (§5.2: "If the
/// Partial IV is not present in a response, the nonce from the request
/// is used") — the ORIGINAL REQUEST's own `(id, partial_iv)`, tracked and
/// supplied by the caller (see the module doc comment's "Scope /
/// non-goals": exchange tracking is the sibling `coap` module's job).
/// Ignored when `option.partial_iv` is present.
///
/// `is_request`: whether replay checking applies at all (§8.4: only
/// requests are replay-checked; a response's freshness is implied by the
/// request/response exchange itself).
///
/// ⚠ `option.kid` and `option.kid_context` are NOT read here. They are
/// §5.1/§6.1 CONTEXT-SELECTION hints: the caller uses them to pick which
/// `SecurityContext` to pass in (§8.2 step 2), and this function then
/// trusts that choice — the nonce is built from `ctx.recipient.id`, not
/// from `option.kid`. A `kid` that contradicts `ctx` is therefore not
/// detected by name; it fails only indirectly, because the wrong context
/// holds the wrong key and the AEAD tag will not verify.
///
/// Construction (RFC 8613 §8.2/§8.4, "Verifying the Request"/"Verifying
/// the Response"):
/// 0. Fail (`error.MessageTooLong`) if `ciphertext.len >
///    max_ciphertext_len` — nothing that long is an AES-CCM-16-64-128
///    output, and the AEAD must never see it (see `max_plaintext_len`).
/// 1. Resolve `(id_piv, piv)`: `(ctx.recipient.id, option.partial_iv.?)`
///    if `option.partial_iv` is present, else
///    `(request_nonce_source.?.id, request_nonce_source.?.partial_iv)` —
///    fail (`error.MissingPartialIv`) if neither is available.
/// 2. If `is_request`: `ctx.recipient.replay_window.check(piv)`; fail
///    (`error.Replayed`) if it returns `false`. Checked BEFORE
///    decrypting (cheap rejection without spending an AEAD
///    verification) — but `replay_window.update` is only called AFTER
///    step 5 succeeds (see `ReplayWindow.update`'s own doc comment: never
///    record an unverified sequence number as seen).
/// 3. `nonce = computeNonce(ctx.common.common_iv, id_piv, piv)`.
/// 4. `full_aad = buildAad(&aad_buf, aad)` (audit finding F13: fixed-size
///    stack buffer, `error.AadTooLarge` if it does not fit — no
///    allocation, same as `protect`).
/// 5. Split `ciphertext` into `body = ciphertext[0..ciphertext.len -
///    tag_length]` / `tag = ciphertext[ciphertext.len - tag_length..]`;
///    `plaintext`: allocate `body.len` bytes;
///    `aesccm.Aes128Ccm8Nonce13.decrypt(plaintext, body, tag.*,
///    full_aad, nonce, ctx.recipient.key)`; map
///    `error.AuthenticationFailed` through unchanged (same error name,
///    both sets define it).
/// 6. If `is_request` and step 5 succeeded:
///    `ctx.recipient.replay_window.update(piv)`.
/// 7. Return `plaintext`.
pub fn unprotect(
    allocator: std.mem.Allocator,
    ctx: *SecurityContext,
    option: OscoreOption,
    ciphertext: []const u8,
    aad: AadParams,
    request_nonce_source: ?NonceSource,
    is_request: bool,
) UnprotectError![]u8 {
    return burn.run(burn.msg_burn, UnprotectError![]u8, unprotectBody, .{ allocator, ctx, option, ciphertext, aad, request_nonce_source, is_request });
}

fn unprotectBody(
    allocator: std.mem.Allocator,
    ctx: *SecurityContext,
    option: OscoreOption,
    ciphertext: []const u8,
    aad: AadParams,
    request_nonce_source: ?NonceSource,
    is_request: bool,
) UnprotectError![]u8 {
    // Step 0: the AEAD's own length ceiling, before anything else is
    // touched — a rejected message must not even reach the replay check.
    if (ciphertext.len > max_ciphertext_len) return error.MessageTooLong;

    // Step 1: resolve (id_piv, piv) — §5.2's two possible nonce sources.
    var id_piv: []const u8 = undefined;
    var piv: u64 = undefined;
    if (option.partial_iv) |p| {
        id_piv = ctx.recipient.id;
        piv = p;
    } else if (request_nonce_source) |src| {
        id_piv = src.id;
        piv = src.partial_iv;
    } else {
        return error.MissingPartialIv;
    }

    // Step 2: replay check (requests only, §8.4) — BEFORE decrypting
    // (cheap rejection), but the window is only UPDATED after the AEAD
    // verifies (step 7; see ReplayWindow.update's doc comment).
    if (is_request and !ctx.recipient.replay_window.check(piv)) return error.Replayed;

    // Step 3: nonce.
    const nonce = try computeNonce(ctx.common.common_iv, id_piv, piv);

    // Step 4: AAD.
    var aad_buf: [max_aad_len]u8 = undefined;
    const full_aad = buildAad(&aad_buf, aad) catch return error.AadTooLarge;

    // Step 5: split ciphertext-then-tag, then AEAD-open. A payload too
    // short to even carry a tag cannot possibly authenticate — fail
    // closed with the same typed error as a tag mismatch (never a
    // panic/underflow on malformed input).
    if (ciphertext.len < tag_length) return error.AuthenticationFailed;
    const body = ciphertext[0 .. ciphertext.len - tag_length];
    const tag: [tag_length]u8 = ciphertext[ciphertext.len - tag_length ..][0..tag_length].*;

    const plaintext = try allocator.alloc(u8, body.len);
    errdefer allocator.free(plaintext);
    Ccm.decrypt(
        plaintext,
        body,
        tag,
        full_aad,
        nonce,
        ctx.recipient.key,
    ) catch return error.AuthenticationFailed;

    // Step 7: record the now-VERIFIED sequence number (requests only).
    if (is_request) ctx.recipient.replay_window.update(piv);

    // Step 8.
    return plaintext;
}

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("kat_vectors.zig");
    _ = @import("kat_test.zig");
    _ = @import("fuzz_test.zig");
}

test "meta.deps is aesccm alone (coap-agnostic — see module doc comment)" {
    try std.testing.expectEqual(1, meta.deps.len);
    try std.testing.expectEqualStrings("aesccm", meta.deps[0]);
}

test "algorithm/wire size constants match AES-CCM-16-64-128" {
    try std.testing.expectEqual(@as(i16, 10), @backingInt(Algorithm.aes_ccm_16_64_128));
    try std.testing.expectEqual(@as(usize, 16), key_length);
    try std.testing.expectEqual(@as(usize, 13), nonce_length);
    try std.testing.expectEqual(@as(usize, 8), tag_length);
    try std.testing.expectEqual(@as(usize, 7), id_piv_field_width);
    try std.testing.expectEqual(@as(u64, (1 << 40) - 1), max_partial_iv);
}

test "KeyLabel.text matches RFC 8613 \u{a7}3.2.1's ASCII labels" {
    try std.testing.expectEqualStrings("Key", KeyLabel.key.text());
    try std.testing.expectEqualStrings("IV", KeyLabel.iv.text());
}

test "encodeInfo: worked example from RFC 8613 \u{a7}3.2.1's own prose" {
    // "if the algorithm AES-CCM-16-64-128 ... is used, the integer value
    // for alg_aead is 10, the value for L is 16 for keys and 13 for the
    // Common IV" — cross-checked against Appendix C.1 in kat_test.zig;
    // this is just a standalone smoke test of the encoder's shape.
    const allocator = std.testing.allocator;
    const info = try encodeInfo(allocator, &.{0x01}, null, .aes_ccm_16_64_128, .key, 16);
    defer allocator.free(info);
    // array(5) bstr(1)=01 null alg(10) text(3)"Key" uint(16)
    try std.testing.expectEqualSlices(u8, &.{ 0x85, 0x41, 0x01, 0xf6, 0x0a, 0x63, 'K', 'e', 'y', 0x10 }, info);
}

test "encodeAadArray: empty kid/piv/options round-trips through the CBOR shape" {
    const allocator = std.testing.allocator;
    const arr = try encodeAadArray(allocator, .{ .request_kid = &.{}, .request_piv = &.{} });
    defer allocator.free(arr);
    // array(5) uint(1) array(1) uint(10) bstr(0) bstr(0) bstr(0)
    try std.testing.expectEqualSlices(u8, &.{ 0x85, 0x01, 0x81, 0x0a, 0x40, 0x40, 0x40 }, arr);
}

test "encodeEncStructure wraps external_aad as Enc_structure's third element" {
    const allocator = std.testing.allocator;
    const enc = try encodeEncStructure(allocator, &.{ 0xAA, 0xBB });
    defer allocator.free(enc);
    // array(3) text(8)"Encrypt0" bstr(0) bstr(2)=AABB
    var expected = std.ArrayList(u8).empty;
    defer expected.deinit(allocator);
    try expected.appendSlice(allocator, &.{0x83});
    try expected.appendSlice(allocator, &.{0x68});
    try expected.appendSlice(allocator, "Encrypt0");
    try expected.appendSlice(allocator, &.{ 0x40, 0x42, 0xAA, 0xBB });
    try std.testing.expectEqualSlices(u8, expected.items, enc);
}

test "OscoreOption.encodePartialIv: minimal-length big-endian, matches encode()'s own field" {
    var buf: [OscoreOption.max_partial_iv_bytes]u8 = undefined;
    try std.testing.expectEqualSlices(u8, &.{0x00}, try OscoreOption.encodePartialIv(0, &buf));
    try std.testing.expectEqualSlices(u8, &.{0x14}, try OscoreOption.encodePartialIv(20, &buf));
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x00 }, try OscoreOption.encodePartialIv(256, &buf));

    // Cross-check against encode(): the Partial IV bytes it emits after
    // the flag byte must be exactly what encodePartialIv produces for the
    // same value.
    const allocator = std.testing.allocator;
    const opt = OscoreOption{ .partial_iv = 300 };
    const wire = try opt.encode(allocator);
    defer allocator.free(wire);
    try std.testing.expectEqualSlices(u8, try OscoreOption.encodePartialIv(300, &buf), wire[1..]);
}

test "OscoreOption round-trips through encode/decode, including present-but-empty kid" {
    const allocator = std.testing.allocator;
    const opt = OscoreOption{ .partial_iv = 20, .kid = &.{} };
    const bytes = try opt.encode(allocator);
    defer allocator.free(bytes);
    try std.testing.expectEqualSlices(u8, &.{ 0x09, 0x14 }, bytes);
    const decoded = try OscoreOption.decode(bytes);
    try std.testing.expectEqual(@as(?u64, 20), decoded.partial_iv);
    try std.testing.expect(decoded.kid != null);
    try std.testing.expectEqual(@as(usize, 0), decoded.kid.?.len);
    try std.testing.expect(decoded.kid_context == null);
}

test "OscoreOption.decode on an empty slice returns every field absent" {
    const decoded = try OscoreOption.decode(&.{});
    try std.testing.expect(decoded.partial_iv == null);
    try std.testing.expect(decoded.kid == null);
    try std.testing.expect(decoded.kid_context == null);
}

test "OscoreOption.decode rejects reserved Partial-IV lengths 6 and 7" {
    try std.testing.expectError(error.ReservedPartialIvLength, OscoreOption.decode(&.{0x06}));
    try std.testing.expectError(error.ReservedPartialIvLength, OscoreOption.decode(&.{0x07}));
}

test "OscoreOption.decode rejects reserved flag bits 5-7" {
    try std.testing.expectError(error.ReservedFlagBits, OscoreOption.decode(&.{0x20}));
}

test "OscoreOption.decode rejects a truncated Partial IV" {
    try std.testing.expectError(error.Truncated, OscoreOption.decode(&.{0x02})); // n=2 but no bytes follow
}

test "ReplayWindow: first sequence number is always accepted, then becomes a replay" {
    var rw = ReplayWindow{};
    try std.testing.expect(rw.check(0));
    rw.update(0);
    try std.testing.expect(!rw.check(0)); // exact duplicate
}

test "ReplayWindow: higher sequence numbers always accepted and slide the window" {
    var rw = ReplayWindow{ .window_size = 4 };
    rw.update(0);
    try std.testing.expect(rw.check(5));
    rw.update(5); // shift = 5 >= window_size(4) -> mask cleared entirely
    try std.testing.expect(!rw.check(5)); // now the highest, a duplicate
    try std.testing.expect(rw.check(1)); // diff = 4, within window, but never independently seen — allowed
    try std.testing.expect(rw.check(2)); // diff = 3, not yet seen
    rw.update(2);
    try std.testing.expect(!rw.check(2)); // now seen
    try std.testing.expect(!rw.check(0)); // diff = 5 > window_size(4) -> too old
}

test "ReplayWindow: a large forward jump correctly re-bases and still flags the old highest as seen" {
    var rw = ReplayWindow{};
    rw.update(0);
    rw.update(5); // shift = 5, well within the default window (32)
    try std.testing.expect(!rw.check(0)); // the old highest_seen must still read as seen
    try std.testing.expect(!rw.check(5));
    try std.testing.expect(rw.check(6));
}

test "ReplayWindow: a jump at/beyond window_size clears the old mask entirely" {
    var rw = ReplayWindow{ .window_size = 4 };
    rw.update(0);
    rw.update(10); // shift = 10 >= window_size(4)
    try std.testing.expect(rw.check(7)); // diff = 3, nothing recorded, so accepted
    try std.testing.expect(rw.check(6)); // diff = 4 == window_size -> still in range, not seen -> allowed
    try std.testing.expect(!rw.check(0)); // far outside the window now
}

test "ReplayWindow: a jump of exactly window_size keeps the old highest marked (no replay)" {
    // Review finding: the shift == window case cleared the mask,
    // though the old highest is then at diff == window, which `check` still
    // counts as in range — so it was accepted a second time.
    inline for (.{ 4, 32, 64 }) |ws| {
        var rw = ReplayWindow{ .window_size = ws };
        rw.update(100);
        rw.update(100 + ws);
        try std.testing.expect(!rw.check(100)); // diff == window: in range, seen
        try std.testing.expect(!rw.check(99)); // diff == window + 1: out of range
        try std.testing.expect(rw.check(101)); // in range, unseen
    }
}

/// The corpus-entry format `Smith.slice` reads: a little-endian u32 length,
/// then the frame. Was a local copy in every file that needed it -- 33 across 12
/// modules in three shapes -- each with its own note about the same trap (the
/// array has to be container-level or the returned slice dangles with the RIGHT
/// length and garbage behind it). It lives in `testkit.fuzz` now, with tests
/// that drive the real `std.testing.Smith` over what it produces.
const fuzzSeed = @import("testkit").fuzz.seed;

/// Real §6.1 option values: Appendix C.4-C.8's five published ones, then
/// the edges the decoder dispatches on (both flag bits with a non-empty
/// kid AND kid context, a 5-byte Partial IV, and the three rejections).
const option_seeds = [_][]const u8{
    fuzzSeed(&.{ 0x09, 0x14 }), // C.4: piv=20, kid=""
    fuzzSeed(&.{ 0x09, 0x14, 0x00 }), // C.5: piv=20, kid=0x00
    fuzzSeed(&.{ 0x19, 0x14, 0x08, 0x37, 0xcb, 0xf3, 0x21, 0x00, 0x17, 0xa2, 0xd3 }), // C.6: piv + kid context + empty kid
    fuzzSeed(&.{}), // C.7: response, everything absent
    fuzzSeed(&.{ 0x01, 0x00 }), // C.8: response with its own piv=0
    fuzzSeed(&.{ 0x18, 0x02, 'C', 'D', 'A', 'B' }), // kid context + kid, both non-empty
    fuzzSeed(&.{ 0x0d, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 }), // 5-byte piv = max_partial_iv
    fuzzSeed(&.{0x06}), // reserved n
    fuzzSeed(&.{0x20}), // reserved flag bit
    fuzzSeed(&.{ 0x12, 0x05, 0xaa }), // kid context length past the end
};

const fz = @import("fuzz_test.zig");
const OptionMark = fz.Marker(enum { accepted, refused, roundtrip, kid, kid_context });
const ExchangeMark = fz.Marker(enum { request_accepted, response_accepted, piv_less_response_accepted, damaged_refused, replay_refused, wrong_key_refused });

fn fuzzOscoreOptionDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzOscoreOptionDecode(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzOscoreOptionDecode(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [64]u8 = undefined;
    // One `slice` draw -- never `bytes` followed by a ranged length:
    // `bytes` consumes the whole seed and the ranged draw then returns its
    // minimum, so the harness decoded the EMPTY option once per run
    // (audit F9 instrumented it: `call=1 len=0`).
    const len: usize = fz.drawInput(S, src, &buf, &option_seeds);
    // §6.1's wire-facing decoder: arbitrary bytes must only ever produce a
    // typed error (reserved bits/length, truncation) or a borrowed-slice
    // struct -- never a panic or OOB read. Whatever it accepts must
    // re-encode to bytes that decode to the same fields (the encoder's
    // shortest-form rule means the bytes themselves may differ, e.g. a
    // non-minimal Partial IV).
    const opt = OscoreOption.decode(buf[0..len]) catch {
        OptionMark.mark(.refused);
        return;
    };
    OptionMark.mark(.accepted);
    if (opt.kid != null) OptionMark.mark(.kid);
    if (opt.kid_context != null) OptionMark.mark(.kid_context);
    const again = opt.encode(gpa) catch |err| switch (err) {
        error.OutOfMemory => return err,
        // A decoded option always fits: n <= 5 bytes and s <= 255.
        error.PartialIvTooLarge, error.KidContextTooLong => return error.TestUnexpectedResult,
    };
    defer gpa.free(again);
    const opt2 = try OscoreOption.decode(again);
    try std.testing.expectEqual(opt.partial_iv, opt2.partial_iv);
    try std.testing.expectEqual(opt.kid == null, opt2.kid == null);
    try std.testing.expectEqual(opt.kid_context == null, opt2.kid_context == null);
    if (opt.kid) |k| try std.testing.expectEqualSlices(u8, k, opt2.kid.?);
    if (opt.kid_context) |kc| try std.testing.expectEqualSlices(u8, kc, opt2.kid_context.?);
    OptionMark.mark(.roundtrip);
}

test "fuzz: OscoreOption.decode never panics on arbitrary bytes, and what it accepts round-trips" {
    try std.testing.fuzz({}, fuzzOscoreOptionDecodeSmith, .{ .corpus = &option_seeds });
}

test "fuzz driver: OSCORE_FUZZ (option)" {
    try fz.fuzz_driver.run(fuzzOscoreOptionDecode, .{ .prefix = "OSCORE_FUZZ", .name = "oscore-option" });
}

test "fuzz harness: option, 500 seeds, reaches every outcome" {
    try OptionMark.reach(fuzzOscoreOptionDecode, "oscore-option", 500);
}

test "fuzz: a genuine OSCORE exchange is accepted and every damaged copy refused" {
    try std.testing.fuzz({}, fuzzOscoreExchangeSmith, .{});
}

test "fuzz driver: OSCORE_FUZZ (exchange)" {
    try fz.fuzz_driver.run(fuzzOscoreExchange, .{ .prefix = "OSCORE_FUZZ", .name = "oscore-exchange", .scale = 2 });
}

test "fuzz harness: exchange, 300 seeds, reaches every outcome" {
    try ExchangeMark.reach(fuzzOscoreExchange, "oscore-exchange", 300);
}

fn fuzzOscoreExchangeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzOscoreExchange(std.testing.Smith, smith, std.testing.allocator);
}

fn expectAuthRefused(gpa: std.mem.Allocator, result: UnprotectError![]u8) !void {
    if (result) |pt| {
        gpa.free(pt);
        return error.DamagedMessageAccepted;
    } else |e| if (e != error.AuthenticationFailed) return error.UnexpectedRefusal;
    ExchangeMark.mark(.damaged_refused);
}

/// The oracle the option decoder's harness cannot be: a message `protect`
/// issued is ACCEPTED by `unprotect` on the peer (request and both response
/// shapes), and every damaged copy -- a flipped bit anywhere in the
/// ciphertext or tag, a truncation, an extra octet, a changed AAD field or
/// Partial IV, the wrong key -- is REFUSED with `AuthenticationFailed`; the
/// refusals leave the replay window alone (the genuine message still passes
/// afterwards) and a second delivery is `Replayed`.
fn fuzzOscoreExchange(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [160]u8 = undefined;
    const raw_len: usize = src.slice(&raw);
    var k: @import("testkit").fuzz.Cursor = .{ .bytes = raw[0..raw_len] };

    var secret: [16]u8 = undefined;
    for (&secret) |*b| b.* = k.byte();
    var cid_buf: [7]u8 = undefined;
    var sid_buf: [7]u8 = undefined;
    var salt_buf: [8]u8 = undefined;
    for (&cid_buf) |*b| b.* = k.byte();
    for (&sid_buf) |*b| b.* = k.byte();
    for (&salt_buf) |*b| b.* = k.byte();
    const cid = cid_buf[0..k.ranged(0, 7)];
    const sid = sid_buf[0..k.ranged(0, 7)];
    const salt = salt_buf[0..k.ranged(0, 8)];

    var client = try deriveContext(gpa, &secret, salt, null, cid, sid, .aes_ccm_16_64_128);
    var server = try deriveContext(gpa, &secret, salt, null, sid, cid, .aes_ccm_16_64_128);
    var other_secret = secret;
    other_secret[k.ranged(0, 15)] ^= @as(u8, 1) << @intCast(k.ranged(0, 7));
    var stranger = try deriveContext(gpa, &other_secret, salt, null, sid, cid, .aes_ccm_16_64_128);

    var pt_buf: [48]u8 = undefined;
    for (&pt_buf) |*b| b.* = k.byte();
    const pt = pt_buf[0..k.ranged(0, 48)];
    var opts_buf: [8]u8 = undefined;
    for (&opts_buf) |*b| b.* = k.byte();
    const class_i = opts_buf[0..if (k.ranged(0, 3) == 0) k.ranged(0, 8) else 0];

    // The Sender Sequence Number: small, or anywhere in the 40-bit range.
    var seq: u64 = k.byte();
    if (k.ranged(0, 1) == 1) {
        seq = 0;
        for (0..5) |_| seq = (seq << 8) | k.byte();
    }
    client.sender.sequence_number = seq;

    var piv_buf: [OscoreOption.max_partial_iv_bytes]u8 = undefined;
    const request_piv = try OscoreOption.encodePartialIv(seq, &piv_buf);
    const aad: AadParams = .{ .request_kid = cid, .request_piv = request_piv, .options = class_i };

    const prot = try protect(gpa, &client, pt, aad, true, null);
    defer gpa.free(prot.ciphertext);
    // Through the wire form: encode, decode, then unprotect.
    const wire = try prot.option.encode(gpa);
    defer gpa.free(wire);
    const opt = try OscoreOption.decode(wire);

    // Damage first: a refusal must not touch the replay window.
    const copy = try gpa.dupe(u8, prot.ciphertext);
    defer gpa.free(copy);
    copy[k.ranged(0, @intCast(copy.len - 1))] ^= @as(u8, 1) << @intCast(k.ranged(0, 7));
    try expectAuthRefused(gpa, unprotect(gpa, &server, opt, copy, aad, null, true));
    const cut = k.ranged(0, @intCast(prot.ciphertext.len - 1));
    try expectAuthRefused(gpa, unprotect(gpa, &server, opt, prot.ciphertext[0..cut], aad, null, true));
    const longer = try gpa.alloc(u8, prot.ciphertext.len + 1);
    defer gpa.free(longer);
    @memcpy(longer[0..prot.ciphertext.len], prot.ciphertext);
    longer[prot.ciphertext.len] = k.byte();
    try expectAuthRefused(gpa, unprotect(gpa, &server, opt, longer, aad, null, true));
    // A changed AAD field.
    var bad_kid: [7]u8 = undefined;
    @memcpy(bad_kid[0..cid.len], cid);
    if (cid.len == 0) {
        var wrong = aad;
        wrong.request_kid = "x";
        try expectAuthRefused(gpa, unprotect(gpa, &server, opt, prot.ciphertext, wrong, null, true));
    } else {
        bad_kid[k.ranged(0, @intCast(cid.len - 1))] ^= @as(u8, 1) << @intCast(k.ranged(0, 7));
        var wrong = aad;
        wrong.request_kid = bad_kid[0..cid.len];
        try expectAuthRefused(gpa, unprotect(gpa, &server, opt, prot.ciphertext, wrong, null, true));
    }
    var wrong_opts = aad;
    wrong_opts.options = if (class_i.len == 0) "\x01" else class_i[0 .. class_i.len - 1];
    try expectAuthRefused(gpa, unprotect(gpa, &server, opt, prot.ciphertext, wrong_opts, null, true));
    // A different Partial IV in the option (the nonce changes).
    if (seq < max_partial_iv) {
        var shifted = opt;
        shifted.partial_iv = seq + 1;
        try expectAuthRefused(gpa, unprotect(gpa, &server, shifted, prot.ciphertext, aad, null, true));
    }
    // The wrong key.
    try expectAuthRefused(gpa, unprotect(gpa, &stranger, opt, prot.ciphertext, aad, null, true));
    ExchangeMark.mark(.wrong_key_refused);

    // The genuine request is accepted, once.
    const got = unprotect(gpa, &server, opt, prot.ciphertext, aad, null, true) catch return error.GenuineRequestRefused;
    defer gpa.free(got);
    if (!std.mem.eql(u8, got, pt)) return error.GenuineRequestAltered;
    ExchangeMark.mark(.request_accepted);
    if (unprotect(gpa, &server, opt, prot.ciphertext, aad, null, true)) |again| {
        gpa.free(again);
        return error.ReplayAccepted;
    } else |e| if (e != error.Replayed) return error.UnexpectedRefusal;
    ExchangeMark.mark(.replay_refused);

    // A response carrying its own Partial IV: protected by the server, checked by the client.
    var reply_buf: [32]u8 = undefined;
    for (&reply_buf) |*b| b.* = k.byte();
    const reply = reply_buf[0..k.ranged(0, 32)];
    server.sender.sequence_number = k.byte();
    const rprot = try protect(gpa, &server, reply, aad, false, null);
    defer gpa.free(rprot.ciphertext);
    const rcopy = try gpa.dupe(u8, rprot.ciphertext);
    defer gpa.free(rcopy);
    rcopy[k.ranged(0, @intCast(rcopy.len - 1))] ^= @as(u8, 1) << @intCast(k.ranged(0, 7));
    try expectAuthRefused(gpa, unprotect(gpa, &client, rprot.option, rcopy, aad, null, false));
    const rgot = unprotect(gpa, &client, rprot.option, rprot.ciphertext, aad, null, false) catch return error.GenuineResponseRefused;
    defer gpa.free(rgot);
    if (!std.mem.eql(u8, rgot, reply)) return error.GenuineResponseAltered;
    ExchangeMark.mark(.response_accepted);

    // A response without a Partial IV: the request's nonce is reused (§5.2).
    const nonce = try computeNonce(server.common.common_iv, cid, seq);
    var sealed: [33 + tag_length]u8 = undefined;
    var aad_buf: [max_aad_len]u8 = undefined;
    try Ccm.encrypt(sealed[0..reply.len], sealed[reply.len..][0..tag_length], reply, try buildAad(&aad_buf, aad), nonce, server.sender.key);
    const bare: OscoreOption = .{ .partial_iv = null, .kid = null, .kid_context = null };
    const src_nonce: NonceSource = .{ .id = cid, .partial_iv = seq };
    var sealed_bad = sealed;
    sealed_bad[k.ranged(0, @intCast(reply.len + tag_length - 1))] ^= @as(u8, 1) << @intCast(k.ranged(0, 7));
    try expectAuthRefused(gpa, unprotect(gpa, &client, bare, sealed_bad[0 .. reply.len + tag_length], aad, src_nonce, false));
    const bgot = unprotect(gpa, &client, bare, sealed[0 .. reply.len + tag_length], aad, src_nonce, false) catch return error.GenuineBareResponseRefused;
    defer gpa.free(bgot);
    if (!std.mem.eql(u8, bgot, reply)) return error.GenuineBareResponseAltered;
    ExchangeMark.mark(.piv_less_response_accepted);
}

test "ReplayWindow: oversized window_size (>64) + hostile diff/shift does not panic (audit F1)" {
    // window_size is a u7 (up to 127) but the u64 mask caps the real window at
    // 64; without the effWindow clamp a diff/shift of 64..126 @intCast'd to u6
    // and panicked. A misconfigured window must stay safe on any input.
    var rw = ReplayWindow{ .window_size = 100 };
    rw.update(200); // initialize highest_seen
    try std.testing.expect(!rw.check(130)); // diff = 70 > effWindow(64) -> out of window, no panic
    rw.update(130); // diff 70 > effWindow -> skipped, must not panic
    rw.update(270); // shift 70 >= effWindow(64) -> mask reset, must not panic
    try std.testing.expectEqual(@as(u64, 270), rw.highest_seen);
}

// ── whole-module mutation tests ────────────────────────────────

test "ReplayWindow: a 64-wide window consults its oldest bit, and any wider setting clamps to 64" {
    for ([_]u7{ 64, 100, 127 }) |size| {
        var w: ReplayWindow = .{ .window_size = size };
        w.update(100);
        try std.testing.expect(w.check(36)); // diff 64: the oldest tracked slot, unseen
        try std.testing.expect(!w.check(35)); // diff 65: fell off
        w.update(36);
        try std.testing.expect(!w.check(36));
    }
}

test "ReplayWindow.update: the first update resets the mask, an equal seq changes nothing" {
    var w: ReplayWindow = .{ .mask = 0xff };
    w.update(5);
    try std.testing.expectEqual(@as(u64, 0), w.mask);
    try std.testing.expect(w.initialized);
    const before = w;
    w.update(5);
    try std.testing.expectEqual(before, w);
}

test "ReplayWindow.update: sliding keeps what was seen, a far jump forgets it, the trailing edge is recorded" {
    var w: ReplayWindow = .{};
    w.update(10);
    w.update(8);
    w.update(12); // slides by 2: 10 and 8 stay seen
    try std.testing.expect(!w.check(8));
    try std.testing.expect(!w.check(10));
    try std.testing.expect(!w.check(12));
    try std.testing.expect(w.check(11));
    try std.testing.expect(w.check(9));

    var far: ReplayWindow = .{};
    far.update(10);
    far.update(5);
    far.update(100); // jump beyond the window: nothing below 100 is seen
    try std.testing.expectEqual(@as(u64, 0), far.mask);
    try std.testing.expect(far.check(95));

    var edge: ReplayWindow = .{};
    edge.update(40);
    edge.update(8); // diff 32 == window: still tracked
    try std.testing.expect(!edge.check(8));
}

test "ReplayWindow.resumeAtLowerLimit: the limit and everything below it, to the oldest slot, is a replay" {
    var w: ReplayWindow = .{ .window_size = 64 };
    w.resumeAtLowerLimit(100);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), w.mask);
    try std.testing.expect(!w.check(100));
    try std.testing.expect(!w.check(36)); // diff 64: bit 63 is set
    try std.testing.expect(w.check(101));
}

fn expectCborHead(got: []const u8, major: u8, arg: u64) !void {
    const mt = major << 5;
    if (arg < 24) {
        try std.testing.expectEqual(mt | @as(u8, @intCast(arg)), got[0]);
    } else if (arg <= 0xff) {
        try std.testing.expectEqual(mt | 24, got[0]);
        try std.testing.expectEqual(@as(u8, @intCast(arg)), got[1]);
    } else if (arg <= 0xffff) {
        try std.testing.expectEqual(mt | 25, got[0]);
        try std.testing.expectEqual(@as(u16, @intCast(arg)), std.mem.readInt(u16, got[1..3], .big));
    } else {
        try std.testing.expectEqual(mt | 26, got[0]);
        try std.testing.expectEqual(@as(u32, @intCast(arg)), std.mem.readInt(u32, got[1..5], .big));
    }
}

test "encodeInfo: byte-string and length headers at every width up to 4 bytes" {
    const gpa = std.testing.allocator;
    const id_buf = try gpa.alloc(u8, 65536);
    defer gpa.free(id_buf);
    @memset(id_buf, 0x5a);
    for ([_]usize{ 0, 23, 24, 255, 256, 65535, 65536 }) |len| {
        const info = try encodeInfo(gpa, id_buf[0..len], null, .aes_ccm_16_64_128, .key, 16);
        defer gpa.free(info);
        try std.testing.expectEqual(@as(u8, 0x85), info[0]);
        try expectCborHead(info[1..], 2, len);
    }
    for ([_]u16{ 0, 23, 24, 255, 256, 65535 }) |l| {
        const info = try encodeInfo(gpa, &.{}, null, .aes_ccm_16_64_128, .iv, l);
        defer gpa.free(info);
        // [h'', null, 10, "IV", L]: 0x85 0x40 0xf6 0x0a 0x62 'I' 'V' then L
        try std.testing.expectEqualSlices(u8, &.{ 0x85, 0x40, 0xf6, 0x0a, 0x62, 'I', 'V' }, info[0..7]);
        try expectCborHead(info[7..], 0, l);
    }
    const k = try encodeInfo(gpa, &.{}, &.{ 1, 2 }, .aes_ccm_16_64_128, .key, 16);
    defer gpa.free(k);
    try std.testing.expectEqualSlices(u8, &.{ 0x85, 0x40, 0x42, 1, 2, 0x0a, 0x63, 'K', 'e', 'y', 0x10 }, k);
}

test "buildAad and buildAadLen agree with the allocating encoders at every header width, and fit exactly" {
    const gpa = std.testing.allocator;
    const big = try gpa.alloc(u8, 65536);
    defer gpa.free(big);
    @memset(big, 0x33);
    for ([_]usize{ 0, 23, 24, 255, 256, 65535, 65536 }) |len| {
        for ([_]u8{ 0, 1, 2 }) |which| {
            var p: AadParams = .{ .request_kid = &.{0x01}, .request_piv = &.{0x05} };
            const body = big[0..len];
            switch (which) {
                0 => p.request_kid = body,
                1 => p.request_piv = body,
                else => p.options = body,
            }
            const need = buildAadLen(p);
            const buf = try gpa.alloc(u8, need);
            defer gpa.free(buf);
            const built = try buildAad(buf, p);
            try std.testing.expectEqual(need, built.len);
            const arr = try encodeAadArray(gpa, p);
            defer gpa.free(arr);
            const enc = try encodeEncStructure(gpa, arr);
            defer gpa.free(enc);
            try std.testing.expectEqualSlices(u8, enc, built);
            // The external_aad bstr header sits after 0x83 0x68 "Encrypt0" 0x40.
            try expectCborHead(built[11..], 2, arr.len);
            if (len < 256) try std.testing.expectError(error.BufferTooSmall, buildAad(buf[0 .. need - 1], p));
        }
    }
}

test "OscoreOption.encode: Partial IV and kid context limits, and the empty option" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.PartialIvTooLarge, (OscoreOption{ .partial_iv = 1 << 40 }).encode(gpa));
    const five = try (OscoreOption{ .partial_iv = (1 << 40) - 1 }).encode(gpa);
    defer gpa.free(five);
    try std.testing.expectEqualSlices(u8, &.{ 0x05, 0xff, 0xff, 0xff, 0xff, 0xff }, five);
    var kc: [256]u8 = @splat(7);
    const ok = try (OscoreOption{ .kid_context = kc[0..255] }).encode(gpa);
    defer gpa.free(ok);
    try std.testing.expectEqual(@as(usize, 1 + 1 + 255), ok.len);
    try std.testing.expectError(error.KidContextTooLong, (OscoreOption{ .kid_context = kc[0..256] }).encode(gpa));
    const empty = try (OscoreOption{}).encode(gpa);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

test "OscoreOption.decode: a kid alone carries no Partial IV, an empty kid context is present, exact fits are not truncated" {
    const kid_only = try OscoreOption.decode(&.{ 0x08, 0xaa, 0xbb });
    try std.testing.expect(kid_only.partial_iv == null);
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, kid_only.kid.?);
    const empty_ctx = try OscoreOption.decode(&.{ 0x10, 0x00 });
    try std.testing.expect(empty_ctx.kid_context != null);
    try std.testing.expectEqual(@as(usize, 0), empty_ctx.kid_context.?.len);
    try std.testing.expect(empty_ctx.kid == null);
    const exact = try OscoreOption.decode(&.{ 0x11, 0x07, 0x02, 0xcc, 0xdd });
    try std.testing.expectEqual(@as(?u64, 7), exact.partial_iv);
    try std.testing.expectEqualSlices(u8, &.{ 0xcc, 0xdd }, exact.kid_context.?);
    try std.testing.expectError(error.Truncated, OscoreOption.decode(&.{ 0x11, 0x07, 0x02, 0xcc }));
    try std.testing.expectError(error.Truncated, OscoreOption.decode(&.{0x10}));
}

fn testContexts(gpa: std.mem.Allocator, client: *SecurityContext, server: *SecurityContext) !void {
    const secret = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const salt = [_]u8{ 0x9e, 0x7c, 0xa9, 0x22, 0x23, 0x78, 0x63, 0x40 };
    client.* = try deriveContext(gpa, &secret, &salt, null, &.{0x01}, &.{0x02}, .aes_ccm_16_64_128);
    server.* = try deriveContext(gpa, &secret, &salt, null, &.{0x02}, &.{0x01}, .aes_ccm_16_64_128);
}

test "deriveContextInto gives the same context as deriveContext, and zeroes its output on failure" {
    const gpa = std.testing.allocator;
    const secret = [_]u8{ 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6 };
    const ctx = try deriveContext(gpa, &secret, "salt", &.{ 0xaa, 0xbb }, &.{ 1, 2, 3 }, &.{4}, .aes_ccm_16_64_128);
    var into: SecurityContext = undefined;
    try deriveContextInto(&into, gpa, &secret, "salt", &.{ 0xaa, 0xbb }, &.{ 1, 2, 3 }, &.{4}, .aes_ccm_16_64_128);
    try std.testing.expectEqualSlices(u8, &ctx.sender.key, &into.sender.key);
    try std.testing.expectEqualSlices(u8, &ctx.recipient.key, &into.recipient.key);
    try std.testing.expectEqualSlices(u8, &ctx.common.common_iv, &into.common.common_iv);
    try std.testing.expectEqualSlices(u8, ctx.sender.id, into.sender.id);
    try std.testing.expectEqualSlices(u8, ctx.recipient.id, into.recipient.id);
    // The three keys differ from each other (label and id both matter).
    try std.testing.expect(!std.mem.eql(u8, &ctx.sender.key, &ctx.recipient.key));
    try std.testing.expect(!std.mem.eql(u8, ctx.sender.key[0..13], &ctx.common.common_iv));

    var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    var out: SecurityContext = undefined;
    @memset(std.mem.asBytes(&out), 0xaa);
    try std.testing.expectError(error.OutOfMemory, deriveContextInto(&out, failing.allocator(), &secret, "salt", null, &.{1}, &.{2}, .aes_ccm_16_64_128));
    for (std.mem.asBytes(&out)) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "protect and unprotect: an oversized AAD is AadTooLarge, a response is never replay-checked" {
    const gpa = std.testing.allocator;
    var client: SecurityContext = undefined;
    var server: SecurityContext = undefined;
    try testContexts(gpa, &client, &server);

    const opts = try gpa.alloc(u8, max_aad_len + 8);
    defer gpa.free(opts);
    @memset(opts, 1);
    const big_aad: AadParams = .{ .request_kid = &.{0x01}, .request_piv = &.{0}, .options = opts };
    try std.testing.expectError(error.AadTooLarge, protect(gpa, &client, "x", big_aad, true, null));
    try std.testing.expectEqual(@as(u64, 0), client.sender.sequence_number); // nothing burned

    const aad: AadParams = .{ .request_kid = &.{0x01}, .request_piv = &.{0} };
    const p = try protect(gpa, &client, "hello", aad, true, null);
    defer gpa.free(p.ciphertext);
    try std.testing.expectError(error.AadTooLarge, unprotect(gpa, &server, p.option, p.ciphertext, big_aad, null, true));

    // A window that already saw far newer requests refuses this one as a replay...
    server.recipient.replay_window.update(100);
    try std.testing.expectError(error.Replayed, unprotect(gpa, &server, p.option, p.ciphertext, aad, null, true));
    // ...but the same bytes as a RESPONSE are not replay-checked (§8.4), and leave the window alone.
    const before = server.recipient.replay_window;
    const pt = try unprotect(gpa, &server, p.option, p.ciphertext, aad, null, false);
    defer gpa.free(pt);
    try std.testing.expectEqualStrings("hello", pt);
    try std.testing.expectEqual(before, server.recipient.replay_window);
}

test "sweep: a second restart before the next checkpoint reuses no sequence number" {
    // RFC 8613 B.1.1 with the caller's loop: persist when `needsCheckpoint`
    // says so, then use the number.
    const k = 4;
    var stored: u64 = 8;
    var highest_used: u64 = 8;
    for (0..3) |_| {
        var sc: SenderContext = .{ .id = "", .key = @splat(0) };
        try sc.resumeAfterRestart(stored, k, 1);
        for (0..3) |_| { // fewer than `k`, then the process dies
            if (sc.needsCheckpoint(k)) stored = sc.sequence_number;
            try std.testing.expect(sc.sequence_number > highest_used);
            highest_used = sc.sequence_number;
            sc.sequence_number += 1;
        }
    }
}

test "sweep: a zero checkpoint step or margin is not undefined behaviour" {
    var sc: SenderContext = .{ .id = "", .key = @splat(0), .sequence_number = 7 };
    try std.testing.expect(sc.needsCheckpoint(0)); // persist before every message
    try std.testing.expectError(error.SequenceNumberExhausted, sc.resumeAfterRestart(8, 0, 1));
    try std.testing.expectError(error.SequenceNumberExhausted, sc.resumeAfterRestart(8, 4, 0));
    // The rounding up to a multiple of `k` overflows `u64` here.
    try std.testing.expectError(error.SequenceNumberExhausted, sc.resumeAfterRestart(std.math.maxInt(u64) - 10, 8, 1));
    try std.testing.expectEqual(@as(u64, 7), sc.sequence_number);
}

test "sweep: deriveKey refuses more output than HKDF-SHA-256 can give" {
    const gpa = std.testing.allocator;
    const out = try gpa.alloc(u8, 70_000);
    defer gpa.free(out);
    const max = 255 * 32;
    try deriveKey(gpa, "secret", "", "", null, .aes_ccm_16_64_128, .key, out[0..max]);
    try std.testing.expectError(error.OutputTooLong, deriveKey(gpa, "secret", "", "", null, .aes_ccm_16_64_128, .key, out[0 .. max + 1]));
    try std.testing.expectError(error.OutputTooLong, deriveKey(gpa, "secret", "", "", null, .aes_ccm_16_64_128, .key, out));
}

test "sweep: encodePartialIv refuses a Partial IV wider than 5 bytes" {
    var buf: [OscoreOption.max_partial_iv_bytes]u8 = undefined;
    try std.testing.expectError(error.PartialIvTooLarge, OscoreOption.encodePartialIv(max_partial_iv + 1, &buf));
    try std.testing.expectError(error.PartialIvTooLarge, OscoreOption.encodePartialIv(std.math.maxInt(u64), &buf));
    try std.testing.expectEqualSlices(u8, &@as([5]u8, @splat(0xff)), try OscoreOption.encodePartialIv(max_partial_iv, &buf));
}

test "protect refuses a kid context over 255 bytes before spending a sequence number" {
    const gpa = std.testing.allocator;
    var ctx = try deriveContext(gpa, &@as([16]u8, @splat(1)), "salt", null, "a", "b", .aes_ccm_16_64_128);
    const before = ctx.sender.sequence_number;
    const long: [256]u8 = @splat(7);
    const aad: AadParams = .{ .request_kid = "a", .request_piv = &.{0} };
    try std.testing.expectError(error.IdTooLong, protect(gpa, &ctx, "x", aad, true, &long));
    try std.testing.expectEqual(before, ctx.sender.sequence_number);
    const ok = try protect(gpa, &ctx, "x", aad, true, long[0..255]);
    defer gpa.free(ok.ciphertext);
    const wire = try ok.option.encode(gpa);
    gpa.free(wire);
}
