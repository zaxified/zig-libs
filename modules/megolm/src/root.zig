// SPDX-License-Identifier: MIT

//! megolm — Matrix's Megolm group ratchet
//! (https://gitlab.matrix.org/matrix-org/olm/-/blob/master/docs/megolm.md):
//! a one-way hash ratchet for many-recipient group messaging, plus Ed25519
//! signatures for authenticity. The third real-world group-messaging
//! construction in this collection, alongside `signal` (pairwise Double
//! Ratchet) and `mls` (RFC 9420) — Megolm's own niche is "one sender, many
//! receivers, no peer-to-peer fan-out": a `GroupSession` (`OutboundSession`
//! here) encrypts once per message and every recipient with a copy of the
//! ratchet at-or-before that message's index can decrypt, INCLUDING
//! messages the recipient didn't see live (unlike a pairwise ratchet,
//! nothing needs replaying key-by-key — see ratchet.zig's module doc
//! comment for the fast-forward algorithm that makes this cheap).
//!
//! ## Layout
//!
//!   - `ratchet.zig` — the 128-byte, four-part hash ratchet: `advanceStep`
//!     (one message), the unconditional `advanceToUnchecked` (arbitrary
//!     fast-forward, including the 32-bit-counter wraparound edge case),
//!     and the guarded `advanceTo` (refuses to move backward).
//!   - `cipher.zig` — HKDF-SHA-256 key derivation (`AES_KEY || HMAC_KEY ||
//!     AES_IV` from the ratchet, spec's own "MEGOLM_KEYS" info string) and
//!     AES-256-CBC/PKCS#7 (over the sibling `aescbc` module) + HMAC-SHA-256
//!     (truncated to 8 bytes on the wire).
//!   - `message.zig` — the wire message codec (version + a minimal
//!     Protocol-Buffers-flavored payload + MAC + signature byte ranges);
//!     no key material, no crypto — see that file for why.
//!   - `session_key.zig` — the session-sharing (signed) and session-export
//!     (unsigned) formats megolm.md's "Data exchange formats" defines.
//!   - `session.zig` — `OutboundSession` (encrypt + sign + advance) and
//!     `InboundGroupSession` (verify signature, fast-forward, verify MAC,
//!     decrypt) — the only file holding both ratchet AND Ed25519 key
//!     material together.
//!   - `pickle.zig` — session persistence: a versioned fixed-width plain
//!     layout for both session types and a ChaCha20-Poly1305-sealed form
//!     under a caller key; strict, fail-closed decoders.
//!   - `kat_test.zig` — external anchors: libolm's own ratchet-advance test
//!     vectors and a real libolm-produced session-key + message pair that
//!     decrypts byte-exactly; see SPEC.md for the anchoring grade of every
//!     area this module covers.
//!
//! Provenance: see NOTICE. See SPEC.md for the ratchet algorithm's
//! byte-layout and the threat-model notes (Message Replays, Lack of
//! Transcript Consistency, Lack of Backward Secrecy, Partial Forward
//! Secrecy — all named limitations in the spec itself, not gaps this
//! module introduces).

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Megolm — Matrix's group-messaging ratchet: a one-way HMAC hash ratchet (fast-forward only, never rewinds) plus Ed25519-signed message frames.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation over caller-supplied bytes/keys -- no owned socket/transport
    .concurrency = .reentrant, // no globals; every type here is a plain caller-owned value
    .model_after = "Matrix Megolm (gitlab.matrix.org/matrix-org/olm/-/blob/master/docs/megolm.md); libolm (megolm.c) and vodozemac (megolm/ratchet.rs) as design references + test-vector source -- see NOTICE",
    .deps = .{ "aescbc", "entropy", "chachapoly", "b64ct", "ct25519" }, // b64ct: the session-sharing key (constant time); entropy: the R0 draw in `Ratchet.generate`; chachapoly: sealed pickles; ct25519: `verifyEd25519Dalek`, vodozemac's verify_strict
};

pub const ratchet = @import("ratchet.zig");
pub const cipher = @import("cipher.zig");
pub const message = @import("message.zig");
pub const session_key = @import("session_key.zig");
pub const session = @import("session.zig");
pub const pickle = @import("pickle.zig");

// Flat re-exports of the surface most callers use.
pub const Ratchet = ratchet.Ratchet;
pub const RatchetError = ratchet.RatchetError;
pub const Message = message.Message;
pub const SessionKey = session_key.SessionKey;
pub const ExportedSessionKey = session_key.ExportedSessionKey;
pub const OutboundSession = session.OutboundSession;
pub const InboundGroupSession = session.InboundGroupSession;
pub const DecryptedMessage = session.DecryptedMessage;
pub const DecryptError = session.DecryptError;
pub const PickleError = pickle.PickleError;
pub const PickleKey = pickle.PickleKey;

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = ratchet;
    _ = cipher;
    _ = message;
    _ = session_key;
    _ = session;
    _ = pickle;
    _ = @import("kat_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("audit_test.zig");
}

test "meta.deps names aescbc (the AES-CBC/PKCS7 primitive), entropy (R0), chachapoly (sealed pickles), b64ct (session keys) and ct25519 (strict signature check)" {
    try std.testing.expectEqualStrings("aescbc", meta.deps[0]);
    try std.testing.expectEqualStrings("entropy", meta.deps[1]);
    try std.testing.expectEqualStrings("chachapoly", meta.deps[2]);
    try std.testing.expectEqualStrings("b64ct", meta.deps[3]);
    try std.testing.expectEqualStrings("ct25519", meta.deps[4]);
    try std.testing.expectEqual(@as(usize, 5), meta.deps.len);
}

test "meta.role is .util (no owned transport/socket)" {
    try std.testing.expectEqual(.util, meta.role);
}

test "ratchet is 128 bytes, four 32-byte parts (spec: 256-bit parts)" {
    try std.testing.expectEqual(@as(usize, 128), ratchet.ratchet_len);
    try std.testing.expectEqual(@as(usize, 32), ratchet.part_len);
    try std.testing.expectEqual(@as(usize, 4), ratchet.num_parts);
}
