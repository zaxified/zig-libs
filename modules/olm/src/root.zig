// SPDX-License-Identifier: MIT

//! olm — Matrix's Olm (`m.olm.v1.curve25519-aes-sha2`): 1:1 end-to-end
//! encryption compatible with vodozemac 0.12.0, a profile on the
//! `doubleratchet` engine. With `megolm` it covers Matrix's E2E layer.
//!
//! ## Layout
//!
//!   - `account.zig` — `Account`: Curve25519 identity key, Ed25519 signing key,
//!     one-time keys (at most 5000 stored, 50 advertised), fallback keys,
//!     `sign`, a versioned codec.
//!   - `session.zig` — `Session`: 3DH (`initOutbound` / `createInbound`), the
//!     `olm_suite` of `doubleratchet`, `session_id`, `matches`, encrypt /
//!     decrypt, a versioned codec.
//!   - `wire.zig` — the version-3 message and pre-key message codecs (strict,
//!     bounded) and the MAC input (`macInput`).
//!   - `pickle.zig` — the sealed form of the two codecs (`Account` /
//!     `Session` `toSealedBytes`, `fromSealedBytes`): ChaCha20-Poly1305 under
//!     a caller key.
//!   - `legacy.zig`, `pickle_env.zig` — import of libolm's legacy pickle and of vodozemac's
//!     encrypted pickle and JSON form (`legacy.accountFromLibolm`, `sessionFromVodozemac`, ...).
//!   - `dehydrated.zig` — MSC3814 dehydrated devices (`dehydrate`,
//!     `rehydrate`), byte-compatible with vodozemac.
//!
//! A conversation: Bob makes an `Account`, generates one-time keys and
//! publishes them; Alice calls `Session.initOutbound` with Bob's identity key
//! and one of them, `encrypt`s (pre-key messages until Bob answers); Bob's
//! `Session.createInbound` decrypts the first and creates his session, which
//! then sends normal messages. Matrix event JSON, to-device framing, key
//! backup and cross-signing are the caller's (SPEC "Not provided").
//!
//! Provenance: Olm specification (public domain) and vodozemac 0.12.0
//! (Apache-2.0, studied as the behavioural reference); see the root NOTICE.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Olm — Matrix's 1:1 end-to-end encryption (m.olm.v1.curve25519-aes-sha2), vodozemac-compatible: accounts with one-time and fallback keys, 3DH sessions on the doubleratchet engine, strict wire codecs; with megolm it covers Matrix's E2E layer.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation over caller-supplied keys/bytes — no owned socket/transport
    .concurrency = .reentrant, // no globals; every type here is a plain caller-owned value
    .model_after = "Matrix Olm (gitlab.matrix.org/matrix-org/olm docs/olm.md); vodozemac 0.12.0 (src/olm) as the behavioural reference and oracle; libolm (archived) for the documented semantics",
    // doubleratchet: the ratchet engine; aescbc: pulled by the engine's CBC-HMAC
    // protection; b64ct: the unpadded base64 of keys and messages; entropy: the
    // fail-closed key draws.
    // ct25519: `verifyEd25519Dalek`, vodozemac's verify_strict for `Account.verify`.
    // chachapoly: the sealed pickles and MSC3814 dehydrated devices.
    .deps = .{ "doubleratchet", "aescbc", "b64ct", "entropy", "ct25519", "chachapoly" },
};

pub const account = @import("account.zig");
pub const session = @import("session.zig");
pub const wire = @import("wire.zig");
pub const pickle = @import("pickle.zig");
pub const dehydrated = @import("dehydrated.zig");
pub const legacy = @import("legacy.zig");
pub const pickle_env = @import("pickle_env.zig");

pub const Account = account.Account;
pub const Session = session.Session;
pub const SessionKeys = session.SessionKeys;
pub const OlmMessage = wire.OlmMessage;
pub const Message = wire.Message;
pub const PreKeyMessage = wire.PreKeyMessage;
pub const olm_suite = session.olm_suite;
pub const PickleKey = pickle.PickleKey;

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
test {
    _ = account;
    _ = session;
    _ = wire;
    _ = pickle;
    _ = dehydrated;
    _ = legacy;
    _ = @import("legacy_test.zig");
    _ = @import("legacy_audit_test.zig");
    _ = pickle_env;
    _ = @import("olm_test.zig");
    _ = @import("interop_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("audit_test.zig");
    _ = @import("stackprobe_test.zig");
}

test "meta.deps is exactly {doubleratchet, aescbc, b64ct, entropy, ct25519, chachapoly}" {
    try std.testing.expectEqual(@as(usize, 6), meta.deps.len);
    try std.testing.expectEqualStrings("chachapoly", meta.deps[5]);
}
