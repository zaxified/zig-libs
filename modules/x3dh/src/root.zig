// SPDX-License-Identifier: MIT
//! x3dh — X3DH (signal.org/docs/specifications/x3dh) and its post-quantum
//! successor PQXDH (signal.org/docs/specifications/pqxdh): the asynchronous
//! initial key agreement for end-to-end encrypted messengers. A recipient
//! publishes a prekey bundle while offline; a sender fetches it and derives a
//! shared secret `SK` plus associated data `AD`, with mutual authentication and
//! forward secrecy of the first message. A building block: it produces `SK`/`AD`
//! and seals the spec's initial message, and does not connect to the Signal
//! network or any server (the bundle transport is the caller's).
//!
//!   - **X3DH** (`x3dh.zig`) — the four-DH + HKDF agreement, the
//!     `PreKeyBundle` / `InitialMessage` wire codecs, the fail-closed
//!     `initiate` (verifies the signed prekey's XEdDSA signature, from the
//!     `xeddsa` module, before any DH) and `generateSignedPreKey`.
//!   - **PQXDH** (`pqxdh.zig`) — the same agreements plus one **ML-KEM-1024**
//!     encapsulation against a signed post-quantum prekey, so traffic recorded
//!     today survives a future quantum adversary. Note the algorithm: the spec
//!     text still names round-3 Crystals-Kyber-1024 and cites a FIPS 203
//!     *draft*, while deployments use FIPS 203 final ML-KEM-1024 — the two are
//!     not wire-compatible, and this file implements ML-KEM. `pqxdh.zig`'s own
//!     doc comment has the detail, including why there are no published
//!     vectors to anchor on.
//!
//! The output feeds a session protocol such as the `doubleratchet` module:
//! `SK` becomes its initial root key, `AD` is mixed into every message's AEAD
//! associated data (both are plain bytes, so the modules do not depend on each
//! other).
//!
//! Provenance: clean-room from the public X3DH and PQXDH specifications
//! (signal.org/docs/specifications/{x3dh,pqxdh} — Signal Foundation /
//! Trevor Perrin, Moxie Marlinspike). See `NOTICE`.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "X3DH and PQXDH — the asynchronous initial key agreement of end-to-end encrypted messengers (prekey bundles, forward secrecy, ML-KEM-1024 post-quantum variant), signed with XEdDSA. A building block; no Signal network.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation over caller-supplied keys/bytes — no owned socket/transport
    .concurrency = .reentrant, // no globals; every type here is a plain caller-owned value
    .model_after = "X3DH (signal.org/docs/specifications/x3dh) + PQXDH (signal.org/docs/specifications/pqxdh, over std.crypto.kem.ml_kem.MLKem1024 -- FIPS 203 final, NOT the round-3 Kyber the spec text still names); std.crypto.dh.X25519 supplies the DH, std.crypto.kdf.hkdf.HkdfSha256 the KDF, the xeddsa sibling the prekey signatures, the chachapoly sibling (byte-exact to std.crypto.aead.chacha_poly.ChaCha20Poly1305) the initial-message AEAD",
    // xeddsa: signs/verifies the signed prekeys. chachapoly: the initial-message
    // AEAD. entropy: the seed behind `generateKeyPair`, i.e. every private key
    // this module mints. ct25519: the strict Ed25519 check of an Ed25519-encoded
    // identity's prekey signature (`Profile.identity_encoding = .ed25519`, OMEMO 2).
    // Everything else is std.
    .deps = .{ "xeddsa", "chachapoly", "entropy", "ct25519" },
};

pub const x3dh = @import("x3dh.zig");
pub const pqxdh = @import("pqxdh.zig");

// Flat re-exports of the X3DH surface — the module most callers use.
pub const IdentityKey = x3dh.IdentityKey;
pub const EphemeralKey = x3dh.EphemeralKey;
pub const SignedPreKey = x3dh.SignedPreKey;
pub const OneTimePreKey = x3dh.OneTimePreKey;
pub const PreKeyBundle = x3dh.PreKeyBundle;
pub const InitialMessage = x3dh.InitialMessage;
pub const Agreement = x3dh.Agreement;
pub const initiate = x3dh.initiate;
pub const initiateUnverified = x3dh.initiateUnverified;
pub const respond = x3dh.respond;
pub const generateSignedPreKey = x3dh.generateSignedPreKey;
// Comptime profiles: `Protocol(omemo_profile)` is XEP-0384's X3DH (see x3dh.zig, "profiles").
pub const Profile = x3dh.Profile;
pub const SignPreKeyError = x3dh.SignPreKeyError;
pub const IdentityEncoding = x3dh.IdentityEncoding;
pub const RawAgreement = x3dh.RawAgreement;
pub const Protocol = x3dh.Protocol;
pub const default_profile = x3dh.default_profile;
pub const omemo_profile = x3dh.omemo_profile;

// Flat re-exports of the PQXDH surface (Part 3). Deliberately prefixed rather
// than shadowing the X3DH names: the two protocols have DIFFERENT bundles,
// messages and associated data, so keeping both sets visible makes every
// cross-feed a compile error on distinct types.
//
// Both PQXDH types have `toBytes`/`fromBytes`: the X3DH layouts
// extended by the KEM fields, with the same `has_opk` discipline.
pub const PqPreKeyBundle = pqxdh.PreKeyBundle;
pub const PqInitialMessage = pqxdh.InitialMessage;
pub const PqAgreement = pqxdh.Agreement;
pub const KemPreKey = pqxdh.KemPreKey;
pub const pqInitiate = pqxdh.initiate;
pub const pqInitiateUnverified = pqxdh.initiateUnverified;
pub const pqRespond = pqxdh.respond;
pub const generateKemPreKey = pqxdh.generateKemPreKey;

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = x3dh;
    _ = pqxdh;
    _ = @import("initial_message.zig");
    _ = @import("kat_test.zig");
    _ = @import("profile_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("mutation_e2e_test.zig");
    _ = @import("stackprobe_test.zig");
}

test "meta.deps is exactly {xeddsa, chachapoly, entropy, ct25519}" {
    try std.testing.expectEqual(@as(usize, 4), meta.deps.len);
    try std.testing.expectEqualStrings("ct25519", meta.deps[3]);
    try std.testing.expectEqualStrings("xeddsa", meta.deps[0]);
    try std.testing.expectEqualStrings("chachapoly", meta.deps[1]);
    try std.testing.expectEqualStrings("entropy", meta.deps[2]);
}

test "meta.role is .util (no owned transport/socket, unlike a .client/.server module)" {
    try std.testing.expectEqual(.util, meta.role);
}

test "key/shared-secret/associated-data length constants match X25519's 32-byte field" {
    try std.testing.expectEqual(@as(usize, 32), x3dh.key_length);
    try std.testing.expectEqual(@as(usize, 32), x3dh.shared_secret_length);
    try std.testing.expectEqual(@as(usize, 64), x3dh.associated_data_length);
    try std.testing.expectEqual(@as(usize, 64), x3dh.signature_length);
}
