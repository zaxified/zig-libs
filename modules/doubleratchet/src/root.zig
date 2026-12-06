// SPDX-License-Identifier: MIT
//! doubleratchet — the Double Ratchet algorithm
//! (signal.org/docs/specifications/doubleratchet): forward-secret,
//! post-compromise-secure message keys for end-to-end encrypted messengers.
//! A building block; it does not connect to the Signal network.
//!
//! Seeded with a 32-byte shared secret `SK` (the initial root key) and 64 bytes
//! of associated data `AD` — plain bytes, typically the output of a key
//! agreement such as the `x3dh` module's X3DH/PQXDH, but this module imports
//! nothing from it. `State` (`initAlice`/`initBob`/`encrypt`/`decrypt`) holds
//! the DH and symmetric-key ratchets, `max_skip`-bounded out-of-order handling,
//! a transactional fail-closed `decrypt`, and a versioned state codec
//! (`toBytes`/`fromBytes`). `ratchet.zig`'s own doc comment has the
//! instantiation (HKDF-SHA256 `KDF_RK`, HMAC-SHA256 `KDF_CK`,
//! ChaCha20-Poly1305). `State` is `Session(default_suite)`: the engine is
//! generic over a comptime `Suite` (KDF `info`, AEAD or AES-256-CBC +
//! HMAC-SHA256 protection, associated-data length, Signal's skipped-key store
//! or vodozemac's bounded receiver chains), so the Olm and OMEMO profile
//! modules reuse it instead of copying it.
//!
//! Consumer: an end-to-end-encrypted messaging application — after the key
//! agreement, seed a `State` (`initAlice`/`initBob`), then `encrypt`/`decrypt`
//! the message stream. The transport is out of scope — see `README.md`.
//!
//! Provenance: clean-room from the public Double Ratchet specification
//! (signal.org/docs/specifications/doubleratchet — Signal Foundation /
//! Trevor Perrin, Moxie Marlinspike). See `NOTICE`.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Double Ratchet — forward-secret, post-compromise-secure per-message keys for end-to-end encrypted messengers, seeded from any 32-byte shared secret (e.g. X3DH). A building block; no Signal network.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation over caller-supplied keys/bytes — no owned socket/transport
    .concurrency = .reentrant, // no globals; every type here is a plain caller-owned value
    .model_after = "Signal Double Ratchet (signal.org/docs/specifications/doubleratchet); std.crypto.dh.X25519 supplies the DH ratchet, std.crypto.kdf.hkdf.HkdfSha256 supplies KDF_RK, std.crypto.auth.hmac.sha2.HmacSha256 supplies KDF_CK, the chachapoly sibling (byte-exact to std.crypto.aead.chacha_poly.ChaCha20Poly1305) supplies the ratchet AEAD",
    // chachapoly: the ratchet AEAD (byte-exact to std; one audited
    // ChaCha20-Poly1305 across the repo). entropy: the seed behind every
    // ratchet DH key this module mints. aescbc: the AES-256-CBC + PKCS#7 of
    // the CBC-HMAC protection (Olm / OMEMO suites). Everything else is std.
    .deps = .{ "chachapoly", "entropy", "aescbc" },
};

pub const ratchet = @import("ratchet.zig");

// Flat re-exports of the Double Ratchet surface.
pub const State = ratchet.State;
pub const Session = ratchet.Session;
pub const Suite = ratchet.Suite;
pub const Protection = ratchet.Protection;
pub const Receive = ratchet.Receive;
pub const MacInputFn = ratchet.MacInputFn;
pub const default_suite = ratchet.default_suite;
pub const Header = ratchet.Header;
pub const Message = ratchet.Message;
pub const AgreementError = ratchet.AgreementError;
pub const DecryptError = ratchet.DecryptError;

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = ratchet;
    _ = @import("end_to_end_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("suite_test.zig");
}

test "meta.deps is exactly {chachapoly, entropy, aescbc} (the default AEAD, the fail-closed key draw, the CBC protection)" {
    try std.testing.expectEqual(@as(usize, 3), meta.deps.len);
    try std.testing.expectEqualStrings("chachapoly", meta.deps[0]);
    try std.testing.expectEqualStrings("entropy", meta.deps[1]);
    try std.testing.expectEqualStrings("aescbc", meta.deps[2]);
}

test "meta.role is .util (no owned transport/socket, unlike a .client/.server module)" {
    try std.testing.expectEqual(.util, meta.role);
}

test "key/shared-secret/associated-data length constants" {
    try std.testing.expectEqual(@as(usize, 32), ratchet.key_length);
    try std.testing.expectEqual(@as(usize, 32), ratchet.shared_secret_length);
    try std.testing.expectEqual(@as(usize, 64), ratchet.associated_data_length);
}
