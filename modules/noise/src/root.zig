// SPDX-License-Identifier: MIT
//! noise — the generic Noise Protocol Framework (https://noiseprotocol.org,
//! spec revision 34): handshake patterns as data (`patterns.zig`) plus a
//! comptime-parameterized DH/cipher/hash `Suite` (`state.zig`), reusable
//! for any Noise-based protocol.
//!
//! This is deliberately distinct from — and has ZERO dependency on — the
//! `wireguard` module's `noise.zig`/`handshake.zig`, which hard-wire
//! WireGuard's fixed `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` instantiation
//! (a specialized, already-implemented KDF/handshake for one protocol).
//! This module is the general framework: any pattern, any of the spec's
//! named DH/AEAD/hash choices.
//!
//! **Status: implemented.** The `CipherState`/`SymmetricState`/`HandshakeState`
//! methods (spec §5) are wired up over the comptime-parameterized `Suite`: DH
//! exchange, AEAD seal/open, and the HKDF/HMAC ratchet all run. The
//! handshake-pattern *data* is the whole rev-34 catalog (one-way, fundamental
//! and deferred patterns, spec §7), with PSK modifiers (§9) and protocol-name
//! parsing (§8); `HandshakeState.init` validates a pattern against the keys a
//! party holds (§7.3). 87 cacophony vectors run byte-exact. The Noise HFS
//! extension (hybrid forward secrecy, `noise_hfs` rev 1) adds the `hfs`
//! modifier and `HybridSuite` with ML-KEM; the libp2p PQ Noise vectors run
//! byte-exact. See `SPEC.md`.
//!
//! Provenance: clean-room from the Noise Protocol Framework spec rev 34
//! (noiseprotocol.org) — a public spec, not copyrightable expression, so no
//! NOTICE entry would be strictly required for the spec citation alone;
//! however this module also names design references (API/behavior SHAPE
//! only, no source copied): cacophony (Haskell, BSD-2-Clause), noise-c
//! (github.com/rweather/noise-c, BSD-2-Clause), snow (Rust, Apache-2.0 OR
//! MIT). See `../../../NOTICE` and `README.md`'s "Provenance" section.

const std = @import("std");
const chachapoly = @import("chachapoly");
const mlkem = @import("mlkem");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Generic Noise Protocol Framework (spec rev 34) — all 38 one-way/fundamental/deferred patterns, PSK modifiers, Noise HFS hybrid (ML-KEM) handshakes, protocol-name parsing, checked init, pluggable DH/AEAD/hash suite; cacophony and libp2p PQ vectors byte-exact.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "Noise Protocol Framework rev 34 (noiseprotocol.org); design ref cacophony/noise-c/snow - shape only, no source copied",
    // The spec §4.2 `ChaChaPoly` cipher comes from the `chachapoly` sibling
    // (SIMD ChaCha20-Poly1305, byte-exact to std) rather than std, so the
    // AEAD is not the bottleneck for a `CipherState` carrying bulk transport
    // records. `Suite` stays generic — std's AEAD is still bindable, and the
    // official noise-c vectors are run under BOTH (see state.zig).
    // aesgcm: the spec §4.2 `AESGCM` cipher (std's is 2.6x slower on Zig 0.17,
    // #36256); std's `Aes256Gcm` is still accepted by `Suite`.
    // mlkem: the KEM of the hybrid (Noise HFS) suites, `HybridSuite`.
    .deps = .{ "chachapoly", "aesgcm", "mlkem" },
};

pub const token = @import("token.zig");
pub const Token = token.Token;

pub const patterns = @import("patterns.zig");
pub const HandshakePattern = patterns.HandshakePattern;
/// `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` → pattern + algorithm names.
pub const parseProtocolName = patterns.parseProtocolName;
pub const ProtocolName = patterns.ProtocolName;
/// Backing store for a pattern resolved at run time.
pub const PatternStorage = patterns.Storage;
/// A catalog pattern with PSK modifiers, at comptime: `withPsk(patterns.XX, &.{3})`.
pub const withPsk = patterns.withPsk;
/// A catalog pattern with the Noise HFS `hfs` modifier, at comptime:
/// `withHfs(patterns.XX)` is `XXhfs` (`-> e, e1` `<- e, ee, ekem1, s, es` `-> s, se`).
pub const withHfs = patterns.withHfs;

pub const state = @import("state.zig");
pub const Suite = state.Suite;
/// A Noise HFS (hybrid forward secrecy) suite: `Suite` plus a KEM.
pub const HybridSuite = state.HybridSuite;
/// The `mlkem` module's ML-KEM types, for binding a `HybridSuite`.
pub const MLKem512 = mlkem.MLKem512;
pub const MLKem768 = mlkem.MLKem768;
pub const MLKem1024 = mlkem.MLKem1024;

// ── convenience suite alias ──────────────────────────────────────────────
//
// The three primitive families a Noise suite binds (spec §4): DH, Cipher
// (AEAD), Hash. Only `Noise_*_25519_ChaChaPoly_SHA256` is instantiated as a
// top-level convenience alias here; the other spec-named combinations are
// reserved (all reachable via `Suite(...)` directly) for whichever
// crypto-implementation pass needs them:
//
//   pub const Aes256GcmSuite = Suite(std.crypto.dh.X25519, aesgcm.Aes256Gcm, std.crypto.hash.sha2.Sha256);
//   pub const Sha512Suite    = Suite(std.crypto.dh.X25519, ChaCha20Poly1305, std.crypto.hash.sha2.Sha512);
//   pub const Blake2sSuite   = Suite(std.crypto.dh.X25519, ChaCha20Poly1305, std.crypto.hash.blake2.Blake2s256);
//   pub const Blake2bSuite   = Suite(std.crypto.dh.X25519, ChaCha20Poly1305, std.crypto.hash.blake2.Blake2b512);

/// The spec §4.2 `ChaChaPoly` cipher this module DEFAULTS to: the SIMD
/// `chachapoly` sibling, byte-exact to `std.crypto.aead.chacha_poly.
/// ChaCha20Poly1305` (that module's differential anchors it over every
/// block-boundary edge length; `state.zig` re-proves it on the official
/// noise-c vectors). Re-exported so downstream Noise-based protocols
/// (`bolt8`, `tenantkex`) can bind the same AEAD without taking their own
/// `chachapoly` dependency.
///
/// `Suite` is and stays generic over the AEAD — std's type remains bindable
/// (`cipherName` maps both to the same spec §8 `ChaChaPoly` fragment, so the
/// choice cannot reach the wire), which is what keeps std usable as a
/// differential oracle.
pub const ChaCha20Poly1305 = chachapoly.ChaCha20Poly1305;

/// `Noise_*_25519_ChaChaPoly_SHA256` primitive family — the default suite.
pub const DefaultSuite = Suite(
    std.crypto.dh.X25519,
    ChaCha20Poly1305,
    std.crypto.hash.sha2.Sha256,
);

/// `Noise_*hfs_25519+MLKEM768_ChaChaPoly_SHA256`: the default suite plus
/// ML-KEM-768 for the `hfs` patterns (the libp2p PQ Noise handshake is
/// `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` on this suite).
pub const DefaultHfsSuite = HybridSuite(
    std.crypto.dh.X25519,
    mlkem.MLKem768,
    ChaCha20Poly1305,
    std.crypto.hash.sha2.Sha256,
);

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull `x`'s
// tests into the test binary on its own — every submodule must be named
// here too.
test {
    _ = token;
    _ = patterns;
    _ = state;
    _ = @import("vectors_test.zig");
    _ = @import("edges_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("hfs_test.zig");
}

test "meta.deps is exactly {chachapoly, aesgcm, mlkem} (the AEADs and the HFS KEM; NOT wireguard)" {
    // The point of the assertion has always been that `noise` does not depend
    // on `wireguard` (they are the framework and one hard-wired instantiation
    // of it, not layers). The permitted edges are primitives: the spec §4.2
    // AEADs and the Noise HFS KEM.
    try std.testing.expectEqual(@as(usize, 3), meta.deps.len);
    try std.testing.expectEqualStrings("chachapoly", meta.deps[0]);
    try std.testing.expectEqualStrings("aesgcm", meta.deps[1]);
    try std.testing.expectEqualStrings("mlkem", meta.deps[2]);
}

test "DefaultSuite binds the chachapoly sibling, and the spec §8 name is unchanged by that" {
    // Both implementations must produce the SAME protocol name — the name is
    // hashed into the initial chaining key, so a fork here is a wire-format
    // change masquerading as an implementation detail.
    try std.testing.expectEqual(chachapoly.ChaCha20Poly1305, DefaultSuite.AeadCipher);
    const StdSuite = Suite(
        std.crypto.dh.X25519,
        std.crypto.aead.chacha_poly.ChaCha20Poly1305,
        std.crypto.hash.sha2.Sha256,
    );
    var ours: DefaultSuite.HandshakeState = .{};
    var theirs: StdSuite.HandshakeState = .{};
    ours.initialize(patterns.NN, true, "", &.{});
    theirs.initialize(patterns.NN, true, "", &.{});
    try std.testing.expectEqualSlices(
        u8,
        &theirs.symmetric_state.getHandshakeHash(),
        &ours.symmetric_state.getHandshakeHash(),
    );
}

test "the swap is inert: chachapoly and std AEAD constants are identical" {
    const Std = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
    const Ours = chachapoly.ChaCha20Poly1305;
    try std.testing.expectEqual(Std.key_length, Ours.key_length);
    try std.testing.expectEqual(Std.nonce_length, Ours.nonce_length);
    try std.testing.expectEqual(Std.tag_length, Ours.tag_length);
}

test "DefaultSuite: DHLEN/HASHLEN match X25519 + SHA256" {
    try std.testing.expectEqual(@as(usize, 32), DefaultSuite.DHLEN);
    try std.testing.expectEqual(@as(usize, 32), DefaultSuite.HASHLEN);
}

test "patterns: XX has 3 messages; IK/NK have a responder pre-message; NN has none" {
    try std.testing.expectEqual(@as(usize, 3), patterns.XX.message_patterns.len);
    try std.testing.expectEqualSlices(Token, &.{.s}, patterns.IK.pre_message_responder);
    try std.testing.expectEqualSlices(Token, &.{.s}, patterns.NK.pre_message_responder);
    try std.testing.expectEqual(@as(usize, 0), patterns.NN.pre_message_responder.len);
}
