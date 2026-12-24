// SPDX-License-Identifier: MIT

//! threshold_ecdsa — CGGMP24 threshold ECDSA over secp256k1 (`t`-of-`n`), byte-exact
//! against the Rust crate `cggmp24` 0.7.0 (LFDT-Lockness/cggmp21, MIT OR Apache-2.0): its
//! `udigest` encoding, `rand_hash` challenge PRG, zero-knowledge proofs, dealer-free key
//! generation, aux-info generation, presigning and signing, checked against the oracle in
//! `tools/cggmp24/` in both directions. Plus key maintenance: share refresh and
//! redistribution to a new committee.
//!
//! * `keygen` — dealer-free threshold key generation (the crate's `keygen`).
//! * `aux_info` — Paillier / ring-Pedersen aux info with Πmod / Πfac / Πprm (the crate's
//!   `aux_info_gen`); `aux_info.Primes` are the slow part (1536-bit safe primes).
//! * `signing` — presigning and signing (`signing.Signer`), the data to sign
//!   (`DataToSign`, `PrehashedDataToSign`, `AnyDataToSign`), `Signature`, `verify`,
//!   `normalizeS`.
//! * `hd` — non-hardened BIP-32 / SLIP-10 derivation of signing keys (the crate's
//!   `hd-wallet` feature).
//! * `protocol` — the key types: `CoreKeyShare`, `AuxInfo`, `Blame`.
//! * `spof` — SINGLE POINT OF FAILURE: trusted dealer (key import) and secret-key
//!   reconstruction (key export).
//! * `sim` — in-process lockstep driver (all parties in one process: tests, examples).
//! * `presignature_store` — presignature persistence and a take-once pool.
//! * `codec` — this module's own strict, versioned binary wire format.
//! * `interop` — the crate's serde JSON (Rust parties, key material moved between the
//!   implementations).
//! * `refresh` — proactive refresh of a key's shares and aux info. `refresh.shares` is the
//!   UPSTREAM WORK-IN-PROGRESS crate `cggmp24-key-refresh` (byte-exact at a pinned commit;
//!   upstream: "Do not use it in production"); `refresh.Party` is OUR OWN COMPOSITION of
//!   it with fresh aux info and a closing confirmation round.
//! * `reshare` — OUR OWN COMPOSITION: redistribution of a key to a new committee
//!   (`(t, n)` → `(t', n')`, same key), `reshare.Party` with fresh aux info and a
//!   confirmation round, over the Feldman layer `reshare.feldman`.
//!
//! Every protocol is caller-driven: one function per round, received messages as slices
//! indexed by party, a failed check returns the abort reason with the blamed parties and
//! is final. The proof modules (`pi_*.zig`) and the encoding / PRG / big-integer layers
//! (`encode.zig`, `hashrng.zig`, `num.zig`, `common.zig`) are internal. See `SPEC.md`.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "CGGMP24 threshold ECDSA over secp256k1 (t-of-n), byte-exact against the Rust crate cggmp24 0.7.0 — dealer-free keygen, aux info, presigning and one-round online signing, HD derivation, share refresh and resharing. **Audit warranted before production use.**",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure protocol logic verified in-process; no OS/network I/O
    .role = .util,
    // Each protocol party is a state machine owned by one caller; nothing is shared
    // between parties or global.
    .concurrency = .single_owner,
    .model_after = "LFDT-Lockness cggmp24 0.7.0 (Rust; CGGMP24, IACR ePrint 2021/060) byte for byte; share refresh after the upstream-WIP cggmp24-key-refresh 0.7.0-alpha.4; resharing after Desmedt-Jajodia (1997) / Wong-Wang-Wing (2002), structured like bnb-chain/tss-lib resharing",
    // `k256`: the secp256k1 point type, for its constant-time `mul`. `montint`: the
    // constant-time Montgomery arithmetic under `num.Int` (Paillier, ring-Pedersen and
    // the proofs' moduli).
    .deps = .{ "jsontext", "k256", "montint" },
};

// ── protocols ──────────────────────────────────────────────────────────────────────────

/// Protocol parameters of the crate's default security level (`SecurityLevel128`) and
/// the size limits every decoder enforces.
pub const params = @import("params.zig");
/// The key types (`CoreKeyShare`, `AuxInfo`, `Blame`, `PaillierSecret`, `PedersenParams`)
/// and the checks they make.
pub const protocol = @import("protocol.zig");
/// Paillier / ring-Pedersen aux-info generation (the crate's `aux_info_gen`).
pub const aux_info = @import("aux_info.zig");
/// Dealer-free threshold key generation (the crate's `keygen`).
pub const keygen = @import("keygen.zig");
/// Presigning and signing (`Signer`), the data to sign and signature verification.
pub const signing = @import("signing.zig");
/// Non-hardened BIP-32 / SLIP-10 derivation (the crate's `hd-wallet` feature).
pub const hd = @import("hd.zig");
/// SINGLE POINT OF FAILURE: trusted dealer (key import) and secret-key reconstruction (key
/// export), the crate's `spof` feature. Read `spof.zig`'s doc before calling anything here.
pub const spof = @import("spof.zig");
/// In-process lockstep driver (all parties in one process; tests, examples), the crate's
/// `round_based::sim` analogue.
pub const sim = @import("sim.zig");
/// Presignature persistence: `dangerousToBytes` / `dangerousFromBytes` (the crate's
/// `dangerous_to_wire` / `dangerous_from_wire`) bound to key, signer, path and key epoch,
/// and a take-once `PresignaturePool` over a caller's `PresignatureStore`.
pub const presignature_store = @import("presig_store.zig");
/// This module's own wire format: strict, versioned binary encodings of every protocol
/// message, the presignature public data and the key material (secrets only through
/// `encodeSecret` / `decodeSecret`), each with a documented maximum length.
pub const codec = @import("codec.zig");
/// The crate's serde JSON, written and read (interoperability with Rust parties and key
/// material moved between the implementations).
pub const interop = @import("interop.zig");

// ── key maintenance ────────────────────────────────────────────────────────────────────

/// Proactive refresh over the same committee. `refresh.Party` (OUR OWN COMPOSITION):
/// `refresh.shares` + `aux_info` with fresh primes + a refusal of reused moduli + a
/// confirmation round (no party erases before all hold their new share) → new
/// `CoreKeyShare` AND `AuxInfo`. `refresh.shares`: threshold share refresh, byte-exact
/// against the UPSTREAM WORK-IN-PROGRESS crate `cggmp24-key-refresh` 0.7.0-alpha.4 at a
/// pinned commit (`refresh.shares.upstream_rev`; upstream says not to use it in production
/// yet). See `refresh.zig`, `share_refresh.zig` and SPEC.md § "Key maintenance".
pub const refresh = @import("refresh.zig");
/// Redistribution of a key to a new committee (OUR OWN COMPOSITION): `reshare.Party`,
/// tss-lib's shape with fresh aux info in the new committee and a confirmation round, over
/// `reshare.feldman` (Desmedt–Jajodia redistribution with Feldman commitments:
/// `feldman.Dealer`, `feldman.Receiver`). See `reshare.zig` and `reshare_feldman.zig`.
pub const reshare = @import("reshare.zig");

// ── the common names, at the root ──────────────────────────────────────────────────────

pub const CoreKeyShare = protocol.CoreKeyShare;
pub const AuxInfo = protocol.AuxInfo;
pub const Blame = protocol.Blame;
/// The big integer of the Paillier / ring-Pedersen parts (`aux_info.Primes`, `AuxInfo`).
pub const Int = @import("num.zig").Int;
pub const DataToSign = signing.DataToSign;
pub const PrehashedDataToSign = signing.PrehashedDataToSign;
pub const AnyDataToSign = signing.AnyDataToSign;
pub const Signature = signing.Signature;
pub const verify = signing.verify;
pub const normalizeS = signing.normalizeS;

// ── dark-tests aggregator (CONVENTIONS §6.3) ─────────────────────────────────────────

test {
    _ = params;
    _ = @import("num.zig");
    _ = @import("encode.zig");
    _ = @import("hashrng.zig");
    _ = @import("common.zig");
    _ = @import("pi_sch.zig");
    _ = @import("pi_elog.zig");
    _ = @import("pi_enc.zig");
    _ = @import("pi_enc_elg.zig");
    _ = @import("pi_aff_g.zig");
    _ = @import("pi_mod.zig");
    _ = @import("pi_fac.zig");
    _ = @import("pi_prm.zig");
    _ = protocol;
    _ = aux_info;
    _ = keygen;
    _ = signing;
    _ = hd;
    _ = spof;
    _ = sim;
    _ = presignature_store;
    _ = codec;
    _ = @import("confirmation.zig");
    _ = interop;
    _ = refresh;
    _ = reshare;
    _ = @import("share_refresh.zig");
    _ = @import("reshare_feldman.zig");
    _ = @import("encoding_test.zig");
    _ = @import("transcript_test.zig");
    _ = @import("protocol_test.zig");
    _ = @import("zig_run_test.zig");
    _ = @import("hd_test.zig");
    _ = @import("data_to_sign_test.zig");
    _ = @import("spof_test.zig");
    _ = @import("primes_stackprobe_test.zig");
    _ = @import("sim_test.zig");
    _ = @import("presig_store_test.zig");
    _ = @import("codec_test.zig");
    _ = @import("interop_test.zig");
    _ = @import("shapes_test.zig");
    _ = @import("share_refresh_test.zig");
    _ = @import("refresh_reshare_test.zig");
    _ = @import("reshare_fuzz_test.zig");
    _ = @import("share_refresh_fuzz_test.zig");
    _ = @import("compose_fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe_protocol_test.zig");
    _ = @import("audit_refresh_test.zig");
    _ = @import("audit_proofs_test.zig");
    _ = @import("audit_proofs2_test.zig");
    _ = @import("audit_proofs3_test.zig");
    _ = @import("audit_protocol_test.zig");
    _ = @import("audit_protocol2_test.zig");
    _ = @import("audit_maintenance_test.zig");
}
