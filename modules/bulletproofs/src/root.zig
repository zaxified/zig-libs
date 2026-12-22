// SPDX-License-Identifier: MIT

//! bulletproofs — Bulletproofs zero-knowledge range proofs (Bünz, Bootle,
//! Boneh, Poelstra, Wuille, Maxwell, "Bulletproofs: Short Proofs for
//! Confidential Transactions and More", IEEE S&P 2018) over Ristretto255
//! (`std.crypto.ecc.Ristretto255`): prove a Pedersen-committed value `v`
//! lies in `[0, 2^n)` (`n` typically 64) without revealing `v`, in a proof
//! whose size is LOGARITHMIC in `n` (`~2*log2(n) + 9` group
//! elements/scalars, vs. a naive bit-commitment proof's linear size) —
//! the construction behind Confidential Transactions, Monero-style range
//! proofs, and many zk-rollup circuits.
//!
//! **Status: COMPLETE.** The generators, Pedersen commitment, Fiat-Shamir
//! transcript, proof structs + byte codecs, and the mechanical
//! scalar/vector/multi-scalar-mult helpers are all REAL and tested below.
//! The two genuinely irreducible ZK cores — the Inner-Product Argument
//! (`ipa.zig`'s `proveIpa`/`verifyIpa`) and the range-proof polynomial
//! construction/reduction (`rangeproof.zig`'s `prove`/`verify`) — are
//! implemented (Fable core pass) and exercised by the full
//! property/soundness KAT harness (`gate.core_implemented` is now `true`,
//! so completeness + tamper/cross-commitment/mismatch rejection all run
//! for real). See `gate.zig`.
//!
//! ## Why the IPA is the Fable-hard core
//!
//! Everything else in this module is either (a) ordinary hashing/EC
//! arithmetic with no cryptographic JUDGMENT (`generators.zig`'s NUMS
//! derivation, `transcript.zig`'s Merlin transcript, `scalarvec.zig`'s
//! inner-product/Hadamard/multi-scalar-mult helpers), or (b) mechanical
//! struct/codec plumbing (`InnerProductProof`/`RangeProof`'s byte
//! encodings). The Inner-Product Argument (`ipa.zig`) is neither: it is a
//! genuine `log2(n)`-round RECURSIVE zero-knowledge protocol whose
//! soundness rests on a special-soundness/rewinding argument over the
//! discrete-log relation problem (Bulletproofs §3 Theorem 1) — getting
//! the per-round fold direction, the challenge-before-fold ordering, and
//! the final multi-exponentiation check exactly right is design work, not
//! transcription. The range-proof's own polynomial construction
//! (`rangeproof.zig`) is the second Fable-hard piece: choosing `l(x)`/
//! `r(x)` so that their inner product simultaneously encodes "`v` is
//! 0/1-decomposable" AND "the decomposition equals `v`" is the paper's
//! own central insight (§4.1), not boilerplate.
//!
//! ## Wire compatibility — dalek-cryptography/bulletproofs 4.0
//!
//! The transcript is Merlin (`transcript.zig`), the generators and the byte
//! layout are dalek's (`generators.zig`, `RangeProof.toBytesAlloc`), so a
//! proof crosses between this module and dalek in both directions when
//! both start the transcript with the same label and `n` is 8/16/32/64.
//! `interop_test.zig` asserts it against vectors the Rust crates produced.
//! Until 2026-09-30 the transcript was a module-defined SHA-512 chain and
//! nothing interoperated.
//!
//! ## Caveats
//!
//! - **Proving takes an `std.Io` for its blinding randomness.**
//!   `rangeproof.prove`/`proveMultiple` draw `alpha`/`rho`/`s_L`/`s_R`/
//!   `tau1`/`tau2` from `io.randomSecure` — the OS, every call, no fallback;
//!   a failure is `error.EntropyUnavailable`, never a weaker source (a
//!   predictable-blinding range proof leaks the witness). Until 2026-10-02
//!   this was a direct `getrandom(2)` and a compile error on every
//!   non-Linux target.
//! - **Proving is constant-time; verifying is deliberately not.** Every
//!   scalar multiplication on a SECRET scalar (the bit-vectors
//!   `a_L`/`a_R`/`s_L`/`s_R`, the blindings `alpha`/`rho`/`tau1`/`tau2`/
//!   `gamma`, the committed value `v`, the IPA fold challenges) goes
//!   through `scalarvec.mulCt` (the sibling `ct25519` module) — std's
//!   constant-time 4-bit-window ladder with the trailing `rejectIdentity`
//!   removed, so a zero scalar takes
//!   exactly the same path and the same time as any other. Earlier
//!   revisions used `Ristretto255.mul` with `catch continue`/`catch
//!   identity`, which skipped work for a zero scalar and so leaked whether
//!   a witness/blinding scalar was zero (audit finding F2); that shape is
//!   gone. The VERIFIER's multi-scalar multiplications
//!   (`scalarvec.multiScalarMulVartime`) are variable-time on purpose —
//!   they consume only PUBLIC data (the proof, the statement, and the
//!   Fiat-Shamir challenges replayed from them).
//!
//! ## Layout
//!
//! - `generators.zig` — REAL. Deterministic NUMS generator derivation.
//! - `transcript.zig` — REAL. Merlin v1.0 Fiat-Shamir transcript.
//! - `scalarvec.zig` — REAL. Scalar/vector arithmetic + multi-scalar-mult.
//! - `ipa.zig` — **FABLE CORE (implemented)**: `proveIpa`/`verifyIpa`.
//!   `InnerProductProof`'s struct + codec are REAL.
//! - `rangeproof.zig` — **FABLE CORE (implemented)**: `prove`/`verify`. `commit`,
//!   `deltaYZ`, and `RangeProof`'s struct + codec are REAL.
//! - `gate.zig` — the single switch gating core-dependent tests.
//! - `kat_test.zig` — the property/soundness KAT harness.
//! - `interop_test.zig` — the dalek/merlin anchor (vectors in
//!   `interop_vectors.zig`, generated by `tools/dalek/`).
//!
//! Provenance: see `NOTICE`.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Bulletproofs — zero-knowledge range proofs over Ristretto255, proving a Pedersen-committed value is in range with logarithmic proof size.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure computation; prove()'s blinding comes from the caller's std.Io (randomSecure)
    .role = .util, // pure computation — no I/O, no wire framing of its own
    .concurrency = .reentrant, // no globals; all types are plain values
    .model_after = "Bünz/Bootle/Boneh/Poelstra/Wuille/Maxwell, \"Bulletproofs: Short Proofs for Confidential Transactions and More\", IEEE S&P 2018 (eprint 2017/1066), §3 (Inner-Product Argument) + §4.1/§4.2 (range proof) + §4.3 (aggregated range proofs); wire-compatible with dalek-cryptography/bulletproofs 4.0 (Rust): Merlin transcript, dalek generators and byte layout (see NOTICE, interop_test.zig); std.crypto.ecc.Ristretto255 supplies the group",
    .deps = .{"ct25519"}, // the constant-time secret-scalar ladder behind scalarvec.mulCt
};

pub const gate = @import("gate.zig");

const generators_mod = @import("generators.zig");
pub const Generators = generators_mod.Generators;

const transcript_mod = @import("transcript.zig");
pub const Transcript = transcript_mod.Transcript;

pub const scalarvec = @import("scalarvec.zig");

const ipa_mod = @import("ipa.zig");
pub const InnerProductProof = ipa_mod.InnerProductProof;
pub const IpaError = ipa_mod.IpaError;
/// FABLE CORE (implemented) — see `ipa.zig`.
pub const proveIpa = ipa_mod.proveIpa;
/// FABLE CORE (implemented) — see `ipa.zig`.
pub const verifyIpa = ipa_mod.verifyIpa;
/// The label to start a fresh `Transcript` with for a standalone IPA
/// (`ipa.zig`'s `transcript_domain`).
pub const ipa_domain = ipa_mod.transcript_domain;

const rangeproof_mod = @import("rangeproof.zig");
pub const RangeProof = rangeproof_mod.RangeProof;
pub const ProveError = rangeproof_mod.ProveError;
/// REAL — Pedersen value commitment.
pub const commit = rangeproof_mod.commit;
/// REAL — the verifier's `delta(y,z)` scalar term.
pub const deltaYZ = rangeproof_mod.deltaYZ;
/// FABLE CORE (implemented) — see `rangeproof.zig`.
pub const prove = rangeproof_mod.prove;
/// FABLE CORE (implemented) — see `rangeproof.zig`.
pub const verify = rangeproof_mod.verify;
/// Aggregated proofs (paper §4.3): `m` values, a power of two, in one
/// proof over `Generators.initParties(n, >= m)`.
pub const proveMultiple = rangeproof_mod.proveMultiple;
pub const verifyMultiple = rangeproof_mod.verifyMultiple;
/// Multi-party aggregation (dalek's dealer/party protocol, `mpc.zig`).
pub const mpc = @import("mpc.zig");
/// Several independent proofs (mixed `m`) in one vartime MSM, random
/// weights from the caller's `std.Io` — see `rangeproof.verifyBatch`.
pub const verifyBatch = rangeproof_mod.verifyBatch;
pub const BatchEntry = rangeproof_mod.BatchEntry;
pub const VerifyBatchError = rangeproof_mod.VerifyBatchError;
pub const ProveMultipleError = rangeproof_mod.ProveMultipleError;
/// The aggregated `delta(y,z)`; `m = 1` is `deltaYZ`.
pub const deltaYZMultiple = rangeproof_mod.deltaYZMultiple;
/// The label to start a fresh `Transcript` with for `prove`/`verify`
/// (`rangeproof.zig`'s `transcript_domain`).
pub const rangeproof_domain = rangeproof_mod.transcript_domain;

/// Re-exported: the std group this module builds on.
pub const Ristretto255 = std.crypto.ecc.Ristretto255;

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────────
//
// refAllDecls walks every pub declaration reachable from this file
// (including the sub-module re-exports above), which is what pulls
// generators.zig/transcript.zig/scalarvec.zig/ipa.zig/rangeproof.zig/
// gate.zig's own `test` blocks into `zig build test-bulletproofs` — a bare
// `pub const x = @import("x.zig")` alone does NOT do this. The `*_test.zig`
// files are imported explicitly below since nothing else references them.

const kat_test = @import("kat_test.zig");
const aggregate_test = @import("aggregate_test.zig");
const batch_test = @import("batch_test.zig");
const interop_test = @import("interop_test.zig");
const stackprobe_test = @import("stackprobe_test.zig");
const verify_b8_diff_test = @import("verify_b8_diff_test.zig");

test {
    std.testing.refAllDecls(@This());
    _ = kat_test;
    _ = aggregate_test;
    _ = batch_test;
    _ = interop_test;
    _ = stackprobe_test;
    _ = @import("stackprobe2_test.zig");
    _ = @import("mpc_mutation_test.zig");
    _ = @import("sweep_test.zig");
    _ = verify_b8_diff_test;
    _ = @import("fuzz_test.zig");
}

test "meta.model_after names Bulletproofs + Ristretto255" {
    try std.testing.expect(std.mem.find(u8, meta.model_after, "Bulletproofs") != null);
    try std.testing.expect(std.mem.find(u8, meta.model_after, "Ristretto255") != null);
}

test "meta.deps is exactly ct25519 (the constant-time secret-scalar ladder)" {
    // The module is otherwise std-only. `ct25519` is the ONE sibling, and it
    // exists because std's `Ristretto255.mul` ends in a branch on a
    // scalar-derived value (finding F2); `voprf`/`opaque`/`signal` had the
    // same leak, so the fixed ladder has one home rather than four copies.
    try std.testing.expectEqual(@as(usize, 1), meta.deps.len);
    try std.testing.expectEqualStrings("ct25519", meta.deps[0]);
}

test "gate is flipped: both ZK cores are implemented" {
    try std.testing.expect(gate.core_implemented);
}
