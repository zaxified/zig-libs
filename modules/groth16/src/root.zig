// SPDX-License-Identifier: MIT
//! groth16 — a Groth16 zk-SNARK PROVER over BN254, the counterpart to the
//! sibling `bn254` module's Groth16 VERIFIER (`bn254.groth16Verify`). Given an
//! R1CS circuit, a proving key (CRS), and a satisfying witness, the prover
//! produces the 3-element proof `(πA ∈ G1, πB ∈ G2, πC ∈ G1)` that the
//! `bn254` verifier accepts. Construction: Groth 2016, "On the Size of
//! Pairing-based Non-interactive Arguments".
//!
//! **Status: implemented.** The entire mechanical + math layer AND the
//! prover core (`prover.setup` + `prover.prove`) are implemented and
//! anchored:
//!   - `field`  — `Fr` helpers over `bn254`'s scalar field.
//!   - `poly`   — dense `Fr[x]` arithmetic + division by `Z(x) = x^n − 1`.
//!   - `domain` — radix-2 evaluation domain (`n`-th roots of unity, 2-adicity
//!                28), vanishing polynomial.
//!   - `fft`    — radix-2 NTT / inverse-NTT over `Fr` + FFT polynomial
//!                multiplication (round-trip + `== schoolbook` anchored).
//!   - `msm`    — multi-scalar multiplication in `G1`/`G2` (naive; `== naive`
//!                is the anchor).
//!   - `r1cs`   — rank-1 constraint system + witness satisfaction (the QAP
//!                divisibility oracle).
//!   - `qap`    — R1CS→QAP interpolation + `A·B−C` divisibility by `Z` — which
//!                equals R1CS satisfaction, the self-contained teeth-test.
//!
//! The **prover core** — `prover.setup` (toy trusted setup) and
//! `prover.prove` (proof assembly) — is implemented and always on:
//! `gate.prover_core_implemented` is the constant `true` (kept as a marker,
//! not a switch), `setup`/`prove` never `@panic` and the end-to-end test runs
//! unconditionally. The `bn254` verifier is a complete deterministic anchor
//! for it: any prover error makes `bn254.groth16Verify` reject, so there is
//! no self-consistent-but-wrong failure mode. See `gate.zig`.
//!
//! **The snarkjs ecosystem**: `zkey`, `circom` (`.r1cs`, `.wtns`)
//! and `ptau` read the real files; `zkprove.prove` proves from a `.zkey`
//! (Pippenger MSM, quotient on a coset — the form the key's H section was
//! measured to take); `phase2` is the circuit-specific ceremony — `newZkey`, `contribute`,
//! `verify` — that replaces `setup`'s plaintext toxic waste. snarkjs accepts
//! the proofs, and proves with the keys; see `SPEC.md` § 4 for where
//! compatibility stops.
//!
//! Not here (see `SPEC.md` backlog): threads, a circuit DSL, PLONK/Halo2
//! (scope non-goals), recursion.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Groth16 zk-SNARK **prover** over BN254 — proves from snarkjs `.zkey` + circom `.wtns` (snarkjs accepts the proofs); phase-2 setup, contribution and key verification over a `.ptau`. `setup` is a toy, **insecure** trusted setup for tests.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure computation — no I/O, threads, or libc
    .role = .util,
    .concurrency = .reentrant, // value types + caller-supplied buffers, no shared state
    .model_after = "Groth16 (Groth 2016, 'On the Size of Pairing-based Non-interactive Arguments'); prover follows the paper over BN254 (arkworks-groth16 compared; snarkjs as a black-box oracle), anchored by the sibling bn254 module's verifier",
    .deps = .{ "bn254", "jsontext" }, // Fr / G1 / G2 / pairing / Groth16 verifier; jsontext: the member bound
};

pub const gate = @import("gate.zig");
pub const field = @import("field.zig");
pub const poly = @import("poly.zig");
pub const domain = @import("domain.zig");
pub const fft = @import("fft.zig");
pub const msm = @import("msm.zig");
pub const r1cs = @import("r1cs.zig");
pub const qap = @import("qap.zig");
pub const bn254 = @import("bn254");
const prover = @import("prover.zig");
pub const snarkjs_export = @import("snarkjs_export.zig");
pub const snarkjs_import = @import("snarkjs_import.zig");
pub const snarkjs_bin = @import("snarkjs_bin.zig");
pub const zkey = @import("zkey.zig");
pub const circom = @import("circom.zig");
pub const ptau = @import("ptau.zig");
pub const zkprove = @import("zkprove.zig");
pub const phase2 = @import("phase2.zig");
pub const solidity = @import("solidity.zig");

// Convenience re-exports.
pub const Fr = field.Fr;
pub const Domain = domain.Domain;
pub const System = r1cs.System;
pub const Constraint = r1cs.Constraint;
pub const Term = r1cs.Term;
pub const ProvingKey = prover.ProvingKey;
pub const VerifyingKey = prover.VerifyingKey;
pub const Proof = prover.Proof;
/// Check a proof against its verifying key and public inputs — the property
/// this module's first paragraph names as what a correct proof *is*.
///
/// It lives in `bn254` and consumes exactly the two types re-exported above.
/// It was always reachable as `groth16.bn254.groth16Verify`, since the whole
/// namespace is re-exported; spelling it here is symmetry, not rescue —
/// publishing a proof type without the one function that judges it made a
/// consumer go looking. Found by writing `example/main.zig`.
pub const verify = bn254.groth16Verify;
/// `verify`'s error set. Published here for the same reason `verify` is:
/// a consumer that reaches the function through this root could not name
/// the set it returns without reaching through `groth16.bn254` as well —
/// which is exactly the omission `a2bdcb33` fixed one layer down, in
/// `bn254`'s own root. A re-exported function whose error set is not
/// re-exported with it is only half published.
pub const Groth16Error = bn254.Groth16Error;
pub const ToxicWaste = prover.ToxicWaste;
pub const KeyPair = prover.KeyPair;
pub const Randomizers = prover.Randomizers;
pub const setup = prover.setup;
pub const prove = prover.prove;
pub const freeKeyPair = prover.freeKeyPair;

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
//
// A bare `pub const x = @import("x.zig")` re-export does NOT pull x's tests
// into the test binary — every submodule (and the harness) must be named here.
test {
    _ = gate;
    _ = field;
    _ = poly;
    _ = domain;
    _ = fft;
    _ = msm;
    _ = r1cs;
    _ = qap;
    _ = prover;
    _ = snarkjs_export;
    _ = snarkjs_import;
    _ = snarkjs_bin;
    _ = zkey;
    _ = circom;
    _ = ptau;
    _ = zkprove;
    _ = phase2;
    _ = @import("snarkjs_files_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("harness_test.zig");
    _ = @import("snarkjs_kat_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("audit_test.zig");
    _ = @import("sweep_test.zig");
    _ = @import("solidity.zig");
    _ = @import("bench.zig"); // opt-in via GROTH16_BENCH; SKIPs otherwise
}

test "meta names the Groth16 construction and the bn254 dep" {
    try std.testing.expect(std.mem.find(u8, meta.model_after, "Groth16") != null);
    try std.testing.expectEqualStrings("bn254", meta.deps[0]);
}
