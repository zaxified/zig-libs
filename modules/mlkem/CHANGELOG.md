# `mlkem` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-02** — **Smaller and faster on targets without vector registers** (MIPS, plain RISC-V or ARM, wasm without
  simd128; results unchanged): the 16-lane code was expanded there into about half a megabyte of scalar
  instructions. Such a build now takes plain loops (`src/scalar.zig`) and std's Keccak. Together with the same change
  in `chachapoly`, a program for MIPS32 (big-endian, ReleaseSmall) that enrols over `hpke` with X-Wing grew by 30 KB
  instead of 906 KB. X-Wing in the same mode, emulated: key generation 1.8 ms (was 2.4), decapsulation 2.9 ms (was
  4.6). Targets with vectors: the same machine code as before (x86-64 compared).
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep: a `testkit.stackprobe` probe of the public secret entry points no probe called — the `io` forms (`encapsInto`, `tryEncapsInto`, `generateInto`, `tryGenerateInto` with and without the pairwise check), `pairwiseConsistencyCheck` and the by-value forms (`src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-23** — **BEHAVIOURAL, not breaking:** every secret entry point (keygen, encaps, decaps, `SecretKey.fromBytes`) zeroes the stack its body used (12–28 KiB per set, `src/burn.zig`); the module had no dead-stack hardening. Added: `PublicKey.encapsInto`, `tryEncapsInto`, `encapsDeterministicInto`, `SecretKey.decapsInto`, `SecretKey.fromBytesInto`, which write the secret result to caller memory (the by-value forms keep a copy in their own frame; the new probe `src/stackprobe_test.zig` found it). No measurable cost in `bench-mlkem`. ctgrind counts unchanged, digests re-taken.
- **2026-11-10** — **NO CONSUMER-VISIBLE CHANGE** (Zig 0.17.1 migration): `Poly.v` loses its explicit `align(32)`, the workaround for Zig 0.17.0 dropping the error of an error union whose payload held a 32-byte vector on aarch64 (ziglang/zig#37110, fixed in 0.17.1; `build.zig` now refuses older compilers). The bad-key `SecretKey.fromBytes` tests stay as its regression guard; the CI arm64 lane runs them.
- **2026-11-01** — Fix: on aarch64 `SecretKey.fromBytes` accepted every
  decapsulation key that fails the FIPS 203 §7.3 checks — the caller of an
  error union whose payload holds a 32-byte vector and whose size is not a
  multiple of 32 read the payload instead of the error (Zig 0.17.0 aarch64
  layout disagreement, Zig aligns the vector to 16, LLVM to 32). `Poly`'s
  vectors are now explicitly `align(32)`; arm64 tests green (full CI
  41308222960 had 4 failures there).
- **2026-11-01** — New module: ML-KEM-512/768/1024 (FIPS 203) in
  `std.crypto.kem.ml_kem`'s API shape — 16-lane `i16` NTT with a deinterleaved
  NTT-domain layout, 4-way Keccak for the matrix and noise samplers, branch-free
  rejection sampling. FIPS 203 §7.2/§7.3 key checks, seed-form private key
  (`seedBytes`), `tryGenerate` / `tryEncaps` (entropy failure as an error) and an
  optional FIPS 140-3 pairwise consistency test. 0.48–0.76× aws-lc-rs 1.18.0 and
  0.18–0.29× OpenSSL 3.5.5 on keygen/encaps/decaps (`zig build bench-mlkem`);
  anchored on NIST ACVP-Server, Wycheproof and CCTV vectors and a live OpenSSL
  oracle (`zig build interop-mlkem`); fuzz harness and ctgrind harness.
