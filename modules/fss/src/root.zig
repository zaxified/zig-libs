// SPDX-License-Identifier: MIT

//! fss — Function Secret Sharing: a 2-party single-point Distributed Point
//! Function (DPF) via the Boyle–Gilboa–Ishai optimized tree construction
//! (ACM CCS 2016). Secret-shares a point function `f_{α,β}(x) = β if x==α
//! else 0` into two compact keys `(k0,k1)` such that
//! `Eval(0,k0,x) + Eval(1,k1,x) == f_{α,β}(x)` in `Z_{2^{8L}}` for all `x`,
//! while each key alone hides `(α,β)`. This is the primitive under private
//! analytics (Prio/Poplar), metadata-private messaging (Riposte), and
//! 2-server PIR.
//!
//! **Status: Phase-1 COMPLETE.** The PRG, output group, key types + codec,
//! full-domain checker, and the entire verification harness are REAL and
//! tested — and the Fable-irreducible core (the correction-word construction
//! `dpf.Dpf(...).genWithSeeds` + its matching traversal `.eval`) is
//! implemented (`gate.core_implemented = true`): full-domain reconstruction
//! and the byte-exact KAT vs the independent reference vectors all execute.
//! See `gate.zig`, `SPEC.md`, and `dpf.zig`'s module doc.
//!
//! ## Entry points
//!   - `Dpf(n, L)` — a DPF over domain `{0,1}^n`, output group `Z_{2^{8L}}`.
//!     `.genWithSeeds(α, β, &s0, &s1, &out)` → `[2]Key` through `out`; `.eval(b, key, x)`;
//!     `.evalFull(b, key, out)` — tree-reuse evaluation of the domain
//!     **prefix** `[0, out.len)` in ~`out.len` PRG calls (vs `eval`'s
//!     `O(n)` each), with `.evalFullWith(...)` the allocation-free streaming
//!     form; `.evalAll(b, key, out)` (naive full-domain loop, kept as the
//!     independent oracle); `.firstMismatch(...)` (verification oracle).
//!   - `Mpf(n, L, k)` — the **multi-point** scheme: shares of a function
//!     non-zero at `k` chosen points. `k` independent `Dpf` instances summed —
//!     no failure probability, no new cryptographic surface, key size linear in
//!     `k`; see `mpf.zig` for the trade-off against the cuckoo/batch-code
//!     constructions and for what would justify revisiting it.
//!     `.genWithSeeds(αs, βs, &s0s, &s1s, &out)`, `.eval` (the summed multi-point
//!     value) and `.evalEach` (the `k` components, unsummed — what a consumer
//!     wanting `k` *separate* results needs), plus the prefix evaluators
//!     `.evalEachFullWith` / `.evalFullWith` / `.evalFull`: ONE interleaved
//!     walk descending all `k` trees together, so a consumer's data is
//!     traversed once and each index costs ~`k` PRG calls instead of `k·n`.
//!   - `DpfWith(P, n, L)` / `MpfWith(P, n, L, k)` — the same with the PRG
//!     chosen explicitly. The PRG is part of the key format (`Key.key_format`);
//!     `Dpf`/`Mpf` mean `prg.default`, which is **fixed-key AES**
//!     (`prg.Aes128Mmo`). `prg.Sha256Prg` stays available and is what the
//!     recorded KAT vectors are stated over — see SPEC.md §"PRG choice".
//!   - `prg` / `group` — the mechanical building blocks (both usable alone).
//!
//!   - `Dcf` (`dcf.zig`) — the Distributed Comparison Function
//!     `β·[x < α]` (BCGIKRS21), the reason the module is `fss` and not `dpf`;
//!     an interval is the difference of two.
//!
//! The 2-server PIR layer is its own module (`pir`).

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Function Secret Sharing — 2-party single-point Distributed Point Function (BGI16), plus multi-point FSS; the primitive under `pir` and private analytics.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure computation — no threads / OS / libc
    .role = .util,
    .concurrency = .reentrant, // no shared state; caller supplies all inputs
    .model_after = "Boyle-Gilboa-Ishai DPF (Function Secret Sharing: Improvements and Extensions, CCS 2016)",
    .deps = .{}, // std-only (std.crypto: fixed-key AES-128, and SHA-256)
};

pub const gate = @import("gate.zig");
pub const prg = @import("prg.zig");
pub const group = @import("group.zig");

const dpf = @import("dpf.zig");
/// `Dpf(n, L)` — a 2-party single-point DPF over `{0,1}^n` with output group
/// `Z_{2^{8L}}`, on the default PRG (`prg.default` = fixed-key AES).
/// See `dpf.zig`.
pub const Dpf = dpf.Dpf;
/// `DpfWith(P, n, L)` — the same, with the PRG chosen explicitly. The PRG is
/// part of the key format; see `Key.key_format`.
pub const DpfWith = dpf.DpfWith;
pub const DpfGroup = dpf.DpfGroup;
pub const DpfGroupWith = dpf.DpfGroupWith;
/// The one way `Key.fromBytesTagged` can fail (`error.UnsupportedKeyFormat`).
pub const KeyFormatError = dpf.KeyFormatError;

const mpf = @import("mpf.zig");
/// `Mpf(n, L, k)` — a 2-party `k`-point FSS scheme over `{0,1}^n`, built as
/// `k` independent `Dpf` instances summed in the output group. See `mpf.zig`.
pub const Mpf = mpf.Mpf;
/// `MpfWith(P, n, L, k)` — the same, with the PRG chosen explicitly.
pub const MpfWith = mpf.MpfWith;
/// The one way `genWithSeeds` can fail (`error.SeedReuse`), every construction.
pub const GenError = mpf.GenError;
/// What the evaluators refuse (`error.IndexOutOfDomain`, `error.LengthMismatch`).
pub const DomainError = dpf.DomainError;

const dcf = @import("dcf.zig");
pub const Dcf = dcf.Dcf;
pub const DcfWith = dcf.DcfWith;

const idpf = @import("idpf.zig");
pub const Idpf = idpf.Idpf;
pub const IdpfWith = idpf.IdpfWith;

pub const kat_vectors = @import("kat_vectors.zig");

// Pull every submodule's tests into the test binary (CONVENTIONS.md §6
// dark-tests rule: a bare re-export does NOT pull a file's tests in).
test {
    std.testing.refAllDecls(@This());
    _ = prg;
    _ = group;
    _ = dpf;
    _ = mpf;
    _ = dcf;
    _ = idpf;
    _ = kat_vectors;
    _ = @import("kat_test.zig");
    _ = @import("mpf_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("wide.zig");
    _ = @import("bench.zig");
    _ = @import("stackprobe_test.zig");
}

test "meta.model_after names the BGI DPF construction" {
    try std.testing.expect(std.mem.find(u8, meta.model_after, "DPF") != null);
    try std.testing.expect(std.mem.find(u8, meta.model_after, "Boyle") != null);
}
