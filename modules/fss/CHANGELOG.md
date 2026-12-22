# fss — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **BREAKING:** `genWithSeeds` of `Dpf`, `DpfGroup`, `Dcf` and
  `Idpf` returns `GenError!void` and refuses `s0 == s1` (`error.SeedReuse`):
  with equal seeds each key spelled out the whole secret index in its
  correction words. Callers add `try`. Keys from distinct seeds are unchanged.
- **2026-12-22** — **BREAKING, SECURITY:** A holder that passed a peer's level to `Idpf.evalPrefix` could be
  made to return a share that depends on memory outside the key. Affected: tags 2026-11-25 to 2026-12-19.
  `evalAll`, `evalFull`, `evalFullWith`,
  `evalRangeWith`, `evalEachFullWith`, `Idpf.evalPrefix` and `firstMismatch`
  return `DomainError` (new: `error.IndexOutOfDomain`, `error.LengthMismatch`)
  where they asserted. Callers add `try`. In ReleaseFast the asserts were not
  checked: a short `evalAll` buffer was written past its end, and a `level`
  given to `evalPrefix` outside `1..n` read memory outside the key.

- **2026-12-05** — **Faster (no API change):** wide (`u128`/`u256`) integer loads/stores in `prg.convert`, `group.toBytes`/`fromBytes` and the key codecs go through `src/wide.zig` (`*align(1)` + `littleToNative`) instead of `std.mem.readInt`/`writeInt`, which Zig 0.17 lowers per byte (ziglang/zig #36256). `evalFull` 1.5-2.1x faster at 16/32-byte elements (see SPEC § Performance note). Bytes identical; new self-test against `std.mem` for every width.

- **2026-12-05** — **Added** (`group.zig`): `group.Tuple(.{G0, G1, ...})` heterogeneous tuple output group, `group.ZModWide(N)` for `2 <= N <= 2^128` (u128 elements), and `group.Vector(L, k)` now accepts `L*k > 32` (one PRG `convert` per 32-byte chunk, seeds chained through `expand(..).s_l`; `L*k <= 32` unchanged byte for byte). Tests: group laws, `fromPrg` against the chained converts / `% N`, and `DpfGroupWith` reconstruction over the new groups under both PRGs.

- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (constant-time hygiene):** `dcf.zig` and `idpf.zig` use `dpf.xorMasked` (now file-pub, mask through the `blackBox` barrier) instead of their own `xorMasked` copies that used `secretMask`; one laundered helper for the seed XOR-select. Same outputs. ctgrind covers only `dpf` gen/eval (rows `fss/gen`, `fss/eval`), so `dcf`/`idpf` stay outside the harness and no row was added (the harness has no dcf/idpf entry point to extend by one line).
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (constant-time hardening):** `dcf.zig` and `idpf.zig` use `dpf.selectSeed` / `dpf.selectBit` instead of their own copies, and the seed select's mask now goes through `secretMask`'s barrier in `dpf.zig` too (it was a bare `0 -% cond`, unlike `dcf`/`idpf`). Same outputs; a select test in `dpf.zig`; ctgrind `fss` re-run.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests and the first stack probe of `Dcf` from the 2026-11-25 delta mutation run.
- **2026-11-21** — Added: `group.Vector(L, k)`, a homogeneous vector of `k` `Z_{2^{8L}}` components as a DPF output group (`DpfGroup`).
- **2026-11-21** — Added: the incremental DPF `Idpf`/`IdpfWith` (`idpf.zig`, Boneh et al. S&P 2021 §4): one key pair, an output correction word per level, `evalPrefix` at any prefix length; its last level is `Dpf` share for share.
- **2026-11-21** — Added: output groups other than `Z_{2^{8L}}` — `DpfGroup`/`DpfGroupWith` over `group.Xor(L)` (XOR shares) and `group.ZMod(N)` (`N ≤ 2^64`, constant-time reduction of the PRG output); `group.Z2k` gains `Elem` and `fromPrg`. `DpfWith(P, n, L)` is now `DpfGroupWith(P, n, group.Z2k(L))`, byte-identical keys and outputs.
- **2026-11-21** — Added: the distributed comparison function `Dcf`/`DcfWith` (`dcf.zig`, BCGIKRS21 Fig. 1): shares of `β·[x < α]`, `genWithSeeds`/`eval`/`evalAll`, a key codec; intervals as the difference of two.
- **2026-11-18** — **API change (security triage):** `Dpf.genWithSeeds` and `Mpf.genWithSeeds` take `alpha`/`beta` (`alphas`/`betas`) by `*const` instead of by value, so no copy of the secret point sits in the entry frame above the burn. Callers pass `&alpha, &beta`; a caller's own temporaries are its to wipe. Delta mutation of the new dereferences: 4 mutants, 4 killed (card cumulative 43/44, 1 eq). ctgrind source digests of the fss `gen`/`eval` rows re-pinned (counts unchanged).
- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE (constant-time fix):** under Zig 0.17.0 `eval`'s leaf compiled `key.cw_final & (0 -% t)` to a jump on the secret final control bit `t` (ctgrind `fss/eval` 0 -> 1). Every secret-bit mask over an `Elem` (eval/evalFull leaf, Gen's `cw_final` negation, `Mpf` leaf and seed-CW masks) now goes through `secretMask`, an asm-laundered word mask; `fss/eval` back to 0.
- **2026-10-18** — Ported to Zig 0.17.0: `std.meta.Int` -> `@Int`; `Fn.params` -> `param_types` (test).

- **2026-10-09** — **BREAKING:** dead-stack burns (`CONVENTIONS.md` §2.1.1).
  Every key, seed and evaluation entry point now takes secrets by pointer and
  runs under a burn: `Dpf`/`Mpf` `genWithSeeds(…, s0: *const Seed, s1: *const
  Seed, out: *[2]Key)` (keys written through `out`, no longer returned; `Mpf`
  takes `*const [k]Seed`), `eval`, `evalEach`, `evalAll`, `evalFull`,
  `evalFullWith`, `evalRangeWith`, `evalEachFullWith` (`key: *const Key`),
  `Key.toBytes`/`toBytesTagged`/`serializeCw` (`self: *const Key`),
  `Key.fromBytes(out: *Key, buf)` and `fromBytesTagged(out: *Key, buf)
  KeyFormatError!void` (written through `out`, no longer returned). The
  `prg` `expand`/`convert` primitives keep their by-value shape (per-node hot
  calls under the walk's burn; `secret-api-ok`). New `src/burn.zig` and
  `stackprobe_test.zig` (`testkit.stackprobe`).

- **2026-10-06** — Mutation run: 39 of 40 killed, 1 equivalent; 2 tests
  added (`Aes128Mmo.convert` pinned to the long-hand `H_2 ‖ H_3` with the
  tweak in byte 0; `convert(L)` equals the low `L` bytes of `convert(32)` for
  every `L`, pinning the two-block threshold at `L > 16`). The equivalent one
  is `xorMasked`'s optimization barrier, which only ctgrind can see.

- **2026-09-09** — **Constant-time fix.** `dpf.zig`'s `xorMasked` now launders its mask through an optimization barrier (`blackBox`, an empty inline-asm; the montint `b199192` idiom already used by `p256`, `k256` and `montint`). Without it `cond` is a `u1`, LLVM could recover that a zero mask makes the byte loop a no-op, and the `eval` call site compiled to `test $0x1,%r9b` / `je` on the secret control bit `t` — while the SAME function at `genWithSeeds`' two call sites stayed branch-free in the same binary. ⭐ `eval`'s ctgrind row goes from **1 in-file context to 0** and `dpf.zig` contributes none; the harness's output digest is UNCHANGED, so the branch trace moved and the computed share did not. ⚠ **Costs +7.4% on `eval`** (27.09M → 29.11M ns for 65536 points, three runs a side, spreads disjoint). That slowdown is the leak being paid off: the branch was a shortcut that skipped the XOR exactly when the secret bit was zero. `evalFull` and `Mpf` use the same helper and were not separately measured. ⛔ The barrier is load-bearing — deleting it as "a no-op" restores the branch; `SPEC.md` says so at the claim it supports.


- **2026-09-08** — Both `Mpf` fuzz targets now carry a corpus, and two guard
  tests pin what it reaches. Neither had one, so `std.testing.fuzz` replayed
  exactly one input each — the empty one — and in both cases the harness BODY
  was dead, not merely a knob:

  * `fuzzKeyFromBytes` drew `count = 0`, so `evalEachFullWith` emitted nothing
    and the interleaved walk was never once compared against the naive
    per-point path, which is the whole reason the target exists. `party` was
    always 0. Measured after: 1153 emissions across the corpus, both parties,
    2 keys whose canonical re-encoding differs from the input bytes.
  * `fuzzGenSeeds` drew eight byte-identical all-zero root seeds, which
    `requireDistinctSeeds` refuses, so the harness took its `catch return` on
    every run and `evalAll`/`firstMismatch` below it had never executed at
    all. Measured after: 4 accepted, 2 refused (the all-identical seeds and
    one deliberately collided pair), 11 domain points where the reconstructed
    multi-point function is non-zero.

  The seed builders are local rather than `testkit`'s, because `fss` has no
  `test_deps` entry and adding one would enrol the module in
  `check-testonly`; the guards drive the real `std.testing.Smith` over what
  they produce, which is what keeps the format claim honest. Test-only; no API
  or wire change.

- **2026-08-11** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Verified against an
  independent Python re-derivation of the same BGI16 construction — a genuine
  second-implementation oracle, not a self-round-trip.
- **2026-07-29** — `Mpf.evalEachFullWith` / `evalFullWith` / `evalFull` — the multi-point
  counterpart, and the interleaved walk the `Dpf.evalFull` entry below
  recorded as the right answer for `Multi(k)`. ONE descent of the domain
  prefix carries all `k` tree states side by side and emits every
  instance's share at each index, instead of `k` per-point evaluations
  (`k·N·n` PRG calls) or `k` separate prefix walks (which would have
  turned one pass over the consumer's data into `k`). Cost per index
  drops from `k·n` PRG calls to `~k`: measured **495 ms → 52 ms** (~9.5x)
  for a full 2^14 domain at `k=4`, and **43.1 ms → 3.0 ms** (~14x) for a
  500-point prefix of a 2^20 domain at `k=8`. Same construction, same
  keys, same outputs — a traversal-order change only, with the
  sum-of-`k`-DPFs construction and its `k·N` evaluation count untouched
  (the cuckoo/batch-code alternative stays scoped out). `evalEach` stays
  naive as the differential oracle, and the walk's index-range-only
  pruning keeps the emission sequence a function of the prefix length
  alone.

- **2026-07-29** — `Dpf.evalFull` / `evalFullWith` — one tree traversal that emits every
  leaf, instead of re-walking the tree from the root per point. Cost
  drops from `O(N log N)` PRG calls to `O(N)`: measured **570 ms → 52
  ms** (~10.9x) for a full 2^16 domain, matching the `(2n+1)/3`
  prediction. It fills a **prefix**, not only a whole domain — the
  sibling `pir` module's server evaluates `x < database.count()` and
  domains are routinely provisioned far larger than the current record
  count, so a full-domain-only evaluator would have been a regression for
  the common case. Subtrees past the requested prefix are pruned
  **before** the PRG call, so an oversized domain costs nothing: a
  500-point prefix of a 2^20 domain is **5.1 ms → 0.36 ms**. The
  streaming form exists because `pir` has no allocator and no
  runtime-sized scratch — it lets the server fold each value into its
  accumulator as the walk produces it, leaving `answer`/`answerSlices`
  signatures untouched. `evalAll` is deliberately left naive, as a
  structurally independent differential oracle. Both `pir`'s value
  channel and `Verified`'s tag channel are wired to it.

- **2026-08-06** — **BREAKING — the default PRG is now fixed-key AES-128, which changes
  the key bytes.** `Dpf`/`Mpf` were SHA-256; they are now
  `prg.Aes128Mmo`, fixed-key AES in the Matyas-Meyer-Oseas shape with the
  Guo-Kolesnikov-Rosulek-Roy σ pre-mix (`H_j(x) = AES_k(σ(x ⊕ j)) ⊕
  σ(x ⊕ j)`, public fixed key, control bit = the child block's low bit).
  Measured on the same host, in the same binary: raw expansion **2.00
  M/s → 71.8 M/s (36x)**, `Gen` **75.4 k → 1.86 M keys/s (25x)**,
  full-domain `evalFull` **1.21 M → 30.3 M evals/s (25x)** — more than
  the "~10x" it was scoped out with, because AES also halves the
  primitive calls per node (one 128-bit block per child rather than a
  256-bit hash for 17 bytes) and the two children pipeline through one
  `encryptWide`. σ rather than plain MMO because the construction feeds
  the PRG XOR-correlated inputs by design, which is the setting GKRRR
  introduced σ for.

  **What it did NOT buy: interop.** Fixed-key AES removes the primitive
  as an obstacle to matching Google's DPF vectors, but not that
  library's own fixed keys, tweak convention, value-correction scheme or
  protobuf key layout, and there is no published vector file to match —
  so the module stays self-defined, and the claim that this swap yields
  byte-exact external agreement is **wrong** and is corrected in
  `SPEC.md`.

  **The anchor survived, deliberately.** `Sha256Prg` was kept, not
  deleted: `DpfWith` is one body of correction-word code shared by both
  instantiations, so the recorded independent-re-derivation KAT vectors —
  stated over SHA-256 — still pin that code byte-exact. No vector was
  regenerated or self-generated. New, and genuinely external as far as it
  goes: the MMO step is pinned against FIPS-197 Appendix B's AES-128
  example, which anchors the AES call and explicitly nothing above it.

  **Key format.** Both PRGs give keys of the *same length* and different
  contents, so an old key decodes silently and evaluates to garbage.
  `Dpf`/`Mpf` gained `DpfWith`/`MpfWith` (PRG chosen explicitly),
  `Key.key_format` (`"fss.dpf/aes128-mmo/v1"`), and a tagged STORAGE
  codec `Key.toBytesTagged`/`fromBytesTagged` that rejects the other
  PRG's key with `error.UnsupportedKeyFormat`. The wire codec
  `toBytes`/`fromBytes` is unchanged and stays header-free — `pir`
  asserts a query share carries no structurally-constant bytes, so a tag
  byte belongs in storage, not on the wire, and on the wire the PRG is
  out-of-band geometry like `n`, `L`, `k`. Removed: the free
  `prg.prg`/`prg.convert` functions (now `prg.Aes128Mmo`/`prg.Sha256Prg`
  methods) — a compile error rather than a silent change of function.

  **Constant time**, closing the other scoped-out item: `Gen` and every
  evaluator now drive the α path bit and the running control bit through
  XOR-masked selects instead of branches. Remaining caveat, in the PRG
  and not the tree — on targets without hardware AES std falls back to a
  mitigated but not constant-time T-table; `prg.Aes128Mmo.constant_time`
  reports it and `DpfWith(prg.Sha256Prg, …)` is the constant-time-
  everywhere choice.
