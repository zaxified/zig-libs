# fss

Function Secret Sharing — a 2-party single-point **Distributed Point
Function** (DPF) via the Boyle–Gilboa–Ishai optimized tree construction
("Function Secret Sharing: Improvements and Extensions", ACM CCS 2016). A
point function `f_{α,β}(x) = β if x==α else 0` is secret-shared into two short
keys `(k0,k1)` so that `Eval(0,k0,x) + Eval(1,k1,x) == f_{α,β}(x)` in the
output group `Z_{2^{8L}}` for every `x`, while **each key alone hides
`(α,β)`**. Keys are `O(λ·n)`, not `O(2^n)`. This is the primitive under
Prio/Poplar private analytics (Firefox telemetry, Apple–Google exposure
notifications), Riposte metadata-private messaging, and 2-server PIR.

**Status.** The PRG, output group, key types and byte codec, the full-domain checker and the verification harness
are implemented and tested, together with the correction-word construction (`Dpf(n,L).genWithSeeds`, BGI16 Fig. 1)
and its matching traversal (`.eval`). Every test executes (`gate.core_implemented = true`): exhaustive full-domain
reconstruction, the byte-exact KAT against the independent reference vectors, the security smell test and the
CW-perturbation positive control. See [SPEC.md](SPEC.md) for the construction, the output-group choice, the exact
Fable boundary, and the external-reference anchoring.

| File | Contents |
|---|---|
| `root.zig` | Module doc, `meta`, re-exports (`Dpf`, `DpfWith`, `Mpf`, `MpfWith`, `prg`, `group`, `gate`, `kat_vectors`, `KeyFormatError`, `GenError`), dark-tests aggregator |
| `prg.zig` | **REAL.** Two length-doubling PRGs `G` + seed→group `convert`: `Aes128Mmo` (fixed-key AES, **default**) and `Sha256Prg` (exact byte definitions pinned in-file) |
| `group.zig` | **REAL.** `Z2k(L)` — the `Z_{2^{8L}}` output group (add/sub/neg + byte codec) |
| `dpf.zig` | `Dpf(n,L)` = `DpfWith(prg.default, n, L)`. **REAL:** `Cw`/`Key` types, `serializeCw`/`toBytes`/`fromBytes`, `toBytesTagged`/`fromBytesTagged`, `evalAll`, `evalFull`/`evalFullWith` (tree-reuse **prefix** evaluation, ~1 PRG call/point; `evalAll` kept naive as its oracle), `evalRangeWith` (the same walk over a window `[lo, hi)`), `firstMismatch`. **FABLE CORE (implemented):** `genWithSeeds`, `eval` |
| `mpf.zig` | `Mpf(n,L,k)` — **multi-point** FSS: `k` independent `Dpf` instances summed. No new cryptographic surface, no failure probability, keys linear in `k` |
| `gate.zig` | The single switch (`core_implemented = true`) marking the correction-word core done |
| `kat_vectors.zig` | Recorded independent-reference KAT vectors (the anti-self-consistency anchor) |
| `kat_test.zig` | The deterministic verification harness + positive controls |
| `mpf_test.zig` | The multi-point harness, incl. the KAT anchor inherited by composition and the seed-reuse leak control |
| `fuzz_test.zig` | Deterministic fuzz driver (`FSS_FUZZ`), harnesses `fss-dpf` and `fss-mpf` |
| `stackprobe_test.zig`, `burn.zig` | Dead-stack burn of every secret-touching entry point, and the probe that checks it |
| `ctgrind_harness.zig` | Constant-time measurement of `genWithSeeds` and `eval` under valgrind |
| `bench.zig` | Opt-in bench (`FSS_BENCH=1`): PRG A/B and tree-reuse against the per-point loop |

## Import

```zig
const fss = @import("fss");
```

## API

```zig
const D = fss.Dpf(8, 4); // domain {0,1}^8 = 256 points, output group Z_{2^32}

// Caller supplies two independent, secret, cryptographically-random 16-byte
// seeds (the DPF's only randomness — see Caveats). Same seeds ⇒ same keys.
var keys: [2]D.Key = undefined;
try D.genWithSeeds(&alpha, &beta, &seed0, &seed1, &keys);
const k0 = keys[0];
const k1 = keys[1];

// Single-point evaluation (O(n)); the two shares reconstruct f_{α,β}(x):
const share0 = D.eval(0, &k0, x);
const share1 = D.eval(1, &k1, x);
const y = D.G.add(share0, share1); // == beta if x==alpha else 0

// Full-domain evaluation (into a caller buffer of D.domain_size elements):
var out0: [D.domain_size]D.Elem = undefined;
try D.evalAll(0, &k0, &out0);

// Tree-reuse evaluation of a domain PREFIX [0, out.len), out.len <= 2^n:
// ~out.len PRG calls total instead of eval's O(n) per point, and subtrees
// past the prefix are never expanded (cost follows out.len, not 2^n).
// Produces bit-for-bit what eval produces at each point.
var fast: [300]D.Elem = undefined;
try D.evalFull(0, &k0, &fast);
// Streaming form for allocator-free consumers (pir's server loop): emits
// (x, value) for each x in [0, count), ascending, materializing nothing.
try D.evalFullWith(0, &k0, n_records, ctx, myEmitFn);
// The same walk over a window [lo, hi) (a shard of the domain); disjoint shards
// cost O(N + shards*n) PRG calls in total, and equal evalFull's values.
try D.evalRangeWith(0, &k0, lo, hi, ctx, myEmitFn);

// Verification oracle: first x where the two evals fail to reconstruct, or null.
const bad = try D.firstMismatch(&out0, &out1, alpha, beta);

// Keys serialize compactly; k0 and k1 share the CW portion, differ only in seed:
var buf: [D.Key.serialized_len]u8 = undefined;
k0.toBytes(&buf);
var restored: D.Key = undefined;
D.Key.fromBytes(&restored, &buf);

// STORAGE form: one leading byte naming the PRG, so a key written by a build
// with a different PRG is rejected instead of decoding into garbage.
var stored: [D.Key.tagged_len]u8 = undefined;
k0.toBytesTagged(&stored);
var reloaded: D.Key = undefined;
try D.Key.fromBytesTagged(&reloaded, &stored); // error.UnsupportedKeyFormat

// The PRG is a parameter. `Dpf(n,L)` is the fixed-key-AES default; the
// SHA-256 instantiation (slower, constant-time on every target, and what the
// recorded KAT vectors are stated over) stays available:
const S = fss.DpfWith(fss.prg.Sha256Prg, 8, 4);

// Other output groups: XOR shares (PIR-by-XOR) or Z_N (a field's additive group).
const X = fss.DpfGroup(16, fss.group.Xor(32));
const F = fss.DpfGroup(16, fss.group.ZMod(0xffff_ffff_0000_0001));

// Incremental DPF: per-level outputs (private heavy hitters / Poplar).
const I = fss.Idpf(16, 8);
var ik: [2]I.Key = undefined;
try I.genWithSeeds(&alpha16, &betas16, &seed0, &seed1, &ik); // betas16: [16]u64
const lvl_share = try I.evalPrefix(0, &ik[0], 4, prefix4); // level 4, a 4-bit prefix

// Distributed comparison: shares of beta·[x < alpha] (same seed contract).
const C = fss.Dcf(16, 8);
var ck: [2]C.Key = undefined;
try C.genWithSeeds(&alpha16, &beta64, &seed0, &seed1, &ck);
const share = C.eval(0, &ck[0], x); // + C.eval(1, &ck[1], x) == beta·[x < alpha]
// An interval [a, b): eval of Dcf(b)'s keys minus eval of Dcf(a)'s keys.
```

### Multi-point (`k` points at once)

```zig
const M = fss.Mpf(8, 4, 3); // 3 points over {0,1}^8, output group Z_{2^32}

// 2k seeds: one INDEPENDENT pair per instance. Byte-identical seeds are
// rejected with error.SeedReuse — see Caveats for why this one is enforced.
var keys: [2]M.Key = undefined;
try M.genWithSeeds(&alphas, &betas, &seeds0, &seeds1, &keys);

// eval = the multi-point function itself (the k instances summed):
const y = M.eval(0, &keys[0], x) +% M.eval(1, &keys[1], x); // == Σ_j β_j·1{x==α_j}

// evalEach = the k components, unsummed — what a consumer wanting k SEPARATE
// results needs (pir's k-record retrieval is exactly this):
var each: [3]M.Elem = undefined;
M.evalEach(0, &keys[0], x, &each);

// …and over a whole prefix, ONE interleaved walk down all k trees at once:
// each index is visited once and yields all k components, at ~k PRG calls
// instead of k·n. `evalFullWith`/`evalFull` are the same walk, summed.
try M.evalEachFullWith(0, &keys[0], record_count, ctx, emitFn); // emit(ctx, x, &[k]Elem)

// Same codec shape as Dpf: fixed length, no count field.
var buf: [M.Key.serialized_len]u8 = undefined; // == 3 * D.Key.serialized_len
keys[0].toBytes(&buf);
```

Repeated points are a **multiset**: `α_j == α_l` makes the shared function
`β_j + β_l` there. `k` is compile-time, like `n` and `L`.

## Errors

`genWithSeeds` of every construction returns `error.SeedReuse` for equal root
seeds. The evaluators return `error.IndexOutOfDomain` for a count, range, level
or prefix outside the domain (`Idpf.evalPrefix` takes both of the last two from
the other side of the protocol) and `error.LengthMismatch` for an output buffer
of the wrong length. `eval` cannot fail: its `Index` is exactly `n` bits.

## Caveats

- **Seeds are caller-supplied and secret.** `genWithSeeds` takes the two root
  seeds as arguments rather than drawing entropy itself — that is what keeps
  the module pure `.any` computation (no OS/CSPRNG dependency). The caller MUST
  pass two independent, unpredictable, secret 16-byte seeds from a real CSPRNG;
  reusing or leaking a seed breaks the hiding property. Two EQUAL seeds would
  print the whole secret index into each key, so they are refused
  (`error.SeedReuse`); seeds that merely repeat across calls are not detected.
- **The PRG is part of the key format.** `Dpf`/`Mpf` use fixed-key AES-128
  (`prg.Aes128Mmo`, format tag `0x02`); SHA-256 (`prg.Sha256Prg`, tag `0x01`) is
  available via `DpfWith`/`MpfWith`. **The two produce keys of the same LENGTH and
  different contents**, so a key stored by a build with the other PRG decodes
  without complaint and evaluates to garbage. `Key.toBytesTagged`/`fromBytesTagged` are the storage
  codec that catches exactly that (`error.UnsupportedKeyFormat`); the wire
  codec `toBytes`/`fromBytes` is deliberately left header-free, because `pir`
  asserts a query share contains no constant bytes. Anything that persists a
  key should store `Key.key_format` (`"fss.dpf/aes128-mmo/v1"`) with it.
- **Still NOT interoperable with other DPF libraries.** Adopting fixed-key AES
  narrows the gap to the literature but does not close it: Google's DPF fixes
  its own keys, tweak convention and (protobuf) key layout, so its vectors are
  still not matched byte-exact — see [SPEC.md](SPEC.md).
- **Constant time, with one caveat that is in the PRG, not the tree.** Neither
  `Gen` nor any evaluator branches on a secret bit: the α path bit and
  the running control bit are XOR-masked selects. The remaining data-dependence
  is `std.crypto.core.aes`'s T-table fallback on targets WITHOUT hardware AES
  (`prg.Aes128Mmo.constant_time == false` there); on such a target choose
  `DpfWith(prg.Sha256Prg, …)`, which is constant time everywhere.
- **Multi-point seeds must be independent ACROSS instances, not just within a
  pair.** Reusing one seed pair for two instances makes the two points'
  **shared prefix** readable from the correction words — a leak of the
  *relationship* between the points, which is why `Mpf.genWithSeeds` rejects
  byte-identical seeds outright. The check catches the plumbing bug only;
  distinct-but-correlated seeds pass it and are still your bug.
- **The key encoding is canonical on output but tolerant on input.** Each
  control-bit CW occupies a whole byte, of which only the low bit is read back,
  so two distinct byte strings can decode to the same key. Harmless here
  (nothing signs or dedups a key); if you hash or compare key bytes,
  canonicalize with `fromBytes` → `toBytes` first. See [SPEC.md](SPEC.md).

## Import graph

```
fss → std.crypto.core.aes.Aes128    (default PRG)
    → std.crypto.hash.sha2.Sha256   (alternate PRG)
                                    (std-only; meta.deps = .{})
```

## Verify

```
scripts/modtest fss                         # the module's tests (Debug); all pass, no skips
zig build test-fss                          # Debug — all pass, no skips
zig build test-fss -Doptimize=ReleaseFast   # all pass, no skips
FSS_FUZZ=<runs>[,<first seed>] zig build test-fss   # deterministic fuzz driver (src/fuzz_test.zig)
FSS_BENCH=1 zig build test-fss -Doptimize=ReleaseFast  # PRG A/B + evalFull vs eval-loop bench
zig fmt --check modules/fss/
```

All tests execute (the gate is `true`); the deterministic positive controls (`brokenAllBeta`/`brokenAllZero` →
the `firstMismatch` checker) are core-independent and prove the harness has teeth on their own.

## Not provided

Sublinear (cuckoo) multi-point FSS and byte-exact interoperability with other DPF
libraries are refused (SPEC *What is deliberately not done*).

Provenance: clean-room from the BGI16 paper (ACM CCS 2016); no third-party
source ported or studied. Per `CONVENTIONS.md §5` this needs no `NOTICE` entry
— see [SPEC.md](SPEC.md) for the citation and the verification methodology.
 DATA: the known-answer vectors in `src/kat_vectors.zig` were produced by our own independent Python re-derivation of the BGI16 construction, written for this purpose; they are this module's own numbers computed twice by two independent implementations, not a third-party corpus.