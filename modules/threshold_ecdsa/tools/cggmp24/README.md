# cggmp24 — differential oracle for `threshold_ecdsa`

A Rust program around the Dfns crate [`cggmp24`](https://crates.io/crates/cggmp24) **0.7.0**
(LFDT-Lockness/cggmp21, MIT OR Apache-2.0). Phase P0 of the campaign that rebuilds this module
to match cggmp24 byte for byte. The program runs the crate with seeded RNGs and writes
deterministic JSON fixtures. Later phases need these fixtures for three things:

* the encoding layer (`udigest`), the challenge PRG and hash-to-scalar (P1);
* every ZK proof with fixed prover randomness (P2);
* complete protocol transcripts: aux info, threshold keygen, presigning and signing, for
  n = 3, t = 2 on secp256k1 (P3), and for (n, t) = (2, 2), (5, 3), (6, 4) (A5, see
  [Coverage beyond n = 3, t = 2](#a5-coverage-beyond-n--3-t--2));
* threshold share refresh (P-B) against the upstream WIP crate `cggmp24-key-refresh` at a
  pinned git commit, in a separate build (`--features refresh`): see
  [P-B: share refresh](#p-b-share-refresh---features-refresh-upstream-wip).

The spec (`spec/main.tex` of the upstream repository) fixes the protocols but leaves
`Encode[tag]`, `H` and the sampling from the PRG `G` abstract. The crate source turns them into
concrete bytes. The section [What the spec leaves abstract](#what-the-spec-leaves-abstract-and-how-the-crate-instantiates-it)
records how, with pointers into `vendor/`.

## Pinned versions and licences

`Cargo.toml` pins `cggmp24 = "=0.7.0"` with features `suite-secp256k1` plus the defaults (`std`,
`backend-num-bigint`). It also pins the direct dependencies the harness touches:
cggmp24-keygen 0.7.0, key-share 0.7.1, paillier-zk 0.7.0, fast-paillier 0.4.0, generic-ec 0.5.2
(`curve-secp256k1`), generic-ec-zkp 0.5.0, udigest 0.2.4, round-based 0.4.3 (`state-machine`),
rand_hash 0.1, rand_chacha 0.3, sha2 0.10, serde_json, hex, and k256 0.13 (`ecdsa`) for an
independent signature check. `Cargo.lock` is committed. Builds use only the vendored sources
(`.cargo/config.toml`: source replacement to `vendor/`, `net.offline = true`).

The oracle's own feature `hd` turns on the crate's `hd-wallet` feature (hd-wallet 0.7.1). That
crate was already vendored and in `Cargo.lock` as an optional dependency of cggmp24; the only
lockfile change (P5, 2026-12-06, resolved with `cargo update --offline`) is the
`key-share → hd-wallet` dependency edge. hd-wallet is `no_std`, `forbid(unsafe_code)`, has no
build script and no proc macro, and depends on hmac, sha2, subtle and generic-array, all of
which were already in the tree. See [HD wallets](#p5-hd-wallets) for its separate binary.

* **Never** enable `backend-rug`. It pulls in `rug`/GMP (LGPL). The crate is not in the tree:
  it is only an optional dependency of paillier-zk and fast-paillier.
* No crate in the resolved tree has a copyleft licence. Most are MIT OR Apache-2.0. The
  exceptions are all permissive:
  * rand_hash: Apache-2.0;
  * darling\*, educe, enum-ordinalize, generic-array 0.14, strsim, tracing\*, zmij: MIT;
  * subtle, curve25519-dalek: BSD-3-Clause;
  * memchr: Unlicense OR MIT;
  * unicode-ident: (MIT OR Apache-2.0) AND Unicode-3.0;
  * fiat-crypto: MIT OR Apache-2.0 OR BSD-1-Clause;
  * zerocopy: BSD-2-Clause OR Apache-2.0 OR MIT;
  * wasi: Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT.
* No crate has a `links` key, so there are no native libraries.
* The fixtures are generated data, not crate code. The harness (`src/main.rs`) is ours.

## Foreign-code review (2026-12-06, before the first build)

Order followed (owner rule: known project only; the security review comes before any compile or
run):

1. `cargo generate-lockfile`.
2. `cargo vendor --locked vendor/` (fetch only).
3. Review.
4. Go from the coordinator.
5. `cargo build` via `hw run`.

The vendored tree has 119 crates; 117 of them are in the resolved linux graph.

**Build scripts (14, all read):**

| Crate | What `build.rs` does |
|---|---|
| curve25519-dalek | reads `CARGO_CFG_*`, prints cfgs |
| generic-array | `version_check`, prints cfgs |
| num-traits | `autocfg` probe |
| libc | reads `CARGO_CFG_*` / `RUSTC` version via `RUSTC`/`RUSTC_WRAPPER`; runs `freebsd-version` only for `target_os = freebsd` and `emcc` only on emscripten |
| proc-macro2, thiserror 2.x, thiserror 1.0.69 | `rustc --version`, compile probe of their own `src/probe/*.rs` into `OUT_DIR/probe`, then remove it |
| quote, syn 1.0.109, zmij | `rustc --version` |
| serde, serde_core | `rustc --version`, write `OUT_DIR/private.rs` |
| serde_json | reads `CARGO_CFG_TARGET_*` |
| zerocopy | reads its own `Cargo.toml`, `rustc --version` |

Their build dependencies (autocfg, version_check, rustc_version, semver) only spawn rustc and
probe into `OUT_DIR`. None of the scripts:

* touches the network;
* writes outside `OUT_DIR`;
* spawns anything other than rustc or its wrapper (plus the target-gated libc tools above);
* reads environment variables other than `CARGO_*`, `RUSTC*`, `TARGET`, `OPT_LEVEL` and libc's
  `RUST_LIBC_UNSTABLE_*` cfg knobs.

Verdict: benign.

**Proc-macros (13):** curve25519-dalek-derive, darling_macro, displaydoc, educe,
enum-ordinalize, round-based-derive, serde_derive, serde_with_macros, thiserror-impl (1.x, 2.x),
tracing-attributes, udigest-derive, zeroize_derive.

* No fs, net, process or env access in their `src/`. The only hits are
  `env!("CARGO_PKG_VERSION_PATCH")` (serde_derive, thiserror-impl) and a doc
  `include_str!("../README.md")` (curve25519-dalek-derive).
* Their support crates (syn 1/2/3, quote, proc-macro2, darling_core) mention `std::fs` and
  `std::process` only in doc comments.

Verdict: pure token transforms.

**Dfns runtime crates:**

* cggmp24 is `forbid(unsafe_code)`.
* The only `unsafe` blocks are a `transmute` of the repr-transparent `Valid<T>` in
  key-share/src/valid.rs:138 and a noop `RawWaker` in round-based `state_machine`.
* None of these crates does any network, process, fs or env access.

## Commands (from `modules/threshold_ecdsa/tools/cggmp24`)

Everything heavy goes through `hw run`.

```sh
# refresh the lock / vendor tree (network fetch, no build scripts run) -- only when re-pinning,
# then repeat the review above before building
cargo generate-lockfile && cargo vendor --locked vendor/

# re-fetch vendor/ at the SAME pin (it is gitignored and not kept between runs): the committed
# Cargo.lock fixes every crates.io checksum and the git rev, so the tree is the reviewed one.
# Fetch only, no build script runs; then check the tree against the review before building
CARGO_HOME=$PWD/.cargo-home cargo vendor --locked --config net.offline=false vendor/
git status --short Cargo.lock      # must print nothing
ls vendor | wc -l                  # 120 (the 119 of P0 + cggmp24-key-refresh)
for d in vendor/*/; do [ -f $d/build.rs ] || rg -q '^build *= *"' $d/Cargo.toml && basename $d; done   # the 14 build scripts above
for d in vendor/*/; do rg -q '^proc-macro *= *true' $d/Cargo.toml && basename $d; done                  # the 13 above + zerocopy-derive
hw run --slots 1 --name tree -- bash -c 'for f in "" "--features refresh"; do CARGO_HOME=$PWD/.cargo-home \
  cargo tree --offline --locked $f -e normal,build --target x86_64-unknown-linux-gnu -i zerocopy-derive; done'  # "nothing to print"

# build (offline, vendored, locked)
hw run --slots 1 --name t2-cargo --timeout 3600 -- cargo build --release --offline --locked

# 24 safe primes of 1536 bits (4 per party, 6 parties), one ChaCha20Rng per prime, ~7 min;
# committed. Party i depends only on its own seeds, so parties 0..2 are the same with n = 3
# (`primes primes.json` alone writes those 12)
hw run --slots 1 --name t2-primes --timeout 3600 -- ./target/release/cggmp24-oracle primes primes.json 6

# all fixtures, ~100 s (aux info dominates)
hw run --slots 1 --name t2-fix --timeout 3600 -- ./target/release/cggmp24-oracle fixtures primes.json fixtures

# determinism check: second run into target/run2, compare
hw run --slots 1 --name t2-run2 --timeout 3600 -- bash -c './target/release/cggmp24-oracle primes target/run2/primes.json \
  && ./target/release/cggmp24-oracle fixtures target/run2/primes.json target/run2/fixtures'
sha256sum primes.json fixtures/*.json fixtures/full/*.json
(cd target/run2 && sha256sum primes.json fixtures/*.json fixtures/full/*.json)
```

Seeds are constants in `src/main.rs`:

| Use | Seed |
|---|---|
| primes | `SEED_PRIMES = 0x6367676d70240000` + 4·party + k |
| aux info | `0x…0100` + i |
| keygen | `0x…0200` + i |
| presign | `0x…0300` + k |
| sign | `0x…0400` + k |
| standalone proofs | `0x…0500` + proof number (inputs); prover randomness `0x…0565`… |

Every RNG is `ChaCha20Rng::seed_from_u64`, and every file records its seeds and the crate
versions. The protocol driver (`run_protocol`) schedules the parties round-robin, in the same
order as `round_based::sim`, and records every sent message in order.

Two consecutive runs gave byte-identical files. See the hashes below.

## Fixture files

The JSON conventions are the same in every file:

* An integer is the big-endian hex of its magnitude, with a `-` prefix when negative. Zero is
  `00`.
* A point is SEC1 compressed, 33 bytes.
* A scalar is 32 bytes, big-endian.
* `msg` and `*_serde` values are `serde_json` of the crate's own types. In that format an
  Integer is `{"radix":16,"value":"<hex>"}`, a Point inside a message is
  `{"curve":"secp256k1","point":"<uncompressed SEC1>"}`, and points inside key shares are
  compressed hex.

| File | Size | Committed | Content |
|---|---|---|---|
| `primes.json` | 11.5 KB | yes | p, q, p̂, q̂ (1536-bit safe primes) for parties 0..5 (0..2 until A5), with their seeds |
| `fixtures/encoding.json` | 16.6 KB | yes | (a) 35 udigest cases (encoding + SHA-256), `hash_iter`, PRG blocks and 100 output bytes for 3 seeds, hash-to-scalar (3), sampling rules (challenge ±q, Πfac ±2^ℓ, mult-group, Πprm bits), `DataToSign::digest` |
| `fixtures/params.json` | 2.0 KB | yes | (d) SecurityLevel128 + suite::Secp256k1 parameters, per-proof security params, `max_exponents_size` |
| `fixtures/proofs.json` | 506 KB | yes | (b) Πenc-elg, Πaff-g, Πelog, Πmod (m = 128), Πfac, Πprm (from the aux transcript), Πsch, Πenc. For each proof: public input, witness, prover seed, private commitment, commitment, challenge, proof, `verify: true`, one tampered copy with `verify: false`. Πmod and Πprm (~200 KB each) dominate |
| `fixtures/protocols.json` | 26 KB | yes | (c) summary: N_i, ring-Pedersen (N̂, s, t), ρ, public key, public shares, secret test shares, Γ, μ, partial signatures, both signatures + k256 verdict, per-message size + SHA-256, list of replica cross-checks |
| `fixtures/full/keygen.json` | 13 KB | yes | full keygen transcript (18 messages) + `IncompleteKeyShare` serde of every party |
| `fixtures/full/presign.json` | 105 KB | yes | presignature with signers [0, 2] (10 messages), `PresignaturePublicData`, μ, partial signatures, combined signature |
| `fixtures/full/sign.json` | 104 KB | yes | full 4-round signing with signers [1, 2] (12 messages), signature |
| `fixtures/full/aux_info.json` | 2.2 MB | **no** (gitignored) | full aux-info transcript (15 messages; each Round 2 ≈ 206 KB with Πprm, each Round 3 ≈ 216 KB with Πmod + Πfac) + `AuxInfo` serde (contains the Paillier primes). Regenerate with the command above (deterministic) |

All key material is throwaway test material, and it is secret on purpose (shares, Paillier and
ring-Pedersen factors). P3 rebuilds key shares from it.

The message is ASCII `zig-libs threshold_ecdsa / cggmp24 interop v1`, and
`DataToSign::digest = SHA-256(msg) mod q`. Both signatures (the presignature path and full
signing) are checked twice:

* by `Signature::verify` of the crate;
* independently by `k256::ecdsa::VerifyingKey::verify_prehash` on the normalized low-S form.

The crate already emits low-S, so the normalized form equals the raw signature.

**What the harness checks before it writes anything.** A wrong assumption about the encoding
fails with probability ≥ 1 − 2⁻¹²⁸.

* **Standalone proofs.** Each proof is built through its `interactive::commit` +
  `non_interactive::challenge` + `interactive::prove` and asserted equal to
  `non_interactive::prove` with the same seed. The crate's own `non_interactive::verify` must
  accept it and must reject the tampered copy.
* **Transcripts.** The crates' private shared-state structs are re-implemented as *replicas*:
  `ProofEnc`, `ProofPsi`, `ProofElog`, `AuxProofPrm/Mod/Fac`, `SchnorrPok`,
  `PresignatureRerandomization` and the Πprm seed. They must make every proof taken out of the
  real transcripts verify:

  | Transcript | Proofs re-verified with the replicas |
  |---|---|
  | aux info | Πprm ×3 (replica challenge and verify), Πmod ×6, Πfac ×6 |
  | keygen | Πsch ×3 |
  | presign and sign, each | Πenc-elg ×4, Πelog ×4, Πaff-g ψ ×2 |

  The replicas are therefore confirmed byte-exact. `hat_psi` is not re-checked: it needs the
  Lagrange-weighted public share.

## P3: the protocols, verified in both directions

### Crate → Zig (`src/protocol_test.zig`, `src/testdata/protocols.json`)

`emit_zig_vectors.py` also writes `src/testdata/protocols.json` (716 KB): the 12
primes, the aux-info summary, one party's view of the aux-info run, the full keygen,
presign and sign runs, with integers as signed base64 to keep it small. It needs the
gitignored `fixtures/full/aux_info.json` (regenerate it with the `fixtures` command above).

**Aux-info coverage choice.** The whole aux-info transcript is 2.2 MB, so the committed file
holds **party 1's view** only: the Round 1 commitments and echoes of all three parties,
every Round 2 decommitment (N, N̂, s, t, ρ, u and the Πprm proofs of parties 0 and 2), the
two Round 3 messages *to* party 1 (Πmod + Πfac of parties 0 and 2), party 1's own state and
output, and the four other Πfac proofs (to parties 0 and 2) for a direct Πfac check
(588 KB of the 716 KB). Not in the committed tests: party 1's own Πprm and Πmod (and so
party 1 as the sender of Round 2/3); they are in `fixtures/full/aux_info.json`, checked by
this harness's replicas, and the reverse mode below checks Zig-produced ones.

A Zig party is set to the crate party's state (aux: its decommitment and primes; keygen:
its σ, nonce and polynomial; signing: k_i, γ_i, β, β̂ recovered by decrypting its own
ciphertexts) and receives the crate's messages. It must accept every message and proof and
reproduce the crate's outputs byte for byte: the echo hashes, ρ and the `AuxInfo`, rid, the
public shares and the key share, δ_i, S_i, Δ_i, the presignature public data, μ, the partial
signatures and both signatures. Tampered σ, decommitments, Schnorr proofs, echoes, ψ̂ and
partial signatures are rejected with the right party blamed.

### Zig → crate (`src/zig_run_test.zig` + `cggmp24-oracle reverse`)

The Zig test runs aux info (n = 3, with the primes of `primes.json`), keygen (t = 2),
presigning with signers [0, 2] (+ partial signatures + `combine`) and full signing with
signers [1, 2] with Zig parties only, and serialises every message and output in the
crate's serde format (the shape of `fixtures/full/*.json`). With `CGGMP24_ZIG_TRANSCRIPT`
set to an existing directory it writes `zig_aux_info.json`, `zig_keygen.json`,
`zig_presign.json`, `zig_sign.json` there (≈ 2.1 MB, aux info 1.9 MB of it; never committed):

```sh
# from the repository root; any existing directory works (big files: keep them out of /tmp)
mkdir -p .zig-cache/cggmp24-zig-run
CGGMP24_ZIG_TRANSCRIPT=$PWD/.zig-cache/cggmp24-zig-run \
  hw run --slots 1 --name p3-zig-run -- scripts/modtest threshold_ecdsa -Dtest-filter=zig-only --fresh
# from modules/threshold_ecdsa/tools/cggmp24
hw run --slots 1 --name p3-reverse --timeout 3600 -- ./target/release/cggmp24-oracle reverse ../../../../.zig-cache/cggmp24-zig-run
```

`reverse` deserialises **every** Zig message into the crate's own message enums
(`key_refresh::msg::Msg<SecurityLevel128>`, `keygen::msg::threshold::Msg`,
`signing::msg::Msg`) — the wire format — and checks with the crate's verifiers and
replica shared states:

| Run | Checks |
|---|---|
| aux info | echo hash (`hash_iter` of replica `Echo`) in every ReliabilityCheck; HashCom ×3 (replica, over the crate's `MsgRound2`); Πprm ×3 (replica challenge) + a tampered copy rejected; Πmod ×6, Πfac ×6 (crate verifiers, recipient's ring-Pedersen parameters); the outputs deserialise as `AuxInfo` (validated) and match the decommitments, p·q = N_i |
| keygen | echo hash; HashCom ×3; deg F = t − 1; Feldman σ_ij·G = F_j(i + 1) ×6; Πsch ×3 (replica challenge); the outputs deserialise as `IncompleteKeyShare` (validated) with the transcript's public key and shares; `KeyShare::from_parts` accepts (Zig share, Zig aux info) for all three parties |
| presign, sign | echo hash; Πenc-elg ×4, Πelog ψ̃ ×2, Πaff-g ψ ×2, **Πaff-g ψ̂ ×2** (X_j = λ_j·X_{S_j}), Πelog ψ′ ×2; δ·G = Σ Δ_j; the Zig `PresignaturePublicData` has Γ = Σ Γ_j, and `PartialSignature::combine` of the Zig partial signatures (presign) or the Round 4 messages (sign) with it equals the Zig signature; `Signature::verify` and k256 `verify_prehash` accept it |
| crate signing | the crate runs full signing (signers [1, 2]) with the key shares built from the Zig keygen and aux-info outputs; its signature verifies (crate + k256) |

It writes `reverse_report.json` into the same directory and exits non-zero on any failure.

## P5: HD wallets

### What the crate does (`hd-wallet` feature)

* **One scheme per suite.** `suite::Secp256k1` sets `Hd = hd_wallet::Slip10`
  (`cggmp24-keygen/src/suite.rs:94-100`). The hd-wallet crate also has `Edwards` (ed25519) and
  `Stark`, which other suites use; secp256k1 has no other choice. For secp256k1, SLIP-10's
  non-hardened step is BIP-32 CKDpub (`hd-wallet/src/slip10.rs`):

  ```text
  I = HMAC-SHA512(key = c_par, data = ser_P(K_par) ‖ ser32(i)),  i < 2^31
  shift = I_L (must be < q),  K_child = K_par + I_L·G,  c_child = I_R
  ```

  It differs from BIP-32 in only one place. When I_L ≥ q or K_child is the identity (both
  below 2^-127), BIP-32 skips to index i + 1, but SLIP-10 recomputes
  `I = HMAC-SHA512(c_par, 0x01 ‖ I_R ‖ ser32(i))`.

  Hardened derivation needs the secret key, so a threshold key cannot use it.
  `derive_master_key` (from a seed) does not apply to a DKG key either. **The Zig layer
  implements the non-hardened SLIP-10 step, i.e. what a BIP-32 wallet derives from an xpub**
  (`src/hd.zig`). The KATs are BIP-32/SLIP-10 test vector 1's public steps, taken
  from the vendored `hd-wallet/tests/slip10_test_vector.rs`.
* **Keygen** (`cggmp24-keygen/src/threshold.rs`). The builder's `hd_wallet(bool)` defaults to
  **true** once the feature is on (`lib.rs:146-156`):
  * Each party samples a 32-byte chain code contribution right after its polynomial and
    before the decommitment nonce (`threshold.rs:194-201`).
  * The decommitment `MsgRound2Broad` gains the field `chain_code: Option<ChainCode>` between
    `sch_commit` and `decommit`. It is encoded as udigest `Option<Bytes>`: `["variant","None"]`
    or `["variant","Some","0",<32 bytes>]`. Serde writes a hex string or `null`.
  * The key's chain code is the XOR of every party's contribution. A party that sent `None`
    is blamed with `KeygenAborted::MissingChainCode` (`threshold.rs:355-374`). The check runs
    after Feldman and rid.

  With the feature on and `hd_wallet(false)`, the field is still there, as `None`. A peer's
  `Some` is hashed but not used. Without the feature the field does not exist, and serde
  ignores it when it arrives. So the crate *with* and *without* the feature cannot run keygen
  together. The Zig layer has all three shapes: `KeygenOptions.hd_wallet = .off | .on |
  .off_with_field`.
* **Signing** (`cggmp24/src/signing.rs`):
  * `SigningBuilder::set_derivation_path(path)` derives the additive shift
    δ = Σ I_L with `Slip10::derive_public_shift` (`derive_additive_shift`, `:1580-1599`).
  * The path is refused with `HdError::DisabledHd` when the key has no chain code, and with
    `HdError::InvalidPath` for an index ≥ 2^31.
  * `signing_t_out_of_n` (`:746-758`) sets `X_0 += δ·G` (the Lagrange-weighted share of
    signer *position* 0, in every signer's view) and `x_0 += δ` at signer 0 only. It runs the
    protocol for `pk + δ·G`.
  * Nothing else changes: no new message field and no new hash input. The shift is visible
    only through ψ̂ of signer 0 (Πaff-g with `X_0`), the S check `δ·pk = S` and the final
    signature. A presignature is bound to its path.

### Oracle build and fixtures

```sh
# build (a separate binary: the feature changes keygen's encoding even with hd_wallet(false))
hw run --slots 1 --name hd-cargo --timeout 3600 -- cargo build --release --offline --locked --features hd --target-dir target/hd

# fixtures/hd/ (gitignored, ~250 KB, ~15 s); needs fixtures/full/aux_info.json (regenerate with `fixtures`)
hw run --slots 1 --name hd-fix --timeout 1200 -- ./target/hd/release/cggmp24-oracle hd-fixtures fixtures/full/aux_info.json fixtures/hd
python3 -I emit_zig_vectors.py     # also writes src/testdata/hd.json (131 KB, committed)
```

The default build refuses the hd modes, and the hd build refuses `primes`, `fixtures` and
`reverse`. The hd run reuses the aux info of `fixtures/full/aux_info.json`, because the feature
does not touch aux info.

| Seed / id | Value |
|---|---|
| hd keygen (`hd_wallet(true)`) | `0x…0600` + i, eid `…oracle: hd keygen` |
| keygen with `hd_wallet(false)` | `0x…0610` + i, eid `…oracle: hd-off keygen` |
| hd presign, signers [0, 2], path **[7]** (depth 1) | `0x…0700` + k |
| hd sign, signers [1, 2], path **[1, 999, 2^31 − 1]** (depth 3) | `0x…0800` + k |

`fixtures/hd/` contains:

* `keygen.json`, `keygen_off.json`: full transcripts and outputs. These include the
  contributions, the key chain code and the `IncompleteKeyShare` serde with `chain_code`.
* `derivations.json`: paths [7], [1, 999, 2^31 − 1], [], [0], [2^31 − 1, 0], step by step,
  checked against key-share's own `derive_child_public_key::<Slip10>`. It also records the
  refusals `InvalidPath(OutOfRange)` for index 2^31 and `DisabledHd` for a key without chain
  code.
* `presign.json`, `sign.json`: full transcripts, the derivation, and the signature. The
  signature verifies under the child key (crate + k256) and **not** under the parent key.
* `self_check.json`: before writing, the harness runs the `reverse` replicas over the crate's
  own hd transcripts: HashCom over the feature-on struct, echo, Feldman, Πsch, every
  signing proof including ψ̂ with the shifted `X_0`, and `combine` for presigning.

Two runs are byte-identical:

```
131bd59907c6f4fb75782576ef255a2850edcd6192c71fb084c7c1777df37627  fixtures/hd/derivations.json
7dd1e2b734106f06ce672bd76983387c9d6a20a2ce6ee13a8179d8ae5af69afa  fixtures/hd/keygen.json
c443c4333d7c48bb5c11180f435a3b9b5e77b7297a80255ee4263b25b4256d23  fixtures/hd/keygen_off.json
a8d1c229e15682d318613e53c06def106cf8176c1433986bb629253a2dcb5899  fixtures/hd/presign.json
e1dea551888986d9ab2bb58a487f8a9b2050cadb310f93895bb47f62886cffc4  fixtures/hd/self_check.json
6b16ab5be0a0e031d6d620278d78f0704bea19bd16debc46b38dae50bd82904f  fixtures/hd/sign.json
b577f678c5237d5f43625ef3d9ba224e4c875d3e8dadc08cc022cde5970d4b0a  ../../src/testdata/hd.json
```

### Crate → Zig (`src/hd_test.zig`)

* **Keygen `.on` and `.off_with_field`, every party's view.** HashCom is byte-exact over the
  field, and differs from the feature-off encoding. A fresh party samples c_i only in `.on`.
  rid, x_i, the public shares and the key chain code are byte-exact. `validate` accepts the
  share.
* **Blame.** A missing c_2 that was committed consistently gives `MissingChainCode`, bit 2. An
  altered c_1 gives `InvalidDecommitment`, bit 1. A `.off` party cannot open any peer
  (`InvalidDecommitment`, bits 1 and 2). A `.off_with_field` party accepts the peers' codes
  and ignores them, as the crate does.
* **Derivations.** Every path and every step of `derivations.json`: shift, child key and chain
  code. `CoreKeyShare.deriveChildPublicKey` agrees. A hardened index and a missing chain code
  are refused.
* **Presign [7] and sign [1, 999, 2^31 − 1], both signers' views** (the P3 `signingView` with
  `SignOptions`). Every proof is accepted. δ_i, S_i, Δ_i, the public data, μ, the partial
  signatures and the signature are byte-exact. `Signer.pk` is the oracle's child key, and the
  signature does not verify under the parent key.
* **A signer on a different path** ([8], [7, 0], or none) rejects signer 0's ψ̂ with
  `InvalidPsi`, blame bit 0. `X_0`/`x_0` carry the shift only at signer 0. `initWith`
  refuses `InvalidDerivationPath` and `HdDisabled` before it allocates anything.

### Zig → crate (`zig_run_test.zig` "zig-only hd run" + `hd-reverse`)

```sh
mkdir -p .zig-cache/cggmp24-hd-run      # from the repository root
CGGMP24_ZIG_TRANSCRIPT=$PWD/.zig-cache/cggmp24-hd-run \
  hw run --slots 1 --name hd-zig-run -- scripts/modtest threshold_ecdsa -Dtest-filter="zig-only hd" --fresh
# from modules/threshold_ecdsa/tools/cggmp24
hw run --slots 1 --name hd-rev --timeout 1200 -- ./target/hd/release/cggmp24-oracle hd-reverse ../../../../.zig-cache/cggmp24-hd-run fixtures/full/aux_info.json
```

The Zig run uses the crate's aux info (`protocols.json`). It writes `zig_hd_keygen.json`
(`.on`), `zig_hd_off_keygen.json` (`.off_with_field`, `chain_code: null`), and
`zig_hd_presign.json` / `zig_hd_sign.json`, which carry `derivation_path`,
`child_public_key` and `additive_shift`. `hd-reverse` checks:

| Run | Checks |
|---|---|
| keygen `.on` | every message deserialises into the feature-on `keygen::msg::threshold::Msg`; echo; HashCom ×3 over the struct with `Some(c_j)`; Feldman ×6; Πsch ×3; the outputs deserialise as `IncompleteKeyShare` with `chain_code` = ⊕ c_j |
| keygen `.off_with_field` | the same, with `chain_code: None` committed and no chain code in the outputs |
| presign [7], sign [1, 999, 2^31 − 1] | the Zig path, child key and shift equal the crate's (`derive_child_public_key::<Slip10>` and the replica); echo; Πenc-elg ×4; Πelog ψ̃ ×2; Πaff-g ψ ×2; **ψ̂ ×2 with X_0 + δ·G**; Πelog ψ′ ×2; δ·G = Σ Δ_j; `combine` = the Zig signature; crate + k256 verify under the child key |
| crate signing | `KeyShare::from_parts(Zig hd share, crate aux)` for all 3 parties; the crate signs with path [1, 999, 2^31 − 1]; the signature verifies under the child key |

The result is `hd_reverse_report.json` and the line `hd-reverse: OK`.

## DataToSign (`data-to-sign`, default build)

cggmp24 0.7.0 refuses to sign raw or prehashed data with a presignature (`signing.rs:30-196`):
`issue_partial_signature` takes a `DataToSign`, built from the message by `DataToSign::digest`
(SHA-256, read big-endian, reduced mod q) or from a digest state (`from_digest`). The
`data-to-sign` mode writes `src/testdata/data_to_sign.json` (committed): six messages
of 0 to 1000 bytes with their SHA-256 and the crate's scalar. The mode also asserts that
`from_digest` over chunks of 1, 7 and 64 bytes equals `digest`.

```sh
# from modules/threshold_ecdsa/tools/cggmp24, default build
hw run --slots 1 --name dts --timeout 600 -- ./target/release/cggmp24-oracle data-to-sign ../../src/testdata/data_to_sign.json
```

`src/data_to_sign_test.zig` checks `DataToSign.digest`, the streaming `fromDigest`
and `AnyDataToSign` against every case. Two runs are byte-identical:

```
ccaa08cd590aeb072b0c12ea0ccfa10c2712161045a35c1e5ebf7601b292aa4a  ../../src/testdata/data_to_sign.json
```

## Trusted dealer and key export (`spof-fixtures`, `--features spof`)

The crate's `spof` feature adds `trusted_dealer` (key import, or a dealer-made key) and
`key_share::reconstruct_secret_key` (key export). Enabling it pulls in key-share's optional
`rand_core` 0.6.4 edge. That crate was already vendored and locked; `Cargo.lock` only gained
the edge. The feature implies `hd`, so one binary covers the dealer with and without a chain
code.

```sh
# from modules/threshold_ecdsa/tools/cggmp24
hw run --slots 1 --name spof-cargo --timeout 3600 -- cargo build --release --offline --locked --features spof --target-dir target/spof
hw run --slots 1 --name spof-fix --timeout 600 -- ./target/spof/release/cggmp24-oracle spof-fixtures primes.json ../../src/testdata/spof.json
```

Every dealer runs on `rand_hash::HashRng<Sha256, &str>` seeded with the case's
`rng_seed_str`, a plain byte stream. The Zig dealer (`threshold_ecdsa.spof.TrustedDealer`) reads the
same stream through `hashrng.HashRng`, so it must draw the same values in the same order:

1. sk, 48 bytes, only when the key is not imported;
2. t − 1 coefficients, 48 bytes each;
3. the chain code, 32 bytes, with hd;
4. per party, the ring-Pedersen r (`sample_in_mult_group_of(N̂)`) and λ
   (`random_below(φ/4)`), with aux info.

| Case | n | t | Key | Aux info (primes.json) | Chain code |
|---|---|---|---|---|---|
| `import t2 n3 aux` | 3 | 2 | imported: SHA-256("zig-libs threshold_ecdsa cggmp24 oracle: imported secret key") mod q | yes | no |
| `random t3 n3 aux hd` | 3 | 3 | random | yes | yes |
| `random t3 n5 core` | 5 | 3 | random | no (`generate_core_shares`) | no |
| `import t2 n4 core hd` | 4 | 2 | imported | no | yes |

`reconstruct` holds eleven `reconstruct_secret_key` calls:

* subsets and orders of t or more shares;
* too few shares, no shares, and a repeated share (the crate's interpolation error);
* shares of two different keys (`DifferentKeyShares`).

`src/spof_test.zig` compares byte for byte:

* every share, public share, shared key and chain code;
* every N_i and (N̂_i, s_i, t_i);
* every reconstructed key or error (the crate's `Interpolation`/`Subset` errors map to
  `InvalidShareIndex`).

Two runs are byte-identical:

```
08dd88ddf7af5b2233888f08dc8b1b55e35571e8f59f93c07971a3e3562857ea  ../../src/testdata/spof.json
```

Prime generation (`PregeneratedPrimes::generate`) is not fixtured. The crate draws from its
RNG with a different primality test (BPSW), so the Zig search (`aux_info.Primes.generate`) can
only match its shape: x of 1535 bits with the top bit set, p = 2x + 1, both prime. The Zig
test checks that shape at 256 bits, and checks the committed `primes.json` primes against it.

## A5: coverage beyond n = 3, t = 2

Every P3/P5 fixture is n = 3, t = 2 with fixed signer sets, so an off-by-one in the Lagrange
weights, the signer-position ↔ keygen-index mapping or Feldman would not show. The oracle's
`shapes` mode (`src/shapes.rs`) runs three more shapes with the crate:

| Shape | n | t | Signers (keygen index per position) | Why |
|---|---|---|---|---|
| `n2t2` | 2 | 2 | [0, 1] | t = n |
| `n5t3` | 5 | 3 | [1, 3, 4] | does not start at 0, not contiguous |
| `n6t4` | 6 | 4 | [5, 2, 0, 3] | out of order (the crate allows any injective list, `signing.rs:695-717`) |
| `n5t3` hd | 5 | 3 | [4, 0, 2], path [3, 2^31 − 2] | the hd shift lands at position 0 = keygen party 4 |

Each shape runs aux info (n parties, the primes of parties 0..n−1), threshold keygen, then
presigning **and** full signing with the same execution id, signers and per-signer seeds.

**One transcript covers presign + issue + combine and full signing.** In the crate, rounds
1–3 do not depend on the message (`signing.rs:1465`: the message is first read after the
presignature is built), and full signing's Round4 σ is `presig.issue_partial_signature(m)`
(`signing.rs:1481`), the same rerandomized value the presignature path issues. The oracle
**asserts** both before it writes anything (`run_signing` in `src/shapes.rs`):
* the two transcripts are byte-identical apart from the Round4 messages;
* each Round4 σ_k equals the partial signature issued from presignature k;
* the full-signing signature equals `combine` of those partials.

`emit_zig_vectors.py` checks the identity again when it merges the two files into one record.

Before writing, every file is self-checked with the `reverse` replicas
(`fixtures/shapes/self_check.json`):

| Shape | Πprm | Πmod / Πfac | Feldman σ | Πsch | Πenc-elg | Πelog ψ̃ / ψ′ | Πaff-g ψ / ψ̂ |
|---|---|---|---|---|---|---|---|
| n2t2 | 2 | 2 / 2 | 2 | 2 | 4 | 2 / 2 | 2 / 2 |
| n5t3 | 5 | 20 / 20 | 20 | 5 | 12 | 6 / 3 | 6 / 6 |
| n6t4 | 6 | 30 / 30 | 30 | 6 | 24 | 12 / 4 | 12 / 12 |

The table counts each presign/sign file once; ψ̂ is checked with X_j = λ_j·X_{S_j}.

```sh
# from this directory; needs the 6-party primes.json (committed)
hw run --slots 1 --name a5-shapes --timeout 3600 -- ./target/release/cggmp24-oracle shapes primes.json fixtures/shapes   # ~15 min
hw run --slots 1 --name a5-hd --timeout 1200 -- ./target/hd/release/cggmp24-oracle hd-shape fixtures/shapes                # ~40 s, hd build
python3 -I emit_zig_vectors.py   # testdata/shapes.json (committed) + fixtures/shapes/zig_full.json (gitignored)
```

### Files and the size budget

| File | Size | Committed | Content |
|---|---|---|---|
| `fixtures/shapes/<shape>_{aux_info,keygen,presign,sign}.json` | 18 MB in all (aux info n = 6: 8.9 MB) | no | full transcripts + outputs, crate serde |
| `fixtures/shapes/n5t3_hd_{keygen,presign,sign}.json` | ~0.6 MB | no | hd keygen (chain code) + signing with a path |
| `fixtures/shapes/zig_full.json` | 3.8 MB | no | every signer view of every shape, party n−1's whole aux-info view per shape, the hd shape |
| `src/testdata/shapes.json` | 385 KB | **yes** | primes 0..5, every keygen, the aux summaries, the signing records below |

The committed file holds what fits ≤ 400 KB of growth with `primes.json` (+5.3 KB). Measured
in base64: one signer pair costs ~26 KB (Πenc-elg ψ⁰/ψ¹ + Round 2's ψ, ψ̂, ψ̃ and four
ciphertexts); one aux-info party view costs ~185 KB per peer (Πprm + Πmod).
* **Keygen:** every shape, every party's view.
* **Aux info:** a summary per shape: round-1 commitments, echoes, ρ, and each decommitment
  without its Πprm (N, N̂, s, t, rho_bytes). The Zig test checks the echo hash, ρ, the
  parameters, and a party that accepts the echoes and blames a bad one. The proofs are
  checked only from `zig_full.json` (party n−1's view: HashCom, Πprm, Πmod, Πfac, output)
  and in the Zig → crate direction.
* **Signing:** every view of (2, 2) and (5, 3), and position 0 of (6, 4), i.e. keygen
  party 5. For a partial view the record keeps the messages *to* the viewers and, *from*
  them, only Round 2's Γ/F/F̂ (their own β, β̂).

### Crate → Zig (`src/shapes_test.zig`)

* Keygen: every party's view (`hd_test.keygenView`, now any n ≤ 8). It checks HashCom,
  echo, Feldman, Πsch, rid, x_i, the public shares, i and t.
* Signing: for each committed view, both paths over the one record (`signingViewAt`, now
  any t ≤ 8):
  * presign + `issuePartialSignature` + `combine` against the crate's public data, μ and
    partials;
  * round 4 + `finishSign` against the crate's Round4.
* Blame:
  * keygen: a tampered σ_{n−1,0}, decommitment or echo of party n − 1 → bit n − 1;
  * aux info: a bad echo of party n − 2 → bit n − 2;
  * signing: a tampered ψ̂ or ψ̃ of the last other position → that position's bit.
* With `CGGMP24_SHAPES_FULL=<abs path of fixtures/shapes/zig_full.json>` (and `--fresh`),
  the test "shapes FULL" runs the same checks over every signer view. It also checks party
  n−1's whole aux-info view per shape (including the Πfac proof of every Round 3 not
  addressed to it, and a tampered Πprm blamed on its sender), and the hd shape: keygen
  `.on` views, and
  presign/sign with the path from every view. Without the variable it is skipped.

### Zig → crate (`zig_run_test.zig` "zig-only shapes run" + `reverse-shapes`)

The (2, 2) run is part of every suite. The (5, 3) and (6, 4) runs (aux info with 5 and 6
Zig parties) run only when `CGGMP24_ZIG_TRANSCRIPT` or `CGGMP24_SHAPES_FULL` is set.

```sh
# from the repository root
mkdir -p .zig-cache/a5-run
CGGMP24_ZIG_TRANSCRIPT=$PWD/.zig-cache/a5-run CGGMP24_SHAPES_FULL=$PWD/modules/threshold_ecdsa/tools/cggmp24/fixtures/shapes/zig_full.json \
  ZIGLIBS_MODTEST_TIMEOUT=2400 hw run --slots 1 --name a5-zig --timeout 2700 -- scripts/modtest threshold_ecdsa -Dtest-filter=shapes --fresh
# from modules/threshold_ecdsa/tools/cggmp24
hw run --slots 1 --name a5-rev --timeout 3600 -- ./target/release/cggmp24-oracle reverse-shapes ../../../../.zig-cache/a5-run
```

`reverse-shapes` reads `zig_<shape>_{aux_info,keygen,presign,sign}.json` and runs the `reverse`
checks for each shape:
* aux info: echo, HashCom, Πprm + a tampered copy, Πmod and Πfac for all n(n−1) pairs, and
  the outputs as validated `AuxInfo`;
* keygen: echo, HashCom, deg F = t − 1, Feldman, Πsch, and the outputs as validated
  `IncompleteKeyShare` with i and min_signers;
* `KeyShare::from_parts` for all n parties;
* presign and sign: every Πenc-elg, Πelog and Πaff-g, ψ̂ with λ_j over the shape's signer
  list, δ·G = Σ Δ_j, Γ = Σ Γ_j, crate `combine` = the Zig signature, crate and k256 verify;
* the crate signs with the Zig key shares and the shape's signer list, both paths (rounds
  1–3 again asserted identical).

It writes `shapes_reverse_report.json` and prints `reverse-shapes: OK`.

### Hashes (one run)

Determinism: each of these files depends only on seeds and on `primes.json`, as the P0 files
do. A second byte-identical run was **not** repeated for these crate files. The Zig side was
repeated: the 12 `zig_<label>_*.json` files of the zig-only shapes run were byte-identical in
two runs, before and after the DataToSign API change (2026-12-06). `shapes_reverse_report.json`
was also identical across the two runs.

```
72461b551d67cf663a9f181604404edeff6c2bd2afb743dd1493a7c1955b4132  primes.json
69fb932526b9164d6d7a3c40227c7c245688b7e69926d2ef56cac5a61417ab86  fixtures/shapes/n2t2_aux_info.json
246c6eb91fcdd410f467d50891bfb03b1ad9039212c0168b6ce2689e7d602df0  fixtures/shapes/n2t2_keygen.json
2d75d8556b5cbf13b975b6230b8fb6ede906dfef2fd5833384732ff72813ec06  fixtures/shapes/n2t2_presign.json
28b010f475bcac4b01ab5d045e52be3f9d33e12dfbd663a2bf431aa661ca6dc3  fixtures/shapes/n2t2_sign.json
398fc0a1c7792f0868fa8dd6a6e5f6af39327f7fc8f68de42b15db2c2d71c9a3  fixtures/shapes/n5t3_aux_info.json
1396b7c260e9af6cea86f4fe98cf6c735a8f9f543c8d46547540ee10c49b58dc  fixtures/shapes/n5t3_hd_keygen.json
c1252409a307d6ac4d3cab0b5cfd019e5cc6b22a9dae8080fc1e4cf2c8a83942  fixtures/shapes/n5t3_hd_presign.json
bf5335cf6a9eff2fc70ba0b2556f74dc793defe7d0044bfeb7c2042a57c3520d  fixtures/shapes/n5t3_hd_self_check.json
a7e05afc78ff7dd4ca59915f9c97e56632a2a43e3f60f545a4a335ec007772f3  fixtures/shapes/n5t3_hd_sign.json
07cb6b4e55a1ff4f277ae8d9cb5c00ef2f833a02f05fd4e9bf4621c1cc53990d  fixtures/shapes/n5t3_keygen.json
1c80f85a7448ebec8469c5a63d5c2aae1409d2ffab086859eb244aa856ffdc52  fixtures/shapes/n5t3_presign.json
2f0c6f704a15517a6a52a5fb9e1aef2c6c605b4758f04149b9c698d88c516c10  fixtures/shapes/n5t3_sign.json
3aa05555fd7e3a3e8e4c422a5988ebee4f57f02c9ca6036a6e99982d0c684762  fixtures/shapes/n6t4_aux_info.json
56cfbf29176a3ac63fd3e1dbf02c48e509efe9ee56a2e89aba48e99d5e52adf3  fixtures/shapes/n6t4_keygen.json
2e45807684b763a8b1101b64bd6f7b68fa663fab43dd0dbe2a3a812d4be55f82  fixtures/shapes/n6t4_presign.json
2f83dec4b7879d6cf2b05f5a00892c6e9fe71c08e3e57797c71fccafb1682d40  fixtures/shapes/n6t4_sign.json
28efcb502b5c3106d6c3e777bcc3237a72c060b3caae32442ef27bc06e94a4b5  fixtures/shapes/zig_full.json
70051c8ed76b13d14fb95d4989f1351b454cf9b03974416ccf67f26de608e67c  ../../src/testdata/shapes.json
```

## P-B: share refresh (`--features refresh`, upstream WIP)

### The pin

cggmp24 0.7.0 has no key refresh (`lib.rs:28-30`). Upstream develops it in the crate
`cggmp24-key-refresh` **0.7.0-alpha.4**. That crate is not on crates.io, and its README
says: "Key refresh crate is Work In Progress! Its security was not yet properly validated.
Do not use it in production." It comes from the same repository, LFDT-Lockness/cggmp21
(MIT OR Apache-2.0, Dfns). It is pinned as a git dependency to the full commit hash:

| | |
|---|---|
| branch | `cggmp24/m` |
| commit | `04e1dd42afe3aad5d72348db730b0937411f7f66` (2026-12-03, "Merge pull request #251 from LFDT-Lockness/private-fix-aug26-alpha4"), resolved on 2026-12-06 with `git ls-remote` |
| crate | `cggmp24-key-refresh/` (threshold.rs, non_threshold.rs, utils.rs, errors.rs, lib.rs) |
| spec | `spec/main.tex` § Key Refresh (lines 2300-2526 at that commit): §t-of-n refresh, Remark on concurrent operations (line 2306) |

**Versions.** In the upstream workspace, the crate's path dependencies are cggmp24-keygen
0.7.0 and key-share 0.7.1. At the pinned commit, their `src/` trees (and those of cggmp24
and paillier-zk) are identical to the crates.io releases already vendored here
(`diff -r`, 2026-12-06). `Cargo.toml` therefore patches the git source
(`[patch."https://github.com/LFDT-Lockness/cggmp21"]`) back to those crates.io releases. The
graph has one key-share and one cggmp24-keygen (`cargo tree --offline --locked -i
key-share`), so a refreshed `IncompleteKeyShare` is the type that cggmp24 0.7.0 signs with.
The upstream workspace's own `[patch.crates-io.fast-paillier]` (a git branch) applies only
to the upstream workspace root, so it does not apply here.

**Lockfile and vendor tree.** The procedure was:

1. `cargo fetch --config net.offline=false` (with `CARGO_HOME=.cargo-home`). It added one
   package to `Cargo.lock`: `cggmp24-key-refresh 0.7.0-alpha.4
   (git+…?rev=04e1dd42…#04e1dd42…)`, plus its edge from the oracle.
2. `cargo vendor --locked --respect-source-config` into a scratch directory.
3. Only `vendor/cggmp24-key-refresh` was copied from that scratch directory. The other 119
   crates stay as reviewed in P0.
4. `.cargo/config.toml` gained the source replacement for the git source.

Every other dependency of the crate was already vendored and locked: digest, displaydoc,
futures-util, generic-ec(-zkp), hd-wallet, hex, rand_core 0.6.4, round-based, serde,
serde_with 2.3.3, sha2, thiserror 1.0.69, udigest.

### Foreign-code review of the new crate (2026-12-06, before the first build)

The only new crate is `cggmp24-key-refresh` (Lockness/Dfns, the same project as cggmp24).

| Check | Result |
|---|---|
| build script | none (`build = false` in the normalised manifest, no `build.rs`) |
| proc-macro | no; it uses the derives of crates already reviewed in P0 (udigest-derive, round-based-derive, serde_derive, serde_with_macros, displaydoc, thiserror-impl 1.x) |
| `unsafe` | none (`#![no_std]` crate, no `unsafe` block) |
| fs / net / process / env | none (`rg 'std::(fs\|net\|process\|env)\|include_\|env!\|Command'` empty) |
| new dependencies | none (the list above) |

Verdict: benign. It is a pure protocol crate: `run_threshold_key_refresh` and
`run_non_threshold_key_refresh` over round-based `Mpc`, plus message types and errors.

### Build, fixtures and the reverse check

```sh
# from this directory: build (offline, vendored, locked); the feature implies spof (+ hd)
hw run --slots 1 --name pb-cargo --timeout 3600 -- cargo build --release --offline --locked --features refresh --target-dir target/refresh
# crate -> Zig: writes threshold_ecdsa's committed share-refresh test data (~36 s for both shapes)
hw run --slots 1 --name pb-fix --timeout 1800 -- ./target/refresh/release/cggmp24-oracle refresh-fixtures primes.json ../../src/testdata/share_refresh.json
# Zig -> crate: from the repository root, then from this directory
mkdir -p .zig-cache/pb-zig-run
CGGMP24_ZIG_TRANSCRIPT=$PWD/.zig-cache/pb-zig-run hw run --slots 1 --name pb-zig -- scripts/modtest threshold_ecdsa -Dtest-filter=share_refresh --fresh
hw run --slots 1 --name pb-rev --timeout 1800 -- ./target/refresh/release/cggmp24-oracle refresh-reverse primes.json ../../../../.zig-cache/pb-zig-run
```

**Byte streams.** Every dealer and every party uses `rand_hash::HashRng<Sha256, &str>` over
its own seed string, the same byte stream `threshold_ecdsa.spof` uses.
- The crate's round 1 draws, in order: `y_ij` for every peer j (`SecretScalar::random`, 48
  bytes), `s_i1 … s_i,t−1` (`Scalar::random`), τ_i1 … τ_i,t−1
  (`prover_commits_ephemeral_secret`), `rid_i` (32 bytes) and `u_i` (32 bytes)
  (`threshold.rs:222-249`).
- The oracle replays each stream in that order and asserts that every Round2 equals the
  replayed values.
- A Zig `share_refresh.Party` on the same stream draws the same values, so the test drives
  the real `init`, with no KAT-only entry point.

| Shape | n | t | Dealer seed | Crate signing with the refreshed shares |
|---|---|---|---|---|
| `n3t2` | 3 | 2 | `zig-libs dkg share_refresh oracle: dealer n3t2` | signers [2, 0] |
| `n5t3` | 5 | 3 | `… dealer n5t3` | signers [1, 3, 4] (A5's shape) |

Party seeds are `zig-libs dkg share_refresh oracle: <shape> party <i>`; the execution ids are
`zig-libs dkg share_refresh oracle: <shape>`. The input keys come from the trusted dealer with
aux info from `primes.json` (parties 0..4), `hd_wallet(false)`. The seed strings keep the
name of the `dkg` module the fixture was made for (merged into `threshold_ecdsa` on
2026-12-07); renaming them would mean regenerating the fixture for nothing.

**`refresh-fixtures` asserts before it writes:**
- the draws above;
- every party's rid and public shares agree;
- the shared key is unchanged;
- `reconstruct_secret_key` of the new shares equals that of the dealt ones;
- every x_i and X_i changed;
- an old share with a new one interpolates to a wrong key;
- the crate signs with `KeyShare::from_parts(new core, unchanged aux)`, and the signature
  verifies (crate and k256).

`modules/threshold_ecdsa/src/testdata/share_refresh.json` (70 KB, committed) carries:
- the primes;
- per shape: the seeds, the input shares, each party's draws, every message as hex and as
  crate serde (`transcript`), the outputs (x*_i, X*, rid) and the crate's signature.

**`refresh-reverse <primes.json> <dir>`** reads `zig_refresh_{n3t2,n5t3}.json`, which the
test "share_refresh zig-only run" (`share_refresh_test.zig`) writes on its own streams
(`zig-libs dkg share_refresh zig run: …`).

| Check | How |
|---|---|
| wire format | every message deserialises into `cggmp24_key_refresh::threshold::Msg`; the outputs (written by `threshold_ecdsa.interop.writeSecret`) deserialise as validated `IncompleteKeyShare` |
| every view | for each party i, the crate's own `run_threshold_key_refresh`, on party i's stream and fed the Zig peers' messages (the transcript, in order), sends exactly the Zig party i's messages and outputs its key share (serde-equal) and rid |
| the key | the dealer's key (rebuilt from the seed) is the Zig input key; `reconstruct_secret_key` of the Zig shares is unchanged |
| tampering | party 0's crate view of party 1's changed decommitment / echo / masked share / Schnorr proof aborts with `InvalidDecommitment` / `Round1NotReliable` / `InvalidMaskedShare` / `InvalidSchnorrProof`, `faulty_party: 1` |
| signing | the crate signs with `from_parts(Zig refreshed share, unchanged aux)` (signers [2, 0] and [1, 3, 4]); crate + k256 verify |

Result 2026-12-06: `refresh-reverse: OK` (both shapes, 18 + 40 messages), report
`refresh_reverse_report.json` in the run directory.

Hashes (two `refresh-fixtures` runs byte-identical; the Zig files from one run):

```
e787f1f4a57acee5c0087a8e407136db7e2d18da2acb39504e53a1bce4c29b59  ../../src/testdata/share_refresh.json
b3a8cf2a28564f65e353f9428835044cf784c71f6b4c2d84eea0cdfadf79226a  zig_refresh_n3t2.json
8be7a9f88d11126034ae9cc8b4ff8a0c4bb4cca7b49add6e3eeb4808ea10ab2b  zig_refresh_n5t3.json
```

## Re-runs

The oracle is re-run in full when the module's code changes under a claim made here. Each run
re-fetches `vendor/` at the same pin (the recipe under [Commands](#commands-from-modulesthreshold_ecdsatoolscggmp24)),
builds the four binaries and runs every mode.

### 2026-12-21: after the `k256` point type and the refresh confirmation round

Module source at `06d561f3e` (2026-12-17); it includes the move of the secret multiplications
to the `k256` point type (2026-12-13) and the confirmation round of `refresh.Party` with the
session binding of `reshare` (2026-12-13), both after the last full run (2026-12-07). Crates as
pinned: cggmp24 0.7.0, cggmp24-keygen 0.7.0, key-share 0.7.1, paillier-zk 0.7.0, fast-paillier
0.4.0, generic-ec 0.5.2, hd-wallet 0.7.1, `cggmp24-key-refresh` 0.7.0-alpha.4 at `04e1dd42`;
cargo/rustc 1.93.1.

**Vendor review.** `Cargo.lock` unchanged; 120 crates. The 14 build scripts are the ones listed
in the review above. The tree has 14 proc-macro crates: the 13 above and `zerocopy-derive`, an
optional dependency of zerocopy that is in no feature build's resolved graph (`cargo tree -i
zerocopy-derive` prints nothing for the default, `hd`, `spof` and `refresh` builds), so nothing
of it is compiled. No `rug`, no `links`. `cggmp24-key-refresh`: `build = false`, no `unsafe`, no
fs/net/process/env.

| Mode | Build | Result |
|---|---|---|
| `primes` (6 parties) | default | byte-identical to the committed `primes.json` |
| `fixtures` | default | `encoding`, `params`, `proofs`, `protocols`, `full/{aux_info,keygen,presign,sign}`: all hashes as recorded below |
| `data-to-sign` | default | byte-identical to the committed `src/testdata/data_to_sign.json` |
| `shapes` | default | the 18 A5 files and `zig_full.json`: hashes as recorded in § A5 |
| `hd-fixtures` | hd | the 6 files: hashes as recorded in § P5 |
| `hd-shape` | hd | `hd-shape: OK`, hashes as recorded in § A5 |
| `spof-fixtures` | spof | byte-identical to the committed `src/testdata/spof.json` |
| `refresh-fixtures` | refresh | byte-identical to the committed `src/testdata/share_refresh.json` |
| `emit_zig_vectors.py`, `emit_serde_fixture.py` | | rewrite `vectors`, `protocols`, `hd`, `shapes` and `serde.json` byte-identical |
| `reverse` | default | `reverse: OK` |
| `hd-reverse` | hd | `hd-reverse: OK` |
| `refresh-reverse` | refresh | `refresh-reverse: OK` (both shapes) |
| `reverse-shapes` | default | `reverse-shapes: OK` ((2, 2), (5, 3), (6, 4)) |

The Zig side of the reverse modes is one run of the whole suite with both variables set
(`CGGMP24_ZIG_TRANSCRIPT=<dir> CGGMP24_SHAPES_FULL=<abs path of fixtures/shapes/zig_full.json>
ZIGLIBS_MODTEST_TIMEOUT=2700 scripts/modtest threshold_ecdsa --fresh`: 220 passed, 18 skipped,
14 min), which writes every `zig_*.json` the four modes read into one directory. The Zig
`zig_refresh_*.json` files differ from the hashes recorded on 2026-12-06. They are not pinned
anywhere and the cause was not looked into: the crate replays every view from them and accepts
them.

## What the spec leaves abstract and how the crate instantiates it

Paths are relative to `vendor/`. `H` is SHA-256 everywhere for suite::Secp256k1
(`cggmp24/src/suite.rs:202-210`, `cggmp24-keygen/src/suite.rs:95-100`).

### 1. `Encode[tag]` = udigest 0.2.4

This is a post-order stack encoding: the value comes first, then its length and type. Grammar:
`udigest/src/encoding.rs:92-118`. Constants: `encoding.rs:164-184`.

```
leaf      = bytes ‖ len(bytes) ‖ 0x03                          (LEAF)
leaf_ctx  = bytes ‖ len(bytes) ‖ tag ‖ len(tag) ‖ 0x04         (LEAF_CTX, tagged leaf)
list      = item_1 … item_k ‖ len(k) ‖ 0x01                    (LIST, k = number of items)
list_ctx  = item_1 … item_k ‖ len(k) ‖ tag ‖ len(tag) ‖ 0x02   (LIST_CTX, tagged list)
len(n)    = u32_be(n) ‖ 0x05                                   (n ≤ 2^32-1; BIGLEN 0x06 never occurs here)
```

Code: leaf at `encoding.rs:428-441`, list at `encoding.rs:507-520`, `encode_len` at
`encoding.rs:526-546`.

How each kind of value maps onto that grammar:

* **Struct.** A list of name/value pairs: `[name_1, value_1, …]`, so k = 2 × field count. A
  container tag `#[udigest(tag = …)]` turns the list into `list_ctx`. Code:
  `encoding.rs:325-358`, `udigest-derive/src/lib.rs:521-533`.
  * Field names are the Rust identifiers. Tuple-struct fields are `"0"`, `"1"`, …
    (`udigest-derive/src/lib.rs:705-709`).
  * Fields marked `#[udigest(as_bytes)]` become a plain leaf.
* **Enum.** A struct whose first pair is `"variant", <name>` (`encoding.rs:299-306`).
  `Option::None` = `["variant","None"]` and `Some(x)` = `["variant","Some","0",x]`
  (`udigest/src/lib.rs:461-474`).
* **Unsigned integer.** Big-endian with leading zero bytes stripped, so 0 is the **empty leaf**
  (`lib.rs:406-421`). `bool` is a u8, so `true` = leaf `01` and `false` = empty leaf.
  `usize`/`u64` encode the same way.
* **Signed integer.** 0 is the empty leaf. Otherwise the leaf is `[1 if positive else 0] ‖
  stripped |x|` (`lib.rs:372-404`).
* **`str`, `String`, `Bytes`.** A leaf of the raw bytes.
* **`Vec<T>`, `[T]`, tuple.** A *list* of the items. A `Vec<u8>` is therefore a list of one-byte
  leaves, not a byte string (`lib.rs:493-555`; fixture `vec_u8`).
* **`PhantomData`.** The empty list.

`udigest::hash::<D>(v)` = `D(encoding(v))` (`lib.rs:261-265`). `udigest::hash_iter` hashes a
list tagged `"udigest.list"` (`lib.rs:269-280`).

Worked example (fixture `execution_id`): `ExecutionId::new(b"eid")` is a struct with one
`as_bytes` field `id` (`cggmp24-keygen/src/execution_id.rs`):

```
69 64 | 00000002 05 | 03        "id"  leaf
65 69 64 | 00000003 05 | 03     "eid" leaf
00000002 05 | 01                list of 2 items
```

Domain types:

| Type | Encoding | Source |
|---|---|---|
| `Point<secp256k1>` | struct `["curve", "secp256k1", "point", compressed SEC1 33 bytes]`, untagged; the identity is 33 zero bytes | `generic-ec/src/point/mod.rs:230-241`, `generic-ec-curves/src/rust_crypto/point.rs:114-123` |
| `Scalar<secp256k1>` | struct `["curve", "secp256k1", "scalar", 32-byte BE]` | `generic-ec/src/scalar.rs:443-454` |
| `NonZero<T>` | derived tuple struct `["0", T]`; this is what `y: NonZero<Point>` in `SchnorrPok` hashes | `generic-ec/src/non_zero/definition.rs:16` |
| `schnorr_pok::Commit`, `Proof` | also tuple structs `["0", …]` | `generic-ec-zkp/src/schnorr_pok.rs:91-121` |
| `Integer` (paillier-zk / cggmp24 `encoding::Integer`) | leaf `[sign] ‖ magnitude_be`: sign `0x01` for x ≥ 0, `0x00` for x < 0; magnitude from num-bigint `to_bytes_be`, so **zero = `01 00`** (not empty) | `paillier-zk/src/common.rs:280-309`, `cggmp24/src/utils.rs` `mod encoding` |
| Paillier key in `Data` | `AnyEncryptionKey` is digested as the Integer N | `common.rs:301-307` |
| Ring-Pedersen `Aux` | `inline_struct!("paillier_zk.aux" { s, t, rsa_modulo })` (tagged struct, Integer fields) | `common.rs:75-82` |
| Hashes in messages (`commitment: digest::Output`) and κ-byte arrays (`rid`, `rho_bytes`, `decommit`) | leaves (`as_bytes`) | |

### 2. Challenge PRG `G` = `rand_hash::HashRng<Sha256, seed>` (rand_hash 0.1.1, `src/lib.rs:26-75`)

The spec says `G = H(Encode[tag](0, x…)) ‖ H(Encode[tag](1, x…)) ‖ …`. The crate puts the proof
tag on an inner *seed struct* and wraps it in an outer tagged struct with the counter:

```
seed  = inline_struct!("<proof tag>" { <fields in the per-proof order below> })
block_k = SHA-256( Encode( struct tag "dfns.rand_hash" { counter: k as u64, seed: seed } ) )
G = block_0 ‖ block_1 ‖ …          (bytes consumed in order, no skipping)
```

Note that `counter: 0` is the **empty leaf**. Fixture `prg[0].block_preimage_encoding`:

```
"counter" ‖ len ‖ 03 | <empty> 00000000 05 03 | "seed" … | <seed> | 00000004 05 | "dfns.rand_hash" 0000000e 05 | 02
```

The non-interactive challenge seeds:

| Proof | Seed tag | Field order | Source |
|---|---|---|---|
| Πenc | `paillier_zk.encryption_in_range.ni_challenge` | security, shared_state, aux, data, commitment | `paillier-zk/src/paillier_encryption_in_range.rs:350-367` |
| Πenc-elg | `paillier_zk.encryption_in_range_with_el_gamal.ni_challenge` | shared_state, aux, security, data, commitment | `…_with_el_gamal.rs:407-424` |
| Πaff-g | `paillier_zk.paillier_affine_operation_in_range.ni_challenge` | shared_state, aux, security, data, commitment | `paillier_affine_operation_in_range.rs:554-572` |
| Πelog | `paillier_zk.dlog_with_el_gamal.ni_challenge` | shared_state, data, commitment | `dlog_with_el_gamal_commitment.rs:256-269` |
| Πmod | `paillier_zk.blum_modulus.ni_challenge` | security, shared_state, data, commitment | `paillier_blum_modulus.rs:318-333` |
| Πfac | `paillier_zk.no_small_factor.ni_challenge` | shared_state, security, aux, data, commitment | `no_small_factor.rs:384-401` |
| Πprm | `dfns.ring_pedersen_parameters.seed` (derived struct) | shared_state, security_params, hat_N, s, t, commitment | `cggmp24/src/zk/ring_pedersen_parameters.rs:30-62` |
| Πsch | none (hash-to-scalar of a tagged struct) | `dfns.cggmp24.keygen.threshold.schnorr_pok` { sid, prover, rid (bytes), y: NonZero<Point>, h: Point } | `cggmp24-keygen/src/threshold.rs:113-123, 389-397` |

The `Data` / `Commitment` / `SecurityParams` structs are derived (untagged, fields in
declaration order). `security` for Πenc includes `q` as an Integer.

The shared states (`shared_state` in the table above) are tagged structs:

* Signing (`cggmp24/src/signing.rs:409-452`):
  * `dfns.cggmp24.signing.proof_enc {sid, prover: u16, num: u8}` for ψ⁰ (num = 0) and ψ¹
    (num = 1);
  * `dfns.cggmp24.signing.proof_psi {sid, prover, hat: bool}`;
  * `dfns.cggmp24.signing.proof_elog {sid, prover, prime: bool}`.
* Aux info (`cggmp24/src/key_refresh/aux_only.rs:98-143`):
  * `dfns.cggmp24.aux_gen.proof_prm {sid, prover}`;
  * `…proof_mod {sid, rho (bytes), prover}`;
  * `…proof_fac {sid, rho (bytes), prover}`.

  Here ρ is the XOR of all parties' `rho_bytes` (κ = 32 bytes).
* In signing, `prover` is the index among the **signers** (0..t−1), not the keygen index.

Other uses of `udigest::hash` with `H` = SHA-256:

* Hash commitments: `HashCom {sid, prover/party_index, decommitment}`, with tags
  `dfns.cggmp24.aux_gen.hash_commitment` and `dfns.cggmp24.keygen.threshold.hash_commitment`.
* Message structs that get hashed are tagged too: `dfns.cggmp24.keygen.threshold.round1`,
  `…round2_broad` (the decommitment, `threshold.rs:49-75`), `dfns.cggmp24.aux_gen.round1` and
  `…round2` (`aux_only.rs:46-70`), and `dfns.cggmp24.signing.round1` (`signing.rs:328`).
* Echo/reliability rounds: `udigest::hash_iter` over `Echo {sid, commitment|ciphertexts}`, tags
  `…echo_round`. Reliable broadcast is enforced by default, which adds one round to every
  protocol.

### 3. Hash-to-scalar

`Scalar::from_hash::<Sha256>(v)` = `NonZero<Scalar>::random(HashRng(v))`
(`generic-ec/src/scalar.rs:198-202`, `non_zero/mod.rs:83-96`):

1. Read **48 bytes** from G.
2. Read them as a big-endian integer and reduce mod q
   (`generic-ec-curves/src/rust_crypto/scalar.rs:88-98`).
3. If the result is zero, take the next 48 bytes (at most 100 tries).

Used for:

* the Schnorr challenge;
* the presignature rerandomizer
  `μ = NonZero::from_hash(PresignatureRerandomization{Gamma: NonZero<Point>, message_to_sign: Scalar})`
  (tag `dfns.cggmp24.signing.presig-rerandomization`, `signing.rs:1527-1546`);
* the Πelog challenge (`Scalar::random(G)`, the same 48-byte rule).

`DataToSign::digest(m) = Scalar::from_be_bytes_mod_order(SHA-256(m))` (`signing.rs:48-52`).

### 4. Sampling integers from `G` (num-bigint backend; this is the part P1 must copy exactly)

**`random_below(B)`** (`fast-paillier/src/backend/num_bigint.rs:262-275`):

* If `B` is a power of two, 2^k, use `random_bits(k)`.
* Otherwise use `rand::Rng::gen_range(0..B)`, which is num-bigint `gen_biguint_below(B)`
  (`num-bigint/src/bigrand.rs:113-122`):

  ```
  bits = bit_length(B);
  loop {
      n = gen_biguint(bits);
      if n < B { return n }
  }
  ```

  `gen_biguint(bits)` (`bigrand.rs:42-50, 63-84`):
  * fill ⌈bits/32⌉ u32 words with `rng.fill(&mut [u32])`. That takes 4·words bytes from G, and
    each word is read **little-endian** (`rand/src/rng.rs:345-392`);
  * word 0 is the **least** significant;
  * the top word is shifted right by `32 − bits mod 32` when `bits mod 32 ≠ 0`.

  Net effect: take 4·⌈bits/32⌉ bytes, read them as one little-endian integer, keep the low
  `bits` bits, and reject until the value is < B.
* `random_bits(k)` is the same `gen_biguint(k)` with no rejection.

**`from_rng_half_pm(R)`** (`paillier-zk/src/common.rs:198-226`):

* R odd (q): `random_below(R) − (R−1)/2`, so e ∈ [−(q−1)/2, (q−1)/2]. This is the challenge of
  Πenc, Πenc-elg and Πaff-g.
* R even (2^ℓ for Πfac): `random_below(R+1) − R/2`, so e ∈ [−2^(ℓ−1), 2^(ℓ−1)].

**Πmod challenge.** `y_i = sample_in_mult_group_of(G, N)`, m times. Each `y_i` comes from
`random_below(N)` repeated until `gcd(y, N) = 1` (`fast-paillier/src/backend.rs:78-92`).

**Πprm challenge.** m bits from `next_u32()`. Each word is 4 bytes of G read little-endian
(`rand_core-0.6.4/src/impls.rs:159-163`), and its bits are taken MSB first
(`ring_pedersen_parameters.rs:64-77`).

Prover-side sampling uses the same primitives from the party's ChaCha20Rng: `from_rng_half_pm`
for α, μ, γ, β, `sample_in_mult_group_of` for nonces, `random_below(N)` for r, s.
`proofs.json` records the resulting private commitments, so P2 does not need to reproduce
ChaCha20 or this sampling to check prove/verify byte for byte.

### 5. Proofs and bounds used by cggmp24 0.7.0

| Phase | Proofs |
|---|---|
| Aux info | Πprm (cggmp24's own, m = 128), Πmod (m = 128), Πfac (ℓ = 256, ε = 512) |
| Threshold keygen | Πsch (Schnorr PoK); Feldman VSS; commitments via `HashCom` |
| Presign / sign | Πenc-elg ψ⁰/ψ¹ (round 1), Πelog ψ̃ (round 2, h = G), Πaff-g ψ/ψ̂ (round 2, l_x = ℓ = 256, l_y = ℓ′ = 1280), Πelog ψ′ (round 3, h = Γ) |

Plain Πenc is **not** used by any protocol in 0.7.0. It is kept in `proofs.json` only as a KAT.
The verifier-side upper bounds (`is_in_half_pm` checks) are inside each `interactive::verify`.

### 6. Parameters (`fixtures/params.json`)

SecurityLevel128 with suite::Secp256k1 and SHA-256:

* κ = 256 bits (`KappaBytes` = 32);
* Paillier and ring-Pedersen primes are 1536 bits, so N is 3072 bits;
* accepted N: 3071..3072 bits, odd and positive;
* ε = 512, ℓ = 256, ℓ′ = 1280, m = 128;
* β, β̂ ∈ ±2^ℓ′;
* `max_exponents_size` = (2304, 3843).

SecurityLevel192 (used for secp384r1) exists but is not exercised here.

## Not covered (and why)

* **Key refresh in 0.7.0.** `cggmp24/src/key_refresh.rs` in 0.7.0 implements only aux-info
  generation, and the crate README says that key refresh is not supported. Share refresh comes
  from the separate upstream WIP crate: see [P-B](#p-b-share-refresh---features-refresh-upstream-wip).
  The crate's non-threshold (n-out-of-n) refresh is not fixtured, because `CoreKeyShare` has no
  additive form.
* **Identifiable abort.** Not implemented by the crate.
* **HD wallets** in the default build. They have their own build and modes: see
  [P5: HD wallets](#p5-hd-wallets).
* **Non-threshold (n-out-of-n) keygen** (`cggmp24-keygen/src/non_threshold.rs`). The A5
  shape (2, 2) is t = n *threshold* keygen, not the n-out-of-n protocol. The trusted-dealer /
  `spof` paths have their own build and mode: see
  [Trusted dealer and key export](#trusted-dealer-and-key-export-spof-fixtures---features-spof).
* **ψ̂ (`hat_psi`) re-verification from the crate's transcripts.** The crate itself verified
  it during the run, and the Zig signer verifies it in the direction-1 tests; the `reverse`
  mode re-verifies the Zig-produced ψ̂ with the crate's verifier.

## Fixture hashes (two runs, identical)

Second run: `target/run2/` with the same binary. `primes.json` was regenerated there from the
seeds as well. `aux_info.json` is not committed, but its hash is listed so a regenerated copy
can be checked.

```
bcf30f1b35569de5e14a1d8c6cb671e5ff4abcdd7035de6e82fe9ef8f2a8a89c  primes.json
ce2595a2417f083701ca18d88cafd58521c8a9f937d3f11504f8ece2c65982e2  fixtures/encoding.json
38f12ee8632981eeefdc45aafd39422a367d75a5fa0a7ef29f6e3c2a87d80e52  fixtures/params.json
f68a67ef727c8cf280f4e3f6ecb80f7be3f2a7a117fb564a35fc75ed6a753745  fixtures/proofs.json
6c73e76fec9e792d96303a8a06e43307ecd493bef0607d5ec50db9b23ed8b19b  fixtures/protocols.json
8e7c8c3fcc2e98a36c7bc1c6d6dcac32d2b4fcc5dadc45cf0f6c5b8091ed1cd5  fixtures/full/aux_info.json
8172c7f197767b05f2806e33655c1c03b3012be11ebb2b68828507b4ed46a86d  fixtures/full/keygen.json
57fae85f9f81da529fc807d6cbb97f397e6afcc5a0f03324392eed6d8b11f106  fixtures/full/presign.json
fb33f3e6d61bc4ce594b80552721f77edf78d2c562bdcec4c0cf86a612db275b  fixtures/full/sign.json
```
