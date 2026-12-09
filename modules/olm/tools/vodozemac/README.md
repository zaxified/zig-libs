# vodozemac — differential oracle for `olm`

A Rust program around [vodozemac](https://github.com/matrix-org/vodozemac)
**=0.12.0** (Apache-2.0) that plays one side of an Olm conversation against
this module. Direction A: vodozemac is Alice, the Zig module is Bob. Direction B:
the Zig module is Alice, vodozemac is Bob. Each scenario (`a_otk`, `a_fb`,
`b_otk`, `b_fb`: one-time key / fallback key) is five stages, alternating:

    a_*   0_zig  1_voz  2_zig  3_voz  4_zig      (Zig makes Bob's account first)
    b_*   0_voz  1_zig  2_voz  3_zig  4_voz      (vodozemac makes Bob's account first)

Scenario `dehydr` (MSC3814 dehydrated devices): `d0` (vodozemac dehydrates a device and a
vodozemac Alice sends it three pre-key messages), Zig stage 1 (rehydrates it, compares the keys,
decrypts; dehydrates a Zig device that a Zig Alice writes to), `d2` (vodozemac rehydrates the Zig
device, compares the keys, decrypts, and opens a session to its fallback key too).

Pickle import (scenario `pickles`, one `fixtures.json`): `e0` builds accounts and five
session states (sending chain only, inactive, skipped keys, active with two chains, inactive
with two chains), writes each as serde JSON and as `encrypt(&key)` text with the peer's
continuation messages, the deterministic next message and the peer's pickle; `e1` restores the
peers and decrypts `zig_out.json`, the messages the Zig sessions imported from those pickles made
(`OLM_PICKLE_OUT=<fixture dir> scripts/modtest olm --fresh` writes it, then `stage.sh e1 pickles`).

Messages are pre-key messages until the first reply; delivery is out of order
in both directions; both sides verify the other's Ed25519 signature; session ids
and the one-time key accounting are compared. Fixtures go to
`../../src/testdata/vodozemac/<scenario>/` (throwaway keys; random, so a
regeneration changes every byte, and the committed set is self-consistent).

## Pinned versions and licences

`Cargo.toml` pins `vodozemac = "=0.12.0"` (`default-features = false`; the
experimental session config is NOT enabled) and `serde_json`. `Cargo.lock` is
committed (79 registry crates, checksummed); builds use only the vendored
sources (`.cargo/config.toml`: source replacement to `vendor/`, `net.offline`).
`vendor/` and `target/` are git-ignored: recreate with
`cargo vendor --locked vendor/` (temporarily move `.cargo/config.toml` away, it
points at `vendor/`). Some vendored crates carry LGPL-mentioning metadata files
(r-efi AUTHORS, a dual-licence notice); `check-copyleft` skips `vendor/` and `target/`
beside a `Cargo.toml`, so the tree may stay.

* Licences: all MIT / Apache-2.0 / BSD-3-Clause / Unlicense / Unicode-3.0;
  r-efi lists LGPL-2.1-or-later as one option of an OR (UEFI targets only, not
  compiled here). No crate has a `links` key; no native library.
* Build scripts (11: anyhow, thiserror, serde, serde_core, serde_json, zmij, libc,
  proc-macro2, quote, getrandom, curve25519-dalek) and proc-macros were read
  before the first build (2026-12-06): `rustc --version` probes, cfg selection,
  one `OUT_DIR` file; no network, no other commands.
* vodozemac 0.12.0 declares `rust-version = 1.96`; the toolchain pinned here is
  older, so build with `--ignore-rust-version` (it compiled with rustc 1.93.1).

## Reproduce

```
cd modules/olm/tools/vodozemac
hw run --slots 1 --timeout 3600 -- cargo build --release --offline --locked --ignore-rust-version
OLM_INTEROP_LIVE=$PWD scripts/modtest olm --fresh      # from the repo root: all four scenarios, live
```

The live test (`src/interop_test.zig`, skipped unless `OLM_INTEROP_LIVE` is set)
runs the Zig stages in-process and calls `stage.sh <stage> <scenario> [otk|fallback]`
for vodozemac's. vodozemac's own state between stages is `voz_state.json` in each
scenario directory (its serde pickles, plaintext). Without the variable the
default tests replay the committed fixtures: the Zig side loads the state it
committed and decrypts what vodozemac produced.
