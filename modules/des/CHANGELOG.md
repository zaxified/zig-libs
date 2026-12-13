# des — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-13** — **ADDITIVE:** `encryptCbc`, `encryptEcb`, `decryptEcb` and `Cbc` (`init(iv)`, `encrypt`, `decrypt`: one-direction CBC state, so pieces of whole blocks chain exactly as one call), in place, for `Des` and `TripleDes` by value or pointer; `decryptCbc` now runs on `Cbc` (same behaviour). A length that is not a multiple of 8 gives `error.InvalidLength` and changes nothing. Tests: OpenSSL ECB vectors (`tools/vectors.sh` extended; the CBC vectors are byte-identical), the FIPS 81 worked example, encryptCbc against the oracle, every split of 1..6 blocks. DES stays legacy-only (module doc).
- **2026-12-08** — **ADDITIVE:** `isWeakKeyInto(key: *const [8]u8)`, the pointer twin of `isWeakKey` (which now delegates); `check-secret-api` markers on `Des`/`TripleDes` `init*` (no burn by design, probed by `stackprobe_test.zig`).
- **2026-12-05** — **ADDITIVE:** `TripleDes.init2` (two-key EDE2, `k3 = k1`), `isWeakKey` (4 weak + 12 semi-weak keys, parity bits ignored, constant time) and `unpadPkcs7` / `PaddingError` (8-byte blocks, branch-free like `aescbc.unpadPkcs7`). Tests: EDE2 against a composition of single DES, all 16 weak keys by name and by behaviour (involution / pair inverse), every PKCS#7 reject path. `Des.initInto`, `TripleDes.initInto`, `TripleDes.init2Into` (round keys written into the caller's struct, key by pointer): the new dead-stack probe (`src/stackprobe_test.zig`) found the by-value `init`'s local round-key array on the dead stack; `init`/`init2` now wrap these.
- **2026-12-02** — `src/testdata/openssl_vectors.zig` carries its SPDX line (and `tools/vectors.sh` writes it); NOTICE line 1 corrected to `provenance note` (it carries no condition).
- **2026-12-02** — **ADDITIVE:** new module `des` (LEGACY): `Des` (FIPS 46-3), `TripleDes` (three-key EDE, SP 800-67 Rev. 2) with `init`/`encryptBlock`/`decryptBlock`/`wipe`, and `decryptCbc` (in place, generic over both) for reading old OpenSSL `DES-EDE3-CBC` encrypted PEM keys. Constant time (masked full-scan S-boxes, fixed bit moves). Tests: DES validation known answers, 12 + 12 `openssl` CLI vectors (`tools/vectors.sh`), round trips, length errors.
