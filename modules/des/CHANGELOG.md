# des — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-02** — `src/testdata/openssl_vectors.zig` carries its SPDX line (and `tools/vectors.sh` writes it); NOTICE line 1 corrected to `provenance note` (it carries no condition).
- **2026-12-02** — **ADDITIVE:** new module `des` (LEGACY): `Des` (FIPS 46-3), `TripleDes` (three-key EDE, SP 800-67 Rev. 2) with `init`/`encryptBlock`/`decryptBlock`/`wipe`, and `decryptCbc` (in place, generic over both) for reading old OpenSSL `DES-EDE3-CBC` encrypted PEM keys. Constant time (masked full-scan S-boxes, fixed bit moves). Tests: DES validation known answers, 12 + 12 `openssl` CLI vectors (`tools/vectors.sh`), round trips, length errors.
