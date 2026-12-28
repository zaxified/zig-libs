# x509 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-28** — **API addition:** `policy.checkWithin(gpa, path, opts, work)` with `policy.Work`: `policy.check` whose
  two caps hold over several calls that share one `work`.
- **2026-12-28** — **SECURITY:** a wildcard dNSName that covers an excluded host is refused with
  `NameConstraintViolated`. Before, a CA barred from `bar.example.com` could issue `*.example.com`, and `verifyChain`
  accepted that certificate for `bar.example.com` (the same defect as Go's CVE-2025-61727). Applies to
  `checkNameConstraints` too. New `names.wildcardCovers`. Found with C2SP x509-limbo.
- **2026-12-28** — **BEHAVIOURAL:** `verifyChain` / `verifyChainPath` backtrack over a complete path that fails
  pathLenConstraint, name constraints, policies or EKU, and accept another path that passes, as Go does. Before, the
  first path decided, so a chain with a cross-signed intermediate could be refused. When no path passes, the error is
  that of the first one refused, and `Options.diagnostics` describes that path. `Options.max_constraint_comparisons` and
  the two caps of `policy.Options` now bound one call over all paths tried, and a certificate sent twice is tried once
  per link. `buildPath` still returns the first path found.
- **2026-12-28** — **BEHAVIOURAL:** signatures under a P-384 key are verified by `p384` and under an Ed25519 key by
  `ct25519`, both in chains and of CRLs; std did it before. Two kinds of signature that std took are refused with
  `CertificateSignatureInvalid`, as OpenSSL, BoringSSL and Go refuse them: a P-384 signature that is not DER (an INTEGER
  with a needless leading zero or without its sign octet; possible in about one signature of 128, from an encoder that
  does not write DER) and an Ed25519 signature that satisfies only the cofactored equation (only the holder of the key can
  make one, and no RFC 8032 signer does). **Performance:** a link under a P-384 key takes a fifth of the time; every
  Let's Encrypt ECDSA intermediate has such an issuer. New dependencies `p384` and `ct25519`.
- **2026-12-28** — **ADDITIVE:** `verifyParsedLink(subject, issuer, now_sec)`: issuer name, validity window and signature
  of one link that std has parsed, with the verdict `verifyChain` gives it. For a self-signed certificate it is called with
  the certificate twice.
- **2026-12-25** — Fix: chain verification used several hundred KiB of the caller's stack for every chain, ML-DSA or not
  (ReleaseFast, x86_64: a two-link ECDSA chain 360 KB, now 33 KB; ML-DSA-87 571 KB, now 329 KB), because std's ML-DSA
  locals were inlined into the path builder's frame. The check of each parameter set is now a function of its own. No
  change in what verifies. Since tag 2026-08-24.
- **2026-12-25** — **BEHAVIOURAL:** a certificate whose public key's AlgorithmIdentifier carries wrong `parameters` is refused with `CertificateFieldHasWrongDataType`, as Go's `crypto/x509` does: rsaEncryption must have exactly NULL (absent is refused too), Ed25519, ML-DSA and SLH-DSA must have none, RSASSA-PSS none or a SEQUENCE. They were read past. Applies wherever this module walks a certificate (chain, anchors, links, `certValidity`, `certSerialAndIssuer`). A caller that reads the certificate before comparing keys now reports it as malformed rather than as a key mismatch (`acme`'s `checkPair`: `MalformedChain`).
- **2026-12-25** — **BEHAVIOURAL:** refused now, as Go refuses them: bytes after the parameters of an
  AlgorithmIdentifier or after a keyUsage, basicConstraints, subjectAltName or extKeyUsage value; signature
  parameters other than NULL or absent for PKCS#1 v1.5 RSA and ECDSA; a nameConstraints value with no
  subtree, an empty list, an unknown, repeated or out-of-order member.
- **2026-12-25** — **ADDITIVE:** `Options.distrusted_spki`, SHA-256 digests of SubjectPublicKeyInfo values that
  path building never uses as intermediate or trust anchor.
- **2026-12-23** — **SECURITY:** the policy graph and the duplicate check of `policy.check` hash
  policy OIDs under a secret key (`keyedhash`). Before, a certificate listing OIDs chosen to
  collide under the fixed hash of `std` cost time in the square of their number. In
  `verifyChain` the certificates are those of a path that already reached a trust anchor, so it
  took a CA under an anchor; a direct caller of `policy.check` was open to whoever wrote the
  certificate. New dependency `keyedhash`.
- **2026-12-04** — **Fix:** `verifyChain` refused (`NoTrustedPath`) a certificate whose OWN key is post-quantum (ML-DSA, SLH-DSA) when its issuer signs it with a classical algorithm — the shape a CA issuing ML-DSA certificate keys from an ECDSA hierarchy produces. std's parse cannot name the subject's key OID; the link now builds the subject's view from this module's own certificate walk (`partialSubjectParsed`, the subject-side twin of the issuer fallback) for exactly that error on a key std cannot name, and still checks the issuer name, both ends of the validity window and the signature; host name and EKU walks are unchanged. Any other parse error still fails. Fixtures `src/data/mixed/` (P-256 root → P-384 intermediate → ML-DSA-65 and SLH-DSA-SHA2-128s leaves) from `tools/gen_mixed_pq_fixtures.sh`, accepted by `openssl verify` 3.5.5 first.
- **2026-11-21** — **Behaviour change:** `safe.safeCertificate` / `validateForStdParse` (and so `verifyChain`) no longer require the CONTENT of every extension's extnValue to be DER this walk accepts — only for id-ce (2.5.29.*) and id-pe (1.3.6.1.5.5.7.1.*) extensions and for an extension whose first element is not an OID. Other extension values are opaque, as std (`Certificate.parse` skips an unknown OID) and Go's crypto/x509 (`Extension.Value`) treat them; the Extension, extnID, critical flag and extnValue header are still checked. Certificates that were refused before, such as Android Keystore attestation certificates (high-tag-number fields in KeyDescription), are now accepted.

- **2026-11-21** — **Added:** `Options.diagnostics` (`?*Diagnostics`, default `null`): when set, path building records the deepest failing link (depth, subject, rejected issuer candidate, cause), so a `NoTrustedPath` that collapsed several same-subject candidates can be explained. Adds a field with a default to `Options`; nothing else changes.
- **2026-11-20** — **Behaviour change (source-breaking error set):** a certificate whose serialNumber is empty, not minimally encoded, negative or not an INTEGER is refused, as Go's `x509.ParseCertificate` refuses it (`cryptobyte.ReadASN1Integer`; negative serials since Go 1.23). `safe.validateForStdParse` / `safeCertificate` return the new `safe.Error.InvalidSerialNumber` (an exhaustive `switch` over `safe.Error` needs the arm); `verifyChain`, `certSerialAndIssuer` and `certValidity` return `CertificateFieldHasInvalidLength` (`CertificateFieldHasWrongDataType` for a non-INTEGER). New `safe.validSerialNumber(content)`. Zero stays accepted, as in Go.
- **2026-11-19** — **NO CONSUMER-VISIBLE CHANGE:** `policy.decode`'s duplicate-policy check is linear in a certificate's policy count (was quadratic); the accepted and refused sets are unchanged (new test: 3000 distinct policies pass, a repeated one is refused anywhere). The other quadratic leftovers of the no-panic sweep are settled in the SPEC backlog (kept, with reasons).
- **2026-11-19** — **Behaviour change (via `rsa`):** RSA public keys under 1024 bits are refused wherever x509 parses them through `rsa.PublicKey` (was 512). Test certificate key is 1024 bits.

- **2026-10-28** — **No-panic sweep** (owner rule for grade 1–2; independent review, report outside the repo; no peer-chain panic found — the chain has been guarded since 2026-10-10). **Fix (data, std's unchecked parser):** trust anchors, and the issuer `verifySignedBy` / `crl.checkRevocation` take, reached std's `Certificate.parse` without `validateForStdParse`: an anchor whose RSA key header promised more than the key held made std's `rsa.PublicKey.parseDer` read past it (an index panic; an out-of-bounds read in ReleaseFast) — both guarded now, once per certificate per call (~0.5 µs against ~140 µs for a P-256 chain). **Fix (work amplification):** the duplicate-extension check is quadratic, and a 64 KiB certificate holds ~9,000 extensions (~44 million element parses per candidate issuer, up to 100 candidates): more than `extensions.max_extensions` (128, new) is `CertificateFieldHasInvalidLength` (Go has no limit); `policy.check` rebuilt the mapped set once per mapping, cubic in a CA's `policyMappings` count with quadratic arena memory — once per issuer-domain policy now, and its scanning work is charged to `policy.Options.max_steps` (new, default 10,000,000; over it `PolicyGraphTooLarge`). **Fix (caller contract):** `parseElement` refuses an element ending past 4 GiB (std's offsets are u32), `subtreeIterator` no longer `@intCast`s a >4 GiB length, the policy edge counter saturates. Documented: `SignedData` comes from `crl.parse`. Remaining uncharged quadratic work → Backlog. Tests: "no-panic sweep 2026-10-28 F1/F3/F5…".

- **2026-10-28** — Card: `Downstream consumer: yes` — the web-server consumer imports it (it has since the TLS move of 2026-10-19; the card was not updated).

- **2026-10-26** — **NO CONSUMER-VISIBLE CHANGE:** delta audit of the speed work: the parse memo's slots start `null` (they were `undefined` and reset on use), tests that `VerifiedChain.leaf` is the leaf's own parse and that an extnID which is not an OBJECT IDENTIFIER is refused. Card A1, grade 1.


- **2026-10-26** — **NO CONSUMER-VISIBLE CHANGE:** faster chain verification, same verdicts. One `verifyChain` / `verifyChainPath` call parses each certificate once (a per-call memo of `parseShape` and std's `Certificate.parse`: 5 std parses of a three-certificate chain became 3), and `extensions.ExtensionIterator` names an extension without std's `StaticStringMap` lookup (`extensions.extensionId`, pinned to std's map by a test over every three-octet OID under 2.5). bench-x509 RSA-2048 chain 71 → 65 µs, mixed 72 → 65 µs (1.33–1.35× rustls-webpki, was 1.49–1.51×).



- **2026-10-26** — **Fix (BEHAVIOUR CHANGE):** a basicConstraints pathLenConstraint that is negative (top bit set: `0x80` read as 128) or wider than 32 bits (`01 00 00 00 00` lost its top octet and read as 0) is now `CertificateFieldHasInvalidLength`; `00 ff ff ff ff` still reads as 2^32-1. Found by the 2026-10-26 audit. Plus the tests its mutation run asked for (`src/chain_test.zig` "audit 2026-10-26: …", built on a new test-only certificate writer `src/certgen_test.zig`): a trust anchor's own nameConstraints, inclusive validity bounds, `max_intermediates`, RSASSA-PSS over SHA-1, an explicit cA FALSE, an empty extendedKeyUsage under `required_eku`, a non-minimal CRL entry serial, GeneralName tags past [8], bytes after a SAN, an IPv6 host that is not the IPv4-mapped form.

- **2026-10-26** — **Fix (BEHAVIOUR CHANGE):** (name-constraints bypass; a constrained subordinate CA) directoryName constraints compared attribute values byte for byte, so under an excluded `O=Evil Org` a sub-CA could issue `O=evil org`, `O=Evil  Org`, or the same text as a PrintableString/TeletexString/BMPString instead of a UTF8String, and the chain verified; an unreadable subject or SAN directoryName (invalid UTF-8, an RDN that is not a SET) counted as outside, so an excluded subtree let it through too. `names.matchDirectory` now compares RDNs as RFC 5280 §7.1 asks, as OpenSSL canonicalises them (every directory string type read as Unicode, leading/trailing white space dropped, inner runs one space, ASCII case folded; a multi-valued RDN as a set) and returns `Match` — `unsupported` when either side cannot be read, which an excluded subtree rejects and a permitted one does not admit. A permitted directoryName now also admits those spellings. Public signature change: `matchDirectory` returns `Match`, not `bool`. Tests in `src/names.zig` and `src/chain_test.zig` ("directoryName values compare as RFC 5280 §7.1 prepared strings …"); the stand-in test that fed OCTET STRINGs as RDNs uses real RDNs.


- **2026-10-22** — **Added:** `parseSpki` (`safe.parseSpki`): a bare DER SubjectPublicKeyInfo
  — an RFC 7250 raw public key, a PEM `PUBLIC KEY` body — parsed to the same `Spki` `spkiOf`
  returns for a certificate's (exactly one well-formed TLV). `spkiOf` now shares that walk
  (`spkiAt`); its errors are unchanged. For `tlsserver`'s raw public keys.

- **2026-10-19** — **Fix (BEHAVIOUR CHANGE):** (name-constraints bypass) directoryName constraints compared a constraint's whole `Name` (`[4] EXPLICIT Name`, a SEQUENCE) with the certificate subject's RDN content as given, so on real certificates an excluded directoryName never matched (bypass) and a permitted one refused every subject. `names.match` now compares RDN sequences on both sides (`rdnSequence`: a value that is exactly one SEQUENCE is unwrapped; SAN directoryName entries likewise). A chain whose CA carries a permitted directoryName now verifies when the subject is inside it. Test in `src/chain_test.zig` ("a real directoryName constraint …"), real DER; the earlier test fed RDNs straight inside `[4]`, a shape no certificate has.

- **2026-10-19** — **Fix (BEHAVIOUR CHANGE):** (name-constraints bypass) the permitted subtrees of the CAs on a path were walked as one union (`checkOneName` over all accumulated blobs), so a CA constrained to `example.org` could issue a sub-CA permitting `evil.com` and a leaf for `www.evil.com` verified. Now they intersect as RFC 5280 §6.1.4 (g)(1) and Go require: every CA's permitted set that restricts the name's type must admit it (entries inside one CA's set are still alternatives; excluded subtrees stay a union; types a CA does not restrict stay unrestricted). A chain that relied on the union is now `NameConstraintViolated`. Test in `src/chain_test.zig` ("permitted subtrees of successive CAs intersect …"); negative control checked (the union walk fails it).

- **2026-10-19** — **Fix:** (remote CPU exhaustion; peer or on-path attacker, no trusted key needed) path building had no bound on the signature checks of its backtracking search: a chain of n self-made CAs sharing one DN and one key made `verifyChain` verify about e·n! links (leaf + 8 CAs through `tlsclient`: ~10^5 Ed25519/ECDSA verifications per handshake, seconds of CPU). Now at most 100 signature checks per call, as Go (`maxChainSignatureChecks`); past it `ChainTooLong` / `NoTrustedPath`. No API change. Tests in `src/chain.zig`: the adversarial chain stops within the bound (negative control: 1956 checks without it), and a chain needing backtracking past a failing same-DN candidate still verifies.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.


- **2026-10-18** — Ported to Zig 0.17.0. `safe.zig` `std_descent_points_verified_against` raised 0.16.0 -> 0.17.0 after diffing `std.crypto.Certificate.parse` between the two toolchains (identical descent points). `EnumSet.initEmpty()` -> `.empty` (chain.zig); test-only `std.meta.fields` -> `@typeInfo(..).field_names`.
- **2026-10-17** — `names.parseIp4`/`parseIp6` are now `netaddr`'s parsers (new dep `netaddr`) instead of a second implementation in this module. Same API, same answers: a differential run over 20 M random and mutated inputs found no disagreement (negative-controlled with a planted leading-zero mutant). Existing `names` tests and the `x509-names` fuzz harness now exercise the shared parser.
- **2026-10-16** — single-field readers for consumers (acme): `chain.certValidity` (notBefore/notAfter over the bounded shape walk), `chain.certAuthorityKeyId` (the AKI keyIdentifier), `names.nameAttribute` + `names.oid_common_name` (first value of an attribute in a `Name`, e.g. the issuer CN). Tests: values equal to openssl's reading of `data/p521/` fixtures; every truncation and single-byte change errors without an out-of-bounds read.

- **2026-10-11** — **Go `crypto/x509` Verify parity (scope S3 → S2).** Behaviour pinned against Go 1.26 by a replayed corpus of 395 recorded verdicts (`src/s2_oracle_test.zig`, `src/data/s2/corpus.bin`, recipe `tools/gen_names_fixtures.py` + `tools/go_oracle`); differences listed in SPEC § "Go Verify parity". **New:** rfc822Name and URI name constraints (`names.zig`, Go's domain rule; was fail-closed), certificate policy processing on every path (`policy.zig`, RFC 5280 §6.1 with the RFC 9618 graph; `Options.policy`), `verifyChainPath` (returns the path), `Options.usages_any_of` (Go `KeyUsages`), `Options.max_constraint_comparisons` (250 000, `TooManyConstraints`), `Options.ignore_critical_oids`, `Options.check_anchor_validity`, `Options.allow_sha1_signatures`, a v1 trust anchor is accepted. **Behaviour changes (accept → reject):** `expected_host` no longer falls back to the subject commonName and matches IP hosts (own `hostname.zig` replaces std's `verifyHostName`); a critical extension the module does not act on is `UnhandledCriticalExtension`, a repeated extension `DuplicateExtension`; an expired or not-yet-valid trust anchor fails; SHA-1 certificate signatures are `WeakSignatureAlgorithm`; a dNSName with a trailing dot under any dNSName constraint fails closed; a CA's `requireExplicitPolicy` is enforced (`PolicyViolation`). New `VerifyChainError` members; `CheckNameConstraintsError` gains `CertificateFieldHasWrongDataType` (a SAN that is not a `GeneralNames`). Fuzz harnesses `x509-names` (against label-list references) and `x509-policy` (the graph against a literal RFC 5280 tree).
- **2026-10-11** — **Fixed (SECURITY):** dNSName name constraints matched nothing for two base shapes, so as an *excluded* subtree they excluded nothing: a leading-dot base (`.bad.example.com`, read by Go and rustls-webpki as "subdomains only") let `x.bad.example.com` through, and the empty base (RFC 5280 §4.2.1.10: every name extends it) excluded no name. As *permitted* subtrees both falsely rejected. `dnsNameMatches` now implements both; test in `chain_test.zig`, negative-controlled. Found by the S2 scope survey.
- **2026-10-11** — perf: **chain verify 6.4–7.3× → 0.81–0.92× Go 1.26.0 crypto/x509** (`bench-x509`). Profile: all of it was std's signature math — `pcurves` P-256 (~0.7 ms per verify) and `Certificate.rsa` (an `ff.Modulus` built per call). `verifyParsed` replaces `Parsed.verify` check for check (issuer, validity, std's RSA gates and errors) and sends PKCS#1 v1.5 to `rsa.VerifyKey` and ECDSA under a P-256 key to `p256` (new dep); P-384 and Ed25519 stay on std. Also for CRL signatures (`verifySignedBy`). Behaviour change: an RSA issuer key with exponent 1 (any `EM` is its own signature) — accepted by std — now fails as `CertificateSignatureInvalid`.
- **2026-10-10** — Comparative benchmark `tools/bench.zig` (`zig build bench-x509`): **6.46–7.54× Go crypto/x509 chain verify** — over 2×, P4. Card stays `not measured` with the numbers in *Backlog* until the module is sped up (owner 2026-10-10: a consumed module must grade 3 or better). Tooling only, no code change.

- **2026-10-10** — New: ECDSA P-521 certificates and CRLs. Links (and CRLs) whose issuer key is EC secp521r1 — which std's `Parsed.verify` refuses with `CertificateSignatureNamedCurveUnsupported` — are verified through the new `p521` module (new dep): ecdsa-with-SHA224/256/384/512, std's issuer/validity/signature order and error mapping, strict-DER signatures. `safe.oid_secp521r1` added. Tests: `src/p521_test.zig` over OpenSSL-checked fixtures (`src/data/p521/`, recipe `tools/gen_p521_fixtures.py`).
- **2026-10-10** — **Fixed (SECURITY):** `safe.validateForStdParse` (and with it `verifyChain`) let
  through a certificate that ends at `signatureAlgorithm` without its signatureValue; std's
  `Certificate.parse` then reads the missing header at the end of the caller's buffer
  (out of bounds: a panic in safe builds, a read past the buffer in ReleaseFast).
  `requireStdDescentPoints` now requires the trailing BIT STRING, which keeps every std probe
  inside the buffer and closes the SPEC's open `parse_slack`-in-`verifyChain` question without an
  API change.
- **2026-10-10** — **Fixed (SECURITY):** `verifyChain` / `buildPath` passed the peer's certificates to
  std's `Certificate.parse` and `Parsed.verify` unguarded: a malformed intermediate made std index far
  out of bounds (a safety panic in safe builds, an out-of-bounds read in ReleaseFast), both inside
  `parse` and inside std's RSA key parser, which reads the RSAPublicKey in the subjectPublicKey BIT
  STRING unchecked. Every chain entry now goes through the new `safe.validateForStdParse`
  (`validateCertificate` + the std descent points + an exact `SEQUENCE { INTEGER, INTEGER }` RSA key)
  before anything else; trust anchors are the caller's configuration and are not re-checked.
  **Fixed (malleability):** `parseShape` read every RFC 5280 field by position without checking its
  tag, and bounded elements by the buffer rather than by their parent, so the UNSIGNED outer encoding
  could be altered and the same signature still verified under another fingerprint: the outer
  SEQUENCE tag, the signature BIT STRING tag, the outer length, the outer signatureAlgorithm (now
  required byte-equal to the signed tbsCertificate.signature, RFC 5280 §4.1.1.2), and the tags of the
  TBS fields. Found by the chain fuzz driver once its damage range covered the whole certificate;
  regression tests red without the fixes (one accepted, one std panic).

- **2026-10-10** — tests: deterministic fuzz driver `X509_FUZZ` over the existing harnesses (`spkiOf`, the validator and safe parser, the extension walk, `parsePssParams`, plus chain verification: the OpenSSL-signed fixture chains are accepted, a damaged leaf or intermediate and an out-of-validity time refused).
- **2026-10-10** — **Fixed (SECURITY, DoS):** `extensions.parseElement` checked that a long-form length's
  octets were in the buffer but not that `start + length` fits: std's `der.Element.parse` computes that
  end in u32, so a 4-octet length near 2^32 overflowed — a safety panic (process abort) in safe builds,
  a wrapped end that passed the bounds check in ReleaseFast. The end is now computed in u64 and
  bounded before std sees the element. Reached through `ocsp.parseResponse` on an attacker-supplied
  OCSP response (found by the ocsp deterministic fuzz driver); regression test red without the fix.

- **2026-09-30** — CRL checking wired into `chain.verifyChain`: opt-in `Options.revocation`
  (`chain.Revocation`: `crls`, `scope` `.full_chain`/`.leaf_only`, `unknown` `.reject`/`.allow`,
  `max_age_sec`). Checked per link after the signature and CA checks, so a revoked intermediate
  makes path building backtrack to another same-subject candidate; any `.revoked` (holds
  included) is the new `error.CertificateRevoked`, no verdict is `error.RevocationStatusUnknown`
  under `.reject`; trust anchors are not checked. `null` (default) changes nothing. Three-level
  fixtures `data/crl/chain_*` (`tools/gen_crl_chain_fixtures.py`, confirmed by
  `openssl verify -crl_check_all` / `-crl_check`) and `chain_crl_test.zig`.

- **2026-09-30** — CRL revocation checking (maturity task B2): new `x509.crl` with `parse` and
  `checkRevocation(crl_der, cert_der, issuer_der, .{ .now_sec })` → `.good` /
  `.revoked{time, reason, invalidity}`. Checks structure, algorithm agreement, issuer names,
  signature, `cRLSign`, AKI/SKI, freshness and IDP scope (partitioned CRLs such as Let's
  Encrypt's are matched against the certificate's CRL distribution points); fails closed on
  delta and indirect CRLs, reason-limited scopes and unknown critical extensions. New
  `chain.verifySignedBy` (a CRL or other certificate-shaped signed object, with the same
  algorithm dispatch as a chain link), `chain.certSerialAndIssuer`, `chain.certExtensionValue`,
  `chain.certIsCa`. Fixtures from Python `cryptography` + OpenSSL 3.5
  (`tools/gen_crl_fixtures.py`), every good/revoked/out-of-scope verdict confirmed by
  `openssl verify -crl_check`; RSA, RSASSA-PSS, P-256, P-384, Ed25519 and ML-DSA-44 CRLs;
  every truncation and single-byte tampering tested. Schemata mutation run over `crl.zig`:
  25 of 25 killed (after four fixtures added for the first-round survivors).

- **2026-09-16** — documentation only: the PKCS#1 v1.5 dispatch numbers are
  re-measured on today's tree (audit X2). `rsa.PublicKey.fromDer` is 453 µs
  against the 352 µs threshold that would make switching worth it, and a
  2-link RSA chain verifies in 726 µs. The dispatch is unchanged; the comment
  in `chain.zig` and SPEC.md now carry a number from this tree instead of one
  from 2026-09-08.

- **2026-09-14** — **ADDITIVE:** audit X3, round-2 decision Q8 (safe default plus a switch).
  `safe.safeCertificate` refuses anything over `max_certificate_len` = 8192 whatever scratch the
  caller passes, and its doc justified the number with a 4096-bit RSA certificate — while 12 of
  this module's 28 fixtures, every SLH-DSA certificate but the 128s roots and intermediates, are
  over it (8 224 B for a 128s-signed leaf up to 50 193 B for a 256f self-signed one). The default
  stays: seven consumers size a stack scratch from it. New `safe.safeCertificateOpts(der, scratch,
  .{ .max_len })` raises the bound per call, and `safe.max_pq_certificate_len` = 65536 covers every
  FIPS 205 set. `safeCertificate` is now that call with the defaults; no behaviour changes for an
  existing caller. The doc comment says what 8192 does and does not cover.

- **2026-09-08** — **Docs: say why the PKCS#1 v1.5 path calls `std.crypto`
  rather than this repository's `rsa`.** It reads backwards — `rsa` verifies the
  same signature in 36 us against std's 388 us — but path validation builds a
  key per link and no key repeats inside a chain, so cold the comparison
  reverses to ~535 us against 388 us. `fromDer` must drop below 352 us before
  switching pays. `SPEC.md` gains a "Performance" section with the chain
  numbers, the decomposition showing a chain verify is its signatures and
  nothing else, and the measurement that `safeCertificate` is 0.04% of one, so
  optimising the guard buys nothing.
  NO CONSUMER-VISIBLE CHANGE (documentation only).

- **2026-09-07** — All **four** fuzz targets in this module had run exactly one input each,
  for ever, and that input was the empty slice. Each drew `smith.bytes(&buf)` and then a
  ranged length, which returns the range minimum when fewer than eight input octets remain,
  so the length was 0; with no corpus the lane replays one round on `in = ""`. So
  `parsePssParams("")`, `findExtensions` on an empty buffer, `spkiOf("")` and `validate("")`
  were the entire fuzz coverage of this module — the one that exists to stand between
  untrusted DER and `std.crypto.Certificate.parse`. ⛔ Two of the four (in `safe.zig`) were
  written as inline `struct { fn … }` literals, which is why `check-fuzz-reach` reported
  them UNJUDGED rather than collapsed; they are named functions now so the gate can judge
  them. ⛔ Three buffers were also too small for this module's own artifacts:
  `fuzzExtensions` held 768 octets against a 920-octet `inter_pss` fixture — Shape 1 treats
  the whole buffer as a certificate, so no real certificate could have gone through it — and
  both `safe.zig` targets held 1024 against a `max_certificate_len` of 8192, which put every
  post-quantum certificate in `data/` (4–8 KB) out of reach and made the
  `n <= max_certificate_len` branch constant-true, so the over-length refusal had never run.
  Every target now draws with one `smith.slice` into a buffer sized against the module's own
  largest artifact, and carries a corpus: the RFC 4055 PSS parameter encodings this module's
  tests build, the byte-literal certificate fixtures, bare `extnValue` contents, and two
  `@embedFile`d PQ certificates (4064 and 8186 octets). Measured, before → after in
  non-empty seeds reaching the parser: 0 → 8/9, 0 → 21/22, 0 → 15/16, 0 → 15/16. Accepted
  and the second pinned number: PSS 4 accepted over **3** distinct salt lengths (every field
  of that structure has a DEFAULT, so a parse that walked nothing still returns
  `salt_len = 20`); extensions 8 certificates with an extensions block, **35** extension
  entries walked and 15 `extnValue`s parsed; `spkiOf` 10 accepted yielding **6** usable RSA
  or P-256 public keys; the validator 11 accepted with **8** certificates coming out of
  `safeCertificate` + `Certificate.parse`.

- **2026-09-01** — **Security audit: the DER guard did not guard, in three
  separate ways.** `safe.zig` advertised `safeCertificate` as returning a
  certificate "safe to hand to `std.crypto.Certificate.parse` without any risk
  of panic, out-of-bounds read, or segfault regardless of optimisation mode".
  It was not, and the argument in `SPEC.md` that said so was unsound.

  `walk` descends into **constructed** elements; `Certificate.parse` descends
  into an element's content by **field position**, whatever the constructed
  bit says. Nine bytes exploit the difference: `30 07 04 05 30 83 01 00 00` is
  a `SEQUENCE` holding a primitive `OCTET STRING` whose content declares 65536
  bytes. It passed the guard, and std then indexed at offset 65545 — abort in
  Debug, segfault in ReleaseFast. Reshaped, the same trick made `parse` return
  **successfully** with a `pub_key_slice` ending 172 bytes past the buffer,
  which the caller hands to a signature verifier as key material. `parse_slack`
  cannot help: an attacker-chosen 32-bit length is not a boundary probe.
  `requireStdDescentPoints` now requires a constructed element at every
  position std descends into, which is what carries the tiling proof over to
  std's walk. It runs in `safeCertificate`; `validateCertificate` keeps the
  narrower well-formedness contract and its doc no longer claims otherwise.

  Third shape, needing no primitive at all: an **empty BIT STRING**. std's
  `parseBitString` reads the unused-bits octet without checking one exists and
  returns `start + 1` regardless, so `03 00` yields a slice whose start is one
  past its end. Here the padding made things *worse* — it satisfied the
  unguarded read, so instead of aborting loudly the corruption surfaced
  downstream as a 4 GB `Parsed.signature()` in ReleaseFast. X.690 §8.6.2.3
  requires that octet, so `walk` rejects the encoding.

  Reachable from `iec62351`'s TLS profile, `opcua`'s `SenderCertificate`
  handling, `webauthn`'s `x5c[0]` and `dtls`'s anchor check — all peer bytes.

- **2026-09-01** — **`chain.zig` had the same BIT STRING defect and does not
  use the guard at all.** `parseShape` calls std's `parseBitString` on the
  SubjectPublicKeyInfo and signatureValue elements, both attacker-controlled.
  `verifyChain` reaches the first of them via `buildPath` on the peer's leaf
  certificate **before any signature is checked**, and `verifyMlDsaLink` /
  `verifySlhDsaLink` / `verifyPssLink` each call `parseShape` as their first
  statement. Now routed through a local `parseBitStringSafe`; two regression
  tests drive a crafted certificate through the public `verifyChain` and abort
  the test binary when the guard is removed.

- **2026-09-01** — **The public single-link PQ helpers now chain the issuer's
  name.** `verifyMlDsaLink` and `verifySlhDsaLink` checked the parameter set,
  both lengths, the validity window and the signature, but not RFC 5280
  §6.1.3 (a)(4) — so an issuer whose subject DN is not the subject's issuer DN
  was accepted. `verifyChain` was never affected (path building only offers
  candidates whose subject matches), but the doc comment invites direct use and
  their std counterpart `Parsed.verify` makes the check. Ordered after the
  parameter-set comparison so an algorithm mismatch is still reported as one.

- **2026-09-01** — **Three checks the SPEC said were pinned by tests, and were
  not.** SPEC claimed each of the ML-DSA path's four checks went red when
  removed; the key-length and signature-length comparisons did not, and the
  SLH-DSA validity window had no test while SPEC called the two paths "the
  same shape". They guard slice-to-array coercions, so in ReleaseFast their
  absence is an out-of-bounds read of up to 4627 bytes fed into verification.
  Tests added by renaming a real certificate's algorithm OIDs rather than by
  DER surgery — SHA2-128s and SHA2-128f share a key length and differ only in
  signature size, which is what makes the signature-length check expressible.

- **2026-09-01** — **Docs: the name-constraint gap fails CLOSED, not open.**
  `chain.zig`, `root.zig` and `SPEC.md` all described an unmatchable
  `GeneralName` type (`rfc822Name`, `uniformResourceIdentifier`) as a
  fail-*open* bypass. Since the `constraintTypeSupported` change both the
  excluded and the permitted side reject. The real exposure is the opposite
  one and was undocumented: a CA carrying an rfc822Name constraint turns away
  every subordinate certificate with an rfc822Name SAN, including one inside
  the permitted subtree.


- **2026-08-22** — **SLH-DSA (RFC 9882) certificates verify — all twelve FIPS
  205 parameter sets.** `x509.verifySlhDsaLink` joins the ML-DSA path added
  the same day; the module gained a `slhdsa` dependency, since std has no
  SLH-DSA at all (unlike ML-DSA, where only the X.509 *name* was missing).
  This is what owning the OID table bought: the algorithm is one table entry
  and one dispatch arm, not a redesign.

  The parameter-set check carries more weight here than for ML-DSA. `s` and
  `f` share a public-key length, and the two hash families at the same
  security category share both lengths — so SHA2-128s against SHAKE-128s is
  distinguished from a forged signature by the set comparison alone.

  Coverage is two-tier and stated rather than implied: two full OpenSSL 3.5.5
  hierarchies (one per hash family) plus one self-signed certificate per
  parameter set — a self-signed certificate is a link whose issuer is itself.
  Twelve full hierarchies would be 1.2 MB of fixtures to re-prove path
  building eleven more times. All fourteen certificates were accepted by
  `openssl verify` at generation time.

- **2026-08-22** — **ML-DSA (RFC 9881) certificates verify.** `verifyChain`
  now accepts ML-DSA-44/65/87 links and leaves, via the new
  `x509.verifyMlDsaLink` and std's `std.crypto.sign.mldsa`. The obstacle was
  never the cryptography, which std already had: `std.crypto.Certificate`'s
  OID table is an exhaustive enum with no seam to extend, so a certificate
  signed with an OID std does not carry fails at `Certificate.parse` with
  `error.CertificateHasUnrecognizedObjectId` before anything is verified. The
  new `x509.algorithm` is this module's own table — it consults std's first
  and passes std's answers through unchanged, so nothing that verified before
  resolves differently. Cross-checked against three full OpenSSL 3.5.5
  hierarchies (one per parameter set), each accepted by `openssl verify` at
  generation time.

- **2026-08-22** — **Breaking:** `VerifiedChain.leaf` is now
  `?std.crypto.Certificate.Parsed`, and two fields joined it: `leaf_der` (the
  leaf's bytes, always present) and `leaf_pub_key_algo` (this module's own
  algorithm union, which unlike std's can name every algorithm this module
  verifies). `leaf` is null exactly when std cannot parse the leaf at all —
  RSASSA-PSS, and now ML-DSA and SLH-DSA — because `Parsed.signature_algorithm` is an
  exhaustive enum with no variant for either, so any value there would be a
  wrong answer a caller could not distinguish from a right one.

  This is also a fix: a PSS-signed **leaf** previously failed `verifyChain`
  outright (only PSS-signed non-leaf links worked), which
  `chain.zig`'s doc comment recorded as a known limitation. Such a chain now
  verifies. Hostname matching for these leaves runs against the certificate's
  real `subjectAltName`/`commonName` through this module's own walk, so it is
  neither skipped nor weakened — `expected_host` is honoured on every path.

- **2026-08-22** — `extensions.ExtensionEntry` gained `value_slice`, the
  `extnValue` content as offsets rather than bytes. Additive; existing
  callers are unaffected. Needed because `std.crypto.Certificate.Parsed`
  stores slices into the certificate, not pointers.

- **2026-07-28** — New `x509.spkiOf(certificate_der)` → `x509.Spki` — a certificate's
  `SubjectPublicKeyInfo` (full TLV + algorithm OID + parameters + key
  bits) extracted over the defensive `safe.zig` walk, never through
  `std.crypto.Certificate.parse`. Every returned slice borrows the
  caller's buffer. Works on RSASSA-PSS-signed certificates, which std
  cannot parse at all. Adds `safe.oid_*` OID constants.
- **2026-07-19** — Security audit: fixed a memory-safety finding rated CRIT/HIGH (part of
  the collection-wide audit; the root changelog records no further detail
  than this).
