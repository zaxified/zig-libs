# xmldsig — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, fix:** canonicalization kept namespace prefixes (the document's, and the signature's `InclusiveNamespaces` list) in maps with `std`'s fixed hash, so prefixes chosen to collide made `verify` cost the square of their number, before the signature is checked. They are keyed SipHash now (`keyedhash`, new dependency). No API change.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (constant-time):** the private byte-slice comparison (an xor loop with no barrier) is replaced by a length check and `std.crypto.timing_safe.compare(u8, a, b, .big) == .eq` (duplicate-code pass); same verdicts.
- **2026-11-21** — **Behaviour change:** a token `xmlns` in an exclusive-C14N `InclusiveNamespaces` `PrefixList` is ignored (the prefix is reserved and has no namespace node); it used to be rendered as `xmlns:xmlns="..."`.
- **2026-11-21** — ADDED the algorithm URI constants as public declarations (`alg_*`, `dig_*`, `sig_*`: canonicalization, enveloped transform, digest and signature method URIs) so callers need not copy them. No behaviour change.
- **2026-11-20** — **SOURCE-BREAKING (error set):** `VerifyError.DigestMismatch` and `VerifyError.SignatureMismatch` are removed. `verify` never returned them: a digest or signature mismatch is `Result.valid = false` (with `RefResult.digest_valid` per reference), as xmlsec reports it in the context status. Code that names either error (e.g. a `switch` arm) must drop it; behaviour is unchanged.
- **2026-11-20** — **NO CONSUMER-VISIBLE CHANGE:** tests and test fixtures only (a flexible RSA fixture for per-decision verify tests, c14n escaping/namespace/`xml:*` cases), from the whole-module mutation run (153/157 killed, 4 equivalent); no production code moved.
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** the private `WipingAllocator` is replaced by the shared `wipealloc` module (same code; new dependency `wipealloc`). The moved code has its own whole-module mutation run (8/8 killed).
- **2026-11-16** — **Public API addition:** `VerifyKey` gains `ecdsa_p384_sec1`, `ecdsa_p521_sec1` and `hmac` (secret) variants (an exhaustive `switch` over `VerifyKey` in a consumer needs the new arms; `saml` does not switch on it). New signature methods: `ecdsa-sha384` (P-384), `ecdsa-sha512` (P-521), RSA-PSS by the RFC 9231 fixed-profile URIs (`sha256/384/512-rsa-MGF1`; salt = digest length; any parameter child refused with `UnsupportedAlgorithm`) and `hmac-sha256` (constant-time, full-length MAC only; any `HMACOutputLength` refused, CVE-2009-0217). `meta.deps` and the build row gain `p384`, `p521`. Key family vs method mismatch stays `KeyAlgorithmMismatch`. Tests: round trips with in-test generated keys, tampered SignedInfo, wrong key, mismatches. No external-oracle (xmlsec1/signxml) fixture exists for the new methods; the existing ones keep theirs.

- **2026-11-13** — **Public error-set addition** (`error.OutputTooLarge` in `c14n.Error` and `VerifyError`; new fields `c14n.Options.max_output_len` and `Options.max_c14n_output_len`, both default 64 MiB) and two quadratic-cost fixes, from the 2026-11-13 no-panic sweep (XDS-1..3). Importers of `xmldsig` in `modules/*/src`: only `saml`, whose three exhaustive `c14n.canonicalize` switches (`signProtocolMessage` x2, `consumeArtifactResponseSoap`) now map the new member (to `SigningAssemblyFailed` / `MalformedSoap`); its `verifyUnderTrustedKeys` already folds every other `verify` error into `SignatureInvalid`.
  - **XDS-1 (HIGH):** exclusive C14N re-renders `xmlns:p="..."` on every element that uses `p` when no output ancestor rendered it, so the canonical form was not bounded by the input: a 100 KB URI plus 8000 `<p:c/>` children (~160 KB) canonicalized to ~800 MB (OOM-killed at a 6 GB cap), pre-authentication through `verify`. Output is now capped.
  - **XDS-2:** the rendered-namespace stack was scanned linearly on every lookup (one per attribute / listed prefix), O(depth x declarations) each; now a prefix map, O(1). Repeated prefixes on one element are de-duplicated after sorting instead of by a linear membership test.
  - **XDS-3:** the `InclusiveNamespaces` PrefixList (attacker-supplied) was walked in full at every element, O(elements x list length); below the apex only prefixes declared on the element can be novel, so only those are considered. Output is byte-identical (differential test against the whole-list walk on 600 random documents).


- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.


- **2026-10-09** — tests: deterministic fuzz driver `XMLDSIG_FUZZ` over the existing `verify` harness, which now also checks that the genuine signed document is accepted and one with 1-3 octets flipped refused. The mode-4 oracle (genuine accepted, any flipped octet refused) exempts only changes inside the SignatureValue text and whitespace-for-whitespace inside a tag, which C14N normalizes (the 200k verdict met one at seed 33152: a space before an attribute became a tab, and the signature rightly held).
- **2026-10-05** — Tests: first dated mutation run (25 mutants, 24 killed, 1 equivalent; `SPEC.md`
  § "Mutation run 2026-10-05"). No defect; new tests for a non-`ds:Signature` wrapper, epilog
  PIs and `#WithComments` prolog comments, URIs without `#` and `#` alone, an over-long ECDSA
  `SignatureValue`, foreign-namespace `InclusiveNamespaces`, and the key-family mismatch. No
  source change.

- **2026-09-10** — A1 fix campaign, closing the three findings the
  2026-09-03 drift re-audit recorded but did not fix.
  - **`countByAttr`/`findX509Cert` now bound their own recursion**
    (`max_walk_depth = 256`, matching `c14n`'s own default). Both recursed on
    the machine stack trusting whatever `xml.Options.max_depth` the document
    was PARSED with — the same hazard `c14n.writeElement` had before its own
    `MaxDepthExceeded` fix, differing only in whose knob it was trusting.
    `countByAttr` feeds the XML Signature Wrapping uniqueness check, so it
    fails CLOSED (`error.MaxDepthExceeded`, propagated through `VerifyError`)
    rather than risk an undercount past the bound; `findX509Cert` feeds only
    the (never-trusted) `KeyInfo` cert surfaced for caller pinning, so it fails
    OPEN (stops searching, returns `null`). Not reachable through `saml` today
    — its `untrustedXmlOptions()` never raises `max_depth` past the default —
    but `verify()` is a public entry point over any already-parsed document,
    same class of gap the two functions' recursion left open. Measured:
    `scripts/modtest xmldsig` 48/49 → 50/51 (2 new boundary tests, both
    directions: at the bound still correct, one level past it typed-refused /
    stops rather than a would-be stack overflow).
  - **The `EXTERNAL anchor` reproduction recipe (`root.zig`, next to
    `buildSignedRsaDoc`) now says what it actually reproduces.** Both
    committed constants were always genuine (independently re-derived by the
    audit), but the recipe as written — `xmllint --exc-c14n` over the raw
    `with_empty`/`with_digest` documents — omits two steps: the reference
    input needs `<ds:Signature>` physically REMOVED first (what the
    enveloped-signature transform does), and the signature input needs the
    `<ds:SignedInfo>` subtree EXTRACTED with its own `xmlns:ds` declaration
    (exclusive C14N renders it because the prefix is visibly utilized inside
    `SignedInfo`, but a naive extraction does not add it back). Doc-only
    fix — code and constants were already correct.
  - **Fuzz-harness deterministic-lane coverage — REFUTED, not fixed.** The
    audit measured `fuzzVerifySignature` entered twice per deterministic run
    (`FUZZCALL=2`) with an empty `.corpus`. That was true when measured
    (2026-09-03) but is stale: `16da0e70` (2026-09-07, already on this branch)
    gave `verify_scripts` 8 real entries with genuine byte mutation. Zig's
    `test_runner.zig` `fuzz()` (non-`-Dfuzz` build) runs `testOne` once per
    corpus entry PLUS one unconditional empty-`Smith` smoke test — so today's
    count is `8 + 1` from the corpus test plus `1` from the explicit
    reachability call = **10** `fuzzVerifySignature` entries (not 2), each
    driving 3 `fuzzVerifyDoc` modes. The finding's own number is gone; no
    further change made here.

- **2026-09-07** — Fuzz reach: `fuzzVerifySignature` ran one fixed document, forever. Its
  FIRST draw was `smith.value(bool)` (`allow_weak_sha1`), and a `Smith` scalar or ranged
  draw returns the range minimum when fewer than eight octets remain; with no corpus the
  single input it ever ran was empty, so all ~20 of its choices collapsed —
  `allow_weak_sha1` false, `id_attr` null, all three algorithm picks index 0, both
  transforms absent, no second reference, no KeyInfo cert, every buffer all-zero. ⚠ Mode 2
  is the sharp one: its whole point is "a genuinely VALID signed document with a
  fuzzer-chosen byte range overwritten", and `n = @min(smith.valueRangeAtMost(u8, 0, 32),
  …)` was **0**, so it verified the PRISTINE document and reached the digest and signature
  comparisons with nothing changed. The neighbouring reachability test asserts that path
  IS reached — correctly — and cannot see that nothing was ever mutated on it. Mode 3 got
  `raw_len` = 0 and verified the empty string. Measured 2026-09-07: 1 round, 0 octets
  mutated, 0 unstructured octets. The harness draws a SHAPE, not a byte string, so it now
  reads every choice out of one byte-first `smith.slice` through `testkit.fuzz.Cursor`,
  over eight scripts of which the first is the EMPTY one, reproducing the collapsed
  harness exactly. The mutation moved into `mutateDoc` so the guard measures the same
  generator the harness runs. ⚠ The guard pins octets overwritten, not "verify was
  reached": Pinned: 4 scripts with `allow_weak_sha1` on, 120 unstructured octets, 33
  octets mutated — all three were 0.

- **2026-09-03** — Drift re-audit. **The `<ds:Reference>` loop is bounded, in
  both directions.** It ran with no cap on the reference COUNT and allocated
  every reference's canonical form from the `verify` arena, which is released
  only on return — so `R` references held `R` full canonical copies at once,
  and `URI=""` makes each copy the whole document. The loop runs BEFORE the
  `SignedInfo` signature is checked (it has to: the digests are what the
  signature covers), so none of that work needed a key or a valid signature,
  and `saml` reaches it from an unauthenticated POST-binding `<Response>`.
  Measured in ReleaseFast: **286 KB of garbage-signed XML with 2000 references
  → 2.67 GB resident and 7.8 s of CPU**, 9323x amplification, quadratic. Now
  `Options.max_references` (default 8; a real SAML assertion has one), counted
  and refused BEFORE the canonicalization it would pay for, plus a
  per-reference arena reset so the peak is one canonical copy rather than `R`
  — measured on an 8-reference document: **89 180 bytes before, 12 602 after**.
  Both halves are pinned by their own test.
- **2026-09-03** — **`URI=""` is refused when the document carries prolog or
  epilog nodes this module cannot canonicalize.** `URI=""` is the whole
  DOCUMENT node-set; canonicalization starts at `doc.root`, so a processing
  instruction outside the root element was outside the digest while the caller
  was told the whole document was signed — an attacker could inject
  `<?...?>` into a validly signed document and it still reported `valid`.
  Confirmed against xmlsec1 on this module's own committed fixture: xmlsec1
  answers `FAILED / reason: REFERENCE` for the bytes we accepted. ⚠ Refused,
  not covered: `xml.Document` does expose `prolog`/`epilog`, so covering them
  properly is possible and is the right end state, but it needs C14N's own
  prolog/epilog newline rules and should be diffed against `xmllint --c14n`.
  Refusing is fail-closed and cannot forge. Not reachable through `saml`,
  which requires `#id`.
- **2026-09-03** — **`c14n` bounds its own recursion** (`Options.max_depth`,
  default 256, typed `error.MaxDepthExceeded`). `writeElement` recurses on the
  machine stack and the only bound was the `xml.Options.max_depth` the document
  was parsed with — an explicitly supported knob, and `xml`'s own parser keeps
  its stack on the heap, so raising it was safe for `xml` and a SIGSEGV here.
  Measured in ReleaseFast on an 8 MiB stack: depth 32 000 canonicalizes, depth
  36 000 crashes (exit 139); in Debug the crash arrives between 4 000 and
  8 000. SPEC's "no input path panics" was false for such a caller. `saml`
  handles the new error at its three call sites.
- **2026-09-03** — Four advertised guards that no test pinned now have tests;
  each mutation below previously left `test-xmldsig` AND `test-saml` fully
  green, because a corpus of valid signatures cannot exercise a refusal: the
  RSA-SHA1 *signature*-method downgrade gate (only the `DigestMethod` half was
  covered), the external-reference refusal (replacing it with `return doc.root`
  made an `http://` reference silently canonicalize the local document), the
  "at least one Reference" check (a zero-reference signature reported
  `valid = true` — a signature covering nothing), and all three algorithm
  allow-lists (only the *transform* one was pinned; a silent default is an
  algorithm-confusion primitive).
- **2026-09-03** — Docs: README's quick-start ended at `if (!result.valid)` and
  the example's banner promised "what a SAML relying party does" — both taught
  the signature-wrapping bug by omission. `result.valid` says a signature
  verified, not that it covered the element the caller trusts. README now
  carries that as step 4 and the example says plainly that it does not
  demonstrate it.
- **2026-09-03** — ⛔ **Recorded, NOT fixed.** `countByAttr` and `findX509Cert`
  in `root.zig` recurse on the machine stack in the same shape `c14n` just
  bounded, differing only in that their depth is the document's rather than a
  canonicalization's. The `EXTERNAL anchor` reproduction recipe in `root.zig`
  does not reproduce as written (both constants ARE genuine and were
  re-derived; the recipe omits removing `<ds:Signature>` for the reference
  digest and extracting the `SignedInfo` subtree with its own `xmlns:ds`). The
  fuzz harnesses enter 2 and 6 times respectively per deterministic run.


- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified: Genuinely
  external, five committed fixtures in `src/test_external.zig` produced offline by
  `xmlsec1` (C/OpenSSL) and `signxml` (pure Python, shares no code with either):.
- **2026-07-22** — New module: XML Canonicalization (exclusive/inclusive C14N ±comments,
  `InclusiveNamespaces` PrefixList) + XML-Signature verification (xmldsig-core 1.1).
