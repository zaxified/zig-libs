# xmlenc — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **FIX, SECURITY (dead stack):** `encryptData` left the whole content key on the stack
  after the call: the content cipher took it by value, and a build for size kept that copy. Affected:
  ReleaseSmall builds (x86_64 and arm64), tags 2026-11-25 to 2026-12-23. Readable only by who can read the memory of the process (a core dump, another bug). `encryptData` now
  clears the stack below it, as `decryptData` does (96 KiB).
- **2026-12-16** — **SECURITY (timing hardening):** `rsa-oaep`, `rsa-oaep-mgf1p` and `rsa-1_5` no longer branch on the padding verdict before the content pass: the decoy CEK (keyed on the raw RSA block, unchanged) is always derived and picked by a mask behind an empty-asm barrier (`pickRsaCek`); the `if (!r.ok)` ran one SHA-256 on the reject side only. Same results and errors. ctgrind counts unchanged (the one remaining branch on `ok` is `decryptData`'s final verdict after the content pass).
  Affected: tags 2026-09-19 to 2026-12-16.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** `rsa-1_5` unpadding now calls `rsa.decryptPkcs1v15NoFail` (the constant-time code moved to `rsa`, shared with `jwe`); behaviour and the `TEETH` tests are unchanged, the mask-helper test moved with the helpers.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing test and ECDH-ES stack-probe coverage of `encryptData` from the 2026-11-25 delta mutation run.
- **2026-11-21** — ADDED ECDH-ES key agreement (XML Encryption 1.1 §5.6.4, ConcatKDF §5.4.1; P-256 / P-384 / P-521): `EncryptKey.ecdh_es` (`EcdhEs`: `recipient`, `wrap_bits`, `digest`, `algorithm_id`, `party_u_info`, `party_v_info`, `recipient_key_name`), `Options.ec_private_key`, `EcPublicKey`, `EcPrivateKey`, `EcCurve`, `dsig11_ns`, `max_kdf_param_len`; an EncryptedKey with an `AgreementMethod` takes its `kw-aes*` key from the agreement instead of `Options.kek`. **Source-breaking:** `EncryptKey` gains a variant (an exhaustive `switch` needs the arm; `encryptData` is unreleased). New dependency `jwe` (`jwe.ecdhes`). Verified against xmlsec1 1.3.9 in both directions.
- **2026-11-21** — ADDED `encryptData` with `EncryptKey` (`rsa_oaep` / `aes_kw`), `ContentEnc`, `EncryptOptions`, `EncryptError`, `OaepDigest`: writes an `<xenc:EncryptedData>` (random content key, RSA-OAEP or AES key wrap, AES-GCM or AES-CBC content) that `decryptData` reads. The module doc string in `meta` changed (catalog row).
- **2026-11-20** — **Behaviour change:** an RSA-OAEP `OAEPparams` label of 65–256 octets is now accepted (was refused); 257 and more are still refused.
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** the private `WipingAllocator` is replaced by the shared `wipealloc` module (same code; new dependency `wipealloc`). Security-triage row xmlenc:338. The card's audit `src` hash is re-recorded over this mechanical move (the moved code has its own whole-module mutation run, 8/8 killed).
- **2026-11-17** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe gained the CEK, the OAEP encoded message, the PKCS#1 v1.5 block, the AES-KW key and the decoy digest as needles over five fixtures (OAEP, `rsa-1_5`, `kw-aes256`, a failing `kw-aes256` wrap, assertion/document entry points), and a ReleaseFast test checks that the plaintext of a document that fails to parse is wiped before it is freed; of the 11 wipe/burn mutants first recorded UNOBSERVABLE, 3 are now killed and 8 are equivalent through the burn (card 181/208, 27 eq). The unreachable `aes192` `UnsupportedAlgorithm` line in `classifyContent` (shadowed by the two 192-bit branches above it) was removed.

- **2026-11-16** — xenc11 `rsa-oaep` accepts DigestMethod SHA-384/SHA-512 and MGF1-SHA384/SHA-512 (any pairing with SHA-1/256, resolved independently); an OAEP key too small for the digest (k < 2*hLen+2) is a `DecryptionError`. Previously `UnsupportedAlgorithm`. Round-trip tests only (no external vector).

- **2026-11-14** — **Public API change** (field added; no in-repo importer affected) and a Z1 fix the ReleaseFast lane found: `decryptDataToDocument` wiped its plaintext buffer, but `xml.parse`'s arena holds copies of it too and `Document.deinit` released them unwiped (the ReleaseFast test "Z1: decryptDataToDocument wipes the plaintext IT frees" found the assertion body in a released block; it never ran in ReleaseFast before). The tree's arena is now backed by a private wiping allocator; `DecryptedDocument` gains the `wiper` field that owns it, freed by `deinit`.

- **2026-11-13** — ctgrind harness (`src/ctgrind_harness.zig`; rows `oaep`, `cbc`, `rsa15`, `kw`) and one fix it found: `rsaPkcs1v15Unwrap`'s masked message-extraction loop was lowered by LLVM to a branch on the padding-separator position (the `rsa15` row read 4 in-file contexts, 3 after an asm barrier on the mask). No behavioural change. The rows and their per-context attribution are in `SPEC.md` § Constant-time posture.

- **2026-11-13** — **Public API change** (no in-repo importer affected: `saml` uses `decryptData` / `decryptAssertion`) and two fixes from the 2026-11-13 no-panic sweep (XEN-1..3).
  - **XEN-3 (HIGH, use-after-free):** `decryptDataToDocument` parsed the recovered plaintext and then freed it, but `xml.parse` borrows its input (every element/attribute slice and `Document.source`), so the returned tree pointed into freed memory (reading `root.local` of a 280 KB plaintext segfaulted). It now returns `DecryptedDocument { doc, plaintext }`; `deinit(alloc)` releases the tree, then wipes and frees the plaintext.
  - **XEN-2:** that parse used `xml`'s default element cap (1,048,576, ~350 MiB of tree) on attacker-chosen plaintext; new `Options.max_elements` (default 65,536).
  - **XEN-1:** the base64 text walk under `CipherValue` recursed once per nesting level (depth is the caller's `xml.Options.max_depth`); it is now an explicit heap stack (1,000,000 levels decode).

- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `ctEqMaskUsize` is `rsa.ctEqMaskUsize` instead of a verbatim private copy.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** AES-128/256-GCM decryption now runs on the zig-libs `aesgcm` module instead of `std.crypto.aead.aes_gcm` (std AES-GCM is 2.6x slower on Zig 0.17, #36256). Same bytes on the wire; new dependency `aesgcm` in `meta.deps`. Bulk path not re-measured yet.
- **2026-10-10** — AES-192: `aes192-cbc`, `aes192-gcm` and `kw-aes192` are accepted, over the new `aes192` block cipher (through `aescbc`), `aesgcm.Aes192Gcm` and `aeskw`'s 24-byte KEK arm; new deps `aes192`, `aesgcm`. The test that pinned AES-192 as `UnsupportedAlgorithm` is now a round trip of both content modes under kw-aes192 and rsa-oaep; the fuzz harness's algorithm lists gain `aes192-gcm` and `kw-aes192` (appended, so existing seeds keep their meaning).
- **2026-10-09** — tests: deterministic fuzz driver `XMLENC_FUZZ` over the existing `decryptData` harness, which now also checks that a genuine encrypted document decrypts to the exact plaintext and an AES-GCM one with 1-3 octets flipped fails (or yields the same plaintext).
- **2026-10-09** — **BREAKING:** `decryptData`, `decryptAssertion` and `decryptDataToDocument` take
  the RSA key by pointer (`sk: *const rsa.SecretKey`, was by value): a by-value `SecretKey` is a
  full copy of `d`, `p`, `q`, `dP`, `dQ`, `qInv` in the caller's frame that the module cannot wipe.
  `decryptData` (and through it the other two) now runs under a 64 KiB dead-stack burn
  (`src/burn.zig`, one-shot RSA-class); `stackprobe_test.zig` probes all three. The private
  helpers (`unwrapCek`, the OAEP / PKCS#1 v1.5 arms) pass the key by pointer too. Migrated in-repo:
  `saml` (two call sites), the example, the tests; also `aescbc.decrypt` now takes its key by
  pointer (see `aescbc`).
- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE:** RSA-OAEP unwrapping passes the key to rsa by pointer,
  and the test key fixtures and the example build through rsa's out-param constructors
  (rsa 2026-10-08).
- **2026-09-11** — A1 fix campaign round 2 (`QUESTIONS-ROUND-2.md` Q4,
  cross-module with `rsa` — one commit, both modules). **F3's OAEP arm,
  closed.** `rsaOaepUnwrap` used to `try rsa.decryptOaepH(...)`: a failed
  OAEP unwrap returned `error.DecryptionError` immediately, before
  `decryptData`'s downstream AES-GCM/CBC pass over the content ciphertext
  ever ran — the same caller-scope timing asymmetry the 2026-09-03 fix
  closed for PKCS#1 v1.5 and AES-KW (measured then: 97.0% classifier
  accuracy over a 3 MiB CBC ciphertext), left open for OAEP because closing
  it needed either a second OAEP-decode implementation inside this module
  or a new entry point in `rsa`. New `rsa.decryptOaepHNoFail` (additive;
  every existing `rsa` OAEP function keeps its signature and behavior)
  reports a padding failure as data (`.ok = false` plus the raw RSADP
  output) instead of an early `error`; `rsaOaepUnwrap` now builds a decoy
  CEK from that raw output with the SAME `decoyCek` helper the PKCS#1 v1.5
  arm already used, so all three RSA/AES-KW key-transport algorithms share
  one decoy-derivation path and `decryptData` always reaches its AES pass.
  See `SPEC.md` "Constant-time posture" for the full before/after. No public
  API change in this module (`rsaOaepUnwrap` was already private).
  `scripts/modtest xmlenc`: 43/45 (Debug/ReleaseSafe, 2 unrelated skips),
  45/45 (ReleaseFast).

- **2026-09-10** — A1 fix campaign. Verified against the TREE, not the
  2026-09-03 audit ledger text (which is now stale on one of its two
  "recorded, not fixed" items):
  - **Fuzz-harness single-input finding — REFUTED, not fixed.** The
    2026-09-03 entry below recorded `test "fuzz: decryptData never panics…"`
    running exactly one empty-string input under `zig build test-xmlenc`.
    That was true when written, but `a240f0d1` (2026-09-07, "xmlenc: one
    document, built the same way, for ever" — already on this branch, `git
    merge-base --is-ancestor a240f0d1 HEAD` confirms ancestor) already fixed
    it: `xmlenc_seeds` now has 12 real scripted entries (measured there: 6/6
    content algorithms, 5/6 key algorithms, 12 distinct documents, 1357
    unstructured octets — see that entry above). Zig's `test_runner.zig`
    `fuzz()` (non-`-Dfuzz` build) runs `testOne` once per corpus entry plus
    one unconditional empty-`Smith` smoke test, so today's deterministic-lane
    count is `12 + 1` from the corpus test plus `1` from the explicit
    reachability call at the end of `test_roundtrip.zig` = **14** entries
    into `fuzzDecryptData` (not 1). No further change made here.
  - **The OAEP arm of the constant-time gap — STILL OPEN, left open.**
    `rsaOaepUnwrap` (`root.zig`) still returns early
    (`catch return error.DecryptionError`) on an OAEP decode failure, so the
    per-arm asymmetry the 2026-09-03 fix closed for `rsa-1_5`/AES-KW remains
    for `rsa-oaep`/`rsa-oaep-mgf1p` — confirmed unchanged in the tree, same
    as `SPEC.md`'s "Constant-time posture" section already documents. Closing
    it needs one of: (a) reimplementing OAEP unpadding locally inside
    `xmlenc` (duplicating `rsa.decryptOaepH`'s crypto, so a decoy can be built
    from the raw RSA block the way `rsaPkcs1v15Unwrap` already does), or (b)
    extending the `rsa` module's own public surface (a module outside this
    fixer's assigned scope, and a decision with its own consumers to weigh).
    Neither is a mechanical fix a fixer should make unilaterally on a
    security-sensitive decrypt path — see the disposition in
    `A1/xmlenc.md` for the question left for the user.

- **2026-09-07** — **Test-only: `fuzzDecryptData` built ONE document, the same
  way, for ever.** It had no corpus, so the ordinary test lane runs exactly one
  round of `in = ""` and every `Smith` draw on an exhausted input returns its
  minimum. `smith.bytes(&raw)` consumed nothing, `raw_len` was 0, and all
  eleven knobs after it collapsed: `content_alg` and `key_alg` were both index
  0 of six, `digest_alg`/`mgf_alg`/`oaep_params` were all null,
  `cipher_reference` and `omit_key_info` were false, `allow_weak_rsa15` was
  false, and the KEK was 16 zero octets. The unstructured direction underneath
  — whose comment says it exists "so the XML framing itself is fuzzed and not
  only the fields inside a fixed template" — was handed the **empty string**.
  Measured 2026-09-07: **1 document, 1 of 6 content algorithms, 1 of 6 key
  algorithms, 0 octets of unstructured XML.** The knobs now come out of one
  `smith.slice`: a 16-octet script prefix read through `testkit.fuzz.Cursor`,
  then the payload the base64 fields are cut from. Measured after: **6 of 6
  content algorithms, 5 of 6 key algorithms, 12 distinct documents, and 1357
  octets down the unstructured path.** ⭐ Acceptance is not pinned and cannot
  be: none of these payloads is a real ciphertext, so the guard pins the
  algorithm SPREAD and the document count instead — the three numbers that
  were all 1.

- **2026-09-03** — Drift re-audit (last audited `d163578`, ~737 lines since). Five fixes,
  seven mutations, seven red.
  - **The constant-time v1.5 unpadding was defeated by its own caller.**
    `rsaPkcs1v15Unwrap` goes to real lengths to hide whether a block is PKCS#1-conforming —
    mask arithmetic, a fixed-shape extraction, a masked publish — and then `decryptData`
    leaked exactly that bit at millisecond scale, because a conforming block with a
    correctly-sized payload went on to decrypt the whole attacker-sized content while a
    non-conforming one returned having done none of it. All three outcomes collapsed to the
    same `error.DecryptionError`, so the **value** was collapsed and the **work** was not.
    Measured, interleaved, in ReleaseFast over a 3 MiB CBC content ciphertext: min-of-8
    queries with a fixed threshold classified conforming vs non-conforming **194/200 =
    97.0%**, and the distinguisher's strength is chosen by the attacker, because it comes
    from the content size, which is their input. This is the Bleichenbacher /
    Jager-Somorovsky oracle the module's own doc comment names as the reason `rsa-1_5` is
    gated at all.
    Fixed with the RFC 8017 §7.2.2 / TLS countermeasure: a failed unwrap now yields a
    **decoy CEK** of exactly the content algorithm's key length, the content is decrypted
    either way, and the answer is decided by the validity mask afterwards. The decoy is
    derived from secret material the peer cannot compute — the raw RSA block for v1.5, the
    KEK for AES-KW — because a *predictable* decoy would let them craft content that
    authenticates under it and read the bit back out of the success/failure answer. The
    content key-length check moved from `decryptData` into the unwrap's mask for the same
    reason: checked one frame up it was the third arm of the same oracle. ⛔ OAEP still
    returns early; the decoy needs secret material and the only secret on that path is
    inside `rsa.decryptOaepH`, so closing it means either a second modular exponentiation
    (a louder difference than the one being closed) or a change to `rsa`'s surface.
    Recorded in SPEC.md.
  - **The EncryptedKey's 1024-byte cap bounded nothing.** `readCipherValue` ran
    `textContent(alloc)` — one full copy of the attacker's base64 — then grew an ArrayList
    byte by byte — a second — and only then checked the decoded size. So the cap bounded
    the OUTPUT while the work was unbounded. Measured: one 64 MB unauthenticated document
    reached **191,005,769 bytes of peak live allocation and 474 ms**, 186,000x the stated
    bound, all of it spent before the private key is touched — and `saml`'s
    `EncryptedAssertion` path reaches here pre-authentication. The source is now bounded
    before anything is copied (base64 spends 4 characters per 3 bytes, so a character count
    past that ceiling cannot decode within the cap whatever it contains), and the
    compaction allocates once at the exact size. Same document, after: **7 bytes**.
  - **Duplicate `CipherData`/`CipherValue` were decrypted first-match.** The xenc schema
    allows exactly one of each and `xmlsec1 --decrypt` refuses such a document outright —
    measured against the C reference on 14 crafted variants of this module's own fixture:
    two documents that xmlsec1 will not process at all yielded plaintext here, chosen by
    whichever copy came first. That is signature wrapping's shape one layer down. Now
    `error.MalformedStructure`, which is agreement with the reference.
  - **`decryptDataToDocument` freed the recovered assertion unwiped** — a CONVENTIONS §2.1
    **Z1** site (this function allocates and frees the plaintext itself and never hands it
    out). The repo-wide zeroization pass that added the wipes inside `decryptData`, and
    wrote the paragraph on its doc comment saying "every buffer *this* module frees on the
    way there ... is wiped here", walked past the sibling three lines below it. Measured
    with a free-scanning allocator in ReleaseFast: 1 of 12 released blocks still held the
    whole SAML subject identity and every attribute asserted about it. The existing `Z1:`
    regression test covered only the CBC scratch; it now covers this path too.
  - **Six refusals gained the tests they never had.** A corpus of VALID documents cannot
    exercise a refusal — the lesson this module's own previous audit recorded — and nine
    guards could each be deleted with the whole suite green, four of them memory-safety
    bounds on lengths the peer chooses. ⚠ One of the reported nine did not survive
    verification: removing the AES-KW `wrapped.len < 24` floor does NOT slice a 64-byte
    array to ~2^64, because the `plain_len > out.len` check on the next line catches it;
    what it does is turn a typed error into an integer-overflow panic, which is still a
    broken promise (SPEC: "typed errors, never panics") and is now red under mutation.
- **2026-09-03** — Docs. README's "no padding/oracle signal" was false as written and had
  already propagated into `saml`; both now say what is true — the error value carries no
  signal and, since this release, neither does the work. README's and SPEC's allow-list
  rows claimed OAEP's "MGF matches digest"; the code resolves DigestMethod and MGF
  **independently** and defaults MGF to MGF1-SHA1 whatever the digest is (the module has a
  test asserting exactly that, and its own second external fixture is such a pair), so both
  rows understated the accepted algorithm surface — the wrong direction for an allow-list to
  be wrong in. `example/main.zig`, the pattern an integrator copies, freed the recovered
  plaintext bare while `decryptData`'s doc comment tells callers to wipe it; it now does.
  SPEC's constant-time section is rescoped from one callee to `decryptData`.
- **2026-09-03** — ⛔ **Recorded, NOT fixed.** The OAEP arm of the work-collapse above.
  And `test "fuzz: decryptData never panics on a hostile EncryptedData"` passes an empty
  `FuzzInputOptions.corpus`, so under `zig build test-xmlenc` — the command SPEC.md names
  as this module's verification — Zig's test runner executes the harness on exactly **one**
  input, the empty-string smoke case. It is a compile check in the lane that runs, not
  coverage, and it is the direct reason the length bounds above could be deleted green. A
  committed corpus would fix it; the shapes are in the new refusal table meanwhile.

- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against RFC
  3394 §4.1's published test vectors.
- **2026-07-22** — New module: XML-Encryption (xmlenc-core-1) decryption.
