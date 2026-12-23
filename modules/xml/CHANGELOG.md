# xml — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `Reader` finds a namespace prefix among up to eight open bindings without hashing it.
- **2026-12-23** — **BREAKING (field types), SECURITY:** a document could make its IDs, namespace prefixes, attribute names or entity names collide in `std`'s fixed hash, so parsing (also in `Reader`) cost the square of their number; 60 000 elements with an `id` took seconds. The tables now use keyed SipHash (`keyedhash`, new dependency). `Document.ids` is now a `Document.IdMap` (a `std.HashMap` that holds its key): `get`, `contains`, `count` and iteration are written as before, writing to it is not possible, and code that named its type writes `xml.Document.IdMap`. `NsScope.PrefixIndex` changed the same way.
- **2026-12-23** — **BEHAVIOURAL, SECURITY (memory exhaustion), not breaking:** A 4 MiB document could make `parse` build a 550 MB tree whatever `max_elements` was. Affected: tags 2026-09-19 to 2026-12-19. `Options.max_elements` counts comments, processing instructions and CDATA sections as well as elements. They were free, so 4 MiB of `x<!---->` in one element passed any limit and built a 550 MB tree; a caller that lowered the limit against such input was not protected. A document with more of them than the limit is `TooManyElements` now. The memory per counted node (up to 1.2 KB) is documented at the option.
- **2026-12-23** — **BEHAVIOURAL, SECURITY (markup injection), not breaking:** Whoever chose an element, attribute or prefix name of a tree built by hand could inject markup into the output. Affected: tags 2026-10-07 to 2026-12-19. `writeElement` and `writeDocument` refuse a hand-built tree whose element, attribute or namespace prefix name is not an NCName (`InvalidName`). They wrote it as it was, so a name such as `e><script` became markup. A tree from `parse` is written as before.
- **2026-12-23** — **ADDITIVE:** `xml.Reader` (`xml.reader`), a pull reader over a `std.Io.Reader`: one event at a time, no tree, memory bounded by its options, so a document larger than memory can be read. Same verdicts as `parse` with `utf8_only`, except that duplicate IDs are not reported and elements are not counted. Its events come before the document is known to be well-formed. On a worksheet 1.6 times as fast as libexpat.
- **2026-12-23** — **BEHAVIOURAL, not breaking:** the part of a name after the colon must start like a name (Namespaces in XML 1.0 [4] NCName): `<a:1b xmlns:a="u"/>`, an attribute `a:-c` and a declaration `xmlns:1a` are `InvalidName` now. They were accepted, while libxml2 and expat refuse all three.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** parts of the tree parser became functions of their own, so that a second reader of the same grammar can use them: the attributes of a start tag, the namespace declaration rules, the duplicate attribute check, the end tag, the PI target. One `CharRef` replaces two copies of the character reference loop, one `DoctypeSkip` the two nested loops that skipped a DOCTYPE. Same verdicts, same errors, same trees.
- **2026-12-15** — **BEHAVIOURAL, not breaking:** under `.internal_entities` a `%name;` inside the value of a PARAMETER entity declaration is now refused with `UnsupportedEntity` (the value used to be skipped unparsed), as XML 1.0 §2.8 / §4.1 WFC "PEs in Internal Subset" and expat/libxml2 do; general entity values already refused it. Found by the whole-module mutation run.
- **2026-11-21** — **Behaviour change (stricter):** `parse` now refuses what libxml2 refuses and it accepted: under `doctype = .ignore` / `.internal_entities` a second DOCTYPE, one after the root or inside content, one with no name (`<!DOCTYPE>`) or a `]` without `[` is `UnexpectedChar`; `xmlns="http://www.w3.org/XML/1998/namespace"` is `NamespaceError`. Also: any XML 1.0 5th-edition `version="1.N"` other than `1.1` is accepted (read as 1.0), as libxml2 does; before, only `1.0` was.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `asciiEqualIgnoreCase` is now an alias of `std.ascii.eqlIgnoreCase` (identical semantics: equal length, per-byte ASCII lower-casing). (duplicate-code pass)
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written hex-digit switch is replaced by `std.fmt.charToDigit(c, 16)` (same digits accepted, both cases, same results).
- **2026-10-24** — **Behaviour change (fix):** a CR (CR LF or lone CR) inside a CDATA section is now
  normalized to LF like everywhere else in the document (XML 1.0 §2.11), so `Child.content.cdata` and
  the C14N that `xmldsig` digests from it match libxml2. Before, the CR was kept (one of the three
  leniencies recorded the same day); `xmldsig` already normalized when canonicalizing, so its digests
  do not change — a consumer reading `.cdata` directly does see LF now.


- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-04** — **mvp → core** (reference: libxml2 2.15 / libexpat 2.8).
  - **New: input encodings** UTF-16 LE/BE (BOM or Appendix F detection), ISO-8859-1, US-ASCII,
    transcoded to UTF-8 up front (`Document.source_encoding`, `SourceEncoding`,
    `Options.utf8_only`). **Behaviour change:** these were `UnsupportedEncoding` before and are
    now read — also by `xmldsig`/`saml`/`xmlenc`/`netconf`, which can set `utf8_only` to keep the
    old refusal. `Document.source` is the transcoded UTF-8 text for such input.
  - **New: `DoctypePolicy.internal_entities`** (opt-in; `.reject` stays default): internal general
    entities, text-only, bounded by `max_entity_depth` / `max_entity_expansion` (bytes plus one per
    reference). New errors `UnsupportedEntity`, `EntityLoop`, `EntityLimit`.
  - **New: writer** — `Writer`, `writeDocument`, `writeElement` (`writer.zig`); `isNameStartChar`,
    `isNameChar`, `isXmlChar` are now public.
  - **Evidence:** libxml2 via lxml as a black-box oracle (`tools/gen_core_vectors.py` →
    `core_vectors.zig`, 27 cases); the writer's output read back by libxml2 equals the original's
    C14N for 119/119 documents (`tools/writer_oracle.*`); every xmlconf accept vector round-trips
    and 102/105 expand under `.internal_entities` (3 hold markup in an entity); fuzz driver
    (`XML_FUZZ`) 360 000 runs clean. Mutation 30 mutants, 29 killed (2 by new tests), 1 argued
    equivalent. Self-review found and fixed an entity fan-out over EMPTY replacement text that
    charged nothing (10^n expansions, 0 bytes) — every reference now costs one unit.

- **2026-09-11** — A1 fix campaign round 2 (`QUESTIONS-ROUND-2.md` Q5/Q7,
  audit `A1/xml.md`, five findings closed). BEHAVIOURAL — see SPEC.md's new
  "BEHAVIOURAL" section for the full rationale:
  - **F3 (MED)**: line-ending normalization (XML 1.0 §2.11) now applies
    inside comment and PI content, not just text/attribute values. A
    document with a raw CR inside a comment or PI now canonicalizes
    byte-for-byte identically to `xmllint --c14n` instead of one byte off
    (verified black-box). BEHAVIOURAL for such documents' canonical form.
  - **F4 (MED) and F9 sub-finding "M16" (LOW)**: `parseNameRaw` now decodes
    UTF-8 and checks every name character against the real Unicode
    `NameStartChar`/`NameChar` production, instead of accepting any byte
    `>= 0x80` and never decoding a name's bytes independently of the
    whole-document UTF-8 check. Four measured accept-direction divergences
    from libxml2/expat (U+00B7 or U+0300 starting a name, U+00D7 mid-name)
    are now rejected, verified black-box against `xmllint`/Python's expat.
    BEHAVIOURAL: some previously-accepted non-ASCII-but-out-of-grammar names
    are now `error.InvalidName`.
  - **F7 (LOW)**: a PI target starting with `xml` (`xml-stylesheet`,
    `xmlfoo`, …) is now accepted identically at byte 0 of the document and
    everywhere else — only the exact target `xml` (any ASCII case) is
    reserved per XML 1.0 §7. `parseXmlDecl` no longer errors on a
    non-declaration `<?xml...` prefix; it now falls through to the ordinary
    PI path. Verified black-box against `xmllint`/expat. BEHAVIOURAL: a
    document with a `<?xml-stylesheet?>`-shaped PI at byte 0 is now accepted
    instead of rejected.
  - **F10 (LOW)**: `DoctypePolicy.ignore`'s DOCTYPE skip now tracks quote
    state for the whole declaration, not only inside an internal subset's
    `[...]`, so a literal `>` inside a `SYSTEM`/`PUBLIC` external identifier
    literal no longer ends the skip early. Verified black-box. BEHAVIOURAL
    for `.ignore` (not the default policy) with such a document.
  - **"F5-zbytek" (MED, the second half of the earlier F5)**:
    `Document.findByAttr` no longer recurses on the machine stack — same
    fix and shape as `Element.textContent` (F5, 2026-09-10): an explicit
    heap stack. Measured (ReleaseFast): the old recursive body succeeded at
    depth 500,000 and SIGSEGV'd at depth 700,000; the new body succeeds past
    2,000,000. **API change**: `findByAttr` now takes an
    `std.mem.Allocator` and returns `std.mem.Allocator.Error!?*Element`
    instead of `?*Element`. All three in-repo callers were fixed in the same
    commit: `xmldsig.resolveReference`, `saml.signedTargetMatches` (7 call
    sites), `netconf`'s `rpc.zig` test.

- **2026-09-10** — A1 fix campaign (audit `A1/xml.md`, five findings closed):
  - **F1 (HIGH)**: `Element.inScopeNamespaces` was O(k^2) in the number of
    in-scope namespace declarations (rescanned everything collected so far
    per declaration), reachable pre-authentication through `xmldsig`'s
    inclusive C14N at the apex. Rewritten around a `StringHashMapUnmanaged`
    seen-set, O(k). Measured (ReleaseFast, single call): 102,400
    declarations dropped from 6,485 ms to 11.5 ms, 563x, with the same
    output set and order as before (pinned by a dedicated regression test
    written and verified against the OLD body first). The allocation
    contract changes: the function now allocates a temporary map, freed
    before returning.
  - **F5 (MED, partial)**: `Element.textContent` no longer recurses on the
    machine stack — rewritten around an explicit heap stack, same allocator
    the function already took, no signature change. Measured (Debug): the
    old recursive body SIGSEGV'd at depth 200,000 (200,000 nested elements
    around one text leaf); the new body succeeds past 1,000,000.
    `Document.findByAttr`/`findByAttrRec` has the identical recursion shape
    and remains open — fixing it needs either a new allocator parameter or
    an internal fallback allocator, both bigger than this fix and requiring
    a decision this module's fixer brief reserves for the user.
  - **F2 (MED)**: `Options.max_elements`'s own doc comment claimed the
    worst case stays "around 160 MB"; measured directly at the cap
    (367,223,862 B, ~350 MiB) and corrected the comment. No behaviour
    change.
  - **F8 (LOW)**: `findByAttr`'s doc comment recommended it for
    "signature-wrapping-safe lookup" without stating that, unlike
    `getElementById`, it has no duplicate detection. Rewrote both doc
    comments to say what each function actually guarantees. No behaviour
    change (`xmldsig` already enforces uniqueness itself rather than
    relying on this function for it).
  - **F9 (LOW, five of seven mutation-testing gaps)**: M03, M15, M19, M24
    and M27 were all already handled correctly by the parser (three
    unchanged since the module's first commit) — the mutations the audit
    ran against a copy survived only because no test pinned the behaviour.
    Added targeted regression tests for all five; no code changed. M13 is
    left as documented-but-imperfect (the existing surrogate test already
    explains why it cannot fully distinguish the mutation at its one
    reachable call site). M16 (invalid UTF-8 inside a Name is not
    rejected, unlike in text/attribute values) is a live gap, not a test
    gap — left open, now named in SPEC.md's "Out of scope" section.
  - **SPEC.md**: named five findings that stay open because closing them
    changes observable parse behaviour (accepting or rejecting input this
    parser does not today) — F3 (CR normalization skips comments/PIs), F4
    (lenient non-ASCII Name acceptance), F7 (inconsistent `xml`-target PI
    reservation), F9 "M16" above, and F10 (`.ignore` DOCTYPE skip mishandles
    a literal `>` inside a quoted external identifier). No behaviour
    change; SPEC.md now says what the parser actually does.
- **2026-09-09** — Docs: the (since removed) vendored xmlconf vector file carried two NOTICE pointers and both were
  wrong. `../../NOTICE` resolves to `modules/NOTICE`, which has never existed; and the second
  one described the root file as "the root-level attribution index", which it stopped being on
  2026-09-06. `../NOTICE` is now the whole answer. No code or data changed.
- **2026-09-07** — **`fuzzParse` ran one input for ever, and its byte-biasing
  loop had never executed.** It opened with `smith.bytes(&buf)` followed by
  `smith.valueRangeAtMost(u16, 0, buf.len)`; `bytes` consumes
  `min(buf.len, in.len)` octets and the ranged draw then reads eight *more* as a
  little-endian u64, returning the range minimum when fewer remain — so the drawn
  length was 0 for every input a seed can carry. The loop that remaps bytes onto
  XML's own syntax alphabet iterates `buf[0..len]`, so with `len == 0` it never
  ran either: the paragraph above the harness promising a byte pool biased toward
  `<>/="'&;` was describing code that had not executed. With no corpus the target
  replayed `parse("")`, which is rejected on the first byte. Now one
  `smith.slice(&buf)` draw and a 16-document corpus (prolog, CDATA, every
  predefined entity and both numeric forms, namespace declarations, comments and
  PIs, multi-byte UTF-8, plus the duplicate-`ID` signature-wrapping refusal,
  invalid UTF-8, a non-UTF-8 encoding declaration, XML 1.1 and four truncations).
  The biasing stays for `--fuzz` and the guard pins that it is inert on a replay,
  because a biasing loop that DID fire would corrupt every seed into a syntax
  error. Measured 0 accepted / 0 elements before; 16 seeds, 0 mangled bytes,
  7 accepted, 12 elements built after.
- **2026-09-03** — **`Options.max_elements` (default `1 << 20`) and
  `error.TooManyElements`: a bound on BREADTH.** `max_depth` bounded nesting and said
  nothing about how wide a document may be, and a flat document is the cheap shape —
  `<a/>` is four source bytes per element and builds an `Element` plus its children and
  attribute slices. Measured in ReleaseFast, peak LIVE bytes of `parse` alone: 64 KiB of
  source → 6,339,414 B (96.7x), 256 KiB → 32,177,512 B (122.7x), 1 MiB → **163,139,946 B
  (155.6x)** — and superlinear, so a caller that bounds the SOURCE has not bounded the TREE.
  Found from the consumer end: `saml`'s HTTP-Redirect binding capped the inflated octets at
  1 MiB and reached ~163 MB from a 1,496-byte query string, before authenticating anything.
  The default is generous for every document this repo parses (a SAML response is hundreds
  of elements) and caps the worst case near 160 MB instead of leaving it open; a caller
  facing untrusted input should set it far lower, as `saml` now does (8192).
  ⚠ **Additive but not invisible:** a consumer parsing a genuinely enormous document will
  now see `error.TooManyElements` where it previously succeeded, and an exhaustive `switch`
  over `ParseError` does not compile until it handles the new variant.

- **2026-08-06** — Security audit: three findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified: Genuine
  external oracle — the vendored W3C XML Conformance Test Suite
  (then in `src/testdata/xmlconf/`, since removed, see 2026-10-24): 25 `not-wf`
  reject vectors + 105.
- **2026-07-21** — New module: namespace-aware, security-hardened XML 1.0 parser →
  C14N-ready infoset tree.
