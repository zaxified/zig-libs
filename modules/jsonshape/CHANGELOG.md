# jsonshape — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **BEHAVIOURAL (strict dialect):** the JSONPath compliance suite moved from 715 to 753 cases, and with it: `^` and `$` in a `match` /
  `search` pattern are ordinary characters (RFC 9485 has no anchors), and blanks inside the brackets of a singular query that is compared
  (`$[ 'a' ] == 1` in a filter) are refused, as RFC 9535's grammar has it.
- **2026-12-23** — **BEHAVIOURAL:** the work budget that comes with `max_object_members` grows with the document and the cap (`jsontext.probeWorkBudget`): large honest feeds of many records pass, and raising the cap lets one object of that size through. `deduplicateLocated` no longer hashes paths with a fixed seed.
- **2026-12-23** — **SECURITY, BEHAVIOURAL:** `shape` / `parseDocument` refuse a feed with an object of more than `max_object_members` (new in `ShapeSpec` and `DocumentOptions`, default 1000, 0 = none) members, or whose sum of members² exceeds `jsontext.default_max_probe_work`, as `error.NodeLimit`, before parsing it. Keys chosen to collide made the parse cost the square of their number (220 KB: 1.2 s).
- **2026-12-13** — Tests only: delta mutation of the custom-function parser and evaluator and the Normalized Path order (93/101, 8 equivalent); new tests for escapes, name limits, the registry limit and the work charged to function arguments and results.
- **2026-12-12** — **ADDED** custom functions: `compileWith(a, text, diag, fns)`, `Function`, `FnType`, `FnValue`, `FnError`, `FnEnv`, with RFC 9535 §2.4.3 well-typedness checked when the path is compiled; and `sortLocated`, `deduplicateLocated`, `compareNormalizedPaths` (theory/jsonpath's order). `compile` is `compileWith` with no functions and behaves as before. **Source-visible:** `Error` gains `FunctionFailed` (a function returned `error.Failed` or a result of the wrong type); a caller that switches over `Error` exhaustively needs one more prong. `compileWith` alone can return `error.InvalidRegistry`; `CompileError` is unchanged.
- **2026-12-11** — A declared column of `dataframe`'s new `.map` type is `error.UnsupportedColumnType`, as `.array` is (the spec cannot carry its key and value types). No other change.
- **2026-12-08** — Tests only (no behaviour change): `src/mutation_test.zig`, 18 tests from a whole-module mutation run over `root.zig` (limits at their exact boundary, surrogate-pair edges, Normalized Path escapes, the permissive dialect's corners); the card's mutation score is now whole-module.
- **2026-11-24** — Speed, results and work charges unchanged: a comparison of a singular query with a number or boolean literal (`@.price < 50`, `@.active == true`) walks the query directly (`singularPtr`, a pointer into the document, the same charges and depth and match-limit checks as `evalSegs` in the same order) and compares without building the literal's value (`compareLit`); other operands take the former path through a sub-evaluation. Shield bench (same host, ABAB): `eval_filter` 1.65 to 0.85 times serde_json_path (332 us to 172 us). Tests pin the equality of both walks with `runQuery` and of `compareLit` with `compare`, work used included.
- **2026-11-21** — **Behaviour change:** a declared `.list` / `.struct` column (`JsonCol.type`) is built instead of refused with `error.UnsupportedColumnType`: array (object) nodes become list (struct) cells decoded with `dataframe.jsonDecode` (element and fields inferred over all rows), other nodes and missing keys are null. `.array` is still `UnsupportedColumnType`. A code that relied on the error for `.list` / `.struct` now gets a frame.
- **2026-11-20** — **Source-breaking (pub error set):** ADDED `Error.NodeLimit`, so an exhaustive `switch` over `jsonshape.Error` (and `ShapeError`) needs the new value. ADDED `ShapeSpec.max_nodes` and `DocumentOptions.max_nodes` (default 0 = no ceiling, behaviour unchanged): an opt-in cap on the number of JSON values, counted in the depth pre-scan and refused before the parse. Tests in `root.zig`.
- **2026-11-20** — **SOURCE-BREAKING (correction of the 2026-11-19 entry):** the three new `ShapeError` values are added to the error set even with `strict` off, so a consumer's exhaustive `switch` over `shape`'s error fails to compile until it gains an arm for `PathSyntax`, `PathNotFound` and `NotAnArray` (runtime behaviour with `strict = false` is unchanged). The module's own example had exactly that break and now has the arm.
- **2026-11-19** — New opt-in `ShapeSpec.strict` (default false: no behaviour change) with `ShapeError.PathSyntax`, `PathNotFound` and `NotAnArray`, so a wrong `path` is told apart from a genuinely empty result (Jayway JsonPath's definite/indefinite split; see SPEC § Backlog).
- **2026-11-10** — **CHANGED**: a column declared as dataframe's new fixed-size `.array` is refused with `error.UnsupportedColumnType`, as `.list` and `.struct` are (the conversion switch would otherwise reach `unreachable`).
- **2026-11-10** — **ADDED**: a `.binary` column (dataframe's new Binary) reads a JSON string as base64, the form dataframe's writers emit (`dataframe.parseBinary`); anything else null.
- **2026-11-10** — **ADDED**: a `.time` column (dataframe's new time of day) reads `"HH:MM:SS"` text or microseconds since midnight by `Value.cast(.time)`, as `.timestamp`/`.duration` read theirs; outside one day null.
- **2026-11-10** — **ADDED** (follows dataframe wave W11): a column declared with one of dataframe's width types (`int8` … `uint64`, `float32`) reads the JSON number into that width, range-checked by `Value.cast` (out of range: null, as for an Int64 that does not fit); a UInt64 above `maxInt(i64)` (a number string to `std.json`) is read exactly.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the depth check calls `jsontext.depthWithin` (same limit, same `error.DepthLimit`); `DuplicateKeys` is now an alias of `dataframe.JsonDuplicateKeys` (same two values); new dependency `jsontext`.
- **2026-11-08** — BREAKING: `shape` returns a `dataframe.Frame` (it was a `dataset.Dataset`); the module now depends on `dataframe`, not `dataset` (step R of the dataframe split). `shapeFrame` is a deprecated alias of `shape` for one release. Cells are `dataframe.Value`s, text copied by the frame builder, so nothing borrows the JSON tree. ADDED: declared `.categorical` (read as text, stored encoded) and `.duration` (parsed as `.timestamp` is, ISO 8601 duration text or microseconds) columns; a declared `.list` or `.struct` column is the new `error.UnsupportedColumnType` of `shape`'s new error set `ShapeError = Error || error{UnsupportedColumnType}` (`Error` itself is unchanged; checked before any cell is read; SPEC Backlog). Every other refusal and limit is unchanged.

- **2026-11-05** — ADDED `shapeFrame`: `shape` into a `dataset.Frame`, same cells, refusals and limits.

- **2026-11-02** — NO CONSUMER-VISIBLE CHANGE: the compile charge's square is called what it is, a conservative guess.

- **2026-11-02** — FIXED, independent review of the new layer, all unreleased. Distinct patterns from the document no longer cost memory per compile (a `regex.Builder` and a fixed cache of 8; 1000 compiles grew an arena by far over 2 MiB, 64 literals by 122 MB, now capped), at the price of 1024 instructions per program rather than 4096. A Normalized Path charges its bytes. `match`/`search` charge the subject scaled by the program: a 908-instruction program took 8.4 s per MiB against 1 M steps. A `Path` no longer borrows its text. `^` and `$` are anchors only at a branch's first and last atom, literal elsewhere. Nested counts are bounded. `query`, `queryLocated` return exact slices.


- **2026-11-02** — ADDED, no change at existing call sites except `match()`/`search()`, which selected nothing and now work: the full RFC 9535 query API, `compile` (strict grammar, `Diagnostic` with the offset), `query`, `queryFirst`, `queryLocated` (Normalized Paths), `parseDocument`. `match()`/`search()` over the sibling `regex` (new production dependency), through an I-Regexp check in `src/iregexp.zig` that refuses the engine's wider syntax. `ShapeSpec.duplicate_keys` (default `.reject`, unchanged). The JSONPath Compliance Test Suite (715 cases, BSD-2-Clause) frozen in `src/testdata/cts.json`, all passing; a deterministic fuzz harness (`JSONSHAPE_FUZZ`).

- **2026-10-31** — **CONSUMER-VISIBLE (error set widened):** no-panic sweep + blind review (§ GW). `Error` gains `WorkLimit` and `DepthLimit`. `ShapeSpec.max_work: ?usize = null` (auto `1_000_000 + 16 × input bytes`) bounds every path step, filter, comparison, string conversion and output cell of one `shape` call; `ShapeSpec.max_depth: u32 = 512` refuses deeper documents before parsing; a descent past the path depth of 64 is `DepthLimit` instead of silently missing matches; long `||`/`&&` chains evaluate iteratively (50k terms overflowed the stack).


- **2026-10-18** — Ported to Zig 0.17.0. comptime `strRepeat` helper: larger `@setEvalBranchQuota` (0.17 counts more branches per iteration).
- **2026-10-04** — ADDED: RFC 9535 JSONPath (survey 2026-09-30 gap) and paths as column keys.
  - Selectors: quoted names with RFC escapes, negative indices, slices (§2.3.4.2.2 algorithm),
    unions (`[0, 'a', 1:3]`), `..*` / `..[sel]`; filters over array elements AND object member
    values with `&&`, `||`, `!`, parentheses, existence tests, singular queries on both sides
    (`@.a.b`, `@[0]`, `$.x`), `length()` / `count()` / `value()`. Checked against the RFC's own
    example tables (§2.3.1–§2.5, Table 11). Not supported: `match()` / `search()`.
  - `JsonCol.key` (and `ShapeSpec.x`/`y`): a key with `.` or `[` that is not a field of the item
    is a path from it (`meta.ts`, `tags[-1]`; `$…` from the root). An existing field of that
    exact name still wins, so v1 keys are unchanged.
  - BEHAVIOUR (filters, RFC semantics): an absent member is Nothing, so `@.x != v` now HOLDS
    where `x` is missing (it used to fail every comparison), and a cross-type `!=`
    (`@.n != "a"` on a number) holds; `[?…]` now also filters an object's member values; an index
    or number literal with a leading zero, a sign other than `-`, or beyond ±(2^53 − 1) is not
    well-formed (selects nothing). No analytics consumer config uses a filter (checked).
  - Mutation 2026-10-04: 42 mutants, 39 killed, 2 equivalent (reasoned in SPEC), 1 removed with
    the dead guard it pointed at; 2 tests added.

- **2026-09-17** — Docs only, no behaviour change: corrected the SCOPE claimed
  for `MAX_MATCHES`. It bounds the RESULT, not the traversal. The counter
  advances only where a match is recorded, so a path whose final name never
  occurs matches nothing, the cap cannot fire, and `recursiveFind` still walks
  the whole document — its cost is then a function of the document's size,
  which a caller accepting untrusted input has to bound itself. The doc comment
  and README read as though the cap bounded both. Reported by a downstream
  consumer, which also re-confirmed that the headline case is genuinely closed:
  the 163,831 B branching document under the fixed 6-byte path `..a..a` now
  returns `error.TooManyMatches`.

- **2026-09-03** — Drift re-audit (710 lines since the last one, i.e. most of the
  module). ⚠ **BREAKING:** `Error` gained `TooManyMatches` and `ShapeSpec` gained
  `max_matches`.
  - An out-of-range JSON number reached a bare `@intFromFloat`. A remote `1e300`
    into an `.int` column was undefined behaviour: SIGABRT in Debug **and**
    ReleaseSafe, silent i64-minimum in ReleaseFast — three modes, three answers,
    none of them SPEC.md's "a shape mismatch never panics or propagates as an
    error". Now degrades to `.null` like every other mismatch.
  - The `.decimal` column had the same defect one module over, with the guard on
    the **wrong value**: `dataset`'s `Value.cast` checked `isFinite(f)` and then
    converted `f * 1e12`, so a finite `1e30` reached `@intFromFloat` as `1e42`,
    which does not fit `i128`. `dataset.Value.asInt` had a bare `@intFromFloat`
    on its own public API. Both fixed there, via a new `Value.floatToInt`.
  - **`MAX_PATH_DEPTH` was advertised as the DoS control and is not one.** It
    bounds depth; `..name` visits every value at every level, so matches grow
    with the document's *branching*. Measured with a fixed, operator-written
    6-byte path (`..a..a`) where only the document is hostile: 163,831 B →
    393,220 rows, peak RSS 65 MiB (~417x), superlinear. New `MAX_MATCHES`
    (65,536, overridable) bounds matched nodes **and** the items they flatten
    into — bounding matches alone is the same mistake one level down, since one
    match that is a large array becomes that many rows.
  - Three guarantees had no gate at all, each verified by mutation: raising
    `MAX_PATH_DEPTH` to 4,000,000 left the suite green (and segfaulted a 1.2 MB
    document); deleting the `.index` bounds check left it green with an
    out-of-bounds read; and the test named "back-compat — legacy dot-path
    resolves identically" stayed green with `isLegacyPath` forced to always
    return false, because both engines agree on its fixture. All three now have
    tests, each seen red under exactly that one-line mutation.
  - Docs: README claimed `..name` "finds every `name` field anywhere under the
    current node" (it stops at depth 64, silently) and understated the error set.
    This entry also covers `51a369c3`, which added the entire JSONPath dialect —
    a second path language with no changelog entry at all.

- **2026-07-18** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on jq (C) (design
  reference, not a test anchor).
- **2026-07-09** — New module: JSON → `dataset` reshaping — dot-path descent + typed
  column projection (jq-style minimal subset).
