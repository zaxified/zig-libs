# jinja — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **SECURITY, fix:** `trim`, `strip`, `lstrip` and `rstrip` with characters given were quadratic (text times
  characters, both from the template), also under a step budget. One pass now. Affected: every tag so far. **BEHAVIOURAL:** they take
  characters away, as Python does, not octets: `'é'|trim('è')` left half a character. `unique` and `groupby` pay for matching mappings.
- **2026-12-25** — **Fix, security relevant for untrusted templates:** a template alone could crash the process. `==`, `!=`, `in`, the list and mapping methods that compare, `unique`, the ordering operators, `pprint` of a mapping with tuple keys and `valueFrom` of a self-holding Zig value recursed over a value with no depth limit, and a `{% for %}` can build a value deep enough to overflow the stack; `pprint` also took 2^depth steps to sort two such tuple keys. Present since the module's first commit (`e8b61fa70`, 2026-07-30; `pprint` since 2026-11-21), in every tag from `2026-08-14`. All stop at `value.max_value_depth` (256) with `error.OutOfRange`, as printing and `tojson` did (Python raises `RecursionError`). **BEHAVIOURAL:** comparing or `unique`-ing values nested deeper than 256 is now that error, and `pprint` accepts 256 levels (was 64).
- **2026-12-25** — New: a step budget for rendering, `Options.max_steps` (default null: nothing changes), `error.StepBudgetExceeded` (`RenderError` gains it: an exhaustive `switch` needs the arm) and `Diagnostic.steps`. Nested loops over two `range(4000000)` now end at once under a budget; the template cannot catch the error, and a host function that does gets no further (SPEC §6.4).
- **2026-12-23** — **SECURITY, fix:** the `unique` filter hashed every list and map to one value, and strings with `std`'s fixed hash, so data from outside made it cost the square of the list length. The hash is now structural and keyed with SipHash (`keyedhash`, new dependency); NaN items, which equal nothing, are kept without entering the table. Results are unchanged.
- **2026-12-23** — No behaviour change: the missing step budget moved to the Roadmap; the quadratic case of `unique` is recorded in the SPEC.
- **2026-12-22** — **FIX, SECURITY (no-panic sweep, answers unchanged):** Crafted text or numbers given to a
  template could hang the render or make it take quadratic time. Affected: tags 2026-08-15 to 2026-12-19.
  `'' * n` / `[] * n` / `() * n` with a huge `n` returned only after `n` loop steps (a hang at `10**18`); now
  empty at once. `striptags`, `unique`, `urlize` (e-mail match) and the substring operations (`count`, `find`,
  `split(sep)`, `replace`, `in`) were quadratic in the size of their input on crafted text; all are linear now
  (`value.findFrom`, two-way search). Delta mutation 37/45 killed, 8 equivalent.
- **2026-12-13** — **FIX (output changes, all now as Jinja2 3.1.6):** (1) in a template that `extends` another, text produced by top-level code was lost: `{% set x = m() %}` with a macro and `{% set x %}…{% endset %}` gave an empty string, and so did the same code in a module it imported. (2) What stands before `{% extends %}` (text, `{{ … }}`, a block position) is printed, and an `{% extends %}` in an untaken `{% if %}` leaves the template its own root instead of an error. (3) An `{% include %}` at the top level of a child, of a template that itself extends another, no longer replaces the child's parent. (4) `self` in a macro, a `{% call %}` body or a recursive loop is that of the template it is written in, not of the caller's; `super()` works in a block called through `self.name()`. (5) `{% autoescape %}`, `{% filter %}` and the body of a `{% set %}` block are scopes: a name set inside is not visible after them. 49 oracle cases.
- **2026-12-13** — Not visible from outside the module: a delta mutation run added Jinja2-recorded corpus cases for a loop value re-entering its recursive loop; no behaviour changed.
- **2026-12-13** — **FIX:** a recursive `loop` value also keeps the `caller` of the macro it stands in, so a re-entered body that calls `caller()` (the loop passed to another macro) sees it. 1 oracle case (`loop_value_keeps_its_caller`).
- **2026-12-13** — **FIX:** a recursive `loop` value runs its body in the scope the loop stands in (like a macro): passed to a macro, to an imported macro, or stored in a namespace and called after its loop ended, `b` of an outer `for` is still visible, a name of the call site's inner loop is not, and `ns.l(items)` works. 4 oracle cases (`loop_value_through_macro`, `_inner_name_not_visible`, `_through_imported_macro`, `_after_its_loop_ended`).
- **2026-12-13** — **FIX:** a stored `loop` value (`{% set outer = loop %}`, `h_call(outer, x)`) re-enters the recursive loop it came from, not the innermost one (the old code ran the innermost; Jinja2 runs the original). `value.Loop` gains a `rec` field. 3 oracle cases (`loop_value_reenters_its_own_loop`, host twin, plain-loop `loop()` error) and a test that a test caught-error leaves the diagnostic alone.
- **2026-12-13** — **FIX:** a host function, filter or test can catch the error of `FilterCtx.call` and let the render go on; that is now safe and clean. `loop()` no longer leaves the output sink pointing at a dead stack frame when its frame allocation fails (visible only to code that catches the error); a function, filter or test that returns success leaves the `Diagnostic` as it was before the call (a caught failure no longer becomes the reason of a later, unrelated one); `loop` of a recursive `for` is a callable value (`h_call(loop, children)`), as in Jinja2. `Environment.addFunction`/`addFilter`/`addTest` document that they may not run during a render.
- **2026-12-13** — **FIX:** `{% call m(i(1)) %}…{% endcall %}` — a call inside the callee expression or the arguments of the call a `{% call %}` block wraps no longer takes the block's `caller` (macro `i` failed with `BadCall`; Jinja2 gives `m` the caller). 2 oracle cases (`call_block_nested_call_in_args`, `call_block_method_call`).
- **2026-12-13** — Not visible from outside the module: tests only (4 more oracle cases for `sameas` on functions and calls through an expression callee, unit tests for the host-function diagnostics, `Args.expect`, `cutUtf8`, a reused `Diagnostic`).
- **2026-12-13** — New: host functions. `Environment.addFunction(name, func, user)` and `jinja.functionValue(&f)` (a function inside the context) make `{{ f(1, k=2) }}`, `{{ obj.f() }}`, `{{ fs[0]() }}`, `{% call f() %}` work; new types `HostFn`, `Function`, a `Value.function` variant (exhaustive `switch`es over `Value` need an arm), `FilterCtx.call` / `failWith` / `Args.expect`, `Options.max_host_calls` (default 1 048 576). `value.Error` gains `HostFailed`, `TooDeep`, `RenderBudgetExceeded`, `NotCallable` (so a function can pass limits through unchanged). `Template.render` resets a reused `Diagnostic` first. Name order and results are pinned against Jinja2 3.1.6 by 66 `host_*` corpus cases; SPEC §6.3, D15/D26/D27.
- **2026-12-13** — **BEHAVIOURAL, not breaking:** a name bound by `{% set %}`, a `for` target or the render context now shadows the built-in global of that name (`range`, `dict`, `namespace`, `cycler`, `joiner`, `lipsum`), as in Jinja2 3.1.6: with a context value `range = 5`, `{{ range(2) }}` is `error.NotCallable` (it called the built-in before); a macro of that name was already honoured. 44 oracle cases (`shadow_*`) added to the corpus and the golden transcript.
- **2026-11-27** — **FIX (behaviour, matches Jinja2 3.1.6):** four divergences found by the delta mutation run, each checked against Jinja2 3.1.6 / CPython 3.14. (1) A line statement swallows every blank line after it, up to the last newline before content (Jinja2 ends it with `\s*(\n|$)`): `"# if 1\n\nB\n# endif\n"` renders `"B\n"`, was `"\nB\n"`. (2) `# with a = 1:` is a syntax error, as in Jinja2 (`parse_with` takes no colon); the other block tags keep accepting it. (3) `pprint` splits a long string at U+0085, U+2028 and U+2029 too (`str.splitlines`). (4) `repr` (and so `pprint`) escapes non-printable code points as CPython does (`\xNN`, `\uNNNN`, `\UNNNNNNNN`; `str.isprintable` via `unitext.isPrintableCp`) instead of printing them verbatim. Delta run 379/406, 27 eq; tests in `src/mutation_test.zig`.
- **2026-11-24** — Behaviour change: `|tojson` writes strings with `jsontext.writeString` (`ascii_only`, `escape_del`, `.reject`, `escape_chars = "<>&'"`). (1) Ill-formed UTF-8 in a string is now always `error.BadArgument`; before, a stray continuation byte (80..BF) or F8..FF was written as `\u00XX` while every other ill-formed sequence was `BadArgument`; the reference only ever sees `str`, so no valid input changes. (2) DEL (0x7F) is written `\u007f` as CPython's `ensure_ascii` does (it was raw). Everything else is byte-identical to the old writer (differential over 400,000 random and edge strings, run before the copy was deleted; the `<>&'` pass over the finished document is gone, the writer escapes them). New dependency: `jsontext`.
- **2026-11-21** — New: filters `urlize`, `pprint` (byte-identical with Jinja2 3.1.6 on the tested inputs) and `random`, the global `lipsum()`, and `Options.random_seed` (the seed of the one per-render PRNG behind `random` and `lipsum`; default 0, so output is reproducible). These names were compile errors / `NotCallable` before; code that relied on that refusal now renders. Additive.
- **2026-11-21** — New: `{% autoescape expr %}…{% endautoescape %}` (a per-region switch; it was a compile error) and `super.super()` (it was a render error). Behaviour change for any template that relied on the refusal; `Node` gained an `autoescape` variant (internal).
- **2026-11-21** — New: `Options.delimiters` (+ `Delimiters`), `Options.line_statement_prefix` and `Options.line_comment_prefix` — Jinja2's custom delimiters and line statements/comments. Defaults reproduce the previous lexing exactly. Additive.
- **2026-11-17** — Call-site `*args` / `**kwargs` (D9 part 1) for macros, `{% call %}`, filters, tests and the built-in globals: `f(1, *xs, k=2, **d)`. Grammar and errors follow Jinja2 3.1.6's `parse_call_args` (one `*` before any `**`, `**` last, keywords may follow `*xs`, positionals may not; a repeated keyword, literal or via `**`, a non-iterable after `*`, a non-mapping or non-string key after `**` are errors). `ast.Args` gains `star`/`dstar`. 39 new `d9_*` cases captured from the real reference; the transcript is 470 cases. Line statements and custom delimiters remain open.

- **2026-11-16** — New globals `cycler(*items)` (`.next()`, `.current`, `.reset()`) and `joiner(sep=", ")` ("" on the first call, `sep` after), as in Jinja2 3.1; new stateful `Value.gadget` variant (`jinja.Gadget`). Both used to be a render error. `lipsum` is still absent.
- **2026-11-16** — New tests `filter` and `test` (true when the environment, custom registrations included, has a filter / test of that name; non-strings are false) and the symbolic test names `==` `!=` `>` `>=` `<` `<=` (aliases of `eq` `ne` `gt` `ge` `lt` `le`, reachable through `select`/`reject` like in Jinja2 3.1; `x is >= 2` stays a syntax error as there). `filters.Ctx` gained `hasFilter`/`hasTest` (defaulted).

- **2026-11-13** — `groupby` groups report the first member's own key (the reference does not fold the grouper), `format` zero-pads `inf`/`nan` like Python, `sameas` on empty containers is false. The 80 new `s3_*` oracle cases replay against golden.json re-captured from Jinja2 3.1.6 (431 cases).

- **2026-11-13** — New filters `format` (Python `%`, exact float rounding), `groupby`, `wordwrap` (`textwrap.wrap`), `filesizeformat`; new tests `sameas`, `callable`; `upper`/`lower`/`capitalize`/`title`, `is upper`/`is lower` and the case folding of `sort`/`min`/`max`/`unique` now use full Unicode case mapping through the new `unitext` dependency (ill-formed UTF-8 passes through). A template that used to fail to compile on these names now renders; a non-ASCII string through a case filter now changes where it used to stay as is.

- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.

- **2026-10-18** — Ported to Zig 0.17.0. `Value.from` iterates struct `field_names` (0.17 `@typeInfo`).
- **2026-10-10** — tests: deterministic fuzz driver `JINJA_FUZZ` over the compile, whitespace, numeric-argument, autoescape and xmlattr harnesses (generic over their choice source) plus an integer-arithmetic oracle against Zig closed forms. No code change.
- **2026-10-06** — Mutation run: 36 of 38 killed, 2 equivalent; 5 tests added (every
  render cap at its bound and one past it, the memory guards and zero steps under a small
  budget, `checkName`'s name-length/component-count bounds and a lone NUL, index ==
  length, `truncate` at `length == len(end)`, two lexer refusals). No defect found.

- **2026-09-07** — **All five fuzz harnesses were replaying one fixed input — the empty
  template, the empty context datum, one table entry of 32 — and now each has a corpus
  with a measured reach guard.** Every target opened with a ranged draw
  (`smith.indexWithHash(buf.len, 0)`, `smith.index(num_sites.len)`,
  `smith.index(escape_sites.len)`), and a ranged draw reads eight input octets as a
  little-endian u64 and returns the range MINIMUM unless that whole word already lies
  inside the range. Outside `--fuzz` the lane replays a target's corpus and then one round
  of `in = ""`; none of the five had a corpus. So: `fuzzCompileAndRender` and
  `fuzzWhitespaceOptions` compiled the EMPTY template, every time, for their whole life —
  and the empty template compiles and renders without error, so nothing looked wrong;
  `fuzzCompileAndRender`'s context datum `s` (the attacker-*data* path F12 added) was
  empty on every run as well; `fuzzNumericArgs` rendered `num_sites[0]` with the number 0
  as an integer literal — 1 of its 96 (site × spelling) combinations, because the two
  spelling knobs were drawn AFTER the number and a draw made on exhausted input is its own
  minimum for ever; `fuzzAutoescapeInvariant` rendered `escape_sites[0]` with `e` empty,
  so its oracle had nothing to judge; and `fuzzXmlattrInvariant` rendered one attribute
  whose NAME and value were both `""` — the name being the half the F-D3 CRITICAL lived
  in. Each now draws bytes first with `Smith.slice`, the two table indices are not drawn
  at all (every site runs on every input, which is what a table of places is for), the
  numeric spellings are looped rather than drawn, and the number itself is read out of the
  seed through `testkit.fuzz.Cursor`. Corpora: 36 template/context pairs quoted from
  `testdata/golden.json` (the reference replay's own captured Jinja2 corpus), 17
  whitespace-control templates, 17 numbers a narrowing cast can go wrong on, 21 hostile
  context strings, 20 attribute key/value pairs including the audit's own
  `a onmouseover=alert(1) b`. Measured before → after: templates 0→36 non-empty and
  0→1004463 output octets; context data 0→10; whitespace 0→17 and 0→1002072 octets;
  numeric 1→1632 site renders; autoescape 1→672 site renders and 0→1978 escaped markup
  octets; xmlattr keys 0→19 non-empty, values 0→19, 0→179 attribute octets. ⚠ The
  autoescape and xmlattr **oracles are now asserted in the ordinary lane too**: a
  `std.testing.fuzz` body never runs without `--fuzz`, so until now the only check on
  either invariant was a sweep nobody runs. Both hold across the whole corpus. The `F12`
  regression test was rewritten for the new draw — its length header is a little-endian
  u32 now, not a u64 — and it additionally asserts the last drawn octet arrived, not just
  that the length did.

- **2026-09-06** — The Python oracle leaves the module. `src/reference_test.zig`
  `@embedFile`d the Jinja2 driver into module source and spawned `python3` from
  inside `zig build test-jinja`, so every consumer carried foreign source and the
  live half of the anchor **skipped** — asserting nothing — on any host without
  jinja2, CI's `continue-on-error` peer install included.

  - the corpus and the driver are now `tools/corpus.zig` and `tools/reference.py`,
    run only by the new `tools/interop.zig` program (`zig build interop-jinja`,
    `-- --capture`), which `zig build check-interop` compiles and never runs;
  - `src/testdata/golden.json` becomes a self-describing transcript: all **351**
    cases, each carrying the inputs the reference was given (template, loader
    templates, JSON context, and the autoescape / undefined / whitespace knobs)
    next to the bytes it returned — where before it held outputs alone and leaned
    on `src/corpus.zig` for the inputs;
  - its header now records the Jinja2 **and MarkupSafe** versions, the Python
    version, the capture date and command, and a `determinism` block: the pinned
    child environment (`PYTHONHASHSEED=0`, `LC_ALL=C`, `LANG=C`, `TZ=UTC`), the
    float repr style, the delimiters, the loaded extensions (none) and Jinja's
    whole `policies` table;
  - `src/golden_test.zig` becomes `src/reference_replay_test.zig` and replays it
    with **no `python3` anywhere**. Coverage is unchanged at 351 of 351 cases
    compared byte for byte; `test-jinja` goes from 74 tests with 3 skipped on a
    Python-less host to **72 tests with 1 skipped** — and that one is the
    env-gated benchmark, not conformance.
  - the replay refuses to shrink: it fails below 351 cases, requires unique
    names, requires every entry to carry its inputs, requires the corner counts
    the corpus exists for (≥50 with a loader, ≥30 the reference refuses, ≥35
    autoescaped), and requires the provenance header.

  `src/conform.zig` now decodes a case from the transcript instead of reading a
  Zig table; no published API changed.

- **2026-09-02** — Drift re-audit (W2, window `d163578..HEAD`). Thirteen findings, all fixed:

  - **CRITICAL, escaping:** `xmlattr` did not validate attribute *names*. `escapeTo` is
    markupsafe's `& < > " '` set, so a space, tab, `/` or `=` in a dict key passed through
    untouched and the result was marked safe — `{{ d|xmlattr }}` with the key
    `a onmouseover=alert(1) b` rendered a live event handler out of an autoescaped template
    with no `|safe` anywhere, from context data alone. The reference refuses such a key
    (`ValueError`, added in 3.1.3/3.1.4); this module never got that half.
  - **CRITICAL, memory safety:** `minInt(i64) // -1`, `% -1` and `is divisibleby(-1)` trapped —
    `@divTrunc`/`@rem`/`@mod` are undefined there, which is a panic in Debug and a **SIGFPE**
    in ReleaseFast, reachable from ordinary context data. `pyFloorDiv`/`pyMod` return an error
    union now; their siblings `.add`/`.sub`/`.mul` always did.
  - **CRITICAL, memory safety:** `max_nesting_depth` bounds the **syntax** tree and says nothing
    about the depth of a `Value`. `strTo`/`reprTo`, `tojson`'s `jsonWrite` and `fromJson` walked
    that depth unbounded: 70 000 levels built by a 103-byte template was a **SIGSEGV** in
    ReleaseFast, and so was 200 000 levels of nested JSON handed in as context.
    `value.max_value_depth` (256) bounds all four as `error.OutOfRange`.
  - **New option `max_render_bytes` (256 MiB), new error `RenderBudgetExceeded`.** The depth caps
    bound depth; `value.max_alloc`/`max_items` bound one operation. Nothing bounded a render's
    total work, and the arena is not reclaimed until the render ends. A macro fan-out at depth 22
    — a third of `max_call_depth` — took 3.8 GB and emitted **zero bytes**, so `max_output_bytes`
    never saw one; `{{ ('a' * 30000)|replace('', 'b' * 30000) }}` multiplied two 64 MiB caps
    together from a 53-byte template. Kept distinct from `OutOfMemory`: the machine has memory,
    the render asked for more than it is allowed.
  - **Breaking (behaviour):** an undefined value passed as a *numeric argument* is
    `error.UndefinedValue`, not the argument's default. `{{ x|int }}` answered `0` and
    `{{ 'a'|center(x) }}` padded to 80 columns under the module's own `.strict` default — the
    reference raises for both under `Undefined` and `StrictUndefined` alike, and a silent `0`
    where an MTU belonged is exactly what this module's undefined policy exists to prevent.
  - `truncate` kept the whole prefix when it contains no space, as `rsplit(" ", 1)[0]` does.
    It used to return only the ellipsis — every URL, hostname, interface name and base64 string
    truncated to nothing.
  - `|int(default, 0)` reads the literal's own prefix: the hand-rolled strip ran before
    `parseInt`, so base 0 saw a bare digit string (`'0b101'|int(0,0)` answered 101, not 5).
  - `wordcount` counts runs of `\w` rather than whitespace-separated tokens; `striptags` treats
    an unterminated `<` as text instead of dropping the rest of the string; `urlencode` uses the
    query-string form for a mapping (a space is `+`) and accepts an iterable of pairs.
    All four verified against live Jinja2 3.1.6 and added to the corpus, so the live reference
    judges them from here on.
  - The loader distinguishes `ENOTDIR` from a regular-file path component (genuine absence,
    ignorable) from `ENOTDIR` from a refused symlinked directory (an escape attempt, `LoaderFailed`).
    The 2026-08 F13 fix had conflated them, so `{% include 'regular/x' ignore missing %}` failed
    the render.
  - Fuzzing: the `xmlattr` autoescape site was written `{{ e|xmlattr if false else … }}`, so the
    filter was never evaluated; the fixture never put drawn bytes in a map **key**; and the
    oracle was `indexOfAny(out, "<>")`, while an attribute-context injection contains neither
    character. A dedicated target now draws the key and re-parses the result as
    `<img( name="value")*>`, and that oracle has a test of its own.
  - Docs: SPEC's resource-exhaustion and recursion sections both claimed bounds that did not
    hold, and README claimed filter resolution "can never surface halfway through a render",
    which is false for a filter named by a string argument to `map`/`select`/…. Five divergences
    (D18–D22) that were in neither the corpus nor the table are now in the table.

- **2026-08-06** — Security audit: an autoescape bypass via the `replace` filter could
  inject unescaped markup into rendered output; fixed, along with an integer-overflow
  allocation guard, an unbounded expression-nesting DoS, and 9 further findings (2
  accepted as measured non-issues, not defects).
- **2026-07-30** — New module: Jinja2-compatible template engine — `{{ … }}`, `{# … #}`,
  `{% if/elif/else %}`, `{% for %}` with the full `loop` object.
