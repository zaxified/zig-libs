# zig-libs

[![CI](https://github.com/zaxified/zig-libs/actions/workflows/ci.yml/badge.svg)](https://github.com/zaxified/zig-libs/actions/workflows/ci.yml)
[![Zig](https://img.shields.io/badge/dynamic/regex?url=https%3A%2F%2Fraw.githubusercontent.com%2Fzaxified%2Fzig-libs%2Fmain%2Fbuild.zig.zon&search=minimum_zig_version%20%3D%20%22(%5B0-9.%5D%2B)%22&replace=%241&label=Zig&color=f7a41d&logo=zig&logoColor=white)](https://ziglang.org/download/)
[![Release](https://img.shields.io/github/v/release/zaxified/zig-libs?sort=date)](https://github.com/zaxified/zig-libs/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A curated collection of **foundational Zig modules** — performance-minded, universal where
possible, and built against something that already exists: a published specification, a set of
released test vectors, or a proven implementation in another language, rather than invented from
scratch. Which of those a module was built against is stated in its own README's `Provenance:`
line, and they are not interchangeable — many modules here are clean-room from a spec and studied
no third-party implementation at all.

Not a dumping ground: ship **solid, not many**. Every member is a foundational,
cross-project-reusable capability — a production-grade implementation of a protocol/format/algorithm,
or a fill for a genuine gap in the Zig ecosystem. zig-libs is the canonical home for these; the
authors' other projects depend on it, not the reverse.

**Status:** 321 modules (Zig 0.17.1, tests green in `ReleaseSafe` and `ReleaseFast`)
· **MIT** (see `LICENSE`). `NOTICE` answers one question —
whether consuming zig-libs obliges you to anything beyond MIT — and lists the modules that
carry their own attribution; it does not catalogue provenance.

**Coding agents:** start with [`llms.txt`](llms.txt), one line per module, and the skill in
[`skills/zig-libs/`](skills/zig-libs/SKILL.md). The catalog below is the same information in full.
Give the agent Zig 0.17 as well: most models write an older Zig from memory, and the skill
`zig-0.17` from [zaxified/zig-skills](https://github.com/zaxified/zig-skills) is what the
collection itself is written with.

> ### ⚠ Written by an AI agent. Read this before a sensitive deployment.
>
> Every module here was implemented by an LLM agent working under human direction, then
> reviewed, tested and audited the same way. That is worth knowing because the failure
> mode differs from human code: it is fluent, it is consistent, and it is confident in
> exactly the places it is wrong. Several defects found here had passed a green suite for
> weeks — a guard compiled out in `ReleaseFast`, a test asserting the shape of the bug it
> was meant to catch, a public entry point no non-test consumer could compile.
>
> **What has been done about it**, so you can judge rather than take a word for it:
> tests run in three optimize modes (`Debug`, `ReleaseSafe`, `ReleaseFast`); mutation audits across the collection ask whether each
> test would actually go red; constant-time claims are machine-checked where a row in
> `scripts/checks/ctgrind-expected.tsv` says so; `zig build check-fuzz` requires a fuzz harness on
> every module that parses foreign bytes; `zig build check-portable` cross-compiles every
> module for each target it declares beyond 64-bit Linux (32-bit big-endian Linux, Windows,
> wasm32 — see "Portability" below), which no CI lane runs natively; and each module's
> `SPEC.md` carries an
> **anchor grade** saying where its expected values come from — `EXTERNAL` (published
> vectors, bytes captured from a foreign implementation, or a live foreign peer) down to
> `SELF` (we wrote them from our own reading of the spec).
>
> **What that still cannot tell you.** A green gate means nothing contradicted the code, not
> that the code is right; a grade of `EXTERNAL` on one path says nothing about the others,
> which is what `MIXED` is for. **Nothing here has been through third-party review or a
> security audit.** If you are putting a module in front of untrusted input or in anything
> safety- or money-critical, read that module's `SPEC.md` first — start with its maturity
> card and anchor grade, its constant-time section and its "deliberately not done" list — and review the
> code yourself. The documentation is written to make that possible, including where it
> says the evidence is weak.

## Using a module

Three ways to declare the dependency, and a fourth that overrides whichever you picked. The
`build.zig` half is identical for all of them.

Requires Zig 0.17.1 (`minimum_zig_version` in `build.zig.zon`; `build.zig` refuses an older compiler).
Older tags: up to and including `2026-11-10` build with Zig 0.17.0, up to and including
`2026-10-18` with Zig 0.16.

**1. Local path** — developing against an unpushed checkout. Relative, so the manifest
carries no home-dir path:

```zig
// build.zig.zon
.zig_libs = .{ .path = "../zig-libs" },
```

**2. Fetch, unpinned** — `zig fetch` writes the entry for you, resolving the default branch
to whatever it points at today:

```
zig fetch --save git+https://github.com/zaxified/zig-libs
```

```zig
// build.zig.zon — what --save leaves behind
.zig_libs = .{
    .url = "git+https://github.com/zaxified/zig-libs#<resolved-commit>",
    .hash = "zig_libs-0.0.0-<content-hash>",
},
```

**3. Fetch, pinned to a release** — the recommended form. `?ref=` records *which*
tag was meant, the `#` fragment is the commit it stood for:

```
zig fetch --save "git+https://github.com/zaxified/zig-libs?ref=2026-10-07#112fecb4e3d2838306c8d841540760f0ce13a10f"
```

```zig
// build.zig.zon
.zig_libs = .{
    .url = "git+https://github.com/zaxified/zig-libs?ref=2026-10-07#112fecb4e3d2838306c8d841540760f0ce13a10f",
    .hash = "zig_libs-0.0.0-WiQ0Gl1dMAU6pyTI-eL40pFMZMNUzaEbp8lRnsOIwfnI",
},
```

Pin a tag or commit, never a branch.

⚠ **`?ref=` is an annotation, not a pin.** Zig's fetcher ignores the query string entirely
and reads only the `#` fragment. Measured 2026-09-17 against this repo: `?ref=2026-09-02`,
`?ref=no-such-ref-xyz`, and no ref at all all resolve to the *same* thing — the tip of the
default branch — and none of them errors. Only `#2026-09-02` resolves to the tag, and a
fragment naming nothing (`#no-such-ref-xyz`) fails loudly with *ref not found*. The tag name
in the query is there for the next human to read; drop the fragment while keeping it and you
get an untagged commit that looks pinned. (`?ref=` is a Nix flake convention. It is easy to
reach for, and it fails silently here.)

Two things are enforced mechanically, and neither is the one that sounds most reassuring:

- **The url must carry a fragment** — `?ref=2026-09-02` with no `#` is rejected (*url field
  is missing an explicit ref*). But `?ref=main` is rejected for exactly the same reason: the
  check asks whether a fragment exists, not whether the ref names a tag. A branch in the
  **fragment** (`#main`) is accepted without complaint.
- **A url naming a commit must carry a `hash`** (*dependency is missing hash field*).

So the `hash` is what actually holds the pin. It is content-addressed, which means a ref that
moves under you fails the build rather than silently changing it — that, not the ref syntax,
is why there is no floating "latest" to opt into. Upstream movement can only arrive as a
deliberate re-run of the command above, which is what makes a bump reviewable.
`CHANGELOG.md` says what each release changed.

**4. `--fork`, on top of any of the above** — build against a live checkout without touching
the manifest. Useful when you are changing a module and its consumer together, and the
honest alternative to editing a pinned entry down to a `.path` and remembering to put it
back:

```
zig build --fork=../zig-libs
→ info: fork ../zig-libs matched 1 zig_libs packages
```

It overrides every package matching that project across the whole dependency tree, so a
module reached only transitively is covered too. The manifest stays pinned and reproducible;
the override lives in the command that asked for it.

Then, in `build.zig`, whichever declaration you chose:

```zig
const libs = b.dependency("zig_libs", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("http", libs.module("http"));
exe.root_module.addImport("jwt", libs.module("jwt"));
```

Two things that bite if skipped:

- **Pass `.target` and `.optimize` through.** The modules are declared with this build's own
  `standardTargetOptions`/`standardOptimizeOption`, so an empty `.{}` resolves them against
  *this* package's defaults instead of yours.
- **Resolve the dependency once** and hand the same module object to everyone who needs it.
  Two `dependency()` graphs make one module's types two incompatible types — and this bites
  transitively: a module that imports a sibling (`tz` imports `datefmt`) resolves that
  sibling within its own graph, so a consumer wanting both must take both from the one
  handle or end up with two date cores.

`zig fetch` can't target a subdirectory (ziglang/zig#23012), so the whole collection is one
package however you declare it. You still import only the modules you name; the rest are
never compiled.

### Examples

Three places, from the smallest to the largest:

- **Each module's `README.md`**: the API by section, with short snippets.
- **`modules/<name>/example/main.zig`**: a short program that uses that one module. Almost every
  module has one; they are compiled and run before every release (`zig build run-example-<name>`
  in a checkout).
- **[`example-apps/`](example-apps/)**: whole applications that combine several modules (an HTTP
  API behind a middleware chain, a PostgreSQL service, an HTTPS static site, an MQTT collector, an
  SSH client and server, a Matrix client and others). Each is a project of its own that depends on
  this collection the way yours does, and each has a smoke test that runs it, in two optimize
  modes, before every release. [`example-apps/README.md`](example-apps/README.md) says what each
  one shows and when to start from it.

## Build

```
scripts/modtest <name>   # one module's tests — what closes a change to that module
scripts/test.sh checks-fast # the quick consistency checks the push lane runs
scripts/test.sh          # every module not yet proven at its current content (`changed`)
scripts/test.sh all      # every check and every module, ignoring what is proven
zig build test           # run all module tests
zig build test-<name>    # run one module's tests
zig build check-catalog  # verify build.zig's module_list ↔ modules/ ↔ this README agree
zig build check-changelog # verify every module has a dated, well-formed CHANGELOG.md
zig build check-portable  # verify every meta.targets claim against scripts/checks/portable-known-failures.tsv
zig build check-portable-table # verify the README "Portability" table matches meta.targets + the baseline
zig build gen-portable-table   # regenerate that table (run after changing a module's meta.targets)
```

A change to a module closes with `scripts/modtest <name>` for each module it touched; CI runs the
rest. On a push, CI only checks consistency and compiles (`checks-fast` + `build`, minutes); the
dependency closure's tests, the examples and every optimize mode run on a tag or a
`workflow_dispatch` full lane. `scripts/test.sh changed` (the default) runs each
module that has no green stamp at its current fingerprint (its own sources, its dependencies,
the build machinery) together with the `check-*` gates the change can affect, and a change to
the harness itself adds every check plus a smoke run. See `scripts/README.md`, "Which modules
run: stamps". Reach for `zig build test` when you actually want everything regardless of what
changed.

`zig build -l` lists the rest, including the other `check-*` gates. The `check-*`/`gen-*`
steps are one host program, `zl-gates` (`scripts/gates/`, built ReleaseSafe on the first run and
again after a change to `build.zig` or `scripts/gates/`, ~70 s); see `scripts/README.md`.

## Versioning & stability

Releases are dated git tags (`YYYY-MM-DD`), **not** semantic versions, and there are no
per-module versions; a tag asserts exactly one thing, that every module cleared every lane at
that commit. A scheduled CI run cuts one every other day when the full matrix is green over
something new, and a tag is final once it has its GitHub Release. `v0.1.0` remains as history and is not a version
anything after it follows; dated releases exist, so pin the newest one that suits you
(`git tag`, or the tags page) rather than a bare commit. Detail
lives in `modules/<name>/CHANGELOG.md` with breaking changes flagged `BREAKING`;
`zig build check-changelog` enforces that every module has one and that it is dated and
well-formed. The root `CHANGELOG.md` carries the release policy and per-release notes — it
stopped indexing which modules have a changelog on 2026-08-14, since all of them do and the
index was a copy kept only so a gate could notice the copy had gone stale. Module maturity is carried
by the **grade** in the catalog below (see [Module grades](#module-grades)), computed from each
module's `## Maturity` card, and by the explicit caveat lines beside it — every module meets the
same floor (tests green in both test lanes — `ReleaseSafe` and `ReleaseFast`; plus
oracle/KAT verification where one exists); what varies above it is scope, evidence, audit, hardening and
performance, and the card says which. The full versioning + spin-off policy is `CONVENTIONS.md` §8.

## Layout & conventions

```
build.zig      # single root build — registers every module by name + a test step each
build.zig.zon  # one package manifest for the whole collection
CHANGELOG.md   # per-release changes, grouped by module
CONVENTIONS.md # naming + `meta` tag vocabulary + provenance/SPDX + versioning rules
SURVEY-PLAYBOOK.md # how a module is surveyed against other implementations before it ships an example
NEW-MODULES.md # accepted ideas for modules that do not exist yet
llms.txt       # index for coding agents: one line per module, generated (`zig build gen-llms`)
example-apps/<app>/          # whole applications, each a project of its own with a smoke test; listed in llms.txt
skills/zig-libs/SKILL.md     # skill for agents that consume the collection
modules/<name>/src/root.zig  # `// SPDX-License-Identifier: MIT`, `pub const meta`, API, tests
modules/<name>/README.md     # what it is + a Provenance line
modules/<name>/example/main.zig # a short runnable example of that module (almost every module)
modules/<name>/SPEC.md       # wire format, limits, anchoring, what is deliberately not done
modules/<name>/CHANGELOG.md  # dated entries, breaking changes flagged
modules/<name>/NOTICE        # only when something is attributed or a provenance argument is needed
```

`CONVENTIONS.md` has the full rules; `modules/_template/` is the starting point for a new module.
What a module still owes is in its own `SPEC.md`, under "What is deliberately not done".

## Licensing

zig-libs is MIT. Using or redistributing it requires nothing beyond the MIT license's own terms.

Detailed provenance — third-party origin, design references and any upstream license notices — is
recorded with each module that has any, not at the repository root.

## Modules

### Module grades

Every catalog row carries a **grade on the school scale, 1 (best) to 5 (do not consume yet)**,
so you can tell at a glance whether a module is ready for production or still being filled in
(scale revised 2026-10-07 — every module was re-graded, most went down one step):

| Grade | Means | In production? |
|:-:|---|---|
| **1** | **Ahead of the competition**: parity, plus a measured lead — faster than the fastest implementation in the field, a defect in the reference our oracle found, or a feature users notice the reference lacks. | yes |
| **2** | **Parity** with the reference implementation: nothing a user would notice is missing. | yes |
| **3** | **Core**: the main use cases; the known gaps are listed in its `SPEC.md`. | yes, mind the listed gaps |
| **4** | **MVP**: the happy path works, gaps a user will hit. | no |
| **5** | A **proof of concept**, or a **known open defect** — finish or fix it before anything consumes it. | no |
| **`?`** | *Provisional*: the module has not been surveyed against other implementations, or the survey is over a year old, so the number is an upper bound — the survey can lower it, never raise it. |  |

The number is the **worst** of five axes recorded in the `## Maturity` card at the top of each
module's `SPEC.md`, and the card prints all of them as a profile, e.g. `S2 E1 A1 H1 P2`:

| Axis | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| **S** scope | ahead (lead ≤ 180 days old) | parity, or a lead measured longer ago | core | mvp | poc |
| **E** evidence | external oracle, run live (`tools/interop.zig`) | external, frozen vectors | mixed | re-derived | self |
| **A** audit | review + mutation run, clean score, over the current source | both, but the source changed since, the score is missing, or a survivor is unexplained | only one, or a date is `?` | none | not used: the axis ends at 4 |
| **H** hardening | no-panic sweep, plus fuzz driver and ctgrind runs recorded where they apply | no-panic sweep, but a fuzz or ctgrind run that applies is missing | no no-panic sweep; fuzz and ctgrind recorded where they apply | no no-panic sweep, and a fuzz or ctgrind run that applies is missing | nothing: no sweep, and none of the fuzz/ctgrind runs that apply |
| **P** performance | ≤ 1× the reference and ≤ 1.25× the fastest in the field | ≤ 1.1× the reference | ≤ 2×, or not measured | > 2× slower | not used: the axis ends at 4 |

In a card's profile, `S?` is a scope not surveyed yet, and
`H–` or `P–` is an axis that does not apply to the module, so it caps nothing. A known open defect sets the grade to 5 whatever the axes say, shown as `D5`. For modules with no outside truth
(internal algorithms, class C/D) the evidence axis asks what the tests are checked against
instead: an independent reference model compared by fuzzing (1), a model or invariant (2), or
hand-computed values (3). The catalog cell shows the grade and, in brackets, the axes that cap
it — `3 (S,P)` is core, and also not yet measured for speed.

The grade is not chosen, it is computed: the rule is `maturityGrade` in `scripts/gates/gates.zig`;
`zig build gen-catalog` writes the card's Grade line and this column from the same computation,
and `zig build check-catalog-table` fails when either is stale — and when a module that a project
outside this repository depends on grades 4 or 5. `zig build maturity-report` lists every module
worst first, with its profile and whether its audit still matches its source.

<!-- BEGIN GENERATED: check-libs-table (source: build.zig module_list `.libs`; regenerate with `zig build gen-libs-table`; do not hand-edit) -->
### Libraries

`zig-libs` is a plural: a **lib** is one of the six groupings below, and every
module is filed in exactly one of them — the section its catalog row is printed
under. A module may additionally be tagged into libraries it is worth reaching
for from, which is what the last column lists: if you are building on `net`,
those crypto and format modules are yours too without going looking.

| Library | Filed here | Also worth reaching for from here (own library in brackets) |
|---|---:|---|
| `web` | 41 | [`netaddr`](modules/netaddr/README.md) (net) · [`zstd`](modules/zstd/README.md) (format) · [`entropy`](modules/entropy/README.md) (crypto) · [`rsa`](modules/rsa/README.md) (crypto) · [`regex`](modules/regex/README.md) (format) · [`oauthdevice`](modules/oauthdevice/README.md) (net) · [`protobuf`](modules/protobuf/README.md) (format) · [`quicio`](modules/quicio/README.md) (net) · [`connectudp`](modules/connectudp/README.md) (net) · [`connectip`](modules/connectip/README.md) (net) · [`p256`](modules/p256/README.md) (crypto) · [`keycodec`](modules/keycodec/README.md) (crypto) |
| `net` | 96 | [`keyedhash`](modules/keyedhash/README.md) (storage) · [`http`](modules/http/README.md) (web) · [`ramcache`](modules/ramcache/README.md) (storage) · [`resilience`](modules/resilience/README.md) (web) · [`kvtree`](modules/kvtree/README.md) (storage) · [`rsa`](modules/rsa/README.md) (crypto) · [`sasl`](modules/sasl/README.md) (crypto) · [`xml`](modules/xml/README.md) (web) · [`x509`](modules/x509/README.md) (crypto) · [`tlsclient`](modules/tlsclient/README.md) (crypto) · [`tlsserver`](modules/tlsserver/README.md) (crypto) · [`quic`](modules/quic/README.md) (web) · [`http3`](modules/http3/README.md) (web) · [`sphinx`](modules/sphinx/README.md) (crypto) · [`aesgcm`](modules/aesgcm/README.md) (crypto) · [`asn1ber`](modules/asn1ber/README.md) (format) |
| `storage` | 21 | [`lz4`](modules/lz4/README.md) (format) · [`zstd`](modules/zstd/README.md) (format) · [`crc32`](modules/crc32/README.md) (format) · [`crc32c`](modules/crc32c/README.md) (format) · [`crc64`](modules/crc64/README.md) (format) · [`hashdigest`](modules/hashdigest/README.md) (crypto) |
| `crypto` | 100 | [`http`](modules/http/README.md) (web) · [`aescbc`](modules/aescbc/README.md) (web) · [`matrix-json`](modules/matrix-json/README.md) (format) · [`asn1ber`](modules/asn1ber/README.md) (format) |
| `format` | 45 | [`keyedhash`](modules/keyedhash/README.md) (storage) · [`http`](modules/http/README.md) (web) · [`qpack`](modules/qpack/README.md) (web) · [`decimal`](modules/decimal/README.md) (storage) |
| `os` | 18 | [`framing`](modules/framing/README.md) (format) |
<!-- END GENERATED: check-libs-table -->


Every module is imported by its `name` (`@import("http")`); hyphenated names work too
(`@import("security-headers")`). `Deps` are sibling modules; everything else is `std`-only.

<!-- BEGIN GENERATED: check-portable-table (source: build.zig; regenerate with `zig build gen-portable-table`; do not hand-edit) -->
### Portability — claimed vs. verified

Every one of the 321 modules above claims `.linux64` (Linux, amd64 or arm64) — the collection's mandatory baseline (CONVENTIONS.md §4), and the one target actually **run**, not merely compiled: the CI full lane (a tag or `workflow_dispatch`) executes every module's tests in `ReleaseSafe` and `ReleaseFast`, plus a separate arm64 lane. That claim is not repeated below for all 321 modules — a linux64-only module has nothing further to show here.

75 of them additionally claim a cross-compile target in `meta.targets` (CONVENTIONS.md §4). `zig build check-portable` *compiles* (never runs — none of these targets has a host to run on here) each declared pair TWICE — the test binary, and a second root that takes a reference to every non-generic public declaration, because Zig analyses a body only when something references it and a `pub fn` no test reaches would otherwise never meet this target at all — and checks the result against [`scripts/checks/portable-known-failures.tsv`](scripts/checks/portable-known-failures.tsv): of 128 declared pairs, 127 currently compile clean and 1 are known-failing, tracked there with the real compiler error rather than silently dropped.

**A blank cell means the module never claimed that target.** That is a different fact from a `known-failing` cell next to it — one is an absent claim, the other is a claim currently broken and tracked — and this table exists so the two are never shown as the same thing.

**A row states that the module's tests and its whole public surface compile for that target. It does not state that a binary containing the module links for it.** Nothing here emits or links a binary for these targets, so a link-time failure in the consuming binary is outside what a row can show.

| Module | linux32 | windows | wasm32 |
|---|---|---|---|
| `asn1ber` | compiles | compiles | compiles |
| `b64ct` | compiles | — | — |
| `blobmsg` | compiles | — | — |
| `blobstore` | compiles | — | — |
| `brotli` | compiles | compiles | compiles |
| `chartscale` | — | compiles | — |
| `clock` | compiles | compiles | — |
| `collate` | compiles | compiles | compiles |
| `conntrack` | compiles | — | — |
| `csvstream` | — | compiles | — |
| `datefmt` | — | compiles | — |
| `decimal` | — | compiles | — |
| `diagnostics` | — | compiles | — |
| `diskfree` | compiles | — | — |
| `diskusage` | compiles | — | — |
| `dkim` | compiles | compiles | compiles |
| `dns` | compiles | — | — |
| `encoding` | — | compiles | — |
| `fontsubset` | compiles | compiles | compiles |
| `framing` | compiles | — | — |
| `hashdigest` | compiles | — | — |
| `hiertree` | compiles | compiles | compiles |
| `icmp` | compiles | — | — |
| `inputmask` | compiles | compiles | compiles |
| `json5` | — | compiles | — |
| `jsontext` | compiles | compiles | — |
| `l2disco` | compiles | — | — |
| `labelsheet` | — | compiles | — |
| `localeid` | compiles | compiles | compiles |
| `mailauth` | compiles | compiles | compiles |
| `mcp` | — | compiles | — |
| `minisign` | — | compiles | — |
| `mqtt` | compiles | — | — |
| `netlink` | compiles | — | — |
| `nl80211` | compiles | — | — |
| `numparse` | — | compiles | — |
| `numseries` | compiles | compiles | compiles |
| `pathmtu` | compiles | — | — |
| `pdfwrite` | compiles | compiles | compiles |
| `pg` | compiles | compiles | compiles |
| `pgcatalog` | compiles | compiles | compiles |
| `pgerrcode` | compiles | compiles | compiles |
| `pgexpr` | compiles | compiles | compiles |
| `pgmigrate` | compiles | compiles | compiles |
| `pgnotify` | compiles | compiles | — |
| `pgpool` | compiles | compiles | compiles |
| `plural` | — | compiles | — |
| `probe` | compiles | — | — |
| `procnet` | compiles | — | — |
| `procrun` | — | compiles | — |
| `qpack` | compiles | compiles | compiles |
| `qr` | — | — | compiles |
| `qrscan` | — | — | compiles |
| `rawsock` | compiles | — | — |
| `reconcilable` | — | compiles | compiles |
| `regex` | compiles | compiles | compiles |
| `safelink` | — | compiles | — |
| `sealedbox` | compiles | — | — |
| `secretstore` | compiles | compiles | — |
| `selfupdate` | — | compiles | — |
| `sftp` | compiles | compiles | compiles |
| `sntp` | compiles | — | — |
| `sort` | compiles | compiles | compiles |
| `spayd` | compiles | compiles | compiles |
| `stun` | compiles | — | — |
| `tabfile` | — | compiles | — |
| `tar` | compiles | — | — |
| `traceroute` | compiles | — | — |
| `tz` | — | compiles | — |
| `uci` | compiles | — | — |
| `unitext` | compiles | compiles | compiles |
| `wireguard` | known-failing | — | — |
| `xlsx` | — | compiles | — |
| `zipstream` | — | compiles | — |
| `zstd` | compiles | compiles | compiles |

<!-- END GENERATED: check-portable-table -->

### Web / HTTP & API — an internet-facing service, no reverse proxy required

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`aaa-gate`](modules/aaa-gate/README.md) | 1 | Bearer + API-key (header/query/cookie) + HTTP Basic auth (constant-time) + audit hook + denied-request throttle | any | router, http, b64ct, cookies, clock, keyedhash |
| [`abuseguard`](modules/abuseguard/README.md) | 1 | Per-IP + global connection caps, ban/greylist, strike→ban (accept-time) | posix | http, netaddr, ratelimit, router, clock, keyedhash |
| [`accesslog`](modules/accesslog/README.md) | 1 | Structured HTTP access-log formatter — JSON Lines/logfmt/Apache Combined with log-injection escaping (untrusted UA/path/referer can't forge a line); http-request→Entry bridge; thread-safe group-commit `Sink` for one shared log file | any | http, router, datefmt, jsontext |
| [`acme`](modules/acme/README.md) | 1 | Let's Encrypt / ACME v2 (RFC 8555) client + autocert-style Manager — HTTP-01, TLS-ALPN-01, DNS-01 (wildcard), ARI renewal scheduling, storage, on-demand issuance, fleet locks, issuer fallback; EC/RSA/ML-DSA keys, EAB, rollover, revocation | any | jsontext, http, router, entropy, p256, p384, p521, rsa, netaddr, x509, datefmt, keycodec |
| [`acmedns`](modules/acmedns/README.md) | 2 (S) | ACME DNS-01: CNAME delegation, SOA zone walk, propagation check; RFC 2136+TSIG, acme-dns, httpreq, exec publishers | linux (exec publisher: posix process spawn) | acme, dns, http, netaddr, procrun, b64ct |
| [`aescbc`](modules/aescbc/README.md) | 2 (S,E) | AES-CBC (NIST SP800-38A): one-shot, incremental, streaming with six paddings, ciphertext stealing CS1-3; zero-alloc; padding-oracle caveat — consumers own authenticate-before-unpad | any | aesct |
| [`aeskw`](modules/aeskw/README.md) | 3 (S,P) | RFC 3394 AES Key Wrap (AES-128/256 KEK) — constant-time integrity check + scratch zeroization, byte-exact vs RFC 3394 test vectors | any | aes192, aesct |
| [`brotli`](modules/brotli/README.md) | 2 (P) | Pure-Zig Brotli (RFC 7932) — byte-exact decompressor + a compressing encoder (LZ77 + Huffman, ~2.8x on text); the `Content-Encoding: br` companion to std gzip | any | — |
| [`cors`](modules/cors/README.md) | 1 | CORS preflight + header injection (secure defaults) | any | router, http |
| [`crowdsec`](modules/crowdsec/README.md) | 3? (P) | CrowdSec: verdicts of a local daemon at accept, alerts and log lines back to it | posix | http, router, netaddr, clock, keyedhash |
| [`grpc`](modules/grpc/README.md) | 4 (S) | gRPC client **and** server over HTTP/2 (over `protobuf`) — no code generation; all four call shapes (unary/streaming/bidi); untrusted declared length never sizes an allocation | any | http, protobuf, b64ct, clock, workerpool, deadline, tlsclient |
| [`health`](modules/health/README.md) | 1 | Liveness (`/healthz`) + readiness (`/readyz`) probe middleware — 200/503 from registered dependency checks (k8s probe contract) | any | router, http, jsontext |
| [`http`](modules/http/README.md) | 2 (A) | HTTP/1.1 client **and** server, hardened for direct exposure (slowloris caps, gzip, multipart, Range, negotiation); also speaks HTTP/2 (h2c/h2 client+server). Not `std.http`. | any | netaddr, datefmt, tlsclient, crc32, b64ct, proxyproto, tlsserver, deadline |
| [`http3`](modules/http3/README.md) | 2 (S,A,P) | HTTP/3 (RFC 9114): a client behind http.Client with TCP as the way back, a server for the handlers of http, and a session for either side over any QUIC transport that meets a compile-time contract. | any; Client, Server: Linux | quic, qpack, http, quicio, workerpool, tlsserver, tlsresume, tlsclient, deadline, netaddr, netlink |
| [`idempotency`](modules/idempotency/README.md) | 1 | Idempotency-Key dedup of unsafe retries — middleware + store (ramcache, or a pluggable Backend; durable KvBackend) replaying a recorded response without re-running the handler | any | router, http, ramcache, kv, clock |
| [`jwe`](modules/jwe/README.md) | 3 (S,P) | JSON Web Encryption (RFC 7516/7518) compact serialization — RSA-OAEP/AxxxKW/ECDH-ES key management + AES-GCM/CBC-HMAC content encryption, AES-128/192/256 throughout (AES-192 via the aes192/aesgcm modules) | any | jsontext, rsa, p256, p384, p521, aescbc, aeskw, aes192, aesgcm |
| [`jwt`](modules/jwt/README.md) | 1 | JWT/JWS + OIDC resource-server validator — parse/claims/verify (HS/ES/EdDSA/RSA and post-quantum ML-DSA per RFC 9964, alg-confusion-safe), JWKS-by-kid incl. kty:AKP, OIDC discovery, DPoP (RFC 9449) client and server, plus router Bearer and DPoP middleware | any | jsontext, http, router, p256, p384, p521, rsa, ct25519, b64ct, sha2, keycodec, clock |
| [`llmclient`](modules/llmclient/README.md) | 3 (S,E,P) | Anthropic Messages API client (buffered + streaming SSE) over `http` — no third-party SDK | any | jsontext, http, deadline |
| [`matrix-client`](modules/matrix-client/README.md) | 3 (S,P) | Matrix client-server API: requests, login (password, OAuth 2.0) and token renewal, /sync parsing, room state with display names; a driver over http. | any | http, matrix-json, oauthdevice, wipealloc, keyedhash |
| [`metrics`](modules/metrics/README.md) | 1 | Prometheus registry (counter/gauge/histogram) + `/metrics` + request middleware with a per-request hook (access logging: `accesslog`) | posix | router, http, procnet, clock, keyedhash |
| [`openapi`](modules/openapi/README.md) | 1 | OpenAPI 3.1 spec generated from the route table + `/openapi.json` | any | router, http, jsontext |
| [`qpack`](modules/qpack/README.md) | 2 (S,P) | QPACK field compression for HTTP/3 (RFC 9204): encoder and decoder, dynamic table, blocked streams, sans-I/O | any | — |
| [`quic`](modules/quic/README.md) | 2 (S,P) | QUIC (RFC 9000, 9001, 9002, 9369), client and server, without I/O — an endpoint for many connections with Retry, tokens, Version Negotiation and stateless resets; a connection with TLS 1.3 handshake, 0-RTT, key update, streams with flow control and RFC 9218 scheduling, loss recovery with NewReno and CUBIC, pacing and ECN; the wire codecs on their own; the server follows a peer that moves, a client migrates on request; connection IDs of the caller's layout. | any | quic-crypto, tlsserver, tlsclient, keyedhash, chachapoly |
| [`ratelimit`](modules/ratelimit/README.md) | 1 | Token-bucket per-client rate limit → 429 + Retry-After; per-user connection-rate limit for `on_connect` | any | router, http, netaddr, clock, keyedhash |
| [`rbac`](modules/rbac/README.md) | 3 (S,P) | Authorization decision engine — NIST RBAC (hierarchical + static SoD) and a depth-bounded ABAC condition-tree evaluator with structural default-deny | any | keyedhash |
| [`requestid`](modules/requestid/README.md) | 1 | Request/correlation-ID middleware — adopts incoming `X-Request-Id` or generates one, echoes on response, exposed via `current()` | any | router, http, clock |
| [`resilience`](modules/resilience/README.md) | 2 (S,P) | Circuit breaker (consecutive or failure-rate window) + retry/backoff + timeout + bulkhead for calling upstreams (generic, zero-alloc) | posix | clock |
| [`router`](modules/router/README.md) | 1 | REST routing, go-chi/chi parity — trie matcher ({name}, in-segment, regexp, wildcard), middleware, groups/mount, host routing, 404/405 | any | http, regex |
| [`saml`](modules/saml/README.md) | 3 (S,E,P) | SAML 2.0 SSO **service-provider** — XSW-hardened Response verification against an IdP key, AuthnRequest builder, SP-metadata generator, IdP-metadata parser, multi-key IdP rollover; decrypts `EncryptedAssertion` via `xmlenc` | any | xmldsig, xml, xmlenc, rsa, p256, x509, datefmt |
| [`security-headers`](modules/security-headers/README.md) | 1 | Secure-by-default response headers (HSTS/CSP/nosniff/frame/referrer/COOP/CORP) | any | router, http |
| [`sessions`](modules/sessions/README.md) | 1 | Server-side web sessions + OWASP-hardened cookies + signed double-submit CSRF middleware | any | router, http, cookies, ramcache, entropy, kv, clock |
| [`staticfiles`](modules/staticfiles/README.md) | 1 | Path-traversal-safe static file handler over `http` — MIME by extension, ETag/conditional 304, byte-range 206/416; symlinks not followed, dotfiles refused by default | any | http |
| [`throttle`](modules/throttle/README.md) | 3 (S,E,P) | Global concurrency limit + load-shedding → 503 | posix | router, http, clock |
| [`tracecontext`](modules/tracecontext/README.md) | 1 | W3C Trace Context — `traceparent`/`tracestate` parse + generate + propagation middleware (child span per hop) for distributed tracing | any | router, http, clock |
| [`upstream`](modules/upstream/README.md) | 3 (S,P) | Load-balanced upstream pool + failover — round-robin/weighted/least-conn/P2C/EWMA/consistent-hash ring, add/remove/drain while serving, per-upstream breaker+bulkhead, active+passive health checks | any | resilience, probe |
| [`validate`](modules/validate/README.md) | 1 | Request body/query/params validation → aggregated 400 (typed + schema + string-format checks) + JSON DoS caps (depth/array/field size) | any | router, http, netaddr, datefmt, bech32 |
| [`webhooksig`](modules/webhooksig/README.md) | 3 (S,E,P) | Webhook signatures: Standard Webhooks (v1 HMAC + v1a Ed25519), Stripe, Slack, GitHub-style `<prefix><hex|base64>` (SHA-1/256/512) — constant-time sign/verify, replay tolerance, key rotation, gating middleware | any | router, http, b64ct |
| [`websocket`](modules/websocket/README.md) | 1 | RFC 6455 WebSocket — handshake + frame layer (masking, fragmentation, UTF-8 validation, size caps), transport-agnostic client + server; permessage-deflate (no context takeover by default, opt-in context takeover) and an optional read/write loop | any | http |
| [`xml`](modules/xml/README.md) | 3 (S,E,P) | Namespace-aware, security-hardened XML 1.0 parser → C14N-ready infoset tree, and a pull reader for documents too large for one; DOCTYPE-reject default blocks XXE/billion-laughs/depth-bomb. Foundation for `xmldsig`/`saml` | any | keyedhash |
| [`xmldsig`](modules/xmldsig/README.md) | 3 (S,E,P) | XML Canonicalization (C14N) + XML-Signature **verification only** — RSA/ECDSA, algorithm allow-list (XSLT/XPath rejected); KeyInfo cert is untrusted, caller must pin trust | any | xml, rsa, p256, p384, p521, wipealloc, keyedhash |
| [`xmlenc`](modules/xmlenc/README.md) | 3 (S,E,P) | XML-Encryption (xmlenc-core-1) decryption and encryption — recovers `EncryptedAssertion` plaintext (RSA-OAEP/AES-KW/ECDH-ES key delivery + AES-GCM/CBC content), decrypt-then-verify; `encryptData` writes `EncryptedData` | any | xml, rsa, aescbc, aeskw, aes192, aesgcm, wipealloc, jwe |

**Also worth reaching for from `web`** — these are filed under another library (in brackets), and appear here because a consumer working in `web` has a use for them:

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`connectip`](modules/connectip/README.md) *(net)* | 3? (H,P) | CONNECT-IP (RFC 9484): IP tunnels (a VPN) through an HTTP/3, HTTP/2 or HTTP/1.1 server, proxy and client; address assignment, routes, source validation, TUN device with netlink setup | linux (TUN, netlink, the descriptors of a device); capsules, templates and packet reading are pure | http, http3, quic, netaddr, netlink |
| [`connectudp`](modules/connectudp/README.md) *(net)* | 3? (H,P) | CONNECT-UDP (RFC 9298): UDP tunnels through an HTTP/3, HTTP/2 or HTTP/1.1 server, proxy and client; URI templates, target policy against SSRF | linux (the proxy's socket); templates, targets and frames are pure | http, http3, quic, netaddr |
| [`entropy`](modules/entropy/README.md) *(crypto)* | 2 (S,E,P) | Fail-closed entropy source — `fill` draws from the kernel CRNG (vDSO `getrandom` under std's Threaded Io on Linux, else `std.Io.randomSecure`) or aborts the process; no generator, no silent degrade. **Panics on failure.** | any | — |
| [`keycodec`](modules/keycodec/README.md) *(crypto)* | 2 (S) | Key encodings: PKCS#8, SEC1, PKCS#1, SPKI and PEM for EC, Ed/X25519/448, RSA, ML-DSA, ML-KEM, SLH-DSA; type-agnostic, constant-time PEM | any | asn1ber, b64ct, aescbc, aes192, des |
| [`netaddr`](modules/netaddr/README.md) *(net)* | 1 | IP parse/format (RFC 5952) + RFC 6724 source/dest selection + CIDR/Prefix ops + Go netip/netipx parity (zones, AddrPort, ordering, IpRange, IpSet) | any | — |
| [`oauthdevice`](modules/oauthdevice/README.md) *(net)* | 2 (S) | OAuth 2.0 device authorization grant (RFC 8628) client over `http`: issuer discovery, device code, user prompt, token polling; libpq's built-in flow as the reference | any | http |
| [`p256`](modules/p256/README.md) *(crypto)* | 2 (S,E) | asm-accelerated NIST P-256 — Solinas field, constant-time comb sign, vartime wNAF verify; bit-exact vs `std.crypto.ecc.P256` and RFC 6979. | amd64 asm + s2n-bignum (variable-base mul, BMI2/ADX), aarch64 s2n-bignum (variable-base mul) + portable fallback | sha2 |
| [`protobuf`](modules/protobuf/README.md) *(format)* | 3 (S,E,P) | Protocol Buffers (proto3) codec: wire format, canonical JSON mapping and text format — schema derived at comptime from Zig structs (oneof, map, well-known types incl. Any/Struct), no `.proto` compiler; untrusted-input hardened. | any | — |
| [`quicio`](modules/quicio/README.md) *(net)* | 2 (S,P) | QUIC over UDP sockets — runs `quic.Endpoint` on several threads that share a port: steering by connection ID, hand-over between workers, GSO, GRO and ECN, wake-ups from any thread, graceful stop | Linux | quic, udpio, lockfree, tlsclient, tlsserver |
| [`regex`](modules/regex/README.md) *(format)* | 2 (P) | RE2-syntax regular expressions at parity with Go regexp — linear time, comptime compile, alloc-free match | any | unitext |
| [`rsa`](modules/rsa/README.md) *(crypto)* | 2 (S,E,P) | Pure-Zig RSA (PKCS#1 v2.2, RFC 8017) — keygen, PKCS1-v1.5/PSS sign+verify, OAEP/PKCS1 encrypt+decrypt, DER/PEM/OpenSSH key parsing. | any | asn1ber, montint, aescbc, aes192, b64ct, keycodec, aesct |
| [`zstd`](modules/zstd/README.md) *(format)* | 2 (S,P) | Zstandard (RFC 8878) compressor, levels 1-22 and negative levels — byte-identical to libzstd 1.6.0 `ZSTD_compress2` and `ZSTD_compressStream2`, with libzstd's advanced parameters (magicless frames, explicit window/strategy, splitters, block size, long-distance matching as `--long`, targetCBlockSize superblocks), the sequence-level API (compressSequences, generateSequences, a block-level sequence producer) and reusable contexts in one workspace of exactly estimated size, caller-provided if wanted — and a decoder ported from libzstd's, one-shot and streaming (`ZSTD_decompressStream`, a `std.Io.Reader`), checksums, concatenated and skippable frames, frame queries | any | — |

### Networking

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`bacnet`](modules/bacnet/README.md) | 4 (S) | BACnet building automation over BACnet/IP **and** BACnet/SC — BVLL/BVLC framing, core APDU services (Read/WriteProperty, WhoIs/IAm, COV), SC secure-connect over `websocket` | any | netaddr, websocket |
| [`bumtree`](modules/bumtree/README.md) | 4 (S) | SPB per-source loop-free BUM distribution tree + RPF check over `spf-ect` — per-node replication next-hops (pruned source SPT) + single RPF ingress for an I-SID member set | any | spf-ect |
| [`coap`](modules/coap/README.md) | 3 (S,E,P) | CoAP (RFC 7252) — full client **and** server stack: message codec, options (URI↔options), reliability (CON retransmission + dedup), correlated client/server. Zero-alloc | any | — |
| [`connectip`](modules/connectip/README.md) | 3? (H,P) | CONNECT-IP (RFC 9484): IP tunnels (a VPN) through an HTTP/3, HTTP/2 or HTTP/1.1 server, proxy and client; address assignment, routes, source validation, TUN device with netlink setup | linux (TUN, netlink, the descriptors of a device); capsules, templates and packet reading are pure | http, http3, quic, netaddr, netlink |
| [`connectudp`](modules/connectudp/README.md) | 3? (H,P) | CONNECT-UDP (RFC 9298): UDP tunnels through an HTTP/3, HTTP/2 or HTTP/1.1 server, proxy and client; URI templates, target policy against SSRF | linux (the proxy's socket); templates, targets and frames are pure | http, http3, quic, netaddr |
| [`conntrack`](modules/conntrack/README.md) | 2 (S,E,P) | Linux ctnetlink (NETLINK_NETFILTER) client — typed conntrack flow dump/get/delete plus event subscription, over `netlink`'s write engine | **linux** | netlink, netaddr |
| [`deadline`](modules/deadline/README.md) | 3 (E) | A call given a deadline: run on a concurrent std.Io task, canceled when the deadline passes — the connect/read timeout std.Io.Threaded cannot give (Go context.WithDeadline, tokio::time::timeout) | any (a bound needs an Io that grants concurrency; without one the caller gets ConcurrencyUnavailable) | — |
| [`devlink`](modules/devlink/README.md) | 4 (S) | Linux devlink over genetlink — device/port enumeration, port split/unsplit, parameter/resource inspection, region snapshots, health reporters, eswitch mode | **linux** | genetlink, netlink |
| [`df-elect`](modules/df-elect/README.md) | 4 (S) | EVPN-style Designated-Forwarder election for N-member segments (RFC 7432 mod-N, RFC 8584 HRW) with DF-wait failover + split-horizon, from a link-state flood; model-checked in netsim | any | netsim |
| [`dkim`](modules/dkim/README.md) | 5 (H) | DKIM mail signatures (RFC 6376, 8301, 8463): sign and verify rsa-sha256 and ed25519-sha256, both canonicalizations, body streamed, DNS and time from the caller. | any | rsa, ct25519, unitext |
| [`dnp3`](modules/dnp3/README.md) | 4 (S) | DNP3 (IEEE 1815) base protocol — data-link framing + CRC-16/DNP, application layer, core object library; master + outstation; Secure Authentication symmetric (g120 codecs + opt-in outstation challenge/aggressive mode/session-key change), no SAv5/6 asymmetric key change | any | aeskw, aesgcm |
| [`dns`](modules/dns/README.md) | 2 (S,P) | RFC 1035 resolver — A/AAAA/PTR/CNAME/NS/MX/TXT/SOA/SRV/CAA over UDP/TCP + DoT + DoQ + DoH; RFC 2136 update + TSIG | any | netaddr, http, tlsclient, quic, b64ct, unitext, deadline, keyedhash |
| [`dnssec`](modules/dnssec/README.md) | 3 (S,P) | Resolver-side DNSSEC validation (RFC 4033/4034/4035 + NSEC3) — DNSKEY/RRSIG/DS parsing, signature verify (ECDSA/Ed25519/RSA), NSEC/NSEC3 denial-of-existence | any | dns, rsa, p256, p384, base32, ed448 |
| [`ebpf`](modules/ebpf/README.md) | 4 (S) | eBPF program generation over `std.os.linux.bpf` — bytecode builders (kprobe counter, XDP filter, ring-buffer emitter); real-kernel verifier acceptance unverified in CI | **linux** | netlink |
| [`enip`](modules/enip/README.md) | 4 (S) | EtherNet/IP + CIP — encapsulation layer (register/SendRRData/SendUnitData), CIP messaging, connection manager, tag/symbolic path client for Logix controllers | any | netaddr |
| [`ethfrag`](modules/ethfrag/README.md) | 3 (S,E,P) | Hardened inner-frame fragmentation/reassembly codec — RFC 5722 overlap rejection, bounded per-datagram memory, caller-clocked timeout, fuzz-tested never-panic | any | — |
| [`ethtool`](modules/ethtool/README.md) | 3 (S,P) | Ethernet device control over the ethtool netlink family — link settings/state, ring/coalesce/pause/channel params, feature flags, per-queue/driver stats | **linux** | genetlink, netlink |
| [`fleetsim`](modules/fleetsim/README.md) | 3 (S,P) | In-process simulated device fleet — hosts protocol responders (Modbus, DNP3, IEC 104, S7comm, BACnet, EtherNet/IP, OPC UA) as nodes on one deterministic scheduler | any | modbus, dnp3, iec104, s7comm, bacnet, enip, opcua, netsim, clock |
| [`genetlink`](modules/genetlink/README.md) | 3 (S,P) | Generic-netlink (genl) transport — genlmsghdr framing + nlctrl family-id resolution; shared foundation for ethtool/devlink/nl80211/wireguard clients | **linux** | netlink |
| [`icmp`](modules/icmp/README.md) | 2 (S,E) | ICMP echo (ping) engine — v4/v6 codec, batched socket, pacing | **linux** | seqmap, netaddr, clock |
| [`iec104`](modules/iec104/README.md) | 3 (S,P) | IEC 60870-5-104 telecontrol — APCI/APDU framing, I/S/U formats with k/w flow control, ASDU codec, transport-agnostic master (controlling station) | any | — |
| [`iec61850`](modules/iec61850/README.md) | 3 (S,P) | IEC 61850 substation automation — MMS (ISO 9506) client over ISO-on-TCP with the ACSI object model, plus GOOSE publish/subscribe + SV sampled values | any | xml, asn1ber |
| [`iec62351`](modules/iec62351/README.md) | 3 (S,E,P) | IEC 62351 power-systems security — GOOSE/SV authentication (62351-6) over caller-supplied PDU bytes, MMS application authentication (62351-4), checkable TLS policy | any | asn1ber, x509, rsa, p256, aesgcm |
| [`imap`](modules/imap/README.md) | 4 (S) | IMAP4rev2 (RFC 9051) client — mailbox-name codec, wire grammar, FETCH/ENVELOPE/BODYSTRUCTURE, SEARCH, IDLE; transport-agnostic (owns no socket, speaks no TLS) | any | — |
| [`isis`](modules/isis/README.md) | 4 (S) | IS-IS (ISO/IEC 10589) PDU codec — common header + TLV framework + IIH/LSP PDUs + SPB (802.1aq) TLVs; pure bounds-checked encode/decode, wire foundation for an SPB control plane | any | — |
| [`isis-adj`](modules/isis-adj/README.md) | 4 (S) | IS-IS point-to-point adjacency state machine (ISO 10589 §8.2 + RFC 5303) — pure time-injected FSM driving one P2P neighbour Down→Init→Up from IIH PDUs | any | isis |
| [`isis-dis`](modules/isis-dis/README.md) | 3 (S,E,P) | IS-IS LAN Designated-IS election (ISO 10589 §8.4.5) — elects DIS from priority + SNPA (tie-break, preemptive), derives the pseudonode LSP-ID; pure time-injected | any | isis |
| [`isis-flood`](modules/isis-flood/README.md) | 4 (S) | IS-IS flooding transmit scheduler — drains `isis-lsdb` SRM/SSN flags into ordered PDUs to send, paces LSP (re)transmission + periodic CSNPs; pure time-injected | any | isis, isis-lsdb, keyedhash |
| [`isis-lsdb`](modules/isis-lsdb/README.md) | 4 (S) | IS-IS link-state database — stores LSPs by LSP-ID, ISO 10589 §7.3 newer-LSP comparison, time-injected aging + MaxAge purge, per-interface SRM/SSN flooding flags; pure | any | isis |
| [`isis-sim`](modules/isis-sim/README.md) | 4 (S) | Headless multi-node IS-IS/SPB fabric convergence simulator over `netsim` — asserts LSDBs synchronise and reconverge after an injected link failure | any | netsim, isis, isis-lsdb, isis-flood, isis-spf, isis-dis, isis-adj |
| [`isis-spf`](modules/isis-spf/README.md) | 4 (S) | Computes IS-IS shortest-path forwarding table from an `isis-lsdb` — TLVs → topology graph → Dijkstra + ECT tie-break → route table (dest → next-hop + metric); pure | any | isis, isis-lsdb, spf-ect, keyedhash |
| [`l2disco`](modules/l2disco/README.md) | 2 (S,E,P) | Layer-2/neighbor discovery codec — LLDP (802.1AB) + CDP + ARP (RFC 826) + DHCP options (RFC 2131/2132) + MAC helper | any | netaddr, icmp |
| [`l2encap`](modules/l2encap/README.md) | 3 (S,E,P) | Tenant-tagged (24-bit I-SID) L2-over-tunnel encapsulation for a multi-tenant L2VPN fabric — lean versioned header over a customer Ethernet frame; bounds-checked decode | any | — |
| [`l2forward`](modules/l2forward/README.md) | 4 (S) | E-LAN edge forwarding table — per-I-SID customer-MAC learning (MAC→remote PE) with aging + BUM ingress-replication set + split-horizon; pairs with `l2encap` | any | keyedhash |
| [`latency-stats`](modules/latency-stats/README.md) | 2 (S,P) | Online RTT stats — min/max/mean/stddev + RFC 3550 jitter + loss %, O(1)/sample, no alloc; plus an HdrHistogram for bounded-error percentiles (p50–p99.9) | any | — |
| [`ldap`](modules/ldap/README.md) | 2 (S) | Minimal LDAPv3 client core (RFC 4511): simple bind, search, unbind over a caller-supplied reader/writer; BER and RFC 4515 filters included | any | asn1ber, sasl |
| [`liveness-hyst`](modules/liveness-hyst/README.md) | 3 (S,E,P) | BFD-like link-liveness estimator with EWMA hysteresis — echo-probe timing + jitter/loss stats, Babel-style metric smoothing; fast detection without flap-driven oscillation | any | netsim, latency-stats |
| [`lockfree`](modules/lockfree/README.md) | 2 (S,P) | Lock-free concurrency primitives for shared-memory worker pools — generic Michael & Scott MPMC queue + Fraser/crossbeam epoch-based reclamation under a strict seq_cst discipline, a handle-free unbounded block queue (SegQueue), a bounded allocation-free Vyukov MPMC ring, and a growable Chase-Lev work-stealing deque | any | — |
| [`loopfree-reconv`](modules/loopfree-reconv/README.md) | 4 (S) | Loop-free reconvergence transitions — two-class ordered-FIB schedule (provably no transient forwarding loop, TTL backstop); netsim-verified under fuzzing | any | netsim, spf-ect |
| [`loopix`](modules/loopix/README.md) | 3 (S,E,P) | Loopix mixnet simulator (Piotrowska et al. — Nym's design) — Poisson mixing, cover traffic, providers with mailboxes and n−1 detection in netsim, scored per mix and end to end against a global passive adversary; no real network I/O | any | netsim, sphinx |
| [`mailauth`](modules/mailauth/README.md) | 5 (H) | Checks of incoming mail next to DKIM: SPF (RFC 7208), DMARC (RFC 9989), ARC (RFC 8617) and the Authentication-Results field (RFC 8601), DNS and time from the caller. | any | dkim, netaddr |
| [`modbus`](modules/modbus/README.md) | 3 (S,P) | Modbus TCP (MBAP) + RTU (CRC-16) codec, master client **and slave server** — core function codes, diagnostics, exceptions, transport-agnostic seam | any | deadline |
| [`mqtt`](modules/mqtt/README.md) | 2 (S,P) | MQTT 3.1.1 + 5.0 client and broker — QoS 0/1/2 both ways, sessions, extended AUTH, $SYS, ACL/password files, bridge, reconnect + in-flight resume, persistence seam, transport-agnostic (TLS/WebSocket recipes) | any | b64ct, keyedhash |
| [`netaddr`](modules/netaddr/README.md) | 1 | IP parse/format (RFC 5952) + RFC 6724 source/dest selection + CIDR/Prefix ops + Go netip/netipx parity (zones, AddrPort, ordering, IpRange, IpSet) | any | — |
| [`netconf`](modules/netconf/README.md) | 3 (S,E,P) | NETCONF client (RFC 6241) over SSH and TLS, with Call Home — RFC 6242 framing, hello/capability exchange, get/get-config/edit-config/commit RPCs with typed replies | any | ssh, xml, x509, deadline |
| [`netlink`](modules/netlink/README.md) | 2 (S,E) | rtnetlink read **and** write — dumps (links/addresses/routes/neighbors) and RTM_NEW*/DEL* writes; byte-exact vs iproute2 goldens + netns round-trip | **linux** | — |
| [`netsim`](modules/netsim/README.md) | 3 (S,E,P) | Deterministic seeded discrete-event network simulator (latency/loss/partition/clock-skew, failure fuzzer, byte-exact replay) — model-checking harness for fabric algorithms | any | — |
| [`nftables`](modules/nftables/README.md) | 2 (S,P) | Typed firewall-ruleset builder → libnftables JSON for `nft -j -f -` (families/chains/rules/sets, match + verdict statements) | any (apply: linux) | netlink |
| [`nl80211`](modules/nl80211/README.md) | 2 (S,E,P) | Wi-Fi control over nl80211 genetlink — interface/wiphy enumeration, scan trigger + BSS results, connect/disconnect, station/link stats, regulatory domain | **linux** | genetlink, netlink |
| [`numseries`](modules/numseries/README.md) | 3 (S) | Document number series: patterns with date tokens and a fixed-width counter ({YY}{MM}{DD}{####}), the reset period derived from them, the next number kept in PostgreSQL gapless (in the document's transaction) or as a sequence; parse a number back, list the gaps; Frappe naming series, Odoo ir.sequence date ranges and Czech invoicing practice as the model | any | pg |
| [`oauthdevice`](modules/oauthdevice/README.md) | 2 (S) | OAuth 2.0 device authorization grant (RFC 8628) client over `http`: issuer discovery, device code, user prompt, token polling; libpq's built-in flow as the reference | any | http |
| [`opcua`](modules/opcua/README.md) | 4 (S) | OPC-UA (IEC 62541) **client and server** — opc.tcp transport, secure channel (`#None` or Basic256Sha256 at Sign/SignAndEncrypt, both client and server), sessions, Read/Write/Browse/Call + subscriptions | any | rsa, x509 |
| [`pagecache`](modules/pagecache/README.md) | 1 | Bounded write-through page cache between `kvtree`'s pager and its `Storage` — hot-cold tiering (W-TinyLFU via ramcache) with an RSS budget; transparent to callers | any | kvtree, ramcache |
| [`pathmtu`](modules/pathmtu/README.md) | 2 (S) | Path MTU discovery — kernel-cache read (`query`) **and** an authoritative DF-bit binary search (`probe`) that detects ICMP black holes the cache can't see | **linux** | icmp, netaddr |
| [`pbb`](modules/pbb/README.md) | 3 (S,E,P) | IEEE 802.1ah Provider Backbone Bridge (MAC-in-MAC) codec — wraps a customer frame in a backbone header + I-TAG (24-bit I-SID); real-Ethernet SPB encap, distinct from `l2encap` | any | — |
| [`pg`](modules/pg/README.md) | 2 (S) | PostgreSQL client with libpq parity (in development): libpq's connection strings and files, TLS, SCRAM, OAuth and GSS, queries, pipelines, COPY, large objects, tracing; checked live against libpq | any | x509, tlsclient, keycodec, sasl, ldap, deadline, netaddr |
| [`pgcatalog`](modules/pgcatalog/README.md) | 3 (S) | PostgreSQL catalog introspection over pg: tables and views, columns with type modifiers, defaults, identity/serial/generated, comments, collations, enum labels (of arrays' elements too), sequences with their owning column; primary key, unique, foreign-key (multi-column, actions), check and exclusion constraints, the foreign keys that reference a table; database encoding and text rules, the collation for a locale; SQLAlchemy Inspector as the model | any | pg |
| [`pgerrcode`](modules/pgerrcode/README.md) | 3 (S) | PostgreSQL SQLSTATE codes by name: a constant per code, the condition name of a code, its class with the class's description, error/warning/success; generated from PostgreSQL's errcodes.txt (REL_19_0); Go's pgerrcode and psycopg.errors as the model | any | — |
| [`pgexpr`](modules/pgexpr/README.md) | 3 (S) | A subset of PostgreSQL scalar expressions compiled against a record's columns and computed on the client with the server's results: three-valued logic, numeric arithmetic with display scales and half-away rounding, integer overflow, dates, CASE, IN, BETWEEN, LIKE, regular expressions and SIMILAR TO, COALESCE and the text pg_get_constraintdef prints; what it does not know it refuses, so a CHECK constraint can be tested before the write and the rest left to the server | any | decimal, datefmt, unitext, tz, regex |
| [`pgmigrate`](modules/pgmigrate/README.md) | 3 (S) | PostgreSQL schema versions applied by the program that carries them: numbered SQL files checked at compile time, a history table with SHA-256 checksums, one session-level advisory lock, a transaction per file (or a marked statement outside one), the baseline of an existing database, programs older than the database, a script for an administrator; refinery, dbmate and Flyway as the model | any | pg |
| [`pgnotify`](modules/pgnotify/README.md) | 3 (S) | PostgreSQL LISTEN that stays up over pg: its own connection, LISTEN on every channel, each NOTIFY to a handler, reconnect with a growing pause and LISTEN again, a connected event to catch up on, idle ticks on the same session; jackc/pgxlisten as the model | any | pg |
| [`pgpool`](modules/pgpool/README.md) | 2 (S,E) | PostgreSQL connection pool over pg: min/max size, fair waiters with a deadline, lifetime and idle limits, a ping after idleness, rollback or close on release, reconnect backoff; pgxpool and psycopg_pool as the model | any | pg |
| [`pgrepl`](modules/pgrepl/README.md) | 2 (S) | PostgreSQL streaming replication over `pg`: replication slots, START_REPLICATION, TIMELINE_HISTORY and BASE_BACKUP, XLogData/keepalive/standby status messages, and the pgoutput logical decoding format (protocol 1–4, streaming and two-phase); pglogrepl's shape | any | pg, pgtypes |
| [`pgtypes`](modules/pgtypes/README.md) | 2 (S) | PostgreSQL data types for `pg` (in development): binary and text codecs of the built-in types, checked live against the server | any | pg, netaddr, datefmt, decimal |
| [`pping`](modules/pping/README.md) | 3 (S,E,P) | Passive RTT estimation from TCP TSval/TSecr echo matching (RFC 7323 / Pollere pping) and ICMP/ICMPv6 echo request/reply pairing — bounded per-direction table, no double-counting of duplicate ACKs or duplicate replies | any | — |
| [`probe`](modules/probe/README.md) | 1 | TCP-connect reachability prober — up/refused/timeout + RTT, fan-out with bounded concurrency, latency aggregation | any | netaddr, latency-stats, clock |
| [`procnet`](modules/procnet/README.md) | 2 (S,E,P) | Linux `/proc`+`/sys` parsers — ARP/routes/TCP+UDP sockets/conntrack/process stats/device health, typed | **linux** | netaddr |
| [`proxyproto`](modules/proxyproto/README.md) | 3 (S,P) | PROXY protocol v1/v2 (HAProxy) — allocation-free parser, peek-and-toss reader with a trusted-peers rule as the default, TLV walker (ALPN, authority, CRC32C, SSL sub-TLVs, unique id, netns, cloud ids), v1/v2 writer | any | netaddr, crc32c |
| [`quicio`](modules/quicio/README.md) | 2 (S,P) | QUIC over UDP sockets — runs `quic.Endpoint` on several threads that share a port: steering by connection ID, hand-over between workers, GSO, GRO and ECN, wake-ups from any thread, graceful stop | Linux | quic, udpio, lockfree, tlsclient, tlsserver |
| [`raft`](modules/raft/README.md) | 4 (S) | Raft consensus (Ongaro & Ousterhout) — a runnable server (`Node`: tick/step/propose → ready/advance over your transport and disk) with membership changes and log compaction, model-checked in netsim against all five formal safety properties | any | netsim |
| [`rawsock`](modules/rawsock/README.md) | 2 (S,P) | Linux AF_PACKET raw-frame capture + inject — BPF filter, promiscuous mode, typed frame decode | **linux** | netaddr |
| [`rdap`](modules/rdap/README.md) | 3 (S,E,P) | RDAP client (RFC 7480–7484) — JSON-over-HTTPS whois successor: query URLs, typed response model, IANA bootstrap, fetch seam | any | jsontext, http, netaddr |
| [`readthrough`](modules/readthrough/README.md) | 3 (S,E,P) | Backend-agnostic read-through cache coordinator — serve-from-cache or single-flight-coalesce a miss into one backend fetch, TTL + invalidation + negative caching | any | ramcache, keyedhash |
| [`reconcilable`](modules/reconcilable/README.md) | 3 (S,P) | Generic desired-vs-actual reconciler (controller-runtime shape) — bounded, deduplicating work queue with backoff+jitter; caller-driven `tick()`, no clock or thread | any | resilience, keyedhash |
| [`s7comm`](modules/s7comm/README.md) | 4 (S) | Siemens S7 communication — ISO-on-TCP (RFC 1006) plus S7 protocol: connection setup, area read/write (DB/M/I/Q/T/C), PLC info; block and cyclic services are not implemented | any | datefmt |
| [`seqmap`](modules/seqmap/README.md) | 3 (S,E,P) | Fixed 65,536-slot 16-bit request/reply correlation map, O(1) | any | — |
| [`sftp`](modules/sftp/README.md) | 5 (H) | SFTP version 3 over any byte stream, with OpenSSH's extensions: a client with pipelined, resumable transfers, a server over the caller's file system or one confined directory; codec and sessions without I/O | any | — |
| [`shardstore`](modules/shardstore/README.md) | 3 (S,P) | Key-sharding router over N independent `kvtree` stores — multi-core write parallelism (per-shard single-writer, cross-shard parallel) | any | kvtree |
| [`simio`](modules/simio/README.md) | 3 (S,P) | Deterministic std.Io for simulation testing — real std.Io code runs unchanged on fibers in virtual time, over simulated streams, datagrams and ICMP on routed faulty links, a crash-consistent disk, host crashes and a shrinking fault search | linux (x86_64, aarch64, riscv64: std.Io.fiber) | netsim, clock, icmp |
| [`smtp`](modules/smtp/README.md) | 3 (S,P) | SMTP client (RFC 5321) — ESMTP EHLO negotiation, STARTTLS seam, AUTH PLAIN/LOGIN, pipelining, MIME message composition (RFC 5322/2045) | any | netaddr, b64ct, datefmt, sasl |
| [`snmp`](modules/snmp/README.md) | 3 (S,P) | SNMP v1/v2c/v3 — BER/ASN.1 codec, manager client (get/next/bulk/set/walk) + trap/notification receiver + USM auth (HMAC-MD5/SHA-1 and RFC 7860 SHA-224/256/384/512, constant-time) and privacy (DES-CBC, AES-128-CFB), KAT- and net-snmp-anchored | any | asn1ber, aes192, des |
| [`sntp`](modules/sntp/README.md) | 2 (S) | SNTP client (RFC 4330) — NTP packet codec + UDP query, clock offset / round-trip delay | any | — |
| [`spbfib`](modules/spbfib/README.md) | 4 (S) | SPB (802.1aq) forwarding addressing — unicast B-MAC FIB from an `isis-spf` route table + SPBM multicast-DA construction; one congruent ECT path per dest, no per-flow ECMP | any | isis-spf, bumtree |
| [`spf-ect`](modules/spf-ect/README.md) | 4 (S) | Deterministic symmetric shortest-path (Dijkstra) with a reversal-invariant ECT tie-break (RFC 6329 idea generalized) + maximally-disjoint second tree; pure graph algorithm | any | — |
| [`ssh`](modules/ssh/README.md) | 2 (S,P) | SSH-2.0 (RFC 4253) **client + server** — KEX incl. ML-KEM-768 hybrid, rekeying + strict KEX, userauth (publickey/password/keyboard-interactive/hostbased/gssapi-with-mic, certificates, ssh-agent), multiplexed channels (exec/subsystem/shell/pty/env/signal), TCP/IP and Unix-socket forwarding, a Go-shaped server API, legacy algorithms as opt-ins; vs OpenSSH- and Go-validated. **Linux-only** | linux | rsa, montint, aes192, p256, p384, p521, keycodec, aesgcm, mlkem, netaddr, des |
| [`stun`](modules/stun/README.md) | 2 (S,E,P) | STUN client (RFC 8489) — NAT reflexive-address discovery: XOR-MAPPED-ADDRESS + MESSAGE-INTEGRITY + FINGERPRINT | any | netaddr |
| [`syslog`](modules/syslog/README.md) | 2 (S) | RFC 5424 + RFC 3164 syslog: formatter, parser, emitters (UDP, TCP with reconnect, TLS seam, unix socket, journald native protocol), Logger + std.log sink, RFC 6587 framing | any (emitters: linux) | datefmt, clock |
| [`tc`](modules/tc/README.md) | 4 (S) | Traffic control over rtnetlink — qdiscs (netem/htb/tbf/fq_codel/cake), htb classes, u32/flower filters + action families; byte-exact to iproute2 (retires `tc` shell-outs) | **linux** | netlink |
| [`tcplan`](modules/tcplan/README.md) | 3 (S,E,P) | Compiles a hierarchical shaping topology (site→AP→subscriber) into a deterministic ordered plan of `tc` ops — mq root + per-CPU HTB trees + CAKE leaves; pure, caller executes | linux | tc |
| [`traceroute`](modules/traceroute/README.md) | 2 (S,P) | ICMP-echo path discovery — TTL-stepped probes, per-hop address + RTT stats, ICMP, UDP and TCP, flow-stable (Paris) probes, continuous (mtr) mode, unprivileged via ping sockets | **linux** | icmp, netaddr, latency-stats |
| [`udpio`](modules/udpio/README.md) | 2 (S,E,P) | batched UDP socket: reuseport, local address, ECN, GSO/GRO, connection-id steering | linux; control-message codec is pure | — |
| [`whois`](modules/whois/README.md) | 3 (S,E,P) | RFC 3912 whois client — query format + referral chasing (IANA→registrar) + field extraction, transport-agnostic seam | any | netaddr, unitext, deadline |
| [`wireguard`](modules/wireguard/README.md) | 2 (S,P) | Native WireGuard device config over genetlink (retires `wg` shell-outs), plus the Noise_IKpsk2 handshake **and** the transport-data seal/open crypto data plane | **linux** | netlink, genetlink, chachapoly, ct25519, entropy, netaddr, b64ct, clock, wipealloc |
| [`workerpool`](modules/workerpool/README.md) | 1 | In-process fixed-width worker pool over `lockfree.SegQueue` — type-erased closure jobs carried by value, Io-futex idle wakeup (no busy-spin, no lost-wakeup), graceful drain / abrupt shutdown | any | lockfree |
| [`writebehind`](modules/writebehind/README.md) | 4 (S) | Crash-safe write-behind cache coordinator — fast in-memory acks, async flush to a durable `Sink` via `workerpool`; WAL written before ack so a crash-recovered write survives | any | ramcache, workerpool, jobqueue, kvtree, keyedhash |
| [`xdp-classifier`](modules/xdp-classifier/README.md) | 3 (S,E,P) | XDP packet classifier for a LibreQoS-style edge shaper — IPv4/IPv6 prefix→traffic-class via LPM-trie lookup behind 0-2 VLAN tags (802.1Q/QinQ), per-CPU scratch handoff, CPUMAP steering (bpf_redirect_map) | **linux** | ebpf |

**Also worth reaching for from `net`** — these are filed under another library (in brackets), and appear here because a consumer working in `net` has a use for them:

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`aesgcm`](modules/aesgcm/README.md) *(crypto)* | 2 (S,E,P) | AES-GCM (AES-128/192/256; any nonce length, SP 800-38D tag lengths) — stateful context caching the key schedule and GHASH powers, x86-64 AES-NI+PCLMULQDQ stitched one-pass kernel picked at run time, std fallback; std-shaped stateless API. | any (x86-64 AES-NI/PCLMULQDQ asm, run-time detected + std fallback) | aes192, aesct |
| [`asn1ber`](modules/asn1ber/README.md) *(format)* | 3 (S,E) | X.690 BER/DER tag-length-value headers: a reader with a strictness policy (DER, definite-length BER, full BER with high tags and bounded indefinite lengths) and a minimal-form header writer; no allocation, no panic on any input | any | — |
| [`http`](modules/http/README.md) *(web)* | 2 (A) | HTTP/1.1 client **and** server, hardened for direct exposure (slowloris caps, gzip, multipart, Range, negotiation); also speaks HTTP/2 (h2c/h2 client+server). Not `std.http`. | any | netaddr, datefmt, tlsclient, crc32, b64ct, proxyproto, tlsserver, deadline |
| [`http3`](modules/http3/README.md) *(web)* | 2 (S,A,P) | HTTP/3 (RFC 9114): a client behind http.Client with TCP as the way back, a server for the handlers of http, and a session for either side over any QUIC transport that meets a compile-time contract. | any; Client, Server: Linux | quic, qpack, http, quicio, workerpool, tlsserver, tlsresume, tlsclient, deadline, netaddr, netlink |
| [`keyedhash`](modules/keyedhash/README.md) *(storage)* | 3? (A,P) | Keyed-hash contexts for `HashMap`/`ArrayHashMap` whose keys come from outside: SipHash-1-3, or `ahash`'s AES rounds for a table on a hot path — no seed-independent collisions, unlike a seeded Wyhash | any | — |
| [`kvtree`](modules/kvtree/README.md) *(storage)* | 1 | Ordered transactional KV store — copy-on-write B-tree (LMDB/BoltDB lineage), MVCC snapshots, crash-safe range scans. | any | kv, crc32, keyedhash |
| [`quic`](modules/quic/README.md) *(web)* | 2 (S,P) | QUIC (RFC 9000, 9001, 9002, 9369), client and server, without I/O — an endpoint for many connections with Retry, tokens, Version Negotiation and stateless resets; a connection with TLS 1.3 handshake, 0-RTT, key update, streams with flow control and RFC 9218 scheduling, loss recovery with NewReno and CUBIC, pacing and ECN; the wire codecs on their own; the server follows a peer that moves, a client migrates on request; connection IDs of the caller's layout. | any | quic-crypto, tlsserver, tlsclient, keyedhash, chachapoly |
| [`ramcache`](modules/ramcache/README.md) *(storage)* | 2 (S,P) | Bounded in-memory cache — W-TinyLFU admission/eviction, TTL, generation invalidation; sharded thread-safe wrapper. | any | keyedhash |
| [`resilience`](modules/resilience/README.md) *(web)* | 2 (S,P) | Circuit breaker (consecutive or failure-rate window) + retry/backoff + timeout + bulkhead for calling upstreams (generic, zero-alloc) | posix | clock |
| [`rsa`](modules/rsa/README.md) *(crypto)* | 2 (S,E,P) | Pure-Zig RSA (PKCS#1 v2.2, RFC 8017) — keygen, PKCS1-v1.5/PSS sign+verify, OAEP/PKCS1 encrypt+decrypt, DER/PEM/OpenSSH key parsing. | any | asn1ber, montint, aescbc, aes192, b64ct, keycodec, aesct |
| [`sasl`](modules/sasl/README.md) *(crypto)* | 2 (S) | SASL mechanisms, client and server, raw messages and no I/O: SCRAM-SHA-1/-256/-512 and -PLUS (RFC 5802/7677; tls-server-end-point, tls-exporter, tls-unique), RFC 5803 stored credentials, SASLprep (RFC 4013 and PostgreSQL's), PLAIN, LOGIN, EXTERNAL, ANONYMOUS, OAUTHBEARER (RFC 7628) and XOAUTH2. | any | x509, unitext, b64ct, wipealloc |
| [`sphinx`](modules/sphinx/README.md) *(crypto)* | 4 (S) | Lightning BOLT#4 Sphinx onion routing — forward ECDH blinding chain, layered packet construction, constant-time layer peeling. | any | k256 |
| [`tlsclient`](modules/tlsclient/README.md) *(crypto)* | 1 | std's TLS 1.3/1.2 client with the server chain verified by RFC 5280 (x509.verifyChain) — closes ziglang/zig #35877 — grown to Go crypto/tls client parity: Go's defaults (2 key shares + HelloRetryRequest, OCSP/SCT, EMS), client certificates incl. RSA and TLS 1.2, session view + verification hook, exporter, TLS 1.3 and TLS 1.2 (RFC 5077) resumption; post-quantum: ML-KEM hybrid key exchange by default (+ ML-KEM-1024), ML-DSA server and client certificates, ML-DSA trust anchors; `QuicClient`: the TLS 1.3 handshake for QUIC (RFC 9001), without records or I/O, with resumption, 0-RTT and ECH. | any | x509, p256, p384, p521, rsa, tlsresume, ct25519, mlkem, aesgcm, hpke, keycodec, tls13, sha2 |
| [`tlsserver`](modules/tlsserver/README.md) *(crypto)* | 1 | TLS 1.3 server (RFC 8446), sans-I/O core with a blocking wrapper, at rustls's server scope: hybrid and classical key exchange, HelloRetryRequest, stateless and stateful tickets, 0-RTT with a replay guard, client certificates and RFC 7250 raw public keys, OCSP/SCT stapling, certificate compression, exporter, kTLS secret hand-over and a QUIC mode (RFC 9001) | any (pure computation; the planned blocking wrapper uses std.Io) | tls13, aesgcm, chachapoly, netaddr, x509, rsa, keycodec, tlsresume, p256, p384, p521, hpke, sha2 |
| [`x509`](modules/x509/README.md) *(crypto)* | 1 | X.509 certificate-chain / path validation (RFC 5280 §6) — trust-store chain building, extension, name, and signature checks, including post-quantum ML-DSA (RFC 9881) and SLH-DSA (RFC 9882) certificates, plus CRL revocation checking (RFC 5280 §6.3). | any | rsa, slhdsa, p521, p256, p384, ct25519, netaddr, keyedhash |
| [`xml`](modules/xml/README.md) *(web)* | 3 (S,E,P) | Namespace-aware, security-hardened XML 1.0 parser → C14N-ready infoset tree, and a pull reader for documents too large for one; DOCTYPE-reject default blocks XXE/billion-laughs/depth-bomb. Foundation for `xmldsig`/`saml` | any | keyedhash |

### Data & storage

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`arrow`](modules/arrow/README.md) | 3 (S) | Apache Arrow IPC stream and file format for dataframe frames (stream and file format, ZSTD and LZ4_FRAME body compression) | any | dataframe, zstd, lz4, keyedhash |
| [`blobstore`](modules/blobstore/README.md) | 2 (S,E,P) | Content-addressed blob store (git-object/restic style) with refcounted GC, configurable fan-out and a cross-process ingest lock, plus name-addressed and small named-record layers; crash-safe. | posix | hashdigest |
| [`dataframe`](modules/dataframe/README.md) | 2 (S,E,P) | Columnar dataframe (`Frame`): typed columns, validity bitmaps and pandas/polars verbs — aggregate, join, pivot, sort, melt, filter. | any | datefmt, csvstream, regex, tz, unitext, jsontext, sort, keyedhash |
| [`decimal`](modules/decimal/README.md) | 2 (S,E,P) | Exact i128 fixed-point decimal for money math with IEEE/GDA rounding modes and rescale — float-free arithmetic, f64 only at an explicit fromFloat/toFloat boundary. | any | — |
| [`filestore`](modules/filestore/README.md) | 2 (S,P) | DB-less durable keyed document store — one atomically-written file per record, plus a typed-JSON convenience layer. | posix | clock |
| [`finstats`](modules/finstats/README.md) | 2 (S,E,P) | Portfolio/financial statistics over plain slices — XIRR, TWR, risk, beta, Monte-Carlo, correlation, drawdowns. | any | datefmt, sort |
| [`fuzzysearch`](modules/fuzzysearch/README.md) | 3 (S,P) | Bounded-edit-distance typo-tolerant lookup over a static string set — DoS-bounded, the typo-tolerant sibling of `trie`. | any | trie |
| [`geoindex`](modules/geoindex/README.md) | 4 (S) | Static spatial index for bbox and nearest-neighbour queries over a large fixed geo-point set — DoS-bounded, zero-copy. | any | — |
| [`hiertree`](modules/hiertree/README.md) | 3 (S,P) | A forest made of rows that name their parents (a table with a reference to itself): the rows depth first with every branch as one range, depths, orphans as roots, loops cut open, what may move where, the lines shown when some nodes are closed | any | keyedhash |
| [`indicators`](modules/indicators/README.md) | 3 (P) | Technical-analysis indicators (TA-Lib parity): moving averages (SMA to T3, KAMA, HMA, ALMA), MACD, RSI, Bollinger / Keltner / Donchian bands, ATR, stochastic, SAR, Supertrend, Ichimoku, rolling max/min/sum, plus 50 volume, volatility, price-transform, statistic and math-operator functions (OBV, VWAP, CMF, KVO, BBW, LINEARREG, MEDIAN, ...), the Hilbert-transform cycle indicators with MAMA (HT_DCPERIOD, HT_SINE, HT_TRENDLINE, ...), three Swiss-Army-Knife filters, the 15 math transforms (SIN, LN, SQRT, ...), 57 momentum functions (ADX, AROON, ROC, CCI, MFI, TRIX, APO / PPO, KST, KDJ, STOCHRSI, ...) and the 61 candlestick patterns (CDLDOJI, CDLENGULFING, CDLHIKKAKE, ... with TA-Lib's candle settings as a per-call parameter); all 237 of TA-Lib 0.8.3's functions, 37 more from the competitor survey (ZSCORE, SKEW, HILO, CHANDELIER, RVGI, HWC, CROSSOVER, ...), a function table (`catalog`), stream `reset()` and an opt-in strict input layer (`validate`). | any | — |
| [`jobqueue`](modules/jobqueue/README.md) | 3 (S,P) | Durable background-job queue over `kv` — lease/retry/dead-letter queue, per-partition FIFO under priority. | posix | kv, clock, keyedhash |
| [`jobworker`](modules/jobworker/README.md) | 3? (A,H,P) | Worker runtime over `jobqueue`: handlers by job type on `std.Io` tasks, caps, time limits and cancel, cron entries with a rule for missed runs, compaction, graceful shutdown; at-least-once. | posix (through jobqueue); an Io with concurrency | jobqueue, kv, tz |
| [`jsonshape`](modules/jsonshape/README.md) | 2 (S,E) | JSON → `dataframe.Frame` reshaping and RFC 9535 JSONPath queries — path to items, typed column projection, Normalized Paths. | any | dataframe, regex, jsontext |
| [`keyedhash`](modules/keyedhash/README.md) | 3? (A,P) | Keyed-hash contexts for `HashMap`/`ArrayHashMap` whose keys come from outside: SipHash-1-3, or `ahash`'s AES rounds for a table on a hot path — no seed-independent collisions, unlike a seeded Wyhash | any | — |
| [`kv`](modules/kv/README.md) | 1 | Crash-consistent embedded KV store, Bitcask-style log, with randomized fuzz-tested crash recovery. | any | clock, keyedhash |
| [`kvtree`](modules/kvtree/README.md) | 1 | Ordered transactional KV store — copy-on-write B-tree (LMDB/BoltDB lineage), MVCC snapshots, crash-safe range scans. | any | kv, crc32, keyedhash |
| [`ramcache`](modules/ramcache/README.md) | 2 (S,P) | Bounded in-memory cache — W-TinyLFU admission/eviction, TTL, generation invalidation; sharded thread-safe wrapper. | any | keyedhash |
| [`seglog`](modules/seglog/README.md) | 2 (S,P) | Segmented crash-consistent append-only log — CRC32C records with LSNs and timestamps, sealed closed segments, whole-segment retention. | any | kv, crc32c, zstd, keyedhash |
| [`sort`](modules/sort/README.md) | 2 (P) | Fast in-place sorting: Rust's ipnsort as a drop-in for std.sort.pdq. | any (pure Zig, no allocation) | — |
| [`trie`](modules/trie/README.md) | 1 | Prefix index for instant autocomplete over a large static string set. | any | — |
| [`tsdb`](modules/tsdb/README.md) | 2 (S,P) | Time-series persistence over `kvtree` — ordered (series, timestamp) key codec, streaming range scans, Gorilla-compressed blocks, crash-safe retention by age or size budget. | any | kvtree, regex, keyedhash |

**Also worth reaching for from `storage`** — these are filed under another library (in brackets), and appear here because a consumer working in `storage` has a use for them:

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`crc32`](modules/crc32/README.md) *(format)* | 2 (S,E) | CRC-32 (IEEE: gzip/zlib/PNG) — x86-64 PCLMULQDQ folding and ARMv8 CRC instructions picked at run time, slicing-by-8 fallback; drop-in for std.hash.Crc32, streaming, extend, combine. | any (x86-64 PCLMULQDQ / arm64 CRC asm + portable fallback) | — |
| [`crc32c`](modules/crc32c/README.md) *(format)* | 2 (S,E) | CRC-32C (Castagnoli) — SSE4.2 and ARMv8 CRC instructions picked at run time (three interleaved streams, plus PCLMULQDQ folding on long x86-64 inputs), slicing-by-8 fallback; streaming, extend, combine. | any (x86-64 SSE4.2 / arm64 CRC asm + portable fallback) | — |
| [`crc64`](modules/crc64/README.md) *(format)* | 3 (P) | CRC-64/XZ (ECMA-182, the .xz check) -- x86-64 PCLMULQDQ folding picked at run time, slicing-by-8 fallback; drop-in for std.hash.crc CRC-64/XZ, streaming, extend. | any (x86-64 PCLMULQDQ asm + portable fallback) | — |
| [`hashdigest`](modules/hashdigest/README.md) *(crypto)* | 2 (S,E) | Streaming digests — one-shot, incremental, and file hashing; SHA-256 convenience plus a multi-algorithm SHA-2/SHA-3/BLAKE2b/BLAKE3 layer. | any | sha2 |
| [`lz4`](modules/lz4/README.md) *(format)* | 3 (S) | LZ4 block and frame (.lz4) codec: fast greedy compressor with acceleration, bounded decompressor for frames (checksums, linked blocks, skippable, legacy) and raw blocks | any | — |
| [`zstd`](modules/zstd/README.md) *(format)* | 2 (S,P) | Zstandard (RFC 8878) compressor, levels 1-22 and negative levels — byte-identical to libzstd 1.6.0 `ZSTD_compress2` and `ZSTD_compressStream2`, with libzstd's advanced parameters (magicless frames, explicit window/strategy, splitters, block size, long-distance matching as `--long`, targetCBlockSize superblocks), the sequence-level API (compressSequences, generateSequences, a block-level sequence producer) and reusable contexts in one workspace of exactly estimated size, caller-provided if wanted — and a decoder ported from libzstd's, one-shot and streaming (`ZSTD_decompressStream`, a `std.Io.Reader`), checksums, concatenated and skippable frames, frame queries | any | — |

### Crypto

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`adaptor`](modules/adaptor/README.md) | 3 (S,E,P) | Schnorr adaptor signatures over BIP340 (scriptless scripts for Lightning PTLCs / atomic swaps) — preSign, adapt, extract. | any | bip340, k256 |
| [`aeadframe`](modules/aeadframe/README.md) | 3 (S,P) | Per-key AEAD record layer — seal/open with a monotonic nonce (never reused), epoch rekey, anti-replay window, AAD binding. | any | chachapoly, aesgcm |
| [`aes192`](modules/aes192/README.md) | 2 (S,E,P) | AES-192 block cipher (FIPS-197 Nk=6/Nr=12) on std's AES-NI / ARMv8 rounds or std 0.17's bitsliced constant-time core, shaped like std's Aes128/Aes256 so modes can be generic over it | any (AES-NI / ARMv8 Crypto via std, bitsliced software fallback) | aesct |
| [`aesccm`](modules/aesccm/README.md) | 3 (S,P) | AES-CCM AEAD (NIST SP 800-38C / RFC 3610) with any nonce length 7..13 and tag 4..16 — the 12-byte-nonce TLS/DTLS 1.3 CCM and CCM_8 profile std lacks, plus COSE/OSCORE's 13-byte one | any | aes192, aesct |
| [`aesct`](modules/aesct/README.md) | 3 (P) | std's Aes128/Aes256 contexts with a constant-time key expansion on every backend (Boyar–Peralta S-box circuit, no secret-indexed table), byte-identical to std's; hosts std 0.17's bitsliced core | any (AES hardware: std's init; software: own CT schedule + std's bitsliced rounds) | — |
| [`aesgcm`](modules/aesgcm/README.md) | 2 (S,E,P) | AES-GCM (AES-128/192/256; any nonce length, SP 800-38D tag lengths) — stateful context caching the key schedule and GHASH powers, x86-64 AES-NI+PCLMULQDQ stitched one-pass kernel picked at run time, std fallback; std-shaped stateless API. | any (x86-64 AES-NI/PCLMULQDQ asm, run-time detected + std fallback) | aes192, aesct |
| [`b64ct`](modules/b64ct/README.md) | 2 (S,P) | Constant-time base64 (RFC 4648 standard and URL alphabets, padded and unpadded) for secrets: no secret-indexed table or branch; libsodium's strictness, ignore set, prefix decode, PEM line wrapping. | any | — |
| [`bbs`](modules/bbs/README.md) | 3 (S,P) | BBS selective-disclosure signatures over `bls12_381` (draft-irtf-cfrg-bbs-signatures-12) — sign many messages, later reveal a chosen subset in zero knowledge. | any | bls12_381, entropy, wipealloc |
| [`bech32`](modules/bech32/README.md) | 3 (S,P) | Bitcoin address encodings — bech32 (BIP173) / bech32m (BIP350) codec, segwit address encode/decode, base58check, P2PKH/P2WPKH. | any | ripemd160 |
| [`bfv`](modules/bfv/README.md) | 4 (S,E) | BFV leveled homomorphic encryption (Fan-Vercauteren) over `Z_q[X]/(X^N+1)`, RNS — exact-integer keygen/encrypt/decrypt/multiply/relinearize, plaintext operands, CRT-slot batching with Galois rotations, modulus switching, byte codecs. `params.sec_n8192_logq218` and `params.secure` (SEAL's default chains) claim a security level (cited from the HomomorphicEncryption.org tables, not estimated here); the other sets are correctness-only toys. | any | entropy |
| [`bip32`](modules/bip32/README.md) | 3 (S,P) | BIP-39 mnemonic seed phrases + BIP-32 hierarchical-deterministic keys over secp256k1 — the wallet key-derivation foundation. | any | k256, ripemd160, bech32, unitext |
| [`bip340`](modules/bip340/README.md) | 2 (S,E) | BIP340 Schnorr signatures over secp256k1 (Bitcoin Taproot's signature scheme) — sign, verify, batch verify, x-only keys. | any | k256 |
| [`bitcoinscript`](modules/bitcoinscript/README.md) | 3 (S,P) | Bitcoin Script consensus interpreter — full opcode set, CHECKSIG/CHECKMULTISIG; verifies bare/P2SH/segwit/P2TR key-path scripts. | any | bitcointx, k256, bip340, ripemd160 |
| [`bitcointx`](modules/bitcointx/README.md) | 3 (S,E,P) | Bitcoin transaction (de)serialization + signature hashing — legacy, BIP143 segwit-v0, and BIP341 taproot key-path sighash. | any | bip340 |
| [`blindrsa`](modules/blindrsa/README.md) | 2 (S,E,P) | RSA Blind Signatures (RFC 9474, RSABSSA) over `rsa` — the anonymous-token / Privacy Pass primitive: blind, sign, finalize, verify. | any | rsa |
| [`bls12_381`](modules/bls12_381/README.md) | 3 (S,E,P) | BLS12-381 pairing-friendly curve — field tower/groups, optimal-ate pairing, hash-to-curve, BLS signatures (all six draft ciphersuites, batch verification), EIP-2333 key derivation, G1/G2 MSM, KZG commitments, threshold BLS. | any | entropy, montint, sha2 |
| [`bn254`](modules/bn254/README.md) | 4 (P) | BN254 / alt-bn128 curve — field tower/groups, optimal-ate pairing, EIP-196/197 EVM precompiles, and a Groth16 zkSNARK **verifier**. | any | entropy, montint, sha2 |
| [`bolt3`](modules/bolt3/README.md) | 4 (S) | Lightning BOLT#3 — per-commitment and revocation key derivation, shachain secrets, and commitment / HTLC transaction construction (option_anchors and zero_fee_commitments included). | any | k256, bitcointx, ripemd160 |
| [`bolt8`](modules/bolt8/README.md) | 2 (S,E,P) | Lightning BOLT#8 encrypted transport (`Noise_XK_secp256k1_ChaChaPoly_SHA256`) — handshake plus transport with periodic key rotation. | any | noise, k256 |
| [`btcaddr`](modules/btcaddr/README.md) | 3 (S,P) | Bitcoin address layer -- scriptPubKey <-> address (P2PKH/P2SH/P2WPKH/P2WSH/P2TR/witness v1-16), network detection, WIF keys, P2SH/P2WSH helpers. | any | bech32, ripemd160 |
| [`btcp2p`](modules/btcp2p/README.md) | 4 (S) | Bitcoin P2P wire-message codec — envelope, version/verack handshake, inventory/data messages. Codec only: no chain state or validation. | any | bitcointx |
| [`bulletproofs`](modules/bulletproofs/README.md) | 3 (S,P) | Bulletproofs — zero-knowledge range proofs over Ristretto255, proving a Pedersen-committed value is in range with logarithmic proof size. | any | ct25519 |
| [`chachapoly`](modules/chachapoly/README.md) | 2 (S,E) | SIMD-accelerated ChaCha20-Poly1305 and XChaCha20-Poly1305 AEAD (RFC 8439) — a throughput-specialized, byte-exact duplicate of `std.crypto.aead.chacha_poly` and `std.crypto.stream.chacha`, every variant. | any (SIMD via `@Vector`) | — |
| [`coconut`](modules/coconut/README.md) | 4 (S) | Coconut threshold-issuance anonymous credentials over `bls12_381` — t-of-n issued Pointcheval-Sanders credentials with selective-disclosure showing. | any | bls12_381 |
| [`ct25519`](modules/ct25519/README.md) | 2 (S,E) | Constant-time-on-secrets scalar multiplication for Edwards25519/Ristretto255 (ladder `mul`/`mulRistretto`, fixed-base comb `mulBase`/`mulRistrettoBase`, Straus `mulMulti`/`mulMultiRistretto`) — drops std's secret-dependent `rejectIdentity` branch. Caller must validate points. `X25519` (key generation on the comb, 2.4× std; shared secret on s2n-bignum's verified ladders: x86-64 MULX/ADX, aarch64 scalar+NEON), `verifyEd25519Strict`, `signEd25519` (std's `KeyPair.sign` bytes on the comb), `mulBaseEncode` encoders. | any | entropy |
| [`ctap2`](modules/ctap2/README.md) | 3 (S,P) | CTAP2 (FIDO2) `authenticatorClientPIN` command layer over a caller-supplied transport: GetInfo, PIN retries/set/change/token-with-permissions, both PIN protocols, CTAPHID packet codec. | any | cbor, ctap2pin, unitext |
| [`ctap2pin`](modules/ctap2pin/README.md) | 3 (S,E,P) | CTAP2 `pinUvAuthProtocol` (FIDO2/WebAuthn) — both protocol versions: ECDH-P256 key agreement, encrypt/decrypt, authenticate/verify. | any | p256 |
| [`decaf448`](modules/decaf448/README.md) | 3 (S,P) | decaf448 prime-order group (RFC 9496) over `ed448` — eliminates cofactor-4 pitfalls for threshold signing, VRFs, anonymous credentials. | any | ed448, sha2 |
| [`des`](modules/des/README.md) | 2 (S,E) | DES (FIPS 46-3) and three-key Triple DES EDE (SP 800-67 Rev. 2), constant-time, with ECB and CBC (decryption for reading old OpenSSL DES-EDE3-CBC encrypted keys, encryption for legacy writers); LEGACY | any | — |
| [`doubleratchet`](modules/doubleratchet/README.md) | 4 (S) | Double Ratchet — forward-secret, post-compromise-secure per-message keys for end-to-end encrypted messengers, seeded from any 32-byte shared secret (e.g. X3DH). A building block; no Signal network. | any | chachapoly, entropy, aescbc |
| [`drand`](modules/drand/README.md) | 3 (S,P) | drand randomness-beacon client — chain-info and round codec, BLS-verifies a round signature against the chain public key. Transport-agnostic. | any | bls12_381, tlock |
| [`dtls`](modules/dtls/README.md) | 3 (S,P) | DTLS 1.3 (RFC 9147), PSK mode — key schedule, AEAD record layer, handshake fragmentation/reassembly, anti-replay window. | any | rsa, x509, chachapoly, aesgcm, aesccm, tls13, mlkem, tlsresume, aesct |
| [`ecvrf`](modules/ecvrf/README.md) | 3 (S,P) | ECVRF (RFC 9381 Verifiable Random Function: edwards25519 TAI/ELL2, P-256 TAI/SSWU) — prove/verify a deterministic, unbiasable output under a public key. | any | ct25519, sha2, p256, voprf |
| [`ed448`](modules/ed448/README.md) | 2 (S,E,P) | Ed448 + X448 — the 448-bit "Goldilocks" curve (RFC 8032 + RFC 7748): constant-time X448 DH and Ed448/Ed448ph EdDSA signing. | any | entropy, sha2 |
| [`entropy`](modules/entropy/README.md) | 2 (S,E,P) | Fail-closed entropy source — `fill` draws from the kernel CRNG (vDSO `getrandom` under std's Threaded Io on Linux, else `std.Io.randomSecure`) or aborts the process; no generator, no silent degrade. **Panics on failure.** | any | — |
| [`falcon`](modules/falcon/README.md) | 3 (S) | FN-DSA — Falcon-512 and Falcon-1024 NIST post-quantum lattice signatures: keygen, sign, verify, and key/signature codecs. | any | — |
| [`frost`](modules/frost/README.md) | 4 (S) | FROST threshold Schnorr signatures (RFC 9591), secp256k1 — t-of-n keygen, 2-round signing, aggregate. **Not BIP340-compatible.** | any | k256, sha2 |
| [`fss`](modules/fss/README.md) | 4 (S,E) | Function Secret Sharing — 2-party single-point Distributed Point Function (BGI16), plus multi-point FSS; the primitive under `pir` and private analytics. | any | — |
| [`groth16`](modules/groth16/README.md) | 3 (S,E,P) | Groth16 zk-SNARK **prover** over BN254 — proves from snarkjs `.zkey` + circom `.wtns` (snarkjs accepts the proofs); phase-2 setup, contribution and key verification over a `.ptau`. `setup` is a toy, **insecure** trusted setup for tests. | any | bn254, jsontext |
| [`hashdigest`](modules/hashdigest/README.md) | 2 (S,E) | Streaming digests — one-shot, incremental, and file hashing; SHA-256 convenience plus a multi-algorithm SHA-2/SHA-3/BLAKE2b/BLAKE3 layer. | any | sha2 |
| [`hpke`](modules/hpke/README.md) | 2 (P) | HPKE — Hybrid Public Key Encryption (RFC 9180 + draft-ietf-hpke-pq): DHKEM X25519/P-256/P-384/P-521, ML-KEM and X-Wing/P-256/P-384 hybrids, HKDF and SHAKE/TurboSHAKE KDFs, all four modes, AEAD seal/open + export. | any | p256, chachapoly, entropy, p521, aesgcm, p384, ct25519, mlkem, ed448 |
| [`hqc`](modules/hqc/README.md) | 2 (S,E) | HQC — code-based post-quantum KEM, NIST's structurally-independent backup to lattice-based ML-KEM. Complete keygen, encrypt, decrypt. | any | — |
| [`ibe`](modules/ibe/README.md) | 3 (S,E,P) | Standalone Boneh-Franklin Identity-Based Encryption over `bls12_381` — a self-run PKG extracts per-identity keys. Not post-quantum; key escrow is inherent. | any | bls12_381, entropy |
| [`k256`](modules/k256/README.md) | 3 (S,P) | secp256k1 — Solinas field + GLV verify, bit-exact vs `std.crypto.ecc.Secp256k1`/BIP340. GLV is vartime/public-only, not for secrets. | any (portable limb field; an amd64 asm core exists but is not dispatched) | — |
| [`keycodec`](modules/keycodec/README.md) | 2 (S) | Key encodings: PKCS#8, SEC1, PKCS#1, SPKI and PEM for EC, Ed/X25519/448, RSA, ML-DSA, ML-KEM, SLH-DSA; type-agnostic, constant-time PEM | any | asn1ber, b64ct, aescbc, aes192, des |
| [`lms`](modules/lms/README.md) | 3 (S,E,P) | LMS / HSS (RFC 8554, RFC 9858), SHA-256 / SHA-256/192 / SHAKE256 — **stateful** hash-based signatures (SP 800-208, CNSA 2.0). A leaf signs once; `sign` advances the position first. | any | — |
| [`lninvoice`](modules/lninvoice/README.md) | 3 (S,P) | Lightning BOLT#11 payment requests (decode/verify and encode/sign, with node-pubkey signature recovery) and BOLT#12 offers (decode) plus signed `invoice_request`/`invoice` (parse, verify, build, sign). | any | bech32, k256, lnwire, bip340 |
| [`lnwire`](modules/lnwire/README.md) | 3 (S,P) | Lightning BOLT#1/2/7 wire messages — base frame, BigSize/TLV codec, channel-management (incl. reestablish) and gossip messages, address descriptors and feature bits, over `bolt8`. | any | — |
| [`matrix-backup`](modules/matrix-backup/README.md) | 3 (S,P) | Matrix key backup and recovery: secret storage (m.secret_storage.v1.aes-hmac-sha2, passphrase or recovery key), server-side room key backup (m.megolm_backup.v1.curve25519-aes-sha2) and the room key export file. | any | matrix-json, aescbc, aesct, bech32, entropy |
| [`matrix-crypto`](modules/matrix-crypto/README.md) | 3 (S,P) | End-to-end encryption state machine for a Matrix client (sans-IO): device and one-time keys, device lists and cross-signing identities, Olm sessions, room keys, encrypted messages, verification by emoji or QR code, the backup and export of room keys, and encrypted files, over a caller-supplied transactional store. | any | matrix-json, matrix-sas, matrix-backup, olm, megolm, aesct, aes192, sha2, chachapoly, b64ct, wipealloc, keyedhash |
| [`matrix-sas`](modules/matrix-sas/README.md) | 3 (S,P) | Matrix device verification: the m.sas.v1 calculations (ephemeral X25519, commitment, emoji and decimal short strings, key MACs) and the verification QR code payload. | any | matrix-json, entropy |
| [`megolm`](modules/megolm/README.md) | 3 (S,E,P) | Megolm — Matrix's group-messaging ratchet: a one-way HMAC hash ratchet (fast-forward only, never rewinds) plus Ed25519-signed message frames. | any | aescbc, entropy, chachapoly, b64ct, ct25519 |
| [`minisign`](modules/minisign/README.md) | 2 (S,E,P) | minisign file format (jedisct1/minisign) — Ed25519 sign/verify for signed files/releases, including scrypt-encrypted secret keys. | any | entropy, b64ct, wipealloc, slhdsa |
| [`mlkem`](modules/mlkem/README.md) | 1 | ML-KEM-512/768/1024 (FIPS 203) with a vectorised NTT and 4-way Keccak; std's `ml_kem.nist` API shape, fail-closed randomness, FIPS 203 §7 key checks. | any (16-lane vectors; AVX2 on amd64) | entropy |
| [`mls`](modules/mls/README.md) | 4 (S) | MLS — Messaging Layer Security (RFC 9420): cipher-suite/codec foundation plus TreeKEM (ratchet tree), for scalable group messaging. | any | hpke, aesgcm, p256, p384, p521, ed448, ct25519 |
| [`montint`](modules/montint/README.md) | 2 (S,P) | Constant-time Montgomery modular arithmetic over arbitrary odd moduli — faster native-Zig alternative to `std.crypto.ff`, x86-64 asm + portable fallback. | x86-64 asm + portable fallback | — |
| [`musig2`](modules/musig2/README.md) | 3 (S,P) | MuSig2 multi-signature (BIP327) producing BIP340 signatures — rogue-key-safe key aggregation, 2-round nonces, partial sign/verify. | any | bip340, k256 |
| [`noise`](modules/noise/README.md) | 3 (S,P) | Generic Noise Protocol Framework (spec rev 34) — all 38 one-way/fundamental/deferred patterns, PSK modifiers, Noise HFS hybrid (ML-KEM) handshakes, protocol-name parsing, checked init, pluggable DH/AEAD/hash suite; cacophony and libp2p PQ vectors byte-exact. | any | chachapoly, aesgcm, mlkem |
| [`ocsp`](modules/ocsp/README.md) | 3 (S,E,P) | RFC 6960 OCSP — build an OCSP request and cryptographically verify an OCSP response, for TLS OCSP-stapling. | any | x509, rsa, p256, p384, p521, datefmt |
| [`ocspcache`](modules/ocspcache/README.md) | 3 (S,E,P) | OCSP-stapling fetch + cache over `ocsp` — AIA responder discovery, verify-before-cache, refresh-ahead expiry, soft-fail on outage. | any | ocsp, http, x509 |
| [`olm`](modules/olm/README.md) | 3 (S,P) | Olm — Matrix's 1:1 end-to-end encryption (m.olm.v1.curve25519-aes-sha2), vodozemac-compatible: accounts with one-time and fallback keys, 3DH sessions on the doubleratchet engine, strict wire codecs; with megolm it covers Matrix's E2E layer. | any | doubleratchet, aescbc, b64ct, entropy, ct25519, chachapoly |
| [`omemo`](modules/omemo/README.md) | 3 (S,P) | OMEMO 2 — XMPP end-to-end encryption (XEP-0384, urn:xmpp:omemo:2), python-omemo/twomemo-compatible: devices with Ed25519 identity and prekey bundles, X3DH + Double Ratchet sessions, key exchange and payload layers, strict protobuf codecs, XML + base64 codecs of the device list / bundle / `<encrypted>` and XEP-0420 SCE envelopes. PEP and trust are the caller's. | any | x3dh, doubleratchet, aescbc, ct25519, entropy, xml, b64ct |
| [`opaque`](modules/opaque/README.md) | 2 (S,E,P) | OPAQUE — an asymmetric PAKE (RFC 9807), ristretto255-SHA-512 or P256-SHA256 + 3DH — registration and login/AKE. Server compromise reveals no password. | any | voprf, ct25519 |
| [`oscore`](modules/oscore/README.md) | 3 (S,P) | OSCORE (RFC 8613) — end-to-end object security for CoAP: HKDF context derivation, AES-CCM AEAD, anti-replay sliding window. | any | aesccm |
| [`otp`](modules/otp/README.md) | 3 (S,P) | HOTP + TOTP one-time passwords (RFC 4226 / RFC 6238) — the 2FA-authenticator primitive; caller supplies the counter/time (no wall clock); `otpauth://` provisioning-URI parse/format (base32 secrets). | any | base32 |
| [`p256`](modules/p256/README.md) | 2 (S,E) | asm-accelerated NIST P-256 — Solinas field, constant-time comb sign, vartime wNAF verify; bit-exact vs `std.crypto.ecc.P256` and RFC 6979. | amd64 asm + s2n-bignum (variable-base mul, BMI2/ADX), aarch64 s2n-bignum (variable-base mul) + portable fallback | sha2 |
| [`p384`](modules/p384/README.md) | 2 (S,E) | NIST P-384 (secp384r1): Montgomery field, constant-time ECDH and ECDSA-P384 (RFC 6979) with std `P384`/`Ecdsa`-shaped API, faster than std; CAVP + Wycheproof + OpenSSL anchored. | amd64 asm (ADX/BMI2) + portable fallback | entropy |
| [`p521`](modules/p521/README.md) | 2 (S,E) | NIST P-521 (secp521r1): Mersenne field, constant-time ECDH and ECDSA-P521 (RFC 6979) with std `P384`/`Ecdsa`-shaped API; CAVP + Wycheproof + OpenSSL anchored. | amd64 asm + portable fallback | entropy |
| [`paillier`](modules/paillier/README.md) | 3 (S,P) | Paillier additively-homomorphic public-key encryption (EUROCRYPT 1999) — 2048-bit keygen, encrypt/decrypt, homomorphic add; const-time decrypt path. | any | montint |
| [`pir`](modules/pir/README.md) | 4 (E) | Two-server Private Information Retrieval over `fss`'s DPF — fetch a record without either server learning the index. **Two colluding servers recover it immediately.** | any | fss |
| [`poseidon`](modules/poseidon/README.md) | 3 (P) | Poseidon — the ZK-friendly hash over prime fields (HADES permutation), for BN254 and BLS12-381; cheap Merkle/commitment hashing inside circuits. | any | bn254, bls12_381 |
| [`psbt`](modules/psbt/README.md) | 3 (S,P) | BIP174 Partially Signed Bitcoin Transaction (PSBT) v0 and BIP370 v2 — binary (de)serialization plus the Combiner (merge) role, over `bitcointx`. | any | bitcointx, bitcoinscript, ripemd160, bip340 |
| [`quic-crypto`](modules/quic-crypto/README.md) | 2 (S,E,P) | RFC 9001 (TLS for QUIC) crypto seam — secret derivation, AEAD packet protection, header protection, key update, Retry integrity tag, QUIC v1 + v2 (RFC 9369); engine-agnostic. | any | chachapoly, aesgcm, aesct, sha2 |
| [`rescue`](modules/rescue/README.md) | 3 (S,P) | Rescue-Prime Optimized (RPO) — arithmetization-oriented hash over the Goldilocks field, the alternative to `poseidon` for STARK circuits. | any | — |
| [`ripemd160`](modules/ripemd160/README.md) | 2 (S,E,P) | RIPEMD-160 (ISO/IEC 10118-3) streaming hash, plus `hash160` (`RIPEMD160(SHA256(x))`), the Bitcoin pubkey-hash primitive. | any | — |
| [`rsa`](modules/rsa/README.md) | 2 (S,E,P) | Pure-Zig RSA (PKCS#1 v2.2, RFC 8017) — keygen, PKCS1-v1.5/PSS sign+verify, OAEP/PKCS1 encrypt+decrypt, DER/PEM/OpenSSH key parsing. | any | asn1ber, montint, aescbc, aes192, b64ct, keycodec, aesct |
| [`sasl`](modules/sasl/README.md) | 2 (S) | SASL mechanisms, client and server, raw messages and no I/O: SCRAM-SHA-1/-256/-512 and -PLUS (RFC 5802/7677; tls-server-end-point, tls-exporter, tls-unique), RFC 5803 stored credentials, SASLprep (RFC 4013 and PostgreSQL's), PLAIN, LOGIN, EXTERNAL, ANONYMOUS, OAUTHBEARER (RFC 7628) and XOAUTH2. | any | x509, unitext, b64ct, wipealloc |
| [`sealedbox`](modules/sealedbox/README.md) | 2 (S,E) | NaCl `crypto_box_seal` — anonymous-sender X25519 public-key encryption, plus base64/hex key serialization. | any | ct25519, b64ct, chachapoly |
| [`sha2`](modules/sha2/README.md) | 2 (S,P) | SHA-224/256/384/512 and SHA-512/224, /256 (FIPS 180-4) — drop-in for std.crypto.hash.sha2 (also under std's Hmac/Hkdf); on x86-64 without SHA-NI, CRYPTOGAMS' AVX2 assembly chosen at run time (0.40–0.99× OpenSSL, 1.4–1.6× std), std's own SHA-NI/ARMv8 path where the target has it. | any (CRYPTOGAMS AVX2 on x86-64 ELF, run-time CPUID; Zig AVX2 SIMD schedule elsewhere on x86-64; portable scalar fallback) | — |
| [`slhdsa`](modules/slhdsa/README.md) | 2 (S,E) | SLH-DSA (FIPS 205, standardized SPHINCS+) — post-quantum stateless hash-based signatures, all twelve parameter sets, NIST-KAT-verified. | any | — |
| [`spake2plus`](modules/spake2plus/README.md) | 3 (S,P) | SPAKE2+ — an augmented PAKE (RFC 9383), P-256/SHA-256 (the Matter/Thread commissioning PAKE); resists server-compromise. | any | p256 |
| [`sphinx`](modules/sphinx/README.md) | 4 (S) | Lightning BOLT#4 Sphinx onion routing — forward ECDH blinding chain, layered packet construction, constant-time layer peeling. | any | k256 |
| [`taproot`](modules/taproot/README.md) | 3 (S,P) | BIP341 Taproot output construction — key tweaking (`tweakPublicKey`/`tweakSecretKey`) and script trees (Merkle root, per-leaf control blocks) built over `bip340`. | any | bip340, k256, bitcointx |
| [`tenantkex`](modules/tenantkex/README.md) | 3 (S,P) | Per-tenant key exchange — a Noise_IK handshake (via `noise`) between provider edges, deriving directional channel keys for `aeadframe`. | any | noise |
| [`tfhe`](modules/tfhe/README.md) | 3 (S,P) | TFHE gate bootstrapping — unbounded-depth FHE on encrypted bits: binary gates, programmable bootstrap, tfhe-rs's boolean parameter sets and key/ciphertext layouts (interoperates with tfhe-rs 1.8.1 both ways). | any | entropy |
| [`threshold_ecdsa`](modules/threshold_ecdsa/README.md) | 3 (S,E,P) | CGGMP24 threshold ECDSA over secp256k1 (t-of-n), byte-exact against the Rust crate cggmp24 0.7.0 — dealer-free keygen, aux info, presigning and one-round online signing, HD derivation, share refresh and resharing. **Audit warranted before production use.** | any | jsontext, k256, montint |
| [`timelock_envelope`](modules/timelock_envelope/README.md) | 3 (S,E,P) | Hybrid sealed envelope — unlocks only once both a drand timelock round publishes AND the recipient holds the PQ-KEM secret; AEAD-sealed content. | any | tlock, hqc, chachapoly, entropy |
| [`tlock`](modules/tlock/README.md) | 3 (S,P) | drand-style timelock encryption (Boneh-Franklin IBE over `bls12_381`) — encrypt to a future drand round; decryptable once it publishes. Not post-quantum. | any | bls12_381, entropy, chachapoly |
| [`tls13`](modules/tls13/README.md) | 2 (S,P) | TLS 1.3 handshake building blocks shared by the TLS-family engines: the RFC 8446 §7.1 key schedule for TLS 1.3 and DTLS 1.3 labels (resumption, exporter and KeyUpdate steps included), CertificateVerify sign/verify (ECDSA P-256/P-384/P-521, Ed25519, RSA-PSS, ML-DSA), the (EC)DHE key exchange (x25519, secp256r1, secp384r1, secp521r1, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, ML-KEM-512/768/1024, ffdhe2048..ffdhe8192) and a SHA-256/SHA-384 transcript hash | any (pure computation) | x509, rsa, ct25519, p256, p384, p521, mlkem, montint |
| [`tlsclient`](modules/tlsclient/README.md) | 1 | std's TLS 1.3/1.2 client with the server chain verified by RFC 5280 (x509.verifyChain) — closes ziglang/zig #35877 — grown to Go crypto/tls client parity: Go's defaults (2 key shares + HelloRetryRequest, OCSP/SCT, EMS), client certificates incl. RSA and TLS 1.2, session view + verification hook, exporter, TLS 1.3 and TLS 1.2 (RFC 5077) resumption; post-quantum: ML-KEM hybrid key exchange by default (+ ML-KEM-1024), ML-DSA server and client certificates, ML-DSA trust anchors; `QuicClient`: the TLS 1.3 handshake for QUIC (RFC 9001), without records or I/O, with resumption, 0-RTT and ECH. | any | x509, p256, p384, p521, rsa, tlsresume, ct25519, mlkem, aesgcm, hpke, keycodec, tls13, sha2 |
| [`tlsresume`](modules/tlsresume/README.md) | 1 | Server-side TLS 1.3 session-ticket resumption (RFC 8446) — ticket seal/open, PSK binder derivation, 0-RTT early-data key schedule. | any | aesgcm |
| [`tlsserver`](modules/tlsserver/README.md) | 1 | TLS 1.3 server (RFC 8446), sans-I/O core with a blocking wrapper, at rustls's server scope: hybrid and classical key exchange, HelloRetryRequest, stateless and stateful tickets, 0-RTT with a replay guard, client certificates and RFC 7250 raw public keys, OCSP/SCT stapling, certificate compression, exporter, kTLS secret hand-over and a QUIC mode (RFC 9001) | any (pure computation; the planned blocking wrapper uses std.Io) | tls13, aesgcm, chachapoly, netaddr, x509, rsa, keycodec, tlsresume, p256, p384, p521, hpke, sha2 |
| [`vdf`](modules/vdf/README.md) | 4 (S,E) | Wesolowski Verifiable Delay Function over an RSA hidden-order group — sequential-squaring delay with prove/verify. A caller-supplied modulus needs a trusted setup. | any | montint |
| [`voprf`](modules/voprf/README.md) | 2 (S,E,P) | (V)OPRF — Oblivious Pseudorandom Functions (RFC 9497), all five ciphersuites (ristretto255, decaf448, P-256, P-384, P-521): OPRF, verifiable, and partially-oblivious modes with batched DLEQ proofs. | any | ct25519, decaf448, p256, p384, p521, sha2 |
| [`webauthn`](modules/webauthn/README.md) | 3 (S,P) | WebAuthn / FIDO2 Relying-Party **verifier** (W3C Level 3) — assertion + registration ceremony checks, plus attestation verification. Verification only. | any | jsontext, cbor, rsa, p256, p384, p521, x509 |
| [`wipealloc`](modules/wipealloc/README.md) | 3 (S,P) | Allocator adapter that zeroes every block before it is freed and refuses resize/remap, so a growing secret-holding buffer never leaves an unwiped copy in the child allocator. | WipingAllocator any; SecureAllocator Linux only | — |
| [`x3dh`](modules/x3dh/README.md) | 4 (S) | X3DH and PQXDH — the asynchronous initial key agreement of end-to-end encrypted messengers (prekey bundles, forward secrecy, ML-KEM-1024 post-quantum variant), signed with XEdDSA. A building block; no Signal network. | any | xeddsa, chachapoly, entropy, ct25519 |
| [`x509`](modules/x509/README.md) | 1 | X.509 certificate-chain / path validation (RFC 5280 §6) — trust-store chain building, extension, name, and signature checks, including post-quantum ML-DSA (RFC 9881) and SLH-DSA (RFC 9882) certificates, plus CRL revocation checking (RFC 5280 §6.3). | any | rsa, slhdsa, p521, p256, p384, ct25519, netaddr, keyedhash |
| [`xeddsa`](modules/xeddsa/README.md) | 4 (S) | XEdDSA — signatures made with an X25519 (Montgomery) identity key, the signature scheme X3DH uses to sign prekeys: the signal.org spec variant and the deployed-libsignal variant, chosen explicitly. A building block; no Signal network. | any | ct25519 |
| [`xmss`](modules/xmss/README.md) | 4 (S) | XMSS (RFC 8391, NIST SP 800-208), single-tree, every SHA-2 / SHAKE set — **stateful** hash-based signatures. Index reuse breaks the scheme; `sign` advances the index first. | any | — |

**Also worth reaching for from `crypto`** — these are filed under another library (in brackets), and appear here because a consumer working in `crypto` has a use for them:

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`aescbc`](modules/aescbc/README.md) *(web)* | 2 (S,E) | AES-CBC (NIST SP800-38A): one-shot, incremental, streaming with six paddings, ciphertext stealing CS1-3; zero-alloc; padding-oracle caveat — consumers own authenticate-before-unpad | any | aesct |
| [`asn1ber`](modules/asn1ber/README.md) *(format)* | 3 (S,E) | X.690 BER/DER tag-length-value headers: a reader with a strictness policy (DER, definite-length BER, full BER with high tags and bounded indefinite lengths) and a minimal-form header writer; no allocation, no panic on any input | any | — |
| [`http`](modules/http/README.md) *(web)* | 2 (A) | HTTP/1.1 client **and** server, hardened for direct exposure (slowloris caps, gzip, multipart, Range, negotiation); also speaks HTTP/2 (h2c/h2 client+server). Not `std.http`. | any | netaddr, datefmt, tlsclient, crc32, b64ct, proxyproto, tlsserver, deadline |
| [`matrix-json`](modules/matrix-json/README.md) *(format)* | 3 (S,P) | Matrix JSON layer: canonical JSON (exact integers, duplicate keys refused), signed JSON (sign, add, strict verify) and the identifier grammar (user, room, event, alias, server name, mxc, key IDs), and matrix: URIs / matrix.to links. | any | jsontext, ct25519, netaddr |

### Serialization / formats

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`asn1ber`](modules/asn1ber/README.md) | 3 (S,E) | X.690 BER/DER tag-length-value headers: a reader with a strictness policy (DER, definite-length BER, full BER with high tags and bounded indefinite lengths) and a minimal-form header writer; no allocation, no panic on any input | any | — |
| [`base32`](modules/base32/README.md) | 3 (S,P) | Base32 codec (RFC 4648 §6 + base32hex §7) — strict by default (canonical trailing bits, exact padding), opt-in lenient decode (optional padding, lowercase, whitespace); the encoding of TOTP secrets. | any | — |
| [`blobmsg`](modules/blobmsg/README.md) | 2 (S,E,P) | OpenWRT ubus client + blob/blobmsg wire codec. | **linux** (codec itself: any) | — |
| [`bzip2`](modules/bzip2/README.md) | 2 (S,P) | bzip2 (.bz2 and ZIP method 12): byte-exact libbzip2 1.0.8 compressor (levels 1-9) and a streaming CRC-checked decompressor with a bomb cap | any | — |
| [`cbor`](modules/cbor/README.md) | 3 (S,P) | CBOR (RFC 8949) codec — all 8 major types, deterministic encoding and strict decoding, sequences, diagnostic notation, streaming reader/writer, typed struct mapping; untrusted-input hardened; plus a minimal COSE (RFC 9052) layer. | any | jsontext |
| [`chartscale`](modules/chartscale/README.md) | 3 (S) | The arithmetic of chart axes on exact decimals: round ticks and nice ends (D3's rule), band places of categories, a logarithmic axis, steps and periods of a date or time axis, stacking with negatives, percent shares that add up to 100. | any | decimal, datefmt |
| [`collate`](modules/collate/README.md) | 3 (S,P) | Language-sensitive string order: the Unicode Collation Algorithm over the CLDR root collation with the CLDR tailorings ICU 76 applies, for 97 locales (cs, sk, pl, ru, el, he, ar, hi, my, th, da, fr-CA …); compare, sort keys, strength primary…identical, alternate shifted with max variable, numbers by value, script reordering (the locale's or the caller's), case first, case level, backwards accents, collation variants (phonebook, traditional …); CLDR 46 = ICU 76 | any | unitext, localeid |
| [`cookies`](modules/cookies/README.md) | 1 | HTTP cookies (RFC 6265) — request `Cookie` parser plus `Set-Cookie` builder (Secure/HttpOnly/SameSite), injection-guarded; signed/encrypted values (cookie-rs format), client jar. | any | http, aesgcm, datefmt, unitext |
| [`crc32`](modules/crc32/README.md) | 2 (S,E) | CRC-32 (IEEE: gzip/zlib/PNG) — x86-64 PCLMULQDQ folding and ARMv8 CRC instructions picked at run time, slicing-by-8 fallback; drop-in for std.hash.Crc32, streaming, extend, combine. | any (x86-64 PCLMULQDQ / arm64 CRC asm + portable fallback) | — |
| [`crc32c`](modules/crc32c/README.md) | 2 (S,E) | CRC-32C (Castagnoli) — SSE4.2 and ARMv8 CRC instructions picked at run time (three interleaved streams, plus PCLMULQDQ folding on long x86-64 inputs), slicing-by-8 fallback; streaming, extend, combine. | any (x86-64 SSE4.2 / arm64 CRC asm + portable fallback) | — |
| [`crc64`](modules/crc64/README.md) | 3 (P) | CRC-64/XZ (ECMA-182, the .xz check) -- x86-64 PCLMULQDQ folding picked at run time, slicing-by-8 fallback; drop-in for std.hash.crc CRC-64/XZ, streaming, extend. | any (x86-64 PCLMULQDQ asm + portable fallback) | — |
| [`csvsafe`](modules/csvsafe/README.md) | 3 (S,E,P) | CSV formula-injection guard: OWASP's `=`/`+`/`-`/`@`/tab/CR cell leads, plus LF, `|` and `%`. | any | csvstream |
| [`csvstream`](modules/csvstream/README.md) | 2 (S,E,P) | Streaming RFC 4180 CSV reader that preserves byte offsets, with bounded memory regardless of file size. | any | keyedhash |
| [`datefmt`](modules/datefmt/README.md) | 1 | Civil calendar, token-based date/time parse/format, CLDR locale date formats, RFC 3339/5322/HTTP dates, Go-style durations and calendar arithmetic, correct before 1970. | any | unitext, localeid |
| [`encoding`](modules/encoding/README.md) | 2 (S,E,P) | Text decoding to and from UTF-8: every WHATWG single-byte code page plus DOS CP437/850/852 and custom pages, the CJK encodings (`encoding.cjk`: Shift_JIS, EUC-JP, ISO-2022-JP, EUC-KR, gb18030, GBK, Big5), UTF-8, UTF-16 and UTF-32 with BOM sniffing, streaming decoder and encoder, caller-buffer API, unmappable modes, fatal mode (WHATWG semantics). | any | — |
| [`fontsubset`](modules/fontsubset/README.md) | 3 (S) | OpenType font reader and subsetter for embedding fonts in documents, TrueType (glyf) and CFF outlines: cmap (formats 4 and 12), advance widths, vertical metrics, PostScript name, embedding permission, TTC faces, and a subset of the glyphs used, renumbered in their order of use, with the components of composite glyphs, hinting kept or dropped; CFF subsets CID-keyed with their subroutines pruned and renumbered; optionally a cmap of the characters kept, for web fonts, packed as WOFF2 (Brotli, glyf/loca transform) or WOFF; typst's subsetter as the model, fontTools as the oracle | any | brotli, keyedhash |
| [`framing`](modules/framing/README.md) | 2 (S) | Length-prefixed stream framing (`writeFrame`/`readFrame`) plus a generic JSON tagged-union envelope codec. | any | jsontext |
| [`ini`](modules/ini/README.md) | 2 (S,E,P) | INI reader and layout-preserving writer — sections, key = value, comments, typed getters, [DEFAULT] and interpolation; Python configparser and Desktop Entry (GKeyFile) dialects. | any | keyedhash |
| [`inputmask`](modules/inputmask/README.md) | 3 (E) | Pattern input masks in Microsoft Access InputMask syntax ((000) 000-0000, >L0L 0L0, quoted and escaped literals, the stored-literals and placeholder sections) and the overtype editing state of a one-line field: typing per position with literals skipped, Backspace/Delete, required vs optional positions, the stored value with or without literals and read back; Access InputMask as the model | any | unitext |
| [`jinja`](modules/jinja/README.md) | 3 (S,P) | Jinja2-compatible template engine — expressions, control flow, template inheritance/macros/imports, over a symlink-contained loader. | any | unitext, jsontext, keyedhash |
| [`json5`](modules/json5/README.md) | 1 | Single-pass JSON5→JSON preprocessor (comments, unquoted keys, trailing commas, single-quoted strings, JSON5 numbers, line continuations). | any | jsontext |
| [`jsontext`](modules/jsontext/README.md) | 2 (S,E,P) | JSON text helpers: string-literal writer (RFC 8259 §7; U+FFFD / byte-escape / reject for ill-formed UTF-8, ASCII-only and HTML-safe options) and a string-aware nesting-depth and object-member prescan | any | — |
| [`labelsheet`](modules/labelsheet/README.md) | 3 (S) | Label sheets: the measures of a sheet with a validity check, the page and position of the n-th label from any start position, across or down, with a printer offset, and a list of common A4 and US Letter sheets. | any | — |
| [`linkheader`](modules/linkheader/README.md) | 3 (S,E,P) | Web Linking (RFC 8288) `Link` header build + parse: every param (anchor/media/title*/extensions), RFC 8187 ext-values, unquote, RFC 3986 target resolution, `pagination` + `find(rel)`; zero-alloc, injection-safe builder. | any | — |
| [`localeid`](modules/localeid/README.md) | 3 (S,P) | Locale names: BCP 47 and POSIX (`cs_CZ.UTF-8@euro`) to one canonical tag, and the CLDR 49 fallback chain (shorter names, parentLocales main and collations) a module walks against its own table; no allocation. | any | — |
| [`lz4`](modules/lz4/README.md) | 3 (S) | LZ4 block and frame (.lz4) codec: fast greedy compressor with acceleration, bounded decompressor for frames (checksums, linked blocks, skippable, legacy) and raw blocks | any | — |
| [`lzma`](modules/lzma/README.md) | 2 (S,P) | LZMA1, LZMA2 and the .xz / .lzma containers: streaming decoder with a dictionary cap, and a liblzma-compatible encoder | any | crc64 |
| [`matrix-json`](modules/matrix-json/README.md) | 3 (S,P) | Matrix JSON layer: canonical JSON (exact integers, duplicate keys refused), signed JSON (sign, add, strict verify) and the identifier grammar (user, room, event, alias, server name, mxc, key IDs), and matrix: URIs / matrix.to links. | any | jsontext, ct25519, netaddr |
| [`numparse`](modules/numparse/README.md) | 1 | Locale-aware grouped-number parsing (thousands/decimal separators) into an exact `decimal.Decimal`, and formatting back. | any | decimal, localeid |
| [`pdfwrite`](modules/pdfwrite/README.md) | 3 (S,E,P) | PDF 1.7 writer: pages of text in embedded, subset TrueType and CFF fonts (Identity-H with ToUnicode, so any script can be searched and copied), lines, rectangles, Bezier paths (ellipses, arcs, rounded rectangles), rotated text, axial, radial and sweep gradients, clipping, stroke caps and joins, opacity and blend modes, tiling patterns, RGB/grey/alpha images, PNG (interlaced and animated too) and JPEG files, links to addresses, pages and named destinations, nested bookmarks, page labels, document information, PDF/A-2 and -3 (levels B, U, A; attached files under -3), annotations (links, text notes, free-text boxes, highlight, underline, strike-out, line, square, circle; each with an appearance), opt-in tagged PDF (structure tree, marked content, artifacts; PDF/UA-1 claim); streams to a std.Io.Writer, deterministic; typst's pdf-writer/krilla as the model | any | fontsubset |
| [`plural`](modules/plural/README.md) | 3 (S,P) | CLDR plural rules: the cardinal (1 day, 2 days) and ordinal (1st, 2nd) category of a number in 225 languages, decimals and compact exponents included, and the category of a range (1–2 days); table-driven, no allocation. | any | localeid |
| [`protobuf`](modules/protobuf/README.md) | 3 (S,E,P) | Protocol Buffers (proto3) codec: wire format, canonical JSON mapping and text format — schema derived at comptime from Zig structs (oneof, map, well-known types incl. Any/Struct), no `.proto` compiler; untrusted-input hardened. | any | — |
| [`qr`](modules/qr/README.md) | 3 (S,E,P) | QR Code encoder and decoder (ISO/IEC 18004 model 2) — versions 1–40, levels L/M/Q/H, numeric/alphanumeric/byte modes, Reed-Solomon error correction, structured append; SVG and terminal renderers, allocation-free. | any | — |
| [`qrscan`](modules/qrscan/README.md) | 4 (S) | Locate a QR symbol in a grayscale image (luma + stride, camera or canvas) at any rotation and moderate tilt, and sample it into a `qr.Matrix`; block-adaptive binarisation, connected-component finder location, allocation-free. | any | qr |
| [`regex`](modules/regex/README.md) | 2 (P) | RE2-syntax regular expressions at parity with Go regexp — linear time, comptime compile, alloc-free match | any | unitext |
| [`safelink`](modules/safelink/README.md) | 3 (S,E) | The URL a program may open for a web address, an e-mail address or a phone number kept as text: http, https, mailto and tel only, rewritten from what was understood (IDNA host, no user name, no header fields, no control characters), or nothing | any | unitext |
| [`spayd`](modules/spayd/README.md) | 3 (S,E) | SPAYD (Short Payment Descriptor, the Czech/Slovak "QR Platba" text): write with every field checked (IBAN mod 97, symbols, lengths, amount), parse with percent-decoding and checksum, custom X- keys, the QR invoice (SID in X-INV), and Czech/Slovak domestic account numbers (mod 11) to IBAN | any | — |
| [`tabfile`](modules/tabfile/README.md) | 3 (S,E,P) | A CSV or XLSX file read as rows of typed cells: a private UTF-8 copy of a text in UTF-8, UTF-16, UTF-32 or a listed code page, delimiter and header recognised, hidden and totals rows marked, bounded memory | any | csvstream, xlsx, encoding, unitext |
| [`tar`](modules/tar/README.md) | 2 (S,P) | ustar/GNU tar reader+writer (preserves uid/gid/mtime) + gzip. | any (packer: linux) | — |
| [`tz`](modules/tz/README.md) | 2 (S,E,P) | IANA time-zone offset lookup — zone name → UTC offset/DST/abbreviation at a given instant (598 zones + POSIX-TZ footer). | any | datefmt |
| [`unitext`](modules/unitext/README.md) | 3 (S) | Unicode text algorithms on UTF-8: full case mapping (lower/upper/title/capitalize/swapcase/casefold), NFC/NFD/NFKC/NFKD normalization, unaccent, Python-str classification, IDNA, stringprep/SASLprep; Unicode 18.0.0 | any | — |
| [`xlsx`](modules/xlsx/README.md) | 3 (S) | XLSX workbooks written and read row by row in bounded memory: typed cells, shared styles, dates, formulas with a cached value, links, several sheets; writes column widths, frozen panes, autofilter and outline levels with reproducible bytes; reads files of any origin, hostile ones within limits | any | zipstream, xml, datefmt, csvsafe, unitext |
| [`yaml`](modules/yaml/README.md) | 3 (S,P) | YAML 1.2 reader and emitter (not 1.1) — scanner → parser → composer over the core schema (no `yes`/`no` booleans), typed struct mapping, opt-in `<<` merge keys; cyclic aliases rejected. | any | keyedhash |
| [`zipstream`](modules/zipstream/README.md) | 2 (S,P) | Streaming ZIP archive reader — walks the central directory once, streams decompressed member bytes on demand. | any | zstd, bzip2, lzma, aes192, encoding, crc32, datefmt, aesct |
| [`zstd`](modules/zstd/README.md) | 2 (S,P) | Zstandard (RFC 8878) compressor, levels 1-22 and negative levels — byte-identical to libzstd 1.6.0 `ZSTD_compress2` and `ZSTD_compressStream2`, with libzstd's advanced parameters (magicless frames, explicit window/strategy, splitters, block size, long-distance matching as `--long`, targetCBlockSize superblocks), the sequence-level API (compressSequences, generateSequences, a block-level sequence producer) and reusable contexts in one workspace of exactly estimated size, caller-provided if wanted — and a decoder ported from libzstd's, one-shot and streaming (`ZSTD_decompressStream`, a `std.Io.Reader`), checksums, concatenated and skippable frames, frame queries | any | — |

**Also worth reaching for from `format`** — these are filed under another library (in brackets), and appear here because a consumer working in `format` has a use for them:

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`decimal`](modules/decimal/README.md) *(storage)* | 2 (S,E,P) | Exact i128 fixed-point decimal for money math with IEEE/GDA rounding modes and rescale — float-free arithmetic, f64 only at an explicit fromFloat/toFloat boundary. | any | — |
| [`http`](modules/http/README.md) *(web)* | 2 (A) | HTTP/1.1 client **and** server, hardened for direct exposure (slowloris caps, gzip, multipart, Range, negotiation); also speaks HTTP/2 (h2c/h2 client+server). Not `std.http`. | any | netaddr, datefmt, tlsclient, crc32, b64ct, proxyproto, tlsserver, deadline |
| [`keyedhash`](modules/keyedhash/README.md) *(storage)* | 3? (A,P) | Keyed-hash contexts for `HashMap`/`ArrayHashMap` whose keys come from outside: SipHash-1-3, or `ahash`'s AES rounds for a table on a hot path — no seed-independent collisions, unlike a seeded Wyhash | any | — |
| [`qpack`](modules/qpack/README.md) *(web)* | 2 (S,P) | QPACK field compression for HTTP/3 (RFC 9204): encoder and decoder, dynamic table, blocked streams, sans-I/O | any | — |

### Host / OS / agent — process, sandboxing, IPC, and the agent-side glue

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`argsafe`](modules/argsafe/README.md) | 2 (S) | Allowlist validators + a typed argv builder — neutralizes argument/flag injection into an exec `argv`. | any | — |
| [`benchkit`](modules/benchkit/README.md) | 3 (S,E) | Bench-only comparison driver — alternating rounds of ours / reference / fastest alternative in one run, user-mode cycle ratios with a wall-time fallback, foreign programs built and run capped and timed out; wired into tools/bench.zig only, absent from consumer imports | any (cycle counter: linux) | — |
| [`clock`](modules/clock/README.md) | 2 (S,E,P) | Monotonic, coarse-monotonic and wall-clock reads without an `std.Io` (vDSO `clock_gettime` / QueryPerformanceCounter), plus injectable `Clock`/`WallClock` values and manual clocks for tests | Linux (clock_gettime), Windows (QPC, RtlGetSystemTimePrecise) | — |
| [`diagnostics`](modules/diagnostics/README.md) | 1 | LSP-style structured validation-finding collector — severity, dot-path, position, code, suggestion. | any | — |
| [`diskfree`](modules/diskfree/README.md) | 2 (S,E,P) | `statfs`/`statfs64` disk-space query (total/free/available, inodes, block size) + `/proc/self/mounts`+`mountinfo` parsers — what's mounted and how full, no `df`/`mount` subprocess | **linux** | — |
| [`diskusage`](modules/diskusage/README.md) | 3 (S,E,P) | `du`-style tree walk over a raw `statx`/`fstatat` metadata wrapper — apparent size and real allocation in one pass, hard links counted once, one-filesystem boundary | **linux** | — |
| [`fastmem`](modules/fastmem/README.md) | 2 (S,P) | Vectorised memset and memcpy (32-byte vectors, overlapping head/tail; rep stosq past L2 / rep movsb from 16 KiB on x86-64) that an executable without libc can export to replace compiler_rt's for every caller, std included; opt-in. | any (portable @Vector code, plus rep-stosq / rep-movsb paths for large lengths on x86-64; the export refuses libc-linked builds) | — |
| [`ipcbus`](modules/ipcbus/README.md) | 4 (S) | Same-host unix-socket control plane — a request/reply server plus a capped in-memory scratch key→bytes bus. | **linux** | framing |
| [`mcp`](modules/mcp/README.md) | 1 | Model Context Protocol server (JSON-RPC 2.0) — tools, resources, prompts, plus server→client sampling and elicitation requests. | any | jsontext, yaml |
| [`mcp-http`](modules/mcp-http/README.md) | 2 (S,P) | MCP Streamable HTTP transport (2026-07-28 stateless + 2025-06-18 sessions) — `POST /mcp` with JSON or live SSE, header/body validation, Origin (DNS-rebind) guard. | any | router, http, mcp, clock, aaa-gate, netaddr |
| [`pollworker`](modules/pollworker/README.md) | 3 (S,E,P) | Single-owner `poll(2)` loop plus a lock-free fork/exec job table, for offloading blocking work off the loop thread. | **linux** | stopsignal |
| [`procrun`](modules/procrun/README.md) | 2 (S,E,P) | Subprocess runner — reap-race-tolerant wait, deadlock-free capped stdio capture, timeout, streaming, and cancel. | any | argsafe, clock |
| [`sandbox`](modules/sandbox/README.md) | 1 | Process self-hardening for an internet-facing server — privilege drop, `setrlimit`/no core dumps, Landlock fs allow-list, seccomp-bpf. | **linux** | — |
| [`secretstore`](modules/secretstore/README.md) | 3 (S) | Passwords and tokens in the operating system's own store, no file to fall back to: the freedesktop.org Secret Service over a D-Bus client of its own (GNOME Keyring, KWallet, KeePassXC; locked collections, prompts) and the Windows Credential Manager; put, get, delete by service and account; python-keyring and go-keyring as the model | Linux (Secret Service), Windows (Credential Manager) | keyedhash |
| [`selfupdate`](modules/selfupdate/README.md) | 3 (S) | A program that updates itself from a shared folder or HTTPS: a manifest signed with minisign (two keys for rotation, a second post-quantum signature when the program asks for it, no downgrade, optional expiry), the download checked by size and SHA-256, the swap by renaming, the previous version kept until the new one has run and brought back when it does not; and the publishing half. Sparkle, Velopack and TUF as the model | Linux, Windows (compiled, not yet run) | http, minisign, zstd |
| [`stopsignal`](modules/stopsignal/README.md) | 3 (S,E) | The process's own stop signals (SIGTERM/SIGINT/SIGHUP...) via blocked mask + signalfd: wait/poll/fd, no global handler (Go signal.NotifyContext, tokio signal::unix). | linux (signalfd); error.Unsupported elsewhere | — |
| [`testkit`](modules/testkit/README.md) | 2 (A) | Test-only shared harness — deterministic fuzz driver with shrinking and drawn faults, dead-stack probe, guard-page buffers, hex KAT decoding, golden byte diff, skip conventions; wired via build.zig test_deps, absent from consumer imports | any | — |
| [`uci`](modules/uci/README.md) | 2 (S) | OpenWRT UCI config parser + serializer + typed model, with stable round-trip. | any (codec); Linux/POSIX file layer (`Store`, `Session`) | keyedhash |

**Also worth reaching for from `os`** — these are filed under another library (in brackets), and appear here because a consumer working in `os` has a use for them:

| Module | [Grade](#module-grades) | What it does | Platform | Deps |
|---|:-:|---|---|---|
| [`framing`](modules/framing/README.md) *(format)* | 2 (S) | Length-prefixed stream framing (`writeFrame`/`readFrame`) plus a generic JSON tagged-union envelope codec. | any | jsontext |

## Non-goals — deliberately not built here

Capabilities this collection will not own, and what to reach for instead. A row here is a
scope decision with a reason, not a promise — the reason is what to argue with if it should
change. `zig build check-catalog` refuses to let this table name a capability that has since
become a module.

| Capability | Adopt instead | Why not a module |
|---|---|---|
| Hardened/read-only SQLite | `vrischmann/zig-sqlite` or `karlseguin/zqlite.zig`, wrapped consumer-side | The enforcement (`authorizer`/`PRAGMA query_only`/`open_v2(READONLY)`) is raw C-API — breaks the pure-Zig/no-libc invariant |
| Kafka | bind `librdkafka` | A choice, not an impossibility: the wire protocol is public and binary, so a port is perfectly writable — it is just long and uninteresting (dozens of API keys, each independently versioned). The trade is one C dependency against a lot of mechanical work, and the dependency wins until a consumer says otherwise |
| MySQL/MariaDB | `speed2exe/myzql` | Only viable option |
| TOML | `mattyhall/tomlz` | Mature MIT config parser |
| Structured logging | `karlseguin/log.zig` | Cleanest "just use it" |
| S3 | `lobo/aws-sdk-for-zig` | SigV4 built in |
| Redis/Valkey | `kristoff-it/zig-okredis` (partial/alpha) | Best available design |
| xz compression | bind `liblzma`; or compress outside the process (the `xz` CLI in the consumer's pipeline) | Decoding is covered: std 0.17 ships an `std.compress.xz` decoder, and zstd is a module both ways (`zstd`: every level 1–22, and a decoder). What remains is an LZMA2 encoder — a large arc with no in-process consumer yet; today's consumers write plain bytes and compress in a backup/build step <!-- non-goal-ok: zstd --> |
| Apache Parquet | [`akeating/zig-parquet`](https://github.com/akeating/zig-parquet) (MIT/Apache-2.0, pure Zig by default); Arrow IPC over a `Frame` is the [`arrow`](modules/arrow) module <!-- non-goal-ok: arrow --> | Covered elsewhere: zig-parquet (checked 2026-12-11) reads and writes nested schemas, the PLAIN/dictionary/RLE/DELTA page formats and every codec in Zig, on Zig 0.17, tested against apache/parquet-testing. A module here would repeat an XL format (Thrift footer, levels, page index) with no consumer asking for it — the 2026-11-15 request was for Arrow IPC, now built. Revisit if a consumer needs it under this collection's gates (no C, fuzz, mutation) |
