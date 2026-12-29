# jsonshape

Reshape JSON into a [`dataframe.Frame`](../dataframe/README.md): path
descent to array item(s) + typed column projection. The paths are RFC 9535
JSONPath, complete: all 753 cases of the official compliance suite pass. The
same engine is public as a query API (`compile`, `query`, `queryFirst`,
`queryLocated`).

- A normalizer for `http`-connector-style remote
  feeds shaped like `getDataview`/`dataviewGet` responses.
- **Model after:** RFC 9535 JSONPath for the paths; typed rows are this
  module's own. Not a jq: no JSON-to-JSON language.
- **Platform:** any (pure logic, no I/O). **Role:** codec (parses JSON,
  produces a `Frame`; does no network/file I/O itself).
  **Concurrency:** reentrant (no shared state).
- **Deps:** [`dataframe`](../dataframe/README.md), [`regex`](../regex/README.md)
  (for `match()`/`search()`, nothing else), [`jsontext`](../jsontext/README.md) (the depth pre-scan).

Provenance: original work of the zig-libs authors (MIT); ownership/error
semantics are deliberate design choices. No third-party code. Committed data:
`src/testdata/cts.json` is the JSONPath Compliance Test Suite
(`jsonpath-standard/jsonpath-compliance-test-suite` at `9c3681e0`, BSD-2-Clause,
see `NOTICE`, recipe in `tools/README.md`). `tools/go_bench/go.mod` and
`tools/rust_bench/Cargo.lock` pin the foreign sides of the benchmark
(theory/jsonpath, ojg; serde_json_path, jsonpath-rust: all MIT), which are built
from the Go and cargo module caches and never linked into this module.

## What it does

Given raw JSON bytes and a `ShapeSpec`:

1. Parse the whole document (`std.json.parseFromSliceLeaky`) into an arena.
2. Resolve `spec.path` to the item(s) to project. Empty path = the root
   itself. Two dialects, auto-detected from the path's syntax:
   - **Legacy dot-path** (no `[`, `*`, `?`, `..`, no leading `$`): a
     dot-separated chain of object-key lookups to one node, which must be
     an array (e.g. `"data.prices"`) — unchanged since v1.
   - **JSONPath** (anything else) — RFC 9535's selectors and semantics:
     names (`a.b`, `['a b']`, `["k.k"]`, with RFC escapes), **indices**
     (`[2]`, `[-1]` from the end), **slices** (`[1:5:2]`, `[::-1]`, the RFC's
     normative algorithm), **wildcards** (`[*]`, `.*`), **unions**
     (`[0, 'a', 1:3]`), **descendants** (`..name`, `..*`, `..[0]` — every
     level **down to a fixed depth of 64**; a document that needs a deeper
     descent is refused with `error.DepthLimit` (never silently cut), and the
     same budget is shared with the path's own segments), and **filters**
     over array elements and object member values: comparisons
     `== != < <= > >=` between literals, singular queries (`@.a.b`, `@[0]`,
     `$.x`) and the functions `length()`, `count()`, `value()`, `match()`,
     `search()`; existence
     tests (`?@.b`, `?@[?@.x]`); `&&`, `||`, `!`, parentheses. Comparison
     follows RFC 9535 §2.3.5.2.2: an absent member is *Nothing*, which equals
     only Nothing — so `@.x != 5` holds where `x` is missing. A pattern is an
     I-Regexp (RFC 9485), not the `regex` module's wider syntax: `\\d`, `(?i)` or
     a lazy `*?` make the function false, as an invalid pattern must.
     In `shape` a path that is not
     well-formed or well-typed selects nothing (`compile` refuses it, below), and
     top-level names stay permissive (`$.a-b c`). Any of these can match multiple
     nodes (a wildcard, a recursive-descent hit in several places, several
     array nodes under a wildcard); each match becomes item(s): an
     `.array` match is flattened (its elements become items — this is how
     `pages[*].items` concatenates several paginated arrays into one row
     set), any other match becomes a single item itself.
3. Project each item into a row, in one of two modes:
   - **generic columns** (`spec.columns` non-empty): one column per
     `JsonCol{name, key, type}` — `key` names the field inside each item
     (object key); empty `key` means "the whole item" (useful for
     array-of-scalars). A key with `.` or `[` that is not itself a field of
     the item is a **path from the item** (`meta.ts`, `tags[-1]`,
     `prices[?@.cur == 'EUR'].v`; `$…` reads from the document root); the
     cell is the first node it selects. The `[x,y]` keys take paths too.
   - **`[x,y]` default** (`spec.columns` empty, poc-compatible shorthand):
     two columns, `x` (text) and `y` (float), taken from `spec.x`/`spec.y`
     object keys, or positionally from `item[0]`/`item[1]` when items are
     arrays, or as `[row-index, item]` when items are scalars.

Each cell is coerced from `std.json.Value` into a `dataframe.Value`
honoring the column's declared `ColumnType`, including JSON's
`number_string` variant and numbers-encoded-as-strings (`"20"` → `.int`
20).

## Behavior contract

- **Missing path node → empty frame, not an error.** If the path doesn't
  resolve to any item (wrong key, resolves to a non-array under the legacy
  dot-path dialect, or a JSONPath path with zero matches — including
  malformed path/filter *syntax*, e.g. an unterminated `[...]`), you get a
  `Frame` with the declared columns and zero rows. This lets a caller
  declare a spec against an endpoint that sometimes omits the array without
  special-casing it.
- **Malformed JSON → `Error.BadJson`.** The only error about the input's format;
  everything else (missing keys, type mismatches per cell, bad path/filter
  syntax, and numbers outside the target column's range) degrades to `.null`
  cells or an empty frame. The other errors are refusals of a limit:
  `OutOfMemory`, `TooManyMatches`, `WorkLimit` and `DepthLimit`; a declared `.array` column is `UnsupportedColumnType`. RFC-legal
  duplicate object keys are `BadJson` by default; `duplicate_keys = .last`
  takes the last value, as serde_json, Go and jq do.
  `strict = true` (opt-in) tells a wrong `path` from an empty result: `PathSyntax`,
  `PathNotFound` (a definite path selecting nothing) and `NotAnArray` (a dot-path
  ending on a non-array); an existing empty array or an empty wildcard/filter is still an empty frame.
- **Bounded recursion, and separately a bounded result.** Recursive descent
  (`..name`) and general path evaluation are capped at a fixed depth so a
  crafted path can't stack-overflow on a deeply-nested document; filter
  expressions nest at most 32 levels.
  ⚠ **The depth cap alone is NOT a DoS control.** Depth is not the quantity that grows: `..name`
  visits every value at every level, so matches grow with the document's
  *branching*. Measured with a fixed, operator-written 6-byte path where only
  the document was hostile: **163,831 B → 393,220 rows, peak RSS 65 MiB
  (~417x)**, superlinear. The bound on the quantity that actually grows is
  `MAX_MATCHES` (65,536 by default, `ShapeSpec.max_matches` to change it),
  which counts both matched nodes and the items they flatten into — a single
  match that is a large array becomes that many rows while the match counter
  reads 1. Exceeding it is `error.TooManyMatches`, a **refusal**: a truncated
  projection is a wrong answer that looks like a right one.
  ⚠ That cap bounds the **result, not the traversal**: a path whose final name
  never occurs records no match, so the cap cannot fire and the descent still
  walks the whole document. That walk is what `max_work` bounds: every step of
  every evaluation is charged, and running out is `error.WorkLimit`.
- **Patterns are bounded too.** A pattern over 4096 bytes, nested counts over 4096
  copies, or one the engine will not compile (over 1024 instructions, `[z-a]`),
  makes the function false. A literal pattern compiles once, when the path is
  parsed, and a path may hold 64 calls. Patterns read from the document go through
  a cache of 8, in fixed memory, each compile charged to `max_work`. A match charges
  the subject's length, scaled by the program's size past 128 instructions, so a
  large program over a long subject is `WorkLimit` rather than seconds of VM.
- **`^` and `$` in a pattern are characters**, wherever they stand: I-Regexp has no
  anchors. `match()` covers the whole string without them.
- **A `count()` past `max_matches` is `TooManyMatches`**, and a document deeper than
  64 levels under a descent is `DepthLimit`: refusals, not wrong answers.
- **Arena-scoped strings.** Text cells parsed from JSON strings borrow the
  parse tree living in the caller's allocator (normally an arena) — free
  everything at once via that arena, same memory model as `dataframe` itself.

## One value by JSONPath

No frame and no `ShapeSpec`: parse once, compile the path, ask for the first node.

```zig
var arena = std.heap.ArenaAllocator.init(gpa);
defer arena.deinit(); // frees the tree, the path and the results together
const a = arena.allocator();

const root = try jsonshape.parseDocument(a, bytes, .{}); // error.BadJson, a limit, OutOfMemory
const path = try jsonshape.compile(a, "$.store.items[0].price", null); // error.InvalidPath
if (try jsonshape.queryFirst(a, root, path, .{})) |value| {
    // a std.json.Value: switch on it, the input decides its type
} // null: the path selects nothing
```

`query` takes the same arguments and returns every selected node.

## API

Custom functions and located-node helpers (2026-12-12): `compileWith(a, text, diag, fns)` takes `[]const Function` (`name`, `params: []const FnType`, `result`, `ctx`, `call`); types `value`/`logical`/`nodes` as in RFC 9535 §2.4, checked when the path is compiled. `sortLocated`, `deduplicateLocated(a, list)` and `compareNormalizedPaths` order and dedupe `queryLocated` results as theory/jsonpath does. See SPEC *Custom functions*.

```zig
const jsonshape = @import("jsonshape");

const JsonCol = jsonshape.JsonCol; // { name, key = "", type: ColumnType = .float }
const ShapeSpec = jsonshape.ShapeSpec; // { path, columns, x, y, max_matches, max_work, max_depth, duplicate_keys, strict }
const Error = jsonshape.Error; // error{ BadJson, OutOfMemory, TooManyMatches, WorkLimit, DepthLimit }

fn shape(a: Allocator, bytes: []const u8, spec: ShapeSpec) ShapeError!Frame; // `ShapeError` = `Error` + `UnsupportedColumnType` (a declared `.array` column), and `PathSyntax` / `PathNotFound` / `NotAnArray` under `strict`; `shapeFrame` is a deprecated alias for one release

// RFC 9535 as a query API. Results live in `a`, which must be an arena: nothing is freed.
// A `Path` does not borrow `text`; nodes borrow the tree, and the tree may borrow `bytes`.
fn parseDocument(a: Allocator, bytes: []const u8, opts: DocumentOptions) Error!std.json.Value;
fn compile(a: Allocator, text: []const u8, diag: ?*Diagnostic) CompileError!Path; // strict grammar
fn query(a: Allocator, root: std.json.Value, path: Path, opts: QueryOptions) Error![]const std.json.Value;
fn queryFirst(a: Allocator, root: std.json.Value, path: Path, opts: QueryOptions) Error!?std.json.Value;
fn queryLocated(a: Allocator, root: std.json.Value, path: Path, opts: QueryOptions) Error![]const Located;
```

A `Path` is immutable: compile once, query from any number of threads. A
`Located` is `{ path, value }`, the path in RFC 9535 §2.7's normalized form
(`$['store']['items'][0]`), itself a query that selects exactly that node.
`compile` is stricter than `shape`: `error.InvalidPath`, with the byte offset in
`Diagnostic`, for anything RFC 9535's grammar does not produce.

## Verify

```
scripts/modtest jsonshape
scripts/modtest jsonshape -Doptimize=ReleaseFast
zig fmt --check modules/jsonshape
```

The compliance suite runs in `scripts/modtest jsonshape`. Fuzz:
`JSONSHAPE_FUZZ=<runs>[,<first seed>]` on the test binary, see `src/fuzz_test.zig`.
Benchmark: `zig build bench-jsonshape`, see `tools/README.md`.

## Not provided

Streaming or bounded-memory parsing, JSON-to-JSON reshaping (a jq-style language), schema inference, and editing a document through a path are not built (custom functions: `compileWith`); a declared `.list`/`.struct` column is decoded through `dataframe.jsonDecode` (element and fields inferred), `.array` is refused (`UnsupportedColumnType`). SPEC's *What is deliberately not done* gives the reasons and *Backlog / deferred* what is open.
