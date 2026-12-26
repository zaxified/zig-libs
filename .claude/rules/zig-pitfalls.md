# Zig pitfalls in this repository

General Zig API changes and gotchas live in the `zig-0.17` skill (`.claude/skills/zig-0.17`,
vendored from an audited zaxified/zig-skills release — never edit it here; update it only with
that repository's `scripts/install.py`). This file holds only what is specific to zig-libs.

## Build modes and backends here

Every compile step in every `build.zig` of this repository uses LLVM unless `-Dselfhosted`
is passed. The self-hosted backend is for the edit loop only (`modtest` through `zig-fast`);
no gate and no CI lane uses it. New inline asm or a compile-time branch on the backend closes
with `scripts/modtest <m> --llvm`; once the source names `zig_backend`, that is automatic. Each defect class is caught once, in the cheapest place — nothing runs twice in the
same mode:

| when | what to run |
|---|---|
| editing | `zig build check-<m>`: analysis of the module's tests, every non-generic public declaration and its example, no binary (1–2 s for a small module, up to ~80 s for `http`/`dns`; 1.5–8× faster than `test-<m>`). It catches what `test-<m>` cannot: an untested `pub fn` that does not compile, an example broken by a public type or error-set change. An agent's post-edit hook may run it in the background. `-Dselfhosted` is fine here |
| before ending work on a module | `scripts/modtest <m>` for **each module you touched** — Debug; `heavy` modules build at ReleaseSafe on their own. Nothing else locally. Where `zig-fast` is installed (a local Zig without LLVM) and `scripts/lib/dev-zig <m>` allows it, it runs there; a red test whose failure makes no sense for the code is repeated with `--llvm` (118 red tests in the first ten days, no compiler defect found among them) |
| the dependency closure | CI's push lane (`changed modules`), on the push |
| optimized modes, the shipped mode | CI's `ReleaseSafe` and `ReleaseFast` full lanes on a tag or `workflow_dispatch` — "full gate green" is claimed only from CI |
| valgrind, ctgrind, fuzz driver, mutants, benchmarks | `ReleaseSafe` / `ReleaseFast` (`scripts/modtest <m> -Doptimize=ReleaseSafe`) |

- Do not run `scripts/test.sh changed`, `all` or `modules`, or a whole-collection
  `zig build test` locally: the closure and the full matrix are CI's. A PreToolUse hook
  turns the latter into an approval prompt.
- A failure in a module you did not touch: `scripts/modtest <m>` alone; if it passes alone,
  it is load-flaky. Never rerun a full gate to diagnose.
- Example apps build against the pinned release tag in their `build.zig.zon`; to test them
  against this tree: `zig build test --build-file example-apps/<app>/build.zig
  --fork=<absolute path of this repo>`.

## Runtime-dispatched inline asm

A hardware path chosen by CPUID at run time (crc32 `pclmulqdq`, crc32c SSE4.2 `crc32`,
aesgcm AES-NI) is compiled only where the backend can emit it: `pclmul_emittable`,
`sse42_emittable`, aesgcm's `x86_asm`. Under the self-hosted backend that means "the target
CPU model has the feature"; elsewhere the portable path is used. Every gate on such a path —
the dispatcher, `available()`, tests — checks the comptime condition before the run-time
one (`if (!x86_asm or !available(.aesni)) return error.SkipZigTest;`): a run-time skip alone
still compiles the asm.

## `@min` / `@max` against a comptime bound narrow the result type

`const n = @min(slice.len, max_pairs);` with `max_pairs = 8` gives `n: u4`, not `usize`, and
arithmetic on `n` is done in that type: `5 + 3 * n` overflowed (a panic in safe builds, a wrong
length in ReleaseFast) from n = 6 (enip Ethernet Link attribute 11, found by mutation
2026-12-15). Give the result a type when it feeds arithmetic: `const n: usize = @min(…)`.

## `@floatFromInt` of an integer wider than 128 bits crashes LLVM off x86-64

`@as(f64, @floatFromInt(x))` with `x: i256` ends in "LLVM ERROR: unsupported library call operation" for aarch64 (Linux and
macOS) and riscv64; x86-64 expands it (chartscale, full CI 2026-12-23: one such line failed the whole arm64 lane, and no amd64
lane or `check-<m>` can see it). `@divFloor`, `*` and `/` on `i256`/`u512` are fine. Reduce to 128 bits first. A NEW module with
wide integers or inline asm: before it is merged, run its tests for arm64 once:
`zig build test-<m> -Doptimize=ReleaseSafe -Dtarget=aarch64-linux -fqemu` (needs `qemu-aarch64`).

## `std.Io.Threaded` has public calls that only panic (0.17.1)

`Dir.setFileOwner`, `connect` with a `timeout`, `net.Interface.name`; on Windows `Dir.setPermissions`, `setFilePermissions` and
`setTimestamps`. They compile, then `@panic("TODO implement …")`. Before a new std.Io call: `rg 'TODO implement' <lib>/std/Io/Threaded.zig`.

## `std.HashMap` slows down for ever under churn (0.17.1)

A removed entry leaves a tombstone and the map never rehashes by itself: a long-lived map with turnover ends with no free slot, and every
miss and insert walks all of it. Count removals and `rehash` (moves entries), or use `ArrayHashMap` + `swapRemove` (no tombstones).
