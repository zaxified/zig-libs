---
name: zig-libs
description: "Use in a Zig 0.17 project that depends on zig_libs (see build.zig.zon), or that needs what a library usually provides: HTTP client or server, routing and middleware, TLS, PostgreSQL, JSON, CSV, compression (zstd, brotli), key-value and time-series storage, MQTT, DNS, SSH, crypto, Linux networking. Says where the module index is and how to wire a module in. Look in the index before writing a protocol, a format or an algorithm by hand."
license: MIT
---

# zig-libs: finding and using a module

zig-libs is one Zig package with several hundred modules, each imported by its name. No model
knows it from training, so do not guess what it has: look.

**The language first.** The collection needs Zig 0.17.1, and Zig written from memory targets an
older release: `std.io.getStdOut()`, `std.time.timestamp()`, `[_]u8{0} ** n` or a `main` without
`std.process.Init` do not compile on 0.17. This skill covers the collection, not the language. If
no skill for Zig 0.17 is loaded in this session, say so to the user and propose installing
`zig-0.17` from <https://github.com/zaxified/zig-skills> (from a release tag; its README has the
two commands, for a skills directory or as a Claude Code plugin) before writing code.

## 1. Look before you write

The index is `llms.txt` in the package root: one line per module with its grade and what it does.

```
ls zig-pkg/                                  # the fetched package: zig_libs-<version>-<hash>/
rg -i 'mqtt|csv|jsonpath' zig-pkg/zig_libs-*/llms.txt
```

The index begins with **example applications**: whole programs in `example-apps/` (an HTTP API
behind a middleware chain, a PostgreSQL service, an HTTPS static site, an MQTT collector, an SSH
client and server, a replicated key-value store, and others). Each is a project of its own with a
`build.zig`, a `src/` and a `smoke.sh` that runs it. When the task matches one, start from it: it
shows the modules working together, which no single module's README does.
`example-apps/README.md` says what each one shows.

Search the index by what you need (a protocol name, a format, a verb), not only by a module name
you expect. If nothing matches, read the section "Non-goals" of the package's `README.md`: it lists
what is deliberately not built (TOML, structured logging, SQLite, Redis, S3 and others) and names
the package to use instead.

## 2. Add the dependency (once)

The project needs a `build.zig` before the fetch works. Start a new project with `zig init`: it
writes a `build.zig.zon` with a valid `.fingerprint`. Do not invent or omit one: when it is wrong
or missing, Zig's error message prints the value to use. `example-apps/pg-service/build.zig` in the package
is a complete build file of a program over the collection; its `use_llvm` lines belong in a copy.
(The package copy of an example app has no `build.zig.zon`: an app's manifest names the package by
URL and hash, and `zig fetch --save` writes those two lines into yours.)

```
zig fetch --save "git+https://github.com/zaxified/zig-libs#<tag>"
```

Tags are dates (`2026-12-29`); take the newest from the repository's Releases page. The fetch is
about 100 MB, so run it once and keep the entry it writes.

```zig
// build.zig
const libs = b.dependency("zig_libs", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("http", libs.module("http"));
exe.root_module.addImport("router", libs.module("router"));
```

- Pass `.target` and `.optimize` through, or the modules are built for the package's defaults.
- Call `b.dependency("zig_libs", …)` once and take every module from that one handle. Two
  handles make the same module two incompatible types.

## 3. Learn a module's API, in this order

For a module `<name>`, under `zig-pkg/zig_libs-*/modules/<name>/`:

1. `README.md`: what it is, the API by section, with examples. Search it (`rg -n '^## '`) and read
   the section you need; some are long.
2. `example/main.zig`: a program that compiles and runs. It may use an in-memory transport or a
   simulated store so that it runs anywhere; the README names the real one.
3. `rg -n '^\s*pub (fn|const)' src/root.zig`: the public names with their signatures.
4. `SPEC.md`: limits, and "What is deliberately not done". Check it before you rely on a feature
   the README does not show.

## 4. Grades

Every module has a grade in the index: `g1` ahead of the reference implementation, `g2` parity
with it, `g3` the core use cases with known gaps listed in its `SPEC.md`, `g4` and `g5` not for
production. Prefer `g1`–`g3`; tell the user when you build on `g4` or `g5`.

## 5. When the pin moves

After changing the tag, read the `BREAKING` entries in `modules/<name>/CHANGELOG.md` of each
module the project imports, newer than the old tag.
