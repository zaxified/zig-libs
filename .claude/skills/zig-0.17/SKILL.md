---
name: zig-0.17
description: "Zig 0.17.1 rules, checked against the released standard library. Load it before writing, editing or reviewing any Zig for 0.17.x (`zig version`, or minimum_zig_version in build.zig.zon), tests, probes and build.zig included: Zig written from memory targets an older release and does not compile. A 0.16 project uses the zig skill instead. Covers what 0.17 removed or renamed (array ** to @splat, errdefer capture, @cImport, @typeInfo .fields to field_names, @intFromEnum to @backingInt, .Debug to .debug, dupeZ, bufPrintZ, std.meta.Int, b.args, custom build steps), what changed silently (@bitCast, @hasDecl, cached build configuration), the std.Io model (files, sockets, clocks, locks, randomSecure, main(init: std.process.Init)), compiler errors with their fixes, and traps found in production code: silent miscompiles of the default Debug backend, std crypto that branches on secrets, tests that pass without running."
license: MIT
compatibility:
  - claude-code
  - opencode
  - codex
metadata:
  version: "0.17.1"
  language: "zig"
  category: "programming-language"
---

# Zig 0.17.1

Zig changes with every release and training data is older than 0.17. This page holds what is needed to write code that
compiles; the details, the measurements and the std reference are in `references/`, loaded when needed.

Check the toolchain first (`zig version`): a 0.16 project needs the 0.16 skill. Differences of 0.17.0 are marked
"0.17.0 only"; use 0.17.1, because 0.17.0 miscompiles signed to narrower unsigned `@intCast` in optimized builds (#37131).

| When | Read |
|---|---|
| Full list of 0.17 changes, renamed names, build system, migrating a 0.16 project | [changes-0.17.md](references/changes-0.17.md) |
| Code or examples older than 0.17 (WRONG/CORRECT pairs for 0.14 to 0.16) | [changes-older.md](references/changes-older.md) |
| It compiles but misbehaves, is slow, or touches secrets; before a release | [zig-gotchas.md](references/zig-gotchas.md) |
| A std module | the index at the end |

## What 0.17 removed or renamed

```zig
// WRONG (0.17): each of these is a compile error or a deprecated spelling
var buf = [_]u8{0} ** 64;
errdefer |err| log.err("{t}", .{err});
const n = @intFromEnum(c);
inline for (@typeInfo(T).@"struct".fields) |f| use(f.name, f.type);
if (builtin.mode == .Debug) {}
const z = try gpa.dupeZ(u8, s);
if (b.args) |args| run_cmd.addArgs(args);
```
```zig
// CORRECT
var buf: [64]u8 = @splat(0);                    // in an expression: @as([64]u8, @splat(0))
run() catch |err| log.err("{t}", .{err});       // errdefer has no capture: catch in a wrapper
const n = @backingInt(c);                       // back: @fromBackingInt(@intCast(i))
const info = @typeInfo(T).@"struct";
inline for (info.field_names, info.field_types) |name, F| use(name, F);
if (builtin.mode == .debug) {}                  // .debug .safe .fast .small
const z = try gpa.dupeSentinel(u8, s, 0);
run_cmd.addPassthruArgs();
```

- Repeating a **string** (`"ab" ** 3`) has no builtin. One byte: `comptime &@as([100:0]u8, @splat('x'))`. More: the
  `inline fn strRepeat` in changes-0.17.md; a plain `fn` there returns a dangling slice without an error.
- `@typeInfo`: enum `field_names`/`field_values`/`mode`, fn `param_types`, `decl_names`, `error_set.error_names` (null for `anyerror`), pointer
  `attrs.@"const"`. Types are built with `@Int`, `@Struct`, `@Union`, `@Enum`, `@Pointer`, `@Fn`, `@Tuple`;
  `std.meta.Int` and `std.meta.fields` are gone.
- `@cImport` is gone: `b.addTranslateC(…)`, then `.createModule()`, works without a dependency.
- Renamed: `std.fmt.allocPrint(a, …)` → `a.print(…)`; `std.fmt.bufPrint` → `std.mem.print`; `bufPrintZ` →
  `std.mem.printSentinel(buf, f, args, 0)`; `std.mem.indexOf*` → `std.mem.find*`; `DebugAllocator` and
  `GeneralPurposeAllocator` → `std.heap.SafeAllocator`; `stackFallback` → `std.heap.BufferFirstAllocator`; `std.builtin` → `std.lang`;
  `list.getLast()` → `list.last().?`; for your module's mode `builtin.mode.runtimeSafety()`.
  Deprecated names still compile and nothing reports them.
- `build.zig`: no `b.args`, `b.build_root` (now `b.root`), `b.cache_root` or `makeFn` (a custom step is a host executable plus a Run step).

## What 0.17 changed silently

- **`@bitCast` of arrays and vectors is little-endian on every target.** "The bytes as they lie in memory" is
  `std.mem.bytesToValue` / `std.mem.toBytes`; a wire order is `std.mem.readInt` / `writeInt`.
- **`@bitCast` between a byte array longer than 8 and wider lanes, and `readInt`/`writeInt` of `u48`, `u96`, `u128`, compile to a byte loop**: in a hot loop go
  through a pointer or `@Vector(N, u8)`. std AES-GCM is 2.6x slower than on 0.16 for this reason.
- **`@hasDecl` sees only `pub` declarations**, in the same file too.
- `std.mem.containsAtLeastScalar(T, list, element, minimum)` swapped its last two parameters.
- `Reader.allocRemaining(gpa, .limited(n))` accepts exactly `n` bytes (0.16 failed at `n`).
- **The build configuration is cached.** A `build.zig` that reads a directory, a file or an environment variable keeps the old result:
  declare it with `b.dependOnDirectoryContents` / `b.dependOnFileContents`, or use a `-D` option.
- **A cached test run prints no test count and ran nothing.** `X=2 zig build test` after `X=1 zig build test` is such a run.

## The std.Io model (0.16 and later)

Files, sockets, clocks, locks, sleep and secure randomness take an `Io`. An executable gets it from `main`; a library takes
it as a parameter.

```zig
const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var out_buf: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    try out.interface.print("hello {s}\n", .{"world"});
    try out.interface.flush(); // without it there is no output

    const text = try std.Io.Dir.cwd().readFileAlloc(io, "build.zig", gpa, .limited(1 << 20));
    defer gpa.free(text);
    var lines: std.Io.Reader = .fixed(text);
    while (try lines.takeDelimiter('\n')) |line| std.mem.doNotOptimizeAway(line);

    const t0 = std.Io.Clock.awake.now(io); // monotonic; .real is wall time
    try io.sleep(.fromMilliseconds(1), .awake);
    _ = t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();

    var mutex: std.Io.Mutex = .init;
    try mutex.lock(io);
    defer mutex.unlock(io);

    var key: [32]u8 = undefined;
    try io.randomSecure(&key); // not io.random: that one falls back to a weak seed without an error
}

test "a library test uses std.testing.io and std.testing.allocator" {
    var list: std.ArrayList(u32) = .empty; // unmanaged: the allocator goes to every call
    defer list.deinit(std.testing.allocator);
    try list.append(std.testing.allocator, 42);
    try std.testing.expectEqual(@as(?u32, 42), list.last());
}
```

| Gone | Now |
|---|---|
| `std.fs.cwd()`, `std.fs.File` | `std.Io.Dir.cwd()`, `std.Io.File` |
| `std.net.Address`, `conn.stream` | `std.Io.net.IpAddress.parse(host, port)`, `.listen(io, .{})`, `server.accept(io)` returns the `Stream` |
| `std.time.timestamp()`, `Timer`, `Instant` | `std.Io.Clock.real.now(io)`, `.awake` |
| `std.Thread.Mutex`, `Condition`, `Pool`, `WaitGroup`, `sleep` | `std.Io.Mutex`, `Condition`, `Group`, `io.sleep`; `std.Thread.spawn` stays |
| `std.crypto.random` | `io.randomSecure(&buf)` |
| `std.io.fixedBufferStream`, `BufferedWriter`, `CountingWriter` | `std.Io.Writer.fixed(&buf)`, a buffer passed to `.writer(io, &buf)`, `std.Io.Writer.Discarding` |
| `async`/`await`, `usingnamespace`, `std.BoundedArray` | `io.async` / `io.concurrent`, explicit re-export, `std.ArrayList(T).initBuffer(&buf)` |
| `addExecutable(.{ .root_source_file = … })` | `.root_module = b.createModule(.{ .root_source_file = …, .target = …, .optimize = … })` |
| `exe.addIncludePath`, `exe.linkSystemLibrary` | `exe.root_module.…` |

- Containers start as `.empty` (or `.init(…)`), never `.{}`.
- A type's own format method is `pub fn format(self: @This(), w: *std.Io.Writer) std.Io.Writer.Error!void` and is printed with `{f}`.
- Arithmetic on `undefined` is illegal behaviour; integer division of signed values needs `@divTrunc` or `@divFloor`.

## Traps that compile

Each one was reproduced on 0.17.1 or read from its source; details and code in [zig-gotchas.md](references/zig-gotchas.md).

- **The default Debug build on x86_64 Linux can compute wrong results** (self-hosted backend): a comparison read after an atomic
  `fetchAdd` is garbage. Run tests with LLVM (`.use_llvm = true`, `-fllvm`), and repeat a strange failure with `-fllvm` before searching for a bug.
- **`refAllDecls` does not check generic or private functions**, and `--test-filter` without a match passes with exit code 0.
  A public generic function needs a test that calls it.
- `addr.connect(io, .{ .timeout = … })` panics on POSIX with "TODO"; race a concurrent connect against a sleep.
- With libc linked, `std.posix.errno(rc)` on a `std.os.linux.*` result reports success: use `std.os.linux.errno(rc)`.
- `error.Canceled` is delivered once. A `catch return` or `catch {}` that swallows it can block `cancel` forever.
- std ECDSA on P-256 and P-384 is not constant-time in optimized x86_64 builds: the compiler turned its masks into branches on secret bits
  (valgrind; P-384 only with `x86_64_v3`). Check the binary you ship, or use Ed25519 where the protocol allows it.
- `KeyPair.generate(io)` and `io.random` silently use a guessable seed when the system has no entropy: for lasting keys
  `io.randomSecure(&seed)`, then `KeyPair.generateDeterministic(seed)`.
- `opt = undefined; opt.?` is illegal behaviour; `c.* = .{ .b = f(c.a) }` writes the new tag before it reads `c.a`;
  `a, b = .{ b, a }` does not swap.
- `readFileAlloc` returns an empty buffer for `/proc` files and any other file that reports size 0.

## Compiler errors and their fixes

| Error | Fix |
|-------|-----|
| `binary operator '*' has whitespace on one side, but not the other` at `} ** n` or `"x" ** n` | The text misleads: array `**` is removed (0.17). `const a: [n]T = @splat(x);`; in an expression `@as([n]T, @splat(x))` |
| `no field 'root_source_file'` | Use `root_module = b.createModule(.{...})` |
| `'std.net' has no member 'Stream'` | Networking moved: use `std.Io.net.Stream` (0.16) |
| `'std.net' has no member 'Address'` | Use `std.Io.net.IpAddress.parse(host, port)` (0.16) |
| `no field 'addIncludePath' in 'Compile'` | Methods moved: `lib.root_module.addIncludePath(...)` (0.16) |
| `'timestamp' not found in 'std.time'` | Removed (0.16): `std.Io.Clock.real.now(io)` (wall) / `.awake` (monotonic) |
| `'Mutex' not found in 'std.Thread'` | Removed: use `std.Io.Mutex` (needs `Io`); no `Io`: raw futex on Linux, with libc already linked, the `PthreadMutex` shim in changes-older.md (0.16) |
| `'random' not found in 'std.crypto'` | Removed (0.16): `io.randomSecure(&buf)`; without an `Io`, `std.os.linux.getrandom` |
| `'lockStderrWriter' not found` | Renamed: use `std.debug.lockStderr(&buf)` (0.16) |
| `local constant shadows declaration` | A local cannot share a name with a file-level declaration, `extern fn` included: rename the local |
| `signed integer division` | Use `@divTrunc(a, b)` (or `@divFloor`) not `a / b` for signed integers |
| `no field 'close' in 'posix'` | `std.posix.close` removed (0.16): close through the owning `Io` type (`file.close(io)`, `stream.close(io)`); a raw fd with libc linked: `_ = std.c.close(fd)` |
| `use of undefined value` | Arithmetic on `undefined` is now illegal — initialize explicitly |
| `type 'f32' cannot represent integer` | Use float literal: `123_456_789.0` not `123_456_789` |
| `ambiguous reference` (note: `also declared here`) | a declaration inside a struct has the same name as a file-level or outer declaration the struct body also refers to; rename one (seen on 0.17.0 after a migration added a decl whose name an outer one already had) |
| `ambiguous format string` | Use `{f}` for format methods |
| `no field 'append'` on ArrayList | Pass allocator: `list.append(allocator, val)` (unmanaged default) |
| `expected 2 arguments, found 1` on ArrayList | Add allocator param: `.append(allocator, val)`, `.deinit(allocator)` |
| `BoundedArray` not found | Use `std.ArrayList(T).initBuffer(&buf)` |
| `GenericWriter`/`GenericReader` | Use `std.Io.Writer`/`std.Io.Reader` |
| missing `.flush()` — no output | Always call `try writer.flush()` after writing |
| `enum has no member named 'Struct'` | `@typeInfo` fields now lowercase: `.@"struct"`, `.slice`, `.int` |
| `no field named 'encode'` on base64 | Use `std.base64.standard.Encoder.encode()` |
| `no field named 'open'` on HTTP | Use `client.request()` or `client.fetch()` |
| `expected error union, found Signature` | `Ed25519.Signature.fromBytes()` doesn't return error — remove `try` |
| `addSharedLibrary` not found | Use `b.addLibrary(.{ .linkage = .dynamic, ... })` |
| `expected block or expression, found '\|'` after `errdefer` | errdefer capture removed (0.17): catch in a wrapper function |
| `invalid builtin function: '@cImport'` | Removed (0.17): `translate-c` package, `Translator.init` in build.zig |
| `no field named 'fields' in struct 'lang.Type.Struct'` | SoA type info (0.17): `field_names`, `field_types`, `field_attrs` |
| `cannot @bitCast from '<extern struct>'` | 0.17: `@ptrCast` to `*align(1) const T`, or an extern union |
| `cannot @bitCast to '<extern struct>'` (bytes into a C struct, e.g. `os.linux.sockaddr.in`) | 0.17: `std.mem.bytesToValue(T, bytes[0..@sizeOf(T)])` (copy) or `std.mem.bytesAsValue` (pointer) |
| `struct 'fmt' has no member named 'bufPrintZ'` | 0.17: `std.mem.printSentinel(buf, fmt, args, 0)` |
| `no field or member function named 'dupeZ' in 'mem.Allocator'` | 0.17: `allocator.dupeSentinel(u8, s, 0)` |
| `struct 'meta' has no member named 'Int'` | 0.17: builtin `@Int(.unsigned, n)` |
| `deprecated in favor of @typeInfo` at `std.meta.fields` | 0.17: `@typeInfo(T).@"struct".field_names` / `field_types` |
| `error: configuration failed: FileSystemFailure` | 0.17: `dependOn…Contents` on a path that does not exist — declare the nearest existing ancestor |
| `no field named 'args' in struct 'Build'` | 0.17: `run_cmd.addPassthruArgs()` |
| `no field named 'build_root' in struct 'Build'` | 0.17: `b.root` (a `Cache.Path`) |
| `expected type '[]u8', found '[]const u8'` on `b.dupe(...)` | 0.17: `b.dupe` returns `[]const u8`; a mutable copy is `b.allocator.dupe(u8, s)` |
| `no field named 'Debug'` (or `'ReleaseFast'`) `in enum 'lang.Optimize'` | 0.17: `.debug`, `.safe`, `.fast`, `.small` |
| `'zon.parse' has no member named 'fromSliceAlloc'` | 0.17: `std.zon.parse.fromSlice(T, .{ .gpa, .arena, .source, .diagnostics })` |
| `missing struct field: pointer_stability` | 0.17 ArrayList: initialize with `.empty`, not a field literal |
| `expected error union type, found '...X25519.KeyPair'` | 0.17: it no longer fails — drop the `try` (`X25519.recoverPublicKey` likewise returns a plain `[32]u8`: `crypto/25519/x25519.zig:35,65`). Generic code over several DH types that still `try`s a call that may now be infallible: `try @as(anyerror!KeyPair, KP.generateDeterministic(seed))` |
| `name shadows primitive 'i1'` (`u2`, `i0`, `f32` …) | Every `iN`/`uN` is a type name: rename the variable (`idx1`) |
| `expected ';' after statement` at `[_]T{ … }[i]` | An array literal is indexed only in parentheses, `([_]T{ … })[i]`, or through a named `const` |
| `duplicate struct member name 'x'` | A field and a function of one container cannot share a name: rename one |
| `value with comptime-only type 'comptime_int' depends on runtime control flow` | `if (c) 1 else 2` in arithmetic has no type: `@as(u32, if (c) 1 else 2)` |
| `invalid left-hand side to assignment` at `if (a) while (b) x += 1;` (also nested `for`/`if`) | An assignment cannot be the body of a nested statement without braces: put the inner statement in `{ … }` |
| `unable to resolve comptime value` at `"a" ++ s` | `++` is comptime-only: `std.mem.concat(gpa, u8, &.{ "a", s })` or `std.mem.print(&buf, …)` |
| `evaluation exceeded 1000 backwards branches` | `@setEvalBranchQuota(n);` as the first statement of the comptime block |
| `value of type '?T' ignored` (`list.pop();`) | `_ = list.pop();` |
| `documentation comments cannot be attached to tests` | `//` instead of `///` above a `test` |

## Check the result

1. `zig build`, then `zig build test --summary all`: the summary must show a test count.
2. Tests in Debug with LLVM while iterating. Self-hosted Debug compiles faster (2 to 6 times on 0.16.0, one library) but is for
   the edit loop only: a pass there proves nothing, and a failure counts once `-fllvm` repeats it.
3. Before a release also `-Doptimize=ReleaseSafe` and `-Doptimize=ReleaseFast`: reads of `undefined`, wrong inline-asm
   constraints and inlining-dependent bugs show only there.

## Writing idiomatic code

- Types first: tagged unions instead of structs of optionals, explicit error sets instead of `anyerror`, `enum(u64) { _ }` for IDs,
  `@compileError` for an invalid configuration.
- Pass allocators explicitly and name them by contract: `gpa` (the caller frees), `arena` (freed in bulk), `scratch`.
- `defer` / `errdefer` directly after acquiring the resource; every step of a multi-step init needs its `errdefer`.
- Large cohesive files with tests beside the code are normal. `comptime T: type` gives clearer errors than `anytype`.

## Reference index

All paths are under `references/`.

- **Language:** [language](references/language.md), [builtins](references/builtins.md), [comptime](references/comptime.md),
  [std.meta](references/std-meta.md), [style-guide](references/style-guide.md)
- **Review, patterns:** [code-review](references/code-review.md) (checklist for reviewing Zig), [patterns](references/patterns.md) (idioms from std),
  [production-patterns](references/production-patterns.md) (Bun, Ghostty, TigerBeetle),
  [data-oriented-design](references/data-oriented-design.md) (memory layout of hot data), [mcp-server-patterns](references/mcp-server-patterns.md) (MCP, LSP, JSON-RPC)
- **Build, tools:** [std.Build](references/std-build.md), [c-interop](references/c-interop.md), [std.zig](references/std-zig.md) (AST, tokenizer),
  [quality-tooling](references/quality-tooling.md) (coverage, dead code, duplicates), [tooling](references/tooling.md) (ZLS, zigup, anyzig)
- **I/O, files:** [std.Io](references/std-io.md), [files and directories](references/std-fs.md), [std.process](references/std-process.md),
  [std.tar](references/std-tar.md), [std.zip](references/std-zip.md), [std.compress](references/std-compress.md)
- **Network:** [std.Io.net](references/std-net.md), [std.http](references/std-http.md) (std TLS accepts an issuer that is not a CA: pin the certificate), [std.Uri](references/std-uri.md)
- **Concurrency, OS:** [threads, locks, groups](references/std-thread.md), [std.atomic](references/std-atomic.md), [std.os](references/std-os.md), [std.c](references/std-c.md)
- **Memory:** [allocators](references/std-allocators.md), [std.mem](references/std-mem.md)
- **Containers:** [ArrayList](references/std-arraylist.md), [HashMap](references/std-hashmap.md), [ArrayHashMap](references/std-array-hash-map.md),
  [MultiArrayList](references/std-multi-array-list.md), [SegmentedList](references/std-segmented-list.md) (removed), [linked lists](references/std-linked-list.md),
  [PriorityQueue](references/std-priority-queue.md), [PriorityDequeue](references/std-priority-dequeue.md), [Treap](references/std-treap.md),
  [bit sets](references/std-bit-set.md), [BufMap, BufSet](references/std-buf-map.md), [StaticStringMap](references/std-static-string-map.md), [std.enums](references/std-enums.md)
- **Text and formats:** [std.fmt](references/std-fmt.md), [std.json](references/std-json.md), [std.zon](references/std-zon.md), [std.ascii](references/std-ascii.md),
  [std.unicode](references/std-unicode.md), [std.base64](references/std-base64.md)
- **Math, time:** [std.math](references/std-math.md), [std.Random](references/std-random.md), [std.hash](references/std-hash.md), [std.sort](references/std-sort.md),
  [std.time](references/std-time.md), [std.Tz](references/std-tz.md)
- **SIMD:** [std.simd](references/std-simd.md), [hardware intrinsics](references/simd-intrinsics.md)
- **Crypto:** [std.crypto](references/std-crypto.md)
- **Tests, debugging:** [std.testing](references/std-testing.md), [std.debug](references/std-debug.md), [std.log](references/std-log.md)
