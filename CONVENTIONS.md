# zig-libs conventions

This file is the sole repo-rules document — every durable *rule* lives here.
Per-module design/threat-model lives in each module's `SPEC.md`.

## 1. Prime directives

1. **Model after a proven implementation in another language.** Every module names a
   reference impl (c-ares, nghttp2, Java BigDecimal, …) or a public spec/RFC. Mirror its
   design; do NOT invent novel algorithms from scratch. Correctness > cleverness.
2. **Performance + universality.** Design for parallelism/streaming where relevant (the
   `⚡` tag). Prefer zero-allocation hot paths, caller-supplied allocators, no hidden
   globals.
3. **Prefer std; build a dep only where std 0.17 has a real gap** (recursive-sublib
   rule, §5). `std.json`, `std.crypto.tls` (client), `std.compress` (flate/zstd decode)
   already exist — use them, don't reimplement.
4. **Every module is headless-verifiable.** Ship tests. Where a conformance/golden
   oracle exists (h2spec, fping golden-diff, RFC KATs, `nft --debug`), verify against it.
5. **Do NOT depend on `std.http.Client`** — its API churns; replacing that dependency is
   a reason this collection exists.

## 2. Hard invariants

- **100% pure Zig — no C, no libc, no external deps.** `build.zig.zon` dependencies stay
  empty; zero `@cImport`/`linkLibrary`, and no `.c` source in anything a module compiles.
  Two kinds of `.c` file do sit under `modules/` and are not violations, because no module
  build ever compiles them: data (`ebpf`'s `.bpf.c` provenance for its `.bpf.o`
  fixtures, see §9) and a foreign-toolchain instrument in `modules/<name>/tools/`, where
  §9 puts it (`dtls`'s wolfSSL peer, `hqc`'s and `uci`'s reference oracles). (A
  compile-time `builtin.link_libc` *type* branch that only adapts IF a consumer already
  links libc, e.g. in `procrun`, is not a violation — the module itself never forces
  libc.)
  - **0.16/0.17 gotcha:** there is no `std.Thread.Mutex`/`Condition` in this era — use
    `std.posix` primitives / an atomic spinlock. Don't reach for `std.c.*` either.
- **Zero-dep rule.** Any capability whose value is fundamentally **C-level** (a hardened
  SQLite wrapper's `sqlite3_set_authorizer`/`PRAGMA query_only`/`open_v2(READONLY)`
  enforcement, `libssh2`/`librdkafka` bindings, OPC-UA stacks) does **not** belong in the
  module set, even if a thin pure-Zig policy layer around it could. It stays in the
  **ADOPT** table (see the Non-goals section of README.md) and lives **consumer-side**, wired over the
  external binding by the application. zig-libs may ship the pure-Zig *policy/validation*
  half of such a thing, never the C enforcement half.
- **TLS = proxy-terminate / bring-your-own.** No module terminates TLS on a *stream*
  transport; the h2 stack (and anything else that wants TLS-terminated transport) takes an
  already-terminated stream via a BYO-TLS/ALPN seam. Revisit when std ships a native TLS
  server (gated on `std.Io`, ~0.18/post-1.0) or via an opportunistic spike; until then,
  this is the permanent shape, not a stopgap.
  **Datagram DTLS is deliberately outside this rule.** `dtls` ships a full RFC 9147
  DTLS 1.3 *server* (`Connection.serverInit` — PSK and cert modes, optional mutual auth,
  live-interop'd against wolfSSL), and that is not an exception grudgingly granted: the
  rule above exists because a TLS-terminating proxy is a mature, ubiquitous thing to put
  in front of a *stream* server, so shipping our own would duplicate hardened
  infrastructure for no gain. Neither half holds for datagrams — there is no equivalent
  DTLS-terminating front end to hand an association to, and `std.crypto.tls` has no DTLS
  at all, so a consumer has nothing to bring. The line is "don't reimplement what a proxy
  or std already does safely", not "no handshake code in this repo".

- **A cancellation is not a transport failure — never let it arrive as one.** `std.Io`
  cancelation does unblock a thread parked in a socket read, but the reason is erased on
  the way out: `std.Io.Reader.Error` is exactly `{ReadFailed, EndOfStream}` and cannot
  carry `Canceled`. The real cause survives only in the *concrete* reader's out-of-band
  field (`std.Io.net.Stream.Reader.err`, `std.Io.File.Reader.err`). So:
  - A module that **owns the fd** must consult that field before reporting a failure, and
    its transport error set must carry a `Canceled` variant. Collapsing everything into
    one `ReadFailed`/`TransportFailed` leaves a caller unable to tell its own cancelation
    from a dead peer.
  - A module that takes a **foreign** `*std.Io.Reader` must not guess — it has no
    concrete reader to ask. Document at its entry point that a cancelation reaches it as
    `ReadFailed` and that the caller who supplied the reader owns the recovery.
  - Datagram sockets are the easy case and must not be made hard: `Socket.ReceiveError`
    and `SendError` already include `Io.Cancelable`, so `error.Canceled` arrives intact.
    Flattening it there destroys information std handed over correctly.
  - ⚠ **A read timeout built on a raw `std.posix.poll` cannot see a cancelation at all.**
    `posix.poll` retries on `EINTR`, and a thread waiting in an unregistered call is never
    signalled by `Threaded` in the first place — so the wait runs to completion and the
    canceled read is reported as an idle round. Call `io.checkCancel()` once the wait
    ends, on both the timed-out and the failed path. (It *acknowledges* the request and
    reports it exactly once — convert it at the call site, never ask twice.) A raw
    `std.posix.read` is worse still: it is not cancelable at all, and must be routed
    through `std.Io`.
  - Prefer one exhaustive widener over scattered `catch return error.X` sites, and switch
    on `error.ReadFailed` explicitly rather than `else` — that way the *next* variant is a
    compile error instead of a silent mis-map.
  - `Timeout` / "nothing this round" and `Canceled` are three different things together
    with a real failure. Never fold any of them into another.
- **A cancelation must not leave half of a change on disk.** The file operations of `std.Io` are
  cancelation points: a task canceled between a write and the write that belongs to it stops there
  (found 2026-12-25 in seven modules: a poisoned database, a lock never released, a change applied
  twice). A module that keeps state on disk runs each step that must not stay half done under
  `io.swapCancelProtection(.blocked)`, restored by `defer`; it leaves cancelable only a wait for
  something outside it (the network, somebody else's lock); and it never swallows `error.Canceled`:
  where its error set has no name for it, `io.recancel()` keeps the request pending for the caller.
  A `catch continue` or `catch return false` around a file operation is where to look.

### 2.1 Zeroization of secret material

`std.crypto.secureZero` clears **the storage you name it on, and nothing else**. The compiler is
free to keep the same bytes in registers and stack spill slots, and no `secureZero` call can reach
those. A wipe therefore earns its line only where it removes a copy that would otherwise **outlive
the call**; where every copy dies with the call frame regardless, it removes one of an unknown
number of equally short-lived copies and buys nothing an attacker model can name. That asymmetry —
not "these bytes are secret" — decides each case below.

Classify the *storage*, then apply the rule. This is settled repo-wide; it is not re-decided per
module.

**Z1 — storage this module owns and knows the death of → MUST wipe.**
A copy of the *secret itself* in storage we control: a struct field, a heap buffer we allocate and
free, or a local holding a private key, a decrypted plaintext, or derived key material. Anything
that is a secret in module-controlled storage and is not on Z3's list below is Z1. Here we know
exactly when the secret dies, and the copy the wipe
removes is genuinely the long-lived one — a freed heap block goes straight back to the allocator
and on to unrelated code. Wipe in `deinit`/`wipe()`, or via `defer`; **register the `defer` before
the fallible call that fills the buffer**, never after it, or the error path skips the wipe. This
matches `std` (`Poly1305.final`, `Ghash.final`, and the plaintext-plus-tag wipe on AEAD
authentication failure) and the 46 modules here that already do it.

**Z2 — caller-owned storage → MUST NOT wipe; MUST document.**
A secret the caller passed in by value, or one we hand back inside a decoded struct
(`lnwire.UpdateFulfillHtlc.payment_preimage`, the static keypair `s` in `noise`). The module cannot
know when the caller is finished with it, so wiping is either a use-after-wipe for them or a no-op
on our own dying copy. The deliverable is a `///` sentence naming the field and stating that the
caller must `std.crypto.secureZero` it when done. `noise/src/state.zig:511-516` is the reference:
it wipes `e`, `ck` and `k`, deliberately leaves `s`, and says why. **A doc sentence is a complete
fix for a Z2 site** — do not "upgrade" it to a wipe.

**Z3 — the internal working state of a transform → NOT wiped, by convention.**
Hash chaining variables and message blocks, sponge/permutation state, AES round-key schedules:
storage that secret-derived bytes merely *passed through*. `std` takes exactly this position —
`sha2`, `sha3`, `blake2`, `blake3`, `hmac` and `hkdf` contain no `secureZero` at all (`hmac` keeps
a real MAC key in `o_key_pad` and still does not wipe it), while `keccak_p` and `ascon` expose an
**opt-in** `secureZero()` method that their own hash paths never call. We do not diverge: no wipe
inside the transform, and where a caller has a concrete reason to want one, expose an opt-in
`secureZero()`/`wipe()` on the state instead of charging every call for it. This is also where the
register/spill argument bites hardest — a compression function holds the chaining variables in
registers for its entire run, so wiping the struct afterwards clears the copy least likely to be
the one that leaks.

**A zeroization finding against a Z3 site is not a finding.** Cite this section and close it.

**Which build mode a heap wipe is actually for.** `std.mem.Allocator.free` runs
`@memset(bytes, undefined)` *before* it calls the vtable, so in Debug and ReleaseSafe every freed
block is already scrubbed to `0xaa` and a `secureZero` before `free` changes nothing. In
ReleaseFast that memset compiles to nothing — so the wipe is load-bearing in exactly one mode, and
it is the mode an integrator ships. Write the wipe; just do not claim the safe lanes prove it.

**What a Z1 wipe can and cannot be tested for.** A wipe of a *struct field* is testable in any
mode, and must ship with a test asserting the field is zero after `wipe()` — with a precondition
assert that the field was non-zero first, or the test passes vacuously
(`tenantkex/src/root.zig`'s `SessionKeys.wipe` test is the model). A wipe of a *heap buffer before
`free`* is testable only under `-Doptimize=ReleaseFast`, for the reason above: route the
allocation through a test-local allocator wrapper that inspects the bytes handed to `rawFree`, and
gate the test on `builtin.mode == .fast` (0.17 spelling of ReleaseFast) with `error.SkipZigTest` so the skip is visible
rather than a silent pass (`xmlenc/src/test_roundtrip.zig`'s `FreeScanner` is the model). A wipe
of a **stack local is not testable at all**, and no reviewer should ask for a red test on one: the
dead frame lies below the stack pointer, so any function that reads it must first build a frame
there — and in Debug/ReleaseSafe Zig initializes that frame's `undefined` locals to `0xaa`,
scrubbing the very residue the probe wants to see (measured: 2048/2048 bytes overwritten; in
ReleaseFast the residue is gone for a different reason, register and slot reuse). Z1 stack wipes
are justified by this rule and by review, not by a regression test. (A wipe of one named local
stays untestable; the dead stack as a WHOLE is not — see §2.1.1.)

### 2.1.1 Dead stack: pointers in, `out` params out, a burn at every entry point

Owner's decision 2026-10-08 ("the higher level"), applied to 60+ modules in ten waves. A secret
must not survive the call **in any frame** — the library's, std's under it, or the caller's:

- **D1 — secret inputs by `*const T`**, never by value: a by-value parameter is a copy in the
  CALLER's frame that the callee cannot reach.
- **D2 — secret results through `out: *T`**, never returned (and never inside an error union): the
  result slot and the error-union temporary are caller frames too. Zero `out` on the error path.
- **D3 — every public entry point that touches a secret runs its body under a burn**: the body one
  frame down (`burn.run(n, R, body, args)`, a `never_inline` call), then `burn.stack(n)` zeroes
  `n` bytes at that depth. `burn.zig` is copied per module (`hpke/src/burn.zig`; 16-byte vector
  stores, see its comment; `quic` and `quic-crypto` store 32 octets at a time over the same
  buffer, and `burn_test.zig` there looks where they clear). Private helpers keep their shapes — they run under the entry's burn.
- A std-shaped by-value surface may stay for compatibility when a safe twin `<name>Into` sits
  beside it; anything else that cannot follow D1–D3 says why in `// secret-api-ok: <reason>`
  directly above the `pub fn`.
- **D4 — a function that burns in its OWN frame (`defer burn…`) runs its secret work through a
  `noinline fn` or `@call(.never_inline, …)`** (owner's decision 2026-11-27). The burn zeroes only
  what lies below the frame it runs in; an inlined callee leaves its intermediates in the burning
  frame itself, above the burned region. Whether LLVM inlines a plain `fn` there depends on how
  many call sites the binary has, so a stack probe green in the full test binary can be red in a
  consumer's build (blindrsa `blindCore`, 2026-11-26: inlined with one call site, r⁻¹ 17.8 KiB
  above the burn). Outside its `defer` statements such a body calls only builtins, wipes, views
  (`asBytes`) and `noinline` functions; anything else (an indirect vtable call, a public table
  lookup) says why in `// burn-frame-ok: <reason>` on or directly above the call's line.

Held by two instruments: `scripts/checks/check-secret-api.py` (static, every gate: finds D1–D3
violations on the public surface by name and type, and D4 in every function of the module, kind
`burnframe`) and `testkit.stackprobe` (dynamic, ReleaseFast: a burn deep enough, no secret
input/output left in a frame above it).

**Scope: the dead stack on CPUs with AES instructions (owner, 2026-12-08).** The burns and
stack probes of this section are sized and checked for targets with AES instructions (x86-64
`+aes`, ARMv8 crypto extensions) — what every module lane compiles. On std's software AES
backend (a `-Dcpu=baseline` build, a VM hiding `aes`, MIPS, ARM without crypto extensions) the
dead stack is out of scope: no lane runs the probes there and their findings are not backlog
items. Measured on 2026-12-08 so the question need not be reopened: with `-Dcpu=x86_64` the
probes of ctap2pin, fss, hpke, megolm, mls, noise, oscore, sntp and a dtls CCM_8 KeyUpdate step
are red (burns sized for the hardware path, needle sets too small for the bitsliced context); no
consumer runs zig-libs AES on such a CPU. What was already done for that backend (`aesct`, the
soft burns of the AES family) stays. Reopen only as a decision, when a consumer ships AES to
such a target. **Not affected:** the constant-time measurement of the portable code path (the
`ctgrind portable` lane, owner 2026-11-18, `test.sh ctgrind-portable`) keeps measuring every
harness at `-mcpu=x86_64`, its `cpu=x86_64` rows of software AES included.

### 2.2 Where secret-bearing randomness comes from

`std.Io.random` is a CSPRNG **with a documented silent-degrade clause** — "seeded by
`randomSecure`, or a less secure mechanism upon failure" — and `std.Io.Threaded` honours it
literally: on `error.EntropyUnavailable` it seeds from a zeroed buffer plus an ASLR pointer,
`getpid()` and a clock. That failure is invisible to every test anything downstream could write.
`std.Io.randomSecure` is the fail-closed twin. The rule:

- **Draws that become secrets** — keys, private scalars, nonces/IVs, salts, session ids,
  ephemeral key material: `try io.randomSecure(buf)` where the signature already returns an
  error; [`entropy.fill(io, buf)`](modules/entropy) where it cannot. Prefer the former — `fill`
  aborts the process, which is right only when there is no error channel to use instead.
  `entropy.SecureSource` is the fail-closed `std.Random` adapter (`std.Random.IoSource` binds the
  degrading call).
- **Everything else** — jitter, backoff, tiebreaks, hash-table seeds, test fixtures: `io.random`.
  Do not pay a syscall, let alone an abort, for these.

Deliberate exceptions, which stay as they are:

- `ssh` and `bulletproofs` hand-roll a `getrandom(2)` loop that panics on failure. Same
  fail-closed posture, reached before `entropy` existed, and both are deliberately
  `platform = .linux` for it. Not a defect; do not open a task to migrate them.
- `sealedbox` and `xeddsa`'s KAT seams (`xeddsa.sign`'s `z`; formerly `signal`) use `io.random` **on purpose**: feeding a scripted stream
  into it is what makes their published vectors reproducible. A fail-closed draw there would
  delete the anchor.

A new module that draws a secret and does neither of the above is a finding.

### 2.3 Hash tables over keys somebody else chooses

`std`'s hash maps use a fixed seed, so keys chosen to collide turn every operation into a walk
over all of them. A **seeded** `std.hash.Wyhash` does not help: some keys collide under every
seed. A table whose keys come from a peer or a file MUST be one of:

- a `keyedhash` table (SipHash-1-3 under a secret key: `Key.random(io)` where there is an `Io`,
  `Key.local` otherwise);
- a sort with an `n log n` worst case (`std.mem.sort`, heap sort) instead of a table;
- capped at a count small enough that the quadratic cost does not matter, the cap stated in the
  SPEC.

What the module writes or returns must not follow the order of a keyed table. A test shows it
by counting work, not time. `scripts/checks/check-hash-maps.py` lists the tables left with the
fixed hash (string maps and sets, `AutoHashMap` over more than one number of 64 bits, contexts that
do not name `keyedhash`) and fails when a file gains one.

## 3. Naming & structure

- **`snake_case`, capability-based, no `zig-` prefix, no platform/role in the name** —
  `dns`, `http`, `decimal`, `netlink`, `ramcache`, `netaddr`. Zig naming does not cram
  platform/role/concurrency into the identifier; those are carried as **metadata tags**
  instead (§4), visible in the tag table, not the name.
- **Client/server split rule.** Split into `_client` / `_server` modules **only** when
  both are separate deliverables. Default = one module exposing both via submodules
  (e.g. `http.Client` / `http.Server`).
- **Internal casing.** Types → `TitleCase`; type-returning fns → `TitleCase`; other
  callables → `camelCase`; everything else → `snake_case`.
- **Recursive sub-libraries.** A module may need its own building blocks (e.g. `dns` over
  DoH wants http + tls + json). Rule: prefer Zig 0.17 std for a dep; only promote a
  sub-dependency to its own module when std has a *real gap* and it makes sense to own
  it long-term.
- **Repo shape:**

  ```
  build.zig            # registers each module by name + `test` / `test-<name>` steps
  build.zig.zon        # one manifest for the whole collection
  CONVENTIONS.md        # this file — all repo rules
  NOTICE                 # third-party DESIGN REFERENCES only — no license conditions
  modules/
    _template/           # copy to start a module
    <name>/
      src/root.zig        # SPDX line + `pub const meta` + API + tests
      README.md            # how to use — consumer-facing
      SPEC.md              # how/why built + threats — auditor-facing (module-local)
  ```

## 4. The `meta` tag vocabulary

Every `modules/<name>/src/root.zig` declares a `pub const meta` block — **this is the
canonical source of a module's metadata**; a module's README shows a *derived* view of
it, and SPEC.md does not restate it. Vocabulary:

- `targets`: **a claim `zig build check-portable` enforces, not documentation.** A
  non-empty, duplicate-free set drawn from `PortableTarget` (`build.zig`):
  - `.linux64` — Linux, amd64 or arm64. The collection's baseline: every module in
    `module_list` already proves this by existing (§6/§7 — tests green in all three
    release lanes on the native runner, plus the CI matrix's arm64 lane), so it is
    **mandatory in every module's set** and is never itself cross-compiled by the gate.
  - `.linux32` — 32-bit, **big-endian, soft-float** Linux, representative target
    `mips-linux-musl` + `mips32,soft_float` (taken verbatim from a downstream device
    agent's own cross-compile probe: an ath79 24Kc has no FPU, so soft-float is
    load-bearing here, not a default). Named as that
    specific architecture rather than a wider "any 32-bit Linux" class on purpose: endianness is a
    defect class a little-endian 32-bit probe (wasm32, i686, mipsel, arm) cannot catch — a
    module with an implicit little-endian assumption in a multi-byte wire field passes
    every OTHER lane here (all little-endian, all but this one 64-bit) and only breaks on
    a real big-endian target. A wider class would let a module pass on a little-endian
    32-bit probe and claim readiness for the big-endian target it was never actually
    built for — an unverified claim wearing a verified one's label, which is what this
    schema exists to stop doing.
  - `.windows` — `x86_64-windows-gnu` (a downstream GUI bridge ships a DLL there).
  - `.wasm32` — `wasm32-wasi` (qr/qrscan's static-footprint use case; wasi supplies the OS
    surface the default test runner needs while keeping 32-bit pointers — see
    `build.zig`'s `check-portable` comment for why wasi and not freestanding).

  **This is a claim about what the gate has checked, not about where the code might
  incidentally run.** Declare a target only once `zig build portable-<name>-<target>`
  either passes or is added to `scripts/checks/portable-known-failures.tsv` with the real
  compiler error as the reason — never because the code "should" work there. A module
  that never intends a target (raw `std.Thread`/libc/`std.os.linux` use with no wasm or
  embedded audience) simply omits it; that is not a defect and does not need a baseline
  row. `check-portable` fails on either direction of drift: a declared target that is not
  swept, and a declared-and-swept target whose compile is red without a baseline entry.
  A module with no `.targets` field at all (or one missing `.linux64`) fails the gate —
  "undeclared" is not read as "any", the confusion this schema replaces.

  **What a declared target covers: the tests AND the whole public surface.** Each declared
  pair compiles twice — the module's test binary, and the same forcing root
  `check-pubfn-reach` uses on the native target, which takes a reference to every
  non-generic public declaration. Without the second compile the claim silently shrinks to
  "the part of the module some test happens to call compiles there", because Zig analyses
  a body only when something references it (measured on native, 2026-08-21: 403 of 9626
  public functions are reachable from no test). Demonstrated on `decimal`, 2026-08-22, with
  a `pub fn` no test calls whose body fails to compile for Windows: `zig build test-decimal`
  green, `check-pubfn-reach` green (the body is fine on Linux), the pair's test compile
  green — only the pair's forcing compile red.
- `platform`: `.any` (cross-OS) · `.posix` · `.linux` (raw syscalls / no-libc — a
  conscious ceiling, not a bug). **Historical/descriptive only as of 2026-08-18 — not
  gate-enforced.** It predates `targets` and conflated two different claims (where a
  module's author *intends* it to run, versus where anyone has *proven* it runs) into one
  field consumers read as the latter; measured proof was 41 `.any` modules failing to
  cross-compile for Windows and 64 failing for wasm32 while all of them claimed `.any`.
  `targets` is the enforceable claim now. `platform` is kept, unchanged, because ~40
  existing SPEC.md/README.md/root.zig doc-comment references quote it in prose (grepped
  2026-08-18 — all prose, no machine reader besides the removed `declaresAnyPlatform` in
  `build.zig`); a new module may still set it for that coarse, human-facing description,
  but `targets` is what a consumer should trust and what CI checks.
- `role`: `.client` · `.server` · `.codec` (pure wire, no I/O) · `.both` · `.util`.
- `concurrency`: `.reentrant` (no shared state — safe if not shared) · `.threadsafe`
  (internally synchronized) · `.single_owner` (one thread/loop owns the state, lock-free)
  · `.blocking`.
- `model_after`: the proven implementation in another language mirrored rather than
  invented from scratch (e.g. "c-ares", "Java BigDecimal", "nghttp2 + h2spec").
- `deps`: sibling modules / std it builds on.

### 4.1 Libraries — which `lib` a module belongs to

The repository is `zig-libs`, **plural**. The singular is a **lib**: one of six
groupings a consumer actually shops in — `web`, `net`, `storage`, `crypto`, `format`,
`os`. Membership is written on the `module_list` entry, not in `meta` and not in README
prose:

```zig
.{ .name = "x509", .libs = &.{ "crypto", "net" }, ... },
```

- **First entry is primary** and must equal the README catalog section the module's row
  is printed under. `check-catalog` holds the two to agreement in both directions — move
  the row or change the field alone and the build fails.
- **Further entries are the point of the plural.** A module can be worth reaching for
  from more than one lib, and saying so is how a consumer on `net` learns that `x509` is
  also theirs. `zig build gen-libs-table` renders them into README's *Libraries* table.
- **No default.** Copying `_template` leaves a wrong answer rather than no answer, which
  the gate catches; an unfiled module would slip through silently.
- **Generated, not merely checked.** `zig build gen-catalog` moves a module's catalog row
  under the section its `.libs[0]` names and rewrites the row's Deps cell from `.deps`.
  Edit the field, run it, commit — the README follows. A guard that keeps two lists in
  sync is an admission that they should be one list; `check-catalog` stays as the
  tripwire, but the arrangement now has an authoritative source rather than a twin.
- **The whole catalog is generated, prose included.** Each row's description and Platform
  cell come from the module's own `meta.doc` / `meta.platform_note`; the section comes
  from `.libs`, the Deps cell from `.deps`. `README.md` holds no catalog fact of its own.
- **Where each thing lives, and why those two places differ.** Prose lives with the
  module because it goes stale when the code changes — which is the moment someone is
  looking at it. The taxonomy lives in `module_list` because a misfiling is only visible
  next to its neighbours; that is not hypothetical, `testkit` sat under *Networking* for
  months while the grouping was README prose nothing checked. Putting the 30 KB of blurbs
  in `module_list` instead would drown the one property that list has: a taxonomy has to
  be readable at a glance.
- **Rows are alphabetical**, so ordering is not a third hand-maintained fact.
- **A module appears in every library it is tagged with** — once in its own section, and
  again under *Also worth reaching for from …* in each other, with its home in brackets.
  That is what the many-to-many tag is for: a consumer browsing `net` sees `x509` there,
  with its description, rather than a cross-reference to follow.

**Why here and not in `meta`.** This is a hand-written note about where a module
*belongs*, not a property of its code, and a taxonomy is reviewed as a **list**: you only
notice something is filed wrong by seeing its neighbours. That is not a hypothetical —
the same taxonomy lived in README section headings for months with nothing checking it,
and `testkit`, a test-only harness, sat under *Networking* the whole time.

**What is NOT checked.** The extra tags have no oracle: "would be useful for" is a
judgement, and gating it against, say, the dependency graph would only re-derive what is
already in `deps` while pretending to verify the judgement. Sixteen modules had a
dependency edge crossing a lib boundary and that is where the initial extra tags came
from, but the field is not limited to that evidence.

### 4.2 Consumer build options

(2026-10-17, knobs so far: `rsa-max-modulus-bits`, `ct25519-base-comb`, `montint-asm-unroll`, `ssh-gex-max-bits`, `dns-doh`; later `dns-dot`, `dns-idna`, `http-tls` and others — `zig build -h` lists them all.) A consumer **application** may tune a
module for code size at build time:

```zig
const libs = b.dependency("zig_libs", .{ .target = target, .optimize = optimize, .profile = .small });
// or one knob:                        .{ ..., .@"rsa-max-modulus-bits" = 4096 }
```

Rules:

1. **The default is what the grade is measured on** — speed and security. A consumer who
   sets nothing gets exactly what the catalog claims; adding a knob never changes the default.
2. **A knob trades speed or capability for size — never safety.** Constant time,
   zeroization, input limits and verification are not knobs. A capability cut fails
   loudly (an error, or a `@compileError` for an invalid value), never silently.
3. **Two levels.** `-Dprofile=default|small` is global; `-D<module>-<knob>=…` overrides
   what the profile derives. Each module decides what `.small` means for itself; a module
   without a trade-off ignores the profile.
4. **Only the application sets them.** A library depending on zig-libs passes none: a
   different argument set creates a second zig-libs instance in the build, i.e. two copies
   of every shared module.

**How to add a knob** (checklist):

- `build.zig`: one `zl_options.addOption(?T, "<module>_<knob>", b.option(T, "<module>-<knob>", "…"))`
  next to the existing ones. `zl_options` is already imported by every compilation of a
  module's own sources (published module, test root, cross-compiles, bench graph, ctgrind
  harnesses). Do not compile module sources by path from a standalone build: it
  has to mirror the deps and `zl_options` by hand and breaks on every new one (the http
  size probe did, 2026-11-23; it is now the root step `http-sizeprobe`).
- The module: `const zl_options = @import("zl_options");` and ONE `pub const` resolving
  `zl_options.<module>_<knob> orelse switch (zl_options.profile) { … }`, with a
  `@compileError` for values outside the supported range (see `rsa.max_modulus_bits`).
- Tests that pin the default value branch on the resolved constant: under a lowered value
  they assert the refusal instead (rsa's 8192-bit KAT). Test the extremes once:
  `scripts/modtest <m> -Dprofile=small` and `-D<module>-<knob>=<min>` before committing.
- SPEC § "Build options": the knob, its range, what `.small` picks, the measured gain
  (sizeprobe or `nm --size-sort`), what the consumer loses. CHANGELOG entry.
- A size probe `modules/<m>/tools/sizeprobe.zig` (a minimal consumer of the published module)
  and a floor row in `scripts/checks/small-size-expected.tsv` (about half the measured gain,
  `scripts/checks/small-sizes.sh --measure`). `check-build-options` (in `checks-fast`) refuses a
  module that reads `zl_options` without SPEC section, probe or floor.
- Dependents: a module whose tests use the capability (e.g. `tlsclient` with an 8192-bit
  certificate) must branch the same way before the knob is used under `.small` across the
  closure.

**The `small` lane** (CI full/tag/dispatch, `small amd64`; `scripts/test.sh small`): runs
`-Dprofile=small` at ReleaseSafe over every module that reads `zl_options` and every module
depending on one (computed from `module-graph`), then `small-sizes.sh` holds each probe's
ReleaseSmall gain to its floor. Every other lane stays on the default. A stamp's lane key
includes the zig arguments, so the lane keeps stamps of its own. Candidates for further knobs,
with measurements and notes, are in each module's SPEC § Backlog (entries titled
"Build option: …": montint, ssh, tlsclient, x509, ed448, tz, brotli, zstd, p384, p521).
`scripts/checks/ctgrind.sh` takes `CTGRIND_ZIG_ARGS="-Dprofile=small"` for a one-off constant-time
run of a non-default build (the expected table pins the default only).

## 5. Doc ownership — single source of truth

One fact lives in exactly one place; everywhere else links to it, never restates it.

| Fact | Lives in | Everywhere else |
|---|---|---|
| meta tags (platform/role/concurrency/model_after/deps) | `pub const meta` in `src/root.zig` | README shows a derived view; SPEC does not restate |
| which **library** a module belongs to | `.libs` on the `module_list` entry in `build.zig` | README's *Libraries* table and the catalog section a row is printed under are both **generated** from it — `zig build gen-libs-table` + `zig build gen-catalog` |
| a module's sibling deps | `.deps` on the `module_list` entry in `build.zig` | the README catalog row's Deps cell is **generated** from it (`gen-catalog`), and so is `meta.deps` in `root.zig` (`zig build gen-meta-deps`, since 2026-08-23 — it was the last hand-written twin of this fact, kept in step by `check-catalog` alone). The trailing comment on that line is **not** generated: it says why the dep is there and exists nowhere else |
| one-line module purpose | `meta.doc` in the module's `src/root.zig` | the root `README.md` catalog table is **generated** from it (`zig build gen-catalog`) |
| the catalog's Platform cell | `meta.platform_note` in the module's `src/root.zig` | same — generated |
| paragraph purpose + API + import + verify steps | `modules/<m>/README.md` | — |
| design & invariants, threat-model, verification detail, per-module backlog | `modules/<m>/SPEC.md` | — |
| what is open (tasks, deferred, planned) | `## Backlog / deferred` of `modules/<m>/SPEC.md` — open items only | finished work is CHANGELOG + git; its design lives in SPEC's design sections or the README, never as a struck or "DONE" Backlog item |
| what is refused, and why | `## What is deliberately not done` of `modules/<m>/SPEC.md` — once | *Compared with* names the refusal and points there; README's `## Not provided` names it in one line |
| how the module is verified | `## Verification` of `modules/<m>/SPEC.md` — the CURRENT test classes, oracles, fuzz drivers, ctgrind rows; no dates, no test counts | the card's `**Audit:**` line carries the current review/mutation score; README's `## Verification` says how to run |
| audit history (dated reviews, mutation runs, equivalent-mutant arguments, first-run findings) | nowhere in this repository: git history and the module CHANGELOG | SPEC states only the current state and the card's score — a dated diary in SPEC is how a reader lost the current state (doc audit, 2026-11-20) |
| license attribution / provenance | `modules/<m>/NOTICE` — the root `NOTICE` answers only whether the library AS A WHOLE is still plain MIT, and names no module | README/SPEC only point to it, never restate the terms |
| which modules have a LIVE external peer | `.live` on the `module_list` entry | `zig build module-graph` publishes it; the shell scripts derive theirs from that, never a list of their own |
| which modules have a constant-time harness | `modules/<m>/src/ctgrind_harness.zig` **existing** | derived — build.zig scans for it, `module-graph` publishes it, `scripts/checks/ctgrind.sh` reads it from there |
| standalone consumer applications | `example-apps/<name>/`, declared in `example_apps` in `build.zig` | `scripts/check-apps.sh --run` builds each against the working tree with `--fork` and then RUNS its `smoke.sh` (required, and it must be executable) in BOTH `ReleaseSafe` and `ReleaseFast` on every run, and `--pinned` builds each from its manifest — fetch by URL and hash — on a tag ref, where the pin and the commit are the same content. Both are blocking (`consumer` job). An app's source is written against the TREE; the pin is for the downloader, a tag being the only ref that carries the all-lanes-green claim. An app importing exactly one module discharges that module's §7.2 obligation |
| what a consumer receives when they fetch this package | `build.zig.zon`'s `.paths` | `zig build check-package` requires `LICENSE` and `NOTICE` to be in it — a file outside `.paths` is visible on GitHub and absent from every fetched copy |
| all repo rules | this file (`CONVENTIONS.md`) | — |
| module catalog | root `README.md` table | — |

**When does a module need a NOTICE?** A public spec/RFC is not a copyrightable work (merger
doctrine — implementing one, however closely, is not "derived from" anyone's code). A module that
is pure clean-room-from-spec, with no third-party source ported and no third-party implementation
studied as a design reference, needs **no NOTICE at all** — its RFC/spec citation lives in the
module's own SPEC.md instead (see whois/rdap/tar). A **design reference** — a named third-party
implementation consulted for behavior/algorithm/API shape without copying source — is recorded at
the module too, in its README `Provenance:` line or, when the argument needs paragraphs, in a
module-local provenance note. Those are provenance records, never license conditions. (Design
references lived in the root NOTICE §2 until 2026-08-14, where they had grown to ~1000 lines
indexing 84 modules; that is no longer a destination.)

**Required attribution goes in the module, not the root.** If a module ports third-party source,
its license terms are reproduced in `modules/<name>/NOTICE`, beside the code that owes them, so the
notice travels with the module (see `falcon`). Never add such an entry to the root NOTICE: keeping
the root free of redistribution conditions is what lets zig-libs be consumed as plain MIT.

**What the root `NOTICE` is for, since 2026-09-06.** Exactly one question — is the library AS A
WHOLE still plain MIT? — and the rule that keeps the answer true. It names no module. It used to
carry a §1 list of the twenty-six condition-bearing `modules/<name>/NOTICE` paths, maintained by
hand and gated by `check-catalog`; the list is gone, because a module's third-party material is the
module's legal question and the module's own NOTICE discharges it. Restating which modules those
are turned the file into an index of other people's obligations rather than an answer about the
library, and made every new attribution file a two-file edit whose second half nothing but the gate
remembered. **Copyleft in shipped code — GPL/LGPL/AGPL, or anything else that would attach its
terms to the distribution as a whole — is a DEFECT, not a paperwork item:** it is removed, not
documented, and there is no entry anywhere that would make it acceptable. `zig build check-copyleft`
enforces that by reading each shipped file's own licence declaration (an `SPDX-License-Identifier:`
naming a copyleft licence, or an FSF grant paragraph) rather than the string "GPL" — naming a
copyleft licence is not the defect, being under one is. `modules/ebpf`'s `_license = "GPL"` BPF
verifier strings and `modules/poseidon`'s LGPL-3.0 circomlib oracle are the two cases in this tree
that a string search cannot tell from a violation.

**Two kinds of `modules/<name>/NOTICE`, and the first line says which.** A module-local NOTICE is
either

| First line | Kind | Meaning |
|---|---|---|
| `<name> — third-party attribution` | **condition-bearing** | ported source/data; its terms are reproduced here and travel with the module |
| `<name> — provenance note` | **record only** | a design-reference record kept beside the module |

A provenance note is the right home when a module's provenance is long enough to drown a README —
the self-contained crypto/protocol modules run to hundreds of lines each (`bls12_381` is over 800).
It is a placement choice, nothing more: a provenance note **must not** carry any condition. That
first line is now the ONLY discriminator, and it does real work: with the root §1 list retired,
`head -1 modules/*/NOTICE` is how a consumer enumerates what they owe, so a wrong or missing first
line is no longer a duplicate of a list somewhere else — it is the whole answer. `zig build
check-catalog` holds every module NOTICE's first line to exactly one of the two shapes above, and
holds every `` `modules/<x>/…` `` path cited from any NOTICE to a module that exists.

Because that first line already states, for the whole file, whether a condition travels with the
module, it also answers the copyleft question for a provenance note: naming an upstream's GPL/LGPL/
AGPL licence there is the design-reference record §0 of the root NOTICE asks for, and carries
nothing. An **attribution** file makes the opposite declaration — "this module ships third-party
material under these terms" — so if such a file also names a copyleft licence, nothing yet says
which side of the line that licence falls on. Those files must say so in one stated line:

    **Copyleft:** NONE-SHIPPED — <why nothing under that licence is in this repository>

`NONE-SHIPPED` is the only value that passes; `SHIPPED` is accepted by the parser precisely so that
declaring it fails the build with the policy's own words, rather than being unsayable and therefore
unnoticed. `zig build check-copyleft` checks it. (Same shape and same reason as `**Fuzz
exemption:**` in a module's SPEC/README: one stated line in the module's own file, with the argument
in the prose after it — not a repository-level table of one row.)

**Never justify placement by pointing at a sibling.** Cite this section instead. Chained
"same placement as the sibling X/Y/Z modules" reasoning is how the practice drifted for 38 modules
without anyone deciding it, and how the root NOTICE came to claim one module carried its own file
while four did — the drift that finally retired the list.

Running an installed third-party binary purely as a black-box compatibility
test oracle (e.g. diffing output against `tar`/`nft`) is neither of the above and needs no entry.

**Non-overlap rule:** README answers "how do I use this" (consumer altitude); SPEC
answers "how/why was this built, and what could go wrong" (auditor altitude). README keeps no
deferred, backlog or roadmap list of its own (one `## Not provided` line pointing at SPEC), and SPEC keeps no
`Status` section restating `meta` (both drifted in every module that had one). A module's
purpose is a full paragraph in the README and only a title + link back to the README in
SPEC. Seed/provenance detail lives in `NOTICE`; README/SPEC merely reference it (a short
`Provenance:` line pointing at the NOTICE entry, not a restatement of it).

**On length (they answer different questions, so neither is "the longer doc"):** a
README's length tracks the module's **API surface** — a rich module (`http`, `jwt`) has a
long README full of usage; a small one has a short README. A SPEC's length tracks its
**design/threat complexity** — a module that is simple to reason about has a short SPEC,
even if its API is large. So a big README + a terse SPEC is normal and correct; do **not**
pad a SPEC to match a README (or vice-versa). The SPEC is a focused auditor/design
reference, not a re-explanation of everything the README already covers.

## 6. How to add a module

1. `cp -r modules/_template modules/<name>`, fill `src/root.zig` (SPDX line first,
   `pub const meta`, public API + doc-comments, tests — the template's placeholder
   test **fails on purpose** until a real one replaces it) and `README.md` (incl. a
   `Provenance:` line). Add a `SPEC.md` for anything with a real threat model or
   non-obvious design invariant.
2. Add `.{ .name = "<name>", .libs = &.{ "<lib>" }, .deps = &.{ "dep1", ... } }` to
   `module_list` in `build.zig`. `.libs` has no default, so this is a decision, not a
   box to leave empty — see §4.1.
2b. Fill in `meta.doc` (the catalog's one-line entry) and `meta.platform_note` (its
   Platform cell) in `src/root.zig`. `_template` ships both **empty on purpose** — a
   skeleton must not pass off a plausible placeholder as a catalog entry — and
   `check-catalog-table` (and `gen-catalog`, which refuses to render one) rejects an
   empty one, so forgetting is loud rather than silent. Not `check-catalog`: that step
   returns 0 on an empty `meta.doc`, and this line named it wrongly until 2026-08-23. The
   README catalog row is rendered from these; never write it by hand.
3. **Multi-file modules:** add every new submodule to `root.zig`'s `test { _ = …; }`
   aggregator — a bare `pub const x = @import("x.zig")` re-export does **not** pull `x`'s
   tests into the test binary (the dark-tests rule; it hid 92 never-run tests before it
   was caught). Verify with the gate, not by hand: `zig build check-dark-tests
   -Ddark-module=<name>` (or `scripts/lib/dark-tests.sh <name>`) requires the declared count to
   EQUAL the `(N total)` field of the run-test summary line. `scripts/test.sh` runs the same
   check over every module, reading the `--summary all` output its own suite already
   produced. Do not reconstruct this by hand: the obvious `cat modules/<m>/src/*.zig | grep
   -c '^\s*test '` is not recursive (it misses `src/testdata/*.zig` and any other
   subdirectory the compilation does analyse) and invites comparing against the *pass* count
   rather than the total, which is exactly the bug that let `ratelimit` report `18/18 passed`
   with 3 tests dark. See `scripts/lib/dark-tests.sh`'s header for why this must ask the compiler
   instead of matching source statically.
4. `zig build test-<name>` (per module) and `zig build test` (all) — green in **both
   release lanes**: `-Doptimize=ReleaseSafe` and `-Doptimize=ReleaseFast`
   (§7.1 says what each one proves that the other cannot); `zig fmt --check
   modules/<name>` clean.

   > **Install the commit-time formatting guard once per clone:**
   > `git config core.hooksPath scripts/hooks`
   >
   > It refuses a commit whose **staged** Zig/ZON blobs are not `zig fmt` clean. Three
   > format gates already exist (`test.sh all`, `test.sh changed`, CI), and all three are
   > gates you have to remember to reach — `a23a933` is what that costs. Formatting drift
   > cannot change behaviour; what it breaks is a gate, and a gate that reddens for a
   > reason nobody caused on purpose is one people learn to ignore. `--no-verify` bypasses
   > when you mean it.
5. Update the root `NOTICE` with any third-party design reference + its license. If you
   actually ported third-party source, its terms go in `modules/<name>/NOTICE` instead —
   never in the root file.
6. Fill in the `CHANGELOG.md` the template ships (a dated `New module:` entry). It is
   required from the module's first commit and `zig build check-changelog` fails without it
   (§8). Nothing needs adding to the root `CHANGELOG.md`: it carries no per-module index
   (removed 2026-08-14, §8).

7. If either trigger in §7.2 fires — 25 or more `pub fn`, or a public `init` plus three
   or more `self` methods — write `modules/<name>/example/main.zig`. Nothing to
   declare: the file itself is the declaration, and `build.zig` picks it up from the
   tree. `zig build example-<name>` builds it alone, `zig build run-example-<name>`
   links and runs it — do that, under a leak-checking allocator, because compiling
   an example is not what examples are for. `zig build check-example-rule` fails a
   module that owes one and has none.

`modules/_template/README.md` carries the complete step-by-step list, including the two
things this narrative does not repeat because a gate owns them: the root README catalog row
+ module count (`zig build check-catalog`) and the module's own anchor grade in its SPEC.md.

### 6.1 Test-only dependencies

A module a consumer imports must not carry a test harness. Use `test_deps`, not `deps`:

```zig
.{ .name = "netlink", .test_deps = &.{"testkit"} },
```

`build.zig` then compiles the tests against a second module object with the extra
imports; the object `b.addModule` publishes never sees them. They still appear in
`module-graph`'s deps column, because that graph answers "what must be re-tested when
X changes" and a test-only import is a real answer to it.

**`zig build check-testonly` is what makes the claim true rather than aspirational.**
Zig analyses container-level decls lazily, so an unused `@import("testkit")` sitting in
a module's non-test code is never looked at and no ordinary build notices — verified by
planting `pub const leaked_probe = testkit.verbose_skip_env;` in `netlink`, after which
every dependent still built green. The step forces the analysis with a consumer-shaped
probe. It is part of `zig build test`.

Reach for [`testkit`](modules/testkit) rather than writing a local helper when one of
its pieces fits, and **only add to testkit what is already duplicated** — every entry
there replaced at least 18 copies. Anything that legitimately differs per module
(netns setup, capability probing) stays local: a shared abstraction over those hides
the distinctions that make the skips correct.

## 7. Verification harness per module type

- **Protocol codecs** (`icmp`, `dns`, `l2disco`, `http` h2): golden bytes / **h2spec**
  for h2 / RFC known-answer test vectors where the spec publishes them.
- **Syscall/netlink/raw** (`netlink`, `rawsock`, `wireguard`): a network namespace
  (`unshare -rn`).
- **Loopback sockets** (`http`, `mqtt`, `iec104`, … — `.loopback` in `build.zig`): this
  repo's lanes run them under `scripts/lib/netns-run`, a private namespace as the calling
  user, so the host's conntrack, firewall and ports are not part of the test (2026-10-01).
  A test that cannot get a loopback socket gives up with `testkit.loopbackSkip`, which
  fails there instead of skipping. Nothing in a module may NEED the namespace:
  `zig build test-<name>` stays runnable on plain loopback by anyone, without privileges.
- **Pure logic** (`decimal`, `datefmt`, `ramcache`, `finstats`): unit tests +
  property/round-trip.
- **Clients** (`dns`, `whois`, `rdap`, `http` client): a live round-trip against a real
  server when the network is available, plus offline unit tests on parsing.
- **`testkit`** is the shared harness for what is genuinely duplicated (KAT hex decoding,
  golden byte-comparison, the verbose-skip convention); it is wired via `test_deps`, so it
  never reaches the module a consumer imports (§6.1). Anything that legitimately differs per
  module — netns setup, capability probing, fake clocks — stays hand-rolled locally.

### 7.2 Consumer examples — when a module must ship one

A module's own tests live inside the module. They therefore cannot notice the one class
of defect that only shows up at the import boundary: a type needed to call the API that
the root never re-exports, an error nobody outside can name, a config default that does
not work, memory handed to a caller with no way to release it. Nothing in a green test
run says the published API is *sufficient*.

`modules/<name>/example/main.zig` is that missing consumer, and `zig build check-examples`
compiles it against the **published** module — declared `deps` only, no `test_deps`, no
private declarations. `zig build example-<name>` builds one on its own.
`zig build check-example-rule` **fails a module that is over either trigger below and
has no example at all** — otherwise the scope below would be a list picked by hand once,
and the next module to cross the threshold would cross it silently.

**A module ships an example when either trigger fires:**

* **Size — 25 or more `pub fn`.** Past that, the surface has an assembly order, and
  assembly order is what an outside caller gets wrong first. Every defect this gate has
  found so far was in a module over the threshold.
* **State — a public `init` plus three or more methods on `self`.** Here the sequence of
  calls *is* the API, however few functions there are, and a test that drives the sequence
  from inside proves nothing about whether an outsider can.

**Deliberately not a trigger: "the module allocates."** It fires on roughly half the
collection, and the ownership contract it worries about is already provable from inside
with `std.testing.allocator`. What is *not* provable from inside is a leak masked by an
arena — a module whose own tests allocate from an `ArenaAllocator` cannot distinguish a
function that frees its scratch from one that does not. That is a test-allocator problem,
not an example problem; an example is an expensive way to reach it.

**Equally not a trigger: "another module in this collection already imports it."** That
was the original rule and it selected against complexity — it exempted the ten largest
modules here, because size and in-collection reuse correlate. This workspace ships source
to integrators it never meets; an in-repo importer is a late check on the loudest
mistakes, not a substitute for the first outside caller.

The trigger counts are textual and line-anchored (`pub fn` must start the line), so a
signature that wraps its first parameter onto the next line is undercounted. That error
is one-directional on purpose: the gate can ask for fewer examples than the rule does,
never more, and a build script that parsed Zig to do better would be a second
implementation of the language.

Write the example as the smallest *coherent* thing a real caller does — parse a real
frame, drive a handshake to completion, run the state machine through its states — not a
tour of every function. If the module allocates, allocate from `std.heap.DebugAllocator`
and panic on `.leak`, so the example is also a leak detector. Handle at least one error by
name — unless the module's public surface is genuinely infallible, which three of them
are (`ramcache`, `liveness-hyst`, `isis-dis`); there, exercise the effects instead of
inventing a failure. `modules/l2disco/example/main.zig` is the reference for register and
length.

If writing the example needs something the module does not publish, that is the finding:
fix the module, do not reach around the boundary.

### 7.1 Optimize modes — what each CI lane proves

This workspace ships **source**, never a binary. The optimize mode of the artifact is
the integrator's decision, made in their build; we have no deployment to hold an
opinion about. Our modes exist purely to test, benchmark and prove the code, and each
lane proves something the others cannot:

| Lane | What it proves |
|------|----------------|
| default (Debug with LLVM, heavy modules at `ReleaseSafe`) | correctness with every safety check armed, fast enough to run on each change (CI push lane). Every compile step uses LLVM unless `-Dselfhosted`; the self-hosted backend is for the edit loop only and no lane uses it (2026-09-29, which also dropped the compile-only `-Dstrict-debug` lane: after the switch it compiled nothing the push lane does not) |
| `-Doptimize=ReleaseFast` | the code is free of undefined behaviour that the safety checks would otherwise mask, and of anything that only holds because of them |
| `-Doptimize=ReleaseSafe` | the combination the other two never form — optimisations *and* safety checks armed. Not a formality: it is the lane that caught the only real defect of 2026-08-12 (a use-after-scope) while Debug and ReleaseFast both passed it by luck (`f88a102`). Integrators build in all three, so all three must pass |

**⛔ Nothing measured under valgrind may be a Debug build.** Debug is the only mode
whose default backend is Zig's self-hosted x86_64 one, and valgrind's DWARF reader
cannot parse the `.debug_line` it emits — measured 2026-09-08 (Zig 0.16; not re-measured on 0.17.0) on a ten-line program with
no inline asm and no `std.valgrind` call: 35 159 `Badly formed extended line op` warnings
with `-fno-llvm`, **0** with `-fllvm`, and the release modes break identically when forced
`-fno-llvm` (48 395 / 37 369), so it is the backend and not the mode. The cost is not lost
attribution but WRONG attribution: on the same harness, `ReleaseFast` and `ReleaseSafe`
resolve 100 % of frames to `(file:line)` and Debug resolves 42.4 %, of which 51 of 60 carry
the wrong line. This is why `scripts/checks/ctgrind.sh` measures no module in Debug. Details, and
the two blind oracles that make this easy to misdiagnose, in `scripts/README.md`
§ "Constant-time harnesses (ctgrind)".

**Secret base-point work is measured in a program that does only that.** std 0.17's P-256 / P-384 field addition is
compiled to a branch on a secret bit only where every point multiplication in the program is a base-point one. A
ctgrind row whose harness also multiplies another point (ECDH, a verify) can therefore be clean while a key load or a
signature alone is not.

**A note worth passing to integrators** (belongs in module docs where a parser is
exposed, not enforced here): every parser that touches bytes it did not produce is
held to a "never panic on arbitrary input" threat model, backed by **526 fuzz
harnesses across 171 modules** (counted 2026-09-18). Those harnesses assert that arbitrary input never trips
a safety check — an assertion that only carries meaning in a build where the checks
exist. Compiled `ReleaseFast`, the bound the fuzzer proved untripped is simply gone,
and the input that would have panicked reads out of bounds instead. So the fuzz corpus
is evidence about a Debug or `ReleaseSafe` build of the consuming binary, and says
nothing about a `ReleaseFast` one. What an integrator does with that is their call.

## 8. Versioning, releases & spin-offs

- **Dated tags, not semver, cut by a scheduled run** (owner, 2026-11-02, replacing "a tag is
  cut when asked, never because a run happened to be green"). A release = a git tag
  `YYYY-MM-DD` and its GitHub Release, and the ordinary route to one is:

      every other day: anything new on main since the last tag?  no -> nothing runs, no red
                       -> the FULL CI matrix over main, at one commit
                       -> red:   no tag; one open issue names the lanes and modules; no retry
                       -> green: that commit's child, holding only the example-apps pins, is tagged
                       -> the apps build through their pins, as a downloader's would
                       -> green: a Release from the tag's own message. Only now is the tag final
                       -> red:   the tag is WITHDRAWN, no Release

  **Why it stopped waiting to be asked.** Tags stalled at `2026-10-19` with 555 commits on
  main: a hand-cut tag cost a second matrix run and a page of prose, so it kept not happening,
  and consumers kept pinning something ever older. The old rule's fear, tags cut by a green
  run several times a day, is answered by the schedule. The claim did not get cheaper:
  a scheduled run sets `ZIGLIBS_STRICT_STAMPS=1` (volatile stamps do not count, every interop
  anchor is re-taken) and runs the apps with `check-apps.sh --run`. What
  stamps skip there is what a green stamp already proved at that fingerprint
  (`scripts/README.md`, *Stamps*), and each `modules`/`examples` lane is three jobs by primary
  lib. A tag pushed with `GITHUB_TOKEN` starts no workflow, so there is no second matrix.
  A run with nothing new is skipped by comparing HEAD with the newest date tag's merge base.

  **Live by a switch.** `AUTO_TAG_LIVE` in `ci.yml`, on since 2026-11-02: the owner chose to go live without a dry run and fix what shows up. Set it to `"0"` to stop tagging; the run then only prints what it would do.

  **The write token shares a job with nothing that executes foreign code.** `release-prepare`
  (read-only, zig) makes the tag and hands over a git bundle. `release-tag` (write, no zig, no
  third-party action) believes nothing it was told: the bundle must hold exactly one annotated
  tag on exactly one commit whose only parent is the tested commit, under the name derived there
  (today's free date or the day before's, sorting after every tag, free on origin), and that
  commit's tree must equal the tested tree rewritten for that tag and hash. The message is bounded
  and holds no control character and no mention or issue link outside a code span. `release-pinned` (read-only, zig, an
  empty Zig cache on a fresh runner) fetches through the pins. `release-publish` (write, no zig)
  makes the Release or deletes the tag, and is reached even when the job before it failed. It
  deletes only the tag object `release-tag` verified: another tag of that name goes red, untouched.
  Not established by the bundle check: the hash value itself, which only the fetch in
  `release-pinned` verifies, and the truth of the message and the commit's metadata.

  **⚠ A tag without a Release is not final.** The tag exists for the minutes `release-pinned`
  takes, because that check can only fetch a tag that exists. A consumer who pins a tag in that
  window and sees it withdrawn holds a hash that still identifies the same bytes. A runner lost
  inside `release-publish`, or a hand-cut tag still waiting for its Release, leaves one standing.
  **What a person does about an orphan:** every scheduled run measures from the newest tag that
  HAS a Release, still runs the lanes, goes red naming the orphan in `gate` and in the issue, and
  tags nothing. It is never deleted automatically, because it may be someone's. Either cut its
  Release from its message, if its run's verdict was green (`gh release create <tag> --verify-tag
  --notes-from-tag`), or delete it (`git push origin :refs/tags/<tag>`). The pin commit sits **under the tag only**, because main is protected
  by a ruleset: on `main` the apps' pins and READMEs stay at the last tag they had, which
  `check-apps.sh` accepts, since it asks only that the two agree.

  The red branch is not theoretical. Tag `2026-08-18` was cut on three green local lanes and
  pushed; the matrix then failed on ReleaseFast amd64 and the tag was deleted rather than
  argued with, which is why a tag is now cut only after a green matrix and why a tag has never
  been the way to find out whether the matrix is green (`workflow_dispatch` exists for that).
  Red on a scheduled run does not block anyone: work goes on, and a later green run tags
  whatever main holds then and closes the issue.

  **By hand, between runs: a dispatch with `release: live`** (main, `lane: all`; since
  2026-11-11, replacing `scripts/tag.sh`): `gh workflow run ci.yml --ref main -f release=live`.
  It is the scheduled run started by hand, the same jobs and the same strict stamps; it is red
  when nothing landed since the newest released tag, or while an orphan tag stands. **Continue
  mode:** when a lane fails for a reason outside the code (a runner's DNS, a mirror), `gh run
  rerun <id> --failed` re-runs that lane, `gate` and the release jobs in the same run over the
  same commit; the tag is created only after the matrix is green, so nothing is withdrawn. A
  code change means a new dispatch, and green stamps credit every module that did not move.
  The hand-cut route it replaces pushed the tag first and ran the matrix on the tag ref, so a red
  lane meant withdrawing a published claim; one runner DNS outage cost tag `2026-11-11` three
  full matrices. No date tag is pushed by hand any more, and none starts a run.

  **The tag message carries what moved since the previous tag** and the Release repeats it,
  because that is the one question a reader of a dated tag has. It is generated
  (`scripts/lib/release-notes.py`): commit count, new and removed modules, grade changes, and
  the bullets added to module changelogs: BREAKING, consumer-visible, then other changes (Added,
  New, Fix, Fixed, Changed), with no-consumer-visible, sweep-only and unlabelled ones counted. The
  output is capped at 60000 bytes, the lowest group first, with a pointer to the changelogs, and no
  bullet can mention a user or link an issue. The bullets stay written by hand, since only the author knows what a consumer
  notices. ⚠ **Any number in it is computed, never estimated.** The `2026-08-24` message said
  "5 commits over 2026-08-19" when the range held **143**; it stands in that tag as the reason.
  The tag asserts exactly that and nothing more: *every module passed every lane here*.
  There are no per-module version numbers and no collection-wide semantic version.
  **Why the Debug lane compiles and does not test.** `heavy_optimize` in `build.zig`
  substitutes `ReleaseSafe` for Debug on the heavy modules, which makes every (module, mode)
  pair of a Debug test lane a subset of the release lanes'. It cost gate time and proved
  nothing they do not already cover, so that lane compiles every module and every example
  and runs neither.
  **Why not semver.** Zig resolves dependencies by URL + hash — no resolver reads a version
  string — so a semver tag carries no mechanism, only signal, and on a 230-module collection
  the signal would be false: one number cannot describe modules ranging from externally
  anchored to never consumed. It is also uninformative in the direction semver exists for.
  A consumer using three modules learns nothing from "the collection went 2.0"; a major bump
  tells them "something, somewhere, broke" and they must read the changelog anyway. So the
  per-module changelog below does not supplement a collection version — it replaces it.
  Same-day re-tags get `.1`, `.2`, … so names stay sortable and never collide. `v0.1.0`
  remains as history; nothing after it is a semantic version.
- **A dated tag means a Release** — the last step of the pipeline above (owner, 2026-08-24).
  A tag with no Release is a snapshot nobody can reach from the repository's front page. The
  2026-08-15 rule of cutting Releases by hand over *selected* tags went because its premise
  did. CI used to hold `contents: read` throughout so the gate could publish nothing. Since
  2026-11-02 the jobs with a write token are `release-tag` and `release-publish`
  (`contents: write`, after a green `gate`), `red-issue` (`issues: write`) and, older,
  `cache-prune` (`actions: write`), each on that job alone and none running zig, `build.zig` or a
  third-party action. Everything else reads.
  **`v0.1.0` keeps its Release and stays as history** — it is not a dated tag and nothing
  after it is a semantic version. Do not rename it to a date: the commit under it was
  measured by a gate that had 77 modules, no arm64 lane and no example runs, so a dated
  name would assert something that was never checked there. That is the shape that got tag
  `2026-08-18` deleted.
- **CHANGELOG per module.** **Every module in `module_list` has a
  `modules/<name>/CHANGELOG.md`** — not only the ones with a code change to record. A module
  whose only history is being created still gets its dated `New module:` entry, so per-module
  maturity is answerable from the module itself; `modules/_template/CHANGELOG.md` is the
  skeleton, and a module without one fails `zig build check-changelog`. Within the file, a
  change to behaviour or API is recorded newest first, flagging breaking changes **BREAKING**,
  which is what the generated notes group by (`SECURITY` first, in a section of its own; then
  `BREAKING`; then `CONSUMER-VISIBLE`, `BEHAVIOURAL` and `ADDITIVE`; then `Added`, `New`, `Fix`,
  `Fixed`, `Changed`; any other bullet is only counted). Routine internal refactors need no entry.
  **A bullet MUST carry `SECURITY` in its bold label** (beside `BREAKING` or `BEHAVIOURAL`, which
  stay) when it fixes a defect that some release tag has and that a consumer has to know about as a
  security matter: memory safety in correct use or from outside input; a credential, signature or
  message forged or accepted when it must not be; secrets recoverable; path traversal or code
  injection; a remote peer or an untrusted file that can crash or hang the process. A mistake only
  the caller can make, and code no tag ever had, do not get it. The bullet's first sentence says
  what an attacker (or the failure) could do, and the bullet says which tags have the defect, as
  `Affected: tags 2026-01-01 to 2026-02-01.` (`Affected: tag 2026-01-01.` for one), read from the
  code in the published tags, not from the date of the module. The notes print the label, the first
  sentence and that `Affected:` sentence.
  **What "needs an entry" means mechanically** (2026-09-06): `zig build check-changelog` proves
  the file is there and well formed; `scripts/checks/check-changelog-entry.py` proves it MOVED when the
  module did, by this rule — a module owes a new dated bullet whenever, under
  `modules/<name>/src/`, the change-set touches a line beginning with `pub` **or** moves more
  than 25 lines of code, where "code" excludes blank lines, comment lines, whitespace-only
  differences and everything inside a `test` block, and `example/`, `README.md` and `SPEC.md`
  are not looked at. Two triggers and not one, because a line threshold gets both ends
  backwards: widening a return type is one line every consumer must recompile against, and
  re-flowing a match is 200 lines nobody can observe; the `test` exclusion is load-bearing here
  because tests live in `src/` (§7), so without it a batch of regression tests reads as a
  rewrite; a `*_test.zig` file does not count at all (its helpers outside `test` blocks are test code too). The comparison is the base ref against the tree — CI passes the push or PR base and
  that run is the authority; the pre-commit hook asks the same question of one commit and is
  early, not authoritative. **A src change the gate counts that genuinely cannot be seen from outside
  the module still writes the bullet**, in the same dated form, marked `**NO CONSUMER-VISIBLE CHANGE:**`
  (a refactor, a Zig migration). **A commit that changes only tests, mutation records, the card, SPEC,
  README or tools writes no bullet** (owner, 2026-11-20): its record is git; about 1270 such bullets, a
  fifth of all entries, had buried the ones a consumer reads. That marker is the escape —
  there is no exemption flag, no allow-list and no per-module table, for the same reason the
  `**BREAKING` index and `FUZZ-EXEMPT.tsv` were both retired on 2026-08-14, and the gate names
  every module that used the escape on every run so it is counted rather than hidden. The root
  `CHANGELOG.md` holds collection-wide notes only: the Releases say which modules a tag touched
  (hand-kept index dropped 2026-11-02), and neither restates the detail. A consumer of three modules should be able to answer "what changed for
  me" by reading three files, not by scanning every release section of one.
- **The root file carries no per-module index** (removed 2026-08-14). It used to: one pointer
  bullet per module, 225 of them, 437 of the file's 503 lines, each a link plus a one-line
  summary and some tagged `BREAKING`. It is gone, and so are the two gate checks that existed
  only to police it — index membership, and the `BREAKING` mirror.
  **Why.** Once *every* module has a changelog, "which modules have one" is answered by the
  premise and the list adds nothing; and a summary that restates its own target is a copy, not
  an index. That was checked before deleting rather than assumed: all 225 bullets were compared
  against the file each pointed at, and all 225 were derivable — including every one of the 128
  finding-counts they asserted (125 stated verbatim in the target, 3 countable from its entries)
  and every specific figure (`isis-flood`'s 256, `netconf`'s 159s→0.015s, `bacnet`'s ~15 sites).
  Zero contradictions, so nothing was lost.
  **The one thing the index alone carried** was which modules have a **BREAKING** change
  pending — not derivable without opening 225 files. Dropping it is deliberate, on three
  grounds. `## Unreleased` is by definition not released, so the *consumer* the index was
  justified by never reads it; the mirror served a maintainer during the pending window. For
  that maintainer it is dominated by asking the tree — `rg -l '\*\*BREAKING' modules/*/CHANGELOG.md`
  returned exactly the 12 modules the index tagged at the moment of removal, with no second
  place to keep in sync (it over-reports once a tag is cut and the tag section keeps its
  `BREAKING` text, so narrow it to the `## Unreleased` section then). And a check whose only
  subject is a copy is a closed loop: 12 duplicated lines kept so one check can notice those
  12 lines went stale. **Deleting the copy deletes the drift, and the check with it** — which
  is the opposite of fail-open, since there is no longer a claim that can be silently wrong.
  A half-kept index with a half-kept gate would have been the fail-open shape; that is why the
  choice was all or nothing. `BEHAVIOURAL, not breaking` remains a **third** classification and
  not a synonym for either — `cors`, `ratelimit`, `router` and `throttle` carry it — and that
  distinction now lives only in the module changelogs, which is where it was always decided.
- **Every entry carries the date it landed.** The form is exactly

  ```
  - **YYYY-MM-DD** — the entry text…
  ```

  on the top-level bullet; continuation paragraphs and nested bullets belong to the entry
  above and carry nothing. The date is `20YY-MM-DD` — the same shape `scripts/lib/auto-release.sh`
  accepts for a tag name, so there is one date format in this repo and not two. Any bold
  tag (`**BREAKING:**`, `**BEHAVIOURAL, not breaking**`) goes *after* the date, never
  instead of it.

  **It is the day the change landed on `main`, not the day the entry was typed**, and it
  comes out of git — `git log -S` on a distinctive phrase of the entry — never out of
  memory. A wrong date is worse than none, because it looks authoritative. An entry written
  alongside its change makes the two the same day and needs no archaeology; only a backfill
  has to go looking. An entry whose landing genuinely cannot be pinned takes the date of the
  commit that records it, which always exists — so there is no "undated" spelling and the
  gate accepts none.

  **Why a per-entry date at all, given that a tag already dates a release.** The tag answers
  "when did this ship", and only once it exists; until then the section is `Unreleased` and
  the file cannot say when anything happened. The two facts also stay distinct after a tag
  is cut — the section heading says when it shipped, the bullet says when it landed, and a
  release here spans weeks (the first retrofit covered 2026-07-18 to 2026-08-13 under one
  `Unreleased`), so one release date cannot stand in for the entries beneath it.

  **No commit hash.** It rots — the spin-off procedure below prescribes `git filter-repo`,
  which rewrites every hash of the extracted module — and a module CHANGELOG is
  consumer-facing (§5), where a hash serves a reader who already has the clone and can find
  the commit from the entry's own wording anyway. Hashes belong in commit messages and in
  SPEC.md, where rot is cheap. **The root file carries no per-entry dates either**: the date is
  owned by the module changelog, and the root file dates *tags*, not the entries beneath them.
- **The per-module changelog is enforced**: `zig build check-changelog` (run by
  `scripts/test.sh` in both the `all` and `changed` lanes, so CI runs it) fails when a module
  in `module_list` has no `CHANGELOG.md` at all, when the file at that path **is not a
  changelog** — its first line must be a `# ` title naming the module and it must have an
  `## Unreleased` heading — when a `modules/<name>/CHANGELOG.md` has an entry with a missing
  or malformed date, or when a module-changelog link in the root `CHANGELOG.md` points at a
  file that does not exist. The first two were themselves holes, both closed on 2026-08-13 and
  each measured rather than assumed. The loop read each module changelog with "skip if
  unreadable", so a module with no changelog was skipped along with every claim about it, and
  the state a new module arrives in — no file, and (then) no index bullet — passed. The fix
  left the same reflex one layer in: truncating a module changelog to **zero bytes** still
  passed, because an empty file has no entries to date, no `## Unreleased` to compare, and its
  index link still resolved. "Exists" and "is a changelog" are different facts, and a
  placeholder that satisfies only the first reads to a consumer as a fully documented module.
  Note that with the index gone, the existence check is now the **only** thing behind "every
  module has a changelog" — there is no dangling-link path that would catch a deleted file by
  accident. Neither rule demands an ENTRY under `## Unreleased`: once a tag is cut that section
  legitimately stands empty, and a gate that then asked for a bullet would be asking modules
  to invent one. `modules/_template/` is not in `module_list` and is deliberately outside the
  requirement — which is also why the title rule is "names the module" and not the exact
  `# <name> — changelog` that all 225 happen to use: the template writes it with backticks,
  and a gate that failed the skeleton it tells you to copy is a gate that gets deleted.
  The date check covers **every** `## ` section,
  not just `## Unreleased` — a rule that stopped applying the moment a tag was cut would be
  a gate switching itself off, and dating an entry is a fact about the past, so a frozen
  release section never needs editing to stay green. The link check **matches nothing today**,
  since the root file carries no module link at all once the index is removed; it is kept
  because its subject is the root file's links rather than the index, and a collection-wide note
  may link a module, where a typo'd name is exactly what it catches. A check that currently matches nothing makes no claim that
  can be silently false, which is what separates it from the index checks it outlived.
  The module-count sentence in the root prose is deliberately NOT checked, because it is
  release notes that freeze when a tag is cut. The README's own `**Status:** N modules`
  line is a different sentence and IS checked, against `module_list.len`, since 2026-08-23:
  the check existed before that but searched for the substring "N modules" ANYWHERE in the
  file, and the Portability section's generated sentence contains exactly that string — so
  the generated copy satisfied the check on the hand-written one's behalf, and a wrong
  Status line passed all four catalog gates. It is anchored to the Status line now. See `checkChangelog` in `scripts/gates/gates.zig` for the full
  calibration and for what a green run does not prove.
- **Maturity = a computed grade over a per-module card, plus the explicit caveats**
  (revised 2026-09-30; before that, caveats only. **Grading v2, 2026-10-07, owner's decision:**
  the scale moved down a step and gained axes, so that the grade separates what v1 lumped
  together — 175 of 238 modules sat on one number). Every module meets the same floor (§6/§7:
  tests green in both release lanes — `ReleaseSafe` and `ReleaseFast` —
  plus oracle/KAT verification where one exists). Above the floor, each module's `SPEC.md`
  (`README.md` for the few without one) opens with a `## Maturity` card — **Scope** against
  other implementations (`ahead`/`parity`/`core`/`mvp`/`poc` = 1…5, set only by a survey per
  `SURVEY-PLAYBOOK.md`, otherwise `unsurveyed`; `ahead` needs an `**Ahead:**` line of dated,
  typed claims, and a SPEED claim must beat the fastest implementation in the field, not just
  the reference), **Audit** (latest in-house review and mutation run, dated, with the mutation
  score and the hash of the source the audit read — a changed source makes the audit stale),
  **Hardening** (fuzz-driver and ctgrind runs where they apply), **Performance** (worst-case
  ratio against the reference and against the fastest in the field), **Evidence** (class C/D
  only: what the tests are checked against when no outside truth exists), **Known defects**
  and **Downstream consumer** (a project outside this collection imports it; sibling modules
  do not count) — and for class A/B the anchor grade supplies the evidence axis, raised to 1
  only when a live `tools/interop.zig` oracle re-takes it. The **grade** is 1 (ahead of the
  competition) … 5 (proof of concept or a known defect — do not consume), the worst of those
  axes; `?` marks it provisional while the scope is unsurveyed or the survey is over a year
  old, and a lead older than 180 days counts as parity until re-measured. A consumed module
  must grade 3 or better (`check-catalog-table` fails otherwise). The exact rule is
  `maturityGrade` in `scripts/gates/gates.zig`, the vocabulary is in `modules/_template/SPEC.md`, the scale
  is explained in the README's "Module grades", and the grade appears in the catalog next to
  the module's description with the capping axes in brackets.
  ⚠ The v2 cards started pessimistic on purpose (2026-10-07): no audit carries a source hash
  (`src ?` → audit 2), hardening dates were not recorded (`?` → 3), nothing is measured for
  speed (`not measured` → 3), and every class C/D module is `unclassified` (3). Lines marked
  "initial v2 fill, not reviewed" are a mechanical guess awaiting a reader. A module is raised
  by recording the real thing, never by editing the guess.
  **Why this is not the tier label rejected earlier.** A per-module `stability` tag
  (stable/beta/experimental) was rejected because a coarse word hides exactly the detail the
  caveat lines carry, and rots. The grade answers both: it is never chosen, only computed from
  named axes, and the card prints the axis that caps it next to the number — so a 3 says what
  would make it a 2, and the caveat lines (dnp3's "Secure Authentication scaffolded only",
  ebpf's "real-kernel verifier acceptance unverified") stay where they were. Against rot:
  `gen-catalog` writes both the card's Grade line and the catalog cell from one computation,
  `check-catalog-table` fails when either is stale, and a surveyed scope must carry its date.
  What the gate cannot see is a hand-written axis going out of date — a scope surveyed before
  a big feature landed — except where v2 made age mechanical: the audit's source hash, the
  lead's measurement date and the survey date. `zig build maturity-report` is the
  maintainer's list for the rest, worst first.
  **No consumer-reachable panic (owner, 2026-10-28) — a condition of grade 1–2.** A consumer
  must not be able to end their application in a panic, UB or OOM through a module, in any
  setting the API accepts. Four classes: (1) **data and limits** (untrusted bytes, patterns,
  sizes read from a header) are always an error at the API boundary, and whatever the API
  accepted works through every entry point in bounded memory and time — regex refuses an
  oversize program at `compile` rather than panic in `isMatch`; (2) **caller-contract
  violations** (index out of range, short scratch, empty buffer, conflicting options) are never
  UB: the function is made total where that costs nothing, otherwise a checked `@panic` with a
  message, documented — never `std.debug.assert`/`unreachable` on a value the caller passes,
  which is UB in ReleaseFast; (3) **internal invariants** stay `assert`/`unreachable`, covered
  by fuzz and mutation; (4) **OOM** already surfaces as `error.OutOfMemory`, so the risk is
  data-driven unbounded growth, which is class 1. An error for every bad argument is NOT the
  rule: a caller cannot handle its own bug, writes `catch unreachable`, and is back at UB. The
  sweep (every pub entry point, every `@intCast`/`unreachable`/`assert` on a consumer path, by
  an independent reviewer) is recorded as `· panic <date>` on the Hardening line. Rolled out as
  a queue; since 2026-10-30 (every grade 1–2 module swept) a module without it is H3 at best,
  and since 2026-11-11 the sweep splits the axis: swept 1 (fuzz/ctgrind complete where they
  apply) or 2 (one missing), not swept 3, 4 or 5 by the same question (README table), and
  `maturity-report` lists it as `not swept`. **A consumed module needs the sweep at any
  grade (owner, 2026-10-31)**: the rule protects the consumer, and a grade-3 module runs in the
  consumer's production just the same. Rolled out as a queue over the consumed grade-3 modules
  still `not swept`; since 2026-10-31 (queue empty after § GY) `check-catalog-table` fails a
  consumed module without the record, the same way it fails one graded 4.
- **Catalog consistency is enforced**: `zig build check-catalog` (run by CI) fails when
  `build.zig`'s `module_list`, the `modules/` directory, and the README catalog table
  disagree, or when the README's module count goes stale.
- **The Non-goals section is enforced in the other direction**: the same gate fails when
  README's "Non-goals — deliberately not built here" names a module that exists, so a
  decision not to build something cannot outlive the day we build it. Five rows had
  already outlived it (`websocket`, `smtp` and `jinja` were still pointing at third-party
  libraries) before the check existed. When a non-goal legitimately mentions a module —
  e.g. `taskqueue` explaining that it was folded into `jobqueue` — append
  `<!-- non-goal-ok: jobqueue -->` to that line. Exemptions are per name, and an exemption
  for a name the line does not actually mention is itself an error.
- **Spin-off policy — when a module leaves the monorepo: by default, never.** The
  collection's dense sibling-dependency graph is version-skew-free only because everything
  builds from one tree (Zig pins dependencies by URL+hash; two repos pinning different
  hashes of a shared dep hand consumers two type-incompatible copies of it). Extract a
  module into its own repository only when at least one of:
  1. it has real external traction — consumers/issues asking for standalone releases;
  2. it needs a C dependency or a different build model (which would break §2 here); or
  3. it needs a release cadence the collection cannot follow.
  Extraction = `git filter-repo` preserving the module's history + a deprecation pointer
  left in `modules/<name>/README.md` for one release cycle.
- **Download-size escape valve (documented, deliberately not built).** If whole-repo fetch
  size ever becomes a real consumer complaint, attach per-module tarballs (module +
  transitive sibling deps + a minimal `build.zig`) to GitHub releases — `zig fetch`
  accepts any tarball URL. That is the answer to "the repo is too big to fetch";
  splitting the repository is not.

## 9. Where a verification instrument lives

An **instrument** is anything built to *check* this code rather than to be shipped by it: a
test, a fuzz or ctgrind harness, a probe, a benchmark, a fixture, a corpus, a mutation
runner, a hostile stand-in peer, a counting allocator, or an oracle that recomputes an
answer some other way. An instrument is code. It rots exactly like code, and only a gate
that reaches it can notice.

- **An instrument that serves ONE module lives in that module's directory.** Under
  `modules/<name>/`, beside the thing it checks and inside what the module's own steps
  already compile — `src/` for tests and for the fuzz/ctgrind harnesses the build scans
  for (§5), a subdirectory of the module for fixtures, corpora and reference scripts.
  An audit's scratch instruments are a different matter — see the last bullet.
- **An instrument that needs a FOREIGN TOOLCHAIN lives in `modules/<name>/tools/`, never in
  `src/`** (owner's rule, 2026-09-06). A module is standalone Zig with no external dependency;
  an anchor against a foreign implementation is a different thing — it needs a C compiler, a
  Python, a container, a system library — and mixing the two put foreign source inside six
  published modules and made `test-<name>` unrunnable without a toolchain it had no business
  needing. It did not even fail honestly: each "skipped loudly" instead, and CI's peer install
  is `continue-on-error`, so a failed install degraded to a silent skip. `grpc` was the sharpest
  case, 13 of 15 reference tests passing on any host without Python by never running.
  The split: `modules/<name>/tools/interop.zig` is a standalone PROGRAM that may spawn anything;
  `zig build interop-<name>` runs it against the real peer and `zig build check-interop` compiles
  it with no peer present, as a rot guard. What it produces is a transcript committed under
  `src/testdata/`, and the module's own tests replay that hermetically — so the anchor's VALUE
  runs in the lane that runs everywhere while the anchor's TAKING is a pre-release step
  (`scripts/test.sh interop`). Existence is the declaration: a module either has the file or does
  not, and a table of which ones do would be a second place to forget.
  `zig build check-module-purity` is the teeth. It refuses a file under `modules/<name>/src/`
  that starts a child process AND either names a foreign toolchain or `@embedFile`s foreign
  SOURCE. The spawn is the condition, not the file extension — which is why `json5`'s `.js`
  fixtures and `ebpf`'s `.bpf.c` provenance for its `.bpf.o` binaries are data and neither
  trips it. (`qr`'s `reference.py` was listed here too until 2026-09-07; it is a segno DRIVER,
  not data, so it moved to `modules/qr/tools/` where the rule above puts it.) A module that is still on the wrong side of this says
  so in one line in its own SPEC/README, the same shape as `**Fuzz exemption:**`:

      **Foreign toolchain:** MIGRATION-OWED via `<path>` — <argument>

  There is deliberately no spelling that approves one, and the line expires by itself: the gate
  fails on a declaration whose file has stopped spawning, so the migration that fixes the module
  also deletes the line. `modules/opcua` is the only module carrying it today.
- **A foreign toolchain is the commonest reason to be in `tools/`, not the only one**
  (added 2026-09-08, with `dns` as the measured precedent). What the bullet above actually
  separates is an instrument that needs an ENVIRONMENT `test-<name>` must not require, from
  one that is pure Zig over bytes — and a second thread that has to be scheduled inside a
  timeout is such an environment, because the gate itself is what takes it away.
  `modules/dns/tools/interop.zig` needs no peer at all: it is a hostile UDP server on
  127.0.0.1, and it lives there because the test that used to do the same thing inside
  `src/` failed 10 runs in 20 under 32 busy loops on 8 cores. That is mechanically fine —
  `check-interop` compiles every such program with no peer present and `interop-<name>` runs
  it — but the step's own description says "against a real foreign peer", so a program with
  no peer says so in its header. The frames it captures are replayed by the module's own
  tests, exactly as for a foreign anchor: the VALUE runs in the lane that runs everywhere,
  the TAKING is a pre-release step.
  ⚠ This is not a licence to move a flaky test out of reach. It applies when the hermetic
  half — the thing that would have caught the defect — actually stays behind in `src/`.
- **A test that needs the REAL INTERNET is `modules/<name>/tools/live.zig`** (added
  2026-09-09, `dns` again the case). `zig build live-<name>` runs it, `zig build
  check-interop` compiles it, and NO lane runs it — which is the point. Such a test has
  only two honest outcomes in a gate, and both are wrong: it fails when a resolver is
  slow, or it skips, and a skip is a test reporting success for a run in which it did
  nothing. `dns` had seven, each `catch |err| return skipLive(err)` with the skip narrated
  by `std.debug.print` — stderr, which `scripts/lib/test-lib.sh` turns into a FAIL — so one
  slow lookup was a red run across 217 modules.
  ⚠ Deliberately NOT the same file as `interop.zig`, and the difference is the promise:
  an interop program asserts it needs no network, a live program asserts it needs one.
  Folding them would make `scripts/test.sh interop` require the internet, which is the
  thing that lane must never do.
- **An instrument that serves SEVERAL modules lives in `scripts/`** — or in a `tools/`
  directory beside it, if one is ever created for instruments that are not shell entry
  points. `scripts/` is already the documented home for repo-wide checks, and
  `check-scripts-doc` already holds each file there to a mention. A shared harness written
  in Zig that modules *import* is a different thing and goes to
  [`testkit`](modules/testkit) under §6.1 instead — `test_deps`, never `deps`.
- **Committed measurement data follows its owner** (owner's rule, 2026-10-07). A baseline
  that belongs to one module — `scripts/count-insns`' `count.tsv`, its instructions per
  operation — lives in `modules/<name>/tools/`; one about zig-libs as a whole goes to a
  repo-level `tools/` (created when the first such file exists). The script that reads it
  is a several-module instrument and stays in `scripts/`.
- **Audit instruments are disposable by default** (owner's rule, 2026-09-17; replaces the
  2026-09-06 wording that every measured number must have its instrument in this tree). An
  audit's durable output is the finding, the fix, and a test in `modules/<name>/src/` that
  fails without the fix. Once that test exists the instrument has done its job: it is
  deleted, and the finding says in a few sentences how the number was measured. Audit
  records, findings and working notes live outside this repository; so does the scratch
  that produced them, until it is deleted.

  Exactly three kinds are kept, and the auditor decides which **when the audit closes**, not
  in a later clean-up:

  1. **A recipe for committed data** — whatever produced goldens, KATs, fixtures or
     captures under `src/`. Without it a golden is a number nobody can re-check.
  2. **A differential oracle against a foreign implementation** that talks to the module
     only through its public API or wire format. It does not anchor on source text, so it
     survives refactoring and the next audit can reuse it.

  3. **A comparative benchmark against foreign implementations** that backs a
     `**Performance:**` ratio or an `**Ahead:** speed` claim in the maturity card (added
     2026-10-07 with grading v2). Like the oracle it drives the module only through its
     public API, so it survives refactoring — and without it the ratio is a number nobody
     can re-check, which is exactly what kind 1 forbids for a golden. It alternates the
     two sides per workload and keeps each side's best of several rounds (user-mode
     cycles where the CPU counts them): timed one after the other on a shared machine they
     see different loads, measured at ±10 % (zstd, 2026-10-09). The grade's 10 % tolerance
     for P2 (`p2_ref_tolerance` in `scripts/gates/gates.zig`) assumes this method.
     A bench drives that method through `benchkit` (`drive`, `timeIt`, `foreign`). 24 older
     benches still carry their own timing loop: each moves onto `benchkit` the next time it is
     edited for another reason, not in a wave of its own (owner, 2026-11-15 -- the method is
     the same; a wave would re-measure 24 modules against foreign toolchains for upkeep only).

  All three go to `modules/<name>/tools/`, each with a header saying what it needs and what it
  produces. Mutation runners, probes for one finding, benchmarks of a fixed regression and
  snapshot copies of the module are **not** kept.

  **The mutation kit is the exception that proves the rule** (amended 2026-11-14, CI/testkit
  plan v3, E-W5). What rotted in 2026-09 was the part that anchors on a module's source
  text: the mutant list, the module snapshot, the command line naming its deps. The rest —
  inserting runtime-switched mutants from a list, running mutant 0 first under `ulimit -v`
  and `setsid -w timeout`, the strict verdict — names no module, and every audit wave since
  wrote it again from scratch (eleven waves in November alone). That half lives in
  `scripts/mutation/` (`insert.py`, `run.sh`, a README with the recipe) and is kept; the
  mutant list and the verdict table are still the audit's scratch and are deleted when it
  closes. A kit change that anchors on any module's source is refused for the same reason
  this bullet exists.

**Why disposable, measured.** The 2026-09 campaign left its instruments in a droppable
cache and then moved them into this tree (17 modules, ~15 000 lines). Every moved mutation
runner had to be re-derived before it would run: a week after the audit, all of them had a
stale command line (a `testkit` dependency added since), their module snapshots were
hundreds of lines behind, and their mutation anchors had rotted precisely *because the
findings were fixed* — a fix rewrites the text the mutation points at. Moving an instrument
therefore costs about as much as building it again, and once moved nothing runs it, so it
rots again. What the move did produce — twelve guards no test covered — came from
*re-running* the mutations against today's tree, which is an audit, not a migration. The
lasting form of such a result is the missing test, filed as a finding.

What does not rot that way is an instrument that never names the module's source text:
a recipe whose output is committed, and an oracle that speaks the wire format. Those are
the two kept.
