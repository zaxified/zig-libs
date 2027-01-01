// SPDX-License-Identifier: MIT
//! testkit — the harness pieces every module's tests were re-deriving.
//!
//! This is a **test-only** module: `build.zig` wires it into each consumer's
//! TEST binary, never into the module a downstream user imports (see
//! `Module.test_deps`). Importing `frost` does not drag this in.
//!
//! What lives here is only what was measurably duplicated, not everything a
//! test might want:
//!
//!   - `verboseSkip` / `skip` — 42 byte-identical copies across 26 modules.
//!   - `hex.bytes` — 18 byte-identical copies across 8 modules.
//!   - `expectHex` — the golden comparison, which every `goldens.zig` spelled
//!     differently and which is the one piece here that is *better* than what
//!     it replaces (see its doc comment).
//!
//!   - `expectSnapshot` / `expectSnapshotHex` — inline snapshots: the expected
//!     value is a literal at the call site, and `TESTKIT_SNAPSHOT=update`
//!     rewrites it (insta-style accept; `snapshot.zig`).
//!   - `loopbackSkip` — the "loopback bind failed, skipping" give-up ~25
//!     modules spelled by hand, made a failure under `scripts/lib/netns-run`.
//!   - `fuzz.driver` + `fuzz.Rng` — the deterministic fuzz verdict, with
//!     shrinking of a failing seed (`shrink.zig`) and fault transports and
//!     allocator drawn from the source (`fault.zig`).
//!   - `stackprobe` — the dead-stack probe engine 55 modules had copied.
//!   - (`bench`, the comparison skeleton, is its own module `benchkit`: no test imports it, and here every edit re-keyed 221
//!     modules' tests.)
//!   - `guard` — input/output buffers bounded by unreadable pages.
//!   - `cancel` — a call made by a canceled task; a cancel that arrives at a
//!     chosen `std.Io` call.
//!   - `arbitrary` — typed values (structs, unions, slices, UTF-8 strings…) drawn
//!     from the same choice source, so the tape shrinker shrinks them too.
//!
//! Deliberately NOT here: netns setup and privileged-capability probing. Those
//! read genuinely differently per module (`tc` wants a fresh netns with `lo`
//! at ifindex 1; `ebpf` wants CAP_BPF in the *initial* user namespace, where
//! `unshare -r` actively lies to you), and a shared abstraction over them
//! would hide exactly the distinctions that make the skips correct. The VOPR
//! side is already a module: `netsim`.

const std = @import("std");
const builtin = @import("builtin");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Test-only shared harness — deterministic fuzz driver with shrinking and drawn faults, dead-stack probe, guard-page buffers, hex KAT decoding, golden byte diff, skip conventions; wired via build.zig test_deps, absent from consumer imports",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .single_owner,
    .model_after = "std.testing, extended with the helpers this repo's own tests kept re-deriving",
    .deps = .{},
};

test {
    _ = hex;
    _ = fuzz;
    _ = fuzz.driver;
    _ = @import("golden.zig");
    _ = @import("snapshot.zig");
    _ = stackprobe;
    _ = @import("burnoff.zig");
    _ = guard;
    _ = child;
    _ = @import("shrink.zig");
    _ = @import("arbitrary.zig");
    _ = @import("fault.zig");
    _ = der;
    _ = wipespy;
    _ = cancel;
    _ = @import("fuzz_test.zig");
}

pub const hex = @import("hex.zig");

/// A call made by a canceled task, and a cancel request that arrives at a chosen
/// `std.Io` call (`cancel.zig`).
pub const cancel = @import("cancel.zig");

/// DER TLV builders for test fixtures (`der.tlv`, `der.tlvInto`, `der.Buf`).
pub const der = @import("der.zig");

/// Allocator that inspects each block as it is freed: was the secret wiped
/// first? `WipeSpy` counts zero/dirty frees by length or needle.
pub const wipespy = @import("wipespy.zig");
pub const WipeSpy = wipespy.WipeSpy;

/// Corpus seeds in the format `std.testing.Smith` reads. See its doc comment
/// for the three hazards it carries — the length prefix, the buffer ceiling,
/// and the fact that a seed is worthless in a harness that discards it.
pub const fuzz = @import("fuzz.zig");

/// Dead-stack residue probe: needle-free residue below the burn plus needles
/// for secret inputs/outputs. See its doc comment.
pub const stackprobe = @import("stackprobe.zig");

/// Memory between two unreadable pages: a harness input whose overread
/// faults instead of passing unseen.
pub const guard = @import("guard.zig");
/// Run a function in a forked child and say how it ended (exit code, signal,
/// or a hang at the limit): how a test asserts a panic or a deadlock.
pub const child = @import("child.zig");

/// Typed values from a choice source (`fuzz.Rng`, `std.testing.Smith`,
/// `fuzz.ScriptSource`): the strategy library. See `arbitrary.zig`.
pub const arbitrary = @import("arbitrary.zig").arbitrary;
pub const ArbOptions = @import("arbitrary.zig").ArbOptions;

pub const expectHex = @import("golden.zig").expectHex;
pub const expectBytes = @import("golden.zig").expectBytes;

/// Inline snapshots with an update workflow (`TESTKIT_SNAPSHOT=update`
/// rewrites the literal at `@src()`). See `snapshot.zig`.
pub const snapshot = @import("snapshot.zig");
pub const expectSnapshot = snapshot.expectSnapshot;
pub const expectSnapshotHex = snapshot.expectSnapshotHex;

// ── skips ────────────────────────────────────────────────────────────────

/// Portable env-var read for tests.
///
/// (`std.posix.getenv` does not exist in Zig 0.16; `std.testing.environ` +
/// `Environ.getPosix` is this repo's env-read pattern in tests.) That idiom
/// does not compile for `x86_64-windows-gnu`: `Environ.Block` resolves to
/// `GlobalBlock` there, which has no `.view()` method (`WindowsBlock`, which
/// does, is not the type `native_os == .windows` selects) — so `getPosix`'s
/// own body fails to compile for that target, regardless of how the result is
/// used. Measured: this was one defect copy-pasted into 42
/// call sites across 26 modules (`if (std.testing.environ.getPosix("X_BENCH")
/// == null) return error.SkipZigTest;` and this module's own `verboseSkip`),
/// blocking the Windows cross-compile of every one of them.
///
/// The `if` below is a comptime-known branch — `builtin.target.os.tag` is
/// fixed at compile time — so Sema never analyses the `getPosix` call for a
/// Windows target and the compile error above never triggers. Returning
/// `null` is the honest answer for what this repo uses env reads for in
/// tests: bench opt-ins and skip-reason toggles, neither of which has a
/// Windows-side story to tell (`Environ.getWindows` exists but returns
/// WTF-16 and needs an allocator to become UTF-8 — real plumbing this call
/// is not worth for a bench gate). A caller that truly needs the Windows
/// value should call `std.process.Environ.getWindows` directly and own that
/// conversion; this helper is deliberately not it.
pub fn getEnv(name: []const u8) ?[]const u8 {
    if (builtin.target.os.tag == .windows) return null;
    return std.process.Environ.getPosix(std.testing.environ, name);
}

/// Ask for a stack trace when the test binary dies of SIGSEGV, SIGBUS, SIGILL
/// or SIGFPE, in every build mode.
///
/// Zig installs that handler only where runtime safety is on. A ReleaseFast
/// test binary that crashes says nothing but the signal, and a crash that
/// shows only there, only on a loaded machine, is then seen once and not
/// found (`quicio`'s walk, full CI of 2026-12-31). The binaries keep their
/// debug information in every mode, so the trace names files and lines.
///
/// Call it where a test with threads or sockets begins, or in its rig's
/// `init`: the handler is the process's, so once is enough and more is
/// harmless. What it cannot print: a crash of a thread that ran out of stack
/// (the handler has no other stack to run on there).
pub fn crashTraces() void {
    if (!std.debug.have_segfault_handling_support) return;
    std.debug.attachSegfaultHandler();
}

/// Whether a test that thins its grid or its number of trials to be quick in
/// an unoptimized build runs the whole of it: in every optimized build (what a
/// full CI run is), and in Debug with the variable `name` set.
pub fn longForm(name: []const u8) bool {
    return builtin.mode != .debug or getEnv(name) != null;
}

/// Whether a skipping test may explain itself on stderr.
///
/// Off by default, and that default is load-bearing: `zig build test` prints a
/// `failed command:` line whenever a step writes to stderr, **even when the
/// step succeeded**, so a chatty skip makes a green run look broken. The skip
/// COUNT still reaches the summary either way. Set `ZIG_LIBS_VERBOSE_SKIP` to
/// any non-empty value when you want the reasons.
///
/// ⚠ The NAME is not pinned by any test here, and cannot be: a test that reads
/// the same literal it is checking is circular, and a test binary cannot set a
/// variable for itself. A typo'd name would silently mean "never verbose"
/// forever — a mutation to `ZIG_LIBS_VERBOSE_SKIPS` passes the whole suite.
/// What IS pinned is the decision logic, via `verboseEnabled` below. The name
/// is held only by `scripts/test.sh` and this repo's docs using the same
/// spelling, so grep before you rename it.
pub const verbose_skip_env = "ZIG_LIBS_VERBOSE_SKIP";

pub fn verboseSkip() bool {
    return verboseEnabled(getEnv(verbose_skip_env));
}

/// The decision, split out from the environment read so it can be tested.
/// Unset and set-but-empty both mean off — `FOO= zig build test` is a common
/// way to *clear* a variable and must not turn diagnostics on.
pub fn verboseEnabled(raw: ?[]const u8) bool {
    const v = raw orelse return false;
    return v.len > 0;
}

/// Skip the calling test, explaining why when `ZIG_LIBS_VERBOSE_SKIP` is set.
///
/// Always returns `error.SkipZigTest`, so the call site reads
/// `return testkit.skip("needs CAP_BPF (uid {d})", .{uid});` — one statement
/// that cannot accidentally fall through to the assertions it was meant to
/// skip. That fall-through is not hypothetical: the pattern this replaces was
/// `if (verboseSkip()) print(...); return;`, a bare `return` that silently
/// PASSES rather than skipping, so the module's skip count under-reported.
pub fn skip(comptime fmt: []const u8, args: anytype) error{SkipZigTest} {
    if (verboseSkip()) {
        std.debug.print("\nSKIPPED: " ++ fmt ++ "\n", args);
    }
    return error.SkipZigTest;
}

/// Set (to anything non-empty but `0`) by `scripts/lib/netns-run`, which runs a
/// test binary in a private network namespace after bringing its `lo` up and
/// checking that it is.
///
/// ⚠ Like `verbose_skip_env`, the NAME is pinned by no test here; it is held by
/// `scripts/lib/netns-run` using the same spelling, so grep before renaming.
pub const netns_env = "ZIGLIBS_NETNS";

/// Whether the environment promises a working loopback (see `netns_env`).
pub fn loopbackGuaranteed() bool {
    return loopbackPromised(getEnv(netns_env));
}

/// The decision, split out from the environment read so it can be tested.
/// Unlike `verboseEnabled`, `0` means off: this one turns skips into failures,
/// so a way to say "no" explicitly is worth having.
pub fn loopbackPromised(raw: ?[]const u8) bool {
    const v = raw orelse return false;
    return v.len > 0 and !std.mem.eql(u8, v, "0");
}

/// Give up on a test that needs a loopback socket and could not get one.
///
/// Anywhere else this is `skip`: a sandbox with no usable loopback should not
/// fail a build. Under `netns-run` loopback is guaranteed, so the same failure
/// is a broken test or a broken namespace, and it is reported as
/// `error.LoopbackUnavailable` — a skip there would be a test reporting success
/// for a run in which it did nothing, with a summary line that looks identical.
/// Use it only where the cause is loopback itself (a bind, listen, connect or
/// accept on 127.0.0.1 / ::1), never for a missing peer or privilege.
pub fn loopbackSkip(comptime fmt: []const u8, args: anytype) error{ SkipZigTest, LoopbackUnavailable } {
    if (loopbackGuaranteed()) {
        std.debug.print("\n" ++ netns_env ++ " is set (loopback guaranteed) but: " ++ fmt ++ "\n", args);
        return error.LoopbackUnavailable;
    }
    return skip(fmt, args);
}

test "loopbackPromised: unset, empty and 0 are off; anything else is on" {
    try std.testing.expect(!loopbackPromised(null));
    try std.testing.expect(!loopbackPromised(""));
    try std.testing.expect(!loopbackPromised("0"));
    try std.testing.expect(loopbackPromised("1"));
    try std.testing.expect(loopbackPromised("yes"));
}

test "loopbackSkip skips when loopback is not guaranteed" {
    // The other branch prints, and stderr on a green step reads as a failure to
    // the gate; it is proved by running the loopback modules under netns-run
    // with `lo` left down, where every such test must FAIL.
    if (loopbackGuaranteed()) return;
    try std.testing.expectEqual(error.SkipZigTest, loopbackSkip("bind failed ({s})", .{"test"}));
}

test "skip always returns SkipZigTest" {
    // It returns the error VALUE, not an error union -- which is what makes
    // `return testkit.skip(...)` a statement the compiler checks, rather than
    // something a caller can ignore.
    try std.testing.expectEqual(error.SkipZigTest, skip("because {s}", .{"reasons"}));
}

test "verbose diagnostics are off unless the variable is set to something non-empty" {
    try std.testing.expect(!verboseEnabled(null));
    try std.testing.expect(!verboseEnabled("")); // `FOO= cmd` clears, not enables
    try std.testing.expect(verboseEnabled("1"));
    try std.testing.expect(verboseEnabled("0")); // any non-empty value, including "0"
}

test "verboseSkip agrees with the logic for the ambient environment" {
    // Weak by construction -- it reads the same constant the function does, so
    // it cannot catch a wrong NAME (see verbose_skip_env's warning). It does
    // catch the read being wired to the wrong predicate.
    const raw = getEnv(verbose_skip_env);
    try std.testing.expectEqual(verboseEnabled(raw), verboseSkip());
}

test "getEnv returns null on windows without touching Environ.getPosix" {
    // The reason this helper exists at all: on windows, calling
    // Environ.getPosix would fail to *compile*, not just return null. This
    // test only runs on windows when someone actually executes a windows
    // test binary (CI here never does — cross-compiled only), but it pins
    // the honest-null behavior for the platform this file cannot otherwise
    // demonstrate a build failure for.
    if (builtin.target.os.tag != .windows) return;
    try std.testing.expectEqual(@as(?[]const u8, null), getEnv("ANYTHING"));
}

/// A write to a page that is not there: what a crash in a test is.
fn faultFor(handled: bool) u8 {
    // Whatever this build mode installed goes first, so both children begin the same.
    const none: std.posix.Sigaction = .{ .handler = .{ .handler = std.posix.SIG.DFL }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.debug.updateSegfaultHandler(&none);
    if (handled) crashTraces();
    var address: usize = 16;
    std.mem.doNotOptimizeAway(&address);
    const p: *volatile u8 = @ptrFromInt(address);
    p.* = 1;
    return 0;
}

test "crashTraces: a fault ends in the handler, which prints a trace and aborts; without it the signal alone ends the process" {
    if (!child.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const bare = try child.run(faultFor, .{false}, .{ .limit_ms = 20_000 });
    try std.testing.expect(bare.eql(.{ .signaled = @backingInt(linux.SIG.SEGV) }));
    const handled = try child.run(faultFor, .{true}, .{ .limit_ms = 20_000 });
    try std.testing.expect(handled.eql(.{ .signaled = @backingInt(linux.SIG.ABRT) }));
}

test "longForm: every optimized build, and Debug only with the variable set" {
    try std.testing.expectEqual(builtin.mode != .debug, longForm("TESTKIT_NO_SUCH_VARIABLE"));
    if (builtin.os.tag != .windows) try std.testing.expect(longForm("PATH"));
}
