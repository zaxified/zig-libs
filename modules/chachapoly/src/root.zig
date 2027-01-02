// SPDX-License-Identifier: MIT

//! chachapoly — SIMD-accelerated ChaCha20-Poly1305 AEAD (RFC 8439), with the
//! XChaCha, reduced-round and 64-bit-nonce variants `std` has.
//!
//! A performance-specialised reimplementation of the ChaCha20 stream cipher and
//! the ChaCha20-Poly1305 AEAD that `std.crypto` already ships. It exists **only**
//! for throughput: `std.crypto.stream.chacha` vectorises *within* one block (the
//! diagonal / `@shuffle` layout) but gates its AVX2/AVX-512 lanes behind
//! `builtin.cpu.has(.x86, .avx2)`, so at the default `baseline` x86-64 target it
//! collapses to a single 128-bit lane (degree 1) and runs ~3.9x slower than
//! OpenSSL's AVX2 ChaCha (measured: std 478 MB/s vs OpenSSL 1852 MB/s at 8 KiB).
//!
//! This module instead uses the **block-parallel (transpose) layout**: each of
//! the 16 ChaCha state words is held in a `@Vector(N, u32)` spanning `N`
//! consecutive counter blocks, so a quarter-round is `N`-way data-parallel with
//! no in-block shuffles. With `N = 8` a `@Vector(8, u32)` lowers to 256-bit AVX2
//! when the target enables it (`-Dcpu=native` / any AVX2 target), recovering most
//! of the gap; on `baseline` it lowers to paired SSE2 and is still correct.
//!
//! **Hybrid at both levels — short inputs are std's code.** A block-parallel
//! engine has no shape smaller than a whole group, and a group's cost is flat:
//! ~220 ns whether it emits 65 bytes or 512. Below that it loses to std, which
//! vectorises *within* a block and so has a cheap single-block shape. Two
//! measured thresholds keep this module off the ground it does not own:
//! `delegate_max_bytes` (64 B — one ChaCha block) hands short cipher runs to
//! `std.crypto.stream.chacha`, and `aead_short_max` (128 B of message + AD)
//! hands the whole short AEAD to `std.crypto.aead.chacha_poly`. This mirrors
//! what `poly1305.zig` already did internally, and it is why the module now
//! wins or ties at EVERY length instead of losing 0.80-0.95x below 144 bytes.
//! Both branches are on public lengths only — never on key or plaintext.
//!
//! **Dedup note.** `std` *has* ChaCha20-Poly1305 (`std.crypto.aead.chacha_poly`).
//! This is a deliberate performance-specialised duplicate, justified by the
//! measured 3.9x and the data-plane AEAD-throughput case (WireGuard per-packet,
//! TLS/Noise bulk). It is **byte-exact** to std and to RFC 8439: the SIMD ChaCha
//! is anchored against the RFC 8439 KATs *and* differentially against
//! `std.crypto.aead.chacha_poly.ChaCha20Poly1305` (the oracle) over every
//! block-boundary edge length.
//!
//! The Poly1305 MAC is **lane-parallel** — see `poly1305.zig`, which holds the
//! full design note. Short version: `L` blocks per multiply in a 5×26-bit limb
//! layout, `L` comptime-selected from the target (AVX2/AVX-512 → 8, plus a
//! 4-lane half engine for medium runs), hybridised with
//! `std.crypto.onetimeauth.Poly1305` as the serial core so that inputs below the
//! break-even size run std's code and cannot regress.
//!
//! **The XOR is fused.** `ChaCha20.xor` does not materialise the keystream: a
//! block group is transposed straight out of the `@Vector` state into 64-byte
//! vectors, XORed against unaligned loads of the input, and stored. The previous
//! shape — stage into a `[64 * N]u8`, then `out[j] = in[j] ^ ks[j]` — cost more
//! than the extra copy suggests: LLVM would not vectorise that loop at all
//! (`out` may alias `in`) and emitted one `movzbl`/`xor`/`mov` **per byte**.
//! Fusing took `xor` from 1102 to 2356 MB/s and the AEAD from 845 to 1394 MB/s
//! at 8 KiB, and 542 -> 1088 MB/s for a 1420-byte WireGuard-sized packet
//! (i7-7920HQ, AVX2, ReleaseFast). The MAC at ~3.9 GB/s and the cipher at
//! ~2.4 GB/s now compose to almost exactly the measured AEAD rate, so neither
//! side has slack left; going further means a wider group (AVX-512) or
//! interleaving the two, not another local fix.
//!
//! The sub-group tail generates one *whole* wide group and discards the unused
//! blocks: a wide group costs about what a single scalar block costs, so this
//! is a win for any tail longer than one block (it is most of the 1420-byte
//! gain), and a tail of one block or less goes to std instead. Only that tail
//! still stages through a stack buffer.
//!
//! **Constant-time.** ChaCha and Poly1305 are inherently constant-time — only
//! add / xor / rotate / (Poly1305) multiply / mask, no secret-indexed memory and
//! no data-dependent branches. The `@Vector` ops preserve this, and the MAC's
//! lane count is a comptime constant rather than a runtime CPU dispatch. Tag
//! comparison uses `std.crypto.timing_safe.eql`. The delegation thresholds add
//! *runtime* branches, but only on message and AD **lengths**, which are
//! public — a packet's size is on the wire before any of it is authenticated.
//! A branch on anything secret would be a timing oracle; a branch on a length
//! is not, and none may be added.
//!
//! API mirrors `std.crypto.stream.chacha.ChaCha20IETF` and
//! `std.crypto.aead.chacha_poly.ChaCha20Poly1305` so consumers can swap it in —
//! and, since 2026-10-13, every other type of those two std files: `ChaCha12`,
//! `ChaCha8`, `ChaCha{20,12,8}With64BitNonce`, `XChaCha{20,12,8}` and the AEADs
//! `ChaCha{12,8}Poly1305`, `XChaCha{20,12,8}Poly1305`, plus `hchacha20`. One
//! engine serves them all: `chachaCore` takes the round count, `lastRow` the
//! counter/nonce row (`Layout`), and XChaCha is HChaCha in front of the IETF
//! types with the subkey wiped after the call.

const std = @import("std");
const mem = std.mem;
const math = std.math;
const poly1305 = @import("poly1305.zig");
/// Lane-parallel Poly1305 (see `poly1305.zig`); falls back to
/// `std.crypto.onetimeauth.Poly1305` at comptime on targets without a usable
/// wide SIMD integer multiply.
pub const Poly1305 = poly1305.Poly1305;
const AuthenticationError = std.crypto.errors.AuthenticationError;

/// std's ChaCha20 and ChaCha20-Poly1305. These are **both** the oracle the
/// tests below differentiate against **and** the implementation this module
/// runs on short inputs — see `delegate_max_bytes` and `aead_short_max`.
/// One name for both roles on purpose: "byte-identical to std" is the module's
/// contract, and on the short path it holds because the code *is* std's.
const StdChaCha = std.crypto.stream.chacha.ChaCha20IETF;
const StdAead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
/// The short AEAD path's MAC: std's scalar Poly1305 directly. The lane engine
/// takes over only above `wide_min_groups` groups, which this path's inputs
/// barely reach, and its frame (the power table) is what made the dead stack
/// 2.3 KiB deep.
const StdPoly = std.crypto.onetimeauth.Poly1305;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "SIMD-accelerated ChaCha20-Poly1305 and XChaCha20-Poly1305 AEAD (RFC 8439) — a throughput-specialized, byte-exact duplicate of `std.crypto.aead.chacha_poly` and `std.crypto.stream.chacha`, every variant.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any (SIMD via `@Vector`)",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec, // pure computation, no I/O
    .concurrency = .reentrant, // no shared state
    .model_after = "RFC 8439 (ChaCha20-Poly1305); block-parallel @Vector transpose layout after the vectorised std.crypto.stream.chacha; lane-parallel 5x26-bit-limb Poly1305 (r^L powers) hybridised with std.crypto.onetimeauth.Poly1305 as the serial core",
    .deps = .{}, // std only
};

// ── ChaCha20 (IETF, 96-bit nonce, 32-bit counter) ────────────────────────────

/// Number of blocks processed in parallel in the wide path. `@Vector(8, u32)`
/// lowers to 256-bit AVX2 on targets that enable it; to paired SSE2 otherwise.
const wide = 8;

/// Runs of at most this many bytes are handed to `StdChaCha` instead of being
/// generated here. 64 = one ChaCha block: below a whole block this engine has
/// no cheaper shape than a whole block, and std's does.
///
/// **MEASURED, not guessed** — i7-7920HQ, AVX2, ReleaseFast, `-Dcpu=native`,
/// from the `chacha20 xor by size` table in `bench.zig` (ns per call, minimum
/// of 5 runs; re-derive by rerunning it):
///
/// ```
///  BEFORE   16 B   32 B   48 B   64 B    80 B    96 B   144 B   512 B
///    ours  138.8  131.0  139.3  131.6   230.5   221.1   230.9   217.4
///     std  102.9  108.8  115.6  135.9   232.0   239.3   283.6   726.6
///   ratio   0.74x  0.83x  0.83x  1.03x   1.01x   1.08x   1.23x   3.34x
///
///  AFTER (this constant in place)
///   ratio   1.00x  1.01x  1.00x  1.01x   1.05x   1.14x   1.25x   3.22x
/// ```
///
/// The *shape* is the point, not the individual numbers. Our cost is flat in
/// the length — a partial block costs a whole block, and a sub-group tail
/// costs a whole 8-block group — while std's rises with it. So there is
/// exactly one crossover and it sits at one block: under 64 bytes we computed
/// a full block-parallel block that std's in-block-vectorised core does in
/// ~25% less time, and from 64 bytes up the wide group is ahead and pulls away
/// (3.2x by 512 B). Anything shorter than a block was pure loss for us.
///
/// This is the same hybrid the Poly1305 sibling already uses (`poly1305.zig`,
/// `wide_min_groups`): keep std for the region where std is faster, rather
/// than ship a documented regression.
///
/// **One length still loses: exactly 128 bytes (0.84x).** It is not a trend
/// and not ours — with AVX2, std runs exactly two blocks as a single degree-2
/// pass with no partial-block tail, the cheapest shape std has; at 129 bytes
/// std is back to 1.25x behind us, and at 65-120 we are already 1.03-1.14x
/// ahead. Raising this constant to cover 128 would hand back every one of
/// those wins to buy one size, so it stays at 64 and the loss is recorded here
/// rather than rounded away. It does not reach the AEAD: a 128-byte AEAD call
/// is inside `aead_short_max` and runs std end to end.
const delegate_max_bytes = 64;

// ── path witness (test builds only) ──────────────────────────────────────────
//
// A threshold bug is **byte-invisible**. Both engines are correct and produce
// identical output, so a reversed comparison — short packets taking the wide
// path, long ones taking std — passes every KAT, every differential against
// std, every in-place and unaligned sweep and every fuzz case in this file. It
// is a pure performance property, and the only thing that would notice is a
// benchmark nobody runs in CI.
//
// So record which engine each call took, and let a test assert it. This is the
// ONLY guard the thresholds have; without it they are unguarded, not
// under-guarded.
//
// `is_test` is a comptime constant, so outside a test build `Path` is `void`,
// every `note` below is a store to a zero-sized value, and none of it reaches
// the object file. It is not a runtime dispatch flag and non-test code must
// never read it. It also means the module's `.concurrency = .reentrant` claim
// still holds for everything that ships — the mutable state exists only in a
// test binary, where these tests are single-threaded.

const builtin = @import("builtin");

/// Which engine a call used: std's (short stream input; everything on a target
/// without vector registers) or one of this module's own.
pub const Path = enum { std_delegated, wide, short };

const Witness = if (builtin.is_test) Path else void;
const witness_init: Witness = if (builtin.is_test) .wide else {};

/// Engine taken by the last `ChaCha20.xor` / `ChaCha20.stream` call. For a call
/// long enough to run whole wide groups, this is the engine that handled the
/// TAIL, so it also pins the tail branch's direction.
pub var chacha_path: Witness = witness_init;
/// Engine taken by the last `ChaCha20Poly1305.encrypt` / `.decrypt` call.
pub var aead_path: Witness = witness_init;

inline fn note(w: *Witness, p: Path) void {
    if (builtin.is_test) w.* = p;
}

/// Test-only: force every call past the delegation thresholds, so a vector
/// that is short enough to be handed to std can be run through THIS module's
/// engine as well.
///
/// ⛔ It exists because of what the 2026-09-02 audit measured: **three of the
/// four RFC 8439 vectors in this file execute std's code, not ours.** §2.3.2
/// (64 B) and §2.8.2 (114 + 12 = 126 B) are inside `delegate_max_bytes` /
/// `aead_short_max`, and §2.5.2 (34 B) is below the MAC's wide threshold —
/// so the AEAD had NO external vector running its own path, and the
/// length-sweep differential against std, which is a real oracle above the
/// thresholds, is vacuous below them: oracle and implementation are the same
/// code. The prior audit's `A1 external-anchor: PASS` predates the thresholds
/// (`d1635787`) and was never re-checked.
///
/// Like the witness above, this is `void` outside a test build and reaches no
/// object file that ships.
const ForceWide = if (builtin.is_test) bool else void;
pub var force_wide: ForceWide = if (builtin.is_test) false else {};

/// The target has vector registers. Without them (MIPS, plain RISC-V or ARM,
/// wasm without simd128) LLVM expands this module's 8-block group into scalar
/// code, unrolled: about 270 KB on MIPS32. Every call is std's there.
pub const vectors = std.simd.suggestVectorLength(u32) != null;

/// Test-only: take the route of a target without vector registers.
pub var force_std: ForceWide = if (builtin.is_test) false else {};

/// Comptime-known outside a test build, so the engines not taken are not built.
inline fn stdOnly() bool {
    if (builtin.is_test) return (force_std or !vectors) and !force_wide;
    return !vectors;
}

/// The effective delegation threshold for the stream cipher: `n`; every length
/// without vector registers; 0 while a test is forcing this module's own engine.
inline fn delegateLimit(comptime n: usize) usize {
    if (stdOnly()) return math.maxInt(usize);
    if (builtin.is_test) return if (force_wide) 0 else n;
    return n;
}

/// True when a ChaCha20 call of `len` bytes starting at block `counter` would
/// run past the 32-bit block counter.
///
/// ⛔ RFC 8439 §2.3: the counter must not wrap. A wrap restarts the keystream
/// and reuses it — a two-time pad, silently. This used to be
/// `std.debug.assert`, which is **absent in the mode this module's own SPEC
/// tells you to ship** ("ship `ReleaseFast` if constant time matters"), and
/// the audit of 2026-09-02 reproduced the consequence: `stream(128 B,
/// counter = 0xFFFF_FFFF)` in ReleaseFast returns bytes 64..128 that are
/// byte-identical to `keystream(counter = 0)`. With a comptime counter the
/// violated `unreachable` became UB and the test SEGV'd instead.
///
/// It is a `@panic` and not an error return because the signature is `void`
/// on both public entry points and the condition is a caller bug, not a
/// runtime state: the caller must re-key or advance the nonce. A crash is
/// availability; a silent two-time pad is confidentiality, and the campaign's
/// own rule is that the second is worse. The predicate is `pub` so the
/// arithmetic can be pinned by tests without provoking the panic.
pub fn counterWouldWrap(len: usize, counter: u32) bool {
    const blocks = len / 64 + @intFromBool(len % 64 != 0); // no `len + 63`: it overflows at the top of usize
    return @as(u64, blocks) + counter > (@as(u64, 1) << 32);
}

/// The `out.len == in.len` contract of every cipher/AEAD entry point, checked in
/// EVERY build mode: a bare `assert` is undefined behaviour in ReleaseFast, and
/// a short `out` is then an out-of-bounds write.
inline fn checkSameLen(out_len: usize, in_len: usize) void {
    if (out_len != in_len) @panic("chachapoly: output length differs from input length");
}

const counter_wrap_message = "chachapoly: the ChaCha block counter would wrap — keystream reuse (two-time pad). Re-key or advance the nonce.";

const native_endian = @import("builtin").cpu.arch.endian();

const sigma = [4]u32{ 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }; // "expand 32-byte k"

fn keyToWords(key: [32]u8) [8]u32 {
    var k: [8]u32 = undefined;
    inline for (0..8) |i| k[i] = mem.readInt(u32, key[i * 4 ..][0..4], .little);
    return k;
}

/// The two layouts of the state's last row (words 12..15). `.ietf`: RFC 8439 —
/// a 32-bit block counter and a 96-bit nonce. `.nonce64`: Bernstein's original
/// ChaCha — a 64-bit block counter (words 12, 13) and a 64-bit nonce, as
/// `std.crypto.stream.chacha.ChaCha20With64BitNonce` and libsodium's
/// `crypto_stream_chacha20`.
const Layout = enum { ietf, nonce64 };

/// The counter type of `layout`.
fn CounterOf(comptime layout: Layout) type {
    return if (layout == .ietf) u32 else u64;
}

/// Nonce bytes -> the nonce words of the last state row (3 for `.ietf`, 2 for
/// `.nonce64`).
fn nonceWords(comptime n: usize, nonce: [4 * n]u8) [n]u32 {
    var w: [n]u32 = undefined;
    inline for (0..n) |i| w[i] = mem.readInt(u32, nonce[4 * i ..][0..4], .little);
    return w;
}

/// The last state row for `N` consecutive blocks starting at `counter` (block j
/// uses counter `counter +% j`), in the transpose layout. For `.nonce64` the
/// per-lane increment carries from word 12 into word 13, as the original
/// construction's 64-bit counter does.
inline fn lastRow(comptime N: usize, comptime layout: Layout, counter: CounterOf(layout), n: [if (layout == .ietf) 3 else 2]u32) [4]@Vector(N, u32) {
    const V = @Vector(N, u32);
    const iota: V = comptime blk: {
        var a: [N]u32 = undefined;
        for (0..N) |j| a[j] = j;
        break :blk a;
    };
    if (layout == .ietf) return .{ @as(V, @splat(counter)) +% iota, @splat(n[0]), @splat(n[1]), @splat(n[2]) };
    const lo0: V = @splat(@as(u32, @truncate(counter)));
    const lo = lo0 +% iota;
    const carry = @select(u32, lo < lo0, @as(V, @splat(1)), @as(V, @splat(0)));
    return .{ lo, @as(V, @splat(@as(u32, @truncate(counter >> 32)))) +% carry, @splat(n[0]), @splat(n[1]) };
}

/// Compute the ChaCha state (`rounds` = 20, 12 or 8) for `N` consecutive
/// blocks whose last row is `row3` (see `lastRow`), returning the 16
/// post-`+= s` state words in the block-parallel **transpose layout**: word i
/// of every one of the N blocks lives in lane i..N of `x[i]`. The words are NOT
/// yet in memory order — `blockWords` / `transpose8` do that transpose, and
/// only they may.
///
/// `inline`: as a call it returned the 16 vectors through memory and the
/// transpose reloaded them; inlined into the group loop the AEAD went
/// 1.14 → 1.10× OpenSSL at 16 KiB (2026-10-13).
inline fn chachaCore(comptime N: usize, comptime rounds: comptime_int, k: [8]u32, row3: [4]@Vector(N, u32)) [16]@Vector(N, u32) {
    const V = @Vector(N, u32);
    const splat = struct {
        inline fn f(x: u32) V {
            return @splat(x);
        }
    }.f;

    const s = [16]V{
        splat(sigma[0]), splat(sigma[1]), splat(sigma[2]), splat(sigma[3]),
        splat(k[0]),     splat(k[1]),     splat(k[2]),     splat(k[3]),
        splat(k[4]),     splat(k[5]),     splat(k[6]),     splat(k[7]),
        row3[0],         row3[1],         row3[2],         row3[3],
    };

    var x = s;
    comptime var round: usize = 0;
    inline while (round < rounds / 2) : (round += 1) {
        if (comptime N == 8 and has_avx2) {
            fourRounds(V, &x, .{ 0, 1, 2, 3 }, .{ 4, 5, 6, 7 }, .{ 8, 9, 10, 11 }, .{ 12, 13, 14, 15 });
            fourRounds(V, &x, .{ 0, 1, 2, 3 }, .{ 5, 6, 7, 4 }, .{ 10, 11, 8, 9 }, .{ 15, 12, 13, 14 });
            continue;
        }
        quarterRound(V, &x, 0, 4, 8, 12);
        quarterRound(V, &x, 1, 5, 9, 13);
        quarterRound(V, &x, 2, 6, 10, 14);
        quarterRound(V, &x, 3, 7, 11, 15);
        quarterRound(V, &x, 0, 5, 10, 15);
        quarterRound(V, &x, 1, 6, 11, 12);
        quarterRound(V, &x, 2, 7, 8, 13);
        quarterRound(V, &x, 3, 4, 9, 14);
    }
    inline for (0..16) |i| x[i] +%= s[i];
    return x;
}

/// The transpose. Gather block `j`'s 16 words out of the word-major state into
/// one `@Vector(16, u32)` in block order. Zig 0.17 defines a vector -> byte
/// array `@bitCast` as little-endian on every target (lane 0's low byte first),
/// so the `@bitCast` to `[64]u8` is the little-endian keystream block RFC 8439
/// specifies on both endiannesses; no byte swap (0.16's bitcast followed
/// memory order and needed one on big-endian — keeping it double-swapped).
///
/// Every consumer of the core goes through here, so there is exactly one place
/// that knows the lane layout. LLVM recognises the lane-extract pattern and
/// lowers it to a shuffle network (verified in the disassembly), not to 16
/// scalar extracts.
inline fn blockWords(comptime N: usize, x: [16]@Vector(N, u32), comptime j: usize) @Vector(16, u32) {
    var w: @Vector(16, u32) = undefined;
    inline for (0..16) |i| w[i] = x[i][j];
    return w;
}

/// The 8-lane transpose as register shuffles: for word group `g` (words
/// 4g..4g+3), `vpunpck{l,h}dq` then `vpunpck{l,h}qdq` leave block `j`'s four
/// words in the low 128 bits and block `j+4`'s in the high 128 bits of `u[j]`;
/// `vperm2i128` then joins two groups into 32 contiguous keystream bytes.
/// `blockWords` at N = 8 lowered to 128 scalar `vpinsrd` per 8 blocks — the
/// largest cost outside the rounds (2026-10-13, i7-7920HQ: ChaCha20 at
/// 16 KiB 1.30 → 1.18 TSC cycles/B, OpenSSL 1.02–1.07). Returns, per block,
/// its two 32-byte halves in memory order (little-endian targets only; the
/// callers check `fast_transpose`).
inline fn transpose8(x: [16]@Vector(8, u32)) [8][2]@Vector(8, u32) {
    const V = @Vector(8, u32);
    const lo32 = @Vector(8, i32){ 0, ~@as(i32, 0), 1, ~@as(i32, 1), 4, ~@as(i32, 4), 5, ~@as(i32, 5) };
    const hi32 = @Vector(8, i32){ 2, ~@as(i32, 2), 3, ~@as(i32, 3), 6, ~@as(i32, 6), 7, ~@as(i32, 7) };
    const lo64 = @Vector(8, i32){ 0, 1, ~@as(i32, 0), ~@as(i32, 1), 4, 5, ~@as(i32, 4), ~@as(i32, 5) };
    const hi64 = @Vector(8, i32){ 2, 3, ~@as(i32, 2), ~@as(i32, 3), 6, 7, ~@as(i32, 6), ~@as(i32, 7) };
    const lo128 = @Vector(8, i32){ 0, 1, 2, 3, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 2), ~@as(i32, 3) };
    const hi128 = @Vector(8, i32){ 4, 5, 6, 7, ~@as(i32, 4), ~@as(i32, 5), ~@as(i32, 6), ~@as(i32, 7) };

    // u[g][j]: group g, block j in the low half and block j+4 in the high half.
    var u: [4][4]V = undefined;
    inline for (0..4) |g| {
        const a = x[4 * g];
        const b = x[4 * g + 1];
        const c = x[4 * g + 2];
        const d = x[4 * g + 3];
        const t0 = @shuffle(u32, a, b, lo32);
        const t1 = @shuffle(u32, c, d, lo32);
        const t2 = @shuffle(u32, a, b, hi32);
        const t3 = @shuffle(u32, c, d, hi32);
        u[g] = .{
            @shuffle(u32, t0, t1, lo64),
            @shuffle(u32, t0, t1, hi64),
            @shuffle(u32, t2, t3, lo64),
            @shuffle(u32, t2, t3, hi64),
        };
    }
    var out: [8][2]V = undefined;
    inline for (0..4) |j| {
        out[j] = .{ @shuffle(u32, u[0][j], u[1][j], lo128), @shuffle(u32, u[2][j], u[3][j], lo128) };
        out[j + 4] = .{ @shuffle(u32, u[0][j], u[1][j], hi128), @shuffle(u32, u[2][j], u[3][j], hi128) };
    }
    return out;
}

/// Whether the shuffle transpose applies: the wide group is 8 blocks and the
/// target stores u32 little-endian (so a word vector IS the keystream bytes).
const fast_transpose = wide == 8 and native_endian == .little;

/// Fill `ks` with the keystream for `N` blocks whose last row is `row3`.
fn keystream(comptime N: usize, comptime rounds: comptime_int, ks: *[64 * N]u8, k: [8]u32, row3: [4]@Vector(N, u32)) void {
    const x = chachaCore(N, rounds, k, row3);
    if (N == 8 and fast_transpose) {
        const t = transpose8(x);
        // Through a u8 vector: zig 0.17 lowers a vector -> byte-array
        // `@bitCast` of another element type byte by byte; vector -> vector
        // is free and has the same little-endian-logical meaning.
        inline for (0..8) |j| {
            ks[64 * j ..][0..32].* = @as(@Vector(32, u8), @bitCast(t[j][0]));
            ks[64 * j + 32 ..][0..32].* = @as(@Vector(32, u8), @bitCast(t[j][1]));
        }
        return;
    }
    inline for (0..N) |j| {
        ks[64 * j ..][0..64].* = @as(@Vector(64, u8), @bitCast(blockWords(N, x, j)));
    }
}

/// **Fused** keystream-and-XOR for a whole group of `N` blocks: the keystream
/// never becomes bytes in memory. Each block is transposed straight into a
/// 64-byte vector, XORed against an unaligned load of `in`, and stored to `out`
/// — no `[64 * N]u8` staging buffer and no bytewise loop (the bytewise loop is
/// what LLVM refused to vectorise, because `out` may alias `in`).
///
/// `out` and `in` may be the same pointer (in-place): every byte of a block is
/// read before any byte of that block is written.
inline fn xorBlocks(comptime N: usize, out: *[64 * N]u8, in: *const [64 * N]u8, x: [16]@Vector(N, u32)) void {
    if (N == 8 and fast_transpose) {
        const Half = @Vector(32, u8);
        const t = transpose8(x);
        inline for (0..8) |j| {
            inline for (0..2) |h| {
                const ks: Half = @bitCast(t[j][h]);
                const src: Half = in[64 * j + 32 * h ..][0..32].*;
                out[64 * j + 32 * h ..][0..32].* = @as([32]u8, src ^ ks);
            }
        }
        return;
    }
    const Block = @Vector(64, u8);
    inline for (0..N) |j| {
        const ks: Block = @bitCast(blockWords(N, x, j));
        // Unaligned load/store: callers hand us arbitrary `[]u8` slices, so
        // nothing may be assumed about alignment. `[64]u8` has alignment 1.
        const src: Block = in[64 * j ..][0..64].*;
        out[64 * j ..][0..64].* = @as([64]u8, src ^ ks);
    }
}

/// XOR `ks` into `in` -> `out` for a partial (sub-group) run, in vector-width
/// chunks with a bytewise remainder. Both loop bounds are functions of the
/// message length, which is public; nothing here depends on key or plaintext.
inline fn xorTail(out: []u8, in: []const u8, ks: []const u8) void {
    const Chunk = @Vector(32, u8);
    var j: usize = 0;
    while (j + 32 <= ks.len) : (j += 32) {
        const a: Chunk = in[j..][0..32].*;
        const b: Chunk = ks[j..][0..32].*;
        out[j..][0..32].* = @as([32]u8, a ^ b);
    }
    // The remainder (< 32 B) in power-of-two pieces rather than byte by byte:
    // which pieces run depends on the length only.
    inline for ([_]usize{ 16, 8, 4, 2, 1 }) |w| {
        if (ks.len - j >= w) {
            const T = @Vector(w, u8);
            const a: T = in[j..][0..w].*;
            const b: T = ks[j..][0..w].*;
            out[j..][0..w].* = @as([w]u8, a ^ b);
            j += w;
        }
    }
}

/// An empty asm statement the value passes through, so LLVM cannot move the
/// next rotate across the XOR before it. Without it LLVM rewrote
/// `rotl(x ^ y, 16|8)` as `rotl(x) ^ rotl(y)` — two `vpshufb` instead of one,
/// 316 instead of 160 per 8 blocks, on Intel's single shuffle port
/// (2026-10-13). LLVM backend on x86 only, and only when `V` fits one vector
/// register (`"x"` cannot hold a 256-bit vector without AVX: the baseline
/// build failed to allocate it) and only for vectors (HChaCha's scalar `u32`
/// rounds have nothing to protect); elsewhere the value passes as is.
// Container-level, so they are comptime: `cpu.has` is an ordinary function,
// and called inside `noReassoc` its test ran at run time, emitting the asm for
// every target (the baseline build then failed on it).
const asm_barrier_ok = builtin.zig_backend == .stage2_llvm and builtin.cpu.arch.isX86();
const has_avx = builtin.cpu.has(.x86, .avx);
const has_avx512f = builtin.cpu.has(.x86, .avx512f);
const has_avx2 = builtin.cpu.has(.x86, .avx2);

inline fn noReassoc(comptime V: type, v: V) V {
    const use = comptime asm_barrier_ok and @typeInfo(V) == .vector and (@bitSizeOf(V) <= 128 or
        (@bitSizeOf(V) <= 256 and has_avx) or
        (@bitSizeOf(V) <= 512 and has_avx512f));
    return if (use) asm (""
        : [out] "=x" (-> V),
        : [in] "0" (v),
    ) else v;
}

/// Four quarter rounds with one operation of all four, then the next: the eight
/// `quarterRound` calls one after the other cost 3 % more cycles per 8-block
/// group, with LLVM spilling fewer vectors there, not more (i7-7920HQ, 2026-11-04:
/// 1424 B open 3414 -> 3315 cycles, 16 KiB 29975 -> 29043). A generated AVX2 loop
/// with one spilled register was 3-5 % slower than the eight calls. AVX2 only: on
/// baseline, where 8 lanes are two SSE registers, this order cost 2-4 %.
inline fn fourRounds(comptime V: type, x: *[16]V, comptime a: [4]usize, comptime b: [4]usize, comptime c: [4]usize, comptime d: [4]usize) void {
    inline for (0..4) |i| x[a[i]] +%= x[b[i]];
    inline for (0..4) |i| x[d[i]] = math.rotl(V, noReassoc(V, x[d[i]] ^ x[a[i]]), @as(u32, 16));
    inline for (0..4) |i| x[c[i]] +%= x[d[i]];
    inline for (0..4) |i| x[b[i]] = math.rotl(V, x[b[i]] ^ x[c[i]], @as(u32, 12));
    inline for (0..4) |i| x[a[i]] +%= x[b[i]];
    inline for (0..4) |i| x[d[i]] = math.rotl(V, noReassoc(V, x[d[i]] ^ x[a[i]]), @as(u32, 8));
    inline for (0..4) |i| x[c[i]] +%= x[d[i]];
    inline for (0..4) |i| x[b[i]] = math.rotl(V, x[b[i]] ^ x[c[i]], @as(u32, 7));
}

inline fn quarterRound(comptime V: type, x: *[16]V, a: usize, b: usize, c: usize, d: usize) void {
    x[a] +%= x[b];
    x[d] = math.rotl(V, noReassoc(V, x[d] ^ x[a]), @as(u32, 16));
    x[c] +%= x[d];
    x[b] = math.rotl(V, x[b] ^ x[c], @as(u32, 12));
    x[a] +%= x[b];
    x[d] = math.rotl(V, noReassoc(V, x[d] ^ x[a]), @as(u32, 8));
    x[c] +%= x[d];
    x[b] = math.rotl(V, x[b] ^ x[c], @as(u32, 7));
}

/// The short engine (2026-11-03): `2 * P` consecutive blocks of the IETF
/// keystream starting at block 0, written to `ks` in memory order. Two blocks
/// share one 8-lane register (block `2p` in the low four lanes, `2p + 1` in
/// the high four), the rows are the diagonal layout of one block (`std`'s
/// "degree 2" shape), and the `P` pairs run interleaved. This is what the
/// short AEAD needs and `std` does not give in one call: block 0 is the
/// Poly1305 key and the blocks after it are the keystream, from ONE pass (the
/// delegation to `std` ran two cores for the same two blocks, each with a
/// bytewise tail: 237 of 331 ns at 64 B, against 174 ns for x/crypto).
/// Constant time: add, xor, rotate and fixed-lane shuffles only.
inline fn shortKeystream(comptime P: usize, comptime rounds: comptime_int, ks: *[128 * P]u8, k: [8]u32, n: [3]u32) void {
    const V = @Vector(8, u32);
    const Q = @Vector(4, u32);
    const a0: V = .{ sigma[0], sigma[1], sigma[2], sigma[3], sigma[0], sigma[1], sigma[2], sigma[3] };
    const b0: V = .{ k[0], k[1], k[2], k[3], k[0], k[1], k[2], k[3] };
    const c0: V = .{ k[4], k[5], k[6], k[7], k[4], k[5], k[6], k[7] };
    var s: [P][4]V = undefined;
    inline for (0..P) |p| {
        const lo: u32 = 2 * p;
        s[p] = .{ a0, b0, c0, .{ lo, n[0], n[1], n[2], lo + 1, n[0], n[1], n[2] } };
    }
    // Row rotations inside each 128-bit half (the diagonal step and its undo).
    const m1 = @Vector(8, i32){ 1, 2, 3, 0, 5, 6, 7, 4 };
    const m2 = @Vector(8, i32){ 2, 3, 0, 1, 6, 7, 4, 5 };
    const m3 = @Vector(8, i32){ 3, 0, 1, 2, 7, 4, 5, 6 };
    var x = s;
    comptime var round: usize = 0;
    inline while (round < rounds / 2) : (round += 1) {
        inline for (0..P) |p| shortQuarterRound(V, &x[p]);
        inline for (0..P) |p| {
            x[p][1] = @shuffle(u32, x[p][1], undefined, m1);
            x[p][2] = @shuffle(u32, x[p][2], undefined, m2);
            x[p][3] = @shuffle(u32, x[p][3], undefined, m3);
        }
        inline for (0..P) |p| shortQuarterRound(V, &x[p]);
        inline for (0..P) |p| {
            x[p][1] = @shuffle(u32, x[p][1], undefined, m3);
            x[p][2] = @shuffle(u32, x[p][2], undefined, m2);
            x[p][3] = @shuffle(u32, x[p][3], undefined, m1);
        }
    }
    inline for (0..P) |p| {
        inline for (0..4) |r| {
            const y = x[p][r] +% s[p][r];
            const lo: Q = @shuffle(u32, y, undefined, @Vector(4, i32){ 0, 1, 2, 3 });
            const hi: Q = @shuffle(u32, y, undefined, @Vector(4, i32){ 4, 5, 6, 7 });
            // Through a u8 vector, as `keystream` does (0.17 lowers a vector ->
            // byte-array `@bitCast` of another element type byte by byte).
            ks[128 * p + 16 * r ..][0..16].* = @as(@Vector(16, u8), @bitCast(lo));
            ks[128 * p + 64 + 16 * r ..][0..16].* = @as(@Vector(16, u8), @bitCast(hi));
        }
    }
}

/// One column-wise quarter round over the four rows of a block pair (all
/// four columns at once, in every 128-bit half).
inline fn shortQuarterRound(comptime V: type, x: *[4]V) void {
    x[0] +%= x[1];
    x[3] = math.rotl(V, noReassoc(V, x[3] ^ x[0]), @as(u32, 16));
    x[2] +%= x[3];
    x[1] = math.rotl(V, x[1] ^ x[2], @as(u32, 12));
    x[0] +%= x[1];
    x[3] = math.rotl(V, noReassoc(V, x[3] ^ x[0]), @as(u32, 8));
    x[2] +%= x[3];
    x[1] = math.rotl(V, x[1] ^ x[2], @as(u32, 7));
}

/// std's stream cipher for `rounds` and `layout` — the oracle and the short
/// path, as `StdChaCha` is for ChaCha20.
fn StdStream(comptime rounds: comptime_int, comptime layout: Layout) type {
    const c = std.crypto.stream.chacha;
    return switch (layout) {
        .ietf => switch (rounds) {
            20 => c.ChaCha20IETF,
            12 => c.ChaCha12IETF,
            8 => c.ChaCha8IETF,
            else => @compileError("chachapoly: rounds must be 20, 12 or 8"),
        },
        .nonce64 => switch (rounds) {
            20 => c.ChaCha20With64BitNonce,
            12 => c.ChaCha12With64BitNonce,
            8 => c.ChaCha8With64BitNonce,
            else => @compileError("chachapoly: rounds must be 20, 12 or 8"),
        },
    };
}

/// True when a `.nonce64` call of `len` bytes starting at block `counter`
/// would run past the 64-bit block counter. `counterWouldWrap` for the
/// original construction; same rule, same `@panic`.
pub fn counterWouldWrap64(len: usize, counter: u64) bool {
    const blocks = len / 64 + @intFromBool(len % 64 != 0); // no `len + 63`: it overflows at the top of usize
    return @as(u128, blocks) + counter > (@as(u128, 1) << 64);
}

/// The ChaCha stream cipher with `rounds` rounds and the `layout` counter /
/// nonce row. API-compatible with std's `ChaCha{20,12,8}IETF` (`.ietf`) and
/// `ChaCha{20,12,8}With64BitNonce` (`.nonce64`); byte-identical to them.
fn ChaChaStream(comptime rounds: comptime_int, comptime layout: Layout) type {
    return struct {
        pub const key_length = 32;
        pub const nonce_length = if (layout == .ietf) 12 else 8;
        pub const block_length = 64;
        /// The block counter: 32 bits (`.ietf`), 64 bits (`.nonce64`).
        pub const Counter = CounterOf(layout);

        const Std = StdStream(rounds, layout);
        const nonce_words = nonce_length / 4;

        fn wouldWrap(len: usize, counter: Counter) bool {
            return if (layout == .ietf) counterWouldWrap(len, counter) else counterWouldWrap64(len, counter);
        }

        /// XOR the keystream (starting at block `counter`) into `in`,
        /// writing to `out`. Panics (`chachapoly: ...`, in every build mode)
        /// unless `out.len == in.len`. NOT authenticated on its own.
        ///
        /// `out` and `in` must be either the **same** slice (in-place, which is what
        /// the AEAD and every network consumer does) or **disjoint**. Partially
        /// overlapping slices are not supported — the fused path reads a whole
        /// 64-byte block before writing it, as std's block-buffered `xor` does.
        pub fn xor(out: []u8, in: []const u8, counter: Counter, key: [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(in.len <= delegateLimit(delegate_max_bytes));
            xorBody(out, in, counter, &key, nonce);
        }

        /// `xor` with the key by pointer: no key copy in the caller's frame (the
        /// dead-stack-clean form; `xor` takes std's by-value shape).
        pub fn xorInto(out: []u8, in: []const u8, counter: Counter, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(in.len <= delegateLimit(delegate_max_bytes));
            xorBody(out, in, counter, key, nonce);
        }

        /// `xor`'s body, one frame down so `burnFor` reaches what it left (see
        /// `burnStack`). The AEAD calls this directly and burns once itself.
        noinline fn xorBody(out: []u8, in: []const u8, counter: Counter, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            checkSameLen(out.len, in.len);
            // In EVERY build — see `counterWouldWrap`.
            if (wouldWrap(in.len, counter)) @panic(counter_wrap_message);
            // Short whole call -> std, before anything else happens. See
            // `delegate_max_bytes`. This is a strict SUBSET of the tail branch at
            // the bottom (if it fires, the group loop cannot run and `rem` would
            // equal `in.len`), so the two comparisons cannot disagree about which
            // engine a given length gets; it exists only to return before the
            // function builds the wide path's 512-byte stack frame and splits the
            // key/nonce into words. Measured worth ~6 ns of a ~108 ns call — the
            // difference between 0.95x and 1.01x against std at 16 bytes.
            //
            // Branch on the message LENGTH, which is public (it is on the wire
            // before a byte is decrypted). Never on key or plaintext.
            if (stdOnly() or in.len <= delegateLimit(delegate_max_bytes)) {
                note(&chacha_path, .std_delegated);
                return Std.xor(out, in, counter, key.*, nonce);
            }
            note(&chacha_path, .wide);
            const groups = in.len / (64 * wide);
            if (groups > 0) xorGroups(out, in, groups, counter, key, nonce);
            const i = groups * 64 * wide;
            const ctr = counter +% @as(Counter, @intCast(groups * wide));

            // Fewer than `wide` whole blocks left. Both branches are on the
            // *message length*, which is public — a ChaCha message length is
            // visible on the wire before a byte of it is decrypted. NOTHING here
            // may become a branch on key or plaintext; that would be a timing
            // oracle, whereas this is not.
            //
            // Called from here, not from inside `xorGroups`: three sibling frames
            // instead of std's and the tail's on top of the group loop's 1.9 KiB
            // kept the AEAD's dead stack 1 KiB shallower, and the burn is paid per
            // call (2026-11-04).
            const rem = in.len - i;
            if (rem > delegateLimit(delegate_max_bytes)) {
                xorPartial(out[i..], in[i..], ctr, key, nonce);
            } else if (rem > 0) {
                // Under one block: std wins, so std runs it. See
                // `delegate_max_bytes` for the measurement.
                note(&chacha_path, .std_delegated);
                Std.xor(out[i..], in[i..], ctr, key.*, nonce);
            }
        }

        /// The wide engine's whole groups: fused, no staging buffer.
        noinline fn xorGroups(out: []u8, in: []const u8, groups: usize, counter: Counter, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            const k = keyToWords(key.*);
            const n = nonceWords(nonce_words, nonce);
            var ctr = counter;
            for (0..groups) |g| {
                const i = g * 64 * wide;
                const x = chachaCore(wide, rounds, k, lastRow(wide, layout, ctr, n));
                xorBlocks(wide, out[i..][0 .. 64 * wide], in[i..][0 .. 64 * wide], x);
                ctr +%= wide;
            }
        }

        /// 65..`64 * wide - 1` bytes. A wide group costs about the same as ONE
        /// scalar block — same instruction count, `wide` times the width — so
        /// generating all `wide` blocks and discarding the unused suffix beats any
        /// narrower loop as soon as more than one block is left (measured: flat
        /// ~220 ns for every tail from 65 to 512 bytes). The discarded lanes may
        /// carry counters past the counter's end (`+% iota`); those bytes are never
        /// emitted, so the anti-wrap guarantee is unaffected.
        noinline fn xorPartial(out: []u8, in: []const u8, ctr: Counter, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            const k = keyToWords(key.*);
            const n = nonceWords(nonce_words, nonce);
            var ks: [64 * wide]u8 = undefined;
            keystream(wide, rounds, &ks, k, lastRow(wide, layout, ctr, n));
            xorTail(out, in, ks[0..in.len]);
        }

        /// Write the raw keystream (starting at block `counter`) into `out`.
        pub fn stream(out: []u8, counter: Counter, key: [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(out.len <= delegateLimit(delegate_max_bytes));
            streamBody(out, counter, &key, nonce);
        }

        /// `stream` with the key by pointer (the dead-stack-clean form).
        pub fn streamInto(out: []u8, counter: Counter, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(out.len <= delegateLimit(delegate_max_bytes));
            streamBody(out, counter, key, nonce);
        }

        noinline fn streamBody(out: []u8, counter: Counter, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            // See `counterWouldWrap`: in every build, not just the safe ones.
            if (wouldWrap(out.len, counter)) @panic(counter_wrap_message);
            // Short whole call -> std; see the matching note in `xor`.
            if (stdOnly() or out.len <= delegateLimit(delegate_max_bytes)) {
                note(&chacha_path, .std_delegated);
                return Std.stream(out, counter, key.*, nonce);
            }
            note(&chacha_path, .wide);
            streamWide(out, counter, key, nonce);
        }

        /// The wide engine in its own frame, as `xorGroups`.
        noinline fn streamWide(out: []u8, counter: Counter, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            const k = keyToWords(key.*);
            const n = nonceWords(nonce_words, nonce);
            var ctr = counter;
            var i: usize = 0;

            while (i + 64 * wide <= out.len) : (i += 64 * wide) {
                keystream(wide, rounds, out[i..][0 .. 64 * wide], k, lastRow(wide, layout, ctr, n));
                ctr +%= wide;
            }
            // Tail — see the matching note in `xor`, which this mirrors exactly:
            // one wide group with the unused blocks discarded above the threshold,
            // std below it. Branch on the output length only, which is public.
            const rem = out.len - i;
            if (rem > delegateLimit(delegate_max_bytes)) {
                var ks: [64 * wide]u8 = undefined;
                keystream(wide, rounds, &ks, k, lastRow(wide, layout, ctr, n));
                @memcpy(out[i..], ks[0..rem]);
            } else if (rem > 0) {
                note(&chacha_path, .std_delegated);
                Std.stream(out[i..], ctr, key.*, nonce);
            }
        }
    };
}

/// IETF ChaCha20 stream cipher — 32-byte key, 12-byte nonce, 32-bit counter.
/// API-compatible with `std.crypto.stream.chacha.ChaCha20IETF`.
pub const ChaCha20 = ChaChaStream(20, .ietf);
/// IETF ChaCha with 12 rounds. API-compatible with `std`'s `ChaCha12IETF`.
pub const ChaCha12 = ChaChaStream(12, .ietf);
/// IETF ChaCha with 8 rounds. API-compatible with `std`'s `ChaCha8IETF`.
pub const ChaCha8 = ChaChaStream(8, .ietf);
/// Original ChaCha20 — 8-byte nonce, 64-bit counter. API-compatible with
/// `std`'s `ChaCha20With64BitNonce` and libsodium's `crypto_stream_chacha20`.
pub const ChaCha20With64BitNonce = ChaChaStream(20, .nonce64);
/// Original ChaCha12 (8-byte nonce, 64-bit counter).
pub const ChaCha12With64BitNonce = ChaChaStream(12, .nonce64);
/// Original ChaCha8 (8-byte nonce, 64-bit counter).
pub const ChaCha8With64BitNonce = ChaChaStream(8, .nonce64);

// ── XChaCha (draft-irtf-cfrg-xchacha-03) ─────────────────────────────────────

/// HChaCha with `rounds` rounds (draft-irtf-cfrg-xchacha-03 §2.2): the ChaCha
/// permutation over (sigma, key, `input`) with NO feed-forward, returning
/// words 0..3 and 12..15. The result is a key — secret; the caller wipes it.
/// Scalar: it runs once per call, ahead of the bulk engine.
fn hchacha(comptime rounds: comptime_int, key: *const [32]u8, input: *const [16]u8) [32]u8 {
    var x: [16]u32 = undefined;
    x[0..4].* = sigma;
    inline for (0..8) |i| x[4 + i] = mem.readInt(u32, key[i * 4 ..][0..4], .little);
    inline for (0..4) |i| x[12 + i] = mem.readInt(u32, input[i * 4 ..][0..4], .little);
    comptime var round: usize = 0;
    inline while (round < rounds / 2) : (round += 1) {
        quarterRound(u32, &x, 0, 4, 8, 12);
        quarterRound(u32, &x, 1, 5, 9, 13);
        quarterRound(u32, &x, 2, 6, 10, 14);
        quarterRound(u32, &x, 3, 7, 11, 15);
        quarterRound(u32, &x, 0, 5, 10, 15);
        quarterRound(u32, &x, 1, 6, 11, 12);
        quarterRound(u32, &x, 2, 7, 8, 13);
        quarterRound(u32, &x, 3, 4, 9, 14);
    }
    var out: [32]u8 = undefined;
    inline for (0..4) |i| {
        mem.writeInt(u32, out[i * 4 ..][0..4], x[i], .little);
        mem.writeInt(u32, out[16 + i * 4 ..][0..4], x[12 + i], .little);
    }
    std.crypto.secureZero(u32, &x);
    return out;
}

/// HChaCha20 (draft-irtf-cfrg-xchacha-03 §2.2): the 32-byte subkey XChaCha20
/// derives from `key` and a 16-byte `input`, written to `out`. As Go's
/// `chacha20.HChaCha20` and libsodium's `crypto_core_hchacha20` — for
/// constructions that build their own extended-nonce scheme. `out` is a key:
/// wipe it when done.
pub fn hchacha20(out: *[32]u8, key: *const [32]u8, input: *const [16]u8) void {
    defer burnStack(hchacha_burn);
    hchachaBody(out, key, input);
}

/// `hchacha20`'s body, one frame down so the burn reaches its state words.
noinline fn hchachaBody(out: *[32]u8, key: *const [32]u8, input: *const [16]u8) void {
    out.* = hchacha(20, key, input);
}

/// HChaCha's frame is its 16 state words and a few spills (scalar, no
/// tail buffer); 1 KiB covers it with room to spare.
const hchacha_burn = 1024;

/// The XChaCha subkey and IETF nonce for a 24-byte nonce: HChaCha over its
/// first 16 bytes, then `0000 ‖ nonce[16..24]` (draft §2.3, std's `extend`).
const Extended = struct { key: [32]u8, nonce: [12]u8 };

fn extend(comptime rounds: comptime_int, key: *const [32]u8, nonce: [24]u8) Extended {
    var e: Extended = .{ .key = hchacha(rounds, key, nonce[0..16]), .nonce = undefined };
    @memset(e.nonce[0..4], 0);
    e.nonce[4..].* = nonce[16..24].*;
    return e;
}

/// XChaCha stream cipher (24-byte nonce, 32-bit counter) with `rounds` rounds.
/// API-compatible with std's `XChaCha{20,12,8}IETF`.
fn XChaChaStream(comptime rounds: comptime_int) type {
    return struct {
        pub const key_length = 32;
        pub const nonce_length = 24;
        pub const block_length = 64;

        const Inner = ChaChaStream(rounds, .ietf);

        /// XOR the keystream (starting at block `counter`) into `in`; see `ChaCha20.xor`.
        pub fn xor(out: []u8, in: []const u8, counter: u32, key: [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(in.len <= delegateLimit(delegate_max_bytes));
            xorBody(out, in, counter, &key, nonce);
        }

        /// `xor` with the key by pointer (the dead-stack-clean form).
        pub fn xorInto(out: []u8, in: []const u8, counter: u32, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(in.len <= delegateLimit(delegate_max_bytes));
            xorBody(out, in, counter, key, nonce);
        }

        noinline fn xorBody(out: []u8, in: []const u8, counter: u32, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            var e = extend(rounds, key, nonce);
            defer std.crypto.secureZero(u8, &e.key);
            Inner.xorBody(out, in, counter, &e.key, e.nonce);
        }

        /// Write the raw keystream (starting at block `counter`) into `out`.
        pub fn stream(out: []u8, counter: u32, key: [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(out.len <= delegateLimit(delegate_max_bytes));
            streamBody(out, counter, &key, nonce);
        }

        /// `stream` with the key by pointer (the dead-stack-clean form).
        pub fn streamInto(out: []u8, counter: u32, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            defer burnFor(out.len <= delegateLimit(delegate_max_bytes));
            streamBody(out, counter, key, nonce);
        }

        noinline fn streamBody(out: []u8, counter: u32, key: *const [key_length]u8, nonce: [nonce_length]u8) void {
            var e = extend(rounds, key, nonce);
            defer std.crypto.secureZero(u8, &e.key);
            Inner.streamBody(out, counter, &e.key, e.nonce);
        }
    };
}

/// XChaCha20 (24-byte nonce). API-compatible with `std`'s `XChaCha20IETF`.
pub const XChaCha20 = XChaChaStream(20);
/// XChaCha12 (24-byte nonce, HChaCha12). API-compatible with `std`'s `XChaCha12IETF`.
pub const XChaCha12 = XChaChaStream(12);
/// XChaCha8 (24-byte nonce, HChaCha8). API-compatible with `std`'s `XChaCha8IETF`.
pub const XChaCha8 = XChaChaStream(8);

// ── dead-stack burn ──────────────────────────────────────────────────────────

/// Review 2026-10-08 (MEDIUM; found through `bolt8`'s transport probe).
/// Measured with `stackprobe_test.zig` (ReleaseFast): every `encrypt`,
/// `decrypt`, `xor` and `stream` left the 32-byte key and/or the AEAD's
/// one-time Poly1305 key `r ‖ s` in a dead frame — on std's short path and on
/// the wide one alike, at depths that move with the build's frame layout, so
/// no wipe of a named local can be relied on. Each public entry point runs
/// its body one frame down (`noinline`) and then zeroes the stack below it.
///
/// The size follows the path the PUBLIC length selects: std's short path
/// dirtied at most 1.4 KiB, the wide engine 3.1 KiB (ReleaseFast, AVX2,
/// 2026-10-08). Volatile 32-byte vector stores: a 4 KiB burn is ~40 ns, where
/// `secureZero` (a volatile byte memset, ~3 B/ns without libc) would be
/// ~1.3 µs and volatile `u64` stores ~150 ns — the burn runs on EVERY call,
/// so its speed is the price of the fix. `noinline` is load-bearing.
noinline fn burnStack(comptime bytes: usize) void {
    // Volatile 16-byte vector stores (`secureZero` is a volatile byte memset,
    // ~3 B/ns without libc; this is ~50 B/ns, 2026-10-09). 16, not 32: with a
    // 32-byte vector LLVM raised the buffer's alignment to 32 for small burns
    // (n <= 2 KiB) and realigned the frame (`and $-32, %rsp`), leaving 32..63 bytes
    // between the buffer top and the saved frame pointer unzeroed -- a callee's
    // 32-byte scalar survived there (voprf stack probe, 2026-10-09; `align(16)` on
    // the buffer alone did not stop it). At 16 the frame needs no realignment and
    // the buffer ends at the saved frame pointer.
    if (comptime builtin.cpu.arch == .x86_64 and builtin.zig_backend == .stage2_llvm) {
        // `rep stosb` (fast-string microcode, 32+ B/cycle): the 4 KiB burn of a
        // wide-path call cost ~75 ns of a 1 KiB seal with 64 16-byte stores per
        // KiB (2026-11-03). Same frame shape as below: a 16-aligned buffer
        // that ends at the saved frame pointer. `volatile` + a memory clobber
        // keep it from being dropped as a dead store.
        var buf: [bytes]u8 align(16) = undefined;
        var dst: [*]u8 = &buf;
        var cnt: usize = bytes;
        asm volatile ("rep stosb"
            : [d] "+{rdi}" (dst),
              [c] "+{rcx}" (cnt),
            : [v] "{al}" (@as(u8, 0)),
            : .{ .memory = true });
        return;
    }
    const V = @Vector(2, u64);
    var buf: [bytes / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

/// `short`: the call took std's short path (the public length test the body
/// makes). `stackprobe_test.zig` goes red when either path outgrows its size.
inline fn burnFor(short: bool) void {
    // A target without vector registers: one size, the larger. Its std frames
    // were measured on MIPS32 only.
    if (short and !stdOnly()) burnStack(short_path_burn) else burnStack(wide_path_burn);
}

/// `burnFor` for `ChaCha20Poly1305`'s own entry points: the short engine's
/// frames (256 B of keystream, the MAC state) reach less far down than std's
/// ChaCha did (2026-11-03; `stackprobe_test.zig` goes red when this is too small).
inline fn burnAead(kind: AeadBurn) void {
    if (builtin.is_test and skip_aead_burn) return;
    switch (kind) {
        .short => burnStack(aead_short_burn),
        .wide => burnStack(wide_path_burn),
    }
}

/// Which of its own engines a ChaCha20-Poly1305 call takes, decided again by the
/// entry point from the same public length the body tests: both run the body one
/// frame down and burn the stack below the entry point. A call the x/crypto
/// engine takes has no burn and is not one of these: the entry point makes it
/// from its own frame (`sealFrom`/`openFrom`) and the engine clears the stack it
/// wrote itself (`xcrypto_cleared`). Until 2026-12-30 a 1 KiB burn followed it,
/// 1 to 2 % of a 1420-byte call.
pub const AeadBurn = enum { short, wide };

const aead_short_burn = 1024;

/// Test-only (`void` outside a test build): skip `ChaCha20Poly1305`'s burn, so
/// a probe can measure how deep the unburned body reaches. With the burn on,
/// the dirtied depth is just the burn's own end and shows no margin.
pub var skip_aead_burn: if (builtin.is_test) bool else void = if (builtin.is_test) false else {};
/// The short path: 2368 octets on arm64 built for size (ReleaseSmall,
/// 2026-12-24), so that build clears more. So does one with AVX-512, where
/// std's ChaCha keeps its state in spilled 64-octet registers: the frames under
/// `xor` reach 2256 octets (ReleaseFast `-Dcpu=znver4`, 2026-12-25, computed
/// from the frames in the disassembly, not measured).
const short_path_burn = if (has_avx512f or (builtin.cpu.arch == .aarch64 and builtin.mode == .small)) 7 * 512 else 2 * 1024;
/// The wide engine reaches 3.0 KiB at 1-4 KiB of input and 3.4 KiB at a full
/// 16 KiB TLS record, 223 B of that above the burn's start (AVX2, ReleaseFast,
/// 2026-11-04: `xorBody`'s three sibling frames; before them 3.9 and 4.5 KiB under
/// a 5 KiB burn). `tlsserver`'s record probe found the deep row on 2026-11-03,
/// `stackprobe2_test.zig` has it, and goes red when the margin (848 B) runs out.
/// The size is paid per call: 200 cycles of a 1424 B open at 5 KiB.
///
/// With AVX-512 the frames reach 4032 octets, 4176 under XChaCha20-Poly1305
/// (ReleaseFast `-Dcpu=znver4`, 2026-12-25, computed from the frames in the
/// disassembly, not measured): 6 KiB there, 1.45 times.
const wide_path_burn = if (has_avx512f) 6 * 1024 else 4 * 1024;

// ── ChaCha20-Poly1305 AEAD (RFC 8439 §2.8) ───────────────────────────────────

/// Total input -- message **plus** associated data -- at or below which the
/// AEAD runs the short engine (`shortKeystream`) instead of the wide one: the
/// Poly1305 key and the keystream of up to 192 message bytes come from ONE
/// pass over `2 * P` blocks (P = 1 for a message of at most 64 B, else 2),
/// and the MAC runs over the result. Message + AD, not just the message, so
/// the bound also keeps the MAC input small (the MAC covers both).
///
/// Until 2026-11-03 this was 128 and the code below it was `std`'s AEAD: two
/// separate `std` ChaCha calls (key block, data block), 237 of 331 ns at 64 B
/// where x/crypto needs 174 ns for everything. The short engine replaced it.
/// The upper bound is where one wide 8-block group (one pass) starts to beat
/// two diagonal pairs: re-derive it with `bench-chachapoly` rows between
/// 160 and 448 B.
///
/// Every branch on it is on lengths, which are public.
const aead_short_max = 192;

/// std's AEAD for `rounds` — the oracle (tests), as `StdAead` is
/// for ChaCha20-Poly1305.
fn StdAeadOf(comptime rounds: comptime_int) type {
    const c = std.crypto.aead.chacha_poly;
    return switch (rounds) {
        20 => c.ChaCha20Poly1305,
        12 => c.ChaCha12Poly1305,
        8 => c.ChaCha8Poly1305,
        else => @compileError("chachapoly: rounds must be 20, 12 or 8"),
    };
}

/// The RFC 8439 AEAD over ChaCha with `rounds` rounds. Byte-for-byte
/// compatible with std's `ChaCha{20,12,8}Poly1305`.
fn ChaChaPoly(comptime rounds: comptime_int) type {
    return struct {
        pub const tag_length = 16;
        pub const nonce_length = 12;
        pub const key_length = 32;

        const Cipher = ChaChaStream(rounds, .ietf);
        const Std = StdAeadOf(rounds);

        /// The engine `encryptBody`/`decryptBody` take for these lengths, for the
        /// burn size (the body's test).
        inline fn burnKind(in: []const u8, ad: []const u8) AeadBurn {
            if (stdOnly()) return .wide; // std's frames are deeper than the short engine's
            return if (in.len + ad.len <= delegateLimit(aead_short_max)) .short else .wide;
        }

        /// Encrypt `m` into `c` (panics unless `c.len == m.len`; `c` may be `m`
        /// itself, or lie before it in one buffer, `c.ptr < m.ptr`; a partial
        /// overlap with `c` after `m` is not supported) and write the auth tag to `tag`.
        pub fn encrypt(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) void {
            // One copy of the by-value key, wiped here: whether this frame holds
            // it depends on inlining (2026-11-08: un-inlined, `decrypt` copied it
            // above the burn, and the old stack probe found it).
            var kk = k;
            defer std.crypto.secureZero(u8, &kk);
            sealFrom(c, tag, m, ad, npub, &kk);
        }

        /// `encrypt` with the key by pointer (the dead-stack-clean form).
        pub fn encryptInto(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) void {
            sealFrom(c, tag, m, ad, npub, k);
        }

        /// What both entry points do, in the entry point's own frame: the x/crypto
        /// engine is called from here (it clears the stack it wrote, see
        /// `AeadBurn`); the other two run in the body and are burned after.
        inline fn sealFrom(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) void {
            if (takesEngine(c, m, ad)) {
                checkSameLen(c.len, m.len);
                note(&aead_path, .wide);
                return xcryptoSeal(c, tag, m, ad, &npub, k);
            }
            sealBurned(c, tag, m, ad, npub, k);
        }

        /// The module's own engines: the body one frame down, then the burn. Apart
        /// from `sealFrom`, so that the frame that burns makes no call but the body
        /// (`check-secret-api`'s burn-frame rule); the engine's branch has no burn
        /// and keeps only addresses and lengths.
        inline fn sealBurned(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) void {
            defer burnAead(burnKind(m, ad));
            encryptBody(c, tag, m, ad, npub, k);
        }

        /// The call is the x/crypto engine's: the body's two tests in its order, the
        /// length first, so a short call pays one compare for it.
        inline fn takesEngine(out: []const u8, in: []const u8, ad: []const u8) bool {
            return xcrypto_engine and rounds == 20 and in.len + ad.len > delegateLimit(aead_short_max) and xcryptoTakes(out, in, ad);
        }

        /// `encrypt`'s body, one frame down so `burnFor` reaches what it left.
        noinline fn encryptBody(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) void {
            checkSameLen(c.len, m.len);

            if (stdOnly()) {
                note(&aead_path, .std_delegated);
                // std asserts this; see `counterWouldWrap` for why it panics here.
                if (counterWouldWrap(m.len, 1)) @panic(counter_wrap_message);
                return Std.encrypt(c, tag, m, ad, npub, k.*);
            }

            // Short total -> the short engine. See `aead_short_max`.
            // The branch is on the two LENGTHS, both of which are public: a
            // packet's size and its AD's size are visible to anyone on the path
            // before any of it is authenticated. Nothing secret may ever be added
            // to this condition — a branch on key or plaintext would be a timing
            // oracle, a branch on a length is not.
            if (m.len + ad.len <= delegateLimit(aead_short_max)) {
                note(&aead_path, .short);
                return if (m.len <= 64) sealImpl(1, c, tag, m, ad, npub, k) else sealImpl(2, c, tag, m, ad, npub, k);
            }
            note(&aead_path, .wide);
            // Reached under XChaCha20-Poly1305 only: `sealFrom` takes these calls itself.
            if (xcrypto_engine and rounds == 20 and xcryptoTakes(c, m, ad)) return xcryptoSeal(c, tag, m, ad, &npub, k);
            return sealImpl(0, c, tag, m, ad, npub, k);
        }

        /// One instantiation per engine, so the short path's frame holds only
        /// its 256 B of keystream (and its burn is smaller).
        noinline fn sealImpl(comptime P: usize, c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) void {
            const kw = keyToWords(k.*);
            const nw = nonceWords(3, npub);
            var ks: [if (P > 0) 128 * P else 64 * wide]u8 = undefined;
            // One pass yields the Poly1305 key (block 0) and the keystream of
            // the first `head` message bytes (blocks 1..): 3 blocks of the
            // short engine's 4, or 7 of the first wide group's 8.
            if (P > 0) shortKeystream(P, rounds, &ks, kw, nw) else keystream(wide, rounds, &ks, kw, lastRow(wide, .ietf, 0, nw));
            var mac = (if (P > 0) StdPoly else Poly1305).init(ks[0..32]);
            const head = @min(m.len, ks.len - 64);
            xorTail(c[0..head], m[0..head], ks[64..][0..head]);
            if (P == 0 and m.len > head) Cipher.xorBody(c[head..m.len], m[head..], wide, k, npub);
            mac.update(ad);
            pad16(&mac, ad.len);
            mac.update(c[0..m.len]);
            pad16(&mac, m.len);
            var lens: [16]u8 = undefined;
            mem.writeInt(u64, lens[0..8], ad.len, .little);
            mem.writeInt(u64, lens[8..16], m.len, .little);
            mac.update(lens[0..]);
            mac.final(tag);
        }

        /// Verify `tag` and decrypt `c` into `m` (panics unless `c.len == m.len`;
        /// also `AuthenticationFailed` for a `c` beyond the 32-bit block counter,
        /// about 256 GiB). `m` may be `c` itself, or lie before it in one buffer
        /// (`m.ptr < c.ptr`); a partial overlap with `m` after `c` is not supported
        /// and gives wrong output.
        /// On failure returns `error.AuthenticationFailed` and `m` is zeroed.
        pub fn decrypt(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) AuthenticationError!void {
            var kk = k; // see `encrypt`
            defer std.crypto.secureZero(u8, &kk);
            return openFrom(m, c, tag, ad, npub, &kk);
        }

        /// `decrypt` with the key by pointer (the dead-stack-clean form).
        pub fn decryptInto(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) AuthenticationError!void {
            return openFrom(m, c, tag, ad, npub, k);
        }

        /// `sealFrom` for the two decrypting entry points, with the body's refusal
        /// of a ciphertext the block counter cannot cover.
        inline fn openFrom(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) AuthenticationError!void {
            if (takesEngine(m, c, ad)) {
                checkSameLen(c.len, m.len);
                note(&aead_path, .wide);
                if (refuseTooLong(m, c.len)) return error.AuthenticationFailed;
                return xcryptoOpen(m, c, &tag, ad, &npub, k);
            }
            return openBurned(m, c, tag, ad, npub, k);
        }

        /// `sealBurned` for the two decrypting entry points.
        inline fn openBurned(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) AuthenticationError!void {
            defer burnAead(burnKind(c, ad));
            return decryptBody(m, c, tag, ad, npub, k);
        }

        noinline fn decryptBody(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) AuthenticationError!void {
            checkSameLen(c.len, m.len);

            if (stdOnly()) {
                note(&aead_path, .std_delegated);
                if (refuseTooLong(m, c.len)) return error.AuthenticationFailed;
                // std leaves `m` undefined on failure; the contract here is zeros.
                errdefer std.crypto.secureZero(u8, m);
                return Std.decrypt(m, c, tag, ad, npub, k.*);
            }

            // Same public-length branch as `encrypt`; see `aead_short_max`.
            if (c.len + ad.len <= delegateLimit(aead_short_max)) {
                note(&aead_path, .short);
                return if (c.len <= 64) openImpl(1, m, c, tag, ad, npub, k) else openImpl(2, m, c, tag, ad, npub, k);
            }
            note(&aead_path, .wide);

            // A ciphertext the 32-bit block counter cannot cover is not
            // authentic: refuse before the MAC (the keystream pass below would
            // `@panic` on it even after a valid tag).
            if (refuseTooLong(m, c.len)) return error.AuthenticationFailed;
            // As in `encryptBody`: under XChaCha20-Poly1305 only.
            if (xcrypto_engine and rounds == 20 and xcryptoTakes(m, c, ad)) return xcryptoOpen(m, c, &tag, ad, &npub, k);
            return openImpl(0, m, c, tag, ad, npub, k);
        }

        noinline fn openImpl(comptime P: usize, m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) AuthenticationError!void {
            // One keystream pass yields the Poly1305 key (block 0) and the
            // keystream for the start of the message (kept until the tag is
            // checked: a rejected message is never decrypted).
            const kw = keyToWords(k.*);
            const nw = nonceWords(3, npub);
            var ks: [if (P > 0) 128 * P else 64 * wide]u8 = undefined;
            if (P > 0) shortKeystream(P, rounds, &ks, kw, nw) else keystream(wide, rounds, &ks, kw, lastRow(wide, .ietf, 0, nw));
            const head = @min(c.len, ks.len - 64);

            var mac = (if (P > 0) StdPoly else Poly1305).init(ks[0..32]);
            mac.update(ad);
            pad16(&mac, ad.len);
            mac.update(c);
            pad16(&mac, c.len);
            var lens: [16]u8 = undefined;
            mem.writeInt(u64, lens[0..8], ad.len, .little);
            mem.writeInt(u64, lens[8..16], c.len, .little);
            mac.update(lens[0..]);
            var computed_tag: [16]u8 = undefined;
            mac.final(&computed_tag);

            if (!std.crypto.timing_safe.eql([tag_length]u8, computed_tag, tag)) {
                std.crypto.secureZero(u8, &computed_tag);
                // Honour the doc contract: actually zero `m` on auth failure. std uses
                // `@memset(m, undefined)` (a no-op hint elided in ReleaseFast); a
                // `secureZero` makes the "m is zeroed" promise true in every build and
                // clears any caller-preloaded bytes without leaking plaintext (which
                // this path never wrote — the keystream xor below is post-check).
                std.crypto.secureZero(u8, m);
                return error.AuthenticationFailed;
            }
            xorTail(m[0..head], c[0..head], ks[64..][0..head]);
            if (P == 0 and c.len > head) Cipher.xorBody(m[head..c.len], c[head..], wide, k, npub);
        }
    };
}

/// ChaCha20-Poly1305 AEAD, as designed for TLS/RFC 8439. Byte-for-byte
/// compatible with `std.crypto.aead.chacha_poly.ChaCha20Poly1305`.
pub const ChaCha20Poly1305 = ChaChaPoly(20);
/// ChaCha12-Poly1305 (RFC 8439 construction, 12 rounds). Byte-for-byte
/// compatible with `std`'s `ChaCha12Poly1305`.
pub const ChaCha12Poly1305 = ChaChaPoly(12);
/// ChaCha8-Poly1305 (RFC 8439 construction, 8 rounds). Byte-for-byte
/// compatible with `std`'s `ChaCha8Poly1305`.
pub const ChaCha8Poly1305 = ChaChaPoly(8);

/// XChaCha-Poly1305 (draft-irtf-cfrg-xchacha-03 §2.3): HChaCha derives a
/// subkey from the key and the first 16 nonce bytes, then the RFC 8439 AEAD
/// runs under it with nonce `0000 ‖ nonce[16..24]`. A 24-byte nonce is safe to
/// draw at random. Byte-for-byte compatible with std's `XChaCha{20,12,8}Poly1305`,
/// libsodium's `crypto_aead_xchacha20poly1305_ietf_*` and Go's `NewX`.
fn XChaChaPoly(comptime rounds: comptime_int) type {
    return struct {
        pub const tag_length = 16;
        pub const nonce_length = 24;
        pub const key_length = 32;

        const Inner = ChaChaPoly(rounds);

        /// Encrypt `m` into `c` (panics unless `c.len == m.len`; `c` may be `m`
        /// itself, or lie before it in one buffer, `c.ptr < m.ptr`; a partial
        /// overlap with `c` after `m` is not supported) and write the auth tag to `tag`.
        pub fn encrypt(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) void {
            defer burnFor(m.len + ad.len <= delegateLimit(aead_short_max));
            encryptBody(c, tag, m, ad, npub, &k);
        }

        /// `encrypt` with the key by pointer (the dead-stack-clean form).
        pub fn encryptInto(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) void {
            defer burnFor(m.len + ad.len <= delegateLimit(aead_short_max));
            encryptBody(c, tag, m, ad, npub, k);
        }

        noinline fn encryptBody(c: []u8, tag: *[tag_length]u8, m: []const u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) void {
            var e = extend(rounds, k, npub);
            defer std.crypto.secureZero(u8, &e.key);
            Inner.encryptBody(c, tag, m, ad, e.nonce, &e.key);
        }

        /// Verify `tag` and decrypt `c` into `m` (panics unless `c.len == m.len`;
        /// also `AuthenticationFailed` for a `c` beyond the 32-bit block counter,
        /// about 256 GiB). `m` may be `c` itself, or lie before it in one buffer
        /// (`m.ptr < c.ptr`); a partial overlap with `m` after `c` is not supported
        /// and gives wrong output.
        /// On failure returns `error.AuthenticationFailed` and `m` is zeroed.
        pub fn decrypt(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: [key_length]u8) AuthenticationError!void {
            defer burnFor(c.len + ad.len <= delegateLimit(aead_short_max));
            return decryptBody(m, c, tag, ad, npub, &k);
        }

        /// `decrypt` with the key by pointer (the dead-stack-clean form).
        pub fn decryptInto(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) AuthenticationError!void {
            defer burnFor(c.len + ad.len <= delegateLimit(aead_short_max));
            return decryptBody(m, c, tag, ad, npub, k);
        }

        noinline fn decryptBody(m: []u8, c: []const u8, tag: [tag_length]u8, ad: []const u8, npub: [nonce_length]u8, k: *const [key_length]u8) AuthenticationError!void {
            var e = extend(rounds, k, npub);
            defer std.crypto.secureZero(u8, &e.key);
            return Inner.decryptBody(m, c, tag, ad, e.nonce, &e.key);
        }
    };
}

/// XChaCha20-Poly1305 (24-byte nonce). See `XChaChaPoly`.
pub const XChaCha20Poly1305 = XChaChaPoly(20);
/// XChaCha12-Poly1305 (24-byte nonce, HChaCha12), as `std`'s `XChaCha12Poly1305`.
pub const XChaCha12Poly1305 = XChaChaPoly(12);
/// XChaCha8-Poly1305 (24-byte nonce, HChaCha8), as `std`'s `XChaCha8Poly1305`.
pub const XChaCha8Poly1305 = XChaChaPoly(8);

/// True (with `m` zeroed) when a ciphertext of `c_len` bytes is beyond what
/// the AEAD's block counter (starting at 1) can cover: `decrypt` then returns
/// `error.AuthenticationFailed` without touching the MAC.
fn refuseTooLong(m: []u8, c_len: usize) bool {
    if (!counterWouldWrap(c_len, 1) and !(builtin.is_test and test_hooks.force_refuse)) return false;
    std.crypto.secureZero(u8, m);
    return true;
}

/// Test-only access to internals (empty outside tests).
pub const test_hooks = if (builtin.is_test) struct {
    pub const refuse = refuseTooLong;
    /// Makes `refuseTooLong` refuse any length, so a test reaches the refusal
    /// in `decryptBody` without a 256 GiB buffer.
    pub var force_refuse: bool = false;
    /// The x/crypto engine's routing predicate, for tests with fabricated
    /// slices (it only compares addresses and lengths).
    pub const takes = xcryptoTakes;
    /// Calls that reached the engine (`xcryptoSeal` / `xcryptoOpen`): the
    /// engine's tests compare it with the Zig wide path, which is vacuous
    /// when routing never selects the engine.
    pub var xcrypto_calls: usize = 0;
} else struct {};

// ── the x/crypto amd64 engine ────────────────────────────────────────────────
//
// golang.org/x/crypto's ChaCha20-Poly1305 assembly (`xcrypto_amd64.s`, generated by
// `tools/xcrypto_asm.py`, BSD-3-Clause: see NOTICE): the scalar MULX Poly1305 stitched
// into the AVX2 rounds in one pass, which Zig source cannot express (SPEC, backlog
// 2026-11-08: a Zig-source stitch was 20-27 % slower). Used for ChaCha20 on the wide
// path only, where the short engine is not taken. Constant time as x/crypto: no
// branch or index on key, plaintext or tag; lengths are public.

/// Whether this build carries the engine: x86-64 ELF with AVX2, BMI2 and SSSE3
/// (x/crypto's `useAVX2`), through LLVM (global assembly).
pub const xcrypto_engine = builtin.cpu.arch == .x86_64 and builtin.object_format == .elf and
    builtin.zig_backend == .stage2_llvm and has_avx2 and
    builtin.cpu.has(.x86, .bmi2) and builtin.cpu.has(.x86, .ssse3);

/// The engine's code and tables, as one naked function's inline assembly (see the
/// header of `xcrypto_amd64.s` for why not module-level asm). Never called itself:
/// exported so the linker keeps it; the two entries inside are the callable symbols.
fn xcryptoBlob() callconv(.naked) noreturn {
    asm volatile (@embedFile("xcrypto_amd64.s"));
}

comptime {
    if (xcrypto_engine) @export(&xcryptoBlob, .{ .name = "zl_chachapoly_xc_blob", .visibility = .hidden });
}

/// The engine's two entries (`tools/xcrypto_asm.py`). Each reads the key where the
/// caller keeps it (no copy of it is made), builds the last row of the ChaCha20
/// state from `nonce` in its own frame, and before it returns writes zeros over
/// every byte of stack the call wrote: its frame of 536 bytes and the 16 below
/// it. So a call made from an entry point's own frame leaves the dead stack as
/// that entry point's burn would (`stackprobe2_test.zig` measures it). `Open`
/// returns 1 when the tag matches; it has written the plaintext by then.
extern fn zl_chachapoly_xc_chacha20Poly1305Open(dst: [*]u8, src: [*]const u8, len: usize, ad: [*]const u8, ad_len: usize, tag: *const [16]u8, key: *const [32]u8, nonce: *const [12]u8) callconv(.c) u32;
extern fn zl_chachapoly_xc_chacha20Poly1305Seal(dst: [*]u8, src: [*]const u8, len: usize, ad: [*]const u8, ad_len: usize, tag: *[16]u8, key: *const [32]u8, nonce: *const [12]u8) callconv(.c) void;

/// The run of zeros the engine leaves where its frame was: 17 stores of 32 bytes
/// (`WIPE` in `tools/xcrypto_asm.py`).
pub const xcrypto_cleared = 544;

/// Longest message the engine takes; past it the Zig wide path is as fast or faster.
/// Measured 2026-11-08 (i7-7920HQ, perf stat cycles, min of 7 processes, empty AD,
/// engine against the Zig path): seal/open -12/-14 % at 256 B, -12/-14 % at 1 KiB,
/// -9/-11 % at 1.5 KiB, -4/-1 % at 4 KiB, +5/+4 % at 8 KiB, +1/+1 % at 16 KiB. A
/// public length, like the other routing thresholds.
pub const xcrypto_max = 4096;

/// Test builds can switch the engine off, to compare it with the Zig wide path,
/// or give it every length, so its long-message code stays tested.
const ForceNoXc = if (builtin.is_test) bool else void;
pub var force_no_xcrypto: ForceNoXc = if (builtin.is_test) false else {};
pub var force_xcrypto_all: ForceNoXc = if (builtin.is_test) false else {};

/// The engine takes the call: x/crypto's aliasing rules (`out` equal to or apart
/// from the input, and apart from the AD; Go panics otherwise, we keep the Zig
/// path, which allows `out` before the input) and no counter wrap (the Zig path
/// panics or refuses on it, as documented).
fn xcryptoTakes(out: []const u8, in: []const u8, ad: []const u8) bool {
    if (builtin.is_test and force_no_xcrypto) return false;
    if (in.len > xcrypto_max and !(builtin.is_test and force_xcrypto_all)) return false;
    if (counterWouldWrap(in.len, 1)) return false;
    const o = @intFromPtr(out.ptr);
    const i = @intFromPtr(in.ptr);
    const d = @intFromPtr(ad.ptr);
    const apart = struct {
        fn f(a: usize, al: usize, b: usize, bl: usize) bool {
            return al == 0 or bl == 0 or a + al <= b or b + bl <= a;
        }
    }.f;
    return (o == i or apart(o, out.len, i, in.len)) and apart(o, out.len, d, ad.len);
}

/// The engine's seal. Inline: the frame it is called from holds addresses and
/// lengths only, and the engine clears its own.
inline fn xcryptoSeal(c: []u8, tag: *[16]u8, m: []const u8, ad: []const u8, npub: *const [12]u8, k: *const [32]u8) void {
    if (builtin.is_test) test_hooks.xcrypto_calls += 1;
    zl_chachapoly_xc_chacha20Poly1305Seal(c.ptr, m.ptr, m.len, ad.ptr, ad.len, tag, k, npub);
}

/// Writes the plaintext before the tag is known (as x/crypto); a mismatch zeroes `m`.
inline fn xcryptoOpen(m: []u8, c: []const u8, tag: *const [16]u8, ad: []const u8, npub: *const [12]u8, k: *const [32]u8) error{AuthenticationFailed}!void {
    if (builtin.is_test) test_hooks.xcrypto_calls += 1;
    if (zl_chachapoly_xc_chacha20Poly1305Open(m.ptr, c.ptr, c.len, ad.ptr, ad.len, tag, k, npub) != 1) {
        std.crypto.secureZero(u8, m);
        return error.AuthenticationFailed;
    }
}

/// Poly1305 zero-padding to the next 16-byte boundary.
fn pad16(mac: anytype, len: usize) void {
    if (len % 16 != 0) {
        const zeros = @as([16]u8, @splat(0));
        mac.update(zeros[0 .. 16 - (len % 16)]);
    }
}

// ── tests: RFC 8439 known-answer vectors ─────────────────────────────────────

const testing = std.testing;

test {
    _ = @import("poly1305.zig");
    _ = @import("bench.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("count.zig");
    _ = @import("sweep_test.zig");
    _ = @import("xcrypto_test.zig");
}

// RFC 8439 §2.3.2 — ChaCha20 block function (counter = 1).
test "RFC 8439 §2.3.2 ChaCha20 block/keystream" {
    const key = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    const nonce = [_]u8{ 0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0 };
    const expected = [_]u8{
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4,
        0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4, 0x6c, 0x4e,
        0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2, 0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2,
        0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
    };
    var out: [64]u8 = undefined;
    ChaCha20.stream(&out, 1, key, nonce);
    try testing.expectEqualSlices(u8, &expected, &out);

    // ⛔ 64 bytes is `delegate_max_bytes`, so the call above ran std's block
    // function. Again through ours, or this vector anchors the oracle rather
    // than the module (audit 2026-09-02).
    force_wide = true;
    defer force_wide = false;
    var mine: [64]u8 = undefined;
    ChaCha20.stream(&mine, 1, key, nonce);
    try testing.expectEqual(Path.wide, chacha_path);
    try testing.expectEqualSlices(u8, &expected, &mine);
}

// RFC 8439 §2.4.2 — ChaCha20 encryption ("sunscreen"), counter = 1.
test "RFC 8439 §2.4.2 ChaCha20 encrypt (sunscreen)" {
    const key = [_]u8{
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    const nonce = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0 };
    const m = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const expected = [_]u8{
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
        0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
        0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
        0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
        0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
        0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
        0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
        0x87, 0x4d,
    };
    var out: [114]u8 = undefined;
    ChaCha20.xor(&out, m, 1, key, nonce);
    try testing.expectEqualSlices(u8, &expected, &out);
    // round-trip
    var back: [114]u8 = undefined;
    ChaCha20.xor(&back, &out, 1, key, nonce);
    try testing.expectEqualSlices(u8, m, &back);
}

// RFC 8439 §2.5.2 — Poly1305 (documents the scalar std MAC we reuse).
test "RFC 8439 §2.5.2 Poly1305 tag" {
    const otk = [_]u8{
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b,
    };
    const msg = "Cryptographic Forum Research Group";
    const expected = [_]u8{
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9,
    };
    var tag: [16]u8 = undefined;
    Poly1305.create(&tag, msg, &otk);
    try testing.expectEqualSlices(u8, &expected, &tag);
}

// RFC 8439 §2.8.2 — AEAD ChaCha20-Poly1305 encrypt (ciphertext + tag).
test "RFC 8439 §2.8.2 AEAD encrypt + tag" {
    const key = [_]u8{
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    };
    const nonce = [_]u8{ 0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
    const ad = [_]u8{ 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
    const m = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const expected_c = [_]u8{
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
        0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
        0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
        0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
        0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
        0x61, 0x16,
    };
    const expected_tag = [_]u8{
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
    };
    var c: [114]u8 = undefined;
    var tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(&c, &tag, m, &ad, nonce, key);
    try testing.expectEqualSlices(u8, &expected_c, &c);
    try testing.expectEqualSlices(u8, &expected_tag, &tag);

    var back: [114]u8 = undefined;
    try ChaCha20Poly1305.decrypt(&back, &c, tag, &ad, nonce, key);
    try testing.expectEqualSlices(u8, m, &back);

    // ⛔ AND AGAIN THROUGH THE WIDE ENGINE. 114 + 12 = 126 bytes is inside
    // `aead_short_max`, so everything above ran the short engine (before
    // 2026-11-03: std's code, with no external vector exercising any line of
    // the module's own); forcing sends the same vector through the wide one.
    force_wide = true;
    defer force_wide = false;
    var c2: [114]u8 = undefined;
    var tag2: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(&c2, &tag2, m, &ad, nonce, key);
    try testing.expectEqual(Path.wide, aead_path);
    try testing.expectEqualSlices(u8, &expected_c, &c2);
    try testing.expectEqualSlices(u8, &expected_tag, &tag2);

    var back2: [114]u8 = undefined;
    try ChaCha20Poly1305.decrypt(&back2, &c2, tag2, &ad, nonce, key);
    try testing.expectEqual(Path.wide, aead_path);
    try testing.expectEqualSlices(u8, m, &back2);

    // The tag is still rejected when it is wrong, on this path too.
    var bad = tag2;
    bad[0] ^= 1;
    try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(&back2, &c2, bad, &ad, nonce, key));
}

// ── tests: differential vs std (the oracle), across block-boundary edges ──────

/// The engine a shipped build takes where one with vectors takes `p`.
fn shipped(p: Path) Path {
    return if (vectors) p else .std_delegated;
}

const edge_lens = [_]usize{ 0, 1, 15, 16, 17, 31, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1000, 4096 };

test "differential ChaCha20 stream vs std across edge lengths" {
    var prng = std.Random.DefaultPrng.init(0xC0FFEE);
    const rand = prng.random();
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    rand.bytes(&key);
    rand.bytes(&nonce);

    var ours: [4096]u8 = undefined;
    var theirs: [4096]u8 = undefined;
    for (edge_lens) |len| {
        for ([_]u32{ 0, 1, 1000 }) |ctr| {
            ChaCha20.stream(ours[0..len], ctr, key, nonce);
            @memset(theirs[0..len], 0);
            StdChaCha.stream(theirs[0..len], ctr, key, nonce);
            try testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]);
        }
    }
}

test "differential ChaCha20 xor vs std across edge lengths" {
    var prng = std.Random.DefaultPrng.init(0xBADF00D);
    const rand = prng.random();
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    rand.bytes(&key);
    rand.bytes(&nonce);

    var msg: [4096]u8 = undefined;
    var ours: [4096]u8 = undefined;
    var theirs: [4096]u8 = undefined;
    rand.bytes(&msg);
    for (edge_lens) |len| {
        ChaCha20.xor(ours[0..len], msg[0..len], 1, key, nonce);
        StdChaCha.xor(theirs[0..len], msg[0..len], 1, key, nonce);
        try testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]);
    }
}

test "differential AEAD vs std: seal/open/tamper across edge lengths" {
    var prng = std.Random.DefaultPrng.init(0x5EED_1234);
    const rand = prng.random();

    var msg: [4096]u8 = undefined;
    var ad: [64]u8 = undefined;
    var ours_c: [4096]u8 = undefined;
    var std_c: [4096]u8 = undefined;
    var dec: [4096]u8 = undefined;

    for (edge_lens) |len| {
        var key: [32]u8 = undefined;
        var nonce: [12]u8 = undefined;
        rand.bytes(&key);
        rand.bytes(&nonce);
        rand.bytes(msg[0..len]);
        const ad_len = len % ad.len;
        rand.bytes(ad[0..ad_len]);

        var ours_tag: [16]u8 = undefined;
        var std_tag: [16]u8 = undefined;
        ChaCha20Poly1305.encrypt(ours_c[0..len], &ours_tag, msg[0..len], ad[0..ad_len], nonce, key);
        StdAead.encrypt(std_c[0..len], &std_tag, msg[0..len], ad[0..ad_len], nonce, key);

        // byte-exact ciphertext + tag vs the std oracle
        try testing.expectEqualSlices(u8, std_c[0..len], ours_c[0..len]);
        try testing.expectEqualSlices(u8, &std_tag, &ours_tag);

        // decrypt(encrypt) == identity
        try ChaCha20Poly1305.decrypt(dec[0..len], ours_c[0..len], ours_tag, ad[0..ad_len], nonce, key);
        try testing.expectEqualSlices(u8, msg[0..len], dec[0..len]);

        // cross-decrypt: our AEAD opens std's ciphertext and vice-versa
        try ChaCha20Poly1305.decrypt(dec[0..len], std_c[0..len], std_tag, ad[0..ad_len], nonce, key);
        try testing.expectEqualSlices(u8, msg[0..len], dec[0..len]);
        try StdAead.decrypt(dec[0..len], ours_c[0..len], ours_tag, ad[0..ad_len], nonce, key);
        try testing.expectEqualSlices(u8, msg[0..len], dec[0..len]);

        // tag tamper is rejected
        var bad_tag = ours_tag;
        bad_tag[0] +%= 1;
        try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(dec[0..len], ours_c[0..len], bad_tag, ad[0..ad_len], nonce, key));
        // ciphertext tamper is rejected (skip len==0: no ciphertext byte to flip)
        if (len > 0) {
            var bad_c = ours_c;
            bad_c[len - 1] +%= 1;
            try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(dec[0..len], bad_c[0..len], ours_tag, ad[0..ad_len], nonce, key));
        }
    }
}

test "differential AEAD vs std with LONG associated data" {
    // The sweep above derives `ad_len` from `len % 64`, so it never sends more
    // than 63 bytes of AD, and the threshold test below caps it at 129. Neither
    // reaches the MAC's own wide threshold (176 B, at L = 4 and at L = 8 alike), so nothing else
    // here exercises the AEAD's real long-AD shape: the vector engine absorbs
    // the AD, `pad16` lands on the accumulator it just wrote back, and the
    // vector engine then absorbs the ciphertext. An AEAD open with a large AD
    // and a small ciphertext is an ordinary protocol shape, not a corner case.
    var prng = std.Random.DefaultPrng.init(0xA11CE);
    const rand = prng.random();
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    rand.bytes(&key);
    rand.bytes(&nonce);

    var msg: [2100]u8 = undefined;
    var ad: [2100]u8 = undefined;
    rand.bytes(&msg);
    rand.bytes(&ad);
    var ours_c: [2100]u8 = undefined;
    var std_c: [2100]u8 = undefined;
    var dec: [2100]u8 = undefined;

    const lens = [_]usize{ 0, 1, 16, 127, 128, 129, 175, 176, 177, 191, 192, 193, 256, 384, 512, 1000, 1420, 2048, 2100 };
    for (lens) |ad_len| {
        for (lens) |m_len| {
            var ours_tag: [16]u8 = undefined;
            var std_tag: [16]u8 = undefined;
            ChaCha20Poly1305.encrypt(ours_c[0..m_len], &ours_tag, msg[0..m_len], ad[0..ad_len], nonce, key);
            StdAead.encrypt(std_c[0..m_len], &std_tag, msg[0..m_len], ad[0..ad_len], nonce, key);
            testing.expectEqualSlices(u8, std_c[0..m_len], ours_c[0..m_len]) catch |e| {
                std.debug.print("ct mismatch ad={d} m={d}\n", .{ ad_len, m_len });
                return e;
            };
            testing.expectEqualSlices(u8, &std_tag, &ours_tag) catch |e| {
                std.debug.print("tag mismatch ad={d} m={d}\n", .{ ad_len, m_len });
                return e;
            };
            try ChaCha20Poly1305.decrypt(dec[0..m_len], std_c[0..m_len], std_tag, ad[0..ad_len], nonce, key);
            try testing.expectEqualSlices(u8, msg[0..m_len], dec[0..m_len]);
        }
    }
}

// ── tests: the delegation seams ──────────────────────────────────────────────
//
// `delegate_max_bytes` and `aead_short_max` each introduce a seam where two
// engines must agree byte for byte. The sweeps elsewhere in this file cross
// both incidentally; these two tests cross them ON PURPOSE, one length at a
// time, so a future edit to either constant lands on a test that is obviously
// about it.

test "differential vs std across the AEAD delegation threshold" {
    // Every total length from `aead_short_max - 8` to `+ 8`, seal and open.
    // The threshold is on `m.len + ad.len`, not on `m.len`, so each total is
    // split several ways: an implementation that compared only the message
    // length would pass a message-only sweep and fail here.
    var prng = std.Random.DefaultPrng.init(0x7B5E_5401);
    const rand = prng.random();
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    rand.bytes(&key);
    rand.bytes(&nonce);

    var msg: [256]u8 = undefined;
    var ad: [64]u8 = undefined;
    rand.bytes(&msg);
    rand.bytes(&ad);

    var ours_c: [256]u8 = undefined;
    var std_c: [256]u8 = undefined;
    var dec: [256]u8 = undefined;

    var total: usize = aead_short_max - 8;
    while (total <= aead_short_max + 8) : (total += 1) {
        for ([_]usize{ 0, 1, 15, 16, 17, 32 }) |ad_len| {
            if (ad_len > total) continue;
            const m_len = total - ad_len;

            var ours_tag: [16]u8 = undefined;
            var std_tag: [16]u8 = undefined;
            ChaCha20Poly1305.encrypt(ours_c[0..m_len], &ours_tag, msg[0..m_len], ad[0..ad_len], nonce, key);
            StdAead.encrypt(std_c[0..m_len], &std_tag, msg[0..m_len], ad[0..ad_len], nonce, key);

            testing.expectEqualSlices(u8, std_c[0..m_len], ours_c[0..m_len]) catch |e| {
                std.debug.print("seal mismatch: total={d} m={d} ad={d}\n", .{ total, m_len, ad_len });
                return e;
            };
            testing.expectEqualSlices(u8, &std_tag, &ours_tag) catch |e| {
                std.debug.print("tag mismatch: total={d} m={d} ad={d}\n", .{ total, m_len, ad_len });
                return e;
            };

            // open, both directions across the seam
            try ChaCha20Poly1305.decrypt(dec[0..m_len], std_c[0..m_len], std_tag, ad[0..ad_len], nonce, key);
            try testing.expectEqualSlices(u8, msg[0..m_len], dec[0..m_len]);
            try StdAead.decrypt(dec[0..m_len], ours_c[0..m_len], ours_tag, ad[0..ad_len], nonce, key);
            try testing.expectEqualSlices(u8, msg[0..m_len], dec[0..m_len]);

            // and a rejection still zeroes `m` on BOTH sides of the seam —
            // the delegated path has to re-add that promise by hand, because
            // std only leaves `m` undefined.
            var bad_tag = ours_tag;
            bad_tag[0] +%= 1;
            @memset(dec[0..m_len], 0xAA);
            try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(dec[0..m_len], ours_c[0..m_len], bad_tag, ad[0..ad_len], nonce, key));
            for (dec[0..m_len]) |b| try testing.expectEqual(@as(u8, 0), b);
        }
    }
}

test "differential vs std across the ChaCha20 delegation threshold" {
    // `delegate_max_bytes` is crossed twice by every long call: once as the
    // whole message length, once as the tail left after the wide groups. Both
    // are swept here — the second by adding a whole 512-byte group to each
    // length, which the plain 0..1024 sweep also covers but not by name.
    var prng = std.Random.DefaultPrng.init(0xC0DEC0DE);
    const rand = prng.random();
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    rand.bytes(&key);
    rand.bytes(&nonce);

    var msg: [1024]u8 = undefined;
    rand.bytes(&msg);
    var ours: [1024]u8 = undefined;
    var theirs: [1024]u8 = undefined;

    var n: usize = delegate_max_bytes - 8;
    while (n <= delegate_max_bytes + 8) : (n += 1) {
        for ([_]usize{ 0, 64 * wide }) |base| {
            const len = base + n;
            for ([_]u32{ 0, 1, 7, 0xFFFF }) |ctr| {
                ChaCha20.xor(ours[0..len], msg[0..len], ctr, key, nonce);
                StdChaCha.xor(theirs[0..len], msg[0..len], ctr, key, nonce);
                testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]) catch |e| {
                    std.debug.print("xor mismatch at len={d} ctr={d}\n", .{ len, ctr });
                    return e;
                };
                ChaCha20.stream(ours[0..len], ctr, key, nonce);
                StdChaCha.stream(theirs[0..len], ctr, key, nonce);
                try testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]);
            }
        }
    }
}

// THE ONLY TEST THAT CAN FAIL ON A WRONG THRESHOLD.
//
// Everything else in this file compares bytes, and both engines produce the
// same bytes — so reversing either comparison, or moving either constant,
// leaves every KAT, every differential, every sweep and every fuzz case GREEN
// while destroying the property the thresholds exist for. That is the whole
// reason `chacha_path` / `aead_path` exist (see their note above).
//
// What this still cannot check, stated plainly because both holes were found
// by mutation and the second one is still open:
//
//   1. That the constants are the RIGHT numbers. They came from a measurement
//      on one host; only rerunning `bench.zig` can re-derive them. This test
//      pins the routing, not the tuning.
//      CORRECTED 2026-08-11. This note used to claim: "the case tables below
//      are written in terms of the CURRENT values, so CHANGING a constant
//      turns the suite red (the across-threshold differential aborts)". That
//      was FALSE, and measurably so: the tables reference the constants
//      SYMBOLICALLY (`.{ .m = aead_short_max, ... }`), so every case moves
//      with the constant and re-asserts whatever it now is. Mutation:
//      `aead_short_max` 128 -> 130 exited 0; `delegate_max_bytes` 64 -> 80
//      exited 0. The only thing that ever went red was a change big enough to
//      overrun the 256-byte buffer in the across-threshold differential —
//      a buffer bound, not a guard.
//      The fix is the LITERAL table added at the end of this test: it pins the
//      delivered numbers (64 and 128) and the routing they produce, so a
//      retune is red for the right reason. The symbolic tables above are kept
//      because they express the SHAPE — every comparison replayed against
//      every implementation of it — which is a different property and still
//      worth having. Re-deriving a threshold on another host now means editing
//      the literals too: that is the deliberate act the old note claimed, made
//      true.
//   2. The ENTRY fast path in `xor`/`stream`. Disabling it (`in.len <= 0`)
//      leaves every test green — correctly so, because it is not a routing
//      change: the tail branch still hands the run to std, so the witness
//      records the same engine and the bytes are unchanged. All that is lost
//      is the ~6 ns of wide-path frame setup the early return exists to skip
//      (measured: 0.95x vs 1.01x against std at 16 bytes). A redundant fast
//      path is invisible to a witness by construction — the only thing that
//      can see it is `bench.zig`'s `chacha20 xor by size` table.
//
// Everything that is a genuine mis-ROUTING is covered, verified by mutating
// each of the six comparison sites in turn and judging by exit code.
test "delegation thresholds route each length to the engine it was measured for" {
    // ── HOW THIS TEST IS BUILT, AND WHY ─────────────────────────────────────
    //
    // Both entry points below have TWO implementations of the same comparison
    // (`xor` and `stream`; `encrypt` and `decrypt`), and each comparison has
    // more than one way to be wrong. The first version of this test wrote the
    // assertions out by hand per entry point, and that is exactly how it grew
    // a hole: `decrypt` got a message-length pair and no AD-dominant one, so
    // `c.len + ad.len <= T` could be mutated to `c.len <= T` — dropping the AD
    // term on the side an attacker feeds — and the whole suite stayed green.
    // `stream` had the same hole for its tail branch: only `xor`'s tail was
    // ever asserted, so `stream`'s could be made to never delegate at all and
    // nothing noticed. Both were confirmed by mutation, both exited 0.
    //
    // So the cases live in TABLES that are replayed against every
    // implementation of the comparison. A case cannot be covered on one side
    // and forgotten on the other, because there is only one side.
    const key = @as([32]u8, @splat(0x21));
    const nonce = @as([12]u8, @splat(0x43));
    const grp = 64 * wide;
    var buf: [2 * grp]u8 = undefined;
    var out: [2 * grp]u8 = undefined;
    var dec: [2 * grp]u8 = undefined;
    var tag: [16]u8 = undefined;
    @memset(&buf, 0x5A);

    // ── ChaCha20. Replayed against `xor` AND `stream`. ──
    const CipherCase = struct { len: usize, want: Path, why: []const u8 };
    for ([_]CipherCase{
        .{ .len = 0, .want = .std_delegated, .why = "empty" },
        .{ .len = 1, .want = .std_delegated, .why = "one byte" },
        .{ .len = delegate_max_bytes, .want = .std_delegated, .why = "at the threshold" },
        .{ .len = delegate_max_bytes + 1, .want = .wide, .why = "one past it" },
        // The TAIL branch, which no short call can reach: a whole wide group
        // plus a tail on each side of the threshold. `chacha_path` records the
        // TAIL's engine, so these pin that branch independently of the entry
        // check — and they are what a "tail never delegates" mutation trips.
        .{ .len = grp, .want = .wide, .why = "exact group, no tail" },
        .{ .len = grp + 1, .want = .std_delegated, .why = "1-byte tail" },
        .{ .len = grp + delegate_max_bytes, .want = .std_delegated, .why = "tail at the threshold" },
        .{ .len = grp + delegate_max_bytes + 1, .want = .wide, .why = "tail one past it" },
    }) |c| {
        ChaCha20.xor(out[0..c.len], buf[0..c.len], 1, key, nonce);
        testing.expectEqual(shipped(c.want), chacha_path) catch |e| {
            std.debug.print("xor routed {d} B ({s}) to {s}\n", .{ c.len, c.why, @tagName(chacha_path) });
            return e;
        };
        ChaCha20.stream(out[0..c.len], 1, key, nonce);
        testing.expectEqual(shipped(c.want), chacha_path) catch |e| {
            std.debug.print("stream routed {d} B ({s}) to {s}\n", .{ c.len, c.why, @tagName(chacha_path) });
            return e;
        };
    }

    // ── AEAD. Replayed against `encrypt` AND `decrypt`. ──
    //
    // The threshold is on message + AD, so the table has to move the total
    // across it from BOTH terms. The `ad`-dominant rows are the load-bearing
    // ones: in every one of them the ciphertext alone stays at or below the
    // threshold, so an implementation that compared only `c.len`/`m.len` would
    // route them all to std and fail on the `.wide` rows. An AEAD open with a
    // tiny ciphertext and a large AD is an ordinary shape, not a corner case.
    const AeadCase = struct { m: usize, ad: usize, want: Path, why: []const u8 };
    for ([_]AeadCase{
        // the message moves the total
        .{ .m = aead_short_max, .ad = 0, .want = .short, .why = "msg at threshold" },
        .{ .m = aead_short_max + 1, .ad = 0, .want = .wide, .why = "msg one past" },
        // the AD moves the total, message pinned below the threshold
        .{ .m = aead_short_max - 8, .ad = 8, .want = .short, .why = "ad tops up to threshold" },
        .{ .m = aead_short_max - 8, .ad = 9, .want = .wide, .why = "ad tops one past" },
        .{ .m = 16, .ad = aead_short_max - 16, .want = .short, .why = "ad-dominant, at threshold" },
        .{ .m = 16, .ad = aead_short_max - 15, .want = .wide, .why = "ad-dominant, one past" },
        // the extreme: no message at all, AD does all the crossing
        .{ .m = 0, .ad = aead_short_max, .want = .short, .why = "ad only, at threshold" },
        .{ .m = 0, .ad = aead_short_max + 1, .want = .wide, .why = "ad only, one past" },
    }) |c| {
        ChaCha20Poly1305.encrypt(out[0..c.m], &tag, buf[0..c.m], buf[0..c.ad], nonce, key);
        testing.expectEqual(shipped(c.want), aead_path) catch |e| {
            std.debug.print("seal routed m={d} ad={d} ({s}) to {s}\n", .{ c.m, c.ad, c.why, @tagName(aead_path) });
            return e;
        };
        // Same case through `open`, which carries its own copy of the
        // comparison and is the side that sees attacker-chosen input.
        try ChaCha20Poly1305.decrypt(dec[0..c.m], out[0..c.m], tag, buf[0..c.ad], nonce, key);
        testing.expectEqual(shipped(c.want), aead_path) catch |e| {
            std.debug.print("open routed c={d} ad={d} ({s}) to {s}\n", .{ c.m, c.ad, c.why, @tagName(aead_path) });
            return e;
        };
        // The routing assertions above would also pass on a call that did
        // nothing at all, so pin the bytes too.
        try testing.expectEqualSlices(u8, buf[0..c.m], dec[0..c.m]);
    }

    // ── the DELIVERED numbers, in literals ──────────────────────────────────
    //
    // Everything above is symbolic, so it re-asserts whatever the constants
    // are: `aead_short_max` 128 -> 130 and `delegate_max_bytes` 64 -> 80
    // both exited 0 against it. These three lines are what make a retune
    // deliberate — they are the numbers `bench.zig`'s tables and this file's
    // "AFTER" comment quote, and the ones a consumer reads to know which sizes
    // get std's speed and which get this module's.
    try testing.expectEqual(@as(usize, 64), delegate_max_bytes);
    try testing.expectEqual(@as(usize, 192), aead_short_max);
    try testing.expectEqual(@as(usize, 8), wide); // 8 blocks = a 512-byte group

    // …and the routing those literals imply, replayed the same way as above so
    // a moved constant fails on behaviour and not only on arithmetic.
    for ([_]CipherCase{
        .{ .len = 64, .want = .std_delegated, .why = "64 B: last delegated size" },
        .{ .len = 65, .want = .wide, .why = "65 B: first wide size" },
        .{ .len = 512 + 64, .want = .std_delegated, .why = "512 B group + 64 B tail" },
        .{ .len = 512 + 65, .want = .wide, .why = "512 B group + 65 B tail" },
    }) |c| {
        ChaCha20.xor(out[0..c.len], buf[0..c.len], 1, key, nonce);
        testing.expectEqual(shipped(c.want), chacha_path) catch |e| {
            std.debug.print("xor routed {d} B ({s}) to {s}\n", .{ c.len, c.why, @tagName(chacha_path) });
            return e;
        };
        ChaCha20.stream(out[0..c.len], 1, key, nonce);
        testing.expectEqual(shipped(c.want), chacha_path) catch |e| {
            std.debug.print("stream routed {d} B ({s}) to {s}\n", .{ c.len, c.why, @tagName(chacha_path) });
            return e;
        };
    }
    for ([_]AeadCase{
        .{ .m = 64, .ad = 0, .want = .short, .why = "64 B msg: one block pair" },
        .{ .m = 192, .ad = 0, .want = .short, .why = "192 B msg: last short" },
        .{ .m = 193, .ad = 0, .want = .wide, .why = "193 B msg: first wide" },
        .{ .m = 16, .ad = 176, .want = .short, .why = "16+176 = 192 exactly" },
        .{ .m = 16, .ad = 177, .want = .wide, .why = "16+177 = 193, one past" },
        .{ .m = 0, .ad = 193, .want = .wide, .why = "AD alone crosses 192" },
    }) |c| {
        ChaCha20Poly1305.encrypt(out[0..c.m], &tag, buf[0..c.m], buf[0..c.ad], nonce, key);
        testing.expectEqual(shipped(c.want), aead_path) catch |e| {
            std.debug.print("seal routed m={d} ad={d} ({s}) to {s}\n", .{ c.m, c.ad, c.why, @tagName(aead_path) });
            return e;
        };
        try ChaCha20Poly1305.decrypt(dec[0..c.m], out[0..c.m], tag, buf[0..c.ad], nonce, key);
        testing.expectEqual(shipped(c.want), aead_path) catch |e| {
            std.debug.print("open routed c={d} ad={d} ({s}) to {s}\n", .{ c.m, c.ad, c.why, @tagName(aead_path) });
            return e;
        };
        try testing.expectEqualSlices(u8, buf[0..c.m], dec[0..c.m]);
    }
}

test "the route of a target without vector registers: std's engines, this module's contracts" {
    defer {
        force_std = false;
        force_wide = false;
        test_hooks.force_refuse = false;
    }
    const key: [32]u8 = @splat(0x6b);
    const nonce: [12]u8 = @splat(0x17);
    var in: [2 * 64 * wide]u8 = undefined;
    for (&in, 0..) |*b, i| b.* = @truncate(i *% 167);
    var want: [in.len]u8 = undefined;
    var got: [in.len]u8 = undefined;
    for (edge_lens) |len| {
        if (len > in.len) continue;
        for ([_]usize{ 0, 13, 200 }) |ad_len| {
            // Oracle: this module's wide engine, not std (the route IS std).
            var want_tag: [16]u8 = undefined;
            var tag: [16]u8 = undefined;
            force_wide = true;
            ChaCha20Poly1305.encrypt(want[0..len], &want_tag, in[0..len], in[0..ad_len], nonce, key);
            force_wide = false;
            force_std = true;
            ChaCha20Poly1305.encrypt(got[0..len], &tag, in[0..len], in[0..ad_len], nonce, key);
            try testing.expectEqual(Path.std_delegated, aead_path);
            try testing.expectEqualSlices(u8, want[0..len], got[0..len]);
            try testing.expectEqualSlices(u8, &want_tag, &tag);

            // In place, good and forged; then the length refusal before the MAC.
            try ChaCha20Poly1305.decrypt(got[0..len], got[0..len], tag, in[0..ad_len], nonce, key);
            try testing.expectEqual(Path.std_delegated, aead_path);
            try testing.expectEqualSlices(u8, in[0..len], got[0..len]);
            var forged = tag;
            forged[len % 16] ^= 1;
            try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(got[0..len], want[0..len], forged, in[0..ad_len], nonce, key));
            try testing.expect(mem.allEqual(u8, got[0..len], 0));
            @memset(got[0..len], 0xaa);
            test_hooks.force_refuse = true;
            try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(got[0..len], want[0..len], tag, in[0..ad_len], nonce, key));
            test_hooks.force_refuse = false;
            try testing.expect(mem.allEqual(u8, got[0..len], 0));
        }
        // The stream cipher, both forms.
        force_wide = true;
        ChaCha20.xor(want[0..len], in[0..len], 7, key, nonce);
        force_wide = false;
        force_std = true;
        ChaCha20.xor(got[0..len], in[0..len], 7, key, nonce);
        try testing.expectEqual(Path.std_delegated, chacha_path);
        try testing.expectEqualSlices(u8, want[0..len], got[0..len]);
        ChaCha20.stream(got[0..len], 7, key, nonce);
        try testing.expectEqual(Path.std_delegated, chacha_path);
        for (got[0..len], in[0..len], want[0..len]) |k, p, c| try testing.expectEqual(c, k ^ p);
    }
}

// The fused `xor` writes whole 64-byte blocks from vector registers and reaches
// the staging path only for the final partial group, so its failure modes are
// (a) a mis-transposed lane, (b) a wrong block in the discarded tail suffix, and
// (c) an off-by-one at the group/tail seam. A handful of edge lengths does not
// cover that: the tail can be any of 0..511 bytes and the tail engine switches
// between the wide group and std at `delegate_max_bytes`. Sweep EVERY length up to 1024 — two
// whole wide groups plus every possible tail — byte-exact against std.
test "exhaustive length sweep 0..1024: xor byte-exact vs std" {
    var prng = std.Random.DefaultPrng.init(0xFACE_B00C);
    const rand = prng.random();
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    rand.bytes(&key);
    rand.bytes(&nonce);

    var msg: [1024]u8 = undefined;
    rand.bytes(&msg);
    var ours: [1024]u8 = undefined;
    var theirs: [1024]u8 = undefined;

    for (0..1025) |len| {
        for ([_]u32{ 0, 1, 7, 8, 9, 0xFFFF }) |ctr| {
            @memset(ours[0..len], 0xA5);
            @memset(theirs[0..len], 0x5A);
            ChaCha20.xor(ours[0..len], msg[0..len], ctr, key, nonce);
            StdChaCha.xor(theirs[0..len], msg[0..len], ctr, key, nonce);
            try testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]);
        }
        // `stream` shares the same core and tail split; hold it to the same bar.
        ChaCha20.stream(ours[0..len], 3, key, nonce);
        StdChaCha.stream(theirs[0..len], 3, key, nonce);
        try testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]);
    }
}

// `out == in` is the documented in-place contract and what the AEAD's poly-key
// derivation and every network consumer use. The fused path reads a whole block
// into registers before storing it, which is what makes that safe; a version
// that stored a partial block before finishing its loads would corrupt the
// input it had not read yet. Every length up to two wide groups, in place.
test "in-place xor (out == in) matches the out-of-place result, 0..1024" {
    var prng = std.Random.DefaultPrng.init(0x1_9_1ACE);
    const rand = prng.random();
    var key: [32]u8 = undefined;
    var nonce: [12]u8 = undefined;
    rand.bytes(&key);
    rand.bytes(&nonce);

    var msg: [1024]u8 = undefined;
    rand.bytes(&msg);
    var inplace: [1024]u8 = undefined;
    var theirs: [1024]u8 = undefined;

    for (0..1025) |len| {
        @memcpy(inplace[0..len], msg[0..len]);
        ChaCha20.xor(inplace[0..len], inplace[0..len], 1, key, nonce);
        StdChaCha.xor(theirs[0..len], msg[0..len], 1, key, nonce);
        try testing.expectEqualSlices(u8, theirs[0..len], inplace[0..len]);

        // and it round-trips back to the plaintext in place
        ChaCha20.xor(inplace[0..len], inplace[0..len], 1, key, nonce);
        try testing.expectEqualSlices(u8, msg[0..len], inplace[0..len]);
    }
}

test "in-place AEAD (c == m buffer) seal/open" {
    const key = @as([32]u8, @splat(0x11));
    const nonce = @as([12]u8, @splat(0x22));
    var prng = std.Random.DefaultPrng.init(0xA11A5);
    var msg: [777]u8 = undefined;
    prng.random().bytes(&msg);

    inline for (.{ 0, 1, 63, 64, 65, 511, 512, 513, 777 }) |len| {
        var buf: [len]u8 = undefined;
        @memcpy(&buf, msg[0..len]);
        var tag: [16]u8 = undefined;
        ChaCha20Poly1305.encrypt(&buf, &tag, &buf, "ad", nonce, key);

        var std_c: [len]u8 = undefined;
        var std_tag: [16]u8 = undefined;
        StdAead.encrypt(&std_c, &std_tag, msg[0..len], "ad", nonce, key);
        try testing.expectEqualSlices(u8, &std_c, &buf);
        try testing.expectEqualSlices(u8, &std_tag, &tag);

        try ChaCha20Poly1305.decrypt(&buf, &buf, tag, "ad", nonce, key);
        try testing.expectEqualSlices(u8, msg[0..len], &buf);
    }
}

// Unaligned slices: callers hand us arbitrary `[]u8`, and the fused path uses
// unaligned vector loads/stores. Slide both `in` and `out` across every offset
// in a 64-byte window, independently, so no combination is accidentally aligned.
test "unaligned in/out offsets produce identical bytes" {
    const key = @as([32]u8, @splat(0x5C));
    const nonce = @as([12]u8, @splat(0x3E));
    var prng = std.Random.DefaultPrng.init(0x0DDA_1160);
    var backing_in: [64 + 600]u8 = undefined;
    var backing_out: [64 + 600]u8 = undefined;
    prng.random().bytes(&backing_in);

    const len = 600;
    var reference: [len]u8 = undefined;
    for (0..64) |in_off| {
        StdChaCha.xor(&reference, backing_in[in_off..][0..len], 1, key, nonce);
        for (0..64) |out_off| {
            @memset(&backing_out, 0);
            ChaCha20.xor(backing_out[out_off..][0..len], backing_in[in_off..][0..len], 1, key, nonce);
            try testing.expectEqualSlices(u8, &reference, backing_out[out_off..][0..len]);
        }
    }
}

test "counter increment across the wide/tail boundary (>8 blocks)" {
    // 20 blocks exercises two wide (8-block) passes + a 4-block tail and the
    // per-lane counter increment across the boundary; byte-exact vs std. A
    // non-zero start counter checks the base-counter + per-lane iota add.
    const key = @as([32]u8, @splat(7));
    const nonce = @as([12]u8, @splat(9));
    var ours: [20 * 64]u8 = undefined;
    var theirs: [20 * 64]u8 = undefined;
    ChaCha20.stream(&ours, 12345, key, nonce);
    StdChaCha.stream(&theirs, 12345, key, nonce);
    try testing.expectEqualSlices(u8, &theirs, &ours);
}

test "decrypt zeroes the output buffer on authentication failure (audit F3)" {
    // The doc promises `m` is zeroed on failure; make it observable. Pre-load `m`
    // with a sentinel, feed a tampered tag, and assert every byte is zero after
    // the rejection (goes RED if the secureZero is dropped back to memset-undefined).
    const key = @as([32]u8, @splat(3));
    const nonce = @as([12]u8, @splat(5));
    const msg = "sensitive plaintext bytes";
    var c: [msg.len]u8 = undefined;
    var tag: [16]u8 = undefined;
    ChaCha20Poly1305.encrypt(&c, &tag, msg, "", nonce, key);

    var m = @as([msg.len]u8, @splat(0xAA)); // caller sentinel
    var bad_tag = tag;
    bad_tag[0] +%= 1;
    try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(&m, &c, bad_tag, "", nonce, key));
    for (m) |b| try testing.expectEqual(@as(u8, 0), b);
}

test "counter space boundary: the last non-wrapping block is accepted (audit F1)" {
    // A request that exactly consumes the remaining 32-bit counter space must
    // succeed; one more block would trip the anti-wrap assert (see `xor`). Here
    // counter = 2^32 - 1 with a single 64-byte block uses the last valid counter.
    const key = @as([32]u8, @splat(1));
    const nonce = @as([12]u8, @splat(2));
    var ours: [64]u8 = undefined;
    var theirs: [64]u8 = undefined;
    ChaCha20.stream(&ours, 0xFFFF_FFFF, key, nonce);
    StdChaCha.stream(&theirs, 0xFFFF_FFFF, key, nonce);
    try testing.expectEqualSlices(u8, &theirs, &ours);
}

// ── fuzz: decrypt never panics on arbitrary ciphertext/tag/AAD ────────────
//
// `ChaCha20Poly1305.decrypt` is the AEAD-open call every real caller runs on
// data straight off the wire: ciphertext, tag and AAD are all fully
// attacker-controlled (only `nonce`/`key` are locally chosen — fuzzed here
// too, since a caller could source a nonce from a peer in a misuse-resistant
// design). The overwhelming majority of random inputs fail the tag check
// (`error.AuthenticationFailed`); the harness proves that path stays
// side-channel-safe-shaped (zeroes `m`) and never panics, for every length.

/// `testkit.fuzz` — see that module for why a corpus entry is not the frame.
const tkfuzz = @import("testkit").fuzz;
const fuzz_driver = tkfuzz.driver;

/// The AEAD open call takes five separate byte strings, and `Smith.slice`
/// draws one — so the harness packs them, and the corpus is written in the
/// same layout:
///
///     nonce(12) ‖ key(32) ‖ tag(16) ‖ ad_len(1) ‖ ad(ad_len) ‖ ciphertext
///
/// Everything past the drawn length reads as zero, so a short seed is a
/// well-defined short seed rather than garbage.
const aead_header_len = ChaCha20Poly1305.nonce_length + ChaCha20Poly1305.key_length +
    ChaCha20Poly1305.tag_length + 1;
const aead_max_ad = 64;
const aead_max_ct = 128;
const aead_buf_len = aead_header_len + aead_max_ad + aead_max_ct;

const AeadOpenInput = struct {
    nonce: [ChaCha20Poly1305.nonce_length]u8,
    key: [ChaCha20Poly1305.key_length]u8,
    tag: [ChaCha20Poly1305.tag_length]u8,
    ad: []const u8,
    ct: []const u8,
};

/// Unpack one drawn slice into the five arguments `decrypt` takes.
fn unpackAeadInput(buf: *const [aead_buf_len]u8, n: usize) AeadOpenInput {
    var off: usize = 0;
    const nonce: [ChaCha20Poly1305.nonce_length]u8 = buf[off..][0..ChaCha20Poly1305.nonce_length].*;
    off += ChaCha20Poly1305.nonce_length;
    const key: [ChaCha20Poly1305.key_length]u8 = buf[off..][0..ChaCha20Poly1305.key_length].*;
    off += ChaCha20Poly1305.key_length;
    const tag: [ChaCha20Poly1305.tag_length]u8 = buf[off..][0..ChaCha20Poly1305.tag_length].*;
    off += ChaCha20Poly1305.tag_length;
    const ad_len: usize = @min(buf[off], aead_max_ad);
    off += 1;
    const body = if (n > aead_header_len) n - aead_header_len else 0;
    const ad = buf[off..][0..@min(ad_len, body)];
    const ct_len = @min(body -| ad.len, aead_max_ct);
    return .{ .nonce = nonce, .key = key, .tag = tag, .ad = ad, .ct = buf[off + ad.len ..][0..ct_len] };
}

/// The corpus both the harness and its guard replay. One seed has to be a
/// genuine sealed message — no random tuple ever authenticates, so without it
/// the success branch of `decrypt`, and every line after it, is unreachable.
const AeadCorpus = struct {
    stores: [7][4 + aead_buf_len]u8 = undefined,
    slots: [7][]const u8 = undefined,

    fn build(self: *AeadCorpus) []const []const u8 {
        const key = @as([ChaCha20Poly1305.key_length]u8, @splat(0x42));
        const nonce = @as([ChaCha20Poly1305.nonce_length]u8, @splat(0x24));
        const ad = "additional data";
        const msg = "the quick brown fox jumps over the lazy dog";

        var ct: [msg.len]u8 = undefined;
        var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
        ChaCha20Poly1305.encrypt(&ct, &tag, msg, ad, nonce, key);

        var packed_buf: [aead_buf_len]u8 = @splat(0);
        var off: usize = 0;
        @memcpy(packed_buf[off..][0..nonce.len], &nonce);
        off += nonce.len;
        @memcpy(packed_buf[off..][0..key.len], &key);
        off += key.len;
        @memcpy(packed_buf[off..][0..tag.len], &tag);
        off += tag.len;
        packed_buf[off] = ad.len;
        off += 1;
        @memcpy(packed_buf[off..][0..ad.len], ad);
        off += ad.len;
        @memcpy(packed_buf[off..][0..ct.len], &ct);
        const sealed_len = off + ct.len;

        var mutant: [aead_buf_len]u8 = undefined;
        // 0: the genuine sealed message. Authenticates.
        self.slots[0] = tkfuzz.seedInto(&self.stores[0], packed_buf[0..sealed_len]);
        // 1: one flipped ciphertext octet.
        @memcpy(mutant[0..sealed_len], packed_buf[0..sealed_len]);
        mutant[sealed_len - 1] ^= 0x01;
        self.slots[1] = tkfuzz.seedInto(&self.stores[1], mutant[0..sealed_len]);
        // 2: one flipped tag octet.
        @memcpy(mutant[0..sealed_len], packed_buf[0..sealed_len]);
        mutant[ChaCha20Poly1305.nonce_length + ChaCha20Poly1305.key_length] ^= 0x01;
        self.slots[2] = tkfuzz.seedInto(&self.stores[2], mutant[0..sealed_len]);
        // 3: one flipped AAD octet — the AAD is authenticated but not encrypted.
        @memcpy(mutant[0..sealed_len], packed_buf[0..sealed_len]);
        mutant[aead_header_len] ^= 0x01;
        self.slots[3] = tkfuzz.seedInto(&self.stores[3], mutant[0..sealed_len]);
        // 4: the same message with the AAD length zeroed, so the AAD moves
        // into the ciphertext — a length disagreement, not a byte flip.
        @memcpy(mutant[0..sealed_len], packed_buf[0..sealed_len]);
        mutant[ChaCha20Poly1305.nonce_length + ChaCha20Poly1305.key_length + ChaCha20Poly1305.tag_length] = 0;
        self.slots[4] = tkfuzz.seedInto(&self.stores[4], mutant[0..sealed_len]);
        // 5: header only — an empty ciphertext and an empty AAD.
        self.slots[5] = tkfuzz.seedInto(&self.stores[5], packed_buf[0..aead_header_len]);
        // 6: the empty input, the ONE tuple the collapsed harness ever ran.
        self.slots[6] = tkfuzz.seedInto(&self.stores[6], "");
        return &self.slots;
    }
};

test "fuzz: decrypt never panics on arbitrary ciphertext/tag/AAD/nonce/key" {
    var corpus: AeadCorpus = .{};
    try testing.fuzz({}, fuzzDecrypt, .{ .corpus = corpus.build() });
}

fn fuzzDecrypt(_: void, smith: *std.testing.Smith) !void {
    return decryptHarness(std.testing.Smith, smith, testing.allocator);
}

/// Reach labels of `decryptHarness`.
const FuzzLabel = enum { raw_rejected, raw_opened, sealed_opened, flip_rejected };
var fuzz_reach: [@typeInfo(FuzzLabel).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: FuzzLabel) void {
    fuzz_reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

/// Generic over its source (`Smith` under `--fuzz`, `fuzz_driver.Rng` under the
/// deterministic driver). Two checks per input: the raw tuple goes to `decrypt`
/// (any outcome, no panic); then the same key/nonce/AAD seal the drawn
/// ciphertext octets as a plaintext, which MUST open to the same octets, and
/// one flipped octet anywhere in (ciphertext, tag, AAD, nonce) MUST be refused.
fn decryptHarness(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [aead_buf_len]u8 = @splat(0);
    // ⚠ ONE `smith.slice` call, and it is the FIRST draw; the five arguments
    // are carved out of it (see `unpackAeadInput`). It used to be five
    // `smith.bytes` calls with two ranged lengths interleaved: a ranged
    // `Smith` draw reads eight octets as a little-endian u64 and returns the
    // range MINIMUM when fewer remain, and the `bytes` calls had already eaten
    // them — so `len` and `ad_len` were both 0 and `nonce`/`key`/`tag` were
    // all-zero. The target opened a ZERO-LENGTH ciphertext with an all-zero
    // key, nonce, tag and AAD, once, for ever.
    //
    // The corpus is what makes the success branch reachable at all: no random
    // tuple authenticates, so before this every input in this target's history
    // took `error.AuthenticationFailed`. Measured 2026-09-07 over the corpus
    // above: **1 distinct tuple, 0 ciphertext octets, 0 AAD octets and 0
    // successful opens before; 7 tuples, 230 ciphertext octets, 60 AAD octets
    // and 1 open after.**
    const n: usize = smith.slice(&buf);
    const in = unpackAeadInput(&buf, n);

    var m: [aead_max_ct]u8 = undefined;
    if (ChaCha20Poly1305.decrypt(m[0..in.ct.len], in.ct, in.tag, in.ad, in.nonce, in.key)) |_| {
        mark(.raw_opened);
    } else |_| {
        mark(.raw_rejected);
    }

    // Pristine: a genuine sealed message must open, and to the same octets.
    var sealed: [aead_max_ct]u8 = undefined;
    var stag: [ChaCha20Poly1305.tag_length]u8 = undefined;
    ChaCha20Poly1305.encrypt(sealed[0..in.ct.len], &stag, in.ct, in.ad, in.nonce, in.key);
    ChaCha20Poly1305.decrypt(m[0..in.ct.len], sealed[0..in.ct.len], stag, in.ad, in.nonce, in.key) catch
        return error.GenuineMessageRejected;
    if (!std.mem.eql(u8, m[0..in.ct.len], in.ct)) return error.RoundTripMismatch;
    mark(.sealed_opened);

    // Flipped: one octet of (ciphertext | tag | AAD | nonce), chosen by the
    // drawn tag octets, must be refused and must not leak the plaintext.
    var ad_copy: [aead_max_ad]u8 = undefined;
    @memcpy(ad_copy[0..in.ad.len], in.ad);
    var nonce = in.nonce;
    const region = in.tag[0] % 4;
    const bit: u8 = @as(u8, 1) << @intCast(in.tag[1] % 8);
    switch (region) {
        0 => if (in.ct.len > 0) {
            sealed[in.tag[2] % in.ct.len] ^= bit;
        } else {
            stag[0] ^= bit;
        },
        1 => stag[in.tag[2] % stag.len] ^= bit,
        2 => if (in.ad.len > 0) {
            ad_copy[in.tag[2] % in.ad.len] ^= bit;
        } else {
            nonce[0] ^= bit;
        },
        else => nonce[in.tag[2] % nonce.len] ^= bit,
    }
    if (ChaCha20Poly1305.decrypt(m[0..in.ct.len], sealed[0..in.ct.len], stag, ad_copy[0..in.ad.len], nonce, in.key)) |_| {
        return error.ForgeryAccepted;
    } else |_| {}
    mark(.flip_rejected);
}

test "fuzz driver: CHACHAPOLY_FUZZ (chachapoly-decrypt)" {
    try fuzz_driver.run(decryptHarness, .{ .prefix = "CHACHAPOLY_FUZZ", .name = "chachapoly-decrypt" });
}

test "fuzz harness: 300 seeds in every test run, and they get everywhere" {
    fuzz_reach = @splat(0);
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        decryptHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("chachapoly-decrypt seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    // raw_opened is unreachable from random bytes (no random tuple
    // authenticates); the corpus test below pins the one genuine open.
    for (fuzz_reach, 0..) |n, i| {
        const l: FuzzLabel = @fromBackingInt(@intCast(i));
        if (l == .raw_opened) continue;
        if (n == 0) {
            std.debug.print("reach: label {t} never hit in 300 seeds\n", .{l});
            return error.HarnessDoesNotReach;
        }
    }
}

test "corpus: every AEAD tuple reaches decrypt, and the opened count is pinned" {
    // ⭐ Built from `AeadCorpus.build`, the same call the harness makes.
    //
    // ⚠ `opened` is the number that matters and the one a random-input harness
    // can never move: the tag makes every octet load-bearing, so the module's
    // own comment is right that random bytes reach the authentication-failure
    // path — and wrong that this is enough, because they reach ONLY it. The
    // ciphertext and AAD octet counts are pinned beside it so a shortened seed
    // is caught too.
    var corpus: AeadCorpus = .{};
    const seeds = corpus.build();
    var ct_octets: usize = 0;
    var ad_octets: usize = 0;
    var opened: usize = 0;
    var failed: usize = 0;
    for (seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [aead_buf_len]u8 = @splat(0);
        const n: usize = smith.slice(&buf);
        const in = unpackAeadInput(&buf, n);
        ct_octets += in.ct.len;
        ad_octets += in.ad.len;
        var m: [aead_max_ct]u8 = undefined;
        if (ChaCha20Poly1305.decrypt(m[0..in.ct.len], in.ct, in.tag, in.ad, in.nonce, in.key)) |_| {
            opened += 1;
        } else |_| {
            failed += 1;
        }
    }
    // Measured 2026-09-07: with the collapsing draws, 1 distinct tuple (all
    // zeros, empty ciphertext, empty AAD), 0 ciphertext octets and 0 opens.
    try testing.expectEqual(@as(usize, 230), ct_octets);
    try testing.expectEqual(@as(usize, 60), ad_octets);
    try testing.expectEqual(@as(usize, 1), opened);
    try testing.expectEqual(@as(usize, 6), failed);
}

test "the 32-bit counter anti-wrap rule is arithmetic anyone can check, in every build" {
    // ⛔ The rule used to be a `std.debug.assert`, i.e. absent in ReleaseFast —
    // the mode this module's own SPEC tells you to ship. Reproduced there
    // (audit 2026-09-02): `stream(128 B, counter = 0xFFFF_FFFF)` returned
    // bytes 64..128 byte-identical to `keystream(counter = 0)`, a silent
    // two-time pad; with a comptime counter the violated `unreachable` became
    // UB and the run SEGV'd. It is a `@panic` now, in every build.
    //
    // The panic itself cannot be caught from a test, so the PREDICATE is
    // public and pinned here: get the arithmetic wrong and the guard fires in
    // the wrong place, which is the only way it can go quietly wrong.
    try testing.expect(!counterWouldWrap(0, 0));
    try testing.expect(!counterWouldWrap(64, 0));
    try testing.expect(!counterWouldWrap(64, std.math.maxInt(u32) - 1)); // last legal block
    try testing.expect(!counterWouldWrap(1, std.math.maxInt(u32))); // the final block itself
    try testing.expect(!counterWouldWrap(64, std.math.maxInt(u32))); // exactly consumes it

    try testing.expect(counterWouldWrap(65, std.math.maxInt(u32))); // one byte past
    try testing.expect(counterWouldWrap(128, std.math.maxInt(u32))); // the reproduced case
    try testing.expect(counterWouldWrap(129, std.math.maxInt(u32) - 1));
    try testing.expect(!counterWouldWrap(128, std.math.maxInt(u32) - 1));

    // A boundary that exactly consumes the counter space still runs.
    var out: [64]u8 = undefined;
    ChaCha20.stream(&out, std.math.maxInt(u32), @as([32]u8, @splat(7)), @as([12]u8, @splat(9)));
    var std_out: [64]u8 = undefined;
    StdChaCha.stream(&std_out, std.math.maxInt(u32), @as([32]u8, @splat(7)), @as([12]u8, @splat(9)));
    try testing.expectEqualSlices(u8, &std_out, &out);
}

test "the counter-space boundary runs through THIS module's engine, not std's" {
    // The test named for the F1 counter fix was vacuous: its 64-byte `stream`
    // call is inside `delegate_max_bytes`, so it compared `StdChaCha` with
    // `StdChaCha` and touched none of this module's counter arithmetic
    // (audit 2026-09-02, read off the path witness).
    const key = @as([32]u8, @splat(0x42));
    const nonce = @as([12]u8, @splat(0x24));

    force_wide = true;
    defer force_wide = false;

    for ([_]u32{ std.math.maxInt(u32), std.math.maxInt(u32) - 1, std.math.maxInt(u32) - 3 }) |ctr| {
        const room: u64 = (@as(u64, std.math.maxInt(u32)) - ctr + 1) * 64;
        const len: usize = @intCast(@min(room, @as(u64, 256)));
        var mine: [256]u8 = undefined;
        var theirs: [256]u8 = undefined;
        ChaCha20.stream(mine[0..len], ctr, key, nonce);
        try testing.expectEqual(Path.wide, chacha_path);
        StdChaCha.stream(theirs[0..len], ctr, key, nonce);
        try testing.expectEqualSlices(u8, theirs[0..len], mine[0..len]);
    }
}

// Wycheproof's ChaCha20-Poly1305 vectors (C2SP/wycheproof, Apache-2.0 data --
// see NOTICE), made by `tools/wycheproof.py`: every test with a 96-bit nonce.
// 256 valid, 60 that must be refused -- third-party rejection and Poly1305
// carry edge cases, where the other anchors only have our own bit flips.
const wycheproof = @import("testdata/wycheproof.zig").vectors;

test "Wycheproof chacha20_poly1305_test.json: valid vectors seal and open, invalid ones are refused" {
    // Each vector runs twice: as shipped (only 18 have m + ad above
    // `aead_short_max`, the rest are std's code) and with `force_wide`, so
    // every one of them also goes through this module's own AEAD engine.
    var counts = [2]usize{ 0, 0 };
    var shipped_wide: usize = 0;
    for (wycheproof) |v| {
        counts[@intFromBool(v.valid)] += 1;
        var key: [32]u8 = undefined;
        var iv: [12]u8 = undefined;
        var tag: [16]u8 = undefined;
        _ = try std.fmt.hexToBytes(&key, v.key);
        _ = try std.fmt.hexToBytes(&iv, v.iv);
        _ = try std.fmt.hexToBytes(&tag, v.tag);
        var ad_buf: [1024]u8 = undefined;
        var msg_buf: [1024]u8 = undefined;
        var ct_buf: [1024]u8 = undefined;
        const ad = try std.fmt.hexToBytes(&ad_buf, v.aad);
        const msg = try std.fmt.hexToBytes(&msg_buf, v.msg);
        const ct = try std.fmt.hexToBytes(&ct_buf, v.ct);
        var out_buf: [1024]u8 = undefined;
        const out = out_buf[0..msg.len];

        for ([_]bool{ false, true }) |fw| {
            force_wide = fw;
            defer force_wide = false;
            if (v.valid) {
                var t: [16]u8 = undefined;
                ChaCha20Poly1305.encrypt(out, &t, msg, ad, iv, key);
                try testing.expectEqualSlices(u8, ct, out);
                try testing.expectEqualSlices(u8, &tag, &t);
                try ChaCha20Poly1305.decrypt(out, ct, tag, ad, iv, key);
                try testing.expectEqualSlices(u8, msg, out);
            } else {
                @memset(out, 0xaa);
                try testing.expectError(error.AuthenticationFailed, ChaCha20Poly1305.decrypt(out, ct, tag, ad, iv, key));
                for (out) |byte| try testing.expectEqual(@as(u8, 0), byte); // wiped, not plaintext
            }
            if (fw) {
                // Forcing sets the threshold to 0, so empty m and ad (`0 <= 0`)
                // still go to std.
                try testing.expectEqual(if (msg.len + ad.len == 0) Path.short else Path.wide, aead_path);
            } else if (aead_path == .wide) shipped_wide += 1;
        }
    }
    // Pinned so a regenerated table that silently lost a class shows here.
    try testing.expectEqual(@as(usize, 256), counts[1]);
    try testing.expectEqual(@as(usize, 60), counts[0]);
    try testing.expectEqual(@as(usize, if (vectors) 18 else 0), shipped_wide);
}

test "Wycheproof chacha20_poly1305_test.json: the RFC 8439 MAC input tags right at every lane width" {
    // The AEAD above reaches only the shipped lane width. Here the RFC 8439
    // §2.8 MAC input (ad ‖ pad16 ‖ ct ‖ pad16 ‖ le64 lengths) of every vector
    // is tagged by `Generic(L)` for L = 1, 2, 4, 8: the computed tag must equal
    // the vector's exactly when the vector is valid. 84 of these vectors are
    // Wycheproof's Poly1305 carry edge cases.
    var wide_runs = [_]usize{ 0, 0, 0, 0 };
    for (wycheproof) |v| {
        var key: [32]u8 = undefined;
        var iv: [12]u8 = undefined;
        var tag: [16]u8 = undefined;
        _ = try std.fmt.hexToBytes(&key, v.key);
        _ = try std.fmt.hexToBytes(&iv, v.iv);
        _ = try std.fmt.hexToBytes(&tag, v.tag);
        var buf: [1024]u8 = @splat(0);
        const ad_len = (try std.fmt.hexToBytes(buf[0..], v.aad)).len;
        const ct_at = (ad_len + 15) / 16 * 16;
        const ct_len = (try std.fmt.hexToBytes(buf[ct_at..], v.ct)).len;
        const lens_at = ct_at + (ct_len + 15) / 16 * 16;
        mem.writeInt(u64, buf[lens_at..][0..8], ad_len, .little);
        mem.writeInt(u64, buf[lens_at + 8 ..][0..8], ct_len, .little);
        const mac_in = buf[0 .. lens_at + 16];

        var poly_key = @as([32]u8, @splat(0));
        force_wide = true;
        ChaCha20.xor(poly_key[0..], poly_key[0..], 0, key, iv);
        force_wide = false;

        inline for (.{ 1, 2, 4, 8 }, 0..) |L, i| {
            var t: [16]u8 = undefined;
            poly1305.Generic(L).create(&t, mac_in, &poly_key);
            // OR of the byte differences, not a `std.mem` compare: this file's
            // compare count is pinned by `check-ct-compare`.
            var diff: u8 = 0;
            for (t, tag) |x, y| diff |= x ^ y;
            try testing.expectEqual(v.valid, diff == 0);
            if (poly1305.mac_path != .serial_std) wide_runs[i] += 1;
        }
    }
    // How many vectors a lane-parallel engine actually absorbed, per width
    // (vector entry 96 / 192 / 192 B at L = 2 / 4 / 8 — L = 8 starts on its
    // 4-lane half engine; L = 1 is std's).
    try testing.expectEqualSlices(usize, &.{ 0, 151, 38, 38 }, &wide_runs);
}

// ── the round-count, 64-bit-nonce and XChaCha variants ───────────────────────

/// Every variant this module ships, paired with std's type of the same shape.
const stream_pairs = .{
    .{ ChaCha20, std.crypto.stream.chacha.ChaCha20IETF },
    .{ ChaCha12, std.crypto.stream.chacha.ChaCha12IETF },
    .{ ChaCha8, std.crypto.stream.chacha.ChaCha8IETF },
    .{ ChaCha20With64BitNonce, std.crypto.stream.chacha.ChaCha20With64BitNonce },
    .{ ChaCha12With64BitNonce, std.crypto.stream.chacha.ChaCha12With64BitNonce },
    .{ ChaCha8With64BitNonce, std.crypto.stream.chacha.ChaCha8With64BitNonce },
    .{ XChaCha20, std.crypto.stream.chacha.XChaCha20IETF },
    .{ XChaCha12, std.crypto.stream.chacha.XChaCha12IETF },
    .{ XChaCha8, std.crypto.stream.chacha.XChaCha8IETF },
};
const aead_pairs = .{
    .{ ChaCha20Poly1305, std.crypto.aead.chacha_poly.ChaCha20Poly1305 },
    .{ ChaCha12Poly1305, std.crypto.aead.chacha_poly.ChaCha12Poly1305 },
    .{ ChaCha8Poly1305, std.crypto.aead.chacha_poly.ChaCha8Poly1305 },
    .{ XChaCha20Poly1305, std.crypto.aead.chacha_poly.XChaCha20Poly1305 },
    .{ XChaCha12Poly1305, std.crypto.aead.chacha_poly.XChaCha12Poly1305 },
    .{ XChaCha8Poly1305, std.crypto.aead.chacha_poly.XChaCha8Poly1305 },
};

const variant_lens = [_]usize{ 0, 1, 63, 64, 65, 127, 128, 129, 191, 192, 255, 256, 447, 448, 449, 511, 512, 513, 575, 576, 1000, 1420, 4103 };

test "every stream variant: xor and stream byte-exact vs std, both engines, edge lengths and counters" {
    var rng = std.Random.DefaultPrng.init(0x5eed_c4a7);
    const rand = rng.random();
    var msg: [4103]u8 = undefined;
    rand.bytes(&msg);
    inline for (stream_pairs) |pair| {
        const Ours = pair[0];
        const Theirs = pair[1];
        const Counter = @typeInfo(@TypeOf(Theirs.xor)).@"fn".param_types[2].?;
        var key: [32]u8 = undefined;
        var nonce: [Ours.nonce_length]u8 = undefined;
        rand.bytes(&key);
        rand.bytes(&nonce);
        comptime std.debug.assert(Ours.nonce_length == Theirs.nonce_length);
        // 2^32 - 3: the 64-bit counter carries into word 13 inside a wide group
        // (lanes 3..7), which a 32-bit counter never does.
        const counters = if (Counter == u64)
            [_]u64{ 0, 1, (1 << 32) - 3, (1 << 32) - 1, 1 << 32, math.maxInt(u64) - 80 }
        else
            [_]u32{ 0, 1, 7, math.maxInt(u32) - 80 };
        for (counters) |ctr| {
            for (variant_lens) |len| {
                for ([_]bool{ false, true, false }, 0..) |fw, route| {
                    force_wide = fw;
                    force_std = route == 2;
                    defer {
                        force_wide = false;
                        force_std = false;
                    }
                    var ours: [4103]u8 = undefined;
                    var theirs: [4103]u8 = undefined;
                    Ours.xor(ours[0..len], msg[0..len], ctr, key, nonce);
                    Theirs.xor(theirs[0..len], msg[0..len], ctr, key, nonce);
                    try testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]);
                    Ours.stream(ours[0..len], ctr, key, nonce);
                    Theirs.stream(theirs[0..len], ctr, key, nonce);
                    try testing.expectEqualSlices(u8, theirs[0..len], ours[0..len]);
                    if (fw and len > 0) try testing.expectEqual(Path.wide, chacha_path);
                }
            }
        }
    }
}

test "every AEAD variant: seal/open/tamper byte-exact vs std, both engines" {
    var rng = std.Random.DefaultPrng.init(0xae_ad_5eed);
    const rand = rng.random();
    var msg: [4103]u8 = undefined;
    var ad: [300]u8 = undefined;
    rand.bytes(&msg);
    rand.bytes(&ad);
    inline for (aead_pairs) |pair| {
        const Ours = pair[0];
        const Theirs = pair[1];
        var key: [32]u8 = undefined;
        var nonce: [Ours.nonce_length]u8 = undefined;
        rand.bytes(&key);
        rand.bytes(&nonce);
        for ([_]usize{ 0, 13, 300 }) |ad_len| {
            for (variant_lens) |len| {
                for ([_]bool{ false, true, false }, 0..) |fw, route| {
                    force_wide = fw;
                    force_std = route == 2;
                    defer {
                        force_wide = false;
                        force_std = false;
                    }
                    var c: [4103]u8 = undefined;
                    var c_std: [4103]u8 = undefined;
                    var tag: [16]u8 = undefined;
                    var tag_std: [16]u8 = undefined;
                    Ours.encrypt(c[0..len], &tag, msg[0..len], ad[0..ad_len], nonce, key);
                    Theirs.encrypt(c_std[0..len], &tag_std, msg[0..len], ad[0..ad_len], nonce, key);
                    try testing.expectEqualSlices(u8, c_std[0..len], c[0..len]);
                    try testing.expectEqualSlices(u8, &tag_std, &tag);
                    if (fw and len + ad_len > 0) try testing.expectEqual(Path.wide, aead_path);

                    var back: [4103]u8 = undefined;
                    try Ours.decrypt(back[0..len], c[0..len], tag, ad[0..ad_len], nonce, key);
                    try testing.expectEqualSlices(u8, msg[0..len], back[0..len]);

                    var bad = tag;
                    bad[len % 16] ^= 0x01;
                    @memset(back[0..len], 0xaa);
                    try testing.expectError(error.AuthenticationFailed, Ours.decrypt(back[0..len], c[0..len], bad, ad[0..ad_len], nonce, key));
                    for (back[0..len]) |byte| try testing.expectEqual(@as(u8, 0), byte);
                    var bad_nonce = nonce;
                    bad_nonce[Ours.nonce_length - 1] ^= 0x80; // the HChaCha-free half for XChaCha
                    try testing.expectError(error.AuthenticationFailed, Ours.decrypt(back[0..len], c[0..len], tag, ad[0..ad_len], bad_nonce, key));
                    bad_nonce = nonce;
                    bad_nonce[0] ^= 0x01; // the HChaCha input for XChaCha
                    try testing.expectError(error.AuthenticationFailed, Ours.decrypt(back[0..len], c[0..len], tag, ad[0..ad_len], bad_nonce, key));
                }
            }
        }
    }
}

test "the 64-bit counter anti-wrap rule: the last block of the 2^64 space is accepted" {
    const max = math.maxInt(u64);
    try testing.expect(!counterWouldWrap64(0, max));
    try testing.expect(!counterWouldWrap64(64, max));
    try testing.expect(counterWouldWrap64(65, max));
    try testing.expect(!counterWouldWrap64(64 * 81, max - 80));
    try testing.expect(counterWouldWrap64(64 * 81 + 1, max - 80));
    try testing.expect(!counterWouldWrap64(math.maxInt(usize), 0));
    // The last block runs through this module's engine and matches std's.
    const key: [32]u8 = @splat(0x42);
    const nonce: [8]u8 = @splat(0x24);
    var ours: [64 * 81]u8 = undefined;
    var theirs: [64 * 81]u8 = undefined;
    force_wide = true;
    defer force_wide = false;
    ChaCha20With64BitNonce.stream(&ours, max - 80, key, nonce);
    try testing.expectEqual(Path.wide, chacha_path);
    std.crypto.stream.chacha.ChaCha20With64BitNonce.stream(&theirs, max - 80, key, nonce);
    try testing.expectEqualSlices(u8, &theirs, &ours);
}

const sodium = @import("testdata/libsodium.zig");

test "HChaCha20: draft-irtf-cfrg-xchacha-03 §2.2.1 vector (libsodium's output)" {
    var key: [32]u8 = undefined;
    var input: [16]u8 = undefined;
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&key, sodium.hchacha_key);
    _ = try std.fmt.hexToBytes(&input, sodium.hchacha_in);
    _ = try std.fmt.hexToBytes(&want, sodium.hchacha_out);
    var got: [32]u8 = undefined;
    hchacha20(&got, &key, &input);
    try testing.expectEqualSlices(u8, &want, &got);
}

test "libsodium goldens: original 64-bit-nonce ChaCha20, XChaCha20 stream, XChaCha20-Poly1305" {
    // Inputs rebuilt by `sodium.fill`; each row holds SHA-256 of libsodium
    // 1.0.18's output (`tools/libsodium_goldens.py`). Both engines per row.
    var counts = [_]usize{ 0, 0, 0 };
    var buf: [sodium.max_len + 16]u8 = undefined;
    var msg: [sodium.max_len]u8 = undefined;
    var ad: [300]u8 = undefined;
    for (sodium.rows) |row| {
        counts[@backingInt(row.kind)] += 1;
        var want: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want, row.sha256);
        for ([_]bool{ false, true, false }, 0..) |fw, route| {
            force_wide = fw;
            force_std = route == 2;
            defer {
                force_wide = false;
                force_std = false;
            }
            const out = switch (row.kind) {
                .nonce64 => blk: {
                    sodium.fillSlice(msg[0..row.len], 1);
                    ChaCha20With64BitNonce.xor(buf[0..row.len], msg[0..row.len], row.arg, sodium.fill(32, 3), sodium.fill(8, 2));
                    break :blk buf[0..row.len];
                },
                .xchacha20 => blk: {
                    sodium.fillSlice(msg[0..row.len], 4);
                    XChaCha20.xor(buf[0..row.len], msg[0..row.len], @intCast(row.arg), sodium.fill(32, 6), sodium.fill(24, 5));
                    break :blk buf[0..row.len];
                },
                .xaead => blk: {
                    sodium.fillSlice(msg[0..row.len], 7);
                    const ad_len: usize = @intCast(row.arg);
                    sodium.fillSlice(ad[0..ad_len], 9);
                    XChaCha20Poly1305.encrypt(buf[0..row.len], buf[row.len..][0..16], msg[0..row.len], ad[0..ad_len], sodium.fill(24, 8), sodium.fill(32, 10));
                    break :blk buf[0 .. row.len + 16];
                },
            };
            var got: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(out, &got, .{});
            try testing.expectEqualSlices(u8, &want, &got);
        }
    }
    // Pinned so a regenerated table that silently lost a class shows here.
    try testing.expectEqualSlices(usize, &.{ 96, 48, 48 }, &counts);
}

// Wycheproof's XChaCha20-Poly1305 vectors (C2SP/wycheproof, Apache-2.0 data --
// see NOTICE), made by `tools/wycheproof.py … 192`: every test with a 192-bit nonce.
const wycheproof_x = @import("testdata/wycheproof_xchacha.zig").vectors;

test "Wycheproof xchacha20_poly1305_test.json: valid vectors seal and open, invalid ones are refused" {
    var counts = [2]usize{ 0, 0 };
    for (wycheproof_x) |v| {
        counts[@intFromBool(v.valid)] += 1;
        var key: [32]u8 = undefined;
        var iv: [24]u8 = undefined;
        var tag: [16]u8 = undefined;
        _ = try std.fmt.hexToBytes(&key, v.key);
        _ = try std.fmt.hexToBytes(&iv, v.iv);
        _ = try std.fmt.hexToBytes(&tag, v.tag);
        var ad_buf: [1024]u8 = undefined;
        var msg_buf: [1024]u8 = undefined;
        var ct_buf: [1024]u8 = undefined;
        const ad = try std.fmt.hexToBytes(&ad_buf, v.aad);
        const msg = try std.fmt.hexToBytes(&msg_buf, v.msg);
        const ct = try std.fmt.hexToBytes(&ct_buf, v.ct);
        var out_buf: [1024]u8 = undefined;
        const out = out_buf[0..msg.len];

        for ([_]bool{ false, true, false }, 0..) |fw, route| {
            force_wide = fw;
            force_std = route == 2;
            defer {
                force_wide = false;
                force_std = false;
            }
            if (v.valid) {
                var t: [16]u8 = undefined;
                XChaCha20Poly1305.encrypt(out, &t, msg, ad, iv, key);
                try testing.expectEqualSlices(u8, ct, out);
                try testing.expectEqualSlices(u8, &tag, &t);
                try XChaCha20Poly1305.decrypt(out, ct, tag, ad, iv, key);
                try testing.expectEqualSlices(u8, msg, out);
            } else {
                @memset(out, 0xaa);
                try testing.expectError(error.AuthenticationFailed, XChaCha20Poly1305.decrypt(out, ct, tag, ad, iv, key));
                for (out) |byte| try testing.expectEqual(@as(u8, 0), byte);
            }
            if (fw) try testing.expectEqual(if (msg.len + ad.len == 0) Path.short else Path.wide, aead_path);
        }
    }
    // Pinned so a regenerated table that silently lost a class shows here.
    try testing.expectEqual(@as(usize, 246), counts[1]);
    try testing.expectEqual(@as(usize, 60), counts[0]);
}

// ── the short/wide seam against std (2026-11-03) ─────────────────────────────
//
// The short engine (message + AD ≤ 192) and the wide one's first group
// (448 message bytes) are this module's own code on both sides of two
// thresholds that no other test sweeps densely. Every message length 0..200
// and 440..520 (so exactly 192, 193, 447, 448, 449 and the 64/65 pair split)
// with AD lengths that move the total across 192 from the AD side, against
// std: seal (separate buffers and in place), open of std's ciphertext (separate
// and in place), and a flipped tag refused with the output zeroed.
fn seamSweep(comptime Ours: type, comptime Theirs: type, comptime nonce_len: usize) !void {
    var key: [32]u8 = undefined;
    for (&key, 0..) |*b, i| b.* = @truncate(i *% 7 +% 3);
    var nonce: [nonce_len]u8 = undefined;
    for (&nonce, 0..) |*b, i| b.* = @truncate(i *% 13 +% 5);
    var msg: [520]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
    var ad_all: [32]u8 = undefined;
    for (&ad_all, 0..) |*b, i| b.* = @truncate(i *% 11 +% 1);
    const ads = [_]usize{ 0, 1, 15, 16, 17, 21, 32 };
    const ranges = [_][2]usize{ .{ 0, 200 }, .{ 440, 520 } };
    var want_c: [520]u8 = undefined;
    var got_c: [520]u8 = undefined;
    var back: [520]u8 = undefined;
    var inplace: [520]u8 = undefined;
    for (ranges) |rg| {
        var n: usize = rg[0];
        while (n <= rg[1]) : (n += 1) {
            for (ads) |al| {
                const ad = ad_all[0..al];
                var want_t: [16]u8 = undefined;
                var got_t: [16]u8 = undefined;
                Theirs.encrypt(want_c[0..n], &want_t, msg[0..n], ad, nonce, key);
                Ours.encrypt(got_c[0..n], &got_t, msg[0..n], ad, nonce, key);
                try testing.expectEqualSlices(u8, want_c[0..n], got_c[0..n]);
                try testing.expectEqualSlices(u8, &want_t, &got_t);

                @memcpy(inplace[0..n], msg[0..n]);
                Ours.encrypt(inplace[0..n], &got_t, inplace[0..n], ad, nonce, key);
                try testing.expectEqualSlices(u8, want_c[0..n], inplace[0..n]);
                try testing.expectEqualSlices(u8, &want_t, &got_t);

                try Ours.decrypt(back[0..n], want_c[0..n], want_t, ad, nonce, key);
                try testing.expectEqualSlices(u8, msg[0..n], back[0..n]);
                @memcpy(inplace[0..n], want_c[0..n]);
                try Ours.decrypt(inplace[0..n], inplace[0..n], want_t, ad, nonce, key);
                try testing.expectEqualSlices(u8, msg[0..n], inplace[0..n]);

                var bad = want_t;
                bad[(n + al) % 16] ^= 0x80;
                @memset(back[0..n], 0xaa);
                try testing.expectError(error.AuthenticationFailed, Ours.decrypt(back[0..n], want_c[0..n], bad, ad, nonce, key));
                for (back[0..n]) |b| try testing.expectEqual(@as(u8, 0), b);
            }
        }
    }
}

test "short/wide seam: ChaCha20-Poly1305 equals std for m 0..200 and 440..520, AD 0..32, in place too" {
    try seamSweep(ChaCha20Poly1305, StdAead, 12);
}

test "short/wide seam: XChaCha20-Poly1305 equals std for m 0..200 and 440..520, AD 0..32, in place too" {
    try seamSweep(XChaCha20Poly1305, std.crypto.aead.chacha_poly.XChaCha20Poly1305, 24);
}
