// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s "Constant-time
//! contract" section, as an actual committed program. Run it through
//! `../../../scripts/checks/ctgrind.sh montint`.
//!
//! That section closed with "**No timing audit tool has been run**" and rested
//! on one hand-read `montMul` disassembly. `scripts/checks/ctgrind-expected.tsv` had
//! no row for `montint` and `scripts/checks/ctgrind.sh` had no target for it. That is
//! what this closes — and it matters more here than almost anywhere else in
//! the repo, because montint `b199192` (the optimizer recovering the
//! `powMont` table gather and lowering it to a secret-indexed jump table) is
//! the leak class that `k256`, `field.zig` and `group.zig` all cite by commit
//! hash when they explain their own `blackBox` barriers.
//!
//! NOT wired into `zig build test-montint` — memcheck's context count is
//! valgrind's output, not something a Zig test can assert on. `zig build
//! check-ctgrind` compiles it so it cannot rot into an unbuildable recipe.
//!
//! ## The targets, and why the modulus SIZE is the interesting axis
//!
//! `montMul`/`montSqr` dispatch on the limb count `L`, and the branches are
//! different bodies of code with separate constant-time claims. A harness at one size measures one of them and says nothing about
//! the other two, so each size gets a target:
//!
//! * `small` — `Modint(256)`, `L = 4`. Below both `sqr_min_limbs` (8) and
//!   `fixed_min_limbs` (16), so everything routes to `montMulCios`
//!   including squaring. Drives `add`, `sub`, `mul`,
//!   `montMul` and `montSqr` from tainted operands: the target for
//!   `SPEC.md`'s "`add`/`sub`: conditional add/subtract via a mask, no
//!   data-dependent branch" and for `condSubTop`, which
//!   every one of those ends in. This is also the size the pairing fields use
//!   (`bn254` L=4, `bls12_381` L=6), which the dispatch comment calls out as
//!   the ones that MUST stay portable.
//! * `portable` — `Modint(512)`, `L = 8`. At/above `sqr_min_limbs`, below
//!   `fixed_min_limbs`: the dedicated portable square `montSqrCios` is live,
//!   and no asm core is. Drives `powMont` with a tainted EXPONENT and a
//!   tainted base — the flagship claim: fixed 5-bit window, a multiply per
//!   window, a branchless 32-entry gather, all `L·64` exponent bits
//!   processed — plus one `sub` (see `runPow`).
//! * `asm` — `Modint(2048)`, `L = 32`. At/above `fixed_min_limbs` and a
//!   multiple of 8, so `montMul` and `montSqr` route into the block kernels
//!   `asm_core.montMulBlock`/`montSqrBlock` (the comptime-unrolled
//!   rows: "the only branch is the outer loop's `jnz` on a public counter").
//!   The fixed-`L` kernels used for `L` not a multiple of 8 (e.g. `L = 24`)
//!   are not driven by a target here.
//! * `dyn` — the runtime-width `DynModint` at `L = 16` (rsa-2048's CRT primes)
//!   and `L = 32` (paillier-2048's `p²`/`q²`): the same dispatch behind the
//!   slot-based API.
//!   Same tainted `powMont`, so the same window/gather logic runs on top of
//!   the asm core. Memcheck reads real machine code, so the inline-asm block
//!   is measured exactly like compiled Zig: a `Jcc` on a tainted flag or a
//!   tainted address would both be reported.
//!
//! ## What the counts mean
//!
//! Every target is expected to report **zero** in-module contexts. That
//! zero is only readable because the total is non-zero: the results are
//! printed through `std.debug.print`, which is not constant-time, so a tainted
//! byte reaching the formatter always produces contexts of its own. A zero
//! in-file count next to a zero total would mean "the taint never arrived",
//! which is what the `total_min` column in `scripts/checks/ctgrind-expected.tsv`
//! exists to rule out.
//!
//! ## What this harness does NOT pin (an honest gap)
//!
//! * `limbs.cmp` ("Constant-time comparison … no
//!   secret-dependent branch or early exit"). Every limb IS inspected — but
//!   the function then returns `std.math.Order`, i.e. the comparison result
//!   itself, via `if (lt == 1) return .lt;`. Any caller that uses the answer
//!   branches on it. Tainting an input to `cmp` therefore reports a context by
//!   construction, and that context is the function's return value, not a
//!   leak: the claim `cmp` makes is about the SCAN (no early exit), which is a
//!   statement about which limbs are read, and memcheck cannot distinguish
//!   "read all limbs then branch once" from "branch early" — both are one
//!   context. So `cmp` is not driven from tainted data here, and its
//!   no-early-exit property remains backed by reading the loop, not by
//!   measurement. Its one production caller, `elementFromBytesBE`, compares a
//!   caller-supplied encoding against the PUBLIC modulus and is a validation
//!   that returns `error.NonCanonical` — a branch it must take by contract.
//! * `Modint.bits()` walks limbs with an early `if (self.m[i-1] != 0) return`,
//!   over the PUBLIC modulus. Never a secret.
//! * The byte loaders `fromBytesBE` / `elementFromBytesBE` / `elemFromBytesBE`.
//!   They branch on the byte VALUES (`if (byte == 0) continue;`, plus the
//!   cross-limb spill), which SPEC.md now states as an explicit exclusion from
//!   the constant-time contract rather than leaving implicit. No byte string is
//!   tainted here on purpose: a context reported from a documented
//!   value-dependent skip is the behaviour, not a regression, and would only
//!   teach the reader to ignore the row. The property that matters is instead
//!   enforced at the callers — `rsa` and `paillier` load secret-adjacent
//!   material through a branchless `beToLimbs` + `fromElem`, and `vdf`, the one
//!   consumer of the public loaders, passes only public values.
//! * `limbs.mulSchoolbook` / `mulKaratsuba` carry no constant-time claim
//!   (`mulKaratsuba` is documented as a correctness anchor for a deferred SOS
//!   path); they are not on the `montMul` dispatch.
//!
//! ## The traps
//!
//! 1. Without `-fvalgrind`, `std.valgrind.doClientRequest` returns early
//!    (`builtin.valgrind_support` is off outside Debug) and every row reads 0
//!    regardless. The driver builds both ways and prints it as a row.
//! 2. `reloadVolatile` forces a real load from freshly-tainted memory so the
//!    optimizer cannot feed the code under test a defined register copy.
//!    Defensive, not demonstrated.
//! 3. ReleaseFast only. `Debug`/`ReleaseSafe` add integer-overflow checks to
//!    the `u128` limb arithmetic, which are branches on tainted values and
//!    bury the signal.
//! 4. The modulus is a PUBLIC value and is deliberately never tainted —
//!    `computeConstants` does `128·L` `doubleMod`s over it at construction,
//!    and a tainted modulus would report those as the modulus's own
//!    `condSubTop`, which is not a claim anyone makes.

const std = @import("std");
const builtin = @import("builtin");
const root = @import("root.zig");

const Modint = root.Modint;

/// Deterministic secret material. Computed at runtime (not folded at comptime)
/// so tainting it marks memory the code under test actually reads.
fn secretBytes(comptime n: usize, comptime domain: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    var st = std.crypto.hash.sha3.Shake256.init(.{});
    st.update(domain);
    st.squeeze(&out);
    return out;
}

fn reloadVolatile(comptime n: usize, s: *const [n]u8) [n]u8 {
    var out: [n]u8 = undefined;
    for (&out, s) |*o, *b| {
        const vb: *const volatile u8 = b;
        o.* = vb.*;
    }
    return out;
}

/// A PUBLIC odd modulus of exactly `L` limbs, derived deterministically. Its
/// top bit is set so the value really is `max_bits` wide (a short modulus would
/// silently shrink the work), and its low bit is set so it is odd.
fn publicModulus(comptime M: type, comptime domain: []const u8) M.Elem {
    const raw = secretBytes(8 * M.L, domain);
    var v: M.Elem = undefined;
    for (&v, 0..) |*w, i| w.* = std.mem.readInt(u64, raw[i * 8 ..][0..8], .little);
    v[0] |= 1; // odd
    v[M.L - 1] |= @as(u64, 1) << 63; // full width
    return v;
}

/// Tainted secret limbs, forced through a volatile reload. Reduced below the
/// modulus by masking the top bit rather than comparing, so the harness does
/// not itself branch on the secret before the code under test sees it (the
/// modulus built above always has that bit set, so clearing it in the value
/// guarantees `v < m` with no comparison at all).
fn secretElem(comptime M: type, comptime domain: []const u8, tainted: bool) M.Elem {
    var raw = secretBytes(8 * M.L, domain);
    if (tainted) std.valgrind.memcheck.makeMemUndefined(&raw);
    const r = reloadVolatile(8 * M.L, &raw);
    var v: M.Elem = undefined;
    for (&v, 0..) |*w, i| w.* = std.mem.readInt(u64, r[i * 8 ..][0..8], .little);
    v[M.L - 1] &= ~(@as(u64, 1) << 63);
    return v;
}

fn printElem(comptime M: type, name: []const u8, m: *const M, v: *const M.Elem) void {
    var out: [M.encoded_bytes]u8 = undefined;
    m.toBytesBE(v, &out);
    // Hex formatting is not constant-time: this is the propagation witness.
    std.debug.print("{s}={x}\n", .{ name, out });
}

const Target = enum { small, portable, asmcore, kara, field, ffcontrol, dyn, safeprime };
const Taint = enum { yes, no };

fn parseTarget(s: []const u8) !Target {
    if (std.mem.eql(u8, s, "small")) return .small;
    if (std.mem.eql(u8, s, "portable")) return .portable;
    if (std.mem.eql(u8, s, "asmcore")) return .asmcore;
    if (std.mem.eql(u8, s, "kara")) return .kara;
    if (std.mem.eql(u8, s, "field")) return .field;
    if (std.mem.eql(u8, s, "ffcontrol")) return .ffcontrol;
    if (std.mem.eql(u8, s, "dyn")) return .dyn;
    if (std.mem.eql(u8, s, "safeprime")) return .safeprime;
    return error.UnknownTarget;
}

fn parseTaint(s: []const u8) !Taint {
    if (std.mem.eql(u8, s, "yes")) return .yes;
    if (std.mem.eql(u8, s, "no")) return .no;
    return error.UnknownTaint;
}

/// `powMont` on a tainted base and a tainted exponent, at the given width,
/// plus one `sub` at the same width (see below).
fn runPow(comptime bits: comptime_int, comptime tag: []const u8, tainted: bool) !void {
    const M = Modint(bits);
    const m = try M.fromElem(publicModulus(M, "ctgrind-montint-harness-modulus-" ++ tag ++ "-v1"));
    std.debug.print("L={d} dispatches_to_asm={}\n", .{ M.L, M.dispatchesToAsm() });

    const base = secretElem(M, "ctgrind-montint-harness-base-" ++ tag ++ "-v1", tainted);
    const exp = secretElem(M, "ctgrind-montint-harness-exponent-" ++ tag ++ "-v1", tainted);

    const r = m.powMont(&base, &exp);
    printElem(M, "pow", &m, &r);

    // `sub` is NOT on the `powMont` path, so without this call it would be
    // measured at L=4 only — by the `small` target — and its `blackBox`
    // barrier is instantiated per comptime-known `L`. That matters because the
    // leak class here is LLVM re-deriving `mask ∈ {0, ~0}` at a fully unrolled
    // width: each `L` is separate codegen with its own verdict, and L=16 is
    // exactly the RSA-2048 CRT width the fix was about. One call
    // here covers both remaining widths (L=8 via `portable` — L=16, now reached through `dyn` — and L=32 via `asmcore`) without
    // a fourth target, and `add`/`mul`/`montSqr` need no
    // equivalent because `condSubTop` — the thing they all end in — is already
    // driven at both widths through `powMont`'s multiplies and squarings.
    const dif = m.sub(&base, &exp);
    printElem(M, "sub", &m, &dif);
}

/// BLS12-381's scalar order — `Field`'s first callers are the pairing
/// modules' `Fr`, so the target measures that exact instantiation (L = 4).
const field_p: comptime_int = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

/// Canonical operands for `field`/`ffcontrol`: public bytes, top bits
/// cleared so the value is below `field_p` (whose top byte is 0x73).
fn fieldOperand(comptime domain: []const u8) [32]u8 {
    var b = secretBytes(32, domain);
    b[0] &= 0x3f;
    return b;
}

fn runField(tainted: bool) !void {
    const F = root.Field(field_p);
    var a = try F.fromBytesBE(&fieldOperand("ctgrind-montint-harness-field-a-v1"));
    var b = try F.fromBytesBE(&fieldOperand("ctgrind-montint-harness-field-b-v1"));
    var e = secretBytes(32, "ctgrind-montint-harness-field-e-v1");
    var wide = secretBytes(64, "ctgrind-montint-harness-field-wide-v1");
    if (tainted) {
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&a));
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&b));
        std.valgrind.memcheck.makeMemUndefined(&e);
        std.valgrind.memcheck.makeMemUndefined(&wide);
    }
    const ar: F = .{ .mont = @bitCast(reloadVolatile(32, @ptrCast(&a.mont))) };
    const br: F = .{ .mont = @bitCast(reloadVolatile(32, @ptrCast(&b.mont))) };
    const er = reloadVolatile(32, &e);
    const wr = reloadVolatile(64, &wide);

    std.debug.print("add={x}\n", .{ar.add(br).toBytesBE()});
    std.debug.print("sub={x}\n", .{ar.sub(br).toBytesBE()});
    std.debug.print("neg={x}\n", .{ar.neg().toBytesBE()});
    std.debug.print("mul={x}\n", .{ar.mul(br).toBytesBE()});
    std.debug.print("sq={x}\n", .{ar.sq().toBytesBE()});
    std.debug.print("pow={x}\n", .{ar.pow(&er).toBytesBE()});
    // `inv`'s one documented branch is its zero check (the API's
    // `NotInvertible`) — 1 in-file context by design.
    std.debug.print("inv={x}\n", .{(try ar.inv()).toBytesBE()});
    std.debug.print("reduce={x}\n", .{F.reduceBytesBE(&wr).toBytesBE()});
    // Element predicates: verdicts, branches expected as for `eql`.
    std.debug.print("isodd={} isone={}\n", .{ ar.isOdd(), ar.isOne() });
    std.debug.print("compare={}\n", .{ar.compare(br)});
}

/// POSITIVE CONTROL: the `std.crypto.ff` path `Field` replaced in
/// `bls12_381.Fr`/`bn254.Fr`, on the same operands. Must stay non-zero in
/// `ff.zig` (montgomeryMul's extra-reduction select, the pow window select);
/// a zero means std fixed ff or this instrument went blind, and `field`'s
/// zero means nothing until that is understood.
fn runFfControl(tainted: bool) !void {
    const Ff = std.crypto.ff.Modulus(256);
    var p_be: [32]u8 = undefined;
    std.mem.writeInt(u256, &p_be, field_p, .big);
    const m = try Ff.fromBytes(&p_be, .big);
    var a = try Ff.Fe.fromBytes(m, &fieldOperand("ctgrind-montint-harness-field-a-v1"), .big);
    var b = try Ff.Fe.fromBytes(m, &fieldOperand("ctgrind-montint-harness-field-b-v1"), .big);
    var e = secretBytes(32, "ctgrind-montint-harness-field-e-v1");
    if (tainted) {
        // Limbs only: the `montgomery` flag and limb count are public.
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&a.v.limbs_buffer));
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&b.v.limbs_buffer));
        std.valgrind.memcheck.makeMemUndefined(&e);
    }
    std.mem.doNotOptimizeAway(&a);
    std.mem.doNotOptimizeAway(&b);
    const er = reloadVolatile(32, &e);
    var out: [32]u8 = undefined;
    try m.mul(a, b).toBytes(&out, .big);
    std.debug.print("mul={x}\n", .{out});
    try (try m.powWithEncodedExponent(a, &er, .big)).toBytes(&out, .big);
    std.debug.print("pow={x}\n", .{out});
}

/// Taint `x` in place and return a copy loaded byte by byte through a
/// volatile pointer, so the code under test reads tainted memory.
fn taintedCopy(comptime T: type, x: *T, tainted: bool) T {
    if (tainted) std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(x));
    var out: T = undefined;
    for (std.mem.asBytes(&out), std.mem.asBytes(x)) |*o, *b| {
        const vb: *const volatile u8 = b;
        o.* = vb.*;
    }
    return out;
}

/// `DynModint` with a SECRET modulus — the way `rsa` uses it for a CRT prime
/// and `paillier` for p²/q². Unlike caveat 4 above, the modulus here is
/// tainted, but only after construction (key setup is untainted in the
/// consumers' harnesses too) and without its slot `L`, which
/// follows from the bit length (the key size). Every operation a consumer
/// calls is driven once; the API's own verdicts (`divExact`, `eql`,
/// `elemFromBytesBE`'s canonical check) are the only branches it has.
fn runDyn(comptime nbits: usize, comptime tag: []const u8, tainted: bool) !void {
    const D = root.DynModint(4096);
    const n = nbits / 64;
    const raw = secretBytes(8 * n, "ctgrind-montint-harness-dyn-modulus-" ++ tag ++ "-v1");
    var mv = D.zero;
    for (mv[0..n], 0..) |*w, i| w.* = std.mem.readInt(u64, raw[i * 8 ..][0..8], .little);
    mv[0] |= 1;
    mv[n - 1] |= @as(u64, 1) << 63;
    var mod = try D.fromLimbs(&mv);
    std.debug.print("L={d}\n", .{mod.L});

    // Operands below m (top bit cleared), an exponent, a 2×-wide value, a
    // byte string of odd length, and an exact multiple q·m — all built
    // untainted, tainted below.
    var a = D.zero;
    var b = D.zero;
    var e = D.zero;
    var q = D.zero;
    inline for (.{ &a, &b, &e, &q }, 0..) |v, k| {
        const r = secretBytes(8 * n, "ctgrind-montint-harness-dyn-op-" ++ tag ++ "-v1" ++ [_]u8{'0' + k});
        for (v[0..n], 0..) |*w, i| w.* = std.mem.readInt(u64, r[i * 8 ..][0..8], .little);
        v[n - 1] &= ~(@as(u64, 1) << 63);
    }
    var wide: [2 * n]u64 = undefined;
    const wr = secretBytes(16 * n, "ctgrind-montint-harness-dyn-wide-" ++ tag ++ "-v1");
    for (&wide, 0..) |*w, i| w.* = std.mem.readInt(u64, wr[i * 8 ..][0..8], .little);
    var wbytes = secretBytes(16 * n + 3, "ctgrind-montint-harness-dyn-bytes-" ++ tag ++ "-v1");
    var x: [2 * n]u64 = undefined;
    root.limbs.mulSchoolbook(&x, q[0..n], mv[0..n]);
    var a_be: [8 * n]u8 = undefined;
    mod.toBytesBE(&a, &a_be);

    if (tainted) {
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&mod.m));
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&mod.n0inv));
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&mod.r2));
        std.valgrind.memcheck.makeMemUndefined(std.mem.asBytes(&mod.one_mont));
    }
    const md = taintedCopy(D, &mod, false);
    const ar = taintedCopy(D.Elem, &a, tainted);
    const br = taintedCopy(D.Elem, &b, tainted);
    const er = taintedCopy(D.Elem, &e, tainted);
    const wdr = taintedCopy([2 * n]u64, &wide, tainted);
    const wbr = taintedCopy([16 * n + 3]u8, &wbytes, tainted);
    const xr = taintedCopy([2 * n]u64, &x, tainted);
    const abr = taintedCopy([8 * n]u8, &a_be, tainted);

    var out: [8 * n]u8 = undefined;
    const results = [_]struct { []const u8, D.Elem }{
        .{ "add", md.add(&ar, &br) },
        .{ "sub", md.sub(&ar, &br) },
        .{ "neg", md.neg(&ar) },
        .{ "mul", md.mul(&ar, &br) },
        .{ "pow", md.pow(&ar, &er) },
        .{ "powbits", md.powBits(&ar, &er, 225) },
        .{ "powpub", md.powPublic(&ar, &.{ 1, 0, 1 }) },
        .{ "reduce", md.reduceLimbs(&wdr) },
        .{ "reducebytes", md.reduceBytesBE(&wbr) },
    };
    for (results) |r| {
        md.toBytesBE(&r[1], &out);
        std.debug.print("{s}={x}\n", .{ r[0], out });
    }
    // The three verdicts — one context each by design.
    var qq: D.Elem = undefined;
    const exact = md.divExact(&xr, &qq);
    md.toBytesBE(&qq, &out);
    std.debug.print("divexact={} q={x}\n", .{ exact, out });
    std.debug.print("eql={}\n", .{D.eql(&ar, &br)});
    // Element predicates: verdicts, branches expected as for `eql`.
    std.debug.print("isodd={} isone={} iszero={}\n", .{ D.isOdd(&ar), D.isOne(&ar), D.isZero(&ar) });
    std.debug.print("compare={}\n", .{D.compare(&ar, &br)});
    const back = md.elemFromBytesBE(&abr) catch D.zero;
    md.toBytesBE(&back, &out);
    std.debug.print("load={x}\n", .{out});
    // Inversion: a secret element, and the secret modulus inverted modulo a
    // secret EVEN value (the `Ñ⁻¹ mod φ` shape). Own operands, picked (the
    // `-v2` domains) coprime to the modulus at both widths so the run walks
    // the success path — the 3 that divides this modulus also divided `a` and
    // `b`. Python's `pow(x, -1, m)` on the same SHAKE-derived values gives the
    // printed inverses. Both verdicts branch only in the printing (witness).
    var c = D.zero;
    var ev = D.zero;
    inline for (.{ &c, &ev }, .{ "inv", "even" }) |v, name| {
        const r = secretBytes(8 * n, "ctgrind-montint-harness-dyn-" ++ name ++ "-" ++ tag ++ "-v2");
        for (v[0..n], 0..) |*w, i| w.* = std.mem.readInt(u64, r[i * 8 ..][0..8], .little);
        v[n - 1] &= ~(@as(u64, 1) << 63);
    }
    ev[0] &= ~@as(u64, 1);
    const cr = taintedCopy(D.Elem, &c, tainted);
    const evr = taintedCopy(D.Elem, &ev, tainted);
    var inv: D.Elem = undefined;
    const inv_ok = md.inverse(&cr, &inv);
    md.toBytesBE(&inv, &out);
    std.debug.print("inverse={} {x}\n", .{ inv_ok, out });
    const invm_ok = md.inverseOfModulus(&evr, &inv);
    md.toBytesBE(&inv, &out);
    std.debug.print("inverseofmodulus={} {x}\n", .{ invm_ok, out });
    // Square root: a secret element modulo a PUBLIC prime (P-224's, 1 mod 8
    // with s = 96, so the Tonelli-Shanks path runs; the random modulus above
    // is composite and would stop at the public non-residue search). The
    // verdict is the only branch. Python's Tonelli-Shanks on the same
    // SHAKE-derived value gives the printed root (up to sign).
    var p224 = D.zero;
    p224[0] = 1;
    p224[1] = 0xffffffff00000000;
    p224[2] = 0xffffffffffffffff;
    p224[3] = 0xffffffff;
    const pmod = try D.fromLimbs(&p224);
    const sr = secretBytes(28, "ctgrind-montint-harness-dyn-sqrt-" ++ tag ++ "-v1");
    var sa = pmod.reduceBytesBE(&sr);
    const sar = taintedCopy(D.Elem, &sa, tainted);
    var root_out: D.Elem = undefined;
    // p224: v2(p−1) = 96 ≤ sqrt_max_two_adicity, so SqrtWorkLimit cannot occur.
    const sqrt_ok = try pmod.sqrt(&sar, &root_out);
    pmod.toBytesBE(&root_out, out[0..pmod.byteLen()]);
    std.debug.print("sqrt={} {x}\n", .{ sqrt_ok, out[0..pmod.byteLen()] });
}

/// RFC 2409 §6.2 Oakley group 2, a 1024-bit SAFE prime (`(p − 1)/2` is prime):
/// the size of the primes `threshold_ecdsa`'s aux-info draws (Paillier-2048).
const oakley2_hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

/// The kept prime's path of `prime.generateSafe` (wave 3 delta audit,
/// 2026-12-08: argued, not measured): on a SECRET safe-prime pair `p = 2x + 1`
/// (Oakley group 2, tainted after it is decoded) the one sieve pass
/// `sieveRejectsSafeCt(x)` and Miller-Rabin on `x` (1023 bits) and on `p`
/// (1024 bits) through `DynModint(1024)`, exactly as `isProbablePrimeBe` builds
/// them (`loadBE`, `fromLimbsBits` from the known length). The draw loop
/// itself is not driven: what it reveals is about REJECTED candidates
/// (`generateSafe`'s doc comment). Expected in-module contexts are the
/// verdicts only: Miller-Rabin's round verdict `pass == 0` and its squaring
/// loop's `j < split.t` (`s = v2(m − 1)` is documented as observable; it is 1
/// for both halves of this pair, both ≡ 3 mod 4). The sieve's verdict is a
/// bool with no branch inside `prime.zig` (its caller branches on it); here
/// only the printing reads it (the witness). Witnesses come from a fixed
/// public PRNG (they are random, not secret, in the search).
fn runSafePrime(tainted: bool) !void {
    const D = root.DynModint(1024);
    var p: [128]u8 = undefined;
    _ = try std.fmt.hexToBytes(&p, oakley2_hex);
    // x = (p − 1) / 2 = p >> 1 (p odd), computed before the taint.
    var x: [128]u8 = undefined;
    var carry: u8 = 0;
    for (&x, p) |*o, b| {
        o.* = (b >> 1) | carry;
        carry = b << 7;
    }
    const pt = taintedCopy([128]u8, &p, tainted);
    const xt = taintedCopy([128]u8, &x, tainted);

    const rejected = root.prime.sieveRejectsSafeCt(&xt);
    std.debug.print("sieve_rejects={}\n", .{rejected});

    var prng = std.Random.DefaultPrng.init(0x6d6f6e74696e7421);
    var xv = try D.loadBE(&xt);
    const xm = try D.fromLimbsBits(&xv, 1023);
    const x_prime = xm.isProbablePrime(prng.random(), 2);
    var pv = try D.loadBE(&pt);
    const pm = try D.fromLimbsBits(&pv, 1024);
    const p_prime = pm.isProbablePrime(prng.random(), 2);
    std.debug.print("x_prime={} p_prime={}\n", .{ x_prime, p_prime });
    // The output pin: both moduli as `fromLimbsBits` stored them (the secret,
    // through the code under test) and the three verdicts.
    var res: [2 * 128 + 3]u8 = undefined;
    @memcpy(res[0..128], std.mem.asBytes(&xm.m)[0..128]);
    @memcpy(res[128..256], std.mem.asBytes(&pm.m)[0..128]);
    res[256] = @intFromBool(rejected);
    res[257] = @intFromBool(x_prime);
    res[258] = @intFromBool(p_prime);
    std.debug.print("ctgrind_result={x}\n", .{&res});
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = try parseTarget(it.next() orelse return error.MissingTarget);
    const tainted = (try parseTaint(it.next() orelse return error.MissingTaint)) == .yes;

    std.debug.print("valgrind_support={} asm_active={}\n", .{
        builtin.valgrind_support,
        root.asm_active,
    });

    switch (target) {
        .small => {
            // L = 4: below both dispatch cutoffs, so `montSqr` folds into
            // `montMulCios(a, a)` and nothing asm runs. Exercises the modular
            // add/sub masks and the normal-domain `mul` on top of that.
            const M = Modint(256);
            const m = try M.fromElem(publicModulus(M, "ctgrind-montint-harness-modulus-small-v1"));
            std.debug.print("L={d} dispatches_to_asm={}\n", .{ M.L, M.dispatchesToAsm() });

            const a = secretElem(M, "ctgrind-montint-harness-a-small-v1", tainted);
            const b = secretElem(M, "ctgrind-montint-harness-b-small-v1", tainted);

            const sum = m.add(&a, &b);
            const dif = m.sub(&a, &b);
            const prod = m.mul(&a, &b);
            const am = m.toMontgomery(&a);
            const sqm = m.montSqr(&am);
            const sq = m.fromMontgomery(&sqm);

            printElem(M, "add", &m, &sum);
            printElem(M, "sub", &m, &dif);
            printElem(M, "mul", &m, &prod);
            printElem(M, "sqr", &m, &sq);
        },
        .portable => try runPow(512, "portable", tainted),
        .asmcore => try runPow(2048, "asm", tainted),
        // L = 128: the block kernels with their Karatsuba product and
        // square (`asm_core.kara_mul_min_limbs` / `kara_sqr_min_limbs`),
        // whose middle-term sign is a mask on a secret borrow.
        .kara => try runPow(8192, "kara", tainted),
        .field => try runField(tainted),
        .ffcontrol => try runFfControl(tainted),
        .dyn => {
            try runDyn(1024, "portable", tainted); // L = 16: rsa-2048's CRT primes
            try runDyn(2048, "asm", tainted); // L = 32: paillier-2048's p²/q²
        },
        .safeprime => try runSafePrime(tainted),
    }
}
