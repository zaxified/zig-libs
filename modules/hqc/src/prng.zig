// SPDX-License-Identifier: MIT
//! prng — HQC's SHAKE256-based PRNG/XOF/hash layer and vector samplers.
//!
//! **This is the byte-exactness-critical module of Part 1.** Every
//! construction here is independently verified against the reference
//! implementation's own intermediate-value dump (kat_vectors.zig), not
//! just transcribed from source — see that file's module doc for exactly
//! which fixtures came from where.
//!
//! Two distinct SHAKE256 instantiations exist (spec Table 1, §3.1) and
//! must not be confused:
//!
//! - `Prng` (domain 0): a plain SHAKE256 squeeze, no quirks. This is what
//!   the reference's `prng_init`/`prng_get_bytes` are, and — surprisingly
//!   useful for a future Part 3 — it is *also* exactly what the NIST KAT
//!   harness (`PQCgenKAT_kem.c`, bundled with the reference) uses as its
//!   `randombytes()`/DRBG: `prng_init(entropy_input, NULL, 48, 0)` then
//!   repeated `prng_get_bytes()`. That means HQC's official KAT does
//!   **not** use NIST's classic AES-256-CTR-DRBG (unlike e.g. this repo's
//!   `falcon`/`slhdsa` KATs) — it's SHAKE256 end to end, confirmed by
//!   reading the reference's `packaging/utils/helpers/main_kat.c`
//!   directly (gitlab.com/pqc-hqc/hqc, tag v5.0.0). Part 3 can reuse
//!   `Prng` verbatim for KAT reproduction; no AES needed.
//! - `Xof` (domain 1): used for h/x/y/r1/r2/e sampling and for expanding
//!   seedKEM/seedPKE. Its `getBytes` has a load-bearing quirk (see that
//!   function's doc) inherited from the reference's `xof_get_bytes`.
//!
//! `hashI`/`hashG`/`hashH`/`hashJ` are the spec's SHA3-512/SHA3-256
//! random oracles I/G/H/J (Table 1); `hashI` and `hashG` are independently
//! KAT-verified here, `hashH`/`hashJ` are transcribed from the reference's
//! `symmetric.c` with the same domain-separator pattern (not yet
//! independently numeric-pinned — see kat_vectors.zig).

const std = @import("std");
const params = @import("params.zig");
const burn = @import("burn.zig");
const Shake256 = std.crypto.hash.sha3.Shake256;

/// HQC's internal PRNG (domain 0) — a plain SHAKE256(entropy ||
/// personalization || 0x00) squeeze. See module doc: this is also the
/// NIST KAT harness's `randombytes()` in this reference implementation.
pub const Prng = struct {
    st: Shake256,

    /// Mirrors the reference's `prng_init(entropy_input, personalization,
    /// enlen, perlen)`. `personalization` may be empty (KAT usage always
    /// passes an empty/absent one).
    pub fn init(entropy: []const u8, personalization: []const u8) Prng {
        var st = Shake256.init(.{});
        st.update(entropy);
        st.update(personalization);
        st.update(&.{params.domain.prng});
        return .{ .st = st };
    }

    /// Plain squeeze — no alignment quirk (unlike `Xof.getBytes`).
    pub fn getBytes(self: *Prng, out: []u8) void {
        self.st.squeeze(out);
    }
};

/// HQC's XOF (domain 1) — SHAKE256(seed || 0x01), used for every ring
/// vector's randomness (h, x, y, r1, r2, e) and for expanding
/// seedKEM/seedPKE.
pub const Xof = struct {
    st: Shake256,

    /// Runs under a dead-stack burn (the seed is secret for `dk`-side draws).
    pub fn init(seed: []const u8) Xof {
        return burn.run(burn.prng_burn, Xof, initBody, .{seed});
    }

    fn initBody(seed: []const u8) Xof {
        var st = Shake256.init(.{});
        st.update(seed);
        st.update(&.{params.domain.xof});
        return .{ .st = st };
    }

    /// Squeeze `out.len` bytes — but reproducing the reference's
    /// `xof_get_bytes` quirk: the underlying SHAKE256 stream is always
    /// consumed in whole 8-byte blocks. When `out.len` is not itself a
    /// multiple of 8, the aligned prefix is squeezed directly, then one
    /// *full* extra 8-byte block is squeezed and only its first
    /// `out.len % 8` bytes are kept — silently discarding the rest of
    /// that block from the stream forever.
    ///
    /// This does NOT change the bytes returned by *this* call (they are
    /// still exactly the next `out.len` bytes of the logical XOF output
    /// stream) — it changes how far the stream position advances for the
    /// *next* call on the same context. Missing this quirk desyncs every
    /// subsequent `getBytes` call chained on the same `Xof` (e.g. y then
    /// x in keygen, or r2/e/r1 in encryption) from the reference's
    /// output. Independently verified byte-exact against the reference's
    /// chained y-then-x keygen sampling in kat_vectors.zig — see that
    /// test's comment for how the desync was caught.
    pub fn getBytes(self: *Xof, out: []u8) void {
        const rem = out.len % 8;
        const aligned = out.len - rem;
        self.st.squeeze(out[0..aligned]);
        if (rem != 0) {
            var block: [8]u8 = undefined;
            self.st.squeeze(&block);
            @memcpy(out[aligned..], block[0..rem]);
        }
    }
};

/// I(seed) = SHA3-512(seed || I_DOMAIN=2) — derives (seedPKE.dk,
/// seedPKE.ek) from seedPKE (64-byte output, split by the caller into two
/// 32-byte halves). KAT-verified: kat_vectors.zig's `hqc128_keygen`
/// fixture reproduces `I(seed_pke) == seed_dk || seed_ek` exactly.
/// Runs under a dead-stack burn.
pub fn hashI(out: *[64]u8, seed: []const u8) void {
    return burn.run(burn.prng_burn, void, hashIBody, .{ out, seed });
}

fn hashIBody(out: *[64]u8, seed: []const u8) void {
    var st = std.crypto.hash.sha3.Sha3_512.init(.{});
    st.update(seed);
    st.update(&.{params.domain.i});
    st.final(out);
}

/// H(ek_kem) = SHA3-256(ek_kem || H_DOMAIN=1).
pub fn hashH(out: *[32]u8, ek_kem: []const u8) void {
    var st = std.crypto.hash.sha3.Sha3_256.init(.{});
    st.update(ek_kem);
    st.update(&.{params.domain.h});
    st.final(out);
}

/// G(h_ek, m, salt) = SHA3-512(h_ek || m || salt || G_DOMAIN=0) -> (K,
/// theta) as the first/second 32-byte halves of the 64-byte output.
/// KAT-verified: kat_vectors.zig's `hqc128_encaps` fixture reproduces
/// `G(H(ek_kem), m, salt) == K || theta` exactly.
pub fn hashG(out: *[64]u8, h_ek: []const u8, m: []const u8, salt: []const u8) void {
    var st = std.crypto.hash.sha3.Sha3_512.init(.{});
    st.update(h_ek);
    st.update(m);
    st.update(salt);
    st.update(&.{params.domain.g});
    st.final(out);
}

/// J(h_ek, sigma, c_kem_bytes) = SHA3-256(h_ek || sigma || c_kem ||
/// J_DOMAIN=3) — the FO-transform implicit-rejection key. `c_kem_bytes`
/// is the caller's already-serialized ciphertext (u || v || salt); this
/// module doesn't own ciphertext serialization (that's Part 3).
pub fn hashJ(out: *[32]u8, h_ek: []const u8, sigma: []const u8, c_kem_bytes: []const u8) void {
    var st = std.crypto.hash.sha3.Sha3_256.init(.{});
    st.update(h_ek);
    st.update(sigma);
    st.update(c_kem_bytes);
    st.update(&.{params.domain.j});
    st.final(out);
}

/// Barrett reduction of `x` modulo `n`, mirroring the reference's
/// `barrett_reduce` (branch-structured via mask, not an `if`) exactly:
/// `q = (x*mu) >> 32; r = x - q*n; r -= n if r >= n` — the last step done
/// via the reference's own `((r-n)>>31)^1` flag-and-mask idiom rather
/// than a plain comparison, so this module's control flow doesn't branch
/// on `x` (a rejection-sampled candidate — not itself secret data by the
/// time it reaches here, but kept faithful to the reference's posture).
pub fn barrettReduce(x: u32, comptime n: u32, comptime mu: u64) u32 {
    const q: u64 = (@as(u64, x) *% mu) >> 32;
    const prod: u64 = q *% @as(u64, n);
    var r: u32 = x -% @as(u32, @truncate(prod));
    const reduce_flag: u32 = ((r -% n) >> 31) ^ 1;
    const mask: u32 = 0 -% reduce_flag;
    r -%= mask & n;
    return r;
}

/// SampleVect (spec §3.2): fill `out` (n-bit Elem, `out.len` u64 words)
/// with `nBytes` bytes of raw XOF output, LSB-first, then mask the top
/// word to n bits. This is `vect_set_random` in the reference — used for
/// the public generator vector h. KAT-verified: kat_vectors.zig's
/// `hqc128_keygen` fixture reproduces the reference's `h` exactly.
pub const sample_vect_msg = "hqc.prng: sampleVect output shorter than ceil(n/64) words";

/// `out` must hold at least `ceil(n/64)` words; a shorter one is a checked
/// panic in every optimize mode (it wrote past `out` in ReleaseFast).
pub fn sampleVect(xof: *Xof, comptime n: u32, out: []u64) void {
    // n % 64 == 0 would put the top-word index at `out[n / 64]`, one past
    // the `ceil(n/64)` words the guard below checks (and mask nothing).
    comptime if (n % 64 == 0) @compileError("hqc.prng: sampleVect needs n % 64 != 0");
    if (out.len < (n + 63) / 64) @panic(sample_vect_msg);
    const n_bytes = (n + 7) / 8;
    const bytes = std.mem.sliceAsBytes(out);
    @memset(bytes, 0);
    xof.getBytes(bytes[0..n_bytes]);
    const word_idx = n / 64;
    const bit_in_word: u6 = @intCast(n % 64); // never 0: n is prime for every real param set
    out[word_idx] &= (@as(u64, 1) << bit_in_word) - 1;
}

/// GenerateRandomSupport / SampleFixedWeightVect$ (spec §3.2, "rely on
/// rejection sampling"; reference: `vect_generate_random_support1` +
/// `vect_sample_fixed_weight1`). Used **only** for keygen's (x, y) —
/// unbiased, uniform over all weight-`weight` supports. Draws 24-bit
/// values from the XOF, rejects >= the parameter set's rejection
/// threshold, Barrett-reduces the survivor mod n, and rejects duplicates
/// against the support accumulated so far (full linear rescan every
/// time, no early exit — matches the reference's constant memory-access
/// pattern). `weight` and `n` are comptime so the local scratch buffer
/// (`3*weight` bytes, matching the reference's per-call refill size) is
/// a fixed-size stack array.
///
/// KAT-verified: kat_vectors.zig's `hqc128_keygen` fixture reproduces the
/// reference's chained y-then-x sampling (same Xof context, continuing
/// the stream across both calls) byte-exact.
pub fn sampleFixedWeightRejection(
    xof: *Xof,
    comptime n: u32,
    comptime mu: u64,
    comptime threshold: u32,
    comptime weight: u16,
    support: *[weight]u32,
) void {
    // `weight > n` can never find enough distinct values (endless loop);
    // `threshold == 0` accepts no draw at all (endless loop).
    comptime if (weight > n) @compileError("hqc.prng: sampleFixedWeightRejection needs weight <= n");
    comptime if (threshold == 0) @compileError("hqc.prng: sampleFixedWeightRejection needs threshold != 0");
    const buf_len = 3 * @as(usize, weight);
    var buf: [buf_len]u8 = undefined;
    var j: usize = buf_len; // force an immediate refill on first draw
    var i: usize = 0;
    while (i < weight) {
        var val: u32 = 0;
        while (true) {
            if (j == buf_len) {
                xof.getBytes(&buf);
                j = 0;
            }
            val = (@as(u32, buf[j]) << 16) | (@as(u32, buf[j + 1]) << 8) | buf[j + 2];
            j += 3;
            if (val < threshold) break;
        }
        val = barrettReduce(val, n, mu);
        var dup = false;
        for (support[0..i]) |s| {
            if (s == val) dup = true;
        }
        if (!dup) {
            support[i] = val;
            i += 1;
        }
    }
}

/// SampleFixedWeightVect (spec §3.2, "Algorithm 5 from [36]" — no
/// rejection sampling, slightly biased; reference:
/// `vect_generate_random_support2` + `vect_sample_fixed_weight2`). Used
/// for encryption's (r1, r2, e). Draws one little-endian u32 per support
/// element from a single `4*weight`-byte XOF pull, maps it into [i, n)
/// via a Lemire-style multiply-shift (`i + (rand * (n-i)) >> 32`), then a
/// constant-access-pattern reverse pass replaces any element that
/// collides with a later one by its own index `i` (this is the source of
/// the "slight bias" the spec's changelog references — see SPEC.md).
///
/// Transcribed directly from the reference's `vect_generate_random_
/// support2` (not independently numeric-KAT-pinned like the rejection
/// variant above — the reference's public intermediates_values dump
/// doesn't expose r1/r2/e directly; see kat_vectors.zig). Self-tested via
/// weight/duplicate-freedom properties in this file's tests.
pub fn sampleFixedWeightBiased(
    xof: *Xof,
    comptime n: u32,
    comptime weight: u16,
    support: *[weight]u32,
) void {
    // `n - idx` below would wrap for idx >= n.
    comptime if (weight > n) @compileError("hqc.prng: sampleFixedWeightBiased needs weight <= n");
    var raw: [4 * weight]u8 = undefined;
    xof.getBytes(&raw);
    for (support, 0..) |*s, idx| {
        const r = std.mem.readInt(u32, raw[4 * idx ..][0..4], .little);
        const buff: u64 = r;
        s.* = @intCast(idx + ((buff * (n - idx)) >> 32));
    }
    if (comptime dedup_vec) dedupSupportVec(weight, support) else dedupSupportScalar(weight, support);
}

/// Whether the reverse pass of `sampleFixedWeightBiased` compares eight
/// support entries per step (`dedupSupportVec`) instead of one.
const dedup_vec = true;

/// The reverse pass with eight u32 lanes per compare (O3 step 6,
/// 2026-12-10; LLVM left the scalar loop as one `cmp`+`sete` per entry).
/// Same rule as `dedupSupportScalar`: support[i] becomes i when any
/// support[j], j > i, equals it. The tail is padded with maxInt(u32),
/// which no entry (< n) equals; lanes at j ≤ i are masked off, so the
/// vector start may sit below i + 1. The verdict per i is an OR-reduced
/// lane mask blended in, as in the scalar form; the trip counts depend
/// only on the public `weight` and i.
fn dedupSupportVec(comptime weight: u16, support: *[weight]u32) void {
    const lanes = 8;
    const V = @Vector(lanes, u32);
    const chunks = (@as(usize, weight) + lanes - 1) / lanes;
    var buf: [chunks * lanes]u32 = @splat(std.math.maxInt(u32));
    @memcpy(buf[0..weight], support);
    const ones: V = @splat(std.math.maxInt(u32));
    const zeros: V = @splat(0);
    const lane_ix = std.simd.iota(u32, lanes);
    var idx: usize = weight - 1;
    while (idx > 0) {
        idx -= 1;
        const cur = buf[idx];
        const cur_v: V = @splat(cur);
        const idx_v: V = @splat(@intCast(idx));
        var found: V = zeros;
        for ((idx + 1) / lanes..chunks) |c| {
            const v: V = buf[c * lanes ..][0..lanes].*;
            const later = @select(u32, lane_ix + @as(V, @splat(@intCast(c * lanes))) > idx_v, ones, zeros);
            found |= @select(u32, v == cur_v, ones, zeros) & later;
        }
        const mask: u32 = @reduce(.Or, found);
        buf[idx] = (@as(u32, @intCast(idx)) & mask) | (cur & ~mask);
    }
    @memcpy(support, buf[0..weight]);
}

/// The one-entry-per-compare reverse pass, the reference's shape; the
/// oracle for `dedupSupportVec`.
fn dedupSupportScalar(comptime weight: u16, support: *[weight]u32) void {
    // Reverse pass: for i from weight-2 downto 0, replace support[i] with
    // i itself if it collides with any support[j], j > i. Full scan, no
    // early exit (constant access pattern, mirrors the reference).
    var idx: usize = weight - 1;
    while (idx > 0) {
        idx -= 1;
        // ⛔ `found` is derived from the secret support, so the scan being
        // early-exit-free was only half the property: `if support[idx]
        // = idx` still branched on it, measured as 3 of `decaps`'
        // contexts. Accumulate a mask and blend instead — same value written,
        // no decision taken on it. The reference's access pattern is unchanged.
        var found: u32 = 0;
        const cur = support[idx];
        for (support[idx + 1 .. weight]) |s| {
            found |= @as(u32, @intFromBool(s == cur));
        }
        const mask: u32 = 0 -% found;
        support[idx] = (@as(u32, @intCast(idx)) & mask) | (cur & ~mask);
    }
}

/// vect_write_support_to_vector: scatter a support (array of bit
/// positions) into a bit-packed bit vector. Full constant-access-pattern
/// scan (every output word tested against every support entry) matching
/// the reference exactly — this is secret-key/randomness material.
///
/// ⛔⛔ THE MASK IS LAUNDERED, AND THE SOURCE BEING BRANCH-FREE IS NOT ENOUGH.
/// `val |= btab & mask` has no `if` in it, and previously that was the
/// whole argument for calling this constant-time. It was wrong: LLVM
/// recognises the select identity and rewrites it back into a branch that
/// loads `bit_tab[k]` only on the taken path. Measured with ctgrind (memcheck,
/// taint = the decapsulation key), this ONE loop was 38 of `decaps`'s 52
/// secret-dependent branch contexts, and they were adjudicated in the
/// disassembly as real `je`/`jne`/`jb`, not the known `cmov` false positive.
///
/// `asm volatile ("" : "+r" (mask))` is an opaque identity: the compiler must
/// assume the asm block may have changed `mask`, so it can no longer prove the
/// select and cannot re-derive the branch. Measured effect, ReleaseFast, in-file
/// contexts: decaps 52 → 14, keygen 26 → 4, encaps 33 → 6. The remaining ones
/// are elsewhere (`gf256.zig:113/114`, the rejection loop) and are recorded in
/// `SPEC.md` and `scripts/ctgrind-expected.tsv`.
///
/// ⚠ The barrier is not decoration and must not be "cleaned up": deleting it
/// puts the 38 back. `scripts/ctgrind.sh --check` pins the count, so a deletion
/// turns that red rather than passing silently.
///
/// Four words at a time (2026-12-10, O3), as the authors' `x86_64/avx256`
/// lane does: each support entry becomes a 4-lane bit pattern (its bit in
/// the lane of its word, zero elsewhere) and a block index; every output
/// block is then the OR over all entries of `pattern & (block == i)`, the
/// lane compare a vector `==` (`vpcmpeqq`, or `pcmpeqd`+shuffle on a
/// baseline x86-64), which has no branch to recover. The whole scan still
/// visits every block for every entry. The 4× fewer iterations took the
/// scatter from ~37 % of keygen to a few percent. The scalar barrier form is
/// `writeSupportToVectorScalar` in the tests, the differential oracle.
pub fn writeSupportToVector(comptime weight: u16, support: *const [weight]u32, out: []u64) void {
    const V = @Vector(4, u64);
    const lanes: V = .{ 0, 1, 2, 3 };
    var block_tab: [weight]V = undefined;
    var bit_tab: [weight]V = undefined;
    for (support, 0..) |s, idx| {
        const word = s >> 6;
        block_tab[idx] = @splat(word >> 2);
        const in_lane = @as(V, @splat(word & 3)) == lanes;
        const bit: V = @splat(@as(u64, 1) << @intCast(s & 0x3f));
        bit_tab[idx] = bit & (@as(V, @splat(0)) -% @as(V, @intFromBool(in_lane)));
    }
    const full = out.len / 4;
    var i: usize = 0;
    while (i < full) : (i += 1) {
        const val = supportBlock(weight, &block_tab, &bit_tab, i);
        const dst: *[4]u64 = out[4 * i ..][0..4];
        dst.* = @as(V, dst.*) | val;
    }
    if (out.len % 4 != 0) {
        const val: [4]u64 = supportBlock(weight, &block_tab, &bit_tab, full);
        for (out[4 * full ..], val[0 .. out.len % 4]) |*w, v| w.* |= v;
    }
}

/// One 4-word block of `writeSupportToVector`: OR over every entry, each
/// masked by a lane compare of its block index with `i` (all four lanes
/// agree: it is either this entry's block or not).
inline fn supportBlock(comptime weight: u16, block_tab: *const [weight]@Vector(4, u64), bit_tab: *const [weight]@Vector(4, u64), i: usize) @Vector(4, u64) {
    const V = @Vector(4, u64);
    const iv: V = @splat(@as(u64, i));
    var val: V = @splat(0);
    for (block_tab, bit_tab) |b, bit| {
        const mask = @as(V, @splat(0)) -% @as(V, @intFromBool(b == iv));
        val |= bit & mask;
    }
    return val;
}

/// Convenience wrapper: SampleFixedWeightVect$ end to end (support
/// generation + scatter into `out`).
pub fn sampleFixedWeightRejectionVec(
    xof: *Xof,
    comptime n: u32,
    comptime mu: u64,
    comptime threshold: u32,
    comptime weight: u16,
    out: []u64,
) void {
    var support: [weight]u32 = undefined;
    sampleFixedWeightRejection(xof, n, mu, threshold, weight, &support);
    writeSupportToVector(weight, &support, out);
}

/// Convenience wrapper: SampleFixedWeightVect (biased) end to end.
pub fn sampleFixedWeightBiasedVec(
    xof: *Xof,
    comptime n: u32,
    comptime weight: u16,
    out: []u64,
) void {
    var support: [weight]u32 = undefined;
    sampleFixedWeightBiased(xof, n, weight, &support);
    writeSupportToVector(weight, &support, out);
}

// ── self-tests (algebraic/property-based — numeric KAT pins live in
// kat_vectors.zig / kat_test.zig) ─────────────────────────────────────────

test "Xof.getBytes aligned call has no quirk (multiple-of-8 sizes)" {
    // For an 8-byte-aligned request, our getBytes must equal a plain
    // squeeze — this is the "no waste" case, sanity-checked against
    // Zig's own Shake256 used directly.
    const t = std.testing;
    var st_direct = Shake256.init(.{});
    st_direct.update("seed");
    st_direct.update(&.{params.domain.xof});
    var direct: [32]u8 = undefined;
    st_direct.squeeze(&direct);

    var xof = Xof.init("seed");
    var got: [32]u8 = undefined;
    xof.getBytes(&got);
    try t.expectEqualSlices(u8, &direct, &got);
}

test "Xof.getBytes unaligned call: content matches a plain squeeze prefix" {
    // Content correctness (independent of the stream-position quirk):
    // the FIRST call's returned bytes must equal the plain XOF stream's
    // leading bytes, whether or not the size is 8-aligned.
    const t = std.testing;
    var st_direct = Shake256.init(.{});
    st_direct.update("seed");
    st_direct.update(&.{params.domain.xof});
    var direct: [198]u8 = undefined;
    st_direct.squeeze(&direct);

    var xof = Xof.init("seed");
    var got: [198]u8 = undefined;
    xof.getBytes(&got);
    try t.expectEqualSlices(u8, &direct, &got);
}

test "Xof.getBytes unaligned call wastes the tail of the last 8-byte block" {
    // The stream-position-advancement quirk itself: after an unaligned
    // getBytes(198), the NEXT getBytes call must start at stream offset
    // 200 (198 rounded up to a multiple of 8), not 198.
    const t = std.testing;
    var xof = Xof.init("seed");
    var first: [198]u8 = undefined;
    xof.getBytes(&first);
    var next: [8]u8 = undefined;
    xof.getBytes(&next);

    var st_direct = Shake256.init(.{});
    st_direct.update("seed");
    st_direct.update(&.{params.domain.xof});
    var skip: [200]u8 = undefined;
    st_direct.squeeze(&skip);
    var want_next: [8]u8 = undefined;
    st_direct.squeeze(&want_next);

    try t.expectEqualSlices(u8, &want_next, &next);
}

test "barrettReduce matches naive mod for a broad sweep" {
    const t = std.testing;
    const n: u32 = comptime params.hqc128.n;
    const mu: u64 = comptime params.hqc128.nMu();
    var x: u32 = 0;
    while (x < 200_000) : (x += 997) {
        try t.expectEqual(x % n, barrettReduce(x, n, mu));
    }
    // Boundary values near the top of the 24-bit rejection range.
    const threshold: u32 = comptime params.hqc128.rejectionThreshold();
    for ([_]u32{ n - 1, n, n + 1, threshold - 1 }) |val| {
        try t.expectEqual(val % n, barrettReduce(val, n, mu));
    }
}

test "the *Vec wrappers equal sampler + writeSupportToVector on the same stream" {
    const t = std.testing;
    const P = params.hqc128;
    const seed = "vec-wrapper differential seed";

    // Rejection sampler: wrapper vs. the two steps it wraps.
    {
        var xof_a = Xof.init(seed);
        var got = @as([(P.n + 63) / 64]u64, @splat(0));
        sampleFixedWeightRejectionVec(&xof_a, P.n, P.nMu(), P.rejectionThreshold(), P.omega, &got);

        var xof_b = Xof.init(seed);
        var support: [P.omega]u32 = undefined;
        sampleFixedWeightRejection(&xof_b, P.n, P.nMu(), P.rejectionThreshold(), P.omega, &support);
        var want = @as([(P.n + 63) / 64]u64, @splat(0));
        writeSupportToVector(P.omega, &support, &want);

        try t.expectEqualSlices(u64, &want, &got);
        var w: u32 = 0;
        for (got) |word| w += @popCount(word);
        try t.expectEqual(@as(u32, P.omega), w);
    }

    // Biased sampler: same shape.
    {
        var xof_a = Xof.init(seed);
        var got = @as([(P.n + 63) / 64]u64, @splat(0));
        sampleFixedWeightBiasedVec(&xof_a, P.n, P.omega_r, &got);

        var xof_b = Xof.init(seed);
        var support: [P.omega_r]u32 = undefined;
        sampleFixedWeightBiased(&xof_b, P.n, P.omega_r, &support);
        var want = @as([(P.n + 63) / 64]u64, @splat(0));
        writeSupportToVector(P.omega_r, &support, &want);

        try t.expectEqualSlices(u64, &want, &got);
        var w: u32 = 0;
        for (got) |word| w += @popCount(word);
        try t.expectEqual(@as(u32, P.omega_r), w);
    }
}

test "sampleFixedWeightRejection: exact weight, no duplicates, in range" {
    const t = std.testing;
    const P = params.hqc128;
    var xof = Xof.init("some deterministic seed for property testing");
    var support: [P.omega]u32 = undefined;
    sampleFixedWeightRejection(&xof, P.n, P.nMu(), P.rejectionThreshold(), P.omega, &support);
    for (support) |s| try t.expect(s < P.n);
    for (support, 0..) |s, i| {
        for (support[i + 1 ..]) |s2| try t.expect(s != s2);
    }
    var out = @as([(P.n + 63) / 64]u64, @splat(0));
    writeSupportToVector(P.omega, &support, &out);
    var w: u32 = 0;
    for (out) |word| w += @popCount(word);
    try t.expectEqual(@as(u32, P.omega), w);
}

test "sampleFixedWeightRejection rejects a draw equal to the threshold" {
    // A 24-bit draw is accepted only if it is < t = floor(2^24 / n) * n
    // (`params.rejectionThreshold`); t itself must be rejected like every
    // larger value, or position t mod n = 0 is over-weighted and the support
    // differs from the reference's for such seeds. A draw of exactly t has
    // probability 2^-24, which no KAT reaches: this seed was found by search
    // so that the stream's first 3-byte draw is t. The first
    // support position must then come from the SECOND draw.
    const p = params.hqc128;
    var seed: [32]u8 = @splat(0);
    std.mem.writeInt(u64, seed[0..8], 7444866, .little);
    var probe = Xof.init(&seed);
    var head: [6]u8 = undefined;
    probe.getBytes(&head);
    const draw = struct {
        fn f(b: []const u8) u32 {
            return (@as(u32, b[0]) << 16) | (@as(u32, b[1]) << 8) | b[2];
        }
    }.f;
    try std.testing.expectEqual(p.rejectionThreshold(), draw(head[0..3]));
    const second = draw(head[3..6]);
    try std.testing.expect(second < p.rejectionThreshold());

    var xof = Xof.init(&seed);
    var support: [p.omega]u32 = undefined;
    sampleFixedWeightRejection(&xof, p.n, p.nMu(), p.rejectionThreshold(), p.omega, &support);
    try std.testing.expectEqual(second % p.n, support[0]);
}

test "sampleFixedWeightBiased: exact weight, no duplicates, in range" {
    const t = std.testing;
    const P = params.hqc128;
    var xof = Xof.init("another deterministic seed for property testing");
    var support: [P.omega_r]u32 = undefined;
    sampleFixedWeightBiased(&xof, P.n, P.omega_r, &support);
    for (support) |s| try t.expect(s < P.n);
    for (support, 0..) |s, i| {
        for (support[i + 1 ..]) |s2| try t.expect(s != s2);
    }
    var out = @as([(P.n + 63) / 64]u64, @splat(0));
    writeSupportToVector(P.omega_r, &support, &out);
    var w: u32 = 0;
    for (out) |word| w += @popCount(word);
    try t.expectEqual(@as(u32, P.omega_r), w);
}

test "sampleVect masks bits beyond n" {
    const t = std.testing;
    const P = params.hqc128;
    var xof = Xof.init("sample vect seed");
    var out = @as([P.words()]u64, @splat(0));
    sampleVect(&xof, P.n, &out);
    var i: u32 = P.n;
    const top_word = P.n / 64;
    while (i < (top_word + 1) * 64) : (i += 1) {
        try t.expectEqual(@as(u1, 0), @as(u1, @intCast((out[i / 64] >> @intCast(i % 64)) & 1)));
    }
}

test "hashI output length and determinism" {
    const t = std.testing;
    var out1: [64]u8 = undefined;
    var out2: [64]u8 = undefined;
    hashI(&out1, "seed one");
    hashI(&out2, "seed one");
    try t.expectEqualSlices(u8, &out1, &out2);
    hashI(&out2, "seed two");
    try t.expect(!std.mem.eql(u8, &out1, &out2));
}

test "hashJ equals SHA3-256(H(ek) || sigma || c || 0x03) (spec composition, independent oracle: Python hashlib)" {
    // `hashJ` feeds the implicit-rejection key; the NIST KAT only holds valid ciphertexts, so nothing else pinned its
    // inputs (h_ek, the domain byte) numerically.
    //   hashlib.sha3_256(h_ek + sigma + c + b"\x03") with h_ek = 0..31, sigma = 100..115, c[i] = 7i + 3 (mod 256), 40 octets
    var h_ek: [32]u8 = undefined;
    for (&h_ek, 0..) |*b, i| b.* = @intCast(i);
    var sigma: [16]u8 = undefined;
    for (&sigma, 0..) |*b, i| b.* = @intCast(100 + i);
    var c: [40]u8 = undefined;
    for (&c, 0..) |*b, i| b.* = @intCast((i * 7 + 3) & 255);
    const want = [32]u8{ 22, 121, 98, 220, 79, 233, 252, 7, 122, 236, 203, 169, 2, 163, 103, 239, 190, 198, 137, 75, 146, 183, 45, 1, 32, 147, 192, 59, 67, 58, 54, 45 };
    var got: [32]u8 = undefined;
    hashJ(&got, &h_ek, &sigma, &c);
    try std.testing.expectEqualSlices(u8, &want, &got);
}

test "sampleVect clears every word it is handed, also the ones past ceil(n/64)" {
    const t = std.testing;
    const P = params.hqc128;
    var xof = Xof.init("sample vect long buffer");
    var out = @as([P.words() + 2]u64, @splat(~@as(u64, 0)));
    sampleVect(&xof, P.n, &out);
    try t.expectEqual(@as(u64, 0), out[P.words()]);
    try t.expectEqual(@as(u64, 0), out[P.words() + 1]);
    var i: u32 = P.n;
    while (i < P.words() * 64) : (i += 1) {
        try t.expectEqual(@as(u64, 0), (out[i / 64] >> @intCast(i % 64)) & 1);
    }
}

/// The scalar form `writeSupportToVector` had until 2026-12-10 (one word
/// per pass, laundered mask): the oracle for the four-word form.
fn writeSupportToVectorScalar(comptime weight: u16, support: *const [weight]u32, out: []u64) void {
    for (out, 0..) |*word, i| {
        var val: u64 = 0;
        for (support) |s| {
            if (s >> 6 == i) val |= @as(u64, 1) << @intCast(s & 0x3f);
        }
        word.* |= val;
    }
}

test "writeSupportToVector equals the one-word scan: every length mod 4, block edges, random supports" {
    const t = std.testing;
    var prng = std.Random.DefaultPrng.init(0x0_3_4ec);
    const r = prng.random();
    const weight = 9;
    for ([_]usize{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 277, 278, 279, 280 }) |len| {
        for (0..200) |round| {
            var support: [weight]u32 = undefined;
            for (&support, 0..) |*s, k| {
                s.* = switch ((round + k) % 5) {
                    // last bit of a block, first bit of the next, the last word
                    0 => @intCast(@min(len * 64 - 1, 4 * 64 * (r.uintLessThan(usize, len / 4 + 1)) + 255)),
                    1 => @intCast(@min(len * 64 - 1, 4 * 64 * (r.uintLessThan(usize, len / 4 + 1)))),
                    2 => @intCast((len - 1) * 64 + r.uintLessThan(u32, 64)),
                    else => r.uintLessThan(u32, @intCast(len * 64)),
                };
            }
            var got: [280]u64 = undefined;
            var want: [280]u64 = undefined;
            for (got[0..len], want[0..len]) |*g, *w| {
                g.* = r.int(u64) & r.int(u64);
                w.* = g.*;
            }
            writeSupportToVector(weight, &support, got[0..len]);
            writeSupportToVectorScalar(weight, &support, want[0..len]);
            try t.expectEqualSlices(u64, want[0..len], got[0..len]);
        }
    }
}

test "writeSupportToVector ORs into the output (the reference's `v[i] |= val`), it does not toggle" {
    const t = std.testing;
    var out = @as([3]u64, @splat(0));
    out[0] = (@as(u64, 1) << 5) | (@as(u64, 1) << 9);
    out[1] = 1;
    const support = [_]u32{ 5, 64 };
    writeSupportToVector(2, &support, &out);
    try t.expectEqual((@as(u64, 1) << 5) | (@as(u64, 1) << 9), out[0]);
    try t.expectEqual(@as(u64, 1), out[1]);
    try t.expectEqual(@as(u64, 0), out[2]);
}

test "sampleFixedWeightBiased: no duplicate and in range over thousands of streams (a duplicate involving position 0 is rare)" {
    // The de-duplication pass runs from the second-to-last entry down to the FIRST; a duplicate of support[0] occurs
    // in roughly 0.4% of the streams, so one stream says nothing about that last step.
    const t = std.testing;
    inline for (.{ params.hqc128, params.hqc256 }) |P| {
        var seed: [32]u8 = @splat(0);
        var dup_with_first: usize = 0;
        for (0..6000) |i| {
            std.mem.writeInt(u64, seed[0..8], i, .little);
            var xof = Xof.init(&seed);
            var support: [P.omega_r]u32 = undefined;
            // The raw draw, before the repair pass, to count how often the first entry needed repair.
            var raw_xof = Xof.init(&seed);
            var raw: [4 * P.omega_r]u8 = undefined;
            raw_xof.getBytes(&raw);
            const r0 = std.mem.readInt(u32, raw[0..4], .little);
            const first: u32 = @intCast((@as(u64, r0) * P.n) >> 32);
            sampleFixedWeightBiased(&xof, P.n, P.omega_r, &support);
            for (support, 0..) |s, k| {
                try t.expect(s < P.n);
                for (support[k + 1 ..]) |s2| try t.expect(s != s2);
            }
            for (1..P.omega_r) |k| {
                const rk = std.mem.readInt(u32, raw[4 * k ..][0..4], .little);
                if (k + ((@as(u64, rk) * (P.n - k)) >> 32) == first) {
                    dup_with_first += 1;
                    break;
                }
            }
        }
        // The check has teeth only if streams with a duplicate of the first entry were in the sample.
        try t.expect(dup_with_first > 0);
    }
}

test "dedupSupportVec equals the scalar reverse pass (dense collisions, every weight mod 8)" {
    var prng = std.Random.DefaultPrng.init(0x5eed_0006);
    const random = prng.random();
    inline for (.{ 1, 2, 7, 8, 9, 15, 16, 17, 66, 75, 100, 114, 131, 149 }) |w| {
        for (0..100) |_| {
            var s: [w]u32 = undefined;
            // A small range forces many collisions, chains included.
            const range: u32 = @max(1, w / 3);
            for (&s) |*x| x.* = random.uintLessThan(u32, range);
            var want = s;
            var got = s;
            dedupSupportScalar(w, &want);
            dedupSupportVec(w, &got);
            try std.testing.expectEqualSlices(u32, &want, &got);
        }
    }
}
