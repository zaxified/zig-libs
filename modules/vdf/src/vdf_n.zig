// SPDX-License-Identifier: MIT

//! vdf_n — the width-generic half of `vdf.zig`: `Vdf(bits)` carries `eval`, `Proof`,
//! `prove` and `verify` for a `bits`-bit modulus `N`. The width-independent pieces
//! (`hashToPrime`, `pow2Mod`, the 256-bit challenge-prime types) stay in `vdf.zig`.
//! `vdf.zig` re-exports the 2048-bit instance under the old names.

const std = @import("std");
const base = @import("vdf.zig");
const group_n = @import("group_n.zig");

pub fn Vdf(comptime bits: u16) type {
    return struct {
        const g = group_n.Group(bits);
        /// The group layer this instance computes in.
        pub const Group = g;

        /// `y = x^(2^T) mod N`, computed as `T` SEQUENTIAL modular squarings —
        /// `y := x; repeat T times: y := y*y mod N`. This loop, with no shortcut,
        /// IS the VDF's delay: each squaring depends on the previous one's output,
        /// so — absent knowledge of `N`'s factorization (see `root.zig`) — there
        /// is no way to compute `y` in fewer than (approximately) `T` sequential
        /// steps, even with unbounded PARALLEL hardware. Wall-clock proportional
        /// to `T`; entirely mechanical (no cryptographic design judgment beyond
        /// "call `g.square` in a loop"), unlike `prove`/`verify` below.
        ///
        /// The result is the class of `x^(2^T)` in Z_N*/{±1}, returned as its
        /// representative `min(y, N-y)` (`g.canonicalize`) — the form `verify`
        /// requires of `y`, and the reason a VDF output is ONE value: in Z_N*
        /// itself a proof for `y` proves `N-y` just as well (see `g.zig`).
        ///
        /// `x` must be an element for this `m`: built with `Fe.fromBytes(m, …)` (or
        /// returned by this module) and not in Montgomery form. An `Fe` does not name
        /// its modulus, so a value from a larger one, or one left in Montgomery form,
        /// is not refused with an error: it reaches an `unreachable` (a panic in
        /// Debug and ReleaseSafe, undefined behaviour in ReleaseFast). `prove` and
        /// `verify` take bytes and check them.
        pub fn eval(m: g.Modulus, x: g.Fe, t: u64) g.Fe {
            // Montgomery-resident: convert `x` into the Montgomery domain ONCE, perform
            // the `T` sequential squarings there (each a single `montint` Montgomery
            // squaring — the fast, non-constant-time path, correct because every value
            // is public: see `g.zig`'s montint-backend note), then convert out
            // ONCE. Staying resident across the loop is the whole speed win — the two
            // domain conversions are amortized over all `T` ticks. `T = 0` is the
            // identity (0 squarings; the in/out round trip returns `x`).
            const mod = g.montModulus(m);
            var y = g.toMont(&mod, x);
            var i: u64 = 0;
            while (i < t) : (i += 1) y = g.montSquare(&mod, y);
            return g.canonicalize(m, g.fromMont(m, &mod, y));
        }

        // ── Proof — struct + byte codec (REAL) ──────────────────────────────────────

        /// A Wesolowski proof: a single Z_N* element `π`. `l` is NOT carried in
        /// the wire encoding — both prover and verifier recompute it
        /// deterministically via `hashToPrime` from the public `(N, x, y, T)`
        /// binding (standard non-interactive Wesolowski via Fiat-Shamir; see
        /// `root.zig`).
        pub const Proof = struct {
            pi: [g.modulus_bytes]u8,

            pub const CodecError = error{WrongLength};

            /// Canonical big-endian encoding, exactly `g.modulus_bytes` long.
            pub fn toBytes(self: Proof, out: []u8) CodecError!void {
                if (out.len != g.modulus_bytes) return error.WrongLength;
                @memcpy(out, &self.pi);
            }

            pub fn fromBytes(bytes: []const u8) CodecError!Proof {
                if (bytes.len != g.modulus_bytes) return error.WrongLength;
                var pi: [g.modulus_bytes]u8 = undefined;
                @memcpy(&pi, bytes);
                return .{ .pi = pi };
            }
        };

        // ── prove / verify — THE FABLE CORE ─────────────────────────────────────────

        pub const ProveError = error{InvalidElement};

        /// **FABLE CORE — irreducible.** Wesolowski's prover: given the
        /// group modulus `N`, input `x`, claimed output `y = x^(2^T) mod N`
        /// (already computed by `eval`), and the delay parameter `T`, produce a
        /// proof `π` that lets `verify` check `y` in time independent of `T`.
        ///
        /// **The relation to compute:**
        ///   1. `l_bytes = base.hashToPrime(N_bytes, x_bytes, y_bytes, T)` — the same
        ///      Fiat-Shamir challenge prime `verify` will independently
        ///      recompute; `l = base.PrimeModulus.fromBytes(l_bytes, .big)`.
        ///   2. `π = x^floor(2^T / l) mod N`.
        ///
        /// **Two ways to compute step 2 — this module ships the SECOND, not the
        /// first:**
        ///
        /// - **Naive** (NOT the shipped algorithm): materialize `2^T` as a
        ///   `std.math.big.int.Managed` (a `T`-bit integer — for `T` in the
        ///   millions, a multi-kilobyte-to-megabyte allocation), `divFloor` by `l`
        ///   to get `q = floor(2^T / l)` (still ~`T` bits), then
        ///   `Modulus.powWithEncodedExponent(x, q_bytes, .big)`. Correct, but
        ///   doubles the memory footprint of the whole delay and makes the prover
        ///   own a big-int dependency nothing else in this module needs.
        /// - **Efficient / streaming** (what ships, in `streamingQuotientPow`):
        ///   never materialize `q`.
        ///   Walk the SAME `T` squarings `eval` already performed, maintaining two
        ///   small running values instead of one huge exponent:
        ///     - `r` — the running remainder of "`2^i` divided by `l`", tracked as
        ///       a value mod `l` (fits in a `PrimeFe`/`u64`-ish register, never
        ///       grows): start `r = 1`; each of the `T` steps, `r := 2*r`, and if
        ///       `r >= l` then `r -= l` AND this step's "quotient bit" is `1`
        ///       (`r < l`: quotient bit `0`). This is long division of `2^T` by
        ///       `l`, performed one bit of the exponent at a time, in lock-step
        ///       with `eval`'s squaring loop — NOT `T` iterations of a
        ///       `g.Modulus`-sized operation, only a `prime_bits`-sized
        ///       doubling + compare per step.
        ///     - `π` — the accumulated proof element mod `N`: start `π = 1`; each
        ///       step, `π := π^2 mod N`, and if this step's quotient bit is `1`,
        ///       `π := π * x mod N`. This is Horner's-rule evaluation of `x^q mod
        ///       N` from `q`'s bits AS THEY ARE PRODUCED by the `r` recurrence
        ///       above — `q` itself is never held anywhere as a single big
        ///       integer, only one bit of it exists at a time.
        ///   Net cost: one `prime_bits`-sized doubling/compare (cheap) plus one
        ///   `g.Modulus`-sized squaring, and conditionally one
        ///   `g.Modulus`-sized multiply, per step — i.e. AT MOST ~2x the work
        ///   `eval` already did, with zero big-int allocation. Standard technique
        ///   from Wesolowski's paper §3 / Boneh-Bünz-Fisch's VDF survey §2.4
        ///   ("Simple Verifiable Delay Functions") — not novel to this module; see
        ///   `SPEC.md`'s "References" section.
        ///
        /// `x_bytes`/`y_bytes` are validated via `g.elementFromBytes`
        /// before any arithmetic touches them — never skipped just because the
        /// values usually come from this module's own `eval` (an out-of-range or
        /// zero element yields `error.InvalidElement`, not garbage). Two more
        /// shapes are `InvalidElement` for the quotient group's sake: an `x` in
        /// the identity class `{1, N-1}` (a degenerate input `verify` refuses —
        /// see `g.isIdentityClass`), and a `y` that is not the canonical
        /// representative of its class (`eval` never produces one; a proof over
        /// it would be for a `y` `verify` will not accept). The returned `π` is
        /// canonical too.
        pub fn prove(m: g.Modulus, x_bytes: []const u8, y_bytes: []const u8, t: u64) ProveError!Proof {
            // Validate both untrusted elements before any arithmetic touches them
            // (contract: never skipped just because they usually come from `eval`).
            const x = g.elementFromBytes(m, x_bytes) catch return error.InvalidElement;
            const y = g.elementFromBytes(m, y_bytes) catch return error.InvalidElement;
            if (g.isIdentityClass(m, x)) return error.InvalidElement;
            if (!g.isCanonical(m, y)) return error.InvalidElement;

            // Fiat-Shamir binding over the fixed-width canonical encodings — the
            // decoded elements are re-serialized through `g.toBytes` (rather
            // than hashing the caller's slices as-is) so `prove` and `verify`
            // always feed `hashToPrime` byte-identical `(N, x, y, T)` regardless
            // of how the caller happened to encode its input slices. See
            // `deriveCandidate`'s doc comment / `root.zig`'s "binding must be
            // unambiguous" note.
            var n_canon: [g.modulus_bytes]u8 = undefined;
            m.toBytes(&n_canon, .big) catch unreachable; // buffer is exactly modulus_bytes
            var x_canon: [g.modulus_bytes]u8 = undefined;
            g.toBytes(x, &x_canon) catch unreachable;
            var y_canon: [g.modulus_bytes]u8 = undefined;
            g.toBytes(y, &y_canon) catch unreachable;

            const l_bytes = base.hashToPrime(&n_canon, &x_canon, &y_canon, t);

            // pi = x^floor(2^t / l) mod N, via the streaming quotient — the huge
            // exponent `floor(2^t / l)` is never materialized (see the helper) —
            // then reduced to its class representative: `verify` compares in the
            // quotient, so `π` and `N-π` prove the same thing, and the wire form
            // carries the one of them a verifier will admit.
            const pi = g.canonicalize(m, streamingQuotientPow(m, x, &l_bytes, t));
            var proof: Proof = .{ .pi = undefined };
            g.toBytes(pi, &proof.pi) catch unreachable; // buffer is exactly modulus_bytes
            return proof;
        }

        /// Unsigned integer type holding the streaming long-division remainder
        /// (`< l < 2^base.prime_bits`), plus a one-bit-wider type for its doubling.
        const RemUint = @Int(.unsigned, base.prime_bits);
        const RemUintWide = @Int(.unsigned, base.prime_bits + 1);

        /// `x^floor(2^t / l) mod N` WITHOUT ever materializing the ~`t`-bit
        /// quotient `q = floor(2^t / l)`: schoolbook long division of `2^t` by
        /// `l`, one dividend bit per step, fused with Horner's-rule
        /// exponentiation by `q`'s bits AS THEY ARE PRODUCED (the exact algorithm
        /// `prove`'s doc comment specifies; Wesolowski §3 / Boneh-Bünz-Fisch
        /// §2.4's proof-computation trick).
        ///
        /// Derivation of the loop's initial state: `2^t`'s binary expansion is a
        /// leading 1 followed by `t` zeros. Long division consumes dividend bits
        /// most-significant first — `rem := 2*rem + bit`, quotient bit `b = 1`
        /// iff `rem >= l` (then `rem -= l`). Consuming the leading 1 gives
        /// `rem = 1` and quotient-so-far `0` (`1 < l` always: `hashToPrime`
        /// forces `l`'s top bit, so `l >= 2^(base.prime_bits-1)`), which is exactly
        /// `r_acc = 1`, `pi = 1` below; the remaining `t` dividend bits are all
        /// zero, one per loop step. Each step therefore doubles `r_acc`, emits
        /// `b = (2*r_acc >= l)`, reduces, and advances the Horner accumulator
        /// `pi := pi^2 * x^b mod N`. After `t` steps `pi = x^q` and `r_acc =
        /// 2^t mod l` (the latter is discarded — `verify` recomputes it via
        /// `pow2Mod`).
        ///
        /// The doubling runs in plain `prime_bits+1`-bit machine arithmetic
        /// (`r_acc < l`, so `2*r_acc` needs exactly one extra bit). Every value
        /// here is public — `l` derives from the public `(N, x, y, T)` binding —
        /// so the data-dependent branch is not a side-channel concern (see
        /// `root.zig`'s "not constant-time" caveat).
        ///
        /// `l_bytes` holds a number of at least 2 (`prove` passes a 256-bit prime):
        /// with 0 the remainder is never reduced and overflows.
        pub fn streamingQuotientPow(m: g.Modulus, x: g.Fe, l_bytes: *const [base.prime_bytes]u8, t: u64) g.Fe {
            const l = std.mem.readInt(RemUint, l_bytes, .big);
            // The `g.Modulus`-sized squaring/multiply move onto montint's fast
            // Montgomery arithmetic (public data — no CT tax; see `g.zig`); the
            // streaming long-division of `2^t` by `l` (`r_acc` recurrence + quotient
            // bit) is unchanged. `pi` stays Montgomery-resident across the `t` steps —
            // `x` is converted in once, the accumulator seeds at Montgomery `1`.
            const mod = g.montModulus(m);
            const x_mont = g.toMont(&mod, x);
            var r_acc: RemUint = 1;
            var pi = g.montOne(&mod);
            var i: u64 = 0;
            while (i < t) : (i += 1) {
                const doubled = @as(RemUintWide, r_acc) << 1;
                pi = g.montSquare(&mod, pi);
                if (doubled >= l) {
                    r_acc = @intCast(doubled - l); // quotient bit 1
                    pi = g.montMulResident(&mod, pi, x_mont);
                } else {
                    r_acc = @intCast(doubled); // quotient bit 0
                }
            }
            return g.fromMont(m, &mod, pi);
        }

        pub const VerifyError = error{InvalidElement};

        /// **FABLE CORE — irreducible.** Wesolowski's verifier: given
        /// `N`, `x`, the claimed `y`, a proof `π`, and `T`, check `y = x^(2^T) mod
        /// N` in time independent of `T` — this IS the "succinct" half of the VDF,
        /// the entire reason a proof exists instead of just re-running `eval`.
        ///
        /// **The check, in order:**
        ///   1. Decode + validate `x_bytes`, `y_bytes`, and `proof.pi` via
        ///      `g.elementFromBytes` — an out-of-range value (`0`, `N`,
        ///      `>= N`, or too many bytes) must make this function return `false`
        ///      (or a documented error), NEVER panic or invoke UB. Every one of
        ///      these three values arrives from an untrusted prover.
        ///   2. `l_bytes = base.hashToPrime(N_bytes, x_bytes, y_bytes, T)` — recompute
        ///      the SAME challenge prime an honest prover derived in `prove` step
        ///      1. Both sides derive `l` from the caller-visible `(N, x, y, T)`
        ///      only; nothing from the prover beyond `π` itself is trusted here
        ///      (Fiat-Shamir — see `root.zig`).
        ///   3. `r = base.pow2Mod(base.PrimeModulus.fromBytes(l_bytes, .big), t)` — already
        ///      implemented and real, see `pow2Mod` above.
        ///   4. Accept iff `π^l * x^r == y` **in Z_N*/{±1}** — i.e.
        ///      `canonicalize(π^l * x^r mod N) == y`, with `y` and `π` required to
        ///      be canonical representatives (step 1) and `x` not the identity
        ///      class.
        ///
        /// **Why step 4 holds when `π` is honest:** writing `2^T = q*l + r` (the
        /// division `prove` performed; `q = floor(2^T/l)`, and `r = 2^T mod l` —
        /// the SAME `r` step 3 computes independently, without needing `q`):
        /// `π^l * x^r = (x^q)^l * x^r = x^(q*l + r) = x^(2^T) = y`. Completeness
        /// is therefore a one-line algebraic identity — up to sign, which is what
        /// the quotient absorbs: `prove` ships `min(π, N-π)`, and `(N-π)^l = -π^l`
        /// for odd `l`, so the raw product is `±y` and its class is `y`'s.
        ///
        /// **Soundness — the module's actual crux, not boilerplate:** a CHEATING
        /// prover must NOT be able to produce a `π' != x^q` (or claim a wrong
        /// `y'`) that still satisfies step 4. This rests on two things: (a) `l`
        /// being an UNPREDICTABLE-TO-THE-PROVER prime chosen ONLY AFTER `y` is
        /// fixed — exactly what the Fiat-Shamir `hashToPrime` binding buys, and
        /// exactly why `hashToPrime` must hash `y` (the prover's claim) and not
        /// just `(N, x, T)` (fixable in advance); (b) the group having no known
        /// element of low order — the "low order assumption" of Boneh-Bünz-Fisch
        /// §2.3, which needs BOTH the order of `N` to be hidden (see `root.zig`'s
        /// trusted-setup caveat; the reduction breaks down entirely for a
        /// caller-supplied `N` whose factorization anyone knows) AND the one
        /// low-order element everybody knows, `-1`, to be factored out. That
        /// second half is why this verifier works in Z_N*/{±1} (BBF §6): in Z_N*
        /// the same `π` negated is a valid proof of `N-y`, so a prover chooses
        /// which of two "outputs" to publish — 38 of 38 such forgeries were
        /// accepted by a verifier without the quotient. The full argument is Wesolowski §3
        /// Theorem 1 over the quotient; implementing steps 1-4 above without
        /// internalizing WHY step 2's binding must include `y` (not just `N, x,
        /// T`), and why `-1` must be quotiented away, are the two easiest ways to
        /// ship a verifier that accepts forged proofs; see `SPEC.md`.
        pub fn verify(m: g.Modulus, x_bytes: []const u8, y_bytes: []const u8, proof: Proof, t: u64) VerifyError!bool {
            // Step 1: decode + validate every untrusted element. An out-of-range
            // value (`0`, `N`, `>= N`, wrong length) is a REJECTED proof — return
            // `false`, never panic/UB (and never an error: a malformed input from
            // an untrusted prover is an ordinary verification failure, which is
            // also the semantics the soundness KAT pins).
            const x = g.elementFromBytes(m, x_bytes) catch return false;
            const y = g.elementFromBytes(m, y_bytes) catch return false;
            const pi = g.elementFromBytes(m, &proof.pi) catch return false;
            // The quotient group's own three rejections. `y`/`π` must be the
            // representative of their class, not merely a member — folding `N-y`
            // to `y` here would hand a caller that hashes `y_bytes` the two-valued
            // output back (`g.isCanonical`). And `x ∈ {1, N-1}` is the
            // identity: `eval` is constant in `T` on it, so a "proof of 10^18
            // squarings" over it is free (`g.isIdentityClass`).
            if (!g.isCanonical(m, y) or !g.isCanonical(m, pi)) return false;
            if (g.isIdentityClass(m, x)) return false;

            // Step 2: recompute the challenge prime from the SAME fixed-width
            // canonical `(N, x, y, T)` binding `prove` hashed — including `y`,
            // the prover's claim; binding only `(N, x, T)` would let a cheating
            // prover fix `l` in advance and forge a proof for a wrong `y` (see
            // this function's doc comment, soundness point (a)).
            var n_canon: [g.modulus_bytes]u8 = undefined;
            m.toBytes(&n_canon, .big) catch unreachable; // buffer is exactly modulus_bytes
            var x_canon: [g.modulus_bytes]u8 = undefined;
            g.toBytes(x, &x_canon) catch unreachable;
            var y_canon: [g.modulus_bytes]u8 = undefined;
            g.toBytes(y, &y_canon) catch unreachable;
            const l_bytes = base.hashToPrime(&n_canon, &x_canon, &y_canon, t);
            const lm = base.PrimeModulus.fromBytes(&l_bytes, .big) catch unreachable; // odd, exactly base.prime_bits (top bit forced)

            // Step 3: r = 2^t mod l — O(log t), the cheap half of the check.
            const r = base.pow2Mod(lm, t);
            var r_bytes: [base.prime_bytes]u8 = undefined;
            r.toBytes(&r_bytes, .big) catch unreachable; // buffer is exactly base.prime_bytes

            // Step 4: accept iff pi^l * x^r == y (mod N). Both exponents are
            // public (Fiat-Shamir transcript values), so both exponentiations run on
            // montint's fast (non-constant-time) Montgomery arithmetic via
            // `g.montPowPublic` — no CT tax on public data (see `g.zig`).
            // Neither exponent is ever zero: `l` has its top bit forced, and
            // `r = 2^t mod l != 0` since `l` is an odd prime (no power of 2 divides it).
            const mod = g.montModulus(m);
            const pi_l = g.montPowPublic(m, &mod, pi, &l_bytes);
            const x_r = g.montPowPublic(m, &mod, x, &r_bytes);
            // Compared in the quotient: the raw product is `±y` for an honest
            // canonical `π` (see the doc comment), and its class representative is
            // what `y` was required to be.
            return g.canonicalize(m, g.mul(m, pi_l, x_r)).eql(y);
        }
    };
}
