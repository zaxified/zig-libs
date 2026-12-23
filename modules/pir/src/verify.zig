// SPDX-License-Identifier: MIT

//! verify — detection of a lying PIR server.
//!
//! The base protocol (`pir.zig`) is honest-but-curious: a server that returns
//! a doctored answer makes the client silently reconstruct a wrong record.
//! This layer adds **detection**: the client learns the answer is wrong and
//! aborts (`error.AnswerRejected`). It does NOT add robustness — with two
//! servers and a liar among them, the client cannot recover the right record,
//! and cannot even tell which server lied. Both are inherent at two servers;
//! see `SPEC.md` §"Malicious-server detection" for the argument.
//!
//! ## The construction: a secret-scalar MAC carried through the linearity
//!
//! Everything in the base protocol is linear over the DPF's output ring: the
//! answer is `Σ_x Eval(b,k_b,x)·word_j(record[x])` and the DPF's value
//! parameter β scales the reconstruction. So the client can MAC its own query:
//!
//! - **Value channel** — the base protocol unchanged: a DPF for `f_{i,1}` in
//!   `Z_{2^{8L}}`; reconstructs `w_j = word_j(record[i])`.
//! - **Tag channel** — a second, independent DPF for `f_{i,m}` where `m` is a
//!   secret ring element only the client knows, evaluated in the **widened**
//!   ring `Z_{2^{8(L+S)}}` (`S = tag_slack_bytes`); the server's inner product
//!   runs over the same `L`-byte record words zero-extended, plus one extra
//!   **presence word** with constant coefficient 1. Reconstructs
//!   `t_j = m·w_j` and `t_presence = m`.
//! - **Check** — `t_j == m·w_j` for every word and `t_presence == m`, else
//!   abort.
//!
//! Any deviation by a server — a flipped bit, a replayed answer, an answer
//! over a privately modified database, all zeros — lands as an additive error
//! `(e_v, e_t)` on the reconstruction, and by the DPF's hiding property that
//! error is chosen (computationally) without knowledge of `m`: the tag key
//! hides β = m exactly as it hides the index. Passing the check requires
//! `e_t = m·e_v` (up to a carry term; see SPEC), which for `e_v ≠ 0` the
//! adversary hits with probability ≤ 2^(1−8S) over the secret `m`.
//!
//! ## Why the ring is widened, in one sentence
//!
//! In the un-widened ring the check is deterministically forgeable — for any
//! odd `m`, `m·2^(8L−1) = 2^(8L−1)`, so flipping the value's top bit and
//! adding `2^(8L−1)` to the tag passes without knowing `m` (`Z_{2^k}` has zero
//! divisors; this is the standard MAC-over-`Z_{2^k}` failure, and the widening
//! is the standard fix — cf. SPDZ2k). A test demonstrates the S=0 forgery
//! arithmetic and that the widened check stops it.
//!
//! ## Why the presence word exists, in one sentence
//!
//! `t == m·v` is satisfied by the all-zero transcript, so two malicious
//! servers that each independently zero out their answers would otherwise make
//! the client accept an all-zero record; the presence word pins `t_presence`
//! to the nonzero secret `m`, which a zeroed transcript cannot supply.
//! (Consequence: querying an index past the database — which the base layer
//! defines as an all-zero reconstruction — is REJECTED here, deliberately: an
//! honest all-zero is indistinguishable from the zeroing forgery.)
//!
//! ## What this does and does not give (the honest summary)
//!
//! - **Detection, not robustness.** Abort, no recovery, no attribution.
//! - **One malicious server:** detected except with probability
//!   ≤ 2^(1−8S) + Adv_PRG.
//! - **Both servers malicious but not colluding:** still detected — their
//!   errors add, and the sum is still independent of `m`.
//! - **Both servers colluding:** no detection (they pool the two tag keys,
//!   recover `m`, and forge) — and no privacy either, exactly as in the base
//!   protocol. Collusion was already total loss; this layer does not change
//!   that boundary.
//! - **Both servers honestly serving the same wrong database:** NOT detected.
//!   The MAC binds the answer to the database the two servers jointly used,
//!   not to any database the client expects. Binding to a published database
//!   is authenticated PIR (digest + openings) — a different protocol, scoped
//!   out; see SPEC for why it was not chosen here.
//! - **Privacy is not degraded.** The tag key is one more DPF key under the
//!   same hiding property, and the abort event shifts by at most the soundness
//!   error across indices — there is no selective-failure attack with
//!   meaningful advantage (unlike hash-in-the-record designs; see SPEC).

const std = @import("std");
const lew = @import("lew.zig");
const fss = @import("fss");
const db_mod = @import("db.zig");
const burn = @import("burn.zig");
const pir_mod = @import("pir.zig");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
/// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");

const Database = db_mod.Database;
const Error = db_mod.Error;

/// Verified two-server PIR: `Pir(domain_bits, word_bytes)`'s protocol plus a
/// MACed tag channel that detects a lying server.
///
/// `tag_slack_bytes` (`S ≥ 1`, `word_bytes + S ≤ 32`) is an **integrity AND a
/// privacy** parameter — not the integrity-only knob an earlier version of
/// this comment described. It sets:
///   1. the statistical soundness error `2^(1−8S)` (a forger without the secret
///      `m` passes the per-word check with at most that probability); and
///   2. the advantage of a *selective-failure* oracle: a single malicious
///      server tampering TWO value words with a common `(E,G)` turns the
///      accept/reject bit into a chosen threshold predicate on `record[i]`,
///      conclusive (not merely biased) and amplifiable, with per-query
///      advantage `2^(1−8S)` — see `selective_failure_advantage_log2` below,
///      the F1 regression test, and `SPEC.md` §"The exact security statement".
/// `8` is the recommended default: soundness ≤ 2^-63 AND the oracle is
/// 2^-63-scale, i.e. privacy-irrelevant in practice.
///
/// **Decision on the floor (F1 adjudication).** `S = 1` REMAINS permitted, and
/// deliberately so: the oracle's advantage is exactly `2^(1−8S)` and shrinks
/// smoothly one byte at a time, so any hard cutoff above 1 would be policy
/// dressed up as a security boundary, and forbidding low `S` also removes the
/// bandwidth/integrity knob a size-constrained deployment legitimately trades
/// on (the tag answer is `S` bytes wider per word). What was actually wrong was
/// the *claim* that `S` trades only integrity; that is now corrected here, in
/// `README.md` and in `SPEC.md`. A deployment that wants a hard minimum should
/// assert it at compile time against `selective_failure_advantage_log2`, e.g.
/// `comptime std.debug.assert(V.selective_failure_advantage_log2 <= -63);`.
/// `S = 0` stays a compile error — there the check is not weak but broken
/// (deterministically forgeable, `m·2^{8L−1} = 2^{8L−1}` for every odd `m`).
/// Uses `fss`'s DEFAULT PRG for both channels — see `VerifiedWith` to select
/// one explicitly (same caveat as `pir.Pir`/`pir.PirWith`: the default falls
/// back to non-constant-time software AES on a target without AES-NI/
/// ARMv8-AES).
pub fn Verified(
    comptime domain_bits: usize,
    comptime word_bytes: usize,
    comptime tag_slack_bytes: usize,
) type {
    return VerifiedWith(fss.prg.default, domain_bits, word_bytes, tag_slack_bytes);
}

/// `Verified` with an explicitly chosen PRG, threaded through to both the
/// value channel (`pir.PirWith`) and the tag channel's DPF
/// (`fss.DpfWith`) — see `pir.PirWith`'s doc comment.
pub fn VerifiedWith(
    comptime Prg: type,
    comptime domain_bits: usize,
    comptime word_bytes: usize,
    comptime tag_slack_bytes: usize,
) type {
    if (tag_slack_bytes < 1) {
        // The un-widened check is not weak, it is BROKEN: m·2^(8L-1) == 2^(8L-1)
        // for every odd m, so the top-bit forgery passes with probability 1.
        @compileError("Verified: tag_slack_bytes must be >= 1 (S = 0 is deterministically forgeable; see SPEC.md)");
    }
    if (word_bytes + tag_slack_bytes > 32) {
        @compileError("Verified: word_bytes + tag_slack_bytes must be <= 32 (fss.Dpf's maximum output width)");
    }
    return struct {
        const Ver = @This();

        /// the unmodified base protocol — the value channel IS `PirWith(Prg, b, L)`
        pub const Value = pir_mod.PirWith(Prg, domain_bits, word_bytes);
        /// the tag channel's DPF, over the widened ring `Z_{2^{8(L+S)}}`
        pub const TagDpf = fss.DpfWith(Prg, domain_bits, word_bytes + tag_slack_bytes);

        pub const Word = Value.Word;
        /// a tag-channel ring element (also the type of the secret `m`)
        pub const TagWord = TagDpf.Elem;
        pub const Seed = Value.Seed;

        /// bytes per tag word (`word_bytes + tag_slack_bytes`)
        pub const tag_word_len: usize = word_bytes + tag_slack_bytes;

        /// Base-2 log of BOTH the per-query soundness error and the
        /// selective-failure oracle's per-query advantage: `1 − 8·S`. Exposed so
        /// a deployment can enforce its own floor at compile time rather than
        /// trusting a hard-coded one — e.g.
        /// `comptime std.debug.assert(V.selective_failure_advantage_log2 <= -63);`
        /// pins `S ≥ 8`. See the constructor doc's "Decision on the floor".
        pub const selective_failure_advantage_log2: isize =
            1 - 8 * @as(isize, @intCast(tag_slack_bytes));
        /// serialized length of one server's bundled share (value key ‖ tag
        /// key) — compile-time constant, identical for every index and every
        /// `m`, so neither leaks through the length
        pub const share_len = Value.share_len + TagDpf.Key.serialized_len;
        pub const domain_size: usize = Value.domain_size;

        /// one server's share: the value key and the tag key. The two are
        /// independent DPF instances (independent seeds enforced by `query`),
        /// so jointly they hide `(i, m)` exactly as each hides its own pair.
        pub const Share = struct {
            value: Value.Share,
            tag: TagDpf.Key,
        };

        /// the client's per-query secret. `m` never goes on the wire; it is
        /// hidden inside the tag keys as the DPF's β, under the same PRG
        /// assumption that hides the index.
        pub const Secret = struct {
            m: TagWord,

            /// Destroy `m` (CONVENTIONS §2.1 Z1 — a per-query client secret in
            /// storage this struct owns). Call it once `reconstruct` has
            /// returned: `m` is what the soundness bound rests on, and holding
            /// it past the query buys nothing. A wiped `Secret` rejects every
            /// answer, so it cannot be reused by accident.
            pub fn wipe(self: *Secret) void {
                std.crypto.secureZero(TagWord, @as(*[1]TagWord, &self.m));
            }
        };

        pub const Query = struct {
            shares: [2]Ver.Share,
            secret: Secret,

            /// Destroy the client secret carried by this query — see
            /// `Secret.wipe`. `shares` are the outbound wire values (they went
            /// to the servers) and are left alone.
            pub fn wipe(self: *Query) void {
                self.secret.wipe();
            }
        };

        // ── client: query construction ────────────────────────────────────

        /// Build the two bundled shares for `index`, plus the secret the
        /// client must retain for `reconstruct`.
        ///
        /// `mac_rand` and all four seeds MUST be freshly drawn, mutually
        /// independent CSPRNG output, never reused for another query (the
        /// seeds for the base-protocol reason; `mac_rand` because a reused
        /// `m` lets each rejected forgery attempt eliminate candidate values
        /// — soundness degrades linearly in the number of attempts against
        /// one `m`). Byte-identical seeds are rejected (`error.SeedReuse`),
        /// the same plumbing-bug guard `Multi` uses; independence remains the
        /// caller's obligation, as everywhere in this repo.
        ///
        /// `mac_rand` and the four seeds are **caller-owned** storage
        /// (CONVENTIONS §2.1 Z2): this module copies what it needs and cannot
        /// know when the caller is done, so the caller must
        /// `std.crypto.secureZero` its own buffers. The copy that ends up in
        /// the returned `Query` is ours — destroy it with `Query.wipe` once
        /// `reconstruct` has returned.
        ///
        /// `m` is `mac_rand` forced odd (low bit set). Odd means invertible,
        /// which removes the all-even weak class and makes the presence check
        /// exact; forcing one known bit costs one bit of `m`'s entropy, which
        /// the soundness bound already accounts for.
        ///
        /// Unlike the base `query`, the caller must keep `index < db.count()`:
        /// the presence word makes an unpopulated index REJECT rather than
        /// reconstruct to zero (see the module doc).
        pub fn query(
            index: usize,
            mac_rand: *const [tag_word_len]u8,
            sv0: *const Seed,
            sv1: *const Seed,
            st0: *const Seed,
            st1: *const Seed,
            out: *Query,
        ) Error!void {
            return burn.run(burn.query_burn, Error!void, queryBody, .{ index, mac_rand, sv0, sv1, st0, st1, out });
        }

        fn queryBody(
            index: usize,
            mac_rand: *const [tag_word_len]u8,
            sv0: *const Seed,
            sv1: *const Seed,
            st0: *const Seed,
            st1: *const Seed,
            out: *Query,
        ) Error!void {
            const seeds = [4]Seed{ sv0.*, sv1.*, st0.*, st1.* };
            for (0..seeds.len) |a| {
                for (a + 1..seeds.len) |b| {
                    if (std.mem.eql(u8, &seeds[a], &seeds[b])) return error.SeedReuse;
                }
            }
            // Value channel: the base protocol verbatim (β = 1, index check
            // included).
            var value_shares: [2]Value.Share = undefined;
            try Value.query(index, sv0, sv1, &value_shares);
            // Tag channel: β = m. The DPF hides β exactly as it hides α, so
            // handing the server this key does not hand it the MAC key.
            var m: TagWord = std.mem.readInt(TagWord, mac_rand, .little);
            m |= 1;
            var tag_keys: [2]TagDpf.Key = undefined;
            const tag_alpha: TagDpf.Index = @intCast(index);
            try TagDpf.genWithSeeds(&tag_alpha, &m, st0, st1, &tag_keys);
            out.* = .{
                .shares = .{
                    .{ .value = value_shares[0], .tag = tag_keys[0] },
                    .{ .value = value_shares[1], .tag = tag_keys[1] },
                },
                .secret = .{ .m = m },
            };
        }

        /// Query by keyword: exactly `query(Value.keywordIndex(keyword), …)`
        /// and nothing else — the same total, deterministic, unconditional map
        /// as the base layer's `queryKeyword`, with the same caller
        /// discipline (one lookup, one query; never skip, never retry).
        ///
        /// ⚠ One interaction is specific to this layer: a keyword whose slot
        /// is past the database REJECTS (`error.AnswerRejected`) rather than
        /// reconstructing to zero — the presence word makes an honest
        /// all-zero indistinguishable from the zeroing forgery (module doc).
        /// So under `Verified`, "absent keyword whose slot is unpopulated" and
        /// "a server lied" are the SAME client-visible outcome, and the
        /// discipline above matters doubly: re-querying on that reject would
        /// leak exactly the retry pattern `queryKeyword` exists to avoid. A
        /// deployment wanting a verifiable "absent" must materialize every
        /// slot (filler records up to `2^domain_bits`, or a domain sized to
        /// the record count) so a miss is a present-but-filler record.
        pub fn queryKeyword(
            keyword: []const u8,
            mac_rand: *const [tag_word_len]u8,
            sv0: *const Seed,
            sv1: *const Seed,
            st0: *const Seed,
            st1: *const Seed,
            out: *Query,
        ) Error!void {
            return query(Value.keywordIndex(keyword), mac_rand, sv0, sv1, st0, st1, out);
        }

        /// Serialize a bundled share: value key then tag key, fixed offsets,
        /// no header — the same no-length-field discipline as the base codec.
        pub fn shareToBytes(share: *const Ver.Share, buf: *[share_len]u8) void {
            share.value.toBytes(buf[0..Value.share_len]);
            share.tag.toBytes(buf[Value.share_len..][0..TagDpf.Key.serialized_len]);
        }

        /// Parse a bundled share. **Untrusted boundary** (a server parses a
        /// client's bytes): exactly one accepted length, every field a
        /// fixed-width read at a compile-time-known offset.
        pub fn shareFromBytes(out: *Ver.Share, buf: []const u8) Error!void {
            if (buf.len != share_len) return error.ShareLengthMismatch;
            try Value.shareFromBytes(&out.value, buf[0..Value.share_len]);
            TagDpf.Key.fromBytes(&out.tag, buf[Value.share_len..][0..TagDpf.Key.serialized_len]);
        }

        // ── server: answer computation ────────────────────────────────────

        /// Tag words per answer: one per value word, plus the presence word.
        /// `record_len` is the length of a record that exists (`Database.init`):
        /// the sum overflows only for one of `maxInt(usize)` bytes.
        pub fn tagWords(record_len: usize) usize {
            return Value.answerWords(record_len) + 1;
        }

        /// Bytes in a serialized tag answer. Geometry-only, like every other
        /// length here.
        pub fn tagBytesLen(record_len: usize) Error!usize {
            return std.math.mul(usize, tagWords(record_len), tag_word_len) catch
                error.AnswerLengthMismatch;
        }

        /// Server `party`'s answer to a bundled share: the base-protocol value
        /// answer into `value_out` (`Value.answerWords(record_len)` words) and
        /// the tag answer into `tag_out` (`tagWords(record_len)` words).
        ///
        /// The tag inner product runs over the SAME `L`-byte record words as
        /// the value channel, zero-extended into the widened ring — not over a
        /// re-decomposition into wider words. That is what makes the honest
        /// relation `t_j = m·w_j` exact: `w_j < 2^{8L}` fits the widened ring
        /// with room to spare, so no reduction happens on the honest path and
        /// the check needs no tolerance. The final word accumulates
        /// coefficient 1 per record — the presence word.
        ///
        /// Two passes over the database (one per channel), each touching every
        /// record with no early exit and no branch on evaluated shares — the
        /// base layer's access-pattern requirement, unchanged. The second pass
        /// is the price of reusing the tested base `answer` verbatim rather
        /// than forking its loop.
        pub fn answer(
            party: u1,
            share: *const Ver.Share,
            database: Database,
            value_out: []Word,
            tag_out: []TagWord,
        ) Error!void {
            try Value.answer(party, &share.value, database, value_out);

            if (tag_out.len != tagWords(database.record_len)) return error.AnswerLengthMismatch;
            const n = database.count();
            if (n > domain_size) return error.DomainTooSmall;
            const per = Value.answerWords(database.record_len);

            @memset(tag_out, 0);
            // The tag channel is just another instantiation of the same
            // generic `fss.Dpf`, so it gets the same tree-reuse streaming walk
            // the value channel's `Value.answer` uses (~1 PRG call per record
            // instead of `domain_bits`), for the same allocator-free reason.
            // The walk emits every `x < n` exactly once, in order — the
            // access-pattern requirement is unchanged.
            const Ctx = struct { database: Database, tag_out: []TagWord, per: usize };
            TagDpf.evalFullWith(
                party,
                &share.tag,
                n,
                Ctx{ .database = database, .tag_out = tag_out, .per = per },
                struct {
                    fn emit(ctx: Ctx, x: usize, sel: TagWord) void {
                        const rec = ctx.database.record(x) catch unreachable; // x < count()
                        for (0..ctx.per) |j| {
                            ctx.tag_out[j] +%= sel *% @as(TagWord, Value.wordAt(rec, j));
                        }
                        // presence: coefficient 1 for every record
                        ctx.tag_out[ctx.per] +%= sel;
                    }
                }.emit,
            ) catch unreachable;
        }

        /// Serialize a tag answer, little-endian per tag word. The value
        /// answer uses the base `Value.answerToBytes` unchanged.
        pub fn tagAnswerToBytes(words: []const TagWord, buf: []u8) Error!void {
            const need = std.math.mul(usize, words.len, tag_word_len) catch
                return error.AnswerLengthMismatch;
            if (buf.len != need) return error.AnswerLengthMismatch;
            for (words, 0..) |w, j| {
                lew.writeLe(TagWord, buf[j * tag_word_len ..][0..tag_word_len], w);
            }
        }

        /// Parse a tag answer. **Untrusted boundary**: the required length is
        /// computed from the caller's own `out` slice; the input never gets to
        /// say how long it is.
        pub fn tagAnswerFromBytes(buf: []const u8, out: []TagWord) Error!void {
            const need = std.math.mul(usize, out.len, tag_word_len) catch
                return error.AnswerLengthMismatch;
            if (buf.len != need) return error.AnswerLengthMismatch;
            for (out, 0..) |*w, j| {
                w.* = lew.readLe(TagWord, buf[j * tag_word_len ..][0..tag_word_len]);
            }
        }

        // ── client: verify + reconstruct ──────────────────────────────────

        /// Verify the two servers' answers against the retained secret and, on
        /// success, reconstruct the record into `record_out`. On any check
        /// failure returns `error.AnswerRejected` and writes nothing.
        ///
        /// Detection only: a rejection says SOMEONE deviated (or the replicas
        /// diverged), not who, and gives no way to recover the record.
        ///
        /// Constant-time position: the check is a fixed-trip loop of ring
        /// multiply/add/xor accumulating a single difference word — no
        /// data-dependent branch, no early exit, no per-word bail-out — and
        /// the one branch at the end is on the accept/reject bit, which is the
        /// protocol's own output (the client aborts visibly). What this buys:
        /// timing does not reveal WHICH word mismatched or by how much. What
        /// it cannot buy: hiding the reject itself, which is definitionally
        /// public. The DPF evaluation underneath keeps `fss`'s documented
        /// posture (control-bit-gated branches, scoped-out hardening there).
        pub fn reconstruct(
            secret: *const Secret,
            v0: []const Word,
            v1: []const Word,
            t0: []const TagWord,
            t1: []const TagWord,
            record_out: []u8,
        ) Error!void {
            return burn.run(burn.reconstruct_burn, Error!void, reconstructBody, .{ secret, v0, v1, t0, t1, record_out });
        }

        fn reconstructBody(
            secret: *const Secret,
            v0: []const Word,
            v1: []const Word,
            t0: []const TagWord,
            t1: []const TagWord,
            record_out: []u8,
        ) Error!void {
            const per = Value.answerWords(record_out.len);
            if (v0.len != per or v1.len != per) return error.AnswerLengthMismatch;
            if (t0.len != per + 1 or t1.len != per + 1) return error.AnswerLengthMismatch;

            var diff: TagWord = 0;
            var j: usize = 0;
            while (j < per) : (j += 1) {
                const v = v0[j] +% v1[j];
                const t = t0[j] +% t1[j];
                diff |= t ^ (secret.m *% @as(TagWord, v));
            }
            // The presence word must reconstruct to exactly m. This is what a
            // coordinated all-zero transcript cannot supply, and (deliberately)
            // what makes an unpopulated-index query reject.
            diff |= (t0[per] +% t1[per]) ^ secret.m;
            if (diff != 0) return error.AnswerRejected;

            return Value.reconstruct(v0, v1, record_out);
        }

        /// `reconstruct` straight from the four serialized answers.
        /// **Untrusted boundary** for all four: every required length is
        /// derived from `record_out`, and each input must match exactly.
        /// Verification reads words directly from the buffers, so no
        /// intermediate arrays (and no allocator) are needed.
        pub fn reconstructFromBytes(
            secret: *const Secret,
            v0: []const u8,
            v1: []const u8,
            t0: []const u8,
            t1: []const u8,
            record_out: []u8,
        ) Error!void {
            return burn.run(burn.reconstruct_burn, Error!void, reconstructFromBytesBody, .{ secret, v0, v1, t0, t1, record_out });
        }

        fn reconstructFromBytesBody(
            secret: *const Secret,
            v0: []const u8,
            v1: []const u8,
            t0: []const u8,
            t1: []const u8,
            record_out: []u8,
        ) Error!void {
            const per = Value.answerWords(record_out.len);
            const v_need = std.math.mul(usize, per, word_bytes) catch
                return error.AnswerLengthMismatch;
            const t_need = std.math.mul(usize, per + 1, tag_word_len) catch
                return error.AnswerLengthMismatch;
            if (v0.len != v_need or v1.len != v_need) return error.AnswerLengthMismatch;
            if (t0.len != t_need or t1.len != t_need) return error.AnswerLengthMismatch;

            var diff: TagWord = 0;
            var j: usize = 0;
            while (j < per) : (j += 1) {
                const w0 = lew.readLe(Word, v0[j * word_bytes ..][0..word_bytes]);
                const w1 = lew.readLe(Word, v1[j * word_bytes ..][0..word_bytes]);
                const g0 = lew.readLe(TagWord, t0[j * tag_word_len ..][0..tag_word_len]);
                const g1 = lew.readLe(TagWord, t1[j * tag_word_len ..][0..tag_word_len]);
                diff |= (g0 +% g1) ^ (secret.m *% @as(TagWord, w0 +% w1));
            }
            const p0 = lew.readLe(TagWord, t0[per * tag_word_len ..][0..tag_word_len]);
            const p1 = lew.readLe(TagWord, t1[per * tag_word_len ..][0..tag_word_len]);
            diff |= (p0 +% p1) ^ secret.m;
            if (diff != 0) return error.AnswerRejected;

            return Value.reconstructFromBytes(v0, v1, record_out);
        }
    };
}

// ── tests ─────────────────────────────────────────────────────────────────
//
// Anchoring (CONVENTIONS.md §7, SPEC.md §"Anchoring"): no external vector
// exists for this layer either — same argument as the base protocol, plus the
// MAC scalar is a client secret so a fixed vector would have to publish it.
// Labels used here:
//
//   DERIVED — the tag answer recomputed from the plaintext definition
//             (m·word, no DPF) and required to match.
//   SELF    — round-trips and properties against this module.
//   ATTACK  — a simulated malicious server (this module plays both attacker
//             and defender; that is a SELF-grade test of the DETECTION
//             property, honestly labelled as such — it proves the check fires
//             on these concrete deviations, not that no deviation exists).
//   EXACT   — deterministic structural assertions, privacy-battery style.

const testing = std.testing;

/// Deterministic seeds/mac for tests. NOT a production pattern — `query`
/// requires fresh CSPRNG input; this exists so a failure is permanent, never
/// a flake.
fn detSeed(tag: u64) fss.prg.Seed {
    var h: [32]u8 = undefined;
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, tag, .little);
    std.crypto.hash.sha2.Sha256.hash(&buf, &h, .{});
    return h[0..16].*;
}

fn detMac(comptime n: usize, tag: u64) [n]u8 {
    var out: [n]u8 = undefined;
    var i: usize = 0;
    while (i * 16 < n) : (i += 1) {
        const part = detSeed(tag *% 7919 +% i +% 0xace);
        const take = @min(16, n - i * 16);
        @memcpy(out[i * 16 ..][0..take], part[0..take]);
    }
    return out;
}

/// Same deterministic database the base tests use: record `x` from a hash of
/// `x`, so no two records are equal and a wrong answer cannot accidentally
/// match the right record.
fn fillDb(bytes: []u8, record_len: usize) void {
    var x: usize = 0;
    while (x * record_len < bytes.len) : (x += 1) {
        const rec = bytes[x * record_len ..][0..record_len];
        var h: [32]u8 = undefined;
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, x, .little);
        std.crypto.hash.sha2.Sha256.hash(&buf, &h, .{});
        for (rec, 0..) |*b, k| b.* = h[k % h.len] ^ @as(u8, @truncate(k));
    }
}

/// The workhorse config for the attack battery: 12 records of 5 bytes in a
/// 16-index domain, 4-byte value words (so answers have a partial final word
/// — the awkward case), 8 bytes of tag slack (the recommended default).
const V = Verified(4, 4, 8);
const t_record_len = 5;
const t_count = 12;

/// One honest protocol run: both servers' value and tag answers plus the
/// client state, for the attack tests to tamper with.
const Run = struct {
    q: V.Query,
    va: [2][2]V.Word, // [party][word]
    ta: [2][3]V.TagWord, // [party][word] (2 value words + presence)
    db_bytes: [t_count * t_record_len]u8,

    fn database(self: *const Run) Database {
        return Database.init(&self.db_bytes, t_record_len) catch unreachable;
    }

    fn init(index: usize, tag: u64) !Run {
        var r: Run = undefined;
        fillDb(&r.db_bytes, t_record_len);
        try V.query(
            index,
            &detMac(V.tag_word_len, tag),
            &detSeed(tag *% 4 + 0),
            &detSeed(tag *% 4 + 1),
            &detSeed(tag *% 4 + 2),
            &detSeed(tag *% 4 + 3),
            &r.q,
        );
        for (0..2) |b| {
            try V.answer(@intCast(b), &r.q.shares[b], r.database(), &r.va[b], &r.ta[b]);
        }
        return r;
    }

    fn reconstruct(self: *const Run, out: *[t_record_len]u8) Error!void {
        return V.reconstruct(&self.q.secret, &self.va[0], &self.va[1], &self.ta[0], &self.ta[1], out);
    }
};

test "SOUNDNESS: the MAC scalar is forced ODD, whatever the caller supplies" {
    // `query` does `m |= 1`, and the doc comment above it gives a security
    // reason: odd means invertible in Z_(2^k), which removes the all-even
    // weak class and makes the presence check exact. The soundness bound
    // stated in SPEC.md is derived under that assumption.
    //
    // Nothing else in this file notices if the forcing is dropped. Changing
    // `m |= 1` to `m &= ~1` — every scalar even, the weak class the comment
    // warns about — leaves all other tests in this module green, because a
    // consistent even scalar still satisfies `t_j = m·w_j` and the honest
    // path never exercises the class. So the property is pinned here
    // directly rather than left to be inferred from the attack tests.
    const W = Verified(4, 4, 8);
    const seeds = [4]W.Seed{
        @as([16]u8, @splat(0xA1)), @as([16]u8, @splat(0xB2)),
        @as([16]u8, @splat(0xC3)), @as([16]u8, @splat(0xD4)),
    };

    // An all-even `mac_rand`, i.e. the worst thing a caller can hand in.
    var mac_rand = @as([W.tag_word_len]u8, @splat(0));
    for (&mac_rand, 0..) |*b, i| b.* = @truncate((i * 2) & 0xFE);
    var q: W.Query = undefined;
    try W.query(0, &mac_rand, &seeds[0], &seeds[1], &seeds[2], &seeds[3], &q);
    try std.testing.expect(q.secret.m & 1 == 1);

    // And an already-odd one must be left alone apart from that bit, so the
    // forcing costs exactly the one bit the bound accounts for.
    var odd_rand = @as([W.tag_word_len]u8, @splat(0));
    for (&odd_rand, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
    const raw = std.mem.readInt(W.TagWord, &odd_rand, .little);
    var q2: W.Query = undefined;
    try W.query(0, &odd_rand, &seeds[0], &seeds[1], &seeds[2], &seeds[3], &q2);
    try std.testing.expectEqual(raw | 1, q2.secret.m);
}

test "SELF: honest verified retrieval returns the right record for EVERY index, across geometries" {
    const cases = .{
        .{ .bits = 1, .count = 1 },
        .{ .bits = 1, .count = 2 },
        .{ .bits = 2, .count = 3 },
        .{ .bits = 3, .count = 8 },
        .{ .bits = 4, .count = 9 },
        .{ .bits = 5, .count = 20 },
    };
    const record_lens = [_]usize{ 1, 3, 4, 5, 16 };

    inline for (cases) |c| {
        const W = Verified(c.bits, 4, 8);
        for (record_lens) |record_len| {
            var storage: [32 * 16]u8 = undefined;
            const bytes = storage[0 .. c.count * record_len];
            fillDb(bytes, record_len);
            const database = try Database.init(bytes, record_len);
            const per = W.Value.answerWords(record_len);
            const tw = W.tagWords(record_len);

            var va: [2][4]W.Word = undefined;
            var ta: [2][5]W.TagWord = undefined;
            var got: [16]u8 = undefined;

            for (0..c.count) |i| {
                const t = @as(u64, c.bits) * 1_000_003 + i * 31 + record_len;
                var q: W.Query = undefined;
                try W.query(
                    i,
                    &detMac(W.tag_word_len, t),
                    &detSeed(t * 4 + 0),
                    &detSeed(t * 4 + 1),
                    &detSeed(t * 4 + 2),
                    &detSeed(t * 4 + 3),
                    &q,
                );
                for (0..2) |b| {
                    try W.answer(@intCast(b), &q.shares[b], database, va[b][0..per], ta[b][0..tw]);
                }
                try W.reconstruct(
                    &q.secret,
                    va[0][0..per],
                    va[1][0..per],
                    ta[0][0..tw],
                    ta[1][0..tw],
                    got[0..record_len],
                );
                try testing.expectEqualSlices(u8, try database.record(i), got[0..record_len]);
            }
        }
    }
}

test "SELF: tagBytesLen rejects a record_len whose word count overflows the byte multiply, instead of panicking" {
    // `tagWords(record_len)` is deliberately overflow-safe (a q + remainder
    // form, like `db.wordsPerRecord`), but the final `* tag_word_len` was a
    // plain multiply, undoing that safety at the one point a caller actually
    // reads a byte length -- the exact class `db.wordsPerRecord`'s own doc
    // comment was written to prevent. `record_len` always originates from a
    // `Database` on every path this module itself takes (never wire data
    // directly), so this is latent, not exploitable today; the test pins the
    // helper's own contract regardless.
    const Suite = Verified(4, 4, 2);
    try testing.expectError(error.AnswerLengthMismatch, Suite.tagBytesLen(std.math.maxInt(usize)));
}

test "DERIVED: the tag answer equals m·word (+ presence m) computed without any DPF" {
    // Route A is the defining equation of the tag channel — m times the
    // record's zero-extended words, plus m once for presence — computed
    // straight from the plaintext, no secret sharing. Route B is through the
    // two shared tag answers. They must agree word for word.
    const run = try Run.init(7, 1001);
    const rec = try run.database().record(7);

    for (0..2) |j| {
        const w: V.TagWord = V.Value.wordAt(rec, j);
        const want = run.q.secret.m *% w;
        try testing.expectEqual(want, run.ta[0][j] +% run.ta[1][j]);
    }
    try testing.expectEqual(run.q.secret.m, run.ta[0][2] +% run.ta[1][2]);
}

test "SELF: wire round-trip — bundled share and both answers survive serialization" {
    const run = try Run.init(3, 77);

    var wire: [V.share_len]u8 = undefined;
    V.shareToBytes(&run.q.shares[0], &wire);
    var parsed: V.Share = undefined;
    try V.shareFromBytes(&parsed, &wire);
    var va: [2]V.Word = undefined;
    var ta: [3]V.TagWord = undefined;
    try V.answer(0, &parsed, run.database(), &va, &ta);
    try testing.expectEqualSlices(V.Word, &run.va[0], &va);
    try testing.expectEqualSlices(V.TagWord, &run.ta[0], &ta);

    var vb: [2][8]u8 = undefined;
    var tb: [2][3 * V.tag_word_len]u8 = undefined;
    for (0..2) |b| {
        try V.Value.answerToBytes(&run.va[b], &vb[b]);
        try V.tagAnswerToBytes(&run.ta[b], &tb[b]);
    }
    // parse-back agrees with the originals
    var t_back: [3]V.TagWord = undefined;
    try V.tagAnswerFromBytes(&tb[1], &t_back);
    try testing.expectEqualSlices(V.TagWord, &run.ta[1], &t_back);

    var got: [t_record_len]u8 = undefined;
    try V.reconstructFromBytes(&run.q.secret, &vb[0], &vb[1], &tb[0], &tb[1], &got);
    try testing.expectEqualSlices(u8, try run.database().record(3), &got);
}

test "SELF: verified keyword lookup — a hit verifies; an UNPOPULATED slot rejects (documented interaction)" {
    const W = Verified(8, 4, 8);
    const record_len = 12; // key field (8) + payload
    var bytes: [W.domain_size * record_len]u8 = undefined;
    @memset(&bytes, 0xFF); // filler in every slot

    const kw = "alpha";
    const idx = W.Value.keywordIndex(kw);
    {
        const rec = bytes[idx * record_len ..][0..record_len];
        @memset(rec, 0);
        @memcpy(rec[0..kw.len], kw);
    }
    const per = W.Value.answerWords(record_len);
    const tw = W.tagWords(record_len);
    var va: [2][3]W.Word = undefined;
    var ta: [2][4]W.TagWord = undefined;
    var got: [record_len]u8 = undefined;

    // Hit over a fully-materialized domain: verifies and returns the record.
    // Also pin that the keyword wrapper is exactly query∘keywordIndex here
    // too — byte-identical bundled shares under the same inputs.
    {
        const database = try Database.init(&bytes, record_len);
        var q: W.Query = undefined;
        try W.queryKeyword(
            kw,
            &detMac(W.tag_word_len, 6001),
            &detSeed(6002),
            &detSeed(6003),
            &detSeed(6004),
            &detSeed(6005),
            &q,
        );
        var q_idx: W.Query = undefined;
        try W.query(
            idx,
            &detMac(W.tag_word_len, 6001),
            &detSeed(6002),
            &detSeed(6003),
            &detSeed(6004),
            &detSeed(6005),
            &q_idx,
        );
        var w_kw: [W.share_len]u8 = undefined;
        var w_idx: [W.share_len]u8 = undefined;
        for (0..2) |b| {
            W.shareToBytes(&q.shares[b], &w_kw);
            W.shareToBytes(&q_idx.shares[b], &w_idx);
            try testing.expectEqualSlices(u8, &w_idx, &w_kw);
        }
        for (0..2) |b| {
            try W.answer(@intCast(b), &q.shares[b], database, va[b][0..per], ta[b][0..tw]);
        }
        try W.reconstruct(&q.secret, va[0][0..per], va[1][0..per], ta[0][0..tw], ta[1][0..tw], &got);
        try testing.expectEqualSlices(u8, kw, got[0..kw.len]);
    }

    // A keyword whose slot is PAST the record count: the query is still the
    // same single unconditional call (the servers see nothing new), but the
    // presence word makes the client REJECT rather than read all-zero —
    // "absent" and "a server lied" are the same client-visible outcome here.
    // That is why `Verified.queryKeyword`'s doc tells deployments wanting a
    // verifiable absent to materialize every slot, as the hit case above does.
    {
        const small = try Database.init(bytes[0 .. 100 * record_len], record_len);
        var buf: [16]u8 = undefined;
        var t: usize = 0;
        const far_kw = while (t < 1000) : (t += 1) {
            const cand = std.mem.print(&buf, "far-{d}", .{t}) catch unreachable;
            if (W.Value.keywordIndex(cand) >= 100) break cand;
        } else unreachable;
        var q: W.Query = undefined;
        try W.queryKeyword(
            far_kw,
            &detMac(W.tag_word_len, 6101),
            &detSeed(6102),
            &detSeed(6103),
            &detSeed(6104),
            &detSeed(6105),
            &q,
        );
        for (0..2) |b| {
            try W.answer(@intCast(b), &q.shares[b], small, va[b][0..per], ta[b][0..tw]);
        }
        try testing.expectError(
            error.AnswerRejected,
            W.reconstruct(&q.secret, va[0][0..per], va[1][0..per], ta[0][0..tw], ta[1][0..tw], &got),
        );
    }
}

// ── ATTACK: the malicious-server battery ──────────────────────────────────

test "ATTACK: every single-bit flip in either server's value answer is rejected" {
    const run = try Run.init(5, 2002);
    var got: [t_record_len]u8 = undefined;

    for (0..2) |b| {
        for (0..2) |j| {
            for (0..@bitSizeOf(V.Word)) |bit| {
                var tampered = run;
                tampered.va[b][j] ^= @as(V.Word, 1) << @intCast(bit);
                try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));
            }
        }
    }
}

test "ATTACK: every single-bit flip in either server's tag answer (incl. presence) is rejected" {
    const run = try Run.init(5, 2003);
    var got: [t_record_len]u8 = undefined;

    for (0..2) |b| {
        for (0..3) |j| {
            for (0..@bitSizeOf(V.TagWord)) |bit| {
                var tampered = run;
                tampered.ta[b][j] ^= @as(V.TagWord, 1) << @intCast(bit);
                try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));
            }
        }
    }
}

test "ATTACK: one server returning all zeros is rejected" {
    const run = try Run.init(9, 2004);
    var got: [t_record_len]u8 = undefined;

    var tampered = run;
    @memset(&tampered.va[1], 0);
    @memset(&tampered.ta[1], 0);
    try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));

    // Zeroing only one channel is rejected too.
    var half = run;
    @memset(&half.ta[1], 0);
    try testing.expectError(error.AnswerRejected, half.reconstruct(&got));
}

test "ATTACK: BOTH servers zeroing everything is rejected — the presence word is load-bearing" {
    // Without the presence word this transcript PASSES: v = 0, t = 0 satisfies
    // t == m·v, and the client would accept an all-zero record — reachable by
    // two malicious servers who each zero their own answers WITHOUT colluding.
    // The presence word demands t_presence == m ≠ 0, which zeros cannot supply.
    const run = try Run.init(4, 2005);
    var got: [t_record_len]u8 = undefined;

    var tampered = run;
    for (0..2) |b| {
        @memset(&tampered.va[b], 0);
        @memset(&tampered.ta[b], 0);
    }
    try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));

    // The same transcript on the wire path (the
    // presence check dropped from `reconstructFromBytes` alone survived).
    const zv: [2 * 4]u8 = @splat(0);
    const zt: [3 * V.tag_word_len]u8 = @splat(0);
    try testing.expectError(
        error.AnswerRejected,
        V.reconstructFromBytes(&run.q.secret, &zv, &zv, &zt, &zt, &got),
    );
}

test "ATTACK: a replayed answer — from an older query for the SAME index — is rejected" {
    // Server 1 ignores the fresh share and replays the answers it computed for
    // a previous query (same index, so the "right" record — but under the old
    // keys). The stale answers are additive garbage relative to the fresh
    // instance and carry no relation to the fresh m.
    const fresh = try Run.init(6, 2006);
    const stale = try Run.init(6, 2007);
    var got: [t_record_len]u8 = undefined;

    var tampered = fresh;
    tampered.va[1] = stale.va[1];
    tampered.ta[1] = stale.ta[1];
    try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));
}

test "ATTACK: ONE server answering over a privately modified database is rejected" {
    // Server 1 follows the protocol honestly but over a database whose record
    // 2 differs by one bit — the replica-divergence failure the base layer
    // documents as silent corruption. Here the effective error is an inner
    // product of the tampered records with this server's pseudorandom share
    // vector, which cannot satisfy t == m·v.
    const run = try Run.init(2, 2008); // query the very record that differs
    var got: [t_record_len]u8 = undefined;

    var tampered = run;
    tampered.db_bytes[2 * t_record_len] ^= 0x01;
    try V.answer(1, &tampered.q.shares[1], tampered.database(), &tampered.va[1], &tampered.ta[1]);
    tampered.db_bytes = run.db_bytes; // client-side state; servers already answered
    try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));

    // Same attack on a record OTHER than the queried one: still rejected —
    // divergence is detected regardless of whether the client's index is hit.
    var tampered2 = run;
    tampered2.db_bytes[9 * t_record_len] ^= 0x01;
    try V.answer(1, &tampered2.q.shares[1], tampered2.database(), &tampered2.va[1], &tampered2.ta[1]);
    tampered2.db_bytes = run.db_bytes;
    try testing.expectError(error.AnswerRejected, tampered2.reconstruct(&got));
}

test "ATTACK NOT CAUGHT: both servers agreeing on the same wrong database is ACCEPTED" {
    // The documented limitation, asserted so it cannot be over-claimed away:
    // the MAC binds the answer to the database the two servers JOINTLY used.
    // If both replicas hold the same modified database and both answer
    // honestly over it, the transcript is self-consistent and the client
    // accepts the modified record. Detecting THIS requires a digest of the
    // authentic database (authenticated PIR) — a different protocol, scoped
    // out in SPEC.md.
    var run = try Run.init(2, 2009);
    var got: [t_record_len]u8 = undefined;

    run.db_bytes[2 * t_record_len] ^= 0x01; // both servers see the same DB'
    for (0..2) |b| {
        try V.answer(@intCast(b), &run.q.shares[b], run.database(), &run.va[b], &run.ta[b]);
    }
    try run.reconstruct(&got); // accepted…
    try testing.expectEqualSlices(u8, try run.database().record(2), &got); // …and it IS DB'[2]
    try testing.expect(got[0] != fillDbByte(2)); // which differs from the authentic record
}

/// first byte of the authentic record `x` under `fillDb` — recomputed
/// independently so the previous test's last assertion does not depend on the
/// mutated buffer.
fn fillDbByte(x: usize) u8 {
    var h: [32]u8 = undefined;
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, x, .little);
    std.crypto.hash.sha2.Sha256.hash(&buf, &h, .{});
    return h[0];
}

test "ATTACK NOT CAUGHT: colluding servers that recover m forge undetectably" {
    // The other documented limitation: m's secrecy is the DPF's β-hiding, so
    // two servers that pool their tag keys evaluate both and read off (i, m)
    // — the same full-domain scan that already recovers i in the base
    // protocol. With m in hand, e_t = m·e_v passes the check by construction.
    // Collusion was already total privacy loss; it is total integrity loss
    // too, and this test keeps that from being papered over.
    const run = try Run.init(8, 2010);
    var got: [t_record_len]u8 = undefined;

    // The colluding pair knows m AND i (simulated by reading the client's
    // secret — which is exactly what evaluating both keys over the domain
    // yields). Both are needed: the tag compensation is m·(e_v − δ·2^{8L})
    // where δ is the carry of the value word's mod-2^{8L} wrap, and computing
    // δ requires knowing record[i]'s word — one more thing only colluders
    // have. (A single malicious server would have to guess δ as well as m.)
    const m = run.q.secret.m;
    const e_v: V.Word = 0xdeadbeef;
    const w0: V.Word = V.Value.wordAt(try run.database().record(8), 0);
    const carry = @addWithOverflow(w0, e_v)[1];
    const wrap: V.TagWord = @as(V.TagWord, carry) << @bitSizeOf(V.Word);
    var tampered = run;
    tampered.va[1][0] +%= e_v;
    tampered.ta[1][0] +%= m *% (@as(V.TagWord, e_v) -% wrap);
    try tampered.reconstruct(&got); // accepted
    var honest: [t_record_len]u8 = undefined;
    try run.reconstruct(&honest);
    try testing.expect(!std.mem.eql(u8, &got, &honest)); // and the record is wrong
}

test "ATTACK: the top-bit ring forgery — deterministic at S=0, stopped by the slack" {
    // Part 1, the arithmetic fact that makes S=0 a compile error rather than a
    // parameter: in the UN-widened ring, m·2^(8L−1) == 2^(8L−1) for EVERY odd
    // m. An attacker flips the value's top bit and adds 2^(8L−1) to the tag —
    // no knowledge of m required, success probability 1. Demonstrated over
    // many m rather than asserted in prose.
    var i: u64 = 0;
    while (i < 64) : (i += 1) {
        var mac = detMac(V.tag_word_len, 3000 + i);
        mac[0] |= 1;
        const m_narrow: V.Word = @truncate(std.mem.readInt(V.TagWord, &mac, .little));
        const top: V.Word = @as(V.Word, 1) << (@bitSizeOf(V.Word) - 1);
        try testing.expectEqual(top, m_narrow *% top); // the S=0 check would accept
    }

    // Part 2: the same attack against the widened check. The compensating tag
    // error would have to be m·2^(8L−1) mod 2^(8(L+S)) — whose value depends
    // on 8S+1 secret bits of m — and the attacker's best m-independent guess
    // (the S=0 winner, zero-extended) fails for every tested m.
    i = 0;
    while (i < 64) : (i += 1) {
        const run = try Run.init(5, 4000 + i);
        var got: [t_record_len]u8 = undefined;
        var tampered = run;
        tampered.va[1][0] +%= @as(V.Word, 1) << (@bitSizeOf(V.Word) - 1);
        tampered.ta[1][0] +%= @as(V.TagWord, 1) << (@bitSizeOf(V.Word) - 1);
        try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));
    }
}

test "ATTACK: querying past the database rejects — honest all-zero is indistinguishable from zeroing" {
    // The base layer defines index-in-domain-but-past-the-database as an
    // all-zero reconstruction. Here the presence word reconstructs to 0 ≠ m,
    // so the verified layer rejects — deliberately: accepting it would
    // re-open the coordinated-zeroing forgery as "maybe I queried a hole".
    const run = try Run.init(t_count + 2, 2011); // 12 <= 14 < 16: in-domain, unpopulated
    var got: [t_record_len]u8 = undefined;
    try testing.expectError(error.AnswerRejected, run.reconstruct(&got));
}

// ── EXACT: privacy is not degraded by the integrity layer ─────────────────

test "EXACT: bundled share length is a constant — independent of index AND of m" {
    // The first place the secret could leak is a length. share_len is
    // comptime, but assert the serialized bytes really are that long for
    // extreme indices and extreme m values.
    var wire: [V.share_len]u8 = undefined;
    for ([_]usize{ 0, 7, 15 }) |i| {
        for ([_]u64{ 1, 500, 999 }) |mt| {
            var q: V.Query = undefined;
            try V.query(
                i,
                &detMac(V.tag_word_len, mt),
                &detSeed(mt * 4 + 0),
                &detSeed(mt * 4 + 1),
                &detSeed(mt * 4 + 2),
                &detSeed(mt * 4 + 3),
                &q,
            );
            V.shareToBytes(&q.shares[0], &wire); // compile-time length check IS the assertion
            V.shareToBytes(&q.shares[1], &wire);
        }
    }
}

test "EXACT: with seeds fixed, varying m changes ONLY the tag key's final output CW" {
    // Locates the m-dependence of a share, the way the base battery locates
    // the index-dependence of the level-1 seed CW: everything in the bundle
    // except the tag DPF's final output correction word is byte-identical
    // across m values. So m's entire footprint in a server's view is one
    // PRG-masked ring element — its secrecy is exactly the DPF's β-hiding,
    // resting on the PRG like the index's own privacy. Also asserts the final
    // CW is not m verbatim for these cases (it is β masked by the two leaves'
    // convert values — pseudorandom, not a plaintext copy).
    const s = [4]fss.prg.Seed{ detSeed(51), detSeed(52), detSeed(53), detSeed(54) };
    const index = 6;

    var qa: V.Query = undefined;
    try V.query(index, &detMac(V.tag_word_len, 61), &s[0], &s[1], &s[2], &s[3], &qa);
    var qb: V.Query = undefined;
    try V.query(index, &detMac(V.tag_word_len, 62), &s[0], &s[1], &s[2], &s[3], &qb);
    try testing.expect(qa.secret.m != qb.secret.m); // distinct m, or the test is vacuous

    for (0..2) |b| {
        var wa: [V.share_len]u8 = undefined;
        var wb: [V.share_len]u8 = undefined;
        V.shareToBytes(&qa.shares[b], &wa);
        V.shareToBytes(&qb.shares[b], &wb);
        // Everything up to the final tag CW is identical…
        const final_off = V.share_len - V.tag_word_len;
        try testing.expectEqualSlices(u8, wa[0..final_off], wb[0..final_off]);
        // …the final CW differs (it is where β lives)…
        try testing.expect(!std.mem.eql(u8, wa[final_off..], wb[final_off..]));
        // …and neither is the m value in the clear.
        var m_bytes_a: [V.tag_word_len]u8 = undefined;
        var m_bytes_b: [V.tag_word_len]u8 = undefined;
        std.mem.writeInt(V.TagWord, &m_bytes_a, qa.secret.m, .little);
        std.mem.writeInt(V.TagWord, &m_bytes_b, qb.secret.m, .little);
        try testing.expect(!std.mem.eql(u8, wa[final_off..], &m_bytes_a));
        try testing.expect(!std.mem.eql(u8, wb[final_off..], &m_bytes_b));
    }
}

test "EXACT: for a fixed tampering, the reject verdict is identical for EVERY queried index" {
    // The selective-failure question: does the abort event tell the adversary
    // anything about i? For any m-independent tampering the verdict is reject
    // for every index (up to the 2^(1−8S) soundness error — and these are
    // deterministic seeds, so here it is reject for ALL of them, asserted).
    // Contrast the hash-in-the-record design SPEC.md rejects, where the
    // adversary constructs a tampering that passes exactly when i == x* and
    // the abort bit is a 1-of-N index test.
    var got: [t_record_len]u8 = undefined;
    for (0..t_count) |i| {
        // Fresh seeds and m per query (as the protocol requires); only the
        // TAMPERING is held fixed across indices — that is the adversary's
        // fixed, m-independent strategy whose verdict must not vary with i.
        const run = try Run.init(i, 5000 + i);
        var tampered = run;
        tampered.va[0][0] +%= 1; // the fixed deviation
        try testing.expectError(error.AnswerRejected, tampered.reconstruct(&got));
    }
}

test "F1: two-word (E,G) tampering is a carry-coupled selective-failure oracle at the S=1 floor" {
    // The two-word companion to the SINGLE-word guard test above, and the
    // reason that one cannot see F1. The single-word test tampers ONE value
    // word; for a single word the two carry hypotheses are provably
    // equiprobable, so its verdict genuinely cannot depend on `record[i]` and
    // it can never exhibit a selective-failure channel. This test tampers TWO
    // value words with the SAME error `E` and the SAME tag guess `G`, which is
    // where the channel lives.
    //
    // Derivation (SPEC.md §"The exact security statement", two-word bullet).
    // Accepting value word `j` requires `G ≡ m·(E − δ_j·2^{8L}) (mod 2^{8(L+S)})`,
    // where `δ_j ∈ {0,1}` is the carry of the value word's mod-`2^{8L}` wrap —
    // here `δ_j = 1` iff `word_j(record[i]) + E ≥ 2^{8L}`. With the SAME (E,G)
    // at two words, both accept-conditions subtract to
    // `m·2^{8L}·(δ_{j1} − δ_{j2}) ≡ 0`, and for odd (hence invertible) `m` with
    // `S ≥ 1` that holds iff `δ_{j1} = δ_{j2}`. So:
    //   • carries EQUAL   → accept whenever the single common condition on `m`
    //                       is met: a ~2^{-8S} event over fresh `m` (STRICTLY
    //                       positive, and observable at the S=1 floor);
    //   • carries UNEQUAL → NO odd `m` can satisfy both words → CONCLUSIVE,
    //                       deterministic reject, independent of `m`.
    // The two carries are deterministic functions of `record[i]`, so the
    // accept/reject distribution is a chosen threshold predicate on the record
    // — the selective-failure oracle the single-word test is blind to.
    //
    // This is asserted at the PERMITTED floor `S=1`, which is the entire point:
    // at the recommended `S=8` the equal-carry accept rate is 2^{-63} and this
    // test could not observe it in any feasible query budget — that S is a
    // *privacy* parameter, not only the integrity knob, is exactly what makes
    // the low end worth pinning here rather than describing in prose.
    const LowS = Verified(4, 4, 1); // S=1 floor; L=4 ⇒ a value word is u32
    const record_len = 8; // exactly two value words, no partial tail
    const E: LowS.Word = @as(LowS.Word, 1) << (@bitSizeOf(LowS.Word) - 1); // 2^31
    // G must be a multiple of 2^{8L-... } that some odd m can hit; the audit's
    // reproducer value 2^{8L-1}·0x55 gives the ~2^{-8} equal-carry accept rate.
    const G: LowS.TagWord = @as(LowS.TagWord, 0x55) << (@bitSizeOf(LowS.Word) - 1);

    // A 2-record database with KNOWN word contents so the carries are pinned,
    // not reverse-engineered from a hash fill.
    var db_bytes: [2 * record_len]u8 = undefined;
    // record 0 — both words top-bit CLEAR ⇒ δ = (0,0): carries EQUAL.
    std.mem.writeInt(LowS.Word, db_bytes[0..4], 0x11111111, .little);
    std.mem.writeInt(LowS.Word, db_bytes[4..8], 0x22222222, .little);
    // record 1 — word0 top-bit SET, word1 CLEAR ⇒ δ = (1,0): carries UNEQUAL.
    std.mem.writeInt(LowS.Word, db_bytes[8..12], 0x91111111, .little);
    std.mem.writeInt(LowS.Word, db_bytes[12..16], 0x22222222, .little);
    const database = try Database.init(&db_bytes, record_len);

    // Assert the premise — that the two records really have the equal/unequal
    // carry structure the derivation needs — so a future edit to the fill can
    // never silently turn this into a test of the wrong thing.
    const eq0 = @addWithOverflow(LowS.Value.wordAt(try database.record(0), 0), E)[1];
    const eq1 = @addWithOverflow(LowS.Value.wordAt(try database.record(0), 1), E)[1];
    const un0 = @addWithOverflow(LowS.Value.wordAt(try database.record(1), 0), E)[1];
    const un1 = @addWithOverflow(LowS.Value.wordAt(try database.record(1), 1), E)[1];
    try testing.expectEqual(eq0, eq1); // record 0: carries equal
    try testing.expect(un0 != un1); // record 1: carries unequal

    const K = 4000; // the audit's per-index budget; ~2^{-8} ⇒ ~16 equal-carry accepts
    var out: [record_len]u8 = undefined;
    var accepts_equal: usize = 0;
    var accepts_unequal: usize = 0;

    for ([_]usize{ 0, 1 }) |index| {
        var k: usize = 0;
        while (k < K) : (k += 1) {
            // Fresh, independent seeds AND `m` per query, exactly as the
            // protocol requires — only the adversary's (E,G) is held fixed.
            const tag = 700_000 + index * K + k;
            var q: LowS.Query = undefined;
            try LowS.query(
                index,
                &detMac(LowS.tag_word_len, tag),
                &detSeed(tag * 4 + 0),
                &detSeed(tag * 4 + 1),
                &detSeed(tag * 4 + 2),
                &detSeed(tag * 4 + 3),
                &q,
            );
            var va: [2][2]LowS.Word = undefined;
            var ta: [2][3]LowS.TagWord = undefined;
            for (0..2) |b| {
                try LowS.answer(@intCast(b), &q.shares[b], database, &va[b], &ta[b]);
            }
            // One malicious server (party 1) adds the SAME error to BOTH value
            // words and the SAME guess to BOTH value-word tags — never the
            // presence word (index 2), which must still reconstruct to m.
            va[1][0] +%= E;
            va[1][1] +%= E;
            ta[1][0] +%= G;
            ta[1][1] +%= G;
            if (LowS.reconstruct(&q.secret, &va[0], &va[1], &ta[0], &ta[1], &out)) |_| {
                if (index == 0) accepts_equal += 1 else accepts_unequal += 1;
            } else |_| {}
        }
    }

    // The derivation, made executable. UNEQUAL carries: a conclusive,
    // deterministic reject — no fresh `m` in the whole budget lets the forgery
    // through. EQUAL carries: strictly positive — the accept is a real,
    // repeatable event at the S=1 floor, i.e. an oracle bit on record content.
    try testing.expectEqual(@as(usize, 0), accepts_unequal);
    try testing.expect(accepts_equal > 0);
}

test "F1: selective_failure_advantage_log2 is the caller's compile-time floor knob" {
    // The floor decision (keep S=1) hands the choice to the deployment via this
    // constant, so pin its meaning: it is 1 − 8·S, matching BOTH the soundness
    // bound and the two-word oracle advantage the test above exhibits.
    try testing.expectEqual(@as(isize, -7), Verified(4, 4, 1).selective_failure_advantage_log2);
    try testing.expectEqual(@as(isize, -15), Verified(4, 4, 2).selective_failure_advantage_log2);
    try testing.expectEqual(@as(isize, -63), Verified(4, 4, 8).selective_failure_advantage_log2);
    // The idiom the doc recommends must actually compile-gate: S=8 satisfies a
    // 2^-63 floor, and the constant is negative-more-is-safer.
    comptime std.debug.assert(Verified(4, 4, 8).selective_failure_advantage_log2 <= -63);
    comptime std.debug.assert(Verified(4, 4, 1).selective_failure_advantage_log2 > -63);
}

test "EXACT: the tag channel's server access order is a function of the record count alone" {
    // F2: the exact emission-order Trace oracle (`privacy_test.zig`'s
    // "EXACT: the multi-index server's record access order…") is applied
    // only to `Mpf.evalEachFullWith`, never to `TagDpf.evalFullWith` — the
    // DPF that drives `Verified.answer`'s tag pass (`:322`). A
    // data-dependent skip conditioned on the evaluated tag share would be
    // arithmetically invisible to every value-comparing test in this file
    // (a skipped term contributes zero to the sum either way) but would
    // leak the query index through which records the server actually
    // touched. Prove the walk itself is unconditional: the sequence of
    // `x` values `TagDpf.evalFullWith` emits is exactly `0, 1, …,
    // count-1`, for both parties, for real tag keys AND for arbitrary
    // hostile bytes reinterpreted as a tag key.
    const Trace = struct {
        xs: []usize,
        n: *usize,
        fn emit(self: @This(), x: usize, _: V.TagWord) void {
            self.xs[self.n.*] = x;
            self.n.* += 1;
        }
    };

    for ([_]usize{ 1, 2, 8, V.domain_size }) |count| {
        var reference: [V.domain_size]usize = undefined;
        var have_reference = false;

        for ([_]usize{ 0, 3, 15 }) |index| {
            var q: V.Query = undefined;
            try V.query(
                index,
                &detMac(V.tag_word_len, index + 900),
                &detSeed(index * 4 + 100),
                &detSeed(index * 4 + 101),
                &detSeed(index * 4 + 102),
                &detSeed(index * 4 + 103),
                &q,
            );
            inline for (.{ 0, 1 }) |party| {
                var xs: [V.domain_size]usize = undefined;
                var n: usize = 0;
                try V.TagDpf.evalFullWith(party, &q.shares[party].tag, count, Trace{ .xs = &xs, .n = &n }, Trace.emit);
                try testing.expectEqual(count, n);
                for (0..count) |x| try testing.expectEqual(x, xs[x]);
                if (have_reference) {
                    try testing.expectEqualSlices(usize, reference[0..count], xs[0..count]);
                } else {
                    @memcpy(reference[0..count], xs[0..count]);
                    have_reference = true;
                }
            }
        }

        // Arbitrary bytes from a hostile client, reinterpreted as a tag key,
        // must not be able to steer the access pattern either.
        var buf: [V.TagDpf.Key.serialized_len]u8 = undefined;
        for (&buf, 0..) |*b, i| b.* = @truncate(i *% 197 +% 31);
        var junk: V.TagDpf.Key = undefined;
        V.TagDpf.Key.fromBytes(&junk, &buf);
        var xs: [V.domain_size]usize = undefined;
        var n: usize = 0;
        try V.TagDpf.evalFullWith(1, &junk, count, Trace{ .xs = &xs, .n = &n }, Trace.emit);
        try testing.expectEqual(count, n);
        try testing.expectEqualSlices(usize, reference[0..count], xs[0..count]);
    }
}

// ── SELF: geometry errors and boundary sweeps ─────────────────────────────

test "SELF: geometry errors are returned, never asserted" {
    const seeds = [4]fss.prg.Seed{ detSeed(0), detSeed(1), detSeed(2), detSeed(3) };
    const mac = detMac(V.tag_word_len, 9);
    var scratch: V.Query = undefined;

    try testing.expectError(
        error.IndexOutOfDomain,
        V.query(16, &mac, &seeds[0], &seeds[1], &seeds[2], &seeds[3], &scratch),
    );
    // seed reuse anywhere in the four — including ACROSS the two channels,
    // where reuse would correlate the value and tag trees
    try testing.expectError(error.SeedReuse, V.query(0, &mac, &seeds[0], &seeds[0], &seeds[2], &seeds[3], &scratch));
    try testing.expectError(error.SeedReuse, V.query(0, &mac, &seeds[0], &seeds[1], &seeds[0], &seeds[3], &scratch));
    try testing.expectError(error.SeedReuse, V.query(0, &mac, &seeds[0], &seeds[1], &seeds[2], &seeds[1], &scratch));

    var q: V.Query = undefined;
    try V.query(0, &mac, &seeds[0], &seeds[1], &seeds[2], &seeds[3], &q);
    var db_bytes: [t_count * t_record_len]u8 = undefined;
    fillDb(&db_bytes, t_record_len);
    const database = try Database.init(&db_bytes, t_record_len);

    var va: [2]V.Word = undefined;
    var ta: [3]V.TagWord = undefined;
    try testing.expectError(error.AnswerLengthMismatch, V.answer(0, &q.shares[0], database, va[0..1], &ta));
    try testing.expectError(error.AnswerLengthMismatch, V.answer(0, &q.shares[0], database, &va, ta[0..2]));

    var sc_v: V.Share = undefined;
    try testing.expectError(error.ShareLengthMismatch, V.shareFromBytes(&sc_v, &@as([3]u8, @splat(0))));
    try testing.expectError(
        error.ShareLengthMismatch,
        V.shareFromBytes(&sc_v, &@as([V.share_len + 1]u8, @splat(0))),
    );

    var rec: [t_record_len]u8 = undefined;
    try testing.expectError(
        error.AnswerLengthMismatch,
        V.reconstruct(&q.secret, va[0..1], &va, &ta, &ta, &rec),
    );
    try testing.expectError(
        error.AnswerLengthMismatch,
        V.reconstruct(&q.secret, &va, &va, ta[0..2], &ta, &rec),
    );
    // each tag operand is checked on its own
    try testing.expectError(
        error.AnswerLengthMismatch,
        V.reconstruct(&q.secret, &va, &va, &ta, ta[0..2], &rec),
    );
    var buf: [7]u8 = undefined;
    try testing.expectError(
        error.AnswerLengthMismatch,
        V.reconstructFromBytes(&q.secret, &buf, &buf, &buf, &buf, &rec),
    );
}

test "EXACT: each channel's keys carry that channel's own seeds" {
    // Mutation run: seeding the tag DPF with the VALUE seed `sv0`
    // kept every test green (the protocol stays correct), while handing
    // server 0 two keys with the same root seed — the cross-channel reuse
    // `query`'s SeedReuse check exists to refuse from the caller.
    const seeds = [4]fss.prg.Seed{ detSeed(40), detSeed(41), detSeed(42), detSeed(43) };
    var q: V.Query = undefined;
    try V.query(3, &detMac(V.tag_word_len, 40), &seeds[0], &seeds[1], &seeds[2], &seeds[3], &q);
    for (0..2) |b| {
        try testing.expectEqualSlices(u8, &seeds[b], &q.shares[b].value.seed);
        try testing.expectEqualSlices(u8, &seeds[2 + b], &q.shares[b].tag.seed);
    }
}

test "SELF: exhaustive length sweep over the verified untrusted boundaries" {
    // The house discipline: exactly the right length accepted, every other
    // length rejected — both directions, so a reject-everything parser cannot
    // pass. Small ranges keep it fast; the stride logic has no size-dependent
    // branches beyond these.
    const W = Verified(3, 2, 2); // tag_word_len 4 keeps the sweep small
    const sec = W.Secret{ .m = 12345 | 1 };
    var v: [16]u8 = undefined;
    var t: [24]u8 = undefined;
    for (&v, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
    for (&t, 0..) |*b, i| b.* = @truncate(i * 11 + 3);
    var rec: [8]u8 = undefined;

    for (0..v.len + 1) |lv| for (0..t.len + 1) |lt| for (0..rec.len + 1) |rl| {
        const per = W.Value.answerWords(rl);
        const v_need = per * 2;
        const t_need = (per + 1) * 4;
        const r = W.reconstructFromBytes(&sec, v[0..lv], v[0..lv], t[0..lt], t[0..lt], rec[0..rl]);
        if (lv == v_need and lt == t_need) {
            // geometry accepted; the MAC verdict on garbage bytes is
            // (almost always) a reject, but it must be THE reject error,
            // never a length error or a panic
            r catch |e| try testing.expectEqual(error.AnswerRejected, e);
        } else {
            try testing.expectError(error.AnswerLengthMismatch, r);
        }
    };

    var big: [W.share_len + 8]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @truncate(i);
    for (0..big.len + 1) |n| {
        var sh: W.Share = undefined;
        const r = W.shareFromBytes(&sh, big[0..n]);
        if (n == W.share_len) {
            try r;
        } else {
            try testing.expectError(error.ShareLengthMismatch, r);
        }
    }

    var words: [4]W.TagWord = undefined;
    for (0..t.len + 1) |lt| for (0..words.len + 1) |ow| {
        const r = W.tagAnswerFromBytes(t[0..lt], words[0..ow]);
        if (lt == ow * 4) try r else try testing.expectError(error.AnswerLengthMismatch, r);
    };
}

// ── fuzz: the untrusted boundaries ────────────────────────────────────────

const FuzzVer = Verified(6, 4, 4);

/// Eight octets of little-endian tail, for the `smith.value(u64)` knobs the
/// harnesses read after their slices — see `pir.zig`'s `seedTail`.
fn seedTail(store: []u8, at: usize, v: u64) usize {
    std.mem.writeInt(u64, store[at..][0..8], v, .little);
    return at + 8;
}

/// One honest `FuzzVer` run, at the geometry the fuzz corpora use: a 6-bit
/// domain, 4-octet words, 4 octets of tag slack, 8 records of 6 octets.
///
/// ⛔ Everything positive in the two corpora below has to come from here.
/// A verified answer bundle is four buffers whose ring sums have to satisfy
/// `Σt = m·Σv` word by word plus the presence word; no literal can be written
/// that passes that, and the odds of drawing one are 2^-64 per seed. Without
/// it a corpus can only ever exercise the refusals.
const FuzzRun = struct {
    db_bytes: [48]u8 = undefined,
    q: FuzzVer.Query = undefined,
    v: [2][8]u8 = undefined, // 2 value words × 4 octets
    t: [2][24]u8 = undefined, // 3 tag words × 8 octets
    share: [FuzzVer.share_len]u8 = undefined,

    const record_len: usize = 6;
    const index: usize = 5;

    fn build(self: *FuzzRun, tag: u64) void {
        fillDb(&self.db_bytes, record_len);
        const database = Database.init(&self.db_bytes, record_len) catch unreachable;
        FuzzVer.query(
            index,
            &detMac(FuzzVer.tag_word_len, tag),
            &detSeed(tag *% 4 + 0),
            &detSeed(tag *% 4 + 1),
            &detSeed(tag *% 4 + 2),
            &detSeed(tag *% 4 + 3),
            &self.q,
        ) catch unreachable;
        FuzzVer.shareToBytes(&self.q.shares[0], &self.share);
        for (0..2) |p| {
            var va: [2]FuzzVer.Word = undefined;
            var ta: [3]FuzzVer.TagWord = undefined;
            FuzzVer.answer(@intCast(p), &self.q.shares[p], database, &va, &ta) catch unreachable;
            FuzzVer.Value.answerToBytes(&va, &self.v[p]) catch unreachable;
            FuzzVer.tagAnswerToBytes(&ta, &self.t[p]) catch unreachable;
        }
    }
};

const VerShareCorpus = struct {
    store: [4096]u8 = undefined,
    used: usize = 0,
    entries: [6][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *VerShareCorpus, frame: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = self.store[self.used..][0..sd.len];
        self.used += sd.len;
        self.n += 1;
    }

    fn build(self: *VerShareCorpus) []const []const u8 {
        var run: FuzzRun = .{};
        run.build(2718);
        var a = run.share;
        self.push(&a);
        var b: [FuzzVer.share_len]u8 = undefined;
        FuzzVer.shareToBytes(&run.q.shares[1], &b);
        self.push(&b);
        // One octet off inside the TAG half of the bundle — the half a
        // value-only corpus would never touch, and the half `m` is hidden in.
        a[FuzzVer.share_len - 4] ^= 0x08;
        self.push(&a);
        // ⛔ Truncated to the VALUE half's length: the bundle is value key ‖
        // tag key with no separator, so this is the confusion the single
        // accepted length has to catch.
        self.push(b[0..FuzzVer.Value.share_len]);
        self.push(&@as([FuzzVer.share_len]u8, @splat(0)));
        self.push("");
        return self.entries[0..self.n];
    }
};

fn fuzzVerShareFromBytes(_: void, smith: *std.testing.Smith) !void {
    var buf: [FuzzVer.share_len + 8]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` + a ranged length: the latter
    // gave `len == 0` on every input and `shareFromBytes` accepts exactly one
    // length, so this target had returned `ShareLengthMismatch` every round it
    // ever ran, with the bundle sitting unread in `buf`.
    const len: usize = smith.slice(&buf);
    var share: FuzzVer.Share = undefined;
    FuzzVer.shareFromBytes(&share, buf[0..len]) catch return;
    var out: [FuzzVer.share_len]u8 = undefined;
    FuzzVer.shareToBytes(&share, &out);
    std.mem.doNotOptimizeAway(&out);
}
test "fuzz verified shareFromBytes never panics" {
    var corpus: VerShareCorpus = .{};
    try std.testing.fuzz({}, fuzzVerShareFromBytes, .{ .corpus = corpus.build() });
}

test "corpus: every verified share seed reaches the parser, and the counts are pinned" {
    var corpus: VerShareCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var seen: [6][FuzzVer.share_len]u8 = undefined;
    var distinct: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [FuzzVer.share_len + 8]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var share: FuzzVer.Share = undefined;
        FuzzVer.shareFromBytes(&share, buf[0..len]) catch continue;
        accepted += 1;
        var out: [FuzzVer.share_len]u8 = undefined;
        FuzzVer.shareToBytes(&share, &out);
        var known = false;
        for (seen[0..distinct]) |prev| {
            if (std.mem.eql(u8, &prev, &out)) known = true;
        }
        if (!known) {
            seen[distinct] = out;
            distinct += 1;
        }
    }
    try testing.expectEqual(entries.len - 1, nonempty);
    try testing.expectEqual(@as(usize, 4), accepted);
    try testing.expectEqual(@as(usize, 4), distinct);
}

/// ⛔ A target `check-fuzz-reach` does NOT name and that was dead all the same.
/// Its first draw is a faithful `smith.bytes` into a fixed-size buffer, the
/// shape the gate calls healthy — but `bytes` consumes `@min(share_len,
/// in.len)` octets, so with no corpus the input was exhausted right there and
/// every later draw returned its minimum: `db_bytes` all zero, `record_len` 1,
/// `record_count` 1, `party` 0. One 1-octet record, server 0, an all-zero
/// bundle, on every round for ever. Reported as a gate gap, not fixed quietly.
///
/// Seed layout: `share_len` raw octets (no header — `bytes` reads none), then
/// a slice seed for the database, then record_len, record_count and party as
/// eight-octet little-endian words.
const VerAnswerCorpus = struct {
    store: [8192]u8 = undefined,
    scratch: [96]u8 = undefined,
    used: usize = 0,
    entries: [5][]const u8 = undefined,
    n: usize = 0,

    fn push(
        self: *VerAnswerCorpus,
        key: []const u8,
        db_len: usize,
        record_len: u64,
        record_count: u64,
        party: u64,
    ) void {
        const start = self.used;
        @memcpy(self.store[start..][0..key.len], key);
        var at = start + key.len;
        at += testkit.fuzz.seedInto(self.store[at..], self.scratch[0..db_len]).len;
        // ⚠ The harness reads these as `1 + value % N`, so what goes into the
        // seed is one less than the geometry the entry means. Written out
        // rather than inlined: the first version of this corpus passed the
        // geometry straight through and every seed silently described a
        // DIFFERENT database than its comment claimed.
        at = seedTail(&self.store, at, record_len - 1);
        at = seedTail(&self.store, at, record_count - 1);
        at = seedTail(&self.store, at, party);
        self.entries[self.n] = self.store[start..at];
        self.used = at;
        self.n += 1;
    }

    fn build(self: *VerAnswerCorpus) []const []const u8 {
        for (&self.scratch, 0..) |*b, i| b.* = @truncate(i *% 13 +% 5);
        var run: FuzzRun = .{};
        run.build(9090);
        var a: [FuzzVer.share_len]u8 = undefined;
        var b: [FuzzVer.share_len]u8 = undefined;
        FuzzVer.shareToBytes(&run.q.shares[0], &a);
        FuzzVer.shareToBytes(&run.q.shares[1], &b);
        self.push(&a, 48, 6, 8, 0);
        self.push(&b, 48, 6, 8, 1); // the party-1 half, never run before
        self.push(&a, 40, 5, 8, 0); // record_len not a whole word
        self.push(&b, 96, 12, 8, 1); // the widest geometry that fits
        // The geometry the collapsed harness ran, kept rather than replaced.
        self.push(&@as([FuzzVer.share_len]u8, @splat(0)), 1, 1, 1, 0);
        return self.entries[0..self.n];
    }
};

fn fuzzVerAnswerHostileShare(_: void, smith: *std.testing.Smith) !void {
    // The whole verified server path on a hostile bundle: parse, then compute
    // BOTH channels' answers with arbitrary key material.
    var key_buf: [FuzzVer.share_len]u8 = undefined;
    smith.bytes(&key_buf);
    var share: FuzzVer.Share = undefined;
    FuzzVer.shareFromBytes(&share, &key_buf) catch return;

    var db_bytes: [96]u8 = undefined;
    const db_len: usize = smith.slice(&db_bytes);
    // ⚠ `value(u64)` and a `%`, never a ranged draw: see `VerAnswerCorpus`.
    const record_len: usize = @intCast(1 + smith.value(u64) % 12);
    const record_count: usize = @intCast(1 + smith.value(u64) % 8);
    const used = @min(db_len, record_len * record_count);
    const database = Database.init(db_bytes[0..used], record_len) catch return;
    const party: u1 = @truncate(smith.value(u64));

    var va: [3]FuzzVer.Word = undefined;
    var ta: [4]FuzzVer.TagWord = undefined;
    const per = FuzzVer.Value.answerWords(record_len);
    try FuzzVer.answer(party, &share, database, va[0..per], ta[0 .. per + 1]);

    var wire: [4 * FuzzVer.tag_word_len]u8 = undefined;
    try FuzzVer.tagAnswerToBytes(ta[0 .. per + 1], wire[0 .. (per + 1) * FuzzVer.tag_word_len]);
}
test "fuzz verified answer over a hostile share never panics" {
    var corpus: VerAnswerCorpus = .{};
    try std.testing.fuzz({}, fuzzVerAnswerHostileShare, .{ .corpus = corpus.build() });
}

test "corpus: the verified hostile-share seeds reach both parties, counts pinned" {
    // `party1` is the second number: with the collapsed draws `party` was 0 on
    // every round, so one of the two servers' arithmetic — in BOTH the value
    // and the tag channel — had never been executed by this harness.
    var corpus: VerAnswerCorpus = .{};
    const entries = corpus.build();
    var answered: usize = 0;
    var party1: usize = 0;
    var records: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var key_buf: [FuzzVer.share_len]u8 = undefined;
        smith.bytes(&key_buf);
        var share: FuzzVer.Share = undefined;
        FuzzVer.shareFromBytes(&share, &key_buf) catch continue;
        var db_bytes: [96]u8 = undefined;
        const db_len: usize = smith.slice(&db_bytes);
        const record_len: usize = @intCast(1 + smith.value(u64) % 12);
        const record_count: usize = @intCast(1 + smith.value(u64) % 8);
        const used = @min(db_len, record_len * record_count);
        const database = Database.init(db_bytes[0..used], record_len) catch continue;
        const party: u1 = @truncate(smith.value(u64));
        if (party == 1) party1 += 1;
        var va: [3]FuzzVer.Word = undefined;
        var ta: [4]FuzzVer.TagWord = undefined;
        const per = FuzzVer.Value.answerWords(record_len);
        try FuzzVer.answer(party, &share, database, va[0..per], ta[0 .. per + 1]);
        answered += 1;
        records += database.count();
    }
    try testing.expectEqual(entries.len, answered);
    try testing.expectEqual(@as(usize, 2), party1);
    try testing.expectEqual(@as(usize, 33), records);
}

/// Seeds for `fuzzVerReconstruct`: four `testkit.fuzz` slice seeds (v0, v1,
/// t0, t1) and then two eight-octet little-endian words, `record_len` and the
/// client's MAC scalar `m`.
///
/// ⛔ Only a real run can produce a bundle that VERIFIES, and without one this
/// target could only ever have exercised the length checks. It could not even
/// do that: with `bytes` + ranged lengths every draw was the range minimum, so
/// all four buffers were length 0, `record_len` was 0 and `m` was 1 — and
/// `record_len` 0 still needs a presence word, `t_need = 8`, so the target
/// returned `AnswerLengthMismatch` on the first check on every round it ever
/// ran. The integrity comparison this whole layer exists for had never
/// executed.
const VerReconCorpus = struct {
    store: [8192]u8 = undefined,
    used: usize = 0,
    entries: [7][]const u8 = undefined,
    n: usize = 0,
    run: FuzzRun = .{},

    fn push(
        self: *VerReconCorpus,
        v0: []const u8,
        v1: []const u8,
        t0: []const u8,
        t1: []const u8,
        rl: u64,
        m: u64,
    ) void {
        const start = self.used;
        var at = start + testkit.fuzz.seedInto(self.store[start..], v0).len;
        at += testkit.fuzz.seedInto(self.store[at..], v1).len;
        at += testkit.fuzz.seedInto(self.store[at..], t0).len;
        at += testkit.fuzz.seedInto(self.store[at..], t1).len;
        at = seedTail(&self.store, at, rl);
        at = seedTail(&self.store, at, m);
        self.entries[self.n] = self.store[start..at];
        self.used = at;
        self.n += 1;
    }

    fn build(self: *VerReconCorpus) []const []const u8 {
        self.run.build(4321);
        const r = &self.run;
        const m: u64 = r.q.secret.m;
        const rl = FuzzRun.record_len;
        // The honest bundle: verifies, and reconstructs the database's record.
        self.push(&r.v[0], &r.v[1], &r.t[0], &r.t[1], rl, m);
        // ⭐ The three forgeries the tag channel exists to catch, none of which
        // any length check can see. Each must come back `AnswerRejected`.
        var vt = r.v[0]; // a tampered VALUE answer
        vt[2] ^= 0x10;
        self.push(&vt, &r.v[1], &r.t[0], &r.t[1], rl, m);
        var tt = r.t[0]; // a tampered TAG answer
        tt[9] ^= 0x01;
        self.push(&r.v[0], &r.v[1], &tt, &r.t[1], rl, m);
        // The right bundle under the wrong secret — a client that kept `m`
        // from another query, or a wiped one.
        self.push(&r.v[0], &r.v[1], &r.t[0], &r.t[1], rl, m ^ 0x2);
        // The length refusals: a tag answer one octet short, and the
        // presence-word-only case.
        self.push(&r.v[0], &r.v[1], &r.t[0], r.t[1][0..23], rl, m);
        // ⛔ The all-zero input the collapsed harness ran on every round: it
        // does NOT succeed here, it fails the tag length check, which is why
        // "accepted" was never the number to look at for this target.
        self.push("", "", "", "", 0, 1);
        // The widest geometry: 24-octet records, 6 value words, 7 tag words.
        const wide_v = @as([24]u8, @splat(0x33));
        const wide_t = @as([56]u8, @splat(0x77));
        self.push(&wide_v, &wide_v, &wide_t, &wide_t, 24, 0xdead_beef_dead_beef);
        return self.entries[0..self.n];
    }
};

fn fuzzVerReconstruct(_: void, smith: *std.testing.Smith) !void {
    // Four independently attacker-chosen buffers with attacker-chosen lengths
    // plus an attacker-chosen record length and an attacker-chosen "secret" —
    // the client-side boundary. Must reject or verify, never panic.
    var v0: [64]u8 = undefined;
    var v1: [64]u8 = undefined;
    var t0: [96]u8 = undefined;
    var t1: [96]u8 = undefined;
    // ⚠ Four `smith.slice` calls, then the two knobs as full-width `value`
    // draws — never `bytes` followed by ranged lengths. See `VerReconCorpus`.
    const lv0: usize = smith.slice(&v0);
    const lv1: usize = smith.slice(&v1);
    const lt0: usize = smith.slice(&t0);
    const lt1: usize = smith.slice(&t1);
    const record_len: usize = @intCast(smith.value(u64) % 25);
    const m: FuzzVer.TagWord = smith.value(FuzzVer.TagWord) | 1;
    var rec: [24]u8 = undefined;

    FuzzVer.reconstructFromBytes(
        &.{ .m = m },
        v0[0..lv0],
        v1[0..lv1],
        t0[0..lt0],
        t1[0..lt1],
        rec[0..record_len],
    ) catch return;
}
test "fuzz verified reconstruct never panics" {
    var corpus: VerReconCorpus = .{};
    try std.testing.fuzz({}, fuzzVerReconstruct, .{ .corpus = corpus.build() });
}

test "corpus: the verified reconstruct seeds carry real bundles, counts pinned" {
    // ⛔ `verified` alone is not the reach number and neither is "accepted":
    // the second number is `rejected`, the count of seeds that got PAST both
    // length checks and were turned away by the integrity comparison itself.
    // No degenerate input can produce it — the empty bundle dies at the tag
    // length check — so it is the one that says the tag channel ran.
    var corpus: VerReconCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var verified: usize = 0;
    var rejected: usize = 0;
    var honest_ok: usize = 0;
    var record_len_nonzero: usize = 0;
    var m_beyond_min: usize = 0;
    var widest_record: usize = 0;
    const want = corpus.run.db_bytes[FuzzRun.index * FuzzRun.record_len ..][0..FuzzRun.record_len];
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var v0: [64]u8 = undefined;
        var v1: [64]u8 = undefined;
        var t0: [96]u8 = undefined;
        var t1: [96]u8 = undefined;
        const lv0: usize = smith.slice(&v0);
        const lv1: usize = smith.slice(&v1);
        const lt0: usize = smith.slice(&t0);
        const lt1: usize = smith.slice(&t1);
        if (lv0 != 0 and lt0 != 0) nonempty += 1;
        const record_len: usize = @intCast(smith.value(u64) % 25);
        const m: FuzzVer.TagWord = smith.value(FuzzVer.TagWord) | 1;
        // The two knobs drawn after the four frames. `seedTail` writes a whole
        // eight-octet word for each, so they are not exhausted -- but that is a
        // property of the corpus builder, so it is measured here rather than
        // assumed.
        if (record_len != 0) record_len_nonzero += 1;
        if (m != 1) m_beyond_min += 1;
        widest_record = @max(widest_record, record_len);
        var rec: [24]u8 = undefined;
        FuzzVer.reconstructFromBytes(
            &.{ .m = m },
            v0[0..lv0],
            v1[0..lv1],
            t0[0..lt0],
            t1[0..lt1],
            rec[0..record_len],
        ) catch |err| {
            if (err == error.AnswerRejected) rejected += 1;
            continue;
        };
        verified += 1;
        if (record_len == FuzzRun.record_len and std.mem.eql(u8, rec[0..record_len], want)) {
            honest_ok += 1;
        }
    }
    try testing.expectEqual(@as(usize, 6), nonempty);
    try testing.expectEqual(@as(usize, 1), verified);
    try testing.expectEqual(@as(usize, 4), rejected);
    try testing.expectEqual(@as(usize, 1), honest_ok);
    // The two knobs, measured and already alive: `seedTail` writes
    // a full eight-octet word for each, so 6 of the 7 seeds ask for a non-zero
    // record length and 6 carry a secret other than the `| 1` minimum. Pinned
    // as counts so a seed losing its tail — which would collapse every bundle
    // to `record_len = 0` and `m = 1`, and quietly turn the whole corpus into
    // the degenerate case — goes red.
    try testing.expectEqual(@as(usize, 6), record_len_nonzero);
    try testing.expectEqual(@as(usize, 6), m_beyond_min);
    try testing.expectEqual(@as(usize, 24), widest_record);
}

test "Query.wipe destroys the client MAC secret, and a wiped Secret rejects" {
    var run = try Run.init(9, 4711);
    var got: [t_record_len]u8 = undefined;

    // Precondition: an honest run reconstructs, and `m` is really non-zero —
    // without this the assertion below could hold vacuously.
    try run.reconstruct(&got);
    try testing.expect(run.q.secret.m != 0);

    run.q.wipe();

    try testing.expectEqual(@as(V.TagWord, 0), run.q.secret.m);
    // A wiped secret cannot be reused by accident: m = 0 fails the presence
    // word, so every answer rejects.
    try testing.expectError(error.AnswerRejected, run.reconstruct(&got));
}
