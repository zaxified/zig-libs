// SPDX-License-Identifier: MIT

//! pir — two-server Private Information Retrieval as a composition over the
//! `fss` Distributed Point Function.
//!
//! ## The protocol, in the shape this module actually implements it
//!
//! A client wants record `i` of an `N`-record database that **both** servers
//! hold identically, without either server learning `i`.
//!
//! 1. **Client:** `query(i, s0, s1)` runs the DPF's `Gen` for the point
//!    function `f_{i,1}` — value **1** at `i`, `0` everywhere else — producing
//!    two shares. Share 0 goes to server 0, share 1 to server 1, and
//!    **never both to the same server**.
//! 2. **Server `b`:** `answer(b, share, db, out)` evaluates its share at every
//!    index `x < N` and accumulates `share_b(x) · record[x]` into a
//!    record-sized answer.
//! 3. **Client:** `reconstruct(a0, a1, out)` combines the two answers into
//!    record `i`.
//!
//! ## Why the combination is `+` and not `xor`
//!
//! The textbook description of DPF-based PIR says "each server XORs the
//! records its share selects, and the client XORs the two answers". That
//! describes a DPF whose output group is `GF(2)^m` and whose shares are
//! **bits**. `fss`'s DPF is **not** that one: its output group is
//! `Z_{2^{8L}}` (`fss/SPEC.md` §"Output group choice"), so `Eval` returns a
//! full pseudorandom `L`-byte group element, not a selection bit. There is no
//! "the records this share selects" — off-target shares are random values that
//! cancel *in pairs across the two servers*, not zeros.
//!
//! So the composition here is the **inner product in the ring `Z_{2^{8L}}`**:
//! a record is cut into `L`-byte little-endian words, and
//!
//! ```
//! answer_b[j] = Σ_{x<N} Eval(b, k_b, x) ·  word_j(record[x])       (mod 2^{8L})
//! answer_0[j] + answer_1[j]
//!             = Σ_x (Eval(0,k0,x) + Eval(1,k1,x)) · word_j(record[x])
//!             = Σ_x f_{i,1}(x) · word_j(record[x])
//!             = word_j(record[i])
//! ```
//!
//! using nothing but distributivity of multiplication over addition in
//! `Z_{2^{8L}}`. Carries between packed record bytes are harmless because the
//! identity is exact ring arithmetic, not per-byte arithmetic — which is why
//! packing `L` record bytes into one word is a free `L`-fold reduction in
//! multiplications rather than a correctness hazard.
//!
//! **The block ("multi-bit") case is therefore the only case.** Retrieving a
//! whole `record_len`-byte block costs one DPF evaluation per database record
//! regardless of `record_len`; the classic single-*bit* PIR is just
//! `record_len == 1`. Nothing extra had to be built for it.
//!
//! ## ⚠ Two colluding servers learn `i` immediately
//!
//! This is the security model, not a defect, and it is not subtle: `k0` and
//! `k1` share **byte-identical correction words** and differ only in the root
//! seed (`fss/dpf.zig`). Anyone holding both shares evaluates them at every
//! index, adds, and reads off the single index where the sum is non-zero —
//! that index is `i`. Two-server PIR buys index privacy **only** from the
//! assumption that the two servers do not pool their shares. If you cannot
//! justify that assumption operationally (different operators, different
//! jurisdictions, different infrastructure), this protocol gives you nothing.

const std = @import("std");
const lew = @import("lew.zig");
const fss = @import("fss");
const db_mod = @import("db.zig");
const burn = @import("burn.zig");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
/// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");

const Database = db_mod.Database;
const Error = db_mod.Error;

/// Two-server PIR over a `2^domain_bits`-index domain, with the database's
/// records cut into `word_bytes`-byte words.
///
/// - `domain_bits ∈ 1..31` — pick it with `db.domainBitsFor(record_count)`.
///   A domain larger than the database is fine; smaller is `DomainTooSmall`.
/// - `word_bytes ∈ 1..32` — the arithmetic width. Larger is faster (fewer
///   multiplications per record) and does **not** change the answer's size in
///   bytes beyond rounding a record up to a whole number of words. `16` is a
///   good default; `1` gives exactly byte-granular answers.
///
/// Both are compile-time because `fss.Dpf` is: the key layout, the domain
/// index type and the group width are all fixed at compile time.
///
/// Uses `fss`'s DEFAULT PRG (`fss.prg.default`, fixed-key AES,
/// `constant_time = aes.has_hardware_support`). On a target without
/// AES-NI/ARMv8-AES this falls back to a non-constant-time software AES —
/// see `PirWith` to select a PRG explicitly, and `SPEC.md`
/// §"Constant-time PRG selection" for the caveat this matters for (the
/// client's own DPF-key generation touches the query index).
pub fn Pir(comptime domain_bits: usize, comptime word_bytes: usize) type {
    return PirWith(fss.prg.default, domain_bits, word_bytes);
}

/// `Pir` with an explicitly chosen PRG (`fss.prg.Aes128Mmo` or
/// `fss.prg.Sha256Prg`, or any type meeting `fss/prg.zig`'s PRG interface —
/// see `fss.DpfWith`'s own doc comment). The PRG is part of the DPF key
/// format, so `PirWith(A, ...)` and `PirWith(B, ...)` keys are NOT
/// interchangeable, same as `fss.DpfWith` itself.
pub fn PirWith(comptime Prg: type, comptime domain_bits: usize, comptime word_bytes: usize) type {
    return struct {
        /// this single-index protocol, so the nested `Multi` layer can reach
        /// its geometry helpers without restating them
        const Single = @This();

        /// the underlying DPF instantiation — exposed so a caller can reach
        /// `fss`'s own verification oracles (`firstMismatch`, `evalAll`)
        /// without re-deriving the parameters
        pub const Dpf = fss.DpfWith(Prg, domain_bits, word_bytes);

        /// a single ring element: one `word_bytes`-byte chunk of a record
        pub const Word = Dpf.Elem;
        /// the 16-byte root seed `query` needs two of
        pub const Seed = fss.prg.Seed;
        /// one server's query share (a DPF key)
        pub const Share = Dpf.Key;

        /// serialized length of one query share — a compile-time constant,
        /// identical for every index (see `SPEC.md` §"Privacy")
        pub const share_len = Dpf.Key.serialized_len;
        /// number of addressable indices, `2^domain_bits`
        pub const domain_size: usize = Dpf.domain_size;
        /// bytes per ring word
        pub const word_len: usize = word_bytes;

        // ── client: query construction ────────────────────────────────────

        /// Build the two query shares for `index`.
        ///
        /// `s0` and `s1` MUST be freshly drawn, mutually independent,
        /// cryptographically random 16-byte seeds, and MUST NOT be reused for
        /// another query: they are the protocol's only randomness, and the
        /// DPF is deterministic given them. `fss` deliberately keeps them
        /// caller-supplied so neither module needs an entropy source.
        ///
        /// `index` is checked against the *domain*, which is all this
        /// function knows about. It is the caller's job to also keep
        /// `index < db.count()`; querying a valid-but-unpopulated index is not
        /// an error and yields an all-zero reconstruction.
        ///
        /// Writes `.{ share_for_server_0, share_for_server_1 }` through `out`
        /// (never returned: a returned share pair sits in the caller's result
        /// slot, out of reach of the burn).
        pub fn query(index: usize, s0: *const Seed, s1: *const Seed, out: *[2]Share) Error!void {
            return burn.run(burn.query_burn, Error!void, queryBody, .{ index, s0, s1, out });
        }

        fn queryBody(index: usize, s0: *const Seed, s1: *const Seed, out: *[2]Share) Error!void {
            if (index >= domain_size) return error.IndexOutOfDomain;
            // β = 1: the point function is a pure selector. Any other β would
            // scale the retrieved record by β in the ring, which is not what
            // retrieval means.
            const alpha: Dpf.Index = @intCast(index);
            const beta: Dpf.Elem = 1;
            try Dpf.genWithSeeds(&alpha, &beta, s0, s1, out);
        }

        // ── client: keyword lookup ────────────────────────────────────────

        /// The PUBLIC keyword→index map: `SHA-256(keyword)`, first 8 hash
        /// bytes read little-endian, truncated to the low `domain_bits` bits.
        /// `domain_size` is a power of two, so the truncation is exact — no
        /// modulo bias. Total (every byte string maps to some index),
        /// deterministic, and free of any secret-dependent branch: SHA-256
        /// and the mask are data-independent operations, and the map neither
        /// knows nor asks whether the index is occupied.
        ///
        /// This is a convention shared by the database-builder and the
        /// client, not a secret: the builder places the record for keyword
        /// `kw` at index `keywordIndex(kw)` (records should carry their own
        /// key field so a client can check the match locally — the same
        /// "database layout is the caller's" stance as everything in `db.zig`).
        ///
        /// **Collisions are a provisioning obligation, stated exactly** (see
        /// `SPEC.md` §"Keyword lookup"): two keywords may map to one index,
        /// and then only the record the builder placed there is retrievable —
        /// a FALSE NEGATIVE for the losing keyword, discovered locally after
        /// reconstruction, never a privacy leak (nothing branches on it). For
        /// `N` keywords, `P(any collision) ≈ N²/2^(domain_bits+1)`; keep it
        /// below `ε` by choosing `domain_bits ≥ 2·log2(N) + log2(1/ε) − 1`.
        pub fn keywordIndex(keyword: []const u8) usize {
            var h: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(keyword, &h, .{});
            const wide = std.mem.readInt(u64, h[0..8], .little);
            return @intCast(wide & @as(u64, domain_size - 1));
        }

        /// Query by keyword: exactly `query(keywordIndex(keyword), s0, s1)`
        /// and NOTHING else — no existence check, no retry, no probing, no
        /// branch on database contents (this function has no database access
        /// at all). Because the map is total and unconditional, a query for a
        /// missing keyword and a query for a present one are the SAME
        /// mechanical call, so the servers learn nothing from the fact of a
        /// miss — **provided the caller keeps it that way**: never skip the
        /// query for a keyword you "know" is absent, and never re-query on a
        /// local mismatch. One lookup, one query, whatever comes back.
        ///
        /// A missing keyword (empty or never-populated slot) reconstructs to
        /// the slot's content — the builder's filler, or all-zero past the
        /// record count — and the client detects the miss locally by
        /// comparing the record's own key field. See `SPEC.md` §"Keyword
        /// lookup" for the full leakage statement.
        pub fn queryKeyword(keyword: []const u8, s0: *const Seed, s1: *const Seed, out: *[2]Share) Error!void {
            return query(keywordIndex(keyword), s0, s1, out);
        }

        /// Serialize a share for the wire. Fixed length, no header, no length
        /// field — see `SPEC.md` §"The codec has no length fields".
        pub fn shareToBytes(share: *const Share, buf: *[share_len]u8) void {
            share.toBytes(buf);
        }

        /// Parse a share received from a client. **This is the untrusted
        /// boundary**: a server calls it on bytes an arbitrary peer sent.
        /// The only accepted length is exactly `share_len`; every field of the
        /// result is a fixed-width read at a compile-time-known offset, so no
        /// count or length is ever taken from the input.
        ///
        /// A well-formed-length input that is not a real DPF key parses fine
        /// and produces a garbage-but-harmless answer. That is intended:
        /// nothing in two-server PIR lets a server *validate* a share (see
        /// `SPEC.md` §"What this does not do").
        pub fn shareFromBytes(out: *Share, buf: []const u8) Error!void {
            if (buf.len != share_len) return error.ShareLengthMismatch;
            Dpf.Key.fromBytes(out, buf[0..share_len]);
        }

        // ── server: answer computation ────────────────────────────────────

        /// Number of `Word`s in an answer over records of `record_len` bytes.
        pub fn answerWords(record_len: usize) usize {
            // `word_bytes` is comptime and at least 1 (`fss.Dpf` requires it).
            return db_mod.wordsPerRecord(record_len, word_bytes) catch unreachable;
        }

        /// Number of bytes in a serialized answer over `record_len`-byte
        /// records. Note this is `record_len` rounded **up** to a whole word,
        /// so it depends only on the database's geometry — never on which
        /// index was queried.
        pub fn answerBytesLen(record_len: usize) Error!usize {
            return std.math.mul(usize, answerWords(record_len), word_bytes) catch
                error.AnswerLengthMismatch;
        }

        /// Server `party`'s answer to `share`, over the index range
        /// `[lo, hi)` ONLY (`0 <= lo <= hi <= database.count()`, else
        /// `InvalidRange`) — into `out`, which is still
        /// `answerWords(database.record_len)` long, exactly as for `answer`.
        /// A range answer is a PARTIAL SUM over the same record-shaped
        /// accumulator, not one slot per queried index, so shards do not
        /// concatenate — they ADD: summing `T` disjoint ranges' answers word
        /// by word (`accumulate`, ring addition `+%=`) reproduces `answer`'s
        /// full-database result bit-for-bit, by the same distributivity
        /// identity the module doc derives for the single-record vs. block
        /// case (`Σ_x f(x)·rec[x]` splits over any partition of `x`'s range).
        ///
        /// This is `answer`'s server-side **sharding entry point** (audit
        /// finding F4): `answer` costs `O(count())` PRG calls via
        /// `fss.Dpf`'s tree-reuse `evalFullWith`, which only ever starts a
        /// walk at the root and offers a `[0, hi)` PREFIX — a caller wanting
        /// to split that work across `T` cores had no way to seed a walk
        /// anywhere else, so `T` naive full re-walks (discarding
        /// `(T-1)/T` of each) cost `O(T·count())` instead of `O(count())`.
        /// `answerRange` drives `fss.Dpf.evalRangeWith`, which prunes BOTH
        /// edges of the tree walk before their PRG calls: a shard over
        /// `[lo, hi)` costs `O(hi - lo)` PRG calls for its own leaves plus
        /// at most `O(domain_bits)` extra for the two root-to-boundary
        /// descents. `T` disjoint shards covering `[0, count())` therefore
        /// cost at most `O(count() + T·domain_bits)` server work in total —
        /// additive in `T`, not multiplicative — which is what makes
        /// splitting the work across cores worth doing.
        ///
        /// `answer(party, share, database, out)` is defined as exactly
        /// `answerRange(party, share, database, 0, database.count(), out)`
        /// below — the SAME call, not a second parallel implementation, so
        /// there is only one server loop to keep correct and to keep
        /// constant-access-pattern.
        ///
        /// **This module still starts no threads** (`meta.platform = .any`
        /// in `root.zig`): the caller owns the thread pool, if any, and is
        /// free to run `answerRange` for disjoint shards on separate cores
        /// and combine the partial answers with `accumulate` however it
        /// schedules that. `answerRange` itself stays a plain,
        /// single-threaded, reentrant function like everything else here.
        ///
        /// **What sharding does and does not reveal:** `lo`/`hi` are the
        /// CALLER's own work-partitioning choice — public, fixed before the
        /// share is even looked at — never derived from `share` or from
        /// which index the client queried. The access pattern inside one
        /// shard call is a function of `(lo, hi, database)` alone: it
        /// touches records `lo..hi` in ascending order, unconditionally,
        /// with no early exit and no branch on the evaluated share
        /// (`fss.Dpf.evalRangeWith`'s own doc comment states the same
        /// non-dependence at the walk level, and the same "every record in
        /// range influences the result" test this module already has for
        /// `answer` is repeated here for a shard). Two different indices'
        /// shares, evaluated over the identical `[lo, hi)`, make the
        /// identical sequence of record accesses — a worker's assigned
        /// shard therefore tells an observer nothing about `i` beyond the
        /// partitioning the deployment already chose, and per-shard work is
        /// exactly `hi - lo` regardless of `i`, the same way `answer`'s
        /// per-database work is exactly `count()` regardless of `i`.
        pub fn answerRange(party: u1, share: *const Share, database: Database, lo: usize, hi: usize, out: []Word) Error!void {
            if (out.len != answerWords(database.record_len)) return error.AnswerLengthMismatch;
            const n = database.count();
            if (n > domain_size) return error.DomainTooSmall;
            if (lo > hi or hi > n) return error.InvalidRange;

            @memset(out, 0);
            const Ctx = struct { database: Database, out: []Word };
            Dpf.evalRangeWith(party, share, lo, hi, Ctx{ .database = database, .out = out }, struct {
                fn emit(ctx: Ctx, x: usize, sel: Word) void {
                    const rec = ctx.database.record(x) catch unreachable; // x < count()
                    for (ctx.out, 0..) |*w, j| w.* +%= sel *% wordAt(rec, j);
                }
            }.emit) catch unreachable;
        }

        /// Server `party`'s answer to `share`, over `database`, into `out`
        /// (`out.len` must be `answerWords(database.record_len)`).
        ///
        /// Touches **every** record — the DPF walk emits every `x < count()`
        /// exactly once, in order, with no early exit, no data-dependent skip
        /// and no branch on the evaluated share. An index-dependent access
        /// pattern here would leak exactly what the DPF is there to hide, so
        /// this is load-bearing, and there is a test asserting every record
        /// influences the result.
        ///
        /// Exactly `answerRange(party, share, database, 0, database.count(),
        /// out)` — the whole database is the degenerate one-shard case of
        /// range sharding, not a separate code path. See `answerRange`'s doc
        /// comment for the walk this drives (`fss.Dpf.evalRangeWith`, one
        /// walk over the `[0, count())` prefix, ~1 PRG call per record) and
        /// for the sharding this module now exposes on top of it.
        pub fn answer(party: u1, share: *const Share, database: Database, out: []Word) Error!void {
            return answerRange(party, share, database, 0, database.count(), out);
        }

        /// `answerRange` over a slice of records rather than one flat
        /// buffer, for callers whose database is not contiguous. Every
        /// record must have the same length (`RaggedRecords` otherwise —
        /// see `db.zig` for why that is a hard requirement and not a
        /// convenience), and `0 <= lo <= hi <= records.len`.
        ///
        /// **Raggedness is checked over `records[0]` and the shard's own
        /// `[lo, hi)`, not over the whole slice.** `records[0].len` is the
        /// reference length every answer's geometry is derived from, so it
        /// is always read; beyond that a shard validates exactly what it
        /// touches. Scanning all of `records` on every shard call would make
        /// validation `O(T·records.len)` for `T` shards and quietly falsify
        /// `answerRange`'s "additive in `T`, not multiplicative" cost model,
        /// which is the one property sharding exists for. The consequence,
        /// stated so it is a decision rather than an accident: a ragged
        /// record OUTSIDE a shard's range does not fail that shard — it is
        /// never read, and the shard's answer is correct. A full sharded run
        /// covers `[0, count())`, so the union of the shards still rejects
        /// it; `answerSlices` (the one-shard case) still rejects it outright.
        pub fn answerSlicesRange(party: u1, share: *const Share, records: []const []const u8, lo: usize, hi: usize, out: []Word) Error!void {
            if (records.len == 0) return error.EmptyDatabase;
            if (records.len > domain_size) return error.DomainTooSmall;
            const record_len = records[0].len;
            if (record_len == 0) return error.ZeroRecordLen;
            if (out.len != answerWords(record_len)) return error.AnswerLengthMismatch;
            if (lo > hi or hi > records.len) return error.InvalidRange;
            for (records[lo..hi]) |r| if (r.len != record_len) return error.RaggedRecords;

            @memset(out, 0);
            // Same tree-reuse range walk as `answerRange`, same reasons.
            const Ctx = struct { records: []const []const u8, out: []Word };
            Dpf.evalRangeWith(party, share, lo, hi, Ctx{ .records = records, .out = out }, struct {
                fn emit(ctx: Ctx, x: usize, sel: Word) void {
                    const rec = ctx.records[x];
                    for (ctx.out, 0..) |*w, j| w.* +%= sel *% wordAt(rec, j);
                }
            }.emit) catch unreachable;
        }

        /// `answer` over a slice of records rather than one flat buffer.
        /// Exactly `answerSlicesRange(party, share, records, 0, records.len,
        /// out)` — see `answerSlicesRange`.
        pub fn answerSlices(party: u1, share: *const Share, records: []const []const u8, out: []Word) Error!void {
            return answerSlicesRange(party, share, records, 0, records.len, out);
        }

        /// Combine two answer-shaped buffers by ring (wrapping) addition,
        /// `dst[j] +%= src[j]` word by word. This is how a caller sums
        /// `answerRange`'s partial answers for disjoint shards of
        /// `[0, count())` back into one full-database answer — shards do
        /// NOT concatenate, they add, per `answerRange`'s doc comment.
        /// `dst.len` and `src.len` must already match (both are always
        /// `answerWords(record_len)` for the same database, so a caller
        /// combining its own shards never has a mismatch in practice; the
        /// check exists for the untrusted-shape discipline every other
        /// function here keeps).
        pub fn accumulate(dst: []Word, src: []const Word) Error!void {
            if (dst.len != src.len) return error.AnswerLengthMismatch;
            for (dst, src) |*d, s| d.* +%= s;
        }

        /// Serialize an answer, little-endian per word.
        pub fn answerToBytes(words: []const Word, buf: []u8) Error!void {
            const need = std.math.mul(usize, words.len, word_bytes) catch
                return error.AnswerLengthMismatch;
            if (buf.len != need) return error.AnswerLengthMismatch;
            for (words, 0..) |w, j| {
                lew.writeLe(Word, buf[j * word_bytes ..][0..word_bytes], w);
            }
        }

        /// Parse an answer received from a server. **Untrusted boundary**:
        /// the required length is computed from the caller's own `out` slice
        /// and the input must match it exactly — the input never gets to say
        /// how long it is.
        pub fn answerFromBytes(buf: []const u8, out: []Word) Error!void {
            const need = std.math.mul(usize, out.len, word_bytes) catch
                return error.AnswerLengthMismatch;
            if (buf.len != need) return error.AnswerLengthMismatch;
            for (out, 0..) |*w, j| {
                w.* = lew.readLe(Word, buf[j * word_bytes ..][0..word_bytes]);
            }
        }

        // ── client: reconstruction ────────────────────────────────────────

        /// Combine the two servers' answers into the retrieved record.
        /// `record_out.len` is the database's record length; the answers must
        /// each be `answerWords(record_out.len)` long.
        pub fn reconstruct(a0: []const Word, a1: []const Word, record_out: []u8) Error!void {
            const n_words = answerWords(record_out.len);
            if (a0.len != n_words or a1.len != n_words) return error.AnswerLengthMismatch;
            var j: usize = 0;
            while (j < n_words) : (j += 1) {
                writeWord(record_out, j, a0[j] +% a1[j]);
            }
        }

        /// `reconstruct` straight from the two servers' serialized answers,
        /// without materializing the word arrays. **Untrusted boundary** for
        /// both inputs: the required length comes from `record_out`, and both
        /// buffers must match it exactly.
        pub fn reconstructFromBytes(a0: []const u8, a1: []const u8, record_out: []u8) Error!void {
            const n_words = answerWords(record_out.len);
            const need = std.math.mul(usize, n_words, word_bytes) catch
                return error.AnswerLengthMismatch;
            if (a0.len != need or a1.len != need) return error.AnswerLengthMismatch;
            var j: usize = 0;
            while (j < n_words) : (j += 1) {
                const w0 = lew.readLe(Word, a0[j * word_bytes ..][0..word_bytes]);
                const w1 = lew.readLe(Word, a1[j * word_bytes ..][0..word_bytes]);
                writeWord(record_out, j, w0 +% w1);
            }
        }

        // ── multi-index retrieval ─────────────────────────────────────────

        /// `k`-record retrieval in one round trip, over `fss`'s multi-point
        /// FSS (`fss.Mpf`). `k` is compile-time, like every other parameter
        /// here, which is what keeps the share encoding free of a count field.
        ///
        /// ## The correction: `k` records need `k` answer blocks
        ///
        /// The tempting shape is "one multi-point key, one inner product, one
        /// answer". It does not retrieve `k` records. Composing a `k`-point
        /// function with this module's inner product gives
        ///
        /// ```
        /// Σ_x f_{A,1}(x) · word_j(record[x])  =  Σ_l word_j(record[α_l])
        /// ```
        ///
        /// — the **sum** of the `k` records, from which the individual records
        /// are unrecoverable. That is a genuinely useful query (it is what
        /// `answerAggregate` computes, and its download is one record for `k`
        /// records' worth of selection), but it is an aggregate, not retrieval.
        ///
        /// Retrieval keeps the `k` instances apart: the server evaluates the
        /// components with `Mpf.evalEach` and accumulates `k` separate inner
        /// products, so an answer is `k` record-sized blocks laid end to end
        /// and reconstruction yields all `k` records. There is no way around
        /// the download cost — `k` records of information cannot arrive in one
        /// record of bytes — so "one answer per server" here means one
        /// *message*, `k` blocks wide.
        ///
        /// ## What carried over from the single-index case, and what did not
        ///
        /// - **The output group is still `Z_{2^{8L}}`, not XOR**, and the
        ///   components are still full pseudorandom group elements rather than
        ///   selection bits. Unchanged: each block is the same ring inner
        ///   product as before.
        /// - **β must still be 1**, now `k` times: `query` hard-codes `1` for
        ///   every point. A `β_j ≠ 1` scales block `j` by `β_j`.
        /// - **Record-length independence still comes free**, and for the same
        ///   reason: the DPF work is `k` evaluations per *record*, whatever the
        ///   record length. What is no longer free is the factor `k` itself —
        ///   see `fss/mpf.zig` on why this construction pays it.
        /// - **Repeated indices are fine here**, unlike in the aggregate. The
        ///   instances never meet, so `indices = .{7, 7}` returns record 7 in
        ///   both blocks. In the summed function those same points would add
        ///   to `2·record[7]`; the two semantics diverge exactly at repetition,
        ///   which is why retrieval uses the components and not the sum.
        /// - **One pass over the database, not `k`.** The server runs
        ///   `fss.Mpf`'s *interleaved* tree-reuse walk (`evalEachFullWith`):
        ///   one descent of the `[0, count())` prefix carrying all `k` tree
        ///   states, handing the consumer every instance's share at each
        ///   record as it arrives. So each record's bytes are read and
        ///   decomposed once — and, unlike the earlier per-point loop, each
        ///   record now costs ~`k` PRG calls instead of `k·domain_bits`.
        ///   What no traversal can remove is the factor `k` itself: the
        ///   evaluations are still `k·N` (see `fss/mpf.zig` on why this
        ///   construction pays it).
        ///
        /// `k = 0` is a degenerate no-op (a zero-byte share, an empty answer),
        /// accepted so the boundary is defined rather than undefined.
        pub fn Multi(comptime k: usize) type {
            return struct {
                /// this multi-index layer. Its `Share`/`Word`/`answerWords`
                /// etc. deliberately shadow the single-index ones, so every
                /// self-reference below is qualified through here — Zig
                /// rejects the ambiguous unqualified form, which is exactly the
                /// mix-up (a single-index answer buffer handed to the
                /// multi-index path) worth being unable to write by accident.
                const Mul = @This();

                /// the multi-point FSS instantiation behind this layer
                pub const Mpf = fss.MpfWith(Prg, domain_bits, word_bytes, k);
                /// one server's multi-index query share (a multi-point key)
                pub const Share = Mpf.Key;
                pub const Word = Single.Word;
                pub const Seed = Single.Seed;
                /// number of records retrieved per query
                pub const points = k;
                /// serialized length of one share — a compile-time constant,
                /// identical for every index tuple. It is `k` times the
                /// single-index length, so it **does reveal `k`**; see
                /// `SPEC.md` §"Does `k` leak?".
                pub const share_len = Mpf.Key.serialized_len;
                pub const domain_size: usize = Single.domain_size;

                /// Build the two shares for `indices`, retrieving `k` records.
                ///
                /// **All `2k` seeds must be freshly drawn, mutually
                /// independent CSPRNG output** — across the `k` instances as
                /// well as within each pair. This is stricter than the
                /// single-index case in consequence, not just in wording:
                /// reusing one seed pair for two instances makes the two
                /// indices' shared prefix readable from the correction words.
                /// `fss.Mpf` rejects byte-identical seeds (`error.SeedReuse`)
                /// as a guard against that plumbing bug; it cannot check
                /// independence, which stays the caller's obligation.
                ///
                /// Duplicate *indices* are allowed and return the same record
                /// in each corresponding block. A client wanting fewer than
                /// `k` records pads with dummy indices — every share hides its
                /// own index, so any padding value works, and this is how a
                /// deployment hides how many records a client actually wanted.
                pub fn query(indices: [k]usize, s0: *const [k]Mul.Seed, s1: *const [k]Mul.Seed, out: *[2]Mul.Share) Error!void {
                    return burn.run(burn.query_burn, Error!void, multiQueryBody, .{ indices, s0, s1, out });
                }

                fn multiQueryBody(indices: [k]usize, s0: *const [k]Mul.Seed, s1: *const [k]Mul.Seed, out: *[2]Mul.Share) Error!void {
                    var alphas: [k]Mpf.Index = undefined;
                    for (indices, &alphas) |i, *a| {
                        if (i >= Mul.domain_size) return error.IndexOutOfDomain;
                        a.* = @intCast(i);
                    }
                    // β = 1 for every point, for the single-index reason: any
                    // other value scales that block's record in the ring.
                    const betas: [k]Mul.Word = @splat(1);
                    return Mpf.genWithSeeds(&alphas, &betas, s0, s1, out);
                }

                /// Serialize a share. Fixed length, no header, no count.
                pub fn shareToBytes(share: *const Mul.Share, buf: *[Mul.share_len]u8) void {
                    share.toBytes(buf);
                }

                /// Parse a share received from a client. **Untrusted
                /// boundary.** The only accepted length is exactly
                /// `share_len`; every sub-key is a fixed-width read at a
                /// compile-time-known offset, so — as in the single-index case
                /// — no count or length is ever taken from the input. In
                /// particular `k` is *not* read from the bytes: it is this
                /// server's own compile-time parameter.
                pub fn shareFromBytes(out: *Mul.Share, buf: []const u8) Error!void {
                    if (buf.len != Mul.share_len) return error.ShareLengthMismatch;
                    Mpf.Key.fromBytes(out, buf[0..Mul.share_len]);
                }

                /// `Word`s per retrieval answer: `k` blocks of
                /// `Single.answerWords(record_len)`.
                pub fn answerWords(record_len: usize) Error!usize {
                    return std.math.mul(usize, k, Single.answerWords(record_len)) catch
                        error.AnswerLengthMismatch;
                }

                /// Bytes in a serialized retrieval answer. Depends only on the
                /// database geometry and `k` — never on which indices were
                /// queried.
                pub fn answerBytesLen(record_len: usize) Error!usize {
                    return std.math.mul(usize, try Mul.answerWords(record_len), word_bytes) catch
                        error.AnswerLengthMismatch;
                }

                /// Server `party`'s retrieval answer: `k` blocks, block `j`
                /// being the inner product of instance `j`'s share vector with
                /// the database. `out.len` must be `answerWords(record_len)`.
                ///
                /// Touches every record exactly once, with no early exit and
                /// no branch on any evaluated share — the same access-pattern
                /// requirement as the single-index `answer`, and it matters
                /// more here because there are `k` indices to leak. The walk
                /// that drives it (`Mpf.evalEachFullWith`) prunes only on the
                /// index range, identically in all `k` trees, so the record
                /// access order is a function of `count()` alone.
                ///
                /// Streaming, like the single-index `answer` and for the same
                /// reason: this module has no allocator, so each record's `k`
                /// components are folded into `out` as the walk produces them
                /// and no `count()`-sized buffer exists. The domain's unused
                /// tail past `count()` is never evaluated.
                pub fn answer(party: u1, share: *const Mul.Share, database: Database, out: []Mul.Word) Error!void {
                    const per = Single.answerWords(database.record_len);
                    if (out.len != try Mul.answerWords(database.record_len)) {
                        return error.AnswerLengthMismatch;
                    }
                    const n = database.count();
                    if (n > Mul.domain_size) return error.DomainTooSmall;

                    @memset(out, 0);
                    const Ctx = struct { database: Database, out: []Mul.Word, per: usize };
                    Mpf.evalEachFullWith(
                        party,
                        share,
                        n,
                        Ctx{ .database = database, .out = out, .per = per },
                        struct {
                            fn emit(ctx: Ctx, x: usize, sel: *const [k]Mpf.Elem) void {
                                const rec = ctx.database.record(x) catch unreachable; // x < count()
                                // Records outside, instances inside: each
                                // record's bytes are decomposed once and
                                // reused across all k.
                                for (0..ctx.per) |w| {
                                    const word = Single.wordAt(rec, w);
                                    for (sel, 0..) |s, j| ctx.out[j * ctx.per + w] +%= s *% word;
                                }
                            }
                        }.emit,
                    ) catch unreachable;
                }

                /// Combine the two servers' retrieval answers into the `k`
                /// records, laid end to end in `records_out` (block `j` at
                /// `j * record_len`).
                pub fn reconstruct(
                    a0: []const Mul.Word,
                    a1: []const Mul.Word,
                    record_len: usize,
                    records_out: []u8,
                ) Error!void {
                    const per = Single.answerWords(record_len);
                    const need = try Mul.answerWords(record_len);
                    if (a0.len != need or a1.len != need) return error.AnswerLengthMismatch;
                    const want_out = std.math.mul(usize, k, record_len) catch
                        return error.RecordsLengthMismatch;
                    if (records_out.len != want_out) return error.RecordsLengthMismatch;
                    for (0..k) |j| {
                        try Single.reconstruct(
                            a0[j * per ..][0..per],
                            a1[j * per ..][0..per],
                            records_out[j * record_len ..][0..record_len],
                        );
                    }
                }

                /// `reconstruct` straight from the two servers' serialized
                /// answers. **Untrusted boundary** for both inputs: the
                /// required length comes from `record_len` and this server's
                /// own `k`, never from the buffers.
                pub fn reconstructFromBytes(
                    a0: []const u8,
                    a1: []const u8,
                    record_len: usize,
                    records_out: []u8,
                ) Error!void {
                    const need = try Mul.answerBytesLen(record_len);
                    if (a0.len != need or a1.len != need) return error.AnswerLengthMismatch;
                    const want_out = std.math.mul(usize, k, record_len) catch
                        return error.RecordsLengthMismatch;
                    if (records_out.len != want_out) return error.RecordsLengthMismatch;
                    const per_bytes = try Single.answerBytesLen(record_len);
                    for (0..k) |j| {
                        try Single.reconstructFromBytes(
                            a0[j * per_bytes ..][0..per_bytes],
                            a1[j * per_bytes ..][0..per_bytes],
                            records_out[j * record_len ..][0..record_len],
                        );
                    }
                }

                // ── the aggregate query (the multi-point function itself) ──

                /// `Word`s in an aggregate answer: **one** record-sized block,
                /// whatever `k` is.
                pub fn aggregateWords(record_len: usize) usize {
                    return Single.answerWords(record_len);
                }

                /// Server `party`'s answer to the *multi-point function
                /// itself*: `Σ_j record[α_j]`, one record-sized block.
                ///
                /// This is what a single inner product against a `k`-point
                /// share computes, and it is included to make the distinction
                /// above concrete rather than only documented: the download is
                /// `k`-independent, and the individual records are gone. Use
                /// it when the sum is what you wanted (a private aggregate over
                /// `k` chosen rows); never as a way to fetch `k` records.
                ///
                /// Repeated indices count with multiplicity here — `.{7, 7}`
                /// aggregates to `2·record[7]`.
                pub fn answerAggregate(party: u1, share: *const Mul.Share, database: Database, out: []Mul.Word) Error!void {
                    if (out.len != Mul.aggregateWords(database.record_len)) {
                        return error.AnswerLengthMismatch;
                    }
                    const n = database.count();
                    if (n > Mul.domain_size) return error.DomainTooSmall;

                    @memset(out, 0);
                    // The same single interleaved walk as `answer`, summed:
                    // the multi-point function's own value per record.
                    const Ctx = struct { database: Database, out: []Mul.Word };
                    Mpf.evalFullWith(
                        party,
                        share,
                        n,
                        Ctx{ .database = database, .out = out },
                        struct {
                            fn emit(ctx: Ctx, x: usize, sel: Mpf.Elem) void {
                                const rec = ctx.database.record(x) catch unreachable; // x < count()
                                for (ctx.out, 0..) |*w, j| w.* +%= sel *% Single.wordAt(rec, j);
                            }
                        }.emit,
                    ) catch unreachable;
                }

                /// Combine two aggregate answers into the summed record.
                pub fn reconstructAggregate(a0: []const Mul.Word, a1: []const Mul.Word, out: []u8) Error!void {
                    return Single.reconstruct(a0, a1, out);
                }
            };
        }

        // ── malicious-server detection ────────────────────────────────────

        /// Detection of a lying server: this value protocol unchanged, plus a
        /// MACed tag channel in a ring widened by `tag_slack_bytes` (soundness
        /// error `2^(1−8·tag_slack_bytes)`; `8` is the recommended default).
        /// Detection only — abort, no recovery, no attribution; see
        /// `verify.zig`'s module doc for the exact security statement.
        pub fn Verified(comptime tag_slack_bytes: usize) type {
            // `Prg`, not `fss.prg.default`: this instantiation inherits the
            // PRG its `PirWith` was given. Applying the default here would
            // silently put both the value and the tag channel back on
            // `Aes128Mmo` for a caller who chose `Sha256Prg` precisely to
            // get off it -- a downgrade with no diagnostic, in the one
            // direction the choice exists to prevent.
            return @import("verify.zig").VerifiedWith(Prg, domain_bits, word_bytes, tag_slack_bytes);
        }

        // ── record ↔ word decomposition ───────────────────────────────────

        /// Word `j` of `record`, little-endian, zero-padded past the end.
        /// Reading past the record is defined rather than an error so the
        /// final partial word needs no special case in the hot loop.
        /// `pub` because the `Verified` layer's tag channel must decompose
        /// records into EXACTLY these words (zero-extended) — a re-derived
        /// decomposition that drifted from this one would break the honest
        /// `t_j == m·w_j` relation. `j` is below `answerWords(record.len)`:
        /// the offset `j * word_bytes` is not checked for overflow, which takes
        /// a `j` near `maxInt(usize)`.
        pub fn wordAt(record: []const u8, j: usize) Word {
            var buf: [word_bytes]u8 = @splat(0);
            const start = j * word_bytes;
            if (start < record.len) {
                const n = @min(word_bytes, record.len - start);
                @memcpy(buf[0..n], record[start..][0..n]);
            }
            return lew.readLe(Word, &buf);
        }

        /// Write word `j` back into `out`, dropping the zero padding of the
        /// final partial word.
        fn writeWord(out: []u8, j: usize, w: Word) void {
            var buf: [word_bytes]u8 = undefined;
            lew.writeLe(Word, &buf, w);
            const start = j * word_bytes;
            const n = @min(word_bytes, out.len - start);
            @memcpy(out[start..][0..n], buf[0..n]);
        }
    };
}

// ── tests ─────────────────────────────────────────────────────────────────
//
// Anchoring (CONVENTIONS.md §7). Three labels are used, and they mean
// different things:
//
//   EXTERNAL — a vector produced by something other than this repo.
//              **There are none in this file, and none are obtainable**;
//              see SPEC.md §"External anchoring" for the argument.
//   DERIVED  — an in-house re-derivation: the result is computed a second,
//              structurally different way (from the *definition* of PIR, with
//              no DPF involved) and the two must agree.
//   SELF     — a round-trip or property of this module against itself.

const testing = std.testing;

/// Deterministic, reproducible seed pair for tests. NOT a production pattern —
/// `query` requires fresh CSPRNG seeds; this exists so a failure is a
/// permanent failure rather than a flake.
fn detSeeds(tag: u64) [2]fss.prg.Seed {
    var h: [32]u8 = undefined;
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, tag, .little);
    std.crypto.hash.sha2.Sha256.hash(&buf, &h, .{});
    return .{ h[0..16].*, h[16..32].* };
}

/// A deterministic database: record `x` is filled from a hash of `x`, so no
/// two records are equal and a wrong-index answer cannot accidentally match.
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

test "SELF: PirWith actually threads the PRG through, not just compiles — constant-time-safe Sha256Prg round-trips" {
    // `Pir`/`Verified` were hard-wired to `fss`'s default PRG
    // (`Aes128Mmo`, `constant_time = aes.has_hardware_support`). On a target
    // without AES-NI/ARMv8-AES that PRG falls back to a non-constant-time
    // software AES, leaking the client's own DPF-key generation (query index)
    // to a co-resident cache-timing attacker -- and `fss` exposes exactly the
    // escape hatch this needed (`Sha256Prg`) that nothing in `pir` reached
    // before `PirWith` existed. This proves the threading actually changes
    // the instantiation's DPF (an end-to-end query/answer/reconstruct with
    // the alternate PRG, not merely a type that type-checks).
    const P = PirWith(fss.prg.Sha256Prg, 4, 8);
    try testing.expectEqual(fss.prg.Sha256Prg, P.Dpf.Prg);
    try testing.expect(P.Dpf.Prg != fss.prg.Aes128Mmo);

    const record_len = 20;
    const count = 9;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const seeds = detSeeds(777);
    const index = 5;

    var shares: [2]P.Share = undefined;
    try P.query(index, &seeds[0], &seeds[1], &shares);
    var a0: [8]P.Word = undefined;
    var a1: [8]P.Word = undefined;
    const n_words = P.answerWords(record_len);
    try P.answer(0, &shares[0], database, a0[0..n_words]);
    try P.answer(1, &shares[1], database, a1[0..n_words]);
    var out: [record_len]u8 = undefined;
    try P.reconstruct(a0[0..n_words], a1[0..n_words], &out);
    try testing.expectEqualSlices(u8, try database.record(index), &out);

    // ...and through EVERY nested instantiation, not just `.Dpf`. Each of
    // these re-enters a generic that could re-apply `fss.prg.default`
    // instead of forwarding `Prg`, and such a downgrade is invisible: the
    // wrong PRG still round-trips correctly, it is only the constant-time
    // property that is gone. `.Verified(S)` did exactly that until this
    // assertion existed.
    const V = P.Verified(8);
    try testing.expectEqual(fss.prg.Sha256Prg, V.Value.Dpf.Prg);
    try testing.expectEqual(fss.prg.Sha256Prg, V.TagDpf.Prg);
    const M = P.Multi(3);
    try testing.expectEqual(fss.prg.Sha256Prg, M.Mpf.Dpf.Prg);
}

test "SELF: a shard validates raggedness over what it READS, and the whole slice is still covered by the union of shards" {
    // The ragged scan used to run over all of `records` on every shard call,
    // which is `O(T*records.len)` for `T` shards and falsifies the
    // "additive in T, not multiplicative" cost model sharding exists for.
    // It now covers `records[0]` (the reference length) plus `[lo, hi)`.
    // These assertions are the semantics that follows, pinned deliberately.
    const P = Pir(4, 4);
    const good = "abcdefgh";
    var records = [_][]const u8{ good, good, good, good, good, good };
    records[4] = "short"; // ragged, and OUTSIDE the first shard

    const seeds = detSeeds(4242);
    var shares: [2]P.Share = undefined;
    try P.query(1, &seeds[0], &seeds[1], &shares);
    var out: [8]P.Word = undefined;
    const n = P.answerWords(good.len);

    // shard [0, 3) never reads records[4] -- it answers.
    try P.answerSlicesRange(0, &shares[0], &records, 0, 3, out[0..n]);
    // shard [3, 6) does -- it rejects.
    try testing.expectError(error.RaggedRecords, P.answerSlicesRange(0, &shares[0], &records, 3, 6, out[0..n]));
    // and the unsharded call, which is the shard [0, records.len), rejects.
    try testing.expectError(error.RaggedRecords, P.answerSlices(0, &shares[0], &records, out[0..n]));

    // `records[0]` is the reference length whatever the shard, so a ragged
    // FIRST record fails every shard, including one that does not contain
    // index 0: each record in `[lo, hi)` is compared against `records[0]`,
    // not against its neighbour.
    var first_short = [_][]const u8{ "shrt", good, good, good };
    const n_short = P.answerWords(4);
    try testing.expectError(error.RaggedRecords, P.answerSlicesRange(0, &shares[0], &first_short, 1, 4, out[0..n_short]));
}

test "SELF: retrieval returns the right record for EVERY index, across awkward sizes" {
    // Sizes chosen to straddle the DPF's internal tree boundaries: exact
    // powers of two, one below, one above, and the degenerate 1-record case.
    const cases = .{
        .{ .bits = 1, .count = 1 }, // smallest possible domain AND database
        .{ .bits = 1, .count = 2 }, // domain exactly full
        .{ .bits = 2, .count = 3 }, // one below a power of two
        .{ .bits = 3, .count = 5 }, // domain half-empty
        .{ .bits = 3, .count = 7 },
        .{ .bits = 3, .count = 8 },
        .{ .bits = 4, .count = 9 }, // one above a power of two
        .{ .bits = 5, .count = 17 },
        .{ .bits = 5, .count = 32 },
        .{ .bits = 6, .count = 33 },
    };
    // Record lengths straddling the word boundary too.
    const record_lens = [_]usize{ 1, 3, 4, 5, 7, 16, 33 };

    inline for (cases) |c| {
        const P = Pir(c.bits, 4);
        for (record_lens) |record_len| {
            var storage: [64 * 33]u8 = undefined;
            const bytes = storage[0 .. c.count * record_len];
            fillDb(bytes, record_len);
            const database = try Database.init(bytes, record_len);

            var a0: [9]P.Word = undefined; // 33 bytes / 4 = 9 words, the max here
            var a1: [9]P.Word = undefined;
            const n_words = P.answerWords(record_len);
            var got: [33]u8 = undefined;

            for (0..c.count) |i| {
                const seeds = detSeeds(@as(u64, c.bits) * 1_000_003 +
                    @as(u64, @intCast(i)) * 31 + @as(u64, @intCast(record_len)));
                var shares: [2]P.Share = undefined;
                try P.query(i, &seeds[0], &seeds[1], &shares);
                try P.answer(0, &shares[0], database, a0[0..n_words]);
                try P.answer(1, &shares[1], database, a1[0..n_words]);
                try P.reconstruct(a0[0..n_words], a1[0..n_words], got[0..record_len]);
                try testing.expectEqualSlices(u8, try database.record(i), got[0..record_len]);
            }
        }
    }
}

test "DERIVED: the answer equals the PIR definition computed without any DPF" {
    // Re-derivation, not a round-trip: compute Σ_x f_{i,1}(x)·word_j(rec[x])
    // straight from the plaintext point function, then check the DPF-shared
    // computation lands on the same words. This is the defining equation of
    // §"Why the combination is +", evaluated by a different route.
    const P = Pir(5, 4);
    const record_len = 10;
    const count = 20;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = P.answerWords(record_len);

    for (0..count) |i| {
        // Route A — the plaintext definition, no secret sharing at all.
        var want: [3]P.Word = @splat(0);
        for (0..count) |x| {
            const f: P.Word = if (x == i) 1 else 0;
            const rec = try database.record(x);
            for (want[0..n_words], 0..) |*w, j| {
                var chunk: [4]u8 = @splat(0);
                const start = j * 4;
                const n = @min(@as(usize, 4), rec.len - @min(start, rec.len));
                if (start < rec.len) @memcpy(chunk[0..n], rec[start..][0..n]);
                w.* +%= f *% std.mem.readInt(u32, &chunk, .little);
            }
        }

        // Route B — through the DPF.
        const seeds = detSeeds(4242 + i);
        var shares: [2]P.Share = undefined;
        try P.query(i, &seeds[0], &seeds[1], &shares);
        var a0: [3]P.Word = undefined;
        var a1: [3]P.Word = undefined;
        try P.answer(0, &shares[0], database, a0[0..n_words]);
        try P.answer(1, &shares[1], database, a1[0..n_words]);

        for (0..n_words) |j| {
            try testing.expectEqual(want[j], a0[j] +% a1[j]);
        }
    }
}

test "SELF: word_bytes 1 and 16 retrieve the same record as word_bytes 4" {
    const record_len = 20;
    const count = 12;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const seeds = detSeeds(7);

    inline for (.{ 1, 4, 16 }) |L| {
        const P = Pir(4, L);
        const n_words = P.answerWords(record_len);
        var a0: [record_len]P.Word = undefined;
        var a1: [record_len]P.Word = undefined;
        var got: [record_len]u8 = undefined;
        for (0..count) |i| {
            var shares: [2]P.Share = undefined;
            try P.query(i, &seeds[0], &seeds[1], &shares);
            try P.answer(0, &shares[0], database, a0[0..n_words]);
            try P.answer(1, &shares[1], database, a1[0..n_words]);
            try P.reconstruct(a0[0..n_words], a1[0..n_words], &got);
            try testing.expectEqualSlices(u8, try database.record(i), &got);
        }
    }
}

test "SELF: answerSlices agrees with answer over the flat database" {
    const P = Pir(4, 8);
    const record_len = 12;
    var bytes: [10 * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    var recs: [10][]const u8 = undefined;
    for (&recs, 0..) |*r, x| r.* = try database.record(x);

    const n_words = P.answerWords(record_len);
    const seeds = detSeeds(99);
    var shares: [2]P.Share = undefined;
    try P.query(6, &seeds[0], &seeds[1], &shares);
    var flat: [2]P.Word = undefined;
    var sliced: [2]P.Word = undefined;
    try P.answer(0, &shares[0], database, flat[0..n_words]);
    try P.answerSlices(0, &shares[0], &recs, sliced[0..n_words]);
    try testing.expectEqualSlices(P.Word, flat[0..n_words], sliced[0..n_words]);
}

test "SELF: wire round-trip — share and answer survive serialization" {
    const P = Pir(6, 16);
    const record_len = 40;
    const count = 50;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = P.answerWords(record_len);
    const n_bytes = try P.answerBytesLen(record_len);
    const seeds = detSeeds(1234);
    const i = 37;

    var shares: [2]P.Share = undefined;
    try P.query(i, &seeds[0], &seeds[1], &shares);

    // client → servers
    var wire0: [P.share_len]u8 = undefined;
    var wire1: [P.share_len]u8 = undefined;
    P.shareToBytes(&shares[0], &wire0);
    P.shareToBytes(&shares[1], &wire1);

    // servers parse and answer
    var words: [3]P.Word = undefined;
    var ans0: [48]u8 = undefined;
    var ans1: [48]u8 = undefined;
    var parsed0: P.Share = undefined;
    try P.shareFromBytes(&parsed0, &wire0);
    try P.answer(0, &parsed0, database, words[0..n_words]);
    try P.answerToBytes(words[0..n_words], ans0[0..n_bytes]);
    var parsed1: P.Share = undefined;
    try P.shareFromBytes(&parsed1, &wire1);
    try P.answer(1, &parsed1, database, words[0..n_words]);
    try P.answerToBytes(words[0..n_words], ans1[0..n_bytes]);

    // servers → client
    var got: [record_len]u8 = undefined;
    try P.reconstructFromBytes(ans0[0..n_bytes], ans1[0..n_bytes], &got);
    try testing.expectEqualSlices(u8, try database.record(i), &got);

    // the two-step path must agree with the streaming one
    var w0: [3]P.Word = undefined;
    var w1: [3]P.Word = undefined;
    try P.answerFromBytes(ans0[0..n_bytes], w0[0..n_words]);
    try P.answerFromBytes(ans1[0..n_bytes], w1[0..n_words]);
    var got2: [record_len]u8 = undefined;
    try P.reconstruct(w0[0..n_words], w1[0..n_words], &got2);
    try testing.expectEqualSlices(u8, &got, &got2);
}

test "SELF: every database record influences the answer (no index-dependent access pattern)" {
    // Teeth for the claim in `answer`'s doc comment. If the server skipped any
    // record — an early exit, a zero-share shortcut — perturbing that record
    // would leave the answer unchanged. Deterministic: fixed seeds, fixed db.
    const P = Pir(5, 4);
    const record_len = 8;
    const count = 20;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const seeds = detSeeds(555);
    var shares: [2]P.Share = undefined;
    try P.query(3, &seeds[0], &seeds[1], &shares);
    const n_words = P.answerWords(record_len);

    var base: [2]P.Word = undefined;
    try P.answer(0, &shares[0], try Database.init(&bytes, record_len), base[0..n_words]);

    for (0..count) |x| {
        bytes[x * record_len] ^= 0x01;
        var perturbed: [2]P.Word = undefined;
        try P.answer(0, &shares[0], try Database.init(&bytes, record_len), perturbed[0..n_words]);
        bytes[x * record_len] ^= 0x01;
        try testing.expect(!std.mem.eql(P.Word, base[0..n_words], perturbed[0..n_words]));
    }
}

// ── answerRange: the sharding entry point (F4) ──────────────────────────────
//
// The oracle for all of this is `answer` itself, UNCHANGED (it is now defined
// as `answerRange(..., 0, count, ...)`, but that definition is exactly what
// is under test — these tests never assume it, they call `answer` and
// `answerRange` as two independently-named entry points and check they agree
// with each other and, via `reconstruct`, with the record actually stored).

test "DERIVED: summing answerRange shards reproduces answer bit-for-bit, over several shard counts (incl. non-dividing) and domain sizes, incl. len-0 and len-1 shards" {
    const cases = .{
        .{ .bits = 3, .count = 7 }, // one below a power of two
        .{ .bits = 5, .count = 20 }, // the general awkward case
        .{ .bits = 6, .count = 33 }, // one above a power of two
    };
    const record_len = 9;

    inline for (cases) |c| {
        const P = Pir(c.bits, 4);
        var bytes: [64 * 9]u8 = undefined;
        const db_bytes = bytes[0 .. c.count * record_len];
        fillDb(db_bytes, record_len);
        const database = try Database.init(db_bytes, record_len);
        const n_words = P.answerWords(record_len);

        // Query several indices, including in-domain-but-past-the-database.
        const query_indices = [_]usize{ 0, c.count / 2, c.count - 1 };
        for (query_indices) |qi| {
            const seeds = detSeeds(@as(u64, c.bits) * 7_919 + qi);
            var shares: [2]P.Share = undefined;
            try P.query(qi, &seeds[0], &seeds[1], &shares);

            var want0: [3]P.Word = undefined;
            var want1: [3]P.Word = undefined;
            try P.answer(0, &shares[0], database, want0[0..n_words]);
            try P.answer(1, &shares[1], database, want1[0..n_words]);

            // Shard counts: 1 (degenerate single shard), 2 (divides evenly
            // for even counts), 3 (does not divide most of these), and a
            // count larger than the database (forces len-0/len-1 shards).
            const shard_counts = [_]usize{ 1, 2, 3, c.count + 5 };
            for (shard_counts) |shards| {
                var got0: [3]P.Word = @splat(0);
                var got1: [3]P.Word = @splat(0);
                var lo: usize = 0;
                var s: usize = 0;
                var shard_lens_seen_zero = false;
                var shard_lens_seen_one = false;
                while (s < shards) : (s += 1) {
                    const remaining_shards = shards - s;
                    const remaining = c.count - lo;
                    const len = (remaining + remaining_shards - 1) / remaining_shards;
                    const hi = @min(lo + len, c.count);
                    if (hi - lo == 0) shard_lens_seen_zero = true;
                    if (hi - lo == 1) shard_lens_seen_one = true;

                    var part0: [3]P.Word = undefined;
                    var part1: [3]P.Word = undefined;
                    try P.answerRange(0, &shares[0], database, lo, hi, part0[0..n_words]);
                    try P.answerRange(1, &shares[1], database, lo, hi, part1[0..n_words]);
                    try P.accumulate(got0[0..n_words], part0[0..n_words]);
                    try P.accumulate(got1[0..n_words], part1[0..n_words]);
                    lo = hi;
                }
                try testing.expectEqual(c.count, lo);
                try testing.expectEqualSlices(P.Word, want0[0..n_words], got0[0..n_words]);
                try testing.expectEqualSlices(P.Word, want1[0..n_words], got1[0..n_words]);
                // shard_counts = count+5 must have produced at least one
                // len-0 and one len-1 shard at the tail, or this case isn't
                // exercising what it claims to.
                if (shards == c.count + 5) {
                    try testing.expect(shard_lens_seen_zero);
                    try testing.expect(shard_lens_seen_one);
                }

                // And the reconstruction still recovers the queried record —
                // not just internal agreement between two answer routes.
                var got_rec: [record_len]u8 = undefined;
                try P.reconstruct(got0[0..n_words], got1[0..n_words], &got_rec);
                if (qi < c.count) {
                    try testing.expectEqualSlices(u8, try database.record(qi), &got_rec);
                } else {
                    try testing.expectEqualSlices(u8, &@as([record_len]u8, @splat(0)), &got_rec);
                }
            }
        }
    }
}

test "SELF: answerRange explicit len-0 (start/middle/end) and len-1 shards, boundary-adjacent to the queried index" {
    const P = Pir(5, 4);
    const record_len = 8;
    const count = 20;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = P.answerWords(record_len);
    const qi = 9;
    const seeds = detSeeds(24601);
    var shares: [2]P.Share = undefined;
    try P.query(qi, &seeds[0], &seeds[1], &shares);

    // len-0 at the very start, exactly at the query index (both edges), and
    // at the database end — a shard with nothing to do must be a no-op, not
    // a partial or garbage contribution.
    for ([_][2]usize{ .{ 0, 0 }, .{ qi, qi }, .{ qi + 1, qi + 1 }, .{ count, count } }) |range| {
        var out: [2]P.Word = @splat(0xAB); // poison, so a stray write is visible
        try P.answerRange(0, &shares[0], database, range[0], range[1], out[0..n_words]);
        try testing.expectEqualSlices(P.Word, &(([2]P.Word){ 0, 0 }), out[0..n_words]);
    }

    // len-1 exactly on the queried index must, on its own, be the same as
    // querying the record straight (both parties, then reconstruct) — this
    // is the sharpest boundary case: get the ±1 wrong and this is where it
    // shows.
    {
        var a0: [2]P.Word = undefined;
        var a1: [2]P.Word = undefined;
        try P.answerRange(0, &shares[0], database, qi, qi + 1, a0[0..n_words]);
        try P.answerRange(1, &shares[1], database, qi, qi + 1, a1[0..n_words]);
        var got: [record_len]u8 = undefined;
        try P.reconstruct(a0[0..n_words], a1[0..n_words], &got);
        try testing.expectEqualSlices(u8, try database.record(qi), &got);
    }
    // len-1 one before and one after the queried index must reconstruct to
    // all zero (the DPF's spike is not in either singleton shard).
    for ([_][2]usize{ .{ qi - 1, qi }, .{ qi + 1, qi + 2 } }) |range| {
        var a0: [2]P.Word = undefined;
        var a1: [2]P.Word = undefined;
        try P.answerRange(0, &shares[0], database, range[0], range[1], a0[0..n_words]);
        try P.answerRange(1, &shares[1], database, range[0], range[1], a1[0..n_words]);
        var got: [record_len]u8 = undefined;
        try P.reconstruct(a0[0..n_words], a1[0..n_words], &got);
        try testing.expectEqualSlices(u8, &@as([record_len]u8, @splat(0)), &got);
    }
}

test "SELF: every record in a shard's range influences that shard's answer (no index-dependent access pattern)" {
    // The same teeth as the full-database version, restricted to a shard —
    // answerRange must not skip a record inside its own range either.
    const P = Pir(5, 4);
    const record_len = 8;
    const count = 20;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const seeds = detSeeds(556);
    var shares: [2]P.Share = undefined;
    try P.query(15, &seeds[0], &seeds[1], &shares);
    const n_words = P.answerWords(record_len);
    const lo = 6;
    const hi = 17;

    var base: [2]P.Word = undefined;
    try P.answerRange(0, &shares[0], try Database.init(&bytes, record_len), lo, hi, base[0..n_words]);

    for (lo..hi) |x| {
        bytes[x * record_len] ^= 0x01;
        var perturbed: [2]P.Word = undefined;
        try P.answerRange(0, &shares[0], try Database.init(&bytes, record_len), lo, hi, perturbed[0..n_words]);
        bytes[x * record_len] ^= 0x01;
        try testing.expect(!std.mem.eql(P.Word, base[0..n_words], perturbed[0..n_words]));
    }
}

// `answerRange`'s access-pattern independence from the queried index is a
// STRUCTURAL claim (the pruning decision in `walkRange` depends only on
// `(lo, hi, level, base)`, never on `s`/`t`/anything key-derived — see
// `fss/src/dpf.zig`'s `evalRangeWith` doc comment), and it is pinned where
// it can actually be observed: `fss/src/kat_test.zig`'s
// `evalRangeWith`/`walkRange` tests fix the emission order and set of `x`
// touched for a given `(lo, hi)` regardless of which `α` the key hides. A
// wrapper test at this layer would only re-assert the same structural fact
// through an extra hop (`Database.record`, which is a pure index→slice
// function with nothing to instrument), so it is not repeated here.

test "SELF: answerSlicesRange agrees with answerRange over the flat database" {
    const P = Pir(5, 4);
    const record_len = 8;
    const count = 20;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    var recs: [count][]const u8 = undefined;
    for (&recs, 0..) |*r, x| r.* = try database.record(x);
    const n_words = P.answerWords(record_len);

    const seeds = detSeeds(7331);
    var shares: [2]P.Share = undefined;
    try P.query(12, &seeds[0], &seeds[1], &shares);
    for ([_][2]usize{ .{ 0, count }, .{ 3, 11 }, .{ 0, 0 }, .{ 19, 20 } }) |range| {
        var flat: [2]P.Word = undefined;
        var sliced: [2]P.Word = undefined;
        try P.answerRange(0, &shares[0], database, range[0], range[1], flat[0..n_words]);
        try P.answerSlicesRange(0, &shares[0], &recs, range[0], range[1], sliced[0..n_words]);
        try testing.expectEqualSlices(P.Word, flat[0..n_words], sliced[0..n_words]);
    }
}

test "SELF: answerRange rejects a malformed [lo, hi) instead of computing garbage" {
    const P = Pir(4, 4);
    const record_len = 8;
    var bytes: [10 * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = P.answerWords(record_len);
    const seeds = detSeeds(404);
    var shares: [2]P.Share = undefined;
    try P.query(2, &seeds[0], &seeds[1], &shares);
    var out: [2]P.Word = undefined;

    try testing.expectError(error.InvalidRange, P.answerRange(0, &shares[0], database, 5, 3, out[0..n_words])); // lo > hi
    try testing.expectError(error.InvalidRange, P.answerRange(0, &shares[0], database, 0, 11, out[0..n_words])); // hi > count()
    try testing.expectError(error.InvalidRange, P.answerRange(0, &shares[0], database, 11, 11, out[0..n_words])); // lo == hi but both past count()
    // hi == count() exactly is the valid boundary, not an error.
    try P.answerRange(0, &shares[0], database, 0, 10, out[0..n_words]);
}

test "SELF: an index inside the domain but past the database reconstructs to zero" {
    // Not an error — documented behaviour. The DPF's spike lands on an index
    // the server never evaluates, so every term cancels.
    const P = Pir(4, 4);
    const record_len = 8;
    var bytes: [5 * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const seeds = detSeeds(31337);
    var shares: [2]P.Share = undefined;
    try P.query(11, &seeds[0], &seeds[1], &shares); // 5 <= 11 < 16
    var a0: [2]P.Word = undefined;
    var a1: [2]P.Word = undefined;
    try P.answer(0, &shares[0], database, &a0);
    try P.answer(1, &shares[1], database, &a1);
    var got: [record_len]u8 = undefined;
    try P.reconstruct(&a0, &a1, &got);
    try testing.expectEqualSlices(u8, &@as([record_len]u8, @splat(0)), &got);
}

test "SELF: geometry errors are returned, never asserted" {
    const P = Pir(3, 4);
    const seeds = detSeeds(1);
    var scratch: [2]P.Share = undefined;
    try testing.expectError(error.IndexOutOfDomain, P.query(8, &seeds[0], &seeds[1], &scratch));
    var shares: [2]P.Share = undefined;
    try P.query(0, &seeds[0], &seeds[1], &shares);

    var bytes: [4 * 6]u8 = undefined;
    fillDb(&bytes, 6);
    const database = try Database.init(&bytes, 6);
    var out: [2]P.Word = undefined;
    try testing.expectError(error.AnswerLengthMismatch, P.answer(0, &shares[0], database, out[0..1]));

    // a database bigger than the domain
    var big: [9 * 6]u8 = undefined;
    fillDb(&big, 6);
    try testing.expectError(
        error.DomainTooSmall,
        P.answer(0, &shares[0], try Database.init(&big, 6), &out),
    );

    var sc_p: P.Share = undefined;
    try testing.expectError(error.ShareLengthMismatch, P.shareFromBytes(&sc_p, &@as([3]u8, @splat(0))));
    try testing.expectError(error.ShareLengthMismatch, P.shareFromBytes(&sc_p, &@as([P.share_len + 1]u8, @splat(0))));

    var buf: [7]u8 = undefined;
    try testing.expectError(error.AnswerLengthMismatch, P.answerFromBytes(&buf, &out));
    try testing.expectError(error.AnswerLengthMismatch, P.answerToBytes(&out, &buf));
    var rec: [6]u8 = undefined;
    try testing.expectError(error.AnswerLengthMismatch, P.reconstruct(out[0..1], &out, &rec));
    try testing.expectError(error.AnswerLengthMismatch, P.reconstructFromBytes(&buf, &buf, &rec));
    // Too LONG is a mismatch too, and each operand is checked on its own
    //(`!=` → `<` on these, and dropping the `a1`
    // check, all survived until these lines existed).
    var long: [9]u8 = undefined;
    try testing.expectError(error.AnswerLengthMismatch, P.answerToBytes(&out, &long));
    try testing.expectError(error.AnswerLengthMismatch, P.reconstruct(&out, out[0..1], &rec));
    try testing.expectError(error.AnswerLengthMismatch, P.accumulate(&out, out[0..1]));
    try testing.expectError(error.AnswerLengthMismatch, P.accumulate(out[0..1], &out));

    const empty: [0][]const u8 = .{};
    try testing.expectError(error.EmptyDatabase, P.answerSlices(0, &shares[0], &empty, &out));
    const ragged = [_][]const u8{ &[_]u8{ 1, 2, 3 }, &[_]u8{ 1, 2 } };
    try testing.expectError(error.RaggedRecords, P.answerSlices(0, &shares[0], &ragged, out[0..1]));
    const zero_len = [_][]const u8{ &[_]u8{}, &[_]u8{} };
    try testing.expectError(error.ZeroRecordLen, P.answerSlices(0, &shares[0], &zero_len, out[0..0]));
}

test "SELF: answerBytesLen rejects a record_len whose word count overflows the byte multiply, instead of panicking" {
    // `answerWords`/`db.wordsPerRecord` are deliberately overflow-safe (a
    // q + remainder form), but the public `answerBytesLen` helper's final
    // `* word_bytes` was a plain multiply, undoing that safety at the one
    // point a caller actually reads a byte length. Every INTERNAL call site
    // already routes through `std.math.mul` (this is what made the gap
    // findable: two public helpers were the exception, not the rule).
    // `record_len` always originates from a `Database` on every path this
    // module itself takes, so this is latent, not exploitable today.
    const P = Pir(4, 4);
    try testing.expectError(error.AnswerLengthMismatch, P.answerBytesLen(std.math.maxInt(usize)));
}

test "SELF: exhaustive length sweep over every untrusted boundary" {
    // `std.testing.fuzz`'s default corpus is small, and `zig build --fuzz`
    // does not build on Zig 0.16.0's shipped test runner (see SPEC.md
    // §"Fuzzing"), so the length boundaries get an EXHAUSTIVE deterministic
    // sweep as well. Every combination of buffer lengths in a small range:
    // exactly the right length must be accepted, and every other length must
    // be REJECTED rather than half-served. Deliberately checking both
    // directions — a parser that rejects everything would pass a
    // never-panics test while being useless.
    const P = Pir(4, 4);
    var b0: [24]u8 = undefined;
    var b1: [24]u8 = undefined;
    for (&b0, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
    for (&b1, 0..) |*b, i| b.* = @truncate(i * 11 + 3);
    var rec: [24]u8 = undefined;
    var words: [8]P.Word = undefined;

    for (0..b0.len + 1) |l0| for (0..b1.len + 1) |l1| for (0..rec.len + 1) |rl| {
        const need = try P.answerBytesLen(rl);
        const r = P.reconstructFromBytes(b0[0..l0], b1[0..l1], rec[0..rl]);
        if (l0 == need and l1 == need) {
            try r;
        } else {
            try testing.expectError(error.AnswerLengthMismatch, r);
        }
    };

    for (0..b0.len + 1) |l0| for (0..words.len + 1) |ow| {
        const r = P.answerFromBytes(b0[0..l0], words[0..ow]);
        if (l0 == ow * 4) try r else try testing.expectError(error.AnswerLengthMismatch, r);
    };

    var big: [2 * P.share_len]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @truncate(i);
    for (0..big.len + 1) |n| {
        var sh: P.Share = undefined;
        const r = P.shareFromBytes(&sh, big[0..n]);
        if (n == P.share_len) {
            try r;
        } else {
            try testing.expectError(error.ShareLengthMismatch, r);
        }
    }
}

// ── multi-index retrieval ─────────────────────────────────────────────────

/// `k` deterministic, mutually distinct seed pairs. NOT a production pattern;
/// `Multi.query` needs `2k` independent CSPRNG seeds.
fn detSeedsK(comptime k: usize, tag: u64) [2][k]fss.prg.Seed {
    var s0: [k]fss.prg.Seed = undefined;
    var s1: [k]fss.prg.Seed = undefined;
    for (0..k) |j| {
        const pair = detSeeds(tag *% 1_000_003 +% @as(u64, j));
        s0[j] = pair[0];
        s1[j] = pair[1];
    }
    return .{ s0, s1 };
}

test "SELF: multi-index retrieval returns all k records, across awkward geometries" {
    // The geometries the single-index sweep uses, crossed with k: k=1 (the
    // single-point path), k equal to the database size (retrieve everything),
    // and k in between. Databases that are not powers of two are the norm
    // here, not a special case.
    const cases = .{
        .{ .bits = 1, .count = 1, .k = 1 }, // smallest of everything
        .{ .bits = 1, .count = 2, .k = 2 }, // k == count == domain
        .{ .bits = 2, .count = 3, .k = 3 }, // k == count, non-power-of-two db
        .{ .bits = 3, .count = 5, .k = 2 },
        .{ .bits = 3, .count = 7, .k = 7 }, // k == count, one below a power
        .{ .bits = 3, .count = 8, .k = 3 },
        .{ .bits = 4, .count = 9, .k = 4 }, // one above a power of two
        .{ .bits = 5, .count = 17, .k = 1 },
        .{ .bits = 5, .count = 20, .k = 5 },
    };
    const record_lens = [_]usize{ 1, 3, 4, 7, 16 };

    inline for (cases) |c| {
        const M = Pir(c.bits, 4).Multi(c.k);
        for (record_lens) |record_len| {
            var storage: [32 * 16]u8 = undefined;
            const bytes = storage[0 .. c.count * record_len];
            fillDb(bytes, record_len);
            const database = try Database.init(bytes, record_len);
            const n_words = try M.answerWords(record_len);

            var a0: [c.k * 4]M.Word = undefined; // 16 bytes / 4 = 4 words max
            var a1: [c.k * 4]M.Word = undefined;
            var got: [c.k * 16]u8 = undefined;

            // Rotate the tuple so every index appears in every slot.
            for (0..c.count) |t| {
                var indices: [c.k]usize = undefined;
                for (&indices, 0..) |*idx, j| idx.* = (t + j * 3) % c.count;
                const seeds = detSeedsK(c.k, @as(u64, c.bits) * 7919 +
                    @as(u64, @intCast(t)) * 31 + @as(u64, @intCast(record_len)));
                var shares: [2]M.Share = undefined;
                try M.query(indices, &seeds[0], &seeds[1], &shares);
                try M.answer(0, &shares[0], database, a0[0..n_words]);
                try M.answer(1, &shares[1], database, a1[0..n_words]);
                try M.reconstruct(
                    a0[0..n_words],
                    a1[0..n_words],
                    record_len,
                    got[0 .. c.k * record_len],
                );
                for (indices, 0..) |idx, j| {
                    try testing.expectEqualSlices(
                        u8,
                        try database.record(idx),
                        got[j * record_len ..][0..record_len],
                    );
                }
            }
        }
    }
}

test "SELF: repeated indices retrieve the same record in each block" {
    // The multi-point *function* would add the two points together; retrieval
    // keeps the instances apart, so repetition is not a special case at all.
    // Asserted because it is the one place the two semantics visibly diverge.
    const M = Pir(4, 4).Multi(3);
    const record_len = 9;
    const count = 10;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = try M.answerWords(record_len);

    for ([_][3]usize{ .{ 7, 7, 7 }, .{ 2, 9, 2 }, .{ 0, 0, 5 } }) |indices| {
        const seeds = detSeedsK(3, indices[0] * 101 + indices[1]);
        var shares: [2]M.Share = undefined;
        try M.query(indices, &seeds[0], &seeds[1], &shares);
        var a0: [9]M.Word = undefined;
        var a1: [9]M.Word = undefined;
        try M.answer(0, &shares[0], database, a0[0..n_words]);
        try M.answer(1, &shares[1], database, a1[0..n_words]);
        var got: [3 * record_len]u8 = undefined;
        try M.reconstruct(a0[0..n_words], a1[0..n_words], record_len, &got);
        for (indices, 0..) |idx, j| {
            try testing.expectEqualSlices(
                u8,
                try database.record(idx),
                got[j * record_len ..][0..record_len],
            );
        }
    }
}

test "SELF: k=0 is a defined no-op — zero-byte share, empty answer" {
    const M = Pir(4, 4).Multi(0);
    try testing.expectEqual(@as(usize, 0), M.share_len);
    var bytes: [5 * 8]u8 = undefined;
    fillDb(&bytes, 8);
    const database = try Database.init(&bytes, 8);

    var shares: [2]M.Share = undefined;
    try M.query(.{}, &.{}, &.{}, &shares);
    try testing.expectEqual(@as(usize, 0), try M.answerWords(8));
    var out: [0]M.Word = undefined;
    try M.answer(0, &shares[0], database, &out);
    var got: [0]u8 = undefined;
    try M.reconstruct(&out, &out, 8, &got);

    // The zero-length share still round-trips the wire boundary, and a
    // non-empty buffer is still rejected.
    var wire: [0]u8 = undefined;
    M.shareToBytes(&shares[0], &wire);
    var parsed: M.Share = undefined;
    try M.shareFromBytes(&parsed, &wire);
    try testing.expectError(error.ShareLengthMismatch, M.shareFromBytes(&parsed, &[_]u8{0}));
}

test "DERIVED: k=1 multi-index is byte-identical to the single-index path" {
    // Not "equivalent" — identical. Same seeds, same share bytes, same answer
    // words, same retrieved record.
    const P = Pir(5, 4);
    const M = P.Multi(1);
    const record_len = 13;
    const count = 25;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = P.answerWords(record_len);
    try testing.expectEqual(n_words, try M.answerWords(record_len));
    try testing.expectEqual(P.share_len, M.share_len);

    for (0..count) |i| {
        const seeds = detSeeds(@as(u64, @intCast(i)) + 31337);
        var single: [2]P.Share = undefined;
        try P.query(i, &seeds[0], &seeds[1], &single);
        var multi: [2]M.Share = undefined;
        try M.query(.{i}, &.{seeds[0]}, &.{seeds[1]}, &multi);

        var w_single: [P.share_len]u8 = undefined;
        var w_multi: [M.share_len]u8 = undefined;
        P.shareToBytes(&single[0], &w_single);
        M.shareToBytes(&multi[0], &w_multi);
        try testing.expectEqualSlices(u8, &w_single, &w_multi);

        var as0: [4]P.Word = undefined;
        var am0: [4]M.Word = undefined;
        try P.answer(0, &single[0], database, as0[0..n_words]);
        try M.answer(0, &multi[0], database, am0[0..n_words]);
        try testing.expectEqualSlices(P.Word, as0[0..n_words], am0[0..n_words]);
    }
}

test "DERIVED: block j equals an independent single-index query on instance j's seeds" {
    // The construction's defining claim, checked rather than assumed: a
    // k-index answer is k independent single-index answers side by side. If
    // the instances shared anything — state, seeds, an accumulator — this
    // would drift.
    const P = Pir(5, 8);
    const k = 4;
    const M = P.Multi(k);
    const record_len = 12;
    const count = 30;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const per = P.answerWords(record_len);

    const indices = [k]usize{ 29, 0, 13, 13 };
    const seeds = detSeedsK(k, 4242);
    var shares: [2]M.Share = undefined;
    try M.query(indices, &seeds[0], &seeds[1], &shares);

    var multi_answer: [k * 2]M.Word = undefined;
    try M.answer(0, &shares[0], database, multi_answer[0 .. k * per]);

    for (indices, 0..) |idx, j| {
        var single: [2]P.Share = undefined;
        try P.query(idx, &seeds[0][j], &seeds[1][j], &single);
        var block: [2]P.Word = undefined;
        try P.answer(0, &single[0], database, block[0..per]);
        try testing.expectEqualSlices(
            P.Word,
            block[0..per],
            multi_answer[j * per ..][0..per],
        );
    }
}

// ── the interleaved walk vs the naive per-point server loop ───────────────
//
// `Multi.answer` runs `fss.Mpf`'s interleaved walk: ONE descent of the record
// prefix carrying all k tree states. The two oracles below are the server loop
// as it was *before* that walk existed — k independent per-point evaluations
// per record, each re-walking its tree from the root. They share no traversal
// state with the fast path, and they are the thing the fast path must
// reproduce word for word. **They must not be "fixed" to match the fast path;
// if they disagree, the fast path is wrong.**

/// ORACLE: the naive k-record retrieval loop (`Mpf.evalEach` per record).
fn answerNaive(
    comptime P: type,
    comptime k: usize,
    party: u1,
    share: P.Multi(k).Share,
    database: Database,
    out: []P.Word,
) void {
    const M = P.Multi(k);
    const per = P.answerWords(database.record_len);
    @memset(out, 0);
    var sel: [k]P.Word = undefined;
    var x: usize = 0;
    while (x < database.count()) : (x += 1) {
        M.Mpf.evalEach(party, &share, @intCast(x), &sel);
        const rec = database.record(x) catch unreachable;
        for (0..per) |w| {
            const word = P.wordAt(rec, w);
            for (sel, 0..) |s, j| out[j * per + w] +%= s *% word;
        }
    }
}

/// ORACLE: the naive aggregate loop (`Mpf.eval` per record).
fn aggregateNaive(
    comptime P: type,
    comptime k: usize,
    party: u1,
    share: P.Multi(k).Share,
    database: Database,
    out: []P.Word,
) void {
    const M = P.Multi(k);
    @memset(out, 0);
    var x: usize = 0;
    while (x < database.count()) : (x += 1) {
        const sel = M.Mpf.eval(party, &share, @intCast(x));
        const rec = database.record(x) catch unreachable;
        for (out, 0..) |*w, j| w.* +%= sel *% P.wordAt(rec, j);
    }
}

test "DERIVED: the interleaved server loop reproduces the naive per-record loop, word for word" {
    // Geometries chosen where a traversal bug would surface: a database far
    // below the domain (the pruned tail), one exactly filling it, non-powers of
    // two either side of a subtree boundary, k=1 and k>count. Both parties,
    // both the retrieval and the aggregate shape, record lengths straddling the
    // word boundary.
    const cases = .{
        .{ .bits = 3, .count = 5, .k = 2 },
        .{ .bits = 4, .count = 16, .k = 3 }, // database == domain
        .{ .bits = 5, .count = 17, .k = 1 },
        .{ .bits = 6, .count = 33, .k = 4 }, // one above a subtree boundary
        .{ .bits = 6, .count = 31, .k = 2 }, // one below
        .{ .bits = 8, .count = 40, .k = 3 }, // domain 256, most of it pruned
        .{ .bits = 4, .count = 3, .k = 5 }, // k > count
    };
    const record_lens = [_]usize{ 1, 4, 7, 16 };

    inline for (cases) |c| {
        const P = Pir(c.bits, 4);
        const M = P.Multi(c.k);
        for (record_lens) |record_len| {
            var storage: [256 * 16]u8 = undefined;
            const bytes = storage[0 .. c.count * record_len];
            fillDb(bytes, record_len);
            const database = try Database.init(bytes, record_len);
            const per = P.answerWords(record_len);
            const n_words = try M.answerWords(record_len);

            var indices: [c.k]usize = undefined;
            for (&indices, 0..) |*idx, j| idx.* = (j * 5 + 1) % c.count;
            const seeds = detSeedsK(c.k, @as(u64, c.bits) * 65537 + record_len);
            var shares: [2]M.Share = undefined;
            try M.query(indices, &seeds[0], &seeds[1], &shares);

            inline for (.{ 0, 1 }) |party| {
                var fast: [c.k * 4]M.Word = undefined;
                var slow: [c.k * 4]M.Word = undefined;
                try M.answer(party, &shares[party], database, fast[0..n_words]);
                answerNaive(P, c.k, party, shares[party], database, slow[0..n_words]);
                try testing.expectEqualSlices(M.Word, slow[0..n_words], fast[0..n_words]);

                var agg_fast: [4]M.Word = undefined;
                var agg_slow: [4]M.Word = undefined;
                try M.answerAggregate(party, &shares[party], database, agg_fast[0..per]);
                aggregateNaive(P, c.k, party, shares[party], database, agg_slow[0..per]);
                try testing.expectEqualSlices(M.Word, agg_slow[0..per], agg_fast[0..per]);
            }
        }
    }
}

test "DERIVED: the interleaved loop matches the naive one on key material Gen never produced" {
    // A server answers with whatever bytes a client sent. Equivalence of the
    // two traversals must therefore hold for arbitrary key material, not only
    // for honest keys — and the control bits an arbitrary key carries are
    // exactly what drives the per-level CW gating the walk had to re-implement.
    const P = Pir(7, 8);
    const k = 3;
    const M = P.Multi(k);
    const record_len = 11;
    const count = 70;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const per = P.answerWords(record_len);
    const n_words = try M.answerWords(record_len);

    for (0..8) |t| {
        var buf: [M.share_len]u8 = undefined;
        for (&buf, 0..) |*b, i| b.* = @truncate(i *% (31 + t * 2) +% t *% 97 +% 5);
        var share: M.Share = undefined;
        try M.shareFromBytes(&share, &buf);
        inline for (.{ 0, 1 }) |party| {
            var fast: [k * 2]M.Word = undefined;
            var slow: [k * 2]M.Word = undefined;
            try M.answer(party, &share, database, fast[0..n_words]);
            answerNaive(P, k, party, share, database, slow[0..n_words]);
            try testing.expectEqualSlices(M.Word, slow[0..n_words], fast[0..n_words]);

            var agg_fast: [2]M.Word = undefined;
            var agg_slow: [2]M.Word = undefined;
            try M.answerAggregate(party, &share, database, agg_fast[0..per]);
            aggregateNaive(P, k, party, share, database, agg_slow[0..per]);
            try testing.expectEqualSlices(M.Word, agg_slow[0..per], agg_fast[0..per]);
        }
    }
}

test "DERIVED: the aggregate answer is Σ record[α_j], computed without any DPF" {
    // The multi-point function itself, through the PIR inner product. Route A
    // sums the selected records in the ring directly; route B goes through the
    // shared k-point key. Also the evidence for the docs' claim that one
    // aggregate answer CANNOT be k-record retrieval.
    const P = Pir(5, 4);
    const k = 3;
    const M = P.Multi(k);
    const record_len = 10;
    const count = 20;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = M.aggregateWords(record_len);

    const indices = [k]usize{ 3, 11, 19 };
    const seeds = detSeedsK(k, 909090);
    var shares: [2]M.Share = undefined;
    try M.query(indices, &seeds[0], &seeds[1], &shares);

    var a0: [3]M.Word = undefined;
    var a1: [3]M.Word = undefined;
    try M.answerAggregate(0, &shares[0], database, a0[0..n_words]);
    try M.answerAggregate(1, &shares[1], database, a1[0..n_words]);

    // Route A: add the three records word-wise, no secret sharing involved.
    var want: [3]M.Word = @splat(0);
    for (indices) |idx| {
        const rec = try database.record(idx);
        for (want[0..n_words], 0..) |*w, j| {
            var chunk: [4]u8 = @splat(0);
            const start = j * 4;
            if (start < rec.len) {
                const n = @min(@as(usize, 4), rec.len - start);
                @memcpy(chunk[0..n], rec[start..][0..n]);
            }
            w.* +%= std.mem.readInt(u32, &chunk, .little);
        }
    }
    for (0..n_words) |j| try testing.expectEqual(want[j], a0[j] +% a1[j]);

    // And the point of the distinction: a DIFFERENT index set with the same
    // sum yields the SAME aggregate answer, so the aggregate cannot be
    // inverted to the individual records.
    var sum_a: [3]M.Word = undefined;
    var sum_b: [3]M.Word = undefined;
    for (0..n_words) |j| sum_a[j] = a0[j] +% a1[j];
    const swapped = [k]usize{ 19, 3, 11 }; // same multiset, different order
    const seeds2 = detSeedsK(k, 121212);
    var shares2: [2]M.Share = undefined;
    try M.query(swapped, &seeds2[0], &seeds2[1], &shares2);
    try M.answerAggregate(0, &shares2[0], database, a0[0..n_words]);
    try M.answerAggregate(1, &shares2[1], database, a1[0..n_words]);
    for (0..n_words) |j| sum_b[j] = a0[j] +% a1[j];
    try testing.expectEqualSlices(M.Word, sum_a[0..n_words], sum_b[0..n_words]);

    // The aggregate download is k-independent — one record-sized block.
    try testing.expectEqual(P.answerWords(record_len), M.aggregateWords(record_len));
}

test "SELF: multi-index wire round-trip through both untrusted boundaries" {
    const P = Pir(6, 16);
    const k = 3;
    const M = P.Multi(k);
    const record_len = 40;
    const count = 50;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const database = try Database.init(&bytes, record_len);
    const n_words = try M.answerWords(record_len);
    const n_bytes = try M.answerBytesLen(record_len);
    const indices = [k]usize{ 49, 7, 0 };
    const seeds = detSeedsK(k, 5150);

    var shares: [2]M.Share = undefined;
    try M.query(indices, &seeds[0], &seeds[1], &shares);

    var wire0: [M.share_len]u8 = undefined;
    var wire1: [M.share_len]u8 = undefined;
    M.shareToBytes(&shares[0], &wire0);
    M.shareToBytes(&shares[1], &wire1);

    var words: [k * 3]M.Word = undefined;
    var ans0: [k * 48]u8 = undefined;
    var ans1: [k * 48]u8 = undefined;
    var parsed0: M.Share = undefined;
    try M.shareFromBytes(&parsed0, &wire0);
    try M.answer(0, &parsed0, database, words[0..n_words]);
    try P.answerToBytes(words[0..n_words], ans0[0..n_bytes]);
    var parsed1: M.Share = undefined;
    try M.shareFromBytes(&parsed1, &wire1);
    try M.answer(1, &parsed1, database, words[0..n_words]);
    try P.answerToBytes(words[0..n_words], ans1[0..n_bytes]);

    var got: [k * record_len]u8 = undefined;
    try M.reconstructFromBytes(ans0[0..n_bytes], ans1[0..n_bytes], record_len, &got);
    for (indices, 0..) |idx, j| {
        try testing.expectEqualSlices(
            u8,
            try database.record(idx),
            got[j * record_len ..][0..record_len],
        );
    }

    // the two-step path must agree with the streaming one
    var w0: [k * 3]M.Word = undefined;
    var w1: [k * 3]M.Word = undefined;
    try P.answerFromBytes(ans0[0..n_bytes], w0[0..n_words]);
    try P.answerFromBytes(ans1[0..n_bytes], w1[0..n_words]);
    var got2: [k * record_len]u8 = undefined;
    try M.reconstruct(w0[0..n_words], w1[0..n_words], record_len, &got2);
    try testing.expectEqualSlices(u8, &got, &got2);
}

test "SELF: every record influences every block of a multi-index answer" {
    // The access-pattern claim, per block. A server that skipped a record for
    // one instance — or reused one instance's evaluation for another — would
    // leave some block unchanged when that record is perturbed.
    const M = Pir(5, 4).Multi(3);
    const record_len = 8;
    const count = 20;
    var bytes: [count * record_len]u8 = undefined;
    fillDb(&bytes, record_len);
    const seeds = detSeedsK(3, 8888);
    var shares: [2]M.Share = undefined;
    try M.query(.{ 3, 14, 0 }, &seeds[0], &seeds[1], &shares);
    const per = 2;
    const n_words = try M.answerWords(record_len);

    var base: [3 * per]M.Word = undefined;
    try M.answer(0, &shares[0], try Database.init(&bytes, record_len), base[0..n_words]);

    for (0..count) |x| {
        bytes[x * record_len] ^= 0x01;
        var perturbed: [3 * per]M.Word = undefined;
        try M.answer(0, &shares[0], try Database.init(&bytes, record_len), perturbed[0..n_words]);
        bytes[x * record_len] ^= 0x01;
        for (0..3) |j| {
            try testing.expect(!std.mem.eql(
                M.Word,
                base[j * per ..][0..per],
                perturbed[j * per ..][0..per],
            ));
        }
    }
}

test "SELF: multi-index geometry errors are returned, never asserted" {
    const M = Pir(3, 4).Multi(2);
    const seeds = detSeedsK(2, 1);

    // an index outside the domain, in either slot
    var scratch: [2]M.Share = undefined;
    try testing.expectError(error.IndexOutOfDomain, M.query(.{ 8, 0 }, &seeds[0], &seeds[1], &scratch));
    try testing.expectError(error.IndexOutOfDomain, M.query(.{ 0, 8 }, &seeds[0], &seeds[1], &scratch));

    // seed reuse across the two instances — the leak guard, surfaced here
    var dup0 = seeds[0];
    dup0[1] = dup0[0];
    var dup1 = seeds[1];
    dup1[1] = dup1[0];
    try testing.expectError(error.SeedReuse, M.query(.{ 0, 1 }, &dup0, &dup1, &scratch));

    var shares: [2]M.Share = undefined;
    try M.query(.{ 0, 1 }, &seeds[0], &seeds[1], &shares);

    var bytes: [4 * 6]u8 = undefined;
    fillDb(&bytes, 6);
    const database = try Database.init(&bytes, 6);
    var out: [4]M.Word = undefined;
    try testing.expectError(error.AnswerLengthMismatch, M.answer(0, &shares[0], database, out[0..3]));

    var big: [9 * 6]u8 = undefined;
    fillDb(&big, 6);
    try testing.expectError(
        error.DomainTooSmall,
        M.answer(0, &shares[0], try Database.init(&big, 6), &out),
    );

    var sc_m: M.Share = undefined;
    try testing.expectError(error.ShareLengthMismatch, M.shareFromBytes(&sc_m, &@as([3]u8, @splat(0))));
    try testing.expectError(
        error.ShareLengthMismatch,
        M.shareFromBytes(&sc_m, &@as([M.share_len + 1]u8, @splat(0))),
    );
    // exactly one share's worth is NOT enough for a two-instance share
    try testing.expectError(
        error.ShareLengthMismatch,
        M.shareFromBytes(&sc_m, &@as([M.share_len / 2]u8, @splat(0))),
    );

    var rec: [2 * 6]u8 = undefined;
    try testing.expectError(error.AnswerLengthMismatch, M.reconstruct(out[0..3], &out, 6, &rec));
    try testing.expectError(error.RecordsLengthMismatch, M.reconstruct(&out, &out, 6, rec[0..6]));
    var buf: [7]u8 = undefined;
    try testing.expectError(error.AnswerLengthMismatch, M.reconstructFromBytes(&buf, &buf, 6, &rec));

    // Mutation run: a too-LONG records_out, and the aggregate's
    // domain check, had no test.
    var rec_long: [2 * 6 + 1]u8 = undefined;
    try testing.expectError(error.RecordsLengthMismatch, M.reconstruct(&out, &out, 6, &rec_long));
    var ans_bytes: [4 * 4]u8 = @splat(0);
    try testing.expectError(
        error.RecordsLengthMismatch,
        M.reconstructFromBytes(&ans_bytes, &ans_bytes, 6, &rec_long),
    );
    var agg: [2]M.Word = undefined;
    try testing.expectError(
        error.DomainTooSmall,
        M.answerAggregate(0, &shares[0], try Database.init(&big, 6), &agg),
    );
}

test "SELF: exhaustive length sweep over the multi-index untrusted boundaries" {
    // The same discipline as the single-index sweep: exactly the right length
    // must be accepted and EVERY other length rejected — both directions, so a
    // parser that rejects everything cannot pass. This is what caught the
    // count-from-input bug shape in the single-index codec.
    const k = 2;
    const M = Pir(4, 4).Multi(k);
    var b0: [32]u8 = undefined;
    var b1: [32]u8 = undefined;
    for (&b0, 0..) |*b, i| b.* = @truncate(i * 7 + 1);
    for (&b1, 0..) |*b, i| b.* = @truncate(i * 11 + 3);
    var rec: [24]u8 = undefined;

    for (0..b0.len + 1) |l0| for (0..b1.len + 1) |l1| for (0..13) |record_len| {
        // records_out must be k*record_len; feed the right one and a wrong one.
        const need = try M.answerBytesLen(record_len);
        const r = M.reconstructFromBytes(b0[0..l0], b1[0..l1], record_len, rec[0 .. k * record_len]);
        if (l0 == need and l1 == need) try r else try testing.expectError(error.AnswerLengthMismatch, r);
        // With the answers the right length, a records_out that is one block
        // short must still be rejected — on its own error, never half-filled.
        // (The answer lengths are checked first, so this is only meaningful
        // once they are correct; asserting it unconditionally would only be
        // re-testing the answer-length check under a different name.)
        if (record_len > 0 and l0 == need and l1 == need) {
            try testing.expectError(
                error.RecordsLengthMismatch,
                M.reconstructFromBytes(b0[0..l0], b1[0..l1], record_len, rec[0..record_len]),
            );
        }
    };

    var big: [3 * M.share_len]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @truncate(i);
    for (0..big.len + 1) |n| {
        var sh: M.Share = undefined;
        const r = M.shareFromBytes(&sh, big[0..n]);
        if (n == M.share_len) try r else try testing.expectError(error.ShareLengthMismatch, r);
    }
}

// ── keyword lookup ────────────────────────────────────────────────────────
//
// The keyword layer is a PUBLIC total map (SHA-256 → the low domain_bits
// bits) composed in front of the unchanged index protocol. What these tests
// pin: the map's exact definition (independently re-derived), that
// `queryKeyword` is definitionally `query ∘ keywordIndex` (byte-identical
// shares), that a miss is mechanically the same call as a hit — including a
// miss past the record count — and the design's honest cost run as a test: a
// collision makes the losing keyword's record unreachable (a false negative,
// not a leak). Plus the demonstration of the wrapper that must NOT be built.

test "SELF: keywordIndex is deterministic, in-domain; queryKeyword is exactly query∘keywordIndex" {
    const P = Pir(8, 4);
    const kws = [_][]const u8{ "", "a", "alpha", "the same words", "the same words " };
    for (kws, 0..) |kw, i| {
        try testing.expectEqual(P.keywordIndex(kw), P.keywordIndex(kw));
        const idx = P.keywordIndex(kw);
        try testing.expect(idx < P.domain_size);

        // Definitional, pinned as bytes: the keyword wrapper adds NOTHING to
        // the query — same seeds, byte-identical shares.
        const seeds = detSeeds(424242 + i);
        var via_kw: [2]P.Share = undefined;
        try P.queryKeyword(kw, &seeds[0], &seeds[1], &via_kw);
        var via_idx: [2]P.Share = undefined;
        try P.query(idx, &seeds[0], &seeds[1], &via_idx);
        var b_kw: [P.share_len]u8 = undefined;
        var b_idx: [P.share_len]u8 = undefined;
        for (0..2) |b| {
            P.shareToBytes(&via_kw[b], &b_kw);
            P.shareToBytes(&via_idx[b], &b_idx);
            try testing.expectEqualSlices(u8, &b_idx, &b_kw);
        }
    }
    // Two instantiations mask different bit counts of the SAME hash, so the
    // smaller domain's index is the larger one's low bits.
    try testing.expectEqual(
        Pir(8, 4).keywordIndex("alpha") & 0xF,
        Pir(4, 4).keywordIndex("alpha"),
    );
}

test "DERIVED: keywordIndex equals an independent re-derivation of SHA-256 + power-of-two reduction" {
    // Route B builds the index bit by bit straight from the hash bytes — no
    // readInt, no mask — so a transcription bug in the reduction step (wrong
    // endianness, wrong byte window, off-by-one in the mask width) breaks the
    // agreement even though both routes hash the same keyword.
    const P = Pir(12, 4);
    const kws = [_][]const u8{ "", "k", "keyword-pir", "\xff\x00\xff" };
    for (kws) |kw| {
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(kw, &h, .{});
        var want: usize = 0;
        for (0..12) |i| {
            const bit: usize = (h[i / 8] >> @intCast(i % 8)) & 1;
            want |= bit << @intCast(i);
        }
        try testing.expectEqual(want, P.keywordIndex(kw));
    }
}

test "SELF: keyword retrieval — a hit returns the record; a miss is the SAME call, incl. past the record count" {
    const P = Pir(8, 4);
    const record_len = 16; // record's own key field (8 bytes) + payload
    const count = P.domain_size; // every slot materialized
    var bytes: [count * record_len]u8 = undefined;
    @memset(&bytes, 0xFF); // filler: a key field no zero-padded keyword has

    // The database-builder's side of the convention: record for `kw` lives at
    // `keywordIndex(kw)`. Four keywords, pairwise-distinct slots (verified).
    const kws = [_][]const u8{ "alpha", "bravo", "charlie", "delta" };
    var idxs: [kws.len]usize = undefined;
    for (kws, &idxs) |kw, *ix| ix.* = P.keywordIndex(kw);
    for (idxs, 0..) |a, i| for (idxs[0..i]) |b| try testing.expect(a != b);
    for (kws, idxs) |kw, ix| {
        const rec = bytes[ix * record_len ..][0..record_len];
        @memset(rec, 0);
        @memcpy(rec[0..kw.len], kw);
        rec[8] = @truncate(ix); // payload distinguishes records
    }
    const database = try Database.init(&bytes, record_len);
    const n_words = P.answerWords(record_len);
    var a0: [4]P.Word = undefined;
    var a1: [4]P.Word = undefined;
    var got: [record_len]u8 = undefined;

    // Hits: retrieval by keyword, key field matches locally.
    for (kws, idxs, 0..) |kw, ix, i| {
        const seeds = detSeeds(9000 + i);
        var shares: [2]P.Share = undefined;
        try P.queryKeyword(kw, &seeds[0], &seeds[1], &shares);
        try P.answer(0, &shares[0], database, a0[0..n_words]);
        try P.answer(1, &shares[1], database, a1[0..n_words]);
        try P.reconstruct(a0[0..n_words], a1[0..n_words], &got);
        try testing.expectEqualSlices(u8, kw, got[0..kw.len]);
        try testing.expectEqual(@as(u8, @truncate(ix)), got[8]);
    }

    // Miss on a filler slot: the SAME single call — no error, no branch —
    // and "absent" is learned only locally, from the key-field mismatch.
    {
        const kw = "not-present";
        const ix = P.keywordIndex(kw);
        for (idxs) |occupied| try testing.expect(ix != occupied); // it IS a miss
        const seeds = detSeeds(9100);
        var shares: [2]P.Share = undefined;
        try P.queryKeyword(kw, &seeds[0], &seeds[1], &shares);
        try P.answer(0, &shares[0], database, a0[0..n_words]);
        try P.answer(1, &shares[1], database, a1[0..n_words]);
        try P.reconstruct(a0[0..n_words], a1[0..n_words], &got);
        try testing.expect(!std.mem.eql(u8, kw, got[0..kw.len])); // filler came back
    }

    // Miss PAST the record count: domain 256 over a 100-record database. The
    // map is total and `queryKeyword` must not "helpfully" range-check
    // against any notion of the database (it has none): the query must
    // succeed and reconstruct to the base layer's documented all-zero. This
    // is the assertion that catches any smuggled-in existence/validity check.
    {
        const small = try Database.init(bytes[0 .. 100 * record_len], record_len);
        var buf: [16]u8 = undefined;
        var t: usize = 0;
        const kw = while (t < 1000) : (t += 1) {
            const cand = std.mem.print(&buf, "far-{d}", .{t}) catch unreachable;
            if (P.keywordIndex(cand) >= 100) break cand;
        } else unreachable;
        const seeds = detSeeds(9200);
        var shares: [2]P.Share = undefined;
        try P.queryKeyword(kw, &seeds[0], &seeds[1], &shares);
        try P.answer(0, &shares[0], small, a0[0..n_words]);
        try P.answer(1, &shares[1], small, a1[0..n_words]);
        try P.reconstruct(a0[0..n_words], a1[0..n_words], &got);
        try testing.expectEqualSlices(u8, &@as([record_len]u8, @splat(0)), &got);
    }
}

test "SELF: colliding keywords — the occupant comes back for BOTH; the loser gets a LOCAL false negative" {
    // The design's honest cost, executable rather than prose: at
    // domain_bits=4 a collision is easy to find. The builder placed one of
    // the two keywords; retrieval by EITHER keyword is the same call and
    // returns the occupant; the losing keyword discovers the mismatch only
    // after reconstructing, locally. Nothing branched, nothing retried,
    // nothing leaked — the correctness cost the provisioning rule
    // (domain_bits ≥ 2·log2(N) + log2(1/ε) − 1) exists to keep rare.
    const P = Pir(4, 4);
    const record_len = 12;

    // find two colliding keywords in a deterministic candidate sequence
    // (pigeonhole: 17 candidates over 16 slots guarantee one)
    var first: [P.domain_size]?usize = @splat(null);
    var buf_a: [16]u8 = undefined;
    var buf_b: [16]u8 = undefined;
    var kw_a: []const u8 = undefined;
    var kw_b: []const u8 = undefined;
    var t: usize = 0;
    const idx = outer: while (t < 100) : (t += 1) {
        const cand = std.mem.print(&buf_b, "kw-{d}", .{t}) catch unreachable;
        const ix = P.keywordIndex(cand);
        if (first[ix]) |prev| {
            kw_b = cand;
            kw_a = std.mem.print(&buf_a, "kw-{d}", .{prev}) catch unreachable;
            break :outer ix;
        }
        first[ix] = t;
    } else unreachable;
    try testing.expect(!std.mem.eql(u8, kw_a, kw_b));
    try testing.expectEqual(idx, P.keywordIndex(kw_a)); // a verified collision
    try testing.expectEqual(idx, P.keywordIndex(kw_b));

    var bytes: [P.domain_size * record_len]u8 = undefined;
    @memset(&bytes, 0xFF);
    { // the builder placed kw_a; kw_b lost the slot
        const rec = bytes[idx * record_len ..][0..record_len];
        @memset(rec, 0);
        @memcpy(rec[0..kw_a.len], kw_a);
    }
    const database = try Database.init(&bytes, record_len);
    const n_words = P.answerWords(record_len);
    var a0: [3]P.Word = undefined;
    var a1: [3]P.Word = undefined;
    var got_a: [record_len]u8 = undefined;
    var got_b: [record_len]u8 = undefined;

    inline for (.{ .{ &got_a, 1111 }, .{ &got_b, 2222 } }, 0..) |case, which| {
        const kw = if (which == 0) kw_a else kw_b;
        const seeds = detSeeds(case[1]);
        var shares: [2]P.Share = undefined;
        try P.queryKeyword(kw, &seeds[0], &seeds[1], &shares);
        try P.answer(0, &shares[0], database, a0[0..n_words]);
        try P.answer(1, &shares[1], database, a1[0..n_words]);
        try P.reconstruct(a0[0..n_words], a1[0..n_words], case[0]);
    }
    // Both got the occupant's record — byte-identical answers.
    try testing.expectEqualSlices(u8, &got_a, &got_b);
    // kw_a's local check passes; kw_b's fails → false negative, found locally.
    try testing.expectEqualSlices(u8, kw_a, got_a[0..kw_a.len]);
    try testing.expect(!std.mem.eql(u8, kw_b, got_b[0..kw_b.len]));
}

test "SELF: what must NOT be built — an existence precheck makes presence observable; queryKeyword does not" {
    // The tempting wrapper: keep a local set of known keys and skip the query
    // on a miss (a Bloom filter, a cached directory — same shape). Its defect
    // needs no cryptanalysis: the number of queries EMITTED depends on
    // presence, and query count/timing on the wire is exactly what a server
    // observes. Simulated by counting emissions.
    const P = Pir(6, 4);
    const known = [_][]const u8{ "alpha", "bravo" };

    const naive = struct {
        // the WRONG wrapper, deliberately local to this test
        fn queriesEmitted(known_set: []const []const u8, kw: []const u8) usize {
            for (known_set) |k| {
                if (std.mem.eql(u8, k, kw)) return 1; // present → query
            }
            return 0; // "absent" → skip. THIS is the presence leak.
        }
    };
    const hit_emits = naive.queriesEmitted(&known, "alpha");
    const miss_emits = naive.queriesEmitted(&known, "zulu");
    try testing.expectEqual(@as(usize, 1), hit_emits);
    try testing.expectEqual(@as(usize, 0), miss_emits);
    try testing.expect(hit_emits != miss_emits); // presence is on the wire

    // queryKeyword: one query per lookup, unconditionally. Both calls
    // succeed, both emit exactly one fixed-length share pair — the call
    // shape carries no presence bit. (That the share BYTES hide the index is
    // the DPF's hiding property, pinned in privacy_test.zig; the call shape
    // is what this test pins.)
    var emitted: usize = 0;
    inline for (.{ "alpha", "zulu" }, 0..) |kw, i| {
        const seeds = detSeeds(7700 + i);
        var shares: [2]P.Share = undefined;
        try P.queryKeyword(kw, &seeds[0], &seeds[1], &shares);
        emitted += 1;
        var w: [P.share_len]u8 = undefined;
        P.shareToBytes(&shares[0], &w); // same compile-time length either way
    }
    try testing.expectEqual(@as(usize, 2), emitted);
}

// ── fuzz: the untrusted boundaries ────────────────────────────────────────
//
// A server parses a client's share; a client parses two servers' answers.
// Both are "bytes from a peer" and are held to CONVENTIONS.md §7.1's
// never-panic-on-arbitrary-input bar.

const FuzzPir = Pir(8, 4);

/// Eight octets of little-endian tail, for the `smith.value(u64)` knobs a
/// harness reads after its slices.
///
/// ⛔ Every knob in this file's harnesses used to be a `valueRangeAtMost`
/// placed AFTER the byte draws, which is the range minimum on every replay:
/// `record_len` 0, `record_count` 1 (or 0), `party` 0, `m` 1. So the database
/// geometry, the server identity and the MAC scalar were constants, and one
/// half of the two-party arithmetic — party 1 — had never run in a harness.
/// The knobs now travel in the seed, which keeps the byte draw first (what
/// `check-fuzz-reach` requires) and still lets `--fuzz` drive them.
fn seedTail(store: []u8, at: usize, v: u64) usize {
    std.mem.writeInt(u64, store[at..][0..8], v, .little);
    return at + 8;
}

/// A deterministic share, serialized, for the share-parsing corpora: the only
/// way to get one is out of this module's own `query`, since a DPF key is
/// pseudo-random output and no literal could be written by hand.
fn realShare(party: u1, index: usize, tag: u64) [FuzzPir.share_len]u8 {
    const seeds = detSeeds(tag);
    var shares: [2]FuzzPir.Share = undefined;
    FuzzPir.query(index, &seeds[0], &seeds[1], &shares) catch unreachable;
    var buf: [FuzzPir.share_len]u8 = undefined;
    FuzzPir.shareToBytes(&shares[party], &buf);
    return buf;
}

const ShareCorpus = struct {
    store: [2048]u8 = undefined,
    used: usize = 0,
    entries: [7][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *ShareCorpus, frame: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = self.store[self.used..][0..sd.len];
        self.used += sd.len;
        self.n += 1;
    }

    fn build(self: *ShareCorpus) []const []const u8 {
        var a = realShare(0, 3, 9001); // a real share, party 0
        self.push(&a);
        var b = realShare(1, 3, 9001); // its party-1 sibling
        self.push(&b);
        // A real share one octet off. `shareFromBytes` accepts it by design —
        // "a well-formed-length input that is not a real DPF key parses fine"
        // — so this is the seed that proves the CONTENT arrives, not just the
        // length: it parses to a share that is not either of the two above.
        a[FuzzPir.share_len / 2] ^= 0x40;
        self.push(&a);
        // The two length refusals, one octet either side of `share_len`.
        self.push(b[0 .. FuzzPir.share_len - 1]);
        var over: [FuzzPir.share_len + 1]u8 = undefined;
        @memcpy(over[0..FuzzPir.share_len], &b);
        over[FuzzPir.share_len] = 0xff;
        self.push(&over);
        // An all-zero share of the right length: a legal parse over degenerate
        // key material, which is a different thing from a legal parse over no
        // material at all.
        self.push(&@as([FuzzPir.share_len]u8, @splat(0)));
        // The one input this target ever ran before it had a corpus.
        self.push("");
        return self.entries[0..self.n];
    }
};

fn fuzzShareFromBytes(_: void, smith: *std.testing.Smith) !void {
    var buf: [FuzzPir.share_len + 8]u8 = undefined;
    // ⚠ One `smith.slice` call. `smith.bytes` followed by a ranged length gave
    // `len == 0` on every input, and `shareFromBytes` accepts exactly one
    // length — `share_len` — so this target had returned
    // `ShareLengthMismatch` on every round it had ever run, with the share
    // sitting unread in `buf`.
    const len: usize = smith.slice(&buf);
    var share: FuzzPir.Share = undefined;
    FuzzPir.shareFromBytes(&share, buf[0..len]) catch return;
    var out: [FuzzPir.share_len]u8 = undefined;
    FuzzPir.shareToBytes(&share, &out);
    std.mem.doNotOptimizeAway(&out);
}
test "fuzz shareFromBytes never panics" {
    var corpus: ShareCorpus = .{};
    try std.testing.fuzz({}, fuzzShareFromBytes, .{ .corpus = corpus.build() });
}

test "corpus: every share seed reaches shareFromBytes, and the counts are pinned" {
    // ⭐ `distinct` is the second number. `accepted` alone would not notice a
    // corpus that had collapsed to one frame, or one whose seeds all carry the
    // same share; `distinct` counts the shares that came back out and only
    // moves when a seed's own octets reach the parser.
    var corpus: ShareCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var seen: [7][FuzzPir.share_len]u8 = undefined;
    var distinct: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [FuzzPir.share_len + 8]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var share: FuzzPir.Share = undefined;
        FuzzPir.shareFromBytes(&share, buf[0..len]) catch continue;
        accepted += 1;
        var out: [FuzzPir.share_len]u8 = undefined;
        FuzzPir.shareToBytes(&share, &out);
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

/// ⛔ `fuzzAnswerHostileShare` is NOT one of the targets `check-fuzz-reach`
/// names — its first draw is a faithful `smith.bytes` into a fixed-size buffer,
/// which is the shape the gate calls healthy. It was dead all the same, and for
/// the reason the gate does not model: `bytes` consumes `@min(share_len,
/// in.len)` octets, so with no corpus the input was exhausted at that point and
/// **every draw after it returned its minimum** — `db_bytes` all zero,
/// `record_len` 1, `record_count` 1, `party` 0. One 1-byte record, one server,
/// an all-zero share, for ever. Reported as a gate gap, not fixed quietly.
///
/// The seed layout the draws now read: `share_len` raw octets (no header —
/// `bytes` has none), then a `testkit.fuzz` slice seed for the database, then
/// three eight-octet little-endian words: record_len, record_count, party.
const AnswerCorpus = struct {
    store: [4096]u8 = undefined,
    scratch: [128]u8 = undefined,
    used: usize = 0,
    entries: [6][]const u8 = undefined,
    n: usize = 0,

    fn push(
        self: *AnswerCorpus,
        key: []const u8,
        db_len: usize,
        record_len: u64,
        record_count: u64,
        party: u64,
    ) void {
        const start = self.used;
        @memcpy(self.store[start..][0..key.len], key);
        var at = start + key.len;
        const sd = testkit.fuzz.seedInto(self.store[at..], self.scratch[0..db_len]);
        at += sd.len;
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

    fn build(self: *AnswerCorpus) []const []const u8 {
        for (&self.scratch, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
        const a = realShare(0, 5, 4242);
        const b = realShare(1, 5, 4242);
        // The honest pair over an 8-record, 8-octet database — both parties,
        // so the `party == 1` half of the two-party arithmetic runs at all.
        self.push(&a, 64, 8, 8, 0);
        self.push(&b, 64, 8, 8, 1);
        // A record length that is not a whole number of words (4-octet words),
        // which is where the zero-padded last word lives.
        self.push(&a, 40, 5, 8, 0);
        // The widest geometry the buffers allow, and the narrowest.
        self.push(&b, 128, 16, 8, 1);
        self.push(&a, 8, 1, 8, 0);
        // An all-zero share over the geometry the collapsed harness used to
        // run: one 1-octet record, party 0. Kept so the old behaviour stays
        // covered rather than merely replaced.
        self.push(&@as([FuzzPir.share_len]u8, @splat(0)), 1, 1, 1, 0);
        return self.entries[0..self.n];
    }
};

fn fuzzAnswerHostileShare(_: void, smith: *std.testing.Smith) !void {
    // The full server-side path on a hostile share: parse, then compute an
    // answer with it. A share that parses is NOT a share that is valid — the
    // answer computation must survive arbitrary key material.
    var key_buf: [FuzzPir.share_len]u8 = undefined;
    smith.bytes(&key_buf);
    var share: FuzzPir.Share = undefined;
    FuzzPir.shareFromBytes(&share, &key_buf) catch return;

    var db_bytes: [128]u8 = undefined;
    const db_len: usize = smith.slice(&db_bytes);
    // ⚠ `value(u64)` and a `%`, never a ranged draw here: see `AnswerCorpus`.
    const record_len: usize = @intCast(1 + smith.value(u64) % 16);
    const record_count: usize = @intCast(1 + smith.value(u64) % 8);
    const used = @min(db_len, record_len * record_count);
    const database = Database.init(db_bytes[0..used], record_len) catch return;

    var out: [16]FuzzPir.Word = undefined;
    const n_words = FuzzPir.answerWords(record_len);
    const party: u1 = @truncate(smith.value(u64));
    try FuzzPir.answer(party, &share, database, out[0..n_words]);

    var wire: [64]u8 = undefined;
    try FuzzPir.answerToBytes(out[0..n_words], wire[0 .. n_words * 4]);
}
test "fuzz answer over a hostile share never panics" {
    var corpus: AnswerCorpus = .{};
    try std.testing.fuzz({}, fuzzAnswerHostileShare, .{ .corpus = corpus.build() });
}

test "corpus: the hostile-share answer seeds reach both parties, counts pinned" {
    // The second number here is `party1`: with the collapsed draws every knob
    // was its minimum, so `party` was 0 on every round and half the protocol's
    // arithmetic had never been executed by this harness. It is not derivable
    // from `answered`, which is why it is the one worth pinning.
    var corpus: AnswerCorpus = .{};
    const entries = corpus.build();
    var parsed: usize = 0;
    var answered: usize = 0;
    var party1: usize = 0;
    var records: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var key_buf: [FuzzPir.share_len]u8 = undefined;
        smith.bytes(&key_buf);
        var share: FuzzPir.Share = undefined;
        FuzzPir.shareFromBytes(&share, &key_buf) catch continue;
        parsed += 1;
        var db_bytes: [128]u8 = undefined;
        const db_len: usize = smith.slice(&db_bytes);
        const record_len: usize = @intCast(1 + smith.value(u64) % 16);
        const record_count: usize = @intCast(1 + smith.value(u64) % 8);
        const used = @min(db_len, record_len * record_count);
        const database = Database.init(db_bytes[0..used], record_len) catch continue;
        var out: [16]FuzzPir.Word = undefined;
        const n_words = FuzzPir.answerWords(record_len);
        const party: u1 = @truncate(smith.value(u64));
        if (party == 1) party1 += 1;
        try FuzzPir.answer(party, &share, database, out[0..n_words]);
        answered += 1;
        records += database.count();
    }
    try testing.expectEqual(entries.len, parsed);
    try testing.expectEqual(entries.len, answered);
    try testing.expectEqual(@as(usize, 2), party1);
    try testing.expectEqual(@as(usize, 41), records);
}

/// Seeds for `fuzzReconstruct`: two `testkit.fuzz` slice seeds (the two
/// servers' serialized answers) and then an eight-octet little-endian
/// `record_len`.
///
/// ⛔ The positive seeds are produced by running the protocol — `query`,
/// `answer` for both parties, `answerToBytes` — because a pair of answer
/// buffers that RECONSTRUCTS a known record cannot be written by hand: each is
/// pseudo-random and only their ring sum is meaningful. Arbitrary bytes of the
/// right length reconstruct *something*, which is why the guard checks the
/// honest pair against the database record rather than only counting accepts.
const ReconCorpus = struct {
    store: [4096]u8 = undefined,
    // 60, not 64: `Database.init` refuses a length that is not a whole
    // multiple of `record_len`, and 64 % 6 != 0.
    db_bytes: [60]u8 = undefined,
    used: usize = 0,
    entries: [8][]const u8 = undefined,
    n: usize = 0,

    const record_len: usize = 6;
    const index: usize = 5;

    fn push(self: *ReconCorpus, a0: []const u8, a1: []const u8, rl: u64) void {
        const start = self.used;
        var at = start + testkit.fuzz.seedInto(self.store[start..], a0).len;
        at += testkit.fuzz.seedInto(self.store[at..], a1).len;
        at = seedTail(&self.store, at, rl);
        self.entries[self.n] = self.store[start..at];
        self.used = at;
        self.n += 1;
    }

    /// The honest answer pair, serialized. `record_len` 6 is deliberately not
    /// a whole number of 4-octet words: the answer is 2 words = 8 octets, so
    /// the zero-padded tail word is part of every positive seed.
    fn honest(self: *ReconCorpus) [2][8]u8 {
        fillDb(&self.db_bytes, record_len);
        const database = Database.init(&self.db_bytes, record_len) catch unreachable;
        const seeds = detSeeds(31337);
        var shares: [2]FuzzPir.Share = undefined;
        FuzzPir.query(index, &seeds[0], &seeds[1], &shares) catch unreachable;
        var wire: [2][8]u8 = undefined;
        for (0..2) |p| {
            var words: [2]FuzzPir.Word = undefined;
            FuzzPir.answer(@intCast(p), &shares[p], database, &words) catch unreachable;
            FuzzPir.answerToBytes(&words, &wire[p]) catch unreachable;
        }
        return wire;
    }

    fn build(self: *ReconCorpus) []const []const u8 {
        var w = self.honest();
        self.push(&w[0], &w[1], record_len); // reconstructs database record 5
        // The same pair with one octet of server 0's answer changed: still the
        // right lengths, so it reconstructs — to the WRONG record. The client
        // has no way to tell, which is exactly what `verify.zig` exists for,
        // and this seed is what makes that reachable here.
        var tampered = w[0];
        tampered[3] ^= 0x80;
        self.push(&tampered, &w[1], record_len);
        // Server 1's answer one octet short: AnswerLengthMismatch.
        self.push(&w[0], w[1][0..7], record_len);
        // The honest pair with the record length misdeclared as 9, which needs
        // three words: the geometry, not the buffer, decides the length.
        self.push(&w[0], &w[1], 9);
        // A full-width geometry: 64-octet records, 16 words each side.
        const wide = @as([64]u8, @splat(0xa5));
        self.push(&wide, &wide, 64);
        // record_len 1 — one word, three octets of padding in it.
        self.push(&[_]u8{ 1, 2, 3, 4 }, &[_]u8{ 5, 6, 7, 8 }, 1);
        // ⛔ record_len 0 with two empty buffers. This one SUCCEEDS —
        // `answerWords(0)` is 0, so every length check compares 0 with 0 — and
        // it is exactly the input the collapsed harness ran on every round.
        // A guard that only asked "did it accept?" would have scored this
        // target 1 of 1 while it walked nothing.
        self.push("", "", 0);
        self.push("", "", 4); // and the same buffers against a real geometry
        return self.entries[0..self.n];
    }
};

fn fuzzReconstruct(_: void, smith: *std.testing.Smith) !void {
    // The client's side: two independently attacker-chosen answer buffers of
    // attacker-chosen length, plus an independently chosen record length.
    var b0: [96]u8 = undefined;
    var b1: [96]u8 = undefined;
    // ⚠ Two `smith.slice` calls. `bytes` + a ranged length gave `l0 = l1 = 0`
    // and `record_len = 0` on every input, and `reconstructFromBytes` ACCEPTS
    // that — 0 words against two 0-length buffers — so the target reported a
    // successful reconstruction of nothing, for ever.
    const l0: usize = smith.slice(&b0);
    const l1: usize = smith.slice(&b1);
    const record_len: usize = @intCast(smith.value(u64) % 65);
    var rec: [64]u8 = undefined;

    FuzzPir.reconstructFromBytes(b0[0..l0], b1[0..l1], rec[0..record_len]) catch return;

    var w0: [16]FuzzPir.Word = undefined;
    var w1: [16]FuzzPir.Word = undefined;
    const n_words = FuzzPir.answerWords(record_len);
    try FuzzPir.answerFromBytes(b0[0 .. n_words * 4], w0[0..n_words]);
    try FuzzPir.answerFromBytes(b1[0 .. n_words * 4], w1[0..n_words]);
    try FuzzPir.reconstruct(w0[0..n_words], w1[0..n_words], rec[0..record_len]);
}
test "fuzz reconstruct never panics" {
    var corpus: ReconCorpus = .{};
    try std.testing.fuzz({}, fuzzReconstruct, .{ .corpus = corpus.build() });
}

test "corpus: the reconstruct seeds carry real answers, and the counts are pinned" {
    // ⛔ `accepted` is NOT the reach number for this target — the all-zero
    // input is a legal reconstruction of a zero-length record, so a collapsed
    // corpus scores 100%. `octets` (record octets actually written) and
    // `honest_ok` (the one pair that reconstructs the database's own record)
    // are what only a real answer pair can produce.
    var corpus: ReconCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var octets: usize = 0;
    var honest_ok: usize = 0;
    const want = corpus.db_bytes[ReconCorpus.index * ReconCorpus.record_len ..][0..ReconCorpus.record_len];
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var b0: [96]u8 = undefined;
        var b1: [96]u8 = undefined;
        const l0: usize = smith.slice(&b0);
        const l1: usize = smith.slice(&b1);
        if (l0 != 0) nonempty += 1;
        const record_len: usize = @intCast(smith.value(u64) % 65);
        var rec: [64]u8 = undefined;
        FuzzPir.reconstructFromBytes(b0[0..l0], b1[0..l1], rec[0..record_len]) catch continue;
        accepted += 1;
        octets += record_len;
        if (record_len == ReconCorpus.record_len and std.mem.eql(u8, rec[0..record_len], want)) {
            honest_ok += 1;
        }
    }
    try testing.expectEqual(@as(usize, 6), nonempty);
    try testing.expectEqual(@as(usize, 5), accepted);
    try testing.expectEqual(@as(usize, 77), octets);
    try testing.expectEqual(@as(usize, 1), honest_ok);
}

const FuzzMulti = FuzzPir.Multi(3);

/// A deterministic multi-index share, serialized. As in the single-index case,
/// the only source of a real one is the module's own `query`.
fn realMultiShare(party: u1, indices: [3]usize, tag: u64) [FuzzMulti.share_len]u8 {
    var s0: [3]FuzzMulti.Seed = undefined;
    var s1: [3]FuzzMulti.Seed = undefined;
    for (0..3) |j| {
        const pair = detSeeds(tag *% 1_000_003 +% @as(u64, j));
        s0[j] = pair[0];
        s1[j] = pair[1];
    }
    var shares: [2]FuzzMulti.Share = undefined;
    FuzzMulti.query(indices, &s0, &s1, &shares) catch unreachable;
    var buf: [FuzzMulti.share_len]u8 = undefined;
    FuzzMulti.shareToBytes(&shares[party], &buf);
    return buf;
}

const MultiShareCorpus = struct {
    store: [4096]u8 = undefined,
    used: usize = 0,
    entries: [6][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *MultiShareCorpus, frame: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = self.store[self.used..][0..sd.len];
        self.used += sd.len;
        self.n += 1;
    }

    fn build(self: *MultiShareCorpus) []const []const u8 {
        var a = realMultiShare(0, .{ 1, 7, 200 }, 5150);
        self.push(&a);
        const b = realMultiShare(1, .{ 1, 7, 200 }, 5150);
        self.push(&b);
        // One octet off inside the SECOND sub-key: `k` is this server's own
        // compile-time parameter and is never read from the bytes, so the
        // parse still succeeds — with different key material.
        a[FuzzMulti.share_len / 3 + 4] ^= 0x11;
        self.push(&a);
        // ⛔ Truncated to the SINGLE-index share length: the one confusion a
        // codec with no count field has to refuse by length alone.
        self.push(b[0..FuzzPir.share_len]);
        self.push(&@as([FuzzMulti.share_len]u8, @splat(0)));
        self.push("");
        return self.entries[0..self.n];
    }
};

fn fuzzMultiShareFromBytes(_: void, smith: *std.testing.Smith) !void {
    var buf: [FuzzMulti.share_len + 8]u8 = undefined;
    // ⚠ One `smith.slice` call — see `fuzzShareFromBytes`. `len` was 0 on
    // every round, so the only length this parser accepts had never been
    // presented to it.
    const len: usize = smith.slice(&buf);
    var share: FuzzMulti.Share = undefined;
    FuzzMulti.shareFromBytes(&share, buf[0..len]) catch return;
    var out: [FuzzMulti.share_len]u8 = undefined;
    FuzzMulti.shareToBytes(&share, &out);
    std.mem.doNotOptimizeAway(&out);
}
test "fuzz multi-index shareFromBytes never panics" {
    var corpus: MultiShareCorpus = .{};
    try std.testing.fuzz({}, fuzzMultiShareFromBytes, .{ .corpus = corpus.build() });
}

test "corpus: every multi-index share seed reaches the parser, counts pinned" {
    var corpus: MultiShareCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var seen: [6][FuzzMulti.share_len]u8 = undefined;
    var distinct: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [FuzzMulti.share_len + 8]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var share: FuzzMulti.Share = undefined;
        FuzzMulti.shareFromBytes(&share, buf[0..len]) catch continue;
        accepted += 1;
        var out: [FuzzMulti.share_len]u8 = undefined;
        FuzzMulti.shareToBytes(&share, &out);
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

/// ⛔ Another target `check-fuzz-reach` does not name and that was dead all the
/// same — same shape as `AnswerCorpus`: a faithful `smith.bytes` into the
/// fixed-size key buffer exhausts the input, so `db_bytes` was all zero and
/// `record_len`/`record_count`/`party` were 1/1/0 on every round.
const MultiAnswerCorpus = struct {
    store: [8192]u8 = undefined,
    scratch: [128]u8 = undefined,
    used: usize = 0,
    entries: [5][]const u8 = undefined,
    n: usize = 0,

    fn push(
        self: *MultiAnswerCorpus,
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

    fn build(self: *MultiAnswerCorpus) []const []const u8 {
        for (&self.scratch, 0..) |*b, i| b.* = @truncate(i *% 17 +% 3);
        const a = realMultiShare(0, .{ 0, 3, 6 }, 606);
        const b = realMultiShare(1, .{ 0, 3, 6 }, 606);
        self.push(&a, 64, 8, 8, 0);
        self.push(&b, 64, 8, 8, 1); // the party-1 half, never run before
        // record_len 5: not a whole 4-octet word, so the answer's last word
        // is the zero-padded one.
        self.push(&a, 40, 5, 8, 0);
        self.push(&b, 128, 16, 8, 1);
        // The geometry the collapsed harness ran: one 1-octet record, party 0,
        // over an all-zero share.
        self.push(&@as([FuzzMulti.share_len]u8, @splat(0)), 1, 1, 1, 0);
        return self.entries[0..self.n];
    }
};

fn fuzzMultiAnswerHostileShare(_: void, smith: *std.testing.Smith) !void {
    // The whole multi-index server path on a hostile share: parse k sub-keys
    // out of arbitrary bytes, then compute both the k-block retrieval answer
    // and the aggregate with them. A share that parses is not a share that is
    // valid, and there are now k times as many ways for the key material to be
    // nonsense.
    var key_buf: [FuzzMulti.share_len]u8 = undefined;
    smith.bytes(&key_buf);
    var share: FuzzMulti.Share = undefined;
    FuzzMulti.shareFromBytes(&share, &key_buf) catch return;

    var db_bytes: [128]u8 = undefined;
    const db_len: usize = smith.slice(&db_bytes);
    const record_len: usize = @intCast(1 + smith.value(u64) % 16);
    const record_count: usize = @intCast(1 + smith.value(u64) % 8);
    const used = @min(db_len, record_len * record_count);
    const database = Database.init(db_bytes[0..used], record_len) catch return;
    const party: u1 = @truncate(smith.value(u64));

    var out: [3 * 16]FuzzMulti.Word = undefined;
    const n_words = try FuzzMulti.answerWords(record_len);
    try FuzzMulti.answer(party, &share, database, out[0..n_words]);

    var agg: [16]FuzzMulti.Word = undefined;
    const agg_words = FuzzMulti.aggregateWords(record_len);
    try FuzzMulti.answerAggregate(party, &share, database, agg[0..agg_words]);

    var wire: [3 * 64]u8 = undefined;
    try FuzzPir.answerToBytes(out[0..n_words], wire[0 .. n_words * 4]);
}
test "fuzz multi-index answer over a hostile share never panics" {
    var corpus: MultiAnswerCorpus = .{};
    try std.testing.fuzz({}, fuzzMultiAnswerHostileShare, .{ .corpus = corpus.build() });
}

test "corpus: the multi-index hostile-share seeds reach both parties, counts pinned" {
    var corpus: MultiAnswerCorpus = .{};
    const entries = corpus.build();
    var answered: usize = 0;
    var party1: usize = 0;
    var records: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var key_buf: [FuzzMulti.share_len]u8 = undefined;
        smith.bytes(&key_buf);
        var share: FuzzMulti.Share = undefined;
        FuzzMulti.shareFromBytes(&share, &key_buf) catch continue;
        var db_bytes: [128]u8 = undefined;
        const db_len: usize = smith.slice(&db_bytes);
        const record_len: usize = @intCast(1 + smith.value(u64) % 16);
        const record_count: usize = @intCast(1 + smith.value(u64) % 8);
        const used = @min(db_len, record_len * record_count);
        const database = Database.init(db_bytes[0..used], record_len) catch continue;
        const party: u1 = @truncate(smith.value(u64));
        if (party == 1) party1 += 1;
        var out: [3 * 16]FuzzMulti.Word = undefined;
        const n_words = try FuzzMulti.answerWords(record_len);
        try FuzzMulti.answer(party, &share, database, out[0..n_words]);
        answered += 1;
        records += database.count();
    }
    try testing.expectEqual(entries.len, answered);
    try testing.expectEqual(@as(usize, 2), party1);
    try testing.expectEqual(@as(usize, 33), records);
}

/// Seeds for `fuzzMultiReconstruct`: two slice seeds and then TWO eight-octet
/// little-endian words — `record_len` and `out_len`. The positive ones come out
/// of a real `query`/`answer` round, for the same reason as `ReconCorpus`.
const MultiReconCorpus = struct {
    store: [8192]u8 = undefined,
    db_bytes: [60]u8 = undefined, // see ReconCorpus: 64 % 6 != 0
    used: usize = 0,
    entries: [7][]const u8 = undefined,
    n: usize = 0,

    const record_len: usize = 6;
    const indices = [3]usize{ 2, 5, 9 };

    fn push(self: *MultiReconCorpus, a0: []const u8, a1: []const u8, rl: u64, ol: u64) void {
        const start = self.used;
        var at = start + testkit.fuzz.seedInto(self.store[start..], a0).len;
        at += testkit.fuzz.seedInto(self.store[at..], a1).len;
        at = seedTail(&self.store, at, rl);
        at = seedTail(&self.store, at, ol);
        self.entries[self.n] = self.store[start..at];
        self.used = at;
        self.n += 1;
    }

    /// The honest k-block answer pair: 3 blocks × 2 words × 4 octets = 24.
    fn honest(self: *MultiReconCorpus) [2][24]u8 {
        fillDb(&self.db_bytes, record_len);
        const database = Database.init(&self.db_bytes, record_len) catch unreachable;
        var s0: [3]FuzzMulti.Seed = undefined;
        var s1: [3]FuzzMulti.Seed = undefined;
        for (0..3) |j| {
            const pair = detSeeds(818_181 +% @as(u64, j));
            s0[j] = pair[0];
            s1[j] = pair[1];
        }
        var shares: [2]FuzzMulti.Share = undefined;
        FuzzMulti.query(indices, &s0, &s1, &shares) catch unreachable;
        var wire: [2][24]u8 = undefined;
        for (0..2) |p| {
            var words: [6]FuzzMulti.Word = undefined;
            FuzzMulti.answer(@intCast(p), &shares[p], database, &words) catch unreachable;
            FuzzPir.answerToBytes(&words, &wire[p]) catch unreachable;
        }
        return wire;
    }

    fn build(self: *MultiReconCorpus) []const []const u8 {
        var w = self.honest();
        self.push(&w[0], &w[1], record_len, 3 * record_len); // the k records
        // One octet of server 0's block 2 changed: right lengths, wrong
        // records, accepted — the base protocol has no integrity check.
        var tampered = w[0];
        tampered[10] ^= 0x20;
        self.push(&tampered, &w[1], record_len, 3 * record_len);
        // `records_out` sized for one record instead of k: RecordsLengthMismatch.
        self.push(&w[0], &w[1], record_len, record_len);
        // Server 1's answer one block short: AnswerLengthMismatch.
        self.push(&w[0], w[1][0..16], record_len, 3 * record_len);
        // The widest geometry the buffers allow: 32-octet records, 3×8 words.
        const wide = @as([96]u8, @splat(0x5a));
        self.push(&wide, &wide, 32, 96);
        // ⛔ The all-zero geometry, which SUCCEEDS: `answerWords(0)` is 0 and
        // `k * 0` is 0, so every length check compares 0 with 0. This is the
        // input the collapsed harness ran on every round, and a guard that
        // only counted accepts would have called it a pass.
        self.push("", "", 0, 0);
        self.push("", "", 4, 12); // the same buffers against a real geometry
        return self.entries[0..self.n];
    }
};

fn fuzzMultiReconstruct(_: void, smith: *std.testing.Smith) !void {
    // Two attacker-chosen answer buffers of attacker-chosen length, an
    // attacker-chosen record length, and a records_out whose length is chosen
    // independently of all three — the shape where a k-block layout could walk
    // off the end of a buffer.
    var b0: [192]u8 = undefined;
    var b1: [192]u8 = undefined;
    // ⚠ Slices, then two `value(u64)` knobs — see `fuzzReconstruct`. All four
    // quantities used to be the range minimum, i.e. 0/0/0/0, and that is a
    // geometry `reconstructFromBytes` ACCEPTS, so the assertions below held
    // vacuously on every round the target had ever run.
    const l0: usize = smith.slice(&b0);
    const l1: usize = smith.slice(&b1);
    const record_len: usize = @intCast(smith.value(u64) % 33);
    const out_len: usize = @intCast(smith.value(u64) % 97);
    var rec: [96]u8 = undefined;

    FuzzMulti.reconstructFromBytes(b0[0..l0], b1[0..l1], record_len, rec[0..out_len]) catch return;
    // If it succeeded, the geometry it accepted must be the only consistent
    // one — assert that rather than trusting it.
    try std.testing.expectEqual(try FuzzMulti.answerBytesLen(record_len), l0);
    try std.testing.expectEqual(l0, l1);
    try std.testing.expectEqual(3 * record_len, out_len);
}
test "fuzz multi-index reconstruct never panics" {
    var corpus: MultiReconCorpus = .{};
    try std.testing.fuzz({}, fuzzMultiReconstruct, .{ .corpus = corpus.build() });
}

test "corpus: the multi-index reconstruct seeds carry real answers, counts pinned" {
    var corpus: MultiReconCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var octets: usize = 0;
    var honest_ok: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var b0: [192]u8 = undefined;
        var b1: [192]u8 = undefined;
        const l0: usize = smith.slice(&b0);
        const l1: usize = smith.slice(&b1);
        if (l0 != 0) nonempty += 1;
        const record_len: usize = @intCast(smith.value(u64) % 33);
        const out_len: usize = @intCast(smith.value(u64) % 97);
        var rec: [96]u8 = undefined;
        FuzzMulti.reconstructFromBytes(b0[0..l0], b1[0..l1], record_len, rec[0..out_len]) catch continue;
        accepted += 1;
        octets += out_len;
        if (record_len == MultiReconCorpus.record_len and out_len == 3 * record_len) {
            var all = true;
            for (MultiReconCorpus.indices, 0..) |idx, j| {
                const want = corpus.db_bytes[idx * record_len ..][0..record_len];
                if (!std.mem.eql(u8, rec[j * record_len ..][0..record_len], want)) all = false;
            }
            if (all) honest_ok += 1;
        }
    }
    try testing.expectEqual(@as(usize, 5), nonempty);
    try testing.expectEqual(@as(usize, 4), accepted);
    try testing.expectEqual(@as(usize, 132), octets);
    try testing.expectEqual(@as(usize, 1), honest_ok);
}
