// SPDX-License-Identifier: MIT

//! search — the read side: bounded-edit-distance ("fuzzy") lookup over a frozen
//! `trie` buffer, IN PLACE, with no copy of the index and no per-query heap
//! allocation (caller supplies the result + key buffers).
//!
//! The frozen buffer is a `trie` index (magic `"ZTR1"`, see the `trie` module);
//! `fuzzysearch` adds NO bytes of its own — a fuzzysearch index and a trie index
//! are the same file. The typo tolerance lives entirely in this query
//! algorithm, not in the data.
//!
//! Algorithm — a Levenshtein automaton walked over the trie (Hanov's
//! "trie + dynamic-programming row" method; the design lineage of Lucene's
//! `FuzzyQuery` / Schulz–Mihov universal Levenshtein automaton). A DFS visits
//! trie nodes; at each node it holds one DP row `row[0..m]` where `row[j]` is the
//! OSA edit distance between the node's path string and `query[0..j]`. Descending
//! an edge extends the path by one byte and computes the child row from the
//! parent row (and the grandparent row, for the transposition term). A subtree
//! is PRUNED the moment its row minimum exceeds `k`: the row minimum is provably
//! non-decreasing down every path, so no descendant can then reach distance ≤ k.
//! A visit budget bounds worst-case work — the DoS guard.
//!
//! Every offset followed out of the (possibly untrusted) buffer is bounds- and
//! invariant-checked by `trie`'s `format` decoder; a corrupt buffer yields
//! `error.Corrupt`, never an OOB read, panic, or infinite loop. Traversal
//! termination rests on `trie`'s strictly monotone child-offset invariant.
//! Both `trie` formats are walked: in version 2 an edge stands for several
//! bytes (`label ++ tail`), and the DP extends one row per byte.

const std = @import("std");
const trie = @import("trie");
const format = trie.format;

pub const LoadError = format.LoadError;

/// Errors returned by `search`. `Corrupt` comes from `trie`'s bounds-checked
/// decoder on a malformed buffer; the rest are usage/limit errors.
pub const SearchError = format.DecodeError || error{
    /// A key path in the index is deeper than `max_depth` bytes.
    KeyTooLong,
    /// `query` is longer than `max_query_len` bytes.
    QueryTooLong,
    /// `k` exceeds `max_k`.
    DistanceTooLarge,
    /// A matched key does not fit its share (`key_buf.len / results.len`) of
    /// the caller's key buffer. Size `key_buf` as results.len × longest key.
    KeyBufTooSmall,
};

/// Longest `query` accepted. Fuzzy search is a partial-query search box; this is
/// generous. A longer query yields `error.QueryTooLong`.
pub const max_query_len: usize = 256;

/// Longest stored-key path the DFS walks. Comfortably above any address string;
/// a deeper key yields `error.KeyTooLong`. Bounds the inline DFS stacks.
pub const max_depth: usize = 1024;

/// Largest edit distance accepted, so the capped DP cell (`k + 1`) fits a u8.
pub const max_k: u8 = 254;

/// Options controlling `search`'s bounded work.
pub const Unit = enum {
    /// An edit is one byte (the default; a multi-byte character costs several).
    byte,
    /// An edit is one Unicode scalar value, so `e` for `ě` is one substitution and
    /// a transposition swaps two characters. Bytes that are not well-formed UTF-8
    /// count one symbol each; `distance.osaDistanceCodepoints` is the reference.
    /// The index itself is the same bytes either way.
    codepoint,
};

pub const SearchOptions = struct {
    /// What one edit is: a byte or a Unicode scalar value. `Match.distance` is in it.
    unit: Unit = .byte,
    /// Maximum number of trie nodes `search` may decode before it stops and
    /// reports `.truncated_budget`. This is the DoS guard: a short query with a
    /// large `k` sits above much of the set, so this caps worst-case latency.
    /// Row-minimum pruning means a well-formed query usually finishes far under
    /// budget. 0 means "unbounded" — do NOT use on attacker-influenced queries
    /// or untrusted buffers.
    ///
    /// The budget counts nodes, not the work per node: each byte of a node's
    /// label costs one row of up to 256 cells. A buffer someone else wrote can
    /// put a long label under every node, so verify such a buffer
    /// (`loadVerified`) and keep the budget low.
    max_visited: usize = 50_000,
};

/// One match returned by `search`. `key` borrows the caller-supplied `key_buf`,
/// not the frozen index — it is valid only until that buffer is reused.
pub const Match = struct {
    /// OSA edit distance between `query` and this key (0..=k).
    distance: u32,
    /// The caller's stored `u32` (a record id).
    value: u32,
    key: []const u8,
};

pub const SearchStatus = enum {
    /// The whole index was searched within budget; `items` is the exact best-N.
    complete,
    /// The visit budget was hit; `items` is a best-effort partial answer and may
    /// omit better matches that were never reached.
    truncated_budget,
};

pub const SearchResult = struct {
    items: []Match,
    status: SearchStatus,
};

/// Ranking: distance ascending, then stored value descending, then key
/// ascending (lexicographic bytes). Keys in a frozen trie are distinct, so this
/// is a total order — the top-N is unambiguous.
fn betterMatch(a: Match, b: Match) bool {
    if (a.distance != b.distance) return a.distance < b.distance;
    if (a.value != b.value) return a.value > b.value;
    return std.mem.lessThan(u8, a.key, b.key);
}

// ── Frozen: a loaded, query-ready view over a frozen trie buffer ─────────────

/// A loaded fuzzy-search view. Wraps a `trie.Frozen` (which validated the header
/// — magic, version, endian, header CRC, root offset). Zero-copy: the buffer is
/// kept by reference and may be a read-only mmap. Immutable → any number of
/// threads may search one `Frozen` concurrently.
pub const Frozen = struct {
    inner: trie.Frozen,

    /// Fast open: validate the header only (O(1)). Per-node bounds-checking
    /// during the search keeps traversal safe even though the body is not
    /// scanned here.
    pub fn load(buf: []const u8) LoadError!Frozen {
        return .{ .inner = try trie.Frozen.load(buf) };
    }

    /// Untrusted-file open: `load` plus a full node-region CRC check. Prefer for
    /// files crossing a trust boundary; the search is bounds-checked regardless,
    /// but this rejects silent bit-rot up front.
    pub fn loadVerified(buf: []const u8) LoadError!Frozen {
        return .{ .inner = try trie.Frozen.loadVerified(buf) };
    }

    pub fn keyCount(self: Frozen) u64 {
        return self.inner.keyCount();
    }

    /// Find every stored key within OSA edit distance `k` of `query`, ranked
    /// best-first (distance asc, value desc, key asc), into the caller's
    /// `results` and `key_buf`. Keeps the best `results.len` matches; if the
    /// full search completes within budget the returned items are the exact
    /// best-N (`status == .complete`), otherwise `.truncated_budget`.
    ///
    /// `key_buf` is SHARED across the `results.len` output slots — it is sliced
    /// into `results.len` equal strides, so it must hold
    /// `results.len × longest-matched-key` bytes; an undersized share yields
    /// `error.KeyBufTooSmall`.
    ///
    /// Zero heap allocation: the DP rows and DFS stack are fixed inline arrays,
    /// about 350 KB of stack. Call it (and `searchPrefix`) on a thread whose
    /// stack has that much to spare; a small default (some C libraries'
    /// threads, wasm) does not.
    pub fn search(
        self: Frozen,
        query: []const u8,
        k: u8,
        results: []Match,
        key_buf: []u8,
        opts: SearchOptions,
    ) SearchError!SearchResult {
        return switch (opts.unit) {
            inline else => |u| searchInto(false, u == .codepoint, self.inner, query, k, results, key_buf, opts),
        };
    }

    /// Typeahead: find every stored key that has a PREFIX within OSA edit distance `k`
    /// of `query` — the user typed the start of a key, typos included — ranked and
    /// bounded exactly as `search` (`Match.distance` is the best such prefix's
    /// distance; `search` compares against the whole key). The query itself may
    /// be as short as the user's partial input; an exact prefix has distance 0.
    /// Lucene's `FuzzySuggester` and Elasticsearch's fuzzy completion suggester
    /// answer the same question. Everything under an accepted prefix is a match,
    /// so a short query with `k >= 1` can sit above most of the set: the visit
    /// budget (`SearchOptions.max_visited`) is what bounds it, and `status`
    /// tells whether it was hit. Same buffers, errors and zero allocation as
    /// `search`.
    pub fn searchPrefix(
        self: Frozen,
        query: []const u8,
        k: u8,
        results: []Match,
        key_buf: []u8,
        opts: SearchOptions,
    ) SearchError!SearchResult {
        return switch (opts.unit) {
            inline else => |u| searchInto(true, u == .codepoint, self.inner, query, k, results, key_buf, opts),
        };
    }
};

// ── best-N selector (mirrors trie's, with the 3-key ranking) ─────────────────
//
// Fixed-capacity selector writing keys into caller storage. Physical key slots
// (`key_buf` split into N equal strides) are decoupled from rank order, so
// re-ranking never moves key bytes — a displaced slot is simply overwritten.

const Selector = struct {
    results: []Match,
    key_buf: []u8,
    stride: usize,
    count: usize = 0,

    fn init(results: []Match, key_buf: []u8) Selector {
        const n = results.len;
        const stride = if (n == 0) 0 else key_buf.len / n;
        return .{ .results = results, .key_buf = key_buf, .stride = stride };
    }

    fn slot(self: *Selector, i: usize) []u8 {
        return self.key_buf[i * self.stride ..][0..self.stride];
    }

    fn consider(self: *Selector, m: Match) SearchError!void {
        const n = self.results.len;
        if (n == 0) return;
        if (self.count == n and !betterMatch(m, self.results[n - 1])) return;
        if (m.key.len > self.stride) return error.KeyBufTooSmall;

        var dst: []u8 = undefined;
        if (self.count < n) {
            dst = self.slot(self.count);
        } else {
            // Recycle the (about-to-be-evicted) worst slot's physical storage.
            const worst_ptr = self.results[n - 1].key.ptr;
            const idx = (@intFromPtr(worst_ptr) - @intFromPtr(self.key_buf.ptr)) / self.stride;
            dst = self.slot(idx);
            self.count -= 1;
        }
        @memcpy(dst[0..m.key.len], m.key);
        const item = Match{ .distance = m.distance, .value = m.value, .key = dst[0..m.key.len] };

        // Insert into the sorted-by-rank prefix results[0..count].
        var pos: usize = 0;
        while (pos < self.count and !betterMatch(item, self.results[pos])) pos += 1;
        var j: usize = self.count;
        while (j > pos) : (j -= 1) self.results[j] = self.results[j - 1];
        self.results[pos] = item;
        self.count += 1;
    }
};

// ── the DP-over-trie walk ─────────────────────────────────────────────────────

/// The first symbol value of a byte that is not part of a well-formed UTF-8
/// sequence (`unit = .codepoint`): above every scalar value, so it never equals one.
const invalid_base: u32 = 0x110000;

/// Incremental UTF-8 decoder for `unit = .codepoint`: one symbol per scalar value,
/// and one symbol per byte of anything that is not well-formed (a stray
/// continuation byte, a lead that is never completed, an overlong or surrogate
/// encoding, a byte above F4). `distance.osaDistanceCodepoints` reads the same
/// rule with `std.unicode`.
const Dec = struct {
    need: u8 = 0, // continuation bytes still expected
    cnt: u8 = 0, // bytes pending (the lead and the continuations so far)
    val: u32 = 0,
    buf: [3]u8 = undefined,

    const Out = struct {
        syms: [4]u32 = undefined,
        n: usize = 0,
        fn push(o: *Out, v: u32) void {
            o.syms[o.n] = v;
            o.n += 1;
        }
    };

    fn contOk(lead: u8, cnt: u8, c: u8) bool {
        const lo: u8, const hi: u8 = if (cnt != 1) .{ 0x80, 0xBF } else switch (lead) {
            0xE0 => .{ 0xA0, 0xBF },
            0xED => .{ 0x80, 0x9F },
            0xF0 => .{ 0x90, 0xBF },
            0xF4 => .{ 0x80, 0x8F },
            else => .{ 0x80, 0xBF },
        };
        return c >= lo and c <= hi;
    }

    fn feed(self: *Dec, c: u8) Out {
        var o: Out = .{};
        if (self.need > 0) {
            if (contOk(self.buf[0], self.cnt, c)) {
                self.val = (self.val << 6) | (c & 0x3F);
                self.need -= 1;
                if (self.need == 0) {
                    o.push(self.val);
                    self.cnt = 0;
                    self.val = 0;
                } else {
                    self.buf[self.cnt] = c;
                    self.cnt += 1;
                }
                return o;
            }
            o = self.flush();
            self.* = .{};
        }
        switch (c) {
            0...0x7F => o.push(c),
            0xC2...0xDF => self.open(c, 1, c & 0x1F),
            0xE0...0xEF => self.open(c, 2, c & 0x0F),
            0xF0...0xF4 => self.open(c, 3, c & 0x07),
            else => o.push(invalid_base + c),
        }
        return o;
    }

    fn open(self: *Dec, c: u8, need: u8, val: u32) void {
        self.need = need;
        self.cnt = 1;
        self.val = val;
        self.buf[0] = c;
    }

    /// The pending bytes as the invalid symbols they become if the key ends here.
    fn flush(self: Dec) Out {
        var o: Out = .{};
        for (self.buf[0..self.cnt]) |b| o.push(invalid_base + b);
        return o;
    }
};

/// The query as symbols: bytes, or (`cp`) scalar values.
fn querySymbols(comptime cp: bool, query: []const u8, out: *[max_query_len]u32) usize {
    var n: usize = 0;
    if (!cp) {
        for (query) |c| {
            out[n] = c;
            n += 1;
        }
        return n;
    }
    var dec: Dec = .{};
    for (query) |c| {
        const o = dec.feed(c);
        for (o.syms[0..o.n]) |sy| {
            out[n] = sy;
            n += 1;
        }
    }
    const o = dec.flush();
    for (o.syms[0..o.n]) |sy| {
        out[n] = sy;
        n += 1;
    }
    return n;
}

/// The DP rows of one search: `rows[i]` is the row of the path's first `i` symbols
/// against the query's.
const Dp = struct {
    q: []const u32,
    cap: u16,
    rows: *[max_depth + 1][max_query_len + 1]u8,
    syms: *[max_depth + 1]u32, // syms[i]: the i-th symbol of the path (1-based)

    /// Compute `rows[si + 1]` from `rows[si]` (and `rows[si - 1]` for the
    /// transposition term) for the symbol `sym`; returns that row's minimum.
    fn extend(dp: Dp, si: usize, sym: u32) u16 {
        const m = dp.q.len;
        const prev = &dp.rows[si];
        const cur = &dp.rows[si + 1];
        cur[0] = @intCast(@min(@as(u16, @intCast(si + 1)), dp.cap));
        var row_min: u16 = cur[0];
        var j: usize = 1;
        while (j <= m) : (j += 1) {
            const cost: u16 = if (sym == dp.q[j - 1]) 0 else 1;
            var v: u16 = @min(@min(@as(u16, cur[j - 1]) + 1, @as(u16, prev[j]) + 1), @as(u16, prev[j - 1]) + cost);
            // Adjacent transposition: needs a previous symbol, sym == q[j-2] and
            // the symbol before it on the path == q[j-1].
            if (si >= 1 and j >= 2 and sym == dp.q[j - 2] and dp.syms[si] == dp.q[j - 1]) {
                v = @min(v, @as(u16, dp.rows[si - 1][j - 2]) + 1);
            }
            if (v > dp.cap) v = dp.cap;
            cur[j] = @intCast(v);
            if (v < row_min) row_min = v;
        }
        dp.syms[si + 1] = sym;
        return row_min;
    }
};

/// `depth` is the node's byte depth: in a v2 (path-compressed) index one edge
/// stands for `label ++ child.tail`, so a node can sit several bytes below
/// its parent, and the DP keeps one row per SYMBOL (a byte, or with
/// `unit = .codepoint` a scalar value), not per node.
/// `best` (prefix mode only): the smallest distance of an ancestor's path, itself
/// included, to the whole query; `k + 1` while none is within `k`. `settled`: no
/// longer path can beat `best` (the row minimum has reached it), so the rest of the
/// subtree needs no DP rows.
const Frame = struct { node: format.NodeView, edge_idx: u16, depth: usize, best: u8, settled: bool };

fn searchInto(
    comptime prefix: bool,
    comptime cp: bool,
    f: trie.Frozen,
    query: []const u8,
    k: u8,
    results: []Match,
    key_buf: []u8,
    opts: SearchOptions,
) SearchError!SearchResult {
    if (query.len > max_query_len) return error.QueryTooLong;
    if (k > max_k) return error.DistanceTooLarge;

    var sel = Selector.init(results, key_buf);
    const cap: u16 = @as(u16, k) + 1; // any true distance > k collapses to this

    var qbuf: [max_query_len]u32 = undefined;
    const m = querySymbols(cp, query, &qbuf);

    // DP rows, one per symbol depth on the current path. rows[i][0..m+1] is the
    // row for the path's first i symbols. u8 cells: every distance we care about
    // is ≤ k ≤ 254, and values above k are capped at `cap` (≤ 255).
    var row_store: [max_depth + 1][max_query_len + 1]u8 = undefined;
    var sym_store: [max_depth + 1]u32 = undefined;
    const dp: Dp = .{ .q = qbuf[0..m], .cap = cap, .rows = &row_store, .syms = &sym_store };
    // Reconstructed key: path_store[0..depth] are the bytes root→node.
    var path_store: [max_depth]u8 = undefined;
    var stack: [max_depth + 1]Frame = undefined;
    // codepoint unit: the decoder state and the symbol count at each byte depth.
    var dec_store: [if (cp) max_depth + 1 else 0]Dec = undefined;
    var sd_store: [if (cp) max_depth + 1 else 0]u16 = undefined;

    // Root: depth 0, path "". row[0][j] = min(j, cap) (j deletions from query).
    const root = try f.rootNode();
    {
        var j: usize = 0;
        while (j <= m) : (j += 1) row_store[0][j] = @intCast(@min(@as(u16, @intCast(j)), cap));
    }
    if (cp) {
        dec_store[0] = .{};
        sd_store[0] = 0;
    }
    if (root.terminal and row_store[0][m] <= k) {
        try sel.consider(.{ .distance = row_store[0][m], .value = root.value, .key = path_store[0..0] });
    }

    var sp: usize = 1;
    stack[0] = .{ .node = root, .edge_idx = 0, .depth = 0, .best = if (prefix) row_store[0][m] else @intCast(cap), .settled = prefix and row_store[0][m] == 0 };
    var visited: usize = 0;
    var status: SearchStatus = .complete;

    outer: while (sp > 0) {
        const top = &stack[sp - 1];
        if (top.edge_idx >= top.node.edge_count) {
            sp -= 1; // done with this node; backtrack
            continue;
        }
        const e = top.node.edge(top.edge_idx);
        top.edge_idx += 1;

        if (opts.max_visited != 0 and visited >= opts.max_visited) {
            status = .truncated_budget;
            break :outer;
        }
        visited += 1;

        const child = try format.follow(top.node, e.child); // bounds-checked
        const end = top.depth + 1 + child.tail.len; // child's byte depth
        if (end > max_depth) return error.KeyTooLong;

        // Extend the DP one row per symbol of the edge's string `label ++ tail`.
        var d = top.depth; // byte depth of the byte being added
        var si: usize = if (cp) sd_store[d] else d; // symbols on the path so far
        var dec: Dec = if (cp) dec_store[d] else .{};
        var pb: u8 = top.best; // prefix mode: best prefix distance on this path so far
        var settled = top.settled;
        var bi: usize = 0;
        while (bi <= child.tail.len) : (bi += 1) {
            const c = if (bi == 0) e.label else child.tail[bi - 1];
            path_store[d] = c;
            d += 1;
            if (settled) {
                // A prefix of this path is within `k` and no longer prefix can be
                // closer: every key below matches at `pb`, no row is needed.
                continue;
            }
            var fed: Dec.Out = .{};
            if (cp) {
                fed = dec.feed(c);
            } else {
                fed.push(c);
            }
            for (fed.syms[0..fed.n]) |sy| {
                const row_min = dp.extend(si, sy);
                si += 1;
                if (prefix and row_store[si][m] < pb) pb = row_store[si][m];
                if (prefix and pb <= k and row_min >= pb) settled = true;
                // Prune: if the whole row already exceeds k, no longer path can
                // reach ≤ k (row minimum is non-decreasing down every path). Skip
                // this subtree — even mid-edge.
                if (row_min > k and !(prefix and pb <= k)) continue :outer;
                if (settled) break;
            }
            if (cp) {
                dec_store[d] = dec;
                sd_store[d] = @intCast(si);
            }
        }

        if (child.terminal) {
            // A key that ends inside a UTF-8 sequence: its pending bytes are symbols too.
            var tsi = si;
            var tpb = pb;
            if (cp and !settled and dec.need > 0) {
                const fl = dec.flush();
                for (fl.syms[0..fl.n]) |sy| {
                    _ = dp.extend(tsi, sy);
                    tsi += 1;
                    if (prefix and row_store[tsi][m] < tpb) tpb = row_store[tsi][m];
                }
            }
            if (prefix) {
                if (tpb <= k) try sel.consider(.{ .distance = tpb, .value = child.value, .key = path_store[0..end] });
            } else if (row_store[tsi][m] <= k) {
                try sel.consider(.{ .distance = row_store[tsi][m], .value = child.value, .key = path_store[0..end] });
            }
        }
        stack[sp] = .{ .node = child, .edge_idx = 0, .depth = end, .best = pb, .settled = settled };
        sp += 1;
    }

    return .{ .items = results[0..sel.count], .status = status };
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

fn build(pairs: []const trie.Pair) ![]u8 {
    return trie.freezeFromPairs(testing.allocator, testing.allocator, pairs);
}

test "search: exact match at k=0" {
    const buf = try build(&.{
        .{ .key = "praha", .value = 1 },
        .{ .key = "plzen", .value = 2 },
        .{ .key = "brno", .value = 3 },
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [8]Match = undefined;
    var kb: [8 * 32]u8 = undefined;
    const r = try f.search("praha", 0, &results, &kb, .{});
    try testing.expectEqual(SearchStatus.complete, r.status);
    try testing.expectEqual(@as(usize, 1), r.items.len);
    try testing.expectEqualStrings("praha", r.items[0].key);
    try testing.expectEqual(@as(u32, 0), r.items[0].distance);
    try testing.expectEqual(@as(u32, 1), r.items[0].value);
}

test "search: one typo of each kind at k=1" {
    const buf = try build(&.{
        .{ .key = "vaclavske", .value = 10 },
        .{ .key = "namesti", .value = 20 },
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [8]Match = undefined;
    var kb: [8 * 32]u8 = undefined;
    // insertion: "vaclvske" -> "vaclavske" (missing 'a')
    // substitution: "vaclovske"
    // deletion: "vaaclavske" (extra 'a')
    // transposition: "vaclasvke" (sv <-> vs)? use "vacalvske" (al<->la)
    const queries = [_][]const u8{ "vaclvske", "vaclovske", "vaaclavske", "vaclasvke" };
    for (queries) |q| {
        const r = try f.search(q, 1, &results, &kb, .{});
        try testing.expect(r.items.len >= 1);
        var found = false;
        for (r.items) |it| if (std.mem.eql(u8, it.key, "vaclavske")) {
            found = true;
        };
        try testing.expect(found);
    }
}

test "search: k larger than key length matches everything" {
    const buf = try build(&.{
        .{ .key = "ab", .value = 1 },
        .{ .key = "cd", .value = 2 },
        .{ .key = "ef", .value = 3 },
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [8]Match = undefined;
    var kb: [8 * 16]u8 = undefined;
    const r = try f.search("zz", 10, &results, &kb, .{});
    try testing.expectEqual(@as(usize, 3), r.items.len);
}

test "search: empty query returns keys shorter than or equal to k" {
    const buf = try build(&.{
        .{ .key = "a", .value = 1 },
        .{ .key = "ab", .value = 2 },
        .{ .key = "abc", .value = 3 },
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [8]Match = undefined;
    var kb: [8 * 16]u8 = undefined;
    const r = try f.search("", 2, &results, &kb, .{});
    // "a" (d=1), "ab" (d=2) match; "abc" (d=3) does not.
    try testing.expectEqual(@as(usize, 2), r.items.len);
}

test "search: empty key in the set matches short queries" {
    const buf = try build(&.{
        .{ .key = "", .value = 42 },
        .{ .key = "xy", .value = 7 },
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [8]Match = undefined;
    var kb: [8 * 16]u8 = undefined;
    const r = try f.search("x", 1, &results, &kb, .{});
    // "" is distance 1 from "x"; "xy" is distance 1 too.
    try testing.expectEqual(@as(usize, 2), r.items.len);
}

test "search: ranking is distance asc, then value desc, then key asc" {
    const buf = try build(&.{
        .{ .key = "aaa", .value = 5 }, // d0 from query
        .{ .key = "aab", .value = 9 }, // d1
        .{ .key = "aac", .value = 9 }, // d1, ties aab on value -> key asc: aab<aac
        .{ .key = "abb", .value = 1 }, // d2
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [8]Match = undefined;
    var kb: [8 * 16]u8 = undefined;
    const r = try f.search("aaa", 2, &results, &kb, .{});
    try testing.expectEqual(@as(usize, 4), r.items.len);
    try testing.expectEqualStrings("aaa", r.items[0].key); // distance 0
    try testing.expectEqualStrings("aab", r.items[1].key); // d1, val9, key asc
    try testing.expectEqualStrings("aac", r.items[2].key); // d1, val9
    try testing.expectEqualStrings("abb", r.items[3].key); // d2
}

test "search: boundary — distance exactly k included, k+1 excluded" {
    const buf = try build(&.{
        .{ .key = "abcd", .value = 1 }, // d2 from "abxy"
        .{ .key = "abcy", .value = 2 }, // d1
        .{ .key = "wxyz", .value = 3 }, // d4
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [8]Match = undefined;
    var kb: [8 * 16]u8 = undefined;
    const r = try f.search("abxy", 2, &results, &kb, .{});
    // abcy d1, abcd d2 included; wxyz d4 excluded.
    try testing.expectEqual(@as(usize, 2), r.items.len);
    for (r.items) |it| try testing.expect(it.distance <= 2);
}

test "search: top-N truncation when more matches than result slots" {
    var b = try trie.Builder.init(testing.allocator);
    defer b.deinit();
    var kbuf: [16]u8 = undefined;
    var i: u32 = 0;
    while (i < 50) : (i += 1) {
        const key = try std.mem.print(&kbuf, "key{d:0>4}", .{i});
        try b.insert(key, i);
    }
    const buf = try b.freeze(testing.allocator);
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [3]Match = undefined;
    var kb: [3 * 16]u8 = undefined;
    // "key0000" matches many keys within k=2; only the best 3 are kept.
    const r = try f.search("key0000", 2, &results, &kb, .{});
    try testing.expectEqual(@as(usize, 3), r.items.len);
    // Still "complete": the full set was searched, only the output was capped.
    try testing.expectEqual(SearchStatus.complete, r.status);
}

test "search: budget exhaustion reported as truncated" {
    var b = try trie.Builder.init(testing.allocator);
    defer b.deinit();
    var kbuf: [16]u8 = undefined;
    var i: u32 = 0;
    while (i < 500) : (i += 1) {
        const key = try std.mem.print(&kbuf, "n{d:0>6}", .{i});
        try b.insert(key, i);
    }
    const buf = try b.freeze(testing.allocator);
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [5]Match = undefined;
    var kb: [5 * 16]u8 = undefined;
    const r = try f.search("n000000", 5, &results, &kb, .{ .max_visited = 8 });
    try testing.expectEqual(SearchStatus.truncated_budget, r.status);
}

test "search: usage-limit errors" {
    const buf = try build(&.{.{ .key = "a", .value = 1 }});
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [4]Match = undefined;
    var kb: [4 * 8]u8 = undefined;
    var longq: [max_query_len + 1]u8 = undefined;
    @memset(&longq, 'a');
    try testing.expectError(error.QueryTooLong, f.search(&longq, 1, &results, &kb, .{}));
    try testing.expectError(error.DistanceTooLarge, f.search("a", max_k + 1, &results, &kb, .{}));
}

test "search: limits are inclusive — query of max_query_len and k of max_k are accepted" {
    // WHY: the doc comments say a LONGER query / a k EXCEEDING max_k is an
    // error, so a value exactly at the limit must work (query.len == 256 fits
    // the DP row, k + 1 == 255 fits a u8 cell). Expected distances follow by
    // construction: a query equal to a key is distance 0; "aa" is 254
    // deletions away from 256 a's, i.e. exactly at k = max_k.
    var q: [max_query_len]u8 = undefined;
    @memset(&q, 'a');
    for ([_]trie.FreezeOptions{ .v1, .{ .v2 = .{} } }) |fmt| {
        const buf = try trie.freezeFromPairsWith(testing.allocator, testing.allocator, &.{
            .{ .key = &q, .value = 1 },
            .{ .key = "aa", .value = 3 },
            .{ .key = "b", .value = 4 }, // 256 edits away: excluded, but its DP cells reach 256
        }, fmt);
        defer testing.allocator.free(buf);
        const f = try Frozen.load(buf);
        var results: [3]Match = undefined;
        var kb: [3 * max_query_len]u8 = undefined;

        const r1 = try f.search(&q, 0, &results, &kb, .{ .max_visited = 0 });
        try testing.expectEqual(@as(usize, 1), r1.items.len);
        try testing.expectEqual(@as(u32, 1), r1.items[0].value);
        try testing.expectEqual(@as(u32, 0), r1.items[0].distance);

        const r2 = try f.search(&q, max_k, &results, &kb, .{ .max_visited = 0 });
        try testing.expectEqual(@as(usize, 2), r2.items.len);
        try testing.expectEqual(@as(u32, 0), r2.items[0].distance);
        try testing.expectEqual(@as(u32, 254), r2.items[1].distance);
        try testing.expectEqualStrings("aa", r2.items[1].key);
    }
}

test "search: a key that exactly fills its key_buf share is accepted" {
    // WHY: KeyBufTooSmall is documented as "a matched key does not fit its
    // share", so a key of exactly `stride` bytes fits.
    const buf = try build(&.{.{ .key = "praha", .value = 1 }});
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [1]Match = undefined;
    var kb: [5]u8 = undefined;
    const r = try f.search("praha", 0, &results, &kb, .{});
    try testing.expectEqual(@as(usize, 1), r.items.len);
    try testing.expectEqualStrings("praha", r.items[0].key);
    var kb4: [4]u8 = undefined;
    try testing.expectError(error.KeyBufTooSmall, f.search("praha", 0, &results, &kb4, .{}));
}

test "search: max_visited counts decoded nodes exactly (budget == work is complete, one less is truncated)" {
    // WHY: SearchOptions.max_visited is "the maximum number of trie nodes
    // search may decode". The root of this index has three leaf edges, so a
    // full walk decodes exactly 3 nodes: a budget of 3 completes, a budget of 2
    // must stop before the third.
    const buf = try build(&.{
        .{ .key = "a", .value = 1 },
        .{ .key = "b", .value = 2 },
        .{ .key = "c", .value = 3 },
    });
    defer testing.allocator.free(buf);
    const f = try Frozen.load(buf);
    var results: [4]Match = undefined;
    var kb: [4 * 4]u8 = undefined;
    const r3 = try f.search("a", 0, &results, &kb, .{ .max_visited = 3 });
    try testing.expectEqual(SearchStatus.complete, r3.status);
    try testing.expectEqual(@as(usize, 1), r3.items.len);
    const r2 = try f.search("a", 0, &results, &kb, .{ .max_visited = 2 });
    try testing.expectEqual(SearchStatus.truncated_budget, r2.status);
}

test "search: pruning keeps k=0 work to the query's own path" {
    // WHY: SPEC "Why the pruning is correct": a subtree is skipped the moment
    // its DP-row minimum exceeds k. For k = 0 only nodes whose path is a prefix
    // of the query survive, so an exact lookup decodes at most the sum of the
    // edge counts of the nodes along that one path: here 1 (n) + 1 + 1 + 1 +
    // 5 + 10 + 10 = 29 in the 6-digit v1 trie (v2 merges chains, never more).
    // Weaker pruning would still return the same match but expand the 10-way
    // fan-outs below mismatching edges, far over this budget.
    var kbuf: [16]u8 = undefined;
    for ([_]trie.FreezeOptions{ .v1, .{ .v2 = .{} } }) |fmt| {
        var pairs: [500]trie.Pair = undefined;
        var names: [500][7]u8 = undefined;
        for (0..500) |i| {
            _ = std.mem.print(&names[i], "n{d:0>6}", .{i}) catch unreachable;
            pairs[i] = .{ .key = &names[i], .value = @intCast(i) };
        }
        const buf = try trie.freezeFromPairsWith(testing.allocator, testing.allocator, &pairs, fmt);
        defer testing.allocator.free(buf);
        const f = try Frozen.load(buf);
        var results: [2]Match = undefined;
        const r = try f.search("n000123", 0, &results, &kbuf, .{ .max_visited = 29 });
        try testing.expectEqual(SearchStatus.complete, r.status);
        try testing.expectEqual(@as(usize, 1), r.items.len);
        try testing.expectEqual(@as(u32, 123), r.items[0].value);
    }
}
