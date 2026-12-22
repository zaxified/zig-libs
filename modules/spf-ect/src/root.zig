// SPDX-License-Identifier: MIT
//! spf-ect — deterministic shortest-path core with ECT-style tie-breaking.
//!
//! The graph is **directed** (`Graph.addArc`), with `Graph.addEdge` as the
//! symmetric-link convenience that adds both arcs at one weight; everything
//! below about symmetry/ECT describes graphs built the latter way, which is
//! what an 802.1aq fabric is. Directed arcs exist because a link-state
//! protocol's metric is per-interface and may differ per direction (ISO/IEC
//! 10589 §7.2.8.2), and no single per-link weight can represent that.
//!
//! Dijkstra shortest-path plus a totally-ordered, direction-independent tie-break
//! (the SPB/802.1aq ECT idea, portable to IP/ECMP) so that path(A→B) is always the
//! reverse of path(B→A), and a disjointness-minimizing second-tree variant (PRP
//! mode) — a greedy, equal-cost tie-break that steers onto unused links wherever
//! the graph offers one, not a max-flow disjoint-path guarantee. Pure graph
//! algorithm, zero I/O. Shared kernel of an SPB simulator and an encrypted
//! SCADA/OT L2VPN fabric.
//!
//! **Status: complete — both tiers implemented and property-tested.**
//! - **Graph, Dijkstra, public API, property-test harness (Sonnet scaffold).**
//!   Textbook single-source Dijkstra over a `Graph` builder with deterministic
//!   (sorted-by-neighbor-id) adjacency, plus the plumbing that calls out to the
//!   tie-break on every distance-tying relaxation.
//! - **`comparePaths` / `comparePathsDisjoint` (Fable core).** The genuinely hard
//!   part: a deterministic, *direction-independent* total order over equal-cost
//!   candidate paths (see each function's doc comment for the exact contract — the
//!   RFC 6329 / IEEE 802.1aq ECT path-vector idea, generalized off VLAN fabrics
//!   onto a plain weighted graph). Implemented as a lexicographic composite of a
//!   sorted node multiset (+inf-padded, extension-consistent), a sorted undirected
//!   edge multiset, and a forward-order totality backstop reachable only at
//!   identical sequences. The first two keys are preserved by path reversal, which
//!   is what makes `path(a, b) == reverse(path(b, a))`; `comparePathsDisjoint` adds
//!   a leading primary-tree overlap key for the overlap-minimizing PRP second tree.
//! - **Tests.** The property-test harness (symmetry, strict total order,
//!   brute-force `<=7`-node cross-check, disjoint-tree validity + disjointness)
//!   passes in full in both Debug and ReleaseFast.
//!
//! ## Usage
//! ```zig
//! const spf = @import("spf-ect");
//! var g = spf.Graph.init(gpa);
//! defer g.deinit();
//! try g.addEdge(0, 1, 4);
//! try g.addEdge(1, 2, 3);
//! const path = try spf.shortestPath(gpa, &g, 0, 2); // [0, 1, 2]
//! defer gpa.free(path);
//! ```

const std = @import("std");
const Allocator = std.mem.Allocator;
const Order = std.math.Order;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Deterministic symmetric shortest-path (Dijkstra) with a reversal-invariant ECT tie-break (RFC 6329 idea generalized) + maximally-disjoint second tree; pure graph algorithm",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    // Each Graph/Tree instance is caller-owned, single-threaded value state —
    // safe to use concurrently as long as distinct instances aren't shared.
    .concurrency = .reentrant,
    .model_after = "IEEE 802.1aq / RFC 6329 SPB ECT + Dijkstra",
    .deps = .{}, // std only
};

// ── graph ─────────────────────────────────────────────────────────────────

/// Node identity — a dense id in `[0, graph.nodeCount())`. Callers assign
/// ids; there is no separate "label" type.
pub const NodeId = u32;

/// Positive edge weight. `addEdge` REJECTS 0 (`error.ZeroWeight`): a 0-weight
/// edge can make `dist[u] == dist[v]` for adjacent `u`/`v`, which the ECT
/// tie-break can resolve into a `pred[u] == v, pred[v] == u` predecessor
/// 2-cycle — and `Tree.pathTo` walks that chain unbounded (a DoS). Requiring
/// `weight >= 1` keeps predecessor chains acyclic, exactly the invariant
/// Dijkstra's tie handling and PRP-style loop-free trees rely on.
pub const Weight = u32;

/// Path cost accumulator — wide enough that summing `Weight` edges along any
/// path in a graph with `< 2^32` nodes cannot overflow.
pub const Distance = u64;

/// Sentinel for "no path found" in `Tree.dist`.
pub const unreachable_dist: Distance = std.math.maxInt(Distance);

/// One directed arc `(owner of this adjacency list) → to`, as stored in
/// `Graph`'s adjacency. An undirected edge added via `addEdge` is two of
/// these, one in each endpoint's list, carrying the same weight; `addArc`
/// adds a single one, so the two directions of a link may carry different
/// weights (see `Graph`).
pub const Edge = struct {
    to: NodeId,
    weight: Weight,
};

/// A candidate (or resolved) path, source-first, destination-last.
pub const Path = []const NodeId;

/// Weighted **directed** graph with an undirected convenience constructor.
/// Nodes are the dense range `[0, nodeCount())`; `ensureNode`/`addEdge`/
/// `addArc` grow that range as needed (isolated nodes are allowed — e.g. to
/// reserve an id before its first edge exists).
///
/// The storage was always a per-node list of outgoing arcs and Dijkstra
/// always relaxed `u`'s list when expanding `u`, i.e. the *engine* has always
/// been directed; what was undirected was the only constructor, `addEdge`,
/// which writes the same weight into both endpoints' lists. `addArc` writes
/// one direction only, so a link may cost differently each way — required by
/// any link-state protocol whose metric is per-interface (ISO/IEC 10589
/// §7.2.8.2: "It is permissible for two endpoints to report different defined
/// values of the same metric for the same link. In this case, routes may be
/// asymmetric."). No extra storage: an asymmetric link occupies the same two
/// arc slots a symmetric one always did.
///
/// **Symmetry caveat.** `shortestPath(g, a, b) == reverse(shortestPath(g, b,
/// a))` (the ECT property `comparePaths` exists to provide) holds for graphs
/// built with `addEdge` only. On a graph with a genuinely asymmetric arc pair
/// the two directions have different *costs*, so no tie-break could make the
/// paths mirror each other — that is a property of the topology, not of the
/// comparator.
///
/// Adjacency lists are kept sorted by neighbor `NodeId` at all times, so
/// `neighbors(n)` — and therefore Dijkstra's relaxation order — never
/// depends on the order edges were added in. That determinism is what makes
/// the tie-break's job well-defined: the ONLY source of nondeterminism left
/// for a tie to resolve is genuine equal-cost alternative paths, never
/// incidental insertion order.
pub const Graph = struct {
    gpa: Allocator,
    /// `adj.items[n]` = node `n`'s outgoing edges, sorted by `.to`. Length
    /// is always `nodeCount()`; every id below it is a valid node.
    adj: std.ArrayList(std.ArrayList(Edge)),

    pub fn init(gpa: Allocator) Graph {
        return .{ .gpa = gpa, .adj = .empty };
    }

    pub fn deinit(self: *Graph) void {
        for (self.adj.items) |*list| list.deinit(self.gpa);
        self.adj.deinit(self.gpa);
        self.* = undefined;
    }

    pub fn nodeCount(self: *const Graph) u32 {
        return @intCast(self.adj.items.len);
    }

    /// Ids are DENSE by contract: the node table is a flat array indexed by
    /// `NodeId`, so `ensureNode(id)` materialises **every** id from 0 to `id`,
    /// each with its own (empty) adjacency list. That is the right shape for
    /// the intended caller — a link-state SPF over a topology whose nodes are
    /// numbered `0..n` — and the wrong shape for an identity mapped 1:1 out of
    /// something wide (a 32-bit router id, a hash). `ensureNode(0xDEAD_BEEF)`
    /// on the latter is not a large graph, it is a 3.7-billion-element
    /// allocation from one call.
    ///
    /// `max_nodes` turns that from an OOM into an error. It is not a topology
    /// limit anyone should be near — it is the line past which the caller has
    /// clearly mapped ids rather than assigned them, and should be
    /// renumbering into a dense range instead.
    pub const max_nodes: u32 = 1 << 20;

    pub const EnsureNodeError = Allocator.Error || error{
        /// `id >= max_nodes`: see `max_nodes`. Signals a sparse/hashed id
        /// space, not a big topology.
        NodeIdTooLarge,
    };

    /// Grow the node table so `id` is a valid node (new nodes start
    /// isolated, no edges). Idempotent — a no-op if `id` already exists.
    /// Rejects `id >= max_nodes` (see there) rather than attempting the
    /// allocation it implies.
    pub fn ensureNode(self: *Graph, id: NodeId) EnsureNodeError!void {
        if (id < self.nodeCount()) return;
        if (id >= max_nodes) return error.NodeIdTooLarge;
        const old_len = self.adj.items.len;
        try self.adj.resize(self.gpa, @as(usize, id) + 1);
        for (self.adj.items[old_len..]) |*list| list.* = .empty;
    }

    pub const AddEdgeError = error{
        /// `a == b` — simple graphs only, no self-loops.
        SelfLoop,
        /// This arc (or, for `addEdge`, one of the two arcs) already exists;
        /// call `addEdge`/`addArc` once per direction (there's no
        /// update-in-place — remove-then-readd if needed).
        DuplicateEdge,
        /// `weight == 0` — shortest paths require strictly positive weights
        /// (see `Weight`): a 0-weight edge can yield a predecessor 2-cycle
        /// that makes `Tree.pathTo` loop unbounded.
        ZeroWeight,
    } || EnsureNodeError;

    /// Add undirected edge `a <-> b` with `weight` (must be `>= 1`) — i.e.
    /// the two arcs `a → b` and `b → a`, both at `weight`. Both endpoints
    /// are auto-created via `ensureNode`. Fails atomically: on
    /// `DuplicateEdge` or OOM partway through, the graph is left exactly as
    /// it was before the call (no half-added edge).
    pub fn addEdge(self: *Graph, a: NodeId, b: NodeId, weight: Weight) AddEdgeError!void {
        try self.addArc(a, b, weight);
        errdefer removeSorted(&self.adj.items[a], b);
        try self.addArc(b, a, weight);
    }

    /// Add the single directed arc `from → to` with `weight` (must be
    /// `>= 1`); the reverse direction is untouched, so calling this twice
    /// with different weights models a link that costs differently each way.
    /// Both endpoints are auto-created. Fails atomically.
    ///
    /// This is the constructor a link-state decision process needs: ISO/IEC
    /// 10589 Annex C.2.4 Step 1 relaxes `dist(P,N) = d(P) + metric_k(P,N)`
    /// where "metric_k(P,N) is the cost of the link from P to N **as
    /// reported in P's Link State PDU**" — the arc's weight belongs to the
    /// direction being traversed, and no single per-link weight can stand in
    /// for both, because which direction of a link a path uses is decided by
    /// the tree being computed.
    pub fn addArc(self: *Graph, from: NodeId, to: NodeId, weight: Weight) AddEdgeError!void {
        if (from == to) return error.SelfLoop;
        if (weight == 0) return error.ZeroWeight;
        try self.ensureNode(@max(from, to));
        try insertSorted(self.gpa, &self.adj.items[from], .{ .to = to, .weight = weight });
    }

    /// `node`'s outgoing arcs, sorted by neighbor id. Valid until the next
    /// mutating call on this graph. Empty for an id that is not a node.
    pub fn neighbors(self: *const Graph, node: NodeId) []const Edge {
        if (node >= self.nodeCount()) return &.{};
        return self.adj.items[node].items;
    }
};

fn insertSorted(gpa: Allocator, list: *std.ArrayList(Edge), e: Edge) Graph.AddEdgeError!void {
    var i: usize = 0;
    while (i < list.items.len and list.items[i].to < e.to) : (i += 1) {}
    if (i < list.items.len and list.items[i].to == e.to) return error.DuplicateEdge;
    try list.insert(gpa, i, e);
}

fn removeSorted(list: *std.ArrayList(Edge), to: NodeId) void {
    for (list.items, 0..) |e, i| {
        if (e.to == to) {
            _ = list.orderedRemove(i);
            return;
        }
    }
}

// ── shortest-path tree ───────────────────────────────────────────────────

/// A single-source shortest-path tree, as built by `shortestPathTree`.
/// Owns `dist`/`pred` (freed by `deinit`); indices are `NodeId`s in
/// `[0, node_count)` as of the `Graph` passed to the build call.
pub const Tree = struct {
    gpa: Allocator,
    root: NodeId,
    /// `dist[n]` — shortest cost from `root` to `n`, or `unreachable_dist`.
    dist: []Distance,
    /// `pred[n]` — `n`'s predecessor on the resolved shortest-path tree, or
    /// `null` for `root` and for unreached nodes. Acyclic by construction
    /// as long as every edge weight used to build the tree was `>= 1` (see
    /// `Weight`'s doc comment).
    pred: []?NodeId,

    pub fn deinit(self: *Tree) void {
        self.gpa.free(self.dist);
        self.gpa.free(self.pred);
        self.* = undefined;
    }

    /// `unreachable_dist` for an id that was not a node of the graph.
    pub fn distanceTo(self: *const Tree, target: NodeId) Distance {
        if (target >= self.dist.len) return unreachable_dist;
        return self.dist[target];
    }

    pub fn reachable(self: *const Tree, target: NodeId) bool {
        return self.distanceTo(target) != unreachable_dist;
    }

    pub const PathError = error{Unreachable} || Allocator.Error;

    /// Reconstruct the resolved `root..target` path (inclusive both ends),
    /// caller-owned. `[root]` when `target == root`. `error.Unreachable`
    /// when no path exists, which includes an id that is not a node.
    pub fn pathTo(self: *const Tree, gpa: Allocator, target: NodeId) PathError![]NodeId {
        if (!self.reachable(target)) return error.Unreachable;
        var rev: std.ArrayList(NodeId) = .empty;
        defer rev.deinit(gpa);
        var cur = target;
        try rev.append(gpa, cur);
        while (cur != self.root) {
            cur = self.pred[cur].?;
            try rev.append(gpa, cur);
        }
        const path = try gpa.alloc(NodeId, rev.items.len);
        for (rev.items, 0..) |id, i| path[path.len - 1 - i] = id;
        return path;
    }
};

// ── the tie-break contract (Fable core) ──────────────────────────────────

/// Symmetric, direction-independent tie-break between two equal-cost
/// candidate paths between the SAME pair of endpoints (source first,
/// destination last — see `Path`). This is the SPB/802.1aq "ECT path-vector"
/// idea (RFC 6329 §C / IEEE 802.1aq cl. 28), generalized off VLAN fabrics
/// onto a plain weighted graph.
///
/// Called by `shortestPathTree`'s Dijkstra pass every time relaxing an edge
/// finds a distance TIE (a new candidate predecessor whose path cost to a
/// node exactly matches the currently-recorded one): `a` is the path
/// through the edge just relaxed, `b` is the path through the currently
/// recorded predecessor. `.lt` means "`a` wins" (Dijkstra adopts it as the
/// new predecessor); the running "keep the total-order-best candidate seen
/// so far" reduction is what turns pairwise relaxation-time comparisons
/// into the correct total-order winner over the FULL set of equal-cost
/// candidates into a node (a basic property of any genuine total order —
/// see the "keep-running-best" argument in SPEC.md if written, or just: a
/// linear scan that keeps replacing the incumbent with a strictly-better
/// challenger always ends on the true maximum, independent of visitation
/// order).
///
/// Contract — ALL of the following are REQUIRED for
/// `shortestPath(gpa, g, a, b)` to equal
/// `reverse(shortestPath(gpa, g, b, a))` (this is exactly what the
/// `"property: symmetry"` test below checks, over many random graphs):
///
///  1. **Strict total order.** For any two candidate paths `p`, `q`:
///     - irreflexive/antisymmetric: `compare(p, q)` and `compare(q, p)` are
///       never both `.lt` (or both `.gt`); if `p` and `q` are distinct node
///       sequences, exactly one of `.lt`/`.gt` holds.
///     - transitive: `compare(p, q) == .lt and compare(q, r) == .lt`
///       implies `compare(p, r) == .lt`.
///     - `.eq` is returned ONLY when `p` and `q` are the identical node
///       sequence (`std.mem.eql`) — never for two genuinely distinct paths,
///       even same-cost ones. (Otherwise the tie-break wouldn't actually
///       break the tie.)
///  2. **Reversal-invariant** — THE crux property, and the one naive
///     "compare node-id sequences front-to-back" implementations get wrong:
///     `comparePaths(reverse(p), reverse(q)) == comparePaths(p, q)` for
///     every candidate pair. Dijkstra-from-A and Dijkstra-from-B walk the
///     *same* underlying shortest-path DAG in opposite directions; only a
///     comparator whose verdict survives reversing BOTH candidates at once
///     can make the two independent single-source runs agree on which of
///     two tied sub-paths wins, all the way out to the A↔B endpoints. A
///     plain lexicographic first-point-of-difference compare over the
///     forward node-id sequence is NOT reversal-invariant (the first
///     difference from the front and from the back are different
///     positions in general) — RFC 6329's actual ECT algorithms derive
///     their comparison key from a function of the path that's symmetric
///     under reversal (e.g. built from the SET of node ids on the path, or
///     from a canonically-oriented digest of it), not from positional
///     front-to-back order. That derivation was the actual hard part; the
///     implementation below is this doc comment's contract made real (no
///     `@panic` remains — see the lexicographic composite it builds).
///
/// `a`/`b` may have different lengths (equal path COST does not imply equal
/// hop count when weights vary).
pub fn comparePaths(a: Path, b: Path) Order {
    // Lexicographic composite of three keys, most-significant first.
    //
    // Key 1 — RFC 6329 "low PATH ID", generalized: the ascending-sorted
    // MULTISET of node ids on the path, compared lexicographically. A path
    // and its reverse traverse the same node multiset, so this key is
    // reversal-invariant by construction. It is also extension-consistent
    // (appending the shared next hop inserts the same id into both sides'
    // multisets, which preserves the +inf-padded sorted-lex order — see
    // `orderItemMultisets`), which is what lets Dijkstra's local pairwise
    // "keep the best candidate so far" reduction compute the true global
    // minimum over all equal-cost paths into every node.
    const by_nodes = orderItemMultisets(.node, a, b);
    if (by_nodes != .eq) return by_nodes;

    // Key 2 — the same idea over the multiset of undirected edges (as
    // canonical (lo, hi) pairs), covering the corner where two DISTINCT
    // equal-cost simple paths visit the exact same node set (e.g. the
    // 4-cycle a-x-b-y-a plus chord x-y: a→x→y→b vs a→y→x→b). Two simple
    // paths with the same node multiset AND the same edge multiset are the
    // same path graph, i.e. identical up to orientation — and orientation
    // is fixed by the shared (source, destination) endpoints, so for
    // genuine candidates key 1 + key 2 equal implies identical sequences.
    // Edge sets are direction-free, so this key is reversal-invariant too,
    // and extension-consistent (appending the shared final hop adds the
    // same edge to both sides).
    const by_edges = orderItemMultisets(.edge, a, b);
    if (by_edges != .eq) return by_edges;

    // Key 3 — totality backstop only. For real same-endpoint candidates it
    // is reached only when a == b (see key 2's argument); it exists so the
    // comparator is a strict total order over ARBITRARY node sequences
    // (including non-simple ones and reversal pairs like [1,2] vs [2,1],
    // which share both multisets but can never both be candidates between
    // the same ordered endpoint pair — any pair on which plain forward
    // order breaks reversal-invariance is exactly such a pair, so the
    // candidate-domain invariance is untouched).
    return std.mem.order(NodeId, a, b);
}

/// Same contract and same result as `comparePaths` — see its doc comment —
/// but O(len log len) via `orderItemMultisetsAlloc` instead of O(len²).
/// Internal: used only by `dijkstraWithTieBreak`'s hot path, which already
/// has a per-comparison scratch arena in scope.
fn comparePathsAlloc(arena: Allocator, a: Path, b: Path) Allocator.Error!Order {
    const by_nodes = try orderItemMultisetsAlloc(.node, arena, a, b);
    if (by_nodes != .eq) return by_nodes;
    const by_edges = try orderItemMultisetsAlloc(.edge, arena, a, b);
    if (by_edges != .eq) return by_edges;
    return std.mem.order(NodeId, a, b);
}

/// Which per-position item `orderItemMultisets` streams out of a path:
/// its node ids, or its undirected edges packed canonically as
/// `(@min(u,v) << 32) | @max(u,v)`.
const PathItem = enum { node, edge };

fn pathItemCount(comptime kind: PathItem, p: Path) usize {
    return switch (kind) {
        .node => p.len,
        .edge => p.len -| 1,
    };
}

fn pathItemAt(comptime kind: PathItem, p: Path, i: usize) u64 {
    return switch (kind) {
        .node => p[i],
        .edge => (@as(u64, @min(p[i], p[i + 1])) << 32) | @max(p[i], p[i + 1]),
    };
}

/// Streams the multiset {pathItemAt(kind, p, i)} in ascending order without
/// materializing it (comparators get no allocator): each `next` is an O(len)
/// "smallest value strictly greater than the last emitted one, with its
/// duplicate count" scan, O(len^2) per full comparison — fine for tie-break
/// candidates, which are single paths.
fn SortedItemCursor(comptime kind: PathItem) type {
    return struct {
        p: Path,
        emitted_any: bool = false,
        cur: u64 = 0,
        dup: usize = 0,

        fn next(self: *@This()) ?u64 {
            if (self.dup > 0) {
                self.dup -= 1;
                return self.cur;
            }
            var best: ?u64 = null;
            var copies: usize = 0;
            for (0..pathItemCount(kind, self.p)) |i| {
                const v = pathItemAt(kind, self.p, i);
                if (self.emitted_any and v <= self.cur) continue;
                if (best == null or v < best.?) {
                    best = v;
                    copies = 1;
                } else if (v == best.?) {
                    copies += 1;
                }
            }
            self.cur = best orelse return null;
            self.dup = copies - 1;
            self.emitted_any = true;
            return self.cur;
        }
    };
}

/// Lexicographic comparison of the ascending-sorted item multisets of `a`
/// and `b`. Exhaustion convention: missing positions read as +infinity, so
/// the side that runs out first is the GREATER one. This — and NOT the
/// "shorter prefix wins" convention — is the order preserved by inserting
/// one common item into both sides (insertion before the first point of
/// difference shifts both sides identically; insertion after it leaves the
/// difference in place; +inf padding makes the run-out case just another
/// "after the difference" case), and that preservation is exactly the
/// extension consistency `comparePaths`'s correctness argument needs.
fn orderItemMultisets(comptime kind: PathItem, a: Path, b: Path) Order {
    var ca: SortedItemCursor(kind) = .{ .p = a };
    var cb: SortedItemCursor(kind) = .{ .p = b };
    while (true) {
        const x = ca.next();
        const y = cb.next();
        if (x == null and y == null) return .eq;
        if (x == null) return .gt; // a exhausted first: pads to +inf > y
        if (y == null) return .lt;
        if (x.? != y.?) return if (x.? < y.?) .lt else .gt;
    }
}

/// Same lexicographic-sorted-multiset comparison as `orderItemMultisets`
/// (identical result — sorting produces the same ascending sequence
/// regardless of *how* it's produced), but O(len log len) instead of
/// O(len²): materializes each side into `arena` and sorts it, rather than
/// repeatedly re-scanning for "smallest value not yet emitted". Used only on
/// `dijkstraWithTieBreak`'s hot path (audit `isis-spf` F5, tracked here since
/// this is the module that owns the comparator), where a per-comparison
/// scratch arena already exists for path reconstruction — `orderItemMultisets`
/// itself is untouched and stays the plain no-allocator entry point for
/// `comparePaths`/`comparePathsDisjoint`'s existing callers (tests included),
/// so nothing about the proven-correct pure API changes.
fn orderItemMultisetsAlloc(comptime kind: PathItem, arena: Allocator, a: Path, b: Path) Allocator.Error!Order {
    const sa = try arena.alloc(u64, pathItemCount(kind, a));
    for (sa, 0..) |*slot, i| slot.* = pathItemAt(kind, a, i);
    std.mem.sort(u64, sa, {}, std.sort.asc(u64));

    const sb = try arena.alloc(u64, pathItemCount(kind, b));
    for (sb, 0..) |*slot, i| slot.* = pathItemAt(kind, b, i);
    std.mem.sort(u64, sb, {}, std.sort.asc(u64));

    var i: usize = 0;
    var j: usize = 0;
    while (true) {
        if (i == sa.len and j == sb.len) return .eq;
        if (i == sa.len) return .gt; // a exhausted first: pads to +inf > y
        if (j == sb.len) return .lt;
        if (sa[i] != sb[j]) return if (sa[i] < sb[j]) .lt else .gt;
        i += 1;
        j += 1;
    }
}

/// Secondary tie-break used to build `disjointTrees`' second ("backup"/PRP)
/// tree. Same strict-total-order + reversal-invariance contract as
/// `comparePaths` (see its doc comment), PLUS it should prefer candidates
/// that reuse fewer of `primary`'s tree edges, so the resulting tree overlaps
/// `primary` as little as tie-breaking among equal-cost paths allows —
/// 802.1aq defines a second ECT algorithm for exactly this (its 16-way
/// multi-tree scheme alternates "low path id" / "high path id" variants);
/// PRP/HSR-style dual delivery just needs two, as disjoint as the topology
/// and its equal-cost alternatives allow (this is a greedy heuristic, not a
/// guarantee of graph-theoretic maximum edge-disjointness).
///
/// `primary` is a FINISHED tree (`shortestPathTree` already returned) by
/// the time this is called — inspect `primary.pred`/`primary.dist` freely,
/// do not mutate.
///
/// Documented disjointness metric (see the `"property: disjointness"` test
/// below for how it's checked): the fraction of `secondary`'s tree edges
/// that also appear in `primary`'s tree edge set,
/// `|E(primary) ∩ E(secondary)| / |E(primary)|`, should be strictly less
/// than the trivial baseline of reusing `comparePaths` again (which — same
/// deterministic input, same deterministic comparator — reproduces
/// `primary` exactly, i.e. 100% overlap) whenever the graph actually offers
/// a link-disjoint alternative.
pub fn comparePathsDisjoint(primary: *const Tree, a: Path, b: Path) Order {
    // Most-significant key: how many of the candidate's undirected edges
    // are also edges of `primary`'s tree — fewer wins, steering the second
    // tree onto links the first one left unused wherever an equal-cost
    // alternative exists. The count is over the path's edge SET (canonical
    // unordered endpoint pairs), so it is reversal-invariant; and appending
    // the shared final hop adds the very same edge — hence the same 0 or 1
    // — to both candidates' counts, so it is extension-consistent, keeping
    // the whole composite inside `comparePaths`'s correctness argument.
    const overlap = std.math.order(primaryOverlap(primary, a), primaryOverlap(primary, b));
    if (overlap != .eq) return overlap;
    // Equal overlap: fall back to the primary comparator, which supplies
    // strictness (.eq only for identical sequences) and totality.
    return comparePaths(a, b);
}

/// Same contract and same result as `comparePathsDisjoint` — see its doc
/// comment — but O(len log len) via `comparePathsAlloc` instead of O(len²).
/// Internal: used only by `dijkstraWithTieBreak`'s hot path.
fn comparePathsDisjointAlloc(arena: Allocator, primary: *const Tree, a: Path, b: Path) Allocator.Error!Order {
    const overlap = std.math.order(primaryOverlap(primary, a), primaryOverlap(primary, b));
    if (overlap != .eq) return overlap;
    return comparePathsAlloc(arena, a, b);
}

/// Is undirected edge `{x, y}` one of `primary`'s resolved tree edges
/// (`pred[child] == parent` in either orientation)?
fn isPrimaryTreeEdge(primary: *const Tree, x: NodeId, y: NodeId) bool {
    if (x < primary.pred.len) {
        if (primary.pred[x]) |p| if (p == y) return true;
    }
    if (y < primary.pred.len) {
        if (primary.pred[y]) |p| if (p == x) return true;
    }
    return false;
}

/// `|edges(p) ∩ E(primary)|` — the disjointness metric documented on
/// `comparePathsDisjoint`, counted over `p`'s consecutive-hop edges.
fn primaryOverlap(primary: *const Tree, p: Path) usize {
    var n: usize = 0;
    var i: usize = 0;
    while (i + 1 < p.len) : (i += 1) {
        if (isPrimaryTreeEdge(primary, p[i], p[i + 1])) n += 1;
    }
    return n;
}

// ── Dijkstra (done) ──────────────────────────────────────────────────────

const QueueItem = struct { node: NodeId, dist: Distance };

fn queueOrder(_: void, a: QueueItem, b: QueueItem) Order {
    return std.math.order(a.dist, b.dist);
}

const PQ = std.PriorityQueue(QueueItem, void, queueOrder);

/// Tie-break as an indirect call: `ctx` carries whatever state `compare`
/// needs (`comparePathsDisjoint` needs the primary tree; `comparePaths`
/// needs nothing). Internal — the public entry points below wire up the two
/// Fable-core comparators; callers never construct a `TieBreak` directly.
/// `compare` takes an allocator (audit `isis-spf` F5, owned/fixed here):
/// `dijkstraWithTieBreak` already has a per-comparison scratch arena for
/// path reconstruction, so the adapters route through the O(len log len)
/// `*Alloc` comparators instead of the plain O(len²) ones — same contract,
/// same result (sorting a multiset produces the same sequence regardless of
/// algorithm), just less work per tie on the hot path.
const TieBreak = struct {
    ctx: ?*anyopaque = null,
    compare: *const fn (ctx: ?*anyopaque, arena: Allocator, a: Path, b: Path) Allocator.Error!Order,
};

fn comparePathsAdapter(_: ?*anyopaque, arena: Allocator, a: Path, b: Path) Allocator.Error!Order {
    return comparePathsAlloc(arena, a, b);
}

fn comparePathsDisjointAdapter(ctx: ?*anyopaque, arena: Allocator, a: Path, b: Path) Allocator.Error!Order {
    const primary: *const Tree = @ptrCast(@alignCast(ctx.?));
    return comparePathsDisjointAlloc(arena, primary, a, b);
}

/// Reconstruct `root .. via .. target` (via's own predecessor chain, plus
/// the final hop to `target`) into `alloc`-owned memory. Used only for
/// tie-break candidate construction — `Tree.pathTo` has its own simpler
/// direct version.
fn reconstructVia(alloc: Allocator, pred: []const ?NodeId, root: NodeId, via: NodeId, target: NodeId) Allocator.Error![]NodeId {
    var rev: std.ArrayList(NodeId) = .empty;
    defer rev.deinit(alloc);
    try rev.append(alloc, target);
    var cur = via;
    try rev.append(alloc, cur);
    while (cur != root) {
        cur = pred[cur].?;
        try rev.append(alloc, cur);
    }
    const path = try alloc.alloc(NodeId, rev.items.len);
    for (rev.items, 0..) |id, i| path[path.len - 1 - i] = id;
    return path;
}

/// Textbook single-source Dijkstra (lazy-deletion binary heap, O((V+E) log
/// V)), generalized over `tie_break` so both `shortestPathTree` (plain
/// `comparePaths`) and `disjointTrees`' second pass (`comparePathsDisjoint`,
/// needs the primary tree as context) share this one implementation.
///
/// Whenever relaxing edge `(u, v)` finds `dist[u] + w == dist[v]` (a
/// genuine cost tie, not an improvement), the two full candidate paths
/// `root..u..v` and `root..pred[v]..v` are reconstructed and handed to
/// `tie_break`; `.lt` for the new candidate adopts `u` as `v`'s
/// predecessor. See `comparePaths`'s doc comment for why a plain per-edge
/// local comparison here is enough to reduce to the correct GLOBAL
/// tie-break winner (transitivity of the total order).
fn dijkstraWithTieBreak(gpa: Allocator, graph: *const Graph, root: NodeId, tie_break: TieBreak) Allocator.Error!Tree {
    const n = graph.nodeCount();
    const dist = try gpa.alloc(Distance, n);
    errdefer gpa.free(dist);
    @memset(dist, unreachable_dist);
    const pred = try gpa.alloc(?NodeId, n);
    errdefer gpa.free(pred);
    @memset(pred, null);

    var pq: PQ = .empty;
    defer pq.deinit(gpa);
    // A root that is not a node of the graph gives a tree that reaches nothing.
    if (root < n) {
        dist[root] = 0;
        try pq.push(gpa, .{ .node = root, .dist = 0 });
    }

    // Scratch arena for candidate-path reconstruction during tie-breaks;
    // reset after every comparison so it never grows past ~one path.
    var scratch = std.heap.ArenaAllocator.init(gpa);
    defer scratch.deinit();

    while (pq.pop()) |item| {
        if (item.dist != dist[item.node]) continue; // stale heap entry
        const u = item.node;
        for (graph.neighbors(u)) |e| {
            const nd = dist[u] + e.weight;
            if (nd < dist[e.to]) {
                dist[e.to] = nd;
                pred[e.to] = u;
                try pq.push(gpa, .{ .node = e.to, .dist = nd });
            } else if (nd == dist[e.to] and e.to != root and pred[e.to] != null) {
                _ = scratch.reset(.retain_capacity);
                const sa = scratch.allocator();
                const challenger = try reconstructVia(sa, pred, root, u, e.to);
                const incumbent = try reconstructVia(sa, pred, root, pred[e.to].?, e.to);
                if (try tie_break.compare(tie_break.ctx, sa, challenger, incumbent) == .lt) {
                    pred[e.to] = u;
                }
            }
        }
    }

    return .{ .gpa = gpa, .root = root, .dist = dist, .pred = pred };
}

// ── IEEE 802.1aq ECT-ALGORITHMs (RFC 6329 §11–12) ─────────────────────────

/// `ECT-MASK{1..16}` of RFC 6329 §12, index 0 here = ECT-ALGORITHM 00-80-C2-01.
pub const ect_masks = [16]u8{ 0x00, 0xFF, 0x88, 0x77, 0x44, 0x33, 0xCC, 0xBB, 0x22, 0x11, 0x66, 0x55, 0xAA, 0x99, 0xDD, 0xEE };

/// The first and last standard ECT-ALGORITHM values (OUI 00-80-C2 ‖ index), as `isis` decodes them from the
/// SPB TLVs.
pub const ect_algorithm_first: u32 = 0x0080C201;
pub const ect_algorithm_last: u32 = 0x0080C210;

/// One of the 16 standard 802.1aq tie-breaks over a graph whose nodes carry Bridge Identifiers.
///
/// RFC 6329 §11: among equal-cost (sub)paths the one with the fewest hops between the fork and join points
/// wins; among those, the one through the intermediate node with the lower BridgeID; §12: ECT-ALGORITHM
/// 00-80-C2-0n compares `BridgeID XOR (ECT-MASK{n} repeated over all 8 bytes)` instead. The BridgeID is the
/// 8-byte `BridgePriority (16 bits) ‖ SYSID (48 bits)`, so the priority is masked too and still dominates.
///
/// For two paths between the same endpoints with the same hop count, "lowest BridgeID among the nodes one
/// path has and the other has not" is the same verdict as comparing the two paths' ascending-sorted
/// BridgeID lists lexicographically (the common nodes cancel), which is the form computed here: it is
/// reversal-invariant and extension-consistent, so `comparePaths`' Dijkstra argument carries over.
/// Bridges must agree on the link costs (§11: the larger of the two advertised metrics, which is the
/// graph builder's job) and have unique BridgeIDs; where two candidates visit the same node set (equal
/// BridgeID lists), RFC 6329 gives no verdict and `comparePaths`' edge key decides.
pub const Ect = struct {
    /// XOR mask byte of the algorithm (`ect_masks[index - 1]`).
    mask: u8,
    /// `bridge_ids[node]` = BridgePriority ‖ SYSID of `node`; at least `nodeCount()` entries.
    bridge_ids: []const u64,

    pub const Error = error{UnknownEctAlgorithm};

    /// From the 32-bit ECT-ALGORITHM value (00-80-C2-01 .. 00-80-C2-10).
    pub fn fromAlgorithm(algorithm: u32, bridge_ids: []const u64) Error!Ect {
        if (algorithm < ect_algorithm_first or algorithm > ect_algorithm_last) return error.UnknownEctAlgorithm;
        return .{ .mask = ect_masks[algorithm - ect_algorithm_first], .bridge_ids = bridge_ids };
    }

    /// The BridgeID with the mask applied byte by byte. A node without a
    /// BridgeID in `bridge_ids` reads as `maxInt(u64)` (it loses every tie).
    pub fn key(self: *const Ect, node: NodeId) u64 {
        if (node >= self.bridge_ids.len) return std.math.maxInt(u64);
        return self.bridge_ids[node] ^ (@as(u64, self.mask) * 0x0101_0101_0101_0101);
    }
};

/// The ECT order between two equal-cost candidates with the same endpoints: fewer hops first, then the
/// ascending masked BridgeID lists (see `Ect`), then `comparePaths` (only where the BridgeID lists tie).
/// A node without a BridgeID in `ect` compares as the highest one (`Ect.key`).
pub fn compareEct(ect: *const Ect, a: Path, b: Path) Order {
    const by_hops = std.math.order(a.len, b.len);
    if (by_hops != .eq) return by_hops;
    // Equal lengths: the sorted lists have the same size, so no padding convention is involved. Streamed
    // with `SortedKeyCursor` (no allocator) as `orderItemMultisets` does for node ids.
    var ca: SortedKeyCursor = .{ .ect = ect, .p = a };
    var cb: SortedKeyCursor = .{ .ect = ect, .p = b };
    while (ca.next()) |x| {
        const y = cb.next().?;
        if (x != y) return std.math.order(x, y);
    }
    return comparePaths(a, b);
}

/// `compareEct` for the hot path: sorts the two key lists in `arena` (O(len log len)).
fn compareEctAlloc(ect: *const Ect, arena: Allocator, a: Path, b: Path) Allocator.Error!Order {
    const by_hops = std.math.order(a.len, b.len);
    if (by_hops != .eq) return by_hops;
    const sa = try arena.alloc(u64, a.len);
    const sb = try arena.alloc(u64, b.len);
    for (sa, a) |*k, n| k.* = ect.key(n);
    for (sb, b) |*k, n| k.* = ect.key(n);
    std.mem.sort(u64, sa, {}, std.sort.asc(u64));
    std.mem.sort(u64, sb, {}, std.sort.asc(u64));
    const by_ids = std.mem.order(u64, sa, sb);
    if (by_ids != .eq) return by_ids;
    return comparePathsAlloc(arena, a, b);
}

/// Ascending masked BridgeIDs of a path, with duplicates, without materialising them.
const SortedKeyCursor = struct {
    ect: *const Ect,
    p: Path,
    emitted_any: bool = false,
    cur: u64 = 0,
    dup: usize = 0,

    fn next(self: *SortedKeyCursor) ?u64 {
        if (self.dup > 0) {
            self.dup -= 1;
            return self.cur;
        }
        var best: ?u64 = null;
        var copies: usize = 0;
        for (self.p) |n| {
            const v = self.ect.key(n);
            if (self.emitted_any and v <= self.cur) continue;
            if (best == null or v < best.?) {
                best = v;
                copies = 1;
            } else if (v == best.?) {
                copies += 1;
            }
        }
        self.cur = best orelse return null;
        self.dup = copies - 1;
        self.emitted_any = true;
        return self.cur;
    }
};

fn compareEctAdapter(ctx: ?*anyopaque, arena: Allocator, a: Path, b: Path) Allocator.Error!Order {
    const ect: *const Ect = @ptrCast(@alignCast(ctx.?));
    return compareEctAlloc(ect, arena, a, b);
}

// ── public entry points ──────────────────────────────────────────────────

/// Build the single-source shortest-path tree rooted at `root`, using
/// `comparePaths` to resolve cost ties. A `root` that is not a node of `graph`
/// (`root >= graph.nodeCount()`) gives a tree that reaches nothing: every
/// distance is `unreachable_dist` and every path is `error.Unreachable`.
pub fn shortestPathTree(gpa: Allocator, graph: *const Graph, root: NodeId) Allocator.Error!Tree {
    return dijkstraWithTieBreak(gpa, graph, root, .{ .compare = comparePathsAdapter });
}

/// `root..target` inclusive shortest path, deterministic per `comparePaths`.
/// Once `comparePaths` satisfies its documented contract,
/// `shortestPath(gpa, g, a, b)` is guaranteed equal to
/// `reverse(shortestPath(gpa, g, b, a))` — **on a symmetric graph** (one
/// built with `addEdge` only; see `Graph`'s symmetry caveat).
pub fn shortestPath(gpa: Allocator, graph: *const Graph, a: NodeId, b: NodeId) (Allocator.Error || Tree.PathError)![]NodeId {
    var tree = try shortestPathTree(gpa, graph, a);
    defer tree.deinit();
    return tree.pathTo(gpa, b);
}

/// Two shortest-path trees rooted at `root`: `[0]` is the primary tree
/// (`comparePaths`), `[1]` is the overlap-minimizing secondary/backup tree
/// (`comparePathsDisjoint`, PRP mode — see its doc comment for what
/// guarantee this is and isn't). Both are caller-owned — `deinit`
/// each independently.
pub fn disjointTrees(gpa: Allocator, graph: *const Graph, root: NodeId) Allocator.Error![2]Tree {
    var primary = try shortestPathTree(gpa, graph, root);
    errdefer primary.deinit();
    const secondary = try dijkstraWithTieBreak(gpa, graph, root, .{
        .ctx = @ptrCast(&primary),
        .compare = comparePathsDisjointAdapter,
    });
    return .{ primary, secondary };
}

pub const EctTreeError = Allocator.Error || error{MissingBridgeId};

/// The shortest-path tree rooted at `root` under one 802.1aq ECT-ALGORITHM (`Ect`, `compareEct`): the tree
/// every SPB bridge running that algorithm over the same link costs and BridgeIDs computes. `ect.bridge_ids`
/// must cover every node of `graph` (`error.MissingBridgeId` otherwise, before any work).
pub fn ectTree(gpa: Allocator, graph: *const Graph, root: NodeId, ect: *const Ect) EctTreeError!Tree {
    if (ect.bridge_ids.len < graph.nodeCount()) return error.MissingBridgeId;
    return dijkstraWithTieBreak(gpa, graph, root, .{
        .ctx = @ptrCast(@constCast(ect)),
        .compare = compareEctAdapter,
    });
}

/// `root..target` under `ect` (see `ectTree`), caller-owned.
pub fn ectPath(gpa: Allocator, graph: *const Graph, a: NodeId, b: NodeId, ect: *const Ect) (EctTreeError || Tree.PathError)![]NodeId {
    var tree = try ectTree(gpa, graph, a, ect);
    defer tree.deinit();
    return tree.pathTo(gpa, b);
}

// ── tests: graph builder (no tie-break involved) ────────────────────────

const testing = std.testing;

test "sweep: an id that is not a node is unreachable, not out of bounds" {
    const gpa = testing.allocator;
    var g = Graph.init(gpa);
    defer g.deinit();
    try g.addEdge(0, 1, 3);
    try testing.expectEqual(@as(usize, 0), g.neighbors(2).len);
    try testing.expectEqual(@as(usize, 0), g.neighbors(std.math.maxInt(NodeId)).len);

    var t = try shortestPathTree(gpa, &g, 0);
    defer t.deinit();
    try testing.expectEqual(unreachable_dist, t.distanceTo(2));
    try testing.expect(!t.reachable(2));
    try testing.expect(t.reachable(1));
    try testing.expectError(error.Unreachable, t.pathTo(gpa, 2));

    // A root outside the graph: an empty tree, from every entry point.
    var lost = try shortestPathTree(gpa, &g, 2);
    defer lost.deinit();
    try testing.expect(!lost.reachable(0));
    try testing.expectError(error.Unreachable, lost.pathTo(gpa, 2));
    try testing.expectError(error.Unreachable, shortestPath(gpa, &g, 9, 0));
    var both = try disjointTrees(gpa, &g, 7);
    defer for (&both) |*tree| tree.deinit();
    try testing.expect(!both[1].reachable(1));

    const ids = [_]u64{ 1, 2 };
    const ect = try Ect.fromAlgorithm(ect_algorithm_first, &ids);
    try testing.expectError(error.Unreachable, ectPath(gpa, &g, 5, 0, &ect));
}

test "sweep: a node without a BridgeID loses the ECT tie" {
    const ids = [_]u64{ 5, 6 };
    const ect = try Ect.fromAlgorithm(ect_algorithm_first, &ids);
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), ect.key(2));
    try testing.expectEqual(@as(u64, 6), ect.key(1));
    try testing.expectEqual(Order.lt, compareEct(&ect, &.{ 0, 1 }, &.{ 0, 2 }));
    try testing.expectEqual(Order.gt, compareEct(&ect, &.{ 0, 2 }, &.{ 0, 1 }));
}

test "graph builder: neighbors sorted, isolated nodes, self-loop/duplicate rejected" {
    var g = Graph.init(testing.allocator);
    defer g.deinit();

    try g.addEdge(2, 0, 5);
    try g.addEdge(2, 1, 3);
    try testing.expectEqual(@as(u32, 3), g.nodeCount());
    // Sorted by neighbor id regardless of insertion order.
    try testing.expectEqualSlices(Edge, &.{ .{ .to = 0, .weight = 5 }, .{ .to = 1, .weight = 3 } }, g.neighbors(2));
    try testing.expectEqualSlices(Edge, &.{.{ .to = 2, .weight = 5 }}, g.neighbors(0));

    try testing.expectError(error.SelfLoop, g.addEdge(1, 1, 1));
    try testing.expectError(error.DuplicateEdge, g.addEdge(2, 0, 9));
    // Rejected duplicate must not have mutated either side.
    try testing.expectEqualSlices(Edge, &.{ .{ .to = 0, .weight = 5 }, .{ .to = 1, .weight = 3 } }, g.neighbors(2));

    try g.ensureNode(5);
    try testing.expectEqual(@as(u32, 6), g.nodeCount());
    try testing.expectEqual(@as(usize, 0), g.neighbors(5).len);
    // Idempotent.
    try g.ensureNode(0);
    try testing.expectEqual(@as(u32, 6), g.nodeCount());
}

test "graph builder: addEdge rejects a 0-weight edge (predecessor-cycle DoS guard)" {
    var g = Graph.init(testing.allocator);
    defer g.deinit();
    // A 0-weight edge is what could give Dijkstra's ECT tie-break a
    // pred[u]==v / pred[v]==u 2-cycle, hanging Tree.pathTo forever.
    try testing.expectError(error.ZeroWeight, g.addEdge(0, 1, 0));
    // Rejected atomically: neither endpoint (nor any node) was created.
    try testing.expectEqual(@as(u32, 0), g.nodeCount());
    // A positive weight on the same pair still works.
    try g.addEdge(0, 1, 1);
    try testing.expectEqual(@as(u32, 2), g.nodeCount());
}

// ── tests: directed arcs ────────────────────────────────────────────────

test "addArc: one direction only; the reverse is absent, not mirrored" {
    var g = Graph.init(testing.allocator);
    defer g.deinit();

    try g.addArc(0, 1, 7);
    try testing.expectEqualSlices(Edge, &.{.{ .to = 1, .weight = 7 }}, g.neighbors(0));
    try testing.expectEqual(@as(usize, 0), g.neighbors(1).len);

    // The reverse arc is a separate object and may carry a different weight.
    try g.addArc(1, 0, 99);
    try testing.expectEqualSlices(Edge, &.{.{ .to = 0, .weight = 99 }}, g.neighbors(1));
    // …and re-adding an existing arc is still a duplicate.
    try testing.expectError(error.DuplicateEdge, g.addArc(0, 1, 3));
    try testing.expectError(error.SelfLoop, g.addArc(2, 2, 1));
    try testing.expectError(error.ZeroWeight, g.addArc(3, 4, 0));

    // addEdge remains exactly "both arcs at one weight".
    var h = Graph.init(testing.allocator);
    defer h.deinit();
    try h.addEdge(0, 1, 4);
    try testing.expectEqualSlices(Edge, &.{.{ .to = 1, .weight = 4 }}, h.neighbors(0));
    try testing.expectEqualSlices(Edge, &.{.{ .to = 0, .weight = 4 }}, h.neighbors(1));
}

// The BD-14 defect, in graph terms: with a link that costs 50 one way and 5
// the other, the cheapest route depends on which way you traverse it, and NO
// single per-link weight reproduces both trees. This is the `spf-ect` half of
// the `isis-spf` FRR divergence (FRR 10.3 reaches r3 at 15 via r5 where the
// undirected approximation said 30 via r4) reduced to the four nodes that
// carry it: 0=r1, 1=r4, 2=r3, 3=r5.
test "directed SPF: the asymmetric arc pair is traversed at the traversed direction's cost" {
    const gpa = testing.allocator;
    var g = Graph.init(gpa);
    defer g.deinit();
    try g.addEdge(0, 1, 20); // r1—r4, symmetric 20
    try g.addEdge(1, 2, 10); // r4—r3, symmetric 10
    try g.addEdge(0, 3, 10); // r1—r5, symmetric 10
    try g.addArc(2, 3, 50); // r3 → r5 costs 50 (r3's own advertisement)
    try g.addArc(3, 2, 5); //  r5 → r3 costs 5  (r5's own advertisement)

    // From 0: 0→3→2 = 10+5 = 15 beats 0→1→2 = 20+10 = 30.
    var t = try shortestPathTree(gpa, &g, 0);
    defer t.deinit();
    try testing.expectEqual(@as(Distance, 15), t.distanceTo(2));
    const p = try t.pathTo(gpa, 2);
    defer gpa.free(p);
    try testing.expectEqualSlices(NodeId, &.{ 0, 3, 2 }, p);

    // From 2 the SAME link costs 50, so the cheap way home is the other
    // branch: 2→1→0 = 30 beats 2→3→0 = 55. Not the reverse of the path
    // above — which is exactly what no per-edge weight can express.
    var back = try shortestPathTree(gpa, &g, 2);
    defer back.deinit();
    try testing.expectEqual(@as(Distance, 30), back.distanceTo(0));
    const q = try back.pathTo(gpa, 0);
    defer gpa.free(q);
    try testing.expectEqualSlices(NodeId, &.{ 2, 1, 0 }, q);
}

test "directed SPF: a one-way arc gives no route back (no implicit reverse)" {
    const gpa = testing.allocator;
    var g = Graph.init(gpa);
    defer g.deinit();
    try g.addArc(0, 1, 5); // only 0 → 1 exists
    try g.ensureNode(1);

    var t = try shortestPathTree(gpa, &g, 0);
    defer t.deinit();
    try testing.expectEqual(@as(Distance, 5), t.distanceTo(1));

    var back = try shortestPathTree(gpa, &g, 1);
    defer back.deinit();
    try testing.expect(!back.reachable(0));
    try testing.expectError(error.Unreachable, back.pathTo(gpa, 0));
}

// ── tests: Dijkstra without ties (never touches the Fable stubs) ────────

test "smoke: unique-shortest-path graph, both directions, no stub touched" {
    // 0 --4-- 1 --3-- 2
    //  \-------9------/
    // Unique shortest path 0->2 is via 1 (cost 7 < 9); weights are distinct
    // enough that no relaxation ever ties, so comparePaths is never called.
    var g = Graph.init(testing.allocator);
    defer g.deinit();
    try g.addEdge(0, 1, 4);
    try g.addEdge(1, 2, 3);
    try g.addEdge(0, 2, 9);

    const fwd = try shortestPath(testing.allocator, &g, 0, 2);
    defer testing.allocator.free(fwd);
    try testing.expectEqualSlices(NodeId, &.{ 0, 1, 2 }, fwd);

    const bwd = try shortestPath(testing.allocator, &g, 2, 0);
    defer testing.allocator.free(bwd);
    try testing.expectEqualSlices(NodeId, &.{ 2, 1, 0 }, bwd);

    var tree = try shortestPathTree(testing.allocator, &g, 0);
    defer tree.deinit();
    try testing.expectEqual(@as(Distance, 0), tree.distanceTo(0));
    try testing.expectEqual(@as(Distance, 4), tree.distanceTo(1));
    try testing.expectEqual(@as(Distance, 7), tree.distanceTo(2));
}

test "dijkstra: distances and predecessors on a tie-free weighted graph" {
    // Classic 5-node graph, weights chosen to avoid any cost tie.
    //     (1)--2--(3)
    //    / |        \
    //  10  1          4
    //  /   |           \
    //(0)   |           (4)
    //  \   |           /
    //   3  |          6
    //    \ |         /
    //     (2)--------
    var g = Graph.init(testing.allocator);
    defer g.deinit();
    try g.addEdge(0, 1, 10);
    try g.addEdge(0, 2, 3);
    try g.addEdge(1, 2, 1);
    try g.addEdge(1, 3, 2);
    try g.addEdge(2, 4, 15);
    try g.addEdge(3, 4, 4);

    var tree = try shortestPathTree(testing.allocator, &g, 0);
    defer tree.deinit();
    try testing.expectEqual(@as(Distance, 0), tree.distanceTo(0));
    try testing.expectEqual(@as(Distance, 4), tree.distanceTo(1)); // 0->2->1 (3+1)
    try testing.expectEqual(@as(Distance, 3), tree.distanceTo(2)); // 0->2
    try testing.expectEqual(@as(Distance, 6), tree.distanceTo(3)); // 0->2->1->3
    try testing.expectEqual(@as(Distance, 10), tree.distanceTo(4)); // 0->2->1->3->4

    const path = try tree.pathTo(testing.allocator, 4);
    defer testing.allocator.free(path);
    try testing.expectEqualSlices(NodeId, &.{ 0, 2, 1, 3, 4 }, path);
}

test "dijkstra: unreachable node reports error.Unreachable" {
    var g = Graph.init(testing.allocator);
    defer g.deinit();
    try g.addEdge(0, 1, 1);
    try g.ensureNode(2); // isolated, no edges

    var tree = try shortestPathTree(testing.allocator, &g, 0);
    defer tree.deinit();
    try testing.expectEqual(unreachable_dist, tree.distanceTo(2));
    try testing.expect(!tree.reachable(2));
    try testing.expectError(error.Unreachable, tree.pathTo(testing.allocator, 2));
}

// ── property-test harness (calls the Fable-stubbed comparators) ─────────
//
// Everything below this line exercises `comparePaths`/`comparePathsDisjoint`
// and therefore PANICS with the stubs in place — that is expected. This
// harness is what proves a filled-in core correct: once the stubs are
// implemented, every test in this section must pass unmodified.

fn reversedAlloc(gpa: Allocator, path: Path) ![]NodeId {
    const out = try gpa.alloc(NodeId, path.len);
    for (path, 0..) |id, i| out[path.len - 1 - i] = id;
    return out;
}

/// Deterministic seeded random graph generator (fixed seed per call site —
/// tests must be reproducible). Small `weight_max` keeps ties frequent.
fn randomGraph(gpa: Allocator, seed: u64, n: u32, edge_pct: u8, weight_max: Weight) !Graph {
    var prng = std.Random.DefaultPrng.init(seed);
    const rand = prng.random();
    var g = Graph.init(gpa);
    errdefer g.deinit();
    if (n == 0) return g;
    try g.ensureNode(n - 1);
    var a: NodeId = 0;
    while (a < n) : (a += 1) {
        var b: NodeId = a + 1;
        while (b < n) : (b += 1) {
            if (rand.uintLessThan(u8, 100) < edge_pct) {
                const w = rand.intRangeAtMost(Weight, 1, weight_max);
                try g.addEdge(a, b, w);
            }
        }
    }
    return g;
}

test "property: symmetry — shortestPath(a,b) == reverse(shortestPath(b,a))" {
    const gpa = testing.allocator;
    var graph_idx: u32 = 0;
    while (graph_idx < 24) : (graph_idx += 1) {
        const n = 4 + (graph_idx % 12); // 4..15 nodes
        var g = try randomGraph(gpa, 0xC0FFEE_00 + graph_idx, n, 45, 4);
        defer g.deinit();

        var a: NodeId = 0;
        while (a < n) : (a += 1) {
            var b: NodeId = a + 1;
            while (b < n) : (b += 1) {
                const fwd = shortestPath(gpa, &g, a, b) catch |err| switch (err) {
                    error.Unreachable => continue,
                    else => return err,
                };
                defer gpa.free(fwd);
                const bwd = try shortestPath(gpa, &g, b, a);
                defer gpa.free(bwd);

                const bwd_reversed = try reversedAlloc(gpa, bwd);
                defer gpa.free(bwd_reversed);
                try testing.expectEqualSlices(NodeId, fwd, bwd_reversed);
            }
        }
    }
}

test "property: comparePaths is a strict total order (antisymmetric, transitive)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x707A1_0DE5);
    const rand = prng.random();

    var buf: [3][8]NodeId = undefined;
    var i: u32 = 0;
    while (i < 200) : (i += 1) {
        for (&buf) |*p| {
            const len = 2 + rand.uintLessThan(usize, 6);
            for (p[0..len]) |*slot| slot.* = rand.uintLessThan(NodeId, 20);
        }
        const len0 = 2 + (i % 6);
        const p = buf[0][0..len0];
        const q = buf[1][0 .. 2 + ((i + 1) % 6)];
        const r = buf[2][0 .. 2 + ((i + 2) % 6)];

        // Identity: a path compares equal to an independent copy of itself.
        const p_copy = try gpa.dupe(NodeId, p);
        defer gpa.free(p_copy);
        try testing.expectEqual(Order.eq, comparePaths(p, p_copy));

        if (!std.mem.eql(NodeId, p, q)) {
            const pq = comparePaths(p, q);
            const qp = comparePaths(q, p);
            try testing.expect(pq != .eq);
            try testing.expectEqual(pq, if (qp == .lt) Order.gt else Order.lt);
        }

        // Transitivity, only when the sampled triple happens to form a chain.
        if (comparePaths(p, q) == .lt and comparePaths(q, r) == .lt) {
            try testing.expectEqual(Order.lt, comparePaths(p, r));
        }
    }
}

/// All simple `a..b` paths in `graph`, via exhaustive DFS — the brute-force
/// ground truth for the cross-check test. Only usable on small graphs
/// (node_count <= ~7): worst case is `O(n!)` candidate paths.
fn enumerateSimplePaths(gpa: Allocator, graph: *const Graph, a: NodeId, b: NodeId, out: *std.ArrayList([]NodeId)) !void {
    const visited = try gpa.alloc(bool, graph.nodeCount());
    defer gpa.free(visited);
    @memset(visited, false);
    var stack: std.ArrayList(NodeId) = .empty;
    defer stack.deinit(gpa);
    try dfsPaths(gpa, graph, a, b, visited, &stack, out);
}

fn dfsPaths(gpa: Allocator, graph: *const Graph, cur: NodeId, target: NodeId, visited: []bool, stack: *std.ArrayList(NodeId), out: *std.ArrayList([]NodeId)) !void {
    visited[cur] = true;
    try stack.append(gpa, cur);
    defer {
        _ = stack.pop();
        visited[cur] = false;
    }
    if (cur == target) {
        try out.append(gpa, try gpa.dupe(NodeId, stack.items));
        return;
    }
    for (graph.neighbors(cur)) |e| {
        if (!visited[e.to]) try dfsPaths(gpa, graph, e.to, target, visited, stack, out);
    }
}

fn pathCost(graph: *const Graph, path: Path) Distance {
    var total: Distance = 0;
    for (path[0 .. path.len - 1], path[1..]) |u, v| {
        for (graph.neighbors(u)) |e| {
            if (e.to == v) {
                total += e.weight;
                break;
            }
        }
    }
    return total;
}

test "property: brute-force cross-check on small (<=7 node) graphs" {
    const gpa = testing.allocator;
    var graph_idx: u32 = 0;
    while (graph_idx < 16) : (graph_idx += 1) {
        const n = 3 + (graph_idx % 5); // 3..7 nodes
        var g = try randomGraph(gpa, 0xB44CE_000 + graph_idx, n, 55, 3);
        defer g.deinit();

        var a: NodeId = 0;
        while (a < n) : (a += 1) {
            var b: NodeId = a + 1;
            while (b < n) : (b += 1) {
                var candidates: std.ArrayList([]NodeId) = .empty;
                defer {
                    for (candidates.items) |p| gpa.free(p);
                    candidates.deinit(gpa);
                }
                try enumerateSimplePaths(gpa, &g, a, b, &candidates);
                if (candidates.items.len == 0) continue; // unreachable pair

                var min_cost: Distance = unreachable_dist;
                for (candidates.items) |p| min_cost = @min(min_cost, pathCost(&g, p));

                const got = try shortestPath(gpa, &g, a, b);
                defer gpa.free(got);

                // Genuine shortest path (cost-optimal regardless of the
                // tie-break's specific choice among equal-cost candidates).
                try testing.expectEqual(min_cost, pathCost(&g, got));

                // Never beaten by a legitimate equal-cost alternative.
                for (candidates.items) |p| {
                    if (pathCost(&g, p) != min_cost) continue;
                    if (std.mem.eql(NodeId, got, p)) continue;
                    try testing.expect(comparePaths(got, p) != .gt);
                }

                // Symmetry, cross-checked on the same exhaustively-verified graph.
                const got_rev = try shortestPath(gpa, &g, b, a);
                defer gpa.free(got_rev);
                const got_rev_reversed = try reversedAlloc(gpa, got_rev);
                defer gpa.free(got_rev_reversed);
                try testing.expectEqualSlices(NodeId, got, got_rev_reversed);
            }
        }
    }
}

const TreeEdge = struct { lo: NodeId, hi: NodeId };

fn treeEdgeSet(gpa: Allocator, tree: *const Tree) ![]TreeEdge {
    var edges: std.ArrayList(TreeEdge) = .empty;
    errdefer edges.deinit(gpa);
    for (tree.pred, 0..) |p, v| {
        const pred = p orelse continue;
        const child: NodeId = @intCast(v);
        try edges.append(gpa, .{ .lo = @min(pred, child), .hi = @max(pred, child) });
    }
    const owned = try edges.toOwnedSlice(gpa);
    std.mem.sort(TreeEdge, owned, {}, struct {
        fn lessThan(_: void, a: TreeEdge, b: TreeEdge) bool {
            if (a.lo != b.lo) return a.lo < b.lo;
            return a.hi < b.hi;
        }
    }.lessThan);
    return owned;
}

fn overlapCount(a: []const TreeEdge, b: []const TreeEdge) usize {
    var i: usize = 0;
    var j: usize = 0;
    var n: usize = 0;
    while (i < a.len and j < b.len) {
        if (a[i].lo == b[j].lo and a[i].hi == b[j].hi) {
            n += 1;
            i += 1;
            j += 1;
        } else if (a[i].lo < b[j].lo or (a[i].lo == b[j].lo and a[i].hi < b[j].hi)) {
            i += 1;
        } else {
            j += 1;
        }
    }
    return n;
}

/// Two disjoint chains of `chain_len` fresh intermediate nodes between a
/// shared root (id 0) and a shared sink (last id) — guarantees a genuinely
/// link-disjoint equal-cost alternative exists, so `disjointTrees` has
/// something real to find.
fn parallelChainsGraph(gpa: Allocator, chains: u32, chain_len: u32) !Graph {
    var g = Graph.init(gpa);
    errdefer g.deinit();
    const root: NodeId = 0;
    var next_id: NodeId = 1;
    var c: u32 = 0;
    // Reserve the sink id up front so every chain (built after) connects to it.
    const sink: NodeId = 1 + chains * chain_len;
    try g.ensureNode(sink);
    while (c < chains) : (c += 1) {
        var prev = root;
        var step: u32 = 0;
        while (step < chain_len) : (step += 1) {
            const cur = next_id;
            next_id += 1;
            try g.addEdge(prev, cur, 1);
            prev = cur;
        }
        try g.addEdge(prev, sink, 1);
    }
    return g;
}

test "property: disjointTrees both trees are valid spanning structures" {
    const gpa = testing.allocator;
    var g = try parallelChainsGraph(gpa, 3, 2);
    defer g.deinit();
    const root: NodeId = 0;
    const n = g.nodeCount();

    var trees = try disjointTrees(gpa, &g, root);
    defer trees[0].deinit();
    defer trees[1].deinit();

    for (trees) |tree| {
        var v: NodeId = 0;
        while (v < n) : (v += 1) {
            if (!tree.reachable(v)) continue;
            // pred chain reaches root within node_count steps (acyclic).
            var cur = v;
            var steps: u32 = 0;
            while (cur != root) {
                cur = tree.pred[cur].?;
                steps += 1;
                try testing.expect(steps <= n);
            }
        }
    }
}

test "property: disjointness — secondary overlaps primary less than the trivial (same-comparator) baseline" {
    const gpa = testing.allocator;
    var g = try parallelChainsGraph(gpa, 3, 2);
    defer g.deinit();
    const root: NodeId = 0;

    var trees = try disjointTrees(gpa, &g, root);
    defer trees[0].deinit();
    defer trees[1].deinit();

    const primary_edges = try treeEdgeSet(gpa, &trees[0]);
    defer gpa.free(primary_edges);
    const secondary_edges = try treeEdgeSet(gpa, &trees[1]);
    defer gpa.free(secondary_edges);

    const overlap = overlapCount(primary_edges, secondary_edges);
    // Trivial baseline: reusing `comparePaths` (same deterministic input,
    // same comparator) reproduces `primary` exactly => 100% overlap.
    try testing.expectEqual(primary_edges.len, overlapCount(primary_edges, primary_edges));
    // The graph offers a fully link-disjoint 3rd chain, so a real
    // disjointness-aware tie-break must beat the trivial baseline.
    try testing.expect(overlap < primary_edges.len);
}

test "ensureNode: a sparse id is rejected instead of allocating the range it implies" {
    var g = Graph.init(testing.allocator);
    defer g.deinit();

    // The dense contract still works right up to the line.
    try g.ensureNode(Graph.max_nodes - 1);
    try testing.expectEqual(Graph.max_nodes, g.nodeCount());

    // …and one past it is an error, not a 4-billion-element allocation.
    // Literal arithmetic on the constant, so moving `max_nodes` moves both
    // sides together while the assertion below pins the value itself.
    var g2 = Graph.init(testing.allocator);
    defer g2.deinit();
    try testing.expectError(error.NodeIdTooLarge, g2.ensureNode(Graph.max_nodes));
    try testing.expectError(error.NodeIdTooLarge, g2.ensureNode(0xDEAD_BEEF));
    try testing.expectError(error.NodeIdTooLarge, g2.ensureNode(std.math.maxInt(NodeId)));
    // A rejected id leaves the graph untouched — no partial growth.
    try testing.expectEqual(@as(u32, 0), g2.nodeCount());

    // The edge builders inherit the guard (they call `ensureNode` for the
    // larger endpoint), which is the path an untrusted id actually arrives on.
    try testing.expectError(error.NodeIdTooLarge, g2.addEdge(0, 0xDEAD_BEEF, 10));
    try testing.expectError(error.NodeIdTooLarge, g2.addArc(0xDEAD_BEEF, 0, 10));
    try testing.expectEqual(@as(u32, 0), g2.nodeCount());

    // The cap itself, pinned: a change to it is a deliberate edit here.
    try testing.expectEqual(@as(u32, 1 << 20), Graph.max_nodes);
}

test "addEdge: a failing second arc rolls the first one back (atomic)" {
    var g = Graph.init(testing.allocator);
    defer g.deinit();
    // 1→0 exists alone, so `addEdge(0, 1)` adds 0→1 and then hits the
    // duplicate on 1→0: the half-added 0→1 must be removed again.
    try g.addArc(1, 0, 5);
    try testing.expectError(error.DuplicateEdge, g.addEdge(0, 1, 3));
    try testing.expectEqual(@as(usize, 0), g.neighbors(0).len);
    try testing.expectEqualSlices(Edge, &.{.{ .to = 0, .weight = 5 }}, g.neighbors(1));
}

test "comparePaths: the edge key decides where the node key ties, ahead of forward order" {
    // Same node set, same endpoints, different edges. Key 2 (sorted
    // undirected edges {02,13,23} vs {03,12,23}) puts `a` first; plain
    // forward order (key 3) would put `b` first. Reversal-invariant too.
    const a = [_]NodeId{ 1, 3, 2, 0 };
    const b = [_]NodeId{ 1, 2, 3, 0 };
    const ra = [_]NodeId{ 0, 2, 3, 1 };
    const rb = [_]NodeId{ 0, 3, 2, 1 };
    try testing.expectEqual(Order.lt, comparePaths(&a, &b));
    try testing.expectEqual(Order.lt, comparePaths(&ra, &rb));
    // Key 3 is plain FORWARD order, as documented — reached only when both
    // multisets tie, e.g. a sequence and its reverse.
    try testing.expectEqual(Order.lt, comparePaths(&.{ 1, 2 }, &.{ 2, 1 }));
}

test "comparePaths and the hot-path comparePathsAlloc agree on arbitrary sequences" {
    // The doc promises the same result from both; this pins the streaming
    // cursor (duplicates, exhaustion) against the sort-based one, over
    // non-simple sequences, prefixes, and the hand-picked cases above.
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const fixed = [_][2][]const NodeId{
        .{ &.{ 1, 1, 2 }, &.{ 1, 2, 3 } },
        .{ &.{ 0, 1 }, &.{ 0, 1, 2 } },
        .{ &.{ 0, 1, 2 }, &.{ 0, 1 } },
        .{ &.{ 1, 3, 2, 0 }, &.{ 1, 2, 3, 0 } },
        .{ &.{ 1, 2 }, &.{ 2, 1 } },
    };
    for (fixed) |pair| {
        try testing.expectEqual(comparePaths(pair[0], pair[1]), try comparePathsAlloc(arena.allocator(), pair[0], pair[1]));
    }
    // Exhaustion pads with +inf; duplicates count.
    try testing.expectEqual(Order.lt, comparePaths(&.{ 1, 1, 2 }, &.{ 1, 2, 3 }));
    try testing.expectEqual(Order.gt, comparePaths(&.{ 0, 1 }, &.{ 0, 1, 2 }));

    var prng = std.Random.DefaultPrng.init(0xC0FFEE_5EED);
    const rand = prng.random();
    var pa: [7]NodeId = undefined;
    var pb: [7]NodeId = undefined;
    for (0..500) |_| {
        const la = 1 + rand.uintLessThan(usize, pa.len);
        const lb = 1 + rand.uintLessThan(usize, pb.len);
        for (pa[0..la]) |*x| x.* = rand.uintLessThan(NodeId, 4);
        for (pb[0..lb]) |*x| x.* = rand.uintLessThan(NodeId, 4);
        _ = arena.reset(.retain_capacity);
        try testing.expectEqual(comparePaths(pa[0..la], pb[0..lb]), try comparePathsAlloc(arena.allocator(), pa[0..la], pb[0..lb]));
    }
}

test "comparePathsDisjoint: fewer primary-tree edges wins over the plain order" {
    const gpa = testing.allocator;
    var g = Graph.init(gpa);
    defer g.deinit();
    try g.addEdge(0, 1, 1);
    try g.addEdge(1, 3, 1);
    try g.addEdge(0, 2, 1);
    try g.addEdge(2, 3, 1);
    var primary = try shortestPathTree(gpa, &g, 0);
    defer primary.deinit();
    // Primary reaches 3 via 1 (node key {0,1,3} < {0,2,3}).
    try testing.expectEqual(@as(?NodeId, 1), primary.pred[3]);
    const via1 = [_]NodeId{ 0, 1, 3 }; // both edges in the primary tree
    const via2 = [_]NodeId{ 0, 2, 3 }; // one edge in the primary tree
    try testing.expectEqual(Order.lt, comparePaths(&via1, &via2));
    try testing.expectEqual(Order.gt, comparePathsDisjoint(&primary, &via1, &via2));
    try testing.expectEqual(Order.lt, comparePathsDisjoint(&primary, &via2, &via1));
}

// ── tests: 802.1aq ECT-ALGORITHMs ───────────────────────────────────────────

/// RFC 6329 Figure 2 (the 7-node SPBM example): node `:n` is `NodeId` n (0 stays isolated), all costs 1.
fn rfc6329Figure2(gpa: Allocator) !Graph {
    var g = Graph.init(gpa);
    errdefer g.deinit();
    const links = [_][2]NodeId{ .{ 1, 4 }, .{ 1, 2 }, .{ 1, 6 }, .{ 4, 5 }, .{ 4, 2 }, .{ 2, 5 }, .{ 2, 3 }, .{ 2, 6 }, .{ 2, 7 }, .{ 5, 3 }, .{ 6, 7 }, .{ 7, 3 } };
    for (links) |l| try g.addEdge(l[0], l[1], 1);
    return g;
}

test "ECT: RFC 6329 Figure 2 — the 2-hop paths and node :1's SPT of ECT-ALGORITHM 00-80-C2-01" {
    const gpa = testing.allocator;
    var g = try rfc6329Figure2(gpa);
    defer g.deinit();
    // Bridge Priority 0, SYSID ending in the node number (the RFC's B-MACs 4455-6677-000n).
    var ids: [8]u64 = undefined;
    for (&ids, 0..) |*id, n| id.* = 0x4455_6677_0000 | n;
    const ect = try Ect.fromAlgorithm(0x0080C201, &ids);
    // §5: "{ 1-2-3, 1-2-5, 1-2-7, 6-2-5, 4-2-7, 4-1-6, 5-2-7, 6-2-3, 4-2-3 }", symmetric.
    const two_hop = [_][3]NodeId{ .{ 1, 2, 3 }, .{ 1, 2, 5 }, .{ 1, 2, 7 }, .{ 6, 2, 5 }, .{ 4, 2, 7 }, .{ 4, 1, 6 }, .{ 5, 2, 7 }, .{ 6, 2, 3 }, .{ 4, 2, 3 } };
    for (two_hop) |want| {
        const fwd = try ectPath(gpa, &g, want[0], want[2], &ect);
        defer gpa.free(fwd);
        try testing.expectEqualSlices(NodeId, &want, fwd);
        const bwd = try ectPath(gpa, &g, want[2], want[0], &ect);
        defer gpa.free(bwd);
        try testing.expectEqualSlices(NodeId, &.{ want[2], want[1], want[0] }, bwd);
    }
    // §6: node :1's SPT "{ 1->4, 1->6, 1->2->3, 1->2->5, 1->2->7 }".
    var t = try ectTree(gpa, &g, 1, &ect);
    defer t.deinit();
    const want_pred = [_]?NodeId{ null, null, 1, 2, 1, 2, 1, 2 };
    try testing.expectEqualSlices(?NodeId, &want_pred, t.pred);
}

test "ECT: the mask picks other paths; the Bridge Priority overrides the SYSID (RFC 6329 §11–12)" {
    const gpa = testing.allocator;
    var g = try rfc6329Figure2(gpa);
    defer g.deinit();
    var ids: [8]u64 = undefined;
    for (&ids, 0..) |*id, n| id.* = n;
    // 00-80-C2-02 (mask 0xFF) inverts the BridgeID: the highest intermediate node wins.
    const high = try Ect.fromAlgorithm(0x0080C202, &ids);
    try testing.expectEqual(@as(u8, 0xFF), high.mask);
    const p46 = try ectPath(gpa, &g, 4, 6, &high);
    defer gpa.free(p46);
    try testing.expectEqualSlices(NodeId, &.{ 4, 2, 6 }, p46);
    const p15 = try ectPath(gpa, &g, 1, 5, &high);
    defer gpa.free(p15);
    try testing.expectEqualSlices(NodeId, &.{ 1, 4, 5 }, p15);
    // §11's example: raising :2's Bridge Priority above :6's moves 1..7 onto :6.
    ids[2] |= @as(u64, 1) << 48;
    const low = try Ect.fromAlgorithm(0x0080C201, &ids);
    const p17 = try ectPath(gpa, &g, 1, 7, &low);
    defer gpa.free(p17);
    try testing.expectEqualSlices(NodeId, &.{ 1, 6, 7 }, p17);
    // The mask covers the priority bytes too: under 0x88 a priority of 0x0001 reads 0x8889, above 0x8888.
    const m88 = try Ect.fromAlgorithm(0x0080C203, &ids);
    try testing.expectEqual(@as(u64, 0x8889_8888_8888_888A), m88.key(2));
}

test "ECT: fewer hops beat a lower BridgeID at equal cost" {
    const gpa = testing.allocator;
    var g = Graph.init(gpa);
    defer g.deinit();
    // 0-5-3 costs 2+2 over 2 hops; 0-1-2-3 costs 1+1+2 over 3 hops through lower BridgeIDs.
    try g.addEdge(0, 5, 2);
    try g.addEdge(5, 3, 2);
    try g.addEdge(0, 1, 1);
    try g.addEdge(1, 2, 1);
    try g.addEdge(2, 3, 2);
    const ids = [_]u64{ 0, 1, 2, 3, 4, 5 };
    const ect = try Ect.fromAlgorithm(0x0080C201, &ids);
    const p = try ectPath(gpa, &g, 0, 3, &ect);
    defer gpa.free(p);
    try testing.expectEqualSlices(NodeId, &.{ 0, 5, 3 }, p);
}

test "ECT: algorithm range, mask table, and a short BridgeID table" {
    const ids = [_]u64{ 1, 2 };
    for (ect_masks, 0..) |m, i| {
        const e = try Ect.fromAlgorithm(ect_algorithm_first + @as(u32, @intCast(i)), &ids);
        try testing.expectEqual(m, e.mask);
    }
    try testing.expectError(error.UnknownEctAlgorithm, Ect.fromAlgorithm(0x0080C200, &ids));
    try testing.expectError(error.UnknownEctAlgorithm, Ect.fromAlgorithm(0x0080C211, &ids));
    try testing.expectError(error.UnknownEctAlgorithm, Ect.fromAlgorithm(0x0080C101, &ids));

    var g = Graph.init(testing.allocator);
    defer g.deinit();
    try g.addEdge(0, 2, 1);
    const ect = try Ect.fromAlgorithm(ect_algorithm_first, &ids);
    try testing.expectError(error.MissingBridgeId, ectTree(testing.allocator, &g, 0, &ect));
}

test "ECT: ECT-MASK table equals RFC 6329 §12 (transcribed, not read back from the code)" {
    // §12: ECT-MASK{1..16} = 0x00 0xFF 0x88 0x77 0x44 0x33 0xCC 0xBB 0x22 0x11 0x66 0x55 0xAA 0x99 0xDD 0xEE.
    const rfc = [16]u8{ 0x00, 0xFF, 0x88, 0x77, 0x44, 0x33, 0xCC, 0xBB, 0x22, 0x11, 0x66, 0x55, 0xAA, 0x99, 0xDD, 0xEE };
    try testing.expectEqualSlices(u8, &rfc, &ect_masks);
    try testing.expectEqual(@as(u32, 0x0080C201), ect_algorithm_first);
    try testing.expectEqual(@as(u32, 0x0080C210), ect_algorithm_last);
}

test "ECT: compareEct / compareEctAlloc order by the ascending masked-key lists, with duplicate and zero keys" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // Mask 0 (00-80-C2-01): key == BridgeID. Nodes 1 and 2 share a BridgeID (outside the unique-ID
    // contract, but the lists are multisets: [5,5] is a valid sorted list), node 0 has the key 0.
    const ids = [_]u64{ 0, 5, 5, 7, 9 };
    const ect = try Ect.fromAlgorithm(ect_algorithm_first, &ids);
    const Case = struct { a: []const NodeId, b: []const NodeId, want: Order };
    const cases = [_]Case{
        // [0,5] < [5,7]: the zero key must be emitted, not skipped as "already seen".
        .{ .a = &.{ 0, 1 }, .b = &.{ 2, 3 }, .want = .lt },
        // [5,5] < [5,7] and [5,5] < [7,9]: a duplicate key counts twice.
        .{ .a = &.{ 1, 2 }, .b = &.{ 1, 3 }, .want = .lt },
        .{ .a = &.{ 1, 2 }, .b = &.{ 3, 4 }, .want = .lt },
        // [5,5,7] < [5,7,9]; [5,7,9] > [5,5,7].
        .{ .a = &.{ 1, 3, 4 }, .b = &.{ 1, 2, 3 }, .want = .gt },
        .{ .a = &.{ 2, 1, 3 }, .b = &.{ 1, 3, 4 }, .want = .lt },
        // [5,5,9] < [5,7,9]
        .{ .a = &.{ 1, 4, 2 }, .b = &.{ 2, 3, 4 }, .want = .lt },
        // Same key multiset, different paths: comparePaths decides (equal node multisets -> lexicographic).
        .{ .a = &.{ 1, 2 }, .b = &.{ 2, 1 }, .want = .lt },
        .{ .a = &.{ 2, 1 }, .b = &.{ 1, 2 }, .want = .gt },
        // Fewer hops first, whatever the keys.
        .{ .a = &.{ 4, 3 }, .b = &.{ 0, 1, 2 }, .want = .lt },
        .{ .a = &.{ 0, 1, 2 }, .b = &.{ 4, 3 }, .want = .gt },
        // Identical paths.
        .{ .a = &.{ 1, 2, 3 }, .b = &.{ 1, 2, 3 }, .want = .eq },
    };
    for (cases) |c| {
        try testing.expectEqual(c.want, compareEct(&ect, c.a, c.b));
        try testing.expectEqual(c.want, try compareEctAlloc(&ect, arena, c.a, c.b));
    }
    // A zero key on the higher node ids: [0,5] < [3,5] although node 2 sorts after nodes 0 and 1.
    const ids0 = [_]u64{ 3, 5, 0 };
    const e0 = try Ect.fromAlgorithm(ect_algorithm_first, &ids0);
    try testing.expectEqual(Order.lt, compareEct(&e0, &.{ 2, 1 }, &.{ 0, 1 }));
    try testing.expectEqual(Order.gt, compareEct(&e0, &.{ 0, 1 }, &.{ 2, 1 }));
}

/// RFC 6329 §11 read literally, as the brute-force reference: fewer hops, then the lower masked BridgeID among
/// the nodes one path has and the other has not. `null` when the RFC gives no verdict (same node set).
fn rfcEctLess(ect: *const Ect, a: Path, b: Path) ?bool {
    if (a.len != b.len) return a.len < b.len;
    var min_a: ?u64 = null;
    var min_b: ?u64 = null;
    for (a) |n| if (std.mem.indexOfScalar(NodeId, b, n) == null) {
        min_a = if (min_a) |m| @min(m, ect.key(n)) else ect.key(n);
    };
    for (b) |n| if (std.mem.indexOfScalar(NodeId, a, n) == null) {
        min_b = if (min_b) |m| @min(m, ect.key(n)) else ect.key(n);
    };
    if (min_a == null and min_b == null) return null;
    return min_a.? < min_b.?;
}

test "property: ECT trees match RFC 6329 §11 by brute force, for all 16 algorithms, and are symmetric" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xEC7_8021A9);
    const rand = prng.random();
    var graph_idx: u32 = 0;
    while (graph_idx < 24) : (graph_idx += 1) {
        const n = 3 + (graph_idx % 5); // 3..7 nodes
        var g = try randomGraph(gpa, 0xEC7_000 + graph_idx, n, 60, 2);
        defer g.deinit();
        var ids: [7]u64 = undefined;
        for (&ids, 0..) |*id, i| {
            // A small random priority over unique SYSIDs whose bytes all vary.
            id.* = (@as(u64, rand.uintLessThan(u16, 3)) << 48) | (rand.int(u48) & ~@as(u64, 0x7)) | i;
        }
        for (0..16) |alg| {
            const ect = try Ect.fromAlgorithm(ect_algorithm_first + @as(u32, @intCast(alg)), ids[0..n]);
            var a: NodeId = 0;
            while (a < n) : (a += 1) {
                var b: NodeId = a + 1;
                while (b < n) : (b += 1) {
                    var candidates: std.ArrayList([]NodeId) = .empty;
                    defer {
                        for (candidates.items) |p| gpa.free(p);
                        candidates.deinit(gpa);
                    }
                    try enumerateSimplePaths(gpa, &g, a, b, &candidates);
                    if (candidates.items.len == 0) continue;
                    var min_cost: Distance = unreachable_dist;
                    for (candidates.items) |p| min_cost = @min(min_cost, pathCost(&g, p));

                    const got = try ectPath(gpa, &g, a, b, &ect);
                    defer gpa.free(got);
                    try testing.expectEqual(min_cost, pathCost(&g, got));
                    for (candidates.items) |p| {
                        if (pathCost(&g, p) != min_cost or std.mem.eql(NodeId, got, p)) continue;
                        // No equal-cost candidate is better by the RFC's rule; the sorted-list form agrees.
                        if (rfcEctLess(&ect, p, got)) |p_wins| try testing.expect(!p_wins);
                        try testing.expectEqual(Order.gt, compareEct(&ect, p, got));
                    }
                    const back = try ectPath(gpa, &g, b, a, &ect);
                    defer gpa.free(back);
                    const back_rev = try reversedAlloc(gpa, back);
                    defer gpa.free(back_rev);
                    try testing.expectEqualSlices(NodeId, got, back_rev);
                }
            }
        }
    }
}
