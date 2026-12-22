// SPDX-License-Identifier: MIT
//! Distributed and multi-destination forms of the ordered-FIB schedule.
//!
//! `fib.zig` returns ONE global order for one destination with one next hop
//! per node. This file adds three things on top of the same two-class rule
//! (class A first by ascending new distance, class B last by descending old
//! distance):
//!
//!  * `RankTable`: the per-node form. A node that holds both trees (every IGP
//!    node has the whole LSDB, so it can run the SPF for the old and the new
//!    topology) derives its own `Rank` without any conductor; it reprograms its
//!    FIB at `rank * max_fib` after the hold-down, as RFC 6976 section 4 does.
//!    Nodes of equal rank may update at the same time.
//!  * `Ecmp`: a next-hop SET per node instead of one predecessor. The proof in
//!    `fib.zig` only uses that every forwarding edge strictly decreases the
//!    distance of the tree it belongs to, which holds for every member of an
//!    ECMP set, so the same rule orders set changes.
//!  * `computeBatch`: several destinations at once. A FIB entry is per
//!    destination and installed independently, so the per-destination
//!    orders merge into one timeline sorted by rank: the transition takes
//!    the largest per-destination number of rounds instead of their sum, and
//!    every destination's subsequence is its own proven order.

const std = @import("std");
const spf = @import("spf-ect");
const fib = @import("fib.zig");
const Allocator = std.mem.Allocator;
const NodeId = spf.NodeId;
const Tree = spf.Tree;
const Distance = spf.Distance;

/// A node's position in the transition: nodes of rank 0 update first.
pub const Rank = u32;

/// Per-node rank table for one (old, new) pair. Built from the two distance
/// vectors and the set of nodes whose forwarding changed; see `RankTable.init`
/// and `RankTable.initEcmp`.
pub const RankTable = struct {
    gpa: Allocator,
    old_dist: []const Distance,
    new_dist: []const Distance,
    /// `rank[n]`, or `no_rank` for a node whose forwarding did not change
    /// (it never reprograms).
    rank: []Rank,
    /// Number of distinct ranks, i.e. the rounds of the transition.
    rounds: Rank,

    pub const no_rank: Rank = std.math.maxInt(Rank);

    pub fn deinit(self: *RankTable) void {
        self.gpa.free(self.rank);
        self.* = undefined;
    }

    /// The rank of `n`, or null when `n` does not reprogram. The delay of a
    /// node is `rank * max_fib` (RFC 6976 section 4: "T0 + H + (rank * MAX_FIB)").
    /// `null` for an unchanged node and for an id the table does not cover.
    pub fn rankOf(self: *const RankTable, n: NodeId) ?Rank {
        if (n >= self.rank.len) return null;
        const r = self.rank[n];
        return if (r == no_rank) null else r;
    }

    /// Delay of `n` after the hold-down, in the caller's time unit; null for a
    /// node that does not reprogram.
    pub fn delayOf(self: *const RankTable, n: NodeId, max_fib: u64) ?u64 {
        const r = self.rankOf(n) orelse return null;
        return @as(u64, r) *| max_fib; // saturates
    }

    /// Ranks for the single-next-hop trees of `fib.computeUpdateOrder`. The
    /// trees must have the same length.
    pub fn init(gpa: Allocator, old_tree: *const Tree, new_tree: *const Tree) Allocator.Error!RankTable {
        const changed = try fib.changedNodes(gpa, old_tree, new_tree);
        defer gpa.free(changed);
        return build(gpa, old_tree.dist, new_tree.dist, changed);
    }

    /// Ranks for ECMP next-hop sets (see `Ecmp`).
    pub fn initEcmp(gpa: Allocator, old_fwd: *const Ecmp, new_fwd: *const Ecmp) Allocator.Error!RankTable {
        const changed = try changedNodesEcmp(gpa, old_fwd, new_fwd);
        defer gpa.free(changed);
        return build(gpa, old_fwd.dist, new_fwd.dist, changed);
    }

    fn build(gpa: Allocator, old_dist: []const Distance, new_dist: []const Distance, changed: []const NodeId) Allocator.Error!RankTable {
        const rank = try gpa.alloc(Rank, @max(old_dist.len, new_dist.len));
        errdefer gpa.free(rank);
        @memset(rank, no_rank);

        // Distinct key values per class: class A by ascending new distance,
        // class B by descending old distance (the order `fib` sorts by).
        var a_keys: std.ArrayList(Distance) = .empty;
        defer a_keys.deinit(gpa);
        var b_keys: std.ArrayList(Distance) = .empty;
        defer b_keys.deinit(gpa);
        const ctx: fib.UpdateOrderCtx = .{ .old_dist = old_dist, .new_dist = new_dist };
        const distOf = fib.UpdateOrderCtx.distOf;
        for (changed) |n| {
            if (ctx.migratesEarly(n)) {
                try a_keys.append(gpa, distOf(new_dist, n));
            } else {
                try b_keys.append(gpa, distOf(old_dist, n));
            }
        }
        std.mem.sort(Distance, a_keys.items, {}, std.sort.asc(Distance));
        std.mem.sort(Distance, b_keys.items, {}, std.sort.desc(Distance));
        const a_levels = uniqueInPlace(a_keys.items);
        const b_levels = uniqueInPlace(b_keys.items);

        for (changed) |n| {
            if (ctx.migratesEarly(n)) {
                rank[n] = levelOf(a_keys.items[0..a_levels], distOf(new_dist, n), true);
            } else {
                rank[n] = @as(Rank, @intCast(a_levels)) + levelOf(b_keys.items[0..b_levels], distOf(old_dist, n), false);
            }
        }
        return .{
            .gpa = gpa,
            .old_dist = old_dist,
            .new_dist = new_dist,
            .rank = rank,
            .rounds = @intCast(a_levels + b_levels),
        };
    }
};

/// Collapse equal neighbours of a sorted slice; returns the new length.
fn uniqueInPlace(s: []Distance) usize {
    if (s.len == 0) return 0;
    var w: usize = 1;
    for (s[1..]) |v| {
        if (v != s[w - 1]) {
            s[w] = v;
            w += 1;
        }
    }
    return w;
}

/// Index of `key` in the sorted unique `levels` (ascending when `asc`, else
/// descending). `key` is always present.
fn levelOf(levels: []const Distance, key: Distance, asc: bool) Rank {
    var lo: usize = 0;
    var hi: usize = levels.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const before = if (asc) levels[mid] < key else levels[mid] > key;
        if (before) lo = mid + 1 else hi = mid;
    }
    std.debug.assert(lo < levels.len and levels[lo] == key);
    return @intCast(lo);
}

// ── ECMP ─────────────────────────────────────────────────────────────────

/// A node's complete forwarding toward one destination as an ECMP set: every
/// neighbour that lies on some shortest path. Owns its data.
pub const Ecmp = struct {
    gpa: Allocator,
    root: NodeId,
    /// Copy of the tree's distances (`unreachable_dist` for unreached nodes).
    dist: []Distance,
    /// `hops[n]`: the next hops of `n` toward `root`, ascending by id; empty
    /// for the root and for unreached nodes.
    hops: [][]NodeId,

    pub fn deinit(self: *Ecmp) void {
        for (self.hops) |h| self.gpa.free(h);
        self.gpa.free(self.hops);
        self.gpa.free(self.dist);
        self.* = undefined;
    }

    /// The ECMP sets of `tree` (built by `spf.shortestPathTree(graph, root)`):
    /// `u` is a next hop of `v` when the arc `u -> v` exists and
    /// `dist[u] + weight == dist[v]`, the same relation the tree's own
    /// predecessor is chosen from, so `tree.pred[v]` is always a member.
    pub fn fromTree(gpa: Allocator, graph: *const spf.Graph, tree: *const Tree) Allocator.Error!Ecmp {
        const n_nodes = tree.dist.len;
        const dist = try gpa.dupe(Distance, tree.dist);
        errdefer gpa.free(dist);
        const lists = try gpa.alloc(std.ArrayList(NodeId), n_nodes);
        for (lists) |*l| l.* = .empty;
        defer {
            for (lists) |*l| l.deinit(gpa);
            gpa.free(lists);
        }
        // Visit `u` ascending, so every set comes out ascending by id.
        var u: NodeId = 0;
        while (u < n_nodes) : (u += 1) {
            if (tree.dist[u] == spf.unreachable_dist) continue;
            for (graph.neighbors(u)) |e| {
                if (e.to >= n_nodes) continue;
                if (tree.dist[u] + e.weight == tree.dist[e.to]) try lists[e.to].append(gpa, u);
            }
        }
        const hops = try gpa.alloc([]NodeId, n_nodes);
        var made: usize = 0;
        errdefer {
            for (hops[0..made]) |h| gpa.free(h);
            gpa.free(hops);
        }
        while (made < n_nodes) : (made += 1) hops[made] = try gpa.dupe(NodeId, lists[made].items);
        return .{ .gpa = gpa, .root = tree.root, .dist = dist, .hops = hops };
    }
};

fn sameSet(a: []const NodeId, b: []const NodeId) bool {
    return std.mem.eql(NodeId, a, b);
}

/// Every node whose next-hop SET differs, ascending by id.
pub fn changedNodesEcmp(gpa: Allocator, old_fwd: *const Ecmp, new_fwd: *const Ecmp) Allocator.Error![]NodeId {
    var list: std.ArrayList(NodeId) = .empty;
    errdefer list.deinit(gpa);
    // As `changedNodes`: a node one side does not cover has no next hops there.
    for (0..@max(old_fwd.hops.len, new_fwd.hops.len)) |i| {
        const o: []const NodeId = if (i < old_fwd.hops.len) old_fwd.hops[i] else &.{};
        const n: []const NodeId = if (i < new_fwd.hops.len) new_fwd.hops[i] else &.{};
        if (!sameSet(o, n)) try list.append(gpa, @intCast(i));
    }
    return list.toOwnedSlice(gpa);
}

/// `fib.computeUpdateOrder` for ECMP sets: a permutation of the nodes whose
/// set changed, such that no prefix of it leaves a forwarding cycle in the
/// union of the old sets (nodes not yet switched) and the new sets (switched).
/// The cycle argument of `fib.computeUpdateOrder` needs only that each edge
/// strictly decreases the distance of its own tree, which every ECMP member
/// does, so the classes and sort keys are unchanged.
pub fn computeUpdateOrderEcmp(gpa: Allocator, old_fwd: *const Ecmp, new_fwd: *const Ecmp) Allocator.Error![]NodeId {
    const order = try changedNodesEcmp(gpa, old_fwd, new_fwd);
    std.mem.sort(NodeId, order, fib.UpdateOrderCtx{ .old_dist = old_fwd.dist, .new_dist = new_fwd.dist }, fib.UpdateOrderCtx.lessThan);
    return order;
}

// ── multi-destination batching ───────────────────────────────────────────

/// One destination's transition: its trees before and after, both rooted at
/// the destination (`old_tree.root == new_tree.root`).
pub const TreePair = struct {
    old_tree: *const Tree,
    new_tree: *const Tree,
};

/// One FIB entry update of a batch: node `node` reprograms its entry for
/// destination `dest` in round `rank`.
pub const DestUpdate = struct {
    dest: NodeId,
    node: NodeId,
    rank: Rank,
};

pub const BatchError = Allocator.Error || error{
    /// A pair whose old and new tree have different roots.
    RootMismatch,
};

fn updateLessThan(_: void, a: DestUpdate, b: DestUpdate) bool {
    if (a.rank != b.rank) return a.rank < b.rank;
    if (a.dest != b.dest) return a.dest < b.dest;
    return a.node < b.node;
}

/// Merge the per-destination schedules of `pairs` into one timeline sorted by
/// (rank, destination, node). Caller owns the slice. The subsequence of one
/// destination is exactly `fib.computeUpdateOrder` of its pair, so each
/// destination is loop-free at every prefix of the batch; the batch needs
/// `max` rounds over the destinations, not their sum.
pub fn computeBatch(gpa: Allocator, pairs: []const TreePair) BatchError![]DestUpdate {
    var out: std.ArrayList(DestUpdate) = .empty;
    errdefer out.deinit(gpa);
    for (pairs) |p| {
        if (p.old_tree.root != p.new_tree.root) return error.RootMismatch;
        var table = try RankTable.init(gpa, p.old_tree, p.new_tree);
        defer table.deinit();
        for (table.rank, 0..) |r, n| {
            if (r == RankTable.no_rank) continue;
            try out.append(gpa, .{ .dest = p.old_tree.root, .node = @intCast(n), .rank = r });
        }
    }
    std.mem.sort(DestUpdate, out.items, {}, updateLessThan);
    return out.toOwnedSlice(gpa);
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

fn synthTree(gpa: Allocator, dist: []const Distance, pred: []const ?NodeId) !Tree {
    return .{ .gpa = gpa, .root = 0, .dist = try gpa.dupe(Distance, dist), .pred = try gpa.dupe(?NodeId, pred) };
}

test "RankTable: ranks are dense levels, class A before class B, equal keys share a round" {
    const gpa = testing.allocator;
    // The mixed table of fib.zig: 1:10->5 and 6:10->5 (A, tied), 2:20->12 (A),
    // 3 and 7: 30->45 (B, tied), 4: 40->42 (B), 5: 3->3 (B, equal distance).
    var old_tree = try synthTree(gpa, &.{ 0, 10, 20, 30, 40, 3, 10, 30 }, &.{ null, 0, 0, 0, 0, 0, 0, 0 });
    defer old_tree.deinit();
    var new_tree = try synthTree(gpa, &.{ 0, 5, 12, 45, 42, 3, 5, 45 }, &.{ null, 9, 9, 9, 9, 9, 9, 9 });
    defer new_tree.deinit();
    var t = try RankTable.init(gpa, &old_tree, &new_tree);
    defer t.deinit();
    // A levels: new_dist 5 -> 0, 12 -> 1. B levels (old_dist descending):
    // 40 -> 2, 30 -> 3, 3 -> 4.
    try testing.expectEqual(@as(?Rank, null), t.rankOf(0));
    try testing.expectEqual(@as(?Rank, 0), t.rankOf(1));
    try testing.expectEqual(@as(?Rank, 0), t.rankOf(6));
    try testing.expectEqual(@as(?Rank, 1), t.rankOf(2));
    try testing.expectEqual(@as(?Rank, 2), t.rankOf(4));
    try testing.expectEqual(@as(?Rank, 3), t.rankOf(3));
    try testing.expectEqual(@as(?Rank, 3), t.rankOf(7));
    try testing.expectEqual(@as(?Rank, 4), t.rankOf(5));
    try testing.expectEqual(@as(Rank, 5), t.rounds);
    try testing.expectEqual(@as(?u64, 3 * 250), t.delayOf(7, 250));
    try testing.expectEqual(@as(?u64, null), t.delayOf(0, 250));

    // Sorting by (rank, id) reproduces computeUpdateOrder: the local rank is
    // the same schedule, with the ties made explicit.
    const order = try fib.computeUpdateOrder(gpa, &old_tree, &new_tree);
    defer gpa.free(order);
    var prev: Rank = 0;
    for (order) |n| {
        const r = t.rankOf(n).?;
        try testing.expect(r >= prev);
        prev = r;
    }
}

/// Reference checker: does the forwarding graph "switched nodes use the new
/// set, the rest the old set" contain a cycle?
fn hasCycle(gpa: Allocator, old_fwd: []const []const NodeId, new_fwd: []const []const NodeId, switched: []const bool) !bool {
    const n = old_fwd.len;
    const color = try gpa.alloc(u8, n);
    defer gpa.free(color);
    @memset(color, 0);
    const Frame = struct { node: NodeId, next: usize };
    var stack: std.ArrayList(Frame) = .empty;
    defer stack.deinit(gpa);
    var s: NodeId = 0;
    while (s < n) : (s += 1) {
        if (color[s] != 0) continue;
        try stack.append(gpa, .{ .node = s, .next = 0 });
        color[s] = 1;
        while (stack.items.len > 0) {
            const top = &stack.items[stack.items.len - 1];
            const hops = if (switched[top.node]) new_fwd[top.node] else old_fwd[top.node];
            if (top.next == hops.len) {
                color[top.node] = 2;
                _ = stack.pop();
                continue;
            }
            const to = hops[top.next];
            top.next += 1;
            if (color[to] == 1) return true;
            if (color[to] == 0) {
                color[to] = 1;
                try stack.append(gpa, .{ .node = to, .next = 0 });
            }
        }
    }
    return false;
}

fn randomGraph(gpa: Allocator, rnd: std.Random, nodes: u32, max_w: u32, density: u32) !spf.Graph {
    var g = spf.Graph.init(gpa);
    errdefer g.deinit();
    try g.ensureNode(nodes - 1);
    var a: u32 = 0;
    while (a < nodes) : (a += 1) {
        var b = a + 1;
        while (b < nodes) : (b += 1) {
            if (rnd.intRangeLessThan(u32, 0, 100) < density) {
                try g.addEdge(a, b, rnd.intRangeAtMost(u32, 1, max_w));
            }
        }
    }
    return g;
}

/// Brute-force: every prefix of `order` is cycle-free, and so is every
/// prefix of every rank-respecting reshuffle (here: reversed within a rank).
fn checkOrder(
    gpa: Allocator,
    old_fwd: []const []const NodeId,
    new_fwd: []const []const NodeId,
    order: []const NodeId,
) !void {
    const switched = try gpa.alloc(bool, old_fwd.len);
    defer gpa.free(switched);
    @memset(switched, false);
    try testing.expect(!try hasCycle(gpa, old_fwd, new_fwd, switched));
    for (order) |n| {
        switched[n] = true;
        try testing.expect(!try hasCycle(gpa, old_fwd, new_fwd, switched));
    }
}

fn singleHops(gpa: Allocator, tree: *const Tree) ![][]const NodeId {
    const out = try gpa.alloc([]const NodeId, tree.pred.len);
    for (tree.pred, 0..) |p, i| {
        if (p) |x| {
            const one = try gpa.alloc(NodeId, 1);
            one[0] = x;
            out[i] = one;
        } else out[i] = &.{};
    }
    return out;
}

fn freeHops(gpa: Allocator, h: [][]const NodeId) void {
    for (h) |s| if (s.len != 0) gpa.free(s);
    gpa.free(h);
}

test "ranks and ECMP orders are loop-free at every prefix, brute-force over random graph pairs" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x6976_0000_0001);
    const rnd = prng.random();
    var case: u32 = 0;
    while (case < 400) : (case += 1) {
        const nodes = rnd.intRangeAtMost(u32, 3, 12);
        // Small weights make ties (ECMP) common.
        const max_w = rnd.intRangeAtMost(u32, 1, 3);
        var g_old = try randomGraph(gpa, rnd, nodes, max_w, 45);
        defer g_old.deinit();
        // The new topology: rebuilt from a fresh draw sharing the node set, so
        // distances move up and down at once (mixed classes).
        var g_new = try randomGraph(gpa, rnd, nodes, max_w, 45);
        defer g_new.deinit();
        var t_old = try spf.shortestPathTree(gpa, &g_old, 0);
        defer t_old.deinit();
        var t_new = try spf.shortestPathTree(gpa, &g_new, 0);
        defer t_new.deinit();

        // single next hop
        const order = try fib.computeUpdateOrder(gpa, &t_old, &t_new);
        defer gpa.free(order);
        const so = try singleHops(gpa, &t_old);
        defer freeHops(gpa, so);
        const sn = try singleHops(gpa, &t_new);
        defer freeHops(gpa, sn);
        try checkOrder(gpa, so, sn, order);

        // ECMP sets
        var e_old = try Ecmp.fromTree(gpa, &g_old, &t_old);
        defer e_old.deinit();
        var e_new = try Ecmp.fromTree(gpa, &g_new, &t_new);
        defer e_new.deinit();
        for (t_old.pred, 0..) |p, i| {
            if (p) |x| try testing.expect(std.mem.indexOfScalar(NodeId, e_old.hops[i], x) != null);
        }
        const eorder = try computeUpdateOrderEcmp(gpa, &e_old, &e_new);
        defer gpa.free(eorder);
        try checkOrder(gpa, e_old.hops, e_new.hops, eorder);

        // Per-node ranks: any shuffle inside a rank is safe too, so check the
        // order reversed within each rank (ties go descending by id).
        var tab = try RankTable.initEcmp(gpa, &e_old, &e_new);
        defer tab.deinit();
        const rev = try gpa.dupe(NodeId, eorder);
        defer gpa.free(rev);
        const Ctx = struct {
            t: *const RankTable,
            fn lt(c: @This(), a: NodeId, b: NodeId) bool {
                const ra = c.t.rankOf(a).?;
                const rb = c.t.rankOf(b).?;
                if (ra != rb) return ra < rb;
                return a > b;
            }
        };
        std.mem.sort(NodeId, rev, Ctx{ .t = &tab }, Ctx.lt);
        try checkOrder(gpa, e_old.hops, e_new.hops, rev);
    }
}

test "computeBatch: per-destination subsequences are their own orders, rounds are the maximum" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x6976_0000_0002);
    const rnd = prng.random();
    var case: u32 = 0;
    while (case < 60) : (case += 1) {
        const nodes = rnd.intRangeAtMost(u32, 4, 10);
        var g_old = try randomGraph(gpa, rnd, nodes, 3, 50);
        defer g_old.deinit();
        var g_new = try randomGraph(gpa, rnd, nodes, 3, 50);
        defer g_new.deinit();
        var olds: [3]Tree = undefined;
        var news: [3]Tree = undefined;
        var pairs: [3]TreePair = undefined;
        var made: usize = 0;
        defer for (0..made) |i| {
            olds[i].deinit();
            news[i].deinit();
        };
        while (made < 3) : (made += 1) {
            olds[made] = try spf.shortestPathTree(gpa, &g_old, @intCast(made));
            news[made] = try spf.shortestPathTree(gpa, &g_new, @intCast(made));
            pairs[made] = .{ .old_tree = &olds[made], .new_tree = &news[made] };
        }
        const batch = try computeBatch(gpa, &pairs);
        defer gpa.free(batch);

        var max_rounds: Rank = 0;
        for (pairs) |p| {
            var tab = try RankTable.init(gpa, p.old_tree, p.new_tree);
            defer tab.deinit();
            max_rounds = @max(max_rounds, tab.rounds);
            const want = try fib.computeUpdateOrder(gpa, p.old_tree, p.new_tree);
            defer gpa.free(want);
            var i: usize = 0;
            for (batch) |u| {
                if (u.dest != p.old_tree.root) continue;
                try testing.expect(i < want.len and want[i] == u.node);
                i += 1;
            }
            try testing.expectEqual(want.len, i);
        }
        var last_rank: Rank = 0;
        var top: Rank = 0;
        for (batch) |u| {
            try testing.expect(u.rank >= last_rank);
            last_rank = u.rank;
            top = @max(top, u.rank + 1);
        }
        try testing.expect(top <= max_rounds);
    }
}

test "computeBatch: a pair with different roots is refused" {
    const gpa = testing.allocator;
    var a = try synthTree(gpa, &.{ 0, 1 }, &.{ null, 0 });
    defer a.deinit();
    var b = try synthTree(gpa, &.{ 0, 1 }, &.{ null, 0 });
    defer b.deinit();
    b.root = 1;
    try testing.expectError(error.RootMismatch, computeBatch(gpa, &.{.{ .old_tree = &a, .new_tree = &b }}));
}

test "Ecmp.fromTree: both equal-cost next hops of a diamond are in the set" {
    const gpa = testing.allocator;
    var g = spf.Graph.init(gpa);
    defer g.deinit();
    try g.addEdge(0, 1, 1);
    try g.addEdge(0, 2, 1);
    try g.addEdge(1, 3, 1);
    try g.addEdge(2, 3, 1);
    var t = try spf.shortestPathTree(gpa, &g, 0);
    defer t.deinit();
    var e = try Ecmp.fromTree(gpa, &g, &t);
    defer e.deinit();
    try testing.expectEqualSlices(NodeId, &.{ 1, 2 }, e.hops[3]);
    try testing.expectEqualSlices(NodeId, &.{0}, e.hops[1]);
    try testing.expectEqual(@as(usize, 0), e.hops[0].len);
}

test "RankTable: a table with only class A (or only class B) ranks from 0" {
    const gpa = testing.allocator;
    // Nodes 1 and 2 both move their next hop. Only A: 1: 5 -> 2, 2: 9 -> 3
    // (ascending new distance: node 1 is rank 0, node 2 rank 1).
    var a_old = try synthTree(gpa, &.{ 0, 5, 9 }, &.{ null, 0, 1 });
    defer a_old.deinit();
    var a_new = try synthTree(gpa, &.{ 0, 2, 3 }, &.{ null, 2, 0 });
    defer a_new.deinit();
    var ta = try RankTable.init(gpa, &a_old, &a_new);
    defer ta.deinit();
    try testing.expectEqual(@as(?Rank, 0), ta.rankOf(1));
    try testing.expectEqual(@as(?Rank, 1), ta.rankOf(2));
    try testing.expectEqual(@as(Rank, 2), ta.rounds);

    // Only B: 1: 2 -> 5, 2: 3 -> 9 (descending old distance: node 2 is rank 0).
    var b_old = try synthTree(gpa, &.{ 0, 2, 3 }, &.{ null, 0, 1 });
    defer b_old.deinit();
    var b_new = try synthTree(gpa, &.{ 0, 5, 9 }, &.{ null, 2, 0 });
    defer b_new.deinit();
    var tb = try RankTable.init(gpa, &b_old, &b_new);
    defer tb.deinit();
    try testing.expectEqual(@as(?Rank, 1), tb.rankOf(1));
    try testing.expectEqual(@as(?Rank, 0), tb.rankOf(2));
    try testing.expectEqual(@as(Rank, 2), tb.rounds);
    try testing.expectEqual(@as(?u64, 0), tb.delayOf(2, 100));
    try testing.expectEqual(@as(?u64, 100), tb.delayOf(1, 100));
}

test "uniqueInPlace and levelOf: dense levels of a sorted key list" {
    var empty: [0]Distance = .{};
    try testing.expectEqual(@as(usize, 0), uniqueInPlace(&empty));
    var one = [_]Distance{7};
    try testing.expectEqual(@as(usize, 1), uniqueInPlace(&one));
    var two_eq = [_]Distance{ 4, 4 };
    try testing.expectEqual(@as(usize, 1), uniqueInPlace(&two_eq));
    var runs = [_]Distance{ 1, 1, 2, 2, 2, 3 };
    try testing.expectEqual(@as(usize, 3), uniqueInPlace(&runs));
    try testing.expectEqualSlices(Distance, &.{ 1, 2, 3 }, runs[0..3]);

    const asc = [_]Distance{ 2, 5, 9, 11 };
    try testing.expectEqual(@as(Rank, 0), levelOf(&asc, 2, true));
    try testing.expectEqual(@as(Rank, 1), levelOf(&asc, 5, true));
    try testing.expectEqual(@as(Rank, 2), levelOf(&asc, 9, true));
    try testing.expectEqual(@as(Rank, 3), levelOf(&asc, 11, true));
    const desc = [_]Distance{ 11, 9, 5, 2 };
    try testing.expectEqual(@as(Rank, 0), levelOf(&desc, 11, false));
    try testing.expectEqual(@as(Rank, 1), levelOf(&desc, 9, false));
    try testing.expectEqual(@as(Rank, 2), levelOf(&desc, 5, false));
    try testing.expectEqual(@as(Rank, 3), levelOf(&desc, 2, false));
    const single = [_]Distance{4};
    try testing.expectEqual(@as(Rank, 0), levelOf(&single, 4, true));
    try testing.expectEqual(@as(Rank, 0), levelOf(&single, 4, false));
}

test "Ecmp, changedNodesEcmp, initEcmp, computeUpdateOrderEcmp on the ring with 0-1 severed" {
    const gpa = testing.allocator;
    // Ring 0-1-2-3-0, weights 1, 1, 1 and 10. All up: 1:1, 2:2, 3:3 (node 3 reaches
    // 0 directly at 10, not a shortest path). Without 0-1: 3:10, 2:11, 1:12.
    var g_old = spf.Graph.init(gpa);
    defer g_old.deinit();
    try g_old.addEdge(0, 1, 1);
    try g_old.addEdge(1, 2, 1);
    try g_old.addEdge(2, 3, 1);
    try g_old.addEdge(3, 0, 10);
    var g_new = spf.Graph.init(gpa);
    defer g_new.deinit();
    try g_new.addEdge(1, 2, 1);
    try g_new.addEdge(2, 3, 1);
    try g_new.addEdge(3, 0, 10);
    var t_old = try spf.shortestPathTree(gpa, &g_old, 0);
    defer t_old.deinit();
    var t_new = try spf.shortestPathTree(gpa, &g_new, 0);
    defer t_new.deinit();
    var e_old = try Ecmp.fromTree(gpa, &g_old, &t_old);
    defer e_old.deinit();
    var e_new = try Ecmp.fromTree(gpa, &g_new, &t_new);
    defer e_new.deinit();

    try testing.expectEqual(@as(NodeId, 0), e_old.root);
    try testing.expectEqualSlices(Distance, &.{ 0, 1, 2, 3 }, e_old.dist);
    try testing.expectEqualSlices(Distance, &.{ 0, 12, 11, 10 }, e_new.dist);
    try testing.expectEqual(@as(usize, 0), e_old.hops[0].len);
    try testing.expectEqualSlices(NodeId, &.{0}, e_old.hops[1]);
    try testing.expectEqualSlices(NodeId, &.{1}, e_old.hops[2]);
    try testing.expectEqualSlices(NodeId, &.{2}, e_old.hops[3]);
    try testing.expectEqualSlices(NodeId, &.{2}, e_new.hops[1]);
    try testing.expectEqualSlices(NodeId, &.{3}, e_new.hops[2]);
    try testing.expectEqualSlices(NodeId, &.{0}, e_new.hops[3]);

    const changed = try changedNodesEcmp(gpa, &e_old, &e_new);
    defer gpa.free(changed);
    try testing.expectEqualSlices(NodeId, &.{ 1, 2, 3 }, changed);

    // All three distances increase: class B, descending old distance 3, 2, 1.
    const order = try computeUpdateOrderEcmp(gpa, &e_old, &e_new);
    defer gpa.free(order);
    try testing.expectEqualSlices(NodeId, &.{ 3, 2, 1 }, order);

    var tab = try RankTable.initEcmp(gpa, &e_old, &e_new);
    defer tab.deinit();
    try testing.expectEqual(@as(?Rank, null), tab.rankOf(0));
    try testing.expectEqual(@as(?Rank, 2), tab.rankOf(1));
    try testing.expectEqual(@as(?Rank, 1), tab.rankOf(2));
    try testing.expectEqual(@as(?Rank, 0), tab.rankOf(3));
    try testing.expectEqual(@as(Rank, 3), tab.rounds);
}

test "changedNodesEcmp: same-size sets with other members, and a set that grows from empty, are changes" {
    const gpa = testing.allocator;
    // Diamond 0-1, 0-2, 1-3, 2-3 (weight 1) plus an isolated node 4: node 3 has the
    // hops {1, 2}. New: 1-3 is gone and 4 joins (0-4, 4-3): node 3 has {2, 4} (same
    // size, other member), node 4 goes from no hop to {0}. Nodes 1 and 2 keep {0}.
    var g_old = spf.Graph.init(gpa);
    defer g_old.deinit();
    try g_old.addEdge(0, 1, 1);
    try g_old.addEdge(0, 2, 1);
    try g_old.addEdge(1, 3, 1);
    try g_old.addEdge(2, 3, 1);
    try g_old.ensureNode(4);
    var g_new = spf.Graph.init(gpa);
    defer g_new.deinit();
    try g_new.addEdge(0, 1, 1);
    try g_new.addEdge(0, 2, 1);
    try g_new.addEdge(2, 3, 1);
    try g_new.addEdge(0, 4, 1);
    try g_new.addEdge(4, 3, 1);
    var t_old = try spf.shortestPathTree(gpa, &g_old, 0);
    defer t_old.deinit();
    var t_new = try spf.shortestPathTree(gpa, &g_new, 0);
    defer t_new.deinit();
    var e_old = try Ecmp.fromTree(gpa, &g_old, &t_old);
    defer e_old.deinit();
    var e_new = try Ecmp.fromTree(gpa, &g_new, &t_new);
    defer e_new.deinit();
    try testing.expectEqualSlices(NodeId, &.{ 1, 2 }, e_old.hops[3]);
    try testing.expectEqualSlices(NodeId, &.{ 2, 4 }, e_new.hops[3]);
    try testing.expectEqual(@as(usize, 0), e_old.hops[4].len);
    try testing.expectEqualSlices(NodeId, &.{0}, e_new.hops[4]);

    const changed = try changedNodesEcmp(gpa, &e_old, &e_new);
    defer gpa.free(changed);
    try testing.expectEqualSlices(NodeId, &.{ 3, 4 }, changed);
    // Node 4 became reachable (class A, first); node 3 keeps distance 2 (class B).
    const order = try computeUpdateOrderEcmp(gpa, &e_old, &e_new);
    defer gpa.free(order);
    try testing.expectEqualSlices(NodeId, &.{ 4, 3 }, order);
}

test "Ecmp.fromTree: arcs between unreachable nodes give no next hops" {
    const gpa = testing.allocator;
    var g = spf.Graph.init(gpa);
    defer g.deinit();
    try g.addEdge(0, 1, 1);
    try g.addEdge(2, 3, 1);
    var t = try spf.shortestPathTree(gpa, &g, 1); // root 1: the set remembers its root
    defer t.deinit();
    var e = try Ecmp.fromTree(gpa, &g, &t);
    defer e.deinit();
    try testing.expectEqual(@as(NodeId, 1), e.root);
    try testing.expectEqualSlices(NodeId, &.{1}, e.hops[0]);
    try testing.expectEqual(@as(usize, 0), e.hops[1].len);
    try testing.expectEqual(@as(usize, 0), e.hops[2].len);
    try testing.expectEqual(@as(usize, 0), e.hops[3].len);
    try testing.expectEqual(spf.unreachable_dist, e.dist[2]);
}

test "computeBatch: hand-built two-destination timeline sorted by (rank, destination, node)" {
    const gpa = testing.allocator;
    // Destination 0: the mixed table of the RankTable test (ranks 1:0 6:0 2:1 4:2 3:3 7:3 5:4).
    var old0 = try synthTree(gpa, &.{ 0, 10, 20, 30, 40, 3, 10, 30 }, &.{ null, 0, 0, 0, 0, 0, 0, 0 });
    defer old0.deinit();
    var new0 = try synthTree(gpa, &.{ 0, 5, 12, 45, 42, 3, 5, 45 }, &.{ null, 9, 9, 9, 9, 9, 9, 9 });
    defer new0.deinit();
    // Destination 1: node 0 9 -> 2 (class A, rank 0), node 2 4 -> 6 (class B, rank 1).
    var old1 = try synthTree(gpa, &.{ 9, 0, 4 }, &.{ 1, null, 1 });
    defer old1.deinit();
    var new1 = try synthTree(gpa, &.{ 2, 0, 6 }, &.{ 2, null, 0 });
    defer new1.deinit();
    old1.root = 1;
    new1.root = 1;

    const batch = try computeBatch(gpa, &.{
        .{ .old_tree = &old0, .new_tree = &new0 },
        .{ .old_tree = &old1, .new_tree = &new1 },
    });
    defer gpa.free(batch);
    const want = [_]DestUpdate{
        .{ .dest = 0, .node = 1, .rank = 0 },
        .{ .dest = 0, .node = 6, .rank = 0 },
        .{ .dest = 1, .node = 0, .rank = 0 },
        .{ .dest = 0, .node = 2, .rank = 1 },
        .{ .dest = 1, .node = 2, .rank = 1 },
        .{ .dest = 0, .node = 4, .rank = 2 },
        .{ .dest = 0, .node = 3, .rank = 3 },
        .{ .dest = 0, .node = 7, .rank = 3 },
        .{ .dest = 0, .node = 5, .rank = 4 },
    };
    try testing.expectEqual(want.len, batch.len);
    for (want, batch) |w, g| {
        try testing.expectEqual(w.dest, g.dest);
        try testing.expectEqual(w.node, g.node);
        try testing.expectEqual(w.rank, g.rank);
    }
}

fn rankTableOom(a: Allocator, o: *const Tree, n: *const Tree) !void {
    var t = try RankTable.init(a, o, n);
    t.deinit();
}

fn ecmpOom(a: Allocator, g: *const spf.Graph, t: *const Tree) !void {
    var e = try Ecmp.fromTree(a, g, t);
    e.deinit();
}

fn ecmpPairOom(a: Allocator, o: *const Ecmp, n: *const Ecmp) !void {
    var t = try RankTable.initEcmp(a, o, n);
    t.deinit();
    const ord = try computeUpdateOrderEcmp(a, o, n);
    a.free(ord);
}

fn batchOom(a: Allocator, pairs: []const TreePair) !void {
    const b = try computeBatch(a, pairs);
    a.free(b);
}

test "RankTable, Ecmp and computeBatch: no leak when any single allocation fails" {
    const gpa = testing.allocator;
    var old_t = try synthTree(gpa, &.{ 0, 10, 20, 30, 40, 3, 10, 30 }, &.{ null, 0, 0, 0, 0, 0, 0, 0 });
    defer old_t.deinit();
    var new_t = try synthTree(gpa, &.{ 0, 5, 12, 45, 42, 3, 5, 45 }, &.{ null, 9, 9, 9, 9, 9, 9, 9 });
    defer new_t.deinit();
    try testing.checkAllAllocationFailures(gpa, rankTableOom, .{ &old_t, &new_t });
    const pairs = [_]TreePair{.{ .old_tree = &old_t, .new_tree = &new_t }};
    try testing.checkAllAllocationFailures(gpa, batchOom, .{@as([]const TreePair, &pairs)});

    var g_old = spf.Graph.init(gpa);
    defer g_old.deinit();
    try g_old.addEdge(0, 1, 1);
    try g_old.addEdge(0, 2, 1);
    try g_old.addEdge(1, 3, 1);
    try g_old.addEdge(2, 3, 1);
    var g_new = spf.Graph.init(gpa);
    defer g_new.deinit();
    try g_new.addEdge(0, 1, 1);
    try g_new.addEdge(1, 3, 1);
    try g_new.addEdge(2, 3, 5);
    var t1 = try spf.shortestPathTree(gpa, &g_old, 0);
    defer t1.deinit();
    var t2 = try spf.shortestPathTree(gpa, &g_new, 0);
    defer t2.deinit();
    try testing.checkAllAllocationFailures(gpa, ecmpOom, .{ &g_old, &t1 });
    var e1 = try Ecmp.fromTree(gpa, &g_old, &t1);
    defer e1.deinit();
    var e2 = try Ecmp.fromTree(gpa, &g_new, &t2);
    defer e2.deinit();
    try testing.checkAllAllocationFailures(gpa, ecmpPairOom, .{ &e1, &e2 });
}

test "sweep: trees of different sizes, and ids outside a rank table" {
    const gpa = std.testing.allocator;
    var small = spf.Graph.init(gpa);
    defer small.deinit();
    try small.addEdge(0, 1, 1);
    var big = spf.Graph.init(gpa);
    defer big.deinit();
    try big.addEdge(0, 2, 1);
    try big.addEdge(2, 1, 1);
    try big.addEdge(1, 3, 1);
    var old = try spf.shortestPathTree(gpa, &small, 0);
    defer old.deinit();
    var new = try spf.shortestPathTree(gpa, &big, 0);
    defer new.deinit();

    // Both directions: the node set grows, and it shrinks.
    for ([_][2]*const Tree{ .{ &old, &new }, .{ &new, &old } }) |p| {
        const changed = try fib.changedNodes(gpa, p[0], p[1]);
        defer gpa.free(changed);
        try std.testing.expectEqualSlices(NodeId, &.{ 1, 2, 3 }, changed);
        const order = try fib.computeUpdateOrder(gpa, p[0], p[1]);
        defer gpa.free(order);
        try std.testing.expectEqual(@as(usize, 3), order.len);
        var table = try RankTable.init(gpa, p[0], p[1]);
        defer table.deinit();
        try std.testing.expectEqual(@as(usize, 4), table.rank.len);
        try std.testing.expect(table.rankOf(3) != null);
        try std.testing.expectEqual(@as(?Rank, null), table.rankOf(4));
        try std.testing.expectEqual(@as(?u64, null), table.delayOf(std.math.maxInt(NodeId), 5));

        var a = try Ecmp.fromTree(gpa, &big, p[0]);
        defer a.deinit();
        var b = try Ecmp.fromTree(gpa, &big, p[1]);
        defer b.deinit();
        const ecmp = try computeUpdateOrderEcmp(gpa, &a, &b);
        defer gpa.free(ecmp);
        const moved = try changedNodesEcmp(gpa, &a, &b);
        defer gpa.free(moved);
        try std.testing.expectEqualSlices(NodeId, &.{ 1, 2, 3 }, moved);
        var by_ecmp = try RankTable.initEcmp(gpa, &a, &b);
        defer by_ecmp.deinit();
        try std.testing.expectEqual(@as(usize, 4), by_ecmp.rank.len);
    }
    // Growing: node 1 is farther (class B), 2 and 3 appear (class B: they were
    // unreachable). Unreachable first, then by old distance.
    const grown = try fib.computeUpdateOrder(gpa, &old, &new);
    defer gpa.free(grown);
    try std.testing.expectEqualSlices(NodeId, &.{ 2, 3, 1 }, grown);
    var table = try RankTable.init(gpa, &old, &new);
    defer table.deinit();
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), table.delayOf(1, std.math.maxInt(u64)));
}
