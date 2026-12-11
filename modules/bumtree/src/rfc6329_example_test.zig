// SPDX-License-Identifier: MIT
//! RFC 6329 §5 (SPBM) and §6 (SPBV) worked examples driven through the real
//! `bumtree` API over `spf-ect`. External oracle: the RFC's own FDB figures.
//!
//! Figure 2 / Figure 5 (RFC 6329 pp.12, 14): seven nodes :1..:7, all links the
//! same cost, default ECT-ALGORITHM 00-80-C2-01 (lowest BridgeID on ties),
//! B-VID / base VID 100. The interface index drawn at each end of every link is
//! transcribed in `links`. Node :n is `spf-ect` NodeId n-1, so NodeId order is
//! BridgeID order (all Bridge Priorities equal, RFC p.18).
//!
//! Reproduced (asserted row for row): Figure 3 M row (node :1), Figure 4 M rows
//! (node :2, four rows), Figure 6 unicast rows (node :2, six rows), Figure 7
//! multicast rows (node :2, four rows) — IN/IF and OUT/IF set of each, and the
//! source-:1 SPT quoted on p.14.
//!
//! NOT reproduced: the DESTINATION ADDR / BVID / VID columns — the group DA is
//! `spbfib.groupDa` (asserted in `spbfib`'s own RFC test), and `bumtree` has no
//! notion of VIDs. Figure 3/4 U rows and Figure 6's wildcard DA are not
//! multicast-tree state (`spbfib` covers the U rows).

const std = @import("std");
const testing = std.testing;
const spf = @import("spf-ect");
const bum = @import("root.zig");

const Link = struct { a: u8, a_if: u8, b: u8, b_if: u8 };
/// Figure 2 / Figure 5: node `a` port `a_if` <-> node `b` port `b_if`.
const links = [_]Link{
    .{ .a = 4, .a_if = 2, .b = 5, .b_if = 1 },
    .{ .a = 4, .a_if = 1, .b = 1, .b_if = 1 },
    .{ .a = 4, .a_if = 3, .b = 2, .b_if = 4 },
    .{ .a = 5, .a_if = 3, .b = 2, .b_if = 3 },
    .{ .a = 5, .a_if = 2, .b = 3, .b_if = 2 },
    .{ .a = 1, .a_if = 2, .b = 2, .b_if = 1 },
    .{ .a = 2, .a_if = 2, .b = 3, .b_if = 1 },
    .{ .a = 1, .a_if = 3, .b = 6, .b_if = 3 },
    .{ .a = 2, .a_if = 6, .b = 6, .b_if = 2 },
    .{ .a = 2, .a_if = 5, .b = 7, .b_if = 1 },
    .{ .a = 3, .a_if = 3, .b = 7, .b_if = 2 },
    .{ .a = 6, .a_if = 1, .b = 7, .b_if = 3 },
};

/// Interface index at node :`node` toward node :`neighbour` (1-based labels).
fn ifToward(node: u8, neighbour: u8) u8 {
    for (links) |l| {
        if (l.a == node and l.b == neighbour) return l.a_if;
        if (l.b == node and l.a == neighbour) return l.b_if;
    }
    unreachable;
}

fn buildGraph(gpa: std.mem.Allocator) !spf.Graph {
    var g = spf.Graph.init(gpa);
    errdefer g.deinit();
    for (links) |l| try g.addEdge(l.a - 1, l.b - 1, 1);
    return g;
}

/// One FDB row as the RFC prints it: IN/IF (0 = "if/00", head of the tree) and
/// the OUT/IF set (ascending).
const Row = struct {
    in_if: u8,
    out: []const u8,
};

/// Derive node :`node`'s row for the tree of source :`src` with `members`
/// (1-based labels) from bumtree's plan, translating neighbours to interfaces.
fn rowFor(gpa: std.mem.Allocator, g: *const spf.Graph, src: u8, members: []const u8, node: u8, out_buf: []u8) !Row {
    var m: [7]bum.NodeId = undefined;
    for (members, 0..) |x, i| m[i] = x - 1;
    var t = try bum.build(gpa, g, src - 1, m[0..members.len]);
    defer t.deinit();
    const in_if: u8 = if (t.rpfIngress(node - 1)) |p| ifToward(node, @intCast(p + 1)) else 0;
    var n: usize = 0;
    for (t.replicateTo(node - 1)) |c| {
        out_buf[n] = ifToward(node, @intCast(c + 1));
        n += 1;
    }
    std.mem.sort(u8, out_buf[0..n], {}, std.sort.asc(u8));
    return .{ .in_if = in_if, .out = out_buf[0..n] };
}

fn expectRow(g: *const spf.Graph, src: u8, members: []const u8, node: u8, in_if: u8, out: []const u8) !void {
    var buf: [8]u8 = undefined;
    const r = try rowFor(testing.allocator, g, src, members, node, &buf);
    try testing.expectEqual(in_if, r.in_if);
    try testing.expectEqualSlices(u8, out, r.out);
}

/// I-SID 1 members of Figure 2: the nodes with a UNI port (`i1`).
const spbm_members = [_]u8{ 1, 3, 5, 7 };
/// Figure 5: :1, :5, :3, :7 advertise the multicast MAC ..:f.
const spbv_members = spbm_members;
const all_nodes = [_]u8{ 1, 2, 3, 4, 5, 6, 7 };

test "RFC 6329 Figure 3: node :1 M row (1) — if/00 in, {if/2} out, head of its own tree" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    try expectRow(&g, 1, &spbm_members, 1, 0, &.{2});
}

test "RFC 6329 §5 text: node :1 is not transit for any other member's tree" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    // "Since node :1 is not transit for any multicast, it only has a single
    // entry" (p.13): in every other source's tree :1 is a leaf.
    for ([_]u8{ 3, 5, 7 }) |src| {
        var buf: [8]u8 = undefined;
        const r = try rowFor(testing.allocator, &g, src, &spbm_members, 1, &buf);
        try testing.expectEqual(@as(usize, 0), r.out.len);
    }
}

test "RFC 6329 Figure 4: node :2 M rows (4) — IN/IF and OUT/IF set per SPSourceID" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    // src :1 (7300-0100-0001): in if/01, out {if/2,if/3,if/5}
    try expectRow(&g, 1, &spbm_members, 2, 1, &.{ 2, 3, 5 });
    // src :3 (7300-0300-0001): in if/02, out {if/1}
    try expectRow(&g, 3, &spbm_members, 2, 2, &.{1});
    // src :5 (7300-0500-0001): in if/03, out {if/1,if/5}
    try expectRow(&g, 5, &spbm_members, 2, 3, &.{ 1, 5 });
    // src :7 (7300-0700-0001): in if/05, out {if/1,if/3}
    try expectRow(&g, 7, &spbm_members, 2, 5, &.{ 1, 3 });
}

test "RFC 6329 §6: node :1's SPT is {1->4, 1->6, 1->2->3, 1->2->5, 1->2->7}" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    var t = try bum.build(testing.allocator, &g, 0, &all_nodes_ids);
    defer t.deinit();
    // predecessor (parent) of each node in :1's tree, 1-based labels
    const parent = [_]struct { node: u8, pred: ?u8 }{
        .{ .node = 1, .pred = null },
        .{ .node = 2, .pred = 1 },
        .{ .node = 3, .pred = 2 },
        .{ .node = 4, .pred = 1 },
        .{ .node = 5, .pred = 2 },
        .{ .node = 6, .pred = 1 },
        .{ .node = 7, .pred = 2 },
    };
    for (parent) |p| {
        const want: ?bum.NodeId = if (p.pred) |x| x - 1 else null;
        try testing.expectEqual(want, t.rpfIngress(p.node - 1));
    }
}

const all_nodes_ids = [_]bum.NodeId{ 0, 1, 2, 3, 4, 5, 6 };

test "RFC 6329 Figure 6: node :2 SPBV unicast rows (6) — one SPT per SPVID" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    // Unicast SPBV: every node is a destination (all seven are members of its
    // own source-rooted tree). Rows keyed by the source's SPVID = 100 + node.
    // VID 0101: in if/01, {if/2,if/3,if/5}
    try expectRow(&g, 1, &all_nodes, 2, 1, &.{ 2, 3, 5 });
    // VID 0103: in if/02, {if/1,if/4,if/6}
    try expectRow(&g, 3, &all_nodes, 2, 2, &.{ 1, 4, 6 });
    // VID 0104: in if/04, {if/2,if/5}
    try expectRow(&g, 4, &all_nodes, 2, 4, &.{ 2, 5 });
    // VID 0105: in if/03, {if/1,if/5,if/6}
    try expectRow(&g, 5, &all_nodes, 2, 3, &.{ 1, 5, 6 });
    // VID 0106: in if/06, {if/2,if/3}
    try expectRow(&g, 6, &all_nodes, 2, 6, &.{ 2, 3 });
    // VID 0107: in if/05, {if/1,if/3,if/4}
    try expectRow(&g, 7, &all_nodes, 2, 5, &.{ 1, 3, 4 });
}

test "RFC 6329 Figure 7: node :2 SPBV multicast rows (4) for group ..:f" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    // VID 0101: in if/01, {if/2,if/3,if/5}
    try expectRow(&g, 1, &spbv_members, 2, 1, &.{ 2, 3, 5 });
    // VID 0103: in if/02, {if/1}
    try expectRow(&g, 3, &spbv_members, 2, 2, &.{1});
    // VID 0105: in if/03, {if/1,if/5}
    try expectRow(&g, 5, &spbv_members, 2, 3, &.{ 1, 5 });
    // VID 0107: in if/05, {if/1,if/3}
    try expectRow(&g, 7, &spbv_members, 2, 5, &.{ 1, 3 });
}

/// BridgeIDs of Figure 2: Bridge Priority 0, SYSID ending in the node label (B-MAC 4455-6677-000n).
fn figureBridgeIds() [7]u64 {
    var ids: [7]u64 = undefined;
    for (&ids, 0..) |*id, i| id.* = 0x4455_6677_0000 | (i + 1);
    return ids;
}

test "RFC 6329 Figure 4 again under spf-ect's ECT-ALGORITHM 00-80-C2-01: every M row of node :2 unchanged" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    const ids = figureBridgeIds();
    const ect = try spf.Ect.fromAlgorithm(0x0080C201, &ids);
    // (source, IN/IF at :2, OUT/IFs at :2) — Figure 4's four M rows.
    const rows = [_]struct { src: u8, in_if: u8, out: []const u8 }{
        .{ .src = 1, .in_if = 1, .out = &.{ 2, 3, 5 } },
        .{ .src = 3, .in_if = 2, .out = &.{1} },
        .{ .src = 5, .in_if = 3, .out = &.{ 1, 5 } },
        .{ .src = 7, .in_if = 5, .out = &.{ 1, 3 } },
    };
    for (rows) |r| {
        var m: [4]bum.NodeId = undefined;
        for (spbm_members, 0..) |x, i| m[i] = x - 1;
        var t = try bum.buildWith(testing.allocator, &g, r.src - 1, &m, .{ .ect = &ect });
        defer t.deinit();
        try testing.expectEqual(r.in_if, ifToward(2, @intCast(t.rpfIngress(1).? + 1)));
        var out: [8]u8 = undefined;
        var n: usize = 0;
        for (t.replicateTo(1)) |c| {
            out[n] = ifToward(2, @intCast(c + 1));
            n += 1;
        }
        std.mem.sort(u8, out[0..n], {}, std.sort.asc(u8));
        try testing.expectEqualSlices(u8, r.out, out[0..n]);
    }
}

test "ECT-ALGORITHM 00-80-C2-02 (mask 0xFF) spreads node :1's I-SID 1 tree over all three of its links" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    const ids = figureBridgeIds();
    const ect = try spf.Ect.fromAlgorithm(0x0080C202, &ids);
    var m: [4]bum.NodeId = undefined;
    for (spbm_members, 0..) |x, i| m[i] = x - 1;
    var t = try bum.buildWith(testing.allocator, &g, 0, &m, .{ .ect = &ect });
    defer t.deinit();
    // :3 only via :2; :5 now via :4 (the higher BridgeID), :7 via :6.
    var out: [8]u8 = undefined;
    var n: usize = 0;
    for (t.replicateTo(0)) |c| {
        out[n] = ifToward(1, @intCast(c + 1));
        n += 1;
    }
    std.mem.sort(u8, out[0..n], {}, std.sort.asc(u8));
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, out[0..n]);
    // A BridgeID table shorter than the graph is refused, also by buildAllWith.
    const short = try spf.Ect.fromAlgorithm(0x0080C201, ids[0..3]);
    try testing.expectError(error.MissingBridgeId, bum.buildWith(testing.allocator, &g, 0, &m, .{ .ect = &short }));
    const sets = [_][]const bum.NodeId{&m};
    try testing.expectError(error.MissingBridgeId, bum.buildAllWith(testing.allocator, &g, &sets, .{ .ect = &short }));
}

test "buildAllWith: every (source, I-SID) tree is the ECT tree of that source; an exactly sized table is accepted" {
    var g = try buildGraph(testing.allocator);
    defer g.deinit();
    const ids = figureBridgeIds(); // exactly one BridgeID per node: no slack
    const ect = try spf.Ect.fromAlgorithm(0x0080C202, &ids);
    var m: [4]bum.NodeId = undefined;
    for (spbm_members, 0..) |x, i| m[i] = x - 1;
    const sets = [_][]const bum.NodeId{ &m, &.{} };
    var all = try bum.buildAllWith(testing.allocator, &g, &sets, .{ .ect = &ect });
    defer all.deinit();
    try testing.expectEqual(@as(usize, 7 * 2), all.trees.len);
    // The same fixed expectation as above (RFC 6329 §12, mask 0xFF): node :1 forwards over all three links.
    var out: [8]u8 = undefined;
    var n: usize = 0;
    for (all.get(0, 0).?.replicateTo(0)) |c| {
        out[n] = ifToward(1, @intCast(c + 1));
        n += 1;
    }
    std.mem.sort(u8, out[0..n], {}, std.sort.asc(u8));
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, out[0..n]);
    // The precondition holds for the whole call, also when there is no tree to build (no I-SIDs): one entry
    // short is an error, not an empty result.
    const one_short = try spf.Ect.fromAlgorithm(0x0080C202, ids[0..6]);
    try testing.expectError(error.MissingBridgeId, bum.buildAllWith(testing.allocator, &g, &.{}, .{ .ect = &one_short }));
    var empty = try bum.buildAllWith(testing.allocator, &g, &.{}, .{ .ect = &ect });
    empty.deinit();
    // Every source agrees with the single-tree entry point under the same options.
    var source: bum.NodeId = 0;
    while (source < 7) : (source += 1) {
        for (sets, 0..) |members, isid| {
            var one = try bum.buildWith(testing.allocator, &g, source, members, .{ .ect = &ect });
            defer one.deinit();
            const t = all.get(source, isid).?;
            var node: bum.NodeId = 0;
            while (node < 7) : (node += 1) {
                try testing.expectEqualSlices(bum.NodeId, one.replicateTo(node), t.replicateTo(node));
                try testing.expectEqual(one.rpfIngress(node), t.rpfIngress(node));
            }
        }
    }
}
