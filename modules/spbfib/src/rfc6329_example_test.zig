// SPDX-License-Identifier: MIT
//! RFC 6329 §5 worked example (Figure 2 network, Figures 3 and 4 FDBs) driven
//! through the real `spbfib` API. External oracle: the RFC's own tables.
//!
//! Figure 2 (RFC 6329 p.12): seven nodes :1..:7, B-MAC 4455-6677-00xx, all
//! links the same cost, B-VID 100, default ECT-ALGORITHM 00-80-C2-01. Each link
//! is transcribed below with the interface index drawn at each end.
//!
//! What is reproduced: every unicast (U) row of Figure 3 (node :1) and Figure 4
//! (node :2) — destination B-MAC -> egress interface — and the group DA of
//! every multicast (M) row (Figure 3: 1, Figure 4: 4).
//!
//! What is NOT reproduced (not spbfib's job): the IN/IF and OUT/IF sets of the
//! M rows (that is the per-source tree, `bumtree`, which asserts them in its
//! own `rfc6329_example_test.zig`).
//!
//! Two inputs: the route tables built from the RFC's own normative path list
//! (p.12: the 2-hop shortest paths `{1-2-3, 1-2-5, 1-2-7, 6-2-5, 4-2-7, 4-1-6,
//! 5-2-7, 6-2-3, 4-2-3}`; every other pair is a direct link), and, at the end,
//! the same figure as an IS-IS LSDB run through `isis-spf`'s ECT mode — which
//! must yield exactly those tables at every node (end to end).

const std = @import("std");
const testing = std.testing;
const spf = @import("isis-spf");
const fib_mod = @import("root.zig");

const BMac = fib_mod.BMac;

/// B-MAC of node :n — 4455-6677-00xx (RFC 6329 §5, p.12). Per §9 the SYSID of
/// an SPB node is its B-MAC, so the same 6 octets serve as the system-id.
fn bmacOf(n: u8) BMac {
    return .{ 0x44, 0x55, 0x66, 0x77, 0x00, n };
}

/// Figure 2 links: node `a` port `a_if` <-> node `b` port `b_if` (p.12).
const Link = struct { a: u8, a_if: u8, b: u8, b_if: u8 };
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

/// The RFC's normative 2-hop shortest paths (p.12), as {end, middle, end}.
const two_hop = [_][3]u8{
    .{ 1, 2, 3 }, .{ 1, 2, 5 }, .{ 1, 2, 7 },
    .{ 6, 2, 5 }, .{ 4, 2, 7 }, .{ 4, 1, 6 },
    .{ 5, 2, 7 }, .{ 6, 2, 3 }, .{ 4, 2, 3 },
};

/// Interface index at `node` of the link toward `neighbour`, or null.
fn ifToward(node: u8, neighbour: u8) ?u8 {
    for (links) |l| {
        if (l.a == node and l.b == neighbour) return l.a_if;
        if (l.b == node and l.a == neighbour) return l.b_if;
    }
    return null;
}

/// Next-hop node of `root` toward `dest` per the RFC: direct link, else the
/// middle node of the listed 2-hop path (paths are symmetric).
fn rfcNextHop(root: u8, dest: u8) u8 {
    if (ifToward(root, dest) != null) return dest;
    for (two_hop) |p| {
        if (p[0] == root and p[2] == dest) return p[1];
        if (p[2] == root and p[0] == dest) return p[1];
    }
    unreachable; // every non-adjacent pair is in the RFC's list (asserted below)
}

/// The route table `isis-spf` would hand `spbfib` at `root` — hop count as
/// metric (all links have the same cost), sorted by destination system-id.
fn routeTableFor(gpa: std.mem.Allocator, root: u8) !spf.RouteTable {
    var routes: std.ArrayList(spf.Route) = .empty;
    errdefer routes.deinit(gpa);
    var d: u8 = 1;
    while (d <= 7) : (d += 1) {
        const nh = if (d == root) root else rfcNextHop(root, d);
        const metric: u64 = if (d == root) 0 else if (nh == d) 1 else 2;
        try routes.append(gpa, .{ .dest = bmacOf(d), .next_hop = bmacOf(nh), .metric = metric });
    }
    return .{ .gpa = gpa, .routes = try routes.toOwnedSlice(gpa) };
}

fn fibFor(gpa: std.mem.Allocator, table: *const spf.RouteTable) !fib_mod.Fib {
    var map: [7]fib_mod.BmacEntry = undefined;
    for (&map, 0..) |*e, i| e.* = .{ .system_id = bmacOf(@intCast(i + 1)), .b_mac = bmacOf(@intCast(i + 1)) };
    return fib_mod.build(gpa, table, &map);
}

/// Egress interface of `root` for the FIB entry keyed by `dest`.
fn egressIf(fib: *const fib_mod.Fib, root: u8, dest: u8) !u8 {
    const e = fib.lookup(bmacOf(dest)) orelse return error.NoEntry;
    // The FIB carries the next hop's B-MAC; the interface is the link to it.
    return ifToward(root, e.next_hop_bmac[5]) orelse error.NotAdjacent;
}

test "RFC 6329 §5: the path list covers every non-adjacent pair exactly once" {
    var pairs: usize = 0;
    var a: u8 = 1;
    while (a <= 7) : (a += 1) {
        var b: u8 = a + 1;
        while (b <= 7) : (b += 1) {
            var n: usize = 0;
            for (two_hop) |p| {
                if ((p[0] == a and p[2] == b) or (p[0] == b and p[2] == a)) n += 1;
            }
            const adjacent = ifToward(a, b) != null;
            try testing.expectEqual(@as(usize, if (adjacent) 0 else 1), n);
            pairs += 1;
        }
    }
    try testing.expectEqual(@as(usize, 21), pairs); // 12 links + 9 two-hop paths
}

test "RFC 6329 Figure 3: node :1 unicast rows (6) — dest B-MAC -> if/N" {
    const gpa = testing.allocator;
    var table = try routeTableFor(gpa, 1);
    defer table.deinit();
    var fib = try fibFor(gpa, &table);
    defer fib.deinit();

    // Figure 3, U rows: (destination 4455-6677-000d, out interface).
    const rows = [_]struct { dest: u8, out: u8 }{
        .{ .dest = 2, .out = 2 },
        .{ .dest = 3, .out = 2 },
        .{ .dest = 4, .out = 1 },
        .{ .dest = 5, .out = 2 },
        .{ .dest = 6, .out = 3 },
        .{ .dest = 7, .out = 2 },
    };
    for (rows) |r| try testing.expectEqual(r.out, try egressIf(&fib, 1, r.dest));
    // The FIB also holds the local self route (Figure 3 has no row for it).
    try testing.expect(fib.lookup(bmacOf(1)).?.local);
    try testing.expectEqual(@as(usize, 7), fib.entries.len);
}

test "RFC 6329 Figure 4: node :2 unicast rows (6) — dest B-MAC -> if/N" {
    const gpa = testing.allocator;
    var table = try routeTableFor(gpa, 2);
    defer table.deinit();
    var fib = try fibFor(gpa, &table);
    defer fib.deinit();

    // Figure 4, U rows.
    const rows = [_]struct { dest: u8, out: u8 }{
        .{ .dest = 1, .out = 1 },
        .{ .dest = 3, .out = 2 },
        .{ .dest = 4, .out = 4 },
        .{ .dest = 5, .out = 3 },
        .{ .dest = 6, .out = 6 },
        .{ .dest = 7, .out = 5 },
    };
    for (rows) |r| {
        try testing.expectEqual(r.out, try egressIf(&fib, 2, r.dest));
        // :2 is the centre: "direct 1-hop paths to all other nodes" (p.13),
        // so next hop == destination.
        const e = fib.lookup(bmacOf(r.dest)).?;
        try testing.expectEqual(bmacOf(r.dest), e.next_hop_bmac);
    }
}

test "RFC 6329 §5 text: :1 routes :7, :3 and :5 via if/2, single-hop paths direct" {
    const gpa = testing.allocator;
    var table = try routeTableFor(gpa, 1);
    defer table.deinit();
    var fib = try fibFor(gpa, &table);
    defer fib.deinit();
    for ([_]u8{ 7, 3, 5 }) |d| {
        const e = fib.lookup(bmacOf(d)).?;
        try testing.expectEqual(bmacOf(2), e.next_hop_bmac); // via :2 (= if/2)
        try testing.expectEqual(@as(u64, 2), e.metric);
    }
    for ([_]u8{ 2, 4, 6 }) |d| {
        const e = fib.lookup(bmacOf(d)).?;
        try testing.expectEqual(bmacOf(d), e.next_hop_bmac); // direct
    }
}

test "RFC 6329 Figures 3/4: multicast group DA (SPSourceID = low 20 bits of B-MAC, I-SID 1)" {
    // Figure 3 M row: 7300-0100-0001. Figure 4 M rows: 7300-0100-0001 (:1),
    // 7300-0300-0001 (:3), 7300-0500-0001 (:5), 7300-0700-0001 (:7).
    const rows = [_]struct { node: u8, da: BMac }{
        .{ .node = 1, .da = .{ 0x73, 0x00, 0x01, 0x00, 0x00, 0x01 } },
        .{ .node = 3, .da = .{ 0x73, 0x00, 0x03, 0x00, 0x00, 0x01 } },
        .{ .node = 5, .da = .{ 0x73, 0x00, 0x05, 0x00, 0x00, 0x01 } },
        .{ .node = 7, .da = .{ 0x73, 0x00, 0x07, 0x00, 0x00, 0x01 } },
    };
    for (rows) |r| {
        const b = bmacOf(r.node);
        // "the last 20 bits of the B-MAC in the example" (p.12)
        const sp: u20 = (@as(u20, b[3] & 0x0F) << 16) | (@as(u20, b[4]) << 8) | b[5];
        try testing.expectEqual(@as(u20, 0x70000) | r.node, sp);
        try testing.expectEqual(r.da, fib_mod.groupDa(sp, 1));
        const back = fib_mod.parseGroupDa(r.da).?;
        try testing.expectEqual(sp, back.spsourceid);
        try testing.expectEqual(@as(u24, 1), back.isid);
    }
}

// ── End to end: LSDB → isis-spf (ECT mode) → spbfib ─────────────────────────────
//
// The same Figure 2 network as IS-IS LSPs: each node advertises an SPB Instance (Bridge Priority 0,
// MT-Capability #144) and one #22 entry per link with SPB-Metric 1 (sub-TLV 29). `isis-spf` in ECT
// mode must then produce exactly the route tables the RFC's path list implies (`routeTableFor`).

const isis = @import("isis");
const lsdb = @import("isis-lsdb");

fn figure2Lsdb(gpa: std.mem.Allocator, local: u8) !lsdb.Lsdb {
    var db = lsdb.Lsdb.init(gpa, .{ .local_system_id = bmacOf(local), .interface_count = 2, .capacity = 64 });
    errdefer db.deinit();
    var n: u8 = 1;
    while (n <= 7) : (n += 1) {
        const id = bmacOf(n);
        var buf: [1024]u8 = undefined;
        var b = try isis.pdu.LspBuilder.init(&buf, .{
            .remaining_lifetime = 1000,
            .lsp_id = id ++ [2]u8{ 0, 0 },
            .sequence_number = 1,
            .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
        });
        var inst_buf: [64]u8 = undefined;
        const tuples = [_]isis.spb.VidTuple{.{ .use = true, .mode_spbm = true, .agreement = false, .ect_algorithm = 0x0080C201, .base_vid = 100, .spvid = 0 }};
        const inst = try isis.spb.encodeSpbInstance(.{
            .cist_root_id = @splat(0),
            .cist_external_root_path_cost = 0,
            .bridge_priority = 0,
            .spsourceid_auto = false,
            .spsourceid = 0x70000 | @as(u20, n),
            .num_trees = 0,
            .tuple_bytes = &.{},
        }, &tuples, &inst_buf);
        try isis.spb.addMtCapability(&b.tlvs, isis.tlvs.code.mt_capability, false, 0, inst);
        var other: u8 = 1;
        while (other <= 7) : (other += 1) {
            const port = ifToward(n, other) orelse continue;
            var sub_buf: [16]u8 = undefined;
            const sub = try isis.spb.encodeSpbMetric(.{ .metric = 1, .num_ports = 1, .port_id = port }, &sub_buf);
            // IS-IS metric 10: ECT mode must cost the links by the SPB-Metric, so the totals are hop counts.
            try isis.tlvs.addExtendedIsReach(&b.tlvs, bmacOf(other) ++ [1]u8{0}, 10, sub);
        }
        _ = try db.insert(b.finishStamped(), null, 0);
    }
    return db;
}

fn ectTable(gpa: std.mem.Allocator, local: u8, alg: u32) !spf.RouteTable {
    var db = try figure2Lsdb(gpa, local);
    defer db.deinit();
    return spf.computeWith(gpa, &db, bmacOf(local), 0, .{ .ect_algorithm = alg, .reject_asymmetric = true });
}

test "end to end: isis-spf in ECT mode over the Figure 2 LSDB yields the RFC's route table at every node" {
    const gpa = testing.allocator;
    var root: u8 = 1;
    while (root <= 7) : (root += 1) {
        var got = try ectTable(gpa, root, 0x0080C201);
        defer got.deinit();
        var want = try routeTableFor(gpa, root);
        defer want.deinit();
        try testing.expectEqualSlices(spf.Route, want.routes, got.routes);
    }
}

test "end to end: Figures 3 and 4 unicast rows on B-VID 100 through a FibSet" {
    const gpa = testing.allocator;
    var map: [7]fib_mod.BmacEntry = undefined;
    for (&map, 0..) |*e, i| e.* = .{ .system_id = bmacOf(@intCast(i + 1)), .b_mac = bmacOf(@intCast(i + 1)) };
    const figs = [_]struct { root: u8, rows: [6][2]u8 }{
        .{ .root = 1, .rows = .{ .{ 2, 2 }, .{ 3, 2 }, .{ 4, 1 }, .{ 5, 2 }, .{ 6, 3 }, .{ 7, 2 } } },
        .{ .root = 2, .rows = .{ .{ 1, 1 }, .{ 3, 2 }, .{ 4, 4 }, .{ 5, 3 }, .{ 6, 6 }, .{ 7, 5 } } },
    };
    for (figs) |f| {
        var table = try ectTable(gpa, f.root, 0x0080C201);
        defer table.deinit();
        var set = try fib_mod.buildSet(gpa, &.{.{ .base_vid = 100, .ect_algorithm = 0x0080C201, .routes = &table }}, &map);
        defer set.deinit();
        for (f.rows) |r| {
            const e = set.lookup(100, bmacOf(r[0])).?;
            try testing.expectEqual(r[1], ifToward(f.root, e.next_hop_bmac[5]).?);
        }
        try testing.expectEqual(@as(?fib_mod.Entry, null), set.lookup(101, bmacOf(3)));
    }
}

test "end to end: two B-VIDs on two ECT-ALGORITHMs forward :1 → :5 on different paths (RFC 6329 §12)" {
    const gpa = testing.allocator;
    var map: [7]fib_mod.BmacEntry = undefined;
    for (&map, 0..) |*e, i| e.* = .{ .system_id = bmacOf(@intCast(i + 1)), .b_mac = bmacOf(@intCast(i + 1)) };
    var low = try ectTable(gpa, 1, 0x0080C201);
    defer low.deinit();
    var high = try ectTable(gpa, 1, 0x0080C202);
    defer high.deinit();
    var set = try fib_mod.buildSet(gpa, &.{
        .{ .base_vid = 101, .ect_algorithm = 0x0080C202, .routes = &high },
        .{ .base_vid = 100, .ect_algorithm = 0x0080C201, .routes = &low },
    }, &map);
    defer set.deinit();
    try testing.expectEqual(@as(u12, 100), set.fibs[0].base_vid);
    try testing.expectEqual(@as(u12, 101), set.fibs[1].base_vid);
    // 1..5: {1-2-5, 1-4-5}. 00-80-C2-01 takes the lower BridgeID (:2), 00-80-C2-02 inverts it (:4).
    try testing.expectEqual(bmacOf(2), set.lookup(100, bmacOf(5)).?.next_hop_bmac);
    try testing.expectEqual(bmacOf(4), set.lookup(101, bmacOf(5)).?.next_hop_bmac);
    // 1..7: {1-2-7, 1-6-7} → :2 and :6.
    try testing.expectEqual(bmacOf(2), set.lookup(100, bmacOf(7)).?.next_hop_bmac);
    try testing.expectEqual(bmacOf(6), set.lookup(101, bmacOf(7)).?.next_hop_bmac);
    try testing.expectEqual(@as(u64, 2), set.lookup(101, bmacOf(5)).?.metric);
}
