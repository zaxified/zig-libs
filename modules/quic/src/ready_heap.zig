// SPDX-License-Identifier: MIT

//! The streams of one urgency that go out one after another, lowest id first: an intrusive pairing heap.
//!
//! A sorted list was here before, searched from its tail. A peer chooses the order in which our streams become ready
//! (it opens their credit), so it could make each one walk the whole list: n²/2 steps for n waiting streams. In the
//! heap a stream is put in with one comparison wherever its id falls, and taking one out costs a logarithmic number
//! of comparisons over any run of calls (amortized: a single call may touch every child of one node, and the calls
//! before it have paid for that). No order of calls costs more.
//!
//! It takes no memory of its own: the links are fields of the node.

const std = @import("std");

/// `Node` has the fields `sched` (with `prev` and `next` of `?*Node`) and `sched_child: ?*Node`, which belong to the
/// heap while the node is in it and are null when it is not. `before(a, b)` is a strict order with no two nodes of
/// one heap equal.
///
/// Among the children of a node, `sched.next` is the next child and `sched.prev` the one before, or the parent for
/// the first child. The root has neither.
pub fn ReadyHeap(comptime Node: type, comptime before: fn (a: *const Node, b: *const Node) bool) type {
    return struct {
        /// The first in the order, null when the heap is empty.
        head: ?*Node = null,

        const Self = @This();

        pub fn insert(h: *Self, n: *Node) void {
            std.debug.assert(n.sched.prev == null and n.sched.next == null and n.sched_child == null);
            h.head = if (h.head) |r| meld(r, n) else n;
        }

        /// `n` is in this heap.
        pub fn remove(h: *Self, n: *Node) void {
            const rest = pairUp(n.sched_child);
            n.sched_child = null;
            if (h.head == n) {
                h.head = rest;
            } else {
                const p = n.sched.prev.?;
                if (p.sched_child == n) p.sched_child = n.sched.next else p.sched.next = n.sched.next;
                if (n.sched.next) |x| x.sched.prev = p;
                n.sched = .{};
                if (rest) |r| h.head = meld(h.head.?, r);
            }
        }

        /// Two roots into one tree: the later one becomes the first child of the earlier.
        fn meld(a: *Node, b: *Node) *Node {
            const top, const under = if (before(a, b)) .{ a, b } else .{ b, a };
            under.sched.prev = top;
            under.sched.next = top.sched_child;
            if (top.sched_child) |c| c.sched.prev = under;
            top.sched_child = under;
            return top;
        }

        /// The children of a node that leaves, as one tree: neighbours are joined in pairs from the first on, then
        /// the pairs from the last back to the first. Without recursion: a node may have every other one as a child.
        fn pairUp(first: ?*Node) ?*Node {
            // The joined pairs, the last made first, linked through `next` (a root has no use for it meanwhile).
            var pairs: ?*Node = null;
            var at = first;
            while (at) |a| {
                const b = a.sched.next;
                at = if (b) |x| x.sched.next else null;
                a.sched = .{};
                var t = a;
                if (b) |x| {
                    x.sched = .{};
                    t = meld(a, x);
                }
                t.sched.next = pairs;
                pairs = t;
            }
            var root: ?*Node = null;
            while (pairs) |t| {
                pairs = t.sched.next;
                t.sched.next = null;
                root = if (root) |r| meld(r, t) else t;
            }
            return root;
        }
    };
}

// ── tests ──────────────────────────────────────────────────────────────────

const testing = std.testing;

const TestNode = struct {
    id: u64,
    sched: struct { prev: ?*TestNode = null, next: ?*TestNode = null } = .{},
    sched_child: ?*TestNode = null,
    in: bool = false,
};

var test_compares: u64 = 0;

fn testBefore(a: *const TestNode, b: *const TestNode) bool {
    test_compares += 1;
    return a.id < b.id;
}

const TestHeap = ReadyHeap(TestNode, testBefore);

/// Every node below `n` comes after it, the links agree both ways; returns how many nodes the tree holds.
fn checkTree(n: *const TestNode) !usize {
    var count: usize = 1;
    var prev: *const TestNode = n;
    var child = n.sched_child;
    while (child) |c| : (child = c.sched.next) {
        try testing.expect(n.id < c.id);
        try testing.expectEqual(@as(?*const TestNode, prev), @as(?*const TestNode, c.sched.prev));
        count += try checkTree(c);
        prev = c;
    }
    return count;
}

fn checkHeap(h: *const TestHeap, nodes: []const TestNode) !void {
    var want: usize = 0;
    var lowest: ?u64 = null;
    for (nodes) |*n| {
        if (!n.in) {
            // Out of the heap a node holds no link: the scheduler's lists use the same fields.
            try testing.expect(n.sched.prev == null and n.sched.next == null and n.sched_child == null);
            continue;
        }
        want += 1;
        if (lowest == null or n.id < lowest.?) lowest = n.id;
    }
    const root = h.head orelse return testing.expectEqual(@as(usize, 0), want);
    try testing.expectEqual(lowest.?, root.id);
    try testing.expect(root.sched.prev == null and root.sched.next == null);
    try testing.expectEqual(want, try checkTree(root));
}

test "ready heap: the head is the lowest id after any insert and any removal" {
    var nodes: [48]TestNode = undefined;
    for (&nodes, 0..) |*n, i| n.* = .{ .id = i * 4 };
    var h: TestHeap = .{};
    var prng: std.Random.DefaultPrng = .init(0x51c0_9e17);
    const r = prng.random();
    try checkHeap(&h, &nodes);
    for (0..6000) |step| {
        const n = &nodes[r.uintLessThan(usize, nodes.len)];
        // Now and then empty it whole, from the head, so removals of a root with many children are met too.
        if (step % 997 == 996) {
            var last: ?u64 = null;
            while (h.head) |top| {
                if (last) |l| try testing.expect(l < top.id);
                last = top.id;
                h.remove(top);
                top.in = false;
            }
        } else if (n.in) {
            h.remove(n);
            n.in = false;
        } else {
            h.insert(n);
            n.in = true;
        }
        try checkHeap(&h, &nodes);
    }
}

test "ready heap: a single node, and the last one out leaves it empty" {
    var a: TestNode = .{ .id = 8 };
    var b: TestNode = .{ .id = 4 };
    var h: TestHeap = .{};
    h.insert(&a);
    try testing.expectEqual(@as(?*TestNode, &a), h.head);
    h.insert(&b);
    try testing.expectEqual(@as(?*TestNode, &b), h.head);
    h.remove(&a); // not the head, no children
    try testing.expectEqual(@as(?*TestNode, &b), h.head);
    try testing.expect(b.sched_child == null and a.sched.prev == null);
    h.remove(&b);
    try testing.expect(h.head == null);
}

/// Puts the nodes in in the given order, takes a third of them out from the middle of the id range, then empties the
/// heap from its head; returns the comparisons all of it took.
fn costOf(nodes: []TestNode, order: []const u32) !u64 {
    for (nodes, 0..) |*n, i| n.* = .{ .id = i };
    var h: TestHeap = .{};
    test_compares = 0;
    for (order) |i| h.insert(&nodes[i]);
    const third = nodes.len / 3;
    for (nodes[third..][0..third]) |*n| h.remove(n);
    var out: usize = 0;
    var last: ?u64 = null;
    while (h.head) |top| : (out += 1) {
        if (last) |l| try testing.expect(l < top.id);
        last = top.id;
        h.remove(top);
    }
    try testing.expectEqual(nodes.len - third, out);
    return test_compares;
}

test "ready heap: no order of arrival costs more than n log n" {
    const n = 4096;
    const gpa = testing.allocator;
    const nodes = try gpa.alloc(TestNode, n);
    defer gpa.free(nodes);
    const order = try gpa.alloc(u32, n);
    defer gpa.free(order);
    // The sorted list this replaced took n²/2 = 8.4 million steps for the descending order.
    const most: u64 = 4 * n * 12;

    for (order, 0..) |*o, i| o.* = @intCast(i);
    try testing.expect(try costOf(nodes, order) <= most);

    for (order, 0..) |*o, i| o.* = @intCast(n - 1 - i);
    try testing.expect(try costOf(nodes, order) <= most);

    // Each one lands in the middle of those already there: low ones rising, high ones falling, in turn.
    for (order, 0..) |*o, i| o.* = @intCast(if (i % 2 == 0) i / 2 else n - 1 - i / 2);
    try testing.expect(try costOf(nodes, order) <= most);

    // From the middle outwards.
    for (order, 0..) |*o, i| o.* = @intCast(if (i % 2 == 0) n / 2 + i / 2 else n / 2 - 1 - i / 2);
    try testing.expect(try costOf(nodes, order) <= most);

    var prng: std.Random.DefaultPrng = .init(7);
    for (order, 0..) |*o, i| o.* = @intCast(i);
    prng.random().shuffle(u32, order);
    try testing.expect(try costOf(nodes, order) <= most);
}
