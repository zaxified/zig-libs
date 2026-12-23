// SPDX-License-Identifier: MIT

//! A forest made of rows that name their parents, as a database table with a
//! reference to itself has them (a chart of accounts, categories,
//! departments): the rows depth first, every branch one range of them.
//!
//!     const links = try hiertree.link(gpa, &.{ "1", "2", "3" }, &.{ null, "1", "9" });
//!     defer gpa.free(links);
//!     var f = try hiertree.build(gpa, links);   // rows are 0, 1, 2
//!     defer f.deinit(gpa);
//!     f.order        // 0, 1, 2: each row after its parent
//!     f.branch(0)    // 0, 1
//!     f.kinds[2]     // .orphan: its parent "9" is not among the rows
//!     f.mayMove(0, 1) // false: 1 is under 0
//!     f.commonAncestor(1, 2) // null: row 2 is an orphan, a tree of its own
//!
//! Siblings stand in the order of the rows given, so a list sorted by anything
//! stays sorted inside every level. No row is ever lost: one whose parent is
//! not among the rows is a root (`.orphan`), and where rows are each other's
//! parents the first of the loop is (`.looped`), the others under it.
//!
//! Linear in the rows, without recursion: a chain of a million rows is no
//! deeper for the stack than a flat list.

const std = @import("std");
const keyedhash = @import("keyedhash");
const Allocator = std.mem.Allocator;

pub const meta = .{
    .doc = "A forest made of rows that name their parents (a table with a reference to itself): the rows depth first with every branch as one range, depths, orphans as roots, loops cut open, what may move where, the lines shown when some nodes are closed",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "the bound mode of tree grids (a key field and a parent field), the interval numbering of nested sets",
    .deps = .{"keyedhash"},
};

/// The parent of a row, as the rows have it.
pub const Link = enum(u32) {
    /// No parent: a root.
    none = std.math.maxInt(u32),
    /// It has one, which is not among the rows.
    missing = std.math.maxInt(u32) - 1,
    /// The place of the parent among the rows.
    _,

    /// `at` must be a row number (at most `max_rows`); a larger `usize` is cut
    /// to `u32` unchecked (a panic in a safe build).
    pub fn to(at: usize) Link {
        return @fromBackingInt(@as(u32, @intCast(at)));
    }

    pub fn row(l: Link) ?u32 {
        return switch (l) {
            .none, .missing => null,
            _ => @backingInt(l),
        };
    }
};

/// The most rows `build` and `link` take: 2^30, so that a depth, a sum of two
/// depths and the key map's capacity all stay inside `u32`.
pub const max_rows = 1 << 30;

pub const Error = Allocator.Error || error{
    /// More than `max_rows` rows.
    TooManyRows,
    /// `build`: a link names a place that is not among the rows
    /// (`Link.to(i)` with `i >= links.len`). `link`: `keys` and `parents`
    /// differ in length.
    BadLink,
};

pub const Kind = enum(u8) {
    root,
    child,
    /// A root here, because its parent is not among the rows.
    orphan,
    /// A root here, because its parent is under it. Of the rows that are each
    /// other's ancestors the first one given; the others are children.
    looped,
};

/// Links of rows whose parents are known by key. A parent equal to no key is
/// `.missing`, a null one `.none`; of equal keys the first row counts. Free it
/// with `gpa`.
pub fn link(gpa: Allocator, keys: []const []const u8, parents: []const ?[]const u8) Error![]Link {
    if (keys.len != parents.len) return error.BadLink;
    if (keys.len > max_rows) return error.TooManyRows;
    const out = try gpa.alloc(Link, keys.len);
    errdefer gpa.free(out);
    // The keys may be chosen by whoever enters the rows: keyed SipHash, the key
    // from addresses (`keyedhash.Key.fromAddress`). A seeded `std` hash does
    // not do, some keys collide under every seed.
    var at: keyedhash.StringHashMap(u32) = .empty;
    defer at.deinit(gpa);
    const context: keyedhash.StringContext = .{ .key = .fromAddress(@intFromPtr(out.ptr)) };
    try at.ensureTotalCapacityContext(gpa, @intCast(keys.len), context);
    for (keys, 0..) |k, i| {
        const e = at.getOrPutAssumeCapacityContext(k, context);
        if (!e.found_existing) e.value_ptr.* = @intCast(i);
    }
    for (parents, out) |p, *l| l.* = if (p) |k| (if (at.getContext(k, context)) |i| .to(i) else .missing) else .none;
    return out;
}

/// The rows as a forest. `links[i]` is the parent of row `i`; a place not
/// among the rows is `error.BadLink`, checked before anything is allocated
/// (links may come from anywhere: `Link.to` and `@fromBackingInt` check
/// nothing). Free it with `Forest.deinit`.
pub fn build(gpa: Allocator, links: []const Link) Error!Forest {
    if (links.len > max_rows) return error.TooManyRows;
    const n: u32 = @intCast(links.len);
    for (links) |l| if (l.row()) |p| if (p >= n) return error.BadLink;
    var f: Forest = .{ .parents = &.{}, .kinds = &.{}, .depths = &.{}, .order = &.{}, .place = &.{}, .ends = &.{} };
    errdefer f.deinit(gpa);
    f.parents = try gpa.alloc(?u32, n);
    f.kinds = try gpa.alloc(Kind, n);
    f.depths = try gpa.alloc(u32, n);
    f.order = try gpa.alloc(u32, n);
    f.place = try gpa.alloc(u32, n);
    f.ends = try gpa.alloc(u32, n);
    for (links, f.parents, f.kinds) |l, *p, *k| {
        p.* = l.row();
        k.* = switch (l) {
            .none => .root,
            .missing => .orphan,
            _ => .child,
        };
    }
    const none = std.math.maxInt(u32);

    // loops: up from every row to one seen before; seen in this very walk,
    // it is in a loop
    const walk = f.place; // (not used yet)
    @memset(walk, none);
    for (0..n) |i| {
        var at: u32 = @intCast(i);
        while (walk[at] == none) {
            walk[at] = @intCast(i);
            at = f.parents[at] orelse break;
        } else if (walk[at] == i) {
            var first = at;
            var x = f.parents[at].?;
            while (x != at) : (x = f.parents[x].?) first = @min(first, x);
            f.parents[first] = null;
            f.kinds[first] = .looped;
        }
    }

    // children and roots as chains, from the last row so that they come out
    // in the order given
    const first_child = f.ends; // (an end is written after the row's chain was followed)
    const next = f.depths; // (likewise: the next sibling is taken before the depth is written)
    @memset(first_child, none);
    var first_root: u32 = none;
    var i = n;
    while (i > 0) {
        i -= 1;
        const head = if (f.parents[i]) |p| &first_child[p] else &first_root;
        next[i] = head.*;
        head.* = i;
    }

    // depth first; what is still to come after a branch waits on the path,
    // which is the rows themselves: `next` of each one open
    var at: u32 = first_root;
    var depth: u32 = 0;
    var placed: u32 = 0;
    while (at != none) {
        f.order[placed] = at;
        f.place[at] = placed;
        placed += 1;
        const child = first_child[at];
        if (child != none) {
            at = child;
            depth += 1;
            continue;
        }
        // ends of all branches that this row ends
        while (true) {
            const after = next[at];
            f.ends[at] = placed;
            f.depths[at] = depth;
            if (after != none) {
                at = after;
                break;
            }
            at = f.parents[at] orelse {
                at = none;
                break;
            };
            depth -= 1;
        }
    }
    std.debug.assert(placed == n);
    return f;
}

/// Rows are numbers of the rows given to `build`; places are numbers in
/// `order`. The methods do not check a row number: one not under the number of
/// rows is a panic in a safe build and undefined behaviour in ReleaseFast.
pub const Forest = struct {
    /// Null: a root (`kinds` says of what sort).
    parents: []?u32,
    kinds: []Kind,
    /// 0: a root.
    depths: []u32,
    /// The rows depth first, each after its parent.
    order: []u32,
    /// Where a row is in `order`.
    place: []u32,
    /// The place after the last row of a row's branch.
    ends: []u32,

    pub fn deinit(f: *Forest, gpa: Allocator) void {
        gpa.free(f.parents);
        gpa.free(f.kinds);
        gpa.free(f.depths);
        gpa.free(f.order);
        gpa.free(f.place);
        gpa.free(f.ends);
        f.* = undefined;
    }

    /// The row and all under it, depth first.
    pub fn branch(f: *const Forest, row: u32) []const u32 {
        return f.order[f.place[row]..f.ends[row]];
    }

    pub fn hasChildren(f: *const Forest, row: u32) bool {
        return f.ends[row] > f.place[row] + 1;
    }

    /// Is `other` the row itself or under it?
    pub fn contains(f: *const Forest, row: u32, other: u32) bool {
        return f.place[other] >= f.place[row] and f.place[other] < f.ends[row];
    }

    /// Can the row be put under `parent` (null: be a root) without becoming
    /// its own ancestor?
    pub fn mayMove(f: *const Forest, row: u32, parent: ?u32) bool {
        return if (parent) |p| !f.contains(row, p) else true;
    }

    /// The sibling after the row.
    pub fn nextSibling(f: *const Forest, row: u32) ?u32 {
        const end = if (f.parents[row]) |p| f.ends[p] else f.order.len;
        return if (f.ends[row] < end) f.order[f.ends[row]] else null;
    }

    /// The sibling before the row; what the row goes under when it is
    /// indented. Looks at every row between them on the way up, at most the
    /// depth of the branch before.
    pub fn prevSibling(f: *const Forest, row: u32) ?u32 {
        const at = f.place[row];
        if (at == 0) return null;
        var x = f.order[at - 1];
        if (f.depths[x] < f.depths[row]) return null; // (the parent)
        while (f.depths[x] > f.depths[row]) x = f.parents[x].?;
        return x;
    }

    /// The row's ancestor at `depth`, the row itself at its own and at any
    /// greater one.
    pub fn ancestor(f: *const Forest, row: u32, depth: u32) u32 {
        var x = row;
        while (f.depths[x] > depth) x = f.parents[x].?;
        return x;
    }

    /// The deepest row that is the ancestor of both rows, each counted as its
    /// own ancestor (`a` when `b` is under it, `a` when `a == b`). Null when
    /// the rows are in different trees: a root, an `.orphan` and a `.looped`
    /// row each begin a tree of their own, so two rows below different ones
    /// have no common ancestor, as in the forest `build` makes. Steps: at most
    /// the depths of the two rows.
    pub fn commonAncestor(f: *const Forest, a: u32, b: u32) ?u32 {
        var x = a;
        var y = b;
        while (f.depths[x] > f.depths[y]) x = f.parents[x].?;
        while (f.depths[y] > f.depths[x]) y = f.parents[y].?;
        while (x != y) {
            x = f.parents[x] orelse return null;
            y = f.parents[y] orelse return null;
        }
        return x;
    }

    /// The steps from `a` to `b` through their common ancestor: up from `a`,
    /// then down to `b`. 0 for `a == b`; null in different trees
    /// (`commonAncestor`).
    pub fn distance(f: *const Forest, a: u32, b: u32) ?u32 {
        const top = f.commonAncestor(a, b) orelse return null;
        return f.depths[a] + f.depths[b] - 2 * f.depths[top];
    }

    /// The rows on the way from `a` up to the common ancestor and down to
    /// `b`, both ends and the ancestor included (`distance + 1` rows, the
    /// ancestor once; just `a` when `a == b`). Null in different trees.
    /// `out` has room for all rows.
    pub fn path(f: *const Forest, out: []u32, a: u32, b: u32) ?[]u32 {
        const top = f.commonAncestor(a, b) orelse return null;
        const len = f.depths[a] + f.depths[b] - 2 * f.depths[top] + 1;
        var n: usize = 0;
        var x = a;
        while (x != top) : (x = f.parents[x].?) {
            out[n] = x;
            n += 1;
        }
        out[n] = top;
        n = len;
        var y = b;
        while (y != top) : (y = f.parents[y].?) {
            n -= 1;
            out[n] = y;
        }
        return out[0..len];
    }

    /// The rows shown while some are closed: a closed one hides what is under
    /// it. `ctx.isOpen(row: u32) bool` is asked only about shown rows with
    /// children. `out` has room for all rows.
    pub fn shown(f: *const Forest, out: []u32, ctx: anytype) []u32 {
        var n: usize = 0;
        var at: usize = 0;
        while (at < f.order.len) : (n += 1) {
            const row = f.order[at];
            out[n] = row;
            at = if (f.hasChildren(row) and !ctx.isOpen(row)) f.ends[row] else at + 1;
        }
        return out[0..n];
    }

    /// Those of the chosen rows that are under no other chosen one, depth
    /// first: what is to be moved or deleted when a person has chosen rows
    /// together with some of those under them. `out` has room for all chosen;
    /// `chosen.isSet(row)` is a bit set's.
    pub fn tops(f: *const Forest, out: []u32, chosen: anytype) []u32 {
        var n: usize = 0;
        var at: usize = 0;
        while (at < f.order.len) {
            const row = f.order[at];
            if (!chosen.isSet(row)) {
                at += 1;
                continue;
            }
            out[n] = row;
            n += 1;
            at = f.ends[row];
        }
        return out[0..n];
    }
};

// ---- tests ----------------------------------------------------------------

const testing = std.testing;

test {
    _ = @import("fuzz_test.zig");
}

fn make(links: []const i32) !Forest {
    const l = try testing.allocator.alloc(Link, links.len);
    defer testing.allocator.free(l);
    for (links, l) |x, *o| o.* = switch (x) {
        -1 => .none,
        -2 => .missing,
        else => .to(@intCast(x)),
    };
    return build(testing.allocator, l);
}

test "rows depth first, siblings in the order given" {
    // A(root), B(A), C(root), D(B), E(A)
    var f = try make(&.{ -1, 0, -1, 1, 0 });
    defer f.deinit(testing.allocator);
    try testing.expectEqualSlices(u32, &.{ 0, 1, 3, 4, 2 }, f.order);
    try testing.expectEqualSlices(u32, &.{ 0, 1, 0, 2, 1 }, f.depths);
    try testing.expectEqualSlices(u32, &.{ 0, 1, 3, 4 }, f.branch(0));
    try testing.expectEqualSlices(u32, &.{ 1, 3 }, f.branch(1));
    try testing.expectEqualSlices(u32, &.{2}, f.branch(2));
    try testing.expect(f.hasChildren(0) and f.hasChildren(1) and !f.hasChildren(3) and !f.hasChildren(2));
    // a child given before its parent is under it all the same: E, D, B, C, A
    var g = try make(&.{ 4, 2, 4, -1, -1 });
    defer g.deinit(testing.allocator);
    try testing.expectEqualSlices(u32, &.{ 3, 4, 0, 2, 1 }, g.order);
}

test "siblings, ancestors, moves" {
    var f = try make(&.{ -1, 0, -1, 1, 0 });
    defer f.deinit(testing.allocator);
    try testing.expectEqual(4, f.nextSibling(1));
    try testing.expectEqual(null, f.nextSibling(4));
    try testing.expectEqual(2, f.nextSibling(0));
    try testing.expectEqual(null, f.nextSibling(2));
    try testing.expectEqual(null, f.nextSibling(3));
    try testing.expectEqual(1, f.prevSibling(4)); // over D, which is deeper
    try testing.expectEqual(0, f.prevSibling(2));
    try testing.expectEqual(null, f.prevSibling(0));
    try testing.expectEqual(null, f.prevSibling(1));
    try testing.expectEqual(0, f.ancestor(3, 0));
    try testing.expectEqual(1, f.ancestor(3, 1));
    try testing.expectEqual(3, f.ancestor(3, 2));
    // deeper than the row: the row
    try testing.expectEqual(3, f.ancestor(3, 3));
    try testing.expectEqual(2, f.ancestor(2, std.math.maxInt(u32)));

    try testing.expect(!f.mayMove(0, 0) and !f.mayMove(0, 1) and !f.mayMove(0, 3));
    try testing.expect(f.mayMove(0, 2) and f.mayMove(3, 0) and f.mayMove(3, null) and f.mayMove(1, 0));
}

test "no parent among the rows, parents of each other" {
    // 0: its parent is elsewhere. 1 and 3 and 4 are a loop with 2 under 1; 5 is its own parent.
    var f = try make(&.{ -2, 3, 1, 4, 1, 5, 0 });
    defer f.deinit(testing.allocator);
    try testing.expectEqualSlices(Kind, &.{ .orphan, .looped, .child, .child, .child, .looped, .child }, f.kinds);
    try testing.expectEqualSlices(u32, &.{ 0, 6, 1, 2, 4, 3, 5 }, f.order);
    try testing.expectEqual(null, f.parents[1]);
    try testing.expectEqual(null, f.parents[5]);
}

test "links by key" {
    const links = try link(testing.allocator, &.{ "a", "b", "c", "a", "" }, &.{ null, "a", "x", "b", "" });
    defer testing.allocator.free(links);
    try testing.expectEqualSlices(Link, &.{ .none, .to(0), .missing, .to(1), .to(4) }, links);
    try testing.expectEqual(null, Link.missing.row());
    try testing.expectEqual(7, Link.to(7).row());
}

test "links by key: many keys, each parent is its own key and no other" {
    // Enough rows that the key table's short fingerprints collide, so a
    // comparison that trusted the hash alone would join different keys.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var keys: [1000][]const u8 = undefined;
    var parents: [1000]?[]const u8 = undefined;
    for (&keys, 0..) |*k, i| k.* = try a.print("k{d}", .{i});
    for (&parents, 0..) |*p, i| p.* = if (i == 0) null else keys[i - 1];
    const links = try link(a, &keys, &parents);
    for (links[1..], 0..) |l, i| try testing.expectEqual(Link.to(@intCast(i)), l);
}

test "closed rows hide theirs" {
    var f = try make(&.{ -1, 0, -1, 1, 0, 2 });
    defer f.deinit(testing.allocator);
    const Open = struct {
        rows: std.StaticBitSet(6),
        pub fn isOpen(o: @This(), row: u32) bool {
            return o.rows.isSet(row);
        }
    };
    var buf: [6]u32 = undefined;
    var open: Open = .{ .rows = .empty };
    try testing.expectEqualSlices(u32, &.{ 0, 2 }, f.shown(&buf, open));
    open.rows.set(0);
    try testing.expectEqualSlices(u32, &.{ 0, 1, 4, 2 }, f.shown(&buf, open));
    open.rows.unset(0);
    open.rows.set(1); // open, in a closed one
    try testing.expectEqualSlices(u32, &.{ 0, 2 }, f.shown(&buf, open));
    open.rows = .full;
    try testing.expectEqualSlices(u32, f.order, f.shown(&buf, open));
}

test "shown asks isOpen only about rows with children" {
    // the doc comment of `shown`: "asked only about shown rows with children"
    var f = try make(&.{ -1, 0, -1, 1, 0, 2 });
    defer f.deinit(testing.allocator);
    const Ask = struct {
        leaf_asked: *bool,
        pub fn isOpen(a: @This(), row: u32) bool {
            // rows 3, 4 and 5 have no children
            if (row >= 3) a.leaf_asked.* = true;
            return true;
        }
    };
    var leaf_asked = false;
    var buf: [6]u32 = undefined;
    try testing.expectEqualSlices(u32, f.order, f.shown(&buf, Ask{ .leaf_asked = &leaf_asked }));
    try testing.expect(!leaf_asked);
}

test "link: exactly max_rows rows are not too many" {
    // the limit is "more than max_rows" (Error.TooManyRows); the lengths are checked before
    // any key is read, so a slice that is never dereferenced stands for max_rows rows, and the
    // allocation that follows the checks is the first thing to fail
    const keys = @as([*]const []const u8, @ptrFromInt(0x1000))[0..max_rows];
    const parents = @as([*]const ?[]const u8, @ptrFromInt(0x1000))[0..max_rows];
    try testing.expectError(error.OutOfMemory, link(testing.failing_allocator, keys, parents));
    const more_keys = @as([*]const []const u8, @ptrFromInt(0x1000))[0 .. max_rows + 1];
    const more_parents = @as([*]const ?[]const u8, @ptrFromInt(0x1000))[0 .. max_rows + 1];
    try testing.expectError(error.TooManyRows, link(testing.failing_allocator, more_keys, more_parents));
}

test "chosen rows without those under another chosen one" {
    var f = try make(&.{ -1, 0, -1, 1, 0 });
    defer f.deinit(testing.allocator);
    var buf: [5]u32 = undefined;
    var chosen: std.StaticBitSet(5) = .empty;
    try testing.expectEqualSlices(u32, &.{}, f.tops(&buf, chosen));
    for ([_]usize{ 2, 3, 1 }) |x| chosen.set(x);
    try testing.expectEqualSlices(u32, &.{ 1, 2 }, f.tops(&buf, chosen));
    chosen.set(0);
    try testing.expectEqualSlices(u32, &.{ 0, 2 }, f.tops(&buf, chosen));
}

test "nothing, a long chain, a star" {
    var none = try make(&.{});
    defer none.deinit(testing.allocator);
    try testing.expectEqual(0, none.order.len);

    const n = 100_000;
    const links = try testing.allocator.alloc(Link, n);
    defer testing.allocator.free(links);
    // each the parent of the one before it
    for (links, 0..) |*l, i| l.* = if (i + 1 < n) .to(i + 1) else .none;
    var chain = try build(testing.allocator, links);
    defer chain.deinit(testing.allocator);
    try testing.expectEqual(n - 1, chain.depths[0]);
    try testing.expectEqual(n - 1, chain.order[0]);
    try testing.expectEqual(n, chain.branch(n - 1).len);
    // closed into one loop: the first row is cut
    links[n - 1] = .to(0);
    var loop = try build(testing.allocator, links);
    defer loop.deinit(testing.allocator);
    try testing.expectEqual(Kind.looped, loop.kinds[0]);
    try testing.expectEqual(1, loop.depths[n - 1]);
    try testing.expectEqual(n, loop.branch(0).len);

    for (links, 0..) |*l, i| l.* = if (i == 0) .none else .to(0);
    var star = try build(testing.allocator, links);
    defer star.deinit(testing.allocator);
    for (star.order, 0..) |row, i| try testing.expectEqual(i, row);
}

test "a link to a place that is not among the rows is refused" {
    try testing.expectError(error.BadLink, build(testing.allocator, &.{Link.to(5)}));
    try testing.expectError(error.BadLink, build(testing.allocator, &.{ .none, Link.to(2) }));
    // the highest place that is a row still is one
    var f = try build(testing.allocator, &.{ Link.to(1), .none });
    defer f.deinit(testing.allocator);
    try testing.expectEqual(@as(?u32, 1), f.parents[0]);
    try testing.expectError(error.BadLink, link(testing.allocator, &.{ "a", "b" }, &.{null}));
}

test "common ancestor and path" {
    // 0: A(root), 1: B(A), 2: C(root), 3: D(B), 4: E(A); 5: orphan with 6 under it
    var f = try make(&.{ -1, 0, -1, 1, 0, -2, 5 });
    defer f.deinit(testing.allocator);
    var buf: [7]u32 = undefined;
    try testing.expectEqual(0, f.commonAncestor(3, 4));
    try testing.expectEqual(0, f.commonAncestor(4, 3));
    try testing.expectEqual(1, f.commonAncestor(1, 3)); // one is under the other
    try testing.expectEqual(1, f.commonAncestor(3, 1));
    try testing.expectEqual(3, f.commonAncestor(3, 3));
    try testing.expectEqual(0, f.commonAncestor(0, 0));
    try testing.expectEqual(0, f.commonAncestor(1, 4));
    // different trees: two roots, a root and an orphan, an orphan and a row under a root
    try testing.expectEqual(null, f.commonAncestor(0, 2));
    try testing.expectEqual(null, f.commonAncestor(3, 2));
    try testing.expectEqual(null, f.commonAncestor(5, 0));
    try testing.expectEqual(null, f.commonAncestor(6, 3));
    // the orphan's own tree
    try testing.expectEqual(5, f.commonAncestor(6, 5));
    try testing.expectEqualSlices(u32, &.{ 3, 1, 0, 4 }, f.path(&buf, 3, 4).?);
    try testing.expectEqualSlices(u32, &.{ 4, 0, 1, 3 }, f.path(&buf, 4, 3).?);
    try testing.expectEqualSlices(u32, &.{ 3, 1 }, f.path(&buf, 3, 1).?);
    try testing.expectEqualSlices(u32, &.{ 0, 1, 3 }, f.path(&buf, 0, 3).?);
    try testing.expectEqualSlices(u32, &.{3}, f.path(&buf, 3, 3).?);
    try testing.expectEqualSlices(u32, &.{ 6, 5 }, f.path(&buf, 6, 5).?);
    try testing.expectEqual(null, f.path(&buf, 3, 2));
    try testing.expectEqual(3, f.distance(3, 4));
    try testing.expectEqual(2, f.distance(0, 3));
    try testing.expectEqual(0, f.distance(5, 5));
    try testing.expectEqual(null, f.distance(0, 2));
}

test "common ancestor: a loop is cut at its first row, a chain of 100,000 rows" {
    // 1 and 2 are each other's parents: 1 is the cut, 0 hangs under 2
    var f = try make(&.{ 2, 2, 1 });
    defer f.deinit(testing.allocator);
    try testing.expectEqual(Kind.looped, f.kinds[1]);
    try testing.expectEqual(2, f.commonAncestor(0, 2));
    try testing.expectEqual(1, f.commonAncestor(0, 1));
    var buf: [3]u32 = undefined;
    try testing.expectEqualSlices(u32, &.{ 0, 2, 1 }, f.path(&buf, 0, 1).?);

    const n = 100_000;
    const links = try testing.allocator.alloc(Link, n);
    defer testing.allocator.free(links);
    for (links, 0..) |*l, i| l.* = if (i + 1 < n) .to(i + 1) else .none; // row n - 1 is the root
    var chain = try build(testing.allocator, links);
    defer chain.deinit(testing.allocator);
    try testing.expectEqual(n - 1, chain.commonAncestor(0, n - 1).?);
    try testing.expectEqual(n - 1, chain.distance(0, n - 1).?);
    const path = try testing.allocator.alloc(u32, n);
    defer testing.allocator.free(path);
    try testing.expectEqual(n, chain.path(path, 0, n - 1).?.len);
}

test "out of memory" {
    const S = struct {
        fn all(gpa: Allocator) !void {
            const links = try link(gpa, &.{ "a", "b", "c" }, &.{ null, "a", "c" });
            defer gpa.free(links);
            var f = try build(gpa, links);
            f.deinit(gpa);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, S.all, .{});
}

// 16 octets that `std.hash.Wyhash` sends to one value under every seed.
fn collidingName(buf: *[16]u8, i: usize) []const u8 {
    buf.* = "____0000____abcd".*;
    buf[0..4].* = .{ 0xd1, 0x7e, 0x03, 0xe7 };
    buf[8..12].* = .{ 0xdb, 0x28, 0xb4, 0xa0 };
    var v = i;
    var at: usize = 8;
    while (at > 4) : (v /= 10) {
        at -= 1;
        buf[at] = '0' + @as(u8, @intCast(v % 10));
    }
    return buf;
}

test "hash flooding: keys that collide under any Wyhash seed stay cheap" {
    const gpa = std.testing.allocator;
    const n = 2000;
    const bufs = try gpa.alloc([16]u8, n);
    defer gpa.free(bufs);
    var keys: [n][]const u8 = undefined;
    var parents: [n]?[]const u8 = undefined;
    for (bufs, 0..) |*b, i| {
        keys[i] = collidingName(b, i);
        parents[i] = keys[0];
    }
    try std.testing.expectEqual(std.hash.Wyhash.hash(1, keys[0]), std.hash.Wyhash.hash(1, keys[1]));
    keyedhash.test_compares = 0;
    const links = try link(gpa, &keys, &parents);
    defer gpa.free(links);
    try std.testing.expect(keyedhash.test_compares < 4 * n);
}
