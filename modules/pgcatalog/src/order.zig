// SPDX-License-Identifier: MIT

//! Tables in foreign-key order: `sortByReferences` (SQLAlchemy's
//! `Inspector.get_sorted_table_and_fkc_names`). Pure: it reads the `Table` values
//! `describe` / `describeSchema` returned and never touches a connection.

const std = @import("std");
const root = @import("root.zig");
const Allocator = std.mem.Allocator;
const Table = root.Table;

/// A foreign key, as the place it is in the input: `tables[table].constraints[constraint]`.
pub const KeyAt = struct {
    table: usize,
    constraint: usize,
};

pub const Sorted = struct {
    /// Indexes into the input, every one exactly once, parents (the tables others
    /// reference) before their children: the order to create and load in; the
    /// reverse is the order to delete in.
    order: []const usize,
    /// The foreign keys to add after the tables exist: every foreign key of every table that lies on a
    /// cycle between two or more tables (SQLAlchemy's rule; see `sortByReferences`), left out of `order`.
    /// Sorted by table, then constraint. The keys of a table not on a cycle are never in it, a self reference
    /// of such a table included.
    cyclic: []const KeyAt,
};

const Edge = struct { parent: usize, child: usize, at: KeyAt };

/// `tables` ordered so that a table comes after the tables its foreign keys reference.
///
/// This is SQLAlchemy's `sort_tables_and_constraints` (`sql/ddl.py`) and its `topological.sort`
/// (`util/topological.py`), read on 2026-12-22, as follows.
///
/// *Edges:* a foreign key between two different tables of the input is an edge parent -> child; a key of a
/// table on itself is none, and a key to a table that is not in `tables` is none.
///
/// *Cycles (the rule followed):* when the edges contain a cycle, SQLAlchemy takes every table on a cycle
/// (a member of a strongly connected group of two or more tables) and moves **all** the foreign keys of that table to
/// the list of keys to add afterwards (`remaining_fkcs`: its keys to tables outside the cycle, to tables outside the
/// input and its self reference included), then sorts again without them. So does `cyclic` here: every
/// foreign key of every table that lies on a cycle, sorted by table, then constraint. It is
/// not the smallest set of keys that breaks the cycles (that is NP-hard in general): it is one that is easy to explain
/// ("these tables are created without their keys, the keys follow") and the same whatever the input order.
///
/// *Order (the tie-breaking followed):* `topological.sort_as_subsets` emits level by level: every table whose
/// remaining parents are all placed in the previous levels, together, in the order of the input list. SQLAlchemy's
/// Inspector passes the table names sorted; here the order within a level is by (schema, name) whatever the input order
/// (the first of two equal names first), so equal input gives equal output and, for unique names, a
/// shuffled input gives the same answer. Two tables of one name: a key finds the first one in the input.
///
/// The reverse of `order` is the order to delete in.
pub fn sortByReferences(arena: Allocator, tables: []const Table) Allocator.Error!Sorted {
    const n = tables.len;
    if (n == 0) return .{ .order = &.{}, .cyclic = &.{} };

    // rank: the position of each table when sorted by (schema, name, input index)
    const by_name = try arena.alloc(usize, n);
    for (by_name, 0..) |*b, i| b.* = i;
    std.mem.sort(usize, by_name, tables, nameLess);
    const rank = try arena.alloc(usize, n);
    for (by_name, 0..) |t, r| rank[t] = r;

    // name -> table: the first of its name
    var names: std.StringHashMapUnmanaged(usize) = .empty;
    for (tables, 0..) |t, i| {
        const key = try arena.alloc(u8, t.schema.len + 1 + t.name.len);
        @memcpy(key[0..t.schema.len], t.schema);
        key[t.schema.len] = 0;
        @memcpy(key[t.schema.len + 1 ..], t.name);
        const gop = try names.getOrPut(arena, key);
        if (!gop.found_existing) gop.value_ptr.* = i;
    }

    // edges parent -> child, one per foreign key between two different tables of the input
    var edges: std.ArrayList(Edge) = .empty;
    var probe: std.ArrayList(u8) = .empty;
    for (tables, 0..) |t, i| for (t.constraints, 0..) |c, j| {
        if (c.kind != .foreign_key) continue;
        const ref = c.references orelse continue;
        probe.clearRetainingCapacity();
        try probe.appendSlice(arena, ref.schema);
        try probe.append(arena, 0);
        try probe.appendSlice(arena, ref.table);
        const parent = names.get(probe.items) orelse continue;
        if (parent == i) continue;
        try edges.append(arena, .{ .parent = parent, .child = i, .at = .{ .table = i, .constraint = j } });
    };

    // adjacency by parent (compressed rows), in edge order
    const start = try arena.alloc(usize, n + 1);
    @memset(start, 0);
    for (edges.items) |e| start[e.parent + 1] += 1;
    for (0..n) |i| start[i + 1] += start[i];
    const fill = try arena.dupe(usize, start[0..n]);
    const adj = try arena.alloc(usize, edges.items.len); // edge indexes
    for (edges.items, 0..) |e, k| {
        adj[fill[e.parent]] = k;
        fill[e.parent] += 1;
    }

    const comp = try components(arena, n, start, adj, edges.items);

    // a table on a cycle: its component holds two or more tables
    const size = try arena.alloc(usize, n);
    @memset(size, 0);
    for (comp) |cm| size[cm] += 1;
    const on_cycle = try arena.alloc(bool, n);
    for (on_cycle, comp) |*o, cm| o.* = size[cm] >= 2;

    // SQLAlchemy's rule: every foreign key of such a table is added afterwards
    var cyclic: std.ArrayList(KeyAt) = .empty;
    for (tables, 0..) |t, i| if (on_cycle[i]) for (t.constraints, 0..) |c, j| {
        if (c.kind == .foreign_key) try cyclic.append(arena, .{ .table = i, .constraint = j });
    };

    // level by level over the edges that are left (those into a table that is not on a cycle)
    const indeg = try arena.alloc(usize, n);
    @memset(indeg, 0);
    for (edges.items) |e| if (!on_cycle[e.child]) {
        indeg[e.child] += 1;
    };
    var level: std.ArrayList(usize) = .empty;
    for (0..n) |i| if (indeg[i] == 0) try level.append(arena, i);
    const order = try arena.alloc(usize, n);
    var placed: usize = 0;
    while (level.items.len > 0) {
        std.mem.sort(usize, level.items, rank, rankLess);
        var next: std.ArrayList(usize) = .empty;
        for (level.items) |t| {
            order[placed] = t;
            placed += 1;
        }
        for (level.items) |t| for (adj[start[t]..start[t + 1]]) |k| {
            const child = edges.items[k].child;
            if (on_cycle[child]) continue;
            indeg[child] -= 1;
            if (indeg[child] == 0) try next.append(arena, child);
        };
        level = next;
    }
    std.debug.assert(placed == n); // what is left of the keys has no cycle
    return .{ .order = order, .cyclic = try cyclic.toOwnedSlice(arena) };
}

fn nameLess(tables: []const Table, a: usize, b: usize) bool {
    const x = tables[a];
    const y = tables[b];
    switch (std.mem.order(u8, x.schema, y.schema)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    switch (std.mem.order(u8, x.name, y.name)) {
        .lt => return true,
        .gt => return false,
        .eq => return a < b,
    }
}

fn rankLess(rank: []const usize, a: usize, b: usize) bool {
    return rank[a] < rank[b];
}

/// The strongly connected component of each table (Tarjan, with an explicit stack: a
/// schema may be thousands of tables long in a chain).
fn components(arena: Allocator, n: usize, start: []const usize, adj: []const usize, edges: []const Edge) Allocator.Error![]usize {
    const none = std.math.maxInt(usize);
    const index = try arena.alloc(usize, n);
    const low = try arena.alloc(usize, n);
    const comp = try arena.alloc(usize, n);
    const on_stack = try arena.alloc(bool, n);
    @memset(index, none);
    @memset(comp, none);
    @memset(on_stack, false);
    var scc: std.ArrayList(usize) = .empty;
    const Frame = struct { node: usize, next: usize };
    var frames: std.ArrayList(Frame) = .empty;
    var counter: usize = 0;
    var comps: usize = 0;
    for (0..n) |s| {
        if (index[s] != none) continue;
        try frames.append(arena, .{ .node = s, .next = start[s] });
        index[s] = counter;
        low[s] = counter;
        counter += 1;
        try scc.append(arena, s);
        on_stack[s] = true;
        while (frames.items.len > 0) {
            const f = &frames.items[frames.items.len - 1];
            const v = f.node;
            if (f.next < start[v + 1]) {
                const w = edges[adj[f.next]].child;
                f.next += 1;
                if (index[w] == none) {
                    index[w] = counter;
                    low[w] = counter;
                    counter += 1;
                    try scc.append(arena, w);
                    on_stack[w] = true;
                    try frames.append(arena, .{ .node = w, .next = start[w] });
                } else if (on_stack[w]) {
                    low[v] = @min(low[v], index[w]);
                }
            } else {
                if (low[v] == index[v]) {
                    while (true) {
                        const w = scc.pop().?;
                        on_stack[w] = false;
                        comp[w] = comps;
                        if (w == v) break;
                    }
                    comps += 1;
                }
                _ = frames.pop();
                if (frames.items.len > 0) {
                    const p = frames.items[frames.items.len - 1].node;
                    low[p] = @min(low[p], low[v]);
                }
            }
        }
    }
    return comp;
}

// ── tests ─────────────────────────────────────────────────────────────────────

const testing = std.testing;

const Spec = struct { name: []const u8, refs: []const []const u8 = &.{}, schema: []const u8 = "public" };

/// Tables named after `specs`, each with one foreign key per `refs` entry (named `fk<j>`).
fn build(arena: Allocator, specs: []const Spec) ![]Table {
    const out = try arena.alloc(Table, specs.len);
    for (out, specs) |*t, s| {
        const cons = try arena.alloc(root.Constraint, s.refs.len);
        for (cons, s.refs, 0..) |*c, r, j| c.* = .{
            .name = try arena.print("fk{d}", .{j}),
            .kind = .foreign_key,
            .columns = &.{},
            .references = .{ .schema = "public", .table = r, .columns = &.{}, .on_update = .no_action, .on_delete = .no_action },
            .definition = "",
            .deferrable = false,
            .initially_deferred = false,
            .validated = true,
        };
        t.* = .{ .schema = s.schema, .name = s.name, .kind = .table, .comment = null, .columns = &.{}, .constraints = cons };
    }
    return out;
}

fn expectOrder(tables: []const Table, got: Sorted, want: []const []const u8) !void {
    try testing.expectEqual(want.len, got.order.len);
    for (want, got.order) |w, i| try testing.expectEqualStrings(w, tables[i].name);
}

test "a chain: parents first, whatever the input order" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // line_item -> orders -> customer
    const ts = try build(a, &.{
        .{ .name = "line_item", .refs = &.{"orders"} },
        .{ .name = "orders", .refs = &.{"customer"} },
        .{ .name = "customer" },
    });
    const s = try sortByReferences(a, ts);
    try expectOrder(ts, s, &.{ "customer", "orders", "line_item" });
    try testing.expectEqual(@as(usize, 0), s.cyclic.len);
}

test "no references: the order is by schema, then name; the empty input is empty" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const ts = try build(a, &.{
        .{ .name = "b" },
        .{ .name = "z", .schema = "audit" },
        .{ .name = "a" },
        .{ .name = "c", .schema = "audit" },
    });
    const s = try sortByReferences(a, ts);
    try testing.expectEqualSlices(usize, &.{ 3, 1, 2, 0 }, s.order);
    const none = try sortByReferences(a, &.{});
    try testing.expectEqual(@as(usize, 0), none.order.len);
    try testing.expectEqual(@as(usize, 0), none.cyclic.len);
}

test "level by level, as SQLAlchemy's topological sort: a table that becomes ready waits for the next level" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // c and z have no parents (level 0); a needs c (level 1): c, z, then a, though a sorts before z
    const ts = try build(a, &.{
        .{ .name = "a", .refs = &.{"c"} },
        .{ .name = "c" },
        .{ .name = "z" },
    });
    const s = try sortByReferences(a, ts);
    try expectOrder(ts, s, &.{ "c", "z", "a" });
}

test "ready tables come smallest name first, children after all their parents" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // a -> d (a needs d), b -> d, c has none: ready first {c, d}; d placed, a and b become ready
    const ts = try build(a, &.{
        .{ .name = "a", .refs = &.{"d"} },
        .{ .name = "b", .refs = &.{ "d", "c" } },
        .{ .name = "c" },
        .{ .name = "d" },
    });
    const s = try sortByReferences(a, ts);
    try expectOrder(ts, s, &.{ "c", "d", "a", "b" });
}

test "a self reference and a key to a table outside the input order nothing and are not reported" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const ts = try build(a, &.{
        .{ .name = "emp", .refs = &.{ "emp", "elsewhere" } },
        .{ .name = "dept" },
    });
    const s = try sortByReferences(a, ts);
    try expectOrder(ts, s, &.{ "dept", "emp" });
    try testing.expectEqual(@as(usize, 0), s.cyclic.len);
}

test "a cycle of three: every key of its tables is reported, the order is by level, a child of the cycle follows" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // x -> y -> z -> x, and w -> x (w is a child of the cycle), v is a parent of x
    const ts = try build(a, &.{
        .{ .name = "x", .refs = &.{ "y", "v" } },
        .{ .name = "y", .refs = &.{"z"} },
        .{ .name = "z", .refs = &.{"x"} },
        .{ .name = "w", .refs = &.{"x"} },
        .{ .name = "v" },
    });
    const s = try sortByReferences(a, ts);
    // SQLAlchemy moves all the keys of a table on a cycle, also x's key to v, which is no part of the cycle
    try testing.expectEqual(@as(usize, 4), s.cyclic.len);
    try testing.expectEqual(KeyAt{ .table = 0, .constraint = 0 }, s.cyclic[0]); // x -> y
    try testing.expectEqual(KeyAt{ .table = 0, .constraint = 1 }, s.cyclic[1]); // x -> v
    try testing.expectEqual(KeyAt{ .table = 1, .constraint = 0 }, s.cyclic[2]); // y -> z
    try testing.expectEqual(KeyAt{ .table = 2, .constraint = 0 }, s.cyclic[3]); // z -> x
    // level 0: v, x, y, z (the cycle's tables have no key left); level 1: w, which waits for x
    try expectOrder(ts, s, &.{ "v", "x", "y", "z", "w" });
}

test "two tables that reference each other, a double key into them, a table on the cycle with a self reference and a key outside" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const ts = try build(a, &.{
        .{ .name = "a", .refs = &.{ "b", "a", "elsewhere" } },
        .{ .name = "b", .refs = &.{"a"} },
        .{ .name = "c", .refs = &.{ "a", "a" } },
    });
    const s = try sortByReferences(a, ts);
    // all three keys of a (the self reference and the key outside the input too), b's one; c's keys stay
    try testing.expectEqual(@as(usize, 4), s.cyclic.len);
    try testing.expectEqual(KeyAt{ .table = 0, .constraint = 0 }, s.cyclic[0]);
    try testing.expectEqual(KeyAt{ .table = 0, .constraint = 1 }, s.cyclic[1]);
    try testing.expectEqual(KeyAt{ .table = 0, .constraint = 2 }, s.cyclic[2]);
    try testing.expectEqual(KeyAt{ .table = 1, .constraint = 0 }, s.cyclic[3]);
    try expectOrder(ts, s, &.{ "a", "b", "c" });
}

test "only foreign keys count: a check or a unique constraint with a reference field is not an edge" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const ts = try build(a, &.{
        .{ .name = "a", .refs = &.{"b"} },
        .{ .name = "b" },
    });
    @constCast(ts[0].constraints)[0].kind = .check;
    const s = try sortByReferences(a, ts);
    try expectOrder(ts, s, &.{ "a", "b" });
}

test "two tables of one name: a key finds the first, and they keep their input order" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    // the second `t` is no parent of `child`: `child` waits for the first one only
    const ts = try build(a, &.{
        .{ .name = "child", .refs = &.{"t"} },
        .{ .name = "t" },
        .{ .name = "t", .refs = &.{"child"} },
    });
    const s = try sortByReferences(a, ts);
    try testing.expectEqual(@as(usize, 0), s.cyclic.len);
    // level 0: the first t (its twin has a key to child, which waits for the first t); level 1: child; level 2: the twin
    try testing.expectEqualSlices(usize, &.{ 1, 0, 2 }, s.order);
    // two parentless tables of one name keep their input order
    const ts2 = try build(a, &.{ .{ .name = "t" }, .{ .name = "t" }, .{ .name = "a" } });
    const s2 = try sortByReferences(a, ts2);
    try testing.expectEqualSlices(usize, &.{ 2, 0, 1 }, s2.order);
}

test "only the foreign keys of a cyclic table are reported, not its other constraints" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const ts = try build(a, &.{
        .{ .name = "a", .refs = &.{ "b", "b" } },
        .{ .name = "b", .refs = &.{"a"} },
    });
    // a's second key is a unique constraint (it keeps its `references` field only for the test)
    @constCast(ts[0].constraints)[1].kind = .unique;
    const s = try sortByReferences(a, ts);
    try testing.expectEqual(@as(usize, 2), s.cyclic.len);
    try testing.expectEqual(KeyAt{ .table = 0, .constraint = 0 }, s.cyclic[0]);
    try testing.expectEqual(KeyAt{ .table = 1, .constraint = 0 }, s.cyclic[1]);
}

test "a long chain does not use the call stack" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const n = 20_000;
    const specs = try a.alloc(Spec, n);
    const names = try a.alloc([]const u8, n);
    for (names, 0..) |*nm, i| nm.* = try a.print("t{d:0>6}", .{i});
    for (specs, 0..) |*s, i| s.* = .{ .name = names[i], .refs = if (i + 1 < n) names[i + 1 ..][0..1] else &.{} };
    const ts = try build(a, specs);
    const s = try sortByReferences(a, ts);
    try testing.expectEqual(@as(usize, n - 1), s.order[0]);
    try testing.expectEqual(@as(usize, 0), s.order[n - 1]);
    try testing.expectEqual(@as(usize, 0), s.cyclic.len);
}
