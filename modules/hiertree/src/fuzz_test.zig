// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`HIERTREE_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `hiertree-build`).
//!
//! Random links, loops and missing parents among them, and the forest
//! compared with a naive reading of the same links: ancestors by walking up,
//! children by looking through all rows.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const hiertree = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { root, child, orphan, looped, deep, hidden, refused_move };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const max = 24;

/// Is `b` the row `a` or under it, by walking up?
fn under(parents: []const ?u32, a: u32, b: u32) bool {
    var x: ?u32 = b;
    while (x) |r| : (x = parents[r]) if (r == a) return true;
    return false;
}

/// The naive order: the children of `parent` in the order given, each with its own.
fn walk(parents: []const ?u32, parent: ?u32, depth: u32, out: *std.ArrayList(u32), depths: []u32) void {
    for (parents, 0..) |p, i| if (p == parent) {
        out.appendAssumeCapacity(@intCast(i));
        depths[i] = depth;
        walk(parents, @intCast(i), depth + 1, out, depths);
    };
}

pub fn fuzzTarget(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const n = src.index(max + 1);
    var links: [max]hiertree.Link = undefined;
    const shape = src.index(3);
    for (links[0..n], 0..) |*l, i| l.* = switch (src.index(8)) {
        0 => .none,
        1 => .missing,
        else => switch (shape) {
            0 => .to(src.index(n)), // loops are likely
            1 => if (i == 0) .none else .to(src.index(i)), // none
            else => .to((i + 1) % n), // long ones
        },
    };
    var f = try hiertree.build(gpa, links[0..n]);
    defer f.deinit(gpa);

    // loops by definition: walking up from a row one comes to it again
    var parents: [max]?u32 = undefined;
    for (links[0..n], parents[0..n]) |l, *p| p.* = l.row();
    for (0..n) |ix| {
        const i: u32 = @intCast(ix);
        var loop: [max + 1]u32 = undefined;
        var len: usize = 0;
        var x: ?u32 = i;
        while (x) |r| : (x = parents[r]) {
            if (len > 0 and r == i) break;
            if (len > n) break; // (a loop above, not through it)
            loop[len] = r;
            len += 1;
        }
        const cut = x == i and len > 0 and len <= n and std.mem.min(u32, loop[0..len]) == i;
        const want: hiertree.Kind = switch (links[i]) {
            .none => .root,
            .missing => .orphan,
            _ => if (cut) .looped else .child,
        };
        try testing.expectEqual(want, f.kinds[i]);
        if (cut) parents[i] = null;
        switch (want) {
            inline else => |k| mark(@field(Label, @tagName(k))),
        }
    }
    try testing.expectEqualSlices(?u32, parents[0..n], f.parents);

    var order_buf: [max]u32 = undefined;
    var order: std.ArrayList(u32) = .initBuffer(&order_buf);
    var depths: [max]u32 = undefined;
    walk(parents[0..n], null, 0, &order, &depths);
    try testing.expectEqualSlices(u32, order.items, f.order);
    try testing.expectEqualSlices(u32, depths[0..n], f.depths);

    var open: std.StaticBitSet(max) = .empty;
    var chosen: std.StaticBitSet(max) = .empty;
    for (0..n) |i| {
        if (src.index(2) == 0) open.set(i);
        if (src.index(3) == 0) chosen.set(i);
    }
    const Open = struct {
        set: *const std.StaticBitSet(max),
        pub fn isOpen(o: @This(), row: u32) bool {
            return o.set.isSet(row);
        }
    };
    var buf: [max]u32 = undefined;
    const shown = f.shown(&buf, Open{ .set = &open });
    var k: usize = 0;
    for (f.order) |row| {
        var up = parents[row];
        const visible = while (up) |p| : (up = parents[p]) {
            if (!open.isSet(p)) break false;
        } else true;
        if (!visible) {
            mark(.hidden);
            continue;
        }
        try testing.expect(k < shown.len and shown[k] == row);
        k += 1;
    }
    try testing.expectEqual(k, shown.len);

    const tops = f.tops(&buf, &chosen);
    k = 0;
    for (f.order) |row| {
        if (!chosen.isSet(row)) continue;
        var up = parents[row];
        const top = while (up) |p| : (up = parents[p]) {
            if (chosen.isSet(p)) break false;
        } else true;
        if (!top) continue;
        try testing.expect(k < tops.len and tops[k] == row);
        k += 1;
    }
    try testing.expectEqual(k, tops.len);

    for (0..n) |ai| {
        const a: u32 = @intCast(ai);
        if (f.depths[a] > 4) mark(.deep);
        try testing.expectEqual(a, f.order[f.place[a]]);
        for (0..n) |bi| {
            const b: u32 = @intCast(bi);
            const inside = under(parents[0..n], a, b);
            try testing.expectEqual(inside, f.contains(a, b));
            try testing.expectEqual(inside, std.mem.findScalar(u32, f.branch(a), b) != null);
            if (inside) mark(.refused_move);
        }
        var before: ?u32 = null;
        var after: ?u32 = null;
        var children = false;
        for (parents[0..n], 0..) |p, i| {
            if (p == a) children = true;
            if (p != parents[a]) continue;
            if (i < a) before = @intCast(i);
            if (i > a and after == null) after = @intCast(i);
        }
        try testing.expectEqual(children, f.hasChildren(a));
        try testing.expectEqual(before, f.prevSibling(a));
        try testing.expectEqual(after, f.nextSibling(a));
        for (0..f.depths[a] + 1) |d| {
            const up = f.ancestor(a, @intCast(d));
            try testing.expect(f.depths[up] == d and under(parents[0..n], up, a));
        }
    }
}

fn fuzzTargetSmith(_: void, smith: *testing.Smith) !void {
    try fuzzTarget(testing.Smith, smith, testing.allocator);
}

test "fuzz: build" {
    try testing.fuzz({}, fuzzTargetSmith, .{});
}

test "fuzz driver: HIERTREE_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzTarget, .{ .prefix = "HIERTREE_FUZZ", .name = "hiertree-build" } }});
}

test "fuzz harness: 4000 seeds reach every label" {
    counts = @splat(0);
    for (0..4000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzTarget(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c < 20) {
        std.debug.print("reach: label {t} hit {d}× in 4000 seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), c });
        return error.HarnessDoesNotReach;
    };
}
