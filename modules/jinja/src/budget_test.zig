// SPDX-License-Identifier: MIT
//! `Options.max_steps` (SPEC §6.4). The exact counts are summed by hand from
//! the unit's definition, not read off a run. No reference output here: the
//! role is minijinja's fuel, whose numbers are its own instruction set's.

const std = @import("std");
const root = @import("root.zig");

const testing = std.testing;
const Value = root.Value;
const Diagnostic = root.Diagnostic;

const empty: Value = .{ .map = .{ .pairs = &.{} } };

const parts = [_]root.MapLoader.Entry{
    .{ .name = "burn", .source = "{% for i in range(1000) %}{% endfor %}" },
    .{ .name = "row", .source = "{% for x in xs %}.{% endfor %}" },
    .{ .name = "lib", .source = "{% for x in xs %}{% endfor %}{% macro m() %}ok{% endmacro %}" },
    .{ .name = "base", .source = "{% block b %}base{% endblock %}" },
};

/// `source` rendered with `max` steps over `xs` (1000 integers).
fn run(source: []const u8, max: ?u64, diag: ?*Diagnostic) root.Error![]u8 {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const xs = try a.alloc(Value, 1000);
    for (xs, 0..) |*x, i| x.* = .{ .integer = @intCast(i) };
    const pairs = [_]root.Pair{.{ .key = Value.str("xs"), .value = .{ .list = xs } }};
    var map: root.MapLoader = .{ .entries = &parts };
    var env = try root.Environment.initWithLoader(testing.allocator, .{ .max_steps = max }, map.loader());
    defer env.deinit();
    return env.renderAlloc(testing.allocator, source, .{ .map = .{ .pairs = &pairs } }, diag);
}

fn expectSteps(source: []const u8, steps: u64, expected: []const u8) !void {
    var diag: Diagnostic = .{};
    const out = try run(source, steps, &diag);
    defer testing.allocator.free(out);
    try testing.expectEqualStrings(expected, out);
    try testing.expectEqual(steps, diag.steps);
    try testing.expectError(error.StepBudgetExceeded, run(source, steps - 1, &diag));
    try testing.expectEqual(steps - 1, diag.steps);
}

fn expectExhausted(source: []const u8, max: u64) !void {
    var diag: Diagnostic = .{};
    try testing.expectError(error.StepBudgetExceeded, run(source, max, &diag));
    try testing.expectEqual(max, diag.steps);
    try testing.expect(std.mem.find(u8, diag.message(), "max_steps") != null);
}

test "exact step count of a loop" {
    // `for` statement 1; the `range` call 1 and its literal 1; the list of 3
    // items 3; per iteration: the iteration 1, the output statement 1, the
    // name 1.
    try expectSteps("{% for i in range(3) %}{{ i }}{% endfor %}", 1 + 2 + 3 + 3 * 3, "012");
}

test "exact step count of text" {
    // `set` 1; `*` and its two literals 3; 640 bytes built 10. Output
    // statement 1; filter expression 1 and its input 1; the filter applied 1,
    // 640 bytes read 10, 640 bytes of result 10, 640 bytes written 10.
    const big: []const u8 = &@as([640]u8, @splat('A'));
    try expectSteps("{% set x = 'a' * 640 %}{{ x|upper }}", 1 + 3 + 10 + 3 + 1 + 10 + 10 + 10, big);
}

test "nested loops over two large ranges end at once" {
    var diag: Diagnostic = .{};
    try testing.expectError(error.StepBudgetExceeded, run(
        "{% for i in range(4000000) %}{% for j in range(4000000) %}{% endfor %}{% endfor %}",
        1_000_000,
        &diag,
    ));
    // Within the budget the first list is built, the second does not fit.
    try testing.expectError(error.StepBudgetExceeded, run(
        "{% for i in range(4000000) %}{% for j in range(4000000) %}{% endfor %}{% endfor %}",
        5_000_000,
        &diag,
    ));
}

test "the budget runs out inside every kind of block" {
    const body = "{% for x in xs %}.{% endfor %}";
    const cases = [_][]const u8{
        body,
        "{% for o in [1] %}" ++ body ++ "{% endfor %}",
        "{% for x in xs if x > 0 %}{% endfor %}",
        "{% if true %}" ++ body ++ "{% endif %}",
        "{% set s %}" ++ body ++ "{% endset %}",
        "{% filter upper %}" ++ body ++ "{% endfilter %}",
        "{% with %}" ++ body ++ "{% endwith %}",
        "{% autoescape true %}" ++ body ++ "{% endautoescape %}",
        "{% block b %}" ++ body ++ "{% endblock %}",
        "{% block b %}" ++ body ++ "{% endblock %}{{ self.b() }}",
        "{% macro m() %}" ++ body ++ "{% endmacro %}{{ m() }}",
        "{% macro m() %}{{ caller() }}{% endmacro %}{% call m() %}" ++ body ++ "{% endcall %}",
        "{% for n in [[1]] recursive %}{% if n is sequence %}{{ loop(n) }}{% else %}" ++ body ++ "{% endif %}{% endfor %}",
        "{% include 'row' %}",
        "{% include ['missing', 'burn'] ignore missing %}",
        "{% import 'lib' as l with context %}{{ l.m() }}",
        "{% from 'lib' import m with context %}{{ m() }}",
        "{% extends 'base' %}{% block b %}{{ super() }}" ++ body ++ "{% endblock %}",
        "{% do xs|map('string')|join %}",
        "{{ xs|select('odd')|list|length }}",
        "{{ xs|sum }}",
        "{{ xs|sort|first }}",
        "{% for x in range(100) %}{% if xs == xs %}{% endif %}{% endfor %}",
        "{% for x in range(100) %}{% if 5000 in xs %}{% endif %}{% endfor %}",
        "{% for x in range(100) %}{{ xs.count(1) }}{% endfor %}",
        "{% for x in range(100) %}{{ xs[1:]|length }}{% endfor %}",
        "{% for x in range(100) %}{% set s = 'abc' * 1000 %}{% endfor %}",
        "{% for x in range(100) %}{% set s = [0] * 100 %}{% endfor %}",
    };
    for (cases) |source| {
        var diag: Diagnostic = .{};
        const free = try run(source, null, &diag);
        defer testing.allocator.free(free);
        try testing.expectEqual(@as(u64, 0), diag.steps);
        const counted = try run(source, 10_000_000, &diag);
        defer testing.allocator.free(counted);
        try testing.expectEqualStrings(free, counted);
        errdefer std.debug.print("case: {s} ({d} steps)\n", .{ source, diag.steps });
        try testing.expect(diag.steps > 500);
        try expectExhausted(source, 500);
    }
}

test "the template cannot swallow an exhausted budget" {
    try expectExhausted("{{ (xs|join)|default('x') }}", 100);
    try expectExhausted("{% include 'burn' ignore missing %}after", 100);
    try expectExhausted("{% for x in xs %}{% endfor %}{{ u|default('x') }}", 100);
}

fn swallow(_: ?*anyopaque, ctx: *root.FilterCtx, args: root.FilterArgs) root.FilterError!Value {
    _ = ctx.call(args.pos[0], .{ .pos = &.{}, .kw = &.{} }) catch {};
    return Value.str("fine");
}

test "a host function that catches the error does not save the render" {
    var env = try root.Environment.init(testing.allocator, .{ .max_steps = 100 });
    defer env.deinit();
    try env.addFunction("swallow", swallow, null);
    var diag: Diagnostic = .{};
    // Nothing after the call takes a step of its own: the flag alone says no.
    try testing.expectError(error.StepBudgetExceeded, env.renderAlloc(testing.allocator,
        \\{% macro m() %}{% for i in range(90) %}{% endfor %}{% endmacro %}{{ swallow(m) }}
    , empty, &diag));
}

test "a structure that shares itself ends with the budget" {
    // 2^41 comparisons without one: each level holds the one below twice.
    try expectExhausted(
        "{% set a = namespace(v=[1]) %}{% for i in range(40) %}{% set a.v = [a.v, a.v] %}{% endfor %}{{ a.v == a.v }}",
        100_000,
    );
}

test "strip takes characters away in one pass, however many it is given" {
    // Text and characters of 3 200 000 octets each: 10^13 comparisons if every
    // octet is looked for in the other text.
    const source =
        \\{% set a = 'a' * 3200000 %}{% set c = 'b' * 3200000 ~ 'aé' %}
        \\{{ a|trim(c)|length }},{{ a.strip(c)|length }},{{ a.lstrip(c)|length }},{{ a.rstrip(c)|length }}
    ;
    const out = try run(source, 2_000_000, null);
    defer testing.allocator.free(out);
    try testing.expectEqualStrings("\n0,0,0,0", out);
}

test "filters that match items against each other pay for matching mappings" {
    // A mapping of 640 keys: 640 * 640 / 64 = 6400 steps each time it is matched.
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const pairs = try a.alloc(root.Pair, 640);
    for (pairs, 0..) |*p, i| p.* = .{ .key = .{ .integer = @intCast(i) }, .value = .{ .integer = 0 } };
    const m: Value = .{ .map = .{ .pairs = pairs } };
    const ctx = [_]root.Pair{.{ .key = Value.str("m"), .value = m }};
    for ([_][]const u8{ "{{ [m, m]|unique|list|length }}", "{{ [m, m]|length }}" }, [_]bool{ true, false }) |source, dear| {
        var env = try root.Environment.init(testing.allocator, .{ .max_steps = 1_000_000 });
        defer env.deinit();
        var diag: Diagnostic = .{};
        const out = try env.renderAlloc(testing.allocator, source, .{ .map = .{ .pairs = &ctx } }, &diag);
        defer testing.allocator.free(out);
        try testing.expectEqual(dear, diag.steps >= 2 * 6400);
    }
}
