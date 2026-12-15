// SPDX-License-Identifier: MIT
//! Mutation-audit tests (2026-12-15) for the inheritance-chain and scope code of eb66494cf: the prelude pass of a child
//! template, the chain a macro or a recursive loop carries, `self` objects and captured blocks. Every expected string
//! was produced by the reference (Jinja2 3.1.6, `DictLoader`), never by this module.

const std = @import("std");
const testing = std.testing;
const jinja = @import("root.zig");

const Tpl = jinja.MapLoader.Entry;

fn expectRender(tpls: []const Tpl, main: []const u8, want: []const u8) !void {
    return expectRenderOpts(.{}, tpls, main, want);
}

fn expectRenderOpts(opts: jinja.Options, tpls: []const Tpl, main: []const u8, want: []const u8) !void {
    const gpa = testing.allocator;
    var map: jinja.MapLoader = .{ .entries = tpls };
    var env = try jinja.Environment.initWithLoader(gpa, opts, map.loader());
    defer env.deinit();
    const out = try env.renderAlloc(gpa, main, .{ .map = .{ .pairs = &.{} } }, null);
    defer gpa.free(out);
    try testing.expectEqualStrings(want, out);
}

test "a block of a child template does not run during the child's own top-level pass (Jinja2 3.1.6: '[1]')" {
    try expectRender(
        &.{.{ .name = "p", .source = "[{% block b %}{% endblock %}]" }},
        "{% set ns = namespace(n=0) %}{% extends 'p' %}{% block b %}{% set ns.n = ns.n + 1 %}{{ ns.n }}{% endblock %}",
        "[1]",
    );
}

test "a middle template's text before its own extends is printed (Jinja2 3.1.6: 'PREC' and 'PRE[a]')" {
    try expectRender(&.{
        .{ .name = "b", .source = "PRE{% extends 'c' %}" },
        .{ .name = "c", .source = "C" },
    }, "{% extends 'b' %}", "PREC");
    try expectRender(&.{
        .{ .name = "b", .source = "PRE{% extends 'c' %}" },
        .{ .name = "c", .source = "[{% block x %}c{% endblock %}]" },
    }, "{% extends 'b' %}{% block x %}a{% endblock %}", "PRE[a]");
}

test "an include from a child's top level whose extends sits in an untaken branch takes no parent (Jinja2 3.1.6: 'XYP')" {
    try expectRender(&.{
        .{ .name = "p", .source = "P" },
        .{ .name = "x", .source = "X{% if false %}{% extends 'q' %}{% endif %}Y" },
        .{ .name = "q", .source = "Q" },
    }, "{% extends 'p' %}{% include 'x' %}", "XYP");
}

test "`self` built in the child's pass is rebuilt once the parent's blocks are known (Jinja2 3.1.6: 'HH')" {
    try expectRender(
        &.{.{ .name = "p", .source = "{{ self.hdr() }}{% block hdr %}H{% endblock %}" }},
        "{% extends 'p' %}{% set x = self.cb() %}{% block cb %}C{% endblock %}",
        "HH",
    );
}

test "self.name() renders a block in the template scope: no loop variable of the call site (Jinja2 3.1.6)" {
    // The reference's default Undefined prints nothing for the unseen `i`.
    try expectRenderOpts(.{ .undefined_policy = .lenient }, &.{}, "{% for i in [1,2] %}[{{ self.b() }}]{% endfor %}{% block b %}<{{ i }}>{% endblock %}", "[<>][<>]<>");
}

test "self.name() sees the render context (Jinja2 3.1.6)" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{ .x = "CTX" });
    const out = try env.renderAlloc(gpa, "{{ self.b() }}{% block b %}<{{ x }}>{% endblock %}", ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("<CTX><CTX>", out);
}

test "super() inside a block called through self starts above the definition that was found (Jinja2 3.1.6: 'Bc|Bc')" {
    try expectRender(&.{
        .{ .name = "B", .source = "{% extends 'C' %}{% block b %}B{{ super() }}{% endblock %}" },
        .{ .name = "C", .source = "{{ self.b() }}|{% block b %}c{% endblock %}" },
    }, "{% extends 'B' %}", "Bc|Bc");
}

test "a call through self leaves the block stack as it found it, so a later super() is the enclosing block's (Jinja2 3.1.6)" {
    try expectRender(
        &.{.{ .name = "P", .source = "{% block x %}Px{% endblock %}{% block y %}Py{% endblock %}" }},
        "{% extends 'P' %}{% block x %}[{{ self.y() }}]{{ super() }}{% endblock %}",
        "[Py]PxPy",
    );
}

test "a macro from an imported template does not leave its `self` behind for the caller (Jinja2 3.1.6: 'xmainmain')" {
    // The macro only takes `self` (no block call after it), so what it built is what a missing restore would leak.
    try expectRender(
        &.{.{ .name = "lib", .source = "{% macro m() %}{% set s = self %}x{% endmacro %}{% block b %}lib{% endblock %}" }},
        "{% import 'lib' as l %}{{ l.m() }}{{ self.b() }}{% block b %}main{% endblock %}",
        "xmainmain",
    );
}

test "an error inside a {% set %} block propagates (Jinja2 3.1.6 StrictUndefined raises)" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .undefined_policy = .strict });
    defer env.deinit();
    try testing.expectError(
        error.UndefinedValue,
        env.renderAlloc(gpa, "{% set x %}{{ missing }}{% endset %}after", .{ .map = .{ .pairs = &.{} } }, null),
    );
    try testing.expectError(
        error.UndefinedValue,
        env.renderAlloc(gpa, "{% filter upper %}{{ missing }}{% endfilter %}after", .{ .map = .{ .pairs = &.{} } }, null),
    );
}

test "a loop value called from another template's macro runs with the `self` of the template it was written in (Jinja2 3.1.6: 'mainlibmainmain')" {
    try expectRender(
        &.{.{ .name = "lib", .source = "{% macro walk(l, xs) %}{{ self.b() }}{{ l(xs) }}{% endmacro %}{% block b %}lib{% endblock %}" }},
        "{% import 'lib' as lib %}{% for x in [1] recursive %}{{ self.b() }}{% if x == 1 %}{{ lib.walk(loop, [2]) }}{% endif %}{% endfor %}{% block b %}main{% endblock %}",
        "mainlibmainmain",
    );
}

test "calling a loop value made in a child's top level leaves the prelude flag as it was (Jinja2 3.1.6: '[AFTER]')" {
    try expectRender(
        &.{.{ .name = "p", .source = "[{% block b %}{% endblock %}]" }},
        "{% set ns = namespace(l=none) %}{% extends 'p' %}{% for x in [1] recursive %}<{{ x }}>{% set ns.l = loop %}{% endfor %}{% block b %}{{ ns.l([3]) }}AFTER{% endblock %}",
        "[AFTER]",
    );
}

// The two tests below pin the module's own `max_output_bytes` accounting (the reference has no such cap, SPEC D13): a
// captured block and the sink of a `loop()` call are counted like output, as a macro call's sink is.
test "a {% set %} block that alone exceeds max_output_bytes is refused although it is never printed (SPEC D13)" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_output_bytes = 4 });
    defer env.deinit();
    try testing.expectError(
        error.OutputTooLarge,
        env.renderAlloc(gpa, "{% set x %}0123456789{% endset %}", .{ .map = .{ .pairs = &.{} } }, null),
    );
}

test "the output of a loop() call counts against max_output_bytes even when the caller discards it (SPEC D13)" {
    const gpa = testing.allocator;
    // The outer body prints 4 bytes, the discarded inner call 4 more (8, at the cap); one further byte is over.
    const tpl = "{% for x in [1] recursive %}abcd{% if x == 1 %}{% set r = loop([2]) %}z{% endif %}{% endfor %}";
    var tight = try jinja.Environment.init(gpa, .{ .max_output_bytes = 8 });
    defer tight.deinit();
    try testing.expectError(error.OutputTooLarge, tight.renderAlloc(gpa, tpl, .{ .map = .{ .pairs = &.{} } }, null));
    // One byte more room and it renders: the cap, not the template, is what refused it.
    var roomy = try jinja.Environment.init(gpa, .{ .max_output_bytes = 9 });
    defer roomy.deinit();
    const out = try roomy.renderAlloc(gpa, tpl, .{ .map = .{ .pairs = &.{} } }, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("abcdz", out);
}
