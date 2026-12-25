// SPDX-License-Identifier: MIT
//! Unit tests for the *API* — the parts the conformance corpus cannot reach
//! because the reference implementation has no equivalent: compile-time name
//! resolution, diagnostics, custom filters, the Zig-native context adapter and
//! the output ceiling.
//!
//! Behavioural conformance lives in `corpus.zig` + `reference_test.zig` +
//! `golden_test.zig`; nothing here re-asserts what those cover.

const std = @import("std");
const testing = std.testing;
const jinja = @import("root.zig");

fn renderWith(gpa: std.mem.Allocator, opts: jinja.Options, src: []const u8, ctx: jinja.Value) ![]u8 {
    var env = try jinja.Environment.init(gpa, opts);
    defer env.deinit();
    return env.renderAlloc(gpa, src, ctx, null);
}

test "valueFrom maps a Zig struct in field order" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{
        .name = "Gi0/1",
        .vlans = [_]u16{ 10, 20 },
        .up = true,
        .mtu = @as(?u32, null),
    });
    const out = try renderWith(gpa, .{}, "{{ name }} {{ vlans|join(',') }} {{ up }} {{ mtu }}", ctx);
    defer gpa.free(out);
    try testing.expectEqualStrings("Gi0/1 10,20 True None", out);
}

test "valueFrom keeps struct field order in the rendered mapping" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{ .d = .{ .zeta = 1, .alpha = 2 } });
    const out = try renderWith(gpa, .{}, "{{ d }}", ctx);
    defer gpa.free(out);
    try testing.expectEqualStrings("{'zeta': 1, 'alpha': 2}", out);
}

test "an unknown filter is a COMPILE error, never a render-time surprise" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.TemplateSyntaxError, env.compile("{{ x|nosuchfilter }}", &diag));
    try testing.expect(std.mem.find(u8, diag.message(), "unknown filter") != null);
}

test "an unknown test is a compile error too" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try testing.expectError(error.TemplateSyntaxError, env.compile("{% if x is nosuchtest %}{% endif %}", null));
}

test "the tags that remain unimplemented are named as such, not as typos" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    for ([_][]const u8{
        "{% trans %}hi{% endtrans %}",
    }) |src| {
        var diag: jinja.Diagnostic = .{};
        try testing.expectError(error.TemplateSyntaxError, env.compile(src, &diag));
        try testing.expect(std.mem.find(u8, diag.message(), "not implemented") != null);
    }
}

test "line statements, line comments and custom delimiters (expected strings from Jinja2 3.1.6)" {
    const gpa = testing.allocator;
    const Case = struct { src: []const u8, opts: jinja.Options, want: []const u8 };
    const ls: jinja.Options = .{ .line_statement_prefix = "#" };
    const both: jinja.Options = .{ .line_statement_prefix = "#", .line_comment_prefix = "##" };
    const erb: jinja.Options = .{ .delimiters = .{
        .block_start = "<%",
        .block_end = "%>",
        .variable_start = "<%=",
        .variable_end = "%>",
        .comment_start = "<#",
        .comment_end = "#>",
    } };
    const brk: jinja.Options = .{ .delimiters = .{
        .block_start = "[%",
        .block_end = "%]",
        .variable_start = "[[",
        .variable_end = "]]",
        .comment_start = "[#",
        .comment_end = "#]",
    } };
    for ([_]Case{
        .{ .src = "# for i in [1, 2]:\n  <{{ i }}>\n# endfor\nend", .opts = ls, .want = "  <1>\n  <2>\nend" },
        .{ .src = "a\n  # if 0\nyes\n  # else\nno\n  # endif\nz\n", .opts = ls, .want = "a\nno\nz" },
        .{ .src = "a ## comment here\nb\n## whole line\nc", .opts = .{ .line_comment_prefix = "##" }, .want = "a\nb\n\nc" },
        .{ .src = "# set d = {\n  \"a\": 1,\n  \"b\": 2}\n{{ d.b }}|x", .opts = ls, .want = "2|x" },
        .{ .src = "x # y\n# if 1\nQ\n# endif\n## c\nR\n", .opts = both, .want = "x # y\nQ\n\nR" },
        .{ .src = "# for i in [1,2]:\n{{ i }}\n# endfor\n", .opts = .{ .line_statement_prefix = "#", .trim_blocks = true }, .want = "1\n2\n" },
        .{ .src = "<% if 1 %>A<%= 'Y' %><# c #>B<% endif %> {{ z }}", .opts = erb, .want = "AYB {{ z }}" },
        .{ .src = "[[ 3 ]] [% if 3 %]a[%- endif %] {{ q }} [# c #]!", .opts = brk, .want = "3 a {{ q }} !" },
    }) |c| {
        const out = try renderWith(gpa, c.opts, c.src, .{ .map = .{ .pairs = &.{} } });
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
    // Bad delimiters are a compile error, not a guess.
    var env = try jinja.Environment.init(gpa, .{ .delimiters = .{ .block_start = "{{" } });
    defer env.deinit();
    try testing.expectError(error.TemplateSyntaxError, env.compile("x", null));
}

test "random filter and lipsum(): seeded, so the same seed renders the same text" {
    const gpa = testing.allocator;
    const ctx: jinja.Value = .{ .map = .{ .pairs = &.{} } };
    const src = "{% for i in range(6) %}{{ [10, 20, 30]|random }} {% endfor %}{{ 'ab'|random }}";
    const a = try renderWith(gpa, .{ .random_seed = 5 }, src, ctx);
    defer gpa.free(a);
    const b = try renderWith(gpa, .{ .random_seed = 5 }, src, ctx);
    defer gpa.free(b);
    try testing.expectEqualStrings(a, b);
    var it = std.mem.tokenizeScalar(u8, a, ' ');
    var n: usize = 0;
    while (it.next()) |tok| : (n += 1) {
        if (n < 6) try testing.expect(std.mem.eql(u8, tok, "10") or std.mem.eql(u8, tok, "20") or std.mem.eql(u8, tok, "30"));
    }
    try testing.expect(a[a.len - 1] == 'a' or a[a.len - 1] == 'b');
    // An empty sequence is undefined, as in the reference (an error under .strict).
    try testing.expectError(error.UndefinedValue, renderWith(gpa, .{}, "{{ []|random }}", ctx));
    const l = try renderWith(gpa, .{ .autoescape = true }, "{{ lipsum(2, min=3, max=6) }}|{{ lipsum(1, false, 4, 5) }}", ctx);
    defer gpa.free(l);
    try testing.expect(std.mem.startsWith(u8, l, "<p>"));
    try testing.expect(std.mem.count(u8, l, "<p>") == 2 and std.mem.count(u8, l, "</p>") == 2);
    try testing.expectError(error.BadArgument, renderWith(gpa, .{}, "{{ lipsum(1, true, 5, 5) }}", ctx));
}

test "urlize: byte-identical with Jinja2 3.1.6 on a set of inputs" {
    const gpa = testing.allocator;
    const Case = struct { tpl: []const u8, t: []const u8, want: []const u8 };
    for ([_]Case{
        .{ .tpl = "{{ t|urlize }}", .t = "Visit https://example.com/a?b=1&c=2, or www.example.org. Mail bob@example.com or mailto:x@y.org (see http://a.b/c_(d)).", .want = "Visit <a href=\"https://example.com/a?b=1&amp;c=2\" rel=\"noopener\">https://example.com/a?b=1&amp;c=2</a>, or <a href=\"https://www.example.org\" rel=\"noopener\">www.example.org</a>. Mail <a href=\"mailto:bob@example.com\">bob@example.com</a> or <a href=\"mailto:x@y.org\">x@y.org</a> (see http://a.b/c_(d))." },
        .{ .tpl = "{{ t|urlize }}", .t = "(http://x.org/p) <https://foo.io> &lt;www.q.com&gt;", .want = "(<a href=\"http://x.org/p\" rel=\"noopener\">http://x.org/p</a>) &lt;<a href=\"https://foo.io\" rel=\"noopener\">https://foo.io</a>&gt; &amp;lt;www.q.com&amp;gt;" },
        .{ .tpl = "{{ t|urlize }}", .t = "example.com foo.example.net/path#frag 10.0.0.1 http://192.168.1.1:8080/x http://[2001:db8::1]/z", .want = "<a href=\"https://example.com\" rel=\"noopener\">example.com</a> <a href=\"https://foo.example.net/path#frag\" rel=\"noopener\">foo.example.net/path#frag</a> 10.0.0.1 <a href=\"http://192.168.1.1:8080/x\" rel=\"noopener\">http://192.168.1.1:8080/x</a> <a href=\"http://[2001:db8::1]/z\" rel=\"noopener\">http://[2001:db8::1]/z</a>" },
        .{ .tpl = "{{ t|urlize }}", .t = "plain text, no links @a@b bob@@x.com a@b a@b.c ftp://x.org", .want = "plain text, no links @a@b <a href=\"mailto:bob@@x.com\">bob@@x.com</a> a@b <a href=\"mailto:a@b.c\">a@b.c</a> ftp://x.org" },
        .{ .tpl = "{{ t|urlize }}", .t = "x\n\nwww.com tail.", .want = "x\n\n<a href=\"https://www.com\" rel=\"noopener\">www.com</a> tail." },
        .{ .tpl = "{{ t|urlize }}", .t = "<b>bold</b> http://x.org/?a=<b>", .want = "&lt;b&gt;bold&lt;/b&gt; <a href=\"http://x.org/?a=&lt;b&gt;\" rel=\"noopener\">http://x.org/?a=&lt;b&gt;</a>" },
        .{ .tpl = "{{ t|urlize(20, true, \"_blank\", \"ext\") }}", .t = "Visit https://example.com/a?b=1&c=2, or www.example.org.", .want = "Visit <a href=\"https://example.com/a?b=1&amp;c=2\" rel=\"ext nofollow noopener\" target=\"_blank\">https://example.com/...</a>, or <a href=\"https://www.example.org\" rel=\"ext nofollow noopener\" target=\"_blank\">www.example.org</a>." },
        .{ .tpl = "{{ t|urlize(extra_schemes=[\"tel:\",\"ftp://\"]) }}", .t = "call tel:123 now ftp://x.org/f tel:", .want = "call <a href=\"tel:123\" rel=\"noopener\">tel:123</a> now <a href=\"ftp://x.org/f\" rel=\"noopener\">ftp://x.org/f</a> tel:" },
        .{ .tpl = "{{ t|urlize }}", .t = "http://example.com/a.b.c) www.x.org/(a)). a.com, b.org; http://[::1]:99/ http://[1:2:3:4:5:6:7:8]/", .want = "<a href=\"http://example.com/a.b.c\" rel=\"noopener\">http://example.com/a.b.c</a>) <a href=\"https://www.x.org/(a)\" rel=\"noopener\">www.x.org/(a)</a>). a.com, b.org; <a href=\"http://[::1]:99/\" rel=\"noopener\">http://[::1]:99/</a> <a href=\"http://[1:2:3:4:5:6:7:8]/\" rel=\"noopener\">http://[1:2:3:4:5:6:7:8]/</a>" },
        .{ .tpl = "{{ t|urlize }}", .t = "https://xn--bcher-kva.example/ foo.xn--p1ai/ ab.cd.com/ a.com:123456 a.com:12345/x", .want = "<a href=\"https://xn--bcher-kva.example/\" rel=\"noopener\">https://xn--bcher-kva.example/</a> foo.xn--p1ai/ <a href=\"https://ab.cd.com/\" rel=\"noopener\">ab.cd.com/</a> a.com:123456 a.com:12345/x" },
    }) |c| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const ctx = try jinja.valueFrom(arena.allocator(), .{ .t = c.t });
        const out = try renderWith(gpa, .{}, c.tpl, ctx);
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
}

test "pprint: byte-identical with Jinja2 3.1.6 (Python 3.14 pprint.pformat)" {
    const gpa = testing.allocator;
    const Case = struct { tpl: []const u8, want: []const u8 };
    for ([_]Case{
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ {'z':1,'a':[1,2,3],'m':{'k':'v'}}|pprint }}", .want = "{'a': [1, 2, 3], 'm': {'k': 'v'}, 'z': 1}" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ range(40)|list|pprint }}", .want = "[0,\n 1,\n 2,\n 3,\n 4,\n 5,\n 6,\n 7,\n 8,\n 9,\n 10,\n 11,\n 12,\n 13,\n 14,\n 15,\n 16,\n 17,\n 18,\n 19,\n 20,\n 21,\n 22,\n 23,\n 24,\n 25,\n 26,\n 27,\n 28,\n 29,\n 30,\n 31,\n 32,\n 33,\n 34,\n 35,\n 36,\n 37,\n 38,\n 39]" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ long|pprint }}", .want = "('The quick brown fox jumps over the lazy dog and keeps running through the '\n 'forest until night falls over everything')" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ [long, long]|pprint }}", .want = "['The quick brown fox jumps over the lazy dog and keeps running through the '\n 'forest until night falls over everything',\n 'The quick brown fox jumps over the lazy dog and keeps running through the '\n 'forest until night falls over everything']" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ {'text': long ~ ' ' ~ long, 'n': none, 'f': 1.5, 'b': true}|pprint }}", .want = "{'b': True,\n 'f': 1.5,\n 'n': None,\n 'text': 'The quick brown fox jumps over the lazy dog and keeps running '\n         'through the forest until night falls over everything The quick brown '\n         'fox jumps over the lazy dog and keeps running through the forest '\n         'until night falls over everything'}" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ ('line one\\nline two ' ~ long ~ '\\nthree')|pprint }}", .want = "('line one\\n'\n 'line two The quick brown fox jumps over the lazy dog and keeps running '\n 'through the forest until night falls over everything\\n'\n 'three')" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ {'b':1,'a':2,1:3,'c':{'y':long,'x':[long]}}|pprint }}", .want = "{1: 3,\n 'a': 2,\n 'b': 1,\n 'c': {'x': ['The quick brown fox jumps over the lazy dog and keeps running '\n             'through the forest until night falls over everything'],\n       'y': 'The quick brown fox jumps over the lazy dog and keeps running '\n            'through the forest until night falls over everything'}}" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ ['é'*40, 'ñ'*50]|pprint }}", .want = "['éééééééééééééééééééééééééééééééééééééééé',\n 'ññññññññññññññññññññññññññññññññññññññññññññññññññ']" },
        .{ .tpl = "{% set long = \"The quick brown fox jumps over the lazy dog and keeps running through the forest until night falls over everything\" %}{{ ''|pprint }}{{ []|pprint }}{{ {}|pprint }}{{ 'short'|pprint }}{{ [1,'a',none,2.5]|pprint }}", .want = "''[]{}'short'[1, 'a', None, 2.5]" },
    }) |c| {
        const out = try renderWith(gpa, .{}, c.tpl, .{ .map = .{ .pairs = &.{} } });
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
}

test "super.super() reaches two definitions up (expected string from Jinja2 3.1.6)" {
    const gpa = testing.allocator;
    var map: jinja.MapLoader = .{ .entries = &.{
        .{ .name = "base", .source = "[{% block b %}A{% endblock %}]" },
        .{ .name = "mid", .source = "{% extends 'base' %}{% block b %}M{{ super() }}{% endblock %}" },
        .{ .name = "leaf", .source = "{% extends 'mid' %}{% block b %}L{{ super.super() }}|{{ super() }}{% endblock %}" },
        .{ .name = "leaf3", .source = "{% extends 'mid' %}{% block b %}{{ super.super.super() }}{% endblock %}" },
    } };
    var env = try jinja.Environment.initWithLoader(gpa, .{}, map.loader());
    defer env.deinit();
    const out = try env.renderAlloc(gpa, "{% extends 'leaf' %}", .{ .map = .{ .pairs = &.{} } }, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("[LA|MA]", out);
    // Three levels up from a block that has two parents: no such definition.
    try testing.expectError(error.BlockError, env.renderAlloc(gpa, "{% extends 'leaf3' %}", .{ .map = .{ .pairs = &.{} } }, null));
}

test "autoescape block: a per-region switch, as the reference (expected strings from Jinja2 3.1.6)" {
    const gpa = testing.allocator;
    const Case = struct { src: []const u8, ae: bool, want: []const u8 };
    for ([_]Case{
        .{ .src = "{% autoescape true %}{{ '<a>' }}{% endautoescape %}|{{ '<a>' }}", .ae = false, .want = "&lt;a&gt;|<a>" },
        .{ .src = "{% autoescape false %}{{ '<b>' }}{% endautoescape %}|{{ '<b>' }}", .ae = true, .want = "<b>|&lt;b&gt;" },
        // A macro defined outside keeps the environment's setting ...
        .{ .src = "{% macro m() %}{{ '<m>' }}{% endmacro %}{% autoescape true %}{{ m() }}{{ '<n>' }}{% endautoescape %}", .ae = false, .want = "<m>&lt;n&gt;" },
        .{ .src = "{% macro m() %}{{ '<m>' }}{% endmacro %}{% autoescape false %}{{ m() }}{% endautoescape %}", .ae = true, .want = "&lt;m&gt;" },
        // ... one defined inside follows the caller's.
        .{ .src = "{% autoescape true %}{% macro m() %}{{ '<m>' }}{% endmacro %}{{ m() }}{% endautoescape %}", .ae = false, .want = "&lt;m&gt;" },
        .{ .src = "{% autoescape true %}{% autoescape false %}{{ '<a>' }}{% endautoescape %}{{ '<b>' }}{% endautoescape %}", .ae = false, .want = "<a>&lt;b&gt;" },
        .{ .src = "{% autoescape true %}{% for i in [1,2] %}{{ '<x>' ~ i }}{% endfor %}{% endautoescape %}", .ae = false, .want = "&lt;x&gt;1&lt;x&gt;2" },
        .{ .src = "{% autoescape true %}{% set s %}<i>{% endset %}{{ s }}{{ s|safe }}{% endautoescape %}", .ae = false, .want = "<i><i>" },
        // The truth value of a run-time expression decides.
        .{ .src = "{% set a = 1 %}{% autoescape a %}{{ v }}{% endautoescape %}", .ae = false, .want = "&lt;a&gt;" },
        .{ .src = "{% set a = 0 %}{% autoescape a %}{{ v }}{% endautoescape %}", .ae = true, .want = "<a>" },
    }) |c| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const ctx = try jinja.valueFrom(arena.allocator(), .{ .v = "<a>" });
        const out = try renderWith(gpa, .{ .autoescape = c.ae }, c.src, ctx);
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
}

test "a composition tag without a loader is a named error, not a silent nothing" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    for ([_][]const u8{
        "{% include 'x' %}",
        "{% import 'x' as m %}",
        "{% extends 'x' %}{% block b %}{% endblock %}",
    }) |src| {
        var diag: jinja.Diagnostic = .{};
        const r = env.renderAlloc(gpa, src, .{ .map = .{ .pairs = &.{} } }, &diag);
        try testing.expectError(error.NoLoader, r);
        try testing.expect(std.mem.find(u8, diag.message(), "no loader") != null);
    }
}

test "diagnostics carry the line the problem is on" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.TemplateSyntaxError, env.compile("a\nb\n{% wat %}\n", &diag));
    try testing.expectEqual(@as(usize, 3), diag.line);
}

test "a render-time diagnostic names the undefined variable" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    var tmpl = try env.compile("x\n{{ missing }}", null);
    defer tmpl.deinit();
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.UndefinedValue, tmpl.render(gpa, .{ .map = .{ .pairs = &.{} } }, &diag));
    try testing.expect(std.mem.find(u8, diag.message(), "missing") != null);
}

test "strict is the default undefined policy" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try testing.expectError(
        error.UndefinedValue,
        env.renderAlloc(gpa, "{{ nope }}", .{ .map = .{ .pairs = &.{} } }, null),
    );
}

test "a caller can register its own filter and test" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFilter("netmask", struct {
        fn f(ctx: *jinja.FilterCtx, input: jinja.Value, args: jinja.FilterArgs) jinja.FilterError!jinja.Value {
            _ = args;
            const bits = switch (input) {
                .integer => |i| i,
                else => return error.TypeMismatch,
            };
            const mask: u32 = if (bits == 0) 0 else @truncate(~@as(u64, 0) << @intCast(32 - bits));
            const s = try ctx.arena.print("{d}.{d}.{d}.{d}", .{
                (mask >> 24) & 0xff, (mask >> 16) & 0xff, (mask >> 8) & 0xff, mask & 0xff,
            });
            return jinja.Value.str(s);
        }
    }.f);
    try env.addTest("private", struct {
        fn f(ctx: *jinja.FilterCtx, input: jinja.Value, args: jinja.FilterArgs) jinja.FilterError!bool {
            _ = args;
            const s = try ctx.toStr(input);
            return std.mem.startsWith(u8, s, "10.") or std.mem.startsWith(u8, s, "192.168.");
        }
    }.f);

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{ .bits = 24, .addr = "10.1.2.3" });
    const out = try env.renderAlloc(gpa, "{{ bits|netmask }} {{ addr is private }}", ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("255.255.255.0 True", out);
}

test "a compiled template is reusable across renders" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    var tmpl = try env.compile("{{ n }}", null);
    defer tmpl.deinit();

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    for ([_]i64{ 1, 2, 3 }) |n| {
        const ctx = try jinja.valueFrom(arena.allocator(), .{ .n = n });
        const out = try tmpl.render(gpa, ctx, null);
        defer gpa.free(out);
        var buf: [8]u8 = undefined;
        try testing.expectEqualStrings(try std.mem.print(&buf, "{d}", .{n}), out);
    }
}

test "renderTo writes into a caller-owned writer" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    var tmpl = try env.compile("hello {{ who }}", null);
    defer tmpl.deinit();

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{ .who = "world" });

    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try tmpl.renderTo(gpa, &w, ctx, null);
    try testing.expectEqualStrings("hello world", w.buffered());
}

test "a runaway render hits the output ceiling instead of the machine" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_output_bytes = 1024 });
    defer env.deinit();
    try testing.expectError(
        error.OutputTooLarge,
        env.renderAlloc(gpa, "{% for i in range(100000) %}xxxxxxxxxx{% endfor %}", .{ .map = .{ .pairs = &.{} } }, null),
    );
}

test "range() refuses an absurd request rather than allocating it" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try testing.expectError(
        error.OutOfRange,
        env.renderAlloc(gpa, "{{ range(100000000)|length }}", .{ .map = .{ .pairs = &.{} } }, null),
    );
}

test "the one-shot helper works with default options" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{ .x = 1 });
    const out = try jinja.renderAlloc(gpa, "x={{ x }}", ctx, .{}, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("x=1", out);
}

test "valueFromJson preserves object order" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed = try std.json.parseFromSlice(std.json.Value, a, "{\"z\":1,\"a\":2,\"m\":3}", .{});
    const ctx = try jinja.valueFromJson(a, parsed.value);
    const out = try renderWith(gpa, .{}, "{% for k in ctx %}{{ k }}{% endfor %}", .{ .map = .{ .pairs = &.{
        .{ .key = jinja.Value.str("ctx"), .value = ctx },
    } } });
    defer gpa.free(out);
    try testing.expectEqualStrings("zam", out);
}

test "an unterminated tag is rejected rather than swallowing the rest" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    for ([_][]const u8{
        "{{ 1 + }}",
        "{{ unclosed",
        "{% if true %}no end",
        "{# unclosed comment",
        "{% raw %}no end",
        "{{ 'unterminated }}",
    }) |src| {
        try testing.expectError(error.TemplateSyntaxError, env.compile(src, null));
    }
}

test "a macro in an imported template can use a filter the CALLER registered" {
    // The brief's sharpest composition question: loaded templates are compiled
    // against the same environment, so a custom filter registered before
    // compilation is available inside a template the loader supplies later.
    const gpa = testing.allocator;
    var map: jinja.MapLoader = .{ .entries = &.{
        .{ .name = "macros", .source = "{% macro cidr(a, b) %}{{ a }}/{{ b|netbits }}{% endmacro %}" },
    } };
    var env = try jinja.Environment.initWithLoader(gpa, .{}, map.loader());
    defer env.deinit();
    try env.addFilter("netbits", struct {
        fn f(ctx: *jinja.FilterCtx, input: jinja.Value, args: jinja.FilterArgs) jinja.FilterError!jinja.Value {
            _ = ctx;
            _ = args;
            const s = switch (input) {
                .string => |x| x.bytes,
                else => return error.TypeMismatch,
            };
            var bits: i64 = 0;
            var it = std.mem.splitScalar(u8, s, '.');
            while (it.next()) |octet| {
                const v = std.fmt.parseInt(u8, octet, 10) catch return error.BadArgument;
                bits += @popCount(v);
            }
            return .{ .integer = bits };
        }
    }.f);

    const out = try env.renderAlloc(
        gpa,
        "{% import 'macros' as m %}{{ m.cidr('10.0.0.0', '255.255.255.0') }}",
        .{ .map = .{ .pairs = &.{} } },
        null,
    );
    defer gpa.free(out);
    try testing.expectEqualStrings("10.0.0.0/24", out);
}

test "an unknown filter inside a LOADED template is still a resolution error" {
    // Part 1 resolves filter names when the entry template compiles. A loaded
    // template compiles when it is first reached, so the same guarantee holds
    // — just later, and it must not degrade into a render-time surprise with no
    // explanation.
    const gpa = testing.allocator;
    var map: jinja.MapLoader = .{ .entries = &.{.{ .name = "bad", .source = "{{ x|nosuchfilter }}" }} };
    var env = try jinja.Environment.initWithLoader(gpa, .{}, map.loader());
    defer env.deinit();

    var diag: jinja.Diagnostic = .{};
    try testing.expectError(
        error.TemplateSyntaxError,
        env.renderAlloc(gpa, "{% include 'bad' %}", .{ .map = .{ .pairs = &.{} } }, &diag),
    );
    try testing.expect(std.mem.find(u8, diag.message(), "bad") != null);
    try testing.expect(std.mem.find(u8, diag.message(), "unknown filter") != null);
}

test "a Template stays immutable across renders that load other templates" {
    // The loader deliberately does NOT let the Environment cache compiled
    // templates: that would need a mutable environment at render time and
    // would cost the thread-safety Part 1 established. Caching is per render,
    // so two renders of the same Template are independent.
    const gpa = testing.allocator;
    var map: jinja.MapLoader = .{ .entries = &.{.{ .name = "row", .source = "<{{ n }}>" }} };
    var env = try jinja.Environment.initWithLoader(gpa, .{}, map.loader());
    defer env.deinit();

    var tmpl = try env.compile("{% include 'row' %}{% include 'row' %}", null);
    defer tmpl.deinit();

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    for ([_]i64{ 1, 2 }) |n| {
        const ctx = try jinja.valueFrom(arena.allocator(), .{ .n = n });
        const out = try tmpl.render(gpa, ctx, null);
        defer gpa.free(out);
        var buf: [16]u8 = undefined;
        try testing.expectEqualStrings(try std.mem.print(&buf, "<{d}><{d}>", .{ n, n }), out);
    }
}

test "autoescape: context data cannot reach the output unescaped without |safe" {
    // The property the whole autoescape design rests on, asserted directly
    // rather than as a byte comparison: `|safe` is the ONLY way a template
    // spells "emit these bytes raw". It was false. `markupAware` re-marked a
    // filter result as markup whenever the INPUT was markup, and `replace`
    // spliced its `new` argument in without escaping it — so any template that
    // produced markup by construction leaked. `{% filter %}` and `{% set %}`
    // block bodies are markup by construction under autoescape
    // (`render.zig:310`, `:324`), which makes the first two templates below a
    // bypass in a template that never writes `|safe` at all.
    //
    // Not one of these templates has a literal `<` in its text, so any `<` in
    // the output came from the context. The reference (Jinja2 3.1.6) renders
    // every one of them escaped; `corpus.zig`'s `escape_replace_*` cases pin
    // the exact bytes against it.
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{
        .s = "q x q",
        .evil = "<script>alert(1)</script>",
    });

    const Case = struct { src: []const u8, escaped: []const u8 };
    for ([_]Case{
        .{ .src = "{% filter replace('x', evil) %}q x q{% endfilter %}", .escaped = "&lt;script&gt;" },
        .{ .src = "{% set b %}q x q{% endset %}{{ b|replace('x', evil) }}", .escaped = "&lt;script&gt;" },
        // `|upper` runs on the markup, so the entities are uppercased too —
        // which is what the reference does (`Markup.upper()`).
        .{ .src = "{% filter replace('x', evil)|upper %}q x q{% endfilter %}", .escaped = "&LT;SCRIPT&GT;" },
        .{ .src = "{{ (s|safe)|replace('x', evil) }}", .escaped = "&lt;script&gt;" },
        .{ .src = "{{ (s|safe)|replace('x', evil)|replace('q', 'r') }}", .escaped = "&lt;script&gt;" },
        .{ .src = "{{ (s|safe).replace('x', evil) }}", .escaped = "&lt;script&gt;" },
        .{ .src = "{{ s|replace('x', evil) }}", .escaped = "&lt;script&gt;" },
        .{ .src = "{{ [s|safe]|map('replace', 'x', evil)|list|join('') }}", .escaped = "&lt;script&gt;" },
        .{ .src = "{% set b %}q x q{% endset %}{{ b|replace('x', evil, 1) }}", .escaped = "&lt;script&gt;" },
        .{ .src = "{% filter replace('x', evil)|trim %}q x q{% endfilter %}", .escaped = "&lt;script&gt;" },
    }) |c| {
        const out = try renderWith(gpa, .{ .autoescape = true }, c.src, ctx);
        defer gpa.free(out);
        if (std.mem.findScalar(u8, out, '<') != null) {
            std.debug.print("\nautoescape bypass: '{s}' rendered '{s}'\n", .{ c.src, out });
            return error.AutoescapeBypass;
        }
        if (std.mem.find(u8, out, c.escaped) == null) {
            std.debug.print("\n'{s}' rendered '{s}', which does not carry '{s}'\n", .{ c.src, out, c.escaped });
            return error.EscapedFormMissing;
        }
    }

    // The control: an argument the template explicitly marked safe still goes
    // through raw, so the check above is not just "we escape everything".
    const raw = try renderWith(gpa, .{ .autoescape = true }, "{{ (s|safe)|replace('x', evil|safe) }}", ctx);
    defer gpa.free(raw);
    try testing.expectEqualStrings("q <script>alert(1)</script> q", raw);
}

// ── unbounded work on attacker-chosen input ────────────────────────────────
//
// Templates in this module are untrusted input (see `fuzz_test.zig`'s
// docstring: a config repository, a UI field, a fleet-management API), and so
// is the context data. Both of the shapes below used to be a crash or a spin
// rather than an error.

const Parts = struct {
    pre: []const u8 = "",
    open: []const u8 = "",
    mid: []const u8 = "",
    close: []const u8 = "",
    post: []const u8 = "",
};

/// `pre ++ open*n ++ mid ++ close*n ++ post`.
fn nestedSrc(gpa: std.mem.Allocator, parts: Parts, n: usize) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    errdefer b.deinit(gpa);
    try b.appendSlice(gpa, parts.pre);
    for (0..n) |_| try b.appendSlice(gpa, parts.open);
    try b.appendSlice(gpa, parts.mid);
    for (0..n) |_| try b.appendSlice(gpa, parts.close);
    try b.appendSlice(gpa, parts.post);
    return b.toOwnedSlice(gpa);
}

const Nesting = struct {
    what: []const u8,
    parts: Parts,
    /// Deepest `n` that still compiles at `max_nesting_depth = 32`.
    fits_at_32: usize,
};

/// Every shape that recursed without a bound. The first three grow the
/// *parser's* stack; the rest are parsed by iterative loops and grow only the
/// **tree**, which `Renderer.eval` / `renderNodes` / `exprMentions` then
/// descend just as recursively — so a bound on the parser alone would have left
/// them crashing.
const nestings = [_]Nesting{
    .{ .what = "parentheses", .parts = .{ .pre = "{{ ", .open = "(", .mid = "1", .close = ")", .post = " }}" }, .fits_at_32 = 31 },
    .{ .what = "list literals", .parts = .{ .pre = "{{ ", .open = "[", .mid = "1", .close = "]", .post = " }}" }, .fits_at_32 = 31 },
    .{ .what = "unary minus", .parts = .{ .pre = "{{ ", .open = "-", .mid = "1", .post = " }}" }, .fits_at_32 = 31 },
    .{ .what = "filter chain", .parts = .{ .pre = "{{ 1", .mid = "", .close = "|string", .post = " }}" }, .fits_at_32 = 31 },
    .{ .what = "arithmetic chain", .parts = .{ .pre = "{{ 1", .mid = "", .close = "+1", .post = " }}" }, .fits_at_32 = 31 },
    .{ .what = "attribute chain", .parts = .{ .pre = "{{ x", .mid = "", .close = ".a", .post = " }}" }, .fits_at_32 = 31 },
    .{ .what = "chain inside a macro body", .parts = .{ .pre = "{% macro m() %}{{ 1", .mid = "", .close = "+1", .post = " }}{% endmacro %}" }, .fits_at_32 = 30 },
    .{ .what = "block nesting", .parts = .{ .open = "{% if 1 %}", .mid = "x", .close = "{% endif %}" }, .fits_at_32 = 15 },
    .{ .what = "elif chain", .parts = .{ .pre = "{% if 0 %}a", .mid = "", .close = "{% elif 0 %}b", .post = "{% endif %}" }, .fits_at_32 = 29 },
};

test "nesting deeper than the bound is a named error, not a stack overflow" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .undefined_policy = .lenient });
    defer env.deinit();
    for (nestings) |c| {
        // 20 000 levels: every one of these was a SIGSEGV at this depth, in
        // templates of 20–420 KB. The default bound is 256, so the answer must
        // arrive as an error long before any stack is touched.
        const src = try nestedSrc(gpa, c.parts, 20_000);
        defer gpa.free(src);
        var diag: jinja.Diagnostic = .{};
        if (env.compile(src, &diag)) |tmpl| {
            var m = tmpl;
            m.deinit();
            std.debug.print("\n{s} nested 20000 deep compiled instead of being refused\n", .{c.what});
            return error.NestingNotBounded;
        } else |e| try testing.expectEqual(error.TooDeep, e);
        // Reported like every other template error: a typed error plus a
        // diagnostic, not a panic and not a silent truncation.
        try testing.expect(std.mem.find(u8, diag.message(), "nested deeper than") != null);
    }
}

test "the nesting bound bites AT the bound, not somewhere past it" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_nesting_depth = 32, .undefined_policy = .lenient });
    defer env.deinit();
    for (nestings) |c| {
        // Exactly at the limit: compiles.
        const ok_src = try nestedSrc(gpa, c.parts, c.fits_at_32);
        defer gpa.free(ok_src);
        var ok = env.compile(ok_src, null) catch |e| {
            std.debug.print("\n{s} at n={d} was refused ({s}); the bound is off by one\n", .{ c.what, c.fits_at_32, @errorName(e) });
            return error.BoundTooTight;
        };
        ok.deinit();

        // One level past it: refused. This is the interesting case — a test at
        // ten times the cap proves only that something eventually stops.
        const bad_src = try nestedSrc(gpa, c.parts, c.fits_at_32 + 1);
        defer gpa.free(bad_src);
        if (env.compile(bad_src, null)) |tmpl| {
            var m = tmpl;
            m.deinit();
            std.debug.print("\n{s} at n={d} compiled; the bound is off by one\n", .{ c.what, c.fits_at_32 + 1 });
            return error.BoundTooLoose;
        } else |e| try testing.expectEqual(error.TooDeep, e);
    }
}

fn monotonicNs() u64 {
    var ts: std.posix.timespec = undefined;
    if (std.posix.errno(std.posix.system.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) return 0;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

test "`**` with a base of 0, 1 or -1 answers in closed form" {
    const gpa = testing.allocator;
    // Pinned against CPython/Jinja2 3.1.6 on this host, which answers each of
    // these instantly: `1 ** 500000000` = 1, `0 ** 500000000` = 0, `0 ** 0` = 1,
    // `(-1) ** 500000000` = 1, `(-1) ** 500000001` = -1.
    for ([_]struct { src: []const u8, want: []const u8 }{
        .{ .src = "{{ 1 ** 500000000 }}", .want = "1" },
        .{ .src = "{{ 1 ** 9223372036854775807 }}", .want = "1" },
        .{ .src = "{{ 0 ** 500000000 }}", .want = "0" },
        .{ .src = "{{ 0 ** 0 }}", .want = "1" },
        .{ .src = "{{ (-1) ** 500000000 }}", .want = "1" },
        .{ .src = "{{ (-1) ** 500000001 }}", .want = "-1" },
        .{ .src = "{{ (-1) ** 9223372036854775807 }}", .want = "-1" },
        // The bases that do overflow still terminate — within 63 doublings —
        // and still say so.
        .{ .src = "{{ 2 ** 62 }}", .want = "4611686018427387904" },
    }) |c| {
        const out = try renderWith(gpa, .{}, c.src, .{ .map = .{ .pairs = &.{} } });
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
    try testing.expectError(
        error.OutOfRange,
        renderWith(gpa, .{}, "{{ 2 ** 64 }}", .{ .map = .{ .pairs = &.{} } }),
    );
}

test "`**` from context data cannot spin the renderer" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    // The reachable shape: neither operand is in the template. Before the fix
    // this loop ran `b` times producing nothing, so `max_output_bytes` — the
    // only exhaustion bound SPEC §8 offers — never fired; measured at ~7 s for
    // an exponent of 500 000 000, and ~10^6 years for i64's maximum.
    const ctx = try jinja.valueFrom(arena.allocator(), .{
        .a = @as(i64, 1),
        .b = @as(i64, 1_000_000_000),
    });
    const start = monotonicNs();
    const out = try renderWith(gpa, .{}, "{{ a ** b }}", ctx);
    defer gpa.free(out);
    const elapsed = monotonicNs() - start;
    try testing.expectEqualStrings("1", out);
    // Two orders of magnitude of headroom over the fixed path (microseconds)
    // and an order of magnitude under the unfixed one (~14 s at this exponent).
    if (elapsed > 2 * std.time.ns_per_s) {
        std.debug.print("\n`{{{{ a ** b }}}}` with b=1e9 took {d} ms\n", .{elapsed / std.time.ns_per_ms});
        return error.PowUnbounded;
    }
}

test "the one integer pair `//`, `%` and `divisibleby` cannot represent is an error, not a trap" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    // Reachable from context data alone: `@divTrunc`/`@rem`/`@mod` trap on
    // `minInt(i64) / -1`, which is a panic in Debug and a **SIGFPE** in
    // ReleaseFast — neither is catchable by a caller.
    const ctx = try jinja.valueFrom(arena.allocator(), .{
        .a = @as(i64, std.math.minInt(i64)),
        .b = @as(i64, -1),
    });
    try testing.expectError(error.OutOfRange, renderWith(gpa, .{}, "{{ a // b }}", ctx));

    // `%` and `divisibleby` have answers Python agrees with, so they render.
    {
        const out = try renderWith(gpa, .{}, "{{ a % b }}", ctx);
        defer gpa.free(out);
        try testing.expectEqualStrings("0", out);
    }
    {
        const out = try renderWith(gpa, .{}, "{{ a is divisibleby(b) }}", ctx);
        defer gpa.free(out);
        try testing.expectEqualStrings("True", out);
    }
    // The same pair reached from the template's own text, no context at all.
    try testing.expectError(
        error.OutOfRange,
        renderWith(gpa, .{}, "{{ (-9223372036854775807 - 1) // -1 }}", .{ .none = {} }),
    );
}

test "`xmlattr` refuses a key that could close the attribute" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    // Autoescape on, no `|safe` anywhere: the injection is the dict KEY, and
    // `escapeTo`'s `& < > " '` set does not touch a space or an `=`.
    inline for (.{
        "a onmouseover=alert(1) b",
        "a/b",
        "a>b",
        "a=b",
        "a\tb",
        "a\nb",
    }) |bad| {
        const attrs: []const jinja.Pair = try a.dupe(jinja.Pair, &.{.{
            .key = .{ .string = .{ .bytes = bad } },
            .value = .{ .string = .{ .bytes = "1" } },
        }});
        const ctx: jinja.Value = .{ .map = .{ .pairs = try a.dupe(jinja.Pair, &.{.{
            .key = .{ .string = .{ .bytes = "d" } },
            .value = .{ .map = .{ .pairs = attrs } },
        }}) } };
        try testing.expectError(
            error.BadArgument,
            renderWith(gpa, .{ .autoescape = true }, "<img{{ d|xmlattr }}>", ctx),
        );
    }
}

test "a value deeper than the value-depth cap is refused, not a stack overflow" {
    const gpa = testing.allocator;

    // A 103-byte template builds the value; `max_nesting_depth` bounds the
    // SOURCE tree and says nothing about this. Measured before the fix:
    // 60 000 levels rendered, 70 000 was a SIGSEGV in ReleaseFast (Debug
    // aborted at 40 000), and `{{ ns.v|length }}` on the same value answered
    // `1` in 17 ms — only printing it died.
    const src =
        \\{% set ns = namespace(v=[]) %}{% for i in range(2000) %}{% set ns.v = [ns.v] %}{% endfor %}{{ ns.v }}
    ;
    try testing.expectError(error.OutOfRange, renderWith(gpa, .{}, src, .{ .none = {} }));

    // …and through `|tojson`, which walks the same value with its own recursion.
    const as_json =
        \\{% set ns = namespace(v=[]) %}{% for i in range(2000) %}{% set ns.v = [ns.v] %}{% endfor %}{{ ns.v|tojson }}
    ;
    try testing.expectError(error.OutOfRange, renderWith(gpa, .{}, as_json, .{ .none = {} }));

    // Just inside the cap still renders, so the bound is a bound and not a ban.
    const shallow =
        \\{% set ns = namespace(v=[]) %}{% for i in range(200) %}{% set ns.v = [ns.v] %}{% endfor %}{{ ns.v|length }}
    ;
    const out = try renderWith(gpa, .{}, shallow, .{ .none = {} });
    defer gpa.free(out);
    try testing.expectEqualStrings("1", out);

    // The same depth reached the other way: pure context data through the
    // public `valueFromJson`, no template trick at all.
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const n = 2000;
    const json = try a.alloc(u8, n * 2);
    @memset(json[0..n], '[');
    @memset(json[n..], ']');
    const parsed = try std.json.parseFromSlice(std.json.Value, a, json, .{});
    try testing.expectError(error.OutOfRange, jinja.valueFromJson(a, parsed.value));
}

test "truncate keeps a spaceless prefix instead of emptying it" {
    const gpa = testing.allocator;
    // `rsplit(" ", 1)[0]` on a string with no space returns the whole string.
    // URLs, hostnames, interface names and base64 are exactly what a config
    // template truncates, and they were all silently reduced to the ellipsis.
    const cases = [_]struct { src: []const u8, want: []const u8 }{
        .{ .src = "{{ 'https://example.com/averylongpath'|truncate(20) }}", .want = "https://example.c..." },
        .{ .src = "{{ 'abcdefghijklmnop'|truncate(10) }}", .want = "abcdefg..." },
        .{ .src = "{{ 'abcdefghij'|truncate(9, false, '..', 0) }}", .want = "abcdefg.." },
        .{ .src = "{{ 'aaaaaaaaaaaaaaaaaa'|truncate(12, false, '') }}", .want = "aaaaaaaaaaaa" },
        // The vector the corpus already had still answers the same.
        .{ .src = "{{ 'the quick brown fox jumps'|truncate(15) }}", .want = "the quick..." },
    };
    for (cases) |c| {
        const out = try renderWith(gpa, .{}, c.src, .{ .none = {} });
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
}

test "an undefined numeric argument is refused, not quietly defaulted" {
    const gpa = testing.allocator;
    // The reference raises for every one of these under BOTH `Undefined` and
    // `StrictUndefined`; this module answered with the argument's default,
    // which is the silent-wrong-value failure its policy exists to prevent.
    inline for (.{
        "{{ x|int }}",
        "{{ x|float }}",
        "{{ 'a'|center(x) }}",
        "{{ 'abc'|truncate(x) }}",
        "{{ 'abc'|replace('a','b',x) }}",
        "{{ [1,2]|batch(x)|list }}",
        "{{ [1,2,3]|slice(x)|list }}",
        "{{ 'a'|indent(x) }}",
        "{{ 1.5|round(x) }}",
    }) |src| {
        try testing.expectError(
            error.UndefinedValue,
            renderWith(gpa, .{}, src, .{ .none = {} }),
        );
    }
}

test "`|int` with base 0 reads the literal's own prefix" {
    const gpa = testing.allocator;
    const cases = [_]struct { src: []const u8, want: []const u8 }{
        .{ .src = "{{ '0b101'|int(0, 0) }}", .want = "5" },
        .{ .src = "{{ '0o17'|int(0, 0) }}", .want = "15" },
        .{ .src = "{{ '0x1f'|int(0, 0) }}", .want = "31" },
        // The explicit bases keep working — the manual prefix strip is what
        // base 0 must not go through, not what base 16 must lose.
        .{ .src = "{{ '0x1f'|int(0, 16) }}", .want = "31" },
        .{ .src = "{{ '17'|int(0, 8) }}", .want = "15" },
    };
    for (cases) |c| {
        const out = try renderWith(gpa, .{}, c.src, .{ .none = {} });
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
}

test "a render's total work is bounded, not just its depth and its steps" {
    const gpa = testing.allocator;
    // 8 MiB so the test is fast; the point is that a bound exists at all.
    const opts: jinja.Options = .{ .max_render_bytes = 8 << 20 };

    // (a) Exponential macro fan-out. Depth 22 is a THIRD of `max_call_depth`,
    // so neither depth cap fires, and the output is zero bytes throughout, so
    // `max_output_bytes` never sees one. Measured before the fix: 3.8 GB.
    const fanout =
        \\{% macro m(n) %}{% if n %}{{ m(n-1) }}{{ m(n-1) }}{% endif %}{% endmacro %}{{ m(22) }}
    ;
    try testing.expectError(error.RenderBudgetExceeded, renderWith(gpa, opts, fanout, .{ .none = {} }));

    // (b) Two per-operation caps multiplied by one expression: `replace` with
    // an empty `old` inserts `new` at every codepoint gap, so the cost is
    // `len(s) × len(new)` and both operands are separately under `max_alloc`.
    const amplify = "{{ (('a' * 30000)|replace('', 'b' * 30000))|length }}";
    try testing.expectError(error.RenderBudgetExceeded, renderWith(gpa, opts, amplify, .{ .none = {} }));

    // (c) The same shape through a loop, where each step is individually legal.
    const looped = "{% for i in range(16) %}{{ ('x' * 67108000)|length }}{% endfor %}";
    try testing.expectError(error.RenderBudgetExceeded, renderWith(gpa, opts, looped, .{ .none = {} }));

    // A budget is a bound, not a ban: ordinary work still renders.
    const ok_src =
        \\{% macro m(n) %}{% if n %}{{ m(n-1) }}{{ m(n-1) }}{% endif %}x{% endmacro %}{{ m(8) }}
    ;
    const out = try renderWith(gpa, opts, ok_src, .{ .none = {} });
    defer gpa.free(out);
    try testing.expectEqual(@as(usize, 511), out.len);
}

test "F-B3: quadratic namespace-concat accumulation is bounded, not just documented" {
    const gpa = testing.allocator;
    // SPEC.md §8 names this shape explicitly: `{% set ns.s = ns.s ~ 'x' %}` is
    // O(n²) *memory* here (the reference's refcounted string is O(n)) because
    // the render arena never reclaims the discarded intermediate copies.
    // 8192 iterations of a 1-byte-per-step accumulation allocate roughly
    // sum(1..8192) ≈ 33.6 MiB in throwaway concat copies alone — comfortably
    // over an 8 MiB budget, so this is the F-B3 scenario itself, not a stand-in.
    const opts: jinja.Options = .{ .max_render_bytes = 8 << 20 };
    const src =
        \\{% set ns = namespace(s='') %}{% for i in range(8192) %}{% set ns.s = ns.s ~ 'x' %}{% endfor %}{{ ns.s|length }}
    ;
    try testing.expectError(error.RenderBudgetExceeded, renderWith(gpa, opts, src, .{ .none = {} }));

    // Sanity check the shape isn't rejected outright: a small accumulation
    // under budget still renders the accumulated length.
    const small_opts: jinja.Options = .{ .max_render_bytes = 8 << 20 };
    const small_src =
        \\{% set ns = namespace(s='') %}{% for i in range(50) %}{% set ns.s = ns.s ~ 'x' %}{% endfor %}{{ ns.s|length }}
    ;
    const out = try renderWith(gpa, small_opts, small_src, .{ .none = {} });
    defer gpa.free(out);
    try testing.expectEqualStrings("50", out);
}

test "wordcount, striptags and urlencode answer what the reference answers" {
    const gpa = testing.allocator;
    // Every expectation below was read off live Jinja2 3.1.6 on this host,
    // not from memory. SPEC.md claims everything not in a corpus case matches
    // the reference; these four did not (W2 re-audit, F-D2).
    const cases = [_]struct { src: []const u8, want: []const u8 }{
        // `\w+` runs, not whitespace-separated tokens.
        .{ .src = "{{ 'a-b-c'|wordcount }}", .want = "3" },
        .{ .src = "{{ 'foo.bar'|wordcount }}", .want = "2" },
        .{ .src = "{{ '<b>x</b>'|wordcount }}", .want = "3" },
        .{ .src = "{{ 'a_b'|wordcount }}", .want = "1" },
        .{ .src = "{{ ''|wordcount }}", .want = "0" },
        // The corpus vector still answers the same.
        .{ .src = "{{ 'a b  c\nd'|wordcount }}", .want = "4" },
        // An unterminated `<` is text, not the start of a tag that eats the rest.
        .{ .src = "{{ 'a<b'|striptags }}", .want = "a<b" },
        .{ .src = "{{ 'a<b>c'|striptags }}", .want = "ac" },
        // A mapping is query-string encoded: a space is `+`, not `%20`.
        .{ .src = "{{ {'k': 'a b'}|urlencode }}", .want = "k=a+b" },
        .{ .src = "{{ {'a b': 'c'}|urlencode }}", .want = "a+b=c" },
        .{ .src = "{{ {'k': 'a/b'}|urlencode }}", .want = "k=a%2Fb" },
        // …and an iterable of pairs is accepted, not repr'd.
        .{ .src = "{{ [('a', 'b c')]|urlencode }}", .want = "a=b+c" },
        // A bare string keeps the plain form, `/` safe and `%20` for a space.
        .{ .src = "{{ 'a b'|urlencode }}", .want = "a%20b" },
    };
    for (cases) |c| {
        const out = try renderWith(gpa, .{}, c.src, .{ .none = {} });
        defer gpa.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
}

test "small edges the reference corpus does not reach" {
    const gpa = testing.allocator;
    // Index == length is out of range (undefined), not the slot past the end.
    const out = try renderWith(gpa, .{ .undefined_policy = .lenient }, "[{{ [1, 2][2] }}|{{ [1, 2][-2] }}]", .{ .none = {} });
    defer gpa.free(out);
    try testing.expectEqualStrings("[|1]", out);
    // `truncate`'s `length >= len(end)` admits equality: nothing kept but `end`.
    const t = try renderWith(gpa, .{}, "{{ 'hello world'|truncate(3, end='...', leeway=0) }}", .{ .none = {} });
    defer gpa.free(t);
    try testing.expectEqualStrings("...", t);

    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    // A closer with nothing open, and a `\x` escape cut off by the end of input.
    try testing.expectError(error.TemplateSyntaxError, env.compile("{{ 1) }}", null));
    try testing.expectError(error.TemplateSyntaxError, env.compile("{{ '\\x4", null));
}

fn renderStr(gpa: std.mem.Allocator, src: []const u8, expect: []const u8) !void {
    const out = try renderWith(gpa, .{}, src, .{ .none = {} });
    defer gpa.free(out);
    try testing.expectEqualStrings(expect, out);
}

test "symbolic test aliases work as select/reject test names (Jinja2 3.1 TESTS table)" {
    const gpa = testing.allocator;
    try renderStr(gpa, "{{ [1,2,3,4]|select('>', 2)|join(',') }}", "3,4");
    try renderStr(gpa, "{{ [1,2,3,4]|select('>=', 2)|join(',') }}", "2,3,4");
    try renderStr(gpa, "{{ [1,2,3,4]|select('<', 3)|join(',') }}", "1,2");
    try renderStr(gpa, "{{ [1,2,3,4]|select('<=', 3)|join(',') }}", "1,2,3");
    try renderStr(gpa, "{{ [1,2,3,2]|select('==', 2)|join(',') }}", "2,2");
    try renderStr(gpa, "{{ [1,2,3,2]|select('!=', 2)|join(',') }}", "1,3");
    try renderStr(gpa, "{{ [1,2,3,4]|reject('>', 2)|join(',') }}", "1,2");
    try renderStr(gpa, "{{ [1,2,3,2]|reject('==', 2)|join(',') }}", "1,3");
    try renderStr(gpa, "{{ [1,2,3,4]|reject('<=', 3)|join(',') }}", "4");
    // the word forms keep working
    try renderStr(gpa, "{{ [1,2,3,4]|select('ge', 3)|join(',') }}{{ 3 is eq 3 }}{{ 3 is ne 3 }}{{ 3 is lt 4 }}{{ 3 is le 3 }}{{ 3 is gt 4 }}{{ 3 is ge 4 }}", "3,4TrueFalseTrueTrueFalseFalse");
}

test "a symbolic alias after `is` is a syntax error, as in Jinja2" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    for ([_][]const u8{ "{{ 3 is >= 2 }}", "{{ 3 is == 3 }}", "{{ 3 is != 3 }}", "{{ 3 is < 3 }}" }) |src|
        try testing.expectError(error.TemplateSyntaxError, env.compile(src, null));
}

test "an unknown test name in select/reject is a render error" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    for ([_][]const u8{ "{{ [1,2]|select('nosuch', 2) }}", "{{ [1,2]|reject('~~', 2) }}" }) |src| {
        const r = env.renderAlloc(gpa, src, .{ .none = {} }, null);
        if (r) |o| {
            gpa.free(o);
            return error.TestExpectedError;
        } else |_| {}
    }
}

test "the `filter` and `test` tests ask the environment" {
    const gpa = testing.allocator;
    try renderStr(gpa, "{{ 'upper' is filter }}{{ 'nosuch' is filter }}{{ 'upper' is test }}{{ 'nosuch' is test }}", "TrueFalseTrueFalse");
    try renderStr(gpa, "{{ 'odd' is test }}{{ 'filter' is test }}{{ 'test' is test }}{{ '>=' is test }}{{ 'select' is filter }}", "TrueTrueTrueTrueTrue");
    try renderStr(gpa, "{{ 'odd' is not filter }}{{ 3 is filter }}{{ none is test }}{{ [1] is filter }}", "TrueFalseFalseFalse");
    try renderStr(gpa, "{{ ['upper', 'odd', 'x']|select('filter')|join(',') }}|{{ ['upper', 'odd', 'x']|select('test')|join(',') }}", "upper|upper,odd");
}

test "`is filter` / `is test` see custom registrations" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addTest("mine", struct {
        fn f(ctx: *jinja.FilterCtx, input: jinja.Value, args: jinja.FilterArgs) jinja.FilterError!bool {
            _ = ctx;
            _ = input;
            _ = args;
            return true;
        }
    }.f);
    const out = try env.renderAlloc(gpa, "{{ 'mine' is test }}{{ 'mine' is filter }}", .{ .none = {} }, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("TrueFalse", out);
}

fn expectRendered(expected: []const u8, src: []const u8) !void {
    const out = try renderWith(testing.allocator, .{}, src, .{ .map = .{ .pairs = &.{} } });
    defer testing.allocator.free(out);
    try testing.expectEqualStrings(expected, out);
}

fn expectFails(src: []const u8) !void {
    const r = renderWith(testing.allocator, .{}, src, .{ .map = .{ .pairs = &.{} } });
    if (r) |out| {
        testing.allocator.free(out);
        return error.ExpectedFailure;
    } else |_| {}
}

test "cycler: next/current/reset as in the Jinja2 docs" {
    try expectRendered("odd even odd even odd", "{% set row_class = cycler('odd', 'even') %}{% for i in range(5) %}{{ row_class.next() }}{% if not loop.last %} {% endif %}{% endfor %}");
    try expectRendered("a|a|b|b|a|a", "{% set c = cycler('a', 'b') %}{{ c.current }}|{{ c.next() }}|{{ c.current }}|{{ c.next() }}|{{ c.current }}|{{ c.next() }}");
    try expectRendered("1 2 1 None 1", "{% set c = cycler(1, 2) %}{{ c.next() }} {{ c.next() }} {{ c.next() }} {{ c.reset() }} {{ c.next() }}");
    try expectRendered("x x x", "{% set c = cycler('x') %}{{ c.next() }} {{ c.next() }} {{ c.current }}");
}

test "cycler: separate instances do not share state; inside a loop it persists" {
    try expectRendered("a a b", "{% set c = cycler('a', 'b') %}{% set d = cycler('a', 'b') %}{{ c.next() }} {{ d.next() }} {{ c.next() }}");
    try expectRendered("a,b,a,", "{% set c = cycler('a', 'b') %}{% for i in range(3) %}{{ c.next() }},{% endfor %}");
}

test "cycler: error paths" {
    try expectFails("{{ cycler() }}");
    try expectFails("{{ cycler(a=1) }}");
    try expectFails("{% set c = cycler(1) %}{{ c() }}");
    try expectFails("{% set c = cycler(1) %}{{ c.bogus() }}");
    try expectFails("{% set c = cycler(1) %}{{ c.next(1) }}");
}

test "joiner: empty first, separator afterwards" {
    try expectRendered("a, b, c", "{% set pipe = joiner() %}{% for x in ['a','b','c'] %}{{ pipe() }}{{ x }}{% endfor %}");
    try expectRendered("a | b | c", "{% set pipe = joiner(' | ') %}{% for x in ['a','b','c'] %}{{ pipe() }}{{ x }}{% endfor %}");
    try expectRendered("a-b", "{% set j = joiner(sep='-') %}{{ j() }}a{{ j() }}b");
    try expectRendered("[][, ][, ]", "{% set j = joiner() %}[{{ j() }}][{{ j() }}][{{ j() }}]");
    try expectRendered("true false", "{{ (joiner() is callable)|lower }} {{ (cycler(1) is callable)|lower }}");
}

test "joiner: error paths" {
    try expectFails("{{ joiner(1) }}");
    try expectFails("{{ joiner(',', ';') }}");
    try expectFails("{{ joiner(x=',') }}");
    try expectFails("{% set j = joiner() %}{{ j(1) }}");
    try expectFails("{% set j = joiner() %}{{ j.next() }}");
}

// ── call-site *args / **kwargs: delta mutation audit ─────────────
// The reference goldens decide ok-versus-error; these pin what they cannot:
// which error, which message, names used only inside a splat, an out-of-memory
// that must stay out-of-memory, and the grammar cases where a wrongly accepted
// call would still render something.

const empty_ctx: jinja.Value = .{ .map = .{ .pairs = &.{} } };

test "splat: grammar violations whose acceptance would still render are syntax errors" {
    const gpa = testing.allocator;
    for ([_][]const u8{
        "{{ range(*[1], *[3])|list }}", // a second `*`
        "{{ range(**{}, *[3])|list }}", // `*` after `**`
        "{{ range(*[1], 3)|list }}", // a positional after `*`
        "{{ range(**{}, 3)|list }}", // a positional after `**`
        "{{ [1]|join(d='-', d='+') }}", // a repeated keyword
        "{{ dict(**{}, a=1) }}", // a keyword after `**`
        "{{ dict(**{}, **{}) }}", // a second `**`
    }) |src| {
        try testing.expectError(error.TemplateSyntaxError, renderWith(gpa, .{}, src, empty_ctx));
    }
}

test "splat: the message says what was wrong" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    const cases = [_]struct { src: []const u8, msg: []const u8 }{
        .{ .src = "{{ f(**d x) }}", .msg = "expected `,`" },
        .{ .src = "{{ f(*d x) }}", .msg = "expected `,`" },
        .{ .src = "{{ f(*a, *b) }}", .msg = "invalid syntax for function call" },
        .{ .src = "{{ f(**a, b=1) }}", .msg = "invalid syntax for function call" },
        .{ .src = "{{ f(a=1, a=2) }}", .msg = "repeated" },
    };
    for (cases) |c| {
        var diag: jinja.Diagnostic = .{};
        try testing.expectError(error.TemplateSyntaxError, env.compile(c.src, &diag));
        try testing.expect(std.mem.find(u8, diag.message(), c.msg) != null);
    }
}

test "splat: a bad operand is BadCall, not some other error" {
    const gpa = testing.allocator;
    for ([_][]const u8{
        "{{ range(*5)|list }}", // not iterable
        "{{ dict(**[1]) }}", // not a mapping
        "{{ dict(**{1: 2}) }}", // a key that is not a string
        "{{ dict(a=1, **{'a': 2}) }}", // a name given twice
    }) |src| {
        try testing.expectError(error.BadCall, renderWith(gpa, .{}, src, empty_ctx));
    }
}

test "splat: an undefined value is empty when lenient, an error when strict" {
    const gpa = testing.allocator;
    const src = "{% macro f(a=7) %}{{ a }}{% endmacro %}{{ f(*nothing) }}";
    const out = try renderWith(gpa, .{ .undefined_policy = .lenient }, src, empty_ctx);
    defer gpa.free(out);
    try testing.expectEqualStrings("7", out);
    try testing.expectError(error.BadCall, renderWith(gpa, .{}, src, empty_ctx));
}

test "splat: a name used only inside a splat still makes the macro collect it" {
    const gpa = testing.allocator;
    const a = try renderWith(gpa, .{}, "{% macro m() %}{{ range(*varargs)|list }}{% endmacro %}{{ m(2) }}", empty_ctx);
    defer gpa.free(a);
    try testing.expectEqualStrings("[0, 1]", a);
    const b = try renderWith(gpa, .{}, "{% macro m() %}{{ dict(**kwargs) }}{% endmacro %}{{ m(a=1) }}", empty_ctx);
    defer gpa.free(b);
    try testing.expectEqualStrings("{'a': 1}", b);
}

test "splat: running out of memory while expanding stays OutOfMemory" {
    const src = "{% macro f(a,b,c) %}{{a}}{{b}}{{c}}{% endmacro %}{{ f(*'xyz') }}{{ dict(**{'k': 1}) }}";
    var i: usize = 0;
    while (i < 200) : (i += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        const out = renderWith(fa.allocator(), .{}, src, empty_ctx) catch |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            continue;
        };
        defer fa.allocator().free(out);
        try testing.expectEqualStrings("xyz{'k': 1}", out);
        break;
    }
    try testing.expect(i < 200);
}

test "tojson: ill-formed UTF-8 is BadArgument (any byte, stray ones included); DEL and the html set are escaped" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const bad = [_][]const u8{ "\x80", "\xbf", "\xf8", "\xff", "a\xe2\x82", "\xc0\xaf", "\xed\xa0\x80", "ok\xff" };
    for (bad) |b| {
        const ctx = try jinja.valueFrom(arena.allocator(), .{ .s = b });
        try testing.expectError(error.BadArgument, renderWith(gpa, .{}, "{{ s|tojson }}", ctx));
    }
    const ctx = try jinja.valueFrom(arena.allocator(), .{ .s = "a\x7f<>&'\"\x08\u{e9}\u{1f600}" });
    const out = try renderWith(gpa, .{}, "{{ s|tojson }}", ctx);
    defer gpa.free(out);
    try testing.expectEqualStrings("\"a\\u007f\\u003c\\u003e\\u0026\\u0027\\\"\\b\\u00e9\\ud83d\\ude00\"", out);
}

// ── no-panic sweep 2026-12-22 ───────────────────────────────────────────────
//
// Inputs a hostile template can build cheaply (`'x' * n`, `range(n)`, a context string of
// a few MiB). Every one used to cost time that grows with the SQUARE of the input (or, for
// the empty repeat, with an operand the result does not depend on); the assertions pin the
// answers, the sizes are what made the old code take tens of seconds.

fn filled(arena: std.mem.Allocator, n: usize, c: u8) ![]u8 {
    const b = try arena.alloc(u8, n);
    @memset(b, c);
    return b;
}

test "sweep-empty-repeat: an empty string / list / tuple repeated 10**18 times is empty at once (the loop used to run n times)" {
    const gpa = testing.allocator;
    const out = try renderWith(gpa, .{}, "[{{ ('' * 1000000000000000000)|length }}|{{ ([] * 1000000000000000000)|length }}|{{ (() * 1000000000000000000)|length }}|{{ ('ab' * 0) }}]", empty_ctx);
    defer gpa.free(out);
    try testing.expectEqualStrings("[0|0|0|]", out);
    try testing.expectError(error.OutOfRange, renderWith(gpa, .{}, "{{ ('ab' * 1000000000000)|length }}", empty_ctx));
}

test "sweep: striptags of a run of unterminated '<' is linear" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ctx = try jinja.valueFrom(arena.allocator(), .{ .s = try filled(arena.allocator(), 400_000, '<') });
    const out = try renderWith(gpa, .{}, "{{ s|striptags|length }}", ctx);
    defer gpa.free(out);
    try testing.expectEqualStrings("400000", out);
    const tags = try renderWith(gpa, .{}, "{{ 'a<b>c<d e<f'|striptags }}", empty_ctx);
    defer gpa.free(tags);
    try testing.expectEqualStrings("ac<d e<f", tags);
}

test "sweep: unique over a long list is linear and keeps Python's equality (1 == 1.0 == True, 0 == -0.0, NaN is never equal)" {
    const gpa = testing.allocator;
    const big = try renderWith(gpa, .{}, "{{ range(100000)|unique|length }}", empty_ctx);
    defer gpa.free(big);
    try testing.expectEqualStrings("100000", big);
    const mixed = try renderWith(gpa, .{}, "{{ [1, 1.0, true, 'a', 'a', none, none, [1], [1], 0, -0.0, 0.0, false, 2]|unique|list }}", empty_ctx);
    defer gpa.free(mixed);
    try testing.expectEqualStrings("[1, 'a', None, [1], 0, 2]", mixed);
    const ci = try renderWith(gpa, .{}, "{{ ['A', 'a', 'B', 'b']|unique|list }}|{{ ['A', 'a']|unique(case_sensitive=true)|list }}", empty_ctx);
    defer gpa.free(ci);
    try testing.expectEqualStrings("['A', 'B']|['A', 'a']", ci);
}

test "sweep: urlize of 'a@a@a@...b.cz' is linear" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const text = try a.alloc(u8, 200_000 * 2 + 4);
    for (0..200_000) |i| @memcpy(text[i * 2 ..][0..2], "a@");
    @memcpy(text[200_000 * 2 ..], "b.cz");
    const ctx = try jinja.valueFrom(a, .{ .s = text });
    const out = try renderWith(gpa, .{}, "{{ s|urlize }}", ctx);
    defer gpa.free(out);
    try testing.expect(std.mem.startsWith(u8, out, "<a href=\"mailto:a@a@"));
    try testing.expect(std.mem.endsWith(u8, out, "</a>"));
    // The short forms keep their answers.
    const short = try renderWith(gpa, .{}, "{{ 'x@y.cz'|urlize }}|{{ 'x@y'|urlize }}|{{ 'a@b@c.d'|urlize }}|{{ 'x@y.c-z'|urlize }}", empty_ctx);
    defer gpa.free(short);
    try testing.expectEqualStrings("<a href=\"mailto:x@y.cz\">x@y.cz</a>|x@y|<a href=\"mailto:a@b@c.d\">a@b@c.d</a>|x@y.c-z", short);
}

test "sweep: a needle that nearly matches at every position (count, find, in, replace, split) is linear" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const k = 10_000;
    const hay = try filled(a, 2_000_000, 'a');
    const needle = try a.alloc(u8, 2 * k + 1);
    @memset(needle, 'a');
    needle[k] = 'b';
    const ctx = try jinja.valueFrom(a, .{ .s = hay, .n = needle });
    const out = try renderWith(gpa, .{}, "{{ s.count(n) }}|{{ s.find(n) }}|{{ n in s }}|{{ s|replace(n, 'x')|length }}|{{ s.split(n)|length }}|{{ s.replace(n, 'x')|length }}", ctx);
    defer gpa.free(out);
    try testing.expectEqualStrings("0|-1|False|2000000|1|2000000", out);
    // And the answers are still the right ones when it does match.
    const hit = try renderWith(gpa, .{}, "{{ 'xaaab aaab'.count('aab') }}|{{ 'xaaab aaab'.find('aab') }}|{{ 'aab' in 'xaaab' }}|{{ 'aaaa'.count('aa') }}|{{ 'aaaa'|replace('aa', 'b') }}|{{ 'a,b,,c'.split(',') }}|{{ 'abab'.replace('ab', 'ba', 1) }}|{{ 'a--b----c'.split('--') }}|{{ 'aaa'.split('aa') }}", empty_ctx);
    defer gpa.free(hit);
    try testing.expectEqualStrings("2|2|True|2|bb|['a', 'b', '', 'c']|baab|['a', 'b', '', 'c']|['', 'a']", hit);
}

/// 300 levels in `a.v` and `a.w`; `a.s` and `a.t` have another length at every
/// level (only the ordering follows those down); `a.k` and `a.m` are tuples.
const deep_build = "{% set a = namespace(v=[1], w=[1], s=[1], t=[1], k=(1,), m=(1,)) %}{% for i in range(300) %}" ++
    "{% set a.v = [a.v] %}{% set a.w = [a.w] %}{% set a.s = [a.s] %}{% set a.t = [a.t, 0] %}" ++
    "{% set a.k = (a.k,) %}{% set a.m = (a.m,) %}{% endfor %}";

fn expectTooDeep(use: []const u8) !void {
    const source = try std.mem.concat(testing.allocator, u8, &.{ deep_build, use });
    defer testing.allocator.free(source);
    const got = jinja.renderAlloc(testing.allocator, source, .{ .map = .{ .pairs = &.{} } }, .{}, null);
    if (got) |out| testing.allocator.free(out) else |_| {}
    errdefer std.debug.print("use: {s}\n", .{use});
    try testing.expectError(error.OutOfRange, got);
}

test "too deep: equality and membership" {
    // A million levels of this was a stack overflow; 300 is past the cap.
    try expectTooDeep("{{ a.v == a.w }}");
    try expectTooDeep("{{ a.v != a.w }}");
    try expectTooDeep("{{ a.v is eq(a.w) }}");
    try expectTooDeep("{{ a.v in [a.w] }}");
    try expectTooDeep("{{ [a.v].count(a.w) }}");
    try expectTooDeep("{{ [a.v].index(a.w) }}");
    try expectTooDeep("{{ {a.k: 1}.get(a.m) }}");
    try expectTooDeep("{{ {a.k: 1}[a.m] }}");
}

test "too deep: ordering" {
    try expectTooDeep("{{ a.v < a.w }}");
    try expectTooDeep("{{ a.s < a.t }}");
    try expectTooDeep("{{ a.s is gt(a.t) }}");
}

test "too deep: unique" {
    try expectTooDeep("{{ [a.v, a.w]|unique|list|length }}");
    try expectTooDeep("{{ [a.v]|unique|list|length }}");
}

test "too deep: printing and serialising" {
    try expectTooDeep("{{ a.v }}");
    try expectTooDeep("{{ a.v|string }}");
    try expectTooDeep("{{ a.v|tojson }}");
    try expectTooDeep("{{ a.v|pprint }}");
    // Sorting the keys of a mapping walked them before anything refused them.
    try expectTooDeep("{{ {a.k: 1, a.m: 2}|pprint }}");
}

test "too deep: a Zig value that holds itself" {
    const Node = struct { kids: []const @This() };
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var nodes: [200]Node = undefined;
    nodes[0] = .{ .kids = &.{} };
    for (1..nodes.len) |i| nodes[i] = .{ .kids = nodes[i - 1 ..][0..1] };
    // Each node is a mapping holding a list: two levels.
    try testing.expectError(error.OutOfRange, jinja.valueFrom(arena_state.allocator(), nodes[nodes.len - 1]));
    _ = try jinja.valueFrom(arena_state.allocator(), nodes[100]);
}

test "a shallow structure compares and sorts as before" {
    const out = try jinja.renderAlloc(testing.allocator, "{{ [[[1]]] == [[[1]]] }} {{ [[2], [1, 0]] < [[2], [1]] }} {{ {(2,): 1, (1, 5): 2, (1,): 3}|pprint }}", .{ .map = .{ .pairs = &.{} } }, .{}, null);
    defer testing.allocator.free(out);
    try testing.expectEqualStrings("True False {(1,): 3, (1, 5): 2, (2,): 1}", out);
}
