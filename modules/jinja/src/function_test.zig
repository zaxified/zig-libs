// SPDX-License-Identifier: MIT
//! Host functions (`Environment.addFunction`, `functionValue`, `Ctx.call`,
//! `Ctx.failWith`): the parts the oracle corpus cannot say, because the
//! reference has no limits, no diagnostics of ours and no Zig registration.
//! What a function returns, and the name order, escaping and identity rules,
//! are pinned against Jinja2 3.1.6 by the `host_*` and `shadow_*` corpus
//! cases (`tools/corpus.zig`, replayed by `reference_replay_test.zig`).
//!
//! Attacker-controlled here is the TEMPLATE: wrong arity, huge argument
//! lists, recursion through a function, a message built from template text.

const std = @import("std");
const testing = std.testing;
const jinja = @import("root.zig");
const filters = @import("filters.zig");
const conform = @import("conform.zig");

const Ctx = jinja.FilterCtx;
const Args = jinja.FilterArgs;
const Value = jinja.Value;
const Error = jinja.FilterError;

fn render(gpa: std.mem.Allocator, env: *const jinja.Environment, src: []const u8, ctx: Value, diag: ?*jinja.Diagnostic) ![]u8 {
    return env.renderAlloc(gpa, src, ctx, diag);
}

const none_ctx: Value = .{ .map = .{ .pairs = &.{} } };

// ── registration, user pointer, replacement ─────────────────────────────────

const Counter = struct { calls: usize = 0, last_arg: i64 = 0 };

fn countFn(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = ctx;
    const c: *Counter = @ptrCast(@alignCast(user.?));
    try args.expect(1, 1);
    c.calls += 1;
    c.last_arg = if (args.pos[0] == .integer) args.pos[0].integer else return error.BadArgument;
    return .{ .integer = @intCast(c.calls) };
}

test "the user pointer reaches the function on every call" {
    const gpa = testing.allocator;
    var c: Counter = .{};
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFunction("count", countFn, &c);
    const out = try render(gpa, &env, "{{ count(7) }}{{ count(9) }}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("12", out);
    try testing.expectEqual(@as(usize, 2), c.calls);
    try testing.expectEqual(@as(i64, 9), c.last_arg);
}

fn constA(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    _ = ctx;
    _ = args;
    return Value.str("A");
}

fn constB(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    _ = ctx;
    _ = args;
    return Value.str("B");
}

test "registering a name again replaces the function (and leaks nothing)" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFunction("f", constA, null);
    try env.addFunction("g", constA, null);
    try env.addFunction("f", constB, null);
    const out = try render(gpa, &env, "{{ f() }}{{ g() }}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("BA", out);
}

test "a function value in the context is called by name, attribute, subscript and expression" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const fa: jinja.Function = .{ .name = "fa", .func = constA };
    const ctx = try jinja.valueFrom(arena.allocator(), .{
        .fa = jinja.functionValue(&fa),
        .obj = .{ .m = jinja.functionValue(&fa) },
        .list = [_]Value{jinja.functionValue(&fa)},
    });
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    const out = try render(gpa, &env, "{{ fa() }}{{ obj.m() }}{{ obj['m']() }}{{ list[0]() }}{{ (fa)() }}|{{ fa }}|{{ [fa] }}", ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("AAAAA|<function 'fa'>|[<function 'fa'>]", out);
}

// ── limits ──────────────────────────────────────────────────────────────────

test "max_host_calls: exactly the limit passes, one more is RenderBudgetExceeded" {
    const gpa = testing.allocator;
    var c: Counter = .{};
    var env = try jinja.Environment.init(gpa, .{ .max_host_calls = 3 });
    defer env.deinit();
    try env.addFunction("count", countFn, &c);
    const ok = try render(gpa, &env, "{{ count(1) }}{{ count(1) }}{{ count(1) }}", none_ctx, null);
    gpa.free(ok);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.RenderBudgetExceeded, render(gpa, &env, "{% for i in range(10) %}{{ count(i) }}{% endfor %}", none_ctx, &diag));
    try testing.expect(std.mem.find(u8, diag.message(), "max_host_calls") != null);
}

var rec_depth: usize = 0;
var rec_max: usize = 0;
const rec_fn: jinja.Function = .{ .name = "rec", .func = recFn };

fn recFn(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    _ = args;
    rec_depth += 1;
    defer rec_depth -= 1;
    rec_max = @max(rec_max, rec_depth);
    return ctx.call(jinja.functionValue(&rec_fn), .{});
}

test "recursion through Ctx.call ends in TooDeep at max_call_depth, with the host's frames unwound" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_call_depth = 10 });
    defer env.deinit();
    try env.addFunction("rec", recFn, null);
    rec_depth = 0;
    rec_max = 0;
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.TooDeep, render(gpa, &env, "{{ rec() }}", none_ctx, &diag));
    try testing.expectEqual(@as(usize, 10), rec_max);
    try testing.expectEqual(@as(usize, 0), rec_depth);
    try testing.expect(std.mem.find(u8, diag.message(), "deeper than 10") != null);
}

fn callArg0(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    return ctx.call(args.pos[0], .{});
}

fn callFilter(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    return ctx.call(input, .{});
}

test "Ctx.call from a filter takes the same depth and the same count" {
    const gpa = testing.allocator;
    // Depth: a macro that runs a filter that calls the macro again.
    var env = try jinja.Environment.init(gpa, .{ .max_call_depth = 8 });
    defer env.deinit();
    try env.addFilter("callit", callFilter);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.TooDeep, render(gpa, &env, "{% macro m() %}{{ m|callit }}{% endmacro %}{{ m() }}", none_ctx, &diag));

    // Count: a filter calling a counted function.
    var c: Counter = .{};
    var env2 = try jinja.Environment.init(gpa, .{ .max_host_calls = 2 });
    defer env2.deinit();
    try env2.addFilter("callit", callFilter);
    try env2.addFunction("one", constA, &c);
    const ok = try render(gpa, &env2, "{{ one|callit }}{{ one|callit }}", none_ctx, null);
    gpa.free(ok);
    try testing.expectError(error.RenderBudgetExceeded, render(gpa, &env2, "{{ one|callit }}{{ one|callit }}{{ one|callit }}", none_ctx, null));
}

test "a function that calls its caller twice, and a non-callable argument" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    const out = try render(gpa, &env, "{% call h_twice() %}[{{ 1 + 1 }}]{% endcall %}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("[2][2]", out);
    try testing.expectError(error.NotCallable, render(gpa, &env, "{{ h_call(3) }}", none_ctx, null));
    try env.addFunction("callarg", callArg0, null);
    try testing.expectError(error.NotCallable, render(gpa, &env, "{{ callarg('x') }}", none_ctx, null));
}

test "a huge argument list is bounded by the render budget, not by memory" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_render_bytes = 8 << 20 });
    defer env.deinit();
    try conform.registerHost(&env);
    try testing.expectError(error.RenderBudgetExceeded, render(gpa, &env, "{{ h_sum(*range(4000000)) }}", none_ctx, null));
    // Under the budget it simply works.
    const out = try render(gpa, &env, "{{ h_sum(*range(1000)) }}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("499500", out);
}

// ── errors and diagnostics ──────────────────────────────────────────────────

test "wrong arity is BadArgument with the line of the call" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.BadArgument, render(gpa, &env, "a\nb\n{{ h_sum('x') }}\n{{ h_ident() }}", none_ctx, &diag));
    try testing.expectEqual(@as(usize, 3), diag.line);
    try testing.expectEqualStrings("function 'h_sum': BadArgument", diag.message());
    var diag2: jinja.Diagnostic = .{};
    try testing.expectError(error.BadArgument, render(gpa, &env, "a\n\n\n{{ h_ident() }}", none_ctx, &diag2));
    try testing.expectEqual(@as(usize, 4), diag2.line);
}

test "HostFailed names the function, the reason and the line; the next render is clean" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    var tmpl = try env.compile("x\n{{ h_fail(1, 2) }}", null);
    defer tmpl.deinit();
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.HostFailed, tmpl.render(gpa, none_ctx, &diag));
    try testing.expectEqual(@as(usize, 2), diag.line);
    try testing.expectEqualStrings("function 'h_fail': boom 2", diag.message());
    // Same template, same environment, fresh diagnostic: the failure left no state behind.
    var tmpl2 = try env.compile("ok {{ h_ident(5) }}", null);
    defer tmpl2.deinit();
    var diag2: jinja.Diagnostic = .{};
    const out = try tmpl2.render(gpa, none_ctx, &diag2);
    defer gpa.free(out);
    try testing.expectEqualStrings("ok 5", out);
    try testing.expectEqual(@as(usize, 0), diag2.len);
    try testing.expectError(error.HostFailed, tmpl.render(gpa, none_ctx, null));
}

test "a failure inside an included or imported template carries that template's line" {
    const gpa = testing.allocator;
    const entries = [_]jinja.MapLoader.Entry{
        .{ .name = "inc", .source = "one\ntwo\n\n{{ h_fail(0) }}" },
        .{ .name = "mod", .source = "{% macro m() %}\n\n\n\n{{ h_fail(0) }}{% endmacro %}" },
    };
    var map: jinja.MapLoader = .{ .entries = &entries };
    var env = try jinja.Environment.initWithLoader(gpa, .{}, map.loader());
    defer env.deinit();
    try conform.registerHost(&env);
    var diag: jinja.Diagnostic = .{};
    // The outer call sits on line 1; the failing call is on line 4 / 5 of the other template.
    try testing.expectError(error.HostFailed, render(gpa, &env, "{% include 'inc' %}", none_ctx, &diag));
    try testing.expectEqual(@as(usize, 4), diag.line);
    var diag2: jinja.Diagnostic = .{};
    try testing.expectError(error.HostFailed, render(gpa, &env, "{% import 'mod' as m %}\n\n\n\n\n\n{{ m.m() }}", none_ctx, &diag2));
    try testing.expectEqual(@as(usize, 5), diag2.line);
    // And the environment still renders.
    const out = try render(gpa, &env, "{{ h_ident(1) }}", none_ctx, null);
    gpa.free(out);
}

fn failText(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    try args.expect(1, 1);
    return ctx.failWith(error.HostFailed, "bad: {s}", .{try ctx.toStr(args.pos[0])});
}

test "failWith text built from the template is bounded and cut on a UTF-8 boundary" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFunction("fail_text", failText, null);
    var diag: jinja.Diagnostic = .{};
    // 300 bytes of three-byte code points: the 200-byte buffer ends mid-character.
    try testing.expectError(error.HostFailed, render(gpa, &env, "{{ fail_text('x' + '€' * 100) }}", none_ctx, &diag));
    const prefix = "function 'fail_text': bad: ";
    try testing.expect(std.mem.startsWith(u8, diag.message(), prefix));
    try testing.expect(std.unicode.utf8ValidateSlice(diag.message()));
    try testing.expect(diag.message().len <= prefix.len + filters.Ctx.message_cap);
    // A short message is kept whole.
    try testing.expectError(error.HostFailed, render(gpa, &env, "{{ fail_text('abc') }}", none_ctx, &diag));
    try testing.expectEqualStrings("function 'fail_text': bad: abc", diag.message());
}

test "cutUtf8 drops only an incomplete trailing sequence" {
    try testing.expectEqualStrings("", filters.cutUtf8(""));
    try testing.expectEqualStrings("ab", filters.cutUtf8("ab"));
    try testing.expectEqualStrings("a", filters.cutUtf8("a\xc3")); // lead of a 2-byte char, no continuation
    try testing.expectEqualStrings("a\xc3\xa9", filters.cutUtf8("a\xc3\xa9"));
    try testing.expectEqualStrings("a", filters.cutUtf8("a\xe2\x82")); // 3-byte char cut after 2
    try testing.expectEqualStrings("a\xe2\x82\xac", filters.cutUtf8("a\xe2\x82\xac"));
    try testing.expectEqualStrings("a", filters.cutUtf8("a\xf0\x9f\x98")); // 4-byte char cut after 3
    try testing.expectEqualStrings("a\xf0\x9f\x98\x80", filters.cutUtf8("a\xf0\x9f\x98\x80"));
    // Not UTF-8 at all: kept as it is.
    try testing.expectEqualStrings("\x80\x80\x80\x80\x80", filters.cutUtf8("\x80\x80\x80\x80\x80"));
}

test "a function that fails with an arena-exhausting result reports the budget, not OutOfMemory" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_render_bytes = 1 << 20 });
    defer env.deinit();
    try env.addFunction("big", bigFn, null);
    try testing.expectError(error.RenderBudgetExceeded, render(gpa, &env, "{{ big() }}", none_ctx, null));
}

fn bigFn(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    _ = args;
    const buf = try ctx.arena.alloc(u8, 4 << 20);
    return Value.str(buf);
}

test "a function replacing a built-in global wins over it; a bound name wins over both" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFunction("range", constA, null);
    const out = try render(gpa, &env, "{{ range(3) }}{% set range = 1 %}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("A", out);
    try testing.expectError(error.NotCallable, render(gpa, &env, "{% set range = 1 %}{{ range(3) }}", none_ctx, null));
}

// ── the corners the mutation run asked for ──────────────────────────────────

fn kwNames(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    var aw: std.Io.Writer.Allocating = .init(ctx.arena);
    for (args.kw, 0..) |k, i| {
        if (i != 0) aw.writer.writeAll(",") catch return error.OutOfMemory;
        aw.writer.writeAll(k.name) catch return error.OutOfMemory;
    }
    return Value.str(aw.written());
}

fn weird(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    _ = args;
    // Records a reason, then does not fail: nothing may leak into a later failure.
    ctx.failWith(error.HostFailed, "stale reason", .{}) catch {};
    return Value.str("w");
}

test "a call block hands the body over as the keyword caller after the written keywords" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFunction("kwnames", kwNames, null);
    const out = try render(gpa, &env, "{% call kwnames(a=1, b=2) %}x{% endcall %}|{{ kwnames(z=1) }}|{{ kwnames() }}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("a,b,caller|z|", out);
}

test "a reason recorded by a call that did not fail does not reach a later failure" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    try env.addFunction("weird", weird, null);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.BadArgument, render(gpa, &env, "{{ weird() }}{{ h_ident() }}", none_ctx, &diag));
    try testing.expectEqualStrings("function 'h_ident': BadArgument", diag.message());
}

test "the diagnostic is the first failure: an outer function does not overwrite it" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.HostFailed, render(gpa, &env, "{% macro m() %}\n{{ h_fail(1) }}{% endmacro %}{{ h_call(m) }}", none_ctx, &diag));
    try testing.expectEqualStrings("function 'h_fail': boom 1", diag.message());
    try testing.expectEqual(@as(usize, 2), diag.line);
    // The error kind passes through the outer function unchanged, too.
    try testing.expectError(error.HostFailed, render(gpa, &env, "{{ h_call(h_fail, 1) }}", none_ctx, null));
}

test "a call block over a subscript callee hands the body over too" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFunction("kwnames", kwNames, null);
    const out = try render(gpa, &env, "{% set d = {'f': kwnames} %}{% call d['f'](k=1) %}x{% endcall %}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("k,caller", out);
}

test "a Ctx.call from a filter while a call block is pending does not take the caller" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFilter("callit", callFilter);
    const out = try render(gpa, &env, "{% macro n() %}N{% endmacro %}{% macro m(a) %}{{ caller() }}{{ a }}{% endmacro %}{% call m(n|callit) %}body{% endcall %}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("bodyN", out);
}

test "Args.expect bounds the positional count and refuses keywords" {
    const v: Value = .{ .integer = 1 };
    const two = [_]Value{ v, v };
    const kw = [_]jinja.FilterKwarg{.{ .name = "k", .value = v }};
    try (Args{ .pos = &two }).expect(2, 2);
    try (Args{ .pos = &two }).expect(0, 3);
    try testing.expectError(error.BadArgument, (Args{ .pos = &two }).expect(3, 4));
    try testing.expectError(error.BadArgument, (Args{ .pos = &two }).expect(0, 1));
    try testing.expectError(error.BadArgument, (Args{ .pos = &two, .kw = &kw }).expect(0, 5));
    try (Args{}).expect(0, 0);
}

test "failWith keeps an ASCII message of any length at the cap, and cutUtf8 reads every lead byte" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try env.addFunction("fail_text", failText, null);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.HostFailed, render(gpa, &env, "{{ fail_text('a' * 1000) }}", none_ctx, &diag));
    const prefix = "function 'fail_text': bad: ";
    try testing.expectEqual(prefix.len + filters.Ctx.message_cap - "bad: ".len, diag.message().len);

    try testing.expectEqualStrings("a", filters.cutUtf8("a\xe0\xa0")); // 0xE0 leads a 3-byte sequence
    try testing.expectEqualStrings("a\xe0\xa0\x80", filters.cutUtf8("a\xe0\xa0\x80"));
    try testing.expectEqualStrings("a", filters.cutUtf8("a\xc0")); // 0xC0 leads a 2-byte sequence
    try testing.expectEqualStrings("a\xc0\x80", filters.cutUtf8("a\xc0\x80"));
    try testing.expectEqualStrings("a", filters.cutUtf8("a\xf0")); // 0xF0 leads a 4-byte sequence
    try testing.expectEqualStrings("a", filters.cutUtf8("a\xf0\x90"));
}

test "a Diagnostic reused after a failure is clean after a render that succeeds" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.HostFailed, render(gpa, &env, "\n\n{{ h_fail(1) }}", none_ctx, &diag));
    try testing.expectEqual(@as(usize, 3), diag.line);
    const out = try render(gpa, &env, "fine", none_ctx, &diag);
    gpa.free(out);
    try testing.expectEqual(@as(usize, 0), diag.line);
    try testing.expectEqual(@as(usize, 0), diag.len);
}

test "loop() outside a recursive for names the reason" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.NotCallable, render(gpa, &env, "{{ loop(1) }}", none_ctx, &diag));
    try testing.expect(std.mem.find(u8, diag.message(), "recursive") != null);
}

test "a call inside the arguments of a call block's callee does not take the caller" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    try env.addFunction("kwnames", kwNames, null);
    // `h_ident(1)` is evaluated first and takes only `x`; it must not be handed `caller`.
    const out = try render(gpa, &env, "{% call kwnames(k=h_ident(1)) %}x{% endcall %}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("k,caller", out);
    // A method call: the receiver and arguments are evaluated without it too.
    const out2 = try render(gpa, &env, "{% set d = {'f': kwnames} %}{% call d.f(k=h_ident(1)) %}x{% endcall %}", none_ctx, null);
    defer gpa.free(out2);
    try testing.expectEqualStrings("k,caller", out2);
}

test "an error that passes through Ctx.call keeps its kind" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    try testing.expectError(error.BadArgument, render(gpa, &env, "{{ h_call(h_ident) }}", none_ctx, null));
}

// ── a host function that catches the error of what it calls ─────────────────

test "after a caught error the diagnostic is as before; a later failure carries its own reason and line" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    try env.addFilter("failfilter", failFilter);
    try env.addTest("failtest", failTest);
    const bad = "{% macro bad() %}{{ 1 // 0 }}{% endmacro %}";
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.HostFailed, render(gpa, &env, bad ++ "{{ h_try(bad) }}\n\n{{ h_fail(1) }}", none_ctx, &diag));
    try testing.expectEqualStrings("function 'h_fail': boom 1", diag.message());
    try testing.expectEqual(@as(usize, 3), diag.line);
    // The same through a filter and through a test that fail afterwards.
    try testing.expectError(error.BadArgument, render(gpa, &env, bad ++ "{{ h_try(bad) }}\n{{ 1|failfilter }}", none_ctx, &diag));
    try testing.expectEqualStrings("filter 'failfilter': BadArgument", diag.message());
    try testing.expectEqual(@as(usize, 2), diag.line);
    try testing.expectError(error.BadArgument, render(gpa, &env, bad ++ "{{ h_try(bad) }}\n\n{{ 1 is failtest }}", none_ctx, &diag));
    try testing.expectEqual(@as(usize, 3), diag.line);
    // Nothing is left in the diagnostic when everything that failed was caught.
    const out = try render(gpa, &env, bad ++ "{{ h_try(bad) }}{{ h_try_name(bad) }}", none_ctx, &diag);
    defer gpa.free(out);
    try testing.expectEqualStrings("caughtcaught:DivisionByZero", out);
    try testing.expectEqual(@as(usize, 0), diag.len);
    try testing.expectEqual(@as(usize, 0), diag.line);
}

fn failFilter(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = ctx;
    _ = input;
    _ = args;
    return error.BadArgument;
}

fn failTest(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = ctx;
    _ = input;
    _ = args;
    return error.BadArgument;
}

fn tryFilter(ctx: *Ctx, input: Value, args: Args) Error!Value {
    _ = args;
    return ctx.call(input, .{}) catch Value.str("caught");
}

test "a filter that catches the error of what it calls leaves the diagnostic alone, and a later failure is its own" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    try env.addFilter("tryit", tryFilter);
    var diag: jinja.Diagnostic = .{};
    try testing.expectError(error.HostFailed, render(gpa, &env, "{% macro bad() %}{{ 1 // 0 }}{% endmacro %}{{ bad|tryit }}\n{{ h_fail(2) }}", none_ctx, &diag));
    try testing.expectEqualStrings("function 'h_fail': boom 1", diag.message());
    try testing.expectEqual(@as(usize, 2), diag.line);
}

test "a caught TooDeep gives the depth back: a normal call works right after, any number of times" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_call_depth = 6 });
    defer env.deinit();
    try conform.registerHost(&env);
    const out = try render(gpa, &env, "{% macro r(n) %}{{ r(n + 1) }}{% endmacro %}{% macro ok(n) %}{% if n > 0 %}{{ ok(n - 1) }}{% endif %}k{% endmacro %}{{ h_try_name(r, 0) }}|{{ ok(5) }}|{{ h_try_name(r, 0) }}|{{ h_call(ok, 4) }}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("caught:TooDeep|kkkkkk|caught:TooDeep|kkkkk", out);
    // And through host functions only: recursion that is caught at the top.
    var env2 = try jinja.Environment.init(gpa, .{ .max_call_depth = 5 });
    defer env2.deinit();
    try env2.addFunction("rec", recFn, null);
    try conform.registerHost(&env2);
    rec_depth = 0;
    const out2 = try render(gpa, &env2, "{{ h_try_name(rec) }}{{ h_try_name(rec) }}", none_ctx, null);
    defer gpa.free(out2);
    try testing.expectEqualStrings("caught:TooDeepcaught:TooDeep", out2);
    try testing.expectEqual(@as(usize, 0), rec_depth);
}

test "a caught budget error: the next call still works, the budget stays spent" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{ .max_render_bytes = 1 << 20, .max_host_calls = 5 });
    defer env.deinit();
    try conform.registerHost(&env);
    try env.addFunction("big", bigFn, null);
    const out = try render(gpa, &env, "{{ h_try_name(big) }}|{{ h_ident(1) }}", none_ctx, null);
    defer gpa.free(out);
    try testing.expectEqualStrings("caught:OutOfMemory|1", out);
    // The count of host calls is never refunded, caught or not: the sixth call is
    // refused (the catch hides that), and so is every one after it.
    const out3 = try render(gpa, &env, "{{ h_try(h_ident, 1) }}{{ h_try(h_ident, 1) }}{{ h_try(h_ident, 1) }}", none_ctx, null);
    defer gpa.free(out3);
    try testing.expectEqualStrings("11caught", out3);
    try testing.expectError(error.RenderBudgetExceeded, render(gpa, &env, "{{ h_try(h_ident, 1) }}{{ h_try(h_ident, 1) }}{{ h_try(h_ident, 1) }}{{ h_ident(1) }}", none_ctx, null));
}

const render_mod = @import("render.zig");

/// Fails the `fail_at`-th allocation (counting from 0) and NO other — unlike
/// `std.testing.FailingAllocator`, which fails every allocation from its index
/// on, and so can never show a render that goes on after one failure.
const OneShot = struct {
    parent: std.mem.Allocator,
    fail_at: usize,
    n: usize = 0,
    failed: bool = false,

    fn allocator(self: *OneShot) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *OneShot = @ptrCast(@alignCast(ctx));
        defer self.n += 1;
        if (self.n == self.fail_at) {
            self.failed = true;
            return null;
        }
        return self.parent.rawAlloc(len, a, ra);
    }

    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *OneShot = @ptrCast(@alignCast(ctx));
        return self.parent.rawResize(m, a, new_len, ra);
    }

    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *OneShot = @ptrCast(@alignCast(ctx));
        return self.parent.rawRemap(m, a, new_len, ra);
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *OneShot = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(m, a, ra);
    }
};

fn noFilter(ctx: *const anyopaque, name: []const u8) ?filters.Fn {
    _ = ctx;
    _ = name;
    return null;
}

fn noTest(ctx: *const anyopaque, name: []const u8) ?filters.TestFn {
    _ = ctx;
    _ = name;
    return null;
}

fn tryOnly(ctx: *const anyopaque, name: []const u8) ?*const jinja.Function {
    _ = ctx;
    return if (std.mem.eql(u8, name, "h_try")) &try_function else null;
}

fn noCompile(ctx: *const anyopaque, arena: std.mem.Allocator, source: []const u8, diag: *jinja.Diagnostic) @import("parser.zig").Error!@import("ast.zig").Parsed {
    _ = ctx;
    _ = arena;
    _ = source;
    _ = diag;
    return error.TemplateSyntaxError;
}

fn tryFn(user: ?*anyopaque, ctx: *Ctx, args: Args) Error!Value {
    _ = user;
    return ctx.call(args.pos[0], .{ .pos = args.pos[1..] }) catch Value.str("caught");
}

const try_function: jinja.Function = .{ .name = "h_try", .func = tryFn };

test "ONE failed allocation anywhere inside a recursive loop that a function wraps in a catch: the render goes on correctly" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    var tmpl = try env.compile("{% for x in [1, 2] recursive %}<{{ x }}{% if x < 2 %}{{ h_try(loop, [3, 4]) }}{% endif %}>{% endfor %}after", null);
    defer tmpl.deinit();
    const full = "<1<3><4>><2>after";
    var saw_caught = false;
    var i: usize = 0;
    var sweep_done = false;
    while (i < 2000) : (i += 1) {
        var backing: std.heap.ArenaAllocator = .init(gpa);
        defer backing.deinit();
        var fa: OneShot = .{ .parent = backing.allocator(), .fail_at = i };
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        var diag: jinja.Diagnostic = .{};
        render_mod.render(fa.allocator(), tmpl.parsed, none_ctx, .{}, .{
            .ctx = &env,
            .filter = noFilter,
            .test_fn = noTest,
            .function = tryOnly,
            .compile = noCompile,
        }, &aw.writer, &diag) catch |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            continue;
        };
        const out = aw.written();
        if (std.mem.eql(u8, out, full)) {
            // The failing index lay past the last allocation: the sweep is complete.
            if (!fa.failed) {
                sweep_done = true;
                break;
            }
            continue;
        }
        // A failure that a function caught: what follows it is still the template's own.
        try testing.expect(std.mem.find(u8, out, "caught") != null);
        try testing.expectEqualStrings("<1caught><2>after", out);
        saw_caught = true;
    }
    try testing.expect(sweep_done);
    try testing.expect(saw_caught);
}

fn tryTest(ctx: *Ctx, input: Value, args: Args) Error!bool {
    _ = args;
    _ = ctx.call(input, .{}) catch return true;
    return false;
}

test "a test that catches the error of what it calls (directly and through select) leaves the diagnostic alone" {
    const gpa = testing.allocator;
    var env = try jinja.Environment.init(gpa, .{});
    defer env.deinit();
    try conform.registerHost(&env);
    try env.addTest("tryit", tryTest);
    const bad = "{% macro bad() %}{{ 1 // 0 }}{% endmacro %}";
    var diag: jinja.Diagnostic = .{};
    // `is` directly: the failure of `bad` was swallowed, the next one is the template's own.
    try testing.expectError(error.HostFailed, render(gpa, &env, bad ++ "{{ bad is tryit }}\n{{ h_fail(3) }}", none_ctx, &diag));
    try testing.expectEqualStrings("function 'h_fail': boom 1", diag.message());
    try testing.expectEqual(@as(usize, 2), diag.line);
    // Through a built-in filter that runs the test by name.
    try testing.expectError(error.HostFailed, render(gpa, &env, bad ++ "{{ [bad]|select('tryit')|length }}\n{{ h_fail(3) }}", none_ctx, &diag));
    try testing.expectEqualStrings("function 'h_fail': boom 1", diag.message());
    try testing.expectEqual(@as(usize, 2), diag.line);
    const out = try render(gpa, &env, bad ++ "{{ bad is tryit }}{{ [bad]|select('tryit')|length }}", none_ctx, &diag);
    defer gpa.free(out);
    try testing.expectEqualStrings("True1", out);
    try testing.expectEqual(@as(usize, 0), diag.len);
}
