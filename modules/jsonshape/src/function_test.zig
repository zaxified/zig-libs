// SPDX-License-Identifier: MIT
//! Custom functions (`compileWith`, RFC 9535 §2.4.3 well-typedness) and the
//! located-node helpers (`sortLocated`, `deduplicateLocated`). The order and
//! duplicate expectations come from theory/jsonpath v0.12.2 (MIT), run on the
//! same documents and paths (`SelectLocated`, then `Sort` / `Deduplicate`).

const std = @import("std");
const testing = std.testing;
const js = @import("root.zig");
const J = std.json.Value;

// ── the functions the tests (and the fuzz harness) register ─────────────────

fn fnDouble(_: ?*anyopaque, _: *js.FnEnv, args: []const js.FnValue) js.FnError!js.FnValue {
    const v = args[0].value orelse return .{ .value = null };
    return switch (v) {
        .integer => |i| .{ .value = J{ .integer = i *% 2 } },
        else => .{ .value = null },
    };
}

fn fnStartsWith(_: ?*anyopaque, _: *js.FnEnv, args: []const js.FnValue) js.FnError!js.FnValue {
    const s = args[0].value orelse return .{ .logical = false };
    const p = args[1].value orelse return .{ .logical = false };
    if (s != .string or p != .string) return .{ .logical = false };
    return .{ .logical = std.mem.startsWith(u8, s.string, p.string) };
}

fn fnFirst(_: ?*anyopaque, _: *js.FnEnv, args: []const js.FnValue) js.FnError!js.FnValue {
    const n = args[0].nodes;
    return .{ .value = if (n.len == 0) null else n[0] };
}

fn fnLen(_: ?*anyopaque, _: *js.FnEnv, args: []const js.FnValue) js.FnError!js.FnValue {
    return .{ .value = J{ .integer = @intCast(args[0].nodes.len) } };
}

fn fnTail(_: ?*anyopaque, _: *js.FnEnv, args: []const js.FnValue) js.FnError!js.FnValue {
    const n = args[0].nodes;
    return .{ .nodes = if (n.len == 0) n else n[1..] };
}

fn fnBoth(_: ?*anyopaque, _: *js.FnEnv, args: []const js.FnValue) js.FnError!js.FnValue {
    return .{ .logical = args[0].logical and args[1].logical };
}

fn fnAnswer(_: ?*anyopaque, _: *js.FnEnv, _: []const js.FnValue) js.FnError!js.FnValue {
    return .{ .value = J{ .integer = 42 } };
}

fn fnBoom(_: ?*anyopaque, _: *js.FnEnv, _: []const js.FnValue) js.FnError!js.FnValue {
    return error.Failed;
}

/// Declared `value`, returns `logical`: the evaluator must notice.
fn fnLiar(_: ?*anyopaque, _: *js.FnEnv, _: []const js.FnValue) js.FnError!js.FnValue {
    return .{ .logical = true };
}

fn fnCount(ctx: ?*anyopaque, _: *js.FnEnv, _: []const js.FnValue) js.FnError!js.FnValue {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
    return .{ .logical = true };
}

/// Five nodes from the allocator the query gave: more than a small `max_matches`.
fn fnMany(_: ?*anyopaque, env: *js.FnEnv, _: []const js.FnValue) js.FnError!js.FnValue {
    const out = try env.a.alloc(J, 5);
    for (out, 0..) |*o, i| o.* = .{ .integer = @intCast(i) };
    return .{ .nodes = out };
}

/// A value that contains itself: a function can build one, the evaluator must survive it.
fn fnCycle(_: ?*anyopaque, env: *js.FnEnv, _: []const js.FnValue) js.FnError!js.FnValue {
    var arr = std.json.Array.init(env.a);
    try arr.append(.null);
    arr.items[0] = .{ .array = arr }; // shares `items` with `arr`: the element is the array
    return .{ .value = .{ .array = arr } };
}

pub const test_fns = [_]js.Function{
    .{ .name = "double", .params = &.{.value}, .result = .value, .call = fnDouble },
    .{ .name = "startswith", .params = &.{ .value, .value }, .result = .logical, .call = fnStartsWith },
    .{ .name = "first", .params = &.{.nodes}, .result = .value, .call = fnFirst },
    .{ .name = "mylen", .params = &.{.nodes}, .result = .value, .call = fnLen },
    .{ .name = "tail", .params = &.{.nodes}, .result = .nodes, .call = fnTail },
    .{ .name = "both", .params = &.{ .logical, .logical }, .result = .logical, .call = fnBoth },
    .{ .name = "answer", .result = .value, .call = fnAnswer },
    .{ .name = "boom", .result = .logical, .call = fnBoom },
    .{ .name = "liar", .result = .value, .call = fnLiar },
    .{ .name = "many", .result = .nodes, .call = fnMany },
    .{ .name = "cycle", .result = .value, .call = fnCycle },
};

const Env = struct {
    arena: std.heap.ArenaAllocator,
    fn init() Env {
        return .{ .arena = std.heap.ArenaAllocator.init(testing.allocator) };
    }
    fn deinit(e: *Env) void {
        e.arena.deinit();
    }
    /// The normalized paths a query with the test functions selects, space separated.
    fn run(e: *Env, doc: []const u8, path: []const u8) ![]const u8 {
        return e.runOpts(doc, path, .{});
    }
    fn runOpts(e: *Env, doc: []const u8, path: []const u8, opts: js.QueryOptions) ![]const u8 {
        const a = e.arena.allocator();
        const root = try js.parseDocument(a, doc, .{});
        const p = try js.compileWith(a, path, null, &test_fns);
        var out: std.ArrayList(u8) = .empty;
        for (try js.queryLocated(a, root, p, opts)) |l| {
            if (out.items.len != 0) try out.append(a, ' ');
            try out.appendSlice(a, l.path);
        }
        return out.items;
    }
    fn refused(e: *Env, path: []const u8) !void {
        try testing.expectError(error.InvalidPath, js.compileWith(e.arena.allocator(), path, null, &test_fns));
    }
};

// ── ValueType, LogicalType, NodesType ───────────────────────────────────────

test "a ValueType function is an operand of a comparison" {
    var e = Env.init();
    defer e.deinit();
    const doc = "[{\"a\":3},{\"a\":4},{\"a\":\"x\"},{}]";
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?double(@.a)==6]"));
    try testing.expectEqualStrings("$[1]", try e.run(doc, "$[?double(@.a) == 8 || double(@.a) == 7]"));
    // Nothing (a string, a missing member) never equals a number; `!=` holds for it.
    try testing.expectEqualStrings("$[2] $[3]", try e.run(doc, "$[?double(@.a)!=6&&double(@.a)!=8]"));
    // a call as the argument of a call, and on the right-hand side
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?12==double(double(@.a))]"));
    // no parameters; whitespace inside the parentheses and around the comma
    try testing.expectEqualStrings("$[0] $[1] $[2] $[3]", try e.run(doc, "$[?answer()==42]"));
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?startswith( 'abc' , 'ab' ) && double( @.a )==6]"));
}

test "a LogicalType function is a test, negated or combined; arguments are logical expressions" {
    var e = Env.init();
    defer e.deinit();
    const doc = "[{\"n\":\"abc\",\"a\":2,\"b\":1},{\"n\":\"abd\",\"a\":0},{\"n\":\"x\",\"a\":5,\"b\":1}]";
    try testing.expectEqualStrings("$[0] $[1]", try e.run(doc, "$[?startswith(@.n,'ab')]"));
    try testing.expectEqualStrings("$[2]", try e.run(doc, "$[?!startswith(@.n,'ab')]"));
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?startswith(@.n,'ab')&&@.a>1]"));
    // a comparison and a nodelist (converted to "not empty") as LogicalType arguments
    try testing.expectEqualStrings("$[0] $[2]", try e.run(doc, "$[?both(@.a > 1, @.b)]"));
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?both(startswith(@.n,'ab'), @.a>1)]"));
    // a function inside a logical argument, with `||` and parentheses
    try testing.expectEqualStrings("$[0] $[1] $[2]", try e.run(doc, "$[?both((@.a>1||@.a==0), !(@.n=='zz'))]"));
}

test "a NodesType function: argument and result" {
    var e = Env.init();
    defer e.deinit();
    const doc = "[{\"i\":[1,2,3]},{\"i\":[9]},{\"i\":[]},{}]";
    // `first` takes a nodelist (any filter query, not only a singular one)
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?first(@.i[*])==1]"));
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?mylen(@.i[*])==3]"));
    try testing.expectEqualStrings("$[2] $[3]", try e.run(doc, "$[?mylen(@.i[*])==0]"));
    try testing.expectEqualStrings("$[0] $[1]", try e.run(doc, "$[?first(@.i[*])>0]"));
    // a NodesType result is a test (true when not empty) and an argument
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?tail(@.i[*])]"));
    try testing.expectEqualStrings("$[0]", try e.run(doc, "$[?mylen(tail(@.i[*]))==2]"));
    try testing.expectEqualStrings("$[1] $[2] $[3]", try e.run(doc, "$[?!tail(@.i[*])]"));
    // `$` is a filter query too
    try testing.expectEqualStrings("$[0] $[1] $[2] $[3]", try e.run(doc, "$[?mylen($[*])==4]"));
}

// ── well-typedness (RFC 9535 §2.4.3), refused when the path is compiled ─────

test "a call that is not well-typed is InvalidPath, whatever the document" {
    var e = Env.init();
    defer e.deinit();
    for ([_][]const u8{
        "$[?double(@.a[*])==1]", // a nodelist (non-singular) for a ValueType parameter
        "$[?double(@.a>1)==1]", // a logical expression for a ValueType parameter
        "$[?double(tail(@.a))==1]", // a NodesType call for a ValueType parameter
        "$[?startswith(@.a>1,'x')]", // likewise, the other slot
        "$[?both(1,2)]", // a literal is not a LogicalType
        "$[?both(@.a,double(@.b))]", // a ValueType call is not a LogicalType
        "$[?first(1)]", // a literal for a NodesType parameter
        "$[?first(@.a>1)]", // a logical expression for a NodesType parameter
        "$[?first('x')==1]",
        "$[?mylen(double(@.a))==1]", // a ValueType call for a NodesType parameter
        "$[?first(first(@.a))==1]",
        "$[?double(@.a)]", // a ValueType result is not a test
        "$[?!double(@.a)]",
        "$[?first(@.a)]",
        "$[?startswith(@.a,'x')==true]", // a LogicalType result is not an operand
        "$[?1==startswith(@.a,'x')]",
        "$[?tail(@.a)==1]", // a NodesType result is not an operand
        "$[?tail(@.a)>tail(@.b)]",
        "$[?double(@.a,@.b)==1]", // arity
        "$[?double()==1]",
        "$[?startswith(@.a)]",
        "$[?answer(1)==42]",
        "$[?double(@.a,)==1]",
        "$[?startswith(,'x')]",
        "$[?nosuch(@.a)]", // not registered
        "$[?DOUBLE(@.a)==1]", // names are lower-case
        "$[?double (@.a)==1]", // no blank between the name and `(`
        "$[?double(@.a==1]", // unclosed
        "$[?double(@.a)==]",
        "$[?answer==42]", // a name alone is no call
    }) |path| try e.refused(path);
}

test "without functions the same paths are refused, and a built-in's name is not a custom one" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator(); // a path is built into an arena: a refused one leaves its parts there
    try testing.expectError(error.InvalidPath, js.compile(a, "$[?answer()==42]", null));
    try testing.expectError(error.InvalidPath, js.compile(a, "$[?double(@.a)==1]", null));
    try testing.expectError(error.InvalidPath, js.compileWith(a, "$[?answer()==42]", null, &.{}));
    // the registry is validated even for a path that calls nothing
    const noop = struct {
        fn f(_: ?*anyopaque, _: *js.FnEnv, _: []const js.FnValue) js.FnError!js.FnValue {
            return .{ .logical = true };
        }
    }.f;
    const long_name: [65]u8 = @splat('x');
    const bad = [_][]const js.Function{
        &.{.{ .name = "length", .result = .logical, .call = noop }},
        &.{.{ .name = "match", .result = .logical, .call = noop }},
        &.{.{ .name = "Upper", .result = .logical, .call = noop }},
        &.{.{ .name = "1a", .result = .logical, .call = noop }},
        &.{.{ .name = "", .result = .logical, .call = noop }},
        &.{.{ .name = "a-b", .result = .logical, .call = noop }},
        &.{ .{ .name = "dup", .result = .logical, .call = noop }, .{ .name = "dup", .result = .value, .call = noop } },
        &.{.{ .name = "wide", .params = &.{ .value, .value, .value, .value, .value, .value, .value, .value, .value }, .result = .logical, .call = noop }},
        &.{.{ .name = &long_name, .result = .logical, .call = noop }},
    };
    for (bad) |fns| try testing.expectError(error.InvalidRegistry, js.compileWith(a, "$", null, fns));
    // eight parameters and digits/underscores after the first letter are fine
    const ok = [_]js.Function{.{ .name = "a_1", .params = &.{ .value, .value, .value, .value, .value, .value, .value, .value }, .result = .logical, .call = noop }};
    try testing.expectEqual(@as(usize, 0), (try js.compileWith(a, "$", null, &ok)).segs.len);
}

test "the diagnostic points at the failing call" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var diag: js.Diagnostic = .{};
    try testing.expectError(error.InvalidPath, js.compileWith(arena.allocator(), "$[?double(@.a[*])==1]", &diag, &test_fns));
    try testing.expect(diag.offset > 0);
}

test "a compiled path does not need the registry slice afterwards" {
    var e = Env.init();
    defer e.deinit();
    const a = e.arena.allocator();
    var fns = test_fns;
    const p = try js.compileWith(a, "$[?double(@.a)==6]", null, &fns);
    @memset(std.mem.asBytes(&fns), 0xAA); // the slice and its names are gone
    const root = try js.parseDocument(a, "[{\"a\":3},{\"a\":4}]", .{});
    try testing.expectEqual(@as(usize, 1), (try js.query(a, root, p, .{})).len);
}

// ── what a function cannot get wrong ────────────────────────────────────────

test "a function that fails, or lies about its type, is FunctionFailed" {
    var e = Env.init();
    defer e.deinit();
    try testing.expectError(error.FunctionFailed, e.run("[1]", "$[?boom()]"));
    try testing.expectError(error.FunctionFailed, e.run("[1]", "$[?liar()==1]"));
    // only when it is called: an empty document never calls it
    try testing.expectEqualStrings("", try e.run("[]", "$[?boom()]"));
}

test "a nodelist result longer than max_matches is TooManyMatches; the work budget bounds a call" {
    var e = Env.init();
    defer e.deinit();
    try testing.expectEqualStrings("$[0]", try e.runOpts("[1]", "$[?many()]", .{ .max_matches = 8 }));
    try testing.expectError(error.TooManyMatches, e.runOpts("[1]", "$[?many()]", .{ .max_matches = 4 }));
    // every call and every node handed over is charged
    var doc: std.ArrayList(u8) = .empty;
    try doc.append(e.arena.allocator(), '[');
    for (0..200) |i| try doc.print(e.arena.allocator(), "{s}{{\"i\":[1,2,3]}}", .{if (i == 0) "" else ","});
    try doc.append(e.arena.allocator(), ']');
    try testing.expectError(error.WorkLimit, e.runOpts(doc.items, "$[?mylen(@.i[*])==3]", .{ .max_work = 300 }));
    try testing.expectEqual(@as(usize, 200), std.mem.count(u8, try e.runOpts(doc.items, "$[?mylen(@.i[*])==3]", .{}), "$["));
}

test "a function's own memory is the query's allocator; a self-containing value cannot run the evaluator away" {
    var e = Env.init();
    defer e.deinit();
    // two cyclic values compared: bounded by the depth limit, not the stack
    try testing.expectError(error.DepthLimit, e.run("[1]", "$[?cycle()==cycle()]"));
}

test "ctx reaches the function; a call is made once per node it is asked about" {
    var calls: usize = 0;
    const fns = [_]js.Function{.{ .name = "tick", .result = .logical, .ctx = &calls, .call = fnCount }};
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try js.compileWith(a, "$[?tick()]", null, &fns);
    const root = try js.parseDocument(a, "[1,2,3,4]", .{});
    try testing.expectEqual(@as(usize, 4), (try js.query(a, root, p, .{})).len);
    try testing.expectEqual(@as(usize, 4), calls);
}

test "OutOfMemory from a function is OutOfMemory from the query" {
    var buf: [64]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const root = try js.parseDocument(arena.allocator(), "[1]", .{});
    const p = try js.compileWith(arena.allocator(), "$[?many()]", null, &test_fns);
    try testing.expectError(error.OutOfMemory, js.query(fba.allocator(), root, p, .{}));
}

// ── Sort and Deduplicate of located nodes (theory/jsonpath) ─────────────────

fn locatedPaths(a: std.mem.Allocator, list: []const js.Located) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (list) |l| {
        if (out.items.len != 0) try out.append(a, ' ');
        try out.appendSlice(a, l.path);
    }
    return out.items;
}

fn locatedFor(a: std.mem.Allocator, doc: []const u8, path: []const u8) ![]js.Located {
    const root = try js.parseDocument(a, doc, .{});
    const l = try js.queryLocated(a, root, try js.compile(a, path, null), .{});
    return a.dupe(js.Located, l);
}

test "sortLocated and deduplicateLocated give theory/jsonpath's answers" {
    var e = Env.init();
    defer e.deinit();
    const a = e.arena.allocator();
    const Case = struct { doc: []const u8, path: []const u8, dedup: []const u8, sorted: []const u8 };
    const cases = [_]Case{
        .{
            .doc = "{\"b\":1,\"a\":[1,2],\"10\":3,\"9\":4}",
            .path = "$..*",
            .dedup = "$['b'] $['a'] $['10'] $['9'] $['a'][0] $['a'][1]",
            .sorted = "$['10'] $['9'] $['a'] $['a'][0] $['a'][1] $['b']",
        },
        .{
            .doc = "[1,2,3]",
            .path = "$[2,0,2,1,0]",
            .dedup = "$[2] $[0] $[1]",
            .sorted = "$[0] $[0] $[1] $[2] $[2]",
        },
        .{
            // names compare by their unescaped bytes: U+000A < U+0020 < U+0027, "é" last
            .doc = "{\"a\\nb\":1,\"a b\":2,\"a'c\":3,\"\\u00e9\":4,\"z\":{\"y\":[0,1,2,3,4,5,6,7,8,9,10,11]}}",
            .path = "$..*",
            .dedup = "", // no duplicates: the list is unchanged
            .sorted = "$['a\\nb'] $['a b'] $['a\\'c'] $['z'] $['z']['y'] $['z']['y'][0] $['z']['y'][1] $['z']['y'][2] $['z']['y'][3] $['z']['y'][4] $['z']['y'][5] $['z']['y'][6] $['z']['y'][7] $['z']['y'][8] $['z']['y'][9] $['z']['y'][10] $['z']['y'][11] $['é']",
        },
        .{
            .doc = "[[1,2],[3,[4,5]],{\"k\":[6]}]",
            .path = "$..[?@]",
            .dedup = "$[0] $[1] $[2] $[0][0] $[0][1] $[1][0] $[1][1] $[1][1][0] $[1][1][1] $[2]['k'] $[2]['k'][0]",
            .sorted = "$[0] $[0][0] $[0][1] $[1] $[1][0] $[1][1] $[1][1][0] $[1][1][1] $[2] $[2]['k'] $[2]['k'][0]",
        },
    };
    for (cases) |c| {
        const list = try locatedFor(a, c.doc, c.path);
        const d = try js.deduplicateLocated(a, try a.dupe(js.Located, list));
        // the kept ones are the first of their path, in order
        const want_dedup = if (c.dedup.len == 0) try locatedPaths(a, list) else c.dedup;
        try testing.expectEqualStrings(want_dedup, try locatedPaths(a, d));
        const s = try a.dupe(js.Located, list);
        js.sortLocated(s);
        try testing.expectEqualStrings(c.sorted, try locatedPaths(a, s));
    }
}

test "compareNormalizedPaths: index before name, numeric indices, names unescaped, prefix first" {
    const o = js.compareNormalizedPaths;
    try testing.expectEqual(std.math.Order.lt, o("$[1]", "$['a']"));
    try testing.expectEqual(std.math.Order.gt, o("$['a']", "$[1]"));
    try testing.expectEqual(std.math.Order.lt, o("$[2]", "$[10]"));
    try testing.expectEqual(std.math.Order.eq, o("$[007]", "$[7]"));
    try testing.expectEqual(std.math.Order.lt, o("$['a']", "$['a'][0]"));
    try testing.expectEqual(std.math.Order.lt, o("$", "$[0]"));
    try testing.expectEqual(std.math.Order.eq, o("$", "$"));
    try testing.expectEqual(std.math.Order.lt, o("$['a']['x']", "$['b']"));
    // "\n" (0x0A) sorts before " " (0x20) once unescaped; the escaped text ('\\' = 0x5C) would say the opposite
    try testing.expectEqual(std.math.Order.lt, o("$['a\\nb']", "$['a b']"));
    try testing.expectEqual(std.math.Order.lt, o("$['a\\u0001']", "$['a\\n']"));
    try testing.expectEqual(std.math.Order.lt, o("$['a\\'']", "$['a(']")); // 0x27 < 0x28
    try testing.expectEqual(std.math.Order.lt, o("$['ab']", "$['b']"));
    try testing.expectEqual(std.math.Order.lt, o("$['a']", "$['ab']")); // a name that is a prefix of another
    // text that is not a normalized path never panics
    for ([_][]const u8{ "", "$[", "$['", "$['a", "$['a'", "$['a\\", "$['a\\u12", "$[9999999999999999999999]", "$['a']junk", "x" }) |bad| {
        _ = o(bad, "$['a']");
        _ = o("$['a']", bad);
        _ = o(bad, bad);
    }
}

test "deduplicateLocated frees what it allocated" {
    const list = try testing.allocator.dupe(js.Located, &.{
        .{ .path = "$[0]", .value = .null },
        .{ .path = "$[0]", .value = .null },
        .{ .path = "$[1]", .value = .null },
    });
    defer testing.allocator.free(list);
    const d = try js.deduplicateLocated(testing.allocator, list);
    try testing.expectEqual(@as(usize, 2), d.len);
    try testing.expectEqualStrings("$[1]", d[1].path);
}

// ── delta mutation 2026-12-13: what the first pass of mutants left open ─────

test "compareNormalizedPaths: text that is no Normalized Path compares as far as it parses" {
    const o = js.compareNormalizedPaths;
    // no leading `$`: the cursor starts at the first byte
    try testing.expectEqual(std.math.Order.lt, o("[1]", "[2]"));
    try testing.expectEqual(std.math.Order.eq, o("['a']", "['a']"));
    // a byte that is no `[` ends the walk, whatever follows it
    try testing.expectEqual(std.math.Order.eq, o("$a0", "$a1"));
    // the `]` of an index is consumed, so the next segment is read
    try testing.expectEqual(std.math.Order.lt, o("$[1][2]", "$[1][3]"));
    // `\b \t \n \f \r` are U+0008, U+0009, U+000A, U+000C, U+000D (RFC 9535 §2.7)
    try testing.expectEqual(std.math.Order.eq, o("$['\\b']", "$['\\u0008']"));
    try testing.expectEqual(std.math.Order.eq, o("$['\\t']", "$['\\u0009']"));
    try testing.expectEqual(std.math.Order.eq, o("$['\\n']", "$['\\u000a']"));
    try testing.expectEqual(std.math.Order.eq, o("$['\\f']", "$['\\u000c']"));
    try testing.expectEqual(std.math.Order.eq, o("$['\\r']", "$['\\u000d']"));
    // `\u` takes four hex digits, even when they end the text
    try testing.expectEqual(std.math.Order.eq, o("$['\\u0041", "$['A"));
    try testing.expectEqual(std.math.Order.lt, o("$['\\u0041", "$['B"));
    // and when it does not have them it reads as the letter `u`, no panic
    try testing.expectEqual(std.math.Order.eq, o("$['\\uZZZZ']", "$['uZZZZ']"));
    try testing.expectEqual(std.math.Order.eq, o("$['\\u41']", "$['u41']"));
}

test "a custom function name: digits and underscores after the first letter, 64 bytes at most" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const doc = try js.parseDocument(a, "[1,2]", .{});
    const names = [_][]const u8{ "d2", "to_x", "a_1_b" };
    for (names) |n| {
        const fns = [_]js.Function{.{ .name = n, .params = &.{.value}, .result = .value, .call = fnDouble }};
        const text = try std.fmt.allocPrint(a, "$[?{s}(@)==4]", .{n});
        const p = try js.compileWith(a, text, null, &fns);
        const got = try js.query(a, doc, p, .{});
        try testing.expectEqual(@as(usize, 1), got.len);
    }
    // a name of exactly 64 bytes is valid, 65 is not
    var long: [65]u8 = undefined;
    @memset(&long, 'a');
    const ok = [_]js.Function{.{ .name = long[0..64], .params = &.{.value}, .result = .value, .call = fnDouble }};
    _ = try js.compileWith(a, "$", null, &ok);
    const bad = [_]js.Function{.{ .name = long[0..65], .params = &.{.value}, .result = .value, .call = fnDouble }};
    try testing.expectError(error.InvalidRegistry, js.compileWith(a, "$", null, &bad));
    // a name that is not followed by `(` is no call, wherever the text ends
    var e = Env.init();
    defer e.deinit();
    try e.refused("$[?double");
    try e.refused("$[?double 1) == 2]");
}

test "a registry of exactly 256 functions is valid, 257 is not" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fns = try a.alloc(js.Function, 257);
    for (fns, 0..) |*f, i| f.* = .{ .name = try std.fmt.allocPrint(a, "f{d}", .{i}), .params = &.{.value}, .result = .value, .call = fnDouble };
    _ = try js.compileWith(a, "$", null, fns[0..256]);
    try testing.expectError(error.InvalidRegistry, js.compileWith(a, "$", null, fns));
}

test "a nodelist result of exactly max_matches nodes is allowed; one node is a true test" {
    var e = Env.init();
    defer e.deinit();
    // `many` returns five nodes
    try testing.expectEqualStrings("$[0]", try e.runOpts("[1]", "$[?many()]", .{ .max_matches = 5 }));
    // `tail` of two nodes is one node: not empty, so true
    try testing.expectEqualStrings("$[0]", try e.run("[{\"i\":[1,2]}]", "$[?tail(@.i[*])]"));
}

/// The least `max_work` with which `path` over `doc` runs.
fn leastWork(e: *Env, doc: []const u8, path: []const u8) !usize {
    var lo: usize = 1;
    var hi: usize = 1 << 22;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (e.runOpts(doc, path, .{ .max_work = mid })) |_| hi = mid else |err| {
            if (err != error.WorkLimit) return err;
            lo = mid + 1;
        }
    }
    return lo;
}

test "the nodes handed to a function and the nodes it returns are charged to the work budget" {
    var e = Env.init();
    defer e.deinit();
    const a = e.arena.allocator();
    const n = 1000;
    var doc: std.ArrayList(u8) = .empty;
    try doc.appendSlice(a, "[{\"i\":[");
    for (0..n) |i| try doc.print(a, "{s}{d}", .{ if (i == 0) "" else ",", i });
    try doc.appendSlice(a, "]}]");
    // the same walk of `@.i[*]`, with the nodes only counted, then handed to a function
    const plain = try leastWork(&e, doc.items, "$[?count(@.i[*])==1000]");
    const handed = try leastWork(&e, doc.items, "$[?mylen(@.i[*])==1000]");
    try testing.expect(handed >= plain + n / 2);
    // `tail` hands n back as n - 1 nodes more
    const returned = try leastWork(&e, doc.items, "$[?tail(@.i[*])]");
    const first_only = try leastWork(&e, doc.items, "$[?first(@.i[*])==0]");
    try testing.expect(returned >= first_only + n / 2);
}

test "call nesting as deep as a path may be nests all the way down" {
    var e = Env.init();
    defer e.deinit();
    const a = e.arena.allocator();
    var deepest: usize = 0;
    for (1..40) |n| {
        var text: std.ArrayList(u8) = .empty;
        try text.appendSlice(a, "$[?");
        for (0..n) |_| try text.appendSlice(a, "double(");
        try text.appendSlice(a, "@");
        for (0..n) |_| try text.append(a, ')');
        try text.appendSlice(a, ">0]");
        const p = js.compileWith(a, text.items, null, &test_fns) catch continue;
        deepest = n;
        const root = try js.parseDocument(a, "[1]", .{});
        // whatever the path accepts, the query runs it
        _ = try js.query(a, root, p, .{});
    }
    try testing.expect(deepest >= 8);
}
