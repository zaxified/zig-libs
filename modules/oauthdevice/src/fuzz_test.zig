// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for oauthdevice (2026-12-03).
//!
//! - `od-json`: one whole flow (discovery, device authorization, first token
//!   poll) over generated JSON answers: objects with the known fields and
//!   unknown ones (near-names, nested values up to the depth limit and past
//!   it), keys and strings written with random escapes (`\n \/ \" \uXXXX`,
//!   surrogate pairs), numbers of every shape, fields in any order, with
//!   whitespace anywhere. A model of the SPEC predicts the outcome of an
//!   undamaged document exactly: the access token, or the first refusal in
//!   the flow's order (a field twice, of another type, missing, a value
//!   nested past 16; issuer mismatch; no or insecure endpoint; a declined
//!   prompt), the prompt's contents, the requests' URLs, methods and client
//!   authentication. A byte-damaged document must give a value or a named
//!   `od.Error`, and a document that is not JSON must not succeed.
//! - `od-flow`: generated token poll sequences (statuses 200/400/401 and
//!   others, content types valid and not, `authorization_pending`,
//!   `slow_down`, other errors, a success, answers of the wrong shape for
//!   their status, bodies around 256 KiB), an interval of any spelling, a
//!   discovery or device answer refused for its status, type or size, a
//!   declined prompt, a canceled wait. The model predicts the outcome, the
//!   number of requests, whether the prompt was shown, and the recorded
//!   waits (1 s floor, +5 per `slow_down`, 5 when no interval is given).
//!
//! Both run over an allocator that finds leaks. Driver: `OD_FUZZ=<runs>[,<first
//! seed>]` (testkit's fuzz driver).

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const od = @import("root.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

fn fail(comptime fmt: []const u8, args: anytype) error{FuzzOracle} {
    std.debug.print("oauthdevice fuzz: " ++ fmt ++ "\n", args);
    return error.FuzzOracle;
}

// ── generating text and JSON ────────────────────────────────────────────────

fn ws(comptime S: type, src: *S, w: *Writer) !void {
    if (src.valueRangeAtMost(u8, 0, 5) != 0) return;
    const pool = [_][]const u8{ " ", "\n", "\t ", "\r\n", "  " };
    try w.writeAll(pool[src.index(pool.len)]);
}

/// UTF-8 text of up to `max` characters, ASCII (printable and control), the
/// characters JSON must escape, and multi-byte ones.
fn genText(comptime S: type, src: *S, a: Allocator, min: u8, max: u8) ![]const u8 {
    const multi = [_][]const u8{ "\u{e9}", "\u{20ac}", "\u{1f600}", "\u{7ff}", "\u{ffff}", "\u{10000}" };
    var out: std.ArrayList(u8) = .empty;
    const n = src.valueRangeAtMost(u8, min, @max(min, max));
    for (0..n) |_| switch (src.valueRangeAtMost(u8, 0, 9)) {
        0...4 => try out.append(a, src.valueRangeAtMost(u8, 0x20, 0x7e)),
        5 => try out.append(a, if (src.value(bool)) src.valueRangeAtMost(u8, 0, 0x1f) else 0x7f),
        6 => try out.appendSlice(a, multi[src.index(multi.len)]),
        7 => try out.append(a, "\"\\/"[src.index(3)]),
        else => try out.append(a, "abcdefghijklmnopqrstuvwxyz0123456789"[src.index(36)]),
    };
    return out.items;
}

fn uEscape(comptime S: type, src: *S, w: *Writer, u: u16) !void {
    if (src.value(bool)) try w.print("\\u{x:0>4}", .{u}) else try w.print("\\u{X:0>4}", .{u});
}

/// `s` (UTF-8) as a JSON string literal, each escape chosen at random.
fn renderStr(comptime S: type, src: *S, w: *Writer, s: []const u8) !void {
    try w.writeByte('"');
    var it = (std.unicode.Utf8View.init(s) catch unreachable).iterator();
    while (it.nextCodepoint()) |cp| switch (cp) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '/' => if (src.value(bool)) try w.writeAll("\\/") else try w.writeByte('/'),
        0x08 => if (src.value(bool)) try w.writeAll("\\b") else try uEscape(S, src, w, 8),
        0x0c => if (src.value(bool)) try w.writeAll("\\f") else try uEscape(S, src, w, 0x0c),
        '\n' => if (src.value(bool)) try w.writeAll("\\n") else try uEscape(S, src, w, '\n'),
        '\r' => if (src.value(bool)) try w.writeAll("\\r") else try uEscape(S, src, w, '\r'),
        '\t' => if (src.value(bool)) try w.writeAll("\\t") else try uEscape(S, src, w, '\t'),
        0...7, 0x0b, 0x0e...0x1f => try uEscape(S, src, w, @intCast(cp)),
        else => {
            if (cp < 0x80) {
                if (src.valueRangeAtMost(u8, 0, 7) == 0) try uEscape(S, src, w, @intCast(cp)) else try w.writeByte(@intCast(cp));
            } else if (src.valueRangeAtMost(u8, 0, 3) == 0) {
                if (cp <= 0xffff) {
                    try uEscape(S, src, w, @intCast(cp));
                } else {
                    const v = cp - 0x10000;
                    try uEscape(S, src, w, @intCast(0xd800 + (v >> 10)));
                    try uEscape(S, src, w, @intCast(0xdc00 + (v & 0x3ff)));
                }
            } else {
                var buf: [4]u8 = undefined;
                const len = std.unicode.utf8Encode(cp, &buf) catch unreachable;
                try w.writeAll(buf[0..len]);
            }
        },
    };
    try w.writeByte('"');
}

fn strJson(comptime S: type, src: *S, a: Allocator, s: []const u8) ![]const u8 {
    var w: Writer.Allocating = .init(a);
    try renderStr(S, src, &w.writer, s);
    return w.written();
}

/// The text of a JSON number: a fixed spelling of an edge case, or a
/// random one (no leading zeros, fraction, exponent).
fn genNumber(comptime S: type, src: *S, a: Allocator) ![]const u8 {
    const pool = [_][]const u8{
        "0",           "1",           "5",                   "1.5",        "0.2",        "2.1",   "600.7", "2147483642",
        "2147483643",  "2147483646",  "2147483646.5",        "2147483647", "2147483648", "-1",    "-0",    "1e3",
        "1E3",         "1e+2",        "1e-2",                "1e400",      "-1e400",     "1e12",  "-1e12", "4294967296",
        "-2147483648", "-2147483649", "9223372036854775808", "0.0000001",  "1.0",        "0.999", "3600",  "86400",
    };
    if (src.valueRangeAtMost(u8, 0, 2) != 0) return pool[src.index(pool.len)];
    var w: Writer.Allocating = .init(a);
    if (src.valueRangeAtMost(u8, 0, 4) == 0) try w.writer.writeByte('-');
    if (src.valueRangeAtMost(u8, 0, 4) == 0) {
        try w.writer.writeByte('0');
    } else {
        try w.writer.writeByte('1' + src.valueRangeAtMost(u8, 0, 8));
        for (0..src.valueRangeAtMost(u8, 0, 11)) |_| try w.writer.writeByte('0' + src.valueRangeAtMost(u8, 0, 9));
    }
    if (src.valueRangeAtMost(u8, 0, 2) == 0) {
        try w.writer.writeByte('.');
        for (0..1 + src.valueRangeAtMost(u8, 0, 4)) |_| try w.writer.writeByte('0' + src.valueRangeAtMost(u8, 0, 9));
    }
    if (src.valueRangeAtMost(u8, 0, 5) == 0) {
        try w.writer.writeByte(if (src.value(bool)) 'e' else 'E');
        if (src.value(bool)) try w.writer.writeByte(if (src.value(bool)) '-' else '+');
        for (0..1 + src.valueRangeAtMost(u8, 0, 2)) |_| try w.writer.writeByte('0' + src.valueRangeAtMost(u8, 0, 9));
    }
    return w.written();
}

/// Any JSON value with at most `budget` levels of containers; the depth it
/// has (a scalar 0, a container one more than its deepest child).
fn genJson(comptime S: type, src: *S, a: Allocator, w: *Writer, budget: u8) !u8 {
    switch (src.valueRangeAtMost(u8, 0, if (budget == 0) 4 else 8)) {
        0 => try renderStr(S, src, w, try genText(S, src, a, 0, 12)),
        1 => try w.writeAll(try genNumber(S, src, a)),
        2 => try w.writeAll("true"),
        3 => try w.writeAll("false"),
        4 => try w.writeAll("null"),
        5, 6 => {
            var deepest: u8 = 0;
            try w.writeByte('[');
            const n = src.valueRangeAtMost(u8, 0, 3);
            for (0..n) |i| {
                if (i != 0) try w.writeByte(',');
                try ws(S, src, w);
                deepest = @max(deepest, try genJson(S, src, a, w, budget - 1));
                try ws(S, src, w);
            }
            try w.writeByte(']');
            return deepest + 1;
        },
        else => {
            var deepest: u8 = 0;
            try w.writeByte('{');
            const n = src.valueRangeAtMost(u8, 0, 3);
            for (0..n) |i| {
                if (i != 0) try w.writeByte(',');
                // Few distinct keys: a nested object repeats one now and then,
                // which only the top level of an answer may not do.
                try renderStr(S, src, w, "kab"[src.index(3)..][0..1]);
                try ws(S, src, w);
                try w.writeByte(':');
                try ws(S, src, w);
                deepest = @max(deepest, try genJson(S, src, a, w, budget - 1));
            }
            try w.writeByte('}');
            return deepest + 1;
        },
    }
    return 0;
}

/// A chain of `n` nested containers around a number.
fn deepChain(comptime S: type, src: *S, w: *Writer, n: usize, closers: *std.ArrayList(u8), a: Allocator) !void {
    closers.clearRetainingCapacity();
    for (0..n) |_| {
        if (src.value(bool)) {
            try w.writeByte('[');
            try closers.append(a, ']');
        } else {
            try w.writeAll("{\"k\":");
            try closers.append(a, '}');
        }
    }
    try w.writeByte('1');
    var i = closers.items.len;
    while (i > 0) {
        i -= 1;
        try w.writeByte(closers.items[i]);
    }
}

// ── building one JSON answer ────────────────────────────────────────────────

const Kind = enum { string, number, strings };
const FieldSpec = struct { name: []const u8, kind: Kind, required: bool = false };

const Field = struct { key: []const u8, value: []const u8 };

/// What the module must do with the answer it reads from this text.
const Built = struct {
    text: []const u8,
    bad: bool,
    /// A known field's name was written with an escape in it.
    escaped_key: bool = false,
    /// An unknown field held a value nested exactly as deep as allowed.
    at_limit: bool = false,
};

/// A JSON value of another type than `kind`.
fn wrongValue(comptime S: type, src: *S, _: Allocator, kind: Kind) ![]const u8 {
    const strings = [_][]const u8{ "[\"a\",1]", "[null]", "[[\"a\"]]", "[{}]", "[true]", "\"x\"", "5", "null", "{}", "false" };
    const non_strings = [_][]const u8{ "5", "true", "null", "{}", "[]", "[\"a\"]", "-1.5" };
    const non_numbers = [_][]const u8{ "\"5\"", "true", "null", "[]", "{}", "\"\"", "[1]" };
    return switch (kind) {
        .string => non_strings[src.index(non_strings.len)],
        .number => non_numbers[src.index(non_numbers.len)],
        .strings => strings[src.index(strings.len)],
    };
}

const near_names = [_][]const u8{ "Issuer", "TOKEN_ENDPOINT", "token_endpoint ", "device_code2", "Interval", "expires_in_", "", "access_token\u{0}", "error_", "x", "\u{e9}", "a\"b", "_" };

/// The answer with the fields of `specs`: `goods[i]` is the JSON text of
/// field i's value (null: left out). Unknown fields come with it; with `sem`
/// one semantic fault is made (a required field gone, a value of another
/// type, a field twice, a value nested past the limit), which the module must
/// refuse.
fn build(comptime S: type, src: *S, a: Allocator, specs: []const FieldSpec, goods_in: []const ?[]const u8, sem: bool) !Built {
    const goods = try a.dupe(?[]const u8, goods_in);
    var fields: std.ArrayList(Field) = .empty;
    var bad = false;
    var extra: std.ArrayList(Field) = .empty;
    var deep_tail: ?[]const u8 = null;
    if (sem) switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => {
            // A required field left out.
            const i = src.index(specs.len);
            if (specs[i].required and goods[i] != null) {
                goods[i] = null;
                bad = true;
            }
        },
        1 => {
            // A value of another type.
            const i = src.index(specs.len);
            goods[i] = try wrongValue(S, src, a, specs[i].kind);
            bad = true;
        },
        2 => {
            // A known field twice, perhaps spelled differently.
            const i = src.index(specs.len);
            if (goods[i] != null) {
                try extra.append(a, .{ .key = try strJson(S, src, a, specs[i].name), .value = try wrongValue(S, src, a, specs[i].kind) });
                bad = true;
            }
        },
        3 => {
            var w: Writer.Allocating = .init(a);
            var closers: std.ArrayList(u8) = .empty;
            try deepChain(S, src, &w.writer, od.max_nesting + src.valueRangeAtMost(u8, 0, 3), &closers, a);
            deep_tail = w.written();
            bad = true;
        },
        4 => {
            // An unknown field twice.
            const key = near_names[src.index(near_names.len)];
            try extra.append(a, .{ .key = try strJson(S, src, a, key), .value = "1" });
            try extra.append(a, .{ .key = try strJson(S, src, a, key), .value = "{}" });
            bad = true;
        },
        else => {},
    };
    var escaped_key = false;
    for (specs, goods) |sp, g| if (g) |v| {
        const key = try strJson(S, src, a, sp.name);
        if (!std.mem.eql(u8, key[1 .. key.len - 1], sp.name)) escaped_key = true;
        try fields.append(a, .{ .key = key, .value = v });
    };
    try fields.appendSlice(a, extra.items);
    if (deep_tail) |t| try fields.append(a, .{ .key = "\"deep\"", .value = t });
    // Sometimes a value nested as deep as the limit allows (or one less).
    var at_limit = false;
    if (!bad and src.valueRangeAtMost(u8, 0, 9) == 0) {
        var cw: Writer.Allocating = .init(a);
        var closers: std.ArrayList(u8) = .empty;
        const n = (od.max_nesting - 2) + src.valueRangeAtMost(u8, 0, 1);
        try deepChain(S, src, &cw.writer, n, &closers, a);
        try fields.append(a, .{ .key = "\"limit\"", .value = cw.written() });
        at_limit = n == od.max_nesting - 1; // the top-level object is the first level
    }
    // Unknown fields, each key once (a name nearly one of the known ones, or a
    // fresh one), their values of any shape up to the depth limit.
    const first = src.index(near_names.len);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |i| {
        if (i > 2 and src.value(bool)) break;
        if (i >= near_names.len) break;
        const key = if (src.value(bool)) near_names[(first + i) % near_names.len] else try std.fmt.allocPrint(a, "unknown-{d}", .{i});
        // A near-name may repeat a fresh one's spelling, never another near-name's.
        var taken = false;
        for (fields.items) |f| {
            if (std.mem.eql(u8, f.key, key)) taken = true;
        }
        if (taken) continue;
        var vw: Writer.Allocating = .init(a);
        _ = try genJson(S, src, a, &vw.writer, od.max_nesting - 1);
        try fields.append(a, .{ .key = try strJson(S, src, a, key), .value = vw.written() });
    }
    // The near-names do not repeat each other's decoded text above: their
    // escaped spellings differ, so make sure here that no two unknown keys
    // decode alike.
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var keep: std.ArrayList(Field) = .empty;
    for (fields.items) |f| {
        const decoded = std.json.parseFromSliceLeaky([]const u8, a, f.key, .{}) catch unreachable;
        const known_or_dup = (try seen.fetchPut(a, decoded, {})) != null;
        // Faults made on purpose repeat a key; the rest must not.
        if (known_or_dup and !bad) continue;
        try keep.append(a, f);
    }
    // Shuffle.
    var i = keep.items.len;
    while (i > 1) {
        i -= 1;
        const j = src.index(i + 1);
        std.mem.swap(Field, &keep.items[i], &keep.items[j]);
    }
    var w: Writer.Allocating = .init(a);
    try ws(S, src, &w.writer);
    try w.writer.writeByte('{');
    for (keep.items, 0..) |f, n| {
        if (n != 0) try w.writer.writeByte(',');
        try ws(S, src, &w.writer);
        try w.writer.writeAll(f.key);
        try ws(S, src, &w.writer);
        try w.writer.writeByte(':');
        try ws(S, src, &w.writer);
        try w.writer.writeAll(f.value);
        try ws(S, src, &w.writer);
    }
    try w.writer.writeByte('}');
    try ws(S, src, &w.writer);
    return .{ .text = w.written(), .bad = bad, .escaped_key = escaped_key, .at_limit = at_limit };
}

/// `buf` with 1-3 faults of the kind a broken or hostile provider makes: a
/// byte changed, a structural character put in or taken out, the text cut or
/// part of it repeated.
fn damage(comptime S: type, src: *S, a: Allocator, text: []const u8) ![]const u8 {
    var cur = try a.dupe(u8, text);
    const structural = "\"{}[],:\\ 0-.eEtfn\x00u/";
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        if (cur.len == 0) break;
        const at = src.index(cur.len);
        switch (src.valueRangeAtMost(u8, 0, 6)) {
            0 => cur[at] = src.value(u8),
            1 => cur[at] = structural[src.index(structural.len)],
            2 => {
                var out: std.ArrayList(u8) = .empty;
                try out.appendSlice(a, cur[0..at]);
                try out.appendSlice(a, cur[at + 1 ..]);
                cur = out.items;
            },
            3 => {
                var out: std.ArrayList(u8) = .empty;
                try out.appendSlice(a, cur[0..at]);
                try out.append(a, structural[src.index(structural.len)]);
                try out.appendSlice(a, cur[at..]);
                cur = out.items;
            },
            4 => cur = cur[0..at],
            5 => cur = cur[0..@max(at, cur.len -| 4)],
            else => {
                const n = @min(cur.len - at, 1 + src.index(24));
                var out: std.ArrayList(u8) = .empty;
                try out.appendSlice(a, cur[0 .. at + n]);
                try out.appendSlice(a, cur[at .. at + n]);
                try out.appendSlice(a, cur[at + n ..]);
                cur = out.items;
            },
        }
    }
    return cur;
}

// ── the scripted provider, the clock, the prompt ────────────────────────────

const Step = struct {
    status: u16 = 200,
    content_type: ?[]const u8 = "application/json",
    body: []const u8,
};

const Provider = struct {
    steps: []const Step,
    /// Requests made, the refused one included.
    calls: usize = 0,
    disc: []const u8,
    device: []const u8,
    token: []const u8,
    check_urls: bool = true,
    secret: bool,
    /// The first rule of the wire format a request broke.
    bad: ?[]const u8 = null,

    fn tripper(p: *Provider) http.Client.RoundTripper {
        return .{ .ctx = p, .round_trip = roundTrip };
    }

    fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const p: *Provider = @ptrCast(@alignCast(ctx.?));
        const i = p.calls;
        p.calls += 1;
        if (p.bad == null) p.bad = p.check(i, req);
        if (i >= p.steps.len) return error.ConnectFailed;
        const s = p.steps[i];
        var hs: [1]http.Header = undefined;
        const headers: []const http.Header = if (s.content_type) |ct| blk: {
            hs[0] = .{ .name = "Content-Type", .value = ct };
            break :blk &hs;
        } else &.{};
        return c.synthetic(.{ .status = s.status, .headers = headers, .body = s.body });
    }

    fn check(p: *const Provider, i: usize, req: http.Client.RoundTripRequest) ?[]const u8 {
        if (p.check_urls) {
            var buf: [1024]u8 = undefined;
            const got = std.fmt.bufPrint(&buf, "{t}://{s}{s}", .{ req.url.scheme, req.url.host, req.url.path }) catch return "request URL too long";
            const want = if (i == 0) p.disc else if (i == 1) p.device else p.token;
            if (!std.ascii.eqlIgnoreCase(got, want)) return "request URL";
        }
        if (req.method != (if (i == 0) http.Method.get else http.Method.post)) return "request method";
        var accept = false;
        var form = false;
        var auth: ?[]const u8 = null;
        for (req.headers) |h| {
            if (std.mem.eql(u8, h.name, "Accept") and std.mem.eql(u8, h.value, "application/json")) accept = true;
            if (std.mem.eql(u8, h.name, "Content-Type") and std.mem.eql(u8, h.value, "application/x-www-form-urlencoded")) form = true;
            if (std.ascii.eqlIgnoreCase(h.name, "authorization")) auth = h.value;
        }
        if (!accept) return "no Accept: application/json";
        if (i == 0) {
            if (auth != null or form or req.body != null) return "discovery GET carries a body or credentials";
            return null;
        }
        if (!form) return "POST without the form content type";
        const body = req.body orelse "";
        const has_id = std.mem.find(u8, body, "client_id=") != null;
        if (p.secret) {
            if (auth == null or !std.mem.startsWith(u8, auth.?, "Basic ")) return "no Basic authorization with a secret";
            if (has_id) return "client_id in the body next to Basic";
        } else {
            if (auth != null) return "Authorization without a secret";
            if (!has_id) return "no client_id in the body";
        }
        if (i >= 2) {
            if (std.mem.find(u8, body, "device_code=") == null) return "poll without device_code";
            if (std.mem.find(u8, body, "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code") == null) return "poll without the grant type";
        }
        return null;
    }
};

/// An `Io` whose sleep records the duration instead of waiting (and fails as
/// canceled at the `cancel_at`th wait, when set).
const Clock = struct {
    waits: [32]i64 = undefined,
    n: usize = 0,
    cancel_at: ?usize = null,

    fn sleep(ud: ?*anyopaque, t: std.Io.Timeout) std.Io.Cancelable!void {
        const c: *Clock = @ptrCast(@alignCast(ud.?));
        if (c.cancel_at) |k| if (k == c.n) return error.Canceled;
        if (c.n == c.waits.len) return error.Canceled;
        c.waits[c.n] = @intCast(@divTrunc(t.duration.raw.nanoseconds, std.time.ns_per_s));
        c.n += 1;
    }

    fn io(c: *Clock) std.Io {
        const vt = comptime blk: {
            var v = std.Io.failing.vtable.*;
            v.sleep = sleep;
            break :blk v;
        };
        return .{ .userdata = c, .vtable = &vt };
    }
};

const Prompter = struct {
    a: Allocator,
    shown: usize = 0,
    decline: bool = false,
    uri: []const u8 = "",
    code: []const u8 = "",
    complete: ?[]const u8 = null,
    expires_in: i32 = 0,

    fn hook(p: *Prompter) od.PromptHook {
        return .{ .ctx = p, .show = show };
    }
    fn show(ctx: ?*anyopaque, pr: od.Prompt) error{Declined}!void {
        const p: *Prompter = @ptrCast(@alignCast(ctx.?));
        p.shown += 1;
        // Copies: the answer the strings point into goes away with the poll.
        p.uri = p.a.dupe(u8, pr.verification_uri) catch return error.Declined;
        p.code = p.a.dupe(u8, pr.user_code) catch return error.Declined;
        p.complete = if (pr.verification_uri_complete) |c| (p.a.dupe(u8, c) catch return error.Declined) else null;
        p.expires_in = pr.expires_in;
        if (p.decline) return error.Declined;
    }
};

const Rig = struct {
    provider: Provider,
    clock: Clock = .{},
    prompter: Prompter,
    diag: od.Diagnostic = .{},
};

const FlowOptions = struct {
    issuer: []const u8,
    discovery_uri: []const u8,
    client_id: []const u8,
    secret: ?[]const u8,
    scope: ?[]const u8,
    allow_http: bool,
};

fn execute(gpa: Allocator, rig: *Rig, o: FlowOptions) od.Error![]u8 {
    var c = http.Client.init(testing.io, gpa, .{ .round_tripper = rig.provider.tripper() });
    defer c.deinit();
    // A dirtied Diagnostic: the call clears it.
    rig.diag.len = 3;
    return od.token(&c, gpa, .{
        .issuer = o.issuer,
        .discovery_uri = o.discovery_uri,
        .client_id = o.client_id,
        .client_secret = o.secret,
        .scope = o.scope,
        .prompt = rig.prompter.hook(),
        .allow_http = o.allow_http,
        .io = rig.clock.io(),
    }, &rig.diag);
}

// ── the model of the SPEC ───────────────────────────────────────────────────

fn isHttpsModel(url: []const u8) bool {
    const want = "https://";
    return url.len >= want.len and std.ascii.eqlIgnoreCase(url[0..want.len], want);
}

/// SPEC: `application/json`, case aside, then the end or `;` (spaces or tabs
/// before it); nothing else may follow.
fn contentTypeOk(ct: ?[]const u8) bool {
    const v = ct orelse return false;
    const want = "application/json";
    if (v.len < want.len or !std.ascii.eqlIgnoreCase(v[0..want.len], want)) return false;
    const rest = v[want.len..];
    if (rest.len == 0) return true;
    const t = std.mem.trimStart(u8, rest, " \t");
    return t.len != 0 and t[0] == ';';
}

/// SPEC: rounded up, at least 1, at most `i32` max.
fn intervalOf(x: f64) i64 {
    const up = @ceil(x);
    if (up < 1) return 1;
    if (up >= 2147483647.0) return 2147483647;
    return @intFromFloat(up);
}

/// SPEC: rounded down, clamped to `i32`.
fn expiresOf(x: f64) i32 {
    const down = @floor(x);
    if (down >= 2147483647.0) return std.math.maxInt(i32);
    if (down <= -2147483648.0) return std.math.minInt(i32);
    return @intFromFloat(down);
}

fn numberOf(text: []const u8) f64 {
    return std.fmt.parseFloat(f64, text) catch unreachable;
}

const Expect = struct {
    err: ?od.Error = null,
    token: []const u8 = "",
    calls: usize = 0,
    shown: usize = 0,
};

/// Reads the flow's outcome against the model; the token is freed.
fn judge(gpa: Allocator, rig: *Rig, got: od.Error![]u8, want: Expect, what: []const u8) !void {
    if (rig.provider.bad) |b| return fail("{s}: {s}", .{ what, b });
    if (rig.provider.calls != want.calls) return fail("{s}: {d} requests, model {d}", .{ what, rig.provider.calls, want.calls });
    if (rig.prompter.shown != want.shown) return fail("{s}: prompted {d} times, model {d}", .{ what, rig.prompter.shown, want.shown });
    if (got) |t| {
        defer gpa.free(t);
        if (want.err) |e| return fail("{s}: token {x} returned, model: {t}", .{ what, t, e });
        if (!std.mem.eql(u8, t, want.token)) return fail("{s}: token {x}, model {x}", .{ what, t, want.token });
        if (rig.diag.message().len != 0) return fail("{s}: success left a message: {s}", .{ what, rig.diag.message() });
    } else |e| {
        const w = want.err orelse return fail("{s}: {t}, model: token {x}", .{ what, e, want.token });
        if (e != w) return fail("{s}: {t}, model {t}", .{ what, e, w });
        // Cancelation and memory are the caller's own; every refusal says why.
        if (e != error.Canceled and e != error.OutOfMemory and rig.diag.message().len == 0) return fail("{s}: {t} without a Diagnostic", .{ what, e });
    }
}

// ── od-json ─────────────────────────────────────────────────────────────────

const JsonLabel = enum {
    genuine_ok,
    refused_semantic,
    issuer_mismatch,
    no_device_endpoint,
    insecure_endpoint,
    declined,
    damaged_ok,
    damaged_error,
    damaged_not_json,
    escaped_known_key,
    deep_unknown_ok,
    http_allowed,
};
const JsonMark = Marker(JsonLabel);

const sec_hosts = [_][]const u8{ "idp.example", "a.test", "b.example.org" };
const paths = [_][]const u8{ "/token", "/device", "/oauth2/v2.0/devicecode", "/.well-known/openid-configuration", "/a/b/c", "/x" };

/// An endpoint URL: https in either case, plain http, or junk the module
/// must refuse before it fetches anything (never with `allow_http`, which
/// makes the client fetch it).
fn genEndpoint(comptime S: type, src: *S, a: Allocator, allow_http: bool, tidy: bool) ![]const u8 {
    const host = sec_hosts[src.index(sec_hosts.len)];
    const path = paths[src.index(paths.len)];
    const pick = if (tidy) src.valueRangeAtMost(u8, 0, 6) else src.valueRangeAtMost(u8, 0, 9);
    if (allow_http) {
        return std.fmt.allocPrint(a, "{s}://{s}{s}", .{ if (pick < 4) "http" else "https", host, path });
    }
    return switch (pick) {
        0...5 => std.fmt.allocPrint(a, "https://{s}{s}", .{ host, path }),
        6 => std.fmt.allocPrint(a, "HTTPS://{s}{s}", .{ host, path }),
        7 => std.fmt.allocPrint(a, "http://{s}{s}", .{ host, path }),
        8 => try a.dupe(u8, ([_][]const u8{ "", "ftp://x/y", "https:/x/y", "htps://x/y", "//x/y", "https:", "HTTPS", "x" })[src.index(8)]),
        else => try genText(S, src, a, 0, 20),
    };
}

fn fuzzJson(comptime S: type, src: *S, gpa: Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const allow_http = src.valueRangeAtMost(u8, 0, 4) == 0;
    const issuer = if (src.value(bool)) "https://issuer.example" else try genText(S, src, a, 0, 30);
    // Most flows have only secure endpoints, so that most reach the end.
    const tidy = src.valueRangeAtMost(u8, 0, 3) != 0;
    const disc_uri = try genEndpoint(S, src, a, allow_http, tidy);
    const device_ep = try genEndpoint(S, src, a, allow_http, tidy);
    const token_ep = try genEndpoint(S, src, a, allow_http, tidy);
    const decline = src.valueRangeAtMost(u8, 0, 7) == 0;
    const client_id = try genText(S, src, a, 0, 12);
    const secret: ?[]const u8 = if (src.value(bool)) try genText(S, src, a, 0, 12) else null;
    const scope: ?[]const u8 = switch (src.valueRangeAtMost(u8, 0, 2)) {
        0 => null,
        1 => "",
        else => try genText(S, src, a, 1, 12),
    };

    // Discovery.
    const doc_issuer: []const u8 = switch (src.valueRangeAtMost(u8, 0, 19)) {
        0 => try std.mem.concat(a, u8, &.{ issuer, "/" }),
        1 => try std.mem.concat(a, u8, &.{ " ", issuer }),
        2 => blk: {
            // Cut before the last character, not inside it.
            var end = issuer.len -| 1;
            while (end > 0 and issuer[end] & 0xc0 == 0x80) end -= 1;
            break :blk issuer[0..end];
        },
        3 => blk: {
            const up = try a.dupe(u8, issuer);
            if (up.len != 0) up[0] = if (std.ascii.isLower(up[0])) std.ascii.toUpper(up[0]) else std.ascii.toLower(up[0]);
            break :blk up;
        },
        else => issuer,
    };
    const have_device = src.valueRangeAtMost(u8, 0, 9) != 0;
    var grants: ?[]const u8 = null;
    if (src.value(bool)) {
        var gw: Writer.Allocating = .init(a);
        try gw.writer.writeByte('[');
        for (0..src.valueRangeAtMost(u8, 0, 3)) |i| {
            if (i != 0) try gw.writer.writeByte(',');
            try renderStr(S, src, &gw.writer, try genText(S, src, a, 0, 10));
        }
        try gw.writer.writeByte(']');
        grants = gw.written();
    }
    const disc_specs = [_]FieldSpec{
        .{ .name = "issuer", .kind = .string, .required = true },
        .{ .name = "token_endpoint", .kind = .string, .required = true },
        .{ .name = "device_authorization_endpoint", .kind = .string },
        .{ .name = "grant_types_supported", .kind = .strings },
    };
    const disc = try build(S, src, a, &disc_specs, &.{
        try strJson(S, src, a, doc_issuer),
        try strJson(S, src, a, token_ep),
        if (have_device) try strJson(S, src, a, device_ep) else null,
        grants,
    }, src.valueRangeAtMost(u8, 0, 7) == 0);

    // Device authorization.
    const device_code = try genText(S, src, a, 0, 20);
    const user_code = try genText(S, src, a, 0, 12);
    const v_uri = try genText(S, src, a, 0, 30);
    const v_url = try genText(S, src, a, 0, 30);
    const v_complete = try genText(S, src, a, 0, 30);
    const have_uri = src.valueRangeAtMost(u8, 0, 3) != 0;
    const have_url = src.valueRangeAtMost(u8, 0, 3) == 0 or (!have_uri and src.valueRangeAtMost(u8, 0, 5) != 0);
    const have_complete = src.value(bool);
    const expires_text = try genNumber(S, src, a);
    const interval_text: ?[]const u8 = if (src.value(bool)) try genNumber(S, src, a) else null;
    const authz_specs = [_]FieldSpec{
        .{ .name = "device_code", .kind = .string, .required = true },
        .{ .name = "user_code", .kind = .string, .required = true },
        .{ .name = "verification_uri", .kind = .string },
        .{ .name = "verification_url", .kind = .string },
        .{ .name = "verification_uri_complete", .kind = .string },
        .{ .name = "expires_in", .kind = .number, .required = true },
        .{ .name = "interval", .kind = .number },
    };
    const authz = try build(S, src, a, &authz_specs, &.{
        try strJson(S, src, a, device_code),
        try strJson(S, src, a, user_code),
        if (have_uri) try strJson(S, src, a, v_uri) else null,
        if (have_url) try strJson(S, src, a, v_url) else null,
        if (have_complete) try strJson(S, src, a, v_complete) else null,
        expires_text,
        interval_text,
    }, src.valueRangeAtMost(u8, 0, 7) == 0);

    // The first token answer: granted.
    const access = try genText(S, src, a, 0, 40);
    const token_type = try genText(S, src, a, 0, 8);
    const tok_specs = [_]FieldSpec{
        .{ .name = "access_token", .kind = .string, .required = true },
        .{ .name = "token_type", .kind = .string, .required = true },
    };
    const tok = try build(S, src, a, &tok_specs, &.{
        try strJson(S, src, a, access),
        try strJson(S, src, a, token_type),
    }, src.valueRangeAtMost(u8, 0, 7) == 0);

    // The model, in the flow's order.
    var want: Expect = .{};
    const doc_ok = !(disc.bad or authz.bad or tok.bad);
    if (!allow_http and !isHttpsModel(disc_uri)) {
        want.err = error.InsecureEndpoint;
    } else if (disc.bad) {
        want = .{ .err = error.InvalidResponse, .calls = 1 };
    } else if (!std.mem.eql(u8, doc_issuer, issuer)) {
        want = .{ .err = error.IssuerMismatch, .calls = 1 };
    } else if (!have_device) {
        want = .{ .err = error.NoDeviceEndpoint, .calls = 1 };
    } else if (!allow_http and (!isHttpsModel(device_ep) or !isHttpsModel(token_ep))) {
        want = .{ .err = error.InsecureEndpoint, .calls = 1 };
    } else if (authz.bad or !(have_uri or have_url)) {
        want = .{ .err = error.InvalidResponse, .calls = 2 };
    } else if (tok.bad) {
        want = .{ .err = error.InvalidResponse, .calls = 3 };
    } else if (decline) {
        want = .{ .err = error.PromptDeclined, .calls = 3, .shown = 1 };
    } else want = .{ .token = access, .calls = 3, .shown = 1 };

    // A fault in the bytes: the outcome is open, but a text that is not JSON
    // is never accepted, and nothing panics or leaks.
    var bodies = [3][]const u8{ disc.text, authz.text, tok.text };
    const damaged = src.valueRangeAtMost(u8, 0, 4) == 0;
    var which: usize = 0;
    if (damaged) {
        which = src.index(3);
        bodies[which] = try damage(S, src, a, bodies[which]);
    }
    var rig: Rig = .{
        .provider = .{
            .steps = &.{
                .{ .body = bodies[0] },
                .{ .body = bodies[1] },
                .{ .body = bodies[2] },
            },
            .disc = disc_uri,
            .device = device_ep,
            .token = token_ep,
            .check_urls = !damaged,
            .secret = secret != null,
        },
        .prompter = .{ .a = a, .decline = decline },
    };
    const opts: FlowOptions = .{ .issuer = issuer, .discovery_uri = disc_uri, .client_id = client_id, .secret = secret, .scope = scope, .allow_http = allow_http };
    const got = execute(gpa, &rig, opts);

    if (damaged) {
        if (rig.provider.bad) |b| return fail("damaged: {s}", .{b});
        if (got) |t| {
            defer gpa.free(t);
            // Every document up to the one damaged was read; if that is not
            // JSON, the flow cannot have got past it.
            const is_json = try std.json.validate(a, bodies[which]);
            if (!is_json and rig.provider.calls > which) return fail("accepted a document that is not JSON (#{d}): {s}", .{ which, bodies[which] });
            JsonMark.mark(.damaged_ok);
        } else |_| {
            if (!(try std.json.validate(a, bodies[which]))) JsonMark.mark(.damaged_not_json);
            JsonMark.mark(.damaged_error);
        }
        return;
    }
    try judge(gpa, &rig, got, want, "json");

    if (want.err == null) {
        // The prompt carries what the answer said, `verification_uri` over
        // `verification_url`.
        const uri_want = if (have_uri) v_uri else v_url;
        if (!std.mem.eql(u8, rig.prompter.uri, uri_want)) return fail("prompt uri {x}, answer {x}", .{ rig.prompter.uri, uri_want });
        if (!std.mem.eql(u8, rig.prompter.code, user_code)) return fail("prompt code {x}, answer {x}", .{ rig.prompter.code, user_code });
        if ((rig.prompter.complete != null) != have_complete) return fail("prompt complete uri presence", .{});
        if (rig.prompter.complete) |c| if (!std.mem.eql(u8, c, v_complete)) return fail("prompt complete uri {x}, answer {x}", .{ c, v_complete });
        if (rig.prompter.expires_in != expiresOf(numberOf(expires_text))) return fail("expires_in {d} from {s}", .{ rig.prompter.expires_in, expires_text });
        if (rig.clock.n != 0) return fail("waited before the first answer was a token", .{});
        JsonMark.mark(.genuine_ok);
        if (allow_http and !isHttpsModel(token_ep)) JsonMark.mark(.http_allowed);
        if (disc.escaped_key or authz.escaped_key or tok.escaped_key) JsonMark.mark(.escaped_known_key);
        if (disc.at_limit or authz.at_limit or tok.at_limit) JsonMark.mark(.deep_unknown_ok);
    } else switch (want.err.?) {
        error.InvalidResponse => JsonMark.mark(.refused_semantic),
        error.IssuerMismatch => JsonMark.mark(.issuer_mismatch),
        error.NoDeviceEndpoint => JsonMark.mark(.no_device_endpoint),
        error.InsecureEndpoint => JsonMark.mark(.insecure_endpoint),
        error.PromptDeclined => JsonMark.mark(.declined),
        else => {},
    }
    _ = doc_ok;
}

// ── od-flow ─────────────────────────────────────────────────────────────────

const FlowLabel = enum {
    token,
    pending_then_token,
    slow_down,
    refused,
    bad_status,
    bad_content_type,
    wrong_shape,
    too_large,
    exactly_max,
    exhausted,
    declined,
    canceled,
    interval_overflow,
    front_refusal,
    interval_missing,
    interval_clamped,
};
const FlowMark = Marker(FlowLabel);

/// One token answer and what the module must do with it.
const Outcome = union(enum) { keep_polling, slow_down, token: []const u8, err: od.Error, refused: []const u8 };

const valid_cts = [_]?[]const u8{ "application/json", "APPLICATION/JSON", "Application/Json; charset=utf-8", "application/json ;x=y", "application/json\t;", "application/json;", "application/json  ; a" };
// No trailing blanks among these: the HTTP layer trims a header value's
// surrounding whitespace before the module sees it.
const invalid_cts = [_]?[]const u8{ null, "", "application/jsonx", "application/json5", "application/json x", "application/jso", "text/json", "text/html", "application/xjson", "x/application/json" };

fn genCt(comptime S: type, src: *S) ?[]const u8 {
    if (src.valueRangeAtMost(u8, 0, 5) != 0) return valid_cts[src.index(valid_cts.len)];
    return invalid_cts[src.index(invalid_cts.len)];
}

const bad_statuses = [_]u16{ 201, 202, 204, 301, 302, 304, 403, 404, 429, 500, 502, 503 };

/// `{"error":…,"pad":"xxx…"}` or the granted answer, exactly `len` bytes long
/// when the base is shorter.
fn padded(a: Allocator, base: []const u8, len: usize) ![]const u8 {
    // `base` is an object: its last byte `}` becomes `,"pad":"…"}`.
    const trimmed = std.mem.trimEnd(u8, base, " \t\r\n");
    const head = trimmed[0 .. trimmed.len - 1];
    const glue = ",\"pad\":\"";
    const need = head.len + glue.len + 2;
    if (len < need) return base;
    const out = try a.alloc(u8, len);
    @memcpy(out[0..head.len], head);
    @memcpy(out[head.len..][0..glue.len], glue);
    @memset(out[head.len + glue.len .. len - 2], 'x');
    out[len - 2] = '"';
    out[len - 1] = '}';
    return out;
}

fn errDoc(comptime S: type, src: *S, a: Allocator, code: []const u8) !Built {
    const specs = [_]FieldSpec{
        .{ .name = "error", .kind = .string, .required = true },
        .{ .name = "error_description", .kind = .string },
    };
    return build(S, src, a, &specs, &.{
        try strJson(S, src, a, code),
        if (src.value(bool)) try strJson(S, src, a, try genText(S, src, a, 0, 20)) else null,
    }, false);
}

fn tokDoc(comptime S: type, src: *S, a: Allocator, access: []const u8) !Built {
    const specs = [_]FieldSpec{
        .{ .name = "access_token", .kind = .string, .required = true },
        .{ .name = "token_type", .kind = .string, .required = true },
    };
    return build(S, src, a, &specs, &.{
        try strJson(S, src, a, access),
        try strJson(S, src, a, try genText(S, src, a, 0, 8)),
    }, false);
}

const DocKind = union(enum) { err_doc: []const u8, token_doc: []const u8, invalid };

/// The model of one answer to a request whose body is parsed as `kind`
/// when the status says it is JSON.
fn classify(status: u16, ct: ?[]const u8, len: usize, kind: DocKind) Outcome {
    if (len > od.max_response) return .{ .err = error.ResponseTooLarge };
    switch (status) {
        200 => {
            if (!contentTypeOk(ct)) return .{ .err = error.UnexpectedContentType };
            return switch (kind) {
                .token_doc => |t| .{ .token = t },
                else => .{ .err = error.InvalidResponse },
            };
        },
        400, 401 => {
            if (!contentTypeOk(ct)) return .{ .err = error.UnexpectedContentType };
            return switch (kind) {
                .err_doc => |code| if (std.mem.eql(u8, code, "authorization_pending")) .keep_polling else if (std.mem.eql(u8, code, "slow_down")) .slow_down else .{ .refused = code },
                else => .{ .err = error.InvalidResponse },
            };
        },
        else => return .{ .err = error.UnexpectedStatus },
    }
}

const TokStep = struct { step: Step, out: Outcome };

fn genTokStep(comptime S: type, src: *S, a: Allocator) !TokStep {
    const err_status: u16 = if (src.value(bool)) 400 else 401;
    switch (src.valueRangeAtMost(u8, 0, 12)) {
        0, 1, 2, 3 => {
            const d = try errDoc(S, src, a, "authorization_pending");
            const ct = genCt(S, src);
            return .{ .step = .{ .status = err_status, .content_type = ct, .body = d.text }, .out = classify(err_status, ct, d.text.len, .{ .err_doc = "authorization_pending" }) };
        },
        4, 5 => {
            const d = try errDoc(S, src, a, "slow_down");
            const ct = genCt(S, src);
            return .{ .step = .{ .status = err_status, .content_type = ct, .body = d.text }, .out = classify(err_status, ct, d.text.len, .{ .err_doc = "slow_down" }) };
        },
        6 => {
            const pool = [_][]const u8{ "access_denied", "expired_token", "invalid_grant", "", "Authorization_Pending", "slow_down ", "authorization_pending\u{0}", "SLOW_DOWN" };
            const code = if (src.value(bool)) pool[src.index(pool.len)] else try genText(S, src, a, 0, 16);
            // A random code that is one of the two polling codes is no refusal.
            const d = try errDoc(S, src, a, code);
            const ct = genCt(S, src);
            return .{ .step = .{ .status = err_status, .content_type = ct, .body = d.text }, .out = classify(err_status, ct, d.text.len, .{ .err_doc = code }) };
        },
        7, 8 => {
            const access = try genText(S, src, a, 0, 30);
            const d = try tokDoc(S, src, a, access);
            const ct = genCt(S, src);
            return .{ .step = .{ .status = 200, .content_type = ct, .body = d.text }, .out = classify(200, ct, d.text.len, .{ .token_doc = access }) };
        },
        9 => {
            // A status that is none of the three; any body.
            const st = bad_statuses[src.index(bad_statuses.len)];
            const d = try errDoc(S, src, a, "authorization_pending");
            const ct = genCt(S, src);
            return .{ .step = .{ .status = st, .content_type = ct, .body = if (src.value(bool)) d.text else "" }, .out = classify(st, ct, d.text.len, .invalid) };
        },
        10 => {
            // An answer of the wrong shape for its status.
            const ct = genCt(S, src);
            switch (src.valueRangeAtMost(u8, 0, 3)) {
                0 => {
                    const d = try errDoc(S, src, a, "authorization_pending");
                    return .{ .step = .{ .status = 200, .content_type = ct, .body = d.text }, .out = classify(200, ct, d.text.len, .{ .err_doc = "authorization_pending" }) };
                },
                1 => {
                    const d = try tokDoc(S, src, a, "t");
                    return .{ .step = .{ .status = err_status, .content_type = ct, .body = d.text }, .out = classify(err_status, ct, d.text.len, .{ .token_doc = "t" }) };
                },
                2 => {
                    const garbage = [_][]const u8{ "", "not json", "[]", "{}", "null", "{\"error\":1}", "{\"error\":\"slow_down\"", "{\"access_token\":\"t\"}", "{\"error\":\"x\"}x", "{\"error\":\"a\",\"error\":\"a\"}" };
                    const g = garbage[src.index(garbage.len)];
                    const st: u16 = ([_]u16{ 200, 400, 401 })[src.index(3)];
                    // Two of these are JSON an error answer may be, once read
                    // as the whole answer: `{"error":"x"}` with a stray `x`
                    // after it is not.
                    return .{ .step = .{ .status = st, .content_type = ct, .body = g }, .out = classify(st, ct, g.len, .invalid) };
                },
                else => {
                    const d = try errDoc(S, src, a, "authorization_pending");
                    const deep = try std.fmt.allocPrint(a, "{{\"error\":\"authorization_pending\",\"d\":{s}1{s}}}", .{ "[[[[[[[[[[[[[[[[[", "]]]]]]]]]]]]]]]]]" });
                    _ = d;
                    return .{ .step = .{ .status = err_status, .content_type = ct, .body = deep }, .out = classify(err_status, ct, deep.len, .invalid) };
                },
            }
        },
        else => {
            // Around the size limit.
            const lens = [_]usize{ od.max_response - 1, od.max_response, od.max_response + 1, od.max_response + 4096 };
            const len = lens[src.index(lens.len)];
            const ct: ?[]const u8 = "application/json";
            if (src.value(bool)) {
                const d = try errDoc(S, src, a, "authorization_pending");
                const body = try padded(a, d.text, len);
                return .{ .step = .{ .status = err_status, .content_type = ct, .body = body }, .out = classify(err_status, ct, body.len, .{ .err_doc = "authorization_pending" }) };
            }
            const d = try tokDoc(S, src, a, "big");
            const body = try padded(a, d.text, len);
            return .{ .step = .{ .status = 200, .content_type = ct, .body = body }, .out = classify(200, ct, body.len, .{ .token_doc = "big" }) };
        },
    }
}

const Front = enum { none, disc_status, disc_ct, disc_big, dev_refusal, dev_status, dev_ct, dev_big };

fn fuzzFlow(comptime S: type, src: *S, gpa: Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const iss = "https://issuer.example";
    const disc_uri = "https://issuer.example/.well-known/openid-configuration";
    const device_ep = "https://issuer.example/device";
    const token_ep = "https://issuer.example/token";
    const decline = src.valueRangeAtMost(u8, 0, 11) == 0;
    const secret: ?[]const u8 = if (src.value(bool)) try genText(S, src, a, 0, 12) else null;

    const disc_specs = [_]FieldSpec{
        .{ .name = "issuer", .kind = .string, .required = true },
        .{ .name = "token_endpoint", .kind = .string, .required = true },
        .{ .name = "device_authorization_endpoint", .kind = .string },
    };
    const disc = try build(S, src, a, &disc_specs, &.{ "\"" ++ iss ++ "\"", "\"" ++ token_ep ++ "\"", "\"" ++ device_ep ++ "\"" }, false);

    const interval_text: ?[]const u8 = if (src.valueRangeAtMost(u8, 0, 3) == 0) null else try genNumber(S, src, a);
    const expires_text = try genNumber(S, src, a);
    const authz_specs = [_]FieldSpec{
        .{ .name = "device_code", .kind = .string, .required = true },
        .{ .name = "user_code", .kind = .string, .required = true },
        .{ .name = "verification_uri", .kind = .string },
        .{ .name = "expires_in", .kind = .number, .required = true },
        .{ .name = "interval", .kind = .number },
    };
    const device_code = try genText(S, src, a, 0, 16);
    const authz = try build(S, src, a, &authz_specs, &.{
        try strJson(S, src, a, device_code),
        "\"UC\"",
        "\"https://issuer.example/activate\"",
        expires_text,
        interval_text,
    }, false);

    // The front: a refusal at the discovery or the device authorization.
    const front: Front = if (src.valueRangeAtMost(u8, 0, 7) == 0) src.value(Front) else .none;
    var steps: std.ArrayList(Step) = .empty;
    var outs: std.ArrayList(Outcome) = .empty;
    var want: Expect = .{};
    var done = false;
    var disc_step: Step = .{ .body = disc.text };
    var dev_step: Step = .{ .body = authz.text };
    switch (front) {
        .none => {},
        .disc_status => {
            disc_step.status = bad_statuses[src.index(bad_statuses.len)];
            want = .{ .err = error.UnexpectedStatus, .calls = 1 };
            done = true;
        },
        .disc_ct => {
            disc_step.content_type = invalid_cts[src.index(invalid_cts.len)];
            want = .{ .err = error.UnexpectedContentType, .calls = 1 };
            done = true;
        },
        .disc_big => {
            const len = od.max_response + 1 + src.index(5000);
            disc_step.body = try padded(a, disc.text, len);
            want = .{ .err = error.ResponseTooLarge, .calls = 1 };
            done = true;
        },
        .dev_refusal => {
            const d = try errDoc(S, src, a, "invalid_client");
            dev_step = .{ .status = if (src.value(bool)) 400 else 401, .body = d.text };
            want = .{ .err = error.AuthorizationFailed, .calls = 2 };
            done = true;
        },
        .dev_status => {
            dev_step.status = bad_statuses[src.index(bad_statuses.len)];
            want = .{ .err = error.UnexpectedStatus, .calls = 2 };
            done = true;
        },
        .dev_ct => {
            dev_step.content_type = invalid_cts[src.index(invalid_cts.len)];
            want = .{ .err = error.UnexpectedContentType, .calls = 2 };
            done = true;
        },
        .dev_big => {
            const len = od.max_response + 1 + src.index(5000);
            dev_step.body = try padded(a, authz.text, len);
            want = .{ .err = error.ResponseTooLarge, .calls = 2 };
            done = true;
        },
    }
    try steps.append(a, disc_step);
    try steps.append(a, dev_step);

    const n_steps = src.valueRangeAtMost(u8, 0, 10);
    var big_seen = false;
    for (0..n_steps) |_| {
        var ts = try genTokStep(S, src, a);
        // One answer near the size limit per flow keeps a run cheap.
        if (ts.step.body.len > od.max_response - 4096) {
            if (big_seen) ts = .{ .step = .{ .status = 400, .body = "{\"error\":\"authorization_pending\"}" }, .out = .keep_polling };
            big_seen = true;
        }
        try steps.append(a, ts.step);
        try outs.append(a, ts.out);
    }

    // The model of the polling.
    var waits: std.ArrayList(i64) = .empty;
    const cancel_at: ?usize = if (src.valueRangeAtMost(u8, 0, 9) == 0) src.index(4) else null;
    var exhausted = false;
    if (!done) {
        var interval: i64 = if (interval_text) |t| intervalOf(numberOf(t)) else od.default_interval_s;
        var calls: usize = 2;
        var shown: usize = 0;
        var finished = false;
        for (outs.items) |o| {
            calls += 1;
            switch (o) {
                .err => |e| {
                    want = .{ .err = e, .calls = calls, .shown = shown };
                    finished = true;
                },
                .refused => {
                    want = .{ .err = error.AuthorizationFailed, .calls = calls, .shown = shown };
                    finished = true;
                },
                .token => |t| {
                    shown = 1;
                    want = if (decline) .{ .err = error.PromptDeclined, .calls = calls, .shown = 1 } else .{ .token = t, .calls = calls, .shown = 1 };
                    finished = true;
                },
                .keep_polling, .slow_down => {
                    if (shown == 0) {
                        shown = 1;
                        if (decline) {
                            want = .{ .err = error.PromptDeclined, .calls = calls, .shown = 1 };
                            finished = true;
                        }
                    }
                    if (!finished and o == .slow_down) {
                        interval += 5;
                        if (interval > std.math.maxInt(i32)) {
                            want = .{ .err = error.IntervalOverflow, .calls = calls, .shown = shown };
                            finished = true;
                        }
                    }
                    if (!finished) {
                        if (cancel_at) |k| if (k == waits.items.len) {
                            want = .{ .err = error.Canceled, .calls = calls, .shown = shown };
                            finished = true;
                        };
                    }
                    if (!finished) try waits.append(a, interval);
                },
            }
            if (finished) break;
        }
        if (!finished) {
            // The provider has no more answers: every poll fails on the wire. Each
            // failure waits the interval doubled (the doubling from the interval, not
            // from the last wait), at most max(60, 2 * interval), until the next poll
            // would come at or after expires_in; the Clock cancels the wait after 32.
            exhausted = true;
            const lifetime: i64 = expiresOf(numberOf(expires_text));
            var slept: i64 = 0;
            for (waits.items) |w| slept += w;
            const cap = @max(@as(i64, 60), 2 * interval);
            var delay: i64 = interval;
            while (true) {
                calls += 1;
                delay = @min(delay * 2, cap);
                if (slept + delay >= lifetime) {
                    want = .{ .err = error.AuthorizationFailed, .calls = calls, .shown = shown };
                    break;
                }
                const cancelled = if (cancel_at) |k| k == waits.items.len else false;
                if (cancelled or waits.items.len == 32) {
                    want = .{ .err = error.Canceled, .calls = calls, .shown = shown };
                    break;
                }
                try waits.append(a, delay);
                slept += delay;
            }
        }
    }

    var rig: Rig = .{
        .provider = .{
            .steps = steps.items,
            .disc = disc_uri,
            .device = device_ep,
            .token = token_ep,
            .secret = secret != null,
        },
        .clock = .{ .cancel_at = cancel_at },
        .prompter = .{ .a = a, .decline = decline },
    };
    const got = execute(gpa, &rig, .{ .issuer = iss, .discovery_uri = disc_uri, .client_id = "cid", .secret = secret, .scope = if (src.value(bool)) "db openid" else null, .allow_http = false });
    try judge(gpa, &rig, got, want, "flow");
    if (!std.mem.eql(i64, waits.items, rig.clock.waits[0..rig.clock.n])) {
        return fail("waits {any}, model {any}", .{ rig.clock.waits[0..rig.clock.n], waits.items });
    }

    // Reach.
    if (front != .none) FlowMark.mark(.front_refusal);
    if (interval_text == null) FlowMark.mark(.interval_missing);
    if (interval_text) |t| {
        const v = numberOf(t);
        if (v < 1 or v >= 2147483647.0) FlowMark.mark(.interval_clamped);
    }
    if (want.err) |e| switch (e) {
        error.PromptDeclined => FlowMark.mark(.declined),
        error.Canceled => FlowMark.mark(.canceled),
        error.IntervalOverflow => FlowMark.mark(.interval_overflow),
        error.HttpFailed => {},
        error.AuthorizationFailed => if (exhausted) FlowMark.mark(.exhausted) else FlowMark.mark(.refused),
        error.UnexpectedStatus => FlowMark.mark(.bad_status),
        error.UnexpectedContentType => FlowMark.mark(.bad_content_type),
        error.InvalidResponse => FlowMark.mark(.wrong_shape),
        error.ResponseTooLarge => FlowMark.mark(.too_large),
        else => {},
    } else {
        FlowMark.mark(.token);
        if (waits.items.len != 0) FlowMark.mark(.pending_then_token);
    }
    for (outs.items) |o| if (o == .slow_down) FlowMark.mark(.slow_down);
    for (steps.items) |s| if (s.body.len == od.max_response) FlowMark.mark(.exactly_max);
}

// ── driver ──────────────────────────────────────────────────────────────────

test "fuzz driver: OD_FUZZ (json)" {
    try fuzz_driver.run(fuzzJson, .{ .prefix = "OD_FUZZ", .name = "od-json" });
}

test "fuzz driver: OD_FUZZ (flow)" {
    try fuzz_driver.run(fuzzFlow, .{ .prefix = "OD_FUZZ", .name = "od-flow" });
}

test "fuzz harness: json, 1500 seeds, reaches every outcome" {
    try JsonMark.reach(fuzzJson, "od-json", 1500);
}

test "fuzz harness: flow, 1500 seeds, reaches every outcome" {
    try FlowMark.reach(fuzzFlow, "od-flow", 1500);
}

fn smith(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, sm, testing.allocator);
        }
    }.f;
}

test "fuzz: json and flow never panic" {
    try testing.fuzz({}, smith(fuzzJson), .{});
    try testing.fuzz({}, smith(fuzzFlow), .{});
}
