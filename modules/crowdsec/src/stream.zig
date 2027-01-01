// SPDX-License-Identifier: MIT

//! The answer of `GET /v1/decisions/stream`, read as it comes: `{"new": [...], "deleted": [...]}`.
//!
//! A first answer may hold a hundred thousand decisions, so nothing of it is kept: each decision is read into buffers
//! of a fixed size and handed on. The forms are those a live daemon of v1.8.3 answered with (`tools/`);
//! names it does not know, and `null` for a list, are passed over.

const std = @import("std");
const json = std.json;

/// One decision as the daemon says it. The texts live until the next one is read.
pub const Raw = struct {
    id: u64 = 0,
    /// What is left of it; 0 or less in the list of the deleted ones.
    duration_ms: i64 = 0,
    origin: []const u8 = "",
    scope: []const u8 = "",
    type: []const u8 = "",
    value: []const u8 = "",
    simulated: bool = false,
};

pub const List = enum { new, deleted };

pub const Error = error{
    /// The body is no answer of this kind, or it ends in the middle of one.
    Malformed,
    ReadFailed,
    OutOfMemory,
};

/// A text of a decision that is longer than this is none of a daemon, and the decision is passed over.
const max_text = 256;

/// Calls `each(ctx, list, raw)` for every decision, in the order of the body. Returns how many had no use: a field
/// missing, or a duration that is none. They are passed over, for one bad decision is no reason to lose the others.
///
/// Both lists have to be there, as a daemon's answer has them: an answer of something else that is JSON, too, would
/// otherwise be a daemon without decisions.
pub fn read(gpa: std.mem.Allocator, body: *std.Io.Reader, ctx: anytype, comptime each: fn (@TypeOf(ctx), List, *const Raw) void) Error!u32 {
    // `json.Reader` asks for a reader with a buffer, which the body of a response need not have (an empty one has none).
    var buf: [4096]u8 = undefined;
    var buffered = body.limited(.unlimited, &buf);
    // It takes memory for the nesting alone.
    var r: json.Reader = .init(gpa, &buffered.interface);
    defer r.deinit();
    var bad: u32 = 0;
    readAll(&r, &bad, ctx, each) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ReadFailed => error.ReadFailed,
        else => error.Malformed,
    };
    return bad;
}

const Inner = json.Reader.NextError || json.Reader.SkipError || json.Reader.PeekError || error{Malformed};

fn readAll(r: *json.Reader, bad: *u32, ctx: anytype, comptime each: fn (@TypeOf(ctx), List, *const Raw) void) Inner!void {
    if (try r.next() != .object_begin) return error.Malformed;
    var seen: std.EnumSet(List) = .empty;
    var name_buf: [max_name]u8 = undefined;
    while (try nextName(r, &name_buf)) |name| {
        const list = std.meta.stringToEnum(List, name) orelse {
            try r.skipValue();
            continue;
        };
        seen.insert(list);
        switch (try r.next()) {
            .null => continue,
            .array_begin => {},
            else => return error.Malformed,
        }
        while (true) {
            switch (try r.next()) {
                .array_end => break,
                .object_begin => {},
                else => return error.Malformed,
            }
            if (!try readOne(r, ctx, list, each)) bad.* +|= 1;
        }
    }
    if (try r.next() != .end_of_document) return error.Malformed;
    if (seen.count() != 2) return error.Malformed;
}

const Field = enum { id, duration, origin, scope, type, value, simulated };
const max_name = 16;

/// The rest of a decision whose brace has been read. False if something in it is missing or not what it should be.
fn readOne(r: *json.Reader, ctx: anytype, list: List, comptime each: fn (@TypeOf(ctx), List, *const Raw) void) Inner!bool {
    var raw: Raw = .{};
    var texts: [4][max_text]u8 = undefined;
    var short: [max_text]u8 = undefined;
    var has: std.EnumSet(Field) = .empty;
    var name_buf: [max_name]u8 = undefined;
    while (try nextName(r, &name_buf)) |name| {
        const field = std.meta.stringToEnum(Field, name) orelse {
            try r.skipValue();
            continue;
        };
        const kind = try r.peekNextTokenType();
        const ok = switch (field) {
            .id => if (kind == .number) blk: {
                const text = try nextText(r, &short) orelse break :blk false;
                raw.id = std.fmt.parseInt(u64, text, 10) catch break :blk false;
                break :blk true;
            } else null,
            .simulated => if (kind == .true or kind == .false) blk: {
                raw.simulated = try r.next() == .true;
                break :blk true;
            } else null,
            .duration => if (kind == .string) blk: {
                const text = try nextText(r, &short) orelse break :blk false;
                raw.duration_ms = parseDuration(text) orelse break :blk false;
                break :blk true;
            } else null,
            .origin, .scope, .type, .value => if (kind == .string) blk: {
                const to, const i: usize = switch (field) {
                    .origin => .{ &raw.origin, 0 },
                    .scope => .{ &raw.scope, 1 },
                    .type => .{ &raw.type, 2 },
                    else => .{ &raw.value, 3 },
                };
                to.* = try nextText(r, &texts[i]) orelse break :blk false;
                break :blk true;
            } else null,
        };
        // Of another kind, it is still to be read.
        if (ok == null) try r.skipValue();
        has.setPresent(field, ok orelse false);
    }
    // Without an origin it is a decision all the same.
    for ([_]Field{ .id, .duration, .scope, .type, .value }) |f| if (!has.contains(f)) return false;
    each(ctx, list, &raw);
    return true;
}

/// The name of the next field, "" for one that is too long to be known; null at the end of the object.
fn nextName(r: *json.Reader, buf: *[max_name]u8) Inner!?[]const u8 {
    if (try r.peekNextTokenType() == .object_end) {
        _ = try r.next();
        return null;
    }
    return try nextText(r, buf) orelse "";
}

/// The string or the number that is next; null if it does not fit.
fn nextText(r: *json.Reader, buf: []u8) Inner!?[]const u8 {
    var len: usize = 0;
    var fits = true;
    while (true) {
        const token = try r.next();
        const last = token == .string or token == .number;
        const part: []const u8 = switch (token) {
            .string, .number, .partial_string, .partial_number => |t| t,
            inline .partial_string_escaped_1, .partial_string_escaped_2, .partial_string_escaped_3, .partial_string_escaped_4 => |*t| t,
            else => return error.Malformed,
        };
        fits = fits and part.len <= buf.len - len;
        if (fits) {
            @memcpy(buf[len..][0..part.len], part);
            len += part.len;
        }
        if (last) return if (fits) buf[0..len] else null;
    }
}

/// Go's text of a duration ("3h59m58s", "-19s", "1m0.5s", "0s") in milliseconds, cut toward zero. Null: it is none.
/// One that is longer than an `i64` of milliseconds is the longest there is.
pub fn parseDuration(text: []const u8) ?i64 {
    var s = text;
    const negative = s.len != 0 and s[0] == '-';
    if (s.len != 0 and (s[0] == '-' or s[0] == '+')) s = s[1..];
    if (std.mem.eql(u8, s, "0")) return 0;
    if (s.len == 0) return null;
    var ns: u128 = 0;
    while (s.len != 0) {
        var i: usize = 0;
        var whole: u128 = 0;
        while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) whole = whole *| 10 +| (s[i] - '0');
        var digits = i;
        // The part behind the point, as `part / scale`. What is below a nanosecond of an hour is nobody's.
        var part: u128 = 0;
        var scale: u128 = 1;
        if (i < s.len and s[i] == '.') {
            i += 1;
            while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
                digits += 1;
                if (scale >= 1_000_000_000_000_000) continue;
                part = part * 10 + (s[i] - '0');
                scale *= 10;
            }
        }
        if (digits == 0) return null;
        const from = i;
        while (i < s.len and s[i] != '.' and !std.ascii.isDigit(s[i])) i += 1;
        const unit: u128 = unitNs(s[from..i]) orelse return null;
        ns = ns +| whole *| unit +| part * unit / scale;
        s = s[i..];
    }
    const ms = std.math.cast(i64, ns / std.time.ns_per_ms) orelse std.math.maxInt(i64);
    return if (negative) -ms else ms;
}

fn unitNs(unit: []const u8) ?u64 {
    const units = std.StaticStringMap(u64).initComptime(.{
        .{ "ns", 1 },
        .{ "us", std.time.ns_per_us },
        .{ "\u{b5}s", std.time.ns_per_us },
        .{ "\u{3bc}s", std.time.ns_per_us },
        .{ "ms", std.time.ns_per_ms },
        .{ "s", std.time.ns_per_s },
        .{ "m", std.time.ns_per_min },
        .{ "h", std.time.ns_per_hour },
    });
    return units.get(unit);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "durations: the texts a daemon writes, and Go's others" {
    const s = 1000;
    const m = 60 * s;
    const h = 60 * m;
    const cases = [_]struct { []const u8, ?i64 }{
        .{ "3h59m58s", 3 * h + 59 * m + 58 * s },
        .{ "4h0m0s", 4 * h },
        .{ "29s", 29 * s },
        .{ "0s", 0 },
        .{ "0", 0 },
        .{ "-19s", -19 * s },
        .{ "-1m29s", -89 * s },
        .{ "+5s", 5 * s },
        .{ "3h59m58.123456789s", 3 * h + 59 * m + 58 * s + 123 },
        .{ "1.5h", h + 30 * m },
        .{ ".5s", 500 },
        .{ "1.s", s },
        .{ "100ms", 100 },
        .{ "2500us", 2 },
        .{ "2500\u{b5}s", 2 },
        .{ "2500\u{3bc}s", 2 },
        .{ "999999ns", 0 },
        .{ "0.00000000000000000000000000000000000000000001s", 0 },
        .{ "999999999999999999999999999999999999999999999h", std.math.maxInt(i64) },
        .{ "-999999999999999999999999999999999999999999999h", -std.math.maxInt(i64) },
        // 2^128 and four: what is past the end of the count is not a small number.
        .{ "340282366920938463463374607431768211460s", std.math.maxInt(i64) },
        .{ "", null },
        .{ "-", null },
        .{ "h", null },
        .{ ".s", null },
        .{ "5", null },
        .{ "5x", null },
        .{ "5s ", null },
        .{ "5s3", null },
        .{ "--5s", null },
        .{ "1d", null },
    };
    for (cases) |c| testing.expectEqual(c[1], parseDuration(c[0])) catch |err| {
        std.debug.print("case \"{s}\"\n", .{c[0]});
        return err;
    };
}

const Pieces = struct {
    interface: std.Io.Reader,
    rest: []const u8,
    at_once: usize,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const p: *Pieces = @alignCast(@fieldParentPtr("interface", r));
        if (p.rest.len == 0) return error.EndOfStream;
        const n = try w.write(p.rest[0..limit.minInt(@min(p.at_once, p.rest.len))]);
        p.rest = p.rest[n..];
        return n;
    }
};

/// What was read, as text: one line for each decision.
const Seen = struct {
    out: std.Io.Writer.Allocating,

    fn each(seen: *Seen, list: List, raw: *const Raw) void {
        seen.out.writer.print("{t} {d} {d} {s} {s} {s} {s}{s}\n", .{ list, raw.id, raw.duration_ms, raw.scope, raw.value, raw.type, if (raw.origin.len == 0) "-" else raw.origin, if (raw.simulated) " simulated" else "" }) catch {};
    }

    fn of(body: []const u8, buffer: usize) !struct { []u8, u32 } {
        var seen: Seen = .{ .out = .init(testing.allocator) };
        defer seen.out.deinit();
        // In pieces of `buffer` octets, as from a socket.
        var pieces: Pieces = .{ .rest = body, .at_once = buffer, .interface = .{ .vtable = &.{ .stream = Pieces.stream }, .buffer = &.{}, .seek = 0, .end = 0 } };
        const bad = try read(testing.allocator, &pieces.interface, &seen, each);
        return .{ try seen.out.toOwnedSlice(), bad };
    }
};

const live =
    \\{"new": [{"duration":"3h59m58s","id":1,"origin":"cscli","scenario":"manual 'ban' from 'localhost'","scope":"Ip","type":"ban","uuid":"a5f8b5d2-e360-49f6-8fb7-2ddad9ea481d","value":"192.0.2.10"},{"duration":"3h59m58s","id":4,"origin":"lists:example","scenario":"s","scope":"Range","type":"captcha","uuid":"1a8352e5-1a15-4143-97a2-81e05bc87fd4","value":"2001:db8:1::/48"}], "deleted": [{"duration":"-19s","id":9,"origin":"cscli","scenario":"s","scope":"Ip","type":"ban","uuid":"add4eb72-0cc7-43f0-a1b7-467ea99085df","value":"192.0.2.13"}]}
;

test "an answer of a live daemon, whole and in small pieces" {
    for ([_]usize{ 1, 7, 64, 256 }) |buffer| {
        const text, const bad = try Seen.of(live, buffer);
        defer testing.allocator.free(text);
        try testing.expectEqual(0, bad);
        try testing.expectEqualStrings(
            \\new 1 14398000 Ip 192.0.2.10 ban cscli
            \\new 4 14398000 Range 2001:db8:1::/48 captcha lists:example
            \\deleted 9 -19000 Ip 192.0.2.13 ban cscli
            \\
        , text);
    }
}

test "answers without decisions, and with names that are not known" {
    for ([_][]const u8{
        \\{"new": [], "deleted": []}
        ,
        \\{"new":null,"deleted":null}
        ,
        \\ {"links":{"next":[1,{"new":[]}]},"new":[],"a name that is longer than any that is known":1,"deleted":[]}
        ,
        \\{"\u006eew":[],"dele\u0074ed":[]}
    }) |body| {
        const text, const bad = try Seen.of(body, 16);
        defer testing.allocator.free(text);
        try testing.expectEqual(0, bad);
        try testing.expectEqualStrings("", text);
    }
}

test "a decision that is not whole is counted, and the ones beside it are read" {
    const body =
        \\{"new":[
        \\{"id":1,"duration":"1s","scope":"Ip","type":"ban"},
        \\{"id":"2","duration":"1s","scope":"Ip","type":"ban","value":"192.0.2.2"},
        \\{"id":3,"duration":"soon","scope":"Ip","type":"ban","value":"192.0.2.3"},
        \\{"id":4,"duration":"1s","scope":null,"type":"ban","value":"192.0.2.4"},
        \\{"id":5,"duration":"1s","scope":"Ip","type":["ban"],"value":"192.0.2.5"},
        \\{"id":-6,"duration":"1s","scope":"Ip","type":"ban","value":"192.0.2.6"},
        \\{"duration":"1s","scope":"Ip","type":"ban","value":"192.0.2.7"},
        \\{"id":8,"scope":"Ip","type":"ban","value":"192.0.2.8"},
        \\{"id":9,"duration":"1s","scope":"Ip","value":"192.0.2.9"},
        \\{"id":10,"duration":"1s","type":"ban","value":"192.0.2.10"},
        \\{"id":11,"duration":"1s","scope":"Ip","type":"ban","value":"192.0.2.11","simulated":true,"until":{"a":[1]}},
        \\{"id":12,"duration":"1s","scope":"Ip","type":"ban","value":"192.0.2.12","simulated":false,"origin":null},
        \\{"id":13,"id":"x","duration":"1s","scope":"Ip","type":"ban","value":"192.0.2.13"},
        \\{"id":14,"duration":"1s","scope":"\u0049p","type":"b\u0061n","value":"192.0.2.\u0031\u0034","origin":"\"\u00e9\ud83d\ude00\n"},
        \\{"id":15,"duration":"1s","scope":"Ip","type":"ban","value":"192.0.2.15","simulated":{"value":"x"}}
        \\],"deleted":[]}
    ;
    const text, const bad = try Seen.of(body, 64);
    defer testing.allocator.free(text);
    try testing.expectEqual(11, bad);
    try testing.expectEqualStrings(
        \\new 11 1000 Ip 192.0.2.11 ban - simulated
        \\new 12 1000 Ip 192.0.2.12 ban -
        \\new 14 1000 Ip 192.0.2.14 ban "é😀
        \\
        \\new 15 1000 Ip 192.0.2.15 ban -
        \\
    , text);
}

test "what is no such answer is refused, and so is one that ends early wherever it is cut" {
    for ([_][]const u8{
        "",                             "[]",                                "null",                          "<html>",
        "{\"new\":{}}",                 "{\"new\":[1]}",                     "{\"new\":[[]]}",                "{\"new\":\"\"}",
        "{\"new\":[]} x",               "{\"new\":[]}{}",                    "{\"deleted\":[{\"id\":1]",      "{\"message\":\"no\"",
        "{\"new\":[{\"id\":1}}}",       "{\"new\":[],,1}",                   "{}",                            "{\"status\":\"ok\"}",
        "{\"new\":[]}",                 "{\"deleted\":null,\"deleted\":[]}",
        // With both lists there, so that nothing but the one fault is left.
        "{\"new\":\"\",\"deleted\":[]}", "{\"new\":1,\"deleted\":[]}",
        "{\"new\":[1],\"deleted\":[]}", "{\"new\":[],\"deleted\":[null]}",   "{\"new\":[],\"deleted\":[]}{}", "{\"new\":[],\"deleted\":[]} x",
    }) |body| try testing.expectError(error.Malformed, Seen.of(body, 16));
    // Nothing of a body that is no object is handed on before that is known.
    var body: std.Io.Reader = .fixed("[\"new\",[{\"id\":1,\"duration\":\"1s\",\"scope\":\"Ip\",\"type\":\"ban\",\"value\":\"v\"}]]");
    var seen: Seen = .{ .out = .init(testing.allocator) };
    defer seen.out.deinit();
    try testing.expectError(error.Malformed, read(testing.allocator, &body, &seen, Seen.each));
    try testing.expectEqualStrings("", seen.out.written());
    for (0..live.len) |n| try testing.expectError(error.Malformed, Seen.of(live[0..n], 32));
}

test "texts no daemon writes cost the decision they are in, and no memory" {
    inline for (.{ .{ 256, 0 }, .{ 257, 1 }, .{ 9000, 1 } }) |c| {
        const long: [c[0]:0]u8 = @splat('x');
        // Names without end, and the same one again and again.
        const body = "{\"new\":[{\"id\":1,\"duration\":\"1s\",\"scope\":\"" ++ long ++ "\",\"type\":\"ban\",\"value\":\"v\"}," ++
            "{\"" ++ long ++ "\":\"" ++ long ++ "\",\"" ++ long ++ "\":1,\"id\":2,\"duration\":\"1s\",\"scope\":\"Ip\",\"type\":\"ban\",\"value\":\"v\",\"value\":\"w\"}],\"deleted\":[]}";
        const text, const bad = try Seen.of(body, 64);
        defer testing.allocator.free(text);
        try testing.expectEqual(c[1], bad);
        try testing.expect(std.mem.endsWith(u8, text, "new 2 1000 Ip w ban -\n"));
        try testing.expectEqual(2 - c[1], std.mem.count(u8, text, "\n"));
    }
    const long_origin = "{\"new\":[{\"id\":1,\"origin\":\"" ++ @as([5000:0]u8, @splat('x')) ++ "\",\"duration\":\"1s\",\"scope\":\"Ip\",\"type\":\"ban\",\"value\":\"v\"}],\"deleted\":[]}";
    const text, const bad = try Seen.of(long_origin, 64);
    defer testing.allocator.free(text);
    try testing.expectEqual(0, bad);
    try testing.expectEqualStrings("new 1 1000 Ip v ban -\n", text);
}

test "a failure of the source is told from a bad answer, and so is a lack of memory" {
    var failing: std.Io.Reader = .failing;
    var seen: Seen = .{ .out = .init(testing.allocator) };
    defer seen.out.deinit();
    try testing.expectError(error.ReadFailed, read(testing.allocator, &failing, &seen, Seen.each));
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn f(gpa: std.mem.Allocator) !void {
            var body: std.Io.Reader = .fixed(live);
            var n: u32 = 0;
            _ = try read(gpa, &body, &n, struct {
                fn each(count: *u32, _: List, _: *const Raw) void {
                    count.* += 1;
                }
            }.each);
            try testing.expectEqual(3, n);
        }
    }.f, .{});
}
