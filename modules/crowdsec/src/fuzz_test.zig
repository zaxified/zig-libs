// SPDX-License-Identifier: MIT

//! Two deterministic harnesses, each with a model beside it.
//!
//! `answer`: a daemon's answer built from decisions that are known, in any order of the fields, with any character
//! escaped, with fields missing, of another kind, too long or not known. Read in pieces of any size it gives those
//! decisions and that count of bad ones. Then octets of it are changed: the size of the pieces must not matter, and what is
//! taken for an answer has to be JSON. Cut short it is never one.
//!
//! `lines`: what clients make a server log, octets of any kind in pieces of any size. Every line is one JSON object with
//! that text, or with the text as it is cut.
//!
//! Driver: `CROWDSEC_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_ONLY`, `_MS`, `_SEEDFILE`, `_INPUT` as
//! documented there). 500 seeds of each also run in every ordinary test run.

const std = @import("std");
const http = @import("http");
const testkit = @import("testkit");
const crowdsec = @import("root.zig");
const stream = @import("stream.zig");

const testing = std.testing;
const fuzz_driver = testkit.fuzz.driver;
const FaultPlan = testkit.fuzz.FaultPlan;

const Label = enum { whole, missing, other_kind, too_long, unknown_field, simulated, damaged_taken, damaged_refused, cut_refused, source_failed, line_whole, line_cut, line_no_text, line_empty };
var reach: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

// ── an answer ───────────────────────────────────────────────────────────────

const Log = struct {
    out: std.Io.Writer.Allocating,

    fn each(log: *Log, list: stream.List, raw: *const stream.Raw) void {
        log.line(list, raw.*) catch {};
    }

    fn line(log: *Log, list: stream.List, raw: stream.Raw) !void {
        try log.out.writer.print("{t} {d} {d} {any} {any} {any} {any} {}\n", .{ list, raw.id, raw.duration_ms, raw.origin, raw.scope, raw.type, raw.value, raw.simulated });
    }
};

const Outcome = union(enum) { bad: u32, err: stream.Error };

fn readIn(gpa: std.mem.Allocator, body: []const u8, plan: FaultPlan, log: *Log) Outcome {
    var source: testkit.fuzz.ChunkedReader = .init(body, plan, &.{});
    return if (stream.read(gpa, &source.interface, log, Log.each)) |bad| .{ .bad = bad } else |err| .{ .err = err };
}

fn writeText(comptime S: type, src: *S, w: *std.Io.Writer, text: []const u8) !void {
    try w.writeByte('"');
    for (text) |c| {
        if (src.valueRangeAtMost(u8, 0, 7) == 0) try w.print("\\u{x:0>4}", .{c}) else switch (c) {
            '"', '\\' => try w.writeAll(&.{ '\\', c }),
            else => try w.writeByte(c),
        }
    }
    try w.writeByte('"');
}

const alphabet = "abcXYZ0129:./-_ \"\\{}[],";
const longest = 256;

fn drawText(comptime S: type, src: *S, buf: []u8) []u8 {
    const n: usize = switch (src.valueRangeAtMost(u8, 0, 15)) {
        0 => longest,
        1 => longest + 1,
        2 => 0,
        else => src.valueRangeAtMost(u8, 1, 24),
    };
    for (buf[0..n]) |*c| c.* = alphabet[src.index(alphabet.len)];
    return buf[0..n];
}

const Field = enum { id, duration, origin, scope, type, value, simulated, nobody_knows, comment };

/// Writes one decision and, if it is whole, what is to be read of it. Returns whether it is.
fn writeDecision(comptime S: type, src: *S, w: *std.Io.Writer, want: *Log, list: stream.List) !bool {
    var raw: stream.Raw = .{ .id = src.value(u64) };
    var good = true;
    const fields = comptime std.enums.values(Field);
    // One in four has a field that is not as it should be.
    const faulty: ?Field = if (src.valueRangeAtMost(u8, 0, 3) == 0) fields[src.index(fields.len)] else null;
    const first = src.index(fields.len);
    var texts: [4][longest + 1]u8 = undefined;
    try w.writeByte('{');
    var between: []const u8 = "";
    for (0..fields.len) |i| {
        const field = fields[(first + i) % fields.len];
        const required = switch (field) {
            .id, .duration, .scope, .type, .value => true,
            else => false,
        };
        if (faulty == field) {
            if (required) good = false;
            if (src.value(bool)) {
                mark(.missing);
                continue;
            }
            mark(.other_kind);
            try w.print("{s}\"{t}\":{s}", .{ between, field, ([_][]const u8{ "null", "[1,{\"id\":2}]", "{\"value\":\"x\",\"id\":[3]}", "[]" })[src.index(4)] });
            between = ",";
            continue;
        }
        switch (field) {
            .nobody_knows, .comment => if (src.value(bool)) continue else mark(.unknown_field),
            .simulated => if (src.value(bool)) continue,
            else => {},
        }
        try w.print("{s}\"{t}\":", .{ between, field });
        between = if (src.value(bool)) "," else " ,\n\t";
        switch (field) {
            .id => try w.print("{d}", .{raw.id}),
            .duration => {
                const ms = src.valueRangeAtMost(i64, -(1 << 40), 1 << 40);
                raw.duration_ms = ms;
                const n = @abs(ms);
                try w.print("\"{s}{d}h{d}m{d}.{d:0>3}s\"", .{ if (ms < 0) "-" else "", n / 3_600_000, n / 60_000 % 60, n / 1000 % 60, n % 1000 });
            },
            .simulated => {
                raw.simulated = src.value(bool);
                if (raw.simulated) mark(.simulated);
                try w.print("{}", .{raw.simulated});
            },
            .nobody_knows => try w.writeAll("{\"id\":[[],{\"a\":null}]}"),
            .origin, .scope, .type, .value, .comment => {
                const to: ?struct { *[]const u8, usize } = switch (field) {
                    .origin => .{ &raw.origin, 0 },
                    .scope => .{ &raw.scope, 1 },
                    .type => .{ &raw.type, 2 },
                    .value => .{ &raw.value, 3 },
                    else => null,
                };
                var scratch: [longest + 1]u8 = undefined;
                const text = drawText(S, src, if (to) |t| &texts[t[1]] else &scratch);
                try writeText(S, src, w, text);
                const t = to orelse continue;
                if (text.len <= longest) t[0].* = text else {
                    mark(.too_long);
                    if (required) good = false;
                }
            },
        }
    }
    try w.writeByte('}');
    if (good) {
        mark(.whole);
        try want.line(list, raw);
    }
    return good;
}

pub fn answer(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    var want: Log = .{ .out = .init(gpa) };
    defer want.out.deinit();
    const w = &text.writer;
    var bad: u32 = 0;
    const deleted_first = src.value(bool);
    try w.writeByte('{');
    for (0..2) |i| {
        const list: stream.List = if ((i == 0) == deleted_first) .deleted else .new;
        try w.print("{s}\"{t}\":", .{ if (i == 0) "" else ", ", list });
        const n = src.valueRangeAtMost(u8, 0, 4);
        if (n == 0 and src.value(bool)) {
            try w.writeAll("null");
            continue;
        }
        try w.writeByte('[');
        for (0..n) |k| {
            if (k != 0) try w.writeByte(',');
            if (!try writeDecision(S, src, w, &want, list)) bad += 1;
        }
        try w.writeByte(']');
    }
    try w.writeByte('}');
    const body = text.written();

    var plan: FaultPlan = .draw(src, body.len);
    const fails = plan.fail_at != null;
    var log: Log = .{ .out = .init(gpa) };
    defer log.out.deinit();
    const got = readIn(gpa, body, plan, &log);
    if (fails) {
        mark(.source_failed);
        if (got != .err or got.err != error.ReadFailed) return error.FailureOfTheSourceNotSaid;
        if (!std.mem.startsWith(u8, want.out.written(), log.out.written())) return error.ReadWhatWasNotThere;
    } else {
        if (got != .bad or got.bad != bad) return error.BadOnesCountedWrong;
        try testing.expectEqualStrings(want.out.written(), log.out.written());
    }

    plan.fail_at = null;
    log.out.clearRetainingCapacity();
    if (readIn(gpa, body[0..src.index(body.len)], plan, &log) != .err) return error.PartTakenForTheWhole;
    mark(.cut_refused);

    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        const signs = "{}[]\",:\\0-nu \x00\xff";
        body[src.index(body.len)] = signs[src.index(signs.len)];
    }
    log.out.clearRetainingCapacity();
    const one = readIn(gpa, body, plan, &log);
    var other_log: Log = .{ .out = .init(gpa) };
    defer other_log.out.deinit();
    const other = readIn(gpa, body, .whole, &other_log);
    try testing.expectEqual(other, one);
    try testing.expectEqualStrings(other_log.out.written(), log.out.written());
    if (one == .bad) {
        mark(.damaged_taken);
        if (!try std.json.validate(gpa, body)) return error.TakenThoughNoJson;
    } else mark(.damaged_refused);
}

// ── log lines ───────────────────────────────────────────────────────────────

/// The text a line becomes: cut at `most`, and a character that the cut went through replaced. Of text that is no UTF-8
/// only the length is meant.
fn cut(line: []u8, most: usize) []const u8 {
    if (line.len > most and std.unicode.utf8ValidateSlice(line)) {
        var whole = most;
        while (!std.unicode.utf8ValidateSlice(line[0..whole])) whole -= 1;
        @memset(line[whole..most], '?');
    }
    return std.mem.trimEnd(u8, line[0..@min(line.len, most)], "\r");
}

pub fn lines(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    for (0..src.valueRangeAtMost(u8, 1, 6)) |_| {
        const any = src.valueRangeAtMost(u8, 0, 3) == 0;
        for (0..src.valueRangeAtMost(u8, 0, 40)) |_| {
            if (any) try text.append(gpa, src.value(u8)) else try text.appendSlice(gpa, ([_][]const u8{
                "a", "b", " ", "\"", "\\", "\t", "\x01", "\x7f", "\r", "{", "\u{e9}", "\u{20ac}", "\u{1f600}",
            })[src.index(13)]);
        }
        try text.appendSlice(gpa, if (src.value(bool)) "\n" else "\r\n");
    }

    const most: usize = src.valueRangeAtMost(u8, 1, 48);
    const client: *http.Client = undefined; // no request goes without a `flush` or a full body
    var e: crowdsec.Events = undefined;
    try e.init(gpa, client, .{ .url = "http://127.0.0.1/", .header = .{ .name = "A", .value = "b" }, .max_line = most, .max_body = std.math.maxInt(usize) });
    defer e.deinit();
    var rest: []const u8 = text.items;
    while (rest.len != 0) {
        const n: usize = src.valueRangeAtMost(u8, 1, @intCast(@min(rest.len, 64)));
        try e.writer().writeAll(rest[0..n]);
        rest = rest[n..];
    }

    var got = std.mem.splitScalar(u8, e.body.written(), '\n');
    var all = std.mem.splitScalar(u8, text.items[0 .. text.items.len - 1], '\n');
    while (all.next()) |const_line| {
        const line = text.items[@intFromPtr(const_line.ptr) - @intFromPtr(text.items.ptr) ..][0..const_line.len];
        const is_text = std.unicode.utf8ValidateSlice(line);
        if (line.len > most) mark(.line_cut) else mark(.line_whole);
        if (!is_text) mark(.line_no_text);
        const want = cut(line, most);
        if (want.len == 0) {
            mark(.line_empty);
            continue;
        }
        const parsed = try std.json.parseFromSlice(struct { message: []const u8 }, gpa, got.next().?, .{});
        defer parsed.deinit();
        const message = parsed.value.message;
        if (is_text) try testing.expectEqualStrings(want, message) else {
            try testing.expectEqual(want.len, message.len);
            for (want, message) |a, b| if (a != b and (a < 0x80 or b != '?')) return error.TextChanged;
        }
    }
    try testing.expectEqualStrings("", got.next().?);
    try testing.expectEqual(null, got.next());
    try testing.expectEqual(0, e.stats().lost);
}

// ── running them ────────────────────────────────────────────────────────────

fn answerSmith(_: void, smith: *testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try answer(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

fn linesSmith(_: void, smith: *testing.Smith) anyerror!void {
    var script: [512]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try lines(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

test "fuzz: a daemon's answer is read as it was written, and nothing else is taken for one" {
    try testing.fuzz({}, answerSmith, .{});
}

test "fuzz: every log line is one JSON object with its text" {
    try testing.fuzz({}, linesSmith, .{});
}

test "fuzz driver: CROWDSEC_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ answer, .{ .prefix = "CROWDSEC_FUZZ", .name = "answer" } },
        .{ lines, .{ .prefix = "CROWDSEC_FUZZ", .name = "lines" } },
    });
}

test "fuzz harnesses: 500 seeds of each in every test run, and they get everywhere" {
    reach = @splat(0);
    inline for (.{ .{ "answer", answer }, .{ "lines", lines } }) |h| for (0..500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        h[1](fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("{s}, seed {d}: {t}\n", .{ h[0], seed, err });
            return err;
        };
    };
    for (reach, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: {t} never\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
