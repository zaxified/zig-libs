// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver (`CHARTSCALE_FUZZ=<runs>[,<first seed>]`, testkit's
//! driver; `_ONLY` picks a harness). The oracles are properties of the answers,
//! computed here in wider integers than the module's.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const driver = testkit.fuzz.driver;
const datefmt = @import("datefmt");
const Decimal = @import("decimal").Decimal;
const cs = @import("root.zig");

const one: i128 = Decimal.scale_factor;
const max128: i128 = std.math.maxInt(i128);
const min128: i128 = std.math.minInt(i128);

fn pow10(e: u8) i128 {
    var r: i128 = 1;
    for (0..e) |_| r *= 10;
    return r;
}

fn ensure(ok: bool) !void {
    if (!ok) return error.PropertyFailed;
}

/// A raw `Decimal` of any magnitude, often a round one or near a limit.
fn drawRaw(comptime S: type, src: *S) i128 {
    return switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => @as(i128, src.valueRangeAtMost(i16, -200, 200)) * pow10(src.valueRangeAtMost(u8, 0, 33)),
        1 => @as(i128, src.value(i64) >> src.valueRangeAtMost(u6, 0, 63)) * pow10(src.valueRangeAtMost(u8, 0, 18)),
        2 => max128 - @as(i128, src.valueRangeAtMost(u16, 0, 2000)),
        3 => min128 + @as(i128, src.valueRangeAtMost(u16, 0, 2000)),
        4 => @as(i128, src.valueRangeAtMost(i16, -30, 30)),
        else => @bitCast((@as(u128, src.value(u64)) << 64) | src.value(u64)),
    };
}

fn drawWant(comptime S: type, src: *S) u32 {
    return switch (src.valueRangeAtMost(u8, 0, 3)) {
        0, 1 => src.valueRangeAtMost(u32, 0, 12),
        2 => src.valueRangeAtMost(u32, 0, 1500),
        else => src.value(u32),
    };
}

fn checkTicks(s: cs.Step, a: i128, b: i128, want: u32, whole: bool, slack: u8) !void {
    const w: u64 = @min(want, cs.max_want);
    if (want == 0) return ensure(s.count == 0);
    if (a == b) return ensure(s.count == 1 and s.at(0).raw == a);
    const lo = @min(a, b);
    const hi = @max(a, b);
    try ensure(s.count <= 2 * w + slack);
    try ensure(s.factor == 1 or s.factor == 2 or s.factor == 5);
    if (!whole and @as(i256, hi) - lo >= w and w >= 2) try ensure(s.count >= w / 2);
    const unit: i128 = pow10(@intCast(Decimal.scale - s.places()));
    var prev: i128 = 0;
    var gap: i256 = 0;
    for (0..s.count) |i| {
        const v = s.at(@intCast(i)).raw;
        try ensure(v >= lo and v <= hi);
        try ensure(@rem(v, unit) == 0);
        if (whole) try ensure(@rem(v, one) == 0);
        if (i != 0) {
            const d = @as(i256, v) - prev;
            try ensure(if (b > a) d > 0 else d < 0);
            if (i == 1) gap = d else try ensure(d == gap);
        }
        prev = v;
    }
    // Nothing is missing at either end.
    if (s.count >= 2) {
        const first = @as(i256, s.at(0).raw) - gap;
        const last = @as(i256, s.at(s.count - 1).raw) + gap;
        try ensure((first < lo or first > hi) and (last < lo or last > hi));
    }
}

fn axisHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const a = drawRaw(S, src);
    const b = if (src.valueRangeAtMost(u8, 0, 7) == 0)
        a
    else if (src.value(bool))
        drawRaw(S, src)
    else
        a +| @as(i128, src.valueRangeAtMost(i32, -100_000, 100_000)) * pow10(src.valueRangeAtMost(u8, 0, 14));
    const want = drawWant(S, src);
    const whole = src.value(bool);
    const lo: Decimal = .{ .raw = a };
    const hi: Decimal = .{ .raw = b };
    const s = cs.ticks(lo, hi, want, .{ .whole = whole });
    try checkTicks(s, a, b, want, whole, 1);
    if (s.count > 1) driver.hit("ticks");

    const n = cs.nice(lo, hi, want, .{ .whole = whole }) catch |err| {
        try ensure(err == error.Overflow);
        driver.hit("overflow");
        return;
    };
    try ensure(@min(n.lo.raw, n.hi.raw) <= @min(a, b) and @max(n.lo.raw, n.hi.raw) >= @max(a, b));
    if (a == b or want == 0) {
        try ensure(n.lo.raw == a and n.hi.raw == b);
        return;
    }
    try ensure((n.lo.raw < n.hi.raw) == (a < b));
    // Widened ends may hold one tick more.
    try checkTicks(n.step, n.lo.raw, n.hi.raw, want, whole, 2);
    // The ends are the first and the last tick.
    try ensure(n.step.count >= 1);
    try ensure(n.step.at(0).raw == n.lo.raw);
    try ensure(n.step.at(n.step.count - 1).raw == n.hi.raw);
    driver.hit("nice");
}

fn drawValue(comptime S: type, src: *S) ?Decimal {
    return switch (src.valueRangeAtMost(u8, 0, 9)) {
        0 => null,
        1 => .zero,
        2 => .{ .raw = drawRaw(S, src) },
        3 => .{ .raw = max128 - @as(i128, src.valueRangeAtMost(u8, 0, 3)) },
        4 => .{ .raw = -@as(i128, src.valueRangeAtMost(u16, 0, 1000)) * one },
        else => .{ .raw = @as(i128, src.valueRangeAtMost(u16, 0, 1000)) * pow10(src.valueRangeAtMost(u8, 0, 14)) },
    };
}

fn sharesHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var v: [24]?Decimal = undefined;
    var out: [24]Decimal = undefined;
    const n = src.valueRangeAtMost(u8, 0, v.len);
    var total: i256 = 0;
    var negative = false;
    for (v[0..n]) |*x| {
        x.* = drawValue(S, src);
        const raw: i128 = if (x.*) |d| d.raw else 0;
        if (raw < 0) negative = true;
        total += raw;
    }
    const places = src.value(u8);
    cs.shares(v[0..n], out[0..n], places) catch |err| {
        try ensure(err == error.Negative and negative);
        return;
    };
    try ensure(!negative);
    const unit: i128 = pow10(@intCast(Decimal.scale - @min(places, Decimal.scale)));
    var sum: i256 = 0;
    for (v[0..n], out[0..n], 0..) |x, s, i| {
        const raw: i128 = if (x) |d| d.raw else 0;
        sum += s.raw;
        try ensure(s.raw >= 0 and @rem(s.raw, unit) == 0);
        if (total == 0) {
            try ensure(s.raw == 0);
            continue;
        }
        const diff = @as(i512, s.raw) * total - @as(i512, raw) * 100 * one;
        try ensure(@abs(diff) < @as(i512, unit) * total);
        for (v[0..i], out[0..i]) |y, t| {
            const other: i128 = if (y) |d| d.raw else 0;
            // A greater value never gets less; of equal ones the earlier first.
            if (other >= raw) try ensure(t.raw >= s.raw) else try ensure(t.raw <= s.raw);
        }
    }
    try ensure(sum == if (total == 0) 0 else 100 * one);
    if (total != 0) driver.hit("shared");
}

fn stackHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var v: [12]?Decimal = undefined;
    var out: [12][2]Decimal = undefined;
    const n = src.valueRangeAtMost(u8, 0, v.len);
    for (v[0..n]) |*x| x.* = drawValue(S, src);
    var up: i256 = 0;
    var down: i256 = 0;
    var over = false;
    for (v[0..n]) |x| {
        const raw: i128 = if (x) |d| d.raw else 0;
        if (raw > 0) up += raw else down += raw;
        if (up > max128 or down < min128) over = true;
    }
    const m = if (src.valueRangeAtMost(u8, 0, 9) == 0) src.valueRangeAtMost(u8, 0, out.len) else n;
    cs.stack(v[0..n], out[0..m]) catch |err| {
        if (err == error.LengthMismatch) return ensure(m != n);
        return ensure(err == error.Overflow and over);
    };
    try ensure(m == n and !over);
    up = 0;
    down = 0;
    for (v[0..n], out[0..n]) |x, part| {
        const raw: i128 = if (x) |d| d.raw else 0;
        if (raw > 0) {
            try ensure(part[0].raw == up and part[1].raw == up + raw);
            up += raw;
        } else if (raw < 0) {
            try ensure(part[1].raw == down and part[0].raw == down + raw);
            down += raw;
        } else try ensure(part[0].raw == 0 and part[1].raw == 0);
    }
    if (up > 0 and down < 0) driver.hit("both");
}

fn drawDate(comptime S: type, src: *S) cs.Date {
    const year: i32 = switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => src.valueRangeAtMost(i32, -3, 4),
        1 => src.valueRangeAtMost(i32, 9996, 10002),
        2 => src.value(i32),
        3 => src.valueRangeAtMost(i32, 1, 9999),
        else => src.valueRangeAtMost(i32, 2020, 2030),
    };
    const wild = src.valueRangeAtMost(u8, 0, 19) == 0;
    return .{
        .year = year,
        .month = if (wild) src.value(u32) else src.valueRangeAtMost(u32, 1, 12),
        .day = if (wild) src.value(u32) else src.valueRangeAtMost(u32, 1, 31),
    };
}

fn isDay(d: cs.Date) bool {
    if (d.year < 1 or d.year > 9999 or d.month < 1 or d.month > 12) return false;
    return d.day >= 1 and d.day <= datefmt.daysInMonth(d.year, d.month);
}

fn dayOf(d: cs.Date) i64 {
    return datefmt.ymdToEpochDay(d.year, d.month, d.day);
}

/// A number that goes up by one from each period to the next.
fn periodOf(d: cs.Date, span: cs.Span) i64 {
    const months: i64 = @as(i64, d.year) * 12 + d.month - 1;
    return switch (span) {
        .day => dayOf(d),
        .week => @divFloor(dayOf(d) + 3, 7),
        .month => months,
        .quarter => @divFloor(months, 3),
        .year => d.year,
    };
}

fn dateHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const from = drawDate(S, src);
    var to = drawDate(S, src);
    if (isDay(from) and src.value(bool)) {
        to = datefmt.epochDayToYmd(dayOf(from) + src.valueRangeAtMost(i32, -1000, 1000));
    }
    const span = src.value(cs.Span);
    const want = drawWant(S, src);
    const valid = isDay(from) and isDay(to);

    // Any step, by hand, over any date.
    const hand: cs.DateStep = .{
        .span = src.value(cs.Span),
        .every = if (src.value(bool)) src.value(u16) else src.valueRangeAtMost(u16, 0, 12),
    };
    if (cs.labelled(from, span, hand)) |_| try ensure(isDay(from)) else |_| try ensure(!isDay(from));

    const step = cs.dateStep(from, to, want, span) catch |err| {
        try ensure(err == error.InvalidDate and !valid);
        try ensure(std.meta.isError(cs.dates(from, to, span)));
        return;
    };
    try ensure(valid);
    try ensure(step.every >= 1 and @backingInt(step.span) >= @backingInt(span));

    var it = cs.dates(from, to, span) catch |err| {
        try ensure(err == error.TooMany);
        try ensure(@abs(periodOf(to, span) - periodOf(from, span)) >= cs.max_periods);
        driver.hit("too-many");
        return;
    };
    const count = it.count();
    try ensure(count == @abs(periodOf(to, span) - periodOf(from, span)) + 1 and count <= cs.max_periods);
    const down = periodOf(to, span) < periodOf(from, span);
    var seen: u32 = 0;
    var marked: u64 = 0;
    var period = periodOf(from, span);
    while (it.next()) |d| {
        try ensure(isDay(d));
        try ensure(periodOf(d, span) == period);
        // The first day of its period.
        if (dayOf(d) > dayOf(.{ .year = 1, .month = 1, .day = 1 }))
            try ensure(periodOf(datefmt.epochDayToYmd(dayOf(d) - 1), span) == period - 1);
        if (count <= 500) marked += @intFromBool(try cs.labelled(d, span, step));
        period += if (down) -1 else 1;
        seen += 1;
    }
    try ensure(seen == count);
    if (count <= 500) {
        const w: u64 = std.math.clamp(want, 1, cs.max_want);
        try ensure(marked <= 2 * w + 2);
        if (marked > 1) driver.hit("labels");
    }
}

fn drawFloat(comptime S: type, src: *S) f64 {
    return switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => @bitCast(src.value(u64)),
        1 => std.math.inf(f64),
        2 => std.math.nan(f64),
        3 => -std.math.floatMax(f64),
        4 => 0,
        else => @as(f64, @floatFromInt(src.valueRangeAtMost(i32, -100_000, 100_000))) / 16,
    };
}

fn placeHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const sane = src.value(bool);
    const from: f64 = if (sane) @floatFromInt(src.valueRangeAtMost(i16, -4000, 4000)) else drawFloat(S, src);
    const to: f64 = if (sane) @floatFromInt(src.valueRangeAtMost(i16, -4000, 4000)) else drawFloat(S, src);
    const inner: f64 = if (sane) @as(f64, @floatFromInt(src.valueRangeAtMost(u8, 0, 100))) / 100 else drawFloat(S, src);
    const outer: f64 = if (sane) @as(f64, @floatFromInt(src.valueRangeAtMost(u8, 0, 30))) / 10 else drawFloat(S, src);
    const n: usize = if (sane) src.valueRangeAtMost(u8, 0, 60) else @intCast(src.value(u64));
    const b = cs.Band.init(n, from, to, inner, outer);
    _ = b.pos(@intCast(src.value(u64)));
    if (b.hit(drawFloat(S, src))) |k| try ensure(k < n);
    if (sane and from != to and n > 0) {
        const lo = @min(from, to);
        const hi = @max(from, to);
        for (0..n) |k| {
            const at = b.pos(k);
            try ensure(at >= lo - 1e-6 and at + b.width <= hi + 1e-6);
            try ensure(b.hit(at + b.width / 2) == k);
            if (k != 0) try ensure((b.pos(k - 1) < at) == !b.reversed);
        }
        driver.hit("band");
    }

    const l: cs.Linear = .{ .lo = .{ .raw = drawRaw(S, src) }, .hi = .{ .raw = drawRaw(S, src) }, .from = from, .to = to };
    const y = l.pos(.{ .raw = drawRaw(S, src) });
    if (sane and l.lo.raw != l.hi.raw) {
        try ensure(l.pos(l.lo) == from);
        try ensure(@abs(l.pos(l.hi) - to) <= 1e-9);
        try ensure(!std.math.isNan(y));
    }
}

fn invertHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const sane = src.value(bool);
    const lo: i128 = if (sane) @as(i128, src.valueRangeAtMost(i32, -100_000, 100_000)) * pow10(src.valueRangeAtMost(u8, 6, 12)) else drawRaw(S, src);
    const hi: i128 = if (sane) @as(i128, src.valueRangeAtMost(i32, -100_000, 100_000)) * pow10(src.valueRangeAtMost(u8, 6, 12)) else drawRaw(S, src);
    const from: f64 = if (sane) @floatFromInt(src.valueRangeAtMost(i16, -4000, 4000)) else drawFloat(S, src);
    const to: f64 = if (sane) @floatFromInt(src.valueRangeAtMost(i16, -4000, 4000)) else drawFloat(S, src);
    const x: f64 = if (sane) @floatFromInt(src.valueRangeAtMost(i16, -8000, 8000)) else drawFloat(S, src);
    const l: cs.Linear = .{ .lo = .{ .raw = lo }, .hi = .{ .raw = hi }, .from = from, .to = to };
    const places: ?u8 = if (src.value(bool)) src.value(u8) else null;
    const clamp = src.value(bool);
    const v = l.invert(x, .{ .places = places, .clamp = clamp }) catch |err| {
        try ensure(!sane or err == error.Overflow);
        return;
    };
    if (places) |p| try ensure(@rem(v.raw, pow10(@intCast(Decimal.scale - @min(p, Decimal.scale)))) == 0);
    if (sane and from != to) {
        const unit: i128 = pow10(@intCast(Decimal.scale - if (places) |p| @min(p, Decimal.scale) else cs.ticks(l.lo, l.hi, 10, .{}).places()));
        if (clamp) try ensure(@as(i256, v.raw) >= @min(lo, hi) - unit and @as(i256, v.raw) <= @max(lo, hi) + unit);
        // The answer is within half a unit (and the float error) of the line.
        if (!clamp) {
            const t = (x - from) / (to - from);
            const line = @as(f64, @floatFromInt(lo)) + t * @as(f64, @floatFromInt(hi - lo));
            const slack = @as(f64, @floatFromInt(unit)) * 0.5 + (@abs(line) + @abs(@as(f64, @floatFromInt(lo)))) * 1e-12;
            try ensure(@abs(@as(f64, @floatFromInt(v.raw)) - line) <= slack);
        }
        driver.hit("inverted");
    }
}

fn roundBandHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const sane = src.value(bool);
    const from: f64 = if (sane) @floatFromInt(src.valueRangeAtMost(i16, -4000, 4000)) else drawFloat(S, src);
    const to: f64 = if (sane) @floatFromInt(src.valueRangeAtMost(i16, -4000, 4000)) else drawFloat(S, src);
    const inner: f64 = if (sane) @as(f64, @floatFromInt(src.valueRangeAtMost(u8, 0, 100))) / 100 else drawFloat(S, src);
    const outer: f64 = if (sane) @as(f64, @floatFromInt(src.valueRangeAtMost(u8, 0, 30))) / 10 else drawFloat(S, src);
    const alignment: f64 = if (sane) @as(f64, @floatFromInt(src.valueRangeAtMost(u8, 0, 100))) / 100 else drawFloat(S, src);
    const n: usize = if (sane) src.valueRangeAtMost(u8, 0, 60) else @intCast(src.value(u64));
    const b = cs.Band.initRound(n, from, to, inner, outer, alignment);
    _ = b.pos(@intCast(src.value(u64)));
    if (b.hit(drawFloat(S, src))) |k| try ensure(k < n);
    if (sane and n > 0) {
        try ensure(b.step == @floor(b.step) and b.width == @floor(b.width) and b.start == @floor(b.start));
        const lo = @min(from, to);
        const hi = @max(from, to);
        for (0..n) |k| {
            const at = b.pos(k);
            // Rounding the first edge and the width can pass the ends by one.
            try ensure(at >= lo - 1 and at + b.width <= hi + 1);
        }
        driver.hit("round-band");
    }
}

fn drawClock(comptime S: type, src: *S) cs.Date {
    var d = drawDate(S, src);
    const wild = src.valueRangeAtMost(u8, 0, 19) == 0;
    d.hour = if (wild) src.value(u32) else src.valueRangeAtMost(u32, 0, 23);
    d.minute = if (wild) src.value(u32) else src.valueRangeAtMost(u32, 0, 59);
    d.second = if (wild) src.value(u32) else src.valueRangeAtMost(u32, 0, 59);
    d.nanosecond = if (wild) src.value(u32) else if (src.value(bool)) 0 else src.valueRangeAtMost(u32, 0, 999_999_999);
    return d;
}

fn clockHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const from = drawClock(S, src);
    var to = drawClock(S, src);
    if (isDay(from) and src.value(bool)) {
        to = datefmt.epochDayToYmd(dayOf(from) + src.valueRangeAtMost(i32, -2, 2));
        to.hour = src.valueRangeAtMost(u32, 0, 23);
        to.minute = src.valueRangeAtMost(u32, 0, 59);
    }
    const want = drawWant(S, src);
    const finest = src.value(cs.ClockUnit);
    const chosen = cs.clockStep(from, to, want, finest) catch |err| {
        try ensure(err == error.InvalidDate);
        try ensure(std.meta.isError(cs.seconds(from)) or std.meta.isError(cs.seconds(to)));
        return;
    };
    const step: cs.ClockStep = if (chosen) |c| blk: {
        try ensure(@backingInt(c.unit) >= @backingInt(finest) and c.every >= 1);
        break :blk c;
    } else .{ .unit = src.value(cs.ClockUnit), .every = src.value(u8) };
    var it = cs.clockTicks(from, to, step) catch |err| {
        try ensure(err == error.TooMany);
        driver.hit("clock-too-many");
        return;
    };
    const count = it.count();
    try ensure(count <= cs.max_periods);
    if (chosen != null) try ensure(count <= 3 * std.math.clamp(want, 1, cs.max_want) + 2);
    const a = (try cs.seconds(from)).raw;
    const b = (try cs.seconds(to)).raw;
    const len: i128 = @as(i128, @max(1, step.every)) * (if (step.unit == .second) 1 else if (step.unit == .minute) 60 else @as(i128, 3600));
    var prev: ?i128 = null;
    var seen: u32 = 0;
    while (it.next()) |d| : (seen += 1) {
        const at = (try cs.seconds(d)).raw;
        try ensure(at >= @min(a, b) and at <= @max(a, b));
        try ensure(@rem(@mod(@divExact(at, one), 86400), len) == 0);
        if (prev) |p| try ensure(if (b < a) p > at else p < at);
        prev = at;
    }
    try ensure(seen == count);
    if (count > 1) driver.hit("clock");
}

fn logHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const a = if (src.value(bool)) drawRaw(S, src) else @as(i128, src.valueRangeAtMost(i32, 1, 100_000)) * pow10(src.valueRangeAtMost(u8, 0, 30));
    const b = if (src.value(bool)) drawRaw(S, src) else a +| @as(i128, src.valueRangeAtMost(i32, -100_000, 100_000)) * pow10(src.valueRangeAtMost(u8, 0, 14));
    const want = drawWant(S, src);
    const l: cs.Log = .{ .lo = .{ .raw = a }, .hi = .{ .raw = b }, .from = 0, .to = 100 };
    if (l.pos(.{ .raw = drawRaw(S, src) })) |y| try ensure(a > 0 and b > 0 and !std.math.isNan(y));
    const x: f64 = @floatFromInt(src.valueRangeAtMost(i16, -50, 150));
    const clamp = src.value(bool);
    if (l.invert(x, .{ .clamp = clamp })) |v| {
        try ensure(a > 0 and b > 0);
        // Held between the ends: inside them but for the last digits of a float.
        if (clamp) {
            const low = @min(a, b);
            const high = @max(a, b);
            try ensure(v.raw >= low - @divTrunc(low, 10_000_000_000) - 1);
            try ensure(v.raw <= high +| @divTrunc(high, 10_000_000_000) +| 1);
            driver.hit("log-invert");
        }
    } else |err| switch (err) {
        error.NotPositive => try ensure(a <= 0 or b <= 0),
        error.Overflow => try ensure(!clamp or @max(a, b) > std.math.maxInt(i128) / 2),
        error.NotFinite => try ensure(false),
    }
    if (cs.logNice(.{ .raw = a }, .{ .raw = b })) |n| {
        try ensure(a > 0 and b > 0);
        try ensure(@min(n.lo.raw, n.hi.raw) <= @min(a, b) and @max(n.lo.raw, n.hi.raw) >= @max(a, b));
        for ([_]i128{ n.lo.raw, n.hi.raw }) |end| {
            var rest = end;
            while (@rem(rest, 10) == 0) rest = @divExact(rest, 10);
            try ensure(rest == 1);
        }
        driver.hit("log-nice");
    } else |err| switch (err) {
        error.NotPositive => try ensure(a <= 0 or b <= 0),
        error.Overflow => try ensure(@max(a, b) > pow10(38)),
    }
    const t = cs.logTicks(.{ .raw = a }, .{ .raw = b }, want) catch |err| {
        try ensure(err == error.NotPositive and (a <= 0 or b <= 0));
        return;
    };
    try ensure(a > 0 and b > 0);
    const w: u32 = @min(want, cs.max_want);
    try ensure(t.count() <= @max(2 * w + 2, 9 * 39));
    var prev: i128 = 0;
    for (0..t.count()) |i| {
        const v = t.at(@intCast(i)).raw;
        try ensure(v >= @min(a, b) and v <= @max(a, b));
        if (i != 0) try ensure(if (b > a) v > prev else v < prev);
        try ensure(@rem(v, pow10(@as(u8, Decimal.scale) - t.places(@intCast(i)))) == 0);
        prev = v;
    }
    switch (t.shape) {
        .within => if (t.count() > 0) driver.hit("within"),
        .powers => driver.hit("powers"),
        .linear => driver.hit("linear"),
    }
}

fn handHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const s: cs.Step = .{
        .first = drawRaw(S, src),
        .count = src.value(u32),
        .factor = src.value(u8),
        .power = src.value(i8),
        .reversed = src.value(bool),
    };
    _ = s.at(src.value(u32));
    _ = s.places();
    var it: cs.Dates = .{
        .day = if (src.value(bool)) src.value(i64) else src.valueRangeAtMost(i64, -1_000_000, 1_000_000),
        .left = src.valueRangeAtMost(u32, 0, 8),
        .span = src.value(cs.Span),
        .down = src.value(bool),
    };
    const left = it.left;
    var n: u32 = 0;
    while (it.next()) |_| n += 1;
    try ensure(n == left);
    driver.hit("hand");
}

const harnesses = .{
    .{ axisHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-axis" } },
    .{ sharesHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-shares" } },
    .{ stackHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-stack" } },
    .{ dateHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-dates", .scale = 4 } },
    .{ placeHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-places" } },
    .{ handHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-hand" } },
    .{ invertHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-invert" } },
    .{ roundBandHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-round-band" } },
    .{ clockHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-clock" } },
    .{ logHarness, .{ .prefix = "CHARTSCALE_FUZZ", .name = "chartscale-log" } },
};

test "fuzz driver: CHARTSCALE_FUZZ" {
    try driver.runAll(harnesses);
}

// The same harnesses over a few hundred fixed seeds, in every test run.
test "fuzz harnesses, 300 seeds each" {
    inline for (harnesses) |h| {
        for (0..300) |seed| {
            var prng = std.Random.DefaultPrng.init(seed);
            var rng: driver.Rng = .{ .r = prng.random() };
            h[0](driver.Rng, &rng, testing.allocator) catch |err| {
                std.debug.print("{s} seed {d}: {t}\n", .{ h[1].name, seed, err });
                return err;
            };
        }
    }
}

fn explore(_: void, smith: *testing.Smith) !void {
    var script: [256]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try axisHarness(testkit.fuzz.ScriptSource, &src, testing.allocator);
    try dateHarness(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

test "fuzz: axis and dates, exploration" {
    try testing.fuzz({}, explore, .{});
}
