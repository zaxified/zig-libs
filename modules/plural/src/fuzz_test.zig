// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`PLURAL_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `plural-number`).
//!
//! A number's text from random digits, some of it damaged, in a random
//! locale. Properties:
//!   - the text is refused exactly when the grammar of `parse`'s doc comment,
//!     read here the slow way, refuses it;
//!   - a compact number has the operands of the same number written out, but
//!     for `e`;
//!   - the category is one of the language's.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const plural = @import("root.zig");
const cldr = @import("cldr_plurals.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { refused, read, compact };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn digits(s: []const u8) bool {
    for (s) |c| if (c < '0' or c > '9') return false;
    return s.len > 0;
}

/// `[sign] digits [. digits] [c digits]`: the parts, or null.
fn split(text: []const u8) ?struct { int: []const u8, frac: []const u8, exp: usize } {
    const s = if (text.len > 0 and (text[0] == '-' or text[0] == '+')) text[1..] else text;
    var halves = std.mem.splitAny(u8, s, "ceCE");
    const number = halves.next().?;
    var exp: usize = 0;
    if (halves.next()) |x| {
        if (!digits(x) or halves.next() != null) return null;
        exp = std.fmt.parseInt(usize, x, 10) catch return null;
        if (exp > 999) return null;
    }
    var parts = std.mem.splitScalar(u8, number, '.');
    const int = parts.next().?;
    const frac = parts.next();
    if (!digits(int) or parts.next() != null) return null;
    if (frac) |f| if (!digits(f)) return null;
    return .{ .int = int, .frac = frac orelse "", .exp = exp };
}

pub fn fuzzNumber(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [80]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    if (src.index(4) == 0) w.writeByte("-+"[src.index(2)]) catch unreachable;
    for (0..src.index(26)) |_| w.writeByte("00123456789"[src.index(11)]) catch unreachable;
    if (src.index(2) == 0) {
        w.writeByte('.') catch unreachable;
        for (0..src.index(26)) |_| w.writeByte("00001234569"[src.index(11)]) catch unreachable;
    }
    if (src.index(3) == 0) w.print("{c}{d}", .{ "ceCE"[src.index(4)], src.index(if (src.index(4) == 0) 1100 else 12) }) catch unreachable;
    const text = w.buffered();
    if (text.len > 0 and src.index(6) == 0) text[src.index(text.len)] = ".-c 05,\xe2"[src.index(8)];

    const parts = split(text);
    const got = plural.Operands.parse(text) orelse {
        if (parts != null) return error.RefusedANumber;
        return mark(.refused);
    };
    const p = parts orelse return error.ReadNoNumber;
    mark(.read);
    const r: plural.Rules = .{ .row = &cldr.rows[src.index(cldr.rows.len)] };
    if (!r.cardinalCategories().contains(r.cardinal(got))) return error.NotItsCategory;
    if (!r.ordinalCategories().contains(r.ordinal(got))) return error.NotItsCategory;
    if (got.e != p.exp) return error.Exponent;
    if (p.exp == 0) return;
    mark(.compact);
    var long: std.ArrayList(u8) = .empty;
    defer long.deinit(gpa);
    try long.appendSlice(gpa, p.int);
    for (0..@max(p.exp, p.frac.len)) |k| {
        if (k == p.exp) try long.append(gpa, '.');
        try long.append(gpa, if (k < p.frac.len) p.frac[k] else '0');
    }
    var same = plural.Operands.parse(long.items) orelse return error.LongFormRefused;
    same.e = got.e;
    try testing.expectEqual(same, got);
}

fn fuzzNumberSmith(_: void, smith: *testing.Smith) !void {
    try fuzzNumber(testing.Smith, smith, testing.allocator);
}

test "fuzz: numbers" {
    try testing.fuzz({}, fuzzNumberSmith, .{});
}

test "fuzz driver: PLURAL_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzNumber, .{ .prefix = "PLURAL_FUZZ", .name = "plural-number" } }});
}

test "fuzz harness: 2000 seeds reach every label" {
    counts = @splat(0);
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzNumber(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 2000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
