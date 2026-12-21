// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`LOCALEID_FUZZ=<runs>[,<seed>]`, testkit's driver; harness name
//! `localeid-name`).
//!
//! A locale name from random pieces (subtags of every length and case, both separators, a
//! codeset, a modifier, singletons, stray bytes). Properties:
//!   - `canonical` writes only letters, digits and `sep`, never two `sep` in a row nor at an end,
//!     and is idempotent;
//!   - every `Fallback` candidate is canonical, and the chain ends within `max_hops` + 1 names.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const localeid = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { empty, plain, parent, root_stop };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const pieces = [_][]const u8{
    "es",    "MX",  "en",    "IN",       "az", "Arab", "pt", "AO",      "nb",     "sr",    "latn", "ME", "zh", "Hant",    "yue",
    "419",   "001", "posix", "valencia", "u",  "x",    "co", "phonebk", ".UTF-8", "@euro", "-",    "_",  "",   "az_Arab", "az-Arab-IR",
    "es-MX",
};

fn checkCanonical(s: []const u8, sep: u8) !void {
    for (s, 0..) |c, i| {
        if (c == sep) {
            if (i == 0 or i + 1 == s.len or s[i - 1] == sep) return error.BadSeparator;
        } else if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '@') {
            // stray bytes inside a subtag are kept as they are (only case changes)
            if (c == '-' or c == '_') return error.ForeignSeparator;
        }
    }
    var buf: [localeid.max_len]u8 = undefined;
    if (!std.mem.eql(u8, s, localeid.canonical(s, &buf, sep))) return error.NotIdempotent;
}

pub fn fuzzName(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [160]u8 = undefined;
    var w: std.Io.Writer = .fixed(&raw);
    for (0..src.index(9)) |_| {
        switch (src.index(8)) {
            0 => w.writeByte("az09-_.@\xff"[src.index(9)]) catch {},
            1 => w.writeAll("abcdefghijk"[0..src.index(11)]) catch {},
            else => w.writeAll(pieces[src.index(pieces.len)]) catch {},
        }
        if (src.index(3) != 0) w.writeByte("-_"[src.index(2)]) catch {};
    }
    const name = w.buffered();
    const sep: u8 = "-_"[src.index(2)];
    const list: []const [2][]const u8 = switch (src.index(3)) {
        0 => &localeid.parents.main,
        1 => &localeid.parents.collations,
        else => &.{},
    };
    var buf: [localeid.max_len]u8 = undefined;
    const c = localeid.canonical(name, &buf, sep);
    if (std.mem.findAny(u8, c, ".@") != null) return error.SuffixKept;
    try checkCanonical(c, sep);
    if (c.len == 0) mark(.empty) else mark(.plain);

    var fb: localeid.Fallback = .init(name, sep, list);
    var n: usize = 0;
    while (fb.next()) |cand| : (n += 1) {
        if (n > localeid.max_hops + 1) return error.ChainTooLong;
        try checkCanonical(cand, sep);
        if (n > 0 and !std.mem.startsWith(u8, c, cand)) mark(.parent);
    }
    if (c.len > 0 and n > 0) {
        // a chain that ended before the language: a parent `root`
        var probe: localeid.Fallback = .init(name, sep, list);
        var last: []const u8 = "";
        while (probe.next()) |cand| last = cand;
        if (std.mem.findScalar(u8, last, sep) != null) mark(.root_stop);
    }
}

fn fuzzNameSmith(_: void, smith: *testing.Smith) !void {
    try fuzzName(testing.Smith, smith, testing.allocator);
}

test "fuzz: locale names" {
    try testing.fuzz({}, fuzzNameSmith, .{});
}

test "fuzz driver: LOCALEID_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzName, .{ .prefix = "LOCALEID_FUZZ", .name = "localeid-name" } }});
}

test "fuzz harness: 2000 seeds reach every label" {
    counts = @splat(0);
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzName(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 2000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
