// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses for pgcatalog's pure helpers
//! (`PGCATALOG_FUZZ=<runs>[,<seed>]`, testkit's driver). Functions that need
//! a live PostgreSQL (`describe`, `listTables`, `textRules`, ...) are not
//! here: their oracle is `tools/interop.zig`.
//!
//! `pgcatalog-typmod`: `typmodOf` against PostgreSQL's own encodings of
//! `atttypmod` (typmod.c / numeric.c / timestamp.c / varbit.c): a value
//! encoded from (precision, scale) / length / fractional digits decodes back,
//! a negative typmod and a type whose modifier means nothing give none, and
//! for any `i32` the result agrees with the arithmetic rule written here
//! (varchar: n + 4; numeric: ((p << 16) | (s & 0x7ff)) + 4 with an 11-bit
//! signed scale; interval: low 16 bits, 0xFFFF = only a range).
//! `pgcatalog-names`: `Name.parse` splits at the first dot and loses no
//! byte; `isSerialDefault` is "starts with `nextval(`".
//! (The constraint-row grouping harness is in `root.zig`, next to the
//! private builder it drives.)

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const root = @import("root.zig");
pub const fuzz_driver = testkit.fuzz.driver;

/// Reach counters for one harness's labels.
pub fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        pub fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        pub fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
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

const TypmodMark = Marker(enum { encoded_numeric, encoded_length, encoded_interval, encoded_time, negative, unknown_type, random_typmod, numeric_negative_scale, interval_range_only });
const NameMark = Marker(enum { dotted, plain, empty_part, serial_prefix, serial_other, serial_null });

const names_with_length = [_][]const u8{ "varchar", "bpchar", "_varchar", "_bpchar" };
const names_numeric = [_][]const u8{ "numeric", "_numeric" };
const names_bits = [_][]const u8{ "bit", "varbit" };
const names_time = [_][]const u8{ "timestamp", "timestamptz", "time", "timetz" };
const names_none = [_][]const u8{ "text", "int4", "int8", "bool", "date", "uuid", "jsonb", "_text", "money", "" };

fn i32Of(v: i64) i32 {
    return @intCast(v);
}

/// What PostgreSQL's decoding says, written as plain arithmetic.
fn refTypmod(type_name: []const u8, typmod: i32) root.Typmod {
    if (typmod < 0) return .{};
    const t: i64 = typmod;
    for (names_with_length) |n| if (std.mem.eql(u8, n, type_name))
        return if (t >= 4) .{ .max_len = @intCast(t - 4) } else .{};
    for (names_numeric) |n| if (std.mem.eql(u8, n, type_name)) {
        if (t < 4) return .{};
        const v = t - 4;
        const p = @mod(@divFloor(v, 65536), 65536);
        const low = @mod(v, 2048);
        const s = if (low >= 1024) low - 2048 else low;
        return .{ .precision = @intCast(p), .scale = @intCast(s) };
    };
    for (names_bits) |n| if (std.mem.eql(u8, n, type_name)) return .{ .max_len = @intCast(t) };
    for (names_time) |n| if (std.mem.eql(u8, n, type_name)) return .{ .precision = @intCast(t) };
    if (std.mem.eql(u8, type_name, "interval")) {
        const low = @mod(t, 65536);
        return if (low == 0xffff) .{} else .{ .precision = @intCast(low) };
    }
    return .{};
}

pub fn fuzzTypmod(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // the type name: first draw is raw bytes (a corpus entry is a type name)
    var raw: [16]u8 = undefined;
    const raw_len = src.slice(&raw);
    const all_names = names_with_length ++ names_numeric ++ names_bits ++ names_time ++ names_none ++ [_][]const u8{"interval"};
    const type_name: []const u8 = if (src.index(4) == 0) raw[0..raw_len] else all_names[src.index(all_names.len)];

    switch (src.index(5)) {
        0 => {
            // numeric(p, s) as the server encodes it
            const p: u32 = src.valueRangeAtMost(u32, 1, 1000);
            const s: i32 = src.valueRangeAtMost(i32, -1000, 1000);
            const typmod = i32Of(((@as(i64, p) << 16) | (@as(i64, s) & 0x7ff)) + 4);
            const got = root.typmodOf(if (src.value(bool)) "numeric" else "_numeric", typmod);
            if (got.precision != p or got.scale != s or got.max_len != null) return error.NumericDecode;
            TypmodMark.mark(.encoded_numeric);
            if (s < 0) TypmodMark.mark(.numeric_negative_scale);
        },
        1 => {
            // varchar(n), char(n), bit(n)
            const n: u32 = src.valueRangeAtMost(u32, 1, 10485760);
            const a = root.typmodOf(names_with_length[src.index(names_with_length.len)], i32Of(@as(i64, n) + 4));
            if (a.max_len != n or a.precision != null or a.scale != null) return error.LengthDecode;
            const b = root.typmodOf(names_bits[src.index(names_bits.len)], @intCast(n));
            if (b.max_len != n or b.precision != null) return error.BitDecode;
            TypmodMark.mark(.encoded_length);
        },
        2 => {
            // interval [fields] (p): the field mask in the high bits
            const mask: u32 = src.valueRangeAtMost(u32, 0, 0x7fff);
            const range_only = src.index(3) == 0;
            const p: u32 = if (range_only) 0xffff else src.valueRangeAtMost(u32, 0, 6);
            const got = root.typmodOf("interval", @intCast((mask << 16) | p));
            if (range_only) {
                if (got.precision != null) return error.IntervalRangeGivesPrecision;
                TypmodMark.mark(.interval_range_only);
            } else if (got.precision != p) return error.IntervalDecode;
            TypmodMark.mark(.encoded_interval);
        },
        3 => {
            const p = src.valueRangeAtMost(u32, 0, 6);
            const got = root.typmodOf(names_time[src.index(names_time.len)], @intCast(p));
            if (got.precision != p or got.max_len != null) return error.TimeDecode;
            TypmodMark.mark(.encoded_time);
        },
        else => {
            const typmod: i32 = switch (src.index(4)) {
                0 => -1 - @as(i32, src.valueRangeAtMost(u16, 0, 5000)),
                1 => src.valueRangeAtMost(i32, 0, 70),
                else => src.value(i32),
            };
            const got = root.typmodOf(type_name, typmod);
            const want = refTypmod(type_name, typmod);
            if (!std.meta.eql(got, want)) return error.TypmodDisagrees;
            if (typmod < 0) {
                if (!std.meta.eql(got, root.Typmod{})) return error.NegativeTypmodGivesValue;
                TypmodMark.mark(.negative);
            } else TypmodMark.mark(.random_typmod);
            for (names_none) |n| if (std.mem.eql(u8, n, type_name)) {
                if (!std.meta.eql(got, root.Typmod{})) return error.UnknownTypeGivesValue;
                TypmodMark.mark(.unknown_type);
            };
        },
    }
}

pub fn fuzzNames(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [32]u8 = undefined;
    const raw_len = src.slice(&raw);
    var text_buf: [48]u8 = undefined;
    var text: []const u8 = raw[0..raw_len];
    if (src.index(3) == 0) {
        // dots and a few letters, so dotted names are common
        for (raw[0..raw_len], 0..) |c, i| text_buf[i] = ".ab_\"x."[c % 7];
        text = text_buf[0..raw_len];
    }
    const nm = root.Name.parse(text);
    if (std.mem.findScalar(u8, text, '.')) |dot| {
        const schema = nm.schema orelse return error.DottedNameWithoutSchema;
        if (std.mem.findScalar(u8, schema, '.') != null) return error.SchemaHasDot;
        if (schema.len + 1 + nm.name.len != text.len or !std.mem.eql(u8, schema, text[0..dot]) or !std.mem.eql(u8, nm.name, text[dot + 1 ..]))
            return error.NameLosesBytes;
        NameMark.mark(.dotted);
        if (schema.len == 0 or nm.name.len == 0) NameMark.mark(.empty_part);
    } else {
        if (nm.schema != null or !std.mem.eql(u8, nm.name, text)) return error.PlainNameChanged;
        NameMark.mark(.plain);
    }

    // isSerialDefault: exactly "starts with nextval("
    const prefix = "nextval(";
    var buf: [48]u8 = undefined;
    const choice = src.value(u64) % 4;
    const expr: ?[]const u8 = switch (choice) {
        0 => null,
        1 => blk: {
            @memcpy(buf[0..prefix.len], prefix);
            @memcpy(buf[prefix.len..][0..raw_len], raw[0..raw_len]);
            break :blk buf[0 .. prefix.len + raw_len];
        },
        2 => blk: {
            // the prefix with one bit flipped, or cut short
            @memcpy(buf[0..prefix.len], prefix);
            if (src.value(bool)) break :blk buf[0..src.index(prefix.len)];
            buf[src.index(prefix.len)] ^= @as(u8, 1) << @as(u3, @intCast(src.index(7)));
            break :blk buf[0..prefix.len];
        },
        else => raw[0..raw_len],
    };
    const want = if (expr) |e| e.len >= prefix.len and std.mem.eql(u8, e[0..prefix.len], prefix) else false;
    if (root.isSerialDefault(expr) != want) return error.SerialDefaultDisagrees;
    if (expr == null) NameMark.mark(.serial_null) else if (want) NameMark.mark(.serial_prefix) else NameMark.mark(.serial_other);
}

fn fuzzTypmodSmith(_: void, smith: *testing.Smith) !void {
    try fuzzTypmod(testing.Smith, smith, testing.allocator);
}
fn fuzzNamesSmith(_: void, smith: *testing.Smith) !void {
    try fuzzNames(testing.Smith, smith, testing.allocator);
}

test "fuzz: type modifiers decode as the server encodes them" {
    try testing.fuzz({}, fuzzTypmodSmith, .{});
}

test "fuzz: names split at the first dot, serial defaults are the nextval prefix" {
    try testing.fuzz({}, fuzzNamesSmith, .{});
}

test "fuzz driver: PGCATALOG_FUZZ (pure helpers)" {
    try fuzz_driver.runAll(.{
        .{ fuzzTypmod, .{ .prefix = "PGCATALOG_FUZZ", .name = "pgcatalog-typmod" } },
        .{ fuzzNames, .{ .prefix = "PGCATALOG_FUZZ", .name = "pgcatalog-names" } },
    });
}

test "fuzz harness: typmod, 500 seeds, reaches every label" {
    try TypmodMark.reach(fuzzTypmod, "pgcatalog-typmod", 500);
}

test "fuzz harness: names, 500 seeds, reaches every label" {
    try NameMark.reach(fuzzNames, "pgcatalog-names", 500);
}
