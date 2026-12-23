// SPDX-License-Identifier: MIT

//! Canonical JSON (Matrix specification, appendix "Canonical JSON"): the one
//! byte form of a JSON value that signatures and hashes are computed over.
//!
//! Shortest UTF-8 encoding, object keys sorted by Unicode code point, integers
//! only, in `[-(2^53)+1, 2^53-1]`, no `-0`.

const std = @import("std");
const jsontext = @import("jsontext");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// Largest integer magnitude canonical JSON can carry: 2^53 - 1.
pub const max_integer: i64 = (1 << 53) - 1;

/// Nesting allowed by default, for parsing and for writing (serde_json's
/// recursion limit, so the reference accepts the same documents).
pub const default_max_depth: usize = 127;

pub const DuplicateKeys = enum {
    /// `error.DuplicateKey`. Two readers that keep different occurrences see
    /// different documents under one signature.
    reject,
    /// Keep the last occurrence, as serde_json and CPython do. Not for text
    /// whose signature is checked: another reader may act on the first one.
    last,
};

/// `ParseOptions.max_members` when not set.
pub const default_max_members: usize = 10_000;

pub const ParseOptions = struct {
    max_depth: usize = default_max_depth,
    /// Most members of any one object, checked before the parse together with a
    /// budget on the sum of members² over the text (`jsontext.probeWorkBudget`:
    /// it grows with the text and is never below this cap squared, so raising
    /// the cap lets one object of that size through): `std.json`'s object map has a fixed
    /// hash seed, so keys chosen to collide cost the square of the count. The
    /// default is above what Matrix answers need (power levels, `/keys/query`
    /// and `/sync` maps pass 1000).
    max_members: usize = default_max_members,
    duplicate_keys: DuplicateKeys = .reject,
};

pub const ParseError = Allocator.Error || error{
    InvalidJson,
    DuplicateKey,
    TooDeep,
    /// An object over `ParseOptions.max_members`, or a text over the work
    /// budget that goes with it. Raising `max_members` lifts both.
    TooManyMembers,
};

/// Parse `text` into a `std.json.Value` whose numbers are exact.
///
/// Every number that denotes an integer canonical JSON can carry becomes
/// `.integer`, however it is spelled (`1e10`, `10.0`, `-0`). Any other number
/// stays `.number_string` with its source text: it is not an error here,
/// because it may sit in a part that is never canonicalised (`unsigned`);
/// `write` refuses it where it matters. `std.json`'s own number parsing would
/// round `9007199254740992.5` to an integer.
///
/// A signature therefore covers the value of a number, not its spelling: `1`
/// and `1.0` verify alike. Act on the parsed value, never on `text`.
///
/// `max_depth` bounds the nesting, not the size; the caller bounds `text.len`,
/// and must count on far more memory than that: std's JSON tree held 27x the
/// text for `[[],[],…]`, 56x for `[{"a":1},…]` and 93x for `[0,0,…]` (peak
/// resident, measured 2026-12-13, ReleaseSafe). Parse text a hostile peer wrote
/// into an allocator with a budget, or keep `text.len` small.
///
/// The result points only into `arena`, not into `text`; free it with the arena.
pub fn parse(arena: Allocator, text: []const u8, options: ParseOptions) ParseError!Value {
    if (!jsontext.depthWithin(text, options.max_depth)) return error.TooDeep;
    jsontext.checkLimits(text, .{ .max_members = options.max_members }) catch return error.TooManyMembers;
    var value = std.json.parseFromSliceLeaky(Value, arena, text, .{
        .parse_numbers = false,
        .allocate = .alloc_always,
        .duplicate_field_behavior = switch (options.duplicate_keys) {
            .reject => .@"error",
            .last => .use_last,
        },
    }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.DuplicateField => error.DuplicateKey,
        else => error.InvalidJson,
    };
    exactNumbers(&value);
    return value;
}

/// Recursion is bounded by `ParseOptions.max_depth`.
fn exactNumbers(value: *Value) void {
    switch (value.*) {
        .number_string => |text| if (parseInteger(text)) |n| {
            value.* = .{ .integer = n };
        } else |_| {},
        .array => |a| for (a.items) |*item| exactNumbers(item),
        .object => |o| for (o.values()) |*item| exactNumbers(item),
        .null, .bool, .integer, .float, .string => {},
    }
}

pub const NumberError = error{
    /// Not a JSON number.
    InvalidNumber,
    /// The value has a fractional part.
    NotAnInteger,
    /// Outside `[-(2^53)+1, 2^53-1]`.
    IntegerOutOfRange,
};

/// The exact value of a JSON number literal, if it is an integer canonical JSON
/// can carry. Works on the digits, so no literal is rounded on the way.
pub fn parseInteger(text: []const u8) NumberError!i64 {
    var i: usize = 0;
    const negative = text.len > 0 and text[0] == '-';
    if (negative) i = 1;
    const int = digitsAt(text, i);
    if (int.len == 0 or (int.len > 1 and int[0] == '0')) return error.InvalidNumber;
    i += int.len;
    var frac: []const u8 = "";
    if (i < text.len and text[i] == '.') {
        frac = digitsAt(text, i + 1);
        if (frac.len == 0) return error.InvalidNumber;
        i += 1 + frac.len;
    }
    // Saturating: past a few dozen the sign of the exponent decides alone, and
    // `scale` below must not wrap for any literal that fits in memory.
    var exp: i64 = 0;
    if (i < text.len and (text[i] == 'e' or text[i] == 'E')) {
        i += 1;
        const exp_negative = i < text.len and text[i] == '-';
        if (i < text.len and (text[i] == '-' or text[i] == '+')) i += 1;
        const digits = digitsAt(text, i);
        if (digits.len == 0) return error.InvalidNumber;
        for (digits) |c| exp = exp *| 10 +| (c - '0');
        if (exp_negative) exp = -exp;
        i += digits.len;
    }
    if (i != text.len) return error.InvalidNumber;

    // value = (int ++ frac) * 10^scale
    const digit_count = int.len + frac.len;
    const scale = exp -| @as(i64, @intCast(frac.len));
    const digit = struct {
        fn at(a: []const u8, b: []const u8, n: usize) u8 {
            return (if (n < a.len) a[n] else b[n - a.len]) - '0';
        }
    }.at;
    var first: usize = 0;
    while (first < digit_count and digit(int, frac, first) == 0) first += 1;
    if (first == digit_count) return 0; // also -0
    var last = digit_count - 1; // index of the last non-zero digit
    while (digit(int, frac, last) == 0) last -= 1;
    const trailing_zeros: i64 = @intCast(digit_count - 1 - last);
    const zeros = scale +| trailing_zeros; // zeros to append after `last`
    if (zeros < 0) return error.NotAnInteger;
    if (last - first + 1 > 16 or zeros > 16) return error.IntegerOutOfRange;

    var n: u128 = 0; // at most 32 digits
    for (first..last + 1) |k| n = n * 10 + digit(int, frac, k);
    for (0..@intCast(zeros)) |_| n *= 10;
    if (n > max_integer) return error.IntegerOutOfRange;
    const magnitude: i64 = @intCast(n);
    return if (negative) -magnitude else magnitude;
}

fn digitsAt(text: []const u8, start: usize) []const u8 {
    var end = start;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    return text[start..end];
}

pub const WriteOptions = struct {
    max_depth: usize = default_max_depth,
    /// Members left out of the outermost object (`signatures` and `unsigned`
    /// for a signature). Members of nested objects are always written.
    omit: []const []const u8 = &.{},
};

/// Why a value has no canonical form.
pub const ValueError = NumberError || error{ InvalidUtf8, TooDeep };

pub const WriteError = ValueError || Allocator.Error || std.Io.Writer.Error;

/// Write the canonical form of `value`. `gpa` holds the sorted key order of the
/// objects being written and is free again on return. On an error `w` holds a
/// partial document; use `toOwnedSlice` to get all or nothing.
///
/// A `.float` is written when it is an integer in range, a `.number_string`
/// by its exact value (`parseInteger`). An array or object deeper than
/// `max_depth` is `error.TooDeep` (the recursion bound for a value that did not
/// come from `parse`).
pub fn write(gpa: Allocator, w: *std.Io.Writer, value: Value, options: WriteOptions) WriteError!void {
    return writeValue(gpa, w, value, options.max_depth, options.omit);
}

/// The canonical form of `value`; the caller frees it.
pub fn toOwnedSlice(gpa: Allocator, value: Value, options: WriteOptions) (ValueError || Allocator.Error)![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    write(gpa, &out.writer, value, options) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory, // the only way `Allocating` fails
        else => |e| return e,
    };
    return out.toOwnedSlice();
}

fn writeValue(gpa: Allocator, w: *std.Io.Writer, value: Value, depth_left: usize, omit: []const []const u8) WriteError!void {
    switch (value) {
        .null => try w.writeAll("null"),
        .bool => |b| try w.writeAll(if (b) "true" else "false"),
        .integer => |n| try writeInteger(w, n),
        .float => |f| try writeInteger(w, try integerOfFloat(f)),
        .number_string => |text| try writeInteger(w, try parseInteger(text)),
        .string => |s| try jsontext.writeString(w, s, .{ .invalid_utf8 = .reject }),
        .array => |a| {
            if (depth_left == 0) return error.TooDeep;
            try w.writeByte('[');
            for (a.items, 0..) |item, i| {
                if (i != 0) try w.writeByte(',');
                try writeValue(gpa, w, item, depth_left - 1, &.{});
            }
            try w.writeByte(']');
        },
        .object => |o| {
            if (depth_left == 0) return error.TooDeep;
            const keys = o.keys();
            const order = try gpa.alloc(usize, keys.len);
            defer gpa.free(order);
            var n: usize = 0;
            for (keys, 0..) |key, i| {
                if (contains(omit, key)) continue;
                order[n] = i;
                n += 1;
            }
            // UTF-8 byte order is code point order.
            std.mem.sortUnstable(usize, order[0..n], keys, struct {
                fn lessThan(k: []const []const u8, a: usize, b: usize) bool {
                    return std.mem.lessThan(u8, k[a], k[b]);
                }
            }.lessThan);
            try w.writeByte('{');
            for (order[0..n], 0..) |index, i| {
                if (i != 0) try w.writeByte(',');
                try jsontext.writeString(w, keys[index], .{ .invalid_utf8 = .reject });
                try w.writeByte(':');
                try writeValue(gpa, w, o.values()[index], depth_left - 1, &.{});
            }
            try w.writeByte('}');
        },
    }
}

fn contains(list: []const []const u8, name: []const u8) bool {
    for (list) |item| if (std.mem.eql(u8, item, name)) return true;
    return false;
}

fn writeInteger(w: *std.Io.Writer, n: i64) (NumberError || std.Io.Writer.Error)!void {
    if (n > max_integer or n < -max_integer) return error.IntegerOutOfRange;
    try w.print("{d}", .{n});
}

fn integerOfFloat(f: f64) NumberError!i64 {
    if (!std.math.isFinite(f)) return error.InvalidNumber;
    if (@trunc(f) != f) return error.NotAnInteger;
    if (@abs(f) > @as(f64, @floatFromInt(max_integer))) return error.IntegerOutOfRange;
    return @intFromFloat(f);
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

fn expectCanonical(want: []const u8, text: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try toOwnedSlice(testing.allocator, try parse(arena.allocator(), text, .{}), .{});
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

fn expectCanonicalError(want: anyerror, text: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(want, toOwnedSlice(testing.allocator, try parse(arena.allocator(), text, .{}), .{}));
}

test "the specification's canonical JSON examples" {
    try expectCanonical("{}", "{}");
    try expectCanonical(
        \\{"one":1,"two":"Two"}
    ,
        \\{
        \\    "one": 1,
        \\    "two": "Two"
        \\}
    );
    try expectCanonical(
        \\{"a":"1","b":"2"}
    ,
        \\{
        \\    "b": "2",
        \\    "a": "1"
        \\}
    );
    try expectCanonical(
        \\{"a":"1","b":"2"}
    ,
        \\{"b":"2","a":"1"}
    );
    try expectCanonical(
        \\{"auth":{"mxid":"@john.doe:example.com","profile":{"display_name":"John Doe","three_pids":[{"address":"john.doe@example.org","medium":"email"},{"address":"123456789","medium":"msisdn"}]},"success":true}}
    ,
        \\{
        \\    "auth": {
        \\        "success": true,
        \\        "mxid": "@john.doe:example.com",
        \\        "profile": {
        \\            "display_name": "John Doe",
        \\            "three_pids": [
        \\                {
        \\                    "medium": "email",
        \\                    "address": "john.doe@example.org"
        \\                },
        \\                {
        \\                    "medium": "msisdn",
        \\                    "address": "123456789"
        \\                }
        \\            ]
        \\        }
        \\    }
        \\}
    );
    try expectCanonical(
        \\{"a":"日本語"}
    ,
        \\{
        \\    "a": "日本語"
        \\}
    );
    try expectCanonical(
        \\{"日":1,"本":2}
    ,
        \\{
        \\    "本": 2,
        \\    "日": 1
        \\}
    );
    try expectCanonical(
        \\{"a":"日"}
    ,
        \\{
        \\    "a": "\u65E5"
        \\}
    );
    try expectCanonical(
        \\{"a":null}
    ,
        \\{
        \\    "a": null
        \\}
    );
    try expectCanonical(
        \\{"a":0,"b":10000000000}
    ,
        \\{
        \\    "a": -0,
        \\    "b": 1e10
        \\}
    );
}

test "strings: only the grammar's escapes, lowercase hex, DEL and slash verbatim" {
    try expectCanonical("[\"\\b\\t\\n\\f\\r\\\"\\\\\\u0000\\u001f\x7f/é\u{1F600}\"]",
        \\["\u0008\u0009\u000A\u000c\u000d\u0022\u005c\u0000\u001F\u007F\/\u00e9\uD83D\uDE00"]
    );
}

test "keys sort by code point, not by UTF-16 unit, and a prefix sorts first" {
    // U+FF61 sorts before U+1F600, although 0xD83D < 0xFF61 as UTF-16.
    try expectCanonical("{\"\":0,\"a\":1,\"aa\":2,\"b\":3,\"\u{FF61}\":4,\"\u{1F600}\":5}", "{\"\u{1F600}\":5,\"b\":3,\"aa\":2,\"\u{FF61}\":4,\"a\":1,\"\":0}");
}

test "parseInteger: exact values and the range ends" {
    const ok = [_]struct { []const u8, i64 }{
        .{ "0", 0 },                              .{ "-0", 0 },                                 .{ "-0.0e-7", 0 },
        .{ "0e999999999999999999999", 0 },        .{ "1e10", 10_000_000_000 },                  .{ "1E+2", 100 },
        .{ "10.0", 10 },                          .{ "1.50e1", 15 },                            .{ "1200e-2", 12 },
        .{ "-7", -7 },                            .{ "9007199254740991", max_integer },         .{ "-9007199254740991", -max_integer },
        .{ "90071992547409910e-1", max_integer }, .{ "0.0009007199254740991e19", max_integer }, .{ "1000000000000000", 1_000_000_000_000_000 },
    };
    for (ok) |c| try testing.expectEqual(c[1], try parseInteger(c[0]));
    const bad = [_]struct { []const u8, NumberError }{
        .{ "9007199254740992", error.IntegerOutOfRange },        .{ "-9007199254740992", error.IntegerOutOfRange },
        .{ "1e16", error.IntegerOutOfRange },                    .{ "1e17", error.IntegerOutOfRange },
        .{ "1e999999999999999999999", error.IntegerOutOfRange }, .{ "123456789012345678901234567890", error.IntegerOutOfRange },
        .{ "1.5", error.NotAnInteger },                          .{ "15e-2", error.NotAnInteger },
        .{ "9007199254740991.4", error.NotAnInteger },           .{ "1e-999999999999999999999", error.NotAnInteger },
        .{ "", error.InvalidNumber },                            .{ "-", error.InvalidNumber },
        .{ "01", error.InvalidNumber },                          .{ "+1", error.InvalidNumber },
        .{ "1.", error.InvalidNumber },                          .{ ".5", error.InvalidNumber },
        .{ "1e", error.InvalidNumber },                          .{ "1e+", error.InvalidNumber },
        .{ "1 ", error.InvalidNumber },                          .{ "0x1", error.InvalidNumber },
        // The exponent saturates, and so do the sums with the digit counts.
        .{ "1.25e-999999999999999999999", error.NotAnInteger },  .{ "100e999999999999999999999", error.IntegerOutOfRange },
        // More digits than the accumulator holds.
        .{ &@as([60]u8, @splat('9')), error.IntegerOutOfRange },
    };
    for (bad) |c| try testing.expectError(c[1], parseInteger(c[0]));
}

test "a number without a canonical form parses, and fails only where it is written" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const value = try parse(arena.allocator(), "{\"unsigned\":{\"x\":1.5},\"a\":1}", .{});
    try testing.expectEqualStrings("1.5", value.object.get("unsigned").?.object.get("x").?.number_string);
    try testing.expectError(error.NotAnInteger, toOwnedSlice(testing.allocator, value, .{}));
    const got = try toOwnedSlice(testing.allocator, value, .{ .omit = &.{"unsigned"} });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("{\"a\":1}", got);
    try expectCanonicalError(error.IntegerOutOfRange, "[9007199254740992]");
}

test "parse: exact numbers at every level, nothing borrowed from the text" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var text = "{\"key\":[\"text\",1e1,2.5,{\"n\":-0}]}".*;
    const value = try parse(arena.allocator(), &text, .{});
    @memset(&text, 'x');
    const items = value.object.get("key").?.array.items;
    try testing.expectEqualStrings("text", items[0].string);
    try testing.expectEqual(@as(i64, 10), items[1].integer);
    try testing.expectEqualStrings("2.5", items[2].number_string);
    try testing.expectEqual(@as(i64, 0), items[3].object.get("n").?.integer);
}

test "omit applies to the outermost object only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const value = try parse(arena.allocator(), "{\"b\":{\"x\":1},\"x\":2,\"a\":[{\"x\":3}],\"xy\":4}", .{});
    const got = try toOwnedSlice(testing.allocator, value, .{ .omit = &.{"x"} });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("{\"a\":[{\"x\":3}],\"b\":{\"x\":1},\"xy\":4}", got);
    // An array has no members to leave out, and its elements are not outermost.
    const array = try toOwnedSlice(testing.allocator, value.object.get("a").?, .{ .omit = &.{"x"} });
    defer testing.allocator.free(array);
    try testing.expectEqualStrings("[{\"x\":3}]", array);
}

test "values built by the caller: floats, range, text and depth are checked" {
    const gpa = testing.allocator;
    const ok = try toOwnedSlice(gpa, .{ .float = -3.0 }, .{});
    defer gpa.free(ok);
    try testing.expectEqualStrings("-3", ok);
    const zero = try toOwnedSlice(gpa, .{ .float = -0.0 }, .{});
    defer gpa.free(zero);
    try testing.expectEqualStrings("0", zero);
    try testing.expectError(error.NotAnInteger, toOwnedSlice(gpa, .{ .float = 0.5 }, .{}));
    try testing.expectError(error.InvalidNumber, toOwnedSlice(gpa, .{ .float = std.math.nan(f64) }, .{}));
    try testing.expectError(error.InvalidNumber, toOwnedSlice(gpa, .{ .float = std.math.inf(f64) }, .{}));
    try testing.expectError(error.IntegerOutOfRange, toOwnedSlice(gpa, .{ .float = 9007199254740992.0 }, .{}));
    try testing.expectError(error.IntegerOutOfRange, toOwnedSlice(gpa, .{ .float = -1e300 }, .{}));
    const largest = try toOwnedSlice(gpa, .{ .float = 9007199254740991.0 }, .{});
    defer gpa.free(largest);
    try testing.expectEqualStrings("9007199254740991", largest);
    try testing.expectError(error.IntegerOutOfRange, toOwnedSlice(gpa, .{ .integer = max_integer + 1 }, .{}));
    try testing.expectError(error.IntegerOutOfRange, toOwnedSlice(gpa, .{ .integer = std.math.minInt(i64) }, .{}));
    try testing.expectError(error.InvalidNumber, toOwnedSlice(gpa, .{ .number_string = "1x" }, .{}));
    try testing.expectError(error.InvalidUtf8, toOwnedSlice(gpa, .{ .string = "\xff" }, .{}));

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var bad_key: std.json.ObjectMap = .empty;
    try bad_key.put(arena.allocator(), "\xff", .null);
    try testing.expectError(error.InvalidUtf8, toOwnedSlice(gpa, .{ .object = bad_key }, .{}));
    const objects = try parse(arena.allocator(), "{\"a\":{}}", .{});
    try testing.expectError(error.TooDeep, toOwnedSlice(gpa, objects, .{ .max_depth = 1 }));
    const nested = try parse(arena.allocator(), "[{\"a\":[]}]", .{});
    const three = try toOwnedSlice(gpa, nested, .{ .max_depth = 3 });
    gpa.free(three);
    try testing.expectError(error.TooDeep, toOwnedSlice(gpa, nested, .{ .max_depth = 2 }));
}

test "parse refuses what is not one unambiguous JSON document" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "", "{", "{}x", "[1,]", "{\"a\":01}", "\"\\ud800\"", "\"\xff\"", "\"\n\"", "nul", "'a'" }) |text| {
        try testing.expectError(error.InvalidJson, parse(a, text, .{}));
    }
    // The same key by two spellings is still the same key.
    try testing.expectError(error.DuplicateKey, parse(a, "{\"a\":1,\"\\u0061\":2}", .{}));
    const last = try parse(a, "{\"a\":1,\"\\u0061\":2}", .{ .duplicate_keys = .last });
    try testing.expectEqual(@as(i64, 2), last.object.get("a").?.integer);
    _ = try parse(a, "[[[]]]", .{ .max_depth = 3 });
    try testing.expectError(error.TooDeep, parse(a, "[[[[]]]]", .{ .max_depth = 3 }));
}

test "an allocation failure anywhere is OutOfMemory and leaks nothing" {
    const run = struct {
        fn run(gpa: Allocator) !void {
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const value = try parse(arena.allocator(), "{\"b\":[1,{\"d\":null,\"c\":\"\\n\"}],\"a\":true}", .{});
            const got = try toOwnedSlice(gpa, value, .{});
            defer gpa.free(got);
            try testing.expectEqualStrings("{\"a\":true,\"b\":[1,{\"c\":\"\\n\",\"d\":null}]}", got);
        }
    }.run;
    try testing.checkAllAllocationFailures(testing.allocator, run, .{});
}

test "parse: an object over max_members is refused before the parse" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    _ = try parse(a, try wideObject(a, "", default_max_members), .{});
    const over = try wideObject(a, "", default_max_members + 1);
    try std.testing.expectError(error.TooManyMembers, parse(a, over, .{}));
    _ = try parse(a, over, .{ .max_members = default_max_members + 1 });
    try std.testing.expectError(error.TooManyMembers, parse(a, "{\"a\":1,\"b\":2}", .{ .max_members = 1 }));
}

/// `{<prefix>"x0":0,...}` with `n` members after `prefix`.
fn wideObject(a: std.mem.Allocator, prefix: []const u8, n: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(a, "{{{s}", .{prefix});
    for (0..n) |i| try out.print(a, "{s}\"x{d}\":0", .{ if (i == 0 and prefix.len == 0) "" else ",", i });
    try out.append(a, '}');
    return out.items;
}
