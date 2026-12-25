// SPDX-License-Identifier: MIT

//! OFFLINE differential anchor for `validate.postcode`: every case in
//! `go_postcode_vectors.zig` is a string go-playground/validator v10.30.6 judged
//! with `postcode_iso3166_alpha2=<country>` (validate.Var) and with
//! `postcode_iso3166_alpha2_field=Country` (validate.Struct), over the regex of
//! every country in its table (`tools/postcode_oracle.sh`, `tools/go_postcode/`).
//! `postcode.matches`, the `Pattern.matcher` and the `match_field` cross rule
//! (tree and streaming path) must give Go's verdict. No Go at test time.

const std = @import("std");
const testing = std.testing;
const validate = @import("root.zig");
const postcode = validate.postcode;
const vectors = @import("go_postcode_vectors.zig");

test "go postcode oracle: matches answers as go-playground does, for every country" {
    var bad: usize = 0;
    var valid: usize = 0;
    for (&vectors.cases) |*c| {
        if (c.value) valid += 1;
        if (postcode.matches(c.country, c.code) != c.value) {
            bad += 1;
            if (bad <= 30) std.debug.print("go postcode oracle: {s} \"{f}\" go {}\n", .{ c.country, std.zig.fmtString(c.code), c.value });
        }
        try testing.expectEqual(c.value, c.field);
    }
    try testing.expectEqual(@as(usize, 0), bad);
    // The corpus must be a real one: many verdicts of both kinds, every country.
    try testing.expect(vectors.cases.len > 7000 and valid > 2000 and vectors.cases.len - valid > 4000);
    for (postcode.countries()) |cc| {
        var got = false;
        for (&vectors.cases) |*c| {
            if (std.mem.eql(u8, c.country, cc) and c.value) got = true;
        }
        if (!got) {
            std.debug.print("go postcode oracle: no valid case for {s}\n", .{cc});
            return error.CountryWithoutValidCase;
        }
    }
}

fn jsonDoc(gpa: std.mem.Allocator, country: []const u8, code: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    try std.json.Stringify.value(.{ .country = country, .code = code }, .{}, &out.writer);
    return out.toOwnedSlice();
}

const field_rule = [_]validate.Rule{.{
    .field = "code",
    .kind = .string,
    .cross = &.{.{ .op = .match_field, .other = "country", .match = postcode.matches }},
}};

test "go postcode oracle: the match_field rule answers as postcode_iso3166_alpha2_field, tree and streaming" {
    const gpa = testing.allocator;
    var bad: usize = 0;
    var ran: usize = 0;
    for (&vectors.cases) |*c| {
        if (!std.unicode.utf8ValidateSlice(c.code) or !std.unicode.utf8ValidateSlice(c.country)) continue;
        const doc = try jsonDoc(gpa, c.country, c.code);
        defer gpa.free(doc);
        var tree = try validate.validateJson(gpa, doc, &field_rule);
        defer tree.deinit();
        var stream = try validate.validateJsonStreaming(gpa, doc, &field_rule, .{});
        defer stream.deinit();
        ran += 1;
        if (tree.ok() != c.field or stream.ok() != c.field) {
            bad += 1;
            if (bad <= 30) std.debug.print("go postcode oracle (rule): {s}: go {}, tree {}, stream {}\n", .{ doc, c.field, tree.ok(), stream.ok() });
        }
    }
    try testing.expectEqual(@as(usize, 0), bad);
    try testing.expect(ran > 7000);
}

test "postcode: the rule's refusals, the code and the param" {
    const gpa = testing.allocator;
    var r = try validate.validateJson(gpa, "{\"country\":\"US\",\"code\":\"1234\"}", &field_rule);
    defer r.deinit();
    const e = r.find("code").?;
    try testing.expectEqualStrings("field_match", e.code);
    try testing.expectEqualStrings("country", e.param);

    // Absent field: nothing to check (a `required` rule says missing). Missing
    // sibling, non-string sibling and non-string field: failures, not panics.
    inline for (.{
        .{ "{\"country\":\"US\"}", true },
        .{ "{\"code\":\"12345\"}", false },
        .{ "{\"country\":5,\"code\":\"12345\"}", false },
        .{ "{\"country\":null,\"code\":\"12345\"}", false },
        .{ "{\"country\":\"US\",\"code\":12345}", false },
        .{ "{\"country\":\"US\",\"code\":\"12345\"}", true },
        .{ "{\"country\":\"us\",\"code\":\"12345\"}", false },
    }) |t| {
        var rep = try validate.validateJson(gpa, t[0], &field_rule);
        defer rep.deinit();
        try testing.expectEqual(t[1], rep.ok());
    }
    // An entry without a function never passes.
    const no_fn = [_]validate.Rule{.{ .field = "code", .kind = .string, .cross = &.{.{ .op = .match_field, .other = "country" }} }};
    var rep = try validate.validateJson(gpa, "{\"country\":\"US\",\"code\":\"12345\"}", &no_fn);
    defer rep.deinit();
    try testing.expect(!rep.ok());
}

test "postcode: Pattern.matcher is postcode_iso3166_alpha2=<country>, with go's regex as its source" {
    const gpa = testing.allocator;
    const us = [_]validate.Rule{.{ .field = "zip", .kind = .string, .pattern = .{ .matcher = postcode.matcher("US") } }};
    const gb = [_]validate.Rule{.{ .field = "zip", .kind = .string, .pattern = .{ .matcher = postcode.matcher("GB") } }};
    inline for (.{
        .{ &us, "{\"zip\":\"12345\"}", true },
        .{ &us, "{\"zip\":\"12345-6789\"}", true },
        .{ &us, "{\"zip\":\"1234\"}", false },
        .{ &gb, "{\"zip\":\"SW1A 1AA\"}", true },
        .{ &gb, "{\"zip\":\"nope\"}", false },
    }) |t| {
        var rep = try validate.validateJson(gpa, t[1], t[0]);
        defer rep.deinit();
        try testing.expectEqual(t[2], rep.ok());
    }
    try testing.expectEqualStrings("^\\d{5}([ \\-]\\d{4})?$", postcode.matcher("US").source);
    try testing.expectEqualStrings("^\\d{5}([ \\-]\\d{4})?$", postcode.source("US").?);
    try testing.expect(postcode.source("ZZ") == null);
}

test "postcode: with no type gate a non-string field fails the rule, and the message names the sibling" {
    const gpa = testing.allocator;
    const open_rule = [_]validate.Rule{.{
        .field = "code",
        .cross = &.{.{ .op = .match_field, .other = "country", .match = postcode.matches }},
    }};
    // A number, an array and an object are no text to match.
    for ([_][]const u8{
        "{\"country\":\"US\",\"code\":12345}",
        "{\"country\":\"US\",\"code\":[\"12345\"]}",
        "{\"country\":\"US\",\"code\":{\"a\":\"12345\"}}",
    }) |doc| {
        var rep = try validate.validateJson(gpa, doc, &open_rule);
        defer rep.deinit();
        try testing.expect(!rep.ok());
        try testing.expectEqualStrings("field_match", rep.find("code").?.code);
    }
    var ok = try validate.validateJson(gpa, "{\"country\":\"US\",\"code\":\"12345\"}", &open_rule);
    defer ok.deinit();
    try testing.expect(ok.ok());

    var bad = try validate.validateJson(gpa, "{\"country\":\"US\",\"code\":\"1234\"}", &open_rule);
    defer bad.deinit();
    try testing.expectEqualStrings("Input should be valid for the value of `country`", bad.find("code").?.message);
}

test "postcode: countries() lists the table's codes once each, in order, and every one has a pattern" {
    const list = postcode.countries();
    try testing.expect(list.len > 100);
    for (list, 0..) |cc, i| {
        try testing.expectEqual(@as(usize, 2), cc.len);
        if (i > 0) try testing.expect(std.mem.order(u8, list[i - 1], cc) == .lt);
        try testing.expect(postcode.source(cc) != null);
    }
}

// Current national formats, and junk around codes whose patterns go left
// partly unanchored before v10.30.6.
test "postcode: KR, IL, TW, NG current codes; CR, GB, LI anchored as a whole" {
    inline for (.{
        .{ "KR", "04524" }, .{ "IL", "9414002" }, .{ "IL", "94140" },           .{ "TW", "100204" },
        .{ "TW", "100" },   .{ "CR", "10101" },   .{ "GB", "BFPO 801" },        .{ "GB", "GIR 0AA" },
        .{ "LI", "9490" },  .{ "NG", "100001" },  .{ "NG", "LA-10-A1B-CD-05" },
    }) |t| try testing.expect(postcode.matches(t[0], t[1]));
    inline for (.{
        .{ "KR", "110-110" },  .{ "CR", "10101x" },    .{ "CR", "x100-1000" },
        .{ "GB", "GIR 0AAx" }, .{ "GB", "xBFPO 801" }, .{ "GB", "BFPO 801x" },
        .{ "LI", "9485x" },    .{ "LI", "x9490" },     .{ "TW", "1000000" },
    }) |t| try testing.expect(!postcode.matches(t[0], t[1]));
}
