// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`SAFELINK_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `safelink-target`).
//!
//! A text put together from pieces of addresses and of attacks on them, some
//! of its bytes changed. Properties of what comes out:
//!   - `isTarget` knows it as the kind asked for;
//!   - read again it gives itself;
//!   - `std.Uri` reads a web address with the same scheme, a host and no user
//!     name.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const safelink = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { refused, web, web_rewritten, email, phone };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const starts = [_][]const u8{ "", "", "https://", "http://", "HTTPS://", "javascript:", "file://", "mailto:", "tel:", "//", "https:", "data:", "-", " " };
const pieces = [_][]const u8{
    "example",   ".org",     ".cz",      "x",        "a",    "www.",          "@",      ":",   "/", "?",  "#",   "%",   "%20",  "%40",  "%0a",  "\\",   "..", ".", "-", "_", "+", "&cc=", "8080", "65536", "0",
    "127.0.0.1", "1",        "[::1]",    "[",        "]",    "0x7f",
    "háčky",
    "\u{202E}",  "\u{FF0F}", "\u{3002}", "\u{FF20}", "xn--", "xn--hky-ela4t", "\u{DF}", "{|}", "'", "\"", "(0)", "123", " 456", "+420", "\x00", "\xff", "~",
};

pub fn fuzzTarget(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const kind: safelink.Kind = @fromBackingInt(@intCast(src.index(3)));
    var text_buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&text_buf);
    w.writeAll(starts[src.index(starts.len)]) catch unreachable;
    switch (src.index(4)) {
        0 => w.writeAll("example.org") catch unreachable,
        1 => w.writeAll("a@example.org") catch unreachable,
        2 => w.writeAll("+420 123 456 789") catch unreachable,
        else => {},
    }
    const numbers = [_][]const u8{ "+420", "(0)", "123", " 456", "-", ".", "/", "\u{A0}", "7", "x" };
    const own = kind == .phone and src.index(2) == 0;
    for (0..src.index(7)) |_| w.writeAll(if (own) numbers[src.index(numbers.len)] else pieces[src.index(pieces.len)]) catch unreachable;
    const text = w.buffered();
    if (text.len > 0 and src.index(4) == 0) text[src.index(text.len)] = src.value(u8);

    const url = try safelink.target(gpa, kind, text) orelse return mark(.refused);
    defer gpa.free(url);
    if (safelink.isTarget(url) != kind) return error.NotKnownAgain;
    const again = try safelink.target(gpa, kind, url) orelse return error.RefusedAgain;
    defer gpa.free(again);
    try testing.expectEqualStrings(url, again);
    const uri = try std.Uri.parse(url);
    switch (kind) {
        .web => {
            mark(.web);
            if (!std.mem.eql(u8, text, url)) mark(.web_rewritten);
            if (!std.mem.eql(u8, uri.scheme, "https") and !std.mem.eql(u8, uri.scheme, "http")) return error.Scheme;
            if (uri.user != null or uri.password != null) return error.UserName;
            if ((uri.host orelse return error.NoHost).isEmpty()) return error.NoHost;
        },
        .email => mark(.email),
        .phone => mark(.phone),
    }
}

fn fuzzTargetSmith(_: void, smith: *testing.Smith) !void {
    try fuzzTarget(testing.Smith, smith, testing.allocator);
}

test "fuzz: target" {
    try testing.fuzz({}, fuzzTargetSmith, .{});
}

test "fuzz driver: SAFELINK_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzTarget, .{ .prefix = "SAFELINK_FUZZ", .name = "safelink-target" } }});
}

test "fuzz harness: 4000 seeds reach every label" {
    counts = @splat(0);
    for (0..4000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzTarget(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c < 20) {
        std.debug.print("reach: label {t} hit {d}× in 4000 seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), c });
        return error.HarnessDoesNotReach;
    };
}
