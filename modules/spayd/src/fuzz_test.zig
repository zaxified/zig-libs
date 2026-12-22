// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`SPAYD_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `spayd-both-ways`).
//!
//! A descriptor built from pieces, right and wrong, some of its bytes
//! changed. Properties:
//!   - it is refused with an `Error`, or the payment read from it can be
//!     written, and what is written reads back as the same payment;
//!   - what is written has only printable ASCII, and a star only between
//!     attributes;
//!   - custom `X-` keys and an invoice (`X-INV`) are among the pieces, right and wrong;
//!   - a descriptor of its own (`SID*1.0*...`, `parseSid`) is built from pieces the
//!     same way, refused or read, and what `writeSid` makes of it reads back the same;
//!   - a domestic account number is refused or gives a valid IBAN.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const spayd = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { refused, read, extra_read, invoice_read, account_refused, account_read, sid_read, sid_refused };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

pub fn fuzzBothWays(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const pieces = [_][]const u8{
        "AM:1.5",                                                                                                         "AM:9999999.99",                                             "AM:0",                                 "CC:CZK",                                                                               "DT:20240229",                                                     "MSG: a ",                                           "MSG:%2A%25%2b%C4%8d",
        "MSG:",                                                                                                           "RN:x:y",                                                    "RF:12",                                "PT:IP",                                                                                "PT:PP",                                                           "NT:P",                                              "NT:E",
        "NTA:+420123",                                                                                                    "NTA:a%2Bb@c.cz",                                            "X-PER:30",                             "X-VS:0",                                                                               "X-SS:1",                                                          "X-KS:0308",                                         "X-ID:%09",
        "X-URL:HTTP://A.B",                                                                                               "X-OTHER:1",                                                 "CRC32:1",                              "MSG:\u{10d}\x01",                                                                      "MSG:%C2%A0a",                                                     "AM:1.",                                             "",
        "ALT-ACC:CZ5855000000001265098001+RZBCCZPP",                                                                      "ALT-ACC:CZ9106000000000000000123,SK3112000000198742637541",
        // custom keys, twice, empty, wrongly shaped
        "X-FOO:1",                              "X-BAR: %2A %C4%8D ",                                                                   "X-FOO:2",                                                         "X-EMPTY:",                                          "X-",
        "X-A:%20",                                                                                                        "X-LONG-KEY-LONG-KEY-LONG-KEY-LONG:1",
        // the invoice: right, with every kind of field, and wrong in each way
                              "X-INV:SID%2A1.0%2AID:1%2ADD:20240229", "X-INV:SID%2A1.0%2AID:%C4%8D %2ADD:20240229%2ATB0:-1.5%2AFX:1.25%2ATP:2%2ATD:9%2ASA:1", "X-INV:SID%2A1.0%2AID:1",                                          "X-INV:SID%2A1.0%2AID:1%2ADD:20240230",              "X-INV:SID%2A1.0%2AID:%2ADD:20240229%2A",
        "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AMSG: x %2AVII:CZ1%2AX-SW:s%2AINI:12%2ADUZP:20240101%2ACRC32:1234ABCD%2A", "X-INV:SID*1.0*ID:1",                                        "X-INV:PAY%2A1.0",                      "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AID:2",                                          "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2ATB0:99999999999999999.99", "X-INV:SID%2A1.0%2AID:1%2ADD:20240229%2AVII:CZ%2D1",
    };
    var text_buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&text_buf);
    w.writeAll("SPD*1.0*ACC:CZ9106000000000000000123") catch unreachable;
    for (0..src.index(8)) |_| w.print("*{s}", .{pieces[src.index(pieces.len)]}) catch unreachable;
    const text = w.buffered();
    if (src.index(3) == 0) for (0..src.index(3)) |_| {
        const odd = "*:%+-.0A\xff ";
        text[src.index(text.len)] = if (src.index(2) == 0) odd[src.index(odd.len)] else src.value(u8);
    };

    var buf: [1024]u8 = undefined;
    if (spayd.parse(text, &buf)) |p| {
        mark(.read);
        for (p.extra) |e| if (e != null) {
            mark(.extra_read);
            break;
        };
        if (p.invoice != null) mark(.invoice_read);
        var again_buf: [4096]u8 = undefined;
        var again: std.Io.Writer = .fixed(&again_buf);
        try spayd.write(&again, &p);
        for (again.buffered()) |c| if (c < ' ' or c > '~') return error.NotPrintable;
        if (std.mem.find(u8, again.buffered(), "**") != null) return error.EmptyAttribute;
        var buf2: [4096]u8 = undefined;
        const q = try spayd.parse(again.buffered(), &buf2);
        // white space around a value is not kept
        var trimmed = p;
        inline for (.{ "message", "recipient", "payer_id", "url" }) |name|
            @field(trimmed, name) = std.mem.trim(u8, @field(p, name), " \t\r\n");
        if (trimmed.notify) |*n| if (n.* == .email) {
            n.email = std.mem.trim(u8, n.email, " \t\r\n");
            if (n.email.len == 0) trimmed.notify = null;
        };
        try testing.expectEqualDeep(trimmed, q);
    } else |_| mark(.refused);

    try fuzzSid(S, src);

    var number: [18]u8 = undefined;
    const chars = "0000123456789-/";
    for (&number) |*c| c.* = chars[src.index(chars.len)];
    if (src.index(2) == 0) number[13..18].* = "/0800".*;
    if (src.index(4) == 0) @memset(number[0..11], '0');
    const from = src.index(12);
    var iban: [24]u8 = undefined;
    if (spayd.domesticIban(&iban, .cz, number[from..])) |s| {
        mark(.account_read);
        if (!spayd.validIban(s)) return error.NotAnIban;
    } else |_| mark(.account_refused);
}

fn fuzzSid(comptime S: type, src: *S) anyerror!void {
    const pieces = [_][]const u8{
        "ID:2",           "ID:%2A",                       "ID:",                                   "DD:20240229",                  "DD:20240230",
        "AM:-1.5",        "AM:1.234",                     "AM:",                                   "AM:99999999999999.99",         "AM:-99999999999999.99",
        "CC:CZK",         "CC:czk",                       "DT:20240229",                           "DT:2024",                      "VS:12",
        "VS:1x",          "ACC:CZ9106000000000000000123", "ACC:CZ5855000000001265098001+RZBCCZPP", "ACC:CZ9106000000000000000124", "MSG: a ",
        "MSG:\u{10d}",    "MSG:\xff",                     "MSG:a\x01",                             "TP:2",                         "TD:9",
        "SA:1",           "SA:7",                         "TB0:-5.00",                             "T0:0.5",                       "FX:1.250",
        "FXA:100",        "NTB:-0.24",                    "VII:CZ1",                               "VIR:CZ-",                      "INI:12",
        "CRC32:1234ABCD", "CRC32:12",                     "ZZ:1",                                  "X-SW:s",                       "X-URL:HTTP://A.B",
        "DUZP:20240101",  "DPPD:20240102",                "ON:o",                                  "",
    };
    var text_buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&text_buf);
    w.writeAll("SID*1.0*ID:1*DD:20240101") catch unreachable;
    for (0..src.index(8)) |_| w.print("*{s}", .{pieces[src.index(pieces.len)]}) catch unreachable;
    if (src.index(2) == 0) w.writeAll("*") catch unreachable;
    const text = w.buffered();
    if (src.index(3) == 0) for (0..src.index(3)) |_| {
        const odd = "*:%+-.0A\xff \n";
        text[src.index(text.len)] = if (src.index(2) == 0) odd[src.index(odd.len)] else src.value(u8);
    };

    if (spayd.parseSid(text)) |s| {
        mark(.sid_read);
        var again_buf: [4096]u8 = undefined;
        var again: std.Io.Writer = .fixed(&again_buf);
        try spayd.writeSid(&again, &s);
        for (again.buffered()) |c| if (c < ' ' or c == 0x7f) return error.ControlCharacter;
        if (std.mem.find(u8, again.buffered(), "**") != null) return error.EmptyAttribute;
        if (!std.mem.endsWith(u8, again.buffered(), "*")) return error.NoTrailingStar;
        try testing.expectEqualDeep(s, try spayd.parseSid(again.buffered()));
    } else |_| mark(.sid_refused);
}

fn fuzzBothWaysSmith(_: void, smith: *testing.Smith) !void {
    try fuzzBothWays(testing.Smith, smith, testing.allocator);
}

test "fuzz: descriptors both ways" {
    try testing.fuzz({}, fuzzBothWaysSmith, .{});
}

test "fuzz driver: SPAYD_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzBothWays, .{ .prefix = "SPAYD_FUZZ", .name = "spayd-both-ways" } }});
}

test "fuzz harness: 2000 seeds reach every label" {
    counts = @splat(0);
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzBothWays(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 2000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
