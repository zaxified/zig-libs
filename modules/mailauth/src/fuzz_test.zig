// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses (`MAILAUTH_FUZZ=<runs>[,<seed>]`, testkit's driver; harness name
//! `mailauth-spf`).
//!
//! `mailauth-spf`: a made-up zone of SPF records from random pieces that include and redirect to
//! each other, a client that says anything. The number of questions stays under `max_queries`,
//! every name asked for is one a question can be made of, and an explanation is clean text.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const mailauth = @import("root.zig");
const names = @import("names.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum {
    spf_decided,
    spf_syntax,
    spf_terms,
    spf_voids,
    spf_mx_hosts,
    spf_temporary,
    spf_none,
    spf_explained,
};

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn pieces(comptime S: type, src: *S, w: *std.Io.Writer, comptime list: []const []const u8, max: usize) void {
    for (0..src.index(max)) |_| w.writeAll(list[src.index(list.len)]) catch return;
}

/// Answers from a list of records, or at random but always the same for a question.
const Zone = struct {
    seed: u64,
    /// Texts of the names `n0.example` …, by the digit; null where there is none.
    texts: []const []const u8,
    prefix: []const u8,
    questions: usize = 0,
    bad_name: bool = false,

    fn lookup(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const z: *Zone = @ptrCast(@alignCast(context.?));
        z.questions += 1;
        if (!names.canAsk(name)) z.bad_name = true;
        const h = std.hash.Wyhash.hash(z.seed +% @backingInt(kind), name);
        if (h % 32 == 0) return .temporary_failure;
        if (kind == .txt) {
            if (std.mem.startsWith(u8, name, z.prefix) and name.len > z.prefix.len) {
                const i = name[z.prefix.len] -% '0';
                if (i < z.texts.len and z.texts[i].len > 0) {
                    out.txt(&.{ z.texts[i][0 .. z.texts[i].len / 2], z.texts[i][z.texts[i].len / 2 ..] });
                    if (h % 16 == 1) out.txt(&.{z.texts[i]});
                    return .records;
                }
            }
            return if (h % 2 == 0) .no_such_name else .no_data;
        }
        const n = (h >> 8) % 13;
        if (n == 0) return if (h % 2 == 0) .no_such_name else .no_data;
        for (0..n) |i| {
            const byte: u8 = @truncate((h >> 16) +% i);
            const host = [_]u8{ 'n', '0' + byte % 10 } ++ ".example";
            switch (kind) {
                .a => out.ip4(.{ 192, 0, 2, byte % 16 }),
                .aaaa => out.ip6(@as([15]u8, @splat(0x20)) ++ [_]u8{byte % 16}),
                .mx => out.mx(byte, if (byte == 7) "bad\x00name" else host),
                .ptr => out.ptr(host),
                .txt => unreachable, // above
            }
        }
        return .records;
    }
};

const spf_pieces = [_][]const u8{
    " a",             " mx",            " ptr",                                " all",     " -all", " ~all", " ?a",    " include:n1.example", " include:n2.example", " redirect=n3.example",
    " exists:",       ":n4.example",    "/24",                                 "//64",     "/0",    "//129", " ip4:",  "192.0.2.0",           " ip6:",               "2020::",
    " exp=",          "n5.example",     "%{s}",                                "%{l1r-}",  "%{d2}", "%{ir}", "%{p}",   "%{H}",                "%{v}",                "%{c}",
    "%%",             "%_",             "%",                                   ".example", ".",     "x",     " moo=1", " ",                   "\x00",                " a:%{l}.example",
    " mx:n6.example", " -include:%{d}", " exists:%{L}%{S}%{S}%{S}.%{ir}.%{o}",
};

const from_pieces = [_][]const u8{ "a", "@", "n0.example", "n1.example", ".", "%", "\r\n", " ", "\"", "\xff", "-", "+", "postmaster", "=", "/", "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r.s.t.u.v.w.x.y.z" };

pub fn fuzzSpf(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [7][512]u8 = undefined;
    var texts: [7][]const u8 = undefined;
    for (&raw, &texts, 0..) |*buf, *t, i| {
        var w: std.Io.Writer = .fixed(buf);
        if (i == 5) {
            pieces(S, src, &w, &.{ "see ", "%{s}", "%{c}", "%{r}", "%{t}", "%{L}", "%{p}", "%", "\n", "x" }, 8);
        } else if (i == 0 or src.index(4) != 0) {
            w.writeAll("v=spf1") catch {};
            // most records are sound, or no evaluation gets far
            if (src.index(4) == 0) pieces(S, src, &w, &spf_pieces, 12) else pieces(S, src, &w, spf_pieces[0..10] ++ spf_pieces[39..], 9);
            if (src.index(3) == 0) w.writeAll(" -all exp=n5.example") catch {};
        }
        t.* = w.buffered();
    }
    var from_buf: [512]u8 = undefined;
    var from: std.Io.Writer = .fixed(&from_buf);
    pieces(S, src, &from, &from_pieces, 5);
    if (src.index(3) != 0) from.writeAll("@n0.example") catch {};
    var zone: Zone = .{ .seed = src.index(1 << 30), .texts = &texts, .prefix = "n" };
    const last: u8 = @intCast(src.index(16));
    var r = try mailauth.spf.check(gpa, .{ .context = &zone, .lookupFn = Zone.lookup }, .{
        .ip = if (src.index(3) == 0) .{ .v6 = @as([15]u8, @splat(0x20)) ++ [_]u8{last} } else .{ .v4 = .{ 192, 0, 2, last } },
        .helo = "n6.example",
        .mail_from = from.buffered(),
    }, 1_800_000_000, .{});
    defer r.deinit();
    if (zone.bad_name) return error.AskedForBadName;
    if (zone.questions > mailauth.spf.max_queries) return error.TooManyQuestions;
    if (r.dns_terms > mailauth.spf.max_dns_terms or r.void_lookups > 2) return error.LimitPassed;
    if (r.explanation) |text| {
        if (r.status != .fail or text.len == 0 or text.len > 512) return error.BadExplanation;
        for (text) |c| if (c < 0x20 or c > 0x7e) return error.BadExplanation;
        mark(.spf_explained);
    }
    const temporary = r.status == .temperror;
    if (temporary != (r.reason == .dns_failure)) return error.BadStatus;
    switch (r.reason) {
        .matched, .no_match => mark(.spf_decided),
        .syntax_error => mark(.spf_syntax),
        .too_many_dns_terms => mark(.spf_terms),
        .too_many_void_lookups => mark(.spf_voids),
        .too_many_mx_hosts => mark(.spf_mx_hosts),
        .dns_failure => mark(.spf_temporary),
        .malformed_domain, .no_record => mark(.spf_none),
        .multiple_records, .record_too_large, .include_without_record, .redirect_without_record => {},
    }
}

fn fuzzSpfSmith(_: void, smith: *testing.Smith) !void {
    try fuzzSpf(testing.Smith, smith, testing.allocator);
}

test "fuzz: SPF" {
    try testing.fuzz({}, fuzzSpfSmith, .{});
}

test "fuzz driver: MAILAUTH_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ fuzzSpf, .{ .prefix = "MAILAUTH_FUZZ", .name = "mailauth-spf" } },
    });
}

test "fuzz harness: 1500 seeds reach every label" {
    counts = @splat(0);
    for (0..1500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        inline for (.{fuzzSpf}) |f| f(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    var missing = false;
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        missing = true;
    };
    if (missing) return error.HarnessDoesNotReach;
}
