// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for asn1ber.
//!
//! - `asn1ber-generated`: one element built from drawn parts (class,
//!   constructed, a low or high tag number, a short / minimal long /
//!   non-minimal long / indefinite length, content, trailing bytes). Oracle:
//!   each policy's verdict follows from the parts (`.der` refuses a
//!   non-minimal length, the definite policies a high tag or an indefinite
//!   length), and an accepted element is the one generated.
//! - `asn1ber-damaged`: the same encodings with 1-3 octets changed and maybe
//!   cut short, or plain random bytes. Oracles: no panic; an accepted element
//!   lies inside the input with its content inside it; what `.der` accepts,
//!   `.ber_definite` accepts identically, and what that accepts `.ber` does;
//!   a `.der` header re-encodes byte for byte; the definite policies agree
//!   with an independent model decoder written here (u128 arithmetic).
//!
//! Driver: `ASN1BER_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const asn1ber = @import("root.zig");

const der: asn1ber.Rules = .{ .policy = .der };
const def: asn1ber.Rules = .{ .policy = .ber_definite };
const full: asn1ber.Rules = .{ .policy = .ber, .max_depth = 8 };

const Label = enum { der_ok, definite_only_ok, ber_only_ok, high_tag_ok, indefinite_ok, all_refuse, damaged_der_ok };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn fail(comptime fmt: []const u8, args: anytype) error{FuzzOracle} {
    std.debug.print("asn1ber fuzz: " ++ fmt ++ "\n", args);
    return error.FuzzOracle;
}

const LenForm = enum { short, minimal, padded, indefinite };

const Built = struct {
    buf: [600]u8 = undefined,
    n: usize = 0,
    tag: asn1ber.Tag,
    form: LenForm,
    header_len: usize,
    content_len: usize,
    /// raw length (header + content + EOC)
    total: usize,
};

/// One element from drawn parts into `b`.
fn build(src: anytype) Built {
    const high = src.valueRangeAtMost(u8, 0, 3) == 0;
    const number: u32 = if (high) switch (src.valueRangeAtMost(u8, 0, 2)) {
        0 => src.valueRangeAtMost(u32, 31, 127),
        1 => src.valueRangeAtMost(u32, 128, 0xffff),
        else => src.value(u32) | 0x8000_0000,
    } else src.valueRangeAtMost(u32, 0, 30);
    const constructed = src.value(bool);
    const tag: asn1ber.Tag = .{ .class = @fromBackingInt(@as(u2, @intCast(src.valueRangeAtMost(u8, 0, 3)))), .constructed = constructed, .number = number };
    var form: LenForm = @fromBackingInt(@as(u2, @intCast(src.valueRangeAtMost(u8, 0, 3))));
    if (form == .indefinite and !constructed) form = .padded;
    var content_len: usize = switch (form) {
        .short => @as(usize, src.valueRangeAtMost(u16, 0, 0x7f)),
        .minimal => @as(usize, src.valueRangeAtMost(u16, 0x80, 400)),
        .padded => @as(usize, src.valueRangeAtMost(u16, 0, 400)),
        .indefinite => 0,
    };
    var b: Built = .{ .tag = tag, .form = form, .header_len = 0, .content_len = 0, .total = 0 };
    var at = tag.encode(&b.buf) catch unreachable;
    switch (form) {
        .short, .minimal => at += asn1ber.encodeLength(b.buf[at..], content_len) catch unreachable,
        .padded => {
            // A long form with 1-3 more octets than needed (leading zeros),
            // or a long form for a length below 0x80.
            const minimal = asn1ber.lengthSize(content_len) - 1;
            const extra = @as(usize, src.valueRangeAtMost(u16, 1, 3));
            const k = minimal + extra;
            b.buf[at] = 0x80 | @as(u8, @intCast(k));
            var v = content_len;
            var i = k;
            while (i > 0) : (i -= 1) {
                b.buf[at + i] = @truncate(v);
                v >>= 8;
            }
            at += 1 + k;
        },
        .indefinite => b.buf[at] = 0x80,
    }
    if (form == .indefinite) at += 1;
    b.header_len = at;
    if (form == .indefinite) {
        // Primitive children with short lengths, then the EOC.
        for (0..src.valueRangeAtMost(u8, 0, 4)) |_| {
            const cl = src.valueRangeAtMost(u8, 0, 20);
            b.buf[at] = 0x04;
            b.buf[at + 1] = cl;
            src.bytes(b.buf[at + 2 ..][0..cl]);
            at += 2 + cl;
        }
        content_len = at - b.header_len;
        b.buf[at..][0..2].* = .{ 0, 0 };
        at += 2;
    } else {
        src.bytes(b.buf[at..][0..content_len]);
        at += content_len;
    }
    b.content_len = content_len;
    b.total = at;
    const trailing = @as(usize, src.valueRangeAtMost(u16, 0, 8));
    src.bytes(b.buf[at..][0..trailing]);
    b.n = at + trailing;
    return b;
}

fn checkAccepted(b: *const Built, e: asn1ber.Tlv) !void {
    if (!std.meta.eql(e.tag, b.tag)) return fail("tag {any} != {any}", .{ e.tag, b.tag });
    if (e.headerLen() != b.header_len) return fail("header {d} != {d}", .{ e.headerLen(), b.header_len });
    if (e.content.len != b.content_len) return fail("content {d} != {d}", .{ e.content.len, b.content_len });
    if (e.raw.len != b.total) return fail("raw {d} != {d}", .{ e.raw.len, b.total });
    if (e.indefinite != (b.form == .indefinite)) return fail("indefinite flag", .{});
}

pub fn fuzzGenerated(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const b = build(src);
    const in = b.buf[0..b.n];
    const high = b.tag.number >= 31;
    const indefinite = b.form == .indefinite;

    const rd = asn1ber.readTlv(der, in);
    const rdef = asn1ber.readTlv(def, in);
    const rfull = asn1ber.readTlv(full, in);

    if (high) {
        if (!isErr(rd, error.HighTagNumber) or !isErr(rdef, error.HighTagNumber)) return fail("high tag not refused", .{});
    } else if (indefinite) {
        if (!isErr(rd, error.IndefiniteLength) or !isErr(rdef, error.IndefiniteLength)) return fail("indefinite not refused", .{});
    } else {
        try checkAccepted(&b, try rdef);
        if (b.form == .padded) {
            if (!isErr(rd, error.NonMinimalLength)) return fail("padded length accepted by .der", .{});
            mark(.definite_only_ok);
        } else {
            try checkAccepted(&b, try rd);
            mark(.der_ok);
        }
    }
    try checkAccepted(&b, try rfull);
    if (high or indefinite) mark(.ber_only_ok);
    if (high) mark(.high_tag_ok);
    if (indefinite) mark(.indefinite_ok);
}

/// Independent definite-length model: `.{ header, content }` or null.
fn model(in: []const u8, strict: bool) ?struct { usize, usize } {
    if (in.len < 1 or in[0] & 0x1f == 0x1f or in.len < 2) return null;
    const f = in[1];
    if (f < 0x80) return if (f <= in.len - 2) .{ 2, f } else null;
    if (f == 0x80) return null;
    const k: usize = f - 0x80;
    if (k > @sizeOf(usize) or 2 + k > in.len) return null;
    var v: u128 = 0;
    for (in[2..][0..k]) |o| v = v * 256 + o;
    if (strict and (in[2] == 0 or v < 0x80)) return null;
    if (v > in.len - 2 - k) return null;
    return .{ 2 + k, @intCast(v) };
}

fn isErr(r: asn1ber.Error!asn1ber.Tlv, want: asn1ber.Error) bool {
    return if (r) |_| false else |e| e == want;
}

fn checkModel(r: asn1ber.Error!asn1ber.Tlv, in: []const u8, strict: bool) !void {
    const m = model(in, strict);
    if (r) |e| {
        const mm = m orelse return fail("model refuses what the reader accepts (strict={})", .{strict});
        if (mm[0] != e.headerLen() or mm[1] != e.content.len) return fail("model disagrees (strict={})", .{strict});
    } else |_| if (m != null) return fail("reader refuses what the model accepts (strict={})", .{strict});
}

fn inside(in: []const u8, e: asn1ber.Tlv) !void {
    if (e.raw.ptr != in.ptr or e.raw.len > in.len) return fail("raw outside the input", .{});
    const c0 = @intFromPtr(e.content.ptr) - @intFromPtr(in.ptr);
    if (c0 + e.content.len + (if (e.indefinite) @as(usize, 2) else 0) != e.raw.len) return fail("content not at the end of raw", .{});
}

fn sameTlv(a: asn1ber.Tlv, b: asn1ber.Tlv) bool {
    return std.meta.eql(a.tag, b.tag) and a.raw.len == b.raw.len and a.content.len == b.content.len and a.indefinite == b.indefinite;
}

pub fn fuzzDamaged(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var b = build(src);
    var n = b.n;
    if (src.valueRangeAtMost(u8, 0, 4) == 0) {
        n = src.slice(b.buf[0..64]);
    } else {
        for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
            if (n == 0) break;
            const at = if (src.value(bool)) src.index(@min(n, 6)) else src.index(n);
            b.buf[at] = switch (src.valueRangeAtMost(u8, 0, 3)) {
                0 => b.buf[at] +% 1,
                1 => b.buf[at] -% 1,
                else => src.value(u8),
            };
        }
        if (src.valueRangeAtMost(u8, 0, 4) == 0) n = src.index(n + 1);
    }
    const in = b.buf[0..n];

    const rd = asn1ber.readTlv(der, in);
    const rdef = asn1ber.readTlv(def, in);
    const rfull = asn1ber.readTlv(full, in);
    if (rd) |e| try inside(in, e) else |_| {}
    if (rdef) |e| try inside(in, e) else |_| {}
    if (rfull) |e| try inside(in, e) else |_| {}

    // The definite policies against the model.
    try checkModel(rd, in, true);
    try checkModel(rdef, in, false);

    // Policies nest.
    if (rd) |e| {
        const e2 = rdef catch return fail(".ber_definite refuses what .der accepts", .{});
        if (!sameTlv(e, e2)) return fail(".der and .ber_definite disagree", .{});
        const h: asn1ber.HeaderBytes = .init(e.identifier(), e.content.len);
        if (!std.mem.eql(u8, h.slice(), e.raw[0..e.headerLen()])) return fail(".der header does not re-encode", .{});
        mark(.damaged_der_ok);
    } else |_| {}
    if (rdef) |e| {
        const e3 = rfull catch return fail(".ber refuses what .ber_definite accepts", .{});
        if (!sameTlv(e, e3)) return fail(".ber_definite and .ber disagree", .{});
    } else |_| {}
    if (if (rfull) |_| false else |_| true) mark(.all_refuse);
}

test "fuzz driver: ASN1BER_FUZZ (generated)" {
    try fuzz_driver.run(fuzzGenerated, .{ .prefix = "ASN1BER_FUZZ", .name = "asn1ber-generated" });
}

test "fuzz driver: ASN1BER_FUZZ (damaged)" {
    try fuzz_driver.run(fuzzDamaged, .{ .prefix = "ASN1BER_FUZZ", .name = "asn1ber-damaged" });
}

test "fuzz harness: 2000 seeds of both reach every outcome" {
    counts = @splat(0);
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzGenerated(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("asn1ber-generated seed {d}: {t}\n", .{ seed, err });
            return err;
        };
        fuzzDamaged(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("asn1ber-damaged seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

fn smith(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, sm, testing.allocator);
        }
    }.f;
}

test "fuzz: generated and damaged headers never panic" {
    try testing.fuzz({}, smith(fuzzGenerated), .{});
    try testing.fuzz({}, smith(fuzzDamaged), .{});
}
