// SPDX-License-Identifier: MIT

//! The inputs of the encoding and escaping differential, shared by
//! `pgoracle.zig` (which feeds them to libpq) and `interop.zig` (which feeds
//! them to this module), so both sides walk the same inputs in the same order.
//!
//! The result of every escape call is folded into an FNV-1a digest per bucket
//! (encoding, function, part, lead byte); a differing bucket is then dumped
//! input by input. The inputs are built from the encodings' byte structure
//! (every one- and two-byte string, three- and four-byte strings over a set of
//! boundary bytes, and seeded random strings), not from any PostgreSQL table.

const std = @import("std");

/// The escape functions the differential calls, with the connection setting
/// that matters for each.
pub const Func = enum {
    /// PQescapeStringConn with standard_conforming_strings on.
    string_std,
    /// PQescapeStringConn with standard_conforming_strings off.
    string_nonstd,
    literal,
    identifier,
    /// PQescapeByteaConn, standard_conforming_strings on / off (encoding-free).
    bytea_std,
    bytea_nonstd,
    /// PQunescapeBytea (encoding-free, stops at a NUL).
    unescape_bytea,

    pub const text = [_]Func{ .string_std, .string_nonstd, .literal, .identifier };
    pub const bytea = [_]Func{ .bytea_std, .bytea_nonstd, .unescape_bytea };
};

pub const Part = enum { one, two, three, four, random, bytea_text };

/// Bytes that sit on the boundaries of the encodings' byte classes (ASCII
/// specials, digits, the C1 range, lead and trail ranges of the EUC, Shift
/// JIS, Big5/GBK/UHC, GB18030 and UTF-8 families), used for the third and
/// fourth byte of the longer inputs.
pub const boundary = [_]u8{
    0x00, 0x01, 0x20, 0x22, 0x27, 0x30, 0x39, 0x3a, 0x3f, 0x40,
    0x41, 0x5c, 0x7e, 0x7f, 0x80, 0x81, 0x8d, 0x8e, 0x8f, 0x90,
    0x9f, 0xa0, 0xa1, 0xa2, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0,
    0xef, 0xf0, 0xf4, 0xf5, 0xf7, 0xf8, 0xfc, 0xfd, 0xfe, 0xff,
};

/// A smaller boundary set for the second to fourth byte of four-byte inputs.
pub const boundary4 = [_]u8{
    0x00, 0x27, 0x30, 0x39, 0x40, 0x5c, 0x7f, 0x80, 0x81, 0x8f,
    0x9f, 0xa0, 0xa1, 0xbf, 0xc0, 0xdf, 0xe0, 0xfe, 0xff, 0x3a,
    0xa7, 0xa8, 0xb0, 0xb1,
};

pub const random_buckets = 64;
pub const random_per_bucket = 500;

/// Calls `f(ctx, input)` for every input of one bucket. Buckets: `one` has
/// a single bucket (lead 0); `two` one per lead byte; `three` and `four` one
/// per lead byte 0x80..0xff; `random` buckets 0..random_buckets-1.
pub fn forEach(part: Part, lead: u8, ctx: anytype, comptime f: anytype) !void {
    var buf: [32]u8 = undefined;
    switch (part) {
        .one => for (0..256) |b| {
            buf[0] = @intCast(b);
            try f(ctx, buf[0..1]);
        },
        .two => for (0..256) |b| {
            buf[0] = lead;
            buf[1] = @intCast(b);
            try f(ctx, buf[0..2]);
        },
        .three => for (boundary) |b1| for (boundary) |b2| {
            buf[0..3].* = .{ lead, b1, b2 };
            try f(ctx, buf[0..3]);
        },
        .four => for (boundary4) |b1| for (boundary4) |b2| for (boundary4) |b3| {
            buf[0..4].* = .{ lead, b1, b2, b3 };
            try f(ctx, buf[0..4]);
        },
        .random => {
            var prng: std.Random.DefaultPrng = .init(0x9e3779b97f4a7c15 ^ @as(u64, lead));
            const r = prng.random();
            for (0..random_per_bucket) |_| {
                const len = 1 + r.uintLessThan(usize, 16);
                for (buf[0..len]) |*c| c.* = randomByte(r);
                try f(ctx, buf[0..len]);
            }
        },
        .bytea_text => {
            var prng: std.Random.DefaultPrng = .init(0x51ed270b27a3c1f5 ^ @as(u64, lead));
            const r = prng.random();
            const alphabet = "\\\\xx01234567789aAfFgG \x80";
            for (0..random_per_bucket) |_| {
                var len: usize = 0;
                if (r.boolean()) {
                    buf[0..2].* = "\\x".*;
                    len = 2;
                }
                const more = r.uintLessThan(usize, 14);
                for (buf[len .. len + more]) |*c| c.* = alphabet[r.uintLessThan(usize, alphabet.len)];
                try f(ctx, buf[0 .. len + more]);
            }
        },
    }
}

/// Biased towards the bytes the escapes care about: quotes, backslashes,
/// high bytes, and now and then a NUL (libpq stops there).
fn randomByte(r: std.Random) u8 {
    return switch (r.uintLessThan(u8, 16)) {
        0 => '\'',
        1 => '"',
        2 => '\\',
        3 => 0,
        4, 5, 6 => 'a' + r.uintLessThan(u8, 26),
        7 => boundary[r.uintLessThan(usize, boundary.len)],
        else => 0x80 | r.int(u8),
    };
}

/// The parts run for one function: the three- and four-byte inputs only for
/// a multibyte encoding, and for the four-byte ones only the functions that
/// verify character by character (string_std) and the whole string (literal).
pub fn parts(func: Func, multibyte: bool) []const Part {
    switch (func) {
        .bytea_std, .bytea_nonstd => return &.{ .one, .two, .random },
        .unescape_bytea => return &.{ .one, .two, .random, .bytea_text },
        else => {},
    }
    if (!multibyte) return &.{ .one, .two, .random };
    return switch (func) {
        .string_std, .literal => &.{ .one, .two, .three, .four, .random },
        else => &.{ .one, .two, .three, .random },
    };
}

pub fn leads(part: Part) struct { u16, u16 } {
    return switch (part) {
        .one => .{ 0, 1 },
        .two => .{ 0, 256 },
        .three, .four => .{ 0x80, 256 },
        .random, .bytea_text => .{ 0, random_buckets },
    };
}

/// What one escape call produced: the output bytes (none when the call
/// failed and returned NULL), whether it reported an error, and the
/// connection's error message after the call.
pub const Outcome = struct {
    out: ?[]const u8,
    failed: bool,
    message: []const u8,
};

pub const Digest = struct {
    h: u64 = 0xcbf29ce484222325,
    n: usize = 0,

    fn bytes(d: *Digest, s: []const u8) void {
        for (s) |c| {
            d.h ^= c;
            d.h *%= 0x100000001b3;
        }
    }

    pub fn add(d: *Digest, o: Outcome) void {
        d.n += 1;
        if (o.out) |s| {
            d.bytes(&.{1});
            d.bytes(s);
        } else d.bytes(&.{0});
        d.bytes(&.{ 0xff, @intFromBool(o.failed) });
        d.bytes(o.message);
        d.bytes(&.{0xfe});
    }
};

/// One line per bucket: `<encoding> <func> <part> <lead> <count> <digest>`.
/// `escaper.escape(func, input)` returns the Outcome; `escaper` may reuse its
/// buffers between calls.
pub fn digestAll(w: *std.Io.Writer, enc_name: []const u8, funcs: []const Func, multibyte: bool, escaper: anytype) !void {
    for (funcs) |func| {
        for (parts(func, multibyte)) |part| {
            const lo, const hi = leads(part);
            var lead = lo;
            while (lead < hi) : (lead += 1) {
                var d: Digest = .{};
                const Ctx = struct {
                    d: *Digest,
                    e: @TypeOf(escaper),
                    func: Func,
                    fn each(c: @This(), input: []const u8) !void {
                        c.d.add(try c.e.escape(c.func, input));
                    }
                };
                try forEach(part, @intCast(lead), Ctx{ .d = &d, .e = escaper, .func = func }, Ctx.each);
                try w.print("{s} {s} {s} {d} {d} {x:0>16}\n", .{ enc_name, @tagName(func), @tagName(part), lead, d.n, d.h });
            }
        }
    }
}

/// Every input of one bucket with its outcome, one line each:
/// `<input hex> <out hex or -> <failed> <message hex>`.
pub fn dumpBucket(w: *std.Io.Writer, func: Func, part: Part, lead: u8, escaper: anytype) !void {
    const Ctx = struct {
        w: *std.Io.Writer,
        e: @TypeOf(escaper),
        func: Func,
        fn each(c: @This(), input: []const u8) !void {
            const o = try c.e.escape(c.func, input);
            try c.w.print("{x} ", .{input});
            if (o.out) |s| try c.w.print("{x}", .{s}) else try c.w.writeAll("-");
            try c.w.print(" {d} {x}\n", .{ @intFromBool(o.failed), o.message });
        }
    };
    try forEach(part, lead, Ctx{ .w = w, .e = escaper, .func = func }, Ctx.each);
}

/// Names for pg_char_to_encoding: the documented names and aliases in
/// several spellings, plus families of plausible names (Windows code pages,
/// ISO 8859 parts, common labels) so an alias the documentation does not
/// list still shows up as a difference.
pub fn nameCandidates(a: std.mem.Allocator) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    const documented = [_][]const u8{
        "BIG5",       "EUC_CN",     "EUC_JP",         "EUC_JIS_2004", "EUC_KR",     "EUC_TW",
        "GB18030",    "GBK",        "ISO_8859_5",     "ISO_8859_6",   "ISO_8859_7", "ISO_8859_8",
        "JOHAB",      "KOI8R",      "KOI8U",          "LATIN1",       "LATIN2",     "LATIN3",
        "LATIN4",     "LATIN5",     "LATIN6",         "LATIN7",       "LATIN8",     "LATIN9",
        "LATIN10",    "SJIS",       "SHIFT_JIS_2004", "SQL_ASCII",    "UHC",        "UTF8",
        "WIN866",     "WIN874",     "WIN1250",        "WIN1251",      "WIN1252",    "WIN1253",
        "WIN1254",    "WIN1255",    "WIN1256",        "WIN1257",      "WIN1258",    "MULE_INTERNAL",
        "WIN950",     "Windows950", "WIN936",         "Windows936",   "KOI8",       "ISO88591",
        "ISO88592",   "ISO88593",   "ISO88594",       "ISO88599",     "ISO885910",  "ISO885913",
        "ISO885914",  "ISO885915",  "ISO885916",      "Mskanji",      "ShiftJIS",   "WIN932",
        "Windows932", "WIN949",     "Windows949",     "Unicode",      "ALT",        "WIN",
        "ABC",        "TCVN",       "TCVN5712",       "VSCII",
    };
    for (documented) |n| {
        try list.append(a, n);
        try list.append(a, try std.ascii.allocLowerString(a, n));
        // Separators dropped, and moved around.
        var no_sep: std.ArrayList(u8) = .empty;
        for (n) |c| if (std.ascii.isAlphanumeric(c)) try no_sep.append(a, c);
        try list.append(a, try no_sep.toOwnedSlice(a));
        try list.append(a, try std.mem.concat(a, u8, &.{ "-", n, "-" }));
        try list.append(a, try std.mem.concat(a, u8, &.{ n, " " }));
        try list.append(a, try std.mem.concat(a, u8, &.{ n, "x" }));
    }
    const extra = [_][]const u8{
        "",             " ",           "-",           "utf-8",        "UTF_8",     "utf16",      "ascii",
        "us-ascii",     "default",     "auto",        "euc",          "eucjp",     "eucjis2004", "shiftjis2004",
        "sjis2004",     "big5hkscs",   "gb2312",      "cp932",        "cp936",     "cp949",      "cp950",
        "cp1251",       "cp866",       "koi8r",       "koi8u",        "koi8-r",    "iso-8859-1", "iso_8859-1",
        "iso8859-1",    "iso88595",    "iso88596",    "iso88597",     "iso88598",  "iso885911",  "iso885912",
        "latin11",      "latin0",      "mule",        "muleinternal", "johab",     "uhc",        "tis620",
        "windows-1252", "windows1252", "x-mac-roman", "sqlascii",     "sql-ascii", "UTF8\x00x",
    };
    for (extra) |n| try list.append(a, n);
    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        try list.append(a, try std.fmt.allocPrint(a, "win{d}", .{i}));
        try list.append(a, try std.fmt.allocPrint(a, "windows{d}", .{i}));
    }
    i = 0;
    while (i < 20) : (i += 1) {
        try list.append(a, try std.fmt.allocPrint(a, "iso8859{d}", .{i}));
        try list.append(a, try std.fmt.allocPrint(a, "iso_8859_{d}", .{i}));
        try list.append(a, try std.fmt.allocPrint(a, "latin{d}", .{i}));
    }
    return list.toOwnedSlice(a);
}

/// The bytes after the lead for the PQmblen probes: the second byte comes
/// from the loop, then these. `short` ends right after the second byte.
pub const mblen_tail = [_]u8{ 0xa1, 0xa1, 0xa1 };

pub const max_encoding_id = 64;

/// libpq's number for UTF8 (its display widths are Unicode data: not compared).
pub const utf8_id = 6;

/// A stand-in server for the escape differential. PostgreSQL 19 refuses
/// `standard_conforming_strings = off` and reports only the encodings it
/// knows, so libpq's other branches cannot be reached through it. This one
/// answers a startup with AuthenticationOk and reports whatever a `SET`
/// asks for: `set client_encoding to '<name>'` reports `<name>` as it is
/// (a name the client does not know included), `SET
/// standard_conforming_strings = on|off` reports that. Every other query
/// just completes. Both sides of the differential connect to their own
/// copy (the oracle inside its container).
pub const FakeServer = struct {
    io: std.Io,
    listener: std.Io.net.Server,
    stop: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    pub fn start(f: *FakeServer, io: std.Io) !void {
        const ip = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        f.* = .{ .io = io, .listener = try ip.listen(io, .{ .reuse_address = true }) };
        f.thread = try std.Thread.spawn(.{}, run, .{f});
    }

    pub fn port(f: *const FakeServer) u16 {
        return f.listener.socket.address.getPort();
    }

    pub fn conninfo(f: *const FakeServer, buf: []u8) ![]const u8 {
        return std.fmt.bufPrint(buf, "host=127.0.0.1 port={d} user=enc dbname=enc sslmode=disable gssencmode=disable", .{f.port()});
    }

    pub fn finish(f: *FakeServer) void {
        f.stop.store(true, .release);
        if (std.Io.net.IpAddress.parse("127.0.0.1", f.port())) |ip| {
            if (ip.connect(f.io, .{ .mode = .stream })) |s| s.close(f.io) else |_| {}
        } else |_| {}
        f.thread.?.join();
        f.listener.deinit(f.io);
    }

    fn run(f: *FakeServer) void {
        while (true) {
            const s = f.listener.accept(f.io) catch return;
            defer s.close(f.io);
            if (f.stop.load(.acquire)) return;
            f.serve(s) catch {};
        }
    }

    fn message(w: *std.Io.Writer, tag: u8, fields: []const []const u8) !void {
        var len: usize = 4;
        for (fields) |p| len += p.len;
        try w.writeByte(tag);
        try w.writeInt(u32, @intCast(len), .big);
        for (fields) |p| try w.writeAll(p);
    }

    fn status(w: *std.Io.Writer, name: []const u8, value: []const u8) !void {
        try message(w, 'S', &.{ name, "\x00", value, "\x00" });
    }

    fn serve(f: *FakeServer, s: std.Io.net.Stream) !void {
        var rbuf: [1 << 16]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = s.reader(f.io, &rbuf);
        var w = s.writer(f.io, &wbuf);
        const in = &r.interface;
        const out = &w.interface;
        while (true) {
            const len = try in.takeInt(u32, .big);
            if (len < 8 or len > 10000) return error.BadStartup;
            const body = try in.take(len - 4);
            const code = std.mem.readInt(u32, body[0..4], .big);
            if (code == 80877103 or code == 80877104) {
                // SSLRequest / GSSENCRequest: not here.
                try out.writeByte('N');
                try out.flush();
                continue;
            }
            if (code != 0x00030000) return error.BadStartup;
            break;
        }
        try message(out, 'R', &.{"\x00\x00\x00\x00"});
        try status(out, "server_version", "19.0");
        try status(out, "server_encoding", "SQL_ASCII");
        try status(out, "client_encoding", "SQL_ASCII");
        try status(out, "standard_conforming_strings", "on");
        try message(out, 'K', &.{"\x00\x00\x00\x01\x00\x00\x00\x02"});
        try message(out, 'Z', &.{"I"});
        try out.flush();
        while (true) {
            const tag = try in.takeByte();
            const len = try in.takeInt(u32, .big);
            if (len < 4 or len > (1 << 16)) return error.BadMessage;
            const body = try in.take(len - 4);
            switch (tag) {
                'X' => return,
                'Q' => {
                    const sql = std.mem.sliceTo(body, 0);
                    const enc_prefix = "set client_encoding to '";
                    if (std.ascii.startsWithIgnoreCase(sql, enc_prefix)) {
                        const rest = sql[enc_prefix.len..];
                        const end = std.mem.indexOfScalar(u8, rest, '\'') orelse rest.len;
                        try status(out, "client_encoding", rest[0..end]);
                    } else if (std.mem.endsWith(u8, sql, "standard_conforming_strings = off")) {
                        try status(out, "standard_conforming_strings", "off");
                    } else if (std.mem.endsWith(u8, sql, "standard_conforming_strings = on")) {
                        try status(out, "standard_conforming_strings", "on");
                    }
                    try message(out, 'C', &.{"SET\x00"});
                    try message(out, 'Z', &.{"I"});
                    try out.flush();
                },
                else => return error.UnexpectedMessage,
            }
        }
    }
};

/// The client_encoding names the escape differential sets, in order: every
/// encoding libpq numbers (by `encodingToChar`), then a name neither side
/// knows, which libpq keeps as its number -1.
pub const unknown_encoding = "NO_SUCH_ENCODING";

/// Third and fourth bytes of the recorded validity maps.
pub const map3 = boundary;
pub const map4 = [_]u8{ 0x27, 0x30, 0x39, 0x3a, 0x7f, 0x80, 0x8f, 0x90, 0xa0, 0xa1, 0xa7, 0xa8, 0xbf, 0xc0, 0xfe, 0xff };
/// GB18030's four-byte leads in the map (its 126 are alike).
pub const gb18030_leads4 = [_]u8{ 0x81, 0x82, 0x90, 0xa0, 0xe3, 0xfe };

/// The recorded facts a hermetic test checks the encoding rules against,
/// for one multibyte encoding: `m <enc> <b1> <lengths>` (PQmblen of every
/// lead with that second byte, one hex digit each), and for every lead
/// whose characters are 2, 3 or 4 bytes long `v<n> <enc> <lead> <bitmap>`:
/// which sequences PQescapeStringConn passes through unchanged and without
/// an error (bit k of the map = the k-th input: every second byte for
/// two-byte leads, `map3` × `map3` for three, `map4`³ for four; `-` when
/// none is valid). `escaper.escape(.string_std, input)` and
/// `escaper.mblen(s)` answer.
pub fn validityAll(w: *std.Io.Writer, enc_name: []const u8, escaper: anytype) !void {
    for ([_]u8{ 0xa1, '5' }) |b1| {
        try w.print("m {s} {x:0>2} ", .{ enc_name, b1 });
        for (0..256) |b0| try w.print("{x}", .{escaper.mblen(&.{ @intCast(b0), b1, 0xa1, 0xa1, 0 })});
        try w.writeByte('\n');
    }
    var input: [4]u8 = undefined;
    for (0x80..0x100) |lead| {
        input[0] = @intCast(lead);
        const len = escaper.mblen(&.{ input[0], 0xa1, 0xa1, 0xa1, 0 });
        const four_gb = std.mem.eql(u8, enc_name, "GB18030");
        if (len < 2 and !(four_gb and std.mem.indexOfScalar(u8, &gb18030_leads4, input[0]) != null)) continue;
        var bits: std.ArrayList(u8) = .empty;
        defer bits.deinit(std.heap.page_allocator);
        const V = struct {
            fn valid(e: @TypeOf(escaper), in: []const u8) !bool {
                const o = try e.escape(.string_std, in);
                return !o.failed and o.out != null and std.mem.eql(u8, o.out.?, in);
            }
        };
        var kind: u8 = 0;
        if (len == 2) {
            kind = '2';
            for (0..256) |b1| {
                input[1] = @intCast(b1);
                try bits.append(std.heap.page_allocator, @intFromBool(try V.valid(escaper, input[0..2])));
            }
        } else if (len == 3) {
            kind = '3';
            for (map3) |b1| for (map3) |b2| {
                input[1] = b1;
                input[2] = b2;
                try bits.append(std.heap.page_allocator, @intFromBool(try V.valid(escaper, input[0..3])));
            };
        }
        if (len == 4 or four_gb) {
            if (four_gb and std.mem.indexOfScalar(u8, &gb18030_leads4, input[0]) == null) {} else {
                if (kind != 0) try writeMap(w, kind, enc_name, input[0], bits.items);
                bits.clearRetainingCapacity();
                kind = '4';
                for (map4) |b1| for (map4) |b2| for (map4) |b3| {
                    input[1..4].* = .{ b1, b2, b3 };
                    try bits.append(std.heap.page_allocator, @intFromBool(try V.valid(escaper, input[0..4])));
                };
            }
        }
        if (kind != 0) try writeMap(w, kind, enc_name, input[0], bits.items);
    }
}

fn writeMap(w: *std.Io.Writer, kind: u8, enc_name: []const u8, lead: u8, bits: []const u8) !void {
    try w.print("v{c} {s} {x:0>2} ", .{ kind, enc_name, lead });
    if (std.mem.indexOfScalar(u8, bits, 1) == null) return w.writeAll("-\n");
    var i: usize = 0;
    while (i < bits.len) : (i += 4) {
        var nib: u8 = 0;
        for (0..4) |k| if (i + k < bits.len and bits[i + k] == 1) {
            nib |= @as(u8, 1) << @intCast(k);
        };
        try w.print("{x}", .{nib});
    }
    try w.writeByte('\n');
}
