// SPDX-License-Identifier: MIT

//! Connection strings, as libpq's `PQconninfoParse` reads them: the
//! `keyword=value` form and the `postgresql://` / `postgres://` URI form. The
//! result holds exactly the options the string sets (no defaults, no
//! environment, no service file: those are separate steps, as in libpq).
//!
//! Keywords are checked against the pinned libpq's own option list
//! (`libpq_reference.conndefaults`), so the accepted set moves with the pin.
//! Behaviour follows libpq and is checked differentially against the pinned
//! libpq by `tools/interop.zig` (and replayed from `testdata/conninfo_libpq.txt`):
//!
//! - `keyword=value`: blanks around `=`; a value ends at a blank, or is quoted
//!   in `'…'`; `\` escapes the next byte in both. A later keyword wins.
//! - URI: `postgresql://[user[:password]@][host][:port][,host[:port]…][/dbname][?k=v&…]`.
//!   Several hosts become `host = "a,b"` and `port = "p1,p2"` (empty items kept);
//!   an IPv6 host goes in brackets. Each part is percent-decoded: `%00` is
//!   refused, leading and trailing spaces are dropped, an inner space is an
//!   error. Query parameters must be known options; `ssl=true` means
//!   `sslmode=require` (JDBC compatibility).
//! - The obsolete keyword `requiressl` becomes `sslmode`: `require` if its
//!   value starts with `1`, else `prefer`.
//! - Blanks are those of C's `isspace` in the "C" locale (space, \t \n \v \f \r).
//!
//! One difference by necessity: libpq takes a C string and never sees a NUL; a
//! slice holding one is refused here (`EmbeddedNul`).

const std = @import("std");
const conndefaults = @import("gen/conndefaults.zig");

pub const option_count = conndefaults.options.len;

pub const Error = std.mem.Allocator.Error || error{
    /// A NUL byte in the input (libpq's C API cannot carry one).
    EmbeddedNul,
    /// `keyword=value` form: a keyword not followed by `=`.
    MissingEquals,
    /// `keyword=value` form: a `'` value without its closing quote.
    UnterminatedQuote,
    /// A keyword (or URI query parameter) that is not a connection option.
    InvalidOption,
    /// URI: a `[` without `]`, an empty `[]`, or a stray byte after `]`.
    InvalidIpv6Host,
    /// URI: `%` not followed by two hex digits.
    InvalidPercentEncoding,
    /// URI: `%00`.
    ForbiddenNul,
    /// URI: a space inside a part (encode it as %20).
    UnexpectedSpace,
    /// URI query: `k=v=w`, or a parameter without `=`.
    InvalidQueryParameter,
};

pub const Parsed = struct {
    arena: std.heap.ArenaAllocator,
    /// One slot per connection option, in libpq's order
    /// (`libpq_reference.conndefaults.options`); null when the string does
    /// not set it.
    values: [option_count]?[]const u8,

    pub fn deinit(p: *Parsed) void {
        p.arena.deinit();
        p.* = undefined;
    }

    pub fn get(p: *const Parsed, keyword: []const u8) ?[]const u8 {
        return p.values[optionIndex(keyword) orelse return null];
    }
};

/// The index of a connection option in libpq's table, if it is one.
pub fn optionIndex(keyword: []const u8) ?usize {
    for (conndefaults.options, 0..) |o, i| if (std.mem.eql(u8, o.keyword, keyword)) return i;
    return null;
}

/// Whether `s` is a connection string at all, as libpq decides it
/// (`recognized_connection_string`): a URI prefix, or an `=` anywhere. A
/// `dbname` that is not one is a plain database name.
pub fn isConnectionString(s: []const u8) bool {
    return uriPrefixLen(s) != 0 or std.mem.indexOfScalar(u8, s, '=') != null;
}

pub fn parse(gpa: std.mem.Allocator, s: []const u8) Error!Parsed {
    if (std.mem.indexOfScalar(u8, s, 0) != null) return error.EmbeddedNul;
    var p: Parsed = .{ .arena = .init(gpa), .values = @splat(null) };
    errdefer p.arena.deinit();
    const prefix = uriPrefixLen(s);
    if (prefix != 0) try parseUri(&p, s[prefix..]) else try parseKeywordValue(&p, s);
    return p;
}

fn uriPrefixLen(s: []const u8) usize {
    if (std.mem.startsWith(u8, s, "postgresql://")) return "postgresql://".len;
    if (std.mem.startsWith(u8, s, "postgres://")) return "postgres://".len;
    return 0;
}

fn isBlank(c: u8) bool {
    return switch (c) {
        ' ', '\t', '\n', 0x0b, 0x0c, '\r' => true,
        else => false,
    };
}

/// Stores `value` (already decoded) for `keyword`, translating `requiressl`.
fn store(p: *Parsed, keyword: []const u8, value: []const u8) Error!void {
    var kw = keyword;
    var v = value;
    if (std.mem.eql(u8, kw, "requiressl")) {
        kw = "sslmode";
        v = if (value.len > 0 and value[0] == '1') "require" else "prefer";
    }
    const i = optionIndex(kw) orelse return error.InvalidOption;
    p.values[i] = try p.arena.allocator().dupe(u8, v);
}

// ── keyword=value ───────────────────────────────────────────────────────────

fn parseKeywordValue(p: *Parsed, s: []const u8) Error!void {
    const a = p.arena.allocator();
    var i: usize = 0;
    while (i < s.len) {
        if (isBlank(s[i])) {
            i += 1;
            continue;
        }
        // The keyword runs to '=' or a blank; blanks may follow before '='.
        const kw_start = i;
        while (i < s.len and s[i] != '=' and !isBlank(s[i])) i += 1;
        const keyword = s[kw_start..i];
        while (i < s.len and isBlank(s[i])) i += 1;
        if (i >= s.len or s[i] != '=') return error.MissingEquals;
        i += 1;
        while (i < s.len and isBlank(s[i])) i += 1;

        var value: std.ArrayList(u8) = .empty;
        if (i < s.len and s[i] == '\'') {
            i += 1;
            while (true) {
                if (i >= s.len) return error.UnterminatedQuote;
                const c = s[i];
                if (c == '\\') {
                    i += 1;
                    if (i < s.len) {
                        try value.append(a, s[i]);
                        i += 1;
                    }
                    continue;
                }
                i += 1;
                if (c == '\'') break;
                try value.append(a, c);
            }
        } else {
            while (i < s.len) {
                const c = s[i];
                if (isBlank(c)) {
                    i += 1;
                    break;
                }
                if (c == '\\') {
                    i += 1;
                    if (i < s.len) {
                        try value.append(a, s[i]);
                        i += 1;
                    }
                } else {
                    try value.append(a, c);
                    i += 1;
                }
            }
        }
        try store(p, keyword, value.items);
    }
}

// ── URI ─────────────────────────────────────────────────────────────────────

/// Percent-decoding of one URI part, as libpq does it: leading and trailing
/// spaces dropped, `%XX` decoded, `%00` refused, an inner space an error.
fn uriDecode(a: std.mem.Allocator, s: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len and s[i] == ' ') i += 1;
    while (i < s.len and s[i] != ' ') {
        if (s[i] != '%') {
            try out.append(a, s[i]);
            i += 1;
            continue;
        }
        if (s.len - i < 3) return error.InvalidPercentEncoding;
        const hi = std.fmt.charToDigit(s[i + 1], 16) catch return error.InvalidPercentEncoding;
        const lo = std.fmt.charToDigit(s[i + 2], 16) catch return error.InvalidPercentEncoding;
        const c = hi << 4 | lo;
        if (c == 0) return error.ForbiddenNul;
        try out.append(a, c);
        i += 3;
    }
    while (i < s.len and s[i] == ' ') i += 1;
    if (i != s.len) return error.UnexpectedSpace;
    return out.items;
}

fn storeDecoded(p: *Parsed, keyword: []const u8, raw: []const u8) Error!void {
    if (raw.len == 0) return; // libpq leaves an empty part unset
    try store(p, keyword, try uriDecode(p.arena.allocator(), raw));
}

fn parseUri(p: *Parsed, s: []const u8) Error!void {
    const a = p.arena.allocator();
    var i: usize = 0;

    // user[:password]@ — looked for before the first '/' only.
    const at = std.mem.indexOfAny(u8, s, "@/");
    if (at != null and s[at.?] == '@') {
        const cred = s[0..at.?];
        if (std.mem.indexOfScalar(u8, cred, ':')) |colon| {
            try storeDecoded(p, "user", cred[0..colon]);
            try storeDecoded(p, "password", cred[colon + 1 ..]);
        } else try storeDecoded(p, "user", cred);
        i = at.? + 1;
    }

    // netloc[:port] items, separated by ','.
    var hosts: std.ArrayList(u8) = .empty;
    var ports: std.ArrayList(u8) = .empty;
    var term: u8 = 0; // the byte that ended the last item, 0 at the end of input
    while (true) {
        if (i < s.len and s[i] == '[') {
            const start = i + 1;
            const close = std.mem.indexOfScalarPos(u8, s, start, ']') orelse return error.InvalidIpv6Host;
            if (close == start) return error.InvalidIpv6Host;
            try hosts.appendSlice(a, s[start..close]);
            i = close + 1;
            if (i < s.len and std.mem.indexOfScalar(u8, ":/?,", s[i]) == null) return error.InvalidIpv6Host;
        } else {
            const start = i;
            while (i < s.len and std.mem.indexOfScalar(u8, ":/?,", s[i]) == null) i += 1;
            try hosts.appendSlice(a, s[start..i]);
        }
        term = if (i < s.len) s[i] else 0;
        if (term == ':') {
            i += 1;
            const start = i;
            while (i < s.len and std.mem.indexOfScalar(u8, "/?,", s[i]) == null) i += 1;
            try ports.appendSlice(a, s[start..i]);
            term = if (i < s.len) s[i] else 0;
        }
        if (term != ',') break;
        i += 1;
        try hosts.append(a, ',');
        try ports.append(a, ',');
    }
    try storeDecoded(p, "host", hosts.items);
    try storeDecoded(p, "port", ports.items);

    // /dbname
    if (term != 0 and term != '?') {
        i += 1; // past '/'
        const start = i;
        while (i < s.len and s[i] != '?') i += 1;
        try storeDecoded(p, "dbname", s[start..i]);
        term = if (i < s.len) s[i] else 0;
    }

    // ?k=v&k=v
    if (term != 0) {
        i += 1; // past '?'
        try parseQuery(p, s[i..]);
    }
}

fn parseQuery(p: *Parsed, q: []const u8) Error!void {
    const a = p.arena.allocator();
    var rest = q;
    while (rest.len > 0) {
        const amp = std.mem.indexOfScalar(u8, rest, '&') orelse rest.len;
        const item = rest[0..amp];
        rest = if (amp < rest.len) rest[amp + 1 ..] else rest[rest.len..];
        const eq = std.mem.indexOfScalar(u8, item, '=') orelse return error.InvalidQueryParameter;
        if (std.mem.indexOfScalarPos(u8, item, eq + 1, '=') != null) return error.InvalidQueryParameter;
        const keyword = try uriDecode(a, item[0..eq]);
        const value = try uriDecode(a, item[eq + 1 ..]);
        if (std.mem.eql(u8, keyword, "ssl") and std.mem.eql(u8, value, "true")) {
            try store(p, "sslmode", "require");
        } else try store(p, keyword, value);
    }
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn expectParsed(s: []const u8, want: []const [2][]const u8) !void {
    var p = try parse(testing.allocator, s);
    defer p.deinit();
    var set: usize = 0;
    for (p.values) |v| set += @intFromBool(v != null);
    for (want) |kv| {
        const got = p.get(kv[0]) orelse {
            std.debug.print("{s}: {s} not set\n", .{ s, kv[0] });
            return error.TestExpectedSet;
        };
        try testing.expectEqualStrings(kv[1], got);
    }
    try testing.expectEqual(want.len, set);
}

test "keyword=value: blanks, quotes, escapes, the last one wins" {
    try expectParsed("", &.{});
    try expectParsed("  host=h port = 5432\tdbname= d ", &.{ .{ "host", "h" }, .{ "port", "5432" }, .{ "dbname", "d" } });
    try expectParsed("options='-c a=b' user=x\\ y", &.{ .{ "options", "-c a=b" }, .{ "user", "x y" } });
    try expectParsed("password='it\\'s' host=a host=b", &.{ .{ "password", "it's" }, .{ "host", "b" } });
    // Blanks after '=' are skipped, so the value is the next word, '=' and all.
    try expectParsed("dbname= user=u", &.{.{ "dbname", "user=u" }});
    try expectParsed("dbname=", &.{.{ "dbname", "" }});
    try expectParsed("dbname='' user=u", &.{ .{ "dbname", "" }, .{ "user", "u" } });
    try expectParsed("dbname=a'b", &.{.{ "dbname", "a'b" }}); // a quote not at the start is literal
    try expectParsed("requiressl=1", &.{.{ "sslmode", "require" }});
    try expectParsed("requiressl=0 ", &.{.{ "sslmode", "prefer" }});
    try testing.expectError(error.MissingEquals, parse(testing.allocator, "host"));
    try testing.expectError(error.MissingEquals, parse(testing.allocator, "a b=c"));
    try testing.expectError(error.UnterminatedQuote, parse(testing.allocator, "host='h"));
    try testing.expectError(error.InvalidOption, parse(testing.allocator, "hots=h"));
    try testing.expectError(error.EmbeddedNul, parse(testing.allocator, "host=a\x00b"));
}

test "URI: credentials, several hosts with ports, IPv6, database, query" {
    try expectParsed("postgresql://", &.{});
    try expectParsed("postgres://u:p%40ss@h1:5432,h2,[::1]:5433/db%20x?sslmode=verify-full&application_name=app", &.{
        .{ "user", "u" },               .{ "password", "p@ss" },
        .{ "host", "h1,h2,::1" },       .{ "port", "5432,,5433" },
        .{ "dbname", "db x" },          .{ "sslmode", "verify-full" },
        .{ "application_name", "app" },
    });
    try expectParsed("postgresql://u@/?host=%2Fvar%2Frun%2Fpostgresql", &.{ .{ "user", "u" }, .{ "host", "/var/run/postgresql" } });
    try expectParsed("postgresql://h/d@x", &.{ .{ "host", "h" }, .{ "dbname", "d@x" } }); // '@' after '/' is no credential
    try expectParsed("postgresql://:5432", &.{.{ "port", "5432" }});
    try expectParsed("postgresql://h?ssl=true", &.{ .{ "host", "h" }, .{ "sslmode", "require" } });
    try expectParsed("postgresql://u:@h", &.{ .{ "user", "u" }, .{ "host", "h" } }); // empty password unset
    try testing.expectError(error.InvalidIpv6Host, parse(testing.allocator, "postgresql://[::1"));
    try testing.expectError(error.InvalidIpv6Host, parse(testing.allocator, "postgresql://[]"));
    try testing.expectError(error.InvalidIpv6Host, parse(testing.allocator, "postgresql://[::1]x"));
    try testing.expectError(error.InvalidPercentEncoding, parse(testing.allocator, "postgresql://h/%zz"));
    try testing.expectError(error.ForbiddenNul, parse(testing.allocator, "postgresql://h/%00"));
    try testing.expectError(error.UnexpectedSpace, parse(testing.allocator, "postgresql://h/a b"));
    try testing.expectError(error.InvalidQueryParameter, parse(testing.allocator, "postgresql://h?a"));
    try testing.expectError(error.InvalidQueryParameter, parse(testing.allocator, "postgresql://h?a=b=c"));
    try testing.expectError(error.InvalidOption, parse(testing.allocator, "postgresql://h?nosuch=1"));
}

test "a connection string is told from a database name as libpq does" {
    try testing.expect(isConnectionString("postgres://x"));
    try testing.expect(isConnectionString("host=x"));
    try testing.expect(!isConnectionString("mydb"));
}

test "every keyword libpq reports is accepted" {
    for (conndefaults.options) |o| {
        var buf: [64]u8 = undefined;
        const s = try std.fmt.bufPrint(&buf, "{s}=v", .{o.keyword});
        var p = try parse(testing.allocator, s);
        defer p.deinit();
        try testing.expectEqualStrings("v", p.get(o.keyword).?);
    }
}

test "arbitrary input never panics and every failure leaks nothing" {
    var prng = std.Random.DefaultPrng.init(0x636f_6e6e);
    const rand = prng.random();
    const alphabet = "postgresql:/@[]:,?&=%20aZ \\'\t\nhost=port=dbname=user=x";
    var buf: [48]u8 = undefined;
    for (0..20_000) |_| {
        const len = rand.uintLessThan(usize, buf.len + 1);
        for (buf[0..len]) |*b| b.* = alphabet[rand.uintLessThan(usize, alphabet.len)];
        if (len > 13 and rand.boolean()) @memcpy(buf[0..13], "postgresql://");
        if (parse(testing.allocator, buf[0..len])) |p_| {
            var p = p_;
            p.deinit();
        } else |_| {}
    }
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            var p = try parse(gpa, "postgresql://u:p@h1:1,h2/db?sslmode=require&application_name=a%20b");
            p.deinit();
            var q = try parse(gpa, "host=a port=1 options='-c x=y'");
            q.deinit();
        }
    }.run, .{});
}

/// The oracle's verdict format for one input, so this module and the pinned
/// libpq can be compared line for line (`tools/pgoracle.zig conninfo`):
/// `OK` and `\t<keyword>=<hex value>` per option set, in libpq's option order,
/// or `ERR`. Error kinds are not compared: libpq reports prose.
pub fn oracleLine(gpa: std.mem.Allocator, input: []const u8) std.mem.Allocator.Error![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    if (parse(gpa, input)) |parsed| {
        var p = parsed;
        defer p.deinit();
        w.writeAll("OK") catch return error.OutOfMemory;
        for (p.values, 0..) |v, i| if (v) |val| {
            w.print("\t{s}={x}", .{ conndefaults.options[i].keyword, val }) catch return error.OutOfMemory;
        };
    } else |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => w.writeAll("ERR") catch return error.OutOfMemory,
    }
    return aw.toOwnedSlice() catch error.OutOfMemory;
}

test "the pinned libpq's verdicts on the recorded corpus are ours, line for line" {
    // testdata/conninfo_libpq.txt: `<hex input>\t<libpq's oracle line>`, recorded by
    // `zig build interop-pg -- --capture` from PQconninfoParse of the pinned libpq.
    const recorded = @embedFile("testdata/conninfo_libpq.txt");
    var lines = std.mem.splitScalar(u8, recorded, '\n');
    var n: usize = 0;
    var bad: usize = 0;
    var buf: [4096]u8 = undefined;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse return error.BadRecording;
        const input = try std.fmt.hexToBytes(&buf, line[0..tab]);
        const ours = try oracleLine(testing.allocator, input);
        defer testing.allocator.free(ours);
        if (!std.mem.eql(u8, ours, line[tab + 1 ..])) {
            if (bad < 10) std.debug.print("conninfo differs on {f}:\n  libpq {s}\n  ours  {s}\n", .{ std.zig.fmtString(input), line[tab + 1 ..], ours });
            bad += 1;
        }
        n += 1;
    }
    try testing.expect(n > 1000);
    try testing.expectEqual(@as(usize, 0), bad);
}
