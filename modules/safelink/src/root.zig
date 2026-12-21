// SPDX-License-Identifier: MIT

//! What a program may open when a person clicks a web address, an e-mail
//! address or a phone number kept as text: the text in, an `http(s):`,
//! `mailto:` or `tel:` URL out, or nothing.
//!
//!     if (try safelink.target(gpa, .web, "www.example.org/a b")) |url| …  // null: a space
//!     try safelink.target(gpa, .web, "example.org")      // "https://example.org"
//!     try safelink.target(gpa, .email, "a+b@example.org") // "mailto:a+b@example.org"
//!     try safelink.target(gpa, .phone, "+420 123 456 789") // "tel:+420123456789"
//!
//! The text is data, perhaps somebody else's. The result is written anew
//! from what was understood, never the text passed on: printable ASCII
//! without quotes (`"` and `'`), backslashes, angle brackets and backticks, a scheme of the kind asked
//! for, no user name in front of the host, the host as IDNA has it.

const std = @import("std");
const unitext = @import("unitext");
const Allocator = std.mem.Allocator;

pub const meta = .{
    .doc = "The URL a program may open for a web address, an e-mail address or a phone number kept as text: http, https, mailto and tel only, rewritten from what was understood (IDNA host, no user name, no header fields, no control characters), or nothing",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "the allow-list practice of OWASP (unvalidated redirects, scheme allow-lists) over the URL syntax of RFC 3986, mailto of RFC 6068 and tel of RFC 3966",
    .deps = .{"unitext"},
};

pub const Kind = enum {
    /// A page: `http` or `https`.
    web,
    /// One address: `mailto`.
    email,
    /// One number: `tel`.
    phone,
};

/// Longer texts are no link.
pub const max_text = 2048;

/// The URL to open for `text` read as a `kind`, or null when it is none (an
/// empty text too). Free it with `gpa`.
///
/// - `web`: with `http://` or `https://`, or without a scheme when it starts
///   with a host that has a dot and does not end in a number (`1.2.2026` is
///   no address); then `https`. Refused: any other scheme, a user name
///   (`https://bank.example@evil.example`), a host that is not a name of
///   letters, digits, `-`, `_` (after IDNA), a strict IPv4 or a bracketed
///   IPv6 address, a port that is none; spaces, control characters,
///   `\ " < > ` and the backtick anywhere. Other characters of the path are
///   percent-encoded where RFC 3986 wants it, and `'` too (as WHATWG does in
///   the query of an `http(s)` URL), so that no quote of either kind reaches
///   the result.
/// - `email`: one `local@domain`, a dot-atom without quotes and comments, a
///   domain with a dot; a `mailto:` in front is taken off and its escapes read. Header fields
///   (`?cc=…`) are refused, not dropped.
/// - `phone`: 3 to 20 digits with a `+` in front, and between them spaces,
///   `- . / ( )`; a `tel:` in front is taken off, and so is the `(0)` of
///   `+44 (0)20 …`, which is not dialled.
pub fn target(gpa: Allocator, kind: Kind, text: []const u8) Allocator.Error!?[]u8 {
    if (text.len > max_text) return null;
    const t = trim(text);
    if (t.len == 0) return null;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const ok = switch (kind) {
        .web => try web(gpa, &out, t),
        .email => blk: {
            const bare = withoutScheme(t, "mailto:");
            if (bare.len == t.len) break :blk try email(gpa, &out, t);
            // in a URL `%2F` stands for `/`
            const plain = try gpa.dupe(u8, bare);
            defer gpa.free(plain);
            break :blk try email(gpa, &out, std.Uri.percentDecodeInPlace(plain));
        },
        .phone => try phone(gpa, &out, withoutScheme(t, "tel:")),
    };
    if (!ok) return null;
    return try out.toOwnedSlice(gpa);
}

/// Whether `url` has the form `target` writes: for the code that starts the
/// program, as the last look before it. Says which kind it is. A look at the
/// form only (the scheme, the characters, no user name, one `@` of an
/// address, the count of a number's digits): the host, the port and the
/// escapes are `target`'s to check, so pass only what `target` wrote.
pub fn isTarget(url: []const u8) ?Kind {
    if (url.len > 8 * max_text) return null;
    for (url) |ch| if (!plainAscii(ch)) return null;
    for ([_]struct { []const u8, Kind }{ .{ "https://", .web }, .{ "http://", .web }, .{ "mailto:", .email }, .{ "tel:", .phone } }) |x| {
        if (!std.mem.startsWith(u8, url, x[0])) continue;
        const rest = url[x[0].len..];
        if (rest.len == 0) return null;
        switch (x[1]) {
            .web => {
                const a = rest[0 .. std.mem.findAny(u8, rest, "/?#") orelse rest.len];
                if (a.len == 0 or std.mem.findScalar(u8, a, '@') != null) return null;
            },
            .email => {
                const at = std.mem.findScalar(u8, rest, '@') orelse return null;
                if (std.mem.countScalar(u8, rest, '@') != 1 or std.mem.findAny(u8, rest, "?&#,;:/") != null) return null;
                if (at == 0 or at + 1 == rest.len) return null;
            },
            .phone => {
                for (rest, 0..) |ch, i| if (!std.ascii.isDigit(ch) and !(i == 0 and ch == '+')) return null;
                const digits = rest.len - @intFromBool(rest[0] == '+');
                if (digits < 3 or digits > 20) return null;
            },
        }
        return x[1];
    }
    return null;
}

/// Printable ASCII that a web address may hold as typed: `'` is taken (a
/// name such as O'Brien in a path) and percent-encoded on the way out.
fn typedAscii(ch: u8) bool {
    return ch == '\'' or plainAscii(ch);
}

/// Printable ASCII that cannot end a quoted argument or a tag.
fn plainAscii(ch: u8) bool {
    return ch > ' ' and ch < 0x7f and std.mem.findScalar(u8, "\\\"'<>`", ch) == null;
}

const blanks = [_][]const u8{ " ", "\t", "\r", "\n", "\u{00A0}", "\u{202F}" };

fn trim(text: []const u8) []const u8 {
    var t = text;
    outer: while (true) {
        for (blanks) |b| {
            if (std.mem.startsWith(u8, t, b)) {
                t = t[b.len..];
                continue :outer;
            }
            if (std.mem.endsWith(u8, t, b)) {
                t = t[0 .. t.len - b.len];
                continue :outer;
            }
        }
        return t;
    }
}

fn withoutScheme(t: []const u8, scheme: []const u8) []const u8 {
    return if (std.ascii.startsWithIgnoreCase(t, scheme)) t[scheme.len..] else t;
}

fn web(gpa: Allocator, out: *std.ArrayList(u8), t: []const u8) Allocator.Error!bool {
    for (t) |ch| if (ch < 0x80 and !typedAscii(ch)) return false;
    if (!std.unicode.utf8ValidateSlice(t)) return false;
    var rest = t;
    var bare = false;
    if (std.ascii.startsWithIgnoreCase(t, "https://")) {
        try out.appendSlice(gpa, "https://");
        rest = t["https://".len..];
    } else if (std.ascii.startsWithIgnoreCase(t, "http://")) {
        try out.appendSlice(gpa, "http://");
        rest = t["http://".len..];
    } else {
        // what stands before a colon is a host only with a port behind it
        // (below): `javascript:…` fails there, its "port" is no number
        try out.appendSlice(gpa, "https://");
        bare = true;
    }
    const end = std.mem.findAny(u8, rest, "/?#") orelse rest.len;
    if (!try authority(gpa, out, rest[0..end], bare)) return false;
    var i = end;
    while (i < rest.len) : (i += 1) {
        const ch = rest[i];
        const escape = ch == '%' and i + 2 < rest.len and std.ascii.isHex(rest[i + 1]) and std.ascii.isHex(rest[i + 2]);
        if (escape or (ch < 0x80 and std.mem.findScalar(u8, "%^{|}'", ch) == null)) try out.append(gpa, ch) else try percent(gpa, out, ch);
    }
    return true;
}

/// Whether `in` (the text between `[` and `]`) is an IPv6 address by the
/// WHATWG URL Standard's IPv6 parser (host parsing, "IPv6 parser"), written
/// out step by step because `std.Io.net.Ip6Address.parse` is laxer: it takes
/// `1:2:3:4:5:6::1.2.3.4`, where `::` stands for no group at all.
///   - `::` at the start needs a second `:` (step 5); a second `::` fails (6.5);
///   - a group is at most four hex digits; a `.` after digits starts an IPv4
///     tail, which is allowed only when the piece index is at most 6 (6.6.3),
///     has four decimal numbers of at most 255 without a leading zero (6.6.5),
///     and fills two pieces;
///   - a lone `:` ends neither the text nor a group (6.7), nothing else may
///     follow a group (6.8), and more than eight pieces fail (6.1);
///   - without `::` exactly eight pieces are needed (8, 10).
fn ipv6Literal(in: []const u8) bool {
    var piece: usize = 0;
    var compress = false;
    var p: usize = 0;
    if (in.len > 0 and in[0] == ':') {
        if (in.len < 2 or in[1] != ':') return false;
        p = 2;
        piece = 1;
        compress = true;
    }
    while (p < in.len) {
        if (piece == 8) return false;
        if (in[p] == ':') {
            if (compress) return false;
            p += 1;
            piece += 1;
            compress = true;
            continue;
        }
        var len: usize = 0;
        while (len < 4 and p + len < in.len and std.ascii.isHex(in[p + len])) len += 1;
        p += len;
        if (p < in.len and in[p] == '.') {
            if (len == 0 or piece > 6) return false;
            p -= len;
            var seen: usize = 0;
            while (p < in.len) {
                if (seen > 0) {
                    if (in[p] != '.' or seen >= 4) return false;
                    p += 1;
                }
                if (p >= in.len or !std.ascii.isDigit(in[p])) return false;
                var n: u32 = 0;
                var digits: usize = 0;
                while (p < in.len and std.ascii.isDigit(in[p])) : (p += 1) {
                    if (digits > 0 and n == 0) return false;
                    n = n * 10 + (in[p] - '0');
                    digits += 1;
                    if (n > 255) return false;
                }
                seen += 1;
                if (seen == 2 or seen == 4) piece += 1;
            }
            if (seen != 4) return false;
            break;
        } else if (p < in.len and in[p] == ':') {
            p += 1;
            if (p >= in.len) return false;
        } else if (p < in.len) return false;
        piece += 1;
    }
    return compress or piece == 8;
}

/// `host[:port]`. `bare`: no scheme stood before it, so it has to look like
/// the name of a host on the internet.
fn authority(gpa: Allocator, out: *std.ArrayList(u8), a: []const u8, bare: bool) Allocator.Error!bool {
    if (a.len == 0 or std.mem.findScalar(u8, a, '@') != null) return false;
    var name = a;
    var port: []const u8 = "";
    if (a[0] == '[') {
        if (bare) return false;
        const close = std.mem.findScalar(u8, a, ']') orelse return false;
        const in = a[1..close];
        for (in) |ch| if (!std.ascii.isHex(ch) and ch != ':' and ch != '.') return false;
        if (!ipv6Literal(in)) return false;
        name = a[0 .. close + 1];
        if (close + 1 < a.len) {
            if (a[close + 1] != ':') return false;
            port = a[close + 2 ..];
            if (port.len == 0) return false;
        }
        for (name) |ch| try out.append(gpa, std.ascii.toLower(ch));
    } else {
        if (std.mem.findScalar(u8, a, ':')) |at| {
            name = a[0..at];
            port = a[at + 1 ..];
            if (port.len == 0) return false;
        }
        if (!try host(gpa, out, name, bare)) return false;
    }
    if (port.len == 0) return true;
    if (port.len > 5) return false;
    for (port) |ch| if (!std.ascii.isDigit(ch)) return false;
    const n = std.fmt.parseInt(u32, port, 10) catch return false;
    if (n == 0 or n > 65535) return false;
    try out.print(gpa, ":{d}", .{n});
    return true;
}

/// A host's name as DNS has it, or an IPv4 address written in full.
/// `dotted`: it must be a name with a dot.
fn host(gpa: Allocator, out: *std.ArrayList(u8), name: []const u8, dotted: bool) Allocator.Error!bool {
    if (name.len == 0 or name.len > 1024) return false;
    for (name) |ch| if (ch < 0x80 and !hostByte(ch)) return false;
    const ascii = unitext.idna.toAscii(gpa, name, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer gpa.free(ascii);
    if (ascii.len == 0 or ascii.len > 253) return false;
    var labels = std.mem.splitScalar(u8, ascii, '.');
    var last: []const u8 = "";
    var n: usize = 0;
    while (labels.next()) |l| {
        // (a full stop at the end is an empty label: not written by people)
        if (l.len == 0 or l.len > 63 or l[0] == '-' or l[l.len - 1] == '-') return false;
        // the mapping may have brought a byte no host has
        for (l) |ch| if (!hostByte(ch)) return false;
        last = l;
        n += 1;
    }
    if (dotted and n < 2) return false;
    // programs read `0x7f.1` and `2130706433` as addresses too
    if (std.ascii.isDigit(last[0])) {
        const all = for (last) |ch| {
            if (!std.ascii.isDigit(ch)) break false;
        } else true;
        if (all or std.ascii.startsWithIgnoreCase(last, "0x")) {
            if (dotted) return false;
            const ip = std.Io.net.Ip4Address.parse(ascii, 0) catch return false;
            var buf: [15]u8 = undefined;
            const same = std.mem.print(&buf, "{d}.{d}.{d}.{d}", .{ ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3] }) catch return false;
            if (!std.mem.eql(u8, same, ascii)) return false;
        }
    }
    try out.appendSlice(gpa, ascii);
    return true;
}

fn hostByte(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.';
}

fn percent(gpa: Allocator, out: *std.ArrayList(u8), ch: u8) Allocator.Error!void {
    try out.print(gpa, "%{X:0>2}", .{ch});
}

fn email(gpa: Allocator, out: *std.ArrayList(u8), t: []const u8) Allocator.Error!bool {
    const at = std.mem.findScalar(u8, t, '@') orelse return false;
    const local = t[0..at];
    if (local.len == 0 or local.len > 64) return false;
    if (local[0] == '.' or local[local.len - 1] == '.' or std.mem.find(u8, local, "..") != null) return false;
    if (!std.unicode.utf8ValidateSlice(local)) return false;
    try out.appendSlice(gpa, "mailto:");
    var view = std.unicode.Utf8View.initUnchecked(local).iterator();
    while (view.nextCodepointSlice()) |s| {
        if (s.len > 1) {
            // RFC 6531 lets letters of every language in; controls, spaces,
            // marks of direction and characters that show nothing (fillers,
            // variation selectors, tags, the joiner of graphemes) are none
            const cp = std.unicode.utf8Decode(s) catch return false;
            if (invisible(cp)) return false;
            for (s) |ch| try percent(gpa, out, ch);
            continue;
        }
        const ch = s[0];
        if (std.ascii.isAlphanumeric(ch) or std.mem.findScalar(u8, ".-_~+", ch) != null)
            try out.append(gpa, ch)
        else if (std.mem.findScalar(u8, "!#$%&'*/=?^`{|}", ch) != null)
            try percent(gpa, out, ch)
        else
            return false;
    }
    try out.append(gpa, '@');
    return host(gpa, out, t[at + 1 ..], true);
}

fn invisible(cp: u21) bool {
    return cp < 0xA1 or cp == 0xAD or cp == 0x034F or cp == 0x061C or cp == 0x115F or cp == 0x1160 or
        cp == 0x1680 or cp == 0x180E or (cp >= 0x2000 and cp <= 0x206F) or cp == 0x3000 or cp == 0x3164 or
        (cp >= 0xFE00 and cp <= 0xFE0F) or cp == 0xFEFF or cp == 0xFFA0 or (cp >= 0xFFF9 and cp <= 0xFFFC) or
        (cp >= 0xE0000 and cp <= 0xE0FFF);
}

fn phone(gpa: Allocator, out: *std.ArrayList(u8), t: []const u8) Allocator.Error!bool {
    try out.appendSlice(gpa, "tel:");
    const abroad = std.mem.startsWith(u8, t, "+");
    if (abroad) try out.append(gpa, '+');
    var rest = if (abroad) t[1..] else t;
    var digits: usize = 0;
    outer: while (rest.len > 0) {
        if (abroad and std.mem.startsWith(u8, rest, "(0)")) {
            rest = rest[3..];
            continue;
        }
        if (std.ascii.isDigit(rest[0])) {
            try out.append(gpa, rest[0]);
            digits += 1;
            rest = rest[1..];
            continue;
        }
        for ([_][]const u8{ " ", "-", ".", "/", "(", ")", "\u{00A0}", "\u{202F}", "\u{2011}", "\u{2013}" }) |x| if (std.mem.startsWith(u8, rest, x)) {
            rest = rest[x.len..];
            continue :outer;
        };
        return false;
    }
    return digits >= 3 and digits <= 20;
}

const testing = std.testing;

fn expectTarget(kind: Kind, want: ?[]const u8, text: []const u8) !void {
    const got = try target(testing.allocator, kind, text);
    defer if (got) |g| testing.allocator.free(g);
    errdefer std.debug.print("{t} \"{s}\" gave {?s}\n", .{ kind, text, got });
    if (want) |w| {
        try testing.expect(got != null);
        try testing.expectEqualStrings(w, got.?);
        try testing.expectEqual(kind, isTarget(got.?).?);
    } else try testing.expect(got == null);
}

test "web: what is opened" {
    for ([_][2][]const u8{
        .{ "https://example.org/a", "https://example.org/a" },
        .{ "HTTP://Example.ORG/Path", "http://example.org/Path" },
        .{ "example.org", "https://example.org" },
        .{ "  www.x.cz/p?q=1#top \n", "https://www.x.cz/p?q=1#top" },
        .{ "example.org:8080/x", "https://example.org:8080/x" },
        .{ "http://localhost:3000", "http://localhost:3000" },
        .{ "http://intranet/wiki", "http://intranet/wiki" },
        .{ "http://my_host.local/", "http://my_host.local/" },
        .{ "https://192.168.1.10/a", "https://192.168.1.10/a" },
        .{ "https://[2001:DB8::1]:8443/a", "https://[2001:db8::1]:8443/a" },
        .{ "https://háčky.cz/cesta/žlutá", "https://xn--hky-ela4t.cz/cesta/%C5%BElut%C3%A1" },
        .{ "https://x.cz/?a=1&b=2;c=(3)'", "https://x.cz/?a=1&b=2;c=(3)%27" },
        .{ "https://x.cz/O'Brien", "https://x.cz/O%27Brien" },
        .{ "https://x.cz/a%20b%zz%", "https://x.cz/a%20b%25zz%25" },
        .{ "https://x.cz/{a}|b^", "https://x.cz/%7Ba%7D%7Cb%5E" },
        // the sign of a user name after the host is a character of the path
        .{ "https://x.cz/@name", "https://x.cz/@name" },
        .{ "https://x.cz?mail=a@b.cz", "https://x.cz?mail=a@b.cz" },
        .{ "https://x.cz/javascript:alert(1)", "https://x.cz/javascript:alert(1)" },
        .{ "https://x.cz:00443/", "https://x.cz:443/" },
        // U+2044 is a letter of a name, and looks like one when it is shown
        .{ "https://x.cz\u{2044}.evil.cz", "https://x.xn--cz-d6t.evil.cz" },
    }) |c| try expectTarget(.web, c[1], c[0]);
}

test "web: what is not" {
    for ([_][]const u8{
        "",                          "   ",                           "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",       "javascript://x.cz/%0aalert(1)", "java\tscript:alert(1)",
        "file:///etc/passwd",        "data:text/html,x",              "ftp://h.cz/f",
        "vbscript:x",                "ms-settings:display",           "smb://server.cz/share",
        "//host.cz/x",               "/etc/passwd",                   "C:\\Windows\\calc.exe",
        "C:/Windows/calc.exe",       "\\\\server\\share",             "https:",
        "https://",                  "https:///a",                    "https:/x.cz",
        "https:x.cz",                "https://exa mple.org",          "https://example.org/a b",
        "https://user:pw@host.cz/",  "https://bank.cz@evil.cz",       "https://bank.cz%40evil.cz",
        "https://evil.cz\\@bank.cz", "https://x.cz/\"><script>",      "https://x.cz/`id`",
        "https://x.cz/\x00",         "https://x.cz/\n-x",             "https://x.cz/\x7f",
        "-oProxyCommand=x",          "--help",                        "-x.cz",
        "https://-x.cz",             "https://x-.cz",                 "https://x..cz",
        "https://.cz",               "https://x.cz.",                 "https://x.cz:",
        "https://x.cz:0",            "https://x.cz:65536",            "https://x.cz:8a",
        "https://x.cz:-1",           "https://x.cz:99999999999",      "https://a:b:c",
        "https://2130706433/",       "https://0x7f.1/",               "https://127.1/",
        "https://127.0.0.01/",       "https://1.2.3.4.5/",            "https://256.1.1.1/",
        "https://[::1",              "https://[::1]x",                "https://[::1]:",
        "https://[fe80::1%eth0]/",   "https://[x]/",                  "[::1]",
        "word",                      "localhost:8080",                "1.2.2026",
        "12.5",                      "192.168.1.10",                  "a.b:c",
        "https://x.cz/\xff",         "https://\u{202E}x.cz",          "https://x\u{3002}",
        "two words.cz",
    }) |t| try expectTarget(.web, null, t);
    // a full stop of another script is mapped to a dot before the host is judged
    try expectTarget(.web, "https://x.cz", "https://x\u{3002}cz");
    // one that maps to a slash or a colon is not let in
    for ([_][]const u8{ "https://x\u{FF0F}evil.cz", "https://x\u{FF1A}80", "https://x\u{FF20}evil.cz", "https://\u{2100}.cz" }) |t|
        try expectTarget(.web, null, t);
    const long = try testing.allocator.alloc(u8, max_text + 1);
    defer testing.allocator.free(long);
    @memset(long, 'a');
    @memcpy(long[0.."https://x.cz/".len], "https://x.cz/");
    try expectTarget(.web, null, long);
    try expectTarget(.web, long[0..max_text], long[0..max_text]);
}

test "e-mail" {
    for ([_][2][]const u8{
        .{ "a@b.cz", "mailto:a@b.cz" },
        .{ " a+tag@B.co.uk ", "mailto:a+tag@b.co.uk" },
        .{ "MAILTO:a@b.cz", "mailto:a@b.cz" },
        .{ "a&b=c?d#e%f@b.cz", "mailto:a%26b%3Dc%3Fd%23e%25f@b.cz" },
        .{ "mailto:a%26b%2Bc@b.cz", "mailto:a%26b+c@b.cz" },
        .{ "a%26b@b.cz", "mailto:a%2526b@b.cz" },
        .{ "o'neil@b.cz", "mailto:o%27neil@b.cz" },
        .{ "jiří@háčky.cz", "mailto:ji%C5%99%C3%AD@xn--hky-ela4t.cz" },
    }) |c| try expectTarget(.email, c[1], c[0]);
    for ([_][]const u8{
        "",                     "a",                 "a@b",                  "@b.cz",         "a@",            "a@@b.cz",
        "a@.cz",                "a@b..cz",           ".a@b.cz",              "a.@b.cz",       "a..b@c.cz",     "a b@c.cz",
        "a@b.cz?cc=x@y.z",      "a@b.cz,c@d.cz",     "a@b.cz;c@d.cz",        "a@b.cz c@d.cz", "\"a\"@b.cz",    "a(x)@b.cz",
        "a@1.2.3.4",            "a@[1.2.3.4]",       "a@b.cz/x",             "a@b.cz:25",     "A <a@b.cz>",    "a\n@b.cz",
        "a,b@c.cz",             "a:b@c.cz",          "a\u{202E}@b.cz",       "a\xff@b.cz",    "http://a@b.cz", "a\\b@c.cz",
        "mailto:a%40b.cz@c.cz", "mailto:a%0Ab@c.cz", "mailto:a@b.cz%3Fcc=x",
    }) |t| try expectTarget(.email, null, t);
    const long: [65]u8 = @splat('a');
    var buf: [80]u8 = undefined;
    try expectTarget(.email, null, try std.mem.print(&buf, "{s}@b.cz", .{long}));
    try expectTarget(.email, "mailto:" ++ @as([64]u8, @splat('a')) ++ "@b.cz", try std.mem.print(&buf, "{s}@b.cz", .{long[0..64]}));
}

test "phone" {
    for ([_][2][]const u8{
        .{ "+420 123 456 789", "tel:+420123456789" },
        .{ "(02) 1234-5678", "tel:0212345678" },
        .{ "+44 (0)20 7946 0018", "tel:+442079460018" },
        .{ "(0)20 7946", "tel:0207946" },
        .{ "tel:112", "tel:112" },
        .{ "123\u{A0}456/7.8", "tel:12345678" },
        .{ "12345678901234567890", "tel:12345678901234567890" },
    }) |c| try expectTarget(.phone, c[1], c[0]);
    for ([_][]const u8{ "", "+", "12", "+12", "1+23", "++123", "123a", "123 ext. 4", "123;ext=4", "*21#", "123,456", "123456789012345678901", "---", "\u{661}\u{662}\u{663}" }) |t|
        try expectTarget(.phone, null, t);
}

test "isTarget: only what target writes" {
    for ([_][]const u8{
        "",        "https://",  "https:///x",      "HTTPS://x.cz",        "javascript:alert(1)", "https://a@b.cz/", "https://x.cz/a b",
        "mailto:", "mailto:a",  "mailto:a@b@c",    "mailto:a@b.cz?cc=x",  "mailto:a@b.cz,c",     "tel:",            "tel:12-3",
        "tel:1+2", "file:///x", "https://x.cz/\"", "https://x.cz/\u{E9}", "-x",                  "ftp://x.cz",
    }) |t| try testing.expect(isTarget(t) == null);
}

test "review 2026-12-21: no quote of either kind, a number's digits, both sides of an address, invisible letters" {
    for ([_][]const u8{ "https://x.cz/'", "tel:+", "tel:12", "tel:+123456789012345678901", "mailto:@b.cz", "mailto:a@" }) |t|
        try testing.expect(isTarget(t) == null);
    try testing.expectEqual(Kind.phone, isTarget("tel:+123").?);
    try testing.expectEqual(Kind.phone, isTarget("tel:12345678901234567890").?);
    try testing.expectEqual(Kind.email, isTarget("mailto:a@b").?);
    // U+061C arabic letter mark, U+FE0F variation selector, U+E0041 tag, U+3164 hangul filler, U+180E
    for ([_][]const u8{ "a\u{061C}b@x.cz", "a\u{FE0F}@x.cz", "a\u{E0041}@x.cz", "\u{3164}@x.cz", "a\u{180E}b@x.cz" }) |t| {
        const got = try target(testing.allocator, .email, t);
        defer if (got) |g| testing.allocator.free(g);
        try testing.expect(got == null);
    }
    // a letter outside them still passes, percent-encoded
    const ok = (try target(testing.allocator, .email, "\u{010D}@x.cz")).?;
    defer testing.allocator.free(ok);
    try testing.expectEqualStrings("mailto:%C4%8D@x.cz", ok);
}

/// `name` of the labels of the given lengths ('a' for the first, 'b' for the next ...), joined with dots.
fn labelsOf(buf: []u8, lens: []const usize) []u8 {
    var n: usize = 0;
    for (lens, 0..) |l, k| {
        if (k > 0) {
            buf[n] = '.';
            n += 1;
        }
        @memset(buf[n..][0..l], @as(u8, 'a') + @as(u8, @intCast(k)));
        n += l;
    }
    return buf[0..n];
}

test "limits: text length of isTarget, ports, names, labels (SPEC: limits and refusals)" {
    const gpa = testing.allocator;
    // isTarget: 8 * max_text bytes of form pass, one more does not
    const long = try gpa.alloc(u8, 8 * max_text + 1);
    defer gpa.free(long);
    @memset(long, 'a');
    @memcpy(long[0.."https://x.cz/".len], "https://x.cz/");
    try testing.expectEqual(Kind.web, isTarget(long[0 .. 8 * max_text]).?);
    try testing.expect(isTarget(long) == null);

    // a port: 1..65535, at most five digits (leading zeros included), digits only
    try expectTarget(.web, "https://x.cz:65535/", "https://x.cz:65535/");
    try expectTarget(.web, "https://x.cz:1", "https://x.cz:1");
    for ([_][]const u8{ "https://x.cz:000080/", "https://x.cz:+80/", "https://x.cz:8_0/" }) |t| try expectTarget(.web, null, t);

    // a bracketed IPv6 address: with and without a port, mapped IPv4 tail, only a real address
    try expectTarget(.web, "https://[::1]", "https://[::1]");
    try expectTarget(.web, "https://[::ffff:1.2.3.4]/", "https://[::ffff:1.2.3.4]/");
    for ([_][]const u8{ "https://[::1]x80/", "https://[1:2]/", "https://[:]/", "https://[ab]/", "https://[1::2::3]/" }) |t|
        try expectTarget(.web, null, t);

    // percent escapes: only a `%` with two hex digits behind it is kept
    try expectTarget(.web, "https://x.cz/%5Eab", "https://x.cz/^ab");
    try expectTarget(.web, "https://x.cz/%7Bab", "https://x.cz/{ab");
    try expectTarget(.web, "https://x.cz/a%254", "https://x.cz/a%4");
    try expectTarget(.web, "https://x.cz/%25z4", "https://x.cz/%z4");
    try expectTarget(.web, "https://x.cz/%254z", "https://x.cz/%4z");

    // a host that is a number in another spelling: the last label starts with 0x
    for ([_][]const u8{ "https://127.0x1/", "https://0x7f/" }) |t| try expectTarget(.web, null, t);

    // names of 253 bytes, labels of 63
    var nbuf: [400]u8 = undefined;
    var ubuf: [420]u8 = undefined;
    const ok253 = labelsOf(&nbuf, &.{ 63, 63, 63, 61 });
    try testing.expectEqual(@as(usize, 253), ok253.len);
    try expectTarget(.web, try std.mem.print(&ubuf, "https://{s}", .{ok253}), try std.mem.print(&ubuf, "https://{s}", .{ok253}));
    const bad254 = labelsOf(&nbuf, &.{ 63, 63, 63, 62 });
    try expectTarget(.web, null, try std.mem.print(&ubuf, "https://{s}", .{bad254}));
    const bad64 = labelsOf(&nbuf, &.{ 64, 2 });
    try expectTarget(.web, null, try std.mem.print(&ubuf, "https://{s}", .{bad64}));

    // the limit of 1024 bytes before the mapping: U+00AD maps to nothing, so a short name can be long as typed
    var sbuf: [1300]u8 = undefined;
    var wbuf: [1400]u8 = undefined;
    for ([_]struct { usize, ?[]const u8 }{ .{ 510, "https://a.cz" }, .{ 511, null } }) |c| {
        var n: usize = 0;
        sbuf[n] = 'a';
        n += 1;
        for (0..c[0]) |_| {
            @memcpy(sbuf[n..][0..2], "\u{AD}");
            n += 2;
        }
        @memcpy(sbuf[n..][0..3], ".cz");
        n += 3;
        try testing.expectEqual(1 + 2 * c[0] + 3, n);
        try expectTarget(.web, c[1], try std.mem.print(&wbuf, "https://{s}", .{sbuf[0..n]}));
    }
}

test "e-mail: characters that show nothing, both edges of every range (Default_Ignorable_Code_Point, spaces, controls)" {
    const gpa = testing.allocator;
    // refused: every code point of the ranges and the single ones, and the first and the last of each range
    const hidden = [_]u21{
        0x80,   0x9F,   0xA0,   0xAD,   0x034F, 0x061C, 0x115F,  0x1160,  0x1680,  0x180E,
        0x2000, 0x200B, 0x200F, 0x2028, 0x202E, 0x2060, 0x206F,  0x3000,  0x3164,  0xFE00,
        0xFE0F, 0xFEFF, 0xFFA0, 0xFFF9, 0xFFFB, 0xFFFC, 0xE0000, 0xE0041, 0xE0FFF,
    };
    // let in: the code point just outside each edge, as letters of any language are
    const shown = [_]u21{
        0xA1,   0xAE,    0x034E,  0x0350, 0x061B, 0x061D, 0x115E, 0x1161, 0x167F, 0x1681, 0x180D, 0x180F,
        0x1FFF, 0x2070,  0x3001,  0x3163, 0x3165, 0xFDFF, 0xFE10, 0xFEFE, 0xFF00, 0xFF9F, 0xFFA1, 0xFFF8,
        0xFFFD, 0xDFFFF, 0xE1000,
    };
    for (hidden) |cp| {
        var enc: [4]u8 = undefined;
        const l = try std.unicode.utf8Encode(cp, &enc);
        const text = try std.mem.concat(gpa, u8, &.{ "a", enc[0..l], "b@x.cz" });
        defer gpa.free(text);
        errdefer std.debug.print("U+{X} must be refused\n", .{cp});
        try expectTarget(.email, null, text);
    }
    for (shown) |cp| {
        var enc: [4]u8 = undefined;
        const l = try std.unicode.utf8Encode(cp, &enc);
        const text = try std.mem.concat(gpa, u8, &.{ "a", enc[0..l], "b@x.cz" });
        defer gpa.free(text);
        var want: std.ArrayList(u8) = .empty;
        defer want.deinit(gpa);
        try want.appendSlice(gpa, "mailto:a");
        for (enc[0..l]) |byte| try want.print(gpa, "%{X:0>2}", .{byte});
        try want.appendSlice(gpa, "b@x.cz");
        errdefer std.debug.print("U+{X} must be let in\n", .{cp});
        try expectTarget(.email, want.items, text);
    }
}

test "ipv6Literal: the WHATWG IPv6 parser, both sides (verdicts as ada gives them)" {
    const valid = [_][]const u8{
        "::",                  "::1",         "1::",            "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7::",    "::2:3:4:5:6:7:8",
        "1:2:3:4:5:6:1.2.3.4", "::1.2.3.4",   "::ffff:1.2.3.4", "1::1.2.3.4",      "1:2:3:4:5::1.2.3.4", "0:0:0:0:0:0:0.0.0.0",
        "1:2:3:4:5:6::8",      "ABCD:ef01::", "0001::",         "1:2:3:4:5:6:7:8", "::1.255.255.255",    "::1:2.3.4.5",
    };
    const invalid = [_][]const u8{
        "",                  ":",                    ":1",                    "1:",            "1:::2",             "1::2::3",
        "1:2:3:4:5:6:7:8::", "1:2:3:4:5:6::1.2.3.4", "1:2:3:4:5:6:7:1.2.3.4", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "::1:2:3:4:5:6:7:8",
        "12345::",           "g::",                  "1.2.3.4",               "::1.2.3",       "::1.2.3.4.5",       "::1.2.3.256",
        "::01.2.3.4",        "::1.2.3.04",           "::1..3.4",              "::.1.2.3",      "::1.2.3.4.",        "::1:2.3.4",
        "::1.2:3.4",         "::1.2a3.4",            "1:2:3:4:5:6:7:8:",      "::1:",          "::1%25eth0",        "1:2:3:4:5:6:7:8 ",
    };
    for (valid) |v| try testing.expect(ipv6Literal(v));
    for (invalid) |v| try testing.expect(!ipv6Literal(v));
    const a = testing.allocator;
    for ([_][]const u8{ "http://[1:2:3:4:5:6:1.2.3.4]/", "http://[::1.2.3.4]", "http://[1:2:3:4:5:6:7::]:80" }) |u| {
        const out = (try target(a, .web, u)).?;
        a.free(out);
    }
    for ([_][]const u8{ "http://[1:2:3:4:5:6::1.2.3.4]/", "http://[1:2:3:4:5:6:7:8::]", "http://[::1.2.3.04]" }) |u| try testing.expect((try target(a, .web, u)) == null);
}

test "target: memory running out leaks nothing" {
    const S = struct {
        fn run(gpa: Allocator) !void {
            for ([_]struct { Kind, []const u8 }{ .{ .web, "https://háčky.cz/žlutá?a=b" }, .{ .email, "jiří@háčky.cz" }, .{ .phone, "+420 123 456 789" } }) |x| {
                const t = (try target(gpa, x[0], x[1])).?;
                gpa.free(t);
            }
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, S.run, .{});
}

test {
    _ = @import("fuzz_test.zig");
    _ = @import("ada_oracle_test.zig");
}
