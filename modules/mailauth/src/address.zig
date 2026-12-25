// SPDX-License-Identifier: MIT

//! The domain of the `From` field (RFC 5322 §3.4 with the obsolete forms, groups of RFC 6854).
//! Strict on purpose: a field two readers could take apart differently has no author domain.

const std = @import("std");
const dkim = @import("dkim");
const names = @import("names.zig");

pub const Error = error{
    /// Not an address list.
    Syntax,
    /// No address in it.
    NoAddress,
    /// Addresses in more than one domain.
    SeveralDomains,
    /// An address literal, or a name mail domains do not have.
    InvalidDomain,
    /// A domain that is not ASCII: it needs its A-label form first.
    NonAsciiDomain,
};

/// The one domain of the addresses in `value`, what follows `From:`. It is written to `buf`.
pub fn authorDomain(value: []const u8, buf: *[names.max_len]u8) Error![]const u8 {
    var p: Parser = .{ .s = value };
    return addresses(&p, buf);
}

/// `authorDomain` for internationalized mail: a domain with U-labels comes out in A-labels
/// (RFC 8616 §6). `gpa` is used by the converter; an arena does best.
pub fn authorDomainIdna(gpa: std.mem.Allocator, value: []const u8, buf: *[names.max_len]u8, idna: dkim.ToAscii) (Error || std.mem.Allocator.Error)![]const u8 {
    var p: Parser = .{ .s = value, .gpa = gpa, .idna = idna };
    return addresses(&p, buf) catch |err| if (p.out_of_memory) error.OutOfMemory else err;
}

fn addresses(p: *Parser, buf: *[names.max_len]u8) Error![]const u8 {
    var found: ?usize = null;
    var other: [names.max_len]u8 = undefined;
    var in_group = false;
    while (true) {
        try p.skip();
        const c = p.peek() orelse break;
        switch (c) {
            ',' => {
                p.i += 1;
                continue;
            },
            ';' => {
                if (!in_group) return error.Syntax;
                in_group = false;
                p.i += 1;
                try p.separator(false);
                continue;
            },
            else => {},
        }
        const words = try p.phrase();
        const next = p.peek() orelse return error.Syntax;
        const domain = switch (next) {
            ':' => {
                if (in_group or words == .none) return error.Syntax;
                in_group = true;
                p.i += 1;
                continue;
            },
            '@' => blk: {
                if (words != .dotted) return error.Syntax;
                p.i += 1;
                break :blk try p.domain(if (found == null) buf else &other);
            },
            '<' => blk: {
                p.i += 1;
                try p.route();
                if (try p.phrase() != .dotted or p.peek() != '@') return error.Syntax;
                p.i += 1;
                const d = try p.domain(if (found == null) buf else &other);
                if (p.peek() != '>') return error.Syntax;
                p.i += 1;
                break :blk d;
            },
            else => return error.Syntax,
        };
        try p.separator(in_group);
        if (found) |len| {
            if (!names.eql(buf[0..len], domain)) return error.SeveralDomains;
        } else found = domain.len;
    }
    if (in_group) return error.Syntax;
    return buf[0 .. found orelse return error.NoAddress];
}

/// RFC 5322 atext, and the non-ASCII bytes of RFC 6532.
fn isAtext(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c >= 0x80 or std.mem.findScalar(u8, "!#$%&'*+-/=?^_`{|}~", c) != null;
}

/// Reads structured header fields: comments, folding white space, atoms, quoted strings.
pub const Parser = struct {
    s: []const u8,
    i: usize = 0,
    /// For U-labels in a domain; null refuses them.
    idna: ?dkim.ToAscii = null,
    gpa: std.mem.Allocator = undefined,
    out_of_memory: bool = false,

    pub fn peek(p: *const Parser) ?u8 {
        return if (p.i < p.s.len) p.s[p.i] else null;
    }

    /// Past white space, folds and comments (CFWS).
    pub fn skip(p: *Parser) error{Syntax}!void {
        while (p.peek()) |c| switch (c) {
            ' ', '\t' => p.i += 1,
            '\r' => try p.fold(),
            '(' => try p.comment(),
            else => return,
        };
    }

    /// A CRLF with white space after it, or at the very end.
    fn fold(p: *Parser) error{Syntax}!void {
        const s = p.s[p.i..];
        if (s.len < 2 or s[1] != '\n') return error.Syntax;
        if (s.len > 2 and s[2] != ' ' and s[2] != '\t') return error.Syntax;
        p.i += 2;
    }

    fn comment(p: *Parser) error{Syntax}!void {
        var depth: usize = 0;
        while (p.peek()) |c| {
            switch (c) {
                '(' => depth += 1,
                ')' => depth -= 1,
                '\\' => {
                    p.i += 1;
                    if (!isText(p.peek() orelse return error.Syntax)) return error.Syntax;
                },
                '\r' => {
                    try p.fold();
                    continue;
                },
                else => if (!isText(c)) return error.Syntax,
            }
            p.i += 1;
            if (depth == 0) return;
        }
        return error.Syntax;
    }

    fn isText(c: u8) bool {
        return c == '\t' or (c >= 0x20 and c != 0x7f);
    }

    /// A quoted string at `"`. With `out` its content is written there: true when it fits.
    pub fn quoted(p: *Parser, out: ?*std.Io.Writer) error{Syntax}!bool {
        p.i += 1;
        var fits = true;
        while (p.peek()) |c| {
            var ch = c;
            switch (c) {
                '"' => {
                    p.i += 1;
                    return fits;
                },
                '\r' => {
                    try p.fold();
                    continue;
                },
                '\\' => {
                    p.i += 1;
                    ch = p.peek() orelse return error.Syntax;
                    if (!isText(ch)) return error.Syntax;
                },
                else => if (!isText(c)) return error.Syntax,
            }
            if (out) |w| w.writeByte(ch) catch {
                fits = false;
            };
            p.i += 1;
        }
        return error.Syntax;
    }

    const Words = enum {
        none,
        /// Words joined by single dots: may be a local part.
        dotted,
        /// Only a display name.
        phrase,
    };

    fn phrase(p: *Parser) error{Syntax}!Words {
        var kind: Words = .none;
        var after_dot = true;
        while (true) {
            try p.skip();
            const c = p.peek() orelse break;
            if (c == '.') {
                if (after_dot) kind = .phrase;
                after_dot = true;
                p.i += 1;
                if (kind == .none) kind = .phrase;
                continue;
            }
            if (c == '"') {
                _ = try p.quoted(null);
            } else if (isAtext(c)) {
                while (p.peek()) |a| {
                    if (!isAtext(a)) break;
                    p.i += 1;
                }
            } else break;
            kind = switch (kind) {
                .none => .dotted,
                .dotted => if (after_dot) .dotted else .phrase,
                .phrase => .phrase,
            };
            after_dot = false;
        }
        if (kind == .dotted and after_dot) return .phrase; // "a.@b"
        return kind;
    }

    /// The obsolete `@relay,@relay:` in front of an address.
    fn route(p: *Parser) Error!void {
        try p.skip();
        if (p.peek() != '@') return;
        var buf: [names.max_len]u8 = undefined;
        while (true) {
            try p.skip();
            switch (p.peek() orelse return error.Syntax) {
                ',' => p.i += 1,
                '@' => {
                    p.i += 1;
                    _ = try p.domain(&buf);
                },
                ':' => {
                    p.i += 1;
                    return;
                },
                else => return error.Syntax,
            }
        }
    }

    fn domain(p: *Parser, buf: *[names.max_len]u8) Error![]const u8 {
        var raw: [1024]u8 = undefined;
        var n: usize = 0;
        var need_label = true;
        var ascii = true;
        while (true) {
            try p.skip();
            const c = p.peek() orelse break;
            if (c == '[') return error.InvalidDomain;
            if (c == '.') {
                if (need_label or n == raw.len) return error.InvalidDomain;
                need_label = true;
                raw[n] = '.';
                n += 1;
                p.i += 1;
                continue;
            }
            if (!isAtext(c)) break;
            if (!need_label) return error.Syntax;
            need_label = false;
            while (p.peek()) |a| {
                if (!isAtext(a)) break;
                if (a >= 0x80) {
                    if (p.idna == null) return error.NonAsciiDomain;
                    ascii = false;
                }
                if (n == raw.len) return error.InvalidDomain;
                raw[n] = a;
                n += 1;
                p.i += 1;
            }
        }
        // a root dot is no part of an address, but nobody reads it in another way
        var name: []const u8 = names.withoutRoot(raw[0..n]);
        if (!ascii) {
            if (!std.unicode.utf8ValidateSlice(name)) return error.InvalidDomain;
            name = names.withoutRoot(p.idna.?(p.gpa, name) catch |err| {
                p.out_of_memory = err == error.OutOfMemory;
                return error.InvalidDomain;
            });
        }
        if (!names.isDomain(name)) return error.InvalidDomain;
        @memcpy(buf[0..name.len], name);
        return buf[0..name.len];
    }

    /// After an address: a comma, the end of the group, or the end.
    fn separator(p: *Parser, in_group: bool) error{Syntax}!void {
        try p.skip();
        switch (p.peek() orelse return) {
            ',' => p.i += 1,
            ';' => if (!in_group) return error.Syntax,
            else => return error.Syntax,
        }
    }
};

const testing = std.testing;

test "the author domain" {
    var buf: [names.max_len]u8 = undefined;
    for ([_][2][]const u8{
        .{ " joe@example.com", "example.com" },
        .{ " Joe Q. Public <john.q.public@Example.com>\r\n", "Example.com" },
        .{ "\"Giant; \\\"Big\\\" Box\" <sysservices@example.net>", "example.net" },
        .{ "\"a@evil.example\" <b@good.example>", "good.example" },
        .{ "a@evil.example (comment <x@y.example>)", "evil.example" },
        .{ "Pete(A nice \\) chap) <pete(his account)@silly.test(his host)>", "silly.test" },
        .{ "Mary Smith <@node.test,@other.test:mary@example.net>", "example.net" },
        .{ "\"q b\".x@example.org", "example.org" },
        .{ "a@example . com", "example.com" },
        .{ "a@example.com.", "example.com" },
        .{ "a@example.com,\r\n b@EXAMPLE.com", "example.com" },
        .{ "Undisclosed: a@example.com, B <b@example.com>;", "example.com" },
        .{ ", a@example.com ,,", "example.com" },
        .{ "=?utf-8?Q?a=40b.example?= <c@d.example>", "d.example" },
        .{ "\xc5\xbd <z@d.example>", "d.example" },
        .{ "a@_x.example", "_x.example" },
    }) |c| try testing.expectEqualStrings(c[1], authorDomain(c[0], &buf) catch |err| {
        std.debug.print("{s}: {t}\n", .{ c[0], err });
        return err;
    });
    const Case = struct { in: []const u8, want: Error };
    for ([_]Case{
        .{ .in = "", .want = error.NoAddress },
        .{ .in = " (nobody)", .want = error.NoAddress },
        .{ .in = "Undisclosed:;", .want = error.NoAddress },
        .{ .in = "a@b.example, c@d.example", .want = error.SeveralDomains },
        .{ .in = "g: a@b.example; <c@d.example>", .want = error.Syntax },
        .{ .in = "g: a@b.example;, <c@d.example>", .want = error.SeveralDomains },
        .{ .in = "a@b.example <c@d.example>", .want = error.Syntax },
        .{ .in = "<a@b.example> <c@d.example>", .want = error.Syntax },
        .{ .in = "<a@b.example>, x", .want = error.Syntax },
        .{ .in = "a b@c.example", .want = error.Syntax },
        .{ .in = "a..b@c.example", .want = error.Syntax },
        .{ .in = "a.@c.example", .want = error.Syntax },
        .{ .in = ".a@c.example", .want = error.Syntax },
        .{ .in = "@c.example", .want = error.Syntax },
        .{ .in = "<@c.example>", .want = error.Syntax },
        .{ .in = "<a@b.example", .want = error.Syntax },
        .{ .in = "a@b.example>", .want = error.Syntax },
        .{ .in = "a@b c.example", .want = error.Syntax },
        .{ .in = "a@b@c.example", .want = error.Syntax },
        .{ .in = "\"a@b.example", .want = error.Syntax },
        .{ .in = "(a@b.example", .want = error.Syntax },
        .{ .in = "a@b.example\r\nX: y", .want = error.Syntax },
        .{ .in = "a@b.example\n", .want = error.Syntax },
        .{ .in = "a\x00@b.example", .want = error.Syntax },
        .{ .in = "g: h: a@b.example;;", .want = error.Syntax },
        .{ .in = "g: a@b.example", .want = error.Syntax },
        .{ .in = "a@b.example;", .want = error.Syntax },
        .{ .in = "a@[192.0.2.1]", .want = error.InvalidDomain },
        .{ .in = "a@", .want = error.InvalidDomain },
        .{ .in = "a@b..example", .want = error.InvalidDomain },
        .{ .in = "a@b*.example", .want = error.InvalidDomain },
        .{ .in = "a@\xc5\xbe.example", .want = error.NonAsciiDomain },
    }) |c| testing.expectError(c.want, authorDomain(c.in, &buf)) catch |err| {
        std.debug.print("{s}\n", .{c.in});
        return err;
    };
}
