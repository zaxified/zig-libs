// SPDX-License-Identifier: MIT

//! What a request for an IP tunnel may be limited to (RFC 9484 section 4.6), and the URI Template that carries it
//! (section 3): a target, which is every host, one prefix or one name, and a protocol, which is every one or one
//! number. The template has the variables `target` and `ipproto`, each once at the most; a request without one of
//! them asks for no limit of that kind.

const std = @import("std");
const netaddr = @import("netaddr");

/// The longest name of a host (RFC 1035 section 2.3.4).
pub const max_name = 253;

/// The path a proxy serves at when a client knows only its host and port (section 3).
pub const default_path = "/.well-known/masque/ip/{target}/{ipproto}/";

pub const Target = union(enum) {
    /// "*": whatever the proxy lets the client reach.
    any,
    /// One address is a prefix of its full length. The bits behind the prefix are zero.
    prefix: netaddr.Prefix,
    /// A name of a host, without a dot at its end. Borrowed.
    name: []const u8,
};

pub const ScopeError = error{
    /// Not "*", not an address or a prefix with nothing set behind it, and not a name of a host.
    InvalidTarget,
    /// Not "*" and not a number up to 255.
    InvalidProtocol,
};

pub const Scope = struct {
    target: Target = .any,
    /// The one protocol asked for; null for every one.
    protocol: ?u8 = null,

    /// From the two values as a request has them once their percent-encoding is undone (Figure 6). The name of a
    /// host is borrowed from `target`.
    pub fn parse(target: []const u8, ipproto: []const u8) ScopeError!Scope {
        return .{ .target = try parseTarget(target), .protocol = try parseProtocol(ipproto) };
    }

    /// True when a packet to `ip` of `protocol` is within what was asked for. ICMP is within every limit on
    /// protocols; a name limits nothing here, because what it stands for is the proxy's to find out.
    pub fn holds(s: Scope, ip: netaddr.Ip, protocol: u8) bool {
        switch (s.target) {
            .any, .name => {},
            .prefix => |p| if (!p.contains(ip)) return false,
        }
        const wanted = s.protocol orelse return true;
        const icmp: u8 = if (ip == .v6) 58 else 1;
        return protocol == wanted or protocol == icmp;
    }
};

pub fn parseTarget(text: []const u8) ScopeError!Target {
    if (std.mem.eql(u8, text, "*")) return .any;
    if (std.mem.findScalar(u8, text, '/')) |slash| {
        const ip = netaddr.parseIp(text[0..slash]) orelse return error.InvalidTarget;
        const digits = text[slash + 1 ..];
        // Figure 6: one or two digits for IPv4, one to three for IPv6.
        if (digits.len == 0 or digits.len > @as(usize, if (ip == .v6) 3 else 2)) return error.InvalidTarget;
        for (digits) |c| if (!std.ascii.isDigit(c)) return error.InvalidTarget;
        const bits = std.fmt.parseInt(u8, digits, 10) catch return error.InvalidTarget;
        if (bits > ip.bitLen()) return error.InvalidTarget;
        const prefix: netaddr.Prefix = .{ .addr = ip, .bits = bits };
        if (!prefix.masked().addr.eql(ip)) return error.InvalidTarget;
        return .{ .prefix = prefix };
    }
    if (netaddr.parseIp(text)) |ip| return .{ .prefix = .{ .addr = ip, .bits = ip.bitLen() } };
    return .{ .name = try parseName(text) };
}

/// A name of a host: labels of letters, digits, "-" and "_", 63 octets each and 253 together; one dot at the end
/// is dropped. A name whose last label is a number, decimal or "0x" and hexadecimal, is refused: resolvers built on
/// `inet_aton` read "127.1" and "0x7f.1" as addresses.
fn parseName(text: []const u8) ScopeError![]const u8 {
    const name = if (text.len != 0 and text[text.len - 1] == '.') text[0 .. text.len - 1] else text;
    if (name.len == 0 or name.len > max_name) return error.InvalidTarget;
    var labels = std.mem.splitScalar(u8, name, '.');
    var last: []const u8 = "";
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidTarget;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.InvalidTarget;
        last = label;
    }
    if (looksNumeric(last)) return error.InvalidTarget;
    return name;
}

fn looksNumeric(label: []const u8) bool {
    // "0x" alone too: an `inet_aton` of old reads it as 0.
    if (label.len >= 2 and label[0] == '0' and (label[1] == 'x' or label[1] == 'X')) {
        for (label[2..]) |c| if (!std.ascii.isHex(c)) return false;
        return true;
    }
    for (label) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

pub fn parseProtocol(text: []const u8) ScopeError!?u8 {
    if (std.mem.eql(u8, text, "*")) return null;
    if (text.len == 0 or text.len > 3) return error.InvalidProtocol;
    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidProtocol;
    return std.fmt.parseInt(u8, text, 10) catch error.InvalidProtocol;
}

const Variable = enum { target, ipproto };

fn variableOf(name: []const u8) ?Variable {
    return std.meta.stringToEnum(Variable, name);
}

/// One `{…}` of a template: the operator, and the names between the braces.
const Expression = struct {
    operator: enum { simple, query, continuation },
    names: []const u8,

    /// What stands in front of the first value, and between two.
    fn first(e: Expression) []const u8 {
        return switch (e.operator) {
            .simple => "",
            .query => "?",
            .continuation => "&",
        };
    }

    fn between(e: Expression) []const u8 {
        return if (e.operator == .simple) "," else "&";
    }
};

const Part = union(enum) { literal: []const u8, expression: Expression };

/// The parts of a template that `Template.parse` has checked, one after another.
const Parts = struct {
    rest: []const u8,

    fn next(p: *Parts) ?Part {
        if (p.rest.len == 0) return null;
        if (p.rest[0] != '{') {
            const end = std.mem.findScalar(u8, p.rest, '{') orelse p.rest.len;
            defer p.rest = p.rest[end..];
            return .{ .literal = p.rest[0..end] };
        }
        const end = std.mem.findScalar(u8, p.rest, '}').?;
        const names = p.rest[1..end];
        p.rest = p.rest[end + 1 ..];
        return .{ .expression = switch (names[0]) {
            '?' => .{ .operator = .query, .names = names[1..] },
            '&' => .{ .operator = .continuation, .names = names[1..] },
            else => .{ .operator = .simple, .names = names },
        } };
    }
};

pub const MatchError = ScopeError || error{
    /// The request is for another path: not this template's.
    NoMatch,
    /// A value with a percent-encoding that is cut or not hexadecimal, or longer than a target or a protocol can be.
    InvalidEncoding,
};

/// A URI Template (RFC 6570) as RFC 9484 section 3 allows it: of level 3 at the most, with `target` and `ipproto`
/// each once at the most, in its path or its query. `{var}`, `{a,b}`, `{?a,b}` and `{&a,b}` are what it may hold;
/// a variable of another name is one that has no value, and expands to nothing. A name is letters, digits and
/// "_" (no "." and no percent-encoding, which RFC 6570 would take). Outside an expression stands what RFC 6570
/// lets a literal be, of the octets of ASCII.
pub const Template = struct {
    /// Borrowed.
    text: []const u8,
    /// Where the path begins: 0 for a template without an origin.
    path_at: usize,

    /// A template in absolute form, as a client is configured with: "https://proxy.example/vpn{?target,ipproto}".
    pub fn parse(text: []const u8) error{InvalidTemplate}!Template {
        const scheme_end = std.mem.find(u8, text, "://") orelse return error.InvalidTemplate;
        const scheme = text[0..scheme_end];
        if (!std.ascii.eqlIgnoreCase(scheme, "https") and !std.ascii.eqlIgnoreCase(scheme, "http")) return error.InvalidTemplate;
        const authority_at = scheme_end + 3;
        const path_at = std.mem.findScalarPos(u8, text, authority_at, '/') orelse return error.InvalidTemplate;
        const authority = text[authority_at..path_at];
        if (authority.len == 0) return error.InvalidTemplate;
        // No variable in it (section 3), and nothing that ends it early or that no URI holds.
        for (authority) |c| if (!literal(c) or c == '%' or c == '?' or c == '#') return error.InvalidTemplate;
        try check(text[path_at..]);
        return .{ .text = text, .path_at = path_at };
    }

    /// True for a template of the scheme "https". RFC 9484 section 4 wants TLS or QUIC under a tunnel, or what
    /// protects as well as they do.
    pub fn encrypted(t: Template) bool {
        return t.path_at > 8 and std.ascii.eqlIgnoreCase(t.text[0..8], "https://");
    }

    /// What RFC 6570 section 2.1 lets stand in a template outside an expression, of the octets a URI has: not a
    /// space or a control, and none of `"`, `'`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|`, `}`.
    fn literal(c: u8) bool {
        return switch (c) {
            0x21...0x7e => std.mem.findScalar(u8, "\"'<>\\^`{|}", c) == null,
            else => false,
        };
    }

    /// The path and the query of a template alone, as a proxy names where it serves: `default_path`.
    pub fn parsePath(text: []const u8) error{InvalidTemplate}!Template {
        try check(text);
        return .{ .text = text, .path_at = 0 };
    }

    /// The rules of section 3 for the path and the query.
    fn check(path: []const u8) error{InvalidTemplate}!void {
        if (path.len == 0 or path[0] != '/') return error.InvalidTemplate;
        var seen = [_]u8{ 0, 0 };
        var i: usize = 0;
        while (i < path.len) : (i += 1) {
            const c = path[i];
            if (c != '{') {
                // No fragment: nothing of it is sent, and a variable in it is against the rules.
                if (!literal(c) or c == '#') return error.InvalidTemplate;
                // A "%" begins an encoded octet and nothing else.
                if (c == '%' and (path.len - i < 3 or !std.ascii.isHex(path[i + 1]) or !std.ascii.isHex(path[i + 2]))) return error.InvalidTemplate;
                continue;
            }
            const end = std.mem.findScalarPos(u8, path, i, '}') orelse return error.InvalidTemplate;
            var names = path[i + 1 .. end];
            // "+", "#", ".", "/" and ";" are the operators section 3 refuses; the rest are not of level 3.
            if (names.len != 0 and (names[0] == '?' or names[0] == '&')) names = names[1..];
            if (names.len == 0) return error.InvalidTemplate;
            var list = std.mem.splitScalar(u8, names, ',');
            while (list.next()) |name| {
                if (name.len == 0) return error.InvalidTemplate;
                // A prefix (":3") and an explode ("*") are of level 4.
                for (name) |n| if (!std.ascii.isAlphanumeric(n) and n != '_') return error.InvalidTemplate;
                if (variableOf(name)) |v| seen[@backingInt(v)] += 1;
            }
            i = end;
        }
        if (seen[0] > 1 or seen[1] > 1) return error.InvalidTemplate;
    }

    /// The scheme and the authority; empty for a template without them.
    pub fn origin(t: Template) []const u8 {
        return t.text[0..t.path_at];
    }

    /// True when `match` reads back what `expand` writes, whatever the scope. False for a template in which text
    /// that a value could hold follows a variable directly ("/{target}x/{ipproto}", "/{target}{ipproto}"): where
    /// the value ends cannot be told there, and `match` finds no request to be such a template's. The same holds
    /// for one whose expansion ends with its only "?": a server gives such a request as one without a query. A
    /// client may be given either; a proxy cannot serve them.
    pub fn readable(t: Template) bool {
        var after_value = false;
        var query_begun = false;
        var ends_with_its_only_mark = false;
        var parts: Parts = .{ .rest = t.text[t.path_at..] };
        while (parts.next()) |part| switch (part) {
            .literal => |text| {
                if (after_value and inValue(text[0])) return false;
                after_value = false;
                ends_with_its_only_mark = false;
                if (!query_begun) if (std.mem.findScalar(u8, text, '?')) |at| {
                    query_begun = true;
                    ends_with_its_only_mark = at == text.len - 1;
                };
            },
            .expression => |e| {
                var first_known = true;
                var names = std.mem.splitScalar(u8, e.names, ',');
                while (names.next()) |name| {
                    if (variableOf(name) == null) continue;
                    // The values of one expression have "," or "&" between them; "?" and "&" stand in front.
                    if (first_known and after_value and e.operator == .simple) return false;
                    first_known = false;
                    after_value = true;
                    ends_with_its_only_mark = false;
                    if (e.operator == .query) query_begun = true;
                }
            },
        };
        return !ends_with_its_only_mark;
    }

    /// The URL of the request for `scope` (the path and the query alone, for a template without an origin), in
    /// `out`. A wildcard is written "*", as the examples of the RFC have it; of an address and a name everything
    /// but letters, digits, "-", ".", "_" and "~" is percent-encoded, the colons of IPv6 and the slash in front of
    /// a prefix's length among it (section 4.6).
    pub fn expand(t: Template, out: []u8, scope: Scope) error{NoSpaceLeft}![]u8 {
        var w: std.Io.Writer = .fixed(out);
        t.write(&w, scope) catch return error.NoSpaceLeft;
        return w.buffered();
    }

    fn write(t: Template, w: *std.Io.Writer, scope: Scope) std.Io.Writer.Error!void {
        try w.writeAll(t.origin());
        var parts: Parts = .{ .rest = t.text[t.path_at..] };
        while (parts.next()) |part| switch (part) {
            .literal => |text| try w.writeAll(text),
            .expression => |e| {
                var written = false;
                var names = std.mem.splitScalar(u8, e.names, ',');
                while (names.next()) |name| {
                    const v = variableOf(name) orelse continue;
                    try w.writeAll(if (written) e.between() else e.first());
                    written = true;
                    if (e.operator != .simple) try w.print("{s}=", .{name});
                    switch (v) {
                        .target => try writeTarget(w, scope.target),
                        .ipproto => if (scope.protocol) |p| try w.print("{d}", .{p}) else try w.writeByte('*'),
                    }
                }
            },
        };
    }

    fn writeTarget(w: *std.Io.Writer, target: Target) std.Io.Writer.Error!void {
        var ip_buf: [netaddr.max_ip_text_len]u8 = undefined;
        switch (target) {
            .any => try w.writeByte('*'),
            .name => |name| try writeEncoded(w, name),
            .prefix => |p| {
                try writeEncoded(w, netaddr.formatIp(p.addr, &ip_buf));
                if (p.bits < p.width()) try w.print("%2F{d}", .{p.bits});
            },
        }
    }

    fn writeEncoded(w: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
        for (text) |c| {
            if (unreserved(c)) try w.writeByte(c) else try w.print("%{X:0>2}", .{c});
        }
    }

    /// The scope out of the path and the query of a request (`path`, then "?" and `query` when there is one), which
    /// has to be this template's expansion: what the template has outside its variables octet for octet and in
    /// its order, and a value where a variable stands, in whichever percent-encoding the client chose (a colon
    /// as it is, or "%3A"). A variable the template does not have is a wildcard. A name of a host is copied into
    /// `name_buf`, and the scope borrows it.
    pub fn match(t: Template, path: []const u8, query: []const u8, name_buf: *[max_name + 1]u8) MatchError!Scope {
        var in: Input = .{ .path = path, .query = query };
        var target: ?[]const u8 = null;
        var protocol: ?[]const u8 = null;
        var parts: Parts = .{ .rest = t.text[t.path_at..] };
        while (parts.next()) |part| switch (part) {
            .literal => |text| if (!in.take(text)) return error.NoMatch,
            .expression => |e| {
                var taken = false;
                var names = std.mem.splitScalar(u8, e.names, ',');
                while (names.next()) |name| {
                    const v = variableOf(name) orelse continue;
                    if (!in.take(if (taken) e.between() else e.first())) return error.NoMatch;
                    taken = true;
                    if (e.operator != .simple) if (!in.take(name) or !in.take("=")) return error.NoMatch;
                    const value = in.value();
                    // Section 3: a value is never empty; "*" stands for none.
                    if (value.len == 0) return error.NoMatch;
                    switch (v) {
                        .target => target = value,
                        .ipproto => protocol = value,
                    }
                }
            },
        };
        if (!in.atEnd()) return error.NoMatch;
        var scope: Scope = .{};
        if (protocol) |text| {
            var buf: [3]u8 = undefined;
            scope.protocol = try parseProtocol(decode(&buf, text) catch |err| return switch (err) {
                error.TooLong => error.InvalidProtocol,
                error.InvalidEncoding => error.InvalidEncoding,
            });
        }
        if (target) |text| {
            scope.target = try parseTarget(decode(name_buf, text) catch |err| return switch (err) {
                error.TooLong => error.InvalidTarget,
                error.InvalidEncoding => error.InvalidEncoding,
            });
        }
        return scope;
    }
};

/// A path and a query read as one text with "?" between them, without joining them.
const Input = struct {
    path: []const u8,
    query: []const u8,
    at: usize = 0,

    fn len(in: *const Input) usize {
        return in.path.len + (if (in.query.len != 0) in.query.len + 1 else 0);
    }

    fn byte(in: *const Input, i: usize) u8 {
        if (i < in.path.len) return in.path[i];
        return if (i == in.path.len) '?' else in.query[i - in.path.len - 1];
    }

    fn atEnd(in: *const Input) bool {
        return in.at == in.len();
    }

    fn take(in: *Input, text: []const u8) bool {
        if (in.len() - in.at < text.len) return false;
        for (text, 0..) |c, i| if (in.byte(in.at + i) != c) return false;
        in.at += text.len;
        return true;
    }

    /// The longest run of what a value expands to; it lies in the path or in the query, never across both.
    fn value(in: *Input) []const u8 {
        const start = in.at;
        while (in.at < in.len()) : (in.at += 1) {
            if (!inValue(in.byte(in.at))) break;
        }
        if (in.at == start) return "";
        return if (start < in.path.len) in.path[start..in.at] else in.query[start - in.path.len - 1 .. in.at - in.path.len - 1];
    }
};

/// RFC 3986 section 2.3.
fn unreserved(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '.' or c == '_' or c == '~';
}

/// What a value of a request may hold: what `expand` writes, and a colon that was not encoded, which can stand for
/// nothing else in a value.
fn inValue(c: u8) bool {
    return unreserved(c) or c == '%' or c == ':' or c == '*';
}

/// `text` with its percent-encoding undone, in `out`.
fn decode(out: []u8, text: []const u8) error{ TooLong, InvalidEncoding }![]u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < text.len) : (i += 1) {
        if (n == out.len) return error.TooLong;
        if (text[i] != '%') {
            out[n] = text[i];
        } else {
            if (text.len - i < 3) return error.InvalidEncoding;
            const high = std.fmt.charToDigit(text[i + 1], 16) catch return error.InvalidEncoding;
            const low = std.fmt.charToDigit(text[i + 2], 16) catch return error.InvalidEncoding;
            out[n] = high << 4 | low;
            i += 2;
        }
        n += 1;
    }
    return out[0..n];
}

const testing = std.testing;

fn pfx(text: []const u8) netaddr.Prefix {
    return netaddr.parsePrefix(text).?;
}

test "a target is a wildcard, an address, a prefix with nothing behind it, or a name" {
    try testing.expectEqual(Target.any, try parseTarget("*"));
    try testing.expect((try parseTarget("192.0.2.7")).prefix.eql(pfx("192.0.2.7/32")));
    try testing.expect((try parseTarget("192.0.2.0/24")).prefix.eql(pfx("192.0.2.0/24")));
    try testing.expect((try parseTarget("0.0.0.0/0")).prefix.eql(pfx("0.0.0.0/0")));
    try testing.expect((try parseTarget("192.0.2.7/32")).prefix.eql(pfx("192.0.2.7/32")));
    try testing.expect((try parseTarget("2001:db8::42")).prefix.eql(pfx("2001:db8::42/128")));
    try testing.expect((try parseTarget("2001:db8::/32")).prefix.eql(pfx("2001:db8::/32")));
    try testing.expect((try parseTarget("2001:db8::42/128")).prefix.eql(pfx("2001:db8::42/128")));
    try testing.expectEqualStrings("vpn.example", (try parseTarget("vpn.example")).name);
    try testing.expectEqualStrings("vpn.example", (try parseTarget("vpn.example.")).name);
    try testing.expectEqualStrings("a_b-c", (try parseTarget("a_b-c")).name);
    // A last label that begins like a hexadecimal number and is none.
    try testing.expectEqualStrings("host.0xzz", (try parseTarget("host.0xzz")).name);

    // Bits behind the prefix, a length beyond the family's, more digits than Figure 6 has, no digits, signs.
    for ([_][]const u8{
        "192.0.2.7/24",   "192.0.2.0/33",   "192.0.2.0/024",   "192.0.2.0/", "192.0.2.0/+8", "192.0.2.0/2x",
        "2001:db8::1/64", "2001:db8::/129", "2001:db8::/0064", "/24",        "example/24",   "192.0.2.0/24/8",
        // No name: empty, a label that is empty or too long, a sign no name has, a zone, and what `inet_aton` reads
        // as an address.
        "",               ".",              "a..b",            "a b",        "fe80::1%eth0", "127.1",
        "0x7f.1",         "2130706433",     "exa$mple",        "**",
        // A length with a sign or an underscore, which a reader of numbers would take; a last label that is
        // hexadecimal in either case, or "0x" and nothing.
                "10.0.0.0/+8",  "2001:db8::/3_2",
        "host.0x7f",      "host.0X7F",      "host.0x",
    }) |text| {
        errdefer std.debug.print("  {s}\n", .{text});
        try testing.expectError(error.InvalidTarget, parseTarget(text));
    }
    const label: [64]u8 = @splat('a');
    try testing.expectError(error.InvalidTarget, parseTarget(&label));
    try testing.expectEqualStrings(label[0..63], (try parseTarget(label[0..63])).name);
    // 253 octets are a name, 254 are not; a dot at the end does not count.
    var long: [255]u8 = undefined;
    for (&long, 0..) |*c, i| c.* = if (i % 2 == 1) '.' else 'a';
    try testing.expectEqual(253, (try parseTarget(long[0..253])).name.len);
    try testing.expectEqual(253, (try parseTarget(long[0..254])).name.len);
    try testing.expectError(error.InvalidTarget, parseTarget(long[0..255]));
}

test "a protocol is a wildcard or a number up to 255 in three digits at the most" {
    try testing.expectEqual(null, try parseProtocol("*"));
    try testing.expectEqual(0, (try parseProtocol("0")).?);
    try testing.expectEqual(17, (try parseProtocol("17")).?);
    try testing.expectEqual(17, (try parseProtocol("017")).?);
    try testing.expectEqual(255, (try parseProtocol("255")).?);
    for ([_][]const u8{ "", "256", "999", "0017", "+7", "-1", "1x", "tcp", "**", " 6" }) |text| {
        errdefer std.debug.print("  {s}\n", .{text});
        try testing.expectError(error.InvalidProtocol, parseProtocol(text));
    }
    const s = try Scope.parse("192.0.2.0/24", "6");
    try testing.expect(s.target.prefix.eql(pfx("192.0.2.0/24")));
    try testing.expectEqual(6, s.protocol.?);
    try testing.expectError(error.InvalidTarget, Scope.parse("", "6"));
    try testing.expectError(error.InvalidProtocol, Scope.parse("*", "x"));
}

test "a scope holds a packet by its target and its protocol, and ICMP of the family in any case" {
    const v4: netaddr.Ip = .{ .v4 = .{ 192, 0, 2, 7 } };
    const v6 = netaddr.parseIp("2001:db8::7").?;
    const all: Scope = .{};
    try testing.expect(all.holds(v4, 6) and all.holds(v6, 255));
    const net: Scope = .{ .target = .{ .prefix = pfx("192.0.2.0/24") } };
    try testing.expect(net.holds(v4, 6));
    try testing.expect(!net.holds(.{ .v4 = .{ 192, 0, 3, 7 } }, 6));
    try testing.expect(!net.holds(v6, 6));
    const udp: Scope = .{ .protocol = 17 };
    try testing.expect(udp.holds(v4, 17) and udp.holds(v6, 17));
    try testing.expect(!udp.holds(v4, 6) and !udp.holds(v6, 6));
    try testing.expect(udp.holds(v4, 1) and udp.holds(v6, 58));
    try testing.expect(!udp.holds(v4, 58) and !udp.holds(v6, 1));
    const both: Scope = .{ .target = .{ .prefix = pfx("192.0.2.0/24") }, .protocol = 17 };
    try testing.expect(both.holds(v4, 17) and both.holds(v4, 1));
    try testing.expect(!both.holds(.{ .v4 = .{ 192, 0, 3, 7 } }, 1));
    // A name limits nothing by itself.
    const named: Scope = .{ .target = .{ .name = "vpn.example" } };
    try testing.expect(named.holds(v4, 6) and named.holds(v6, 6));
}

test "the four templates of RFC 9484 Figure 1 are taken, expanded as its Figures 2 and 4 have them, and read back" {
    var out: [256]u8 = undefined;
    var name_buf: [max_name + 1]u8 = undefined;
    const Case = struct { template: []const u8, any: []const u8, limited: []const u8 };
    const limited: Scope = .{ .target = .{ .prefix = pfx("2001:db8::/32") }, .protocol = 17 };
    for ([_]Case{
        .{
            .template = "https://example.org/.well-known/masque/ip/{target}/{ipproto}/",
            .any = "https://example.org/.well-known/masque/ip/*/*/",
            .limited = "https://example.org/.well-known/masque/ip/2001%3Adb8%3A%3A%2F32/17/",
        },
        .{
            .template = "https://proxy.example.org:4443/masque/ip?t={target}&i={ipproto}",
            .any = "https://proxy.example.org:4443/masque/ip?t=*&i=*",
            .limited = "https://proxy.example.org:4443/masque/ip?t=2001%3Adb8%3A%3A%2F32&i=17",
        },
        .{
            .template = "https://proxy.example.org:4443/masque/ip{?target,ipproto}",
            .any = "https://proxy.example.org:4443/masque/ip?target=*&ipproto=*",
            .limited = "https://proxy.example.org:4443/masque/ip?target=2001%3Adb8%3A%3A%2F32&ipproto=17",
        },
        .{
            .template = "https://masque.example.org/?user=bob",
            .any = "https://masque.example.org/?user=bob",
            .limited = "https://masque.example.org/?user=bob",
        },
    }, 0..) |case, i| {
        errdefer std.debug.print("  {s}\n", .{case.template});
        const t: Template = try .parse(case.template);
        try testing.expect(t.readable());
        try testing.expectEqualStrings(case.any, try t.expand(&out, .{}));
        try testing.expectEqualStrings(case.limited, try t.expand(&out, limited));
        // Read back from the path and the query, as a server hands them over.
        const url = try t.expand(&out, limited);
        const rest = url[t.path_at..];
        const mark = std.mem.findScalar(u8, rest, '?');
        const path = if (mark) |at| rest[0..at] else rest;
        const query = if (mark) |at| rest[at + 1 ..] else "";
        const back = try t.match(path, query, &name_buf);
        if (i == 3) {
            // The template has no variable: every request for it is one without limits.
            try testing.expectEqual(Target.any, back.target);
            try testing.expectEqual(null, back.protocol);
        } else {
            try testing.expect(back.target.prefix.eql(pfx("2001:db8::/32")));
            try testing.expectEqual(17, back.protocol.?);
        }
    }
    try testing.expectEqualStrings("/.well-known/masque/ip/*/*/", try (try Template.parsePath(default_path)).expand(&out, .{}));
}

test "what a target expands to: one address without a length, a name with its odd octets encoded" {
    var out: [128]u8 = undefined;
    const t: Template = try .parsePath("/ip/{target}/{ipproto}");
    try testing.expectEqualStrings("/ip/192.0.2.7/*", try t.expand(&out, .{ .target = .{ .prefix = pfx("192.0.2.7/32") } }));
    try testing.expectEqualStrings("/ip/192.0.2.0%2F24/6", try t.expand(&out, .{ .target = .{ .prefix = pfx("192.0.2.0/24") }, .protocol = 6 }));
    try testing.expectEqualStrings("/ip/2001%3Adb8%3A%3A42/0", try t.expand(&out, .{ .target = .{ .prefix = pfx("2001:db8::42/128") }, .protocol = 0 }));
    try testing.expectEqualStrings("/ip/0.0.0.0%2F0/255", try t.expand(&out, .{ .target = .{ .prefix = pfx("0.0.0.0/0") }, .protocol = 255 }));
    try testing.expectEqualStrings("/ip/vpn.example/*", try t.expand(&out, .{ .target = .{ .name = "vpn.example" } }));
    // Every sign a name may have is written as it is.
    try testing.expectEqualStrings("/ip/a_b-c.example/*", try t.expand(&out, .{ .target = .{ .name = "a_b-c.example" } }));
    // Never a name by the rules, and still written so that it cannot change the path.
    try testing.expectEqualStrings("/ip/a%2Fb%3Fc/*", try t.expand(&out, .{ .target = .{ .name = "a/b?c" } }));
    try testing.expectError(error.NoSpaceLeft, t.expand(out[0..14], .{ .target = .{ .prefix = pfx("192.0.2.7/32") } }));
    try testing.expectEqual(15, (try t.expand(out[0..15], .{ .target = .{ .prefix = pfx("192.0.2.7/32") } })).len);
    // An unknown variable expands to nothing, with its separators.
    const other: Template = try .parsePath("/ip/{user}/{target}{?token,ipproto}");
    try testing.expectEqualStrings("/ip//*?ipproto=*", try other.expand(&out, .{}));
}

test "a request is read to the octet: wildcards plain or encoded, colons plain or encoded, nothing loose" {
    var name_buf: [max_name + 1]u8 = undefined;
    const t: Template = try .parsePath(default_path);
    const base = "/.well-known/masque/ip/";
    var s = try t.match(base ++ "*/*/", "", &name_buf);
    try testing.expectEqual(Target.any, s.target);
    try testing.expectEqual(null, s.protocol);
    // A strict expansion of RFC 6570 encodes the star.
    s = try t.match(base ++ "%2A/%2a/", "", &name_buf);
    try testing.expectEqual(Target.any, s.target);
    try testing.expectEqual(null, s.protocol);
    s = try t.match(base ++ "192.0.2.0%2F24/17/", "", &name_buf);
    try testing.expect(s.target.prefix.eql(pfx("192.0.2.0/24")));
    try testing.expectEqual(17, s.protocol.?);
    s = try t.match(base ++ "2001:db8::42/%31%37/", "", &name_buf);
    try testing.expect(s.target.prefix.eql(pfx("2001:db8::42/128")));
    try testing.expectEqual(17, s.protocol.?);
    s = try t.match(base ++ "2001%3adb8%3A%3A%2f32/*/", "", &name_buf);
    try testing.expect(s.target.prefix.eql(pfx("2001:db8::/32")));
    s = try t.match(base ++ "vpn.example./*/", "", &name_buf);
    try testing.expectEqualStrings("vpn.example", s.target.name);

    for ([_][]const u8{
        // Another path, a part missing, one too many, a slash that is not encoded, an empty value, a query.
        "/.well-known/masque/udp/*/*/", base ++ "*/*", base ++ "*/", base ++ "*/*/x", base ++ "192.0.2.0/24/17/",
        base ++ "/*/",                  base ++ "*//",
    }) |path| {
        errdefer std.debug.print("  {s}\n", .{path});
        try testing.expectError(error.NoMatch, t.match(path, "", &name_buf));
    }
    try testing.expectError(error.NoMatch, t.match(base ++ "*/*/", "x=1", &name_buf));
    try testing.expectError(error.InvalidTarget, t.match(base ++ "192.0.2.7%2F24/*/", "", &name_buf));
    try testing.expectError(error.InvalidTarget, t.match(base ++ "127.1/*/", "", &name_buf));
    // A tilde is of a value, as every unreserved octet is, and of no target: the value is read whole and refused.
    try testing.expectError(error.InvalidTarget, t.match(base ++ "a~b/*/", "", &name_buf));
    try testing.expectError(error.InvalidProtocol, t.match(base ++ "*/256/", "", &name_buf));
    try testing.expectError(error.InvalidProtocol, t.match(base ++ "*/0017/", "", &name_buf));
    try testing.expectError(error.InvalidEncoding, t.match(base ++ "%2/*/", "", &name_buf));
    try testing.expectError(error.InvalidEncoding, t.match(base ++ "%zz/*/", "", &name_buf));
    try testing.expectError(error.InvalidEncoding, t.match(base ++ "*/%3/", "", &name_buf));
    try testing.expectError(error.InvalidEncoding, t.match(base ++ "*/1%/", "", &name_buf));
    // A target longer than a name can be.
    const long: [255]u8 = @splat('a');
    var path_buf: [300]u8 = undefined;
    try testing.expectError(error.InvalidTarget, t.match(try std.mem.print(&path_buf, "{s}{s}/*/", .{ base, long }), "", &name_buf));
}

test "variables in the query are read with their names, in the template's order and no other" {
    var name_buf: [max_name + 1]u8 = undefined;
    const t: Template = try .parsePath("/vpn{?target,ipproto}");
    var s = try t.match("/vpn", "target=10.0.0.0%2F8&ipproto=6", &name_buf);
    try testing.expect(s.target.prefix.eql(pfx("10.0.0.0/8")));
    try testing.expectEqual(6, s.protocol.?);
    try testing.expectError(error.NoMatch, t.match("/vpn", "ipproto=6&target=10.0.0.0%2F8", &name_buf));
    try testing.expectError(error.NoMatch, t.match("/vpn", "target=10.0.0.0%2F8", &name_buf));
    try testing.expectError(error.NoMatch, t.match("/vpn", "", &name_buf));
    try testing.expectError(error.NoMatch, t.match("/vpn", "target=*&ipproto=*&x=1", &name_buf));
    try testing.expectError(error.NoMatch, t.match("/vpn", "target=&ipproto=*", &name_buf));
    try testing.expectError(error.NoMatch, t.match("/vpn", "Target=*&ipproto=*", &name_buf));
    // A value does not run from the path into the query.
    const tail: Template = try .parsePath("/vpn/{target}");
    try testing.expectError(error.NoMatch, tail.match("/vpn/10.0.0.1", "x", &name_buf));
    try testing.expect((try tail.match("/vpn/10.0.0.1", "", &name_buf)).target.prefix.eql(pfx("10.0.0.1/32")));
    // With a query of its own in front, and the variables continuing it.
    const more: Template = try .parsePath("/vpn?user=bob{&ipproto}");
    s = try more.match("/vpn", "user=bob&ipproto=17", &name_buf);
    try testing.expectEqual(Target.any, s.target);
    try testing.expectEqual(17, s.protocol.?);
    try testing.expectError(error.NoMatch, more.match("/vpn", "user=eve&ipproto=17", &name_buf));
    // Two in one expression of the path have a comma between them.
    const pair: Template = try .parsePath("/vpn/{target,ipproto}");
    s = try pair.match("/vpn/*,6", "", &name_buf);
    try testing.expectEqual(6, s.protocol.?);
    try testing.expectError(error.NoMatch, pair.match("/vpn/*", "", &name_buf));
}

test "templates that break a rule of section 3 are refused" {
    for ([_][]const u8{
        // Not absolute, no authority, no path, another scheme.
        "/ip/{target}",                       "https:///ip/{target}",                       "https://proxy.example",                        "ftp://proxy.example/ip/{target}",
        // A variable in the authority, a fragment, an octet outside 0x21 to 0x7e.
        "https://{target}/ip",                "https://proxy.example/ip/{target}#x",        "https://proxy.example/i p/{target}",           "https://proxy.example/ip/\x7f",
        "https://proxy.example/ip/\xc3\xa9",
        // Operators the section refuses, and what is not of level 3.
         "https://proxy.example/ip/{+target}",         "https://proxy.example/ip/{#target}",           "https://proxy.example/ip{.target}",
        "https://proxy.example/ip{/target}",  "https://proxy.example/ip{;target}",          "https://proxy.example/ip/{target:3}",          "https://proxy.example/ip/{target*}",
        // Braces that do not pair, nothing between them, an empty name.
        "https://proxy.example/ip/{target",   "https://proxy.example/ip/target}",           "https://proxy.example/ip/{}",                  "https://proxy.example/ip/{?}",
        "https://proxy.example/ip/{target,}",
        // A variable twice.
        "https://proxy.example/ip/{target}/{target}", "https://proxy.example/ip/{ipproto}{?ipproto}",
        // What RFC 6570 lets no literal be, in the path and in the authority; a "%" that encodes nothing.
        "https://proxy.example/ip/\"x\"",
        "https://proxy.example/ip/'x",        "https://proxy.example/ip/<x>",               "https://proxy.example/ip\\x",                  "https://proxy.example/ip/^",
        "https://proxy.example/ip/`",         "https://proxy.example/ip/a|b",               "https://proxy.exa|mple/ip",                    "https://proxy.exa\x7fmple/ip",
        "https://proxy.example%2f/ip",        "https://proxy.example/ip/%",                 "https://proxy.example/ip/%4",                  "https://proxy.example/ip/%4g",
        "https://proxy.example/ip/%g4/",
        // An authority that a query or a fragment ends before the path.
             "https://proxy.example?x/ip",                 "https://proxy.example#x/ip",
    }) |text| {
        errdefer std.debug.print("  {s}\n", .{text});
        try testing.expectError(error.InvalidTemplate, Template.parse(text));
    }
    try testing.expectError(error.InvalidTemplate, Template.parsePath(""));
    try testing.expectError(error.InvalidTemplate, Template.parsePath("ip/{target}"));
    // Without any variable, with one, with a port and with capitals in the scheme: all good.
    _ = try Template.parse("HTTPS://proxy.example:8443/");
    _ = try Template.parse("http://proxy.example/ip/{ipproto}");
    _ = try Template.parse("https://proxy.example/ip/{target}/{other}");
    _ = try Template.parse("https://proxy.example/ip/{target}/{other_name_2}");
    try testing.expectEqualStrings("https://proxy.example:8443", (try Template.parse("https://proxy.example:8443/vpn")).origin());
    try testing.expectEqualStrings("", (try Template.parsePath("/vpn")).origin());
    // An encoded octet in the path, an address of IPv6 and a user in the authority.
    _ = try Template.parse("https://user@[2001:db8::1]:443/v%2Fpn/%7e{?target}");
    // Which of them TLS protects.
    try testing.expect((try Template.parse("HTTPS://proxy.example/")).encrypted());
    try testing.expect(!(try Template.parse("http://proxy.example/")).encrypted());
    try testing.expect(!(try Template.parsePath("/https://x")).encrypted());
}

test "a template whose values cannot be told from what follows is not readable" {
    for ([_][]const u8{
        "/ip/{target}x/{ipproto}", "/ip/{target}{ipproto}", "/ip/{target}*", "/ip/{target}%41", "/ip/{target}:{ipproto}",
        // Its expansion can end with its only question mark: a server gives that request without a query.
        "/ip/{target}?",
    }) |text| {
        errdefer std.debug.print("  {s}\n", .{text});
        try testing.expect(!(try Template.parsePath(text)).readable());
    }
    for ([_][]const u8{
        "/ip/{target}/{ipproto}", "/ip/{target},{ipproto}", "/ip/{target,ipproto}", "/ip{?target,ipproto}", "/ip/{target}{?ipproto}",
        "/ip/{target}?x=1",       "/ip?x=1{&target}",       "/ip/{target}{other}/", "/ip",                  "/ip?a={ipproto}",
        "/ip/{other}x",
        // A question mark that is not the expansion's last octet, or not its only one.
                  "/ip?{other}x=1",         "/ip{?target}&x=?",
    }) |text| {
        errdefer std.debug.print("  {s}\n", .{text});
        try testing.expect((try Template.parsePath(text)).readable());
    }
}
