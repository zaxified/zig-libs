// SPDX-License-Identifier: MIT

//! Where a tunnel goes, and the URI Template that says so (RFC 9298 sections 2 and 3): a client is given a template
//! with the variables `target_host` and `target_port`, expands it into the URL of its request, and the proxy reads
//! the two back out of the path and the query. Nothing here keeps state or allocates.

const std = @import("std");
const netaddr = @import("netaddr");

/// The longest name of a host (RFC 1035 section 2.3.4), without a dot at its end.
pub const max_name = 253;

/// The template of RFC 9298 section 2 without its origin: where a proxy offers the service unless told otherwise.
pub const default_path = "/.well-known/masque/udp/{target_host}/{target_port}/";

pub const Host = union(enum) {
    /// An address. Never an IPv4-mapped one: that is `.v4` here, so that whoever judges it sees what is reached.
    ip: netaddr.Ip,
    /// A name of the DNS, as it was given, without a dot at its end. Borrowed.
    name: []const u8,
};

pub const TargetError = error{
    /// Not an address and not a name of a host, or a name that a resolver could read as a number.
    InvalidHost,
    /// Not a number from 1 to 65535.
    InvalidPort,
};

pub const Target = struct {
    host: Host,
    port: u16,

    /// From the two variables as they are after their percent-encoding is undone. `host` is borrowed when it is a
    /// name.
    pub fn parse(host: []const u8, port: []const u8) TargetError!Target {
        return .{ .host = try parseHost(host), .port = try parsePort(port) };
    }

    /// "192.0.2.6:443", "[2001:db8::42]:443", "example.org:443".
    pub fn format(t: Target, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (t.host) {
            .ip => |ip| switch (ip) {
                .v4 => try w.print("{f}:{d}", .{ ip, t.port }),
                .v6 => try w.print("[{f}]:{d}", .{ ip, t.port }),
            },
            .name => |name| try w.print("{s}:{d}", .{ name, t.port }),
        }
    }
};

/// `IPv6address / IPv4address / reg-name` of RFC 9298 Figure 2, the last narrowed to what the DNS can be asked for.
/// An IPv6 literal has no zone.
pub fn parseHost(text: []const u8) TargetError!Host {
    if (std.mem.findScalar(u8, text, ':') != null) {
        const ip: netaddr.Ip = .{ .v6 = netaddr.parseIp6(text) orelse return error.InvalidHost };
        return .{ .ip = ip.unmap() };
    }
    if (netaddr.parseIp4(text)) |q| return .{ .ip = .{ .v4 = q } };
    const name = if (std.mem.endsWith(u8, text, ".")) text[0 .. text.len - 1] else text;
    if (name.len == 0 or name.len > max_name) return error.InvalidHost;
    var labels = std.mem.splitScalar(u8, name, '.');
    var last: []const u8 = "";
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidHost;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.InvalidHost;
        last = label;
    }
    // "127.1", "0x7f.1" and "2130706433" are addresses to some resolvers; no name of the DNS ends like them.
    if (looksNumeric(last)) return error.InvalidHost;
    return .{ .name = name };
}

/// Decimal, or hexadecimal with "0x" in front: what `inet_aton` takes for a part of an address.
fn looksNumeric(label: []const u8) bool {
    if (label.len >= 2 and label[0] == '0' and (label[1] | 0x20) == 'x') {
        for (label[2..]) |c| if (!std.ascii.isHex(c)) return false;
        return true;
    }
    for (label) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// A decimal number from 1 to 65535, of five digits at the most.
pub fn parsePort(text: []const u8) TargetError!u16 {
    if (text.len == 0 or text.len > 5) return error.InvalidPort;
    var v: u32 = 0;
    for (text) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidPort;
        v = v * 10 + (c - '0');
    }
    if (v == 0 or v > 65535) return error.InvalidPort;
    return @intCast(v);
}

const Variable = enum { target_host, target_port };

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
        var names = p.rest[1..end];
        p.rest = p.rest[end + 1 ..];
        var e: Expression = .{ .operator = .simple, .names = names };
        if (names[0] == '?' or names[0] == '&') {
            e.operator = if (names[0] == '?') .query else .continuation;
            names = names[1..];
            e.names = names;
        }
        return .{ .expression = e };
    }
};

pub const MatchError = TargetError || error{
    /// The request is for another path: not this template's.
    NoMatch,
    /// A value with a percent-encoding that is cut or not hexadecimal, or longer than a host or a port can be.
    InvalidEncoding,
};

/// A URI Template (RFC 6570) as RFC 9298 section 2 allows it: of level 3 at the most, with `target_host` and
/// `target_port`, each once, in its path or its query. `{var}`, `{a,b}`, `{?a,b}` and `{&a,b}` are what it may
/// hold; a variable of another name is one that has no value, and expands to nothing.
pub const Template = struct {
    /// Borrowed.
    text: []const u8,
    /// Where the path begins: 0 for a template without an origin.
    path_at: usize,

    /// A template in absolute form, as a client is configured with: "https://proxy.example/masque{?target_host,target_port}".
    pub fn parse(text: []const u8) error{InvalidTemplate}!Template {
        const scheme_end = std.mem.find(u8, text, "://") orelse return error.InvalidTemplate;
        const scheme = text[0..scheme_end];
        if (!std.ascii.eqlIgnoreCase(scheme, "https") and !std.ascii.eqlIgnoreCase(scheme, "http")) return error.InvalidTemplate;
        const authority_at = scheme_end + 3;
        const path_at = std.mem.findScalarPos(u8, text, authority_at, '/') orelse return error.InvalidTemplate;
        const authority = text[authority_at..path_at];
        if (authority.len == 0) return error.InvalidTemplate;
        for (authority) |c| if (c == '{' or c == '}' or c == '?' or c == '#') return error.InvalidTemplate;
        try check(text[path_at..]);
        return .{ .text = text, .path_at = path_at };
    }

    /// The path and the query of a template alone, as a proxy names where it serves: `default_path`.
    pub fn parsePath(text: []const u8) error{InvalidTemplate}!Template {
        try check(text);
        return .{ .text = text, .path_at = 0 };
    }

    /// The rules of section 2 for the path and the query.
    fn check(path: []const u8) error{InvalidTemplate}!void {
        if (path.len == 0 or path[0] != '/') return error.InvalidTemplate;
        var seen = [_]u8{ 0, 0 };
        var i: usize = 0;
        while (i < path.len) : (i += 1) {
            const c = path[i];
            // No fragment: nothing of it is sent, and a variable in it is against the rules.
            if (c < 0x21 or c > 0x7e or c == '#' or c == '}') return error.InvalidTemplate;
            if (c != '{') continue;
            const end = std.mem.findScalarPos(u8, path, i, '}') orelse return error.InvalidTemplate;
            var names = path[i + 1 .. end];
            // "+", "#", ".", "/" and ";" are the operators section 2 refuses; the rest are not of level 3.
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
        if (seen[0] != 1 or seen[1] != 1) return error.InvalidTemplate;
    }

    /// The scheme and the authority; empty for a template without them.
    pub fn origin(t: Template) []const u8 {
        return t.text[0..t.path_at];
    }

    /// True when `match` reads back what `expand` writes, whatever the target. False for a template in which text
    /// that a value could hold follows a variable directly ("/{target_host}x/{target_port}",
    /// "/{target_host}{target_port}"): where the value ends cannot be told there, and `match` finds no request
    /// to be such a template's. The same holds for one whose expansion ends with its only "?": a server gives
    /// such a request as one without a query. A client may be given either; a proxy cannot serve them.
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

    /// The URL of the request for `target` (the path and the query alone, for a template without an origin), in
    /// `out`. Everything but letters, digits, "-", ".", "_" and "~" is percent-encoded, the colons of an IPv6
    /// address among it (section 3).
    pub fn expand(t: Template, out: []u8, target: Target) error{NoSpaceLeft}![]u8 {
        var w: std.Io.Writer = .fixed(out);
        t.write(&w, target) catch return error.NoSpaceLeft;
        return w.buffered();
    }

    fn write(t: Template, w: *std.Io.Writer, target: Target) std.Io.Writer.Error!void {
        var ip_buf: [netaddr.max_ip_text_len]u8 = undefined;
        const host = switch (target.host) {
            .ip => |ip| netaddr.formatIp(ip, &ip_buf),
            .name => |name| name,
        };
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
                        .target_host => for (host) |c| {
                            if (unreserved(c)) try w.writeByte(c) else try w.print("%{X:0>2}", .{c});
                        },
                        .target_port => try w.print("{d}", .{target.port}),
                    }
                }
            },
        };
    }

    /// The target out of the path and the query of a request (`path`, then "?" and `query` when there is one), which
    /// has to be this template's expansion to the octet. A name of a host is copied into `name_buf`, and the
    /// target borrows it.
    pub fn match(t: Template, path: []const u8, query: []const u8, name_buf: *[max_name + 1]u8) MatchError!Target {
        var in: Input = .{ .path = path, .query = query };
        var host: ?[]const u8 = null;
        var port: ?[]const u8 = null;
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
                    if (value.len == 0) return error.NoMatch;
                    switch (v) {
                        .target_host => host = value,
                        .target_port => port = value,
                    }
                }
            },
        };
        if (!in.atEnd()) return error.NoMatch;
        var port_buf: [5]u8 = undefined;
        // `check` saw each of the two once.
        const port_text = decode(&port_buf, port.?) catch |err| return switch (err) {
            error.TooLong => error.InvalidPort,
            error.InvalidEncoding => error.InvalidEncoding,
        };
        const host_text = decode(name_buf, host.?) catch |err| return switch (err) {
            error.TooLong => error.InvalidHost,
            error.InvalidEncoding => error.InvalidEncoding,
        };
        return .parse(host_text, port_text);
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
    return unreserved(c) or c == '%' or c == ':';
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

fn expectTarget(want: []const u8, got: Target) !void {
    var buf: [300]u8 = undefined;
    try testing.expectEqualStrings(want, try std.mem.print(&buf, "{f}", .{got}));
}

test "a host is an address of either family or a name of the DNS, and a mapped address is the IPv4 one it reaches" {
    try expectTarget("192.0.2.6:443", try .parse("192.0.2.6", "443"));
    try expectTarget("[2001:db8::42]:443", try .parse("2001:db8::42", "443"));
    try expectTarget("example.org:53", try .parse("example.org", "53"));
    // The dot at the end of a full name goes.
    try expectTarget("example.org:53", try .parse("example.org.", "53"));
    try expectTarget("a_b.x-y.example:1", try .parse("a_b.x-y.example", "1"));
    try expectTarget("127.0.0.1:9", try .parse("::ffff:127.0.0.1", "9"));
    try expectTarget("127.0.0.1:9", try .parse("::ffff:7f00:1", "9"));

    for ([_][]const u8{
        "",             ".",              "a..b",       ".a",      "a b",       "a/b",       "ex\x00ample", "caf\xc3\xa9.example",
        // A zone, brackets, a cut literal.
        "fe80::1%eth0", "fe80::1%25eth0", "[::1]",      "1::2::3", ":",
        // What a resolver may take for an address.
                "127.1",     "1.2.3",       "2130706433",
        "0x7f.1",       "0x7f000001",     "0X7F000001", "a.0x",    "999.1.1.1", "1.2.3.4.5", "01.2.3.4",
        // A last label of one digit.
           "a.0",
        "a.7",
    }) |bad| {
        errdefer std.debug.print("  taken: \"{s}\"\n", .{bad});
        try testing.expectError(error.InvalidHost, Target.parse(bad, "443"));
    }
    // A label of 63 octets is the longest, and so is a name of 253.
    const label: [64]u8 = @splat('a');
    _ = try parseHost(label[0..63]);
    try testing.expectError(error.InvalidHost, parseHost(&label));
    var long: [254]u8 = undefined;
    for (&long, 0..) |*c, i| c.* = if (i % 2 == 1) '.' else 'a';
    _ = try parseHost(long[0..253]);
    _ = try parseHost(long[0..254]); // the dot at its end is not of the name
    long[253] = 'a';
    try testing.expectError(error.InvalidHost, parseHost(&long));
    // Digits in front or in the middle are a name still.
    _ = try parseHost("1e100.net");
    _ = try parseHost("0x.example");
    _ = try parseHost("4.example");
    // Only "0x" in front makes a label hexadecimal, and only digits of that base behind it keep it a number.
    _ = try parseHost("node.axe");
    _ = try parseHost("exec");
    _ = try parseHost("a.0abc");
    _ = try parseHost("a.0xg");
}

test "a port is a number from 1 to 65535" {
    try testing.expectEqual(1, try parsePort("1"));
    try testing.expectEqual(65535, try parsePort("65535"));
    try testing.expectEqual(443, try parsePort("00443"));
    for ([_][]const u8{ "", "0", "00000", "65536", "99999", "000443", "+443", "-1", "44 3", "443/", "0x50", "4e2" }) |bad| {
        errdefer std.debug.print("  taken: \"{s}\"\n", .{bad});
        try testing.expectError(error.InvalidPort, parsePort(bad));
    }
}

test "the three templates of RFC 9298 expand to the requests of the RFC, and are read back" {
    const cases = [_]struct { template: []const u8, target: [2][]const u8, url: []const u8, path: []const u8, query: []const u8 }{
        .{
            .template = "https://example.org/.well-known/masque/udp/{target_host}/{target_port}/",
            .target = .{ "192.0.2.6", "443" },
            // Figure 5.
            .url = "https://example.org/.well-known/masque/udp/192.0.2.6/443/",
            .path = "/.well-known/masque/udp/192.0.2.6/443/",
            .query = "",
        },
        .{
            .template = "https://example.org/.well-known/masque/udp/{target_host}/{target_port}/",
            .target = .{ "2001:db8::42", "443" },
            // Section 3: "2001%3Adb8%3A%3A42".
            .url = "https://example.org/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/",
            .path = "/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/",
            .query = "",
        },
        .{
            .template = "https://proxy.example.org:4443/masque?h={target_host}&p={target_port}",
            .target = .{ "target.example", "53" },
            .url = "https://proxy.example.org:4443/masque?h=target.example&p=53",
            .path = "/masque",
            .query = "h=target.example&p=53",
        },
        .{
            .template = "https://proxy.example.org:4443/masque{?target_host,target_port}",
            .target = .{ "192.0.2.6", "443" },
            // RFC 6570 section 3.2.8.
            .url = "https://proxy.example.org:4443/masque?target_host=192.0.2.6&target_port=443",
            .path = "/masque",
            .query = "target_host=192.0.2.6&target_port=443",
        },
        .{
            // A variable without a value is left out with its separator, wherever it stands (RFC 6570 section 3.2.1).
            .template = "http://p.example/u{?token,target_port,other}{&target_host,x}",
            .target = .{ "::1", "7" },
            .url = "http://p.example/u?target_port=7&target_host=%3A%3A1",
            .path = "/u",
            .query = "target_port=7&target_host=%3A%3A1",
        },
        .{
            .template = "https://p.example/{user}/{target_host,target_port}",
            .target = .{ "a.example", "65535" },
            .url = "https://p.example//a.example,65535",
            .path = "//a.example,65535",
            .query = "",
        },
    };
    for (cases) |c| {
        errdefer std.debug.print("  template: {s}\n", .{c.template});
        const t: Template = try .parse(c.template);
        const target: Target = try .parse(c.target[0], c.target[1]);
        var buf: [128]u8 = undefined;
        try testing.expectEqualStrings(c.url, try t.expand(&buf, target));
        try testing.expectEqualStrings(c.url[0 .. c.url.len - c.path.len - c.query.len - @intFromBool(c.query.len != 0)], t.origin());
        var name: [max_name + 1]u8 = undefined;
        var want_buf: [300]u8 = undefined;
        const want = try std.mem.print(&want_buf, "{f}", .{target});
        try expectTarget(want, try t.match(c.path, c.query, &name));
        // The same without the origin, as a proxy holds it.
        const served: Template = try .parsePath(c.template[t.path_at..]);
        try testing.expectEqualStrings("", served.origin());
        try testing.expectEqualStrings(c.url[t.path_at..], try served.expand(&buf, target));
        try expectTarget(want, try served.match(c.path, c.query, &name));
        // A buffer one octet short is said, and nothing is cut.
        try testing.expectError(error.NoSpaceLeft, t.expand(buf[0 .. c.url.len - 1], target));
        _ = try t.expand(buf[0..c.url.len], target);
    }
}

test "a template that breaks the rules of section 2 is refused" {
    for ([_][]const u8{
        "",
        "example.org/udp/{target_host}/{target_port}/",
        "ftp://example.org/udp/{target_host}/{target_port}/",
        "https:///udp/{target_host}/{target_port}/",
        "https://example.org",
        "https://example.org?h={target_host}&p={target_port}",
        "https://{target_host}/udp/{target_port}/",
        // What no authority holds, each by itself.
        "https://exa{mple.org/udp/{target_host}/{target_port}/",
        "https://exa}mple.org/udp/{target_host}/{target_port}/",
        "https://example.org?x/udp/{target_host}/{target_port}/",
        "https://example.org#x/udp/{target_host}/{target_port}/",
        // One of the two is missing, or there twice.
        "https://example.org/udp/{target_host}/",
        "https://example.org/udp/{target_port}/",
        "https://example.org/udp/{target_host}/{target_port}/{target_host}",
        "https://example.org/udp/{target_host,target_port,target_port}",
        // Operators that are refused by name, and those of level 4.
        "https://example.org/udp/{+target_host}/{target_port}/",
        "https://example.org/udp/{target_host}/{target_port}/{#x}",
        "https://example.org/udp{.target_host}/{target_port}/",
        "https://example.org/udp{/target_host,target_port}",
        "https://example.org/udp{;target_host,target_port}",
        "https://example.org/udp/{target_host:3}/{target_port}/",
        "https://example.org/udp/{target_host*}/{target_port}/",
        // Braces that do not pair, and a list with a hole.
        "https://example.org/udp/{target_host/{target_port}/",
        "https://example.org/udp/target_host}/{target_host}/{target_port}/",
        "https://example.org/udp/{}/{target_host}/{target_port}/",
        "https://example.org/udp/{?}/{target_host}/{target_port}/",
        "https://example.org/udp/{target_host,}/{target_port}/",
        // A fragment, a space, an octet that is not ASCII.
        "https://example.org/udp/{target_host}/{target_port}/#f",
        "https://example.org/u dp/{target_host}/{target_port}/",
        "https://example.org/\xc3\xa9/{target_host}/{target_port}/",
        "https://example.org/\x7f/{target_host}/{target_port}/",
    }) |bad| {
        errdefer std.debug.print("  taken: \"{s}\"\n", .{bad});
        try testing.expectError(error.InvalidTemplate, Template.parse(bad));
    }
    try testing.expectError(error.InvalidTemplate, Template.parsePath("udp/{target_host}/{target_port}/"));
    try testing.expectError(error.InvalidTemplate, Template.parsePath("https://example.org/udp/{target_host}/{target_port}/"));
    // The edges of what is allowed: "!" and "~".
    _ = try Template.parse("HTTPS://example.org/!~/{target_host}/{target_port}");
}

test "a template is readable when nothing a value could hold follows a variable, and only then its expansion is matched" {
    const to: Target = try .parse("192.0.2.6", "443");
    var name: [max_name + 1]u8 = undefined;
    var buf: [128]u8 = undefined;
    for ([_]struct { text: []const u8, readable: bool }{
        .{ .text = default_path, .readable = true },
        .{ .text = "/masque{?target_host,target_port}", .readable = true },
        .{ .text = "/masque?h={target_host}&p={target_port}", .readable = true },
        .{ .text = "/{target_host,target_port}", .readable = true },
        .{ .text = "/x{?a,target_port}{&target_host,b}", .readable = true },
        .{ .text = "/{target_host}{?target_port}", .readable = true },
        // A variable without a value writes nothing: what counts is the text after it.
        .{ .text = "/{target_host}{foo}/{target_port}", .readable = true },
        .{ .text = "/{target_port}{foo}{target_host}", .readable = false },
        // Text that a value could hold is in the way only directly behind a value.
        .{ .text = "/{target_host}/{target_port}/{foo}x", .readable = true },
        .{ .text = "/{target_host}{target_port}", .readable = false },
        .{ .text = "/{target_host}x/{target_port}", .readable = false },
        .{ .text = "/{target_port}-{target_host}", .readable = false },
        .{ .text = "/{target_host}~/{target_port}", .readable = false },
        .{ .text = "/{target_host}:{target_port}", .readable = false },
        .{ .text = "/{target_host}%2F{target_port}", .readable = false },
        // A "?" at the end is lost on the way unless a query began before it.
        .{ .text = "/{target_host}/{target_port}?", .readable = false },
        .{ .text = "/{target_host}/{target_port}?{foo}", .readable = false },
        // It is not at the end when text follows it, directly or behind a variable without a value.
        .{ .text = "/{target_host}/{target_port}?x", .readable = true },
        .{ .text = "/{target_host}/{target_port}?{foo}y", .readable = true },
        .{ .text = "/a?x={target_host}&y={target_port}?", .readable = true },
        .{ .text = "/{?target_host,target_port}?", .readable = true },
        .{ .text = "/?{target_host}/{target_port}", .readable = true },
        .{ .text = "/{target_host}?{target_port}", .readable = true },
    }) |c| {
        errdefer std.debug.print("  template: \"{s}\"\n", .{c.text});
        const t: Template = try .parsePath(c.text);
        try testing.expectEqual(c.readable, t.readable());
        const url = try t.expand(&buf, to);
        const cut = std.mem.findScalar(u8, url, '?') orelse url.len;
        const got = t.match(url[0..cut], url[@min(cut + 1, url.len)..], &name);
        if (c.readable) try expectTarget("192.0.2.6:443", try got) else try testing.expectError(error.NoMatch, got);
    }
    // The origin is not part of the question.
    try testing.expect((try Template.parse("https://x.example/{target_host}/{target_port}")).readable());
    try testing.expect(!(try Template.parse("https://x.example/{target_host}{target_port}")).readable());
}

test "a request is matched to the octet: another path, a missing part and a bad value each say what they are" {
    const t: Template = try .parsePath(default_path);
    var name: [max_name + 1]u8 = undefined;
    for ([_][2][]const u8{
        .{ "/.well-known/masque/udp/192.0.2.6/443", "" },
        .{ "/.well-known/masque/udp/192.0.2.6/443//", "" },
        .{ "/.well-known/masque/udp/192.0.2.6/443/x", "" },
        .{ "/.well-known/masque/udp/192.0.2.6/443/", "x" },
        .{ "/.well-known/masque/udp/192.0.2.6//", "" },
        .{ "/.well-known/masque/udp//443/", "" },
        .{ "/.well-known/masque/UDP/192.0.2.6/443/", "" },
        .{ "/.well-known/masque/udp/192.0.2.6/443", "/" },
        .{ "/.well-known/masque/udp/a,b/443/", "" },
        .{ "/.well-known/masque/udp/[::1]/443/", "" },
        .{ "/", "" },
        .{ "", "" },
    }) |r| {
        errdefer std.debug.print("  taken: \"{s}\" ? \"{s}\"\n", .{ r[0], r[1] });
        try testing.expectError(error.NoMatch, t.match(r[0], r[1], &name));
    }
    try testing.expectError(error.InvalidPort, t.match("/.well-known/masque/udp/192.0.2.6/0/", "", &name));
    try testing.expectError(error.InvalidPort, t.match("/.well-known/masque/udp/192.0.2.6/123456/", "", &name));
    try testing.expectError(error.InvalidPort, t.match("/.well-known/masque/udp/192.0.2.6/%34%34%33%30%30%30/", "", &name));
    try testing.expectError(error.InvalidHost, t.match("/.well-known/masque/udp/127.1/443/", "", &name));
    try testing.expectError(error.InvalidHost, t.match("/.well-known/masque/udp/a%00b/443/", "", &name));
    try testing.expectError(error.InvalidHost, t.match("/.well-known/masque/udp/a%2Fb/443/", "", &name));
    for ([_][]const u8{ "a%", "a%4", "a%zz", "a%-1", "a%1_", "a%4g", "a%g4", "%" }) |bad| {
        var buf: [64]u8 = undefined;
        const path = try std.mem.print(&buf, "/.well-known/masque/udp/{s}/443/", .{bad});
        errdefer std.debug.print("  taken: \"{s}\"\n", .{path});
        try testing.expectError(error.InvalidEncoding, t.match(path, "", &name));
    }
    // Encoded more than it has to be, in either case of the digits, and a colon that was not encoded at all.
    try expectTarget("example.org:443", try t.match("/.well-known/masque/udp/%65xample%2eorg/%34%343/", "", &name));
    try expectTarget("[2001:db8::42]:443", try t.match("/.well-known/masque/udp/2001%3adb8%3A:42/443/", "", &name));
    // The longest name fits, with its dot; one octet more does not.
    var path: [300]u8 = undefined;
    var long: [255]u8 = undefined;
    for (&long, 0..) |*c, i| c.* = if (i % 2 == 1) '.' else 'a';
    const got = try t.match(try std.mem.print(&path, "/.well-known/masque/udp/{s}/443/", .{long[0..254]}), "", &name);
    try testing.expectEqualStrings(long[0..253], got.host.name);
    try testing.expectError(error.InvalidHost, t.match(try std.mem.print(&path, "/.well-known/masque/udp/{s}/443/", .{long[0..255]}), "", &name));

    // In a query the names and their order are the template's.
    const q: Template = try .parsePath("/masque{?target_host,target_port}");
    try expectTarget("192.0.2.6:443", try q.match("/masque", "target_host=192.0.2.6&target_port=443", &name));
    try testing.expectError(error.NoMatch, q.match("/masque", "target_port=443&target_host=192.0.2.6", &name));
    try testing.expectError(error.NoMatch, q.match("/masque", "target_host=192.0.2.6&target_port=443&x=1", &name));
    try testing.expectError(error.NoMatch, q.match("/masque", "target_host=192.0.2.6", &name));
    try testing.expectError(error.NoMatch, q.match("/masque", "", &name));
    // A value without its name, and one without the "=" behind its name.
    try testing.expectError(error.NoMatch, q.match("/masque", "=192.0.2.6&=443", &name));
    try testing.expectError(error.NoMatch, q.match("/masque", "target_host192.0.2.6&target_port443", &name));
    // A value ends where its part of the request ends, and one of nothing is none.
    const two: Template = try .parsePath("/u/{target_host}{?target_port}");
    try expectTarget("a.example:9", try two.match("/u/a.example", "target_port=9", &name));
    try testing.expectError(error.NoMatch, two.match("/u/a.example", "", &name));
    try testing.expectError(error.NoMatch, two.match("/u/", "target_port=9", &name));
    try testing.expectError(error.NoMatch, two.match("/u/", "", &name));
    try testing.expectError(error.NoMatch, two.match("/u/a.example", "target_port=", &name));
}
