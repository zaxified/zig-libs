// SPDX-License-Identifier: MIT

//! LDAP URLs (RFC 4516), the equivalent of libldap's `ldap_url_parse`:
//!
//!     ldapurl = scheme "://" [host [":" port]] ["/" dn ["?" [attrs] ["?" [scope] ["?" [filter] ["?" exts]]]]]
//!
//! `parse` splits a URL into its parts without allocating: every field is a
//! slice of the input, still percent-escaped (RFC 3986 §2.1), and `unescape`
//! decodes one into a caller's buffer. The scheme and scope are matched case
//! insensitively; the defaults are those of RFC 4516 §2: scope `base`, filter
//! `(objectClass=*)`, no attributes (all user attributes). A critical
//! extension (`!` prefix) is only reported, never refused: whether it is
//! understood is the consumer's decision (RFC 4516 §2.1 asks it to refuse an
//! unknown critical one). Referral URLs of a result (`LdapResult.referrals`)
//! and `ldap://` service entries are parsed with this.
//!
//! Not a service-entry reader: `pg`'s `parseLdapUrl` keeps libpq's own,
//! narrower reading (no escapes, exactly one attribute, libpq's messages).

const std = @import("std");
const types = @import("types.zig");

pub const Scheme = enum {
    ldap,
    ldaps,
    /// LDAP over a UNIX domain socket: the host part is the percent-encoded
    /// socket path.
    ldapi,

    pub fn defaultPort(s: Scheme) ?u16 {
        return switch (s) {
            .ldap => 389,
            .ldaps => 636,
            .ldapi => null,
        };
    }
};

pub const Error = error{
    /// The scheme is not `ldap`, `ldaps` or `ldapi`, or `://` is missing.
    InvalidScheme,
    /// A bracketed host that is not closed, text after `]` that is not `:port`,
    /// or an unbracketed host with more than one `:`.
    InvalidHost,
    /// A port that is empty, not digits or above 65535.
    InvalidPort,
    /// A scope that is not `base`, `one` or `sub` (RFC 4516 §2.4).
    InvalidScope,
    /// A `%` not followed by two hex digits, or a raw space or control octet.
    InvalidEscape,
    /// More than five `?`-separated parts after the host (an unescaped `?`
    /// in the extensions).
    TooManyParts,
};

pub const Url = struct {
    scheme: Scheme,
    /// The host exactly as written (an IPv6 literal without its brackets);
    /// empty when the URL names none.
    host: []const u8 = "",
    /// Null when the URL names none (`Scheme.defaultPort`).
    port: ?u16 = null,
    /// The base object, escaped; empty is the root DSE.
    dn: []const u8 = "",
    /// The comma-separated attribute selection, escaped; empty = all user attributes.
    attributes: []const u8 = "",
    scope: types.Scope = .base_object,
    /// The search filter, escaped; `(objectClass=*)` when the URL has none.
    filter: []const u8 = default_filter,
    /// The comma-separated extensions, escaped.
    extensions: []const u8 = "",

    pub fn effectivePort(u: Url) ?u16 {
        return u.port orelse u.scheme.defaultPort();
    }

    /// The attributes, one by one, still escaped.
    pub fn attributeIterator(u: Url) std.mem.SplitIterator(u8, .scalar) {
        return std.mem.splitScalar(u8, u.attributes, ',');
    }
};

pub const default_filter = "(objectClass=*)";

/// Parse `text` as an LDAP URL. Fields are slices of `text`.
pub fn parse(text: []const u8) Error!Url {
    const colon = std.mem.indexOf(u8, text, "://") orelse return error.InvalidScheme;
    const scheme: Scheme = for (std.enums.values(Scheme)) |v| {
        if (std.ascii.eqlIgnoreCase(text[0..colon], @tagName(v))) break v;
    } else return error.InvalidScheme;
    var u: Url = .{ .scheme = scheme };
    const after = text[colon + 3 ..];
    try checkOctets(after);

    const slash = std.mem.indexOfScalar(u8, after, '/');
    const authority = after[0 .. slash orelse after.len];
    // The `?` parts only follow a dn (RFC 4516 §2): `ldap://h?x` is ill-formed.
    if (std.mem.indexOfScalar(u8, authority, '?') != null) return error.InvalidHost;
    try parseAuthority(&u, authority);
    const s = slash orelse return u;

    // dn ["?" attrs ["?" scope ["?" filter ["?" exts]]]]
    var parts = std.mem.splitScalar(u8, after[s + 1 ..], '?');
    u.dn = parts.next().?;
    if (parts.next()) |a| u.attributes = a else return u;
    if (parts.next()) |sc| {
        if (sc.len != 0) u.scope = try parseScope(sc);
    } else return u;
    if (parts.next()) |f| {
        if (f.len != 0) u.filter = f;
    } else return u;
    if (parts.next()) |e| u.extensions = e;
    // RFC 4516 has no fifth `?`: inside the extensions it must be escaped.
    if (parts.next() != null) return error.TooManyParts;
    return u;
}

fn parseAuthority(u: *Url, authority: []const u8) Error!void {
    var port_text: ?[]const u8 = null;
    if (authority.len != 0 and authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidHost;
        u.host = authority[1..close];
        const tail = authority[close + 1 ..];
        if (tail.len != 0) {
            if (tail[0] != ':') return error.InvalidHost;
            port_text = tail[1..];
        }
    } else if (std.mem.indexOfScalar(u8, authority, ':')) |c| {
        // A reg-name holds no ':' (RFC 3986 §3.2.2), and the port follows the only ':' of the authority (§3.2.3).
        if (std.mem.lastIndexOfScalar(u8, authority, ':').? != c) return error.InvalidHost;
        u.host = authority[0..c];
        port_text = authority[c + 1 ..];
    } else {
        u.host = authority;
    }
    if (port_text) |p| {
        if (p.len == 0) return error.InvalidPort;
        u.port = std.fmt.parseInt(u16, p, 10) catch return error.InvalidPort;
        // `+1`, `0x10`, `1_0` are not RFC 3986 digits.
        for (p) |c| if (!std.ascii.isDigit(c)) return error.InvalidPort;
    }
}

fn parseScope(s: []const u8) Error!types.Scope {
    if (std.ascii.eqlIgnoreCase(s, "base")) return .base_object;
    if (std.ascii.eqlIgnoreCase(s, "one")) return .single_level;
    if (std.ascii.eqlIgnoreCase(s, "sub")) return .whole_subtree;
    return error.InvalidScope;
}

fn checkOctets(s: []const u8) Error!void {
    for (s, 0..) |c, i| {
        if (c <= 0x20 or c == 0x7f) return error.InvalidEscape;
        if (c == '%' and !(i + 2 < s.len and std.ascii.isHex(s[i + 1]) and std.ascii.isHex(s[i + 2]))) return error.InvalidEscape;
    }
}

/// Decode the percent-escapes of `s` (a field of a `Url`) into `out`; returns
/// the decoded prefix. `error.NoSpaceLeft` when `out` is shorter than the
/// result (never longer than `s`).
pub fn unescape(out: []u8, s: []const u8) error{ InvalidEscape, NoSpaceLeft }![]u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) : (n += 1) {
        if (n >= out.len) return error.NoSpaceLeft;
        if (s[i] != '%') {
            out[n] = s[i];
            i += 1;
            continue;
        }
        if (i + 2 >= s.len) return error.InvalidEscape;
        const hi = std.fmt.charToDigit(s[i + 1], 16) catch return error.InvalidEscape;
        const lo = std.fmt.charToDigit(s[i + 2], 16) catch return error.InvalidEscape;
        out[n] = hi << 4 | lo;
        i += 3;
    }
    return out[0..n];
}

const testing = std.testing;

test "RFC 4516 §3 examples" {
    const a = try parse("ldap:///dc=example,dc=com");
    try testing.expectEqual(Scheme.ldap, a.scheme);
    try testing.expectEqualStrings("", a.host);
    try testing.expectEqual(@as(?u16, null), a.port);
    try testing.expectEqual(@as(?u16, 389), a.effectivePort());
    try testing.expectEqualStrings("dc=example,dc=com", a.dn);
    try testing.expectEqual(types.Scope.base_object, a.scope);
    try testing.expectEqualStrings(default_filter, a.filter);
    try testing.expectEqualStrings("", a.attributes);

    const b = try parse("ldap://ldap1.example.net/dc=example,dc=com?cn,sn?sub?(cn=Babs%20Jensen)");
    try testing.expectEqualStrings("ldap1.example.net", b.host);
    try testing.expectEqual(types.Scope.whole_subtree, b.scope);
    try testing.expectEqualStrings("(cn=Babs%20Jensen)", b.filter);
    var it = b.attributeIterator();
    try testing.expectEqualStrings("cn", it.next().?);
    try testing.expectEqualStrings("sn", it.next().?);
    try testing.expectEqual(@as(?[]const u8, null), it.next());

    const c = try parse("ldap://host.com:6666/o=University%20of%20Michigan,c=US??sub?(cn=Babs%20Jensen)");
    try testing.expectEqual(@as(?u16, 6666), c.port);
    try testing.expectEqualStrings("", c.attributes);
    try testing.expectEqual(types.Scope.whole_subtree, c.scope);

    const d = try parse("ldap://[2001:db8::7]/c=GB?objectClass?one");
    try testing.expectEqualStrings("2001:db8::7", d.host);
    try testing.expectEqual(@as(?u16, null), d.port);
    try testing.expectEqual(types.Scope.single_level, d.scope);
    const d2 = try parse("ldap://[::1]:3890/c=GB");
    try testing.expectEqual(@as(?u16, 3890), d2.port);

    // Extensions, critical marker kept as written.
    const e = try parse("ldap://ldap.example.com/??sub??!bindname=cn=Manager%2cdc=example%2cdc=com");
    try testing.expectEqualStrings("!bindname=cn=Manager%2cdc=example%2cdc=com", e.extensions);
    try testing.expectEqualStrings(default_filter, e.filter);
}

test "schemes, defaults and case" {
    try testing.expectEqual(Scheme.ldaps, (try parse("LDAPS://h")).scheme);
    try testing.expectEqual(@as(?u16, 636), (try parse("ldaps://h")).effectivePort());
    const i = try parse("ldapi://%2Fvar%2Frun%2Fldapi/");
    try testing.expectEqual(Scheme.ldapi, i.scheme);
    try testing.expectEqualStrings("%2Fvar%2Frun%2Fldapi", i.host);
    try testing.expectEqual(@as(?u16, null), i.effectivePort());
    // No dn: the host alone; trailing `/` with an empty dn (root DSE).
    try testing.expectEqualStrings("h", (try parse("ldap://h")).host);
    try testing.expectEqualStrings("", (try parse("ldap://h/")).dn);
}

test "refusals" {
    try testing.expectError(error.InvalidScheme, parse("http://h/"));
    try testing.expectError(error.InvalidScheme, parse("ldap:/h"));
    try testing.expectError(error.InvalidScheme, parse("/dc=x"));
    try testing.expectError(error.InvalidHost, parse("ldap://[::1/x"));
    try testing.expectError(error.InvalidHost, parse("ldap://[::1]x/"));
    try testing.expectError(error.InvalidHost, parse("ldap://h?x"));
    for ([_][]const u8{ "ldap://h:/x", "ldap://h:65536/x", "ldap://h:1x/x", "ldap://h:+1/x", "ldap://h:-1/x" }) |u|
        try testing.expectError(error.InvalidPort, parse(u));
    try testing.expectError(error.InvalidScope, parse("ldap://h/dc=x?a?tree"));
    try testing.expectError(error.InvalidScope, parse("ldap://h/dc=x?a?subordinates"));
    try testing.expectError(error.InvalidEscape, parse("ldap://h/dc=x%2"));
    try testing.expectError(error.InvalidEscape, parse("ldap://h/dc=x%zz"));
    try testing.expectError(error.InvalidEscape, parse("ldap://h/dc=a b"));
    try testing.expectError(error.InvalidEscape, parse("ldap://h/dc=a\n"));
    try testing.expectError(error.TooManyParts, parse("ldap://h/dc=x?a?sub?f?e?more"));
}

test "unescape" {
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("Babs Jensen", try unescape(&buf, "Babs%20Jensen"));
    try testing.expectEqualStrings("o=An Example\\2C Inc.", try unescape(&buf, "o=An%20Example%5C2C%20Inc."));
    try testing.expectEqualStrings("", try unescape(&buf, ""));
    try testing.expectEqualStrings("\xc3\xa9", try unescape(&buf, "%c3%A9"));
    try testing.expectError(error.InvalidEscape, unescape(&buf, "a%2"));
    try testing.expectError(error.InvalidEscape, unescape(&buf, "a%"));
    try testing.expectError(error.InvalidEscape, unescape(&buf, "%g0"));
    try testing.expectError(error.NoSpaceLeft, unescape(buf[0..2], "abc"));
    try testing.expectEqualStrings("ab", try unescape(buf[0..2], "ab"));
    try testing.expectEqualStrings("a", try unescape(buf[0..1], "%61"));
}
