// SPDX-License-Identifier: MIT

//! The server identity check of `sslmode=verify-full`, with libpq's rules,
//! which are not RFC 9525's (the `x509.hostname` module's):
//!
//! - Every subjectAltName entry is examined: a dNSName is compared with the
//!   host as a string, an iPAddress with the host read as an address (IPv4 the
//!   way C's `inet_aton` reads it, so `127.1` is 127.0.0.1; IPv6 as
//!   `inet_pton` does), whatever kind of host it is.
//! - The subject commonName is consulted only when the certificate has no SAN
//!   entry of the host's own kind (dNSName for a name, iPAddress for an
//!   address); then the first commonName is compared like a dNSName.
//! - A name matches case-insensitively, or as a wildcard `*.rest`: the host
//!   ends with `.rest` and has no dot before it (exactly one left-most label,
//!   which may not be empty; no minimum label count after the `*`).
//! - A name holding a NUL byte, or an iPAddress of a length other than 4 or
//!   16, fails the check, as in libpq.

const std = @import("std");
const x509 = @import("x509");

pub const Error = error{
    /// No name in the certificate matches the host.
    HostNameMismatch,
    /// verify-full needs a host name (a Unix socket has none).
    HostNameRequired,
    /// The certificate does not parse, or its SAN extension is malformed.
    InvalidCertificate,
    /// A dNSName or commonName with an embedded NUL byte.
    CertificateNameHasNul,
    /// An iPAddress entry that is neither 4 nor 16 bytes.
    CertificateIpInvalidLength,
};

/// Checks the leaf certificate (DER) against `host`, as libpq does for
/// verify-full.
pub fn verify(leaf_der: []const u8, host: []const u8) Error!void {
    if (host.len == 0) return error.HostNameRequired;
    var scratch: [x509.safe.max_certificate_len + x509.safe.parse_slack]u8 = undefined;
    const cert = x509.safe.safeCertificate(leaf_der, &scratch) catch return error.InvalidCertificate;
    const host_is_ip = inetAton(host) != null or inetPton6(host) != null;

    var check_cn = true;
    if (x509.extensions.findExtensions(cert) catch return error.InvalidCertificate) |exts| {
        var it = x509.extensions.iterate(exts, cert);
        while (it.next() catch return error.InvalidCertificate) |entry| {
            if (entry.id != .subject_alt_name) continue;
            var names = x509.names.GeneralNameIterator.init(entry.value) catch return error.InvalidCertificate;
            while (names.next() catch return error.InvalidCertificate) |gn| {
                switch (gn.tag) {
                    .dNSName => {
                        if (!host_is_ip) check_cn = false;
                        if (try nameMatches(gn.value, host)) return;
                    },
                    .iPAddress => {
                        if (host_is_ip) check_cn = false;
                        if (try ipMatches(gn.value, host)) return;
                    },
                    else => {},
                }
            }
        }
    }
    if (check_cn) {
        // The FIRST commonName, as libpq takes it (std's `commonName` keeps
        // the last one; a review finding, 2026-11-30).
        const parsed = std.crypto.Certificate.parse(cert) catch return error.InvalidCertificate;
        const cn = (x509.names.nameAttribute(parsed.subject(), &x509.names.oid_common_name) catch return error.InvalidCertificate) orelse "";
        if (cn.len > 0 and try nameMatches(cn, host)) return;
    }
    return error.HostNameMismatch;
}

/// libpq's name comparison: exact (ASCII case-insensitive) or `*.` wildcard.
fn nameMatches(name: []const u8, host: []const u8) Error!bool {
    if (std.mem.indexOfScalar(u8, name, 0) != null) return error.CertificateNameHasNul;
    if (std.ascii.eqlIgnoreCase(name, host)) return true;
    return wildcardMatches(name, host);
}

fn wildcardMatches(pattern: []const u8, host: []const u8) bool {
    if (pattern.len < 3 or pattern[0] != '*' or pattern[1] != '.') return false;
    if (pattern.len > host.len) return false;
    const suffix_start = host.len - pattern.len + 1; // where ".rest" begins in host
    if (!std.ascii.eqlIgnoreCase(pattern[1..], host[suffix_start..])) return false;
    // The first dot of the host is the one the suffix begins with: one label,
    // which is not empty because suffix_start >= 1.
    const first_dot = std.mem.indexOfScalar(u8, host, '.') orelse return false;
    return first_dot >= suffix_start;
}

fn ipMatches(presented: []const u8, host: []const u8) Error!bool {
    return switch (presented.len) {
        4 => if (inetAton(host)) |a| std.mem.eql(u8, presented, &a) else false,
        16 => if (inetPton6(host)) |a| std.mem.eql(u8, presented, &a) else false,
        else => error.CertificateIpInvalidLength,
    };
}

/// IPv4 as glibc's `inet_aton` reads it: one to four parts, each decimal,
/// octal (leading 0) or hexadecimal (0x); the last part fills the remaining
/// bytes (`a`, `a.b` with b 24 bits, `a.b.c` with c 16 bits, `a.b.c.d`); the
/// address may be followed by whitespace and then anything.
pub fn inetAton(s: []const u8) ?[4]u8 {
    var parts: [4]u32 = undefined;
    var n: usize = 0;
    var i: usize = 0;
    while (true) {
        if (i >= s.len or !std.ascii.isDigit(s[i])) return null;
        var base: u32 = 10;
        if (s[i] == '0') {
            base = 8;
            i += 1;
            if (i < s.len and (s[i] == 'x' or s[i] == 'X')) {
                base = 16;
                i += 1;
            }
        }
        var v: u64 = 0;
        while (i < s.len) : (i += 1) {
            const d = std.fmt.charToDigit(s[i], 16) catch break;
            if (d >= base) {
                if (base == 8 and d < 10) return null; // a 8 or 9 in an octal part
                break;
            }
            v = v * base + d;
            if (v > std.math.maxInt(u32)) return null;
        }
        if (n == 4) return null;
        parts[n] = @intCast(v);
        n += 1;
        if (i < s.len and s[i] == '.') {
            i += 1;
            continue;
        }
        break;
    }
    if (i < s.len and !std.ascii.isWhitespace(s[i])) return null;
    const last = parts[n - 1];
    for (parts[0 .. n - 1]) |p| if (p > 0xff) return null;
    const limit: u64 = switch (n) {
        1 => 0xffff_ffff,
        2 => 0xff_ffff,
        3 => 0xffff,
        else => 0xff,
    };
    if (last > limit) return null;
    var v: u32 = last;
    for (parts[0 .. n - 1], 0..) |p, k| v |= p << @intCast(24 - 8 * k);
    var out: [4]u8 = undefined;
    std.mem.writeInt(u32, &out, v, .big);
    return out;
}

/// IPv6 as `inet_pton(AF_INET6, …)` reads it: no scope id, no brackets.
pub fn inetPton6(s: []const u8) ?[16]u8 {
    const a = std.Io.net.Ip6Address.parse(s, 0) catch return null;
    return a.bytes;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn fixture(comptime name: []const u8) []const u8 {
    return @embedFile("testdata/tls/" ++ name ++ ".der");
}

test "SAN dNSName: exact and wildcard; the CN is ignored once a dNSName exists" {
    const c = fixture("san_dns");
    try verify(c, "db.example.com");
    try verify(c, "DB.Example.COM");
    try verify(c, "x.wild.example.com");
    try testing.expectError(error.HostNameMismatch, verify(c, "wild.example.com")); // the wildcard needs a label
    try testing.expectError(error.HostNameMismatch, verify(c, "a.b.wild.example.com")); // exactly one label
    try testing.expectError(error.HostNameMismatch, verify(c, "ignored.example.com")); // CN not consulted
    try testing.expectError(error.HostNameMismatch, verify(c, "db.example.com.")); // no trailing-dot folding, as libpq
}

test "SAN iPAddress: compared with the host read as an address, inet_aton forms included" {
    const c = fixture("san_ip");
    try verify(c, "127.0.0.1");
    try verify(c, "127.1"); // inet_aton: 127.0.0.1
    try verify(c, "0x7f.0.0.1");
    try verify(c, "::1");
    try verify(c, "0:0:0:0:0:0:0:1");
    try testing.expectError(error.HostNameMismatch, verify(c, "127.0.0.2"));
}

test "the commonName is consulted only without a SAN entry of the host's kind" {
    try verify(fixture("cn_only"), "cn.example.com");
    try verify(fixture("cn_wild"), "a.cnwild.example.com");
    try testing.expectError(error.HostNameMismatch, verify(fixture("cn_wild"), "cnwild.example.com"));
    // An IP host with only a dNSName SAN: libpq falls back to the CN, here "127.0.0.1".
    try verify(fixture("dns_san_ip_cn"), "127.0.0.1");
    try verify(fixture("dns_san_ip_cn"), "only.example.com");
    // A name host with only an iPAddress SAN: the CN decides.
    try verify(fixture("ip_san_name_cn"), "name.example.com");
    try verify(fixture("ip_san_name_cn"), "10.0.0.1");
    // … and san_ip's CN "cn-ip" does match the name host "cn-ip" for the same reason.
    try verify(fixture("san_ip"), "cn-ip");
}

test "a host is required, and a broken certificate is refused" {
    try testing.expectError(error.HostNameRequired, verify(fixture("cn_only"), ""));
    try testing.expectError(error.InvalidCertificate, verify("not a certificate", "h"));
    const c = fixture("san_dns");
    for (0..c.len) |cut| {
        if (verify(c[0..cut], "db.example.com")) |_| return error.TestAcceptedTruncatedCertificate else |_| {}
    }
}

test "inet_aton's forms" {
    const cases = [_]struct { []const u8, ?[4]u8 }{
        .{ "1.2.3.4", .{ 1, 2, 3, 4 } },
        .{ "1.2.3", .{ 1, 2, 0, 3 } },
        .{ "1.2", .{ 1, 0, 0, 2 } },
        .{ "16909060", .{ 1, 2, 3, 4 } },
        .{ "0x01020304", .{ 1, 2, 3, 4 } },
        .{ "010.0.0.1", .{ 8, 0, 0, 1 } },
        .{ "1.2.3.4 trailing", .{ 1, 2, 3, 4 } },
        .{ "1.65536", .{ 1, 1, 0, 0 } }, // the last of two parts is 24 bits
        .{ "1.16777215", .{ 1, 255, 255, 255 } },
        .{ "1.16777216", null },
        .{ "1.2.256", .{ 1, 2, 1, 0 } }, // the last of three parts is 16 bits
        .{ "1.2.65536", null },
        .{ "4294967295", .{ 255, 255, 255, 255 } },
        .{ "4294967296", null },
        .{ "256.1", null },
        .{ "1.2.3.256", null },
        .{ "1.2.65536", null },
        .{ "08.0.0.1", null },
        .{ "1.2.3.4.5", null },
        .{ "1..2", null },
        .{ "", null },
        .{ "a.b.c.d", null },
        .{ "1.2.3.4x", null },
    };
    for (cases) |c| try testing.expectEqual(c[1], inetAton(c[0]));
}

test "the pinned libpq's verify-full verdicts against a real TLS server are ours" {
    // testdata/tlsname_libpq.txt, recorded by `zig build interop-pg -- --capture`:
    // `<fixture>\t<hex host>\t<OK|ERR>`, libpq connecting with sslmode=verify-full
    // to PostgreSQL 19.0 presenting that fixture's certificate.
    const recorded = @embedFile("testdata/tlsname_libpq.txt");
    const names = [_][]const u8{ "san_dns", "san_ip", "cn_only", "cn_wild", "dns_san_ip_cn", "ip_san_name_cn", "cn_two" };
    var n: usize = 0;
    var lines = std.mem.splitScalar(u8, recorded, '\n');
    var host_buf: [256]u8 = undefined;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const fx = f.next().?;
        const host = try std.fmt.hexToBytes(&host_buf, f.next().?);
        const libpq_ok = std.mem.eql(u8, f.next().?, "OK");
        var der: ?[]const u8 = null;
        inline for (names) |name| if (std.mem.eql(u8, fx, name)) {
            der = fixture(name);
        };
        const ours_ok = if (verify(der orelse return error.UnknownFixture, host)) |_| true else |_| false;
        if (ours_ok != libpq_ok) {
            std.debug.print("verify-full {s} host {s}: libpq {}, ours {}\n", .{ fx, host, libpq_ok, ours_ok });
            return error.TestDiffersFromLibpq;
        }
        n += 1;
    }
    try testing.expect(n >= 100);
}

test "an IP host with an iPAddress entry never falls back to the commonName, even when the CN spells the host" {
    // libpq: if the host is an IP address and the SANs hold iPAddress entries, the CN is ignored.
    // ip_san_name_cn (SAN IP 10.0.0.1) with its CN, "name.example.com", replaced in place by an
    // IPv6 literal of the same length; the signature no longer verifies, which does not matter here.
    const der = fixture("ip_san_name_cn");
    const cn = "11:2:3:4:5:6:7:8";
    var buf: [1024]u8 = undefined;
    @memcpy(buf[0..der.len], der);
    const at = std.mem.indexOf(u8, buf[0..der.len], "name.example.com").?;
    @memcpy(buf[at..][0..cn.len], cn);
    const patched = buf[0..der.len];
    try verify(patched, "10.0.0.1");
    try testing.expectError(error.HostNameMismatch, verify(patched, cn));
}

test "an IPv6 host is compared byte for byte with a 16-byte iPAddress" {
    const c = fixture("san_ip");
    try testing.expectError(error.HostNameMismatch, verify(c, "::2"));
    try testing.expectError(error.HostNameMismatch, verify(c, "2001:db8::1"));
    // An iPAddress of 16 bytes ::1, and one of 4 bytes 127.0.0.1, against hosts of the other family.
    const v6_loopback = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
    try testing.expect(try ipMatches(v6_loopback, "::1"));
    try testing.expect(!try ipMatches(v6_loopback, "::2"));
    try testing.expect(!try ipMatches(v6_loopback, "127.0.0.1"));
    try testing.expect(try ipMatches("\x7f\x00\x00\x01", "127.0.0.1"));
}

test "an iPAddress of neither 4 nor 16 bytes is an error, as in libpq" {
    for ([_][]const u8{ "", "\x01", "\x01\x02\x03", "\x01\x02\x03\x04\x05", "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" }) |bad| {
        try testing.expectError(error.CertificateIpInvalidLength, ipMatches(bad, "1.2.3.4"));
    }
}

test "a name with an embedded NUL is an error, whatever it would match" {
    // libpq: "SSL certificate's name contains embedded null".
    try testing.expectError(error.CertificateNameHasNul, nameMatches("db.example.com\x00.evil.test", "db.example.com"));
    try testing.expectError(error.CertificateNameHasNul, nameMatches("\x00", "x"));
    try testing.expect(try nameMatches("db.example.com", "db.example.com"));
}

test "wildcards: a leading '*.' and at least one more character; other patterns are exact names only" {
    // libpq's wildcard rule: "*." then a rest, the host matching it after exactly one label.
    try testing.expect(!wildcardMatches("*.", "x."));
    try testing.expect(!wildcardMatches("*", "x"));
    try testing.expect(!wildcardMatches("", "x"));
    try testing.expect(wildcardMatches("*.a", "x.a")); // no minimum label count after the star
    try testing.expect(try nameMatches("*.example.com", "db.example.com"));
    // Without the star, or without the dot after it, the pattern is not a wildcard.
    try testing.expect(!try nameMatches("y.a", "x.a"));
    try testing.expect(!try nameMatches("*x.b", "yx.b"));
}

test "inet_aton: an upper-case 0X prefix, and 255 in any part" {
    try testing.expectEqual(@as(?[4]u8, .{ 127, 0, 0, 1 }), inetAton("0X7f.0.0.1"));
    try testing.expectEqual(@as(?[4]u8, .{ 255, 1, 1, 1 }), inetAton("255.1.1.1"));
    try testing.expectEqual(@as(?[4]u8, .{ 255, 0, 0, 1 }), inetAton("255.1"));
}
