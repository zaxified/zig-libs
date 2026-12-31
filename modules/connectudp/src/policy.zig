// SPDX-License-Identifier: MIT

//! Who a proxy lets its clients reach. A UDP proxy sends with its own address: whatever trusts that address, or sits
//! in a network only the proxy sees, is open to every client unless the proxy refuses (RFC 9298 section 7). The
//! default here lets a tunnel go to the public Internet and nowhere else.

const std = @import("std");
const netaddr = @import("netaddr");
const target = @import("target.zig");

/// Asked once for each address a target has, in their order, until one is allowed: with the address itself, so a
/// name that points somewhere else tomorrow is judged by where it points today, and the socket goes to the address
/// that was judged.
pub const Policy = struct {
    ctx: ?*anyopaque = null,
    /// On the task of the handler. `asked` is what the client named; `ip` is never an IPv4-mapped address.
    allow: *const fn (ctx: ?*anyopaque, asked: target.Target, ip: netaddr.Ip) bool,
    /// False: an address that `allow` let through is refused all the same when it is this host's own, public
    /// or not: the loopback, and any address the system would send to from that same address. The services of
    /// the proxy's host that listen on every address, or trust what comes from the host itself, are the first
    /// thing such a request is after. True for a proxy that is meant to reach its own host.
    own_host: bool = false,

    /// Addresses of the public Internet (`isPublic`) that are not this host's own, any port.
    pub const public: Policy = .{ .allow = publicOnly };

    fn publicOnly(_: ?*anyopaque, _: target.Target, ip: netaddr.Ip) bool {
        return isPublic(ip);
    }
};

/// True for an address that is routed on the public Internet: none of the special-purpose registries of IANA
/// (RFC 6890 and what followed) lists it as loopback, private, link-local, shared, multicast, reserved or meant
/// for documentation or one protocol; nor is it 168.63.129.16, which is in no registry and answers only inside a
/// virtual network of Azure (its DNS and its agent's endpoint). The proxy's own public address is one, as any
/// other host's: `Policy.own_host` is what keeps that out.
///
/// An IPv4-mapped address and one of the NAT64 prefix `64:ff9b::/96` are judged by the IPv4 address they reach.
pub fn isPublic(ip: netaddr.Ip) bool {
    switch (ip.unmap()) {
        .v4 => |q| return isPublic4(q),
        .v6 => |b| {
            if (std.mem.eql(u8, b[0..12], &nat64)) return isPublic4(b[12..16].*);
            // Global unicast is 2000::/3; what is outside it is loopback, local, multicast or not assigned.
            if (b[0] & 0xe0 != 0x20) return false;
            const first = std.mem.readInt(u16, b[0..2], .big);
            const second = std.mem.readInt(u16, b[2..4], .big);
            // 2001::/23: Teredo, benchmarking, ORCHID and the other assignments to protocols.
            if (first == 0x2001 and second < 0x0200) return false;
            // 2001:db8::/32 and 3fff::/20: documentation.
            if (first == 0x2001 and second == 0x0db8) return false;
            if (first == 0x3fff and second < 0x1000) return false;
            // 2002::/16: 6to4, which reaches an IPv4 address nobody here has judged.
            if (first == 0x2002) return false;
            return true;
        },
    }
}

/// `64:ff9b::/96` (RFC 6052).
const nat64 = [_]u8{ 0x00, 0x64, 0xff, 0x9b } ++ @as([8]u8, @splat(0));

fn isPublic4(q: [4]u8) bool {
    return switch (q[0]) {
        // "This network", private, loopback.
        0, 10, 127 => false,
        // 100.64.0.0/10: shared between a provider and its customers.
        100 => q[1] & 0xc0 != 0x40,
        // 168.63.129.16: the platform's own address in every virtual network of Azure.
        168 => !(q[1] == 63 and q[2] == 129 and q[3] == 16),
        // 169.254.0.0/16: link-local.
        169 => q[1] != 254,
        // 172.16.0.0/12: private.
        172 => q[1] & 0xf0 != 0x10,
        // 192.0.0.0/24 protocols, 192.0.2.0/24 documentation, 192.88.99.0/24 6to4 relays, 192.168.0.0/16 private.
        192 => !(q[1] == 168 or (q[1] == 0 and (q[2] == 0 or q[2] == 2)) or (q[1] == 88 and q[2] == 99)),
        // 198.18.0.0/15 benchmarking, 198.51.100.0/24 documentation.
        198 => !(q[1] & 0xfe == 18 or (q[1] == 51 and q[2] == 100)),
        // 203.0.113.0/24: documentation.
        203 => !(q[1] == 0 and q[2] == 113),
        // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, with the broadcast address at its end.
        224...255 => false,
        else => true,
    };
}

const testing = std.testing;

test "the default policy: the edges of every range that is not the public Internet" {
    const cases = [_]struct { []const u8, bool }{
        .{ "0.0.0.0", false },                 .{ "0.255.255.255", false },        .{ "1.0.0.0", true },
        .{ "9.255.255.255", true },            .{ "10.0.0.0", false },             .{ "10.255.255.255", false },
        .{ "11.0.0.0", true },                 .{ "100.63.255.255", true },        .{ "100.64.0.0", false },
        .{ "100.127.255.255", false },         .{ "100.128.0.0", true },           .{ "126.255.255.255", true },
        .{ "127.0.0.1", false },               .{ "127.255.255.255", false },      .{ "128.0.0.0", true },
        .{ "168.63.129.16", false },           .{ "168.63.129.15", true },         .{ "168.63.129.17", true },
        .{ "168.63.128.16", true },            .{ "168.62.129.16", true },         .{ "168.63.130.16", true },
        .{ "169.253.255.255", true },          .{ "169.254.0.0", false },          .{ "169.254.169.254", false },
        .{ "169.255.0.0", true },              .{ "172.15.255.255", true },        .{ "172.16.0.0", false },
        .{ "172.31.255.255", false },          .{ "172.32.0.0", true },            .{ "192.0.0.0", false },
        .{ "192.0.0.255", false },             .{ "192.0.1.0", true },             .{ "192.0.2.0", false },
        .{ "192.0.2.255", false },             .{ "192.0.3.0", true },             .{ "192.88.98.255", true },
        .{ "192.88.99.0", false },             .{ "192.88.100.0", true },          .{ "192.167.255.255", true },
        .{ "192.168.0.0", false },             .{ "192.168.255.255", false },      .{ "192.169.0.0", true },
        .{ "192.1.0.0", true },                .{ "192.1.2.0", true },             .{ "192.2.99.0", true },
        .{ "198.17.255.255", true },           .{ "198.18.0.0", false },           .{ "198.19.255.255", false },
        .{ "198.20.0.0", true },               .{ "198.51.99.255", true },         .{ "198.51.100.0", false },
        .{ "198.51.101.0", true },             .{ "198.50.100.0", true },          .{ "203.0.112.255", true },
        .{ "203.0.113.0", false },             .{ "203.0.114.0", true },           .{ "203.1.113.0", true },
        .{ "223.255.255.255", true },          .{ "224.0.0.0", false },            .{ "239.255.255.255", false },
        .{ "240.0.0.0", false },               .{ "255.255.255.255", false },      .{ "8.8.8.8", true },

        .{ "::", false },                      .{ "::1", false },                  .{ "::2", false },
        .{ "1fff:ffff::", false },             .{ "2000::", true },                .{ "3fff:ffff::", true },
        .{ "4000::", false },                  .{ "fc00::1", false },              .{ "fd12:3456::1", false },
        .{ "fe80::1", false },                 .{ "ff02::1", false },              .{ "ff0e::1", false },
        .{ "2001::", false },                  .{ "2001:1ff:ffff::", false },      .{ "2001:200::", true },
        .{ "2001:db7:ffff::", true },          .{ "2001:db8::", false },           .{ "2001:db8:ffff::1", false },
        .{ "2001:db9::", true },               .{ "2001:4860:4860::8888", true },  .{ "2002::", false },
        .{ "2002:ffff::", false },             .{ "2003::", true },                .{ "3ffe:db8::", true },
        .{ "3fff::", false },                  .{ "3fff:fff:ffff::", false },      .{ "3fff:1000::", true },
        .{ "2000:db8::", true },               .{ "2a00:1450::1", true },
        // Judged by the IPv4 address they reach.
                 .{ "::ffff:127.0.0.1", false },
        .{ "::ffff:10.1.2.3", false },         .{ "::ffff:8.8.8.8", true },        .{ "64:ff9b::8.8.8.8", true },
        .{ "64:ff9b::127.0.0.1", false },      .{ "64:ff9b::192.168.1.1", false },
        // The local-use prefix of NAT64 beside it, and what only looks like the well-known one.
        .{ "64:ff9b:1::8.8.8.8", false },
        .{ "64:ff9b:0:0:0:1:808:808", false }, .{ "65:ff9b::8.8.8.8", false },
        // The IPv4-compatible form, long deprecated.
            .{ "::8.8.8.8", false },
    };
    for (cases) |c| {
        errdefer std.debug.print("  address: {s}\n", .{c[0]});
        try testing.expectEqual(c[1], isPublic(netaddr.parseIp(c[0]).?));
    }
    const asked: target.Target = try .parse("example.org", "443");
    try testing.expect(Policy.public.allow(null, asked, netaddr.parseIp("8.8.8.8").?));
    try testing.expect(!Policy.public.allow(null, asked, netaddr.parseIp("192.168.1.1").?));
}
