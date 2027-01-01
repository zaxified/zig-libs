// SPDX-License-Identifier: MIT

//! A TUN device as the device of a tunnel: an interface of this host whose packets this process reads and writes.
//! What the system routes to the interface is read here and goes into the tunnel; what comes out of the tunnel is
//! written here and the system takes it as received on the interface. `Routing` puts a tunnel's addresses and
//! routes on the interface through `netlink`, and takes away again what it put there.
//!
//! Opening one needs `CAP_NET_ADMIN` in the network namespace, and `/dev/net/tun`.

const std = @import("std");
const linux = std.os.linux;
const netaddr = @import("netaddr");
const netlink = @import("netlink");
const capsule = @import("capsule.zig");
const Device = @import("device.zig").Device;

pub const OpenError = error{
    /// No `/dev/net/tun` here: the kernel has no TUN driver.
    NoTunDriver,
    /// Not allowed to make an interface (`CAP_NET_ADMIN`), or to open the driver's file.
    AccessDenied,
    /// Longer than an interface's name may be (15 octets), or one the system refuses.
    InvalidName,
    /// An interface of that name exists, of whatever kind: `open` makes one and joins none.
    NameInUse,
    SystemResources,
    Unexpected,
};

/// `struct ifreq`: a name, and what an ioctl reads or writes beside it.
const Ifreq = extern struct {
    name: [16]u8 = @splat(0),
    value: extern union { flags: i16, index: i32, pad: [24]u8 } = .{ .pad = @splat(0) },
};

const TUNSETIFF = 0x400454ca;
const SIOCGIFINDEX = 0x8933;
const IFF_TUN = 0x0001;
/// No four octets of flags and protocol in front of each packet: a read gives an IP packet as it is.
const IFF_NO_PI = 0x1000;
/// Only a new interface: one of the name that exists already, a persistent TUN device too, is refused.
const IFF_TUN_EXCL = 0x8000;

pub const Tun = struct {
    fd: linux.fd_t,
    /// The interface's index, as `netlink` names it.
    index: u32,
    name_buf: [16]u8,
    name_len: u8,

    /// Makes an interface. `wanted` is its name, or a pattern with "%d" for which the system finds a number
    /// ("vpn%d"); empty for "tun%d". The interface is down, without an address, and gone when `close` is called
    /// or the process ends.
    pub fn open(wanted: []const u8) OpenError!Tun {
        if (wanted.len > 15) return error.InvalidName;
        const rc = linux.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NONBLOCK = true }, 0);
        const fd: linux.fd_t = switch (linux.errno(rc)) {
            .SUCCESS => @intCast(rc),
            .NOENT, .NODEV, .NXIO => return error.NoTunDriver,
            .ACCES, .PERM => return error.AccessDenied,
            .MFILE, .NFILE, .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        };
        errdefer _ = linux.close(fd);
        var request: Ifreq = .{};
        @memcpy(request.name[0..wanted.len], wanted);
        // The field has sixteen bits and the flag is its highest.
        request.value.flags = @bitCast(@as(u16, IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL));
        switch (linux.errno(linux.ioctl(fd, TUNSETIFF, @intFromPtr(&request)))) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.AccessDenied,
            .INVAL => return error.InvalidName,
            .BUSY, .EXIST => return error.NameInUse,
            .NOMEM, .NFILE, .MFILE => return error.SystemResources,
            else => return error.Unexpected,
        }
        // The system wrote the name it gave.
        const len = std.mem.findScalar(u8, &request.name, 0) orelse return error.Unexpected;
        var t: Tun = .{ .fd = fd, .index = 0, .name_buf = request.name, .name_len = @intCast(len) };
        t.index = indexOf(&request) orelse return error.Unexpected;
        return t;
    }

    fn indexOf(request: *Ifreq) ?u32 {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        const sock: linux.fd_t = @intCast(rc);
        defer _ = linux.close(sock);
        request.value = .{ .pad = @splat(0) };
        if (linux.errno(linux.ioctl(sock, SIOCGIFINDEX, @intFromPtr(request))) != .SUCCESS) return null;
        return if (request.value.index > 0) @intCast(request.value.index) else null;
    }

    /// Takes the interface away, with every address and route on it.
    pub fn close(t: *const Tun) void {
        _ = linux.close(t.fd);
    }

    pub fn name(t: *const Tun) []const u8 {
        return t.name_buf[0..t.name_len];
    }

    /// The device a `Proxy` or a `Link` forwards to.
    pub fn device(t: *const Tun) Device {
        return .{ .fd = t.fd };
    }

    /// Sets the longest packet the interface takes and brings it up. Give it what the tunnel carries
    /// (`Tunnel.maxPacket`, or a proxy's `max_packet`): the system then tells senders itself when a packet is too
    /// long, and nothing has to be dropped in the tunnel.
    pub fn up(t: *const Tun, nl: *netlink.Socket, mtu: u32) netlink.WriteError!void {
        return nl.linkSet(t.index, .{ .up = true, .mtu = mtu });
    }
};

/// Prefixes of routes that `Routing` keeps: a range of addresses can be many prefixes.
pub const max_routes = 256;

pub const ApplyError = netlink.WriteError || error{
    /// The routes, as prefixes, are more than `max_routes`.
    TooManyRoutes,
};

/// The addresses and routes of a tunnel on an interface, and the memory of which of them were put there here, so
/// that the next list takes away what is no longer in it and nothing else.
pub const Routing = struct {
    /// The interface.
    index: u32,
    /// Where the routes go. Another table than the main one needs a rule of the caller's that sends lookups there.
    table: u32 = netlink.RT_TABLE.MAIN,
    /// The metric of the routes; null for the system's.
    metric: ?u32 = null,
    /// What this value put there and has not taken away: nothing is left when the three counts are 0. Twice
    /// the addresses of one list, because the new ones are put there before the old ones go.
    addresses: [2 * capsule.max_addresses]netaddr.Prefix = undefined,
    n_addresses: usize = 0,
    /// An address went, and the routes that are kept have not been put again since (see `apply`).
    reassert: bool = false,
    routes: [max_routes]netaddr.Prefix = undefined,
    n_routes: usize = 0,
    pinned: [max_pinned]Pinned = undefined,
    n_pinned: usize = 0,

    pub const max_pinned = 4;

    const Pinned = struct { to: netaddr.Ip, gateway: ?netaddr.Ip, oif: u32, table: u32 };

    /// Makes the interface's addresses and routes those of a tunnel, as its ADDRESS_ASSIGN and its
    /// ROUTE_ADVERTISEMENT have them now. The interface has to be up (`Tun.up`).
    ///
    /// - An assigned address of full length becomes an address of the interface, the first sixteen of them that
    ///   differ. A wider prefix is not put there:
    ///   which of its addresses this host has is not the proxy's to say. A refusal is no address. A new address
    ///   is put there before an old one goes, and the routes that stay are put again behind an address that
    ///   went: the system drops an interface's IPv4 routes with its last IPv4 address.
    /// - A route for every protocol becomes routes through the interface. One for a single protocol is left out:
    ///   the system routes by address, and would send every protocol there.
    /// - A route for a whole family is installed as its two halves, which win over the host's default route
    ///   without replacing it: the default is as it was when the tunnel is gone. **Pin the proxy first** (`pin`),
    ///   or the packets that carry the tunnel go into the tunnel.
    ///
    /// What exists already and was not put there by this value is `error.Exists`, and what was done before the
    /// error stays remembered: the same call again goes on from there.
    pub fn apply(r: *Routing, nl: *netlink.Socket, gpa: std.mem.Allocator, addresses: []const capsule.Address, routes: []const capsule.Route) (ApplyError || error{OutOfMemory})!void {
        var want_addresses: [capsule.max_addresses]netaddr.Prefix = undefined;
        var n_want_addresses: usize = 0;
        for (addresses) |a| {
            if (a.isRefusal() or !a.prefix.isSingleIp()) continue;
            if (n_want_addresses == want_addresses.len) break;
            if (indexOfPrefix(want_addresses[0..n_want_addresses], a.prefix) != null) continue;
            want_addresses[n_want_addresses] = a.prefix;
            n_want_addresses += 1;
        }
        var want_routes: [max_routes]netaddr.Prefix = undefined;
        var n_want_routes: usize = 0;
        for (routes) |route| {
            if (route.protocol != 0) continue;
            const prefixes = netaddr.summarize(gpa, route.range) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                // `capsule.readRoutes` gives none such.
                error.InvalidRange => continue,
            };
            defer gpa.free(prefixes);
            for (prefixes) |p| {
                // The whole family as its two halves.
                const halves: [2]netaddr.Prefix = if (p.bits == 0) .{
                    .{ .addr = p.addr, .bits = 1 },
                    .{ .addr = upperHalf(p.addr), .bits = 1 },
                } else .{ p, p };
                for (halves[0..if (p.bits == 0) 2 else 1]) |half| {
                    if (n_want_routes == want_routes.len) return error.TooManyRoutes;
                    want_routes[n_want_routes] = half;
                    n_want_routes += 1;
                }
            }
        }

        // Away first the routes that are no longer wanted.
        var i: usize = 0;
        while (i < r.n_routes) {
            if (indexOfPrefix(want_routes[0..n_want_routes], r.routes[i]) != null) {
                i += 1;
                continue;
            }
            try gone(nl.routeDel(r.routeSpec(&r.routes[i])));
            r.n_routes -= 1;
            r.routes[i] = r.routes[r.n_routes];
        }
        // The new addresses before the old ones go, so that an interface whose only address changes is never
        // without one.
        for (want_addresses[0..n_want_addresses]) |*p| {
            if (indexOfPrefix(r.addresses[0..r.n_addresses], p.*) != null) continue;
            try nl.addressAdd(r.addressSpec(p), .{});
            r.addresses[r.n_addresses] = p.*;
            r.n_addresses += 1;
        }
        i = 0;
        while (i < r.n_addresses) {
            if (indexOfPrefix(want_addresses[0..n_want_addresses], r.addresses[i]) != null) {
                i += 1;
                continue;
            }
            // Before the call: whatever it says, the address may be gone behind it.
            r.reassert = true;
            try gone(nl.addressDel(r.addressSpec(&r.addresses[i])));
            r.n_addresses -= 1;
            r.addresses[i] = r.addresses[r.n_addresses];
        }
        // With the last IPv4 address of an interface the system takes its IPv4 routes away, and says nothing:
        // what is kept is put again, and is there already where the system left it.
        if (r.reassert) {
            for (r.routes[0..r.n_routes]) |*p| nl.routeAdd(r.routeSpec(p), .{}) catch |err| switch (err) {
                error.Exists => {},
                else => return err,
            };
            r.reassert = false;
        }
        // Then the routes that are new, which may need an address to send from.
        for (want_routes[0..n_want_routes]) |*p| {
            if (indexOfPrefix(r.routes[0..r.n_routes], p.*) != null) continue;
            try nl.routeAdd(r.routeSpec(p), .{});
            r.routes[r.n_routes] = p.*;
            r.n_routes += 1;
        }
    }

    /// Keeps the way to `ip` as it is now: a route to that one address by the gateway and the interface the
    /// system uses for it today, which no route of the tunnel can then take over. For the proxy's own address,
    /// before `apply` puts routes on the interface that cover it. The route goes where the tunnel's go
    /// (`table`), so that it is looked up beside them. `clear` takes it away: a process that ends without it
    /// leaves the route behind, and `pin` of its next run finds it there (`error.Exists`).
    ///
    /// `error.ThroughTheTunnel`: the way to `ip` is the tunnel's interface already, which would pin the proxy
    /// into its own tunnel. It was called too late.
    pub fn pin(r: *Routing, nl: *netlink.Socket, ip: netaddr.Ip) (netlink.WriteError || error{ TooManyPinned, ThroughTheTunnel })!void {
        for (r.pinned[0..r.n_pinned]) |p| if (p.to.eql(ip)) return;
        if (r.n_pinned == max_pinned) return error.TooManyPinned;
        const now = try nl.routeGet(.{ .dst = ip.asSlice() });
        if (now.oif == r.index) return error.ThroughTheTunnel;
        const entry: Pinned = .{
            .to = ip,
            .gateway = netaddr.Ip.fromSlice(now.gateway[0..now.gateway_len]),
            .oif = now.oif,
            .table = r.table,
        };
        try nl.routeAdd(pinSpec(&entry), .{});
        r.pinned[r.n_pinned] = entry;
        r.n_pinned += 1;
    }

    /// Takes away everything `apply` and `pin` put there, as far as it is still there. Closing the TUN device
    /// takes its addresses and routes with it, but not what `pin` put on another interface. What the system
    /// would not take away stays remembered, for another `clear`: the three counts say whether anything is left.
    pub fn clear(r: *Routing, nl: *netlink.Socket) void {
        var left: usize = 0;
        for (r.routes[0..r.n_routes]) |p| gone(nl.routeDel(r.routeSpec(&p))) catch {
            r.routes[left] = p;
            left += 1;
        };
        r.n_routes = left;
        left = 0;
        for (r.addresses[0..r.n_addresses]) |p| gone(nl.addressDel(r.addressSpec(&p))) catch {
            r.addresses[left] = p;
            left += 1;
        };
        r.n_addresses = left;
        left = 0;
        for (r.pinned[0..r.n_pinned]) |p| gone(nl.routeDel(pinSpec(&p))) catch {
            r.pinned[left] = p;
            left += 1;
        };
        r.n_pinned = left;
        r.reassert = false;
    }

    fn addressSpec(r: *const Routing, p: *const netaddr.Prefix) netlink.AddressSpec {
        return .{ .ifindex = r.index, .local = p.addr.asSlice(), .prefixlen = p.bits };
    }

    fn routeSpec(r: *const Routing, p: *const netaddr.Prefix) netlink.RouteSpec {
        return .{
            .dst = p.addr.asSlice(),
            .dst_prefixlen = p.bits,
            .oif = r.index,
            .table = r.table,
            .priority = r.metric,
            // As `ip route add … dev` has it: on the link for IPv4, and no scope to speak of for IPv6.
            .scope = if (p.addr == .v4) netlink.RT_SCOPE.LINK else netlink.RT_SCOPE.UNIVERSE,
        };
    }

    fn pinSpec(p: *const Pinned) netlink.RouteSpec {
        return .{
            .dst = p.to.asSlice(),
            .dst_prefixlen = p.to.bitLen(),
            .gateway = if (p.gateway) |*g| g.asSlice() else null,
            .oif = p.oif,
            .table = p.table,
            .scope = if (p.gateway == null and p.to == .v4) netlink.RT_SCOPE.LINK else netlink.RT_SCOPE.UNIVERSE,
        };
    }

    /// What was to be taken away and is not there any more is as good as taken away.
    fn gone(result: netlink.WriteError!void) netlink.WriteError!void {
        return result catch |err| switch (err) {
            error.NotFound, error.AddressNotAvailable, error.NoSuchDevice => {},
            else => err,
        };
    }
};

fn indexOfPrefix(list: []const netaddr.Prefix, p: netaddr.Prefix) ?usize {
    for (list, 0..) |q, i| if (q.eql(p)) return i;
    return null;
}

/// The address in the middle of the family of `zero`: 128.0.0.0, or 8000::.
fn upperHalf(zero: netaddr.Ip) netaddr.Ip {
    var ip = zero;
    switch (ip) {
        .v4 => |*b| b[0] = 0x80,
        .v6 => |*b| b[0] = 0x80,
    }
    return ip;
}

const testing = std.testing;
const testkit = @import("testkit");
const make = @import("packets_test.zig");
const packet = @import("packet.zig");

/// Exit codes of the child: the namespace is not permitted, or it has no TUN driver.
const no_namespace = 77;
const no_tun = 78;

/// How far the body of a test got: a child that fails says where through its exit code, because a forked child
/// of a threaded process had better not print.
var step: u8 = 0;

fn at(n: u8) void {
    step = n;
}

fn must(ok: bool) error{Unmet}!void {
    if (!ok) return error.Unmet;
}

/// Runs `body` in a child that has its own network namespace and every capability in it. The test forks: a
/// threaded process cannot make a user namespace.
fn inNamespace(body: *const fn () anyerror!void) !void {
    const pid = linux.fork();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNET)) != .SUCCESS) linux.exit_group(no_namespace);
        body() catch |err| linux.exit_group(if (err == error.NoTunDriver or err == error.AccessDenied) no_tun else 100 + @as(u8, step));
        linux.exit_group(0);
    }
    var raw: i32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(pid), &raw, 0);
        if (linux.errno(rc) == .INTR) continue;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        break;
    }
    const status: u32 = @bitCast(raw);
    if (status == no_namespace << 8) return testkit.skip("connectip tun: no unprivileged network namespace here", .{});
    if (status == no_tun << 8) return testkit.skip("connectip tun: no TUN device can be made here", .{});
    if (status != 0) {
        std.debug.print("  in the namespace: failed after step {d} (wait status {x})\n", .{ @as(i64, status >> 8) - 100, status });
        return error.FailedInNamespace;
    }
}

const child_gpa = std.heap.page_allocator; // global-alloc-ok: tests only, in the forked child of a test, where the test's allocator is the parent's and the child ends with `exit`

fn udpSocket() !linux.fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    try must(linux.errno(rc) == .SUCCESS);
    return @intCast(rc);
}

fn sendTo(fd: linux.fd_t, ip: [4]u8, port: u16, payload: []const u8) linux.E {
    const to: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.bytesToValue(u32, &ip) };
    return linux.errno(linux.sendto(fd, payload.ptr, payload.len, 0, @ptrCast(&to), @sizeOf(linux.sockaddr.in)));
}

fn prefixOf(text: []const u8) netaddr.Prefix {
    return netaddr.parsePrefix(text).?;
}

fn assigned(text: []const u8) capsule.Address {
    return .{ .prefix = prefixOf(text) };
}

/// The next IPv4 packet the system sent to the device, if one is there. An interface that is up has IPv6 on it,
/// and the system sends what that needs (router solicitations, listener reports) whenever it likes.
fn nextV4(dev: Device, buf: []u8) ?[]u8 {
    while (true) switch (dev.read(buf)) {
        .packet => |ip| if (ip[0] >> 4 == 4) return ip,
        .too_long => {},
        .none, .failed => return null,
    };
}

/// The lowest descriptor that is free: the one the next to be opened gets.
fn lowestFree() linux.fd_t {
    const rc = linux.eventfd(0, linux.EFD.CLOEXEC);
    if (linux.errno(rc) != .SUCCESS) return -1;
    _ = linux.close(@intCast(rc));
    return @intCast(rc);
}

/// The interface the system would send a packet to `ip` through.
fn wayTo(nl: *netlink.Socket, ip: [4]u8) !u32 {
    return (try nl.routeGet(.{ .dst = &ip })).oif;
}

fn interfaceBody() anyerror!void {
    at(1);
    const tun: Tun = try .open("cip%d");
    defer tun.close();
    try must(std.mem.eql(u8, tun.name(), "cip0"));
    try must(tun.index != 0);
    var nl = try netlink.Socket.open(child_gpa);
    defer nl.close();
    at(2);
    // Down and without an address at first; then up, with the MTU that was asked for.
    var link = try nl.linkByIndex(tun.index);
    try must(std.mem.eql(u8, link.name(), "cip0"));
    try must(link.flags & netlink.IFF.UP == 0);
    try tun.up(&nl, 1400);
    link = try nl.linkByIndex(tun.index);
    try must(link.flags & netlink.IFF.UP != 0);
    try must(link.mtu == 1400);
    at(3);
    // A second one of the pattern gets the next number; a name that an interface has, of whatever kind, is taken.
    const second: Tun = try .open("cip%d");
    try must(std.mem.eql(u8, second.name(), "cip1"));
    try must(second.index != tun.index);
    second.close();
    // Closed, its name is free again; and a name may have fifteen octets, and not one more.
    const again: Tun = try .open("cip1");
    again.close();
    const longest: Tun = try .open("fifteen-octets-");
    try must(std.mem.eql(u8, longest.name(), "fifteen-octets-"));
    longest.close();
    try must(Tun.open("sixteen-octets--") == error.InvalidName);
    // A refusal leaves nothing open behind it.
    const free = lowestFree();
    try must(Tun.open("cip0") == error.NameInUse);
    try must(Tun.open("lo") == error.NameInUse);
    try must(Tun.open("a-name-too-long-for-it") == error.InvalidName);
    try must(Tun.open("ci/p") == error.InvalidName);
    try must(lowestFree() == free);

    at(4);
    // An address of the tunnel and a route: what the system sends there is read from the device.
    var routing: Routing = .{ .index = tun.index };
    try routing.apply(&nl, child_gpa, &.{ assigned("10.9.0.2/32"), capsule.Address.refusal(7, .v4), assigned("10.9.8.0/24") }, &.{
        .of(prefixOf("10.9.1.0/24"), 0),
        .of(prefixOf("10.9.2.0/24"), 17),
    });
    try must(routing.n_addresses == 1 and routing.n_routes == 1);
    const addresses = try nl.addresses(.{ .ifindex = tun.index, .family = netlink.AF.INET });
    defer child_gpa.free(addresses);
    try must(addresses.len == 1);
    try must(std.mem.eql(u8, addresses[0].bytes(), &.{ 10, 9, 0, 2 }) and addresses[0].prefixlen == 32);
    at(5);
    const sock = try udpSocket();
    defer _ = linux.close(sock);
    try must(sendTo(sock, .{ 10, 9, 1, 5 }, 7, "into the tunnel") == .SUCCESS);
    // The route for one protocol was left out.
    try must(sendTo(sock, .{ 10, 9, 2, 5 }, 7, "nowhere") == .NETUNREACH);
    const dev = tun.device();
    var buf: [1401]u8 = undefined;
    const sent = nextV4(dev, &buf) orelse return error.Unmet;
    const h = try packet.parse(sent);
    try must(h.src.eql(.{ .v4 = .{ 10, 9, 0, 2 } }) and h.dst.eql(.{ .v4 = .{ 10, 9, 1, 5 } }) and h.protocol == 17);
    const udp = make.readUdp4(sent).?;
    try must(udp.to == 7 and std.mem.eql(u8, udp.payload, "into the tunnel"));
    try must(nextV4(dev, &buf) == null);
    at(6);
    // And what is written to the device the system takes as received: the answer reaches the socket.
    var answer: [128]u8 = undefined;
    try must(dev.write(make.udp4(&answer, .{ 10, 9, 1, 5 }, .{ 10, 9, 0, 2 }, 7, udp.from, "out of it")) == .sent);
    var got: [64]u8 = undefined;
    var tries: usize = 0;
    const n = while (tries < 200) : (tries += 1) {
        const rc = linux.recvfrom(sock, &got, got.len, 0, null, null);
        if (linux.errno(rc) == .SUCCESS) break rc;
        var ts: linux.timespec = .{ .sec = 0, .nsec = 5 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
    } else return error.Unmet;
    try must(std.mem.eql(u8, got[0..n], "out of it"));
    at(7);
    // What is neither IPv4 nor IPv6 by its first four bits is not taken, and the device goes on.
    try must(dev.write("\x00 is no version") == .dropped);

    at(8);
    // The next lists take away what is not in them, and keep what is.
    try routing.apply(&nl, child_gpa, &.{ assigned("10.9.0.2/32"), assigned("10.9.0.3/32") }, &.{.of(prefixOf("10.9.3.0/24"), 0)});
    try must(routing.n_addresses == 2 and routing.n_routes == 1);
    try must(sendTo(sock, .{ 10, 9, 1, 5 }, 7, "gone") == .NETUNREACH);
    try must(sendTo(sock, .{ 10, 9, 3, 5 }, 7, "there") == .SUCCESS);
    try must(nextV4(dev, &buf) != null);
    // The same lists again change nothing and fail nothing.
    try routing.apply(&nl, child_gpa, &.{ assigned("10.9.0.2/32"), assigned("10.9.0.3/32") }, &.{.of(prefixOf("10.9.3.0/24"), 0)});
    try must(routing.n_addresses == 2 and routing.n_routes == 1);
    at(9);
    // An address that is there already and is not this value's: said, before an address of its own went, and
    // the call again goes on.
    try nl.addressAdd(.{ .ifindex = tun.index, .local = &.{ 10, 9, 0, 9 }, .prefixlen = 32 }, .{});
    try must(routing.apply(&nl, child_gpa, &.{ assigned("10.9.0.4/32"), assigned("10.9.0.9/32") }, &.{}) == error.Exists);
    try must(routing.n_addresses == 3 and routing.n_routes == 0);
    try nl.addressDel(.{ .ifindex = tun.index, .local = &.{ 10, 9, 0, 9 }, .prefixlen = 32 });
    try routing.apply(&nl, child_gpa, &.{ assigned("10.9.0.4/32"), assigned("10.9.0.9/32") }, &.{});
    try must(routing.n_addresses == 2);
    const now = try nl.addresses(.{ .ifindex = tun.index, .family = netlink.AF.INET });
    defer child_gpa.free(now);
    try must(now.len == 2);
    at(10);
    // Ranges that are no prefixes are many prefixes each: more of them than are kept is said, and nothing changes.
    var many: [6]capsule.Route = undefined;
    for (&many, 0..) |*route, i| {
        const first: u8 = @intCast(20 + i);
        route.* = .{ .range = .{ .from = .{ .v4 = .{ first, 0, 0, 1 } }, .to = .{ .v4 = .{ first, 255, 255, 254 } } } };
    }
    try must(routing.apply(&nl, child_gpa, &.{ assigned("10.9.0.9/32"), assigned("10.9.0.4/32") }, &many) == error.TooManyRoutes);
    try must(routing.n_addresses == 2 and routing.n_routes == 0);
    try routing.apply(&nl, child_gpa, &.{ assigned("10.9.0.9/32"), assigned("10.9.0.4/32") }, many[0..1]);
    try must(routing.n_routes == 46);
    at(11);
    routing.clear(&nl);
    try must(routing.n_addresses == 0 and routing.n_routes == 0);
    const left = try nl.addresses(.{ .ifindex = tun.index, .family = netlink.AF.INET });
    defer child_gpa.free(left);
    try must(left.len == 0);
}

fn fullTunnelBody() anyerror!void {
    at(1);
    // An interface that plays the host's way out: 192.0.2.2/24 on it, and the default route by 192.0.2.1.
    const uplink: Tun = try .open("up%d");
    defer uplink.close();
    const tun: Tun = try .open("vpn%d");
    defer tun.close();
    var nl = try netlink.Socket.open(child_gpa);
    defer nl.close();
    try uplink.up(&nl, 1500);
    try tun.up(&nl, 1400);
    try nl.addressAdd(.{ .ifindex = uplink.index, .local = &.{ 192, 0, 2, 2 }, .prefixlen = 24 }, .{});
    try nl.routeAdd(.{ .gateway = &.{ 192, 0, 2, 1 }, .oif = uplink.index }, .{});
    try must(try wayTo(&nl, .{ 198, 51, 100, 1 }) == uplink.index);
    try must(try wayTo(&nl, .{ 8, 8, 8, 8 }) == uplink.index);

    at(2);
    // The proxy is at 198.51.100.1: its way is kept, and then the whole of IPv4 goes to the tunnel.
    var routing: Routing = .{ .index = tun.index };
    try routing.pin(&nl, .{ .v4 = .{ 198, 51, 100, 1 } });
    try routing.pin(&nl, .{ .v4 = .{ 198, 51, 100, 1 } });
    try must(routing.n_pinned == 1);
    try routing.apply(&nl, child_gpa, &.{assigned("10.9.0.2/32")}, &.{.all4});
    try must(routing.n_routes == 2);
    at(3);
    try must(try wayTo(&nl, .{ 8, 8, 8, 8 }) == tun.index);
    try must(try wayTo(&nl, .{ 200, 1, 1, 1 }) == tun.index);
    const kept = try nl.routeGet(.{ .dst = &.{ 198, 51, 100, 1 } });
    try must(kept.oif == uplink.index);
    try must(std.mem.eql(u8, kept.gateway[0..kept.gateway_len], &.{ 192, 0, 2, 1 }));
    // Its neighbour is not the proxy, and goes into the tunnel: to pin it now would keep it there.
    try must(try wayTo(&nl, .{ 198, 51, 100, 2 }) == tun.index);
    try must(routing.pin(&nl, .{ .v4 = .{ 198, 51, 100, 2 } }) == error.ThroughTheTunnel);
    try must(routing.n_pinned == 1);
    at(4);
    // The host's own default route was not touched: with the tunnel's routes gone it is the way again.
    routing.clear(&nl);
    try must(routing.n_pinned == 0);
    try must(try wayTo(&nl, .{ 8, 8, 8, 8 }) == uplink.index);
    const routes = try nl.routes(.{ .family = netlink.AF.INET });
    defer child_gpa.free(routes);
    for (routes) |*route| {
        // Nothing to the proxy's one address is left behind.
        try must(!(route.dst_prefixlen == 32 and std.mem.eql(u8, route.dstBytes(), &.{ 198, 51, 100, 1 })));
    }
    at(5);
    // An address on the link itself is pinned without a gateway.
    try routing.pin(&nl, .{ .v4 = .{ 192, 0, 2, 77 } });
    // No more than four are kept.
    for ([_]u8{ 1, 2, 3 }) |last| try routing.pin(&nl, .{ .v4 = .{ 203, 0, 113, last } });
    try must(routing.pin(&nl, .{ .v4 = .{ 203, 0, 113, 4 } }) == error.TooManyPinned);
    try routing.apply(&nl, child_gpa, &.{}, &.{.all4});
    const direct = try nl.routeGet(.{ .dst = &.{ 192, 0, 2, 77 } });
    try must(direct.oif == uplink.index and direct.gateway_len == 0);
    try must(try wayTo(&nl, .{ 203, 0, 113, 3 }) == uplink.index);
    try must(try wayTo(&nl, .{ 203, 0, 113, 4 }) == tun.index);
    routing.clear(&nl);
    try must(routing.n_pinned == 0 and routing.n_routes == 0 and routing.n_addresses == 0);
    at(6);
    // With a table of its own the tunnel's routes are there, and the proxy's way beside them.
    var other: Routing = .{ .index = tun.index, .table = 100 };
    try other.pin(&nl, .{ .v4 = .{ 198, 51, 100, 1 } });
    try other.apply(&nl, child_gpa, &.{assigned("10.9.0.2/32")}, &.{.all4});
    const in_table = try nl.routes(.{ .family = netlink.AF.INET });
    defer child_gpa.free(in_table);
    var pins: usize = 0;
    var halves: usize = 0;
    for (in_table) |*route| {
        if (route.dst_prefixlen == 32 and std.mem.eql(u8, route.dstBytes(), &.{ 198, 51, 100, 1 })) {
            try must(route.table == 100 and route.oif == uplink.index);
            pins += 1;
        }
        if (route.dst_prefixlen == 1) {
            try must(route.table == 100 and route.oif == tun.index);
            halves += 1;
        }
    }
    try must(pins == 1 and halves == 2);
    // No rule sends a lookup there, so the main table still decides.
    try must(try wayTo(&nl, .{ 8, 8, 8, 8 }) == uplink.index);
    other.clear(&nl);
    const after = try nl.routes(.{ .family = netlink.AF.INET });
    defer child_gpa.free(after);
    for (after) |*route| try must(route.table != 100);
}

fn replacedAddressBody() anyerror!void {
    at(1);
    const tun: Tun = try .open("cip%d");
    defer tun.close();
    var nl = try netlink.Socket.open(child_gpa);
    defer nl.close();
    try tun.up(&nl, 1400);
    const routes: []const capsule.Route = &.{.of(prefixOf("10.9.3.0/24"), 0)};
    var routing: Routing = .{ .index = tun.index };
    try routing.apply(&nl, child_gpa, &.{assigned("10.9.0.2/32")}, routes);
    try must(try wayTo(&nl, .{ 10, 9, 3, 5 }) == tun.index);
    at(2);
    // The proxy gives another address in place of the only one. The system drops an interface's IPv4 routes
    // with its last IPv4 address, so the route has to be there still, or again.
    try routing.apply(&nl, child_gpa, &.{assigned("10.9.0.3/32")}, routes);
    try must(routing.n_addresses == 1 and routing.n_routes == 1);
    try must(try wayTo(&nl, .{ 10, 9, 3, 5 }) == tun.index);
    at(3);
    const sock = try udpSocket();
    defer _ = linux.close(sock);
    const dev = tun.device();
    var buf: [1401]u8 = undefined;
    try must(sendTo(sock, .{ 10, 9, 3, 5 }, 7, "from the new one") == .SUCCESS);
    const sent = nextV4(dev, &buf) orelse return error.Unmet;
    try must((try packet.parse(sent)).src.eql(.{ .v4 = .{ 10, 9, 0, 3 } }));
    at(4);
    // No address at all for a while, as after an ADDRESS_ASSIGN that is empty: the route stays the tunnel's,
    // so that nothing for it goes another way in between; and with an address again packets leave from it.
    try routing.apply(&nl, child_gpa, &.{}, routes);
    try must(routing.n_addresses == 0 and routing.n_routes == 1);
    try must(try wayTo(&nl, .{ 10, 9, 3, 5 }) == tun.index);
    try routing.apply(&nl, child_gpa, &.{assigned("10.9.0.4/32")}, routes);
    try must(try wayTo(&nl, .{ 10, 9, 3, 5 }) == tun.index);
    _ = nextV4(dev, &buf);
    try must(sendTo(sock, .{ 10, 9, 3, 6 }, 7, "and on") == .SUCCESS);
    const next = nextV4(dev, &buf) orelse return error.Unmet;
    try must((try packet.parse(next)).src.eql(.{ .v4 = .{ 10, 9, 0, 4 } }));
    routing.clear(&nl);
}

fn boundsBody() anyerror!void {
    at(1);
    const tun: Tun = try .open("cip%d");
    defer tun.close();
    var nl = try netlink.Socket.open(child_gpa);
    defer nl.close();
    try tun.up(&nl, 1400);
    // Eighteen entries, the first of them twice, so seventeen that differ: the first sixteen become addresses.
    var list: [18]capsule.Address = undefined;
    list[0] = assigned("10.9.0.1/32");
    list[1] = list[0];
    for (list[2..], 2..) |*a, i| a.* = .{ .prefix = .{ .addr = .{ .v4 = .{ 10, 9, 0, @intCast(i) } }, .bits = 32 } };
    var routing: Routing = .{ .index = tun.index, .metric = 77 };
    const three = [_]capsule.Route{ .of(prefixOf("10.9.1.0/24"), 0), .of(prefixOf("10.9.2.0/24"), 0), .of(prefixOf("10.9.3.0/24"), 0) };
    try routing.apply(&nl, child_gpa, &list, &three);
    try must(routing.n_addresses == 16 and routing.n_routes == 3);
    const on = try nl.addresses(.{ .ifindex = tun.index, .family = netlink.AF.INET });
    defer child_gpa.free(on);
    try must(on.len == 16);
    at(2);
    // The routes have the metric that was asked for, and are of the link, as `ip route add … dev` makes them.
    const routes = try nl.routes(.{ .family = netlink.AF.INET });
    defer child_gpa.free(routes);
    var found: usize = 0;
    for (routes) |*route| {
        if (route.oif != tun.index or route.dst_prefixlen != 24 or route.table != netlink.RT_TABLE.MAIN) continue;
        try must(route.priority == 77 and route.scope == netlink.RT_SCOPE.LINK);
        found += 1;
    }
    try must(found == 3);
    at(3);
    // The first of the three goes: the two behind it are kept as what they are, and nothing is put twice.
    try routing.apply(&nl, child_gpa, &list, three[1..]);
    try must(routing.n_routes == 2);
    try must(try wayTo(&nl, .{ 10, 9, 2, 5 }) == tun.index);
    try must(try wayTo(&nl, .{ 10, 9, 3, 5 }) == tun.index);
    at(4);
    // What could not be taken away stays remembered, for a `clear` that can.
    var deaf = try netlink.Socket.open(child_gpa);
    _ = linux.close(deaf.fd);
    deaf.fd = -1;
    routing.clear(&deaf);
    try must(routing.n_routes == 2 and routing.n_addresses == 16);
    routing.clear(&nl);
    try must(routing.n_routes == 0 and routing.n_addresses == 0);
    const left = try nl.addresses(.{ .ifindex = tun.index, .family = netlink.AF.INET });
    defer child_gpa.free(left);
    try must(left.len == 0);
}

test "the lists of a tunnel on an interface: sixteen addresses that differ, routes with their metric, and what stays when one goes" {
    try inNamespace(boundsBody);
}

test "who may not make an interface is told that, and not something else" {
    if (linux.geteuid() == 0) return testkit.skip("connectip tun: root may make an interface", .{});
    if (Tun.open("cip%d")) |tun| {
        tun.close();
        return testkit.skip("connectip tun: this user may make an interface", .{});
    } else |err| switch (err) {
        error.NoTunDriver => return testkit.skip("connectip tun: no TUN driver here", .{}),
        else => try testing.expectEqual(error.AccessDenied, err),
    }
}

test "an interface whose only address the proxy replaces, or takes away, keeps the tunnel's routes" {
    try inNamespace(replacedAddressBody);
}

test "a TUN device is an interface: what the system routes to it is read, what is written the system receives" {
    try inNamespace(interfaceBody);
}

test "a tunnel for the whole of IPv4 wins over the host's default route without replacing it, and the pinned proxy stays outside" {
    try inNamespace(fullTunnelBody);
}

test "the upper half of a family begins at its middle; a prefix is found in a list by its address and its length" {
    try testing.expect(upperHalf(.{ .v4 = @splat(0) }).eql(.{ .v4 = .{ 128, 0, 0, 0 } }));
    try testing.expect(upperHalf(.{ .v6 = @splat(0) }).eql(netaddr.parseIp("8000::").?));
    try testing.expectEqual(1, indexOfPrefix(&.{ prefixOf("10.0.0.0/8"), prefixOf("10.0.0.0/9") }, prefixOf("10.0.0.0/9")).?);
    try testing.expectEqual(null, indexOfPrefix(&.{prefixOf("10.0.0.0/8")}, prefixOf("10.0.0.0/9")));
}
