// SPDX-License-Identifier: MIT

//! The client's tunnel on a device: what the device gives goes to the proxy, what the proxy sends goes to the
//! device, and what the proxy says about addresses and routes is told to a hook, which is where an interface gets
//! them (`Routing.apply`).
//!
//! `Link.run` is the whole of it and returns when the tunnel is over. It reads the stream on the task that called
//! it, reads the device on a thread of its own, and in a tunnel of QUIC datagrams writes to the device from the
//! task that drives the connection, which never waits there: a device that takes no more loses the packet.
//!
//! Only what the tunnel is for passes: out, a packet from an address the proxy assigned to a destination the proxy
//! routes to; in, a packet to an address the proxy assigned. The proxy checks the first itself (RFC 9484 sections
//! 4.7.1 and 4.7.3), so what is dropped here is what would be dropped there, a datagram later.
//!
//! No hop is taken from a packet here (section 7.2 takes one upon encapsulation). That is right for a device that
//! is an interface of this host: what the host sends itself loses none, and what the host forwards for others
//! lost one when the system routed it to the interface.

const std = @import("std");
const Io = std.Io;
const netaddr = @import("netaddr");
const capsule = @import("capsule.zig");
const client = @import("client.zig");
const device = @import("device.zig");
const packet = @import("packet.zig");
const Device = device.Device;
const Tunnel = client.Tunnel;

/// What the proxy said on the stream.
pub const Change = enum {
    /// `Link.assigned` is other now.
    assigned,
    /// `Link.routes` is other now.
    routes,
    /// The proxy asks for addresses (`Tunnel.requested`); `Link.assign` answers.
    requested,
};

pub const Hook = struct {
    ctx: ?*anyopaque = null,
    /// On the task of `run`, between two reads of the stream: the tunnel carries no word of the proxy while it
    /// runs, and packets go on.
    call: *const fn (ctx: ?*anyopaque, link: *Link, what: Change) void,
};

pub const Options = struct {
    /// The longest packet taken from the device: its MTU. A longer one is dropped and counted.
    max_packet: u16 = 1500,
    on_change: ?Hook = null,
};

pub const Stats = struct {
    /// Packets of the device that went to the proxy.
    to_proxy: u64 = 0,
    /// Packets of the proxy that went to the device.
    to_device: u64 = 0,
    /// Dropped: no IP packet, or one whose lengths do not agree with it.
    malformed: u64 = 0,
    /// Dropped on the way out: not from an assigned address.
    bad_source: u64 = 0,
    /// Dropped: out, to where the proxy does not route, or to an address no packet is forwarded to
    /// (`packet.staysOnLink`); in, not to an assigned address.
    bad_destination: u64 = 0,
    /// Dropped: longer than `Options.max_packet`, or than the tunnel carries now (`Tunnel.maxPacket`).
    too_long: u64 = 0,
    /// Dropped: the queue of the connection, or the device, took no more.
    no_room: u64 = 0,
};

pub const RunError = std.Thread.SpawnError || error{
    /// The device failed or was closed.
    DeviceGone,
    /// The tunnel ended otherwise than by the proxy's end of the stream or `stop`.
    Closed,
    Canceled,
    ReadFailed,
    /// The proxy broke a rule of the capsules (`client.ReceiveError`).
    Malformed,
    TooMany,
};

/// One tunnel on one device. It stays where it is from `run` to its return.
pub const Link = struct {
    io: Io,
    tunnel: *Tunnel,
    dev: Device,
    options: Options,
    waker: device.Waker,
    /// The stream's writer is one: the thread of the device (in a tunnel of capsules), `request` and `assign`.
    writing: Io.Mutex = .init,
    /// What the proxy said last, for the two tasks that check packets against it.
    state: Io.Mutex = .init,
    assigned_buf: [capsule.max_assigned]netaddr.Prefix = undefined,
    n_assigned: usize = 0,
    routes_buf: [capsule.max_routes]capsule.Route = undefined,
    n_routes: usize = 0,
    end: std.atomic.Value(End) = .init(.running),
    counts: [n_counts]std.atomic.Value(u64) = @splat(.init(0)),

    const End = enum(u8) { running, stopped, device_gone, send_failed };
    const Count = std.meta.FieldEnum(Stats);
    const n_counts = @typeInfo(Stats).@"struct".field_names.len;

    pub const InitError = error{ SystemResources, InvalidOptions };

    /// `tunnel` is one that `connect` opened and that nobody else reads or sends on; `dev` gives and takes whole
    /// IP packets (`Tun.device`). Neither becomes the link's: end them after `deinit`.
    pub fn init(io: Io, tunnel: *Tunnel, dev: Device, options: Options) InitError!Link {
        if (options.max_packet < 68) return error.InvalidOptions; // less than IPv4 asks of any link (RFC 791)
        return .{ .io = io, .tunnel = tunnel, .dev = dev, .options = options, .waker = try device.Waker.init() };
    }

    pub fn deinit(l: *Link) void {
        l.waker.deinit();
        l.* = undefined;
    }

    /// The addresses of this end, as the proxy's last ADDRESS_ASSIGN has them, without what it refused. For the
    /// hook and for after `run`.
    pub fn assigned(l: *const Link) []const netaddr.Prefix {
        return l.assigned_buf[0..l.n_assigned];
    }

    /// Where the proxy routes to, as its last ROUTE_ADVERTISEMENT has it. As `assigned`.
    pub fn routes(l: *const Link) []const capsule.Route {
        return l.routes_buf[0..l.n_routes];
    }

    pub fn stats(l: *const Link) Stats {
        var s: Stats = .{};
        inline for (@typeInfo(Stats).@"struct".field_names, 0..) |name, i| @field(s, name) = l.counts[i].load(.monotonic);
        return s;
    }

    fn count(l: *Link, what: Count) void {
        _ = l.counts[@backingInt(what)].fetchAdd(1, .monotonic);
    }

    /// `Tunnel.request` beside a running link.
    pub fn request(l: *Link, wanted: []const netaddr.Prefix) client.SayError!u62 {
        l.writing.lockUncancelable(l.io);
        defer l.writing.unlock(l.io);
        return l.tunnel.request(wanted);
    }

    /// `Tunnel.assign` beside a running link.
    pub fn assign(l: *Link, list: []const capsule.Address) client.SayError!void {
        l.writing.lockUncancelable(l.io);
        defer l.writing.unlock(l.io);
        return l.tunnel.assign(list);
    }

    /// From any task: ends `run`, which returns without an error. The stream is cut (`Upgraded.shutdown`), so the
    /// tunnel is over too.
    pub fn stop(l: *Link) void {
        l.giveUp(.stopped);
    }

    fn giveUp(l: *Link, why: End) void {
        // The first reason stays.
        _ = l.end.cmpxchgStrong(.running, why, .acq_rel, .acquire);
        l.waker.wake();
        l.tunnel.up.shutdown();
    }

    /// Carries packets both ways until the proxy ends the tunnel, `stop`, or a failure of either side. Needs
    /// 80 KiB of stack: a buffer for the longest packet, and what reads the stream beneath it.
    ///
    /// When it returns the tunnel is over: in a tunnel of capsules the stream is cut on the way out
    /// (`Upgraded.shutdown`), because the thread of the device may stand in a write that the proxy takes nothing
    /// of. `error.Closed` is also what a proxy that went while a packet was on its way out gives.
    pub fn run(l: *Link) RunError!void {
        const d = l.tunnel.datagrams;
        if (d) |handle| handle.listen(.{ .ctx = l, .call = heard });
        defer if (d) |handle| handle.listen(null);
        const thread = try std.Thread.spawn(.{}, fromDevice, .{l});
        defer {
            _ = l.end.cmpxchgStrong(.running, .stopped, .acq_rel, .acquire);
            // A QUIC datagram never waits; a write to the stream does, for as long as the proxy reads nothing.
            if (d == null) l.tunnel.up.shutdown();
            l.waker.wake();
            thread.join();
        }
        var buf: [client.max_prefix_len + packet.max_len]u8 = undefined;
        while (true) {
            const event = l.tunnel.next(&buf) catch |err| switch (l.end.load(.acquire)) {
                .stopped => return,
                .device_gone => return error.DeviceGone,
                .send_failed => return error.Closed,
                .running => switch (err) {
                    // A DATAGRAM capsule longer than any IP packet: skipped already.
                    error.BufferTooSmall => {
                        l.count(.too_long);
                        continue;
                    },
                    error.Closed => return error.Closed,
                    error.Canceled => return error.Canceled,
                    error.ReadFailed => return error.ReadFailed,
                    error.Malformed => return error.Malformed,
                    error.TooMany => return error.TooMany,
                },
            };
            switch (event orelse return l.ended()) {
                .packet => |ip| l.toDevice(ip),
                .assigned => {
                    l.state.lockUncancelable(l.io);
                    l.n_assigned = 0;
                    for (l.tunnel.assigned()) |a| {
                        if (a.isRefusal()) continue;
                        l.assigned_buf[l.n_assigned] = a.prefix;
                        l.n_assigned += 1;
                    }
                    l.state.unlock(l.io);
                    l.changed(.assigned);
                },
                .routes => {
                    l.state.lockUncancelable(l.io);
                    l.n_routes = l.tunnel.routes().len;
                    @memcpy(l.routes_buf[0..l.n_routes], l.tunnel.routes());
                    l.state.unlock(l.io);
                    l.changed(.routes);
                },
                .requested => l.changed(.requested),
            }
        }
    }

    /// The stream ended: by the proxy, or because something here cut it.
    fn ended(l: *Link) RunError!void {
        return switch (l.end.load(.acquire)) {
            .running, .stopped => {},
            .device_gone => error.DeviceGone,
            .send_failed => error.Closed,
        };
    }

    fn changed(l: *Link, what: Change) void {
        if (l.options.on_change) |hook| hook.call(hook.ctx, l, what);
    }

    /// `http3.datagram.Listener.call`: on the task that drives the connection, with its lock held.
    fn heard(ctx: ?*anyopaque, datagram: []const u8) void {
        const l: *Link = @ptrCast(@alignCast(ctx.?));
        l.toDevice(client.unwrap(datagram) orelse return);
    }

    /// One packet of the proxy: to the device, or nowhere.
    fn toDevice(l: *Link, ip: []const u8) void {
        const h = packet.parse(ip) catch return l.count(.malformed);
        if (!l.has(h.dst)) return l.count(.bad_destination);
        switch (l.dev.write(ip)) {
            .sent => l.count(.to_device),
            .dropped => l.count(.no_room),
            // Not `giveUp`: this may be the connection's own task, which cannot cut a stream of its own. The
            // thread of the device does it.
            .failed => {
                _ = l.end.cmpxchgStrong(.running, .device_gone, .acq_rel, .acquire);
                l.waker.wake();
            },
        }
    }

    fn has(l: *Link, ip: netaddr.Ip) bool {
        l.state.lockUncancelable(l.io);
        defer l.state.unlock(l.io);
        for (l.assigned()) |prefix| if (prefix.contains(ip)) return true;
        return false;
    }

    const Go = enum { yes, bad_source, bad_destination };

    fn mayGo(l: *Link, h: packet.Header) Go {
        l.state.lockUncancelable(l.io);
        defer l.state.unlock(l.io);
        const from = for (l.assigned()) |prefix| {
            if (prefix.contains(h.src)) break true;
        } else false;
        if (!from) return .bad_source;
        // RFC 9484 section 7.2: what is of one link is not forwarded beyond it, whatever the routes say.
        if (packet.staysOnLink(h.dst)) return .bad_destination;
        for (l.routes()) |route| if (route.allows(h.dst, h.protocol)) return .yes;
        return .bad_destination;
    }

    /// The thread of the device: each packet it gives to the proxy, or nowhere.
    fn fromDevice(l: *Link) void {
        // One octet behind the longest, to tell a longer one.
        var buf: [packet.max_len + 1]u8 = undefined;
        const room = buf[0 .. @as(usize, l.options.max_packet) + 1];
        while (true) {
            switch (device.wait(l.dev.fd, l.waker, null)) {
                .woken => switch (l.end.load(.acquire)) {
                    .running => {},
                    .stopped, .send_failed => return,
                    // Told by `toDevice`.
                    .device_gone => return l.tunnel.up.shutdown(),
                },
                .timeout => {},
                // A few at a time, so that a device that never stops does not keep a wake waiting.
                .readable => for (0..64) |_| switch (l.dev.read(room)) {
                    .none => break,
                    .too_long => l.count(.too_long),
                    .failed => return l.giveUp(.device_gone),
                    .packet => |ip| l.toProxy(ip) catch return l.giveUp(.send_failed),
                },
            }
        }
    }

    fn toProxy(l: *Link, ip: []const u8) error{Over}!void {
        const h = packet.parse(ip) catch return l.count(.malformed);
        switch (l.mayGo(h)) {
            .yes => {},
            .bad_source => return l.count(.bad_source),
            .bad_destination => return l.count(.bad_destination),
        }
        const capsules = l.tunnel.datagrams == null;
        if (capsules) l.writing.lockUncancelable(l.io);
        defer if (capsules) l.writing.unlock(l.io);
        l.tunnel.send(ip) catch |err| switch (err) {
            error.TooLarge => return l.count(.too_long),
            error.QueueFull, error.OutOfMemory => return l.count(.no_room),
            error.Closed, error.WriteFailed => return error.Over,
        };
        l.count(.to_proxy);
    }
};

const testing = std.testing;
const make = @import("packets_test.zig");

test "what comes for an address the tunnel does not have is not written to the device, and what is no packet is not either" {
    const pair = try device.pair();
    defer for (pair) |fd| {
        _ = std.os.linux.close(fd);
    };
    const far: Device = try .init(pair[1]);
    // Nothing of the tunnel is touched on the way to the device.
    var tunnel: Tunnel = undefined;
    var l: Link = try .init(testing.io, &tunnel, try .init(pair[0]), .{});
    defer l.deinit();
    l.assigned_buf[0] = netaddr.parsePrefix("10.9.0.2/32").?;
    l.assigned_buf[1] = netaddr.parsePrefix("10.77.0.0/24").?;
    l.n_assigned = 2;
    var out: [64]u8 = undefined;
    var got: [64]u8 = undefined;
    for ([_][4]u8{ .{ 10, 9, 0, 2 }, .{ 10, 77, 0, 200 } }) |to| {
        const ours = make.udp4(&out, .{ 192, 0, 2, 7 }, to, 53, 4000, "for us");
        l.toDevice(ours);
        try testing.expectEqualSlices(u8, ours, far.read(&got).packet);
    }
    l.toDevice(make.udp4(&out, .{ 192, 0, 2, 7 }, .{ 10, 9, 0, 3 }, 53, 4000, "for another"));
    l.toDevice(make.udp4(&out, .{ 192, 0, 2, 7 }, .{ 10, 77, 1, 0 }, 53, 4000, "for another"));
    l.toDevice("no packet");
    try testing.expect(far.read(&got) == .none);
    const s = l.stats();
    try testing.expectEqual(2, s.to_device);
    try testing.expectEqual(2, s.bad_destination);
    try testing.expectEqual(1, s.malformed);
    try testing.expectEqual(0, s.to_proxy + s.bad_source + s.too_long + s.no_room);
}

test "what leaves is from an assigned address and for a routed destination that is of no one link" {
    var tunnel: Tunnel = undefined;
    var l: Link = try .init(testing.io, &tunnel, .{ .fd = -1 }, .{});
    defer l.deinit();
    l.assigned_buf[0] = netaddr.parsePrefix("10.9.0.2/32").?;
    l.assigned_buf[1] = netaddr.parsePrefix("fd00:9::2/128").?;
    l.n_assigned = 2;
    l.routes_buf[0] = .all4;
    l.routes_buf[1] = .all6;
    l.n_routes = 2;
    const from4: netaddr.Ip = .{ .v4 = .{ 10, 9, 0, 2 } };
    const from6 = netaddr.parseIp("fd00:9::2").?;
    const Case = struct { src: netaddr.Ip, dst: []const u8, want: Link.Go };
    for ([_]Case{
        .{ .src = from4, .dst = "8.8.8.8", .want = .yes },
        .{ .src = from6, .dst = "2001:db8::1", .want = .yes },
        .{ .src = .{ .v4 = .{ 10, 9, 0, 3 } }, .dst = "8.8.8.8", .want = .bad_source },
        // With a route for everything: what stays on its link, and what is of none.
        .{ .src = from4, .dst = "224.0.0.251", .want = .bad_destination },
        .{ .src = from4, .dst = "169.254.1.1", .want = .bad_destination },
        .{ .src = from4, .dst = "255.255.255.255", .want = .bad_destination },
        .{ .src = from4, .dst = "127.0.0.1", .want = .bad_destination },
        .{ .src = from4, .dst = "0.0.0.0", .want = .bad_destination },
        .{ .src = from6, .dst = "ff02::1", .want = .bad_destination },
        .{ .src = from6, .dst = "fe80::1", .want = .bad_destination },
        .{ .src = from6, .dst = "::1", .want = .bad_destination },
    }) |c| {
        errdefer std.debug.print("  to {s}\n", .{c.dst});
        const h: packet.Header = .{ .src = c.src, .dst = netaddr.parseIp(c.dst).?, .protocol = 17, .hops = 64 };
        try testing.expectEqual(c.want, l.mayGo(h));
    }
    // Without the routes nothing is routed.
    l.n_routes = 0;
    try testing.expectEqual(.bad_destination, l.mayGo(.{ .src = from4, .dst = .{ .v4 = .{ 8, 8, 8, 8 } }, .protocol = 17, .hops = 64 }));
}

test "a link takes no device whose packets are shorter than IPv4 asks of a link" {
    var tunnel: Tunnel = undefined;
    const dev: Device = .{ .fd = -1 };
    try testing.expectError(error.InvalidOptions, Link.init(testing.io, &tunnel, dev, .{ .max_packet = 67 }));
    var l: Link = try .init(testing.io, &tunnel, dev, .{ .max_packet = 68 });
    l.deinit();
}
