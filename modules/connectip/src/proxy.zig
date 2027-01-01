// SPDX-License-Identifier: MIT

//! The proxy's side of CONNECT-IP (RFC 9484): one device for the IP packets of every tunnel (a TUN interface, most
//! often), and one call from a handler for each request, which gives the client its addresses and its routes and
//! stays for as long as the tunnel lasts.
//!
//! A packet of a client goes to the device when its source is an address the client was given and its destination
//! is one the proxy said it routes to. A packet the device gives goes to the tunnel that has its destination. One
//! thread reads the device for all tunnels. A tunnel takes the handler's thread, which reads the client's side of
//! the stream, and one more that writes what has to go there; what the client sends in QUIC datagrams goes to the
//! device on the task that drives the connection.
//!
//! Over HTTP/2 a tunnel takes neither (`Held`): the handler returns once it is open, what the client sends goes to
//! the device on the connection's task, and the thread of the device sends the other way.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const linux = std.os.linux;
const http = @import("http");
const http3 = @import("http3");
const netaddr = @import("netaddr");
const quic = @import("quic");
const capsule = @import("capsule.zig");
const device = @import("device.zig");
const packet = @import("packet.zig");
const scope = @import("scope.zig");
const Device = device.Device;
const stream = http3.capsule;

const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

/// The upgrade token and the `:protocol` of an extended CONNECT (RFC 9484 section 12.1).
pub const token = "connect-ip";

/// Addresses and prefixes one tunnel may be given by its handler (`Serve.addresses`).
pub const max_assigned = 8;

/// What happens to the TTL or Hop Limit of a packet before it goes on (RFC 9484 section 7.2).
pub const Hops = enum {
    /// Nothing. For a device whose other side routes: a TUN interface, where the system takes the hop.
    keep,
    /// One is taken before a packet of the device goes into a tunnel, and a packet that has none left is
    /// dropped; what comes out of a tunnel goes to the device as it came (the section: upon encapsulation, not
    /// upon decapsulation). For a device behind which nothing counts hops.
    take,
};

/// `template`, `routes` and `name` are not copied: they have to last as long as the proxy.
pub const Options = struct {
    /// Where the service is: the path and the query of a URI Template that may have `target` and `ipproto`
    /// (`scope.Template`). A template with an origin is taken too, and its origin is not looked at. A request
    /// has to be this template's expansion.
    template: []const u8 = scope.default_path,
    /// The addresses clients are given, one of each family that has a pool to each tunnel. The first address of
    /// a pool is its network's and the second is left for the proxy's own interface; clients get the ones behind
    /// them, and of IPv4 not the last. A pool has to hold `max_tunnels`.
    pool4: ?netaddr.Prefix = null,
    pool6: ?netaddr.Prefix = null,
    /// Where clients may send to: said to each (ROUTE_ADVERTISEMENT) and held against every packet. In the
    /// order of RFC 9484 section 4.7.3 (`capsule.routesInOrder`). What the host does with a packet that passes
    /// is its own routing and its own firewall: a route for everything lets a client reach the proxy's host and
    /// its network as far as those let it.
    routes: []const capsule.Route,
    /// The name of this proxy in the `Proxy-Status` of a refusal (RFC 9209): a token of 64 octets at the most
    /// that begins with a letter or `*`.
    name: []const u8 = "connectip",
    /// Tunnels at once. One more is refused with 503. Each holds its handler's thread and another, three descriptors
    /// and two buffers; over HTTP/2 a buffer and nothing else.
    max_tunnels: u32 = 64,
    /// The longest IP packet carried, either way; a longer one is dropped. Give the device the same (`Tun.up`).
    max_packet: u16 = 1500,
    /// A tunnel that carried no packet either way for this long is ended, and no later than at twice this.
    /// 0: never, which is what a VPN wants; a connection that is gone ends its tunnels by itself.
    idle_ms: u32 = 0,
    /// Over HTTP/1.1: a client that takes nothing of the stream for this long loses its tunnel
    /// (`http.Server.Upgraded.setWriteTimeout`, which needs a server whose options name a timeout of some kind:
    /// one that runs no clock bounds nothing). 0: never. Over HTTP/3 the server's own bound for an answer nobody
    /// takes holds instead (`write_timeout`), and without one such a client keeps its tunnel's place for as long
    /// as its connection lasts. Over HTTP/2 a tunnel never waits for its client: what the client has no room for
    /// is dropped, and the tunnel stays until it is idle or its connection ends.
    stall_ms: u32 = 10_000,
    hops: Hops = .keep,
};

/// What `Proxy.serve` is told about one request.
pub const Serve = struct {
    /// The datagrams of the request, from the server that serves it: `http3.Server.datagrams(req)`. Null where
    /// there are none: packets then go in capsules on the stream.
    datagrams: ?http3.Datagrams = null,
    /// In place of the pools, for a handler that knows who asks: what this client is given, addresses and whole
    /// prefixes, `max_assigned` at the most, with nothing set behind a prefix. What another tunnel has now is
    /// refused. An address of a pool may be given: the pool then passes it over for as long as that tunnel lasts.
    addresses: ?[]const netaddr.Prefix = null,
    /// In place of `Options.routes`, under the same rules.
    routes: ?[]const capsule.Route = null,
};

/// Counts since `init`. Each is read by itself: together they are no snapshot.
pub const Stats = struct {
    /// Tunnels that are open now.
    open: u32,
    /// The device failed, at a read or at a write: nothing is read from it any more, requests are refused, and
    /// the tunnels that are open carry nothing. A `stop` and a `start` with a device that works begin again.
    device_gone: bool,
    /// Requests that were accepted, and refused.
    opened: u64,
    refused: u64,
    /// Packets handed to the device, and to a client's connection or stream.
    to_device: u64,
    to_client: u64,
    /// Not forwarded, by the reason. Not an IP packet, or a datagram without a whole Context ID:
    malformed: u64,
    /// a datagram of a Context ID nobody registered (RFC 9484 section 6);
    other_context: u64,
    /// from a client, with a source it was not given (section 11: BCP 38); from the device, with a source that
    /// no packet leaves its link with (`packet.staysOnLink`);
    bad_source: u64,
    /// from a client, to where the proxy does not route for it, or outside what its request asked for;
    bad_destination: u64,
    /// from the device, for an address no tunnel has;
    no_tunnel: u64,
    /// from the device, for a tunnel whose request asked for another target or protocol;
    out_of_scope: u64,
    /// longer than `max_packet`, or than the client's connection carries in a datagram now (section 10.1);
    too_long: u64,
    /// no room where it had to go: the device, the connection's queue, the stream's;
    no_room: u64,
    /// no hop left to take (`Hops.take`).
    no_hops: u64,
    /// Tunnels the proxy ended: no packet for `idle_ms`; a client that took nothing of its stream.
    ended_idle: u64,
    ended_stalled: u64,
};

pub const ServeError = ResponseWriter.UpgradeError || ResponseWriter.SetHeaderError || std.Thread.SpawnError || error{
    Canceled,
    WriteFailed,
    /// The client's side of the stream ended inside a capsule (RFC 9297 section 3.3).
    Truncated,
    /// A capsule of the client's that breaks a rule of RFC 9484 section 4.7. The stream is reset.
    Malformed,
    /// An ADDRESS_REQUEST with more entries than `capsule.max_addresses`. The stream is reset.
    TooMany,
};

/// True for a request that asks for an IP tunnel: an extended CONNECT of "connect-ip" over HTTP/2 or HTTP/3, a GET
/// with `Upgrade: connect-ip` over HTTP/1.1 (RFC 9484 sections 4.2 and 4.4). For a handler that serves other
/// things too.
pub fn isRequest(req: *const Request) bool {
    if (req.connect_protocol) |name| return std.ascii.eqlIgnoreCase(name, token);
    if (req.protocol != .h1 or req.method != .get or req.head.http1_0) return false;
    const upgrade = req.header("upgrade") orelse return false;
    const connection = req.header("connection") orelse return false;
    return http.h1.tokenListContains(upgrade, token) and http.h1.tokenListContains(connection, "upgrade");
}

pub const Proxy = struct {
    /// Used by every handler at once: it has to be safe for threads.
    gpa: Allocator,
    io: Io,
    options: Options,
    template: scope.Template,
    /// The tunnels, by their place; a place gives a tunnel its addresses of the pools. Under `lock`.
    slots: []?*Tunnel,
    lock: Io.Mutex = .init,
    dev: ?Device = null,
    waker: device.Waker = undefined,
    thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),
    device_gone: std.atomic.Value(bool) = .init(false),
    open: std.atomic.Value(u32) = .init(0),
    counts: [count_fields]std.atomic.Value(u64) = @splat(.init(0)),

    const Count = enum { opened, refused, to_device, to_client, malformed, other_context, bad_source, bad_destination, no_tunnel, out_of_scope, too_long, no_room, no_hops, ended_idle, ended_stalled };
    const count_fields = @typeInfo(Count).@"enum".field_names.len;

    pub const InitError = error{ InvalidTemplate, InvalidOptions, OutOfMemory };

    /// `gpa` is used by every handler at once. The proxy has to stay where it is from `start` on. `deinit` it.
    pub fn init(gpa: Allocator, io: Io, options: Options) InitError!Proxy {
        const template: scope.Template = if (std.mem.find(u8, options.template, "://") != null)
            try .parse(options.template)
        else
            try .parsePath(options.template);
        // One that no request can be read from would refuse every client with a 404.
        if (!template.readable()) return error.InvalidTemplate;
        if (options.max_tunnels == 0 or options.max_packet == 0) return error.InvalidOptions;
        if (options.name.len == 0 or options.name.len > 64 or !http.h1.isToken(options.name)) return error.InvalidOptions;
        // RFC 9209 section 2: the name is an sf-token (RFC 8941 section 3.3.4), which no digit or sign begins.
        if (!std.ascii.isAlphabetic(options.name[0]) and options.name[0] != '*') return error.InvalidOptions;
        if (!routesGood(options.routes)) return error.InvalidOptions;
        if (options.pool4) |pool| if (pool.addr != .v4 or !poolHolds(pool, options.max_tunnels)) return error.InvalidOptions;
        if (options.pool6) |pool| if (pool.addr != .v6 or !poolHolds(pool, options.max_tunnels)) return error.InvalidOptions;
        const slots = try gpa.alloc(?*Tunnel, options.max_tunnels);
        @memset(slots, null);
        return .{ .gpa = gpa, .io = io, .options = options, .template = template, .slots = slots };
    }

    /// After `stop`, or without a `start`; and after the server that calls `serve` has stopped.
    pub fn deinit(p: *Proxy) void {
        p.stop();
        p.gpa.free(p.slots);
        p.* = undefined;
    }

    pub const StartError = std.Thread.SpawnError || error{ SystemResources, AlreadyStarted };

    /// Gives the proxy its device and starts the thread that reads it. Before the server takes requests: one
    /// that comes without a device is refused with 503. The device stays the caller's, and has to outlive `stop`.
    pub fn start(p: *Proxy, dev: Device) StartError!void {
        if (p.thread != null) return error.AlreadyStarted;
        p.waker = try .init();
        errdefer p.waker.deinit();
        p.stopping.store(false, .release);
        p.device_gone.store(false, .release);
        p.dev = dev;
        errdefer p.dev = null;
        p.thread = try std.Thread.spawn(.{}, fromDevice, .{p});
    }

    /// Ends the thread that reads the device. After the server has stopped, so that no tunnel is left; a `start`
    /// may follow.
    pub fn stop(p: *Proxy) void {
        const thread = p.thread orelse return;
        p.stopping.store(true, .release);
        p.waker.wake();
        thread.join();
        p.waker.deinit();
        p.thread = null;
        p.dev = null;
    }

    pub fn stats(p: *const Proxy) Stats {
        var s: Stats = undefined;
        s.open = p.open.load(.acquire);
        s.device_gone = p.device_gone.load(.acquire);
        inline for (@typeInfo(Count).@"enum".field_names, 0..) |name, i| @field(s, name) = p.counts[i].load(.acquire);
        return s;
    }

    fn count(p: *Proxy, what: Count) void {
        _ = p.counts[@backingInt(what)].fetchAdd(1, .monotonic);
    }

    /// Answers one request, whatever it is, and when it accepts stays for as long as the tunnel lasts, or over
    /// HTTP/2 leaves it to the proxy and returns. Call it from the handler, on its task, as the last thing it does:
    ///
    /// - 400 for a request that is not one for a tunnel (`isRequest`), that says it has content, or whose target
    ///   or protocol cannot be one; 404 for another path than the template's; 501 for a target that is a name;
    /// - 503 at `max_tunnels`, without a device, memory or descriptors, with no address to give, and for an
    ///   address of `Serve.addresses` that another tunnel has; 500 for lists of the handler's that break a rule;
    ///   these carry `Proxy-Status` where RFC 9209 has a type for them;
    /// - otherwise 2xx (101 over HTTP/1.1) with `Capsule-Protocol: ?1`, then an ADDRESS_ASSIGN and a
    ///   ROUTE_ADVERTISEMENT, and the tunnel.
    ///
    /// Who may use the proxy at all is the handler's to decide before the call: whoever gets a tunnel sends
    /// packets with the proxy's network behind them (RFC 9484 section 11). So is what carries the request:
    /// section 4 wants TLS or QUIC under a tunnel, and a request does not say whether it came that way (a
    /// gateway in front may have ended TLS), so a server that listens in the clear serves tunnels in the clear.
    ///
    /// An error means that the tunnel was reset or never answered; a tunnel that ended, whoever ended it, is no
    /// error.
    pub fn serve(p: *Proxy, req: *Request, rw: *ResponseWriter, how: Serve) ServeError!void {
        if (!isRequest(req)) return p.refuse(rw, 400, null, "not a request for an IP tunnel");
        // RFC 9297 section 3.2: a message of the capsule protocol has none of these, and one that has is malformed.
        for ([_][]const u8{ "content-length", "content-type", "transfer-encoding" }) |field| {
            if (req.header(field) != null) return p.refuse(rw, 400, null, "a request for a tunnel has no content");
        }
        var name_buf: [scope.max_name + 1]u8 = undefined;
        const asked = p.template.match(req.path, req.query, &name_buf) catch |err| switch (err) {
            error.NoMatch => return p.refuse(rw, 404, null, "no IP proxy at this path"),
            error.InvalidTarget, error.InvalidProtocol, error.InvalidEncoding => return p.refuse(rw, 400, null, "not a target and a protocol"),
        };
        if (asked.target == .name) return p.refuse(rw, 501, null, "a target by name is not served");
        const dev = p.dev orelse return p.refuse(rw, 503, "proxy_internal_error", "no device");
        // A tunnel would open and carry nothing.
        if (p.device_gone.load(.acquire)) return p.refuse(rw, 503, "proxy_internal_error", "the device is gone");
        const routes = how.routes orelse p.options.routes;
        if (!routesGood(routes)) return p.refuse(rw, 500, "proxy_internal_error", "routes out of order");
        if (how.addresses) |list| {
            if (list.len == 0 or list.len > max_assigned) return p.refuse(rw, 500, "proxy_internal_error", "addresses out of bounds");
            for (list) |a| {
                if (a.bits > a.width() or !a.masked().addr.eql(a.addr)) return p.refuse(rw, 500, "proxy_internal_error", "an address with bits behind its prefix");
            }
        }
        if (req.protocol == .h2) return p.serveHeld(req, rw, how, asked, dev);

        const pipe = device.pair() catch return p.refuse(rw, 503, "proxy_internal_error", "out of descriptors");
        defer for (pipe) |fd| {
            _ = linux.close(fd);
        };
        const waker = device.Waker.init() catch return p.refuse(rw, 503, "proxy_internal_error", "out of descriptors");
        defer waker.deinit();
        // What the thread of the stream reads from the pipe, and a capsule's value.
        const max_packet: usize = p.options.max_packet;
        const out_len = 1 + max_packet;
        const in_len = @max(8 + max_packet, capsule.max_value_len);
        const buffers = p.gpa.alloc(u8, out_len + in_len) catch
            return p.refuse(rw, 503, "proxy_internal_error", "out of memory");
        defer p.gpa.free(buffers);

        var assigned_buf: [max_assigned]netaddr.Prefix = undefined;
        var tunnel: Tunnel = .{
            .proxy = p,
            .dev = dev,
            .datagrams = how.datagrams,
            .routes = routes,
            .scope = asked,
            .pipe = pipe,
            .waker = waker,
            .out = buffers[0..out_len],
        };
        const slot = p.register(&tunnel, how.addresses, &assigned_buf) catch |err| return p.unplaced(rw, err);
        // From here the device's thread may hand packets to the tunnel: they wait in the pipe, or go out as QUIC
        // datagrams ahead of the answer.
        defer p.unregister(slot);

        try rw.addHeader(stream.header_name, stream.header_value);
        try rw.upgrade(token);
        const up = req.upgraded(rw) orelse return error.Unsupported;
        // Another thread writes while this one reads.
        try up.share();
        // The server took its own bound off the connection when it handed it over.
        up.setWriteTimeout(p.options.stall_ms);
        tunnel.up = up;
        p.count(.opened);
        // What the client may send from, and where to, before anything else is on the stream.
        try tunnel.sayAssigned(&.{});
        try tunnel.sayRoutes();

        // In this order backwards at the end: the thread, then the listener, then the place in the table, then
        // what all of them use.
        if (how.datagrams) |d| d.listen(.{ .ctx = &tunnel, .call = Tunnel.heard });
        defer if (how.datagrams) |d| d.listen(null);
        const thread = try std.Thread.spawn(.{}, Tunnel.toStream, .{&tunnel});
        const read = tunnel.fromStream(buffers[out_len..][0..in_len]);
        _ = tunnel.end.cmpxchgStrong(.running, .stopping, .acq_rel, .acquire);
        // The other thread may stand in a write that the client takes nothing of: over HTTP/1.1 this ends it,
        // and otherwise the server's own bound does.
        up.shutdown();
        waker.wake();
        thread.join();
        // Both looked at here, with the other thread gone, and not where the write failed: a bound that ends a
        // write cuts the stream itself, so the handler's read may end before the other thread knows why.
        if (tunnel.stalled.load(.acquire)) p.count(.ended_stalled);
        read catch |err| switch (err) {
            error.Malformed, error.TooMany => return err,
            // A tunnel the proxy ended itself was cut wherever the client's stream happened to be.
            error.Truncated => if (tunnel.end.load(.acquire) == .stopping) return err,
        };
    }

    /// The answer when `register` had no place.
    fn unplaced(p: *Proxy, rw: *ResponseWriter, err: RegisterError) ServeError!void {
        return switch (err) {
            error.Full => p.refuse(rw, 503, "connection_limit_reached", "too many tunnels"),
            error.InUse => p.refuse(rw, 503, null, "an address of this tunnel is another's now"),
            error.NoAddress => p.refuse(rw, 503, "proxy_internal_error", "no address to give"),
        };
    }

    // ── tunnels without a thread ─────────────────────────────────────────

    /// The tunnel, the answer and what stands first on its stream; then it is left to the connection and to the
    /// thread of the device.
    fn serveHeld(p: *Proxy, req: *Request, rw: *ResponseWriter, how: Serve, asked: scope.Scope, dev: Device) ServeError!void {
        const h = Held.create(p, how.routes, asked, dev) catch return p.refuse(rw, 503, "proxy_internal_error", "out of memory");
        h.slot = p.register(&h.tunnel, how.addresses, &h.assigned) catch |err| {
            h.destroy();
            return p.unplaced(rw, err);
        };
        errdefer p.drop(h);
        try rw.addHeader(stream.header_name, stream.header_value);
        try rw.upgrade(token);
        const up = req.upgraded(rw) orelse return error.Unsupported;
        h.tunnel.up = up;
        p.count(.opened);
        // What the client may send from, and where to, before anything else is on the stream.
        try h.tunnel.sayAssigned(&.{});
        try h.tunnel.sayRoutes();
        up.leave(&h.left) catch |err| switch (err) {
            error.Unsupported => return error.Unsupported,
            // The client is gone already.
            error.Closed, error.WriteFailed => return p.drop(h),
        };
        // The handler is still there, so nobody else has freed it.
        p.lock.lockUncancelable(p.io);
        defer p.lock.unlock(p.io);
        h.since = device.nowMs();
        h.armed = true;
        p.waker.wake();
    }

    fn drop(p: *Proxy, h: *Held) void {
        p.lock.lockUncancelable(p.io);
        defer p.lock.unlock(p.io);
        p.release(h);
    }

    /// Under `lock`.
    fn release(p: *Proxy, h: *Held) void {
        p.slots[h.slot] = null;
        _ = p.open.fetchSub(1, .release);
        h.destroy();
    }

    /// What the tunnels without a thread need now and then, on the thread of the device: an answer that found no
    /// room, and an end to the idle. In how many milliseconds to ask again; null: not before a wake.
    fn tend(p: *Proxy, now: u64) ?u32 {
        const idle_ms = p.options.idle_ms;
        var again: ?u32 = null;
        p.lock.lockUncancelable(p.io);
        defer p.lock.unlock(p.io);
        for (p.slots) |s| {
            const t = s orelse continue;
            const h = t.held orelse continue;
            if (!h.armed) continue;
            if (!h.pay()) again = @min(again orelse owed_ms, owed_ms);
            if (idle_ms == 0) continue;
            const passed = t.passed.load(.monotonic);
            if (passed != h.seen) {
                h.seen = passed;
                h.since = now;
            }
            const quiet = now -| h.since;
            if (quiet < idle_ms) {
                const left: u32 = @intCast(idle_ms - quiet);
                again = @min(again orelse left, left);
            } else if (h.left.end()) {
                p.count(.ended_idle);
                p.release(h);
            } else h.armed = false; // over before; `Held.onEnd` comes for it
        }
        return again;
    }

    /// How long an answer that found no room waits for the next try.
    const owed_ms = 20;

    /// An answer that is not the tunnel. `kind` is the Proxy Error Type of RFC 9209 section 2.3.
    fn refuse(p: *Proxy, rw: *ResponseWriter, status: u16, comptime kind: ?[]const u8, message: []const u8) ServeError!void {
        p.count(.refused);
        if (kind) |k| {
            var buf: [128]u8 = undefined;
            // `init` saw that the name has 64 octets at the most.
            const value = std.mem.print(&buf, "{s}; error={s}", .{ p.options.name, k }) catch unreachable;
            try rw.addHeader("Proxy-Status", value);
        }
        return rw.writeError(status, message);
    }

    const RegisterError = error{ Full, InUse, NoAddress };

    /// Finds a place for `t`, gives it its addresses (`given`, or one of each pool by the place), and makes it
    /// one the device's thread knows.
    fn register(p: *Proxy, t: *Tunnel, given: ?[]const netaddr.Prefix, buf: *[max_assigned]netaddr.Prefix) RegisterError!usize {
        p.lock.lockUncancelable(p.io);
        defer p.lock.unlock(p.io);
        const free = for (p.slots, 0..) |s, i| {
            if (s == null) break i;
        } else return error.Full;
        var n: usize = 0;
        const slot = if (given) |list| slot: {
            @memcpy(buf[0..list.len], list);
            n = list.len;
            if (n == 0) return error.NoAddress;
            if (p.taken(buf[0..n])) return error.InUse;
            break :slot free;
        } else for (p.slots[free..], free..) |s, i| {
            if (s != null) continue;
            n = 0;
            for ([_]?netaddr.Prefix{ p.options.pool4, p.options.pool6 }) |maybe| {
                const pool = maybe orelse continue;
                const ip = offset(pool.addr, @intCast(i + 2));
                buf[n] = .{ .addr = ip, .bits = ip.bitLen() };
                n += 1;
            }
            if (n == 0) return error.NoAddress;
            // A handler may have given a tunnel an address of a pool: the place that has it is passed over.
            if (!p.taken(buf[0..n])) break i;
        } else return error.NoAddress;
        t.assigned = buf[0..n];
        p.slots[slot] = t;
        _ = p.open.fetchAdd(1, .release);
        return slot;
    }

    /// True when a tunnel has an address of `list`: an address has one tunnel, because a packet for it has to go
    /// to one place. Under `lock`.
    fn taken(p: *const Proxy, list: []const netaddr.Prefix) bool {
        for (p.slots) |s| {
            const other = s orelse continue;
            for (other.assigned) |theirs| {
                for (list) |mine| if (theirs.overlaps(mine)) return true;
            }
        }
        return false;
    }

    fn unregister(p: *Proxy, slot: usize) void {
        p.lock.lockUncancelable(p.io);
        defer p.lock.unlock(p.io);
        p.slots[slot] = null;
        _ = p.open.fetchSub(1, .release);
    }

    /// What stands in front of a packet of the device: room for the header of a capsule, then the Context ID.
    const head_room = stream.max_header_len + 1;

    /// The thread of the device: every packet it gives goes to the tunnel that has its destination. It looks after
    /// the tunnels without a thread too, also once the device is gone.
    fn fromDevice(p: *Proxy) void {
        const dev = p.dev.?;
        // One octet behind the longest to tell a longer one.
        var buf: [head_room + packet.max_len + 1]u8 = undefined;
        const room = buf[0 .. head_room + @as(usize, p.options.max_packet) + 1];
        room[head_room - 1] = 0;
        // When `tend` is to be asked next.
        var due: ?u64 = null;
        while (true) {
            var limit: ?u32 = null;
            if (due) |at| {
                const now = device.nowMs();
                if (now >= at) {
                    limit = p.tend(now);
                    due = if (limit) |ms| now + ms else null;
                } else limit = @intCast(at - now);
            }
            const fd = if (p.device_gone.load(.acquire)) -1 else dev.fd;
            switch (device.wait(fd, p.waker, limit)) {
                // By `stop`, by a tunnel that found the device gone at a write, or by one that wants to be tended.
                .woken => {
                    if (p.stopping.load(.acquire)) return;
                    due = 0;
                },
                .timeout => {},
                // A few at a time, so that a device that never stops does not keep a wake waiting.
                .readable => for (0..64) |_| switch (dev.read(room[head_room..])) {
                    .none => break,
                    .too_long => p.count(.too_long),
                    .failed => {
                        p.device_gone.store(true, .release);
                        break;
                    },
                    .packet => |ip| p.toTunnel(room[0 .. head_room + ip.len]),
                },
            }
        }
    }

    /// One packet of the device, behind `head_room`: to the tunnel of its destination, or nowhere.
    fn toTunnel(p: *Proxy, room: []u8) void {
        const ip = room[head_room..];
        const h = packet.parse(ip) catch return p.count(.malformed);
        // Section 7.2: what is of one link is not forwarded beyond it.
        if (packet.staysOnLink(h.src)) return p.count(.bad_source);
        p.lock.lockUncancelable(p.io);
        defer p.lock.unlock(p.io);
        const t = for (p.slots) |s| {
            const t = s orelse continue;
            if (t.has(h.dst)) break t;
        } else return p.count(.no_tunnel);
        // ICMP comes from wherever a router stands (RFC 9484 section 7.2.1), whatever the request asked for.
        if (h.protocol != capsule.icmpOf(h.dst) and !t.scope.holds(h.src, h.protocol)) return p.count(.out_of_scope);
        if (p.options.hops == .take and !packet.takeHop(ip)) return p.count(.no_hops);
        if (t.held) |held| held.toClient(room) else t.toClient(room[head_room - 1 ..]);
    }
};

fn routesGood(routes: []const capsule.Route) bool {
    return routes.len <= capsule.max_routes and capsule.routesInOrder(routes);
}

/// True when `pool` has an address for each of `tunnels` beside the ones that are not given out: its first and
/// its second, and of IPv4 its last.
fn poolHolds(pool: netaddr.Prefix, tunnels: u32) bool {
    if (pool.bits > pool.width() or !pool.masked().addr.eql(pool.addr)) return false;
    const host_bits = pool.width() - pool.bits;
    // More than any count of tunnels can be.
    if (host_bits > 32) return true;
    const size = @as(u64, 1) << @intCast(host_bits);
    const kept: u64 = if (pool.addr == .v4) 3 else 2;
    return size >= kept + tunnels;
}

/// The address `n` behind `base`.
fn offset(base: netaddr.Ip, n: u32) netaddr.Ip {
    var ip = base;
    const bytes: []u8 = switch (ip) {
        .v4 => |*b| b,
        .v6 => |*b| b,
    };
    var carry: u64 = n;
    var i = bytes.len;
    while (i > 0 and carry != 0) {
        i -= 1;
        carry += bytes[i];
        bytes[i] = @truncate(carry);
        carry >>= 8;
    }
    return ip;
}

/// One tunnel whose handler has returned, or will once it is open.
const Held = struct {
    tunnel: Tunnel,
    left: http.Server.LeftTunnel = .{ .on_data = onData, .on_end = onEnd },
    capsules: stream.Assembler,
    slot: usize = 0,
    assigned: [max_assigned]netaddr.Prefix = undefined,
    /// The handler's routes: what it gave may be gone with it.
    routes: ?[]capsule.Route,
    /// The handler is done with it, and the thread of the device sends into it and ends it. Under `Proxy.lock`, as
    /// the two below. That lock is held around every call of `left` that sends or ends; the connection's own is
    /// taken under it, so what runs under that one (`onData`) never takes it.
    armed: bool = false,
    /// How many packets had passed when that was last looked at, and when it was last found to have grown.
    seen: u64 = 0,
    since: u64 = 0,
    /// Answers to ADDRESS_REQUESTs that found no room when they were made, in their order: those from `paid` up to
    /// `made`, each in the place of its number. `onData` alone adds one, and the thread of the device alone takes
    /// one away.
    answers: [max_owed]Answer = undefined,
    made: std.atomic.Value(u32) = .init(0),
    paid: std.atomic.Value(u32) = .init(0),

    /// A client that has as many to come and asks again takes nothing.
    const max_owed = 4;

    /// A whole capsule.
    const Answer = struct {
        buf: [stream.max_header_len + Tunnel.assigned_len]u8,
        len: usize,

        fn bytes(a: *const Answer) []const u8 {
            return a.buf[0..a.len];
        }
    };

    fn create(p: *Proxy, routes: ?[]const capsule.Route, asked: scope.Scope, dev: Device) Allocator.Error!*Held {
        const h = try p.gpa.create(Held);
        errdefer p.gpa.destroy(h);
        const own: ?[]capsule.Route = if (routes) |list| try p.gpa.dupe(capsule.Route, list) else null;
        errdefer if (own) |list| p.gpa.free(list);
        h.* = .{
            .tunnel = .{
                .proxy = p,
                .dev = dev,
                .datagrams = null,
                .routes = own orelse p.options.routes,
                .scope = asked,
                .held = h,
            },
            .capsules = .{ .buf = try p.gpa.alloc(u8, @max(8 + @as(usize, p.options.max_packet), capsule.max_value_len)) },
            .routes = own,
        };
        return h;
    }

    fn destroy(h: *Held) void {
        const gpa = h.tunnel.proxy.gpa;
        gpa.free(h.capsules.buf);
        if (h.routes) |list| gpa.free(list);
        gpa.destroy(h);
    }

    fn of(l: *http.Server.LeftTunnel) *Held {
        return @alignCast(@fieldParentPtr("left", l));
    }

    /// On the connection's task, with its lock held: the capsules of the client.
    fn onData(l: *http.Server.LeftTunnel, bytes: []const u8) http.Server.LeftTunnel.Next {
        const h = of(l);
        const t = &h.tunnel;
        var rest = bytes;
        while (h.capsules.take(&rest)) |c| {
            switch (t.judge(c.type, c.len) catch return .reset) {
                .skip => continue,
                .keep => {},
            }
            var requests: [capsule.max_addresses]capsule.Address = undefined;
            const asked = (t.heed(c.type, c.value, &requests) catch return .reset) orelse continue;
            const made = h.made.load(.monotonic);
            const owed = made -% h.paid.load(.acquire);
            if (owed == max_owed) {
                t.proxy.count(.ended_stalled);
                return .end;
            }
            const answer = &h.answers[made % max_owed];
            var value: [Tunnel.assigned_len]u8 = undefined;
            var w: Io.Writer = .fixed(&answer.buf);
            capsule.write(&w, capsule.address_assign, t.assignedValue(asked, &value)) catch unreachable; // it fits
            answer.len = w.end;
            // Behind those that wait, or now.
            if (owed == 0) if (l.reply(answer.bytes())) |_| continue else |err| switch (err) {
                error.WouldBlock => {},
                error.Closed => continue,
            };
            h.made.store(made +% 1, .release);
            t.proxy.waker.wake();
        }
        // A request too long to be answered is known by its header, whether more of it comes or not.
        if (h.capsules.header) |c| if (c.type == capsule.address_request and c.len > capsule.max_value_len) return .reset;
        // RFC 9297 section 3.3: a stream that ends inside a capsule is no stream that ended well.
        l.midway = !h.capsules.between();
        return .proceed;
    }

    fn onEnd(l: *http.Server.LeftTunnel, _: http.Server.LeftTunnel.End) void {
        const h = of(l);
        h.tunnel.proxy.drop(h);
    }

    /// The answers that are owed. False: there is still no room for all of them.
    fn pay(h: *Held) bool {
        while (true) {
            const paid = h.paid.load(.monotonic);
            if (paid == h.made.load(.acquire)) return true;
            h.left.send(h.answers[paid % max_owed].bytes()) catch |err| return err != error.WouldBlock;
            h.paid.store(paid +% 1, .release);
        }
    }

    /// One packet of the device for this client, behind `Proxy.head_room`. It never waits.
    fn toClient(h: *Held, room: []u8) void {
        const p = h.tunnel.proxy;
        if (!h.armed or !h.pay()) return p.count(.no_room);
        var buf: [stream.max_header_len]u8 = undefined;
        const header = stream.writeHeader(&buf, stream.datagram, @intCast(room.len - stream.max_header_len));
        const from = stream.max_header_len - header.len;
        @memcpy(room[from..stream.max_header_len], header);
        if (h.left.send(room[from..])) |_| {
            _ = h.tunnel.passed.fetchAdd(1, .monotonic);
            p.count(.to_client);
        } else |err| {
            p.count(.no_room);
            if (err == error.Closed) h.armed = false; // `onEnd` comes for it
        }
    }
};

/// One tunnel, for as long as `Proxy.serve` stays in it.
const Tunnel = struct {
    proxy: *Proxy,
    dev: Device,
    /// Set for one that outlives its handler. Then there is no pipe, no waker and no `out`.
    held: ?*Held = null,
    up: http.Server.Upgraded = undefined,
    datagrams: ?http3.Datagrams,
    /// What the client may send from. Set by `Proxy.register`, and the same for as long as the tunnel lasts.
    assigned: []const netaddr.Prefix = &.{},
    /// Where it may send to.
    routes: []const capsule.Route,
    /// What its request asked for.
    scope: scope.Scope,
    /// Packets for the client's stream wait here, each with its Context ID in front: the device's thread writes
    /// to the second end and never waits, the stream's thread reads the first.
    pipe: [2]linux.fd_t = .{ -1, -1 },
    waker: device.Waker = .{ .fd = -1 },
    /// One packet out of the pipe. The stream's thread alone uses it.
    out: []u8 = &.{},
    /// Who writes to the stream holds it: the stream's thread for its packets, the handler for an answer.
    writing: Io.Mutex = .init,
    /// Why the tunnel ends; the first reason stays.
    end: std.atomic.Value(End) = .init(.running),
    /// Packets that passed, either way: what the idle limit watches.
    passed: std.atomic.Value(u64) = .init(0),
    /// A write to the client's stream failed after it had stood for `stall_ms`: of the stream's thread, or of
    /// the handler with an answer.
    stalled: std.atomic.Value(bool) = .init(false),

    const End = enum(u8) {
        running,
        /// The handler leaves: the client ended the request, or its connection is gone.
        stopping,
        idle,
        /// The stream takes no more. This one stands over `stopping`.
        failed,
    };

    fn has(t: *const Tunnel, ip: netaddr.Ip) bool {
        for (t.assigned) |prefix| if (prefix.contains(ip)) return true;
        return false;
    }

    fn routesTo(t: *const Tunnel, ip: netaddr.Ip, protocol: u8) bool {
        if (packet.staysOnLink(ip) or !t.scope.holds(ip, protocol)) return false;
        for (t.routes) |route| if (route.allows(ip, protocol)) return true;
        return false;
    }

    /// `http3.datagram.Listener.call`: on the task that drives the connection, with its lock held.
    fn heard(ctx: ?*anyopaque, datagram: []const u8) void {
        const t: *Tunnel = @ptrCast(@alignCast(ctx.?));
        t.fromClient(datagram);
    }

    /// One HTTP Datagram of the client, from a QUIC datagram or a capsule: to the device as it came, or nowhere.
    fn fromClient(t: *Tunnel, datagram: []const u8) void {
        const p = t.proxy;
        const id = quic.varint.read(datagram) catch return p.count(.malformed);
        // Section 6: one of a Context ID that nobody registered is dropped.
        if (id.value != 0) return p.count(.other_context);
        const ip = datagram[id.len..];
        const h = packet.parse(ip) catch return p.count(.malformed);
        if (ip.len > p.options.max_packet) return p.count(.too_long);
        if (!t.has(h.src)) return p.count(.bad_source);
        if (!t.routesTo(h.dst, h.protocol)) return p.count(.bad_destination);
        switch (t.dev.write(ip)) {
            .sent => {
                _ = t.passed.fetchAdd(1, .monotonic);
                p.count(.to_device);
            },
            .dropped => p.count(.no_room),
            .failed => {
                // The thread of the device is told, and reads no more.
                p.device_gone.store(true, .release);
                p.waker.wake();
                p.count(.no_room);
            },
        }
    }

    /// One packet of the device for this client, with its Context ID in front. On the device's thread, which
    /// holds the table: it never waits.
    fn toClient(t: *Tunnel, datagram: []const u8) void {
        const p = t.proxy;
        if (t.datagrams) |d| {
            if (d.send(datagram)) |_| {
                _ = t.passed.fetchAdd(1, .monotonic);
                return p.count(.to_client);
            } else |err| switch (err) {
                // RFC 9484 section 10.1: one that does not fit a QUIC datagram is dropped, not put in a capsule.
                error.TooLarge => return p.count(.too_long),
                error.QueueFull, error.OutOfMemory, error.Closed => return p.count(.no_room),
                // The client takes no QUIC datagrams, or has not said yet: the stream carries it.
                error.Unsupported => {},
            }
        }
        while (true) {
            const rc = linux.sendto(t.pipe[1], datagram.ptr, datagram.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
            switch (linux.errno(rc)) {
                // Counted as carried when the stream has it.
                .SUCCESS => return,
                .INTR => continue,
                else => return p.count(.no_room),
            }
        }
    }

    /// The most `assignedValue` writes: an entry has 26 octets at the most.
    const assigned_len = (max_assigned + capsule.max_addresses) * 26;

    fn sayAssigned(t: *Tunnel, requests: []const capsule.Address) error{WriteFailed}!void {
        var value: [assigned_len]u8 = undefined;
        return t.say(capsule.address_assign, t.assignedValue(requests, &value));
    }

    /// The value of an ADDRESS_ASSIGN with what the tunnel has, and with an answer to each of `requests` (RFC 9484
    /// section 4.7.2): the address it has, where the request asks for that one or for any of its kind, and a
    /// refusal otherwise.
    fn assignedValue(t: *const Tunnel, requests: []const capsule.Address, value: *[assigned_len]u8) []const u8 {
        var list: [max_assigned + capsule.max_addresses]capsule.Address = undefined;
        var answered: [max_assigned]bool = @splat(false);
        var n: usize = t.assigned.len;
        for (requests) |want| {
            list[n] = .refusal(want.request_id, std.meta.activeTag(want.prefix.addr));
            for (t.assigned, 0..) |have, i| {
                if (std.meta.activeTag(have.addr) != std.meta.activeTag(want.prefix.addr)) continue;
                const any = want.isUnspecified() and want.prefix.bits == have.bits;
                if (!any and !want.prefix.eql(have)) continue;
                list[n] = .{ .request_id = want.request_id, .prefix = have };
                answered[i] = true;
                break;
            }
            n += 1;
        }
        // In front what answers no request, each once.
        var first: usize = t.assigned.len;
        var i = t.assigned.len;
        while (i > 0) {
            i -= 1;
            if (answered[i]) continue;
            first -= 1;
            list[first] = .{ .prefix = t.assigned[i] };
        }
        // The addresses are sound: `Proxy.serve` saw to the handler's, and the pools give whole ones.
        return capsule.writeAddresses(value, list[first..n]) catch unreachable;
    }

    fn sayRoutes(t: *Tunnel) error{WriteFailed}!void {
        var value: [capsule.max_value_len]u8 = undefined;
        // `Proxy.init` and `Proxy.serve` saw their order and their count.
        return t.say(capsule.route_advertisement, capsule.writeRoutes(&value, t.routes) catch unreachable);
    }

    fn say(t: *Tunnel, kind: u62, value: []const u8) error{WriteFailed}!void {
        const io = t.proxy.io;
        t.writing.lockUncancelable(io);
        defer t.writing.unlock(io);
        const began = device.nowMs();
        errdefer t.stood(began);
        try capsule.write(t.up.writer, kind, value);
        try t.up.writer.flush();
    }

    /// After a write that failed: one that had stood since `began` for as long as a client may take nothing
    /// failed for that reason. A connection that broke fails at once; one whose client takes nothing fails when a
    /// bound ends the wait, the proxy's own or the server's.
    fn stood(t: *Tunnel, began: u64) void {
        const stall_ms = t.proxy.options.stall_ms;
        if (stall_ms != 0 and device.nowMs() - began >= stall_ms) t.stalled.store(true, .release);
    }

    /// What is to be done with a capsule of the client, by its header. RFC 9297 section 3.2: an unknown one is
    /// skipped; one too long to keep is read through. A request that long cannot be answered entry by entry, as
    /// section 4.7.2 asks.
    fn judge(t: *Tunnel, kind: u62, len: u62) error{TooMany}!enum { keep, skip } {
        const limit: usize = switch (kind) {
            stream.datagram => 8 + @as(usize, t.proxy.options.max_packet),
            capsule.address_request, capsule.address_assign, capsule.route_advertisement => capsule.max_value_len,
            else => return .skip,
        };
        if (len <= limit) return .keep;
        if (kind == capsule.address_request) return error.TooMany;
        if (kind == stream.datagram) t.proxy.count(.too_long);
        return .skip;
    }

    /// One capsule of the client that `judge` keeps. What it asks for and is to be answered (`assignedValue`), in
    /// `requests`; null for every other.
    fn heed(t: *Tunnel, kind: u62, value: []const u8, requests: *[capsule.max_addresses]capsule.Address) error{ Malformed, TooMany }!?[]const capsule.Address {
        switch (kind) {
            stream.datagram => t.fromClient(value),
            capsule.address_request => return try capsule.readRequest(value, requests),
            // A client that assigns addresses or advertises routes wants a network behind it reached: nothing
            // here routes to one. What it sends is read for its form (section 4.7), and has no effect.
            capsule.address_assign => {
                _ = capsule.readAddresses(value, requests) catch |err| switch (err) {
                    error.Malformed => return error.Malformed,
                    error.TooMany => {},
                };
            },
            else => {
                var routes: [capsule.max_routes]capsule.Route = undefined;
                _ = capsule.readRoutes(value, &routes) catch |err| switch (err) {
                    error.Malformed => return error.Malformed,
                    error.TooMany => {},
                };
            },
        }
        return null;
    }

    /// The handler's part: the capsules of the client's side of the stream, until it ends or is cut.
    fn fromStream(t: *Tunnel, buf: []u8) error{ Truncated, Malformed, TooMany }!void {
        const r = t.up.reader;
        while (true) {
            const h = (stream.next(r) catch |err| switch (err) {
                error.Truncated => return error.Truncated,
                // Reset by the client, gone with its connection, or cut by the stream's thread.
                error.ReadFailed => return,
            }) orelse return;
            if (try t.judge(h.type, h.len) == .skip) {
                stream.skip(r, h.len) catch |err| switch (err) {
                    error.Truncated => return error.Truncated,
                    error.ReadFailed => return,
                };
                continue;
            }
            const value = buf[0..@intCast(h.len)];
            r.readSliceAll(value) catch |err| switch (err) {
                error.EndOfStream => return error.Truncated,
                error.ReadFailed => return,
            };
            var requests: [capsule.max_addresses]capsule.Address = undefined;
            // A stream that takes no answer ends the tunnel by itself.
            if (try t.heed(h.type, value, &requests)) |asked| t.sayAssigned(asked) catch return;
        }
    }

    /// The thread of the stream: what waits in the pipe goes to the client as capsules, and the tunnel's own
    /// reasons to end are found here.
    fn toStream(t: *Tunnel) void {
        const idle_ms = t.proxy.options.idle_ms;
        // How many had passed when that was last looked at, and when it was last found to have grown.
        var seen = t.passed.load(.monotonic);
        var since = device.nowMs();
        while (true) {
            var limit: ?u32 = null;
            if (idle_ms != 0) {
                const now = device.nowMs();
                const passed = t.passed.load(.monotonic);
                if (passed != seen) {
                    seen = passed;
                    since = now;
                }
                if (now - since >= idle_ms) {
                    // RFC 9484 section 4.1: the stream is closed with the tunnel. A handler that left in this
                    // moment was first, and the tunnel did not end for being idle.
                    if (t.end.cmpxchgStrong(.running, .idle, .acq_rel, .acquire) == null) t.proxy.count(.ended_idle);
                    return t.up.shutdown();
                }
                limit = @intCast(idle_ms - (now - since));
            }
            switch (device.wait(t.pipe[0], t.waker, limit)) {
                // By the handler, which leaves and has cut the stream.
                .woken => return,
                .timeout => {},
                .readable => if (!t.drain()) {
                    // Whatever the handler has found meanwhile: it may have seen the stream end first.
                    t.end.store(.failed, .release);
                    return t.up.shutdown();
                },
            }
        }
    }

    /// What waits in the pipe, a few packets at the most, to the stream as DATAGRAM capsules. False when the
    /// stream takes no more.
    fn drain(t: *Tunnel) bool {
        const p = t.proxy;
        const began = device.nowMs();
        var carried: u64 = 0;
        const written = written: {
            t.writing.lockUncancelable(p.io);
            defer t.writing.unlock(p.io);
            for (0..32) |_| {
                const rc = linux.recvfrom(t.pipe[0], t.out.ptr, t.out.len, linux.MSG.DONTWAIT, null, null);
                switch (linux.errno(rc)) {
                    .SUCCESS => {},
                    .INTR => continue,
                    else => break,
                }
                stream.writeDatagram(t.up.writer, t.out[0..rc]) catch break :written false;
                carried += 1;
            }
            t.up.writer.flush() catch break :written false;
            break :written true;
        };
        if (!written) {
            t.stood(began);
            return false;
        }
        _ = t.passed.fetchAdd(carried, .monotonic);
        _ = p.counts[@backingInt(Proxy.Count.to_client)].fetchAdd(carried, .monotonic);
        return true;
    }
};

const testing = std.testing;

fn prefixOf(text: []const u8) netaddr.Prefix {
    return netaddr.parsePrefix(text).?;
}

test "a pool holds its tunnels beside the addresses that are not given out" {
    // A /29 has eight: the network's, the proxy's and the broadcast's leave five.
    try testing.expect(poolHolds(prefixOf("10.9.0.0/29"), 5));
    try testing.expect(!poolHolds(prefixOf("10.9.0.0/29"), 6));
    try testing.expect(poolHolds(prefixOf("10.9.0.0/24"), 253));
    try testing.expect(!poolHolds(prefixOf("10.9.0.0/24"), 254));
    try testing.expect(!poolHolds(prefixOf("10.9.0.0/31"), 1));
    try testing.expect(!poolHolds(prefixOf("10.9.0.1/32"), 1));
    try testing.expect(poolHolds(prefixOf("0.0.0.0/0"), std.math.maxInt(u32) - 2));
    try testing.expect(!poolHolds(prefixOf("0.0.0.0/0"), std.math.maxInt(u32) - 1));
    // IPv6 has no broadcast address: a /125 has eight and gives six.
    try testing.expect(poolHolds(prefixOf("2001:db8::/125"), 6));
    try testing.expect(!poolHolds(prefixOf("2001:db8::/125"), 7));
    try testing.expect(poolHolds(prefixOf("2001:db8::/64"), std.math.maxInt(u32)));
    try testing.expect(poolHolds(prefixOf("2001:db8::/95"), std.math.maxInt(u32)));
    try testing.expect(!poolHolds(prefixOf("2001:db8::/96"), std.math.maxInt(u32)));
    // Bits behind the prefix, and a length no family has.
    try testing.expect(!poolHolds(.{ .addr = .{ .v4 = .{ 10, 9, 0, 1 } }, .bits = 24 }, 1));
    try testing.expect(!poolHolds(.{ .addr = .{ .v4 = .{ 10, 9, 0, 0 } }, .bits = 33 }, 1));
}

test "the address at a place in a pool carries over the octets" {
    try testing.expect(offset(.{ .v4 = .{ 10, 9, 0, 0 } }, 2).eql(.{ .v4 = .{ 10, 9, 0, 2 } }));
    try testing.expect(offset(.{ .v4 = .{ 10, 9, 0, 0 } }, 0).eql(.{ .v4 = .{ 10, 9, 0, 0 } }));
    try testing.expect(offset(.{ .v4 = .{ 10, 9, 0, 0 } }, 256).eql(.{ .v4 = .{ 10, 9, 1, 0 } }));
    try testing.expect(offset(.{ .v4 = .{ 10, 9, 0, 200 } }, 100).eql(.{ .v4 = .{ 10, 9, 1, 44 } }));
    try testing.expect(offset(.{ .v4 = .{ 10, 0, 255, 255 } }, 1).eql(.{ .v4 = .{ 10, 1, 0, 0 } }));
    try testing.expect(offset(.{ .v4 = .{ 0, 0, 0, 0 } }, 0xffff_ffff).eql(.{ .v4 = .{ 255, 255, 255, 255 } }));
    try testing.expect(offset(netaddr.parseIp("2001:db8::").?, 0x1_0002).eql(netaddr.parseIp("2001:db8::1:2").?));
    try testing.expect(offset(netaddr.parseIp("2001:db8::ffff:ffff").?, 1).eql(netaddr.parseIp("2001:db8::1:0:0").?));
}

test "a tunnel without a thread answers in the order it was asked, at once when nothing waits, and breaks off for a rule broken" {
    const gpa = testing.allocator;
    // A connection that has room, has none, or is over. It keeps the Request ID of each answer it took.
    const Connection = struct {
        state: enum { room, full, over } = .room,
        ids: [16]u8 = undefined,
        n: usize = 0,

        const vtable: http.Server.LeftTunnel.VTable = .{ .send = send, .finish = finish };

        fn send(ctx: *anyopaque, _: u62, bytes: []const u8, _: bool) http.Server.LeftTunnel.SendError!void {
            const c: *@This() = @ptrCast(@alignCast(ctx));
            switch (c.state) {
                .room => {},
                .full => return error.WouldBlock,
                .over => return error.Closed,
            }
            // ADDRESS_ASSIGN with one refusal: the type, the length, the Request ID.
            if (bytes.len != 9 or bytes[0] != 1) @panic("not an answer");
            c.ids[c.n] = bytes[2];
            c.n += 1;
        }

        fn finish(_: *anyopaque, _: u62, _: http.Server.LeftTunnel.Next) bool {
            return true;
        }

        fn heard(c: *const @This()) []const u8 {
            return c.ids[0..c.n];
        }
    };
    var proxy = try Proxy.init(gpa, testing.io, .{ .routes = &.{} });
    defer proxy.deinit();
    proxy.waker = try .init();
    defer proxy.waker.deinit();
    const Asks = struct {
        fn one(h: *Held, id: u8) http.Server.LeftTunnel.Next {
            return Held.onData(&h.left, &.{ 2, 7, id, 4, 0, 0, 0, 0, 32 });
        }
    };
    var c: Connection = .{};
    const h = try Held.create(&proxy, null, .{}, undefined);
    defer h.destroy();
    h.left.session = &c;
    h.left.vtable = &Connection.vtable;
    h.left.over.store(false, .release);

    // More at once than may wait: none of them has to.
    for (1..7) |id| try testing.expectEqual(.proceed, Asks.one(h, @intCast(id)));
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6 }, c.heard());
    try testing.expect(h.pay());
    // There is room again before anybody has sent what waits: the next one goes behind it.
    c.state = .full;
    try testing.expectEqual(.proceed, Asks.one(h, 7));
    try testing.expect(!h.pay());
    c.state = .room;
    try testing.expectEqual(.proceed, Asks.one(h, 8));
    try testing.expectEqual(6, c.n);
    try testing.expect(h.pay());
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, c.heard());
    // Nothing waits for a client that is gone.
    c.state = .over;
    for (0..6) |_| try testing.expectEqual(.proceed, Asks.one(h, 9));
    try testing.expectEqual(h.made.load(.acquire), h.paid.load(.acquire));
    try testing.expectEqual(8, c.n);

    // A header alone: of an unknown type and as long as it likes, it is waited for; of a request it is not.
    try testing.expectEqual(.proceed, Held.onData(&h.left, &.{ 0x17, 0x50, 0x00 }));
    try testing.expect(h.left.midway);
    try testing.expectEqual(.proceed, Held.onData(&h.left, &@as([0x1000]u8, @splat(0))));
    try testing.expect(!h.left.midway);
    try testing.expectEqual(.reset, Held.onData(&h.left, &.{ 2, 0x50, 0x00 }));
    // With its first octets there as well.
    h.capsules = .{ .buf = h.capsules.buf };
    try testing.expectEqual(.reset, Held.onData(&h.left, &.{ 2, 0x50, 0x00, 1, 2, 3, 4, 5, 6, 7, 8 }));
    h.capsules = .{ .buf = h.capsules.buf };
    // Four wait, and a fifth is one too many: an end in order.
    c.state = .full;
    for (0..4) |_| try testing.expectEqual(.proceed, Asks.one(h, 10));
    try testing.expectEqual(.end, Asks.one(h, 10));
    try testing.expectEqual(1, proxy.stats().ended_stalled);
}

test "options that cannot be served are refused at the start" {
    const gpa = testing.allocator;
    const io = testing.io;
    const routes = [_]capsule.Route{.all4};
    var ok = try Proxy.init(gpa, io, .{ .routes = &routes, .pool4 = prefixOf("10.9.0.0/24") });
    try testing.expectEqual(0, ok.stats().open);
    try testing.expectEqual(64, ok.slots.len);
    // Stopping what never started does nothing; a second start is said.
    ok.stop();
    ok.deinit();
    // No routes at all is a proxy that routes nowhere, and may be one whose handler says them.
    var none = try Proxy.init(gpa, io, .{ .routes = &.{} });
    none.deinit();
    var with_origin = try Proxy.init(gpa, io, .{ .routes = &routes, .template = "https://proxy.example/vpn{?target,ipproto}" });
    with_origin.deinit();

    const backwards = [_]capsule.Route{ .all6, .all4 };
    // One more than there may be, in their order: without the last it is a list that is served.
    var many: [capsule.max_routes + 1]capsule.Route = undefined;
    for (&many, 0..) |*route, i| route.* = .of(.{ .addr = .{ .v4 = .{ 10, @intCast(i), 0, 0 } }, .bits = 16 }, 0);
    var most = try Proxy.init(gpa, io, .{ .routes = many[0..capsule.max_routes] });
    most.deinit();
    for ([_]Options{
        .{ .routes = &routes, .max_tunnels = 0 },
        .{ .routes = &routes, .max_packet = 0 },
        .{ .routes = &routes, .name = "" },
        .{ .routes = &routes, .name = "9proxy" },
        .{ .routes = &routes, .name = "two words" },
        .{ .routes = &routes, .name = "x23456789012345678901234567890123456789012345678901234567890123456" },
        .{ .routes = &backwards },
        .{ .routes = &many },
        .{ .routes = &routes, .pool4 = prefixOf("2001:db8::/64") },
        .{ .routes = &routes, .pool6 = prefixOf("10.9.0.0/24") },
        .{ .routes = &routes, .pool4 = prefixOf("10.9.0.0/26") },
        .{ .routes = &routes, .pool6 = prefixOf("2001:db8::/122") },
    }, 0..) |options, i| {
        errdefer std.debug.print("  case {d}\n", .{i});
        try testing.expectError(error.InvalidOptions, Proxy.init(gpa, io, options));
    }
    try testing.expectError(error.InvalidTemplate, Proxy.init(gpa, io, .{ .routes = &routes, .template = "/ip/{target}{ipproto}" }));
    try testing.expectError(error.InvalidTemplate, Proxy.init(gpa, io, .{ .routes = &routes, .template = "ip" }));
    try testing.expectError(error.InvalidTemplate, Proxy.init(gpa, io, .{ .routes = &routes, .template = "ftp://proxy.example/ip" }));
    // A name of 64 octets, one that begins with a star, and pools that just hold the tunnels.
    var edge = try Proxy.init(gpa, io, .{
        .routes = &routes,
        .name = "*2345678901234567890123456789012345678901234567890123456789012345"[0..64],
        .max_tunnels = 61,
        .pool4 = prefixOf("10.9.0.0/26"),
        .pool6 = prefixOf("2001:db8::/122"),
    });
    edge.deinit();
}
