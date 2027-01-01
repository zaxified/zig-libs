// SPDX-License-Identifier: MIT

//! The proxy's side of CONNECT-UDP (RFC 9298 section 3.1): one call from a handler that judges the request, opens a
//! socket to the target, accepts, and carries payloads both ways until the client ends the request, the target
//! proves unreachable, or nothing has passed for too long.
//!
//! A tunnel takes the handler's thread, which reads the client's side of the stream (capsules, and its end), and
//! one thread more, which reads the socket. What comes from the client in QUIC datagrams goes to the socket on the
//! task that drives the connection, without a thread between.
//!
//! Over HTTP/2 a tunnel needs neither once `Proxy.start` was called (`Held`): the handler returns, what the client
//! sends goes to the socket on the connection's task, and one thread reads the sockets of all such tunnels.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const linux = std.os.linux;
const http = @import("http");
const http3 = @import("http3");
const netaddr = @import("netaddr");
const frame = @import("frame.zig");
const policy = @import("policy.zig");
const target = @import("target.zig");
const socket = @import("socket.zig");
const Socket = socket.Socket;
const capsule = http3.capsule;

const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

/// The upgrade token and the `:protocol` of an extended CONNECT (RFC 9298 section 8.1).
pub const token = "connect-udp";

/// Addresses of one name that are asked about, in the order the resolver gave them.
pub const max_addresses = 16;

/// Finds the addresses of a name in place of the system's resolver.
pub const Resolver = struct {
    ctx: ?*anyopaque = null,
    /// On the task of the handler, before the request is answered: the addresses of `name` into `out`, and how
    /// many. A name without any is `LookupFailed`.
    call: *const fn (ctx: ?*anyopaque, name: []const u8, out: []netaddr.Ip) error{ LookupFailed, Canceled }!usize,
};

pub const Options = struct {
    /// Where the service is: the path and the query of a URI Template with `target_host` and `target_port`
    /// (`target.Template`). A template with an origin is taken too, and its origin is not looked at. A request
    /// has to be this template's expansion.
    template: []const u8 = target.default_path,
    /// Who may be reached. Without one of your own a tunnel goes to the public Internet only: not into the
    /// network around this host (`policy.isPublic`), and not to an address this host has itself
    /// (`policy.Policy.own_host`).
    policy: policy.Policy = .public,
    /// In place of the system's resolver.
    resolver: ?Resolver = null,
    /// The name of this proxy in the `Proxy-Status` of a refusal (RFC 9209): a token of 64 octets at the most
    /// that begins with a letter or `*`, as an item of a structured field has to.
    name: []const u8 = "connectudp",
    /// Tunnels at once. One more is refused with 503. Each holds a socket, two threads and two buffers of
    /// `max_payload`; over HTTP/2, after `Proxy.start`, a socket and one such buffer and no thread.
    max_tunnels: u32 = 64,
    /// The longest UDP payload carried, either way; a longer one is dropped. 65527 is the most UDP has.
    max_payload: u16 = 1500,
    /// A tunnel that carried nothing either way for this long is ended, and no later than at twice this. What
    /// was dropped is not carried. 0: never. RFC 9298 section 3.1 asks for two minutes at the least, which is
    /// what a NAT keeps (RFC 4787).
    idle_ms: u32 = 120_000,
    /// Over HTTP/1.1: a client that takes nothing of a capsule for this long loses its tunnel
    /// (`http.Server.Upgraded.setWriteTimeout`). 0: never, and then such a client holds its tunnel, with the
    /// socket and both threads, for as long as it keeps its connection. Over HTTP/3 the server's own bound for
    /// an answer nobody takes holds instead (`http3.Server`: `write_timeout` in its `http` options), and over
    /// HTTP/2 the dispatcher's (`stall_timeout_ms` of `http.Server`'s `h2_dispatcher`). A tunnel without a thread
    /// (`Proxy.start`) never waits for its client: what the client has no room for is dropped, and a client that
    /// only ever takes nothing leaves its tunnel idle.
    stall_ms: u32 = 10_000,
};

/// What `Proxy.serve` is told about one request.
pub const Serve = struct {
    /// The datagrams of the request, from the server that serves it: `http3.Server.datagrams(req)`. Null where
    /// there are none (HTTP/1.1, or a server without `datagrams`): payloads then go in capsules on the stream.
    datagrams: ?http3.Datagrams = null,
    /// In place of `Options.policy`, for a handler that knows who asks.
    policy: ?policy.Policy = null,
};

/// Counts since `init`. Each is read by itself: together they are no snapshot.
pub const Stats = struct {
    /// Tunnels that are open now.
    open: u32,
    /// Requests that were accepted.
    opened: u64,
    /// Requests that were refused, whatever the reason.
    refused: u64,
    /// Payloads handed to the socket of a target, and to the connection of a client.
    to_target: u64,
    to_client: u64,
    /// Payloads that were not: too long, of a Context ID nobody knows, or no room where they had to go.
    dropped_to_target: u64,
    dropped_to_client: u64,
    /// Tunnels the proxy ended: nothing passed for `idle_ms`; the socket said the target is not there.
    ended_idle: u64,
    ended_by_target: u64,
    /// Tunnels that ended on a capsule the client took nothing of: a write to its stream that failed after it
    /// had stood for `stall_ms` or longer, whichever bound ended it. A connection that broke under a write
    /// sooner is the client's leaving, and is not counted.
    ended_stalled: u64,
};

pub const ServeError = ResponseWriter.UpgradeError || ResponseWriter.SetHeaderError || std.Thread.SpawnError || error{
    Canceled,
    /// The client's side of the stream ended inside a capsule (RFC 9297 section 3.3).
    Truncated,
    /// A payload longer than UDP has (RFC 9298 section 5). The stream is reset.
    PayloadTooLong,
};

/// True for a request that asks for a UDP tunnel: an extended CONNECT of "connect-udp" over HTTP/2 or HTTP/3, a GET
/// with `Upgrade: connect-udp` over HTTP/1.1 (RFC 9298 sections 3.2 and 3.4). For a handler that serves other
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
    template: target.Template,
    open: std.atomic.Value(u32) = .init(0),
    counts: [count_fields]std.atomic.Value(u64) = @splat(.init(0)),
    shared: Shared = .{},

    const Count = enum { opened, refused, to_target, to_client, dropped_to_target, dropped_to_client, ended_idle, ended_by_target, ended_stalled };
    const count_fields = @typeInfo(Count).@"enum".field_names.len;

    /// `gpa` is used by every handler at once. `io` resolves names. Nothing is owned before `start`: there is no
    /// `deinit`, and the proxy has to stay where it is while a server may still call `serve`.
    pub fn init(gpa: Allocator, io: Io, options: Options) error{ InvalidTemplate, InvalidOptions }!Proxy {
        const template: target.Template = if (std.mem.find(u8, options.template, "://") != null)
            try .parse(options.template)
        else
            try .parsePath(options.template);
        // One that no request can be read from would refuse every client with a 404.
        if (!template.readable()) return error.InvalidTemplate;
        if (options.max_tunnels == 0 or options.max_payload == 0 or options.max_payload > frame.max_payload) return error.InvalidOptions;
        if (options.name.len == 0 or options.name.len > 64 or !http.h1.isToken(options.name)) return error.InvalidOptions;
        // RFC 9209 section 2: the name is an sf-token (RFC 8941 section 3.3.4), which no digit or sign begins.
        if (!std.ascii.isAlphabetic(options.name[0]) and options.name[0] != '*') return error.InvalidOptions;
        return .{ .gpa = gpa, .io = io, .options = options, .template = template };
    }

    pub const StartError = std.Thread.SpawnError || error{ AlreadyStarted, SystemResources, OutOfMemory };

    /// Starts one thread for the sockets of all tunnels that come over HTTP/2, so that none of them holds a handler
    /// or a thread of its own: `serve` then returns as soon as such a tunnel is open. Tunnels over other versions
    /// are served as without it. The proxy stays where it is from here on. `stop` it.
    pub fn start(p: *Proxy) StartError!void {
        const s = &p.shared;
        s.lock.lockUncancelable(p.io);
        defer s.lock.unlock(p.io);
        if (s.state != .off) return error.AlreadyStarted;
        const places = try p.gpa.alloc(Shared.Place, p.options.max_tunnels);
        errdefer p.gpa.free(places);
        for (places, 1..) |*at, next| at.* = .{ .next = @intCast(next) };
        const out = try p.gpa.alloc(u8, Shared.head_room + @as(usize, p.options.max_payload));
        errdefer p.gpa.free(out);
        const epoll = try Shared.descriptor(linux.epoll_create1(linux.EPOLL.CLOEXEC));
        errdefer _ = linux.close(epoll);
        const waker = try Shared.descriptor(linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK));
        errdefer _ = linux.close(waker);
        var event: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .u64 = Shared.of_waker } };
        if (linux.errno(linux.epoll_ctl(epoll, linux.EPOLL.CTL_ADD, waker, &event)) != .SUCCESS) return error.SystemResources;
        s.places = places;
        s.free = 0;
        s.out = out;
        s.epoll = epoll;
        s.waker = waker;
        s.sleeps = false;
        // It begins with the lock.
        s.state = .running;
        errdefer s.state = .off;
        s.thread = try std.Thread.spawn(.{}, fromSockets, .{p});
    }

    /// Ends the tunnels of `start` and its thread. The server may still run: until this returns it is refused one
    /// over HTTP/2 (503), and after it `serve` stays in each as without `start`. Not from a handler.
    pub fn stop(p: *Proxy) void {
        const s = &p.shared;
        {
            s.lock.lockUncancelable(p.io);
            defer s.lock.unlock(p.io);
            if (s.state != .running) return;
            s.state = .stopping;
            for (s.places) |at| if (at.held) |h| {
                if (h.armed) _ = p.finish(h);
            };
            // Those that were over already are still to be told (`Held.onEnd`), and a handler may be at its answer.
            while (s.used != 0) s.emptied.waitUncancelable(p.io, &s.lock);
            s.wake();
        }
        s.thread.join();
        s.lock.lockUncancelable(p.io);
        defer s.lock.unlock(p.io);
        _ = linux.close(s.epoll);
        _ = linux.close(s.waker);
        p.gpa.free(s.out);
        p.gpa.free(s.places);
        s.places = &.{};
        s.state = .off;
    }

    pub fn stats(p: *const Proxy) Stats {
        var s: Stats = undefined;
        s.open = p.open.load(.acquire);
        inline for (@typeInfo(Count).@"enum".field_names, 0..) |name, i| @field(s, name) = p.counts[i].load(.acquire);
        return s;
    }

    fn count(p: *Proxy, what: Count) void {
        _ = p.counts[@backingInt(what)].fetchAdd(1, .monotonic);
    }

    /// Answers one request, whatever it is, and when it accepts stays for as long as the tunnel lasts, or over
    /// HTTP/2 after `start` leaves it to the proxy and returns. Call it from the handler, on its task, as the last
    /// thing it does:
    ///
    /// - 400 for a request that is not one for a tunnel (`isRequest`), that says it has content, or that names a
    ///   target that cannot be one; 404 for another path than the template's;
    /// - 403 when the policy allows none of the target's addresses or the one it allows is this host's own, 502
    ///   when its name has none or the system has no way there, 503 at `max_tunnels` or without memory; these
    ///   carry `Proxy-Status`;
    /// - otherwise 2xx (101 over HTTP/1.1) with `Capsule-Protocol: ?1`, and the tunnel.
    ///
    /// Who may use the proxy at all is the handler's to decide before the call: an open proxy lends its address
    /// to anybody (RFC 9298 section 7).
    ///
    /// An error means that the tunnel was reset or never answered; a tunnel that ended, whoever ended it, is no
    /// error.
    pub fn serve(p: *Proxy, req: *Request, rw: *ResponseWriter, how: Serve) ServeError!void {
        if (!isRequest(req)) return p.refuse(rw, 400, null, "not a request for a UDP tunnel");
        // RFC 9297 section 3.2: a message of the capsule protocol has none of these, and one that has is malformed.
        for ([_][]const u8{ "content-length", "content-type", "transfer-encoding" }) |field| {
            if (req.header(field) != null) return p.refuse(rw, 400, null, "a request for a tunnel has no content");
        }
        var name_buf: [target.max_name + 1]u8 = undefined;
        const to = p.template.match(req.path, req.query, &name_buf) catch |err| switch (err) {
            error.NoMatch => return p.refuse(rw, 404, null, "no UDP proxy at this path"),
            error.InvalidHost, error.InvalidPort, error.InvalidEncoding => return p.refuse(rw, 400, null, "not a target"),
        };

        if (p.open.fetchAdd(1, .acq_rel) >= p.options.max_tunnels) {
            _ = p.open.fetchSub(1, .release);
            return p.refuse(rw, 503, "connection_limit_reached", "too many tunnels");
        }
        var ours = true;
        defer if (ours) {
            _ = p.open.fetchSub(1, .release);
        };

        var addresses: [max_addresses]netaddr.Ip = undefined;
        const found: usize = switch (to.host) {
            .ip => |ip| one: {
                addresses[0] = ip;
                break :one 1;
            },
            // RFC 9298 section 3.1: before the answer, so that a failure is an answer.
            .name => |name| p.lookup(name, to.port, &addresses) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.LookupFailed => return p.refuse(rw, 502, "dns_error", "the target's name has no address"),
            },
        };
        const judge = how.policy orelse p.options.policy;
        const ip = for (addresses[0..found]) |a| {
            // The socket goes to the address that was judged, not to the name once more.
            if (judge.allow(judge.ctx, to, a)) break a;
        } else return p.refuse(rw, 403, "destination_ip_prohibited", "this target is not allowed");

        if (!judge.own_host) {
            // The one address that was chosen: a name that has this host's among others is not tried further.
            const own = socket.isOwn(ip) catch |err| return p.unopened(rw, err);
            if (own) return p.refuse(rw, 403, "destination_ip_prohibited", "this target is the proxy's own host");
        }
        if (req.protocol == .h2) {
            const held = p.hold(ip, to.port) catch |err| return switch (err) {
                error.OutOfMemory => p.refuse(rw, 503, "proxy_internal_error", "out of memory"),
                error.Stopping => p.refuse(rw, 503, "proxy_internal_error", "the proxy is stopping"),
                error.Unroutable, error.SystemResources, error.Unexpected => |e| p.unopened(rw, e),
            };
            if (held) |h| {
                ours = false; // `release` counts it out
                return p.serveHeld(h, req, rw);
            }
        }
        const sock = Socket.open(ip, to.port) catch |err| return p.unopened(rw, err);
        defer sock.close();
        // One buffer for each direction: what the socket gives with a Context ID in front, and a capsule's value.
        const out_len = frame.prefix_len + @as(usize, p.options.max_payload);
        const buffers = p.gpa.alloc(u8, out_len + frame.max_prefix_len + p.options.max_payload) catch
            return p.refuse(rw, 503, "proxy_internal_error", "out of memory");
        defer p.gpa.free(buffers);

        try rw.addHeader(capsule.header_name, capsule.header_value);
        try rw.upgrade(token);
        const up = req.upgraded(rw) orelse return error.Unsupported;
        // The socket's thread writes while this one reads.
        try up.share();
        // The server took its own bound off the connection when it handed it over.
        up.setWriteTimeout(p.options.stall_ms);
        p.count(.opened);

        var tunnel: Tunnel = .{
            .proxy = p,
            .sock = sock,
            .up = up,
            .datagrams = how.datagrams,
            .out = buffers[0..out_len],
        };
        // In this order backwards at the end: the thread, then the listener, then what both use.
        if (how.datagrams) |d| d.listen(.{ .ctx = &tunnel, .call = Tunnel.heard });
        defer if (how.datagrams) |d| d.listen(null);
        const thread = try std.Thread.spawn(.{}, Tunnel.fromTarget, .{&tunnel});
        defer {
            _ = tunnel.end.cmpxchgStrong(.running, .stopping, .acq_rel, .acquire);
            sock.wake();
            thread.join();
            // Counted here and not where the write failed: the server's bound cuts the stream itself, so the
            // handler's read may end before the socket's thread knows why.
            if (tunnel.stalled) p.count(.ended_stalled);
        }
        tunnel.fromStream(buffers[out_len..]) catch |err| switch (err) {
            error.PayloadTooLong => return err,
            // A tunnel the proxy ended itself was cut wherever the client's stream happened to be.
            error.Truncated => if (tunnel.end.load(.acquire) == .running) return err,
        };
        if (tunnel.end.load(.acquire) == .violation) return error.PayloadTooLong;
    }

    // ── tunnels without a thread ─────────────────────────────────────────

    /// A tunnel with its socket and its place at the shared thread, which looks at it once it is `arm`ed. Null:
    /// there is no such thread.
    fn hold(p: *Proxy, ip: netaddr.Ip, port: u16) (socket.OpenError || error{ OutOfMemory, Stopping })!?*Held {
        const s = &p.shared;
        s.lock.lockUncancelable(p.io);
        defer s.lock.unlock(p.io);
        switch (s.state) {
            .off => return null,
            .stopping => return error.Stopping,
            .running => {},
        }
        const h = try p.gpa.create(Held);
        errdefer p.gpa.destroy(h);
        const buf = try p.gpa.alloc(u8, frame.max_prefix_len + @as(usize, p.options.max_payload));
        errdefer p.gpa.free(buf);
        const sock: Socket = try .openShared(ip, port);
        errdefer sock.close();
        // `serve` counted this one among `max_tunnels` at the most, and `release` gives the place back first.
        const place = s.free;
        const at = &s.places[place];
        // Here, where it can still be refused. Its errors are told from now on, asked for or not, but once only
        // before `arm`: nobody takes them yet.
        var event: linux.epoll_event = .{ .events = linux.EPOLL.ONESHOT, .data = .{ .u64 = Shared.name(place, at.turn) } };
        if (linux.errno(linux.epoll_ctl(s.epoll, linux.EPOLL.CTL_ADD, sock.fd, &event)) != .SUCCESS) return error.SystemResources;
        h.* = .{ .proxy = p, .sock = sock, .capsules = .{ .buf = buf }, .place = place };
        s.free = at.next;
        at.held = h;
        s.used += 1;
        return h;
    }

    /// The answer, and the tunnel is left to the connection and the shared thread.
    fn serveHeld(p: *Proxy, h: *Held, req: *Request, rw: *ResponseWriter) ServeError!void {
        errdefer p.drop(h);
        try rw.addHeader(capsule.header_name, capsule.header_value);
        try rw.upgrade(token);
        const up = req.upgraded(rw) orelse return error.Unsupported;
        p.count(.opened);
        up.leave(&h.left) catch |err| switch (err) {
            error.Unsupported => return error.Unsupported,
            // The client is gone already.
            error.Closed, error.WriteFailed => return p.drop(h),
        };
        p.arm(h);
    }

    /// From here the shared thread looks at it. The handler is still there, so nobody else has freed it.
    fn arm(p: *Proxy, h: *Held) void {
        const s = &p.shared;
        s.lock.lockUncancelable(p.io);
        defer s.lock.unlock(p.io);
        h.armed = true;
        h.since = socket.nowMs();
        if (s.state != .running) {
            _ = p.finish(h);
            return;
        }
        var event: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .u64 = Shared.name(h.place, s.places[h.place].turn) } };
        _ = linux.epoll_ctl(s.epoll, linux.EPOLL.CTL_MOD, h.sock.fd, &event);
        // It may wait without a time, and this one has an idle time.
        if (s.sleeps) {
            s.sleeps = false;
            s.wake();
        }
    }

    /// Ends the tunnel. False when it was over before: then `Held.onEnd` comes for it, and nothing is to be read
    /// for it until then. Under the lock of `shared`.
    fn finish(p: *Proxy, h: *Held) bool {
        if (h.left.end()) {
            p.release(h);
            return true;
        }
        h.armed = false;
        _ = linux.epoll_ctl(p.shared.epoll, linux.EPOLL.CTL_DEL, h.sock.fd, null);
        return false;
    }

    fn drop(p: *Proxy, h: *Held) void {
        p.shared.lock.lockUncancelable(p.io);
        defer p.shared.lock.unlock(p.io);
        p.release(h);
    }

    /// Under the lock of `shared`.
    fn release(p: *Proxy, h: *Held) void {
        const s = &p.shared;
        const at = &s.places[h.place];
        at.held = null;
        at.turn +%= 1; // an event of it may be on its way
        at.next = s.free;
        s.free = h.place;
        h.sock.close();
        p.gpa.free(h.capsules.buf);
        p.gpa.destroy(h);
        _ = p.open.fetchSub(1, .release);
        s.used -= 1;
        if (s.used == 0) s.emptied.broadcast(p.io);
    }

    /// The thread of `start`.
    fn fromSockets(p: *Proxy) void {
        const s = &p.shared;
        const idle_ms = p.options.idle_ms;
        // How often it is asked who is idle: a tunnel is ended between `idle_ms` and one and a half of it.
        const tick = std.math.clamp(idle_ms / 4, 1, 1000);
        var asked = socket.nowMs();
        var events: [64]linux.epoll_event = undefined;
        while (true) {
            const timeout: i32 = timeout: {
                s.lock.lockUncancelable(p.io);
                defer s.lock.unlock(p.io);
                if (s.state != .running) return;
                s.sleeps = idle_ms != 0 and s.used == 0;
                break :timeout if (idle_ms == 0 or s.sleeps) -1 else @intCast(tick -| (socket.nowMs() - asked));
            };
            const rc = linux.epoll_wait(s.epoll, &events, events.len, timeout);
            const n = if (linux.errno(rc) == .SUCCESS) rc else 0; // INTR
            for (events[0..n]) |e| {
                if (e.data.u64 != Shared.of_waker) {
                    p.fromSocket(e.data.u64);
                    continue;
                }
                var wakes: [8]u8 = undefined;
                _ = linux.read(s.waker, &wakes, wakes.len);
            }
            if (idle_ms == 0) continue;
            const now = socket.nowMs();
            if (now - asked < tick) continue;
            asked = now;
            p.endIdle(now);
        }
    }

    /// What the target of one tunnel sent, a few at a time, goes to its client.
    fn fromSocket(p: *Proxy, named: u64) void {
        const s = &p.shared;
        s.lock.lockUncancelable(p.io);
        defer s.lock.unlock(p.io);
        const h = s.find(named) orelse return;
        for (0..32) |_| switch (h.sock.receive(s.out[Shared.head_room..])) {
            .none => return,
            .too_long => p.count(.dropped_to_client),
            .failed => {
                if (p.finish(h)) p.count(.ended_by_target);
                return;
            },
            .payload => |payload| if (h.left.send(s.capsuleOf(payload.len))) |_| {
                _ = h.passed.fetchAdd(1, .monotonic);
                p.count(.to_client);
            } else |err| switch (err) {
                // The client takes less than comes, and a network drops then.
                error.WouldBlock => p.count(.dropped_to_client),
                error.Closed => {
                    _ = p.finish(h);
                    return;
                },
            },
        };
    }

    fn endIdle(p: *Proxy, now: u64) void {
        const s = &p.shared;
        s.lock.lockUncancelable(p.io);
        defer s.lock.unlock(p.io);
        for (s.places) |at| {
            const h = at.held orelse continue;
            if (!h.armed) continue;
            const passed = h.passed.load(.monotonic);
            if (passed != h.seen) {
                h.seen = passed;
                h.since = now;
            } else if (now -| h.since >= p.options.idle_ms) {
                if (p.finish(h)) p.count(.ended_idle);
            }
        }
    }

    /// The answer when the system gave no socket to the target.
    fn unopened(p: *Proxy, rw: *ResponseWriter, err: socket.OpenError) ServeError!void {
        return switch (err) {
            error.Unroutable => p.refuse(rw, 502, "destination_ip_unroutable", "no way to the target"),
            error.SystemResources => p.refuse(rw, 503, "proxy_internal_error", "out of sockets"),
            error.Unexpected => p.refuse(rw, 500, "proxy_internal_error", "no socket"),
        };
    }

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

    fn lookup(p: *Proxy, name: []const u8, port: u16, out: *[max_addresses]netaddr.Ip) error{ LookupFailed, Canceled }!usize {
        if (p.options.resolver) |r| {
            const n = try r.call(r.ctx, name, out);
            if (n == 0 or n > out.len) return error.LookupFailed;
            // A resolver of somebody else: judged as what it reaches, like every other address.
            for (out[0..n]) |*ip| ip.* = ip.unmap();
            return n;
        }
        // The lookup waits for room in its queue once a name has more addresses than that holds (what the hosts
        // file and the C library's resolver give has no bound), so the queue is emptied while it runs. An `Io`
        // that cannot run the two at once resolves no name here.
        var buf: [32]Io.net.HostName.LookupResult = undefined;
        var results: Io.Queue(Io.net.HostName.LookupResult) = .init(&buf);
        const host: Io.net.HostName = .{ .bytes = name };
        var looking = p.io.concurrent(Io.net.HostName.lookup, .{ host, p.io, &results, .{ .port = port } }) catch
            return error.LookupFailed;
        defer looking.cancel(p.io) catch {};
        var n: usize = 0;
        while (results.getOne(p.io)) |r| switch (r) {
            .address => |a| if (n < out.len) {
                out[n] = netaddr.Ip.fromStd(a).unmap();
                n += 1;
            },
            .canonical_name => {},
        } else |err| switch (err) {
            error.Canceled => return error.Canceled,
            // The lookup is over, and closed the queue.
            error.Closed => {},
        }
        // What it gave before it failed is as good as any.
        looking.await(p.io) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {},
        };
        return if (n == 0) error.LookupFailed else n;
    }
};

/// What became of one HTTP Datagram of a client.
const Carried = enum {
    /// It went to the socket, or nowhere.
    on,
    /// The socket is of no use any more.
    target_failed,
    /// A payload longer than UDP has: the stream is to be reset.
    too_long,
};

/// One HTTP Datagram of a client, from a QUIC datagram or a capsule: to the socket of its tunnel, or nowhere.
fn carry(p: *Proxy, sock: *const Socket, passed: *std.atomic.Value(u64), datagram: []const u8) Carried {
    const payload = switch (frame.unwrap(datagram)) {
        .udp => |payload| payload,
        // Section 5: one of a Context ID that nobody registered is dropped.
        .unknown, .malformed => {
            p.count(.dropped_to_target);
            return .on;
        },
        .too_long => return .too_long,
    };
    switch (if (payload.len > p.options.max_payload) .dropped else sock.send(payload)) {
        .sent => {
            _ = passed.fetchAdd(1, .monotonic);
            p.count(.to_target);
        },
        .dropped => p.count(.dropped_to_target),
        .failed => return .target_failed,
    }
    return .on;
}

/// What the tunnels without a thread have in common (`Proxy.start`).
const Shared = struct {
    /// Around all of this, and around every call of a `LeftTunnel` that sends or ends. The connection's own lock is
    /// taken under it, so what runs under that one (`Held.onData`) never takes this.
    lock: Io.Mutex = .init,
    state: enum { off, running, stopping } = .off,
    places: []Place = &.{},
    /// The first place that is free; each names the next.
    free: u32 = 0,
    used: u32 = 0,
    /// `used` came to 0.
    emptied: Io.Condition = .init,
    /// The thread waits without a time, because there is no tunnel to be idle.
    sleeps: bool = false,
    epoll: linux.fd_t = -1,
    waker: linux.fd_t = -1,
    thread: std.Thread = undefined,
    /// One payload of a target, behind `head_room`. The thread's alone.
    out: []u8 = &.{},

    const Place = struct {
        held: ?*Held = null,
        /// Which tunnel of this place it is: an event outlives its socket.
        turn: u32 = 0,
        next: u32,
    };

    /// For the capsule's header and the Context ID.
    const head_room = capsule.max_header_len + frame.prefix_len;

    /// No place has this name: there are fewer than `maxInt(u32)`.
    const of_waker = std.math.maxInt(u64);

    fn name(place: u32, turn: u32) u64 {
        return @as(u64, place) << 32 | turn;
    }

    fn find(s: *const Shared, named: u64) ?*Held {
        const at = s.places[@intCast(named >> 32)];
        if (at.turn != @as(u32, @truncate(named))) return null;
        const h = at.held orelse return null;
        return if (h.armed) h else null;
    }

    /// The DATAGRAM capsule of the payload of `len` octets in `out`.
    fn capsuleOf(s: *Shared, len: usize) []const u8 {
        var buf: [capsule.max_header_len]u8 = undefined;
        const header = capsule.writeHeader(&buf, capsule.datagram, @intCast(frame.prefix_len + len));
        const from = capsule.max_header_len - header.len;
        @memcpy(s.out[from..capsule.max_header_len], header);
        s.out[capsule.max_header_len] = 0; // Context ID 0
        return s.out[from .. head_room + len];
    }

    fn wake(s: *const Shared) void {
        const one: u64 = 1;
        _ = linux.write(s.waker, std.mem.asBytes(&one), 8);
    }

    fn descriptor(rc: usize) error{SystemResources}!linux.fd_t {
        return if (linux.errno(rc) == .SUCCESS) @intCast(rc) else error.SystemResources;
    }
};

/// One tunnel whose handler has returned.
const Held = struct {
    proxy: *Proxy,
    left: http.Server.LeftTunnel = .{ .on_data = onData, .on_end = onEnd },
    sock: Socket,
    capsules: capsule.Assembler,
    place: u32,
    /// The handler is done with it, and the shared thread reads its socket. Under the lock of `shared`, as the two
    /// below.
    armed: bool = false,
    /// How many had passed when that was last looked at, and when it was last found to have grown.
    seen: u64 = 0,
    since: u64 = 0,
    /// Payloads that passed, either way.
    passed: std.atomic.Value(u64) = .init(0),

    fn of(l: *http.Server.LeftTunnel) *Held {
        return @alignCast(@fieldParentPtr("left", l));
    }

    /// On the connection's task, with its lock held.
    fn onData(l: *http.Server.LeftTunnel, bytes: []const u8) http.Server.LeftTunnel.Next {
        const h = of(l);
        const p = h.proxy;
        var rest = bytes;
        while (h.capsules.take(&rest)) |c| {
            // RFC 9297 section 3.2: an unknown capsule is skipped.
            if (c.type != capsule.datagram) continue;
            if (c.len > c.value.len) {
                // Too long to be kept: its first octets say what it is, as in `Tunnel.fromStream`.
                if (frame.kind(c.value[0..frame.max_prefix_len], c.len) == .too_long) return .reset;
                p.count(.dropped_to_target);
                continue;
            }
            switch (carry(p, &h.sock, &h.passed, c.value)) {
                .on => {},
                .too_long => return .reset,
                // Section 3.1: the stream is closed with the socket.
                .target_failed => {
                    p.count(.ended_by_target);
                    return .end;
                },
            }
        }
        // RFC 9297 section 3.3: a stream that ends inside a capsule is no stream that ended well.
        l.midway = !h.capsules.between();
        return .proceed;
    }

    fn onEnd(l: *http.Server.LeftTunnel, _: http.Server.LeftTunnel.End) void {
        const h = of(l);
        h.proxy.drop(h);
    }
};

/// One tunnel, for as long as `Proxy.serve` stays in it.
const Tunnel = struct {
    proxy: *Proxy,
    sock: Socket,
    up: http.Server.Upgraded,
    datagrams: ?http3.Datagrams,
    /// What the socket gives, behind room for the Context ID. The socket's thread alone uses it.
    out: []u8,
    /// Why the tunnel ends; the first reason stays.
    end: std.atomic.Value(End) = .init(.running),
    /// Payloads that passed, either way: what the idle limit watches.
    passed: std.atomic.Value(u64) = .init(0),
    /// A write to the client's stream failed after it had stood for `stall_ms`. The socket's thread writes it,
    /// the handler reads it once that thread is gone.
    stalled: bool = false,

    const End = enum(u8) {
        running,
        /// The handler leaves: the client ended the request, or its connection is gone.
        stopping,
        idle,
        /// The socket is of no use any more (RFC 9298 section 3.1: the stream is closed then).
        target_failed,
        /// The client sent what the protocol forbids: the stream is reset.
        violation,
    };

    fn ends(t: *Tunnel, why: End) void {
        if (t.end.cmpxchgStrong(.running, why, .acq_rel, .acquire) != null) return;
        switch (why) {
            .idle => t.proxy.count(.ended_idle),
            .target_failed => t.proxy.count(.ended_by_target),
            .running, .stopping, .violation => {},
        }
    }

    /// `http3.datagram.Listener.call`: on the task that drives the connection, with its lock held.
    fn heard(ctx: ?*anyopaque, datagram: []const u8) void {
        const t: *Tunnel = @ptrCast(@alignCast(ctx.?));
        t.toTarget(datagram);
    }

    /// One HTTP Datagram of the client, from a QUIC datagram or a capsule: to the socket, or nowhere.
    fn toTarget(t: *Tunnel, datagram: []const u8) void {
        t.ends(switch (carry(t.proxy, &t.sock, &t.passed, datagram)) {
            .on => return,
            .target_failed => .target_failed,
            .too_long => .violation,
        });
        t.sock.wake();
    }

    /// The handler's part: the capsules of the client's side of the stream, until it ends or is cut.
    fn fromStream(t: *Tunnel, buf: []u8) error{ Truncated, PayloadTooLong }!void {
        const r = t.up.reader;
        while (true) {
            const h = (capsule.next(r) catch |err| switch (err) {
                error.Truncated => return error.Truncated,
                // Reset by the client, gone with its connection, or cut by the socket's thread.
                error.ReadFailed => return,
            }) orelse return;
            if (h.type != capsule.datagram or h.len > buf.len) {
                // RFC 9297 section 3.2: an unknown capsule is skipped. Section 3.5: a datagram too long is read
                // through and not kept; its first octets say whether it was a UDP payload longer than UDP has
                // (RFC 9298 section 5: the stream is aborted) or only one to drop.
                var rest = h.len;
                if (h.type == capsule.datagram) {
                    var first: [frame.max_prefix_len]u8 = undefined;
                    const n: usize = @intCast(@min(h.len, first.len));
                    r.readSliceAll(first[0..n]) catch |err| switch (err) {
                        error.EndOfStream => return error.Truncated,
                        error.ReadFailed => return,
                    };
                    if (frame.kind(first[0..n], h.len) == .too_long) return error.PayloadTooLong;
                    t.proxy.count(.dropped_to_target);
                    rest -= @intCast(n);
                }
                capsule.skip(r, rest) catch |err| switch (err) {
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
            // One that is longer than UDP has ends the tunnel there (`toTarget`), and this read with it.
            t.toTarget(value);
        }
    }

    /// The thread of the socket: what the target sends goes to the client, and the tunnel's own reasons to end
    /// are found here.
    fn fromTarget(t: *Tunnel) void {
        const idle_ms = t.proxy.options.idle_ms;
        // How many had passed when that was last looked at, and when it was last found to have grown: the idle
        // time runs from there, whatever the socket hears in between that is not carried.
        var seen = t.passed.load(.monotonic);
        var since = socket.nowMs();
        while (true) {
            var limit: ?u32 = null;
            if (idle_ms != 0) {
                const now = socket.nowMs();
                const passed = t.passed.load(.monotonic);
                if (passed != seen) {
                    seen = passed;
                    since = now;
                }
                if (now - since >= idle_ms) {
                    // Section 3.1: the stream is closed with the socket.
                    t.ends(.idle);
                    return t.up.shutdown();
                }
                limit = @intCast(idle_ms - (now - since));
            }
            switch (t.sock.wait(limit)) {
                .woken => {
                    // By the handler, which leaves; or for a reason to end, with the handler still in its read.
                    if (t.end.load(.acquire) != .stopping) t.up.shutdown();
                    return;
                },
                .timeout => {},
                // A few at a time, so that a target that never stops keeps neither a wake nor the idle time
                // waiting.
                .readable => for (0..32) |_| switch (t.sock.receive(t.out[frame.prefix_len..])) {
                    .none => break,
                    .too_long => t.proxy.count(.dropped_to_client),
                    .failed => {
                        t.ends(.target_failed);
                        return t.up.shutdown();
                    },
                    .payload => |payload| if (!t.toClient(payload.len)) return t.up.shutdown(),
                },
            }
        }
    }

    /// The payload of `len` octets in `out` to the client. False when the stream takes no more.
    fn toClient(t: *Tunnel, len: usize) bool {
        t.out[0] = 0; // Context ID 0
        const datagram = t.out[0 .. frame.prefix_len + len];
        const p = t.proxy;
        if (t.datagrams) |d| {
            if (d.send(datagram)) |_| {
                _ = t.passed.fetchAdd(1, .monotonic);
                p.count(.to_client);
                return true;
            } else |err| switch (err) {
                // RFC 9298 section 6.1: one that does not fit a QUIC datagram is dropped, not put in a capsule.
                error.TooLarge, error.QueueFull, error.OutOfMemory => {
                    p.count(.dropped_to_client);
                    return true;
                },
                // The handler's read ends with the request too.
                error.Closed => return true,
                // The client takes no QUIC datagrams, or has not said yet: the stream carries it.
                error.Unsupported => {},
            }
        }
        const began = socket.nowMs();
        const written = written: {
            capsule.writeDatagram(t.up.writer, datagram) catch break :written false;
            t.up.writer.flush() catch break :written false;
            break :written true;
        };
        if (!written) {
            // A connection that broke fails at once; one whose client takes nothing fails when a bound ends the
            // wait, the proxy's own or the server's.
            const stall_ms = p.options.stall_ms;
            if (stall_ms != 0 and socket.nowMs() - began >= stall_ms) t.stalled = true;
            return false;
        }
        _ = t.passed.fetchAdd(1, .monotonic);
        p.count(.to_client);
        return true;
    }
};

const testing = std.testing;
const Peer = @import("peer_test.zig").Peer;
const here: netaddr.Ip = .{ .v4 = .{ 127, 0, 0, 1 } };

/// Plays the connection that a tunnel was left to.
const Connection = struct {
    sends: std.atomic.Value(u32) = .init(0),
    ends: u32 = 0,
    /// What it answers to an end: false when the tunnel was over before.
    takes_end: bool = true,

    const vtable: http.Server.LeftTunnel.VTable = .{ .send = send, .finish = finish };

    fn send(ctx: *anyopaque, _: u62, _: []const u8, _: bool) http.Server.LeftTunnel.SendError!void {
        const c: *Connection = @ptrCast(@alignCast(ctx));
        _ = c.sends.fetchAdd(1, .release);
    }

    fn finish(ctx: *anyopaque, _: u62, _: http.Server.LeftTunnel.Next) bool {
        const c: *Connection = @ptrCast(@alignCast(ctx));
        c.ends += 1;
        return c.takes_end;
    }

    /// As `serve` counts and holds a tunnel.
    fn held(p: *Proxy, port: u16) !*Held {
        _ = p.open.fetchAdd(1, .acq_rel);
        return (try p.hold(here, port)).?;
    }

    fn take(c: *Connection, h: *Held) void {
        h.left.session = c;
        h.left.vtable = &vtable;
        h.left.over.store(false, .release);
    }
};

fn findLocked(p: *Proxy, named: u64) ?*Held {
    p.shared.lock.lockUncancelable(p.io);
    defer p.shared.lock.unlock(p.io);
    return p.shared.find(named);
}

test "the shared thread: an event is for the tunnel it was asked for, and one is idle when its time is up and not before" {
    const io = testing.io;
    const idle_ms = 3_600_000; // the thread's own looks end nobody here
    var proxy: Proxy = try .init(testing.allocator, io, .{ .idle_ms = idle_ms });
    try proxy.start();
    defer proxy.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    var c: Connection = .{};
    const first = try Connection.held(&proxy, peer.port);
    const place = first.place;
    const named = Shared.name(place, proxy.shared.places[place].turn);
    // Its handler is at the answer: no event is for it, and no time runs.
    try testing.expectEqual(null, findLocked(&proxy, named));
    proxy.endIdle(socket.nowMs() + 2 * idle_ms);
    c.take(first);
    proxy.arm(first);
    try testing.expectEqual(first, findLocked(&proxy, named).?);
    try peer.sendTo(first.sock.localPort(), "a payload");
    for (0..10_000) |_| {
        if (c.sends.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectEqual(1, c.sends.load(.acquire));
    // That counts from the next look on, which may be the thread's.
    while (first.passed.load(.acquire) == 0) std.Thread.yield() catch {};
    proxy.endIdle(socket.nowMs());
    const since = since: {
        proxy.shared.lock.lockUncancelable(io);
        defer proxy.shared.lock.unlock(io);
        break :since first.since;
    };
    proxy.endIdle(since + idle_ms - 1);
    try testing.expectEqual(0, c.ends);
    proxy.endIdle(since + idle_ms);
    try testing.expectEqual(1, c.ends);
    try testing.expectEqual(1, proxy.stats().ended_idle);
    try testing.expectEqual(0, proxy.stats().open);

    // The next one has the same place, and an event of the first is none of its.
    const second = try Connection.held(&proxy, peer.port);
    try testing.expectEqual(place, second.place);
    c.take(second);
    proxy.arm(second);
    try testing.expectEqual(null, findLocked(&proxy, named));
    try testing.expectEqual(second, findLocked(&proxy, Shared.name(place, proxy.shared.places[place].turn)).?);
}

test "the shared thread sleeps while nothing is to be done: after a wake, and beside sockets that nobody is to read" {
    const io = testing.io;
    var proxy: Proxy = try .init(testing.allocator, io, .{ .idle_ms = 0 });
    try proxy.start();
    defer proxy.stop();
    const peer: Peer = try .init();
    defer peer.deinit();
    const nobody = port: {
        const gone: Peer = try .init();
        defer gone.deinit();
        break :port gone.port;
    };
    // The handler of this one is at the answer, and its target is not there, which the socket says at once.
    const unarmed = try Connection.held(&proxy, nobody);
    defer proxy.drop(unarmed);
    _ = unarmed.sock.send("anybody?");
    // This one was over before the proxy ended it, and waits to be told so, while its target still sends.
    var c: Connection = .{ .takes_end = false };
    const over = try Connection.held(&proxy, peer.port);
    defer proxy.drop(over);
    c.take(over);
    proxy.arm(over);
    {
        proxy.shared.lock.lockUncancelable(io);
        defer proxy.shared.lock.unlock(io);
        try testing.expect(!proxy.finish(over));
    }
    try peer.sendTo(over.sock.localPort(), "still here");
    proxy.shared.wake();
    const before = cpuMs();
    try io.sleep(.fromMilliseconds(300), .awake);
    try testing.expect(cpuMs() - before < 100);
    try testing.expectEqual(0, c.sends.load(.acquire));
}

/// The time this process has worked.
fn cpuMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.PROCESS_CPUTIME_ID, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

test "a stop waits for a handler that has left its tunnel and not armed it yet, and lets no other begin" {
    const Stop = struct {
        done: std.atomic.Value(bool) = .init(false),

        fn run(s: *@This(), p: *Proxy) void {
            p.stop();
            s.done.store(true, .release);
        }
    };
    const io = testing.io;
    var proxy: Proxy = try .init(testing.allocator, io, .{});
    try proxy.start();
    const h = try Connection.held(&proxy, 9);
    var c: Connection = .{};
    c.take(h);

    var s: Stop = .{};
    const thread = try std.Thread.spawn(.{}, Stop.run, .{ &s, &proxy });
    const shared = &proxy.shared;
    while (true) {
        shared.lock.lockUncancelable(io);
        defer shared.lock.unlock(io);
        if (shared.state == .stopping) break;
    }
    try testing.expectError(error.Stopping, proxy.hold(here, 9));
    try io.sleep(.fromMilliseconds(20), .awake);
    try testing.expect(!s.done.load(.acquire));
    try testing.expectEqual(0, c.ends);
    try testing.expectEqual(1, proxy.stats().open);
    proxy.arm(h); // which ends it
    thread.join();
    try testing.expectEqual(1, c.ends);
    try testing.expectEqual(0, proxy.stats().open);
}
