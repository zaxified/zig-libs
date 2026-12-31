// SPDX-License-Identifier: MIT

//! The proxy's side of CONNECT-UDP (RFC 9298 section 3.1): one call from a handler that judges the request, opens a
//! socket to the target, accepts, and carries payloads both ways until the client ends the request, the target
//! proves unreachable, or nothing has passed for too long.
//!
//! A tunnel takes the handler's thread, which reads the client's side of the stream (capsules, and its end), and
//! one thread more, which reads the socket. What comes from the client in QUIC datagrams goes to the socket on the
//! task that drives the connection, without a thread between.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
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
    /// `max_payload`.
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
    /// an answer nobody takes holds instead (`http3.Server`: `write_timeout` in its `http` options).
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

    const Count = enum { opened, refused, to_target, to_client, dropped_to_target, dropped_to_client, ended_idle, ended_by_target, ended_stalled };
    const count_fields = @typeInfo(Count).@"enum".field_names.len;

    /// `gpa` is used by every handler at once. `io` resolves names. Nothing is owned: there is no `deinit`, and
    /// the proxy has to stay where it is while a server may still call `serve`.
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

    pub fn stats(p: *const Proxy) Stats {
        var s: Stats = undefined;
        s.open = p.open.load(.acquire);
        inline for (@typeInfo(Count).@"enum".field_names, 0..) |name, i| @field(s, name) = p.counts[i].load(.acquire);
        return s;
    }

    fn count(p: *Proxy, what: Count) void {
        _ = p.counts[@backingInt(what)].fetchAdd(1, .monotonic);
    }

    /// Answers one request, whatever it is, and when it accepts stays for as long as the tunnel lasts. Call it
    /// from the handler, on its task, as the last thing it does:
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
        defer _ = p.open.fetchSub(1, .release);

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
        const payload = switch (frame.unwrap(datagram)) {
            .udp => |payload| payload,
            // Section 5: one of a Context ID that nobody registered is dropped.
            .unknown, .malformed => return t.proxy.count(.dropped_to_target),
            .too_long => {
                t.ends(.violation);
                return t.sock.wake();
            },
        };
        if (payload.len > t.proxy.options.max_payload) return t.proxy.count(.dropped_to_target);
        switch (t.sock.send(payload)) {
            .sent => {
                _ = t.passed.fetchAdd(1, .monotonic);
                t.proxy.count(.to_target);
            },
            .dropped => t.proxy.count(.dropped_to_target),
            .failed => {
                t.ends(.target_failed);
                t.sock.wake();
            },
        }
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
