// SPDX-License-Identifier: MIT

//! The engine whose transport runs in this process: `quicio` moves the datagrams, `quic` is the
//! connection. This file alone knows them. One App for each worker, and for each connection a `Peer`.
//!
//! **A connection that is gone while its handlers run.** `App.gone` must not wait for them, and a `Peer`
//! must not go before they have. So `gone` cuts it loose from the transport, which makes every wait of a
//! handler end and every step fail, and puts it on the worker's `leaving` list if one still runs. The
//! last one's `wake` then asks the worker to look at that list (`reap`).
//!
//! **The last access of a handler to its `Peer`** is the store that opens the gate, in `mux.Gate.unlock` at the
//! end of `Handoff.entry`: it has given back its ticket and told `on_conn_state` before it took the gate, and
//! `wake`, which is called with the gate held, is over before. `reap` finds out that no handler runs with
//! the gate held (`drive` takes it), so after that store. Without `Dispatcher.io` the lock is one octet, and
//! the store is an atomic one with nothing behind it. With `io` it is a `std.Io.Mutex`, which after its store may
//! call `futexWake` with the address of the lock: an address, which nobody reads through (`std` expects there that
//! the memory is gone already), and at worst somebody else's futex there wakes for nothing.

const std = @import("std");
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const serve = @import("serve.zig");
const server = @import("server.zig");
const Carrier = @import("carrier.zig").Carrier;
const code = @import("error_code.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Connection = quic.Connection;

const Group = quicio.Group(App);

/// What one connection needs, and its handlers. Not in `App.Conn`, which goes with the connection.
const Peer = struct {
    app: *App,
    carrier: Carrier,
    link: quicio.Link,
    /// The connection is gone, and `link` is somebody else's.
    orphan: std.atomic.Value(bool) = .init(false),
    next: ?*Peer = null,
    h3: server.ServerConnection(Carrier),

    /// `server.Options.wake`: on a handler's thread, with the gate held.
    fn wake(ctx: ?*anyopaque) void {
        const p: *Peer = @ptrCast(@alignCast(ctx.?));
        if (p.orphan.load(.acquire)) p.app.look() else p.link.wake();
    }
};

const App = struct {
    gpa: Allocator,
    group: *Group,
    index: u16,
    http: *const server.Options,
    random: std.Random.DefaultCsprng,
    tls: tlsserver.Config,
    /// Their connections are gone, their handlers are not. The worker's, and whoever joined it.
    leaving: ?*Peer = null,
    reaper: Group.Task = .{ .func = reap },
    /// `reaper` is on its way.
    asked: std.atomic.Value(bool) = .init(false),
    opened: std.atomic.Value(u64) = .init(0),
    closed: std.atomic.Value(u64) = .init(0),

    pub const Conn = *Peer;

    pub fn incoming(a: *App, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .{ .accept = .{ .tls = &a.tls } };
    }

    pub fn open(a: *App, conn: *Conn, c: *Connection, link: *quicio.Link, _: ?*anyopaque) error{ OutOfMemory, DispatcherRequired }!void {
        const p = try a.gpa.create(Peer);
        errdefer a.gpa.destroy(p);
        p.* = .{ .app = a, .carrier = .{ .c = c }, .link = link.*, .h3 = undefined };
        var o = a.http.*;
        o.wake = Peer.wake;
        o.wake_ctx = p;
        try p.h3.init(a.gpa, o);
        conn.* = p;
        _ = a.opened.fetchAdd(1, .release);
    }

    pub fn drive(_: *App, conn: *Conn, _: *Connection, now: quic.Instant) quicio.Turn {
        const h3 = &conn.*.h3;
        return switch (h3.drive(&conn.*.carrier, now)) {
            .again => .again,
            .wait => .{ .wait = h3.nextDeadline() },
            .done => .done,
        };
    }

    pub fn gone(a: *App, conn: *Conn) void {
        const p = conn.*;
        // First: a handler that ends from here on may be the last.
        p.orphan.store(true, .release);
        p.h3.abandon();
        _ = a.closed.fetchAdd(1, .release);
        if (a.finished(p)) return;
        p.next = a.leaving;
        a.leaving = p;
    }

    /// Frees `p` if no handler runs. If one does it will call `Peer.wake`: `drive` said so under the
    /// gate, before which that handler had not ended.
    fn finished(a: *App, p: *Peer) bool {
        // `carrier` is not touched after `abandon`, but for the address in a first turn that is this one.
        if (p.h3.drive(&p.carrier, a.group.now()) != .done) return false;
        a.free(p);
        return true;
    }

    fn free(a: *App, p: *Peer) void {
        p.h3.deinit();
        a.gpa.destroy(p);
    }

    /// Any thread: one of `leaving` may be finished. When the worker has left, `Engine.wait` sees to it.
    fn look(a: *App) void {
        if (!a.asked.swap(true, .acq_rel)) _ = a.group.post(a.index, &a.reaper);
    }

    fn reap(task: *Group.Task, _: *Group.Worker) void {
        const a: *App = @fieldParentPtr("reaper", task);
        // Before the list is looked at: who ends behind this look asks for another one. And who found the
        // flag set has the gate until it is done, so this look waits for it there.
        _ = a.asked.swap(false, .acq_rel);
        var rest = a.leaving;
        a.leaving = null;
        while (rest) |p| {
            rest = p.next;
            if (a.finished(p)) continue;
            p.next = a.leaving;
            a.leaving = p;
        }
    }
};

/// The windows of a stream and of the connection at first; null where `max_connection_window` has no octet
/// for each stream.
///
/// The octets of a request that waits for a handler stay in the transport, and those of the running ones have to
/// get past them, or no handler ever gets free. So the connection's window holds the first window of every
/// stream there may be, from the start, and an eighth of itself beside them. `quic` raises a limit once an
/// eighth of the window was read (`flow.zig`), or for less when the client says that it is blocked, which it need not
/// (RFC 9000 section 4.1: SHOULD). Whatever waits, at least that eighth is the running ones', so an
/// update always comes due by what they read. A window grows only for who is read.
fn firstWindows(n: *const serve.Options.Connections, streams: u32) ?struct { stream: u32, connection: u64 } {
    const most = n.max_connection_window;
    const count: u64 = @max(1, streams);
    const usable = most - most / 8 - @intFromBool(most % 8 != 0);
    const share = @min(usable / count, n.max_stream_window, (quic.connection.Config{}).streams.stream_data_bidi_remote);
    if (share == 0) return null;
    const sum = share * count;
    // At least 8/7 of the sum.
    return .{ .stream = @intCast(share), .connection = @min(sum + (sum + 6) / 7, most) };
}

pub const Engine = struct {
    gpa: Allocator,
    apps: []App,
    config: quic.connection.Config,
    quic_tls: tlsserver.server.Quic,
    early: tlsserver.server.EarlyData,
    group: Group,

    /// In place.
    pub fn init(e: *Engine, gpa: Allocator, io: Io, setup: *const serve.Setup) serve.InitError!void {
        const o = setup.options;
        const n = &o.connections;
        const first = firstWindows(n, o.http.limits.max_streams_bidi) orelse return error.InvalidOptions;
        e.* = .{
            .gpa = gpa,
            .apps = try gpa.alloc(App, o.workers),
            .config = .{
                .idle_timeout_ms = n.idle_timeout_ms,
                .handshake_timeout_ms = n.handshake_timeout_ms,
                .keep_alive_ms = n.keep_alive_ms,
            },
            .quic_tls = .{ .transport_parameters = "" },
            .early = undefined,
            .group = undefined,
        };
        errdefer gpa.free(e.apps);
        const s = &e.config.streams;
        s.max_streams_bidi = o.http.limits.max_streams_bidi;
        s.max_streams_uni = n.max_streams_uni;
        s.max_stream_window = n.max_stream_window;
        s.stream_data_bidi_remote = first.stream;
        s.max_data_window = n.max_connection_window;
        s.max_data = first.connection;

        // Asked now, not when the first client comes.
        var tls = o.tls.*;
        tls.alpn_protocols = &.{"h3"};
        tls.quic = &e.quic_tls;
        tls.early_data = null;
        if (setup.replay) |guard| {
            e.quic_tls.accept_early = e.config.acceptEarly();
            // The only size there is in QUIC (RFC 9001 section 4.6.1): flow control bounds it.
            e.early = .{ .max_size = 0xffff_ffff, .replay = guard, .max_age_skew_s = o.early_data.?.max_age_skew_s };
            tls.early_data = &e.early;
        }
        var made: usize = 0;
        errdefer for (e.apps[0..made]) |*a| std.crypto.secureZero(u8, std.mem.asBytes(&a.random));
        for (e.apps, 0..) |*a, i| {
            var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &seed);
            io.randomSecure(&seed) catch return error.EntropyUnavailable;
            a.* = .{ .gpa = gpa, .group = &e.group, .index = @intCast(i), .http = setup.http, .random = .init(seed), .tls = tls };
            made += 1;
            a.tls.random = a.random.random();
        }
        e.apps[0].tls.check() catch return error.InvalidOptions;

        e.group.init(gpa, io, e.apps, .{
            .address = o.address,
            .endpoint = .{ .connection = &e.config, .server = true, .max_connections = n.max, .unix_at_zero = 0 },
            .recv_buffer = o.engine.user.receive_buffer,
            .send_buffer = o.engine.user.send_buffer,
            .ip6_only = o.ip6_only,
            .close_code = code.no_error,
        }) catch |err| return switch (err) {
            error.InvalidConfig => error.InvalidOptions,
            error.OptionUnsupported => error.Unexpected,
            else => |x| x,
        };
    }

    pub fn deinit(e: *Engine) void {
        e.group.deinit();
        for (e.apps) |*a| {
            std.debug.assert(a.leaving == null);
            std.crypto.secureZero(u8, std.mem.asBytes(&a.random));
        }
        e.gpa.free(e.apps);
        e.* = undefined;
    }

    pub fn start(e: *Engine) serve.StartError!void {
        e.group.start() catch |err| return switch (err) {
            error.AlreadyStarted => error.AlreadyStarted,
            error.OutOfMemory => error.OutOfMemory,
            error.Unexpected => error.Unexpected,
            else => error.SystemResources,
        };
    }

    pub fn address(e: *const Engine) Io.net.IpAddress {
        return e.group.address();
    }

    pub fn stop(e: *Engine, grace_ns: u64) void {
        e.group.stop(.{ .grace_ns = grace_ns });
    }

    pub fn wait(e: *Engine) error{NetworkFailed}!void {
        const ended = e.group.wait();
        // No worker is left to do it, and none that reads the lists.
        for (e.apps) |*a| while (a.leaving) |p| {
            a.leaving = p.next;
            // Waits for its handlers.
            a.free(p);
        };
        ended catch return error.NetworkFailed;
    }

    pub const Counts = struct { open: u64, opened: u64 };

    pub fn counts(e: *const Engine) Counts {
        var c: Counts = .{ .open = 0, .opened = 0 };
        for (e.apps) |*a| {
            // In this order: a connection is closed after it was opened.
            const closed = a.closed.load(.acquire);
            const opened = a.opened.load(.acquire);
            c.opened += opened;
            c.open += opened - closed;
        }
        return c;
    }
};
