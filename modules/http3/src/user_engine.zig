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
const transport = @import("transport.zig");
const code = @import("error_code.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Connection = quic.Connection;
const StreamId = transport.StreamId;
const Dir = transport.Dir;

/// `quic.Connection` as `transport.zig` wants it.
pub const Carrier = struct {
    c: *Connection,

    pub const caps: transport.Caps = .{ .borrowed_write = true, .priorities = true, .per_stream_backpressure = true, .wide_error_codes = true };
    comptime {
        transport.assertTransport(Carrier);
    }

    pub fn event(t: *Carrier) ?transport.Event {
        return switch (t.c.event() orelse return null) {
            .stream_opened => |d| .{ .stream_opened = d },
            .streams_available => |d| .{ .streams_available = d },
            .readable => |id| .{ .readable = id },
            .writable => |id| .{ .writable = id },
            .stream_done => |id| .{ .stream_done = id },
            .stream_reset => |r| .{ .stream_reset = .{ .id = r.id, .code = r.code } },
            .stop_sending => |r| .{ .stop_sending = .{ .id = r.id, .code = r.code } },
            .early_data_rejected => .early_data_rejected,
            .closed => |x| .{ .closed = switch (x) {
                .local => |y| if (y.space == .application) .local else .{ .transport = y.code },
                .peer => |y| if (y.space == .application) .{ .application = y.code } else .{ .transport = y.code },
                .idle_timeout, .handshake_timeout, .path_lost, .stateless_reset, .version_mismatch => .lost,
            } },
        };
    }

    pub fn acceptStream(t: *Carrier, dir: Dir) transport.AcceptError!?StreamId {
        return t.c.acceptStream(dir);
    }

    pub fn openStream(t: *Carrier, dir: Dir) transport.OpenError!StreamId {
        return t.c.openStream(dir);
    }

    pub fn peek(t: *Carrier, id: StreamId) transport.ReadError!transport.Readable {
        const r = try t.c.peek(id);
        return .{ .bytes = r.bytes, .fin = r.fin };
    }

    pub fn consume(t: *Carrier, id: StreamId, n: usize) void {
        t.c.consume(id, n);
    }

    pub fn write(t: *Carrier, id: StreamId, bytes: []const u8) transport.WriteError!usize {
        return t.c.write(id, bytes);
    }

    pub fn writeBorrowed(t: *Carrier, id: StreamId, bytes: []const u8, r: transport.Release) transport.WriteError!usize {
        return t.c.writeBorrowed(id, bytes, .{ .ctx = r.ctx, .func = r.func });
    }

    pub fn finish(t: *Carrier, id: StreamId) transport.FinishError!void {
        return t.c.finish(id);
    }

    pub fn reset(t: *Carrier, id: StreamId, c: u62) void {
        t.c.reset(id, c);
    }

    pub fn stopSending(t: *Carrier, id: StreamId, c: u62) void {
        t.c.stopSending(id, c);
    }

    pub fn setPriority(t: *Carrier, id: StreamId, p: transport.Priority) void {
        t.c.setPriority(id, .{ .urgency = p.urgency, .incremental = p.incremental });
    }

    pub fn close(t: *Carrier, c: u62, reason: []const u8) void {
        t.c.close(c, reason);
    }

    pub fn alpn(t: *const Carrier) []const u8 {
        return t.c.alpn();
    }

    pub fn peer(t: *const Carrier) ?transport.Address {
        return t.c.peer();
    }

    pub fn earlyData(t: *const Carrier) bool {
        return t.c.earlyData();
    }
};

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
        s.max_stream_window = n.max_stream_window;
        s.stream_data_bidi_remote = @min(s.stream_data_bidi_remote, n.max_stream_window);
        s.max_data_window = n.max_connection_window;
        s.max_data = @min(s.max_data, n.max_connection_window);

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
