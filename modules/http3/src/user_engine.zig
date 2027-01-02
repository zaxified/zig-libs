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
const http = @import("http");
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const serve = @import("serve.zig");
const datagram = @import("datagram.zig");
const server = @import("server.zig");
const host_share = @import("host_share.zig");
const Carrier = @import("carrier.zig").Carrier;
const code = @import("error_code.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Connection = quic.Connection;

const Group = quicio.Group(App);

/// What one connection needs, and its handlers. Not in `App.Conn`, which goes with the connection.
const Peer = struct {
    app: *App,
    carrier: Carrier = undefined,
    link: quicio.Link = undefined,
    /// The connection is gone, and `link` is somebody else's.
    orphan: std.atomic.Value(bool) = .init(false),
    next: ?*Peer = null,
    /// Of `Admission.Accept`: the token, and the configuration if the client has one of its own.
    /// `Admission.proved` changes it on the worker while a handler of early data may look.
    token: std.atomic.Value(?*anyopaque) = .init(null),
    tls: tlsserver.Config = undefined,
    /// `Admission.proved` waits for the proof of its address. The worker's.
    unproved: bool = false,
    /// The shares of its host wait for the proof of its address (`App.place`). The worker's.
    unplaced: bool = false,
    /// Counted in `App.hosts` under this name. The worker's.
    host: ?u64 = null,
    /// Where its handlers count in `App.shares`: for all whose address is not proved yet together, then for its host.
    /// The worker writes it, once; read with the gate held, on any thread.
    home: std.atomic.Value(u32) = .init(host_share.Handlers.nowhere),
    /// Handlers of its that are counted with the unproved. With the gate held.
    early: u32 = 0,
    /// For handlers. Not there before the end of the handshake, and from then on it stays: one that began
    /// with early data may look while the worker brings it.
    facts: std.atomic.Value(?*const Facts) = .init(null),
    h3: server.ServerConnection(Carrier) = undefined,
    /// With `Connections.max_memory`: what is allocated for `h3`, on any thread.
    held: Held = undefined,
    /// For `Admission.gone_why`. The worker's.
    end: serve.Admission.End = .{},

    /// Adds what goes through it to a number of its own and to one of the worker.
    ///
    /// Nearly every allocation of a connection is made by the thread that drives it: all of them where handlers are
    /// fibers of a loop, the session's and the decoder's with a pool. That thread, `owner`, counts without a locked
    /// instruction: its part of `own`, and the worker's `unsettled`, which `App.settle` adds to `all` before the
    /// endpoint looks there again. Every other thread counts with two, as all did before. Which of the two it is, is
    /// asked of the thread each time and taken from nothing else: a callback of the worker on a thread that is not
    /// `owner` counts as any other thread.
    const Held = struct {
        child: Allocator,
        all: *std.atomic.Value(usize),
        /// `App.unsettled`: `owner` alone reads and writes it.
        unsettled: *usize,
        owner: std.Thread.Id,
        own: server.Own = .{},
        /// Its `running` is written on any thread, the rest with the gate held.
        soon: server.Soon,

        fn allocator(x: *Held) Allocator {
            return .{ .ptr = x, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }

        /// `n` octets more, or `-% n` fewer.
        inline fn count(x: *Held, n: usize) void {
            if (std.Thread.getCurrentId() == x.owner) {
                x.own.addMine(n);
                x.unsettled.* +%= n;
            } else {
                x.own.addOthers(n);
                _ = x.all.fetchAdd(n, .monotonic);
            }
        }

        fn add(x: *Held, n: usize) void {
            x.count(n);
            x.soon.take(n);
        }

        fn sub(x: *Held, n: usize) void {
            x.count(0 -% n);
        }

        fn change(x: *Held, from: usize, to: usize) void {
            if (to > from) x.add(to - from) else if (to < from) x.sub(from - to);
        }

        fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
            const x: *Held = @ptrCast(@alignCast(ctx));
            const p = x.child.rawAlloc(len, a, ra) orelse return null;
            x.add(len);
            return p;
        }

        fn resize(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
            const x: *Held = @ptrCast(@alignCast(ctx));
            if (!x.child.rawResize(mem, a, len, ra)) return false;
            x.change(mem.len, len);
            return true;
        }

        fn remap(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
            const x: *Held = @ptrCast(@alignCast(ctx));
            const p = x.child.rawRemap(mem, a, len, ra) orelse return null;
            x.change(mem.len, len);
            return p;
        }

        fn free(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
            const x: *Held = @ptrCast(@alignCast(ctx));
            x.child.rawFree(mem, a, ra);
            x.sub(mem.len);
        }
    };

    /// A copy: the connection goes before the last handler. The octets lie behind it in the same block.
    const Facts = struct {
        name_len: usize,
        certificate_len: usize,
        suite: tlsserver.record.CipherSuite,

        fn take(gpa: Allocator, c: *const Connection) error{OutOfMemory}!*const Facts {
            const name = c.serverName();
            const leaf = c.peerCertificate() orelse "";
            const block = try gpa.alignedAlloc(u8, .of(Facts), @sizeOf(Facts) + name.len + leaf.len);
            const f: *Facts = @ptrCast(block.ptr);
            f.* = .{ .name_len = name.len, .certificate_len = leaf.len, .suite = @fromBackingInt(@backingInt(c.keys.suite)) };
            @memcpy(block[@sizeOf(Facts)..][0..name.len], name);
            @memcpy(block[@sizeOf(Facts) + name.len ..], leaf);
            return f;
        }

        fn bytes(f: *const Facts) []align(@alignOf(Facts)) const u8 {
            const p: [*]align(@alignOf(Facts)) const u8 = @ptrCast(f);
            return p[0 .. @sizeOf(Facts) + f.name_len + f.certificate_len];
        }

        fn serverName(f: *const Facts) ?[]const u8 {
            return if (f.name_len == 0) null else f.bytes()[@sizeOf(Facts)..][0..f.name_len];
        }

        fn certificate(f: *const Facts) ?[]const u8 {
            return if (f.certificate_len == 0) null else f.bytes()[@sizeOf(Facts) + f.name_len ..];
        }
    };

    /// `server.Options.on_error` with `Options.on_error_of`: on the worker, or on a handler's thread, for which `p` stays.
    fn onError(ctx: ?*anyopaque, kind: http.Server.ErrorKind, err: ?anyerror, status: u16, peer: ?Io.net.IpAddress) void {
        const p: *Peer = @ptrCast(@alignCast(ctx.?));
        const a = p.app;
        if (a.http.on_error) |hook| hook(a.http.on_error_ctx, kind, err, status, peer);
        a.on_error_of.?(a.on_error_of_ctx, p.token.load(.acquire), kind, err, status, peer);
    }

    /// `server.Options.wake`: on a handler's thread, with the gate held.
    fn wake(ctx: ?*anyopaque) void {
        const p: *Peer = @ptrCast(@alignCast(ctx.?));
        if (p.orphan.load(.acquire)) p.app.look() else p.link.wake();
    }

    /// `Dispatcher.spawn` where hosts have a share of the pool: with the gate held, on the worker's thread or on that of
    /// a handler that returns. A host that has its share is told what a full pool is told.
    fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const p: *Peer = @ptrCast(@alignCast(ctx.?));
        const a = p.app;
        const shares = a.shares.?;
        const where = p.home.load(.acquire);
        if (!shares.begin(where)) {
            _ = a.rejected_address.fetchAdd(1, .monotonic);
            if (a.http.rejected) |n| _ = n.fetchAdd(1, .monotonic);
            return false;
        }
        // Before it is handed over: the handler ends behind the gate, so it finds this.
        if (where == host_share.Handlers.nowhere) p.early += 1;
        const d = &a.dispatcher.?;
        if (d.spawn(d.ctx, task)) return true;
        if (where == host_share.Handlers.nowhere) p.early -= 1;
        shares.end(where);
        return false;
    }

    /// `Dispatcher.finished` of the same: with the gate held. Which of its handlers ends is not told and does not
    /// matter: as many end with the unproved as began there.
    fn finished(ctx: ?*anyopaque) void {
        const p: *Peer = @ptrCast(@alignCast(ctx.?));
        const a = p.app;
        if (p.early != 0) {
            p.early -= 1;
            a.shares.?.end(host_share.Handlers.nowhere);
        } else a.shares.?.end(p.home.load(.acquire));
        const d = &a.dispatcher.?;
        if (d.finished) |f| f(d.ctx);
    }
};

const App = struct {
    gpa: Allocator,
    group: *Group,
    index: u16,
    http: *const server.Options,
    /// That of `http`, or what `attach` brought.
    dispatcher: ?http.mux.Dispatcher,
    admission: ?serve.Admission,
    /// Of `serve.Options`.
    on_error_of: ?serve.ErrorOfFn,
    on_error_of_ctx: ?*anyopaque,
    /// `Connections.per_address`: the connections of each host here. The worker's.
    hosts: host_share.Connections,
    /// `Handlers.per_address`: what each host has of the server's pool, for all workers. Null: no pool, or no share.
    shares: ?*host_share.Handlers,
    /// How hosts are named in both.
    names: *const [host_share.key_length]u8,
    /// Clients and connections turned away for `hosts`, by the worker; requests rejected for `shares`, on any thread.
    refused_address: std.atomic.Value(u64) = .init(0),
    rejected_address: std.atomic.Value(u64) = .init(0),
    random: std.Random.DefaultCsprng,
    /// What every connection has of the engine, with the certificate of `Options.tls`.
    tls: tlsserver.Config,
    /// Their connections are gone, their handlers are not. The worker's, and whoever joined it.
    leaving: ?*Peer = null,
    reaper: Group.Task = .{ .func = reap },
    /// `reaper` is on its way.
    asked: std.atomic.Value(bool) = .init(false),
    opened: std.atomic.Value(u64) = .init(0),
    closed: std.atomic.Value(u64) = .init(0),
    /// With `Driver.loops`: its loop has it, and has not been told that it has left.
    attached: bool = false,
    /// `Connections.max_memory` is set: `shared` is kept, and connections look at it.
    counts: bool = false,
    /// Handlers write to it on their threads, so it has a cache line of its own.
    shared: quic.endpoint.Ceiling.Shared align(std.atomic.cache_line) = .{},
    /// With `counts`: the thread of the worker, from its first connection on. One for life: the worker's own, or
    /// with `Driver.loops` that of its loop.
    owner: ?std.Thread.Id = null,
    /// With `counts`: octets `owner` took for connections, and gave back (it wraps), that are not in
    /// `shared.octets` yet: `settle`. Nobody else reads or writes it, and it begins a cache line that `shared` is
    /// not in.
    unsettled: usize align(std.atomic.cache_line) = 0,

    pub const Conn = *Peer;

    pub fn ceiling(a: *App) *quic.endpoint.Ceiling.Shared {
        return &a.shared;
    }

    /// Adds what the worker's thread counted for itself to what the endpoint weighs. The endpoint weighs before each
    /// turn of a connection (`Endpoint.receive`, `next`), on this thread, so it is called wherever this thread has
    /// allocated and goes back there: at the end of each callback that allocates or frees, and with `Driver.loops`
    /// before the worker's turn, for what handlers on the loop's thread did since the last one. The sum is then
    /// whole at every look. On another thread it does nothing.
    fn settle(a: *App) void {
        if (!a.counts or a.owner != std.Thread.getCurrentId()) return;
        if (a.unsettled == 0) return;
        _ = a.shared.octets.fetchAdd(a.unsettled, .monotonic);
        a.unsettled = 0;
    }

    /// In a callback of the worker, before its first connection counts: this thread is the one that counts for
    /// itself, for life. A later callback on another thread is against the contract of `serve.attach` and `turn`.
    /// Nothing is unsafe then: that thread counts as any other and settles nothing, and what `max_memory` counts is
    /// no longer the worker's whole sum at every look. It is not asserted: in an optimized build an assertion is a
    /// promise to the compiler, and with it the question `settle` asks of the thread could be taken as answered.
    fn onOwner(a: *App) void {
        if (a.counts and a.owner == null) a.owner = std.Thread.getCurrentId();
    }

    pub fn incoming(a: *App, in: *const quic.endpoint.Incoming) quicio.Decision {
        var how: serve.Admission.Accept = .{};
        var tell = false;
        // Not `.new_token`: whoever saw that token can send it for a day, with the address on the packet that it is for.
        // Its first use (`.fresh_token`, with `Options.remembered_tokens`) nobody can have copied.
        const proved = in.validated.proved();
        const host = if (proved) host_share.hostOf(a.names, &in.remote) else undefined;
        // Before anybody is asked: for a host at its bound there is nothing to decide.
        if (proved and a.hosts.most != 0 and a.hosts.of(host) >= a.hosts.most) {
            _ = a.refused_address.fetchAdd(1, .monotonic);
            return .refuse;
        }
        if (a.admission) |x| {
            const client: serve.Admission.Client = .{ .address = in.remote, .proved = proved };
            switch (x.admit(x.ctx, a.index, &client)) {
                .accept => |y| {
                    how = y;
                    tell = x.proved != null and !client.proved;
                },
                .refuse => return .refuse,
                .prove => return .retry,
                .ignore => return .ignore,
            }
        }
        // Here and not in `open`: the client's configuration has to be somewhere before that.
        const p = a.gpa.create(Peer) catch {
            a.giveBack(how.token, &.{});
            return .refuse;
        };
        if (a.counts) _ = a.shared.octets.fetchAdd(@sizeOf(Peer), .monotonic);
        p.* = .{ .app = a, .token = .init(how.token), .unproved = tell };
        if (!proved) {
            p.unplaced = a.hosts.most != 0 or a.shares != null;
        } else if (!a.place(p, host)) {
            // No memory to count it: the bound was looked at above.
            a.discard(p);
            return .refuse;
        }
        if (how.tls) |own| p.tls = a.configure(own);
        return .{ .accept = .{ .tls = if (how.tls != null) &p.tls else &a.tls, .arg = p } };
    }

    /// The client of `p` has proved its address, which is of `host`: from here on it is one of that host's, in
    /// `hosts` and in `shares`. False: the host has its connections at this worker, or there is no memory to count
    /// one more host, and `p` is not to stay.
    fn place(a: *App, p: *Peer, host: u64) bool {
        p.unplaced = false;
        if (a.hosts.most != 0) switch (a.hosts.enter(a.gpa, host)) {
            .in => p.host = host,
            .full => {
                _ = a.refused_address.fetchAdd(1, .monotonic);
                return false;
            },
            .no_memory => return false,
        };
        p.home.store(host_share.Handlers.placeOf(host), .release);
        return true;
    }

    /// `own` with what is the engine's in it.
    fn configure(a: *const App, own: *const tlsserver.Config) tlsserver.Config {
        var tls = own.*;
        tls.alpn_protocols = a.tls.alpn_protocols;
        tls.quic = a.tls.quic;
        tls.random = a.tls.random;
        // Early data comes by a ticket.
        tls.early_data = if (tls.tickets == null) null else a.tls.early_data;
        // On the worker: this key is borrowed until `gone`, and a signer may have it for longer.
        tls.sign_elsewhere = .{};
        return tls;
    }

    /// The client got no connection.
    pub fn unopened(a: *App, arg: ?*anyopaque) void {
        a.discard(@ptrCast(@alignCast(arg.?)));
    }

    pub fn open(a: *App, conn: *Conn, c: *Connection, link: *quicio.Link, arg: ?*anyopaque) error{DispatcherRequired}!void {
        const p: *Peer = @ptrCast(@alignCast(arg.?));
        errdefer a.discard(p);
        p.carrier = .{ .c = c };
        p.link = link.*;
        var o = a.http.*;
        o.dispatcher = a.dispatcher;
        o.wake = Peer.wake;
        o.wake_ctx = p;
        if (a.on_error_of != null) {
            o.on_error = Peer.onError;
            o.on_error_ctx = p;
        }
        if (a.shares) |x| if (o.dispatcher) |*d| {
            d.ctx = p;
            d.spawn = Peer.spawn;
            d.finished = Peer.finished;
            // A connection alone waits at its host's share, as at its own: only several of a host are rejected there.
            d.max_concurrent_handlers = @min(d.max_concurrent_handlers, x.most);
        };
        if (a.counts) {
            a.onOwner();
            p.held = .{ .child = a.gpa, .all = &a.shared.octets, .unsettled = &a.unsettled, .owner = a.owner.?, .soon = .{ .all = &a.shared.soon } };
            o.ceiling = &a.shared;
            o.own = &p.held.own;
            o.soon = &p.held.soon;
        }
        defer a.settle();
        try p.h3.init(if (a.counts) p.held.allocator() else a.gpa, o);
        conn.* = p;
        _ = a.opened.fetchAdd(1, .release);
    }

    pub fn notice(a: *App, conn: *Conn, c: *Connection, n: quic.connection.Notice) void {
        if (n != .connected) return;
        conn.*.end.handshake_done = true;
        // Not without them: a handler could not tell a client without a certificate from one it was not told of.
        const facts = Peer.Facts.take(a.gpa, c) catch return c.fail(.internal_error, null);
        if (a.counts) _ = a.shared.octets.fetchAdd(facts.bytes().len, .monotonic);
        conn.*.facts.store(facts, .release);
    }

    /// Connections are gone; a handler that still runs needs `reap` on this thread.
    pub fn idle(a: *App) bool {
        return a.leaving == null;
    }

    pub fn drive(a: *App, conn: *Conn, c: *Connection, now: quic.Instant) quicio.Turn {
        const h3 = &conn.*.h3;
        defer a.settle();
        if ((conn.*.unproved or conn.*.unplaced) and !c.isOver()) if (c.provedAddress()) |address| {
            const p = conn.*;
            // The server's own bound first: who is over it is not the gate's to count.
            var stays = !p.unplaced or a.place(p, host_share.hostOf(a.names, &address));
            if (p.unproved) {
                p.unproved = false;
                stays = stays and a.tellProved(p, address);
            }
            if (!stays) h3.close(&p.carrier, code.excessive_load);
        };
        const turn = h3.drive(&conn.*.carrier, now);
        // What a handler still has after `.done` is no longer the connection's to give back.
        comptime std.debug.assert(server.waiting_aside == quic.endpoint.Ceiling.aside);
        if (a.counts) c.beside = if (turn == .done) .{} else beside(@sizeOf(Peer) + conn.*.held.own.load(), h3.queued());
        return switch (turn) {
            .again => .again,
            .wait => .{ .wait = h3.nextDeadline() },
            .done => .done,
        };
    }

    fn beside(octets: u64, x: server.ServerConnection(Carrier).Queued) Connection.Beside {
        return .{ .octets = octets, .unread = x.unread, .unsent = x.unsent, .waiting = std.math.lossyCast(u32, x.waiting), .spare = std.math.lossyCast(u32, x.spare) };
    }

    /// Before `h3` takes a request of it.
    fn tellProved(a: *App, p: *Peer, address: Io.net.IpAddress) bool {
        const x = a.admission.?;
        const client: serve.Admission.Client = .{ .address = address, .proved = true };
        var token = p.token.raw;
        const stays = x.proved.?(x.ctx, a.index, &client, &token);
        p.token.store(token, .release);
        return stays;
    }

    pub fn gone(a: *App, conn: *Conn) void {
        const p = conn.*;
        defer a.settle();
        // The connection is there until this returns.
        if (p.carrier.c.isOver()) endOf(&p.end, p.carrier.c.closed);
        // First: a handler that ends from here on may be the last.
        p.orphan.store(true, .release);
        p.h3.abandon();
        _ = a.closed.fetchAdd(1, .release);
        if (a.finished(p)) return;
        p.next = a.leaving;
        a.leaving = p;
    }

    fn endOf(end: *serve.Admission.End, closed: quic.connection.Closed) void {
        end.by, const why: ?quic.connection.Close = switch (closed) {
            .local => |x| .{ .us, x },
            .peer => |x| .{ .peer, x },
            .stateless_reset => .{ .peer, null },
            .idle_timeout, .handshake_timeout, .path_lost => .{ .timeout, null },
            // A client's.
            .version_mismatch, .peer_unreachable => .{ .peer, null },
        };
        const x = why orelse return;
        end.code = x.code;
        switch (x.space) {
            .application => end.layer = .application,
            .transport => end.tls_alert = quic.TransportError.cryptoAlert(@fromBackingInt(x.code)),
        }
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
        a.discard(p);
    }

    /// `p` without its `h3`.
    fn discard(a: *App, p: *Peer) void {
        var size: usize = @sizeOf(Peer);
        if (p.facts.load(.monotonic)) |f| {
            size += f.bytes().len;
            a.gpa.free(f.bytes());
        }
        const token = p.token.raw;
        const end = p.end;
        if (p.host) |host| a.hosts.leave(host);
        a.gpa.destroy(p);
        if (a.counts) _ = a.shared.octets.fetchSub(size, .monotonic);
        a.giveBack(token, &end);
    }

    fn giveBack(a: *App, token: ?*anyopaque, end: *const serve.Admission.End) void {
        const x = a.admission orelse return;
        if (x.gone_why) |f| f(x.ctx, a.index, token, end);
        if (x.gone) |f| f(x.ctx, a.index, token);
    }

    /// Any thread: one of `leaving` may be finished. When the worker has left, `Engine.wait` sees to it.
    fn look(a: *App) void {
        if (!a.asked.swap(true, .acq_rel)) _ = a.group.post(a.index, &a.reaper);
    }

    fn reap(task: *Group.Task, _: *Group.Worker) void {
        const a: *App = @alignCast(@fieldParentPtr("reaper", task));
        defer a.settle();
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
    loops: bool,
    /// Derived from `Options.host_key`, where there is one; the endpoints borrow them.
    keys: struct { token: [32]u8, reset: [32]u8 } = undefined,
    /// With `Options.remembered_tokens`: which tokens were shown, for all workers. The endpoints borrow it.
    used: ?quic.endpoint.UsedTokens = null,
    /// With `Options.remembered_tokens_file`: the mapping `used` lies in.
    used_file: ?quicio.TokenFile = null,
    /// With `Driver.loops`: how many workers loops have, and the two marks. `wait` sleeps on it.
    attached: std.atomic.Value(u32) = .init(0),
    group: Group,

    /// In `attached`. The group stops, by `stop` or by an error.
    const stopping: u32 = 1 << 31;
    /// `wait` has returned, or is about to: nobody attaches any more.
    const over: u32 = 1 << 30;

    /// In place.
    pub fn init(e: *Engine, gpa: Allocator, io: Io, setup: *const serve.Setup) serve.InitError!void {
        const o = setup.options;
        const n = &o.connections;
        const memory = n.memory(o.workers);
        const first = firstWindows(n, o.http.limits.max_streams_bidi) orelse return error.InvalidOptions;
        e.* = .{
            .gpa = gpa,
            .apps = try gpa.alloc(App, o.workers),
            .config = .{
                .idle_timeout_ms = n.idle_timeout_ms,
                .handshake_timeout_ms = n.handshake_timeout_ms,
                .keep_alive_ms = n.keep_alive_ms,
                .migration = n.migration,
            },
            .quic_tls = .{ .transport_parameters = "" },
            .early = undefined,
            .loops = o.driver == .loops,
            .group = undefined,
        };
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(&e.keys));
        if (o.host_key) |secret| {
            const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
            var prk = Hkdf.extract("zig-libs http3 host key", secret);
            defer std.crypto.secureZero(u8, &prk);
            Hkdf.expand(&e.keys.token, "address token", prk);
            Hkdf.expand(&e.keys.reset, "stateless reset", prk);
        }
        errdefer gpa.free(e.apps);
        if (o.remembered_tokens_file) |at| {
            if (o.remembered_tokens == 0 or o.host_key == null) return error.InvalidOptions;
            e.used_file = quicio.TokenFile.open(io, at.dir, at.name, o.remembered_tokens) catch |err| return switch (err) {
                error.NotATokenFile, error.BootUnknown => error.InvalidOptions,
                error.AccessDenied => error.AccessDenied,
                error.SystemResources => error.SystemResources,
                error.EntropyUnavailable => error.EntropyUnavailable,
                error.Unexpected => error.Unexpected,
            };
            e.used = e.used_file.?.used;
        } else if (o.remembered_tokens != 0) {
            const UsedTokens = quic.endpoint.UsedTokens;
            // Drawn anew for each process: a token says with it whose memory has its use.
            var random: [4]u8 = undefined;
            io.randomSecure(&random) catch return error.EntropyUnavailable;
            const buckets = try gpa.alloc(UsedTokens.Bucket, UsedTokens.bucketsFor(o.remembered_tokens));
            e.used = .init(buckets, std.mem.readInt(u32, &random, .little));
        }
        errdefer if (e.used_file) |*f| f.close() else if (e.used) |m| gpa.free(m.buckets);
        const s = &e.config.streams;
        s.max_streams_bidi = o.http.limits.max_streams_bidi;
        s.max_streams_uni = n.max_streams_uni;
        s.max_stream_window = n.max_stream_window;
        s.stream_data_bidi_remote = first.stream;
        s.max_data_window = n.max_connection_window;
        s.max_data = first.connection;
        if (o.http.datagrams != null) e.config.datagrams.max_frame_size = std.math.maxInt(u16);

        // Asked now, not when the first client comes.
        var tls = o.tls.*;
        tls.alpn_protocols = &.{"h3"};
        tls.quic = &e.quic_tls;
        tls.early_data = null;
        // Only with threads that answer: without them a key that waits for its signature waits for ever.
        tls.sign_elsewhere = if (o.signers.threads == 0) .{} else o.signers.keys;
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
            a.* = .{
                .gpa = gpa,
                .group = &e.group,
                .index = @intCast(i),
                .http = setup.http,
                .dispatcher = setup.http.dispatcher,
                .admission = o.admission,
                .on_error_of = o.on_error_of,
                .on_error_of_ctx = o.on_error_of_ctx,
                .hosts = .{ .most = n.per_address orelse @max(1, n.max / 4) },
                .shares = setup.shares,
                .names = setup.host_names,
                .counts = memory != 0,
                .random = .init(seed),
                .tls = tls,
            };
            made += 1;
            a.tls.random = a.random.random();
        }
        e.apps[0].tls.check() catch return error.InvalidOptions;

        e.group.init(gpa, io, e.apps, .{
            .address = o.address,
            .endpoint = .{
                .connection = &e.config,
                .server = true,
                .max_connections = n.max,
                .unix_at_zero = 0,
                .retry_from = retry_from: {
                    var load = (quic.endpoint.Config{ .connection = &e.config, .server = true, .unix_at_zero = 0 }).retry_from;
                    load.handshakes = o.address_check.retry_from;
                    break :retry_from load;
                },
                .unproved_factor = o.address_check.unproved_factor,
                .retries_per_second = retriesOf(o.address_check),
                .used_tokens = if (e.used) |*m| m else null,
                .ceiling = if (memory == 0) null else .{ .octets = memory, .close_code = code.excessive_load },
                // What is null the group draws.
                .keys = if (o.host_key == null) .{} else .{ .token = &e.keys.token, .reset = &e.keys.reset },
            },
            .recv_buffer = o.engine.user.receive_buffer,
            .send_buffer = o.engine.user.send_buffer,
            .gso = o.engine.user.gso,
            .share_ns = o.engine.user.share_ns,
            .ip6_only = o.ip6_only,
            .close_code = code.no_error,
            .signers = .{ .threads = o.signers.threads, .waiting = o.signers.waiting },
        }) catch |err| return switch (err) {
            error.InvalidConfig => error.InvalidOptions,
            error.OptionUnsupported => error.Unexpected,
            else => |x| x,
        };
    }

    pub fn deinit(e: *Engine) void {
        e.group.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&e.keys));
        for (e.apps) |*a| {
            std.debug.assert(a.leaving == null);
            // Every handler that was handed over has taken what was laid aside for it, or it was given back.
            std.debug.assert(a.shared.soon.load(.monotonic) == 0);
            // And every octet that was counted for a connection is counted back, on whatever thread: together, because
            // a handler that outlived its worker on the worker's thread has nobody who settles for it.
            std.debug.assert(a.shared.octets.load(.monotonic) +% a.unsettled == 0);
            // Every connection that was counted for a host has left it.
            std.debug.assert(a.hosts.hosts.count() == 0);
            a.hosts.deinit(e.gpa);
            std.crypto.secureZero(u8, std.mem.asBytes(&a.random));
        }
        e.gpa.free(e.apps);
        if (e.used_file) |*f| f.close() else if (e.used) |m| e.gpa.free(m.buckets);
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

    /// Before the worker's first turn.
    pub fn attach(e: *Engine, worker: usize, d: http.mux.Dispatcher) error{Stopped}!void {
        var n = e.attached.load(.acquire);
        while (true) {
            if (n & over != 0) return error.Stopped;
            n = e.attached.cmpxchgWeak(n, n + 1, .acq_rel, .acquire) orelse break;
        }
        e.apps[worker].dispatcher = d;
        e.apps[worker].attached = true;
    }

    pub fn turn(e: *Engine, worker: usize) serve.Turn {
        // What handlers on this thread took and gave back since the last turn, before the endpoint weighs it.
        e.apps[worker].settle();
        // `wait` has the error.
        switch (e.group.turn(worker) catch .left) {
            .again => return .again,
            .wait => |x| return .{ .wait = .{ .fds = x.fds, .until = x.until } },
            .left => {
                e.release(&e.apps[worker]);
                return .left;
            },
        }
    }

    /// Whoever waits may free the engine at once, so the count is the last thing touched here. The wake takes its
    /// address and does not look there.
    fn release(e: *Engine, a: *App) void {
        if (!a.attached) return;
        a.attached = false;
        const word = &e.attached.raw;
        // A worker leaves only then. After an error nobody has said so yet.
        _ = e.attached.fetchOr(stopping, .acq_rel);
        _ = e.attached.fetchSub(1, .acq_rel);
        wakeAll(word);
    }

    /// The system's futex and no `Io` of the caller's: `stop` may be called by a signal handler.
    fn wakeAll(word: *const u32) void {
        http.mux.Gate.futexIo().futexWake(u32, word, std.math.maxInt(u32));
    }

    /// Ends the workers that loops have left alone.
    pub fn dismiss(e: *Engine) void {
        e.group.end();
        for (e.apps) |*a| e.release(a);
    }

    pub fn setAddressCheck(e: *Engine, check: serve.AddressCheck) void {
        e.group.setAddressCheck(.{ .retry_from = check.retry_from, .unproved_factor = check.unproved_factor, .retries_per_second = retriesOf(check) });
    }

    fn retriesOf(check: serve.AddressCheck) u24 {
        return std.math.lossyCast(u24, check.retries_per_second);
    }

    pub fn now(e: *const Engine) u64 {
        return e.group.now();
    }

    /// The datagrams of a request of this engine, or null.
    pub fn datagramsOf(_: *const Engine, req: *const http.Server.Request) ?datagram.Datagrams {
        return server.ServerConnection(Carrier).datagramsOf(req);
    }

    /// The figures of the connection of a request of this engine.
    pub fn infoOf(_: *const Engine, req: *const http.Server.Request) error{Canceled}!?quic.connection.Info {
        return server.ServerConnection(Carrier).infoOf(req);
    }

    /// `connection` is what `server.connectionOf` gives for a request of this engine.
    pub fn peerOf(_: *const Engine, connection: *anyopaque) serve.Peer {
        const p: *const Peer = @fieldParentPtr("h3", @as(*server.ServerConnection(Carrier), @ptrCast(@alignCast(connection))));
        const f = p.facts.load(.acquire) orelse
            return .{ .token = p.token.load(.acquire), .server_name = null, .certificate = null, .cipher_suite = null, .handshake = false };
        return .{ .token = p.token.load(.acquire), .server_name = f.serverName(), .certificate = f.certificate(), .cipher_suite = f.suite, .handshake = true };
    }

    pub fn address(e: *const Engine) Io.net.IpAddress {
        return e.group.address();
    }

    pub fn stop(e: *Engine, grace_ns: u64) void {
        e.group.stop(.{ .grace_ns = grace_ns });
        if (e.loops and e.attached.fetchOr(stopping, .acq_rel) & stopping == 0) wakeAll(&e.attached.raw);
    }

    pub fn wait(e: *Engine) error{NetworkFailed}!void {
        // Loops that have not come yet are not told from loops that will not, so it takes a stop to end this.
        if (e.loops) while (true) {
            const n = e.attached.load(.acquire);
            if (n & ~over == stopping) {
                if (e.attached.cmpxchgWeak(n, n | over, .acq_rel, .acquire) == null) break;
            } else http.mux.Gate.futexIo().futexWaitUncancelable(u32, &e.attached.raw, n);
        };
        const ended = e.group.wait();
        // Only of workers that `dismiss` ended: the others stay until the last handler is out.
        for (e.apps) |*a| {
            while (a.leaving) |p| {
                a.leaving = p.next;
                // Waits for its handlers.
                a.free(p);
            }
            // This may be the thread of a loop whose worker has left.
            a.settle();
        }
        ended catch return error.NetworkFailed;
    }

    pub const Counts = struct { open: u64, opened: u64, refused_address: u64 = 0, rejected_address: u64 = 0, transport: serve.Traffic };

    pub fn counts(e: *const Engine) Counts {
        var c: Counts = .{ .open = 0, .opened = 0, .transport = .{} };
        for (e.apps, 0..) |*a, i| {
            c.refused_address += a.refused_address.load(.monotonic);
            c.rejected_address += a.rejected_address.load(.monotonic);
            const w = e.group.stats(i);
            const t = &c.transport;
            t.sent += w.packets_sent;
            t.received += w.packets_received;
            t.lost += w.packets_lost;
            t.octets_sent += w.octets_sent;
            t.octets_received += w.octets_received;
            t.handshakes += w.accepted;
            t.handshakes_done += w.established;
            t.handshakes_refused += w.refusals;
            t.retries += w.retries;
            t.resets += w.resets;
            t.unsaid += w.unsaid;
            t.unsaid_address += w.unsaid_address;
            t.bad_tokens += w.bad_tokens;
            t.token_handshakes += w.token_clients;
            t.fresh_tokens += w.fresh_tokens;
            t.retry_handshakes += w.retry_clients;
            t.unproved_octets_received += w.unproved_octets_received;
            t.unproved_octets_sent += w.unproved_octets_sent;
            t.kernel_drops += w.kernel_drops;
            t.no_room += w.dropped_full;
            t.memory_held += w.memory_held;
            t.memory_refused += w.memory_refused;
            t.memory_closed += w.memory_closed;
            t.signatures += w.signatures;
            t.signatures_late += w.signatures_late;
            t.signatures_refused += w.signatures_refused;
            t.signatures_failed += w.signatures_failed;
            t.signatures_out += w.signatures_out;
            // In this order: a connection is closed after it was opened.
            const closed = a.closed.load(.acquire);
            const opened = a.opened.load(.acquire);
            c.opened += opened;
            c.open += opened - closed;
        }
        return c;
    }
};

test "what goes through a connection's allocator counts for it and for all, and comes off what was laid aside" {
    var all: std.atomic.Value(usize) = .init(5);
    var aside: std.atomic.Value(usize) = .init(1000);
    // On a thread that is not the owner's: every number at once.
    var unsettled: usize = 0;
    var x: Peer.Held = .{ .child = std.testing.allocator, .all = &all, .unsettled = &unsettled, .owner = std.Thread.getCurrentId() +% 1, .soon = .{ .all = &aside } };
    x.soon.running.store(1000, .monotonic);
    const memory = try x.allocator().alloc(u8, 100);
    try std.testing.expectEqual(@as(usize, 100), x.own.load());
    try std.testing.expectEqual(@as(usize, 105), all.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 900), aside.load(.monotonic));
    // Grown and shrunk in place: by the difference.
    x.change(100, 300);
    try std.testing.expectEqual(@as(usize, 300), x.own.load());
    try std.testing.expectEqual(@as(usize, 700), aside.load(.monotonic));
    x.change(300, 100);
    try std.testing.expectEqual(@as(usize, 100), x.own.load());
    x.allocator().free(memory);
    try std.testing.expectEqual(@as(usize, 0), x.own.load());
    try std.testing.expectEqual(@as(usize, 5), all.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 700), aside.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), unsettled);
}

test "the owner's thread counts for itself: the connection's number at once, the worker's when it settles" {
    const t = std.testing;
    var a: App = undefined;
    a.counts = true;
    a.owner = std.Thread.getCurrentId();
    a.unsettled = 0;
    a.shared = .{};
    a.shared.octets.store(5, .monotonic);
    var x: Peer.Held = .{ .child = t.allocator, .all = &a.shared.octets, .unsettled = &a.unsettled, .owner = a.owner.?, .soon = .{ .all = &a.shared.soon } };
    a.shared.soon.store(1000, .monotonic);
    x.soon.running.store(1000, .monotonic);
    const memory = try x.allocator().alloc(u8, 100);
    try t.expectEqual(@as(usize, 100), x.own.load());
    try t.expectEqual(@as(usize, 100), x.own.mine.load(.monotonic));
    // What was laid aside for a handler goes as before.
    try t.expectEqual(@as(usize, 900), a.shared.soon.load(.monotonic));
    try t.expectEqual(@as(usize, 5), a.shared.octets.load(.monotonic));
    a.settle();
    try t.expectEqual(@as(usize, 105), a.shared.octets.load(.monotonic));
    try t.expectEqual(@as(usize, 0), a.unsettled);

    // Freed by another thread: that one's numbers go down at once, and the two parts of the connection's cancel.
    const Other = struct {
        fn free(held: *Peer.Held, octets: []u8) void {
            held.allocator().free(octets);
        }
    };
    const other = try std.Thread.spawn(.{}, Other.free, .{ &x, memory });
    other.join();
    try t.expectEqual(@as(usize, 0), x.own.load());
    try t.expectEqual(@as(usize, 100), x.own.mine.load(.monotonic));
    try t.expectEqual(@as(usize, 5), a.shared.octets.load(.monotonic));

    // Taken and given back between two settles: nothing to add, and a free alone settles downwards.
    const more = try x.allocator().alloc(u8, 300);
    a.settle();
    try t.expectEqual(@as(usize, 305), a.shared.octets.load(.monotonic));
    x.allocator().free(more);
    try t.expectEqual(@as(usize, 305), a.shared.octets.load(.monotonic));
    a.settle();
    try t.expectEqual(@as(usize, 5), a.shared.octets.load(.monotonic));
    try t.expectEqual(@as(usize, 0), x.own.load());

    // A thread that is not the owner settles nothing, whatever calls it, and does not become the owner.
    a.unsettled = 7;
    const Stranger = struct {
        fn settle(app: *App) void {
            app.onOwner();
            app.settle();
        }
    };
    const stranger = try std.Thread.spawn(.{}, Stranger.settle, .{&a});
    stranger.join();
    try t.expectEqual(@as(usize, 7), a.unsettled);
    try t.expectEqual(@as(usize, 5), a.shared.octets.load(.monotonic));
    try t.expectEqual(@as(?std.Thread.Id, std.Thread.getCurrentId()), a.owner);
}

test "the owner and other threads count through one allocator at once, and nothing is lost or seen below zero" {
    const t = std.testing;
    var all: std.atomic.Value(usize) = .init(0);
    var aside: std.atomic.Value(usize) = .init(0);
    var unsettled: usize = 0;
    var x: Peer.Held = .{ .child = t.allocator, .all = &all, .unsettled = &unsettled, .owner = std.Thread.getCurrentId(), .soon = .{ .all = &aside } };
    const rounds = 20_000;
    const Work = struct {
        /// Blocks the owner took, for others to free, and the other way round.
        const Box = struct { slot: std.atomic.Value(?[*]u8) = .init(null) };

        fn run(held: *Peer.Held, mine: *Box, theirs: *Box, wrong: *std.atomic.Value(bool)) void {
            const gpa = held.allocator();
            for (0..rounds) |i| {
                const own_block = gpa.alloc(u8, 64) catch return wrong.store(true, .monotonic);
                // Every other one goes to the other side, which frees it; the rest is freed here.
                if (i % 2 == 0) {
                    if (mine.slot.swap(own_block.ptr, .acq_rel)) |left| gpa.free(left[0..64]);
                } else gpa.free(own_block);
                if (theirs.slot.swap(null, .acq_rel)) |got| gpa.free(got[0..64]);
                // Sixteen blocks are out at most: three in the hands of each thread, one in each box. A reader may be off by
                // what moved between its loads, and never by a number that passed below zero or by the sum of an hour.
                if (held.own.load() > 64 * 64) wrong.store(true, .monotonic);
            }
        }
    };
    var boxes: [4]Work.Box = @splat(.{});
    var wrong: std.atomic.Value(bool) = .init(false);
    var threads: [3]std.Thread = undefined;
    for (&threads, 1..) |*th, i| th.* = try std.Thread.spawn(.{}, Work.run, .{ &x, &boxes[i], &boxes[(i + 1) % boxes.len], &wrong });
    Work.run(&x, &boxes[0], &boxes[1], &wrong);
    for (threads) |th| th.join();
    for (&boxes) |*b| if (b.slot.swap(null, .acq_rel)) |left| x.allocator().free(left[0..64]);
    try t.expect(!wrong.load(.monotonic));
    try t.expectEqual(@as(usize, 0), x.own.load());
    // The owner's part of the worker's sum is still its own.
    try t.expectEqual(@as(usize, 0), all.load(.monotonic) +% unsettled);
    try t.expectEqual(@as(usize, 0), x.own.mine.load(.monotonic) +% x.own.others.load(.monotonic));
}

test "the endpoint is told what a connection holds, and each part of it by its name" {
    const b = App.beside(1000, .{ .unread = 100, .unsent = 20, .waiting = 3, .spare = 1 << 40 });
    try std.testing.expectEqual(Connection.Beside{ .octets = 1000, .unread = 100, .unsent = 20, .waiting = 3, .spare = std.math.maxInt(u32) }, b);
}

test "a client there is no memory for is refused, and `Admission.gone` has its token back" {
    const Door = struct {
        given: u32 = 0,
        back: ?*anyopaque = null,
        why: ?serve.Admission.End = null,

        fn admit(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client) serve.Admission.Verdict {
            const d: *@This() = @ptrCast(@alignCast(ctx.?));
            d.given += 1;
            return .{ .accept = .{ .token = d } };
        }

        fn gone(ctx: ?*anyopaque, worker: usize, token: ?*anyopaque) void {
            const d: *@This() = @ptrCast(@alignCast(ctx.?));
            std.debug.assert(worker == 7 and d.back == null and d.why != null);
            d.back = token;
        }

        fn goneWhy(ctx: ?*anyopaque, _: usize, token: ?*anyopaque, end: *const serve.Admission.End) void {
            const d: *@This() = @ptrCast(@alignCast(ctx.?));
            std.debug.assert(token == ctx and d.why == null);
            d.why = end.*;
        }
    };
    var door: Door = .{};
    var a: App = undefined;
    a.gpa = std.testing.failing_allocator;
    a.index = 7;
    a.counts = false;
    a.hosts = .{ .most = 0 };
    a.shares = null;
    a.admission = .{ .ctx = &door, .admit = Door.admit, .gone = Door.gone, .gone_why = Door.goneWhy };
    var in: quic.endpoint.Incoming = undefined;
    in.remote = .{ .ip4 = .loopback(443) };
    in.validated = .no;
    try std.testing.expect(a.incoming(&in) == .refuse);
    try std.testing.expectEqual(1, door.given);
    try std.testing.expectEqual(@as(?*anyopaque, &door), door.back);
    try std.testing.expectEqual(serve.Admission.End{ .by = .us }, door.why.?);
}

test "how a connection ended, of every end that `quic` knows" {
    const End = serve.Admission.End;
    const Closed = quic.connection.Closed;
    for ([_]struct { Closed, End }{
        .{ .idle_timeout, .{ .by = .timeout } },
        .{ .handshake_timeout, .{ .by = .timeout } },
        .{ .path_lost, .{ .by = .timeout } },
        .{ .stateless_reset, .{ .by = .peer } },
        .{ .{ .version_mismatch = null }, .{ .by = .peer } },
        .{ .peer_unreachable, .{ .by = .peer } },
        .{ .{ .local = .{ .space = .application, .code = 0x128 } }, .{ .by = .us, .layer = .application, .code = 0x128 } },
        .{ .{ .local = .{ .space = .transport, .code = 0x128 } }, .{ .by = .us, .code = 0x128, .tls_alert = 40 } },
        .{ .{ .peer = .{ .space = .transport, .code = 0x0a } }, .{ .by = .peer, .code = 0x0a } },
        .{ .{ .peer = .{ .space = .transport, .code = 0x200 } }, .{ .by = .peer, .code = 0x200 } },
    }) |c| {
        var end: End = .{};
        App.endOf(&end, c[0]);
        try std.testing.expectEqual(c[1], end);
    }
}

test "a configuration of a connection has early data only with tickets of its own" {
    var a: App = undefined;
    const early: tlsserver.server.EarlyData = undefined;
    const tickets: tlsserver.Tickets = undefined;
    a.tls.early_data = &early;
    a.tls.alpn_protocols = &.{"h3"};
    a.tls.quic = null;
    var own: tlsserver.Config = undefined;
    own.tickets = null;
    // Not read here: whoever gives it gives it for TCP too.
    own.early_data = &early;
    try std.testing.expectEqual(null, a.configure(&own).early_data);
    own.tickets = &tickets;
    try std.testing.expectEqual(@as(@TypeOf(own.early_data), &early), a.configure(&own).early_data);
}

test "a proved client whose host has its connections is refused before anybody is asked; one that is let in counts until it is gone; one that proved nothing waits for its place; and without memory to count a host nobody of it is let in" {
    const t = std.testing;
    const Door = struct {
        asked: u32 = 0,
        back: u32 = 0,

        fn admit(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client) serve.Admission.Verdict {
            const d: *@This() = @ptrCast(@alignCast(ctx.?));
            d.asked += 1;
            return .{ .accept = .{ .token = d } };
        }

        fn gone(ctx: ?*anyopaque, _: usize, token: ?*anyopaque) void {
            const d: *@This() = @ptrCast(@alignCast(ctx.?));
            std.debug.assert(token == @as(?*anyopaque, d));
            d.back += 1;
        }
    };
    var door: Door = .{};
    const names: [host_share.key_length]u8 = @splat(3);
    var shares: host_share.Handlers = .{ .most = 1 };
    var a: App = undefined;
    a.gpa = t.allocator;
    a.index = 0;
    a.counts = false;
    a.names = &names;
    a.shares = null;
    a.hosts = .{ .most = 1 };
    defer a.hosts.deinit(t.allocator);
    a.refused_address = .init(0);
    a.admission = .{ .ctx = &door, .admit = Door.admit, .gone = Door.gone };
    var in: quic.endpoint.Incoming = undefined;
    in.remote = .{ .ip4 = .loopback(443) };
    in.validated = .retry;
    const host = host_share.hostOf(&names, &in.remote);

    const first = a.incoming(&in);
    try t.expect(first == .accept);
    const p: *Peer = @ptrCast(@alignCast(first.accept.arg.?));
    try t.expectEqual(@as(?u64, host), p.host);
    try t.expect(!p.unplaced);
    try t.expectEqual(host_share.Handlers.placeOf(host), p.home.load(.monotonic));
    try t.expectEqual(@as(u32, 1), a.hosts.of(host));

    // The host is full, at whatever port: refused, and the door does not hear of it.
    in.remote = .{ .ip4 = .loopback(444) };
    try t.expect(a.incoming(&in) == .refuse);
    try t.expectEqual(@as(u32, 1), door.asked);
    try t.expectEqual(@as(u64, 1), a.refused_address.load(.monotonic));

    // Where a host has no bound on its connections a proved client is let in and counted nowhere, and its
    // handlers still have their home.
    a.hosts.most = 0;
    const free = a.incoming(&in);
    try t.expect(free == .accept);
    const r: *Peer = @ptrCast(@alignCast(free.accept.arg.?));
    try t.expectEqual(@as(?u64, null), r.host);
    try t.expect(!r.unplaced);
    try t.expectEqual(host_share.Handlers.placeOf(host), r.home.load(.monotonic));
    a.unopened(r);
    a.hosts.most = 1;
    try t.expectEqual(@as(u32, 1), a.hosts.of(host));
    try t.expectEqual(@as(u32, 2), door.asked);
    try t.expectEqual(@as(u32, 1), door.back);
    try t.expectEqual(@as(u64, 1), a.refused_address.load(.monotonic));

    // Who proved nothing is not counted, and waits for the proof wherever a host has a share of something.
    in.validated = .new_token;
    for ([_]struct { most: u32, shares: ?*host_share.Handlers, waits: bool }{
        .{ .most = 1, .shares = null, .waits = true },
        .{ .most = 0, .shares = &shares, .waits = true },
        .{ .most = 0, .shares = null, .waits = false },
    }) |case| {
        a.hosts.most = case.most;
        a.shares = case.shares;
        const unproved = a.incoming(&in);
        try t.expect(unproved == .accept);
        const q: *Peer = @ptrCast(@alignCast(unproved.accept.arg.?));
        try t.expectEqual(case.waits, q.unplaced);
        try t.expectEqual(@as(?u64, null), q.host);
        try t.expectEqual(host_share.Handlers.nowhere, q.home.load(.monotonic));
        a.unopened(q);
    }
    a.hosts.most = 1;
    a.shares = null;
    try t.expectEqual(@as(u32, 1), a.hosts.of(host));
    try t.expectEqual(@as(u32, 5), door.asked);
    try t.expectEqual(@as(u32, 4), door.back);

    // Its place comes back with it.
    a.unopened(p);
    try t.expectEqual(@as(u32, 0), a.hosts.of(host));
    try t.expectEqual(@as(u32, 5), door.back);

    // Memory for the client and none for the table, which is empty and has to grow.
    a.hosts.deinit(t.allocator);
    a.hosts = .{ .most = 1 };
    var some = t.FailingAllocator.init(t.allocator, .{ .fail_index = 1 });
    a.gpa = some.allocator();
    in.validated = .fresh_token;
    try t.expect(a.incoming(&in) == .refuse);
    try t.expectEqual(@as(u32, 6), door.asked);
    try t.expectEqual(@as(u32, 6), door.back);
    try t.expectEqual(@as(u32, 0), a.hosts.of(host));
    // Not the host's doing.
    try t.expectEqual(@as(u64, 1), a.refused_address.load(.monotonic));
}

test "the handlers of a connection count with the unproved until its address is proved and for its host from then on; each end takes one from where one began; a refusal of the pool leaves nothing counted" {
    const t = std.testing;
    const Inner = struct {
        taken: u32 = 0,
        over: u32 = 0,
        full: bool = false,

        fn spawn(ctx: ?*anyopaque, _: http.mux.Task) bool {
            const x: *@This() = @ptrCast(@alignCast(ctx.?));
            if (x.full) return false;
            x.taken += 1;
            return true;
        }

        fn finished(ctx: ?*anyopaque) void {
            const x: *@This() = @ptrCast(@alignCast(ctx.?));
            x.over += 1;
        }
    };
    const nowhere = host_share.Handlers.nowhere;
    var inner: Inner = .{};
    var shares: host_share.Handlers = .{ .most = 2 };
    var rejected: std.atomic.Value(u64) = .init(0);
    var options: server.Options = undefined;
    options.rejected = &rejected;
    const names: [host_share.key_length]u8 = @splat(3);
    var a: App = undefined;
    a.gpa = t.allocator;
    a.http = &options;
    a.names = &names;
    a.shares = &shares;
    a.hosts = .{ .most = 0 };
    a.rejected_address = .init(0);
    a.dispatcher = .{ .ctx = &inner, .spawn = Inner.spawn, .finished = Inner.finished };
    const task: http.mux.Task = undefined;
    var p: Peer = .{ .app = &a };

    // Early data: its address is anybody's.
    try t.expect(Peer.spawn(&p, task));
    try t.expectEqual(@as(u32, 1), shares.of(nowhere));
    try t.expectEqual(@as(u32, 1), p.early);

    const host: u64 = 5 | 9 << 32;
    const at = host_share.Handlers.placeOf(host);
    try t.expect(a.place(&p, host));
    // Nobody counts connections here.
    try t.expectEqual(@as(?u64, null), p.host);
    try t.expectEqual(at, p.home.load(.monotonic));

    // Two of the host now, beside the early one, and no third.
    try t.expect(Peer.spawn(&p, task));
    try t.expect(Peer.spawn(&p, task));
    try t.expect(!Peer.spawn(&p, task));
    try t.expectEqual(@as(u32, 2), shares.of(at));
    try t.expectEqual(@as(u32, 1), shares.of(nowhere));
    try t.expectEqual(@as(u32, 1), p.early);
    try t.expectEqual(@as(u32, 3), inner.taken);
    try t.expectEqual(@as(u64, 1), a.rejected_address.load(.monotonic));
    try t.expectEqual(@as(u64, 1), rejected.load(.monotonic));

    // The first end is the early one's, whichever handler it is.
    Peer.finished(&p);
    try t.expectEqual(@as(u32, 0), shares.of(nowhere));
    try t.expectEqual(@as(u32, 2), shares.of(at));
    try t.expectEqual(@as(u32, 0), p.early);
    Peer.finished(&p);
    try t.expectEqual(@as(u32, 1), shares.of(at));
    try t.expectEqual(@as(u32, 2), inner.over);

    // The pool is full: it says so and counts that itself.
    inner.full = true;
    var q: Peer = .{ .app = &a };
    try t.expect(!Peer.spawn(&p, task));
    try t.expect(!Peer.spawn(&q, task));
    try t.expectEqual(@as(u32, 1), shares.of(at));
    try t.expectEqual(@as(u32, 0), shares.of(nowhere));
    try t.expectEqual(@as(u32, 0), q.early);
    try t.expectEqual(@as(u64, 1), a.rejected_address.load(.monotonic));
    try t.expectEqual(@as(u64, 1), rejected.load(.monotonic));
    inner.full = false;

    // All the unproved have one share together.
    var r: Peer = .{ .app = &a };
    try t.expect(Peer.spawn(&q, task));
    try t.expect(Peer.spawn(&r, task));
    try t.expect(!Peer.spawn(&q, task));
    try t.expectEqual(@as(u64, 2), a.rejected_address.load(.monotonic));
    try t.expectEqual(@as(u64, 2), rejected.load(.monotonic));
    Peer.finished(&q);
    Peer.finished(&r);
    Peer.finished(&p);
    try t.expectEqual(@as(u32, 0), shares.of(nowhere));
    try t.expectEqual(@as(u32, 0), shares.of(at));
    try t.expectEqual(@as(u32, 5), inner.over);
    try t.expectEqual(@as(u32, 5), inner.taken);
}
