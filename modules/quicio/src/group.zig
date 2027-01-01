// SPDX-License-Identifier: MIT

//! Workers that share a port: their start, their stop, and what they have in common.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const quic = @import("quic");
const udpio = @import("udpio");
const worker_mod = @import("worker.zig");
const signers_mod = @import("signers.zig");
const max_kept_sockets = worker_mod.max_left;
const Shared = worker_mod.Shared;
const Address = quic.Address;

pub const Options = struct {
    /// What `init` binds, and needs; `initSockets` wants null. Port 0: the kernel chooses, and `Group.address`
    /// tells. A port somebody has is `AddressInUse`, also if it is another group's.
    address: ?Address = null,
    /// What each worker's endpoint gets; `max_connections` and the loads are for each of them. `worker`,
    /// `workers`, `cid_mask` and `unix_at_zero` are filled in here, and `keys` that are missing drawn. `address_check` has
    /// to be null: the group has one value for all of its workers, which begins with `retry_from.handshakes`,
    /// `unproved_factor` and `retries_per_second`, and `Group.setAddressCheck` changes it. `used_tokens` is the caller's, one
    /// table for all workers.
    /// `keys.reset` with several workers that have a port each: every worker uses a key of its own derived from it, by its index.
    /// Borrowed is what it points to, until `Group.deinit`.
    endpoint: quic.endpoint.Config,
    /// False: each worker has a port of its own, which the kernel chooses, so `address` has to name
    /// port 0. For groups that only connect: nothing arrives at the wrong worker.
    shared_port: bool = true,
    /// `.off`: the kernel spreads datagrams by addresses, and the workers hand over what is not theirs.
    /// So it is also where the kernel refuses the filter.
    steering: enum { auto, off } = .auto,
    /// `SO_RCVBUF` and `SO_SNDBUF` of each socket; null keeps the system's default. The kernel gives no
    /// more than `net.core.rmem_max` and `wmem_max` allow. Its default for receiving holds about a
    /// hundred datagrams, which many clients that come at once overflow (`Stats.kernel_drops`).
    recv_buffer: ?u31 = 4 << 20,
    send_buffer: ?u31 = null,
    /// `IPV6_V6ONLY`; null keeps the system's default. Null with `initSockets`: it cannot be changed after `bind`.
    ip6_only: ?bool = null,
    /// Hear what the network says about datagrams that were sent (`IP_RECVERR`, `IPV6_RECVERR`): a connection this
    /// group began ends at once, with `Closed.peer_unreachable`, when an ICMP message says that its server's address
    /// cannot be reached and nothing of the server has come yet (`quic.Connection.peerUnreachable`, which says why
    /// only then). Without it such a connection waits for its handshake timeout. For groups that connect, to try
    /// the next address early. Each such message costs a look at every place for a connection (`max_connections`
    /// of them), eight looks for each time the queue is read, so a group that takes many clients leaves it off:
    /// ICMP about a client's address ends nothing. Several workers on one port (`shared_port`) are `InvalidConfig`
    /// with it: the kernel gives a report to any socket of the port. How soon a report comes is the network's
    /// matter: a closed port of a host that is up answers in a round trip, a host that is down on the same
    /// network after the neighbour lookup has failed (seconds), a firewall that drops never.
    icmp: bool = false,
    /// Batches of datagrams for one system call. `gso` off: one call for each datagram that is sent, which costs a server
    /// under load much of its speed, for drivers that split batches badly.
    gro: bool = true,
    gso: bool = true,
    /// 64 KiB each, for each worker; 1 to 64.
    receive_slots: u16 = 8,
    /// Datagrams from other workers that wait for one; the next ones are dropped.
    handed: u16 = 256,
    /// How long a turn takes from the socket, how long it runs tasks, and how long it gives connections their turns, before
    /// it looks at the others again; each ends too after 64, and none before it has had one
    /// (of the socket: one message, with `gro` up to 64 datagrams of one sender). 1 ns to 100 ms. Less is for a loop that has more
    /// to do than this (`turn`): the turns are shorter, and there are more of them. A large answer is sent in batches of up to
    /// 64 KiB, so below what one of them takes nothing gets shorter.
    share_ns: u64 = std.time.ns_per_ms,
    /// How long peers have after `stop` and its grace to hear that it is over, at most. It is not waited for those
    /// that have said so themselves, nor for one whose handshake is not done: it is told once.
    close_ns: u64 = std.time.ns_per_s,
    /// `Worker.move`: how many sockets a worker keeps open, beside the current one and the one before, for
    /// connections that can neither move nor return when their socket is given up (a client's whose server forbids
    /// migration, at the second move after it began). 0: such a connection is closed then. `max_kept_sockets` at
    /// the most, or `InvalidConfig`.
    kept_sockets: u8 = 0,
    /// What they hear. The reason is borrowed until `Group.deinit`.
    close_code: u62 = 0,
    close_reason: []const u8 = "",
    /// Threads that compute the signature of a server's handshake (CertificateVerify) in place of the workers,
    /// for a key that the connection's `tlsserver.Config` holds and names with `sign_elsewhere`: the worker
    /// goes on with its other connections while a key signs, and the signature comes back to it as a task. The
    /// default has no such thread, and nothing changes: a key signs in the handshake, on the worker, and
    /// `Notice.signature_needed` of a key that is elsewhere goes to the App. Such a key is read by the signers
    /// where it lies, also after its connection has gone: it lives until `Group.deinit`. SPEC.md, "Signatures on
    /// other threads".
    ///
    /// The same threads judge the chain of a server for a client's connection whose TLS options say
    /// `tlsclient.quic.Options.chain_elsewhere`: the worker hands them a copy of the chain and goes on, and
    /// checks the chain itself where it cannot (no threads, `waiting` jobs out, no memory). The trust of such
    /// options (the bundle, `anchors`) is read by a signer and lives until `Group.deinit` as well.
    signers: Signers = .{},
};

pub const Signers = signers_mod.Options;

pub const InitError = worker_mod.StartError || error{EntropyUnavailable};

/// What `initSockets` can say in addition.
pub const InitSocketsError = InitError || error{
    /// A descriptor is no UDP socket over IPv4 or IPv6, has no port, or has a peer (`connect(2)`).
    NotUdpSocket,
    NotBound,
    Connected,
};

pub const StopOptions = struct {
    /// Connections may go on for so long, to end what they have begun.
    grace_ns: u64 = 0,
};

/// Up to 256 workers for one UDP port, each with a thread, a socket, a `quic.Endpoint` and an `App`.
///
/// What an App declares, all of it called on its worker's thread only, and never blocking:
///
/// - `Conn`: what it keeps for each connection. It is made before `open` and stays where it is.
/// - `fn incoming(*App, *const quic.endpoint.Incoming) Decision`: a new client.
/// - `fn open(*App, *Conn, *quic.Connection, *Link, arg: ?*anyopaque) void` or an error: fill in `Conn`,
///   which is undefined. `arg` is that of `connect`, or of `Accept`. After an error the connection is closed,
///   and nothing else of the App is called for it.
/// - `fn drive(*App, *Conn, *quic.Connection, now: Instant) Turn`: something has happened. Take the
///   events until null. Do not `transmit`.
/// - `fn gone(*App, *Conn) void`: the last call. When it has returned nobody calls through the `Link` it
///   was given.
/// - `fn notice(*App, *Conn, *quic.Connection, quic.connection.Notice) void`, if there is one: before
///   `drive`.
/// - `fn unopened(*App, arg: ?*anyopaque) void`, if there is one: a client that `incoming` accepted got no
///   connection (`Stats` counts why). For each accepted client either this is called or `open`.
/// - `fn nonQuic(*App, *Worker, *const NonQuic) void`, if there is one: a datagram on the socket that is not
///   QUIC (STUN and its like, RFC 9443: first octet 0x00 to 0x3f, or 0x80 to 0xbf without version 0), and may
///   come to any worker of a shared port. TURN channel data (0x40 to 0x4f) is not told apart. The source is not
///   proved: never answer with more than was sent (`Worker.sendNonQuic`). With this decl `Config.grease` has
///   to be false (RFC 9443 section 2), in `Options.endpoint` or `init` says `InvalidConfig`, and in what
///   `Accept` and `Connect` name, which are refused so. A server that did grease before has clients with a
///   token of the last seven days that may still clear the bit in their first packets (RFC 9287 section 3.1):
///   switch `grease` off that long before the hook is added.
/// - `fn stayed(*App, *Conn, *quic.Connection, StayError) void`, if there is one: `Worker.move` could not move it.
/// - `fn ceiling(*App) *quic.endpoint.Ceiling.Shared`, if there is one, asked by `init` when `Options.endpoint.ceiling` is set: where
///   the App counts what it holds for its connections beside the endpoint, and reads what one connection may hold and whether half of
///   it all is used. One for each App, where it stays until `deinit`. An `Options.endpoint.ceiling` that names one is `InvalidConfig`.
/// - `fn idle(*App) bool`, if there is one: may the worker leave? Asked when the group has stopped and the
///   last `gone` was called, and after each turn from then on: until it says true tasks are run, and nothing else.
///   Whoever makes it true posts a task.
pub fn Group(comptime App: type) type {
    return struct {
        gpa: Allocator,
        shared: Shared,
        workers: []Worker,
        threads: []?std.Thread,
        started: bool = false,
        /// The kernel took the filter.
        steers: bool = false,
        keys: Keys,
        /// The endpoints read it.
        address_check: quic.endpoint.AddressCheck.Shared,
        /// `Options.signers`, if it names threads: `shared.signers` points here.
        signers: signers_mod.Pool = undefined,
        /// Test seam: which thread cannot be made, from 1.
        fail_thread: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},

        const Self = @This();
        pub const Worker = worker_mod.Worker(App);
        pub const Task = Worker.Task;

        const Key = @typeInfo(@typeInfo(@FieldType(quic.endpoint.Config.Keys, "token")).optional.child).pointer.child;
        const Keys = struct { token: Key, reset: Key };

        /// In place, and never moved. Binds the sockets, so that clients which come before `start` wait
        /// in the kernel. `apps`: one for each worker. After an error nothing is left.
        pub fn init(g: *Self, gpa: Allocator, io: Io, apps: []App, o: Options) InitError!void {
            if (o.address == null) return error.InvalidConfig;
            g.setUp(gpa, io, apps, null, o) catch |err| return switch (err) {
                // Only of sockets of the caller's.
                error.NotUdpSocket, error.NotBound, error.Connected => unreachable,
                else => |e| e,
            };
        }

        /// As `init`, over sockets the caller has made and bound (socket activation, another network namespace,
        /// `SO_MARK` or `SO_BINDTODEVICE`, a port bound before a privilege was given up), one for each worker:
        /// `sockets[i]` is that of `apps[i]`, or one socket for all of them (below). The caller keeps them and
        /// closes them after `deinit`, also after an error here.
        ///
        /// **One socket for several workers** (`sockets.len` 1, several `apps`, `shared_port`): for a caller that is
        /// given one descriptor and cannot make more of the port (socket activation with one socket, a port bound by
        /// another process without `SO_REUSEPORT`, a network namespace it cannot enter). The first worker reads the
        /// socket for all: it gives a packet with a long header to the worker its connection ID
        /// names, a new client's to one that a keyed hash of the ID picks, and what has a short header to the worker
        /// whose connection it is; every worker sends on the socket itself, and in a loop of the caller's (`turn`)
        /// the `Wait` of the others names the socket only while they have something to send that it would not
        /// take. So new clients and their work are spread
        /// over all workers, and reading is one thread's: each datagram for another worker is copied once
        /// (`Options.handed` of them wait, the next are dropped and counted in `Stats.handed_lost`), and what the
        /// group takes in is bounded by what the first worker reads. Where the port can have a socket for each
        /// worker, give those: the kernel spreads there. `steering` says nothing here, and nothing is attached.
        ///
        /// What QUIC needs is set on each (`udpio.Socket.adopt`: local address and ECN of each datagram, no
        /// fragments, GRO and GSO as `o` says, its buffer sizes, the drop counter, the error queue as `o.icmp` says;
        /// timestamps and `UDP_SEGMENT` off). Other options stay. `o.address` and `o.ip6_only` are to be null.
        ///
        /// Each is UDP, bound and not connected, and no socket twice. Several with `shared_port` have one
        /// address and `SO_REUSEPORT`; without it, ports of their own.
        ///
        /// With `steering` `.auto` and several workers on one port the group's filter is attached to their
        /// `SO_REUSEPORT` group, in place of one the caller had. The sockets given then have to be **the whole
        /// group**, in the order they were bound: the filter picks a socket by that order among all that share
        /// the port, so with a socket of another process in the group connections stall. Another order only
        /// costs a hand-over. Where others share the port, or the caller has a filter of its own, say `.off`.
        /// One worker, or `shared_port` off: nothing is attached.
        pub fn initSockets(g: *Self, gpa: Allocator, io: Io, apps: []App, sockets: []const std.posix.fd_t, o: Options) InitSocketsError!void {
            const one = sockets.len == 1 and o.shared_port;
            if (o.address != null or o.ip6_only != null or (sockets.len != apps.len and !one)) return error.InvalidConfig;
            return g.setUp(gpa, io, apps, sockets, o);
        }

        fn setUp(g: *Self, gpa: Allocator, io: Io, apps: []App, sockets: ?[]const std.posix.fd_t, o: Options) InitSocketsError!void {
            const n = apps.len;
            if (n == 0 or n > 256 or o.receive_slots == 0 or o.receive_slots > udpio.batch_max or
                o.share_ns == 0 or o.share_ns > 100 * std.time.ns_per_ms or
                (sockets == null and n > 1 and !o.shared_port and o.address.?.getPort() != 0) or
                (n > 1 and o.shared_port and o.handed == 0) or
                // The kernel gives a report to any socket of the port, and only its own worker knows the connection.
                (n > 1 and o.shared_port and o.icmp)) return error.InvalidConfig;
            if (o.endpoint.address_check != null) return error.InvalidConfig;
            if (o.kept_sockets > max_kept_sockets) return error.InvalidConfig;
            if (o.signers.threads != 0 and o.signers.waiting == 0) return error.InvalidConfig;
            if (o.endpoint.ceiling) |x| if (x.shared != null) return error.InvalidConfig;
            if (@hasDecl(App, "nonQuic") and o.endpoint.connection.grease) return error.InvalidConfig;
            g.* = .{
                .gpa = gpa,
                .shared = .{
                    .io = io,
                    .origin = Io.Clock.awake.now(io),
                    .kept_sockets = o.kept_sockets,
                    .close_ns = o.close_ns,
                    .close_code = o.close_code,
                    .close_reason = o.close_reason,
                    .share_ns = o.share_ns,
                },
                .workers = &.{},
                .threads = &.{},
                .keys = undefined,
                .address_check = .init(.{
                    .retry_from = o.endpoint.retry_from.handshakes,
                    .unproved_factor = o.endpoint.unproved_factor,
                    .retries_per_second = std.math.lossyCast(u24, o.endpoint.retries_per_second),
                }),
            };
            errdefer std.crypto.secureZero(u8, std.mem.asBytes(&g.keys));
            io.randomSecure(std.mem.asBytes(&g.keys)) catch return error.EntropyUnavailable;
            var mask: [1]u8 = undefined;
            io.randomSecure(&mask) catch return error.EntropyUnavailable;
            g.threads = try gpa.alloc(?std.Thread, n);
            errdefer gpa.free(g.threads);
            @memset(g.threads, null);
            g.workers = try gpa.alloc(Worker, n);
            errdefer gpa.free(g.workers);

            const together = n > 1 and o.shared_port;
            // One socket of the caller's for all of them: the first worker reads it.
            const one = n > 1 and sockets != null and sockets.?.len == 1;
            var adopted: [256]udpio.Socket = undefined;
            if (sockets) |fds| try adopt(adopted[0..fds.len], fds, o);
            var setup: worker_mod.Setup = .{
                .index = 0,
                .address = o.address orelse adopted[0].address(),
                .socket = socketOptions(o),
                .endpoint = o.endpoint,
                .receive_slots = o.receive_slots,
                .handed = if (together) o.handed else 0,
            };
            const e = &setup.endpoint;
            e.unix_at_zero = Io.Clock.real.now(io).toSeconds();
            if (e.keys.token == null) e.keys.token = &g.keys.token;
            // Workers with a port each cannot tell a connection ID of another worker from one that is no more. With one key a
            // datagram sent to the wrong port would get the token that ends a living connection (RFC 9000 §21.11).
            setup.apart = n > 1 and !together;
            if (e.keys.reset == null and !setup.apart) e.keys.reset = &g.keys.reset;
            e.workers = if (together) @intCast(n) else 1;
            e.cid_mask = mask[0];
            e.address_check = &g.address_check;
            if (one) io.randomSecure(&setup.spread_key) catch return error.EntropyUnavailable;

            var made: usize = 0;
            errdefer for (g.workers[0..made]) |*w| w.deinit();
            for (g.workers, apps, 0..) |*w, *app, i| {
                setup.index = @intCast(i);
                if (sockets != null) setup.adopted = adopted[if (one) 0 else i];
                if (one) setup.role = if (i == 0) .receiver else .mute;
                e.worker = if (together) @intCast(i) else 0;
                try w.init(gpa, &g.shared, g.workers, app, &setup);
                made += 1;
                if (!together or sockets != null) continue;
                // Shared only from here on. A port that is shared when it is bound may be one that others of
                // the same user share already, also if the kernel chose it, and one filter would steer
                // for both.
                const on: u32 = 1;
                _ = linux.setsockopt(w.socket.net.handle, linux.SOL.SOCKET, linux.SO.REUSEPORT, std.mem.asBytes(&on), 4);
                // The others take it, and for them this is done again and changes nothing. If it could not be
                // shared, their `bind` says so.
                setup.address = w.socket.address();
                setup.socket.reuse_port = true;
            }
            // The kernel takes it from two sockets on. Refused: the hand-over does it alone.
            if (o.steering == .auto and together and !one) if (g.workers[0].socket.attachCidSteering(.{ .xor = mask[0] })) |_| {
                g.steers = true;
            } else |_| {};
            // Last: nothing after it fails, so no thread is made that has to be ended again.
            if (o.signers.threads != 0) {
                try g.signers.init(gpa, io, o.signers.threads);
                g.shared.signing_most = o.signers.waiting;
                g.shared.signers = &g.signers;
            }
        }

        /// The caller's sockets, made ready, and checked to be usable together.
        fn adopt(out: []udpio.Socket, fds: []const std.posix.fd_t, o: Options) InitSocketsError!void {
            var cookies: [256]u64 = undefined;
            // Each by itself first, so that what a descriptor is is said before what does not fit together.
            for (out, fds) |*s, fd| s.* = try udpio.Socket.adopt(fd, socketOptions(o));
            for (out, fds, 0..) |*s, fd, i| {
                var len: linux.socklen_t = @sizeOf(u64);
                if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.COOKIE, std.mem.asBytes(&cookies[i]), &len)) != .SUCCESS)
                    return error.Unexpected;
                if (std.mem.findScalar(u64, cookies[0..i], cookies[i]) != null) return error.InvalidConfig;
                for (out[0..i]) |*other| {
                    const a = s.address();
                    const b = other.address();
                    if (if (o.shared_port) !a.eql(&b) else a.getPort() == b.getPort()) return error.InvalidConfig;
                }
                if (o.shared_port and out.len > 1) {
                    var on: u32 = 0;
                    var on_len: linux.socklen_t = @sizeOf(u32);
                    _ = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEPORT, std.mem.asBytes(&on), &on_len);
                    if (on == 0) return error.InvalidConfig;
                }
            }
        }

        fn socketOptions(o: Options) udpio.Options {
            return .{
                .ip6_only = o.ip6_only,
                .gro = o.gro,
                .gso = o.gso,
                // Not a choice: the search for the path's MTU would find nothing else out.
                .dont_fragment = .probe,
                .recv_buffer = o.recv_buffer,
                .send_buffer = o.send_buffer,
                .recv_errors = o.icmp,
            };
        }

        /// Stops at once what still runs, and closes the sockets that `init` bound. Connections that are open hear of it, as
        /// after `stop(.{})`. The caller sees to it that nothing of the group is in use any more: each `run`,
        /// `turn`, `stop`, `post` and `Link.wake` has RETURNED, and a signal handler that calls `stop` is removed.
        /// A worker whose last `turn` did not say `.left` is ended here: see `end`.
        pub fn deinit(g: *Self) void {
            g.end();
            // Its threads have ended in `end`, and every job is its worker's again, or freed.
            if (g.shared.signers) |p| p.deinit();
            for (g.workers) |*w| w.deinit();
            g.gpa.free(g.workers);
            g.gpa.free(g.threads);
            std.crypto.secureZero(u8, std.mem.asBytes(&g.keys));
            g.* = undefined;
        }

        /// Stops at once, waits for the threads of `start`, and ends each worker that has not left, on this
        /// thread: one CONNECTION_CLOSE for each of its connections, `App.gone`, and the tasks. `App.idle` is not
        /// asked. Nobody is inside `run` or `turn`, and nobody calls them again. Between the two the signers
        /// (`Options.signers`) are ended and waited for: no worker asks for a signature any more, a signature that
        /// is being computed is finished, and each job is handed back to its worker, whose tasks free it, or is
        /// freed at once if that worker has left.
        pub fn end(g: *Self) void {
            g.stop(.{});
            g.join();
            if (g.shared.signers) |p| p.stop();
            // All of them before the first is destroyed: a task that is run here may post to any worker.
            for (g.workers) |*w| w.end();
        }

        pub const StartError = std.Thread.SpawnError || error{AlreadyStarted};

        /// A thread for each worker. Once. After an error all is stopped, and `deinit` is next.
        pub fn start(g: *Self) StartError!void {
            if (g.started) return error.AlreadyStarted;
            // A loop of the caller's has it.
            for (g.workers) |*w| if (w.entered) return error.AlreadyStarted;
            g.started = true;
            for (g.threads, g.workers, 1..) |*t, *w, i| t.* = g.spawn(w, i) catch |err| {
                g.stop(.{});
                g.join();
                return err;
            };
        }

        fn spawn(g: *Self, w: *Worker, i: usize) std.Thread.SpawnError!std.Thread {
            if (builtin.is_test and g.fail_thread == i) return error.SystemResources;
            return std.Thread.spawn(.{}, thread, .{w});
        }

        fn thread(w: *Worker) void {
            // `wait` reports it.
            w.run() catch {};
        }

        /// Panics, in every build mode: `worker` is out of range, or a thread of `start` drives it.
        fn undriven(g: *Self, worker: usize) *Worker {
            if (worker >= g.workers.len) @panic("quicio: no such worker");
            if (g.threads[worker] != null) @panic("quicio: the worker has a thread of start");
            return &g.workers[worker];
        }

        /// In place of `start`, for each worker once and all at the same time, on threads of the caller:
        /// returns when the group has stopped. `worker` is less than `apps.len`, and `start` was not called.
        pub fn run(g: *Self, worker: usize) worker_mod.RunError!void {
            return g.undriven(worker).run();
        }

        /// In place of `start` and `run`, for a loop of the caller's that has other things to do as well: one turn of
        /// a worker, bounded as SPEC.md says, that never blocks. What it returns is what the loop does next. Always
        /// from the same thread, or with whatever makes one call see all of the one before; one thread may drive
        /// several workers. It may be called at any time, and has to be called when a wait is over. From its
        /// first turn on the other workers count on a worker: when the group stops they leave with it, so it is
        /// driven until `.left` or an error, which mean the same (`wait` has the error of the group). A loop that cannot
        /// wait any more calls `stop`, and then this without waiting.
        pub fn turn(g: *Self, worker: usize) worker_mod.RunError!worker_mod.Next {
            return g.undriven(worker).advance();
        }

        /// Any thread, also a signal handler, and as often as you like: the earliest end holds. Before
        /// `start`: then the workers end as soon as they begin. Returns at once; `wait` waits. When `wait` has
        /// returned, a call on another thread may still be on its way out: see `deinit`.
        pub fn stop(g: *Self, o: StopOptions) void {
            if (g.workers.len != 0) g.workers[0].stop(o.grace_ns);
        }

        /// Until every thread of `start` has ended, because of `stop` or of the error returned. It
        /// does not stop anything itself. One thread, and none of the workers'; again is allowed.
        pub fn wait(g: *Self) worker_mod.RunError!void {
            g.join();
            const code = g.shared.failure.load(.acquire);
            if (code != 0) return @errorCast(@errorFromInt(code));
        }

        fn join(g: *Self) void {
            for (g.threads) |*t| if (t.*) |x| {
                x.join();
                t.* = null;
            };
        }

        fn at(g: *Self, worker: usize) *Worker {
            if (worker >= g.workers.len) @panic("quicio: no such worker");
            return &g.workers[worker];
        }

        /// Any thread: `task.func` runs on that worker's thread, in the order of the calls of one thread.
        /// False: the worker has left, and `task` was not taken. One that was taken is run, whatever
        /// happens; when its worker never ran, by `deinit`. Not the same `task` again before it has run.
        /// secret-api-ok: queues the pointer to the caller's task and reads nothing behind it; a task that stands in a signature's block (which names a key by a pointer) is not looked into here.
        pub fn post(g: *Self, worker: usize, task: *Task) bool {
            const w = g.at(worker);
            if (!w.tasks.push(task)) return false;
            w.signal.ring();
            return true;
        }

        /// Any thread: the group stops, and connections do well to begin nothing new.
        pub fn draining(g: *const Self) bool {
            return g.shared.stop_at.load(.acquire) != Shared.never;
        }

        /// Any thread, at any time: how clients that come from now on have to prove their address, and how much goes there
        /// before (`quic.endpoint.AddressCheck`), and how many Retry packets each worker sends in a second. Of those whose first
        /// packet is here nothing changes. A worker sees it with the next datagram. A factor out of its range counts as the
        /// nearest that is not. **All three members are stored**: one that is left out is its default, not what it was.
        pub fn setAddressCheck(g: *Self, check: quic.endpoint.AddressCheck) void {
            g.address_check.store(check, .monotonic);
        }

        /// Any thread: what holds now.
        pub fn addressCheck(g: *const Self) quic.endpoint.AddressCheck {
            return g.address_check.load(.monotonic);
        }

        /// What the first worker is bound to; with `shared_port` all of them.
        pub fn address(g: *const Self) Address {
            return g.workers[0].address();
        }

        /// Any thread: the clock `App.drive` is given.
        pub fn now(g: *const Self) quic.Instant {
            return g.shared.now();
        }

        /// Any thread: whether the kernel spreads datagrams by connection.
        pub fn steered(g: *const Self) bool {
            return g.steers;
        }

        /// Any thread.
        pub fn stats(g: *const Self, worker: usize) worker_mod.Stats {
            if (worker >= g.workers.len) @panic("quicio: no such worker");
            return g.workers[worker].stats();
        }
    };
}
