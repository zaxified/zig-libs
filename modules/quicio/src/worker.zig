// SPDX-License-Identifier: MIT

//! One worker: a socket, an endpoint, the App of the caller, and the thread all of them belong to.
//! SPEC.md has the order of a turn and what the worker sleeps on.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const quic = @import("quic");
const udpio = @import("udpio");
const tlsclient = @import("tlsclient");
const tlsserver = @import("tlsserver");
const signal_mod = @import("signal.zig");
const signers_mod = @import("signers.zig");
const Handover = @import("handover.zig").Handover;
const Address = quic.Address;
const Instant = quic.Instant;
const Batch = quic.endpoint.Batch;
const Transmit = quic.connection.Transmit;
const Signal = signal_mod.Signal;
const Marks = signal_mod.Marks;
const secureZero = std.crypto.secureZero;

/// Octets of a receive slot and of the send buffer: a GRO run, a GSO send.
pub const batch_size = 1 << 16;
/// Datagrams, handed ones, and connections that have a turn before the others are looked at again.
const share = 64;
/// Failed receives in a row with an error nobody knows, some 10 ms apart, before the socket counts as
/// broken.
const max_strange = 100;
/// A worker whose receives always bring datagrams asks this often what the network reports (`Options.icmp`).
const reports_every = 10 * std.time.ns_per_ms;

pub const StartError = signal_mod.Signal.Error || udpio.BindError || error{ OutOfMemory, InvalidConfig };

/// What ends a worker, and with it the group.
pub const RunError = error{
    /// The kernel does not let the worker wait.
    WaitRefused,
    /// Its descriptor is no socket any more, or every receive fails.
    SocketFailed,
};

/// A datagram that is not QUIC, as `App.nonQuic` gets it.
pub const NonQuic = struct {
    /// The address it was sent to, with the socket's port; for a reply's `from`.
    local: Address,
    /// Where it says it comes from. Nothing has shown that it does.
    remote: Address,
    ecn: quic.Ecn,
    /// Borrowed until the call returns.
    data: []const u8,
};

/// What `Worker.sendNonQuic` can say: that of `udpio`'s `trySend`, which never waits.
pub const SendError = udpio.TrySendError;

/// Where `Worker.move` moves to.
pub const Move = union(enum) {
    /// A new socket on this local address, with port 0 as a rule; an IPv4 address at an IPv6 worker is taken as
    /// ::ffff:a.b.c.d. Null: the wildcard of the family in use, where the kernel chooses: for "the network has
    /// changed".
    address: ?Address,
    /// A socket of the caller's, as `Group.initSockets` takes one. It is never closed here.
    socket: linux.fd_t,
};

/// What came of `Worker.move` at once: connections that have begun to move, and those that stay.
pub const Moved = struct { moved: u32 = 0, stayed: u32 = 0 };

pub const MoveError = udpio.BindError || udpio.AdoptError || error{
    /// The group is stopping.
    Closing,
    /// The worker shares its port with others: what comes to a new address would find only this one.
    SharedPort,
    /// The socket has an address that a socket of the worker has, or its port while one of them is on every address.
    InvalidSocket,
};

/// Why a connection stays where it is.
pub const StayError = quic.Connection.MigrateError || error{
    /// The new socket has no way to this peer.
    AddressFamilyUnsupported,
};

/// Whether `bytes` is one datagram that is not QUIC (RFC 9443): without the fixed bit (RFC 9000 section
/// 17.2) and no long header, which has it set in every QUIC v1 and v2 packet; and no Version Negotiation,
/// whose other bits are random. Only good while no peer is allowed to clear the fixed bit (RFC 9287).
pub fn isNonQuic(bytes: []const u8) bool {
    if (bytes.len == 0 or bytes[0] & 0x40 != 0) return false;
    if (bytes[0] & 0x80 == 0) return true;
    return !(bytes.len >= 5 and std.mem.allEqual(u8, bytes[1..5], 0));
}

/// A client that is taken. What it points to is borrowed until `App.gone` for its connection has returned, or
/// `App.unopened`.
pub const Accept = struct {
    tls: *const tlsserver.Config,
    /// Null: that of the endpoint.
    config: ?*const quic.connection.Config = null,
    /// What `App.open` is given, or `App.unopened`.
    arg: ?*anyopaque = null,
};

/// What `App.incoming` says to a new client.
pub const Decision = union(enum) {
    accept: Accept,
    /// CONNECTION_REFUSED.
    refuse,
    /// It has to prove its address first. One that has done so and is sent back again is forgotten.
    retry,
    /// Forgotten without a word.
    ignore,
};

/// What `App.drive` says at the end of a turn.
pub const Turn = union(enum) {
    /// There is more to do: another turn, after the others.
    again,
    /// Nothing until something happens at the connection, or `Link.wake`, or it is this time (of the clock
    /// `drive` is given). Each turn says it anew: null, and there is no time. One that is over is as `again`,
    /// so do what is due before. While the socket is full it waits until there is room. For a
    /// connection that is finished, some time after its `closed`, there is one more turn; after a second
    /// `wait` it is `gone`.
    wait: ?Instant,
    /// The App has finished with the connection. `gone` follows at once. A connection that is not over is
    /// closed with code 0.
    done,
};

/// What a turn of a worker leaves to whoever drives it.
pub const Next = union(enum) {
    /// There is more to do: another turn, after others had theirs.
    again,
    /// Nothing until one of these is so. Then, or before, or for no reason: another turn.
    wait: Wait,
    /// The worker has left the group. There is nothing more to drive.
    left,
};

pub const Wait = struct {
    /// The socket, and how others wake the worker, for `poll` and its like, by level. -1: nothing to wait for
    /// there. They stay the same descriptors, but what to wait for at the socket changes from turn to turn.
    fds: [2]linux.pollfd,
    /// The time to stop waiting at, on the clock of `Group.now`; it may be over. Null: none.
    until: ?Instant,
};

/// How any thread gives a connection a turn. It may be copied; `wake` is allowed until `Group.deinit`,
/// before which every call has to have returned, also when the connection is no more: then it does nothing,
/// or costs another one an idle turn.
pub const Link = struct {
    signal: *Signal,
    marks: *Marks,
    slot: u32,

    /// No lock and no allocation; a system call only if the worker sleeps. What was written before is
    /// seen by the turn that follows.
    pub fn wake(l: *const Link) void {
        if (l.marks.mark(l.slot)) l.signal.ring();
    }

    /// `wake` with the type of a callback. `link` is a `*Link`, or null, which does nothing.
    pub fn wakeOpaque(link: ?*anyopaque) void {
        if (link) |l| wake(@ptrCast(@alignCast(l)));
    }
};

/// Counts of one worker since the start, beside those of its endpoint. Any thread may read them.
pub const Stats = struct {
    turns: u64 = 0,
    sleeps: u64 = 0,
    /// System calls that brought something, and what they brought: a GRO run is one message.
    receives: u64 = 0,
    messages: u64 = 0,
    /// Sends of which the socket took something, those that found it full, and batches lost to an error.
    sends: u64 = 0,
    full: u64 = 0,
    lost: u64 = 0,
    /// Among the lost: larger than the way carries.
    oversize: u64 = 0,
    /// Answers without a connection that the socket did not take.
    replies_lost: u64 = 0,
    receive_errors: u64 = 0,
    /// With `Options.icmp`: what the network reported about datagrams of ours, and the connections that ended for
    /// it before their server had answered.
    icmp_reports: u64 = 0,
    icmp_ended: u64 = 0,
    /// Datagrams the kernel dropped because the socket's buffer was full.
    kernel_drops: u64 = 0,
    /// Datagrams for another worker, and those it had no room for.
    handed_out: u64 = 0,
    handed_lost: u64 = 0,
    handed_in: u64 = 0,
    /// Datagrams that were not QUIC and went to `App.nonQuic`.
    non_quic: u64 = 0,
    /// Clients the App took, that got no connection: no memory; the endpoint is full; what the App gave
    /// is no valid configuration; nothing they sent could be read, or they were gone.
    no_memory: u64 = 0,
    too_many: u64 = 0,
    invalid_config: u64 = 0,
    junk: u64 = 0,
    /// `App.open` failed.
    open_failed: u64 = 0,
    /// Sums over all connections, the closed ones too: `quic.connection.Stats` of the same name. Answers
    /// without a connection (Retry, reset, refusal) are not among them.
    packets_sent: u64 = 0,
    packets_received: u64 = 0,
    packets_lost: u64 = 0,
    octets_sent: u64 = 0,
    octets_received: u64 = 0,
    /// From addresses that had not proved themselves when it came, and to such: that of the connections and of the endpoint
    /// together, so these answers are among them. In the octets the limit counts: UDP payload, and with an `unproved_factor` below
    /// 3 the headers of IP and UDP too, so the second is never more than that many times the first.
    unproved_octets_received: u64 = 0,
    unproved_octets_sent: u64 = 0,
    /// Of the endpoint, as `quic.endpoint.Stats` has them; here any thread may read them.
    accepted: u64 = 0,
    established: u64 = 0,
    token_clients: u64 = 0,
    retry_clients: u64 = 0,
    fresh_tokens: u64 = 0,
    refusals: u64 = 0,
    retries: u64 = 0,
    resets: u64 = 0,
    bad_tokens: u64 = 0,
    dropped_full: u64 = 0,
    /// Answers without a connection that the rates left unsaid, and among them those that were one host's share
    /// (`quic.endpoint.Config.answers_per_second`, `answers_per_address`).
    unsaid: u64 = 0,
    unsaid_address: u64 = 0,
    /// With `Options.endpoint.ceiling`; the first is what was held at the last turn, not a sum.
    memory_held: u64 = 0,
    memory_refused: u64 = 0,
    memory_closed: u64 = 0,
    /// With `Options.signers`: signatures of handshakes that a signer thread computed and that went into their
    /// handshake; answers that came for a connection that had ended or gone meanwhile, and were dropped;
    /// handshakes that were refused because `Options.signers.waiting` of this worker's signatures were out; and
    /// handshakes that ended because the key refused, or there was no memory for the job.
    signatures: u64 = 0,
    signatures_late: u64 = 0,
    signatures_refused: u64 = 0,
    signatures_failed: u64 = 0,
    /// Not a sum: signatures of this worker that are with the signers now, or on their way back, and chains
    /// (below) with them.
    signatures_out: u64 = 0,
    /// A client's connection whose TLS options say `chain_elsewhere`: chains of servers that a signer thread
    /// judged and whose verdict went into their handshake, whatever it said; verdicts that came for a connection
    /// that had ended or gone meanwhile, and were dropped; and chains that the worker judged itself, as without
    /// the option: there are no signers, `Options.signers.waiting` of its jobs were out, there was no memory
    /// for the job, or the signers had stopped.
    chains: u64 = 0,
    chains_late: u64 = 0,
    chains_here: u64 = 0,
};

/// The members of `Stats` that are summed from connections, those copied from the endpoint, and those of the first to which
/// the endpoint adds its own.
const of_connections = [_][]const u8{ "packets_sent", "packets_received", "packets_lost", "octets_sent", "octets_received" } ++ of_both;
const of_endpoint = [_][]const u8{ "accepted", "established", "token_clients", "retry_clients", "fresh_tokens", "refusals", "retries", "resets", "bad_tokens", "dropped_full", "unsaid", "unsaid_address", "memory_held", "memory_refused", "memory_closed" };
const of_both = [_][]const u8{ "unproved_octets_received", "unproved_octets_sent" };

/// The most that `Options.kept_sockets` may be.
pub const max_left = 8;

/// What the workers of a group have in common.
pub const Shared = struct {
    io: Io,
    /// Instant 0.
    origin: Io.Timestamp,
    /// `Options.kept_sockets`.
    kept_sockets: u8 = 0,
    close_ns: u64,
    close_code: u62,
    close_reason: []const u8,
    share_ns: u64,
    /// When draining ends; `never` while nobody wants to stop.
    stop_at: std.atomic.Value(u64) = .init(never),
    /// Workers that run or ran, and those of them that wait for the others to leave.
    entered: std.atomic.Value(u32) = .init(0),
    arrived: std.atomic.Value(u32) = .init(0),
    /// The first error that ended one, as an integer; 0: none.
    failure: std.atomic.Value(u16) = .init(0),
    /// `Options.signers`: the threads, if there are any, and how many signatures of one worker may be out.
    signers: ?*signers_mod.Pool = null,
    signing_most: u32 = 0,
    /// Test seam: there is no memory for the block of a signature.
    signing_fails: if (builtin.is_test) std.atomic.Value(bool) else void = if (builtin.is_test) .init(false) else {},

    pub const never = std.math.maxInt(u64);

    /// 0 is not used: for the endpoint it is "at once".
    pub fn now(s: *const Shared) Instant {
        const t = Io.Clock.awake.now(s.io);
        return @intCast(@max(1, t.nanoseconds - s.origin.nanoseconds));
    }
};

pub const Setup = struct {
    index: u8,
    address: Address,
    socket: udpio.Options,
    endpoint: quic.endpoint.Config,
    receive_slots: u16,
    /// 0: datagrams are not handed over.
    handed: u32,
    /// The others have ports of their own, and `endpoint.keys.reset` is not used as it is.
    apart: bool = false,
    /// Instead of binding `address`: a socket of the caller's, ready, and not to be closed here.
    adopted: ?udpio.Socket = null,
    /// One socket for all workers of the group: who reads it.
    role: Role = .alone,
    /// For the receiver: what the first packets of new clients are spread by, drawn for the group.
    spread_key: [16]u8 = @splat(0),
};

/// A worker's part where all workers of a group have one socket (`Group.initSockets` with one descriptor).
pub const Role = enum {
    /// A socket of its own.
    alone,
    /// It reads the socket for all. A packet with a long header goes to the worker its connection ID names
    /// (`quic.Endpoint.workerOf`), and where it names none to the one `spreadWorker` gives; what has a short
    /// header the endpoint places, as between sockets of a shared port.
    receiver,
    /// It sends on the socket and never reads it: what is its own comes from the receiver.
    mute,
};

/// The destination connection ID of a datagram whose first packet has a long header (RFC 8999 section 5.1, the
/// same in every version). Null: a short header, or octets that are no such packet.
pub fn longHeaderDcid(datagram: []const u8) ?[]const u8 {
    if (datagram.len < 6 or datagram[0] & 0x80 == 0) return null;
    const len = datagram[5];
    if (len > quic.max_cid_len or datagram.len - 6 < len) return null;
    return datagram[6..][0..len];
}

/// The worker for a connection ID that names none, which is what a client's first packets carry until it has an
/// ID of the server's: the same ID gives the same worker, whatever address it comes from, so a handshake stays at
/// one. The hash is SipHash under a key nobody outside knows, so a client cannot choose IDs that all go to one
/// worker.
pub fn spreadWorker(dcid: []const u8, workers: u16, key: *const [16]u8) u8 {
    return @intCast(std.crypto.auth.siphash.SipHash64(1, 3).toInt(dcid, key) % workers);
}

pub fn Worker(comptime App: type) type {
    return struct {
        gpa: Allocator,
        shared: *Shared,
        peers: []Self,
        app: *App,
        index: u8,
        /// The App's to read in every call: the time of this turn.
        now: Instant = 1,

        socket: udpio.Socket,
        /// False: the caller made it, and closes it.
        owned: bool,
        /// With one socket for the whole group: whether this worker reads it.
        role: Role = .alone,
        spread_key: [16]u8 = @splat(0),
        /// The socket's address is a wildcard: each send names the address it leaves from.
        wildcard: bool,
        reach: Reach,
        signal: Signal,
        marks: Marks,
        tasks: signal_mod.Tasks(Task) = .{},
        /// Taken out of `tasks`, and not run yet.
        todo: ?*Task = null,
        handover: ?Handover,

        cfg: quic.endpoint.Config,
        /// Where `cfg` points to it.
        reset: [32]u8 = @splat(0),
        e: quic.Endpoint,
        entries: []?*Entry,
        live: u32 = 0,
        /// Signatures of its handshakes that are with the signers, or on their way back as tasks.
        signing: u32 = 0,

        slots: []udpio.Datagram,
        controls: []udpio.Batch.Control,
        in: []u8,
        /// Received, and not looked at.
        got: []udpio.Datagram = &.{},
        /// The socket may have something.
        look: bool = true,
        /// After a failed receive the socket is not listened to before.
        deaf_until: Instant = 0,
        /// When the sockets were last asked what the network reports (`Options.icmp`).
        reported: Instant = 0,
        strange: u32 = 0,
        /// What the kernel has counted at `socket` of what it dropped there.
        drops: u32 = 0,

        out: []u8,
        /// The one batch the socket did not take, or not all of it.
        kept: ?struct { t: Transmit, at: usize } = null,

        phase: enum { open, draining, closing, leaving, emptying, left } = .open,
        /// It had a turn, and the others wait for it when they leave.
        entered: bool = false,
        /// What ended it.
        failed: ?RunError = null,
        counts: Stats = .{},
        /// What of the endpoint's is in `counts`, in the order of `of_both`.
        added: [of_both.len]u64 = @splat(0),
        /// The endpoint's counts at the end; the endpoint is gone then.
        final: quic.endpoint.Stats = undefined,
        /// What each socket of this worker is made with.
        options: udpio.Options,
        /// The socket before `move`: what is proved only there still uses it. At a worker that takes clients
        /// the one it listens on, which stays.
        prior: ?Prior = null,
        /// From the first move on: an epoll instance with the sockets, which is what a sleeper waits for.
        both: linux.fd_t = -1,
        /// Since it was last asked whether any client connection is proved only on `prior`, one may have left it.
        unsure: bool = false,
        /// `got` came from `prior`; which of the two was read last.
        got_prior: bool = false,
        read_prior: bool = false,
        /// Sockets a move gave up while a connection was there that could neither move nor return
        /// (`Options.kept_sockets`): kept for those, until the last of them has gone. Nothing begins there, and
        /// nothing moves there.
        left: [max_left]?Prior = @splat(null),
        left_n: u8 = 0,
        /// `got` came from this one of `left`; which of them was read last, and whether they were asked before the
        /// two the last time.
        got_left: ?u8 = null,
        read_left: u8 = 0,
        left_first: bool = false,

        const Self = @This();
        const takes_others = @hasDecl(App, "nonQuic");

        pub const Task = struct {
            /// Runs on the worker's thread, between turns. The task is the caller's again from here on.
            func: *const fn (*Task, *Self) void,
            next: ?*Task = null,
        };

        /// A signature that is out: one block, with what is signed and the room for the signature behind it. Or a
        /// chain that is out: the block, with a copy of the chain behind it. It names its connection by the
        /// handle and never by a pointer: the connection may end, and its place may be another one's, before the
        /// answer is there.
        const Signing = struct {
            task: Task = .{ .func = signed },
            w: *Self,
            h: quic.endpoint.Handle,
            /// Of the block.
            size: usize,
            job: signers_mod.Job,
        };

        const Prior = struct { socket: udpio.Socket, owned: bool, wildcard: bool, reach: Reach, drops: u32 };

        const Entry = struct {
            h: quic.endpoint.Handle,
            /// We began it, and may move it.
            client: bool,
            /// Client: the label of the path that is proved, the address of the socket it was proved on.
            home: Address,
            /// `App.open` is running: `conn` is not set yet.
            opening: bool = false,
            /// Set by `move` until the App was told.
            why: ?StayError = null,
            link: Link,
            /// `App.gone` was called, or there was never an `open`.
            done: bool = false,
            /// The connection is finished, and the App has had the turn it gets after that.
            last: bool = false,
            /// What of its counters is in `counts`, in the order of `of_connections`.
            counted: [of_connections.len]u64 = @splat(0),
            conn: App.Conn,
        };

        /// Test seam: which step of `init` fails.
        pub var fail_step: if (builtin.is_test) u32 else void = if (builtin.is_test) 0 else {};

        fn step() error{SystemResources}!void {
            if (!builtin.is_test or fail_step == 0) return;
            fail_step -= 1;
            if (fail_step == 0) return error.SystemResources;
        }

        // ── start and end ───────────────────────────────────────────────────

        /// In place: the endpoint and every `Link` point into it.
        pub fn init(w: *Self, gpa: Allocator, shared: *Shared, peers: []Self, app: *App, s: *const Setup) StartError!void {
            try step();
            // Before anything is allocated for what it says.
            try s.endpoint.check();
            var socket = s.adopted orelse try udpio.Socket.bind(shared.io, s.address, s.socket);
            errdefer if (s.adopted == null) socket.close(shared.io);
            try step();
            var signal: Signal = try .init();
            errdefer signal.deinit();
            const n = s.endpoint.max_connections;
            var marks: Marks = try .init(gpa, n);
            errdefer marks.deinit(gpa);
            const entries = try gpa.alloc(?*Entry, n);
            errdefer gpa.free(entries);
            @memset(entries, null);
            const slots = try gpa.alloc(udpio.Datagram, s.receive_slots);
            errdefer gpa.free(slots);
            const controls = try gpa.alloc(udpio.Batch.Control, s.receive_slots);
            errdefer gpa.free(controls);
            const in = try gpa.alloc(u8, @as(usize, s.receive_slots) * batch_size);
            errdefer gpa.free(in);
            const out = try gpa.alloc(u8, batch_size);
            errdefer gpa.free(out);
            // A datagram a peer may send is as large as ours at least.
            var handover: ?Handover = if (s.handed == 0) null else try .init(gpa, s.handed, @max(2048, s.endpoint.connection.max_datagram));
            errdefer if (handover) |*h| h.deinit(gpa);
            w.* = .{
                .gpa = gpa,
                .shared = shared,
                .peers = peers,
                .app = app,
                .index = s.index,
                .socket = socket,
                .owned = s.adopted == null,
                .role = s.role,
                .spread_key = s.spread_key,
                .options = s.socket,
                .wildcard = isWildcard(&socket.address()),
                .reach = .of(&socket),
                .signal = signal,
                .marks = marks,
                .handover = handover,
                .cfg = s.endpoint,
                .e = undefined,
                .entries = entries,
                .slots = slots,
                .controls = controls,
                .in = in,
                .out = out,
            };
            var seed: [32]u8 = undefined;
            defer secureZero(u8, &seed);
            shared.io.randomSecure(&seed) catch return error.SystemResources;
            if (@hasDecl(App, "ceiling")) if (w.cfg.ceiling) |*x| {
                x.shared = app.ceiling();
            };
            w.remember();
            if (!w.owned) w.drops = droppedAt(&w.socket);
            errdefer secureZero(u8, &w.reset);
            if (s.apart) if (w.cfg.keys.reset) |key| {
                const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
                var prk = Hkdf.extract("zig-libs quicio worker", key);
                defer secureZero(u8, &prk);
                Hkdf.expand(&w.reset, &.{w.index}, prk);
                w.cfg.keys.reset = &w.reset;
            };
            try w.e.init(gpa, &w.cfg, &seed);
        }

        /// Its thread has ended, or there was none.
        pub fn deinit(w: *Self) void {
            w.end();
            const gpa = w.gpa;
            if (w.handover) |*h| h.deinit(gpa);
            gpa.free(w.out);
            gpa.free(w.in);
            gpa.free(w.controls);
            gpa.free(w.slots);
            gpa.free(w.entries);
            w.marks.deinit(gpa);
            w.signal.deinit();
            if (w.prior) |p| w.dispose(p);
            for (w.left) |slot| if (slot) |p| w.dispose(p);
            if (w.both != -1) _ = linux.close(w.both);
            if (w.owned) w.socket.close(w.shared.io);
            secureZero(u8, &w.reset);
            w.* = undefined;
        }

        /// For one that never ran, or that nobody drives any more: what is owed is done, at once. A group does it
        /// for all of them before the first is destroyed, for tasks may post to any.
        pub fn end(w: *Self) void {
            if (w.phase == .left) return;
            if (w.entered and w.phase != .leaving and w.phase != .emptying) w.farewell();
            w.leave();
        }

        /// The thread of this worker, until the group stops.
        pub fn run(w: *Self) RunError!void {
            while (true) switch (try w.advance()) {
                .again => {},
                .wait => |*x| w.block(x),
                .left => return,
            };
        }

        /// One turn. It never blocks. After `.left` and after an error the worker has left.
        pub fn advance(w: *Self) RunError!Next {
            if (w.phase != .left) {
                if (!w.entered) {
                    w.entered = true;
                    _ = w.shared.entered.fetchAdd(1, .acq_rel);
                }
                const next = w.round() catch |err| {
                    w.fail(err);
                    return .again;
                };
                w.publish();
                if (next != .left) return next;
                w.leave();
            }
            return w.failed orelse .left;
        }

        /// This worker cannot go on, and so the group ends.
        fn fail(w: *Self, err: RunError) void {
            w.failed = err;
            _ = w.shared.failure.cmpxchgStrong(0, @intFromError(err), .acq_rel, .monotonic);
            w.stop(0);
            w.farewell();
            // One that is leaving has said so before: twice, and the others would not wait for the last.
            if (w.phase != .leaving) w.arrive();
            w.clear();
        }

        /// For the whole group; any thread.
        pub fn stop(w: *Self, grace_ns: u64) void {
            const at = @min(w.shared.now() +| grace_ns, Shared.never - 1);
            _ = w.shared.stop_at.fetchMin(at, .acq_rel);
            w.ringAll();
        }

        fn ringAll(w: *Self) void {
            for (w.peers) |*p| p.signal.ring();
        }

        /// The App loses its connections. What it still waits for comes by tasks.
        fn clear(w: *Self) void {
            // From here on `connect` is refused, also when nobody has said `stop`.
            w.phase = .emptying;
            for (w.entries) |*slot| if (slot.*) |entry| {
                // What came in the last turn, and what was answered.
                if (w.e.get(entry.h)) |c| w.account(entry, c);
                if (!entry.done) w.app.gone(&entry.conn);
                w.gpa.destroy(entry);
                slot.* = null;
            };
        }

        /// What is left goes: tasks, connections, the endpoint, and what users sent.
        fn leave(w: *Self) void {
            runAll(w, w.todo);
            w.todo = null;
            runAll(w, w.tasks.close());
            w.clear();
            w.publish();
            w.final = w.e.stats();
            w.e.deinit();
            secureZero(u8, w.in);
            // `phase` is this thread's; that it is over, others may ask.
            @atomicStore(@TypeOf(w.phase), &w.phase, .left, .release);
        }

        fn arrive(w: *Self) void {
            _ = w.shared.arrived.fetchAdd(1, .acq_rel);
            w.ringAll();
        }

        /// This worker cannot go on: a CONNECTION_CLOSE to each peer, if the socket still takes it. An error
        /// may be about one of them only.
        fn farewell(w: *Self) void {
            w.e.writable();
            w.e.close(w.now, 0, w.shared.close_code, w.shared.close_reason);
            while (w.e.next(w.now)) |h| {
                const c = w.e.get(h) orelse continue;
                if (c.transmit(w.now, w.out, 1)) |t| _ = w.send(&t, w.out[0..t.len]) catch {};
                if (w.entries[h.index]) |entry| w.account(entry, c);
            }
        }

        // ── a turn, and what follows it ─────────────────────────────────────

        fn round(w: *Self) RunError!Next {
            w.signal.take();
            w.now = w.shared.now();
            w.count("turns", 1);
            if (w.phase == .emptying) {
                const more = w.runTasks();
                if (w.empty()) return .left;
                return if (more) .again else w.rest();
            }
            w.flush();
            var busy = try w.arrivals();
            var marked = w.marks.takeAll();
            while (marked.next()) |slot| if (w.entries[slot]) |entry| w.e.wake(entry.h);
            if (w.runTasks()) busy = true;
            if (w.phases()) {
                w.clear();
                return if (w.empty()) .left else .again;
            }
            if (w.turns()) busy = true;
            if (w.unsure) {
                w.unsure = false;
                if (w.prior != null and !w.needsPrior()) w.retire();
                if (w.left_n != 0) w.sweepLeft();
            }
            if (!busy) return w.rest();
            w.look = true;
            return .again;
        }

        /// Whether the App lets go of a worker without connections.
        fn empty(w: *Self) bool {
            return if (@hasDecl(App, "idle")) w.app.idle() else true;
        }

        /// True: all workers have come this far, and this one leaves.
        fn phases(w: *Self) bool {
            const s = w.shared;
            const stop_at = s.stop_at.load(.acquire);
            if (stop_at == Shared.never) return false;
            if (w.phase == .open) {
                w.phase = .draining;
                // Each has a turn to see it.
                for (w.entries) |slot| if (slot) |entry| w.e.wake(entry.h);
            }
            if (w.phase == .draining and (stop_at <= w.now or !w.served())) {
                w.phase = .closing;
                w.e.close(w.now, s.close_ns, s.close_code, s.close_reason);
            }
            if (w.phase == .closing and w.told(w.now)) {
                w.phase = .leaving;
                w.arrive();
            }
            // Until then what arrives here for the others goes on to them. This one has not arrived before
            // `.leaving`, but has entered.
            return s.arrived.load(.acquire) >= s.entered.load(.acquire);
        }

        /// Whether a connection is left that the grace of a stop is for: its handshake is done and it has not ended. The
        /// same kind the closing phase waits for (`told`). One in the middle of its handshake has nothing in flight, and
        /// a server under a flood of first packets has a hundred of them at any moment, each there until its handshake
        /// times out: counting them made every stop take the whole grace. One that the peer has closed has nothing in
        /// flight either, though its place is kept for three probe timeouts.
        /// Asked only while the worker drains, so the walk over the entries costs a running server nothing.
        fn served(w: *Self) bool {
            if (w.live == 0) return false;
            for (w.entries) |slot| if (slot) |entry| {
                const c = w.e.get(entry.h).?;
                if (c.state == .draining or c.finished()) continue;
                // These keys are the last a handshake brings.
                if (c.keys.has(.read, .application)) return true;
            };
            return false;
        }

        /// The closing phase is over: its time is, or waiting is of no use to anybody. The three probe timeouts of a
        /// connection that ends (RFC 9000 section 10.2) are there to keep late packets from being answered, and the
        /// socket is about to close. What is left of their use is that a CONNECTION_CLOSE that was lost is repeated when
        /// the peer sends again. That is nothing for a peer that has said itself that it is over. And nothing for one in the
        /// middle of its handshake: with no round trip measured it sends again after a second (RFC 9002 section 6.2.2),
        /// which is all the time there is, and anybody can leave such a connection behind.
        fn told(w: *Self, now: Instant) bool {
            if (w.e.closed(now)) return true;
            // First a turn for each: it sends its CONNECTION_CLOSE there, and its App sees the end.
            if ((w.e.nextTimeout() orelse 1) == 0) return false;
            for (w.entries) |slot| if (slot) |entry| {
                const c = w.e.get(entry.h).?;
                if (c.state == .draining or c.finished()) continue;
                // These keys are the last a handshake brings.
                if (w.e.blocked or c.keys.has(.read, .application)) return false;
            };
            return true;
        }

        /// Nothing is left to do: from here on whoever wants something writes to the eventfd. `.again` if somebody
        /// did since the turn began.
        fn rest(w: *Self) Next {
            var x: Wait = .{ .fds = .{
                .{ .fd = -1, .events = 0, .revents = 0 },
                .{ .fd = w.signal.fd, .events = linux.POLL.IN, .revents = 0 },
            }, .until = null };
            if (w.phase != .emptying) {
                const now = w.shared.now();
                x.until = w.e.nextTimeout();
                // The last connection went in this turn: nobody will wake it for the next phase.
                switch (w.phase) {
                    .draining => {
                        if (!w.served()) return .again;
                        x.until = @min(x.until orelse Shared.never, w.shared.stop_at.load(.acquire));
                    },
                    .closing => if (w.told(now)) return .again,
                    .open, .leaving, .emptying, .left => {},
                }
                const deaf = now < w.deaf_until;
                if (deaf) x.until = @min(x.until orelse Shared.never, w.deaf_until);
                const in: i16 = if (deaf or w.role == .mute) 0 else linux.POLL.IN;
                if (w.both == -1) {
                    const events = in | if (w.e.blocked) @as(i16, linux.POLL.OUT) else 0;
                    // An error is reported whether asked for or not: then there would be no sleep.
                    if (events != 0) x.fds[0] = .{ .fd = w.socket.net.handle, .events = events, .revents = 0 };
                } else {
                    // The full socket is the one the kept batch leaves by.
                    const full_prior = if (w.kept) |*k| w.byPrior(k.t.local) else false;
                    w.watch(w.socket.net.handle, in | if (w.e.blocked and !full_prior) @as(i16, linux.POLL.OUT) else 0);
                    if (w.prior) |*p| w.watch(p.socket.net.handle, in | if (w.e.blocked and full_prior) @as(i16, linux.POLL.OUT) else 0);
                    // Nothing waits for room there: what such a socket does not take is lost.
                    for (&w.left) |*slot| if (slot.*) |*p| w.watch(p.socket.net.handle, in);
                    x.fds[0] = .{ .fd = w.both, .events = linux.POLL.IN, .revents = 0 };
                }
            }
            // Also if somebody rings again and again: what arrives has its turn. And a loop of the caller's does
            // not say what woke it.
            w.look = true;
            if (!w.signal.fallAsleep()) return .again;
            w.count("sleeps", 1);
            return .{ .wait = x };
        }

        /// The wait of a thread that has nothing else to do.
        fn block(w: *Self, x: *const Wait) void {
            var fds = x.fds;
            var ts: linux.timespec = undefined;
            if (x.until) |t| {
                const left = t -| w.shared.now();
                ts = .{ .sec = @intCast(left / std.time.ns_per_s), .nsec = @intCast(left % std.time.ns_per_s) };
            }
            switch (linux.errno(linux.ppoll(&fds, fds.len, if (x.until != null) &ts else null, null))) {
                // Spares a look at a socket that has nothing.
                .SUCCESS => w.look = fds[0].events & linux.POLL.IN == 0 or fds[0].revents & ~@as(i16, linux.POLL.OUT) != 0,
                .INTR => {},
                // Not for want of anything the caller gives; the next turn tries again.
                .NOMEM => w.shared.io.sleep(.fromMilliseconds(1), .awake) catch {},
                else => {
                    if (w.phase != .emptying) return w.fail(error.WaitRefused);
                    w.shared.io.sleep(.fromMilliseconds(1), .awake) catch {};
                },
            }
        }

        /// A share of the tasks, in the order they came, and one at least. True: others wait.
        fn runTasks(w: *Self) bool {
            var began: Instant = 0;
            var n: usize = 0;
            while (true) : (n += 1) {
                // Also after the rest of an earlier turn: who posted since may have rung before this one.
                if (w.todo == null) w.todo = w.tasks.takeAll();
                const t = w.todo orelse return false;
                if (n == 0) began = w.shared.now() else if (n >= share or w.shared.now() -| began >= w.shared.share_ns) return true;
                w.todo = t.next;
                t.func(t, w);
            }
        }

        fn runAll(w: *Self, first: ?*Task) void {
            var next = first;
            while (next) |t| {
                next = t.next;
                t.func(t, w);
            }
        }

        // ── what arrives ────────────────────────────────────────────────────

        /// What others handed over. True: there is more.
        fn handed(w: *Self) bool {
            const h = if (w.handover) |*x| x else return false;
            for (0..share) |_| {
                var batch = h.front() orelse return false;
                w.count("handed_in", 1);
                w.take(&batch);
                h.done();
            }
            return true;
        }

        /// True: there is more.
        fn arrivals(w: *Self) RunError!bool {
            const more_handed = w.handed();
            var n: usize = 0;
            while (true) {
                if (w.got.len == 0) {
                    // The receiver reads for a worker that is mute.
                    if (!w.look or w.role == .mute or w.now < w.deaf_until) return more_handed;
                    try w.fetch();
                    if (w.got.len == 0) return more_handed;
                    w.count("receives", 1);
                    w.count("messages", w.got.len);
                }
                const d = &w.got[0];
                w.got = w.got[1..];
                n += if (d.meta.segment_size == 0) 1 else std.math.divCeil(usize, @max(1, d.data.len), d.meta.segment_size) catch 1;
                w.message(d);
                if (n >= share or w.shared.now() -| w.now >= w.shared.share_ns) return more_handed or w.got.len != 0 or w.look;
            }
        }

        /// The next batch: from the socket, from the two in turn, or from one that was kept for those that could not
        /// leave it, which are asked before the two every other time. After a failure `got` stays empty.
        fn fetch(w: *Self) RunError!void {
            if (w.left_n == 0) return w.fetchTwo();
            w.got_left = null;
            w.left_first = !w.left_first;
            if (w.left_first and w.fetchLeft()) return;
            try w.fetchTwo();
            if (w.got.len != 0) {
                // There may be more, there or at one that was kept.
                w.look = true;
                return;
            }
            if (!w.left_first) _ = w.fetchLeft();
        }

        /// From the sockets that were kept, one after the other from where the last look ended. False: none has
        /// anything.
        fn fetchLeft(w: *Self) bool {
            const batch: udpio.Batch = .init(w.slots, w.controls, w.in);
            for (0..max_left) |_| {
                w.read_left = (w.read_left + 1) % max_left;
                const p = if (w.left[w.read_left]) |*x| x else continue;
                w.got = p.socket.tryReceive(batch) catch |err| {
                    w.reportsAt(&p.socket, p.wildcard, true);
                    w.count("receive_errors", 1);
                    switch (err) {
                        // It may be beyond repair, and is not worth the worker: who is there goes on elsewhere, or ends.
                        error.Unexpected, error.OptionUnsupported => w.abandonLeft(w.read_left),
                        // What it has stays in it, and it would wake the worker again at once: nothing is read for
                        // a while, as when the current socket says so (`receiveFailed`).
                        error.SystemResources, error.NetworkDown => w.deaf_until = w.now + 10 * std.time.ns_per_ms,
                        // An ICMP message about something sent; the socket is well.
                        error.ConnectionRefused, error.AccessDenied, error.HostUnreachable, error.NetworkUnreachable, error.MessageOversize, error.ProtocolError => {},
                    }
                    w.got = &.{};
                    continue;
                };
                w.reportsAt(&p.socket, p.wildcard, w.got.len == 0);
                if (w.got.len == 0) continue;
                w.got_left = w.read_left;
                w.got_prior = false;
                w.look = true;
                return true;
            }
            return false;
        }

        fn fetchTwo(w: *Self) RunError!void {
            const batch: udpio.Batch = .init(w.slots, w.controls, w.in);
            if (w.prior == null) {
                w.got_prior = false;
                w.got = w.socket.tryReceive(batch) catch |err| {
                    w.reports(false, true);
                    return w.receiveFailed(err);
                };
                w.reports(false, w.got.len == 0);
                w.strange = 0;
                // The rest of the slots is empty: for more there is `sleep`.
                w.look = w.got.len == w.slots.len;
                return;
            }
            for (0..2) |_| {
                if (w.prior == null) break;
                w.read_prior = !w.read_prior;
                const socket = if (w.read_prior) &w.prior.?.socket else &w.socket;
                w.got = socket.tryReceive(batch) catch |err| {
                    w.reports(w.read_prior, true);
                    switch (err) {
                        // The socket before a move may be beyond repair: it is not worth the worker.
                        // And at a worker that takes clients the one of a move is not: its clients are at the listener.
                        error.Unexpected, error.OptionUnsupported => if (w.read_prior != w.cfg.server) {
                            w.count("receive_errors", 1);
                            if (w.cfg.server) w.abandonCurrent() else w.retire();
                            continue;
                        },
                        else => {},
                    }
                    return w.receiveFailed(err);
                };
                // Of the one the worker cannot do without: it is well.
                if (w.read_prior == w.cfg.server) w.strange = 0;
                w.reports(w.read_prior, w.got.len == 0);
                if (w.got.len == 0) continue;
                w.got_prior = w.read_prior;
                // There may be more, here or there.
                w.look = true;
                return;
            }
            w.look = false;
        }

        /// What the network said about datagrams that left the socket, or the one before a move (`Options.icmp`).
        /// `idle`: the receive brought nothing or failed, which is when the kernel has woken the worker for a report:
        /// while the queue holds one the socket counts as readable, so it is emptied then, or the worker would never
        /// sleep. A worker that always finds datagrams looks now and then, so that a report does not wait for the
        /// end of a download.
        fn reports(w: *Self, of_prior: bool, idle: bool) void {
            const socket = if (of_prior) &w.prior.?.socket else &w.socket;
            w.reportsAt(socket, if (of_prior) w.prior.?.wildcard else w.wildcard, idle);
        }

        fn reportsAt(w: *Self, socket: *udpio.Socket, wildcard: bool, idle: bool) void {
            if (!w.options.recv_errors) return;
            if (!idle and w.now -| w.reported < reports_every) return;
            w.reported = w.now;
            var room: [8]udpio.QueuedError = undefined;
            // Each look goes over every place for a connection: so many a call, the rest is only counted.
            var looks: u32 = 8;
            for (0..8) |_| {
                const got = socket.takeErrors(&room) catch return;
                takeReports(w, socket, wildcard, got, &looks);
                // More than that at once: the socket stays readable, and the next look goes on.
                if (got.len < room.len) return;
            }
        }

        /// Every connection this worker began from `socket` to `to` that has heard nothing yet is over.
        fn unreachableAt(w: *Self, socket: *const udpio.Socket, wildcard: bool, to: Address) void {
            const there: Io.net.Ip6Address = .fromAny(to);
            for (w.entries) |slot| {
                const entry = slot orelse continue;
                if (!entry.client) continue;
                const c = w.e.get(entry.h) orelse continue;
                const remote: Io.net.Ip6Address = .fromAny(c.path.remote);
                // The interface too: a link-local address is another host on each of them.
                if (!there.eql(remote) or !std.meta.eql(there.interface, remote.interface)) continue;
                // A report about the way that was left says nothing about the one in use.
                if (!isAt(socket, wildcard, &c.path.local)) continue;
                if (!c.peerUnreachable()) continue;
                w.count("icmp_ended", 1);
                // Its App hears of it in its turn.
                w.e.wake(entry.h);
            }
        }

        fn receiveFailed(w: *Self, err: udpio.TryReceiveError) RunError!void {
            w.count("receive_errors", 1);
            switch (err) {
                // An ICMP message about something sent; the socket is well.
                error.ConnectionRefused,
                error.AccessDenied,
                error.HostUnreachable,
                error.NetworkUnreachable,
                error.MessageOversize,
                error.ProtocolError,
                => return,
                error.OptionUnsupported => return error.SocketFailed,
                error.SystemResources, error.NetworkDown => w.strange = 0,
                error.Unexpected => {
                    w.strange += 1;
                    if (w.strange >= max_strange) return error.SocketFailed;
                },
            }
            w.deaf_until = w.now + 10 * std.time.ns_per_ms;
        }

        fn message(w: *Self, d: *const udpio.Datagram) void {
            if (d.meta.drops) |x| {
                // Each socket has its own count.
                const seen = if (w.got_left) |i| &w.left[i].?.drops else if (w.got_prior) &w.prior.?.drops else &w.drops;
                // Less: it was in the queue of a socket of the caller's before that was given here.
                const more: i32 = @bitCast(x -% seen.*);
                if (more > 0) {
                    w.count("kernel_drops", @intCast(more));
                    seen.* = x;
                }
            }
            const socket = if (w.got_left) |i| &w.left[i].?.socket else if (w.got_prior) &w.prior.?.socket else &w.socket;
            var local = d.meta.local orelse socket.address();
            local.setPort(socket.address().getPort());
            var batch: Batch = .{
                .local = local,
                .remote = d.from,
                .ecn = @fromBackingInt(@backingInt(d.meta.ecn orelse .not_ect)),
                .bytes = d.data,
                .segment_size = d.meta.segment_size,
            };
            w.take(&batch);
        }

        fn take(w: *Self, batch: *Batch) void {
            // What another worker handed over is QUIC: it was looked at there.
            if (takes_others and !batch.handed and w.sift(batch)) return;
            w.place(batch);
        }

        /// What is QUIC, as far as anybody looked: to the endpoint here, unless this worker reads the socket for
        /// all and it is another worker's to begin with.
        fn place(w: *Self, batch: *Batch) void {
            if (w.role == .receiver and !batch.handed and w.spread(batch)) return;
            w.feed(batch);
        }

        /// Where a datagram of the socket goes that another worker is to have before any endpoint sees it; null:
        /// to the endpoint here.
        fn elsewhere(w: *const Self, datagram: []const u8) ?u8 {
            const dcid = longHeaderDcid(datagram) orelse return null;
            const to = w.e.workerOf(dcid) orelse spreadWorker(dcid, w.cfg.workers, &w.spread_key);
            return if (to == w.index) null else to;
        }

        /// The receiver's look at what the socket gave: a packet with a long header goes to the worker its
        /// connection ID gives, so that new clients are spread over all workers and each handshake stays at one.
        /// An endpoint that is given a new client's first packet begins the connection where it is, and takes
        /// nothing new from what another endpoint handed over, so this is asked before the endpoint, and such a
        /// datagram goes over as the socket's (`Handover.pushPlaced`). A run with such a datagram is split, and
        /// the others go to the endpoint here one by one, which places what has a short header as ever. False:
        /// it has none, and `batch` was not touched.
        fn spread(w: *Self, batch: *const Batch) bool {
            const step_ = if (batch.segment_size == 0) batch.bytes.len else batch.segment_size;
            var at: usize = 0;
            while (at < batch.bytes.len) : (at += step_) {
                if (w.elsewhere(batch.bytes[at..@min(at + step_, batch.bytes.len)]) != null) break;
            } else return false;
            at = 0;
            while (at < batch.bytes.len) : (at += step_) {
                var one: Batch = batch.*;
                one.bytes = batch.bytes[at..@min(at + step_, batch.bytes.len)];
                one.segment_size = 0;
                if (w.elsewhere(one.bytes)) |to| {
                    w.count("handed_out", 1);
                    const p = &w.peers[to];
                    if (p.handover.?.pushPlaced(&one)) p.signal.ring() else w.count("handed_lost", 1);
                } else w.feed(&one);
            }
            return true;
        }

        /// If some of the datagrams of `batch` are not QUIC, a GRO run is split: those go to the App, the
        /// others to the endpoint one by one. False: none is, and `batch` was not touched.
        fn sift(w: *Self, batch: *const Batch) bool {
            const step_ = if (batch.segment_size == 0) batch.bytes.len else batch.segment_size;
            var at: usize = 0;
            while (at < batch.bytes.len) : (at += step_) {
                if (isNonQuic(batch.bytes[at..@min(at + step_, batch.bytes.len)])) break;
            } else return false;
            at = 0;
            while (at < batch.bytes.len) : (at += step_) {
                const d = batch.bytes[at..@min(at + step_, batch.bytes.len)];
                if (!isNonQuic(d)) {
                    var one: Batch = batch.*;
                    one.bytes = d;
                    one.segment_size = 0;
                    w.place(&one);
                } else if (batch.remote.getPort() != 0) {
                    w.count("non_quic", 1);
                    w.app.nonQuic(w, &.{ .local = batch.local, .remote = batch.remote, .ecn = batch.ecn, .data = d });
                }
            }
            return true;
        }

        fn feed(w: *Self, batch: *Batch) void {
            // While there are two, a client connection knows a path by the address of its socket.
            if ((w.prior != null or w.left_n != 0) and w.ofClient(batch.bytes)) {
                if (w.leftAt(&batch.local)) |i| {
                    batch.local = w.left[i].?.socket.address();
                } else if (w.prior != null) batch.local = (if (w.byPrior(batch.local)) &w.prior.?.socket else &w.socket).address();
            }
            // A socket that was kept is there for who could not leave it: nothing begins there.
            const kept = w.left_n != 0 and w.leftAt(&batch.local) != null;
            var reply: [quic.endpoint.max_reply]u8 = undefined;
            while (w.e.receive(w.now, batch, &reply)) |outcome| switch (outcome) {
                .reply => |t| w.answer(&t, &reply),
                .incoming => |id| w.decide(id, &reply, !kept),
                .other_worker => |x| w.handTo(x.worker, &x.batch),
            };
        }

        fn handTo(w: *Self, worker: u8, batch: *const Batch) void {
            w.count("handed_out", 1);
            const p = &w.peers[worker];
            if (p.handover) |*h| if (h.push(batch)) return p.signal.ring();
            w.count("handed_lost", 1);
        }

        fn decide(w: *Self, id: quic.endpoint.WaitingId, reply: *[quic.endpoint.max_reply]u8, here: bool) void {
            const in = w.e.incoming(id) orelse return;
            const decision: Decision = if (here and w.takesNew()) w.app.incoming(in) else .refuse;
            switch (decision) {
                .accept => |how| return w.accept(id, how),
                .refuse => if (w.e.refuse(w.now, id, reply)) |t| w.answer(&t, reply),
                .retry => if (w.e.retry(w.now, id, reply)) |t| w.answer(&t, reply),
                .ignore => {},
            }
            // If it is still there.
            w.e.ignore(id);
        }

        fn accept(w: *Self, id: quic.endpoint.WaitingId, how: Accept) void {
            defer w.e.ignore(id);
            if (w.greases(how.config)) {
                w.neverOpened(how.arg);
                return w.count("invalid_config", 1);
            }
            // First: once the client has a connection, there must be a place for it here.
            const entry = w.gpa.create(Entry) catch {
                w.neverOpened(how.arg);
                return w.count("no_memory", 1);
            };
            const h = w.e.accept(w.now, id, .{ .tls = how.tls, .config = how.config }) catch |err| {
                w.gpa.destroy(entry);
                w.neverOpened(how.arg);
                return switch (err) {
                    error.OutOfMemory => w.count("no_memory", 1),
                    error.TooMany => w.count("too_many", 1),
                    error.InvalidConfig => w.count("invalid_config", 1),
                    error.Junk, error.Gone => w.count("junk", 1),
                };
            };
            w.admit(entry, h, how.arg);
        }

        /// A peer may then clear the fixed bit, by which `App.nonQuic` is told from QUIC (RFC 9443 section 2).
        fn greases(w: *const Self, config: ?*const quic.connection.Config) bool {
            return takes_others and (config orelse w.cfg.connection).grease;
        }

        fn neverOpened(w: *Self, arg: ?*anyopaque) void {
            if (@hasDecl(App, "unopened")) w.app.unopened(arg);
        }

        /// From the return of `stop` on it is no, though `phases` has not seen it yet.
        fn takesNew(w: *const Self) bool {
            return w.shared.stop_at.load(.acquire) == Shared.never;
        }

        // ── connections ─────────────────────────────────────────────────────

        pub const Connect = struct {
            /// An IPv4 address is reached through a dual-stack socket too. There the connection, and so the
            /// App, sees it as the IPv6 address ::ffff:a.b.c.d, as those of IPv4 clients that come.
            remote: Address,
            /// `entropy` and `realtime_now` are filled in here, afresh for each connection. The struct
            /// is copied, what it points to is not: host, ALPN names, certificates and `connection_info`
            /// are needed until the handshake is done, `session_cache` until the connection is gone. A
            /// cache that several workers use needs its `lock`.
            tls: *const tlsclient.quic.Options,
            /// Borrowed until the connection is gone.
            config: ?*const quic.connection.Config = null,
            version: quic.Version = .v1,
            given_up: ?quic.Version = null,
            /// Copied.
            token: []const u8 = "",
        };

        pub const ConnectError = quic.endpoint.ConnectError || error{
            EntropyUnavailable,
            /// This socket never reaches `remote`: IPv6 from an IPv4 address, or the other way round.
            AddressFamilyUnsupported,
        };

        /// On this worker's thread: from a `Task` or a call of the App. `App.open` gets `arg`, inside
        /// this call.
        pub fn connect(w: *Self, o: Connect, arg: ?*anyopaque) ConnectError!void {
            if (!w.takesNew() or w.phase == .emptying or w.phase == .left) return error.Closing;
            if (w.greases(o.config)) return error.InvalidConfig;
            const remote = w.reach.to(o.remote) orelse return error.AddressFamilyUnsupported;
            const entry = try w.gpa.create(Entry);
            errdefer w.gpa.destroy(entry);
            var tls = o.tls.*;
            var entropy: [tlsclient.Client.Options.entropy_len]u8 = undefined;
            defer secureZero(u8, &entropy);
            w.shared.io.randomSecure(&entropy) catch return error.EntropyUnavailable;
            tls.entropy = &entropy;
            // Both now, and in this order: `quic` dates tickets by the first and what has passed since the
            // second. The start of this turn would put a ticket into the future, and a client that comes back
            // at once could not offer it.
            tls.realtime_now = Io.Clock.real.now(w.shared.io);
            w.now = w.shared.now();
            const h = try w.e.connect(w.now, .{
                .local = w.socket.address(),
                .remote = remote,
                .tls = &tls,
                .config = o.config,
                .version = o.version,
                .given_up = o.given_up,
                .token = o.token,
            });
            w.admit(entry, h, arg);
        }

        fn admit(w: *Self, entry: *Entry, h: quic.endpoint.Handle, arg: ?*anyopaque) void {
            const c = w.e.get(h).?;
            entry.* = .{ .h = h, .client = c.side == .client, .home = w.socket.address(), .link = .{ .signal = &w.signal, .marks = &w.marks, .slot = h.index }, .conn = undefined };
            std.debug.assert(w.entries[h.index] == null);
            w.entries[h.index] = entry;
            w.live += 1;
            entry.opening = true;
            defer entry.opening = false;
            const opened = w.app.open(&entry.conn, c, &entry.link, arg);
            if (@typeInfo(@TypeOf(opened)) == .error_union) opened catch {
                w.count("open_failed", 1);
                entry.done = true;
                c.fail(.internal_error, null);
            };
        }

        /// Those whose turn it is, a share of them. True: others wait.
        fn turns(w: *Self) bool {
            // Not since the turn of the worker began: what arrives may have taken all of that, and while it goes on each
            // round would let one connection answer and take in one more.
            const began = w.shared.now();
            var n: usize = 0;
            while (n < share) : (n += 1) {
                w.turn(w.e.next(w.now) orelse return false);
                if (w.shared.now() -| began >= w.shared.share_ns) break;
            }
            return true;
        }

        fn turn(w: *Self, h: quic.endpoint.Handle) void {
            const c = w.e.get(h) orelse return;
            const entry = w.entries[h.index].?;
            w.proved(entry, c);
            var again = false;
            var also: ?Instant = null;
            if (!entry.done) {
                while (c.notice()) |x| {
                    var n = x;
                    // Back on a socket that has gone meanwhile: it goes on to an open one, and is told so.
                    if (n == .migrated and !n.migrated.proved and !w.has(&c.path.local)) n.migrated.local = w.refuge().address();
                    if (n == .signature_needed and w.sign(h, c)) continue;
                    // Never the App's matter: what it would do with it is done here, or by the signers.
                    if (n == .chain_needed) {
                        w.judge(h, c);
                        continue;
                    }
                    if (@hasDecl(App, "notice")) w.app.notice(&entry.conn, c, n);
                }
                w.rescue(c);
                var said = @as(Turn, w.app.drive(&entry.conn, c, w.now));
                // Nothing will happen here any more. The App has one more turn, then the place is free.
                if (said == .wait and c.finished()) {
                    said = if (entry.last) .done else .again;
                    entry.last = true;
                }
                switch (said) {
                    .again => again = true,
                    .wait => |t| also = t,
                    .done => {
                        entry.done = true;
                        w.app.gone(&entry.conn);
                    },
                }
            }
            if (entry.done) {
                c.close(0, "");
                while (c.event()) |_| {}
                if (c.finished()) return w.release(entry, c);
            }
            if (w.e.blocked) {
                w.e.hold(h);
            } else if (c.transmit(w.now, w.out, udpio.segments_max)) |t| {
                if (w.sendBatch(&t)) w.e.wake(h) else w.e.hold(h);
            } else if (again) w.e.wake(h);
            w.account(entry, c);
            w.e.rearm(h, also);
        }

        // ── a signature on another thread ───────────────────────────────────

        /// The handshake of `h` waits for a signature. True: with a key that its configuration holds
        /// (`tlsserver.Config.sign_elsewhere`) and signers in the group it is this worker's matter, and the App
        /// is not told. False: the key is with somebody else, or there are no signers, and the App answers.
        fn sign(w: *Self, h: quic.endpoint.Handle, c: *quic.Connection) bool {
            const pool = w.shared.signers orelse return false;
            const req = c.signatureRequest() orelse return false;
            const key = req.key orelse return false;
            // Before anything is allocated: whoever makes handshakes has not proved who he is.
            if (w.signing >= w.shared.signing_most) {
                w.count("signatures_refused", 1);
                c.fail(.connection_refused, null);
                return true;
            }
            const room = tlsserver.certverify.maxSignatureLen(@fromBackingInt(req.scheme));
            const size = @sizeOf(Signing) + req.message.len + room;
            const none = builtin.is_test and w.shared.signing_fails.load(.acquire);
            const got: Allocator.Error![]align(@alignOf(Signing)) u8 = if (none) error.OutOfMemory else w.gpa.alignedAlloc(u8, .of(Signing), size);
            const mem = got catch {
                w.count("signatures_failed", 1);
                c.signatureFailed();
                return true;
            };
            const s: *Signing = @ptrCast(mem.ptr);
            const behind = mem[@sizeOf(Signing)..];
            // A copy: the connection may be gone before a signer reads it.
            @memcpy(behind[0..req.message.len], req.message);
            s.* = .{ .w = w, .h = h, .size = size, .job = .{ .done = handBack, .what = .{ .signature = .{
                .scheme = req.scheme,
                .key = key,
                .message = behind[0..req.message.len],
                .out = behind[req.message.len..],
            } } } };
            w.weigh(size);
            w.away(1);
            if (pool.submit(&s.job)) return true;
            // The signers have stopped, which they do after the workers.
            w.away(-1);
            w.discard(s);
            w.count("signatures_failed", 1);
            c.signatureFailed();
            return true;
        }

        // ── a chain judged on another thread ────────────────────────────────

        /// The handshake of `h`, a client's, has the server's whole flight and waits for a verdict on the path of
        /// its chain (`tlsclient.quic.Options.chain_elsewhere`). With signers in the group and a place among this
        /// worker's jobs that are out, the chain goes to them, and the worker to its other connections. Else it
        /// is judged here, which is what happens without the option: a client's own handshake is not refused for
        /// want of a thread.
        fn judge(w: *Self, h: quic.endpoint.Handle, c: *quic.Connection) void {
            const req = c.chainRequest() orelse return;
            if (w.toSigners(h, &req)) return;
            w.count("chains_here", 1);
            c.provideChain(&tlsclient.quic.checkChain(&req));
        }

        fn toSigners(w: *Self, h: quic.endpoint.Handle, req: *const tlsclient.quic.ChainRequest) bool {
            const pool = w.shared.signers orelse return false;
            if (w.signing >= w.shared.signing_most) return false;
            // At most what the handshake may hold of a server's messages (`quic.handshake.Limits.server_message`).
            const size = @sizeOf(Signing) + req.octets();
            const none = builtin.is_test and w.shared.signing_fails.load(.acquire);
            const got: Allocator.Error![]align(@alignOf(Signing)) u8 = if (none) error.OutOfMemory else w.gpa.alignedAlloc(u8, .of(Signing), size);
            const mem = got catch return false;
            const s: *Signing = @ptrCast(mem.ptr);
            // A copy: the connection may be gone before a signer reads it.
            s.* = .{ .w = w, .h = h, .size = size, .job = .{ .done = handBack, .what = .{ .chain = .{ .request = req.copyInto(mem[@sizeOf(Signing)..]) } } } };
            w.weigh(size);
            w.away(1);
            if (pool.submit(&s.job)) return true;
            // The signers have stopped, which they do after the workers.
            w.away(-1);
            w.discard(s);
            return false;
        }

        /// A signer's thread, or that of the signers' stop: the job goes back to its worker as a task. A worker
        /// that has left takes none: then it is freed here.
        fn handBack(job: *signers_mod.Job) void {
            const s: *Signing = @alignCast(@fieldParentPtr("job", job));
            // Not through `s` after the push: the task may have run by then.
            const w = s.w;
            if (w.tasks.push(&s.task)) w.signal.ring() else w.discard(s);
        }

        /// The task: the signature, or the verdict, goes to its handshake, if that still waits for it.
        fn signed(task: *Task, w: *Self) void {
            const s: *Signing = @alignCast(@fieldParentPtr("task", task));
            defer w.discard(s);
            w.away(-1);
            // The signers stopped before one took it: the group ends.
            if (s.job.result == .untaken) return;
            switch (s.job.what) {
                .signature => |*x| {
                    const c = w.awaits(s.h, .signature) orelse return w.count("signatures_late", 1);
                    switch (s.job.result) {
                        .done => {
                            c.provideSignature(x.made);
                            w.count("signatures", 1);
                        },
                        .refused, .untaken => {
                            c.signatureFailed();
                            w.count("signatures_failed", 1);
                        },
                    }
                },
                .chain => |*x| {
                    const c = w.awaits(s.h, .chain) orelse return w.count("chains_late", 1);
                    // It says for which chain it is: one that is not this connection's ends it and opens nothing.
                    c.provideChain(&x.verdict);
                    w.count("chains", 1);
                },
            }
            // Its flight goes out in its turn.
            w.e.wake(s.h);
        }

        /// The connection of `h` if it is the one that asked and still waits for the answer. Null: it has
        /// ended, the App has finished with it, or it is gone and its place is free or another one's.
        fn awaits(w: *Self, h: quic.endpoint.Handle, what: std.meta.Tag(signers_mod.Job.What)) ?*quic.Connection {
            const entry = w.entries[h.index] orelse return null;
            if (entry.h.generation != h.generation or entry.done) return null;
            const c = w.e.get(h) orelse return null;
            if (c.isOver()) return null;
            const waits = switch (what) {
                .signature => c.signatureRequest() != null,
                .chain => c.chainRequest() != null,
            };
            return if (waits) c else null;
        }

        /// One more signature or chain of this worker is out, or one fewer.
        fn away(w: *Self, by: i2) void {
            if (by > 0) w.signing += 1 else w.signing -= 1;
            store(&w.counts.signatures_out, w.signing);
        }

        /// Any thread.
        fn discard(w: *Self, s: *Signing) void {
            const size = s.size;
            const mem: []align(@alignOf(Signing)) u8 = @as([*]align(@alignOf(Signing)) u8, @ptrCast(s))[0..size];
            w.gpa.free(mem);
            w.weigh(0 -% size);
        }

        /// Octets held for signatures, or `-% n` given back: where the App counts what it holds beside the
        /// endpoint (`App.ceiling`), so that the endpoint's ceiling bounds them with the rest. Any thread.
        fn weigh(w: *Self, n: usize) void {
            const ceiling = w.cfg.ceiling orelse return;
            const held = ceiling.shared orelse return;
            _ = held.octets.fetchAdd(n, .monotonic);
        }

        fn release(w: *Self, entry: *Entry, c: *const quic.Connection) void {
            w.account(entry, c);
            w.entries[entry.h.index] = null;
            w.live -= 1;
            w.unsure = true;
            w.e.release(entry.h);
            w.gpa.destroy(entry);
        }

        // ── another address ─────────────────────────────────────────────────

        /// The network has changed, or the program wants to send from elsewhere: a new socket, and every client
        /// connection of this worker that may move does (RFC 9000 section 9). On the worker's thread, from a `Task` or
        /// a call of the App. New connections begin on the new socket. A connection that cannot move stays, and
        /// `App.stayed` hears why; how a move ends, `Notice.migrated` says. Out of `stayed` it may be called again: who
        /// has not been told by then hears of the last move only. The socket before is kept until no connection is
        /// proved only there; at a worker that takes clients it is never closed.
        ///
        /// Only two at a time. A move while two are open replaces the newest if nothing is proved on it (or the worker
        /// takes clients), else the oldest. A connection with an unproved attempt on a newest that is replaced gives
        /// it up and moves again from its proved path; if it cannot, it goes back there. Closed are those that are at
        /// the socket given up and can neither move nor go back: also what a client opened there. One that falls back to
        /// a socket given up since moves on to an open one (and `Notice.migrated` names that one), or is closed.
        /// A socket on every address and another one may not share a port: `error.InvalidSocket`.
        ///
        /// With `Options.kept_sockets` those are not closed: the socket given up is kept beside the two, for them
        /// alone, until the last of them has gone or is proved elsewhere, and they hear `App.stayed` at each later
        /// move as at this one. So many sockets at a time; when all are in use, the next one given up closes who
        /// is there, as above. What such a socket does not take at once is lost and sent again by recovery; what is
        /// not QUIC and arrives there goes to the App, whose answer leaves by one of the two.
        ///
        /// A socket of the caller's is let go at a later move or when its connections have left it, without a word:
        /// keep it open until `deinit`. What was received and not yet looked at is lost. After an error nothing
        /// has changed.
        pub fn move(w: *Self, to: Move) MoveError!Moved {
            if (!w.takesNew() or w.phase == .emptying or w.phase == .left) return error.Closing;
            if (w.cfg.workers != 1) return error.SharedPort;
            const owned = to == .address;
            var socket = switch (to) {
                .socket => |fd| try udpio.Socket.adopt(fd, w.options),
                .address => |a| try w.bindAt(a),
            };
            errdefer if (owned) socket.close(w.shared.io);
            const label = socket.address();
            const wildcard = isWildcard(&label);
            if (alike(&socket, wildcard, &w.socket, w.wildcard)) return error.InvalidSocket;
            if (w.prior) |*p| if (alike(&socket, wildcard, &p.socket, p.wildcard)) return error.InvalidSocket;
            for (&w.left) |*slot| if (slot.*) |*p| if (alike(&socket, wildcard, &p.socket, p.wildcard)) return error.InvalidSocket;
            if (w.both == -1) {
                const rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
                w.both = switch (linux.errno(rc)) {
                    .SUCCESS => @intCast(rc),
                    .MFILE => return error.ProcessFdQuotaExceeded,
                    .NFILE => return error.SystemFdQuotaExceeded,
                    .NOMEM => return error.SystemResources,
                    else => return error.Unexpected,
                };
            }
            // From here on nothing fails. First what has been proved since a connection's last turn.
            for (w.entries) |slot| if (slot) |entry| w.proved(entry, w.e.get(entry.h).?);
            const current = w.asPrior();
            const new_current = w.prior != null and (w.cfg.server or !w.anyProved());
            const gone: ?Prior = if (w.prior) |old| (if (new_current) current else old) else null;
            const reach: Reach = .of(&socket);
            w.now = w.shared.now();
            if (gone != null) w.dropKept(!new_current);
            // Where the socket given up is kept if somebody cannot leave it; none: such a one is closed.
            const room: ?usize = if (gone != null) w.roomLeft() else null;
            var kept = false;

            // While both of the old sockets are there: what has to be said on the one given up still can be.
            var out: Moved = .{};
            for (w.entries) |slot| if (slot) |entry| {
                const c = w.e.get(entry.h).?;
                if (entry.done) {
                    // Its close may not have left yet: the socket was full, or this is a call of `App.gone`.
                    if (gone) |*g| if (isAt(&g.socket, g.wildcard, &c.path.local)) w.sayClosed(c);
                    continue;
                }
                const why: ?StayError = blk: {
                    if (!entry.client) break :blk error.NotClient;
                    const remote = c.path.remote;
                    if (!(reach.to(remote) orelse break :blk error.AddressFamilyUnsupported).eql(&remote)) break :blk error.AddressFamilyUnsupported;
                    c.migrate(w.now, label) catch |err| break :blk err;
                    break :blk null;
                };
                // Also if there is none: this may be a call of `App.stayed`, by a move that has not told this one yet.
                entry.why = why;
                if (why != null) {
                    out.stayed += 1;
                    // It may not be sent from another address without moving.
                    if (gone) |*g| if (isAt(&g.socket, g.wildcard, &c.path.local) and !w.returns(c, g)) {
                        // One that is over already has only its close to say, and no socket is kept for that.
                        if (room != null and !c.isOver()) kept = true else w.sayClosed(c);
                    };
                } else out.moved += 1;
                w.e.wake(entry.h);
            };

            if (gone) |g| {
                if (!new_current) w.prior = current;
                if (kept) {
                    w.left[room.?] = g;
                    w.left_n += 1;
                } else w.dispose(g);
            } else w.prior = current;
            w.socket = socket;
            w.owned = owned;
            w.wildcard = wildcard;
            w.reach = reach;
            w.drops = droppedAt(&socket);
            // What was received and not looked at is lost, as on a network.
            w.got = &.{};
            w.got_prior = false;
            w.got_left = null;
            w.look = true;

            w.remember();
            if (!w.needsPrior()) w.retire();
            // Last: a call of the App may do anything a call of the App does.
            for (w.entries) |slot| if (slot) |entry| if (entry.why) |y| {
                entry.why = null;
                if (!entry.opening and @hasDecl(App, "stayed")) w.app.stayed(&entry.conn, w.e.get(entry.h).?, y);
            };
            return out;
        }

        fn asPrior(w: *const Self) Prior {
            return .{ .socket = w.socket, .owned = w.owned, .wildcard = w.wildcard, .reach = w.reach, .drops = w.drops };
        }

        /// Closes a connection whose socket is about to go, and says so from that socket, once.
        fn sayClosed(w: *Self, c: *quic.Connection) void {
            // What came with the peer's close is still to be read: ours would drop it.
            if (!c.isOver()) c.close(0, "");
            var buffer: [1500]u8 = undefined;
            if (c.transmit(w.now, &buffer, 1)) |t| _ = w.send(&t, buffer[0..t.len]) catch w.count("lost", 1);
        }

        /// The kept batch of a socket that is about to go gets one more try there, and no other socket.
        fn dropKept(w: *Self, of_prior: bool) void {
            const k = if (w.kept) |*x| x else return;
            if (w.byPrior(k.t.local) != of_prior) return;
            w.flush();
            if (w.kept == null) return;
            w.kept = null;
            w.count("lost", 1);
            w.e.writable();
        }

        /// Where a connection goes whose socket has gone: the one before is proved at a client that has one, and is
        /// the listener at a worker that takes clients.
        fn refuge(w: *Self) *udpio.Socket {
            return if (w.prior) |*p| &p.socket else &w.socket;
        }

        /// Whether `a`, the label of a path, names a socket of ours. A socket that has gone is in labels yet.
        fn has(w: *const Self, a: *const Address) bool {
            if (w.both == -1) return true;
            if (w.prior) |*p| if (isAt(&p.socket, p.wildcard, a)) return true;
            return isAt(&w.socket, w.wildcard, a) or w.leftAt(a) != null;
        }

        /// Which of the sockets kept for those that could not leave them `a`, the label of a path, names.
        fn leftAt(w: *const Self, a: *const Address) ?u8 {
            if (w.left_n == 0) return null;
            for (&w.left, 0..) |*slot, i| if (slot.*) |*p| if (isAt(&p.socket, p.wildcard, a)) return @intCast(i);
            return null;
        }

        /// A place for one more socket that is kept, if `Options.kept_sockets` has one.
        fn roomLeft(w: *const Self) ?usize {
            if (w.left_n >= w.shared.kept_sockets) return null;
            for (&w.left, 0..) |*slot, i| if (slot.* == null) return i;
            return null;
        }

        /// A socket that was kept and where nobody is any more is closed. Asked when a connection has gone, or is
        /// proved elsewhere.
        fn sweepLeft(w: *Self) void {
            for (&w.left, 0..) |*slot, i| {
                const p = if (slot.*) |*x| x else continue;
                const label = p.socket.address();
                const used = for (w.entries) |s| {
                    const entry = s orelse continue;
                    // `home` is where a client was proved; of a server's connection it says nothing.
                    if ((entry.client and entry.home.eql(&label)) or isAt(&p.socket, p.wildcard, &w.e.get(entry.h).?.path.local)) break true;
                } else false;
                if (!used) w.dropLeft(@intCast(i));
            }
        }

        /// A socket that was kept is broken: who is there goes on from the current one, or returns to where it
        /// was proved, or is closed.
        fn abandonLeft(w: *Self, i: u8) void {
            const p = w.left[i].?;
            w.evacuate(&p, &w.socket);
            w.dropLeft(i);
        }

        fn dropLeft(w: *Self, i: u8) void {
            const p = w.left[i].?;
            w.left[i] = null;
            w.left_n -= 1;
            if (w.got_left == i) {
                w.got = &.{};
                w.got_left = null;
                w.look = true;
            }
            w.dispose(p);
        }

        /// Whether a connection that is asking at a socket that goes, or has gone, has a path at another one of ours to
        /// return to: a client's is on it again at once, a server's when `quic` hears no answer or the peer sends there.
        fn returns(w: *Self, c: *quic.Connection, gone: ?*const Prior) bool {
            // There is a path to fall back to for as long as the one in use is asked.
            const side = c.side_paths orelse return false;
            const a = side.slots[side.fallback orelse return false].?.local;
            if (gone) |g| if (isAt(&g.socket, g.wildcard, &a)) return false;
            return w.has(&a) and (c.side == .server or c.abandonMigration(w.now));
        }

        /// It fell back to a socket that is no more, or came to one: on to an open one, or the end.
        fn rescue(w: *Self, c: *quic.Connection) void {
            if (c.isOver() or w.has(&c.path.local) or w.returns(c, null)) return;
            const socket = w.refuge();
            const remote = c.path.remote;
            const to = Reach.of(socket).to(remote);
            if (to != null and to.?.eql(&remote)) {
                if (c.migrate(w.now, socket.address())) |_| return else |_| {}
            }
            c.close(0, "");
        }

        /// A socket is given up without a move: its connections go to `to` or return to where they were proved, or are
        /// closed. One of a client's cannot move: it knows no other address.
        fn evacuate(w: *Self, from: *const Prior, to: *const udpio.Socket) void {
            const label = to.address();
            const reach: Reach = .of(to);
            for (w.entries) |slot| if (slot) |entry| {
                const c = w.e.get(entry.h).?;
                if (!isAt(&from.socket, from.wildcard, &c.path.local)) continue;
                const remote = c.path.remote;
                const there = reach.to(remote);
                const moved = there != null and there.?.eql(&remote) and if (c.migrate(w.now, label)) |_| true else |_| false;
                if (!moved and !w.returns(c, from)) w.sayClosed(c);
                w.e.wake(entry.h);
            };
        }

        /// At a worker that takes clients, the socket of a move is broken: the listener is the only one again.
        fn abandonCurrent(w: *Self) void {
            const p = w.prior.?;
            const broken = w.asPrior();
            w.dropKept(false);
            w.evacuate(&broken, &p.socket);
            w.socket = p.socket;
            w.owned = p.owned;
            w.wildcard = p.wildcard;
            w.reach = p.reach;
            w.drops = p.drops;
            w.prior = null;
            w.got = &.{};
            w.got_prior = false;
            w.look = true;
            w.dispose(broken);
        }

        fn bindAt(w: *Self, to: ?Address) udpio.BindError!udpio.Socket {
            const six = w.socket.address() == .ip6;
            var address_: Address = to orelse if (six) .{ .ip6 = .unspecified(0) } else .{ .ip4 = .unspecified(0) };
            var options = w.options;
            options.reuse_port = false;
            if (six) {
                // In two steps: in one, the tag of `address_` would be written before it is read.
                const mapped: Io.net.Ip6Address = .fromAny(address_);
                address_ = .{ .ip6 = mapped };
                options.ip6_only = (w.options.ip6_only orelse false) and Io.net.Ip4Address.fromIp6(address_.ip6) == null;
            }
            return udpio.Socket.bind(w.shared.io, address_, options);
        }

        /// Whether a socket on every address is for IPv6 only is kept for the next one, for a move to one address and back.
        /// What the kernel says of any other is not what was asked.
        fn remember(w: *Self) void {
            if (w.wildcard) switch (w.reach) {
                .ip6, .both => w.options.ip6_only = w.reach == .ip6,
                .ip4, .mapped => {},
            };
        }

        /// Whether a client connection that is here has been proved on the current socket.
        fn anyProved(w: *Self) bool {
            const current = w.socket.address();
            for (w.entries) |slot| if (slot) |entry| {
                if (entry.client and !entry.done and entry.home.eql(&current) and w.e.get(entry.h).?.state == .confirmed) return true;
            };
            return false;
        }

        /// Whether the socket before, which is there, is the listener, or the only one on which some client connection is
        /// proved. Asked anew each time: a count of them has to be right at each way a connection comes and goes.
        fn needsPrior(w: *const Self) bool {
            if (w.cfg.server) return true;
            const label = w.prior.?.socket.address();
            for (w.entries) |slot| if (slot) |entry| {
                if (entry.home.eql(&label)) return true;
            };
            return false;
        }

        /// Where the connection's path is proved. Asked of the path, not of `Notice.migrated`, which a `migrate` that
        /// comes before it is taken would lose.
        fn proved(w: *Self, entry: *Entry, c: *const quic.Connection) void {
            if (w.both == -1 or !entry.client or !c.path.validated) return;
            if (entry.home.eql(&c.path.local)) return;
            entry.home = c.path.local;
            w.unsure = true;
        }

        /// The socket before is of no use any more.
        fn retire(w: *Self) void {
            const p = w.prior.?;
            w.dropKept(true);
            w.evacuate(&p, &w.socket);
            w.prior = null;
            if (w.got_prior) w.got = &.{};
            w.got_prior = false;
            w.look = true;
            w.dispose(p);
        }

        fn dispose(w: *Self, p: Prior) void {
            // One of the caller's stays open: the epoll instance would go on telling of it.
            _ = linux.epoll_ctl(w.both, linux.EPOLL.CTL_DEL, p.socket.net.handle, null);
            if (p.owned) p.socket.close(w.shared.io);
        }

        /// What the epoll instance is to say of `fd`; nothing: it is taken out, for errors are told unasked.
        fn watch(w: *Self, fd: linux.fd_t, events: i16) void {
            if (events == 0) {
                _ = linux.epoll_ctl(w.both, linux.EPOLL.CTL_DEL, fd, null);
                return;
            }
            var event: linux.epoll_event = .{ .events = @intCast(events), .data = .{ .u64 = 0 } };
            if (linux.errno(linux.epoll_ctl(w.both, linux.EPOLL.CTL_MOD, fd, &event)) == .NOENT)
                _ = linux.epoll_ctl(w.both, linux.EPOLL.CTL_ADD, fd, &event);
        }

        /// Whether a datagram that came to this worker is for a connection we began.
        fn ofClient(w: *const Self, bytes: []const u8) bool {
            if (!w.cfg.server) return true;
            const n: usize = w.cfg.cid_len;
            if (bytes.len < 1 + n or bytes[0] & 0x80 != 0) return false;
            const i = w.e.findCid(bytes[1..][0..n]) orelse return false;
            const entry = w.entries[i] orelse return false;
            return entry.client;
        }

        /// Whether what names `local` leaves by the socket before. A client connection names the socket it is on; all
        /// else at a worker that takes clients is for the socket it listens on.
        fn byPrior(w: *const Self, local: ?Address) bool {
            const p = if (w.prior) |*x| x else return false;
            const a = local orelse return w.cfg.server;
            return if (w.cfg.server) !isAt(&w.socket, w.wildcard, &a) else isAt(&p.socket, p.wildcard, &a);
        }

        // ── what leaves ─────────────────────────────────────────────────────

        /// False: the socket is full, and the rest is kept.
        fn sendBatch(w: *Self, t: *const Transmit) bool {
            // The rest would be overwritten.
            std.debug.assert(w.kept == null);
            const n = w.send(t, w.out[0..t.len]) catch |err| switch (err) {
                error.WouldBlock => 0,
                else => {
                    w.lost(err);
                    return true;
                },
            };
            if (n == t.len) return true;
            w.count("full", 1);
            // Nothing waits for room at a socket that was kept: as on a network that loses datagrams.
            if (w.leftAt(&t.local) != null) {
                w.count("lost", 1);
                return true;
            }
            w.kept = .{ .t = t.*, .at = n };
            return false;
        }

        /// The rest of the batch the socket did not take, before anything else of a connection.
        fn flush(w: *Self) void {
            const k = if (w.kept) |*x| x else return;
            k.at += w.send(&k.t, w.out[k.at..k.t.len]) catch |err| switch (err) {
                error.WouldBlock => return,
                else => blk: {
                    w.lost(err);
                    break :blk k.t.len - k.at;
                },
            };
            if (k.at < k.t.len) return;
            w.kept = null;
            w.e.writable();
        }

        /// As on a network that loses datagrams: recovery finds out.
        fn lost(w: *Self, err: udpio.TrySendError) void {
            w.count("lost", 1);
            if (err == error.MessageOversize) w.count("oversize", 1);
        }

        fn answer(w: *Self, t: *const Transmit, reply: *const [quic.endpoint.max_reply]u8) void {
            _ = w.send(t, reply[0..t.len]) catch w.count("replies_lost", 1);
        }

        fn send(w: *Self, t: *const Transmit, bytes: []const u8) udpio.TrySendError!usize {
            // With no socket for it nothing leaves: another would link two addresses (RFC 9000 section 9.5).
            if (!w.has(&t.local)) return bytes.len;
            const left = w.leftAt(&t.local);
            const prior = left == null and w.byPrior(t.local);
            const socket = if (left) |i| &w.left[i].?.socket else if (prior) &w.prior.?.socket else &w.socket;
            const wildcard = if (left) |i| w.left[i].?.wildcard else if (prior) w.prior.?.wildcard else w.wildcard;
            const n = try socket.trySend(.{
                .to = &t.remote,
                .data = bytes,
                .segment_size = t.segment_size,
                .source = if (wildcard and !isWildcard(&t.local)) t.local else null,
                .ecn = @fromBackingInt(@backingInt(t.ecn)),
            });
            w.count("sends", 1);
            return n;
        }

        /// One datagram that is not for QUIC, from this worker's socket: on this worker's thread, from a
        /// `Task` or a call of the App. It never waits: a full socket is `error.WouldBlock`, and the datagram is
        /// not sent, and nothing says when there is room again: try later, by a timer or a task. `from`: the `local` of what it answers, or null for the kernel's choice; a socket on one
        /// address sends from that whatever is said. Never send more to an address than it has sent unless
        /// something has shown that it receives there.
        pub fn sendNonQuic(w: *Self, to: Address, from: ?Address, data: []const u8) SendError!void {
            const prior = w.byPrior(from);
            const reach = if (prior) w.prior.?.reach else w.reach;
            const remote = reach.to(to) orelse return error.AddressFamilyUnsupported;
            const socket = if (prior) &w.prior.?.socket else &w.socket;
            var source: ?Address = null;
            if (from) |a| if ((if (prior) w.prior.?.wildcard else w.wildcard) and !isWildcard(&a)) {
                source = reach.to(a) orelse return error.AddressFamilyUnsupported;
            };
            _ = try socket.trySend(.{ .to = &remote, .data = data, .source = source });
            w.count("sends", 1);
        }

        // ── counts ──────────────────────────────────────────────────────────

        /// What this connection's counters grew by since the last time.
        fn account(w: *Self, entry: *Entry, c: *const quic.Connection) void {
            inline for (of_connections, &entry.counted) |name, *seen| {
                const now = @field(c.stats, name);
                if (now != seen.*) w.count(name, now - seen.*);
                seen.* = now;
            }
        }

        /// The endpoint's counters to where other threads read them.
        fn publish(w: *Self) void {
            inline for (of_endpoint) |name| store(&@field(w.counts, name), @field(w.e.counters, name));
            inline for (of_both, &w.added) |name, *seen| {
                const now = @field(w.e.counters, name);
                // The endpoint takes back what it hands to a connection, which has counted it by then.
                if (now != seen.*) store(&@field(w.counts, name), @field(w.counts, name) +% (now -% seen.*));
                seen.* = now;
            }
        }

        fn count(w: *Self, comptime name: []const u8, n: u64) void {
            const p = &@field(w.counts, name);
            // Only this thread writes.
            store(p, p.* + n);
        }

        fn store(p: *u64, x: u64) void {
            @atomicStore(u64, p, x, .release);
        }

        /// Any thread, until `Group.deinit`.
        pub fn stats(w: *const Self) Stats {
            var s: Stats = undefined;
            // Read in the opposite order of writing, so that a count is never ahead of one that was written
            // before it: `established` is not above `accepted`.
            const names = @typeInfo(Stats).@"struct".field_names;
            inline for (0..names.len) |i| {
                const name = names[names.len - 1 - i];
                @field(s, name) = @atomicLoad(u64, &@field(w.counts, name), .acquire);
            }
            return s;
        }

        /// The endpoint's counts; on this worker's thread only.
        /// After the worker has left, what they were then.
        pub fn endpointStats(w: *Self) quic.endpoint.Stats {
            if (w.phase == .left) return w.final;
            return w.e.stats();
        }

        /// What this worker is bound to; its own port only without `Options.shared_port`. After `move` what new
        /// connections are begun from, or what it listens on. From another thread only while it does not move.
        pub fn address(w: *const Self) Address {
            if (w.cfg.server) if (w.prior) |*p| return p.socket.address();
            return w.socket.address();
        }
    };
}

/// Which peers a socket has a way to, by its own address.
const Reach = enum {
    ip4,
    ip6,
    /// On every address, of both families.
    both,
    /// Of family IPv6, on an IPv4 address.
    mapped,

    fn of(s: *const udpio.Socket) Reach {
        const a = switch (s.address()) {
            .ip4 => return .ip4,
            .ip6 => |a| a,
        };
        if (Io.net.Ip4Address.fromIp6(a) != null) return .mapped;
        var only: u32 = 1;
        var len: linux.socklen_t = @sizeOf(u32);
        _ = linux.getsockopt(s.net.handle, linux.SOL.IPV6, linux.IPV6.V6ONLY, std.mem.asBytes(&only), &len);
        // The kernel says 1 for each that has a single IPv6 address, whatever it was told.
        return if (only == 0) .both else .ip6;
    }

    /// The address as the socket has it for what comes from there, or null.
    fn to(r: Reach, a: Address) ?Address {
        const old = Io.net.Ip4Address.fromAny(a) != null;
        return switch (r) {
            .ip4 => if (a == .ip4) a else null,
            .ip6 => if (old) null else a,
            .both => .{ .ip6 = .fromAny(a) },
            .mapped => if (old) .{ .ip6 = .fromAny(a) } else null,
        };
    }
};

/// What the error queue of `socket` held, for a `Worker`: each report of the network is counted, and one that says
/// "nobody is there" ends the connections that wait for that address, for `looks.*` of them at most. Public for
/// the tests: a loopback makes "port unreachable" and nothing else.
pub fn takeReports(w: anytype, socket: *const udpio.Socket, wildcard: bool, got: []const udpio.QueuedError, looks: *u32) void {
    for (got) |*r| {
        // Not what this machine refused itself (a probe above the interface's MTU).
        if (r.origin != .icmp and r.origin != .icmp6) continue;
        w.count("icmp_reports", 1);
        if (!saysUnreachable(r)) continue;
        const to = r.destination orelse continue;
        if (looks.* == 0) continue;
        looks.* -= 1;
        w.unreachableAt(socket, wildcard, to);
    }
}

/// "Destination unreachable" of ICMP and ICMPv6, but for "fragmentation needed": that is about a
/// datagram's size, not about who is there. Not "time exceeded" or "parameter problem" either.
/// Public for the tests: a loopback makes "port unreachable" and nothing else.
pub fn saysUnreachable(r: *const udpio.QueuedError) bool {
    return switch (r.origin) {
        .icmp => r.icmp_type == 3 and r.icmp_code != 4,
        .icmp6 => r.icmp_type == 1,
        else => false,
    };
}

/// Whether `a`, the label of a path or the local address of a datagram, is at `socket`. A wildcard socket is
/// told by its port: the address of a datagram is one of the machine's.
fn isAt(socket: *const udpio.Socket, wildcard: bool, a: *const Address) bool {
    const own = socket.address();
    return if (wildcard) a.getPort() == own.getPort() else a.eql(&own);
}

/// What the kernel has counted at `s` so far: one of the caller's may have been in use before.
fn droppedAt(s: *const udpio.Socket) u32 {
    // SK_MEMINFO_DROPS of nine.
    var info: [9]u32 = @splat(0);
    var len: linux.socklen_t = @sizeOf(@TypeOf(info));
    if (linux.errno(linux.getsockopt(s.net.handle, linux.SOL.SOCKET, linux.SO.MEMINFO, std.mem.asBytes(&info), &len)) != .SUCCESS) return 0;
    return info[8];
}

/// Whether what belongs to one of two sockets could be taken for the other's.
fn alike(a: *const udpio.Socket, a_wildcard: bool, b: *const udpio.Socket, b_wildcard: bool) bool {
    return isAt(a, a_wildcard, &b.address()) or isAt(b, b_wildcard, &a.address());
}

/// Every address of the machine; ::ffff:0.0.0.0 are the IPv4 ones, at an IPv6 socket.
fn isWildcard(a: *const Address) bool {
    const old = Io.net.Ip4Address.fromAny(a.*) orelse return std.mem.allEqual(u8, &a.ip6.bytes, 0);
    return std.mem.allEqual(u8, &old.bytes, 0);
}
