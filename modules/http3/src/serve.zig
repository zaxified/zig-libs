// SPDX-License-Identifier: MIT

//! A server for HTTP/3: sockets, connections and the threads of the handlers behind one `Server`. What a
//! connection does is `ServerConnection`'s; who carries its octets is the engine's, and there is one,
//! `user_engine.zig`. Nothing in this file knows how a connection comes to be: an engine of the
//! kernel's is one more member of `Options.Engine` and `Server.engine`.

const std = @import("std");
const datagram = @import("datagram.zig");
const http = @import("http");
const tlsserver = @import("tlsserver");
const tlsresume = @import("tlsresume");
const workerpool = @import("workerpool");
const server = @import("server.zig");
const host_share = @import("host_share.zig");
const UserEngine = @import("user_engine.zig").Engine;

const mux = http.mux;
const quic = @import("quic");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const second = std.time.ns_per_s;

pub const Options = struct {
    /// Handler, context, limits, clocks and hooks, as `ServerConnection` takes them. Here is different:
    /// - `dispatcher` null: a pool of threads of the server's own (`handlers`).
    /// - `now` null: the clock of the server's `io`.
    /// - `peer`, `wake`, `wake_ctx`, `draining`, `ceiling`, `own` and `rejected` are the server's: set, they are `InvalidOptions`.
    /// Hooks run on the threads that drive connections, several at once with several `workers`, and must
    /// not block.
    http: server.Options,
    /// Certificate, tickets and the rest, as `http.Server` takes them, borrowed until `deinit`. One
    /// configuration serves both: `random`, `alpn_protocols`, `quic`, `early_data` and `sign_elsewhere` are not
    /// read here.
    tls: *const tlsserver.Config,
    /// Port 0: a free one, see `Server.address`. A port somebody has is `AddressInUse`.
    address: Io.net.IpAddress,
    /// False with the address `[::]`: clients of IPv4 too, shown as `::ffff:a.b.c.d`. Null: as the
    /// system has it.
    ip6_only: ?bool = null,
    /// Threads that drive connections, 1 to 256. Each has its own connections.
    workers: u16 = 1,
    driver: Driver = .threads,
    handlers: Handlers = .{},
    connections: Connections = .{},
    signers: Signers = .{},
    /// Who gets a connection. Null: everybody there is room for.
    admission: ?Admission = null,
    /// `http.on_error` that is also told whose connection it is. With both set both are called, `http.on_error` first.
    on_error_of: ?ErrorOfFn = null,
    on_error_of_ctx: ?*anyopaque = null,
    /// How clients prove their address, and how much goes there before. `Server.setAddressCheck` changes it.
    address_check: AddressCheck = .{},
    /// So many clients that come back within a day with the token of an earlier visit are remembered, and then the first
    /// use of a token proves where its client is, as a return from a Retry does: what goes to it has no limit of
    /// `AddressCheck.unproved_factor`, so a first flight of more than three datagrams (a long chain, post-quantum keys) does
    /// not wait a round trip, and `Admission.Client.proved` is true for it. What a token proves is the host: an IPv4
    /// address, or the /64 of an IPv6 address, at any port, and that its client was there within the day, not that it is
    /// there now (`AddressCheck`). One table for all workers, made at `init`: 64 octets for every four tokens, rounded up
    /// to a power of two, so 16 to 32 octets a token. A token that is used again, one of before a restart or of another
    /// process (taken at all only with `host_key`), and one for which the table has no room do what they do with 0: they
    /// spare the Retry and prove nothing. 0: no token proves anything.
    remembered_tokens: u32 = 0,
    /// Where the table of `remembered_tokens` is kept, in place of memory of this process: a file that the server maps
    /// (`quicio.TokenFile`), so that the first use of a token of before a restart proves its client's address too, and
    /// the processes of one machine that serve one address and name the same file have one table. Needs `host_key`,
    /// without which no token of another process is taken at all, and `remembered_tokens`, which is the size of a
    /// table that is made; one that is there, of this boot of the machine, is taken up with the size it has. After a
    /// restart of the machine the table is empty again. Keep the file where only the server's user writes: whoever
    /// can write it makes a used token new. `InvalidOptions`: no `host_key` or no `remembered_tokens`, a file that
    /// is no such table (it is left as it is), or a machine that cannot say which boot this is (no `/proc`).
    remembered_tokens_file: ?TokensFile = null,
    /// Null: none is taken.
    early_data: ?EarlyData = null,
    engine: Engine = .{ .user = .{} },
    /// One secret of this server, from which the keys of stateless resets and of address tokens (Retry and
    /// NEW_TOKEN) are derived, so that they survive a restart and are the same in every process behind one
    /// address: after a restart an old client is told at its next request that its connection is gone, and a token of
    /// before is taken. Null: both keys are drawn at the start. **Whoever has it can end every connection
    /// and prove any address.** Draw it from a CSPRNG and use it for nothing else. Another secret (a
    /// rotation) makes old tokens worthless (their client is one with an unproved address again) and old
    /// connections wait for their idle timeout. **A secret for each address and port.** A second server with the same one,
    /// also at another port or on another host, takes the first one's connections for its own that are gone: whoever sees a
    /// connection ID sends it there, and has in the answer what ends that connection (RFC 9000 section 21.11). Processes behind
    /// one address may share it if what routes to them goes by the connection ID, for anybody's datagram. Their wall
    /// clocks have to agree within 5 s, or a Retry token of one is INVALID_TOKEN at another; each reads its
    /// clock once, at `init`, and goes on by the monotonic one.
    /// Read by `init` only, and not kept.
    host_key: ?*const [32]u8 = null,

    pub const Driver = enum {
        /// `start` makes a thread for each worker, and without `http.dispatcher` a pool for handlers.
        threads,
        /// Loops of the caller's: `attach` and `turn` take the place of `start`. The server makes no thread at all, so
        /// handlers need a dispatcher, `http.dispatcher` or one for each worker (`Attach`); `handlers` is not read.
        loops,
    };

    /// The server's own pool. Not used with `http.dispatcher`.
    pub const Handlers = struct {
        /// Each runs one handler at a time, and has it until it returns: also while it waits for its
        /// client, and for as long as an event stream lasts that was not detached.
        threads: u16 = 32,
        /// Requests of all connections that wait for one of them. The next one is rejected with
        /// H3_REQUEST_REJECTED: its client may send it again, also elsewhere.
        queued: u32 = 1024,
        /// Handlers of one connection at once; its other requests wait in the connection.
        per_connection: u32 = 8,
        /// Handlers of one client address at once (an IPv4 address or an IPv6 /64, at any port), those that wait for a thread
        /// among them, whatever worker its connections are at. Null: all `threads` but a quarter of them (24 of 32; one of
        /// one), so that a host alone never holds the pool and the others have that quarter whatever it does. One more
        /// is rejected with H3_REQUEST_REJECTED, and its client may send it again; a connection alone never comes to
        /// that, because it has no more than this at once, whatever `per_connection` says. 0: no share, and four
        /// connections of one host can hold a pool of 32 (with answers their client does not take, as long as
        /// `http.write_rate` is 0).
        ///
        /// Counted for addresses that are proved (`Admission.Client.proved`, or the end of the handshake). Handlers of
        /// early data begin before that, and those of all such clients together have one share of this size. For a server
        /// behind a proxy of its own every client is one host: set 0 there.
        per_address: ?u32 = null,
    };

    pub const Connections = struct {
        /// Of each worker. A new client then gets no answer (`stats().transport.no_room`); one that brings a
        /// token is refused. With `max_memory` there may be room for fewer: see there.
        max: u32 = 10_000,
        /// Of each worker, for one client address (an IPv4 address or an IPv6 /64, at any port). Null: a quarter of `max`.
        /// A client that proved its address with its first packet (`Admission.Client.proved`) and finds its host at the
        /// bound is refused; one that proves it by its handshake is closed then with H3_EXCESSIVE_LOAD, before a request
        /// of it is taken, and meanwhile it is one of the handshakes under way, of which `quic` gives a host its share.
        /// `stats().refused_address` counts both. 0: no bound, and one host that keeps its connections alive with
        /// PINGs can have all of `max`. For a server behind a proxy of its own every client is one host: set 0 there,
        /// or what the proxy needs.
        ///
        /// The server's own, before `admission` is asked, which can keep a tighter one or one of another kind. The count
        /// is by address as it was when it was proved: a client that goes on elsewhere stays with its first host.
        per_address: ?u32 = null,
        /// Silence after which a connection is over. 0: none.
        idle_timeout_ms: u32 = 30_000,
        /// For a handshake, and once more for the first proof of an address by a client that changed its own on the way, so that
        /// the handshake proved none. 0: none for either, and such a client may stay unproved for as long as it goes on moving.
        handshake_timeout_ms: u32 = 10_000,
        /// A sign of life after so much silence. 0: none.
        keep_alive_ms: u32 = 0,
        /// How many octets of requests a client may be ahead of who reads them: one stream, and a whole
        /// connection. The second is what one client can make the server hold, at once and for all its
        /// requests together (beside `http.max_unread`). A stream begins with its share of it, seven eighths
        /// of the second divided by `http.limits.max_streams_bidi` (14 MiB / 100 = 143 KiB), at most 256 KiB,
        /// and may have more once its octets are read: so requests that wait for a handler never keep out the
        /// octets of those that have one. For less memory lower the second or the number of streams. A
        /// share of less than an octet is `InvalidOptions`.
        max_stream_window: u32 = 6 << 20,
        max_connection_window: u64 = 16 << 20,
        /// Unidirectional streams a client may have open at once, at least 3 (RFC 9114 section 6.2): HTTP/3 takes
        /// three, and the rest is room for streams of types we do not know, which are refused (section 6.2 asks not
        /// to be tight here). Each one more is state for one more stream that a client may make us hold.
        max_streams_uni: u32 = 8,
        /// A client may go on from another IP address, as a phone does that leaves the Wi-Fi. False: clients are told
        /// not to, and from another address they are not heard, so they connect anew. For a server behind something
        /// that spreads datagrams by address. Another port of the same address, a NAT that forgot, is followed anyway.
        migration: bool = true,
        /// What all connections of a worker may hold together, in octets: their state, what clients sent and nobody read, what
        /// they were sent and did not acknowledge, bodies that are collected, what handlers wrote. Null: 1 GiB divided by `workers`,
        /// and 64 MiB at least (`memory`). 0: no more than each of them may (that is some 5 MiB of answers alone for a client that
        /// asks for much and takes little, and 16 MiB of requests nobody reads, times `max`: more than a machine has), and nothing
        /// is counted. Below 1 MiB it is `InvalidOptions`.
        ///
        /// Each may hold an eighth of what is free. Past it its requests begin one at a time and its answers get slower; from half of
        /// the whole on nothing is kept ready that cannot go soon. Requests that wait for a handler may have a quarter of that eighth,
        /// and four small ones in any case; the newest past it are rejected with H3_REQUEST_REJECTED: the client may send them again.
        /// With next to nothing free new clients are refused, so that a browser takes HTTP/2. Above the whole connections are closed
        /// with H3_EXCESSIVE_LOAD for request octets that nobody has read, those with the most first: so an upload with a slow handler
        /// may go, and nobody for what he was sent. `Stats.transport` counts it; SPEC says by what it may be passed.
        ///
        /// An idle connection takes its state, some 12 KiB, and 16 KiB that are laid aside for it. So about 2300 of them for each 64 MiB
        /// have a place, and whoever wants the 10 000 of `max` on a worker needs some 280 MiB for it: what null gives to each of
        /// up to three workers, and not to each of four or more.
        ///
        /// Not in it: the stacks of handlers and what they allocate themselves, the tables for `max` and the buffers of the sockets.
        max_memory: ?u64 = null,

        /// `max_memory` for each of so many workers, 0: none.
        pub fn memory(n: *const Connections, workers: u16) u64 {
            return n.max_memory orelse @max(64 << 20, (1 << 30) / @as(u64, workers));
        }
    };

    /// Requests in the first flight of a client that comes back (0-RTT). Whoever records them can send them again:
    /// see `server.Options.early_unsafe`. Needs `tls.tickets`, whose keys make a ticket good at every worker,
    /// and at every host that has them.
    pub const EarlyData = struct {
        /// Who remembers which tickets were used. Null: the server itself, which is right for one process
        /// alone. Asked by all workers at once.
        replay: ?tlsserver.server.ReplayGuard = null,
        /// How many the server itself remembers. While all of them are fresh no other early data is taken, and
        /// those clients are served after the handshake.
        remembered: u32 = 16 * 1024,
        /// How wrong a client's clock may be, in seconds.
        max_age_skew_s: u32 = 60,
    };

    pub const Engine = union(enum) {
        /// The transport runs in this process, over UDP sockets.
        user: struct {
            /// Asked of the system for each worker's socket; null keeps its default.
            receive_buffer: ?u31 = 4 << 20,
            send_buffer: ?u31 = null,
            /// Many datagrams of a connection in one system call (GSO), where the kernel has it. False: one call for
            /// each, which costs much of the speed, for drivers that do it badly.
            gso: bool = true,
            /// How long at most a turn of a worker is at each of its three kinds of work (what came, wakes and other tasks, the
            /// connections) while there is more of it, 1 ns to 100 ms: `quicio.Options.share_ns`. With `Driver.loops` it is
            /// what everything else on the loop waits for while clients download; shorter turns are more turns.
            share_ns: u64 = std.time.ns_per_ms,
        },
    };
};

/// Anybody can write somebody else's address on a datagram, so an address counts as proved only when its client has shown
/// that it receives there: by coming back from a Retry, which costs it a round trip, or by the end of the handshake, or, when
/// its address changes, by answering a question there. Until then a server bounds what it sends to it.
///
/// `Options.remembered_tokens_file`: the file `name` in `dir`, made if it is not there.
pub const TokensFile = struct {
    dir: Io.Dir = .cwd(),
    /// Borrowed until `init` has returned.
    name: [:0]const u8,
};

/// The defaults are the way of RFC 9000. `.{ .retry_from = 0, .unproved_factor = 1 }`: every new client proves its address
/// first, and nobody can make the server send more to an address than was sent in its name.
///
/// `Options.remembered_tokens` is one more proof, and an older one: the first use of the token of an earlier visit says that
/// its client was at that host within the day, not that it is there now. It is taken whatever stands here, so with it the
/// sentence above holds for everybody but a client that was at an address, kept a token unused and writes that address on a
/// packet after it has left: once for each such token. Leave it 0 where that is too much.
pub const AddressCheck = struct {
    /// From so many handshakes under way at a worker on a new client is sent a Retry; earlier when they have half of the
    /// places of `Connections.max` that are left, and from 2000 on whatever is said here: from 4000 on new clients are not
    /// answered at all. 0: every new client, but one that brings a token of an earlier
    /// visit (good for a day, from the same address): that spares it the round trip, and proves nothing.
    retry_from: u32 = 1000,
    /// How many times what came from an address goes there before it is proved, 1 to 3. Three is the most that RFC 9000
    /// section 8.1 allows. Below that the headers of IP and UDP are counted too. Less costs time: a handshake without a Retry waits
    /// for the client once or twice more when the certificates are long, and a new address is proved later.
    unproved_factor: u8 = 3,
    /// Retry packets each worker sends in a second; a client whose first packet finds none left hears nothing and sends it
    /// again. The default is above what a worker gets done (some 50,000 a second), so its time is the bound. Lower it where
    /// a flood of forged first packets should not have that time, or that many answers sent to addresses that never
    /// asked: a Retry is shorter than what it answers, but it is a packet. Above 16,777,215 counts as that. 0: none, so
    /// with `retry_from` 0 nobody new gets in but who brings a token.
    retries_per_second: u32 = 100_000,
};

/// Decides about each new client before there is anything of a connection. All of it is called on the worker's
/// thread, by several workers at once, and must not block.
pub const Admission = struct {
    ctx: ?*anyopaque = null,
    /// Asked for each first datagram of a client that the server does not know. After `.accept` it knows it. After
    /// any other verdict it has forgotten it: the rest of its first flight (which is two datagrams with a
    /// post-quantum key share), what it sends again, and its return from a `.prove` are asked about anew. So
    /// count what you accept, not the questions. Not asked once the server stops, nor for clients the server turns
    /// away itself (too many handshakes; a proved address that has `Connections.per_address` connections).
    admit: *const fn (ctx: ?*anyopaque, worker: usize, client: *const Client) Verdict,
    /// Exactly once for each `.accept`: neither the connection nor a handler of it is there any more, and
    /// nothing of the verdict is used from here on. Also when the client got no connection after all, which may be
    /// before `turn` returns. In `deinit` it is called on the thread of that, for workers that had not left.
    gone: ?*const fn (ctx: ?*anyopaque, worker: usize, token: ?*anyopaque) void = null,
    /// How the connection ended. Once for each `.accept`, as `gone`, right before it and with the same token. A
    /// handler may have kept both waiting: that is when the last one has left, not when the connection closed. `end` is
    /// good during the call.
    gone_why: ?*const fn (ctx: ?*anyopaque, worker: usize, token: ?*anyopaque, end: *const End) void = null,
    /// For limits by address that do not cost everybody the round trip of a `.prove`: a client that was accepted with
    /// `Client.proved` false has now proved the address in `client`. From here on it can be held against that address.
    ///
    /// **It is one of two places to count in.** A client that came back from a Retry (or, with `Options.remembered_tokens`,
    /// shows a token for the first time) has `Client.proved` true in `admit`: count it there, this is not called for it. That happens without any `.prove` of yours: the server sends a Retry itself when many
    /// handshakes are under way, or to everybody (`AddressCheck.retry_from`). So each accepted client is counted once, in
    /// `admit` when `proved` is true there, and here when it was not.
    ///
    /// At most once for each `.accept`, before `gone`, and not for a client that the server closes at that moment because its
    /// address has `Connections.per_address` connections. As a rule it comes at the end of the handshake, before a request is taken
    /// that was not early data. A client whose address changed during the handshake may have proved none by then: its requests are
    /// served, within the limit for such addresses, until it does, or its connection is over after another
    /// `Connections.handshake_timeout_ms`. One that goes elsewhere later is not told of again.
    ///
    /// `token` is that of `Accept` and may be replaced: `gone` and `Peer.token` have the new one. A handler of early data may
    /// have taken the old one from `peerOf` and still use it, so keep that until `gone`. False: its connection is closed with
    /// H3_EXCESSIVE_LOAD, and `gone` comes as ever.
    proved: ?*const fn (ctx: ?*anyopaque, worker: usize, client: *const Client, token: *?*anyopaque) bool = null,

    /// The first that ended it counts: what the other side says to that is not recorded.
    pub const End = struct {
        by: By = .us,
        /// Who gave `code`.
        layer: enum {
            /// QUIC and TLS below it. For a fault of the client, `by` is `.us`: this side found it.
            transport,
            /// HTTP/3: `http3.error_code`. A server that is done says H3_NO_ERROR.
            application,
        } = .transport,
        /// What the close said. Null where there was none: `.timeout`, a client that has lost the connection (a
        /// stateless reset), one that never got it, and one the server left without a word as it stopped.
        code: ?u62 = null,
        /// The handshake was over by then.
        handshake_done: bool = false,
        /// Of `code`, if TLS gave it: the alert we sent (`.us`), or the client's (`.peer`), such as bad_certificate (42)
        /// or unknown_ca (48) for a certificate of ours that it does not take.
        tls_alert: ?u8 = null,

        pub const By = enum {
            us,
            peer,
            /// Nothing was heard for the idle timeout, the handshake took too long, or nobody answers at the client's
            /// address any more.
            timeout,
        };
    };

    pub const Client = struct {
        /// At a socket for both families (`[::]`) a client of IPv4 is `::ffff:a.b.c.d`, an `.ip6`. A list of addresses has
        /// to be asked for what `Io.net.Ip4Address.fromAny` makes of it, or such a client gets past.
        address: Io.net.IpAddress,
        /// It has just come back from a Retry, that of a `.prove` or one the server sent by itself (`AddressCheck.retry_from`), so
        /// it receives at `address`; `Admission.proved` is not called for it. False: anybody may have written that
        /// address on the packet, so nothing should be held against it yet. False also for a client that brings a
        /// token of an earlier visit: whoever saw it can use it for a day, from elsewhere.
        ///
        /// With `Options.remembered_tokens` it is true as well for the first use of such a token, which nobody can have
        /// copied. That proves less than a Retry: the client was at this host within the last day, where the host is the IPv4
        /// address or the /64 of the IPv6 address, and the port is what the packet says. So count clients of IPv6 by their
        /// /64, which is one customer's network anyway.
        proved: bool,
    };

    pub const Verdict = union(enum) {
        accept: Accept,
        /// It is told so at once.
        refuse,
        /// It has to come back with proof that it receives at its address, which costs it a round trip and the
        /// server no memory. One that has just come back with it is forgotten.
        prove,
        /// It hears nothing.
        ignore,
    };

    pub const Accept = struct {
        /// For this connection in place of `Options.tls`; the same fields are not read. Borrowed until `gone`. Its
        /// key signs on the worker, whatever `Options.signers` says: a signer thread could still read the key after
        /// `gone`.
        /// One that cannot be served with ends the connection (`tlsserver.Config.check` finds it). **Configurations
        /// with different `client_auth` need different ticket keys** (`tickets`): a client that comes back with a ticket is not
        /// checked again, whichever configuration it was given by.
        tls: ?*const tlsserver.Config = null,
        /// For `gone` and `Peer.token`.
        token: ?*anyopaque = null,
    };
};

/// `Options.on_error_of`. `token` is that of `Admission.Accept`, or what `Admission.proved` put in its place, and null
/// without an `admission`. The rest is as `http.Server.ErrorFn` has it. Called on the worker or on a handler's
/// thread, for one connection on both at once if it comes to that; never after its `Admission.gone`.
pub const ErrorOfFn = *const fn (ctx: ?*anyopaque, token: ?*anyopaque, kind: http.Server.ErrorKind, err: ?anyerror, status: u16, peer: ?Io.net.IpAddress) void;

/// What is known of the client of a request beside `Request.peer`. The slices are good as long as the handler runs.
pub const Peer = struct {
    /// Of `Admission.Accept`.
    token: ?*anyopaque,
    /// The name it asked for in the handshake (SNI), without a promise that it is the `:authority` of the
    /// request. Null: none, or `handshake` is false.
    server_name: ?[]const u8,
    /// Its certificate, DER, checked as `tlsserver.Config.client_auth` says: now, or, if it came back with a ticket, on the
    /// visit that gave the ticket and by the configuration of that. Null: none, or `handshake` is false.
    certificate: ?[]const u8,
    /// Always one of TLS 1.3, the only version there is here. Null while `handshake` is false.
    cipher_suite: ?tlsserver.record.CipherSuite,
    /// The handshake is over. False only for a request that came as early data and is served before that: then
    /// nothing is known of the client yet.
    handshake: bool,
};

/// How a worker is driven by a loop of the caller's.
pub const Attach = struct {
    /// Who runs the handlers of this worker's connections. With `io` they may be fibers of the loop's own
    /// thread. Null: `Options.http.dispatcher`.
    dispatcher: ?mux.Dispatcher = null,
};

pub const AttachError = error{
    AlreadyAttached,
    /// The server has `Options.driver` `.threads` or no such worker, or the dispatcher lets no handler run.
    InvalidOptions,
    /// Neither here nor in the options.
    DispatcherRequired,
    /// The server has stopped and `wait` has returned.
    Stopped,
};

/// What a turn leaves to its loop.
pub const Turn = union(enum) {
    /// There is more to do: `turn` again, after others had theirs.
    again,
    /// Nothing until one of the descriptors is ready or it is `until`; then `turn` again. No need to say which it was,
    /// and earlier does no harm.
    wait: Wait,
    /// The server has stopped, and this worker has no connection and no handler any more. There is no further `turn`.
    left,

    pub const Wait = struct {
        /// For `poll` and its like, by level. -1: nothing to wait for there. What to wait for changes from one turn to
        /// the next, so a poll that is still armed from the last one is good only for the same `events`.
        fds: [2]std.posix.pollfd,
        /// Nanoseconds on the clock of `Server.now`, **which begins at the server's `init`**: not CLOCK_MONOTONIC, for which
        /// it would be long over, and the loop would never rest. Maybe over already. Null: no such time.
        /// `Server.timeLeft` gives what a relative wait takes.
        until: ?u64,
    };
};

pub const InitError = error{
    /// What contradicts itself, or is out of range. Also what `tls` cannot serve with.
    InvalidOptions,
    OutOfMemory,
    EntropyUnavailable,
    AccessDenied,
    AddressInUse,
    AddressUnavailable,
    AddressFamilyUnsupported,
    SystemResources,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    /// No thread for a handler.
    ThreadsUnavailable,
    Unexpected,
};

pub const StartError = error{
    AlreadyStarted,
    /// `Options.driver` is `.loops`.
    InvalidOptions,
    OutOfMemory,
    SystemResources,
    Unexpected,
};

pub const StopOptions = struct {
    /// How long requests may go on. Also with nothing to do a connection takes two times `goaway_grace`
    /// to say farewell.
    grace_ns: u64 = 10 * second,
};

/// Counts since the start, and how it stands now.
pub const Stats = struct {
    connections: u64,
    connections_opened: u64,
    /// Given to a handler, and rejected with H3_REQUEST_REJECTED because there was no room for them: all handlers and places to wait
    /// taken, or, with `Connections.max_memory`, more of them waiting than their connection may hold.
    requests: u64,
    rejected: u64,
    /// Among `rejected`: those whose client address had `Handlers.per_address` handlers already.
    rejected_address: u64,
    /// First packets refused, and connections closed at the end of their handshake, because their address had
    /// `Connections.per_address` connections at that worker. Of the first it counts what arrived, not clients: a first
    /// flight of two datagrams is two.
    refused_address: u64,
    /// Handlers that run, and requests that wait for a thread; 0 with the caller's dispatcher.
    running: usize,
    waiting: usize,
    transport: Traffic,
};

/// Figures of the transport, summed over the workers; they only grow. A worker writes them at its turns, so a
/// sum read meanwhile may be a turn behind in some of them. There is no round trip time here: it is one
/// connection's (RFC 9002), and a sum or a mean of them says nothing.
pub const Traffic = struct {
    /// Packets of all connections, closed ones too, and their octets of UDP payload. Answers without a
    /// connection (Retry, stateless reset, refusal) are not among them. `lost` is by loss recovery's verdict.
    sent: u64 = 0,
    received: u64 = 0,
    lost: u64 = 0,
    octets_sent: u64 = 0,
    octets_received: u64 = 0,
    /// Handshakes begun, and those that came to an end.
    handshakes: u64 = 0,
    handshakes_done: u64 = 0,
    /// CONNECTION_REFUSED and INVALID_TOKEN said to a client: `Admission`, a bad token, and no room for one
    /// that brought a token. Others that find no room hear nothing and are in `no_room`.
    handshakes_refused: u64 = 0,
    /// Retry packets sent, stateless resets sent.
    retries: u64 = 0,
    resets: u64 = 0,
    /// Answers without a connection that were not given: stateless resets, refusals and Version Negotiations have a
    /// rate each, a hundred a second at a worker, and of it one client address (an IPv4 address or an IPv6 /64, at any
    /// port) has a quarter, so that one sender of junk does not use up what the others need to hear. `unsaid` counts
    /// all that were left out, `unsaid_address` those among them that one address had asked for above its share.
    unsaid: u64 = 0,
    unsaid_address: u64 = 0,
    /// Among the refused: those with a Retry token that did not open or was out of date. Handshakes that
    /// came with the token of an earlier connection (NEW_TOKEN).
    bad_tokens: u64 = 0,
    token_handshakes: u64 = 0,
    /// Tokens of an earlier connection that were shown for the first time and so proved their client's address
    /// (`Options.remembered_tokens`). Many `token_handshakes` and few of these: the table is too small, or the clients come
    /// back after a restart.
    fresh_tokens: u64 = 0,
    /// Handshakes of clients that came back from a Retry with their address proved. A client is asked (`retries`)
    /// once for each datagram of its first flight, and a forged address never comes back.
    retry_handshakes: u64 = 0,
    /// What came from addresses not proved yet and what was sent to such, answers without a connection among them, in the octets
    /// that the limit counts: UDP payload, and with an `AddressCheck.unproved_factor` below 3 the headers of IP and UDP too. The
    /// second is never more than that many times the first: what a server is worth to somebody who forges addresses.
    unproved_octets_received: u64 = 0,
    unproved_octets_sent: u64 = 0,
    /// Lost before they were read, because a socket's buffer was full.
    kernel_drops: u64 = 0,
    /// First contacts turned away without a word because there was no room: `Connections.max`, the line of
    /// those not yet decided about, the bound on handshakes under way, or a stop. It counts what
    /// arrived, not clients: one that keeps trying is counted each time.
    no_room: u64 = 0,
    /// With `Connections.max_memory`: octets held at the last turn of each worker (not a sum over time, the only one here that goes down too), first datagrams of
    /// new clients turned away for it, and connections closed for it.
    memory_held: u64 = 0,
    memory_refused: u64 = 0,
    memory_closed: u64 = 0,
    /// With `Options.signers`: signatures of handshakes that a signer thread computed and that went into their
    /// handshake; those that came back for a connection that had ended or gone meanwhile and were dropped;
    /// handshakes refused because `Signers.waiting` signatures of their worker were out; handshakes that ended
    /// because the key refused or there was no memory for the job; and, not a sum over time, the signatures that
    /// are out now. `signatures_refused` that grows says that handshakes come faster than the signers sign.
    signatures: u64 = 0,
    signatures_late: u64 = 0,
    signatures_refused: u64 = 0,
    signatures_failed: u64 = 0,
    signatures_out: u64 = 0,
};

/// Threads that compute the signature of a handshake (the CertificateVerify) in place of the workers. A worker
/// drives all of its connections on one thread, so while a key signs there every other connection of that worker
/// waits; with signers the worker hands the signature out, goes on, and takes it back between two turns.
pub const Signers = struct {
    /// 0: none, and every key signs on the worker, in the handshake. Otherwise so many threads for all workers
    /// together, made at `init` and ended by `deinit`; each signs one signature at a time.
    threads: u16 = 0,
    /// For each worker: how many of its signatures may be out at once, waiting or being computed. The handshake
    /// that would be one more is refused (CONNECTION_REFUSED) before anything is kept for it; it is not signed on
    /// the worker, which would bring back the wait that the signers are there to take away, at the moment of a
    /// wave. A signature that is out holds one block, a copy of what is signed and room for the longest signature
    /// of its scheme, counted in `Connections.max_memory`. 0 with `threads` is `InvalidOptions`.
    waiting: u32 = 1024,
    /// Which kinds of key sign there; the others sign on the worker. RSA by default: SPEC.md has the figures.
    /// Keys of `Options.tls` only, also those its `select` callback names, which therefore live until `deinit`.
    keys: tlsserver.Config.SignElsewhere = .{ .rsa = true },
};

/// What an engine is given. Everything in it outlives the engine.
pub const Setup = struct {
    options: *const Options,
    /// Complete: what each connection gets, but for `wake` and `wake_ctx`.
    http: *const server.Options,
    replay: ?tlsserver.server.ReplayGuard,
    /// `Handlers.per_address` of the server's own pool, or null: no such pool, or no share.
    shares: ?*host_share.Handlers,
    /// For `host_share.hostOf`: one for all workers, so that a host has one name in `shares`.
    host_names: *const [host_share.key_length]u8,
};

pub const Server = struct {
    gpa: Allocator,
    io: Io,
    options: Options,
    http: server.Options,
    pool: ?*workerpool.WorkerPool = null,
    dispatcher: mux.Dispatcher,
    /// With `Driver.loops`: one for each worker.
    seats: []Seat = &.{},
    replay: ?Replay = null,
    draining: std.atomic.Value(bool) = .init(false),
    requests: std.atomic.Value(u64) = .init(0),
    rejected: std.atomic.Value(u64) = .init(0),
    /// With the pool and `Handlers.per_address`: what each host has of it.
    shares: ?host_share.Handlers = null,
    host_names: [host_share.key_length]u8 = undefined,
    engine: union(enum) { user: UserEngine },

    const Seat = struct {
        s: *Server,
        dispatcher: mux.Dispatcher = undefined,
        taken: std.atomic.Value(bool) = .init(false),
    };

    /// In place, and never moved: `s` is used by the threads. `gpa` has to be safe for threads. Binds the
    /// address, so that clients who come before `start` wait. After an error nothing is left.
    pub fn init(s: *Server, gpa: Allocator, io: Io, options: Options) InitError!void {
        try check(&options);
        s.* = .{
            .gpa = gpa,
            .io = io,
            .options = options,
            .http = options.http,
            .dispatcher = undefined,
            .engine = undefined,
        };
        s.http.draining = &s.draining;
        s.http.rejected = &s.rejected;
        if (s.http.now == null) s.http.now = .{ .ctx = &s.io, .epochSeconds = epochSeconds };

        if (options.early_data) |e| if (e.replay == null) {
            // Both ways, and a second for whole ones: what `ReplayGuard` asks for.
            const window_s = 2 * @as(i64, e.max_age_skew_s) + 1;
            s.replay = .{ .io = io, .seen = .init(gpa, e.remembered, window_s * 1000) };
        };
        errdefer if (s.replay) |*r| r.seen.deinit();

        if (options.driver == .loops) {
            s.seats = try gpa.alloc(Seat, options.workers);
            @memset(s.seats, .{ .s = s });
        }
        errdefer gpa.free(s.seats);

        const h = options.handlers;
        // Without threads: in the place of one that `attach` brings.
        s.dispatcher = options.http.dispatcher orelse if (options.driver == .loops) mux.Dispatcher{ .spawn = never } else blk: {
            s.pool = workerpool.WorkerPool.init(gpa, .{ .io = io, .n_workers = h.threads, .max_queued = h.queued }) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.ThreadsUnavailable,
            };
            const share = h.per_address orelse @max(1, h.threads - @max(1, h.threads / 4));
            if (share != 0) s.shares = .{ .most = share };
            break :blk .{ .ctx = s.pool.?, .spawn = submit, .max_concurrent_handlers = h.per_connection };
        };
        errdefer if (s.pool) |p| p.deinit();
        io.randomSecure(&s.host_names) catch return error.EntropyUnavailable;
        s.http.dispatcher = s.dispatcher;
        s.http.dispatcher.?.ctx = s;
        s.http.dispatcher.?.spawn = spawn;
        if (s.dispatcher.finished != null) s.http.dispatcher.?.finished = finished;

        const setup: Setup = .{
            .options = &s.options,
            .http = &s.http,
            .replay = if (options.early_data) |e| e.replay orelse s.replay.?.guard() else null,
            .shares = if (s.shares) |*x| x else null,
            .host_names = &s.host_names,
        };
        switch (options.engine) {
            .user => {
                s.engine = .{ .user = undefined };
                try s.engine.user.init(gpa, io, &setup);
            },
        }
        s.options.host_key = null;
    }

    fn check(o: *const Options) error{InvalidOptions}!void {
        const h = &o.http;
        if (h.datagrams) |d| if (d.queue == 0 or d.connection_octets == 0) return error.InvalidOptions;
        if (o.connections.max_memory) |m| if (m != 0 and m < 1 << 20) return error.InvalidOptions;
        if (h.peer != null or h.wake != null or h.wake_ctx != null or h.draining != null or h.ceiling != null or h.own != null or h.rejected != null or
            o.address_check.unproved_factor == 0 or o.address_check.unproved_factor > 3 or
            o.workers == 0 or o.workers > 256 or o.connections.max == 0 or o.connections.max_streams_uni < 3) return error.InvalidOptions;
        if (h.dispatcher) |d| {
            if (d.max_concurrent_handlers == 0) return error.InvalidOptions;
        } else if (o.driver == .loops) {
            // `attach` sees to it.
        } else if (o.handlers.threads == 0 or o.handlers.per_connection == 0 or o.handlers.queued == 0) return error.InvalidOptions;
        if (o.early_data) |e| if (o.tls.tickets == null or (e.replay == null and e.remembered == 0)) return error.InvalidOptions;
    }

    /// Once. After an error `deinit` is next.
    pub fn start(s: *Server) StartError!void {
        if (s.options.driver != .threads) return error.InvalidOptions;
        switch (s.engine) {
            inline else => |*e| try e.start(),
        }
    }

    /// With `Driver.loops`, once for each worker: from here on a loop of the caller's drives it by `turn`. On the
    /// thread of that loop. Every worker needs one: the system deals clients out to all of them, and those that come to
    /// a worker nobody drives wait for nothing.
    pub fn attach(s: *Server, worker: usize, o: Attach) AttachError!void {
        if (worker >= s.seats.len) return error.InvalidOptions;
        const given = o.dispatcher orelse s.options.http.dispatcher orelse return error.DispatcherRequired;
        if (given.max_concurrent_handlers == 0) return error.InvalidOptions;
        const seat = &s.seats[worker];
        if (seat.taken.swap(true, .acq_rel)) return error.AlreadyAttached;
        seat.dispatcher = given;
        var d = given;
        d.ctx = seat;
        d.spawn = spawnAt;
        if (given.finished != null) d.finished = finishedAt;
        errdefer seat.taken.store(false, .release);
        switch (s.engine) {
            inline else => |*e| try e.attach(worker, d),
        }
    }

    /// One turn of an attached worker: takes what has arrived, drives connections, sends. It never blocks, and is
    /// bounded: some milliseconds, whatever comes. Only the few turns that end a worker go over all of its connections
    /// at once. No handler runs in it, unless the dispatcher does that. Always the
    /// same thread: with `Connections.max_memory` the worker counts what that thread allocates for connections without a
    /// lock and adds it up here, so a turn on another thread is no danger to memory, and the sum that `max_memory` bounds
    /// is no longer whole when the endpoint looks at it. From `attach` on it has to be called until it says `.left`, or `wait` waits for ever and
    /// the other workers never leave. A loop that cannot wait any more calls `stop`, and then this without waiting.
    pub fn turn(s: *Server, worker: usize) Turn {
        // Checked in every mode: such a worker would reject every request, and `wait` would not know of it.
        if (worker >= s.seats.len or !s.seats[worker].taken.load(.monotonic)) @panic("http3.Server.turn: this worker is not attached");
        switch (s.engine) {
            inline else => |*e| return e.turn(worker),
        }
    }

    /// How long a wait may last from now, in nanoseconds, for a loop whose timeouts are relative or on another clock. 0:
    /// it is over. Null: no such time.
    pub fn timeLeft(s: *const Server, w: *const Turn.Wait) ?u64 {
        return (w.until orelse return null) -| s.now();
    }

    /// Any thread: the clock of `Turn.Wait.until`, in nanoseconds since `init`.
    pub fn now(s: *const Server) u64 {
        switch (s.engine) {
            inline else => |*e| return e.now(),
        }
    }

    /// For a handler of this server, about its own request: who is at the other end. Null for a request over another
    /// protocol. What arrives over HTTP/3 has to come from this server.
    pub fn peerOf(s: *const Server, req: *const http.Server.Request) ?Peer {
        const connection = server.connectionOf(req) orelse return null;
        switch (s.engine) {
            inline else => |*e| return e.peerOf(connection),
        }
    }

    /// For a handler of this server, about its own request: round trip, window and counters of its connection,
    /// read by the connection's worker during this call, for which the handler waits one turn of it. **They are
    /// of the whole connection**: the other requests on it count too. Only numbers: no address, no identifier,
    /// nothing of another client. Null for a request over another protocol, and once the connection is gone
    /// (also while waiting; the last figures are not kept). What arrives over HTTP/3 has to come from this
    /// server. A request that does not ask pays nothing.
    pub fn connectionInfo(s: *const Server, req: *const http.Server.Request) error{Canceled}!?quic.connection.Info {
        switch (s.engine) {
            inline else => |*e| return e.infoOf(req),
        }
    }

    /// For a handler of this server, about its own request: the HTTP datagrams (RFC 9297) of an extended CONNECT of a
    /// protocol in `Options.http.connect_protocols`, when `Options.http.datagrams` asks for them. Null otherwise.
    pub fn datagrams(s: *const Server, req: *const http.Server.Request) ?datagram.Datagrams {
        switch (s.engine) {
            inline else => |*e| return e.datagramsOf(req),
        }
    }

    /// Any thread, at any time, also before `start`: `Options.address_check` for the clients that come from now on. Those that
    /// are in, or whose first datagram is, stay as they are. A factor below 1 counts as 1, one above 3 as 3. All of `how` is
    /// taken: a member that is left out is its default, not what it was.
    pub fn setAddressCheck(s: *Server, how: AddressCheck) void {
        switch (s.engine) {
            inline else => |*e| e.setAddressCheck(how),
        }
    }

    /// With the port that was chosen.
    pub fn address(s: *const Server) Io.net.IpAddress {
        switch (s.engine) {
            inline else => |*e| return e.address(),
        }
    }

    /// Any thread, also a signal handler, and as often as you like: the earliest end holds. From here on new
    /// clients are refused. Those there are hear that no more requests are taken (GOAWAY), a while later which
    /// were, and those run to their end or to the end of `grace_ns`; then their connections are closed, and what a
    /// handler does with its request fails. Returns at once; `wait` waits.
    pub fn stop(s: *Server, o: StopOptions) void {
        // Before the engine wakes its connections, so that each of them sees it.
        s.draining.store(true, .release);
        switch (s.engine) {
            inline else => |*e| e.stop(o.grace_ns),
        }
    }

    /// Until the server has stopped, because of `stop` or of the error, and no handler runs any more; with
    /// `Driver.loops` until each attached worker has `.left`, so not on the thread of one that has not. That no loop
    /// has attached yet does not end it; when it has returned none can any more, but one that still tries has to be over before
    /// `deinit`. A
    /// handler that never returns keeps it waiting: nobody can end a thread from outside. It joins threads, so it
    /// is no cancelation point of `std.Io`: `stop` ends it. One thread; again is allowed.
    pub fn wait(s: *Server) error{NetworkFailed}!void {
        switch (s.engine) {
            inline else => |*e| return e.wait(),
        }
    }

    /// Stops at once what still runs, and waits as `wait` does. Every call of `stop` on other threads has
    /// returned before, and a signal handler that calls it is removed. With `Driver.loops` nobody is inside `turn` or
    /// calls it again: a worker that has not `.left` is ended here, its clients hear of it, and its handlers are
    /// waited for, so they must be able to end without the loop.
    pub fn deinit(s: *Server) void {
        s.stop(.{ .grace_ns = 0 });
        if (s.options.driver == .loops) switch (s.engine) {
            inline else => |*e| e.dismiss(),
        };
        s.wait() catch {};
        // No handler has anything of a connection any more. Its thread may still be on the way out of the
        // job, and that touches the pool alone.
        if (s.pool) |p| p.deinit();
        switch (s.engine) {
            inline else => |*e| e.deinit(),
        }
        if (s.replay) |*r| r.seen.deinit();
        s.gpa.free(s.seats);
        s.* = undefined;
    }

    /// Any thread.
    pub fn stats(s: *const Server) Stats {
        const c = switch (s.engine) {
            inline else => |*e| e.counts(),
        };
        return .{
            .transport = c.transport,
            .connections = c.open,
            .connections_opened = c.opened,
            .requests = s.requests.load(.monotonic),
            .rejected = s.rejected.load(.monotonic),
            .rejected_address = c.rejected_address,
            .refused_address = c.refused_address,
            .running = if (s.pool) |p| p.workingCount() else 0,
            .waiting = if (s.pool) |p| p.queuedCount() else 0,
        };
    }

    /// `Dispatcher.spawn` of every connection: counts, and passes on.
    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const s: *Server = @ptrCast(@alignCast(ctx.?));
        return s.pass(&s.dispatcher, task);
    }

    fn pass(s: *Server, d: *const mux.Dispatcher, task: mux.Task) bool {
        const taken = d.spawn(d.ctx, task);
        _ = (if (taken) &s.requests else &s.rejected).fetchAdd(1, .monotonic);
        return taken;
    }

    fn spawnAt(ctx: ?*anyopaque, task: mux.Task) bool {
        const seat: *Seat = @ptrCast(@alignCast(ctx.?));
        return seat.s.pass(&seat.dispatcher, task);
    }

    fn finishedAt(ctx: ?*anyopaque) void {
        const seat: *Seat = @ptrCast(@alignCast(ctx.?));
        seat.dispatcher.finished.?(seat.dispatcher.ctx);
    }

    fn never(_: ?*anyopaque, _: mux.Task) bool {
        return false;
    }

    fn finished(ctx: ?*anyopaque) void {
        const s: *Server = @ptrCast(@alignCast(ctx.?));
        s.dispatcher.finished.?(s.dispatcher.ctx);
    }

    fn submit(ctx: ?*anyopaque, task: mux.Task) bool {
        const pool: *workerpool.WorkerPool = @ptrCast(@alignCast(ctx.?));
        pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
        return true;
    }

    fn epochSeconds(ctx: ?*anyopaque) i64 {
        const io: *const Io = @ptrCast(@alignCast(ctx.?));
        return Io.Clock.real.now(io.*).toSeconds();
    }
};

/// Tickets that brought early data, for all workers: a client may come back to any of them.
const Replay = struct {
    io: Io,
    lock: Io.Mutex = .init,
    seen: tlsresume.replay.StrikeRegister,

    fn guard(r: *Replay) tlsserver.server.ReplayGuard {
        return .{ .ctx = r, .admit = admit };
    }

    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const r: *Replay = @ptrCast(@alignCast(ctx.?));
        r.lock.lockUncancelable(r.io);
        defer r.lock.unlock(r.io);
        return r.seen.checkAndMark(ticket, now_ms) catch false;
    }
};

/// Room for every `altSvc`.
pub const alt_svc_len = "h3=\":65535\"; ma=4294967295".len;

/// The value of `alt-svc` (RFC 7838) that tells clients of HTTP/1.1 and HTTP/2 that the same host serves
/// HTTP/3 at `port`, good for `max_age_s` seconds: for `http.Server.Options.alt_svc`.
pub fn altSvc(buf: *[alt_svc_len]u8, port: u16, max_age_s: u32) []const u8 {
    return std.mem.print(buf, "h3=\":{d}\"; ma={d}", .{ port, max_age_s }) catch unreachable;
}

test altSvc {
    var buf: [alt_svc_len]u8 = undefined;
    try std.testing.expectEqualStrings("h3=\":443\"; ma=86400", altSvc(&buf, 443, 86400));
    try std.testing.expectEqualStrings("h3=\":65535\"; ma=4294967295", altSvc(&buf, 65535, std.math.maxInt(u32)));
}
