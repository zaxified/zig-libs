// SPDX-License-Identifier: MIT

//! Everything one UDP socket, or one worker's share of a port, needs around many `Connection`s,
//! without I/O: which connection a datagram is for, new clients, the answers nobody has a connection
//! for, connection IDs, tokens, the timers and the memory of all of them. Server, client or both.
//!
//! One owner and no locks; it reads no clock and owns no socket. It is made in place and never moved:
//! what its connections allocate goes through it. `now` never goes back.
//!
//! In turn: `receive` until null for each batch; then `next` until null, and for the connection it
//! names: `get`, notices, streams, events, one batch of `transmit`, then `wake` if there is more to
//! send or `hold` if the socket took no more, and `rearm`; `release` once it is finished. Then wait
//! for the socket, or until `nextTimeout`. When the socket takes datagrams again: `writable`.
//!
//! Nothing here looks at every connection, but `init`, `close` and `deinit`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const keyedhash = @import("keyedhash");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const types = @import("types.zig");
const packet = @import("packet.zig");
const connection = @import("connection.zig");
const paths = @import("connection_paths.zig");
const pool_mod = @import("pool.zig");
const routes_mod = @import("endpoint_routes.zig");
const answers = @import("endpoint_answers.zig");
const token_mod = @import("token.zig");
pub const UsedTokens = @import("used_tokens.zig").UsedTokens;
const burn = @import("burn.zig");
const KeyRing = @import("keys.zig").KeyRing;
const TimerHeap = @import("timer_heap.zig").TimerHeap;
const TransportError = @import("error_code.zig").TransportError;
const Connection = connection.Connection;
const Transmit = connection.Transmit;
const Version = connection.Version;
const Address = types.Address;
const Instant = types.Instant;
const Cid = types.Cid;
const Pool = pool_mod.Pool;
const Row = routes_mod.Row;

/// Octets `receive`, `refuse` and `retry` may put into the buffer they are given.
pub const max_reply = answers.max_len;
/// Datagrams kept of a client nobody has decided about, and how long it waits when others want its
/// place.
pub const max_waiting_datagrams = 4;
pub const waiting_time = 10 * std.time.ns_per_s;
/// A client's first Destination Connection ID is at least that long (RFC 9000 §7.2).
const min_first_cid = 8;
/// An Initial comes in a datagram of 1200 octets or more (RFC 9000 §14.1).
const min_initial = 1200;
/// A stateless reset is at least that long (RFC 9000 §10.3).
const min_reset = 21;

/// One connection of an endpoint. After `release` it names nothing, even if its place has another one.
pub const Handle = packed struct(u64) { index: u32, generation: u32 };
/// One client that waits for a decision. It is good until `accept` succeeds, `refuse`, `retry`,
/// `ignore`, or until another one took its place.
pub const WaitingId = packed struct(u64) { index: u32, generation: u32 };

/// Handshakes that have not come to an end: how many, and what they hold in memory.
pub const Load = struct { handshakes: u32, octets: u64 };

/// How a server treats an address that has not proved itself, as one value that may change while endpoints
/// run: `Config.address_check`.
pub const AddressCheck = packed struct(u64) {
    /// As `Config.retry_from.handshakes`. 0: every new client has to prove its address first.
    retry_from: u32 = 1000,
    /// As `Config.unproved_factor`. What is out of its range counts as the nearest that is not.
    unproved_factor: u8 = paths.max_factor,
    /// As `Config.retries_per_second`, for each endpoint that reads the value. No more than 16,777,215, which is
    /// far above what an endpoint gets done.
    retries_per_second: u24 = 100_000,

    pub const Shared = std.atomic.Value(AddressCheck);
};

/// What all connections of an endpoint may hold together: `Config.ceiling`. Every other bound is one of a connection, and
/// many slow clients have as many times that.
///
/// The rule: **a connection may hold an eighth of what is free**, its allowance. Free is what is neither held nor laid aside, and
/// `aside` is laid aside for each connection until it holds as much. Nobody is judged by what it does. What keeps to it:
///
/// - Writing: `streams.Config.send_conn_cap` is no more than what is left of the allowance. Past it three streams at a time may
///   hold 4 KiB each, so everybody goes on. An eighth alone would not do: a client that takes nothing keeps what it got, and some 36
///   of them would leave nothing. So from half of the ceiling on (`Shared.pressed`) a connection holds no more than what is in flight
///   and what can go soon: two congestion windows in all, as far as the peer gives credit, and `streams.ahead`.
/// - Credit: no window is raised further than the allowance above what was read, and a new client is told windows for no more. Credit
///   once given stays.
/// - Who runs over the connections reads `Shared.allowance` and `Shared.pressed`.
/// - New clients: with an allowance of `none_from` or less, or a 64th of the ceiling if that is less, they are told
///   CONNECTION_REFUSED, before anything is made for them.
/// - Closing is the last resort. What is written cannot pass the ceiling, but octets for which credit was given earlier can come at
///   once. Above the ceiling, and only down to it, connections are closed for received octets that nobody has read, those with the most
///   first and none with less than `closed_from`. Not for less than a 32nd of the ceiling, not while it goes down by itself, and not
///   when all those octets together are not enough. Memory that no connection holds (handlers whose client has gone) closes nobody.
///
/// Looked at once for each `receive` and `next`, so what one of them, or one turn, adds may be above it.
pub const Ceiling = struct {
    /// Counted against `Endpoint.inUse` and `shared` together. The tables made at the start and what the pool keeps for reuse are not
    /// in it. At least `least`.
    octets: u64,
    /// Of the application: what those hear that are closed.
    close_code: u62 = 0,
    /// For what runs over the connections: one for each endpoint, borrowed.
    shared: ?*Shared = null,

    /// One handshake needs up to 100 KB.
    pub const least = 128 << 10;
    pub const aside = 16 << 10;
    pub const none_from = 64 << 10;
    pub const closed_from = 4 << 10;
    /// Nobody is closed for less than a 32nd of the ceiling.
    pub const closes_from = 32;
    /// What grows beyond an eighth of the ceiling is closed for in 3 ms, whoever still waits for a turn.
    pub const waits_to = 8;

    pub const Shared = struct {
        /// Octets held for connections beside the endpoint. Whoever takes and gives them back adds and subtracts, on any thread. Tell
        /// each connection its part by `Connection.beside`. What no connection has said is its own counts as nobody's.
        octets: std.atomic.Value(usize) = .init(0),
        /// Not held yet: what somebody will hold in a moment, and says so before others look at the same free octets. It lowers the
        /// allowance, and has nobody asked or closed. Who allocates it or does not need it takes it out again.
        soon: std.atomic.Value(usize) = .init(0),
        /// What one connection may hold now, for others to keep to as well (`Connection.holds`). The endpoint alone writes it.
        allowance: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
        /// Hold nothing ready that the connection does not take soon. The connections that wait get a turn when it ends.
        pressed: std.atomic.Value(bool) = .init(false),
        /// More is held than the ceiling: give back whatever can be. It is weighed anew before each turn, so when some of the connections
        /// did it the others need not.
        over: std.atomic.Value(bool) = .init(false),
    };
};

/// Connection IDs of the caller's own layout, for a balancer in front of the servers that routes by
/// them (draft-ietf-quic-load-balancers). Borrowed with `ctx` by `Config`, called on the thread of the
/// endpoint. IDs of one connection must not be linkable by others (RFC 9000 §5.1): encrypting what
/// names the server is the caller's work.
pub const CidGenerator = struct {
    ctx: ?*anyopaque = null,
    /// Fills `out`, `Config.cid_len` octets, all of them. It must never give the same ID twice, also not
    /// long after the first is gone: the reset token is made of the ID alone (RFC 9000 §10.3.2). The
    /// endpoint sees only those in use now; one of these is asked for again, `cid_tries` times, and then
    /// the endpoint takes a random one (`Stats.cid_fallbacks`). That is for a broken generator: such an
    /// ID has not the caller's layout, so a balancer may send it to another server, and another worker
    /// may answer it with a stateless reset.
    make: *const fn (ctx: ?*anyopaque, out: []u8, request: Request) void,
    /// The worker that made an ID of this layout, null if none can be told. The octets are anybody's:
    /// it must cope with every one. Without it, and with several workers, `make` has to put
    /// `Request.steering_octet` first.
    workerOf: ?*const fn (ctx: ?*anyopaque, cid: []const u8) ?u8 = null,

    pub const Request = struct {
        /// `Config.worker`.
        worker: u8,
        /// The first octet of an ID as the endpoint would make it: `worker ^ cid_mask`.
        steering_octet: u8,
        /// `Config.cid_len` fresh octets of the endpoint's generator.
        random: []const u8,
    };
};

/// How often a generator is asked for an ID that nobody has.
pub const cid_tries = 8;

/// Borrowed with everything in it until `deinit`.
pub const Config = struct {
    /// What a connection gets that is accepted or begun without its own.
    connection: *const connection.Config,
    /// False: an endpoint that only calls `connect`. It knows no new clients.
    server: bool,
    /// What a server speaks, 1 to 4 of them. Others are answered with this list.
    versions: []const Version = &.{ .v1, .v2 },
    /// Connections at once, clients that wait included. The tables for them, 258 octets each at
    /// most, are allocated at the start. A `ceiling` may be reached before: an idle one counts there with its state and
    /// `Ceiling.aside`, so some 2,700 have a place for each 64 MiB, and fewer with what runs over them.
    max_connections: u32 = 10_000,
    max_waiting: u16 = 64,
    /// Server: from here on a client has to prove its address with a Retry, or earlier: when handshakes
    /// have half of the places of `max_connections` that finished ones leave, or half of those of `drop_from`, so no number here
    /// means never. 0 handshakes: always, which costs
    /// each new client a round trip. One that brings a token of an earlier visit (NEW_TOKEN) is spared, and has the
    /// limit of `unproved_factor` like any that proved nothing. The octets are a limit for
    /// 0-RTT data: a packet of it for a handshake not yet finished is dropped, and its client sends it
    /// again, when handshakes could then hold more than that. It is asked for the worst a packet can do,
    /// some 770,000 octets, and also for those that came before their ClientHello, up to four, so a small
    /// limit here takes no 0-RTT at all.
    retry_from: Load = .{ .handshakes = 1000, .octets = 32 << 20 },
    /// Server: `connection.Options.unproved_factor` of each client: how many times what came from an address goes
    /// there before it is proved, 1 to 3.
    unproved_factor: u8 = paths.max_factor,
    /// Server: then `retry_from.handshakes`, `unproved_factor` and `retries_per_second` are those of this value and not
    /// the ones of this configuration. It is read once for each `receive`, so its owner may store another one at any time, on any
    /// thread, for all endpoints that share it. Clients that are in keep what they came in with.
    address_check: ?*const AddressCheck.Shared = null,
    /// Server: a memory of the NEW_TOKEN tokens that were shown, the same one for all endpoints of the process. With
    /// it the first use of a token given out with it proves where the client is: no limit of `unproved_factor`, so a
    /// first flight of more than three datagrams goes out at once (RFC 9000 §8.1.4). What is proved is what a token
    /// names, the client's host: its IPv4 address or the /64 of its IPv6 address, at any port. A Retry proves address
    /// and port. Any later use, a token of another process or of a server without one, and a first use for which the
    /// memory has no room spare the Retry and nothing more, as without it. Null: no token lifts the limit.
    used_tokens: ?*const UsedTokens = null,
    /// Server: from here on new clients are not answered at all. Those under way go on, so both limits
    /// may be passed by what they still need: SPEC.md, "What handshakes hold".
    drop_from: Load = .{ .handshakes = 4000, .octets = 128 << 20 },
    /// Server: what the clients of one host may have of the handshakes under way, those that wait for `accept`
    /// included. A host is an IPv4 address, or the /64 of an IPv6 one, at any port. From here on its new clients are
    /// not answered, as past `drop_from`, and what is left of `drop_from` stays the others'. Counted are the clients
    /// whose Initial brought a token, of a Retry or of an earlier visit: an address that proved nothing can be
    /// forged, so a count of those would let anybody use up the share of somebody else's host; their bound is
    /// `retry_from`. Null: a quarter of `drop_from`, one handshake at least. 0 handshakes: no share for one host.
    /// Clients behind one address share it: give more where many come through one gateway.
    handshakes_per_address: ?Load = null,
    /// What all connections may hold together. Null: nothing but the bounds of each. `connect` is not held back by it.
    ceiling: ?Ceiling = null,
    /// Octets of a connection ID of ours, 8 to 20. An endpoint without `server` may take 0: then it
    /// has one connection to each server address at most.
    cid_len: u8 = 8,
    /// Which of `workers` this endpoint is. With more than one, the first octet of every connection
    /// ID is `worker ^ cid_mask`, so that the socket it arrives at can be chosen by it. The number of
    /// workers and the mask are those of the whole group; draw the mask at random for each process.
    worker: u8 = 0,
    workers: u16 = 1,
    cid_mask: u8 = 0,
    /// Null, the default: connection IDs are random, the worker in the first octet. Needs `cid_len` 8
    /// or more.
    cid_generator: ?CidGenerator = null,
    keys: Keys = .{},
    /// Seconds since 1970 at `Instant` 0: tokens outlive a process. When it is wrong, clients that
    /// bring one are asked again or get a Retry, and nothing else.
    unix_at_zero: i64,
    /// Version Negotiation, stateless resets and refusals, so many of each in a second; the next
    /// ones stay unsaid. 0: none.
    answers_per_second: u32 = 100,
    /// Of each of those kinds, how many go to one host in a second: an IPv4 address, or the /64 of an IPv6 one, at
    /// any port. What a host asks for above that stays unsaid and is not taken from what the others may have, so
    /// one that sends junk without end does not use up the resets and Version Negotiations of everybody else. A
    /// second's worth may go at once: after a restart a host with many connections needs a reset for each. Null:
    /// a quarter of `answers_per_second`, one at least. 0: no limit for one host. Retries are not counted: clients
    /// behind one address share it, and a client that gets no Retry has no other way in.
    answers_per_address: ?u32 = null,
    /// Retries. Far more, because a client that gets none has no other way in, and in a flood of first packets it shares
    /// this number with them. The default is above what one worker gets done (some 50,000 a second), so its time is the
    /// bound; a Retry is never longer than what it answers. Lower it where that time is needed for something else.
    retries_per_second: u32 = 100_000,
    /// With several workers: Initials of unknown clients that are tried with the keys of a new one,
    /// because their connection ID names another worker, so many in a second. The next ones count as
    /// new clients untried. 0: none is tried, and a handshake whose packets begin to arrive at another
    /// worker may fail.
    trials_per_second: u32 = 2000,
    /// Memory of ended connections that is kept for new ones.
    spare_connections: u16 = 64,
    pool: Pool.Options = .{},

    pub const Keys = struct {
        /// For the tokens of Retry and NEW_TOKEN; the same on every host of a service. Needed with more
        /// than one worker, because a client may come back from the Retry of one to another. Without
        /// one a key is drawn, and tokens end with the endpoint.
        token: ?*const token_mod.Key = null,
        /// The key `token` replaced, for as long as its tokens are to be taken: a day.
        token_before: ?*const token_mod.Key = null,
        /// For stateless resets. Without one a key is drawn, and after a restart peers find out by
        /// their timers that their connections are gone. Endpoints may share it only if every datagram with the
        /// ID of a living connection reaches the endpoint that has it, whoever sends it: so never with addresses or
        /// ports of their own, or anybody who sees the ID can have it reset (RFC 9000 §21.11).
        reset: ?*const token_mod.Key = null,
    };

    pub fn check(c: *const Config) error{InvalidConfig}!void {
        try c.connection.check();
        if (c.max_connections == 0 or c.max_connections > 1 << 24 or
            c.unproved_factor == 0 or c.unproved_factor > paths.max_factor or
            c.workers == 0 or c.workers > 256 or c.worker >= c.workers or
            (c.keys.token == null and (c.workers != 1 or c.keys.token_before != null)) or
            @max(c.answers_per_second, c.answers_per_address orelse 0, c.retries_per_second, c.trials_per_second) > std.time.ns_per_s) return error.InvalidConfig;
        if (c.cid_len > types.max_cid_len or c.cid_len < 8) {
            if (c.cid_len != 0 or c.server or c.workers != 1) return error.InvalidConfig;
        }
        if (c.cid_generator != null and c.cid_len == 0) return error.InvalidConfig;
        if (c.ceiling) |x| if (x.octets < Ceiling.least) return error.InvalidConfig;
        if (c.server and (c.versions.len == 0 or c.versions.len > connection.max_versions or c.max_waiting == 0 or
            // A datagram of a client is kept in one chunk.
            c.pool.chunk_size < c.connection.max_datagram)) return error.InvalidConfig;
    }
};

/// What came with one system call: `bytes` from one address, datagrams of `segment_size` octets of
/// which the last may be shorter (a GRO batch), or with 0 a single one. They are decrypted in place.
pub const Batch = struct {
    local: Address,
    remote: Address,
    ecn: types.Ecn = .not_ect,
    bytes: []u8,
    segment_size: usize = 0,
    /// From another worker of this process, as its `Outcome.other_worker` had it; never set for what a
    /// socket gave. Such a datagram is for a connection that is here, or for nobody.
    handed: bool = false,
    /// Octets `receive` has dealt with.
    at: usize = 0,

    fn take(b: *Batch) ?connection.Datagram {
        if (b.at >= b.bytes.len) return null;
        const left = b.bytes[b.at..];
        const n = if (b.segment_size == 0) left.len else @min(left.len, b.segment_size);
        b.at += n;
        return .{ .local = b.local, .remote = b.remote, .ecn = b.ecn, .bytes = left[0..n] };
    }
};

pub const Outcome = union(enum) {
    /// A new client. Decide now or later: `accept`, `refuse`, `retry` or `ignore`.
    incoming: WaitingId,
    /// To be sent, from the buffer given. When the socket is full, lost like any datagram.
    reply: Transmit,
    /// For `receive` of the endpoint with this `Config.worker`, as it is but for `bytes`, which may be a
    /// copy elsewhere. That one never passes it on. If the worker is no more, drop it.
    other_worker: struct { worker: u8, batch: Batch },
};

/// What is known of a client before anything is made for it. Its server name is not: that would take
/// its keys and a parser for its ClientHello.
pub const Incoming = struct {
    local: Address,
    remote: Address,
    version: Version,
    /// Has it shown that it receives at `remote`? `retry`: it came back from a Retry. `new_token`: it brought the
    /// token of an earlier visit, which whoever saw it can bring again: it is spared the Retry, and its address is not
    /// proved. `fresh_token`: such a token, shown for the first time (`Config.used_tokens`): its host is proved, which
    /// lifts the limit as a Retry does.
    validated: Validated,
    came: Instant,
    /// The connection IDs of its Initial.
    dcid: Cid,
    scid: Cid,
    /// What its first Initial was addressed to, before a Retry.
    original_dcid: Cid,

    pub const Validated = enum {
        no,
        retry,
        new_token,
        fresh_token,

        /// Its address counts as proved from the first packet on.
        pub fn proved(v: Validated) bool {
            return v == .retry or v == .fresh_token;
        }
    };
};

pub const Accept = struct {
    tls: *const tlsserver.Config,
    /// Null: `Config.connection`.
    config: ?*const connection.Config = null,
};

pub const AcceptError = error{
    /// Another one has taken its place, or the endpoint closes.
    Gone,
    OutOfMemory,
    InvalidConfig,
    /// The handshakes under way hold all the memory they may: `Config.drop_from`.
    TooMany,
    /// Nothing that came from it was an Initial packet with an octet of a ClientHello. It is forgotten, and
    /// nothing is said to it.
    Junk,
};

pub const Connect = struct {
    local: Address,
    remote: Address,
    tls: *const tlsclient.quic.Options,
    config: ?*const connection.Config = null,
    version: Version = .v1,
    /// As `connection.Options.given_up`.
    given_up: ?Version = null,
    /// From `Notice.new_token` of an earlier connection to this server; the owner keeps them. One
    /// token for one connection, or somebody who watches can tell that they are the same client's.
    token: []const u8 = "",
};

pub const ConnectError = error{
    OutOfMemory,
    InvalidConfig,
    /// `Config.max_connections`.
    TooMany,
    /// Without connection IDs: there is a connection to this address.
    AddressInUse,
    Closing,
};

pub const Stats = struct {
    /// Now.
    connections: u32 = 0,
    waiting: u32 = 0,
    half_open: Load = .{ .handshakes = 0, .octets = 0 },
    /// With `Config.ceiling`: octets held at the last `receive` or `next`, `Ceiling.Shared.octets` among them.
    memory_held: u64 = 0,
    /// Since `init`.
    datagrams: u64 = 0,
    accepted: u64 = 0,
    connected: u64 = 0,
    /// Among the accepted: those whose handshake came to an end, those that brought the token of a
    /// NEW_TOKEN frame of ours (of another connection), and those that came back from a Retry, which proved
    /// their address. `retries` says how many were asked to.
    established: u64 = 0,
    token_clients: u64 = 0,
    retry_clients: u64 = 0,
    /// Initials whose token was shown for the first time and so proved their address (`Config.used_tokens`).
    fresh_tokens: u64 = 0,
    /// From addresses that proved nothing, for no connection that is here, and what they were answered (`retries`,
    /// `negotiations`, `resets`, `refusals`): UDP payload, and with an `unproved_factor` below 3 the headers of IP and UDP too,
    /// as the limit counts. The connections count their own: `connection.Stats` has the same two. Together the second is never
    /// more than `unproved_factor` times the first.
    unproved_octets_received: u64 = 0,
    unproved_octets_sent: u64 = 0,
    /// `accept` found nothing in what had come.
    junk: u64 = 0,
    /// Datagrams for another worker.
    handed_over: u64 = 0,
    /// Datagrams from another worker for no connection that is here.
    dropped_handed: u64 = 0,
    /// `Config.cid_generator` gave `cid_tries` IDs in a row that were taken; a random one was used.
    cid_fallbacks: u64 = 0,
    /// Initials tried with the keys of a new client, `Config.trials_per_second`, and those there was no
    /// trial left for.
    trials: u64 = 0,
    untried: u64 = 0,
    /// Answers sent, by kind.
    retries: u64 = 0,
    negotiations: u64 = 0,
    resets: u64 = 0,
    refusals: u64 = 0,
    /// Among the refusals: for the token of a Retry that was not good.
    bad_tokens: u64 = 0,
    /// Answers the rate did not allow.
    unsaid: u64 = 0,
    /// Among them: those the rate of their kind had room for and the share of one host had not
    /// (`Config.answers_per_address`).
    unsaid_address: u64 = 0,
    /// Datagrams without a header that could be read, or from port 0.
    dropped_malformed: u64 = 0,
    /// Datagrams of no connection that are not answered.
    dropped_unknown: u64 = 0,
    /// New clients there was no place for.
    dropped_full: u64 = 0,
    /// Those of `dropped_full` that were dropped because their host had its share of the handshakes under way
    /// (`Config.handshakes_per_address`).
    dropped_address: u64 = 0,
    /// First datagrams of new clients turned away because of `Config.ceiling`, also those that `answers_per_second` left without an
    /// answer, and connections closed for it.
    memory_refused: u64 = 0,
    memory_closed: u64 = 0,
    /// More datagrams of a client that waits than are kept, or no memory for them.
    dropped_waiting: u64 = 0,
    /// 0-RTT packets for a handshake under way that `Config.retry_from` had no room for.
    dropped_early: u64 = 0,
    /// The sums of all connections that were released.
    ended: connection.Stats = .{},
};

/// So many a second, a tenth of them at once; for one host (`Config.answers_per_address`) a second's worth at once.
const Bucket = struct {
    /// When the last one allowed is paid for.
    paid: Instant = 0,

    fn take(b: *Bucket, now: Instant, per_second: u32) bool {
        return b.takeOf(now, per_second, @max(1, per_second / 10));
    }

    /// `at_once`: how many may go at the same instant, one or more.
    fn takeOf(b: *Bucket, now: Instant, per_second: u32, at_once: u32) bool {
        if (!b.has(now, per_second, at_once)) return false;
        b.paid = @max(b.paid, now) +| std.time.ns_per_s / per_second;
        return true;
    }

    /// Whether `takeOf` would give one now. Takes nothing.
    fn has(b: *const Bucket, now: Instant, per_second: u32, at_once: u32) bool {
        if (per_second == 0) return false;
        const each = std.time.ns_per_s / per_second;
        return @max(b.paid, now) - now <= @as(u64, at_once) * each - each;
    }
};

/// The kinds of answer that `Config.answers_per_second` and `Config.answers_per_address` count, each by itself.
const Answer = enum(u8) { negotiation, reset, refusal };

/// The caller's allocator, and how much of it connections and the pool hold.
const Counting = struct {
    child: Allocator,
    live: usize = 0,
    calls: u64 = 0,

    pub fn allocator(c: *Counting) Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawAlloc(len, a, ra) orelse return null;
        c.live += len;
        c.calls += 1;
        return p;
    }

    fn resize(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!c.child.rawResize(mem, a, len, ra)) return false;
        c.live = c.live - mem.len + len;
        return true;
    }

    fn remap(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawRemap(mem, a, len, ra) orelse return null;
        c.live = c.live - mem.len + len;
        return p;
    }

    fn free(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.live -= mem.len;
        c.child.rawFree(mem, a, ra);
    }
};

const none = std.math.maxInt(u32);

/// A connection's place. What it is found by lies in `Connection`, but for its connection IDs, which
/// lie in `Endpoint.cids`.
const Slot = struct {
    c: ?*Connection = null,
    generation: u32 = 0,
    /// Neighbours in the list it is in; of a free slot `next` is the next free one.
    next: u32 = none,
    prev: u32 = none,
    list: enum(u8) { none, ready, held } = .none,
    /// Counted in `Endpoint.half_open`: a server's handshake that has not come to its end.
    half_open: bool = false,
    /// Which rows of the table it has, by `Row`, and their hashes.
    rows: u8 = 0,
    hashes: [8]u32 = undefined,
    /// The connection ID of the peer whose reset token was looked at last.
    peer_seq: u64 = no_seq,
    /// `Connection.paths_changed` as it was then.
    paths_seen: u32 = 0,
    /// While `half_open`: what it holds.
    octets: i64 = 0,
    /// While `half_open`: it is counted at its host (`Endpoint.host_loads`), in these places.
    counted: bool = false,
    places: [2]u16 = undefined,
    /// Closed for the ceiling: about what will come back once it is gone.
    going: u64 = 0,
    /// With `Config.ceiling`: what is laid aside for it.
    aside: u32 = 0,
    /// How soon it goes, among those of one pass. 0: not at all.
    rank: u8 = 0,
};
const no_seq = std.math.maxInt(u64);

const List = struct { first: u32 = none, last: u32 = none };

const Waiting = struct {
    generation: u32 = 0,
    used: bool = false,
    /// In the order they came; of a free one `next` is the next free one.
    next: u32 = none,
    prev: u32 = none,
    hash: u32 = undefined,
    incoming: Incoming = undefined,
    factor: u8 = undefined,
    count: u8 = 0,
    /// It is counted at its host (`Endpoint.host_loads`), in these places.
    counted: bool = false,
    places: [2]u16 = undefined,
    kept: [max_waiting_datagrams]struct { chunk: [*]u8, len: u32, weight: u32, ecn: types.Ecn } = undefined,
};

const Spare = struct { next: ?*Spare };

pub const Endpoint = struct {
    gpa: Allocator,
    count: Counting,
    cfg: *const Config,
    pool: Pool,
    /// For connection IDs, seeds and nonces.
    csprng: std.Random.DefaultCsprng,
    /// Drawn, where the caller gave none.
    own_token: token_mod.Key,
    own_reset: token_mod.Key,

    routes: routes_mod.Routes,
    timers: TimerHeap,
    slots: []Slot,
    /// `max_own` of `cid_len` octets for each slot.
    cids: []u8,
    free: u32,
    used: u32 = 0,
    ready: List = .{},
    held: List = .{},
    /// The socket took no more; those held wait for `writable`.
    blocked: bool = false,
    spares: ?*Spare = null,
    spare_count: u32 = 0,

    waiting: []Waiting,
    waiting_free: u32,
    line: List = .{},
    waiting_count: u32 = 0,

    half_open: Load = .{ .handshakes = 0, .octets = 0 },
    /// The half-open connection `get` gave out last, and what was in use then.
    measured: u32 = none,
    seen: usize = 0,
    /// Of `Config.address_check`, or of the two fields it stands for, as it was at the last `receive`.
    check: AddressCheck = .{},

    /// By `Config.ceiling`, as `weigh` found it: no new clients.
    crowded: bool = false,
    /// The sum of `Slot.aside`.
    aside: u64 = 0,
    /// The sum of `Slot.going`.
    going: u64 = 0,
    /// After a pass that did not find enough to close: not again before.
    shed_from: Instant = 0,
    /// The least that was too much since the ceiling was passed, when that was, how long the worker was there since, the last of those that
    /// waited for a turn then and have not had it, when it was looked at last, and when to look again whether it is less.
    excess_least: u64 = std.math.maxInt(u64),
    excess_at: Instant = 0,
    excess_for: u64 = 0,
    excess_last: u32 = none,
    excess_seen: Instant = 0,
    shed_again: ?Instant = null,
    /// Since the ceiling was passed, owners were asked for what they can give back: the last of them that has not had its turn.
    asked: bool = false,
    asked_last: u32 = none,

    close_by: ?Instant = null,
    /// `next` was asked after `close_by`: `nextTimeout` names it no more.
    close_told: bool = false,
    negotiations: Bucket = .{},
    resets: Bucket = .{},
    refusals: Bucket = .{},
    retries: Bucket = .{},
    trying: Bucket = .{},
    /// What single hosts were answered, `Config.answers_per_address`: a host has one place for each kind of answer,
    /// found by the hash that the routes are keyed with and never looked for further. Two hosts that fall into
    /// one place share it, which the key keeps from being arranged; nothing is stored of a host but that time.
    hosts: [hosts_len]Bucket = @splat(.{}),
    /// What single hosts have of the handshakes under way, `Config.handshakes_per_address`: a host has a place in
    /// each of the two rows, found by the routes' keyed hash of the host, and what it has is the smaller of the two
    /// places. Others that fall into one of them are counted there too, so a host is held to less than its share
    /// only when in both rows it meets hosts that have much, which the key keeps from being arranged. Nothing is
    /// stored of a host but these sums.
    host_loads: [2][host_loads_len]Load = @splat(@splat(.{ .handshakes = 0, .octets = 0 })),
    counters: Stats = .{},

    const max_own = 4;
    /// A power of two. 4 KiB in the endpoint, allocated with it.
    pub const hosts_len = 512;
    /// A power of two. 16 KiB in the endpoint, allocated with it.
    pub const host_loads_len = 512;
    /// What `Routes.ofHost` is asked with for `host_loads`: none of `Answer`.
    const host_load_kind = 0x80;

    /// Everything the endpoint itself needs is allocated here, for `max_connections`. `seed` is 32
    /// octets from `io.randomSecure`, used for nothing else; it is not kept.
    pub fn init(e: *Endpoint, gpa: Allocator, cfg: *const Config, seed: *const [32]u8) error{ OutOfMemory, InvalidConfig }!void {
        try cfg.check();
        const n = cfg.max_connections;
        const waiting_n: u32 = if (cfg.server) cfg.max_waiting else 0;
        const slots = try gpa.alloc(Slot, n);
        errdefer gpa.free(slots);
        const cids = try gpa.alloc(u8, @as(usize, n) * max_own * cfg.cid_len);
        errdefer gpa.free(cids);
        const waiting = try gpa.alloc(Waiting, waiting_n);
        errdefer gpa.free(waiting);
        var timers: TimerHeap = try .init(gpa, n);
        errdefer timers.deinit(gpa);
        // Its connection IDs, how the client began, the reset token of the peer, and the same from the address before.
        const each: usize = if (cfg.cid_len == 0) 2 else if (cfg.server) max_own + 3 else max_own + 1;
        e.* = .{
            .gpa = gpa,
            .count = .{ .child = gpa },
            .cfg = cfg,
            .pool = undefined,
            .csprng = undefined,
            .own_token = undefined,
            .own_reset = undefined,
            .routes = undefined,
            .timers = timers,
            .slots = slots,
            .cids = cids,
            .free = 0,
            .waiting = waiting,
            .waiting_free = if (waiting_n == 0) none else 0,
        };
        burn.run(burn.draw_burn, void, plant, .{ e, seed });
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(&e.csprng));
        var key: keyedhash.Key = undefined;
        defer std.crypto.secureZero(u8, &key.bytes);
        e.draw(&key.bytes);
        try e.routes.init(gpa, @as(usize, n) * each + waiting_n, &key);
        e.draw(&e.own_token);
        e.draw(&e.own_reset);
        e.pool = .init(e.count.allocator(), cfg.pool);
        for (slots, 1..) |*s, i| s.* = .{ .next = if (i == n) none else @intCast(i) };
        for (waiting, 1..) |*w, i| w.* = .{ .next = if (i == waiting_n) none else @intCast(i) };
    }

    /// Whatever is left goes without a word to its peer. Every key of the endpoint is wiped.
    pub fn deinit(e: *Endpoint) void {
        for (e.slots, 0..) |*s, i| if (s.c != null) e.drop(@intCast(i));
        while (e.line.first != none) e.forget(e.line.first);
        while (e.spares) |s| {
            e.spares = s.next;
            e.count.allocator().destroy(@as(*Connection, @ptrCast(@alignCast(s))));
        }
        e.pool.deinit();
        std.debug.assert(e.count.live == 0);
        e.routes.deinit(e.gpa);
        e.timers.deinit(e.gpa);
        e.gpa.free(e.slots);
        e.gpa.free(e.cids);
        e.gpa.free(e.waiting);
        std.crypto.secureZero(u8, std.mem.asBytes(&e.csprng));
        std.crypto.secureZero(u8, &e.own_token);
        std.crypto.secureZero(u8, &e.own_reset);
        e.* = undefined;
    }

    // ── what comes in ───────────────────────────────────────────────────────

    /// Gives each datagram of `batch` to its connection, which then has a turn (`next`). Stops where
    /// something is to be done by the caller; ask again with the same batch until null. What is
    /// dropped shows in `stats` only.
    pub fn receive(e: *Endpoint, now: Instant, batch: *Batch, reply: *[max_reply]u8) ?Outcome {
        e.settle();
        e.check = if (e.cfg.address_check) |x| x.load(.monotonic) else .{
            .retry_from = e.cfg.retry_from.handshakes,
            .unproved_factor = e.cfg.unproved_factor,
            .retries_per_second = std.math.lossyCast(u24, e.cfg.retries_per_second),
        };
        e.check.unproved_factor = std.math.clamp(e.check.unproved_factor, 1, paths.max_factor);
        e.weigh(now);
        while (batch.take()) |d| {
            e.counters.datagrams += 1;
            if (d.remote.getPort() == 0) {
                e.counters.dropped_malformed += 1;
                continue;
            }
            const o = if (d.bytes[0] & 0x80 == 0) e.short(now, &d, batch.handed, reply) else e.long(now, &d, batch.handed, reply);
            if (o) |x| return x;
        }
        return null;
    }

    /// In this order: our connection IDs, or without any the peer's address; the reset token of a
    /// peer, before the worker, because the octet that names one is random in a reset; another worker;
    /// and nobody's, which is answered with a reset.
    fn short(e: *Endpoint, now: Instant, d: *const connection.Datagram, handed: bool, reply: *[max_reply]u8) ?Outcome {
        const n = e.cfg.cid_len;
        if (d.bytes.len < 1 + @as(usize, n)) {
            e.counters.unproved_octets_received += e.weight(d);
            e.counters.dropped_malformed += 1;
            return null;
        }
        const dcid = d.bytes[1..][0..n];
        if (e.findOwn(dcid, &d.remote)) |i| return e.feed(now, i, d);
        if (d.bytes.len >= min_reset) {
            const tail = d.bytes[d.bytes.len - 16 ..][0..16];
            if (e.findReset(e.routes.ofReset(tail, &d.remote), tail, &d.remote)) |i| return e.feed(now, i, d);
        }
        if (!handed) if (e.otherWorker(dcid)) |w| return e.handOver(w, d);
        e.counters.unproved_octets_received += e.weight(d);
        // Without the fixed bit it may be another protocol on this port, but not where peers were told that they may clear it.
        if (n == 0 or d.bytes.len < answers.reset_cause or (d.bytes[0] & 0x40 == 0 and !e.cfg.connection.grease)) {
            e.counters.dropped_unknown += 1;
            return null;
        }
        return e.gone(now, d, dcid, reply);
    }

    /// Tells the sender that the connection with our ID `dcid` is no more. `d` has `reset_cause` octets or more.
    fn gone(e: *Endpoint, now: Instant, d: *const connection.Datagram, dcid: []const u8, reply: *[max_reply]u8) ?Outcome {
        if (!e.answerAllowed(.reset, &d.remote, now)) return null;
        var token: [16]u8 = undefined;
        token_mod.reset(&token, e.resetKey(), dcid);
        var noise: [answers.reset_most]u8 = undefined;
        e.draw(&noise);
        e.counters.resets += 1;
        return e.answer(d.local, d.remote, answers.reset(reply, &token, &noise));
    }

    fn long(e: *Endpoint, now: Instant, d: *const connection.Datagram, handed: bool, reply: *[max_reply]u8) ?Outcome {
        // Taken back below where it is a connection's here or at another worker, which counts it.
        e.counters.unproved_octets_received += e.weight(d);
        const h = Invariant.read(d.bytes) orelse {
            e.counters.dropped_malformed += 1;
            return null;
        };
        if (h.dcid.len == e.cfg.cid_len) if (e.findOwn(h.dcid, &d.remote)) |i| {
            e.counters.unproved_octets_received -= e.weight(d);
            return e.feed(now, i, d);
        };
        // A client that is through sends nothing but Handshake packets until it hears that its server is too (RFC 9002 §6.2.1).
        // When that server gave up before, silence would cost it its whole idle timeout, and it has the reset token.
        const named = h.dcid.len != 0 and h.dcid.len == e.cfg.cid_len and d.bytes.len >= answers.reset_cause;
        // Nobody new comes in this way, and nobody else is answered.
        if (handed) {
            const p = packet.parse(d.bytes, .{ .short_dcid_len = e.cfg.cid_len, .grease_bit = e.cfg.connection.grease }) catch null;
            if (e.cfg.server and p != null and p.? == .handshake and named) return e.gone(now, d, h.dcid, reply);
            e.counters.dropped_handed += 1;
            return null;
        }
        // Version Negotiation of somebody we have not asked is never answered (RFC 9000 §6.1).
        if (!e.cfg.server or h.version == 0) {
            e.counters.dropped_unknown += 1;
            return null;
        }
        const version = Version.fromWire(h.version);
        if (version == null or std.mem.findScalar(Version, e.cfg.versions, version.?) == null) {
            if (d.bytes.len < min_initial) {
                e.counters.dropped_unknown += 1;
                return null;
            }
            if (!e.answerAllowed(.negotiation, &d.remote, now)) return null;
            e.counters.negotiations += 1;
            return e.answer(d.local, d.remote, answers.versionNegotiation(reply, h.dcid, h.scid, h.version, e.cfg.versions, e.random()));
        }
        const p = packet.parse(d.bytes, .{ .short_dcid_len = e.cfg.cid_len, .grease_bit = e.cfg.connection.grease }) catch {
            e.counters.dropped_malformed += 1;
            return null;
        };
        switch (p) {
            .initial, .zero_rtt => {
                const hash = e.routes.ofFirst(h.dcid, &d.remote);
                if (e.findFirst(hash, h.dcid, &d.remote)) |ref| switch (ref.row) {
                    .waiting => {
                        const w = &e.waiting[ref.slot];
                        if (w.incoming.validated.proved()) e.counters.unproved_octets_received -= e.weight(d);
                        e.keep(w, d);
                        return null;
                    },
                    else => {
                        e.counters.unproved_octets_received -= e.weight(d);
                        return e.feed(now, ref.slot, d);
                    },
                };
                if (p == .initial) {
                    if (e.otherWorker(h.dcid)) |w| if (e.followsAnswer(now, d, &p.initial)) {
                        e.counters.unproved_octets_received -= e.weight(d);
                        return e.handOver(w, d);
                    };
                    return e.firstContact(now, hash, d, &p.initial, reply);
                }
            },
            // It is addressed to a connection ID that a server made, so the octet means something.
            .handshake => {
                if (e.otherWorker(h.dcid)) |w| {
                    e.counters.unproved_octets_received -= e.weight(d);
                    return e.handOver(w, d);
                }
                if (named) return e.gone(now, d, h.dcid, reply);
            },
            else => {},
        }
        e.counters.dropped_unknown += 1;
        return null;
    }

    /// An Initial nobody here knows, whose connection ID names another worker. Made up by a new client,
    /// or by that worker for one that now arrives here? The keys tell: they come from the connection ID
    /// the client made up, or from that of a Retry, so only as long as it uses that one do they fit.
    fn followsAnswer(e: *Endpoint, now: Instant, d: *const connection.Datagram, p: *const packet.Long) bool {
        if (d.bytes.len < min_initial or p.bytes.len > e.pool.chunk_size) return false;
        const copy = if (e.trying.take(now, e.cfg.trials_per_second)) e.pool.get() catch null else null;
        const to = copy orelse {
            e.counters.untried += 1;
            return false;
        };
        defer e.pool.put(to, p.bytes.len);
        e.counters.trials += 1;
        @memcpy(to[0..p.bytes.len], p.bytes);
        return !KeyRing.opensAlone(p.version, p.dcid, to[0..p.bytes.len], p.pn_offset);
    }

    fn handOver(e: *Endpoint, worker: u8, d: *const connection.Datagram) Outcome {
        e.counters.handed_over += 1;
        return .{ .other_worker = .{ .worker = worker, .batch = .{ .local = d.local, .remote = d.remote, .ecn = d.ecn, .bytes = d.bytes, .handed = true } } };
    }

    fn feed(e: *Endpoint, now: Instant, i: u32, d: *const connection.Datagram) ?Outcome {
        const s = &e.slots[i];
        const half = s.half_open;
        const before = if (half) e.inUse() else 0;
        if (half) e.feedHalfOpen(s.c.?, now, e.half_open.octets, d) else s.c.?.receive(now, d.*);
        e.identify(i);
        if (half) e.charge(i, before);
        e.push(i);
        return null;
    }

    /// Most a 0-RTT packet of `len` octets makes a connection allocate: a stream and its first chunk
    /// for each STREAM frame of four octets.
    pub fn earlyRoom(e: *const Endpoint, len: usize) u64 {
        return (len / 4 + 1) * (@as(u64, e.pool.chunk_size) + 512);
    }

    /// A datagram for a connection whose handshake is not over. Its 0-RTT is taken only if handshakes, which
    /// hold `held`, then stay under the limit whatever is in it. What waits in the connection for its keys
    /// counts as well: the datagram that brings them has all of it processed.
    fn feedHalfOpen(e: *Endpoint, c: *Connection, now: Instant, held: u64, d: *const connection.Datagram) void {
        var room: u64 = 0;
        for (c.kept[0..c.kept_count]) |*k| if (k.level == .early) {
            room += e.earlyRoom(k.len);
        };
        // As the connection will read it.
        var w: packet.Walker = .init(d.bytes, .{ .short_dcid_len = c.local_ids.len, .grease_bit = c.config.grease });
        while (w.next()) |p| if (p == .zero_rtt) {
            room += e.earlyRoom(p.zero_rtt.bytes.len);
        };
        const dropped = c.stats.dropped_early;
        c.refuse_early = held +| room > e.retryOctets();
        c.receive(now, d.*);
        c.refuse_early = false;
        e.counters.dropped_early += c.stats.dropped_early - dropped;
    }

    /// The part of a long header that is the same in every version (RFC 8999 §5.1).
    const Invariant = struct {
        version: u32,
        dcid: []const u8,
        scid: []const u8,

        fn read(bytes: []const u8) ?Invariant {
            if (bytes.len < 7) return null;
            const dcid_len: usize = bytes[5];
            if (bytes.len < 7 + dcid_len) return null;
            const scid_len: usize = bytes[6 + dcid_len];
            if (bytes.len < 7 + dcid_len + scid_len) return null;
            return .{
                .version = std.mem.readInt(u32, bytes[1..5], .big),
                .dcid = bytes[6..][0..dcid_len],
                .scid = bytes[7 + dcid_len ..][0..scid_len],
            };
        }
    };

    // ── names ───────────────────────────────────────────────────────────────

    fn cidAt(e: *const Endpoint, i: u32, k: usize) []u8 {
        const n: usize = e.cfg.cid_len;
        return e.cids[(@as(usize, i) * max_own + k) * n ..][0..n];
    }

    /// The connection a connection ID of our length names, or without connection IDs the address.
    fn findOwn(e: *const Endpoint, dcid: []const u8, remote: *const Address) ?u32 {
        return if (dcid.len == 0) e.findAddress(remote) else e.findCid(dcid);
    }

    pub fn findCid(e: *const Endpoint, dcid: []const u8) ?u32 {
        var it = e.routes.search(e.routes.ofCid(dcid));
        while (it.next()) |r| switch (r.row) {
            .own0, .own1, .own2, .own3 => {
                keyedhash.countCompare();
                if (std.mem.eql(u8, e.cidAt(r.slot, @backingInt(r.row)), dcid)) return r.slot;
            },
            else => {},
        };
        return null;
    }

    fn findAddress(e: *const Endpoint, remote: *const Address) ?u32 {
        var it = e.routes.search(e.routes.ofAddress(remote));
        while (it.next()) |r| if (r.row == .address) {
            keyedhash.countCompare();
            if (e.slots[r.slot].c.?.path.remote.eql(remote)) return r.slot;
        };
        return null;
    }

    fn findFirst(e: *const Endpoint, hash: u32, dcid: []const u8, remote: *const Address) ?routes_mod.Ref {
        var it = e.routes.search(hash);
        while (it.next()) |r| {
            const name: *const Cid, const from: *const Address = switch (r.row) {
                .first => blk: {
                    const c = e.slots[r.slot].c.?;
                    // The address it began at. Once that is forgotten the hash alone speaks for it: the row
                    // holds what comes late, and nothing in it is good for a connection that is this far.
                    break :blk .{ if (c.retry_scid) |*x| x else &c.original_dcid, if (paths.origin(c)) |p| &p.remote else remote };
                },
                .waiting => .{ &e.waiting[r.slot].incoming.dcid, &e.waiting[r.slot].incoming.remote },
                else => continue,
            };
            keyedhash.countCompare();
            if (name.eql(dcid) and from.eql(remote)) return r;
        }
        return null;
    }

    /// Through a keyed hash and then a comparison that takes the same time whatever differs (RFC 9000
    /// §10.3.1). Only from the address the connection talks to: a peer may name any token as its own.
    pub fn findReset(e: *const Endpoint, hash: u32, token: *const [16]u8, remote: *const Address) ?u32 {
        var it = e.routes.search(hash);
        while (it.next()) |r| if (r.row == .reset or r.row == .reset_before) {
            keyedhash.countCompare();
            const x = paths.resetSource(e.slots[r.slot].c.?, r.row == .reset_before) orelse continue;
            if (std.crypto.timing_safe.eql([16]u8, x.token.*, token.*) and x.remote.eql(remote)) return r.slot;
        };
        return null;
    }

    /// The worker a connection ID names, if that is another one of the group.
    fn otherWorker(e: *const Endpoint, dcid: []const u8) ?u8 {
        const w = e.workerOf(dcid) orelse return null;
        return if (w == e.cfg.worker) null else w;
    }

    /// The worker of the group (`Config.workers`) that a destination connection ID names, this one included: the
    /// one that made it, if one of them did, and for an ID a client chose the one this endpoint would hand a
    /// packet with it to. Null: none (one worker, an ID of another length than `Config.cid_len`, an octet that
    /// names no worker). The same for every endpoint of the group. For whoever reads one socket for several
    /// endpoints and places a datagram before any of them sees it.
    pub fn workerOf(e: *const Endpoint, dcid: []const u8) ?u8 {
        if (e.cfg.workers == 1 or dcid.len != e.cfg.cid_len) return null;
        const w = if (e.cfg.cid_generator) |*g|
            if (g.workerOf) |of| of(g.ctx, dcid) orelse return null else dcid[0] ^ e.cfg.cid_mask
        else
            dcid[0] ^ e.cfg.cid_mask;
        return if (w >= e.cfg.workers) null else w;
    }

    /// A connection ID nobody has.
    fn drawCid(e: *Endpoint) Cid {
        var cid: Cid = .{ .len = e.cfg.cid_len };
        if (e.cfg.cid_generator) |*g| {
            for (0..cid_tries) |_| {
                var fresh: [types.max_cid_len]u8 = undefined;
                e.draw(fresh[0..cid.len]);
                // Whatever `make` leaves out is zero, not what was on the stack.
                @memset(&cid.buf, 0);
                g.make(g.ctx, cid.buf[0..cid.len], .{
                    .worker = e.cfg.worker,
                    .steering_octet = e.cfg.worker ^ e.cfg.cid_mask,
                    .random = fresh[0..cid.len],
                });
                if (e.findCid(cid.slice()) == null) return cid;
            }
            e.counters.cid_fallbacks += 1;
        }
        while (true) {
            e.draw(cid.buf[0..cid.len]);
            if (e.cfg.workers != 1) cid.buf[0] = e.cfg.worker ^ e.cfg.cid_mask;
            if (cid.len == 0 or e.findCid(cid.slice()) == null) return cid;
        }
    }

    fn addRow(e: *Endpoint, i: u32, row: Row, hash: u32) void {
        const s = &e.slots[i];
        e.routes.insert(hash, .{ .row = row, .slot = @intCast(i) });
        s.hashes[@backingInt(row)] = hash;
        s.rows |= bit(row);
    }

    fn removeRow(e: *Endpoint, i: u32, row: Row) void {
        const s = &e.slots[i];
        if (s.rows & bit(row) == 0) return;
        e.routes.remove(s.hashes[@backingInt(row)], .{ .row = row, .slot = @intCast(i) });
        s.rows &= ~bit(row);
    }

    fn bit(row: Row) u8 {
        return @as(u8, 1) << @intCast(@backingInt(row));
    }

    fn addOwn(e: *Endpoint, i: u32, k: u2, cid: *const Cid) void {
        @memcpy(e.cidAt(i, k), cid.slice());
        e.addRow(i, @fromBackingInt(@as(u4, k)), e.routes.ofCid(cid.slice()));
    }

    /// Connection IDs the connection wants or has done with, and the reset token of the peer's.
    fn identify(e: *Endpoint, i: u32) void {
        const s = &e.slots[i];
        const c = s.c.?;
        requests: while (c.cidRequest()) |r| switch (r) {
            .retired => |cid| for (0..max_own) |k| {
                const row: Row = @fromBackingInt(@as(u4, @intCast(k)));
                if (s.rows & bit(row) != 0 and std.mem.eql(u8, e.cidAt(i, k), cid.slice())) e.removeRow(i, row);
            },
            .wanted => |n| for (0..n) |_| {
                const k: u2 = for (0..max_own) |k| {
                    if (s.rows & bit(@fromBackingInt(@as(u4, @intCast(k)))) == 0) break @intCast(k);
                } else break :requests;
                const cid = e.drawCid();
                var token: [16]u8 = undefined;
                token_mod.reset(&token, e.resetKey(), cid.slice());
                c.addLocalCid(&cid, &token) catch break :requests;
                e.addOwn(i, k, &cid);
            },
        };
        const theirs = &c.remote_ids.slots[c.remote_ids.current];
        const seq: u64 = if (theirs.token == null) no_seq else theirs.seq;
        if (seq == s.peer_seq and c.paths_changed == s.paths_seen) return;
        s.peer_seq = seq;
        s.paths_seen = c.paths_changed;
        for ([_]Row{ .reset, .reset_before }) |row| e.removeRow(i, row);
        for ([_]Row{ .reset, .reset_before }) |row| {
            const x = paths.resetSource(c, row == .reset_before) orelse continue;
            const hash = e.routes.ofReset(x.token, x.remote);
            // A peer that gives several connections one token has one of them found by it, the one that had
            // it first. Rows for all would be a chain as long as the peer likes.
            if (e.findReset(hash, x.token, x.remote) == null) e.addRow(i, row, hash);
        }
        // A token names the host: the one the client has is no good for its next connection from here.
        // Only the proof of an address says that the client is there: who copies its packets has the path until then.
        // While something is still asked it is not known that full datagrams arrive there.
        if (c.token_owed and c.path.validated and c.validation.ends_at == null) {
            c.token_owed = false;
            e.giveToken(c);
        }
    }

    fn tokenKeys(e: *const Endpoint) token_mod.Keys {
        return .{ .now = e.cfg.keys.token orelse &e.own_token, .before = e.cfg.keys.token_before };
    }

    pub fn resetKey(e: *const Endpoint) *const token_mod.Key {
        return e.cfg.keys.reset orelse &e.own_reset;
    }

    fn unix(e: *const Endpoint, now: Instant) i64 {
        return e.cfg.unix_at_zero +| @as(i64, @intCast(now / std.time.ns_per_s));
    }

    fn plant(e: *Endpoint, seed: *const [32]u8) void {
        e.csprng = .init(seed.*);
    }

    /// From the stream the caller's seed began.
    fn draw(e: *Endpoint, out: []u8) void {
        burn.run(burn.draw_burn, void, std.Random.DefaultCsprng.fill, .{ &e.csprng, out });
    }

    fn random(e: *Endpoint) u64 {
        var x: [8]u8 = undefined;
        e.draw(&x);
        return std.mem.readInt(u64, &x, .little);
    }

    // ── new clients ─────────────────────────────────────────────────────────

    fn firstContact(e: *Endpoint, now: Instant, hash: u32, d: *const connection.Datagram, p: *const packet.Long, reply: *[max_reply]u8) ?Outcome {
        if (d.bytes.len < min_initial or p.dcid.len < min_first_cid) {
            e.counters.dropped_unknown += 1;
            return null;
        }
        // Both were read by a parser that holds them to 20 octets.
        const dcid = Cid.init(p.dcid) catch unreachable;
        var in: Incoming = .{
            .local = d.local,
            .remote = d.remote,
            .version = p.version,
            .validated = .no,
            .came = now,
            .dcid = dcid,
            .scid = Cid.init(p.scid) catch unreachable,
            .original_dcid = dcid,
        };
        switch (token_mod.verify(p.token, e.tokenKeys(), &d.remote, &dcid, e.unix(now))) {
            .none => {},
            .retry => |original| {
                in.validated = .retry;
                in.original_dcid = original;
                e.counters.unproved_octets_received -= e.weight(d);
            },
            .new_token => |t| {
                in.validated = .new_token;
                // Shown for the first time, to the memory that it was given out with: nobody can have copied it
                // from an earlier Initial, so it says as much as the token of a Retry (RFC 9000 §8.1.4).
                if (e.cfg.used_tokens) |m| if (t.issuer == m.id and m.firstUse(p.token[1..25], t.expiry, e.unix(now))) {
                    in.validated = .fresh_token;
                    e.counters.fresh_tokens += 1;
                    e.counters.unproved_octets_received -= e.weight(d);
                };
            },
            .bad_retry => {
                const t = e.refusal(now, &in, .invalid_token, reply) orelse return null;
                e.counters.bad_tokens += 1;
                return .{ .reply = t };
            },
        }
        // A client that is there gets to know that it cannot come in; about others we say nothing.
        if (e.close_by != null or e.used + e.waiting_count >= e.cfg.max_connections) {
            if (in.validated != .no) if (e.refusal(now, &in, .connection_refused, reply)) |t| return .{ .reply = t };
            e.counters.dropped_full += 1;
            return null;
        }
        if (e.crowded) {
            e.counters.memory_refused += 1;
            return .{ .reply = e.refusal(now, &in, .connection_refused, reply) orelse return null };
        }
        if (e.reached(e.cfg.drop_from)) {
            e.counters.dropped_full += 1;
            return null;
        }
        // A host that is known to be where it says has its share of the handshakes, and no more: the rest is the
        // others'. One that proved nothing is not counted, or anybody could use up a host's share under its name.
        const share = if (in.validated != .no) e.hostShare() else null;
        const places: [2]u16 = if (share != null) e.hostPlaces(&d.remote) else undefined;
        if (share) |most| {
            const has = e.hostLoad(places);
            if (has.handshakes >= most.handshakes or has.octets >= most.octets) {
                e.counters.dropped_full += 1;
                e.counters.dropped_address += 1;
                return null;
            }
        }
        if (in.validated == .no and e.reached(e.retryFrom())) {
            return .{ .reply = e.retryTo(now, &in, reply) orelse return null };
        }
        if (e.waiting_free == none) {
            if (now -| e.waiting[e.line.first].incoming.came < waiting_time) {
                e.counters.dropped_full += 1;
                return null;
            }
            e.forget(e.line.first);
        }
        const k = e.waiting_free;
        const w = &e.waiting[k];
        e.waiting_free = w.next;
        w.* = .{ .generation = w.generation, .used = true, .prev = e.line.last, .hash = hash, .incoming = in, .factor = e.check.unproved_factor, .counted = share != null, .places = places };
        if (w.counted) e.hostBegin(places);
        if (e.line.last == none) e.line.first = k else e.waiting[e.line.last].next = k;
        e.line.last = k;
        e.waiting_count += 1;
        e.routes.insert(hash, .{ .row = .waiting, .slot = @intCast(k) });
        e.keep(w, d);
        if (w.count == 0) {
            e.forget(k);
            return null;
        }
        return .{ .incoming = .{ .index = k, .generation = w.generation } };
    }

    /// From when on a Retry is sent: but clients that proved nothing never get more than half of the places that
    /// connections past their handshake leave, nor of the handshakes `drop_from` allows, or nobody would be asked before all
    /// are turned away.
    fn retryFrom(e: *const Endpoint) Load {
        const places = e.cfg.max_connections - (e.used - e.half_open.handshakes);
        return .{ .handshakes = @min(e.check.retry_from, places / 2, @max(1, e.cfg.drop_from.handshakes / 2)), .octets = e.retryOctets() };
    }

    /// Not more than an eighth of `Config.ceiling`: addresses that proved nothing must not fill it.
    fn retryOctets(e: *const Endpoint) u64 {
        const most = e.cfg.retry_from.octets;
        return if (e.cfg.ceiling) |x| @min(most, x.octets / 8) else most;
    }

    /// What a datagram counts at an address that is not proved, as in the limit of a connection.
    fn weight(e: *const Endpoint, d: *const connection.Datagram) usize {
        return d.bytes.len + paths.overheadOf(e.check.unproved_factor, &d.remote);
    }

    /// Clients that wait count as handshakes: accepted all at once, they are.
    fn reached(e: *const Endpoint, l: Load) bool {
        return e.half_open.handshakes + e.waiting_count >= l.handshakes or e.half_open.octets >= l.octets;
    }

    /// `Config.handshakes_per_address`. Null: no host has a share of its own.
    fn hostShare(e: *const Endpoint) ?Load {
        const all = e.cfg.drop_from;
        const l = e.cfg.handshakes_per_address orelse Load{ .handshakes = @max(1, all.handshakes / 4), .octets = all.octets / 4 };
        return if (l.handshakes == 0) null else l;
    }

    fn hostPlaces(e: *const Endpoint, remote: *const Address) [2]u16 {
        var host: [17]u8 = undefined;
        token_mod.hostOctets(&host, remote);
        const h = e.routes.ofHost(host_load_kind, &host);
        return .{ @intCast(h & (host_loads_len - 1)), @intCast((h >> 16) & (host_loads_len - 1)) };
    }

    /// What the host of these places has, at most.
    fn hostLoad(e: *const Endpoint, at: [2]u16) Load {
        const a = e.host_loads[0][at[0]];
        const b = e.host_loads[1][at[1]];
        return .{ .handshakes = @min(a.handshakes, b.handshakes), .octets = @min(a.octets, b.octets) };
    }

    /// One more client of the host: one that waits, which holds nothing that is counted yet.
    fn hostBegin(e: *Endpoint, at: [2]u16) void {
        for (&e.host_loads, at) |*row, k| row[k].handshakes += 1;
    }

    /// A handshake of the host holds `now` octets where it held `before`.
    fn hostHolds(e: *Endpoint, at: [2]u16, before: u64, now: u64) void {
        for (&e.host_loads, at) |*row, k| row[k].octets = row[k].octets - before + now;
    }

    /// One client of the host fewer, and what it held.
    fn hostEnd(e: *Endpoint, at: [2]u16, held: u64) void {
        for (&e.host_loads, at) |*row, k| {
            row[k].handshakes -= 1;
            row[k].octets -= held;
        }
    }

    fn keep(e: *Endpoint, w: *Waiting, d: *const connection.Datagram) void {
        const chunk = if (w.count == max_waiting_datagrams or d.bytes.len > e.pool.chunk_size) null else e.pool.get() catch null;
        const to = chunk orelse {
            e.counters.dropped_waiting += 1;
            return;
        };
        @memcpy(to[0..d.bytes.len], d.bytes);
        w.kept[w.count] = .{ .chunk = to, .len = @intCast(d.bytes.len), .weight = @intCast(e.weight(d)), .ecn = d.ecn };
        w.count += 1;
    }

    fn forget(e: *Endpoint, k: u32) void {
        const w = &e.waiting[k];
        for (w.kept[0..w.count]) |x| e.pool.put(x.chunk, x.len);
        if (w.counted) e.hostEnd(w.places, 0);
        e.routes.remove(w.hash, .{ .row = .waiting, .slot = @intCast(k) });
        if (w.prev == none) e.line.first = w.next else e.waiting[w.prev].next = w.next;
        if (w.next == none) e.line.last = w.prev else e.waiting[w.next].prev = w.prev;
        e.waiting_count -= 1;
        w.* = .{ .generation = w.generation +% 1, .next = e.waiting_free };
        e.waiting_free = k;
    }

    fn waitingAt(e: *const Endpoint, id: WaitingId) ?*Waiting {
        if (id.index >= e.waiting.len) return null;
        const w = &e.waiting[id.index];
        return if (w.used and w.generation == id.generation) w else null;
    }

    /// What is known of a client that waits; null when it does no more. Valid until the next call.
    pub fn incoming(e: *const Endpoint, id: WaitingId) ?*const Incoming {
        return if (e.waitingAt(id)) |w| &w.incoming else null;
    }

    /// Makes its connection and gives it what has come. After `OutOfMemory`, `InvalidConfig` and
    /// `TooMany` it still waits.
    pub fn accept(e: *Endpoint, now: Instant, id: WaitingId, o: Accept) AcceptError!Handle {
        e.settle();
        const w = e.waitingAt(id) orelse return error.Gone;
        if (e.half_open.octets >= e.cfg.drop_from.octets) return error.TooMany;
        const before = e.inUse();
        const in = &w.incoming;
        const own = e.drawCid();
        var token: [16]u8 = undefined;
        token_mod.reset(&token, e.resetKey(), own.slice());
        const c = try e.create(.{
            .now = now,
            .config = o.config orelse e.cfg.connection,
            .tls = .{ .server = o.tls },
            .pool = &e.pool,
            .seed = undefined,
            .version = in.version,
            .versions = e.cfg.versions,
            .local = in.local,
            .remote = in.remote,
            .local_cid = own,
            .remote_cid = in.scid,
            .original_dcid = in.original_dcid,
            .retry_scid = if (in.validated == .retry) in.dcid else null,
            // A token of NEW_TOKEN can be used again by whoever saw it, from its address (RFC 9000 §8.1.4): it
            // spares the Retry, and the limit against amplification stays, except at its first use.
            .address_validated = in.validated.proved(),
            .unproved_factor = w.factor,
            .reset_token = &token,
            .unread_most = @max(e.pool.allowance, Ceiling.aside),
        });
        for (w.kept[0..w.count]) |x| {
            const bytes = x.chunk[0..x.len];
            // The connection counts it from here on, by its own factor.
            if (!in.validated.proved()) e.counters.unproved_octets_received -= x.weight;
            e.feedHalfOpen(c, now, e.half_open.octets + (e.inUse() -| before), &.{ .local = in.local, .remote = in.remote, .ecn = x.ecn, .bytes = bytes });
        }
        const octets = @as(i64, @intCast(e.inUse())) - @as(i64, @intCast(before));
        const hash = w.hash;
        const by = in.validated;
        // Its place at its host goes on to the connection.
        const counted = w.counted;
        const places = w.places;
        w.counted = false;
        e.forget(id.index);
        // An Initial that is no beginning: every client's first one holds the start of its ClientHello (RFC 9000
        // §17.2.2). What has none is late, from a handshake this server gave up or never had (the ACK a client
        // answers a first flight with names packets this connection never sent), or forged. It gets no answer.
        // Nothing that was no Initial packet at all got this far either. (The stream is there until the
        // handshake is confirmed.)
        const began = c.cryptoOf(.initial).?.in.high() != 0;
        if (!began) {
            if (counted) e.hostEnd(places, 0);
            e.counters.junk += 1;
            // There is no connection to ask any more.
            e.counters.unproved_octets_received += c.stats.unproved_octets_received;
            e.destroy(c);
            return error.Junk;
        }
        const i = e.occupy(c);
        e.addOwn(i, 0, &own);
        e.addRow(i, .first, hash);
        const s = &e.slots[i];
        s.half_open = true;
        s.octets = octets;
        s.counted = counted;
        s.places = places;
        e.half_open.handshakes += 1;
        e.half_open.octets += @intCast(@max(0, octets));
        if (counted) e.hostHolds(places, 0, @intCast(@max(0, octets)));
        e.counters.accepted += 1;
        e.counters.token_clients += @intFromBool(by == .new_token or by == .fresh_token);
        e.counters.retry_clients += @intFromBool(by == .retry);
        return handleOf(e, i);
    }

    /// Says CONNECTION_REFUSED to a client that waits, and forgets it. Null: it is gone, or the rate
    /// allows no answer now.
    pub fn refuse(e: *Endpoint, now: Instant, id: WaitingId, reply: *[max_reply]u8) ?Transmit {
        e.settle();
        const w = e.waitingAt(id) orelse return null;
        defer e.forget(id.index);
        return e.refusal(now, &w.incoming, .connection_refused, reply);
    }

    /// Sends a client that waits a Retry, and forgets it: it comes back with proof of its address.
    /// Null: it is gone, the rate allows no answer now, or its address is proved already (it has come back
    /// from a Retry, or shown a token for the first time), and then it still waits.
    pub fn retry(e: *Endpoint, now: Instant, id: WaitingId, reply: *[max_reply]u8) ?Transmit {
        e.settle();
        const w = e.waitingAt(id) orelse return null;
        // What it sent is not counted as from an unproved address, so a Retry must not count as sent to one.
        if (w.incoming.validated.proved()) return null;
        defer e.forget(id.index);
        return e.retryTo(now, &w.incoming, reply);
    }

    /// Forgets a client that waits without a word.
    pub fn ignore(e: *Endpoint, id: WaitingId) void {
        e.settle();
        if (e.waitingAt(id) != null) e.forget(id.index);
    }

    fn refusal(e: *Endpoint, now: Instant, in: *const Incoming, code: TransportError, reply: *[max_reply]u8) ?Transmit {
        if (!e.answerAllowed(.refusal, &in.remote, now)) return null;
        e.counters.refusals += 1;
        const own = e.drawCid();
        const said = answers.close(reply, in.version, &in.dcid, &in.scid, &own, code);
        if (in.validated.proved()) return replyTo(in.local, in.remote, said);
        return e.answer(in.local, in.remote, said).reply;
    }

    fn retryTo(e: *Endpoint, now: Instant, in: *const Incoming, reply: *[max_reply]u8) ?Transmit {
        if (!e.allowed(&e.retries, now, e.check.retries_per_second)) return null;
        e.counters.retries += 1;
        const scid = e.drawCid();
        var nonce: token_mod.Nonce = undefined;
        e.draw(&nonce);
        var token: [token_mod.retry_len]u8 = undefined;
        token_mod.sealRetry(&token, e.tokenKeys().now, &nonce, &in.remote, &scid, &in.dcid, e.unix(now));
        return e.answer(in.local, in.remote, answers.retry(reply, in.version, &in.dcid, &in.scid, &scid, &token, @truncate(e.random()))).reply;
    }

    fn allowed(e: *Endpoint, b: *Bucket, now: Instant, per_second: u32) bool {
        const yes = b.take(now, per_second);
        e.counters.unsaid += @intFromBool(!yes);
        return yes;
    }

    /// One answer of `kind` to `remote`: the rate of the kind, and before it is taken from, the share of the host.
    /// In this order, so that neither pays for an answer the other one refuses: a host over its share takes nothing
    /// from the others, and one that is refused for the others' sake keeps its share.
    fn answerAllowed(e: *Endpoint, kind: Answer, remote: *const Address, now: Instant) bool {
        const per_second = e.cfg.answers_per_second;
        const b = switch (kind) {
            .negotiation => &e.negotiations,
            .reset => &e.resets,
            .refusal => &e.refusals,
        };
        if (!b.has(now, per_second, @max(1, per_second / 10))) {
            e.counters.unsaid += 1;
            return false;
        }
        const share = e.cfg.answers_per_address orelse @max(1, per_second / 4);
        if (share != 0) {
            var host: [17]u8 = undefined;
            token_mod.hostOctets(&host, remote);
            const place = &e.hosts[e.routes.ofHost(@backingInt(kind), &host) & (hosts_len - 1)];
            if (!place.takeOf(now, share, share)) {
                e.counters.unsaid += 1;
                e.counters.unsaid_address += 1;
                return false;
            }
        }
        return b.take(now, per_second);
    }

    /// To an address that proved nothing.
    fn answer(e: *Endpoint, local: Address, remote: Address, bytes: []const u8) Outcome {
        e.counters.unproved_octets_sent += bytes.len + paths.overheadOf(e.check.unproved_factor, &remote);
        return .{ .reply = replyTo(local, remote, bytes) };
    }

    fn replyTo(local: Address, remote: Address, bytes: []const u8) Transmit {
        return .{ .local = local, .remote = remote, .ecn = .not_ect, .len = bytes.len, .segment_size = @intCast(bytes.len) };
    }

    // ── connections ─────────────────────────────────────────────────────────

    /// Begins a connection to a server. It has a turn at once, to send its Initial. What `o.tls`
    /// points to must not be shared with another connection where that says so (its `entropy`).
    pub fn connect(e: *Endpoint, now: Instant, o: Connect) ConnectError!Handle {
        e.settle();
        if (e.close_by != null) return error.Closing;
        if (e.used + e.waiting_count >= e.cfg.max_connections) return error.TooMany;
        if (e.cfg.cid_len == 0 and e.findAddress(&o.remote) != null) return error.AddressInUse;
        const own = e.drawCid();
        // The server's to hash and to route by: random all of it.
        var first: Cid = .{ .len = min_first_cid };
        e.draw(first.buf[0..first.len]);
        const c = try e.create(.{
            .now = now,
            .config = o.config orelse e.cfg.connection,
            .tls = .{ .client = o.tls },
            .pool = &e.pool,
            .seed = undefined,
            .version = o.version,
            .given_up = o.given_up,
            .local = o.local,
            .remote = o.remote,
            .local_cid = own,
            .original_dcid = first,
            .token = o.token,
        });
        const i = e.occupy(c);
        if (e.cfg.cid_len == 0) e.addRow(i, .address, e.routes.ofAddress(&o.remote)) else e.addOwn(i, 0, &own);
        e.counters.connected += 1;
        return handleOf(e, i);
    }

    /// A connection in memory of its own, that no table knows yet.
    fn create(e: *Endpoint, options: connection.Options) Connection.InitError!*Connection {
        const c: *Connection = if (e.spares) |s| blk: {
            e.spares = s.next;
            e.spare_count -= 1;
            break :blk @ptrCast(@alignCast(s));
        } else try e.count.allocator().create(Connection);
        errdefer e.giveBack(c);
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        e.draw(&seed);
        var o = options;
        o.seed = &seed;
        try c.init(o);
        return c;
    }

    fn destroy(e: *Endpoint, c: *Connection) void {
        c.deinit();
        e.giveBack(c);
    }

    fn giveBack(e: *Endpoint, c: *Connection) void {
        if (e.spare_count == e.cfg.spare_connections) return e.count.allocator().destroy(c);
        const s: *Spare = @ptrCast(c);
        s.next = e.spares;
        e.spares = s;
        e.spare_count += 1;
    }

    /// The caller has made sure that there is a free slot. The connection has a turn.
    fn occupy(e: *Endpoint, c: *Connection) u32 {
        const i = e.free;
        const s = &e.slots[i];
        e.free = s.next;
        s.* = .{ .c = c, .generation = s.generation };
        e.used += 1;
        e.layAside(s);
        e.push(i);
        return i;
    }

    fn handleOf(e: *const Endpoint, i: u32) Handle {
        return .{ .index = i, .generation = e.slots[i].generation };
    }

    fn slotOf(e: *const Endpoint, h: Handle) ?*Slot {
        if (h.index >= e.slots.len) return null;
        const s = &e.slots[h.index];
        return if (s.c != null and s.generation == h.generation) s else null;
    }

    /// The connection, null after its `release`. It stays where it is until then, but ask again for
    /// each turn: what a handshake allocates is counted for the connection asked for last.
    pub fn get(e: *Endpoint, h: Handle) ?*Connection {
        e.settle();
        const s = e.slotOf(h) orelse return null;
        if (s.half_open) {
            e.measured = h.index;
            e.seen = e.inUse();
        }
        return s.c.?;
    }

    /// Forgets the connection and everything it held. Right when it is `finished` and its `closed` was
    /// taken; earlier, its peer hears nothing, and gets a stateless reset for what it sends.
    pub fn release(e: *Endpoint, h: Handle) void {
        e.settle();
        if (e.slotOf(h) == null) return;
        const s = &e.slots[h.index].c.?.stats;
        inline for (@typeInfo(connection.Stats).@"struct".field_names) |name| @field(e.counters.ended, name) += @field(s, name);
        e.drop(h.index);
    }

    fn drop(e: *Endpoint, i: u32) void {
        const s = &e.slots[i];
        for (0..s.hashes.len) |k| e.removeRow(i, @fromBackingInt(@as(u4, @intCast(k))));
        e.timers.remove(i);
        e.unlink(i);
        if (s.half_open) e.forgetLoad(s);
        e.going -= s.going;
        e.aside -= s.aside;
        e.destroy(s.c.?);
        s.* = .{ .generation = s.generation +% 1, .next = e.free };
        e.free = i;
        e.used -= 1;
    }

    // ── turns and timers ────────────────────────────────────────────────────

    /// Whose turn it is: a connection that got something, whose time has come (`handleTimeout` was
    /// called), or the time its owner gave to `rearm`, or that was `wake`d. The order is that in which
    /// they asked, so none waits for more than one turn of each other one.
    pub fn next(e: *Endpoint, now: Instant) ?Handle {
        e.settle();
        if (e.close_by) |by| e.close_told = by <= now;
        e.weigh(now);
        // One each time, so neither what comes nor what is due can hold up the other.
        if (e.timers.first()) |t| if (t.at <= now) {
            e.timers.remove(t.slot);
            e.push(t.slot);
        };
        const list = if (!e.blocked and e.held.first != none) &e.held else &e.ready;
        const i = list.first;
        if (i == none) return null;
        e.unlink(i);
        const s = &e.slots[i];
        const c = s.c.?;
        c.streams.others = @sizeOf(Connection) + c.beside.octets;
        c.streams.waits(c.beside.waiting);
        if (c.nextTimeout()) |t| if (t <= now) {
            const before = if (s.half_open) e.inUse() else 0;
            c.handleTimeout(now);
            // It may have gone back to the address before, and its owner may hold it now.
            e.identify(i);
            if (s.half_open) e.charge(i, before);
        };
        return handleOf(e, i);
    }

    /// The connection has more to do: another turn, after all others that wait for one. For one that
    /// is held nothing changes.
    pub fn wake(e: *Endpoint, h: Handle) void {
        e.settle();
        if (e.slotOf(h) != null) e.push(h.index);
    }

    /// The socket took no more. The connection, and with it every one held after it, has its next turn
    /// after `writable`, before all others and in this order; until then neither datagrams nor its
    /// timer give it one, and `nextTimeout` does not know of it.
    pub fn hold(e: *Endpoint, h: Handle) void {
        e.settle();
        const s = e.slotOf(h) orelse return;
        e.identify(h.index);
        e.layAside(s);
        e.blocked = true;
        e.timers.remove(h.index);
        if (s.list == .held) return;
        e.unlink(h.index);
        e.append(&e.held, h.index);
        s.list = .held;
    }

    /// The socket takes datagrams again.
    pub fn writable(e: *Endpoint) void {
        e.blocked = false;
    }

    /// At the end of each turn, and after a call of the connection outside of one: puts its time into
    /// the order, and looks for connection IDs it changed. One that is held has no time until its next
    /// turn. `also` is when what runs over the connection wants a turn, whatever the connection's own time
    /// is; `handleTimeout` is called for the connection's only. It replaces what the call before said, and
    /// one that is over gives a turn at once: do what is due before you call.
    pub fn rearm(e: *Endpoint, h: Handle, also: ?Instant) void {
        e.settle();
        const s = e.slotOf(h) orelse return;
        e.identify(h.index);
        e.layAside(s);
        if (s.going != 0) e.expect(s);
        if (s.list == .held) return;
        const own = s.c.?.nextTimeout();
        const first = if (own) |t| @min(t, also orelse t) else also;
        if (first) |t| e.timers.set(h.index, t) else e.timers.remove(h.index);
    }

    /// When to call `next` if nothing comes before; 0, which is now, while a connection waits for its
    /// turn. Null: nothing to wait for. While the socket is full only those count that are not held:
    /// a driver that waits for the socket is not woken for something it could not send. After `next` gave
    /// null it is in the future, whatever the owner did or left undone.
    pub fn nextTimeout(e: *const Endpoint) ?Instant {
        if (e.ready.first != none or (!e.blocked and e.held.first != none)) return 0;
        const first = if (e.timers.first()) |x| x.at else null;
        const t = if (e.shed_again) |x| @min(x, first orelse x) else first;
        const by = e.close_by orelse return t;
        return if (e.used == 0 or e.close_told) t else @min(by, t orelse by);
    }

    fn push(e: *Endpoint, i: u32) void {
        if (e.slots[i].list != .none) return;
        e.append(&e.ready, i);
        e.slots[i].list = .ready;
    }

    fn append(e: *Endpoint, l: *List, i: u32) void {
        const s = &e.slots[i];
        s.prev = l.last;
        s.next = none;
        if (l.last == none) l.first = i else e.slots[l.last].next = i;
        l.last = i;
    }

    fn unlink(e: *Endpoint, i: u32) void {
        const s = &e.slots[i];
        const l = switch (s.list) {
            .none => return,
            .ready => &e.ready,
            .held => &e.held,
        };
        if (i == e.asked_last) e.asked_last = none;
        if (i == e.excess_last) e.excess_last = none;
        if (s.prev == none) l.first = s.next else e.slots[s.prev].next = s.next;
        if (s.next == none) l.last = s.prev else e.slots[s.next].prev = s.prev;
        s.list = .none;
    }

    // ── memory of handshakes ────────────────────────────────────────────────

    /// Octets connections and clients that wait hold, without what is kept for reuse.
    pub fn inUse(e: *const Endpoint) usize {
        var idle = @as(usize, e.pool.free_count) * e.pool.chunk_size + @as(usize, e.spare_count) * @sizeOf(Connection);
        for (&e.pool.small) |*l| idle += l.count * l.size;
        return e.count.live - idle;
    }

    /// What was allocated since `before` is the connection's, as long as its handshake is not over.
    fn charge(e: *Endpoint, i: u32, before: usize) void {
        const s = &e.slots[i];
        const old = s.octets;
        s.octets += @as(i64, @intCast(e.inUse())) - @as(i64, @intCast(before));
        const before_it: u64 = @intCast(@max(0, old));
        const after_it: u64 = @intCast(@max(0, s.octets));
        e.half_open.octets = e.half_open.octets - before_it + after_it;
        if (s.counted) e.hostHolds(s.places, before_it, after_it);
        const c = s.c.?;
        // The keys for what comes after the handshake are the last a server gets, with the client's Finished. One
        // that failed before keeps its memory until its `release`, and stays counted; one that failed since,
        // maybe in the same call, is no handshake.
        if (!c.keys.has(.read, .application)) return;
        e.forgetLoad(s);
        if (c.isOver()) return;
        e.counters.established += 1;
        // The last packet of the handshake may be a copy that came from elsewhere, or have come from another port.
        if (c.path.validated) e.giveToken(c) else c.token_owed = true;
    }

    /// For the next connection of this client, from the host it is at.
    fn giveToken(e: *Endpoint, c: *Connection) void {
        var nonce: token_mod.Nonce = undefined;
        e.draw(&nonce);
        var token: [token_mod.new_token_len]u8 = undefined;
        token_mod.sealNewToken(&token, e.tokenKeys().now, &nonce, &c.path.remote, e.unix(c.now), if (e.cfg.used_tokens) |m| m.id else 0);
        // A client without a token is a client all the same.
        c.sendNewToken(&token) catch {};
    }

    fn forgetLoad(e: *Endpoint, s: *Slot) void {
        s.half_open = false;
        const held: u64 = @intCast(@max(0, s.octets));
        e.half_open.handshakes -= 1;
        e.half_open.octets -= held;
        if (s.counted) e.hostEnd(s.places, held);
        s.counted = false;
    }

    /// What the owner did with the connection `get` gave out is over.
    fn settle(e: *Endpoint) void {
        const i = e.measured;
        if (i == none) return;
        e.measured = none;
        e.charge(i, e.seen);
    }

    // ── the ceiling ─────────────────────────────────────────────────────────

    /// What is held against `Config.ceiling`, and what follows from it.
    fn weigh(e: *Endpoint, now: Instant) void {
        const top = if (e.cfg.ceiling) |*x| x else return;
        const held = e.holdsAll(top);
        e.counters.memory_held = held;
        const free = top.octets -| (held + e.aside + if (top.shared) |x| x.soon.load(.monotonic) else 0);
        const allowance = free / 8;
        e.pool.allowance = allowance;
        // Off somewhat lower than on, so that it does not go to and fro with each datagram.
        const pressed = if (e.pool.pressed) free < top.octets / 16 * 9 else free < top.octets / 2;
        if (pressed != e.pool.pressed) {
            e.pool.pressed = pressed;
            if (top.shared) |x| x.pressed.store(pressed, .monotonic);
            if (!pressed) e.relieve();
        }
        e.crowded = allowance <= @min(Ceiling.none_from, top.octets / 64);
        if (top.shared) |x| x.allowance.store(allowance, .monotonic);
        const over = held -| e.going > top.octets;
        if (top.shared) |x| x.over.store(over, .monotonic);
        e.shed_again = null;
        if (!over) {
            e.excess_least = std.math.maxInt(u64);
            e.excess_last = none;
            e.asked = false;
            e.asked_last = none;
        } else if (e.asked_last != none) {
            // Not before all of them had it: a worker with much to do needs a while for that.
        } else if (now >= e.shed_from) {
            if ((e.asked or !e.ask()) and !e.falls(now, held - e.going - top.octets, top)) e.shed(now, top);
        }
    }

    /// It is so little that nobody is closed for it (what comes at once passes the ceiling by more than that for a moment), or it goes
    /// down by itself, an eighth of it in 10 ms or more: what was too much is on its way back, and who is closed on the way would be
    /// for nothing. Each time it has to be less than ever since the ceiling was passed, so that is soon over. It is given 3 ms when it
    /// grows and is above `Ceiling.waits_to` of the ceiling; less than that goes to and fro with what comes and is read.
    ///
    /// The clock alone says nothing when the worker is late, by much work or because its thread did not run: octets come back in the turns
    /// of the connections, and by what their peers answer. So all that waited for a turn have had it first (who asks for another comes
    /// behind them and cannot put that off), and between two looks no more than `look_most` counts: what came meanwhile is taken in
    /// before anybody is closed. Those 3 ms are of the clock alone.
    fn falls(e: *Endpoint, now: Instant, excess: u64, top: *const Ceiling) bool {
        const since = now -| e.excess_seen;
        e.excess_seen = now;
        if (excess < top.octets / Ceiling.closes_from) return true;
        const ms = std.time.ns_per_ms;
        const was = e.excess_least;
        if (was == 0) return false;
        if (excess <= was - was / 8) {
            e.excess_least = excess;
            e.excess_at = now;
            e.excess_for = 0;
            e.excess_last = e.ready.last;
        } else {
            e.excess_for += @min(since, look_most);
            if (e.excess_last == none and e.excess_for >= 10 * ms) return false;
            if (excess > was +| was / 8 and excess > top.octets / Ceiling.waits_to and now >= e.excess_at +| 3 * ms) return false;
        }
        e.shed_again = now +| look_most;
        return true;
    }

    const look_most = std.time.ns_per_ms;

    /// Gives a turn to all whose owner has something to give back, behind those that have one anyway: what came for them is unread only
    /// until then. False: there is nobody. Once, until the ceiling is reached again: what comes meanwhile finds no allowance and is not
    /// kept.
    fn ask(e: *Endpoint) bool {
        for (e.slots, 0..) |*s, i| {
            const c = s.c orelse continue;
            if (c.isOver() or c.beside.spare == 0) continue;
            e.push(@intCast(i));
        }
        e.asked = true;
        e.asked_last = e.ready.last;
        return e.asked_last != none;
    }

    /// Whoever waits for room may have some now, and nothing of its own tells it.
    fn relieve(e: *Endpoint) void {
        for (e.slots, 0..) |*s, i| {
            const c = s.c orelse continue;
            if (!c.streams.hasWaiters()) continue;
            c.streams.relieved();
            e.push(@intCast(i));
        }
    }

    fn holdsAll(e: *const Endpoint, top: *const Ceiling) u64 {
        return e.inUse() + if (top.shared) |x| x.octets.load(.monotonic) else 0;
    }

    /// `Ceiling.aside`, less what it holds already of what a connection holds more or less of. What waits takes no more than half of it:
    /// a peer whose requests wait can send as much again as one whose do not, and all of them can at once.
    fn layAside(e: *Endpoint, s: *Slot) void {
        if (e.cfg.ceiling == null) return;
        const c = s.c.?;
        const now: u32 = if (c.isOver()) 0 else @intCast(Ceiling.aside -| (c.streams.holds() + c.beside.unread + c.beside.unsent + @min(c.beside.waiting, Ceiling.aside / 2)));
        e.aside = e.aside - s.aside + now;
        s.aside = now;
    }

    /// What the peer sent and nobody read, for which it had credit.
    fn unreadOf(c: *const Connection) u64 {
        return c.streams.unread() + c.beside.unread;
    }

    /// Four steps for each doubling. Not 0.
    fn rankOf(unread: u64) u8 {
        const x = @max(4, unread);
        const log = std.math.log2_int(u64, x);
        return @intCast(@as(u64, log) * 4 + (x >> (log - 2) & 3) - 7);
    }

    /// Closes connections until the ceiling is reached again. Two passes over the slots, however many go: the first finds the rank
    /// from which on it is enough.
    fn shed(e: *Endpoint, now: Instant, top: *const Ceiling) void {
        var sums: [256]u64 = @splat(0);
        var said: u64 = 0;
        for (e.slots) |*s| {
            const c = s.c orelse continue;
            said += c.beside.octets;
            const unread = unreadOf(c);
            s.rank = if (c.isOver() or unread < Ceiling.closed_from) 0 else rankOf(unread);
            sums[s.rank] += unread;
        }
        const nobodys = if (top.shared) |x| x.octets.load(.monotonic) -| said else 0;
        const goal = top.octets + e.going + nobodys;
        const excess = e.holdsAll(top) -| goal;
        var all: u64 = 0;
        for (sums[1..]) |x| all += x;
        // Too little without what is nobody's, nobody to close, or all of them together would not be enough: then it is not they who are above it. Not again for each datagram.
        if (excess < @max(1, top.octets / Ceiling.closes_from) or all < excess) {
            e.shed_from = now +| 10 * std.time.ns_per_ms;
            return;
        }
        // From here on what is above it is closed for as it comes, until it is reached again.
        e.excess_least = 0;
        var least: usize = sums.len - 1;
        var sum = sums[least];
        while (sum < excess and least > 1) {
            least -= 1;
            sum += sums[least];
        }
        for ([_]bool{ true, false }) |above| for (e.slots, 0..) |*s, i| {
            if (s.c == null or s.rank == 0 or (if (above) s.rank <= least else s.rank != least)) continue;
            if (e.holdsAll(top) -| e.going <= top.octets + nobodys) return;
            e.expel(@intCast(i), top.close_code);
        };
    }

    /// Its streams are gone at once. The rest goes with the connection, three probe timeouts later.
    fn expel(e: *Endpoint, i: u32, code: u62) void {
        const s = &e.slots[i];
        const before = if (s.half_open) e.inUse() else 0;
        s.c.?.close(code, "");
        if (s.half_open) e.charge(i, before);
        s.rank = 0;
        e.layAside(s);
        e.expect(s);
        e.push(i);
        e.counters.memory_closed += 1;
    }

    /// What will come back without another connection being closed for it.
    fn expect(e: *Endpoint, s: *Slot) void {
        const now = @sizeOf(Connection) + s.c.?.beside.octets;
        e.going = e.going - s.going + now;
        s.going = now;
    }

    // ── the end ─────────────────────────────────────────────────────────────

    /// Closes every connection with a code of the application and takes no new ones: clients that wait
    /// are forgotten, and of those that come only one that has proved its address hears that it is refused.
    /// Go on as before until `closed`.
    pub fn close(e: *Endpoint, now: Instant, within: u64, code: u62, reason: []const u8) void {
        e.settle();
        e.close_by = @min(now +| within, e.close_by orelse std.math.maxInt(Instant));
        while (e.line.first != none) e.forget(e.line.first);
        for (e.slots, 0..) |*s, i| if (s.c) |c| {
            c.close(code, reason);
            e.push(@intCast(i));
        };
    }

    /// After `close`: every connection was released, or the time is over. `deinit` is next.
    pub fn closed(e: *const Endpoint, now: Instant) bool {
        const by = e.close_by orelse return false;
        return e.used == 0 or now >= by;
    }

    pub fn stats(e: *Endpoint) Stats {
        e.settle();
        var s = e.counters;
        s.connections = e.used;
        s.waiting = e.waiting_count;
        s.half_open = e.half_open;
        return s;
    }
};
