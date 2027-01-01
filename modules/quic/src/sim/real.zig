// SPDX-License-Identifier: MIT

//! `Connection` as a subject of the rig, with real TLS and certificates behind it. What two ends of a
//! run have in common (keys, tickets, a session cache) is a `World`; how one end behaves is a `Setup`,
//! which a test passes as `client_ctx` or `server_ctx`.

const std = @import("std");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const tlsresume = @import("tlsresume");
const quic = @import("../root.zig");
const pool_mod = @import("../pool.zig");
const api = @import("api.zig");
const proof = @import("proof.zig");
const certs = tlsserver.test_fixtures;
const client_certs = tlsserver.test_client_fixtures;
const Connection = quic.Connection;
const Cid = quic.Cid;

/// 2026-12-23, inside every fixture's validity.
const base_ms: i64 = 1_797_984_000 * 1000;

/// What outlives connections. On the heap: configurations point into it.
pub const World = struct {
    gpa: std.mem.Allocator,
    now_ms: i64 = base_ms,
    /// The monotonic time of those who share one: the wall clock is `now_ms` and this.
    since: ?*const u64 = null,
    chain: [1][]const u8,
    ed: std.crypto.sign.Ed25519.SecretKey,
    ck: tlsserver.CertifiedKey,
    /// The same certificate, its key held by somebody else: `sign`.
    ck_away: tlsserver.CertifiedKey,
    /// The same leaf with 4.5 KB of certificates behind it, which nobody reads.
    long_chain: [7][]const u8,
    ck_long: tlsserver.CertifiedKey,
    /// And with 7 KB, as many certificates as `tlsclient` reads.
    huge_chain: [10][]const u8,
    ck_huge: tlsserver.CertifiedKey,
    csprng: std.Random.DefaultCsprng,
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: tlsserver.Tickets,
    strikes: tlsresume.replay.StrikeRegister,
    early: tlsserver.server.EarlyData,
    anchors: [1][]const u8,
    verifier: tlsserver.X509Verifier,
    sessions: [2]tlsclient.Client.ClientSession,
    cache: tlsclient.Client.SessionCache,
    client_chain: [1][]const u8,
    /// The same with 2.3 KB behind it: more than a datagram.
    long_client_chain: [4][]const u8,
    client_key: tlsclient.Client.ClientAuth.PrivateKey,
    /// What became of 0-RTT in the last client that ended.
    last_early: @FieldType(Connection, "early") = .none,
    /// What the servers that ended had to do with new addresses of their clients.
    paths: struct { followed: u64 = 0, validated: u64 = 0, failed: u64 = 0, refused: u64 = 0 } = .{},
    /// What the last connection knew of the size of datagrams, by side.
    sizes: [2]struct { size: u16 = 0, probes: u64 = 0, lost: u64 = 0, black_holes: u64 = 0 } = @splat(.{}),

    pub fn create(gpa: std.mem.Allocator) !*World {
        const w = try gpa.create(World);
        errdefer gpa.destroy(w);
        w.* = .{
            .gpa = gpa,
            .chain = .{&certs.ed25519_cert},
            .ed = try .fromBytes(certs.ed25519_secret),
            .ck = undefined,
            .ck_away = undefined,
            .long_chain = @splat(&certs.rsa2048_cert),
            .huge_chain = @splat(&certs.rsa2048_cert),
            .ck_long = undefined,
            .ck_huge = undefined,
            .csprng = .init(@splat(0x51)),
            .ring = .init(),
            .stek = undefined,
            .tickets = undefined,
            .strikes = .init(gpa, 1 << 14, 3600 * 1000),
            .early = undefined,
            .anchors = .{&client_certs.ca_cert},
            .verifier = undefined,
            .sessions = undefined,
            .cache = undefined,
            .client_chain = .{&client_certs.p256_cert},
            .long_client_chain = @splat(&certs.rsa2048_cert),
            .client_key = .{ .ecdsa_secp256r1_sha256 = client_certs.p256_scalar },
        };
        w.ck = .{ .chain = &w.chain, .key = .{ .ed25519 = &w.ed } };
        w.long_chain[0] = &certs.ed25519_cert;
        w.huge_chain[0] = &certs.ed25519_cert;
        w.long_client_chain[0] = &client_certs.p256_cert;
        w.ck_long = .{ .chain = &w.long_chain, .key = .{ .ed25519 = &w.ed } };
        w.ck_huge = .{ .chain = &w.huge_chain, .key = .{ .ed25519 = &w.ed } };
        w.ck_away = .{ .chain = &w.chain, .key = null, .offload = .{ .schemes = &.{0x0807}, .verify = true } };
        w.ring.rotate(1, &@as([32]u8, @splat(0x33)), @divTrunc(base_ms, 1000));
        w.stek = .{ .ring = &w.ring };
        w.tickets = .{ .ticketer = w.stek.ticketer(), .clock = .{ .ctx = w, .now_ms = clock } };
        w.early = .{ .max_size = 0xffffffff, .replay = tlsserver.server.strikeRegisterGuard(&w.strikes) };
        w.verifier = .{ .gpa = gpa, .anchors = &w.anchors };
        w.cache = .init(&w.sessions, null);
        return w;
    }

    pub fn destroy(w: *World) void {
        w.strikes.deinit();
        w.cache.deinit();
        w.gpa.destroy(w);
    }

    pub fn sign(w: *const World, message: []const u8) ![64]u8 {
        const pair: std.crypto.sign.Ed25519.KeyPair = try .fromSecretKey(w.ed);
        return (try pair.sign(message, null)).toBytes();
    }

    pub fn wallClock(w: *const World) i64 {
        return w.now_ms + if (w.since) |t| @as(i64, @intCast(t.* / std.time.ns_per_ms)) else 0;
    }

    fn clock(ctx: ?*anyopaque) i64 {
        const w: *World = @ptrCast(@alignCast(ctx.?));
        return w.wallClock();
    }
};

pub const Setup = struct {
    world: *World,
    /// Without a search for a larger size of datagrams, unless a test wants one.
    config: quic.connection.Config = .{ .max_datagram = 1200 },
    /// Of the pool; the peer is told that so much is taken.
    chunk_size: u32 = 2048,
    version: quic.connection.Version = .v1,
    /// Client: `World.cache` is used, for tickets and for resumption.
    sessions: bool = false,
    /// Client: offer 0-RTT. Server: issue tickets that allow it and take it.
    early: bool = false,
    /// Client: `realtime_now` is 0, and no certificate is checked, which needs a date.
    no_wall_clock: bool = false,
    /// Server.
    tickets: bool = false,
    client_auth: bool = false,
    /// Client: a post-quantum key share, so that its ClientHello and the ServerHello take two datagrams.
    wide: bool = false,
    /// Server: only a group the client sent no share for, so that a HelloRetryRequest comes first.
    retry_hello: bool = false,
    /// Server: how many NEW_TOKEN frames, one after the handshake.
    new_token: bool = false,
    /// Server: `tlsserver.Config.key_log`.
    key_log: ?tlsserver.KeyLog = null,
    /// Server: `World.ck_away`.
    key_away: bool = false,
    /// Server: the key is here, and signs wherever the caller likes (`tlsserver.Config.sign_elsewhere`).
    key_elsewhere: bool = false,
    /// Client: the path of the server's chain is judged wherever the caller likes
    /// (`tlsclient.quic.Options.chain_elsewhere`).
    chain_elsewhere: bool = false,
    /// Server: `World.ck_long`: its answer is more than three times a ClientHello of one datagram.
    /// Client: `World.long_client_chain`.
    long_chain: bool = false,
    /// Server: `World.ck_huge`.
    huge_chain: bool = false,
    client_cid_len: u8 = 8,
    /// Client: stops the timer of RFC 9002 §6.2.2.1 as early as the RFC lets it, as others do.
    impatient: bool = false,
    /// Server: `connection.Options.unproved_factor`.
    unproved_factor: u8 = 3,
    /// Server: the limit for addresses that proved nothing is taken away. A test has to find it out.
    unlimited: bool = false,
    /// Server: the client comes back from our Retry.
    retry_scid: ?Cid = null,
    /// Server: a token has proved the address, as after a Retry.
    proved: bool = false,
    /// The Destination Connection ID of the first Initial; null: from the seed.
    original: ?Cid = null,
};

/// Both ends compute the same connection IDs from the seed of the run, as an endpoint would tell them.
fn cidOf(seed: u64, what: u64, len: u8) Cid {
    var prng: std.Random.DefaultPrng = .init(seed *% 0x9e3779b97f4a7c15 +% what);
    var c: Cid = .{ .len = len };
    prng.random().bytes(c.buf[0..len]);
    return c;
}

pub const Subject = struct {
    pub const caps: api.Caps = .{ .uni_streams = true, .server_streams = true, .borrowed_write = true, .reset = true, .stop_sending = true };

    gpa: std.mem.Allocator,
    c: *Connection,
    pool: *pool_mod.Pool,
    /// What the connection borrows for its handshake.
    held: *Held,
    seed: u64,
    cids: u64 = 100,
    /// Client with 0-RTT: the application may begin before the handshake is over.
    begin: bool = false,

    pub const Held = struct {
        setup: Setup,
        began_ms: i64,
        entropy: [tlsclient.Client.Options.entropy_len]u8,
        client_auth: tlsserver.ClientAuth,
        quic_cfg: tlsserver.server.Quic,
        tls: tlsserver.Config,
        options: tlsclient.quic.Options,
    };

    pub fn init(gpa: std.mem.Allocator, s: api.Setup) !Subject {
        const setup: *const Setup = @ptrCast(@alignCast(s.ctx.?));
        const w = setup.world;
        const held = try gpa.create(Held);
        errdefer gpa.destroy(held);
        held.setup = setup.*;
        held.began_ms = w.wallClock();
        var prng: std.Random.DefaultPrng = .init(s.seed *% 2 +% @backingInt(s.side));
        const random = prng.random();
        random.bytes(&held.entropy);
        var seed: [32]u8 = undefined;
        random.bytes(&seed);
        const original = setup.original orelse cidOf(s.seed, 0, 8);
        const client_cid = cidOf(s.seed, 1, setup.client_cid_len);
        const server_cid = cidOf(s.seed, 2, 8);
        const pool = try gpa.create(pool_mod.Pool);
        errdefer gpa.destroy(pool);
        pool.* = .init(gpa, .{ .chunk_size = setup.chunk_size });
        errdefer pool.deinit();
        const c = try gpa.create(Connection);
        errdefer gpa.destroy(c);
        const token: [16]u8 = tokenOf(&server_cid);
        const tls: quic.connection.Tls = if (s.side == .client) blk: {
            held.options = .{
                .host = .{ .explicit = "localhost" },
                .ca = if (setup.no_wall_clock) .no_verification else .self_signed,
                .alpn_protocols = &.{"sim"},
                .transport_parameters = "",
                .realtime_now = .{ .nanoseconds = if (setup.no_wall_clock) 0 else @as(i96, held.began_ms) * std.time.ns_per_ms },
                .entropy = &held.entropy,
                .session_cache = if (setup.sessions) &w.cache else null,
                .early_data = setup.early,
                .client_auth = if (setup.client_auth) .{ .certificate_chain = if (setup.long_chain) &w.long_client_chain else &w.client_chain, .key = &w.client_key } else null,
                .key_share_groups = if (setup.wide) &.{.x25519_ml_kem768} else &.{.x25519},
                .groups = if (setup.wide) &.{ .x25519_ml_kem768, .x25519 } else &.{ .x25519, .secp256r1 },
                .chain_elsewhere = setup.chain_elsewhere,
            };
            break :blk .{ .client = &held.options };
        } else blk: {
            // One run is one seed, whatever ran in this world before.
            w.csprng = .init(seed);
            held.quic_cfg = .{ .transport_parameters = "", .accept_early = held.setup.config.acceptEarly() };
            held.client_auth = .{ .verifier = w.verifier.verifier(), .clock = .{ .ctx = w, .now_ms = World.clock } };
            held.tls = .{
                .certificate = .{ .fixed = if (setup.key_away) &w.ck_away else if (setup.huge_chain) &w.ck_huge else if (setup.long_chain) &w.ck_long else &w.ck },
                .alpn_protocols = &.{"sim"},
                .random = w.csprng.random(),
                .quic = &held.quic_cfg,
                .key_log = setup.key_log,
                .sign_elsewhere = if (setup.key_elsewhere) .all else .{},
                .tickets = if (setup.tickets) &w.tickets else null,
                .early_data = if (setup.early) &w.early else null,
                .client_auth = if (setup.client_auth) &held.client_auth else null,
                .groups = if (setup.retry_hello) &.{@backingInt(std.crypto.tls.NamedGroup.secp256r1)} else &tlsserver.server.default_groups,
            };
            break :blk .{ .server = &held.tls };
        };
        try c.init(.{
            .now = s.now,
            .config = &held.setup.config,
            .tls = tls,
            .pool = pool,
            .seed = &seed,
            .version = setup.version,
            .local = s.local,
            .remote = s.remote,
            .local_cid = if (s.side == .client) client_cid else server_cid,
            .remote_cid = if (s.side == .client) .{} else client_cid,
            .original_dcid = original,
            .retry_scid = setup.retry_scid,
            .address_validated = setup.retry_scid != null or setup.proved,
            .unproved_factor = setup.unproved_factor,
            .reset_token = if (s.side == .server) &token else null,
        });
        if (setup.impatient) c.recovery.patient = false;
        if (setup.unlimited) c.path.trusted = true;
        return .{ .gpa = gpa, .c = c, .pool = pool, .held = held, .seed = s.seed, .begin = c.early == .offered };
    }

    /// Stateless reset tokens as an endpoint makes them: from the connection ID.
    pub fn tokenOf(cid: *const Cid) [16]u8 {
        var out: [16]u8 = undefined;
        std.crypto.hash.Blake3.hash(cid.slice(), &out, .{});
        return out;
    }

    pub fn deinit(s: *Subject) void {
        const w = s.held.setup.world;
        if (s.c.side == .client) w.last_early = s.c.early else inline for (@typeInfo(@TypeOf(w.paths)).@"struct".field_names) |name| {
            @field(w.paths, name) += @field(s.c.stats, "paths_" ++ name);
        }
        const x = &s.c.stats;
        w.sizes[@backingInt(s.c.side)] = .{ .size = s.c.max_datagram, .probes = x.mtu_probes, .lost = x.mtu_probes_lost, .black_holes = x.mtu_black_holes };
        // The next connection of this world is a later one.
        w.now_ms = @max(w.now_ms, s.held.began_ms + @as(i64, @intCast((s.c.now - s.c.created) / std.time.ns_per_ms)));
        s.c.deinit();
        s.gpa.destroy(s.c);
        s.pool.deinit();
        s.gpa.destroy(s.pool);
        s.gpa.destroy(s.held);
        s.* = undefined;
    }

    pub fn receive(s: *Subject, now: api.Instant, d: anytype) void {
        s.c.receive(now, .{ .local = d.local, .remote = d.remote, .ecn = d.ecn, .bytes = d.bytes });
        while (s.c.cidRequest()) |r| switch (r) {
            .wanted => {
                s.cids += 1;
                const cid = cidOf(s.seed, s.cids * 2 + @backingInt(s.c.side), s.c.local_cid.len);
                s.c.addLocalCid(&cid, &tokenOf(&cid)) catch unreachable; // it was wanted
            },
            .retired => {},
        };
    }

    pub fn handleTimeout(s: *Subject, now: api.Instant) void {
        s.c.handleTimeout(now);
    }

    pub fn transmit(s: *Subject, now: api.Instant, out: []u8, max: u16) ?quic.connection.Transmit {
        return proof.transmit(s.c, now, out, max) catch |err| std.debug.panic("{t}", .{err});
    }

    pub fn nextTimeout(s: *const Subject) ?api.Instant {
        return s.c.nextTimeout();
    }

    pub fn event(s: *Subject) ?api.Event {
        if (s.begin) {
            s.begin = false;
            return .{ .connected = .{ .alpn = s.c.alpn(), .early = true } };
        }
        if (s.c.notice()) |n| switch (n) {
            .connected => |x| {
                if (s.held.setup.new_token and s.c.side == .server) s.c.sendNewToken("a token") catch {};
                return .{ .connected = .{ .alpn = x.alpn, .early = x.early } };
            },
            .handshake_confirmed => return .handshake_confirmed,
            .signature_needed => return .signature_needed,
            // The story has one thread: judged here, as a caller with more would have it judged there.
            .chain_needed => if (s.c.chainRequest()) |req| s.c.provideChain(&tlsclient.quic.checkChain(&req)),
            .new_token => |t| return .{ .new_token = t },
            .path_changed => |a| return .{ .path_changed = a },
            // The simulation's story does not send datagrams, and its clients are moved by a NAT only.
            .datagram_room, .migrated, .probed => {},
        };
        return switch (s.c.event() orelse return null) {
            .early_data_rejected => .early_data_rejected,
            .stream_opened => |d| .{ .stream_opened = d },
            .streams_available => |d| .{ .streams_available = d },
            .readable => |id| .{ .readable = id },
            .writable => |id| .{ .writable = id },
            .stream_done => |id| .{ .stream_done = id },
            .stream_reset => |x| .{ .stream_reset = .{ .id = x.id, .code = x.code } },
            .stop_sending => |x| .{ .stop_sending = .{ .id = x.id, .code = x.code } },
            .closed => |x| .{ .closed = switch (x) {
                .idle_timeout => .idle_timeout,
                .handshake_timeout => .handshake_timeout,
                .path_lost => .path_lost,
                .stateless_reset => .stateless_reset,
                .version_mismatch => .version_mismatch,
                .peer_unreachable => .peer_unreachable,
                .local => |y| .{ .local = closeOf(y) },
                .peer => |y| .{ .peer = closeOf(y) },
            } },
        };
    }

    fn closeOf(x: quic.connection.Close) api.Close {
        return .{ .space = if (x.space == .transport) .transport else .application, .code = x.code, .frame_type = x.frame_type, .reason = x.reason };
    }

    pub fn openStream(s: *Subject, dir: api.Dir) Connection.OpenError!api.StreamId {
        return s.c.openStream(dir);
    }

    pub fn acceptStream(s: *Subject, dir: api.Dir) error{OutOfMemory}!?api.StreamId {
        return s.c.acceptStream(dir);
    }

    pub fn peek(s: *Subject, id: api.StreamId) Connection.ReadError!quic.connection.Readable {
        return s.c.peek(id);
    }

    pub fn consume(s: *Subject, id: api.StreamId, n: usize) void {
        s.c.consume(id, n);
    }

    pub fn write(s: *Subject, id: api.StreamId, bytes: []const u8) Connection.WriteError!usize {
        return s.c.write(id, bytes);
    }

    pub fn writeBorrowed(s: *Subject, id: api.StreamId, bytes: []const u8) Connection.WriteError!usize {
        return s.c.writeBorrowed(id, bytes, .{});
    }

    pub fn finish(s: *Subject, id: api.StreamId) Connection.FinishError!void {
        return s.c.finish(id);
    }

    pub fn reset(s: *Subject, id: api.StreamId, code: u62) void {
        s.c.reset(id, code);
    }

    pub fn stopSending(s: *Subject, id: api.StreamId, code: u62) void {
        s.c.stopSending(id, code);
    }

    pub fn close(s: *Subject, now: api.Instant, code: u62, reason: []const u8) void {
        _ = now;
        s.c.close(code, reason);
    }

    pub fn inspect(s: *const Subject) api.Inspect {
        const v = s.c.inspect();
        return .{ .bytes_in_flight = v.bytes_in_flight, .sent_sum = v.sent_sum };
    }
};
