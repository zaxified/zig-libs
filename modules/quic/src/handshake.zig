// SPDX-License-Identifier: MIT

//! The TLS 1.3 handshake of one QUIC connection (RFC 9001 §4): `tlsserver` or `tlsclient` on one
//! side, a sink on the other. Nothing here knows packets, numbers, streams or time: handshake octets
//! go in per encryption level, and everything that comes out goes to the sink at once.
//!
//! A sink is a pointer to any type with
//!
//!     fn cryptoOut(s, level: Level, bytes: []const u8) error{OutOfMemory}!void
//!     fn installSecret(s, dir: Direction, level: Level, suite: Suite, secret: []const u8) error{OutOfMemory}!void
//!     fn peerParameters(s, bytes: []const u8) void
//!     fn alert(s, code: TransportError) void
//!
//! It is called only from inside `start`, `feed` and `provideSignature`, copies what it wants to
//! keep, and must not call back. A secret comes before the first octets of its level and before
//! `peerParameters` of a client; `peerParameters` comes once, before `Progress.done`, and at a
//! client only when the server is authenticated. `alert` is the last call: the handshake is dead.

const std = @import("std");
const Allocator = std.mem.Allocator;
const quic_crypto = @import("quic-crypto");
const tlsclient = @import("tlsclient");
const tlsserver = @import("tlsserver");
const types = @import("types.zig");
const keys = @import("keys.zig");
const TransportError = @import("error_code.zig").TransportError;
const Server = tlsserver.Server;
const QuicClient = tlsclient.QuicClient;

pub const Level = keys.Level;
pub const Direction = keys.Direction;
pub const Suite = quic_crypto.Suite;

/// What each side is configured with. Borrowed as `tlsserver.Config` and `tlsclient.quic.Options`
/// say, but for `transport_parameters`, which come from the transport.
pub const Tls = union(types.Side) {
    client: *const tlsclient.quic.Options,
    /// With `quic` set. Its `transport_parameters` are not used.
    server: *const tlsserver.Config,
};

pub const Limits = struct {
    /// Server: the longest handshake message taken from a client: its ClientHello, or with client
    /// authentication its certificate chain. Null: 8 KiB, 20 KiB with client authentication. These
    /// are 1 KiB to 16 MiB, or `create` refuses them.
    client_message: ?u32 = null,
    /// Server with a `CertificateSelector`: room for its longest first flight. The one of a fixed
    /// certificate is computed.
    server_flight: u32 = 16 * 1024,
    /// Client: the longest handshake message of a server beside its transport parameters: 8 KiB to
    /// 16 MiB.
    server_message: u32 = tlsclient.quic.default_input_len,

    pub fn valid(l: *const Limits) bool {
        // No handshake message can be longer (RFC 8446 §4).
        const most = 1 << 24;
        return (l.client_message orelse 1024) >= 1024 and (l.client_message orelse 0) <= most and
            l.server_flight >= 1024 and l.server_flight <= most and
            l.server_message >= tlsclient.quic.min_input_len and l.server_message <= most;
    }
};

pub const Progress = struct {
    /// The peer is authenticated, every secret was given out. A server may be destroyed.
    done: bool = false,
    /// 0-RTT was accepted, or (client) rejected.
    early: ?bool = null,
    /// The certificate key is elsewhere: answer `signatureRequest` with `provideSignature`.
    signature_needed: bool = false,
    /// Client with `tlsclient.quic.Options.chain_elsewhere`: the path of the server's chain is judged
    /// elsewhere: answer `chainRequest` with `provideChain`.
    chain_needed: bool = false,
};

pub const CreateError = error{ OutOfMemory, InvalidConfig };

/// The pieces a server's TLS reads its input in: room for one lies beside its longest message.
const fragment_room = 1024;

const ClientEngine = struct { tls: QuicClient, options: tlsclient.quic.Options, in: []u8, out: []u8 };
const ServerEngine = struct {
    tls: Server,
    joiner: []u8,
    out: []u8,
    peer: []u8,
    ech: []u8,
    /// `refuseEarly`: the caller's configuration, but for that.
    own: ?*Own = null,

    const Own = struct { config: tlsserver.Config, quic: tlsserver.server.Quic };
};

pub const Handshake = struct {
    gpa: Allocator,
    /// Apart, because the one of a client is many times larger.
    engine: union(types.Side) { client: *ClientEngine, server: *ServerEngine },
    /// What `installSecret` was called for, by direction and level.
    given: [2]u4 = @splat(0),
    params_given: bool = false,
    early_reported: bool = false,
    failed: bool = false,
    /// Client: `Progress.chain_needed` was said and `provideChain` has not been called.
    chain_out: bool = false,
    /// Client: `connection.Config.client_key_log`, set before `start`.
    key_log: ?tlsserver.KeyLog = null,
    /// The longest message taken from the peer.
    longest: u32 = 0,
    params_len: u16,
    resumption_len: u8 = 0,
    params: [max_parameters]u8 = undefined,
    resumption: [max_resumption]u8 = undefined,

    /// Our transport parameters at most, and the data in our tickets.
    pub const max_parameters = 512;
    pub const max_resumption = 128;

    /// `params` are our encoded transport parameters, `resumption` (server) what a ticket shall carry
    /// for `Quic.accept_early`; both are copied. A client's `start` is the next call.
    pub fn create(gpa: Allocator, tls: Tls, limits: Limits, params: []const u8, resumption: []const u8) CreateError!*Handshake {
        if (!limits.valid() or params.len > max_parameters or resumption.len > max_resumption) return error.InvalidConfig;
        const h = try gpa.create(Handshake);
        errdefer gpa.destroy(h);
        h.* = .{ .gpa = gpa, .engine = undefined, .params_len = @intCast(params.len), .resumption_len = @intCast(resumption.len) };
        @memcpy(h.params[0..params.len], params);
        @memcpy(h.resumption[0..resumption.len], resumption);
        switch (tls) {
            .client => |o| {
                const e = try gpa.create(ClientEngine);
                errdefer gpa.destroy(e);
                h.engine = .{ .client = e };
                e.options = o.*;
                e.options.transport_parameters = h.params[0..params.len];
                h.longest = limits.server_message;
                e.in = try gpa.alloc(u8, h.longest);
                errdefer gpa.free(e.in);
                e.out = try gpa.alloc(u8, QuicClient.outputLen(&e.options));
                errdefer gpa.free(e.out);
                e.tls.initInto(&e.options, .{ .in = e.in, .out = e.out }) catch return error.InvalidConfig;
            },
            .server => |cfg| {
                const message = limits.client_message orelse if (cfg.client_auth != null) @as(u32, 20 * 1024) else 8 * 1024;
                h.longest = message;
                const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLenFor(message, fragment_room));
                errdefer gpa.free(joiner);
                const flight = switch (cfg.certificate) {
                    .fixed => |ck| tlsserver.server.minOutputLen(cfg, ck) + params.len,
                    .select => limits.server_flight,
                };
                const out = try gpa.alloc(u8, flight);
                errdefer gpa.free(out);
                const peer = try gpa.alloc(u8, if (cfg.client_auth) |a| tlsserver.server.peerBufferLen(a.max_leaf_len) else 0);
                errdefer gpa.free(peer);
                const ech = try gpa.alloc(u8, if (cfg.ech) |x| tlsserver.ech.bufferLen(x.max_client_hello_len) else 0);
                errdefer gpa.free(ech);
                const e = try gpa.create(ServerEngine);
                errdefer gpa.destroy(e);
                h.engine = .{ .server = e };
                e.* = .{ .tls = .init(cfg, joiner, out), .joiner = joiner, .out = out, .peer = peer, .ech = ech };
                const s = &e.tls;
                s.setQuicFragmentRoom(fragment_room) catch return error.InvalidConfig;
                if (peer.len != 0) s.setPeerBuffer(peer);
                if (ech.len != 0) s.setEchBuffer(ech);
                s.setQuicTransportParameters(h.params[0..params.len]) catch return error.InvalidConfig;
                s.setQuicResumptionData(h.resumption[0..resumption.len]) catch return error.InvalidConfig;
            },
        }
        return h;
    }

    /// Server, before anything was fed: no 0-RTT is taken, whatever the client's ticket allows.
    pub fn refuseEarly(h: *Handshake) error{OutOfMemory}!void {
        const e = h.engine.server;
        const own = try h.gpa.create(ServerEngine.Own);
        own.* = .{ .config = e.tls.config.*, .quic = e.tls.config.quic.?.* };
        own.quic.accept_early = .{ .ctx = null, .accept = never };
        own.config.quic = &own.quic;
        e.tls.config = &own.config;
        e.own = own;
    }

    fn never(_: ?*anyopaque, _: []const u8) bool {
        return false;
    }

    /// Wipes every secret and frees.
    pub fn destroy(h: *Handshake) void {
        const gpa = h.gpa;
        switch (h.engine) {
            .client => |e| {
                e.tls.deinit();
                gpa.free(e.in);
                gpa.free(e.out);
                gpa.destroy(e);
            },
            .server => |e| {
                e.tls.deinit();
                gpa.free(e.joiner);
                gpa.free(e.out);
                gpa.free(e.peer);
                gpa.free(e.ech);
                if (e.own) |own| gpa.destroy(own);
                gpa.destroy(e);
            },
        }
        gpa.destroy(h);
    }

    /// Client: the ClientHello, and the 0-RTT write secret when a session allows it. Nothing at a
    /// server.
    pub fn start(h: *Handshake, sink: anytype) error{OutOfMemory}!void {
        if (h.engine == .client) try h.pump(sink);
    }

    /// Handshake octets the peer sent at `level`, in order, each once, cut anywhere.
    pub fn feed(h: *Handshake, level: Level, octets: []const u8, sink: anytype) error{OutOfMemory}!Progress {
        var p: Progress = .{};
        if (h.failed) return p;
        switch (h.engine) {
            .client => |e| {
                const r = e.tls.feed(@fromBackingInt(@backingInt(level)), octets) catch {
                    h.dead(sink, if (e.tls.errorCode()) |c| @fromBackingInt(@intCast(c)) else .internal_error);
                    return p;
                };
                p.early = r.early_data;
                try h.clientStep(e, &r, &p, sink);
            },
            .server => |e| {
                const r = e.tls.quicFeed(@fromBackingInt(@backingInt(level)), octets) catch {
                    h.serverDead(sink);
                    return p;
                };
                if (r.transport_parameters) |b| h.parameters(sink, b);
                if (r.event) |ev| switch (ev) {
                    .handshake_done => p.done = true,
                    .signature_needed => p.signature_needed = true,
                    else => {},
                };
                try h.pump(sink);
                h.serverEarly(&p);
            },
        }
        return p;
    }

    /// Client: `ns` have passed since `create`, for the arrival time of the tickets fed after this. The
    /// clock is `realtime_now` and what passed since; an owner who gave none (0) gets none.
    pub fn elapsed(h: *Handshake, ns: u64) void {
        const e = if (h.engine == .client) h.engine.client else return;
        const began = e.options.realtime_now.nanoseconds;
        if (began != 0) e.tls.setTime(.{ .nanoseconds = began +| ns });
    }

    /// What an offloaded key has to sign, while `Progress.signature_needed` is unanswered.
    pub fn signatureRequest(h: *const Handshake) ?tlsserver.SignatureRequest {
        return switch (h.engine) {
            .client => null,
            .server => |e| e.tls.signatureRequest(),
        };
    }

    /// The answer; the server's flight goes to the sink. Ignored when nothing was asked for.
    pub fn provideSignature(h: *Handshake, signature: []const u8, sink: anytype) error{OutOfMemory}!void {
        if (h.signatureRequest() == null) return;
        const s = &h.engine.server.tls;
        s.provideSignature(signature) catch {
            h.serverDead(sink);
            return;
        };
        try h.pump(sink);
    }

    fn clientStep(h: *Handshake, e: *ClientEngine, r: *const tlsclient.quic.Result, p: *Progress, sink: anytype) error{OutOfMemory}!void {
        p.done = r.handshake_done;
        p.chain_needed = r.chain_needed;
        if (r.chain_needed) h.chain_out = true;
        try h.pump(sink);
        if (p.done) if (e.tls.peerTransportParameters()) |b| h.parameters(sink, b);
    }

    /// What to judge while `Progress.chain_needed` is unanswered (`tlsclient.quic.checkChain`, on any thread). Its
    /// chain lies in this object's memory, unchanged until `destroy`.
    pub fn chainRequest(h: *const Handshake) ?tlsclient.quic.ChainRequest {
        return switch (h.engine) {
            // A handshake of a client fails with its TLS, which has no request then.
            .client => |e| e.tls.chainRequest(),
            .server => null,
        };
    }

    /// A request went out and no verdict has come: whoever judges it may still read the chain.
    pub fn chainOwed(h: *const Handshake) bool {
        return h.chain_out;
    }

    /// The verdict; the client's flight, its secrets and the server's parameters go to the sink, or the alert
    /// of a chain that is not trusted. Ignored when nothing was asked for.
    pub fn provideChain(h: *Handshake, verdict: *const tlsclient.quic.ChainVerdict, sink: anytype) error{OutOfMemory}!Progress {
        var p: Progress = .{};
        h.chain_out = false;
        if (h.chainRequest() == null) return p;
        const e = h.engine.client;
        const r = e.tls.provideChain(verdict) catch {
            h.dead(sink, if (e.tls.errorCode()) |c| @fromBackingInt(@intCast(c)) else .internal_error);
            return p;
        };
        try h.clientStep(e, &r, &p, sink);
        return p;
    }

    /// The protocol agreed on, or offered for 0-RTT; null before.
    pub fn alpn(h: *const Handshake) ?[]const u8 {
        return switch (h.engine) {
            .client => |e| e.tls.alpnProtocol() orelse if (e.tls.earlyOffer()) |o| o.alpn_protocol else null,
            .server => |e| e.tls.alpnProtocol(),
        };
    }

    /// Client: the server's transport parameters 0-RTT data goes out under (RFC 9000 §7.4.1); null
    /// without an offer.
    pub fn rememberedParameters(h: *const Handshake) ?[]const u8 {
        return switch (h.engine) {
            .client => |e| if (e.tls.earlyOffer()) |o| o.transport_parameters else null,
            .server => null,
        };
    }

    /// Server: the client's certificate and the name it asked for, valid until `destroy`.
    pub fn peerCertificate(h: *const Handshake) ?[]const u8 {
        return switch (h.engine) {
            .client => null,
            .server => |e| e.tls.peerCertificate(),
        };
    }

    pub fn serverName(h: *const Handshake) ?[]const u8 {
        return switch (h.engine) {
            .client => null,
            .server => |e| e.tls.serverName(),
        };
    }

    /// Whether the session of a ticket was taken up; final from `Progress.done` on.
    pub fn resumed(h: *const Handshake) bool {
        return switch (h.engine) {
            .client => |e| e.tls.didResume(),
            .server => |e| e.tls.isResumed(),
        };
    }

    /// Client, from `Progress.done` on: what reads the server's tickets into the session cache when this object is gone, with what it
    /// has of one that came in part. Null where no ticket would be kept: a server, a client without a session cache or without a
    /// place in it, a handshake that failed.
    pub fn tickets(h: *const Handshake, gpa: Allocator) error{OutOfMemory}!?*Tickets {
        const e = if (h.engine == .client and !h.failed) h.engine.client else return null;
        if (e.options.session_cache == null) return null;
        const t = try gpa.create(Tickets);
        if (t.reader.initInto(&e.tls)) {
            t.began = e.options.realtime_now.nanoseconds;
            return t;
        }
        gpa.destroy(t);
        return null;
    }

    fn serverEarly(h: *Handshake, p: *Progress) void {
        if (h.early_reported or !h.engine.server.tls.earlyDataAccepted()) return;
        h.early_reported = true;
        p.early = true;
    }

    fn parameters(h: *Handshake, sink: anytype, bytes: []const u8) void {
        if (h.params_given) return;
        h.params_given = true;
        sink.peerParameters(bytes);
    }

    fn serverDead(h: *Handshake, sink: anytype) void {
        h.dead(sink, if (h.engine.server.tls.quicAlert()) |a| .fromAlert(@backingInt(a)) else .internal_error);
    }

    fn dead(h: *Handshake, sink: anytype, code: TransportError) void {
        h.failed = true;
        sink.alert(code);
    }

    /// Every secret and every octet that is there and was not given out yet.
    fn pump(h: *Handshake, sink: anytype) error{OutOfMemory}!void {
        for ([_]Level{ .early, .handshake, .application }) |level| {
            for ([_]Direction{ .read, .write }) |dir| {
                const mark = @as(u4, 1) << @backingInt(level);
                if (h.given[@backingInt(dir)] & mark != 0) continue;
                const secret = h.secretOf(dir, level) orelse continue;
                const suite = Suite.fromTls(h.suiteOf(level) orelse continue) orelse continue;
                try sink.installSecret(dir, level, suite, secret);
                h.given[@backingInt(dir)] |= mark;
                h.logSecret(dir, level, secret);
            }
        }
        switch (h.engine) {
            .client => |e| while (e.tls.output()) |o| {
                try sink.cryptoOut(@fromBackingInt(@backingInt(o.level)), o.data);
                e.tls.discardOutput(o.data.len);
            },
            .server => |e| while (e.tls.quicOutput()) |o| {
                try sink.cryptoOut(@fromBackingInt(@backingInt(o.level)), o.data);
                e.tls.discardOutput(o.data.len);
            },
        }
    }

    /// A client's secret to `key_log`, once: `given` says it was not there before. A server logs
    /// through `tlsserver.Config.key_log`, which has the exporter secret as well.
    fn logSecret(h: *const Handshake, dir: Direction, level: Level, secret: []const u8) void {
        const k = h.key_log orelse return;
        const e = switch (h.engine) {
            .client => |e| e,
            .server => return,
        };
        const label: tlsserver.KeyLog.Label = switch (level) {
            .initial => return, // its keys are public
            .early => .CLIENT_EARLY_TRAFFIC_SECRET,
            .handshake => if (dir == .write) .CLIENT_HANDSHAKE_TRAFFIC_SECRET else .SERVER_HANDSHAKE_TRAFFIC_SECRET,
            .application => if (dir == .write) .CLIENT_TRAFFIC_SECRET_0 else .SERVER_TRAFFIC_SECRET_0,
        };
        k.log(k.ctx, label, e.tls.clientRandom(), secret);
    }

    fn secretOf(h: *const Handshake, dir: Direction, level: Level) ?[]const u8 {
        return switch (h.engine) {
            .client => |e| e.tls.secret(if (dir == .read) .read else .write, @fromBackingInt(@backingInt(level))),
            .server => |e| e.tls.quicSecret(if (dir == .read) .read else .write, @fromBackingInt(@backingInt(level))),
        };
    }

    fn suiteOf(h: *const Handshake, level: Level) ?u16 {
        return switch (h.engine) {
            .client => |e| if (level == .early)
                @backingInt((e.tls.earlyOffer() orelse return null).cipher_suite)
            else
                @backingInt(e.tls.cipherSuite() orelse return null),
            .server => |e| @backingInt(e.tls.cipherSuite() orelse return null),
        };
    }
};

/// A client's reader of tickets for the time after its handshake object (→ `Handshake.tickets`): 3.4 KB in place of that object and
/// its buffers. The session cache of the client's options is lent to it.
pub const Tickets = struct {
    reader: tlsclient.quic.TicketReader,
    /// `realtime_now` of the client's options; 0 when its owner gave no clock.
    began: i96,

    /// Octets of the CRYPTO stream of 1-RTT packets, in order, each once, `ns` after the handshake object was made. What the
    /// connection ends with when the server broke a rule; the same again from every later call.
    pub fn feed(t: *Tickets, ns: u64, octets: []const u8) ?TransportError {
        if (t.began != 0) t.reader.setTime(.{ .nanoseconds = t.began +| ns });
        _ = t.reader.feed(octets) catch return @fromBackingInt(@intCast(t.reader.errorCode().?));
        return null;
    }
};

/// What follows the handshake in the CRYPTO stream of 1-RTT packets when no TLS object is left to
/// read it: the message headers are walked, across frames and without a buffer. A server's
/// NewSessionTicket is passed over; a TLS KeyUpdate, like anything else, is an error
/// (RFC 9001 §6).
pub const AfterHandshake = struct {
    head: [4]u8 = undefined,
    have: u3 = 0,
    /// Octets of the message body still to pass over.
    left: u24 = 0,

    const new_session_ticket = 4;

    /// How many messages began in `octets`.
    pub fn walk(w: *AfterHandshake, octets: []const u8) error{UnexpectedMessage}!u32 {
        var rest = octets;
        var messages: u32 = 0;
        while (rest.len != 0) {
            if (w.left != 0) {
                const n = @min(rest.len, w.left);
                w.left -= @intCast(n);
                rest = rest[n..];
                continue;
            }
            if (w.have == 0) {
                if (rest[0] != new_session_ticket) return error.UnexpectedMessage;
                messages += 1;
            }
            w.head[w.have] = rest[0];
            w.have += 1;
            rest = rest[1..];
            if (w.have == 4) {
                w.left = std.mem.readInt(u24, w.head[1..4], .big);
                w.have = 0;
            }
        }
        return messages;
    }
};
