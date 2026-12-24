// SPDX-License-Identifier: MIT

//! The codecs as a connection will use them: write transport parameters, build an Initial packet in
//! place (header first, CRYPTO data behind its own header, Length patched last), then read the
//! datagram back and walk its frames. Packet protection is left out: `quic-crypto` seals the payload
//! and masks the header between the two halves. Then the streams of two ends joined by a buffer in
//! place of packets. Last a whole connection: handshake, a request and its answer, a close, both ends
//! in one process and the datagrams passed from hand to hand.

const std = @import("std");
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");

pub fn main(init: std.process.Init) !void {
    // The extension a client puts into its ClientHello.
    var params_buf: [128]u8 = undefined;
    const params: quic.transport_params.Parameters = .{
        .initial_max_data = 1 << 20,
        .initial_max_streams_bidi = 100,
        .max_idle_timeout_ms = 30_000,
        .initial_source_connection_id = try quic.Cid.init("client01"),
    };
    const params_len = try quic.transport_params.write(&params_buf, &params, .client, .{ .n = 7 });
    const hello = params_buf[0..params_len]; // stands for the ClientHello

    // One Initial packet, padded to the 1200 octets a client's datagram must have (RFC 9000 §14.1).
    var datagram: [1200]u8 = undefined;
    const header = try quic.packet.writeLong(&datagram, .{
        .version = .v1,
        .type = .initial,
        .dcid = "serverid",
        .scid = "client01",
        .pn = 0,
        .pn_len = try quic.packet_number.encodedLen(0, null),
    });
    const tag_len = 16;
    const payload = datagram[header.len .. datagram.len - tag_len];
    const head = try quic.frame.writeCryptoHeader(payload, 0, hello.len);
    @memcpy(payload[head..][0..hello.len], hello);
    const used = head + hello.len;
    _ = try (quic.frame.Frame{ .padding = payload.len - used }).write(payload[used..]);
    try quic.packet.setLength(&datagram, header, payload.len + tag_len);
    @memset(datagram[datagram.len - tag_len ..], 0); // where the AEAD tag goes

    // The receiving side.
    var walker = quic.packet.Walker.init(&datagram, .{ .short_dcid_len = 8 });
    while (walker.next()) |packet| {
        const initial = switch (packet) {
            .initial => |p| p,
            else => return error.Unexpected,
        };
        // Here the header protection comes off and the payload is opened.
        const first = initial.bytes[0];
        const start = initial.pn_offset + quic.packet.pnLen(first);
        var frames = quic.frame.Iterator.init(initial.bytes[start .. initial.bytes.len - tag_len]);
        while (try frames.next()) |frame| {
            if (!quic.rules.allowed(frame, .initial, .client)) return error.ProtocolViolation;
            switch (frame) {
                .crypto => |c| {
                    const got = try quic.transport_params.parse(c.data, .client);
                    std.debug.print("CRYPTO at {d}: max_data {d}, streams {d}\n", .{
                        c.offset, got.initial_max_data, got.initial_max_streams_bidi,
                    });
                },
                .padding => |n| std.debug.print("PADDING {d}\n", .{n}),
                else => return error.Unexpected,
            }
        }
    }

    try streams();
    try connection(init.io, init.gpa);
}

/// A request on a stream: what each end does with `quic.streams`.
fn streams() !void {
    var pool: quic.pool.Pool = .init(std.heap.page_allocator, .{});
    defer pool.deinit();
    var client: quic.streams.Streams = .init(&pool, .client, .{});
    defer client.deinit();
    var server: quic.streams.Streams = .init(&pool, .server, .{});
    defer server.deinit();
    // What each end's transport parameters say.
    var from_client: quic.transport_params.Parameters = .{};
    var from_server: quic.transport_params.Parameters = .{};
    client.transportParameters(&from_client);
    server.transportParameters(&from_server);
    client.setPeerLimits(&from_server);
    server.setPeerLimits(&from_client);

    const id = try client.openStream(.bidi);
    _ = try client.write(id, "GET /"); // copied; `writeBorrowed` does not copy
    try client.finish(id);

    // Times are nanoseconds on the connection's clock, `rtt` 0 while not measured.
    const now: quic.Instant = 0;
    const rtt: u64 = 0;
    var payload: [1200]u8 = undefined;
    const w = try client.writeFrames(&payload, now, rtt);
    // The connection keeps `w.record` with the packet.

    var frames = quic.frame.Iterator.init(payload[0..w.len]);
    while (try frames.next()) |frame| {
        // A fault closes the connection.
        if (try server.onFrame(frame, frames.frameType())) |_| return error.Fault;
    }
    // Events have to be drained: a stream is freed, and the peer gets new ones, only then.
    while (server.event()) |event| switch (event) {
        .stream_opened => |dir| while (try server.acceptStream(dir)) |_| {},
        .readable => |s| while (true) {
            const r = try server.peek(s); // no copy
            if (r.bytes.len == 0 and !r.fin) break;
            std.debug.print("stream {d}: {s}\n", .{ @backingInt(s), r.bytes });
            server.consume(s, r.bytes.len); // gives flow control back
            if (r.fin) break;
        },
        else => {},
    };

    // Once per record, when the packet is acknowledged; `onLost` when it is declared lost.
    try client.onAcked(w.record);
    while (client.event()) |_| {}
}

/// One end of the connection below. A program has a socket where this has the other end.
const End = struct {
    c: quic.Connection,

    /// Sends what there is to send: `transmit` until it gives null, after every other call.
    fn flush(e: *End, now: quic.Instant, to: *End) void {
        var buf: [16 * 1200]u8 = undefined;
        while (e.c.transmit(now, &buf, 16)) |t| {
            var at: usize = 0;
            while (at < t.len) : (at += t.segment_size) {
                const bytes = buf[at..@min(t.len, at + t.segment_size)];
                to.c.receive(now, .{ .local = t.remote, .remote = t.local, .ecn = t.ecn, .bytes = bytes });
            }
        }
    }

    /// `notice` for whoever drives the connection, then `event` for whoever uses its streams.
    fn events(e: *End, name: []const u8) !void {
        while (e.c.notice()) |n| switch (n) {
            .connected => |x| std.debug.print("{s}: connected, protocol {s}\n", .{ name, x.alpn }),
            else => {},
        };
        while (e.c.event()) |x| switch (x) {
            .stream_opened => |dir| while (try e.c.acceptStream(dir)) |_| {},
            .readable => |id| while (true) {
                const r = e.c.peek(id) catch break;
                if (r.bytes.len == 0 and !r.fin) break;
                std.debug.print("{s}: stream {d}: {s}\n", .{ name, @backingInt(id), r.bytes });
                const answer = r.fin and e.c.side == .server;
                e.c.consume(id, r.bytes.len);
                if (answer) {
                    _ = try e.c.write(id, "hello back");
                    try e.c.finishStream(id);
                }
                if (r.fin) break;
            },
            .closed => |why| std.debug.print("{s}: closed ({t})\n", .{ name, why }),
            else => {},
        };
    }
};

fn connection(io: std.Io, gpa: std.mem.Allocator) !void {
    // The server's certificate and key; here the test certificate of `tlsserver`.
    const chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
    const key: std.crypto.sign.Ed25519.SecretKey = try .fromBytes(tlsserver.test_fixtures.ed25519_secret);
    const certificate: tlsserver.CertifiedKey = .{ .chain = &chain, .key = .{ .ed25519 = &key } };
    var secure: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
    try io.randomSecure(&secure);
    var csprng: std.Random.DefaultCsprng = .init(secure);
    // `Connection` puts the transport parameters in.
    const quic_mode: tlsserver.server.Quic = .{ .transport_parameters = "" };
    const server_tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{"example"},
        .random = csprng.random(),
        .quic = &quic_mode,
    };
    var client_random: [tlsclient.Client.Options.entropy_len]u8 = undefined;
    try io.randomSecure(&client_random);
    const client_tls: tlsclient.quic.Options = .{
        .host = .{ .explicit = "localhost" },
        // A program gives its trusted certificates.
        .ca = .self_signed,
        .alpn_protocols = &.{"example"},
        .transport_parameters = "",
        .realtime_now = .{ .nanoseconds = 1_797_984_000 * std.time.ns_per_s },
        .entropy = &client_random,
    };

    // Connection IDs, reset token and seeds are random and never used twice.
    var random: [104]u8 = undefined;
    try io.randomSecure(&random);
    const client_cid = try quic.Cid.init(random[0..8]);
    const server_cid = try quic.Cid.init(random[8..16]);
    const first_dcid = try quic.Cid.init(random[16..24]);
    const client_addr: quic.Address = .{ .ip4 = .loopback(50_000) };
    const server_addr: quic.Address = .{ .ip4 = .loopback(443) };

    // One pool and one configuration for all connections of a thread.
    var pool: quic.pool.Pool = .init(gpa, .{});
    defer pool.deinit();
    const config: quic.connection.Config = .{};
    var now: quic.Instant = 0;

    var client: End = undefined;
    try client.c.init(.{
        .now = now,
        .config = &config,
        .tls = .{ .client = &client_tls },
        .pool = &pool,
        .seed = random[40..72],
        .local = client_addr,
        .remote = server_addr,
        .local_cid = client_cid,
        .original_dcid = first_dcid,
    });
    defer client.c.deinit();
    // An endpoint makes this one when an Initial with an unknown connection ID arrives, from that
    // packet's header.
    var server: End = undefined;
    try server.c.init(.{
        .now = now,
        .config = &config,
        .tls = .{ .server = &server_tls },
        .pool = &pool,
        .seed = random[72..104],
        .local = server_addr,
        .remote = client_addr,
        .local_cid = server_cid,
        .remote_cid = client_cid,
        .original_dcid = first_dcid,
        .reset_token = random[24..40],
    });
    defer server.c.deinit();

    var asked = false;
    var closed = false;
    while (!client.c.finished() or !server.c.finished()) {
        client.flush(now, &server);
        server.flush(now, &client);
        try client.events("client");
        try server.events("server");
        if (!asked and client.c.state != .handshaking) {
            asked = true;
            const id = try client.c.openStream(.bidi);
            _ = try client.c.write(id, "hello");
            try client.c.finishStream(id);
        } else if (asked and !closed and now > 1 * std.time.ns_per_s) {
            closed = true;
            client.c.close(0, "done");
        }
        // Nothing arrives by itself here, so wait for the next timer, at most a tenth of a second.
        now += 100 * std.time.ns_per_ms;
        for ([_]*End{ &client, &server }) |e| if (e.c.nextTimeout()) |t| if (t <= now) e.c.handleTimeout(now);
    }
}
