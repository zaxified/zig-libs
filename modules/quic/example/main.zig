// SPDX-License-Identifier: MIT

//! The codecs as a connection will use them: write transport parameters, build an Initial packet in
//! place (header first, CRYPTO data behind its own header, Length patched last), then read the
//! datagram back and walk its frames. Packet protection is left out: `quic-crypto` seals the payload
//! and masks the header between the two halves. Then the streams of two ends joined by a buffer in
//! place of packets.

const std = @import("std");
const quic = @import("quic");

pub fn main() !void {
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
