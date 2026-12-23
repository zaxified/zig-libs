// SPDX-License-Identifier: MIT

//! The codecs as a connection will use them: write transport parameters, build an Initial packet in
//! place (header first, CRYPTO data behind its own header, Length patched last), then read the
//! datagram back and walk its frames. Packet protection is left out: `quic-crypto` seals the payload
//! and masks the header between the two halves.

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
}
