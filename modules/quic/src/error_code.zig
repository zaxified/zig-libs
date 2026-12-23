// SPDX-License-Identifier: MIT

//! Transport error codes (RFC 9000 §20.1, RFC 9368 §10), as CONNECTION_CLOSE carries them.

const std = @import("std");

/// Open: a peer may send a code this list does not hold.
pub const TransportError = enum(u62) {
    no_error = 0x00,
    internal_error = 0x01,
    connection_refused = 0x02,
    flow_control_error = 0x03,
    stream_limit_error = 0x04,
    stream_state_error = 0x05,
    final_size_error = 0x06,
    frame_encoding_error = 0x07,
    transport_parameter_error = 0x08,
    connection_id_limit_error = 0x09,
    protocol_violation = 0x0a,
    invalid_token = 0x0b,
    application_error = 0x0c,
    crypto_buffer_exceeded = 0x0d,
    key_update_error = 0x0e,
    aead_limit_reached = 0x0f,
    no_viable_path = 0x10,
    version_negotiation_error = 0x11,
    _,

    /// The first code of the CRYPTO_ERROR range; a TLS alert is added to it (RFC 9001 §4.8).
    pub const crypto_base: u62 = 0x100;

    pub fn fromAlert(alert: u8) TransportError {
        return @fromBackingInt(crypto_base + @as(u62, alert));
    }

    /// The TLS alert of a CRYPTO_ERROR code, else null.
    pub fn cryptoAlert(e: TransportError) ?u8 {
        const v = @backingInt(e);
        if (v < crypto_base or v > crypto_base + 0xff) return null;
        return @intCast(v - crypto_base);
    }
};

const testing = std.testing;

test "codes and the CRYPTO_ERROR range" {
    try testing.expectEqual(@as(u62, 0x0a), @backingInt(TransportError.protocol_violation));
    try testing.expectEqual(@as(u62, 0x11), @backingInt(TransportError.version_negotiation_error));
    // handshake_failure (40) is 0x128.
    try testing.expectEqual(@as(u62, 0x128), @backingInt(TransportError.fromAlert(40)));
    try testing.expectEqual(@as(?u8, 40), TransportError.fromAlert(40).cryptoAlert());
    try testing.expectEqual(@as(?u8, 0), TransportError.fromAlert(0).cryptoAlert());
    try testing.expectEqual(@as(?u8, 255), TransportError.fromAlert(255).cryptoAlert());
    try testing.expectEqual(@as(?u8, null), TransportError.cryptoAlert(@fromBackingInt(0xff)));
    try testing.expectEqual(@as(?u8, null), TransportError.cryptoAlert(@fromBackingInt(0x200)));
}
