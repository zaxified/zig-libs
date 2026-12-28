// SPDX-License-Identifier: MIT

//! The error codes of HTTP/3 (RFC 9114 section 8.1). QPACK's three are with `qpack.ErrorCode`.

/// RFC 9297 section 5.2: a datagram or the capsule protocol could not be read, or a datagram came for a request that
/// has none.
pub const datagram_error: u62 = 0x33;
pub const no_error: u62 = 0x100;
pub const general_protocol_error: u62 = 0x101;
pub const internal_error: u62 = 0x102;
pub const stream_creation_error: u62 = 0x103;
pub const closed_critical_stream: u62 = 0x104;
pub const frame_unexpected: u62 = 0x105;
pub const frame_error: u62 = 0x106;
pub const excessive_load: u62 = 0x107;
pub const id_error: u62 = 0x108;
pub const settings_error: u62 = 0x109;
pub const missing_settings: u62 = 0x10a;
pub const request_rejected: u62 = 0x10b;
pub const request_cancelled: u62 = 0x10c;
pub const request_incomplete: u62 = 0x10d;
pub const message_error: u62 = 0x10e;
pub const connect_error: u62 = 0x10f;
pub const version_fallback: u62 = 0x110;
