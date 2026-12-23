// SPDX-License-Identifier: MIT

//! quic — QUIC (RFC 9000): everything that turns octets into values and back, and the buffers of a
//! stream. There is no connection yet; loss recovery, streams and the connection are built on these.
//!
//! - `packet`: long, short, Retry and Version Negotiation headers of version 1 and 2, coalesced
//!   datagrams, unknown versions by the invariants of RFC 8999. Header protection stays on.
//! - `frame`: every frame of RFC 9000 §19; `rules` says which may stand where.
//! - `transport_params`: the TLS extension of §18.
//! - `varint`, `packet_number`, `StreamId`, `TransportError`.
//!
//! - `recv_buffer`, `send_buffer`, `flow`, `pool`: the two directions of one byte stream and their
//!   flow control.
//!
//! Nothing does I/O or reads a clock, and no input makes a function panic: any octets give a value
//! or an error. The codecs allocate nothing and their values borrow from the input; the streams take
//! one allocator. Packet protection is `quic-crypto`.

const std = @import("std");
const quic_crypto = @import("quic-crypto");

pub const varint = @import("varint.zig");
pub const packet_number = @import("packet_number.zig");
pub const packet = @import("packet.zig");
pub const frame = @import("frame.zig");
pub const rules = @import("rules.zig");
pub const transport_params = @import("transport_params.zig");
pub const pool = @import("pool.zig");
pub const recv_buffer = @import("recv_buffer.zig");
pub const send_buffer = @import("send_buffer.zig");
pub const flow = @import("flow.zig");

const types = @import("types.zig");
pub const Instant = types.Instant;
pub const Address = types.Address;
pub const Side = types.Side;
pub const Dir = types.Dir;
pub const Ecn = types.Ecn;
pub const StreamId = types.StreamId;
pub const Cid = types.Cid;
pub const max_cid_len = types.max_cid_len;
pub const TransportError = @import("error_code.zig").TransportError;
pub const Version = quic_crypto.Version;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "QUIC (RFC 9000) wire codecs — varints, packet numbers, version 1 and 2 headers with coalescing, every frame, the frame-by-packet-type table, transport parameters; total parsers without allocation; stream buffers; no connection yet.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    // Pure transforms of caller-owned octets; no shared or global state.
    .concurrency = .reentrant,
    .model_after = "ngtcp2 (behaviour), quinn-proto (API shape)",
    .deps = .{"quic-crypto"},
};

test {
    _ = varint;
    _ = types;
    _ = @import("error_code.zig");
    _ = packet_number;
    _ = packet;
    _ = frame;
    _ = rules;
    _ = transport_params;
    _ = @import("cursor.zig");
    _ = @import("range_set.zig");
    _ = pool;
    _ = recv_buffer;
    _ = send_buffer;
    _ = flow;
    _ = @import("packet_test.zig");
    _ = @import("frame_test.zig");
    _ = @import("params_test.zig");
    _ = @import("vectors_test.zig");
    _ = @import("buffers_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("nopanic_test.zig");
}
