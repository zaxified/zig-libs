// SPDX-License-Identifier: MIT

//! quic — QUIC (RFC 9000) on the wire: everything that turns octets into values and back, and loss
//! recovery on top of it. There is no connection here.
//!
//! - `packet`: long, short, Retry and Version Negotiation headers of version 1 and 2, coalesced
//!   datagrams, unknown versions by the invariants of RFC 8999. Header protection stays on.
//! - `frame`: every frame of RFC 9000 §19; `rules` says which may stand where.
//! - `transport_params`: the TLS extension of §18.
//! - `varint`, `packet_number`, `StreamId`, `TransportError`.
//! - `recovery`: loss detection, probe timeouts, congestion control, pacing and ECN of a connection
//!   (RFC 9002); `congestion` and `ack_tracker` are its parts.
//!
//! Nothing does I/O or reads a clock, only `recovery` allocates, and no input makes a function panic:
//! any octets give a value or an error. Parsed values borrow from the input. Packet protection is `quic-crypto`.

const std = @import("std");
const quic_crypto = @import("quic-crypto");

pub const varint = @import("varint.zig");
pub const packet_number = @import("packet_number.zig");
pub const packet = @import("packet.zig");
pub const frame = @import("frame.zig");
pub const rules = @import("rules.zig");
pub const transport_params = @import("transport_params.zig");
pub const recovery = @import("recovery.zig");
pub const congestion = @import("congestion.zig");
pub const ack_tracker = @import("ack_tracker.zig");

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
    .doc = "QUIC (RFC 9000) wire codecs — varints, packet numbers, version 1 and 2 headers with coalescing, every frame, the frame-by-packet-type table, transport parameters; total parsers without allocation; loss recovery, NewReno and CUBIC, pacing and ECN (RFC 9002) without I/O; no connection yet.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    // Caller-owned octets and values; no shared or global state.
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
    _ = recovery;
    _ = congestion;
    _ = ack_tracker;
    _ = @import("recovery_path.zig");
    _ = @import("sent_packets.zig");
    _ = @import("congestion_cubic.zig");
    _ = @import("pacer.zig");
    _ = @import("recovery_parts_test.zig");
    _ = @import("recovery_test.zig");
    _ = @import("recovery_oracle_test.zig");
    _ = @import("congestion_vectors_test.zig");
    _ = @import("recovery_net_test.zig");
    _ = @import("recovery_fuzz_test.zig");
    _ = @import("packet_test.zig");
    _ = @import("frame_test.zig");
    _ = @import("params_test.zig");
    _ = @import("vectors_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("nopanic_test.zig");
    _ = @import("sim/toy.zig");
    _ = @import("sim/run_test.zig");
    _ = @import("sim/net_test.zig");
    _ = @import("sim/scripts_test.zig");
    _ = @import("sim/rig_test.zig");
}
