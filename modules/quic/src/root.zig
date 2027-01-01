// SPDX-License-Identifier: MIT

//! quic — QUIC (RFC 9000, 9001, 9002, 9369): an endpoint with many connections, one connection, client
//! or server, and the parts they are built of.
//!
//! - `Endpoint`: what one UDP socket needs around its connections: which one a datagram is for, new
//!   clients, Retry and tokens, Version Negotiation, stateless resets, connection IDs, timers, memory.
//!   No sockets, no threads, no path validation yet.
//! - `Connection`: datagrams, time and calls in; datagrams, one deadline and events out.
//! - `handshake`: TLS 1.3 (`tlsserver`, `tlsclient`) as octets per encryption level; `keys`: packet
//!   protection keys of a connection.
//! - `packet`: long, short, Retry and Version Negotiation headers of version 1 and 2, coalesced
//!   datagrams, unknown versions by the invariants of RFC 8999. Header protection stays on.
//! - `frame`: every frame of RFC 9000 §19; `rules` says which may stand where.
//! - `transport_params`: the TLS extension of §18.
//! - `varint`, `packet_number`, `StreamId`, `TransportError`.
//! - `recovery`: loss detection, probe timeouts, congestion control, pacing and ECN of a connection
//!   (RFC 9002); `congestion` and `ack_tracker` are its parts.
//! - `streams`: the stream table, state machines, flow control and priority scheduler of one
//!   connection, over `recv_buffer`, `send_buffer`, `flow` and the chunk `pool`.
//!
//! Nothing does I/O or reads a clock, and no input makes a function panic: any octets give a value
//! or an error. The codecs allocate nothing and their values borrow from the input; streams and
//! connection take one allocator, `recovery` takes one per call. The AEADs are in `quic-crypto`.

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
pub const streams = @import("streams.zig");
pub const recovery = @import("recovery.zig");
pub const congestion = @import("congestion.zig");
pub const ack_tracker = @import("ack_tracker.zig");
pub const keys = @import("keys.zig");
pub const qlog = @import("qlog.zig");
pub const handshake = @import("handshake.zig");
pub const connection = @import("connection.zig");
pub const Connection = connection.Connection;
pub const endpoint = @import("endpoint.zig");
pub const Endpoint = endpoint.Endpoint;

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
    .doc = "QUIC (RFC 9000, 9001, 9002, 9369), client and server, without I/O — an endpoint for many connections with Retry, tokens, Version Negotiation and stateless resets; a connection with TLS 1.3 handshake, 0-RTT, key update, streams with flow control and RFC 9218 scheduling, loss recovery with NewReno and CUBIC, pacing and ECN; the wire codecs on their own; the server follows a peer that moves, a client migrates on request; connection IDs of the caller's layout.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .both,
    // Caller-owned octets and values; no shared or global state.
    .concurrency = .reentrant,
    .model_after = "ngtcp2 (behaviour), quinn-proto (API shape)",
    .deps = .{ "quic-crypto", "tlsserver", "tlsclient", "keyedhash", "chachapoly" },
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
    _ = streams;
    _ = recovery;
    _ = congestion;
    _ = ack_tracker;
    _ = @import("ready_heap.zig");
    _ = @import("lost_runs.zig");
    _ = @import("recovery_path.zig");
    _ = @import("sent_packets.zig");
    _ = @import("congestion_cubic.zig");
    _ = @import("congestion_bbr.zig");
    _ = @import("classic_queue.zig");
    _ = @import("delivery_rate.zig");
    _ = @import("pacer.zig");
    _ = @import("recovery_parts_test.zig");
    _ = @import("recovery_test.zig");
    _ = @import("recovery_bbr_test.zig");
    _ = @import("recovery_oracle_test.zig");
    _ = @import("congestion_vectors_test.zig");
    _ = @import("recovery_net_test.zig");
    _ = @import("recovery_fuzz_test.zig");
    _ = @import("packet_test.zig");
    _ = @import("frame_test.zig");
    _ = @import("params_test.zig");
    _ = @import("vectors_test.zig");
    _ = @import("buffers_test.zig");
    _ = @import("burn_test.zig");
    _ = @import("streams_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("streams_fuzz_test.zig");
    _ = @import("nopanic_test.zig");
    _ = keys;
    _ = handshake;
    _ = connection;
    _ = @import("connection_ids.zig");
    _ = @import("datagram.zig");
    _ = @import("qlog_test.zig");
    _ = @import("connection_datagram_test.zig");
    _ = @import("handshake_test.zig");
    _ = @import("connection_test.zig");
    _ = @import("connection_unit_test.zig");
    _ = @import("connection_rules_test.zig");
    _ = @import("connection_parts_test.zig");
    _ = @import("connection_paths_test.zig");
    _ = @import("connection_mtu_test.zig");
    _ = @import("connection_ack_frequency_test.zig");
    _ = @import("connection_memory_test.zig");
    _ = @import("connection_fuzz_test.zig");
    _ = @import("connection_stackprobe_test.zig");
    _ = endpoint;
    _ = @import("used_tokens.zig");
    _ = @import("endpoint_test.zig");
    _ = @import("endpoint_parts_test.zig");
    _ = @import("endpoint_rules_test.zig");
    _ = @import("endpoint_hosts_test.zig");
    _ = @import("endpoint_paths_test.zig");
    _ = @import("endpoint_ceiling_test.zig");
    _ = @import("endpoint_load_test.zig");
    _ = @import("endpoint_attack_test.zig");
    _ = @import("endpoint_fuzz_test.zig");
    _ = @import("endpoint_stackprobe_test.zig");
    _ = @import("sim/toy.zig");
    _ = @import("sim/book.zig");
    _ = @import("amplification_test.zig");
    _ = @import("sim/run_test.zig");
    _ = @import("sim/net_test.zig");
    _ = @import("sim/scripts_test.zig");
    _ = @import("sim/rig_test.zig");
}
