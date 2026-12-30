// SPDX-License-Identifier: MIT

//! The shape of a subject under test: one end of one connection, sans-I/O. The declarations copy
//! those of `quic.Connection`. The rig never builds these types by name:
//! it passes anonymous literals and reads fields by name, so a subject may declare its own.
//!
//! A subject type `S` has:
//!
//!     pub const caps: api.Caps;
//!     pub fn init(gpa: std.mem.Allocator, setup: api.Setup) !S;
//!     pub fn deinit(s: *S) void;
//!     pub fn receive(s: *S, now: Instant, dgram: Datagram) void;
//!     pub fn handleTimeout(s: *S, now: Instant) void;
//!     pub fn transmit(s: *S, now: Instant, out: []u8, max_datagrams: u16) ?Transmit;
//!     pub fn nextTimeout(s: *const S) ?Instant;
//!     pub fn event(s: *S) ?Event;
//!     pub fn openStream(s: *S, dir: Dir) error{ StreamLimit, Closed }!StreamId;
//!     pub fn acceptStream(s: *S, dir: Dir) error{OutOfMemory}!?StreamId;
//!     pub fn peek(s: *S, id: StreamId) error{ UnknownStream, Reset }!Readable;
//!     pub fn consume(s: *S, id: StreamId, n: usize) void;
//!     pub fn write(s: *S, id: StreamId, bytes: []const u8) error{...}!usize;
//!     pub fn finish(s: *S, id: StreamId) error{...}!void;
//!     pub fn close(s: *S, now: Instant, code: u62, reason: []const u8) void;
//!     // needed only with the matching `caps`:
//!     pub fn writeBorrowed(s: *S, id: StreamId, bytes: []const u8) error{...}!usize;
//!     pub fn reset(s: *S, id: StreamId, code: u62) void;
//!     pub fn stopSending(s: *S, id: StreamId, code: u62) void;
//!     // optional, test builds:
//!     pub fn inspect(s: *const S) Inspect;
//!     pub fn traceKeys(setup: api.Setup, out: *api.TraceKeys) void; // for readable traces

const std = @import("std");
const quic = @import("../root.zig");
const quic_crypto = @import("quic-crypto");

pub const Instant = quic.Instant;
pub const Address = quic.Address;
pub const Ecn = quic.Ecn;
pub const Side = quic.Side;
pub const Dir = quic.Dir;
pub const StreamId = quic.StreamId;

pub const Datagram = struct { local: Address, remote: Address, ecn: Ecn = .not_ect, bytes: []u8 };

pub const Transmit = struct { local: Address, remote: Address, ecn: Ecn, len: usize, segment_size: u16 };

pub const Close = struct { space: enum { transport, application }, code: u62, frame_type: ?u62 = null, reason: []const u8 = "" };

pub const Closed = union(enum) { idle_timeout, handshake_timeout, path_lost, stateless_reset, version_mismatch, peer_unreachable, local: Close, peer: Close };

pub const Event = union(enum) {
    connected: struct { alpn: []const u8, early: bool },
    handshake_confirmed,
    early_data_rejected,
    stream_opened: Dir,
    readable: StreamId,
    writable: StreamId,
    stream_done: StreamId,
    stream_reset: struct { id: StreamId, code: u62 },
    stop_sending: struct { id: StreamId, code: u62 },
    streams_available: Dir,
    path_changed: Address,
    new_token: []const u8,
    signature_needed,
    closed: Closed,
};

pub const Readable = struct { bytes: []const u8, fin: bool };

/// What a subject can do. A workload that needs more is not run against it.
pub const Caps = struct {
    uni_streams: bool = false,
    server_streams: bool = false,
    borrowed_write: bool = false,
    reset: bool = false,
    stop_sending: bool = false,

    pub fn has(have: Caps, need: Caps) bool {
        inline for (@typeInfo(Caps).@"struct".field_names) |n| {
            if (@field(need, n) and !@field(have, n)) return false;
        }
        return true;
    }
};

/// What the rig gives a factory.
pub const Setup = struct {
    side: Side,
    local: Address,
    remote: Address,
    seed: u64,
    now: Instant,
    /// Whatever the test wants the factory to have (`Options.client_ctx` / `server_ctx`).
    ctx: ?*const anyopaque = null,
};

/// Totals a subject in a test build can give about itself. The rig demands they be equal.
pub const Inspect = struct {
    /// The number the congestion controller works with.
    bytes_in_flight: u64,
    /// The same, added up over the table of sent packets.
    sent_sum: u64,
};

/// Keys that let the rig decode what goes over the wire, for failure output. 1-RTT only.
pub const TraceKeys = struct {
    client: quic_crypto.Keys,
    server: quic_crypto.Keys,
    cid_len: u8,
};

pub fn address(last: u8, port: u16) Address {
    return .{ .ip4 = .{ .bytes = .{ 10, 0, 0, last }, .port = port } };
}

/// Address and port.
pub fn sameAddress(a: Address, b: Address) bool {
    return std.meta.eql(a, b);
}
