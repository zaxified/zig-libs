// SPDX-License-Identifier: MIT

//! Which frame may stand in which packet and from whom (RFC 9000 §12.4 table 3 and §12.5), and how
//! a frame counts (§12.4, §9.1, RFC 9002 §2). One table, asked before a frame's own code.

const std = @import("std");
const frame = @import("frame.zig");
const Side = @import("types.zig").Side;
const packet_header = @import("packet.zig");
const TransportError = @import("error_code.zig").TransportError;
const Kind = frame.Kind;

/// The packet types that carry frames.
pub const PacketType = enum { initial, zero_rtt, handshake, one_rtt };

const Set = struct { initial: bool = false, zero_rtt: bool = false, handshake: bool = false, one_rtt: bool = false };

const Rule = struct {
    in: Set,
    /// null: either side may send it.
    only: ?Side = null,
    ack_eliciting: bool = true,
    probing: bool = false,
};

const all: Set = .{ .initial = true, .zero_rtt = true, .handshake = true, .one_rtt = true };
const no_0rtt: Set = .{ .initial = true, .handshake = true, .one_rtt = true };
const app: Set = .{ .zero_rtt = true, .one_rtt = true };
const one: Set = .{ .one_rtt = true };

fn rule(kind: Kind) Rule {
    return switch (kind) {
        .padding => .{ .in = all, .ack_eliciting = false, .probing = true },
        .ping => .{ .in = all },
        .ack => .{ .in = no_0rtt, .ack_eliciting = false },
        .reset_stream, .stop_sending, .stream => .{ .in = app },
        .crypto => .{ .in = no_0rtt },
        .new_token => .{ .in = one, .only = .server },
        .max_data, .max_stream_data, .max_streams => .{ .in = app },
        .data_blocked, .stream_data_blocked, .streams_blocked => .{ .in = app },
        .new_connection_id => .{ .in = app, .probing = true },
        // Table 3 lists it for 0-RTT; §12.5 says it cannot be sent there. The stricter one holds.
        .retire_connection_id => .{ .in = one },
        .path_challenge => .{ .in = app, .probing = true },
        .path_response => .{ .in = one, .probing = true },
        .connection_close => .{ .in = all, .ack_eliciting = false },
        .application_close => .{ .in = app, .ack_eliciting = false },
        .handshake_done => .{ .in = one, .only = .server },
    };
}

/// May `sender` put a frame of `kind` into a packet of type `packet`? A frame received where this
/// says no is a PROTOCOL_VIOLATION. A client never receives 0-RTT, so a server sends none.
pub fn allowed(kind: Kind, packet: PacketType, sender: Side) bool {
    if (packet == .zero_rtt and sender == .server) return false;
    const r = rule(kind);
    if (r.only) |s| if (s != sender) return false;
    return switch (packet) {
        .initial => r.in.initial,
        .zero_rtt => r.in.zero_rtt,
        .handshake => r.in.handshake,
        .one_rtt => r.in.one_rtt,
    };
}

/// A packet holding an ack-eliciting frame must be acknowledged.
pub fn ackEliciting(kind: Kind) bool {
    return rule(kind).ack_eliciting;
}

/// A packet holding only probing frames does not move a connection to a new path (§9.1).
pub fn probing(kind: Kind) bool {
    return rule(kind).probing;
}

/// A packet counts towards bytes in flight when it holds an ack-eliciting frame or PADDING
/// (RFC 9002 §2).
pub fn countsInFlight(kind: Kind) bool {
    return kind == .padding or rule(kind).ack_eliciting;
}

/// The reserved bits of a first octet with header protection removed (§17.2, §17.3.1). Ask only
/// after the AEAD tag of the packet was checked: then, and only then, non-zero bits close the
/// connection with PROTOCOL_VIOLATION.
pub fn checkReservedBits(first: u8) error{ReservedBits}!void {
    if (!packet_header.reservedBitsClear(first)) return error.ReservedBits;
}

/// The code a connection closes with after `checkReservedBits` or a `false` of `allowed`.
pub const violation: TransportError = .protocol_violation;

const testing = std.testing;

test "table 3 of RFC 9000, row by row (I, 0, H, 1 as printed there)" {
    const rows = [_]struct { k: Kind, pkts: *const [4]u8 }{
        .{ .k = .padding, .pkts = "I0H1" },             .{ .k = .ping, .pkts = "I0H1" },
        .{ .k = .ack, .pkts = "I_H1" },                 .{ .k = .reset_stream, .pkts = "_0_1" },
        .{ .k = .stop_sending, .pkts = "_0_1" },        .{ .k = .crypto, .pkts = "I_H1" },
        .{ .k = .new_token, .pkts = "___1" },           .{ .k = .stream, .pkts = "_0_1" },
        .{ .k = .max_data, .pkts = "_0_1" },            .{ .k = .max_stream_data, .pkts = "_0_1" },
        .{ .k = .max_streams, .pkts = "_0_1" },         .{ .k = .data_blocked, .pkts = "_0_1" },
        .{ .k = .stream_data_blocked, .pkts = "_0_1" }, .{ .k = .streams_blocked, .pkts = "_0_1" },
        .{ .k = .new_connection_id, .pkts = "_0_1" },   .{ .k = .retire_connection_id, .pkts = "___1" },
        .{ .k = .path_challenge, .pkts = "_0_1" },      .{ .k = .path_response, .pkts = "___1" },
        .{ .k = .connection_close, .pkts = "I0H1" },    .{ .k = .application_close, .pkts = "_0_1" },
        .{ .k = .handshake_done, .pkts = "___1" },
    };
    try testing.expectEqual(@typeInfo(Kind).@"enum".field_names.len, rows.len);
    for (rows) |row| {
        for ([_]PacketType{ .initial, .zero_rtt, .handshake, .one_rtt }, 0..) |p, i| {
            const want = row.pkts[i] != '_';
            const server_only = row.k == .new_token or row.k == .handshake_done;
            try testing.expectEqual(want and !server_only, allowed(row.k, p, .client));
            try testing.expectEqual(want and p != .zero_rtt, allowed(row.k, p, .server));
        }
    }
}

test "ack-eliciting, probing, in flight" {
    for (std.enums.values(Kind)) |k| {
        const silent = k == .padding or k == .ack or k == .connection_close or k == .application_close;
        try testing.expectEqual(!silent, ackEliciting(k));
        const probe = k == .padding or k == .path_challenge or k == .path_response or k == .new_connection_id;
        try testing.expectEqual(probe, probing(k));
        try testing.expectEqual(!silent or k == .padding, countsInFlight(k));
    }
}

test "reserved bits: 0x0c of a long header, 0x18 of a short one" {
    for (0..256) |i| {
        const b: u8 = @intCast(i);
        const mask: u8 = if (b & 0x80 != 0) 0x0c else 0x18;
        if (b & mask == 0) {
            try checkReservedBits(b);
        } else try testing.expectError(error.ReservedBits, checkReservedBits(b));
    }
    try testing.expectEqual(TransportError.protocol_violation, violation);
}
