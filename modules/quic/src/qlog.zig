// SPDX-License-Identifier: MIT

//! qlog: what a connection does, told to a sink of the owner. The sink gets structured events that
//! hold no content — no key, no token or reset token, no CRYPTO or stream octet, no datagram
//! payload; a frame is its type and numbers (`FrameInfo`). Nothing is written by the connection:
//! `Writer` turns the events into a qlog file on a `std.Io.Writer`.
//!
//! The format is `qlog_version` 0.3 as JSON text sequences (`application/qlog+json-seq`) with the
//! `transport:` and `recovery:` names, as quic-go 0.60 writes them: what qvis reads. The later
//! drafts (draft-ietf-quic-qlog-quic-events) rename the events to `quic:`.
//!
//! Off (`Config.qlog` null) it costs a connection one branch at each place.

const std = @import("std");
const frame = @import("frame.zig");
const types = @import("types.zig");
const transport_params = @import("transport_params.zig");
const Cid = types.Cid;
const Instant = types.Instant;

/// Frames told of one packet; more are counted in `Packet.frames_omitted`.
pub const max_frames = 32;

pub const Sink = struct {
    ctx: ?*anyopaque = null,
    /// Called from inside the calls of a connection, so it must not call that connection. What the
    /// event borrows is valid during the call only.
    event: *const fn (ctx: ?*anyopaque, origin: *const Origin, ev: *const Event) void,
};

/// Which connection, and when.
pub const Origin = struct {
    /// The Destination Connection ID of the client's first Initial: the same at both ends, and what
    /// tells connections apart in a shared sink.
    odcid: Cid,
    side: types.Side,
    now: Instant,
};

pub const PacketType = enum {
    initial,
    zero_rtt,
    handshake,
    one_rtt,

    pub fn name(t: PacketType) []const u8 {
        return switch (t) {
            .initial => "initial",
            .zero_rtt => "0RTT",
            .handshake => "handshake",
            .one_rtt => "1RTT",
        };
    }
};

/// One frame without its content.
pub const FrameInfo = union(frame.Kind) {
    padding: usize,
    ping,
    /// The ranges hold numbers only. `delay` is as on the wire.
    ack: frame.Ack,
    reset_stream: frame.ResetStream,
    stop_sending: frame.StopSending,
    crypto: struct { offset: u62, length: usize },
    new_token: struct { length: usize },
    stream: struct { id: types.StreamId, offset: u62, length: usize, fin: bool },
    max_data: u62,
    max_stream_data: frame.MaxStreamData,
    max_streams: frame.MaxStreams,
    data_blocked: u62,
    stream_data_blocked: frame.StreamDataBlocked,
    streams_blocked: frame.StreamsBlocked,
    new_connection_id: struct { sequence: u62, retire_prior_to: u62, cid: Cid },
    retire_connection_id: u62,
    /// The octets are not told.
    path_challenge,
    path_response,
    connection_close: struct { code: u62, frame_type: u62, reason: []const u8 },
    application_close: struct { code: u62, reason: []const u8 },
    handshake_done,
    datagram: struct { length: usize },
    ack_frequency: frame.AckFrequency,
    immediate_ack,

    pub fn of(f: *const frame.Frame) FrameInfo {
        return switch (f.*) {
            .padding => |n| .{ .padding = n },
            .ping => .ping,
            .ack => |a| .{ .ack = a },
            .reset_stream => |x| .{ .reset_stream = x },
            .stop_sending => |x| .{ .stop_sending = x },
            .crypto => |x| .{ .crypto = .{ .offset = x.offset, .length = x.data.len } },
            .new_token => |x| .{ .new_token = .{ .length = x.len } },
            .stream => |x| .{ .stream = .{ .id = x.id, .offset = x.offset, .length = x.data.len, .fin = x.fin } },
            .max_data => |x| .{ .max_data = x },
            .max_stream_data => |x| .{ .max_stream_data = x },
            .max_streams => |x| .{ .max_streams = x },
            .data_blocked => |x| .{ .data_blocked = x },
            .stream_data_blocked => |x| .{ .stream_data_blocked = x },
            .streams_blocked => |x| .{ .streams_blocked = x },
            // The parser holds the ID to 20 octets.
            .new_connection_id => |x| .{ .new_connection_id = .{ .sequence = x.sequence, .retire_prior_to = x.retire_prior_to, .cid = Cid.init(x.cid) catch .{} } },
            .retire_connection_id => |x| .{ .retire_connection_id = x },
            .path_challenge => .path_challenge,
            .path_response => .path_response,
            .connection_close => |x| .{ .connection_close = .{ .code = @backingInt(x.code), .frame_type = x.frame_type, .reason = x.reason } },
            .application_close => |x| .{ .application_close = .{ .code = x.code, .reason = x.reason } },
            .handshake_done => .handshake_done,
            .datagram => |x| .{ .datagram = .{ .length = x.data.len } },
            .ack_frequency => |x| .{ .ack_frequency = x },
            .immediate_ack => .immediate_ack,
        };
    }
};

pub const Packet = struct {
    type: PacketType,
    number: u62,
    /// Octets of the packet on the wire, header and tag included.
    length: usize,
    frames: []const FrameInfo,
    frames_omitted: usize = 0,
};

pub const State = enum { handshaking, connected, confirmed, closing, draining, finished };

pub const Metrics = struct {
    min_rtt: u64,
    smoothed_rtt: u64,
    latest_rtt: u64,
    rtt_variance: u64,
    congestion_window: u64,
    bytes_in_flight: u64,
    pto_count: u32,
};

pub const Closing = struct {
    /// Null: nobody said so, the connection ended by itself.
    initiator: ?enum { local, remote },
    space: enum { transport, application } = .transport,
    code: u62 = 0,
    reason: []const u8 = "",
    trigger: enum { error_code, idle_timeout, handshake_timeout, stateless_reset, version_mismatch, path_lost, peer_unreachable } = .error_code,
};

pub const Event = union(enum) {
    connection_started: struct { version: u32, local_cid: Cid, remote_cid: Cid },
    state_updated: State,
    /// Stateless reset tokens, ours and the preferred address's, are null here.
    parameters_set: struct { local: bool, parameters: *const transport_params.Parameters },
    packet_sent: Packet,
    packet_received: Packet,
    /// Declared lost. `type`: a 1-RTT number may also be a 0-RTT packet.
    packet_lost: struct { type: PacketType, number: u62 },
    metrics_updated: Metrics,
    connection_closed: Closing,
};

/// Reads the frames of a payload whose protection is off and tells the sink of the packet. A frame
/// that does not parse ends the list: the connection says what it does about it.
pub noinline fn tellPacket(sink: *const Sink, origin: *const Origin, sent: bool, kind: PacketType, number: u62, length: usize, payload: []const u8) void {
    var infos: [max_frames]FrameInfo = undefined;
    var n: usize = 0;
    var omitted: usize = 0;
    var it: frame.Iterator = .init(payload);
    while (it.next() catch null) |f| {
        if (n == infos.len) {
            omitted += 1;
        } else {
            infos[n] = .of(&f);
            n += 1;
        }
    }
    const p: Packet = .{ .type = kind, .number = number, .length = length, .frames = infos[0..n], .frames_omitted = omitted };
    const ev: Event = if (sent) .{ .packet_sent = p } else .{ .packet_received = p };
    sink.event(sink.ctx, origin, &ev);
}

/// Writes events as a qlog file. Every record carries its connection's `group_id` (the client's first
/// Destination Connection ID), so the connections of a shared `Config` stay apart in one file; the
/// header's `vantage_point` is the side of the first event, so keep clients and servers in files of
/// their own. After a failed write nothing more is written; `failed` says so. The caller flushes.
pub const Writer = struct {
    out: *std.Io.Writer,
    started: bool = false,
    failed: bool = false,

    pub fn init(out: *std.Io.Writer) Writer {
        return .{ .out = out };
    }

    pub fn sink(w: *Writer) Sink {
        return .{ .ctx = w, .event = take };
    }

    fn take(ctx: ?*anyopaque, origin: *const Origin, ev: *const Event) void {
        const w: *Writer = @ptrCast(@alignCast(ctx.?));
        if (w.failed) return;
        w.record(origin, ev) catch {
            w.failed = true;
        };
    }

    fn record(w: *Writer, origin: *const Origin, ev: *const Event) std.Io.Writer.Error!void {
        const out = w.out;
        if (!w.started) {
            w.started = true;
            try out.print("\x1e{{\"qlog_version\":\"0.3\",\"qlog_format\":\"JSON-SEQ\",\"trace\":{{" ++
                "\"vantage_point\":{{\"type\":\"{t}\"}},\"common_fields\":{{\"group_id\":\"{x}\"," ++
                "\"time_format\":\"relative\",\"reference_time\":0,\"protocol_type\":[\"QUIC\"]}}}}}}\n", .{ origin.side, origin.odcid.slice() });
        }
        // Each record names its connection: a shared sink would else mix them into the first one's trace.
        try out.print("\x1e{{\"group_id\":\"{x}\",\"time\":", .{origin.odcid.slice()});
        try millis(out, origin.now);
        try out.writeAll(",\"name\":\"");
        try out.writeAll(switch (ev.*) {
            .connection_started => "transport:connection_started",
            .state_updated => "connectivity:connection_state_updated",
            .parameters_set => "transport:parameters_set",
            .packet_sent => "transport:packet_sent",
            .packet_received => "transport:packet_received",
            .packet_lost => "recovery:packet_lost",
            .metrics_updated => "recovery:metrics_updated",
            .connection_closed => "transport:connection_closed",
        });
        try out.writeAll("\",\"data\":{");
        switch (ev.*) {
            .connection_started => |x| try out.print("\"version\":\"{x:0>8}\",\"src_cid\":\"{x}\",\"dst_cid\":\"{x}\"", .{ x.version, x.local_cid.slice(), x.remote_cid.slice() }),
            .state_updated => |x| try out.print("\"new\":\"{s}\"", .{switch (x) {
                .handshaking => "attempted",
                .connected => "handshake_complete",
                .confirmed => "handshake_confirmed",
                .closing => "closing",
                .draining => "draining",
                .finished => "closed",
            }}),
            .parameters_set => |x| try parameters(out, x.local, x.parameters),
            .packet_sent => |*x| try packet(out, x),
            .packet_received => |*x| try packet(out, x),
            .packet_lost => |x| try out.print("\"header\":{{\"packet_type\":\"{s}\",\"packet_number\":{d}}}", .{ x.type.name(), x.number }),
            .metrics_updated => |x| {
                try out.writeAll("\"min_rtt\":");
                try millis(out, x.min_rtt);
                try out.writeAll(",\"smoothed_rtt\":");
                try millis(out, x.smoothed_rtt);
                try out.writeAll(",\"latest_rtt\":");
                try millis(out, x.latest_rtt);
                try out.writeAll(",\"rtt_variance\":");
                try millis(out, x.rtt_variance);
                try out.print(",\"congestion_window\":{d},\"bytes_in_flight\":{d},\"pto_count\":{d}", .{ x.congestion_window, x.bytes_in_flight, x.pto_count });
            },
            .connection_closed => |x| {
                try out.print("\"trigger\":\"{t}\"", .{x.trigger});
                if (x.initiator) |who| try out.print(",\"owner\":\"{t}\"", .{who});
                if (x.trigger == .error_code) {
                    try out.print(",\"{s}_code\":{d},\"reason\":", .{ if (x.space == .transport) "connection" else "application", x.code });
                    try text(out, x.reason);
                }
            },
        }
        try out.writeAll("}}\n");
    }

    fn millis(out: *std.Io.Writer, ns: u64) std.Io.Writer.Error!void {
        try out.print("{d}.{d:0>6}", .{ ns / std.time.ns_per_ms, ns % std.time.ns_per_ms });
    }

    /// A JSON string of octets a peer chose: anything outside printable ASCII is written as its code.
    fn text(out: *std.Io.Writer, bytes: []const u8) std.Io.Writer.Error!void {
        try out.writeByte('"');
        for (bytes) |b| switch (b) {
            '"', '\\' => try out.print("\\{c}", .{b}),
            0x20...0x21, 0x23...0x5b, 0x5d...0x7e => try out.writeByte(b),
            else => try out.print("\\u{x:0>4}", .{b}),
        };
        try out.writeByte('"');
    }

    fn parameters(out: *std.Io.Writer, local: bool, p: *const transport_params.Parameters) std.Io.Writer.Error!void {
        try out.print("\"owner\":\"{s}\"", .{if (local) "local" else "remote"});
        inline for (.{
            "max_idle_timeout_ms",                "max_udp_payload_size",                "initial_max_data",
            "initial_max_stream_data_bidi_local", "initial_max_stream_data_bidi_remote", "initial_max_stream_data_uni",
            "initial_max_streams_bidi",           "initial_max_streams_uni",             "ack_delay_exponent",
            "max_ack_delay_ms",                   "active_connection_id_limit",          "max_datagram_frame_size",
        }) |name| {
            // The names of the schema have no unit.
            const key = if (std.mem.endsWith(u8, name, "_ms")) name[0 .. name.len - 3] else name;
            try out.print(",\"{s}\":{d}", .{ key, @field(p, name) });
        }
        try out.print(",\"disable_active_migration\":{},\"grease_quic_bit\":{}", .{ p.disable_active_migration, p.grease_quic_bit });
        if (p.initial_source_connection_id) |c| try out.print(",\"initial_source_connection_id\":\"{x}\"", .{c.slice()});
        if (p.original_destination_connection_id) |c| try out.print(",\"original_destination_connection_id\":\"{x}\"", .{c.slice()});
        if (p.retry_source_connection_id) |c| try out.print(",\"retry_source_connection_id\":\"{x}\"", .{c.slice()});
    }

    fn packet(out: *std.Io.Writer, p: *const Packet) std.Io.Writer.Error!void {
        try out.print("\"header\":{{\"packet_type\":\"{s}\",\"packet_number\":{d}}},\"raw\":{{\"length\":{d}}},\"frames\":[", .{ p.type.name(), p.number, p.length });
        for (p.frames, 0..) |*f, i| {
            if (i != 0) try out.writeByte(',');
            try frameJson(out, f);
        }
        try out.writeByte(']');
        if (p.frames_omitted != 0) try out.print(",\"frames_omitted\":{d}", .{p.frames_omitted});
    }

    fn frameJson(out: *std.Io.Writer, f: *const FrameInfo) std.Io.Writer.Error!void {
        // The two close frames share a name in qlog, with the space beside it.
        const name = switch (f.*) {
            .application_close => "connection_close",
            else => @tagName(f.*),
        };
        try out.print("{{\"frame_type\":\"{s}\"", .{name});
        switch (f.*) {
            .padding => |n| try out.print(",\"raw\":{{\"payload_length\":{d}}}", .{n}),
            .ping, .handshake_done, .path_challenge, .path_response, .immediate_ack => {},
            .ack_frequency => |x| try out.print(",\"sequence_number\":{d},\"ack_eliciting_threshold\":{d},\"requested_max_ack_delay\":{d},\"reordering_threshold\":{d}", .{ x.sequence, x.eliciting_threshold, x.max_ack_delay_us, x.reordering_threshold }),
            .ack => |*a| {
                try out.writeAll(",\"acked_ranges\":[");
                var it = a.ranges();
                var first = true;
                while (it.next()) |r| {
                    try out.print("{s}[{d},{d}]", .{ if (first) "" else ",", r.smallest, r.largest });
                    first = false;
                }
                try out.writeByte(']');
                if (a.ecn) |e| try out.print(",\"ect0\":{d},\"ect1\":{d},\"ce\":{d}", .{ e.ect0, e.ect1, e.ce });
            },
            .reset_stream => |x| try out.print(",\"stream_id\":{d},\"error_code\":{d},\"final_size\":{d}", .{ @backingInt(x.id), x.code, x.final_size }),
            .stop_sending => |x| try out.print(",\"stream_id\":{d},\"error_code\":{d}", .{ @backingInt(x.id), x.code }),
            .crypto => |x| try out.print(",\"offset\":{d},\"length\":{d}", .{ x.offset, x.length }),
            .new_token => |x| try out.print(",\"token\":{{\"raw\":{{\"length\":{d}}}}}", .{x.length}),
            .stream => |x| try out.print(",\"stream_id\":{d},\"offset\":{d},\"length\":{d},\"fin\":{}", .{ @backingInt(x.id), x.offset, x.length, x.fin }),
            .max_data => |x| try out.print(",\"maximum\":{d}", .{x}),
            .max_stream_data => |x| try out.print(",\"stream_id\":{d},\"maximum\":{d}", .{ @backingInt(x.id), x.max }),
            .max_streams => |x| try out.print(",\"stream_type\":\"{s}\",\"maximum\":{d}", .{ dirName(x.dir), x.max }),
            .data_blocked => |x| try out.print(",\"limit\":{d}", .{x}),
            .stream_data_blocked => |x| try out.print(",\"stream_id\":{d},\"limit\":{d}", .{ @backingInt(x.id), x.limit }),
            .streams_blocked => |x| try out.print(",\"stream_type\":\"{s}\",\"limit\":{d}", .{ dirName(x.dir), x.limit }),
            .new_connection_id => |x| try out.print(",\"sequence_number\":{d},\"retire_prior_to\":{d},\"connection_id_length\":{d},\"connection_id\":\"{x}\"", .{ x.sequence, x.retire_prior_to, x.cid.len, x.cid.slice() }),
            .retire_connection_id => |x| try out.print(",\"sequence_number\":{d}", .{x}),
            .connection_close => |x| {
                try out.print(",\"error_space\":\"transport\",\"error_code\":{d},\"trigger_frame_type\":{d},\"reason\":", .{ x.code, x.frame_type });
                try text(out, x.reason);
            },
            .application_close => |x| {
                try out.print(",\"error_space\":\"application\",\"error_code\":{d},\"reason\":", .{x.code});
                try text(out, x.reason);
            },
            .datagram => |x| try out.print(",\"length\":{d}", .{x.length}),
        }
        try out.writeByte('}');
    }

    fn dirName(d: types.Dir) []const u8 {
        return if (d == .bidi) "bidirectional" else "unidirectional";
    }
};
