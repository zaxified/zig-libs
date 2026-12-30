// SPDX-License-Identifier: MIT

//! The transport parameters of RFC 9000 §18, `version_information` of RFC 9368 and
//! `grease_quic_bit` of RFC 9287: the octets of the TLS extension `quic_transport_parameters`.
//!
//! What the parser does not check, because it needs the handshake: that the connection IDs
//! parameters are present and equal those of the packet headers (§7.3).

const std = @import("std");
const varint = @import("varint.zig");
const cursor = @import("cursor.zig");
const types = @import("types.zig");
const TransportError = @import("error_code.zig").TransportError;
const In = cursor.In;
const Out = cursor.Out;
const Side = types.Side;
const Cid = types.Cid;
const VersionIterator = @import("packet.zig").VersionIterator;

/// Parameters with an identifier this list does not hold that are accepted in one extension. Each is
/// remembered to find a duplicate, so their number needs a limit; this one is ours.
pub const max_unknown = 64;

/// §18.2, §4.6, §19.11.
pub const min_max_udp_payload_size: u62 = 1200;
pub const max_ack_delay_exponent: u62 = 20;
pub const max_max_ack_delay_ms: u62 = (1 << 14) - 1;
pub const min_active_connection_id_limit: u62 = 2;
pub const max_streams_limit: u62 = 1 << 60;

const Id = struct {
    const original_destination_connection_id = 0x00;
    const max_idle_timeout = 0x01;
    const stateless_reset_token = 0x02;
    const max_udp_payload_size = 0x03;
    const initial_max_data = 0x04;
    const initial_max_stream_data_bidi_local = 0x05;
    const initial_max_stream_data_bidi_remote = 0x06;
    const initial_max_stream_data_uni = 0x07;
    const initial_max_streams_bidi = 0x08;
    const initial_max_streams_uni = 0x09;
    const ack_delay_exponent = 0x0a;
    const max_ack_delay = 0x0b;
    const disable_active_migration = 0x0c;
    const preferred_address = 0x0d;
    const active_connection_id_limit = 0x0e;
    const initial_source_connection_id = 0x0f;
    const retry_source_connection_id = 0x10;
    const version_information = 0x11;
    const max_datagram_frame_size = 0x20;
    const grease_quic_bit = 0x2ab2;
    /// draft-ietf-quic-ack-frequency-14 §3; the codepoint is the draft's, provisional.
    const min_ack_delay = 0xff04de1b;
};

pub const PreferredAddress = struct {
    /// All zero with port 0 means no IPv4 address.
    ipv4: [4]u8 = @splat(0),
    ipv4_port: u16 = 0,
    ipv6: [16]u8 = @splat(0),
    ipv6_port: u16 = 0,
    /// 1 to 20 octets.
    cid: Cid,
    reset_token: [16]u8,
};

pub const VersionInformation = struct {
    chosen: u32,
    /// Four octets per version, in the sender's order of preference. Borrowed from the input of
    /// `parse`; to write one, fill it with `encodeVersions`.
    available: []const u8,

    pub fn iterator(v: *const VersionInformation) VersionIterator {
        return .{ .rest = v.available };
    }
};

/// Writes `versions` as `VersionInformation.available` holds them.
pub fn encodeVersions(buf: []u8, versions: []const u32) error{BufferTooShort}![]const u8 {
    if (buf.len / 4 < versions.len) return error.BufferTooShort;
    for (versions, 0..) |v, i| std.mem.writeInt(u32, buf[i * 4 ..][0..4], v, .big);
    return buf[0 .. versions.len * 4];
}

pub const Parameters = struct {
    /// Server only.
    original_destination_connection_id: ?Cid = null,
    /// Milliseconds; 0 is no timeout.
    max_idle_timeout_ms: u62 = 0,
    /// Server only.
    stateless_reset_token: ?[16]u8 = null,
    max_udp_payload_size: u62 = 65527,
    initial_max_data: u62 = 0,
    initial_max_stream_data_bidi_local: u62 = 0,
    initial_max_stream_data_bidi_remote: u62 = 0,
    initial_max_stream_data_uni: u62 = 0,
    initial_max_streams_bidi: u62 = 0,
    initial_max_streams_uni: u62 = 0,
    ack_delay_exponent: u62 = 3,
    max_ack_delay_ms: u62 = 25,
    disable_active_migration: bool = false,
    /// Server only.
    preferred_address: ?PreferredAddress = null,
    active_connection_id_limit: u62 = 2,
    initial_source_connection_id: ?Cid = null,
    /// Server only.
    retry_source_connection_id: ?Cid = null,
    version_information: ?VersionInformation = null,
    grease_quic_bit: bool = false,
    /// RFC 9221 §3: the largest DATAGRAM frame taken, type and length included; 0: none at all.
    max_datagram_frame_size: u62 = 0,
    /// draft-ietf-quic-ack-frequency-14 §3, microseconds: the sender takes ACK_FREQUENCY and IMMEDIATE_ACK
    /// frames, and delays an acknowledgement by no less than this when asked. Null: it takes neither. Not
    /// to be remembered for 0-RTT.
    min_ack_delay_us: ?u62 = null,
};

pub const Error = error{
    /// The extension ends inside a parameter, or a value is shorter than its content needs.
    Truncated,
    /// The same parameter twice (§7.4).
    Duplicate,
    /// A value of the wrong length or outside its range.
    BadValue,
    /// A client sent a parameter only a server may send (§18.2).
    ForbiddenFromClient,
    /// More than `max_unknown` unknown parameters.
    TooManyParameters,
};

/// All of them close with TRANSPORT_PARAMETER_ERROR (§7.4).
pub fn code(_: Error) TransportError {
    return .transport_parameter_error;
}

/// Reads the extension `sender` sent. Unknown parameters are skipped.
///
/// `version_information.available` points into `bytes`, the only part of the result that does:
/// before the TLS handshake buffer goes, copy it (or walk `iterator` and keep what is wanted).
pub fn parse(bytes: []const u8, sender: Side) Error!Parameters {
    var p: Parameters = .{};
    var in: In = .{ .buf = bytes };
    var seen: u32 = 0;
    var unknown: [max_unknown]u62 = undefined;
    var unknown_len: usize = 0;
    while (in.left() > 0) {
        const id = try in.int();
        const value = try in.bytes(try in.int());

        const slot: ?u5 = switch (id) {
            0x00...0x11 => @intCast(id),
            Id.grease_quic_bit => 0x12,
            Id.max_datagram_frame_size => 0x13,
            Id.min_ack_delay => 0x14,
            else => null,
        };
        if (slot) |s| {
            if (seen & @as(u32, 1) << s != 0) return error.Duplicate;
            seen |= @as(u32, 1) << s;
        } else {
            if (std.mem.findScalar(u62, unknown[0..unknown_len], id) != null) return error.Duplicate;
            if (unknown_len == max_unknown) return error.TooManyParameters;
            unknown[unknown_len] = id;
            unknown_len += 1;
            continue;
        }

        switch (id) {
            Id.original_destination_connection_id => {
                try serverOnly(sender);
                p.original_destination_connection_id = Cid.init(value) catch return error.BadValue;
            },
            Id.max_idle_timeout => p.max_idle_timeout_ms = try integer(value),
            Id.stateless_reset_token => {
                try serverOnly(sender);
                if (value.len != 16) return error.BadValue;
                p.stateless_reset_token = value[0..16].*;
            },
            Id.max_udp_payload_size => p.max_udp_payload_size = try integer(value),
            Id.initial_max_data => p.initial_max_data = try integer(value),
            Id.initial_max_stream_data_bidi_local => p.initial_max_stream_data_bidi_local = try integer(value),
            Id.initial_max_stream_data_bidi_remote => p.initial_max_stream_data_bidi_remote = try integer(value),
            Id.initial_max_stream_data_uni => p.initial_max_stream_data_uni = try integer(value),
            Id.initial_max_streams_bidi => p.initial_max_streams_bidi = try integer(value),
            Id.initial_max_streams_uni => p.initial_max_streams_uni = try integer(value),
            Id.ack_delay_exponent => p.ack_delay_exponent = try integer(value),
            Id.max_ack_delay => p.max_ack_delay_ms = try integer(value),
            Id.disable_active_migration => {
                if (value.len != 0) return error.BadValue;
                p.disable_active_migration = true;
            },
            Id.preferred_address => {
                try serverOnly(sender);
                p.preferred_address = try preferredAddress(value);
            },
            Id.active_connection_id_limit => p.active_connection_id_limit = try integer(value),
            Id.initial_source_connection_id => p.initial_source_connection_id = Cid.init(value) catch return error.BadValue,
            Id.retry_source_connection_id => {
                try serverOnly(sender);
                p.retry_source_connection_id = Cid.init(value) catch return error.BadValue;
            },
            Id.version_information => {
                var v: In = .{ .buf = value };
                const chosen = std.mem.readInt(u32, try v.array(4), .big);
                p.version_information = .{ .chosen = chosen, .available = v.rest() };
            },
            Id.max_datagram_frame_size => p.max_datagram_frame_size = try integer(value),
            Id.grease_quic_bit => {
                if (value.len != 0) return error.BadValue;
                p.grease_quic_bit = true;
            },
            Id.min_ack_delay => p.min_ack_delay_us = try integer(value),
            else => unreachable, // unreachable: `slot` is null for every other id
        }
    }
    try check(&p, sender);
    return p;
}

fn serverOnly(sender: Side) Error!void {
    if (sender != .server) return error.ForbiddenFromClient;
}

/// A value that is exactly one varint.
fn integer(value: []const u8) Error!u62 {
    const r = try varint.read(value);
    if (r.len != value.len) return error.BadValue;
    return r.value;
}

fn preferredAddress(value: []const u8) Error!PreferredAddress {
    var in: In = .{ .buf = value };
    const ipv4 = (try in.array(4)).*;
    const ipv4_port = std.mem.readInt(u16, try in.array(2), .big);
    const ipv6 = (try in.array(16)).*;
    const ipv6_port = std.mem.readInt(u16, try in.array(2), .big);
    const cid = try in.bytes(try in.byte());
    const token = (try in.array(16)).*;
    if (in.left() != 0) return error.BadValue;
    return .{
        .ipv4 = ipv4,
        .ipv4_port = ipv4_port,
        .ipv6 = ipv6,
        .ipv6_port = ipv6_port,
        .cid = Cid.init(cid) catch return error.BadValue,
        .reset_token = token,
    };
}

/// The ranges of §18.2 and RFC 9368 §4, and who may send what. Both directions use it.
fn check(p: *const Parameters, sender: Side) Error!void {
    if (sender == .client and (p.original_destination_connection_id != null or p.stateless_reset_token != null or
        p.preferred_address != null or p.retry_source_connection_id != null)) return error.ForbiddenFromClient;
    if (p.max_udp_payload_size < min_max_udp_payload_size) return error.BadValue;
    if (p.initial_max_streams_bidi > max_streams_limit or p.initial_max_streams_uni > max_streams_limit) return error.BadValue;
    if (p.ack_delay_exponent > max_ack_delay_exponent) return error.BadValue;
    if (p.max_ack_delay_ms > max_max_ack_delay_ms) return error.BadValue;
    // draft-ietf-quic-ack-frequency-14 §3: not above the sender's own max_ack_delay, which is in milliseconds.
    if (p.min_ack_delay_us) |us| if (us > p.max_ack_delay_ms * 1000) return error.BadValue;
    if (p.active_connection_id_limit < min_active_connection_id_limit) return error.BadValue;
    // §18.2: a preferred address needs a connection ID of at least one octet.
    if (p.preferred_address) |a| if (a.cid.len == 0 or a.cid.len > types.max_cid_len) return error.BadValue;
    // §18.2: and a server that itself uses an empty connection ID must not send one.
    if (p.preferred_address != null) if (p.initial_source_connection_id) |c| if (c.len == 0) return error.BadValue;
    if (p.version_information) |v| {
        if (v.chosen == 0 or v.available.len % 4 != 0) return error.BadValue;
        var found = false;
        var i: usize = 0;
        while (i < v.available.len) : (i += 4) {
            const version = std.mem.readInt(u32, v.available[i..][0..4], .big);
            if (version == 0) return error.BadValue;
            if (version == v.chosen) found = true;
        }
        // RFC 9368 §3: a client's list holds the version it chose.
        if (sender == .client and !found) return error.BadValue;
    }
}

/// A reserved parameter to be ignored by the peer (§18.1): identifier 31 * `n` + 27. Take `n` and
/// the value from a random source.
pub const Grease = struct {
    n: u32,
    value: []const u8 = &.{},

    pub fn id(g: Grease) u62 {
        return 31 * @as(u62, g.n) + 27;
    }
};

pub const WriteError = error{ BufferTooShort, Unencodable };

/// Writes the extension of `sender`: parameters at their default are left out. `Unencodable` for
/// what `parse` would refuse.
pub fn write(buf: []u8, p: *const Parameters, sender: Side, grease: ?Grease) WriteError!usize {
    check(p, sender) catch return error.Unencodable;
    var out: Out = .{ .buf = buf };
    try encode(&out, p, grease);
    return out.pos;
}

/// Octets `write` takes for parameters it accepts.
pub fn encodedLen(p: *const Parameters, grease: ?Grease) usize {
    var out: Out = .{ .buf = null };
    // A counting `Out` never runs short.
    encode(&out, p, grease) catch |err| switch (err) {
        error.BufferTooShort => {},
    };
    return out.pos;
}

fn encode(out: *Out, p: *const Parameters, grease: ?Grease) Out.Error!void {
    const d: Parameters = .{};
    if (p.original_destination_connection_id) |*c| try blob(out, Id.original_destination_connection_id, c.slice());
    try number(out, Id.max_idle_timeout, p.max_idle_timeout_ms, d.max_idle_timeout_ms);
    if (p.stateless_reset_token) |*t| try blob(out, Id.stateless_reset_token, t);
    try number(out, Id.max_udp_payload_size, p.max_udp_payload_size, d.max_udp_payload_size);
    try number(out, Id.initial_max_data, p.initial_max_data, 0);
    try number(out, Id.initial_max_stream_data_bidi_local, p.initial_max_stream_data_bidi_local, 0);
    try number(out, Id.initial_max_stream_data_bidi_remote, p.initial_max_stream_data_bidi_remote, 0);
    try number(out, Id.initial_max_stream_data_uni, p.initial_max_stream_data_uni, 0);
    try number(out, Id.initial_max_streams_bidi, p.initial_max_streams_bidi, 0);
    try number(out, Id.initial_max_streams_uni, p.initial_max_streams_uni, 0);
    try number(out, Id.ack_delay_exponent, p.ack_delay_exponent, d.ack_delay_exponent);
    try number(out, Id.max_ack_delay, p.max_ack_delay_ms, d.max_ack_delay_ms);
    if (p.disable_active_migration) try blob(out, Id.disable_active_migration, &.{});
    if (p.preferred_address) |*a| {
        const cid = a.cid.slice();
        try out.int(Id.preferred_address);
        try out.int(@intCast(4 + 2 + 16 + 2 + 1 + cid.len + 16));
        try out.bytes(&a.ipv4);
        try port(out, a.ipv4_port);
        try out.bytes(&a.ipv6);
        try port(out, a.ipv6_port);
        try out.byte(@truncate(cid.len));
        try out.bytes(cid);
        try out.bytes(&a.reset_token);
    }
    try number(out, Id.active_connection_id_limit, p.active_connection_id_limit, d.active_connection_id_limit);
    if (p.initial_source_connection_id) |*c| try blob(out, Id.initial_source_connection_id, c.slice());
    if (p.retry_source_connection_id) |*c| try blob(out, Id.retry_source_connection_id, c.slice());
    if (p.version_information) |v| {
        try out.int(Id.version_information);
        try out.int(@intCast(4 + v.available.len));
        var chosen: [4]u8 = undefined;
        std.mem.writeInt(u32, &chosen, v.chosen, .big);
        try out.bytes(&chosen);
        try out.bytes(v.available);
    }
    try number(out, Id.max_datagram_frame_size, p.max_datagram_frame_size, 0);
    if (p.grease_quic_bit) try blob(out, Id.grease_quic_bit, &.{});
    if (p.min_ack_delay_us) |us| {
        try out.int(Id.min_ack_delay);
        try out.int(@intCast(varint.len(us)));
        try out.int(us);
    }
    if (grease) |g| try blob(out, g.id(), g.value);
}

fn blob(out: *Out, id: u62, value: []const u8) Out.Error!void {
    try out.int(id);
    try out.int(@intCast(value.len));
    try out.bytes(value);
}

fn number(out: *Out, id: u62, value: u62, default: u62) Out.Error!void {
    if (value == default) return;
    try out.int(id);
    try out.int(@intCast(varint.len(value)));
    try out.int(value);
}

fn port(out: *Out, v: u16) Out.Error!void {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .big);
    try out.bytes(&b);
}
