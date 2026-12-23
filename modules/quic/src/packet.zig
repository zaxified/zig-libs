// SPDX-License-Identifier: MIT

//! Packet headers (RFC 9000 §17, RFC 8999, RFC 9369) as far as they can be read without keys, and
//! the writing of them.
//!
//! **Nothing here is authenticated, and nothing here may close a connection.** An error means: drop
//! the packet, say nothing. A connection that closed on a damaged header could be closed by anybody.
//! (The one header rule that does close, non-zero reserved bits, applies only after the AEAD tag was
//! checked and lives in `rules.checkReservedBits`.)
//!
//! Header protection stays on: a parser says where the packet number starts (`pn_offset`), the
//! caller removes the protection with `quic-crypto` and then asks `pnLen` and `keyPhase`.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const varint = @import("varint.zig");
const cursor = @import("cursor.zig");
const types = @import("types.zig");
const In = cursor.In;
const Out = cursor.Out;
pub const Version = quic_crypto.Version;
pub const LongType = quic_crypto.LongPacketType;

/// The long header form bit, the fixed bit, the key phase of a short header, the spin bit.
const long_form: u8 = 0x80;
const fixed: u8 = 0x40;
const spin_bit: u8 = 0x20;
const key_phase_bit: u8 = 0x04;

/// The Retry Integrity Tag (RFC 9001 §5.8).
pub const retry_tag_len = 16;

/// The shortest thing after `pn_offset` that header protection can sample: 4 octets assumed for the
/// packet number and 16 of sample (RFC 9001 §5.4.2). Shorter packets are dropped.
pub const min_protected_len = 20;

/// The width `writeLong` gives the Length field, and so the largest value it can take.
pub const length_width = 2;
pub const max_long_length = (1 << 14) - 1;

pub const Error = error{
    /// The datagram ends inside the header, or before the packet its Length announces.
    Truncated,
    /// The fixed bit is zero and `grease_quic_bit` was not offered (§17.2, §17.3, RFC 9287).
    FixedBitClear,
    /// A connection ID over 20 octets in version 1 or 2 (§17.2).
    CidTooLong,
    /// Too short to hold the header protection sample (RFC 9001 §5.4.2), or a Retry without token or
    /// tag, or a Version Negotiation whose version list is empty or not a multiple of four.
    Malformed,
};

pub const Options = struct {
    /// The length of the connection IDs this endpoint issued: a short header does not say it.
    short_dcid_len: u8,
    /// Accept a zero fixed bit, when this endpoint sent `grease_quic_bit` (RFC 9287).
    grease_bit: bool = false,
};

/// An Initial, 0-RTT or Handshake packet, header protection still on.
pub const Long = struct {
    version: Version,
    dcid: []const u8,
    scid: []const u8,
    /// Empty except in Initial packets.
    token: []const u8,
    /// Where the protected packet number starts in `bytes`.
    pn_offset: usize,
    /// The whole packet, from the first octet to the end its Length gives.
    bytes: []const u8,
};

pub const Short = struct {
    dcid: []const u8,
    pn_offset: usize,
    /// The whole rest of the datagram.
    bytes: []const u8,
};

pub const Retry = struct {
    version: Version,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    /// To be checked with `quic_crypto.verifyRetryTag` over `bytes`.
    tag: *const [retry_tag_len]u8,
    bytes: []const u8,
};

/// RFC 8999 §6: connection IDs up to 255 octets.
pub const VersionNegotiation = struct {
    dcid: []const u8,
    scid: []const u8,
    /// Four octets per version, at least one.
    versions: []const u8,
    bytes: []const u8,

    pub fn iterator(v: *const VersionNegotiation) VersionIterator {
        return .{ .rest = v.versions };
    }
};

pub const VersionIterator = struct {
    rest: []const u8,

    pub fn next(it: *VersionIterator) ?u32 {
        if (it.rest.len < 4) return null;
        defer it.rest = it.rest[4..];
        return std.mem.readInt(u32, it.rest[0..4], .big);
    }
};

/// A long header of a version this endpoint does not know: only what RFC 8999 fixes.
pub const Unknown = struct {
    version: u32,
    /// Up to 255 octets.
    dcid: []const u8,
    scid: []const u8,
    bytes: []const u8,
};

pub const Packet = union(enum) {
    initial: Long,
    zero_rtt: Long,
    handshake: Long,
    short: Short,
    retry: Retry,
    version_negotiation: VersionNegotiation,
    unknown_version: Unknown,

    /// The octets of this packet within its datagram.
    pub fn bytes(p: *const Packet) []const u8 {
        return switch (p.*) {
            inline else => |*v| v.bytes,
        };
    }

    pub fn dcid(p: *const Packet) []const u8 {
        return switch (p.*) {
            inline else => |*v| v.dcid,
        };
    }
};

/// Reads the packet at the start of `datagram`. Its `bytes` say how far it reaches: less than the
/// datagram only for Initial, 0-RTT and Handshake packets, which carry a Length.
pub fn parse(datagram: []const u8, options: Options) Error!Packet {
    var in: In = .{ .buf = datagram };
    const first = try in.byte();
    if (first & long_form == 0) {
        if (first & fixed == 0 and !options.grease_bit) return error.FixedBitClear;
        const dcid = try in.bytes(options.short_dcid_len);
        if (in.left() < min_protected_len) return error.Malformed;
        return .{ .short = .{ .dcid = dcid, .pn_offset = in.pos, .bytes = datagram } };
    }

    const wire = std.mem.readInt(u32, try in.array(4), .big);
    const dcid = try in.bytes(try in.byte());
    const scid = try in.bytes(try in.byte());

    // Version Negotiation and unknown versions are read by the invariants alone: the fixed bit and
    // the CID limit belong to versions.
    if (wire == 0) {
        const list = in.rest();
        if (list.len == 0 or list.len % 4 != 0) return error.Malformed;
        return .{ .version_negotiation = .{ .dcid = dcid, .scid = scid, .versions = list, .bytes = datagram } };
    }
    const version = Version.fromWire(wire) orelse
        return .{ .unknown_version = .{ .version = wire, .dcid = dcid, .scid = scid, .bytes = datagram } };

    if (first & fixed == 0 and !options.grease_bit) return error.FixedBitClear;
    if (dcid.len > types.max_cid_len or scid.len > types.max_cid_len) return error.CidTooLong;

    const kind = version.longPacketTypeFromBits(@truncate(first >> 4));
    if (kind == .retry) {
        const tail = in.rest();
        // At least one octet of token (§17.2.5.2: a client discards an empty one) and the tag.
        if (tail.len <= retry_tag_len) return error.Malformed;
        return .{ .retry = .{
            .version = version,
            .dcid = dcid,
            .scid = scid,
            .token = tail[0 .. tail.len - retry_tag_len],
            .tag = tail[tail.len - retry_tag_len ..][0..retry_tag_len],
            .bytes = datagram,
        } };
    }

    const token: []const u8 = if (kind == .initial) try in.bytes(try in.int()) else &.{};
    const length = try in.int();
    if (length > in.left()) return error.Truncated;
    if (length < min_protected_len) return error.Malformed;
    const pn_offset = in.pos;
    const header: Long = .{
        .version = version,
        .dcid = dcid,
        .scid = scid,
        .token = token,
        .pn_offset = pn_offset,
        .bytes = datagram[0 .. pn_offset + @as(usize, @intCast(length))],
    };
    return switch (kind) {
        .initial => .{ .initial = header },
        .zero_rtt => .{ .zero_rtt = header },
        .handshake => .{ .handshake = header },
        .retry => unreachable, // unreachable: handled above
    };
}

/// The packets coalesced in one datagram (§12.2). A packet whose Destination Connection ID differs
/// from that of the first is passed over. A packet that cannot be read ends the walk: without its
/// Length nothing after it can be found. Neither is an error of the connection.
pub const Walker = struct {
    datagram: []const u8,
    options: Options,
    pos: usize = 0,
    first_dcid: ?[]const u8 = null,
    /// Why the walk ended early, for statistics. Null after a datagram read to its end.
    damaged: ?Error = null,
    /// Packets passed over for another Destination Connection ID.
    ignored: usize = 0,

    pub fn init(datagram: []const u8, options: Options) Walker {
        return .{ .datagram = datagram, .options = options };
    }

    pub fn next(w: *Walker) ?Packet {
        while (w.damaged == null and w.pos < w.datagram.len) {
            const p = parse(w.datagram[w.pos..], w.options) catch |err| {
                w.damaged = err;
                return null;
            };
            // Every parsed packet holds at least its first octet, so the walk moves.
            w.pos += p.bytes().len;
            if (w.first_dcid) |d| {
                if (!std.mem.eql(u8, d, p.dcid())) {
                    w.ignored += 1;
                    continue;
                }
            } else w.first_dcid = p.dcid();
            return p;
        }
        return null;
    }
};

// ── fields of a first octet after header protection was removed ─────────────

/// Octets of the packet number, 1 to 4.
pub fn pnLen(first: u8) u3 {
    return @as(u3, @as(u2, @truncate(first))) + 1;
}

/// The key phase of a short header.
pub fn keyPhase(first: u8) bool {
    return first & key_phase_bit != 0;
}

/// Are the reserved bits zero (§17.2 bits 0x0c, §17.3.1 bits 0x18)? Means something only once the
/// packet was authenticated; see `rules.checkReservedBits`.
pub fn reservedBitsClear(first: u8) bool {
    return first & (if (first & long_form != 0) @as(u8, 0x0c) else 0x18) == 0;
}

// ── writing ─────────────────────────────────────────────────────────────────

pub const WriteError = error{
    BufferTooShort,
    /// A connection ID over 20 octets, a token outside an Initial, a packet number length outside
    /// 1..4, a length the field cannot hold, or an empty list of versions.
    Unencodable,
};

pub const LongHeader = struct {
    version: Version,
    /// `.initial`, `.zero_rtt` or `.handshake`; a Retry is `writeRetry`.
    type: LongType,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8 = &.{},
    pn: u62,
    pn_len: u3,
    /// False sends the bit as zero, for a peer that offered `grease_quic_bit`.
    fixed_bit: bool = true,
};

pub const Written = struct {
    /// The header, packet number included: the payload goes right behind it.
    len: usize,
    pn_offset: usize,
};

/// Writes a long header with its packet number, without protection. The Length field is always two
/// octets wide and holds only the packet number so far: a sender fills the payload and then calls
/// `setLength`. The header's size therefore does not depend on the payload's.
pub fn writeLong(buf: []u8, h: LongHeader) WriteError!Written {
    if (h.type == .retry) return error.Unencodable;
    if (h.dcid.len > types.max_cid_len or h.scid.len > types.max_cid_len) return error.Unencodable;
    if (h.token.len != 0 and h.type != .initial) return error.Unencodable;
    if (h.pn_len < 1 or h.pn_len > 4) return error.Unencodable;
    var out: Out = .{ .buf = buf };
    var first: u8 = long_form | @as(u8, h.version.longPacketTypeBits(h.type)) << 4 | (h.pn_len - 1);
    if (h.fixed_bit) first |= fixed;
    try out.byte(first);
    var v: [4]u8 = undefined;
    std.mem.writeInt(u32, &v, h.version.wire(), .big);
    try out.bytes(&v);
    try out.byte(@truncate(h.dcid.len));
    try out.bytes(h.dcid);
    try out.byte(@truncate(h.scid.len));
    try out.bytes(h.scid);
    if (h.type == .initial) {
        try out.int(@intCast(h.token.len));
        try out.bytes(h.token);
    }
    var length: [length_width]u8 = undefined;
    std.mem.writeInt(u16, &length, 0x4000 | @as(u16, h.pn_len), .big);
    try out.bytes(&length);
    const pn_offset = out.pos;
    try writePn(&out, h.pn, h.pn_len);
    return .{ .len = out.pos, .pn_offset = pn_offset };
}

/// Puts the Length into a header `writeLong` wrote at the start of `buf`: packet number plus
/// `payload_len`, which counts the AEAD tag. `Unencodable` past `max_long_length`.
pub fn setLength(buf: []u8, w: Written, payload_len: usize) WriteError!void {
    if (w.pn_offset < length_width or w.len < w.pn_offset) return error.Unencodable;
    if (buf.len < w.pn_offset) return error.BufferTooShort;
    const pn_len = w.len - w.pn_offset;
    if (pn_len > 4 or payload_len > max_long_length - pn_len) return error.Unencodable;
    const length: u16 = @intCast(pn_len + payload_len);
    std.mem.writeInt(u16, buf[w.pn_offset - length_width ..][0..length_width], 0x4000 | length, .big);
}

pub const ShortHeader = struct {
    dcid: []const u8,
    pn: u62,
    pn_len: u3,
    spin: bool = false,
    key_phase: bool = false,
    fixed_bit: bool = true,
};

pub fn writeShort(buf: []u8, h: ShortHeader) WriteError!Written {
    if (h.dcid.len > types.max_cid_len) return error.Unencodable;
    if (h.pn_len < 1 or h.pn_len > 4) return error.Unencodable;
    var out: Out = .{ .buf = buf };
    var first: u8 = h.pn_len - 1;
    if (h.fixed_bit) first |= fixed;
    if (h.spin) first |= spin_bit;
    if (h.key_phase) first |= key_phase_bit;
    try out.byte(first);
    try out.bytes(h.dcid);
    const pn_offset = out.pos;
    try writePn(&out, h.pn, h.pn_len);
    return .{ .len = out.pos, .pn_offset = pn_offset };
}

fn writePn(out: *Out, pn: u62, n: u3) Out.Error!void {
    var tmp: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp, pn, .big);
    try out.bytes(tmp[tmp.len - n ..]);
}

/// A Retry packet without its tag: the sender appends `quic_crypto.computeRetryTag` of exactly these
/// octets. `unused` are the four low bits of the first octet, which should be random.
pub fn writeRetry(buf: []u8, version: Version, dcid: []const u8, scid: []const u8, token: []const u8, unused: u4) WriteError!usize {
    if (dcid.len > types.max_cid_len or scid.len > types.max_cid_len or token.len == 0) return error.Unencodable;
    var out: Out = .{ .buf = buf };
    try out.byte(long_form | fixed | @as(u8, version.longPacketTypeBits(.retry)) << 4 | unused);
    var v: [4]u8 = undefined;
    std.mem.writeInt(u32, &v, version.wire(), .big);
    try out.bytes(&v);
    try out.byte(@truncate(dcid.len));
    try out.bytes(dcid);
    try out.byte(@truncate(scid.len));
    try out.bytes(scid);
    try out.bytes(token);
    return out.pos;
}

/// A Version Negotiation packet (RFC 8999 §6). `unused` are the seven low bits of the first octet.
pub fn writeVersionNegotiation(buf: []u8, dcid: []const u8, scid: []const u8, versions: []const u32, unused: u7) WriteError!usize {
    if (dcid.len > 255 or scid.len > 255 or versions.len == 0) return error.Unencodable;
    var out: Out = .{ .buf = buf };
    try out.byte(long_form | @as(u8, unused));
    try out.bytes(&.{ 0, 0, 0, 0 });
    try out.byte(@intCast(dcid.len));
    try out.bytes(dcid);
    try out.byte(@intCast(scid.len));
    try out.bytes(scid);
    for (versions) |version| {
        var v: [4]u8 = undefined;
        std.mem.writeInt(u32, &v, version, .big);
        try out.bytes(&v);
    }
    return out.pos;
}
