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
    bytes: []u8,
};

pub const Short = struct {
    dcid: []const u8,
    pn_offset: usize,
    /// The whole rest of the datagram.
    bytes: []u8,
};

pub const Retry = struct {
    version: Version,
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    /// To be checked with `quic_crypto.verifyRetryTag` over `bytes`.
    tag: *const [retry_tag_len]u8,
    bytes: []u8,
};

/// RFC 8999 §6: connection IDs up to 255 octets.
pub const VersionNegotiation = struct {
    dcid: []const u8,
    scid: []const u8,
    /// Four octets per version, at least one.
    versions: []const u8,
    bytes: []u8,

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
    bytes: []u8,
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
    pub fn bytes(p: *const Packet) []u8 {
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
///
/// `bytes` is the caller's own buffer, mutable so that protection comes off in place.
/// `quic_crypto.headerprot.remove` changes the first octet and the packet number at `pn_offset` and
/// nothing else, so the connection IDs, the token and `Walker.first_dcid` stay valid over it.
pub fn parse(datagram: []u8, options: Options) Error!Packet {
    var skip: ?Skip = null;
    return read(datagram, options, &skip);
}

/// A packet that cannot be used but whose end is known.
const Skip = struct { len: usize, dcid: []const u8 };

/// `parse`, which also says in `skip` where a refused packet ends, when its Length tells.
fn read(datagram: []u8, options: Options, skip: *?Skip) Error!Packet {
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

    // What makes a packet of a known version unusable. With a Length the next one is still found.
    const unusable: ?Error = if (first & fixed == 0 and !options.grease_bit)
        error.FixedBitClear
    else if (dcid.len > types.max_cid_len or scid.len > types.max_cid_len)
        error.CidTooLong
    else
        null;

    const kind = version.longPacketTypeFromBits(@truncate(first >> 4));
    if (kind == .retry) {
        if (unusable) |err| return err;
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

    const token: []const u8 = if (kind == .initial) blk: {
        const n = in.int() catch |err| return unusable orelse err;
        break :blk in.bytes(n) catch |err| return unusable orelse err;
    } else &.{};
    const length = in.int() catch |err| return unusable orelse err;
    if (length > in.left()) return unusable orelse error.Truncated;
    const end = in.pos + @as(usize, @intCast(length));
    var refused = unusable;
    if (refused == null and length < min_protected_len) refused = error.Malformed;
    if (refused) |err| {
        skip.* = .{ .len = end, .dcid = dcid };
        return err;
    }
    const pn_offset = in.pos;
    const header: Long = .{
        .version = version,
        .dcid = dcid,
        .scid = scid,
        .token = token,
        .pn_offset = pn_offset,
        .bytes = datagram[0..end],
    };
    return switch (kind) {
        .initial => .{ .initial = header },
        .zero_rtt => .{ .zero_rtt = header },
        .handshake => .{ .handshake = header },
        .retry => unreachable, // unreachable: handled above
    };
}

/// The packets coalesced in one datagram (§12.2). A packet whose Destination Connection ID differs
/// from that of the first is passed over. So is one that cannot be used (too short, fixed bit clear,
/// connection ID too long) but whose Length says where the next begins; its Destination Connection ID
/// counts if it is the first. Where the end of a packet cannot be found, the walk ends. None of this
/// is an error of the connection.
pub const Walker = struct {
    datagram: []u8,
    options: Options,
    pos: usize = 0,
    first_dcid: ?[]const u8 = null,
    /// Why the walk ended early, for statistics. Null after a datagram read to its end.
    damaged: ?Error = null,
    /// Unusable packets the walk went past.
    skipped: usize = 0,
    /// Packets passed over for another Destination Connection ID.
    ignored: usize = 0,

    pub fn init(datagram: []u8, options: Options) Walker {
        return .{ .datagram = datagram, .options = options };
    }

    pub fn next(w: *Walker) ?Packet {
        while (w.damaged == null and w.pos < w.datagram.len) {
            var skip: ?Skip = null;
            const p = read(w.datagram[w.pos..], w.options, &skip) catch |err| {
                const s = skip orelse {
                    w.damaged = err;
                    return null;
                };
                // A skipped packet holds at least its header, so the walk moves.
                w.pos += s.len;
                if (w.first_dcid == null) w.first_dcid = s.dcid;
                w.skipped += 1;
                continue;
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

/// The fewest payload octets, AEAD tag included, a packet with a packet number of `pn_len` octets
/// needs so that a receiver can sample its header protection (RFC 9001 §5.4.2). The writers below do
/// not see the payload: a sender pads to this.
pub fn minPayload(pn_len: u3) usize {
    return min_protected_len - @as(usize, pn_len);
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
    // 1 to 4: `writeLong` and `writeShort` have checked it.
    var shift: u6 = 8 * @as(u6, n);
    while (shift != 0) {
        shift -= 8;
        try out.byte(@truncate(pn >> shift));
    }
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

/// A Version Negotiation packet (RFC 8999 §6). The bit 0x40 is set, as a server should where QUIC
/// shares a port with other protocols (RFC 9000 §17.2.1); `unused`, the six bits under it, should be
/// random.
pub fn writeVersionNegotiation(buf: []u8, dcid: []const u8, scid: []const u8, versions: []const u32, unused: u6) WriteError!usize {
    if (dcid.len > 255 or scid.len > 255 or versions.len == 0) return error.Unencodable;
    var out: Out = .{ .buf = buf };
    try out.byte(long_form | fixed | @as(u8, unused));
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
