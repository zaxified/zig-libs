// SPDX-License-Identifier: MIT

//! The control messages of a UDP datagram (`cmsg(3)`), as pure functions: no
//! system call, no socket. A caller with its own ring builds and reads the
//! `msg_control` octets with these and gets the same meaning `Socket` gets.
//!
//! The layout is the running target's (`struct cmsghdr`, native byte order).

const std = @import("std");
const linux = std.os.linux;
const IpAddress = std.Io.net.IpAddress;

const header_len = @sizeOf(linux.cmsghdr);
const alignment = linux.cmsg_align;

/// ECN, the two low bits of the TOS octet / traffic class (RFC 3168).
pub const Ecn = enum(u2) { not_ect = 0, ect1 = 1, ect0 = 2, ce = 3 };

/// Room a receive side should give the kernel: every control message a socket
/// bound by this module can produce, with a margin.
pub const receive_control_len = 256;
/// Room `encodeControl` needs at most.
pub const send_control_len = 96;

/// A receive control buffer, aligned as `cmsg(3)` requires.
pub const ReceiveControl = [receive_control_len]u8;
/// The buffer `encodeControl` writes into.
pub const SendControl = [send_control_len]u8;

/// One datagram (or, with `segment_size`, one run of equal datagrams) to send.
pub const Outgoing = struct {
    to: *const IpAddress,
    data: []const u8,
    /// When not zero and shorter than `data`: `data` is that many octets per
    /// datagram, the last one possibly shorter (GSO).
    segment_size: u16 = 0,
    /// The local address to send from; null lets the kernel choose. Its port is
    /// ignored. It has to be of the destination's family (a v4-mapped address
    /// counts as v4).
    source: ?IpAddress = null,
    /// The interface to send through; 0 leaves it to routing.
    ifindex: u32 = 0,
    ecn: Ecn = .not_ect,
};

/// What a received datagram's control messages said.
pub const Meta = struct {
    /// The local address the datagram was sent to (port 0). A dual-stack socket
    /// answers v4-mapped addresses when the kernel reports the IPv6 form.
    local: ?IpAddress = null,
    /// The interface it arrived on; 0 when unknown.
    ifindex: u32 = 0,
    /// Null when the socket does not report it.
    ecn: ?Ecn = null,
    /// GRO: the payload is that many octets per datagram, the last possibly
    /// shorter. 0 = one datagram.
    segment_size: u16 = 0,
    /// Datagrams the kernel has dropped on this socket since it was opened
    /// (`SO_RXQ_OVFL`); absent until the first drop.
    drops: ?u32 = null,
    /// When the kernel received the datagram (`CLOCK_REALTIME`,
    /// `SO_TIMESTAMPNS`; `Options.timestamps`). With GRO the time of the run.
    timestamp: ?std.Io.Timestamp = null,
    /// A header claimed more octets than the buffer holds, or less than a
    /// header. Everything before it was still read.
    malformed: bool = false,
};

pub const EncodeError = error{
    /// `source` and `to` are of different address families.
    AddressFamilyMismatch,
};

const v4_mapped_prefix: [12]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

/// The IPv4 address inside `a`, if it is IPv4 or v4-mapped IPv6.
pub fn v4Of(a: IpAddress) ?[4]u8 {
    return switch (a) {
        .ip4 => |ip4| ip4.bytes,
        .ip6 => |ip6| if (std.mem.eql(u8, ip6.bytes[0..12], &v4_mapped_prefix)) ip6.bytes[12..16].* else null,
    };
}

/// A `sockaddr` of either family, for a caller that builds `msg_name` itself.
pub const SockAddr = extern union {
    any: linux.sockaddr,
    in: linux.sockaddr.in,
    in6: linux.sockaddr.in6,

    /// Writes `a` and returns the length that goes with it.
    pub fn set(s: *SockAddr, a: IpAddress) linux.socklen_t {
        switch (a) {
            .ip4 => |ip4| {
                s.in = .{ .port = std.mem.nativeToBig(u16, ip4.port), .addr = @as(*align(1) const u32, @ptrCast(&ip4.bytes)).* };
                return @sizeOf(linux.sockaddr.in);
            },
            .ip6 => |ip6| {
                s.in6 = .{
                    .port = std.mem.nativeToBig(u16, ip6.port),
                    .flowinfo = ip6.flow,
                    .addr = ip6.bytes,
                    .scope_id = ip6.interface.index,
                };
                return @sizeOf(linux.sockaddr.in6);
            },
        }
    }

    /// The address the kernel wrote; anything that is not IPv6 is read as IPv4.
    pub fn get(s: *const SockAddr) IpAddress {
        if (s.any.family == linux.AF.INET6) return .{ .ip6 = .{
            .port = std.mem.bigToNative(u16, s.in6.port),
            .bytes = s.in6.addr,
            .flow = s.in6.flowinfo,
            .interface = .{ .index = s.in6.scope_id },
        } };
        return .{ .ip4 = .{
            .port = std.mem.bigToNative(u16, s.in.port),
            .bytes = @as(*const [4]u8, @ptrCast(&s.in.addr)).*,
        } };
    }
};

const Writer = struct {
    out: []u8,
    len: usize = 0,

    /// Room for the fixed set of messages `encodeControl` writes is a
    /// comptime-checked property of `SendControl` (see the assert there).
    fn put(w: *Writer, level: i32, kind: i32, data: []const u8) void {
        const len = header_len + data.len;
        const space = std.mem.alignForward(usize, len, alignment);
        const at = w.out[w.len..][0..space];
        @memset(at, 0);
        std.mem.writeInt(usize, at[0..@sizeOf(usize)], len, .native);
        std.mem.writeInt(i32, at[@offsetOf(linux.cmsghdr, "level")..][0..4], level, .native);
        std.mem.writeInt(i32, at[@offsetOf(linux.cmsghdr, "type")..][0..4], kind, .native);
        @memcpy(at[header_len..][0..data.len], data);
        w.len += space;
    }
};

fn cmsgSpace(data_len: usize) usize {
    return std.mem.alignForward(usize, header_len + data_len, alignment);
}

comptime {
    // The two largest sets `encodeControl` can write (v6 and v4).
    std.debug.assert(cmsgSpace(20) + cmsgSpace(4) + cmsgSpace(2) <= send_control_len);
    std.debug.assert(cmsgSpace(12) + cmsgSpace(4) + cmsgSpace(2) <= send_control_len);
}

/// The control messages that make one `sendmsg` carry `m`: source address and
/// interface, ECN, and the GSO segment size. Returns the used part of `out`
/// (empty when `m` asks for nothing).
///
/// A v4-mapped destination is encoded like a v4 one: the kernel sends it on the
/// IPv4 path, which does not read `IPV6_TCLASS`.
pub fn encodeControl(out: *align(alignment) SendControl, m: Outgoing) EncodeError![]align(alignment) const u8 {
    var w: Writer = .{ .out = out };
    const dest_v4 = v4Of(m.to.*);
    const source_v4: ?[4]u8 = if (m.source) |s| v4Of(s) else null;
    if (m.source != null and (dest_v4 != null) != (source_v4 != null)) return error.AddressFamilyMismatch;

    if (m.source != null or m.ifindex != 0) {
        if (dest_v4 != null) {
            var info: [12]u8 = @splat(0); // ifindex, spec_dst, addr
            std.mem.writeInt(u32, info[0..4], m.ifindex, .native);
            if (source_v4) |s| info[4..8].* = s;
            w.put(linux.SOL.IP, linux.IP.PKTINFO, &info);
        } else {
            var info: [20]u8 = @splat(0); // addr, ifindex
            if (m.source) |s| info[0..16].* = s.ip6.bytes;
            std.mem.writeInt(u32, info[16..20], m.ifindex, .native);
            w.put(linux.SOL.IPV6, linux.IPV6.PKTINFO, &info);
        }
    }
    if (m.ecn != .not_ect) {
        var tos: [4]u8 = undefined;
        std.mem.writeInt(i32, &tos, @backingInt(m.ecn), .native);
        if (dest_v4 != null) {
            w.put(linux.SOL.IP, linux.IP.TOS, &tos);
        } else {
            w.put(linux.SOL.IPV6, linux.IPV6.TCLASS, &tos);
        }
    }
    if (m.segment_size != 0 and m.data.len > m.segment_size) {
        var size: [2]u8 = undefined;
        std.mem.writeInt(u16, &size, m.segment_size, .native);
        w.put(linux.IPPROTO.UDP, linux.UDP.SEGMENT, &size);
    }
    return out[0..w.len];
}

/// Reads the control octets of a received datagram. Total: any octets give an
/// answer, at any alignment; unknown messages are skipped, and a header that
/// does not fit sets `Meta.malformed` and ends the walk. `MSG_CTRUNC` is a flag
/// of the receive call, not of these octets.
pub fn decodeControl(control: []const u8) Meta {
    var meta: Meta = .{};
    var have_v6_local = false;
    var at: usize = 0;
    while (control.len - at >= header_len) {
        const len = std.mem.readInt(usize, control[at..][0..@sizeOf(usize)], .native);
        if (len < header_len or len > control.len - at) {
            meta.malformed = true;
            break;
        }
        const level = std.mem.readInt(i32, control[at + @offsetOf(linux.cmsghdr, "level") ..][0..4], .native);
        const kind = std.mem.readInt(i32, control[at + @offsetOf(linux.cmsghdr, "type") ..][0..4], .native);
        const data = control[at + header_len .. at + len];
        switch (level) {
            linux.SOL.IP => switch (kind) {
                linux.IP.PKTINFO => if (data.len >= 12 and !have_v6_local) {
                    meta.ifindex = std.mem.readInt(u32, data[0..4], .native);
                    meta.local = .{ .ip4 = .{ .bytes = data[8..12].*, .port = 0 } };
                },
                linux.IP.TOS => if (data.len >= 1) {
                    meta.ecn = @fromBackingInt(@intCast(data[0] & 3));
                },
                else => {},
            },
            linux.SOL.IPV6 => switch (kind) {
                linux.IPV6.PKTINFO => if (data.len >= 20) {
                    have_v6_local = true;
                    meta.ifindex = std.mem.readInt(u32, data[16..20], .native);
                    meta.local = .{ .ip6 = .{ .bytes = data[0..16].*, .port = 0 } };
                },
                linux.IPV6.TCLASS => if (data.len >= 4) {
                    const tclass = std.mem.readInt(u32, data[0..4], .native);
                    meta.ecn = @fromBackingInt(@intCast(tclass & 3));
                },
                else => {},
            },
            linux.IPPROTO.UDP => if (kind == linux.UDP.GRO) {
                const size: u32 = if (data.len >= 4)
                    std.mem.readInt(u32, data[0..4], .native)
                else if (data.len >= 2)
                    std.mem.readInt(u16, data[0..2], .native)
                else
                    0;
                if (size <= std.math.maxInt(u16)) meta.segment_size = @intCast(size);
            },
            linux.SOL.SOCKET => if (kind == linux.SO.RXQ_OVFL and data.len >= 4) {
                meta.drops = std.mem.readInt(u32, data[0..4], .native);
            } else if (kind == linux.SO.TIMESTAMPNS_OLD and data.len >= 16) {
                // `struct timespec` of two 64-bit words.
                const sec = std.mem.readInt(i64, data[0..8], .native);
                const nsec = std.mem.readInt(i64, data[8..16], .native);
                if (nsec >= 0 and nsec < std.time.ns_per_s)
                    meta.timestamp = .{ .nanoseconds = @as(i96, sec) * std.time.ns_per_s + nsec };
            },
            else => {},
        }
        const step = std.mem.alignForward(usize, len, alignment);
        if (step >= control.len - at) break;
        at += step;
    }
    return meta;
}

/// Who reported a queued error (`SO_EE_ORIGIN_*`).
pub const ErrorOrigin = enum {
    /// The local stack, e.g. a datagram above the interface MTU.
    local,
    icmp,
    icmp6,
    other,
};

/// One entry of the socket's error queue (`IP_RECVERR`), as `Socket.takeErrors`
/// gives it.
pub const QueuedError = struct {
    /// What a send or receive would have said (`ee_errno`); `.IO` for a number
    /// no `linux.E` can hold.
    errno: linux.E,
    origin: ErrorOrigin,
    /// ICMP or ICMPv6 type and code; 0 for a local error.
    icmp_type: u8,
    icmp_code: u8,
    /// `errno == .MSGSIZE` only: the MTU the report named.
    mtu: ?u32,
    /// The node that sent the ICMP message (port 0).
    offender: ?IpAddress,
    /// Where the refused datagram was going. Filled by `takeErrors` from the
    /// message name, not by `decodeError`. A local error of an unconnected
    /// socket has port 0.
    destination: ?IpAddress = null,
};

/// The extended error in the control octets of an `MSG_ERRQUEUE` receive; null
/// when there is none. Total, as `decodeControl`.
pub fn decodeError(control: []const u8) ?QueuedError {
    var at: usize = 0;
    while (control.len - at >= header_len) {
        const len = std.mem.readInt(usize, control[at..][0..@sizeOf(usize)], .native);
        if (len < header_len or len > control.len - at) return null;
        const level = std.mem.readInt(i32, control[at + @offsetOf(linux.cmsghdr, "level") ..][0..4], .native);
        const kind = std.mem.readInt(i32, control[at + @offsetOf(linux.cmsghdr, "type") ..][0..4], .native);
        const data = control[at + header_len .. at + len];
        const ours = (level == linux.SOL.IP and kind == linux.IP.RECVERR) or
            (level == linux.SOL.IPV6 and kind == linux.IPV6.RECVERR);
        // `struct sock_extended_err`, 16 octets, then the offender's `sockaddr`.
        if (ours and data.len >= 16) {
            const errno = std.enums.fromInt(linux.E, std.mem.readInt(u32, data[0..4], .native)) orelse .IO;
            return .{
                .errno = errno,
                .origin = switch (data[4]) {
                    1 => .local,
                    2 => .icmp,
                    3 => .icmp6,
                    else => .other,
                },
                .icmp_type = data[5],
                .icmp_code = data[6],
                .mtu = if (errno == .MSGSIZE) std.mem.readInt(u32, data[8..12], .native) else null,
                .offender = offenderOf(data[16..]),
            };
        }
        const step = std.mem.alignForward(usize, len, alignment);
        if (step >= control.len - at) break;
        at += step;
    }
    return null;
}

fn offenderOf(sa: []const u8) ?IpAddress {
    if (sa.len < 2) return null;
    const family = std.mem.readInt(u16, sa[0..2], .native);
    if (family == linux.AF.INET and sa.len >= 8)
        return .{ .ip4 = .{ .bytes = sa[4..8].*, .port = 0 } };
    if (family == linux.AF.INET6 and sa.len >= 28)
        return .{ .ip6 = .{
            .bytes = sa[8..24].*,
            .port = 0,
            .interface = .{ .index = std.mem.readInt(u32, sa[24..28], .native) },
        } };
    return null;
}

test {
    _ = @import("control_test.zig");
}

test "socket addresses keep every field, port in network order" {
    var a: SockAddr = undefined;
    const six: IpAddress = .{ .ip6 = .{ .port = 0x1234, .bytes = @splat(7), .flow = 0x55, .interface = .{ .index = 9 } } };
    try std.testing.expectEqual(@as(linux.socklen_t, @sizeOf(linux.sockaddr.in6)), a.set(six));
    try std.testing.expectEqualDeep(six, a.get());
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, std.mem.asBytes(&a.in6.port));
    const four: IpAddress = .{ .ip4 = .{ .port = 0x1234, .bytes = .{ 127, 0, 0, 3 } } };
    try std.testing.expectEqual(@as(linux.socklen_t, @sizeOf(linux.sockaddr.in)), a.set(four));
    try std.testing.expectEqualDeep(four, a.get());
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, std.mem.asBytes(&a.in.port));
}
