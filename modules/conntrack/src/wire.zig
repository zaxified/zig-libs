// SPDX-License-Identifier: MIT
//! ctnetlink wire layer — the pure, I/O-free half of the `conntrack` module:
//! the `nfgenmsg` header, the CTA_* attribute tree, a typed `Flow`/`Tuple`
//! decoder and the request builders. No syscalls, no sockets: everything here
//! operates on byte slices and is unit-, golden- and fuzz-testable on any OS.
//!
//! Framing (kernel UAPI `linux/netfilter/nfnetlink.h`,
//! `linux/netfilter/nfnetlink_conntrack.h`):
//!
//! ```text
//! nlmsghdr  (16 B, netlink.codec)   nlmsg_type = subsys << 8 | cmd
//! nfgenmsg  (4 B)                   u8 nfgen_family | u8 version | be16 res_id
//! nlattr TLVs                       CTA_* (netlink.codec's nlattr walker)
//! ```
//!
//! **Byte order is the classic ctnetlink trap.** netlink itself is host-endian,
//! but every ctnetlink *integer* attribute — `CTA_STATUS`, `CTA_TIMEOUT`,
//! `CTA_MARK`, `CTA_ID`, `CTA_USE`, `CTA_ZONE`, the ports, the ICMP id, the
//! 64-bit counters, and `nfgenmsg.res_id` — is **big-endian on the wire**, and
//! the kernel does *not* set `NLA_F_NET_BYTEORDER` on them (verified against
//! the captures in `goldens.zig`: `CTA_STATUS` arrives as
//! `08 00 03 00 | 00 00 00 0a`, type word `0x0003` with no flag bits, payload
//! `0x0000000a` = `IPS_SEEN_REPLY|IPS_CONFIRMED`). Only the raw address bytes
//! (`CTA_IP_V4_*`/`CTA_IP_V6_*`) and the u8 fields are endian-free. Every
//! integer here therefore goes through `netlink.codec`'s big-endian accessors
//! (`Attr.asBe16/32/64`, `codec.appendAttrBe16/32/64`); the host-endian
//! `asU16`/`asU32` twins are deliberately **not** used for payload values.
//!
//! Provenance: clean-room from the kernel UAPI headers
//! (`nfnetlink.h`, `nfnetlink_conntrack.h`, `nf_conntrack_common.h`,
//! `nf_conntrack_tcp.h` — GPL-2.0 WITH Linux-syscall-note; the constants and
//! their layouts are the kernel's OS ABI) plus the on-the-wire captures in
//! `goldens.zig`. No libnetfilter_conntrack / conntrack-tools source was read.
//! See /NOTICE.

const std = @import("std");
const builtin = @import("builtin");
const netlink = @import("netlink");
const netaddr = @import("netaddr");
const codec = netlink.codec;
// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");
const native_endian = builtin.cpu.arch.endian();

// ── kernel UAPI constants ───────────────────────────────────────────────────

/// sizeof(struct nfgenmsg) — already 4-byte aligned.
pub const nfgenmsg_len = 4;

/// NFNETLINK_V0 — the only nfnetlink protocol version there is.
pub const NFNETLINK_V0: u8 = 0;

/// NFNL_SUBSYS_CTNETLINK — the conntrack subsystem id (linux/netfilter/nfnetlink.h).
pub const NFNL_SUBSYS_CTNETLINK: u16 = 1;

/// `enum cntl_msg_types` — the low byte of `nlmsg_type`.
pub const IPCTNL_MSG_CT_NEW: u8 = 0;
pub const IPCTNL_MSG_CT_GET: u8 = 1;
pub const IPCTNL_MSG_CT_DELETE: u8 = 2;
pub const IPCTNL_MSG_CT_GET_CTRZERO: u8 = 3;
pub const IPCTNL_MSG_CT_GET_STATS_CPU: u8 = 4;
pub const IPCTNL_MSG_CT_GET_STATS: u8 = 5;
pub const IPCTNL_MSG_CT_GET_DYING: u8 = 6;
pub const IPCTNL_MSG_CT_GET_UNCONFIRMED: u8 = 7;

/// Compose an nfnetlink `nlmsg_type`: `subsys << 8 | cmd`.
pub fn msgType(subsys: u16, cmd: u8) u16 {
    return (subsys << 8) | cmd;
}

/// The three ctnetlink message types this module speaks.
pub const msg_ct_new = msgType(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_NEW);
pub const msg_ct_get = msgType(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET);
pub const msg_ct_delete = msgType(NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE);

/// `enum ctattr_type` — attributes of a conntrack entry.
pub const CTA = struct {
    pub const UNSPEC: u16 = 0;
    pub const TUPLE_ORIG: u16 = 1;
    pub const TUPLE_REPLY: u16 = 2;
    pub const STATUS: u16 = 3;
    pub const PROTOINFO: u16 = 4;
    pub const HELP: u16 = 5;
    pub const NAT_SRC: u16 = 6;
    pub const TIMEOUT: u16 = 7;
    pub const MARK: u16 = 8;
    pub const COUNTERS_ORIG: u16 = 9;
    pub const COUNTERS_REPLY: u16 = 10;
    pub const USE: u16 = 11;
    pub const ID: u16 = 12;
    pub const NAT_DST: u16 = 13;
    pub const TUPLE_MASTER: u16 = 14;
    pub const SEQ_ADJ_ORIG: u16 = 15;
    pub const SEQ_ADJ_REPLY: u16 = 16;
    pub const SECMARK: u16 = 17; // obsolete
    pub const ZONE: u16 = 18;
    pub const SECCTX: u16 = 19;
    pub const TIMESTAMP: u16 = 20;
    pub const MARK_MASK: u16 = 21;
    pub const LABELS: u16 = 22;
    pub const LABELS_MASK: u16 = 23;
    pub const SYNPROXY: u16 = 24;
    pub const FILTER: u16 = 25;
    pub const STATUS_MASK: u16 = 26;
    pub const TIMESTAMP_EVENT: u16 = 27;
};

/// `enum ctattr_tuple` — inside CTA_TUPLE_ORIG/REPLY/MASTER.
pub const CTA_TUPLE = struct {
    pub const UNSPEC: u16 = 0;
    pub const IP: u16 = 1;
    pub const PROTO: u16 = 2;
    pub const ZONE: u16 = 3;
};

/// `enum ctattr_ip` — inside CTA_TUPLE_IP.
pub const CTA_IP = struct {
    pub const UNSPEC: u16 = 0;
    pub const V4_SRC: u16 = 1;
    pub const V4_DST: u16 = 2;
    pub const V6_SRC: u16 = 3;
    pub const V6_DST: u16 = 4;
};

/// `enum ctattr_l4proto` — inside CTA_TUPLE_PROTO.
pub const CTA_PROTO = struct {
    pub const UNSPEC: u16 = 0;
    pub const NUM: u16 = 1;
    pub const SRC_PORT: u16 = 2;
    pub const DST_PORT: u16 = 3;
    pub const ICMP_ID: u16 = 4;
    pub const ICMP_TYPE: u16 = 5;
    pub const ICMP_CODE: u16 = 6;
    pub const ICMPV6_ID: u16 = 7;
    pub const ICMPV6_TYPE: u16 = 8;
    pub const ICMPV6_CODE: u16 = 9;
};

/// `enum ctattr_protoinfo` — inside CTA_PROTOINFO.
pub const CTA_PROTOINFO = struct {
    pub const UNSPEC: u16 = 0;
    pub const TCP: u16 = 1;
    pub const DCCP: u16 = 2;
    pub const SCTP: u16 = 3;
};

/// `enum ctattr_protoinfo_tcp` — inside CTA_PROTOINFO_TCP.
pub const CTA_PROTOINFO_TCP = struct {
    pub const UNSPEC: u16 = 0;
    pub const STATE: u16 = 1;
    pub const WSCALE_ORIGINAL: u16 = 2;
    pub const WSCALE_REPLY: u16 = 3;
    pub const FLAGS_ORIGINAL: u16 = 4;
    pub const FLAGS_REPLY: u16 = 5;
};

/// `enum ctattr_counters` — inside CTA_COUNTERS_ORIG/_REPLY.
pub const CTA_COUNTERS = struct {
    pub const UNSPEC: u16 = 0;
    pub const PACKETS: u16 = 1; // 64-bit, big-endian
    pub const BYTES: u16 = 2; // 64-bit, big-endian
    pub const PACKETS32: u16 = 3; // old 32-bit, unused by current kernels
    pub const BYTES32: u16 = 4;
    pub const PAD: u16 = 5;
};

/// `enum ctattr_tstamp` — inside CTA_TIMESTAMP (nanoseconds since boot-epoch).
pub const CTA_TIMESTAMP = struct {
    pub const UNSPEC: u16 = 0;
    pub const START: u16 = 1; // 64-bit, big-endian
    pub const STOP: u16 = 2;
    pub const PAD: u16 = 3;
};

/// `enum ip_conntrack_status` (linux/netfilter/nf_conntrack_common.h) — the
/// bits of `CTA_STATUS`.
pub const IPS = struct {
    pub const EXPECTED: u32 = 1 << 0;
    pub const SEEN_REPLY: u32 = 1 << 1;
    pub const ASSURED: u32 = 1 << 2;
    pub const CONFIRMED: u32 = 1 << 3;
    pub const SRC_NAT: u32 = 1 << 4;
    pub const DST_NAT: u32 = 1 << 5;
    pub const NAT_MASK: u32 = SRC_NAT | DST_NAT;
    pub const SEQ_ADJUST: u32 = 1 << 6;
    pub const SRC_NAT_DONE: u32 = 1 << 7;
    pub const DST_NAT_DONE: u32 = 1 << 8;
    pub const NAT_DONE_MASK: u32 = SRC_NAT_DONE | DST_NAT_DONE;
    pub const DYING: u32 = 1 << 9;
    pub const FIXED_TIMEOUT: u32 = 1 << 10;
    pub const TEMPLATE: u32 = 1 << 11;
    pub const UNTRACKED: u32 = 1 << 12;
    pub const HELPER: u32 = 1 << 13;
    pub const OFFLOAD: u32 = 1 << 14;
    pub const HW_OFFLOAD: u32 = 1 << 15;
};

/// `enum tcp_conntrack` (linux/netfilter/nf_conntrack_tcp.h) — the value of
/// `CTA_PROTOINFO_TCP_STATE`. Not the TCP wire state machine: conntrack's own.
pub const TcpState = enum(u8) {
    none = 0,
    syn_sent = 1,
    syn_recv = 2,
    established = 3,
    fin_wait = 4,
    close_wait = 5,
    last_ack = 6,
    time_wait = 7,
    close = 8,
    /// `TCP_CONNTRACK_LISTEN`, aliased `SYN_SENT2` — simultaneous open.
    syn_sent2 = 9,
    _,
};

/// `struct nf_ct_tcp_flags` — the payload of CTA_PROTOINFO_TCP_FLAGS_*.
pub const TcpFlags = struct {
    flags: u8 = 0,
    mask: u8 = 0,
};

/// IP protocol numbers this module gives special tuple treatment to.
pub const IPPROTO = struct {
    pub const ICMP: u8 = 1;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const DCCP: u8 = 33;
    pub const ICMPV6: u8 = 58;
    pub const SCTP: u8 = 132;
    pub const UDPLITE: u8 = 136;
};

/// Address family of a request or a decoded entry (`nfgen_family`). The
/// numeric values are `AF_UNSPEC`/`AF_INET`/`AF_INET6`.
pub const Family = enum(u8) {
    unspec = 0,
    ipv4 = 2,
    ipv6 = 10,
    _,

    pub fn of(ip: netaddr.Ip) Family {
        return switch (ip) {
            .v4 => .ipv4,
            .v6 => .ipv6,
        };
    }
};

// ── errors ──────────────────────────────────────────────────────────────────

/// Everything the decoder can reject. `Truncated`/`BadLength` come straight
/// from `netlink.codec`'s bounds-checked walkers. `AddressFamilyMismatch`
/// (F5) is decode's own: `decodeTuple` used to accept a `{v4 src, v6 dst}`
/// tuple silently, while `appendTuple` already refused exactly that on the
/// build side — now both directions agree.
pub const DecodeError = codec.Error || error{AddressFamilyMismatch};

/// Everything a request builder can reject.
pub const BuildError = std.mem.Allocator.Error || error{
    /// A tuple is missing the source address, the destination address or the
    /// protocol number — the kernel's lookup key is incomplete.
    IncompleteTuple,
    /// The source and destination addresses are of different families.
    AddressFamilyMismatch,
    /// An attribute payload exceeded 65535 bytes (cannot happen for any
    /// ctnetlink attribute this module builds; propagated for completeness).
    AttrTooLong,
    /// A helper or function name that is empty, too long for the kernel's
    /// field, or has a NUL inside it.
    InvalidName,
};

// The net-byte-order attribute accessors this module needs — `asBe16/32/64`
// and `appendAttrBe16/32/64` — now live in `netlink.codec`, next to their
// host-order twins, and are used from there (`a.asBe32()`,
// `codec.appendAttrBe32(…)`). They were duplicated here and in
// `modules/nftables` before; every netfilter family (ctnetlink, nftables,
// nfqueue, nflog, cttimeout) needs exactly them.

// ── nfgenmsg ────────────────────────────────────────────────────────────────

/// The 4-byte nfnetlink family header plus the attribute bytes behind it.
pub const Nfgenmsg = struct {
    family: u8,
    version: u8,
    res_id: u16,
    /// The attribute region of the message payload (borrowed).
    attrs: []const u8,

    pub fn attrIterator(h: Nfgenmsg) codec.AttrIterator {
        return .{ .buf = h.attrs };
    }
};

/// Split a netlink message payload into its `nfgenmsg` and the TLVs after it.
pub fn parseNfgenmsg(payload: []const u8) DecodeError!Nfgenmsg {
    if (payload.len < nfgenmsg_len) return error.Truncated;
    return .{
        .family = payload[0],
        .version = payload[1],
        // res_id is __be16 (the kernel writes htons(0) for conntrack).
        .res_id = std.mem.readInt(u16, payload[2..4], .big),
        .attrs = payload[nfgenmsg_len..],
    };
}

/// Append a `struct nfgenmsg { u8 nfgen_family; u8 version; __be16 res_id; }`.
pub fn appendNfgenmsg(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    family: Family,
    res_id: u16,
) std.mem.Allocator.Error!void {
    var raw: [nfgenmsg_len]u8 = undefined;
    raw[0] = @backingInt(family);
    raw[1] = NFNETLINK_V0;
    std.mem.writeInt(u16, raw[2..4], res_id, .big);
    try list.appendSlice(gpa, &raw);
}

// ── typed model ─────────────────────────────────────────────────────────────

/// One direction's lookup key: L3 addresses plus the L4 discriminator.
///
/// Every field is optional because the decoder must survive a hostile or a
/// future-kernel attribute stream; a tuple decoded from a real entry always
/// has `src`, `dst` and `proto` set (`isComplete`). The builders reject an
/// incomplete tuple with `error.IncompleteTuple`.
///
/// The L4 fields are a flat union-by-convention, exactly like the wire: TCP,
/// UDP, DCCP, SCTP and UDP-Lite use `src_port`/`dst_port`; ICMP and ICMPv6 use
/// `icmp_id`/`icmp_type`/`icmp_code` (encoded as `CTA_PROTO_ICMP_*` or
/// `CTA_PROTO_ICMPV6_*` depending on `proto`, decoded from either).
pub const Tuple = struct {
    src: ?netaddr.Ip = null,
    dst: ?netaddr.Ip = null,
    proto: ?u8 = null,
    src_port: ?u16 = null,
    dst_port: ?u16 = null,
    icmp_id: ?u16 = null,
    icmp_type: ?u8 = null,
    icmp_code: ?u8 = null,
    /// `CTA_TUPLE_ZONE` — the per-direction conntrack zone, distinct from the
    /// entry-wide `Flow.zone` (`CTA_ZONE`).
    zone: ?u16 = null,

    /// A tuple the kernel can look an entry up with.
    pub fn isComplete(t: Tuple) bool {
        return t.src != null and t.dst != null and t.proto != null;
    }

    pub fn family(t: Tuple) Family {
        const ip = t.src orelse t.dst orelse return .unspec;
        return Family.of(ip);
    }

    /// The opposite direction of this tuple: addresses and ports swapped, and
    /// the ICMP type mapped to its answer (echo 8↔0, timestamp 13↔14, info
    /// 15↔16, address-mask 17↔18; ICMPv6 echo 128↔129). Types outside that
    /// table are copied unchanged — the kernel would not track them as a
    /// request/reply pair either. Convenience only: a caller who knows the
    /// exact reply tuple should build it explicitly.
    pub fn invert(t: Tuple) Tuple {
        var out = t;
        out.src = t.dst;
        out.dst = t.src;
        out.src_port = t.dst_port;
        out.dst_port = t.src_port;
        if (t.icmp_type) |ty| out.icmp_type = invertIcmpType(ty, t.proto orelse 0);
        return out;
    }
};

fn invertIcmpType(ty: u8, proto: u8) u8 {
    if (proto == IPPROTO.ICMPV6) return switch (ty) {
        128 => 129,
        129 => 128,
        else => ty,
    };
    return switch (ty) {
        8 => 0, // echo request -> echo reply
        0 => 8,
        13 => 14, // timestamp
        14 => 13,
        15 => 16, // information
        16 => 15,
        17 => 18, // address mask
        18 => 17,
        else => ty,
    };
}

/// A packet/byte counter pair (`CTA_COUNTERS_ORIG`/`_REPLY`). Present only
/// when the kernel has `net.netfilter.nf_conntrack_acct = 1`.
pub const Counters = struct {
    packets: u64 = 0,
    bytes: u64 = 0,
};

/// `enum ctattr_help` — inside CTA_HELP.
pub const CTA_HELP = struct {
    pub const NAME: u16 = 1;
    pub const INFO: u16 = 2;
};

/// `enum ctattr_seqadj` — inside CTA_SEQ_ADJ_ORIG/_REPLY.
pub const CTA_SEQADJ = struct {
    pub const CORRECTION_POS: u16 = 1;
    pub const OFFSET_BEFORE: u16 = 2;
    pub const OFFSET_AFTER: u16 = 3;
};

/// `enum ctattr_synproxy` — inside CTA_SYNPROXY.
pub const CTA_SYNPROXY = struct {
    pub const ISN: u16 = 1;
    pub const ITS: u16 = 2;
    pub const TSOFF: u16 = 3;
};

/// `enum ctattr_protoinfo_dccp`.
pub const CTA_PROTOINFO_DCCP = struct {
    pub const STATE: u16 = 1;
    pub const ROLE: u16 = 2;
    pub const HANDSHAKE_SEQ: u16 = 3;
};

/// `enum ctattr_protoinfo_sctp`.
pub const CTA_PROTOINFO_SCTP = struct {
    pub const STATE: u16 = 1;
    pub const VTAG_ORIGINAL: u16 = 2;
    pub const VTAG_REPLY: u16 = 3;
};

/// Bytes of `CTA_LABELS` (`NF_CT_LABELS_MAX_SIZE`).
pub const labels_len = 16;

/// A helper name (see `ext.Name`): at most 15 characters, held by value.
pub const Name = struct {
    buf: [16]u8 = @splat(0),
    len: u8 = 0,

    pub fn slice(n: *const Name) []const u8 {
        return n.buf[0..n.len];
    }

    /// From an attribute payload: the bytes up to the first NUL. More than 15
    /// of them is `error.BadLength` (the kernel cannot send that).
    pub fn fromAttr(data: []const u8) DecodeError!Name {
        const end = std.mem.findScalar(u8, data, 0) orelse data.len;
        if (end > 15) return error.BadLength;
        var out: Name = .{};
        @memcpy(out.buf[0..end], data[0..end]);
        out.len = @intCast(end);
        return out;
    }

    /// Like `fromAttr`, but a longer name is cut to its first 15 characters
    /// (`cut` set) instead of refused: for strings the kernel does not bound.
    pub fn prefixOf(data: []const u8) struct { name: Name, cut: bool } {
        const end = std.mem.findScalar(u8, data, 0) orelse data.len;
        const n = @min(end, 15);
        var out: Name = .{};
        @memcpy(out.buf[0..n], data[0..n]);
        out.len = @intCast(n);
        return .{ .name = out, .cut = end > 15 };
    }
};

/// `struct nf_ct_seqadj`, as `CTA_SEQ_ADJ_*` carries it.
pub const SeqAdj = struct {
    correction_pos: ?u32 = null,
    offset_before: ?u32 = null,
    offset_after: ?u32 = null,
};

/// `CTA_SYNPROXY_*`.
pub const SynProxy = struct {
    isn: ?u32 = null,
    its: ?u32 = null,
    tsoff: ?u32 = null,
};

/// `CTA_PROTOINFO_SCTP_*`.
pub const SctpInfo = struct {
    state: ?u8 = null,
    vtag_orig: ?u32 = null,
    vtag_reply: ?u32 = null,
};

/// `CTA_PROTOINFO_DCCP_*`.
pub const DccpInfo = struct {
    state: ?u8 = null,
    role: ?u8 = null,
    handshake_seq: ?u64 = null,
};

/// One conntrack entry, decoded. Fixed size and pointer-free: a `[]Flow`
/// frees with a single `gpa.free`.
pub const Flow = struct {
    /// `nfgen_family` of the carrying message.
    family: Family = .unspec,
    orig: Tuple = .{},
    reply: Tuple = .{},
    /// `CTA_STATUS` — a bit set of `IPS.*`.
    status: ?u32 = null,
    /// `CTA_TIMEOUT` — seconds until the entry expires.
    timeout: ?u32 = null,
    /// `CTA_MARK` — the connmark.
    mark: ?u32 = null,
    /// `CTA_ID` — the kernel's per-entry handle. Stable for the entry's
    /// lifetime, reused afterwards; usable only to *confirm* a delete, never
    /// as a lookup key (see `buildDeleteRequest`).
    id: ?u32 = null,
    /// `CTA_USE` — the entry's kernel refcount.
    use: ?u32 = null,
    /// `CTA_ZONE` — the conntrack zone of the whole entry.
    zone: ?u16 = null,
    counters_orig: ?Counters = null,
    counters_reply: ?Counters = null,
    /// `CTA_PROTOINFO_TCP_STATE`.
    tcp_state: ?TcpState = null,
    tcp_wscale_orig: ?u8 = null,
    tcp_wscale_reply: ?u8 = null,
    tcp_flags_orig: ?TcpFlags = null,
    tcp_flags_reply: ?TcpFlags = null,
    /// `CTA_TIMESTAMP_START`/`_STOP` in nanoseconds (kernel boot-based clock).
    /// Present only with `net.netfilter.nf_conntrack_timestamp = 1`.
    timestamp_start: ?u64 = null,
    timestamp_stop: ?u64 = null,
    /// `CTA_TUPLE_MASTER` — the flow this one is related to (an expected
    /// connection: FTP data, SIP media). Present with `IPS.EXPECTED`.
    tuple_master: ?Tuple = null,
    /// `CTA_HELP` name — the conntrack helper attached to the flow.
    helper: ?Name = null,
    /// `CTA_LABELS` — the 128 connlabel bits, bit 0 = the lowest bit of byte 0
    /// (a shorter attribute is zero-padded).
    labels: ?[labels_len]u8 = null,
    /// `CTA_SEQ_ADJ_ORIG`/`_REPLY` — TCP sequence adjustment applied by a NAT
    /// helper (`IPS.SEQ_ADJUST`).
    seq_adj_orig: ?SeqAdj = null,
    seq_adj_reply: ?SeqAdj = null,
    /// `CTA_SYNPROXY` — SYN proxy parameters.
    synproxy: ?SynProxy = null,
    /// `CTA_PROTOINFO_SCTP` / `CTA_PROTOINFO_DCCP`.
    sctp: ?SctpInfo = null,
    dccp: ?DccpInfo = null,

    /// True when every bit of `bits` is set in `CTA_STATUS`.
    pub fn hasStatus(f: Flow, bits: u32) bool {
        return (f.status orelse 0) & bits == bits;
    }
};

// ── decoding ────────────────────────────────────────────────────────────────

/// Decode a `CTA_TUPLE_*` nest (the attribute's payload bytes).
pub fn decodeTuple(nest: []const u8) DecodeError!Tuple {
    var out: Tuple = .{};
    var it: codec.AttrIterator = .{ .buf = nest };
    while (try it.next()) |a| switch (a.type) {
        CTA_TUPLE.IP => {
            var ips = a.nested();
            while (try ips.next()) |ia| switch (ia.type) {
                CTA_IP.V4_SRC => out.src = .{ .v4 = try fixed(4, ia) },
                CTA_IP.V4_DST => out.dst = .{ .v4 = try fixed(4, ia) },
                CTA_IP.V6_SRC => out.src = .{ .v6 = try fixed(16, ia) },
                CTA_IP.V6_DST => out.dst = .{ .v6 = try fixed(16, ia) },
                else => {},
            };
        },
        CTA_TUPLE.PROTO => {
            var ps = a.nested();
            while (try ps.next()) |pa| switch (pa.type) {
                CTA_PROTO.NUM => out.proto = try pa.asU8(),
                CTA_PROTO.SRC_PORT => out.src_port = try pa.asBe16(),
                CTA_PROTO.DST_PORT => out.dst_port = try pa.asBe16(),
                CTA_PROTO.ICMP_ID, CTA_PROTO.ICMPV6_ID => out.icmp_id = try pa.asBe16(),
                CTA_PROTO.ICMP_TYPE, CTA_PROTO.ICMPV6_TYPE => out.icmp_type = try pa.asU8(),
                CTA_PROTO.ICMP_CODE, CTA_PROTO.ICMPV6_CODE => out.icmp_code = try pa.asU8(),
                else => {},
            };
        },
        CTA_TUPLE.ZONE => out.zone = try a.asBe16(),
        else => {},
    };
    // Mirror `appendTuple`'s build-side refusal (F5): a `{v4, v6}` mix is
    // never a real kernel answer, and letting it through as a `Tuple` with
    // no cross-check meant `family()` silently reflected only `src` (or
    // `dst` if `src` was absent) while the OTHER address quietly carried
    // the wrong family.
    if (out.src != null and out.dst != null and Family.of(out.src.?) != Family.of(out.dst.?))
        return error.AddressFamilyMismatch;
    return out;
}

fn fixed(comptime n: usize, a: codec.Attr) DecodeError![n]u8 {
    if (a.data.len != n) return error.BadLength;
    return a.data[0..n].*;
}

fn decodeCounters(nest: []const u8) DecodeError!Counters {
    var out: Counters = .{};
    var it: codec.AttrIterator = .{ .buf = nest };
    while (try it.next()) |a| switch (a.type) {
        CTA_COUNTERS.PACKETS => out.packets = try a.asBe64(),
        CTA_COUNTERS.BYTES => out.bytes = try a.asBe64(),
        // The 32-bit forms are dead in every kernel that speaks the 64-bit
        // ones, but decode them rather than ignoring a real counter.
        CTA_COUNTERS.PACKETS32 => out.packets = try a.asBe32(),
        CTA_COUNTERS.BYTES32 => out.bytes = try a.asBe32(),
        else => {},
    };
    return out;
}

/// Decode one `IPCTNL_MSG_CT_NEW`/`_DELETE` message payload (the bytes after
/// the 16-byte `nlmsghdr`: `nfgenmsg` + CTA TLVs) into a `Flow`.
///
/// Unknown attributes are skipped, not rejected — the kernel gains new CTA_*
/// types over time and a dump must not break on one. Malformed *lengths* are
/// always rejected (`error.Truncated`/`error.BadLength`).
pub fn decodeFlow(payload: []const u8) DecodeError!Flow {
    const hdr = try parseNfgenmsg(payload);
    var out: Flow = .{ .family = @fromBackingInt(@intCast(hdr.family)) };
    var it = hdr.attrIterator();
    while (try it.next()) |a| switch (a.type) {
        CTA.TUPLE_ORIG => out.orig = try decodeTuple(a.data),
        CTA.TUPLE_REPLY => out.reply = try decodeTuple(a.data),
        CTA.STATUS => out.status = try a.asBe32(),
        CTA.TIMEOUT => out.timeout = try a.asBe32(),
        CTA.MARK => out.mark = try a.asBe32(),
        CTA.ID => out.id = try a.asBe32(),
        CTA.USE => out.use = try a.asBe32(),
        CTA.ZONE => out.zone = try a.asBe16(),
        CTA.COUNTERS_ORIG => out.counters_orig = try decodeCounters(a.data),
        CTA.COUNTERS_REPLY => out.counters_reply = try decodeCounters(a.data),
        CTA.TIMESTAMP => {
            var ts = a.nested();
            while (try ts.next()) |ta| switch (ta.type) {
                CTA_TIMESTAMP.START => out.timestamp_start = try ta.asBe64(),
                CTA_TIMESTAMP.STOP => out.timestamp_stop = try ta.asBe64(),
                else => {},
            };
        },
        CTA.PROTOINFO => {
            var pi = a.nested();
            while (try pi.next()) |pa| switch (pa.type) {
                CTA_PROTOINFO.TCP => {
                    var tcp = pa.nested();
                    while (try tcp.next()) |ta| switch (ta.type) {
                        CTA_PROTOINFO_TCP.STATE => out.tcp_state = @fromBackingInt(@intCast(try ta.asU8())),
                        CTA_PROTOINFO_TCP.WSCALE_ORIGINAL => out.tcp_wscale_orig = try ta.asU8(),
                        CTA_PROTOINFO_TCP.WSCALE_REPLY => out.tcp_wscale_reply = try ta.asU8(),
                        CTA_PROTOINFO_TCP.FLAGS_ORIGINAL => out.tcp_flags_orig = try tcpFlags(ta),
                        CTA_PROTOINFO_TCP.FLAGS_REPLY => out.tcp_flags_reply = try tcpFlags(ta),
                        else => {},
                    };
                },
                CTA_PROTOINFO.SCTP => out.sctp = lenient(SctpInfo, decodeSctp, pa),
                CTA_PROTOINFO.DCCP => out.dccp = lenient(DccpInfo, decodeDccp, pa),
                else => {},
            };
        },
        // The attributes below are informational and were skipped as unknown
        // previously; a malformed one is skipped the same way (the field
        // stays null) rather than failing the flow and with it the dump.
        CTA.TUPLE_MASTER => out.tuple_master = decodeTuple(a.data) catch null,
        CTA.HELP => out.helper = lenient(Name, decodeHelp, a),
        CTA.LABELS => out.labels = lenient([labels_len]u8, decodeLabels, a),
        CTA.SEQ_ADJ_ORIG => out.seq_adj_orig = lenient(SeqAdj, decodeSeqAdj, a),
        CTA.SEQ_ADJ_REPLY => out.seq_adj_reply = lenient(SeqAdj, decodeSeqAdj, a),
        CTA.SYNPROXY => out.synproxy = lenient(SynProxy, decodeSynProxy, a),
        else => {},
    };
    // A5 audit finding: `decodeTuple` (F5, above) only cross-checks a SINGLE
    // tuple's own src/dst family against each other. Nothing checked `orig`
    // against `reply`, or either against the message's own `nfgen_family`
    // (`hdr.family`) — a caller that branches on `flow.family` (the
    // documented per-entry family) could be handed a `reply` tuple of the
    // OTHER family and never know, because nothing here ever compared them.
    // A single ctnetlink entry is one connection: orig and reply are always
    // the same family, and `hdr.family` (when it is a known AF_INET/AF_INET6,
    // not some future value this decoder otherwise passes through unchecked
    // per its own doc comment above) names that family too.
    if (out.orig.family() != .unspec and out.reply.family() != .unspec and
        out.orig.family() != out.reply.family())
        return error.AddressFamilyMismatch;
    if (out.family == .ipv4 or out.family == .ipv6) {
        if (out.orig.family() != .unspec and out.orig.family() != out.family)
            return error.AddressFamilyMismatch;
        if (out.reply.family() != .unspec and out.reply.family() != out.family)
            return error.AddressFamilyMismatch;
    }
    return out;
}

/// A decoder of an informational attribute, its errors turned into "absent".
fn lenient(comptime T: type, comptime f: fn (codec.Attr) DecodeError!T, a: codec.Attr) ?T {
    return f(a) catch null;
}

fn decodeHelp(a: codec.Attr) DecodeError!Name {
    var hs = a.nested();
    while (try hs.next()) |ha| {
        if (ha.type == CTA_HELP.NAME) return Name.fromAttr(ha.data);
    }
    return error.Truncated; // no name: nothing to report
}

fn decodeLabels(a: codec.Attr) DecodeError![labels_len]u8 {
    if (a.data.len > labels_len) return error.BadLength;
    var l: [labels_len]u8 = @splat(0);
    @memcpy(l[0..a.data.len], a.data);
    return l;
}

fn decodeSynProxy(a: codec.Attr) DecodeError!SynProxy {
    var info: SynProxy = .{};
    var sp = a.nested();
    while (try sp.next()) |pa| switch (pa.type) {
        CTA_SYNPROXY.ISN => info.isn = try pa.asBe32(),
        CTA_SYNPROXY.ITS => info.its = try pa.asBe32(),
        CTA_SYNPROXY.TSOFF => info.tsoff = try pa.asBe32(),
        else => {},
    };
    return info;
}

fn decodeSctp(pa: codec.Attr) DecodeError!SctpInfo {
    var info: SctpInfo = .{};
    var sc = pa.nested();
    while (try sc.next()) |sa| switch (sa.type) {
        CTA_PROTOINFO_SCTP.STATE => info.state = try sa.asU8(),
        CTA_PROTOINFO_SCTP.VTAG_ORIGINAL => info.vtag_orig = try sa.asBe32(),
        CTA_PROTOINFO_SCTP.VTAG_REPLY => info.vtag_reply = try sa.asBe32(),
        else => {},
    };
    return info;
}

fn decodeDccp(pa: codec.Attr) DecodeError!DccpInfo {
    var info: DccpInfo = .{};
    var dc = pa.nested();
    while (try dc.next()) |da| switch (da.type) {
        CTA_PROTOINFO_DCCP.STATE => info.state = try da.asU8(),
        CTA_PROTOINFO_DCCP.ROLE => info.role = try da.asU8(),
        CTA_PROTOINFO_DCCP.HANDSHAKE_SEQ => info.handshake_seq = try da.asBe64(),
        else => {},
    };
    return info;
}

fn decodeSeqAdj(a: codec.Attr) DecodeError!SeqAdj {
    var out: SeqAdj = .{};
    var it = a.nested();
    while (try it.next()) |sa| switch (sa.type) {
        CTA_SEQADJ.CORRECTION_POS => out.correction_pos = try sa.asBe32(),
        CTA_SEQADJ.OFFSET_BEFORE => out.offset_before = try sa.asBe32(),
        CTA_SEQADJ.OFFSET_AFTER => out.offset_after = try sa.asBe32(),
        else => {},
    };
    return out;
}

fn tcpFlags(a: codec.Attr) DecodeError!TcpFlags {
    if (a.data.len != 2) return error.BadLength;
    return .{ .flags = a.data[0], .mask = a.data[1] };
}

// ── request building ────────────────────────────────────────────────────────

/// Append a `CTA_TUPLE_*` nest for `t`.
///
/// Attribute order matches what conntrack-tools puts on the wire (see the
/// goldens): `CTA_TUPLE_IP{src,dst}`, then `CTA_TUPLE_PROTO{num, ports…}` —
/// for ICMP `{num, code, type, id}`. The kernel's policy parser accepts any
/// order; byte-identical output is what makes the golden tests meaningful.
pub fn appendTuple(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    attr_type: u16,
    t: Tuple,
) BuildError!void {
    if (!t.isComplete()) return error.IncompleteTuple;
    const src = t.src.?;
    const dst = t.dst.?;
    if (Family.of(src) != Family.of(dst)) return error.AddressFamilyMismatch;

    const tuple_off = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | attr_type);
    {
        const ip_off = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA_TUPLE.IP);
        switch (src) {
            .v4 => |b| try codec.appendAttr(gpa, list, CTA_IP.V4_SRC, &b),
            .v6 => |b| try codec.appendAttr(gpa, list, CTA_IP.V6_SRC, &b),
        }
        switch (dst) {
            .v4 => |b| try codec.appendAttr(gpa, list, CTA_IP.V4_DST, &b),
            .v6 => |b| try codec.appendAttr(gpa, list, CTA_IP.V6_DST, &b),
        }
        try codec.nestEnd(list, ip_off);
    }
    {
        const proto = t.proto.?;
        const icmpv6 = proto == IPPROTO.ICMPV6;
        const p_off = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA_TUPLE.PROTO);
        try codec.appendAttrU8(gpa, list, CTA_PROTO.NUM, proto);
        if (t.src_port) |p| try codec.appendAttrBe16(gpa, list, CTA_PROTO.SRC_PORT, p);
        if (t.dst_port) |p| try codec.appendAttrBe16(gpa, list, CTA_PROTO.DST_PORT, p);
        if (t.icmp_code) |c|
            try codec.appendAttrU8(gpa, list, if (icmpv6) CTA_PROTO.ICMPV6_CODE else CTA_PROTO.ICMP_CODE, c);
        if (t.icmp_type) |ty|
            try codec.appendAttrU8(gpa, list, if (icmpv6) CTA_PROTO.ICMPV6_TYPE else CTA_PROTO.ICMP_TYPE, ty);
        if (t.icmp_id) |id|
            try codec.appendAttrBe16(gpa, list, if (icmpv6) CTA_PROTO.ICMPV6_ID else CTA_PROTO.ICMP_ID, id);
        try codec.nestEnd(list, p_off);
    }
    if (t.zone) |z| try codec.appendAttrBe16(gpa, list, CTA_TUPLE.ZONE, z);
    try codec.nestEnd(list, tuple_off);
}

/// The complete `IPCTNL_MSG_CT_GET` + `NLM_F_DUMP` request — 20 fixed bytes,
/// so it needs no allocator. `family` scopes the dump (`.unspec` = both).
pub fn buildDumpRequest(seq: u32, family: Family) [codec.header_len + nfgenmsg_len]u8 {
    var req: [codec.header_len + nfgenmsg_len]u8 = @splat(0);
    std.mem.writeInt(u32, req[0..4], req.len, native_endian);
    std.mem.writeInt(u16, req[4..6], msg_ct_get, native_endian);
    std.mem.writeInt(u16, req[6..8], codec.NLM_F_REQUEST | codec.NLM_F_DUMP, native_endian);
    std.mem.writeInt(u32, req[8..12], seq, native_endian);
    // nlmsg_pid stays 0 — the kernel routes replies by socket.
    req[codec.header_len] = @backingInt(family);
    req[codec.header_len + 1] = NFNETLINK_V0;
    // res_id (__be16) stays 0.
    return req;
}

/// Which direction's tuple a lookup keys on.
pub const Direction = enum { orig, reply };

/// `IPCTNL_MSG_CT_GET` for a single entry (`NLM_F_REQUEST` only — the kernel
/// answers with one `IPCTNL_MSG_CT_NEW` message or `NLMSG_ERROR`, never a
/// multi-part dump). Caller frees the returned buffer.
pub fn buildGetRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    family: Family,
    dir: Direction,
    tuple: Tuple,
) BuildError![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_ct_get, codec.NLM_F_REQUEST, seq, 0);
    try appendNfgenmsg(gpa, &list, family, 0);
    try appendTuple(gpa, &list, switch (dir) {
        .orig => CTA.TUPLE_ORIG,
        .reply => CTA.TUPLE_REPLY,
    }, tuple);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// `IPCTNL_MSG_CT_DELETE` for one entry, keyed on `tuple` in direction `dir`.
///
/// **A delete request without a tuple flushes the entire table** — that is the
/// kernel's `ctnetlink_del_conntrack` behaviour, not a quirk of this module —
/// so a tuple is mandatory here and flushing has its own explicitly-named
/// entry point (`buildFlushRequest`).
///
/// `expect_id` is *not* a lookup key either: the kernel finds the entry by
/// tuple and then, if `CTA_ID` is present, refuses (`-ENOENT`) unless the
/// found entry's id matches. Pass the id from a previous dump to make the
/// delete a compare-and-delete that cannot hit a recycled entry.
pub fn buildDeleteRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    family: Family,
    dir: Direction,
    tuple: Tuple,
    expect_id: ?u32,
) BuildError![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(
        gpa,
        &list,
        msg_ct_delete,
        codec.NLM_F_REQUEST | codec.NLM_F_ACK,
        seq,
        0,
    );
    try appendNfgenmsg(gpa, &list, family, 0);
    try appendTuple(gpa, &list, switch (dir) {
        .orig => CTA.TUPLE_ORIG,
        .reply => CTA.TUPLE_REPLY,
    }, tuple);
    if (expect_id) |id| try codec.appendAttrBe32(gpa, &list, CTA.ID, id);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// `IPCTNL_MSG_CT_DELETE` with no tuple: the kernel drops **every** entry of
/// `family` (`.unspec` = all of them). Separate from `buildDeleteRequest` so
/// that a bug in a caller's tuple construction can never turn into a flush.
pub fn buildFlushRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    family: Family,
) BuildError![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(
        gpa,
        &list,
        msg_ct_delete,
        codec.NLM_F_REQUEST | codec.NLM_F_ACK,
        seq,
        0,
    );
    try appendNfgenmsg(gpa, &list, family, 0);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// What `buildNewRequest` puts on the wire. Only `orig` and `reply` are
/// mandatory; every optional maps 1:1 onto the CTA_* attribute of the same
/// name and is omitted when null.
pub const NewSpec = struct {
    orig: Tuple,
    reply: Tuple,
    /// `CTA_STATUS` — `IPS.*` bits.
    ///
    /// The kernel does **not** treat this as an assignment: it XORs what you
    /// send against the entry's current status and rejects the request with
    /// `EBUSY` (`error.Busy`) if the difference would clear `IPS_EXPECTED`,
    /// `IPS_CONFIRMED`, `IPS_DYING`, `IPS_SEEN_REPLY` or `IPS_ASSURED` — those
    /// bits can only ever be set. A fresh entry is already `IPS_CONFIRMED` by
    /// the time the status is applied, so **an insert that sends any status at
    /// all must include `IPS.CONFIRMED`**; `conntrack -I -u SEEN_REPLY` sends
    /// `SEEN_REPLY|ASSURED|CONFIRMED` for exactly this reason (verified live —
    /// `.status = IPS.SEEN_REPLY` alone answers EBUSY). Sending no status is
    /// always safe.
    status: ?u32 = null,
    /// `CTA_TIMEOUT`, seconds. Required by the kernel for a *new* entry.
    timeout: ?u32 = null,
    mark: ?u32 = null,
    zone: ?u16 = null,
    tcp_state: ?TcpState = null,
    tcp_flags_orig: ?TcpFlags = null,
    tcp_flags_reply: ?TcpFlags = null,
    /// `CTA_HELP` / `CTA_HELP_NAME` — attach the named conntrack helper
    /// (`ftp`, `sip`, …) to the new entry, so that it can be a master of
    /// expectations (the kernel refuses `createExpect` for one without).
    /// 1 to 15 bytes, no NUL; the NUL is added on the wire. A name the kernel
    /// does not know is refused by it (`error.NotSupported`), and a known
    /// name whose module is not loaded makes it try `request_module`. The
    /// helper's private data (`CTA_HELP_INFO`) is not settable here.
    helper: ?[]const u8 = null,
};

/// Build an `IPCTNL_MSG_CT_NEW` request. `flags` selects the semantics:
/// `NLM_F_REQUEST|ACK|EXCL|CREATE` inserts a new entry (and fails `-EEXIST` if
/// it is already there — what `conntrack -I` sends), `NLM_F_REQUEST|ACK` alone
/// updates an existing one.
///
/// Attribute order matches conntrack-tools byte for byte: tuples, status,
/// timeout, mark, protoinfo, zone. `CTA_HELP` sits after the protoinfo and
/// before the zone. `conntrack -I` has no helper option, but a request of
/// tuples, timeout and helper is byte-identical to florianl/go-conntrack's
/// frame (helper last); where the helper stands relative to status, mark,
/// protoinfo and zone was not captured and is ours — the kernel parses
/// attributes by type.
pub fn buildNewRequest(
    gpa: std.mem.Allocator,
    seq: u32,
    family: Family,
    flags: u16,
    spec: NewSpec,
) BuildError![]u8 {
    var list: std.ArrayList(u8) = .empty;
    if (spec.helper) |h| try checkName(h, 15);
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_ct_new, flags, seq, 0);
    try appendNfgenmsg(gpa, &list, family, 0);
    try appendTuple(gpa, &list, CTA.TUPLE_ORIG, spec.orig);
    try appendTuple(gpa, &list, CTA.TUPLE_REPLY, spec.reply);
    if (spec.status) |s| try codec.appendAttrBe32(gpa, &list, CTA.STATUS, s);
    if (spec.timeout) |t| try codec.appendAttrBe32(gpa, &list, CTA.TIMEOUT, t);
    if (spec.mark) |m| try codec.appendAttrBe32(gpa, &list, CTA.MARK, m);
    if (spec.tcp_state != null or spec.tcp_flags_orig != null or spec.tcp_flags_reply != null) {
        const pi_off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.PROTOINFO);
        const tcp_off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_PROTOINFO.TCP);
        if (spec.tcp_state) |s|
            try codec.appendAttrU8(gpa, &list, CTA_PROTOINFO_TCP.STATE, @backingInt(s));
        if (spec.tcp_flags_orig) |f| try codec.appendAttr(
            gpa,
            &list,
            CTA_PROTOINFO_TCP.FLAGS_ORIGINAL,
            &[_]u8{ f.flags, f.mask },
        );
        if (spec.tcp_flags_reply) |f| try codec.appendAttr(
            gpa,
            &list,
            CTA_PROTOINFO_TCP.FLAGS_REPLY,
            &[_]u8{ f.flags, f.mask },
        );
        try codec.nestEnd(&list, tcp_off);
        try codec.nestEnd(&list, pi_off);
    }
    if (spec.helper) |h| {
        const off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.HELP);
        try appendStrz(gpa, &list, CTA_HELP.NAME, h);
        try codec.nestEnd(&list, off);
    }
    if (spec.zone) |z| try codec.appendAttrBe16(gpa, &list, CTA.ZONE, z);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// A helper or function name must be 1..`max` bytes without a NUL.
pub fn checkName(name: []const u8, max: usize) BuildError!void {
    if (name.len == 0 or name.len > max) return error.InvalidName;
    if (std.mem.findScalar(u8, name, 0) != null) return error.InvalidName;
}

/// A NUL-terminated string attribute (`NLA_NUL_STRING`): the kernel refuses
/// (`EINVAL`) one with no NUL in it. ti-mo/conntrack leaves the NUL out and
/// so cannot send a helper name; florianl/go-conntrack and
/// libnetfilter_conntrack send it.
pub fn appendStrz(gpa: std.mem.Allocator, list: *std.ArrayList(u8), attr_type: u16, s: []const u8) BuildError!void {
    const z = try gpa.alloc(u8, s.len + 1);
    defer gpa.free(z);
    @memcpy(z[0..s.len], s);
    z[s.len] = 0;
    try codec.appendAttr(gpa, list, attr_type, z);
}

// ── tests ───────────────────────────────────────────────────────────────────

const fz = @import("fuzz_test.zig");
const testing = std.testing;
const goldens = @import("goldens.zig");
const ext = @import("ext.zig");

/// The sequence numbers the captured conntrack-tools runs happened to use
/// (conntrack-tools seeds its counter with `time(NULL)`).
const seq_capture1: u32 = 1784723839;
const seq_capture2: u32 = 1784723936;

/// A CT_NEW payload (`nfgenmsg` + `attrs`) for the decode tests below.
fn newPayload(gpa: std.mem.Allocator, family: Family, attrs: []const u8) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, family, 0);
    try list.appendSlice(gpa, attrs);
    return list.toOwnedSlice(gpa);
}

// Captured from florianl/go-conntrack v0.7.0 `Create(Conntrack, …, Con{Origin, Reply, Timeout, Helper})`
// (MIT) with `nlmon` in `unshare -rn` (kernel 7.0); `nlmsg_seq`, `nlmsg_pid` and `res_id` rewritten to 0.
const florianl_ct_new_helper = "\x90\x00\x00\x00\x00\x01\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x34\x00\x01\x80" ++ "\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00\x05\x06\x07\x08\x1c\x00\x02\x80" ++ "\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x0f\xa0\x00\x00\x06\x00\x03\x00\x00\x15\x00\x00" ++ "\x34\x00\x02\x80\x14\x00\x01\x80\x08\x00\x01\x00\x05\x06\x07\x08\x08\x00\x02\x00\x01\x02\x03\x04" ++ "\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x15\x00\x00\x06\x00\x03\x00" ++ "\x0f\xa0\x00\x00\x08\x00\x07\x00\x00\x00\x01\x2c\x0c\x00\x05\x80\x08\x00\x01\x00\x66\x74\x70\x00";

test "buildNewRequest: CTA_HELP is byte-identical to florianl/go-conntrack's frame" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const o: Tuple = .{ .src = .{ .v4 = .{ 1, 2, 3, 4 } }, .dst = .{ .v4 = .{ 5, 6, 7, 8 } }, .proto = IPPROTO.TCP, .src_port = 4000, .dst_port = 21 };
    const got = try buildNewRequest(testing.allocator, 0, .ipv4, codec.NLM_F_REQUEST | codec.NLM_F_ACK |
        codec.NLM_F_EXCL | codec.NLM_F_CREATE, .{ .orig = o, .reply = o.invert(), .timeout = 300, .helper = "ftp" });
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, florianl_ct_new_helper, got);
    // Without the helper the same request is the frame minus its last 12 bytes.
    const plain = try buildNewRequest(testing.allocator, 0, .ipv4, codec.NLM_F_REQUEST | codec.NLM_F_ACK |
        codec.NLM_F_EXCL | codec.NLM_F_CREATE, .{ .orig = o, .reply = o.invert(), .timeout = 300 });
    defer testing.allocator.free(plain);
    try testing.expectEqualSlices(u8, florianl_ct_new_helper[16 + 4 .. florianl_ct_new_helper.len - 12], plain[16 + 4 ..]);
    // And the decoder reads the helper back out of what the builder wrote.
    const f = try decodeFlow(got[codec.header_len..]);
    try testing.expectEqualStrings("ftp", f.helper.?.slice());
}

test "buildNewRequest: a helper name is 1 to 15 bytes with no NUL" {
    const o: Tuple = .{ .src = .{ .v4 = .{ 1, 2, 3, 4 } }, .dst = .{ .v4 = .{ 5, 6, 7, 8 } }, .proto = IPPROTO.TCP, .src_port = 4000, .dst_port = 21 };
    for ([_][]const u8{ "", "0123456789abcdef", "a\x00b" }) |bad| {
        try testing.expectError(error.InvalidName, buildNewRequest(testing.allocator, 0, .ipv4, 0, .{ .orig = o, .reply = o, .helper = bad }));
    }
}

test "buildNewRequest: a 15-byte helper name fits CTA_HELP, the NUL is its 16th byte" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const o: Tuple = .{ .src = .{ .v4 = .{ 1, 2, 3, 4 } }, .dst = .{ .v4 = .{ 5, 6, 7, 8 } }, .proto = IPPROTO.TCP, .src_port = 4000, .dst_port = 21 };
    const got = try buildNewRequest(testing.allocator, 0, .ipv4, 0, .{ .orig = o, .reply = o.invert(), .helper = "0123456789abcde" });
    defer testing.allocator.free(got);
    // CTA_HELP (type 5, nested): 4 + CTA_HELP_NAME (type 1): 4 + 15 name bytes + NUL = 24 bytes, 4-aligned.
    // linux/netfilter/nfnetlink_conntrack.h: CTA_HELP = 5, CTA_HELP_NAME = 1 (NLA_NUL_STRING, NF_CT_HELPER_NAME_LEN 16).
    const want = "\x18\x00\x05\x80" ++ "\x14\x00\x01\x00" ++ "0123456789abcde\x00";
    try testing.expectEqualSlices(u8, want, got[got.len - want.len ..]);
    try testing.expectEqual(@as(u32, @intCast(got.len)), std.mem.readInt(u32, got[0..4], .little));
}

test "nfgenmsg res_id is big-endian both ways" {
    // `struct nfgenmsg { u8 family; u8 version; __be16 res_id; }`
    // (linux/netfilter/nfnetlink.h). The kernel writes 0 for conntrack, so a
    // zero-only test cannot tell the byte order. Mutation: both
    // directions' endianness survived.
    const h = try parseNfgenmsg(&.{ 2, 0, 0x12, 0x34 });
    try testing.expectEqual(@as(u16, 0x1234), h.res_id);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(testing.allocator);
    try appendNfgenmsg(testing.allocator, &list, .ipv4, 0x1234);
    try testing.expectEqualSlices(u8, &.{ 2, NFNETLINK_V0, 0x12, 0x34 }, list.items);
}

test "decode: protoinfo of another protocol, malformed TCP flags, a reply tuple of the wrong family" {
    // Mutation: three decoder guards with no test.
    const gpa = testing.allocator;
    // (1) Only `CTA_PROTOINFO_TCP` is decoded; a DCCP nest's STATE attribute
    // (same number, 1) is DCCP's state, not a `TcpState`.
    {
        var a: std.ArrayList(u8) = .empty;
        defer a.deinit(gpa);
        const pi = try codec.nestBegin(gpa, &a, codec.NLA_F_NESTED | CTA.PROTOINFO);
        const dccp = try codec.nestBegin(gpa, &a, codec.NLA_F_NESTED | CTA_PROTOINFO.DCCP);
        try codec.appendAttrU8(gpa, &a, CTA_PROTOINFO_TCP.STATE, 3);
        try codec.nestEnd(&a, dccp);
        try codec.nestEnd(&a, pi);
        const p = try newPayload(gpa, .ipv4, a.items);
        defer gpa.free(p);
        try testing.expect((try decodeFlow(p)).tcp_state == null);
    }
    // (2) `CTA_PROTOINFO_TCP_FLAGS_*` is `struct nf_ct_tcp_flags { u8 flags;
    // u8 mask; }` -- exactly 2 bytes; anything else is `BadLength`.
    {
        var a: std.ArrayList(u8) = .empty;
        defer a.deinit(gpa);
        const pi = try codec.nestBegin(gpa, &a, codec.NLA_F_NESTED | CTA.PROTOINFO);
        const tcp = try codec.nestBegin(gpa, &a, codec.NLA_F_NESTED | CTA_PROTOINFO.TCP);
        try codec.appendAttr(gpa, &a, CTA_PROTOINFO_TCP.FLAGS_ORIGINAL, &.{ 1, 2, 3 });
        try codec.nestEnd(&a, tcp);
        try codec.nestEnd(&a, pi);
        const p = try newPayload(gpa, .ipv4, a.items);
        defer gpa.free(p);
        try testing.expectError(error.BadLength, decodeFlow(p));
    }
    // (3) An AF_INET message whose only tuple (the reply) is IPv6 is not one
    // connection -- the A5 cross-check against `nfgen_family`.
    {
        var a: std.ArrayList(u8) = .empty;
        defer a.deinit(gpa);
        const v6: netaddr.Ip = .{ .v6 = @splat(1) };
        try appendTuple(gpa, &a, CTA.TUPLE_REPLY, .{ .src = v6, .dst = v6, .proto = IPPROTO.TCP });
        const p = try newPayload(gpa, .ipv4, a.items);
        defer gpa.free(p);
        try testing.expectError(error.AddressFamilyMismatch, decodeFlow(p));
    }
}

test "build: an ICMPv6 tuple uses the ICMPV6 attribute numbers; a lone tcp_flags_orig still gets PROTOINFO" {
    // The kernel parses an ICMPv6 tuple through `CTA_PROTO_ICMPV6_*`
    // (nf_conntrack_proto_icmpv6.c); the ICMP numbers would be ignored.
    // `buildNewRequest` emits PROTOINFO when ANY of its three fields is set.
    // Mutation: both survived (the decoder accepts either ICMP
    // numbering, so a round trip could not tell).
    const gpa = testing.allocator;
    {
        var a: std.ArrayList(u8) = .empty;
        defer a.deinit(gpa);
        const v6: netaddr.Ip = .{ .v6 = @splat(2) };
        try appendTuple(gpa, &a, CTA.TUPLE_ORIG, .{ .src = v6, .dst = v6, .proto = IPPROTO.ICMPV6, .icmp_type = 128 });
        var top: codec.AttrIterator = .{ .buf = a.items };
        const tuple = (try top.next()).?;
        var inner = tuple.nested();
        var saw_v6_type = false;
        while (try inner.next()) |ia| {
            if (ia.type != CTA_TUPLE.PROTO) continue;
            var ps = ia.nested();
            while (try ps.next()) |pa| {
                if (pa.type == CTA_PROTO.ICMPV6_TYPE) saw_v6_type = true;
                try testing.expect(pa.type != CTA_PROTO.ICMP_TYPE);
            }
        }
        try testing.expect(saw_v6_type);
    }
    {
        const v4: netaddr.Ip = .{ .v4 = .{ 10, 0, 0, 1 } };
        const tup: Tuple = .{ .src = v4, .dst = v4, .proto = IPPROTO.TCP, .src_port = 1, .dst_port = 2 };
        const req = try buildNewRequest(gpa, 1, .ipv4, codec.NLM_F_REQUEST, .{
            .orig = tup,
            .reply = tup.invert(),
            .tcp_flags_orig = .{ .flags = 2, .mask = 2 },
        });
        defer gpa.free(req);
        const f = try decodeFlow(req[codec.header_len..]);
        try testing.expectEqual(@as(u8, 2), f.tcp_flags_orig.?.flags);
    }
}

test "golden: dump request bytes match `conntrack -L`" {
    const unspec = buildDumpRequest(seq_capture1, .unspec);
    try testing.expectEqualSlices(u8, &goldens.dump_request_unspec, &unspec);
    const v6 = buildDumpRequest(seq_capture1, .ipv6);
    try testing.expectEqualSlices(u8, &goldens.dump_request_inet6, &v6);
}

test "golden: get-by-tuple request bytes match `conntrack -G`" {
    const req = try buildGetRequest(testing.allocator, seq_capture1, .ipv4, .orig, .{
        .src = .{ .v4 = .{ 10, 0, 0, 1 } },
        .dst = .{ .v4 = .{ 10, 0, 0, 2 } },
        .proto = IPPROTO.UDP,
        .src_port = 5353,
        .dst_port = 53,
    });
    defer testing.allocator.free(req);
    try testing.expectEqualSlices(u8, &goldens.get_request_udp4, req);
}

test "golden: insert request bytes match `conntrack -I` (udp/v4)" {
    const orig: Tuple = .{
        .src = .{ .v4 = .{ 10, 0, 0, 1 } },
        .dst = .{ .v4 = .{ 10, 0, 0, 2 } },
        .proto = IPPROTO.UDP,
        .src_port = 5353,
        .dst_port = 53,
    };
    const req = try buildNewRequest(testing.allocator, seq_capture1, .ipv4, create_flags, .{
        .orig = orig,
        .reply = orig.invert(),
        .timeout = 30,
    });
    defer testing.allocator.free(req);
    try testing.expectEqualSlices(u8, &goldens.new_request_udp4, req);
}

test "golden: insert request bytes match `conntrack -I` (tcp/v4, mark + zone)" {
    const orig: Tuple = .{
        .src = .{ .v4 = .{ 192, 168, 1, 10 } },
        .dst = .{ .v4 = .{ 93, 184, 216, 34 } },
        .proto = IPPROTO.TCP,
        .src_port = 51000,
        .dst_port = 443,
    };
    const req = try buildNewRequest(testing.allocator, seq_capture2, .ipv4, create_flags, .{
        .orig = orig,
        .reply = orig.invert(),
        .status = IPS.SEEN_REPLY | IPS.ASSURED | IPS.CONFIRMED,
        .timeout = 431990,
        .mark = 42,
        .zone = 7,
        .tcp_state = .established,
        // conntrack-tools always sends these two for a TCP insert
        // (SACK_PERM|BE_LIBERAL, both in the mask).
        .tcp_flags_orig = .{ .flags = 0x0a, .mask = 0x0a },
        .tcp_flags_reply = .{ .flags = 0x0a, .mask = 0x0a },
    });
    defer testing.allocator.free(req);
    try testing.expectEqualSlices(u8, &goldens.new_request_tcp4, req);
}

test "golden: insert request bytes match `conntrack -I` (tcp/v6)" {
    const orig: Tuple = .{
        .src = .{ .v6 = .{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
        .dst = .{ .v6 = .{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 } },
        .proto = IPPROTO.TCP,
        .src_port = 40000,
        .dst_port = 80,
    };
    const req = try buildNewRequest(testing.allocator, seq_capture1, .ipv6, create_flags, .{
        .orig = orig,
        .reply = orig.invert(),
        .status = IPS.SEEN_REPLY | IPS.CONFIRMED,
        .timeout = 300,
        .tcp_state = .established,
        .tcp_flags_orig = .{ .flags = 0x0a, .mask = 0x0a },
        .tcp_flags_reply = .{ .flags = 0x0a, .mask = 0x0a },
    });
    defer testing.allocator.free(req);
    try testing.expectEqualSlices(u8, &goldens.new_request_tcp6, req);
}

test "golden: insert request bytes match `conntrack -I` (icmp/v4)" {
    const orig: Tuple = .{
        .src = .{ .v4 = .{ 172, 16, 0, 1 } },
        .dst = .{ .v4 = .{ 172, 16, 0, 9 } },
        .proto = IPPROTO.ICMP,
        .icmp_id = 1234,
        .icmp_type = 8,
        .icmp_code = 0,
    };
    const req = try buildNewRequest(testing.allocator, seq_capture2, .ipv4, create_flags, .{
        .orig = orig,
        // `invert()` maps echo-request 8 -> echo-reply 0, which is exactly
        // what conntrack-tools computed for the captured frame.
        .reply = orig.invert(),
        .timeout = 30,
    });
    defer testing.allocator.free(req);
    try testing.expectEqualSlices(u8, &goldens.new_request_icmp4, req);
}

/// `NLM_F_REQUEST|NLM_F_ACK|NLM_F_EXCL|NLM_F_CREATE` = 0x0605, what
/// `conntrack -I` sends.
const create_flags = codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_EXCL | codec.NLM_F_CREATE;

test "golden: delete request header + tuple match the captured `conntrack -D`" {
    const req = try buildDeleteRequest(testing.allocator, seq_capture1, .ipv4, .orig, .{
        .src = .{ .v4 = .{ 10, 0, 0, 1 } },
        .dst = .{ .v4 = .{ 10, 0, 0, 2 } },
        .proto = IPPROTO.UDP,
        .src_port = 5353,
        .dst_port = 53,
    }, null);
    defer testing.allocator.free(req);

    // conntrack-tools dumps the entry first and echoes everything it read back
    // (CTA_TUPLE_REPLY, STATUS, TIMEOUT, MARK, SYNPROXY); the kernel matches on
    // CTA_TUPLE_ORIG alone, so this module stops there. Everything both send —
    // nlmsghdr (bar the length), nfgenmsg and the whole CTA_TUPLE_ORIG nest —
    // must be byte-identical.
    const golden = &goldens.delete_request_udp4;
    const prefix_len = codec.header_len + nfgenmsg_len + 52; // 52 = the tuple TLV
    try testing.expectEqual(prefix_len, req.len);
    try testing.expectEqualSlices(u8, golden[4..prefix_len], req[4..prefix_len]);
    // …only nlmsg_len differs, and it is ours, not theirs.
    try testing.expectEqual(@as(u32, prefix_len), std.mem.readInt(u32, req[0..4], native_endian));
    try testing.expectEqual(msg_ct_delete, std.mem.readInt(u16, req[4..6], native_endian));
    try testing.expectEqual(
        codec.NLM_F_REQUEST | codec.NLM_F_ACK,
        std.mem.readInt(u16, req[6..8], native_endian),
    );
}

test "buildGetRequest: dir=.reply keys on CTA_TUPLE_REPLY, not ORIG (only .orig had a golden)" {
    // The single golden test for this builder only ever drives dir=.orig;
    // a bug that mapped .reply to CTA_TUPLE_ORIG too would still pass it.
    const gpa = testing.allocator;
    const req = try buildGetRequest(gpa, 1, .ipv4, .reply, .{
        .src = .{ .v4 = .{ 10, 0, 0, 1 } },
        .dst = .{ .v4 = .{ 10, 0, 0, 2 } },
        .proto = IPPROTO.UDP,
        .src_port = 1,
        .dst_port = 2,
    });
    defer gpa.free(req);
    const hdr = try parseNfgenmsg(req[codec.header_len..]);
    var it = hdr.attrIterator();
    var saw_reply = false;
    while (try it.next()) |a| switch (a.type) {
        CTA.TUPLE_REPLY => saw_reply = true,
        CTA.TUPLE_ORIG => return error.TestUnexpectedResult,
        else => {},
    };
    try testing.expect(saw_reply);
}

test "delete with expect_id appends CTA_ID and a flush carries no tuple" {
    const with_id = try buildDeleteRequest(testing.allocator, 1, .ipv4, .reply, .{
        .src = .{ .v4 = .{ 10, 0, 0, 1 } },
        .dst = .{ .v4 = .{ 10, 0, 0, 2 } },
        .proto = IPPROTO.UDP,
        .src_port = 1,
        .dst_port = 2,
    }, 0xdeadbeef);
    defer testing.allocator.free(with_id);
    const hdr = try parseNfgenmsg(with_id[codec.header_len..]);
    var it = hdr.attrIterator();
    var saw_reply_tuple = false;
    var saw_id: ?u32 = null;
    while (try it.next()) |a| switch (a.type) {
        CTA.TUPLE_REPLY => saw_reply_tuple = true,
        CTA.TUPLE_ORIG => return error.TestUnexpectedResult,
        CTA.ID => saw_id = try a.asBe32(),
        else => {},
    };
    try testing.expect(saw_reply_tuple);
    try testing.expectEqual(@as(?u32, 0xdeadbeef), saw_id);

    const flush = try buildFlushRequest(testing.allocator, 2, .ipv4);
    defer testing.allocator.free(flush);
    try testing.expectEqual(@as(usize, codec.header_len + nfgenmsg_len), flush.len);
    try testing.expectEqual(msg_ct_delete, std.mem.readInt(u16, flush[4..6], native_endian));
}

test "builders reject an incomplete or mixed-family tuple" {
    try testing.expectError(error.IncompleteTuple, buildGetRequest(
        testing.allocator,
        1,
        .ipv4,
        .orig,
        .{ .src = .{ .v4 = .{ 1, 2, 3, 4 } }, .proto = IPPROTO.TCP },
    ));
    try testing.expectError(error.IncompleteTuple, buildGetRequest(
        testing.allocator,
        1,
        .ipv4,
        .orig,
        .{ .src = .{ .v4 = .{ 1, 2, 3, 4 } }, .dst = .{ .v4 = .{ 5, 6, 7, 8 } } },
    ));
    try testing.expectError(error.AddressFamilyMismatch, buildGetRequest(
        testing.allocator,
        1,
        .ipv4,
        .orig,
        .{
            .src = .{ .v4 = .{ 1, 2, 3, 4 } },
            .dst = .{ .v6 = @splat(0) },
            .proto = IPPROTO.TCP,
        },
    ));
}

test "golden: decode the three-flow `conntrack -L` reply" {
    var it: codec.MessageIterator = .{ .buf = &goldens.dump_reply_three_flows };
    var flows: [3]Flow = undefined;
    var n: usize = 0;
    while (try it.next()) |m| {
        try testing.expectEqual(msg_ct_new, m.type);
        try testing.expect(m.flags & codec.NLM_F_MULTI != 0);
        flows[n] = try decodeFlow(m.payload);
        n += 1;
    }
    try testing.expectEqual(@as(usize, 3), n);

    // 1) 10.0.0.1:5353 -> 10.0.0.2:53, UDP, unreplied (status = CONFIRMED only).
    const udp = flows[0];
    try testing.expectEqual(Family.ipv4, udp.family);
    try testing.expectEqual(@as(u8, IPPROTO.UDP), udp.orig.proto.?);
    try testing.expect(udp.orig.src.?.eql(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try testing.expect(udp.orig.dst.?.eql(.{ .v4 = .{ 10, 0, 0, 2 } }));
    try testing.expectEqual(@as(u16, 5353), udp.orig.src_port.?);
    try testing.expectEqual(@as(u16, 53), udp.orig.dst_port.?);
    try testing.expectEqual(IPS.CONFIRMED, udp.status.?);
    try testing.expect(!udp.hasStatus(IPS.SEEN_REPLY));
    try testing.expectEqual(@as(u32, 29), udp.timeout.?);
    try testing.expectEqual(@as(u32, 0), udp.mark.?);
    try testing.expectEqual(@as(u32, 1), udp.use.?);
    try testing.expectEqual(@as(u32, 0x0cf8ff00), udp.id.?);
    try testing.expectEqual(@as(?TcpState, null), udp.tcp_state); // UDP: no protoinfo
    try testing.expectEqual(@as(?Counters, null), udp.counters_orig); // acct off

    // 2) 192.168.1.10:51000 -> 93.184.216.34:443, TCP, ASSURED.
    const tcp = flows[1];
    try testing.expectEqual(Family.ipv4, tcp.family);
    try testing.expect(tcp.hasStatus(IPS.SEEN_REPLY | IPS.ASSURED | IPS.CONFIRMED));
    try testing.expectEqual(@as(u32, 431989), tcp.timeout.?);
    try testing.expectEqual(@as(u32, 0xe3f8d65d), tcp.id.?);
    try testing.expect(tcp.reply.src.?.eql(.{ .v4 = .{ 93, 184, 216, 34 } }));
    try testing.expectEqual(@as(u16, 443), tcp.reply.src_port.?);
    try testing.expectEqual(TcpState.established, tcp.tcp_state.?);
    try testing.expectEqual(@as(u8, 0), tcp.tcp_wscale_orig.?);
    try testing.expectEqual(TcpFlags{ .flags = 0x0a, .mask = 0 }, tcp.tcp_flags_orig.?);

    // 3) fd00::1:40000 -> fd00::2:80, TCP, ESTABLISHED, 299 s left.
    const v6 = flows[2];
    try testing.expectEqual(Family.ipv6, v6.family);
    try testing.expectEqual(@as(u8, IPPROTO.TCP), v6.orig.proto.?);
    try testing.expect(v6.orig.src.?.eql(.{
        .v6 = .{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
    }));
    try testing.expect(v6.orig.dst.?.eql(.{
        .v6 = .{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 },
    }));
    try testing.expectEqual(@as(u16, 40000), v6.orig.src_port.?);
    try testing.expectEqual(@as(u16, 80), v6.orig.dst_port.?);
    // The reply direction is the mirror image.
    try testing.expectEqual(@as(u16, 80), v6.reply.src_port.?);
    try testing.expectEqual(@as(u16, 40000), v6.reply.dst_port.?);
    try testing.expectEqual(IPS.SEEN_REPLY | IPS.CONFIRMED, v6.status.?);
    try testing.expect(v6.hasStatus(IPS.SEEN_REPLY));
    try testing.expect(!v6.hasStatus(IPS.ASSURED));
    try testing.expectEqual(@as(u32, 299), v6.timeout.?);
    try testing.expectEqual(@as(u32, 0xdc2bbbd0), v6.id.?);
    try testing.expectEqual(TcpState.established, v6.tcp_state.?);
}

test "golden: decode a dump reply carrying 64-bit counters, zone and timestamps" {
    var it: codec.MessageIterator = .{ .buf = &goldens.dump_reply_with_counters };
    const icmp = try decodeFlow((try it.next()).?.payload);
    const tcp = try decodeFlow((try it.next()).?.payload);
    try testing.expectEqual(@as(?codec.Message, null), try it.next());

    // ICMP echo, id 1234: request in the orig direction, reply type 0.
    try testing.expectEqual(@as(u8, IPPROTO.ICMP), icmp.orig.proto.?);
    try testing.expectEqual(@as(u16, 1234), icmp.orig.icmp_id.?);
    try testing.expectEqual(@as(u8, 8), icmp.orig.icmp_type.?);
    try testing.expectEqual(@as(u8, 0), icmp.orig.icmp_code.?);
    try testing.expectEqual(@as(u8, 0), icmp.reply.icmp_type.?);
    try testing.expectEqual(@as(?u16, null), icmp.orig.src_port);
    // acct is on, but this hand-inserted entry never carried a packet.
    try testing.expectEqual(Counters{ .packets = 0, .bytes = 0 }, icmp.counters_orig.?);
    try testing.expectEqual(Counters{ .packets = 0, .bytes = 0 }, icmp.counters_reply.?);
    try testing.expectEqual(@as(u64, 0x18c49cf6f556989a), icmp.timestamp_start.?);
    try testing.expectEqual(@as(?u64, null), icmp.timestamp_stop);

    // The TCP entry was inserted with `-m 42 -w 7`.
    try testing.expectEqual(@as(u32, 42), tcp.mark.?);
    try testing.expectEqual(@as(u16, 7), tcp.zone.?);
    try testing.expectEqual(TcpState.established, tcp.tcp_state.?);
    try testing.expectEqual(@as(u64, 0x18c49cf6f545db7f), tcp.timestamp_start.?);
    try testing.expectEqual(Counters{ .packets = 0, .bytes = 0 }, tcp.counters_orig.?);
}

test "golden: decode the single-entry `conntrack -G` reply" {
    var it: codec.MessageIterator = .{ .buf = &goldens.get_reply_udp4 };
    const m = (try it.next()).?;
    try testing.expectEqual(msg_ct_new, m.type);
    // Worth knowing: the kernel sets NLM_F_MULTI even on this single-entry
    // answer, so a decoder must not use that flag to tell a GET reply from a
    // dump — the *request*'s NLM_F_DUMP is what decides, and this module tracks
    // it per sequence number instead.
    try testing.expectEqual(codec.NLM_F_MULTI, m.flags & codec.NLM_F_MULTI);
    const f = try decodeFlow(m.payload);
    try testing.expectEqual(Family.ipv4, f.family);
    try testing.expectEqual(@as(u16, 5353), f.orig.src_port.?);
    try testing.expectEqual(@as(u16, 53), f.orig.dst_port.?);
    try testing.expectEqual(@as(u32, 29), f.timeout.?);
    try testing.expectEqual(@as(u32, 2), f.use.?);
    try testing.expectEqual(@as(?Flow, null), null);
    try testing.expectEqual(@as(?codec.Message, null), try it.next());
}

test "golden: the captured `conntrack -D` request decodes as the flow it deletes" {
    var it: codec.MessageIterator = .{ .buf = &goldens.delete_request_udp4 };
    const m = (try it.next()).?;
    try testing.expectEqual(msg_ct_delete, m.type);
    const f = try decodeFlow(m.payload);
    try testing.expect(f.orig.src.?.eql(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try testing.expectEqual(@as(u16, 53), f.orig.dst_port.?);
    try testing.expectEqual(@as(u32, 29), f.timeout.?);
    try testing.expectEqual(@as(?u32, null), f.id); // conntrack-tools omits CTA_ID
}

test "big-endian discipline: a host-endian read of CTA_TIMEOUT would be wrong" {
    // The exact bytes the kernel emitted for the 431989-second TCP timeout.
    // (the nlattr header is host-order, written here as the kernel of this
    // target would; the value bytes are big-endian everywhere)
    var raw = [_]u8{ 0, 0, 0, 0, 0x00, 0x06, 0x97, 0x75 };
    std.mem.writeInt(u16, raw[0..2], 8, native_endian);
    std.mem.writeInt(u16, raw[2..4], CTA.TIMEOUT, native_endian);
    var it: codec.AttrIterator = .{ .buf = &raw };
    const a = (try it.next()).?;
    try testing.expectEqual(@as(u32, 431989), try a.asBe32());
    // …and the trap this module exists to avoid:
    if (native_endian == .little)
        try testing.expectEqual(@as(u32, 0x75970600), try a.asU32());
    // The kernel does not flag these as net-byte-order, so nothing but the
    // attribute *type* tells a decoder which reader to use.
    try testing.expectEqual(@as(u16, 0), a.raw_type & codec.NLA_F_NET_BYTEORDER);
}

test "round-trip: build an entry, decode it back" {
    const orig: Tuple = .{
        .src = .{ .v4 = .{ 203, 0, 113, 5 } },
        .dst = .{ .v4 = .{ 198, 51, 100, 7 } },
        .proto = IPPROTO.TCP,
        .src_port = 65535,
        .dst_port = 1,
        .zone = 9,
    };
    const req = try buildNewRequest(testing.allocator, 42, .ipv4, create_flags, .{
        .orig = orig,
        .reply = orig.invert(),
        .status = IPS.SEEN_REPLY | IPS.ASSURED,
        .timeout = 4294967295,
        .mark = 0x80000000,
        .zone = 3,
        .tcp_state = .time_wait,
        .tcp_flags_orig = .{ .flags = 1, .mask = 2 },
    });
    defer testing.allocator.free(req);

    var it: codec.MessageIterator = .{ .buf = req };
    const f = try decodeFlow((try it.next()).?.payload);
    try testing.expectEqual(orig.src_port.?, f.orig.src_port.?);
    try testing.expectEqual(orig.dst_port.?, f.orig.dst_port.?);
    try testing.expectEqual(@as(u16, 9), f.orig.zone.?);
    try testing.expectEqual(orig.dst_port.?, f.reply.src_port.?);
    try testing.expectEqual(@as(u32, 4294967295), f.timeout.?);
    try testing.expectEqual(@as(u32, 0x80000000), f.mark.?);
    try testing.expectEqual(@as(u16, 3), f.zone.?);
    try testing.expectEqual(TcpState.time_wait, f.tcp_state.?);
    try testing.expectEqual(TcpFlags{ .flags = 1, .mask = 2 }, f.tcp_flags_orig.?);
    try testing.expectEqual(@as(?TcpFlags, null), f.tcp_flags_reply);
}

test "invert maps ICMP request types to their answers" {
    const t: Tuple = .{
        .src = .{ .v4 = .{ 1, 1, 1, 1 } },
        .dst = .{ .v4 = .{ 2, 2, 2, 2 } },
        .proto = IPPROTO.ICMP,
        .icmp_id = 7,
        .icmp_type = 8,
    };
    const r = t.invert();
    try testing.expect(r.src.?.eql(.{ .v4 = .{ 2, 2, 2, 2 } }));
    try testing.expectEqual(@as(u8, 0), r.icmp_type.?);
    try testing.expectEqual(@as(u16, 7), r.icmp_id.?);

    var v6 = t;
    v6.proto = IPPROTO.ICMPV6;
    v6.icmp_type = 128;
    try testing.expectEqual(@as(u8, 129), v6.invert().icmp_type.?);
    // …and the reverse ICMPv6 direction (129 -> 128), otherwise untested.
    v6.icmp_type = 129;
    try testing.expectEqual(@as(u8, 128), v6.invert().icmp_type.?);

    // An unpaired type is left alone.
    var dest_unreach = t;
    dest_unreach.icmp_type = 3;
    try testing.expectEqual(@as(u8, 3), dest_unreach.invert().icmp_type.?);
}

test "invertIcmpType: every mapped pair, both directions (only 8->0 had a reject/positive test)" {
    // invertIcmpType has 8 non-trivial branches (4 ICMP pairs + 2 ICMPv6);
    // the test above only ever exercised 8->0 and 128->129 — the reverse
    // of every pair, and the timestamp/info/address-mask trio entirely,
    // had no test at all.
    const pairs = [_][2]u8{
        .{ 8, 0 }, .{ 0, 8 }, // echo
        .{ 13, 14 }, .{ 14, 13 }, // timestamp
        .{ 15, 16 }, .{ 16, 15 }, // information
        .{ 17, 18 }, .{ 18, 17 }, // address mask
    };
    for (pairs) |p| {
        try testing.expectEqual(p[1], invertIcmpType(p[0], IPPROTO.ICMP));
    }
}

test "decodeCounters: legacy 32-bit PACKETS32/BYTES32 forms decode to the right field" {
    // Dead in every current kernel (which emits the 64-bit forms), but the
    // module still decodes them "rather than ignoring a real counter" per
    // the doc comment — a claim that had zero test coverage: a
    // packets/bytes field swap in this branch would have gone unnoticed.
    const gpa = testing.allocator;
    var nest: std.ArrayList(u8) = .empty;
    defer nest.deinit(gpa);
    try codec.appendAttrBe32(gpa, &nest, CTA_COUNTERS.PACKETS32, 11);
    try codec.appendAttrBe32(gpa, &nest, CTA_COUNTERS.BYTES32, 2222);
    const c = try decodeCounters(nest.items);
    try testing.expectEqual(@as(u64, 11), c.packets);
    try testing.expectEqual(@as(u64, 2222), c.bytes);
}

test "F5: decodeTuple rejects a mixed-family tuple that appendTuple already refuses to build" {
    const gpa = testing.allocator;

    // A {v4 src, v6 dst} CTA_TUPLE_IP nest — exactly what `appendTuple`
    // refuses with `error.AddressFamilyMismatch` on the build side, but
    // `decodeTuple` used to assign whichever of V4_SRC/V6_SRC/V4_DST/V6_DST
    // arrived with no cross-check at all.
    var nest: std.ArrayList(u8) = .empty;
    defer nest.deinit(gpa);
    const ip_off = try codec.nestBegin(gpa, &nest, codec.NLA_F_NESTED | CTA_TUPLE.IP);
    try codec.appendAttr(gpa, &nest, CTA_IP.V4_SRC, &.{ 1, 2, 3, 4 });
    try codec.appendAttr(gpa, &nest, CTA_IP.V6_DST, &(@as([16]u8, @splat(0))));
    try codec.nestEnd(&nest, ip_off);

    try testing.expectError(error.AddressFamilyMismatch, decodeTuple(nest.items));

    // Same shape reached through `decodeFlow`'s CTA_TUPLE_ORIG path.
    var flow_list: std.ArrayList(u8) = .empty;
    defer flow_list.deinit(gpa);
    try appendNfgenmsg(gpa, &flow_list, .ipv4, 0);
    const t_off = try codec.nestBegin(gpa, &flow_list, codec.NLA_F_NESTED | CTA.TUPLE_ORIG);
    const ip_off2 = try codec.nestBegin(gpa, &flow_list, codec.NLA_F_NESTED | CTA_TUPLE.IP);
    try codec.appendAttr(gpa, &flow_list, CTA_IP.V4_SRC, &.{ 1, 2, 3, 4 });
    try codec.appendAttr(gpa, &flow_list, CTA_IP.V6_DST, &(@as([16]u8, @splat(0))));
    try codec.nestEnd(&flow_list, ip_off2);
    try codec.nestEnd(&flow_list, t_off);
    try testing.expectError(error.AddressFamilyMismatch, decodeFlow(flow_list.items));
}

/// Append a complete, single-family `CTA_TUPLE_*` nest: IP (src/dst) + PROTO
/// (num only — enough to make `Tuple.isComplete()` true, which is all these
/// cross-check tests need).
fn appendTupleAttr(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    attr_type: u16,
    v6: bool,
    addr_byte: u8,
) !void {
    const off = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | attr_type);
    {
        const ip_off = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA_TUPLE.IP);
        if (v6) {
            try codec.appendAttr(gpa, list, CTA_IP.V6_SRC, &(@as([16]u8, @splat(addr_byte))));
            try codec.appendAttr(gpa, list, CTA_IP.V6_DST, &(@as([16]u8, @splat(addr_byte + 1))));
        } else {
            try codec.appendAttr(gpa, list, CTA_IP.V4_SRC, &.{ addr_byte, 0, 0, 1 });
            try codec.appendAttr(gpa, list, CTA_IP.V4_DST, &.{ addr_byte, 0, 0, 2 });
        }
        try codec.nestEnd(list, ip_off);
    }
    {
        const proto_off = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA_TUPLE.PROTO);
        try codec.appendAttr(gpa, list, CTA_PROTO.NUM, &.{IPPROTO.UDP});
        try codec.nestEnd(list, proto_off);
    }
    try codec.nestEnd(list, off);
}

test "A5: decodeFlow rejects an orig/reply pair of different address families" {
    // `decodeTuple`'s F5 cross-check only ever compared a tuple's OWN src and
    // dst. Nothing compared `orig` against `reply` — the ledger's A5 finding:
    // the disposition that claimed this was covered pointed at
    // `appendTuple`'s `isComplete` guard (the BUILD side), not decode. A
    // single ctnetlink entry is one connection: orig and reply must be the
    // same family, and a caller branching on `flow.family` could otherwise
    // get a `reply` tuple secretly of the other one.
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, .unspec, 0); // hdr family unset — isolates orig-vs-reply
    try appendTupleAttr(gpa, &list, CTA.TUPLE_ORIG, false, 10); // v4
    try appendTupleAttr(gpa, &list, CTA.TUPLE_REPLY, true, 20); // v6
    try testing.expectError(error.AddressFamilyMismatch, decodeFlow(list.items));
}

test "A5: decodeFlow rejects a tuple family that disagrees with nfgen_family" {
    // `Flow.family` is documented as "`nfgen_family` of the carrying
    // message" — a caller reads it to decide how to interpret the entry, but
    // nothing checked it agreed with the actual tuples decoded from the same
    // message.
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, .ipv4, 0); // hdr says v4…
    try appendTupleAttr(gpa, &list, CTA.TUPLE_ORIG, true, 30); // …orig is v6
    try testing.expectError(error.AddressFamilyMismatch, decodeFlow(list.items));
}

test "A5: TEETH — a same-family orig/reply/nfgen_family entry still decodes (positive control)" {
    // Must survive: this is the shape every real capture in goldens.zig has
    // (and those goldens exercise decodeFlow directly, below and in the
    // dump-reply tests), so a mutation that over-rejects would be caught here
    // just as reliably as an under-rejection is caught by the two tests above.
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, .ipv4, 0);
    try appendTupleAttr(gpa, &list, CTA.TUPLE_ORIG, false, 40);
    try appendTupleAttr(gpa, &list, CTA.TUPLE_REPLY, false, 40);
    const f = try decodeFlow(list.items);
    try testing.expectEqual(Family.ipv4, f.family);
    try testing.expectEqual(Family.ipv4, f.orig.family());
    try testing.expectEqual(Family.ipv4, f.reply.family());
}

test "decoder rejects wrong-sized scalars, not unknown attributes" {
    const gpa = testing.allocator;
    // CTA_STATUS with a 2-byte payload.
    {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try appendNfgenmsg(gpa, &list, .ipv4, 0);
        try codec.appendAttr(gpa, &list, CTA.STATUS, &.{ 0, 1 });
        try testing.expectError(error.BadLength, decodeFlow(list.items));
    }
    // A 5-byte IPv4 address.
    {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try appendNfgenmsg(gpa, &list, .ipv4, 0);
        const t_off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.TUPLE_ORIG);
        const ip_off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_TUPLE.IP);
        try codec.appendAttr(gpa, &list, CTA_IP.V4_SRC, &.{ 1, 2, 3, 4, 5 });
        try codec.nestEnd(&list, ip_off);
        try codec.nestEnd(&list, t_off);
        try testing.expectError(error.BadLength, decodeFlow(list.items));
    }
    // An attribute type no kernel has ever emitted is simply skipped.
    {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try appendNfgenmsg(gpa, &list, .ipv4, 0);
        try codec.appendAttr(gpa, &list, 4095, &.{ 0xde, 0xad, 0xbe, 0xef });
        try codec.appendAttrBe32(gpa, &list, CTA.MARK, 5);
        const f = try decodeFlow(list.items);
        try testing.expectEqual(@as(u32, 5), f.mark.?);
    }
}

test "decoder rejects a truncated nfgenmsg and truncated nests" {
    try testing.expectError(error.Truncated, parseNfgenmsg(&.{}));
    try testing.expectError(error.Truncated, parseNfgenmsg(&.{ 2, 0, 0 }));
    try testing.expectError(error.Truncated, decodeFlow(&.{ 2, 0, 0 }));

    // Attribute header claiming 64 bytes inside a 12-byte message.
    const bad = [_]u8{ 2, 0, 0, 0, 0x40, 0x00, 0x01, 0x80, 0, 0, 0, 0 };
    try testing.expectError(error.Truncated, decodeFlow(&bad));

    // A nest whose inner TLV runs past the nest.
    const bad_nest = [_]u8{
        2, 0, 0, 0, // nfgenmsg
        0x0c, 0x00, 0x01, 0x80, // CTA_TUPLE_ORIG, len 12
        0x40, 0x00, 0x01, 0x80, // CTA_TUPLE_IP, len 64 (> 8 remaining)
        0x00, 0x00, 0x00, 0x00,
    };
    try testing.expectError(error.Truncated, decodeFlow(&bad_nest));

    // Zero-length attribute header: must be rejected, never looped on.
    const zero_len = [_]u8{ 2, 0, 0, 0, 0x00, 0x00, 0x01, 0x00 };
    try testing.expectError(error.BadLength, decodeFlow(&zero_len));
}

test "decoder survives misaligned and adversarially nested attribute streams" {
    const gpa = testing.allocator;
    // A tuple nested inside itself 64 deep — the walker is iterative per level
    // and the recursion here is bounded by the decoder's fixed nesting depth
    // (tuple -> ip/proto), so deep input costs nothing.
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, .ipv4, 0);
    var offs: [64]usize = undefined;
    for (&offs) |*o| o.* = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.TUPLE_ORIG);
    try codec.appendAttrBe32(gpa, &list, CTA.MARK, 1);
    var i: usize = offs.len;
    while (i > 0) : (i -= 1) try codec.nestEnd(&list, offs[i - 1]);
    _ = decodeFlow(list.items) catch {}; // must not crash or hang

    // Odd-length payloads at every position of a 3-attribute stream.
    for (1..8) |n| {
        var l2: std.ArrayList(u8) = .empty;
        defer l2.deinit(gpa);
        try appendNfgenmsg(gpa, &l2, .ipv4, 0);
        const payload: [8]u8 = @splat(0xa5);
        try codec.appendAttr(gpa, &l2, CTA.TIMEOUT, payload[0..n]);
        try codec.appendAttr(gpa, &l2, CTA.MARK, payload[0..n]);
        _ = decodeFlow(l2.items) catch {};
    }
}

/// ctnetlink bytes for `fuzzDecode`, in the format `Smith.slice` reads (see
/// `testkit.fuzz`): a little-endian u32 length, then the bytes.
///
/// ⭐ Built at run time from this module's captured goldens and its own
/// encoders rather than quoted as hex: an `nla_len`/`nla_type` pair is HOST
/// byte order (the conntrack VALUES are big-endian, the netlink FRAMING is
/// not), so a hex corpus would be a little-endian one and the counts pinned
/// below would be false on a big-endian target instead of failing there.
///
/// The harness reads these bytes four ways at once — as a flow payload, as an
/// `nfgenmsg`, as a tuple nest, and as a stream of whole netlink messages —
/// so the corpus holds both whole datagrams and bare payloads.
/// The first seeds of `DecodeCorpus.build`, from previously.
const original_seeds = 12;

const DecodeCorpus = struct {
    scratch: [16384]u8 = undefined,
    store: [16384]u8 = undefined,
    used: usize = 0,
    entries: [24][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *DecodeCorpus, frame: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = sd;
        self.used += sd.len;
        self.n += 1;
    }

    fn build(self: *DecodeCorpus) ![]const []const u8 {
        var fba = std.heap.FixedBufferAllocator.init(&self.scratch);
        const gpa = fba.allocator();

        // Whole captured datagrams: three flows in one, and one carrying the
        // per-direction counters. Only the `MessageIterator` half reaches
        // these — as a flat payload the first four octets are an nlmsghdr.
        self.push(&goldens.dump_reply_three_flows);
        self.push(&goldens.dump_reply_with_counters);
        self.push(&goldens.get_reply_udp4);
        // The same reply one level in: a bare payload, which is what
        // `decodeFlow` and `parseNfgenmsg` take directly.
        self.push(goldens.get_reply_udp4[codec.header_len..]);

        // A tuple nest on its own, so `decodeTuple(buf[nfgenmsg_len..])`
        // reaches the IP and PROTO sub-nests rather than a truncated header.
        var tuple: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &tuple, .ipv4, 0);
        {
            const ip = try codec.nestBegin(gpa, &tuple, CTA_TUPLE.IP);
            try codec.appendAttr(gpa, &tuple, CTA_IP.V4_SRC, &[_]u8{ 10, 0, 0, 1 });
            try codec.appendAttr(gpa, &tuple, CTA_IP.V4_DST, &[_]u8{ 10, 0, 0, 2 });
            try codec.nestEnd(&tuple, ip);
            const proto = try codec.nestBegin(gpa, &tuple, CTA_TUPLE.PROTO);
            try codec.appendAttrU8(gpa, &tuple, CTA_PROTO.NUM, 6);
            try codec.appendAttrBe16(gpa, &tuple, CTA_PROTO.SRC_PORT, 1234);
            try codec.appendAttrBe16(gpa, &tuple, CTA_PROTO.DST_PORT, 80);
            try codec.nestEnd(&tuple, proto);
        }
        self.push(tuple.items);

        // An IPv6 tuple, which is the only path that reads a 16-octet address.
        var tuple6: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &tuple6, .ipv6, 0);
        {
            const ip = try codec.nestBegin(gpa, &tuple6, CTA_TUPLE.IP);
            try codec.appendAttr(gpa, &tuple6, CTA_IP.V6_SRC, &([_]u8{0x20} ++ @as([15]u8, @splat(0))));
            try codec.appendAttr(gpa, &tuple6, CTA_IP.V6_DST, &([_]u8{0xfe} ++ @as([15]u8, @splat(0))));
            try codec.nestEnd(&tuple6, ip);
        }
        self.push(tuple6.items);

        // ── the fixed-length checks, which a real reply cannot exercise ────
        // A V4_SRC of 16 octets and a V6_SRC of 4: `fixed()`'s two directions.
        var wrong_ip: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &wrong_ip, .ipv4, 0);
        {
            const ip = try codec.nestBegin(gpa, &wrong_ip, CTA_TUPLE.IP);
            try codec.appendAttr(gpa, &wrong_ip, CTA_IP.V4_SRC, &(@as([16]u8, @splat(0))));
            try codec.nestEnd(&wrong_ip, ip);
        }
        self.push(wrong_ip.items);
        var wrong_ip6: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &wrong_ip6, .ipv6, 0);
        {
            const ip = try codec.nestBegin(gpa, &wrong_ip6, CTA_TUPLE.IP);
            try codec.appendAttr(gpa, &wrong_ip6, CTA_IP.V6_SRC, &(@as([4]u8, @splat(0))));
            try codec.nestEnd(&wrong_ip6, ip);
        }
        self.push(wrong_ip6.items);

        // Odd-length scalars where `asBe32`/`asBe16` want exact widths.
        var odd: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &odd, .ipv4, 0);
        try codec.appendAttr(gpa, &odd, CTA.TIMEOUT, &[_]u8{ 0xa5, 0xa5, 0xa5 });
        self.push(odd.items);
        var odd_zone: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &odd_zone, .ipv4, 0);
        try codec.appendAttr(gpa, &odd_zone, CTA.ZONE, &[_]u8{0xa5});
        self.push(odd_zone.items);

        // ── the refusals ───────────────────────────────────────────────────
        // One octet short of an `nfgenmsg`.
        self.push(&[_]u8{ 2, 0, 0 });
        // An attribute header declaring 200 octets over a four-octet payload.
        {
            var raw: [nfgenmsg_len + 4]u8 = @splat(0);
            raw[0] = 2;
            std.mem.writeInt(u16, raw[4..6], 200, native_endian);
            std.mem.writeInt(u16, raw[6..8], CTA.TUPLE_ORIG, native_endian);
            self.push(&raw);
        }

        // ── attributes added ────────────────────────────────────
        // A flow carrying every one of them, as a bare payload.
        var rich: std.ArrayList(u8) = .empty;
        try richFlowPayload(gpa, &rich);
        self.push(rich.items);
        // An expectation carrying every field, and the statistics shapes.
        var exp: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &exp, .ipv4, 0);
        const et: Tuple = .{ .src = .{ .v4 = .{ 10, 0, 0, 1 } }, .dst = .{ .v4 = .{ 10, 0, 0, 2 } }, .proto = IPPROTO.TCP, .src_port = 1, .dst_port = 21 };
        try appendTuple(gpa, &exp, ext.CTA_EXPECT.MASTER, et);
        try appendTuple(gpa, &exp, ext.CTA_EXPECT.TUPLE, et);
        try appendTuple(gpa, &exp, ext.CTA_EXPECT.MASK, et);
        try codec.appendAttrBe32(gpa, &exp, ext.CTA_EXPECT.TIMEOUT, 300);
        try codec.appendAttrBe32(gpa, &exp, ext.CTA_EXPECT.ID, 9);
        try codec.appendAttr(gpa, &exp, ext.CTA_EXPECT.HELP_NAME, "ftp\x00");
        try codec.appendAttrBe16(gpa, &exp, ext.CTA_EXPECT.ZONE, 4);
        try codec.appendAttrBe32(gpa, &exp, ext.CTA_EXPECT.FLAGS, 1);
        try codec.appendAttrBe32(gpa, &exp, ext.CTA_EXPECT.CLASS, 2);
        try codec.appendAttr(gpa, &exp, ext.CTA_EXPECT.FN, "nf_nat_ftp\x00");
        self.push(exp.items);
        var st: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &st, .unspec, 3);
        try codec.appendAttrBe32(gpa, &st, ext.CTA_STATS.FOUND, 77);
        try codec.appendAttrBe32(gpa, &st, ext.CTA_STATS.INSERT, 5);
        self.push(st.items);
        var gl: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &gl, .unspec, 0);
        try codec.appendAttrBe32(gpa, &gl, ext.CTA_STATS_GLOBAL.ENTRIES, 12);
        try codec.appendAttrBe32(gpa, &gl, ext.CTA_STATS_GLOBAL.MAX_ENTRIES, 4096);
        self.push(gl.items);
        var xs: std.ArrayList(u8) = .empty;
        try appendNfgenmsg(gpa, &xs, .unspec, 1);
        try codec.appendAttrBe32(gpa, &xs, 1, 7);
        try codec.appendAttrBe32(gpa, &xs, 2, 8);
        try codec.appendAttrBe32(gpa, &xs, 3, 9);
        self.push(xs.items);

        return self.entries[0..self.n];
    }
};

/// A CT_NEW payload with every attribute.
fn richFlowPayload(gpa: std.mem.Allocator, list: *std.ArrayList(u8)) !void {
    try appendNfgenmsg(gpa, list, .ipv4, 0);
    try appendTuple(gpa, list, CTA.TUPLE_ORIG, .{ .src = .{ .v4 = .{ 10, 0, 0, 1 } }, .dst = .{ .v4 = .{ 10, 0, 0, 2 } }, .proto = IPPROTO.TCP, .src_port = 1, .dst_port = 2 });
    try appendTuple(gpa, list, CTA.TUPLE_MASTER, .{ .src = .{ .v4 = .{ 10, 0, 0, 3 } }, .dst = .{ .v4 = .{ 10, 0, 0, 4 } }, .proto = IPPROTO.TCP, .src_port = 3, .dst_port = 21 });
    {
        const h = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA.HELP);
        try codec.appendAttr(gpa, list, CTA_HELP.NAME, "ftp\x00");
        try codec.nestEnd(list, h);
    }
    try codec.appendAttr(gpa, list, CTA.LABELS, &([_]u8{ 1, 2, 3, 4 } ++ @as([12]u8, @splat(0))));
    inline for (.{ CTA.SEQ_ADJ_ORIG, CTA.SEQ_ADJ_REPLY }) |ty| {
        const n = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | ty);
        try codec.appendAttrBe32(gpa, list, CTA_SEQADJ.CORRECTION_POS, 100);
        try codec.appendAttrBe32(gpa, list, CTA_SEQADJ.OFFSET_BEFORE, 200);
        try codec.appendAttrBe32(gpa, list, CTA_SEQADJ.OFFSET_AFTER, 300);
        try codec.nestEnd(list, n);
    }
    {
        const n = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA.SYNPROXY);
        try codec.appendAttrBe32(gpa, list, CTA_SYNPROXY.ISN, 1);
        try codec.appendAttrBe32(gpa, list, CTA_SYNPROXY.ITS, 2);
        try codec.appendAttrBe32(gpa, list, CTA_SYNPROXY.TSOFF, 3);
        try codec.nestEnd(list, n);
    }
    {
        const pi = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA.PROTOINFO);
        const sc = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA_PROTOINFO.SCTP);
        try codec.appendAttrU8(gpa, list, CTA_PROTOINFO_SCTP.STATE, 3);
        try codec.appendAttrBe32(gpa, list, CTA_PROTOINFO_SCTP.VTAG_ORIGINAL, 0x01020304);
        try codec.appendAttrBe32(gpa, list, CTA_PROTOINFO_SCTP.VTAG_REPLY, 0x05060708);
        try codec.nestEnd(list, sc);
        const dc = try codec.nestBegin(gpa, list, codec.NLA_F_NESTED | CTA_PROTOINFO.DCCP);
        try codec.appendAttrU8(gpa, list, CTA_PROTOINFO_DCCP.STATE, 4);
        try codec.appendAttrU8(gpa, list, CTA_PROTOINFO_DCCP.ROLE, 1);
        try codec.appendAttrBe64(gpa, list, CTA_PROTOINFO_DCCP.HANDSHAKE_SEQ, 0x0102030405060708);
        try codec.nestEnd(list, dc);
        try codec.nestEnd(list, pi);
    }
}

/// What one buffer yielded. Shared by the fuzz target and its corpus guard so
/// the guard drives the SAME four readings.
const DecodeTally = struct {
    /// Per newer decoder: how often a decode produced that field (the reach
    /// claim, one counter per decoder, see `fz.Seen`).
    seen: [fz.seen_len]usize = @splat(0),
    flat: usize = 0,
    tuples: usize = 0,
    addresses: usize = 0,
    messages: usize = 0,
    flows: usize = 0,

    fn note(t: *DecodeTally, comptime which: fz.Seen) void {
        t.seen[@backingInt(which)] += 1;
        fz.see(which);
    }
};

fn walkDecode(buf: []const u8) !DecodeTally {
    var t: DecodeTally = .{};
    if (decodeFlow(buf)) |f| {
        t.flat += 1;
        if (f.dccp != null) t.note(.dccp);
        if (f.sctp != null) t.note(.sctp);
        if (f.labels != null) t.note(.labels);
        if (f.helper != null) t.note(.helper);
        if (f.seq_adj_orig != null or f.seq_adj_reply != null) t.note(.seq_adj);
        if (f.synproxy != null) t.note(.synproxy);
        if (f.tuple_master != null) t.note(.master);
    } else |_| {}
    if (ext.decodeExpect(buf)) |e| {
        if (e.master.proto != null) t.note(.exp_master);
        if (e.tuple.proto != null) t.note(.exp_tuple);
        if (e.mask.proto != null) t.note(.exp_mask);
        if (e.timeout != null) t.note(.exp_timeout);
        if (e.id != null) t.note(.exp_id);
        if (e.helper != null) t.note(.exp_helper);
        if (e.zone != null) t.note(.exp_zone);
        if (e.flags != null) t.note(.exp_flags);
        if (e.class != null) t.note(.exp_class);
        if (e.fn_name != null) t.note(.exp_fn);
    } else |_| {}
    if (ext.decodeCpuStats(buf)) |c| {
        if (c.found != 0) t.note(.cpu_stats);
    } else |_| {}
    if (ext.decodeGlobalStats(buf)) |g| {
        if (g.entries != 0 or g.max_entries != 0) t.note(.global_stats);
    } else |_| {}
    if (ext.decodeExpectStats(buf)) |x| {
        if (x.new != 0 or x.create != 0 or x.delete != 0) t.note(.expect_stats);
    } else |_| {}
    std.mem.doNotOptimizeAway(parseNfgenmsg(buf) catch null);
    if (buf.len > nfgenmsg_len) {
        if (decodeTuple(buf[nfgenmsg_len..])) |tp| {
            t.tuples += 1;
            if (tp.src != null) t.addresses += 1;
            if (tp.dst != null) t.addresses += 1;
        } else |_| {}
    }

    // …and the same bytes seen as a stream of whole netlink messages, which is
    // how a dump reply actually arrives.
    var it: codec.MessageIterator = .{ .buf = buf };
    var steps: usize = 0;
    while (it.next() catch null) |m| {
        steps += 1;
        try testing.expect(steps <= buf.len / 4 + 1);
        t.messages += 1;
        if (decodeFlow(m.payload)) |f| {
            t.flows += 1;
            if (f.orig.src != null) t.addresses += 1;
            if (f.reply.src != null) t.addresses += 1;
        } else |_| {}
    }
    return t;
}

test "fuzz: decodeFlow never crashes, hangs or reads out of bounds" {
    var corpus: DecodeCorpus = .{};
    try testing.fuzz({}, fz.fuzzScript(fuzzDecode, 2048), .{ .corpus = try corpus.build() });
}

fn fuzzDecode(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // 2048, not 512: `dump_reply_three_flows` is a whole captured datagram and
    // a seed longer than the buffer is not a big seed — `Smith.slice` reads it
    // back as the EMPTY one, so the module's own largest capture would have
    // been silently unusable as a seed.
    var raw: [2048]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(raw.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and all four readings below were handed an
    // EMPTY slice with the reply sitting unread in `raw`.
    //
    // ⛔ Measured over the corpus above: **0 of 12 seeds non-empty,
    // 0 flows decoded, 0 tuples walked and 0 messages framed before; 12 of 12
    // non-empty, 6 messages framed, 6 flows decoded out of them, 4 tuple
    // nests walked and 16 addresses read, after.** The empty slice
    // is refused at `payload.len < nfgenmsg_len`, and `MessageIterator` yields
    // nothing from it, so neither the attribute walk nor the nested tuple
    // decode had ever run.
    const len: usize = src.slice(&raw);
    try tallyDecode(raw[0..len]);
}

fn tallyDecode(bytes: []const u8) !void {
    const t = try walkDecode(bytes);
    std.mem.doNotOptimizeAway(t);
    if (t.flat != 0) fz.mark(.parsed) else fz.mark(.rejected);
}

test "corpus: every decode seed reaches the walkers, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets, through the SAME `walkDecode`. `nonempty`
    // is the reach claim and the only check that catches a seed grown past the
    // harness's buffer, which `Smith.slice` reads back as the EMPTY one —
    // which is exactly what would have happened to `dump_reply_three_flows`
    // at the old 512-octet buffer.
    //
    // ⛔ `flat` is not a guard on its own: an `nfgenmsg` with no attributes
    // behind it decodes into an all-default `Flow`, so acceptance says nothing
    // about whether the attribute walk ran. `tuples`, `addresses` and `flows`
    // count work the empty input cannot do.
    var corpus: DecodeCorpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var total: DecodeTally = .{};
    // The four seeds appended (rich flow, expectation, statistics)
    // are tallied apart, so the pins of the original twelve stay as measured.
    var fresh: DecodeTally = .{};
    for (entries, 0..) |sd, i| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [2048]u8 = undefined;
        const len: usize = smith.slice(&raw);
        if (len != 0) nonempty += 1;
        const t = try walkDecode(raw[0..len]);
        const into = if (i < original_seeds) &total else &fresh;
        into.flat += t.flat;
        into.tuples += t.tuples;
        into.addresses += t.addresses;
        into.messages += t.messages;
        into.flows += t.flows;
        for (&into.seen, t.seen) |*d, x| d.* += x;
    }
    try testing.expectEqual(entries.len, nonempty);
    // Each newer decoder is reached by the corpus on its own, one assertion
    // per decoder (the damaged-entry and random harnesses must reach them
    // too: `checkSeen` below).
    for (fz.decode_seen) |which| {
        try testing.expect(fresh.seen[@backingInt(which)] >= 1);
    }
    try testing.expect(fresh.flat >= 1);
    try testing.expectEqual(@as(usize, 1), total.flat);
    try testing.expectEqual(@as(usize, 4), total.tuples);
    try testing.expectEqual(@as(usize, 16), total.addresses);
    try testing.expectEqual(@as(usize, 6), total.messages);
    try testing.expectEqual(@as(usize, 6), total.flows);
}

test "decode: master tuple, helper, labels, seq-adjust, synproxy, SCTP and DCCP info" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try richFlowPayload(gpa, &list);
    const f = try decodeFlow(list.items);
    try testing.expectEqual(@as(?u16, 21), f.tuple_master.?.dst_port);
    try testing.expectEqual(@as(?u16, 3), f.tuple_master.?.src_port);
    try testing.expectEqualStrings("ftp", f.helper.?.slice());
    try testing.expectEqualSlices(u8, &([_]u8{ 1, 2, 3, 4 } ++ @as([12]u8, @splat(0))), &f.labels.?);
    try testing.expectEqual(@as(?u32, 100), f.seq_adj_orig.?.correction_pos);
    try testing.expectEqual(@as(?u32, 200), f.seq_adj_reply.?.offset_before);
    try testing.expectEqual(@as(?u32, 300), f.seq_adj_orig.?.offset_after);
    try testing.expectEqual(@as(?u32, 1), f.synproxy.?.isn);
    try testing.expectEqual(@as(?u32, 2), f.synproxy.?.its);
    try testing.expectEqual(@as(?u32, 3), f.synproxy.?.tsoff);
    try testing.expectEqual(@as(?u8, 3), f.sctp.?.state);
    try testing.expectEqual(@as(?u32, 0x01020304), f.sctp.?.vtag_orig);
    try testing.expectEqual(@as(?u32, 0x05060708), f.sctp.?.vtag_reply);
    try testing.expectEqual(@as(?u8, 4), f.dccp.?.state);
    try testing.expectEqual(@as(?u8, 1), f.dccp.?.role);
    try testing.expectEqual(@as(?u64, 0x0102030405060708), f.dccp.?.handshake_seq);
    // And the earlier fields did not move.
    try testing.expectEqual(@as(?u16, 2), f.orig.dst_port);
    try testing.expectEqual(@as(?TcpState, null), f.tcp_state);
    // Every proper prefix is an error or a flow, never a panic.
    var cut: usize = 0;
    while (cut < list.items.len) : (cut += 1) _ = decodeFlow(list.items[0..cut]) catch {};
}

test "decode: labels pad when short; a long label, long name or wrong-width attribute is skipped, the flow survives" {
    const gpa = testing.allocator;
    const Case = struct { ty: u16, nest: ?u16, inner: u16, payload: []const u8, ok: bool };
    const cases = [_]Case{
        .{ .ty = CTA.LABELS, .nest = null, .inner = 0, .payload = &@as([16]u8, @splat(0xa5)), .ok = true },
        .{ .ty = CTA.LABELS, .nest = null, .inner = 0, .payload = &@as([17]u8, @splat(0xa5)), .ok = false },
        .{ .ty = CTA.LABELS, .nest = null, .inner = 0, .payload = &@as([0]u8, .{}), .ok = true },
        .{ .ty = CTA.HELP, .nest = CTA.HELP, .inner = CTA_HELP.NAME, .payload = "0123456789abcde", .ok = true },
        .{ .ty = CTA.HELP, .nest = CTA.HELP, .inner = CTA_HELP.NAME, .payload = "0123456789abcdef", .ok = false },
        .{ .ty = CTA.SEQ_ADJ_ORIG, .nest = CTA.SEQ_ADJ_ORIG, .inner = CTA_SEQADJ.OFFSET_AFTER, .payload = &.{ 1, 2 }, .ok = false },
        .{ .ty = CTA.SYNPROXY, .nest = CTA.SYNPROXY, .inner = CTA_SYNPROXY.ISN, .payload = &.{ 1, 2, 3 }, .ok = false },
    };
    for (cases) |c| {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try appendNfgenmsg(gpa, &list, .ipv4, 0);
        if (c.nest) |n| {
            const off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | n);
            try codec.appendAttr(gpa, &list, c.inner, c.payload);
            try codec.nestEnd(&list, off);
        } else try codec.appendAttr(gpa, &list, c.ty, c.payload);
        // Informational attributes are lenient: a malformed one leaves its
        // field null, the flow still decodes.
        const f = try decodeFlow(list.items);
        const present = f.labels != null or f.helper != null or f.seq_adj_orig != null or f.synproxy != null;
        try testing.expectEqual(c.ok, present);
    }
    // A 4-byte label is zero-padded to 16.
    var l: std.ArrayList(u8) = .empty;
    defer l.deinit(gpa);
    try appendNfgenmsg(gpa, &l, .ipv4, 0);
    try codec.appendAttr(gpa, &l, CTA.LABELS, &.{ 9, 8, 7, 6 });
    const f = try decodeFlow(l.items);
    try testing.expectEqualSlices(u8, &.{ 9, 8, 7, 6, 0, 0, 0, 0 }, f.labels.?[0..8]);
}

// ── deterministic fuzz driver ───────────────────────────────────
// Shared plumbing and the notes on `CONNTRACK_FUZZ` are in `fuzz_test.zig`.

fn fuzzDecodeMutated(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var corpus: DecodeCorpus = .{};
    var raw: [2048]u8 = undefined;
    try tallyDecode(fz.damaged(S, src, try corpus.build(), &raw));
}

test "fuzz: decodeFlow, damaged corpus entries" {
    try testing.fuzz({}, fz.fuzzScript(fuzzDecodeMutated, 64), .{});
}

test "fuzz driver: CONNTRACK_FUZZ (decode)" {
    try fz.fuzz_driver.runAll(.{
        .{ fuzzDecode, .{ .prefix = "CONNTRACK_FUZZ", .name = "conntrack-decode" } },
        .{ fuzzDecodeMutated, .{ .prefix = "CONNTRACK_FUZZ", .name = "conntrack-decode-mutated" } },
    });
}

test "fuzz harness: 400 seeds in every test run, and they get everywhere (decode)" {
    try fz.checkReach("conntrack decode", .{ fuzzDecode, fuzzDecodeMutated }, 400);
    try fz.checkSeen("conntrack decode", .{ fuzzDecode, fuzzDecodeMutated }, &fz.decode_seen, 1500);
}

// ── whole-module mutation: survivors of the first run ────────────

test "Tuple: isComplete needs src, dst and proto each; family() prefers src; a missing proto is not ICMPv6 in invert()" {
    const a4: netaddr.Ip = .{ .v4 = .{ 10, 0, 0, 1 } };
    const a6: netaddr.Ip = .{ .v6 = @splat(1) };
    try testing.expect(!(Tuple{ .dst = a4, .proto = 6 }).isComplete());
    try testing.expect(!(Tuple{ .src = a4, .proto = 6 }).isComplete());
    try testing.expect(!(Tuple{ .src = a4, .dst = a4 }).isComplete());
    try testing.expect((Tuple{ .src = a4, .dst = a4, .proto = 6 }).isComplete());
    try testing.expectEqual(Family.ipv4, (Tuple{ .src = a4, .dst = a6 }).family());
    try testing.expectEqual(Family.ipv6, (Tuple{ .src = a6, .dst = a4 }).family());
    try testing.expectEqual(Family.ipv6, (Tuple{ .dst = a6 }).family());
    try testing.expectEqual(Family.unspec, (Tuple{}).family());
    try testing.expectEqual(@as(?u8, 0), (Tuple{ .icmp_type = 8 }).invert().icmp_type);
    try testing.expectEqual(@as(?u8, 128), (Tuple{ .icmp_type = 128 }).invert().icmp_type);
}

test "Name.prefixOf cuts at 15 bytes; Flow.hasStatus needs every bit and reads a missing status as 0" {
    const lens = [_]usize{ 0, 14, 15, 16, 20 };
    const cuts = [_]bool{ false, false, false, true, true };
    const keeps = [_]usize{ 0, 14, 15, 15, 15 };
    for (lens, cuts, keeps) |n, want_cut, want_len| {
        const raw: [20]u8 = @splat('x');
        const p = Name.prefixOf(raw[0..n]);
        try testing.expectEqual(want_cut, p.cut);
        try testing.expectEqual(want_len, p.name.slice().len);
    }
    const f: Flow = .{ .status = 0b0110 };
    try testing.expect(f.hasStatus(0b0110));
    try testing.expect(f.hasStatus(0b0010));
    try testing.expect(!f.hasStatus(0b0011));
    try testing.expect(!(Flow{}).hasStatus(1));
    try testing.expect((Flow{}).hasStatus(0));
}

test "decodeFlow: asymmetric 64-bit counters, timestamps, TCP window scales and flags land in their own fields" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, .ipv4, 0);
    inline for (.{ .{ CTA.COUNTERS_ORIG, 0x0102_0304_0506_0708, 0x1112_1314_1516_1718 }, .{ CTA.COUNTERS_REPLY, 0x2122_2324_2526_2728, 0x3132_3334_3536_3738 } }) |c| {
        const off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | c[0]);
        try codec.appendAttrBe64(gpa, &list, CTA_COUNTERS.PACKETS, c[1]);
        try codec.appendAttrBe64(gpa, &list, CTA_COUNTERS.BYTES, c[2]);
        try codec.nestEnd(&list, off);
    }
    {
        const off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.TIMESTAMP);
        try codec.appendAttrBe64(gpa, &list, CTA_TIMESTAMP.START, 0x4142_4344_4546_4748);
        try codec.appendAttrBe64(gpa, &list, CTA_TIMESTAMP.STOP, 0x5152_5354_5556_5758);
        try codec.nestEnd(&list, off);
    }
    {
        const pi = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.PROTOINFO);
        const tcp = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_PROTOINFO.TCP);
        try codec.appendAttrU8(gpa, &list, CTA_PROTOINFO_TCP.STATE, 3);
        try codec.appendAttrU8(gpa, &list, CTA_PROTOINFO_TCP.WSCALE_ORIGINAL, 7);
        try codec.appendAttrU8(gpa, &list, CTA_PROTOINFO_TCP.WSCALE_REPLY, 9);
        try codec.appendAttr(gpa, &list, CTA_PROTOINFO_TCP.FLAGS_ORIGINAL, &[_]u8{ 0x01, 0x02 });
        try codec.appendAttr(gpa, &list, CTA_PROTOINFO_TCP.FLAGS_REPLY, &[_]u8{ 0x03, 0x04 });
        try codec.nestEnd(&list, tcp);
        try codec.nestEnd(&list, pi);
    }
    const f = try decodeFlow(list.items);
    try testing.expectEqual(Counters{ .packets = 0x0102_0304_0506_0708, .bytes = 0x1112_1314_1516_1718 }, f.counters_orig.?);
    try testing.expectEqual(Counters{ .packets = 0x2122_2324_2526_2728, .bytes = 0x3132_3334_3536_3738 }, f.counters_reply.?);
    try testing.expectEqual(@as(?u64, 0x4142_4344_4546_4748), f.timestamp_start);
    try testing.expectEqual(@as(?u64, 0x5152_5354_5556_5758), f.timestamp_stop);
    try testing.expectEqual(@as(?u8, 7), f.tcp_wscale_orig);
    try testing.expectEqual(@as(?u8, 9), f.tcp_wscale_reply);
    try testing.expectEqual(TcpFlags{ .flags = 1, .mask = 2 }, f.tcp_flags_orig.?);
    try testing.expectEqual(TcpFlags{ .flags = 3, .mask = 4 }, f.tcp_flags_reply.?);
}

test "decodeFlow: a one-byte TCP flags attribute is BadLength" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, .ipv4, 0);
    const pi = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.PROTOINFO);
    const tcp = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_PROTOINFO.TCP);
    try codec.appendAttr(gpa, &list, CTA_PROTOINFO_TCP.FLAGS_ORIGINAL, &[_]u8{0x01});
    try codec.nestEnd(&list, tcp);
    try codec.nestEnd(&list, pi);
    try testing.expectError(error.BadLength, decodeFlow(list.items));
}

test "decodeFlow: malformed SCTP, DCCP, seq-adjust, master-tuple and helper attributes leave their field null, the flow survives" {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendNfgenmsg(gpa, &list, .ipv4, 0);
    {
        const pi = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.PROTOINFO);
        const sc = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_PROTOINFO.SCTP);
        try codec.appendAttr(gpa, &list, CTA_PROTOINFO_SCTP.STATE, &[_]u8{ 1, 2 }); // asU8 wants one byte
        try codec.nestEnd(&list, sc);
        const dc = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_PROTOINFO.DCCP);
        try codec.appendAttr(gpa, &list, CTA_PROTOINFO_DCCP.STATE, &[_]u8{ 1, 2 });
        try codec.nestEnd(&list, dc);
        try codec.nestEnd(&list, pi);
    }
    {
        const sa = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.SEQ_ADJ_ORIG);
        try codec.appendAttr(gpa, &list, CTA_SEQADJ.CORRECTION_POS, &[_]u8{1}); // asBe32 wants four
        try codec.nestEnd(&list, sa);
    }
    {
        // A master tuple of mixed families: decodeTuple refuses it, the flow keeps going.
        const tm = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.TUPLE_MASTER);
        const ip = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_TUPLE.IP);
        try codec.appendAttr(gpa, &list, CTA_IP.V4_SRC, &[_]u8{ 1, 2, 3, 4 });
        try codec.appendAttr(gpa, &list, CTA_IP.V6_DST, &(@as([16]u8, @splat(9))));
        try codec.nestEnd(&list, ip);
        try codec.nestEnd(&list, tm);
    }
    {
        // A helper nest without a NAME attribute names nothing, whatever else it holds.
        const h = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.HELP);
        try codec.appendAttr(gpa, &list, CTA_HELP.INFO, "abc\x00");
        try codec.nestEnd(&list, h);
    }
    {
        const sa = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA.SEQ_ADJ_REPLY);
        try codec.appendAttr(gpa, &list, CTA_SEQADJ.OFFSET_AFTER, &[_]u8{1});
        try codec.nestEnd(&list, sa);
    }
    try codec.appendAttrBe32(gpa, &list, CTA.MARK, 5);
    const f = try decodeFlow(list.items);
    try testing.expectEqual(@as(?u32, 5), f.mark);
    try testing.expectEqual(@as(?SeqAdj, null), f.seq_adj_reply);
    try testing.expectEqual(@as(?SctpInfo, null), f.sctp);
    try testing.expectEqual(@as(?DccpInfo, null), f.dccp);
    try testing.expectEqual(@as(?SeqAdj, null), f.seq_adj_orig);
    try testing.expect(f.tuple_master == null);
    try testing.expect(f.helper == null);
}

test "decodeFlow: the family cross-checks exempt an absent tuple and cover both address families of nfgen_family" {
    const gpa = testing.allocator;
    const t4: Tuple = .{ .src = .{ .v4 = .{ 10, 0, 0, 1 } }, .dst = .{ .v4 = .{ 10, 0, 0, 2 } }, .proto = IPPROTO.UDP };
    // Only a reply tuple (the orig family is unspec): fine.
    {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try appendNfgenmsg(gpa, &list, .ipv4, 0);
        try appendTuple(gpa, &list, CTA.TUPLE_REPLY, t4);
        const f = try decodeFlow(list.items);
        try testing.expect(f.reply.isComplete());
    }
    // nfgen_family AF_INET6 over IPv4 tuples: refused for either direction.
    inline for (.{ CTA.TUPLE_ORIG, CTA.TUPLE_REPLY }) |which| {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try appendNfgenmsg(gpa, &list, .ipv6, 0);
        try appendTuple(gpa, &list, which, t4);
        try testing.expectError(error.AddressFamilyMismatch, decodeFlow(list.items));
    }
}

test "builders: ICMPv6 code and id use the ICMPV6 attribute numbers; flush asks for an ACK; a NEW spec carries a lone tcp_state or flags_reply" {
    const gpa = testing.allocator;
    const t6: Tuple = .{ .src = .{ .v6 = @splat(1) }, .dst = .{ .v6 = @splat(2) }, .proto = IPPROTO.ICMPV6, .icmp_type = 128, .icmp_code = 7, .icmp_id = 99 };
    {
        const req = try buildGetRequest(gpa, 1, .ipv6, .orig, t6);
        defer gpa.free(req);
        const f = try decodeFlow(req[codec.header_len..]);
        try testing.expectEqual(@as(?u8, 128), f.orig.icmp_type);
        try testing.expectEqual(@as(?u8, 7), f.orig.icmp_code);
        try testing.expectEqual(@as(?u16, 99), f.orig.icmp_id);
    }
    {
        const req = try buildFlushRequest(gpa, 1, .unspec);
        defer gpa.free(req);
        const flags = std.mem.readInt(u16, req[6..8], native_endian);
        try testing.expect(flags & codec.NLM_F_ACK != 0);
        try testing.expect(flags & codec.NLM_F_REQUEST != 0);
    }
    const t4: Tuple = .{ .src = .{ .v4 = .{ 10, 0, 0, 1 } }, .dst = .{ .v4 = .{ 10, 0, 0, 2 } }, .proto = IPPROTO.TCP, .src_port = 1, .dst_port = 2 };
    {
        const req = try buildNewRequest(gpa, 1, .ipv4, codec.NLM_F_REQUEST, .{ .orig = t4, .reply = t4.invert(), .tcp_state = .established });
        defer gpa.free(req);
        const f = try decodeFlow(req[codec.header_len..]);
        try testing.expectEqual(TcpState.established, f.tcp_state.?);
    }
    {
        const req = try buildNewRequest(gpa, 1, .ipv4, codec.NLM_F_REQUEST, .{ .orig = t4, .reply = t4.invert(), .tcp_flags_reply = .{ .flags = 0x12, .mask = 0x34 } });
        defer gpa.free(req);
        const f = try decodeFlow(req[codec.header_len..]);
        try testing.expectEqual(TcpFlags{ .flags = 0x12, .mask = 0x34 }, f.tcp_flags_reply.?);
        try testing.expect(f.tcp_flags_orig == null);
    }
}
