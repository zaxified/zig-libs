// SPDX-License-Identifier: MIT
//! ctnetlink wire extensions (survey): the pure, I/O-free half of
//! everything beyond "dump, get, insert, delete, flush, events" — the dump
//! variants (zero-counters, dying, unconfirmed), the server-side dump filter
//! with its client-side twin, the statistics messages and the expectation
//! subsystem's dump. Nothing here opens a socket; `root.zig` drives it.
//!
//! Provenance: clean-room from the kernel UAPI headers
//! (`nfnetlink_conntrack.h`) and the MIT-licensed `ti-mo/conntrack` v0.6.0
//! README / godoc for what a user expects to find. No libnetfilter_conntrack or
//! conntrack-tools source was read.

const std = @import("std");
const builtin = @import("builtin");
const netlink = @import("netlink");
const codec = netlink.codec;
const wire = @import("wire.zig");
const Family = wire.Family;
const Flow = wire.Flow;
const Tuple = wire.Tuple;
const DecodeError = wire.DecodeError;
const BuildError = wire.BuildError;
const CTA = wire.CTA;

// ── message types ───────────────────────────────────────────────────────────

/// NFNL_SUBSYS_CTNETLINK_EXP — the expectation subsystem id.
pub const NFNL_SUBSYS_CTNETLINK_EXP: u16 = 2;
pub const IPCTNL_MSG_EXP_NEW: u8 = 0;
pub const IPCTNL_MSG_EXP_GET: u8 = 1;
pub const IPCTNL_MSG_EXP_DELETE: u8 = 2;
pub const IPCTNL_MSG_EXP_GET_STATS_CPU: u8 = 3;

pub const msg_ct_get_ctrzero = wire.msgType(wire.NFNL_SUBSYS_CTNETLINK, wire.IPCTNL_MSG_CT_GET_CTRZERO);
pub const msg_ct_get_stats_cpu = wire.msgType(wire.NFNL_SUBSYS_CTNETLINK, wire.IPCTNL_MSG_CT_GET_STATS_CPU);
pub const msg_ct_get_stats = wire.msgType(wire.NFNL_SUBSYS_CTNETLINK, wire.IPCTNL_MSG_CT_GET_STATS);
pub const msg_ct_get_dying = wire.msgType(wire.NFNL_SUBSYS_CTNETLINK, wire.IPCTNL_MSG_CT_GET_DYING);
pub const msg_ct_get_unconfirmed = wire.msgType(wire.NFNL_SUBSYS_CTNETLINK, wire.IPCTNL_MSG_CT_GET_UNCONFIRMED);
pub const msg_exp_new = wire.msgType(NFNL_SUBSYS_CTNETLINK_EXP, IPCTNL_MSG_EXP_NEW);
pub const msg_exp_delete = wire.msgType(NFNL_SUBSYS_CTNETLINK_EXP, IPCTNL_MSG_EXP_DELETE);
pub const msg_exp_get = wire.msgType(NFNL_SUBSYS_CTNETLINK_EXP, IPCTNL_MSG_EXP_GET);
pub const msg_exp_get_stats_cpu = wire.msgType(NFNL_SUBSYS_CTNETLINK_EXP, IPCTNL_MSG_EXP_GET_STATS_CPU);
/// What the kernel answers to `msg_exp_get_stats_cpu` with: the CONNTRACK
/// subsystem (1), not the expectation one, and command 3. **Measured on a live
/// kernel** (`unshare -rn`, type 0x0103 on every record); the
/// request is `0x0203`, the records are not.
pub const msg_exp_stats_reply = wire.msgType(wire.NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_EXP_GET_STATS_CPU);

/// `enum ctattr_expect` — attributes of an expectation.
pub const CTA_EXPECT = struct {
    pub const MASTER: u16 = 1;
    pub const TUPLE: u16 = 2;
    pub const MASK: u16 = 3;
    pub const TIMEOUT: u16 = 4;
    pub const ID: u16 = 5;
    pub const HELP_NAME: u16 = 6;
    pub const ZONE: u16 = 7;
    pub const FLAGS: u16 = 8;
    pub const CLASS: u16 = 9;
    pub const NAT: u16 = 10;
    pub const FN: u16 = 11;
};

/// `enum ctattr_expect_nat` — inside `CTA_EXPECT_NAT`.
pub const CTA_EXPECT_NAT = struct {
    pub const DIR: u16 = 1;
    pub const TUPLE: u16 = 2;
};

/// `NF_CT_EXPECT_*` — bits of `CTA_EXPECT_FLAGS`.
pub const NF_CT_EXPECT = struct {
    pub const PERMANENT: u32 = 1;
    pub const INACTIVE: u32 = 2;
    pub const USERSPACE: u32 = 4;
};

/// `enum ctattr_stats_cpu` — attributes of one CPU's counters.
pub const CTA_STATS = struct {
    pub const SEARCHED: u16 = 1;
    pub const FOUND: u16 = 2;
    pub const NEW: u16 = 3;
    pub const INVALID: u16 = 4;
    pub const IGNORE: u16 = 5;
    pub const DELETE: u16 = 6;
    pub const DELETE_LIST: u16 = 7;
    pub const INSERT: u16 = 8;
    pub const INSERT_FAILED: u16 = 9;
    pub const DROP: u16 = 10;
    pub const EARLY_DROP: u16 = 11;
    pub const ERROR: u16 = 12;
    pub const SEARCH_RESTART: u16 = 13;
    pub const CLASH_RESOLVE: u16 = 14;
    pub const CHAIN_TOOLONG: u16 = 15;
};

/// `enum ctattr_stats_global`.
pub const CTA_STATS_GLOBAL = struct {
    pub const ENTRIES: u16 = 1;
    pub const MAX_ENTRIES: u16 = 2;
};

// ── dump variants and the dump filter ───────────────────────────────────────

/// Which kernel list a flow dump walks.
pub const DumpKind = enum {
    /// The hash table: what `conntrack -L` prints.
    table,
    /// The table, and every flow's counters are zeroed after being read
    /// (`IPCTNL_MSG_CT_GET_CTRZERO`, `conntrack -L -z`). A write in disguise:
    /// the counters it returns are the last ones anyone will see. Therefore:
    /// it is **never retried** (an interrupted dump is `error.InconsistentDump`
    /// at once), it is **refused with `error.InvalidRequest` when a filter is
    /// given** (a kernel that ignores the filter would zero the whole table
    /// while the client dropped the rest), and when the dump ends in any error
    /// (`InconsistentDump`, `MalformedReply`, `TooManyMessages`, a visitor's
    /// error, a dropped socket) **the counters of the flows already read are
    /// lost**: they were zeroed in the kernel and the records were discarded.
    zero_counters,
    /// Flows that are dying and waiting for their last reference
    /// (`IPCTNL_MSG_CT_GET_DYING`, `conntrack -L dying`).
    dying,
    /// Flows not yet confirmed into the table
    /// (`IPCTNL_MSG_CT_GET_UNCONFIRMED`, `conntrack -L unconfirmed`).
    unconfirmed,
};

/// A connmark filter: an entry matches when `(flow.mark & mask) == value`
/// (a missing mark reads as 0, like the kernel's).
pub const MarkFilter = struct {
    value: u32,
    mask: u32 = 0xffff_ffff,
};

/// A status filter: an entry matches when `(flow.status & mask) == value`.
/// With `mask == null` the mask is `value` itself, i.e. "all of these bits
/// are set" — the kernel's rule when only `CTA_STATUS` is sent.
pub const StatusFilter = struct {
    value: u32,
    mask: ?u32 = null,
};

/// What to keep of a dump. Sent to the kernel as `CTA_MARK`/`CTA_MARK_MASK`,
/// `CTA_STATUS`/`CTA_STATUS_MASK` and `CTA_ZONE` (the dump family goes in the
/// `nfgenmsg` as for an unfiltered dump), **and applied again on the client**
/// (`matches`). The second pass is not redundancy for its own sake: a kernel
/// that predates an attribute (mark filter 4.20, status 5.15, zone 6.8) does
/// not reject it, it answers an *unfiltered* dump, and a caller who asked for
/// one mark must never be handed all of them. On a new kernel the client
/// pass drops nothing.
pub const DumpFilter = struct {
    mark: ?MarkFilter = null,
    status: ?StatusFilter = null,
    /// Only flows of this conntrack zone; a flow without `CTA_ZONE` is zone 0.
    zone: ?u16 = null,

    pub fn matches(f: DumpFilter, flow: *const Flow) bool {
        if (f.mark) |m| {
            if (((flow.mark orelse 0) & m.mask) != m.value) return false;
        }
        if (f.status) |s| {
            const mask = s.mask orelse s.value;
            if (((flow.status orelse 0) & mask) != s.value) return false;
        }
        if (f.zone) |z| {
            if ((flow.zone orelse 0) != z) return false;
        }
        return true;
    }
};

/// What a flow dump asks for. `family` scopes it kernel-side.
pub const FlowQuery = struct {
    family: Family = .unspec,
    kind: DumpKind = .table,
    filter: ?DumpFilter = null,
    /// `dumpWith`: at most this many flows are *returned*
    /// (`error.TooManyMessages` beyond it); null = the module's ceiling of
    /// 1 Mi. `dumpEachWith`: at most this many flows are *delivered* to the
    /// visitor, then `error.TooManyMessages` after the dump is drained; null
    /// = no cap. Flows the client filter drops do not count against it; a
    /// separate ceiling on the records the kernel produced stays at 1 Mi
    /// (`dumpWith` only).
    max_flows: ?u32 = null,
};

/// Largest flow-dump request: header, `nfgenmsg`, mark + mask, status + mask,
/// zone (each attribute padded to 8 bytes).
pub const flow_dump_max_len = codec.header_len + wire.nfgenmsg_len + 5 * 8;

/// A flow-dump request built in place: no allocation, so the dump engines
/// stay allocation-free on the request side.
pub const FlowDumpRequest = struct {
    buf: [flow_dump_max_len]u8 = undefined,
    len: usize = 0,

    pub fn bytes(r: *const FlowDumpRequest) []const u8 {
        return r.buf[0..r.len];
    }
};

fn putAttr(r: *FlowDumpRequest, ty: u16, payload: []const u8) void {
    const native = builtin.cpu.arch.endian();
    std.mem.writeInt(u16, r.buf[r.len..][0..2], @intCast(4 + payload.len), native);
    std.mem.writeInt(u16, r.buf[r.len + 2 ..][0..2], ty, native);
    @memcpy(r.buf[r.len + 4 ..][0..payload.len], payload);
    // Padding is already zero: `buildFlowDump` clears the whole buffer.
    r.len += 4 + (payload.len + 3) / 4 * 4;
}

fn putBe32(r: *FlowDumpRequest, ty: u16, v: u32) void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    putAttr(r, ty, &b);
}

/// The complete request of a flow dump (`NLM_F_REQUEST | NLM_F_DUMP`). An
/// unfiltered `.table` query is byte-identical to `wire.buildDumpRequest`.
pub fn buildFlowDump(seq: u32, q: FlowQuery) FlowDumpRequest {
    const native = builtin.cpu.arch.endian();
    var r: FlowDumpRequest = .{};
    @memset(&r.buf, 0);
    const ty: u16 = switch (q.kind) {
        .table => wire.msg_ct_get,
        .zero_counters => msg_ct_get_ctrzero,
        .dying => msg_ct_get_dying,
        .unconfirmed => msg_ct_get_unconfirmed,
    };
    std.mem.writeInt(u16, r.buf[4..6], ty, native);
    std.mem.writeInt(u16, r.buf[6..8], codec.NLM_F_REQUEST | codec.NLM_F_DUMP, native);
    std.mem.writeInt(u32, r.buf[8..12], seq, native);
    r.buf[codec.header_len] = @backingInt(q.family);
    r.buf[codec.header_len + 1] = wire.NFNETLINK_V0;
    r.len = codec.header_len + wire.nfgenmsg_len;
    if (q.filter) |f| {
        if (f.mark) |m| {
            putBe32(&r, CTA.MARK, m.value);
            putBe32(&r, CTA.MARK_MASK, m.mask);
        }
        if (f.status) |s| {
            putBe32(&r, CTA.STATUS, s.value);
            if (s.mask) |m| putBe32(&r, CTA.STATUS_MASK, m);
        }
        if (f.zone) |z| {
            var b: [2]u8 = undefined;
            std.mem.writeInt(u16, &b, z, .big);
            putAttr(&r, CTA.ZONE, &b);
        }
    }
    std.mem.writeInt(u32, r.buf[0..4], @intCast(r.len), native);
    return r;
}

// ── statistics ──────────────────────────────────────────────────────────────

/// One CPU's conntrack counters (`conntrack -S`). Counters a kernel does not
/// report stay 0.
pub const CpuStats = struct {
    cpu: u16 = 0,
    searched: u32 = 0,
    found: u32 = 0,
    new: u32 = 0,
    invalid: u32 = 0,
    ignore: u32 = 0,
    delete: u32 = 0,
    delete_list: u32 = 0,
    insert: u32 = 0,
    insert_failed: u32 = 0,
    drop: u32 = 0,
    early_drop: u32 = 0,
    errors: u32 = 0,
    search_restart: u32 = 0,
    clash_resolve: u32 = 0,
    chain_toolong: u32 = 0,
};

/// The table's occupancy (`conntrack -C`, `nf_conntrack_count`/`_max`).
pub const GlobalStats = struct {
    entries: u32 = 0,
    max_entries: u32 = 0,
};

/// One expectation-subsystem CPU counter record (`conntrack -S expect`).
pub const ExpectStats = struct {
    cpu: u16 = 0,
    new: u32 = 0,
    create: u32 = 0,
    delete: u32 = 0,
};

/// Decode one `IPCTNL_MSG_CT_GET_STATS_CPU` message payload. The CPU number is
/// the `nfgenmsg` `res_id` (big-endian).
pub fn decodeCpuStats(payload: []const u8) DecodeError!CpuStats {
    const hdr = try wire.parseNfgenmsg(payload);
    var out: CpuStats = .{ .cpu = hdr.res_id };
    var it = hdr.attrIterator();
    while (try it.next()) |a| switch (a.type) {
        CTA_STATS.SEARCHED => out.searched = try a.asBe32(),
        CTA_STATS.FOUND => out.found = try a.asBe32(),
        CTA_STATS.NEW => out.new = try a.asBe32(),
        CTA_STATS.INVALID => out.invalid = try a.asBe32(),
        CTA_STATS.IGNORE => out.ignore = try a.asBe32(),
        CTA_STATS.DELETE => out.delete = try a.asBe32(),
        CTA_STATS.DELETE_LIST => out.delete_list = try a.asBe32(),
        CTA_STATS.INSERT => out.insert = try a.asBe32(),
        CTA_STATS.INSERT_FAILED => out.insert_failed = try a.asBe32(),
        CTA_STATS.DROP => out.drop = try a.asBe32(),
        CTA_STATS.EARLY_DROP => out.early_drop = try a.asBe32(),
        CTA_STATS.ERROR => out.errors = try a.asBe32(),
        CTA_STATS.SEARCH_RESTART => out.search_restart = try a.asBe32(),
        CTA_STATS.CLASH_RESOLVE => out.clash_resolve = try a.asBe32(),
        CTA_STATS.CHAIN_TOOLONG => out.chain_toolong = try a.asBe32(),
        else => {},
    };
    return out;
}

/// Decode the single `IPCTNL_MSG_CT_GET_STATS` answer.
pub fn decodeGlobalStats(payload: []const u8) DecodeError!GlobalStats {
    const hdr = try wire.parseNfgenmsg(payload);
    var out: GlobalStats = .{};
    var it = hdr.attrIterator();
    while (try it.next()) |a| switch (a.type) {
        CTA_STATS_GLOBAL.ENTRIES => out.entries = try a.asBe32(),
        CTA_STATS_GLOBAL.MAX_ENTRIES => out.max_entries = try a.asBe32(),
        else => {},
    };
    return out;
}

/// Decode one expectation-subsystem CPU counter message (`new`, `create`,
/// `delete`; attribute numbers 1..3).
pub fn decodeExpectStats(payload: []const u8) DecodeError!ExpectStats {
    const hdr = try wire.parseNfgenmsg(payload);
    var out: ExpectStats = .{ .cpu = hdr.res_id };
    var it = hdr.attrIterator();
    while (try it.next()) |a| switch (a.type) {
        1 => out.new = try a.asBe32(),
        2 => out.create = try a.asBe32(),
        3 => out.delete = try a.asBe32(),
        else => {},
    };
    return out;
}

/// `IPCTNL_MSG_CT_GET_STATS_CPU` (a dump: one message per CPU).
pub fn buildStatsCpuDump(seq: u32) [codec.header_len + wire.nfgenmsg_len]u8 {
    return bareRequest(msg_ct_get_stats_cpu, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, seq);
}

/// `IPCTNL_MSG_CT_GET_STATS` (not a dump: one message).
pub fn buildStatsGlobal(seq: u32) [codec.header_len + wire.nfgenmsg_len]u8 {
    return bareRequest(msg_ct_get_stats, codec.NLM_F_REQUEST, seq);
}

/// `IPCTNL_MSG_EXP_GET_STATS_CPU` (a dump).
pub fn buildExpectStatsDump(seq: u32) [codec.header_len + wire.nfgenmsg_len]u8 {
    return bareRequest(msg_exp_get_stats_cpu, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, seq);
}

fn bareRequest(ty: u16, flags: u16, seq: u32) [codec.header_len + wire.nfgenmsg_len]u8 {
    const native = builtin.cpu.arch.endian();
    var req: [codec.header_len + wire.nfgenmsg_len]u8 = @splat(0);
    std.mem.writeInt(u32, req[0..4], req.len, native);
    std.mem.writeInt(u16, req[4..6], ty, native);
    std.mem.writeInt(u16, req[6..8], flags, native);
    std.mem.writeInt(u32, req[8..12], seq, native);
    // nfgen_family AF_UNSPEC, version 0, res_id 0.
    return req;
}

// ── expectations ────────────────────────────────────────────────────────────

pub const Name = wire.Name;

/// One expectation — a related connection the kernel is waiting for (FTP data
/// channel, SIP media): `conntrack -L expect`.
pub const Expect = struct {
    family: Family = .unspec,
    /// The flow that created it.
    master: Tuple = .{},
    /// The connection being waited for.
    tuple: Tuple = .{},
    /// Which bits of `tuple` must match.
    mask: Tuple = .{},
    /// Seconds until it expires.
    timeout: ?u32 = null,
    id: ?u32 = null,
    helper: ?Name = null,
    zone: ?u16 = null,
    flags: ?u32 = null,
    class: ?u32 = null,
    fn_name: ?Name = null,
    /// The expectation function name is a `const char *` with no length limit
    /// in the kernel: `fn_name` keeps its first 15 characters and this is set
    /// when the name was longer.
    fn_truncated: bool = false,
    /// `CTA_EXPECT_NAT`, when the kernel sends one.
    nat: ?ExpectNat = null,
};

/// The NAT half of an expectation: `CTA_EXPECT_NAT_DIR` (a big-endian `u32`,
/// the direction) and `CTA_EXPECT_NAT_TUPLE`.
pub const ExpectNat = struct {
    dir: u32 = 0,
    tuple: Tuple = .{},
};

/// Decode one `IPCTNL_MSG_EXP_NEW` message payload (dump record or event).
/// Unknown attributes are skipped, malformed lengths rejected, as for flows.
pub fn decodeExpect(payload: []const u8) DecodeError!Expect {
    const hdr = try wire.parseNfgenmsg(payload);
    var out: Expect = .{ .family = @fromBackingInt(@intCast(hdr.family)) };
    var it = hdr.attrIterator();
    while (try it.next()) |a| switch (a.type) {
        CTA_EXPECT.MASTER => out.master = try wire.decodeTuple(a.data),
        CTA_EXPECT.TUPLE => out.tuple = try wire.decodeTuple(a.data),
        CTA_EXPECT.MASK => out.mask = try wire.decodeTuple(a.data),
        CTA_EXPECT.TIMEOUT => out.timeout = try a.asBe32(),
        CTA_EXPECT.ID => out.id = try a.asBe32(),
        CTA_EXPECT.HELP_NAME => out.helper = try Name.fromAttr(a.data),
        CTA_EXPECT.ZONE => out.zone = try a.asBe16(),
        CTA_EXPECT.FLAGS => out.flags = try a.asBe32(),
        CTA_EXPECT.CLASS => out.class = try a.asBe32(),
        CTA_EXPECT.FN => {
            const p = Name.prefixOf(a.data);
            out.fn_name = p.name;
            out.fn_truncated = p.cut;
        },
        CTA_EXPECT.NAT => {
            var nat: ExpectNat = .{};
            var ni = a.nested();
            while (try ni.next()) |na| switch (na.type) {
                CTA_EXPECT_NAT.DIR => nat.dir = try na.asBe32(),
                CTA_EXPECT_NAT.TUPLE => nat.tuple = try wire.decodeTuple(na.data),
                else => {},
            };
            out.nat = nat;
        },
        else => {},
    };
    return out;
}

/// `IPCTNL_MSG_EXP_GET` + `NLM_F_DUMP`. Caller-controlled content is the
/// family only.
pub fn buildExpectDump(seq: u32, family: Family) [codec.header_len + wire.nfgenmsg_len]u8 {
    var req = bareRequest(msg_exp_get, codec.NLM_F_REQUEST | codec.NLM_F_DUMP, seq);
    req[codec.header_len] = @backingInt(family);
    return req;
}

/// What `buildExpectNew` puts on the wire. `master`, `tuple` and `mask` are
/// mandatory in the kernel (`ctnetlink_new_expect` answers `EINVAL` without
/// any of them); the rest maps 1:1 onto the `CTA_EXPECT_*` attribute of the
/// same name and is omitted when null.
pub const ExpectSpec = struct {
    /// The flow that spawns the expectation; the kernel looks it up
    /// (`ENOENT` → `error.NotFound` when it does not exist) and the new
    /// expectation takes its zone from it.
    master: Tuple,
    /// The connection being waited for.
    tuple: Tuple,
    /// Which bits of `tuple` must match: all-ones where the field has to be
    /// equal, 0 where anything goes (a data channel's source port).
    mask: Tuple,
    /// Seconds until it expires. Without it the kernel takes the helper's
    /// policy timeout.
    timeout: ?u32 = null,
    /// The helper the expectation belongs to: 1..15 bytes, no NUL (the kernel
    /// bound is `NF_CT_HELPER_NAME_LEN - 1`). The kernel looks the name up
    /// and may *load a module* for it (`nfct-helper-<name>`); an unknown one
    /// is `error.NotSupported`. A master with no helper cannot have
    /// expectations at all (`error.NotSupported` too).
    helper: ?[]const u8 = null,
    zone: ?u16 = null,
    /// Expectation class inside the helper's policy.
    class: ?u32 = null,
    /// `NF_CT_EXPECT.*` bits.
    flags: ?u32 = null,
    /// Name of a registered expectation callback (`CTA_EXPECT_FN`), 1.. bytes
    /// without a NUL; the kernel refuses a name nobody registered.
    fn_name: ?[]const u8 = null,
    nat: ?ExpectNat = null,
};

/// What `buildExpectDelete` needs: the tuple of the expectation, optionally
/// its id (a compare-and-delete: the kernel answers `ENOENT` when the found
/// expectation has another id) and its zone.
pub const ExpectKey = struct {
    tuple: Tuple,
    id: ?u32 = null,
    zone: ?u16 = null,
};

/// The family guards every expectation builder shares. The kernel parses the
/// address attributes of a tuple by the *header's* family and checks, as far
/// as it checks at all, only a minimum length — so a v6 tuple under an
/// `AF_INET` header, or an `AF_UNSPEC` one, must be refused here, and so must
/// an ICMP protocol number on the wrong family (the kernel tracks
/// `IPPROTO_ICMP` over IPv4 and `IPPROTO_ICMPV6` over IPv6 only).
fn checkExpectTuple(family: Family, t: Tuple) BuildError!void {
    if (family != .ipv4 and family != .ipv6) return error.AddressFamilyMismatch;
    if (!t.isComplete()) return error.IncompleteTuple;
    if (Family.of(t.src.?) != family or Family.of(t.dst.?) != family) return error.AddressFamilyMismatch;
    const proto = t.proto.?;
    if (proto == wire.IPPROTO.ICMP and family != .ipv4) return error.AddressFamilyMismatch;
    if (proto == wire.IPPROTO.ICMPV6 and family != .ipv6) return error.AddressFamilyMismatch;
    // The kernel parses a tuple by its protocol and answers EINVAL when the
    // protocol's fields are not all there (measured: TCP, UDP, GRE without a
    // port, ICMP without id, type or code; the other port protocols share the
    // kernel's one port parser). Protocols it has no parser for carry none.
    switch (proto) {
        wire.IPPROTO.TCP, wire.IPPROTO.UDP, wire.IPPROTO.UDPLITE, wire.IPPROTO.SCTP, wire.IPPROTO.DCCP, ipproto_gre => if (t.src_port == null or t.dst_port == null) return error.IncompleteTuple,
        wire.IPPROTO.ICMP, wire.IPPROTO.ICMPV6 => if (t.icmp_id == null or t.icmp_type == null or t.icmp_code == null) return error.IncompleteTuple,
        else => {},
    }
}

const ipproto_gre: u8 = 47;

const checkName = wire.checkName;
const appendStrz = wire.appendStrz;

/// `IPCTNL_MSG_EXP_NEW` with `NLM_F_CREATE|NLM_F_EXCL` (what ti-mo and
/// florianl send): create an expectation, `error.Exists` when the kernel has
/// it. Attribute order is ti-mo's: master, tuple, mask, timeout, helper, zone,
/// class, flags, function, NAT.
pub fn buildExpectNew(gpa: std.mem.Allocator, seq: u32, family: Family, spec: ExpectSpec) BuildError![]u8 {
    return buildExpectMsg(gpa, seq, family, spec, codec.NLM_F_REQUEST | codec.NLM_F_ACK |
        codec.NLM_F_EXCL | codec.NLM_F_CREATE);
}

/// `IPCTNL_MSG_EXP_NEW` with neither `NLM_F_EXCL` nor `NLM_F_CREATE`
/// (florianl/go-conntrack's `Update` sends exactly these flags): the kernel
/// looks the expectation up by `spec.tuple` and, when it finds one, changes
/// it in place (`error.NotFound` when there is none). The kernel parses the
/// master, tuple and mask before it looks, so all three are mandatory here
/// as well; the other attributes are those of `buildExpectNew`.
pub fn buildExpectUpdate(gpa: std.mem.Allocator, seq: u32, family: Family, spec: ExpectSpec) BuildError![]u8 {
    return buildExpectMsg(gpa, seq, family, spec, codec.NLM_F_REQUEST | codec.NLM_F_ACK);
}

fn buildExpectMsg(gpa: std.mem.Allocator, seq: u32, family: Family, spec: ExpectSpec, flags: u16) BuildError![]u8 {
    try checkExpectTuple(family, spec.master);
    try checkExpectTuple(family, spec.tuple);
    try checkExpectTuple(family, spec.mask);
    if (spec.nat) |n| try checkExpectTuple(family, n.tuple);
    if (spec.helper) |h| try checkName(h, 15);
    if (spec.fn_name) |f| try checkName(f, std.math.maxInt(u16) - 8);

    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_exp_new, flags, seq, 0);
    try wire.appendNfgenmsg(gpa, &list, family, 0);
    try wire.appendTuple(gpa, &list, CTA_EXPECT.MASTER, spec.master);
    try wire.appendTuple(gpa, &list, CTA_EXPECT.TUPLE, spec.tuple);
    try wire.appendTuple(gpa, &list, CTA_EXPECT.MASK, spec.mask);
    if (spec.timeout) |t| try codec.appendAttrBe32(gpa, &list, CTA_EXPECT.TIMEOUT, t);
    if (spec.helper) |h| try appendStrz(gpa, &list, CTA_EXPECT.HELP_NAME, h);
    if (spec.zone) |z| try codec.appendAttrBe16(gpa, &list, CTA_EXPECT.ZONE, z);
    if (spec.class) |c| try codec.appendAttrBe32(gpa, &list, CTA_EXPECT.CLASS, c);
    if (spec.flags) |f| try codec.appendAttrBe32(gpa, &list, CTA_EXPECT.FLAGS, f);
    if (spec.fn_name) |f| try appendStrz(gpa, &list, CTA_EXPECT.FN, f);
    if (spec.nat) |n| {
        const off = try codec.nestBegin(gpa, &list, codec.NLA_F_NESTED | CTA_EXPECT.NAT);
        try codec.appendAttrBe32(gpa, &list, CTA_EXPECT_NAT.DIR, n.dir);
        try wire.appendTuple(gpa, &list, CTA_EXPECT_NAT.TUPLE, n.tuple);
        try codec.nestEnd(&list, off);
    }
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// `IPCTNL_MSG_EXP_DELETE` for one expectation. **A delete with neither a
/// tuple nor a helper name flushes the whole expectation table** (the
/// kernel's `ctnetlink_del_expect`), so a tuple is mandatory here and
/// flushing is `buildExpectFlush`.
pub fn buildExpectDelete(gpa: std.mem.Allocator, seq: u32, family: Family, key: ExpectKey) BuildError![]u8 {
    try checkExpectTuple(family, key.tuple);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_exp_delete, codec.NLM_F_REQUEST | codec.NLM_F_ACK, seq, 0);
    try wire.appendNfgenmsg(gpa, &list, family, 0);
    try wire.appendTuple(gpa, &list, CTA_EXPECT.TUPLE, key.tuple);
    if (key.id) |id| try codec.appendAttrBe32(gpa, &list, CTA_EXPECT.ID, id);
    if (key.zone) |z| try codec.appendAttrBe16(gpa, &list, CTA_EXPECT.ZONE, z);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// `IPCTNL_MSG_EXP_DELETE` with only `CTA_EXPECT_HELP_NAME`: the kernel drops
/// every expectation whose master's helper has that name, whatever tuple it
/// has (libnetfilter_conntrack's `NFCT_Q_DESTROY` on an expectation with a
/// helper name sends the same). The name is mandatory and 1 to 15 bytes: a
/// delete without it would be a flush. `family` is sent as given; it does not
/// scope the delete.
pub fn buildExpectDeleteByHelper(gpa: std.mem.Allocator, seq: u32, family: Family, name: []const u8) BuildError![]u8 {
    try checkName(name, 15);
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_exp_delete, codec.NLM_F_REQUEST | codec.NLM_F_ACK, seq, 0);
    try wire.appendNfgenmsg(gpa, &list, family, 0);
    try appendStrz(gpa, &list, CTA_EXPECT.HELP_NAME, name);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

/// `IPCTNL_MSG_EXP_DELETE` with no attribute: the kernel drops **every**
/// expectation of the namespace (`conntrack -F expect`). A separate name for
/// the reason `wire.buildFlushRequest` has one. The header family does not
/// scope it in the kernel, but is sent as given.
pub fn buildExpectFlush(seq: u32, family: Family) [codec.header_len + wire.nfgenmsg_len]u8 {
    var req = bareRequest(msg_exp_delete, codec.NLM_F_REQUEST | codec.NLM_F_ACK, seq);
    req[codec.header_len] = @backingInt(family);
    return req;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A message of `ty` with an `nfgenmsg` (`family`, `res_id`) and `attrs`,
/// framed in the host's byte order like a kernel reply.
fn testMessage(gpa: std.mem.Allocator, list: *std.ArrayList(u8), ty: u16, family: Family, res_id: u16, attrs: []const u8) !void {
    const hdr = try codec.appendHeader(gpa, list, ty, 0, 1, 0);
    try wire.appendNfgenmsg(gpa, list, family, res_id);
    try list.appendSlice(gpa, attrs);
    codec.finishHeader(list, hdr);
}

fn firstPayload(buf: []const u8) !codec.Message {
    var it: codec.MessageIterator = .{ .buf = buf };
    return (try it.next()).?;
}

test "buildFlowDump: an unfiltered table dump is byte-identical to buildDumpRequest" {
    inline for (.{ Family.unspec, Family.ipv4, Family.ipv6 }) |fam| {
        const got = buildFlowDump(77, .{ .family = fam });
        const want = wire.buildDumpRequest(77, fam);
        try testing.expectEqualSlices(u8, &want, got.bytes());
    }
}

test "buildFlowDump: kinds select the message type, and every one is a dump" {
    const cases = [_]struct { k: DumpKind, ty: u16 }{
        .{ .k = .table, .ty = 0x0101 },
        .{ .k = .zero_counters, .ty = 0x0103 },
        .{ .k = .dying, .ty = 0x0106 },
        .{ .k = .unconfirmed, .ty = 0x0107 },
    };
    for (cases) |c| {
        const got = buildFlowDump(5, .{ .kind = c.k });
        const m = try firstPayload(got.bytes());
        try testing.expectEqual(c.ty, m.type);
        try testing.expect(m.flags & codec.NLM_F_DUMP == codec.NLM_F_DUMP);
        try testing.expectEqual(@as(u32, 5), m.seq);
    }
}

test "buildFlowDump: the filter attributes are big-endian, mask omitted only for status" {
    const got = buildFlowDump(9, .{
        .family = .ipv4,
        .filter = .{
            .mark = .{ .value = 0x0102_0304, .mask = 0xff00_ff00 },
            .status = .{ .value = IPS_ASSURED },
            .zone = 0x0506,
        },
    });
    const m = try firstPayload(got.bytes());
    const hdr = try wire.parseNfgenmsg(m.payload);
    try testing.expectEqual(@as(u8, 2), hdr.family);
    var it = hdr.attrIterator();
    var seen: u32 = 0;
    while (try it.next()) |a| {
        switch (a.type) {
            CTA.MARK => try testing.expectEqual(@as(u32, 0x0102_0304), try a.asBe32()),
            CTA.MARK_MASK => try testing.expectEqual(@as(u32, 0xff00_ff00), try a.asBe32()),
            CTA.STATUS => try testing.expectEqual(@as(u32, IPS_ASSURED), try a.asBe32()),
            CTA.ZONE => try testing.expectEqual(@as(u16, 0x0506), try a.asBe16()),
            else => return error.UnexpectedAttribute, // no STATUS_MASK without a mask
        }
        seen += 1;
    }
    try testing.expectEqual(@as(u32, 4), seen);
    // The exact bytes of the mark pair, so a host-order write cannot pass.
    var pair: [8]u8 = .{ 0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04 };
    std.mem.writeInt(u16, pair[0..2], 8, builtin.cpu.arch.endian());
    std.mem.writeInt(u16, pair[2..4], CTA.MARK, builtin.cpu.arch.endian());
    try testing.expect(std.mem.find(u8, got.bytes(), &pair) != null);
}

const IPS_ASSURED = wire.IPS.ASSURED;

test "DumpFilter.matches follows the kernel's rules, mark, status, zone" {
    var f: Flow = .{};
    // No filter keeps everything; a missing attribute reads as zero.
    try testing.expect((DumpFilter{}).matches(&f));
    try testing.expect((DumpFilter{ .mark = .{ .value = 0 } }).matches(&f));
    try testing.expect(!(DumpFilter{ .mark = .{ .value = 1 } }).matches(&f));
    try testing.expect((DumpFilter{ .zone = 0 }).matches(&f));
    try testing.expect(!(DumpFilter{ .zone = 3 }).matches(&f));

    f.mark = 0x1234;
    f.status = IPS_ASSURED | wire.IPS.CONFIRMED;
    f.zone = 7;
    // Masked mark, exact mark (default mask), a value with bits outside its mask never matches.
    try testing.expect((DumpFilter{ .mark = .{ .value = 0x1200, .mask = 0xff00 } }).matches(&f));
    try testing.expect((DumpFilter{ .mark = .{ .value = 0x1234 } }).matches(&f));
    try testing.expect(!(DumpFilter{ .mark = .{ .value = 0x1234, .mask = 0xff00 } }).matches(&f));
    try testing.expect(!(DumpFilter{ .mark = .{ .value = 0x1235 } }).matches(&f));
    // Status: bare value = all bits set; explicit mask = those bits equal the value.
    try testing.expect((DumpFilter{ .status = .{ .value = IPS_ASSURED } }).matches(&f));
    try testing.expect(!(DumpFilter{ .status = .{ .value = IPS_ASSURED | wire.IPS.SEEN_REPLY } }).matches(&f));
    try testing.expect((DumpFilter{ .status = .{ .value = 0, .mask = wire.IPS.SEEN_REPLY } }).matches(&f));
    try testing.expect(!(DumpFilter{ .status = .{ .value = 0, .mask = IPS_ASSURED } }).matches(&f));
    // All three at once.
    try testing.expect((DumpFilter{ .mark = .{ .value = 0x1234 }, .status = .{ .value = IPS_ASSURED }, .zone = 7 }).matches(&f));
    try testing.expect(!(DumpFilter{ .mark = .{ .value = 0x1234 }, .status = .{ .value = IPS_ASSURED }, .zone = 8 }).matches(&f));
}

test "decodeCpuStats: res_id is the CPU, every counter is big-endian" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    // Distinct, asymmetric values: a host-order read of any of them differs.
    const vals = [_]struct { t: u16, v: u32 }{
        .{ .t = CTA_STATS.SEARCHED, .v = 0x01020304 },
        .{ .t = CTA_STATS.FOUND, .v = 0x11121314 },
        .{ .t = CTA_STATS.NEW, .v = 0x21222324 },
        .{ .t = CTA_STATS.INVALID, .v = 0x31323334 },
        .{ .t = CTA_STATS.IGNORE, .v = 0x41424344 },
        .{ .t = CTA_STATS.DELETE, .v = 0x51525354 },
        .{ .t = CTA_STATS.DELETE_LIST, .v = 0x61626364 },
        .{ .t = CTA_STATS.INSERT, .v = 0x71727374 },
        .{ .t = CTA_STATS.INSERT_FAILED, .v = 0x81828384 },
        .{ .t = CTA_STATS.DROP, .v = 0x91929394 },
        .{ .t = CTA_STATS.EARLY_DROP, .v = 0xa1a2a3a4 },
        .{ .t = CTA_STATS.ERROR, .v = 0xb1b2b3b4 },
        .{ .t = CTA_STATS.SEARCH_RESTART, .v = 0xc1c2c3c4 },
        .{ .t = CTA_STATS.CLASH_RESOLVE, .v = 0xd1d2d3d4 },
        .{ .t = CTA_STATS.CHAIN_TOOLONG, .v = 0xe1e2e3e4 },
        .{ .t = 99, .v = 5 }, // unknown: skipped
    };
    for (vals) |v| try codec.appendAttrBe32(gpa, &attrs, v.t, v.v);
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try testMessage(gpa, &msg, msg_ct_get_stats_cpu, .unspec, 0x0203, attrs.items);
    const m = try firstPayload(msg.items);
    const s = try decodeCpuStats(m.payload);
    try testing.expectEqual(@as(u16, 0x0203), s.cpu);
    try testing.expectEqual(@as(u32, 0x01020304), s.searched);
    try testing.expectEqual(@as(u32, 0x11121314), s.found);
    try testing.expectEqual(@as(u32, 0x21222324), s.new);
    try testing.expectEqual(@as(u32, 0x31323334), s.invalid);
    try testing.expectEqual(@as(u32, 0x41424344), s.ignore);
    try testing.expectEqual(@as(u32, 0x51525354), s.delete);
    try testing.expectEqual(@as(u32, 0x61626364), s.delete_list);
    try testing.expectEqual(@as(u32, 0x71727374), s.insert);
    try testing.expectEqual(@as(u32, 0x81828384), s.insert_failed);
    try testing.expectEqual(@as(u32, 0x91929394), s.drop);
    try testing.expectEqual(@as(u32, 0xa1a2a3a4), s.early_drop);
    try testing.expectEqual(@as(u32, 0xb1b2b3b4), s.errors);
    try testing.expectEqual(@as(u32, 0xc1c2c3c4), s.search_restart);
    try testing.expectEqual(@as(u32, 0xd1d2d3d4), s.clash_resolve);
    try testing.expectEqual(@as(u32, 0xe1e2e3e4), s.chain_toolong);
}

test "decodeCpuStats / decodeGlobalStats: a wrong-sized counter is BadLength, a short header Truncated" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrBe16(gpa, &attrs, CTA_STATS.FOUND, 1);
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try testMessage(gpa, &msg, msg_ct_get_stats_cpu, .unspec, 0, attrs.items);
    const m = try firstPayload(msg.items);
    try testing.expectError(error.BadLength, decodeCpuStats(m.payload));
    attrs.clearRetainingCapacity();
    try codec.appendAttrBe16(gpa, &attrs, CTA_STATS_GLOBAL.ENTRIES, 1);
    msg.clearRetainingCapacity();
    try testMessage(gpa, &msg, msg_ct_get_stats, .unspec, 0, attrs.items);
    try testing.expectError(error.BadLength, decodeGlobalStats((try firstPayload(msg.items)).payload));
    try testing.expectError(error.Truncated, decodeCpuStats(&.{ 0, 0 }));
    try testing.expectError(error.Truncated, decodeGlobalStats(&.{}));
}

test "decodeGlobalStats: entries and max_entries, big-endian" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrBe32(gpa, &attrs, CTA_STATS_GLOBAL.ENTRIES, 0x0000_1234);
    try codec.appendAttrBe32(gpa, &attrs, CTA_STATS_GLOBAL.MAX_ENTRIES, 0x0004_0000);
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try testMessage(gpa, &msg, msg_ct_get_stats, .unspec, 0, attrs.items);
    const m = try firstPayload(msg.items);
    const g = try decodeGlobalStats(m.payload);
    try testing.expectEqual(@as(u32, 0x1234), g.entries);
    try testing.expectEqual(@as(u32, 0x40000), g.max_entries);
}

test "decodeExpectStats: three counters and the CPU" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrBe32(gpa, &attrs, 1, 0x0a0b0c0d);
    try codec.appendAttrBe32(gpa, &attrs, 2, 0x1a1b1c1d);
    try codec.appendAttrBe32(gpa, &attrs, 3, 0x2a2b2c2d);
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try testMessage(gpa, &msg, msg_exp_get_stats_cpu, .unspec, 5, attrs.items);
    const s = try decodeExpectStats((try firstPayload(msg.items)).payload);
    try testing.expectEqual(@as(u16, 5), s.cpu);
    try testing.expectEqual(@as(u32, 0x0a0b0c0d), s.new);
    try testing.expectEqual(@as(u32, 0x1a1b1c1d), s.create);
    try testing.expectEqual(@as(u32, 0x2a2b2c2d), s.delete);
}

test "stats and expectation dump requests: type, flags, family" {
    const cases = [_]struct { req: [20]u8, ty: u16, dump: bool }{
        .{ .req = buildStatsCpuDump(3), .ty = 0x0104, .dump = true },
        .{ .req = buildStatsGlobal(3), .ty = 0x0105, .dump = false },
        .{ .req = buildExpectStatsDump(3), .ty = 0x0203, .dump = true },
        .{ .req = buildExpectDump(3, .ipv6), .ty = 0x0201, .dump = true },
    };
    for (cases) |c| {
        const m = try firstPayload(&c.req);
        try testing.expectEqual(c.ty, m.type);
        try testing.expectEqual(c.dump, m.flags & codec.NLM_F_DUMP == codec.NLM_F_DUMP);
        try testing.expect(m.flags & codec.NLM_F_REQUEST != 0);
    }
    try testing.expectEqual(@as(u8, 10), buildExpectDump(3, .ipv6)[codec.header_len]);
}

fn tupleNest(gpa: std.mem.Allocator, list: *std.ArrayList(u8), ty: u16, t: Tuple) !void {
    try wire.appendTuple(gpa, list, ty, t);
}

test "decodeExpect: master, tuple, mask and the scalars" {
    const gpa = testing.allocator;
    const master: Tuple = .{ .src = .{ .v4 = .{ 10, 0, 0, 1 } }, .dst = .{ .v4 = .{ 10, 0, 0, 2 } }, .proto = wire.IPPROTO.TCP, .src_port = 40000, .dst_port = 21 };
    const want: Tuple = .{ .src = .{ .v4 = .{ 10, 0, 0, 2 } }, .dst = .{ .v4 = .{ 10, 0, 0, 1 } }, .proto = wire.IPPROTO.TCP, .src_port = 0, .dst_port = 20000 };
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try tupleNest(gpa, &attrs, CTA_EXPECT.MASTER, master);
    try tupleNest(gpa, &attrs, CTA_EXPECT.TUPLE, want);
    try tupleNest(gpa, &attrs, CTA_EXPECT.MASK, want);
    try codec.appendAttrBe32(gpa, &attrs, CTA_EXPECT.TIMEOUT, 0x0102_0304);
    try codec.appendAttrBe32(gpa, &attrs, CTA_EXPECT.ID, 0x0a0b_0c0d);
    try codec.appendAttr(gpa, &attrs, CTA_EXPECT.HELP_NAME, "ftp\x00");
    try codec.appendAttrBe16(gpa, &attrs, CTA_EXPECT.ZONE, 0x0506);
    try codec.appendAttrBe32(gpa, &attrs, CTA_EXPECT.FLAGS, 0x1122_3344);
    try codec.appendAttrBe32(gpa, &attrs, CTA_EXPECT.CLASS, 0x5566_7788);
    try codec.appendAttr(gpa, &attrs, CTA_EXPECT.FN, "nf_nat_ftp\x00");
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try testMessage(gpa, &msg, msg_exp_new, .ipv4, 0, attrs.items);
    const e = try decodeExpect((try firstPayload(msg.items)).payload);
    try testing.expectEqual(Family.ipv4, e.family);
    try testing.expectEqual(@as(?u16, 40000), e.master.src_port);
    try testing.expectEqual(@as(?u16, 20000), e.tuple.dst_port);
    try testing.expectEqual(@as(?u16, 20000), e.mask.dst_port);
    try testing.expectEqual(@as(?u32, 0x01020304), e.timeout);
    try testing.expectEqual(@as(?u32, 0x0a0b0c0d), e.id);
    try testing.expectEqualStrings("ftp", e.helper.?.slice());
    try testing.expectEqual(@as(?u16, 0x0506), e.zone);
    try testing.expectEqual(@as(?u32, 0x11223344), e.flags);
    try testing.expectEqual(@as(?u32, 0x55667788), e.class);
    try testing.expectEqualStrings("nf_nat_ftp", e.fn_name.?.slice());
}

test "decodeExpect: hostile names, lengths and truncations are errors, never a panic" {
    const gpa = testing.allocator;
    // A 16-byte name with no NUL, and a 40-byte one: both over the limit.
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttr(gpa, &attrs, CTA_EXPECT.HELP_NAME, "0123456789abcdef");
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try testMessage(gpa, &msg, msg_exp_new, .ipv4, 0, attrs.items);
    try testing.expectError(error.BadLength, decodeExpect((try firstPayload(msg.items)).payload));
    // 15 characters without a NUL is the longest legal unterminated name.
    try testing.expectEqualStrings("0123456789abcde", (try Name.fromAttr("0123456789abcde")).slice());
    try testing.expectEqual(@as(usize, 0), (try Name.fromAttr("")).slice().len);
    // A NUL ends the name; what follows it is ignored.
    try testing.expectEqualStrings("ab", (try Name.fromAttr("ab\x00cdefghijklmnopqrstuvwxyz")).slice());
    // Wrong-sized scalar.
    attrs.clearRetainingCapacity();
    try codec.appendAttrBe16(gpa, &attrs, CTA_EXPECT.TIMEOUT, 1);
    msg.clearRetainingCapacity();
    try testMessage(gpa, &msg, msg_exp_new, .ipv4, 0, attrs.items);
    try testing.expectError(error.BadLength, decodeExpect((try firstPayload(msg.items)).payload));
    // Every truncation of a good message is an error or a value.
    attrs.clearRetainingCapacity();
    try codec.appendAttrBe32(gpa, &attrs, CTA_EXPECT.TIMEOUT, 9);
    try codec.appendAttr(gpa, &attrs, CTA_EXPECT.HELP_NAME, "sip\x00");
    msg.clearRetainingCapacity();
    try testMessage(gpa, &msg, msg_exp_new, .ipv4, 0, attrs.items);
    const p = (try firstPayload(msg.items)).payload;
    var cut: usize = 0;
    while (cut <= p.len) : (cut += 1) _ = decodeExpect(p[0..cut]) catch {};
}

// ── whole-module mutation: survivors of the first run ────────────

test "DumpFilter.matches: a flow without a status never matches a status filter" {
    const flt: DumpFilter = .{ .status = .{ .value = 2 } };
    try testing.expect(!flt.matches(&Flow{}));
    try testing.expect(flt.matches(&Flow{ .status = 2 }));
}

test "buildFlowDump: a zone filter pads to 4 bytes; a status filter with a mask sends STATUS then STATUS_MASK" {
    const native = builtin.cpu.arch.endian();
    const z = buildFlowDump(5, .{ .filter = .{ .zone = 7 } });
    try testing.expectEqual(@as(usize, codec.header_len + wire.nfgenmsg_len + 8), z.bytes().len);
    try testing.expectEqual(@as(u32, @intCast(z.bytes().len)), std.mem.readInt(u32, z.bytes()[0..4], native));
    const s = buildFlowDump(5, .{ .filter = .{ .status = .{ .value = 0x8, .mask = 0xc } } });
    var it: codec.AttrIterator = .{ .buf = s.bytes()[codec.header_len + wire.nfgenmsg_len ..] };
    const a = (try it.next()).?;
    try testing.expectEqual(CTA.STATUS, a.type);
    try testing.expectEqual(@as(u32, 0x8), try a.asBe32());
    const b = (try it.next()).?;
    try testing.expectEqual(CTA.STATUS_MASK, b.type);
    try testing.expectEqual(@as(u32, 0xc), try b.asBe32());
    try testing.expect((try it.next()) == null);
}

test "the fixed stats and expectation requests carry the sequence number" {
    const native = builtin.cpu.arch.endian();
    try testing.expectEqual(@as(u32, 77), std.mem.readInt(u32, buildStatsCpuDump(77)[8..12], native));
    try testing.expectEqual(@as(u32, 78), std.mem.readInt(u32, buildStatsGlobal(78)[8..12], native));
    try testing.expectEqual(@as(u32, 79), std.mem.readInt(u32, buildExpectStatsDump(79)[8..12], native));
}

test "decodeExpect: fn_truncated says whether the expectation function name was cut" {
    const gpa = testing.allocator;
    inline for (.{ .{ "short\x00", false, 5 }, .{ "aaaaaaaaaaaaaaaaaaaa\x00", true, 15 } }) |c| {
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try wire.appendNfgenmsg(gpa, &list, .ipv4, 0);
        try codec.appendAttr(gpa, &list, CTA_EXPECT.FN, c[0]);
        const e = try decodeExpect(list.items);
        try testing.expectEqual(@as(bool, c[1]), e.fn_truncated);
        try testing.expectEqual(@as(usize, c[2]), e.fn_name.?.slice().len);
    }
}

// Frames sent by foreign libraries, captured with `strace -x` inside
// `unshare -rn` (kernel 7.0, x86_64) and rewritten with `nlmsg_seq` and
// `nlmsg_pid` 0 and `res_id` 0. ti-mo/conntrack v0.6.0 `CreateExpect`
// (MIT) and florianl/go-conntrack v0.7.0 `Create`/`Delete` on
// `Expected` (MIT) were driven with the values the tests use below.
const timo_new_no_helper = "\xb8\x00\x00\x00\x00\x02\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x34\x00\x01\x80" ++ "\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00\x05\x06\x07\x08\x1c\x00\x02\x80" ++ "\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\xa4\x10\x00\x00\x06\x00\x03\x00\x00\x15\x00\x00" ++ "\x34\x00\x02\x80\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00\x05\x06\x07\x08" ++ "\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00" ++ "\x75\x30\x00\x00\x34\x00\x03\x80\x14\x00\x01\x80\x08\x00\x01\x00\xff\xff\xff\xff\x08\x00\x02\x00" ++ "\xff\xff\xff\xff\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00" ++ "\x06\x00\x03\x00\xff\xff\x00\x00\x08\x00\x04\x00\x00\x00\x01\x2c";
const timo_new_helper_ftp = "\xc0\x00\x00\x00\x00\x02\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x34\x00\x01\x80" ++ "\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00\x05\x06\x07\x08\x1c\x00\x02\x80" ++ "\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\xa4\x10\x00\x00\x06\x00\x03\x00\x00\x15\x00\x00" ++ "\x34\x00\x02\x80\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00\x05\x06\x07\x08" ++ "\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00" ++ "\x75\x30\x00\x00\x34\x00\x03\x80\x14\x00\x01\x80\x08\x00\x01\x00\xff\xff\xff\xff\x08\x00\x02\x00" ++ "\xff\xff\xff\xff\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00" ++ "\x06\x00\x03\x00\xff\xff\x00\x00\x08\x00\x04\x00\x00\x00\x01\x2c\x07\x00\x06\x00\x66\x74\x70\x00";
const florianl_new_full = "\x28\x01\x00\x00\x00\x02\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x34\x00\x01\x80" ++ "\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00\x05\x06\x07\x08\x1c\x00\x02\x80" ++ "\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\xa4\x10\x00\x00\x06\x00\x03\x00\x00\x15\x00\x00" ++ "\x34\x00\x03\x80\x14\x00\x01\x80\x08\x00\x01\x00\xff\xff\xff\xff\x08\x00\x02\x00\xff\xff\xff\xff" ++ "\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00" ++ "\xff\xff\x00\x00\x34\x00\x02\x80\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00" ++ "\x05\x06\x07\x08\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00" ++ "\x06\x00\x03\x00\x75\x30\x00\x00\x08\x00\x08\x00\x00\x00\x00\x04\x08\x00\x09\x00\x00\x00\x00\x02" ++ "\x08\x00\x04\x00\x00\x00\x01\x2c\x06\x00\x07\x00\x00\x07\x00\x00\x0b\x00\x06\x00\x7a\x7a\x6c\x69" ++ "\x76\x65\x00\x00\x09\x00\x0b\x00\x7a\x7a\x66\x6e\x00\x00\x00\x00\x40\x00\x0a\x80\x08\x00\x01\x00" ++ "\x00\x00\x00\x01\x34\x00\x02\x80\x14\x00\x01\x80\x08\x00\x01\x00\x09\x09\x09\x09\x08\x00\x02\x00" ++ "\x05\x06\x07\x08\x1c\x00\x02\x80\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x04\xd2\x00\x00" ++ "\x06\x00\x03\x00\x75\x30\x00\x00";
const florianl_delete = "\x58\x00\x00\x00\x02\x02\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x34\x00\x02\x80" ++ "\x14\x00\x01\x80\x08\x00\x01\x00\x01\x02\x03\x04\x08\x00\x02\x00\x05\x06\x07\x08\x1c\x00\x02\x80" ++ "\x05\x00\x01\x00\x06\x00\x00\x00\x06\x00\x02\x00\x00\x00\x00\x00\x06\x00\x03\x00\x75\x30\x00\x00" ++ "\x08\x00\x05\x00\x01\x02\x03\x04\x06\x00\x07\x00\x00\x07\x00\x00";
const florianl_flush = "\x14\x00\x00\x00\x02\x02\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00";
// Captured from florianl/go-conntrack v0.7.0 `Delete(Expected, Con{Exp: {HelperName}})` (MIT)
// with `nlmon` in `unshare -rn` (kernel 7.0); `nlmsg_seq`, `nlmsg_pid` and `res_id` rewritten to 0.
const florianl_delete_helper_ftp = "\x1c\x00\x00\x00\x02\x02\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x08\x00\x06\x00" ++ "\x66\x74\x70\x00";
const florianl_delete_helper_15 = "\x28\x00\x00\x00\x02\x02\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x14\x00\x06\x00" ++ "\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\x61\x62\x63\x64\x65\x00";

fn tcpTuple(src: [4]u8, dst: [4]u8, sp: u16, dp: u16) Tuple {
    return .{ .src = .{ .v4 = src }, .dst = .{ .v4 = dst }, .proto = wire.IPPROTO.TCP, .src_port = sp, .dst_port = dp };
}

const test_master = tcpTuple(.{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 42000, 21);
const test_tuple = tcpTuple(.{ 1, 2, 3, 4 }, .{ 5, 6, 7, 8 }, 0, 30000);
const test_mask = tcpTuple(.{ 255, 255, 255, 255 }, .{ 255, 255, 255, 255 }, 0, 65535);

test "buildExpectNew: byte-identical to ti-mo's frame (no helper name)" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest; // the frames are little-endian captures
    const got = try buildExpectNew(testing.allocator, 0, .ipv4, .{
        .master = test_master,
        .tuple = test_tuple,
        .mask = test_mask,
        .timeout = 300,
    });
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, timo_new_no_helper, got);
}

test "buildExpectNew: the helper name carries its NUL (ti-mo's frame differs in exactly that)" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const got = try buildExpectNew(testing.allocator, 0, .ipv4, .{
        .master = test_master,
        .tuple = test_tuple,
        .mask = test_mask,
        .timeout = 300,
        .helper = "ftp",
    });
    defer testing.allocator.free(got);
    // ti-mo sends nla_len = 7 ("ftp" with no NUL); the kernel's policy for
    // CTA_EXPECT_HELP_NAME (NLA_NUL_STRING) answers that with EINVAL (measured
    // live, see the live test). Ours is 8, the pad byte already being zero.
    var want: [timo_new_helper_ftp.len]u8 = timo_new_helper_ftp.*;
    const name_attr = want.len - 8;
    try testing.expectEqual(@as(u8, 7), want[name_attr]);
    want[name_attr] = 8;
    try testing.expectEqualSlices(u8, &want, got);
}

/// The attributes of a frame's payload as (raw type, data), sorted by type:
/// the attribute order is a sender's choice, the set is not.
fn attrSet(gpa: std.mem.Allocator, frame: []const u8) ![]codec.Attr {
    var list: std.ArrayList(codec.Attr) = .empty;
    errdefer list.deinit(gpa);
    var it: codec.AttrIterator = .{ .buf = frame[codec.header_len + wire.nfgenmsg_len ..] };
    while (try it.next()) |a| try list.append(gpa, a);
    std.mem.sort(codec.Attr, list.items, {}, struct {
        fn lt(_: void, a: codec.Attr, b: codec.Attr) bool {
            return a.type < b.type;
        }
    }.lt);
    return list.toOwnedSlice(gpa);
}

fn expectSameAttrs(want_frame: []const u8, got_frame: []const u8) !void {
    const gpa = testing.allocator;
    const w = try attrSet(gpa, want_frame);
    defer gpa.free(w);
    const g = try attrSet(gpa, got_frame);
    defer gpa.free(g);
    try testing.expectEqual(w.len, g.len);
    for (w, g) |a, b| {
        try testing.expectEqual(a.raw_type, b.raw_type);
        try testing.expectEqualSlices(u8, a.data, b.data);
    }
}

const full_spec: ExpectSpec = .{
    .master = test_master,
    .tuple = test_tuple,
    .mask = test_mask,
    .timeout = 300,
    .helper = "zzlive",
    .zone = 7,
    .class = 2,
    .flags = NF_CT_EXPECT.USERSPACE,
    .fn_name = "zzfn",
    .nat = .{ .dir = 1, .tuple = tcpTuple(.{ 9, 9, 9, 9 }, .{ 5, 6, 7, 8 }, 1234, 30000) },
};

test "buildExpectNew: every attribute equals florianl/go-conntrack's, NAT nest included" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const got = try buildExpectNew(testing.allocator, 0, .ipv4, full_spec);
    defer testing.allocator.free(got);
    try expectSameAttrs(florianl_new_full, got);
    // Header fields: type, flags (REQUEST|ACK|EXCL|CREATE).
    try testing.expectEqualSlices(u8, florianl_new_full[4..8], got[4..8]);
}

test "decodeExpect reads florianl's frame: NAT, helper, function, class, flags, zone" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const e = try decodeExpect(florianl_new_full[codec.header_len..]);
    try testing.expectEqual(Family.ipv4, e.family);
    try testing.expectEqual(@as(?u32, 300), e.timeout);
    try testing.expectEqualStrings("zzlive", e.helper.?.slice());
    try testing.expectEqualStrings("zzfn", e.fn_name.?.slice());
    try testing.expectEqual(@as(?u16, 7), e.zone);
    try testing.expectEqual(@as(?u32, 2), e.class);
    try testing.expectEqual(@as(?u32, 4), e.flags);
    try testing.expectEqual(@as(u32, 1), e.nat.?.dir);
    try testing.expect(e.nat.?.tuple.src.?.eql(.{ .v4 = .{ 9, 9, 9, 9 } }));
    try testing.expectEqual(@as(?u16, 1234), e.nat.?.tuple.src_port);
    try testing.expectEqual(@as(?u16, 30000), e.nat.?.tuple.dst_port);
    try testing.expectEqual(@as(?u16, 21), e.master.dst_port);
    try testing.expectEqual(@as(?u16, 65535), e.mask.dst_port);
}

test "buildExpectDelete and buildExpectFlush: byte-identical to florianl/go-conntrack's frames" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const del = try buildExpectDelete(testing.allocator, 0, .ipv4, .{ .tuple = test_tuple, .id = 0x01020304, .zone = 7 });
    defer testing.allocator.free(del);
    try testing.expectEqualSlices(u8, florianl_delete, del);
    const flush = buildExpectFlush(0, .ipv4);
    try testing.expectEqualSlices(u8, florianl_flush, &flush);
}

test "buildExpectDeleteByHelper: byte-identical to florianl/go-conntrack's frames" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const ftp = try buildExpectDeleteByHelper(testing.allocator, 0, .ipv4, "ftp");
    defer testing.allocator.free(ftp);
    try testing.expectEqualSlices(u8, florianl_delete_helper_ftp, ftp);
    const long = try buildExpectDeleteByHelper(testing.allocator, 0, .ipv4, "0123456789abcde");
    defer testing.allocator.free(long);
    try testing.expectEqualSlices(u8, florianl_delete_helper_15, long);
}

test "buildExpectDeleteByHelper never turns into a flush: no name, no frame" {
    const gpa = testing.allocator;
    // An empty delete is `buildExpectFlush`'s frame; these must never get that far.
    try testing.expectError(error.InvalidName, buildExpectDeleteByHelper(gpa, 0, .ipv4, ""));
    try testing.expectError(error.InvalidName, buildExpectDeleteByHelper(gpa, 0, .ipv4, "0123456789abcdef"));
    try testing.expectError(error.InvalidName, buildExpectDeleteByHelper(gpa, 0, .ipv4, "ft\x00p"));
}

test "buildExpectUpdate: ti-mo's create frame with the flags of an update" {
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    // No tool that could be run here sends an expectation update
    // (`conntrack -U expect` is refused by conntrack-tools itself,
    // florianl's `Update` takes flows only). The attributes are the create
    // frame's, which ti-mo's capture proves; the flags are
    // `NLM_F_REQUEST|NLM_F_ACK`, what florianl's `Update` sends for a flow;
    // the kernel's answer to this frame is in the live test.
    const got = try buildExpectUpdate(testing.allocator, 0, .ipv4, .{
        .master = test_master,
        .tuple = test_tuple,
        .mask = test_mask,
        .timeout = 300,
    });
    defer testing.allocator.free(got);
    var want: [timo_new_no_helper.len]u8 = timo_new_no_helper.*;
    try testing.expectEqual(@as(u16, 0x0605), std.mem.readInt(u16, want[6..8], .little));
    std.mem.writeInt(u16, want[6..8], 0x0005, .little);
    try testing.expectEqualSlices(u8, &want, got);
    // The same validation as a create.
    const bad: Tuple = .{ .src = .{ .v6 = @splat(1) }, .dst = .{ .v6 = @splat(2) }, .proto = wire.IPPROTO.TCP, .src_port = 1, .dst_port = 2 };
    try testing.expectError(error.AddressFamilyMismatch, buildExpectUpdate(testing.allocator, 0, .ipv4, .{ .master = test_master, .tuple = bad, .mask = test_mask }));
    try testing.expectError(error.InvalidName, buildExpectUpdate(testing.allocator, 0, .ipv4, .{ .master = test_master, .tuple = test_tuple, .mask = test_mask, .helper = "" }));
}

test "buildExpectNew and buildExpectDelete refuse what the kernel would take silently" {
    const gpa = testing.allocator;
    const v6: Tuple = .{
        .src = .{ .v6 = @splat(1) },
        .dst = .{ .v6 = @splat(2) },
        .proto = wire.IPPROTO.TCP,
        .src_port = 1,
        .dst_port = 2,
    };
    const icmp4: Tuple = .{ .src = .{ .v4 = @splat(1) }, .dst = .{ .v4 = @splat(2) }, .proto = wire.IPPROTO.ICMP, .icmp_id = 1, .icmp_type = 8, .icmp_code = 0 };
    const icmp6: Tuple = .{ .src = .{ .v6 = @splat(1) }, .dst = .{ .v6 = @splat(2) }, .proto = wire.IPPROTO.ICMPV6, .icmp_id = 1, .icmp_type = 128, .icmp_code = 0 };
    const mixed: Tuple = .{ .src = .{ .v4 = @splat(1) }, .dst = .{ .v6 = @splat(2) }, .proto = wire.IPPROTO.TCP };
    var base: ExpectSpec = .{ .master = test_master, .tuple = test_tuple, .mask = test_mask };

    // A v6 tuple under an AF_INET header, and the reverse, in each of the four tuple slots.
    inline for (.{ "master", "tuple", "mask" }) |slot| {
        var s = base;
        @field(s, slot) = v6;
        try testing.expectError(error.AddressFamilyMismatch, buildExpectNew(gpa, 0, .ipv4, s));
    }
    {
        var s = base;
        s.nat = .{ .tuple = v6 };
        try testing.expectError(error.AddressFamilyMismatch, buildExpectNew(gpa, 0, .ipv4, s));
        s.nat = .{ .tuple = test_tuple };
        try testing.expectError(error.AddressFamilyMismatch, buildExpectNew(gpa, 0, .ipv6, .{ .master = v6, .tuple = v6, .mask = v6, .nat = s.nat }));
    }
    // AF_UNSPEC and unknown families say nothing about the addresses.
    try testing.expectError(error.AddressFamilyMismatch, buildExpectNew(gpa, 0, .unspec, base));
    try testing.expectError(error.AddressFamilyMismatch, buildExpectNew(gpa, 0, @fromBackingInt(3), base));
    try testing.expectError(error.AddressFamilyMismatch, buildExpectDelete(gpa, 0, .unspec, .{ .tuple = test_tuple }));
    try testing.expectError(error.AddressFamilyMismatch, buildExpectDelete(gpa, 0, .ipv6, .{ .tuple = test_tuple }));
    // A tuple whose own two addresses disagree.
    base.tuple = mixed;
    try testing.expectError(error.AddressFamilyMismatch, buildExpectNew(gpa, 0, .ipv4, base));
    // The ICMP protocol numbers belong to one family each.
    try testing.expectError(error.AddressFamilyMismatch, buildExpectDelete(gpa, 0, .ipv6, .{ .tuple = .{ .src = .{ .v6 = @splat(1) }, .dst = .{ .v6 = @splat(2) }, .proto = wire.IPPROTO.ICMP, .icmp_id = 1, .icmp_type = 8, .icmp_code = 0 } }));
    try testing.expectError(error.AddressFamilyMismatch, buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = .{ .src = .{ .v4 = @splat(1) }, .dst = .{ .v4 = @splat(2) }, .proto = wire.IPPROTO.ICMPV6, .icmp_id = 1, .icmp_type = 128, .icmp_code = 0 } }));
    const ok4 = try buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = icmp4 });
    gpa.free(ok4);
    const ok6 = try buildExpectDelete(gpa, 0, .ipv6, .{ .tuple = icmp6 });
    gpa.free(ok6);
    // The protocol's own fields are mandatory: ports for the port protocols
    // (each of the two, in each slot), id/type/code for ICMP.
    inline for (.{ wire.IPPROTO.TCP, wire.IPPROTO.UDP, wire.IPPROTO.UDPLITE, wire.IPPROTO.SCTP, wire.IPPROTO.DCCP, ipproto_gre }) |proto| {
        var t = test_tuple;
        t.proto = proto;
        gpa.free(try buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = t }));
        t.src_port = null;
        try testing.expectError(error.IncompleteTuple, buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = t }));
        t.src_port = 0;
        t.dst_port = null;
        try testing.expectError(error.IncompleteTuple, buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = t }));
    }
    inline for (.{ "icmp_id", "icmp_type", "icmp_code" }) |field| {
        var t = icmp4;
        @field(t, field) = null;
        try testing.expectError(error.IncompleteTuple, buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = t }));
    }
    var no_ports: ExpectSpec = .{ .master = test_master, .tuple = test_tuple, .mask = test_mask };
    no_ports.mask.dst_port = null;
    try testing.expectError(error.IncompleteTuple, buildExpectNew(gpa, 0, .ipv4, no_ports));
    // A protocol the kernel has no tuple parser for carries no fields.
    var other = test_tuple;
    other.proto = 99;
    other.src_port = null;
    other.dst_port = null;
    gpa.free(try buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = other }));
    // An incomplete tuple (no protocol) is not a key.
    try testing.expectError(error.IncompleteTuple, buildExpectDelete(gpa, 0, .ipv4, .{ .tuple = .{ .src = test_tuple.src, .dst = test_tuple.dst } }));
}

test "buildExpectNew: helper and function names are bounded and NUL-free" {
    const gpa = testing.allocator;
    const base: ExpectSpec = .{ .master = test_master, .tuple = test_tuple, .mask = test_mask };
    inline for (.{ "", "0123456789abcdef", "a\x00b" }) |bad| {
        var s = base;
        s.helper = bad;
        try testing.expectError(error.InvalidName, buildExpectNew(gpa, 0, .ipv4, s));
    }
    var s = base;
    s.helper = "0123456789abcde"; // 15: the kernel's NF_CT_HELPER_NAME_LEN - 1
    gpa.free(try buildExpectNew(gpa, 0, .ipv4, s));
    s.fn_name = "a\x00b";
    try testing.expectError(error.InvalidName, buildExpectNew(gpa, 0, .ipv4, s));
    s.fn_name = "";
    try testing.expectError(error.InvalidName, buildExpectNew(gpa, 0, .ipv4, s));
    const long = try gpa.alloc(u8, 70000);
    defer gpa.free(long);
    @memset(long, 'x');
    s.helper = null;
    s.fn_name = long;
    try testing.expectError(error.InvalidName, buildExpectNew(gpa, 0, .ipv4, s));
}

test "buildExpectNew and buildExpectDelete: either address of a tuple in the wrong family is refused" {
    const gpa = testing.allocator;
    // The kernel parses both addresses by the header's family, so each one is
    // checked on its own, whichever of the two is the odd one out.
    const v6_src: Tuple = .{ .src = .{ .v6 = @splat(1) }, .dst = .{ .v4 = @splat(2) }, .proto = wire.IPPROTO.TCP, .src_port = 1, .dst_port = 2 };
    const v4_src: Tuple = .{ .src = .{ .v4 = @splat(1) }, .dst = .{ .v6 = @splat(2) }, .proto = wire.IPPROTO.TCP, .src_port = 1, .dst_port = 2 };
    const fams = .{ .{ Family.ipv4, v6_src }, .{ Family.ipv4, v4_src }, .{ Family.ipv6, v6_src }, .{ Family.ipv6, v4_src } };
    inline for (fams) |c| {
        try testing.expectError(error.AddressFamilyMismatch, buildExpectDelete(gpa, 0, c[0], .{ .tuple = c[1] }));
    }
}

test "buildExpectNew: a name of up to 65527 bytes fits an attribute, one that cannot is InvalidName" {
    const gpa = testing.allocator;
    // An attribute is a 4-byte header plus the name and its NUL inside a u16
    // length, so a name is valid up to 65530 bytes and certainly invalid from
    // 65531; a 65527-byte one (the module's bound) must build and the first
    // size past what the length field can carry must be InvalidName, not the
    // codec's AttrTooLong.
    const long = try gpa.alloc(u8, 65531);
    defer gpa.free(long);
    @memset(long, 'x');
    var s: ExpectSpec = .{ .master = test_master, .tuple = test_tuple, .mask = test_mask };
    s.fn_name = long[0..65527];
    gpa.free(try buildExpectNew(gpa, 0, .ipv4, s));
    s.fn_name = long[0..65531];
    try testing.expectError(error.InvalidName, buildExpectNew(gpa, 0, .ipv4, s));
}
