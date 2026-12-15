// SPDX-License-Identifier: MIT
//! conntrack — pure-Zig **ctnetlink** client: the real netlink API of the Linux
//! connection tracker (`NETLINK_NETFILTER` / `NFNL_SUBSYS_CTNETLINK`), the one
//! `conntrack -L/-G/-I/-D/-E` speaks. Dump the flow table, look a flow up by
//! tuple, insert, delete, flush, and subscribe to the conntrack event
//! multicast groups — typed, bounds-checked, no libc, no `conntrack`
//! shell-out.
//!
//! The sibling `procnet` module only *reads* `/proc/net/nf_conntrack`, a lossy
//! text view that many kernels no longer build at all
//! (`CONFIG_NF_CONNTRACK_PROCFS=n` — including the host this module was
//! developed on). ctnetlink is the supported interface: richer (counters,
//! zone, mark, id, TCP state, timestamps), writable, and event-driven.
//!
//! ```zig
//! const conntrack = @import("conntrack");
//!
//! var sock = try conntrack.Socket.open(gpa);
//! defer sock.close();
//!
//! const flows = try sock.dump(.unspec);   // every tracked flow
//! defer gpa.free(flows);
//! for (flows) |f| {
//!     if (f.hasStatus(conntrack.IPS.ASSURED)) { … }
//! }
//! ```
//!
//! Wire format, byte-order rules and the typed model live in `wire.zig` and
//! are re-exported here; this file adds the socket, the dump/ACK engines and
//! the event seam.
//!
//! Provenance: clean-room from the kernel UAPI headers plus byte-exact captures
//! of real conntrack-tools ↔ kernel traffic (`goldens.zig` documents the exact
//! capture command). No libnetfilter_conntrack source was consulted. See
//! `/NOTICE`.

const std = @import("std");
const builtin = @import("builtin");

// Skip diagnostics are opt-in: `zig build test` must be silent on
// success (any stderr triggers the build runner's `failed command:`
// line even when the step succeeded), while the skip *count* still
// shows up in the summary regardless. Set ZIG_LIBS_VERBOSE_SKIP to any
// non-empty value to see the reasons. (std.posix.getenv doesn't exist
// in 0.16 — std.testing.environ + Environ.getPosix is the repo's
// existing env-read pattern for tests, see netconf's `envVar`.)
const testkit = @import("testkit");
const verboseSkip = testkit.verboseSkip;
const linux = std.os.linux;
const netlink = @import("netlink");
const codec = netlink.codec;
const native_endian = builtin.cpu.arch.endian();

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Linux ctnetlink (NETLINK_NETFILTER) client — typed conntrack flow dump/get/delete plus event subscription, over `netlink`'s write engine",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "**linux**",
    .targets = .{ .linux64, .linux32 },
    .platform = .linux, // AF_NETLINK raw syscalls — conscious ceiling
    .role = .client,
    .concurrency = .single_owner, // one Socket per thread/loop; blocking I/O
    .model_after = "kernel UAPI linux/netfilter/nfnetlink{,_conntrack}.h + conntrack-tools wire behaviour",
    .deps = .{ "netlink", "netaddr" }, // wire codec / IP address types
};

// ── wire layer re-exports ───────────────────────────────────────────────────

pub const wire = @import("wire.zig");

pub const Flow = wire.Flow;
pub const Tuple = wire.Tuple;
pub const Counters = wire.Counters;
pub const Family = wire.Family;
pub const Direction = wire.Direction;
pub const TcpState = wire.TcpState;
pub const TcpFlags = wire.TcpFlags;
pub const NewSpec = wire.NewSpec;
pub const IPS = wire.IPS;
pub const IPPROTO = wire.IPPROTO;
pub const CTA = wire.CTA;
pub const DecodeError = wire.DecodeError;
pub const BuildError = wire.BuildError;
pub const decodeFlow = wire.decodeFlow;
pub const decodeTuple = wire.decodeTuple;
pub const parseNfgenmsg = wire.parseNfgenmsg;
pub const buildDumpRequest = wire.buildDumpRequest;
pub const buildGetRequest = wire.buildGetRequest;
pub const buildDeleteRequest = wire.buildDeleteRequest;
pub const buildFlushRequest = wire.buildFlushRequest;
pub const buildNewRequest = wire.buildNewRequest;
pub const ext = @import("ext.zig");
pub const DumpKind = ext.DumpKind;
pub const DumpFilter = ext.DumpFilter;
pub const MarkFilter = ext.MarkFilter;
pub const StatusFilter = ext.StatusFilter;
pub const FlowQuery = ext.FlowQuery;
pub const CpuStats = ext.CpuStats;
pub const GlobalStats = ext.GlobalStats;
pub const ExpectStats = ext.ExpectStats;
pub const Expect = ext.Expect;
pub const ExpectSpec = ext.ExpectSpec;
pub const ExpectKey = ext.ExpectKey;
pub const ExpectNat = ext.ExpectNat;
pub const Name = wire.Name;
pub const msg_ct_new = wire.msg_ct_new;
pub const msg_ct_get = wire.msg_ct_get;
pub const msg_ct_delete = wire.msg_ct_delete;

// ── event multicast groups ──────────────────────────────────────────────────

/// `enum nfnetlink_groups` as a **bind mask**: the kernel numbers groups from
/// 1 while `sockaddr_nl.nl_groups` is a bit set, so group *n* is bit *n-1*.
/// Every conntrack group fits in the 32-bit legacy mask.
pub const Group = struct {
    pub const CONNTRACK_NEW: u32 = 1 << 0; // NFNLGRP_CONNTRACK_NEW = 1
    pub const CONNTRACK_UPDATE: u32 = 1 << 1; // = 2
    pub const CONNTRACK_DESTROY: u32 = 1 << 2; // = 3
    pub const CONNTRACK_EXP_NEW: u32 = 1 << 3;
    pub const CONNTRACK_EXP_UPDATE: u32 = 1 << 4;
    pub const CONNTRACK_EXP_DESTROY: u32 = 1 << 5;

    /// The three flow-lifecycle groups — what `conntrack -E` subscribes to.
    pub const all_conntrack: u32 = CONNTRACK_NEW | CONNTRACK_UPDATE | CONNTRACK_DESTROY;
};

/// Which lifecycle transition an event message reports.
pub const EventKind = enum { new, update, destroy };

/// One decoded event.
pub const Event = struct {
    kind: EventKind,
    flow: Flow,
};

// ── errors ──────────────────────────────────────────────────────────────────

pub const OpenError = error{
    OutOfMemory,
    /// Binding to a multicast group needs `CAP_NET_ADMIN` in the namespace.
    AccessDenied,
    /// Kernel without `AF_NETLINK`/`NETLINK_NETFILTER`
    /// (`CONFIG_NETFILTER_NETLINK=n`).
    ProtocolNotSupported,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    SystemResources,
    Unexpected,
};

pub const SendError = error{ SendFailed, AccessDenied, SystemResources };

pub const RecvError = error{
    OutOfMemory,
    RecvFailed,
    /// A reply failed wire-format validation (bounds/length checks).
    MalformedReply,
    /// The kernel dropped messages because the receive buffer was full
    /// (`ENOBUFS`). On an event socket that means events were **lost** and the
    /// caller must re-dump to resynchronise.
    Overrun,
    /// Nothing to read on a non-blocking socket, or the receive timeout
    /// expired (`EAGAIN`).
    WouldBlock,
    /// More datagrams from a non-kernel sender than one receive call tolerates
    /// (`netlink.Socket.recvDatagramStrict`, sweep GZ REV). An error, never
    /// "nothing arrived": do not treat it like `WouldBlock`.
    ForeignDatagramLimit,
    SystemResources,
};

/// Errors of the multi-part dump path. A superset of `netlink.DumpError`, so
/// `netlink.errorFromCode` is reused verbatim.
///
/// `SubsystemUnavailable` is this module's own addition, distinct from
/// `InvalidRequest`: `dump`/`dumpEach` send `buildDumpRequest(seq, family)`,
/// which carries only the `Family` enum and no caller-controlled tuple, so it
/// is well-formed by construction. `nfnetlink_rcv_msg` answers `EINVAL` both
/// when a request is malformed *and* when `NFNL_SUBSYS_CTNETLINK` is simply
/// not registered (stock OpenWRT 25.12.4 ships `nfnetlink.ko` for nf_tables
/// but not `nf_conntrack_netlink` at all) — since this module's own dump
/// request cannot be the former, `EINVAL` here is remapped to the latter. See
/// SPEC.md "EINVAL vs subsystem absent".
pub const DumpError = netlink.DumpError || RecvError || SendError || error{SubsystemUnavailable};

/// Errors of the single-reply paths (get/delete/flush/insert/update). A
/// superset of `netlink.RequestError`, so `netlink.writeErrorFromCode` is
/// reused verbatim: `NotFound` is what an untracked tuple yields, `Exists` an
/// `NLM_F_EXCL` insert of a flow the kernel already knows.
///
/// `TooManyMessages` is this module's own addition (**W2 audit finding,
/// campaign C-06, `conntrack` F6**): `awaitFlow` used to loop on
/// `recvDatagram` until a message matching `(portid, seq)` arrived, with no
/// upper bound — a kernel that answers neither `NLMSG_ERROR` nor
/// `IPCTNL_MSG_CT_NEW` on that sequence spun the caller forever.
///
/// `SubsystemUnavailable` is a second addition, produced **only by `flush`**
/// (see `flushFailure`) for the same well-formed-by-construction reasoning as
/// `DumpError` above — `get`/`delete`/`insert`/`update` carry a caller-supplied
/// `Tuple`/`NewSpec`, so `EINVAL` on those stays genuinely ambiguous with a
/// malformed request (e.g. an insert missing `NewSpec.timeout`) and is left as
/// `InvalidRequest`. See SPEC.md "EINVAL vs subsystem absent".
pub const RequestError = netlink.RequestError || RecvError || SendError || error{ TooManyMessages, SubsystemUnavailable };

/// Everything a write op can fail with: request construction + transport +
/// the kernel's mapped errno.
pub const WriteError = RequestError || BuildError;

const max_dump_attempts = 4; // NLM_F_DUMP_INTR restarts before giving up

/// Ceiling on how many netlink messages `awaitFlow` may consume before
/// giving up. See the sibling `ethtool`/`devlink`/`nl80211` clients'
/// identical constant for the full rationale: the kernel is the only
/// verified sender on this socket (`netlink.Socket.recvDatagramStrict`
/// drops any datagram whose sender pid is not 0), so this is a robustness
/// ceiling against a malfunctioning driver, not an attacker-facing bound.
const max_await_messages: u32 = 65536;

/// Same ceiling, for one pass of the multi-part dump reply (`dumpOver`,
/// `dumpEachOver`). **A1 audit finding**: the `Socket.dump`/`dumpEach` split
/// (`dumpOver`/`dumpEachOver`) carried the old unbounded reply loop forward —
/// unlike its sibling `awaitFlow`, which got `max_await_messages` in the same
/// W2 pass. `DumpError` already inherits `netlink.DumpError`'s
/// `error.TooManyMessages` (so the type signature advertised a bound neither
/// engine could ever produce); this constant is what makes it real. Reset per
/// dump *attempt* — a `NLM_F_DUMP_INTR` restart gets a fresh budget, same as
/// `dumpOver`'s own `max_dump_attempts` already resets the attempt counter's
/// neighbors. Same rationale as `max_await_messages`: a robustness ceiling
/// against a kernel that never sends `NLMSG_DONE`, not an attacker-facing
/// bound (the kernel is the only verified sender on this socket).
const max_dump_messages: u32 = 65536;

/// Ceiling on the payload messages (and so flows) one `dumpOver` attempt may
/// consume (sweep CT-1). `max_dump_messages` counts DATAGRAMS, each up to
/// 16 MiB, and a 20-byte message decodes to a 488-byte `Flow` (256 previously) — without this a
/// kernel that streams records and never sends DONE grows the result by
/// ~12x its input, GBs before the datagram budget fires. 1 Mi flows = 488 MiB (256 MiB previously)
/// worst case; a router's table (`nf_conntrack_max`) is typically 16k-256k.
/// A caller with a bigger table uses `dumpEach`, which is uncapped on records.
/// Exceeding it is `error.TooManyMessages`.
const max_dump_flows: u32 = 1 << 20;

// ── socket ──────────────────────────────────────────────────────────────────

/// A blocking `NETLINK_NETFILTER` socket. One instance per thread/loop; no
/// shared state.
///
/// **After `error.TooManyMessages` treat the socket as dirty unless you know
/// which limit it was, and close it.** The record ceiling and `max_flows` leave
/// it usable (the rest of the dump is read to its DONE first), but the
/// 65536-datagram budget stops in the middle of the kernel's dump, which then
/// answers the next request on that socket with EBUSY; the error is the same,
/// so close and reopen. The same goes for a `dumpEach` visitor that returned an
/// error. A record that fails to decode and `NLM_F_DUMP_INTR` are different:
/// the rest of the dump is read to its DONE first, so the socket stays usable.
///
/// **Transport is the sibling `netlink` module's.** Socket creation and bind,
/// port-id capture, `NETLINK_EXT_ACK`, the sequence counter, the
/// `MSG_PEEK|MSG_TRUNC` buffer-growth loop, the extended-ACK capture and the
/// ACK/error engine all come from `netlink.Socket`, opened on
/// `linux.NETLINK.NETFILTER` via `openProtocolGroups`; the multi-part reply
/// triage is `netlink.classifyDumpMessage`. What stays here is ctnetlink
/// policy only: which request, which reply type, which decoder, which errno
/// mapping, and the event seam.
pub const Socket = struct {
    /// The shared netlink transport, bound to `NETLINK_NETFILTER`.
    nl: netlink.Socket,

    /// Open a request/response socket (no multicast groups).
    pub fn open(gpa: std.mem.Allocator) OpenError!Socket {
        return openWithGroups(gpa, 0);
    }

    /// Open a socket subscribed to conntrack event groups — e.g.
    /// `openEvents(gpa, Group.all_conntrack)`, the `conntrack -E` set. Needs
    /// `CAP_NET_ADMIN` in the network namespace. Request/response ops still
    /// work on the same socket, but then a reply and an event can arrive in
    /// either order; prefer one socket per job.
    pub fn openEvents(gpa: std.mem.Allocator, groups: u32) OpenError!Socket {
        return openWithGroups(gpa, groups);
    }

    fn openWithGroups(gpa: std.mem.Allocator, groups: u32) OpenError!Socket {
        if (comptime builtin.os.tag != .linux)
            @compileError("conntrack.Socket is Linux-only (AF_NETLINK raw syscalls)");
        return .{
            .nl = try netlink.Socket.openProtocolGroups(gpa, linux.NETLINK.NETFILTER, groups),
        };
    }

    pub fn close(self: *Socket) void {
        self.nl.close();
        self.* = undefined;
    }

    /// Next request sequence number (never 0, so a stale reply from an
    /// unbootstrapped state cannot match).
    pub fn nextSeq(self: *Socket) u32 {
        return self.nl.nextSeq();
    }

    /// The kernel's reason for the last failed request, from the extended ACK
    /// (`NLMSGERR_ATTR_MSG`). Empty when the kernel attached none. Valid until
    /// the next request on this socket.
    pub fn lastErrorMessage(self: *const Socket) []const u8 {
        return self.nl.lastErrorMessage();
    }

    /// The raw file descriptor, for poll/epoll integration or `fcntl(O_NONBLOCK)`.
    /// Do not close it — that is `close`'s job.
    pub fn handle(self: *const Socket) i32 {
        return self.nl.handle();
    }

    /// Bound how long a receive may block (`SO_RCVTIMEO`); 0 restores the
    /// default of blocking forever. A timeout surfaces as `error.WouldBlock`.
    pub fn setRecvTimeout(self: *Socket, millis: u32) error{Unexpected}!void {
        return self.nl.setRecvTimeout(millis);
    }

    // ── high-level operations ──────────────────────────────────────────────

    /// Dump the conntrack table (`IPCTNL_MSG_CT_GET` + `NLM_F_DUMP`).
    /// `.unspec` dumps every family; `.ipv4`/`.ipv6` scope it kernel-side.
    /// Needs `CAP_NET_ADMIN` in the network namespace. `Flow` is pointer-free,
    /// so the result is released with a single `gpa.free(flows)`.
    ///
    /// More than `max_dump_flows` (1 Mi) entries is `error.TooManyMessages`
    /// rather than an allocation of that table's size; use `dumpEach` for a
    /// table that big. The 65536-datagram budget applies as well: whichever of
    /// the two limits is reached first wins.
    pub fn dump(self: *Socket, family: Family) DumpError![]Flow {
        return dumpOver(self.nl.gpa, self, family);
    }

    /// Streaming counterpart to `dump` (F4): calls `visit(ctx, &flow)` once
    /// per flow instead of materializing the whole table. See `dumpEachOver`
    /// for the full contract, in particular how an `NLM_F_DUMP_INTR` restart
    /// is handled differently from `dump`'s transparent retry.
    pub fn dumpEach(
        self: *Socket,
        family: Family,
        ctx: ?*anyopaque,
        visit: *const fn (ctx: ?*anyopaque, flow: *const Flow) anyerror!void,
    ) anyerror!void {
        return dumpEachOver(self, family, ctx, visit);
    }

    /// `dump` with a query: which kernel list (`ext.DumpKind`: the table, the
    /// table with counters zeroed, the dying or the unconfirmed flows) and an
    /// optional filter (`ext.DumpFilter`: mark/mask, status/mask, zone). The
    /// filter is sent to the kernel and applied again to every decoded flow,
    /// so a kernel too old to know an attribute still gives the right answer
    /// (see `ext.DumpFilter`). Same ceilings and errors as `dump`; a dump
    /// that ends in `error.InconsistentDump` or `error.TooManyMessages` is
    /// never returned as if it were complete.
    pub fn dumpWith(self: *Socket, q: ext.FlowQuery) DumpError![]Flow {
        return dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, self.nl.gpa, self, .{ .flow = q }, max_dump_flows);
    }

    /// Streaming `dumpWith`; the contract of `dumpEach` applies.
    /// `q.max_flows` bounds the flows delivered to `visit` (see `dumpEachOver`).
    pub fn dumpEachWith(
        self: *Socket,
        q: ext.FlowQuery,
        ctx: ?*anyopaque,
        visit: *const fn (ctx: ?*anyopaque, flow: *const Flow) anyerror!void,
    ) anyerror!void {
        return dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, self, .{ .flow = q }, ctx, visit);
    }

    /// Per-CPU conntrack counters (`conntrack -S`), one record per CPU.
    /// Caller frees with `gpa.free`.
    pub fn statsCpu(self: *Socket) DumpError![]CpuStats {
        return dumpGeneric(CpuStats, ext.decodeCpuStats, ext.msg_ct_get_stats_cpu, self.nl.gpa, self, .{ .fixed = ext.buildStatsCpuDump(0) }, max_dump_flows);
    }

    /// Table occupancy: entries now and `nf_conntrack_max` (`conntrack -C`).
    pub fn statsGlobal(self: *Socket) RequestError!GlobalStats {
        const seq = self.nextSeq();
        const req = ext.buildStatsGlobal(seq);
        try self.send(&req);
        self.nl.ext_ack_len = 0;
        return awaitOver(GlobalStats, ext.decodeGlobalStats, ext.msg_ct_get_stats, self, seq);
    }

    /// Per-CPU expectation counters (`conntrack -S expect`).
    pub fn statsExpect(self: *Socket) DumpError![]ExpectStats {
        return dumpGeneric(ExpectStats, ext.decodeExpectStats, ext.msg_exp_stats_reply, self.nl.gpa, self, .{ .fixed = ext.buildExpectStatsDump(0) }, max_dump_flows);
    }

    /// The expectation table (`conntrack -L expect`): related connections the
    /// kernel is waiting for.
    pub fn dumpExpect(self: *Socket, family: Family) DumpError![]Expect {
        return dumpGeneric(Expect, ext.decodeExpect, ext.msg_exp_new, self.nl.gpa, self, .{ .fixed = ext.buildExpectDump(0, family) }, max_dump_flows);
    }

    /// Create an expectation (`conntrack -I expect`; `IPCTNL_MSG_EXP_NEW`
    /// with `NLM_F_CREATE|NLM_F_EXCL`). The kernel wants a master flow that
    /// exists (`error.NotFound` otherwise) **and has a helper**: a master
    /// without one, or a helper name the kernel does not know, is
    /// `error.NotSupported`, so on a host without a loaded helper module
    /// (`nf_conntrack_ftp`, …) this fails. `error.Exists` when the
    /// expectation is already there. See `ExpectSpec`.
    pub fn createExpect(self: *Socket, family: Family, spec: ExpectSpec) WriteError!void {
        const seq = self.nextSeq();
        const req = try ext.buildExpectNew(self.nl.gpa, seq, family, spec);
        defer self.nl.gpa.free(req);
        try self.send(req);
        return self.awaitAck(seq);
    }

    /// Update an existing expectation in place (`IPCTNL_MSG_EXP_NEW` without
    /// `NLM_F_EXCL` and `NLM_F_CREATE`): found by `spec.tuple`, `error.NotFound`
    /// when there is none. Master, tuple and mask are required as for
    /// `createExpect`. Re-arming `spec.timeout` is what it is for.
    pub fn updateExpect(self: *Socket, family: Family, spec: ExpectSpec) WriteError!void {
        const seq = self.nextSeq();
        const req = try ext.buildExpectUpdate(self.nl.gpa, seq, family, spec);
        defer self.nl.gpa.free(req);
        try self.send(req);
        return self.awaitAck(seq);
    }

    /// Delete every expectation whose master has the helper `name`
    /// (`IPCTNL_MSG_EXP_DELETE` with only `CTA_EXPECT_HELP_NAME`).
    /// Succeeds when none has (measured; unlike `deleteExpect`, which is
    /// `error.NotFound` for a tuple that matches nothing). `name` is 1 to 15
    /// bytes; an empty one is refused instead of becoming `flushExpect`.
    pub fn deleteExpectsByHelper(self: *Socket, family: Family, name: []const u8) WriteError!void {
        const seq = self.nextSeq();
        const req = try ext.buildExpectDeleteByHelper(self.nl.gpa, seq, family, name);
        defer self.nl.gpa.free(req);
        try self.send(req);
        return self.awaitAck(seq);
    }

    /// Delete one expectation by tuple (`conntrack -D expect`);
    /// `key.id` makes it a compare-and-delete. `error.NotFound` when there
    /// is none (or the id does not match).
    pub fn deleteExpect(self: *Socket, family: Family, key: ExpectKey) WriteError!void {
        const seq = self.nextSeq();
        const req = try ext.buildExpectDelete(self.nl.gpa, seq, family, key);
        defer self.nl.gpa.free(req);
        try self.send(req);
        return self.awaitAck(seq);
    }

    /// Drop **every** expectation of the namespace (`conntrack -F expect`),
    /// whatever `family` says; named apart from `deleteExpect` so that a
    /// broken tuple can never turn into a flush.
    pub fn flushExpect(self: *Socket, family: Family) WriteError!void {
        const seq = self.nextSeq();
        const req = ext.buildExpectFlush(seq, family);
        try self.send(&req);
        return self.awaitAck(seq);
    }

    /// Ask for a receive buffer of `bytes` (`SO_RCVBUF`, or `SO_RCVBUFFORCE`
    /// first, which lifts `net.core.rmem_max` when the caller has
    /// `CAP_NET_ADMIN` in the *initial* user namespace). The kernel clamps and
    /// doubles the request: read what was granted with `recvBufferSize`. A
    /// bigger buffer postpones `error.Overrun` on a busy event socket; it
    /// never removes it, and `NETLINK_NO_ENOBUFS` (which would make the kernel
    /// stop reporting the loss) is deliberately not offered.
    pub fn setRecvBuffer(self: *Socket, bytes: u32) error{Unexpected}!void {
        const v: i32 = @intCast(@min(bytes, std.math.maxInt(i32)));
        const fd = self.nl.handle();
        for ([_]u32{ linux.SO.RCVBUFFORCE, linux.SO.RCVBUF }) |opt| {
            if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, opt, @ptrCast(&v), @sizeOf(i32))) == .SUCCESS) return;
        }
        return error.Unexpected;
    }

    /// The receive buffer the kernel actually granted (`SO_RCVBUF`, bytes).
    pub fn recvBufferSize(self: *const Socket) error{Unexpected}!u32 {
        var v: i32 = 0;
        var len: linux.socklen_t = @sizeOf(i32);
        if (linux.errno(linux.getsockopt(self.nl.handle(), linux.SOL.SOCKET, linux.SO.RCVBUF, @ptrCast(&v), &len)) != .SUCCESS)
            return error.Unexpected;
        return @intCast(@max(v, 0));
    }

    // ── transport hooks the dump engine needs (see `dumpOver`) ─────────────

    /// The kernel-assigned port id replies are matched against.
    fn portId(self: *const Socket) u32 {
        return self.nl.portid;
    }

    /// Copy the extended-ACK reason string out of a failed reply.
    fn captureExtAck(self: *Socket, m: codec.Message) void {
        self.nl.captureExtAck(m);
    }

    /// Look one flow up by tuple (`IPCTNL_MSG_CT_GET`, no dump flag). Null
    /// when the kernel does not track it (`ENOENT`).
    pub fn get(self: *Socket, family: Family, dir: Direction, tuple: Tuple) WriteError!?Flow {
        const seq = self.nextSeq();
        const req = try wire.buildGetRequest(self.nl.gpa, seq, family, dir, tuple);
        defer self.nl.gpa.free(req);
        try self.send(req);
        return self.awaitFlow(seq) catch |err| switch (err) {
            error.NotFound => null,
            else => err,
        };
    }

    /// Delete one flow, keyed on `tuple` in direction `dir`
    /// (`IPCTNL_MSG_CT_DELETE`). `expect_id` makes it a compare-and-delete —
    /// see `wire.buildDeleteRequest` for exactly what the kernel does with it.
    /// `error.NotFound` means the flow was already gone (or the id did not
    /// match).
    pub fn delete(
        self: *Socket,
        family: Family,
        dir: Direction,
        tuple: Tuple,
        expect_id: ?u32,
    ) WriteError!void {
        const seq = self.nextSeq();
        const req = try wire.buildDeleteRequest(self.nl.gpa, seq, family, dir, tuple, expect_id);
        defer self.nl.gpa.free(req);
        try self.send(req);
        return self.awaitAck(seq);
    }

    /// Drop **every** entry of `family` (`.unspec` = the whole table). This is
    /// what a tuple-less `IPCTNL_MSG_CT_DELETE` does in the kernel; it carries
    /// its own name here so that no caller can trigger it by accident.
    ///
    /// `error.SubsystemUnavailable` (rather than `error.InvalidRequest`) means
    /// the kernel does not have `nf_conntrack_netlink` registered at all — see
    /// `flushFailure`.
    pub fn flush(self: *Socket, family: Family) WriteError!void {
        const seq = self.nextSeq();
        const req = try wire.buildFlushRequest(self.nl.gpa, seq, family);
        defer self.nl.gpa.free(req);
        try self.send(req);
        self.awaitAck(seq) catch |err| return flushFailure(err);
    }

    /// Insert a new entry (`IPCTNL_MSG_CT_NEW` with `NLM_F_CREATE|NLM_F_EXCL`,
    /// what `conntrack -I` sends). `error.Exists` when the kernel already
    /// tracks the tuple. `spec.timeout` is effectively mandatory: the kernel
    /// rejects a timeout-less insert with `EINVAL`.
    pub fn insert(self: *Socket, family: Family, spec: NewSpec) WriteError!void {
        return self.newOp(family, spec, codec.NLM_F_REQUEST | codec.NLM_F_ACK |
            codec.NLM_F_EXCL | codec.NLM_F_CREATE);
    }

    /// Update the entry matching `spec.orig`/`spec.reply` in place
    /// (`IPCTNL_MSG_CT_NEW` without `NLM_F_CREATE`) — how to set a mark,
    /// re-arm a timeout or move the TCP state of an existing flow.
    pub fn update(self: *Socket, family: Family, spec: NewSpec) WriteError!void {
        return self.newOp(family, spec, codec.NLM_F_REQUEST | codec.NLM_F_ACK);
    }

    fn newOp(self: *Socket, family: Family, spec: NewSpec, flags: u16) WriteError!void {
        const seq = self.nextSeq();
        const req = try wire.buildNewRequest(self.nl.gpa, seq, family, flags, spec);
        defer self.nl.gpa.free(req);
        try self.send(req);
        return self.awaitAck(seq);
    }

    // ── event seam ─────────────────────────────────────────────────────────

    /// Block until the kernel delivers a datagram of events, then hand back an
    /// iterator over it. **This is the only blocking call in the event path**:
    /// the caller owns the loop and may instead put `handle()` in poll/epoll
    /// (or set `setRecvTimeout`) and call this only when it will not block.
    ///
    /// The iterator borrows this socket's receive buffer, so it stays valid
    /// until the next call on this socket. `error.Overrun` means the kernel
    /// dropped events and a re-dump is needed to resynchronise.
    pub fn nextEvents(self: *Socket) RecvError!EventIterator {
        const dgram = try self.recvDatagram();
        return .{ .msgs = .{ .buf = dgram } };
    }

    /// `nextEvents` for the expectation groups (`Group.CONNTRACK_EXP_*`).
    pub fn nextExpectEvents(self: *Socket) RecvError!ExpectEventIterator {
        const dgram = try self.recvDatagram();
        return .{ .msgs = .{ .buf = dgram } };
    }

    // ── transport (all of it `netlink.Socket`'s) ───────────────────────────

    /// Send one complete netlink message to the kernel.
    pub fn send(self: *Socket, msg: []const u8) SendError!void {
        return self.nl.send(msg);
    }

    /// Receive one whole datagram, growing the socket's buffer as needed via a
    /// `MSG_PEEK|MSG_TRUNC` size probe so nothing is lost to truncation.
    /// Datagrams not sent by the kernel (sender pid != 0) are dropped — any
    /// user process may address our port id.
    ///
    /// `netlink.Socket.recvDatagramStrict` is the variant that keeps
    /// `Overrun` (dropped events) and `WouldBlock` (receive timeout) apart,
    /// which is exactly what an event consumer needs.
    pub fn recvDatagram(self: *Socket) RecvError![]const u8 {
        return self.nl.recvDatagramStrict();
    }

    /// Wait for the `NLMSG_ERROR` reply to `seq`: errno 0 = ACK (success),
    /// anything else = a mapped error. Replies for other ports/sequences are
    /// skipped, as are multicast events arriving meanwhile.
    fn awaitAck(self: *Socket, seq: u32) RequestError!void {
        return self.nl.awaitAckStrict(seq);
    }

    /// Wait for the single `IPCTNL_MSG_CT_NEW` answer to a GET on `seq`.
    /// **W2 audit finding, campaign C-06 (`conntrack` F6)**: this used to
    /// loop on `recvDatagram` with no upper bound — a kernel that answers
    /// neither `NLMSG_ERROR` nor `IPCTNL_MSG_CT_NEW` on this sequence spun
    /// the caller forever. `awaitFlowOver` is the bounded engine, factored
    /// out (same reason `dumpOver` is) so the existing `ScriptedTransport`
    /// test fixture can drive it without a real socket.
    fn awaitFlow(self: *Socket, seq: u32) RequestError!Flow {
        self.nl.ext_ack_len = 0;
        return awaitFlowOver(self, seq);
    }
};

// ── EINVAL vs subsystem absent ──────────────────────────────────────────────
//
// `nfnetlink_rcv_msg` looks the subsystem up by id and answers plain `EINVAL`
// when nothing is registered for it — the identical errno a well-formed
// request's `.doit`/`.dumpit` callback would return for genuinely malformed
// content. Stock OpenWRT 25.12.4 is exactly this case: it ships `nfnetlink.ko`
// (for nf_tables) but never loads `nf_conntrack_netlink`. A caller cannot tell
// "no ctnetlink here" from "you sent nonsense" without inspecting `dmesg` —
// and for a *mutating* request (flush) reporting the wrong one is a real
// operational bug, not just an unclear message.
//
// The two functions below remap `EINVAL` to `error.SubsystemUnavailable` only
// on the two request shapes this module builds with **no caller-controlled
// content**: `buildDumpRequest`/`buildFlushRequest` carry the `Family` enum
// and nothing else. `get`/`delete` carry a caller-supplied `Tuple` and
// `insert`/`update` a caller-supplied `NewSpec` — the kernel's tuple/attribute
// parser can itself answer `EINVAL` for those (`NewSpec.timeout` missing is
// the documented example), so `EINVAL` there stays genuinely ambiguous and is
// left as `error.InvalidRequest`/`error.NotSupported` exactly as before.

/// `.failed` handler shared by `dumpOver`/`dumpEachOver`. `netlink.errorFromCode`
/// folds `EINVAL` *and* `EOPNOTSUPP` onto `error.InvalidRequest`, so the raw
/// `code` is checked here — before that fold — for the exact errno that means
/// "subsystem not registered".
fn dumpFailure(code: i32) DumpError {
    if (code == -@as(i32, @backingInt(linux.E.INVAL))) return error.SubsystemUnavailable;
    return netlink.errorFromCode(code);
}

/// `dumpFailure` for a given request. A *filtered* flow dump carries
/// caller-chosen attributes, so for it `EINVAL` is as ambiguous as it is for
/// `get`/`insert` (a kernel can refuse a filter it parses) and stays
/// `InvalidRequest`; every other dump request is well-formed by construction.
fn dumpFailureFor(request: DumpRequest, code: i32) DumpError {
    if (request.filter() != null and code == -@as(i32, @backingInt(linux.E.INVAL))) return error.InvalidRequest;
    return dumpFailure(code);
}

/// Remap for `Socket.flush`'s ACK. Unlike `dumpFailure`, this works off the
/// already-mapped `RequestError`, not a raw code: `netlink.writeErrorFromCode`
/// (which `awaitAck` uses internally) maps `EOPNOTSUPP`/`EAFNOSUPPORT`/
/// `EPROTONOSUPPORT` to the separate `error.NotSupported`, so `InvalidRequest`
/// out of that function is `EINVAL` and nothing else — no raw code needed to
/// tell them apart.
///
/// A standalone function rather than an inline `catch` because `awaitAck`
/// delegates its whole reply loop to `netlink.Socket.awaitAckStrict` (the
/// "DRY candidates" transport unification in SPEC.md) — there is no local
/// seam like `ScriptedTransport` to script a fake ACK through, so this is
/// tested directly as the pure mapping it is, the same way `netlink`'s own
/// `errorFromCode`/`writeErrorFromCode` are.
fn flushFailure(err: RequestError) RequestError {
    return switch (err) {
        error.InvalidRequest => error.SubsystemUnavailable,
        else => |e| e,
    };
}

/// The body of `Socket.awaitFlow`, taking `transport: anytype` for the same
/// reason `dumpOver` does: `Socket` already defines `recvDatagram()`,
/// `portId()` and `captureExtAck(msg)` (see below `dump`, above) precisely so
/// it satisfies this shape, and the `ScriptedTransport` test fixture near
/// `dumpOver`'s tests satisfies the same shape without a real socket.
fn awaitFlowOver(transport: anytype, seq: u32) RequestError!Flow {
    return awaitOver(Flow, wire.decodeFlow, wire.msg_ct_new, transport, seq);
}

/// `awaitFlowOver` for any single-record answer (a flow, the global
/// statistics).
fn awaitOver(
    comptime T: type,
    comptime decode: fn ([]const u8) DecodeError!T,
    rec_type: u16,
    transport: anytype,
    seq: u32,
) RequestError!T {
    var msgs: u32 = 0;
    while (true) {
        if (msgs >= max_await_messages) return error.TooManyMessages;
        const dgram = try transport.recvDatagram();
        msgs += 1;
        var it: codec.MessageIterator = .{ .buf = dgram };
        while (it.next() catch return error.MalformedReply) |m| {
            if (m.pid != transport.portId() or m.seq != seq) continue;
            switch (m.type) {
                codec.NLMSG_ERROR => {
                    const code = m.errorCode() catch return error.MalformedReply;
                    transport.captureExtAck(m);
                    // A bare ACK carries no entry — treat it like ENOENT.
                    if (code == 0) return error.NotFound;
                    return netlink.writeErrorFromCode(code);
                },
                codec.NLMSG_OVERRUN => return error.Overrun,
                else => if (m.type == rec_type) return decode(m.payload) catch
                    error.MalformedReply,
            }
        }
    }
}

/// The multi-part dump engine, factored out of `Socket.dump` so it is a **seam**
/// like `EventIterator`: everything here is ctnetlink policy (which request,
/// which reply type, which decoder, the `NLM_F_DUMP_INTR` retry budget), while
/// `transport` owns the blocking I/O. In production that is a `*Socket`; in the
/// tests it is a scripted fixture, which is the only way to reach the restart
/// path deterministically — a live dump on a quiet host never sets
/// `NLM_F_DUMP_INTR`.
///
/// `transport` must offer `nextSeq()`, `send(bytes)`, `recvDatagram()`,
/// `portId()` and `captureExtAck(msg)`.
///
/// **Ownership**: `out` is declared once, *outside* the retry loop, and the
/// single `errdefer` is its only destructor. A restart calls
/// `clearRetainingCapacity` rather than `deinit`, because `continue :retry` does
/// not run an errdefer but `return error.InconsistentDump` on the next line
/// does — deinit-ing on restart and then letting the errdefer fire freed the
/// same buffer twice (`std.ArrayList.deinit` leaves `self.* = undefined`, so the
/// second free is on a garbage pointer).
fn dumpOver(gpa: std.mem.Allocator, transport: anytype, family: Family) DumpError![]Flow {
    return dumpOverLimit(gpa, transport, family, max_dump_flows);
}

/// `dumpOver` with the record ceiling as a parameter, so a test can reach it
/// without materializing 1 Mi flows.
fn dumpOverLimit(gpa: std.mem.Allocator, transport: anytype, family: Family, max_flows: u32) DumpError![]Flow {
    return dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, transport, .{ .flow = .{ .family = family } }, max_flows);
}

/// What a dump engine sends: a flow query (family, list, filter) or a fixed
/// 20-byte request (stats, expectations). Built per attempt, on the stack.
const DumpRequest = union(enum) {
    flow: ext.FlowQuery,
    fixed: [codec.header_len + wire.nfgenmsg_len]u8, // `seq` patched in by `send`

    const Built = struct {
        buf: [ext.flow_dump_max_len]u8,
        len: usize,
        fn bytes(b: *const Built) []const u8 {
            return b.buf[0..b.len];
        }
    };

    fn build(r: DumpRequest, seq: u32) Built {
        var out: Built = .{ .buf = undefined, .len = 0 };
        switch (r) {
            .flow => |q| {
                const req = ext.buildFlowDump(seq, q);
                @memcpy(out.buf[0..req.len], req.bytes());
                out.len = req.len;
            },
            .fixed => |f| {
                @memcpy(out.buf[0..f.len], &f);
                std.mem.writeInt(u32, out.buf[8..12], seq, native_endian);
                out.len = f.len;
            },
        }
        return out;
    }

    /// A request the engine refuses before sending: `.zero_counters` with a
    /// filter. That dump zeroes the counters of every flow it *reads*; a
    /// kernel that ignores the filter (it does not refuse it) would zero the
    /// whole table while the client dropped all but the matching flows.
    fn invalid(r: DumpRequest) bool {
        return switch (r) {
            .flow => |q| q.kind == .zero_counters and q.filter != null,
            .fixed => false,
        };
    }

    /// A dump that must never be restarted or half-consumed: reading it
    /// already changed the kernel (`.zero_counters`). Its records are the
    /// only copy of those counters, so an interruption is `InconsistentDump`
    /// at once, never a silent second pass over zeroed counters.
    fn noRetry(r: DumpRequest) bool {
        return switch (r) {
            .flow => |q| q.kind == .zero_counters,
            .fixed => false,
        };
    }

    /// Stats and expectation dumps have one record type; another type in the
    /// reply is a malformed answer, not something to skip (a skipped type
    /// would read as an empty, complete result). A flow dump skips foreign
    /// record types as it always did.
    fn strictTypes(r: DumpRequest) bool {
        return switch (r) {
            .flow => false,
            .fixed => true,
        };
    }

    /// The kept-record bound for `dumpWith` (`FlowQuery.max_flows`).
    fn maxKept(r: DumpRequest, default: u32) u32 {
        return switch (r) {
            .flow => |q| q.max_flows orelse default,
            .fixed => default,
        };
    }

    /// The `Flow` post-filter, when the query carries one.
    fn filter(r: DumpRequest) ?ext.DumpFilter {
        return switch (r) {
            .flow => |q| q.filter,
            .fixed => null,
        };
    }
};

/// The engine behind every multi-part dump. `T`/`decode`/`rec_type` pick the
/// record kind (flow, CPU statistics, expectation); everything else is the
/// policy of `dumpOver`: the `(portid, seq)` match, the `NLM_F_DUMP_INTR`
/// drain and bounded restart, the bad-record drain, the record and datagram
/// ceilings. A `Flow` query's filter is applied to each decoded flow (see
/// `ext.DumpFilter`); filtered-out records still count against the ceiling,
/// because the kernel produced them.
fn dumpGeneric(
    comptime T: type,
    comptime decode: fn ([]const u8) DecodeError!T,
    rec_type: u16,
    gpa: std.mem.Allocator,
    transport: anytype,
    request: DumpRequest,
    max_flows: u32,
) DumpError![]T {
    if (request.invalid()) return error.InvalidRequest;
    const max_kept = request.maxKept(max_flows);
    var out: std.ArrayList(T) = .empty;
    errdefer out.deinit(gpa);

    var attempt: usize = 0;
    retry: while (true) {
        attempt += 1;
        const seq = transport.nextSeq();
        const req = request.build(seq);
        try transport.send(req.bytes());

        // Only the *contents* of an interrupted attempt are stale: keep the
        // capacity.
        out.clearRetainingCapacity();
        var msgs: u32 = 0;
        var records: u32 = 0;
        var interrupted = false;
        // A record that failed to decode: the rest of the dump is still
        // coming, so it is read to its DONE (records discarded) before the
        // error is returned, leaving the socket usable (sweep REV-CT-3).
        var bad_record = false;
        // The record ceiling or the returned-flow bound was exceeded: same
        // treatment, the kernel's dump is still running, so the rest is
        // read to its DONE (records discarded, nothing allocated) and only
        // then `TooManyMessages` is returned. Precedence: an interruption
        // beats both (the attempt is restarted, or `InconsistentDump`); of
        // `bad_record` and `too_many` the one that happened first in wire
        // order wins, since the records after it are discarded unread. Only
        // the datagram budget below stops without draining.
        var too_many = false;
        while (true) {
            if (msgs >= max_dump_messages) return error.TooManyMessages;
            const dgram = try transport.recvDatagram();
            msgs += 1;
            var it: codec.MessageIterator = .{ .buf = dgram };
            while (it.next() catch return error.MalformedReply) |m| {
                switch (triage(m, transport.portId(), seq, &interrupted)) {
                    .skip => {},
                    // Still draining the interrupted dump (see `triage`).
                    .restart => {},
                    .done => {
                        if (!interrupted) {
                            if (bad_record) return error.MalformedReply;
                            if (too_many) return error.TooManyMessages;
                            return out.toOwnedSlice(gpa);
                        }
                        // The table changed under the dump and the kernel has
                        // now finished it: what we have may be inconsistent,
                        // so start over with a fresh sequence.
                        if (attempt < max_dump_attempts and !request.noRetry()) continue :retry;
                        return error.InconsistentDump;
                    },
                    .failed => |code| {
                        transport.captureExtAck(m);
                        return dumpFailureFor(request, code);
                    },
                    .overrun => return error.Overrun,
                    .malformed => return error.MalformedReply,
                    .record => |rec| {
                        if (interrupted or bad_record or too_many) continue; // discarded
                        // Counts every payload message, one record at most each
                        // (sweep CT-1).
                        if (records >= max_flows) {
                            too_many = true;
                            out.clearAndFree(gpa);
                            continue;
                        }
                        records += 1;
                        if (rec.type != rec_type) {
                            if (request.strictTypes()) bad_record = true;
                            continue;
                        }
                        const item = decode(rec.payload) catch {
                            bad_record = true;
                            continue;
                        };
                        if (T == Flow) {
                            if (request.filter()) |f| if (!f.matches(&item)) continue;
                        }
                        // The kept bound counts what is returned; a record the
                        // client filter drops does not count against it.
                        if (out.items.len >= max_kept) {
                            too_many = true;
                            out.clearAndFree(gpa);
                            continue;
                        }
                        try out.append(gpa, item);
                    },
                }
            }
        }
    }
}

/// `netlink.classifyDumpMessage` plus the `NLM_F_DUMP_INTR` drain shared by
/// `dumpOver` and `dumpEachOver` (sweep CT-2, the GV REV-2 lesson).
///
/// The kernel keeps an interrupted dump running (`cb_running`) and answers a
/// new request on the socket with -EBUSY until that dump has reached its
/// `NLMSG_DONE`. So a flagged message does NOT end the pass: `interrupted` is
/// set, the caller discards the records that follow and acts on the
/// terminator. The flag can sit on the terminating DONE/ERROR itself; that one
/// is judged without it, or the drain would never see its end.
fn triage(m: codec.Message, portid: u32, seq: u32, interrupted: *bool) netlink.DumpStep {
    var step = netlink.classifyDumpMessage(m, portid, seq);
    if (step == .restart) {
        interrupted.* = true;
        if (m.type == codec.NLMSG_DONE or m.type == codec.NLMSG_ERROR) {
            var plain = m;
            plain.flags &= ~codec.NLM_F_DUMP_INTR;
            step = netlink.classifyDumpMessage(plain, portid, seq);
        }
    }
    return step;
}

/// A streaming counterpart to `dumpOver`/`dump` (F4): calls `visit` once per
/// decoded flow, in kernel wire order, instead of collecting into a growing
/// `ArrayList`. Constant memory regardless of table size — the whole point,
/// since a busy firewall's table is `@sizeOf(Flow)` (488 B) times 10⁵-10⁶
/// entries, 50-500 MB before the caller sees a single one via `dump`. `flow`
/// is a stack value valid only for the duration of one `visit` call; copy out
/// whatever the caller needs to keep.
///
/// **Bounds**: at most `max_dump_messages` (65536) DATAGRAMS per pass
/// (`error.TooManyMessages`). `dumpEachWith` also takes `FlowQuery.max_flows`:
/// the flow after that many delivered ones is not visited, the dump is read
/// to its DONE and `TooManyMessages` returned (the flows before it HAVE been
/// visited; the visitor cannot un-see them). With no `max_flows` (the default,
/// and always for `dumpEach`) there is no cap on flows as such and no state is
/// kept per flow, but the datagram budget is a ceiling in disguise: how many
/// flows fit one datagram depends on the kernel's dump buffer (roughly 10-100),
/// so a table beyond that product is refused although it is valid. The callback
/// can stop the walk by returning an error (which leaves the kernel dump
/// running, see `Socket`).
///
/// **Does not retry `NLM_F_DUMP_INTR` the way `dumpOver` does.** `dumpOver`
/// can silently restart because nothing has left the function yet — the
/// collected `ArrayList` is simply cleared. Here `visit` has already been
/// called for however many flows arrived before the restart, and there is no
/// way to un-call it, so a restart is surfaced as `error.InconsistentDump`
/// rather than replayed underneath the caller. This is not a workaround: it is
/// what `libnetfilter_conntrack`'s own callback-based `nfct_query(NFCT_Q_DUMP)`
/// does under the identical constraint — once a callback has fired,
/// retry-after-interrupt is the caller's decision (re-call `dumpEach`), not
/// something the dump engine can paper over. The error comes only after the
/// interrupted dump has been read to its end (and its remaining flows
/// discarded), so that re-call starts on a clean socket.
fn dumpEachOver(
    transport: anytype,
    family: Family,
    ctx: ?*anyopaque,
    visit: *const fn (ctx: ?*anyopaque, flow: *const Flow) anyerror!void,
) anyerror!void {
    return dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, transport, .{ .flow = .{ .family = family } }, ctx, visit);
}

/// `dumpEachOver` over any record kind and any flow query (see `dumpGeneric`).
fn dumpEachGeneric(
    comptime T: type,
    comptime decode: fn ([]const u8) DecodeError!T,
    rec_type: u16,
    transport: anytype,
    request: DumpRequest,
    ctx: ?*anyopaque,
    visit: *const fn (ctx: ?*anyopaque, item: *const T) anyerror!void,
) anyerror!void {
    if (request.invalid()) return error.InvalidRequest;
    const seq = transport.nextSeq();
    const req = request.build(seq);
    try transport.send(req.bytes());

    var msgs: u32 = 0;
    var interrupted = false;
    var bad_record = false; // see `dumpOver`
    // `FlowQuery.max_flows` exceeded: the flow is not visited, the rest of
    // the dump is read to its DONE (records discarded) and then
    // `TooManyMessages` is returned, so the socket stays usable, as in
    // `dumpGeneric`. The same precedence: interruption, then whichever of
    // `bad_record` / `too_many` came first in wire order.
    var too_many = false;
    var delivered: u32 = 0;
    const max_visits = request.maxKept(std.math.maxInt(u32));
    while (true) {
        if (msgs >= max_dump_messages) return error.TooManyMessages;
        const dgram = try transport.recvDatagram();
        msgs += 1;
        var it: codec.MessageIterator = .{ .buf = dgram };
        while (it.next() catch return error.MalformedReply) |m| {
            switch (triage(m, transport.portId(), seq, &interrupted)) {
                .skip => {},
                .restart => {}, // still draining the interrupted dump
                .done => {
                    if (interrupted) return error.InconsistentDump;
                    if (bad_record) return error.MalformedReply;
                    if (too_many) return error.TooManyMessages;
                    return;
                },
                .failed => |code| {
                    transport.captureExtAck(m);
                    return dumpFailureFor(request, code);
                },
                .overrun => return error.Overrun,
                .malformed => return error.MalformedReply,
                .record => |rec| {
                    if (interrupted or bad_record or too_many) continue; // discarded
                    if (rec.type != rec_type) {
                        if (request.strictTypes()) bad_record = true;
                        continue;
                    }
                    const item = decode(rec.payload) catch {
                        bad_record = true;
                        continue;
                    };
                    if (T == Flow) {
                        if (request.filter()) |f| if (!f.matches(&item)) continue;
                    }
                    if (delivered >= max_visits) {
                        too_many = true;
                        continue;
                    }
                    delivered += 1;
                    try visit(ctx, &item);
                },
            }
        }
    }
}

/// Walks one received datagram, yielding every conntrack event in it. Pure: it
/// never blocks and never touches a socket, so a caller with its own event loop
/// can feed it bytes from anywhere (a test fixture, a replayed capture).
pub const EventIterator = struct {
    msgs: codec.MessageIterator,

    /// The next event, or null once the datagram is drained. A framing error
    /// (`Truncated`/`BadLength`) is returned ONCE and abandons the rest of the
    /// datagram: `MessageIterator.next` does not advance on an error, so
    /// keeping the position would repeat the same error forever (sweep REV-CT-1).
    /// A `decodeFlow` error has already consumed its message; the walk goes on.
    pub fn next(it: *EventIterator) DecodeError!?Event {
        while (true) {
            const maybe = it.msgs.next() catch |e| {
                it.msgs.offset = it.msgs.buf.len; // nothing after a bad header can be trusted
                return e;
            };
            const m = maybe orelse return null;
            const kind = eventKind(m) orelse continue;
            return .{ .kind = kind, .flow = try wire.decodeFlow(m.payload) };
        }
    }
};

/// One decoded expectation event (`Group.CONNTRACK_EXP_*`).
pub const ExpectEvent = struct {
    kind: EventKind,
    expect: Expect,
};

/// `EventIterator` for expectation messages: same framing rules (one framing
/// error, returned once, abandons the datagram).
pub const ExpectEventIterator = struct {
    msgs: codec.MessageIterator,

    pub fn next(it: *ExpectEventIterator) DecodeError!?ExpectEvent {
        while (true) {
            const maybe = it.msgs.next() catch |e| {
                it.msgs.offset = it.msgs.buf.len;
                return e;
            };
            const m = maybe orelse return null;
            const kind = expectEventKind(m) orelse continue;
            return .{ .kind = kind, .expect = try ext.decodeExpect(m.payload) };
        }
    }
};

/// `IPCTNL_MSG_EXP_DELETE` is a destroy, `IPCTNL_MSG_EXP_NEW` with
/// `NLM_F_CREATE` a new expectation, any other `EXP_NEW` an update.
pub fn expectEventKind(m: codec.Message) ?EventKind {
    return switch (m.type) {
        ext.msg_exp_delete => .destroy,
        ext.msg_exp_new => if (m.flags & codec.NLM_F_CREATE != 0) .new else .update,
        else => null,
    };
}

/// Classify an event message. The kernel's `ctnetlink_conntrack_event` sends a
/// destroy as `IPCTNL_MSG_CT_DELETE`, a brand-new flow as `IPCTNL_MSG_CT_NEW`
/// with `NLM_F_CREATE|NLM_F_EXCL`, and every other change as a bare
/// `IPCTNL_MSG_CT_NEW` — the flags are the only thing separating "new" from
/// "update". Anything else (NLMSG_DONE, a stray reply) is null.
pub fn eventKind(m: codec.Message) ?EventKind {
    return switch (m.type) {
        wire.msg_ct_delete => .destroy,
        wire.msg_ct_new => if (m.flags & codec.NLM_F_CREATE != 0) .new else .update,
        else => null,
    };
}

// ── offline tests ───────────────────────────────────────────────────────────

const fz = @import("fuzz_test.zig");
const testing = std.testing;
const goldens = @import("goldens.zig");

test "re-exports keep the wire layer reachable from the module root" {
    try testing.expectEqual(@as(u16, 0x0100), msg_ct_new);
    try testing.expectEqual(@as(u16, 0x0101), msg_ct_get);
    try testing.expectEqual(@as(u16, 0x0102), msg_ct_delete);
    try testing.expectEqual(@as(u8, 2), @backingInt(Family.ipv4));
    try testing.expectEqual(@as(u8, 10), @backingInt(Family.ipv6));
}

test "event classification follows ctnetlink_conntrack_event" {
    const new: codec.Message = .{
        .type = wire.msg_ct_new,
        .flags = codec.NLM_F_CREATE | codec.NLM_F_EXCL,
        .seq = 0,
        .pid = 0,
        .payload = &.{},
    };
    const upd: codec.Message = .{ .type = wire.msg_ct_new, .flags = 0, .seq = 0, .pid = 0, .payload = &.{} };
    const del: codec.Message = .{ .type = wire.msg_ct_delete, .flags = 0, .seq = 0, .pid = 0, .payload = &.{} };
    const done: codec.Message = .{ .type = codec.NLMSG_DONE, .flags = 0, .seq = 0, .pid = 0, .payload = &.{} };
    try testing.expectEqual(EventKind.new, eventKind(new).?);
    try testing.expectEqual(EventKind.update, eventKind(upd).?);
    try testing.expectEqual(EventKind.destroy, eventKind(del).?);
    try testing.expectEqual(@as(?EventKind, null), eventKind(done));
}

test "EventIterator decodes a replayed multi-message datagram" {
    // The captured dump reply is a stream of IPCTNL_MSG_CT_NEW messages — the
    // same shape an update-event datagram has (NLM_F_MULTI is not a flag
    // eventKind looks at), so it doubles as an event fixture.
    var it: EventIterator = .{ .msgs = .{ .buf = &goldens.dump_reply_three_flows } };
    var n: usize = 0;
    while (try it.next()) |ev| {
        try testing.expectEqual(EventKind.update, ev.kind);
        try testing.expect(ev.flow.orig.isComplete());
        n += 1;
    }
    try testing.expectEqual(@as(usize, 3), n);

    // A destroy datagram: the captured `conntrack -D` request is a genuine
    // IPCTNL_MSG_CT_DELETE message, byte-for-byte the shape of a destroy event.
    var del: EventIterator = .{ .msgs = .{ .buf = &goldens.delete_request_udp4 } };
    const ev = (try del.next()).?;
    try testing.expectEqual(EventKind.destroy, ev.kind);
    try testing.expect(ev.flow.orig.src.?.eql(.{ .v4 = .{ 10, 0, 0, 1 } }));
    try testing.expectEqual(@as(?Event, null), try del.next());
}

test "EventIterator rejects a malformed message without over-reading" {
    // nlmsg_len = 200 inside a 20-byte buffer.
    var bad: [20]u8 = @splat(0);
    std.mem.writeInt(u32, bad[0..4], 200, native_endian);
    std.mem.writeInt(u16, bad[4..6], wire.msg_ct_new, native_endian);
    var it: EventIterator = .{ .msgs = .{ .buf = &bad } };
    try testing.expectError(error.Truncated, it.next());

    // Well-formed header, truncated nfgenmsg.
    var short: [18]u8 = @splat(0);
    std.mem.writeInt(u32, short[0..4], 18, native_endian);
    std.mem.writeInt(u16, short[4..6], wire.msg_ct_delete, native_endian);
    var it2: EventIterator = .{ .msgs = .{ .buf = &short } };
    try testing.expectError(error.Truncated, it2.next());
}

test "group masks match the kernel's 1-based nfnetlink_groups enum" {
    try testing.expectEqual(@as(u32, 0b001), Group.CONNTRACK_NEW);
    try testing.expectEqual(@as(u32, 0b010), Group.CONNTRACK_UPDATE);
    try testing.expectEqual(@as(u32, 0b100), Group.CONNTRACK_DESTROY);
    try testing.expectEqual(@as(u32, 0b111), Group.all_conntrack);
}

// ── dump-engine tests (scripted transport, no kernel involved) ─────────────

/// A scripted stand-in for `Socket` in `dumpOver`: hands out canned datagrams in
/// order and counts requests. It exists because the `NLM_F_DUMP_INTR` restart
/// path — and with it the retry budget — is unreachable from a live test: it
/// needs the kernel's conntrack table to churn under the dump, four times
/// running. Everything the engine does *around* the collected flows (ownership,
/// how many requests it sends, what it returns when the budget runs out) is
/// otherwise untested.
const ScriptedTransport = struct {
    /// The datagrams the engine will "receive", in order.
    script: []const []const u8 = &.{},
    /// Once `script` runs out, this is returned forever instead of
    /// `error.RecvFailed` — lets a test drive an endless reply stream (the
    /// A1 `max_dump_messages` budget tests) without materializing a
    /// 65536-entry array.
    filler: ?[]const u8 = null,
    pos: usize = 0,
    /// How many dump requests the engine sent — i.e. attempts made.
    requests: usize = 0,
    /// How many datagrams the engine consumed via `recvDatagram`.
    recvs: usize = 0,
    /// The identity the canned datagrams carry, so `classifyDumpMessage` matches
    /// them instead of skipping them as stale.
    pid: u32,
    seq: u32,

    fn nextSeq(self: *ScriptedTransport) u32 {
        return self.seq;
    }
    fn portId(self: *const ScriptedTransport) u32 {
        return self.pid;
    }
    fn captureExtAck(_: *ScriptedTransport, _: codec.Message) void {}
    fn send(self: *ScriptedTransport, _: []const u8) SendError!void {
        self.requests += 1;
    }
    fn recvDatagram(self: *ScriptedTransport) RecvError![]const u8 {
        self.recvs += 1;
        if (self.pos < self.script.len) {
            defer self.pos += 1;
            return self.script[self.pos];
        }
        // Running off the end with no filler means the engine asked for more
        // than the scenario scripted — a test bug, surfaced as an error
        // rather than a hang.
        return self.filler orelse error.RecvFailed;
    }
};

/// The `(pid, seq)` the captured `conntrack -L` reply was addressed to; read out
/// of the golden rather than retyped.
fn goldenDumpIdentity() struct { pid: u32, seq: u32 } {
    var it: codec.MessageIterator = .{ .buf = &goldens.dump_reply_three_flows };
    const m = (it.next() catch unreachable).?;
    return .{ .pid = m.pid, .seq = m.seq };
}

/// A bare control datagram carrying `flags` — `NLM_F_DUMP_INTR` for the
/// "table changed under the dump" signal the kernel stamps on `netlink_dump`
/// output, or plain `NLM_F_MULTI` for the terminating `NLMSG_DONE`.
fn controlDatagram(pid: u32, seq: u32, flags: u16) [codec.header_len]u8 {
    var b: [codec.header_len]u8 = @splat(0);
    std.mem.writeInt(u32, b[0..4], codec.header_len, native_endian);
    std.mem.writeInt(u16, b[4..6], codec.NLMSG_DONE, native_endian);
    std.mem.writeInt(u16, b[6..8], flags, native_endian);
    std.mem.writeInt(u32, b[8..12], seq, native_endian);
    std.mem.writeInt(u32, b[12..16], pid, native_endian);
    return b;
}

/// The first message of the golden dump reply, with its header's `pid`,
/// `seq` and `type` replaced -- one canned single-entry reply datagram.
fn goldenFirstMessage(buf: []u8, pid: u32, seq: u32, msg_type: u16) []const u8 {
    // The golden bytes are little-endian; on a big-endian target the length
    // read below is a comptime-known garbage value and the slice would not
    // even compile (check-portable, mips32). Callers skip there.
    const g = &goldens.dump_reply_three_flows;
    const len = std.mem.readInt(u32, g[0..4], native_endian);
    @memcpy(buf[0..len], g[0..len]);
    std.mem.writeInt(u16, buf[4..6], msg_type, native_endian);
    std.mem.writeInt(u32, buf[8..12], seq, native_endian);
    std.mem.writeInt(u32, buf[12..16], pid, native_endian);
    return buf[0..len];
}

test "single-entry await: replies for another port or sequence are skipped; a bare ACK is NotFound" {
    // `awaitFlowOver` answers only a message addressed to THIS socket's port
    // and THIS request's sequence (a late reply to an earlier request, or one
    // for another socket, must not be taken as the answer), and a bare ACK
    // (`NLMSG_ERROR` with code 0) carries no entry. Mutation: the
    // pid filter, the seq filter and the bare-ACK mapping all survived --
    // nothing drove `awaitFlowOver` without a kernel.
    const id = goldenDumpIdentity();
    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    const other_port = goldenFirstMessage(&b1, id.pid +% 1, id.seq, wire.msg_ct_new);
    const other_seq = goldenFirstMessage(&b2, id.pid, id.seq +% 1, wire.msg_ct_new);
    var ack: [codec.header_len + 4 + codec.header_len]u8 = @splat(0);
    std.mem.writeInt(u32, ack[0..4], ack.len, native_endian);
    std.mem.writeInt(u16, ack[4..6], codec.NLMSG_ERROR, native_endian);
    std.mem.writeInt(u32, ack[8..12], id.seq, native_endian);
    std.mem.writeInt(u32, ack[12..16], id.pid, native_endian);
    var t: ScriptedTransport = .{
        .script = &.{ other_port, other_seq, &ack },
        .pid = id.pid,
        .seq = id.seq,
    };
    try testing.expectError(error.NotFound, awaitFlowOver(&t, id.seq));
    try testing.expectEqual(@as(usize, 3), t.recvs);
}

test "dump engine: a record that is not IPCTNL_MSG_CT_NEW is skipped, not decoded as a flow" {
    // A dump answers with `IPCTNL_MSG_CT_NEW` records; anything else in the
    // stream (here the same entry re-typed `CT_DELETE`) is not a table entry
    // and must not be collected. Mutation: dropping the type
    // filter survived.
    const id = goldenDumpIdentity();
    var b: [512]u8 = undefined;
    const deleted = goldenFirstMessage(&b, id.pid, id.seq, wire.msg_ct_delete);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    var t: ScriptedTransport = .{ .script = &.{ deleted, &done }, .pid = id.pid, .seq = id.seq };
    const flows = try dumpOver(testing.allocator, &t, .unspec);
    defer testing.allocator.free(flows);
    try testing.expectEqual(@as(usize, 0), flows.len);
}

test "dump engine: a clean multi-part reply is collected and handed over" {
    const id = goldenDumpIdentity();
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    var t: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, &done },
        .pid = id.pid,
        .seq = id.seq,
    };
    const flows = try dumpOver(testing.allocator, &t, .unspec);
    defer testing.allocator.free(flows);
    try testing.expectEqual(@as(usize, 3), flows.len);
    try testing.expectEqual(@as(usize, 1), t.requests);
}

test "dump engine: NLM_F_DUMP_INTR restarts and the retry replaces the stale flows" {
    const id = goldenDumpIdentity();
    const intr = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    var t: ScriptedTransport = .{
        .script = &.{
            &goldens.dump_reply_three_flows, &intr, // first pass: interrupted
            &goldens.dump_reply_three_flows, &done, // second pass: completes
        },
        .pid = id.pid,
        .seq = id.seq,
    };
    const flows = try dumpOver(testing.allocator, &t, .unspec);
    defer testing.allocator.free(flows);
    // 3, not 6: the interrupted pass's flows are discarded, not appended to.
    try testing.expectEqual(@as(usize, 3), flows.len);
    try testing.expectEqual(@as(usize, 2), t.requests);
}

test "dump engine: an exhausted DUMP_INTR budget errors without freeing twice" {
    // The W2-07 regression. Four interrupted attempts take the *error* return,
    // which is the one path where an errdefer fires — so a `deinit` in the
    // restart branch would free the already-freed buffer a second time. The
    // flows collected before each restart matter: they make the ArrayList own a
    // real allocation, without which the double free is a no-op.
    const id = goldenDumpIdentity();
    const intr = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR);
    var t: ScriptedTransport = .{
        .script = &.{
            &goldens.dump_reply_three_flows, &intr,
            &goldens.dump_reply_three_flows, &intr,
            &goldens.dump_reply_three_flows, &intr,
            &goldens.dump_reply_three_flows, &intr,
        },
        .pid = id.pid,
        .seq = id.seq,
    };
    try testing.expectError(error.InconsistentDump, dumpOver(testing.allocator, &t, .unspec));
    try testing.expectEqual(@as(usize, max_dump_attempts), t.requests);
    // The whole script was consumed: the budget is 4 attempts, not 3 or 5.
    try testing.expectEqual(t.script.len, t.pos);
}

/// A `dumpEach` visitor that counts calls and records the delivered flows.
const CollectingVisitor = struct {
    flows: std.ArrayList(Flow) = .empty,
    calls: usize = 0,

    fn visit(ctx: ?*anyopaque, flow: *const Flow) anyerror!void {
        const self: *CollectingVisitor = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        try self.flows.append(testing.allocator, flow.*);
    }

    fn deinit(self: *CollectingVisitor) void {
        self.flows.deinit(testing.allocator);
    }
};

test "F4: dumpEach (streaming) delivers the same flows as dump (collecting), one call per flow" {
    const id = goldenDumpIdentity();
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    var t: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, &done },
        .pid = id.pid,
        .seq = id.seq,
    };
    var v: CollectingVisitor = .{};
    defer v.deinit();
    try dumpEachOver(&t, .unspec, &v, CollectingVisitor.visit);

    try testing.expectEqual(@as(usize, 3), v.calls);
    try testing.expectEqual(@as(usize, 3), v.flows.items.len);
    try testing.expectEqual(@as(usize, 1), t.requests);

    // Cross-check against the materializing `dump` engine over an identical
    // script: same flows, same order.
    var t2: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, &done },
        .pid = id.pid,
        .seq = id.seq,
    };
    const flows = try dumpOver(testing.allocator, &t2, .unspec);
    defer testing.allocator.free(flows);
    try testing.expectEqual(flows.len, v.flows.items.len);
    for (flows, v.flows.items) |a, b| {
        try testing.expect(std.meta.eql(a.orig, b.orig));
    }
}

test "F4: dumpEach surfaces NLM_F_DUMP_INTR as an error instead of silently retrying" {
    // Unlike `dumpOver`, `dumpEach` cannot discard what it already delivered
    // to the visitor, so a restart must be reported, not swallowed.
    const id = goldenDumpIdentity();
    const intr = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR);
    var t: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, &intr },
        .pid = id.pid,
        .seq = id.seq,
    };
    var v: CollectingVisitor = .{};
    defer v.deinit();
    try testing.expectError(
        error.InconsistentDump,
        dumpEachOver(&t, .unspec, &v, CollectingVisitor.visit),
    );
    // The three flows before the restart WERE delivered (that's exactly why
    // this can't be silently retried like `dumpOver`) — and only one request
    // was sent, confirming there was no transparent retry attempt.
    try testing.expectEqual(@as(usize, 3), v.calls);
    try testing.expectEqual(@as(usize, 1), t.requests);
}

test "dump engine: a kernel error reply is mapped and stops the dump" {
    const id = goldenDumpIdentity();
    var err_dgram: [codec.header_len + 4]u8 = @splat(0);
    std.mem.writeInt(u32, err_dgram[0..4], err_dgram.len, native_endian);
    std.mem.writeInt(u16, err_dgram[4..6], codec.NLMSG_ERROR, native_endian);
    std.mem.writeInt(u32, err_dgram[8..12], id.seq, native_endian);
    std.mem.writeInt(u32, err_dgram[12..16], id.pid, native_endian);
    std.mem.writeInt(i32, err_dgram[16..20], -1, native_endian); // -EPERM
    var t: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, &err_dgram },
        .pid = id.pid,
        .seq = id.seq,
    };
    // The flows collected before the error are released by the engine's
    // errdefer; std.testing.allocator fails the test if they are not.
    try testing.expectError(error.AccessDenied, dumpOver(testing.allocator, &t, .unspec));
}

// ── A1 audit finding: dumpOver/dumpEachOver must not spin forever ──────────
// `dumpOver`/`dumpEachOver` carried the old unbounded reply loop forward when
// they were factored out of `Socket.dump` — unlike the sibling `awaitFlow`
// (C-06, F6), which got `max_await_messages` in the same W2 pass. `DumpError`
// already declared `error.TooManyMessages` (inherited from `netlink.DumpError`),
// which advertised a bound neither engine could ever hit — a kernel that
// answers every message matched-but-unrecognized (`NLMSG_NOOP`, `.skip`
// forever) and never sends `NLMSG_DONE` spun both loops with no upper bound.

/// A matched `NLMSG_NOOP`: `classifyDumpMessage` returns `.skip` for it
/// forever (never `.done`, `.restart` or an error), so a transport whose
/// `filler` is this datagram reproduces "the kernel never sends NLMSG_DONE".
fn noopDatagram(pid: u32, seq: u32) [codec.header_len]u8 {
    var b: [codec.header_len]u8 = @splat(0);
    std.mem.writeInt(u32, b[0..4], codec.header_len, native_endian);
    std.mem.writeInt(u16, b[4..6], codec.NLMSG_NOOP, native_endian);
    std.mem.writeInt(u16, b[6..8], codec.NLM_F_MULTI, native_endian);
    std.mem.writeInt(u32, b[8..12], seq, native_endian);
    std.mem.writeInt(u32, b[12..16], pid, native_endian);
    return b;
}

test "A1: dumpOver gives up instead of spinning when NLMSG_DONE never arrives" {
    const noop = noopDatagram(7, 42);
    var t: ScriptedTransport = .{ .filler = &noop, .pid = 7, .seq = 42 };
    try testing.expectError(error.TooManyMessages, dumpOver(testing.allocator, &t, .unspec));
    try testing.expectEqual(@as(usize, max_dump_messages), t.recvs);
    // One request, not a retry storm: the budget ends the attempt outright
    // (an endless reply stream is not `NLM_F_DUMP_INTR`, so it never reaches
    // the `attempt < max_dump_attempts` retry either).
    try testing.expectEqual(@as(usize, 1), t.requests);
}

test "A1: dumpEachOver gives up instead of spinning when NLMSG_DONE never arrives" {
    const noop = noopDatagram(7, 42);
    var t: ScriptedTransport = .{ .filler = &noop, .pid = 7, .seq = 42 };
    var v: CollectingVisitor = .{};
    defer v.deinit();
    try testing.expectError(
        error.TooManyMessages,
        dumpEachOver(&t, .unspec, &v, CollectingVisitor.visit),
    );
    try testing.expectEqual(@as(usize, max_dump_messages), t.recvs);
    try testing.expectEqual(@as(usize, 1), t.requests);
    try testing.expectEqual(@as(usize, 0), v.calls); // nothing to visit — every reply was a NOOP
}

test "A1: the dump budget is the delivered magnitude, not just any value" {
    // Pinned literally (a cap test must pin the delivered magnitude, not the
    // constant) and as the sibling pin in `netlink`'s own test of the same shape: asserting
    // `t.recvs == max_dump_messages` alone would follow the constant wherever
    // it goes and stay green through a shrink that silently breaks a large
    // legitimate dump, or a grow that quietly re-opens this spin.
    try testing.expectEqual(@as(u32, 65536), max_dump_messages);
}

// ── sweep CT-1 / CT-2 ───────────────────────────────────────────────────────

test "dump engine: at most max_flows payload messages per attempt (sweep CT-1)" {
    // The golden reply holds 3 flows. Cap 3: it fits exactly; cap 2: the third
    // payload message is refused. Everything the engine had collected is freed
    // (std.testing.allocator checks).
    const id = goldenDumpIdentity();
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    {
        var t: ScriptedTransport = .{ .script = &.{ &goldens.dump_reply_three_flows, &done }, .pid = id.pid, .seq = id.seq };
        const flows = try dumpOverLimit(testing.allocator, &t, .unspec, 3);
        defer testing.allocator.free(flows);
        try testing.expectEqual(@as(usize, 3), flows.len);
    }
    {
        var t: ScriptedTransport = .{ .script = &.{ &goldens.dump_reply_three_flows, &done }, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.TooManyMessages, dumpOverLimit(testing.allocator, &t, .unspec, 2));
        try testing.expectEqual(@as(usize, 1), t.requests); // an error, not a restart
    }
    // The shipped magnitude is pinned: 1 Mi flows = 256 MiB of `Flow`.
    try testing.expectEqual(@as(u32, 1 << 20), max_dump_flows);
}

test "dump engine: an interrupted dump is read to its DONE before the request is re-sent (sweep CT-2)" {
    // The kernel answers a request sent while the old dump is still running
    // with -EBUSY. First pass: a flagged record, its unflagged tail, then DONE.
    // The re-send must happen only after that DONE was consumed.
    const id = goldenDumpIdentity();
    var b1: [512]u8 = undefined;
    const flagged = goldenFirstMessage(&b1, id.pid, id.seq, wire.msg_ct_new);
    std.mem.writeInt(u16, b1[6..8], codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, native_endian);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    // Counts the requests seen at the time each datagram is handed out.
    const Probe = struct {
        inner: ScriptedTransport,
        requests_at_recv: [8]usize = @splat(0),
        fn nextSeq(self: *@This()) u32 {
            return self.inner.nextSeq();
        }
        fn portId(self: *const @This()) u32 {
            return self.inner.portId();
        }
        fn captureExtAck(self: *@This(), m: codec.Message) void {
            self.inner.captureExtAck(m);
        }
        fn send(self: *@This(), bytes: []const u8) SendError!void {
            return self.inner.send(bytes);
        }
        fn recvDatagram(self: *@This()) RecvError![]const u8 {
            if (self.inner.recvs < self.requests_at_recv.len)
                self.requests_at_recv[self.inner.recvs] = self.inner.requests;
            return self.inner.recvDatagram();
        }
    };
    var t: Probe = .{
        .inner = .{
            .script = &.{
                flagged, &goldens.dump_reply_three_flows, &done, // first pass: interrupted, drained to DONE
                &goldens.dump_reply_three_flows, &done, // second pass completes
            },
            .pid = id.pid,
            .seq = id.seq,
        },
    };
    const flows = try dumpOver(testing.allocator, &t, .unspec);
    defer testing.allocator.free(flows);
    try testing.expectEqual(@as(usize, 3), flows.len); // only the second pass
    try testing.expectEqual(@as(usize, 2), t.inner.requests);
    // Datagrams 0..2 belong to request 1, 3..4 to request 2.
    try testing.expectEqual(@as(usize, 1), t.requests_at_recv[2]);
    try testing.expectEqual(@as(usize, 2), t.requests_at_recv[3]);
    try testing.expectEqual(@as(usize, 5), t.inner.recvs);
}

test "dumpEach: an interrupted dump is drained, its tail not visited, before InconsistentDump (sweep CT-2)" {
    const id = goldenDumpIdentity();
    var b1: [512]u8 = undefined;
    const flagged = goldenFirstMessage(&b1, id.pid, id.seq, wire.msg_ct_new);
    std.mem.writeInt(u16, b1[6..8], codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, native_endian);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    var t: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, flagged, &goldens.dump_reply_three_flows, &done },
        .pid = id.pid,
        .seq = id.seq,
    };
    var v: CollectingVisitor = .{};
    defer v.deinit();
    try testing.expectError(error.InconsistentDump, dumpEachOver(&t, .unspec, &v, CollectingVisitor.visit));
    try testing.expectEqual(@as(usize, 3), v.calls); // the 3 before the flag; nothing after
    try testing.expectEqual(@as(usize, 4), t.recvs); // DONE consumed
    try testing.expectEqual(@as(usize, 1), t.requests);
}

// ── fix round (blind review) ────────────────────────────────────────────────

/// A CT_NEW message whose payload (1 byte) cannot hold the 4-byte nfgenmsg:
/// framing is fine, `decodeFlow` fails with `Truncated`.
fn badRecordDatagram(pid: u32, seq: u32) [codec.header_len + 1]u8 {
    var b: [codec.header_len + 1]u8 = @splat(0);
    std.mem.writeInt(u32, b[0..4], b.len, native_endian);
    std.mem.writeInt(u16, b[4..6], wire.msg_ct_new, native_endian);
    std.mem.writeInt(u16, b[6..8], codec.NLM_F_MULTI, native_endian);
    std.mem.writeInt(u32, b[8..12], seq, native_endian);
    std.mem.writeInt(u32, b[12..16], pid, native_endian);
    return b;
}

test "dump engine: a record that fails to decode drains the dump to DONE, the socket stays usable (sweep REV-CT-3)" {
    const id = goldenDumpIdentity();
    const bad = badRecordDatagram(id.pid, id.seq);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    // Request 1: bad record, more flows behind it, DONE. Request 2 on the
    // SAME transport: a clean dump.
    var t: ScriptedTransport = .{
        .script = &.{ &bad, &goldens.dump_reply_three_flows, &done, &goldens.dump_reply_three_flows, &done },
        .pid = id.pid,
        .seq = id.seq,
    };
    try testing.expectError(error.MalformedReply, dumpOver(testing.allocator, &t, .unspec));
    try testing.expectEqual(@as(usize, 3), t.recvs); // DONE of dump 1 consumed
    const flows = try dumpOver(testing.allocator, &t, .unspec);
    defer testing.allocator.free(flows);
    try testing.expectEqual(@as(usize, 3), flows.len);
    try testing.expectEqual(@as(usize, 2), t.requests);

    // dumpEach: same, and the flows behind the bad record are not visited.
    var t2: ScriptedTransport = .{
        .script = &.{ &bad, &goldens.dump_reply_three_flows, &done },
        .pid = id.pid,
        .seq = id.seq,
    };
    var v: CollectingVisitor = .{};
    defer v.deinit();
    try testing.expectError(error.MalformedReply, dumpEachOver(&t2, .unspec, &v, CollectingVisitor.visit));
    try testing.expectEqual(@as(usize, 3), t2.recvs);
    try testing.expectEqual(@as(usize, 0), v.calls);
}

test "EventIterator: a framing error is returned once, then the datagram is drained (sweep REV-CT-1)" {
    var buf: [512]u8 = undefined;
    const id = goldenDumpIdentity();
    const good = goldenFirstMessage(&buf, id.pid, id.seq, wire.msg_ct_new);
    var dgram: [512 + 16]u8 = @splat(0);
    @memcpy(dgram[0..good.len], good);
    // A second header claiming 200 bytes in a buffer that ends after 16.
    std.mem.writeInt(u32, dgram[good.len..][0..4], 200, native_endian);
    std.mem.writeInt(u16, dgram[good.len + 4 ..][0..2], wire.msg_ct_new, native_endian);
    var it: EventIterator = .{ .msgs = .{ .buf = dgram[0 .. good.len + 16] } };
    try testing.expect((try it.next()) != null);
    try testing.expectError(error.Truncated, it.next());
    try testing.expectEqual(@as(?Event, null), try it.next());
    try testing.expectEqual(@as(?Event, null), try it.next());
}

// ── EINVAL vs subsystem absent: remapped paths vs the one left ambiguous ───
// The real kernel condition (nf_conntrack_netlink genuinely unregistered) is
// not reproducible in this test binary — it needs a kernel built without the
// module, which is a host property, not something a netns can fake. Per
// `dumpFailure`/`flushFailure`'s doc comments: `dumpOver`/`dumpEachOver`
// already take `transport: anytype`, so an EINVAL reply is scripted through
// the existing `ScriptedTransport` fixture exactly like the EPERM test above.
// `flush`'s ACK has no such seam (it delegates wholesale to
// `netlink.Socket.awaitAckStrict`), so `flushFailure` is tested directly as
// the pure mapping it is — the same style `netlink`'s own `errorFromCode`/
// `writeErrorFromCode` tests use.

/// An `NLMSG_ERROR` datagram carrying `-EINVAL`, addressed to `(pid, seq)`.
fn einvalErrorDatagram(pid: u32, seq: u32) [codec.header_len + 4]u8 {
    var d: [codec.header_len + 4]u8 = @splat(0);
    std.mem.writeInt(u32, d[0..4], d.len, native_endian);
    std.mem.writeInt(u16, d[4..6], codec.NLMSG_ERROR, native_endian);
    std.mem.writeInt(u32, d[8..12], seq, native_endian);
    std.mem.writeInt(u32, d[12..16], pid, native_endian);
    std.mem.writeInt(i32, d[16..20], -@as(i32, @backingInt(linux.E.INVAL)), native_endian);
    return d;
}

test "dump engine: EINVAL is remapped to SubsystemUnavailable, not InvalidRequest" {
    // dump's request is buildDumpRequest(seq, family) — Family only, no
    // caller tuple — so it is well-formed by construction (dumpFailure).
    const id = goldenDumpIdentity();
    const einval = einvalErrorDatagram(id.pid, id.seq);
    var t: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, &einval },
        .pid = id.pid,
        .seq = id.seq,
    };
    try testing.expectError(error.SubsystemUnavailable, dumpOver(testing.allocator, &t, .unspec));
}

test "F4: dumpEach also remaps EINVAL to SubsystemUnavailable" {
    const id = goldenDumpIdentity();
    const einval = einvalErrorDatagram(id.pid, id.seq);
    var t: ScriptedTransport = .{
        .script = &.{&einval},
        .pid = id.pid,
        .seq = id.seq,
    };
    var v: CollectingVisitor = .{};
    defer v.deinit();
    try testing.expectError(
        error.SubsystemUnavailable,
        dumpEachOver(&t, .unspec, &v, CollectingVisitor.visit),
    );
}

test "get (awaitFlowOver) leaves EINVAL as InvalidRequest — a Tuple is caller data" {
    // get/delete carry a caller-supplied Tuple the kernel's own parser can
    // reject, so EINVAL stays genuinely ambiguous with a malformed request —
    // deliberately NOT remapped, unlike the dump path above.
    const einval = einvalErrorDatagram(7, 42);
    var t: ScriptedTransport = .{ .script = &.{&einval}, .pid = 7, .seq = 42 };
    try testing.expectError(error.InvalidRequest, awaitFlowOver(&t, 42));
}

test "flushFailure remaps InvalidRequest and passes every other error through" {
    try testing.expectEqual(error.SubsystemUnavailable, flushFailure(error.InvalidRequest));
    // A representative sample of the errors flush's ACK can otherwise carry —
    // none of them are EINVAL, so none should be touched.
    try testing.expectEqual(error.AccessDenied, flushFailure(error.AccessDenied));
    try testing.expectEqual(error.NotSupported, flushFailure(error.NotSupported));
    try testing.expectEqual(error.SystemResources, flushFailure(error.SystemResources));
    try testing.expectEqual(error.Unexpected, flushFailure(error.Unexpected));
}

// ── C-06 regression: awaitFlow must not spin forever ───────────────────────
// W2-nn (`conntrack` F6, campaign C-06): `awaitFlow` looped on `recvDatagram`
// until a message matching `(portid, seq)` arrived, with no upper bound — a
// kernel that answers neither `NLMSG_ERROR` nor `IPCTNL_MSG_CT_NEW` on that
// sequence spun the caller forever. Reuses `ScriptedTransport`, the same
// fixture `dumpOver`'s tests above already use.

test "awaitFlow errors out instead of looping forever on a never-matching reply" {
    // A datagram addressed to a different (pid, seq) than the one awaitFlow
    // is waiting for, so it is skipped forever instead of ever matching.
    const bogus = controlDatagram(999, 999, 0);
    var script_buf: [max_await_messages][]const u8 = undefined;
    for (&script_buf) |*s| s.* = &bogus;
    var t: ScriptedTransport = .{ .script = &script_buf, .pid = 1, .seq = 42 };
    try testing.expectError(error.TooManyMessages, awaitFlowOver(&t, 42));
    try testing.expectEqual(t.script.len, t.pos);
}

/// Dump scripts for `fuzzDumpEngine`, in the format `Smith.slice` reads (see
/// `testkit.fuzz`): a little-endian u32 length, then the octets a
/// `testkit.fuzz.Cursor` reads the scenario out of.
///
/// The layout, in the order `runDumpEngine` reads it:
///
/// ```text
/// [0]      the errno the NLMSG_ERROR datagram carries, negated
/// [1]      how many datagrams the script has, 1..16
/// [2..]    one selector per datagram: 0 = three flows, 1 = DUMP_INTR,
///          2 = DONE, 3 = NLMSG_ERROR, 4 = junk
/// [+1]     for a junk datagram, how many junk octets it carries
/// ```
///
/// ⛔ A script is not decoration here. The target's own comment says the W2-07
/// double free "needed four consecutive `NLM_F_DUMP_INTR`" — a sequence a
/// scripted unit test only reaches if somebody already suspects it. It opened
/// with `smith.value(u8)`, so outside `--fuzz` every draw was its minimum, in
/// order: errno 0, a ONE-datagram script, and selector 0 — a single reply with
/// no `NLMSG_DONE` behind it, which runs the transport off the end of its
/// script and errors out before the retry budget, the errdefer or the
/// ownership of the collected flows is touched at all. **One datagram, one
/// round, for ever.** Four consecutive INTRs is now seed three.
const dump_scripts = [_][]const u8{
    // A clean dump: three flows, then DONE.
    testkit.fuzz.seedHex("0102" ++ "0002"),
    // Two reply datagrams before the DONE — the collect-and-extend path.
    testkit.fuzz.seedHex("0103" ++ "000002"),
    // ⭐ Four consecutive DUMP_INTRs, then a clean dump. This is the shape the
    // W2-07 double free needed, spelled out rather than hoped for.
    testkit.fuzz.seedHex("0107" ++ "01010101" ++ "0002"),
    // Enough INTRs to exhaust the retry budget.
    testkit.fuzz.seedHex("010c" ++ "010101010101010101010101"),
    // An NLMSG_ERROR carrying -EPERM, and one carrying -EINVAL.
    testkit.fuzz.seedHex("0101" ++ "03"),
    testkit.fuzz.seedHex("1601" ++ "03"),
    // An error AFTER flows have been collected: the errdefer path, which is
    // the one that has to free what was gathered.
    testkit.fuzz.seedHex("0102" ++ "0003"),
    // Junk of two different lengths, then a DONE.
    testkit.fuzz.seedHex("0103" ++ "0440" ++ "02"),
    testkit.fuzz.seedHex("0102" ++ "0400" ++ "02"),
    // A bare DONE: an empty dump, which is legal.
    testkit.fuzz.seedHex("0101" ++ "02"),
    // Flows with no terminator: the transport runs off the end of its script,
    // which is what the collapsed harness ran every single round.
    testkit.fuzz.seedHex("0101" ++ "00"),
};

test "fuzz: the dump engine survives any interleaving of dump replies" {
    try testing.fuzz({}, fz.fuzzScript(fuzzDumpEngine, 512), .{ .corpus = &dump_scripts });
}

test "corpus: every dump script drives the engine, and the collected count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets, through the SAME `runDumpEngine`.
    //
    // ⛔ There is no acceptance number to pin: `dumpOver` returning an error is
    // the expected outcome for most of these, and returning an empty slice is
    // the expected outcome for a bare DONE. `flows` — the total number of
    // conntrack entries actually decoded and handed back — is what the
    // collapsed harness could never produce, because its one-datagram script
    // had no terminator and the engine errored out before collecting
    // anything. `intr` pins that the DUMP_INTR retry path really is entered.
    var flows: usize = 0;
    var intr: usize = 0;
    var completed: usize = 0;
    for (dump_scripts) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script_bytes: [512]u8 = undefined;
        const script_len: usize = smith.slice(&script_bytes);
        const r = try runDumpEngine(script_bytes[0..script_len], 0);
        flows += r.flows;
        intr += r.intrs;
        if (r.completed) completed += 1;
    }
    try testing.expectEqual(@as(usize, 9), flows);
    try testing.expectEqual(@as(usize, 25), intr);
    try testing.expectEqual(@as(usize, 4), completed);

    // The "before" measurement, executable: the empty script is exactly the
    // collapsed harness — every `Cursor` read is 0, which is every `Smith`
    // ranged draw's minimum — and it collects nothing.
    const before = try runDumpEngine(&.{}, 0);
    try testing.expectEqual(@as(usize, 0), before.flows);
    try testing.expect(!before.completed);
}

/// The dump *engine* had no fuzz reach at all — `wire.zig`'s harness stops at
/// `decodeFlow`, so nothing exercised the retry budget, the errdefer or the
/// ownership of the collected flows. This drives `dumpOver` with an arbitrary
/// interleaving of the datagram kinds a kernel can send, on `std.testing`'s
/// allocator, so a leak, a double free or a use-after-free on any exit path is a
/// finding rather than a silent survivor. (The W2-07 double free needed four
/// consecutive `NLM_F_DUMP_INTR`, which is exactly the kind of sequence a
/// scripted unit test only reaches if somebody already suspects it.)
fn fuzzDumpEngine(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var script_bytes: [512]u8 = undefined;
    // Which request the scripted reply answers (0 = the original table dump).
    const kind: u8 = src.valueRangeAtMost(u8, 0, 7);
    // ⚠ The draw is here rather than inside `runDumpEngine` on purpose:
    // `check-fuzz-reach` reads the target's own body, so a harness that draws
    // through a helper is reported as making no `Smith` draw at all.
    const script_len: usize = src.slice(&script_bytes);
    const r = try runDumpEngine(script_bytes[0..script_len], kind);
    std.mem.doNotOptimizeAway(r);
    if (r.completed) fz.mark(.parsed) else fz.mark(.rejected);
}

/// One run of the dump engine over a scripted interleaving, returning what it
/// collected. Shared by the fuzz target and its corpus guard so the guard
/// drives the SAME engine.
///
/// ⚠ Every choice is read out of ONE `smith.slice`, through a
/// `testkit.fuzz.Cursor` — see `dump_scripts` for the layout and for what the
/// old `smith.value(u8)` opening cost. A `Smith` scalar draw reads eight input
/// octets as a little-endian u64 and returns the range MINIMUM unless the
/// whole word falls inside the range, and after the first short read `Smith`
/// discards the rest of the input, so every later draw was its minimum too.
const EngineRun = struct {
    flows: usize,
    intrs: usize,
    completed: bool,
};

fn runDumpEngine(script_bytes: []const u8, kind: u8) !EngineRun {
    var c: testkit.fuzz.Cursor = .{ .bytes = script_bytes };

    const id = goldenDumpIdentity();
    const intr = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);

    var failed: [codec.header_len + 4]u8 = @splat(0);
    std.mem.writeInt(u32, failed[0..4], failed.len, native_endian);
    std.mem.writeInt(u16, failed[4..6], codec.NLMSG_ERROR, native_endian);
    std.mem.writeInt(u32, failed[8..12], id.seq, native_endian);
    std.mem.writeInt(u32, failed[12..16], id.pid, native_endian);
    std.mem.writeInt(i32, failed[16..20], -@as(i32, c.byte()), native_endian);

    var junk: [128]u8 = @splat(0);

    // Datagrams of the other record kinds, built once per run.
    var fba_buf: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&fba_buf);
    const fg = fba.allocator();
    const fix: Fix = .{ .pid = id.pid, .seq = id.seq };
    const marked = threeFlows(fg, fix) catch unreachable;
    const sp = statsPayloadOf(fg, 2, 9) catch unreachable;
    const cpu_dg = datagramOf(fg, id.pid, id.seq, &.{.{ .ty = ext.msg_ct_get_stats_cpu, .payload = sp }}) catch unreachable;
    const xs_dg = datagramOf(fg, id.pid, id.seq, &.{.{ .ty = ext.msg_exp_stats_reply, .payload = sp }}) catch unreachable;
    const ep = expectPayloadOf(fg, 5) catch unreachable;
    const exp_dg = datagramOf(fg, id.pid, id.seq, &.{.{ .ty = ext.msg_exp_new, .payload = ep }}) catch unreachable;

    const first: []const u8 = switch (kind) {
        1, 2, 3, 7 => marked,
        4 => cpu_dg,
        5 => exp_dg,
        6 => xs_dg,
        else => &goldens.dump_reply_three_flows,
    };
    var script: [16][]const u8 = undefined;
    const n: usize = c.ranged(1, script.len);
    var intrs: usize = 0;
    for (script[0..n]) |*d| {
        d.* = switch (c.ranged(0, 4)) {
            0 => first,
            1 => blk: {
                intrs += 1;
                break :blk &intr;
            },
            2 => &done,
            3 => &failed,
            else => blk: {
                const jn: usize = c.ranged(0, junk.len);
                for (junk[0..jn]) |*b| b.* = c.byte();
                break :blk junk[0..jn];
            },
        };
    }

    const gpa = testing.allocator;
    var t: ScriptedTransport = .{ .script = script[0..n], .pid = id.pid, .seq = id.seq };
    const failed_run: EngineRun = .{ .flows = 0, .intrs = intrs, .completed = false };
    switch (kind) {
        0 => { // the original: a plain table dump
            const flows = dumpOver(gpa, &t, .unspec) catch return failed_run;
            defer gpa.free(flows);
            return .{ .flows = flows.len, .intrs = intrs, .completed = true };
        },
        1 => { // a filtered dump: whatever comes back satisfies the filter
            const q: ext.FlowQuery = .{ .filter = .{ .mark = .{ .value = 2 } } };
            const flows = dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = q }, max_dump_flows) catch return failed_run;
            defer gpa.free(flows);
            for (flows) |fl| try testing.expectEqual(@as(?u32, 2), fl.mark);
            if (flows.len != 0) fz.see(.eng_filter_kept);
            if (t.recvs != 0 and flows.len == 0) fz.see(.eng_filter_dropped);
            return .{ .flows = flows.len, .intrs = intrs, .completed = true };
        },
        2 => { // zero-counters: one request, ever
            const flows = dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .kind = .zero_counters } }, max_dump_flows) catch {
                try testing.expect(t.requests <= 1);
                fz.see(.eng_zero);
                return failed_run;
            };
            defer gpa.free(flows);
            try testing.expect(t.requests <= 1);
            fz.see(.eng_zero);
            return .{ .flows = flows.len, .intrs = intrs, .completed = true };
        },
        7 => { // a returned-flow bound of 2 over three flows: drained, never more than one request
            const flows = dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .max_flows = 2 } }, max_dump_flows) catch |e| {
                if (e == error.TooManyMessages) fz.see(.eng_bound);
                return failed_run;
            };
            defer gpa.free(flows);
            try testing.expect(flows.len <= 2);
            return .{ .flows = flows.len, .intrs = intrs, .completed = true };
        },
        3 => { // zero-counters with a filter: refused, nothing sent
            try testing.expectError(error.InvalidRequest, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .kind = .zero_counters, .filter = .{ .zone = 1 } } }, max_dump_flows));
            try testing.expectEqual(@as(usize, 0), t.requests);
            fz.see(.eng_zero_refused);
            return failed_run;
        },
        4 => {
            const got = dumpGeneric(CpuStats, ext.decodeCpuStats, ext.msg_ct_get_stats_cpu, gpa, &t, .{ .fixed = ext.buildStatsCpuDump(0) }, max_dump_flows) catch return failed_run;
            defer gpa.free(got);
            if (got.len != 0) fz.see(.eng_cpu);
            return .{ .flows = got.len, .intrs = intrs, .completed = true };
        },
        5 => {
            const got = dumpGeneric(Expect, ext.decodeExpect, ext.msg_exp_new, gpa, &t, .{ .fixed = ext.buildExpectDump(0, .unspec) }, max_dump_flows) catch return failed_run;
            defer gpa.free(got);
            if (got.len != 0) fz.see(.eng_expect);
            return .{ .flows = got.len, .intrs = intrs, .completed = true };
        },
        else => {
            const got = dumpGeneric(ExpectStats, ext.decodeExpectStats, ext.msg_exp_stats_reply, gpa, &t, .{ .fixed = ext.buildExpectStatsDump(0) }, max_dump_flows) catch return failed_run;
            defer gpa.free(got);
            if (got.len != 0) fz.see(.eng_expect_stats);
            return .{ .flows = got.len, .intrs = intrs, .completed = true };
        },
    }
}

// ── live tests (real kernel; skip cleanly when they cannot run) ─────────────
//
// Full coverage needs CAP_NET_ADMIN in a network namespace:
//
//     unshare -rn zig build test-conntrack
//
// Without it the ctnetlink socket still opens but every operation answers
// EPERM, and without `nf_conntrack` the kernel answers EPERM/EOPNOTSUPP too —
// in both cases the tests below print a SKIPPED line and pass. The repo's
// plain `zig build test` must stay green for an unprivileged user.

// `liveSocket` reports "no live kernel access here" via `error.SkipZigTest`
// (`testkit.skip`), never via a bare `return;`. A bare `return;` inside a Zig
// test body PASSES the test — the summary line still reads `N/N pass,
// 0 skipped` — so an unprivileged CI run that can never reach the kernel
// path would certify these tests every time without ever exercising them.
// `error.SkipZigTest` is the only outcome the test runner counts as a skip.
fn liveSocket(what: []const u8) !Socket {
    if (builtin.os.tag != .linux) return testkit.skip("conntrack {s} test: needs Linux", .{what});
    var sock = Socket.open(testing.allocator) catch |err|
        return testkit.skip(
            "LIVE conntrack {s} test: cannot open a NETLINK_NETFILTER socket ({s}).",
            .{ what, @errorName(err) },
        );
    // Never let a live test hang a CI run: no ctnetlink reply takes seconds.
    sock.setRecvTimeout(5000) catch {};
    return sock;
}

test "live: dump the conntrack table over a real ctnetlink socket" {
    var sock = try liveSocket("dump");
    defer sock.close();

    const flows = sock.dump(.unspec) catch |err| switch (err) {
        // EPERM (no CAP_NET_ADMIN) / EOPNOTSUPP (nf_conntrack absent, folded
        // into InvalidRequest by netlink.errorFromCode) / EINVAL (nf_conntrack
        // absent too, but distinguished as SubsystemUnavailable — see
        // `dumpFailure`; both spellings mean the same "not loaded here").
        error.AccessDenied,
        error.InvalidRequest,
        error.SubsystemUnavailable,
        error.WouldBlock,
        error.Unexpected,
        => return testkit.skip(
            "LIVE conntrack dump test: the kernel refused the dump ({s}) — " ++
                "needs CAP_NET_ADMIN and a loaded nf_conntrack.",
            .{@errorName(err)},
        ),
        else => return err,
    };
    defer testing.allocator.free(flows);

    // Whatever came back must be internally consistent.
    for (flows) |f| {
        try testing.expect(f.orig.isComplete());
        try testing.expect(f.reply.isComplete());
        try testing.expect(f.family == .ipv4 or f.family == .ipv6);
        try testing.expectEqual(f.family, f.orig.family());
        const proto = f.orig.proto.?;
        if (proto == IPPROTO.TCP or proto == IPPROTO.UDP) {
            try testing.expect(f.orig.src_port != null);
            try testing.expect(f.orig.dst_port != null);
        }
    }
    // Success-path diagnostic: gated because scripts/lib/test-lib.sh treats any
    // stderr from a passing step as a failure — a rule that only holds if
    // passing tests stay silent.
    if (verboseSkip()) std.debug.print("\nLIVE conntrack dump: {d} flow(s) decoded.\n", .{flows.len});
}

test "live: insert -> get -> dump -> delete round-trip (needs a netns)" {
    var sock = try liveSocket("round-trip");
    defer sock.close();

    // Documentation-range addresses (RFC 5737) on high ports: nothing real can
    // collide with this tuple.
    const orig: Tuple = .{
        .src = .{ .v4 = .{ 198, 51, 100, 17 } },
        .dst = .{ .v4 = .{ 203, 0, 113, 42 } },
        .proto = IPPROTO.UDP,
        .src_port = 59321,
        .dst_port = 59322,
    };
    const spec: NewSpec = .{
        .orig = orig,
        .reply = orig.invert(),
        .timeout = 120,
        .mark = 0x5a5a,
        // IPS_CONFIRMED is mandatory here: the kernel diffs the status we send
        // against the one it already put on the fresh entry and rejects a
        // request that would clear IPS_CONFIRMED with EBUSY (see NewSpec.status).
        .status = IPS.SEEN_REPLY | IPS.CONFIRMED,
    };

    sock.insert(.ipv4, spec) catch |err| switch (err) {
        error.AccessDenied,
        error.NotSupported,
        error.InvalidRequest,
        error.WouldBlock,
        error.Unexpected,
        => return testkit.skip(
            "LIVE conntrack round-trip test: insert refused ({s}{s}{s}) — " ++
                "run it as `unshare -rn zig build test-conntrack`.",
            .{
                @errorName(err),
                if (sock.lastErrorMessage().len > 0) ": " else "",
                sock.lastErrorMessage(),
            },
        ),
        error.Exists => return testkit.skip(
            "LIVE conntrack round-trip test: the test tuple is already tracked.",
            .{},
        ),
        else => return err,
    };
    // From here on the entry exists and must be cleaned up on any failure.
    errdefer sock.delete(.ipv4, .orig, orig, null) catch {};

    // `insert` is create-and-exclusive (`NLM_F_EXCL`): the same tuple again is EEXIST.
    try testing.expectError(error.Exists, sock.insert(.ipv4, spec));

    // `update` carries an ACK request and changes the entry in place: the mark and the
    // timeout of the live entry follow, and the call returns (a missing `NLM_F_ACK` makes
    // the kernel stay silent and the wait time out).
    var upd = spec;
    upd.timeout = 30;
    try sock.update(.ipv4, upd);
    const after = (try sock.get(.ipv4, .orig, orig)) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u32, 0x5a5a), after.mark.?);
    try testing.expect(after.timeout.? <= 30);

    // A reason left over from an earlier failed request must not survive a request that
    // succeeds: `get` and `statsGlobal` both clear it before they wait.
    sock.nl.ext_ack_len = 3;
    _ = (try sock.get(.ipv4, .orig, orig)) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 0), sock.lastErrorMessage().len);
    sock.nl.ext_ack_len = 3;
    _ = try sock.statsGlobal();
    try testing.expectEqual(@as(usize, 0), sock.lastErrorMessage().len);

    // 1) get it back by its original tuple.
    const got = (try sock.get(.ipv4, .orig, orig)) orelse return error.TestUnexpectedResult;
    try testing.expect(got.orig.src.?.eql(orig.src.?));
    try testing.expectEqual(@as(u16, 59321), got.orig.src_port.?);
    try testing.expectEqual(@as(u16, 59322), got.reply.src_port.?);
    try testing.expectEqual(@as(u32, 0x5a5a), got.mark.?);
    try testing.expect(got.timeout.? <= 120);
    try testing.expect(got.hasStatus(IPS.SEEN_REPLY | IPS.CONFIRMED));
    try testing.expect(got.id != null);

    // 2) …and by the reply tuple, which must name the same entry.
    const via_reply = (try sock.get(.ipv4, .reply, orig.invert())) orelse
        return error.TestUnexpectedResult;
    try testing.expectEqual(got.id.?, via_reply.id.?);

    // 3) it shows up in a dump exactly once.
    const flows = try sock.dump(.ipv4);
    defer testing.allocator.free(flows);
    var seen: usize = 0;
    for (flows) |f| {
        if (f.id == got.id) seen += 1;
    }
    try testing.expectEqual(@as(usize, 1), seen);

    // 4) a compare-and-delete against the wrong id must not remove anything.
    try testing.expectError(
        error.NotFound,
        sock.delete(.ipv4, .orig, orig, got.id.? ^ 0xffff_ffff),
    );
    try testing.expect((try sock.get(.ipv4, .orig, orig)) != null);

    // 5) …and against the right one removes exactly it.
    try sock.delete(.ipv4, .orig, orig, got.id.?);
    try testing.expectEqual(@as(?Flow, null), try sock.get(.ipv4, .orig, orig));
    try testing.expectError(error.NotFound, sock.delete(.ipv4, .orig, orig, null));

    // Success-path diagnostic: gated because scripts/lib/test-lib.sh treats any
    // stderr from a passing step as a failure — a rule that only holds if
    // passing tests stay silent.
    if (verboseSkip()) std.debug.print(
        "\nLIVE conntrack round-trip: insert/get/dump/delete OK (id 0x{x}).\n",
        .{got.id.?},
    );
}

/// Whether conntrack event delivery is off in this namespace: the sysctl
/// `/proc/sys/net/netfilter/nf_conntrack_events` reads `0`, or it does not exist (the file is
/// there only when the kernel has `CONFIG_NF_CONNTRACK_EVENTS`, so a missing one means no
/// event is ever sent). Any other failure to open it counts as "not disabled".
fn eventsDisabled() bool {
    const fd_rc = linux.open("/proc/sys/net/netfilter/nf_conntrack_events", .{ .CLOEXEC = true }, 0);
    switch (linux.errno(fd_rc)) {
        .SUCCESS => {},
        .NOENT => return true,
        else => return false,
    }
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var b: [1]u8 = undefined;
    const n = linux.read(fd, &b, 1);
    return linux.errno(n) == .SUCCESS and n == 1 and b[0] == '0';
}

test "live: an event socket sees the flow another socket creates" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var events = Socket.openEvents(testing.allocator, Group.all_conntrack) catch |err|
        return testkit.skip(
            "LIVE conntrack event test: cannot bind the conntrack event groups ({s}) — " ++
                "needs CAP_NET_ADMIN.",
            .{@errorName(err)},
        );
    defer events.close();
    // The kernel may deliver nothing at all (events compiled out); a bounded
    // wait keeps the test from hanging and turns that into a SKIP.
    events.setRecvTimeout(2000) catch {};

    var ctl = try liveSocket("event");
    defer ctl.close();

    const orig: Tuple = .{
        .src = .{ .v4 = .{ 198, 51, 100, 18 } },
        .dst = .{ .v4 = .{ 203, 0, 113, 43 } },
        .proto = IPPROTO.UDP,
        .src_port = 59421,
        .dst_port = 59422,
    };
    ctl.insert(.ipv4, .{ .orig = orig, .reply = orig.invert(), .timeout = 60 }) catch |err|
        return testkit.skip("LIVE conntrack event test: insert refused ({s}).", .{@errorName(err)});
    defer ctl.delete(.ipv4, .orig, orig, null) catch {};

    // The insert queued a NEW event before its ACK came back, so the first
    // datagrams are already waiting; the loop is the caller-owned seam.
    var found = false;
    var datagrams: usize = 0;
    while (datagrams < 8 and !found) : (datagrams += 1) {
        var it = events.nextEvents() catch |err| {
            // An insert that succeeded queued a NEW event for a socket subscribed to the
            // conntrack groups; its absence is a failure unless the namespace has events
            // switched off (`net.netfilter.nf_conntrack_events = 0`).
            if (!eventsDisabled()) return err;
            return testkit.skip("LIVE conntrack event test: nf_conntrack_events is 0 ({s}).", .{@errorName(err)});
        };
        while (try it.next()) |ev| {
            if (ev.flow.orig.src_port == 59421 and ev.kind == .new) found = true;
        }
    }
    try testing.expect(found);
    // Success-path diagnostic: gated because scripts/lib/test-lib.sh treats any
    // stderr from a passing step as a failure — a rule that only holds if
    // passing tests stay silent.
    if (verboseSkip()) std.debug.print("\nLIVE conntrack events: NEW event observed for the inserted flow.\n", .{});
}

test "live: filtered dumps, statistics, expectations and the receive buffer (needs a netns)" {
    var sock = try liveSocket("extras");
    defer sock.close();

    const mk = struct {
        fn tuple(port: u16) Tuple {
            return .{
                .src = .{ .v4 = .{ 198, 51, 100, 19 } },
                .dst = .{ .v4 = .{ 203, 0, 113, 44 } },
                .proto = IPPROTO.UDP,
                .src_port = port,
                .dst_port = 59523,
            };
        }
    };
    const marks = [_]u32{ 0x0100, 0x0200, 0x0300 };
    var inserted: usize = 0;
    defer for (0..inserted) |i| sock.delete(.ipv4, .orig, mk.tuple(@intCast(59510 + i)), null) catch {};
    for (marks, 0..) |m, i| {
        const t = mk.tuple(@intCast(59510 + i));
        sock.insert(.ipv4, .{ .orig = t, .reply = t.invert(), .timeout = 60, .mark = m }) catch |err|
            return testkit.skip("LIVE conntrack extras test: insert refused ({s}).", .{@errorName(err)});
        inserted += 1;
    }

    // Filtered dump: only the flow whose mark matches comes back, and an
    // unfiltered dump still has all three.
    {
        const hit = try sock.dumpWith(.{ .family = .ipv4, .filter = .{ .mark = .{ .value = 0x0200 } } });
        defer testing.allocator.free(hit);
        for (hit) |f| try testing.expectEqual(@as(?u32, 0x0200), f.mark);
        var ours: usize = 0;
        for (hit) |f| ours += @intFromBool(f.orig.src_port == 59511);
        try testing.expectEqual(@as(usize, 1), ours);
        // A masked filter: the high byte only, so the 0x0100 and 0x0200
        // flows are 0x01xx and 0x02xx.
        const masked = try sock.dumpWith(.{ .family = .ipv4, .filter = .{ .mark = .{ .value = 0x0300, .mask = 0xff00 } } });
        defer testing.allocator.free(masked);
        for (masked) |f| try testing.expectEqual(@as(u32, 0x0300), (f.mark orelse 0) & 0xff00);
        // The zone filter: nothing of ours is in zone 9.
        const z9 = try sock.dumpWith(.{ .filter = .{ .zone = 9 } });
        defer testing.allocator.free(z9);
        for (z9) |f| try testing.expectEqual(@as(?u16, 9), f.zone);
    }
    // The other lists answer (they may well be empty) and never hand back a
    // flow the filter refuses.
    inline for (.{ ext.DumpKind.dying, ext.DumpKind.unconfirmed }) |kind| {
        const l = try sock.dumpWith(.{ .kind = kind });
        testing.allocator.free(l);
    }

    // Statistics: the table holds at least our three flows and has a bound.
    const g = try sock.statsGlobal();
    try testing.expect(g.entries >= marks.len);
    try testing.expect(g.max_entries > 0);
    const cpus = try sock.statsCpu();
    defer testing.allocator.free(cpus);
    try testing.expect(cpus.len >= 1);
    var inserts: u64 = 0;
    for (cpus) |c| inserts += c.insert;
    try testing.expect(inserts >= marks.len);
    // Expectation statistics: one record per CPU, at least one (the reply type
    // is 0x0103 on a real kernel, measured; previously this read an empty
    // slice for ever). A kernel without the expectation subsystem answers an
    // error instead, which is not a failure here.
    if (sock.statsExpect()) |es| {
        defer testing.allocator.free(es);
        try testing.expect(es.len >= 1);
        try testing.expectEqual(cpus.len, es.len);
    } else |err| switch (err) {
        error.SubsystemUnavailable, error.InvalidRequest => {},
        else => return err,
    }

    // Expectations: the table is empty in a fresh namespace, and the call works.
    const exps = sock.dumpExpect(.unspec) catch |err| switch (err) {
        error.SubsystemUnavailable, error.InvalidRequest => return,
        else => return err,
    };
    testing.allocator.free(exps);

    // Receive buffer: ask, read back what the kernel granted.
    try sock.setRecvBuffer(1 << 20);
    try testing.expect(try sock.recvBufferSize() >= 1 << 19);
}

test "live: expectation create, delete and flush against the kernel (needs a netns)" {
    var sock = try liveSocket("expectation");
    defer sock.close();

    // A master flow the kernel tracks. It has no helper, and no helper module
    // can be loaded from a test, so a successful create is out of reach here:
    // what the kernel does answer is checked, in the order it checks it.
    const master: Tuple = .{
        .src = .{ .v4 = .{ 198, 51, 100, 21 } },
        .dst = .{ .v4 = .{ 203, 0, 113, 21 } },
        .proto = IPPROTO.TCP,
        .src_port = 59421,
        .dst_port = 21,
    };
    const absent: Tuple = .{
        .src = .{ .v4 = .{ 198, 51, 100, 22 } },
        .dst = .{ .v4 = .{ 203, 0, 113, 22 } },
        .proto = IPPROTO.TCP,
        .src_port = 59422,
        .dst_port = 21,
    };
    var data = master;
    data.src_port = 0;
    data.dst_port = 40000;
    var mask = master;
    mask.src = .{ .v4 = @splat(255) };
    mask.dst = .{ .v4 = @splat(255) };
    mask.src_port = 0;
    mask.dst_port = 65535;

    sock.insert(.ipv4, .{ .orig = master, .reply = master.invert(), .timeout = 120, .status = IPS.SEEN_REPLY | IPS.CONFIRMED }) catch |err| switch (err) {
        error.AccessDenied, error.NotSupported, error.InvalidRequest, error.WouldBlock, error.Unexpected, error.SubsystemUnavailable => return testkit.skip(
            "LIVE conntrack expectation test: insert refused ({s}) — run it as `unshare -rn zig build test-conntrack`.",
            .{@errorName(err)},
        ),
        error.Exists => return testkit.skip("LIVE conntrack expectation test: the test tuple is already tracked.", .{}),
        else => return err,
    };
    defer sock.delete(.ipv4, .orig, master, null) catch {};

    const spec: ExpectSpec = .{ .master = master, .tuple = data, .mask = mask, .timeout = 60 };

    // Master not tracked: ENOENT, before anything else is looked at.
    var absent_spec = spec;
    absent_spec.master = absent;
    try testing.expectError(error.NotFound, sock.createExpect(.ipv4, absent_spec));
    // Master tracked but helper-less: EOPNOTSUPP. This one is also what shows
    // that the three tuples and the timeout parse (a bad frame is EINVAL).
    try testing.expectError(error.NotSupported, sock.createExpect(.ipv4, spec));
    // Other protocols parse as well (an ICMP tuple needs type, code and id;
    // a port-carrying one needs both ports; the builder insists on both, see
    // `ext.buildExpectNew`).
    {
        var ic = spec;
        ic.tuple = .{ .src = master.src, .dst = master.dst, .proto = IPPROTO.ICMP, .icmp_type = 8, .icmp_code = 0, .icmp_id = 5 };
        ic.mask = ic.tuple;
        try testing.expectError(error.NotSupported, sock.createExpect(.ipv4, ic));
        var gre = spec;
        gre.tuple.proto = 47;
        try testing.expectError(error.NotSupported, sock.createExpect(.ipv4, gre));
    }
    // Same with a helper name no module serves (a real name could make the
    // kernel load its module, a side effect a test must not have).
    var named = spec;
    named.helper = "zzlive0";
    try testing.expectError(error.NotSupported, sock.createExpect(.ipv4, named));
    // The helper name's NUL is load-bearing: the same frame with the NUL
    // counted out of the attribute length (what ti-mo/conntrack sends) is
    // refused by the kernel's attribute policy.
    {
        const seq = sock.nextSeq();
        const req = try ext.buildExpectNew(testing.allocator, seq, .ipv4, named);
        defer testing.allocator.free(req);
        const name_attr = req.len - 12; // the helper is the last attribute: 4 + "zzlive0\x00"
        try testing.expectEqual(@as(u16, 12), std.mem.readInt(u16, req[name_attr..][0..2], builtin.cpu.arch.endian()));
        std.mem.writeInt(u16, req[name_attr..][0..2], 11, builtin.cpu.arch.endian());
        try sock.send(req);
        try testing.expectError(error.InvalidRequest, sock.awaitAck(seq));
    }

    // Update: without CREATE the kernel looks the expectation up, so an absent
    // one is ENOENT — after the master, tuple and mask parsed.
    try testing.expectError(error.NotFound, sock.updateExpect(.ipv4, spec));
    {
        var timed = spec;
        timed.timeout = 5;
        try testing.expectError(error.NotFound, sock.updateExpect(.ipv4, timed));
    }
    // Delete by helper name: no expectation of that helper (nor a helper by
    // that name) is not an error (measured; a delete by tuple is ENOENT).
    try sock.deleteExpectsByHelper(.ipv4, "zzlive0");
    try sock.deleteExpectsByHelper(.unspec, "0123456789abcde");
    // `CTA_HELP` on insert: a name no module serves is refused by the kernel.
    {
        const hm: Tuple = .{
            .src = .{ .v4 = .{ 198, 51, 100, 30 } },
            .dst = .{ .v4 = .{ 203, 0, 113, 30 } },
            .proto = IPPROTO.TCP,
            .src_port = 59423,
            .dst_port = 21,
        };
        const hs: NewSpec = .{ .orig = hm, .reply = hm.invert(), .timeout = 120, .helper = "zzlive0" };
        try testing.expectError(error.NotSupported, sock.insert(.ipv4, hs));
        // The NUL is load-bearing here too: counted out of the name attribute
        // (the last 12 bytes: 4 header + "zzlive0\x00"), the same frame is
        // EINVAL from the attribute policy, so the NotSupported above is the
        // kernel having read the name.
        const seq = sock.nextSeq();
        const req = try wire.buildNewRequest(testing.allocator, seq, .ipv4, codec.NLM_F_REQUEST | codec.NLM_F_ACK |
            codec.NLM_F_EXCL | codec.NLM_F_CREATE, hs);
        defer testing.allocator.free(req);
        const name_attr = req.len - 12;
        try testing.expectEqual(@as(u16, 16), std.mem.readInt(u16, req[name_attr - 4 ..][0..2], builtin.cpu.arch.endian())); // the CTA_HELP nest
        try testing.expectEqual(@as(u16, 12), std.mem.readInt(u16, req[name_attr..][0..2], builtin.cpu.arch.endian()));
        std.mem.writeInt(u16, req[name_attr..][0..2], 11, builtin.cpu.arch.endian());
        try sock.send(req);
        try testing.expectError(error.InvalidRequest, sock.awaitAck(seq));
    }

    // Delete: nothing there (ENOENT, and the tuple parsed), with and without
    // an id; flush of the empty table works and leaves it empty.
    try testing.expectError(error.NotFound, sock.deleteExpect(.ipv4, .{ .tuple = data }));
    try testing.expectError(error.NotFound, sock.deleteExpect(.ipv4, .{ .tuple = data, .id = 7, .zone = 0 }));
    try sock.flushExpect(.ipv4);
    const left = try sock.dumpExpect(.unspec);
    defer testing.allocator.free(left);
    try testing.expectEqual(@as(usize, 0), left.len);
}

test "live: without CAP_NET_ADMIN every expectation write is AccessDenied (EPERM from the kernel)" {
    var sock = try liveSocket("expectation EPERM");
    defer sock.close();
    const t: Tuple = .{
        .src = .{ .v4 = .{ 198, 51, 100, 31 } },
        .dst = .{ .v4 = .{ 203, 0, 113, 31 } },
        .proto = IPPROTO.TCP,
        .src_port = 0,
        .dst_port = 40001,
    };
    // A privileged socket (the `unshare -rn` run) answers ENOENT for a delete
    // of nothing; the checks below are for the run where it answers EPERM.
    sock.deleteExpect(.ipv4, .{ .tuple = t }) catch |err| switch (err) {
        error.AccessDenied => {},
        error.NotFound => return testkit.skip("LIVE conntrack expectation EPERM test: the socket has CAP_NET_ADMIN.", .{}),
        else => return err,
    };
    try testing.expectError(error.AccessDenied, sock.deleteExpect(.ipv4, .{ .tuple = t }));
    try testing.expectError(error.AccessDenied, sock.flushExpect(.ipv4));
    try testing.expectError(error.AccessDenied, sock.createExpect(.ipv4, .{ .master = t, .tuple = t, .mask = t }));
    // Update and delete-by-helper go through the same capability check; a name the
    // builder refuses would be InvalidName instead, so these also prove the request reached the kernel.
    try testing.expectError(error.AccessDenied, sock.updateExpect(.ipv4, .{ .master = t, .tuple = t, .mask = t }));
    try testing.expectError(error.AccessDenied, sock.deleteExpectsByHelper(.ipv4, "zzlive0"));
    try testing.expectError(error.InvalidName, sock.deleteExpectsByHelper(.ipv4, ""));
}

// ── deterministic fuzz driver ───────────────────────────────────
// Shared plumbing and the notes on `CONNTRACK_FUZZ` are in `fuzz_test.zig`.
// `parsed` here is "the dump completed", `rejected` "it ended in an error".

test "fuzz driver: CONNTRACK_FUZZ (dump engine)" {
    try fz.fuzz_driver.run(fuzzDumpEngine, .{ .prefix = "CONNTRACK_FUZZ", .name = "conntrack-dump-engine" });
}

test "fuzz harness: 400 seeds in every test run, and they get everywhere (dump engine)" {
    try fz.checkReach("conntrack dump engine", .{fuzzDumpEngine}, 400);
    try fz.checkSeen("conntrack dump engine", .{fuzzDumpEngine}, &fz.engine_seen, 3000);
}

// Sweep (wave GX): pins for the entry points found clean.
test {
    _ = @import("sweep_test.zig");
    _ = @import("ext.zig");
}

// ── delta audit (wave GX, gxa-a) ────────────────────────────────────────────

test "dump engine: only a live attempt's payload messages count toward the cap (sweep audit GX-CT1)" {
    // Cap 3 and a reply that is far over it in total: the records of an
    // interrupted tail or behind a bad record are discarded, not counted; the
    // count restarts with each attempt; a payload message of another type
    // counts although it yields no flow.
    const id = goldenDumpIdentity();
    const three = &goldens.dump_reply_three_flows;
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    const intr_done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR);
    var b1: [512]u8 = undefined;
    const flagged = goldenFirstMessage(&b1, id.pid, id.seq, wire.msg_ct_new);
    std.mem.writeInt(u16, b1[6..8], codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, native_endian);

    { // interrupted tail of 6 records, then a clean attempt with 3
        var t: ScriptedTransport = .{ .script = &.{ flagged, three, three, &done, three, &done }, .pid = id.pid, .seq = id.seq };
        const flows = try dumpOverLimit(testing.allocator, &t, .unspec, 3);
        defer testing.allocator.free(flows);
        try testing.expectEqual(@as(usize, 3), flows.len);
        try testing.expectEqual(@as(usize, 2), t.requests);
    }
    { // 3 counted records in attempt 1, flagged DONE, 3 in attempt 2: per-attempt count, stale flows dropped
        var t: ScriptedTransport = .{ .script = &.{ three, &intr_done, three, &done }, .pid = id.pid, .seq = id.seq };
        const flows = try dumpOverLimit(testing.allocator, &t, .unspec, 3);
        defer testing.allocator.free(flows);
        try testing.expectEqual(@as(usize, 3), flows.len);
        try testing.expectEqual(@as(usize, 2), t.requests);
    }
    { // a bad record, then 6 more: MalformedReply (after the drain), not the cap
        const bad = badRecordDatagram(id.pid, id.seq);
        var t: ScriptedTransport = .{ .script = &.{ &bad, three, three, &done }, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.MalformedReply, dumpOverLimit(testing.allocator, &t, .unspec, 3));
        try testing.expectEqual(@as(usize, 4), t.recvs);
    }
    { // one CT_DELETE-typed message + 3 flows against cap 3: the 3rd flow is the 4th payload message
        var b2: [512]u8 = undefined;
        const other = goldenFirstMessage(&b2, id.pid, id.seq, wire.msg_ct_delete);
        var t: ScriptedTransport = .{ .script = &.{ other, three, &done }, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.TooManyMessages, dumpOverLimit(testing.allocator, &t, .unspec, 3));
    }
}

/// `n` copies of the golden dump's first message, back to back in one datagram.
fn manyFlowsDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, n: usize) ![]u8 {
    var b: [512]u8 = undefined;
    const one = goldenFirstMessage(&b, pid, seq, wire.msg_ct_new);
    const out = try gpa.alloc(u8, one.len * n);
    for (0..n) |i| @memcpy(out[i * one.len ..][0..one.len], one);
    return out;
}

test "dumpOver: exactly 1 Mi flows are collected, one more is TooManyMessages (sweep audit GX-CT2)" {
    // Reaches the SHIPPED ceiling through `dumpOver` itself (the parameterised
    // engine test cannot see the wiring). 32768 datagrams of 32 flows stay
    // inside the 65536-datagram budget, so the record cap is what bites.
    const gpa = testing.allocator;
    const id = goldenDumpIdentity();
    const per = 32;
    const n_dgrams = max_dump_flows / per;
    const full = try manyFlowsDatagram(gpa, id.pid, id.seq, per);
    defer gpa.free(full);
    const one = try manyFlowsDatagram(gpa, id.pid, id.seq, 1);
    defer gpa.free(one);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    const script = try gpa.alloc([]const u8, n_dgrams + 2);
    defer gpa.free(script);
    @memset(script[0..n_dgrams], full);
    script[n_dgrams] = &done;
    script[n_dgrams + 1] = &done;
    {
        var t: ScriptedTransport = .{ .script = script[0 .. n_dgrams + 1], .pid = id.pid, .seq = id.seq };
        const flows = try dumpOver(gpa, &t, .unspec);
        defer gpa.free(flows);
        try testing.expectEqual(@as(usize, max_dump_flows), flows.len);
    }
    {
        script[n_dgrams] = one;
        var t: ScriptedTransport = .{ .script = script, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.TooManyMessages, dumpOver(gpa, &t, .unspec));
    }
}

/// An `NLMSG_ERROR` message with errno 0 (an ACK), carrying `flags`.
fn ackDatagram(pid: u32, seq: u32, flags: u16) [codec.header_len + 4]u8 {
    var b: [codec.header_len + 4]u8 = @splat(0);
    std.mem.writeInt(u32, b[0..4], b.len, native_endian);
    std.mem.writeInt(u16, b[4..6], codec.NLMSG_ERROR, native_endian);
    std.mem.writeInt(u16, b[6..8], flags, native_endian);
    std.mem.writeInt(u32, b[8..12], seq, native_endian);
    std.mem.writeInt(u32, b[12..16], pid, native_endian);
    return b;
}

test "dump engine: a flag on a terminating NLMSG_ERROR is judged without it (sweep audit GX-CT3)" {
    // `triage` strips NLM_F_DUMP_INTR from the terminator (DONE *or* ERROR) so
    // the drain sees its end; kept on, the walk would read past it into the
    // next attempt's reply.
    const id = goldenDumpIdentity();
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    const ack = ackDatagram(id.pid, id.seq, codec.NLM_F_DUMP_INTR);
    {
        var t: ScriptedTransport = .{ .script = &.{ &ack, &goldens.dump_reply_three_flows, &done }, .pid = id.pid, .seq = id.seq };
        const flows = try dumpOver(testing.allocator, &t, .unspec);
        defer testing.allocator.free(flows);
        try testing.expectEqual(@as(usize, 3), flows.len); // attempt 2 only
        try testing.expectEqual(@as(usize, 2), t.requests);
        try testing.expectEqual(@as(usize, 3), t.recvs);
    }
    {
        var t: ScriptedTransport = .{ .script = &.{ &ack, &goldens.dump_reply_three_flows, &done }, .pid = id.pid, .seq = id.seq };
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.InconsistentDump, dumpEachOver(&t, .unspec, &v, CollectingVisitor.visit));
        try testing.expectEqual(@as(usize, 1), t.recvs); // stops at the ACK
    }
}

// ── fix round: the generic engine, the filter, stats, zero-counters ──

/// Records of several kinds, framed as a kernel dump reply addressed to `(pid, seq)`.
const Rec = struct {
    ty: u16,
    payload: []const u8,
};

fn datagramOf(gpa: std.mem.Allocator, pid: u32, seq: u32, recs: []const Rec) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    for (recs) |r| {
        const hdr = try codec.appendHeader(gpa, &list, r.ty, codec.NLM_F_MULTI, seq, pid);
        try list.appendSlice(gpa, r.payload);
        codec.finishHeader(&list, hdr);
    }
    return list.toOwnedSlice(gpa);
}

fn flowPayloadOf(gpa: std.mem.Allocator, mark: u32, port: u16) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try wire.appendNfgenmsg(gpa, &list, .ipv4, 0);
    const t: Tuple = .{
        .src = .{ .v4 = .{ 10, 0, 0, 1 } },
        .dst = .{ .v4 = .{ 10, 0, 0, 2 } },
        .proto = IPPROTO.UDP,
        .src_port = port,
        .dst_port = 53,
    };
    try wire.appendTuple(gpa, &list, wire.CTA.TUPLE_ORIG, t);
    try wire.appendTuple(gpa, &list, wire.CTA.TUPLE_REPLY, t.invert());
    try codec.appendAttrBe32(gpa, &list, wire.CTA.MARK, mark);
    return list.toOwnedSlice(gpa);
}

fn statsPayloadOf(gpa: std.mem.Allocator, cpu: u16, found: u32) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try wire.appendNfgenmsg(gpa, &list, .unspec, cpu);
    try codec.appendAttrBe32(gpa, &list, ext.CTA_STATS.FOUND, found);
    return list.toOwnedSlice(gpa);
}

fn expectPayloadOf(gpa: std.mem.Allocator, timeout: u32) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try wire.appendNfgenmsg(gpa, &list, .ipv4, 0);
    try codec.appendAttrBe32(gpa, &list, ext.CTA_EXPECT.TIMEOUT, timeout);
    try codec.appendAttr(gpa, &list, ext.CTA_EXPECT.HELP_NAME, "ftp\x00");
    return list.toOwnedSlice(gpa);
}

const Fix = struct {
    pid: u32 = 4242,
    seq: u32 = 17,
    done: [codec.header_len]u8 = undefined,
    intr_done: [codec.header_len]u8 = undefined,

    fn init() Fix {
        var f: Fix = .{};
        f.done = controlDatagram(f.pid, f.seq, codec.NLM_F_MULTI);
        f.intr_done = controlDatagram(f.pid, f.seq, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR);
        return f;
    }

    fn transport(f: *const Fix, script: []const []const u8) ScriptedTransport {
        return .{ .script = script, .pid = f.pid, .seq = f.seq };
    }
};

/// Three flows, marks 1, 2, 3, ports 1001..1003, in one datagram.
fn threeFlows(gpa: std.mem.Allocator, f: Fix) ![]u8 {
    const p1 = try flowPayloadOf(gpa, 1, 1001);
    defer gpa.free(p1);
    const p2 = try flowPayloadOf(gpa, 2, 1002);
    defer gpa.free(p2);
    const p3 = try flowPayloadOf(gpa, 3, 1003);
    defer gpa.free(p3);
    return datagramOf(gpa, f.pid, f.seq, &.{
        .{ .ty = wire.msg_ct_new, .payload = p1 },
        .{ .ty = wire.msg_ct_new, .payload = p2 },
        .{ .ty = wire.msg_ct_new, .payload = p3 },
    });
}

test "client filter: dumpGeneric and dumpEachGeneric drop what the kernel did not filter" {
    const gpa = testing.allocator;
    const f = Fix.init();
    const dg = try threeFlows(gpa, f);
    defer gpa.free(dg);
    const q: ext.FlowQuery = .{ .filter = .{ .mark = .{ .value = 2 } } };
    {
        var t = f.transport(&.{ dg, &f.done });
        const got = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = q }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 1), got.len);
        try testing.expectEqual(@as(?u16, 1002), got[0].orig.src_port);
        try testing.expectEqual(@as(usize, 1), t.requests);
    }
    {
        var t = f.transport(&.{ dg, &f.done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, &t, .{ .flow = q }, &v, CollectingVisitor.visit);
        try testing.expectEqual(@as(usize, 1), v.calls);
        try testing.expectEqual(@as(?u16, 1002), v.flows.items[0].orig.src_port);
    }
    { // no filter: all three (the pass is the only thing that drops)
        var t = f.transport(&.{ dg, &f.done });
        const got = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{} }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 3), got.len);
    }
    { // the zone predicate goes through the same path
        var t = f.transport(&.{ dg, &f.done });
        const got = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .filter = .{ .zone = 5 } } }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 0), got.len);
    }
}

test "filtered dump: EINVAL stays InvalidRequest, an unfiltered one is SubsystemUnavailable" {
    const gpa = testing.allocator;
    const f = Fix.init();
    const einval = einvalErrorDatagram(f.pid, f.seq);
    {
        var t = f.transport(&.{&einval});
        try testing.expectError(error.InvalidRequest, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .filter = .{ .zone = 1 } } }, max_dump_flows));
    }
    {
        var t = f.transport(&.{&einval});
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.InvalidRequest, dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, &t, .{ .flow = .{ .filter = .{ .zone = 1 } } }, &v, CollectingVisitor.visit));
    }
    {
        var t = f.transport(&.{&einval});
        try testing.expectError(error.SubsystemUnavailable, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{} }, max_dump_flows));
    }
}

test "max_flows bounds the flows returned; filtered-out records do not count, the record ceiling still does" {
    const gpa = testing.allocator;
    const f = Fix.init();
    const dg = try threeFlows(gpa, f);
    defer gpa.free(dg);
    { // keeps 3, bound 2 -> TooManyMessages, the terminator consumed, the socket usable for a second dump
        var t = f.transport(&.{ dg, &f.done, dg, &f.done });
        try testing.expectError(error.TooManyMessages, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .max_flows = 2 } }, max_dump_flows));
        try testing.expectEqual(@as(usize, 2), t.recvs); // flows AND the DONE
        const again = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .max_flows = 3 } }, max_dump_flows);
        defer gpa.free(again);
        try testing.expectEqual(@as(usize, 3), again.len);
        try testing.expectEqual(@as(usize, 2), t.requests);
    }
    { // keeps 3, bound 3 -> fine
        var t = f.transport(&.{ dg, &f.done });
        const got = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .max_flows = 3 } }, max_dump_flows);
        gpa.free(got);
    }
    { // the filter drops two of three: bound 1 holds
        var t = f.transport(&.{ dg, &f.done });
        const got = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .max_flows = 1, .filter = .{ .mark = .{ .value = 3 } } } }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 1), got.len);
    }
    { // the record ceiling counts every record the kernel produced; it too drains to DONE
        var t = f.transport(&.{ dg, &f.done, dg, &f.done });
        try testing.expectError(error.TooManyMessages, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .filter = .{ .mark = .{ .value = 3 } } } }, 2));
        try testing.expectEqual(@as(usize, 2), t.recvs);
        const again = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{} }, max_dump_flows);
        defer gpa.free(again);
        try testing.expectEqual(@as(usize, 3), again.len);
    }
    { // the bound spread over datagrams: records after the overflow are discarded, not allocated
        var t = f.transport(&.{ dg, dg, dg, &f.done });
        try testing.expectError(error.TooManyMessages, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .max_flows = 2 } }, max_dump_flows));
        try testing.expectEqual(@as(usize, 4), t.recvs);
    }
    { // precedence: an interruption beats the bound (restart, then it fails again on the fresh attempt)
        var t = f.transport(&.{ dg, &f.intr_done, dg, &f.done });
        try testing.expectError(error.TooManyMessages, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{ .max_flows = 2 } }, max_dump_flows));
        try testing.expectEqual(@as(usize, 2), t.requests);
        try testing.expectEqual(@as(usize, 4), t.recvs);
        // and for zero_counters: InconsistentDump after ONE request, never a second pass
        var z = f.transport(&.{ dg, &f.intr_done, dg, &f.done });
        try testing.expectError(error.InconsistentDump, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &z, .{ .flow = .{ .kind = .zero_counters, .max_flows = 2 } }, max_dump_flows));
        try testing.expectEqual(@as(usize, 1), z.requests);
    }
    { // zero_counters over the bound: drained to DONE, still ONE request
        var z = f.transport(&.{ dg, &f.done });
        try testing.expectError(error.TooManyMessages, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &z, .{ .flow = .{ .kind = .zero_counters, .max_flows = 2 } }, max_dump_flows));
        try testing.expectEqual(@as(usize, 1), z.requests);
        try testing.expectEqual(@as(usize, 2), z.recvs);
    }
}

test "zero_counters: refused with a filter, never retried, no silent success after an interruption" {
    const gpa = testing.allocator;
    const f = Fix.init();
    const dg = try threeFlows(gpa, f);
    defer gpa.free(dg);
    { // with a filter: refused before anything is sent
        var t = f.transport(&.{});
        const q: ext.FlowQuery = .{ .kind = .zero_counters, .filter = .{ .mark = .{ .value = 1 } } };
        try testing.expectError(error.InvalidRequest, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = q }, max_dump_flows));
        try testing.expectEqual(@as(usize, 0), t.requests);
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.InvalidRequest, dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, &t, .{ .flow = q }, &v, CollectingVisitor.visit));
        try testing.expectEqual(@as(usize, 0), t.requests);
    }
    const q: ext.FlowQuery = .{ .kind = .zero_counters };
    { // interrupted: one request only, InconsistentDump, though a clean second pass was scripted
        var t = f.transport(&.{ dg, &f.intr_done, dg, &f.done });
        try testing.expectError(error.InconsistentDump, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = q }, max_dump_flows));
        try testing.expectEqual(@as(usize, 1), t.requests);
    }
    { // the same script on a plain table dump DOES retry (the contrast)
        var t = f.transport(&.{ dg, &f.intr_done, dg, &f.done });
        const got = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = .{} }, max_dump_flows);
        gpa.free(got);
        try testing.expectEqual(@as(usize, 2), t.requests);
    }
    { // a clean zero-counters dump works and sends one request
        var t = f.transport(&.{ dg, &f.done });
        const got = try dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = q }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 3), got.len);
        try testing.expectEqual(@as(usize, 1), t.requests);
    }
    { // a bad record: MalformedReply, one request (no retry), the counters are lost (documented)
        const bad = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = wire.msg_ct_new, .payload = &.{ 2, 0 } }});
        defer gpa.free(bad);
        var t = f.transport(&.{ bad, &f.done });
        try testing.expectError(error.MalformedReply, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = q }, max_dump_flows));
        try testing.expectEqual(@as(usize, 1), t.requests);
    }
    { // the record ceiling: TooManyMessages, one request
        var t = f.transport(&.{ dg, &f.done });
        try testing.expectError(error.TooManyMessages, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, gpa, &t, .{ .flow = q }, 2));
        try testing.expectEqual(@as(usize, 1), t.requests);
    }
    { // a visitor that fails: its error comes back, one request, nothing re-read
        var t = f.transport(&.{ dg, &f.done });
        const Fail = struct {
            fn visit(_: ?*anyopaque, _: *const Flow) anyerror!void {
                return error.VisitorStopped;
            }
        };
        try testing.expectError(error.VisitorStopped, dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, &t, .{ .flow = q }, null, Fail.visit));
        try testing.expectEqual(@as(usize, 1), t.requests);
    }
    { // dumpEach interrupted: InconsistentDump (it never retries anyway)
        var t = f.transport(&.{ dg, &f.intr_done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.InconsistentDump, dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, &t, .{ .flow = q }, &v, CollectingVisitor.visit));
        try testing.expectEqual(@as(usize, 1), t.requests);
    }
}

test "stats and expectation dumps: records decode, a foreign record type is MalformedReply, never an empty answer" {
    const gpa = testing.allocator;
    const f = Fix.init();
    const s1 = try statsPayloadOf(gpa, 0, 11);
    defer gpa.free(s1);
    const s2 = try statsPayloadOf(gpa, 1, 22);
    defer gpa.free(s2);
    const e1 = try expectPayloadOf(gpa, 99);
    defer gpa.free(e1);
    const cpu_dg = try datagramOf(gpa, f.pid, f.seq, &.{
        .{ .ty = ext.msg_ct_get_stats_cpu, .payload = s1 },
        .{ .ty = ext.msg_ct_get_stats_cpu, .payload = s2 },
    });
    defer gpa.free(cpu_dg);
    { // CPU statistics
        var t = f.transport(&.{ cpu_dg, &f.done });
        const got = try dumpGeneric(CpuStats, ext.decodeCpuStats, ext.msg_ct_get_stats_cpu, gpa, &t, .{ .fixed = ext.buildStatsCpuDump(0) }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 2), got.len);
        try testing.expectEqual(@as(u32, 22), got[1].found);
        try testing.expectEqual(@as(u16, 1), got[1].cpu);
    }
    { // a reply of another record type (here: flows) to a stats request
        const dg = try threeFlows(gpa, f);
        defer gpa.free(dg);
        var t = f.transport(&.{ dg, &f.done });
        try testing.expectError(error.MalformedReply, dumpGeneric(CpuStats, ext.decodeCpuStats, ext.msg_ct_get_stats_cpu, gpa, &t, .{ .fixed = ext.buildStatsCpuDump(0) }, max_dump_flows));
    }
    { // expectation-stat records: the kernel's type is 0x0103 (measured), the request's 0x0203 is NOT a record type
        const es = try statsPayloadOf(gpa, 3, 5);
        defer gpa.free(es);
        const ok = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = ext.msg_exp_stats_reply, .payload = es }});
        defer gpa.free(ok);
        var t = f.transport(&.{ ok, &f.done });
        const got = try dumpGeneric(ExpectStats, ext.decodeExpectStats, ext.msg_exp_stats_reply, gpa, &t, .{ .fixed = ext.buildExpectStatsDump(0) }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 1), got.len);
        try testing.expectEqual(@as(u16, 3), got[0].cpu);
        const old = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = ext.msg_exp_get_stats_cpu, .payload = es }});
        defer gpa.free(old);
        var t2 = f.transport(&.{ old, &f.done });
        try testing.expectError(error.MalformedReply, dumpGeneric(ExpectStats, ext.decodeExpectStats, ext.msg_exp_stats_reply, gpa, &t2, .{ .fixed = ext.buildExpectStatsDump(0) }, max_dump_flows));
    }
    { // expectations
        const dg = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = ext.msg_exp_new, .payload = e1 }});
        defer gpa.free(dg);
        var t = f.transport(&.{ dg, &f.done });
        const got = try dumpGeneric(Expect, ext.decodeExpect, ext.msg_exp_new, gpa, &t, .{ .fixed = ext.buildExpectDump(0, .unspec) }, max_dump_flows);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 1), got.len);
        try testing.expectEqual(@as(?u32, 99), got[0].timeout);
        try testing.expectEqualStrings("ftp", got[0].helper.?.slice());
        // streaming twin
        var t2 = f.transport(&.{ dg, &f.done });
        const V = struct {
            n: usize = 0,
            fn visit(ctx: ?*anyopaque, _: *const Expect) anyerror!void {
                const self: *@This() = @ptrCast(@alignCast(ctx.?));
                self.n += 1;
            }
        };
        var v: V = .{};
        try dumpEachGeneric(Expect, ext.decodeExpect, ext.msg_exp_new, &t2, .{ .fixed = ext.buildExpectDump(0, .unspec) }, &v, V.visit);
        try testing.expectEqual(@as(usize, 1), v.n);
    }
    { // a bad record in a stats dump drains to DONE, then MalformedReply
        const bad = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = ext.msg_ct_get_stats_cpu, .payload = &.{ 0, 0 } }});
        defer gpa.free(bad);
        var t = f.transport(&.{ bad, &f.done });
        try testing.expectError(error.MalformedReply, dumpGeneric(CpuStats, ext.decodeCpuStats, ext.msg_ct_get_stats_cpu, gpa, &t, .{ .fixed = ext.buildStatsCpuDump(0) }, max_dump_flows));
        try testing.expectEqual(@as(usize, 2), t.recvs);
    }
}

test "awaitOver: global statistics, other sequences skipped, a bare ACK is NotFound, a kernel error is mapped" {
    const gpa = testing.allocator;
    const f = Fix.init();
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try wire.appendNfgenmsg(gpa, &attrs, .unspec, 0);
    try codec.appendAttrBe32(gpa, &attrs, ext.CTA_STATS_GLOBAL.ENTRIES, 12);
    try codec.appendAttrBe32(gpa, &attrs, ext.CTA_STATS_GLOBAL.MAX_ENTRIES, 4096);
    const mine = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = ext.msg_ct_get_stats, .payload = attrs.items }});
    defer gpa.free(mine);
    const other_seq = try datagramOf(gpa, f.pid, f.seq + 1, &.{.{ .ty = ext.msg_ct_get_stats, .payload = attrs.items }});
    defer gpa.free(other_seq);
    const other_pid = try datagramOf(gpa, f.pid + 1, f.seq, &.{.{ .ty = ext.msg_ct_get_stats, .payload = attrs.items }});
    defer gpa.free(other_pid);
    const wrong_type = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = wire.msg_ct_new, .payload = attrs.items }});
    defer gpa.free(wrong_type);
    {
        var t = f.transport(&.{ other_seq, other_pid, wrong_type, mine });
        const g = try awaitOver(GlobalStats, ext.decodeGlobalStats, ext.msg_ct_get_stats, &t, f.seq);
        try testing.expectEqual(@as(u32, 12), g.entries);
        try testing.expectEqual(@as(u32, 4096), g.max_entries);
    }
    {
        const ack = ackDatagram(f.pid, f.seq, 0);
        var t = f.transport(&.{&ack});
        try testing.expectError(error.NotFound, awaitOver(GlobalStats, ext.decodeGlobalStats, ext.msg_ct_get_stats, &t, f.seq));
    }
    {
        const einval = einvalErrorDatagram(f.pid, f.seq);
        var t = f.transport(&.{&einval});
        try testing.expectError(error.InvalidRequest, awaitOver(GlobalStats, ext.decodeGlobalStats, ext.msg_ct_get_stats, &t, f.seq));
    }
    { // a record that does not decode
        const bad = try datagramOf(gpa, f.pid, f.seq, &.{.{ .ty = ext.msg_ct_get_stats, .payload = &.{0} }});
        defer gpa.free(bad);
        var t = f.transport(&.{bad});
        try testing.expectError(error.MalformedReply, awaitOver(GlobalStats, ext.decodeGlobalStats, ext.msg_ct_get_stats, &t, f.seq));
    }
}

test "ExpectEventIterator: new, update and destroy; a flow event in the datagram is skipped; a framing error once" {
    const gpa = testing.allocator;
    const e = try expectPayloadOf(gpa, 7);
    defer gpa.free(e);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const kinds = [_]struct { u16, u16 }{
        .{ ext.msg_exp_new, codec.NLM_F_CREATE | codec.NLM_F_EXCL },
        .{ ext.msg_exp_new, 0 },
        .{ ext.msg_exp_delete, 0 },
        .{ wire.msg_ct_new, 0 },
    };
    for (kinds) |c| {
        const hdr = try codec.appendHeader(gpa, &list, c[0], c[1], 1, 0);
        try list.appendSlice(gpa, e);
        codec.finishHeader(&list, hdr);
    }
    var it: ExpectEventIterator = .{ .msgs = .{ .buf = list.items } };
    try testing.expectEqual(EventKind.new, (try it.next()).?.kind);
    try testing.expectEqual(EventKind.update, (try it.next()).?.kind);
    const d = (try it.next()).?;
    try testing.expectEqual(EventKind.destroy, d.kind);
    try testing.expectEqual(@as(?u32, 7), d.expect.timeout);
    try testing.expect((try it.next()) == null);
    var bad: ExpectEventIterator = .{ .msgs = .{ .buf = &[_]u8{ 1, 2, 3 } } };
    try testing.expectError(error.Truncated, bad.next());
    try testing.expect((try bad.next()) == null);
}

test "dumpEachGeneric: max_flows caps the flows visited, drains to DONE, the socket stays usable" {
    const gpa = testing.allocator;
    const f = Fix.init();
    const dg = try threeFlows(gpa, f);
    defer gpa.free(dg);
    const Each = struct {
        fn run(t: anytype, q: ext.FlowQuery, v: *CollectingVisitor) anyerror!void {
            return dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, t, .{ .flow = q }, v, CollectingVisitor.visit);
        }
    };
    { // 3 flows, bound 2: two visited, the third not, DONE consumed, a second dump works
        var t = f.transport(&.{ dg, &f.done, dg, &f.done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.TooManyMessages, Each.run(&t, .{ .max_flows = 2 }, &v));
        try testing.expectEqual(@as(usize, 2), v.calls);
        try testing.expectEqual(@as(usize, 2), t.recvs); // flows AND the DONE
        var v2: CollectingVisitor = .{};
        defer v2.deinit();
        try Each.run(&t, .{ .max_flows = 3 }, &v2);
        try testing.expectEqual(@as(usize, 3), v2.calls);
    }
    { // bound equal to the count, zero bound on none: fine; null is unlimited
        var t = f.transport(&.{ dg, &f.done, dg, &f.done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try Each.run(&t, .{ .max_flows = 3 }, &v);
        try testing.expectEqual(@as(usize, 3), v.calls);
        var v2: CollectingVisitor = .{};
        defer v2.deinit();
        try Each.run(&t, .{}, &v2);
        try testing.expectEqual(@as(usize, 3), v2.calls);
    }
    { // zero bound: nothing visited
        var t = f.transport(&.{ dg, &f.done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.TooManyMessages, Each.run(&t, .{ .max_flows = 0 }, &v));
        try testing.expectEqual(@as(usize, 0), v.calls);
    }
    { // the filter drops two of three: bound 1 holds
        var t = f.transport(&.{ dg, &f.done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try Each.run(&t, .{ .max_flows = 1, .filter = .{ .mark = .{ .value = 3 } } }, &v);
        try testing.expectEqual(@as(usize, 1), v.calls);
    }
    { // the bound spread over datagrams: later records discarded
        var t = f.transport(&.{ dg, dg, dg, &f.done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.TooManyMessages, Each.run(&t, .{ .max_flows = 4 }, &v));
        try testing.expectEqual(@as(usize, 4), v.calls);
        try testing.expectEqual(@as(usize, 4), t.recvs);
    }
    { // an interruption beats the bound: InconsistentDump
        var t = f.transport(&.{ dg, &f.intr_done });
        var v: CollectingVisitor = .{};
        defer v.deinit();
        try testing.expectError(error.InconsistentDump, Each.run(&t, .{ .max_flows = 2 }, &v));
    }
}

test "dumpEachGeneric: an overflow before a bad record wins, one after it loses (wire order)" {
    const id = goldenDumpIdentity();
    const bad = badRecordDatagram(id.pid, id.seq);
    const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
    var t: ScriptedTransport = .{
        .script = &.{ &goldens.dump_reply_three_flows, &bad, &done, &bad, &goldens.dump_reply_three_flows, &done },
        .pid = id.pid,
        .seq = id.seq,
    };
    var v: CollectingVisitor = .{};
    defer v.deinit();
    const q: ext.FlowQuery = .{ .max_flows = 2 };
    try testing.expectError(error.TooManyMessages, dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, &t, .{ .flow = q }, &v, CollectingVisitor.visit));
    try testing.expectEqual(@as(usize, 2), v.calls);
    try testing.expectEqual(@as(usize, 3), t.recvs);
    try testing.expectError(error.MalformedReply, dumpEachGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, &t, .{ .flow = q }, &v, CollectingVisitor.visit));
    try testing.expectEqual(@as(usize, 2), v.calls); // the bad record came first: nothing behind it was visited
    try testing.expectEqual(@as(usize, 6), t.recvs);
}

// ── whole-module mutation: engine survivors of the first run ─────

/// A header-only message of `ty` addressed to `(pid, seq)`.
fn bareOf(pid: u32, seq: u32, ty: u16) [codec.header_len]u8 {
    var b: [codec.header_len]u8 = @splat(0);
    std.mem.writeInt(u32, b[0..4], codec.header_len, native_endian);
    std.mem.writeInt(u16, b[4..6], ty, native_endian);
    std.mem.writeInt(u32, b[8..12], seq, native_endian);
    std.mem.writeInt(u32, b[12..16], pid, native_endian);
    return b;
}

fn errnoDatagram(pid: u32, seq: u32, code: i32) [codec.header_len + 4]u8 {
    var d: [codec.header_len + 4]u8 = @splat(0);
    std.mem.writeInt(u32, d[0..4], d.len, native_endian);
    std.mem.writeInt(u16, d[4..6], codec.NLMSG_ERROR, native_endian);
    std.mem.writeInt(u32, d[8..12], seq, native_endian);
    std.mem.writeInt(u32, d[12..16], pid, native_endian);
    std.mem.writeInt(i32, d[16..20], code, native_endian);
    return d;
}

/// A scripted transport that also records the ext-ack captures and the last request sent.
const ProbeTransport = struct {
    base: ScriptedTransport,
    acks: usize = 0,
    sent: [ext.flow_dump_max_len]u8 = undefined,
    sent_len: usize = 0,

    fn nextSeq(self: *ProbeTransport) u32 {
        return self.base.nextSeq();
    }
    fn portId(self: *const ProbeTransport) u32 {
        return self.base.portId();
    }
    fn captureExtAck(self: *ProbeTransport, _: codec.Message) void {
        self.acks += 1;
    }
    fn send(self: *ProbeTransport, bytes: []const u8) SendError!void {
        @memcpy(self.sent[0..bytes.len], bytes);
        self.sent_len = bytes.len;
        return self.base.send(bytes);
    }
    fn recvDatagram(self: *ProbeTransport) RecvError![]const u8 {
        return self.base.recvDatagram();
    }
};

fn countVisit(ctx: ?*anyopaque, _: *const Flow) anyerror!void {
    const n: *usize = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
}

test "engines: a framing error, an overrun record and a header-only error record each have their own error" {
    if (native_endian != .little) return error.SkipZigTest; // goldenFirstMessage reads the LE golden
    const id = goldenDumpIdentity();
    const junk = [_]u8{ 1, 2, 3 }; // shorter than a netlink header
    const overrun = bareOf(id.pid, id.seq, codec.NLMSG_OVERRUN);
    const bare_err = bareOf(id.pid, id.seq, codec.NLMSG_ERROR); // no errno behind the header
    var buf: [512]u8 = undefined;
    const foreign = goldenFirstMessage(&buf, id.pid, id.seq, wire.msg_ct_get);

    // awaitFlowOver
    {
        var t: ScriptedTransport = .{ .script = &.{&junk}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.MalformedReply, awaitFlowOver(&t, id.seq));
    }
    {
        var t: ScriptedTransport = .{ .script = &.{&bare_err}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.MalformedReply, awaitFlowOver(&t, id.seq));
    }
    {
        var t: ScriptedTransport = .{ .script = &.{&overrun}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.Overrun, awaitFlowOver(&t, id.seq));
    }
    {
        // A record of another message type is not the answer: skipped, then the script ends.
        var t: ScriptedTransport = .{ .script = &.{foreign}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.RecvFailed, awaitFlowOver(&t, id.seq));
    }
    // dumpOver
    {
        var t: ScriptedTransport = .{ .script = &.{&junk}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.MalformedReply, dumpOver(testing.allocator, &t, .unspec));
    }
    {
        var t: ScriptedTransport = .{ .script = &.{&overrun}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.Overrun, dumpOver(testing.allocator, &t, .unspec));
    }
    {
        var t: ScriptedTransport = .{ .script = &.{&bare_err}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.MalformedReply, dumpOver(testing.allocator, &t, .unspec));
    }
    // dumpEachOver
    var n: usize = 0;
    {
        var t: ScriptedTransport = .{ .script = &.{&junk}, .pid = id.pid, .seq = id.seq };
        try testing.expectError(error.MalformedReply, dumpEachOver(&t, .unspec, &n, countVisit));
    }
    {
        const done = controlDatagram(id.pid, id.seq, codec.NLM_F_MULTI);
        var t: ScriptedTransport = .{ .script = &.{ foreign, &done }, .pid = id.pid, .seq = id.seq };
        try dumpEachOver(&t, .unspec, &n, countVisit);
        try testing.expectEqual(@as(usize, 0), n); // a foreign record type is skipped, not visited
    }
}

test "engines: the extended ACK of a failed reply is captured; a filtered dump keeps non-EINVAL errnos; a fixed request carries the sequence" {
    const pid: u32 = 4242;
    const seq: u32 = 17;
    const eperm = errnoDatagram(pid, seq, -@as(i32, @backingInt(linux.E.PERM)));
    {
        var p: ProbeTransport = .{ .base = .{ .script = &.{&eperm}, .pid = pid, .seq = seq } };
        try testing.expectError(error.AccessDenied, awaitFlowOver(&p, seq));
        try testing.expectEqual(@as(usize, 1), p.acks);
    }
    {
        var p: ProbeTransport = .{ .base = .{ .script = &.{&eperm}, .pid = pid, .seq = seq } };
        try testing.expectError(error.AccessDenied, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, testing.allocator, &p, .{ .flow = .{} }, max_dump_flows));
        try testing.expectEqual(@as(usize, 1), p.acks);
    }
    {
        // With a filter, EPERM is still AccessDenied (only EINVAL stays InvalidRequest).
        var p: ProbeTransport = .{ .base = .{ .script = &.{&eperm}, .pid = pid, .seq = seq } };
        try testing.expectError(error.AccessDenied, dumpGeneric(Flow, wire.decodeFlow, wire.msg_ct_new, testing.allocator, &p, .{ .flow = .{ .filter = .{ .zone = 1 } } }, max_dump_flows));
    }
    {
        const done = controlDatagram(pid, seq, codec.NLM_F_MULTI);
        var p: ProbeTransport = .{ .base = .{ .script = &.{&done}, .pid = pid, .seq = seq } };
        const stats = try dumpGeneric(CpuStats, ext.decodeCpuStats, ext.msg_ct_get_stats_cpu, testing.allocator, &p, .{ .fixed = ext.buildStatsCpuDump(0) }, max_dump_flows);
        defer testing.allocator.free(stats);
        try testing.expectEqual(seq, std.mem.readInt(u32, p.sent[8..12], native_endian));
    }
}
