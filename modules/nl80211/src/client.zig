// SPDX-License-Identifier: MIT
//! The nl80211 client: one `NETLINK_GENERIC` socket plus the resolved
//! `nl80211` family id, the typed commands built on top, and a separate
//! **event socket** for the multicast groups scan/MLME/regulatory
//! notifications arrive on.
//!
//! ## The blocking seam
//!
//! Command methods (`wiphys`, `scanResults`, `connect`, …) are ordinary
//! blocking request/reply calls: they send, then read until the kernel's ACK
//! or `NLMSG_DONE`.
//!
//! Events are different, and this module refuses to hide that. **`EventSocket`
//! has exactly one blocking call — `waitForEvent`** — and it does exactly one
//! `recvmsg` when its buffer is drained. There is no timer thread, no deadline
//! and no event loop here: a caller that wants a bounded wait polls `fd()`
//! itself and only calls `waitForEvent` once the fd is readable. That is the
//! same seam discipline the sibling `netconf` (`Client.pumpOnce`) and `ebpf`
//! (ring-buffer consumer) modules use, and for the same reason — threading
//! policy belongs to the application, not to a protocol library.
//!
//! ## Why the event socket is separate
//!
//! Multicast membership is per-socket. Subscribing the *command* socket would
//! mean every dump loop had to filter out unsolicited events that interleave
//! with its replies, and an event arriving between two dump messages would sit
//! in the command socket's queue. A dedicated socket keeps both paths simple
//! and lets the caller poll the event fd independently.
//!
//! Note the ordering hazard `scan.zig` documents: **subscribe before
//! triggering**, or the completion event can fire in the gap and be lost.
//!
//! ## Multicast group resolution now lives in `genetlink`
//!
//! It used to live here: nl80211 was the first family that needed group ids,
//! so the nlctrl reply walk was written in this file with a note saying *"if a
//! second family ever needs it, this is the code to promote into
//! `genetlink`"*. Two more families needed it (`ethtool`, then `devlink`), so
//! it was promoted — `genetlink.findMcastGroupId` is the pure function and
//! `genetlink.Socket.resolveMcastGroup` the round trip on top. The names below
//! are kept as thin wrappers so this module's public API is unchanged.

const std = @import("std");
const linux = std.os.linux;
const netlink = @import("netlink");
const codec = netlink.codec;
const genl = @import("genetlink");

const uapi = @import("uapi.zig");
// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");
const iface = @import("iface.zig");
const station_mod = @import("station.zig");
const wiphy_mod = @import("wiphy.zig");
const scan_mod = @import("scan.zig");
const connect_mod = @import("connect.zig");
const reg_mod = @import("reg.zig");
const config_mod = @import("config.zig");

/// `NETLINK_ADD_MEMBERSHIP` / `NETLINK_DROP_MEMBERSHIP` (linux/netlink.h).
pub const NETLINK_ADD_MEMBERSHIP: u32 = 1;
pub const NETLINK_DROP_MEMBERSHIP: u32 = 2;

pub const RequestError = error{
    OutOfMemory,
    /// The kernel set `NLM_F_DUMP_INTR`: its tables changed while the dump was
    /// being walked, so the reply may have skipped or duplicated objects. The
    /// dump is refused rather than returned as if it were consistent. Retry the
    /// request; `netlink.Socket` retries such a dump up to `max_dump_attempts`
    /// times internally, and a caller of this module can do the same.
    DumpInterrupted,
    SendFailed,
    RecvFailed,
    /// A reply failed wire-format validation (bounds/length checks).
    MalformedReply,
    /// The command needs a capability this process does not have — most
    /// nl80211 writes want CAP_NET_ADMIN, and `TRIGGER_SCAN` wants it too.
    AccessDenied,
    /// The kernel rejected the request's contents, or this module built one it
    /// knows the kernel would reject.
    InvalidRequest,
    /// No such interface / wiphy.
    NoSuchDevice,
    /// The driver does not implement this command.
    NotSupported,
    /// A scan is already running, or the device is busy.
    Busy,
    /// Not connected (e.g. `DISCONNECT` on an idle interface).
    NotConnected,
    /// The interface exists but is administratively down (`ENETDOWN`), so the
    /// command cannot reach the radio. Distinct from `NoSuchDevice` (there is
    /// a device) and from `NotConnected` (that is about association state, not
    /// link state).
    ///
    /// Found by running this module's own live tests as real root against a
    /// real radio in the VM lane (`scripts/vm/run.sh nl80211 debian`), which
    /// is the first time the `TRIGGER_SCAN` test had the CAP_NET_ADMIN to get
    /// this far: the kernel answered `-100` and `errnoToError` had no case for
    /// it, so the single most ordinary failure of a scan — "the interface is
    /// down" — surfaced as `error.Unexpected`. Nothing could have caught that
    /// on an unprivileged host, because the only test that reaches it skipped.
    NetworkDown,
    SystemResources,
    Unexpected,
    /// **W2 audit finding, campaign C-06 (`nl80211` F5)**: `Dump.next`/
    /// `awaitAck` looped on `recvDatagram` with no upper bound. A peer that
    /// never sends `NLMSG_DONE`/a matching ACK — a kernel bug, or (this
    /// module was worst-of-four here: it neither forwarded
    /// `setRecvTimeout` nor exposed the command socket's fd) anything else
    /// able to answer on this socket — hung the caller forever.
    TooManyMessages,
};

pub const OpenError = genl.OpenError || genl.ResolveError;

/// The family exists but does not publish the multicast group that was asked
/// for — a kernel too old for it, or a typo in the name.
pub const SubscribeError = RequestError || error{GroupNotFound};

/// Map a `NLMSG_ERROR` errno onto the request error set.
pub fn errnoToError(code: i32) RequestError {
    if (code >= 0 or code == std.math.minInt(i32)) return error.Unexpected;
    return switch (@as(u32, @intCast(-code))) {
        @backingInt(linux.E.PERM), @backingInt(linux.E.ACCES) => error.AccessDenied,
        @backingInt(linux.E.NODEV), @backingInt(linux.E.NXIO) => error.NoSuchDevice,
        // ENOENT from a family command means "no such interface"; from nlctrl
        // it means "no such family", which `genl.resolveFamily` handles.
        @backingInt(linux.E.NOENT) => error.NoSuchDevice,
        @backingInt(linux.E.INVAL), @backingInt(linux.E.MSGSIZE) => error.InvalidRequest,
        @backingInt(linux.E.OPNOTSUPP) => error.NotSupported,
        @backingInt(linux.E.BUSY), @backingInt(linux.E.AGAIN) => error.Busy,
        @backingInt(linux.E.NOTCONN), @backingInt(linux.E.ALREADY) => error.NotConnected,
        @backingInt(linux.E.NOBUFS), @backingInt(linux.E.NOMEM) => error.SystemResources,
        // Measured, not assumed: `TRIGGER_SCAN` on an administratively-down
        // interface answers `-100` (ENETDOWN). See `NetworkDown`.
        @backingInt(linux.E.NETDOWN) => error.NetworkDown,
        else => error.Unexpected,
    };
}

// ── multicast group resolution ─────────────────────────────────────────────

/// Find the id of the multicast group named `want` in the attribute bytes of a
/// `CTRL_CMD_NEWFAMILY` reply (i.e. the nlctrl payload past its own
/// `genlmsghdr`). Pure — golden-tested offline against a captured reply.
///
/// A thin wrapper over `genetlink.findMcastGroupId`, which is where this walk
/// now lives; kept under its old name because it is part of this module's
/// public API and `goldens.zig` drives it.
pub fn findMcastGroupId(attr_bytes: []const u8, want: []const u8) codec.Error!?u32 {
    return genl.findMcastGroupId(attr_bytes, want);
}

/// Fold the shared resolver's error set onto this module's. `FamilyNotFound`
/// becomes `NoSuchDevice`, which is exactly what an `ENOENT` from nlctrl
/// mapped to through `errnoToError` before the resolver was shared;
/// `NameTooLong` cannot happen for a name this module hardcodes.
/// `TooManyMessages` (genetlink audit F1, added 2026-09-10: the resolver's
/// reply loop is now budget-bounded instead of spinning forever) folds onto
/// `MalformedReply` — same bucket as any other reply stream this module
/// could not make sense of, and no new member on `SubscribeError` itself.
fn mapResolve(e: genl.McastGroupError) SubscribeError {
    return switch (e) {
        error.GroupNotFound => error.GroupNotFound,
        error.FamilyNotFound => error.NoSuchDevice,
        error.NameTooLong => unreachable, // "nl80211" fits GENL_NAMSIZ
        error.OutOfMemory => error.OutOfMemory,
        error.SendFailed => error.SendFailed,
        error.RecvFailed => error.RecvFailed,
        error.MalformedReply, error.TooManyMessages => error.MalformedReply,
        error.AccessDenied => error.AccessDenied,
        error.SystemResources => error.SystemResources,
        error.Unexpected => error.Unexpected,
    };
}

/// The ceilings a client puts on what a reply may grow to. A reply that exceeds
/// one is `error.TooManyMessages` (close the client then: the kernel's dump is
/// still running). The defaults are the former constants; raise one only when
/// real hardware meets it (a radio with an unusual number of channels, a host
/// with very many regulatory self-managed radios).
pub const Limits = struct {
    /// Radio, band and channel ceilings of `wiphys` (`wiphy.Limits`).
    wiphy: wiphy_mod.Limits = .{},
    /// Rules in one regulatory domain, and domains in one `regDomains`.
    reg_rules: u32 = reg_mod.max_rules,
    reg_domains: u32 = reg_mod.max_domains,
    /// Datagrams, bytes and family messages one dump may consume.
    dump_messages: u32 = max_dump_messages,
    dump_bytes: usize = max_dump_bytes,
    dump_items: u32 = max_dump_items,
};

/// The limits of a transport: its own when it has them, the defaults otherwise
/// (the scripted sockets of the tests do not).
fn limitsOf(cl: anytype) Limits {
    const T = @typeInfo(@TypeOf(cl)).pointer.child;
    if (@hasField(T, "limits")) return cl.limits;
    return .{};
}

// ── the command socket ─────────────────────────────────────────────────────

/// Wi-Fi control client. One instance per thread/loop; no shared state.
///
/// **After `error.TooManyMessages` close the client** (and open a new one):
/// the kernel's dump is still running and answers the next request with
/// EBUSY. After a `MalformedReply` caused by one bad record, or
/// `DumpInterrupted`, the rest of the dump has been read, so the client stays
/// usable. One bad record fails the whole call (no silent skipping of a
/// peer): `stations(i) catch continue` on a shared client is safe.
pub const Nl80211 = struct {
    sock: genl.Socket,
    /// The dynamically resolved `nl80211` message-type id.
    family_id: u16,
    /// The ceilings on what one call accepts; the defaults are the constants
    /// every earlier version had. Change before the first call.
    limits: Limits = .{},

    /// Open a `NETLINK_GENERIC` socket and resolve the nl80211 family.
    /// `error.FamilyNotFound` means no cfg80211 in this kernel (or none
    /// visible in this network namespace).
    pub fn open(gpa: std.mem.Allocator) OpenError!Nl80211 {
        var sock = try genl.Socket.open(gpa);
        errdefer sock.close();
        const family_id = try sock.resolveFamily(uapi.family_name);
        return .{ .sock = sock, .family_id = family_id };
    }

    pub fn close(cl: *Nl80211) void {
        cl.sock.close();
        cl.* = undefined;
    }

    pub fn allocator(cl: *Nl80211) std.mem.Allocator {
        return cl.sock.gpa;
    }

    // ── enumeration ────────────────────────────────────────────────────────

    /// Dump every radio's capabilities. Unprivileged.
    ///
    /// Requests the *split* dump, so a radio arrives spread over many messages
    /// and is reassembled by `wiphy.Parser` — see that file's header.
    /// Free with `nl80211.wiphy.freeAll`.
    pub fn wiphys(cl: *Nl80211) RequestError![]wiphy_mod.Wiphy {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(gpa);
        const hdr = try codec.appendHeader(
            gpa,
            &req,
            cl.family_id,
            codec.NLM_F_REQUEST | codec.NLM_F_ACK | codec.NLM_F_DUMP,
            seq,
            0,
        );
        try genl.appendHeader(gpa, &req, uapi.CMD.GET_WIPHY, uapi.family_version);
        // Without this the kernel truncates each radio to one message.
        codec.appendAttr(gpa, &req, uapi.ATTR.SPLIT_WIPHY_DUMP, &.{}) catch return error.OutOfMemory;
        codec.finishHeader(&req, hdr);
        try cl.send(req.items);

        return collectWiphys(gpa, cl, seq);
    }

    /// Dump every wireless interface. Unprivileged. Caller frees the slice.
    pub fn interfaces(cl: *Nl80211) RequestError![]iface.Interface {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = try cl.buildSimple(seq, uapi.CMD.GET_INTERFACE, true, null);
        defer gpa.free(req);
        try cl.send(req);

        return collectInterfaces(gpa, cl, seq);
    }

    /// One interface's state (`NL80211_CMD_GET_INTERFACE`, not a dump).
    pub fn interfaceByIndex(cl: *Nl80211, ifindex: u32) RequestError!iface.Interface {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = try cl.buildSimple(seq, uapi.CMD.GET_INTERFACE, false, ifindex);
        defer gpa.free(req);
        try cl.send(req);

        return collectInterface(cl, seq, error.NoSuchDevice);
    }

    // ── station statistics ─────────────────────────────────────────────────

    /// Dump every associated peer of an interface. On a managed (client)
    /// interface this is the AP, or nothing when not associated.
    /// Unprivileged. Caller frees the slice.
    pub fn stations(cl: *Nl80211, ifindex: u32) RequestError![]station_mod.Station {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = try cl.buildSimple(seq, uapi.CMD.GET_STATION, true, ifindex);
        defer gpa.free(req);
        try cl.send(req);

        return collectStations(gpa, cl, seq);
    }

    // ── scanning ───────────────────────────────────────────────────────────

    /// Start a scan (`NL80211_CMD_TRIGGER_SCAN`). Needs **CAP_NET_ADMIN**.
    ///
    /// Returns as soon as the kernel ACKs the *start*. Results are not in the
    /// reply — see `scan.zig`'s header for the subscribe → trigger → wait →
    /// dump sequence, and `EventSocket` for step 3.
    pub fn triggerScan(cl: *Nl80211, opts: scan_mod.TriggerOptions) RequestError!void {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = scan_mod.buildTriggerScan(gpa, cl.family_id, seq, opts) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRequest => return error.InvalidRequest,
        };
        defer gpa.free(req);
        try cl.send(req);
        try cl.awaitAck(seq);
    }

    /// Dump the kernel's BSS table for an interface (`NL80211_CMD_GET_SCAN`).
    /// Unprivileged. Free with `nl80211.scan.freeAll`.
    pub fn scanResults(cl: *Nl80211, ifindex: u32) RequestError![]scan_mod.Bss {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = try scan_mod.buildGetScan(gpa, cl.family_id, seq, ifindex);
        defer gpa.free(req);
        try cl.send(req);

        return collectScanResults(gpa, cl, seq);
    }

    // ── association ────────────────────────────────────────────────────────

    /// `NL80211_CMD_CONNECT`. Needs **CAP_NET_ADMIN**. Read `connect.zig`'s
    /// header first — this only works on a driver whose firmware runs the SME.
    ///
    /// The ACK means "the request was accepted", not "you are associated": the
    /// outcome arrives later as an MLME-group `NL80211_CMD_CONNECT` event
    /// carrying `NL80211_ATTR_STATUS_CODE`.
    pub fn connect(cl: *Nl80211, opts: connect_mod.ConnectOptions) RequestError!void {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = connect_mod.buildConnect(gpa, cl.family_id, seq, opts) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRequest => return error.InvalidRequest,
        };
        // The request holds the PMK / WEP keys: wipe before freeing.
        defer {
            std.crypto.secureZero(u8, req);
            gpa.free(req);
        }
        try cl.send(req);
        try cl.awaitAck(seq);
    }

    /// `NL80211_CMD_DISCONNECT`. Needs **CAP_NET_ADMIN**.
    pub fn disconnect(cl: *Nl80211, ifindex: u32, reason_code: ?u16) RequestError!void {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = try connect_mod.buildDisconnect(gpa, cl.family_id, seq, ifindex, reason_code);
        defer gpa.free(req);
        try cl.send(req);
        try cl.awaitAck(seq);
    }

    // ── regulatory ─────────────────────────────────────────────────────────

    /// Dump the regulatory domains (`NL80211_CMD_GET_REG`). Unprivileged.
    /// A modern kernel answers with the global domain plus one per
    /// self-managed radio. Free with `nl80211.reg.freeAll`.
    pub fn regDomains(cl: *Nl80211) RequestError![]reg_mod.RegDomain {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = try reg_mod.buildGetReg(gpa, cl.family_id, seq);
        defer gpa.free(req);
        try cl.send(req);

        return collectRegDomains(gpa, cl, seq);
    }

    /// Hint a regulatory domain (`NL80211_CMD_REQ_SET_REG`). Needs
    /// **CAP_NET_ADMIN**. It is a hint: the kernel intersects it with the
    /// driver's and the world regdomain's constraints.
    pub fn requestRegDomain(cl: *Nl80211, alpha2: []const u8) RequestError!void {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = reg_mod.buildReqSetReg(gpa, cl.family_id, seq, alpha2) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRequest => return error.InvalidRequest,
        };
        defer gpa.free(req);
        try cl.send(req);
        try cl.awaitAck(seq);
    }

    // ── configuration, survey, power save ──────────────────────────────────

    fn mapBuild(e: config_mod.BuildError) RequestError {
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidRequest => error.InvalidRequest,
        };
    }

    /// Send a request and wait for its ACK.
    fn command(cl: *Nl80211, seq: u32, req: []u8) RequestError!void {
        defer cl.allocator().free(req);
        try cl.send(req);
        try cl.awaitAck(seq);
    }

    /// Channel survey of an interface's radio (`NL80211_CMD_GET_SURVEY`,
    /// `iw dev <dev> survey dump`): noise and busy/rx/tx airtime per channel.
    /// Unprivileged. A driver that keeps no survey answers with an empty
    /// list. Caller frees the slice.
    pub fn survey(cl: *Nl80211, ifindex: u32) RequestError![]config_mod.Survey {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = config_mod.buildGetSurvey(gpa, cl.family_id, seq, ifindex) catch |e| return mapBuild(e);
        defer gpa.free(req);
        try cl.send(req);
        return collectSurvey(gpa, cl, seq);
    }

    /// `iw … set txpower`. Needs **CAP_NET_ADMIN**.
    pub fn setTxPower(cl: *Nl80211, target: config_mod.Target, power: config_mod.TxPower) RequestError!void {
        const seq = cl.sock.nextSeq();
        return cl.command(seq, config_mod.buildSetTxPower(cl.allocator(), cl.family_id, seq, target, power) catch |e| return mapBuild(e));
    }

    /// `iw … set channel|freq`. Needs **CAP_NET_ADMIN**; most drivers only
    /// accept it on a monitor (or not-yet-started AP) interface.
    pub fn setChannel(cl: *Nl80211, target: config_mod.Target, ch: config_mod.Channel) RequestError!void {
        const seq = cl.sock.nextSeq();
        return cl.command(seq, config_mod.buildSetChannel(cl.allocator(), cl.family_id, seq, target, ch) catch |e| return mapBuild(e));
    }

    /// `iw phy <phy> interface add <name> type <t>`. Needs **CAP_NET_ADMIN**.
    /// Returns the new interface as the kernel reports it in the reply.
    pub fn newInterface(cl: *Nl80211, wiphy_index: u32, name: []const u8, iftype: uapi.Iftype) RequestError!iface.Interface {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = config_mod.buildNewInterface(gpa, cl.family_id, seq, wiphy_index, name, iftype) catch |e| return mapBuild(e);
        defer gpa.free(req);
        try cl.send(req);
        return collectInterface(cl, seq, error.MalformedReply);
    }

    /// `iw dev <dev> del`. Needs **CAP_NET_ADMIN**.
    pub fn delInterface(cl: *Nl80211, ifindex: u32) RequestError!void {
        const seq = cl.sock.nextSeq();
        return cl.command(seq, config_mod.buildDelInterface(cl.allocator(), cl.family_id, seq, ifindex) catch |e| return mapBuild(e));
    }

    /// `iw dev <dev> set type <t>`. Needs **CAP_NET_ADMIN**; the interface
    /// usually has to be down.
    pub fn setInterfaceType(cl: *Nl80211, ifindex: u32, iftype: uapi.Iftype) RequestError!void {
        const seq = cl.sock.nextSeq();
        return cl.command(seq, config_mod.buildSetInterfaceType(cl.allocator(), cl.family_id, seq, ifindex, iftype) catch |e| return mapBuild(e));
    }

    /// `iw dev <dev> set power_save on|off`. Needs **CAP_NET_ADMIN**.
    pub fn setPowerSave(cl: *Nl80211, ifindex: u32, on: bool) RequestError!void {
        const seq = cl.sock.nextSeq();
        return cl.command(seq, config_mod.buildSetPowerSave(cl.allocator(), cl.family_id, seq, ifindex, on) catch |e| return mapBuild(e));
    }

    /// `iw dev <dev> get power_save`. Unprivileged.
    pub fn powerSave(cl: *Nl80211, ifindex: u32) RequestError!bool {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const req = config_mod.buildGetPowerSave(gpa, cl.family_id, seq, ifindex) catch |e| return mapBuild(e);
        defer gpa.free(req);
        try cl.send(req);
        return collectPowerSave(cl, seq);
    }

    // ── multicast groups ───────────────────────────────────────────────────

    /// Resolve one of nl80211's multicast group names ("scan", "mlme", …) to
    /// its dynamic id. Unprivileged.
    ///
    /// The nlctrl round trip is `genetlink.Socket.resolveMcastGroup`; this is
    /// the error-set adapter over it.
    pub fn resolveMulticastGroup(cl: *Nl80211, name: []const u8) SubscribeError!u32 {
        return cl.sock.resolveMcastGroup(uapi.family_name, name) catch |e| return mapResolve(e);
    }

    // ── raw escape hatch ───────────────────────────────────────────────────

    /// A command this module does not model, with attributes the caller
    /// encoded itself (with `netlink.codec`). Everything nl80211 can do that
    /// is not in the typed API above is reachable through this.
    pub const RawRequest = struct {
        cmd: u8,
        /// Pre-encoded attribute TLVs — everything after the `genlmsghdr`.
        attrs: []const u8 = &.{},
        /// Add `NLM_F_DUMP` and collect every reply until `NLMSG_DONE`.
        dump: bool = false,
        /// Extra `NLM_F_*` bits beyond REQUEST|ACK (and DUMP when `dump`).
        extra_flags: u16 = 0,
        version: u8 = uapi.family_version,
    };

    /// One reply message of a raw request. `attrs` is an owned copy, so the
    /// list survives the receive buffer.
    pub const RawReply = struct {
        cmd: u8,
        attrs: []u8,
    };

    pub fn freeRawReplies(gpa: std.mem.Allocator, list: []RawReply) void {
        for (list) |r| gpa.free(r.attrs);
        gpa.free(list);
    }

    /// Send a raw request and collect every family reply. An ACK-only command
    /// yields an empty list. Free with `freeRawReplies`.
    pub fn raw(cl: *Nl80211, req: RawRequest) RequestError![]RawReply {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        var msg: std.ArrayList(u8) = .empty;
        defer msg.deinit(gpa);
        var flags = codec.NLM_F_REQUEST | codec.NLM_F_ACK | req.extra_flags;
        if (req.dump) flags |= codec.NLM_F_DUMP;
        const hdr = try codec.appendHeader(gpa, &msg, cl.family_id, flags, seq, 0);
        try genl.appendHeader(gpa, &msg, req.cmd, req.version);
        try msg.appendSlice(gpa, req.attrs);
        codec.finishHeader(&msg, hdr);
        try cl.send(msg.items);

        var out: std.ArrayList(RawReply) = .empty;
        errdefer {
            for (out.items) |r| gpa.free(r.attrs);
            out.deinit(gpa);
        }
        var walk: Dump = .{ .cl = cl, .seq = seq };
        while (try walk.next()) |m| {
            const copy = try gpa.dupe(u8, m.attrs);
            errdefer gpa.free(copy);
            try out.append(gpa, .{ .cmd = m.cmd, .attrs = copy });
        }
        return out.toOwnedSlice(gpa);
    }

    // ── plumbing ───────────────────────────────────────────────────────────

    fn buildSimple(
        cl: *Nl80211,
        seq: u32,
        cmd: u8,
        dump: bool,
        ifindex: ?u32,
    ) RequestError![]u8 {
        const gpa = cl.allocator();
        var list: std.ArrayList(u8) = .empty;
        errdefer list.deinit(gpa);
        var flags = codec.NLM_F_REQUEST | codec.NLM_F_ACK;
        if (dump) flags |= codec.NLM_F_DUMP;
        const hdr = try codec.appendHeader(gpa, &list, cl.family_id, flags, seq, 0);
        try genl.appendHeader(gpa, &list, cmd, uapi.family_version);
        if (ifindex) |i| try codec.appendAttrU32(gpa, &list, uapi.ATTR.IFINDEX, i);
        codec.finishHeader(&list, hdr);
        return list.toOwnedSlice(gpa);
    }

    fn send(cl: *Nl80211, msg: []const u8) RequestError!void {
        cl.sock.send(msg) catch |e| return switch (e) {
            error.AccessDenied => error.AccessDenied,
            error.SystemResources => error.SystemResources,
            error.SendFailed => error.SendFailed,
        };
    }

    fn awaitAck(cl: *Nl80211, seq: u32) RequestError!void {
        return awaitAckStep(cl, seq);
    }

    /// Bound how long a `recvDatagram` on the command socket may block
    /// (`SO_RCVTIMEO`); 0 restores the default of blocking forever. Belt and
    /// braces alongside `max_dump_messages`: the message budget bounds a
    /// peer that keeps talking without ever sending `NLMSG_DONE`/an ACK, this
    /// bounds a peer that stops talking entirely. **W2 audit finding,
    /// campaign C-06 (`nl80211` F5)**: this wrapper did not exist before —
    /// the underlying `genetlink.Socket.setRecvTimeout` was reachable only
    /// by reaching into the `sock` field directly, which is exactly the gap
    /// the sibling `ethtool`/`conntrack` clients do not have (they wrap it).
    pub fn setRecvTimeout(cl: *Nl80211, millis: u32) error{Unexpected}!void {
        return cl.sock.setRecvTimeout(millis);
    }

    /// The raw command-socket file descriptor, for poll/epoll integration —
    /// same reason `EventSocket.fd` exists. Do not close it; `close` is.
    pub fn fd(cl: *const Nl80211) i32 {
        return cl.sock.fd;
    }
};

/// Ceiling on how many netlink DATAGRAMS one `Dump`/`awaitAck` scan may
/// consume before giving up. See the sibling `ethtool`/`devlink` clients'
/// identical constant for the full rationale: the kernel is the only verified
/// sender on this socket (`netlink.Socket.recvDatagramStrict` drops any
/// datagram whose source pid is non-zero), so this is a robustness ceiling
/// against a malfunctioning driver, not an attacker-facing bound.
///
/// ⚠ **It bounds datagrams, not the memory the collectors retain**, and those
/// are only loosely related. Every `NEW_SCAN_RESULTS` message has its IE blob
/// duplicated into a `Bss` appended to a list; the same is true of `wiphys`,
/// `stations`, `interfaces`, `regDomains` and `raw`. Measured against the real
/// `dumpStep` with a mock socket returning one ordinary 18,752-byte datagram
/// (8 BSSes × 2304 bytes of IEs — nothing hostile): the budget fired exactly on
/// schedule, at 65,536 datagrams — after **1,285,750,080 bytes (1226 MiB)** of
/// peak live allocation and 524,288 retained BSSes. netlink's receive buffer
/// grows to 16 MiB, so the derived memory bound is ~1 TiB.
///
/// `max_dump_bytes` below is the bound on the quantity that actually grows. A
/// malfunctioning driver is precisely the case this ceiling exists for, and on
/// a small box the OOM arrives long before 65,536 datagrams do.
const max_dump_messages: u32 = 65536;

/// Ceiling on the total netlink payload one `Dump` may consume. This is the
/// bound on what a runaway dump actually costs: bytes, not datagram count.
///
/// 64 MiB is generous for every dump this module issues — a `wiphys` split dump
/// is ~75 messages of a few KiB each, and a scan on a busy band is a few hundred
/// KiB — while being small enough that the process survives hitting it.
const max_dump_bytes: usize = 64 << 20;

/// The body of `Nl80211.awaitAck`, factored out the same way `dumpStep` is —
/// `cl` need only look like `*Nl80211` for `cl.sock.recvDatagram()` /
/// `cl.sock.portid`.
fn awaitAckStep(cl: anytype, seq: u32) RequestError!void {
    var msgs: u32 = 0;
    var bytes: usize = 0;
    const lim = limitsOf(cl);
    while (true) {
        if (msgs >= lim.dump_messages) return error.TooManyMessages;
        const dgram = cl.sock.recvDatagram() catch |e| return recvErr(e);
        msgs += 1;
        bytes +|= dgram.len;
        if (bytes > lim.dump_bytes) return error.TooManyMessages;
        var it: codec.MessageIterator = .{ .buf = dgram };
        while (it.next() catch return error.MalformedReply) |m| {
            if (m.pid != cl.sock.portid or m.seq != seq) continue;
            if (m.type != codec.NLMSG_ERROR) continue;
            const code = m.errorCode() catch return error.MalformedReply;
            if (code == 0) return; // ACK
            return errnoToError(code);
        }
    }
}

/// A well-formed reply that outgrows a parser ceiling is `TooManyMessages`
/// (like the dump budgets), never `MalformedReply`.
fn wiphyErr(e: wiphy_mod.Error) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.TooManyEntries => error.TooManyMessages,
        else => error.MalformedReply,
    };
}

fn regErr(e: reg_mod.ParseError) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.TooManyEntries => error.TooManyMessages,
        else => error.MalformedReply,
    };
}

/// Collect one regulatory domain, refusing the `max_domains + 1`-th.
fn appendDomain(gpa: std.mem.Allocator, out: *std.ArrayList(reg_mod.RegDomain), d: reg_mod.RegDomain, limit: usize) RequestError!void {
    if (out.items.len >= limit) return error.TooManyMessages;
    try out.append(gpa, d);
}

fn recvErr(e: genl.RecvError) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.MalformedReply => error.MalformedReply,
        error.SystemResources => error.SystemResources,
        error.RecvFailed => error.RecvFailed,
    };
}

/// One family reply message of a dump. `attrs` borrows the socket's receive
/// buffer and is valid only until the next `Dump.next` call.
pub const DumpMessage = struct {
    cmd: u8,
    attrs: []const u8,
};

/// Ceiling on the family messages one `Dump` hands to its collector. The byte
/// budget above bounds what is READ; this bounds what is BUILT from it: a
/// 20-byte message decodes to a `Station`/`Bss`/`Interface` of 130-330 bytes
/// (up to 16x), and the wiphy parser's per-message work grows with what it has
/// already collected. Real hardware is far below it (a split `GET_WIPHY` dump
/// is ~60-200 messages per radio, a station table at most ~2000 entries).
/// Exceeding it is `error.TooManyMessages` (sweep NL-3).
const max_dump_items: u32 = 65536;

/// The state of one multi-part reply walk (see `dumpStep`).
const DumpState = struct {
    it: codec.MessageIterator = .{ .buf = &.{} },
    finished: bool = false,
    /// Datagrams received so far (`max_dump_messages`).
    msgs: u32 = 0,
    /// Bytes received so far (`max_dump_bytes`).
    bytes: usize = 0,
    /// Family messages handed to the collector (`max_dump_items`).
    items: u32 = 0,
    /// The budgets this walk runs under.
    limits: Limits = .{},
    /// `NLM_F_DUMP_INTR` was seen: the rest of this dump is read and thrown
    /// away, and the walk ends in `error.DumpInterrupted` at its terminator.
    interrupted: bool = false,
};

/// Walks a multi-part reply, hiding datagram boundaries. Terminates on
/// `NLMSG_DONE` (a dump), on the ACK (a single-shot request), or on
/// `error.TooManyMessages` once `max_dump_messages` is exceeded.
const Dump = DumpOver(Nl80211);

/// `Dump` over any transport that looks like `Nl80211` for what `dumpStep`
/// touches; the collectors below are generic over it so a scripted socket can
/// feed them in tests.
fn DumpOver(comptime Cl: type) type {
    return struct {
        cl: *Cl,
        seq: u32,
        st: DumpState = .{},

        fn next(w: *@This()) RequestError!?DumpMessage {
            return dumpStep(w.cl, w.seq, &w.st);
        }

        /// Give up on this reply because of `e`; see `failDump`.
        fn fail(w: *@This(), e: RequestError) RequestError {
            return failDump(w.cl, w.seq, &w.st, e);
        }
    };
}

fn walkOf(cl: anytype, seq: u32) DumpOver(@typeInfo(@TypeOf(cl)).pointer.child) {
    return .{ .cl = cl, .seq = seq, .st = .{ .limits = limitsOf(cl) } };
}

// ── the collectors ─────────────────────────────────────────────────────────
// The reply handling of `Nl80211.wiphys/interfaces/…`, generic over the
// transport (`cl`: a pointer to anything `dumpStep` can read) exactly as
// `dumpStep`/`awaitAckStep` are. The request has been sent already.

fn collectWiphys(gpa: std.mem.Allocator, cl: anytype, seq: u32) RequestError![]wiphy_mod.Wiphy {
    var parser: wiphy_mod.Parser = .initWithLimits(gpa, limitsOf(cl).wiphy);
    defer parser.deinit();
    var walk = walkOf(cl, seq);
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.NEW_WIPHY) continue;
        parser.feed(m.attrs) catch |e| return walk.fail(wiphyErr(e));
    }
    return parser.finish() catch |e| wiphyErr(e);
}

fn collectInterfaces(gpa: std.mem.Allocator, cl: anytype, seq: u32) RequestError![]iface.Interface {
    var out: std.ArrayList(iface.Interface) = .empty;
    errdefer out.deinit(gpa);
    var walk = walkOf(cl, seq);
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.NEW_INTERFACE) continue;
        const i = iface.parse(m.attrs) catch return walk.fail(error.MalformedReply);
        try out.append(gpa, i);
    }
    return out.toOwnedSlice(gpa);
}

/// The first `NEW_INTERFACE` of the reply; `missing` when there is none.
fn collectInterface(cl: anytype, seq: u32, missing: RequestError) RequestError!iface.Interface {
    var walk = walkOf(cl, seq);
    var found: ?iface.Interface = null;
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.NEW_INTERFACE or found != null) continue;
        found = iface.parse(m.attrs) catch return walk.fail(error.MalformedReply);
    }
    return found orelse missing;
}

fn collectStations(gpa: std.mem.Allocator, cl: anytype, seq: u32) RequestError![]station_mod.Station {
    var out: std.ArrayList(station_mod.Station) = .empty;
    errdefer out.deinit(gpa);
    var walk = walkOf(cl, seq);
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.NEW_STATION) continue;
        const s = station_mod.parse(m.attrs) catch return walk.fail(error.MalformedReply);
        try out.append(gpa, s);
    }
    return out.toOwnedSlice(gpa);
}

fn collectScanResults(gpa: std.mem.Allocator, cl: anytype, seq: u32) RequestError![]scan_mod.Bss {
    var out: std.ArrayList(scan_mod.Bss) = .empty;
    errdefer {
        for (out.items) |*b| b.deinit(gpa);
        out.deinit(gpa);
    }
    var walk = walkOf(cl, seq);
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.NEW_SCAN_RESULTS) continue;
        const maybe = scan_mod.parseBss(gpa, m.attrs) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return walk.fail(error.MalformedReply),
        };
        if (maybe) |b| {
            errdefer {
                var tmp = b;
                tmp.deinit(gpa);
            }
            try out.append(gpa, b);
        }
    }
    return out.toOwnedSlice(gpa);
}

fn collectRegDomains(gpa: std.mem.Allocator, cl: anytype, seq: u32) RequestError![]reg_mod.RegDomain {
    var out: std.ArrayList(reg_mod.RegDomain) = .empty;
    errdefer {
        for (out.items) |*d| d.deinit(gpa);
        out.deinit(gpa);
    }
    var walk = walkOf(cl, seq);
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.GET_REG) continue;
        const d = reg_mod.parseLimited(gpa, m.attrs, limitsOf(cl).reg_rules) catch |e| return walk.fail(regErr(e));
        {
            errdefer {
                var tmp = d;
                tmp.deinit(gpa);
            }
            try appendDomain(gpa, &out, d, limitsOf(cl).reg_domains);
        }
    }
    return out.toOwnedSlice(gpa);
}

fn collectSurvey(gpa: std.mem.Allocator, cl: anytype, seq: u32) RequestError![]config_mod.Survey {
    var out: std.ArrayList(config_mod.Survey) = .empty;
    errdefer out.deinit(gpa);
    var walk = walkOf(cl, seq);
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.NEW_SURVEY_RESULTS) continue;
        if (config_mod.parseSurvey(m.attrs) catch return walk.fail(error.MalformedReply)) |sv| try out.append(gpa, sv);
    }
    return out.toOwnedSlice(gpa);
}

fn collectPowerSave(cl: anytype, seq: u32) RequestError!bool {
    var walk = walkOf(cl, seq);
    var state: ?bool = null;
    while (try walk.next()) |m| {
        if (m.cmd != uapi.CMD.GET_POWER_SAVE or state != null) continue;
        state = config_mod.parsePowerSave(m.attrs) catch return walk.fail(error.MalformedReply);
    }
    return state orelse error.MalformedReply;
}

/// Return `e` from a collector. When `e` is `MalformedReply` caused by ONE
/// record's content, the rest of the dump is still coming: it is read to its
/// terminator (records discarded, inside the usual budgets) first, so the next
/// request on this socket is not answered with -EBUSY (a caller that loops over
/// interfaces with `catch continue` on one socket relies on that). Any other
/// error - in particular a budget or cap (`TooManyMessages`) - returns at once,
/// and the socket must be closed: the kernel dump is still running.
fn failDump(cl: anytype, seq: u32, st: *DumpState, e: RequestError) RequestError {
    if (e != error.MalformedReply) return e;
    st.interrupted = true; // from here on `dumpStep` only discards, up to the terminator
    _ = dumpStep(cl, seq, st) catch {};
    return e;
}

/// The body of `Dump.next`, factored out so a mock transport can drive it in
/// tests without a real socket (same technique as the sibling `conntrack`
/// module's `dumpOver` and `ethtool`'s `walkStep`). `cl` need only look like
/// `*Nl80211` for the fields this loop touches: `cl.sock.recvDatagram()`,
/// `cl.sock.portid`, `cl.family_id`.
fn dumpStep(cl: anytype, seq: u32, st: *DumpState) RequestError!?DumpMessage {
    while (true) {
        if (st.finished) return null;
        const maybe = st.it.next() catch return error.MalformedReply;
        const m = maybe orelse {
            if (st.msgs >= st.limits.dump_messages) return error.TooManyMessages;
            const dgram = cl.sock.recvDatagram() catch |e| return recvErr(e);
            st.msgs += 1;
            st.bytes +|= dgram.len;
            // The bound on the quantity that grows — see `max_dump_bytes`.
            if (st.bytes > st.limits.dump_bytes) return error.TooManyMessages;
            st.it = .{ .buf = dgram };
            continue;
        };
        if (m.pid != cl.sock.portid or m.seq != seq) continue;
        // NLM_F_DUMP_INTR: the kernel's tables changed while it was walking
        // them, so this dump may have skipped or duplicated objects. Refuse it
        // rather than hand the caller a list that looks complete.
        //
        // ⚠ Refusing is not enough: the kernel keeps the interrupted dump
        // running (`cb_running`) and answers the next request on this socket
        // with -EBUSY until that dump has reached its terminator. So the walk
        // marks itself interrupted, reads and DISCARDS the rest of the dump
        // (inside the datagram/byte budgets) and reports `DumpInterrupted`
        // only at its NLMSG_DONE/ERROR — the retry the error's doc comment
        // tells the caller to make then starts on a clean socket (sweep NL-5,
        // the GV REV-2 lesson). The flag may sit on the terminator itself.
        //
        // A retry needs the request re-sent with a fresh sequence number, and
        // this iterator does not own the send — each collector does.
        // Fail-closed here, retry where the request is built.
        if (m.flags & codec.NLM_F_DUMP_INTR != 0) st.interrupted = true;
        switch (m.type) {
            codec.NLMSG_DONE => {
                st.finished = true;
                if (st.interrupted) return error.DumpInterrupted;
                return null;
            },
            codec.NLMSG_ERROR => {
                const code = m.errorCode() catch return error.MalformedReply;
                if (code != 0) return errnoToError(code);
                // A zero-error message is the ACK of a non-dump request:
                // everything that was going to arrive has arrived.
                st.finished = true;
                if (st.interrupted) return error.DumpInterrupted;
                return null;
            },
            codec.NLMSG_NOOP => continue,
            codec.NLMSG_OVERRUN => return error.SystemResources,
            else => {
                if (m.type != cl.family_id) continue;
                if (st.interrupted) continue; // discarded: the caller must retry
                st.items += 1;
                if (st.items > st.limits.dump_items) return error.TooManyMessages;
                const p = genl.splitPayload(m.payload) catch return error.MalformedReply;
                return .{ .cmd = p.cmd, .attrs = p.attrs };
            },
        }
    }
}

// ── the event socket ───────────────────────────────────────────────────────

/// Most octets of one information-element blob an `Event` keeps. The (Re)Association
/// frames of a modern AP carry 300 to 700 octets of elements (HE and EHT capabilities
/// are the bulk); a longer blob is cut and `truncated` says so.
pub const max_event_ie = 1024;

/// A copy of one information-element attribute of an event.
pub const EventIes = struct {
    buf: [max_event_ie]u8 = undefined,
    len: u16 = 0,
    truncated: bool = false,

    pub fn bytes(i: *const EventIes) []const u8 {
        return i.buf[0..i.len];
    }

    fn set(i: *EventIes, data: []const u8) void {
        const n = @min(data.len, max_event_ie);
        @memcpy(i.buf[0..n], data[0..n]);
        i.len = @intCast(n);
        i.truncated = data.len > max_event_ie;
    }
};

/// A decoded nl80211 multicast event. Everything it carries is copied, so an
/// `Event` outlives the datagram it came from.
pub const Event = struct {
    /// The `NL80211_CMD_*` value. Commands this module does not model still
    /// arrive here with their raw number.
    cmd: u8,
    wiphy: ?u32 = null,
    ifindex: ?u32 = null,
    wdev: ?u64 = null,
    /// `NL80211_ATTR_STATUS_CODE` of a CONNECT/ASSOCIATE outcome.
    status_code: ?u16 = null,
    /// `NL80211_ATTR_REASON_CODE` of a DISCONNECT/DEAUTH.
    reason_code: ?u16 = null,
    /// The BSSID of a CONNECT or ROAM, the peer of a NEW_/DEL_STATION.
    mac: ?uapi.Mac = null,
    /// `NL80211_ATTR_TIMED_OUT`: a CONNECT that ended because the AP did not answer.
    timed_out: bool = false,
    /// `NL80211_ATTR_TIMEOUT_REASON`: which step timed out; null when the
    /// kernel said nothing.
    timeout_reason: ?uapi.TimeoutReason = null,
    /// `NL80211_ATTR_RADAR_EVENT` of a `.radar` event.
    radar_event: ?uapi.RadarEvent = null,
    /// `NL80211_ATTR_WIPHY_FREQ`, MHz: the channel of a `.radar` event, or of
    /// whatever other event carries one.
    freq_mhz: ?u32 = null,
    /// `NL80211_ATTR_DISCONNECTED_BY_AP`: a DISCONNECT the AP started (otherwise
    /// the local side did).
    disconnected_by_ap: bool = false,
    /// The (Re)Association Request and Response elements of a CONNECT or ROAM
    /// (`REQ_IE`, `RESP_IE`), and the elements of a DISCONNECT (`IE`).
    req_ie: EventIes = .{},
    resp_ie: EventIes = .{},
    ie: EventIes = .{},
    /// Multi-link operation: the link a CONNECT/ROAM/station event concerns.
    mlo_link_id: ?u8 = null,
    mld_addr: ?uapi.Mac = null,
    /// The peer's statistics carried by a NEW_STATION event.
    station: ?station_mod.Station = null,

    /// What happened, for the commands this module models.
    pub const Kind = enum {
        scan_complete,
        scan_aborted,
        sched_scan_results,
        sched_scan_stopped,
        connect,
        roam,
        disconnect,
        new_station,
        del_station,
        /// The regulatory domain changed: of the system (`REG_CHANGE`) or of
        /// one self-managed radio (`WIPHY_REG_CHANGE`, `wiphy` set). Group
        /// `regulatory`.
        regulatory_change,
        /// DFS: radar detected or a channel check's progress (`radar_event`,
        /// `freq_mhz`). Group `mlme`.
        radar,
        /// Any other command; `cmd` has the number.
        other,
    };

    pub fn kind(e: Event) Kind {
        return switch (e.cmd) {
            uapi.CMD.NEW_SCAN_RESULTS => .scan_complete,
            uapi.CMD.SCAN_ABORTED => .scan_aborted,
            uapi.CMD.SCHED_SCAN_RESULTS => .sched_scan_results,
            uapi.CMD.SCHED_SCAN_STOPPED => .sched_scan_stopped,
            uapi.CMD.CONNECT => .connect,
            uapi.CMD.ROAM => .roam,
            uapi.CMD.DISCONNECT => .disconnect,
            uapi.CMD.NEW_STATION => .new_station,
            uapi.CMD.DEL_STATION => .del_station,
            uapi.CMD.REG_CHANGE, uapi.CMD.WIPHY_REG_CHANGE => .regulatory_change,
            uapi.CMD.RADAR_DETECT => .radar,
            else => .other,
        };
    }

    /// A CONNECT that succeeded: status 0 and no timeout (`iw event`'s
    /// "connected to"; anything else is "failed to connect").
    pub fn connectSucceeded(e: Event) bool {
        return e.cmd == uapi.CMD.CONNECT and !e.timed_out and (e.status_code orelse 0xffff) == 0;
    }

    /// A scan finished and its results are in the kernel's BSS table.
    pub fn isScanComplete(e: Event) bool {
        return e.cmd == uapi.CMD.NEW_SCAN_RESULTS;
    }

    /// A scan ended without usable results.
    pub fn isScanAborted(e: Event) bool {
        return e.cmd == uapi.CMD.SCAN_ABORTED;
    }

    /// Either terminal outcome of a triggered scan.
    pub fn endsScan(e: Event) bool {
        return e.isScanComplete() or e.isScanAborted();
    }
};

/// A `NETLINK_GENERIC` socket subscribed to nl80211 multicast groups.
///
/// **One blocking call: `waitForEvent`.** See the file header for why the
/// threading policy is the caller's.
pub const EventSocket = struct {
    sock: genl.Socket,
    family_id: u16,
    /// Unconsumed bytes of the datagram most recently received. Points into
    /// `sock.buf`, which is only reallocated by `recvDatagram` — and that is
    /// called only when this is empty.
    it: codec.MessageIterator = .{ .buf = &.{} },

    /// Open an event socket and subscribe to `groups` (names from
    /// `uapi.mcast_group`). Resolving group ids is unprivileged; so is joining
    /// an nl80211 group.
    ///
    /// This opens a throwaway command socket to resolve the ids. A caller that
    /// already has an `Nl80211` should use `openWith` instead.
    pub fn open(
        gpa: std.mem.Allocator,
        groups: []const []const u8,
    ) (OpenError || SubscribeError)!EventSocket {
        var cmd = try Nl80211.open(gpa);
        defer cmd.close();
        return openWith(&cmd, groups);
    }

    /// Open an event socket, resolving the group ids over an existing command
    /// socket.
    pub fn openWith(
        cmd: *Nl80211,
        groups: []const []const u8,
    ) (OpenError || SubscribeError)!EventSocket {
        var ev: EventSocket = .{
            .sock = try genl.Socket.open(cmd.allocator()),
            .family_id = cmd.family_id,
        };
        errdefer ev.sock.close();
        var rest = groups;
        while (rest.len != 0) {
            // One nlctrl round trip per 16 names (`genetlink.Socket.resolveMcastGroups`), not one per name.
            const n = @min(rest.len, 16);
            var ids: [16]?u32 = undefined;
            cmd.sock.resolveMcastGroups(uapi.family_name, rest[0..n], ids[0..n]) catch |e| return mapResolve(e);
            for (ids[0..n]) |id| try ev.joinGroup(id orelse return error.GroupNotFound);
            rest = rest[n..];
        }
        return ev;
    }

    /// Subscribe to an already-resolved group id.
    pub fn joinGroup(ev: *EventSocket, group_id: u32) RequestError!void {
        const rc = linux.setsockopt(
            ev.sock.fd,
            linux.SOL.NETLINK,
            NETLINK_ADD_MEMBERSHIP,
            @ptrCast(&group_id),
            @sizeOf(u32),
        );
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .ACCES, .PERM => return error.AccessDenied,
            .INVAL => return error.InvalidRequest,
            .NOBUFS, .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
    }

    pub fn leaveGroup(ev: *EventSocket, group_id: u32) void {
        _ = linux.setsockopt(
            ev.sock.fd,
            linux.SOL.NETLINK,
            NETLINK_DROP_MEMBERSHIP,
            @ptrCast(&group_id),
            @sizeOf(u32),
        );
    }

    pub fn close(ev: *EventSocket) void {
        ev.sock.close();
        ev.* = undefined;
    }

    /// The raw socket descriptor, for a caller that wants a bounded wait: poll
    /// this for readability, and only then call `waitForEvent`.
    pub fn fd(ev: *const EventSocket) i32 {
        return ev.sock.fd;
    }

    /// **The one blocking call.** Returns the next nl80211 event, performing a
    /// single `recvmsg` only when the previously received datagram has been
    /// drained. Messages that are not nl80211 family messages are skipped.
    pub fn waitForEvent(ev: *EventSocket) RequestError!Event {
        return waitForEventStep(ev);
    }
};

/// The body of `EventSocket.waitForEvent`, generic over the transport (`ev`
/// needs `it`, `family_id` and `sock.recvDatagram()`) so a scripted socket can
/// drive the buffer hand-over in tests.
fn waitForEventStep(ev: anytype) RequestError!Event {
    while (true) {
        if (try nextEventIn(&ev.it, ev.family_id)) |event| return event;
        const dgram = ev.sock.recvDatagram() catch |e| return recvErr(e);
        ev.it = .{ .buf = dgram };
    }
}

/// The non-blocking half of `EventSocket.waitForEvent`: the next nl80211 event
/// in the not-yet-consumed bytes `it`, or null once they are drained.
///
/// Only the kernel can put bytes on the event socket:
/// `netlink.Socket.recvDatagramStrict` re-reads the source `sockaddr_nl` and
/// drops any datagram whose `nl_pid` is non-zero, and this module never sends
/// on the event socket. So the message type is the only thing left to
/// discriminate on (`seq`/`pid` are not checked here on purpose).
///
/// A malformed message abandons the REST of its datagram (`it` is emptied):
/// `MessageIterator.next` does not advance on an error, so keeping `it` would
/// make every later call fail on the same bytes and wedge the socket for good
/// (sweep NL-4).
fn nextEventIn(it: *codec.MessageIterator, family_id: u16) RequestError!?Event {
    while (true) {
        const maybe = it.next() catch {
            it.* = .{ .buf = &.{} };
            return error.MalformedReply;
        };
        const m = maybe orelse return null;
        if (m.type != family_id) continue;
        const p = genl.splitPayload(m.payload) catch return error.MalformedReply;
        return parseEvent(p.cmd, p.attrs) catch return error.MalformedReply;
    }
}

/// Decode one event message's command + attribute bytes. Pure.
pub fn parseEvent(cmd: u8, attr_bytes: []const u8) codec.Error!Event {
    var e: Event = .{ .cmd = cmd };
    var it: codec.AttrIterator = .{ .buf = attr_bytes };
    while (try it.next()) |a| switch (a.type) {
        uapi.ATTR.WIPHY => e.wiphy = try a.asU32(),
        uapi.ATTR.IFINDEX => e.ifindex = try a.asU32(),
        uapi.ATTR.STATUS_CODE => e.status_code = try a.asU16(),
        uapi.ATTR.REASON_CODE => e.reason_code = try a.asU16(),
        uapi.ATTR.TIMED_OUT => e.timed_out = true,
        uapi.ATTR.TIMEOUT_REASON => e.timeout_reason = @fromBackingInt(try a.asU32()),
        uapi.ATTR.RADAR_EVENT => e.radar_event = @fromBackingInt(try a.asU32()),
        uapi.ATTR.WIPHY_FREQ => e.freq_mhz = try a.asU32(),
        uapi.ATTR.DISCONNECTED_BY_AP => e.disconnected_by_ap = true,
        uapi.ATTR.REQ_IE => e.req_ie.set(a.data),
        uapi.ATTR.RESP_IE => e.resp_ie.set(a.data),
        uapi.ATTR.IE => e.ie.set(a.data),
        uapi.ATTR.MLO_LINK_ID => e.mlo_link_id = try a.asU8(),
        uapi.ATTR.MLD_ADDR => {
            if (a.data.len != 6) return error.BadLength;
            e.mld_addr = a.data[0..6].*;
        },
        uapi.ATTR.WDEV => {
            if (a.data.len != 8) return error.BadLength;
            e.wdev = std.mem.readInt(u64, a.data[0..8], .little);
        },
        uapi.ATTR.MAC => {
            if (a.data.len != 6) return error.BadLength;
            e.mac = a.data[0..6].*;
        },
        else => {},
    };
    // A new station carries its statistics: decode them with the same decoder
    // the station dump uses. A malformed nest is not an event error (the peer
    // and the fact it appeared are still true).
    if (cmd == uapi.CMD.NEW_STATION) e.station = station_mod.parse(attr_bytes) catch null;
    return e;
}

// ── tests ──────────────────────────────────────────────────────────────────

const testing = std.testing;

test "errnoToError maps the errnos nl80211 actually returns" {
    try testing.expectEqual(error.AccessDenied, errnoToError(-@as(i32, @backingInt(linux.E.PERM))));
    try testing.expectEqual(error.NoSuchDevice, errnoToError(-@as(i32, @backingInt(linux.E.NODEV))));
    try testing.expectEqual(error.InvalidRequest, errnoToError(-@as(i32, @backingInt(linux.E.INVAL))));
    try testing.expectEqual(error.NotSupported, errnoToError(-@as(i32, @backingInt(linux.E.OPNOTSUPP))));
    try testing.expectEqual(error.Busy, errnoToError(-@as(i32, @backingInt(linux.E.BUSY))));
    try testing.expectEqual(error.NotConnected, errnoToError(-@as(i32, @backingInt(linux.E.NOTCONN))));
    try testing.expectEqual(error.SystemResources, errnoToError(-@as(i32, @backingInt(linux.E.NOMEM))));
    // Non-negative codes are not errors at all.
    try testing.expectEqual(error.Unexpected, errnoToError(0));
    try testing.expectEqual(error.Unexpected, errnoToError(5));
    try testing.expectEqual(error.Unexpected, errnoToError(std.math.minInt(i32)));
}

test "findMcastGroupId on a hand-built nlctrl reply" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrU16(gpa, &attrs, uapi.CTRL_ATTR.FAMILY_ID, 41);
    const groups = try codec.nestBegin(gpa, &attrs, uapi.CTRL_ATTR.MCAST_GROUPS);
    for ([_]struct { n: []const u8, id: u32 }{
        .{ .n = "config", .id = 22 },
        .{ .n = "scan", .id = 23 },
        .{ .n = "mlme", .id = 25 },
    }, 1..) |g, i| {
        const one = try codec.nestBegin(gpa, &attrs, @intCast(i));
        try codec.appendAttrU32(gpa, &attrs, uapi.CTRL_ATTR_MCAST_GRP.ID, g.id);
        try codec.appendAttrString(gpa, &attrs, uapi.CTRL_ATTR_MCAST_GRP.NAME, g.n);
        codec.nestEnd(&attrs, one) catch return error.InvalidRequest;
    }
    codec.nestEnd(&attrs, groups) catch return error.InvalidRequest;

    try testing.expectEqual(@as(?u32, 23), try findMcastGroupId(attrs.items, "scan"));
    try testing.expectEqual(@as(?u32, 22), try findMcastGroupId(attrs.items, "config"));
    try testing.expectEqual(@as(?u32, null), try findMcastGroupId(attrs.items, "nope"));
    // A reply with no groups at all.
    try testing.expectEqual(@as(?u32, null), try findMcastGroupId(&.{}, "scan"));
    // A truncated nest.
    try testing.expectError(error.Truncated, findMcastGroupId(&.{ 0x40, 0x00, 0x07, 0x00, 1 }, "scan"));
}

test "findMcastGroupId: a group entry with a name but no id is a bad reply" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    const groups = try codec.nestBegin(gpa, &attrs, uapi.CTRL_ATTR.MCAST_GROUPS);
    const one = try codec.nestBegin(gpa, &attrs, 1);
    try codec.appendAttrString(gpa, &attrs, uapi.CTRL_ATTR_MCAST_GRP.NAME, "scan");
    codec.nestEnd(&attrs, one) catch return error.InvalidRequest;
    codec.nestEnd(&attrs, groups) catch return error.InvalidRequest;
    try testing.expectError(error.BadLength, findMcastGroupId(attrs.items, "scan"));
}

test "parseEvent decodes the fields a scan/MLME event carries" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrU32(gpa, &attrs, uapi.ATTR.WIPHY, 0);
    try codec.appendAttrU32(gpa, &attrs, uapi.ATTR.IFINDEX, 3);
    try codec.appendAttr(gpa, &attrs, uapi.ATTR.WDEV, &.{ 1, 0, 0, 0, 0, 0, 0, 0 });

    const e = try parseEvent(uapi.CMD.NEW_SCAN_RESULTS, attrs.items);
    try testing.expect(e.isScanComplete());
    try testing.expect(e.endsScan());
    try testing.expect(!e.isScanAborted());
    try testing.expectEqual(@as(?u32, 3), e.ifindex);
    try testing.expectEqual(@as(?u64, 1), e.wdev);

    const aborted = try parseEvent(uapi.CMD.SCAN_ABORTED, attrs.items);
    try testing.expect(aborted.isScanAborted());
    try testing.expect(aborted.endsScan());

    const other = try parseEvent(uapi.CMD.AUTHENTICATE, attrs.items);
    try testing.expect(!other.endsScan());
    try testing.expectEqual(@as(u8, uapi.CMD.AUTHENTICATE), other.cmd);
}

test "parseEvent: a connect outcome carries a status code and a BSSID" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrU32(gpa, &attrs, uapi.ATTR.IFINDEX, 3);
    try codec.appendAttr(gpa, &attrs, uapi.ATTR.MAC, &.{ 0x02, 0, 0, 0xaa, 0xbb, 0xcc });
    try codec.appendAttrU16(gpa, &attrs, uapi.ATTR.STATUS_CODE, 0);
    const e = try parseEvent(uapi.CMD.CONNECT, attrs.items);
    try testing.expectEqual(@as(?u16, 0), e.status_code);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0, 0, 0xaa, 0xbb, 0xcc }, &e.mac.?);
}

test "parseEvent: malformed attributes are typed errors" {
    try testing.expectError(error.Truncated, parseEvent(1, &.{ 0x40, 0x00 }));
    // WDEV with the wrong width.
    try testing.expectError(error.BadLength, parseEvent(1, &.{ 0x08, 0x00, 0x99, 0x00, 1, 0, 0, 0 }));
}

const fz = @import("fuzz_test.zig");
const EventMark = fz.Marker(enum { rejected, parsed, ends_scan, group_id });

test "fuzz: event parsing never crashes" {
    try testing.fuzz({}, fuzzEventSmith, .{});
}

test "fuzz driver: NL80211_FUZZ (event parse)" {
    try fz.fuzz_driver.run(fuzzEvent, .{ .prefix = "NL80211_FUZZ", .name = "nl80211-event" });
}

test "fuzz harness: event parse, 300 seeds, reaches every outcome" {
    try EventMark.reach(fuzzEvent, "nl80211-event", 300);
}

// ── C-06 regression: the dump/ACK loops must not spin forever ──────────────
// W2-nn (`nl80211` F5, campaign C-06): `Dump.next` and `awaitAck` looped on
// `recvDatagram` with no upper bound, so a peer that never sends
// `NLMSG_DONE`/a matching ACK hangs the caller forever. `dumpStep` was
// factored out of `Dump.next` precisely so a scripted stand-in can drive it
// here, the same technique the sibling `conntrack` module's
// `ScriptedTransport` uses for `dumpOver`.

/// Hands back the same never-matching datagram forever.
const MockSock = struct {
    portid: u32,
    datagram: []const u8,

    fn recvDatagram(self: *MockSock) genl.RecvError![]const u8 {
        return self.datagram;
    }
};

const MockNl80211 = struct {
    sock: MockSock,
    family_id: u16,
};

/// One message with `NLM_F_MULTI` set and a type that never matches
/// `family_id`, so `Dump`'s `else` arm skips it and asks for another
/// datagram — forever, absent a budget.
/// A non-terminating datagram padded to roughly `want` bytes, so a test can
/// choose which of the two dump budgets bites first.
fn bigNonTerminatingDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, family_id: u16, want: usize) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    while (list.items.len < want) {
        const hdr = try codec.appendHeader(gpa, &list, family_id +% 1, codec.NLM_F_MULTI, seq, pid);
        try list.appendNTimes(gpa, 0, 1024);
        codec.finishHeader(&list, hdr);
    }
    return list.toOwnedSlice(gpa);
}

fn nonTerminatingDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, family_id: u16) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, family_id +% 1, codec.NLM_F_MULTI, seq, pid);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

test "Dump.next errors out instead of looping forever on a never-DONE reply" {
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;
    const dgram = try nonTerminatingDatagram(testing.allocator, pid, seq, family_id);
    defer testing.allocator.free(dgram);

    var cl: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = dgram }, .family_id = family_id };
    var st: DumpState = .{};
    try testing.expectError(error.TooManyMessages, dumpStep(&cl, seq, &st));
    try testing.expectEqual(max_dump_messages, st.msgs);
}

/// A datagram carrying one nl80211-typed record with `NLM_F_DUMP_INTR` set —
/// what the kernel sends when its tables changed while it was walking them.
fn dumpIntrDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, family_id: u16, flags: u16) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, family_id, codec.NLM_F_MULTI | flags, seq, pid);
    // A genetlink payload header: cmd, version, reserved.
    try list.appendSlice(gpa, &.{ 34, 1, 0, 0 });
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

test "TEETH: a dump flagged NLM_F_DUMP_INTR is refused, not consumed as if consistent" {
    // The kernel sets this when its tables changed mid-dump, so the reply may
    // have skipped or duplicated objects. The shared triage
    // `netlink.codec.classifyDumpMessage` returns `.restart` for it,
    // `netlink.Socket` retries such a dump, and `genetlink` drops a flagged
    // reply. `dumpStep` inspected only `m.type` and handed the record over.
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;

    // Control FIRST: without the flag, the identical datagram yields a record.
    // Without this arm the refusal below could be any parse failure at all.
    {
        const dgram = try dumpIntrDatagram(testing.allocator, pid, seq, family_id, 0);
        defer testing.allocator.free(dgram);
        var cl: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = dgram }, .family_id = family_id };
        var st: DumpState = .{};
        const rec = try dumpStep(&cl, seq, &st);
        try testing.expect(rec != null);
        try testing.expectEqual(@as(u8, 34), rec.?.cmd);
    }

    // The same bytes with NLM_F_DUMP_INTR set, followed by the dump's DONE.
    {
        const dgram = try dumpIntrDatagram(testing.allocator, pid, seq, family_id, codec.NLM_F_DUMP_INTR);
        defer testing.allocator.free(dgram);
        const done = try doneDatagram(testing.allocator, pid, seq, 0);
        defer testing.allocator.free(done);
        var cl: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ dgram, done } }, .family_id = family_id };
        var st: DumpState = .{};
        try testing.expectError(error.DumpInterrupted, dumpStep(&cl, seq, &st));

        // And the sibling's shared triage agrees about the same bytes — this is
        // the contract that was there to be collected.
        var it2: codec.MessageIterator = .{ .buf = dgram };
        const m = (try it2.next()).?;
        try testing.expectEqual(netlink.codec.DumpStep.restart, codec.classifyDumpMessage(m, pid, seq));
    }
}

/// Hands back a fixed list of datagrams, then fails like a dead socket.
const ScriptSock = struct {
    portid: u32,
    script: []const []const u8,
    next: usize = 0,

    fn recvDatagram(self: *ScriptSock) genl.RecvError![]const u8 {
        if (self.next >= self.script.len) return error.RecvFailed;
        defer self.next += 1;
        return self.script[self.next];
    }
};

const MockScript = struct {
    sock: ScriptSock,
    family_id: u16,
};

/// An `NLMSG_DONE` terminator (payload: the errno, 0), optionally flagged.
fn doneDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, flags: u16) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, codec.NLMSG_DONE, codec.NLM_F_MULTI | flags, seq, pid);
    try list.appendNTimes(gpa, 0, 4);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

test "an interrupted dump is read to its DONE before DumpInterrupted is returned (sweep NL-5)" {
    // The kernel keeps an interrupted dump running and answers the next
    // request on the socket with -EBUSY until it has reached its DONE. The
    // walk used to return at the first flagged message, leaving the rest
    // queued; the caller's retry then collected a spurious `Busy`.
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;
    const gpa = testing.allocator;
    const flagged = try dumpIntrDatagram(gpa, pid, seq, family_id, codec.NLM_F_DUMP_INTR);
    defer gpa.free(flagged);
    const tail = try dumpIntrDatagram(gpa, pid, seq, family_id, 0);
    defer gpa.free(tail);
    const done = try doneDatagram(gpa, pid, seq, 0);
    defer gpa.free(done);

    var cl: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ flagged, tail, done } }, .family_id = family_id };
    var st: DumpState = .{};
    // No record of the interrupted dump is handed out, not even the unflagged tail.
    try testing.expectError(error.DumpInterrupted, dumpStep(&cl, seq, &st));
    try testing.expectEqual(@as(usize, 3), cl.sock.next); // DONE consumed
    try testing.expect(st.finished);
    // A walk that already ended stays ended.
    try testing.expectEqual(@as(?DumpMessage, null), try dumpStep(&cl, seq, &st));

    // The flag may sit on the terminator itself: a record, then a flagged DONE.
    const plain = try dumpIntrDatagram(gpa, pid, seq, family_id, 0);
    defer gpa.free(plain);
    const done_intr = try doneDatagram(gpa, pid, seq, codec.NLM_F_DUMP_INTR);
    defer gpa.free(done_intr);
    var cl2: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ plain, done_intr } }, .family_id = family_id };
    var st2: DumpState = .{};
    try testing.expect((try dumpStep(&cl2, seq, &st2)) != null);
    try testing.expectError(error.DumpInterrupted, dumpStep(&cl2, seq, &st2));
    try testing.expectEqual(@as(usize, 2), cl2.sock.next);

    // A dump that never terminates is still bounded while draining.
    var cl3: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = flagged }, .family_id = family_id };
    var st3: DumpState = .{};
    try testing.expectError(error.TooManyMessages, dumpStep(&cl3, seq, &st3));
}

test "parser ceilings surface as TooManyMessages, other parse errors as MalformedReply (sweep NL-1/NL-2)" {
    try testing.expectEqual(error.TooManyMessages, wiphyErr(error.TooManyEntries));
    try testing.expectEqual(error.TooManyMessages, regErr(error.TooManyEntries));
    try testing.expectEqual(error.MalformedReply, wiphyErr(error.BadLength));
    try testing.expectEqual(error.MalformedReply, regErr(error.Truncated));
    try testing.expectEqual(error.OutOfMemory, wiphyErr(error.OutOfMemory));
    try testing.expectEqual(error.OutOfMemory, regErr(error.OutOfMemory));
}

test "regDomains collects at most reg.max_domains domains (sweep NL-2)" {
    const gpa = testing.allocator;
    var out: std.ArrayList(reg_mod.RegDomain) = .empty;
    defer out.deinit(gpa);
    for (0..reg_mod.max_domains) |_| try appendDomain(gpa, &out, .{}, reg_mod.max_domains);
    try testing.expectEqual(@as(usize, 256), out.items.len);
    try testing.expectError(error.TooManyMessages, appendDomain(gpa, &out, .{}, reg_mod.max_domains));
    try testing.expectEqual(@as(usize, 256), out.items.len);
}

test "a record that fails to decode drains the dump to DONE; the next request works on the same socket (sweep REV-NL-2)" {
    const family_id: u16 = 41;
    const pid: u32 = 100;
    const gpa = testing.allocator;
    const rec1 = try dumpIntrDatagram(gpa, pid, 5, family_id, 0);
    defer gpa.free(rec1);
    const tail = try dumpIntrDatagram(gpa, pid, 5, family_id, 0);
    defer gpa.free(tail);
    const done1 = try doneDatagram(gpa, pid, 5, 0);
    defer gpa.free(done1);
    const rec2 = try dumpIntrDatagram(gpa, pid, 6, family_id, 0);
    defer gpa.free(rec2);
    const done2 = try doneDatagram(gpa, pid, 6, 0);
    defer gpa.free(done2);
    var cl: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ rec1, tail, done1, rec2, done2 } }, .family_id = family_id };

    var st: DumpState = .{};
    try testing.expect((try dumpStep(&cl, 5, &st)) != null);
    // The collector found the record's content invalid.
    try testing.expectEqual(error.MalformedReply, failDump(&cl, 5, &st, error.MalformedReply));
    try testing.expectEqual(@as(usize, 3), cl.sock.next); // DONE of dump 1 consumed
    // Request 2 on the same socket.
    var st2: DumpState = .{};
    try testing.expect((try dumpStep(&cl, 6, &st2)) != null);
    try testing.expectEqual(@as(?DumpMessage, null), try dumpStep(&cl, 6, &st2));

    // A cap (or any non-Malformed error) does NOT drain: the walk stops where it is.
    var cl2: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ rec1, tail, done1 } }, .family_id = family_id };
    var st3: DumpState = .{};
    try testing.expect((try dumpStep(&cl2, 5, &st3)) != null);
    try testing.expectEqual(error.TooManyMessages, failDump(&cl2, 5, &st3, error.TooManyMessages));
    try testing.expectEqual(@as(usize, 1), cl2.sock.next);
}

test "a dump hands out at most max_dump_items family messages (sweep NL-3)" {
    // 100 tiny records per datagram: the item cap bites after ~656 datagrams,
    // far short of the 65,536-datagram budget, so which bound bit is clear.
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    for (0..100) |_| {
        const hdr = try codec.appendHeader(gpa, &list, family_id, codec.NLM_F_MULTI, seq, pid);
        try list.appendSlice(gpa, &.{ 34, 1, 0, 0 });
        codec.finishHeader(&list, hdr);
    }
    var cl: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = family_id };
    var st: DumpState = .{};
    var got: u32 = 0;
    while (true) {
        const r = dumpStep(&cl, seq, &st) catch |e| {
            try testing.expectEqual(error.TooManyMessages, e);
            break;
        };
        try testing.expect(r != null);
        got += 1;
    }
    try testing.expectEqual(max_dump_items, got);
    try testing.expect(st.msgs < 1000);
}

test "a malformed message abandons the rest of its datagram; the event socket is not wedged (sweep NL-4)" {
    const family_id: u16 = 41;
    const gpa = testing.allocator;
    // nlmsg_len = 200 inside a 20-byte buffer.
    var bad: [20]u8 = @splat(0);
    std.mem.writeInt(u32, bad[0..4], 200, @import("builtin").cpu.arch.endian());
    var it: codec.MessageIterator = .{ .buf = &bad };
    try testing.expectError(error.MalformedReply, nextEventIn(&it, family_id));
    // The rest of that datagram is gone: nothing to fail on again.
    try testing.expectEqual(@as(?Event, null), try nextEventIn(&it, family_id));

    // And the next datagram is read normally.
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, family_id, 0, 0, 0);
    try genl.appendHeader(gpa, &list, uapi.CMD.SCAN_ABORTED, uapi.family_version);
    try codec.appendAttrU32(gpa, &list, uapi.ATTR.IFINDEX, 7);
    codec.finishHeader(&list, hdr);
    it = .{ .buf = list.items };
    const ev = (try nextEventIn(&it, family_id)).?;
    try testing.expect(ev.isScanAborted());
    try testing.expectEqual(@as(?u32, 7), ev.ifindex);
    try testing.expectEqual(@as(?Event, null), try nextEventIn(&it, family_id));
}

test "TEETH: the dump budget bounds BYTES, not just datagram count" {
    // `max_dump_messages` is real and fires exactly on schedule — after 65,536
    // datagrams. Measured against this same `dumpStep` with a mock socket
    // returning one ordinary 18,752-byte datagram (8 BSSes × 2304 bytes of IEs,
    // nothing hostile): 1,285,750,080 bytes — 1226 MiB — of peak live
    // allocation had been retained by the collector before it did. netlink's
    // receive buffer grows to 16 MiB, so the derived memory bound was ~1 TiB.
    // A cap that is real, enforced, and bounds the wrong quantity.
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;
    // 256 KiB per datagram: 64 MiB is 256 of them, far short of the 65,536
    // datagram budget, so which bound bites is unambiguous.
    const dgram = try bigNonTerminatingDatagram(testing.allocator, pid, seq, family_id, 256 << 10);
    defer testing.allocator.free(dgram);

    var cl: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = dgram }, .family_id = family_id };
    var st: DumpState = .{};
    try testing.expectError(error.TooManyMessages, dumpStep(&cl, seq, &st));

    // The BYTE budget is what stopped it, not the datagram count. Without this
    // the assertion above would hold either way and say nothing about which
    // bound bit — which is exactly the confusion being fixed.
    try testing.expect(st.bytes > max_dump_bytes);
    try testing.expect(st.msgs < max_dump_messages);
    try testing.expect(st.msgs < 1000);

    // Control: the same loop with a tiny datagram still ends on the datagram
    // budget, so the byte bound did not replace it.
    const small = try nonTerminatingDatagram(testing.allocator, pid, seq, family_id);
    defer testing.allocator.free(small);
    var cl2: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = small }, .family_id = family_id };
    var st2: DumpState = .{};
    try testing.expectError(error.TooManyMessages, dumpStep(&cl2, seq, &st2));
    try testing.expectEqual(max_dump_messages, st2.msgs);
    try testing.expect(st2.bytes <= max_dump_bytes);
}

test "awaitAck errors out instead of looping forever on a never-matching reply" {
    // pid/seq deliberately do NOT match, so awaitAckStep's `continue`
    // (not a type mismatch) is what keeps asking for another datagram.
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;
    const dgram = try nonTerminatingDatagram(testing.allocator, pid + 1, seq + 1, family_id);
    defer testing.allocator.free(dgram);

    var cl: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = dgram }, .family_id = family_id };
    try testing.expectError(error.TooManyMessages, awaitAckStep(&cl, seq));
}

/// Event attribute lists for `fuzzEvent`, laid out the way its draws read
/// them: a `testkit.fuzz` slice seed (u32 length + bytes) and then an
/// eight-octet little-endian word carrying the genl command byte.
///
/// ⭐ Built at run time by `codec`'s own encoders rather than quoted as hex: an
/// nl80211 attribute is a netlink TLV, whose length and scalars are HOST byte
/// order, so a hex corpus would be a little-endian one and the counts pinned
/// below would be false on a big-endian target instead of failing there.
///
/// ⛔ The command word is not decoration. `cmd` is what every predicate on
/// `Event` reads — `isScanComplete`, `endsScan`, `isScanAborted` — and it used
/// to be drawn with `valueRangeAtMost(u8, 0, 255)`, the range minimum, i.e.
/// **0 for every seed**, which is not an nl80211 command at all.
const Corpus = struct {
    scratch: [4096]u8 = undefined,
    store: [4096]u8 = undefined,
    used: usize = 0,
    entries: [8][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *Corpus, frame: []const u8, cmd: u8) void {
        const head = testkit.fuzz.seedInto(self.store[self.used..], frame);
        std.mem.writeInt(u64, self.store[self.used + head.len ..][0..8], cmd, .little);
        self.entries[self.n] = self.store[self.used..][0 .. head.len + 8];
        self.used += head.len + 8;
        self.n += 1;
    }

    fn build(self: *Corpus) ![]const []const u8 {
        var fba = std.heap.FixedBufferAllocator.init(&self.scratch);
        const gpa = fba.allocator();

        // The fields a scan/MLME event carries, under three commands: a scan
        // completion, an abort, and one that ends no scan at all.
        var scan_ev: std.ArrayList(u8) = .empty;
        try codec.appendAttrU32(gpa, &scan_ev, uapi.ATTR.WIPHY, 0);
        try codec.appendAttrU32(gpa, &scan_ev, uapi.ATTR.IFINDEX, 3);
        try codec.appendAttr(gpa, &scan_ev, uapi.ATTR.WDEV, &.{ 1, 0, 0, 0, 0, 0, 0, 0 });
        self.push(scan_ev.items, uapi.CMD.NEW_SCAN_RESULTS);
        self.push(scan_ev.items, uapi.CMD.SCAN_ABORTED);
        self.push(scan_ev.items, uapi.CMD.REG_CHANGE);

        // A connect outcome: a status code and a BSSID.
        var connect: std.ArrayList(u8) = .empty;
        try codec.appendAttrU32(gpa, &connect, uapi.ATTR.IFINDEX, 3);
        try codec.appendAttr(gpa, &connect, uapi.ATTR.MAC, &.{ 0x02, 0, 0, 0xaa, 0xbb, 0xcc });
        try codec.appendAttrU16(gpa, &connect, uapi.ATTR.STATUS_CODE, 0);
        self.push(connect.items, uapi.CMD.CONNECT);

        // An nlctrl reply carrying the mcast groups — the other half of the
        // harness, which `findMcastGroupId` walks.
        var groups: std.ArrayList(u8) = .empty;
        try codec.appendAttrU16(gpa, &groups, uapi.CTRL_ATTR.FAMILY_ID, 41);
        {
            const outer = try codec.nestBegin(gpa, &groups, uapi.CTRL_ATTR.MCAST_GROUPS);
            for ([_]struct { n: []const u8, id: u32 }{
                .{ .n = "config", .id = 22 },
                .{ .n = uapi.mcast_group.scan, .id = 23 },
                .{ .n = "mlme", .id = 25 },
            }, 1..) |g, idx| {
                const one = try codec.nestBegin(gpa, &groups, @intCast(idx));
                try codec.appendAttrString(gpa, &groups, uapi.CTRL_ATTR_MCAST_GRP.NAME, g.n);
                try codec.appendAttrU32(gpa, &groups, uapi.CTRL_ATTR_MCAST_GRP.ID, g.id);
                try codec.nestEnd(&groups, one);
            }
            try codec.nestEnd(&groups, outer);
        }
        self.push(groups.items, uapi.CMD.NEW_SCAN_RESULTS);

        // ── the refusals ───────────────────────────────────────────────────
        // A TLV header declaring 0x40 octets over a 2-octet buffer.
        self.push(&[_]u8{ 0x40, 0x00 }, uapi.CMD.CONNECT);
        // WDEV with the wrong width.
        self.push(&[_]u8{ 0x08, 0x00, 0x99, 0x00, 1, 0, 0, 0 }, uapi.CMD.CONNECT);

        return self.entries[0..self.n];
    }
};

fn fuzzEventSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzEvent, smith, script[0..n]);
}

fn fuzzEvent(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [256]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(raw.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and both `parseEvent` and
    // `findMcastGroupId` were handed an empty attribute list. `cmd` had the
    // same defect and the same cause; it is a full-width `value(u64)` now,
    // carried in the seed.
    //
    // ⛔ And it looked HEALTHIER that way: an event with no attributes is a
    // legal event, so `parseEvent` succeeded every round. Measured 2026-09-07
    // over the corpus above: **0 of 7 seeds non-empty, 7 of 7 events "parsed",
    // 0 of them ending a scan and 0 group ids found before; 7 of 7 non-empty,
    // 4 parsed, 2 ending a scan and 1 group id after.**
    var cstore: Corpus = .{};
    const entries: []const []const u8 = if (S == fz.fuzz_driver.Rng) (cstore.build() catch &.{}) else &.{};
    const len: usize = fz.drawInput(S, smith, &raw, entries);
    const cmd: u8 = @truncate(smith.value(u64));
    if (parseEvent(cmd, raw[0..len])) |e| {
        std.mem.doNotOptimizeAway(&e);
        EventMark.mark(.parsed);
        if (e.endsScan()) EventMark.mark(.ends_scan);
    } else |_| EventMark.mark(.rejected);
    if (findMcastGroupId(raw[0..len], "scan")) |g| {
        std.mem.doNotOptimizeAway(&g);
        if (g != null) EventMark.mark(.group_id);
    } else |_| {}
}

test "corpus: every event seed reaches both parsers, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. `nonempty` is the reach claim and the only
    // check that catches a seed grown past the harness's buffer, which
    // `Smith.slice` reads back as the EMPTY one, silently. The second number
    // is what the first cannot say: an empty attribute list is a legal reply
    // here, so "parsed" alone counts a harness that walks nothing as a
    // success.
    //
    // `ends_scan` is the number that proves the command byte arrived: it is
    // false for `cmd == 0`, which is what the collapsed draw produced.
    var corpus: Corpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var ends_scan: usize = 0;
    var groups: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [256]u8 = undefined;
        const len: usize = smith.slice(&raw);
        const cmd: u8 = @truncate(smith.value(u64));
        if (len != 0) nonempty += 1;
        if (parseEvent(cmd, raw[0..len])) |e| {
            parsed += 1;
            if (e.endsScan()) ends_scan += 1;
        } else |_| {}
        if (findMcastGroupId(raw[0..len], "scan")) |g| {
            if (g != null) groups += 1;
        } else |_| {}
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(@as(usize, 4), parsed);
    try testing.expectEqual(@as(usize, 2), ends_scan);
    try testing.expectEqual(@as(usize, 1), groups);
}

/// An `NLMSG_ERROR` ACK (errno 0), optionally flagged.
fn ackDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, flags: u16) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, codec.NLMSG_ERROR, flags, seq, pid);
    try list.appendNTimes(gpa, 0, 4);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

test "a flagged ACK ends an interrupted walk with DumpInterrupted; an unflagged one with null (sweep audit GX-NL4)" {
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;
    const gpa = testing.allocator;
    const plain = try dumpIntrDatagram(gpa, pid, seq, family_id, 0);
    defer gpa.free(plain);
    const ack_flagged = try ackDatagram(gpa, pid, seq, codec.NLM_F_DUMP_INTR);
    defer gpa.free(ack_flagged);
    const ack = try ackDatagram(gpa, pid, seq, 0);
    defer gpa.free(ack);

    var cl: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ plain, ack_flagged } }, .family_id = family_id };
    var st: DumpState = .{};
    try testing.expect((try dumpStep(&cl, seq, &st)) != null);
    try testing.expectError(error.DumpInterrupted, dumpStep(&cl, seq, &st));
    try testing.expect(st.finished);

    var cl2: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ plain, ack } }, .family_id = family_id };
    var st2: DumpState = .{};
    try testing.expect((try dumpStep(&cl2, seq, &st2)) != null);
    try testing.expectEqual(@as(?DumpMessage, null), try dumpStep(&cl2, seq, &st2));
}

test "the per-dump item ceiling keeps its magnitude (sweep audit GX-NL3)" {
    try testing.expectEqual(@as(u32, 65536), max_dump_items);
}

// ── strict mutation re-audit (2026-11-15) ───────────────────────────────────

/// One datagram holding one message of `msg_type` with a 4-byte payload.
fn msgDatagram(gpa: std.mem.Allocator, msg_type: u16, pid: u32, seq: u32, code: i32) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, msg_type, 0, seq, pid);
    var p: [4]u8 = undefined;
    std.mem.writeInt(i32, &p, code, @import("builtin").cpu.arch.endian());
    try list.appendSlice(gpa, &p);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

test "awaitAckStep: only an NLMSG_ERROR of our pid and seq decides; its errno maps, 0 is the ACK" {
    const pid: u32 = 100;
    const seq: u32 = 5;
    const fam: u16 = 41;
    const wrong_pid = try msgDatagram(testing.allocator, codec.NLMSG_ERROR, pid + 1, seq, -1);
    defer testing.allocator.free(wrong_pid);
    const wrong_seq = try msgDatagram(testing.allocator, codec.NLMSG_ERROR, pid, seq + 1, -1);
    defer testing.allocator.free(wrong_seq);
    const not_error = try msgDatagram(testing.allocator, fam, pid, seq, -1);
    defer testing.allocator.free(not_error);
    const ack = try msgDatagram(testing.allocator, codec.NLMSG_ERROR, pid, seq, 0);
    defer testing.allocator.free(ack);
    const denied = try msgDatagram(testing.allocator, codec.NLMSG_ERROR, pid, seq, -1);
    defer testing.allocator.free(denied);

    var cl: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ wrong_pid, wrong_seq, not_error, ack } }, .family_id = fam };
    try awaitAckStep(&cl, seq);
    var cl2: MockScript = .{ .sock = .{ .portid = pid, .script = &.{denied} }, .family_id = fam };
    try testing.expectError(error.AccessDenied, awaitAckStep(&cl2, seq));
}

test "awaitAckStep: the datagram budget is exactly max_dump_messages, counted per datagram" {
    const pid: u32 = 100;
    const seq: u32 = 5;
    const fam: u16 = 41;
    const foreign = try nonTerminatingDatagram(testing.allocator, pid + 1, seq + 1, fam);
    defer testing.allocator.free(foreign);
    const ack = try msgDatagram(testing.allocator, codec.NLMSG_ERROR, pid, seq, 0);
    defer testing.allocator.free(ack);
    const script = try testing.allocator.alloc([]const u8, max_dump_messages + 1);
    defer testing.allocator.free(script);
    @memset(script, foreign);
    // the ACK is the datagram after the budget: refused
    script[max_dump_messages] = ack;
    var cl: MockScript = .{ .sock = .{ .portid = pid, .script = script }, .family_id = fam };
    try testing.expectError(error.TooManyMessages, awaitAckStep(&cl, seq));
    // …one earlier it is the last datagram read: accepted
    script[max_dump_messages - 1] = ack;
    var cl2: MockScript = .{ .sock = .{ .portid = pid, .script = script }, .family_id = fam };
    try awaitAckStep(&cl2, seq);
}

test "awaitAckStep: the byte budget is inclusive of exactly max_dump_bytes" {
    const pid: u32 = 100;
    const seq: u32 = 5;
    const fam: u16 = 41;
    const ack = try msgDatagram(testing.allocator, codec.NLMSG_ERROR, pid, seq, 0);
    defer testing.allocator.free(ack);
    // one foreign message sized so that it plus the ACK is exactly the budget
    const big_len: usize = max_dump_bytes - ack.len;
    const big = try testing.allocator.alloc(u8, big_len);
    defer testing.allocator.free(big);
    @memset(big, 0);
    const E = @import("builtin").cpu.arch.endian();
    std.mem.writeInt(u32, big[0..4], @intCast(big_len), E);
    std.mem.writeInt(u16, big[4..6], fam +% 1, E);
    std.mem.writeInt(u32, big[8..12], seq + 1, E);
    std.mem.writeInt(u32, big[12..16], pid + 1, E);
    var cl: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ big, ack } }, .family_id = fam };
    try awaitAckStep(&cl, seq);
    // one byte more is over
    var cl2: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ big, ack, ack } }, .family_id = fam };
    cl2.sock.script = &.{ big, ack };
    const big1 = try testing.allocator.alloc(u8, big_len + 4);
    defer testing.allocator.free(big1);
    @memcpy(big1[0..big_len], big);
    @memset(big1[big_len..], 0);
    std.mem.writeInt(u32, big1[0..4], @intCast(big_len + 4), E);
    var cl3: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ big1, ack } }, .family_id = fam };
    try testing.expectError(error.TooManyMessages, awaitAckStep(&cl3, seq));
}

test "dumpStep: the datagram and byte budgets are exact, and a record of another pid or seq is skipped" {
    const pid: u32 = 100;
    const seq: u32 = 5;
    const fam: u16 = 41;
    const done = try doneDatagram(testing.allocator, pid, seq, 0);
    defer testing.allocator.free(done);

    var cl: MockScript = .{ .sock = .{ .portid = pid, .script = &.{done} }, .family_id = fam };
    var st: DumpState = .{ .msgs = max_dump_messages };
    try testing.expectError(error.TooManyMessages, dumpStep(&cl, seq, &st));
    var cl1: MockScript = .{ .sock = .{ .portid = pid, .script = &.{done} }, .family_id = fam };
    var st1: DumpState = .{ .msgs = max_dump_messages - 1 };
    try testing.expectEqual(@as(?DumpMessage, null), try dumpStep(&cl1, seq, &st1));

    var cl2: MockScript = .{ .sock = .{ .portid = pid, .script = &.{done} }, .family_id = fam };
    var st2: DumpState = .{ .bytes = max_dump_bytes - done.len };
    try testing.expectEqual(@as(?DumpMessage, null), try dumpStep(&cl2, seq, &st2));
    var cl3: MockScript = .{ .sock = .{ .portid = pid, .script = &.{done} }, .family_id = fam };
    var st3: DumpState = .{ .bytes = max_dump_bytes - done.len + 1 };
    try testing.expectError(error.TooManyMessages, dumpStep(&cl3, seq, &st3));

    // family-typed records of a foreign pid or seq are not ours
    const foreign_pid = try msgDatagram(testing.allocator, fam, pid + 1, seq, 0);
    defer testing.allocator.free(foreign_pid);
    const foreign_seq = try msgDatagram(testing.allocator, fam, pid, seq + 1, 0);
    defer testing.allocator.free(foreign_seq);
    var cl4: MockScript = .{ .sock = .{ .portid = pid, .script = &.{ foreign_pid, foreign_seq, done } }, .family_id = fam };
    var st4: DumpState = .{};
    try testing.expectEqual(@as(?DumpMessage, null), try dumpStep(&cl4, seq, &st4));
}

// `Nl80211` is a plain struct over a generic-netlink socket and a family id, so
// the kernel's always-present control family (nlctrl) can stand in for nl80211
// in the paths that do not depend on nl80211's own commands.
fn nlctrlClient() !Nl80211 {
    var sock = genl.Socket.open(testing.allocator) catch return error.SkipZigTest;
    sock.setRecvTimeout(5000) catch {};
    return .{ .sock = sock, .family_id = genl.GENL_ID_CTRL };
}

test "raw: header, flags and attributes reach the kernel as given (answered by nlctrl)" {
    var cl = try nlctrlClient();
    defer cl.close();
    // dump: every family, each reply carrying attributes
    const all = try cl.raw(.{ .cmd = genl.CTRL_CMD_GETFAMILY, .version = 1, .dump = true });
    defer Nl80211.freeRawReplies(testing.allocator, all);
    try testing.expect(all.len >= 1);
    for (all) |r| {
        try testing.expectEqual(genl.CTRL_CMD_NEWFAMILY, r.cmd);
        try testing.expect(r.attrs.len > 0);
    }
    // single request: the attribute bytes are what selects the family
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(testing.allocator);
    try codec.appendAttrString(testing.allocator, &attrs, genl.CTRL_ATTR_FAMILY_NAME, "nlctrl");
    const one = try cl.raw(.{ .cmd = genl.CTRL_CMD_GETFAMILY, .version = 1, .attrs = attrs.items });
    defer Nl80211.freeRawReplies(testing.allocator, one);
    try testing.expectEqual(@as(usize, 1), one.len);
    try testing.expect(one[0].attrs.len > 0);
}

test "buildSimple adds the interface index attribute exactly when one is given" {
    var cl = try nlctrlClient();
    defer cl.close();
    const without = try cl.buildSimple(1, uapi.CMD.GET_INTERFACE, false, null);
    defer testing.allocator.free(without);
    const with = try cl.buildSimple(1, uapi.CMD.GET_INTERFACE, false, 7);
    defer testing.allocator.free(with);
    try testing.expectEqual(without.len + 8, with.len);
    var it: codec.MessageIterator = .{ .buf = with };
    const m = (try it.next()).?;
    var ai = try m.attrs(genl.header_len);
    const a = (try ai.next()).?;
    try testing.expectEqual(uapi.ATTR.IFINDEX, a.type);
    try testing.expectEqual(@as(u32, 7), try a.asU32());
}

// ── the collectors, driven by a scripted socket ────────────────────────────
// `collect*` run over the same `MockScript` the dump tests use, so the `m.cmd`
// filters, the appends and the found-guards are observable without a radio
// (strict mutation re-audit 2026-11-15: 16 mutants were unobservable while the
// bodies were bound to a real socket).

const test_pid: u32 = 100;
const test_seq: u32 = 7;
const test_family: u16 = 41;

const Rec = struct { cmd: u8, attrs: []const u8 };

/// One datagram carrying `recs` (family messages of the test seq), optionally
/// followed by the dump's `NLMSG_DONE`.
fn recsDatagram(gpa: std.mem.Allocator, recs: []const Rec, done: bool) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    for (recs) |r| {
        const hdr = try codec.appendHeader(gpa, &list, test_family, codec.NLM_F_MULTI, test_seq, test_pid);
        try genl.appendHeader(gpa, &list, r.cmd, uapi.family_version);
        try list.appendSlice(gpa, r.attrs);
        codec.finishHeader(&list, hdr);
    }
    if (done) {
        const hdr = try codec.appendHeader(gpa, &list, codec.NLMSG_DONE, codec.NLM_F_MULTI, test_seq, test_pid);
        try list.appendNTimes(gpa, 0, 4);
        codec.finishHeader(&list, hdr);
    }
    return list.toOwnedSlice(gpa);
}

/// A throwaway attribute buffer.
const Attrs = struct {
    l: std.ArrayList(u8) = .empty,
    fn deinit(a: *Attrs) void {
        a.l.deinit(testing.allocator);
    }
    fn u32_(a: *Attrs, t: u16, v: u32) !void {
        try codec.appendAttrU32(testing.allocator, &a.l, t, v);
    }
    fn raw(a: *Attrs, t: u16, data: []const u8) !void {
        try codec.appendAttr(testing.allocator, &a.l, t, data);
    }
    fn str(a: *Attrs, t: u16, s: []const u8) !void {
        try codec.appendAttrString(testing.allocator, &a.l, t, s);
    }
    fn items(a: *const Attrs) []const u8 {
        return a.l.items;
    }
};

test "collectInterfaces keeps NEW_INTERFACE records only, in order; one bad record fails the call" {
    const gpa = testing.allocator;
    var foreign: Attrs = .{};
    defer foreign.deinit();
    try foreign.u32_(uapi.ATTR.IFINDEX, 99);
    var a: Attrs = .{};
    defer a.deinit();
    try a.u32_(uapi.ATTR.IFINDEX, 3);
    try a.str(uapi.ATTR.IFNAME, "wlan0");
    var b: Attrs = .{};
    defer b.deinit();
    try b.u32_(uapi.ATTR.IFINDEX, 4);

    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_STATION, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_STATION, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = b.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    const out = try collectInterfaces(gpa, &cl, test_seq);
    defer gpa.free(out);
    try testing.expectEqual(@as(usize, 2), out.len);
    try testing.expectEqual(@as(?u32, 3), out[0].ifindex);
    try testing.expectEqualStrings("wlan0", out[0].name());
    try testing.expectEqual(@as(?u32, 4), out[1].ifindex);

    // Empty answer: an empty list, not an error.
    const only_done = try recsDatagram(gpa, &.{}, true);
    defer gpa.free(only_done);
    const script2 = [_][]const u8{only_done};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    const none = try collectInterfaces(gpa, &cl2, test_seq);
    defer gpa.free(none);
    try testing.expectEqual(@as(usize, 0), none.len);

    // A record that fails to decode (IFINDEX of the wrong size) is MalformedReply.
    var bad: Attrs = .{};
    defer bad.deinit();
    try bad.raw(uapi.ATTR.IFINDEX, &.{ 1, 2 });
    const bdg = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = bad.items() }}, true);
    defer gpa.free(bdg);
    const script3 = [_][]const u8{bdg};
    var cl3: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script3 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectInterfaces(gpa, &cl3, test_seq));
    // ... and the dump was drained to its DONE (the socket stays usable).
    try testing.expectEqual(@as(usize, 1), cl3.sock.next);
}

test "collectInterface: the first NEW_INTERFACE wins, foreign commands are skipped, none is `missing`" {
    const gpa = testing.allocator;
    var foreign: Attrs = .{};
    defer foreign.deinit();
    try foreign.u32_(uapi.ATTR.IFINDEX, 99);
    var a: Attrs = .{};
    defer a.deinit();
    try a.u32_(uapi.ATTR.IFINDEX, 3);
    var b: Attrs = .{};
    defer b.deinit();
    try b.u32_(uapi.ATTR.IFINDEX, 4);

    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_STATION, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = b.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    const got = try collectInterface(&cl, test_seq, error.NoSuchDevice);
    try testing.expectEqual(@as(?u32, 3), got.ifindex);

    // Only a foreign record: not found, with the caller's error.
    const fdg = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.NEW_STATION, .attrs = foreign.items() }}, true);
    defer gpa.free(fdg);
    const script2 = [_][]const u8{fdg};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectError(error.NoSuchDevice, collectInterface(&cl2, test_seq, error.NoSuchDevice));
    var cl3: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectInterface(&cl3, test_seq, error.MalformedReply));

    // The second record is never decoded once one was found: a malformed
    // second record does not fail the call.
    var bad: Attrs = .{};
    defer bad.deinit();
    try bad.raw(uapi.ATTR.IFINDEX, &.{ 1, 2 });
    const sdg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = bad.items() },
    }, true);
    defer gpa.free(sdg);
    const script3 = [_][]const u8{sdg};
    var cl4: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script3 }, .family_id = test_family };
    try testing.expectEqual(@as(?u32, 3), (try collectInterface(&cl4, test_seq, error.NoSuchDevice)).ifindex);
}

test "collectStations keeps NEW_STATION records only" {
    const gpa = testing.allocator;
    var foreign: Attrs = .{};
    defer foreign.deinit();
    try foreign.u32_(uapi.ATTR.IFINDEX, 99);
    var a: Attrs = .{};
    defer a.deinit();
    try a.u32_(uapi.ATTR.IFINDEX, 3);
    try a.raw(uapi.ATTR.MAC, &.{ 1, 2, 3, 4, 5, 6 });
    var b: Attrs = .{};
    defer b.deinit();
    try b.u32_(uapi.ATTR.IFINDEX, 3);
    try b.raw(uapi.ATTR.MAC, &.{ 6, 5, 4, 3, 2, 1 });

    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.NEW_STATION, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_STATION, .attrs = b.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    const out = try collectStations(gpa, &cl, test_seq);
    defer gpa.free(out);
    try testing.expectEqual(@as(usize, 2), out.len);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6 }, &out[0].mac.?);
    try testing.expectEqualSlices(u8, &.{ 6, 5, 4, 3, 2, 1 }, &out[1].mac.?);

    var bad: Attrs = .{};
    defer bad.deinit();
    try bad.raw(uapi.ATTR.MAC, &.{ 1, 2 });
    const bdg = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.NEW_STATION, .attrs = bad.items() }}, true);
    defer gpa.free(bdg);
    const script2 = [_][]const u8{bdg};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectStations(gpa, &cl2, test_seq));
}

fn bssAttrs(gpa: std.mem.Allocator, a: *Attrs, freq: u32, ies: []const u8) !void {
    _ = gpa;
    const nest = try codec.nestBegin(testing.allocator, &a.l, uapi.ATTR.BSS);
    try codec.appendAttrU32(testing.allocator, &a.l, uapi.BSS.FREQUENCY, freq);
    try codec.appendAttr(testing.allocator, &a.l, uapi.BSS.INFORMATION_ELEMENTS, ies);
    try codec.nestEnd(&a.l, nest);
}

test "collectScanResults keeps one Bss per NEW_SCAN_RESULTS that carries a BSS" {
    const gpa = testing.allocator;
    var foreign: Attrs = .{};
    defer foreign.deinit();
    try bssAttrs(gpa, &foreign, 9999, &.{ 0, 0 });
    var a: Attrs = .{};
    defer a.deinit();
    try bssAttrs(gpa, &a, 2412, &.{ 0, 3, 'a', 'b', 'c' });
    var nobss: Attrs = .{};
    defer nobss.deinit();
    try nobss.u32_(uapi.ATTR.IFINDEX, 3);
    var b: Attrs = .{};
    defer b.deinit();
    try bssAttrs(gpa, &b, 5180, &.{});

    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.NEW_SCAN_RESULTS, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_SCAN_RESULTS, .attrs = nobss.items() },
        .{ .cmd = uapi.CMD.NEW_SCAN_RESULTS, .attrs = b.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    const out = try collectScanResults(gpa, &cl, test_seq);
    defer scan_mod.freeAll(gpa, out);
    try testing.expectEqual(@as(usize, 2), out.len);
    try testing.expectEqual(@as(u32, 2412), out[0].freq_mhz);
    try testing.expectEqualSlices(u8, &.{ 0, 3, 'a', 'b', 'c' }, out[0].ies);
    try testing.expectEqual(@as(u32, 5180), out[1].freq_mhz);

    // A BSS that fails to decode (BSSID of the wrong size): MalformedReply, no leak.
    var bad: Attrs = .{};
    defer bad.deinit();
    const nest = try codec.nestBegin(gpa, &bad.l, uapi.ATTR.BSS);
    try codec.appendAttr(gpa, &bad.l, uapi.BSS.BSSID, &.{ 1, 2 });
    try codec.nestEnd(&bad.l, nest);
    const bdg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_SCAN_RESULTS, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_SCAN_RESULTS, .attrs = bad.items() },
    }, true);
    defer gpa.free(bdg);
    const script2 = [_][]const u8{bdg};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectScanResults(gpa, &cl2, test_seq));
}

test "collectRegDomains keeps GET_REG records only; a domain over the ceiling is TooManyMessages" {
    const gpa = testing.allocator;
    var foreign: Attrs = .{};
    defer foreign.deinit();
    try foreign.str(uapi.ATTR.REG_ALPHA2, "XX");
    var a: Attrs = .{};
    defer a.deinit();
    try a.str(uapi.ATTR.REG_ALPHA2, "CZ");
    var b: Attrs = .{};
    defer b.deinit();
    try b.str(uapi.ATTR.REG_ALPHA2, "DE");

    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.GET_REG, .attrs = a.items() },
        .{ .cmd = uapi.CMD.GET_REG, .attrs = b.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    const out = try collectRegDomains(gpa, &cl, test_seq);
    defer reg_mod.freeAll(gpa, out);
    try testing.expectEqual(@as(usize, 2), out.len);
    try testing.expectEqualStrings("CZ", &out[0].alpha2);
    try testing.expectEqualStrings("DE", &out[1].alpha2);

    // alpha2 of the wrong length: the record fails to decode.
    var bad: Attrs = .{};
    defer bad.deinit();
    try bad.str(uapi.ATTR.REG_ALPHA2, "CZE");
    const bdg = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.GET_REG, .attrs = bad.items() }}, true);
    defer gpa.free(bdg);
    const script2 = [_][]const u8{bdg};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectRegDomains(gpa, &cl2, test_seq));
}

test "collectSurvey keeps the survey entries that carry a frequency, from NEW_SURVEY_RESULTS only" {
    const gpa = testing.allocator;
    var foreign: Attrs = .{};
    defer foreign.deinit();
    {
        const n = try codec.nestBegin(gpa, &foreign.l, uapi.ATTR.SURVEY_INFO);
        try codec.appendAttrU32(gpa, &foreign.l, uapi.SURVEY_INFO.FREQUENCY, 9999);
        try codec.nestEnd(&foreign.l, n);
    }
    var a: Attrs = .{};
    defer a.deinit();
    {
        try a.u32_(uapi.ATTR.IFINDEX, 3);
        const n = try codec.nestBegin(gpa, &a.l, uapi.ATTR.SURVEY_INFO);
        try codec.appendAttrU32(gpa, &a.l, uapi.SURVEY_INFO.FREQUENCY, 2412);
        try codec.nestEnd(&a.l, n);
    }
    var nofreq: Attrs = .{};
    defer nofreq.deinit();
    try nofreq.u32_(uapi.ATTR.IFINDEX, 3);
    var b: Attrs = .{};
    defer b.deinit();
    {
        const n = try codec.nestBegin(gpa, &b.l, uapi.ATTR.SURVEY_INFO);
        try codec.appendAttrU32(gpa, &b.l, uapi.SURVEY_INFO.FREQUENCY, 5180);
        try codec.nestEnd(&b.l, n);
    }

    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.NEW_SURVEY_RESULTS, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_SURVEY_RESULTS, .attrs = nofreq.items() },
        .{ .cmd = uapi.CMD.NEW_SURVEY_RESULTS, .attrs = b.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    const out = try collectSurvey(gpa, &cl, test_seq);
    defer gpa.free(out);
    try testing.expectEqual(@as(usize, 2), out.len);
    try testing.expectEqual(@as(u32, 2412), out[0].frequency_mhz);
    try testing.expectEqual(@as(u32, 5180), out[1].frequency_mhz);

    var bad: Attrs = .{};
    defer bad.deinit();
    try bad.raw(uapi.ATTR.IFINDEX, &.{1});
    const bdg = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.NEW_SURVEY_RESULTS, .attrs = bad.items() }}, true);
    defer gpa.free(bdg);
    const script2 = [_][]const u8{bdg};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectSurvey(gpa, &cl2, test_seq));
}

test "collectPowerSave: the first GET_POWER_SAVE decides; foreign commands are skipped; none is MalformedReply" {
    const gpa = testing.allocator;
    var on: Attrs = .{};
    defer on.deinit();
    try on.u32_(uapi.ATTR.PS_STATE, 1);
    var off: Attrs = .{};
    defer off.deinit();
    try off.u32_(uapi.ATTR.PS_STATE, uapi.PS.DISABLED);

    // A foreign record saying "on" first, then the real "off", then another "on".
    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = on.items() },
        .{ .cmd = uapi.CMD.GET_POWER_SAVE, .attrs = off.items() },
        .{ .cmd = uapi.CMD.GET_POWER_SAVE, .attrs = on.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    try testing.expectEqual(false, try collectPowerSave(&cl, test_seq));

    const dg2 = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.GET_POWER_SAVE, .attrs = on.items() }}, true);
    defer gpa.free(dg2);
    const script2 = [_][]const u8{dg2};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectEqual(true, try collectPowerSave(&cl2, test_seq));

    // Only a foreign record, or a record without PS_STATE: MalformedReply.
    const dg3 = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = on.items() }}, true);
    defer gpa.free(dg3);
    const script3 = [_][]const u8{dg3};
    var cl3: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script3 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectPowerSave(&cl3, test_seq));
    const dg4 = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.GET_POWER_SAVE, .attrs = &.{} }}, true);
    defer gpa.free(dg4);
    const script4 = [_][]const u8{dg4};
    var cl4: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script4 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectPowerSave(&cl4, test_seq));
}

test "collectWiphys feeds NEW_WIPHY records only and reassembles a radio over messages" {
    const gpa = testing.allocator;
    var foreign: Attrs = .{};
    defer foreign.deinit();
    try foreign.u32_(uapi.ATTR.WIPHY, 5);
    try foreign.str(uapi.ATTR.WIPHY_NAME, "ghost");
    var a: Attrs = .{};
    defer a.deinit();
    try a.u32_(uapi.ATTR.WIPHY, 0);
    try a.str(uapi.ATTR.WIPHY_NAME, "phy0");
    var a2: Attrs = .{};
    defer a2.deinit();
    try a2.u32_(uapi.ATTR.WIPHY, 0);
    try a2.u32_(uapi.ATTR.FEATURE_FLAGS, 0x10);

    const dg = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_INTERFACE, .attrs = foreign.items() },
        .{ .cmd = uapi.CMD.NEW_WIPHY, .attrs = a.items() },
        .{ .cmd = uapi.CMD.NEW_WIPHY, .attrs = a2.items() },
    }, true);
    defer gpa.free(dg);
    const script = [_][]const u8{dg};
    var cl: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };
    const out = try collectWiphys(gpa, &cl, test_seq);
    defer wiphy_mod.freeAll(gpa, out);
    try testing.expectEqual(@as(usize, 1), out.len);
    try testing.expectEqualStrings("phy0", out[0].name());
    try testing.expectEqual(@as(u32, 0x10), out[0].feature_flags);

    // A fragment that fails to decode (name over the ceiling) fails the call.
    var bad: Attrs = .{};
    defer bad.deinit();
    try bad.u32_(uapi.ATTR.WIPHY, 0);
    try bad.raw(uapi.ATTR.FEATURE_FLAGS, &.{1});
    const bdg = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.NEW_WIPHY, .attrs = bad.items() }}, true);
    defer gpa.free(bdg);
    const script2 = [_][]const u8{bdg};
    var cl2: MockScript = .{ .sock = .{ .portid = test_pid, .script = &script2 }, .family_id = test_family };
    try testing.expectError(error.MalformedReply, collectWiphys(gpa, &cl2, test_seq));
}

const MockEvents = struct {
    sock: ScriptSock,
    family_id: u16,
    it: codec.MessageIterator = .{ .buf = &.{} },
};

test "waitForEventStep: one recv per drained datagram, events in order, a stale buffer is never re-read" {
    const gpa = testing.allocator;
    var e1: Attrs = .{};
    defer e1.deinit();
    try e1.u32_(uapi.ATTR.IFINDEX, 7);
    var e2: Attrs = .{};
    defer e2.deinit();
    try e2.u32_(uapi.ATTR.IFINDEX, 8);
    var e3: Attrs = .{};
    defer e3.deinit();
    try e3.u32_(uapi.ATTR.IFINDEX, 9);

    const d1 = try recsDatagram(gpa, &.{
        .{ .cmd = uapi.CMD.NEW_SCAN_RESULTS, .attrs = e1.items() },
        .{ .cmd = uapi.CMD.SCAN_ABORTED, .attrs = e2.items() },
    }, false);
    defer gpa.free(d1);
    const d2 = try recsDatagram(gpa, &.{.{ .cmd = uapi.CMD.NEW_SCAN_RESULTS, .attrs = e3.items() }}, false);
    defer gpa.free(d2);
    const script = [_][]const u8{ d1, d2 };
    var ev: MockEvents = .{ .sock = .{ .portid = test_pid, .script = &script }, .family_id = test_family };

    const r1 = try waitForEventStep(&ev);
    try testing.expectEqual(@as(?u32, 7), r1.ifindex);
    try testing.expectEqual(@as(usize, 1), ev.sock.next);
    const r2 = try waitForEventStep(&ev);
    try testing.expectEqual(@as(?u32, 8), r2.ifindex);
    try testing.expect(r2.isScanAborted());
    try testing.expectEqual(@as(usize, 1), ev.sock.next); // drained datagram not re-read, none fetched early
    const r3 = try waitForEventStep(&ev);
    try testing.expectEqual(@as(?u32, 9), r3.ifindex);
    try testing.expectEqual(@as(usize, 2), ev.sock.next);
    // Script exhausted: the receive error surfaces.
    try testing.expectError(error.RecvFailed, waitForEventStep(&ev));
}

// ── typed events and limits ─────────────────────────────────────────────────

fn eventAttrs(gpa: std.mem.Allocator, list: *std.ArrayList(u8), ifindex: u32, mac: ?[6]u8) !void {
    try codec.appendAttrU32(gpa, list, uapi.ATTR.WIPHY, 0);
    try codec.appendAttrU32(gpa, list, uapi.ATTR.IFINDEX, ifindex);
    if (mac) |m| try codec.appendAttr(gpa, list, uapi.ATTR.MAC, &m);
}

test "parseEvent: CONNECT carries the BSSID, status and both association element blobs" {
    const gpa = testing.allocator;
    var a: std.ArrayList(u8) = .empty;
    defer a.deinit(gpa);
    try eventAttrs(gpa, &a, 3, .{ 2, 0, 0, 1, 2, 3 });
    try codec.appendAttrU16(gpa, &a, uapi.ATTR.STATUS_CODE, 0);
    try codec.appendAttr(gpa, &a, uapi.ATTR.REQ_IE, &.{ 0, 4, 't', 'e', 's', 't' });
    try codec.appendAttr(gpa, &a, uapi.ATTR.RESP_IE, &.{ 1, 2, 0x82, 0x84 });
    const e = try parseEvent(uapi.CMD.CONNECT, a.items);
    try testing.expectEqual(Event.Kind.connect, e.kind());
    try testing.expect(e.connectSucceeded());
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 1, 2, 3 }, &e.mac.?);
    try testing.expectEqualSlices(u8, &.{ 0, 4, 't', 'e', 's', 't' }, e.req_ie.bytes());
    try testing.expectEqualSlices(u8, &.{ 1, 2, 0x82, 0x84 }, e.resp_ie.bytes());
    try testing.expectEqual(@as(usize, 0), e.ie.bytes().len);
    try testing.expect(!e.req_ie.truncated);
    try testing.expect(!e.endsScan());

    // A refusal, and a timeout, are not successes; a missing status is not one either.
    var f: std.ArrayList(u8) = .empty;
    defer f.deinit(gpa);
    try eventAttrs(gpa, &f, 3, null);
    try codec.appendAttrU16(gpa, &f, uapi.ATTR.STATUS_CODE, 17);
    try testing.expect(!(try parseEvent(uapi.CMD.CONNECT, f.items)).connectSucceeded());
    var t: std.ArrayList(u8) = .empty;
    defer t.deinit(gpa);
    try eventAttrs(gpa, &t, 3, null);
    try codec.appendAttrU16(gpa, &t, uapi.ATTR.STATUS_CODE, 0);
    try codec.appendAttr(gpa, &t, uapi.ATTR.TIMED_OUT, &.{});
    const timed = try parseEvent(uapi.CMD.CONNECT, t.items);
    try testing.expect(timed.timed_out and !timed.connectSucceeded());
    try testing.expect(!(try parseEvent(uapi.CMD.CONNECT, a.items[0..0])).connectSucceeded());
    try testing.expect(!(try parseEvent(uapi.CMD.ROAM, t.items)).connectSucceeded());
}

test "parseEvent: ROAM, DISCONNECT (who started it), stations and scheduled scans" {
    const gpa = testing.allocator;
    var a: std.ArrayList(u8) = .empty;
    defer a.deinit(gpa);
    try eventAttrs(gpa, &a, 3, .{ 2, 0, 0, 9, 9, 9 });
    try codec.appendAttr(gpa, &a, uapi.ATTR.REQ_IE, &.{ 0, 0 });
    try codec.appendAttr(gpa, &a, uapi.ATTR.RESP_IE, &.{ 1, 0 });
    try codec.appendAttrU8(gpa, &a, uapi.ATTR.MLO_LINK_ID, 1);
    try codec.appendAttr(gpa, &a, uapi.ATTR.MLD_ADDR, &.{ 2, 0, 0, 7, 7, 7 });
    const roam = try parseEvent(uapi.CMD.ROAM, a.items);
    try testing.expectEqual(Event.Kind.roam, roam.kind());
    try testing.expectEqual(@as(?u8, 1), roam.mlo_link_id);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 7, 7, 7 }, &roam.mld_addr.?);
    try testing.expectEqualSlices(u8, &.{ 1, 0 }, roam.resp_ie.bytes());

    var d: std.ArrayList(u8) = .empty;
    defer d.deinit(gpa);
    try eventAttrs(gpa, &d, 3, null);
    try codec.appendAttrU16(gpa, &d, uapi.ATTR.REASON_CODE, 3);
    try codec.appendAttr(gpa, &d, uapi.ATTR.IE, &.{ 0xdd, 0 });
    const local = try parseEvent(uapi.CMD.DISCONNECT, d.items);
    try testing.expectEqual(Event.Kind.disconnect, local.kind());
    try testing.expectEqual(@as(?u16, 3), local.reason_code);
    try testing.expect(!local.disconnected_by_ap);
    try testing.expectEqualSlices(u8, &.{ 0xdd, 0 }, local.ie.bytes());
    try codec.appendAttr(gpa, &d, uapi.ATTR.DISCONNECTED_BY_AP, &.{});
    try testing.expect((try parseEvent(uapi.CMD.DISCONNECT, d.items)).disconnected_by_ap);

    // A new station carries its statistics; a deleted one only its address.
    var s: std.ArrayList(u8) = .empty;
    defer s.deinit(gpa);
    try eventAttrs(gpa, &s, 3, .{ 2, 0, 0, 5, 5, 5 });
    const sta = try codec.nestBegin(gpa, &s, uapi.ATTR.STA_INFO);
    try codec.appendAttrU8(gpa, &s, uapi.STA_INFO.SIGNAL, @bitCast(@as(i8, -55)));
    try codec.nestEnd(&s, sta);
    const ns = try parseEvent(uapi.CMD.NEW_STATION, s.items);
    try testing.expectEqual(Event.Kind.new_station, ns.kind());
    try testing.expectEqual(@as(?i8, -55), ns.station.?.signal_dbm);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 5, 5, 5 }, &ns.mac.?);
    const ds = try parseEvent(uapi.CMD.DEL_STATION, s.items);
    try testing.expectEqual(Event.Kind.del_station, ds.kind());
    try testing.expect(ds.station == null);
    // A malformed STA_INFO does not lose the event.
    var bad: std.ArrayList(u8) = .empty;
    defer bad.deinit(gpa);
    try eventAttrs(gpa, &bad, 3, .{ 2, 0, 0, 5, 5, 5 });
    const b = try codec.nestBegin(gpa, &bad, uapi.ATTR.STA_INFO);
    try codec.appendAttrU32(gpa, &bad, uapi.STA_INFO.SIGNAL, 7);
    try codec.nestEnd(&bad, b);
    const nb = try parseEvent(uapi.CMD.NEW_STATION, bad.items);
    try testing.expect(nb.station == null and nb.mac != null);

    try testing.expectEqual(Event.Kind.sched_scan_results, (try parseEvent(uapi.CMD.SCHED_SCAN_RESULTS, &.{})).kind());
    try testing.expectEqual(Event.Kind.sched_scan_stopped, (try parseEvent(uapi.CMD.SCHED_SCAN_STOPPED, &.{})).kind());
    try testing.expectEqual(Event.Kind.scan_complete, (try parseEvent(uapi.CMD.NEW_SCAN_RESULTS, &.{})).kind());
    try testing.expectEqual(Event.Kind.scan_aborted, (try parseEvent(uapi.CMD.SCAN_ABORTED, &.{})).kind());
    try testing.expectEqual(Event.Kind.other, (try parseEvent(uapi.CMD.GET_WIPHY, &.{})).kind());
}

test "parseEvent: an over-long element blob is cut and says so" {
    const gpa = testing.allocator;
    var a: std.ArrayList(u8) = .empty;
    defer a.deinit(gpa);
    const big = try gpa.alloc(u8, max_event_ie + 50);
    defer gpa.free(big);
    @memset(big, 0xab);
    try codec.appendAttr(gpa, &a, uapi.ATTR.RESP_IE, big);
    const e = try parseEvent(uapi.CMD.CONNECT, a.items);
    try testing.expectEqual(@as(usize, max_event_ie), e.resp_ie.bytes().len);
    try testing.expect(e.resp_ie.truncated);
    try testing.expectEqual(@as(u8, 0xab), e.resp_ie.bytes()[max_event_ie - 1]);
    try testing.expect(!e.req_ie.truncated);
}

test "Limits: a client's dump budgets are the ones it was given" {
    const gpa = testing.allocator;
    // The defaults are the former constants.
    const d: Limits = .{};
    try testing.expectEqual(max_dump_messages, d.dump_messages);
    try testing.expectEqual(max_dump_bytes, d.dump_bytes);
    try testing.expectEqual(max_dump_items, d.dump_items);
    try testing.expectEqual(@as(u32, wiphy_mod.max_bands), d.wiphy.max_bands);
    try testing.expectEqual(@as(u32, reg_mod.max_rules), d.reg_rules);

    // A transport that carries its own limits is walked under them.
    const family_id: u16 = 41;
    const seq: u32 = 5;
    const pid: u32 = 100;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    for (0..10) |_| {
        const hdr = try codec.appendHeader(gpa, &list, family_id, codec.NLM_F_MULTI, seq, pid);
        try list.appendSlice(gpa, &.{ 34, 1, 0, 0 });
        codec.finishHeader(&list, hdr);
    }
    const Tight = struct { sock: MockSock, family_id: u16, limits: Limits };
    var cl: Tight = .{
        .sock = .{ .portid = pid, .datagram = list.items },
        .family_id = family_id,
        .limits = .{ .dump_items = 3 },
    };
    var walk = walkOf(&cl, seq);
    var got: u32 = 0;
    while (true) {
        const r = walk.next() catch |e| {
            try testing.expectEqual(error.TooManyMessages, e);
            break;
        };
        try testing.expect(r != null);
        got += 1;
    }
    try testing.expectEqual(@as(u32, 3), got);
    // The same walk on a transport without limits is under the defaults.
    var plain: MockNl80211 = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = family_id };
    const w2 = walkOf(&plain, seq);
    try testing.expectEqual(max_dump_items, w2.st.limits.dump_items);
    // A byte budget below one datagram refuses the first.
    var tiny: Tight = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = family_id, .limits = .{ .dump_bytes = 8 } };
    var w3 = walkOf(&tiny, seq);
    try testing.expectError(error.TooManyMessages, w3.next());
    // Message budget: awaitAck gives up after the datagrams it was allowed.
    var ack: Tight = .{ .sock = .{ .portid = pid + 1, .datagram = list.items }, .family_id = family_id, .limits = .{ .dump_messages = 5 } };
    try testing.expectError(error.TooManyMessages, awaitAckStep(&ack, seq));
}

test "Limits: the wiphy and regulatory ceilings can be raised or lowered" {
    const gpa = testing.allocator;
    var p = wiphy_mod.Parser.initWithLimits(gpa, .{ .max_wiphys = 1 });
    defer p.deinit();
    var m0: std.ArrayList(u8) = .empty;
    defer m0.deinit(gpa);
    try codec.appendAttrU32(gpa, &m0, uapi.ATTR.WIPHY, 0);
    try p.feed(m0.items);
    var m1: std.ArrayList(u8) = .empty;
    defer m1.deinit(gpa);
    try codec.appendAttrU32(gpa, &m1, uapi.ATTR.WIPHY, 1);
    try testing.expectError(error.TooManyEntries, p.feed(m1.items));

    // Bands and channels.
    var q = wiphy_mod.Parser.initWithLimits(gpa, .{ .max_bands = 1, .max_channels_per_band = 2, .max_total_channels = 3 });
    defer q.deinit();
    var msg: std.ArrayList(u8) = .empty;
    defer msg.deinit(gpa);
    try codec.appendAttrU32(gpa, &msg, uapi.ATTR.WIPHY, 0);
    const bands = try codec.nestBegin(gpa, &msg, uapi.ATTR.WIPHY_BANDS);
    const band = try codec.nestBegin(gpa, &msg, 0);
    const freqs = try codec.nestBegin(gpa, &msg, uapi.BAND_ATTR.FREQS);
    for (0..3) |i| {
        const f = try codec.nestBegin(gpa, &msg, @intCast(i));
        try codec.appendAttrU32(gpa, &msg, uapi.FREQUENCY_ATTR.FREQ, @intCast(2412 + 5 * i));
        try codec.nestEnd(&msg, f);
    }
    try codec.nestEnd(&msg, freqs);
    try codec.nestEnd(&msg, band);
    try codec.nestEnd(&msg, bands);
    try testing.expectError(error.TooManyEntries, q.feed(msg.items));

    // A rule limit on one regulatory domain.
    var rules: std.ArrayList(u8) = .empty;
    defer rules.deinit(gpa);
    try codec.appendAttr(gpa, &rules, uapi.ATTR.REG_ALPHA2, "CZ\x00");
    const r = try codec.nestBegin(gpa, &rules, uapi.ATTR.REG_RULES);
    for (1..4) |i| {
        const one = try codec.nestBegin(gpa, &rules, @intCast(i));
        try codec.nestEnd(&rules, one);
    }
    try codec.nestEnd(&rules, r);
    var ok = try reg_mod.parseLimited(gpa, rules.items, 3);
    ok.deinit(gpa);
    try testing.expectError(error.TooManyEntries, reg_mod.parseLimited(gpa, rules.items, 2));
}

test "mutation 2026-11-25: an element blob of exactly max_event_ie is whole; ROAM is no successful connect; a MLD address of the wrong length is refused" {
    const gpa = testing.allocator;
    var a: std.ArrayList(u8) = .empty;
    defer a.deinit(gpa);
    const exact = try gpa.alloc(u8, max_event_ie);
    defer gpa.free(exact);
    @memset(exact, 0x5c);
    try codec.appendAttr(gpa, &a, uapi.ATTR.REQ_IE, exact);
    const e = try parseEvent(uapi.CMD.CONNECT, a.items);
    try testing.expectEqual(@as(usize, max_event_ie), e.req_ie.bytes().len);
    try testing.expect(!e.req_ie.truncated);

    var r: std.ArrayList(u8) = .empty;
    defer r.deinit(gpa);
    try codec.appendAttrU16(gpa, &r, uapi.ATTR.STATUS_CODE, 0);
    try testing.expect((try parseEvent(uapi.CMD.CONNECT, r.items)).connectSucceeded());
    try testing.expect(!(try parseEvent(uapi.CMD.ROAM, r.items)).connectSucceeded());

    var bad: std.ArrayList(u8) = .empty;
    defer bad.deinit(gpa);
    try codec.appendAttr(gpa, &bad, uapi.ATTR.MLD_ADDR, &.{ 1, 2, 3 });
    try testing.expectError(error.BadLength, parseEvent(uapi.CMD.ROAM, bad.items));
}

test "parseEvent: timeout reason, radar events and regulatory changes are classified" {
    const gpa = testing.allocator;
    var a: std.ArrayList(u8) = .empty;
    defer a.deinit(gpa);
    try codec.appendAttrU32(gpa, &a, uapi.ATTR.WIPHY, 1);
    try codec.appendAttrU32(gpa, &a, uapi.ATTR.IFINDEX, 3);

    const bare = try parseEvent(uapi.CMD.CONNECT, a.items);
    try testing.expect(bare.timeout_reason == null and bare.radar_event == null and bare.freq_mhz == null);

    const reasons = [_]uapi.TimeoutReason{ .unspecified, .scan, .auth, .assoc, @fromBackingInt(9) };
    for ([_]u32{ 0, 1, 2, 3, 9 }, reasons) |wire, want| {
        var t: std.ArrayList(u8) = .empty;
        defer t.deinit(gpa);
        try codec.appendAttr(gpa, &t, uapi.ATTR.TIMED_OUT, &.{});
        try codec.appendAttrU32(gpa, &t, uapi.ATTR.TIMEOUT_REASON, wire);
        const e = try parseEvent(uapi.CMD.CONNECT, t.items);
        try testing.expect(e.timed_out);
        try testing.expectEqual(@as(?uapi.TimeoutReason, want), e.timeout_reason);
    }

    const radar_names = [_]uapi.RadarEvent{ .detected, .cac_finished, .cac_aborted, .nop_finished, .pre_cac_expired, .cac_started };
    for (radar_names, 0..) |want, wire| {
        var r: std.ArrayList(u8) = .empty;
        defer r.deinit(gpa);
        try codec.appendAttrU32(gpa, &r, uapi.ATTR.WIPHY_FREQ, 5260);
        try codec.appendAttrU32(gpa, &r, uapi.ATTR.RADAR_EVENT, @intCast(wire));
        const e = try parseEvent(uapi.CMD.RADAR_DETECT, r.items);
        try testing.expectEqual(Event.Kind.radar, e.kind());
        try testing.expectEqual(@as(?uapi.RadarEvent, want), e.radar_event);
        try testing.expectEqual(@as(?u32, 5260), e.freq_mhz);
    }

    for ([_]u8{ uapi.CMD.REG_CHANGE, uapi.CMD.WIPHY_REG_CHANGE }) |cmd| {
        const e = try parseEvent(cmd, a.items);
        try testing.expectEqual(Event.Kind.regulatory_change, e.kind());
    }

    for ([_]u16{ uapi.ATTR.TIMEOUT_REASON, uapi.ATTR.RADAR_EVENT, uapi.ATTR.WIPHY_FREQ }) |t| {
        var short: std.ArrayList(u8) = .empty;
        defer short.deinit(gpa);
        try codec.appendAttrU16(gpa, &short, t, 1);
        try testing.expectError(error.BadLength, parseEvent(uapi.CMD.CONNECT, short.items));
    }
}
