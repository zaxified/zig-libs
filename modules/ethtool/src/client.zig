// SPDX-License-Identifier: MIT
//! The ethtool client: one `NETLINK_GENERIC` socket plus the resolved `ethtool`
//! family id, the typed commands built on it, and a separate **event socket**
//! for the family's single `monitor` multicast group.
//!
//! ## The blocking seam
//!
//! Command methods (`linkModes`, `rings`, `setPause`, …) are ordinary blocking
//! request/reply calls: they send one message and read until the kernel's ACK.
//!
//! Notifications are different, and this module refuses to hide that.
//! **`EventSocket` has exactly one blocking call — `waitForNotification`** —
//! and it does exactly one `recvmsg` when its buffer is drained. There is no
//! timer thread, no deadline and no event loop here: a caller that wants a
//! bounded wait polls `fd()` itself and only calls `waitForNotification` once
//! the fd is readable. That is the same seam discipline the sibling `nl80211`
//! (`EventSocket.waitForEvent`), `netconf` (`Client.pumpOnce`) and `ebpf`
//! (ring-buffer consumer) modules use, and for the same reason — threading
//! policy belongs to the application, not to a protocol library.
//!
//! ## Extended ACKs
//!
//! The shared `netlink` transport enables `NETLINK_EXT_ACK` on every socket it
//! opens, so a rejection carries the kernel's own sentence — "failed to
//! retrieve link settings" is what a Wi-Fi interface answers a `LINKMODES_GET`
//! with. `lastErrorMessage` returns it, out of the transport's own buffer;
//! this module keeps no second copy. Without the sockopt the same rejection is
//! a bare `EOPNOTSUPP`, which is why it is on by default and not an option.
//!
//! ## Every reply is a single message
//!
//! Unlike rtnetlink or nl80211, an ethtool GET for one device answers with one
//! message and then an ACK — there is no split dump to reassemble. (Requests
//! with an *empty* header nest can be dumped across all devices with
//! `NLM_F_DUMP`; that is reachable through `raw` and is not modelled in the
//! typed API — see SPEC.md.)

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const netlink = @import("netlink");
const codec = netlink.codec;
const genl = @import("genetlink");

const uapi = @import("uapi.zig");
// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");
const header = @import("header.zig");
const bitset = @import("bitset.zig");
const link = @import("link.zig");
const params = @import("params.zig");
const features_mod = @import("features.zig");
const stats_mod = @import("stats.zig");
const moduleinfo = @import("moduleinfo.zig");
const eee_fec = @import("eee_fec.zig");
const wol_mod = @import("wol.zig");
const privflags_mod = @import("privflags.zig");
const tsinfo_mod = @import("tsinfo.zig");
const rss_mod = @import("rss.zig");
const debug_mod = @import("debug.zig");
const plca_mm = @import("plca_mm.zig");
const phy_tunnel = @import("phy_tunnel.zig");

/// `NETLINK_ADD_MEMBERSHIP` / `NETLINK_DROP_MEMBERSHIP` (linux/netlink.h) —
/// used by `EventSocket` below.
pub const NETLINK_ADD_MEMBERSHIP: u32 = 1;
pub const NETLINK_DROP_MEMBERSHIP: u32 = 2;
/// `NETLINK_EXT_ACK`. This module no longer sets it — the shared `netlink`
/// transport does, on every socket — but the constant stays public because it
/// always was.
pub const NETLINK_EXT_ACK: u32 = 11;

pub const RequestError = error{
    OutOfMemory,
    SendFailed,
    RecvFailed,
    /// A reply failed wire-format validation (bounds/length checks).
    MalformedReply,
    /// The command needs a capability this process does not have — every
    /// ethtool SET wants **CAP_NET_ADMIN**, and so do a few GETs (`WOL_GET`).
    AccessDenied,
    /// The kernel rejected the request's contents, or this module built one it
    /// knows the kernel would reject. Check `lastErrorMessage`.
    InvalidRequest,
    /// No such interface.
    NoSuchDevice,
    /// The driver does not implement this operation — by far the most common
    /// outcome of a perfectly valid ethtool request. Not a bug: a virtual
    /// interface implements almost none of this family.
    NotSupported,
    Busy,
    SystemResources,
    Unexpected,
    /// A multi-part reply (or an event stream skipping foreign messages)
    /// exceeded `max_walk_messages` without reaching `NLMSG_DONE`/an ACK/a
    /// family message — a kernel bug or a socket fed by something other than
    /// the kernel would otherwise spin the caller forever. See `Walk.next`.
    TooManyMessages,
    /// The kernel marked the dump `NLM_F_DUMP_INTR`: its tables changed while it
    /// was walking them, so what it sent may miss or repeat objects. Ask again.
    InconsistentDump,
    /// **W2 audit finding, campaign C-10 (`ethtool` F3)**: an `exchangeGet`
    /// reply's echoed header names a different device than the one that was
    /// asked about. Correlation used to rest solely on `Walk`'s `(portid,
    /// seq)` match; this catches a kernel (or anything else that can answer
    /// on this socket) sending back the wrong device's data under the right
    /// sequence number.
    UnexpectedDevice,
};

pub const OpenError = genl.OpenError || genl.ResolveError;

/// The family exists but does not publish the multicast group that was asked
/// for — a kernel too old for it, or a typo in the name.
pub const SubscribeError = RequestError || error{GroupNotFound};

/// Map an `NLMSG_ERROR` errno onto the request error set.
pub fn errnoToError(code: i32) RequestError {
    if (code >= 0 or code == std.math.minInt(i32)) return error.Unexpected;
    return switch (@as(u32, @intCast(-code))) {
        @backingInt(linux.E.PERM), @backingInt(linux.E.ACCES) => error.AccessDenied,
        @backingInt(linux.E.NODEV), @backingInt(linux.E.NXIO) => error.NoSuchDevice,
        // ENOENT from an ethtool command means "no such interface"; from
        // nlctrl it means "no such family", which `genl.resolveFamily` handles.
        @backingInt(linux.E.NOENT) => error.NoSuchDevice,
        @backingInt(linux.E.OPNOTSUPP) => error.NotSupported,
        @backingInt(linux.E.INVAL), @backingInt(linux.E.MSGSIZE) => error.InvalidRequest,
        @backingInt(linux.E.BUSY), @backingInt(linux.E.AGAIN) => error.Busy,
        @backingInt(linux.E.NOBUFS), @backingInt(linux.E.NOMEM) => error.SystemResources,
        else => error.Unexpected,
    };
}

/// Which bitset encoding to ask the kernel for. Verbose costs bytes and gives
/// names; compact is cheap and gives bare bit numbers whose meaning has to come
/// from a `stringSet` lookup. See `bitset.zig`.
///
/// It is declared in `header.zig`, next to the request-header flag it sets, so
/// that the offline `build*` encoders can take it without importing the client;
/// this alias is the name it has always had.
pub const BitsetForm = header.BitsetForm;

/// Find the id of the multicast group named `want` in the attribute bytes of a
/// `CTRL_CMD_NEWFAMILY` reply. Pure — golden-tested offline against a captured
/// nlctrl reply.
///
/// A thin wrapper over `genetlink.findMcastGroupId`. This walk was copied here
/// from `nl80211`, which asked for exactly that to be promoted once a second
/// family needed it; it has been, and the name is kept because it is part of
/// this module's public API and `goldens.zig` drives it.
pub fn findMcastGroupId(attr_bytes: []const u8, want: []const u8) codec.Error!?u32 {
    return genl.findMcastGroupId(attr_bytes, want);
}

/// nlctrl attributes, re-exported from `genetlink` — this module used to
/// declare its own copies.
pub const CTRL_ATTR_MCAST_GROUPS = genl.CTRL_ATTR_MCAST_GROUPS;
pub const CTRL_ATTR_MCAST_GRP_NAME = genl.CTRL_ATTR_MCAST_GRP_NAME;
pub const CTRL_ATTR_MCAST_GRP_ID = genl.CTRL_ATTR_MCAST_GRP_ID;

/// The longest kernel extended-ACK sentence kept. Now the shared netlink
/// transport's own cap rather than a second, smaller buffer here; anything
/// longer is truncated rather than allocated.
pub const max_error_message = @typeInfo(@FieldType(genl.Socket, "ext_ack_buf")).array.len;

/// Fold the shared resolver's error set onto this module's. `FamilyNotFound`
/// becomes `NoSuchDevice`, which is exactly what an `ENOENT` from nlctrl
/// mapped to through `errnoToError` before the resolver was shared;
/// `NameTooLong` cannot happen for a name this module hardcodes.
/// `TooManyMessages` (genetlink audit F1, added: the resolver's
/// reply loop is now budget-bounded instead of spinning forever) folds onto
/// `MalformedReply` — same bucket as any other reply stream this module
/// could not make sense of, and no new member on `SubscribeError` itself.
fn mapResolve(e: genl.McastGroupError) SubscribeError {
    return switch (e) {
        error.GroupNotFound => error.GroupNotFound,
        error.FamilyNotFound => error.NoSuchDevice,
        error.NameTooLong => unreachable, // "ethtool" fits GENL_NAMSIZ
        error.OutOfMemory => error.OutOfMemory,
        error.SendFailed => error.SendFailed,
        error.RecvFailed => error.RecvFailed,
        error.MalformedReply, error.TooManyMessages => error.MalformedReply,
        error.AccessDenied => error.AccessDenied,
        error.SystemResources => error.SystemResources,
        error.Unexpected => error.Unexpected,
    };
}

// ── the command socket ─────────────────────────────────────────────────────

/// One reply message, with the attribute bytes copied so they outlive the
/// socket's receive buffer.
pub const Reply = struct {
    cmd: u8,
    attrs: []u8,

    pub fn deinit(r: *Reply, gpa: std.mem.Allocator) void {
        gpa.free(r.attrs);
        r.* = .{ .cmd = 0, .attrs = &.{} };
    }
};

/// Ethernet device control client. One instance per thread/loop; no shared
/// state.
pub const Ethtool = struct {
    sock: genl.Socket,
    /// The dynamically resolved `ethtool` message-type id (23 on the
    /// development machine — never hardcode it).
    family_id: u16,

    /// Open a `NETLINK_GENERIC` socket and resolve the ethtool family.
    /// `error.FamilyNotFound` means a kernel without `CONFIG_ETHTOOL_NETLINK`
    /// (or none visible in this network namespace).
    ///
    /// `NETLINK_EXT_ACK` is set by the shared transport, not here.
    pub fn open(gpa: std.mem.Allocator) OpenError!Ethtool {
        var sock = try genl.Socket.open(gpa);
        errdefer sock.close();
        const family_id = try sock.resolveFamily(uapi.family_name);
        return .{ .sock = sock, .family_id = family_id };
    }

    pub fn close(cl: *Ethtool) void {
        cl.sock.close();
        cl.* = undefined;
    }

    pub fn allocator(cl: *Ethtool) std.mem.Allocator {
        return cl.sock.gpa;
    }

    /// The kernel's own explanation of the most recent rejection
    /// (`NLMSGERR_ATTR_MSG`), or null when it attached none. Valid until the
    /// next request on this client. The buffer belongs to the shared netlink
    /// transport; this module keeps no copy of its own.
    pub fn lastErrorMessage(cl: *const Ethtool) ?[]const u8 {
        const s = cl.sock.lastErrorMessage();
        return if (s.len == 0) null else s;
    }

    // ── link ───────────────────────────────────────────────────────────────

    /// `ETHTOOL_MSG_LINKINFO_GET` — port, PHY address, MDI-X, transceiver.
    /// Unprivileged.
    pub fn linkInfo(cl: *Ethtool, target: header.Target) RequestError!link.LinkInfo {
        const seq = cl.sock.nextSeq();
        const msg = try link.buildLinkInfo(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.LINKINFO.HEADER, target);
        defer reply.deinit(cl.allocator());
        return link.parseLinkInfo(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_LINKINFO_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setLinkInfo(cl: *Ethtool, target: header.Target, set: link.LinkInfoSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try link.buildSetLinkInfo(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.LINKINFO.HEADER, target);
    }

    /// `ETHTOOL_MSG_LINKMODES_GET` — autoneg, speed, duplex and the
    /// supported/advertised link-mode bitsets. Unprivileged.
    ///
    /// `form` decides the bitset encoding: `.verbose` (the default worth
    /// wanting) carries the kernel's name for every mode, `.compact` carries
    /// bare words. See `bitset.zig`.
    pub fn linkModes(
        cl: *Ethtool,
        target: header.Target,
        form: BitsetForm,
    ) RequestError!link.LinkModes {
        const seq = cl.sock.nextSeq();
        const msg = try link.buildLinkModes(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.LINKMODES.HEADER, target);
        defer reply.deinit(cl.allocator());
        return link.parseLinkModes(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_LINKMODES_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setLinkModes(cl: *Ethtool, target: header.Target, set: link.LinkModesSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try link.buildSetLinkModes(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.LINKMODES.HEADER, target);
    }

    /// `ETHTOOL_MSG_LINKSTATE_GET` — carrier, SQI, and why the link is down.
    /// Unprivileged.
    pub fn linkState(cl: *Ethtool, target: header.Target) RequestError!link.LinkState {
        const seq = cl.sock.nextSeq();
        const msg = try link.buildLinkState(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.LINKSTATE.HEADER, target);
        defer reply.deinit(cl.allocator());
        return link.parseLinkState(reply.attrs) catch error.MalformedReply;
    }

    // ── ring / channel / coalesce / pause parameters ───────────────────────

    /// `ETHTOOL_MSG_RINGS_GET`. Unprivileged.
    pub fn rings(cl: *Ethtool, target: header.Target) RequestError!params.Rings {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildRings(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.RINGS.HEADER, target);
        defer reply.deinit(cl.allocator());
        return params.parseRings(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_RINGS_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setRings(cl: *Ethtool, target: header.Target, set: params.RingsSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildSetRings(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.RINGS.HEADER, target);
    }

    /// `ETHTOOL_MSG_CHANNELS_GET`. Unprivileged.
    pub fn channels(cl: *Ethtool, target: header.Target) RequestError!params.Channels {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildChannels(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.CHANNELS.HEADER, target);
        defer reply.deinit(cl.allocator());
        return params.parseChannels(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_CHANNELS_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setChannels(cl: *Ethtool, target: header.Target, set: params.ChannelsSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildSetChannels(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.CHANNELS.HEADER, target);
    }

    /// `ETHTOOL_MSG_COALESCE_GET`. Unprivileged.
    pub fn coalesce(cl: *Ethtool, target: header.Target) RequestError!params.Coalesce {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildCoalesce(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.COALESCE.HEADER, target);
        defer reply.deinit(cl.allocator());
        return params.parseCoalesce(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_COALESCE_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setCoalesce(cl: *Ethtool, target: header.Target, set: params.CoalesceSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildSetCoalesce(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.COALESCE.HEADER, target);
    }

    /// `ETHTOOL_MSG_PAUSE_GET`. Unprivileged. `want_stats` sets
    /// `ETHTOOL_FLAG_STATS`, which is the only way the optional pause-frame
    /// counters come back.
    pub fn pauseParams(cl: *Ethtool, target: header.Target, want_stats: bool) RequestError!params.Pause {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildPauseParams(cl.allocator(), cl.family_id, seq, target, want_stats);
        var reply = try cl.exchangeGet(msg, seq, uapi.PAUSE.HEADER, target);
        defer reply.deinit(cl.allocator());
        return params.parsePause(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_PAUSE_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setPause(cl: *Ethtool, target: header.Target, set: params.PauseSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try params.buildSetPause(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.PAUSE.HEADER, target);
    }

    // ── features ───────────────────────────────────────────────────────────

    /// `ETHTOOL_MSG_FEATURES_GET` — the four feature bitsets. Unprivileged.
    pub fn features(
        cl: *Ethtool,
        target: header.Target,
        form: BitsetForm,
    ) RequestError!features_mod.Features {
        const seq = cl.sock.nextSeq();
        const msg = try features_mod.buildFeatures(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.FEATURES.HEADER, target);
        defer reply.deinit(cl.allocator());
        return features_mod.parse(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_FEATURES_SET` by feature name. Needs **CAP_NET_ADMIN**.
    ///
    /// **Read the result.** The ACK only means the request was processed; the
    /// returned `SetResult` is what says whether the bits actually changed.
    /// Free it with `deinit`.
    pub fn setFeaturesByName(
        cl: *Ethtool,
        target: header.Target,
        entries: []const bitset.NamedValue,
    ) RequestError!features_mod.SetResult {
        const seq = cl.sock.nextSeq();
        const msg = try features_mod.buildSetFeaturesByName(
            cl.allocator(),
            cl.family_id,
            seq,
            target,
            entries,
        );
        return cl.featuresSetResult(msg, seq, target);
    }

    /// Same, keyed by bit index rather than name.
    pub fn setFeaturesByIndex(
        cl: *Ethtool,
        target: header.Target,
        entries: []const bitset.IndexedValue,
    ) RequestError!features_mod.SetResult {
        const seq = cl.sock.nextSeq();
        const msg = try features_mod.buildSetFeaturesByIndex(
            cl.allocator(),
            cl.family_id,
            seq,
            target,
            entries,
        );
        return cl.featuresSetResult(msg, seq, target);
    }

    /// Send an already-encoded `FEATURES_SET` and decode its reply. A bare ACK
    /// (which is what `ETHTOOL_FLAG_OMIT_REPLY` would buy) yields an empty
    /// result rather than an error.
    fn featuresSetResult(
        cl: *Ethtool,
        msg: []u8,
        seq: u32,
        target: header.Target,
    ) RequestError!features_mod.SetResult {
        const gpa = cl.allocator();
        try cl.sendBuilt(msg);
        var reply = (try cl.collect(seq)) orelse return .{};
        defer reply.deinit(gpa);
        try cl.checkReplyEcho(reply.attrs, uapi.FEATURES.HEADER, target);
        return features_mod.parseSetResult(gpa, reply.attrs) catch |e| return mapParse(e);
    }

    // ── statistics and string sets ─────────────────────────────────────────

    /// `ETHTOOL_MSG_STATS_GET` for the named standard groups
    /// (`ethtool.stats.group_names`). Unprivileged. Free with `deinit`.
    ///
    /// A driver that implements none of them answers with empty groups — see
    /// `stats.zig`'s header.
    pub fn stats(
        cl: *Ethtool,
        target: header.Target,
        groups: []const []const u8,
    ) RequestError!stats_mod.Stats {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const msg = try stats_mod.buildStats(gpa, cl.family_id, seq, target, groups);
        try cl.sendBuilt(msg);

        var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
        defer reply.deinit(gpa);
        try cl.checkReplyEcho(reply.attrs, uapi.STATS.HEADER, target);
        return stats_mod.parse(gpa, reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_STRSET_GET` — the kernel's string tables. Unprivileged.
    ///
    /// `target` is optional: the device-independent sets (`.features`,
    /// `.link_modes`, `.stats_std`, …) are answered by the kernel itself and
    /// `ethtool` asks for them with an empty header nest, which is what
    /// passing null does. Free with `deinit`.
    pub fn stringSet(
        cl: *Ethtool,
        target: ?header.Target,
        ids: []const uapi.StringSetId,
    ) RequestError!stats_mod.StringSets {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const msg = try stats_mod.buildStringSet(gpa, cl.family_id, seq, target, ids);
        try cl.sendBuilt(msg);

        var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
        defer reply.deinit(gpa);
        // A device-independent string set is asked for with an empty header
        // nest, so there is nothing to bind the reply to.
        if (target) |t| try cl.checkReplyEcho(reply.attrs, uapi.STRSET.HEADER, t);
        return stats_mod.parseStringSets(gpa, reply.attrs) catch |e| return mapParse(e);
    }

    // ── pluggable module ───────────────────────────────────────────────────

    /// `ETHTOOL_MSG_MODULE_GET` — the transceiver's power-mode policy.
    /// `error.NotSupported` on any device without a pluggable module.
    pub fn moduleInfo(cl: *Ethtool, target: header.Target) RequestError!moduleinfo.ModuleInfo {
        const seq = cl.sock.nextSeq();
        const msg = try moduleinfo.buildModuleInfo(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.MODULE.HEADER, target);
        defer reply.deinit(cl.allocator());
        return moduleinfo.parse(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_MODULE_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setModulePowerPolicy(
        cl: *Ethtool,
        target: header.Target,
        policy: uapi.ModulePowerModePolicy,
    ) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try moduleinfo.buildSetModulePowerPolicy(
            cl.allocator(),
            cl.family_id,
            seq,
            target,
            policy,
        );
        try cl.exchangeAck(msg, seq, uapi.MODULE.HEADER, target);
    }

    /// `ETHTOOL_MSG_MODULE_EEPROM_GET` — up to 128 raw bytes of the module's
    /// EEPROM. Unprivileged on a device that has a module; `EOPNOTSUPP`
    /// otherwise. Free with `deinit`.
    pub fn moduleEeprom(
        cl: *Ethtool,
        target: header.Target,
        req: moduleinfo.EepromRequest,
    ) RequestError!moduleinfo.Eeprom {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const msg = moduleinfo.buildModuleEeprom(gpa, cl.family_id, seq, target, req) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRequest => return error.InvalidRequest,
        };
        try cl.sendBuilt(msg);

        var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
        defer reply.deinit(gpa);
        try cl.checkReplyEcho(reply.attrs, uapi.MODULE_EEPROM.HEADER, target);
        return moduleinfo.parseEeprom(gpa, reply.attrs) catch |e| return mapParse(e);
    }

    // ── EEE / FEC / WOL / PRIVFLAGS / TSINFO ───────────────────────────────

    /// `ETHTOOL_MSG_EEE_GET` — Energy-Efficient Ethernet state. Unprivileged.
    /// Free with `deinit`.
    pub fn eee(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!eee_fec.Eee {
        const seq = cl.sock.nextSeq();
        const msg = try eee_fec.buildEee(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.EEE.HEADER, target);
        defer reply.deinit(cl.allocator());
        return eee_fec.parseEee(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_EEE_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setEee(cl: *Ethtool, target: header.Target, set: eee_fec.EeeSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try eee_fec.buildSetEee(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.EEE.HEADER, target);
    }

    /// `ETHTOOL_MSG_FEC_GET` — forward error correction. Unprivileged. Free
    /// with `deinit`.
    pub fn fec(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!eee_fec.Fec {
        const seq = cl.sock.nextSeq();
        const msg = try eee_fec.buildFec(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.FEC.HEADER, target);
        defer reply.deinit(cl.allocator());
        return eee_fec.parseFec(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_FEC_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setFec(cl: *Ethtool, target: header.Target, set: eee_fec.FecSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try eee_fec.buildSetFec(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.FEC.HEADER, target);
    }

    /// `ETHTOOL_MSG_WOL_GET` — Wake-on-LAN modes and SecureOn password. Needs
    /// **CAP_NET_ADMIN** even to read. Free with `deinit`.
    ///
    /// The reply may carry the SOPASS secret: the reply copy and the socket's
    /// receive buffer are zeroed before this returns, on every path
    /// (`wol.zig`'s header).
    pub fn wol(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!wol_mod.Wol {
        const gpa = cl.allocator();
        const seq = cl.sock.nextSeq();
        const msg = try wol_mod.buildWol(gpa, cl.family_id, seq, target, form);
        defer wol_mod.wipe(cl.sock.buf);
        var reply = try cl.exchangeGet(msg, seq, uapi.WOL.HEADER, target);
        defer {
            wol_mod.wipe(reply.attrs);
            reply.deinit(gpa);
        }
        return wol_mod.parseWol(gpa, reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_WOL_SET`. Needs **CAP_NET_ADMIN**. The datagram carrying
    /// `set.sopass` is zeroed after it is sent; the caller's own `set` is the
    /// caller's to wipe.
    pub fn setWol(cl: *Ethtool, target: header.Target, set: wol_mod.WolSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try wol_mod.buildSetWol(cl.allocator(), cl.family_id, seq, target, set);
        defer wol_mod.wipe(cl.sock.buf); // an error reply may echo the request
        try cl.sendBuiltSecret(msg);
        var reply = try cl.collect(seq);
        if (reply) |*r| {
            defer {
                wol_mod.wipe(r.attrs);
                r.deinit(cl.allocator());
            }
            try cl.checkReplyEcho(r.attrs, uapi.WOL.HEADER, target);
        }
    }

    /// `ETHTOOL_MSG_PRIVFLAGS_GET` — the driver's private flags. Unprivileged.
    /// Free with `deinit`.
    pub fn privflags(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!privflags_mod.Privflags {
        const seq = cl.sock.nextSeq();
        const msg = try privflags_mod.buildPrivflags(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.PRIVFLAGS.HEADER, target);
        defer reply.deinit(cl.allocator());
        return privflags_mod.parsePrivflags(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_PRIVFLAGS_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setPrivflags(
        cl: *Ethtool,
        target: header.Target,
        set: privflags_mod.PrivflagsSet,
    ) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try privflags_mod.buildSetPrivflags(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.PRIVFLAGS.HEADER, target);
    }

    /// `ETHTOOL_MSG_DEBUG_GET` — the driver's message level (`NETIF_MSG_*` classes). Unprivileged. Free with
    /// `deinit`.
    pub fn debug(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!debug_mod.Debug {
        const seq = cl.sock.nextSeq();
        const msg = try debug_mod.buildDebug(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.DEBUG.HEADER, target);
        defer reply.deinit(cl.allocator());
        return debug_mod.parseDebug(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_DEBUG_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setDebug(cl: *Ethtool, target: header.Target, set: debug_mod.DebugSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try debug_mod.buildSetDebug(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.DEBUG.HEADER, target);
    }

    /// `ETHTOOL_MSG_PHC_VCLOCKS_GET` — the PTP virtual clocks on the device's hardware clock. Unprivileged. Free
    /// with `deinit`.
    pub fn phcVclocks(cl: *Ethtool, target: header.Target) RequestError!debug_mod.PhcVclocks {
        const seq = cl.sock.nextSeq();
        const msg = try debug_mod.buildPhcVclocks(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.PHC_VCLOCKS.HEADER, target);
        defer reply.deinit(cl.allocator());
        return debug_mod.parsePhcVclocks(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_FEC_GET` with `ETHTOOL_FLAG_STATS`: the FEC settings and, when the driver keeps them, the
    /// corrected / uncorrectable block and corrected bit counters per port and lane (`Fec.stats`). Unprivileged.
    /// Free with `deinit`.
    pub fn fecStats(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!eee_fec.Fec {
        const seq = cl.sock.nextSeq();
        const msg = try eee_fec.buildFecWith(cl.allocator(), cl.family_id, seq, target, form, true);
        var reply = try cl.exchangeGet(msg, seq, uapi.FEC.HEADER, target);
        defer reply.deinit(cl.allocator());
        return eee_fec.parseFec(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_PLCA_GET_CFG` — 10BASE-T1S PLCA configuration. Unprivileged; `NotSupported` on a PHY without
    /// PLCA.
    pub fn plca(cl: *Ethtool, target: header.Target) RequestError!plca_mm.PlcaCfg {
        const seq = cl.sock.nextSeq();
        const msg = try plca_mm.buildPlcaCfg(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.PLCA.HEADER, target);
        defer reply.deinit(cl.allocator());
        return plca_mm.parsePlcaCfg(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_PLCA_SET_CFG`. Needs **CAP_NET_ADMIN**.
    pub fn setPlca(cl: *Ethtool, target: header.Target, set: plca_mm.PlcaSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try plca_mm.buildSetPlca(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.PLCA.HEADER, target);
    }

    /// `ETHTOOL_MSG_PLCA_GET_STATUS` — is the PLCA cycle running. Unprivileged.
    pub fn plcaStatus(cl: *Ethtool, target: header.Target) RequestError!plca_mm.PlcaStatus {
        const seq = cl.sock.nextSeq();
        const msg = try plca_mm.buildPlcaStatus(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.PLCA.HEADER, target);
        defer reply.deinit(cl.allocator());
        return plca_mm.parsePlcaStatus(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_MM_GET` — the MAC merge (frame preemption) layer; with `want_stats` also its counters
    /// (`Mm.stats`). Unprivileged; `NotSupported` on a MAC without it.
    pub fn mm(cl: *Ethtool, target: header.Target, want_stats: bool) RequestError!plca_mm.Mm {
        const seq = cl.sock.nextSeq();
        const msg = try plca_mm.buildMm(cl.allocator(), cl.family_id, seq, target, want_stats);
        var reply = try cl.exchangeGet(msg, seq, uapi.MM.HEADER, target);
        defer reply.deinit(cl.allocator());
        return plca_mm.parseMm(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_MM_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setMm(cl: *Ethtool, target: header.Target, set: plca_mm.MmSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try plca_mm.buildSetMm(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.MM.HEADER, target);
    }

    // ── every device at once (NLM_F_DUMP) ──────────────────────────────────

    /// `ETHTOOL_MSG_LINKINFO_GET` for every device that answers (a dump with an empty header). Free with
    /// `gpa.free`.
    pub fn linkInfoAll(cl: *Ethtool) RequestError![]link.LinkInfo {
        return cl.dumpAll(link.LinkInfo, uapi.MSG.LINKINFO_GET, uapi.LINKINFO.HEADER, link.parseLinkInfo);
    }

    /// `ETHTOOL_MSG_LINKSTATE_GET` for every device that answers. Free with `gpa.free`.
    pub fn linkStateAll(cl: *Ethtool) RequestError![]link.LinkState {
        return cl.dumpAll(link.LinkState, uapi.MSG.LINKSTATE_GET, uapi.LINKSTATE.HEADER, link.parseLinkState);
    }

    /// `ETHTOOL_MSG_RINGS_GET` for every device that answers. Free with `gpa.free`.
    pub fn ringsAll(cl: *Ethtool) RequestError![]params.Rings {
        return cl.dumpAll(params.Rings, uapi.MSG.RINGS_GET, uapi.RINGS.HEADER, params.parseRings);
    }

    /// `ETHTOOL_MSG_CHANNELS_GET` for every device that answers. Free with `gpa.free`.
    pub fn channelsAll(cl: *Ethtool) RequestError![]params.Channels {
        return cl.dumpAll(params.Channels, uapi.MSG.CHANNELS_GET, uapi.CHANNELS.HEADER, params.parseChannels);
    }

    /// Send a dump of `cmd` (an empty header nest, no device) and decode every reply with `parse`; replies that
    /// do not decode are an error, not skipped.
    fn dumpAll(
        cl: *Ethtool,
        comptime T: type,
        cmd: u8,
        hdr_attr: u16,
        comptime parse: fn ([]const u8) codec.Error!T,
    ) RequestError![]T {
        const gpa = cl.allocator();
        var msg: std.ArrayList(u8) = .empty;
        errdefer msg.deinit(gpa);
        const seq = cl.sock.nextSeq();
        const h = try header.beginRequest(gpa, &msg, .{ .family_id = cl.family_id, .cmd = cmd, .seq = seq, .extra_flags = codec.NLM_F_DUMP });
        const nest = try codec.nestBegin(gpa, &msg, hdr_attr | codec.NLA_F_NESTED);
        codec.nestEnd(&msg, nest) catch return error.InvalidRequest;
        try cl.sendBuilt(try header.finishRequest(gpa, &msg, h));

        var out: std.ArrayList(T) = .empty;
        errdefer out.deinit(gpa);
        var walk: Walk = .{ .cl = cl, .seq = seq };
        while (try walk.next()) |m| {
            try out.append(gpa, parse(m.attrs) catch return error.MalformedReply);
        }
        return out.toOwnedSlice(gpa);
    }

    /// `ETHTOOL_MSG_RSS_GET` — hash function, hash key and indirection table
    /// (`ethtool -x`). `context` picks a non-default RSS context. Unprivileged;
    /// `NotSupported` when the device has no RSS. Free with `deinit`.
    pub fn rss(cl: *Ethtool, target: header.Target, context: ?u32) RequestError!rss_mod.Rss {
        const seq = cl.sock.nextSeq();
        const msg = try rss_mod.buildRss(cl.allocator(), cl.family_id, seq, target, context);
        var reply = try cl.exchangeGet(msg, seq, uapi.RSS.HEADER, target);
        defer reply.deinit(cl.allocator());
        return rss_mod.parseRss(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_TSINFO_GET` — timestamping capabilities and the PTP
    /// hardware clock (`ethtool -T`). Unprivileged. Free with `deinit`.
    pub fn tsInfo(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!tsinfo_mod.TsInfo {
        const seq = cl.sock.nextSeq();
        const msg = try tsinfo_mod.buildTsInfo(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.TSINFO.HEADER, target);
        defer reply.deinit(cl.allocator());
        return tsinfo_mod.parseTsInfo(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_TSINFO_GET` with `ETHTOOL_FLAG_STATS`: also the timestamping counters (`TsInfo.stats`). The
    /// provider, source and PHY index are decoded by `tsInfo` too. Unprivileged. Free with `deinit`.
    pub fn tsInfoStats(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!tsinfo_mod.TsInfo {
        const seq = cl.sock.nextSeq();
        const msg = try tsinfo_mod.buildTsInfoWith(cl.allocator(), cl.family_id, seq, target, form, true);
        var reply = try cl.exchangeGet(msg, seq, uapi.TSINFO.HEADER, target);
        defer reply.deinit(cl.allocator());
        return tsinfo_mod.parseTsInfo(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_TSCONFIG_GET` — the hardware timestamping configuration (provider, TX types, RX filters, flags).
    /// Unprivileged. Free with `deinit`.
    pub fn tsConfig(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!tsinfo_mod.TsConfig {
        const seq = cl.sock.nextSeq();
        const msg = try tsinfo_mod.buildTsConfig(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.TSCONFIG.HEADER, target);
        defer reply.deinit(cl.allocator());
        return tsinfo_mod.parseTsConfig(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    /// `ETHTOOL_MSG_TSCONFIG_SET`. Needs **CAP_NET_ADMIN**.
    pub fn setTsConfig(cl: *Ethtool, target: header.Target, set: tsinfo_mod.TsConfigSet) RequestError!void {
        const seq = cl.sock.nextSeq();
        const msg = try tsinfo_mod.buildSetTsConfig(cl.allocator(), cl.family_id, seq, target, set);
        try cl.exchangeAck(msg, seq, uapi.TSCONFIG.HEADER, target);
    }

    /// `ETHTOOL_MSG_PHY_GET` for one PHY of the device (`--show-phys`). Unprivileged. The PHY is the header's
    /// `PHY_INDEX` when the kernel needs one; with none the first answers.
    pub fn phy(cl: *Ethtool, target: header.Target) RequestError!phy_tunnel.Phy {
        const seq = cl.sock.nextSeq();
        const msg = try phy_tunnel.buildPhy(cl.allocator(), cl.family_id, seq, target);
        var reply = try cl.exchangeGet(msg, seq, uapi.PHY.HEADER, target);
        defer reply.deinit(cl.allocator());
        return phy_tunnel.parsePhy(reply.attrs) catch error.MalformedReply;
    }

    /// `ETHTOOL_MSG_TUNNEL_INFO_GET` — the UDP tunnel ports the NIC offloads (`--show-tunnels`). Unprivileged;
    /// `NotSupported` without offload support. Free with `deinit`.
    pub fn tunnelInfo(cl: *Ethtool, target: header.Target, form: BitsetForm) RequestError!phy_tunnel.TunnelInfo {
        const seq = cl.sock.nextSeq();
        const msg = try phy_tunnel.buildTunnelInfo(cl.allocator(), cl.family_id, seq, target, form);
        var reply = try cl.exchangeGet(msg, seq, uapi.TUNNEL_INFO.HEADER, target);
        defer reply.deinit(cl.allocator());
        return phy_tunnel.parseTunnelInfo(cl.allocator(), reply.attrs) catch |e| return mapParse(e);
    }

    // ── multicast groups ───────────────────────────────────────────────────

    /// Resolve the family's `monitor` multicast group to its dynamic id.
    /// Unprivileged.
    ///
    /// The nlctrl round trip is `genetlink.Socket.resolveMcastGroup`; this is
    /// the error-set adapter over it.
    pub fn resolveMulticastGroup(cl: *Ethtool, name: []const u8) SubscribeError!u32 {
        return cl.sock.resolveMcastGroup(uapi.family_name, name) catch |e| return mapResolve(e);
    }

    // ── raw escape hatch ───────────────────────────────────────────────────

    /// A command this module does not model, with attributes the caller
    /// encoded itself. Everything the ethtool family can do that is not in the
    /// typed API above — cable tests, RSS,
    /// PLCA, and the all-device dump form — is reachable through this.
    pub const RawRequest = struct {
        cmd: u8,
        /// Pre-encoded attribute TLVs — everything after the `genlmsghdr`,
        /// **including the header nest**, which every ethtool message needs.
        attrs: []const u8 = &.{},
        /// Add `NLM_F_DUMP` and collect every reply until `NLMSG_DONE`. Only
        /// meaningful with an empty header nest (= all devices).
        dump: bool = false,
        extra_flags: u16 = 0,
        version: u8 = uapi.family_version,
    };

    pub fn freeRawReplies(gpa: std.mem.Allocator, list: []Reply) void {
        for (list) |r| gpa.free(r.attrs);
        gpa.free(list);
    }

    /// Send a raw request and collect every family reply. An ACK-only command
    /// yields an empty list. Free with `freeRawReplies`.
    pub fn raw(cl: *Ethtool, req: RawRequest) RequestError![]Reply {
        if (req.attrs.len > max_raw_attrs) return error.InvalidRequest;
        const gpa = cl.allocator();
        var msg: std.ArrayList(u8) = .empty;
        errdefer msg.deinit(gpa);
        const seq = cl.sock.nextSeq();
        const h = try header.beginRequest(gpa, &msg, .{
            .family_id = cl.family_id,
            .cmd = req.cmd,
            .seq = seq,
            .extra_flags = req.extra_flags | (if (req.dump) codec.NLM_F_DUMP else 0),
            .version = req.version,
        });
        try msg.appendSlice(gpa, req.attrs);
        try cl.sendBuilt(try header.finishRequest(gpa, &msg, h));

        var out: std.ArrayList(Reply) = .empty;
        errdefer {
            for (out.items) |r| gpa.free(r.attrs);
            out.deinit(gpa);
        }
        var walk: Walk = .{ .cl = cl, .seq = seq };
        while (try walk.next()) |m| {
            const copy = try gpa.dupe(u8, m.attrs);
            errdefer gpa.free(copy);
            try out.append(gpa, .{ .cmd = m.cmd, .attrs = copy });
        }
        return out.toOwnedSlice(gpa);
    }

    // ── plumbing ───────────────────────────────────────────────────────────

    /// Take ownership of an encoder's bytes, drop the previous request's
    /// extended ACK, and put them on the wire. **This is the only place a
    /// request reaches the socket**: the message itself always comes from the
    /// matching `build*` encoder in the topic files, never from a second copy
    /// of the header assembly here.
    fn sendBuilt(cl: *Ethtool, msg: []u8) RequestError!void {
        return cl.sendOwned(msg, false);
    }

    /// The one funnel behind `sendBuilt` and `sendBuiltSecret`.
    fn sendOwned(cl: *Ethtool, msg: []u8, secret: bool) RequestError!void {
        defer {
            if (secret) wol_mod.wipe(msg);
            cl.allocator().free(msg);
        }
        cl.sock.ext_ack_len = 0;
        try cl.send(msg);
    }

    /// `sendBuilt` for a datagram that carries a secret: zeroed before it is
    /// freed.
    fn sendBuiltSecret(cl: *Ethtool, msg: []u8) RequestError!void {
        return cl.sendOwned(msg, true);
    }

    /// Send an already-encoded device GET and return its one reply message,
    /// after checking the reply's own echoed header names the device that was
    /// asked about (see `checkDeviceEcho` / `UnexpectedDevice` — campaign C-10,
    /// `ethtool` F3). Reply/request correlation used to rest solely on `Walk`'s
    /// `(portid, seq)` match.
    fn exchangeGet(
        cl: *Ethtool,
        msg: []u8,
        seq: u32,
        hdr_attr: u16,
        target: header.Target,
    ) RequestError!Reply {
        const gpa = cl.allocator();
        try cl.sendBuilt(msg);
        var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
        errdefer reply.deinit(gpa);
        try cl.checkReplyEcho(reply.attrs, hdr_attr, target);
        return reply;
    }

    /// Send an already-encoded SET and read to the end of its replies,
    /// discarding the `*_SET_REPLY` body. For the SETs whose reply carries no
    /// information this module models.
    fn exchangeAck(
        cl: *Ethtool,
        msg: []u8,
        seq: u32,
        hdr_attr: u16,
        target: header.Target,
    ) RequestError!void {
        try cl.sendBuilt(msg);
        var reply = try cl.collect(seq);
        if (reply) |*r| {
            defer r.deinit(cl.allocator());
            // C-10 applies to the SET path too. A bare ACK carries no header
            // and nothing to check; a `*_SET_REPLY` body does, and it is the
            // message a caller reads to decide whether the change stuck — so
            // it is exactly the one that must not be about another device
            // (W2 re-audit, `ethtool` F6).
            try cl.checkReplyEcho(r.attrs, hdr_attr, target);
        }
    }

    /// The C-10 check applied to an already-collected reply body.
    fn checkReplyEcho(
        cl: *Ethtool,
        attrs: []const u8,
        hdr_attr: u16,
        target: header.Target,
    ) RequestError!void {
        _ = cl;
        const got = (header.find(attrs, hdr_attr) catch return error.MalformedReply) orelse
            return error.MalformedReply;
        try checkDeviceEcho(target, got);
    }

    /// Read to the end of a request's replies, keeping the first family
    /// message. A SET that was answered with a bare ACK yields null.
    fn collect(cl: *Ethtool, seq: u32) RequestError!?Reply {
        const gpa = cl.allocator();
        var found: ?Reply = null;
        errdefer if (found) |r| gpa.free(r.attrs);
        var walk: Walk = .{ .cl = cl, .seq = seq };
        while (try walk.next()) |m| {
            if (found != null) continue; // drain the rest, keep the first
            found = .{ .cmd = m.cmd, .attrs = try gpa.dupe(u8, m.attrs) };
        }
        return found;
    }

    fn send(cl: *Ethtool, msg: []const u8) RequestError!void {
        discardPending(cl.sock.handle());
        cl.sock.send(msg) catch |e| return switch (e) {
            error.AccessDenied => error.AccessDenied,
            error.SystemResources => error.SystemResources,
            error.SendFailed => error.SendFailed,
        };
    }

    /// Keep the kernel's own sentence out of an `NLMSG_ERROR`, in the shared
    /// transport's buffer. Mirrors `netlink.Socket.captureExtAck`, which is not
    /// reachable through the `genetlink` facade.
    fn noteErrorMessage(cl: *Ethtool, m: codec.Message) void {
        cl.sock.ext_ack_len = 0;
        const maybe = m.errorMessage() catch return;
        const s = maybe orelse return;
        const n = @min(s.len, cl.sock.ext_ack_buf.len);
        @memcpy(cl.sock.ext_ack_buf[0..n], s[0..n]);
        cl.sock.ext_ack_len = n;
    }
};

fn recvErr(e: genl.RecvError) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.MalformedReply => error.MalformedReply,
        error.SystemResources => error.SystemResources,
        error.RecvFailed => error.RecvFailed,
    };
}

/// Map a **reply-parser** failure onto the caller's error set. Takes the
/// parsers' concrete error set rather than `anyerror` on purpose: with
/// `anyerror` and an `else` arm, a new error variant anywhere downstream
/// landed silently on `MalformedReply`, and an *encode*-side refusal — a fault
/// in the caller's own arguments, for a request that was never sent — was
/// reported as the peer's fault. Encoders now return `InvalidRequest`
/// (`bitset.BuildError`) and never reach this function
/// (W2 re-audit, `ethtool` F3).
const ParseError = codec.Error || error{OutOfMemory};

fn mapParse(e: ParseError) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.Truncated, error.BadLength => error.MalformedReply,
    };
}

/// `exchangeGet`'s C-10 binding check: the reply's echoed header must name the
/// exact device the request asked about, by whichever identifier the request
/// used. The header doc (`header.zig`) says a reply always carries both
/// `DEV_INDEX` and `DEV_NAME`; a reply missing the one the caller asked with
/// is treated the same as a mismatch rather than silently accepted.
fn checkDeviceEcho(target: header.Target, got: header.Device) RequestError!void {
    switch (target) {
        .index => |i| {
            const gi = got.index orelse return error.UnexpectedDevice;
            if (gi != i) return error.UnexpectedDevice;
        },
        .name => |n| {
            if (got.name_len == 0) return error.UnexpectedDevice;
            if (!std.mem.eql(u8, got.name(), n)) return error.UnexpectedDevice;
        },
    }
}

/// Read and drop whatever is still queued for the command socket.
///
/// A dump given up part way (a malformed reply, a failed allocation) stays
/// running in the kernel, which answers the next dump on the socket with
/// `EBUSY`. Each receive makes it queue the next part, so reading until there
/// is nothing left ends the dump. Never blocks; on a socket with nothing
/// queued it costs one system call.
fn discardPending(fd: i32) void {
    var scrap: [16]u8 = undefined;
    var left: u32 = max_walk_messages;
    while (left != 0) : (left -= 1) {
        const rc = linux.recvfrom(fd, &scrap, scrap.len, linux.MSG.DONTWAIT, null, null);
        switch (linux.errno(rc)) {
            // `NOBUFS` is reported once, ahead of what is still queued.
            .SUCCESS, .INTR, .NOBUFS => {},
            else => return,
        }
    }
}

/// The most attribute bytes a `raw` request can carry: the netlink length field
/// is a `u32` and counts the two headers in front of them.
const max_raw_attrs = std.math.maxInt(u32) - codec.header_len - 4;

/// One family reply message. `attrs` borrows the socket's receive buffer and is
/// valid only until the next `Walk.next` call.
const WalkMessage = struct {
    cmd: u8,
    attrs: []const u8,
};

/// Ceiling on how many netlink messages one `Walk`/`waitForNotification` scan
/// may consume before giving up. **W2 audit finding, campaign C-06**: the
/// kernel is the only verified sender on this socket (`netlink.Socket`'s
/// `MSG_PEEK|MSG_TRUNC` receive path drops any datagram whose sender pid is
/// not 0), so this is a robustness ceiling against a malfunctioning driver or
/// a stuck NLMSG_DONE, not an attacker-facing bound — but without it, a
/// kernel that answers with an endless multi-part stream (or never answers
/// the sequence at all while flooding the socket with unrelated traffic)
/// hangs the caller forever with no escape but closing the fd from another
/// thread. Generous relative to any real dump (hundreds of devices, not
/// tens of thousands) while still finite.
const max_walk_messages: u32 = 65536;

/// Walks a request's replies, hiding datagram boundaries. Terminates on the
/// ACK (the normal case), on `NLMSG_DONE` (a dump), or on
/// `error.TooManyMessages` once `max_walk_messages` is exceeded.
const Walk = struct {
    cl: *Ethtool,
    seq: u32,
    it: codec.MessageIterator = .{ .buf = &.{} },
    finished: bool = false,
    interrupted: bool = false,
    msgs: u32 = 0,

    fn next(w: *Walk) RequestError!?WalkMessage {
        return walkStep(w.cl, w.seq, &w.it, &w.finished, &w.interrupted, &w.msgs);
    }
};

/// The body of `Walk.next`, factored out so a mock transport can drive it in
/// tests without a real socket (the technique the sibling `conntrack` module
/// established for its `dumpOver` dump engine). `cl` need only look like
/// `*Ethtool` for the fields/methods this loop actually touches:
/// `cl.sock.recvDatagram()`, `cl.sock.portid`, `cl.family_id`,
/// `cl.noteErrorMessage(msg)`.
fn walkStep(
    cl: anytype,
    seq: u32,
    it: *codec.MessageIterator,
    finished: *bool,
    interrupted: *bool,
    msgs: *u32,
) RequestError!?WalkMessage {
    while (true) {
        if (finished.*) return null;
        const maybe = it.next() catch return error.MalformedReply;
        const m = maybe orelse {
            if (msgs.* >= max_walk_messages) return error.TooManyMessages;
            const dgram = cl.sock.recvDatagram() catch |e| return recvErr(e);
            msgs.* += 1;
            it.* = .{ .buf = dgram };
            continue;
        };
        // The kernel keeps an interrupted dump running until its `NLMSG_DONE`,
        // so it is read to the end before the error is reported.
        var step = codec.classifyDumpMessage(m, cl.sock.portid, seq);
        if (step == .restart) {
            interrupted.* = true;
            if (m.type != codec.NLMSG_DONE and m.type != codec.NLMSG_ERROR) continue;
            var plain = m;
            plain.flags &= ~codec.NLM_F_DUMP_INTR;
            step = codec.classifyDumpMessage(plain, cl.sock.portid, seq);
        }
        switch (step) {
            .skip, .restart => continue,
            .done => {
                finished.* = true;
                if (interrupted.*) return error.InconsistentDump;
                return null;
            },
            // An `NLMSG_ERROR`, or an `NLMSG_DONE` that carries the errno of a
            // dump which died part way.
            .failed => |code| {
                // Keep the kernel's own sentence before mapping the errno:
                // "no such region" says far more than ENODEV.
                cl.noteErrorMessage(m);
                return errnoToError(code);
            },
            .overrun => return error.SystemResources,
            .malformed => return error.MalformedReply,
            .record => |rec| {
                if (interrupted.* or rec.type != cl.family_id) continue;
                const p = genl.splitPayload(rec.payload) catch return error.MalformedReply;
                return .{ .cmd = p.cmd, .attrs = p.attrs };
            },
        }
    }
}

// ── the event socket ───────────────────────────────────────────────────────

/// One decoded `*_NTF` message off the `monitor` group. `attrs` is an owned
/// copy, so a notification outlives the datagram it came from — hand it to the
/// matching typed parser (`link.parseLinkModes`, `params.parseRings`, …) to
/// read the payload.
pub const Notification = struct {
    /// The `ETHTOOL_MSG_*_NTF` value (`uapi.REPLY`).
    cmd: u8,
    /// The device the notification is about, when the message carried a
    /// recognisable header nest.
    device: ?header.Device = null,
    attrs: []u8,

    pub fn deinit(n: *Notification, gpa: std.mem.Allocator) void {
        gpa.free(n.attrs);
        n.* = .{ .cmd = 0, .attrs = &.{} };
    }

    /// Is this actually one of the family's notifications, rather than a stray
    /// reply that happened to land on this socket?
    pub fn isNotification(n: Notification) bool {
        return uapi.isNotification(n.cmd);
    }
};

/// A `NETLINK_GENERIC` socket subscribed to the ethtool `monitor` group.
///
/// **One blocking call: `waitForNotification`.** See the file header for why
/// the threading policy is the caller's.
///
/// The group is emitted to whenever a device's link settings, features, ring or
/// coalesce parameters change — including changes made by *other* processes,
/// which is the point: it is how a fleet agent learns that someone ran
/// `ethtool -K` behind its back.
pub const EventSocket = struct {
    sock: genl.Socket,
    family_id: u16,
    /// Unconsumed bytes of the datagram most recently received. Points into
    /// `sock.buf`, which is only reallocated by `recvDatagram` — and that is
    /// called only when this is empty.
    it: codec.MessageIterator = .{ .buf = &.{} },

    /// Open an event socket and subscribe to `groups` (normally just
    /// `uapi.mcast_group.monitor`). Resolving and joining are unprivileged.
    ///
    /// This opens a throwaway command socket to resolve the ids; a caller that
    /// already has an `Ethtool` should use `openWith`.
    pub fn open(
        gpa: std.mem.Allocator,
        groups: []const []const u8,
    ) (OpenError || SubscribeError)!EventSocket {
        var cmd = try Ethtool.open(gpa);
        defer cmd.close();
        return openWith(&cmd, groups);
    }

    /// Open an event socket, resolving the group ids over an existing command
    /// socket.
    pub fn openWith(
        cmd: *Ethtool,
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
    /// this for readability, and only then call `waitForNotification`.
    pub fn fd(ev: *const EventSocket) i32 {
        return ev.sock.fd;
    }

    /// **The one blocking call.** Returns the next ethtool notification,
    /// performing a single `recvmsg` only when the previously received datagram
    /// has been drained. Messages that are not ethtool-family messages are
    /// skipped, up to `max_walk_messages` of them — see that constant's doc
    /// comment: a multicast group flooded with foreign traffic must not spin
    /// this call forever (`error.TooManyMessages`). Free the result with
    /// `deinit`.
    pub fn waitForNotification(ev: *EventSocket, gpa: std.mem.Allocator) RequestError!Notification {
        return waitForNotificationStep(&ev.sock, ev.family_id, &ev.it, gpa);
    }
};

/// The body of `EventSocket.waitForNotification`, factored out the same way
/// `walkStep` is — `sock` need only look like `*genl.Socket`
/// (`recvDatagram`/`portid` are unused here, only `recvDatagram`).
fn waitForNotificationStep(
    sock: anytype,
    family_id: u16,
    it: *codec.MessageIterator,
    gpa: std.mem.Allocator,
) RequestError!Notification {
    var msgs: u32 = 0;
    while (true) {
        const maybe = it.next() catch return error.MalformedReply;
        const m = maybe orelse {
            if (msgs >= max_walk_messages) return error.TooManyMessages;
            const dgram = sock.recvDatagram() catch |e| return recvErr(e);
            msgs += 1;
            it.* = .{ .buf = dgram };
            continue;
        };
        if (m.type != family_id) continue;
        const p = genl.splitPayload(m.payload) catch return error.MalformedReply;
        return parseNotification(gpa, p.cmd, p.attrs) catch |e| return mapParse(e);
    }
}

/// Decode one notification's command + attribute bytes into an owned
/// `Notification`. Pure apart from the copy.
pub fn parseNotification(
    gpa: std.mem.Allocator,
    cmd: u8,
    attr_bytes: []const u8,
) (codec.Error || error{OutOfMemory})!Notification {
    const device = try header.parseLeading(attr_bytes);
    const copy = try gpa.dupe(u8, attr_bytes);
    return .{ .cmd = cmd, .device = device, .attrs = copy };
}

// ── tests ──────────────────────────────────────────────────────────────────

const testing = std.testing;

// ── one encoder per operation ──────────────────────────────────────────────
// Every command method above hands its arguments to the matching `build*`
// encoder in a topic file and sends what comes back; the frame those encoders
// share is spelled once, in `header.beginRequest`/`finishRequest`. That is a
// property of this file's *text*, and nothing in a type or a value can pin it —
// a re-inlined `codec.appendHeader` + `genl.appendHeader` + `finishHeader`
// sequence here would compile, pass every byte test (the encoders would still
// be correct), and silently diverge from what the socket sends. So it is
// asserted against the source itself.
//
// Scoped to the code above the test banner: the mock-transport helpers below
// build netlink messages on purpose.

fn countOccurrences(haystack: []const u8, needle: []const u8) usize {
    var n: usize = 0;
    var i: usize = 0;
    while (std.mem.findPos(u8, haystack, i, needle)) |at| : (i = at + needle.len) n += 1;
    return n;
}

test "the client holds no second copy of the request frame" {
    const src = @embedFile("client.zig");
    const banner = "\n// ── tests ──";
    const code = src[0 .. std.mem.find(u8, src, banner) orelse return error.TestBannerMoved];

    // The three calls that spell an ethtool request frame. `header.beginRequest`
    // and `header.finishRequest` are the only place they belong.
    try testing.expectEqual(@as(usize, 0), countOccurrences(code, "codec.appendHeader("));
    try testing.expectEqual(@as(usize, 0), countOccurrences(code, "genl.appendHeader("));
    try testing.expectEqual(@as(usize, 0), countOccurrences(code, "codec.finishHeader("));

    // …and every request reaches the socket through the single funnel that
    // frees the encoder's bytes.
    try testing.expectEqual(@as(usize, 1), countOccurrences(code, "cl.send("));
    try testing.expectEqual(@as(usize, 1), countOccurrences(code, "fn sendBuilt("));
}

test "errnoToError maps the errnos ethtool actually returns" {
    try testing.expectEqual(error.AccessDenied, errnoToError(-@as(i32, @backingInt(linux.E.PERM))));
    try testing.expectEqual(error.NoSuchDevice, errnoToError(-@as(i32, @backingInt(linux.E.NODEV))));
    try testing.expectEqual(error.NoSuchDevice, errnoToError(-@as(i32, @backingInt(linux.E.NOENT))));
    // The single most common ethtool outcome: a valid request the driver has
    // no implementation for.
    try testing.expectEqual(error.NotSupported, errnoToError(-@as(i32, @backingInt(linux.E.OPNOTSUPP))));
    try testing.expectEqual(error.InvalidRequest, errnoToError(-@as(i32, @backingInt(linux.E.INVAL))));
    try testing.expectEqual(error.Busy, errnoToError(-@as(i32, @backingInt(linux.E.BUSY))));
    try testing.expectEqual(error.SystemResources, errnoToError(-@as(i32, @backingInt(linux.E.NOMEM))));
    try testing.expectEqual(error.Unexpected, errnoToError(0));
    try testing.expectEqual(error.Unexpected, errnoToError(7));
    try testing.expectEqual(error.Unexpected, errnoToError(std.math.minInt(i32)));
}

test "findMcastGroupId on a hand-built nlctrl reply" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    const groups = try codec.nestBegin(gpa, &attrs, CTRL_ATTR_MCAST_GROUPS);
    const one = try codec.nestBegin(gpa, &attrs, 1);
    try codec.appendAttrU32(gpa, &attrs, CTRL_ATTR_MCAST_GRP_ID, 8);
    try codec.appendAttrString(gpa, &attrs, CTRL_ATTR_MCAST_GRP_NAME, uapi.mcast_group.monitor);
    codec.nestEnd(&attrs, one) catch return error.InvalidRequest;
    codec.nestEnd(&attrs, groups) catch return error.InvalidRequest;

    try testing.expectEqual(@as(?u32, 8), try findMcastGroupId(attrs.items, "monitor"));
    try testing.expectEqual(@as(?u32, null), try findMcastGroupId(attrs.items, "nope"));
    try testing.expectEqual(@as(?u32, null), try findMcastGroupId(&.{}, "monitor"));
    try testing.expectError(error.Truncated, findMcastGroupId(&.{ 0x40, 0x00, 0x07, 0x00, 1 }, "monitor"));
}

test "findMcastGroupId: a named group with no id is a bad reply" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    const groups = try codec.nestBegin(gpa, &attrs, CTRL_ATTR_MCAST_GROUPS);
    const one = try codec.nestBegin(gpa, &attrs, 1);
    try codec.appendAttrString(gpa, &attrs, CTRL_ATTR_MCAST_GRP_NAME, "monitor");
    codec.nestEnd(&attrs, one) catch return error.InvalidRequest;
    codec.nestEnd(&attrs, groups) catch return error.InvalidRequest;
    try testing.expectError(error.BadLength, findMcastGroupId(attrs.items, "monitor"));
}

test "parseNotification recovers the command and the device" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try header.append(gpa, &attrs, uapi.RINGS.HEADER, .{ .target = .byIndex(2) });
    try codec.appendAttrU32(gpa, &attrs, uapi.RINGS.RX, 512);

    var n = try parseNotification(gpa, uapi.REPLY.RINGS_NTF, attrs.items);
    defer n.deinit(gpa);
    try testing.expect(n.isNotification());
    try testing.expectEqual(@as(?u32, 2), n.device.?.index);
    // The payload is decodable with the ordinary typed parser.
    const r = try params.parseRings(n.attrs);
    try testing.expectEqual(@as(?u32, 512), r.rx);
}

test "parseNotification on a message with no header nest reports no device" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrU32(gpa, &attrs, 99, 1);
    var n = try parseNotification(gpa, uapi.REPLY.LINKSTATE_GET, attrs.items);
    defer n.deinit(gpa);
    try testing.expect(!n.isNotification()); // a GET reply, not an NTF
    try testing.expect(n.device == null);
}

test "parseNotification: malformed attributes are typed errors" {
    const gpa = testing.allocator;
    try testing.expectError(error.Truncated, parseNotification(gpa, 1, &.{ 0x40, 0x00 }));
}

test "BitsetForm maps onto the header flag" {
    try testing.expect(BitsetForm.compact.compactFlag());
    try testing.expect(!BitsetForm.verbose.compactFlag());
}

// ── C-10 regression: a GET must bind the reply to the request's device ────
// W2-nn (`ethtool` F3): the GET path handed `reply.attrs` straight to the typed
// parser with no check that the echoed header named the device that was
// asked about — correlation rested solely on `Walk`'s `(portid, seq)` match.
// `checkDeviceEcho` is the fix, and it is pure (no socket needed), so it is
// tested directly rather than through a mocked round trip.

fn deviceNamed(index: ?u32, name: []const u8) header.Device {
    var d: header.Device = .{ .index = index };
    @memcpy(d.name_buf[0..name.len], name);
    d.name_len = @intCast(name.len);
    return d;
}

test "checkDeviceEcho accepts a reply that echoes the requested index" {
    try checkDeviceEcho(header.Target.byIndex(3), deviceNamed(3, "eth0"));
}

test "checkDeviceEcho rejects a reply for a different index" {
    try testing.expectError(
        error.UnexpectedDevice,
        checkDeviceEcho(header.Target.byIndex(3), deviceNamed(4, "eth1")),
    );
}

test "checkDeviceEcho rejects a reply with no index when one was requested" {
    try testing.expectError(
        error.UnexpectedDevice,
        checkDeviceEcho(header.Target.byIndex(3), header.Device{}),
    );
}

test "checkDeviceEcho accepts a reply that echoes the requested name" {
    try checkDeviceEcho(header.Target.byName("enp0s31f6"), deviceNamed(2, "enp0s31f6"));
}

test "checkDeviceEcho rejects a reply for a different name" {
    try testing.expectError(
        error.UnexpectedDevice,
        checkDeviceEcho(header.Target.byName("enp0s31f6"), deviceNamed(2, "eth0")),
    );
}

test "checkDeviceEcho rejects a reply with no name when one was requested" {
    try testing.expectError(
        error.UnexpectedDevice,
        checkDeviceEcho(header.Target.byName("enp0s31f6"), header.Device{ .index = 2 }),
    );
}

// ── C-06 regression: the dump/notification loops must not spin forever ─────
// W2-nn (devlink/ethtool/nl80211 F5/F4/F5, campaign C-06): `Walk.next` and
// `EventSocket.waitForNotification` looped on `recvDatagram` with no upper
// bound, so a peer that never sends `NLMSG_DONE` (or never sends a matching
// family message) hangs the caller forever. `walkStep`/`waitForNotificationStep`
// were factored out of the concrete `Ethtool`/`EventSocket` methods precisely so
// a scripted stand-in can drive them here, the same technique the sibling
// `conntrack` module's `ScriptedTransport` uses for `dumpOver`.

/// Hands back the same never-matching datagram forever — the scenario is a
/// peer that keeps talking but never terminates the walk, not one that runs
/// out of things to say.
const MockSock = struct {
    portid: u32,
    datagram: []const u8,

    fn recvDatagram(self: *MockSock) genl.RecvError![]const u8 {
        return self.datagram;
    }
};

const MockEthtool = struct {
    sock: MockSock,
    family_id: u16,

    fn noteErrorMessage(_: *MockEthtool, _: codec.Message) void {}
};

/// One message with `NLM_F_MULTI` set and a type that never matches
/// `family_id`, so `Walk`'s `else` arm (or `waitForNotification`'s family
/// check) skips it and asks for another datagram — forever, absent a budget.
fn nonTerminatingDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, family_id: u16) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, family_id +% 1, codec.NLM_F_MULTI, seq, pid);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

test "Walk.next errors out instead of looping forever on a never-DONE reply" {
    const family_id: u16 = 23;
    const seq: u32 = 5;
    const pid: u32 = 100;
    const dgram = try nonTerminatingDatagram(testing.allocator, pid, seq, family_id);
    defer testing.allocator.free(dgram);

    var cl: MockEthtool = .{ .sock = .{ .portid = pid, .datagram = dgram }, .family_id = family_id };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    var msgs: u32 = 0;
    try testing.expectError(error.TooManyMessages, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
    try testing.expectEqual(max_walk_messages, msgs);
}

test "waitForNotification errors out instead of looping forever on foreign traffic" {
    const family_id: u16 = 23;
    const dgram = try nonTerminatingDatagram(testing.allocator, 0, 0, family_id);
    defer testing.allocator.free(dgram);

    var sock: MockSock = .{ .portid = 0, .datagram = dgram };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    try testing.expectError(
        error.TooManyMessages,
        waitForNotificationStep(&sock, family_id, &it, testing.allocator),
    );
}

/// Notification attribute lists for `fuzzNotification`, laid out the way its
/// draws read them: a `testkit.fuzz` slice seed (u32 length + bytes) and then
/// an eight-octet little-endian word carrying the ethtool command byte.
///
/// ⭐ Built at run time by this module's own encoders rather than quoted as
/// hex: these are netlink TLVs, whose lengths and scalars are HOST byte order,
/// so a hex corpus would be a little-endian one and the counts pinned below
/// would be false on a big-endian target instead of failing there.
///
/// ⛔ The command word is not decoration. `cmd` is the only thing
/// `Notification.isNotification()` reads, and it used to be drawn with
/// `valueRangeAtMost(u8, 0, 255)` — the range minimum, i.e. **0 for every
/// seed**, which is not an ethtool reply command at all.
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

        // A RINGS notification: a device header plus a payload the ordinary
        // typed parser can decode afterwards.
        var rings: std.ArrayList(u8) = .empty;
        try header.append(gpa, &rings, uapi.RINGS.HEADER, .{ .target = .byIndex(2) });
        try codec.appendAttrU32(gpa, &rings, uapi.RINGS.RX, 512);
        self.push(rings.items, uapi.REPLY.RINGS_NTF);
        // The same bytes under a GET reply command: not a notification.
        self.push(rings.items, uapi.REPLY.RINGS_GET);

        // A message with no header nest at all: no device.
        var headerless: std.ArrayList(u8) = .empty;
        try codec.appendAttrU32(gpa, &headerless, 99, 1);
        self.push(headerless.items, uapi.REPLY.LINKSTATE_GET);

        // An nlctrl reply carrying the mcast groups — the other half of the
        // harness, which `findMcastGroupId` walks.
        var groups: std.ArrayList(u8) = .empty;
        {
            const outer = try codec.nestBegin(gpa, &groups, genl.CTRL_ATTR_MCAST_GROUPS);
            for ([_]struct { n: []const u8, id: u32 }{
                .{ .n = "monitor", .id = 17 },
                .{ .n = "other", .id = 18 },
            }, 1..) |g, idx| {
                const one = try codec.nestBegin(gpa, &groups, @intCast(idx));
                try codec.appendAttrString(gpa, &groups, genl.CTRL_ATTR_MCAST_GRP_NAME, g.n);
                try codec.appendAttrU32(gpa, &groups, genl.CTRL_ATTR_MCAST_GRP_ID, g.id);
                try codec.nestEnd(&groups, one);
            }
            try codec.nestEnd(&groups, outer);
        }
        self.push(groups.items, uapi.REPLY.RINGS_NTF);

        // ── the refusals ───────────────────────────────────────────────────
        // A TLV header declaring 0x40 octets over a 2-octet buffer.
        self.push(&[_]u8{ 0x40, 0x00 }, uapi.REPLY.RINGS_NTF);

        return self.entries[0..self.n];
    }
};

const fz = @import("fuzz_test.zig");
const NotificationMark = fz.Marker(enum { notification, other_cmd, refused, group_found, group_none, group_refused });

test "fuzz: notification parsing never crashes" {
    var corpus: Corpus = .{};
    try testing.fuzz({}, fuzzNotificationSmith, .{ .corpus = try corpus.build() });
}

test "fuzz driver: ETHTOOL_FUZZ (notification)" {
    try fz.fuzz_driver.run(fuzzNotification, .{ .prefix = "ETHTOOL_FUZZ", .name = "ethtool-notification" });
}

test "fuzz harness: notification, 500 seeds, reaches every outcome" {
    try NotificationMark.reach(fuzzNotification, "ethtool-notification", 500);
}

fn fuzzNotificationSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzNotification(std.testing.Smith, smith, testing.allocator);
}

fn fuzzNotification(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: Corpus = .{};
    const entries = corpus.build() catch return;
    var raw_buf: [256]u8 = undefined;
    // ⚠ One `src.slice` call, never `src.bytes` followed by a ranged
    // length. `bytes` takes `@min(raw_buf.len, in.len)` octets and the ranged
    // draw then finds fewer than the eight it needs and returns the range
    // MINIMUM, so `len` was 0 for every seed and both `parseNotification` and
    // `findMcastGroupId` were handed an empty attribute list. `cmd` had the
    // same defect and the same cause; it is a full-width `value(u64)` now,
    // carried in the seed.
    //
    // ⛔ And it looked HEALTHIER that way: a notification with no attributes
    // is a legal one, so `parseNotification` SUCCEEDED every round. Measured
    // over the corpus above: **0 of 5 seeds non-empty, 5 of 5
    // "parsed", 0 recognised as notifications and 0 group ids found before; 5
    // of 5 non-empty, 4 parsed, 2 recognised and 1 group id after.**
    const len: usize = fz.drawInput(S, src, &raw_buf, entries);
    const cmd: u8 = if (S == fz.fuzz_driver.Rng and src.value(bool)) uapi.REPLY.RINGS_NTF else @truncate(src.value(u64));
    if (parseNotification(gpa, cmd, raw_buf[0..len])) |n| {
        var v = n;
        if (v.isNotification()) NotificationMark.mark(.notification) else NotificationMark.mark(.other_cmd);
        v.deinit(gpa);
    } else |_| NotificationMark.mark(.refused);
    if (findMcastGroupId(raw_buf[0..len], "monitor")) |g| {
        if (g != null) NotificationMark.mark(.group_found) else NotificationMark.mark(.group_none);
    } else |_| NotificationMark.mark(.group_refused);
}

test "corpus: every notification seed reaches both parsers, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. `nonempty` is the reach claim and the only
    // check that catches a seed grown past the harness's buffer, which
    // `Smith.slice` reads back as the EMPTY one, silently. The second number
    // is what the first cannot say: an empty attribute list is a legal reply
    // here — this file has a test called "empty bitset decodes to an empty
    // set, not an error" — so "parsed" alone counts a harness that walks
    // nothing as a complete success.
    //
    // `notifications` is the number that proves the command byte arrived: it
    // is false for `cmd == 0`, which is what the collapsed draw produced.
    var corpus: Corpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var notifications: usize = 0;
    var groups: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw_buf: [256]u8 = undefined;
        const len: usize = smith.slice(&raw_buf);
        const cmd: u8 = @truncate(smith.value(u64));
        if (len != 0) nonempty += 1;
        if (parseNotification(testing.allocator, cmd, raw_buf[0..len])) |n| {
            parsed += 1;
            var v = n;
            if (v.isNotification()) notifications += 1;
            v.deinit(testing.allocator);
        } else |_| {}
        if (findMcastGroupId(raw_buf[0..len], "monitor")) |g| {
            if (g != null) groups += 1;
        } else |_| {}
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(@as(usize, 4), parsed);
    try testing.expectEqual(@as(usize, 2), notifications);
    try testing.expectEqual(@as(usize, 1), groups);
}

// W2 re-audit (`ethtool` F6): the C-10 check was wired into
// `exchangeGet` only. Every SET (`exchangeAck`, `featuresSetResult`) and the
// one GET that collects its own reply (`moduleEeprom`) accepted a reply naming
// a different device — and a `*_SET_REPLY` is precisely the message a caller
// reads to decide whether the change stuck. `checkDeviceEcho` is unit-tested
// above; what needs a guard is *which paths reach it*, so this test counts
// them in the module's own source, the same idiom as the request-frame test.
test "every path that collects a reply also binds it to the requested device" {
    const src = @embedFile("client.zig");
    const banner = "\n// ── tests ──";
    const code = src[0 .. std.mem.find(u8, src, banner) orelse return error.TestBannerMoved];
    try testing.expectEqual(
        countOccurrences(code, "cl.collect(seq)"),
        countOccurrences(code, "cl.checkReplyEcho("),
    );
}

test "a reply body with no header nest cannot pass the device binding" {
    const gpa = testing.allocator;
    var cl: Ethtool = undefined;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrU32(gpa, &attrs, uapi.RINGS.RX, 512);
    try testing.expectError(
        error.MalformedReply,
        cl.checkReplyEcho(attrs.items, uapi.RINGS.HEADER, .byIndex(2)),
    );

    // …and one that names another device is refused, not silently accepted.
    attrs.clearRetainingCapacity();
    try header.append(gpa, &attrs, uapi.RINGS.HEADER, .{ .target = .byIndex(7) });
    try testing.expectError(
        error.UnexpectedDevice,
        cl.checkReplyEcho(attrs.items, uapi.RINGS.HEADER, .byIndex(2)),
    );
}

// ── mutation 2026-11-27 (whole-module run) ─────────────────────────────────

/// A scripted peer: `recvDatagram` hands out the datagrams in order, then fails.
const ScriptSock = struct {
    portid: u32,
    dgrams: []const []const u8,
    next: usize = 0,
    recvs: u32 = 0,

    fn recvDatagram(self: *ScriptSock) genl.RecvError![]const u8 {
        self.recvs += 1;
        if (self.next >= self.dgrams.len) return error.RecvFailed;
        defer self.next += 1;
        return self.dgrams[self.next];
    }
};

const ScriptEthtool = struct {
    sock: ScriptSock,
    family_id: u16,
    noted: u32 = 0,

    fn noteErrorMessage(self: *ScriptEthtool, _: codec.Message) void {
        self.noted += 1;
    }
};

fn appendMsg(list: *std.ArrayList(u8), msg_type: u16, seq: u32, pid: u32, payload: []const u8) !void {
    const h = try codec.appendHeader(testing.allocator, list, msg_type, 0, seq, pid);
    try codec.appendPadded(testing.allocator, list, payload);
    codec.finishHeader(list, h);
}

test "mutation 2026-11-27: walkStep skips foreign pid and seq, and a finished walk never reads again" {
    const gpa = testing.allocator;
    const family: u16 = 23;
    const pid: u32 = 100;
    const seq: u32 = 5;
    var d1: std.ArrayList(u8) = .empty;
    defer d1.deinit(gpa);
    try appendMsg(&d1, family, seq, 999, &.{ 1, 1, 0, 0 }); // foreign pid, cmd 1
    try appendMsg(&d1, family, seq + 1, pid, &.{ 2, 1, 0, 0 }); // foreign seq, cmd 2
    try appendMsg(&d1, codec.NLMSG_NOOP, seq, pid, &.{});
    try appendMsg(&d1, family, seq, pid, &.{ 5, 1, 0, 0 }); // ours, cmd 5
    try appendMsg(&d1, codec.NLMSG_DONE, seq, pid, &.{ 0, 0, 0, 0 });

    var cl: ScriptEthtool = .{ .sock = .{ .portid = pid, .dgrams = &[_][]const u8{d1.items} }, .family_id = family };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    var msgs: u32 = 0;
    const first = (try walkStep(&cl, seq, &it, &finished, &interrupted, &msgs)).?;
    try testing.expectEqual(@as(u8, 5), first.cmd);
    try testing.expect((try walkStep(&cl, seq, &it, &finished, &interrupted, &msgs)) == null);
    try testing.expect(finished);
    // finished is final: no further read, however often it is asked
    try testing.expect((try walkStep(&cl, seq, &it, &finished, &interrupted, &msgs)) == null);
    try testing.expectEqual(@as(u32, 1), cl.sock.recvs);
}

test "mutation 2026-11-27: walkStep: an ACK ends the walk, an errno is noted and mapped, an overrun is SystemResources" {
    const gpa = testing.allocator;
    const family: u16 = 23;
    const pid: u32 = 100;
    const seq: u32 = 5;
    var ack_payload: [20]u8 = @splat(0); // error 0 + the echoed header
    var ack: std.ArrayList(u8) = .empty;
    defer ack.deinit(gpa);
    try appendMsg(&ack, codec.NLMSG_ERROR, seq, pid, &ack_payload);
    {
        var cl: ScriptEthtool = .{ .sock = .{ .portid = pid, .dgrams = &[_][]const u8{ack.items} }, .family_id = family };
        var it: codec.MessageIterator = .{ .buf = &.{} };
        var finished = false;
        var interrupted = false;
        var msgs: u32 = 0;
        try testing.expect((try walkStep(&cl, seq, &it, &finished, &interrupted, &msgs)) == null);
        try testing.expect((try walkStep(&cl, seq, &it, &finished, &interrupted, &msgs)) == null);
        try testing.expectEqual(@as(u32, 1), cl.sock.recvs);
        try testing.expectEqual(@as(u32, 0), cl.noted);
    }
    // -EPERM
    std.mem.writeInt(i32, ack_payload[0..4], -@as(i32, @intCast(@backingInt(linux.E.PERM))), builtin.cpu.arch.endian());
    var err: std.ArrayList(u8) = .empty;
    defer err.deinit(gpa);
    try appendMsg(&err, codec.NLMSG_ERROR, seq, pid, &ack_payload);
    {
        var cl: ScriptEthtool = .{ .sock = .{ .portid = pid, .dgrams = &[_][]const u8{err.items} }, .family_id = family };
        var it: codec.MessageIterator = .{ .buf = &.{} };
        var finished = false;
        var interrupted = false;
        var msgs: u32 = 0;
        try testing.expectError(error.AccessDenied, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
        try testing.expectEqual(@as(u32, 1), cl.noted);
    }
    var over: std.ArrayList(u8) = .empty;
    defer over.deinit(gpa);
    try appendMsg(&over, codec.NLMSG_OVERRUN, seq, pid, &.{});
    {
        var cl: ScriptEthtool = .{ .sock = .{ .portid = pid, .dgrams = &[_][]const u8{over.items} }, .family_id = family };
        var it: codec.MessageIterator = .{ .buf = &.{} };
        var finished = false;
        var interrupted = false;
        var msgs: u32 = 0;
        try testing.expectError(error.SystemResources, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
    }
}

/// Counts reads and always answers with the same foreign datagram.
const CountSock = struct {
    datagram: []const u8,
    recvs: u32 = 0,

    fn recvDatagram(self: *CountSock) genl.RecvError![]const u8 {
        self.recvs += 1;
        return self.datagram;
    }
};

test "mutation 2026-11-27: waitForNotification reads exactly max_walk_messages foreign datagrams before it gives up" {
    const gpa = testing.allocator;
    const dgram = try nonTerminatingDatagram(gpa, 100, 5, 23);
    defer gpa.free(dgram);
    var sock: CountSock = .{ .datagram = dgram };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    try testing.expectError(error.TooManyMessages, waitForNotificationStep(&sock, 23, &it, gpa));
    try testing.expectEqual(max_walk_messages, sock.recvs);
}

test "mutation 2026-11-27: errnoToError maps every errno of its table and only those" {
    const E = linux.E;
    const cases = .{
        .{ E.PERM, error.AccessDenied },
        .{ E.ACCES, error.AccessDenied },
        .{ E.NODEV, error.NoSuchDevice },
        .{ E.NXIO, error.NoSuchDevice },
        .{ E.NOENT, error.NoSuchDevice },
        .{ E.OPNOTSUPP, error.NotSupported },
        .{ E.INVAL, error.InvalidRequest },
        .{ E.MSGSIZE, error.InvalidRequest },
        .{ E.BUSY, error.Busy },
        .{ E.AGAIN, error.Busy },
        .{ E.NOBUFS, error.SystemResources },
        .{ E.NOMEM, error.SystemResources },
        .{ E.XDEV, error.Unexpected },
    };
    inline for (cases) |c| {
        const code: i32 = -@as(i32, @intCast(@backingInt(c[0])));
        try testing.expect(errnoToError(code) == c[1]);
    }
    try testing.expect(errnoToError(0) == error.Unexpected);
    try testing.expect(errnoToError(5) == error.Unexpected);
    try testing.expect(errnoToError(std.math.minInt(i32)) == error.Unexpected);
}

test "mutation 2026-11-27: the error folds keep every kind apart" {
    try testing.expect(mapResolve(error.GroupNotFound) == error.GroupNotFound);
    try testing.expect(mapResolve(error.FamilyNotFound) == error.NoSuchDevice);
    try testing.expect(mapResolve(error.OutOfMemory) == error.OutOfMemory);
    try testing.expect(mapResolve(error.SendFailed) == error.SendFailed);
    try testing.expect(mapResolve(error.RecvFailed) == error.RecvFailed);
    try testing.expect(mapResolve(error.MalformedReply) == error.MalformedReply);
    try testing.expect(mapResolve(error.TooManyMessages) == error.MalformedReply);
    try testing.expect(mapResolve(error.AccessDenied) == error.AccessDenied);
    try testing.expect(mapResolve(error.SystemResources) == error.SystemResources);
    try testing.expect(mapResolve(error.Unexpected) == error.Unexpected);

    try testing.expect(recvErr(error.OutOfMemory) == error.OutOfMemory);
    try testing.expect(recvErr(error.MalformedReply) == error.MalformedReply);
    try testing.expect(recvErr(error.SystemResources) == error.SystemResources);
    try testing.expect(recvErr(error.RecvFailed) == error.RecvFailed);

    try testing.expect(mapParse(error.OutOfMemory) == error.OutOfMemory);
    try testing.expect(mapParse(error.Truncated) == error.MalformedReply);
    try testing.expect(mapParse(error.BadLength) == error.MalformedReply);
}

fn openLive() !Ethtool {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    return Ethtool.open(testing.allocator) catch return error.SkipZigTest;
}

test "mutation 2026-11-27: noteErrorMessage keeps the kernel's sentence, truncated to the buffer, and clears a stale one" {
    const gpa = testing.allocator;
    var cl = try openLive();
    defer cl.close();
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(gpa);

    // a message without extended-ACK TLVs leaves no sentence, even after a stale one
    cl.sock.ext_ack_len = 7;
    const zeros: [20]u8 = @splat(0);
    var plain: codec.Message = .{ .type = codec.NLMSG_ERROR, .flags = 0, .seq = 1, .pid = 0, .payload = &zeros };
    cl.noteErrorMessage(plain);
    try testing.expect(cl.lastErrorMessage() == null);

    // with the TLVs: the sentence is kept
    try payload.appendSlice(gpa, &zeros);
    try codec.appendAttrString(gpa, &payload, codec.NLMSGERR_ATTR.MSG, "no device matches name");
    plain = .{ .type = codec.NLMSG_ERROR, .flags = codec.NLM_F_ACK_TLVS | codec.NLM_F_CAPPED, .seq = 1, .pid = 0, .payload = payload.items };
    cl.noteErrorMessage(plain);
    try testing.expectEqualStrings("no device matches name", cl.lastErrorMessage().?);

    // a sentence longer than the buffer is cut to it, not overrun
    payload.clearRetainingCapacity();
    try payload.appendSlice(gpa, &zeros);
    const long = try gpa.alloc(u8, max_error_message + 40);
    defer gpa.free(long);
    @memset(long, 'x');
    try codec.appendAttrString(gpa, &payload, codec.NLMSGERR_ATTR.MSG, long);
    plain.payload = payload.items;
    cl.noteErrorMessage(plain);
    try testing.expectEqual(max_error_message, cl.lastErrorMessage().?.len);
}

test "mutation 2026-11-27: exchangeGet refuses a reply that names another device" {
    var cl = try openLive();
    defer cl.close();
    const gpa = cl.allocator();
    // a control first: the same request, bound to the right device, is answered
    const seq0 = cl.sock.nextSeq();
    const msg0 = try link.buildLinkState(gpa, cl.family_id, seq0, header.Target.byName("lo"));
    var ok = cl.exchangeGet(msg0, seq0, uapi.LINKSTATE.HEADER, header.Target.byName("lo")) catch |e| switch (e) {
        error.NotSupported, error.AccessDenied, error.NoSuchDevice => return error.SkipZigTest,
        else => return e,
    };
    ok.deinit(gpa);
    // the reply names `lo`; the caller asked about another device
    const seq = cl.sock.nextSeq();
    const msg = try link.buildLinkState(gpa, cl.family_id, seq, header.Target.byName("lo"));
    var bad = cl.exchangeGet(msg, seq, uapi.LINKSTATE.HEADER, header.Target.byName("nosuch0")) catch |e| switch (e) {
        error.UnexpectedDevice => return,
        else => return e,
    };
    bad.deinit(gpa);
    return error.TestUnexpectedResult;
}

test "mutation 2026-11-27: a request starts without the previous rejection's sentence" {
    var cl = try openLive();
    defer cl.close();
    try testing.expectError(error.NoSuchDevice, cl.linkState(header.Target.byName("nosuch0")));
    if (cl.lastErrorMessage() == null) return error.SkipZigTest; // this kernel attached no sentence
    _ = cl.linkState(header.Target.byName("lo")) catch return error.SkipZigTest;
    try testing.expect(cl.lastErrorMessage() == null);
}

test "mutation 2026-11-27: the all-device dump returns what was dumped, with its attributes" {
    var cl = try openLive();
    defer cl.close();
    const states = cl.linkStateAll() catch |e| switch (e) {
        error.NotSupported, error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer testing.allocator.free(states);
    // `lo` exists in every network namespace and answers LINKSTATE_GET
    var seen_lo = false;
    for (states) |st| {
        if (std.mem.eql(u8, st.device.name(), "lo")) seen_lo = true;
    }
    try testing.expect(seen_lo);
}

test "mutation 2026-11-27: raw: a dump asked by flag, a dump asked by extra_flags, and a single request with its attributes" {
    const gpa = testing.allocator;
    var cl = try openLive();
    defer cl.close();
    var all: std.ArrayList(u8) = .empty;
    defer all.deinit(gpa);
    try header.appendGlobal(gpa, &all, uapi.LINKSTATE.HEADER, 0);
    const dump_reqs = [_]Ethtool.RawRequest{
        .{ .cmd = uapi.MSG.LINKSTATE_GET, .attrs = all.items, .dump = true },
        .{ .cmd = uapi.MSG.LINKSTATE_GET, .attrs = all.items, .extra_flags = codec.NLM_F_DUMP },
    };
    for (dump_reqs) |req| {
        const replies = cl.raw(req) catch |e| switch (e) {
            error.NotSupported, error.AccessDenied => return error.SkipZigTest,
            else => return e,
        };
        defer Ethtool.freeRawReplies(gpa, replies);
        try testing.expect(replies.len >= 1);
        try testing.expectEqual(uapi.REPLY.LINKSTATE_GET, replies[0].cmd);
    }
    var one: std.ArrayList(u8) = .empty;
    defer one.deinit(gpa);
    try header.append(gpa, &one, uapi.LINKSTATE.HEADER, .{ .target = header.Target.byName("lo") });
    const replies = cl.raw(.{ .cmd = uapi.MSG.LINKSTATE_GET, .attrs = one.items }) catch |e| switch (e) {
        error.NotSupported, error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer Ethtool.freeRawReplies(gpa, replies);
    try testing.expectEqual(@as(usize, 1), replies.len);
    const d = (try header.parseLeading(replies[0].attrs)).?;
    try testing.expectEqualStrings("lo", d.name());
}

test "mutation 2026-11-27: collect keeps the first message of a multi-message reply and leaks no other" {
    const gpa = testing.allocator;
    var cl = try openLive();
    defer cl.close();
    const seq = cl.sock.nextSeq();
    var msg: std.ArrayList(u8) = .empty;
    errdefer msg.deinit(gpa);
    const h = try header.beginRequest(gpa, &msg, .{ .family_id = cl.family_id, .cmd = uapi.MSG.LINKSTATE_GET, .seq = seq, .extra_flags = codec.NLM_F_DUMP });
    try header.appendGlobal(gpa, &msg, uapi.LINKSTATE.HEADER, 0);
    try cl.sendBuilt(try header.finishRequest(gpa, &msg, h));
    // environment note: with a single ethtool-capable device in the namespace the dump holds one
    // message and the drain branch is not entered; with two or more (e.g. `gre0`/`gretap0` next
    // to `lo`) it is, and a lost `found != null` guard leaks the first copy.
    var reply = (cl.collect(seq) catch |e| switch (e) {
        error.NotSupported, error.AccessDenied => return error.SkipZigTest,
        else => return e,
    }) orelse return error.SkipZigTest;
    defer reply.deinit(gpa);
    try testing.expectEqual(uapi.REPLY.LINKSTATE_GET, reply.cmd);
}

test "mutation 2026-11-27: joining a multicast group that does not exist is InvalidRequest" {
    var cl = try openLive();
    defer cl.close();
    var ev = EventSocket.openWith(&cl, &.{}) catch return error.SkipZigTest;
    defer ev.close();
    try testing.expectError(error.InvalidRequest, ev.joinGroup(0));
    try testing.expectError(error.InvalidRequest, ev.joinGroup(0x7fff_ffff));
}

test "mutation 2026-11-27: an unprivileged SET is answered AccessDenied, and a SOPASS never stays in the receive buffer" {
    var cl = try openLive();
    defer cl.close();
    // the ACK-only path: the request must really be sent, or this would wait for ever
    cl.setPause(header.Target.byName("lo"), .{ .rx = true }) catch |e| switch (e) {
        error.AccessDenied => {},
        else => return error.SkipZigTest, // privileged here, or no such operation
    };
    // the secret path: the kernel's error reply echoes the request, SOPASS included, into the
    // receive buffer, and `setWol` zeroes that buffer before it returns
    const secret = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x12, 0x34 };
    cl.setWol(header.Target.byName("lo"), .{ .sopass = secret }) catch |e| switch (e) {
        error.AccessDenied => {
            try testing.expect(std.mem.find(u8, cl.sock.buf, &secret) == null);
            return;
        },
        else => return error.SkipZigTest,
    };
}

test "a dump the kernel marks interrupted, or ends with an errno, is not returned as complete" {
    const gpa = testing.allocator;
    const pid: u32 = 9;
    const seq: u32 = 3;
    const family: u16 = 0x17;
    const nomem = -@as(i32, @backingInt(linux.E.NOMEM));
    const cases = [_]struct { flags: u16, done_flags: u16, done: i32, want: ?RequestError }{
        .{ .flags = codec.NLM_F_DUMP_INTR, .done_flags = 0, .done = 0, .want = error.InconsistentDump },
        .{ .flags = 0, .done_flags = codec.NLM_F_DUMP_INTR, .done = 0, .want = error.InconsistentDump },
        .{ .flags = 0, .done_flags = 0, .done = nomem, .want = error.SystemResources },
        // The errno wins over the flag.
        .{ .flags = codec.NLM_F_DUMP_INTR, .done_flags = 0, .done = nomem, .want = error.SystemResources },
        .{ .flags = 0, .done_flags = 0, .done = 0, .want = null },
    };
    for (cases) |c| {
        var d: std.ArrayList(u8) = .empty;
        defer d.deinit(gpa);
        const hdr = try codec.appendHeader(gpa, &d, family, codec.NLM_F_MULTI | c.flags, seq, pid);
        try d.appendSlice(gpa, &.{ 1, 1, 0, 0 });
        codec.finishHeader(&d, hdr);
        const term = try codec.appendHeader(gpa, &d, codec.NLMSG_DONE, codec.NLM_F_MULTI | c.done_flags, seq, pid);
        var word: [4]u8 = undefined;
        std.mem.writeInt(i32, &word, c.done, @import("builtin").cpu.arch.endian());
        try d.appendSlice(gpa, &word);
        codec.finishHeader(&d, term);

        var cl: ScriptEthtool = .{ .sock = .{ .portid = pid, .dgrams = &[_][]const u8{d.items} }, .family_id = family };
        var it: codec.MessageIterator = .{ .buf = &.{} };
        var finished = false;
        var interrupted = false;
        var msgs: u32 = 0;
        var records: u32 = 0;
        const result: ?RequestError = while (walkStep(&cl, seq, &it, &finished, &interrupted, &msgs)) |m| {
            if (m == null) break null;
            records += 1;
        } else |err| err;
        try testing.expectEqual(c.want, result);
        // A record flagged interrupted is not handed to the caller.
        if (c.flags == 0) try testing.expectEqual(@as(u32, 1), records) else try testing.expectEqual(@as(u32, 0), records);
    }
}

test "a dump given up part way does not make the next one Busy" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    // nlctrl stands in for the family: it always exists, needs no privilege and
    // its dump takes more than one receive.
    const sock = genl.Socket.open(testing.allocator) catch return error.SkipZigTest;
    var cl: Ethtool = .{ .sock = sock, .family_id = 0x10 };
    defer cl.close();

    const msg = try genl.buildListFamiliesRequest(testing.allocator, cl.sock.nextSeq());
    defer testing.allocator.free(msg);
    try cl.sock.send(msg); // and never read: the kernel's dump stays running

    const replies = try cl.raw(.{ .cmd = 3, .version = 1, .dump = true });
    defer Ethtool.freeRawReplies(testing.allocator, replies);
    try testing.expect(replies.len > 1);
}

test "raw refuses attributes the netlink length field cannot count" {
    const sock = genl.Socket.open(testing.allocator) catch return error.SkipZigTest;
    var cl: Ethtool = .{ .sock = sock, .family_id = 0x10 };
    defer cl.close();
    // The length is checked before a byte of the slice is read.
    var byte: [1]u8 = .{0};
    const huge = @as([*]u8, &byte)[0 .. max_raw_attrs + 1];
    try testing.expectError(error.InvalidRequest, cl.raw(.{ .cmd = 3, .attrs = huge }));
}

test "a walk that saw an interrupted message yields no later record" {
    const gpa = testing.allocator;
    const family: u16 = 0x19;
    const seq: u32 = 5;
    const pid: u32 = 100;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, family, codec.NLM_F_MULTI | codec.NLM_F_DUMP_INTR, seq, pid);
    try list.appendSlice(gpa, &.{ 1, 1, 0, 0 });
    codec.finishHeader(&list, hdr);
    // the kernel marks only what it wrote after noticing; this one is not marked
    const clean = try codec.appendHeader(gpa, &list, family, codec.NLM_F_MULTI, seq, pid);
    try list.appendSlice(gpa, &.{ 1, 1, 0, 0 });
    codec.finishHeader(&list, clean);
    const done = try codec.appendHeader(gpa, &list, codec.NLMSG_DONE, codec.NLM_F_MULTI, seq, pid);
    try list.appendSlice(gpa, &.{ 0, 0, 0, 0 });
    codec.finishHeader(&list, done);

    var cl: MockEthtool = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = family };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    var msgs: u32 = 0;
    try testing.expectError(error.InconsistentDump, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
}
