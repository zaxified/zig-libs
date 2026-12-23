// SPDX-License-Identifier: MIT
//! The devlink client: one `NETLINK_GENERIC` socket plus the resolved
//! `devlink` family id, the typed commands built on it, and a separate
//! **event socket** for the family's single `config` multicast group.
//!
//! ## The blocking seam
//!
//! Command methods (`devices`, `ports`, `readRegion`, `setParam`, …) are
//! ordinary blocking request/reply calls: they send one message and read until
//! the kernel's ACK or `NLMSG_DONE`.
//!
//! Notifications are different, and this module refuses to hide that.
//! **`EventSocket` has exactly one blocking call — `waitForNotification`** —
//! and it does one `recvmsg` per DRAINED buffer. ⚠ Not necessarily one per
//! call: a datagram carrying only non-devlink messages is skipped and the
//! next one is fetched, so a call can block more than once (audit
//! 2026-09-02, correcting "exactly one `recvmsg`"). The seam discipline is
//! unchanged — a caller who wants a bounded wait polls `fd()` — but the
//! sentence used to promise something the loop does not. There is no
//! timer thread, no deadline and no event loop here: a caller that wants a
//! bounded wait polls `fd()` itself and only calls `waitForNotification` once
//! the fd is readable. That is the same seam discipline the sibling `ethtool`
//! (`EventSocket.waitForNotification`), `nl80211` (`waitForEvent`), `netconf`
//! (`Client.pumpOnce`) and `ebpf` (ring-buffer consumer) modules use, and for
//! the same reason — threading policy belongs to the application, not to a
//! protocol library.
//!
//! ## Dumps do not filter
//!
//! devlink's dump handlers walk every registered instance; the handle a
//! caller passes to `ports`/`params`/`regions`/`healthReporters` is applied
//! **client-side** after the dump, not sent to the kernel. That is what the
//! `devlink` binary does too, and it is why those methods take an *optional*
//! handle: passing null costs nothing extra.
//!
//! The single-object forms (`port`, `param`, `region`, `healthReporter`,
//! `info`, `eswitch`) are real `doit` requests and do reach the kernel with
//! the handle.
//!
//! ## Extended ACKs
//!
//! The shared transport enables `NETLINK_EXT_ACK`, so a rejection carries the
//! kernel's own sentence. `lastErrorMessage` returns it, out of the transport's
//! own buffer — this module keeps no second copy.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const netlink = @import("netlink");
const codec = netlink.codec;
const genl = @import("genetlink");
// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");

const uapi = @import("uapi.zig");
const handle_mod = @import("handle.zig");
const dev_mod = @import("dev.zig");
const port_mod = @import("port.zig");
const param_mod = @import("param.zig");
const resource_mod = @import("resource.zig");
const region_mod = @import("region.zig");
const health_mod = @import("health.zig");
const eswitch_mod = @import("eswitch.zig");
const reload_mod = @import("reload.zig");
const request = @import("request.zig");

/// `NETLINK_ADD_MEMBERSHIP` / `NETLINK_DROP_MEMBERSHIP` (linux/netlink.h).
pub const NETLINK_ADD_MEMBERSHIP: u32 = 1;
pub const NETLINK_DROP_MEMBERSHIP: u32 = 2;

pub const RequestError = error{
    OutOfMemory,
    SendFailed,
    RecvFailed,
    /// A reply failed wire-format validation (bounds/length checks), or a
    /// nested list exceeded this module's depth/size bounds.
    MalformedReply,
    /// The command needs a capability this process does not have. Every
    /// devlink write wants **CAP_NET_ADMIN**, and so do a few reads —
    /// `ESWITCH_GET` and `REGION_READ` among them.
    AccessDenied,
    /// The kernel rejected the request's contents, or this module built one it
    /// knows the kernel would reject. Check `lastErrorMessage`.
    InvalidRequest,
    /// No devlink instance with that handle, or no such port / region /
    /// parameter / reporter on it.
    NoSuchDevice,
    /// The driver does not implement this operation — the usual answer from a
    /// device that registers a devlink instance but few of its objects.
    NotSupported,
    Busy,
    SystemResources,
    Unexpected,
    /// **W2 audit finding, campaign C-06 (`devlink` F5)**: `Walk.next`
    /// exceeded `max_walk_messages` without reaching `NLMSG_DONE`/an ACK/a
    /// family message — a kernel bug or a socket fed by something other
    /// than the kernel would otherwise spin the caller (and every dump
    /// collector built on `Walk`: `devices`/`ports`/`params`/`regions`/
    /// `healthReporters`) forever.
    TooManyMessages,
    /// The kernel marked the dump `NLM_F_DUMP_INTR`: its tables changed while it
    /// was walking them, so what it sent may miss or repeat objects. Ask again.
    InconsistentDump,
    /// **W2 audit finding, campaign C-10 (`devlink` F4)**: a single-object
    /// (`doit`) reply's echoed handle does not name the object that was
    /// asked about. Correlation used to rest solely on `Walk`'s `(portid,
    /// seq)` match.
    UnexpectedHandle,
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
        // ENOENT from a devlink command means "no such object"; from nlctrl it
        // means "no such family", which `genl.resolveFamily` handles.
        @backingInt(linux.E.NOENT) => error.NoSuchDevice,
        @backingInt(linux.E.OPNOTSUPP) => error.NotSupported,
        @backingInt(linux.E.INVAL), @backingInt(linux.E.MSGSIZE) => error.InvalidRequest,
        @backingInt(linux.E.BUSY), @backingInt(linux.E.AGAIN) => error.Busy,
        @backingInt(linux.E.NOBUFS), @backingInt(linux.E.NOMEM) => error.SystemResources,
        else => error.Unexpected,
    };
}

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

// ── the command socket ─────────────────────────────────────────────────────

/// devlink control client. One instance per thread/loop; no shared state.
pub const Devlink = Client(genl.Socket);

/// `Devlink`'s body over any transport shaped like `genl.Socket` for what a
/// method touches (`gpa`, `portid`, `ext_ack_buf`/`ext_ack_len`, `nextSeq`,
/// `send`, `recvDatagram`, ...). Not public: the one instance is `Devlink`; a
/// test instantiates it over a socket that replays scripted replies, so the
/// reply checks of every command method run offline (mutation 2026-11-28:
/// seven of them were reachable only through a kernel with a devlink port).
fn Client(comptime Sock: type) type {
    return struct {
        const Self = @This();
        const Walk = WalkOf(Self);

        sock: Sock,
        /// The dynamically resolved `devlink` message-type id (0x19 on the
        /// development machine — never hardcode it).
        family_id: u16,

        /// Open a `NETLINK_GENERIC` socket and resolve the devlink family.
        /// `error.FamilyNotFound` means a kernel built without `CONFIG_NET_DEVLINK`
        /// — which is rare; a kernel *with* it registers the family even when no
        /// driver has created an instance, and answers every dump empty.
        pub fn open(gpa: std.mem.Allocator) OpenError!Self {
            var sock = try Sock.open(gpa);
            errdefer sock.close();
            const family_id = try sock.resolveFamily(uapi.family_name);
            return .{ .sock = sock, .family_id = family_id };
        }

        pub fn close(cl: *Self) void {
            cl.sock.close();
            cl.* = undefined;
        }

        pub fn allocator(cl: *Self) std.mem.Allocator {
            return cl.sock.gpa;
        }

        /// The kernel's own explanation of the most recent rejection
        /// (`NLMSGERR_ATTR_MSG`), or null when it attached none. Valid until the
        /// next request on this client. The buffer belongs to the shared netlink
        /// transport; this module keeps no copy of its own.
        pub fn lastErrorMessage(cl: *const Self) ?[]const u8 {
            const s = cl.sock.lastErrorMessage();
            return if (s.len == 0) null else s;
        }

        // ── devices ────────────────────────────────────────────────────────────

        /// `DEVLINK_CMD_GET` (dump) — every registered devlink instance.
        /// Unprivileged. **An empty slice is the normal answer** on a machine
        /// without a SmartNIC or switch ASIC. Free with `gpa.free`.
        pub fn devices(cl: *Self) RequestError![]dev_mod.Device {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(dev_mod.buildDevices(gpa, cl.family_id, seq));

            var out: std.ArrayList(dev_mod.Device) = .empty;
            errdefer out.deinit(gpa);
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                const d = dev_mod.parseDevice(m.attrs) catch return error.MalformedReply;
                if (!d.handle.isComplete()) continue;
                try out.append(gpa, d);
            }
            return out.toOwnedSlice(gpa);
        }

        /// `DEVLINK_CMD_INFO_GET` for one device — driver name, serial numbers and
        /// the fixed/running/stored firmware versions. Unprivileged. Free with
        /// `Info.deinit`.
        pub fn info(cl: *Self, h: handle_mod.Handle) RequestError!dev_mod.Info {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(dev_mod.buildInfo(gpa, cl.family_id, seq, h));
            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            var out = dev_mod.parseInfo(gpa, reply.attrs) catch |e| return mapParse(e);
            errdefer out.deinit(gpa);
            try checkHandleEcho(h, out.handle);
            return out;
        }

        // ── ports ──────────────────────────────────────────────────────────────

        /// `DEVLINK_CMD_PORT_GET` (dump). Unprivileged. `filter` selects one
        /// device's ports **client-side** — see the note at the top of this file.
        /// Free with `gpa.free`.
        pub fn ports(cl: *Self, filter: ?handle_mod.Handle) RequestError![]port_mod.Port {
            const gpa = cl.allocator();
            if (filter) |h| try validate(h);
            const seq = cl.startRequest();
            try cl.sendBuilt(port_mod.buildPorts(gpa, cl.family_id, seq));

            var out: std.ArrayList(port_mod.Port) = .empty;
            errdefer out.deinit(gpa);
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                const p = port_mod.parse(m.attrs) catch return error.MalformedReply;
                if (!p.handle.isComplete()) continue;
                if (filter) |h| {
                    if (!p.handle.eql(h)) continue;
                }
                try out.append(gpa, p);
            }
            return out.toOwnedSlice(gpa);
        }

        /// `DEVLINK_CMD_PORT_GET` for one port. Unprivileged.
        pub fn port(cl: *Self, p: handle_mod.PortHandle) RequestError!port_mod.Port {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(port_mod.buildPort(gpa, cl.family_id, seq, p));

            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            const out = port_mod.parse(reply.attrs) catch return error.MalformedReply;
            try checkPortHandleEcho(p, out.handle, out.index);
            return out;
        }

        /// `DEVLINK_CMD_PORT_SET` — change a port's type. Needs **CAP_NET_ADMIN**.
        pub fn setPortType(
            cl: *Self,
            p: handle_mod.PortHandle,
            t: uapi.PortType,
        ) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, port_mod.buildSetPortType(cl.allocator(), cl.family_id, seq, p, t));
        }

        /// `DEVLINK_CMD_PORT_SPLIT` — split a port into `count` lanes. Needs
        /// **CAP_NET_ADMIN**, and only works on a port with `splittable` set.
        pub fn splitPort(cl: *Self, p: handle_mod.PortHandle, count: u32) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, port_mod.buildSplitPort(cl.allocator(), cl.family_id, seq, p, count));
        }

        /// `DEVLINK_CMD_PORT_UNSPLIT` — undo a split. Needs **CAP_NET_ADMIN**.
        pub fn unsplitPort(cl: *Self, p: handle_mod.PortHandle) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, port_mod.buildUnsplitPort(cl.allocator(), cl.family_id, seq, p));
        }

        /// `DEVLINK_CMD_PORT_SET` with a function nest — change a subfunction's or VF's hardware address, state,
        /// capabilities or IO event queues. Needs **CAP_NET_ADMIN**.
        pub fn setPortFunction(cl: *Self, p: handle_mod.PortHandle, f: port_mod.FunctionSet) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, port_mod.buildSetPortFunction(cl.allocator(), cl.family_id, seq, p, f));
        }

        /// `DEVLINK_CMD_PORT_NEW` — create a subfunction port; returns it as the kernel reports it. Needs
        /// **CAP_NET_ADMIN** and a driver that supports subfunctions.
        pub fn newPort(cl: *Self, h: handle_mod.Handle, n: port_mod.NewPort) RequestError!port_mod.Port {
            const gpa = cl.allocator();
            try validate(h);
            const seq = cl.startRequest();
            try cl.sendBuilt(port_mod.buildNewPort(gpa, cl.family_id, seq, h, n));
            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            const out = port_mod.parse(reply.attrs) catch return error.MalformedReply;
            try checkHandleEcho(h, out.handle);
            return out;
        }

        /// `DEVLINK_CMD_PORT_DEL` — delete a subfunction port (inactive and detached). Needs **CAP_NET_ADMIN**.
        pub fn delPort(cl: *Self, p: handle_mod.PortHandle) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, port_mod.buildDelPort(cl.allocator(), cl.family_id, seq, p));
        }

        // ── parameters ─────────────────────────────────────────────────────────

        /// `DEVLINK_CMD_PORT_PARAM_GET` (dump) — the per-port parameters. Unprivileged. `filter` is applied
        /// client-side. Free with `param.freeAll`.
        pub fn portParams(cl: *Self, filter: ?handle_mod.Handle) RequestError![]param_mod.Param {
            const gpa = cl.allocator();
            if (filter) |h| try validate(h);
            const seq = cl.startRequest();
            try cl.sendBuilt(param_mod.buildPortParams(gpa, cl.family_id, seq));

            var out: std.ArrayList(param_mod.Param) = .empty;
            errdefer {
                for (out.items) |*p| p.deinit(gpa);
                out.deinit(gpa);
            }
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                var p = param_mod.parse(gpa, m.attrs) catch |e| return mapParse(e);
                if (p.name_len == 0 or !p.handle.isComplete()) {
                    p.deinit(gpa);
                    continue;
                }
                if (filter) |h| if (!p.handle.eql(h)) {
                    p.deinit(gpa);
                    continue;
                };
                out.append(gpa, p) catch |e| {
                    p.deinit(gpa);
                    return e;
                };
            }
            return out.toOwnedSlice(gpa);
        }

        /// `DEVLINK_CMD_PORT_PARAM_GET` for one named parameter of one port. Unprivileged. Free with `Param.deinit`.
        pub fn portParam(cl: *Self, p: handle_mod.PortHandle, name: []const u8) RequestError!param_mod.Param {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(param_mod.buildPortParam(gpa, cl.family_id, seq, p, name));

            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            var out = param_mod.parse(gpa, reply.attrs) catch |e| return mapParse(e);
            errdefer out.deinit(gpa);
            try checkPortHandleEcho(p, out.handle, out.port_index);
            if (!std.mem.eql(u8, out.name(), name)) return error.UnexpectedHandle;
            return out;
        }

        /// `DEVLINK_CMD_PORT_PARAM_SET`. Needs **CAP_NET_ADMIN**; see `setParam` for the value rules.
        pub fn setPortParam(
            cl: *Self,
            p: handle_mod.PortHandle,
            name: []const u8,
            cmode: uapi.ParamCmode,
            value: param_mod.Value,
        ) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, param_mod.buildSetPortParam(cl.allocator(), cl.family_id, seq, p, name, cmode, value));
        }

        /// `DEVLINK_CMD_PARAM_GET` (dump). Unprivileged. `filter` is applied
        /// client-side. Free with `param.freeAll`.
        pub fn params(cl: *Self, filter: ?handle_mod.Handle) RequestError![]param_mod.Param {
            const gpa = cl.allocator();
            if (filter) |h| try validate(h);
            const seq = cl.startRequest();
            try cl.sendBuilt(param_mod.buildParams(gpa, cl.family_id, seq));

            var out: std.ArrayList(param_mod.Param) = .empty;
            errdefer {
                for (out.items) |*p| p.deinit(gpa);
                out.deinit(gpa);
            }
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                var p = param_mod.parse(gpa, m.attrs) catch |e| return mapParse(e);
                const keep = p.name_len != 0 and p.handle.isComplete() and
                    (filter == null or p.handle.eql(filter.?));
                if (!keep) {
                    p.deinit(gpa);
                    continue;
                }
                errdefer p.deinit(gpa);
                try out.append(gpa, p);
            }
            return out.toOwnedSlice(gpa);
        }

        /// `DEVLINK_CMD_PARAM_GET` for one named parameter. Unprivileged.
        /// Free with `Param.deinit`.
        pub fn param(
            cl: *Self,
            h: handle_mod.Handle,
            name: []const u8,
        ) RequestError!param_mod.Param {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(param_mod.buildParam(gpa, cl.family_id, seq, h, name));

            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            var out = param_mod.parse(gpa, reply.attrs) catch |e| return mapParse(e);
            errdefer out.deinit(gpa);
            try checkHandleEcho(h, out.handle);
            if (!std.mem.eql(u8, out.name(), name)) return error.UnexpectedHandle;
            return out;
        }

        /// `DEVLINK_CMD_PARAM_SET`. Needs **CAP_NET_ADMIN**.
        ///
        /// The `PARAM_TYPE` on the wire is derived from `value`, so it cannot
        /// disagree with the width of the data — but it *can* disagree with what
        /// the driver declared, and the kernel answers EINVAL when it does. Read
        /// the parameter first if the type is not known statically.
        pub fn setParam(
            cl: *Self,
            h: handle_mod.Handle,
            name: []const u8,
            cmode: uapi.ParamCmode,
            value: param_mod.Value,
        ) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, param_mod.buildSetParam(
                cl.allocator(),
                cl.family_id,
                seq,
                h,
                name,
                cmode,
                value,
            ));
        }

        // ── resources ──────────────────────────────────────────────────────────

        /// `DEVLINK_CMD_RESOURCE_DUMP` — the device's recursive resource tree.
        /// Unprivileged. Free with `Resources.deinit`.
        ///
        /// Despite the name this is a `doit`, not a netlink dump: the whole tree
        /// arrives in one message.
        pub fn resources(cl: *Self, h: handle_mod.Handle) RequestError!resource_mod.Resources {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(resource_mod.buildResources(gpa, cl.family_id, seq, h));
            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            var out = resource_mod.parse(gpa, reply.attrs) catch |e| return mapParse(e);
            errdefer out.deinit(gpa);
            try checkHandleEcho(h, out.handle);
            return out;
        }

        /// `DEVLINK_CMD_RESOURCE_SET` — request a new size for one resource.
        /// Needs **CAP_NET_ADMIN**; takes effect at the next `devlink dev reload`.
        pub fn setResourceSize(
            cl: *Self,
            h: handle_mod.Handle,
            resource_id: u64,
            size: u64,
        ) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, resource_mod.buildSetResourceSize(
                cl.allocator(),
                cl.family_id,
                seq,
                h,
                resource_id,
                size,
            ));
        }

        // ── regions ────────────────────────────────────────────────────────────

        /// `DEVLINK_CMD_REGION_GET` (dump). Unprivileged. `filter` is applied
        /// client-side. Free with `gpa.free`.
        pub fn regions(cl: *Self, filter: ?handle_mod.Handle) RequestError![]region_mod.Region {
            const gpa = cl.allocator();
            if (filter) |h| try validate(h);
            const seq = cl.startRequest();
            try cl.sendBuilt(region_mod.buildRegions(gpa, cl.family_id, seq));

            var out: std.ArrayList(region_mod.Region) = .empty;
            errdefer out.deinit(gpa);
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                const r = region_mod.parseRegion(m.attrs) catch return error.MalformedReply;
                if (r.name_len == 0 or !r.handle.isComplete()) continue;
                if (filter) |h| {
                    if (!r.handle.eql(h)) continue;
                }
                try out.append(gpa, r);
            }
            return out.toOwnedSlice(gpa);
        }

        /// `DEVLINK_CMD_REGION_GET` for one named region. Unprivileged.
        pub fn region(
            cl: *Self,
            h: handle_mod.Handle,
            name: []const u8,
        ) RequestError!region_mod.Region {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(region_mod.buildRegion(gpa, cl.family_id, seq, h, name));

            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            const out = region_mod.parseRegion(reply.attrs) catch return error.MalformedReply;
            try checkHandleEcho(h, out.handle);
            if (!std.mem.eql(u8, out.name(), name)) return error.UnexpectedHandle;
            return out;
        }

        /// `DEVLINK_CMD_REGION_NEW` — take a snapshot. Needs **CAP_NET_ADMIN**.
        /// Returns the snapshot's id, which the kernel picks when `snapshot_id` is
        /// null.
        pub fn newSnapshot(
            cl: *Self,
            h: handle_mod.Handle,
            name: []const u8,
            snapshot_id: ?u32,
        ) RequestError!u32 {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(region_mod.buildNewSnapshot(gpa, cl.family_id, seq, h, name, snapshot_id));

            var reply = (try cl.collect(seq)) orelse
                // No reply message: the kernel acknowledged without echoing the
                // snapshot. Only an explicitly requested id is knowable then.
                return snapshot_id orelse error.MalformedReply;
            defer reply.deinit(gpa);
            const r = region_mod.parseRegion(reply.attrs) catch return error.MalformedReply;
            // ⛔ The one single-object method that took the reply's word for it.
            // Seven siblings call `checkHandleEcho`; this one called neither that
            // nor a region-name compare, so a reply naming a DIFFERENT device and
            // a different region handed back its snapshot id — and that id then
            // selects what `readRegion` reads (audit 2026-09-02; residue of the
            // 2026-08 F4 fix, which this method was left out of).
            try checkHandleEcho(h, r.handle);
            if (!std.mem.eql(u8, r.name(), name)) return error.UnexpectedHandle;
            if (r.snapshot_count == 0) return snapshot_id orelse error.MalformedReply;
            return r.snapshot_ids[0];
        }

        /// `DEVLINK_CMD_REGION_DEL` — drop a snapshot. Needs **CAP_NET_ADMIN**.
        pub fn delSnapshot(
            cl: *Self,
            h: handle_mod.Handle,
            name: []const u8,
            snapshot_id: u32,
        ) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, region_mod.buildDelSnapshot(
                cl.allocator(),
                cl.family_id,
                seq,
                h,
                name,
                snapshot_id,
            ));
        }

        /// `DEVLINK_CMD_REGION_READ` — read a window of a region or one of its
        /// snapshots, reassembling the chunked dump reply by address. Needs
        /// **CAP_NET_ADMIN**. Free with `Data.deinit`.
        ///
        /// A short read is *not* an error: check `Data.isComplete`.
        pub fn readRegion(
            cl: *Self,
            h: handle_mod.Handle,
            req: region_mod.ReadRequest,
        ) RequestError!region_mod.Data {
            const gpa = cl.allocator();
            if (req.length > std.math.maxInt(usize)) return error.InvalidRequest;

            const seq = cl.startRequest();
            const msg = region_mod.buildReadRegion(gpa, cl.family_id, seq, h, req) catch |e| return mapBuild(e);
            defer gpa.free(msg);

            var assembler = region_mod.Assembler.init(gpa, req.address, @intCast(req.length)) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidRequest => return error.InvalidRequest,
            };
            errdefer assembler.deinit(gpa);

            try cl.send(msg);
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                assembler.feed(m.attrs) catch return error.MalformedReply;
            }
            return assembler.finish(gpa);
        }

        // ── health reporters ───────────────────────────────────────────────────

        /// `DEVLINK_CMD_HEALTH_REPORTER_GET` (dump). Unprivileged. `filter` is
        /// applied client-side. Free with `gpa.free`.
        pub fn healthReporters(
            cl: *Self,
            filter: ?handle_mod.Handle,
        ) RequestError![]health_mod.Reporter {
            const gpa = cl.allocator();
            if (filter) |h| try validate(h);
            const seq = cl.startRequest();
            try cl.sendBuilt(health_mod.buildHealthReporters(gpa, cl.family_id, seq));

            var out: std.ArrayList(health_mod.Reporter) = .empty;
            errdefer out.deinit(gpa);
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                const r = health_mod.parse(m.attrs) catch return error.MalformedReply;
                if (r.name_len == 0 or !r.handle.isComplete()) continue;
                if (filter) |h| {
                    if (!r.handle.eql(h)) continue;
                }
                try out.append(gpa, r);
            }
            return out.toOwnedSlice(gpa);
        }

        /// `DEVLINK_CMD_HEALTH_REPORTER_GET` for one named reporter.
        /// Unprivileged.
        pub fn healthReporter(
            cl: *Self,
            h: handle_mod.Handle,
            name: []const u8,
        ) RequestError!health_mod.Reporter {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(health_mod.buildHealthReporter(gpa, cl.family_id, seq, h, name));

            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            const out = health_mod.parse(reply.attrs) catch return error.MalformedReply;
            try checkHandleEcho(h, out.handle);
            if (!std.mem.eql(u8, out.name(), name)) return error.UnexpectedHandle;
            return out;
        }

        /// `DEVLINK_CMD_HEALTH_REPORTER_RECOVER` — run the driver's recovery
        /// routine now. Needs **CAP_NET_ADMIN**, and typically **resets the
        /// device**. This is not a health check; `healthReporter` is.
        pub fn recoverHealthReporter(
            cl: *Self,
            h: handle_mod.Handle,
            name: []const u8,
        ) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, health_mod.buildRecoverHealthReporter(
                cl.allocator(),
                cl.family_id,
                seq,
                h,
                name,
            ));
        }

        /// `DEVLINK_CMD_HEALTH_REPORTER_DIAGNOSE` — the reporter's own account of its state (what the driver chooses to
        /// show), as a `health.Fmsg`. Needs **CAP_NET_ADMIN**. Free with `gpa.free(f.bytes)`.
        pub fn healthDiagnose(cl: *Self, h: handle_mod.Handle, name: []const u8) RequestError!health_mod.Fmsg {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(health_mod.buildDiagnoseHealthReporter(gpa, cl.family_id, seq, h, name));
            return cl.collectFmsg(seq);
        }

        /// `DEVLINK_CMD_HEALTH_REPORTER_DUMP_GET` — the dump the driver took when the reporter last tripped, as a
        /// `health.Fmsg` (empty when none was taken). Needs **CAP_NET_ADMIN**. Free with `gpa.free(f.bytes)`.
        pub fn healthDump(cl: *Self, h: handle_mod.Handle, name: []const u8) RequestError!health_mod.Fmsg {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(health_mod.buildDumpHealthReporter(gpa, cl.family_id, seq, h, name));
            return cl.collectFmsg(seq);
        }

        /// `DEVLINK_CMD_HEALTH_REPORTER_DUMP_CLEAR` — discard the stored dump. Needs **CAP_NET_ADMIN**.
        pub fn clearHealthDump(cl: *Self, h: handle_mod.Handle, name: []const u8) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, health_mod.buildClearHealthDump(cl.allocator(), cl.family_id, seq, h, name));
        }

        /// `DEVLINK_CMD_HEALTH_REPORTER_TEST` — make the reporter raise a test error. That can run its recovery, which
        /// on many drivers resets part of the device. Needs **CAP_NET_ADMIN**.
        pub fn testHealthReporter(cl: *Self, h: handle_mod.Handle, name: []const u8) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, health_mod.buildTestHealthReporter(cl.allocator(), cl.family_id, seq, h, name));
        }

        /// `DEVLINK_CMD_HEALTH_REPORTER_SET` — graceful period, auto recovery, auto dump, burst period. Needs
        /// **CAP_NET_ADMIN**.
        pub fn setHealthReporter(cl: *Self, h: handle_mod.Handle, name: []const u8, s: health_mod.ReporterSet) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, health_mod.buildSetHealthReporter(cl.allocator(), cl.family_id, seq, h, name, s));
        }

        /// Read a request's replies to the end and gather their `DEVLINK_ATTR_FMSG` nests.
        fn collectFmsg(cl: *Self, seq: u32) RequestError!health_mod.Fmsg {
            const gpa = cl.allocator();
            var c: health_mod.FmsgCollector = .{};
            errdefer c.deinit(gpa);
            var walk: Walk = .{ .cl = cl, .seq = seq };
            while (try walk.next()) |m| {
                c.feed(gpa, m.attrs, health_mod.max_fmsg_bytes) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.MalformedReply,
                };
            }
            const f = try c.finish(gpa);
            errdefer gpa.free(f.bytes);
            f.validate() catch return error.MalformedReply;
            return f;
        }

        // ── eswitch ────────────────────────────────────────────────────────────

        /// `DEVLINK_CMD_ESWITCH_GET`. **Privileged** — the kernel marks this read
        /// `GENL_ADMIN_PERM`, so it answers `EPERM`, not `EOPNOTSUPP`, to an
        /// ordinary user.
        pub fn eswitch(cl: *Self, h: handle_mod.Handle) RequestError!eswitch_mod.Eswitch {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(eswitch_mod.buildEswitch(gpa, cl.family_id, seq, h));
            var reply = (try cl.collect(seq)) orelse return error.MalformedReply;
            defer reply.deinit(gpa);
            const out = eswitch_mod.parse(reply.attrs) catch return error.MalformedReply;
            try checkHandleEcho(h, out.handle);
            return out;
        }

        /// `DEVLINK_CMD_ESWITCH_SET`. Needs **CAP_NET_ADMIN**, and changing the
        /// mode tears down and re-creates the device's VF netdevs.
        pub fn setEswitch(
            cl: *Self,
            h: handle_mod.Handle,
            set: eswitch_mod.Set,
        ) RequestError!void {
            const seq = cl.startRequest();
            return cl.sendAndAck(seq, eswitch_mod.buildSetEswitch(cl.allocator(), cl.family_id, seq, h, set));
        }

        // ── reload ─────────────────────────────────────────────────────────────

        /// `DEVLINK_CMD_RELOAD` — `devlink dev reload`. Needs **CAP_NET_ADMIN**
        /// and **re-instantiates the driver**: the device's netdevs and ports go
        /// away and come back, and with `opts.netns` the instance moves to another
        /// network namespace. Returns the actions the driver reports having
        /// performed (empty when the kernel answered with a bare ACK).
        pub fn reload(
            cl: *Self,
            h: handle_mod.Handle,
            opts: reload_mod.Options,
        ) RequestError!reload_mod.Performed {
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            try cl.sendBuilt(reload_mod.buildReload(gpa, cl.family_id, seq, h, opts));
            var reply = (try cl.collect(seq)) orelse return .{};
            defer reply.deinit(gpa);
            return reload_mod.parseReply(reply.attrs) catch error.MalformedReply;
        }

        // ── multicast groups ───────────────────────────────────────────────────

        /// Resolve one of the family's multicast group names — devlink publishes
        /// exactly one, `config` — to its dynamic id. Unprivileged.
        ///
        /// This is the shared `genetlink` resolver; devlink carries no copy of the
        /// nlctrl reply walk.
        pub fn resolveMulticastGroup(cl: *Self, name: []const u8) SubscribeError!u32 {
            return cl.sock.resolveMcastGroup(uapi.family_name, name) catch |e| return mapResolve(e);
        }

        // ── raw escape hatch ───────────────────────────────────────────────────

        /// A command this module does not model, with attributes the caller
        /// encoded itself. Everything devlink can do that is not in the typed API
        /// above — rate objects, traps, DPIPE, shared buffers, flash update,
        /// selftests, linecards, reload, port function — is reachable through this.
        pub const RawRequest = struct {
            cmd: u8,
            /// Pre-encoded attribute TLVs, everything after the `genlmsghdr`.
            attrs: []const u8 = &.{},
            /// Add `NLM_F_DUMP` and collect every reply until `NLMSG_DONE`.
            dump: bool = false,
            /// Extra `NLM_F_*` bits beyond REQUEST|ACK (and DUMP when `dump`).
            extra_flags: u16 = 0,
            /// Clear `NLM_F_ACK`. The real `devlink` binary omits it on a few
            /// commands (`RESOURCE_DUMP`, `RESOURCE_SET`); the typed API here
            /// always asks for one.
            no_ack: bool = false,
            version: u8 = uapi.family_version,
        };

        pub fn freeRawReplies(gpa: std.mem.Allocator, list: []Reply) void {
            for (list) |r| gpa.free(r.attrs);
            gpa.free(list);
        }

        /// Send a raw request and collect every family reply. An ACK-only command
        /// yields an empty list. Free with `freeRawReplies`.
        pub fn raw(cl: *Self, req: RawRequest) RequestError![]Reply {
            if (req.attrs.len > max_raw_attrs) return error.InvalidRequest;
            const gpa = cl.allocator();
            const seq = cl.startRequest();
            var flags = codec.NLM_F_REQUEST | req.extra_flags;
            if (!req.no_ack) flags |= codec.NLM_F_ACK;
            if (req.dump) flags |= codec.NLM_F_DUMP;
            var b = try request.beginFlags(gpa, cl.family_id, seq, req.cmd, flags, req.version);
            errdefer b.deinit();
            try b.list.appendSlice(gpa, req.attrs);
            try cl.sendBuilt(b.finish());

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

        /// Open a request: take the next sequence number and drop the previous
        /// extended-ACK message, which is only valid until the next request.
        fn startRequest(cl: *Self) u32 {
            cl.sock.ext_ack_len = 0;
            return cl.sock.nextSeq();
        }

        /// Send a message one of the topic files' `buildX` functions produced, and
        /// free it. Every command method goes through here, which is what keeps
        /// the client and the public builders on **one** encoder per command
        /// rather than two that can drift.
        fn sendBuilt(cl: *Self, built: request.Error![]u8) RequestError!void {
            return sendBuiltOver(cl, built);
        }

        /// `sendBuilt` for a command answered by a bare ACK: send, then read to
        /// the end of the reply stream and discard whatever came with it.
        fn sendAndAck(cl: *Self, seq: u32, built: request.Error![]u8) RequestError!void {
            try cl.sendBuilt(built);
            var reply = try cl.collect(seq);
            if (reply) |*r| r.deinit(cl.allocator());
        }

        /// Read to the end of a request's replies, keeping the first family
        /// message. A command answered with a bare ACK yields null.
        fn collect(cl: *Self, seq: u32) RequestError!?Reply {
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

        fn send(cl: *Self, msg: []const u8) RequestError!void {
            discardPending(cl.sock.handle());
            cl.sock.send(msg) catch |e| return switch (e) {
                error.AccessDenied => error.AccessDenied,
                error.SystemResources => error.SystemResources,
                error.SendFailed => error.SendFailed,
            };
        }

        /// Keep the kernel's own sentence out of an `NLMSG_ERROR`, in the shared
        /// transport's buffer. Mirrors `netlink.Socket.captureExtAck`, which is
        /// not reachable through the `genetlink` facade.
        fn noteErrorMessage(cl: *Self, m: codec.Message) void {
            cl.sock.ext_ack_len = 0;
            const maybe = m.errorMessage() catch return;
            const s = maybe orelse return;
            const n = @min(s.len, cl.sock.ext_ack_buf.len);
            @memcpy(cl.sock.ext_ack_buf[0..n], s[0..n]);
            cl.sock.ext_ack_len = n;
        }
    };
}

fn validate(h: handle_mod.Handle) RequestError!void {
    h.validate() catch return error.InvalidRequest;
}

/// C-10 binding check for the single-object (`doit`) device-scoped
/// commands: the reply's echoed handle must name the exact device the
/// request asked about. The dump variants (`ports`/`params`/`regions`/
/// `healthReporters`) already filter client-side on `p.handle.eql(h)`; this
/// is that same invariant enforced on the `doit` path, which is the one
/// that writes hardware.
fn checkHandleEcho(want: handle_mod.Handle, got: handle_mod.Owned) RequestError!void {
    if (!got.isComplete()) return error.UnexpectedHandle;
    if (!got.eql(want)) return error.UnexpectedHandle;
}

/// Same check for `port`, whose identity is a device handle *plus* a port
/// index — `PortHandle` has no `.eql` of its own, so both halves are
/// compared here.
fn checkPortHandleEcho(want: handle_mod.PortHandle, got: handle_mod.Owned, got_index: ?u32) RequestError!void {
    try checkHandleEcho(want.handle, got);
    if (got_index != want.index) return error.UnexpectedHandle;
}

fn recvErr(e: genl.RecvError) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.MalformedReply => error.MalformedReply,
        error.SystemResources => error.SystemResources,
        error.RecvFailed => error.RecvFailed,
    };
}

fn mapBuild(e: anyerror) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidRequest => error.InvalidRequest,
        else => error.InvalidRequest,
    };
}

fn mapParse(e: anyerror) RequestError {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.MalformedReply,
    };
}

/// Fold the shared resolver's error set onto this module's. `FamilyNotFound`
/// becomes `NoSuchDevice`, which is what an `ENOENT` from nlctrl mapped to
/// before the resolver was shared; `NameTooLong` cannot happen for a name this
/// module hardcodes.
/// `TooManyMessages` (genetlink audit F1, added 2026-09-10: the resolver's
/// reply loop is now budget-bounded instead of spinning forever) folds onto
/// `MalformedReply` — same bucket as any other reply stream this module
/// could not make sense of, and no new member on `SubscribeError` itself.
fn mapResolve(e: genl.McastGroupError) SubscribeError {
    return switch (e) {
        error.GroupNotFound => error.GroupNotFound,
        error.FamilyNotFound => error.NoSuchDevice,
        error.NameTooLong => unreachable, // "devlink" fits GENL_NAMSIZ
        error.OutOfMemory => error.OutOfMemory,
        error.SendFailed => error.SendFailed,
        error.RecvFailed => error.RecvFailed,
        error.MalformedReply, error.TooManyMessages => error.MalformedReply,
        error.AccessDenied => error.AccessDenied,
        error.SystemResources => error.SystemResources,
        error.Unexpected => error.Unexpected,
    };
}

/// The body of `Devlink.sendBuilt`, factored out so a recording stand-in can
/// drive it in tests without a real socket — the same technique `walkStep`
/// below uses for the receive side. `cl` need only look like `*Devlink` for
/// what this does: `cl.allocator()` and `cl.send(bytes)`.
///
/// It passes the builder's bytes to the transport **unchanged**: the client
/// adds nothing to, and takes nothing from, what the public `buildX` returned.
fn sendBuiltOver(cl: anytype, built: request.Error![]u8) RequestError!void {
    const gpa = cl.allocator();
    const msg = built catch |e| return mapBuild(e);
    defer gpa.free(msg);
    return cl.send(msg);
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

/// Ceiling on how many netlink messages one `Walk` scan may consume before
/// giving up. **W2 audit finding, campaign C-06**: the kernel is the only
/// verified sender on this socket, so this is a robustness ceiling against a
/// malfunctioning driver, not an attacker-facing bound — but without it, a
/// kernel that never sends `NLMSG_DONE` hangs the caller (and every dump
/// collector built on `Walk`) forever. Generous relative to any real dump.
const max_walk_messages: u32 = 65536;

/// Walks a request's replies, hiding datagram boundaries. Terminates on the
/// ACK (a `doit`), on `NLMSG_DONE` (a dump), or on `error.TooManyMessages`
/// once `max_walk_messages` is exceeded.
fn WalkOf(comptime Cl: type) type {
    return struct {
        cl: *Cl,
        seq: u32,
        it: codec.MessageIterator = .{ .buf = &.{} },
        finished: bool = false,
        interrupted: bool = false,
        msgs: u32 = 0,

        fn next(w: *@This()) RequestError!?WalkMessage {
            return walkStep(w.cl, w.seq, &w.it, &w.finished, &w.interrupted, &w.msgs);
        }
    };
}

/// The body of `Walk.next`, factored out so a mock transport can drive it in
/// tests without a real socket (same technique as the sibling `conntrack`
/// module's `dumpOver` and `ethtool`'s `walkStep`). `cl` need only look like
/// `*Devlink` for the fields/methods this loop touches:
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
        // The ceiling is documented in MESSAGES, and this is where a message
        // is one: counting only datagrams made "65536 netlink messages" mean
        // "65536 datagrams of up to 16 MiB each" — bounded, but not by the
        // quantity the doc names (audit 2026-09-02).
        msgs.* += 1;
        if (msgs.* > max_walk_messages) return error.TooManyMessages;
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

/// One decoded message off the `config` group. `attrs` is an owned copy, so a
/// notification outlives the datagram it came from — hand it to the matching
/// typed parser (`port.parse`, `param.parse`, `region.parseRegion`, …) to read
/// the payload.
pub const Notification = struct {
    /// The `DEVLINK_CMD_*` value. devlink has no separate `_NTF` namespace:
    /// the kernel multicasts the same `NEW`/`DEL` commands it uses for
    /// replies — see `uapi.isNotifyCommand`.
    cmd: u8,
    /// The devlink instance the notification is about, when the message
    /// carried a handle.
    handle: handle_mod.Owned = .{},
    attrs: []u8,

    pub fn deinit(n: *Notification, gpa: std.mem.Allocator) void {
        gpa.free(n.attrs);
        n.* = .{ .cmd = 0, .attrs = &.{} };
    }

    /// Is this one of the commands the kernel actually multicasts, rather than
    /// a stray reply that happened to land on this socket?
    pub fn isNotification(n: Notification) bool {
        return uapi.isNotifyCommand(n.cmd);
    }
};

/// A `NETLINK_GENERIC` socket subscribed to devlink's `config` group.
///
/// **One blocking call: `waitForNotification`.** See the file header for why
/// the threading policy is the caller's.
///
/// The group carries every devlink change on the system — a port appearing, a
/// parameter being written, a snapshot being taken, a health reporter tripping,
/// flash-update progress — including changes made by *other* processes, which
/// is the point.
pub const EventSocket = struct {
    sock: genl.Socket,
    family_id: u16,
    /// Unconsumed bytes of the datagram most recently received. Points into
    /// `sock.buf`, which is only reallocated by `recvDatagram` — and that is
    /// called only when this is empty.
    it: codec.MessageIterator = .{ .buf = &.{} },

    /// Open an event socket and subscribe to `groups` (normally just
    /// `uapi.mcast_group.config`). Resolving and joining are unprivileged.
    ///
    /// This opens a throwaway command socket to resolve the ids; a caller that
    /// already has a `Devlink` should use `openWith`.
    pub fn open(
        gpa: std.mem.Allocator,
        groups: []const []const u8,
    ) (OpenError || SubscribeError)!EventSocket {
        var cmd = try Devlink.open(gpa);
        defer cmd.close();
        return openWith(&cmd, groups);
    }

    /// Open an event socket, resolving the group ids over an existing command
    /// socket.
    pub fn openWith(
        cmd: *Devlink,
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

    /// `openWith`, with a notification filter in place before the first group is joined, so nothing slips past
    /// it: the kernel then sends only the notifications about the filter's device (or port). The filter is the
    /// socket's own state; the answer to it is read here, before any notification can be in flight.
    pub fn openFiltered(
        cmd: *Devlink,
        groups: []const []const u8,
        filter: request.NotifyFilter,
    ) (OpenError || SubscribeError || RequestError)!EventSocket {
        var ev: EventSocket = .{
            .sock = try genl.Socket.open(cmd.allocator()),
            .family_id = cmd.family_id,
        };
        errdefer ev.sock.close();
        const seq = ev.sock.nextSeq();
        const built = request.buildNotifyFilter(cmd.allocator(), ev.family_id, seq, filter);
        const msg = built catch |e| return mapBuild(e);
        defer cmd.allocator().free(msg);
        ev.sock.send(msg) catch |e| return switch (e) {
            error.AccessDenied => error.AccessDenied,
            error.SystemResources => error.SystemResources,
            error.SendFailed => error.SendFailed,
        };
        const Shim = struct {
            sock: *genl.Socket,
            family_id: u16,
            fn noteErrorMessage(_: @This(), _: codec.Message) void {}
        };
        const shim: Shim = .{ .sock = &ev.sock, .family_id = ev.family_id };
        var it: codec.MessageIterator = .{ .buf = &.{} };
        var finished = false;
        var interrupted = false;
        var msgs: u32 = 0;
        while (try walkStep(shim, seq, &it, &finished, &interrupted, &msgs)) |_| {}
        var rest = groups;
        while (rest.len != 0) {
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

    /// **The one blocking call.** Returns the next devlink notification,
    /// performing a `recvmsg` only when the previously received datagram has
    /// been drained. Messages that are not devlink-family messages are
    /// skipped — and a datagram consisting only of those costs another
    /// blocking receive, so this is one `recvmsg` per drained buffer rather
    /// than one per call. Free the result with `deinit`.
    pub fn waitForNotification(ev: *EventSocket, gpa: std.mem.Allocator) RequestError!Notification {
        while (true) {
            const maybe = ev.it.next() catch return error.MalformedReply;
            const m = maybe orelse {
                const dgram = ev.sock.recvDatagram() catch |e| return recvErr(e);
                ev.it = .{ .buf = dgram };
                continue;
            };
            if (m.type != ev.family_id) continue;
            const p = genl.splitPayload(m.payload) catch return error.MalformedReply;
            return parseNotification(gpa, p.cmd, p.attrs) catch |e| return mapParse(e);
        }
    }
};

/// Decode one notification's command + attribute bytes into an owned
/// `Notification`. Pure apart from the copy.
pub fn parseNotification(
    gpa: std.mem.Allocator,
    cmd: u8,
    attr_bytes: []const u8,
) (codec.Error || error{OutOfMemory})!Notification {
    const h = try handle_mod.parse(attr_bytes);
    const copy = try gpa.dupe(u8, attr_bytes);
    return .{ .cmd = cmd, .handle = h, .attrs = copy };
}

// ── tests ──────────────────────────────────────────────────────────────────

const testing = std.testing;

test "errnoToError maps the errnos devlink actually returns" {
    try testing.expectEqual(error.AccessDenied, errnoToError(-@as(i32, @backingInt(linux.E.PERM))));
    // The single most common devlink outcome: a valid request against a
    // handle no driver has registered.
    try testing.expectEqual(error.NoSuchDevice, errnoToError(-@as(i32, @backingInt(linux.E.NODEV))));
    try testing.expectEqual(error.NoSuchDevice, errnoToError(-@as(i32, @backingInt(linux.E.NOENT))));
    try testing.expectEqual(error.NotSupported, errnoToError(-@as(i32, @backingInt(linux.E.OPNOTSUPP))));
    try testing.expectEqual(error.InvalidRequest, errnoToError(-@as(i32, @backingInt(linux.E.INVAL))));
    try testing.expectEqual(error.Busy, errnoToError(-@as(i32, @backingInt(linux.E.BUSY))));
    try testing.expectEqual(error.SystemResources, errnoToError(-@as(i32, @backingInt(linux.E.NOMEM))));
    try testing.expectEqual(error.Unexpected, errnoToError(0));
    try testing.expectEqual(error.Unexpected, errnoToError(7));
    try testing.expectEqual(error.Unexpected, errnoToError(std.math.minInt(i32)));
}

test "mapResolve folds the shared resolver's extra errors onto this set" {
    try testing.expectEqual(error.GroupNotFound, mapResolve(error.GroupNotFound));
    // What an ENOENT from nlctrl mapped to before the resolver was shared.
    try testing.expectEqual(error.NoSuchDevice, mapResolve(error.FamilyNotFound));
    try testing.expectEqual(error.AccessDenied, mapResolve(error.AccessDenied));
    try testing.expectEqual(error.MalformedReply, mapResolve(error.MalformedReply));
}

test "parseNotification recovers the command and the handle" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try handle_mod.append(gpa, &attrs, .pci("0000:65:00.0"));
    try codec.appendAttrU32(gpa, &attrs, uapi.ATTR.PORT_INDEX, 3);
    try codec.appendAttrU16(gpa, &attrs, uapi.ATTR.PORT_TYPE, @backingInt(uapi.PortType.eth));

    var n = try parseNotification(gpa, uapi.CMD.PORT_NEW, attrs.items);
    defer n.deinit(gpa);
    try testing.expect(n.isNotification());
    try testing.expectEqualStrings("0000:65:00.0", n.handle.dev());
    // The payload decodes with the ordinary typed parser.
    const p = try port_mod.parse(n.attrs);
    try testing.expectEqual(@as(?u32, 3), p.index);
    try testing.expectEqual(@as(?uapi.PortType, .eth), p.type);
}

test "parseNotification on a request-only command is not a notification" {
    const gpa = testing.allocator;
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try handle_mod.append(gpa, &attrs, .pci("0000:65:00.0"));
    var n = try parseNotification(gpa, uapi.CMD.PORT_GET, attrs.items);
    defer n.deinit(gpa);
    try testing.expect(!n.isNotification());
    try testing.expect(n.handle.isComplete());
}

test "parseNotification: malformed attributes are typed errors" {
    try testing.expectError(error.Truncated, parseNotification(testing.allocator, 1, &.{ 0x40, 0x00 }));
    // A DEV_NAME longer than `Owned` can hold: rejected, not truncated.
    const oversize = [_]u8{ 0x45, 0x00, 0x02, 0x00 } ++ @as([65]u8, @splat('x'));
    try testing.expectError(error.BadLength, parseNotification(testing.allocator, 1, &oversize));
}

/// Notification attribute lists for `fuzzNotification`, laid out the way its
/// draws read them: a `testkit.fuzz` slice seed (u32 length + bytes) and then
/// an eight-octet little-endian word carrying the genl command byte.
///
/// ⭐ Built at run time by this module's own encoders rather than quoted as
/// hex. A devlink attribute is a netlink TLV, whose length and scalars are
/// HOST byte order, so a hex corpus would be a little-endian one and the
/// counts pinned below would be false on a big-endian target instead of
/// failing there.
///
/// ⛔ The command word is not decoration. `cmd` decides `isNotification()`,
/// and it used to be drawn with `valueRangeAtMost(u8, 0, 255)` — the range
/// minimum, i.e. **0 for every seed**, which is not a devlink command at all.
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

        // A PORT_NEW notification: the handle plus a port payload that the
        // ordinary typed parser can decode afterwards.
        var port_new: std.ArrayList(u8) = .empty;
        try handle_mod.append(gpa, &port_new, .pci("0000:65:00.0"));
        try codec.appendAttrU32(gpa, &port_new, uapi.ATTR.PORT_INDEX, 3);
        try codec.appendAttrU16(gpa, &port_new, uapi.ATTR.PORT_TYPE, @backingInt(uapi.PortType.eth));
        self.push(port_new.items, uapi.CMD.PORT_NEW);

        // The same bytes under a request-only command: not a notification.
        self.push(port_new.items, uapi.CMD.PORT_GET);

        // A bare handle under a device notification.
        var bare: std.ArrayList(u8) = .empty;
        try handle_mod.append(gpa, &bare, .{ .bus = "netdevsim", .dev = "netdevsim1" });
        self.push(bare.items, uapi.CMD.NEW);

        // ── the refusals ───────────────────────────────────────────────────
        // An attribute header declaring 0x40 octets over a 2-octet buffer.
        self.push(&[_]u8{ 0x40, 0x00 }, uapi.CMD.PORT_NEW);
        // A DEV_NAME longer than `Owned` can hold: rejected, not truncated.
        var oversize: std.ArrayList(u8) = .empty;
        try codec.appendAttr(gpa, &oversize, uapi.ATTR.DEV_NAME, &@as([65]u8, @splat('x')));
        self.push(oversize.items, uapi.CMD.PORT_NEW);

        return self.entries[0..self.n];
    }
};

const fz = @import("fuzz_test.zig");
const NotificationMark = fz.Marker(enum { notification, other_cmd, refused });

test "fuzz: notification parsing never crashes" {
    var corpus: Corpus = .{};
    try testing.fuzz({}, fuzzNotificationSmith, .{ .corpus = try corpus.build() });
}

test "fuzz driver: DEVLINK_FUZZ (notification)" {
    try fz.fuzz_driver.run(fuzzNotification, .{ .prefix = "DEVLINK_FUZZ", .name = "devlink-notification" });
}

test "fuzz harness: notification, 500 seeds, reaches every outcome" {
    try NotificationMark.reach(fuzzNotification, "devlink-notification", 500);
}

fn fuzzNotificationSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzNotification(std.testing.Smith, smith, testing.allocator);
}

fn fuzzNotification(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: Corpus = .{};
    const entries = corpus.build() catch return;
    var buf: [256]u8 = undefined;
    // ⚠ One `src.slice` call, never `src.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and `parseNotification` was handed an
    // empty attribute list with the reply sitting unread in `buf`. The command
    // byte had the same defect and the same cause: it is a full-width
    // `value(u64)` now, carried in the seed.
    //
    // ⛔ And it looked HEALTHIER that way. Measured 2026-09-07 over the corpus
    // above: **0 of 5 seeds non-empty, 5 of 5 "parsed" and 0 recognised as
    // notifications before; 5 of 5 non-empty, 3 parsed and 2 recognised
    // after.** An empty attribute list is a legal devlink reply — the handle
    // is optional in `handle_mod.parse` — so `parseNotification` succeeded on
    // every collapsed round, and `cmd` was the constant 0, which is not a
    // devlink command at all.
    const len: usize = fz.drawInput(S, src, &buf, entries);
    const cmd: u8 = if (S == fz.fuzz_driver.Rng and src.value(bool)) uapi.CMD.PORT_NEW else @truncate(src.value(u64));
    if (parseNotification(gpa, cmd, buf[0..len])) |n| {
        var v = n;
        if (v.isNotification()) NotificationMark.mark(.notification) else NotificationMark.mark(.other_cmd);
        v.deinit(gpa);
    } else |_| NotificationMark.mark(.refused);
}

test "corpus: every notification seed reaches the parser, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over
    // the SAME corpus the harness gets. `nonempty` is the reach claim and the
    // only check that catches a seed grown past the harness's buffer, which
    // `Smith.slice` reads back as the EMPTY one, silently. The parse counts
    // are pinned rather than asserted `> 0`: a corpus of nothing but refusals
    // would score full marks on reach while exercising only the error path.
    //
    // `notifications` is the second number, and the reason the command byte
    // travels in the seed: `parseNotification` accepts any `cmd` at all, so
    // "parsed" alone would look identical whether the command reached it or
    // was the constant 0 it used to be.
    var corpus: Corpus = .{};
    const entries = try corpus.build();
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var notifications: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        const cmd: u8 = @truncate(smith.value(u64));
        if (len != 0) nonempty += 1;
        if (parseNotification(testing.allocator, cmd, buf[0..len])) |n| {
            parsed += 1;
            var v = n;
            if (v.isNotification()) notifications += 1;
            v.deinit(testing.allocator);
        } else |_| {}
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(@as(usize, 3), parsed);
    try testing.expectEqual(@as(usize, 2), notifications);
}

// ── C-10 regression: single-object requests must bind the reply's handle ───
// W2-nn (`devlink` F4, campaign C-10): `port`/`param`/`region`/
// `healthReporter`/`info`/`eswitch`/`resources` handed the reply straight to
// the typed parser with no check that the echoed handle named the device
// (and, for `port`, the port index) that was asked about. `checkHandleEcho`/
// `checkPortHandleEcho` are the fix, and both are pure (no socket needed).

fn ownedHandle(bus: []const u8, dev: []const u8) handle_mod.Owned {
    var o: handle_mod.Owned = .{};
    @memcpy(o.bus_buf[0..bus.len], bus);
    o.bus_len = @intCast(bus.len);
    @memcpy(o.dev_buf[0..dev.len], dev);
    o.dev_len = @intCast(dev.len);
    return o;
}

test "checkHandleEcho accepts a reply that echoes the requested handle" {
    try checkHandleEcho(.pci("0000:65:00.0"), ownedHandle("pci", "0000:65:00.0"));
}

test "checkHandleEcho rejects a reply for a different device" {
    try testing.expectError(
        error.UnexpectedHandle,
        checkHandleEcho(.pci("0000:65:00.0"), ownedHandle("pci", "0000:03:00.0")),
    );
}

test "checkHandleEcho rejects a reply with only half a handle" {
    try testing.expectError(
        error.UnexpectedHandle,
        checkHandleEcho(.pci("0000:65:00.0"), ownedHandle("pci", "")),
    );
}

test "checkPortHandleEcho accepts a reply that echoes handle and index" {
    try checkPortHandleEcho(
        .{ .handle = .pci("0000:65:00.0"), .index = 3 },
        ownedHandle("pci", "0000:65:00.0"),
        3,
    );
}

test "checkPortHandleEcho rejects a reply for the right device but wrong port index" {
    try testing.expectError(
        error.UnexpectedHandle,
        checkPortHandleEcho(
            .{ .handle = .pci("0000:65:00.0"), .index = 3 },
            ownedHandle("pci", "0000:65:00.0"),
            4,
        ),
    );
}

test "checkPortHandleEcho rejects a reply that carries no index at all" {
    try testing.expectError(
        error.UnexpectedHandle,
        checkPortHandleEcho(
            .{ .handle = .pci("0000:65:00.0"), .index = 3 },
            ownedHandle("pci", "0000:65:00.0"),
            null,
        ),
    );
}

// ── C-06 regression: the dump loop must not spin forever ───────────────────
// W2-nn (`devlink` F5, campaign C-06): `Walk.next` looped on `recvDatagram`
// with no upper bound, so a peer that never sends `NLMSG_DONE`/an ACK hangs
// the caller (and every dump collector built on `Walk`) forever. `walkStep`
// was factored out of `Walk.next` precisely so a scripted stand-in can drive
// it here, the same technique the sibling `conntrack` module's
// `ScriptedTransport` uses for `dumpOver`.

const MockSock = struct {
    portid: u32,
    datagram: []const u8,

    fn recvDatagram(self: *MockSock) genl.RecvError![]const u8 {
        return self.datagram;
    }
};

const MockDevlink = struct {
    sock: MockSock,
    family_id: u16,

    fn noteErrorMessage(_: *MockDevlink, _: codec.Message) void {}
};

fn nonTerminatingDatagram(gpa: std.mem.Allocator, pid: u32, seq: u32, family_id: u16) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, family_id +% 1, codec.NLM_F_MULTI, seq, pid);
    codec.finishHeader(&list, hdr);
    return list.toOwnedSlice(gpa);
}

test "Walk.next errors out instead of looping forever on a never-DONE reply" {
    const family_id: u16 = 0x19;
    const seq: u32 = 5;
    const pid: u32 = 100;
    const dgram = try nonTerminatingDatagram(testing.allocator, pid, seq, family_id);
    defer testing.allocator.free(dgram);

    var cl: MockDevlink = .{ .sock = .{ .portid = pid, .datagram = dgram }, .family_id = family_id };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    var msgs: u32 = 0;
    try testing.expectError(error.TooManyMessages, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
    try testing.expectEqual(max_walk_messages, msgs);
}

fn appendMessage(
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    msg_type: u16,
    seq: u32,
    pid: u32,
    payload: []const u8,
) !void {
    const hdr = try codec.appendHeader(gpa, list, msg_type, 0, seq, pid);
    try list.appendSlice(gpa, payload);
    codec.finishHeader(list, hdr);
}

test "Walk.next skips a family message addressed to another socket or request" {
    const gpa = testing.allocator;
    const family_id: u16 = 0x19;
    const seq: u32 = 5;
    const pid: u32 = 100;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendMessage(gpa, &list, family_id, seq, pid + 1, &.{ 1, 1, 0, 0 });
    try appendMessage(gpa, &list, family_id, seq + 1, pid, &.{ 1, 1, 0, 0 });
    try appendMessage(gpa, &list, codec.NLMSG_DONE, seq, pid, &.{ 0, 0, 0, 0 });

    var cl: MockDevlink = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = family_id };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    var msgs: u32 = 0;
    try testing.expectEqual(@as(?WalkMessage, null), try walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
    try testing.expect(finished);
}

test "Walk.next turns an NLMSG_ERROR's negative errno into an error, not an ACK" {
    const gpa = testing.allocator;
    const seq: u32 = 5;
    const pid: u32 = 100;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var code: [4]u8 = undefined;
    std.mem.writeInt(i32, &code, -@as(i32, @backingInt(linux.E.NODEV)), @import("builtin").cpu.arch.endian());
    try appendMessage(gpa, &list, codec.NLMSG_ERROR, seq, pid, &code);

    var cl: MockDevlink = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = 0x19 };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    var msgs: u32 = 0;
    try testing.expectError(error.NoSuchDevice, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
}

test "Walk.next's ceiling counts messages inside a datagram, not only datagrams" {
    const gpa = testing.allocator;
    const family_id: u16 = 0x19;
    const seq: u32 = 5;
    const pid: u32 = 100;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendMessage(gpa, &list, family_id, seq, pid, &.{ 1, 1, 0, 0 });

    var cl: MockDevlink = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = family_id };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    // One short of the ceiling: the datagram takes it to the ceiling, and the
    // message inside it is one past.
    var msgs: u32 = max_walk_messages - 1;
    try testing.expectError(error.TooManyMessages, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
}

// ── the client's encoder is the public builder ─────────────────────────────
// The whole point of the `buildX` functions is that they are not a second copy
// of the request assembly. Two properties hold that together, and both are
// checked here:
//
//   1. Every command method's only encoding step is a call to the topic file's
//      public `buildX` — the client contains no header assembly of its own any
//      more. Asserted structurally below, over this file's own source.
//   2. The send seam hands the transport the builder's bytes **unchanged**.
//      Asserted by driving `sendBuiltOver` with a recording stand-in, the same
//      technique `walkStep` uses for the receive side.
//
// What is deliberately NOT claimed: that a live `Devlink.setPortType` was
// observed putting those bytes on a socket. `send` addresses the kernel
// (`sockaddr_nl.pid = 0`), so there is no peer a test can hold the other end
// of, and the kernel's own echo of a rejected request is the only mirror
// available — see the live test in `root.zig`, which uses it.

const RecordingClient = struct {
    gpa: std.mem.Allocator,
    sent: std.ArrayList(u8) = .empty,

    fn allocator(rc: *RecordingClient) std.mem.Allocator {
        return rc.gpa;
    }

    fn send(rc: *RecordingClient, msg: []const u8) RequestError!void {
        try rc.sent.appendSlice(rc.gpa, msg);
    }
};

test "the send seam passes the builder's bytes through untouched" {
    const gpa = testing.allocator;
    const fam: u16 = 0x19;
    const seq: u32 = 42;

    {
        var rc: RecordingClient = .{ .gpa = gpa };
        defer rc.sent.deinit(gpa);
        // What `setPortType` hands to `sendBuilt`, verbatim.
        try sendBuiltOver(&rc, port_mod.buildSetPortType(
            gpa,
            fam,
            seq,
            .{ .handle = .pci("0000:00:00.0"), .index = 1 },
            .eth,
        ));
        const want = try port_mod.buildSetPortType(
            gpa,
            fam,
            seq,
            .{ .handle = .pci("0000:00:00.0"), .index = 1 },
            .eth,
        );
        defer gpa.free(want);
        try testing.expectEqualSlices(u8, want, rc.sent.items);
    }
    {
        var rc: RecordingClient = .{ .gpa = gpa };
        defer rc.sent.deinit(gpa);
        // …and a dump, whose NLM_F_DUMP is the builder's doing, not the
        // sender's.
        try sendBuiltOver(&rc, region_mod.buildRegions(gpa, fam, seq));
        const want = try region_mod.buildRegions(gpa, fam, seq);
        defer gpa.free(want);
        try testing.expectEqualSlices(u8, want, rc.sent.items);
        try testing.expect(std.mem.readInt(u16, rc.sent.items[6..8], .little) & codec.NLM_F_DUMP != 0);
    }
}

test "a builder's rejection reaches the caller and nothing is sent" {
    const gpa = testing.allocator;
    var rc: RecordingClient = .{ .gpa = gpa };
    defer rc.sent.deinit(gpa);
    // `.notset` is a port type the kernel reports but does not accept.
    try testing.expectError(error.InvalidRequest, sendBuiltOver(&rc, port_mod.buildSetPortType(
        gpa,
        0x19,
        1,
        .{ .handle = .pci("0000:00:00.0"), .index = 1 },
        .notset,
    )));
    try testing.expectEqual(@as(usize, 0), rc.sent.items.len);
}

test "the client assembles no request headers of its own" {
    // The defect this whole arrangement exists to prevent: a `buildX` next to
    // a client method that still spells out `appendHeader` + `appendHeader` +
    // `finishHeader` itself, the two drifting apart with nothing holding them
    // in step. The command methods above must therefore contain no header
    // assembly at all — `request.zig` is the only place that does it, and the
    // public builders are the only way the client reaches it.
    const src = @embedFile("client.zig");
    // Everything from the test section down is scaffolding that builds fake
    // *replies*; the invariant is about the request path above it.
    const marker = "// \u{2500}\u{2500} tests \u{2500}";
    const code = src[0 .. std.mem.find(u8, src, marker) orelse src.len];
    try testing.expect(std.mem.find(u8, code, "appendHeader") == null);
    try testing.expect(std.mem.find(u8, code, "finishHeader") == null);
    // And every command method reaches the wire through the one seam.
    try testing.expect(std.mem.find(u8, code, "sendBuiltOver") != null);
}

test "newSnapshot's reply correlation: a snapshot id is only taken from the region that was asked for" {
    // ⛔ `newSnapshot` was the one single-object method that took the reply's
    // word for it: seven siblings call `checkHandleEcho`, it called neither
    // that nor a name compare, so a `REGION_NEW` reply naming a different
    // device and a different region handed its snapshot id straight back —
    // and that id then selects what `readRegion` reads (audit 2026-09-02).
    //
    // The correlation is checked here at the level the client applies it,
    // against a parsed reply built from real attribute bytes.
    const gpa = testing.allocator;
    const want: handle_mod.Handle = .pci("0000:65:00.0");

    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttrString(gpa, &attrs, uapi.ATTR.BUS_NAME, "pci");
    try codec.appendAttrString(gpa, &attrs, uapi.ATTR.DEV_NAME, "0000:03:00.0"); // a DIFFERENT device
    try codec.appendAttrString(gpa, &attrs, uapi.ATTR.REGION_NAME, "fw-health");

    const other = try region_mod.parseRegion(attrs.items);
    try testing.expectError(error.UnexpectedHandle, checkHandleEcho(want, other.handle));

    // Right device, wrong region: the name compare is the second half, and it
    // is the half `checkHandleEcho` cannot do.
    var attrs2: std.ArrayList(u8) = .empty;
    defer attrs2.deinit(gpa);
    try codec.appendAttrString(gpa, &attrs2, uapi.ATTR.BUS_NAME, "pci");
    try codec.appendAttrString(gpa, &attrs2, uapi.ATTR.DEV_NAME, "0000:65:00.0");
    try codec.appendAttrString(gpa, &attrs2, uapi.ATTR.REGION_NAME, "fw-health");
    const wrong_region = try region_mod.parseRegion(attrs2.items);
    try checkHandleEcho(want, wrong_region.handle); // the handle DOES echo
    try testing.expect(!std.mem.eql(u8, wrong_region.name(), "cr-space"));

    // And the reply that matches on both passes both checks.
    var attrs3: std.ArrayList(u8) = .empty;
    defer attrs3.deinit(gpa);
    try codec.appendAttrString(gpa, &attrs3, uapi.ATTR.BUS_NAME, "pci");
    try codec.appendAttrString(gpa, &attrs3, uapi.ATTR.DEV_NAME, "0000:65:00.0");
    try codec.appendAttrString(gpa, &attrs3, uapi.ATTR.REGION_NAME, "cr-space");
    const right = try region_mod.parseRegion(attrs3.items);
    try checkHandleEcho(want, right.handle);
    try testing.expect(std.mem.eql(u8, right.name(), "cr-space"));
}

// ── the whole client over a scripted socket ────────────────────────────────
// Mutation 2026-11-28: the reply checks of `newPort`, `portParams`, `portParam`
// and `healthDiagnose`/`healthDump` were reachable only through a kernel with
// a devlink port, a per-port parameter or a reporter with diagnose support —
// seven mutants unobservable on a machine without one. `Client` is generic
// over its socket, so here it runs over one that answers request 1 with a
// scripted reply datagram, and every check is driven through the public
// method itself.

const ScriptSock = struct {
    const pid: u32 = 100;
    portid: u32 = pid,
    seq: u32 = 0,
    ext_ack_buf: @FieldType(genl.Socket, "ext_ack_buf") = @splat(0),
    ext_ack_len: usize = 0,
    gpa: std.mem.Allocator = testing.allocator,
    reply: []const u8 = &.{},
    served: bool = false,
    sent: usize = 0,
    /// No descriptor: there is nothing queued to discard before a send.
    fd: i32 = -1,

    fn handle(s: *const ScriptSock) i32 {
        return s.fd;
    }

    fn nextSeq(s: *ScriptSock) u32 {
        s.seq +%= 1;
        return s.seq;
    }

    fn send(s: *ScriptSock, msg: []const u8) genl.SendError!void {
        _ = msg;
        s.sent += 1;
    }

    /// One datagram per request; a walk that reads past its terminator
    /// fails instead of blocking.
    fn recvDatagram(s: *ScriptSock) genl.RecvError![]const u8 {
        if (s.served) return error.RecvFailed;
        s.served = true;
        return s.reply;
    }
};

const ScriptClient = Client(ScriptSock);
const script_family: u16 = 0x19;

/// The reply datagram of request 1: one family message per entry of `msgs`
/// (its attributes, under a genl header for `cmd`), then the terminator —
/// `NLMSG_DONE` for a dump, an ACK for a `doit`.
fn scriptReply(gpa: std.mem.Allocator, cmd: u8, msgs: []const []const u8, dump: bool) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const flags: u16 = if (dump) codec.NLM_F_MULTI else 0;
    for (msgs) |attrs| {
        const hdr = try codec.appendHeader(gpa, &list, script_family, flags, 1, ScriptSock.pid);
        try list.appendSlice(gpa, &.{ cmd, uapi.family_version, 0, 0 });
        try list.appendSlice(gpa, attrs);
        codec.finishHeader(&list, hdr);
    }
    const term = try codec.appendHeader(gpa, &list, if (dump) codec.NLMSG_DONE else codec.NLMSG_ERROR, flags, 1, ScriptSock.pid);
    try list.appendSlice(gpa, &.{ 0, 0, 0, 0 }); // DONE's length word / the ACK's errno 0
    codec.finishHeader(&list, term);
    return list.toOwnedSlice(gpa);
}

fn scriptClient(reply: []const u8) ScriptClient {
    return .{ .sock = .{ .reply = reply }, .family_id = script_family };
}

/// A port reply: the handle, the port index.
fn portAttrs(gpa: std.mem.Allocator, h: handle_mod.Handle, index: u32) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(gpa);
    try handle_mod.append(gpa, &l, h);
    try codec.appendAttrU32(gpa, &l, uapi.ATTR.PORT_INDEX, index);
    return l.toOwnedSlice(gpa);
}

/// A parameter reply: an optional handle, an optional port index, and a
/// `PARAM` nest carrying `name` (no nest at all when `name` is null).
fn paramAttrs(gpa: std.mem.Allocator, h: ?handle_mod.Handle, index: ?u32, name: ?[]const u8) ![]u8 {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(gpa);
    if (h) |hh| try handle_mod.append(gpa, &l, hh);
    if (index) |i| try codec.appendAttrU32(gpa, &l, uapi.ATTR.PORT_INDEX, i);
    if (name) |n| {
        const nest = try codec.nestBegin(gpa, &l, uapi.ATTR.PARAM);
        try codec.appendAttrString(gpa, &l, uapi.ATTR.PARAM_NAME, n);
        try codec.nestEnd(&l, nest);
    }
    return l.toOwnedSlice(gpa);
}

test "scripted client: newPort takes the port only from a reply for the device it asked" {
    const gpa = testing.allocator;
    const asked: handle_mod.Handle = .pci("0000:65:00.0");
    const n: port_mod.NewPort = .{ .pf_number = 0, .sf_number = 7 };
    {
        const attrs = try portAttrs(gpa, asked, 32768);
        defer gpa.free(attrs);
        const reply = try scriptReply(gpa, uapi.CMD.PORT_NEW, &.{attrs}, false);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        const p = try cl.newPort(asked, n);
        try testing.expectEqual(@as(?u32, 32768), p.index);
        try testing.expectEqual(@as(usize, 1), cl.sock.sent);
    }
    {
        const attrs = try portAttrs(gpa, .pci("0000:03:00.0"), 32768);
        defer gpa.free(attrs);
        const reply = try scriptReply(gpa, uapi.CMD.PORT_NEW, &.{attrs}, false);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        try testing.expectError(error.UnexpectedHandle, cl.newPort(asked, n));
    }
}

test "scripted client: portParams keeps whole parameters of the filtered device only" {
    const gpa = testing.allocator;
    const mine: handle_mod.Handle = .pci("0000:65:00.0");
    const kept = try paramAttrs(gpa, mine, 1, "enable_roce");
    defer gpa.free(kept);
    const no_name = try paramAttrs(gpa, mine, 1, null); // no PARAM nest: not a parameter message
    defer gpa.free(no_name);
    const no_handle = try paramAttrs(gpa, null, 1, "io_eq_size"); // half a handle
    defer gpa.free(no_handle);
    const other_dev = try paramAttrs(gpa, .pci("0000:03:00.0"), 1, "event_eq_size");
    defer gpa.free(other_dev);
    const msgs: []const []const u8 = &.{ kept, no_name, no_handle, other_dev };
    {
        const reply = try scriptReply(gpa, uapi.CMD.PORT_PARAM_GET, msgs, true);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        const got = try cl.portParams(mine);
        defer param_mod.freeAll(gpa, got);
        try testing.expectEqual(@as(usize, 1), got.len);
        try testing.expectEqualStrings("enable_roce", got[0].name());
    }
    {
        // Unfiltered: the other device's parameter is kept, the two
        // incomplete messages still are not.
        const reply = try scriptReply(gpa, uapi.CMD.PORT_PARAM_GET, msgs, true);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        const got = try cl.portParams(null);
        defer param_mod.freeAll(gpa, got);
        try testing.expectEqual(@as(usize, 2), got.len);
        try testing.expectEqualStrings("event_eq_size", got[1].name());
    }
}

test "scripted client: portParam binds the reply to the port and the name it asked for" {
    const gpa = testing.allocator;
    const asked: handle_mod.PortHandle = .{ .handle = .pci("0000:65:00.0"), .index = 1 };
    const cases = [_]struct { index: u32, name: []const u8, ok: bool }{
        .{ .index = 1, .name = "enable_roce", .ok = true },
        .{ .index = 2, .name = "enable_roce", .ok = false }, // another port of the device
        .{ .index = 1, .name = "io_eq_size", .ok = false }, // another parameter
    };
    for (cases) |c| {
        const attrs = try paramAttrs(gpa, asked.handle, c.index, c.name);
        defer gpa.free(attrs);
        const reply = try scriptReply(gpa, uapi.CMD.PORT_PARAM_GET, &.{attrs}, false);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        if (c.ok) {
            var p = try cl.portParam(asked, "enable_roce");
            defer p.deinit(gpa);
            try testing.expectEqualStrings("enable_roce", p.name());
        } else {
            try testing.expectError(error.UnexpectedHandle, cl.portParam(asked, "enable_roce"));
        }
    }
}

test "scripted client: healthDiagnose refuses a reporter message whose nesting does not balance" {
    const gpa = testing.allocator;
    const h: handle_mod.Handle = .pci("0000:65:00.0");
    for ([_]bool{ true, false }) |balanced| {
        var l: std.ArrayList(u8) = .empty;
        defer l.deinit(gpa);
        try handle_mod.append(gpa, &l, h);
        const nest = try codec.nestBegin(gpa, &l, uapi.ATTR.FMSG);
        try codec.appendAttr(gpa, &l, uapi.ATTR.FMSG_OBJ_NEST_START, &.{});
        if (balanced) try codec.appendAttr(gpa, &l, uapi.ATTR.FMSG_NEST_END, &.{});
        try codec.nestEnd(&l, nest);
        const reply = try scriptReply(gpa, uapi.CMD.HEALTH_REPORTER_DIAGNOSE, &.{l.items}, false);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        if (balanced) {
            const f = try cl.healthDiagnose(h, "fw");
            defer gpa.free(f.bytes);
            try f.validate();
        } else {
            try testing.expectError(error.MalformedReply, cl.healthDiagnose(h, "fw"));
        }
    }
}

test "scripted client: param binds the reply to the name, and collect keeps the first reply" {
    const gpa = testing.allocator;
    const h: handle_mod.Handle = .pci("0000:65:00.0");
    const right = try paramAttrs(gpa, h, null, "max_macs");
    defer gpa.free(right);
    const other = try paramAttrs(gpa, h, null, "region_snapshot_enable");
    defer gpa.free(other);
    {
        // Two family messages before the ACK: the first is the answer, the
        // second is drained and dropped.
        const reply = try scriptReply(gpa, uapi.CMD.PARAM_GET, &.{ right, other }, false);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        var p = try cl.param(h, "max_macs");
        defer p.deinit(gpa);
        try testing.expectEqualStrings("max_macs", p.name());
    }
    {
        const reply = try scriptReply(gpa, uapi.CMD.PARAM_GET, &.{ other, right }, false);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        try testing.expectError(error.UnexpectedHandle, cl.param(h, "max_macs"));
    }
    {
        // A bare ACK carries no parameter at all.
        const reply = try scriptReply(gpa, uapi.CMD.PARAM_GET, &.{}, false);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        try testing.expectError(error.MalformedReply, cl.param(h, "max_macs"));
    }
}

/// The script of one dump of one device, with `flags` on the family message and
/// `done` as the payload word of `NLMSG_DONE`.
fn dumpScript(gpa: std.mem.Allocator, flags: u16, done_flags: u16, done: i32) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const hdr = try codec.appendHeader(gpa, &list, script_family, codec.NLM_F_MULTI | flags, 1, ScriptSock.pid);
    try list.appendSlice(gpa, &.{ uapi.CMD.GET, uapi.family_version, 0, 0 });
    codec.finishHeader(&list, hdr);
    const term = try codec.appendHeader(gpa, &list, codec.NLMSG_DONE, codec.NLM_F_MULTI | done_flags, 1, ScriptSock.pid);
    var word: [4]u8 = undefined;
    std.mem.writeInt(i32, &word, done, @import("builtin").cpu.arch.endian());
    try list.appendSlice(gpa, &word);
    codec.finishHeader(&list, term);
    return list.toOwnedSlice(gpa);
}

test "a dump the kernel marks interrupted, or ends with an errno, is not returned as complete" {
    const gpa = testing.allocator;
    const cases = [_]struct { flags: u16, done_flags: u16, done: i32, want: RequestError }{
        .{ .flags = codec.NLM_F_DUMP_INTR, .done_flags = 0, .done = 0, .want = error.InconsistentDump },
        .{ .flags = 0, .done_flags = codec.NLM_F_DUMP_INTR, .done = 0, .want = error.InconsistentDump },
        .{ .flags = 0, .done_flags = 0, .done = -@as(i32, @backingInt(linux.E.NOMEM)), .want = error.SystemResources },
        // The errno wins over the flag.
        .{ .flags = codec.NLM_F_DUMP_INTR, .done_flags = 0, .done = -@as(i32, @backingInt(linux.E.NOMEM)), .want = error.SystemResources },
    };
    for (cases) |c| {
        const reply = try dumpScript(gpa, c.flags, c.done_flags, c.done);
        defer gpa.free(reply);
        var cl = scriptClient(reply);
        try testing.expectError(c.want, cl.devices());
    }
    const clean = try dumpScript(gpa, 0, 0, 0);
    defer gpa.free(clean);
    var cl = scriptClient(clean);
    const all = try cl.devices();
    gpa.free(all);
}

test "a dump given up part way does not make the next one Busy" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    // nlctrl stands in for the family: it always exists, needs no privilege and
    // its dump takes more than one receive.
    const sock = genl.Socket.open(testing.allocator) catch return error.SkipZigTest;
    var cl: Devlink = .{ .sock = sock, .family_id = 0x10 };
    defer cl.close();

    const msg = try genl.buildListFamiliesRequest(testing.allocator, cl.sock.nextSeq());
    defer testing.allocator.free(msg);
    try cl.sock.send(msg); // and never read: the kernel's dump stays running

    const replies = try cl.raw(.{ .cmd = 3, .version = 1, .dump = true });
    defer Devlink.freeRawReplies(testing.allocator, replies);
    try testing.expect(replies.len > 1);
}

test "raw refuses attributes the netlink length field cannot count" {
    const sock = genl.Socket.open(testing.allocator) catch return error.SkipZigTest;
    var cl: Devlink = .{ .sock = sock, .family_id = 0x10 };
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

    var cl: MockDevlink = .{ .sock = .{ .portid = pid, .datagram = list.items }, .family_id = family };
    var it: codec.MessageIterator = .{ .buf = &.{} };
    var finished = false;
    var interrupted = false;
    var msgs: u32 = 0;
    try testing.expectError(error.InconsistentDump, walkStep(&cl, seq, &it, &finished, &interrupted, &msgs));
}
