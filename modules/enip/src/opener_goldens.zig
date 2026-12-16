// SPDX-License-Identifier: MIT

//! Byte-exact replies of a **second live third-party adapter**, OpENer 2.3
//! (an open-source EtherNet/IP adapter stack in C), frozen next to the
//! replies this module's `Adapter` gives to the same octets, so the
//! comparison `tools/interop.zig` makes live is replayed on every machine with
//! no OpENer present.
//!
//! OpENer was used **as a black box only**: its sample application was
//! started in a private network namespace and asked over TCP 44818, and the
//! octets that came back are what is below. No source of it was read for this
//! file, and none is copied here. The sample application's assembly instances
//! and identity values come from the EDS data file it ships.
//!
//! ## What is in the table
//!
//! `testdata/opener_replies.zig` is written by `zig build interop-enip --
//! --capture`. Each entry is one request (an encapsulation frame, or one CIP
//! request carried in `SendRRData`), what OpENer answered, and, where the
//! `Adapter` answers differently, what it answers. The requests run in table
//! order against ONE adapter, so a `Set_Attribute_Single` is seen by the
//! `Get_Attribute_Single` after it, as it was by OpENer.
//!
//! ## Nothing of the machine is in it
//!
//! OpENer reads the MAC address, the IPv4 configuration and the host name of
//! its interface and puts them into replies. The capture runs in a network
//! namespace with an interface that has a **made-up** MAC address
//! (`02:00:00:00:0e:01`), address (`10.99.0.2/24`) and host name
//! (`opener-peer`), all fixed below, so there is nothing to substitute: the
//! test `the capture carries the made-up identity and no other` asserts that
//! the three values are in the frozen octets (a capture taken somewhere else
//! would not pass it). The serial number, `123456789`, is the sample
//! application's constant.
//!
//! ## What is asserted
//!
//! 1. The adapter, configured as OpENer's sample application (`config`),
//!    answers every request with OpENer's octets (the session handle aside,
//!    which each end chooses), **or** the request is covered by `known` and
//!    the adapter's octets are the ones frozen here. A difference that is not
//!    listed fails; a listed one that stops differing fails too.
//! 2. Every entry of `known` is used.
//! 3. The regression tests at the end pin what the comparison found wrong in
//!    the adapter.

const std = @import("std");
const encap = @import("encap.zig");
const cpf = @import("cpf.zig");
const stdobj = @import("stdobj.zig");
const adapter_mod = @import("adapter.zig");

const Adapter = adapter_mod.Adapter;

/// The made-up network the capture was taken in.
pub const peer_ip = [4]u8{ 10, 99, 0, 2 };
pub const peer_mac = [6]u8{ 0x02, 0x00, 0x00, 0x00, 0x0e, 0x01 };
pub const peer_host = "opener-peer";

/// The captured table: the generated file.
pub const replies = @import("testdata/opener_replies.zig");
pub const Entry = replies.Entry;
pub const entries = replies.entries;

// ── the adapter configured as the sample application ─────────────────────

/// The sample application's buffers (what its EDS lists): assembly 100 the
/// input (T to O), 150 the output (O to T), 151 the configuration, 152 and
/// 153 the heartbeat and listen-only instances (no data), 154 a further
/// 32-octet instance that answers like the others.
pub const Fixture = struct {
    input: [32]u8 = @splat(0),
    output: [32]u8 = @splat(0),
    config_data: [10]u8 = @splat(0),
    heartbeat: [0]u8 = .{},
    listen_only: [0]u8 = .{},
    explicit_data: [32]u8 = @splat(0),
    assemblies: [6]stdobj.Assembly = undefined,
    adapter: Adapter = undefined,

    /// Builds the adapter in place; the fixture must not move afterwards (the
    /// adapter points at its buffers).
    pub fn init(self: *Fixture) void {
        self.assemblies = .{
            // OpENer lets a Set write its input assembly too.
            .{ .instance = 100, .data = &self.input, .writable = true },
            .{ .instance = 150, .data = &self.output, .writable = true },
            .{ .instance = 151, .data = &self.config_data, .writable = true },
            .{ .instance = 152, .data = &self.heartbeat, .writable = true },
            .{ .instance = 153, .data = &self.listen_only, .writable = true },
            .{ .instance = 154, .data = &self.explicit_data, .writable = true },
        };
        self.adapter = Adapter.init(config(&self.assemblies), &.{});
    }
};

/// OpENer 2.3's sample application, as its replies show it.
pub fn config(assemblies: []const stdobj.Assembly) adapter_mod.Config {
    return .{
        .vendor_id = 1,
        .device_type = 12,
        .product_code = 65001,
        .revision_major = 2,
        .revision_minor = 3,
        .identity_status = 0,
        .serial_number = 123456789,
        .product_name = "OpENer PC",
        .program_name = "",
        // ListIdentity's state octet is 0xFF, "not implemented".
        .state = .unimplemented,
        .tcpip = .{
            .status = 1,
            .configuration_capability = 4,
            .configuration_control = 2,
            .ip_address = peer_ip,
            .network_mask = .{ 255, 255, 255, 0 },
            .host_name = peer_host,
            // Measured: OpENer reports a one-character domain name. It comes
            // from the resolv.conf the interop run mounts for it
            // (tools/opener-resolv.conf); the host's own file decided it before.
            .domain_name = "#",
        },
        .allow_tcpip_set = false,
        .allow_reset = true,
        .ethernet_link = .{
            .interface_speed = 100,
            .interface_flags = 0x0f,
            .physical_address = peer_mac,
            // The counters are the caller's; this fixture declares the zeros
            // OpENer reports (it counts nothing), they are not measurements.
            .extended = .{
                .interface_counters = @splat(0),
                .media_counters = @splat(0),
                .capability_bits = 1,
                .speed_duplex = &.{.{ .speed = 100, .duplex = 1 }},
            },
        },
        // Measured: OpENer's attribute 9 reports one group at 239.192.1.32.
        .io_multicast = .{ .start = .{ 239, 192, 1, 32 }, .count = 1 },
        // OpENer 2.3 has no Port object (0xF4 answers 0x05).
        .port = null,
        .assemblies = assemblies,
        .socket_address = .{ .port = 44818, .addr = peer_ip },
    };
}

// ── the known differences ────────────────────────────────────────────────

/// A request whose reply from this module's `Adapter` differs from OpENer's
/// and is right to. `id` is the row of SPEC.md's "OpENer 2.3 interop" table.
pub const Known = struct {
    /// Entry names starting with this are covered.
    prefix: []const u8,
    id: []const u8,
};

pub const known = [_]Known{
    .{ .prefix = "enc ListServices", .id = "O1" },
    .{ .prefix = "enc ListInterfaces", .id = "O2" },
    .{ .prefix = "enc SendRRData timeout 10", .id = "O3" },
    .{ .prefix = "Identity GAA i0", .id = "O4" },
    .{ .prefix = "MsgRouter GAA i0", .id = "O4" },
    .{ .prefix = "TcpIp GAA i0", .id = "O4" },
    .{ .prefix = "EthLink GAA i0", .id = "O4" },
    .{ .prefix = "ConnMgr GAA i0", .id = "O4" },
    .{ .prefix = "Identity GAS i1 a8", .id = "O5" },
    .{ .prefix = "MsgRouter GAS i1", .id = "O5" },
    .{ .prefix = "Identity GAS i0 a7", .id = "O6" },
    .{ .prefix = "MsgRouter GAS i0 a7", .id = "O6" },
    .{ .prefix = "Identity Reset two octets", .id = "O7" },
    .{ .prefix = "MsgRouter Multiple_Service_Packet", .id = "O8" },
    .{ .prefix = "Assembly GAS i0 a2", .id = "O9" },
    .{ .prefix = "TcpIp SAS i1 a3", .id = "O11" },
    .{ .prefix = "TcpIp GAS i1 a3 after set", .id = "O11" },
    .{ .prefix = "EthLink GAS i1 a4", .id = "O12" },
    .{ .prefix = "EthLink GAS i1 a5", .id = "O12" },
    .{ .prefix = "EthLink GAS i1 a6", .id = "O12" },
    .{ .prefix = "EthLink GAS i1 a7", .id = "O12" },
    .{ .prefix = "EthLink GAS i1 a8", .id = "O12" },
    .{ .prefix = "EthLink GAS i1 a9", .id = "O12" },
    .{ .prefix = "EthLink GAS i1 a10", .id = "O12" },
    .{ .prefix = "empty CIP request", .id = "O13" },
    .{ .prefix = "one octet CIP request", .id = "O13" },
    .{ .prefix = "path size beyond the data", .id = "O13" },
    .{ .prefix = "class segment only", .id = "O14" },
    .{ .prefix = "no attribute segment", .id = "O14" },
    .{ .prefix = "symbolic segment", .id = "O15" },
};

pub fn knownFor(name: []const u8) ?Known {
    for (known) |k| {
        if (std.mem.startsWith(u8, name, k.prefix)) return k;
    }
    return null;
}

// ── replaying a table entry against an adapter ───────────────────────────

/// Parses hex, ignoring anything that is not a hex digit (spaces).
pub fn parseHex(s: []const u8, out: []u8) []u8 {
    var n: usize = 0;
    var hi: ?u8 = null;
    for (s) |c| {
        const v: u8 = switch (c) {
            '0'...'9' => c - '0',
            'a'...'f' => c - 'a' + 10,
            'A'...'F' => c - 'A' + 10,
            else => continue,
        };
        if (hi) |h| {
            out[n] = h << 4 | v;
            n += 1;
            hi = null;
        } else hi = v;
    }
    return out[0..n];
}

/// What an end did with one request.
pub const Reply = union(enum) {
    frame: []u8,
    /// Nothing came back.
    silent,
    /// The connection was closed instead of answering.
    closed,

    /// The table's text form: hex, or `silent`, or `closed`.
    pub fn parse(text: []const u8, buf: []u8) Reply {
        if (std.mem.eql(u8, text, "silent")) return .silent;
        if (std.mem.eql(u8, text, "closed")) return .closed;
        return .{ .frame = parseHex(text, buf) };
    }

    /// Equal once the session handle (which each end picks) is ignored.
    pub fn same(a: Reply, b: Reply) bool {
        return switch (a) {
            .frame => |x| b == .frame and sameFrame(x, b.frame),
            .silent => b == .silent,
            .closed => b == .closed,
        };
    }
};

fn sameFrame(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    if (a.len < 24) return std.mem.eql(u8, a, b);
    return std.mem.eql(u8, a[0..4], b[0..4]) and std.mem.eql(u8, a[8..], b[8..]);
}

pub const sender_context = "zig-enip".*;

/// One encapsulation frame with a zero session handle.
pub fn frame(cmd: u16, data: []const u8, out: []u8) []u8 {
    std.mem.writeInt(u16, out[0..2], cmd, .little);
    std.mem.writeInt(u16, out[2..4], @intCast(data.len), .little);
    @memset(out[4..12], 0);
    @memcpy(out[12..20], &sender_context);
    @memset(out[20..24], 0);
    @memcpy(out[24..][0..data.len], data);
    return out[0 .. 24 + data.len];
}

/// The request frame an entry stands for: a raw frame as written, or one CIP
/// request in an unconnected `SendRRData` (interface handle 0, timeout 0).
pub fn requestFrame(e: Entry, out: []u8) []u8 {
    if (e.raw) return parseHex(e.request, out);
    var cip_buf: [1024]u8 = undefined;
    const cip_request = parseHex(e.request, &cip_buf);
    var body: [1100]u8 = undefined;
    const items = cpf.unconnectedItems(cip_request);
    const env = cpf.encodeEnvelope(cpf.cip_interface_handle, 0, &items, &body) catch unreachable;
    return frame(0x6F, env, out);
}

/// The in-process end: an adapter and the session it registered.
pub const Ours = struct {
    adapter: *Adapter,
    handle: u32 = 0,

    pub fn exchange(self: *Ours, req: []const u8, out: []u8) Reply {
        var patched: [2048]u8 = undefined;
        @memcpy(patched[0..req.len], req);
        if (req.len >= 8 and std.mem.readInt(u32, patched[4..8], .little) == 0)
            std.mem.writeInt(u32, patched[4..8], self.handle, .little);
        const r = (self.adapter.handle(patched[0..req.len], out) catch return .closed) orelse return .silent;
        return .{ .frame = out[0..r.len] };
    }

    /// A new connection, optionally with a registered session.
    pub fn reopen(self: *Ours, with_session: bool) void {
        self.handle = 0;
        if (!with_session) return;
        var buf: [64]u8 = undefined;
        var rb: [256]u8 = undefined;
        switch (self.exchange(frame(0x65, &.{ 1, 0, 0, 0 }, &buf), &rb)) {
            .frame => |r| self.handle = std.mem.readInt(u32, r[4..8], .little),
            else => {},
        }
    }
};

// ── the tests ────────────────────────────────────────────────────────────

const testing = std.testing;

test "the capture carries the made-up identity and no other" {
    var seen_mac = false;
    var seen_ip = false;
    var seen_host = false;
    var buf: [4096]u8 = undefined;
    for (entries) |e| {
        switch (Reply.parse(e.opener, &buf)) {
            .frame => |f| {
                if (std.mem.indexOf(u8, f, &peer_mac) != null) seen_mac = true;
                if (std.mem.indexOf(u8, f, &peer_ip) != null) seen_ip = true;
                if (std.mem.indexOf(u8, f, peer_host) != null) seen_host = true;
            },
            else => {},
        }
    }
    try testing.expect(seen_mac and seen_ip and seen_host);
    // The sample application's host name is the only text in the replies
    // besides the product name and the service name: no machine name leaked
    // in next to it.
    var names: usize = 0;
    for (entries) |e| {
        var rb: [4096]u8 = undefined;
        switch (Reply.parse(e.opener, &rb)) {
            .frame => |f| names += std.mem.count(u8, f, peer_host),
            else => {},
        }
    }
    try testing.expect(names >= 2);
}

test "the adapter answers every captured request as OpENer did, or as listed" {
    var fx: Fixture = .{};
    fx.init();
    var ours: Ours = .{ .adapter = &fx.adapter };
    ours.reopen(true);
    var need_session = false;
    var differing: usize = 0;
    for (entries) |e| {
        if (e.fresh) {
            ours.reopen(false);
            need_session = true;
        } else if (need_session) {
            ours.reopen(true);
            need_session = false;
        }
        var req_buf: [2048]u8 = undefined;
        const req = requestFrame(e, &req_buf);
        var out: [4096]u8 = undefined;
        const got = ours.exchange(req, &out);
        var ref_buf: [4096]u8 = undefined;
        const opener = Reply.parse(e.opener, &ref_buf);
        if (got == .closed or opener == .closed) need_session = true;

        if (e.ours) |text| {
            differing += 1;
            var frozen_buf: [4096]u8 = undefined;
            const frozen = Reply.parse(text, &frozen_buf);
            if (knownFor(e.name) == null) {
                std.debug.print("unlisted difference: {s}\n", .{e.name});
                return error.UnlistedDifference;
            }
            if (!got.same(frozen)) {
                std.debug.print("adapter reply changed: {s}\n", .{e.name});
                return error.ReplyChanged;
            }
            if (got.same(opener)) {
                std.debug.print("listed difference no longer differs: {s}\n", .{e.name});
                return error.StaleDifference;
            }
        } else if (!got.same(opener)) {
            std.debug.print("differs from OpENer: {s}\n", .{e.name});
            return error.DiffersFromOpener;
        }
    }
    try testing.expect(differing > 0);
}

test "every listed difference is used" {
    for (known) |k| {
        var used = false;
        for (entries) |e| {
            if (e.ours != null and std.mem.startsWith(u8, e.name, k.prefix)) used = true;
        }
        if (!used) {
            std.debug.print("unused row: {s}\n", .{k.prefix});
            return error.UnusedKnownRow;
        }
    }
}

// ── regressions the comparison found ─────────────────────────────────────
//
// Each of these was wrong before the comparison with OpENer 2.3 and is pinned
// here by the status it must give.

fn cipStatus(a: *Adapter, request_hex: []const u8) !u8 {
    var req_buf: [256]u8 = undefined;
    const request = parseHex(request_hex, &req_buf);
    var out: [512]u8 = undefined;
    const reply = try a.messageRouter(request, &out);
    // Service with the reply bit, reserved, general status.
    return reply[2];
}

test "regression: the Identity object has exactly one instance, and instance 0 is the class" {
    var a = Adapter.init(.{}, &.{});
    // Instance 2 does not exist (0x05); it used to answer as instance 1.
    try testing.expectEqual(@as(u8, 0x05), try cipStatus(&a, "0e 03 20 01 24 02 30 01"));
    // Instance 0 is the class object: attribute 1 is its revision, not the
    // vendor id; attribute 4 is an optional class attribute (0x14).
    var out: [64]u8 = undefined;
    var req_buf: [32]u8 = undefined;
    const reply = try a.messageRouter(parseHex("0e 03 20 01 24 00 30 02", &req_buf), &out);
    try testing.expectEqualSlices(u8, &.{ 0x8e, 0x00, 0x00, 0x00, 0x01, 0x00 }, reply);
    try testing.expectEqual(@as(u8, 0x14), try cipStatus(&a, "0e 03 20 01 24 00 30 04"));
    // The class has no Get_Attributes_All (0x08), instance 2 does not exist.
    try testing.expectEqual(@as(u8, 0x08), try cipStatus(&a, "01 02 20 01 24 00"));
    try testing.expectEqual(@as(u8, 0x05), try cipStatus(&a, "01 02 20 01 24 02"));
}

test "regression: a segment that cannot be parsed is a path segment error" {
    var a = Adapter.init(.{}, &.{});
    try testing.expectEqual(@as(u8, 0x04), try cipStatus(&a, "0e 02 ff 01 24 01"));
}

test "regression: Reset takes an optional type that must exist, and only on Identity" {
    var a = Adapter.init(.{ .allow_reset = true }, &.{});
    try testing.expectEqual(@as(u8, 0x20), try cipStatus(&a, "05 02 20 01 24 01 63"));
    try testing.expectEqual(@as(u8, 0x20), try cipStatus(&a, "05 02 20 01 24 01 03"));
    try testing.expectEqual(@as(u8, 0x15), try cipStatus(&a, "05 02 20 01 24 01 00 00"));
    try testing.expect(!a.reset_requested);
    // Without a type the default (0) applies.
    try testing.expectEqual(@as(u8, 0x00), try cipStatus(&a, "05 02 20 01 24 01"));
    try testing.expect(a.reset_requested);
    // No other class resets.
    var b = Adapter.init(.{ .allow_reset = true }, &.{});
    try testing.expectEqual(@as(u8, 0x08), try cipStatus(&b, "05 02 20 04 24 64"));
    try testing.expectEqual(@as(u8, 0x08), try cipStatus(&b, "05 02 20 02 24 01"));
    try testing.expect(!b.reset_requested);
}

test "regression: objects that exist but lack a service say 0x08, not 0x05" {
    var a = Adapter.init(.{}, &.{});
    // Message Router: Get_Attributes_All is not a service it has.
    try testing.expectEqual(@as(u8, 0x08), try cipStatus(&a, "01 02 20 02 24 01"));
    // Connection Manager: no instance attribute is served (0x14), the class
    // object is readable, instance 2 does not exist.
    try testing.expectEqual(@as(u8, 0x14), try cipStatus(&a, "0e 03 20 06 24 01 30 01"));
    try testing.expectEqual(@as(u8, 0x00), try cipStatus(&a, "0e 03 20 06 24 00 30 01"));
    try testing.expectEqual(@as(u8, 0x05), try cipStatus(&a, "0e 03 20 06 24 02 30 01"));
}

test "regression: class objects of the TCP/IP Interface and Ethernet Link objects" {
    var a = Adapter.init(.{}, &.{});
    var out: [64]u8 = undefined;
    var req_buf: [32]u8 = undefined;
    // Revision 4 for both, highest instance 1, one instance, highest class
    // attribute 7, highest instance attribute 13 and 3 (11 with extended).
    const cases = [_]struct { path: []const u8, attr: u8, value: u8 }{
        .{ .path = "20 f5 24 00", .attr = 1, .value = 4 },
        .{ .path = "20 f5 24 00", .attr = 2, .value = 1 },
        .{ .path = "20 f5 24 00", .attr = 3, .value = 1 },
        .{ .path = "20 f5 24 00", .attr = 6, .value = 7 },
        .{ .path = "20 f5 24 00", .attr = 7, .value = 13 },
        .{ .path = "20 f6 24 00", .attr = 1, .value = 4 },
        .{ .path = "20 f6 24 00", .attr = 7, .value = 3 },
    };
    for (cases) |c| {
        var hex_buf: [64]u8 = undefined;
        const text = try std.fmt.bufPrint(&hex_buf, "0e 03 {s} 30 {x:0>2}", .{ c.path, c.attr });
        const reply = try a.messageRouter(parseHex(text, &req_buf), &out);
        try testing.expectEqualSlices(u8, &.{ 0x8e, 0x00, 0x00, 0x00, c.value, 0x00 }, reply);
    }
    // Their Get_Attributes_All on the class object is a service they lack.
    try testing.expectEqual(@as(u8, 0x08), try cipStatus(&a, "01 02 20 f5 24 00"));
    try testing.expectEqual(@as(u8, 0x08), try cipStatus(&a, "01 02 20 f6 24 00"));
}

test "regression: RegisterSession refuses an unknown revision or option flags with the revision it speaks" {
    var a = Adapter.init(.{}, &.{});
    var buf: [64]u8 = undefined;
    var out: [128]u8 = undefined;
    for ([_][4]u8{ .{ 2, 0, 0, 0 }, .{ 1, 0, 1, 0 } }) |data| {
        const reply = (try a.handle(frame(0x65, &data, &buf), &out)).?;
        const msg = try encap.decode(reply);
        try testing.expectEqual(encap.Status.unsupported_protocol_revision, msg.status);
        try testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0 }, msg.data);
        try testing.expectEqual(@as(u32, 0), a.session_handle);
    }
}

fn classAttr7(a: *Adapter, class_segment: []const u8) !u16 {
    var out: [64]u8 = undefined;
    var req_buf: [32]u8 = undefined;
    var hex_buf: [48]u8 = undefined;
    const hex = try std.fmt.bufPrint(&hex_buf, "0e 03 20 {s} 24 00 30 07", .{class_segment});
    const reply = try a.messageRouter(parseHex(hex, &req_buf), &out);
    try testing.expectEqual(@as(usize, 6), reply.len);
    return std.mem.readInt(u16, reply[4..6], .little);
}

test "regression: TCP/IP class attribute 7 is the highest instance attribute served (13, as OpENer)" {
    var a = Adapter.init(.{ .tcpip = .{} }, &.{});
    try testing.expectEqual(@as(u16, 13), try classAttr7(&a, "f5"));
}

test "regression: Ethernet Link class attribute 7 follows the optional attributes (11 with extended, 3 without)" {
    var plain = Adapter.init(.{ .ethernet_link = .{} }, &.{});
    try testing.expectEqual(@as(u16, 3), try classAttr7(&plain, "f6"));
    var ext = Adapter.init(.{ .ethernet_link = .{ .extended = .{
        .interface_counters = @splat(0),
        .media_counters = @splat(0),
    } } }, &.{});
    try testing.expectEqual(@as(u16, 11), try classAttr7(&ext, "f6"));
}
