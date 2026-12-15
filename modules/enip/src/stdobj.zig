// SPDX-License-Identifier: MIT

//! The standard CIP objects a scanner or commissioning tool reads off every
//! EtherNet/IP device, as the adapter serves them: the **TCP/IP Interface**
//! object (class `0xF5`, CIP Vol 2 ch. 5-4) and the **Ethernet Link** object
//! (class `0xF6`, ch. 5-5).
//!
//! Everything here is pure: the values come from the caller's configuration
//! (no operating-system call, no clock, no socket) and the functions turn an
//! attribute number into reply octets, or a `Set_Attribute_Single` payload
//! into a general status. The adapter owns the routing and the CIP framing.
//!
//! Encodings follow CIP Vol 2 and the way OpENer (BSD-style licence, source
//! read for the wire format only), EIPScanner (MIT) and pycomm3 (MIT) read
//! them:
//!
//! * an IPv4 address is a `UDINT` whose value is the address read as a
//!   big-endian number (`192.168.1.1` is `0xC0A80101`), so on the wire, which
//!   is little-endian, it is `01 01 A8 C0`;
//! * a `STRING` is a 16-bit length then the octets, and an odd-length one is
//!   followed by one zero pad octet (OpENer's `EncodeCipString`, Vol 2's
//!   word alignment of attribute 5);
//! * the Physical Link Object attribute is a 16-bit path size in words then a
//!   padded EPATH (`20 F6 24 <instance>`), or size 0 for no link.

const std = @import("std");
const cip = @import("cip.zig");

pub const Error = error{TooLong};

/// Vol 2 Table 5-4.3: the domain name is at most 48 octets, the host name at
/// most 64 (RFC 1123, OpENer's limits).
pub const max_domain_name: usize = 48;
pub const max_host_name: usize = 64;

/// Instance attribute numbers (Vol 2 Table 5-4.3).
pub const TcpIpAttr = struct {
    pub const status: u16 = 1;
    pub const configuration_capability: u16 = 2;
    pub const configuration_control: u16 = 3;
    pub const physical_link_object: u16 = 4;
    pub const interface_configuration: u16 = 5;
    pub const host_name: u16 = 6;
    /// Optional, served singly: TTL value and multicast configuration (the
    /// addresses I/O connections are given), and the encapsulation inactivity
    /// timeout. The others (7, 10, 11, 12) are only in `Get_Attributes_All`.
    pub const ttl_value: u16 = 8;
    pub const mcast_config: u16 = 9;
    pub const encapsulation_inactivity_timeout: u16 = 13;
};

/// What attribute 9 (multicast configuration) reports: the pool the adapter
/// hands I/O multicast groups from (`Config.io_multicast`).
pub const McastConfig = struct {
    start: [4]u8 = .{ 239, 192, 1, 0 },
    count: u16 = 32,
};

/// Bit of the Status attribute: an interface configuration change waits for a
/// reset (Vol 2: "Interface Configuration Pending").
pub const status_config_pending: u32 = 0x10;
/// Configuration Capability bit 4: "Configuration Settable".
pub const capability_settable: u32 = 0x10;
const control_method_mask: u32 = 0x0F;
const control_dns_enable: u32 = 0x10;

/// What the TCP/IP Interface object (instance 1) reports. All of it is
/// caller-supplied; nothing is read from the operating system.
pub const TcpIpConfig = struct {
    /// Attribute 1. Default `1`: the configuration was obtained from stored
    /// (non-volatile) data, which is what a statically configured device says.
    status: u32 = 0x0000_0001,
    /// Attribute 2. Default `0`: no DHCP, BOOTP or DNS client. The
    /// "Configuration Settable" bit is added automatically when the adapter
    /// is configured to accept `Set_Attribute_Single`.
    configuration_capability: u32 = 0,
    /// Attribute 3, the start-up value: bits 0-3 the method (`0` stored,
    /// `1` BOOTP, `2` DHCP), bit 4 DNS enable.
    configuration_control: u32 = 0,
    /// Attribute 4: the Ethernet Link instance the interface sits on
    /// (`20 F6 24 <n>`); `0` reports an empty path.
    physical_link_instance: u8 = 1,
    /// Attribute 5 (interface configuration).
    ip_address: [4]u8 = @splat(0),
    network_mask: [4]u8 = @splat(0),
    gateway: [4]u8 = @splat(0),
    name_server: [4]u8 = @splat(0),
    name_server_2: [4]u8 = @splat(0),
    domain_name: []const u8 = "",
    /// Attribute 6.
    host_name: []const u8 = "",
    /// Attribute 8, the time to live of multicast packets.
    ttl_value: u8 = 1,
    /// Attribute 13, seconds of silence after which a TCP session is closed
    /// (what the value says; the adapter does not time sessions out).
    inactivity_timeout_s: u16 = 120,
};

/// What a successful `Set_Attribute_Single` changed. Starts as "nothing
/// changed", so the configured values are what is reported.
pub const TcpIpState = struct {
    control: ?u32 = null,
    iface_set: bool = false,
    addrs: [5][4]u8 = undefined,
    domain_buf: [max_domain_name]u8 = undefined,
    domain_len: usize = 0,
    host_set: bool = false,
    host_buf: [max_host_name]u8 = undefined,
    host_len: usize = 0,
    pending: bool = false,

    fn domain(self: *const TcpIpState, cfg: TcpIpConfig) []const u8 {
        return if (self.iface_set) self.domain_buf[0..self.domain_len] else cfg.domain_name;
    }

    fn host(self: *const TcpIpState, cfg: TcpIpConfig) []const u8 {
        return if (self.host_set) self.host_buf[0..self.host_len] else cfg.host_name;
    }

    fn addr(self: *const TcpIpState, cfg: TcpIpConfig, i: usize) [4]u8 {
        if (self.iface_set) return self.addrs[i];
        return switch (i) {
            0 => cfg.ip_address,
            1 => cfg.network_mask,
            2 => cfg.gateway,
            3 => cfg.name_server,
            else => cfg.name_server_2,
        };
    }

    fn controlValue(self: *const TcpIpState, cfg: TcpIpConfig) u32 {
        return self.control orelse cfg.configuration_control;
    }
};

fn putU16(buf: []u8, v: u16) void {
    std.mem.writeInt(u16, buf[0..2], v, .little);
}

fn putU32(buf: []u8, v: u32) void {
    std.mem.writeInt(u32, buf[0..4], v, .little);
}

/// A `STRING`: length, octets, pad to an even length. Returns the octets used.
fn putString(buf: []u8, s: []const u8, limit: usize) Error!usize {
    if (s.len > limit) return error.TooLong;
    putU16(buf, @intCast(s.len));
    @memcpy(buf[2..][0..s.len], s);
    if (s.len & 1 != 0) {
        buf[2 + s.len] = 0;
        return 3 + s.len;
    }
    return 2 + s.len;
}

/// Writes attribute `attr` of the TCP/IP Interface object into `buf` (at
/// least 256 octets) and returns its length, or `null` when the attribute is
/// not served.
pub fn tcpipAttribute(
    cfg: TcpIpConfig,
    st: *const TcpIpState,
    settable: bool,
    mcast: McastConfig,
    attr: u16,
    buf: []u8,
) Error!?usize {
    switch (attr) {
        TcpIpAttr.ttl_value => {
            buf[0] = cfg.ttl_value;
            return 1;
        },
        // Allocation control 0 (the default algorithm), a reserved octet,
        // the number of groups and the first one.
        TcpIpAttr.mcast_config => {
            buf[0] = 0;
            buf[1] = 0;
            putU16(buf[2..], mcast.count);
            putU32(buf[4..], std.mem.readInt(u32, &mcast.start, .big));
            return 8;
        },
        TcpIpAttr.encapsulation_inactivity_timeout => {
            putU16(buf, cfg.inactivity_timeout_s);
            return 2;
        },
        TcpIpAttr.status => {
            putU32(buf, cfg.status | if (st.pending) status_config_pending else 0);
            return 4;
        },
        TcpIpAttr.configuration_capability => {
            putU32(buf, cfg.configuration_capability | if (settable) capability_settable else 0);
            return 4;
        },
        TcpIpAttr.configuration_control => {
            putU32(buf, st.controlValue(cfg));
            return 4;
        },
        TcpIpAttr.physical_link_object => {
            if (cfg.physical_link_instance == 0) {
                putU16(buf, 0);
                return 2;
            }
            putU16(buf, 2);
            buf[2] = 0x20;
            buf[3] = @intCast(@backingInt(cip.ClassCode.ethernet_link));
            buf[4] = 0x24;
            buf[5] = cfg.physical_link_instance;
            return 6;
        },
        TcpIpAttr.interface_configuration => {
            var off: usize = 0;
            for (0..5) |i| {
                putU32(buf[off..], std.mem.readInt(u32, &st.addr(cfg, i), .big));
                off += 4;
            }
            return off + try putString(buf[off..], st.domain(cfg), max_domain_name);
        },
        TcpIpAttr.host_name => return try putString(buf, st.host(cfg), max_host_name),
        else => return null,
    }
}

/// What a `Get_Attributes_All` returns: attributes 1 to 6, then the layout
/// OpENer 2.3 answers (measured, row O10 of SPEC.md): attribute 7 (Safety
/// Network Number, 6 octets), 8, 9, 10 (Select ACD, 1), 11 (Last Conflict
/// Detected, 35: activity, remote MAC, ARP PDU 28) and 12 (Quick Connect, 1),
/// then 13. The octets of 7, 10, 11 and 12 are zero: those features are not
/// implemented (no safety network number, ACD off, no conflict seen, quick
/// connect off), and a `Get_Attribute_Single` of them is `attribute_not_supported`
/// as on OpENer. Returns the total length.
pub fn tcpipAll(cfg: TcpIpConfig, st: *const TcpIpState, settable: bool, mcast: McastConfig, buf: []u8) Error!usize {
    var off: usize = 0;
    var attr: u16 = TcpIpAttr.status;
    while (attr <= TcpIpAttr.host_name) : (attr += 1) {
        off += (try tcpipAttribute(cfg, st, settable, mcast, attr, buf[off..])).?;
    }
    @memset(buf[off..][0..6], 0); // 7
    off += 6;
    off += (try tcpipAttribute(cfg, st, settable, mcast, TcpIpAttr.ttl_value, buf[off..])).?;
    off += (try tcpipAttribute(cfg, st, settable, mcast, TcpIpAttr.mcast_config, buf[off..])).?;
    @memset(buf[off..][0 .. 1 + 35 + 1], 0); // 10, 11, 12
    off += 1 + 35 + 1;
    off += (try tcpipAttribute(cfg, st, settable, mcast, TcpIpAttr.encapsulation_inactivity_timeout, buf[off..])).?;
    return off;
}

fn isAlnum(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9');
}

/// RFC 1123 label as OpENer checks it: alphanumeric first and last octet,
/// letters, digits and `-` between, at least one octet.
fn validLabel(s: []const u8) bool {
    if (s.len == 0 or !isAlnum(s[0]) or !isAlnum(s[s.len - 1])) return false;
    for (s) |c| if (!isAlnum(c) and c != '-') return false;
    return true;
}

/// A dot-separated list of labels; no leading, trailing or doubled dot.
fn validDomain(s: []const u8) bool {
    if (s.len == 0) return true;
    var it = std.mem.splitScalar(u8, s, '.');
    while (it.next()) |label| if (!validLabel(label)) return false;
    return true;
}

fn validMask(mask: u32) bool {
    const host_span = ~mask +% 1;
    return host_span != 0 and host_span & (host_span - 1) == 0 and mask != 0xFFFF_FFFF;
}

fn networkOrBroadcast(ip: u32, mask: u32) bool {
    return ip & mask == ip or ip | ~mask == ip;
}

/// OpENer's `IsValidNetworkConfig` (Vol 2 Table 5-4.3 hints): the address is
/// set, not loopback, in class A/B/C and neither the network nor the
/// broadcast address; the mask is zero or a contiguous prefix; a gateway is
/// in class A/B/C, not loopback, not network/broadcast and on the same
/// network; the name servers are in class A/B/C.
fn validInterface(a: [5]u32) bool {
    const ip = a[0];
    const mask = a[1];
    const gw = a[2];
    if (ip == 0) return false;
    if (mask != 0 and !validMask(mask)) return false;
    for ([_]u32{ ip, gw, a[3], a[4] }) |x| if (x >= 0xE000_0000) return false;
    if (ip >> 24 == 127 or gw >> 24 == 127) return false;
    if (networkOrBroadcast(ip, mask)) return false;
    if (gw != 0) {
        if (networkOrBroadcast(gw, mask)) return false;
        if (mask != 0 and mask & ip != mask & gw) return false;
    }
    return true;
}

/// The octets a counted `STRING` field occupies, or the status that refuses
/// them: `data.len` must be the length prefix plus the string, with or
/// without the pad octet.
fn stringField(data: []const u8, at: usize, limit: usize) union(enum) { ok: []const u8, status: cip.GeneralStatus } {
    if (data.len < at + 2) return .{ .status = .not_enough_data };
    const n: usize = std.mem.readInt(u16, data[at..][0..2], .little);
    if (n > limit) return .{ .status = .too_much_data };
    if (data.len < at + 2 + n) return .{ .status = .not_enough_data };
    if (data.len > at + 2 + n + (n & 1)) return .{ .status = .too_much_data };
    return .{ .ok = data[at + 2 ..][0..n] };
}

/// `Set_Attribute_Single` on the TCP/IP Interface object: `success`, or the
/// general status that refuses it. Only attributes 3, 5 and 6 can be set, and
/// only when `settable`; everything else the object serves is read-only
/// (`attribute_not_settable`), anything it does not serve is
/// `attribute_not_supported`.
pub fn tcpipSet(
    cfg: TcpIpConfig,
    st: *TcpIpState,
    settable: bool,
    attr: u16,
    data: []const u8,
) cip.GeneralStatus {
    switch (attr) {
        TcpIpAttr.status,
        TcpIpAttr.configuration_capability,
        TcpIpAttr.physical_link_object,
        => return .attribute_not_settable,
        TcpIpAttr.configuration_control => {
            if (!settable) return .attribute_not_settable;
            if (data.len < 4) return .not_enough_data;
            if (data.len > 4) return .too_much_data;
            const v = std.mem.readInt(u32, data[0..4], .little);
            if (v & control_method_mask >= 3 or v & ~(control_method_mask | control_dns_enable) != 0)
                return .invalid_attribute_value;
            st.control = v;
            return .success;
        },
        TcpIpAttr.interface_configuration => {
            if (!settable) return .attribute_not_settable;
            // Only a statically configured interface takes an address.
            if (st.controlValue(cfg) & control_method_mask != 0) return .object_state_conflict;
            const domain = switch (stringField(data, 20, max_domain_name)) {
                .ok => |s| s,
                .status => |s| return s,
            };
            var a: [5]u32 = undefined;
            for (0..5) |i| a[i] = std.mem.readInt(u32, data[i * 4 ..][0..4], .little);
            if (!validInterface(a) or !validDomain(domain)) return .invalid_attribute_value;
            for (0..5) |i| std.mem.writeInt(u32, &st.addrs[i], a[i], .big);
            @memcpy(st.domain_buf[0..domain.len], domain);
            st.domain_len = domain.len;
            st.iface_set = true;
            st.pending = true;
            return .success;
        },
        TcpIpAttr.host_name => {
            if (!settable) return .attribute_not_settable;
            const name = switch (stringField(data, 0, max_host_name)) {
                .ok => |s| s,
                .status => |s| return s,
            };
            if (!validLabel(name)) return .invalid_attribute_value;
            @memcpy(st.host_buf[0..name.len], name);
            st.host_len = name.len;
            st.host_set = true;
            st.pending = true;
            return .success;
        },
        else => return .attribute_not_supported,
    }
}

/// Instance attribute numbers of the Ethernet Link object (Vol 2 ch. 5-5).
pub const EthLinkAttr = struct {
    pub const interface_speed: u16 = 1;
    pub const interface_flags: u16 = 2;
    pub const physical_address: u16 = 3;
    /// Served only with `EthLinkConfig.extended`.
    pub const interface_counters: u16 = 4;
    pub const media_counters: u16 = 5;
    pub const interface_control: u16 = 6;
    pub const interface_type: u16 = 7;
    pub const interface_state: u16 = 8;
    pub const admin_state: u16 = 9;
    pub const interface_label: u16 = 10;
    pub const interface_capability: u16 = 11;
};

/// One speed/duplex pair of the interface capability (attribute 11).
pub const SpeedDuplex = struct {
    /// Mbit/s.
    speed: u16,
    /// 0 half, 1 full.
    duplex: u8,
};

/// The optional attributes 4 to 11 of the Ethernet Link object. **All values
/// are the caller's**: the adapter has no counters of its own, and with this
/// field absent (the default) attributes 4 to 11 are `attribute_not_supported`
/// and `Get_Attributes_All` stops at 3. Present, `Get_Attributes_All` returns
/// 1 to 11 in order (the layout OpENer 2.3 answers, SPEC row O12).
pub const EthLinkExtended = struct {
    /// Attribute 4: In_Octets, In_Ucast_Packets, In_NUcast_Packets,
    /// In_Discards, In_Errors, In_Unknown_Protos, Out_Octets,
    /// Out_Ucast_Packets, Out_NUcast_Packets, Out_Discards, Out_Errors.
    interface_counters: [11]u32,
    /// Attribute 5: Alignment_Errors, FCS_Errors, Single_Collisions,
    /// Multiple_Collisions, SQE_Test_Errors, Deferred_Transmissions,
    /// Late_Collisions, Excessive_Collisions, MAC_Transmit_Errors,
    /// Carrier_Sense_Errors, Frame_Too_Long, MAC_Receive_Errors.
    media_counters: [12]u32,
    /// Attribute 6: control bits (bit 0 autonegotiate, bit 1 forced duplex)
    /// and the forced speed in Mbit/s.
    control_bits: u16 = 0,
    forced_speed: u16 = 0,
    /// Attributes 7, 8, 9: interface type, interface state, admin state
    /// (0 = unknown / unknown / unknown).
    interface_type: u8 = 0,
    interface_state: u8 = 0,
    admin_state: u8 = 0,
    /// Attribute 10, at most 64 octets.
    label: []const u8 = "",
    /// Attribute 11: capability bits and the speed/duplex pairs (at most 8).
    capability_bits: u32 = 0,
    speed_duplex: []const SpeedDuplex = &.{},
};

/// What the Ethernet Link object (instance 1) reports: the three attributes
/// Vol 2 marks required. The counters (4, 5), interface control (6) and the
/// rest are optional and not served (`attribute_not_supported`). All values
/// are the caller's; nothing is read from the operating system.
pub const EthLinkConfig = struct {
    /// Attribute 1, in Mbit/s (`0` when unknown or autonegotiating).
    interface_speed: u32 = 100,
    /// Attribute 2: bit 0 link active, bit 1 full duplex, bits 2-4 the
    /// autonegotiation status (`3`: speed and duplex determined), bit 5
    /// manual setting requires reset, bit 6 local hardware fault. Default
    /// `0x0F`: link up, full duplex, autonegotiation succeeded.
    interface_flags: u32 = 0x0000_000F,
    /// Attribute 3, six octets in transmission order. The default is a
    /// locally administered address, a placeholder to be set.
    physical_address: [6]u8 = .{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 },
    /// Attributes 4 to 11, from the caller. `null`: not served.
    extended: ?EthLinkExtended = null,
};

/// Writes attribute `attr` of the Ethernet Link object into `buf` and returns
/// its length, or `null` when the attribute is not served.
pub fn ethLinkAttribute(cfg: EthLinkConfig, attr: u16, buf: []u8) ?usize {
    switch (attr) {
        EthLinkAttr.interface_speed => {
            putU32(buf, cfg.interface_speed);
            return 4;
        },
        EthLinkAttr.interface_flags => {
            putU32(buf, cfg.interface_flags);
            return 4;
        },
        EthLinkAttr.physical_address => {
            @memcpy(buf[0..6], &cfg.physical_address);
            return 6;
        },
        else => {},
    }
    const x = cfg.extended orelse return null;
    switch (attr) {
        EthLinkAttr.interface_counters => {
            for (x.interface_counters, 0..) |v, i| putU32(buf[4 * i ..], v);
            return 44;
        },
        EthLinkAttr.media_counters => {
            for (x.media_counters, 0..) |v, i| putU32(buf[4 * i ..], v);
            return 48;
        },
        EthLinkAttr.interface_control => {
            putU16(buf, x.control_bits);
            putU16(buf[2..], x.forced_speed);
            return 4;
        },
        EthLinkAttr.interface_type => {
            buf[0] = x.interface_type;
            return 1;
        },
        EthLinkAttr.interface_state => {
            buf[0] = x.interface_state;
            return 1;
        },
        EthLinkAttr.admin_state => {
            buf[0] = x.admin_state;
            return 1;
        },
        EthLinkAttr.interface_label => {
            const n: usize = @min(x.label.len, max_eth_label);
            buf[0] = @intCast(n);
            @memcpy(buf[1..][0..n], x.label[0..n]);
            return 1 + n;
        },
        EthLinkAttr.interface_capability => {
            putU32(buf, x.capability_bits);
            // `@min` with a comptime bound narrows to u4, and `3 * n` overflowed from 6 pairs.
            const n: usize = @min(x.speed_duplex.len, max_speed_duplex);
            buf[4] = @intCast(n);
            for (x.speed_duplex[0..n], 0..) |sd, i| {
                putU16(buf[5 + 3 * i ..], sd.speed);
                buf[7 + 3 * i] = sd.duplex;
            }
            return 5 + 3 * n;
        },
        else => return null,
    }
}

/// Longest interface label and most speed/duplex pairs served; a buffer of
/// `eth_link_buffer` octets holds any attribute and `Get_Attributes_All`.
pub const max_eth_label: usize = 64;
pub const max_speed_duplex: usize = 8;
pub const eth_link_buffer: usize = 14 + 44 + 48 + 4 + 3 + (1 + max_eth_label) + (5 + 3 * max_speed_duplex);

/// `Get_Attributes_All`: attributes 1 to 3 in order, and 4 to 11 when the
/// caller supplied `extended`.
pub fn ethLinkAll(cfg: EthLinkConfig, buf: []u8) usize {
    var off: usize = 0;
    var attr: u16 = EthLinkAttr.interface_speed;
    const last: u16 = if (cfg.extended != null) EthLinkAttr.interface_capability else EthLinkAttr.physical_address;
    while (attr <= last) : (attr += 1) {
        off += ethLinkAttribute(cfg, attr, buf[off..]).?;
    }
    return off;
}

// ── Message Router object (class 0x02, CIP Vol 1 ch. 5-3) ───────────────────

/// Instance attribute numbers of the Message Router object served here. The
/// optional attribute 4 (Active Connections, the ids themselves) is not
/// served.
pub const MessageRouterAttr = struct {
    pub const object_list: u16 = 1;
    pub const number_available: u16 = 2;
    pub const number_active: u16 = 3;
};

/// What attributes 2 and 3 report: the connection slots the adapter has and
/// the ones in use. Attribute 1 is built from the classes the adapter
/// actually answers (the caller of `messageRouterAttribute` lists them).
pub const MessageRouterState = struct {
    number_available: u16,
    number_active: u16,
};

/// Attribute `attr` of Message Router instance 1. `classes` is the object
/// list: attribute 1 is a `UINT` count then that many `UINT` class codes.
/// Returns the length, `null` when the attribute is not served, or
/// `error.TooLong` when it does not fit `buf`.
pub fn messageRouterAttribute(
    classes: []const u16,
    st: MessageRouterState,
    attr: u16,
    buf: []u8,
) Error!?usize {
    switch (attr) {
        MessageRouterAttr.object_list => {
            const need = 2 + 2 * classes.len;
            if (classes.len > std.math.maxInt(u16) or buf.len < need) return error.TooLong;
            putU16(buf, @intCast(classes.len));
            for (classes, 0..) |c, i| putU16(buf[2 + 2 * i ..], c);
            return need;
        },
        MessageRouterAttr.number_available => {
            if (buf.len < 2) return error.TooLong;
            putU16(buf, st.number_available);
            return 2;
        },
        MessageRouterAttr.number_active => {
            if (buf.len < 2) return error.TooLong;
            putU16(buf, st.number_active);
            return 2;
        },
        else => return null,
    }
}

// ── Port object (class 0xF4, CIP Vol 2 ch. 3-7) ─────────────────────────────

/// Instance attributes of the Port object served here. The optional ones
/// (name, type name, description, node address, port routing capabilities)
/// are not served: see SPEC.
pub const PortAttr = struct {
    pub const port_type: u16 = 1;
    pub const port_number: u16 = 2;
    pub const link_object: u16 = 3;
};

/// Instance 1 of the Port object: the EtherNet/IP port, whose link object is
/// the Ethernet Link object instance 1.
pub const PortConfig = struct {
    /// Attribute 1: 4 is the port type of an EtherNet/IP (TCP/IP) port.
    port_type: u16 = 4,
    /// Attribute 2: the number the device gives this port.
    port_number: u16 = 2,
    /// Attribute 3 names Ethernet Link instance `link_instance` (`20 F6 24 n`);
    /// 0 reports an empty path (size 0).
    link_instance: u8 = 1,
};

pub fn portAttribute(cfg: PortConfig, attr: u16, buf: []u8) ?usize {
    switch (attr) {
        PortAttr.port_type => {
            putU16(buf, cfg.port_type);
            return 2;
        },
        PortAttr.port_number => {
            putU16(buf, cfg.port_number);
            return 2;
        },
        PortAttr.link_object => {
            if (cfg.link_instance == 0) {
                putU16(buf, 0);
                return 2;
            }
            putU16(buf, 2);
            buf[2..6].* = .{ 0x20, 0xF6, 0x24, cfg.link_instance };
            return 6;
        },
        else => return null,
    }
}

// ── Assembly object (class 0x04, CIP Vol 1 ch. 5-5) ─────────────────────────

/// Class revision the Assembly object reports: `2`, which OpENer 2.3 reports
/// too.
pub const assembly_revision: u16 = 2;
/// Highest instance attribute number reported (class attribute 7).
pub const assembly_max_instance_attribute: u16 = 4;

/// Instance attribute numbers (Vol 1 Table 5-5.2): 3 is the data (a byte
/// array, `Get` and `Set`), 4 its size in octets (`UINT`, `Get` only).
pub const AssemblyAttr = struct {
    pub const data: u16 = 3;
    pub const size: u16 = 4;
};

/// One Assembly instance, defined by the caller. The octets live in the
/// caller's memory: a read answers with the buffer as it is, a successful
/// `Set_Attribute_Single` overwrites it, so the application publishes its
/// outputs and reads its inputs by touching the same bytes.
pub const Assembly = struct {
    /// Instance id, `1` to `65535` (`0` is the class itself and is never
    /// served; a repeated id is answered from its first entry).
    instance: u16,
    /// Attribute 3. Its length is attribute 4 and the only size a
    /// `Set_Attribute_Single` accepts. At most 65535 octets (the size is a
    /// `UINT`); a longer buffer is not served.
    data: []u8,
    /// Whether `Set_Attribute_Single` may write attribute 3. A read-only
    /// instance answers `attribute_not_settable`, like an input assembly.
    writable: bool = false,
    /// Handed back to both hooks.
    ctx: ?*anyopaque = null,
    /// Called before attribute 3 is read, so the application can refresh the
    /// buffer (OpENer's `BeforeAssemblyDataSend`).
    before_get: ?*const fn (ctx: ?*anyopaque, data: []u8) void = null,
    /// Called after a `Set_Attribute_Single` has overwritten the buffer
    /// (OpENer's `AfterAssemblyDataReceived`). Returning `false` answers
    /// `invalid_attribute_value`; as in OpENer the octets are already stored.
    after_set: ?*const fn (ctx: ?*anyopaque, data: []const u8) bool = null,
};

/// The served instance `id`, or `null` (instance 0, an unknown id, a buffer
/// that does not fit the `UINT` size attribute).
pub fn assemblyFind(list: []const Assembly, id: u32) ?*const Assembly {
    if (id == 0 or id > std.math.maxInt(u16)) return null;
    for (list) |*a| {
        if (a.instance == id and a.data.len <= std.math.maxInt(u16)) return a;
    }
    return null;
}

/// What the class object (instance 0) of one standard class reports.
pub const ClassObject = struct {
    /// Class attribute 1.
    revision: u16,
    /// Class attribute 2: the **highest instance number** (not the count).
    max_instance: u16,
    /// Class attribute 3.
    instances: u16,
    /// Class attribute 7: the highest instance attribute number served.
    max_instance_attribute: u16,
};

/// Class attribute 6, the highest class attribute served (7).
pub const max_class_attribute: u16 = 7;

/// Writes class attribute `attr` of a class object into `buf`: 1 revision,
/// 2 highest instance number, 3 number of instances, 6 highest class
/// attribute, 7 highest instance attribute, all `UINT`; the optional-attribute
/// lists (4, 5) are not readable singly. `null` when `attr` is not served.
pub fn classAttribute(c: ClassObject, attr: u16, buf: []u8) ?usize {
    const v: u16 = switch (attr) {
        1 => c.revision,
        2 => c.max_instance,
        3 => c.instances,
        6 => max_class_attribute,
        7 => c.max_instance_attribute,
        else => return null,
    };
    putU16(buf, v);
    return 2;
}

/// Writes class attribute `attr` of the Assembly class (instance 0) into
/// `buf`, or returns `null` when it is not served: `classAttribute` over the
/// configured instances (measured on OpENer 2.3: class revision 2, highest
/// class attribute 7, highest instance attribute 4).
pub fn assemblyClassAttribute(list: []const Assembly, attr: u16, buf: []u8) ?usize {
    var max: u16 = 0;
    var count: u16 = 0;
    for (list, 0..) |a, i| {
        if (assemblyFind(list, a.instance) != &list[i]) continue;
        count += 1;
        max = @max(max, a.instance);
    }
    return classAttribute(.{
        .revision = assembly_revision,
        .max_instance = max,
        .instances = count,
        .max_instance_attribute = assembly_max_instance_attribute,
    }, attr, buf);
}

/// The general status of `Set_Attribute_Single` on attribute `attr` of `a`
/// with `data`, storing the octets when it succeeds. The order is OpENer's:
/// the attribute must exist (`0x14`), be settable (`0x0E`), then the length
/// must match exactly (`0x13` too short, `0x15` too long), then the hook.
pub fn assemblySet(a: *const Assembly, attr: u16, data: []const u8) cip.GeneralStatus {
    if (attr != AssemblyAttr.data and attr != AssemblyAttr.size) return .attribute_not_supported;
    if (attr == AssemblyAttr.size or !a.writable) return .attribute_not_settable;
    if (data.len < a.data.len) return .not_enough_data;
    if (data.len > a.data.len) return .too_much_data;
    @memcpy(a.data, data);
    if (a.after_set) |hook| {
        if (!hook(a.ctx, a.data)) return .invalid_attribute_value;
    }
    return .success;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn be(a: u8, b: u8, c: u8, d: u8) u32 {
    return std.mem.readInt(u32, &[4]u8{ a, b, c, d }, .big);
}

test "validInterface: each rule refuses on its own and a plain configuration passes" {
    const ok = [5]u32{ be(192, 168, 1, 10), be(255, 255, 255, 0), be(192, 168, 1, 1), be(8, 8, 8, 8), 0 };
    try testing.expect(validInterface(ok));
    var a = ok;
    a[0] = 0; // no address
    try testing.expect(!validInterface(a));
    a = ok;
    a[1] = be(255, 0, 255, 0); // not a prefix
    try testing.expect(!validInterface(a));
    a = ok;
    a[1] = 0xFFFF_FFFF; // /32 is not a network mask
    try testing.expect(!validInterface(a));
    a = ok;
    a[1] = 0; // no mask is allowed (and then the gateway is not checked against it)
    a[2] = be(10, 0, 0, 1);
    try testing.expect(validInterface(a));
    a = ok;
    a[0] = be(224, 0, 0, 1); // multicast is not class A/B/C
    try testing.expect(!validInterface(a));
    a = ok;
    a[0] = be(223, 255, 255, 10); // the last class C address is fine...
    a[2] = be(223, 255, 255, 1);
    try testing.expect(validInterface(a));
    a[0] = be(224, 0, 0, 0); // ...and the first of class D is not
    try testing.expect(!validInterface(a));
    a = ok;
    a[2] = be(224, 0, 0, 0);
    try testing.expect(!validInterface(a));
    a = ok;
    a[3] = be(224, 0, 0, 0);
    try testing.expect(!validInterface(a));
    a = ok;
    a[3] = be(240, 0, 0, 1); // nor is a name server there
    try testing.expect(!validInterface(a));
    a = ok;
    a[4] = be(224, 0, 0, 1);
    try testing.expect(!validInterface(a));
    a = ok;
    a[0] = be(127, 0, 0, 1);
    a[2] = 0;
    try testing.expect(!validInterface(a)); // loopback address
    a = ok;
    a[2] = be(127, 0, 0, 1);
    try testing.expect(!validInterface(a)); // loopback gateway
    a = ok;
    a[0] = be(192, 168, 1, 0); // network address
    try testing.expect(!validInterface(a));
    a = ok;
    a[0] = be(192, 168, 1, 255); // broadcast address
    try testing.expect(!validInterface(a));
    a = ok;
    a[1] = 0; // without a mask only the class and loopback rules can refuse the gateway
    a[2] = be(224, 0, 0, 1);
    try testing.expect(!validInterface(a));
    a[2] = be(127, 0, 0, 1);
    try testing.expect(!validInterface(a));
    a[2] = be(10, 0, 0, 1);
    try testing.expect(validInterface(a));
    a = ok;
    a[2] = be(192, 168, 1, 255); // gateway is the broadcast address
    try testing.expect(!validInterface(a));
    a = ok;
    a[2] = be(192, 168, 1, 0); // gateway is the network address
    try testing.expect(!validInterface(a));
    a = ok;
    a[2] = be(192, 168, 2, 1); // gateway off the network
    try testing.expect(!validInterface(a));
    a = ok;
    a[2] = 0; // no gateway
    try testing.expect(validInterface(a));
}

test "host names and domains follow RFC 1123 labels" {
    try testing.expect(validLabel("plc-1"));
    try testing.expect(validLabel("a"));
    // every edge of the three alphanumeric ranges
    try testing.expect(validLabel("azAZ09"));
    try testing.expect(validLabel("0-9"));
    for ([_]u8{ '`', '{', '@', '[', '/', ':' }) |c| {
        try testing.expect(!validLabel(&.{ 'a', c, 'a' }));
        try testing.expect(!validLabel(&.{c}));
    }
    try testing.expect(!validLabel(""));
    try testing.expect(!validLabel("-a"));
    try testing.expect(!validLabel("a-"));
    try testing.expect(!validLabel("a_b"));
    try testing.expect(!validLabel("a.b"));
    try testing.expect(validDomain(""));
    try testing.expect(validDomain("example.com"));
    try testing.expect(!validDomain(".example"));
    try testing.expect(!validDomain("example."));
    try testing.expect(!validDomain("a..b"));
    try testing.expect(!validDomain("."));
}

test "tcpip attributes: encodings of the six required ones" {
    const cfg: TcpIpConfig = .{
        .status = 1,
        .configuration_capability = 0x04,
        .configuration_control = 0x02,
        .ip_address = .{ 192, 168, 1, 10 },
        .network_mask = .{ 255, 255, 255, 0 },
        .gateway = .{ 192, 168, 1, 1 },
        .name_server = .{ 8, 8, 8, 8 },
        .name_server_2 = .{ 8, 8, 4, 4 },
        .domain_name = "lan",
        .host_name = "plc01",
    };
    const st: TcpIpState = .{};
    var b: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0 }, b[0..(try tcpipAttribute(cfg, &st, false, .{}, 1, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 4, 0, 0, 0 }, b[0..(try tcpipAttribute(cfg, &st, false, .{}, 2, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 0x14, 0, 0, 0 }, b[0..(try tcpipAttribute(cfg, &st, true, .{}, 2, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0, 0 }, b[0..(try tcpipAttribute(cfg, &st, false, .{}, 3, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 2, 0, 0x20, 0xF6, 0x24, 1 }, b[0..(try tcpipAttribute(cfg, &st, false, .{}, 4, &b)).?]);
    try testing.expectEqualSlices(u8, &.{
        10, 1, 0xA8, 0xC0, // ip
        0, 255, 255, 255, // mask... little-endian of 0xFFFFFF00
        1, 1, 0xA8, 0xC0, // gateway
        8, 8, 8, 8, // ns 1
        4, 4, 8,   8, // ns 2
        3, 0, 'l', 'a',
        'n', 0, // odd length: padded
    }, b[0..(try tcpipAttribute(cfg, &st, false, .{}, 5, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 5, 0, 'p', 'l', 'c', '0', '1', 0 }, b[0..(try tcpipAttribute(cfg, &st, false, .{}, 6, &b)).?]);
    try testing.expectEqual(@as(?usize, null), try tcpipAttribute(cfg, &st, false, .{}, 7, &b));
    try testing.expectEqual(@as(?usize, null), try tcpipAttribute(cfg, &st, false, .{}, 0, &b));
    // no physical link: empty path
    var nolink = cfg;
    nolink.physical_link_instance = 0;
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, b[0..(try tcpipAttribute(nolink, &st, false, .{}, 4, &b)).?]);
    // even-length strings carry no pad
    var even = cfg;
    even.host_name = "ab";
    try testing.expectEqualSlices(u8, &.{ 2, 0, 'a', 'b' }, b[0..(try tcpipAttribute(even, &st, false, .{}, 6, &b)).?]);
    // over-long strings are refused rather than truncated
    var long = cfg;
    const a65: [65]u8 = @splat('a');
    long.host_name = &a65;
    try testing.expectError(error.TooLong, tcpipAttribute(long, &st, false, .{}, 6, &b));
    long.host_name = a65[0..64];
    try testing.expectEqual(@as(?usize, 66), try tcpipAttribute(long, &st, false, .{}, 6, &b));
    long.domain_name = a65[0..49];
    try testing.expectError(error.TooLong, tcpipAttribute(long, &st, false, .{}, 5, &b));
    long.domain_name = a65[0..48];
    try testing.expectEqual(@as(?usize, 20 + 2 + 48), try tcpipAttribute(long, &st, false, .{}, 5, &b));
}

test "tcpipAll: attributes 1 to 13 in the layout OpENer answers" {
    const cfg: TcpIpConfig = .{ .host_name = "h", .ttl_value = 4, .inactivity_timeout_s = 0x0102 };
    const st: TcpIpState = .{};
    var b: [256]u8 = undefined;
    const mc: McastConfig = .{ .start = .{ 239, 192, 1, 32 }, .count = 1 };
    const n = try tcpipAll(cfg, &st, false, mc, &b);
    // 1..6: 12 + 6 + 22 + 4; 7: 6; 8: 1; 9: 8; 10..12: 37; 13: 2
    try testing.expectEqual(@as(usize, 44 + 6 + 1 + 8 + 37 + 2), n);
    try testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, b[0..12]);
    try testing.expectEqualSlices(u8, &.{ 1, 0, 'h', 0 }, b[40..44]);
    try testing.expectEqualSlices(u8, &@as([6]u8, @splat(0)), b[44..50]);
    try testing.expectEqual(@as(u8, 4), b[50]);
    // allocation control, reserved, number (LE), start address (LE of the big-endian number)
    try testing.expectEqualSlices(u8, &.{ 0, 0, 1, 0, 32, 1, 192, 239 }, b[51..59]);
    try testing.expectEqualSlices(u8, &@as([37]u8, @splat(0)), b[59..96]);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x01 }, b[96..98]);
}

test "tcpip attributes 8, 9 and 13 singly; 7, 10, 11, 12 stay unsupported" {
    const cfg: TcpIpConfig = .{};
    const st: TcpIpState = .{};
    var b: [64]u8 = undefined;
    const mc: McastConfig = .{ .start = .{ 239, 1, 2, 3 }, .count = 9 };
    try testing.expectEqualSlices(u8, &.{1}, b[0..(try tcpipAttribute(cfg, &st, false, mc, 8, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 9, 0, 3, 2, 1, 239 }, b[0..(try tcpipAttribute(cfg, &st, false, mc, 9, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 120, 0 }, b[0..(try tcpipAttribute(cfg, &st, false, mc, 13, &b)).?]);
    for ([_]u16{ 7, 10, 11, 12, 14 }) |a| {
        try testing.expectEqual(@as(?usize, null), try tcpipAttribute(cfg, &st, false, mc, a, &b));
    }
}

test "ethernet link extended: absent means 4..11 unsupported, present serves them in order" {
    var b: [eth_link_buffer]u8 = undefined;
    var cfg: EthLinkConfig = .{};
    for (4..12) |a| try testing.expectEqual(@as(?usize, null), ethLinkAttribute(cfg, @intCast(a), &b));
    try testing.expectEqual(@as(usize, 14), ethLinkAll(cfg, &b));

    var ic: [11]u32 = undefined;
    for (&ic, 0..) |*v, i| v.* = @intCast(i + 1);
    var mcn: [12]u32 = @splat(0);
    mcn[11] = 0x01020304;
    const sd = [_]SpeedDuplex{.{ .speed = 100, .duplex = 1 }};
    cfg.extended = .{
        .interface_counters = ic,
        .media_counters = mcn,
        .control_bits = 3,
        .forced_speed = 10,
        .interface_type = 2,
        .interface_state = 1,
        .admin_state = 1,
        .label = "eth0",
        .capability_bits = 1,
        .speed_duplex = &sd,
    };
    try testing.expectEqual(@as(?usize, 44), ethLinkAttribute(cfg, 4, &b));
    try testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0, 2, 0, 0, 0 }, b[0..8]);
    try testing.expectEqual(@as(?usize, 48), ethLinkAttribute(cfg, 5, &b));
    try testing.expectEqualSlices(u8, &.{ 4, 3, 2, 1 }, b[44..48]);
    try testing.expectEqualSlices(u8, &.{ 3, 0, 10, 0 }, b[0..(ethLinkAttribute(cfg, 6, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 4, 'e', 't', 'h', '0' }, b[0..(ethLinkAttribute(cfg, 10, &b)).?]);
    try testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0, 1, 100, 0, 1 }, b[0..(ethLinkAttribute(cfg, 11, &b)).?]);
    try testing.expectEqual(@as(?usize, null), ethLinkAttribute(cfg, 12, &b));
    const n = ethLinkAll(cfg, &b);
    try testing.expectEqual(@as(usize, 14 + 44 + 48 + 4 + 3 + 5 + 8), n);
    try testing.expectEqualSlices(u8, &.{ 2, 1, 1 }, b[110..113]);
}

test "ethernet link extended: field order, two pairs, and the label and pair limits" {
    var b: [eth_link_buffer]u8 = undefined;
    // Distinct values so that no two of attributes 7, 8 and 9 can be swapped.
    const two = [_]SpeedDuplex{ .{ .speed = 10, .duplex = 0 }, .{ .speed = 100, .duplex = 1 } };
    var cfg: EthLinkConfig = .{ .extended = .{
        .interface_counters = @splat(0),
        .media_counters = @splat(0),
        .interface_type = 4,
        .interface_state = 3,
        .admin_state = 2,
        .capability_bits = 0x01020304,
        .speed_duplex = &two,
    } };
    try testing.expectEqualSlices(u8, &.{4}, b[0..ethLinkAttribute(cfg, 7, &b).?]);
    try testing.expectEqualSlices(u8, &.{3}, b[0..ethLinkAttribute(cfg, 8, &b).?]);
    try testing.expectEqualSlices(u8, &.{2}, b[0..ethLinkAttribute(cfg, 9, &b).?]);
    // Capability bits (DWORD), the pair count (USINT), then per pair a UINT
    // speed and a USINT duplex.
    try testing.expectEqualSlices(u8, &.{ 4, 3, 2, 1, 2, 10, 0, 0, 100, 0, 1 }, b[0..ethLinkAttribute(cfg, 11, &b).?]);

    // A label of 70 octets is cut to 64 (a SHORT_STRING of the length byte and the text).
    const long: [70]u8 = @splat('a');
    cfg.extended.?.label = &long;
    const n10 = ethLinkAttribute(cfg, 10, &b).?;
    try testing.expectEqual(@as(usize, 65), n10);
    try testing.expectEqual(@as(u8, 64), b[0]);
    try testing.expectEqualSlices(u8, long[0..64], b[1..65]);

    // Nine pairs are cut to eight; the eighth is speed 17, full duplex.
    var nine: [9]SpeedDuplex = undefined;
    for (&nine, 0..) |*sd, i| sd.* = .{ .speed = @intCast(10 + i), .duplex = @intCast(i & 1) };
    cfg.extended.?.speed_duplex = &nine;
    const n11 = ethLinkAttribute(cfg, 11, &b).?;
    try testing.expectEqual(@as(usize, 4 + 1 + 3 * 8), n11);
    try testing.expectEqual(@as(u8, 8), b[4]);
    try testing.expectEqualSlices(u8, &.{ 17, 0, 1 }, b[26..29]);
    // The longest Get_Attributes_All fills `eth_link_buffer` exactly.
    try testing.expectEqual(eth_link_buffer, ethLinkAll(cfg, &b));
}

test "tcpipSet: refused unless enabled, and the refusal order" {
    const cfg: TcpIpConfig = .{};
    var st: TcpIpState = .{};
    const four = [_]u8{ 0, 0, 0, 0 };
    for ([_]u16{ 3, 5, 6 }) |a| {
        try testing.expectEqual(cip.GeneralStatus.attribute_not_settable, tcpipSet(cfg, &st, false, a, &four));
    }
    for ([_]u16{ 1, 2, 4 }) |a| {
        try testing.expectEqual(cip.GeneralStatus.attribute_not_settable, tcpipSet(cfg, &st, true, a, &four));
        try testing.expectEqual(cip.GeneralStatus.attribute_not_settable, tcpipSet(cfg, &st, false, a, &four));
    }
    for ([_]u16{ 0, 7, 13, 0x14 }) |a| {
        try testing.expectEqual(cip.GeneralStatus.attribute_not_supported, tcpipSet(cfg, &st, true, a, &four));
    }
    try testing.expectEqual(@as(?u32, null), st.control);
}

test "tcpipSet attribute 3: length, reserved values and the stored result" {
    const cfg: TcpIpConfig = .{};
    var st: TcpIpState = .{};
    try testing.expectEqual(cip.GeneralStatus.not_enough_data, tcpipSet(cfg, &st, true, 3, &.{ 2, 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.too_much_data, tcpipSet(cfg, &st, true, 3, &.{ 2, 0, 0, 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 3, &.{ 3, 0, 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 3, &.{ 0x0F, 0, 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 3, &.{ 2, 0x20, 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 3, &.{ 2, 0, 0, 0x80 }));
    try testing.expectEqual(@as(?u32, null), st.control);
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 3, &.{ 0x12, 0, 0, 0 }));
    try testing.expectEqual(@as(?u32, 0x12), st.control);
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 3, &.{ 0, 0, 0, 0 }));
    try testing.expectEqual(@as(?u32, 0), st.control);
    try testing.expect(!st.pending);
}

fn ifaceData(buf: []u8, dom: []const u8, pad: bool) []u8 {
    const words = [5]u32{ be(10, 0, 0, 7), be(255, 255, 0, 0), be(10, 0, 0, 1), be(1, 1, 1, 1), 0 };
    for (words, 0..) |w, i| putU32(buf[i * 4 ..], w);
    putU16(buf[20..], @intCast(dom.len));
    @memcpy(buf[22..][0..dom.len], dom);
    var n = 22 + dom.len;
    if (pad) {
        buf[n] = 0;
        n += 1;
    }
    return buf[0..n];
}

test "tcpipSet attribute 5: needs a static method, validates, records and marks pending" {
    const cfg: TcpIpConfig = .{ .configuration_control = 2 };
    var st: TcpIpState = .{};
    var buf: [128]u8 = undefined;
    // DHCP-configured: the interface does not take a stored address.
    try testing.expectEqual(cip.GeneralStatus.object_state_conflict, tcpipSet(cfg, &st, true, 5, ifaceData(&buf, "lan", true)));
    try testing.expect(!st.iface_set);
    // Switch to the static method first.
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 3, &.{ 0, 0, 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.not_enough_data, tcpipSet(cfg, &st, true, 5, buf[0..21]));
    try testing.expectEqual(cip.GeneralStatus.not_enough_data, tcpipSet(cfg, &st, true, 5, ifaceData(&buf, "lan", true)[0..23]));
    try testing.expectEqual(cip.GeneralStatus.too_much_data, tcpipSet(cfg, &st, true, 5, buf[0..28]));
    // Odd-length domain accepted with or without its pad octet.
    var d2: [128]u8 = undefined;
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 5, ifaceData(&d2, "lan", false)));
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 5, ifaceData(&d2, "lan", true)));
    // Even length with a stray pad is one octet too many.
    try testing.expectEqual(cip.GeneralStatus.too_much_data, tcpipSet(cfg, &st, true, 5, ifaceData(&d2, "ab", true)));
    // Domain over 48 octets.
    var big: [128]u8 = undefined;
    @memset(big[0..49], 'a');
    try testing.expectEqual(cip.GeneralStatus.too_much_data, tcpipSet(cfg, &st, true, 5, ifaceData(&d2, big[0..49], true)));
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 5, ifaceData(&d2, big[0..48], false)));
    // Invalid values are refused and leave the last good one in place.
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 5, ifaceData(&d2, "-x", false)));
    const zero_ip = ifaceData(&d2, "x", true);
    putU32(zero_ip[0..], 0);
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 5, zero_ip));
    try testing.expect(st.iface_set and st.pending);
    try testing.expectEqual(@as(usize, 48), st.domain_len);
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 7 }, &st.addrs[0]);
    try testing.expectEqualSlices(u8, &.{ 255, 255, 0, 0 }, &st.addrs[1]);
    try testing.expectEqualSlices(u8, &.{ 10, 0, 0, 1 }, &st.addrs[2]);
    try testing.expectEqualSlices(u8, &.{ 1, 1, 1, 1 }, &st.addrs[3]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, &st.addrs[4]);
}

test "tcpipSet attribute 6: host name length, label rule, and the status bit" {
    const cfg: TcpIpConfig = .{};
    var st: TcpIpState = .{};
    try testing.expectEqual(cip.GeneralStatus.not_enough_data, tcpipSet(cfg, &st, true, 6, &.{1}));
    try testing.expectEqual(cip.GeneralStatus.not_enough_data, tcpipSet(cfg, &st, true, 6, &.{ 3, 0, 'a', 'b' }));
    try testing.expectEqual(cip.GeneralStatus.too_much_data, tcpipSet(cfg, &st, true, 6, &.{ 2, 0, 'a', 'b', 0 }));
    try testing.expectEqual(cip.GeneralStatus.too_much_data, tcpipSet(cfg, &st, true, 6, &.{ 1, 0, 'a', 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.too_much_data, tcpipSet(cfg, &st, true, 6, &.{ 65, 0 }));
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 6, &.{ 0, 0 }));
    try testing.expectEqual(cip.GeneralStatus.invalid_attribute_value, tcpipSet(cfg, &st, true, 6, &.{ 2, 0, 'a', '-' }));
    try testing.expect(!st.host_set);
    try testing.expect(!st.pending);
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 6, &.{ 1, 0, 'a', 0 }));
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 6, &.{ 1, 0, 'b' }));
    try testing.expect(st.host_set and st.pending);
    try testing.expectEqualStrings("b", st.host(cfg));
    var b: [256]u8 = undefined;
    // the status attribute now reports the pending bit
    try testing.expectEqualSlices(u8, &.{ 0x11, 0, 0, 0 }, b[0..(try tcpipAttribute(cfg, &st, true, .{}, 1, &b)).?]);
    // the 64-octet name fits
    var full: [66]u8 = undefined;
    putU16(&full, 64);
    @memset(full[2..], 'z');
    try testing.expectEqual(cip.GeneralStatus.success, tcpipSet(cfg, &st, true, 6, &full));
    try testing.expectEqual(@as(usize, 64), st.host_len);
}

test "ethernet link attributes: encodings and the all-reply" {
    const cfg: EthLinkConfig = .{
        .interface_speed = 1000,
        .interface_flags = 0x0000_0003,
        .physical_address = .{ 0x00, 0x1D, 0x9C, 0xAA, 0xBB, 0xCC },
    };
    var b: [64]u8 = @splat(0xEE);
    try testing.expectEqualSlices(u8, &.{ 0xE8, 3, 0, 0 }, b[0..ethLinkAttribute(cfg, 1, &b).?]);
    try testing.expectEqualSlices(u8, &.{ 3, 0, 0, 0 }, b[0..ethLinkAttribute(cfg, 2, &b).?]);
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x1D, 0x9C, 0xAA, 0xBB, 0xCC }, b[0..ethLinkAttribute(cfg, 3, &b).?]);
    for ([_]u16{ 0, 4, 5, 6, 7, 10, 0x14 }) |a| try testing.expectEqual(@as(?usize, null), ethLinkAttribute(cfg, a, &b));
    const n = ethLinkAll(cfg, &b);
    try testing.expectEqualSlices(u8, &.{ 0xE8, 3, 0, 0, 3, 0, 0, 0, 0x00, 0x1D, 0x9C, 0xAA, 0xBB, 0xCC }, b[0..n]);
    // the defaults: 100 Mbit/s, link up, full duplex, autonegotiated
    const d: EthLinkConfig = .{};
    try testing.expectEqual(@as(u32, 100), d.interface_speed);
    try testing.expectEqual(@as(u32, 0x0F), d.interface_flags);
    try testing.expectEqual(@as(u8, 0x02), d.physical_address[0] & 0x03);
}

test "assemblySet: the refusal order and what is stored" {
    var buf = [3]u8{ 1, 2, 3 };
    var ro_buf = [3]u8{ 1, 2, 3 };
    const w: Assembly = .{ .instance = 1, .data = &buf, .writable = true };
    const r: Assembly = .{ .instance = 2, .data = &ro_buf };
    // unknown attribute before anything else, even on a read-only instance
    try testing.expectEqual(cip.GeneralStatus.attribute_not_supported, assemblySet(&r, 5, &.{}));
    try testing.expectEqual(cip.GeneralStatus.attribute_not_supported, assemblySet(&w, 0, &.{ 1, 2, 3 }));
    try testing.expectEqual(cip.GeneralStatus.attribute_not_supported, assemblySet(&w, 2, &.{ 1, 2, 3 }));
    // not settable before the length is looked at
    try testing.expectEqual(cip.GeneralStatus.attribute_not_settable, assemblySet(&w, 4, &.{ 3, 0 }));
    try testing.expectEqual(cip.GeneralStatus.attribute_not_settable, assemblySet(&r, 3, &.{}));
    try testing.expectEqual(cip.GeneralStatus.attribute_not_settable, assemblySet(&r, 3, &.{ 9, 9, 9 }));
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, &ro_buf);
    // exact length only
    try testing.expectEqual(cip.GeneralStatus.not_enough_data, assemblySet(&w, 3, &.{ 7, 7 }));
    try testing.expectEqual(cip.GeneralStatus.too_much_data, assemblySet(&w, 3, &.{ 7, 7, 7, 7 }));
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, &buf);
    try testing.expectEqual(cip.GeneralStatus.success, assemblySet(&w, 3, &.{ 7, 8, 9 }));
    try testing.expectEqualSlices(u8, &.{ 7, 8, 9 }, &buf);
}

test "assemblyFind and class attributes: instance 0, repeats and oversize buffers" {
    var a = [1]u8{0};
    var b = [2]u8{ 0, 0 };
    const list = [_]Assembly{
        .{ .instance = 0, .data = &a },
        .{ .instance = 5, .data = &a },
        .{ .instance = 5, .data = &b },
        .{ .instance = 9, .data = &b },
    };
    try testing.expectEqual(@as(?*const Assembly, null), assemblyFind(&list, 0));
    try testing.expectEqual(@as(?*const Assembly, null), assemblyFind(&list, 6));
    try testing.expectEqual(@as(?*const Assembly, null), assemblyFind(&list, 0x10005));
    // the largest id a UINT holds is served
    const top = [_]Assembly{.{ .instance = 65535, .data = &a }};
    try testing.expectEqual(@as(*const Assembly, &top[0]), assemblyFind(&top, 65535).?);
    try testing.expectEqual(@as(*const Assembly, &list[1]), assemblyFind(&list, 5).?);
    var o: [2]u8 = undefined;
    try testing.expectEqual(@as(?usize, 2), assemblyClassAttribute(&list, 3, &o));
    try testing.expectEqualSlices(u8, &.{ 2, 0 }, &o); // 5 and 9; instance 0 and the repeat are not counted
    _ = assemblyClassAttribute(&list, 2, &o);
    try testing.expectEqualSlices(u8, &.{ 9, 0 }, &o);
    try testing.expectEqual(@as(?usize, null), assemblyClassAttribute(&list, 4, &o));
    try testing.expectEqual(@as(?usize, 2), assemblyClassAttribute(&.{}, 2, &o));
    try testing.expectEqualSlices(u8, &.{ 0, 0 }, &o);
}
