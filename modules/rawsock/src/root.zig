// SPDX-License-Identifier: MIT
//! rawsock — Linux AF_PACKET raw-frame capture + inject.
//!
//! A minimal libpcap-shaped path to layer-2: open a `SOCK_RAW` capture socket
//! for one EtherType (or all frames), decode the kernel's `sockaddr_ll` into a
//! typed `Frame`, attach an in-kernel classic-BPF filter, toggle promiscuous
//! mode, and cook-inject frames on a named interface via a `SOCK_DGRAM`
//! socket. Interface enumeration (`SIOCGIFINDEX` / `SIOCGIFNAME` /
//! `SIOCGIFHWADDR` / `SIOCGIFADDR` / `SIOCGIFNETMASK`) rounds it out.
//!
//! Two layers, so the wire code is testable without privileges:
//!
//!  * Pure helpers — Ethernet header parse/build (`EthHeader`), hwaddr
//!    parse/format (`parseHwaddr` / `formatHwaddr`), classic-BPF instruction
//!    encoding (`bpf`, `etherTypeFilter`), `sockaddr_ll` decode
//!    (`LinkAddr.fromSockaddr`) and a seeded ARP request/reply codec — none of
//!    which touch a socket.
//!  * `Socket` — the AF_PACKET path: `open` (capture), `openInject` (cooked
//!    send), `recv` → `Frame`, `send` / `sendRaw`, `setFilter`, `setPromisc`,
//!    `close`.
//!
//! Linux-only by design (errno-encoded `std.os.linux` raw syscalls, no libc —
//! the same conscious ceiling as `icmp` / `netlink`). Needs `CAP_NET_RAW` to
//! open a socket; without it `open` returns a distinct `error.AccessDenied`.
//! IP addresses that surface (ARP) come back as sibling `netaddr.Ip` values.
//!
//! Basic usage:
//!
//! ```zig
//! const rawsock = @import("rawsock");
//!
//! var sock = try rawsock.Socket.open(rawsock.eth_p.arp, .{ .iface = "eth0" });
//! defer sock.close();
//! try sock.setFilter(&rawsock.etherTypeFilter(rawsock.eth_p.arp));
//!
//! var buf: [2048]u8 = undefined;
//! const frame = try sock.recv(&buf); // Frame{ bytes, ifindex, src_hwaddr, ... }
//! if (rawsock.EthHeader.parse(frame.bytes)) |eth| _ = eth.ethertype;
//! ```

const std = @import("std");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing
/// and the `Cursor` the two shape harnesses read their scripts from.
const testkit = @import("testkit");
const builtin = @import("builtin");
const netaddr = @import("netaddr");

/// pcap savefile writer/reader (tcpdump interchange) — see `pcap.zig`.
pub const pcap = @import("pcap.zig");
/// pcapng savefile reader/writer (Wireshark's default format) — see `pcapng.zig`.
pub const pcapng = @import("pcapng.zig");
/// tcpdump-style filter expressions → classic BPF, and a BPF interpreter.
pub const filter = @import("filter.zig");
/// `TPACKET_V3` receive ring (opt-in) — see `ring.zig`.
pub const ring = @import("ring.zig");

const linux = std.os.linux;

comptime {
    if (builtin.os.tag != .linux)
        @compileError("rawsock is Linux-only (AF_PACKET raw syscalls, no portable fallback)");
}

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Linux AF_PACKET raw-frame capture + inject — BPF filter, promiscuous mode, typed frame decode",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "**linux**",
    .targets = .{ .linux64, .linux32 },
    .platform = .linux,
    .role = .both,
    .concurrency = .reentrant, // no shared state; one Socket per thread/loop
    .model_after = "libpcap (minimal AF_PACKET path); packet(7) + BPF UAPI",
    .deps = .{"netaddr"},
};

// ── EtherType constants ───────────────────────────────────────────────────────

/// Common EtherType values (host byte order), for `open` / `send` / filters.
/// `all` is the kernel's `ETH_P_ALL` — capture every frame regardless of type.
pub const eth_p = struct {
    pub const all: u16 = 0x0003; // ETH_P_ALL — every frame (already host order)
    pub const ip: u16 = 0x0800;
    pub const arp: u16 = 0x0806;
    pub const rarp: u16 = 0x8035;
    pub const vlan: u16 = 0x8100; // 802.1Q tag
    pub const ipv6: u16 = 0x86dd;
    pub const lldp: u16 = 0x88cc;
    pub const macsec: u16 = 0x88e5;
};

/// Length of an Ethernet II header: dst(6) + src(6) + ethertype(2).
pub const eth_hdr_len = 14;

/// Length of a hardware address in bytes (Ethernet).
pub const hwaddr_len = 6;

// ── pure: Ethernet header ─────────────────────────────────────────────────────

/// A decoded Ethernet II header. Pure — no socket required.
pub const EthHeader = struct {
    dst: [hwaddr_len]u8,
    src: [hwaddr_len]u8,
    /// EtherType in host byte order (e.g. `0x0806` for ARP). ⚠ On Linux this
    /// is the type the KERNEL delivered, not necessarily what a wire-level
    /// tool like `tcpdump` reports: `skb_vlan_untag` strips an 802.1Q tag
    /// before any AF_PACKET tap sees the frame, so a VLAN-tagged frame's
    /// `ethertype` here is the INNER type, never `0x8100` — measured against
    /// a real veth pair, `tcpdump` on the same wire shows the tag and this
    /// module's `EthHeader.parse` does not (it only ever sees `bytes` after
    /// the kernel has already stripped the tag — there is nothing left in
    /// the wire bytes for `parse` to find). The tag itself is NOT lost,
    /// though: `Socket.recv`'s `Frame.vlan_tci` carries it, reported by the
    /// kernel out-of-band via `PACKET_AUXDATA`. See `A1/rawsock.md` F3.
    ethertype: u16,

    /// Decode the first 14 bytes of `frame`; null if the frame is too short.
    pub fn parse(frame: []const u8) ?EthHeader {
        if (frame.len < eth_hdr_len) return null;
        return .{
            .dst = frame[0..6].*,
            .src = frame[6..12].*,
            .ethertype = std.mem.readInt(u16, frame[12..14], .big),
        };
    }

    /// Serialize the header into `out` (big-endian ethertype).
    pub fn write(h: EthHeader, out: *[eth_hdr_len]u8) void {
        @memcpy(out[0..6], &h.dst);
        @memcpy(out[6..12], &h.src);
        std.mem.writeInt(u16, out[12..14], h.ethertype, .big);
    }
};

// ── pure: hardware-address text ───────────────────────────────────────────────

/// Length of a formatted hwaddr: "aa:bb:cc:dd:ee:ff".
pub const hwaddr_text_len = 17;

const hex_lower_digits = "0123456789abcdef";

/// Format a 6-byte MAC as lowercase colon-separated hex into `buf`. A hand
/// rolled hex table, not `std.mem.print` — measured 4.4x slower than
/// `parseHwaddr`, this function's own inverse (63 ns vs. 13 ns/call,
/// ReleaseFast), for output this fixed-shape (`std.fmt`'s general format
/// string parsing buys nothing here). Byte-for-byte identical output,
/// pinned by the existing `formatHwaddr` round-trip test. See
/// `A1/rawsock.md` F11.
pub fn formatHwaddr(mac: [hwaddr_len]u8, buf: *[hwaddr_text_len]u8) []const u8 {
    comptime var i: usize = 0;
    inline while (i < hwaddr_len) : (i += 1) {
        const off = i * 3;
        buf[off] = hex_lower_digits[mac[i] >> 4];
        buf[off + 1] = hex_lower_digits[mac[i] & 0xf];
        if (i < hwaddr_len - 1) buf[off + 2] = ':';
    }
    return buf;
}

/// Parse "aa:bb:cc:dd:ee:ff" (or dash-separated) into a 6-byte MAC. Strict:
/// exactly six 2-hex-digit octets with a single separator between. Null on
/// anything malformed; never panics.
pub fn parseHwaddr(text: []const u8) ?[hwaddr_len]u8 {
    if (text.len != hwaddr_text_len) return null;
    const sep = text[2];
    if (sep != ':' and sep != '-') return null;
    var out: [hwaddr_len]u8 = undefined;
    var i: usize = 0;
    while (i < hwaddr_len) : (i += 1) {
        const off = i * 3;
        if (i > 0 and text[off - 1] != sep) return null;
        const hi = std.fmt.charToDigit(text[off], 16) catch return null;
        const lo = std.fmt.charToDigit(text[off + 1], 16) catch return null;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

// ── pure: sockaddr_ll decode ──────────────────────────────────────────────────

/// The link-layer address a frame arrived on, decoded from `sockaddr_ll`. The
/// seed read these fields ad hoc at the recv site; here they are a typed
/// result so the decode is unit-tested without a socket.
pub const LinkAddr = struct {
    /// Interface index the frame was seen on.
    ifindex: i32,
    /// EtherType in host byte order (`sll_protocol`).
    protocol: u16,
    /// `PACKET_HOST` / `PACKET_BROADCAST` / `PACKET_OUTGOING` / … (see `pkt`).
    pkttype: u8,
    /// Valid bytes actually copied into `hwaddr` — always `<= hwaddr_len`
    /// (6 for Ethernet, 0 for cooked), even if the kernel's `sll_halen`
    /// itself reports more. Before this clamp the field echoed the raw
    /// `sll_halen` verbatim (up to 255, `u8`'s full range) while `hwaddr` is
    /// a fixed `[6]u8` — `la.hwaddr[0..la.halen]`, which the doc's own
    /// example invites, panicked in Debug/ReleaseSafe and was UB in
    /// ReleaseFast. See `A1/rawsock.md` F7.
    halen: u8,
    /// Source hardware address, zero-padded to 6 bytes.
    hwaddr: [hwaddr_len]u8,

    pub fn fromSockaddr(sll: linux.sockaddr.ll) LinkAddr {
        var mac: [hwaddr_len]u8 = @splat(0);
        const n = @min(@as(usize, sll.halen), hwaddr_len);
        @memcpy(mac[0..n], sll.addr[0..n]);
        return .{
            .ifindex = sll.ifindex,
            .protocol = std.mem.bigToNative(u16, sll.protocol),
            .pkttype = sll.pkttype,
            .halen = @intCast(n), // clamped to hwaddr_len — see the field's doc (F7)
            .hwaddr = mac,
        };
    }
};

/// `sockaddr_ll.sll_pkttype` values (which direction / addressee a frame is).
pub const pkt = struct {
    pub const host = linux.PACKET.HOST;
    pub const broadcast = linux.PACKET.BROADCAST;
    pub const multicast = linux.PACKET.MULTICAST;
    pub const otherhost = linux.PACKET.OTHERHOST;
    pub const outgoing = linux.PACKET.OUTGOING;
};

// ── pure: classic BPF ─────────────────────────────────────────────────────────

/// One classic-BPF instruction (`struct sock_filter`). 8 bytes, fixed layout.
pub const BpfInsn = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

/// `struct sock_fprog` — the program vector handed to `SO_ATTACH_FILTER`.
const SockFprog = extern struct {
    len: u16,
    filter: [*]const BpfInsn,
};

/// Classic-BPF opcode building blocks (`<linux/bpf_common.h>` values) plus two
/// tiny constructors, so filter programs are assembled — and asserted — in
/// pure code. `code` is an OR of a class + size/op + mode/source.
pub const bpf = struct {
    // instruction class
    pub const ld: u16 = 0x00; // load into accumulator
    pub const jmp: u16 = 0x05; // conditional jump
    pub const ret: u16 = 0x06; // return (accept N bytes / drop on 0)
    // load size
    pub const w: u16 = 0x00; // word (32-bit)
    pub const h: u16 = 0x08; // halfword (16-bit)
    pub const b: u16 = 0x10; // byte
    // addressing mode
    pub const abs: u16 = 0x20; // fixed offset from frame start
    // jump operation
    pub const jeq: u16 = 0x10; // A == k
    // source
    pub const k: u16 = 0x00; // constant operand

    /// A non-jump statement (`jt`/`jf` unused).
    pub fn stmt(code: u16, imm: u32) BpfInsn {
        return .{ .code = code, .jt = 0, .jf = 0, .k = imm };
    }

    /// A jump: on match advance `jt`, else `jf` instructions.
    pub fn jump(code: u16, imm: u32, jt: u8, jf: u8) BpfInsn {
        return .{ .code = code, .jt = jt, .jf = jf, .k = imm };
    }
};

/// Build a classic-BPF program that accepts only frames whose EtherType
/// equals `ethertype` and drops the rest — the `ether proto X` filter, applied
/// in-kernel via `Socket.setFilter`. Pure and usable without a socket. ⚠ On
/// Linux the kernel has already stripped any 802.1Q tag before this filter
/// runs (see `EthHeader.ethertype`'s doc), so for a tagged frame this matches
/// the INNER type, not the outer `0x8100` — a filter built for "ARP only"
/// passes ARP from every VLAN indiscriminately. See `A1/rawsock.md` F3.
pub fn etherTypeFilter(ethertype: u16) [4]BpfInsn {
    return .{
        bpf.stmt(bpf.ld | bpf.h | bpf.abs, 12), // A = ethertype halfword at offset 12
        bpf.jump(bpf.jmp | bpf.jeq | bpf.k, ethertype, 0, 1), // if A == type: accept else drop
        bpf.stmt(bpf.ret | bpf.k, 0x40000), // accept up to 256 KiB
        bpf.stmt(bpf.ret | bpf.k, 0), // drop
    };
}

// ── pure: ARP codec (surfaces netaddr.Ip) ─────────────────────────────────────

/// Minimal ARP-over-Ethernet codec (IPv4): `buildArpRequest` /
/// `parseArpReply`. IP addresses surface as sibling `netaddr.Ip` values.
/// Pure — no socket required.
pub const arp = struct {
    /// Total length of an ARP-request Ethernet frame (header + ARP body).
    pub const request_len = 42;

    /// Build a broadcast ARP request "who-has `target_ip`, tell `src_ip`".
    pub fn buildRequest(src_mac: [hwaddr_len]u8, src_ip: [4]u8, target_ip: [4]u8) [request_len]u8 {
        var f: [request_len]u8 = @splat(0);
        @memset(f[0..6], 0xff); // Ethernet dst = broadcast
        @memcpy(f[6..12], &src_mac); // Ethernet src
        std.mem.writeInt(u16, f[12..14], eth_p.arp, .big); // EtherType = ARP
        std.mem.writeInt(u16, f[14..16], 0x0001, .big); // htype = Ethernet
        std.mem.writeInt(u16, f[16..18], eth_p.ip, .big); // ptype = IPv4
        f[18] = hwaddr_len; // hlen
        f[19] = 4; // plen
        std.mem.writeInt(u16, f[20..22], 0x0001, .big); // oper = request
        @memcpy(f[22..28], &src_mac); // sender MAC
        @memcpy(f[28..32], &src_ip); // sender IP
        // target MAC left zero
        @memcpy(f[38..42], &target_ip); // target IP
        return f;
    }

    /// A parsed ARP reply: the sender's IP (as `netaddr.Ip`) and MAC.
    pub const Reply = struct {
        ip: netaddr.Ip,
        mac: [hwaddr_len]u8,
        /// Whether the Ethernet source address equals the ARP sender MAC.
        /// True for an ordinary reply; false is not itself invalid — a
        /// legitimate proxy-ARP responder answers on someone else's behalf —
        /// but it is also the classic `arpwatch` signature of a spoofed
        /// reply. RFC 826 doesn't require the two to match, so `parseReply`
        /// doesn't reject on a mismatch; it surfaces the comparison and lets
        /// the caller decide. See `A1/rawsock.md` F2.
        sender_is_eth_src: bool,
    };

    /// Parse an ARP *reply* frame → sender IP + MAC, or null (wrong
    /// EtherType/oper, short frame, or a hardware/protocol type this decoder
    /// doesn't understand). Skips outgoing requests (oper = 1).
    ///
    /// Validates the four RFC 826 fields the frame itself declares —
    /// `ar$hrd` (hardware type), `ar$pro` (protocol type), `ar$hln`
    /// (hardware address length), `ar$pln` (protocol address length) — before
    /// trusting the fixed byte offsets below them. Without this a frame that
    /// declares `ar$pro = 0x86dd` (IPv6) with `ar$pln = 16` decodes the first
    /// four bytes of a 16-byte IPv6 address as a bogus `netaddr.Ip.v4`; a
    /// live 802.1Q-segment test found 16 of 23 forged replies accepted this
    /// way before this check existed. See `A1/rawsock.md` F2.
    pub fn parseReply(frame: []const u8) ?Reply {
        if (frame.len < request_len) return null;
        if (std.mem.readInt(u16, frame[12..14], .big) != eth_p.arp) return null;
        if (std.mem.readInt(u16, frame[14..16], .big) != 0x0001) return null; // ar$hrd: Ethernet
        if (std.mem.readInt(u16, frame[16..18], .big) != eth_p.ip) return null; // ar$pro: IPv4
        if (frame[18] != hwaddr_len) return null; // ar$hln
        if (frame[19] != 4) return null; // ar$pln
        if (std.mem.readInt(u16, frame[20..22], .big) != 0x0002) return null; // not a reply
        return .{
            .ip = .{ .v4 = frame[28..32].* },
            .mac = frame[22..28].*,
            .sender_is_eth_src = std.mem.eql(u8, frame[6..12], frame[22..28]),
        };
    }
};

// ── errors ────────────────────────────────────────────────────────────────────

pub const OpenError = error{
    /// No `CAP_NET_RAW` (EPERM/EACCES) — a distinct error.
    AccessDenied,
    /// A named interface (`Options.iface`) does not exist.
    NoSuchInterface,
    /// `bind(2)` to the interface failed.
    BindFailed,
    /// `socket(2)` failed for another reason.
    SocketFailed,
    /// `Options.recv_timeout_ms` was requested but `SO_RCVTIMEO` could not be
    /// set — previously discarded silently, leaving a socket that blocks
    /// forever while the caller believes it has a timeout. See F13.
    TimeoutFailed,
    /// `Options.recv_buf_bytes` was requested but `SO_RCVBUF` could not be set.
    RcvBufFailed,
    /// `Options.filter` was requested but `SO_ATTACH_FILTER` could not be
    /// set (bad program, or the kernel refused it). See F4.
    FilterSetupFailed,
};

pub const RecvError = error{
    /// No frame within `recv_timeout_ms` (SO_RCVTIMEO), or non-blocking.
    WouldBlock,
    /// Interrupted by a signal before any data arrived.
    Interrupted,
    RecvFailed,
};

pub const SendError = error{
    AccessDenied,
    MessageTooLong,
    WouldBlock,
    SendFailed,
};

pub const FilterError = error{
    /// Empty program, or more than 65535 instructions.
    InvalidFilter,
    FilterFailed,
};

pub const PromiscError = error{ AccessDenied, PromiscFailed };

pub const IfaceError = error{
    NoSuchInterface,
    SocketFailed,
    /// `hwaddr()` only: the interface's hardware-address family isn't
    /// `ARPHRD_ETHER` — a tunnel, `lo`, or anything else without a real
    /// Ethernet MAC. See F6.
    NotEthernet,
};

pub const StatsError = error{StatsFailed};

// ── Socket ────────────────────────────────────────────────────────────────────

/// An AF_PACKET socket. `open` yields a `SOCK_RAW` capture socket (frames
/// arrive with their full link-layer header); `openInject` yields a
/// `SOCK_DGRAM` cooked-send socket bound to one interface. Both wrap a single
/// fd; copy freely, `close` once. No internal state — reentrant.
pub const Socket = struct {
    fd: i32,
    /// The bound interface's `rx_dropped` at `open`, for `stats().if_drops`;
    /// null when the socket captures on every interface or the counter could
    /// not be read.
    if_base: ?IfDropBase = null,

    const IfDropBase = struct {
        name: [linux.IFNAMESIZE]u8,
        len: u8,
        /// The index the socket is bound to; the name may move to another.
        index: i32,
        rx_dropped: u64,
    };

    pub const Stats = struct {
        /// Frames queued for this socket since the last `stats` call.
        packets: u32,
        /// Of those, dropped because the receive queue was full.
        drops: u32,
        /// Frames the INTERFACE dropped before any socket saw them, since
        /// `open` (not reset by reading; libpcap's `ps_ifdrop`): the delta of
        /// `/sys/class/net/<if>/statistics/rx_dropped`. Null without
        /// `Options.iface`, without that file, or once the interface name no
        /// longer belongs to the bound index. ⚠ sysfs answers for the
        /// network namespace it was mounted in; a capture in another namespace
        /// reports null, or a same-named, same-index interface's counter.
        if_drops: ?u64 = null,
    };

    pub const Options = struct {
        /// Bind capture to this interface by name; null = all interfaces.
        iface: ?[]const u8 = null,
        /// `SO_RCVTIMEO` in milliseconds; 0 = block forever. ⚠ Bounds ONE
        /// `recvfrom` call, not "wait up to N ms for a frame I care about" —
        /// a caller that loops `recv` while discarding frames of the wrong
        /// type restarts the timer every call, so the loop as a whole can
        /// run far longer than this budget (measured: a 200 ms budget, a
        /// loop discarding unwanted frames, and a flooding peer produced a
        /// 19.2 SECOND wait). Attach a `setFilter` in-kernel filter instead
        /// of filtering in the loop if the wait must actually be bounded —
        /// the same setup measured 204–207 ms instead. See `A1/rawsock.md` F8.
        recv_timeout_ms: u32 = 0,
        /// Open the socket non-blocking (`recv` returns `WouldBlock`).
        nonblocking: bool = false,
        /// `SO_RCVBUF` in bytes; null = kernel default (commonly ~212 KiB).
        /// The socket's receive queue is exactly what stands between a burst
        /// of frames and `PACKET_STATISTICS`' `drops` counter (`Socket.stats`)
        /// — the default was measured losing 98.9% of a 20,000-frame burst
        /// silently (`recv` returns `WouldBlock`, indistinguishable from a
        /// quiet wire, unless the caller reads `stats()`). See F5/F14.
        recv_buf_bytes: ?u32 = null,
        /// Attach this classic-BPF program (`etherTypeFilter` or the `bpf`
        /// constructors) as the FIRST thing done to the socket, before
        /// anything else — including `bind`. A filter attached later, via
        /// `Socket.setFilter` on an already-`open`ed socket, has a window:
        /// `socket(2)`'s `protocol` argument makes the kernel start queuing
        /// matching frames from ALL interfaces immediately, and everything
        /// `open` does before a caller gets to call `setFilter`
        /// (interface lookup, `bind`, `SO_RCVBUF`/`SO_RCVTIMEO` setup) is
        /// time frames the filter would reject can already be queued in
        /// (`SO_RCVBUF` is ~213 KiB by default — thousands of small frames'
        /// worth on a busy segment) and stay there, delivered despite the
        /// filter once it finally attaches. See `A1/rawsock.md` F4.
        filter: ?[]const BpfInsn = null,
        /// Ask the kernel for a receive timestamp per frame
        /// (`SO_TIMESTAMPNS`), delivered as `Frame.timestamp_ns` — the time
        /// the frame reached the socket layer, not the time `recv` ran. Off by
        /// default: a capture that does not keep times should not pay for the
        /// control message. Best-effort: a kernel that refuses
        /// `SO_TIMESTAMPNS` yields `timestamp_ns = null`, not an open error.
        timestamps: bool = false,
    };

    /// Open a `SOCK_RAW` capture socket for `ethertype` (use `eth_p.all` for
    /// every frame). CLOEXEC is always set. Returns `error.AccessDenied`
    /// without `CAP_NET_RAW`.
    pub fn open(ethertype: u16, opts: Options) OpenError!Socket {
        // Audit F10: `socket(2)`'s `protocol` argument makes the kernel
        // start queuing matching frames from EVERY interface immediately —
        // and when `opts.iface` narrows to one interface, that narrowing
        // only happens later, in `bindPacket` below. In between, this
        // socket receives real inbound traffic from other interfaces
        // despite being requested for exactly one; reproduced with a
        // genuinely inbound (`PACKET_OTHERHOST`) frame from a second,
        // unrelated segment landing on a socket bound to a different one.
        //
        // When an interface IS requested, open with protocol 0 instead —
        // the kernel matches nothing at all, so nothing can be queued
        // before the bind — and let `bindPacket`'s own `sll.protocol`
        // field set the real protocol ATOMICALLY with the interface bind
        // (one syscall does both). When no interface is requested (the
        // deliberate "capture on every interface" use, `opts.iface ==
        // null`), there is no later bind to combine with, so the protocol
        // is set immediately as before — this path is unchanged.
        const proto: u32 = if (opts.iface != null) 0 else std.mem.nativeToBig(u16, ethertype);
        var typ: u32 = linux.SOCK.RAW | linux.SOCK.CLOEXEC;
        if (opts.nonblocking) typ |= linux.SOCK.NONBLOCK;

        const rc = linux.socket(linux.AF.PACKET, typ, proto);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.AccessDenied,
            else => return error.SocketFailed,
        }
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);

        if (opts.filter) |prog| {
            // FIRST thing done to this fd, before `bind`/`SO_RCVBUF`/
            // `SO_RCVTIMEO` — see `Options.filter`'s doc and F4. Minimizes
            // the window to the unavoidable gap between the `socket(2)`
            // syscall returning and this `setsockopt` executing, instead
            // of however long it takes an external caller to get around to
            // calling `setFilter`.
            attachFilter(fd, prog) catch return error.FilterSetupFailed;
        }

        if (opts.recv_buf_bytes) |bytes| {
            var sz: u32 = bytes;
            const rcvbuf_rc = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, @ptrCast(&sz), @sizeOf(u32));
            if (linux.errno(rcvbuf_rc) != .SUCCESS) return error.RcvBufFailed;
        }
        if (opts.recv_timeout_ms != 0) {
            setRcvTimeout(fd, opts.recv_timeout_ms) catch return error.TimeoutFailed;
        }
        var if_base: ?IfDropBase = null;
        if (opts.iface) |name| {
            const idx = ifaceIndexOn(fd, name) catch return error.NoSuchInterface;
            try bindPacket(fd, idx, ethertype);
            // `ifaceIndexOn` accepted the name, so it fits.
            var base: IfDropBase = .{ .name = @splat(0), .len = @intCast(name.len), .index = idx, .rx_dropped = 0 };
            @memcpy(base.name[0..name.len], name);
            if (readIfDropped(name, idx)) |n| {
                base.rx_dropped = n;
                if_base = base;
            }
        }
        // Best-effort: ask the kernel to surface PACKET_AUXDATA (the VLAN
        // tag `skb_vlan_untag` strips before this socket ever sees the
        // frame — see F3) via `recv`'s control message. Not fatal if the
        // kernel refuses; `recv` degrades to `Frame.vlan_tci = null`
        // whether that's because there was no tag or because this call
        // failed, same as before F3 existed at all.
        {
            var one: c_int = 1;
            _ = linux.setsockopt(fd, linux.SOL.PACKET, linux.PACKET.AUXDATA, @ptrCast(&one), @sizeOf(c_int));
        }
        // Best-effort, like PACKET_AUXDATA above: a kernel that refuses
        // leaves `Frame.timestamp_ns` null rather than failing the open —
        // and keeps `OpenError` unchanged for callers that switch on it.
        if (opts.timestamps) enableTimestamps(fd) catch {};
        return .{ .fd = fd, .if_base = if_base };
    }

    /// Open a `SOCK_DGRAM` (cooked) send-only socket bound to `ifindex`. The
    /// kernel builds the Ethernet header from `send`'s arguments; the caller
    /// supplies only the payload. Returns `error.AccessDenied` without
    /// `CAP_NET_RAW`.
    pub fn openInject(ifindex: i32) OpenError!Socket {
        const rc = linux.socket(linux.AF.PACKET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.AccessDenied,
            else => return error.SocketFailed,
        }
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);
        try bindPacket(fd, ifindex, 0);
        return .{ .fd = fd };
    }

    /// Receive one frame into `buf`. `Frame.bytes` aliases `buf` (truncated
    /// to `buf.len` if the frame was longer — compare against `Frame.wire_len`
    /// to detect that); the source link-layer address is decoded from
    /// `sockaddr_ll`.
    /// Bytes of `recvmsg` control-message buffer set aside for a
    /// `PACKET_AUXDATA` cmsg: `CMSG_SPACE(sizeof(struct tpacket_auxdata))`.
    const aux_cmsg_space = cmsgAlign(@sizeOf(linux.cmsghdr)) + cmsgAlign(@sizeOf(TpacketAuxdata)) +
        cmsgAlign(@sizeOf(linux.cmsghdr)) + cmsgAlign(@sizeOf(KernelTimespec));

    ///
    /// There is no retry loop in here: one `recvmsg`, one result. ⚠ `error.RecvFailed`
    /// can be PERSISTENT (`ENETDOWN` after the interface went down, a closed or
    /// invalid fd) — a caller that retries it unconditionally in a loop spins
    /// at 100% CPU. Retry `WouldBlock`/`Interrupted`; treat `RecvFailed` as
    /// fatal for the socket, or back off.
    pub fn recv(self: Socket, buf: []u8) RecvError!Frame {
        var sll: linux.sockaddr.ll = undefined;
        var iov = [1]std.posix.iovec{.{ .base = buf.ptr, .len = buf.len }};
        var control: [aux_cmsg_space]u8 align(@alignOf(usize)) = undefined;
        var msg: linux.msghdr = .{
            .name = @ptrCast(&sll),
            .namelen = @sizeOf(linux.sockaddr.ll),
            .iov = &iov,
            .iovlen = 1,
            .control = @ptrCast(&control),
            .controllen = control.len,
            .flags = 0,
        };
        // MSG_TRUNC: on a truncated datagram/packet the kernel returns the
        // full ON-THE-WIRE length, not the number of bytes actually copied
        // into `buf` — without it those two numbers are conflated and a
        // caller with a buffer smaller than the frame (a smaller MTU
        // assumption, a jumbo frame, "I only need the header") gets a
        // truncated frame that is indistinguishable from a complete one.
        // See `A1/rawsock.md` F1. `recvmsg` (rather than `recvfrom`) is what
        // makes the `PACKET_AUXDATA` control message in `msg.control`
        // reachable at all — `recvfrom` has nowhere to put it. See F3.
        const n = linux.recvmsg(self.fd, &msg, linux.MSG.TRUNC);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .AGAIN => return error.WouldBlock,
            .INTR => return error.Interrupted,
            else => return error.RecvFailed,
        }
        const wire_len: usize = n;
        const copied = @min(wire_len, buf.len);
        const la = LinkAddr.fromSockaddr(sll);
        return .{
            .bytes = buf[0..copied],
            .wire_len = wire_len,
            .ifindex = la.ifindex,
            .src_hwaddr = la.hwaddr,
            .ethertype = la.protocol,
            .pkttype = la.pkttype,
            .vlan_tci = parseAuxdataVlan(control[0..msg.controllen]),
            .timestamp_ns = parseTimestampNs(control[0..msg.controllen]),
        };
    }

    /// `struct tpacket_stats` (not exposed by std): frames the kernel queued
    /// for this socket and how many of those it had to drop because the
    /// receive queue (`Options.recv_buf_bytes` / `SO_RCVBUF`) was full before
    /// the caller ever called `recv`. ⚠ Reading this resets the kernel's
    /// counters — `getsockopt(PACKET_STATISTICS)` semantics — so call it once
    /// per measurement window, not speculatively between every `recv`.
    ///
    /// Without this there is no way to tell a socket that lost 98.9% of a
    /// burst from one that saw a quiet wire: both return `error.WouldBlock`
    /// from `recv`. See `A1/rawsock.md` F5.
    pub fn stats(self: Socket) StatsError!Stats {
        var st: TpacketStats = undefined;
        var len: linux.socklen_t = @sizeOf(TpacketStats);
        const rc = linux.getsockopt(self.fd, linux.SOL.PACKET, linux.PACKET.STATISTICS, @ptrCast(&st), &len);
        if (linux.errno(rc) != .SUCCESS) return error.StatsFailed;
        var out: Stats = .{ .packets = st.packets, .drops = st.drops };
        if (self.if_base) |b| {
            // Null once the name no longer has the bound index: renamed,
            // removed, or another interface under the old name. A counter that
            // went back is 0.
            if (readIfDropped(b.name[0..b.len], b.index)) |n| out.if_drops = n -| b.rx_dropped;
        }
        return out;
    }

    /// Cooked send: the kernel prepends an Ethernet header (dst = `dst_hwaddr`,
    /// src = the interface's own address, type = `ethertype`) to `payload` and
    /// transmits on `ifindex`. Intended for an `openInject` socket.
    pub fn send(
        self: Socket,
        ifindex: i32,
        dst_hwaddr: [hwaddr_len]u8,
        ethertype: u16,
        payload: []const u8,
    ) SendError!void {
        var sll = linux.sockaddr.ll{
            .protocol = std.mem.nativeToBig(u16, ethertype),
            .ifindex = ifindex,
            .hatype = 0,
            .pkttype = 0,
            .halen = hwaddr_len,
            .addr = .{ dst_hwaddr[0], dst_hwaddr[1], dst_hwaddr[2], dst_hwaddr[3], dst_hwaddr[4], dst_hwaddr[5], 0, 0 },
        };
        try sendTo(self.fd, &sll, payload);
    }

    /// Raw send: transmit a complete link-layer `frame` (already containing its
    /// Ethernet header) on `ifindex`. For a `SOCK_RAW` socket from `open`.
    pub fn sendRaw(self: Socket, ifindex: i32, frame: []const u8) SendError!void {
        var sll = linux.sockaddr.ll{
            .protocol = 0,
            .ifindex = ifindex,
            .hatype = 0,
            .pkttype = 0,
            .halen = 0,
            .addr = @splat(0),
        };
        try sendTo(self.fd, &sll, frame);
    }

    /// Attach a classic-BPF program for in-kernel filtering (`SO_ATTACH_FILTER`).
    /// Build one with `etherTypeFilter` or the `bpf` constructors. ⚠ Called
    /// this way — after `open` returns — frames the filter would reject can
    /// already be sitting in the socket's queue; see `Options.filter` (set
    /// at `open` time, before anything else) to close that window. See
    /// `A1/rawsock.md` F4.
    pub fn setFilter(self: Socket, prog: []const BpfInsn) FilterError!void {
        return attachFilter(self.fd, prog);
    }

    /// Enable or disable promiscuous reception on `ifindex`
    /// (`PACKET_ADD_MEMBERSHIP` / `PACKET_DROP_MEMBERSHIP` with
    /// `PACKET_MR_PROMISC`). The membership is dropped automatically when the
    /// socket closes, but call with `on = false` to drop it early.
    pub fn setPromisc(self: Socket, ifindex: i32, on: bool) PromiscError!void {
        const mreq = PacketMreq{
            .ifindex = ifindex,
            .type = PACKET_MR_PROMISC,
            .alen = 0,
            .address = @splat(0),
        };
        const opt: u32 = if (on) linux.PACKET.ADD_MEMBERSHIP else linux.PACKET.DROP_MEMBERSHIP;
        const rc = linux.setsockopt(self.fd, linux.SOL.PACKET, opt, @ptrCast(&mreq), @sizeOf(PacketMreq));
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.AccessDenied,
            else => return error.PromiscFailed,
        }
    }

    /// Join a `PACKET_FANOUT` group: every socket that joins the same
    /// `group` id (in this network namespace) with the same `mode` shares
    /// the traffic instead of each receiving a copy — the way to spread one
    /// interface's capture over several threads or processes. A socket can
    /// join one group, once; the kernel refuses a second join and a join
    /// whose mode or flags disagree with the group's (`error.FanoutFailed`).
    pub fn joinFanout(self: Socket, group: u16, mode: FanoutMode, opts: FanoutOptions) FanoutError!void {
        var type_flags: u32 = @backingInt(mode);
        if (opts.defrag) type_flags |= PACKET_FANOUT_FLAG_DEFRAG;
        if (opts.rollover) type_flags |= PACKET_FANOUT_FLAG_ROLLOVER;
        var arg: u32 = fanoutArg(group, type_flags);
        const rc = linux.setsockopt(self.fd, linux.SOL.PACKET, linux.PACKET.FANOUT, @ptrCast(&arg), @sizeOf(u32));
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM, .ACCES => return error.AccessDenied,
            else => return error.FanoutFailed,
        }
    }

    /// Close the socket fd.
    pub fn close(self: Socket) void {
        _ = linux.close(self.fd);
    }
};

/// A frame received off a `Socket`, with its `sockaddr_ll` decoded. `bytes`
/// aliases the caller's recv buffer and includes the Ethernet header (for
/// `SOCK_RAW` sockets).
pub const Frame = struct {
    bytes: []u8,
    /// The frame's real length on the wire — from `MSG_TRUNC`. Equal to
    /// `bytes.len` when the whole frame fit in the caller's buffer;
    /// `bytes.len < wire_len` means the frame was truncated to fit and
    /// `bytes` holds only its first `bytes.len` octets. See F1.
    wire_len: usize,
    ifindex: i32,
    src_hwaddr: [hwaddr_len]u8,
    /// EtherType from `sockaddr_ll` (host byte order).
    ethertype: u16,
    /// Direction/addressee (`pkt.host`, `pkt.outgoing`, …).
    pkttype: u8,
    /// The 802.1Q tag the kernel stripped before this frame was delivered
    /// (`skb_vlan_untag`, see `EthHeader.ethertype`'s doc) — `null` if the
    /// frame carried no tag, or if the kernel didn't report one (older
    /// kernel, `PACKET_AUXDATA` request refused; see `Socket.open`).
    /// Raw VLAN TCI: bits 0-11 VID, bit 12 DEI, bits 13-15 PCP — see
    /// 802.1Q §9.6. See F3.
    vlan_tci: ?u16,
    /// Kernel receive time, nanoseconds since the Unix epoch — only when the
    /// socket was opened with `Options.timestamps` (null otherwise, or if the
    /// kernel attached none).
    timestamp_ns: ?u64 = null,
};

/// `PACKET_FANOUT_*` (linux/if_packet.h) — how a fanout group picks the
/// member socket for each frame.
pub const FanoutMode = enum(u16) {
    /// By flow hash: a flow always lands on the same socket.
    hash = 0,
    /// Round robin.
    lb = 1,
    /// By the CPU the frame arrived on.
    cpu = 2,
    /// Fill one socket, spill to the next when its queue is full.
    rollover = 3,
    /// Random.
    rnd = 4,
    /// By the frame's recorded receive queue.
    qm = 5,
};

pub const FanoutOptions = struct {
    /// `PACKET_FANOUT_FLAG_DEFRAG`: reassemble IP fragments first, so all
    /// fragments of a datagram hash to the same socket.
    defrag: bool = false,
    /// `PACKET_FANOUT_FLAG_ROLLOVER`: spill to another member when the
    /// chosen one's queue is full.
    rollover: bool = false,
};

pub const FanoutError = error{ AccessDenied, FanoutFailed };

const PACKET_FANOUT_FLAG_ROLLOVER: u32 = 0x1000;
const PACKET_FANOUT_FLAG_DEFRAG: u32 = 0x8000;

/// The `PACKET_FANOUT` setsockopt argument: group id in the low 16 bits,
/// mode | flags in the high 16 (packet(7)).
fn fanoutArg(group: u16, type_flags: u32) u32 {
    return @as(u32, group) | (type_flags << 16);
}

/// `struct __kernel_timespec` — what `SO_TIMESTAMPNS_NEW` delivers on every
/// architecture (64-bit seconds and nanoseconds).
const KernelTimespec = extern struct { sec: i64, nsec: i64 };

/// Turn on `SO_TIMESTAMPNS_NEW` (Linux 5.1+, the y2038-safe layout); on an
/// older 64-bit kernel fall back to `SO_TIMESTAMPNS_OLD`, whose `timespec`
/// has the same layout there. 32-bit hosts need the new option.
fn enableTimestamps(fd: i32) error{TimestampsFailed}!void {
    var one: c_int = 1;
    if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_NEW, @ptrCast(&one), @sizeOf(c_int))) == .SUCCESS) return;
    if (@sizeOf(usize) == 8 and linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, @ptrCast(&one), @sizeOf(c_int))) == .SUCCESS) return;
    return error.TimestampsFailed;
}

/// The `SCM_TIMESTAMPNS` control message of a `recvmsg`, as ns since the
/// epoch; null when there is none or it is malformed (negative, a nanosecond
/// field of a second or more, too short, or past 2554 in u64 ns).
fn parseTimestampNs(control: []const u8) ?u64 {
    var off: usize = 0;
    while (off + @sizeOf(linux.cmsghdr) <= control.len) {
        const hdr: linux.cmsghdr = @as(*align(1) const linux.cmsghdr, @ptrCast(control[off..].ptr)).*;
        // A record longer than what is left ends the scan; the check also keeps
        // `off + hdr.len` and `cmsgAlign(hdr.len)` from overflowing. See sweep RS3.
        if (hdr.len < @sizeOf(linux.cmsghdr) or hdr.len > control.len - off) break;
        const data_off = off + cmsgAlign(@sizeOf(linux.cmsghdr));
        const data_end = off + hdr.len;
        const is_ts = hdr.level == linux.SOL.SOCKET and (hdr.type == linux.SO.TIMESTAMPNS_NEW or
            (@sizeOf(usize) == 8 and hdr.type == linux.SO.TIMESTAMPNS_OLD));
        if (is_ts and data_end <= control.len and data_end >= data_off + @sizeOf(KernelTimespec)) {
            const ts: KernelTimespec = @as(*align(1) const KernelTimespec, @ptrCast(control[data_off..].ptr)).*;
            if (ts.sec < 0 or ts.nsec < 0 or ts.nsec >= std.time.ns_per_s) return null;
            const whole = std.math.mul(u64, @intCast(ts.sec), std.time.ns_per_s) catch return null;
            return std.math.add(u64, whole, @intCast(ts.nsec)) catch null;
        }
        const next = off + cmsgAlign(hdr.len);
        if (next <= off) break;
        off = next;
    }
    return null;
}

// ── interface helpers ─────────────────────────────────────────────────────────

/// The decimal number a small sysfs file holds, or null.
fn readSysfsCounter(path: [*:0]const u8) ?u64 {
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var buf: [32]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return null;
    return std.fmt.parseInt(u64, std.mem.trimEnd(u8, buf[0..n], "\n"), 10) catch null;
}

/// `rx_dropped` of interface `name`, or null when sysfs has no such interface
/// with index `ifindex` (it shows another network namespace).
fn readIfDropped(name: []const u8, ifindex: i32) ?u64 {
    var path: [96]u8 = undefined;
    const index_path = std.mem.printSentinel(&path, "/sys/class/net/{s}/ifindex", .{name}, 0) catch return null;
    const shown = readSysfsCounter(index_path) orelse return null;
    if (shown != ifindex) return null;
    const drop_path = std.mem.printSentinel(&path, "/sys/class/net/{s}/statistics/rx_dropped", .{name}, 0) catch return null;
    return readSysfsCounter(drop_path);
}

/// Look up an interface index by name (`SIOCGIFINDEX`). Unprivileged — uses a
/// throwaway datagram socket for the ioctl, so no `CAP_NET_RAW` is needed.
pub fn ifaceByName(name: []const u8) IfaceError!i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    return ifaceIndexOn(fd, name);
}

/// Resolve `ifindex` → interface name via `SIOCGIFNAME` (ioctl on `fd`, which
/// may be any socket). The name is written into `out` and a slice of it (up to
/// the NUL) is returned — so the result does not dangle.
pub fn ifaceName(fd: i32, ifindex: i32, out: *[16]u8) IfaceError![]const u8 {
    var req: ifreq = .{};
    req.un[0..4].* = std.mem.toBytes(ifindex); // ifr_ifindex (native-endian i32, memory order)
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFNAME, @intFromPtr(&req))) != .SUCCESS)
        return error.NoSuchInterface;
    @memcpy(out, &req.name);
    const end = std.mem.findScalar(u8, out, 0) orelse out.len;
    return out[0..end];
}

/// Read an interface's hardware (MAC) address by index (`SIOCGIFNAME` then
/// `SIOCGIFHWADDR`; ioctls on `fd`). `error.NotEthernet` for an interface
/// whose hardware-address family isn't `ARPHRD_ETHER` — a tunnel, `lo`, or
/// anything else that doesn't have a real 6-byte MAC (see `hwaddrFromIfreq`
/// and `A1/rawsock.md` F6).
pub fn hwaddr(fd: i32, ifindex: i32) IfaceError![hwaddr_len]u8 {
    var namebuf: [16]u8 = undefined;
    const name = try ifaceName(fd, ifindex, &namebuf);
    var req: ifreq = .{};
    @memcpy(req.name[0..name.len], name);
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFHWADDR, @intFromPtr(&req))) != .SUCCESS)
        return error.NoSuchInterface;
    return hwaddrFromIfreq(req) orelse error.NotEthernet;
}

/// Read an interface's IPv4 address by index (`SIOCGIFNAME` then
/// `SIOCGIFADDR`; ioctls on `fd`). Unprivileged, like `hwaddr` — any open
/// socket works as `fd`. Returns `error.NoSuchInterface` both when the
/// interface doesn't exist and when it has no IPv4 address configured (the
/// kernel reports both as an ioctl failure; this module doesn't need to tell
/// them apart, matching the other wrappers' error shape).
pub fn ipv4Addr(fd: i32, ifindex: i32) IfaceError![4]u8 {
    var namebuf: [16]u8 = undefined;
    const name = try ifaceName(fd, ifindex, &namebuf);
    var req: ifreq = .{};
    @memcpy(req.name[0..name.len], name);
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFADDR, @intFromPtr(&req))) != .SUCCESS)
        return error.NoSuchInterface;
    return sockaddrInAddr(req);
}

/// Read an interface's IPv4 netmask by index (`SIOCGIFNAME` then
/// `SIOCGIFNETMASK`; ioctls on `fd`). Deliberately shipped alongside
/// `ipv4Addr` rather than left for the caller to hand-roll: the kernel
/// exposes address and netmask as two separate ioctls, but a consumer that
/// wants the *subnet* (an ARP sweep needs the host range, not just this
/// host's own address) needs both — `netaddr.Prefix`/`AddrIterator` can take
/// it from here once the caller turns the mask into a prefix length.
pub fn ipv4Netmask(fd: i32, ifindex: i32) IfaceError![4]u8 {
    var namebuf: [16]u8 = undefined;
    const name = try ifaceName(fd, ifindex, &namebuf);
    var req: ifreq = .{};
    @memcpy(req.name[0..name.len], name);
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFNETMASK, @intFromPtr(&req))) != .SUCCESS)
        return error.NoSuchInterface;
    return sockaddrInAddr(req);
}

// ── internals ─────────────────────────────────────────────────────────────────

/// Extract the IPv4 address from an `ifreq` union filled by `SIOCGIFADDR` /
/// `SIOCGIFNETMASK`: the kernel writes a `struct sockaddr_in` there — family
/// (2 bytes), port (2 bytes, always zero for these two ioctls), address (4
/// bytes) — so the address sits at byte offset 4, one word deeper than
/// `hwaddr`'s bare `struct sockaddr` MAC at offset 2 (no port field in
/// `sockaddr_ll`/the generic hwaddr sockaddr).
fn sockaddrInAddr(req: ifreq) [4]u8 {
    return req.un[4..8].*;
}

/// `struct ifreq`: a 16-byte name followed by a 24-byte union (40 bytes total).
const ifreq = extern struct {
    name: [16]u8 = @splat(0),
    un: [24]u8 = @splat(0),
};

/// `struct packet_mreq` (not exposed by std).
const PacketMreq = extern struct {
    ifindex: i32,
    type: u16,
    alen: u16,
    address: [8]u8,
};

/// `PACKET_MR_PROMISC` (not exposed by std; std has the `PACKET_*` sockopts
/// but not the membership-request types).
const PACKET_MR_PROMISC: u16 = 1;

/// `struct tpacket_stats` (not exposed by std) — the payload of
/// `getsockopt(SOL_PACKET, PACKET_STATISTICS)`, read by `Socket.stats`.
const TpacketStats = extern struct {
    packets: u32,
    drops: u32,
};

/// `struct tpacket_auxdata` (`if_packet.h`, not exposed by std) — the
/// `PACKET_AUXDATA` control message payload. Requesting this option is what
/// makes the kernel's `skb->vlan_tci` (set by `skb_vlan_untag` right before
/// an AF_PACKET tap ever sees the frame — see `EthHeader.ethertype`'s doc)
/// reachable at all; without it the tag is simply gone by the time `recv`
/// returns. See F3.
const TpacketAuxdata = extern struct {
    tp_status: u32,
    tp_len: u32,
    tp_snaplen: u32,
    tp_mac: u16,
    tp_net: u16,
    /// Valid only when `tp_status & TP_STATUS_VLAN_VALID != 0`.
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
};

/// `TP_STATUS_VLAN_VALID` (`if_packet.h`) — set in `TpacketAuxdata.tp_status`
/// when `tp_vlan_tci` actually holds the stripped tag (as opposed to the
/// frame never having had one).
const TP_STATUS_VLAN_VALID: u32 = 0x10;

/// `CMSG_ALIGN` (`bits/socket.h`): control-message records are padded to a
/// `usize` boundary between the header and the next record.
fn cmsgAlign(n: usize) usize {
    const a: usize = @sizeOf(usize);
    return (n + a - 1) & ~(a - 1);
}

/// Scan a `recvmsg` control buffer for a `PACKET_AUXDATA` message and return
/// its VLAN tag, if the kernel reported one. Single hand-rolled pass (no
/// `CMSG_FIRSTHDR`/`CMSG_NXTHDR` in `std`) — safe against a short or
/// malformed buffer: every offset is bounds-checked before the read that
/// uses it, and an inner `cmsg_len` of 0 (or anything that would not advance
/// the cursor) stops the scan rather than looping.
fn parseAuxdataVlan(control: []const u8) ?u16 {
    var off: usize = 0;
    while (off + @sizeOf(linux.cmsghdr) <= control.len) {
        const hdr: linux.cmsghdr = @as(*align(1) const linux.cmsghdr, @ptrCast(control[off..].ptr)).*;
        // A record longer than what is left ends the scan; the check also keeps
        // `off + hdr.len` and `cmsgAlign(hdr.len)` from overflowing. See sweep RS3.
        if (hdr.len < @sizeOf(linux.cmsghdr) or hdr.len > control.len - off) break;
        const data_off = off + cmsgAlign(@sizeOf(linux.cmsghdr));
        const data_end = off + hdr.len;
        if (data_end <= control.len and
            hdr.level == linux.SOL.PACKET and
            hdr.type == linux.PACKET.AUXDATA and
            data_end >= data_off + @sizeOf(TpacketAuxdata))
        {
            const aux: TpacketAuxdata = @as(*align(1) const TpacketAuxdata, @ptrCast(control[data_off..].ptr)).*;
            if (aux.tp_status & TP_STATUS_VLAN_VALID != 0) return aux.tp_vlan_tci;
            return null;
        }
        const next = off + cmsgAlign(hdr.len);
        if (next <= off) break; // malformed record; don't spin
        off = next;
    }
    return null;
}

/// `ARPHRD_ETHER` (`net/if_arp.h`, not exposed by std) — the hardware-address
/// type `hwaddr()` knows how to interpret as a 6-byte Ethernet MAC.
const ARPHRD_ETHER: u16 = 1;

/// Decode `ifr_hwaddr` from a `SIOCGIFHWADDR` reply: family (2 bytes,
/// native-endian, matching the `@bitCast` style `ifaceIndexOn` and the
/// `sockaddrInAddr` test already use for this union) then sa_data — MAC at
/// bytes [2..8], the same offset `sockaddrInAddr` documents for the sibling
/// `sockaddr_in` shape (no port field here, unlike that one). Null when the
/// family isn't `ARPHRD_ETHER`: a `sit` tunnel reports its own 4-byte remote
/// address there (measured: `198.51.100.7` read back as MAC
/// `c6:33:64:07:00:00`), and `lo`/`gre0` report an all-zero address
/// indistinguishable from a real zero MAC. Neither is a MAC address this
/// module has any business returning. See `A1/rawsock.md` F6.
fn hwaddrFromIfreq(req: ifreq) ?[hwaddr_len]u8 {
    const family: u16 = std.mem.bytesToValue(u16, req.un[0..2]); // memory order
    if (family != ARPHRD_ETHER) return null;
    var mac: [hwaddr_len]u8 = undefined;
    @memcpy(&mac, req.un[2..8]);
    return mac;
}

fn ifaceIndexOn(fd: i32, name: []const u8) error{NoSuchInterface}!i32 {
    // A NUL inside the name would make the kernel read a shorter one
    // ("lo\x00junk" -> "lo"): reject it. See sweep REV-RS-4.
    if (name.len == 0 or name.len > 15 or std.mem.findScalar(u8, name, 0) != null) return error.NoSuchInterface;
    var req: ifreq = .{};
    @memcpy(req.name[0..name.len], name);
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFINDEX, @intFromPtr(&req))) != .SUCCESS)
        return error.NoSuchInterface;
    return std.mem.bytesToValue(i32, req.un[0..4]); // ifr_ifindex, native endian (memory order)
}

/// `SO_ATTACH_FILTER` on `fd` directly — shared by `Socket.setFilter` (called
/// any time after `open`) and `Socket.open`'s `Options.filter` (called
/// before anything else touches the fd, closing the window in F4).
fn attachFilter(fd: i32, prog: []const BpfInsn) FilterError!void {
    if (prog.len == 0 or prog.len > std.math.maxInt(u16)) return error.InvalidFilter;
    const fprog = SockFprog{ .len = @intCast(prog.len), .filter = prog.ptr };
    const rc = linux.setsockopt(
        fd,
        linux.SOL.SOCKET,
        linux.SO.ATTACH_FILTER,
        @ptrCast(&fprog),
        @sizeOf(SockFprog),
    );
    if (linux.errno(rc) != .SUCCESS) return error.FilterFailed;
}

fn bindPacket(fd: i32, ifindex: i32, ethertype: u16) OpenError!void {
    var sll = linux.sockaddr.ll{
        .protocol = std.mem.nativeToBig(u16, ethertype),
        .ifindex = ifindex,
        .hatype = 0,
        .pkttype = 0,
        .halen = 0,
        .addr = @splat(0),
    };
    if (linux.errno(linux.bind(fd, @ptrCast(&sll), @sizeOf(linux.sockaddr.ll))) != .SUCCESS)
        return error.BindFailed;
}

/// Set `SO_RCVTIMEO`. Was `fn (...) void` with `_ = linux.setsockopt(...)` —
/// a failed `setsockopt` was silently discarded, so `open` could return a
/// socket that blocks forever while the caller believes `recv_timeout_ms`
/// is in effect. Now the failure reaches `open`'s caller as
/// `error.TimeoutFailed`. See `A1/rawsock.md` F13.
fn setRcvTimeout(fd: i32, ms: u32) error{TimeoutFailed}!void {
    const tv = linux.timeval{
        .sec = @intCast(ms / 1000),
        .usec = @intCast((ms % 1000) * 1000),
    };
    const rc = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, @ptrCast(&tv), @sizeOf(linux.timeval));
    if (linux.errno(rc) != .SUCCESS) return error.TimeoutFailed;
}

fn sendTo(fd: i32, sll: *const linux.sockaddr.ll, data: []const u8) SendError!void {
    const rc = linux.sendto(fd, data.ptr, data.len, 0, @ptrCast(sll), @sizeOf(linux.sockaddr.ll));
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .PERM, .ACCES => return error.AccessDenied,
        .MSGSIZE => return error.MessageTooLong,
        .AGAIN => return error.WouldBlock,
        else => return error.SendFailed,
    }
}

// ── tests: pure helpers (always run; no socket) ───────────────────────────────

const testing = std.testing;

test "EthHeader parse/write round-trip" {
    const dst = [_]u8{ 0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc };
    const src = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
    const h: EthHeader = .{ .dst = dst, .src = src, .ethertype = eth_p.lldp };

    var out: [eth_hdr_len]u8 = undefined;
    h.write(&out);
    try testing.expectEqual(@as(u16, 0x88cc), std.mem.readInt(u16, out[12..14], .big));

    const parsed = EthHeader.parse(&out).?;
    try testing.expectEqual(dst, parsed.dst);
    try testing.expectEqual(src, parsed.src);
    try testing.expectEqual(eth_p.lldp, parsed.ethertype);

    // Too-short frames decode to null.
    try testing.expectEqual(@as(?EthHeader, null), EthHeader.parse(out[0..13]));
}

test "hwaddr format/parse round-trip" {
    const mac = [_]u8{ 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f };
    var buf: [hwaddr_text_len]u8 = undefined;
    try testing.expectEqualStrings("0a:1b:2c:3d:4e:5f", formatHwaddr(mac, &buf));
    try testing.expectEqual(mac, parseHwaddr("0a:1b:2c:3d:4e:5f").?);
    try testing.expectEqual(mac, parseHwaddr("0a-1b-2c-3d-4e-5f").?); // dash separator
    try testing.expectEqual(mac, parseHwaddr("0A:1B:2C:3D:4E:5F").?); // case-insensitive

    const bad = [_][]const u8{
        "",                  "0a:1b:2c:3d:4e",    "0a:1b:2c:3d:4e:5f:60",
        "0a:1b:2c:3d:4e:5g", "0a1b2c3d4e5f",      "0a:1b:2c:3d:4e:5",
        "0a:1b:2c-3d:4e:5f", "za:1b:2c:3d:4e:5f",
        // F15: a right-length (17), right-hex-digit string whose separator is
        // uniformly wrong throughout — the two prior bad vectors either fail
        // on length ("0a1b2c3d4e5f") or on a MIXED separator
        // ("0a:1b:2c-3d:4e:5f"), so neither exercises `sep != ':' and sep !=
        // '-'` on its own; a mutant that deletes that check alone survived.
        "0a.1b.2c.3d.4e.5f",
    };
    for (bad) |t| try testing.expectEqual(@as(?[hwaddr_len]u8, null), parseHwaddr(t));
}

test "LinkAddr.fromSockaddr decode" {
    const sll = linux.sockaddr.ll{
        .protocol = std.mem.nativeToBig(u16, eth_p.arp),
        .ifindex = 3,
        .hatype = 1,
        .pkttype = pkt.broadcast,
        .halen = 6,
        .addr = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xff, 0xff },
    };
    const la = LinkAddr.fromSockaddr(sll);
    try testing.expectEqual(@as(i32, 3), la.ifindex);
    try testing.expectEqual(eth_p.arp, la.protocol); // decoded back to host order
    try testing.expectEqual(pkt.broadcast, la.pkttype);
    try testing.expectEqual(@as(u8, 6), la.halen);
    try testing.expectEqual([_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }, la.hwaddr);

    // A cooked (halen 0) address zero-fills the hwaddr.
    var cooked = sll;
    cooked.halen = 0;
    try testing.expectEqual(@as([hwaddr_len]u8, @splat(0)), LinkAddr.fromSockaddr(cooked).hwaddr);

    // A malformed/oversized halen (sll_addr is only 8 bytes; a hostile or
    // buggy peer could report more than the Ethernet hwaddr_len) must clamp
    // to 6, not read/write past the fixed-size hwaddr buffer.
    var oversized = sll;
    oversized.halen = 8;
    const decoded_oversized = LinkAddr.fromSockaddr(oversized);
    try testing.expectEqual([_]u8{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }, decoded_oversized.hwaddr);
    // F7: the REPORTED halen must clamp too, not just the copy. Before this
    // fix `la.halen` echoed `sll.halen` verbatim (8, even 255), so
    // `la.hwaddr[0..la.halen]` — which the field's own doc example invited —
    // panicked in Debug/ReleaseSafe and was UB in ReleaseFast.
    try testing.expectEqual(@as(u8, hwaddr_len), decoded_oversized.halen);
}

test "etherTypeFilter encodes the classic ether-proto program" {
    const prog = etherTypeFilter(eth_p.arp);
    try testing.expectEqual(@as(usize, 8), @sizeOf(BpfInsn)); // wire layout is fixed
    // ldh [12]
    try testing.expectEqual(@as(u16, bpf.ld | bpf.h | bpf.abs), prog[0].code);
    try testing.expectEqual(@as(u32, 12), prog[0].k);
    // jeq #0x0806, jt 0, jf 1
    try testing.expectEqual(@as(u16, bpf.jmp | bpf.jeq | bpf.k), prog[1].code);
    try testing.expectEqual(@as(u32, 0x0806), prog[1].k);
    try testing.expectEqual(@as(u8, 0), prog[1].jt);
    try testing.expectEqual(@as(u8, 1), prog[1].jf);
    // ret #accept / ret #0
    try testing.expectEqual(@as(u32, 0x40000), prog[2].k);
    try testing.expectEqual(@as(u32, 0), prog[3].k);
}

test "struct sizes match the kernel ABI" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(BpfInsn)); // sock_filter
    try testing.expectEqual(@as(usize, 16), @sizeOf(PacketMreq)); // packet_mreq
    try testing.expectEqual(@as(usize, 40), @sizeOf(ifreq)); // ifreq
}

test "sockaddrInAddr decodes a real SIOCGIFADDR/SIOCGIFNETMASK ifreq layout" {
    // A real SIOCGIFADDR reply for 192.0.2.1: ifr_addr is a sockaddr_in —
    // family AF_INET (2, native-endian u16) at [0..2), port 0 at [2..4),
    // address at [4..8), the sin_zero padding after (untouched, left 0).
    var req: ifreq = .{};
    req.un[0..2].* = std.mem.toBytes(@as(u16, linux.AF.INET));
    req.un[4..8].* = .{ 192, 0, 2, 1 };
    try testing.expectEqual([_]u8{ 192, 0, 2, 1 }, sockaddrInAddr(req));

    // A real SIOCGIFNETMASK reply for a /24 (255.255.255.0): same layout,
    // different address bytes — the two ioctls share one wire shape.
    var mreq: ifreq = .{};
    mreq.un[0..2].* = std.mem.toBytes(@as(u16, linux.AF.INET));
    mreq.un[4..8].* = .{ 255, 255, 255, 0 };
    try testing.expectEqual([_]u8{ 255, 255, 255, 0 }, sockaddrInAddr(mreq));
}

test "arp build/parse round-trip (surfaces netaddr.Ip)" {
    const src_mac = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    const src_ip = [_]u8{ 192, 0, 2, 1 };
    const target_ip = [_]u8{ 192, 0, 2, 2 };

    const req = arp.buildRequest(src_mac, src_ip, target_ip);
    try testing.expectEqual(@as(usize, 42), req.len);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, req[0..6]); // broadcast
    try testing.expectEqual(eth_p.arp, std.mem.readInt(u16, req[12..14], .big));
    try testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, req[20..22], .big)); // oper = request
    try testing.expectEqualSlices(u8, &target_ip, req[38..42]);
    // A request is not a reply.
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&req));

    // Forge the corresponding reply and parse it back.
    var reply = req;
    std.mem.writeInt(u16, reply[20..22], 0x0002, .big); // oper = reply
    const rep_mac = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 };
    @memcpy(reply[22..28], &rep_mac);
    @memcpy(reply[28..32], &target_ip); // sender = the host that answered
    const got = arp.parseReply(&reply).?;
    try testing.expectEqual(rep_mac, got.mac);
    try testing.expect(got.ip.eql(.{ .v4 = target_ip }));
    // F2: `reply`'s Ethernet source is still `src_mac` (only frame[22..32]
    // was overwritten above), but the ARP sender MAC is `rep_mac` — a
    // deliberate mismatch, e.g. a proxy-ARP responder answering on someone
    // else's behalf. RFC 826 doesn't forbid this, so `parseReply` still
    // ACCEPTS it; it only surfaces the disagreement for the caller to act on.
    try testing.expect(!got.sender_is_eth_src);
}

test "F2 fix: RFC 826 hrd/pro/hln/pln validation, offline against the real-capture golden" {
    // Vector #10 from A1/rawsock.md F2: a well-formed-looking reply whose
    // ar$pro/ar$pln claim IPv6 (0x86dd / 16) instead of IPv4 (0x0800 / 4).
    // Before this check, `parseReply` didn't read these fields at all and
    // decoded the first four bytes of the (would-be) 16-byte IPv6 address as
    // a bogus `netaddr.Ip.v4` — live on a real segment, 16 of 23 forged
    // replies like this were accepted.
    var ipv6_shaped = arp_reply_frame;
    std.mem.writeInt(u16, ipv6_shaped[16..18], eth_p.ipv6, .big); // ar$pro
    ipv6_shaped[19] = 16; // ar$pln
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&ipv6_shaped));

    var bad_htype = arp_reply_frame;
    std.mem.writeInt(u16, bad_htype[14..16], 6, .big); // ar$hrd = IEEE 802, not Ethernet
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&bad_htype));

    var bad_hlen = arp_reply_frame;
    bad_hlen[18] = 0; // ar$hln
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&bad_hlen));

    var bad_pro = arp_reply_frame;
    std.mem.writeInt(u16, bad_pro[16..18], eth_p.ip, .big); // ar$pro left IPv4 (correct)...
    bad_pro[19] = 16; // ...but ar$pln alone claims 16 (RFC-inconsistent on its own)
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&bad_pro));

    // Positive control: the real-capture golden, untouched, must still pass —
    // these checks must not be stricter than a real ARP reply.
    try testing.expect(arp.parseReply(&arp_reply_frame) != null);
}

test "F12: parseReply length boundary — 41B rejected, the real 42B golden accepted" {
    // `m5`/`m6` from the audit's mutation matrix: deleting `frame.len <
    // request_len` (m5) or weakening it to `< 22` (m6) both survived the
    // existing tests because nothing in the suite exercised a frame between
    // those two lengths and 42. 41 bytes: one short of a complete reply, and
    // long enough (`> 22`) that a weakened check would let it through.
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(arp_reply_frame[0..41]));
    try testing.expect(arp.parseReply(&arp_reply_frame) != null); // positive control
}

test "F12: parseReply rejects a 30-byte frame inside the m6-weakened `< 22` gap" {
    var buf: [30]u8 = undefined;
    @memcpy(&buf, arp_reply_frame[0..30]);
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&buf));
}

test "F12: parseReply rejects every oper value except 2 (reply), enumerated 0..15" {
    // `m10`: `oper` compared by a single bit out of sixteen instead of exact
    // equality survived because the suite's only rejection vector was
    // `oper == 1`, which a 1-bit comparison also rejects — `arpmat` measured
    // the 1-bit version accepting `oper == 8`. Enumerating every value in
    // 0..15 individually forces exact equality, not just "differs from 1".
    var f = arp_reply_frame;
    var op: u16 = 0;
    while (op <= 15) : (op += 1) {
        std.mem.writeInt(u16, f[20..22], op, .big);
        if (op == 0x0002) {
            try testing.expect(arp.parseReply(&f) != null);
        } else {
            try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&f));
        }
    }
}

test "F12: parseReply requires the outer Ethernet EtherType to actually be ARP, not just its high byte (m7/m8)" {
    // m7 deletes `frame[12..14] != eth_p.arp` outright; m8 weakens it to
    // compare only the high byte. Nothing else in `parseReply` looks at
    // this field — the RFC 826 checks below it (ar$hrd/ar$pro/ar$hln/
    // ar$pln, F2 above) start at byte 14 — and every ARP-reply vector
    // already in this suite carries the correct 0x0806, so neither
    // mutation was ever exercised. 0x0801 shares ARP's high byte (0x08)
    // with IPv4's 0x0800 too, defeating m8's weakened comparison as well
    // as m7's deletion. Everything past byte 14 is the real-capture
    // golden, untouched.
    var f = arp_reply_frame;
    std.mem.writeInt(u16, f[12..14], 0x0801, .big);
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&f));
    try testing.expect(arp.parseReply(&arp_reply_frame) != null); // positive control, untouched golden
}

test "F16: ifaceIndexOn rejects an over-length interface name before any syscall" {
    // `m21`: deleting `name.len == 0 or name.len > 15` survived the test
    // gate in BOTH lanes and, in ReleaseFast, the module's own example
    // exits 0 while `@memcpy` writes past the intent of the fixed 16-byte
    // `ifreq.name` (a 30-byte name in that reproduction; here 20 is enough
    // to prove the point without relying on Debug's bounds-check panic vs.
    // ReleaseFast's silent UB — either way, with the guard PRESENT this call
    // must return cleanly, syscall never reached (fd -1 would surface as a
    // syscall failure, not this specific error, if the guard were skipped
    // and the copy somehow survived).
    const too_long = strRepeat("a", 20);
    try testing.expectEqual(error.NoSuchInterface, ifaceIndexOn(-1, too_long));
}

test "F12/F16: ifaceName on `lo` round-trips and is NUL-terminated (unprivileged)" {
    // `m22`: `ifaceName` returning all 16 raw bytes of `ifr_ifrn.ifrn_name`
    // instead of truncating at the NUL survived because nothing compared its
    // result to the interface's actual (short) name. `ifaceByName`/
    // `ifaceName` only need a throwaway AF_INET socket for the ioctl (see
    // `ipv4Addr`'s test above), so this runs unconditionally.
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(.SUCCESS, linux.errno(rc));
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);

    const lo = try ifaceByName("lo");
    var buf: [16]u8 = undefined;
    const name = try ifaceName(fd, lo, &buf);
    try testing.expectEqualStrings("lo", name);
}

test "F6: hwaddrFromIfreq rejects a non-Ethernet hardware-address family, offline" {
    // Real values from the audit's `probe hwtypes` (A1/rawsock.md F6):
    // ARPHRD_ETHER=1 (veth, a real MAC), ARPHRD_SIT=776 (a `sit` tunnel,
    // whose 4-byte remote address `198.51.100.7` was read back as MAC
    // `c6:33:64:07:00:00`), ARPHRD_LOOPBACK=772 (`lo`, all-zero).
    var eth_req: ifreq = .{};
    eth_req.un[0..2].* = std.mem.toBytes(@as(u16, 1)); // ARPHRD_ETHER
    eth_req.un[2..8].* = .{ 0xbe, 0x68, 0x94, 0xcf, 0xca, 0xfc };
    try testing.expectEqual([_]u8{ 0xbe, 0x68, 0x94, 0xcf, 0xca, 0xfc }, hwaddrFromIfreq(eth_req).?);

    var sit_req: ifreq = .{};
    sit_req.un[0..2].* = std.mem.toBytes(@as(u16, 776)); // ARPHRD_SIT
    sit_req.un[2..8].* = .{ 0xc6, 0x33, 0x64, 0x07, 0x00, 0x00 }; // 198.51.100.7 as hex
    try testing.expectEqual(@as(?[hwaddr_len]u8, null), hwaddrFromIfreq(sit_req));

    var lo_req: ifreq = .{};
    lo_req.un[0..2].* = std.mem.toBytes(@as(u16, 772)); // ARPHRD_LOOPBACK
    try testing.expectEqual(@as(?[hwaddr_len]u8, null), hwaddrFromIfreq(lo_req));

    // The offset itself, pinned: bytes [2..8) are the MAC, [8..10) are NOT —
    // a mutant that shifts the read window (audit's `m23_hwaddr_offset`,
    // `un[4..10]` instead of `un[2..8]`) must fail this.
    var offset_req: ifreq = .{};
    offset_req.un[0..2].* = std.mem.toBytes(@as(u16, 1));
    offset_req.un[2..10].* = .{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0xff, 0xff };
    try testing.expectEqual([_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 }, hwaddrFromIfreq(offset_req).?);
}

// ── real-capture goldens (veth pair, tcpdump, 2026-08-01) ───────────────────
//
// The round-trip test above only ever parses this module's *own* encoder
// output — a hand-computed fixture never checked against a real kernel or a
// real L2 segment. Loopback can't fill that gap: `lo` never does ARP (local
// delivery skips neighbor resolution entirely, and it has no real hwaddr).
// So this is captured off a genuine layer-2 segment instead: a veth pair,
// each end moved into its own network namespace (`ip link set <dev> netns
// <pid>` across two nested `unshare --net` children sharing one throwaway
// `unshare --user --net` owner) — this is the only way to get real ARP
// resolution without touching the host (no setcap, no persistent interface,
// the whole namespace tree is torn down when the owning process exits).
// `tcpdump -i veth1` captured a real `ping` between the two ends: kernel-
// assigned random MACs, a genuine ARP who-has/is-at exchange, and (as a
// bonus) the resulting Ethernet+IPv4+ICMP frames.
//
// This anchors real Ethernet framing (real MACs, not `aa:bb:cc:dd:ee:ff`)
// and the real ARP wire layout independently of `buildRequest`/`parseReply`
// agreeing with themselves.

const arp_request_frame = [_]u8{
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x98, 0xd4, 0x25, 0xce, 0x67, 0x08, 0x06, 0x00, 0x01,
    0x08, 0x00, 0x06, 0x04, 0x00, 0x01, 0x02, 0x98, 0xd4, 0x25, 0xce, 0x67, 0x0a, 0x37, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x37, 0x00, 0x02,
};
const arp_reply_frame = [_]u8{
    0x02, 0x98, 0xd4, 0x25, 0xce, 0x67, 0xba, 0x89, 0xdd, 0xc5, 0x71, 0x9a, 0x08, 0x06, 0x00, 0x01,
    0x08, 0x00, 0x06, 0x04, 0x00, 0x02, 0xba, 0x89, 0xdd, 0xc5, 0x71, 0x9a, 0x0a, 0x37, 0x00, 0x02,
    0x02, 0x98, 0xd4, 0x25, 0xce, 0x67, 0x0a, 0x37, 0x00, 0x01,
};
// A real Ethernet+IPv4+ICMP frame from the same exchange, for EthHeader.
const ip_echo_request_frame = [_]u8{
    0xba, 0x89, 0xdd, 0xc5, 0x71, 0x9a, 0x02, 0x98, 0xd4, 0x25, 0xce, 0x67, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x54, 0x1c, 0x75, 0x40, 0x00, 0x40, 0x01, 0x09, 0xc4, 0x0a, 0x37, 0x00, 0x01, 0x0a, 0x37,
    0x00, 0x02, 0x08, 0x00, 0x99, 0xc5, 0xa0, 0x5b, 0x00, 0x01, 0x42, 0xe0, 0x6d, 0x6a, 0x00, 0x00,
    0x00, 0x00, 0x42, 0xc0, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
    0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
    0x36, 0x37,
};

test "golden: real capture — EthHeader.parse on a real ARP request frame" {
    const eth = EthHeader.parse(&arp_request_frame).?;
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, &eth.dst);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x98, 0xd4, 0x25, 0xce, 0x67 }, &eth.src);
    try testing.expectEqual(eth_p.arp, eth.ethertype);
}

test "golden: real capture — EthHeader.parse on a real IPv4 frame" {
    const eth = EthHeader.parse(&ip_echo_request_frame).?;
    try testing.expectEqualSlices(u8, &.{ 0xba, 0x89, 0xdd, 0xc5, 0x71, 0x9a }, &eth.dst);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x98, 0xd4, 0x25, 0xce, 0x67 }, &eth.src);
    try testing.expectEqual(eth_p.ip, eth.ethertype);
}

test "golden: real capture — arp.parseReply on a real who-has/is-at exchange" {
    // The request is not a reply — a real one, not a synthesized one.
    try testing.expectEqual(@as(?arp.Reply, null), arp.parseReply(&arp_request_frame));

    const got = arp.parseReply(&arp_reply_frame).?;
    try testing.expect(got.ip.eql(.{ .v4 = .{ 10, 55, 0, 2 } }));
    try testing.expectEqualSlices(u8, &.{ 0xba, 0x89, 0xdd, 0xc5, 0x71, 0x9a }, &got.mac);
}

test "kernel ARP: the request the kernel answered is the one buildRequest builds; its reply parses" {
    // `tools/interop.zig` (`unshare -rn zig build interop-rawsock --
    // --capture`) sent `arp.buildRequest` through this module's socket on a
    // veth pair and recv'd the Linux kernel's answer: the request is
    // anchored by the kernel having answered it, the reply is the kernel's
    // own bytes. Offline, no privileges.
    const k = @import("testdata/kernel_arp.zig");
    var req: [arp.request_len]u8 = undefined;
    _ = try std.fmt.hexToBytes(&req, k.request);
    try testing.expectEqualSlices(u8, &req, &arp.buildRequest(k.mac_a, k.ip_a, k.ip_b));

    var reply: [k.reply.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&reply, k.reply);
    const eth = EthHeader.parse(&reply).?;
    try testing.expectEqualSlices(u8, &k.mac_a, &eth.dst);
    try testing.expectEqualSlices(u8, &k.mac_b, &eth.src);
    const r = arp.parseReply(&reply).?;
    try testing.expectEqualSlices(u8, &k.ip_b, &r.ip.v4);
    try testing.expectEqualSlices(u8, &k.mac_b, &r.mac);
}

test "golden: real-capture fixture count + size canary — 3 real veth-pair captures" {
    try testing.expectEqual(@as(usize, 42), arp_request_frame.len);
    try testing.expectEqual(@as(usize, 42), arp_reply_frame.len);
    try testing.expectEqual(@as(usize, 98), ip_echo_request_frame.len);
}

// ── fuzz: frame-off-the-wire parsers, never panic ──────────────────────────
//
// `EthHeader.parse`, `parseHwaddr` and `arp.parseReply` are the three pure
// parsers in this module that touch bytes an attacker on the local segment
// controls directly — a captured frame's link-layer header, operator/config
// input for a MAC address, and an ARP reply body (classic ARP-spoofing
// territory). None require a socket, so the harness drives them offline.

/// The two real captured frames this module already anchors its golden tests
/// to, plus the shapes around `eth_hdr_len`.
const eth_seeds = [_][]const u8{
    testkit.fuzz.seed(&ip_echo_request_frame), // 98 octets, a real capture
    testkit.fuzz.seed(&arp_reply_frame), // 42 octets, the same exchange
    testkit.fuzz.seed(ip_echo_request_frame[0..eth_hdr_len]), // exactly the header
    testkit.fuzz.seed(ip_echo_request_frame[0 .. eth_hdr_len - 1]), // one octet short
    testkit.fuzz.seed(""), // the input this target used to run for ever
};

const fz = @import("fuzz_test.zig");
const EthMark = fz.Marker(enum { rejected, parsed });
const HwMark = fz.Marker(enum { rejected, parsed });
const ArpMark = fz.Marker(enum { rejected, parsed });

test "fuzz: EthHeader.parse never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzEthHeaderParseSmith, .{ .corpus = &eth_seeds });
}

test "fuzz driver: RAWSOCK_FUZZ (ethernet header)" {
    try fz.fuzz_driver.run(fuzzEthHeaderParse, .{ .prefix = "RAWSOCK_FUZZ", .name = "rawsock-eth" });
}

test "fuzz harness: ethernet header, 300 seeds, reaches every outcome" {
    try EthMark.reach(fuzzEthHeaderParse, "rawsock-eth", 300);
}

fn fuzzEthHeaderParseSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzEthHeaderParse, smith, script[0..n]);
}

fn fuzzEthHeaderParse(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [256]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length: the
    // latter drew `len == 0` on every input this target ever ran outside
    // `--fuzz` (a ranged draw needs eight octets and `bytes` had eaten them),
    // so `parse` returned null off its `frame.len < 14` check every round.
    const len: usize = fz.drawInput(S, smith, &buf, &eth_seeds);
    if (EthHeader.parse(buf[0..len])) |h| {
        var out: [eth_hdr_len]u8 = undefined;
        h.write(&out);
        EthMark.mark(.parsed);
    } else EthMark.mark(.rejected);
}

test "corpus: the Ethernet seeds reach the parser, and the counts are pinned" {
    var nonempty: usize = 0;
    var parsed: usize = 0;
    // The round trip is the number an empty replay cannot produce: a parsed
    // header must rewrite to the same fourteen octets it came from.
    var rewrote: usize = 0;
    for (eth_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const h = EthHeader.parse(buf[0..len]) orelse continue;
        parsed += 1;
        var out: [eth_hdr_len]u8 = undefined;
        h.write(&out);
        if (std.mem.eql(u8, &out, buf[0..eth_hdr_len])) rewrote += 1;
    }
    try testing.expectEqual(eth_seeds.len - 1, nonempty); // all but the empty seed
    try testing.expectEqual(@as(usize, 3), parsed);
    try testing.expectEqual(@as(usize, 3), rewrote);
}

/// ⛔ The measurement: this target's FIRST draw was `smith.value(bool)`, and it
/// had no corpus — so the input was already exhausted and the draw returned
/// FALSE on every round the ordinary lane ever ran. Only the `else` arm ran,
/// the "structurally-correct skeleton" the comment below is about; and inside
/// it every `smith.index` was 0 too, so the text built was always the same
/// `"00:00:00:00:00:00"`. The raw-bytes arm — the length/separator gate — had
/// never executed at all, and the skeleton arm produced exactly one string.
///
/// The byte draw now comes first and the shape choices are read out of it
/// through `testkit.fuzz.Cursor`, so a seed is a script anyone can read.
const hwaddr_seeds = [_][]const u8{
    // Mode `raw`: the drawn octets go straight to `parseHwaddr`.
    hwSeed("aa:bb:cc:dd:ee:ff", 1),
    hwSeed("AA-BB-CC-DD-EE-FF", 1),
    hwSeed("aa:bb:cc:dd:ee:f", 1), // one octet short of `hwaddr_text_len`
    hwSeed("aa:bb:cc:dd:ee:fff", 1), // one too long
    hwSeed("aa:bb:cc:dd:ee.ff", 1), // a separator that is neither ':' nor '-'
    hwSeed("aa:bb:cc:dd:ee:fg", 1), // 'g' is not a hex digit
    hwSeed("", 1),
    // Mode `skeleton`: the octets are indices into `hex_digits`, twelve of
    // them, and the first picks the separator. `x`/`y`/`z`/space sit at
    // indices 22..25 and are the deliberately-invalid digits.
    hwSeed(&[_]u8{0} ++ [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 }, 0),
    hwSeed(&[_]u8{1} ++ [_]u8{ 16, 17, 18, 19, 20, 21, 16, 17, 18, 19, 20, 21 }, 0), // '-', uppercase
    hwSeed(&[_]u8{0} ++ [_]u8{ 22, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 }, 0), // a leading 'x'
    hwSeed(&[_]u8{0} ++ [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 25 }, 0), // a trailing space
    hwSeed("", 0), // the empty script: separator ':' and all-zero digits
};

/// The script, then the `u64` word the mode knob after the byte draw reads
/// (`1` = raw, `0` = skeleton). ⛔ Without that word the knob is dead on a
/// corpus replay and every seed would take the same arm.
fn hwSeed(comptime script: []const u8, comptime mode: u64) []const u8 {
    return &struct {
        const bytes = std.mem.toBytes(std.mem.nativeToLittle(u32, script.len)) ++ script[0..script.len].* ++
            std.mem.toBytes(std.mem.nativeToLittle(u64, mode));
    }.bytes;
}

const hw_hex_digits = "0123456789abcdefABCDEFxyz "; // last four: deliberately invalid

test "fuzz: parseHwaddr never panics on arbitrary text" {
    try testing.fuzz({}, fuzzParseHwaddrSmith, .{ .corpus = &hwaddr_seeds });
}

test "fuzz driver: RAWSOCK_FUZZ (hwaddr)" {
    try fz.fuzz_driver.run(fuzzParseHwaddr, .{ .prefix = "RAWSOCK_FUZZ", .name = "rawsock-hwaddr" });
}

test "fuzz harness: hwaddr, 300 seeds, reaches every outcome" {
    try HwMark.reach(fuzzParseHwaddr, "rawsock-hwaddr", 300);
}

fn fuzzParseHwaddrSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzParseHwaddr, smith, script[0..n]);
}

fn fuzzParseHwaddr(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // ⚠ The byte draw is FIRST. See `hwaddr_seeds`.
    var buf: [64]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &hwaddr_seeds);
    // Two shapes: the drawn octets verbatim (exercises the length/separator
    // gate), and a structurally-correct "xx:xx:xx:xx:xx:xx" skeleton whose hex
    // digits, separator and case come from the same octets — the only way to
    // reach the per-octet `charToDigit` calls instead of bailing out at the
    // length or separator check on the first try.
    if (smith.value(bool)) {
        if (parseHwaddr(buf[0..len]) != null) HwMark.mark(.parsed) else HwMark.mark(.rejected);
    } else {
        var cur: testkit.fuzz.Cursor = .{ .bytes = buf[0..len] };
        const sep: u8 = if (cur.byte() & 1 == 0) ':' else '-';
        var text: [hwaddr_text_len]u8 = undefined;
        for (0..hwaddr_len) |i| {
            text[i * 3] = hw_hex_digits[cur.byte() % hw_hex_digits.len];
            text[i * 3 + 1] = hw_hex_digits[cur.byte() % hw_hex_digits.len];
            if (i != hwaddr_len - 1) text[i * 3 + 2] = sep;
        }
        if (parseHwaddr(&text) != null) HwMark.mark(.parsed) else HwMark.mark(.rejected);
    }
}

test "corpus: the hwaddr seeds drive both shapes, and the counts are pinned" {
    var raw_arm: usize = 0;
    var skeleton_arm: usize = 0;
    var accepted: usize = 0;
    // ⛔ The number the collapsed draw could not produce: DISTINCT addresses
    // parsed. Both arms used to build the same `"00:00:00:00:00:00"`, so this
    // was 1 at best; and the raw arm never ran at all.
    var seen: [8][hwaddr_len]u8 = undefined;
    var distinct: usize = 0;
    for (hwaddr_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [64]u8 = undefined;
        const len: usize = smith.slice(&buf);
        var got: ?[hwaddr_len]u8 = null;
        if (smith.value(bool)) {
            raw_arm += 1;
            got = parseHwaddr(buf[0..len]);
        } else {
            skeleton_arm += 1;
            var cur: testkit.fuzz.Cursor = .{ .bytes = buf[0..len] };
            const sep: u8 = if (cur.byte() & 1 == 0) ':' else '-';
            var text: [hwaddr_text_len]u8 = undefined;
            for (0..hwaddr_len) |i| {
                text[i * 3] = hw_hex_digits[cur.byte() % hw_hex_digits.len];
                text[i * 3 + 1] = hw_hex_digits[cur.byte() % hw_hex_digits.len];
                if (i != hwaddr_len - 1) text[i * 3 + 2] = sep;
            }
            got = parseHwaddr(&text);
        }
        const mac = got orelse continue;
        accepted += 1;
        var already = false;
        for (seen[0..distinct]) |prev| {
            if (std.mem.eql(u8, &prev, &mac)) already = true;
        }
        if (!already) {
            seen[distinct] = mac;
            distinct += 1;
        }
    }
    try testing.expectEqual(@as(usize, 7), raw_arm);
    try testing.expectEqual(@as(usize, 5), skeleton_arm);
    try testing.expectEqual(@as(usize, 5), accepted);
    try testing.expectEqual(@as(usize, 4), distinct);
}

/// ⛔ Same measurement as `fuzzParseHwaddr`, and worse: the FIRST draw was
/// `smith.value(bool)`, false on every input, so only the raw-bytes arm ran
/// and its own length draw was 0 — `arp.parseReply("")` every round. The
/// `else` arm, which starts from a REAL ARP reply and mutates it so the sender
/// IP/MAC extraction actually runs, had never executed once.
///
/// Script layout for the mutate arm: `[0]` mutation count (`b % 7`), then per
/// mutation a position octet and a replacement octet.
const arp_seeds = [_][]const u8{
    arpSeed(&arp_reply_frame, 1), // mode raw: the real captured reply
    arpSeed(arp_reply_frame[0..21], 1), // truncated before `oper`
    arpSeed(&[_]u8{ 0xff, 0xff }, 1), // far too short for the ethertype gate
    arpSeed("", 1),
    arpSeed(&[_]u8{0}, 0), // mode mutate: no mutations, the pristine reply
    arpSeed(&[_]u8{ 1, 12, 0x08 }, 0), // one octet inside the ethertype
    arpSeed(&[_]u8{ 1, 21, 0x01 }, 0), // `oper` back to request
    arpSeed(&[_]u8{ 6, 22, 0x11, 28, 0x22, 30, 0x33, 32, 0x44, 38, 0x55, 41, 0x66 }, 0), // sender IP/MAC
    arpSeed("", 0), // the empty script: zero mutations
};

fn arpSeed(comptime script: []const u8, comptime mode: u64) []const u8 {
    return &struct {
        const bytes = std.mem.toBytes(std.mem.nativeToLittle(u32, script.len)) ++ script[0..script.len].* ++
            std.mem.toBytes(std.mem.nativeToLittle(u64, mode));
    }.bytes;
}

test "fuzz: arp.parseReply never panics on arbitrary or structurally ARP-shaped frames" {
    try testing.fuzz({}, fuzzArpParseReplySmith, .{ .corpus = &arp_seeds });
}

test "fuzz driver: RAWSOCK_FUZZ (arp reply)" {
    try fz.fuzz_driver.run(fuzzArpParseReply, .{ .prefix = "RAWSOCK_FUZZ", .name = "rawsock-arp" });
}

test "fuzz harness: arp reply, 300 seeds, reaches every outcome" {
    try ArpMark.reach(fuzzArpParseReply, "rawsock-arp", 300);
}

fn fuzzArpParseReplySmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzArpParseReply, smith, script[0..n]);
}

fn fuzzArpParseReply(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // ⚠ The byte draw is FIRST. See `arp_seeds`.
    var buf: [128]u8 = undefined;
    const len: usize = fz.drawInput(S, smith, &buf, &arp_seeds);

    // Two shapes: the drawn octets verbatim (the length/ethertype gate), and a
    // real ARP reply frame with octets from the same draw written over it —
    // gets past the ethertype/oper checks so the sender IP/MAC extraction
    // actually runs on hostile data.
    if (smith.value(bool)) {
        if (arp.parseReply(buf[0..len]) != null) ArpMark.mark(.parsed) else ArpMark.mark(.rejected);
    } else {
        var reply = arp.buildRequest(
            .{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff },
            .{ 192, 0, 2, 1 },
            .{ 192, 0, 2, 2 },
        );
        std.mem.writeInt(u16, reply[20..22], 0x0002, .big); // oper = reply
        var cur: testkit.fuzz.Cursor = .{ .bytes = buf[0..len] };
        const n_mutations = cur.ranged(0, 6);
        var i: u32 = 0;
        while (i < n_mutations) : (i += 1) {
            const pos = cur.ranged(0, @intCast(reply.len - 1));
            reply[pos] = cur.byte();
        }
        if (arp.parseReply(&reply) != null) ArpMark.mark(.parsed) else ArpMark.mark(.rejected);
    }
}

test "corpus: the ARP seeds drive both shapes, and the counts are pinned" {
    var raw_arm: usize = 0;
    var mutate_arm: usize = 0;
    var mutations: usize = 0;
    var parsed: usize = 0;
    for (arp_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [128]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (smith.value(bool)) {
            raw_arm += 1;
            if (arp.parseReply(buf[0..len]) != null) parsed += 1;
        } else {
            mutate_arm += 1;
            var reply = arp.buildRequest(
                .{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff },
                .{ 192, 0, 2, 1 },
                .{ 192, 0, 2, 2 },
            );
            std.mem.writeInt(u16, reply[20..22], 0x0002, .big);
            var cur: testkit.fuzz.Cursor = .{ .bytes = buf[0..len] };
            const n = cur.ranged(0, 6);
            mutations += n;
            var i: u32 = 0;
            while (i < n) : (i += 1) {
                const pos = cur.ranged(0, @intCast(reply.len - 1));
                reply[pos] = cur.byte();
            }
            if (arp.parseReply(&reply) != null) parsed += 1;
        }
    }
    // ⛔ `mutate_arm` and `mutations` were both **0** for every input this
    // target had ever run, and `parsed` was 0 too — `parseReply("")` was the
    // only call it ever made.
    try testing.expectEqual(@as(usize, 4), raw_arm);
    try testing.expectEqual(@as(usize, 5), mutate_arm);
    try testing.expectEqual(@as(usize, 8), mutations);
    try testing.expectEqual(@as(usize, 5), parsed);
}

// ── tests: socket path (gated on CAP_NET_RAW / a netns) ───────────────────────
//
// These need CAP_NET_RAW. Run them under an unprivileged network namespace:
//
//     unshare -rn zig build test-rawsock
//
// Without the capability, `Socket.open` returns error.AccessDenied and the
// test returns error.SkipZigTest — the repo's env-gated pattern. Even with the
// capability, if the environment cannot loop a frame back (e.g. `lo` cannot be
// brought up) the round-trip test skips rather than fails.

// A locally-administered experimental EtherType, unlikely to collide with real
// traffic on the loopback path.
const test_ethertype: u16 = 0x88b5; // ETH_P_802_EX1

/// Best-effort `ip link set lo up` via SIOCSIFFLAGS (needs CAP_NET_ADMIN, which
/// a `unshare -rn` root namespace has). Errors are ignored — the caller treats
/// a non-looping environment as "skip".
fn bringLoopbackUp() void {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var req: ifreq = .{};
    @memcpy(req.name[0..2], "lo");
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req))) != .SUCCESS) return;
    var flags = std.mem.readInt(u16, req.un[0..2], .little);
    flags |= 0x1; // IFF_UP
    std.mem.writeInt(u16, req.un[0..2], flags, .little);
    _ = linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&req));
}

// `IFF_PROMISC` (`if.h`, readable via `SIOCGIFFLAGS`) is measured (F12 m33,
// `A1/rawsock.md`) to be the WRONG observable for a `PACKET_MR_PROMISC`
// membership: `SIOCGIFFLAGS`/`dev_get_flags()` derives that bit from
// `dev->gflags`, which only an explicit `RTM_SETLINK` (`ip link set promisc
// on`) request sets — a `PACKET_ADD_MEMBERSHIP` membership never touches it,
// on any kernel, in any namespace, privileged or not. `ifacePromiscuity`
// below reads the field that actually moves.

/// Read the kernel's own promiscuity refcount for `ifindex`
/// (`RTM_GETLINK`'s `IFLA_PROMISCUITY` attribute, i.e. `dev->promiscuity` —
/// what `ip -d link show <if>`'s `promiscuity N` line prints, and what
/// `PACKET_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP` with `PACKET_MR_PROMISC`
/// actually increments/decrements). `null` on any netlink failure. No
/// capability needed — `RTM_GETLINK` is a read. Test-only: it exists to
/// make `setPromisc`'s real effect observable (F12 m33), which `Socket`'s
/// own API has no need to expose.
fn ifacePromiscuity(ifindex: i32) ?u32 {
    const rc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, linux.NETLINK.ROUTE);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);

    const Req = extern struct {
        hdr: linux.nlmsghdr,
        ifi: linux.ifinfomsg,
    };
    var req: Req = .{
        .hdr = .{
            .len = @sizeOf(Req),
            .type = .RTM_GETLINK,
            .flags = linux.NLM_F_REQUEST,
            .seq = 1,
            .pid = 0,
        },
        .ifi = .{ .family = linux.AF.UNSPEC, .type = 0, .index = ifindex, .flags = 0, .change = 0 },
    };
    if (linux.errno(linux.sendto(fd, @ptrCast(&req), @sizeOf(Req), 0, null, 0)) != .SUCCESS) return null;

    var buf: [4096]u8 = undefined;
    const n = linux.recvfrom(fd, &buf, buf.len, 0, null, null);
    if (linux.errno(n) != .SUCCESS) return null;
    const len: usize = @intCast(n);
    if (len < @sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg)) return null;

    var hdr: linux.nlmsghdr = undefined;
    @memcpy(std.mem.asBytes(&hdr), buf[0..@sizeOf(linux.nlmsghdr)]);
    if (hdr.type == .ERROR) return null; // e.g. no such ifindex

    // Walk the `rtattr` list that follows the fixed `ifinfomsg`, looking for
    // IFLA_PROMISCUITY (a plain u32 payload). RTA_ALIGN is 4-byte, same as
    // NLMSG_ALIGN.
    var off: usize = @sizeOf(linux.nlmsghdr) + @sizeOf(linux.ifinfomsg);
    while (off + @sizeOf(linux.rtattr) <= len) {
        var attr: linux.rtattr = undefined;
        @memcpy(std.mem.asBytes(&attr), buf[off..][0..@sizeOf(linux.rtattr)]);
        const attr_len: usize = attr.len;
        if (attr_len < @sizeOf(linux.rtattr) or off + attr_len > len) break;
        if (attr.type.link == .PROMISCUITY) {
            const val_off = off + @sizeOf(linux.rtattr);
            if (val_off + 4 <= len) return std.mem.readInt(u32, buf[val_off..][0..4], .little);
            return null;
        }
        off += std.mem.alignForward(usize, attr_len, 4);
    }
    return null;
}

/// `Socket.recv`, bounded by an independent wall-clock deadline instead of
/// trusting the caller's own `recv_timeout_ms` setup — a test-only safety
/// net. `Socket.open`'s `SO_RCVTIMEO` guard (F13) is what normally turns a
/// quiet socket's blocking `recv` into `error.WouldBlock`; with that guard
/// broken (F12 m25 removes it outright) `recv` blocks forever, which would
/// hang the whole test binary rather than fail one test. The real receive
/// runs on a detached thread; THIS function's own deadline doesn't depend
/// on the very timeout it exists to hold accountable. A watchdog timeout
/// reports `error.RecvFailed` — every call site below already treats a
/// non-WouldBlock/Interrupted `RecvError` as a hard test failure, so this
/// makes a broken guard fail loudly instead of wedging the gate. See
/// `A1/rawsock.md` F12.
fn recvWatchdog(sock: Socket, buf: []u8, deadline_ms: u64) RecvError!Frame {
    const Watch = struct {
        sock: Socket,
        buf: []u8,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        result: RecvError!Frame = undefined,
        fn run(self: *@This()) void {
            self.result = self.sock.recv(self.buf);
            self.done.store(true, .release);
        }
    };
    var w = Watch{ .sock = sock, .buf = buf };
    const th = std.Thread.spawn(.{}, Watch.run, .{&w}) catch return sock.recv(buf);
    th.detach();
    var waited_ms: u64 = 0;
    while (!w.done.load(.acquire) and waited_ms < deadline_ms) : (waited_ms += 20) {
        _ = linux.nanosleep(&.{ .sec = 0, .nsec = 20_000_000 }, null);
    }
    if (!w.done.load(.acquire)) return error.RecvFailed; // the watchdog itself ran out, not the syscall
    return w.result;
}

test "ipv4Addr / ipv4Netmask: real ioctl on `lo` (unprivileged — no CAP_NET_RAW needed)" {
    // Unlike the Socket.open tests below, ipv4Addr/ipv4Netmask (like hwaddr
    // and ifaceName) only need a throwaway AF_INET/SOCK_DGRAM socket for the
    // ioctl, so this runs unconditionally rather than SkipZigTest-ing on a
    // missing capability. `lo` is 127.0.0.1/8 once up — the host's default
    // netns already has it up, but a fresh netns (`unshare -rn`) starts `lo`
    // DOWN and *without* that address (measured: SIOCGIFADDR fails until
    // `ip link set lo up`, which is also why the loopback round-trip test
    // below calls the same helper) — Linux autoconfigures 127.0.0.1/8 only
    // once the link comes up.
    bringLoopbackUp(); // best-effort; needs CAP_NET_ADMIN, which `unshare -rn` grants

    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(.SUCCESS, linux.errno(rc));
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);

    const lo = try ifaceByName("lo");
    const addr = ipv4Addr(fd, lo) catch |e| switch (e) {
        // Only reachable in an unprivileged fresh netns, where `lo` can
        // never be brought up (no CAP_NET_ADMIN) and so never gets an
        // address — an environment limitation, not a missing feature.
        error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    try testing.expectEqual([_]u8{ 127, 0, 0, 1 }, addr);
    try testing.expectEqual([_]u8{ 255, 0, 0, 0 }, try ipv4Netmask(fd, lo));
}

test "capture socket: open + setFilter + setPromisc (needs CAP_NET_RAW)" {
    var sock = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 200 }) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest, // no CAP_NET_RAW
        error.NoSuchInterface => return error.SkipZigTest, // no `lo` (unusual)
        else => return e,
    };
    defer sock.close();

    const lo = try ifaceByName("lo");
    try sock.setFilter(&etherTypeFilter(test_ethertype));
    try sock.setPromisc(lo, true);
    try sock.setPromisc(lo, false);
}

test "F12: setFilter rejects an empty BPF program instead of attaching it (m20, needs CAP_NET_RAW)" {
    // m20 deletes `prog.len == 0 or prog.len > maxInt(u16)` from
    // `attachFilter`. Nothing in the suite ever called `setFilter` with an
    // empty program, so the bound was never exercised in either lane.
    var sock = Socket.open(test_ethertype, .{ .iface = "lo" }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer sock.close();
    try testing.expectError(error.InvalidFilter, sock.setFilter(&[_]BpfInsn{}));
    try sock.setFilter(&etherTypeFilter(test_ethertype)); // positive control: a real program still attaches
}

test "F12 m33: setPromisc(false) actually drops PACKET_MR_PROMISC membership, where this environment can observe it" {
    // `rstest0` is a real `dummy` netdevice — not `lo` — created and brought
    // up by `scripts/vm/run.sh`'s rawsock `guest_setup`, present only under
    // the VM lane (real root, no namespace). Every other lane (bare host,
    // `unshare -rn`) has no `rstest0`, so this falls back to `lo` there,
    // matching every other test in this file.
    var iface_name: []const u8 = "rstest0";
    const idx = ifaceByName(iface_name) catch idx: {
        iface_name = "lo";
        bringLoopbackUp();
        break :idx ifaceByName("lo") catch return error.SkipZigTest;
    };

    var sock = Socket.open(test_ethertype, .{ .iface = iface_name }) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest, // no CAP_NET_RAW
        error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer sock.close();

    const before = ifacePromiscuity(idx) orelse return error.SkipZigTest;

    try sock.setPromisc(idx, true);
    const after_add = ifacePromiscuity(idx) orelse return error.SkipZigTest;

    if (after_add == before) {
        // `setPromisc(idx, true)` returned success (no error above), but the
        // kernel's own promiscuity refcount (`IFLA_PROMISCUITY`) never
        // moved — this environment does not surface a `PACKET_MR_PROMISC`
        // membership at all (unlike `IFF_PROMISC`/`SIOCGIFFLAGS`, which by
        // kernel design — `dev_get_flags()` substitutes `dev->gflags`, set
        // only by an explicit `RTM_SETLINK` request — NEVER reflects this
        // membership on any kernel, in any namespace; measured directly,
        // `A1/rawsock.md` F12 m33 2026-09-16: `IFLA_PROMISCUITY` moved to 1
        // in the exact window `IFF_PROMISC` stayed 0).
        //
        // Detected live, at runtime, not by UID/capability/namespace type:
        // if the "on" half has no observable effect here, the "off" half
        // (what m33 actually breaks — issuing ADD when it should issue
        // DROP) is indistinguishable from a no-op either, so asserting on
        // it would be a fabricated PASS, not a measurement. Honest skip.
        try sock.setPromisc(idx, false); // still exercised, just not asserted
        return error.SkipZigTest;
    }

    // This environment DOES surface it — the real F12 m33 measurement.
    try testing.expectEqual(@as(u32, 0), before); // clean baseline
    try testing.expectEqual(before + 1, after_add); // ADD incremented it
    try sock.setPromisc(idx, false);
    const after_drop = ifacePromiscuity(idx) orelse return error.SkipZigTest;
    // m33 replaces the DROP_MEMBERSHIP branch with another ADD_MEMBERSHIP —
    // under the mutant this counts up to 2 instead of back down to 0.
    try testing.expectEqual(before, after_drop);
}

test "F12: openInject's interface bind is not load-bearing for send() (m35 — equivalent mutation, documented not tested)" {
    // Measured directly: `send()`/`sendRaw()` specify `ifindex` explicitly
    // in the `sockaddr_ll` passed to every `sendto(2)` call, and Linux
    // honors that per-call destination regardless of whether the socket
    // was ever `bind`-ed. A hand-built AF_PACKET DGRAM socket with NO bind
    // at all (exactly what m35 leaves `openInject` producing) sends
    // successfully here — the same outcome the real `openInject` (which
    // does call `bindPacket`) produces. m35 is a genuine equivalent
    // mutant, matching the audit's own original assessment; this test
    // pins the measurement instead of leaving it as an unverified claim.
    // See `A1/rawsock.md` F12.
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    const rc = linux.socket(linux.AF.PACKET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest; // no CAP_NET_RAW
    var unbound = Socket{ .fd = @intCast(rc) };
    defer unbound.close();
    const dst = [_]u8{ 0x02, 0, 0, 0, 0, 0x01 };
    unbound.send(lo, dst, test_ethertype, "m35-unbound-send-still-works") catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
}

test "loopback round-trip: inject a frame, capture it back (needs CAP_NET_RAW + netns)" {
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    // Bring `lo` up *before* binding the capture: a socket bound to a down
    // interface reports the pending ENETDOWN on its first recv.
    bringLoopbackUp(); // best-effort; a still-down `lo` just means we skip below

    var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();

    var inj = Socket.openInject(lo) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer inj.close();

    const payload = "rawsock-loopback-selftest";
    const dst = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    inj.send(lo, dst, test_ethertype, payload) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };

    // The capture sees both the outgoing copy and (once looped) the inbound
    // one; scan a handful of frames for our payload.
    var buf: [2048]u8 = undefined;
    var tries: usize = 0;
    while (tries < 8) : (tries += 1) {
        const frame = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
            // No loopback traffic in this environment — env-limited, not a bug.
            error.WouldBlock, error.Interrupted => return error.SkipZigTest,
            else => return e,
        };
        const eth = EthHeader.parse(frame.bytes) orelse continue;
        if (eth.ethertype != test_ethertype) continue;
        if (std.mem.find(u8, frame.bytes[eth_hdr_len..], payload) != null) {
            try testing.expectEqual(lo, frame.ifindex);
            return; // observed our own frame — success
        }
    }
    return error.SkipZigTest; // couldn't observe it within the window
}

test "F12: loopback capability is proven independently of open()'s bind and send()'s wire encoding, so a broken one FAILS instead of SKIPPING (m26/m27/m31, needs CAP_NET_RAW + netns)" {
    // The "loopback round-trip" test above (and F10/F4's) already prove the
    // mechanism works on an unmutated tree, but their own "didn't see it"
    // branch is `return error.SkipZigTest` — meant for a genuinely
    // loop-incapable environment, not for a broken module. m26 (`open`
    // never binds the capture socket), m27 (`bindPacket` always binds
    // protocol 0), and m31 (`bindPacket`'s protocol byte order corrupted)
    // each make the capture socket receive nothing at all — and the
    // existing tests' own SkipZigTest fallback quietly absorbs exactly
    // that outcome as "environment can't loop back", leaving the gate
    // green while coverage silently drops. See A1/rawsock.md F12.
    //
    // Phase 1 below establishes "this netns CAN loop a frame back" through
    // a path independent of `Socket.open`/`bindPacket`/`Socket.send`
    // (hand-inlined socket+bind, `Socket.sendRaw` + `Socket.recv` only —
    // neither touched by any of the three mutations). Phase 2 repeats the
    // same round trip through the public API; once phase 1 has already
    // proven the environment works, a miss in phase 2 is the module's own
    // fault and MUST fail, not skip.
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();

    // ── Phase 1: environment control ──
    const probe_proto = std.mem.nativeToBig(u16, eth_p.all);
    const probe_rc = linux.socket(linux.AF.PACKET, linux.SOCK.RAW | linux.SOCK.CLOEXEC, probe_proto);
    if (linux.errno(probe_rc) != .SUCCESS) return error.SkipZigTest; // no CAP_NET_RAW
    var probe = Socket{ .fd = @intCast(probe_rc) };
    defer probe.close();
    setRcvTimeout(probe.fd, 300) catch return error.SkipZigTest;
    var probe_sll = linux.sockaddr.ll{
        .protocol = probe_proto,
        .ifindex = lo,
        .hatype = 0,
        .pkttype = 0,
        .halen = 0,
        .addr = @splat(0),
    };
    if (linux.errno(linux.bind(probe.fd, @ptrCast(&probe_sll), @sizeOf(linux.sockaddr.ll))) != .SUCCESS)
        return error.SkipZigTest;

    const probe_marker = "rawsock-f12-env-control";
    var probe_frame: [eth_hdr_len + probe_marker.len]u8 = undefined;
    probe_frame[0..6].* = [_]u8{ 0x02, 0, 0, 0, 0, 0x01 };
    probe_frame[6..12].* = [_]u8{ 0x02, 0, 0, 0, 0, 0x02 };
    std.mem.writeInt(u16, probe_frame[12..14], test_ethertype, .big);
    @memcpy(probe_frame[eth_hdr_len..], probe_marker);
    probe.sendRaw(lo, &probe_frame) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    var env_ok = false;
    {
        var pbuf: [256]u8 = undefined;
        var i: usize = 0;
        while (i < 8) : (i += 1) {
            const frame = probe.recv(&pbuf) catch break;
            if (std.mem.find(u8, frame.bytes, probe_marker) != null) {
                env_ok = true;
                break;
            }
        }
    }
    if (!env_ok) return error.SkipZigTest; // this netns genuinely can't loop a frame back

    // ── Phase 2: same round trip, public API, must NOT skip on a miss ──
    var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    var inj = Socket.openInject(lo) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer inj.close();
    const marker = "rawsock-f12-seam-check";
    const dst = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    inj.send(lo, dst, test_ethertype, marker) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    var found = false;
    var buf: [2048]u8 = undefined;
    var tries: usize = 0;
    while (tries < 8) : (tries += 1) {
        const frame = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
            error.WouldBlock, error.Interrupted => break,
            else => return e,
        };
        const eth = EthHeader.parse(frame.bytes) orelse continue;
        if (eth.ethertype != test_ethertype) continue;
        if (std.mem.find(u8, frame.bytes[eth_hdr_len..], marker) != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "F12: send() writes the requested destination MAC into the outgoing frame (m30 — equivalent mutation, documented not tested)" {
    // m30 sets `.halen = 0` in `send`'s sockaddr_ll while `.addr` still
    // carries the caller's `dst_hwaddr` bytes. Measured directly (not
    // assumed): on this kernel, over `lo`, a captured frame's destination
    // is byte-identical whether `send` reports `halen = 6` or `halen = 0`
    // — the kernel evidently uses `sll_addr` regardless of the length it
    // was told, at least for this device/family combination. This test
    // originally hypothesized a real difference (loopback's `eth_header`
    // falling back to an all-zero destination when `sll_addr` is treated
    // as absent); that hypothesis did not hold up against `mutate.py`
    // (m30 still SURVIVED after this test was added). Confirms the
    // original audit's own "equivalent mutant" classification
    // (`probe cooseddst`) rather than contradicting it. Kept as a pinned
    // measurement, not a claimed kill. See A1/rawsock.md F12.
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    var inj = Socket.openInject(lo) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer inj.close();

    const dst = [_]u8{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 }; // deliberately non-zero
    const marker = "rawsock-f12-halen-check";
    inj.send(lo, dst, test_ethertype, marker) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };

    var buf: [2048]u8 = undefined;
    var tries: usize = 0;
    while (tries < 8) : (tries += 1) {
        const frame = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
            error.WouldBlock, error.Interrupted => return error.SkipZigTest,
            else => return e,
        };
        const eth = EthHeader.parse(frame.bytes) orelse continue;
        if (eth.ethertype != test_ethertype) continue;
        if (std.mem.find(u8, frame.bytes[eth_hdr_len..], marker) != null) {
            try testing.expectEqual(dst, eth.dst);
            return;
        }
    }
    return error.SkipZigTest; // couldn't observe it within the window
}

test "F12: recv_timeout_ms actually bounds a blocking recv() (m25, needs CAP_NET_RAW + netns)" {
    // m25 deletes the whole `setRcvTimeout` guard in `open` (F13's own
    // fix). The socket then blocks in `recv` forever on a quiet interface
    // instead of returning `error.WouldBlock` — which would hang the test
    // binary, not just fail a check (measured: `mutate.py`'s netns lane
    // never returned within a 90s subprocess timeout). `recvWatchdog`
    // (used here and, since this finding, by every other blocking-recv
    // test in this file) keeps that hang from reaching this test itself:
    // it reports `error.RecvFailed` on ITS OWN deadline instead of the
    // real `recv` ever returning. `expectError(WouldBlock, ...)` below
    // fails on exactly that substitute error when the guard is missing —
    // not just a generic "didn't work". See A1/rawsock.md F12.
    bringLoopbackUp();
    var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 200 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    var buf: [128]u8 = undefined;
    try testing.expectError(error.WouldBlock, recvWatchdog(cap, &buf, 2000));
}

test "A1 F10: the pre-bind window now matches nothing (protocol 0), and bindPacket restores delivery atomically (needs CAP_NET_RAW + netns)" {
    // F10: `Socket.open` used to create the socket with the REAL ethertype
    // as its protocol, so the kernel started queuing matching frames from
    // EVERY interface immediately -- before `bindPacket` (further down in
    // `open`) narrowed it to one interface. Reproduced by the audit with a
    // genuinely inbound (PACKET_OTHERHOST) frame from an unrelated second
    // segment landing on a socket bound elsewhere.
    //
    // This test demonstrates the fix's actual mechanism directly, without
    // needing a second interface or a timing race: a socket opened with
    // protocol 0 (what `open` now does whenever `opts.iface` is set, BEFORE
    // `bindPacket` runs) matches NOTHING -- not even a frame whose
    // ethertype this test itself controls, on the SAME interface it will
    // later bind to. Then the SAME socket, after `bindPacket` sets the real
    // protocol atomically with the interface bind, receives normally. If
    // protocol-0-before-bind did not actually block delivery, the first
    // half below would find the frame; it does not.
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();

    // Manually replicates the pre-bind half of `Socket.open`'s NEW code
    // path (protocol 0, no bind yet) -- `open` itself only exposes the
    // combined socket+bind operation, so the intermediate state can't be
    // observed through the public API alone.
    const rc = linux.socket(linux.AF.PACKET, linux.SOCK.RAW | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest; // no CAP_NET_RAW
    const fd: i32 = @intCast(rc);
    var cap = Socket{ .fd = fd };
    defer cap.close();
    setRcvTimeout(fd, 200) catch return error.SkipZigTest;

    var inj = Socket.openInject(lo) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer inj.close();
    const dst = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };

    // Before bind: protocol 0 must match nothing, even our own ethertype
    // on our own interface.
    inj.send(lo, dst, test_ethertype, "f10-before-bind") catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    var buf: [2048]u8 = undefined;
    var leaked_before_bind = false;
    {
        var tries: usize = 0;
        while (tries < 4) : (tries += 1) {
            const frame = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
                error.WouldBlock, error.Interrupted => break,
                else => return e,
            };
            const eth = EthHeader.parse(frame.bytes) orelse continue;
            if (eth.ethertype != test_ethertype) continue;
            if (std.mem.find(u8, frame.bytes[eth_hdr_len..], "f10-before-bind") != null) {
                leaked_before_bind = true;
                break;
            }
        }
    }
    try testing.expect(!leaked_before_bind);

    // The fix's atomic step: interface AND protocol set together, one
    // syscall -- exactly `Socket.open`'s own call when `opts.iface` is set.
    bindPacket(fd, lo, test_ethertype) catch return error.SkipZigTest;

    inj.send(lo, dst, test_ethertype, "f10-after-bind") catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    var seen_after_bind = false;
    var tries: usize = 0;
    while (tries < 8) : (tries += 1) {
        const frame = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
            error.WouldBlock, error.Interrupted => break,
            else => return e,
        };
        const eth = EthHeader.parse(frame.bytes) orelse continue;
        if (eth.ethertype != test_ethertype) continue;
        if (std.mem.find(u8, frame.bytes[eth_hdr_len..], "f10-after-bind") != null) {
            seen_after_bind = true;
            break;
        }
    }
    if (!seen_after_bind) return error.SkipZigTest; // couldn't observe it within the window
}

test "F4: setFilter after open() leaks a frame queued in the window; Options.filter does not (needs CAP_NET_RAW + netns)" {
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();

    const reject_marker = "rawsock-f4-leak-before";
    const control_marker = "rawsock-f4-leak-after";
    const new_api_marker = "rawsock-f4-new-api";
    // `etherTypeFilter(eth_p.arp)` rejects everything except ARP — the
    // capture socket itself is bound to `test_ethertype`, so an injected
    // `test_ethertype` frame already fails this filter unconditionally
    // once it's attached; the only question is whether it was ALREADY
    // queued before that happened.
    const reject_filter = etherTypeFilter(eth_p.arp);

    // ── RED: the pattern this module's own README/example used before F4
    // (open, THEN setFilter) — reproduces the audit's `probe filterrace`
    // deterministically, by program order rather than a timing race. ──
    {
        var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
            error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
            else => return e,
        };
        defer cap.close();
        var inj = Socket.openInject(lo) catch |e| switch (e) {
            error.AccessDenied => return error.SkipZigTest,
            else => return e,
        };
        defer inj.close();
        const dst = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };

        // Sent BEFORE the filter exists: `open` already made the kernel
        // queue matching frames the instant `socket(2)` returned.
        inj.send(lo, dst, test_ethertype, reject_marker) catch |e| switch (e) {
            error.AccessDenied => return error.SkipZigTest,
            else => return e,
        };
        cap.setFilter(&reject_filter) catch |e| switch (e) {
            error.FilterFailed => return error.SkipZigTest, // env can't attach BPF
            else => return e,
        };
        // Sent AFTER the filter is live: the filter's own positive control.
        inj.send(lo, dst, test_ethertype, control_marker) catch |e| switch (e) {
            error.AccessDenied => return error.SkipZigTest,
            else => return e,
        };

        var buf: [256]u8 = undefined;
        var saw_leak = false;
        var saw_control = false;
        var tries: usize = 0;
        while (tries < 12 and !(saw_leak and saw_control)) : (tries += 1) {
            const f = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
                error.WouldBlock, error.Interrupted => break,
                else => return e,
            };
            if (std.mem.find(u8, f.bytes, reject_marker) != null) saw_leak = true;
            if (std.mem.find(u8, f.bytes, control_marker) != null) saw_control = true;
        }
        if (!saw_leak) return error.SkipZigTest; // env didn't reproduce the window this run
        // The point of F4: a frame the filter WOULD reject got through
        // anyway, purely because it arrived before `setFilter` ran.
        try testing.expect(saw_leak);
        // And the positive control (same reject-worthy frame, sent AFTER
        // the filter was live) proves the filter itself works correctly —
        // this isn't "the filter is broken", it's "the filter had a gap".
        try testing.expect(!saw_control);
    }

    // ── GREEN: Options.filter — attached as the very first thing `open`
    // does, before `bind`/anything else. There is no caller-visible window
    // to send into at all: the fd doesn't exist yet while the filter is
    // being attached, so nothing the CALLER does can race it. ──
    {
        var cap = Socket.open(test_ethertype, .{
            .iface = "lo",
            .recv_timeout_ms = 300,
            .filter = &reject_filter,
        }) catch |e| switch (e) {
            error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
            error.FilterSetupFailed => return error.SkipZigTest,
            else => return e,
        };
        defer cap.close();
        var inj = Socket.openInject(lo) catch |e| switch (e) {
            error.AccessDenied => return error.SkipZigTest,
            else => return e,
        };
        defer inj.close();
        const dst = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
        inj.send(lo, dst, test_ethertype, new_api_marker) catch |e| switch (e) {
            error.AccessDenied => return error.SkipZigTest,
            else => return e,
        };

        var buf: [256]u8 = undefined;
        var tries: usize = 0;
        while (tries < 8) : (tries += 1) {
            const f = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
                error.WouldBlock, error.Interrupted => break,
                else => return e,
            };
            // BEFORE F4 (the RED block above) an equivalent frame leaked
            // through every time this environment could reproduce the
            // window at all. With the filter attached at open() time, it
            // must never show up here.
            try testing.expect(std.mem.find(u8, f.bytes, new_api_marker) == null);
        }
    }
}

test "F13 fix: setRcvTimeout surfaces a failed setsockopt instead of discarding it" {
    // fd -1 makes setsockopt fail with EBADF, unconditionally, no privilege
    // needed. Before F13 this call was `fn (...) void` with `_ =` in front
    // of the setsockopt — there was no way to observe this at all; the
    // socket would silently NOT have a timeout and nothing would say so.
    try testing.expectError(error.TimeoutFailed, setRcvTimeout(-1, 200));
}

test "F3 fix: an 802.1Q tag is stripped from bytes (skb_vlan_untag) before this module ever sees it (needs CAP_NET_RAW + netns)" {
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();

    // Bound to `test_ethertype` (the frame's INNER type), NOT `eth_p.all`:
    // an `eth_p.all` socket is delivered via the kernel's early `ptype_all`
    // tap (same mechanism `tcpdump` uses), which runs BEFORE
    // `skb_vlan_untag` — so it would see the tag untouched, same as
    // `tcpdump` in the original audit. A socket bound to a SPECIFIC
    // protocol is delivered via the LATER, protocol-keyed dispatch, which
    // only runs after `skb_vlan_untag` has already rewritten
    // `skb->protocol` to the inner type (that rewrite is the only reason a
    // socket bound to the inner ethertype ever sees a tagged frame's
    // payload at all) — measured first without this distinction: got the
    // untouched 39-byte frame back on an `eth_p.all` socket, confirming
    // the mechanism before fixing the test to match the one the audit
    // actually used (`probe vlanfilter`, a bound socket, not `eth_p.all`).
    var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();

    var send_sock = Socket.open(eth_p.all, .{ .iface = "lo" }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer send_sock.close();

    // Hand-built 802.1Q frame: dst(6) src(6) TPID=0x8100(2) TCI(2)
    // inner-ethertype(2) payload. `sendRaw` transmits it exactly as given —
    // it's the caller's job to have built a valid frame, which is the point
    // here: we need the TAG to actually be on the wire for the kernel to
    // have something to strip.
    const marker = "rawsock-vlan-selftest";
    const tci: u16 = 100; // VID 100, priority/DEI bits 0
    var frame: [eth_hdr_len + 4 + marker.len]u8 = undefined;
    frame[0..6].* = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 }; // dst
    frame[6..12].* = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 }; // src
    std.mem.writeInt(u16, frame[12..14], eth_p.vlan, .big); // TPID 0x8100
    std.mem.writeInt(u16, frame[14..16], tci, .big);
    std.mem.writeInt(u16, frame[16..18], test_ethertype, .big); // inner ethertype
    @memcpy(frame[18..], marker);

    send_sock.sendRaw(lo, &frame) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };

    var buf: [256]u8 = undefined;
    var tries: usize = 0;
    while (tries < 8) : (tries += 1) {
        const f = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
            error.WouldBlock, error.Interrupted => return error.SkipZigTest,
            else => return e,
        };
        if (std.mem.find(u8, f.bytes, marker) == null) continue;
        // BEFORE F3's doc fix this was undocumented; this is the first
        // test that pins it as BEHAVIOR: the tag is gone from `bytes` (4
        // bytes shorter than what was sent) and the ethertype the module
        // reports is the INNER one, not the outer 0x8100 the frame
        // actually carried on the wire.
        try testing.expectEqual(@as(usize, eth_hdr_len + marker.len), f.bytes.len);
        try testing.expectEqual(@as(u16, test_ethertype), f.ethertype);
        // `Frame.vlan_tci` (this fix's new field) is `null` here — see the
        // doc comment on `Frame.vlan_tci` and `parseAuxdataVlan`'s own
        // pure unit test below for why that's a measured environment
        // limit, not an assumption: `PACKET_AUXDATA`'s `TP_STATUS_VLAN_VALID`
        // bit was never observed set for a frame built and injected this
        // way (manual bytes over `lo` in an unprivileged netns, no real
        // NIC) on this kernel, even though the tag visibly WAS stripped.
        try testing.expectEqual(@as(?u16, null), f.vlan_tci);
        return;
    }
    return error.SkipZigTest;
}

test "parseAuxdataVlan: extracts tp_vlan_tci from a real PACKET_AUXDATA cmsg shape, ignores it when TP_STATUS_VLAN_VALID is clear" {
    // Byte layout cross-checked against an ACTUAL `PACKET_AUXDATA` cmsg
    // captured on this machine while building F3 (`cmsg_len=36`,
    // `level=263` (`SOL_PACKET`), `type=8` (`PACKET_AUXDATA`), `tp_mac=0`,
    // `tp_net=14` for a plain 14-byte Ethernet header) — only `tp_status`
    // and `tp_vlan_tci` are varied here; everything else matches that
    // captured shape exactly. This is what the live F3 test above could
    // NOT exercise (this kernel never set `TP_STATUS_VLAN_VALID` for a
    // manually-injected loopback frame) — it proves `parseAuxdataVlan`
    // itself does the right thing WHEN a kernel does report a tag.
    var control: [Socket.aux_cmsg_space]u8 = undefined;
    @memset(&control, 0);
    const hdr: *align(1) linux.cmsghdr = @ptrCast(&control);
    hdr.* = .{
        .len = cmsgAlign(@sizeOf(linux.cmsghdr)) + @sizeOf(TpacketAuxdata),
        .level = linux.SOL.PACKET,
        .type = linux.PACKET.AUXDATA,
    };
    const aux: *align(1) TpacketAuxdata = @ptrCast(control[cmsgAlign(@sizeOf(linux.cmsghdr))..].ptr);
    aux.* = .{ .tp_status = 1, .tp_len = 39, .tp_snaplen = 39, .tp_mac = 0, .tp_net = 14, .tp_vlan_tci = 0, .tp_vlan_tpid = 0 };

    // VALID bit clear (the shape this kernel actually produced): null.
    try testing.expectEqual(@as(?u16, null), parseAuxdataVlan(&control));

    // VALID bit set: the tci comes through.
    aux.tp_status |= TP_STATUS_VLAN_VALID;
    aux.tp_vlan_tci = 100;
    try testing.expectEqual(@as(?u16, 100), parseAuxdataVlan(&control));

    // Malformed / too-short buffers must not crash or read out of bounds —
    // just report "nothing", same as "no auxdata at all".
    try testing.expectEqual(@as(?u16, null), parseAuxdataVlan(control[0..4]));
    try testing.expectEqual(@as(?u16, null), parseAuxdataVlan(&[_]u8{}));
}

test "F1 fix: recv() reports wire_len distinct from a truncated bytes.len (needs CAP_NET_RAW + netns)" {
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();

    var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();

    var inj = Socket.openInject(lo) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer inj.close();

    // A payload well over a deliberately small capture buffer: 100 bytes ->
    // a 114-byte frame (14-byte Ethernet header + 100), read into 20 bytes.
    var payload: [100]u8 = undefined;
    @memset(&payload, 0xab);
    const dst = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    inj.send(lo, dst, test_ethertype, &payload) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };

    var small_buf: [20]u8 = undefined;
    var tries: usize = 0;
    while (tries < 8) : (tries += 1) {
        const frame = cap.recv(&small_buf) catch |e| switch (e) {
            error.WouldBlock, error.Interrupted => return error.SkipZigTest,
            else => return e,
        };
        if (frame.ethertype != test_ethertype) continue;
        // BEFORE F1 this frame was indistinguishable from a complete 20-byte
        // one: `bytes.len == buf.len` either way, and `Frame` had no second
        // number to compare it against. `wire_len` is the fix.
        try testing.expectEqual(@as(usize, 20), frame.bytes.len);
        try testing.expectEqual(@as(usize, eth_hdr_len + payload.len), frame.wire_len);
        try testing.expect(frame.bytes.len < frame.wire_len);
        return;
    }
    return error.SkipZigTest;
}

test "F5 fix: Socket.stats() reports a real packet count (needs CAP_NET_RAW + netns)" {
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();

    var cap = Socket.open(test_ethertype, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();

    var inj = Socket.openInject(lo) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer inj.close();
    const dst = [_]u8{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    inj.send(lo, dst, test_ethertype, "stats-probe") catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };

    // Drain until we see our own frame, so the kernel has definitely counted
    // at least one packet for this socket.
    var buf: [256]u8 = undefined;
    var tries: usize = 0;
    var seen = false;
    while (tries < 8 and !seen) : (tries += 1) {
        const frame = recvWatchdog(cap, &buf, 2000) catch |e| switch (e) {
            error.WouldBlock, error.Interrupted => break,
            else => return e,
        };
        if (frame.ethertype == test_ethertype) seen = true;
    }
    if (!seen) return error.SkipZigTest;

    // BEFORE F5 there was no way to ask the kernel this at all — a socket
    // that lost every frame to a full receive queue and one that saw a
    // quiet wire both returned `error.WouldBlock` from `recv`. `stats()` is
    // the fix; a real, positive, kernel-reported count is the measurement.
    const after = try cap.stats();
    try testing.expect(after.packets >= 1);
    try testing.expectEqual(@as(u32, 0), after.drops); // a few frames fill no queue
}

test "readSysfsCounter: a number with its newline, and nothing else" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    for ([_]struct { []const u8, ?u64 }{
        .{ "0\n", 0 },
        .{ "18446744073709551615\n", std.math.maxInt(u64) },
        .{ "42", 42 },
        .{ "", null },
        .{ "-1\n", null },
        .{ "12 34\n", null },
    }) |case| {
        try tmp.dir.writeFile(io, .{ .sub_path = "c", .data = case[0] });
        var buf: [128]u8 = undefined;
        const path = try std.mem.printSentinel(&buf, ".zig-cache/tmp/{s}/c", .{tmp.sub_path}, 0);
        try testing.expectEqual(case[1], readSysfsCounter(path));
    }
    try testing.expectEqual(@as(?u64, null), readSysfsCounter("/nonexistent/counter"));
}

test "stats: if_drops is a delta since open, and null on every-interface capture (needs CAP_NET_RAW)" {
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    const now = readIfDropped("lo", lo) orelse return testkit.skip("rawsock if_drops: sysfs has no lo", .{});
    // Another index is another namespace's interface.
    try testing.expectEqual(@as(?u64, null), readIfDropped("lo", lo + 1));
    var sock = Socket.open(test_ethertype, .{ .iface = "lo" }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer sock.close();
    try testing.expect(sock.if_base.?.rx_dropped >= now);
    // A baseline behind the counter shows up as drops; one ahead of it is 0.
    var behind = sock;
    behind.if_base.?.rx_dropped = 0;
    try testing.expectEqual(@as(?u64, readIfDropped("lo", lo).?), (try behind.stats()).if_drops);
    behind.if_base.?.rx_dropped = std.math.maxInt(u64);
    try testing.expectEqual(@as(?u64, 0), (try behind.stats()).if_drops);

    // The name has another index than the one bound: another interface.
    var moved = sock;
    moved.if_base.?.index = lo + 1;
    try testing.expectEqual(@as(?u64, null), (try moved.stats()).if_drops);

    var all = try Socket.open(test_ethertype, .{});
    defer all.close();
    try testing.expectEqual(@as(?u64, null), (try all.stats()).if_drops);
}

test "F14 fix: Options.recv_buf_bytes actually moves SO_RCVBUF (needs CAP_NET_RAW)" {
    var sock = Socket.open(test_ethertype, .{ .iface = "lo", .recv_buf_bytes = 8192 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer sock.close();

    var got: u32 = 0;
    var len: linux.socklen_t = @sizeOf(u32);
    const rc = linux.getsockopt(sock.fd, linux.SOL.SOCKET, linux.SO.RCVBUF, @ptrCast(&got), &len);
    try testing.expectEqual(.SUCCESS, linux.errno(rc));
    // The kernel doubles whatever is requested and enforces its own floor
    // (man socket(7)), so this isn't byte-exact — but BEFORE F14 there was no
    // knob at all: every socket got this kernel's default, measured 212992
    // in `A1/rawsock.md` F5/F14 (and directly responsible for that finding's
    // 98.9% burst loss). Requesting 8192 must move it well below that.
    try testing.expect(got < 212992);
}

// ── 2026-10-04: timestamps, fanout, compiled filters ─────────────────────────

fn tsCmsg(buf: []u8, level: i32, typ: i32, sec: i64, nsec: i64) []const u8 {
    const hl = cmsgAlign(@sizeOf(linux.cmsghdr));
    const total = hl + @sizeOf(KernelTimespec);
    var hdr: linux.cmsghdr = undefined;
    hdr.len = total;
    hdr.level = level;
    hdr.type = typ;
    @memcpy(buf[0..@sizeOf(linux.cmsghdr)], std.mem.asBytes(&hdr));
    const ts: KernelTimespec = .{ .sec = sec, .nsec = nsec };
    @memcpy(buf[hl..][0..@sizeOf(KernelTimespec)], std.mem.asBytes(&ts));
    return buf[0..total];
}

test "parseTimestampNs: SCM_TIMESTAMPNS decoded; malformed or foreign cmsgs ignored" {
    var buf: [64]u8 align(8) = undefined;
    // 1791107093.632837053 s (a real tcpdump timestamp from pcap.zig's fixture).
    try testing.expectEqual(@as(?u64, 1791107093_632837053), parseTimestampNs(tsCmsg(&buf, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_NEW, 1791107093, 632837053)));
    if (@sizeOf(usize) == 8)
        try testing.expectEqual(@as(?u64, 5_000000007), parseTimestampNs(tsCmsg(&buf, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, 5, 7)));
    // A nanosecond field of a whole second, a negative time, a u64 overflow.
    try testing.expectEqual(@as(?u64, null), parseTimestampNs(tsCmsg(&buf, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_NEW, 1, 1_000_000_000)));
    try testing.expectEqual(@as(?u64, null), parseTimestampNs(tsCmsg(&buf, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_NEW, -1, 0)));
    try testing.expectEqual(@as(?u64, null), parseTimestampNs(tsCmsg(&buf, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_NEW, std.math.maxInt(i64), 0)));
    // Right type, wrong level (an AUXDATA-level cmsg); and a cmsg cut short.
    try testing.expectEqual(@as(?u64, null), parseTimestampNs(tsCmsg(&buf, linux.SOL.PACKET, linux.SO.TIMESTAMPNS_NEW, 5, 7)));
    const full = tsCmsg(&buf, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_NEW, 5, 7);
    try testing.expectEqual(@as(?u64, null), parseTimestampNs(full[0 .. full.len - 1]));
}

test "fanoutArg: group id low 16 bits, mode and flags high 16 (packet(7))" {
    // PACKET_FANOUT_LB = 1, PACKET_FANOUT_FLAG_DEFRAG = 0x8000.
    try testing.expectEqual(@as(u32, 0x8001_0007), fanoutArg(7, @backingInt(FanoutMode.lb) | PACKET_FANOUT_FLAG_DEFRAG));
    try testing.expectEqual(@as(u32, 0x1003_ffff), fanoutArg(0xffff, @backingInt(FanoutMode.rollover) | PACKET_FANOUT_FLAG_ROLLOVER));
    try testing.expectEqual(@as(u32, 0), fanoutArg(0, @backingInt(FanoutMode.hash)));
}

/// Open a capture on `lo` for `test_ethertype`, or skip (no CAP_NET_RAW).
fn loCapture(opts: Socket.Options) !Socket {
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    var o = opts;
    o.iface = "lo";
    if (o.recv_timeout_ms == 0) o.recv_timeout_ms = 300;
    return Socket.open(test_ethertype, o) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
}

fn injectOnLo(payload: []const u8, dst: [hwaddr_len]u8, ethertype: u16) !void {
    const lo = try ifaceByName("lo");
    var inj = Socket.openInject(lo) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer inj.close();
    inj.send(lo, dst, ethertype, payload) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
}

fn realtimeNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

test "live: Options.timestamps stamps a frame with the kernel's receive time (needs CAP_NET_RAW + netns)" {
    var cap = try loCapture(.{ .timestamps = true });
    defer cap.close();
    const before = realtimeNs();
    try injectOnLo("rawsock-timestamp", .{ 0x02, 0, 0, 0, 0, 1 }, test_ethertype);
    var buf: [256]u8 = undefined;
    const f = recvWatchdog(cap, &buf, 2000) catch return error.SkipZigTest;
    const after = realtimeNs();
    // Stamped by the kernel between our send and our recv, on the same
    // CLOCK_REALTIME the kernel uses for SO_TIMESTAMPNS.
    const t = f.timestamp_ns orelse return error.TestMissingTimestamp;
    try testing.expect(t >= before and t <= after);
    // Without the option, no control message and no timestamp.
    var plain = try loCapture(.{});
    defer plain.close();
    try injectOnLo("rawsock-timestamp", .{ 0x02, 0, 0, 0, 0, 1 }, test_ethertype);
    const g = recvWatchdog(plain, &buf, 2000) catch return error.SkipZigTest;
    try testing.expectEqual(@as(?u64, null), g.timestamp_ns);
}

test "live: a PACKET_FANOUT group splits frames between its members (needs CAP_NET_RAW + netns)" {
    var a = try loCapture(.{ .nonblocking = true });
    defer a.close();
    var b = try loCapture(.{ .nonblocking = true });
    defer b.close();
    try a.joinFanout(4242, .lb, .{});
    try b.joinFanout(4242, .lb, .{});
    // A second join of the same socket, and a member with another mode, are
    // refused by the kernel (EALREADY / EINVAL).
    try testing.expectError(error.FanoutFailed, a.joinFanout(4242, .lb, .{}));
    var c = try loCapture(.{});
    defer c.close();
    try testing.expectError(error.FanoutFailed, c.joinFanout(4242, .hash, .{}));
    // The flags are part of the group's identity too: a group created with
    // DEFRAG refuses a member without it, which proves the bit reaches the
    // kernel.
    var d1 = try loCapture(.{});
    defer d1.close();
    try d1.joinFanout(4343, .hash, .{ .defrag = true });
    var d2 = try loCapture(.{});
    defer d2.close();
    try testing.expectError(error.FanoutFailed, d2.joinFanout(4343, .hash, .{}));
    try d2.joinFanout(4343, .hash, .{ .defrag = true });

    const sent = 8;
    for (0..sent) |_| try injectOnLo("rawsock-fanout", .{ 0x02, 0, 0, 0, 0, 1 }, test_ethertype);
    var buf: [256]u8 = undefined;
    var got: [2]usize = .{ 0, 0 };
    for ([_]Socket{ a, b }, 0..) |s, i| {
        while (s.recv(&buf)) |_| got[i] += 1 else |e| if (e != error.WouldBlock) return e;
    }
    if (got[0] + got[1] == 0) return error.SkipZigTest; // no loopback delivery here
    // Round robin: both members get frames, and between them they get each
    // delivery once — not one copy each, which is what two sockets outside a
    // group would see.
    try testing.expect(got[0] > 0 and got[1] > 0);
    try testing.expect(got[0] + got[1] <= 2 * sent); // lo shows a frame as outgoing + incoming at most
    const diff = if (got[0] > got[1]) got[0] - got[1] else got[1] - got[0];
    try testing.expect(diff <= 1);
}

test "live: a compiled filter attached at open passes only what it names (needs CAP_NET_RAW + netns)" {
    const prog = try filter.compile(testing.allocator, "ether proto 0x88b5 and ether dst 02:00:00:00:00:07");
    defer testing.allocator.free(prog);
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    var cap = Socket.open(eth_p.all, .{ .iface = "lo", .recv_timeout_ms = 300, .filter = prog }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    // Wrong destination, wrong EtherType, then the one that matches.
    try injectOnLo("rawsock-filter-no", .{ 0x02, 0, 0, 0, 0, 8 }, test_ethertype);
    try injectOnLo("rawsock-filter-no", .{ 0x02, 0, 0, 0, 0, 7 }, 0x88b6);
    try injectOnLo("rawsock-filter-yes", .{ 0x02, 0, 0, 0, 0, 7 }, test_ethertype);
    var buf: [256]u8 = undefined;
    var seen: usize = 0;
    while (true) {
        const f = recvWatchdog(cap, &buf, 1000) catch break;
        seen += 1;
        // Everything that got through is the matching frame, and the
        // in-kernel verdict agrees with the userspace interpreter's.
        try testing.expect(std.mem.find(u8, f.bytes, "rawsock-filter-yes") != null);
        try testing.expect(filter.run(prog, f.bytes) != 0);
    }
    if (seen == 0) return error.SkipZigTest;
}

test "live: a filter that needs ja-widened jumps (a long disjunction) attaches and decides like run (needs CAP_NET_RAW + netns)" {
    // 120 `ether dst` terms, the matching one last: every early branch has to
    // jump over more than 255 instructions to the accept.
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(testing.allocator);
    for (0..120) |i| {
        try text.print(testing.allocator, "ether dst 02:00:01:00:{x:0>2}:{x:0>2} or ", .{ i / 256, i % 256 });
    }
    try text.appendSlice(testing.allocator, "ether dst 02:00:00:00:00:07");
    const prog = try filter.compile(testing.allocator, text.items);
    defer testing.allocator.free(prog);
    try testing.expect(prog.len > 255);
    var widened = false;
    for (prog) |i| widened = widened or i.code == (filter.op.jmp | filter.op.ja);
    try testing.expect(widened);
    try filter.validate(prog);
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    // The kernel accepts the program (open attaches it) ...
    var cap = Socket.open(eth_p.all, .{ .iface = "lo", .recv_timeout_ms = 300, .filter = prog }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    // ... and passes the last term's frame, not its neighbour.
    try injectOnLo("rawsock-long-no", .{ 0x02, 0, 0, 0, 0, 8 }, test_ethertype);
    try injectOnLo("rawsock-long-yes", .{ 0x02, 0, 0, 0, 0, 7 }, test_ethertype);
    var buf: [256]u8 = undefined;
    var seen: usize = 0;
    while (true) {
        const f = recvWatchdog(cap, &buf, 1000) catch break;
        seen += 1;
        try testing.expect(std.mem.find(u8, f.bytes, "rawsock-long-yes") != null);
        try testing.expect(filter.run(prog, f.bytes) != 0);
    }
    if (seen == 0) return error.SkipZigTest;
}

test "live: the combined vlan form (vlan 5 and ip) attached on lo passes the in-frame tag it names, like runLive (needs CAP_NET_RAW + netns)" {
    const prog = try filter.compileOpts(testing.allocator, "vlan 5 and ip", .{ .vlan_ancillary = true });
    defer testing.allocator.free(prog);
    try filter.validate(prog);
    try testing.expect(filter.usesAncillary(prog));
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    var cap = Socket.open(eth_p.all, .{ .iface = "lo", .recv_timeout_ms = 300, .filter = prog }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    // On lo the tag stays in the frame (the kernel's PRESENT word is 0, the run-time shift 4):
    // id 5 over IPv4 passes; id 6, and id 5 over another EtherType, do not.
    const cases = [_]struct { tci: u16, inner: u16, name: []const u8 }{
        .{ .tci = 6, .inner = 0x0800, .name = "rawsock-vlan-no-id" },
        .{ .tci = 5, .inner = 0x0806, .name = "rawsock-vlan-no-type" },
        .{ .tci = 5, .inner = 0x0800, .name = "rawsock-vlan-yes" },
    };
    for (cases) |c| {
        var payload: [64]u8 = @splat(0);
        std.mem.writeInt(u16, payload[0..2], c.tci, .big);
        std.mem.writeInt(u16, payload[2..4], c.inner, .big);
        @memcpy(payload[4..][0..c.name.len], c.name);
        try injectOnLo(payload[0 .. 4 + c.name.len], .{ 0x02, 0, 0, 0, 0, 7 }, 0x8100);
    }
    var buf: [256]u8 = undefined;
    var seen: usize = 0;
    while (true) {
        const f = recvWatchdog(cap, &buf, 1000) catch break;
        seen += 1;
        try testing.expect(std.mem.find(u8, f.bytes, "rawsock-vlan-yes") != null);
        // The userspace verdict with the metadata the socket reported agrees.
        try testing.expect(filter.runLive(prog, f.bytes, f.vlan_tci) != 0);
    }
    if (seen == 0) return error.SkipZigTest;
}

test "live: outbound, inbound and ifindex N attach on lo and decide like runLiveMeta (needs CAP_NET_RAW + netns)" {
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    const lo = try ifaceByName("lo");
    var ifbuf: [32]u8 = undefined;
    const exprs = [_][]const u8{ "outbound", "inbound", try std.fmt.bufPrint(&ifbuf, "ifindex {d}", .{lo}), "ifindex 99999" };
    var progs: [4][]BpfInsn = undefined;
    var caps: [4]Socket = undefined;
    var n_open: usize = 0;
    defer for (0..n_open) |i| {
        caps[i].close();
        testing.allocator.free(progs[i]);
    };
    for (exprs, 0..) |e, i| {
        progs[i] = try filter.compile(testing.allocator, e);
        try filter.validate(progs[i]);
        try testing.expect(filter.usesAncillary(progs[i]));
        caps[i] = Socket.open(eth_p.all, .{ .iface = "lo", .recv_timeout_ms = 300, .filter = progs[i] }) catch |er| switch (er) {
            error.AccessDenied, error.NoSuchInterface => {
                testing.allocator.free(progs[i]);
                return error.SkipZigTest;
            },
            else => return er,
        };
        n_open += 1;
    }
    try injectOnLo("rawsock-pkttype", .{ 0x02, 0, 0, 0, 0, 7 }, test_ethertype);
    var got: [4]usize = @splat(0);
    var buf: [256]u8 = undefined;
    for (caps[0..n_open], 0..) |c, i| {
        while (recvWatchdog(c, &buf, 1000)) |f| {
            if (std.mem.find(u8, f.bytes, "rawsock-pkttype") == null) continue;
            got[i] += 1;
            // lo shows a frame twice (outgoing copy, then the looped-back incoming one): `outbound` takes only the first, `inbound` only the second.
            if (i == 0) try testing.expectEqual(@as(u8, 4), f.pkttype);
            if (i == 1) try testing.expect(f.pkttype != 4);
            // The userspace verdict from the metadata the socket reported agrees with the kernel's.
            try testing.expect(filter.runLiveMeta(progs[i], f.bytes, .{ .vlan_tci = f.vlan_tci, .pkttype = f.pkttype, .ifindex = @intCast(f.ifindex) }) != 0);
        } else |_| {}
    }
    if (got[0] + got[2] == 0) return error.SkipZigTest; // no loopback delivery here
    try testing.expect(got[0] > 0); // a frame we send is outgoing on lo's tap
    try testing.expect(got[2] > 0);
    try testing.expectEqual(@as(usize, 0), got[3]);
}

test "live: a TPACKET_V3 ring on lo delivers injected frames, counts them, tears down and sets up again (needs CAP_NET_RAW + netns)" {
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    var cap = Socket.open(eth_p.all, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    // Capability is proven by the open above, so a refusal below is a result, not a skip:
    // except a kernel without TPACKET_V3, which is the typed `RingUnsupported`.
    var rg = ring.Ring.init(cap, .{ .block_size = 1 << 16, .block_nr = 16, .frame_size = 2048, .retire_ms = 100 }) catch |e| switch (e) {
        error.RingUnsupported => return error.SkipZigTest,
        else => return e,
    };
    // A second ring on the same socket is refused by the kernel and leaves the first one alone.
    try testing.expectError(error.RingUnsupported, ring.Ring.init(cap, .{}));
    const sent = 40;
    for (0..sent) |_| try injectOnLo("rawsock-ring-yes", .{ 0x02, 0, 0, 0, 0, 7 }, test_ethertype);
    var seen: usize = 0;
    var idle: usize = 0;
    while (idle < 3 and seen < sent) {
        const blk = (try rg.next(300)) orelse {
            idle += 1;
            continue;
        };
        var it = blk;
        while (try it.nextPacket()) |p| {
            if (std.mem.find(u8, p.bytes, "rawsock-ring-yes") != null) {
                seen += 1;
                try testing.expect(p.ts_ns > 0 and p.wire_len >= p.bytes.len);
            }
        }
        try rg.release(blk);
    }
    if (seen == 0) {
        rg.deinit();
        return error.SkipZigTest; // no loopback delivery here
    }
    const st = try rg.stats();
    try testing.expect(seen >= sent);
    try testing.expect(st.packets >= seen);
    try testing.expectEqual(@as(u64, 0), st.drops);
    // Teardown, then the same socket takes a new ring.
    rg.deinit();
    var again = try ring.Ring.init(cap, .{ .block_size = 1 << 16, .block_nr = 2 });
    again.deinit();
}

test "live: the kernel's checker accepts the geneve programs (scratch slots, the option-length walk; needs CAP_NET_RAW + netns)" {
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    for ([_][]const u8{ "geneve", "geneve 5 and ip", "geneve and tcp dst port 80", "geneve and ether src 02:00:00:00:00:01", "geneve or tcp" }) |e| {
        const prog = try filter.compile(testing.allocator, e);
        defer testing.allocator.free(prog);
        var cap = Socket.open(eth_p.all, .{ .iface = "lo", .recv_timeout_ms = 50, .filter = prog }) catch |er| switch (er) {
            error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
            else => return er,
        };
        cap.close();
    }
}

test "live: a TPACKET_V2 ring on lo delivers injected frames, counts them, tears down and sets up again (needs CAP_NET_RAW + netns)" {
    _ = ifaceByName("lo") catch return error.SkipZigTest;
    bringLoopbackUp();
    var cap = Socket.open(eth_p.all, .{ .iface = "lo", .recv_timeout_ms = 300 }) catch |e| switch (e) {
        error.AccessDenied, error.NoSuchInterface => return error.SkipZigTest,
        else => return e,
    };
    defer cap.close();
    var rg = ring.RingV2.init(cap, .{ .block_size = 1 << 16, .block_nr = 4, .frame_size = 2048 }) catch |e| switch (e) {
        error.RingUnsupported => return error.SkipZigTest,
        else => return e,
    };
    try testing.expectError(error.RingUnsupported, ring.RingV2.init(cap, .{}));
    const sent = 40;
    for (0..sent) |_| try injectOnLo("rawsock-ring2-yes", .{ 0x02, 0, 0, 0, 0, 7 }, test_ethertype);
    var seen: usize = 0;
    var idle: usize = 0;
    while (idle < 3 and seen < sent) {
        const f = (try rg.next(300)) orelse {
            idle += 1;
            continue;
        };
        const p = try f.packet();
        if (std.mem.find(u8, p.bytes, "rawsock-ring2-yes") != null) {
            seen += 1;
            try testing.expect(p.ts_ns > 0 and p.wire_len >= p.bytes.len);
        }
        try rg.release(f);
    }
    if (seen == 0) {
        rg.deinit();
        return error.SkipZigTest; // no loopback delivery here
    }
    const st = try rg.stats();
    try testing.expect(seen >= sent);
    try testing.expect(st.packets >= seen);
    try testing.expectEqual(@as(u64, 0), st.drops);
    rg.deinit();
    var again = try ring.RingV2.init(cap, .{ .block_size = 1 << 16, .block_nr = 2 });
    again.deinit();
}

test {
    _ = @import("sweep_test.zig");
    _ = @import("ring.zig");
    _ = @import("pcapng.zig");
    testing.refAllDecls(@This());
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

fn cmsgBody() void {
    var buf: [64]u8 align(8) = @splat(0);
    var hdr: linux.cmsghdr = undefined;
    hdr.level = linux.SOL.SOCKET;
    hdr.type = 0; // not a type either scanner wants: they must step over it
    for ([_]usize{ std.math.maxInt(usize), std.math.maxInt(usize) - 3, @as(usize, 1) << (@bitSizeOf(usize) - 1) }) |len| {
        hdr.len = len;
        @memcpy(buf[0..@sizeOf(linux.cmsghdr)], std.mem.asBytes(&hdr));
        if (parseAuxdataVlan(&buf) != null) @panic("vlan from garbage");
        if (parseTimestampNs(&buf) != null) @panic("time from garbage");
    }
}

test "cmsg scanners: a record length near usize max ends the scan (sweep RS3)" {
    try @import("sweep_test.zig").expectSurvives(cmsgBody);
}

test "ifaceByName: a name with an embedded NUL is refused, not truncated by the kernel (sweep REV-RS-4)" {
    // "lo" exists; "lo\x00junk" must not resolve to it.
    _ = try ifaceByName("lo");
    try testing.expectError(error.NoSuchInterface, ifaceByName("lo\x00junk"));
    try testing.expectError(error.NoSuchInterface, ifaceByName("lo\x00"));
    try testing.expectError(error.NoSuchInterface, ifaceIndexOn(-1, "\x00"));
}

test "parseAuxdataVlan: a record that exactly fills the buffer is still read (sweep audit GS-A3)" {
    var control: [Socket.aux_cmsg_space]u8 = undefined;
    @memset(&control, 0);
    const total = cmsgAlign(@sizeOf(linux.cmsghdr)) + @sizeOf(TpacketAuxdata);
    const hdr: *align(1) linux.cmsghdr = @ptrCast(&control);
    hdr.* = .{ .len = total, .level = linux.SOL.PACKET, .type = linux.PACKET.AUXDATA };
    const aux: *align(1) TpacketAuxdata = @ptrCast(control[cmsgAlign(@sizeOf(linux.cmsghdr))..].ptr);
    aux.* = .{ .tp_status = TP_STATUS_VLAN_VALID, .tp_len = 39, .tp_snaplen = 39, .tp_mac = 0, .tp_net = 14, .tp_vlan_tci = 7, .tp_vlan_tpid = 0 };
    try testing.expectEqual(@as(?u16, 7), parseAuxdataVlan(control[0..total]));
}

// ── mutation audit 2026-11-27 (D37): control-message scanners, interface ioctls, filter and timeout guards ──

/// Write a control-message record header at `off` of `buf`.
fn putCmsg(buf: []u8, off: usize, len: usize, level: i32, typ: i32) void {
    var hdr: linux.cmsghdr = undefined;
    hdr.len = len;
    hdr.level = level;
    hdr.type = typ;
    @memcpy(buf[off..][0..@sizeOf(linux.cmsghdr)], std.mem.asBytes(&hdr));
}

fn putTimespec(buf: []u8, off: usize, sec: i64, nsec: i64) void {
    const ts: KernelTimespec = .{ .sec = sec, .nsec = nsec };
    @memcpy(buf[off..][0..@sizeOf(KernelTimespec)], std.mem.asBytes(&ts));
}

fn putAux(buf: []u8, off: usize, status: u32, tci: u16) void {
    const aux: TpacketAuxdata = .{ .tp_status = status, .tp_len = 60, .tp_snaplen = 60, .tp_mac = 0, .tp_net = 14, .tp_vlan_tci = tci, .tp_vlan_tpid = 0x8100 };
    @memcpy(buf[off..][0..@sizeOf(TpacketAuxdata)], std.mem.asBytes(&aux));
}

fn cmsgScanBody() void {
    const ts_new = linux.SO.TIMESTAMPNS_NEW;
    // A header-only record (CMSG_LEN(0) = 16) is skipped, the next record is read.
    var buf: [128]u8 align(8) = @splat(0);
    putCmsg(&buf, 0, 16, linux.SOL.SOCKET, 0);
    putCmsg(&buf, 16, 32, linux.SOL.SOCKET, ts_new);
    putTimespec(&buf, 32, 5, 7);
    if (parseTimestampNs(buf[0..48]) != 5_000_000_007) @panic("ts: header-only record not skipped");
    // A cmsg_len below sizeof(cmsghdr) ends the list (the kernel's CMSG_OK / glibc's __cmsg_nxthdr): the
    // bytes at offset 8 are not a record, even though they look like one.
    buf = @splat(0);
    putCmsg(&buf, 0, 8, 32, 0);
    putCmsg(&buf, 8, 32, linux.SOL.SOCKET, ts_new);
    putTimespec(&buf, 24, 5, 7);
    if (parseTimestampNs(buf[0..40]) != null) @panic("ts: scan went on past a record shorter than its header");
    // Instant zero is a time; a negative nanosecond field is not; the u64 nanosecond sum is checked.
    buf = @splat(0);
    putCmsg(&buf, 0, 32, linux.SOL.SOCKET, ts_new);
    putTimespec(&buf, 16, 0, 5);
    if (parseTimestampNs(buf[0..32]) != 5) @panic("ts: instant 0 s + 5 ns");
    putTimespec(&buf, 16, 5, -1);
    if (parseTimestampNs(buf[0..32]) != null) @panic("ts: negative nanoseconds accepted");
    // 18446744073 s * 1e9 = 18446744073000000000; u64 max is ...709551615.
    putTimespec(&buf, 16, 18446744073, 709551615);
    if (parseTimestampNs(buf[0..32]) != std.math.maxInt(u64)) @panic("ts: u64 max not representable");
    putTimespec(&buf, 16, 18446744073, 709551616);
    if (parseTimestampNs(buf[0..32]) != null) @panic("ts: u64 overflow wrapped");
    // A record whose length (31) leaves one byte short of the 16-byte timespec is not a timestamp, though
    // the padding to 32 would hold one.
    buf = @splat(0);
    putCmsg(&buf, 0, 31, linux.SOL.SOCKET, ts_new);
    if (parseTimestampNs(buf[0..32]) != null) @panic("ts: a 15-byte payload read as a timespec");
    // A record claiming only 8 payload bytes is not a timestamp, even if the bytes after it would fit one.
    buf = @splat(0);
    putCmsg(&buf, 0, 24, linux.SOL.SOCKET, ts_new);
    putTimespec(&buf, 16, 5, 7);
    if (parseTimestampNs(buf[0..48]) != null) @panic("ts: an 8-byte payload read as a timespec");

    // The same shapes for PACKET_AUXDATA.
    const aux_len = 16 + @sizeOf(TpacketAuxdata);
    const sol_packet = linux.SOL.PACKET;
    const auxdata = linux.PACKET.AUXDATA;
    // A foreign record first (a timestamp), the AUXDATA record behind it.
    buf = @splat(0);
    putCmsg(&buf, 0, 32, linux.SOL.SOCKET, ts_new);
    putCmsg(&buf, 32, aux_len, sol_packet, auxdata);
    putAux(&buf, 48, TP_STATUS_VLAN_VALID, 9);
    if (parseAuxdataVlan(buf[0 .. 32 + aux_len]) != 9) @panic("aux: record behind a foreign one not found");
    // A header-only record first.
    buf = @splat(0);
    putCmsg(&buf, 0, 16, linux.SOL.SOCKET, 0);
    putCmsg(&buf, 16, aux_len, sol_packet, auxdata);
    putAux(&buf, 32, TP_STATUS_VLAN_VALID, 9);
    if (parseAuxdataVlan(buf[0 .. 16 + aux_len]) != 9) @panic("aux: header-only record not skipped");
    // cmsg_len < sizeof(cmsghdr) ends the list.
    buf = @splat(0);
    putCmsg(&buf, 0, 8, 32, 0);
    putCmsg(&buf, 8, aux_len, sol_packet, auxdata);
    putAux(&buf, 24, TP_STATUS_VLAN_VALID, 9);
    if (parseAuxdataVlan(buf[0 .. 8 + aux_len]) != null) @panic("aux: scan went on past a record shorter than its header");
    // Right type at the wrong level, right level with another type (PACKET_ORIGDEV = 9).
    buf = @splat(0);
    putCmsg(&buf, 0, aux_len, linux.SOL.SOCKET, auxdata);
    putAux(&buf, 16, TP_STATUS_VLAN_VALID, 9);
    if (parseAuxdataVlan(buf[0..aux_len]) != null) @panic("aux: the type of another level taken");
    putCmsg(&buf, 0, aux_len, sol_packet, 9);
    if (parseAuxdataVlan(buf[0..aux_len]) != null) @panic("aux: another packet-level type taken");
    // A record whose length (35) is one byte short of its payload is not read although the padding would hold it.
    buf = @splat(0);
    putCmsg(&buf, 0, aux_len - 1, sol_packet, auxdata);
    putAux(&buf, 16, TP_STATUS_VLAN_VALID, 9);
    if (parseAuxdataVlan(buf[0..40]) != null) @panic("aux: a 19-byte payload read as tpacket_auxdata");
    // A record claiming 8 payload bytes: the VLAN fields behind it (in the next bytes) are not its own.
    buf = @splat(0);
    putCmsg(&buf, 0, 24, sol_packet, auxdata);
    putAux(&buf, 16, TP_STATUS_VLAN_VALID, 9);
    if (parseAuxdataVlan(buf[0..48]) != null) @panic("aux: a short record read past its length");
}

test "mutation 2026-11-27: the cmsg scanners step over foreign and empty records, stop at one shorter than its header, check every length" {
    try @import("sweep_test.zig").expectSurvives(cmsgScanBody);
}

test "mutation 2026-11-27: cmsgAlign rounds up to the next usize multiple and leaves multiples alone" {
    const a = @sizeOf(usize);
    try testing.expectEqual(@as(usize, 0), cmsgAlign(0));
    try testing.expectEqual(a, cmsgAlign(1));
    try testing.expectEqual(a, cmsgAlign(a));
    try testing.expectEqual(2 * a, cmsgAlign(a + 1));
    try testing.expectEqual(2 * a, cmsgAlign(2 * a));
    if (a == 8) try testing.expectEqual(@as(usize, 40), cmsgAlign(36)); // CMSG_ALIGN(36) on LP64
}

test "mutation 2026-11-27: parseReply refuses an ar$pro that is not IPv4 on its own (RFC 826)" {
    var f = arp.buildRequest(.{ 0x02, 0, 0, 0, 0, 0x01 }, .{ 10, 0, 0, 1 }, .{ 10, 0, 0, 2 });
    std.mem.writeInt(u16, f[20..22], 2, .big); // ar$op = reply
    try testing.expect(arp.parseReply(&f) != null);
    std.mem.writeInt(u16, f[16..18], 0x86dd, .big); // ar$pro = IPv6, hln/pln still 6/4
    try testing.expect(arp.parseReply(&f) == null);
}

test "mutation 2026-11-27: hwaddr on lo is NotEthernet; with lo up, ipv4Addr and ipv4Netmask find 127.0.0.1/8" {
    bringLoopbackUp();
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(.SUCCESS, linux.errno(rc));
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    const lo = try ifaceByName("lo");
    // ARPHRD_LOOPBACK, not ARPHRD_ETHER: the family check refuses it, the lookup itself works.
    try testing.expectError(error.NotEthernet, hwaddr(fd, lo));
    var req: ifreq = .{};
    @memcpy(req.name[0..2], "lo");
    try testing.expectEqual(.SUCCESS, linux.errno(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req))));
    if (std.mem.bytesToValue(u16, req.un[0..2]) & 0x1 == 0) return error.SkipZigTest; // lo down (unprivileged fresh netns): no address
    // IFF_UP on the loopback means the kernel configured 127.0.0.1/8 on it.
    try testing.expectEqual([_]u8{ 127, 0, 0, 1 }, try ipv4Addr(fd, lo));
    try testing.expectEqual([_]u8{ 255, 0, 0, 0 }, try ipv4Netmask(fd, lo));
}

test "mutation 2026-11-27: attachFilter: empty and over 65535 instructions are InvalidFilter, 65535 and a bad fd reach the syscall" {
    const one = [_]BpfInsn{bpf.stmt(bpf.ret | bpf.k, 0)};
    try testing.expectError(error.InvalidFilter, attachFilter(-1, &[_]BpfInsn{}));
    try testing.expectError(error.FilterFailed, attachFilter(-1, &one)); // EBADF is a failure, not success
    const big = try testing.allocator.alloc(BpfInsn, 65536);
    defer testing.allocator.free(big);
    @memset(big, one[0]);
    try testing.expectError(error.InvalidFilter, attachFilter(-1, big));
    try testing.expectError(error.FilterFailed, attachFilter(-1, big[0..65535]));
}

test "mutation 2026-11-27: setRcvTimeout stores seconds and the millisecond remainder (readback on a UDP socket)" {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(.SUCCESS, linux.errno(rc));
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    // 2040 ms = 2 s + 40 ms: 40 ms is a whole number of jiffies at HZ 100, 250, 300 and 1000, so the
    // kernel hands back exactly what was stored.
    try setRcvTimeout(fd, 2040);
    var tv: linux.timeval = undefined;
    var len: linux.socklen_t = @sizeOf(linux.timeval);
    try testing.expectEqual(.SUCCESS, linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, @ptrCast(&tv), &len)));
    try testing.expectEqual(@as(@TypeOf(tv.sec), 2), tv.sec);
    try testing.expectEqual(@as(@TypeOf(tv.usec), 40_000), tv.usec);
}

test "readIfDropped reads rx_dropped, not another file of the interface" {
    const lo = ifaceByName("lo") catch return error.SkipZigTest;
    const counter = readSysfsCounter("/sys/class/net/lo/statistics/rx_dropped") orelse
        return testkit.skip("rawsock rx_dropped: sysfs has no lo", .{});
    try testing.expectEqual(@as(?u64, counter), readIfDropped("lo", lo));
}

/// A TUN device without packet information: a write that is neither IPv4 nor
/// IPv6 is refused and counted in `rx_dropped`, which gives the counter a
/// value on demand. Null without `CAP_NET_ADMIN` or `/dev/net/tun`.
fn testTun(name: []const u8) ?i32 {
    const rc = linux.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    var req: [40]u8 align(8) = @splat(0);
    @memcpy(req[0..name.len], name);
    std.mem.writeInt(u16, req[16..18], 0x1001, builtin.cpu.arch.endian()); // IFF_TUN | IFF_NO_PI
    if (linux.errno(linux.ioctl(fd, 0x400454ca, @intFromPtr(&req))) != .SUCCESS) { // TUNSETIFF
        _ = linux.close(fd);
        return null;
    }
    return fd;
}

fn testTunDrop(fd: i32, times: usize) void {
    const junk: [20]u8 = @splat(0);
    for (0..times) |_| _ = linux.write(fd, &junk, junk.len);
}

test "stats: if_drops counts the interface's drops since open (needs `unshare -rnm` with sysfs mounted)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const name = "rsdrop0";
    const tun = testTun(name) orelse return testkit.skip("rawsock if_drops live: cannot create a TUN device", .{});
    defer _ = linux.close(tun);
    const index = ifaceByName(name) catch return error.SkipZigTest;
    // Bring it up: SIOCSIFFLAGS with IFF_UP.
    const ctl: i32 = @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(ctl);
    var up: [40]u8 align(8) = @splat(0);
    @memcpy(up[0..name.len], name);
    std.mem.writeInt(u16, up[16..18], 1, builtin.cpu.arch.endian());
    if (linux.errno(linux.ioctl(ctl, 0x8914, @intFromPtr(&up))) != .SUCCESS) return error.SkipZigTest;
    testTunDrop(tun, 3);
    const earlier = readIfDropped(name, index) orelse
        return testkit.skip("rawsock if_drops live: sysfs shows another network namespace", .{});
    if (earlier == 0) return testkit.skip("rawsock if_drops live: the TUN writes were not counted", .{});
    var sock = Socket.open(test_ethertype, .{ .iface = name }) catch |e| switch (e) {
        error.AccessDenied => return error.SkipZigTest,
        else => return e,
    };
    defer sock.close();
    try testing.expectEqual(@as(?u64, 0), (try sock.stats()).if_drops);
    testTunDrop(tun, 5);
    try testing.expectEqual(@as(?u64, 5), (try sock.stats()).if_drops);
}
