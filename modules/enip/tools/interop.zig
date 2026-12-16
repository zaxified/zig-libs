// SPDX-License-Identifier: MIT

//! LIVE third-party-peer interop for `enip`: this module's client and adapter
//! against **OpENer 2.3**, an open-source EtherNet/IP adapter stack in C,
//! which `tools/opener.sh` fetches (pinned commit, checked sha256) and builds
//! into the gitignored `.interop-peers/enip-opener/` at the repository root.
//!
//! OpENer is used ONLY as a black-box peer over TCP/UDP 44818 and UDP 2222.
//! Its licence is BSD-style plus an ODVA clause about products; none of its
//! source is read for, copied into or linked into this module. What was read
//! beyond its README and CMake files is its sample application's EDS data
//! file, which names the assemblies and connection paths the sample serves,
//! and the POSIX port's `ConfigureDomainName`, to explain why the domain name
//! it reports followed the host's /etc/resolv.conf.
//!
//! ## What this program does
//!
//! 1. Starts OpENer inside private network, mount and UTS namespaces
//!    (`unshare -rnum`, no root needed): a dummy interface with a **made-up**
//!    MAC address, IP address and host name, and `tools/opener-resolv.conf`
//!    bind-mounted over /etc/resolv.conf, so nothing of the machine it runs on
//!    is in any reply, and a capture contains no personal data to anonymise.
//! 2. **Compares**: for every request in the table below, the same octets go
//!    to OpENer over TCP and to an `Adapter` configured as OpENer's sample
//!    application (`opener_goldens.config`), and the two replies are compared
//!    octet by octet. A reply that differs must be covered by a row of
//!    `opener_goldens.known` (the SPEC row that says why); an unlisted
//!    difference fails the run, and so does a listed one that stopped
//!    differing. OpENer's octets must also equal the frozen table, so a
//!    different OpENer build is noticed.
//! 3. Drives OpENer with OUR `Client`: ListIdentity over TCP and UDP,
//!    ListServices, RegisterSession, attribute reads and writes, refusals,
//!    a `Forward_Open` / `Forward_Close` of an explicit (Class 3) connection.
//! 4. Opens a **Class 1 I/O** connection to the sample application's
//!    Exclusive Owner connection point, with this module's `implicit` engine
//!    as the originator, and runs it cyclically in both directions: what is
//!    sent as the output assembly is read back over explicit messaging, and
//!    what the target produces is received. The module has no originator
//!    helper of its own (the SPEC says so); the engine is symmetric, so this
//!    program is the originator.
//!
//! ## Usage
//!
//!     hw run --slots 1 --name opener -- modules/enip/tools/opener.sh   # once
//!     zig build interop-enip                    # run everything
//!     zig build interop-enip -- --capture modules/enip/src/testdata/opener_replies.zig
//!     zig build interop-enip -- --break         # flip one byte of one reply: must FAIL
//!     zig build interop-enip -- --opener <path>
//!
//! The program re-executes itself under `unshare -rnum` (needs unprivileged
//! user namespaces), brings the interface up with `ip`, starts OpENer under
//! `timeout` (a crashed run cannot leave it behind), and kills it by pid when
//! it is done. Exit status 0 only when every check passed.

const std = @import("std");
const enip = @import("enip");

const og = enip.opener_goldens;
const encap = enip.encap;
const cpf = enip.cpf;
const net = std.Io.net;

// ── the made-up network the peer lives in ────────────────────────────────

const iface = "dummy0";
const peer_mac_str = "02:00:00:00:0e:01";
const default_opener = ".interop-peers/enip-opener/build/src/ports/POSIX/OpENer";
const inner_env = "ENIP_INTEROP_INNER";

var child_env: ?*const std.process.Environ.Map = null;
var failures: usize = 0;
var checks: usize = 0;

fn fail(comptime fmt: []const u8, args: anytype) void {
    failures += 1;
    std.debug.print("  FAIL " ++ fmt ++ "\n", args);
}

fn check(ok: bool, comptime fmt: []const u8, args: anytype) void {
    checks += 1;
    if (!ok) fail(fmt, args);
}

fn printHex(prefix: []const u8, b: []const u8) void {
    std.debug.print("{s}", .{prefix});
    for (b) |x| std.debug.print("{x:0>2}", .{x});
    std.debug.print("\n", .{});
}

// ── the live end ─────────────────────────────────────────────────────────

const Theirs = struct {
    tcp: *enip.transport.TcpTransport,
    handle: u32 = 0,
    io: std.Io,

    fn exchange(self: *Theirs, req: []const u8, out: []u8) og.Reply {
        var patched: [2048]u8 = undefined;
        @memcpy(patched[0..req.len], req);
        if (req.len >= 8 and std.mem.readInt(u32, patched[4..8], .little) == 0)
            std.mem.writeInt(u32, patched[4..8], self.handle, .little);
        const t = self.tcp.transport();
        t.write(patched[0..req.len]) catch return .closed;
        const n = t.read(out) catch return .closed;
        if (n == 0) return .silent;
        return .{ .frame = out[0..n] };
    }

    fn reopen(self: *Theirs, with_session: bool) !void {
        self.tcp.close();
        try connectPeer(self.io, self.tcp);
        self.handle = 0;
        if (with_session) {
            var buf: [64]u8 = undefined;
            var rb: [256]u8 = undefined;
            switch (self.exchange(og.frame(0x65, &.{ 1, 0, 0, 0 }, &buf), &rb)) {
                .frame => |r| self.handle = std.mem.readInt(u32, r[4..8], .little),
                else => return error.NoSession,
            }
        }
    }
};

// ── the probe table ──────────────────────────────────────────────────────

const Probe = struct {
    name: []const u8,
    /// A CIP request (hex) sent as SendRRData on a registered session, or,
    /// with `raw`, a whole encapsulation frame whose session handle is zero.
    hex: []const u8,
    raw: bool = false,
    /// Open a fresh connection and session for it (the peer may close it).
    fresh: bool = false,
};

const probes = [_]Probe{
    // Encapsulation layer.
    .{ .name = "enc ListServices", .hex = "04 00 00 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00", .raw = true },
    .{ .name = "enc ListIdentity", .hex = "63 00 00 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00", .raw = true },
    .{ .name = "enc ListInterfaces", .hex = "64 00 00 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00", .raw = true },
    .{ .name = "enc NOP", .hex = "00 00 04 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00 de ad be ef", .raw = true },
    .{ .name = "enc unknown command 0x77", .hex = "77 00 00 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00", .raw = true, .fresh = true },
    .{ .name = "enc RegisterSession version 2", .hex = "65 00 04 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00 02 00 00 00", .raw = true, .fresh = true },
    .{ .name = "enc RegisterSession options 1", .hex = "65 00 04 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00 01 00 01 00", .raw = true, .fresh = true },
    .{ .name = "enc SendRRData timeout 10", .hex = "6f 00 14 00 00 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00 00 00 00 00 0a 00 02 00 00 00 00 00 b2 00 04 00 0e 01 20 01", .raw = true },
    .{ .name = "enc SendRRData unregistered session", .hex = "6f 00 14 00 99 00 00 00 00 00 00 00 7a 69 67 2d 65 6e 69 70 00 00 00 00 00 00 00 00 0a 00 02 00 00 00 00 00 b2 00 04 00 01 02 20 01", .raw = true, .fresh = true },

    // Identity (class 0x01).
    .{ .name = "Identity GAA i1", .hex = "01 02 20 01 24 01" },
    .{ .name = "Identity GAA i0", .hex = "01 02 20 01 24 00" },
    .{ .name = "Identity GAS i1 a1", .hex = "0e 03 20 01 24 01 30 01" },
    .{ .name = "Identity GAS i1 a2", .hex = "0e 03 20 01 24 01 30 02" },
    .{ .name = "Identity GAS i1 a3", .hex = "0e 03 20 01 24 01 30 03" },
    .{ .name = "Identity GAS i1 a4", .hex = "0e 03 20 01 24 01 30 04" },
    .{ .name = "Identity GAS i1 a5", .hex = "0e 03 20 01 24 01 30 05" },
    .{ .name = "Identity GAS i1 a6", .hex = "0e 03 20 01 24 01 30 06" },
    .{ .name = "Identity GAS i1 a7", .hex = "0e 03 20 01 24 01 30 07" },
    .{ .name = "Identity GAS i1 a8", .hex = "0e 03 20 01 24 01 30 08" },
    .{ .name = "Identity GAS i1 a9", .hex = "0e 03 20 01 24 01 30 09" },
    .{ .name = "Identity GAS i1 a10", .hex = "0e 03 20 01 24 01 30 0a" },
    .{ .name = "Identity GAS i1 a100", .hex = "0e 03 20 01 24 01 30 64" },
    .{ .name = "Identity GAS i0 a1", .hex = "0e 03 20 01 24 00 30 01" },
    .{ .name = "Identity GAS i0 a2", .hex = "0e 03 20 01 24 00 30 02" },
    .{ .name = "Identity GAS i0 a3", .hex = "0e 03 20 01 24 00 30 03" },
    .{ .name = "Identity GAS i0 a4", .hex = "0e 03 20 01 24 00 30 04" },
    .{ .name = "Identity GAS i0 a5", .hex = "0e 03 20 01 24 00 30 05" },
    .{ .name = "Identity GAS i0 a6", .hex = "0e 03 20 01 24 00 30 06" },
    .{ .name = "Identity GAS i0 a7", .hex = "0e 03 20 01 24 00 30 07" },
    .{ .name = "Identity GAS i2 (no such instance)", .hex = "0e 03 20 01 24 02 30 01" },
    .{ .name = "Identity SAS i1 a7", .hex = "10 03 20 01 24 01 30 07 02 00 41 42" },
    .{ .name = "Identity SAS i1 a1", .hex = "10 03 20 01 24 01 30 01 02 00" },
    .{ .name = "Identity GAL i1", .hex = "03 02 20 01 24 01 02 00 01 00 02 00" },
    .{ .name = "Identity service 0x4b", .hex = "4b 02 20 01 24 01" },
    .{ .name = "Identity Reset bad type", .hex = "05 02 20 01 24 01 63" },
    .{ .name = "Identity Reset type 3", .hex = "05 02 20 01 24 01 03" },
    .{ .name = "Identity Reset no type", .hex = "05 02 20 01 24 01" },
    .{ .name = "Identity Reset two octets", .hex = "05 02 20 01 24 01 63 00" },
    .{ .name = "Assembly Reset", .hex = "05 02 20 04 24 64" },
    .{ .name = "Identity GAS 16-bit class path", .hex = "0e 04 21 00 01 00 24 01 30 01" },

    // Message Router (class 0x02).
    .{ .name = "MsgRouter GAA i1", .hex = "01 02 20 02 24 01" },
    .{ .name = "MsgRouter GAA i0", .hex = "01 02 20 02 24 00" },
    .{ .name = "MsgRouter GAS i1 a1", .hex = "0e 03 20 02 24 01 30 01" },
    .{ .name = "MsgRouter GAS i1 a2", .hex = "0e 03 20 02 24 01 30 02" },
    .{ .name = "MsgRouter GAS i0 a1", .hex = "0e 03 20 02 24 00 30 01" },
    .{ .name = "MsgRouter GAS i0 a2", .hex = "0e 03 20 02 24 00 30 02" },
    .{ .name = "MsgRouter GAS i0 a3", .hex = "0e 03 20 02 24 00 30 03" },
    .{ .name = "MsgRouter GAS i0 a4", .hex = "0e 03 20 02 24 00 30 04" },
    .{ .name = "MsgRouter GAS i0 a5", .hex = "0e 03 20 02 24 00 30 05" },
    .{ .name = "MsgRouter GAS i0 a6", .hex = "0e 03 20 02 24 00 30 06" },
    .{ .name = "MsgRouter GAS i0 a7", .hex = "0e 03 20 02 24 00 30 07" },
    .{ .name = "MsgRouter Multiple_Service_Packet", .hex = "0a 02 20 02 24 01 02 00 06 00 0e 00 0e 03 20 01 24 01 30 01 0e 03 20 01 24 01 30 02" },

    // Assembly (class 0x04), the sample application's instances.
    .{ .name = "Assembly GAA i100", .hex = "01 02 20 04 24 64" },
    .{ .name = "Assembly GAA i0", .hex = "01 02 20 04 24 00" },
    .{ .name = "Assembly GAS i100 a3", .hex = "0e 03 20 04 24 64 30 03" },
    .{ .name = "Assembly GAS i100 a4", .hex = "0e 03 20 04 24 64 30 04" },
    .{ .name = "Assembly GAS i100 a1", .hex = "0e 03 20 04 24 64 30 01" },
    .{ .name = "Assembly GAS i150 a3", .hex = "0e 03 20 04 24 96 30 03" },
    .{ .name = "Assembly GAS i150 a4", .hex = "0e 03 20 04 24 96 30 04" },
    .{ .name = "Assembly GAS i151 a3", .hex = "0e 03 20 04 24 97 30 03" },
    .{ .name = "Assembly GAS i151 a4", .hex = "0e 03 20 04 24 97 30 04" },
    .{ .name = "Assembly GAS i152 a3", .hex = "0e 03 20 04 24 98 30 03" },
    .{ .name = "Assembly GAS i152 a4", .hex = "0e 03 20 04 24 98 30 04" },
    .{ .name = "Assembly GAS i153 a3", .hex = "0e 03 20 04 24 99 30 03" },
    .{ .name = "Assembly GAS i153 a4", .hex = "0e 03 20 04 24 99 30 04" },
    .{ .name = "Assembly GAS i154 a3", .hex = "0e 03 20 04 24 9a 30 03" },
    .{ .name = "Assembly GAS i154 a4", .hex = "0e 03 20 04 24 9a 30 04" },
    .{ .name = "Assembly GAS i155 a3 (no such instance)", .hex = "0e 03 20 04 24 9b 30 03" },
    .{ .name = "Assembly GAS i0 a1", .hex = "0e 03 20 04 24 00 30 01" },
    .{ .name = "Assembly GAS i0 a2", .hex = "0e 03 20 04 24 00 30 02" },
    .{ .name = "Assembly GAS i0 a3", .hex = "0e 03 20 04 24 00 30 03" },
    .{ .name = "Assembly SAS i150 a3 32 octets", .hex = "10 03 20 04 24 96 30 03 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f" },
    .{ .name = "Assembly GAS i150 a3 after set", .hex = "0e 03 20 04 24 96 30 03" },
    .{ .name = "Assembly SAS i150 a3 31 octets", .hex = "10 03 20 04 24 96 30 03 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e" },
    .{ .name = "Assembly SAS i150 a3 33 octets", .hex = "10 03 20 04 24 96 30 03 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f 20" },
    .{ .name = "Assembly SAS i100 a3 (input assembly)", .hex = "10 03 20 04 24 64 30 03 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f" },
    .{ .name = "Assembly SAS i151 a3 10 octets", .hex = "10 03 20 04 24 97 30 03 a0 a1 a2 a3 a4 a5 a6 a7 a8 a9" },
    .{ .name = "Assembly SAS i152 a3 (heartbeat)", .hex = "10 03 20 04 24 98 30 03 01" },
    .{ .name = "Assembly SAS i150 a4 (size)", .hex = "10 03 20 04 24 96 30 04 20 00" },
    .{ .name = "Assembly SAS i150 a3 no data", .hex = "10 03 20 04 24 96 30 03" },
    .{ .name = "Assembly GAS i150 a3 after sets", .hex = "0e 03 20 04 24 96 30 03" },
    .{ .name = "Assembly GAS i100 a3 after sets", .hex = "0e 03 20 04 24 64 30 03" },

    // TCP/IP Interface (0xF5).
    .{ .name = "TcpIp GAA i1", .hex = "01 02 20 f5 24 01" },
    .{ .name = "TcpIp GAA i0", .hex = "01 02 20 f5 24 00" },
    .{ .name = "TcpIp GAS i1 a1", .hex = "0e 03 20 f5 24 01 30 01" },
    .{ .name = "TcpIp GAS i1 a2", .hex = "0e 03 20 f5 24 01 30 02" },
    .{ .name = "TcpIp GAS i1 a3", .hex = "0e 03 20 f5 24 01 30 03" },
    .{ .name = "TcpIp GAS i1 a4", .hex = "0e 03 20 f5 24 01 30 04" },
    .{ .name = "TcpIp GAS i1 a5", .hex = "0e 03 20 f5 24 01 30 05" },
    .{ .name = "TcpIp GAS i1 a6", .hex = "0e 03 20 f5 24 01 30 06" },
    .{ .name = "TcpIp GAS i1 a7", .hex = "0e 03 20 f5 24 01 30 07" },
    .{ .name = "TcpIp GAS i1 a8", .hex = "0e 03 20 f5 24 01 30 08" },
    .{ .name = "TcpIp GAS i1 a9", .hex = "0e 03 20 f5 24 01 30 09" },
    .{ .name = "TcpIp GAS i1 a10", .hex = "0e 03 20 f5 24 01 30 0a" },
    .{ .name = "TcpIp GAS i1 a11", .hex = "0e 03 20 f5 24 01 30 0b" },
    .{ .name = "TcpIp GAS i1 a12", .hex = "0e 03 20 f5 24 01 30 0c" },
    .{ .name = "TcpIp GAS i1 a13", .hex = "0e 03 20 f5 24 01 30 0d" },
    .{ .name = "TcpIp GAS i0 a1", .hex = "0e 03 20 f5 24 00 30 01" },
    .{ .name = "TcpIp GAS i0 a2", .hex = "0e 03 20 f5 24 00 30 02" },
    .{ .name = "TcpIp GAS i0 a3", .hex = "0e 03 20 f5 24 00 30 03" },
    .{ .name = "TcpIp GAS i0 a6", .hex = "0e 03 20 f5 24 00 30 06" },
    .{ .name = "TcpIp GAS i0 a7", .hex = "0e 03 20 f5 24 00 30 07" },
    .{ .name = "EthLink GAS i0 a7", .hex = "0e 03 20 f6 24 00 30 07" },
    .{ .name = "TcpIp GAS i2 a1", .hex = "0e 03 20 f5 24 02 30 01" },
    .{ .name = "TcpIp SAS i1 a6 host name", .hex = "10 03 20 f5 24 01 30 06 03 00 61 62 63" },
    .{ .name = "TcpIp SAS i1 a3 control", .hex = "10 03 20 f5 24 01 30 03 00 00 00 00" },
    .{ .name = "TcpIp SAS i1 a1 status", .hex = "10 03 20 f5 24 01 30 01 00 00 00 00" },
    .{ .name = "TcpIp GAS i1 a6 after set", .hex = "0e 03 20 f5 24 01 30 06" },
    .{ .name = "TcpIp GAS i1 a3 after set", .hex = "0e 03 20 f5 24 01 30 03" },

    // Ethernet Link (0xF6).
    .{ .name = "EthLink GAA i1", .hex = "01 02 20 f6 24 01" },
    .{ .name = "EthLink GAA i0", .hex = "01 02 20 f6 24 00" },
    .{ .name = "EthLink GAS i1 a1", .hex = "0e 03 20 f6 24 01 30 01" },
    .{ .name = "EthLink GAS i1 a2", .hex = "0e 03 20 f6 24 01 30 02" },
    .{ .name = "EthLink GAS i1 a3", .hex = "0e 03 20 f6 24 01 30 03" },
    .{ .name = "EthLink GAS i1 a4", .hex = "0e 03 20 f6 24 01 30 04" },
    .{ .name = "EthLink GAS i1 a5", .hex = "0e 03 20 f6 24 01 30 05" },
    .{ .name = "EthLink GAS i1 a6", .hex = "0e 03 20 f6 24 01 30 06" },
    .{ .name = "EthLink GAS i1 a7", .hex = "0e 03 20 f6 24 01 30 07" },
    .{ .name = "EthLink GAS i1 a8", .hex = "0e 03 20 f6 24 01 30 08" },
    .{ .name = "EthLink GAS i1 a9", .hex = "0e 03 20 f6 24 01 30 09" },
    .{ .name = "EthLink GAS i1 a10", .hex = "0e 03 20 f6 24 01 30 0a" },
    .{ .name = "EthLink GAS i1 a11", .hex = "0e 03 20 f6 24 01 30 0b" },
    .{ .name = "EthLink GAS i0 a1", .hex = "0e 03 20 f6 24 00 30 01" },
    .{ .name = "EthLink GAS i0 a2", .hex = "0e 03 20 f6 24 00 30 02" },
    .{ .name = "EthLink GAS i0 a3", .hex = "0e 03 20 f6 24 00 30 03" },
    .{ .name = "EthLink GAS i2 a1", .hex = "0e 03 20 f6 24 02 30 01" },
    .{ .name = "EthLink SAS i1 a1", .hex = "10 03 20 f6 24 01 30 01 64 00 00 00" },

    // Connection Manager (0x06) and the classes OpENer does not have.
    .{ .name = "ConnMgr GAA i1", .hex = "01 02 20 06 24 01" },
    .{ .name = "ConnMgr GAA i0", .hex = "01 02 20 06 24 00" },
    .{ .name = "ConnMgr GAS i1 a1", .hex = "0e 03 20 06 24 01 30 01" },
    .{ .name = "ConnMgr GAS i1 a2", .hex = "0e 03 20 06 24 01 30 02" },
    .{ .name = "ConnMgr GAS i1 a3", .hex = "0e 03 20 06 24 01 30 03" },
    .{ .name = "ConnMgr GAS i1 a4", .hex = "0e 03 20 06 24 01 30 04" },
    .{ .name = "ConnMgr GAS i1 a5", .hex = "0e 03 20 06 24 01 30 05" },
    .{ .name = "ConnMgr GAS i1 a6", .hex = "0e 03 20 06 24 01 30 06" },
    .{ .name = "ConnMgr GAS i1 a7", .hex = "0e 03 20 06 24 01 30 07" },
    .{ .name = "ConnMgr GAS i0 a1", .hex = "0e 03 20 06 24 00 30 01" },
    .{ .name = "ConnMgr GAS i0 a2", .hex = "0e 03 20 06 24 00 30 02" },
    .{ .name = "Connection GAA i1 (0x05)", .hex = "01 02 20 05 24 01" },
    .{ .name = "Connection GAS i1 a1 (0x05)", .hex = "0e 03 20 05 24 01 30 01" },
    .{ .name = "ConnConfig GAA i1 (0xF3)", .hex = "01 02 20 f3 24 01" },
    .{ .name = "ConnConfig GAS i1 a1 (0xF3)", .hex = "0e 03 20 f3 24 01 30 01" },
    .{ .name = "Port GAA i1 (0xF4)", .hex = "01 02 20 f4 24 01" },
    .{ .name = "Port GAS i1 a1 (0xF4)", .hex = "0e 03 20 f4 24 01 30 01" },
    .{ .name = "Port GAS i0 a1 (0xF4)", .hex = "0e 03 20 f4 24 00 30 01" },
    .{ .name = "Program name GAS i1 a1 (0x64)", .hex = "0e 03 20 64 24 01 30 01" },
    .{ .name = "Unknown class 0x99 GAA", .hex = "01 02 20 99 24 01" },
    .{ .name = "Unknown class 0x99 GAS", .hex = "0e 03 20 99 24 01 30 01" },

    // Malformed requests.
    .{ .name = "empty CIP request", .hex = "" },
    .{ .name = "one octet CIP request", .hex = "0e" },
    .{ .name = "path size 0", .hex = "0e 00" },
    .{ .name = "path size beyond the data", .hex = "0e 05 20 01 24 01" },
    .{ .name = "class segment only", .hex = "0e 01 20 01" },
    .{ .name = "bad segment type", .hex = "0e 02 ff 01 24 01" },
    .{ .name = "no attribute segment", .hex = "0e 02 20 01 24 01" },
    .{ .name = "GAA with trailing data", .hex = "01 02 20 01 24 01 de ad" },
    .{ .name = "GAS with trailing data", .hex = "0e 03 20 01 24 01 30 01 de ad" },
    .{ .name = "symbolic segment", .hex = "0e 03 91 04 61 62 63 64" },
};

// ── the netns plumbing ───────────────────────────────────────────────────

fn runCmd(io: std.Io, argv: []const []const u8) !void {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .environ_map = child_env,
        .stdin = .ignore,
    });
    const term = try child.wait(io);
    switch (term) {
        .exited => |c| if (c == 0) return,
        else => {},
    }
    std.debug.print("command failed: {s} ...\n", .{argv[0]});
    return error.CommandFailed;
}

fn runInNamespace(io: std.Io, gpa: std.mem.Allocator, self_exe: []const u8, args: []const []const u8) !u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &.{ "unshare", "-rnum", self_exe });
    try argv.appendSlice(gpa, args);
    var env = try child_env.?.clone(gpa);
    defer env.deinit();
    try env.put(inner_env, "1");
    var child = std.process.spawn(io, .{
        .argv = argv.items,
        .environ_map = &env,
        .stdin = .ignore,
    }) catch |e| {
        std.debug.print("cannot start unshare: {s}\n", .{@errorName(e)});
        return 2;
    };
    defer child.kill(io);
    const term = try child.wait(io);
    return switch (term) {
        .exited => |c| c,
        else => 3,
    };
}

/// OpENer reads its domain name from /etc/resolv.conf; a fixed file in the
/// private mount namespace keeps that reply the same on every machine.
const resolv_fixture = "modules/enip/tools/opener-resolv.conf";

fn setupNetwork(io: std.Io) !void {
    try runCmd(io, &.{ "mount", "--bind", resolv_fixture, "/etc/resolv.conf" });
    try runCmd(io, &.{ "hostname", og.peer_host });
    try runCmd(io, &.{ "ip", "link", "add", iface, "address", peer_mac_str, "type", "dummy" });
    try runCmd(io, &.{ "ip", "addr", "add", "10.99.0.2/24", "dev", iface });
    try runCmd(io, &.{ "ip", "link", "set", iface, "up" });
    try runCmd(io, &.{ "ip", "link", "set", "lo", "up" });
}

fn peerAddress(port: u16) net.IpAddress {
    return .{ .ip4 = .{ .bytes = og.peer_ip, .port = port } };
}

fn connectPeer(io: std.Io, t: *enip.transport.TcpTransport) !void {
    var tries: usize = 0;
    while (true) : (tries += 1) {
        if (enip.transport.TcpTransport.connect(io, peerAddress(44818))) |c| {
            t.* = c;
            t.setReadTimeout(700);
            return;
        } else |e| {
            if (tries > 50) return e;
            try io.sleep(.fromMilliseconds(100), .awake);
        }
    }
}

// ── the comparison ───────────────────────────────────────────────────────

fn replyText(gpa: std.mem.Allocator, r: og.Reply) ![]const u8 {
    switch (r) {
        .silent => return "silent",
        .closed => return "closed",
        .frame => |f| {
            var w: std.Io.Writer.Allocating = .init(gpa);
            for (f, 0..) |x, i| try w.writer.print("{x:0>2}", .{if (i >= 4 and i < 8) 0 else x});
            return w.written();
        },
    }
}

fn frozenFor(name: []const u8) ?og.Entry {
    for (og.entries) |e| {
        if (std.mem.eql(u8, e.name, name)) return e;
    }
    return null;
}

const Captured = struct { probe: Probe, opener: []const u8, ours: ?[]const u8 };

fn compare(
    gpa: std.mem.Allocator,
    theirs: *Theirs,
    ours: *og.Ours,
    capture: ?*std.ArrayList(Captured),
    break_one: bool,
) !void {
    std.debug.print("-- comparison with the adapter, {d} requests\n", .{probes.len});
    try theirs.reopen(true);
    ours.reopen(true);
    var need_session = false;
    var differing: usize = 0;
    for (probes) |p| {
        if (p.fresh) {
            try theirs.reopen(false);
            ours.reopen(false);
            need_session = true;
        } else if (need_session) {
            try theirs.reopen(true);
            ours.reopen(true);
            need_session = false;
        }
        const entry = og.Entry{ .name = p.name, .request = p.hex, .raw = p.raw, .fresh = p.fresh, .opener = "" };
        var req_buf: [2048]u8 = undefined;
        const req = og.requestFrame(entry, &req_buf);
        var a_buf: [4096]u8 = undefined;
        var b_buf: [4096]u8 = undefined;
        const a = theirs.exchange(req, &a_buf);
        var b = ours.exchange(req, &b_buf);
        if (break_one and std.mem.eql(u8, p.name, "Identity GAS i1 a6")) {
            // The negative control: one octet of one reply, off by one bit.
            if (b == .frame) b.frame[b.frame.len - 1] ^= 0x01;
        }
        if (a == .closed or b == .closed) need_session = true;
        const same = a.same(b);
        const a_text = try replyText(gpa, a);
        const b_text = try replyText(gpa, b);
        var ours_text: ?[]const u8 = null;
        if (!same) {
            differing += 1;
            ours_text = b_text;
            if (og.knownFor(p.name)) |k| {
                checks += 1;
                std.debug.print("  differs ({s}): {s}\n", .{ k.id, p.name });
            } else {
                fail("unlisted difference: {s}", .{p.name});
                std.debug.print("    OpENer {s}\n    ours   {s}\n", .{ a_text, b_text });
            }
        } else {
            checks += 1;
        }
        if (capture) |c| {
            try c.append(gpa, .{ .probe = p, .opener = a_text, .ours = ours_text });
        } else if (frozenFor(p.name)) |fz| {
            check(std.mem.eql(u8, fz.opener, a_text), "OpENer's reply to \"{s}\" is not the frozen one", .{p.name});
            if (ours_text) |t| {
                check(fz.ours != null and std.mem.eql(u8, fz.ours.?, t), "our reply to \"{s}\" is not the frozen one", .{p.name});
            } else {
                check(fz.ours == null, "\"{s}\" no longer differs from OpENer but is frozen as different", .{p.name});
            }
        } else {
            fail("\"{s}\" is not in the frozen table: run with --capture", .{p.name});
        }
    }
    for (og.known) |k| {
        var used = false;
        for (probes) |p| {
            if (std.mem.startsWith(u8, p.name, k.prefix)) used = true;
        }
        check(used, "known-difference row \"{s}\" matches no probe", .{k.prefix});
    }
    std.debug.print("   {d} of {d} replies differ, every one listed\n", .{ differing, probes.len });
}

fn writeCapture(io: std.Io, gpa: std.mem.Allocator, path: []const u8, rows: []const Captured) !void {
    var w: std.Io.Writer.Allocating = .init(gpa);
    const out = &w.writer;
    try out.writeAll(
        \\// SPDX-License-Identifier: MIT
        \\// Written by `zig build interop-enip -- --capture <this file>`; do not edit.
        \\// OpENer 2.3 sample application in a network namespace with a made-up MAC
        \\// address, IP address and host name (see opener_goldens.zig).
        \\pub const Entry = struct {
        \\    name: []const u8,
        \\    request: []const u8,
        \\    raw: bool = false,
        \\    fresh: bool = false,
        \\    opener: []const u8,
        \\    ours: ?[]const u8 = null,
        \\};
        \\
        \\pub const entries = [_]Entry{
        \\
    );
    for (rows) |r| {
        try out.print("    .{{\n        .name = \"{s}\",\n        .request = \"{s}\",\n", .{ r.probe.name, r.probe.hex });
        if (r.probe.raw) try out.writeAll("        .raw = true,\n");
        if (r.probe.fresh) try out.writeAll("        .fresh = true,\n");
        try out.print("        .opener = \"{s}\",\n", .{r.opener});
        if (r.ours) |t| try out.print("        .ours = \"{s}\",\n", .{t});
        try out.writeAll("    },\n");
    }
    try out.writeAll("};\n");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = w.written() });
    std.debug.print("-- wrote {d} entries to {s}\n", .{ rows.len, path });
}

// ── the client against OpENer ────────────────────────────────────────────

fn clientPhase(io: std.Io) !void {
    std.debug.print("-- our Client against OpENer\n", .{});
    var tcp: enip.transport.TcpTransport = undefined;
    try connectPeer(io, &tcp);
    defer tcp.close();
    var buf: [8192]u8 = undefined;
    var c = try enip.Client.init(tcp.transport(), &buf, .{ .routing = .direct });

    // Discovery, before a session exists.
    const ident = try c.listIdentity();
    check(ident.vendor_id == 1 and ident.device_type == 12 and ident.product_code == 65001, "ListIdentity: vendor/type/code {d}/{d}/{d}", .{ ident.vendor_id, ident.device_type, ident.product_code });
    check(ident.revision_major == 2 and ident.revision_minor == 3, "ListIdentity: revision {d}.{d}", .{ ident.revision_major, ident.revision_minor });
    check(ident.serial_number == 123456789, "ListIdentity: serial {d}", .{ident.serial_number});
    check(std.mem.eql(u8, ident.product_name, "OpENer PC"), "ListIdentity: name \"{s}\"", .{ident.product_name});
    check(ident.state == .unimplemented, "ListIdentity: state {d}", .{@backingInt(ident.state)});
    check(ident.socket_address.port == 44818 and std.mem.eql(u8, &ident.socket_address.addr, &og.peer_ip), "ListIdentity: socket address", .{});
    const svc = try c.listServices();
    check(svc.capability_flags & encap.Service.supports_tcp_encapsulation != 0, "ListServices: TCP bit", .{});
    check(svc.capability_flags & encap.Service.supports_class_0_1_udp != 0, "ListServices: Class 0/1 UDP bit", .{});
    check(std.mem.startsWith(u8, svc.name, "Communications"), "ListServices: name", .{});

    // The same over UDP, unicast to the interface (a broadcast would work the
    // same, but this sweep must reach only the peer in the namespace).
    {
        var udp = try enip.transport.UdpDiscovery.open(io, .{});
        defer udp.close();
        udp.setRecvTimeout(1000);
        var req: [32]u8 = undefined;
        const wire = try enip.client.encodeListIdentityRequest("udp-test".*, &req);
        try udp.send(.{ .v4 = og.peer_ip }, 44818, wire);
        var rb: [512]u8 = undefined;
        if (try udp.receive(&rb)) |d| {
            const u = try enip.client.decodeListIdentityReply(d.bytes);
            check(u.serial_number == ident.serial_number and std.mem.eql(u8, u.product_name, ident.product_name) and u.vendor_id == ident.vendor_id, "UDP ListIdentity equals the TCP one", .{});
        } else fail("UDP ListIdentity: no answer", .{});
    }

    _ = try c.registerSession();

    // Attributes: Identity, TCP/IP, Ethernet Link, Assembly.
    const serial = try c.getAttributeSingle(1, 1, 6);
    check(std.mem.readInt(u32, serial[0..4], .little) == 123456789, "Identity serial over Get_Attribute_Single", .{});
    const all = try c.getAttributesAll(1, 1);
    check(all.len == 15 + 9 and std.mem.eql(u8, all[15..], "OpENer PC"), "Identity Get_Attributes_All", .{});
    const host = try c.getAttributeSingle(0xF5, 1, 6);
    check(std.mem.startsWith(u8, host[2..], og.peer_host), "TCP/IP host name", .{});
    const mac = try c.getAttributeSingle(0xF6, 1, 3);
    check(std.mem.eql(u8, mac, &og.peer_mac), "Ethernet Link MAC", .{});
    const sz = try c.getAttributeSingle(4, 100, 4);
    check(std.mem.readInt(u16, sz[0..2], .little) == 32, "assembly 100 size", .{});

    // Set where allowed, and read it back.
    var pattern: [32]u8 = undefined;
    for (&pattern, 0..) |*b, i| b.* = @intCast(0xA0 + i);
    try c.setAttributeSingle(4, 150, 3, &pattern);
    const back = try c.getAttributeSingle(4, 150, 3);
    check(std.mem.eql(u8, back, &pattern), "assembly 150 reads back what was set", .{});

    // Refusals, with the status each gives.
    // The Identity and Ethernet Link objects have no Set_Attribute_Single at all.
    expectRefused(&c, "Set on the Identity object", 1, 1, 7, "xy", .service_not_supported);
    expectRefused(&c, "Set of 31 octets on assembly 150", 4, 150, 3, pattern[0..31], .not_enough_data);
    expectRefused(&c, "Set of 33 octets on assembly 150", 4, 150, 3, (pattern ++ [1]u8{0})[0..33], .too_much_data);
    expectRefused(&c, "Set on the size attribute", 4, 150, 4, &.{ 0x20, 0 }, .attribute_not_settable);
    expectRefused(&c, "Set on the Ethernet Link", 0xF6, 1, 1, &.{ 0, 0, 0, 0 }, .service_not_supported);
    if (c.getAttributeSingle(0x99, 1, 1)) |_| fail("a class that does not exist answered", .{}) else |_| {}

    // The classes the survey said OpENer serves and it does not.
    for ([_]u32{ 0x05, 0xF3, 0xF4 }) |class| {
        if (c.getAttributesAll(class, 1)) |_| fail("class 0x{x:0>2} answered", .{class}) else |e| check(e == error.CipError, "class 0x{x:0>2}: {s}", .{ class, @errorName(e) });
    }

    // An explicit (Class 3) connection through the Connection Manager.
    const conn = try c.forwardOpen(.{ .size = 100, .rpi = 2_000_000, .connection_serial = 0x4242 });
    check(conn.o_to_t_id != 0, "Forward_Open: connection id", .{});
    var req: [64]u8 = undefined;
    const wire = try enip.cip.getAttributeSingle(1, 1, 6, &req);
    const reply = try c.sendConnectedCip(wire);
    check(reply.general_status.isSuccess() and std.mem.readInt(u32, reply.data[0..4], .little) == 123456789, "connected Get_Attribute_Single", .{});
    try c.forwardClose();
    if (c.sendConnectedCip(wire)) |_| fail("connected message after Forward_Close", .{}) else |_| {}
    // A second open with the same serial works again once closed.
    _ = try c.forwardOpen(.{ .size = 100, .rpi = 2_000_000, .connection_serial = 0x4242 });
    try c.forwardClose();
}

fn expectRefused(c: *enip.Client, what: []const u8, class: u32, inst: u32, attr: u32, value: []const u8, want: enip.cip.GeneralStatus) void {
    var req: [256]u8 = undefined;
    const wire = enip.cip.setAttributeSingle(class, inst, attr, value, &req) catch {
        fail("{s}: cannot encode", .{what});
        return;
    };
    const reply = c.sendCip(wire) catch |e| {
        fail("{s}: {s}", .{ what, @errorName(e) });
        return;
    };
    check(reply.general_status == want, "{s}: status 0x{x:0>2}, wanted 0x{x:0>2}", .{ what, @backingInt(reply.general_status), @backingInt(want) });
}

// ── Class 1 I/O ──────────────────────────────────────────────────────────

fn nowUs(io: std.Io) u64 {
    const t = std.Io.Timestamp.now(io, .awake);
    return @intCast(@divTrunc(t.nanoseconds, 1000));
}

fn ioPhase(io: std.Io, gpa: std.mem.Allocator) !void {
    _ = gpa;
    std.debug.print("-- Class 1 I/O against the Exclusive Owner connection\n", .{});
    var tcp: enip.transport.TcpTransport = undefined;
    try connectPeer(io, &tcp);
    defer tcp.close();
    var buf: [8192]u8 = undefined;
    var c = try enip.Client.init(tcp.transport(), &buf, .{ .routing = .direct });
    _ = try c.registerSession();

    // Our UDP sockets: one to send O->T from, one for T->O (port 2223, named
    // to the target in a Sockaddr Info item, since OpENer itself holds 2222).
    const t_to_o_port: u16 = 2223;
    var rx = try net.IpAddress.bind(&.{ .ip4 = .{ .bytes = og.peer_ip, .port = t_to_o_port } }, io, .{ .mode = .dgram });
    defer rx.close(io);
    var tx = try net.IpAddress.bind(&.{ .ip4 = .{ .bytes = og.peer_ip, .port = 0 } }, io, .{ .mode = .dgram });
    defer tx.close(io);

    // Forward_Open: class 1, cyclic, 100 ms, assembly 150 out (32 octets +
    // 2 count + 4 header), assembly 100 in (32 + 2), configuration 151.
    const rpi: u32 = 100_000;
    var path = [_]u8{ 0x20, 0x04, 0x24, 0x97, 0x2C, 0x96, 0x2C, 0x64 };
    const fo = enip.connmgr.ForwardOpen{
        .o_to_t_connection_id = 0,
        .t_to_o_connection_id = 0x1234_0001,
        .connection_serial = 0x77,
        .originator_vendor_id = 0x1234,
        .originator_serial = 0xABCD_0001,
        .o_to_t_rpi = rpi,
        .o_to_t_params = .{ .size = 38, .variable = false, .connection_type = .point_to_point },
        .t_to_o_rpi = rpi,
        .t_to_o_params = .{ .size = 34, .variable = false, .connection_type = .point_to_point },
        .transport_class = .{ .server = true, .trigger = 0, .class = 1 },
        .connection_path = &path,
    };
    var wire_buf: [256]u8 = undefined;
    const wire = try fo.wrap(&wire_buf);

    // The request by hand, to add the Sockaddr Info (T->O) item.
    var sa: [16]u8 = undefined;
    const sa_bytes = try (encap.SocketAddress{ .port = t_to_o_port, .addr = og.peer_ip }).encode(&sa);
    const base = cpf.unconnectedItems(wire);
    const items = [_]cpf.Item{ base[0], base[1], .{ .type_id = .sockaddr_info_t_to_o, .data = sa_bytes } };
    var env_buf: [512]u8 = undefined;
    const env = try cpf.encodeEnvelope(cpf.cip_interface_handle, 0, &items, &env_buf);
    var msg_buf: [1024]u8 = undefined;
    const framed = try encap.encode(.{
        .command = .send_rr_data,
        .session_handle = c.session_handle,
        .status = .success,
        .sender_context = "zig-enip".*,
        .options = 0,
        .data = env,
        .total_len = 0,
    }, &msg_buf);
    try tcp.transport().write(framed);
    var rbuf: [1024]u8 = undefined;
    const n = try tcp.transport().read(&rbuf);
    const rmsg = try encap.decode(rbuf[0..n]);
    var storage: [8]cpf.Item = undefined;
    const renv = try cpf.decodeEnvelope(rmsg.data, &storage);
    const rep = try enip.cip.Reply.decode(renv.list.dataItem().?.data);
    if (!rep.general_status.isSuccess()) {
        fail("Forward_Open of the I/O connection: status 0x{x:0>2}, additional {x}", .{ @backingInt(rep.general_status), rep.additional_status });
        return;
    }
    const fr = try enip.connmgr.ForwardOpenReply.decode(rep.data);
    std.debug.print("   opened: O->T id 0x{x}, T->O id 0x{x}, API {d}/{d} us\n", .{ fr.o_to_t_connection_id, fr.t_to_o_connection_id, fr.o_to_t_api, fr.t_to_o_api });
    check(fr.t_to_o_connection_id == 0x1234_0001 and fr.o_to_t_connection_id != 0, "connection ids: ours kept, one granted", .{});

    // The originator's end of the engine.
    var conn = enip.implicit.Connection.init(.{
        .class = .class1,
        .trigger = .cyclic,
        .produce_id = fr.o_to_t_connection_id,
        .consume_id = fr.t_to_o_connection_id,
        .produce_rpi_us = rpi,
        .consume_rpi_us = rpi,
        .produce_header = true,
        .consume_header = false,
        .consume_len = 32,
    }, nowUs(io));

    var payload: [32]u8 = undefined;
    var got_data: usize = 0;
    var last_in: [32]u8 = @splat(0);
    var sent: usize = 0;
    const start = nowUs(io);
    while (nowUs(io) - start < 1_500_000) {
        const now = nowUs(io);
        for (&payload, 0..) |*b, i| b.* = @intCast((i + sent) & 0xFF);
        var out: [128]u8 = undefined;
        if (try conn.produce(now, &payload, true, true, &out)) |d| {
            try tx.send(io, &peerAddress(2222), d);
            sent += 1;
        }
        var rb: [256]u8 = undefined;
        const m = rx.receiveTimeout(io, &rb, .{ .duration = .{ .raw = .fromMilliseconds(20), .clock = .awake } }) catch |e| switch (e) {
            error.Timeout => continue,
            else => return e,
        };
        switch (conn.receive(nowUs(io), m.data)) {
            .data => |dd| {
                got_data += 1;
                @memcpy(&last_in, dd.payload[0..32]);
            },
            .heartbeat => {},
            .dropped => |why| fail("T->O datagram dropped: {s}", .{@tagName(why)}),
        }
    }
    check(sent >= 10, "originator sent {d} datagrams", .{sent});
    check(got_data >= 10, "received {d} T->O datagrams", .{got_data});
    std.debug.print("   sent {d}, received {d}; last T->O data {x}\n", .{ sent, got_data, &last_in });

    // What we produced is what OpENer's output assembly now holds (the last
    // datagram or the one before it: an ascending run from some start), and
    // the sample application hands it back as its input assembly.
    const out_asm = try c.getAttributeSingle(4, 150, 3);
    check(isRun(out_asm), "assembly 150 holds a run we sent", .{});
    printHex("   assembly 150: ", out_asm);
    const in_asm = try c.getAttributeSingle(4, 100, 3);
    check(isRun(in_asm) and isRun(&last_in), "assembly 100 and the T->O data are runs we sent", .{});
    printHex("   assembly 100: ", in_asm);

    // Close it; the target stops producing.
    var path2 = [_]u8{ 0x20, 0x06, 0x24, 0x01 };
    const fc = enip.connmgr.ForwardClose{
        .connection_serial = 0x77,
        .originator_vendor_id = 0x1234,
        .originator_serial = 0xABCD_0001,
        .connection_path = &path2,
    };
    var fcb: [128]u8 = undefined;
    const r = try c.sendCip(try fc.wrap(&fcb));
    check(r.general_status.isSuccess(), "Forward_Close of the I/O connection: 0x{x:0>2}", .{@backingInt(r.general_status)});
    // Whatever was in flight arrives, then nothing for a good while.
    var drained: usize = 0;
    while (drained < 50) : (drained += 1) {
        var rb: [256]u8 = undefined;
        _ = rx.receiveTimeout(io, &rb, .{ .duration = .{ .raw = .fromMilliseconds(250), .clock = .awake } }) catch break;
    }
    check(drained < 50, "the target kept producing after Forward_Close", .{});
}

/// Bytes `k, k+1, k+2, ...` (what the originator above sends).
fn isRun(b: []const u8) bool {
    if (b.len != 32) return false;
    for (b, 0..) |x, i| {
        if (x != @as(u8, @truncate(@as(usize, b[0]) + i))) return false;
    }
    return true;
}

// ── main ─────────────────────────────────────────────────────────────────

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    child_env = init.environ_map;

    var capture_path: ?[]const u8 = null;
    var break_one = false;
    var opener: []const u8 = default_opener;
    var forward: std.ArrayList([]const u8) = .empty;
    defer forward.deinit(gpa);
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--capture")) {
            capture_path = args.next() orelse return 2;
            try forward.append(gpa, arg);
            try forward.append(gpa, capture_path.?);
        } else if (std.mem.eql(u8, arg, "--break")) {
            break_one = true;
            try forward.append(gpa, arg);
        } else if (std.mem.eql(u8, arg, "--opener")) {
            opener = args.next() orelse return 2;
            try forward.append(gpa, arg);
            try forward.append(gpa, opener);
        } else {
            std.debug.print("unknown argument \"{s}\"\n", .{arg});
            return 2;
        }
    }

    if (init.environ_map.get(inner_env) == null) {
        var exe_buf: [std.fs.max_path_bytes]u8 = undefined;
        const n = try std.process.executablePath(io, &exe_buf);
        return runInNamespace(io, gpa, exe_buf[0..n], forward.items);
    }
    return inner(io, init.arena.allocator(), opener, capture_path, break_one);
}

fn inner(io: std.Io, gpa: std.mem.Allocator, opener: []const u8, capture_path: ?[]const u8, break_one: bool) !u8 {
    std.Io.Dir.cwd().access(io, opener, .{}) catch {
        std.debug.print("OpENer is not built at {s}: run modules/enip/tools/opener.sh\n", .{opener});
        return 2;
    };
    try setupNetwork(io);
    var peer = try std.process.spawn(io, .{
        .argv = &.{ "timeout", "120", opener, iface },
        .environ_map = child_env,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer peer.kill(io);

    var tcp: enip.transport.TcpTransport = undefined;
    try connectPeer(io, &tcp);
    defer tcp.close();

    var fx: og.Fixture = .{};
    fx.init();
    var ours: og.Ours = .{ .adapter = &fx.adapter };
    var theirs = Theirs{ .tcp = &tcp, .io = io };

    var rows: std.ArrayList(Captured) = .empty;
    try compare(gpa, &theirs, &ours, if (capture_path != null) &rows else null, break_one);
    if (capture_path) |p| try writeCapture(io, gpa, p, rows.items);

    try clientPhase(io);
    try ioPhase(io, gpa);

    std.debug.print("{d} checks, {d} failed\n", .{ checks, failures });
    return if (failures == 0) 0 else 1;
}
