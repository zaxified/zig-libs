// SPDX-License-Identifier: MIT

//! The socket: options that must precede `bind`, batched receive, GSO send with
//! a fallback, and the steering program. The handle is a `std.Io.net.Socket`,
//! so everything of `std.Io` still works on it.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Io = std.Io;
const net = std.Io.net;
const IpAddress = net.IpAddress;
const control = @import("control.zig");
const steer = @import("steer.zig");

const Meta = control.Meta;
const SockAddr = control.SockAddr;
const Outgoing = control.Outgoing;
const QueuedError = control.QueuedError;
const Queued = control.Queued;
const sof = control.sof;

/// Most datagrams one `receive` returns and one system call carries.
pub const batch_max = 64;
/// Most segments of one GSO send (`UDP_MAX_SEGMENTS`).
pub const segments_max = 64;
/// The largest UDP payload over IPv4.
pub const payload_max = 65507;

pub const DontFragment = enum {
    /// The kernel's default: path MTU discovery from ICMP, fragmentation by it.
    off,
    /// `IP_PMTUDISC_PROBE` / `IPV6_PMTUDISC_PROBE`: not fragmented, ICMP
    /// "fragmentation needed" not believed.
    /// A datagram above the interface MTU is `error.MessageOversize`.
    probe,
};

pub const Options = struct {
    /// `SO_REUSEPORT`: several sockets share one port (one per worker).
    reuse_port: bool = false,
    /// `IPV6_V6ONLY`; null keeps the system's default. false = dual stack.
    ip6_only: ?bool = null,
    /// Report the local address and interface of every datagram.
    pktinfo: bool = true,
    /// Report the ECN bits of every datagram.
    ecn: bool = true,
    /// Let the kernel coalesce datagrams of one flow (`UDP_GRO`). Give every
    /// receive slot 64 KiB or datagrams are truncated.
    gro: bool = true,
    /// Send with `UDP_SEGMENT` where the kernel and the device take it.
    gso: bool = true,
    dont_fragment: DontFragment = .probe,
    /// Report when the kernel received each datagram (`SO_TIMESTAMPNS`,
    /// `Meta.timestamp`).
    timestamps: bool = false,
    /// Queue the ICMP and local errors of this socket (`IP_RECVERR`,
    /// `IPV6_RECVERR`) for `takeErrors`. Off by default. While on:
    ///
    /// - an error is also reported to unconnected sockets; `send` and `trySend`
    ///   send the datagram again (8 tries in all) rather than report an earlier
    ///   one's, and `receive` returns an EMPTY slice when errors are queued;
    /// - "too big" may be the datagram's own, so it is sent only once more: the
    ///   queue then holds two entries or more for one refused datagram;
    /// - queued errors are charged to the receive buffer: a caller that never
    ///   calls `takeErrors` in time loses datagrams that arrive;
    /// - `receive` polls (see there), and returns at once while the queue holds
    ///   anything: take the errors, or it spins.
    recv_errors: bool = false,
    /// Allow `Outgoing.tx_timestamp` (`SO_TIMESTAMPING`): when a marked
    /// message left is queued for `takeQueued`. Only marked messages are
    /// stamped, so only the sender decides how much is queued. While on,
    /// `receive` polls and returns at once (empty) while the queue holds
    /// anything, as with `recv_errors`; entries are charged to the receive
    /// buffer: take them.
    tx_timestamps: bool = false,
    /// Report when the network card received each datagram
    /// (`Meta.hardware_timestamp`). The card has to be told to stamp by
    /// somebody with the privilege (`SIOCSHWTSTAMP`); without that nothing is
    /// reported.
    rx_hardware_timestamps: bool = false,
    /// `SO_RCVBUF` / `SO_SNDBUF`; the kernel doubles the value and caps it at
    /// `net.core.rmem_max` / `wmem_max`.
    recv_buffer: ?u31 = null,
    send_buffer: ?u31 = null,
    /// Report the count of datagrams the kernel dropped (`SO_RXQ_OVFL`); see
    /// `Socket.drop_counter`.
    drop_counter: bool = true,
};

pub const WrapOptions = struct {
    /// With false, a handle that IS a kernel descriptor has to be blocking and
    /// without `SO_RCVTIMEO`: `std.Io.Threaded` calls EAGAIN unreachable, and
    /// this mode may not look at the descriptor.
    ///
    /// false: the handle is not a kernel descriptor, or must not be touched
    /// directly (a simulated `std.Io`, a fiber runtime with its own ring).
    /// Then `receive` is one `std.Io` operation per call and `send` is one
    /// message per segment through `std.Io`; ECN, source address, interface,
    /// GSO, GRO, the metadata and steering are not available.
    syscalls: bool = true,
};

pub const BindError = error{
    AccessDenied,
    AddressInUse,
    AddressUnavailable,
    AddressFamilyUnsupported,
    SystemResources,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    /// The kernel refused one of the options.
    OptionUnsupported,
    Unexpected,
};

/// What `adopt` can say.
pub const AdoptError = error{
    /// No socket, or not one of UDP over IPv4 or IPv6.
    NotUdpSocket,
    /// It has no port yet: `bind` it first.
    NotBound,
    /// It has a peer (`connect(2)`), so it reaches nobody else.
    Connected,
    /// The kernel refused one of the options.
    OptionUnsupported,
    SystemResources,
    Unexpected,
};

pub const SendError = error{
    AccessDenied,
    AddressFamilyMismatch,
    AddressFamilyUnsupported,
    AddressUnavailable,
    /// The datagram is larger than what the socket may send.
    MessageOversize,
    NetworkDown,
    NetworkUnreachable,
    HostUnreachable,
    SystemResources,
    /// A connected socket only: the peer answered an earlier datagram with
    /// ICMP port unreachable.
    ConnectionRefused,
    /// A connected socket only: ICMP protocol unreachable or parameter problem.
    ProtocolError,
    /// Destination port 0, or EINVAL or EIO from the kernel to a plain message.
    Rejected,
    Unexpected,
} || Io.Cancelable;

/// What `trySend` can say: it never waits, so also that it would have to.
pub const TrySendError = SendError || error{
    WouldBlock,
    /// A socket wrapped with `.syscalls = false` has no way not to wait.
    OptionUnsupported,
};

pub const ReceiveError = net.Socket.ReceiveTimeoutError || error{
    /// A socket that was connected when wrapped, as in `SendError`: what an
    /// ICMP message said about an earlier datagram, once. So are the three
    /// below, `MessageOversize` (the path's MTU) and `NetworkDown`. A socket
    /// connected after `wrap` reports them as `Unexpected`.
    ConnectionRefused,
    AccessDenied,
    HostUnreachable,
    NetworkUnreachable,
    ProtocolError,
};

/// What `tryReceive` can say: one that waits for nothing cannot time out or be
/// canceled.
pub const TryReceiveError = DrainError || error{
    /// A socket wrapped with `.syscalls = false` has no way not to wait.
    OptionUnsupported,
};

const DrainError = error{
    SystemResources,
    NetworkDown,
    /// These are as in `ReceiveError`.
    ConnectionRefused,
    AccessDenied,
    HostUnreachable,
    NetworkUnreachable,
    MessageOversize,
    ProtocolError,
    Unexpected,
};

pub const SteerError = error{ AccessDenied, OptionUnsupported, Unexpected };

pub const TakeErrorsError = error{
    /// A socket wrapped with `.syscalls = false`.
    OptionUnsupported,
    SystemResources,
    Unexpected,
};

/// Test seam (`Socket.receive_fault`): after `after` receive system calls, the
/// next `count` answer `errno` without being made.
pub const ReceiveFault = struct { errno: linux.E, after: u8 = 0, count: u16 = 1 };

/// What `sendMany` and `trySendMany` did.
pub const Sent = struct {
    /// Messages that left whole, from the start of the slice.
    count: usize,
    /// Octets of `messages[count]` that left: whole segments of a message with
    /// `segment_size`, else 0.
    part: usize = 0,
    /// Why `messages[count]` did not (all of it) leave; null when every message
    /// considered did.
    err: ?TrySendError = null,
};

/// One received message: with GRO it is a run of datagrams from one peer.
pub const Datagram = struct {
    from: IpAddress,
    /// Points into the buffer given to `receive`.
    data: []u8,
    meta: Meta,
    /// The slot was too small: the end of the payload is lost.
    truncated: bool,
    /// The control buffer was too small (`MSG_CTRUNC`): `meta` is incomplete.
    control_truncated: bool,

    /// The datagrams inside `data`. Look at `truncated` and `control_truncated`
    /// first: a cut run ends in a short piece that looks like a datagram, and a
    /// run whose control data was lost looks like one big datagram. Slots under
    /// 64 KiB with `gro` on are the usual way there.
    pub fn segments(d: *const Datagram) Segments {
        return .{ .rest = d.data, .size = d.meta.segment_size };
    }
};

pub const Segments = struct {
    rest: []u8,
    size: u16,
    done: bool = false,

    pub fn next(it: *Segments) ?[]u8 {
        if (it.done) return null;
        const n = if (it.size == 0) it.rest.len else @min(it.size, it.rest.len);
        const segment = it.rest[0..n];
        it.rest = it.rest[n..];
        if (it.rest.len == 0) it.done = true;
        return segment;
    }
};

/// Where `receive` puts things; all memory is the caller's. Make it with
/// `init`.
pub const Batch = struct {
    datagrams: []Datagram,
    controls: []Control,
    buffer: []u8,

    pub const Control = struct { bytes: [control.receive_control_len]u8 align(linux.cmsg_align) };

    /// `datagrams.len` slots (at most `batch_max` are used), each with an equal
    /// share of `buffer`. `controls` has to be at least as long as `datagrams`;
    /// a shorter one limits the slots.
    pub fn init(datagrams: []Datagram, controls: []Control, buffer: []u8) Batch {
        const n = @min(datagrams.len, controls.len, batch_max);
        return .{ .datagrams = datagrams[0..n], .controls = controls[0..n], .buffer = buffer };
    }

    fn slot(b: Batch, i: usize) []u8 {
        const each = b.buffer.len / b.datagrams.len;
        return b.buffer[i * each ..][0..each];
    }
};

/// One thread may receive while another sends. Two threads sending on one
/// socket race on `gso`.
pub const Socket = struct {
    net: net.Socket,
    /// GSO is still tried. Cleared for good by a refusal that a plain send of
    /// the same data did not get.
    gso: bool,
    /// The socket coalesces what it receives.
    gro: bool,
    /// `Meta.drops` will be reported (false also for a wrapped socket that did
    /// not ask for it, and under an emulator without the option).
    drop_counter: bool,
    syscalls: bool,
    /// `receive` polls instead of waiting through `io`; see there.
    own_wait: bool = false,
    /// `Options.recv_errors`.
    errors: bool = false,
    /// `Options.tx_timestamps`.
    stamps: bool = false,
    /// What `adopt` found in `IP_TOS` and `IPV6_TCLASS`; sent beside each ECN mark.
    dscp: control.Dscp = .{},
    /// Test seam: the errno the next `report_faults` send calls answer, as a
    /// pending ICMP report does.
    report_fault: if (builtin.is_test) linux.E else void = if (builtin.is_test) .CONNREFUSED else {},
    report_faults: if (builtin.is_test) u8 else void = if (builtin.is_test) 0 else {},
    /// Test seam: for `recvmmsg` and the `recvmsg` of the error queue.
    receive_fault: if (builtin.is_test) ?*ReceiveFault else void = if (builtin.is_test) null else {},
    /// Test seam: the errno every GSO `sendmsg` answers instead of sending.
    gso_fault: if (builtin.is_test) ?linux.E else void = if (builtin.is_test) null else {},
    /// Test seam: how many `sendmsg` calls answer EAGAIN first.
    again_faults: if (builtin.is_test) u8 else void = if (builtin.is_test) 0 else {},
    /// Test seam: how many calls go through before `again_faults` apply.
    again_after: if (builtin.is_test) u8 else void = if (builtin.is_test) 0 else {},
    /// Test seam: how many GSO sends go through before `gso_fault` applies.
    gso_after: if (builtin.is_test) u8 else void = if (builtin.is_test) 0 else {},
    /// Test seam: the control room `receive` offers, to force `MSG_CTRUNC`.
    control_cap: if (builtin.is_test) usize else void =
        if (builtin.is_test) control.receive_control_len else {},

    fn controlRoom(s: *const Socket) usize {
        return if (builtin.is_test) s.control_cap else control.receive_control_len;
    }

    fn injected(s: *const Socket) ?linux.E {
        if (builtin.is_test) if (s.receive_fault) |f| {
            if (f.after != 0) {
                f.after -= 1;
            } else if (f.count != 0) {
                f.count -= 1;
                return f.errno;
            }
        };
        return null;
    }

    /// The bound address, with the port the kernel chose when 0 was asked.
    pub fn address(s: *const Socket) IpAddress {
        return s.net.address;
    }

    /// A socket somebody else made. With `syscalls` the features are probed on
    /// it but no option is set; what `receive` cannot use `std.Io` for
    /// (non-blocking, `SO_RCVTIMEO`, connected) is looked up here, once.
    pub fn wrap(socket: net.Socket, opts: WrapOptions) Socket {
        const errors = opts.syscalls and
            (getOption(socket.handle, linux.SOL.IP, linux.IP.RECVERR) == 1 or
                getOption(socket.handle, linux.SOL.IPV6, linux.IPV6.RECVERR) == 1);
        const stamps = opts.syscalls and
            (getOption(socket.handle, linux.SOL.SOCKET, linux.SO.TIMESTAMPING_OLD) orelse 0) & sof.opt_id != 0;
        return .{
            .net = socket,
            .gso = opts.syscalls and hasSegment(socket.handle),
            .gro = opts.syscalls and getOption(socket.handle, linux.IPPROTO.UDP, linux.UDP.GRO) == 1,
            .drop_counter = opts.syscalls and getOption(socket.handle, linux.SOL.SOCKET, linux.SO.RXQ_OVFL) == 1,
            .syscalls = opts.syscalls,
            .own_wait = errors or stamps or (opts.syscalls and needsOwnWait(socket.handle)),
            .errors = errors,
            .stamps = stamps,
        };
    }

    /// A UDP socket with `opts`, bound to `addr`. The system calls go to the
    /// kernel directly: `io` is not asked, because `std.Io` has no way to set
    /// an option before `bind`.
    pub fn bind(io: Io, addr: IpAddress, opts: Options) BindError!Socket {
        _ = io;
        const family: u32 = switch (addr) {
            .ip4 => linux.AF.INET,
            .ip6 => linux.AF.INET6,
        };
        const rc = linux.socket(family, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, linux.IPPROTO.UDP);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .ACCES, .PERM => return error.AccessDenied,
            .AFNOSUPPORT => return error.AddressFamilyUnsupported,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOBUFS, .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);

        if (opts.reuse_port) try setOption(fd, linux.SOL.SOCKET, linux.SO.REUSEPORT, 1);
        const v6 = family == linux.AF.INET6;
        if (v6) if (opts.ip6_only) |only| try setOption(fd, linux.SOL.IPV6, linux.IPV6.V6ONLY, @intFromBool(only));
        const extras = try configure(fd, v6, opts);

        var storage: SockAddr = undefined;
        var len = storage.set(addr);
        switch (linux.errno(linux.bind(fd, &storage.any, len))) {
            .SUCCESS => {},
            .ACCES, .PERM => return error.AccessDenied,
            .ADDRINUSE => return error.AddressInUse,
            .ADDRNOTAVAIL, .NODEV => return error.AddressUnavailable,
            .AFNOSUPPORT => return error.AddressFamilyUnsupported,
            .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
        len = @sizeOf(SockAddr);
        if (linux.errno(linux.getsockname(fd, &storage.any, &len)) != .SUCCESS) return error.Unexpected;
        return .{
            .net = .{ .handle = fd, .address = storage.get() },
            .gso = opts.gso and hasSegment(fd),
            .gro = extras.gro,
            .drop_counter = extras.drop_counter,
            .syscalls = true,
            // `std.Io.Threaded` has no name for an ICMP refusal.
            .own_wait = opts.recv_errors or opts.tx_timestamps,
            .errors = opts.recv_errors,
            .stamps = opts.tx_timestamps,
        };
    }

    /// The options of `opts` that do not have to precede `bind`. `v6`: the socket is of family IPv6.
    fn configure(fd: linux.fd_t, v6: bool, opts: Options) error{OptionUnsupported}!struct { drop_counter: bool, gro: bool } {
        if (opts.pktinfo) {
            try setOption(fd, linux.SOL.IP, linux.IP.PKTINFO, 1);
            if (v6) try setOption(fd, linux.SOL.IPV6, linux.IPV6.RECVPKTINFO, 1);
        }
        if (opts.ecn) {
            try setOption(fd, linux.SOL.IP, linux.IP.RECVTOS, 1);
            if (v6) try setOption(fd, linux.SOL.IPV6, linux.IPV6.RECVTCLASS, 1);
        }
        if (opts.dont_fragment == .probe) {
            try setOption(fd, linux.SOL.IP, linux.IP.MTU_DISCOVER, linux.IP.PMTUDISC_PROBE);
            if (v6) try setOption(fd, linux.SOL.IPV6, linux.IPV6.MTU_DISCOVER, linux.IPV6.PMTUDISC_PROBE);
        }
        if (opts.timestamps) try setOption(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, 1);
        var stamping: u32 = 0;
        // Reporting only: a message asks for its own stamp.
        if (opts.tx_timestamps)
            stamping |= sof.software | sof.raw_hardware | sof.opt_id | sof.opt_tsonly | sof.opt_tx_swhw;
        if (opts.rx_hardware_timestamps) stamping |= sof.rx_hardware | sof.raw_hardware;
        if (stamping != 0) try setOption(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPING_OLD, stamping);
        if (opts.recv_errors) {
            try setOption(fd, linux.SOL.IP, linux.IP.RECVERR, 1);
            if (v6) try setOption(fd, linux.SOL.IPV6, linux.IPV6.RECVERR, 1);
        }
        if (opts.recv_buffer) |n| try setOption(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, n);
        if (opts.send_buffer) |n| try setOption(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, n);
        // The counter and GRO are extras: a socket without them is still good.
        var drop_counter = false;
        if (opts.drop_counter) drop_counter = if (setOption(fd, linux.SOL.SOCKET, linux.SO.RXQ_OVFL, 1)) |_| true else |_| false;
        // A kernel without GRO just receives one datagram at a time.
        var gro = false;
        if (opts.gro) gro = if (setOption(fd, linux.IPPROTO.UDP, linux.UDP.GRO, 1)) |_| true else |_| false;
        return .{ .drop_counter = drop_counter, .gro = gro };
    }

    /// A UDP socket somebody else made and bound (socket activation, another network namespace, options
    /// that need a privilege the program has given up), made ready as `bind` would have: `opts` are set on it,
    /// but for `reuse_port` and `ip6_only`, which only `bind` time can set and which are ignored. Also cleared, when
    /// `opts` does not ask for them: the error queue, the kernel's timestamps and `UDP_SEGMENT`, and `UDP_GRO`
    /// without `gro`. Other options stay (`SO_MARK`, `SO_BINDTODEVICE`, filters); one that adds control messages
    /// to what is received can truncate them. The DSCP in `IP_TOS` / `IPV6_TCLASS` is read once, here, and kept
    /// on what is sent with an ECN mark. A receive or send buffer that is larger than `opts` would make it
    /// stays as it is. The socket stays the caller's to close, also after an error,
    /// by which time some options may be set. To change nothing: `wrap`.
    pub fn adopt(fd: linux.fd_t, opts: Options) AdoptError!Socket {
        const type_ = getOption(fd, linux.SOL.SOCKET, linux.SO.TYPE) orelse return error.NotUdpSocket;
        const family = getOption(fd, linux.SOL.SOCKET, linux.SO.DOMAIN) orelse return error.NotUdpSocket;
        const protocol = getOption(fd, linux.SOL.SOCKET, linux.SO.PROTOCOL) orelse return error.NotUdpSocket;
        if (type_ != linux.SOCK.DGRAM or protocol != linux.IPPROTO.UDP or
            (family != linux.AF.INET and family != linux.AF.INET6)) return error.NotUdpSocket;
        var storage: SockAddr = undefined;
        var len: linux.socklen_t = @sizeOf(SockAddr);
        switch (linux.errno(linux.getpeername(fd, &storage.any, &len))) {
            .SUCCESS => return error.Connected,
            .NOTCONN => {},
            .NOBUFS, .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
        len = @sizeOf(SockAddr);
        if (linux.errno(linux.getsockname(fd, &storage.any, &len)) != .SUCCESS) return error.Unexpected;
        const address_ = storage.get();
        if (address_.getPort() == 0) return error.NotBound;
        const v6 = family == linux.AF.INET6;
        // Before `configure`, which turns on what is asked for.
        if (!opts.recv_errors) {
            try setOption(fd, linux.SOL.IP, linux.IP.RECVERR, 0);
            if (v6) try setOption(fd, linux.SOL.IPV6, linux.IPV6.RECVERR, 0);
        }
        if (!opts.tx_timestamps and !opts.rx_hardware_timestamps)
            try setOption(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPING_OLD, 0);
        if (!opts.timestamps) try setOption(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, 0);
        // A kernel without them has nothing to clear.
        _ = setOption(fd, linux.IPPROTO.UDP, linux.UDP.SEGMENT, 0) catch {};
        if (!opts.gro) _ = setOption(fd, linux.IPPROTO.UDP, linux.UDP.GRO, 0) catch {};
        var rest = opts;
        rest.recv_buffer = null;
        rest.send_buffer = null;
        const extras = try configure(fd, v6, rest);
        if (opts.recv_buffer) |n| try growBuffer(fd, v6, linux.SO.RCVBUF, n);
        if (opts.send_buffer) |n| try growBuffer(fd, v6, linux.SO.SNDBUF, n);
        return .{
            .dscp = .{
                .ip4 = @truncate((getOption(fd, linux.SOL.IP, linux.IP.TOS) orelse 0) >> 2),
                .ip6 = if (v6) @truncate((getOption(fd, linux.SOL.IPV6, linux.IPV6.TCLASS) orelse 0) >> 2) else 0,
            },
            .net = .{ .handle = fd, .address = address_ },
            .gso = opts.gso and hasSegment(fd),
            .gro = extras.gro,
            .drop_counter = extras.drop_counter,
            .syscalls = true,
            .own_wait = opts.recv_errors or opts.tx_timestamps or needsOwnWait(fd),
            .errors = opts.recv_errors,
            .stamps = opts.tx_timestamps,
        };
    }

    /// Sets a buffer size unless the socket has more already: the kernel caps what is asked at
    /// `rmem_max` / `wmem_max`, which would shrink a buffer that was forced past it with privilege. What
    /// would be granted is asked of a socket made for the question.
    fn growBuffer(fd: linux.fd_t, v6: bool, name: u32, n: u32) error{OptionUnsupported}!void {
        const rc = linux.socket(if (v6) linux.AF.INET6 else linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) == .SUCCESS) {
            const probe: linux.fd_t = @intCast(rc);
            defer _ = linux.close(probe);
            try setOption(probe, linux.SOL.SOCKET, name, n);
            const granted = getOption(probe, linux.SOL.SOCKET, name);
            const has = getOption(fd, linux.SOL.SOCKET, name);
            if (granted != null and has != null and has.? >= granted.?) return;
        }
        try setOption(fd, linux.SOL.SOCKET, name, n);
    }

    pub fn close(s: *const Socket, io: Io) void {
        s.net.close(io);
    }

    /// The receive buffer the kernel actually granted.
    pub fn receiveBufferSize(s: *const Socket) SteerError!u32 {
        if (!s.syscalls) return error.OptionUnsupported;
        return getOption(s.net.handle, linux.SOL.SOCKET, linux.SO.RCVBUF) orelse error.Unexpected;
    }

    /// Waits for the first datagram (through `io`: cancelable, with `timeout`),
    /// then takes whatever else has already arrived without waiting. Returns
    /// the filled start of `batch.datagrams`; empty for an empty batch, and,
    /// with `recv_errors`, also at once (whatever `timeout`) when errors are
    /// queued and no datagram is waiting.
    ///
    /// A socket that `wrap` found non-blocking, with `SO_RCVTIMEO` (neither of
    /// which `std.Io.Threaded` can receive on) or connected is waited for here
    /// instead, in `poll(2)` slices of 10 ms with `io.checkCancel` between
    /// them: that blocks the calling thread. `wrap` looks once: do not set
    /// those on `net.handle` afterwards (a non-blocking descriptor received on
    /// through `std.Io.Threaded` is `unreachable`).
    pub fn receive(s: *const Socket, io: Io, batch: Batch, timeout: Io.Timeout) ReceiveError![]Datagram {
        // Again: the fields are public, and `init` is what bounds them.
        const b: Batch = .init(batch.datagrams, batch.controls, batch.buffer);
        if (b.datagrams.len == 0) return b.datagrams;
        if (s.own_wait) return s.receivePolling(io, b, timeout);
        var message: net.IncomingMessage = .init;
        message.control = b.controls[0].bytes[0..s.controlRoom()];
        const failed, const count = s.net.receiveManyTimeout(io, (&message)[0..1], b.slot(0), .{}, timeout);
        if (failed) |err| return err;
        std.debug.assert(count == 1);
        b.datagrams[0] = .{
            .from = message.from,
            .data = message.data,
            .meta = if (s.syscalls) control.decodeControl(message.control) else .{},
            .truncated = message.flags.trunc,
            .control_truncated = s.syscalls and message.flags.ctrunc,
        };
        if (!s.syscalls) return b.datagrams[0..1];
        // An error here is lost: `recvmmsg` has consumed it. An unconnected
        // socket has none, and a connected one does not come this way unless it
        // was connected after `wrap`.
        return b.datagrams[0 .. 1 + (s.drain(b, 1) catch 0)];
    }

    /// `receive` without waiting: what has arrived, in the filled start of
    /// `batch.datagrams`, empty when nothing has. For a caller that waits
    /// itself, for more than this socket.
    pub fn tryReceive(s: *const Socket, batch: Batch) TryReceiveError![]Datagram {
        if (!s.syscalls) return error.OptionUnsupported;
        // As in `receive`.
        const b: Batch = .init(batch.datagrams, batch.controls, batch.buffer);
        return b.datagrams[0..try s.drain(b, 0)];
    }

    /// Takes what the error queue holds, oldest first, into the start of `out`,
    /// without waiting; empty when nothing is queued: error reports
    /// (`recv_errors`) and transmit timestamps (`tx_timestamps`). Call again
    /// while `out` comes back full. A failure after entries were taken returns
    /// them, not the error: as after a partial `trySendMany`, the next call
    /// meets the cause if it is still there.
    pub fn takeQueued(s: *const Socket, out: []Queued) TakeErrorsError![]Queued {
        if (!s.syscalls) return error.OptionUnsupported;
        var n: usize = 0;
        // Bounded: an entry that is neither takes a turn and no slot.
        var turns: usize = out.len +| 8;
        while (n < out.len and turns != 0) : (turns -= 1) {
            const next = s.dequeue() catch |err| if (n != 0) break else return err;
            switch (next) {
                .empty => break,
                .skipped => {},
                .entry => |entry| {
                    out[n] = entry;
                    n += 1;
                },
            }
        }
        return out[0..n];
    }

    /// `takeQueued` for the errors alone: transmit timestamps met on the way
    /// are DISCARDED. A socket with `tx_timestamps` uses `takeQueued`.
    pub fn takeErrors(s: *const Socket, out: []QueuedError) TakeErrorsError![]QueuedError {
        if (!s.syscalls) return error.OptionUnsupported;
        var n: usize = 0;
        var turns: usize = out.len +| batch_max;
        while (n < out.len and turns != 0) : (turns -= 1) {
            const next = s.dequeue() catch |err| if (n != 0) break else return err;
            switch (next) {
                .empty => break,
                .skipped => {},
                .entry => |entry| switch (entry) {
                    .report => |report| {
                        out[n] = report;
                        n += 1;
                    },
                    .sent => {},
                },
            }
        }
        return out[0..n];
    }

    fn dequeue(s: *const Socket) TakeErrorsError!union(enum) { empty, skipped, entry: Queued } {
        var name: SockAddr = undefined;
        var ancillary: control.ReceiveControl align(linux.cmsg_align) = undefined;
        var header: linux.msghdr = .{
            .name = &name.any,
            .namelen = @sizeOf(SockAddr),
            .iov = undefined,
            .iovlen = 0,
            .control = &ancillary,
            .controllen = ancillary.len,
            .flags = 0,
        };
        const e = s.injected() orelse
            linux.errno(linux.recvmsg(s.net.handle, &header, linux.MSG.ERRQUEUE | linux.MSG.DONTWAIT));
        switch (e) {
            .SUCCESS => {},
            .INTR => return .skipped,
            .AGAIN => return .empty,
            .NOBUFS, .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
        var entry = control.decodeQueued(ancillary[0..header.controllen]) orelse return .skipped;
        if (entry == .report and header.namelen != 0) entry.report.destination = name.get();
        return .{ .entry = entry };
    }

    /// Whether the error queue (or a pending socket error) wants attention.
    fn errorsQueued(s: *const Socket) bool {
        var fds = [_]linux.pollfd{.{ .fd = s.net.handle, .events = 0, .revents = 0 }};
        const rc = linux.poll(&fds, 1, 0);
        return linux.errno(rc) == .SUCCESS and fds[0].revents & linux.POLL.ERR != 0;
    }

    /// Whether `std.Io` must not be the one to wait on this descriptor.
    fn needsOwnWait(handle: linux.fd_t) bool {
        const flags = linux.fcntl(handle, linux.F.GETFL, 0);
        if (linux.errno(flags) != .SUCCESS) return false;
        const o: linux.O = @bitCast(@as(u32, @truncate(flags)));
        if (o.NONBLOCK) return true;
        var limit: linux.timeval = .{ .sec = 0, .usec = 0 };
        var len: linux.socklen_t = @sizeOf(linux.timeval);
        const rc = linux.getsockopt(handle, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&limit), &len);
        if (linux.errno(rc) == .SUCCESS and (limit.sec != 0 or limit.usec != 0)) return true;
        // Connected: `std.Io` has no name for the peer's ICMP refusal.
        var peer: SockAddr = undefined;
        var peer_len: linux.socklen_t = @sizeOf(SockAddr);
        return linux.errno(linux.getpeername(handle, &peer.any, &peer_len)) == .SUCCESS;
    }

    fn receivePolling(s: *const Socket, io: Io, batch: Batch, timeout: Io.Timeout) ReceiveError![]Datagram {
        const deadline = timeout.toTimestamp(io);
        var fds = [_]linux.pollfd{.{ .fd = s.net.handle, .events = linux.POLL.IN, .revents = 0 }};
        while (true) {
            try io.checkCancel();
            const n = try s.drain(batch, 0);
            if (n != 0) return batch.datagrams[0..n];
            var slice: i32 = 10;
            if (deadline) |d| {
                const left = d.durationFromNow(io).raw;
                if (left.toNanoseconds() <= 0) return error.Timeout;
                slice = @intCast(std.math.clamp(left.toMilliseconds(), 1, 10));
            }
            const rc = linux.poll(&fds, 1, slice);
            switch (linux.errno(rc)) {
                .SUCCESS, .INTR => {},
                .NOMEM => return error.SystemResources,
                else => return error.Unexpected,
            }
            if ((s.errors or s.stamps) and fds[0].revents & linux.POLL.ERR != 0) {
                // The drain takes the pending socket error; what stays is
                // the queue, which the caller has to empty.
                const taken = try s.drain(batch, 0);
                if (taken != 0 or s.errorsQueued()) return batch.datagrams[0..taken];
            }
        }
    }

    /// Fills the slots from `first` on with what is queued, without waiting;
    /// returns how many.
    fn drain(s: *const Socket, batch: Batch, first: usize) DrainError!usize {
        const count = batch.datagrams.len - first;
        if (count == 0) return 0;
        var headers: [batch_max]linux.mmsghdr = undefined;
        var names: [batch_max]SockAddr = undefined;
        var vectors: [batch_max]std.posix.iovec = undefined;
        for (headers[0..count], names[0..count], vectors[0..count], first..) |*h, *name, *vector, i| {
            const slot = batch.slot(i);
            vector.* = .{ .base = slot.ptr, .len = slot.len };
            h.* = .{ .len = 0, .hdr = .{
                .name = &name.any,
                .namelen = @sizeOf(SockAddr),
                .iov = vector[0..1],
                .iovlen = 1,
                .control = &batch.controls[i].bytes,
                .controllen = s.controlRoom(),
                .flags = 0,
            } };
        }
        // `recv_errors`: an ICMP report fails one receive and is in the queue.
        var reports: u8 = 8;
        while (true) {
            const forced = s.injected();
            const rc = if (forced == null) linux.recvmmsg(s.net.handle, &headers, @intCast(count), linux.MSG.DONTWAIT, null) else 0;
            const e = forced orelse linux.errno(rc);
            if (s.errors and reportedErrno(e)) {
                if (reports == 0) return 0;
                reports -= 1;
                continue;
            }
            switch (e) {
                .SUCCESS => {
                    const n: usize = rc;
                    for (headers[0..n], names[0..n], first..) |*h, *name, i| {
                        batch.datagrams[i] = .{
                            .from = name.get(),
                            .data = batch.slot(i)[0..h.len],
                            .meta = control.decodeControl(batch.controls[i].bytes[0..h.hdr.controllen]),
                            .truncated = h.hdr.flags & linux.MSG.TRUNC != 0,
                            .control_truncated = h.hdr.flags & linux.MSG.CTRUNC != 0,
                        };
                    }
                    return n;
                },
                .INTR => continue,
                .AGAIN => return 0,
                // Without `recv_errors` a connected socket meets an ICMP report
                // here (ip(7), udp(7)).
                .CONNREFUSED => return error.ConnectionRefused,
                .ACCES => return error.AccessDenied,
                // OPNOTSUPP: ICMP "source route failed".
                .HOSTUNREACH, .HOSTDOWN, .OPNOTSUPP => return error.HostUnreachable,
                .NETUNREACH, .NONET => return error.NetworkUnreachable,
                .MSGSIZE => return error.MessageOversize,
                .NOPROTOOPT, .PROTO => return error.ProtocolError,
                .NOBUFS, .NOMEM => return error.SystemResources,
                .NETDOWN => return error.NetworkDown,
                else => return error.Unexpected,
            }
        }
    }

    /// Sends `m.data`, as one datagram or, with `m.segment_size`, as
    /// consecutive datagrams of that size: by GSO where the kernel and the
    /// device take it, else one message per segment. Data beyond 64 segments or
    /// 64 KiB goes in several system calls. After an error some datagrams may
    /// have left (`trySend` tells how many).
    ///
    /// An error concerns this `m` (its destination, source, interface or size);
    /// a server drops the reply and goes on.
    ///
    /// ⚠ When the send buffer is full this blocks the calling THREAD in
    /// `poll(2)` (10 ms slices, `io.checkCancel` between them), not through
    /// `io`. A fiber runtime uses `trySend` with its own wait, submits its own
    /// `sendmsg` with `encodeControl`, or wraps the socket with
    /// `.syscalls = false`.
    pub fn send(s: *Socket, io: Io, m: Outgoing) SendError!void {
        try s.admit(m);
        if (!s.syscalls) return s.sendThroughIo(io, m);
        var rest = m;
        while (true) {
            const n = s.trySend(rest) catch |err| switch (err) {
                error.WouldBlock => {
                    try s.waitWritable(io);
                    continue;
                },
                // Only without `syscalls`, which went the other way above.
                error.OptionUnsupported => return error.Unexpected,
                else => |e| return e,
            };
            rest.data = rest.data[n..];
            if (rest.data.len == 0) return;
        }
    }

    /// `send` without waiting. Returns how many octets of `m.data` left, always
    /// whole datagrams; the caller sends `m.data[n..]` again when `n` is short.
    /// `error.WouldBlock` and every other error only when nothing left: after a
    /// partial send the count is returned, and the next call meets the cause if
    /// it is still there.
    pub fn trySend(s: *Socket, m: Outgoing) TrySendError!usize {
        try s.admit(m);
        if (!s.syscalls) return error.OptionUnsupported;
        const size: usize = m.segment_size;
        const segmented = size != 0 and m.data.len > size;
        if (!segmented) return switch (try s.sendOne(m)) {
            .SUCCESS => m.data.len,
            .AGAIN => error.WouldBlock,
            else => |e| sendErrno(e),
        };

        const per_call = @max(1, @min(segments_max, payload_max / size));
        var sent: usize = 0;
        var refused: linux.E = .SUCCESS;
        while (s.gso and sent < m.data.len and per_call > 1) {
            var chunk = m;
            chunk.data = m.data[sent..][0..@min(m.data.len - sent, per_call * size)];
            const e = try s.sendOne(chunk);
            switch (e) {
                .SUCCESS => sent += chunk.data.len,
                // No GSO here, or this message is wrong (a segment above the
                // MTU is EINVAL or EMSGSIZE, and plain messages may fragment).
                .INVAL, .IO, .MSGSIZE => {
                    refused = e;
                    break;
                },
                else => {
                    if (sent != 0) return sent;
                    return if (e == .AGAIN) error.WouldBlock else sendErrno(e);
                },
            }
        }
        if (sent == m.data.len) return sent;
        const plain = s.sendPlain(m, m.data[sent..]) catch |err| {
            if (sent != 0) return sent;
            return err;
        };
        // Given up for good only when the refusal cannot have been about the
        // MTU: EIO is the device, and every path carries 1232 octets.
        if (refused == .IO or (refused == .INVAL and size <= 1232)) s.gso = false;
        return sent + plain;
    }

    /// What no send path takes.
    fn admit(s: *const Socket, m: Outgoing) error{Rejected}!void {
        // The kernel answers EINVAL to port 0, which `std.Io` takes for a bug.
        if (m.to.getPort() == 0) return error.Rejected;
        // Nothing would be there to say it, or `receive` could not cope.
        if (m.tx_timestamp != null and !s.stamps) return error.Rejected;
    }

    /// Sends `messages`, each to its own destination, with as few system calls
    /// as they allow (`sendmmsg`, up to `batch_max` a call), waiting for room
    /// as `send` does. It stops at the first message that fails: `Sent.err`
    /// says why and concerns `messages[Sent.count]` alone, as an error of
    /// `send` does. Drop that one and call again with `messages[count + 1..]`;
    /// none after it has been tried. `error.Canceled` leaves what did not go.
    pub fn sendMany(s: *Socket, io: Io, messages: []const Outgoing) Sent {
        var done: usize = 0;
        var part: usize = 0;
        while (done < messages.len) {
            if (!s.syscalls) {
                s.send(io, messages[done]) catch |err| return .{ .count = done, .err = err };
                done += 1;
                continue;
            }
            var failed: TrySendError = undefined;
            if (part == 0) {
                const r = s.trySendMany(messages[done..]);
                done += r.count;
                part = r.part;
                failed = r.err orelse continue;
            } else {
                // The rest of a message the buffer cut.
                var rest = messages[done];
                rest.data = rest.data[part..];
                if (s.trySend(rest)) |n| {
                    part += n;
                    if (part == messages[done].data.len) {
                        done += 1;
                        part = 0;
                    }
                    continue;
                } else |err| failed = err;
            }
            if (failed != error.WouldBlock) return .{ .count = done, .part = part, .err = failed };
            s.waitWritable(io) catch |err| return .{ .count = done, .part = part, .err = err };
        }
        return .{ .count = done };
    }

    /// `sendMany` without waiting, and of at most `batch_max` messages: with
    /// `err` null, `count` is `@min(messages.len, batch_max)`. A full send
    /// buffer is `error.WouldBlock` in `err`: call again with what is left,
    /// `messages[count].data[part..]` first.
    pub fn trySendMany(s: *Socket, messages: []const Outgoing) Sent {
        const all = messages[0..@min(messages.len, batch_max)];
        if (all.len == 0) return .{ .count = 0 };
        if (!s.syscalls) return .{ .count = 0, .err = error.OptionUnsupported };
        var headers: [batch_max]linux.mmsghdr = undefined;
        var names: [batch_max]SockAddr = undefined;
        var vectors: [batch_max]std.posix.iovec = undefined;
        var buffers: [batch_max]control.SendControl align(linux.cmsg_align) = undefined;
        var done: usize = 0;
        var retry: Retry = .{};
        while (done < all.len) {
            // The run from `done` on that goes as one `sendmmsg`.
            var n: usize = 0;
            var refused: ?TrySendError = null;
            while (done + n < all.len and s.whole(all[done + n])) : (n += 1) {
                const m = all[done + n];
                s.admit(m) catch |err| {
                    refused = err;
                    break;
                };
                // A control buffer is a multiple of the alignment long.
                const ancillary = control.encodeControl(@alignCast(&buffers[n]), s.marked(m)) catch |err| {
                    refused = err;
                    break;
                };
                const name_len = names[n].set(m.to.*);
                vectors[n] = .{ .base = @constCast(m.data.ptr), .len = m.data.len };
                headers[n] = .{ .len = 0, .hdr = .{
                    .name = &names[n].any,
                    .namelen = name_len,
                    .iov = vectors[n..][0..1],
                    .iovlen = 1,
                    .control = if (ancillary.len == 0) null else @constCast(ancillary.ptr),
                    .controllen = ancillary.len,
                    .flags = 0,
                } };
            }
            if (n != 0) {
                const m = all[done];
                const segmented = m.segment_size != 0 and m.data.len > m.segment_size;
                var rc: usize = 0;
                var e: linux.E = undefined;
                if (s.injectReport()) |fault| {
                    e = fault;
                } else if (s.injectAgain()) {
                    e = .AGAIN;
                } else if (s.injectGso(segmented)) |fault| {
                    e = fault;
                } else {
                    rc = linux.sendmmsg(s.net.handle, &headers, @intCast(n), linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
                    e = linux.errno(rc);
                }
                switch (e) {
                    // `rc` of the `n` went. Why the next did not is not said
                    // (`sendmmsg(2)`): it is first now and says it itself.
                    .SUCCESS => {
                        done += rc;
                        retry = .{};
                        continue;
                    },
                    .INTR => continue,
                    else => {
                        if (s.errors and retry.again(e)) continue;
                        // GSO refused: `trySend` below falls back.
                        if (!(segmented and (e == .INVAL or e == .IO or e == .MSGSIZE)))
                            return .{ .count = done, .err = if (e == .AGAIN) error.WouldBlock else sendErrno(e) };
                    },
                }
            } else if (refused) |err| return .{ .count = done, .err = err };
            // One that has to be split.
            const m = all[done];
            var part: usize = 0;
            while (part < m.data.len) {
                var rest = m;
                rest.data = m.data[part..];
                part += s.trySend(rest) catch |err| return .{ .count = done, .part = part, .err = err };
            }
            done += 1;
            retry = .{};
        }
        return .{ .count = done };
    }

    /// `m` with the socket's DSCP, where it names none.
    fn marked(s: *const Socket, m: Outgoing) Outgoing {
        var out = m;
        if (out.dscp.ip4 == 0 and out.dscp.ip6 == 0) out.dscp = s.dscp;
        return out;
    }

    /// Whether `m` is one `sendmsg`: no segments, or segments GSO takes.
    fn whole(s: *const Socket, m: Outgoing) bool {
        const size: usize = m.segment_size;
        if (size == 0 or m.data.len <= size) return true;
        const per_call = @max(1, @min(segments_max, payload_max / size));
        return s.gso and per_call > 1 and m.data.len <= per_call * size;
    }

    /// One `sendmsg`; the errno, never EINTR.
    fn sendOne(s: *Socket, m: Outgoing) control.EncodeError!linux.E {
        var buffer: control.SendControl align(linux.cmsg_align) = undefined;
        const ancillary = try control.encodeControl(&buffer, s.marked(m));
        const segmented = m.segment_size != 0 and m.data.len > m.segment_size;
        var name: SockAddr = undefined;
        var vector: std.posix.iovec_const = .{ .base = m.data.ptr, .len = m.data.len };
        const header: linux.msghdr_const = .{
            .namelen = name.set(m.to.*),
            .name = &name.any,
            .iov = (&vector)[0..1],
            .iovlen = 1,
            .control = if (ancillary.len == 0) null else ancillary.ptr,
            .controllen = ancillary.len,
            .flags = 0,
        };
        var retry: Retry = .{};
        while (true) {
            var e: linux.E = undefined;
            if (s.injectAgain()) {
                e = .AGAIN;
            } else if (s.injectReport()) |fault| {
                e = fault;
            } else if (s.injectGso(segmented)) |fault| {
                e = fault;
            } else {
                e = linux.errno(linux.sendmsg(s.net.handle, &header, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL));
            }
            if (s.errors and retry.again(e)) continue;
            if (e != .INTR) return e;
        }
    }

    /// `rest` of `m.data` as one message per segment, with `sendmmsg`; returns
    /// the octets that left, an error only when none did.
    fn sendPlain(s: *Socket, m: Outgoing, rest: []const u8) TrySendError!usize {
        const size: usize = m.segment_size;
        var one = m;
        one.segment_size = 0;
        var buffer: control.SendControl align(linux.cmsg_align) = undefined;
        const ancillary = try control.encodeControl(&buffer, s.marked(one));
        var name: SockAddr = undefined;
        const name_len = name.set(m.to.*);
        var headers: [batch_max]linux.mmsghdr = undefined;
        var vectors: [batch_max]std.posix.iovec = undefined;
        var left = rest;
        var retry: Retry = .{};
        while (left.len != 0) {
            var n: usize = 0;
            var at: usize = 0;
            while (n < batch_max and at < left.len) : (n += 1) {
                const len = @min(size, left.len - at);
                vectors[n] = .{ .base = @constCast(left[at..].ptr), .len = len };
                headers[n] = .{ .len = 0, .hdr = .{
                    .name = &name.any,
                    .namelen = name_len,
                    .iov = vectors[n..][0..1],
                    .iovlen = 1,
                    .control = if (ancillary.len == 0) null else @constCast(ancillary.ptr),
                    .controllen = ancillary.len,
                    .flags = 0,
                } };
                at += len;
            }
            var rc: usize = 0;
            var e: linux.E = .AGAIN;
            if (s.injectReport()) |fault| {
                e = fault;
            } else if (!s.injectAgain()) {
                rc = linux.sendmmsg(s.net.handle, &headers, @intCast(n), linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
                e = linux.errno(rc);
            }
            switch (e) {
                // `rc` of the `n` went; the next call reports why the rest did not.
                .SUCCESS => {
                    for (vectors[0..rc]) |v| left = left[v.len..];
                    retry = .{};
                },
                .INTR => {},
                else => {
                    // As in `sendOne`.
                    if (s.errors and retry.again(e)) continue;
                    if (left.len != rest.len) break;
                    return if (e == .AGAIN) error.WouldBlock else sendErrno(e);
                },
            }
        }
        return rest.len - left.len;
    }

    /// Test seam: whether this system call is to answer EAGAIN.
    fn injectAgain(s: *Socket) bool {
        if (!builtin.is_test) return false;
        if (s.again_faults == 0) return false;
        if (s.again_after != 0) {
            s.again_after -= 1;
            return false;
        }
        s.again_faults -= 1;
        return true;
    }

    /// Test seam: the errno of a report this send call is to answer, if any.
    fn injectReport(s: *Socket) ?linux.E {
        if (!builtin.is_test) return null;
        if (s.report_faults == 0) return null;
        s.report_faults -= 1;
        return s.report_fault;
    }

    /// Test seam: the errno this GSO send is to answer, if any.
    fn injectGso(s: *Socket, segmented: bool) ?linux.E {
        if (!builtin.is_test) return null;
        if (!segmented or s.gso_fault == null) return null;
        if (s.gso_after != 0) {
            s.gso_after -= 1;
            return null;
        }
        return s.gso_fault;
    }

    fn waitWritable(s: *const Socket, io: Io) SendError!void {
        var fds = [_]linux.pollfd{.{ .fd = s.net.handle, .events = linux.POLL.OUT, .revents = 0 }};
        while (true) {
            try io.checkCancel();
            const rc = linux.poll(&fds, 1, 10);
            switch (linux.errno(rc)) {
                .SUCCESS => if (rc != 0) {
                    // A queued error raises POLLERR whether or not there is
                    // room: do not spin on it.
                    if ((s.errors or s.stamps) and fds[0].revents & linux.POLL.OUT == 0) try io.sleep(.fromMilliseconds(1), .awake);
                    return;
                },
                .INTR => {},
                .NOMEM => return error.SystemResources,
                else => return error.Unexpected,
            }
        }
    }

    fn sendThroughIo(s: *const Socket, io: Io, m: Outgoing) SendError!void {
        const size: usize = if (m.segment_size == 0) m.data.len else m.segment_size;
        var messages: [batch_max]net.OutgoingMessage = undefined;
        var at: usize = 0;
        while (true) {
            var n: usize = 0;
            while (n < batch_max) {
                const len = @min(size, m.data.len - at);
                messages[n] = .{ .address = m.to, .data_ptr = m.data[at..].ptr, .data_len = len };
                n += 1;
                at += len;
                if (at == m.data.len) break;
            }
            s.net.sendMany(io, messages[0..n], .{}) catch |err| return switch (err) {
                error.Canceled,
                error.AccessDenied,
                error.AddressFamilyUnsupported,
                error.MessageOversize,
                error.NetworkDown,
                error.NetworkUnreachable,
                error.HostUnreachable,
                error.SystemResources,
                => |e| e,
                else => error.Unexpected,
            };
            if (at == m.data.len) return;
        }
    }

    /// Makes the kernel pick the socket of this `SO_REUSEPORT` group by one
    /// octet of the payload (see `Steering`); the program belongs to the group,
    /// so attaching it once, on any member, is enough. No privilege needed.
    ///
    /// Socket index = order of `bind`. When a member closes, the LAST member of
    /// the group takes its index (`socket(7)`); no other index changes.
    ///
    /// ⚠ With GRO on the receiving socket, a GSO batch or a coalesced run is
    /// steered once, by its FIRST datagram. A peer that packs datagrams naming
    /// different sockets into one batch reaches one socket with all of them:
    /// route every segment again after `receive` and hand the strays over.
    pub fn attachCidSteering(s: *const Socket, steering: steer.Steering) SteerError!void {
        if (!s.syscalls) return error.OptionUnsupported;
        const instructions = steer.program(steering);
        const Program = extern struct { len: u16, filter: [*]const steer.Instruction };
        const fprog: Program = .{ .len = instructions.len, .filter = &instructions };
        const rc = linux.setsockopt(
            s.net.handle,
            linux.SOL.SOCKET,
            linux.SO.ATTACH_REUSEPORT_CBPF,
            @ptrCast(&fprog),
            @sizeOf(Program),
        );
        return switch (linux.errno(rc)) {
            .SUCCESS => {},
            .ACCES, .PERM => error.AccessDenied,
            .INVAL, .NOPROTOOPT, .OPNOTSUPP => error.OptionUnsupported,
            else => error.Unexpected,
        };
    }
};

/// The retries of one send with `recv_errors`: the failure may be an earlier
/// datagram's ICMP report, taken by a call that sent nothing. An error of the
/// datagram itself comes back every time.
const Retry = struct {
    /// Retries left: 8 tries in all.
    left: u8 = 7,
    oversize: bool = false,

    fn again(r: *Retry, e: linux.E) bool {
        if (r.left == 0 or !reportedErrno(e)) return false;
        // Each try of a datagram above the MTU queues one more entry.
        if (e == .MSGSIZE) {
            if (r.oversize) return false;
            r.oversize = true;
        }
        r.left -= 1;
        return true;
    }
};

/// The errnos an ICMP message can leave pending on a socket with `recv_errors`:
/// all the values of Linux's `icmp_err_convert` (destination unreachable, by
/// code) and `icmpv6_err_convert`, with time exceeded (HOSTUNREACH), parameter
/// problem (PROTO) and fragmentation needed / packet too big (MSGSIZE). ip(7),
/// `IP_RECVERR`; those `nft reject` can provoke are checked in `netns_test.zig`.
fn reportedErrno(e: linux.E) bool {
    return switch (e) {
        .NETUNREACH, .HOSTUNREACH, .NOPROTOOPT, .CONNREFUSED, .MSGSIZE, .OPNOTSUPP => true,
        // ICMPv6: administratively prohibited, policy failed, reject route.
        .ACCES => true,
        .HOSTDOWN, .NONET, .PROTO => true,
        else => false,
    };
}

fn sendErrno(e: linux.E) SendError {
    return switch (e) {
        .ACCES, .PERM => error.AccessDenied,
        .AFNOSUPPORT => error.AddressFamilyUnsupported,
        .ADDRNOTAVAIL => error.AddressUnavailable,
        .MSGSIZE => error.MessageOversize,
        .NETDOWN => error.NetworkDown,
        // NODEV: the interface index of an old datagram, and it is gone.
        .NETUNREACH, .NONET, .NODEV => error.NetworkUnreachable,
        // OPNOTSUPP: ICMP "source route failed".
        .HOSTUNREACH, .HOSTDOWN, .OPNOTSUPP => error.HostUnreachable,
        .CONNREFUSED => error.ConnectionRefused,
        .NOPROTOOPT, .PROTO => error.ProtocolError,
        .NOBUFS, .NOMEM => error.SystemResources,
        .INVAL, .IO => error.Rejected,
        else => error.Unexpected,
    };
}

fn setOption(fd: linux.fd_t, level: i32, name: u32, value: u32) error{OptionUnsupported}!void {
    const v: u32 = value;
    const rc = linux.setsockopt(fd, level, name, std.mem.asBytes(&v), @sizeOf(u32));
    if (linux.errno(rc) != .SUCCESS) return error.OptionUnsupported;
}

fn getOption(fd: linux.fd_t, level: i32, name: u32) ?u32 {
    var value: u32 = 0;
    var len: linux.socklen_t = @sizeOf(u32);
    const rc = linux.getsockopt(fd, level, name, std.mem.asBytes(&value), &len);
    return if (linux.errno(rc) == .SUCCESS) value else null;
}

/// Whether the kernel knows `UDP_SEGMENT`. One that does not would ignore the
/// control message and send the whole buffer as one datagram.
fn hasSegment(fd: linux.fd_t) bool {
    return getOption(fd, linux.IPPROTO.UDP, linux.UDP.SEGMENT) != null;
}

test {
    _ = @import("socket_test.zig");
    _ = @import("netns_test.zig");
}
