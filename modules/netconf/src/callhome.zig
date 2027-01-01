// SPDX-License-Identifier: MIT

//! NETCONF Call Home (RFC 8071): the management system listens, the device
//! (the NETCONF server) opens the TCP connection, and from there the roles are
//! the usual ones — we are the SSH client or the TLS client and the NETCONF
//! client.
//!
//! Nothing about an incoming connection says who it is: the source address is
//! not proof. The only proof is the SSH host key or the TLS certificate, so
//! both handshakes here are checked against a list of known `Device`s, and
//! there is no trust on first use. An unknown device is refused during the
//! handshake: before SSH user authentication, before the TLS client
//! certificate is sent, and before any NETCONF `<hello>`.
//!
//!     var listener = try netconf.callhome.Listener.init(io, address, .{});
//!     defer listener.deinit(io);
//!     while (true) {
//!         var incoming = try listener.accept(io);
//!         // on a task of its own, so that a silent peer holds up nobody:
//!         defer incoming.close(io);
//!         try incoming.run(io, 30_000, handshake, .{...}); // connectTls / HostKeyPin
//!         incoming.established();
//!         ...
//!     }

const std = @import("std");
const ssh = @import("ssh");
const x509 = @import("x509");
const deadline = @import("deadline");

/// IANA "netconf-ch-ssh" (RFC 8071 §6).
pub const ssh_port: u16 = 4334;
/// IANA "netconf-ch-tls" (RFC 8071 §6).
pub const tls_port: u16 = 4335;
/// NETCONF over TLS for a connection we open (RFC 7589 §5).
pub const netconf_tls_port: u16 = 6513;

/// SHA-256 of an SSH host key blob (what `ssh-keygen -lf` prints, decoded) or
/// of a certificate's DER (`openssl x509 -fingerprint -sha256`).
pub const Fingerprint = [32]u8;

pub fn fingerprint(bytes: []const u8) Fingerprint {
    var out: Fingerprint = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

/// What a device proves itself with.
pub const Proof = union(enum) {
    /// SSH: the SHA-256 of its host key blob.
    host_key: Fingerprint,
    /// TLS: the SHA-256 of its certificate (DER). A pin replaces the chain
    /// check; the peer still has to sign the handshake with the key.
    certificate: Fingerprint,
    /// TLS: a DNS name or IP address in the subjectAltName of a certificate
    /// that chains to the CA bundle of the handshake (RFC 9525 matching).
    name: []const u8,
};

pub const Device = struct {
    /// The caller's name for it; never compared.
    id: []const u8,
    proof: Proof,
};

pub const DeviceError = error{
    /// An empty device list: nobody could be accepted.
    NoDevices,
    /// Two devices with the same proof, or one certificate that two entries
    /// match. Never "the first one wins".
    AmbiguousDevices,
};

/// What makes a list of devices usable: not empty, no proof twice. Both
/// handshakes call it; a configuration can be checked with it at start.
pub fn checkDevices(devices: []const Device) DeviceError!void {
    if (devices.len == 0) return error.NoDevices;
    for (devices, 0..) |a, i| for (devices[i + 1 ..]) |b| {
        const same = switch (a.proof) {
            .host_key => |f| b.proof == .host_key and std.mem.eql(u8, &f, &b.proof.host_key),
            .certificate => |f| b.proof == .certificate and std.mem.eql(u8, &f, &b.proof.certificate),
            .name => |n| b.proof == .name and std.ascii.eqlIgnoreCase(n, b.proof.name),
        };
        if (same) return error.AmbiguousDevices;
    };
}

// ── SSH ────────────────────────────────────────────────────────────────────

/// A `ssh.transport.HostKeyVerifier` that accepts the host keys of `devices`
/// and nothing else, and remembers which device it was.
///
///     var pin: netconf.callhome.HostKeyPin = try .init(&devices);
///     var t = try ssh.transport.connect(r, w, gpa, .{ .verifier = pin.verifier() });
///     const device = pin.matched.?; // then user authentication
///
/// The handshake checks the server's signature with the accepted key, so a
/// peer that only replays a device's public key does not get through it.
///
/// One pin for each connection: `matched` is its state, so handshakes that run
/// at the same time must not share one, or it can name the wrong device.
///
/// A device with several host keys shows the one the client's order of
/// algorithms names first; list it once for each key, under the same `id`.
pub const HostKeyPin = struct {
    devices: []const Device,
    /// Set when a key was accepted. It is proven only once the handshake has
    /// succeeded.
    matched: ?*const Device = null,

    pub fn init(devices: []const Device) DeviceError!HostKeyPin {
        try checkDevices(devices);
        return .{ .devices = devices };
    }

    pub fn verifier(self: *HostKeyPin) ssh.transport.HostKeyVerifier {
        self.matched = null;
        return .{ .ctx = self, .verifyFn = verifyFn };
    }

    fn verifyFn(ctx: *anyopaque, key: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict {
        const self: *HostKeyPin = @ptrCast(@alignCast(ctx));
        const got = fingerprint(key.key_blob);
        for (self.devices) |*d| switch (d.proof) {
            .host_key => |f| if (std.mem.eql(u8, &f, &got)) {
                self.matched = d;
                return .accept;
            },
            else => {},
        };
        return .{ .reject = .unknown_host };
    }
};

// ── TLS ────────────────────────────────────────────────────────────────────

pub const TlsPolicyError = DeviceError || error{
    /// RFC 7589 §2 requires mutual authentication: set `client_auth` or
    /// `client_auth_select`.
    ClientCertificateRequired,
    /// `verify_connection` is where the device check goes; it must be null.
    VerifierTaken,
    /// A `.name` proof means nothing without `ca = .bundle`.
    NameNeedsAuthority,
    /// Set `connection_info`: the device check reads the certificate there.
    ConnectionInfoRequired,
};

/// The TLS handshake of a call-home connection, with `TlsClient` =
/// `tlsclient.Client`. Returns the device that called.
///
/// From `options` it takes the client certificate, `ca`, the buffers, the
/// entropy, the clock and `connection_info`, and it sets the rest of the
/// server's authentication itself: `host = .no_verification` (we do not know
/// a name before the certificate shows one), `verify_connection` (the device
/// check), no session cache (a resumption would carry no proof), no ECH,
/// `allow_truncation_attacks = false`.
///
/// `ca = .bundle`: every certificate must chain to the bundle, a pinned one
/// included, and `.name` proofs are matched against it. `ca =
/// .no_verification` (or `.self_signed`): only `.certificate` pins.
///
/// The client certificate option has to be set (`ClientCertificateRequired`),
/// but a server that sends no CertificateRequest, or a `client_auth_select`
/// that picks none, still gives a session without the mutual authentication of
/// RFC 7589: enforcing it is the server's part.
///
/// The device check runs after the server's signature over the handshake was
/// verified and before the client's Certificate is sent (TLS 1.3 and 1.2), so
/// an unknown device never sees it. A refused device is
/// `error.TlsConnectionRejected`.
pub fn connectTls(
    comptime TlsClient: type,
    out: *TlsClient,
    input: *std.Io.Reader,
    output: *std.Io.Writer,
    options: TlsClient.Options,
    devices: []const Device,
) (TlsClient.InitError || TlsPolicyError)!*const Device {
    try checkDevices(devices);
    var opts = options;
    if (opts.client_auth == null and opts.client_auth_select == null) return error.ClientCertificateRequired;
    if (opts.verify_connection != null) return error.VerifierTaken;
    if (opts.connection_info == null) return error.ConnectionInfoRequired;
    const authority = opts.ca == .bundle;
    if (!authority) for (devices) |d| {
        if (d.proof == .name) return error.NameNeedsAuthority;
    };

    var check: Check(TlsClient) = .{ .devices = devices, .authority = authority };
    opts.host = .no_verification;
    opts.session_cache = null;
    opts.ech_config_list = null;
    opts.allow_truncation_attacks = false;
    opts.verify_connection = .{ .context = &check, .verify = Check(TlsClient).verify };
    TlsClient.initInto(out, input, output, opts) catch |err| {
        if (check.ambiguous) return error.AmbiguousDevices;
        return err;
    };
    // `initInto` succeeds only if the hook ran and accepted; a handshake that
    // skipped it must not come out as a device.
    return check.matched orelse error.TlsConnectionRejected;
}

fn Check(comptime TlsClient: type) type {
    return struct {
        devices: []const Device,
        authority: bool,
        matched: ?*const Device = null,
        ambiguous: bool = false,

        fn verify(context: ?*anyopaque, info: *const TlsClient.ConnectionInfo) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const chain = info.peerCertificates();
            if (chain.len == 0) return error.UnknownDevice;
            const found = matchCertificate(self.devices, self.authority, chain[0]) catch |err| {
                self.ambiguous = true;
                return err;
            };
            self.matched = found orelse return error.UnknownDevice;
        }
    };
}

/// The one device `leaf` proves: by its pin, or (with `authority`, the chain
/// already verified) by a name in its subjectAltName.
fn matchCertificate(devices: []const Device, authority: bool, leaf: []const u8) error{AmbiguousDevices}!?*const Device {
    const got = fingerprint(leaf);
    var found: ?*const Device = null;
    for (devices) |*d| {
        const hit = switch (d.proof) {
            .host_key => false,
            .certificate => |f| std.mem.eql(u8, &f, &got),
            .name => |n| authority and if (x509.hostname.verify(leaf, n)) |_| true else |_| false,
        };
        if (!hit) continue;
        if (found != null) return error.AmbiguousDevices;
        found = d;
    }
    return found;
}

// ── listener ───────────────────────────────────────────────────────────────

pub const ListenOptions = struct {
    /// Connections accepted and not yet `established` or `close`d. Beyond it
    /// a new connection is closed at once and counted in `Listener.refused`.
    max_pending: u32 = 16,
    /// How many of those one address may have: an IPv4 address, or the first
    /// 64 bits of an IPv6 address, at any port. Beyond it the address's next
    /// connection is closed at once and counted in
    /// `Listener.refusedForAddress`, and the other places stay for other
    /// addresses. Null is a quarter of `max_pending`, at least 1; 0 counts no
    /// addresses. Devices that call from behind one address share this: a
    /// site of many behind one NAT needs it raised, or its devices' retries.
    ///
    /// While addresses are counted, the unfinished connections are those of
    /// at most `max_pending_addresses` addresses at once, whatever
    /// `max_pending` is.
    max_pending_per_address: ?u32 = null,
    reuse_address: bool = true,
};

/// How many addresses can have an unfinished connection at one time while
/// `ListenOptions.max_pending_per_address` counts them.
pub const max_pending_addresses = Addresses.slots;

/// A calling address as `ListenOptions.max_pending_per_address` counts it: the
/// family, then the IPv4 address or the first 64 bits of the IPv6 address.
const Host = [9]u8;

fn hostOf(a: *const std.Io.net.IpAddress) Host {
    const mapped = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff";
    var host: Host = @splat(0);
    switch (a.*) {
        .ip4 => |x| {
            host[0] = 4;
            host[1..5].* = x.bytes;
        },
        // A listener for both families writes an IPv4 caller as ::ffff:a.b.c.d.
        .ip6 => |x| if (std.mem.eql(u8, x.bytes[0..12], mapped)) {
            host[0] = 4;
            host[1..5].* = x.bytes[12..16].*;
        } else {
            host[0] = 6;
            host[1..9].* = x.bytes[0..8].*;
        },
    }
    return host;
}

/// The addresses that have an unfinished connection, and how many each has.
/// The listener has no allocator, so there is room for `slots` of them; they
/// are searched one after another, which a caller cannot make slower than
/// `slots` comparisons. Any thread.
const Addresses = struct {
    const slots = 256;

    lock: std.atomic.Mutex = .unlocked,
    /// The first `used` of both are the addresses that have one.
    hosts: [slots]Host = undefined,
    counts: [slots]u32 = undefined,
    used: u16 = 0,

    const Entered = enum { in, full, no_room };

    fn acquire(x: *Addresses) void {
        while (!x.lock.tryLock()) std.atomic.spinLoopHint();
    }

    fn find(x: *const Addresses, host: Host) ?usize {
        for (x.hosts[0..x.used], 0..) |*h, i| {
            if (std.mem.eql(u8, h, &host)) return i;
        }
        return null;
    }

    /// One more of `host`, if it has fewer than `most` (which is not 0).
    /// `.in` is given back with `leave`.
    fn enter(x: *Addresses, host: Host, most: u32) Entered {
        x.acquire();
        defer x.lock.unlock();
        if (x.find(host)) |i| {
            if (x.counts[i] >= most) return .full;
            x.counts[i] += 1;
            return .in;
        }
        if (x.used == slots) return .no_room;
        x.hosts[x.used] = host;
        x.counts[x.used] = 1;
        x.used += 1;
        return .in;
    }

    fn leave(x: *Addresses, host: Host) void {
        x.acquire();
        defer x.lock.unlock();
        const i = x.find(host) orelse return;
        x.counts[i] -= 1;
        if (x.counts[i] != 0) return;
        // As long as the addresses that have one, not as those that ever had.
        x.used -= 1;
        x.hosts[i] = x.hosts[x.used];
        x.counts[i] = x.counts[x.used];
    }

    fn of(x: *Addresses, host: Host) u32 {
        x.acquire();
        defer x.lock.unlock();
        return if (x.find(host)) |i| x.counts[i] else 0;
    }
};

/// A listening socket for devices that call. `accept` may be called from one
/// task; the `Incoming`s it returns may be finished on others. The listener
/// must not move while an `Incoming` is alive.
pub const Listener = struct {
    server: std.Io.net.Server,
    max_pending: u32,
    max_pending_per_address: ?u32 = null,
    pending_count: std.atomic.Value(u32) = .init(0),
    refused_count: std.atomic.Value(u64) = .init(0),
    refused_address_count: std.atomic.Value(u64) = .init(0),
    addresses: Addresses = .{},

    /// `address` carries the port (`ssh_port` or `tls_port`; 0 picks one).
    pub fn init(io: std.Io, address: std.Io.net.IpAddress, options: ListenOptions) std.Io.net.IpAddress.ListenError!Listener {
        return .{
            .server = try address.listen(io, .{ .reuse_address = options.reuse_address }),
            .max_pending = options.max_pending,
            .max_pending_per_address = options.max_pending_per_address,
        };
    }

    pub fn deinit(self: *Listener, io: std.Io) void {
        self.server.deinit(io);
        self.* = undefined;
    }

    pub fn port(self: *const Listener) u16 {
        return self.server.socket.address.getPort();
    }

    /// Connections accepted whose handshake has not finished.
    pub fn pending(self: *const Listener) u32 {
        return self.pending_count.load(.monotonic);
    }

    /// Connections turned away because `max_pending` others were pending, or
    /// because `max_pending_addresses` addresses had one and theirs was not
    /// among them.
    pub fn refused(self: *const Listener) u64 {
        return self.refused_count.load(.monotonic);
    }

    /// What `ListenOptions.max_pending_per_address` comes to; 0 = no bound.
    pub fn perAddress(self: *const Listener) u32 {
        return self.max_pending_per_address orelse @max(1, self.max_pending / 4);
    }

    /// How many unfinished connections `address` has, as
    /// `max_pending_per_address` counts them.
    pub fn pendingOf(self: *Listener, address: std.Io.net.IpAddress) u32 {
        return self.addresses.of(hostOf(&address));
    }

    /// Connections turned away because their address had its share of the
    /// pending ones. They are not in `refused`.
    pub fn refusedForAddress(self: *const Listener) u64 {
        return self.refused_address_count.load(.monotonic);
    }

    /// A place among the pending for a connection from `address`, or null
    /// with the refusal counted. The host is what `Incoming.established`
    /// gives back; null inside where no addresses are counted.
    fn admit(self: *Listener, address: *const std.Io.net.IpAddress) ?Place {
        if (self.pending_count.load(.monotonic) >= self.max_pending) {
            _ = self.refused_count.fetchAdd(1, .monotonic);
            return null;
        }
        var place: Place = .{};
        const share = self.perAddress();
        if (share != 0) {
            const host = hostOf(address);
            switch (self.addresses.enter(host, share)) {
                .in => place.host = host,
                .full => {
                    _ = self.refused_address_count.fetchAdd(1, .monotonic);
                    return null;
                },
                .no_room => {
                    _ = self.refused_count.fetchAdd(1, .monotonic);
                    return null;
                },
            }
        }
        _ = self.pending_count.fetchAdd(1, .monotonic);
        return place;
    }

    fn release(self: *Listener, place: Place) void {
        if (place.host) |host| self.addresses.leave(host);
        _ = self.pending_count.fetchSub(1, .monotonic);
    }

    /// The next device. It never waits for a peer to send anything. A
    /// connection that failed before it could be taken is passed over; what
    /// comes back as an error concerns the listener (out of descriptors:
    /// wait a moment and call again).
    pub fn accept(self: *Listener, io: std.Io) std.Io.net.Server.AcceptError!Incoming {
        while (true) {
            var stream = self.server.accept(io) catch |err| switch (err) {
                error.ConnectionAborted, error.ProtocolFailure, error.BlockedByFirewall => continue,
                else => |e| return e,
            };
            const place = self.admit(&stream.socket.address) orelse {
                stream.close(io);
                continue;
            };
            return .{ .stream = stream, .listener = self, .place = place };
        }
    }
};

/// What a pending connection holds of its listener.
const Place = struct {
    host: ?Host = null,
};

/// One accepted connection, unproven until the handshake run over `stream`
/// has succeeded.
pub const Incoming = struct {
    stream: std.Io.net.Stream,
    listener: *Listener,
    is_pending: bool = true,
    place: Place = .{},

    /// The peer's address. A hint for logs, never a proof.
    pub fn peer(self: *const Incoming) std.Io.net.IpAddress {
        return self.stream.socket.address;
    }

    /// Run the handshake (`func(args)`, which returns an error union) with
    /// `timeout_ms` for the whole of it, so that a peer which says nothing or
    /// says it slowly is dropped. Needs an `Io` that grants concurrency:
    /// without it the answer is `error.ConcurrencyUnavailable` and `func` has
    /// not run — never an unbounded wait.
    pub fn run(
        self: *Incoming,
        io: std.Io,
        timeout_ms: u32,
        comptime func: anytype,
        args: std.meta.ArgsTuple(@TypeOf(func)),
    ) deadline.Result(func) {
        _ = self;
        return deadline.run(io, deadline.fromMillis(io, @max(timeout_ms, 1)), func, args);
    }

    /// The handshake succeeded: give the pending slot back, and the
    /// address's.
    pub fn established(self: *Incoming) void {
        if (!self.is_pending) return;
        self.is_pending = false;
        self.listener.release(self.place);
    }

    /// Close the connection and give its slot back. Not from another thread
    /// while one reads: to end a blocked read, `stream.shutdown`, which makes
    /// it fail, and close afterwards.
    pub fn close(self: *Incoming, io: std.Io) void {
        self.established();
        self.stream.close(io);
    }
};

// ── tests: the share of one address (no socket) ────────────────────────────

const testing = std.testing;

/// A listener that has no socket: for `admit`, `established` and the counts.
fn bare(max_pending: u32, per_address: ?u32) Listener {
    return .{ .server = undefined, .max_pending = max_pending, .max_pending_per_address = per_address };
}

fn pendingFrom(l: *Listener, text: []const u8) !?Incoming {
    const address: std.Io.net.IpAddress = try .parse(text, 40000);
    const place = l.admit(&address) orelse return null;
    return .{ .stream = undefined, .listener = l, .place = place };
}

test "max_pending_per_address: silent connections of one address fill its share and no more, and a device at another address is let in" {
    // The exposure audit's case: two places, both taken by one address that says nothing.
    var l = bare(2, null);
    try testing.expectEqual(@as(u32, 1), l.perAddress());
    var silent = (try pendingFrom(&l, "192.0.2.1")).?;
    try testing.expect(null == try pendingFrom(&l, "192.0.2.1"));
    try testing.expectEqual(@as(u64, 1), l.refusedForAddress());
    try testing.expectEqual(@as(u64, 0), l.refused());
    try testing.expectEqual(@as(u32, 1), l.pending());
    var device = (try pendingFrom(&l, "192.0.2.2")).?;
    try testing.expectEqual(@as(u32, 2), l.pending());
    // Now the listener is full, which is counted as that and not as the address's.
    try testing.expect(null == try pendingFrom(&l, "192.0.2.3"));
    try testing.expect(null == try pendingFrom(&l, "192.0.2.1"));
    try testing.expectEqual(@as(u64, 2), l.refused());
    try testing.expectEqual(@as(u64, 1), l.refusedForAddress());

    device.established();
    silent.established();
    try testing.expectEqual(@as(u32, 0), l.pending());
    try testing.expectEqual(@as(u16, 0), l.addresses.used);
}

test "max_pending_per_address: another port is the same address; a finished handshake gives the address's place back, once" {
    var l = bare(16, 2);
    const a: std.Io.net.IpAddress = try .parse("192.0.2.1", 1);
    var first = (try pendingFrom(&l, "192.0.2.1")).?;
    var second = (try pendingFrom(&l, "192.0.2.1")).?;
    try testing.expectEqual(@as(u32, 2), l.pendingOf(a));
    try testing.expect(null == try pendingFrom(&l, "192.0.2.1"));

    first.established();
    first.established();
    try testing.expectEqual(@as(u32, 1), l.pendingOf(a));
    try testing.expectEqual(@as(u32, 1), l.pending());
    var third = (try pendingFrom(&l, "192.0.2.1")).?;
    try testing.expect(null == try pendingFrom(&l, "192.0.2.1"));
    try testing.expectEqual(@as(u64, 2), l.refusedForAddress());

    second.established();
    third.established();
    try testing.expectEqual(@as(u32, 0), l.pendingOf(a));
    try testing.expectEqual(@as(u16, 0), l.addresses.used);
    try testing.expectEqual(@as(u32, 0), l.pending());
}

test "max_pending_per_address: null is a quarter of `max_pending` and at least 1; 0 counts no addresses" {
    for ([_]struct { max: u32, given: ?u32, share: u32 }{
        .{ .max = 16, .given = null, .share = 4 },
        .{ .max = 7, .given = null, .share = 1 },
        .{ .max = 1, .given = null, .share = 1 },
        .{ .max = 0, .given = null, .share = 1 },
        .{ .max = 16, .given = 9, .share = 9 },
        .{ .max = 16, .given = 0, .share = 0 },
    }) |case| {
        const l = bare(case.max, case.given);
        try testing.expectEqual(case.share, l.perAddress());
    }

    var l = bare(5, 0);
    var all: [5]Incoming = undefined;
    for (&all) |*one| one.* = (try pendingFrom(&l, "192.0.2.1")).?;
    try testing.expectEqual(@as(u16, 0), l.addresses.used);
    try testing.expectEqual(@as(u32, 0), l.pendingOf(try .parse("192.0.2.1", 1)));
    try testing.expect(null == try pendingFrom(&l, "192.0.2.1"));
    try testing.expectEqual(@as(u64, 1), l.refused());
    try testing.expectEqual(@as(u64, 0), l.refusedForAddress());
    for (&all) |*one| one.established();
    try testing.expectEqual(@as(u32, 0), l.pending());
}

test "max_pending_per_address: an IPv6 address is its first 64 bits, and an IPv4 address written the IPv6 way is that IPv4 address" {
    var l = bare(16, 1);
    var a = (try pendingFrom(&l, "2001:db8:0:1::1")).?;
    try testing.expect(null == try pendingFrom(&l, "2001:db8:0:1:ffff::2"));
    var b = (try pendingFrom(&l, "2001:db8:0:2::1")).?;
    var c = (try pendingFrom(&l, "::ffff:192.0.2.9")).?;
    try testing.expect(null == try pendingFrom(&l, "192.0.2.9"));
    try testing.expectEqual(@as(u32, 1), l.pendingOf(try .parse("192.0.2.9", 7)));
    // The same four octets at the front of an IPv6 address are another caller.
    var d = (try pendingFrom(&l, "c000:209::")).?;
    // And so are the last four octets of an IPv6 address that is not written that way.
    var e = (try pendingFrom(&l, "::fffe:192.0.2.9")).?;
    try testing.expectEqual(@as(u16, 5), l.addresses.used);
    try testing.expectEqual(@as(u64, 2), l.refusedForAddress());
    for ([_]*Incoming{ &a, &b, &c, &d, &e }) |one| one.established();
    try testing.expectEqual(@as(u16, 0), l.addresses.used);
}

test "max_pending_per_address: the addresses are counted in the order they leave in, and there is room for `max_pending_addresses` of them" {
    var x: Addresses = .{};
    const h = struct {
        fn of(n: u16) Host {
            var host: Host = @splat(0);
            host[0] = 4;
            std.mem.writeInt(u16, host[3..5], n, .big);
            return host;
        }
    }.of;
    // Three addresses; the middle one leaves, and the other two are still counted as they were.
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(1), 3));
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(2), 3));
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(3), 3));
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(3), 3));
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(1), 3));
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(1), 3));
    try testing.expectEqual(Addresses.Entered.full, x.enter(h(1), 3));
    x.leave(h(2));
    try testing.expectEqual(@as(u16, 2), x.used);
    try testing.expectEqual(@as(u32, 3), x.of(h(1)));
    try testing.expectEqual(@as(u32, 0), x.of(h(2)));
    try testing.expectEqual(@as(u32, 2), x.of(h(3)));
    // One that is not there leaves nothing.
    x.leave(h(2));
    try testing.expectEqual(@as(u16, 2), x.used);
    x.leave(h(1));
    try testing.expectEqual(@as(u32, 2), x.of(h(1)));
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(1), 3));
    try testing.expectEqual(Addresses.Entered.full, x.enter(h(1), 3));
    for (0..3) |_| x.leave(h(1));
    for (0..2) |_| x.leave(h(3));
    try testing.expectEqual(@as(u16, 0), x.used);

    try testing.expectEqual(@as(u16, 256), max_pending_addresses);
    for (0..max_pending_addresses) |n| try testing.expectEqual(Addresses.Entered.in, x.enter(h(@intCast(n + 10)), 1));
    try testing.expectEqual(Addresses.Entered.no_room, x.enter(h(5), 1));
    // One that is there is still counted, and refused as its own.
    try testing.expectEqual(Addresses.Entered.full, x.enter(h(10), 1));
    x.leave(h(200));
    try testing.expectEqual(Addresses.Entered.in, x.enter(h(5), 1));
    try testing.expectEqual(@as(u32, 1), x.of(h(265)));
}

test "max_pending_per_address: with more addresses than there is room for, the next address is refused as a full listener is" {
    var l = bare(1000, 1);
    var all: [max_pending_addresses]Incoming = undefined;
    var text: [32]u8 = undefined;
    for (&all, 0..) |*one, n| {
        one.* = (try pendingFrom(&l, try std.mem.print(&text, "198.51.100.{d}", .{n}))).?;
    }
    try testing.expect(null == try pendingFrom(&l, "192.0.2.1"));
    try testing.expectEqual(@as(u64, 1), l.refused());
    try testing.expectEqual(@as(u64, 0), l.refusedForAddress());
    try testing.expectEqual(@as(u32, max_pending_addresses), l.pending());
    all[17].established();
    var late = (try pendingFrom(&l, "192.0.2.1")).?;
    late.established();
    for (&all) |*one| one.established();
    try testing.expectEqual(@as(u32, 0), l.pending());
    try testing.expectEqual(@as(u16, 0), l.addresses.used);
}
