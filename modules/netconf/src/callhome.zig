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
    reuse_address: bool = true,
};

/// A listening socket for devices that call. `accept` may be called from one
/// task; the `Incoming`s it returns may be finished on others. The listener
/// must not move while an `Incoming` is alive.
pub const Listener = struct {
    server: std.Io.net.Server,
    max_pending: u32,
    pending_count: std.atomic.Value(u32) = .init(0),
    refused_count: std.atomic.Value(u64) = .init(0),

    /// `address` carries the port (`ssh_port` or `tls_port`; 0 picks one).
    pub fn init(io: std.Io, address: std.Io.net.IpAddress, options: ListenOptions) std.Io.net.IpAddress.ListenError!Listener {
        return .{
            .server = try address.listen(io, .{ .reuse_address = options.reuse_address }),
            .max_pending = options.max_pending,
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

    /// Connections turned away because `max_pending` others were pending.
    pub fn refused(self: *const Listener) u64 {
        return self.refused_count.load(.monotonic);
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
            if (self.pending_count.load(.monotonic) >= self.max_pending) {
                _ = self.refused_count.fetchAdd(1, .monotonic);
                stream.close(io);
                continue;
            }
            _ = self.pending_count.fetchAdd(1, .monotonic);
            return .{ .stream = stream, .listener = self };
        }
    }
};

/// One accepted connection, unproven until the handshake run over `stream`
/// has succeeded.
pub const Incoming = struct {
    stream: std.Io.net.Stream,
    listener: *Listener,
    is_pending: bool = true,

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

    /// The handshake succeeded: give the pending slot back.
    pub fn established(self: *Incoming) void {
        if (!self.is_pending) return;
        self.is_pending = false;
        _ = self.listener.pending_count.fetchSub(1, .monotonic);
    }

    /// Close the connection and give its slot back. Not from another thread
    /// while one reads: to end a blocked read, `stream.shutdown`, which makes
    /// it fail, and close afterwards.
    pub fn close(self: *Incoming, io: std.Io) void {
        self.established();
        self.stream.close(io);
    }
};
