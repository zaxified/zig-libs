// SPDX-License-Identifier: MIT

//! NETCONF over TLS (RFC 7589): the adapter between a TLS client session and
//! the `Transport` seam. The handshake is not here — this module does not
//! depend on a TLS library. The sibling `tlsclient.Client` fits as it is; so
//! does any type with a `reader: std.Io.Reader` field, a `writer:
//! std.Io.Writer` field and `end()`, which sends close_notify.
//!
//! What RFC 7589 asks of the handshake is the caller's to set on a direct
//! connection (with `tlsclient`: `host = .{ .explicit = name }` and a CA
//! bundle, so the server's name is checked per RFC 9525; `client_auth`, for
//! the mutual authentication §2 requires; `allow_truncation_attacks` left
//! false). On a call-home connection `callhome.connectTls` sets and checks
//! those itself. The port is `callhome.netconf_tls_port` (6513).
//!
//! Framing is RFC 6242's, unchanged: `Client.hello` negotiates chunked
//! framing when both peers advertise `:base:1.1`.

const std = @import("std");
const client = @import("client.zig");

const Transport = client.Transport;
const TransportError = client.TransportError;

/// `Transport` over an established TLS client session of type `Tls`.
///
///     var adapter: netconf.TlsTransport(tlsclient.Client) = .init(&tls, &net_writer.interface);
///     var c = try netconf.Client.init(gpa, adapter.transport(), .{});
///     try c.hello();
///     ...
///     try c.closeSession();
///     try adapter.close(); // close_notify
///
/// Owns nothing. Not thread-safe, like the session under it: to stop a read
/// blocked in another thread, shut the socket down; the read then fails.
///
/// There is no bounded wait here: `read` blocks until the peer sends, so
/// `Options.max_idle_reads` never applies. Against a peer that stalls, run
/// `hello` and each call under `deadline.run` with `net_reader` and
/// `net_writer` set, or shut the socket down.
///
/// The end of the stream is `error.EndOfStream` only after the peer's
/// close_notify. A TCP connection that ends without one is `error.ReadFailed`
/// (with `tlsclient`, `read_err` says `TlsConnectionTruncated`).
pub fn TlsTransport(comptime Tls: type) type {
    return struct {
        tls: *Tls,
        /// The writer the session seals its records into (the socket's).
        under: *std.Io.Writer,
        /// Set both to have a `std.Io` cancelation surface as
        /// `error.Canceled` and not as a failed read or write.
        net_reader: ?*const std.Io.net.Stream.Reader = null,
        net_writer: ?*const std.Io.net.Stream.Writer = null,

        const Self = @This();

        pub fn init(tls: *Tls, under: *std.Io.Writer) Self {
            return .{ .tls = tls, .under = under };
        }

        pub fn transport(self: *Self) Transport {
            return .{ .ctx = self, .vtable = &vtable };
        }

        /// Send close_notify (RFC 7589 §2.5: after `<close-session>` both
        /// sides close the TLS connection). The socket stays the caller's to
        /// close.
        pub fn close(self: *Self) TransportError!void {
            self.tls.end() catch return self.writeError();
            self.under.flush() catch return self.writeError();
        }

        fn writeError(self: *const Self) TransportError {
            if (self.net_writer) |w| if (w.err) |e| if (e == error.Canceled) return error.Canceled;
            return error.WriteFailed;
        }

        const vtable: Transport.VTable = .{ .read = readFn, .write = writeFn };

        fn readFn(ctx: *anyopaque, buf: []u8) TransportError!usize {
            const self: *Self = @ptrCast(@alignCast(ctx));
            const r = &self.tls.reader;
            const have = r.peekGreedy(1) catch |e| switch (e) {
                error.EndOfStream => return error.EndOfStream,
                error.ReadFailed => {
                    if (self.net_reader) |n| if (n.err) |ne| if (ne == error.Canceled) return error.Canceled;
                    return error.ReadFailed;
                },
            };
            const n = @min(buf.len, have.len);
            @memcpy(buf[0..n], have[0..n]);
            r.toss(n);
            return n;
        }

        fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.tls.writer.writeAll(bytes) catch return self.writeError();
            self.tls.writer.flush() catch return self.writeError();
            self.under.flush() catch return self.writeError();
        }
    };
}
