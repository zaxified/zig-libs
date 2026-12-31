// SPDX-License-Identifier: MIT

//! The TLS sessions of encrypted DNS servers, for the connections that come after: DNS over TLS (RFC 7858) and
//! DNS over QUIC (RFC 9250 sections 4.5 and 5.5.3). One `Sessions` holds the tickets of the servers of one
//! transport, under the name each server was verified for. Two rules about what a ticket tells an observer are
//! kept for both transports: a ticket is offered once (RFC 8446 appendix C.4), and not from another local address
//! than the one it came to (RFC 9250 section 5.5.3 says so for QUIC; over TLS the server could link the client of
//! the old network and the one of the new in the same way).

const std = @import("std");
const tlsclient = @import("tlsclient");

const net = std.Io.net;

/// TLS over TCP, or the handshake of QUIC: `tlsclient` keeps the two apart.
pub const Kind = @FieldType(tlsclient.Client.ClientSession, "kind");

/// The sessions of the servers of one transport, for the connections of one or of several threads. It holds
/// pointers into itself: it stays where `init` found it, until `deinit`.
pub const Sessions = struct {
    lock: std.Io.Mutex,
    cache: tlsclient.Client.SessionCache,
    entries: [capacity]tlsclient.Client.ClientSession,
    kind: Kind,
    /// Where each server was last reached from; the oldest goes first.
    ways: [capacity]?Way,
    ways_next: usize,

    /// Names of servers with a session at a time; one more takes the place of the oldest.
    pub const capacity = 4;

    const Way = struct { remote: net.IpAddress, local: ?net.IpAddress };

    pub fn init(s: *Sessions, io: std.Io, kind: Kind) void {
        s.lock = .init;
        s.cache = .init(&s.entries, .{ .io = io, .mutex = &s.lock });
        // A ticket is used once (RFC 8446 appendix C.4; RFC 9250 section 5.5.3).
        s.cache.offer_once = true;
        s.kind = kind;
        s.ways = @splat(null);
        s.ways_next = 0;
    }

    /// Wipes every session.
    pub fn deinit(s: *Sessions) void {
        s.cache.deinit();
    }

    /// Whether a connection to `name` made now would have a ticket to offer: one came since the last was
    /// offered.
    pub fn ready(s: *Sessions, name: []const u8) bool {
        s.cache.acquire();
        defer s.cache.release();
        const e = s.cache.findKind(s.kind, name) orelse return false;
        return e.usable;
    }

    /// RFC 9250 section 5.5.3: no resumption once the client's connectivity has changed, or the server could tell
    /// that the client in the new network is the one it knew in the old. What can be seen of that from here is
    /// the local address a datagram to `remote` leaves from: the session of `name` is dropped unless that is
    /// the one the server was last reached from. A network that hands out the address of the one before is not
    /// told apart.
    pub fn sameWay(s: *Sessions, io: std.Io, remote: *const net.IpAddress, name: []const u8) void {
        const local = localFor(io, remote);
        s.cache.acquire();
        defer s.cache.release();
        const way = for (&s.ways) |*w| {
            if (w.*) |*x| if (x.remote.eql(remote)) break x;
        } else {
            // Not seen before, or pushed out since: whatever session the name has came over some other way.
            _ = s.cache.dropKind(s.kind, name);
            s.ways[s.ways_next] = .{ .remote = remote.*, .local = local };
            s.ways_next = (s.ways_next + 1) % capacity;
            return;
        };
        if (!sameLocal(way.local, local)) _ = s.cache.dropKind(s.kind, name);
        way.local = local;
    }

    /// Two looks at the local address saw the same one. An address that could not be told is like no other,
    /// itself included.
    pub fn sameLocal(was: ?net.IpAddress, now: ?net.IpAddress) bool {
        const a = was orelse return false;
        const b = now orelse return false;
        return a.eql(&b);
    }
};

/// The address this machine would send to `remote` from, without its port; null when it has no way there or
/// cannot tell. Connecting a socket for datagrams sends nothing, and the route of a datagram is the route of a
/// TCP segment.
pub fn localFor(io: std.Io, remote: *const net.IpAddress) ?net.IpAddress {
    const s = remote.connect(io, .{ .mode = .dgram, .protocol = .udp }) catch |err| {
        // The caller's, at the next place that can be cancelled.
        if (err == error.Canceled) io.recancel();
        return null;
    };
    defer s.close(io);
    var local = s.socket.address;
    local.setPort(0);
    return local;
}

// The tests are in `sessions_test.zig`: this file is not compiled without DNS over TLS or DNS over QUIC, and a
// test in it would be absent there, not skipped.
