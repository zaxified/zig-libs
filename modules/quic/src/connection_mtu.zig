// SPDX-License-Identifier: MIT

//! The size of datagrams a path carries (RFC 9000 §14, RFC 8899). A path begins at 1200 octets. While
//! data is under way, single datagrams of a larger size are sent that hold nothing anybody would miss;
//! the one that is acknowledged says what fits. There is no timer: a connection that sends nothing
//! needs no larger datagrams. What a router says (ICMP) is not asked for: anybody can say it.

const std = @import("std");
const types = @import("types.zig");
const recovery_mod = @import("recovery.zig");
const Connection = @import("connection.zig").Connection;
const Instant = types.Instant;

/// RFC 9000 §14: what every path has to carry.
pub const least: u16 = 1200;

/// Between 1200 and the ceiling only sizes that links are known to have, in UDP payload: the least MTU of IPv6,
/// the tunnels (1420 and 1440 octets of IP), PPPoE, Ethernet with IPv6 and with IPv4, jumbo frames.
const steps = [_]u16{ 1200, 1232, 1392, 1420, 1444, 1452, 1472, 4096, 8952 };

/// A size that was lost so often in a row is too large.
const max_tries = 3;
/// So many datagrams of more than 1200 octets lost, none acknowledged that was sent after the first of
/// them, and one of them sent when the first was known to be lost: the path carries less now.
const black_hole = 6;
const second = std.time.ns_per_s;
/// Until the next search: after a black hole, and to see whether a path has become wider.
const rest_after_black_hole = 60 * second;
const rest_after_search = 600 * second;

pub const Search = struct {
    /// The smallest size that did not pass; 0: none is known.
    bad: u16 = 0,
    /// The size of the probe under way, 0: none is. Its packet number.
    asked: u16 = 0,
    number: u62 = 0,
    tries: u8 = 0,
    /// Large packets lost in a row, and the first number that would count: after the last acknowledged.
    missing: u8 = 0,
    from: u62 = 0,
    /// The next packet number when the first of `missing` was given up: what has that number or a later one was sent
    /// when the loss was known.
    known: u62 = 0,
    /// No probe before that.
    rest_until: Instant = 0,
    /// What came of a probe, or that the path is a black hole. `settle` draws the conclusion, once recovery is done.
    verdict: enum { none, passed, lost, narrow } = .none,
};

/// The size to try now. Null: nothing is left to learn.
pub fn wanted(c: *const Connection) ?u16 {
    const s = &c.mtu;
    const now = c.max_datagram;
    // Most paths carry it.
    if (s.bad == 0) return if (c.largest > now) c.largest else null;
    var between: [steps.len]u16 = undefined;
    var n: usize = 0;
    for (steps) |x| if (x > now and x < s.bad) {
        between[n] = x;
        n += 1;
    };
    return if (n == 0) null else between[n / 2];
}

/// May a probe of what size go out now, beside the data?
pub fn due(c: *Connection) ?u16 {
    const s = &c.mtu;
    if (c.largest == c.max_datagram or s.asked != 0 or c.now < s.rest_until) return null;
    if (c.state != .confirmed or !c.path.validated or c.validation.ends_at != null) return null;
    const p = &c.recovery.current;
    if (p.in_flight < c.max_datagram) return null;
    const size = wanted(c) orelse return null;
    if (p.in_flight +| size > p.congestion.window()) return null;
    return size;
}

pub fn sent(c: *Connection, size: u16, number: u62) void {
    c.mtu.asked = size;
    c.mtu.number = number;
    c.stats.mtu_probes += 1;
}

pub fn onAcked(c: *Connection, p: recovery_mod.Packet) void {
    const s = &c.mtu;
    if (s.asked != 0 and p.pn == s.number) {
        s.verdict = .passed;
    } else if (p.size <= least) return;
    s.missing = 0;
    s.from = @max(s.from, p.pn +| 1);
}

pub fn onLost(c: *Connection, p: recovery_mod.Packet) void {
    const s = &c.mtu;
    if (s.asked != 0 and p.pn == s.number) {
        s.verdict = .lost;
    } else if (p.size > least and p.pn >= s.from and c.max_datagram > least) {
        if (s.missing == 0) s.known = c.recovery.numbers()[@backingInt(recovery_mod.Space.application)];
        s.missing +|= 1;
        // A queue that is full drops a whole batch, and a short datagram behind it arrives and tells: the large ones
        // under way by then say within a round trip that it was the queue. Only one sent after that speaks for the path.
        if (s.missing >= black_hole and p.pn >= s.known) s.verdict = .narrow;
    }
}

/// After recovery has looked at an ACK or at the time. `timeouts`: so many in a row, with this one.
pub fn settle(c: *Connection, timeouts: u32) void {
    const s = &c.mtu;
    if (timeouts >= 2 and c.max_datagram > least) s.verdict = .narrow;
    const verdict = s.verdict;
    s.verdict = .none;
    switch (verdict) {
        .none => return,
        .passed => {
            use(c, s.asked);
            s.tries = 0;
        },
        .lost => {
            c.stats.mtu_probes_lost += 1;
            s.tries += 1;
            if (s.tries == max_tries) {
                s.bad = s.asked;
                s.tries = 0;
            }
        },
        .narrow => {
            c.stats.mtu_black_holes += 1;
            use(c, least);
            s.* = .{ .from = s.from, .rest_until = c.now +| rest_after_black_hole };
            return;
        },
    }
    s.asked = 0;
    if (wanted(c) == null) {
        s.bad = 0;
        s.rest_until = c.now +| rest_after_search;
    }
}

/// The peer is elsewhere: what is under way says nothing about the path in use now, and least of all what
/// is lost of it. `same`: only the port is another one, and the path most likely the same.
pub fn moved(c: *Connection, same: bool) void {
    const s = &c.mtu;
    const from = c.recovery.numbers()[@backingInt(recovery_mod.Space.application)];
    s.* = if (same) .{ .bad = s.bad, .rest_until = s.rest_until, .from = from } else .{ .from = from };
}

/// The peer takes no more than that (`max_udp_payload_size`).
pub fn limit(c: *Connection, most: u64) void {
    c.largest = @intCast(@max(least, @min(c.largest, most)));
}

pub fn use(c: *Connection, size: u16) void {
    c.max_datagram = size;
    c.recovery.setMaxDatagram(c.now, size);
}
