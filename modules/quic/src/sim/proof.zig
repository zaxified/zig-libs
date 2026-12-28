// SPDX-License-Identifier: MIT

//! `Connection.transmit` for the simulations, which holds every call to what `connection_paths.zig` promises
//! of an address that is not proved yet ("While an address is unproved"), and either end to this: who waits for
//! an answer and is not stopped by the limit of an unproved address has a timer, in the handshake too.

const std = @import("std");
const types = @import("../types.zig");
const connection = @import("../connection.zig");
const paths = @import("../connection_paths.zig");
const Connection = connection.Connection;

pub const Error = error{
    /// Octets are left at an unproved address, and no timer that would use them.
    UnprovedWithoutTimer,
    /// What is left of the limit pays for a challenge no more, and none was sent.
    ChallengeNotPaid,
    /// Only the limit of an unproved address may stop the probe timeout.
    BlockedWithoutLimit,
    /// Something asks for an ACK, or waits for the window, and no timer would ever bring it up again.
    WaitsWithoutTimer,
};

pub fn transmit(c: *Connection, now: types.Instant, out: []u8, max: u16) Error!?connection.Transmit {
    const asks = c.path.ask;
    const paid = c.path.budget() >= paths.askSizeHere(c);
    const t = c.transmit(now, out, max);
    if (c.isOver() or out.len < 1200 or max == 0) return t;
    errdefer std.debug.print("{t} {t}, asked {d}, ask {}, {d} received, {d} sent, ends {any}, again {any}, timer {any}\n", .{ c.side, c.state, c.path.asked, c.path.ask, c.path.received, c.path.sent, c.validation.ends_at, c.validation.again_at, c.recovery.timer });
    const left = c.path.budget() >= paths.askSizeHere(c);
    if (asks and c.path.ask and paid and !left) return error.ChallengeNotPaid;
    if (t != null) return t;
    // In the handshake the most that any datagram has to have: nothing is kept for challenges yet.
    const enough: u64 = if (c.state == .handshaking) 1200 else std.math.maxInt(u64);
    if (c.recovery.amplification_blocked and c.path.budget() >= enough) return error.BlockedWithoutLimit;
    if (waits(c) and c.recovery.timer == null and c.recovery.pacer_wake == null) return error.WaitsWithoutTimer;
    if (left and !timed(c)) return error.UnprovedWithoutTimer;
    return null;
}

fn waits(c: *const Connection) bool {
    if (c.recovery.amplification_blocked) return false;
    for (&c.recovery.spaces, 0..) |*s, i| {
        // RFC 9002 §6.2.1: 1-RTT data has none before the handshake is confirmed.
        if (i == @backingInt(@import("../recovery.zig").Space.application) and !c.recovery.confirmed) continue;
        if (s.eliciting != 0 or s.held) return true;
    }
    // §6.2.2.1: its server may be able to say nothing until it hears more. One that stops that timer as early as the RFC lets it
    // (`real.Setup.impatient`) is excused.
    return c.side == .client and c.state != .confirmed and c.recovery.patient;
}

/// Is there a timer for the next challenge? The end of the validation is none: it gives the address up.
fn timed(c: *const Connection) bool {
    // Before that the peer could not answer, and the handshake has timers of its own.
    if (c.side == .client or c.state != .confirmed) return true;
    if (c.validation.ends_at == null) return c.path.validated;
    // With room in the window it would have gone at once.
    if (c.path.ask) return c.recovery.timer != null or c.recovery.pacer_wake != null;
    return c.path.asked == paths.max_challenges or c.validation.again_at != null;
}
