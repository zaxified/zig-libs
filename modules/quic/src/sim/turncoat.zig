// SPDX-License-Identifier: MIT

//! A client that connects as it should and then hands its keys to the adversary: how the attack
//! scripts reach a server that wants a real handshake.

const std = @import("std");
const api = @import("api.zig");
const adv = @import("adversary.zig");
const real = @import("real.zig");

pub const Setup = struct { real: *const real.Setup, script: *const adv.Script };

fn later(_: api.Setup, _: *adv.Session) void {}

pub const Turncoat = struct {
    pub const caps: api.Caps = .{};
    /// From the end of the handshake to the first attack: every ACK has arrived.
    const calm = 500 * std.time.ns_per_ms;

    gpa: std.mem.Allocator,
    setup: api.Setup,
    honest: real.Subject,
    turn_at: ?api.Instant = null,
    adversary: ?adv.Adversary = null,

    pub fn init(gpa: std.mem.Allocator, setup: api.Setup) !Turncoat {
        const s: *const Setup = @ptrCast(@alignCast(setup.ctx.?));
        var inner = setup;
        inner.ctx = s.real;
        return .{ .gpa = gpa, .setup = setup, .honest = try .init(gpa, inner) };
    }

    pub fn deinit(t: *Turncoat) void {
        if (t.adversary) |*a| a.deinit();
        t.honest.deinit();
    }

    pub fn event(t: *Turncoat) ?api.Event {
        // The application of an adversary is its script.
        if (t.adversary == null) while (t.honest.event()) |_| {};
        return null;
    }

    pub fn nextTimeout(t: *const Turncoat) ?api.Instant {
        if (t.adversary) |*a| return a.nextTimeout();
        const x = t.honest.nextTimeout() orelse return t.turn_at;
        return @min(x, t.turn_at orelse x);
    }

    pub fn handleTimeout(t: *Turncoat, now: api.Instant) void {
        if (t.adversary) |*a| return a.handleTimeout(now);
        if (t.turn_at) |at| if (at <= now) {
            t.turn(now) catch @panic("the adversary could not begin");
            return t.adversary.?.handleTimeout(now);
        };
        t.honest.handleTimeout(now);
    }

    fn turn(t: *Turncoat, now: api.Instant) !void {
        const s: *const Setup = @ptrCast(@alignCast(t.setup.ctx.?));
        const script: adv.Script = .{ .actions = s.script.actions, .session = later, .observed = s.script.observed };
        var setup = t.setup;
        setup.now = now;
        setup.ctx = &script;
        var a: adv.Adversary = try .init(t.gpa, setup);
        a.script = s.script;
        const c = t.honest.c;
        a.session.keys = .{ .client = c.keys.write, .server = c.keys.read, .cid_len = 8 };
        a.dcid = c.remote_ids.cid().slice()[0..8].*;
        a.next_pn[@backingInt(adv.Space.one_rtt)] = try c.recovery.nextPacketNumber(.application);
        a.largest = c.recovery.largestReceived(.application);
        t.adversary = a;
    }

    pub fn receive(t: *Turncoat, now: api.Instant, d: anytype) void {
        if (t.adversary) |*a| return a.receive(now, d);
        t.honest.receive(now, d);
        if (t.turn_at == null and t.honest.c.state == .confirmed) t.turn_at = now + calm;
    }

    pub fn transmit(t: *Turncoat, now: api.Instant, out: []u8, max: u16) ?api.Transmit {
        if (t.adversary) |*a| return a.transmit(now, out, max);
        const x = t.honest.transmit(now, out, max) orelse return null;
        return .{ .local = x.local, .remote = x.remote, .ecn = x.ecn, .len = x.len, .segment_size = x.segment_size };
    }
};
