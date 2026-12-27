// SPDX-License-Identifier: MIT

//! Every invariant of the rig seen to fail: a toy wrapped in one that misbehaves in one way, or a
//! run whose limits are set so that they are broken.

const std = @import("std");
const testing = std.testing;
const rigmod = @import("rig.zig");
const profiles = @import("profiles.zig");
const toy = @import("toy.zig");
const api = @import("api.zig");
const net = @import("net.zig");

const Toy = toy.Toy;

const How = enum {
    nothing,
    events_forever,
    accept_twice,
    empty_transmit,
    data_beyond,
    fin_early,
    silent_close,
    timer_after_close,
    leak,
    /// Nothing is put on the wire after the close.
    mute_close,
    /// The same, and the close is not reported either.
    mute_silent_close,
    /// Reports itself closed before anything happened.
    closes_itself,
    never_accepts,
    ignores_stop,
    in_flight_low,
    in_flight_high,
};

const Bad = struct {
    pub const caps = Toy.caps;

    t: Toy,
    how: How,
    accepted: ?api.StreamId = null,
    gpa: std.mem.Allocator,
    said_closed: bool = false,

    pub fn init(gpa: std.mem.Allocator, setup: api.Setup) !Bad {
        const how: How = if (setup.ctx) |p| @as(*const How, @ptrCast(@alignCast(p))).* else .nothing;
        var inner = setup;
        inner.ctx = null;
        var t = try Toy.init(gpa, inner);
        errdefer t.deinit();
        // Never freed: the rig's counting allocator has to see it.
        if (how == .leak) _ = try gpa.alloc(u8, 8);
        return .{ .t = t, .how = how, .gpa = gpa };
    }

    pub fn deinit(b: *Bad) void {
        b.t.deinit();
    }

    pub fn receive(b: *Bad, now: api.Instant, dgram: anytype) void {
        b.t.receive(now, dgram);
    }

    pub fn handleTimeout(b: *Bad, now: api.Instant) void {
        b.t.handleTimeout(now);
    }

    pub fn transmit(b: *Bad, now: api.Instant, out: []u8, max: u16) ?api.Transmit {
        if ((b.how == .mute_close or b.how == .mute_silent_close) and b.t.closed != null) return null;
        var tr = b.t.transmit(now, out, max) orelse return null;
        if (b.how == .empty_transmit) tr.len = 0;
        return tr;
    }

    pub fn nextTimeout(b: *const Bad) ?api.Instant {
        if (b.how == .timer_after_close and b.t.closed != null) return 1 << 62;
        return b.t.nextTimeout();
    }

    pub fn event(b: *Bad) ?api.Event {
        if (b.how == .events_forever) return .handshake_confirmed;
        if (b.how == .closes_itself and !b.said_closed) {
            b.said_closed = true;
            return .{ .closed = .idle_timeout };
        }
        while (b.t.event()) |ev| {
            if ((b.how == .silent_close or b.how == .mute_silent_close) and ev == .closed) continue;
            return ev;
        }
        return null;
    }

    pub fn openStream(b: *Bad, dir: api.Dir) !api.StreamId {
        return b.t.openStream(dir);
    }

    pub fn acceptStream(b: *Bad, dir: api.Dir) error{OutOfMemory}!?api.StreamId {
        if (b.how == .never_accepts) return null;
        if (try b.t.acceptStream(dir)) |id| {
            b.accepted = id;
            return id;
        }
        if (b.how == .accept_twice and dir == .bidi) {
            defer b.accepted = null;
            return b.accepted;
        }
        return null;
    }

    pub fn peek(b: *Bad, id: api.StreamId) !api.Readable {
        const got = try b.t.peek(id);
        const long: [1 << 16]u8 = @splat(0);
        return switch (b.how) {
            .data_beyond => .{ .bytes = &long, .fin = false },
            .fin_early => .{ .bytes = "", .fin = true },
            else => got,
        };
    }

    pub fn consume(b: *Bad, id: api.StreamId, n: usize) void {
        b.t.consume(id, n);
    }

    pub fn write(b: *Bad, id: api.StreamId, bytes: []const u8) !usize {
        return b.t.write(id, bytes);
    }

    pub fn writeBorrowed(b: *Bad, id: api.StreamId, bytes: []const u8) !usize {
        return b.t.writeBorrowed(id, bytes);
    }

    pub fn finish(b: *Bad, id: api.StreamId) !void {
        return b.t.finish(id);
    }

    pub fn reset(b: *Bad, id: api.StreamId, code: u62) void {
        b.t.reset(id, code);
    }

    pub fn stopSending(b: *Bad, id: api.StreamId, code: u62) void {
        if (b.how != .ignores_stop) b.t.stopSending(id, code);
    }

    pub fn close(b: *Bad, now: api.Instant, code: u62, reason: []const u8) void {
        b.t.close(now, code, reason);
    }

    pub fn inspect(b: *const Bad) api.Inspect {
        var v = b.t.inspect();
        if (b.how == .in_flight_low) v.bytes_in_flight -|= 1;
        if (b.how == .in_flight_high) v.bytes_in_flight += 1;
        return v;
    }
};

const Rig = rigmod.Rig(Bad, Bad);

fn expectViolation(want: ?anyerror, client: How, server: How, change: rigmod.Options) !void {
    var opts = change;
    opts.client_ctx = &client;
    opts.server_ctx = &server;
    var res = try Rig.run(testing.allocator, opts);
    defer res.deinit(testing.allocator);
    try testing.expectEqual(want, res.violation);
}

test "rig: each invariant about the subject's calls and streams fails on a subject that breaks it" {
    const base: rigmod.Options = .{ .profile = profiles.byName("clean").? };
    try expectViolation(null, .nothing, .nothing, base);
    try expectViolation(error.EventsDoNotEnd, .events_forever, .nothing, base);
    try expectViolation(error.StreamAcceptedTwice, .nothing, .accept_twice, base);
    try expectViolation(error.BadTransmit, .empty_transmit, .nothing, base);
    try expectViolation(error.DataBeyondEnd, .data_beyond, .nothing, base);
    try expectViolation(error.DataTruncated, .fin_early, .nothing, base);
    try expectViolation(error.CloseNotReported, .silent_close, .nothing, base);
    try expectViolation(error.TimerLeftAfterClose, .nothing, .timer_after_close, base);
    try expectViolation(error.TimerLeftAfterClose, .timer_after_close, .nothing, base);
    try expectViolation(error.Leak, .leak, .nothing, base);
    try expectViolation(error.Leak, .nothing, .leak, base);
    try expectViolation(error.InFlightWrong, .in_flight_low, .nothing, base);
    try expectViolation(error.InFlightWrong, .nothing, .in_flight_high, base);
}

test "rig: what counts as arrived, and as still expected" {
    const clean = profiles.byName("clean").?;
    // A stream the other end has not even accepted has not arrived, although all of it was
    // acknowledged.
    try expectViolation(error.Stalled, .nothing, .never_accepts, .{ .profile = clean, .workload = .{ .client_bidi = 0, .client_uni = 1 } });
    // Reading stops with `stopSending`, whether or not the other end stops sending.
    var client: How = .ignores_stop;
    var server: How = .nothing;
    var res = try Rig.run(testing.allocator, .{ .profile = clean, .workload = .{ .down = 60_000, .stop_after = 5000 }, .client_ctx = &client, .server_ctx = &server });
    defer res.deinit(testing.allocator);
    try testing.expectEqual(@as(?anyerror, null), res.violation);
    try testing.expect(res.read[0] < 60_000);
    try testing.expect(res.complete[0] and res.complete[1]);

    // A close somebody asked for ends the expectation of data: the peer that never heard of it
    // gives up after its idle time, far past the stall limit.
    try expectViolation(error.Incomplete, .mute_close, .nothing, .{ .profile = clean, .workload = .{ .close_after = 1000 }, .stall_us = 5_000_000 });
    // So does the call itself, when all the data was there, even if nobody reports the close.
    try expectViolation(error.CloseNotReported, .mute_silent_close, .silent_close, .{ .profile = clean, .stall_us = 5_000_000 });
    // A run that does not demand all data is not judged for standing still.
    try expectViolation(null, .nothing, .nothing, .{ .profile = profiles.byName("blackout").?, .stall_us = 1_000_000, .expect_complete = false });
    // One end closed and nobody asked for a close: that is a close reported, and nothing more is due.
    try expectViolation(null, .nothing, .closes_itself, .{ .profile = clean, .until_us = 5_000, .expect_complete = false });

    // Progress resets the stall clock: a transfer many times longer than the limit passes.
    const slow: net.Profile = .{ .name = "slow", .up = .{ .delay_us = 10_000, .rate = 500_000, .queue_limit = 64 }, .down = .{ .delay_us = 10_000, .rate = 500_000, .queue_limit = 64 } };
    var long = try Rig.run(testing.allocator, .{ .profile = &slow, .workload = .{ .down = 500_000 }, .stall_us = 300_000 });
    defer long.deinit(testing.allocator);
    try testing.expectEqual(@as(?anyerror, null), long.violation);
    try testing.expect(long.time_us > 900_000);
}

test "rig: a subject that only closes is reported for both ends at once" {
    const clean = profiles.byName("clean").?;
    var client: How = .mute_close;
    var server: How = .nothing;
    var res = try Rig.run(testing.allocator, .{ .profile = clean, .client_ctx = &client, .server_ctx = &server });
    defer res.deinit(testing.allocator);
    try testing.expectEqual(@as(?anyerror, null), res.violation);
    try testing.expectEqual(res.close_called_at, res.closed_at[0]);

    // The event that `close` queued is taken at once, also when nothing else is going on: the
    // closer is woken by the reader, no datagram and no event.
    var woken = try Rig.run(testing.allocator, .{ .profile = clean, .workload = .{ .pause = .{ .side = .server, .after = 0, .for_us = 5_500_000 } }, .client_ctx = &client, .server_ctx = &server });
    defer woken.deinit(testing.allocator);
    try testing.expect(woken.close_called_at >= 5_500_000);
    try testing.expectEqual(woken.close_called_at, woken.closed_at[0]);
}

test "rig: the limits of a run are invariants" {
    var opts: rigmod.Options = .{ .profile = profiles.byName("clean").? };
    // Both ends must have said `closed` within this of the call: the way there takes 10 ms.
    opts.close_within_us = 1;
    try expectViolation(error.CloseTooLate, .nothing, .nothing, opts);
    opts = .{ .profile = opts.profile, .events_max = 20 };
    try expectViolation(error.Livelock, .nothing, .nothing, opts);
    // The run is cut off before anything has crossed the wire.
    opts = .{ .profile = opts.profile, .until_us = 5_000 };
    try expectViolation(error.Incomplete, .nothing, .nothing, opts);
    opts.expect_complete = false;
    try expectViolation(error.NeitherDataNorClose, .nothing, .nothing, opts);
    // A subject that holds more than the bound, the client's own bound apart.
    opts = .{ .profile = opts.profile, .alloc_bound = 1000 };
    try expectViolation(error.MemoryBound, .nothing, .nothing, opts);
    opts.client_alloc_bound = 4 << 20;
    opts.alloc_bound = 20_000;
    try expectViolation(error.MemoryBound, .nothing, .nothing, opts);
}

test "rig: a silent network for longer than the stall limit is a deadlock" {
    const opts: rigmod.Options = .{ .profile = profiles.byName("blackout").?, .stall_us = 1_000_000 };
    var client: How = .nothing;
    var server: How = .nothing;
    var res = try Rig.run(testing.allocator, .{ .profile = opts.profile, .stall_us = 1_000_000, .client_ctx = &client, .server_ctx = &server });
    defer res.deinit(testing.allocator);
    try testing.expectEqual(@as(?anyerror, error.Stalled), res.violation);
    // The time of the violation, not of the end.
    try testing.expect(res.time_us > 1_000_000 and res.time_us < 3_000_000);
}

test "rig: the counting allocator counts what resize and remap change, and frees what was left" {
    var c: rigmod.Counting = .{ .child = testing.allocator };
    defer c.deinit();
    const a = c.allocator();
    var one = try a.alloc(u8, 100);
    try testing.expectEqual(@as(usize, 100), c.live);
    if (a.resize(one, 40)) {
        one = one[0..40];
        try testing.expectEqual(@as(usize, 40), c.live);
    }
    one = try a.realloc(one, 5000);
    try testing.expectEqual(@as(usize, 5000), c.live);
    var list: std.ArrayList(u64) = .empty;
    for (0..1000) |i| try list.append(a, i);
    try testing.expectEqual(5000 + list.capacity * 8, c.live);
    a.free(one);
    try testing.expectEqual(list.capacity * 8, c.live);

    // Where resize in place is certain to work: the last block of a fixed buffer.
    var space: [4096]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&space);
    var d: rigmod.Counting = .{ .child = fixed.allocator() };
    const last = try d.allocator().alloc(u8, 100);
    try testing.expect(d.allocator().resize(last, 300));
    try testing.expectEqual(@as(usize, 300), d.live);
    try testing.expectEqual(@as(usize, 300), d.peak);
    try testing.expectEqual(@as(usize, 300), d.blocks.values()[0].len);
    try testing.expect(d.allocator().resize(last.ptr[0..300], 20));
    try testing.expectEqual(@as(usize, 20), d.live);
    try testing.expectEqual(@as(usize, 300), d.peak);
    d.allocator().free(last.ptr[0..20]);
    try testing.expectEqual(@as(usize, 0), d.live);
    d.deinit();
    try testing.expect(c.peak >= c.live);
    // `list` is left behind: `deinit` frees it, or the testing allocator reports it.
}

/// Two ends that only send datagrams of given sizes, for the exact boundaries of the invariants
/// that are judged from the wire.
const Talk = struct {
    /// The client's datagram at the start.
    first: u16 = 100,
    /// One more, sent `second_us` after the start whether or not anything came.
    second: u16 = 0,
    second_us: u64 = 1000,
    /// One more when the first answer arrives.
    on_answer: u16 = 0,
    /// What the server answers to the n-th datagram it gets.
    answers: [2]u16 = .{ 0, 0 },
    /// The server's answer to the datagram of `on_answer`.
    last_answer: u16 = 0,
    /// Segment size of every transmit; 0 sends each as one datagram.
    segment: u16 = 0,
    /// Events each end has at the start.
    events: u32 = 0,
    /// Datagrams the client has ready at the start, one per `transmit`.
    burst: u32 = 1,
    /// `transmit` of the client gives one datagram, then none, then one again, for ever.
    for_ever: bool = false,
    /// A `transmit` that makes no sense.
    broken: enum { no, too_long, no_segment } = .no,
    /// The client's timer, moved away when the answer comes: it must not be called before.
    postponed: bool = false,
};

const Talker = struct {
    pub const caps: api.Caps = .{};

    talk: *const Talk,
    side: api.Side,
    local: api.Address,
    remote: api.Address,
    due: ?api.Instant = null,
    out: ?u16 = null,
    got: u32 = 0,
    events: u32 = 0,
    left: u32 = 0,
    gap: bool = false,
    early: bool = false,

    pub fn init(_: std.mem.Allocator, setup: api.Setup) !Talker {
        const script: *const Talk = @ptrCast(@alignCast(setup.ctx.?));
        var t: Talker = .{ .talk = script, .side = setup.side, .local = setup.local, .remote = setup.remote };
        t.events = script.events;
        if (setup.side == .client) {
            t.left = script.burst -| 1;
            t.out = script.first;
            if (script.second > 0) t.due = setup.now + script.second_us * 1000;
            if (script.postponed) t.due = setup.now + 50_000_000;
        }
        return t;
    }
    pub fn deinit(_: *Talker) void {}
    pub fn receive(t: *Talker, now: api.Instant, dgram: anytype) void {
        defer t.got += 1;
        if (t.talk.postponed and t.side == .client) t.due = now + 100_000_000;
        if (t.side == .server) {
            t.remote = dgram.remote;
            const size = if (t.got < 2) t.talk.answers[t.got] else t.talk.last_answer;
            if (size > 0) t.out = size;
        } else if (t.got == 0 and t.talk.on_answer > 0) t.out = t.talk.on_answer;
    }
    pub fn handleTimeout(t: *Talker, now: api.Instant) void {
        if (now < t.due.?) t.early = true;
        t.due = null;
        t.out = t.talk.second;
    }
    pub fn transmit(t: *Talker, _: api.Instant, out: []u8, _: u16) ?api.Transmit {
        if (t.early) return .{ .local = t.local, .remote = t.remote, .ecn = .not_ect, .len = 0, .segment_size = 1 };
        if (t.talk.for_ever and t.side == .client) {
            t.gap = !t.gap;
            if (!t.gap) return null;
        }
        const size = t.out orelse return null;
        if (t.left > 0) t.left -= 1 else if (!t.talk.for_ever) t.out = null;
        if (t.side == .client) switch (t.talk.broken) {
            .no => {},
            .too_long => return .{ .local = t.local, .remote = t.remote, .ecn = .not_ect, .len = out.len + 1, .segment_size = size },
            .no_segment => return .{ .local = t.local, .remote = t.remote, .ecn = .not_ect, .len = size, .segment_size = 0 },
        };
        @memset(out[0..size], 0x55);
        return .{ .local = t.local, .remote = t.remote, .ecn = .not_ect, .len = size, .segment_size = if (t.talk.segment > 0) t.talk.segment else size };
    }
    pub fn nextTimeout(t: *const Talker) ?api.Instant {
        return t.due;
    }
    pub fn event(t: *Talker) ?api.Event {
        if (t.events == 0) return null;
        t.events -= 1;
        return .handshake_confirmed;
    }
};

const Wire = rigmod.Rig(Talker, Talker);

fn talk(want: ?anyerror, t: Talk, profile: *const net.Profile) !void {
    return talkWithin(want, t, profile, 2000);
}

fn talkWithin(want: ?anyerror, t: Talk, profile: *const net.Profile, calls_max: u32) !void {
    var res = try Wire.run(testing.allocator, .{ .profile = profile, .calls_max = calls_max, .client_app = false, .server_app = false, .client_ctx = &t, .server_ctx = &t });
    defer res.deinit(testing.allocator);
    try testing.expectEqual(want, res.violation);
}

test "rig: the 3x limit is exact, per client address, over what arrived there" {
    const road: net.Profile = .{ .name = "road", .up = .{}, .down = .{} };
    try talk(null, .{ .answers = .{ 300, 0 } }, &road);
    try talk(error.Amplification, .{ .answers = .{ 301, 0 } }, &road);
    // It adds up over the datagrams, both ways.
    try talk(null, .{ .second = 100, .answers = .{ 300, 300 } }, &road);
    try talk(error.Amplification, .{ .second = 100, .answers = .{ 300, 301 } }, &road);
    // A second datagram sent before anything came back proves nothing about the address.
    try talk(error.Amplification, .{ .second = 100, .answers = .{ 0, 601 } }, &road);
    // One sent after an answer arrived does: no limit any more.
    try talk(null, .{ .on_answer = 50, .answers = .{ 300, 9000 } }, &road);
    // A duplicate counts as received, a lost datagram does not.
    const twice: net.Profile = .{ .name = "twice", .up = .{ .dup_pm = 1000 }, .down = .{} };
    try talk(null, .{ .answers = .{ 300, 300 } }, &twice);
    try talk(error.Amplification, .{ .answers = .{ 300, 301 } }, &twice);
    const nothing_up: net.Profile = .{ .name = "nothing up", .up = .{ .loss_pm = 1000 }, .down = .{} };
    try talk(null, .{ .answers = .{ 301, 0 } }, &nothing_up);
    // After a rebinding the new address starts from nothing.
    const moved: net.Profile = .{ .name = "moved", .up = .{}, .down = .{}, .rebinds = &.{.{ .at_us = 50_000, .kind = .address }} };
    try talk(null, .{ .second = 100, .second_us = 60_000, .answers = .{ 300, 300 } }, &moved);
    try talk(error.Amplification, .{ .second = 100, .second_us = 60_000, .answers = .{ 200, 301 } }, &moved);
    // So does another port of a host that has heard the server.
    const port: net.Profile = .{ .name = "port", .up = .{}, .down = .{}, .rebinds = &.{.{ .at_us = 50_000, .kind = .port }} };
    try talk(null, .{ .second = 100, .second_us = 60_000, .answers = .{ 200, 300 } }, &port);
    try talk(error.Amplification, .{ .second = 100, .second_us = 60_000, .answers = .{ 200, 301 } }, &port);
}

test "rig: with a factor below 3 the headers count too" {
    const road: net.Profile = .{ .name = "road", .up = .{}, .down = .{} };
    const Case = struct { factor: u8, most: u16 };
    for ([_]Case{ .{ .factor = 1, .most = 100 }, .{ .factor = 2, .most = 2 * 128 - 28 }, .{ .factor = 3, .most = 300 } }) |x| {
        for ([_]u16{ x.most, x.most + 1 }) |size| {
            const t: Talk = .{ .answers = .{ size, 0 } };
            var res = try Wire.run(testing.allocator, .{ .profile = &road, .unproved_factor = x.factor, .client_app = false, .server_app = false, .client_ctx = &t, .server_ctx = &t });
            defer res.deinit(testing.allocator);
            try testing.expectEqual(@as(?anyerror, if (size == x.most) null else error.Amplification), res.violation);
        }
    }
}

test "rig: the calls after one input are counted exactly, and nonsense from transmit is refused" {
    const road: net.Profile = .{ .name = "road", .up = .{}, .down = .{} };
    try talkWithin(null, .{ .events = 5 }, &road, 5);
    try talkWithin(error.EventsDoNotEnd, .{ .events = 6 }, &road, 5);
    try talkWithin(null, .{ .burst = 5 }, &road, 5);
    try talkWithin(error.TransmitDoesNotEnd, .{ .burst = 6 }, &road, 5);
    // One datagram a round, round after round.
    try talkWithin(error.TransmitDoesNotEnd, .{ .for_ever = true }, &road, 5);
    try talk(error.BadTransmit, .{ .broken = .too_long }, &road);
    try talk(error.BadTransmit, .{ .broken = .no_segment }, &road);
    // A timer that was moved away does not go off.
    try talk(null, .{ .second = 100, .answers = .{ 100, 0 }, .postponed = true }, &road);
}

test "rig: one transmit of several datagrams goes out as several" {
    var t: Talk = .{ .first = 300, .segment = 100 };
    var res = try Wire.run(testing.allocator, .{ .profile = profiles.byName("clean").?, .client_app = false, .server_app = false, .client_ctx = &t, .server_ctx = &t });
    defer res.deinit(testing.allocator);
    try testing.expectEqual(@as(?anyerror, null), res.violation);
    try testing.expectEqual(@as(u64, 3), res.net.delivered[0]);
    t.segment = 70;
    var odd = try Wire.run(testing.allocator, .{ .profile = profiles.byName("clean").?, .client_app = false, .server_app = false, .client_ctx = &t, .server_ctx = &t });
    defer odd.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 5), odd.net.delivered[0]);
    try testing.expectEqual(@as(u64, 300), odd.net.bytes);
}

test "rig: the memory bound is exact and judged for each end by itself" {
    const clean = profiles.byName("clean").?;
    var res = try Rig.run(testing.allocator, .{ .profile = clean });
    defer res.deinit(testing.allocator);
    const client = res.alloc_peak[0];
    const server = res.alloc_peak[1];
    try testing.expect(client > 1000 and server > 1000 and client != server);
    try expectViolation(null, .nothing, .nothing, .{ .profile = clean, .alloc_bound = server, .client_alloc_bound = client });
    try expectViolation(error.MemoryBound, .nothing, .nothing, .{ .profile = clean, .alloc_bound = server - 1, .client_alloc_bound = client });
    try expectViolation(error.MemoryBound, .nothing, .nothing, .{ .profile = clean, .alloc_bound = server, .client_alloc_bound = client - 1 });
}

test "rig: the time to close is exact, and the result says what happened" {
    const clean = profiles.byName("clean").?;
    var res = try Rig.run(testing.allocator, .{ .profile = clean });
    defer res.deinit(testing.allocator);
    try testing.expectEqualStrings("local", res.closed[0].?);
    try testing.expectEqualStrings("peer", res.closed[1].?);
    try testing.expectEqual([2]u62{ 0, 0 }, res.close_code);
    try testing.expectEqual(res.close_called_at, res.closed_at[0]);
    try testing.expectEqual(res.closed_at[1], res.time_us);
    try testing.expectEqual([2]u64{ 16384, 4096 }, res.read);
    try testing.expectEqual([2]bool{ true, true }, res.complete);
    const took = res.closed_at[1] - res.close_called_at;
    try testing.expect(took >= 10_000);
    try expectViolation(null, .nothing, .nothing, .{ .profile = clean, .close_within_us = took });
    try expectViolation(error.CloseTooLate, .nothing, .nothing, .{ .profile = clean, .close_within_us = took - 1 });

    // The end of the run is the later of the two, whichever end that is.
    var client: How = .nothing;
    var server: How = .nothing;
    var theirs = try Rig.run(testing.allocator, .{ .profile = clean, .workload = .{ .closer = .server }, .client_ctx = &client, .server_ctx = &server });
    defer theirs.deinit(testing.allocator);
    try testing.expect(theirs.closed_at[0] > theirs.closed_at[1]);
    try testing.expectEqual(theirs.closed_at[0], theirs.time_us);

    // The closer is woken when the other end has read everything, not at its own next timer.
    var late = try Rig.run(testing.allocator, .{ .profile = clean, .workload = .{ .pause = .{ .side = .server, .after = 0, .for_us = 5_500_000 } }, .client_ctx = &client, .server_ctx = &server });
    defer late.deinit(testing.allocator);
    try testing.expectEqual(@as(?anyerror, null), late.violation);
    try testing.expect(late.close_called_at >= 5_500_000 and late.close_called_at < 5_600_000);
}
