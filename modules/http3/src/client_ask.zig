// SPDX-License-Identifier: MIT

//! Questions of a client to the DNS about origins of which it knows nothing (`https_records.zig`). Each runs on tasks of its
//! own, so nobody has to stay for it: what it brings is for `alt_svc.Cache`, and for whoever still waits.
//!
//! A first request waits for the record while the addresses of the origin are looked up, which any way there needs, and
//! a little longer. There is one question for an origin at a time, and all who come meanwhile wait at it.

const std = @import("std");
const deadline = @import("deadline");
const alt_svc = @import("alt_svc.zig");
const https_records = @import("https_records.zig");
const exchange = @import("client_exchange.zig");
const addresses = @import("client_addresses.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Address = exchange.Address;

/// Questions at once. Who comes behind them goes over TCP and has asked nothing.
const most = 64;
/// What the first request waits for the record beyond the addresses: a fifth of their time, but no less than this
/// (as Chromium has it, with 50 ms at most).
const least_ms = 5;

pub const Question = struct {
    gpa: Allocator,
    refs: std.atomic.Value(u32),
    host_buf: [alt_svc.max_host]u8 = undefined,
    host_len: u8,
    port: u16,
    began: Io.Timestamp,
    /// Of `Bit`. A futex.
    state: std.atomic.Value(u32),
    // Written before `located`.
    located_at: Io.Timestamp,
    addresses: [exchange.max_addresses]Address = undefined,
    address_count: u8 = 0,
    lookup_error: ?exchange.Error = null,
    /// Under the lock of the desk, both.
    next: ?*Question = null,
    tasks: u8,

    const Bit = struct {
        /// The lookup of the addresses is over.
        const located: u32 = 1;
        /// The cache has what the DNS said.
        const answered: u32 = 2;
    };

    pub fn host(q: *const Question) []const u8 {
        return q.host_buf[0..q.host_len];
    }

    pub fn unref(q: *Question) void {
        if (q.refs.fetchSub(1, .acq_rel) == 1) q.gpa.destroy(q);
    }

    fn tell(q: *Question, io: Io, bit: u32) void {
        _ = q.state.fetchOr(bit, .release);
        io.futexWake(u32, &q.state.raw, std.math.maxInt(u32));
    }

    /// Until the cache has the answer, or the record has had its time: `wait_ms` as `HttpsRecords` has it, and never beyond
    /// `until`.
    pub fn wait(q: *Question, io: Io, wait_ms: u32, until: ?Io.Timestamp) Io.Cancelable!void {
        while (true) {
            const seen = q.state.load(.acquire);
            if (seen & Bit.answered != 0) return;
            var at = until;
            if (seen & Bit.located != 0) {
                // Without an address of its own the origin is lost over TCP too, and that should be known soon.
                if (wait_ms == 0 or q.lookup_error != null) return;
                at = exchange.earlier(at, .{ .nanoseconds = q.located_at.nanoseconds + extra(q.located_at.nanoseconds - q.began.nanoseconds, wait_ms) });
            }
            if (exchange.passed(io, at)) return;
            try park(q, io, seen, at);
        }
    }

    /// The addresses of the origin, once they are looked up, `port` for each. 0: nobody looks them up here.
    pub fn found(q: *Question, io: Io, port: u16, out: *[exchange.max_addresses]Address, until: ?Io.Timestamp) exchange.Error!u8 {
        while (true) {
            const seen = q.state.load(.acquire);
            if (seen & Bit.located != 0) break;
            if (exchange.passed(io, until)) return error.Timeout;
            try park(q, io, seen, until);
        }
        if (q.lookup_error) |err| return err;
        for (out[0..q.address_count], q.addresses[0..q.address_count]) |*to, a| {
            to.* = a;
            switch (to.*) {
                inline else => |*x| x.port = port,
            }
        }
        return q.address_count;
    }

    fn park(q: *Question, io: Io, seen: u32, until: ?Io.Timestamp) Io.Cancelable!void {
        return io.futexWaitTimeout(u32, &q.state.raw, seen, if (until) |t| .{ .deadline = .{ .raw = t, .clock = .awake } } else .none);
    }
};

/// Nanoseconds.
fn extra(took: i96, wait_ms: u32) i96 {
    const ms = std.time.ns_per_ms;
    return std.math.clamp(@divTrunc(took, 5), @as(i96, @min(least_ms, wait_ms)) * ms, @as(i96, wait_ms) * ms);
}

/// The questions under way.
pub const Desk = struct {
    gpa: Allocator,
    io: Io,
    records: https_records.HttpsRecords,
    known: *alt_svc.Cache,
    /// How long the addresses of one question are looked up. Whoever still waits then goes over TCP.
    lookup_ms: u32 = 10_000,
    lock: Io.Mutex = .init,
    closed: bool = false,
    first: ?*Question = null,
    /// Questions of which a task still runs, whether the DNS has answered or not.
    count: u32 = 0,
    tasks: Io.Group = .init,

    /// The question about this origin: the one under way, or a new one. Null: none can be asked, or there is an answer
    /// by now. `locate`: nothing is known about it, and its addresses are looked up beside. The caller gives back a
    /// reference.
    pub fn ask(d: *Desk, host: []const u8, port: u16, locate: bool) ?*Question {
        if (host.len > alt_svc.max_host) return null;
        d.lock.lockUncancelable(d.io);
        defer d.lock.unlock(d.io);
        if (d.closed) return null;
        var at = d.first;
        while (at) |q| : (at = q.next) if (q.port == port and std.ascii.eqlIgnoreCase(q.host(), host)) {
            _ = q.refs.fetchAdd(1, .monotonic);
            return q;
        };
        // An address has no such records.
        if (d.count == most or std.meta.isError(Io.net.HostName.init(host)) or !std.meta.isError(Io.net.IpAddress.parse(host, port))) return null;
        // Its question may have ended since the caller looked: then it is in the cache, which is filled before.
        if (locate and d.known.look(host, port, alt_svc.nanoseconds(d.io)).what != .unknown) return null;
        const q = d.gpa.create(Question) catch return null;
        const now = Io.Clock.awake.now(d.io);
        q.* = .{
            .gpa = d.gpa,
            .refs = .init(2),
            .host_len = @intCast(host.len),
            .port = port,
            .began = now,
            .located_at = now,
            .state = .init(if (locate) 0 else Question.Bit.located),
            .tasks = if (locate) 2 else 1,
        };
        @memcpy(q.host_buf[0..host.len], host);
        d.tasks.concurrent(d.io, record, .{ d, q }) catch {
            d.gpa.destroy(q);
            return null;
        };
        q.next = d.first;
        d.first = q;
        d.count += 1;
        if (locate) {
            _ = q.refs.fetchAdd(1, .monotonic);
            d.tasks.concurrent(d.io, address, .{ d, q }) catch {
                // Who needs them looks them up.
                d.ended(q);
                q.tell(d.io, Question.Bit.located);
                q.unref();
            };
        }
        return q;
    }

    /// Every question ends, and none begins any more. Waits for the caller's `HttpsRecords.ask`.
    pub fn close(d: *Desk) void {
        {
            d.lock.lockUncancelable(d.io);
            defer d.lock.unlock(d.io);
            d.closed = true;
        }
        d.tasks.cancel(d.io);
        std.debug.assert(d.first == null);
    }

    fn record(d: *Desk, q: *Question) void {
        defer q.unref();
        var source: std.Random.IoSource = .{ .io = d.io };
        const answer = https_records.resolve(&d.records, d.io, source.interface(), q.host(), q.port);
        // First the cache, then the end of the question: who comes finds one of them.
        if (answer) |a| d.note(q, a) else |err| switch (err) {
            error.Failed => d.note(q, null),
            error.Canceled => {},
        }
        {
            d.lock.lockUncancelable(d.io);
            defer d.lock.unlock(d.io);
            var link = &d.first;
            while (link.*) |x| : (link = &x.next) if (x == q) {
                link.* = q.next;
                break;
            };
            d.ended(q);
        }
        q.tell(d.io, Question.Bit.answered);
    }

    /// One of its tasks. Under the lock.
    fn ended(d: *Desk, q: *Question) void {
        q.tasks -= 1;
        if (q.tasks == 0) d.count -= 1;
    }

    fn note(d: *Desk, q: *Question, answer: ?https_records.Outcome) void {
        d.known.noteDns(q.host(), q.port, answer, alt_svc.nanoseconds(d.io));
    }

    fn address(d: *Desk, q: *Question) void {
        defer q.unref();
        const name: Io.net.HostName = .{ .bytes = q.host() };
        if (deadline.run(d.io, deadline.fromMillis(d.io, d.lookup_ms), addresses.lookup, .{ d.io, name, q.port, &q.addresses })) |n| {
            q.address_count = n;
        } else |err| switch (err) {
            // Without a clock nobody looks them up here: who needs them does.
            error.ConcurrencyUnavailable => {},
            error.Canceled => q.lookup_error = error.ConnectionClosed,
            else => |e| q.lookup_error = e,
        }
        q.located_at = Io.Clock.awake.now(d.io);
        {
            d.lock.lockUncancelable(d.io);
            defer d.lock.unlock(d.io);
            d.ended(q);
        }
        q.tell(d.io, Question.Bit.located);
    }
};

test extra {
    const ms = std.time.ns_per_ms;
    // Chromium's figures, and those of a caller.
    for ([_][3]u32{ .{ 0, 50, 5 }, .{ 25, 50, 5 }, .{ 100, 50, 20 }, .{ 250, 50, 50 }, .{ 5000, 50, 50 }, .{ 100, 3, 3 }, .{ 0, 3, 3 }, .{ 2000, 1000, 400 } }) |row|
        try std.testing.expectEqual(@as(i96, row[2]) * ms, extra(@as(i96, row[0]) * ms, row[1]));
}
