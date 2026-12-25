// SPDX-License-Identifier: MIT

//! Two real connections by hand: a datagram moves when the test says so, and a test can write any
//! packet under the keys of either end.

const std = @import("std");
const quic = @import("../root.zig");
const real = @import("real.zig");
const proof = @import("proof.zig");
const netmod = @import("net.zig");
const packet = @import("../packet.zig");
const frame = @import("../frame.zig");
const keys = @import("../keys.zig");
const Connection = quic.Connection;

pub const ms = std.time.ns_per_ms;

pub const Duo = struct {
    pub const Dgram = struct {
        bytes: []u8,
        ecn: quic.Ecn,
        /// The client's address outside: where it comes from, or where it goes.
        outside: quic.Address = netmod.client_local[0],
    };
    pub const Options = struct { seed: u64 = 1, client: real.Setup, server: ?real.Setup = null, allocators: [2]?std.mem.Allocator = .{ null, null } };

    gpa: std.mem.Allocator,
    setups: [2]real.Setup,
    ends: [2]real.Subject,
    now: u64 = 1000 * ms,
    /// On the way to the client, and to the server.
    queue: [2]std.ArrayList(Dgram) = @splat(.empty),
    /// Where the client is, as the server sees it. A NAT may change it at any time; what goes to another
    /// address then arrives nowhere.
    outside: quic.Address = netmod.client_local[0],
    strays: usize = 0,
    /// Datagrams of one `transmit` at most.
    segments: u16 = 64,
    out: [65536]u8 = undefined,
    made: [2048]u8 = undefined,

    /// In place: the ends point at the setups.
    pub fn init(d: *Duo, gpa: std.mem.Allocator, o: Options) !void {
        d.* = .{ .gpa = gpa, .setups = .{ o.client, o.server orelse o.client }, .ends = undefined };
        d.ends[0] = try .init(o.allocators[0] orelse gpa, d.setup(0, o.seed));
        errdefer d.ends[0].deinit();
        d.ends[1] = try .init(o.allocators[1] orelse gpa, d.setup(1, o.seed));
    }

    fn setup(d: *Duo, side: u1, seed: u64) @import("api.zig").Setup {
        const local = [2]quic.Address{ netmod.client_local[0], netmod.server_addr };
        return .{ .side = @fromBackingInt(side), .local = local[side], .remote = local[side ^ 1], .seed = seed, .now = d.now, .ctx = &d.setups[side] };
    }

    pub fn deinit(d: *Duo) void {
        for (&d.ends) |*e| e.deinit();
        for (&d.queue) |*q| {
            for (q.items) |x| d.gpa.free(x.bytes);
            q.deinit(d.gpa);
        }
    }

    pub fn client(d: *Duo) *Connection {
        return d.ends[0].c;
    }

    pub fn server(d: *Duo) *Connection {
        return d.ends[1].c;
    }

    /// Everything `from` has to send goes on its way; returns how many datagrams.
    pub fn send(d: *Duo, from: u1) !usize {
        var n: usize = 0;
        while (try proof.transmit(d.ends[from].c, d.now, &d.out, d.segments)) |t| {
            var at: usize = 0;
            while (at < t.len) : (at += t.segment_size) {
                const part = d.out[at..@min(t.len, at + t.segment_size)];
                const bytes = try d.gpa.dupe(u8, part);
                errdefer d.gpa.free(bytes);
                try d.queue[from ^ 1].append(d.gpa, .{ .bytes = bytes, .ecn = t.ecn, .outside = if (from == 0) d.outside else t.remote });
                n += 1;
            }
            if (n > 10_000) return error.TransmitDoesNotEnd;
        }
        return n;
    }

    /// `to` receives what is on its way.
    pub fn deliver(d: *Duo, to: u1) !void {
        const all = try d.queue[to].toOwnedSlice(d.gpa);
        defer d.gpa.free(all);
        for (all) |x| {
            defer d.gpa.free(x.bytes);
            if (to == 1) d.arrive(x.outside, x.bytes) else if (x.outside.eql(&d.outside)) d.hit(0, x.bytes) else d.strays += 1;
        }
    }

    /// Nothing on its way to `to` arrives.
    pub fn lose(d: *Duo, to: u1) void {
        for (d.queue[to].items) |x| d.gpa.free(x.bytes);
        d.queue[to].clearRetainingCapacity();
    }

    /// The server gets this from any address.
    pub fn arrive(d: *Duo, outside: quic.Address, bytes: []u8) void {
        const e = &d.ends[1];
        e.receive(d.now, .{ .local = e.c.path.local, .remote = outside, .ecn = quic.Ecn.not_ect, .bytes = bytes });
    }

    /// From where the other end believes it to be.
    pub fn hit(d: *Duo, to: u1, bytes: []u8) void {
        const e = &d.ends[to];
        e.receive(d.now, .{ .local = e.c.path.local, .remote = e.c.path.remote, .ecn = quic.Ecn.not_ect, .bytes = bytes });
    }

    /// Back and forth until nobody has anything to send at this moment.
    pub fn settle(d: *Duo) !void {
        while (true) {
            const a = try d.send(0);
            try d.deliver(1);
            const b = try d.send(1);
            try d.deliver(0);
            if (a + b == 0) return;
        }
    }

    /// Lets `ns` pass; every timer fires at its time, and what is sent arrives at once.
    pub fn wait(d: *Duo, ns: u64) !void {
        const end = d.now + ns;
        while (true) {
            try d.settle();
            var next = end;
            for (&d.ends) |*e| if (e.c.nextTimeout()) |t| {
                next = @min(next, @max(t, d.now));
            };
            d.now = next;
            for (&d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= d.now) {
                e.c.handleTimeout(d.now);
                if (e.c.nextTimeout()) |again| if (again <= d.now) return error.TimerNotInFuture;
            };
            if (next == end) return d.settle();
        }
    }

    /// The whole handshake, and time for every ACK.
    pub fn connect(d: *Duo) !void {
        try d.wait(200 * ms);
        for (&d.ends) |*e| if (e.c.state != .confirmed) return error.NotConnected;
    }

    pub const Forge = struct { level: keys.Level = .application, pad_to: usize = 0, raw: []const u8 = "", pn: ?u62 = null, reserved: bool = false };

    /// A packet of `from` with these frames, under its keys and its next number, that it knows
    /// nothing about. Valid until the next one.
    pub fn forge(d: *Duo, from: u1, frames: []const frame.Frame, o: Forge) ![]u8 {
        return forgeOf(d.ends[from].c, d.now, &d.made, frames, o);
    }

    /// The same for a connection of an endpoint, into `made`.
    pub fn forgeOf(c: *Connection, now: u64, made: *[2048]u8, frames: []const frame.Frame, o: Forge) ![]u8 {
        const pn = o.pn orelse try c.recovery.nextPacketNumber(o.level.space());
        const dcid = c.remote_ids.cid().slice();
        const head = if (o.level == .application) try packet.writeShort(made, .{ .dcid = dcid, .pn = pn, .pn_len = 4, .key_phase = c.keys.write_phase != 0 }) else try packet.writeLong(made, .{
            .version = c.version,
            .type = switch (o.level) {
                .initial => .initial,
                .early => .zero_rtt,
                else => .handshake,
            },
            .dcid = dcid,
            .scid = c.local_cid.slice(),
            .pn = pn,
            .pn_len = 4,
        });
        if (o.reserved) made[0] |= if (o.level == .application) 0x08 else 0x04;
        var n: usize = 0;
        for (frames) |f| n += try f.write(made[head.len + n ..]);
        @memcpy(made[head.len + n ..][0..o.raw.len], o.raw);
        n += o.raw.len;
        const fill = o.pad_to -| (head.len + n + 16);
        @memset(made[head.len + n ..][0..fill], 0);
        n += fill;
        if (o.level != .application) try packet.setLength(made, head, n + 16);
        const len = try c.keys.seal(o.level, made, head, n, pn);
        if (o.pn == null) try c.recovery.packetSent(c.gpa, now, o.level.space(), .{ .number = pn, .size = @intCast(len), .ack_eliciting = false, .record = .empty });
        return made[0..len];
    }

    /// `forge`, and the other end receives it.
    pub fn attack(d: *Duo, from: u1, frames: []const frame.Frame, o: Forge) !void {
        d.hit(from ^ 1, try d.forge(from, frames, o));
    }

    /// The transport error `side` closed with, null while it has not.
    pub fn fault(d: *Duo, side: u1) ?quic.TransportError {
        const c = d.ends[side].c;
        if (!c.events.closed) return null;
        return switch (c.closed) {
            .local => |x| if (x.space == .transport) @fromBackingInt(x.code) else null,
            else => null,
        };
    }
};
