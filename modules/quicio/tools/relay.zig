// SPDX-License-Identifier: MIT

//! A bad network on the loopback address: a socket that passes datagrams on to a server, and loses,
//! doubles, swaps and damages some of them both ways, or loses all of the first two seconds, or gives a client another port as a NAT does
//! that has forgotten it. One thread; each client gets a socket of its own towards the server, so that the server tells them apart.

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const udpio = @import("udpio");
const Address = Io.net.IpAddress;

pub const Relay = struct {
    io: Io,
    to: Address,
    kind: Kind,
    began: Io.Timestamp,
    front: udpio.Socket,
    clients: [16]Client = undefined,
    n: usize = 0,
    prng: std.Random.DefaultPrng,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = .init(false),
    passed: u64 = 0,
    lost: u64 = 0,
    doubled: u64 = 0,
    swapped: u64 = 0,
    damaged: u64 = 0,
    moved: u64 = 0,
    /// Kept back until the next one has gone.
    held: [2]struct { len: usize = 0, client: usize = 0, bytes: [2048]u8 = undefined } = @splat(.{}),

    pub const Kind = union(enum) {
        lossy,
        deaf,
        /// So many times for each client.
        moving: u32,
    };
    const Client = struct { address: Address, back: udpio.Socket, passed: u32 = 0, moved: u32 = 0, next: u32 = 12 };
    const options: udpio.Options = .{ .gro = false, .gso = false, .recv_buffer = 1 << 20 };

    pub fn start(r: *Relay, io: Io, to: Address, kind: Kind, seed: u64) !void {
        var here = to;
        here.setPort(0);
        r.* = .{ .io = io, .to = to, .kind = kind, .began = Io.Clock.awake.now(io), .front = try .bind(io, here, options), .prng = .init(seed) };
        errdefer r.front.close(io);
        r.thread = try std.Thread.spawn(.{}, run, .{r});
    }

    pub fn deinit(r: *Relay) void {
        r.stop.store(true, .release);
        r.thread.?.join();
        for (r.clients[0..r.n]) |*c| c.back.close(r.io);
        r.front.close(r.io);
    }

    fn run(r: *Relay) void {
        var datagrams: [64]udpio.Datagram = undefined;
        var controls: [64]udpio.Batch.Control = undefined;
        var buffer: [64 * 2048]u8 = undefined;
        const batch: udpio.Batch = .init(&datagrams, &controls, &buffer);
        while (!r.stop.load(.acquire)) {
            var fds: [17]linux.pollfd = undefined;
            fds[0] = .{ .fd = r.front.net.handle, .events = linux.POLL.IN, .revents = 0 };
            for (r.clients[0..r.n], fds[1..][0..r.n]) |*c, *fd| fd.* = .{ .fd = c.back.net.handle, .events = linux.POLL.IN, .revents = 0 };
            _ = linux.poll(&fds, @intCast(1 + r.n), 20);
            for (r.front.tryReceive(batch) catch &.{}) |*d| {
                const i = r.client(&d.from) orelse continue;
                r.pass(0, i, d.data);
            }
            for (0..r.n) |i| for (r.clients[i].back.tryReceive(batch) catch &.{}) |*d| r.pass(1, i, d.data);
            // Nothing followed it.
            for (0..2) |way| r.release(way);
        }
    }

    fn client(r: *Relay, from: *const Address) ?usize {
        for (r.clients[0..r.n], 0..) |*c, i| if (c.address.eql(from)) return i;
        if (r.n == r.clients.len) return null;
        var here = r.to;
        here.setPort(0);
        r.clients[r.n] = .{ .address = from.*, .back = udpio.Socket.bind(r.io, here, options) catch return null };
        r.n += 1;
        return r.n - 1;
    }

    fn pass(r: *Relay, way: usize, i: usize, bytes: []u8) void {
        r.passed += 1;
        if (r.kind == .deaf) {
            if (r.began.durationTo(Io.Clock.awake.now(r.io)).toMilliseconds() < 2000) r.lost += 1 else r.send(way, i, bytes);
            return;
        }
        if (r.kind == .moving) {
            const most = r.kind.moving;
            const c = &r.clients[i];
            c.passed += 1;
            // At a packet of the client, as a NAT does it: without one the server could not know, and a client that only
            // receives has nothing to send. Twelve is after the handshake, fifty often within a flight. What is on its
            // way to the old port is lost.
            if (way == 0 and c.moved < most and c.passed >= c.next) move: {
                var here = r.to;
                here.setPort(0);
                const back = udpio.Socket.bind(r.io, here, options) catch break :move;
                c.back.close(r.io);
                c.back = back;
                c.moved += 1;
                c.next = c.passed + 50;
                r.moved += 1;
            }
            return r.send(way, i, bytes);
        }
        const die = r.prng.random().uintLessThan(u32, 1000);
        if (die < 30) {
            r.lost += 1;
            return;
        }
        if (die < 40) {
            r.damaged += 1;
            bytes[r.prng.random().uintLessThan(usize, bytes.len)] ^= 0x55;
        }
        const held = &r.held[way];
        if (die >= 40 and die < 70 and held.len == 0 and bytes.len <= held.bytes.len) {
            r.swapped += 1;
            @memcpy(held.bytes[0..bytes.len], bytes);
            held.len = bytes.len;
            held.client = i;
            return;
        }
        r.send(way, i, bytes);
        if (die >= 70 and die < 80) {
            r.doubled += 1;
            r.send(way, i, bytes);
        }
        r.release(way);
    }

    fn release(r: *Relay, way: usize) void {
        const held = &r.held[way];
        if (held.len == 0) return;
        r.send(way, held.client, held.bytes[0..held.len]);
        held.len = 0;
    }

    fn send(r: *Relay, way: usize, i: usize, bytes: []const u8) void {
        const c = &r.clients[i];
        // One that does not go is one more lost.
        if (way == 0) _ = c.back.trySend(.{ .to = &r.to, .data = bytes }) catch {} else _ = r.front.trySend(.{ .to = &c.address, .data = bytes }) catch {};
    }
};
