// SPDX-License-Identifier: MIT

//! The network between two ends, as a layer over `netsim`: netsim has the clock, the event queue
//! and delivery; this layer has addresses (with a NAT that can change its mind), a bottleneck with
//! a drop-tail queue and ECN marking, and what happens to each datagram on the way.
//!
//! What happens to a datagram is a function of (seed, direction, ordinal of the datagram in that
//! direction), and every single impairment that was applied is listed (`Net.applied`). Running again
//! with a part of that list allows exactly those, which is what a shrinker needs.
//!
//! One tick is one microsecond.

const std = @import("std");
const netsim = @import("netsim");
const api = @import("api.zig");

const Address = api.Address;
const Ecn = api.Ecn;

/// netsim node ids, and the direction of what leaves them.
pub const client_node: netsim.NodeId = 0;
pub const server_node: netsim.NodeId = 1;

pub const server_addr = api.address(1, 443);
/// Where the client believes it is. It does not learn what the NAT makes of it.
pub const client_local = [2]Address{ api.address(100, 50000), api.address(101, 50001) };

pub const EcnPath = enum { keep, erase, falsify };

/// One direction.
pub const Link = struct {
    delay_us: u64 = 10_000,
    jitter_us: u64 = 0,
    /// Extra delay of the second client address, both ways.
    path2_extra_us: u64 = 20_000,
    /// Octets per second at the bottleneck; null is infinitely fast (and then there is no queue).
    rate: ?u64 = null,
    /// Datagrams the queue holds, the one being sent included.
    queue_limit: u32 = 100,
    /// An ECN-capable datagram that finds this many in the queue is marked CE.
    mark_at: ?u32 = null,
    /// A queue that CoDel (RFC 8289) keeps: what it would drop it marks CE if that is ECN-capable, as RFC 3168
    /// has it: ECT(1) is nothing else to it than ECT(0).
    codel: ?struct { target_us: u64 = 5_000, interval_us: u64 = 100_000 } = null,
    /// A queue that marks by chance, as RED does, by what the datagram will have waited: none below `from_us`,
    /// `most_pm` at `to_us`, and all of them above it. What it would mark and cannot, it drops.
    red: ?struct { from_us: u64 = 5_000, to_us: u64 = 30_000, most_pm: u16 = 100 } = null,
    loss_pm: u16 = 0,
    dup_pm: u16 = 0,
    reorder_pm: u16 = 0,
    reorder_us: u64 = 0,
    flip_pm: u16 = 0,
    trunc_pm: u16 = 0,
    /// Larger datagrams vanish without a word (a PMTU black hole).
    mtu: usize = 65535,
    /// The same from a moment on.
    narrow: ?struct { at_us: u64, mtu: usize } = null,
    ecn: EcnPath = .keep,
};

pub const Window = struct { from_us: u64, to_us: u64 };
pub const Rebind = struct { at_us: u64, kind: enum { port, address } };

pub const Profile = struct {
    name: []const u8,
    up: Link,
    down: Link,
    /// Nothing gets through in either direction.
    blackouts: []const Window = &.{},
    /// The NAT in front of the client gets a new port or address.
    rebinds: []const Rebind = &.{},
    copier: ?Copier = null,
};

/// Somebody on the way who sends copies of the client's datagrams from addresses of others, and is faster
/// than the client (RFC 9000 §9.3.3).
pub const Copier = struct {
    /// Every so many of the client's datagrams.
    every: u32,
    /// Not before that, and not after this.
    from_us: u64 = 0,
    until_us: u64 = std.math.maxInt(u64),
    ahead_us: u64 = 2000,
    /// So many addresses in turn; 0: another port of the client's.
    victims: u8 = 1,
};

pub const Kind = enum(u4) { loss, dup, reorder, flip, trunc, blackout, rebind };

/// One impairment that happened.
pub const Item = struct {
    dir: u1,
    ordinal: u32,
    kind: Kind,

    pub fn key(i: Item) u64 {
        return @as(u64, i.dir) << 63 | @as(u64, i.ordinal) << 8 | @backingInt(i.kind);
    }
};

pub const Dropped = enum { loss, blackout, queue, mtu, nobody };

pub const Stats = struct {
    sent: [2]u64 = .{ 0, 0 },
    delivered: [2]u64 = .{ 0, 0 },
    dropped: [5]u64 = @splat(0),
    marked: u64 = 0,
    bytes: u64 = 0,

    pub fn drops(s: *const Stats, why: Dropped) u64 {
        return s.dropped[@backingInt(why)];
    }

    fn drop(s: *Stats, why: Dropped) void {
        s.dropped[@backingInt(why)] += 1;
    }
};

const Flight = struct {
    src: Address,
    dst: Address,
    ecn: Ecn,
    /// Client to server: the client had received something at this address when it sent it.
    after_rx: bool,
    bytes: []u8,
};

const Queue = struct {
    /// Departure times of what is in it, ascending; `head` skips the gone.
    left: std.ArrayList(u64) = .empty,
    head: usize = 0,
    busy_until: u64 = 0,
    /// The state of CoDel, by the names of RFC 8289 §5.3.
    first_above: u64 = 0,
    drop_next: u64 = 0,
    count: u32 = 0,
    last_count: u32 = 0,
    dropping: bool = false,

    fn occupancy(q: *Queue, now: u64) usize {
        while (q.head < q.left.items.len and q.left.items[q.head] <= now) q.head += 1;
        return q.left.items.len - q.head;
    }

    /// RFC 8289 §5.3 to §5.5 for one datagram that is taken out at `now` after `waited`. Each datagram is asked
    /// about when it comes, in the order they are taken out in: what each will have waited is known by then.
    fn codel(q: *Queue, now: u64, waited: u64, target: u64, interval: u64) bool {
        const above = if (waited < target) blk: {
            q.first_above = 0;
            break :blk false;
        } else if (q.first_above == 0) blk: {
            q.first_above = now + interval;
            break :blk false;
        } else now >= q.first_above;
        if (q.dropping) {
            if (!above) {
                q.dropping = false;
                return false;
            }
            if (now < q.drop_next) return false;
            q.count += 1;
            q.drop_next += spacing(interval, q.count);
            return true;
        }
        if (!above) return false;
        q.dropping = true;
        const since = q.count - q.last_count;
        q.count = if (since > 1 and now -| q.drop_next < 16 * interval) since else 1;
        q.last_count = q.count;
        q.drop_next = now + spacing(interval, q.count);
        return true;
    }

    /// interval / sqrt(count), to a thousandth.
    fn spacing(interval: u64, count: u32) u64 {
        return interval * 1024 / std.math.sqrt(@as(u64, count) << 20);
    }
};

/// Timer ids carry the kind in the top octet.
pub const timer_flight: u64 = 1 << 56;
pub const timer_rebind: u64 = 2 << 56;

pub const Arrival = struct {
    bytes: []u8,
    local: Address,
    remote: Address,
    ecn: Ecn,
    after_rx: bool,
};

pub const Net = struct {
    arena: std.heap.ArenaAllocator,
    profile: *const Profile,
    seed: u64,
    /// null: everything the seed decides happens. Otherwise only these keys, sorted ascending.
    allow: ?[]const u64 = null,
    applied: std.ArrayList(Item) = .empty,
    flights: std.ArrayList(Flight) = .empty,
    queues: [2]Queue = .{ .{}, .{} },
    ordinals: [2]u32 = .{ 0, 0 },
    /// What the server sees of `client_local[i]`.
    public: [2]Address = .{ api.address(200, 40000), api.address(201, 40001) },
    /// Has the client received anything since `public[i]` last changed?
    seen_rx: [2]bool = .{ false, false },
    /// Has it since the host of `public[i]` last changed?
    stats: Stats = .{},

    pub fn init(gpa: std.mem.Allocator, profile: *const Profile, seed: u64, allow: ?[]const u64) Net {
        return .{ .arena = .init(gpa), .profile = profile, .seed = seed, .allow = allow };
    }

    pub fn deinit(n: *Net) void {
        n.arena.deinit();
    }

    /// The scenario netsim runs: two nodes and a link each way. All delay is this layer's.
    pub fn scenario(s: *netsim.Sim) anyerror!void {
        _ = try s.addNode(.{});
        _ = try s.addNode(.{});
        try s.addBiLink(client_node, server_node, .{ .latency = 0 });
    }

    pub fn start(n: *Net, sim: *netsim.Sim) !void {
        for (n.profile.rebinds, 0..) |r, i| try sim.setTimer(client_node, r.at_us, timer_rebind | i);
    }

    /// Does this impairment happen? If so it is listed.
    fn apply(n: *Net, dir: u1, ordinal: u32, kind: Kind) !bool {
        const item: Item = .{ .dir = dir, .ordinal = ordinal, .kind = kind };
        if (n.allow) |a| {
            if (std.sort.binarySearch(u64, a, item.key(), order) == null) return false;
        }
        try n.applied.append(n.arena.allocator(), item);
        return true;
    }

    fn order(want: u64, have: u64) std.math.Order {
        return std.math.order(want, have);
    }

    pub fn rebind(n: *Net, index: u64) !void {
        const r = n.profile.rebinds[@intCast(index)];
        if (!try n.apply(0, @intCast(index), .rebind)) return;
        var a = n.public[0];
        switch (r.kind) {
            .port => a.ip4.port +%= 7,
            .address => a.ip4.bytes[2] +%= 1,
        }
        n.public[0] = a;
        n.seen_rx[0] = false;
    }

    fn localIndex(local: Address) ?usize {
        for (client_local, 0..) |a, i| if (api.sameAddress(a, local)) return i;
        return null;
    }

    fn publicIndex(n: *const Net, public: Address) ?usize {
        for (n.public, 0..) |a, i| if (api.sameAddress(a, public)) return i;
        return null;
    }

    /// One datagram leaves `node`, from its address `local` for `remote`.
    pub fn send(n: *Net, sim: *netsim.Sim, node: netsim.NodeId, local: Address, remote: Address, ecn: Ecn, payload: []const u8) !void {
        const dir: u1 = @intCast(node);
        const link = if (dir == 0) &n.profile.up else &n.profile.down;
        const ordinal = n.ordinals[dir];
        n.ordinals[dir] += 1;
        n.stats.sent[dir] += 1;
        n.stats.bytes += payload.len;

        // The addresses as they are on the wire, and which client address it is.
        var src = local;
        var after_rx = false;
        var path: usize = 0;
        if (node == client_node) {
            path = localIndex(local) orelse return n.stats.drop(.nobody);
            if (!api.sameAddress(remote, server_addr)) return n.stats.drop(.nobody);
            src = n.public[path];
            after_rx = n.seen_rx[path];
        } else {
            // A server datagram goes to a public address; nobody may be behind it any more.
            path = n.publicIndex(remote) orelse return n.stats.drop(.nobody);
            if (!api.sameAddress(local, server_addr)) return n.stats.drop(.nobody);
        }

        // Every draw is made whether it is used or not: what one impairment does never depends on
        // another one having been taken away.
        var r: netsim.Prng = .init(n.seed *% 0x9e3779b97f4a7c15 +% (@as(u64, ordinal) << 1 | dir) *% 0xbf58476d1ce4e5b9);
        const lose = r.permille(link.loss_pm);
        const dup = r.permille(link.dup_pm);
        const late = r.permille(link.reorder_pm);
        const late_by = r.belowWide(link.reorder_us +| 1);
        const flip = r.permille(link.flip_pm);
        const flip_at = r.belowWide(@max(payload.len, 1) * @as(u64, 8));
        const trunc = r.permille(link.trunc_pm);
        const trunc_to = r.belowWide(@max(payload.len, 1));
        var delay = link.delay_us + r.belowWide(link.jitter_us +| 1);
        if (path == 1) delay += link.path2_extra_us;
        const chance = r.below(1000);

        const now = sim.timeNow();
        if (payload.len > link.mtu) return n.stats.drop(.mtu);
        if (link.narrow) |x| if (now >= x.at_us and payload.len > x.mtu) return n.stats.drop(.mtu);
        for (n.profile.blackouts) |w| {
            if (now >= w.from_us and now < w.to_us and try n.apply(dir, ordinal, .blackout))
                return n.stats.drop(.blackout);
        }
        if (lose and try n.apply(dir, ordinal, .loss)) return n.stats.drop(.loss);

        var mark: Ecn = switch (link.ecn) {
            .keep => ecn,
            .erase => .not_ect,
            .falsify => .ce,
        };

        var departure = now;
        if (link.rate) |rate| {
            const q = &n.queues[dir];
            const waiting = q.occupancy(now);
            if (waiting >= link.queue_limit) return n.stats.drop(.queue);
            if (link.mark_at) |m| {
                if (waiting >= m and (mark == .ect0 or mark == .ect1)) {
                    mark = .ce;
                    n.stats.marked += 1;
                }
            }
            const taken = @max(now, q.busy_until);
            const waits = taken - now;
            var hit = if (link.codel) |c| q.codel(taken, waits, c.target_us, c.interval_us) else false;
            if (link.red) |red| {
                hit = hit or waits >= red.to_us or chance < (waits -| red.from_us) * red.most_pm / (red.to_us - red.from_us);
            }
            if (hit) {
                if (mark != .ect0 and mark != .ect1) return n.stats.drop(.queue);
                mark = .ce;
                n.stats.marked += 1;
            }
            const tx = std.math.divCeil(u64, @as(u64, payload.len) * 1_000_000, rate) catch unreachable;
            q.busy_until = @max(now, q.busy_until) + tx;
            departure = q.busy_until;
            try q.left.append(n.arena.allocator(), departure);
        }

        var len = payload.len;
        if (trunc and len > 1 and try n.apply(dir, ordinal, .trunc)) len = @intCast(@max(trunc_to, 1));
        const a = n.arena.allocator();
        const copy = try a.dupe(u8, payload[0..len]);
        if (flip and len > 0 and try n.apply(dir, ordinal, .flip)) copy[@intCast(flip_at / 8 % len)] ^= @as(u8, 1) << @intCast(flip_at % 8);
        if (late and try n.apply(dir, ordinal, .reorder)) delay += late_by;

        const flight: Flight = .{ .src = src, .dst = remote, .ecn = mark, .after_rx = after_rx, .bytes = copy };
        if (n.profile.copier) |c| if (dir == 0 and now >= c.from_us and now <= c.until_us and ordinal % c.every == c.every - 1) {
            var f = flight;
            if (c.victims == 0) f.src.setPort(4444) else f.src = api.address(230 + @as(u8, @intCast(ordinal / c.every % c.victims)), 4444);
            f.after_rx = false;
            f.bytes = try a.dupe(u8, copy);
            try n.launch(sim, node, f, (departure - now + delay) -| c.ahead_us);
        };
        try n.launch(sim, node, flight, departure - now + delay);
        if (dup and try n.apply(dir, ordinal, .dup)) {
            var second = flight;
            second.bytes = try a.dupe(u8, copy);
            try n.launch(sim, node, second, departure - now + delay + 1);
        }
    }

    fn launch(n: *Net, sim: *netsim.Sim, node: netsim.NodeId, f: Flight, after: u64) !void {
        try n.flights.append(n.arena.allocator(), f);
        try sim.setTimer(node, after, timer_flight | (n.flights.items.len - 1));
    }

    /// The propagation is over: hand it to netsim, which delivers it in this same tick (and drops
    /// it if a netsim partition or link fault says so).
    pub fn land(sim: *netsim.Sim, node: netsim.NodeId, index: u64) !void {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, index, .little);
        try sim.send(node, node ^ 1, &buf);
    }

    /// What `node` gets for a netsim delivery, null if nobody is at the address any more.
    pub fn arrive(n: *Net, node: netsim.NodeId, payload: []const u8) ?Arrival {
        const f = n.flights.items[@intCast(std.mem.readInt(u64, payload[0..8], .little))];
        if (node == server_node) {
            n.stats.delivered[0] += 1;
            return .{ .bytes = f.bytes, .local = server_addr, .remote = f.src, .ecn = f.ecn, .after_rx = f.after_rx };
        }
        const path = n.publicIndex(f.dst) orelse {
            n.stats.drop(.nobody);
            return null;
        };
        n.seen_rx[path] = true;
        n.stats.delivered[1] += 1;
        return .{ .bytes = f.bytes, .local = client_local[path], .remote = f.src, .ecn = f.ecn, .after_rx = false };
    }
};
