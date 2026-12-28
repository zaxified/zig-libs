// SPDX-License-Identifier: MIT

//! The send side of one byte stream: copied and borrowed pieces in one queue, what to send next
//! (lost ranges first, then new data), acknowledgements in any order, the FIN, and reset. Offsets
//! only: packet numbers belong to the caller.

const std = @import("std");
const pool_mod = @import("pool.zig");
const RangeSet = @import("range_set.zig").RangeSet;
const Pool = pool_mod.Pool;

/// Told that the library no longer refers to a borrowed piece. Called exactly once per piece that
/// `writeBorrowed` accepted: when all of it was acknowledged, on reset, or at `deinit`. It must not
/// call into the library.
pub const Release = struct {
    ctx: ?*anyopaque = null,
    func: ?*const fn (ctx: ?*anyopaque, bytes: []const u8) void = null,
};

const Piece = struct {
    offset: u64,
    len: u64,
    ptr: [*]const u8,
    /// A pool chunk holding a copy.
    owned: bool,
    /// Owned: where in its chunk the piece starts.
    off: u32 = 0,
    release: Release = .{},
};

/// State that only reordering and loss bring into being.
const Holes = struct {
    /// Acknowledged above `base`.
    acked: RangeSet = .empty,
    /// To be sent again. Disjoint from `acked`.
    lost: RangeSet = .empty,
};

pub const Next = struct { offset: u64, len: u64, fin: bool };

pub const SendBuffer = struct {
    /// Everything below was acknowledged and is gone.
    base: u64 = 0,
    /// The chunk copies go into while it has room, and how much of it is taken. Later copies use
    /// its tail even with borrowed pieces in between.
    open: ?[*]u8 = null,
    open_used: u32 = 0,
    /// The piece `copyOut` ended in, or any number: what is sent next lies there or in the one behind it.
    near: u32 = 0,
    /// Where new data starts: everything below was sent at least once.
    sent: u64 = 0,
    /// What was written.
    end: u64 = 0,
    pieces: pool_mod.Deque(Piece) = .empty,
    holes: ?*Holes = null,
    /// Copied octets not yet freed.
    held: u32 = 0,
    fin: bool = false,
    fin_sent: bool = false,
    fin_acked: bool = false,
    fin_lost: bool = false,

    pub const empty: SendBuffer = .{};

    pub fn deinit(b: *SendBuffer, pool: *Pool) void {
        _ = b.freePieces(pool, std.math.maxInt(u64));
        b.dropHoles(pool.gpa);
    }

    fn dropHoles(b: *SendBuffer, gpa: std.mem.Allocator) void {
        const h = b.holes orelse return;
        h.acked.deinit(gpa);
        h.lost.deinit(gpa);
        gpa.destroy(h);
        b.holes = null;
    }

    /// Copies up to `room` octets of `data` and returns how many. `OutOfMemory` only if none fitted.
    pub fn write(b: *SendBuffer, pool: *Pool, data: []const u8, room: usize) error{OutOfMemory}!usize {
        const want = @min(data.len, room);
        var done: usize = 0;
        while (done < want) {
            const fresh = b.open == null;
            if (fresh) {
                const chunk = pool.get() catch |err| return if (done != 0) done else err;
                b.open = chunk;
                b.open_used = 0;
            }
            const chunk = b.open.?;
            const used = b.open_used;
            const n: u32 = @intCast(@min(want - done, pool.chunk_size - used));
            const last: ?*Piece = if (b.pieces.len != 0) b.pieces.at(b.pieces.len - 1) else null;
            // `used`: a new chunk may lie directly behind the last one, and is its own piece all the same.
            if (used != 0 and last != null and last.?.owned and last.?.ptr + @as(usize, @intCast(last.?.len)) == chunk + used) {
                last.?.len += n;
            } else {
                b.pieces.insert(pool, b.pieces.len, .{ .offset = b.end, .len = n, .ptr = chunk + used, .owned = true, .off = used }) catch |err| {
                    if (fresh) {
                        pool.put(chunk, 0);
                        b.open = null;
                    }
                    return if (done != 0) done else err;
                };
            }
            @memcpy(chunk[used..][0..n], data[done..][0..n]);
            b.open_used = used + n;
            b.end += n;
            b.held += n;
            done += n;
            // Full: the piece that ends at its end gives it back.
            if (b.open_used == pool.chunk_size) b.open = null;
        }
        return done;
    }

    /// Queues `data`, which is not empty, without copying it. It must stay unchanged until `release`
    /// is called.
    pub fn writeBorrowed(b: *SendBuffer, pool: *Pool, data: []const u8, release: Release) error{OutOfMemory}!void {
        std.debug.assert(data.len != 0);
        try b.pieces.insert(pool, b.pieces.len, .{ .offset = b.end, .len = data.len, .ptr = data.ptr, .owned = false, .release = release });
        b.end += data.len;
    }

    /// Frees the pieces that end at or below `below`; returns the copied octets that went.
    fn freePieces(b: *SendBuffer, pool: *Pool, below: u64) u32 {
        var freed: u32 = 0;
        while (b.pieces.len != 0) {
            const p = b.pieces.at(0).*;
            if (p.offset + p.len > below) break;
            b.pieces.popFront(pool);
            b.near -|= 1;
            if (p.owned) {
                freed += @intCast(p.len);
                // A chunk goes with the piece at its end, or, while it is being filled, with the
                // last one that was put into it.
                const chunk: [*]u8 = @constCast(p.ptr - p.off);
                const to: u32 = p.off + @as(u32, @intCast(p.len));
                if (to == pool.chunk_size) {
                    pool.put(chunk, to);
                } else if (b.open == chunk and to == b.open_used) {
                    pool.put(chunk, to);
                    b.open = null;
                }
            } else if (p.release.func) |f| f(p.release.ctx, p.ptr[0..@intCast(p.len)]);
        }
        b.held -= freed;
        return freed;
    }

    /// Where the next frame would start.
    pub fn nextOffset(b: *const SendBuffer) u64 {
        if (b.holes) |h| if (h.lost.len != 0) return h.lost.items()[0].start;
        return b.sent;
    }

    pub fn hasLost(b: *const SendBuffer) bool {
        const h = b.holes orelse return false;
        return h.lost.len != 0;
    }

    /// A FIN that has to go out on its own: everything before it was sent.
    pub fn finAlone(b: *const SendBuffer) bool {
        return b.fin and b.sent == b.end and (!b.fin_sent or b.fin_lost);
    }

    /// The next frame: at most `max_len` octets, new data only below `limit`. Null if there is
    /// nothing to send within them.
    pub fn next(b: *const SendBuffer, max_len: u64, limit: u64) ?Next {
        if (b.holes) |h| if (h.lost.len != 0) {
            const r = h.lost.items()[0];
            const n = @min(r.end - r.start, max_len);
            if (n == 0) return null;
            return .{ .offset = r.start, .len = n, .fin = b.fin and r.start + n == b.end };
        };
        const n = @min(b.end - b.sent, max_len, limit -| b.sent);
        const fin = b.fin and b.sent + n == b.end and (!b.fin_sent or b.fin_lost);
        if (n == 0 and !fin) return null;
        return .{ .offset = b.sent, .len = n, .fin = fin };
    }

    /// The octets of `[offset, offset + out.len)`, which lie between `base` and `end`.
    pub fn copyOut(b: *SendBuffer, offset: u64, out: []u8) void {
        if (out.len == 0) return;
        var lo = b.pieceOf(offset);
        var at = offset;
        var done: usize = 0;
        while (done < out.len) : (lo += 1) {
            const p = b.pieces.at(lo);
            const in: usize = @intCast(at - p.offset);
            const n: usize = @min(out.len - done, @as(usize, @intCast(p.len)) - in);
            @memcpy(out[done..][0..n], p.ptr[in..][0..n]);
            done += n;
            at += n;
        }
        b.near = lo - 1;
    }

    /// Where the piece with the octet at `offset` is.
    fn pieceOf(b: *const SendBuffer, offset: u64) u32 {
        for (0..2) |i| {
            const at = b.near +| @as(u32, @intCast(i));
            if (at >= b.pieces.len) break;
            const p = b.pieces.at(at);
            if (p.offset <= offset and offset - p.offset < p.len) return at;
        }
        var lo: u32 = 0;
        var hi: u32 = b.pieces.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const p = b.pieces.at(mid);
            if (p.offset + p.len <= offset) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// Records that `n`, as `next` gave it or a prefix of it without the FIN, went out.
    pub fn markSent(b: *SendBuffer, gpa: std.mem.Allocator, n: Next) void {
        if (b.hasLost() and n.offset == b.holes.?.lost.items()[0].start) {
            // A prefix of a range never splits it.
            b.holes.?.lost.remove(gpa, n.offset, n.offset + n.len) catch unreachable;
        } else if (n.offset == b.sent) b.sent += n.len;
        if (n.fin) {
            b.fin_sent = true;
            b.fin_lost = false;
        }
    }

    fn holesPtr(b: *SendBuffer, gpa: std.mem.Allocator) error{OutOfMemory}!*Holes {
        if (b.holes) |h| return h;
        const h = try gpa.create(Holes);
        h.* = .{};
        b.holes = h;
        return h;
    }

    /// An acknowledgement of `[offset, offset + len)`; returns the copied octets it freed.
    pub fn onAcked(b: *SendBuffer, pool: *Pool, offset: u64, len: u64, fin: bool) error{OutOfMemory}!u32 {
        if (fin) {
            b.fin_acked = true;
            b.fin_lost = false;
        }
        const end = @min(offset + len, b.sent);
        const start = @max(offset, b.base);
        if (start >= end) return 0;
        if (b.holes) |h| try h.lost.remove(pool.gpa, start, end);
        if (start == b.base) {
            b.base = end;
        } else {
            const h = try b.holesPtr(pool.gpa);
            try h.acked.add(pool.gpa, start, end);
        }
        if (b.holes) |h| {
            while (h.acked.len != 0 and h.acked.items()[0].start <= b.base) {
                b.base = @max(b.base, h.acked.items()[0].end);
                h.acked.popFront();
            }
            try h.lost.remove(pool.gpa, 0, b.base);
            if (h.acked.len == 0 and h.lost.len == 0) b.dropHoles(pool.gpa);
        }
        return b.freePieces(pool, b.base);
    }

    /// Marks what of `[offset, offset + len)` is not acknowledged for sending again.
    pub fn onLost(b: *SendBuffer, gpa: std.mem.Allocator, offset: u64, len: u64, fin: bool) error{OutOfMemory}!void {
        if (fin and !b.fin_acked) b.fin_lost = true;
        const end = @min(offset + len, b.sent);
        var at = @max(offset, b.base);
        if (at >= end) return;
        const h = try b.holesPtr(gpa);
        for (h.acked.items()[h.acked.lowerBound(at)..]) |r| {
            if (r.end <= at) continue;
            if (r.start >= end) break;
            if (r.start > at) try h.lost.add(gpa, at, r.start);
            at = r.end;
        }
        if (at < end) try h.lost.add(gpa, at, end);
    }

    /// Every octet and the FIN were acknowledged.
    pub fn allAcked(b: *const SendBuffer) bool {
        return b.fin_acked and b.base == b.end;
    }

    /// Drops everything unsent and unacknowledged, for RESET_STREAM. `sent` stays: it is the final
    /// size. Returns the copied octets freed.
    pub fn abort(b: *SendBuffer, pool: *Pool) u32 {
        const held = b.held;
        b.deinit(pool);
        b.base = b.sent;
        b.end = b.sent;
        b.fin_lost = false;
        return held;
    }
};
