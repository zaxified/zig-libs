// SPDX-License-Identifier: MIT

//! The receive side of one byte stream: a QUIC stream, or the CRYPTO data of one packet number space.
//! Fragments come in any order and may overlap; the reader takes contiguous octets from the front
//! without a copy.
//!
//! Where two fragments carry different octets for one offset, the one that came first wins (RFC 9000
//! §2.2 allows a receiver to close instead; comparing would cost every retransmission).
//!
//! Memory follows what arrived, never an offset: chunks are aligned to the pool's chunk size and
//! exist only where data was written, so a buffer whose caller bounds the offsets to a window holds
//! at most the window plus two chunks. Ranges beyond the contiguous part are at most `maxGaps` of the
//! window.

const std = @import("std");
const pool_mod = @import("pool.zig");
const BlockSet = @import("range_set.zig").BlockSet;
const Pool = pool_mod.Pool;

/// Holes in front of received data a window of up to 1 MiB may have; a larger one may have one for
/// each KiB (`maxGaps`). An honest peer on a lossy path stays far below.
pub const min_gaps = 1000;

pub fn maxGaps(window: u64) u64 {
    return @max(min_gaps, window / 1024);
}

/// A fragment shorter than this that opens a new range is marked: an honest sender fills its
/// packets, so many of them are a sign of a peer making work.
pub const tiny_fragment = 128;

/// What `insert` noticed.
pub const Mark = enum { none, tiny_range };

const unknown = std.math.maxInt(u64);

pub const Error = error{ OutOfMemory, TooManyGaps, FinalSize };

pub const Readable = struct {
    /// Contiguous octets at the read offset; valid until the next call on this buffer.
    bytes: []const u8,
    /// The stream ends behind them.
    fin: bool,
};

const Chunk = struct { index: u64, ptr: [*]u8 };

pub const RecvBuffer = struct {
    /// Everything below was consumed.
    read_off: u64 = 0,
    /// Everything below has arrived.
    ready_end: u64 = 0,
    final: u64 = unknown,
    chunks: pool_mod.Deque(Chunk) = .empty,
    /// What arrived beyond `ready_end`.
    ranges: BlockSet = .empty,

    pub const empty: RecvBuffer = .{};

    pub fn deinit(b: *RecvBuffer, pool: *Pool) void {
        b.dropData(pool);
        b.ranges.deinit(pool.gpa);
    }

    pub fn finalSize(b: *const RecvBuffer) ?u64 {
        return if (b.final == unknown) null else b.final;
    }

    /// The highest offset the peer has used up: the final size once known.
    pub fn high(b: *const RecvBuffer) u64 {
        if (b.final != unknown) return b.final;
        return if (b.ranges.last()) |r| r.end else b.ready_end;
    }

    /// Would these octets change or contradict the final size?
    pub fn checkFinal(b: *const RecvBuffer, end: u64, fin: bool) error{FinalSize}!void {
        if (b.final != unknown) {
            if (end > b.final or (fin and end != b.final)) return error.FinalSize;
        } else if (fin and end < b.high()) return error.FinalSize;
    }

    /// `offset` and `data.len` come from a parsed frame and are inside 2^62. The caller enforces its
    /// flow control first. An empty fragment without `fin` changes nothing. On `OutOfMemory` the
    /// buffer is as good as before.
    /// `window` is how far past the read offset the peer may send; it bounds the number of gaps.
    pub fn insert(b: *RecvBuffer, pool: *Pool, offset: u64, data: []const u8, fin: bool, window: u64) Error!Mark {
        const end = offset + data.len;
        try b.checkFinal(end, fin);
        const start = @max(offset, b.ready_end);
        var mark: Mark = .none;
        if (start < end) {
            if (start == b.ready_end and b.ranges.count() == 0) {
                // In order with nothing waiting: no range bookkeeping.
                const i = try b.ensure(pool, start, end);
                b.copy(pool, i, start, data[@intCast(start - offset)..]);
                b.ready_end = end;
            } else {
                // Looked up once: nothing below changes the ranges before `add`.
                const at = b.ranges.locate(start);
                if (start > b.ready_end and b.ranges.isSeparate(at, end)) {
                    if (b.ranges.count() >= maxGaps(window)) return error.TooManyGaps;
                    if (data.len < tiny_fragment) mark = .tiny_range;
                }
                try b.ranges.reserve(pool.gpa, at);
                // Every chunk first: an insert that fails has then written no octet, so none is
                // left that no range names and that would escape the wiping.
                const low = try b.ensure(pool, start, end);
                var cursor = start;
                var it = b.ranges.iterate(at);
                while (it.next()) |r| {
                    if (r.end <= cursor) continue;
                    if (r.start >= end) break;
                    if (r.start > cursor) b.copy(pool, low, cursor, data[@intCast(cursor - offset)..@intCast(r.start - offset)]);
                    cursor = r.end;
                }
                if (cursor < end) b.copy(pool, low, cursor, data[@intCast(cursor - offset)..]);
                b.ranges.add(pool.gpa, at, start, end);
                const first = b.ranges.first().?;
                if (first.start <= b.ready_end) {
                    b.ready_end = first.end;
                    b.ranges.popFront(pool.gpa);
                }
            }
        }
        if (fin) b.final = end;
        return mark;
    }

    /// `insert` for a stream without a FIN and with its own bound past the read offset (CRYPTO,
    /// RFC 9000 §7.5).
    pub fn insertBounded(b: *RecvBuffer, pool: *Pool, offset: u64, data: []const u8, bound: u64) (Error || error{BoundExceeded})!Mark {
        if (offset +| data.len > b.read_off +| bound) return error.BoundExceeded;
        return b.insert(pool, offset, data, false, bound);
    }

    /// The position of chunk `index` in the deque, or where it would go.
    fn find(b: *const RecvBuffer, index: u64) u32 {
        var lo: u32 = 0;
        var hi: u32 = b.chunks.len;
        // In order, the wanted chunk is the last one or comes right after it.
        if (hi != 0 and b.chunks.at(hi - 1).index <= index)
            return if (b.chunks.at(hi - 1).index == index) hi - 1 else hi;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (b.chunks.at(mid).index < index) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// Where the chunk of `offset` is in the deque, or would go, and its number. In order it is the last one
    /// or the one behind that, without the division: that is a measurable part of receiving a packet.
    fn locate(b: *const RecvBuffer, pool: *const Pool, offset: u64) struct { u32, u64 } {
        const size: u64 = pool.chunk_size;
        const n = b.chunks.len;
        if (n != 0) {
            const last = b.chunks.at(n - 1).index;
            // Below the last chunk it wraps to more than two chunks.
            const in = offset -% last * size;
            if (in < size) return .{ n - 1, last };
            if (in < 2 * size) return .{ n, last + 1 };
        }
        const index = offset / size;
        return .{ b.find(index), index };
    }

    /// The chunks under `[start, end)`, which is not empty. They lie next to each other in the deque;
    /// returns the position of the first.
    fn ensure(b: *RecvBuffer, pool: *Pool, start: u64, end: u64) error{OutOfMemory}!u32 {
        const low, var index = b.locate(pool, start);
        var i = low;
        while (index * pool.chunk_size < end) : ({
            index += 1;
            i += 1;
        }) {
            if (i != b.chunks.len and b.chunks.at(i).index == index) continue;
            const ptr = try pool.get();
            b.chunks.insert(pool, i, .{ .index = index, .ptr = ptr }) catch |err| {
                pool.put(ptr, 0);
                return err;
            };
        }
        return low;
    }

    /// Writes into chunks `ensure` made; `from` is the position of one at or before `offset`'s.
    fn copy(b: *RecvBuffer, pool: *const Pool, from: u32, offset: u64, data: []const u8) void {
        const size: u64 = pool.chunk_size;
        var i = from;
        while ((b.chunks.at(i).index + 1) * size <= offset) i += 1;
        var in: usize = @intCast(offset - b.chunks.at(i).index * size);
        var rest = data;
        while (rest.len != 0) : (i += 1) {
            const n = @min(rest.len, @as(usize, @intCast(size)) - in);
            @memcpy(b.chunks.at(i).ptr[in..][0..n], rest[0..n]);
            rest = rest[n..];
            in = 0;
        }
    }

    pub fn readable(b: *const RecvBuffer, pool: *const Pool) Readable {
        if (b.read_off == b.ready_end) return .{ .bytes = "", .fin = b.read_off == b.final };
        const size = pool.chunk_size;
        const c = b.chunks.at(0);
        const in: usize = @intCast(b.read_off - c.index * size);
        std.debug.assert(in < size);
        const n: usize = @intCast(@min(b.ready_end - b.read_off, size - in));
        return .{ .bytes = c.ptr[in..][0..n], .fin = b.read_off + n == b.final };
    }

    /// Gives back up to `n` octets from the front and says how many there were.
    pub fn consume(b: *RecvBuffer, pool: *Pool, n: u64) u64 {
        const taken = @min(n, b.ready_end - b.read_off);
        b.read_off += taken;
        if (b.read_off == b.ready_end and b.ranges.count() == 0) {
            b.dropData(pool);
        } else {
            while (b.chunks.len != 0 and (b.chunks.at(0).index + 1) * pool.chunk_size <= b.read_off) b.dropFront(pool);
        }
        return taken;
    }

    fn dropFront(b: *RecvBuffer, pool: *Pool) void {
        const c = b.chunks.at(0).*;
        // Nothing was written at or beyond `high`.
        pool.put(c.ptr, b.high() -| c.index * pool.chunk_size);
        b.chunks.popFront(pool);
    }

    fn dropData(b: *RecvBuffer, pool: *Pool) void {
        while (b.chunks.len != 0) b.dropFront(pool);
    }

    /// Throws away what is buffered and everything up to `end`, for a stream nobody reads: after
    /// STOP_SENDING or RESET_STREAM. The caller has run `checkFinal`.
    pub fn discard(b: *RecvBuffer, pool: *Pool, end: u64, fin: bool) void {
        const to = @max(b.high(), end);
        b.dropData(pool);
        b.ranges.deinit(pool.gpa);
        b.read_off = to;
        b.ready_end = to;
        if (fin) b.final = end;
    }
};
