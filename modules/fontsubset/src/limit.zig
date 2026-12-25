// SPDX-License-Identifier: MIT

//! The cap on a call's working memory: an allocator that passes to the
//! caller's and counts what is held. The steps of the module bound its time;
//! this bounds what no step was thought of. What it hands out is the caller's
//! allocator's, so the result of a call is freed there.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;

/// The default cap (`Options.max_working_memory`). The largest real font
/// measured (a 65 535-glyph CJK face, all glyphs) holds about 110 MiB as a
/// font file and about 200 MiB as WOFF 2.0 (Brotli at quality 11).
pub const default: usize = 1 << 30;

pub const Limit = struct {
    child: Allocator,
    /// What may still be taken.
    left: usize,
    /// Set when a request was refused: the call's error is then the limit's.
    hit: bool = false,

    pub fn allocator(l: *Limit) Allocator {
        return .{ .ptr = l, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn take(l: *Limit, old: usize, new: usize) bool {
        if (new > old and new - old > l.left) {
            l.hit = true;
            return false;
        }
        return true;
    }

    fn book(l: *Limit, old: usize, new: usize) void {
        if (new > old) l.left -= new - old else l.left +|= old - new;
    }

    fn alloc(p: *anyopaque, len: usize, alignment: Alignment, ra: usize) ?[*]u8 {
        const l: *Limit = @ptrCast(@alignCast(p));
        if (!l.take(0, len)) return null;
        const m = l.child.rawAlloc(len, alignment, ra) orelse return null;
        l.book(0, len);
        return m;
    }

    fn resize(p: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ra: usize) bool {
        const l: *Limit = @ptrCast(@alignCast(p));
        // a refused growth is followed by an `alloc`, which says `hit`
        if (new_len > memory.len and new_len - memory.len > l.left) return false;
        if (!l.child.rawResize(memory, alignment, new_len, ra)) return false;
        l.book(memory.len, new_len);
        return true;
    }

    fn remap(p: *anyopaque, memory: []u8, alignment: Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const l: *Limit = @ptrCast(@alignCast(p));
        if (new_len > memory.len and new_len - memory.len > l.left) return null;
        const m = l.child.rawRemap(memory, alignment, new_len, ra) orelse return null;
        l.book(memory.len, new_len);
        return m;
    }

    fn free(p: *anyopaque, memory: []u8, alignment: Alignment, ra: usize) void {
        const l: *Limit = @ptrCast(@alignCast(p));
        l.book(memory.len, 0);
        l.child.rawFree(memory, alignment, ra);
    }
};

test "a request past the cap is refused and remembered; freeing gives it back" {
    var l: Limit = .{ .child = std.testing.allocator, .left = 100 };
    const a = l.allocator();
    const x = try a.alloc(u8, 60);
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 41));
    try std.testing.expect(l.hit);
    a.free(x);
    a.free(try a.alloc(u8, 100));
}
