// SPDX-License-Identifier: MIT

//! CFF (version 1) font programs, the outlines of an OpenType font whose
//! sfnt version is `OTTO`: the parts a subset needs are read, the
//! subroutines the kept glyphs call are found by running their charstrings,
//! and the subset is written as a CID-keyed font (ROS Adobe-Identity-0, CID =
//! glyph id), which is what PDF's `FontFile3` /CIDFontType0C takes.
//!
//! Formats: Adobe Technical Notes #5176 (CFF) and #5177 (Type 2 charstrings).
//! Subroutines are kept, unused ones dropped and the rest renumbered, as
//! fontTools' subsetter does by default; where a call's number is not a number
//! written just before it, the whole INDEX is kept as it is.

const std = @import("std");
const builtin = @import("builtin");
const variation = @import("var.zig");
const Allocator = std.mem.Allocator;
const dehint = @import("dehint.zig");

/// What a subset does to the charstrings besides keeping the glyphs asked for.
pub const Options = dehint.Options;

pub const Error = error{
    /// A table ends early, or an offset, count or charstring is impossible.
    Malformed,
    /// A kept glyph is an accented one built by `seac` (endchar with four
    /// arguments), which names its parts by a standard encoding a CID-keyed
    /// font does not have.
    SeacGlyph,
};

pub const SubsetError = Error || Allocator.Error;

/// Type 2 limits (#5177, appendix B): the argument stack and the nesting of
/// subroutine calls.
pub const max_stack = 48;
pub const max_depth = 10;
/// Tokens one glyph may run, subroutines included; a glyph of a real font runs
/// a few hundred. Bounds a font whose subroutines call each other many times.
pub const max_ops = 1 << 16;
/// Tokens all glyphs of a subset may run together: room for any real font, and a
/// share of the table's size. `max_ops` a glyph alone would let a table of
/// two bytes a glyph cost 65 536 tokens each.
pub fn opsBudget(table_len: usize) u64 {
    return (1 << 24) + 64 * @as(u64, table_len);
}
/// The Private DICTs and local subroutines of the font dicts together may not be
/// longer than the table plus this: a font does not hold more than it is long, and
/// 256 dicts that name one big DICT would be 256 copies of it in a subset.
const max_private_extra = 1 << 16;
/// FDSelect stores a font dict's number in a byte.
pub const max_fds = 256;

fn at(comptime T: type, data: []const u8, off: usize) error{Malformed}!T {
    const n = @divExact(@bitSizeOf(T), 8);
    if (off > data.len or data.len - off < n) return error.Malformed;
    return std.mem.readInt(T, data[off..][0..n], .big);
}

fn put(comptime T: type, out: []u8, off: usize, v: T) void {
    std.mem.writeInt(T, out[off..][0..@divExact(@bitSizeOf(T), 8)], v, .big);
}

// ── INDEX and DICT ─────────────────────────────────────────────────────────

/// An array of byte strings (#5176 §5).
pub const Index = struct {
    count: u32 = 0,
    off_size: u8 = 1,
    offsets: []const u8 = &.{},
    /// The bytes the offsets point into; offset 1 is `data[0]`.
    data: []const u8 = &.{},
    /// Where the INDEX ends in the font.
    end: usize,

    pub fn read(cff: []const u8, pos: usize) error{Malformed}!Index {
        const count = try at(u16, cff, pos);
        if (count == 0) return .{ .end = pos + 2 };
        const off_size = try at(u8, cff, pos + 2);
        if (off_size < 1 or off_size > 4) return error.Malformed;
        const offs_at = pos + 3;
        const offs_len = (@as(usize, count) + 1) * off_size;
        if (offs_len > cff.len - offs_at) return error.Malformed;
        const offsets = cff[offs_at..][0..offs_len];
        const last = offsetAt(offsets, off_size, count);
        if (offsetAt(offsets, off_size, 0) != 1 or last < 1) return error.Malformed;
        const data_at = offs_at + offs_len;
        if (last - 1 > cff.len - data_at) return error.Malformed;
        return .{ .count = count, .off_size = off_size, .offsets = offsets, .data = cff[data_at..][0 .. last - 1], .end = data_at + last - 1 };
    }

    pub fn get(ix: Index, i: usize) error{Malformed}![]const u8 {
        if (i >= ix.count) return error.Malformed;
        const from = offsetAt(ix.offsets, ix.off_size, i);
        const to = offsetAt(ix.offsets, ix.off_size, i + 1);
        if (from < 1 or from > to or to - 1 > ix.data.len) return error.Malformed;
        return ix.data[from - 1 .. to - 1];
    }
};

fn offsetAt(offsets: []const u8, size: u8, i: usize) usize {
    var v: usize = 0;
    for (offsets[i * size ..][0..size]) |b| v = v << 8 | b;
    return v;
}

/// Key-value pairs, operands before their operator (#5176 §4).
pub const Dict = struct {
    data: []const u8,
    pos: usize = 0,

    pub const Entry = struct {
        /// One byte, or 0x0c00 | the second byte of an escaped operator.
        op: u16,
        operands: []const u8,
        count: usize,
        /// The operands and the operator.
        bytes: []const u8,

        /// The operands, which must be `n` integers.
        pub fn ints(e: Entry, comptime n: usize) error{Malformed}![n]i32 {
            if (e.count != n) return error.Malformed;
            var out: [n]i32 = undefined;
            var pos: usize = 0;
            for (&out) |*v| {
                const len = try operandLength(e.operands[pos..]);
                v.* = try dictInt(e.operands[pos..][0..len]);
                pos += len;
            }
            return out;
        }
    };

    pub fn next(d: *Dict) error{Malformed}!?Entry {
        if (d.pos >= d.data.len) return null;
        const start = d.pos;
        var count: usize = 0;
        while (true) {
            const b = try at(u8, d.data, d.pos);
            if (b <= 21) {
                const operands = d.data[start..d.pos];
                d.pos += 1;
                var op: u16 = b;
                if (b == 12) {
                    op = 0x0c00 | @as(u16, try at(u8, d.data, d.pos));
                    d.pos += 1;
                }
                return .{ .op = op, .operands = operands, .count = count, .bytes = d.data[start..d.pos] };
            }
            d.pos += try operandLength(d.data[d.pos..]);
            count += 1;
            if (count > max_stack) return error.Malformed;
        }
    }
};

/// The Private DICT values that only hints use (fontTools' `remove_hints` drops
/// these): BlueValues, OtherBlues, FamilyBlues, FamilyOtherBlues, StdHW, StdVW,
/// BlueScale, BlueShift, BlueFuzz, StemSnapH, StemSnapV, ForceBold, LanguageGroup,
/// ExpansionFactor.
fn isHintValue(op: u16) bool {
    return switch (op) {
        6, 7, 8, 9, 10, 11, 0x0c09, 0x0c0a, 0x0c0b, 0x0c0c, 0x0c0d, 0x0c0e, 0x0c11, 0x0c12 => true,
        else => false,
    };
}

const op_private: u16 = 18;
const op_subrs: u16 = 19;
const op_charstrings: u16 = 17;
const op_bbox: u16 = 5;
const op_matrix: u16 = 0x0c07;
const op_charstring_type: u16 = 0x0c06;
const op_ros: u16 = 0x0c1e;
const op_fd_array: u16 = 0x0c24;
const op_fd_select: u16 = 0x0c25;

fn operandLength(s: []const u8) error{Malformed}!usize {
    if (s.len == 0) return error.Malformed;
    const n: usize = switch (s[0]) {
        28 => 3,
        29 => 5,
        30 => for (s[1..], 2..) |b, len| {
            if (b >> 4 == 0xf or b & 0xf == 0xf) break len; // the nibble that ends a real
        } else return error.Malformed,
        32...246 => 1,
        247...254 => 2,
        else => return error.Malformed,
    };
    if (n > s.len) return error.Malformed;
    return n;
}

/// One integer operand of a DICT; a real is not one.
fn dictInt(s: []const u8) error{Malformed}!i32 {
    return switch (s[0]) {
        28 => try at(i16, s, 1),
        29 => try at(i32, s, 1),
        32...246 => @as(i32, s[0]) - 139,
        247...250 => (@as(i32, s[0]) - 247) * 256 + s[1] + 108,
        251...254 => -(@as(i32, s[0]) - 251) * 256 - s[1] - 108,
        else => error.Malformed,
    };
}

fn offsetIn(v: i32, len: usize) error{Malformed}!usize {
    if (v < 0 or @as(u32, @intCast(v)) > len) return error.Malformed;
    return @intCast(v);
}

/// The number added to a subroutine's operand (#5177 §4.7).
pub fn bias(count: usize) i32 {
    return if (count < 1240) 107 else if (count < 33900) 1131 else 32768;
}

// ── the font ────────────────────────────────────────────────────────────────

/// A font dict: what a glyph needs besides its charstring.
pub const Fd = struct {
    /// The Private DICT's bytes.
    private: []const u8,
    subrs: Index,
    /// The FontMatrix operands, as written.
    matrix: ?[]const u8,
};

/// The first font of a CFF table. Points into the table's bytes.
pub const Cff = struct {
    data: []const u8,
    name: []const u8,
    global: Index,
    charstrings: Index,
    bbox: ?[]const u8,
    matrix: ?[]const u8,
    cid: bool,
    /// CID-keyed: the Font DICTs and which one each glyph uses.
    fd_array: Index,
    fd_select: []const u8,
    /// Name-keyed: the Top DICT's Private.
    private: []const u8,

    pub fn parse(data: []const u8) error{Malformed}!Cff {
        if (try at(u8, data, 0) != 1) return error.Malformed; // CFF2 is another table
        const names = try Index.read(data, try at(u8, data, 2));
        const tops = try Index.read(data, names.end);
        const strings = try Index.read(data, tops.end);
        var c: Cff = .{
            .data = data,
            .name = try names.get(0),
            .global = try Index.read(data, strings.end),
            .charstrings = undefined,
            .bbox = null,
            .matrix = null,
            .cid = false,
            .fd_array = .{ .end = 0 },
            .fd_select = &.{},
            .private = &.{},
        };
        var charstrings: ?usize = null;
        var private: ?[2]i32 = null;
        var fd_array: ?usize = null;
        var fd_select: ?usize = null;
        var top: Dict = .{ .data = try tops.get(0) };
        while (try top.next()) |e| switch (e.op) {
            op_charstrings => charstrings = try offsetIn((try e.ints(1))[0], data.len),
            op_private => private = try e.ints(2),
            op_ros => c.cid = true,
            op_fd_array => fd_array = try offsetIn((try e.ints(1))[0], data.len),
            op_fd_select => fd_select = try offsetIn((try e.ints(1))[0], data.len),
            op_bbox => c.bbox = e.operands,
            op_matrix => c.matrix = e.operands,
            op_charstring_type => if ((try e.ints(1))[0] != 2) return error.Malformed,
            else => {},
        };
        c.charstrings = try Index.read(data, charstrings orelse return error.Malformed);
        if (c.charstrings.count == 0) return error.Malformed;
        if (c.cid) {
            c.fd_array = try Index.read(data, fd_array orelse return error.Malformed);
            if (c.fd_array.count == 0 or c.fd_array.count > max_fds) return error.Malformed;
            c.fd_select = data[fd_select orelse return error.Malformed ..];
            try c.checkFdSelect();
        } else {
            const p = private orelse return error.Malformed;
            c.private = try slice(data, p[1], p[0]);
        }
        var held: u64 = 0;
        for (0..c.fdCount()) |i| {
            const f = try c.fd(i);
            held += f.private.len + f.subrs.offsets.len + f.subrs.data.len;
        }
        if (held > data.len + @as(u64, max_private_extra)) return error.Malformed;
        return c;
    }

    pub fn fdCount(c: *const Cff) usize {
        return if (c.cid) c.fd_array.count else 1;
    }

    pub fn fd(c: *const Cff, i: usize) error{Malformed}!Fd {
        if (!c.cid) return .{ .private = c.private, .subrs = try c.localSubrs(c.private), .matrix = c.matrix };
        var dict: Dict = .{ .data = try c.fd_array.get(i) };
        var private: ?[]const u8 = null;
        var matrix: ?[]const u8 = null;
        while (try dict.next()) |e| switch (e.op) {
            op_private => {
                const p = try e.ints(2);
                private = try slice(c.data, p[1], p[0]);
            },
            op_matrix => matrix = e.operands,
            else => {},
        };
        const p = private orelse return error.Malformed;
        return .{ .private = p, .subrs = try c.localSubrs(p), .matrix = matrix };
    }

    /// The Private DICT's subroutines; their offset counts from the DICT.
    fn localSubrs(c: *const Cff, private: []const u8) error{Malformed}!Index {
        var dict: Dict = .{ .data = private };
        while (try dict.next()) |e| if (e.op == op_subrs) {
            const base = @intFromPtr(private.ptr) - @intFromPtr(c.data.ptr);
            return Index.read(c.data, base + try offsetIn((try e.ints(1))[0], c.data.len - base));
        };
        return .{ .end = 0 };
    }

    fn checkFdSelect(c: *const Cff) error{Malformed}!void {
        const s = c.fd_select;
        const n = c.charstrings.count;
        switch (try at(u8, s, 0)) {
            0 => for (0..n) |g| {
                if (try at(u8, s, 1 + g) >= c.fd_array.count) return error.Malformed;
            },
            3 => {
                const ranges = try at(u16, s, 1);
                if (ranges == 0 or try at(u16, s, 3) != 0) return error.Malformed;
                var first: u32 = 0;
                for (0..ranges) |r| {
                    if (r > 0 and try at(u16, s, 3 + r * 3) <= first) return error.Malformed;
                    first = try at(u16, s, 3 + r * 3);
                    if (try at(u8, s, 5 + r * 3) >= c.fd_array.count) return error.Malformed;
                }
                const sentinel = try at(u16, s, 3 + @as(usize, ranges) * 3);
                if (sentinel <= first or sentinel < n) return error.Malformed;
            },
            else => return error.Malformed,
        }
    }

    /// The font dict of a glyph; `checkFdSelect` has seen the table.
    pub fn fdOf(c: *const Cff, gid: u16) u8 {
        if (!c.cid) return 0;
        const s = c.fd_select;
        if (s[0] == 0) return s[1 + gid];
        // the last range that starts at or before the glyph
        var lo: usize = 0;
        var hi: usize = std.mem.readInt(u16, s[1..3], .big);
        while (hi - lo > 1) {
            const mid = (lo + hi) / 2;
            if (std.mem.readInt(u16, s[3 + mid * 3 ..][0..2], .big) <= gid) lo = mid else hi = mid;
        }
        return s[5 + lo * 3];
    }
};

fn slice(data: []const u8, offset: i32, len: i32) error{Malformed}![]const u8 {
    const off = try offsetIn(offset, data.len);
    const n = try offsetIn(len, data.len - off);
    return data[off..][0..n];
}

// ── charstrings ─────────────────────────────────────────────────────────────

/// A Type 2 number: its length and its value when it is an integer.
pub fn t2Number(s: []const u8) error{Malformed}!struct { usize, ?i32 } {
    const b = s[0];
    return switch (b) {
        32...246 => .{ 1, @as(i32, b) - 139 },
        247...250 => .{ 2, (@as(i32, b) - 247) * 256 + @as(i32, try at(u8, s, 1)) + 108 },
        251...254 => .{ 2, -(@as(i32, b) - 251) * 256 - @as(i32, try at(u8, s, 1)) - 108 },
        28 => .{ 3, try at(i16, s, 1) },
        255 => blk: { // 16.16 fixed
            const v = try at(i32, s, 1);
            break :blk .{ 5, if (v & 0xffff == 0) v >> 16 else null };
        },
        else => unreachable, // operators
    };
}

/// The shortest Type 2 encoding of an integer.
pub fn putT2Int(gpa: Allocator, out: *std.ArrayList(u8), v: i32) Allocator.Error!void {
    if (v >= -107 and v <= 107) return out.append(gpa, @intCast(v + 139));
    if (v >= 108 and v <= 1131) {
        const w: u16 = @intCast(v - 108);
        return out.appendSlice(gpa, &.{ @intCast(247 + w / 256), @intCast(w % 256) });
    }
    if (v >= -1131 and v <= -108) {
        const w: u16 = @intCast(-v - 108);
        return out.appendSlice(gpa, &.{ @intCast(251 + w / 256), @intCast(w % 256) });
    }
    var b: [3]u8 = .{ 28, 0, 0 };
    put(i16, &b, 1, @intCast(v));
    return out.appendSlice(gpa, &b);
}

pub const Kind = enum(u1) { local, global };

/// A subroutine number written just before its call, to be renumbered.
const Edit = struct { cs: u32, pos: u32, kind: Kind, fd: u8, old: u16 };

/// What is known of a subroutine.
const Sub = struct {
    used: bool = false,
    /// A hintmask in its own bytes: how many bytes follow it depends on the
    /// stems before the call.
    mask: bool = false,
    /// The stems and mask length at the first call.
    hints: u32 = 0,
    mask_bytes: u32 = 0,
};

/// Charstrings are numbered for the edits: glyphs by their new id, global
/// subroutines above them, local ones above those, by font dict.
pub fn csId(kind: Kind, fd: usize, i: usize) u32 {
    return @intCast(switch (kind) {
        .global => 0x10000 + i,
        .local => (2 + fd) * 0x10000 + i,
    });
}

const Run = struct {
    stack: [max_stack]?i32 = undefined,
    sp: usize = 0,
    hints: u32 = 0,
    /// Fixed by the first hintmask or cntrmask.
    mask_bytes: ?u32 = null,
    ops: u32 = 0,
};

/// Which subroutines the glyphs call, and where their numbers are written.
const Analysis = struct {
    gpa: Allocator,
    cff: *const Cff,
    global: []Sub,
    /// By old font dict; empty until a glyph of it is met.
    local: [max_fds][]Sub = @splat(&.{}),
    fds: [max_fds]?Fd = @splat(null),
    edits: std.ArrayList(Edit) = .empty,
    /// The INDEX is kept whole and numbers are not changed.
    keep_global: bool = false,
    keep_local: bool = false,
    /// A global subroutine calls a local one.
    local_in_global: bool = false,
    /// Tokens left for all glyphs together.
    ops_left: u64,
    /// Charstrings hint removal or desubroutinizing wrote anew.
    over: ?*const dehint.Overrides = null,

    fn deinit(a: *Analysis) void {
        a.gpa.free(a.global);
        for (a.local) |l| a.gpa.free(l);
        a.edits.deinit(a.gpa);
    }

    /// A charstring of the font (`id` as `csId`), or what hint removal made of it.
    fn bytesOf(a: *const Analysis, id: u32, from: error{Malformed}![]const u8) error{Malformed}![]const u8 {
        if (a.over) |o| if (o.get(id)) |b| return b;
        return from;
    }

    /// The glyph's font dict, read once; its subroutines' records allocated.
    fn useFd(a: *Analysis, i: u8) SubsetError!Fd {
        if (a.fds[i]) |f| return f;
        const f = try a.cff.fd(i);
        const subs = try a.gpa.alloc(Sub, f.subrs.count);
        @memset(subs, .{});
        a.local[i] = subs;
        a.fds[i] = f;
        return f;
    }

    fn glyph(a: *Analysis, new: u32, old: u16) SubsetError!void {
        const f = a.cff.fdOf(old);
        _ = try a.useFd(f);
        var r: Run = .{};
        _ = try a.exec(&r, try a.bytesOf(new, a.cff.charstrings.get(old)), new, true, false, f, 0);
    }

    const Flow = enum { returned, ended };

    fn exec(a: *Analysis, r: *Run, cs: []const u8, id: u32, record: bool, in_global: bool, f: u8, depth: u8) SubsetError!Flow {
        var pos: usize = 0;
        var last_number: ?u32 = null;
        while (pos < cs.len) {
            r.ops += 1;
            if (r.ops > max_ops or a.ops_left == 0) return error.Malformed;
            a.ops_left -= 1;
            if (builtin.is_test) variation.test_work +|= 1;
            const b = cs[pos];
            if (b >= 32 or b == 28) {
                const len, const v = try t2Number(cs[pos..]);
                if (r.sp == max_stack) return error.Malformed;
                r.stack[r.sp] = v;
                r.sp += 1;
                last_number = @intCast(pos);
                pos += len;
                continue;
            }
            pos += 1;
            const number = last_number;
            last_number = null;
            switch (b) {
                1, 3, 18, 23 => { // hstem vstem hstemhm vstemhm
                    r.hints += @intCast(r.sp / 2);
                    r.sp = 0;
                },
                19, 20 => { // hintmask cntrmask: the stems before the first count, implied ones too
                    if (r.mask_bytes == null) {
                        r.hints += @intCast(r.sp / 2);
                        r.mask_bytes = (r.hints + 7) / 8;
                    }
                    r.sp = 0;
                    if (cs.len - pos < r.mask_bytes.?) return error.Malformed;
                    pos += r.mask_bytes.?;
                    if (id >= 0x10000) a.sub(id).mask = true;
                },
                4, 5, 6, 7, 8, 21, 22, 24, 25, 26, 27, 30, 31 => r.sp = 0, // the path
                14 => return if (r.sp >= 4) error.SeacGlyph else .ended, // endchar
                11 => return .returned,
                10, 29 => { // callsubr callgsubr
                    if (r.sp == 0) return error.Malformed;
                    r.sp -= 1;
                    const v = r.stack[r.sp] orelse return error.Malformed;
                    const kind: Kind = if (b == 10) .local else .global;
                    const subrs = if (kind == .global) a.cff.global else a.fds[f].?.subrs;
                    const i = v + bias(subrs.count);
                    if (i < 0 or i >= subrs.count) return error.Malformed;
                    if (depth == max_depth) return error.Malformed;
                    if (number) |n| {
                        if (record) try a.edits.append(a.gpa, .{ .cs = id, .pos = n, .kind = kind, .fd = f, .old = @intCast(i) });
                    } else a.keep(kind); // the number came from elsewhere
                    // a global subroutine is shared by every font dict: its
                    // local calls can be renumbered only when one is left
                    if (kind == .local and in_global) a.local_in_global = true;
                    const sid = csId(kind, f, @intCast(i));
                    const s = a.sub(sid);
                    const first = !s.used;
                    const mask_bytes = r.mask_bytes orelse std.math.maxInt(u32);
                    if (first) {
                        s.* = .{ .used = true, .hints = r.hints, .mask_bytes = mask_bytes };
                    } else if (s.mask and (s.hints != r.hints or s.mask_bytes != mask_bytes)) {
                        // its bytes may read differently from here: nothing is renumbered
                        a.keep_global = true;
                        a.keep_local = true;
                    }
                    const flow = try a.exec(r, try a.bytesOf(sid, subrs.get(@intCast(i))), sid, first, in_global or kind == .global, f, depth + 1);
                    if (flow == .ended) return .ended;
                },
                12 => {
                    const e = try at(u8, cs, pos);
                    pos += 1;
                    switch (e) {
                        0, 34, 35, 36, 37 => r.sp = 0, // dotsection, the flexes
                        // arithmetic and storage: the stack cannot be followed any
                        // more, so neither can the numbers of later calls
                        3, 4, 5, 9, 10, 11, 12, 14, 15, 18, 20, 21, 22, 23, 24, 26, 27, 28, 29, 30 => {
                            a.keep_global = true;
                            a.keep_local = true;
                            return .ended;
                        },
                        else => return error.Malformed,
                    }
                },
                else => return error.Malformed, // reserved
            }
        }
        return .returned;
    }

    fn keep(a: *Analysis, kind: Kind) void {
        switch (kind) {
            .global => a.keep_global = true,
            .local => a.keep_local = true,
        }
    }

    fn sub(a: *Analysis, id: u32) *Sub {
        const i = id & 0xffff;
        return if (id >> 16 == 1) &a.global[i] else &a.local[(id >> 16) - 2][i];
    }
};

// ── writing ─────────────────────────────────────────────────────────────────

/// An INDEX of the strings `data` holds, the i-th ending at `ends[i]`.
fn appendIndex(gpa: Allocator, out: *std.ArrayList(u8), data: []const u8, ends: []const usize) SubsetError!void {
    if (ends.len == 0) return out.appendSlice(gpa, &.{ 0, 0 });
    if (ends.len > 0xffff or data.len >= 0xffffffff) return error.Malformed;
    const last = data.len + 1;
    const size: u8 = if (last <= 0xff) 1 else if (last <= 0xffff) 2 else if (last <= 0xffffff) 3 else 4;
    try out.ensureUnusedCapacity(gpa, 3 + (ends.len + 1) * size + data.len);
    var head: [3]u8 = undefined;
    put(u16, &head, 0, @intCast(ends.len));
    head[2] = size;
    out.appendSliceAssumeCapacity(&head);
    var b: [4]u8 = undefined;
    put(u32, &b, 0, 1);
    out.appendSliceAssumeCapacity(b[4 - size ..]);
    for (ends) |e| {
        put(u32, &b, 0, @intCast(e + 1));
        out.appendSliceAssumeCapacity(b[4 - size ..]);
    }
    out.appendSliceAssumeCapacity(data);
}

/// A DICT integer in five bytes, so that an offset known later fits.
fn putDictInt(gpa: Allocator, out: *std.ArrayList(u8), v: usize) SubsetError!void {
    var b: [5]u8 = .{ 29, 0, 0, 0, 0 };
    put(i32, &b, 1, std.math.cast(i32, v) orelse return error.Malformed);
    return out.appendSlice(gpa, &b);
}

fn putOp(gpa: Allocator, out: *std.ArrayList(u8), op: u16) Allocator.Error!void {
    return if (op >> 8 == 12) out.appendSlice(gpa, &.{ 12, @truncate(op) }) else out.append(gpa, @intCast(op));
}

/// New numbers of the subroutines of one INDEX.
const Renumber = struct {
    /// By old number; null when the INDEX is kept whole and nothing changes.
    map: ?[]u16,
    /// How many are written.
    count: usize,

    fn init(gpa: Allocator, subs: []const Sub, keep: bool) Allocator.Error!Renumber {
        if (keep) return .{ .map = null, .count = subs.len };
        const map = try gpa.alloc(u16, subs.len);
        var n: u16 = 0;
        for (subs, map) |s, *m| {
            m.* = n;
            n += @intFromBool(s.used);
        }
        return .{ .map = map, .count = n };
    }

    fn keeps(r: Renumber, s: Sub) bool {
        return r.map == null or s.used;
    }

    fn of(r: Renumber, old: u16) ?i32 {
        const map = r.map orelse return null;
        return @as(i32, map[old]) - bias(r.count);
    }
};

fn editLess(_: void, x: Edit, y: Edit) bool {
    return if (x.cs != y.cs) x.cs < y.cs else x.pos < y.pos;
}

/// The edits of one charstring; `edits` is sorted.
fn editsOf(edits: []const Edit, cs: u32) []const Edit {
    const S = struct {
        fn below(id: u32, e: Edit) std.math.Order {
            return std.math.order(id, e.cs);
        }
    };
    const from = std.sort.lowerBound(Edit, edits, cs, S.below);
    const to = std.sort.upperBound(Edit, edits, cs, S.below);
    return edits[from..to];
}

/// A charstring with the numbers of its calls changed.
fn rewrite(gpa: Allocator, out: *std.ArrayList(u8), cs: []const u8, edits: []const Edit, global: Renumber, local: *const [max_fds]Renumber) SubsetError!void {
    var from: usize = 0;
    for (edits) |e| {
        const r = if (e.kind == .global) global else local[e.fd];
        const new = r.of(e.old) orelse continue;
        try out.appendSlice(gpa, cs[from..e.pos]);
        try putT2Int(gpa, out, new);
        from = e.pos + (try t2Number(cs[e.pos..]))[0];
    }
    try out.appendSlice(gpa, cs[from..]);
}

/// The Top DICT of the subset; offsets are absolute.
fn topDict(gpa: Allocator, out: *std.ArrayList(u8), c: *const Cff, glyphs: usize, offs: [4]usize) SubsetError!void {
    // ROS: the strings 391 and 392 of the subset, supplement 0
    for ([_]usize{ 391, 392, 0 }) |v| try putDictInt(gpa, out, v);
    try putOp(gpa, out, op_ros);
    try putDictInt(gpa, out, glyphs);
    try putOp(gpa, out, 0x0c22); // CIDCount
    if (c.bbox) |b| {
        try out.appendSlice(gpa, b);
        try putOp(gpa, out, op_bbox);
    }
    for (offs, [_]u16{ 15, op_fd_select, op_charstrings, op_fd_array }) |off, op| {
        try putDictInt(gpa, out, off);
        try putOp(gpa, out, op);
    }
}

/// A Font DICT of the FDArray.
fn fontDict(gpa: Allocator, out: *std.ArrayList(u8), matrix: ?[]const u8, private_len: usize, private_at: usize) SubsetError!void {
    if (matrix) |m| {
        try out.appendSlice(gpa, m);
        try putOp(gpa, out, op_matrix);
    }
    try putDictInt(gpa, out, private_len);
    try putDictInt(gpa, out, private_at);
    try putOp(gpa, out, op_private);
}

/// The subset of the glyphs `order` (old ids, in their new order) as a
/// CID-keyed CFF table, CID = new glyph id. The caller frees it.
pub fn subset(gpa: Allocator, c: *const Cff, order: []const u16, opts: Options) SubsetError![]u8 {
    if (order.len == 0 or order.len > c.charstrings.count) return error.Malformed;
    var over = try dehint.run(gpa, c, order, opts);
    defer if (over) |*o| o.deinit(gpa);
    const global_subs = try gpa.alloc(Sub, c.global.count);
    @memset(global_subs, .{});
    var a: Analysis = .{ .gpa = gpa, .cff = c, .global = global_subs, .ops_left = opsBudget(c.data.len), .over = if (over) |*o| o else null };
    defer a.deinit();
    for (order, 0..) |old, new| try a.glyph(@intCast(new), old);
    std.sort.pdq(Edit, a.edits.items, {}, editLess);

    // font dicts in use, in their old order, as fontTools keeps them
    var fd_new: [max_fds]u8 = undefined;
    var fd_count: usize = 0;
    for (a.fds[0..c.fdCount()], 0..) |f, i| if (f != null) {
        fd_new[i] = @intCast(fd_count);
        fd_count += 1;
    };
    if (a.local_in_global and fd_count > 1) a.keep_local = true;
    const global = try Renumber.init(gpa, a.global, a.keep_global);
    defer if (global.map) |m| gpa.free(m);
    var local: [max_fds]Renumber = @splat(.{ .map = null, .count = 0 });
    defer for (local) |l| if (l.map) |m| gpa.free(m);
    for (a.fds[0..c.fdCount()], 0..) |f, i| if (f != null) {
        local[i] = try Renumber.init(gpa, a.local[i], a.keep_local);
    };

    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(gpa);
    var ends: std.ArrayList(usize) = .empty;
    defer ends.deinit(gpa);

    // the parts behind the Top DICT, each one after the other in `tail`
    var tail: std.ArrayList(u8) = .empty;
    defer tail.deinit(gpa);
    try appendIndex(gpa, &tail, "AdobeIdentity", &.{ 5, 13 }); // strings 391 and 392
    for (a.global, 0..) |s, i| if (global.keeps(s)) {
        try rewrite(gpa, &scratch, try a.bytesOf(csId(.global, 0, i), c.global.get(i)), editsOf(a.edits.items, csId(.global, 0, i)), global, &local);
        try ends.append(gpa, scratch.items.len);
    };
    try appendIndex(gpa, &tail, scratch.items, ends.items);
    const charset_at = tail.items.len;
    if (order.len == 1) try tail.append(gpa, 0) else {
        var cs: [5]u8 = .{ 2, 0, 1, 0, 0 }; // CIDs 1… in a row
        put(u16, &cs, 3, @intCast(order.len - 2));
        try tail.appendSlice(gpa, &cs);
    }
    const fd_select_at = tail.items.len;
    {
        try tail.appendSlice(gpa, &.{ 3, 0, 0 });
        var ranges: u16 = 0;
        var last: ?u8 = null;
        for (order, 0..) |old, new| {
            const f = fd_new[c.fdOf(old)];
            if (last == f) continue;
            last = f;
            ranges += 1;
            var r: [3]u8 = .{ 0, 0, f };
            put(u16, &r, 0, @intCast(new));
            try tail.appendSlice(gpa, &r);
        }
        put(u16, tail.items, fd_select_at + 1, ranges);
        var sentinel: [2]u8 = undefined;
        put(u16, &sentinel, 0, @intCast(order.len));
        try tail.appendSlice(gpa, &sentinel);
    }
    const charstrings_at = tail.items.len;
    scratch.clearRetainingCapacity();
    ends.clearRetainingCapacity();
    for (order, 0..) |old, new| {
        try rewrite(gpa, &scratch, try a.bytesOf(@intCast(new), c.charstrings.get(old)), editsOf(a.edits.items, @intCast(new)), global, &local);
        try ends.append(gpa, scratch.items.len);
    }
    try appendIndex(gpa, &tail, scratch.items, ends.items);

    // the Private DICTs, each followed by its subroutines; Subrs counts from the DICT
    var privates: std.ArrayList(u8) = .empty;
    defer privates.deinit(gpa);
    var private_ends: [max_fds + 1]usize = undefined;
    private_ends[0] = 0;
    var private_lens: [max_fds]usize = undefined;
    var used_fds: [max_fds]u8 = undefined;
    for (a.fds[0..c.fdCount()], 0..) |maybe, i| {
        const f = maybe orelse continue;
        const n = fd_new[i];
        used_fds[n] = @intCast(i);
        const start = privates.items.len;
        var dict: Dict = .{ .data = f.private };
        while (try dict.next()) |e| if (e.op != op_subrs and (opts.hinting or !isHintValue(e.op))) try privates.appendSlice(gpa, e.bytes);
        const r = local[i];
        if (r.count > 0) {
            try putDictInt(gpa, &privates, privates.items.len - start + 6);
            try putOp(gpa, &privates, op_subrs);
        }
        private_lens[n] = privates.items.len - start;
        scratch.clearRetainingCapacity();
        ends.clearRetainingCapacity();
        for (a.local[i], 0..) |s, j| if (r.keeps(s)) {
            try rewrite(gpa, &scratch, try a.bytesOf(csId(.local, i, j), f.subrs.get(j)), editsOf(a.edits.items, csId(.local, i, j)), global, &local);
            try ends.append(gpa, scratch.items.len);
        };
        if (r.count > 0) try appendIndex(gpa, &privates, scratch.items, ends.items);
        private_ends[n + 1] = privates.items.len;
    }

    // offsets: lengths do not depend on them, so the first pass measures
    var fd_array: std.ArrayList(u8) = .empty;
    defer fd_array.deinit(gpa);
    var top: std.ArrayList(u8) = .empty;
    defer top.deinit(gpa);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &.{ 1, 0, 4, 4 });
    try appendIndex(gpa, &out, c.name, &.{c.name.len});
    var base: usize = 0;
    for (0..2) |_| {
        const fd_array_at = base + tail.items.len;
        const privates_at = fd_array_at + fd_array.items.len;
        scratch.clearRetainingCapacity();
        ends.clearRetainingCapacity();
        for (used_fds[0..fd_count], 0..) |old, n| {
            const f = a.fds[old].?;
            try fontDict(gpa, &scratch, f.matrix orelse c.matrix, private_lens[n], privates_at + private_ends[n]);
            try ends.append(gpa, scratch.items.len);
        }
        fd_array.clearRetainingCapacity();
        try appendIndex(gpa, &fd_array, scratch.items, ends.items);

        scratch.clearRetainingCapacity();
        try topDict(gpa, &scratch, c, order.len, .{ base + charset_at, base + fd_select_at, base + charstrings_at, fd_array_at });
        top.clearRetainingCapacity();
        try appendIndex(gpa, &top, scratch.items, &.{scratch.items.len});
        base = out.items.len + top.items.len;
    }
    if (base + tail.items.len + fd_array.items.len + privates.items.len > std.math.maxInt(i32)) return error.Malformed;
    try out.ensureUnusedCapacity(gpa, top.items.len + tail.items.len + fd_array.items.len + privates.items.len);
    out.appendSliceAssumeCapacity(top.items);
    out.appendSliceAssumeCapacity(tail.items);
    out.appendSliceAssumeCapacity(fd_array.items);
    out.appendSliceAssumeCapacity(privates.items);
    return out.toOwnedSlice(gpa);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "Type 2 numbers are written as short as they can be and read back" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var v: i32 = -32768;
    while (v <= 32767) : (v += 1) {
        out.clearRetainingCapacity();
        try putT2Int(gpa, &out, v);
        const want: usize = if (@abs(v) <= 107) 1 else if (@abs(v) <= 1131) 2 else 3;
        try testing.expectEqual(want, out.items.len);
        const len, const got = try t2Number(out.items);
        try testing.expectEqual(want, len);
        try testing.expectEqual(@as(?i32, v), got);
    }
    // 16.16: an integer, a fraction
    try testing.expectEqual(@as(?i32, -3), (try t2Number(&.{ 255, 0xff, 0xfd, 0, 0 }))[1]);
    try testing.expectEqual(@as(?i32, null), (try t2Number(&.{ 255, 0, 1, 0x80, 0 }))[1]);
    try testing.expectError(error.Malformed, t2Number(&.{ 255, 0, 1, 0 }));
    try testing.expectError(error.Malformed, t2Number(&.{247}));
    try testing.expectError(error.Malformed, t2Number(&.{ 28, 1 }));
}

test "the bias of a subroutine's number" {
    try testing.expectEqual(107, bias(0));
    try testing.expectEqual(107, bias(1239));
    try testing.expectEqual(1131, bias(1240));
    try testing.expectEqual(1131, bias(33899));
    try testing.expectEqual(32768, bias(33900));
}

/// An INDEX of `items`, read back.
fn testIndex(buf: *std.ArrayList(u8), items: []const []const u8) !Index {
    const gpa = testing.allocator;
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    var ends: std.ArrayList(usize) = .empty;
    defer ends.deinit(gpa);
    for (items) |i| {
        try data.appendSlice(gpa, i);
        try ends.append(gpa, data.items.len);
    }
    const start = buf.items.len;
    try appendIndex(gpa, buf, data.items, ends.items);
    return Index.read(buf.items, start);
}

test "an INDEX: empty, its offset size, offsets that fall or run past it" {
    const gpa = testing.allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    const empty = try testIndex(&buf, &.{});
    try testing.expectEqual(0, empty.count);
    try testing.expectEqual(2, empty.end);
    try testing.expectError(error.Malformed, empty.get(0));
    buf.clearRetainingCapacity();
    const big: [300]u8 = @splat(7);
    const ix = try testIndex(&buf, &.{ "ab", "", &big });
    try testing.expectEqual(2, ix.off_size);
    try testing.expectEqual(buf.items.len, ix.end);
    try testing.expectEqualStrings("ab", try ix.get(0));
    try testing.expectEqualStrings("", try ix.get(1));
    try testing.expectEqualSlices(u8, &big, try ix.get(2));
    try testing.expectError(error.Malformed, ix.get(3));
    // offsets: 1, 3, 3, 303 as two bytes each, from byte 3
    buf.items[5..7].* = .{ 0, 4 }; // the second offset past the third
    try testing.expectError(error.Malformed, (try Index.read(buf.items, 0)).get(1));
    try testing.expectEqualStrings("ab\x07", try (try Index.read(buf.items, 0)).get(0));
    buf.items[3..5].* = .{ 0, 2 }; // the first offset is not 1
    try testing.expectError(error.Malformed, Index.read(buf.items, 0));
    buf.items[3..5].* = .{ 0, 1 };
    try testing.expectError(error.Malformed, Index.read(buf.items[0 .. buf.items.len - 1], 0));
    for ([_]u8{ 0, 5 }) |size| {
        buf.items[2] = size;
        try testing.expectError(error.Malformed, Index.read(buf.items, 0));
    }
    try testing.expectError(error.Malformed, Index.read(&.{ 0, 1, 1, 1 }, 0)); // offsets end early
    try testing.expectError(error.Malformed, Index.read(&.{ 0, 1, 1, 1, 0 }, 0)); // last offset 0
    try testing.expectEqual(1, (try Index.read(&.{ 0, 1, 1, 1, 1 }, 0)).count);
    try testing.expectError(error.Malformed, Index.read(&.{0}, 0));
    // an offset size of 5, even with offsets that would read right
    try testing.expectError(error.Malformed, Index.read(&.{ 0, 1, 5, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1 }, 0));
    // offsets 1, 0, 1: the middle one is no offset
    const zero = try Index.read(&.{ 0, 2, 1, 1, 0, 1 }, 0);
    try testing.expectError(error.Malformed, zero.get(0));
    try testing.expectError(error.Malformed, zero.get(1));
    // the offset size the last offset needs: 255 fits one byte, 65 535 two
    const long = try gpa.alloc(u8, 65535);
    defer gpa.free(long);
    @memset(long, 0);
    for ([_]usize{ 254, 255, 65534, 65535 }, [_]u8{ 1, 2, 2, 3 }) |len, size| {
        buf.clearRetainingCapacity();
        try testing.expectEqual(size, (try testIndex(&buf, &.{long[0..len]})).off_size);
    }
}

test "a DICT: integers, reals, escaped operators, the operand limit" {
    // 1000 -1000 100000 2.5 FontBBox, ROS, 48 operands of private
    var d: Dict = .{ .data = &.{ 250, 124, 254, 124, 29, 0, 1, 0x86, 0xa0, 30, 0x2a, 0x5f, 5, 12, 30 } };
    const e = (try d.next()).?;
    try testing.expectEqual(op_bbox, e.op);
    try testing.expectEqual(4, e.count);
    try testing.expectError(error.Malformed, e.ints(4)); // the real
    try testing.expectEqual([3]i32{ 1000, -1000, 100000 }, try (Entry3{ .e = e }).first3());
    try testing.expectEqual(op_ros, (try d.next()).?.op);
    try testing.expectEqual(null, try d.next());
    var short: Dict = .{ .data = &.{ 28, 0xff, 0xeb, 18 } };
    try testing.expectEqual([1]i32{-21}, try (try short.next()).?.ints(1));
    var few: Dict = .{ .data = &.{ 139, 18 } };
    try testing.expectError(error.Malformed, (try few.next()).?.ints(2));
    var many: [max_stack + 2]u8 = @splat(139);
    many[max_stack + 1] = 18;
    var over: Dict = .{ .data = &many };
    try testing.expectError(error.Malformed, over.next());
    var fits: Dict = .{ .data = many[1..] };
    try testing.expectEqual(max_stack, (try fits.next()).?.count);
    for ([_][]const u8{ &.{ 139, 22 }, &.{ 139, 255 }, &.{ 30, 0x11 }, &.{139}, &.{12}, &.{ 29, 0, 0 } }) |bad| {
        var x: Dict = .{ .data = bad };
        try testing.expectError(error.Malformed, x.next());
    }
    var two: Dict = .{ .data = &.{ 141, 139, 17 } };
    try testing.expectError(error.Malformed, (try two.next()).?.ints(1)); // one operand too many
    try testing.expectError(error.Malformed, operandLength(&.{}));
    try testing.expectError(error.Malformed, operandLength(&.{ 28, 1 }));
    try testing.expectEqual(3, try operandLength(&.{ 28, 1, 2 }));
}

/// The first three operands of an entry (`ints` wants them all integers).
const Entry3 = struct {
    e: Dict.Entry,
    fn first3(x: Entry3) ![3]i32 {
        var out: [3]i32 = undefined;
        var pos: usize = 0;
        for (&out) |*v| {
            const len = try operandLength(x.e.operands[pos..]);
            v.* = try dictInt(x.e.operands[pos..][0..len]);
            pos += len;
        }
        return out;
    }
};

/// A name-keyed font of `glyphs`, `locals` and `globals` as charstrings, its
/// glyphs analysed in order.
const TestFont = struct {
    bytes: std.ArrayList(u8) = .empty,
    cff: Cff = undefined,
    analysis: Analysis = undefined,
    /// Entries of the Private DICT in front of its Subrs entry.
    extra: []const u8 = &.{},

    fn init(t: *TestFont, glyphs: []const []const u8, locals: []const []const u8, globals: []const []const u8) !void {
        const gpa = testing.allocator;
        const b = &t.bytes;
        try b.appendSlice(gpa, &.{ 1, 0, 4, 4 });
        _ = try testIndex(b, &.{"T"});
        // Top DICT: CharStrings, Private; written when their offsets are known
        _ = try testIndex(b, &.{&@as([17]u8, @splat(0))});
        const top_at = b.items.len - 17;
        _ = try testIndex(b, &.{}); // strings
        try appendItems(b, globals);
        const charstrings_at = b.items.len;
        try appendItems(b, glyphs);
        const private_at = b.items.len;
        try b.appendSlice(gpa, t.extra);
        try b.appendSlice(gpa, &.{ 29, 0, 0, 0, @intCast(6 + t.extra.len), op_subrs }); // Subrs right behind it
        try appendItems(b, locals);
        const top = b.items[top_at..][0..17];
        top.* = .{ 29, 0, 0, 0, 0, op_charstrings, 29, 0, 0, 0, 6, 29, 0, 0, 0, 0, op_private };
        top[10] = @intCast(6 + t.extra.len);
        put(i32, top, 1, @intCast(charstrings_at));
        put(i32, top, 12, @intCast(private_at));
        t.cff = try .parse(b.items);
        const subs = try gpa.alloc(Sub, t.cff.global.count);
        @memset(subs, .{});
        t.analysis = .{ .gpa = gpa, .cff = &t.cff, .global = subs, .ops_left = opsBudget(t.cff.data.len) };
    }

    fn deinit(t: *TestFont) void {
        t.analysis.deinit();
        t.bytes.deinit(testing.allocator);
    }

    fn run(t: *TestFont, glyphs: []const u16) !void {
        for (glyphs, 0..) |g, n| try t.analysis.glyph(@intCast(n), g);
    }
};

fn appendItems(b: *std.ArrayList(u8), items: []const []const u8) !void {
    var tmp: std.ArrayList(u8) = .empty;
    defer tmp.deinit(testing.allocator);
    _ = try testIndex(&tmp, items);
    try b.appendSlice(testing.allocator, tmp.items);
}

test "a subroutine whose hintmask would read differently keeps every subroutine" {
    // local 0: a hintmask and its byte, then 0x8b, a number with one stem
    // before (one mask byte) but the second mask byte with nine
    const sub = [_]u8{ 19, 0x80, 0x8b, 11 };
    const one = [_]u8{ 139, 149, 1, 32, 10, 14 }; // 0 10 hstem, call 0, endchar
    const nine = @as([18]u8, @splat(139)) ++ [_]u8{ 1, 32, 10, 14 };
    for ([_][]const u16{ &.{ 0, 0 }, &.{ 0, 1 }, &.{ 1, 1 } }, [_]bool{ false, true, false }) |order, kept| {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(&.{ &one, &nine }, &.{&sub}, &.{});
        try t.run(order[0..1]);
        try testing.expect(!t.analysis.keep_local);
        try t.run(order);
        try testing.expectEqual(kept, t.analysis.keep_local);
        try testing.expectEqual(kept, t.analysis.keep_global);
        try testing.expect(t.analysis.local[0][0].mask);
    }
}

test "arithmetic in a charstring keeps every subroutine" {
    var t: TestFont = .{};
    defer t.deinit();
    try t.init(&.{ &.{ 140, 141, 12, 10, 14 }, &.{ 140, 141, 12, 35, 14 } }, &.{}, &.{});
    try t.run(&.{1}); // flex: only the path
    try testing.expect(!t.analysis.keep_global);
    try t.run(&.{0});
    try testing.expect(t.analysis.keep_global and t.analysis.keep_local);
}

test "charstrings that cannot run are refused" {
    const call0 = [_]u8{ 32, 10 }; // -107 callsubr
    const cases = [_]struct { glyph: []const u8, local: []const u8, err: anyerror }{
        .{ .glyph = &.{10}, .local = &.{11}, .err = error.Malformed }, // no number
        .{ .glyph = &.{ 33, 10 }, .local = &.{11}, .err = error.Malformed }, // no subroutine 1
        .{ .glyph = &.{ 32, 30, 10 }, .local = &.{11}, .err = error.Malformed }, // the path took the number
        .{ .glyph = &call0, .local = &call0, .err = error.Malformed }, // calls itself ten times deep
        .{ .glyph = &.{ 139, 139, 139, 139, 14 }, .local = &.{11}, .err = error.SeacGlyph },
        .{ .glyph = &.{ 139, 149, 1, 19 }, .local = &.{11}, .err = error.Malformed }, // a stem, no mask byte
        .{ .glyph = &.{ 12, 1 }, .local = &.{11}, .err = error.Malformed }, // reserved escape
        .{ .glyph = &.{12}, .local = &.{11}, .err = error.Malformed }, // escape at the end
        .{ .glyph = &.{ 255, 0, 0, 0x80, 0, 10 }, .local = &.{11}, .err = error.Malformed }, // a fraction for a number
        .{ .glyph = &@as([49]u8, @splat(139)), .local = &.{11}, .err = error.Malformed }, // stack full
        .{ .glyph = &.{15}, .local = &.{11}, .err = error.Malformed }, // CFF2's vsindex
        .{ .glyph = &.{ 251, 0, 10 }, .local = &.{11}, .err = error.Malformed }, // subroutine -1
    };
    for (cases) |c| {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(&.{c.glyph}, &.{c.local}, &.{});
        try testing.expectError(c.err, t.run(&.{0}));
    }
    var t: TestFont = .{};
    defer t.deinit();
    try t.init(&.{&(@as([48]u8, @splat(139)) ++ [_]u8{ 1, 14 })}, &.{}, &.{});
    try t.run(&.{0}); // 48 fit
}

test "subroutines that call each other too often are refused" {
    // local k calls local k-1 twenty times: three levels run 25 000 tokens,
    // four 500 000
    var subs: [5][41]u8 = undefined;
    var items: [5][]const u8 = undefined;
    for (&subs, &items, 0..) |*s, *item, k| {
        if (k == 0) {
            s[0] = 11;
            item.* = s[0..1];
            continue;
        }
        for (0..20) |j| s[j * 2 ..][0..2].* = .{ @intCast(139 - 107 + k - 1), 10 };
        s[40] = 11;
        item.* = s;
    }
    for ([_]u8{ 3, 4 }, [_]bool{ true, false }) |level, ok| {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(&.{&.{ @intCast(139 - 107 + level), 10, 14 }}, &items, &.{});
        if (ok) try t.run(&.{0}) else try testing.expectError(error.Malformed, t.run(&.{0}));
    }
}

test "the subset's header, names, Top DICT, charset and FDSelect" {
    const gpa = testing.allocator;
    var t: TestFont = .{};
    defer t.deinit();
    const glyph = [_]u8{ 139, 139, 21, 14 };
    try t.init(&.{ &glyph, &glyph, &glyph }, &.{}, &.{});
    for ([_][]const u16{ &.{0}, &.{ 0, 2 }, &.{ 0, 2, 1 } }) |order| {
        const out = try subset(gpa, &t.cff, order, .{});
        defer gpa.free(out);
        try testing.expectEqualSlices(u8, &.{ 1, 0, 4, 4 }, out[0..4]);
        const c: Cff = try .parse(out);
        try testing.expectEqualStrings("T", c.name);
        const names = try Index.read(out, 4);
        const tops = try Index.read(out, names.end);
        const strings = try Index.read(out, tops.end);
        try testing.expectEqualStrings("Adobe", try strings.get(0));
        try testing.expectEqualStrings("Identity", try strings.get(1));
        var top: Dict = .{ .data = try tops.get(0) };
        const ros = (try top.next()).?;
        try testing.expectEqual(op_ros, ros.op);
        try testing.expectEqual([3]i32{ 391, 392, 0 }, try ros.ints(3));
        const count = (try top.next()).?;
        try testing.expectEqual(0x0c22, count.op);
        try testing.expectEqual(@as(i32, @intCast(order.len)), (try count.ints(1))[0]);
        const charset = (try top.next()).?;
        try testing.expectEqual(15, charset.op);
        const at_charset: usize = @intCast((try charset.ints(1))[0]);
        if (order.len == 1) {
            try testing.expectEqual(0, out[at_charset]);
        } else try testing.expectEqualSlices(u8, &.{ 2, 0, 1, 0, @intCast(order.len - 2) }, out[at_charset..][0..5]);
        const select = (try top.next()).?;
        try testing.expectEqual(op_fd_select, select.op);
        const at_select: usize = @intCast((try select.ints(1))[0]);
        try testing.expectEqualSlices(u8, &.{ 3, 0, 1, 0, 0, 0, 0, @intCast(order.len) }, out[at_select..][0..8]);
        for (order, 0..) |old, new| try testing.expectEqualSlices(u8, try t.cff.charstrings.get(old), try c.charstrings.get(new));
        try testing.expectEqual(1, c.fdCount());
        try testing.expectEqual(0, (try c.fd(0)).subrs.count);
        const p = (try c.fd(0)).private;
        try testing.expectEqualSlices(u8, t.cff.private[0..0], p);
        // nothing behind the last Private DICT, not even an empty Subrs INDEX
        try testing.expectEqual(out.len, offsetOf(out, p) + p.len);
    }
    try testing.expectError(error.Malformed, subset(gpa, &t.cff, &.{}, .{}));
    try testing.expectError(error.Malformed, subset(gpa, &t.cff, &.{ 0, 1, 2, 2 }, .{}));
}

fn offsetOf(font: []const u8, part: []const u8) usize {
    return @intFromPtr(part.ptr) - @intFromPtr(font.ptr);
}

/// The bytes of the Top DICT entry of `op`.
fn topEntry(font: []const u8, op: u16) ![]const u8 {
    const names = try Index.read(font, 4);
    var top: Dict = .{ .data = try (try Index.read(font, names.end)).get(0) };
    while (try top.next()) |e| if (e.op == op) return e.bytes;
    return error.TestUnexpectedResult;
}

/// `font` with `extra` behind it and the Top DICT's `op` pointing there.
fn repoint(font: []const u8, op: u16, extra: []const u8) ![]u8 {
    const out = try testing.allocator.alloc(u8, font.len + extra.len);
    errdefer testing.allocator.free(out);
    @memcpy(out[0..font.len], font);
    @memcpy(out[font.len..], extra);
    const e = try topEntry(font, op);
    try testing.expectEqual(29, e[0]);
    put(i32, out, offsetOf(font, e) + 1, @intCast(font.len));
    return out;
}

test "a CID-keyed font's Top DICT, FDSelect and FDArray are checked" {
    const gpa = testing.allocator;
    var t: TestFont = .{};
    defer t.deinit();
    const glyph = [_]u8{ 139, 139, 21, 14 };
    try t.init(&.{ &glyph, &glyph, &glyph }, &.{}, &.{});
    const font = try subset(gpa, &t.cff, &.{ 0, 1, 2 }, .{});
    defer gpa.free(font);
    const c: Cff = try .parse(font);
    const cases = [_]struct { op: u16, extra: []const u8, ok: bool }{
        .{ .op = op_fd_select, .extra = &.{ 0, 0, 0, 0 }, .ok = true },
        .{ .op = op_fd_select, .extra = &.{ 0, 0, 1, 0 }, .ok = false }, // font dict 1 of 1
        .{ .op = op_fd_select, .extra = &.{ 3, 0, 2, 0, 0, 0, 0, 1, 0, 0, 3 }, .ok = true },
        .{ .op = op_fd_select, .extra = &.{ 3, 0, 1, 0, 1, 0, 0, 3 }, .ok = false }, // not from glyph 0
        .{ .op = op_fd_select, .extra = &.{ 3, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3 }, .ok = false }, // a range again
        .{ .op = op_fd_select, .extra = &.{ 3, 0, 1, 0, 0, 1, 0, 3 }, .ok = false }, // font dict 1 of 1
        .{ .op = op_fd_select, .extra = &.{ 3, 0, 2, 0, 0, 0, 0, 5, 0, 0, 5 }, .ok = false }, // the end at the last range
        .{ .op = op_fd_select, .extra = &.{ 3, 0, 1, 0, 0, 0, 0, 2 }, .ok = false }, // the end before the last glyph
        .{ .op = op_fd_select, .extra = &.{ 2, 0 }, .ok = false },
        .{ .op = op_charstrings, .extra = &.{ 0, 0 }, .ok = false }, // no glyphs
    };
    for (cases) |case| {
        const bytes = try repoint(font, case.op, case.extra);
        defer gpa.free(bytes);
        if (case.ok) _ = try Cff.parse(bytes) else try testing.expectError(error.Malformed, Cff.parse(bytes));
    }
    // 256 font dicts at most, every one of them read, used or not
    var dicts: [257][]const u8 = @splat(try c.fd_array.get(0));
    for ([_]usize{ 256, 257 }, [_]bool{ true, false }) |n, ok| {
        var index: std.ArrayList(u8) = .empty;
        defer index.deinit(gpa);
        _ = try testIndex(&index, dicts[0..n]);
        const bytes = try repoint(font, op_fd_array, index.items);
        defer gpa.free(bytes);
        if (ok) try testing.expectEqual(256, (try Cff.parse(bytes)).fdCount()) else try testing.expectError(error.Malformed, Cff.parse(bytes));
    }
    dicts[1] = ""; // no Private DICT
    for ([_]usize{ 0, 2 }) |n| {
        var index: std.ArrayList(u8) = .empty;
        defer index.deinit(gpa);
        _ = try testIndex(&index, dicts[0..n]);
        const bytes = try repoint(font, op_fd_array, index.items);
        defer gpa.free(bytes);
        try testing.expectError(error.Malformed, Cff.parse(bytes));
    }

    const bytes = try gpa.dupe(u8, font);
    defer gpa.free(bytes);
    bytes[0] = 2; // CFF2's header
    try testing.expectError(error.Malformed, Cff.parse(bytes));
    bytes[0] = 1;
    // CIDCount's seven bytes made into a CharstringType
    const count = try topEntry(font, 0x0c22);
    try testing.expectEqual(7, count.len);
    for ([_][7]u8{ .{ 29, 0, 0, 0, 2, 12, 6 }, .{ 29, 0, 0, 0, 3, 12, 6 }, .{ 28, 0, 2, 247, 0, 12, 6 } }, [_]bool{ true, false, false }) |entry, ok| {
        bytes[offsetOf(font, count)..][0..7].* = entry;
        if (ok) _ = try Cff.parse(bytes) else try testing.expectError(error.Malformed, Cff.parse(bytes));
    }
}

test "a FontMatrix of the Top DICT goes to a font dict without one" {
    const gpa = testing.allocator;
    var t: TestFont = .{};
    defer t.deinit();
    const glyph = [_]u8{ 139, 139, 21, 14 };
    try t.init(&.{ &glyph, &glyph }, &.{}, &.{});
    const font = try subset(gpa, &t.cff, &.{ 0, 1 }, .{});
    defer gpa.free(font);
    // the ROS's seventeen bytes: a shorter ROS, a FontMatrix and a UniqueID
    const ros = try topEntry(font, op_ros);
    try testing.expectEqual(17, ros.len);
    const matrix = [_]u8{ 140, 139, 139, 140, 139, 139 };
    const bytes = try gpa.dupe(u8, font);
    defer gpa.free(bytes);
    bytes[offsetOf(font, ros)..][0..17].* = [_]u8{ 248, 27, 248, 28, 139, 12, 30 } ++ matrix ++ [_]u8{ 12, 7, 139, 13 };
    const c: Cff = try .parse(bytes);
    try testing.expect(c.cid);
    try testing.expectEqualSlices(u8, &matrix, c.matrix.?);
    try testing.expectEqual(null, (try c.fd(0)).matrix);
    const out = try subset(gpa, &c, &.{ 0, 1 }, .{});
    defer gpa.free(out);
    const s: Cff = try .parse(out);
    try testing.expectEqual(null, s.matrix);
    try testing.expectEqualSlices(u8, &matrix, (try s.fd(0)).matrix.?);
}

test "numbers, ends and depths of subroutine calls" {
    {
        // a call whose number takes three bytes
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(&.{&.{ 28, 0xff, 0x95, 10, 14 }}, &.{&.{11}}, &.{});
        try t.run(&.{0});
        try testing.expectEqual(1, t.analysis.edits.items.len);
        try testing.expectEqual(0, t.analysis.edits.items[0].old);
    }
    {
        // a subroutine that ends the glyph: what follows its call is not read
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(&.{&.{ 32, 10, 12, 1 }}, &.{&.{14}}, &.{});
        try t.run(&.{0});
    }
    // local k calls local k-1: ten subroutines deep run, eleven do not
    var subs: [11][3]u8 = undefined;
    var items: [11][]const u8 = undefined;
    for (&subs, &items, 0..) |*s, *item, k| {
        s.* = if (k == 0) .{ 11, 11, 11 } else .{ @intCast(32 + k - 1), 10, 11 };
        item.* = s;
    }
    for ([_]u8{ 9, 10 }, [_]bool{ true, false }) |first, ok| {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(&.{&.{ 32 + first, 10, 14 }}, &items, &.{});
        if (ok) try t.run(&.{0}) else try testing.expectError(error.Malformed, t.run(&.{0}));
    }
}

test "as many stems as before, but a hintmask that fixed fewer mask bytes, keeps every subroutine" {
    const sub = [_]u8{ 19, 0x80, 0x8b, 11 };
    // nine stems, then the call: the subroutine's hintmask reads two bytes
    const before = @as([18]u8, @splat(139)) ++ [_]u8{ 18, 32, 10, 14 };
    // one stem, a hintmask of one byte, eight stems more: nine, and one byte
    const after = [_]u8{ 139, 149, 18, 19, 0x80 } ++ @as([16]u8, @splat(139)) ++ [_]u8{ 18, 32, 10, 14 };
    var t: TestFont = .{};
    defer t.deinit();
    try t.init(&.{ &before, &after }, &.{&sub}, &.{});
    try t.run(&.{0});
    try testing.expect(!t.analysis.keep_local);
    try t.run(&.{ 0, 1 });
    try testing.expect(t.analysis.keep_local and t.analysis.keep_global);
}

test "sweep: the tokens of all glyphs together are paid for from one budget" {
    // as "subroutines that call each other too often": level 3 runs 25 000 tokens a glyph
    var subs: [5][41]u8 = undefined;
    var items: [5][]const u8 = undefined;
    for (&subs, &items, 0..) |*s, *item, k| {
        if (k == 0) {
            s[0] = 11;
            item.* = s[0..1];
            continue;
        }
        for (0..20) |j| s[j * 2 ..][0..2].* = .{ @intCast(139 - 107 + k - 1), 10 };
        s[40] = 11;
        item.* = s;
    }
    const glyph = [_]u8{ 139 - 107 + 3, 10, 14 };
    var glyphs: [2700][]const u8 = undefined;
    var order: [2700]u16 = undefined;
    for (&glyphs, &order, 0..) |*g, *o, i| {
        g.* = &glyph;
        o.* = @intCast(i);
    }
    for ([_]usize{ 100, 2700 }, [_]bool{ true, false }) |count, ok| {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(glyphs[0..count], &items, &.{});
        if (ok) try t.run(order[0..count]) else try testing.expectError(error.Malformed, t.run(order[0..count]));
    }
}

test "sweep: font dicts that share one big Private DICT are refused, not copied once each" {
    const gpa = testing.allocator;
    var t: TestFont = .{};
    defer t.deinit();
    const glyph = [_]u8{ 139, 139, 21, 14 };
    try t.init(&.{ &glyph, &glyph }, &.{}, &.{});
    const font = try subset(gpa, &t.cff, &.{ 0, 1 }, .{});
    defer gpa.free(font);
    // a Private DICT of 40 000 bytes (20 000 times the operand 0 and the operator `version`)
    // and an FDArray of `count` font dicts that all name it
    for ([_]usize{ 1, 4 }, [_]bool{ true, false }) |count, ok| {
        var extra: std.ArrayList(u8) = .empty;
        defer extra.deinit(gpa);
        for (0..20000) |_| try extra.appendSlice(gpa, &.{ 139, 0 });
        var fd: [11]u8 = .{ 29, 0, 0, 0, 0, 29, 0, 0, 0, 0, op_private };
        put(i32, &fd, 1, 40000);
        put(i32, &fd, 6, @intCast(font.len));
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(gpa);
        var ends: std.ArrayList(usize) = .empty;
        defer ends.deinit(gpa);
        for (0..count) |_| {
            try data.appendSlice(gpa, &fd);
            try ends.append(gpa, data.items.len);
        }
        try appendIndex(gpa, &extra, data.items, ends.items);
        const bytes = try gpa.alloc(u8, font.len + extra.items.len);
        defer gpa.free(bytes);
        @memcpy(bytes[0..font.len], font);
        @memcpy(bytes[font.len..], extra.items);
        const e = try topEntry(font, op_fd_array);
        put(i32, bytes, offsetOf(font, e) + 1, @intCast(font.len + 40000));
        if (ok) _ = try Cff.parse(bytes) else try testing.expectError(error.Malformed, Cff.parse(bytes));
    }
}

/// What `subset` writes for glyph 0 of a font of one glyph.
fn subsetGlyph(t: *TestFont, opts: Options, glyph: []const u8, locals: []const []const u8, globals: []const []const u8) ![]u8 {
    try t.init(&.{glyph}, locals, globals);
    const font = try subset(testing.allocator, &t.cff, &.{0}, opts);
    defer testing.allocator.free(font);
    const c: Cff = try .parse(font);
    return testing.allocator.dupe(u8, try c.charstrings.get(0));
}

test "hinting off drops the stems and hint masks and nothing else" {
    const gpa = testing.allocator;
    const hstem = [_]u8{ 149, 159, 1 }; // 10 20 hstem
    const cases = [_]struct { in: []const u8, out: []const u8 }{
        .{ .in = &(hstem ++ [_]u8{ 139, 139, 21, 14 }), .out = &.{ 139, 139, 21, 14 } },
        // an implicit vstem before the hintmask, one mask byte for two stems
        .{ .in = &(hstem ++ [_]u8{ 149, 159, 19, 0x80, 139, 139, 21, 14 }), .out = &.{ 139, 139, 21, 14 } },
        // cntrmask as well, and a vstem and vstemhm
        .{ .in = &([_]u8{ 149, 159, 18, 149, 159, 23, 20, 0xc0, 139, 139, 21, 14 }), .out = &.{ 139, 139, 21, 14 } },
        // the width stays in front of the first operator
        .{ .in = &([_]u8{ 150, 149, 159, 1, 139, 139, 21, 14 }), .out = &.{ 150, 139, 139, 21, 14 } },
        // no hints: untouched
        .{ .in = &.{ 139, 139, 21, 149, 159, 5, 14 }, .out = &.{ 139, 139, 21, 149, 159, 5, 14 } },
    };
    for (cases) |case| {
        var t: TestFont = .{};
        defer t.deinit();
        const kept = try subsetGlyph(&t, .{}, case.in, &.{}, &.{});
        defer gpa.free(kept);
        try testing.expectEqualSlices(u8, case.in, kept);
        var u: TestFont = .{};
        defer u.deinit();
        const dropped = try subsetGlyph(&u, .{ .hinting = false }, case.in, &.{}, &.{});
        defer gpa.free(dropped);
        try testing.expectEqualSlices(u8, case.out, dropped);
    }
}

test "hinting off drops calls that stand next to each other" {
    const gpa = testing.allocator;
    // the width, a stem, two calls of a subroutine that only hints, a mask
    const glyph = [_]u8{ 150, 149, 159, 1, 32, 10, 32, 10, 19, 0x80, 139, 139, 21, 14 };
    for ([_]bool{ false, true }) |desubroutinize| {
        var t: TestFont = .{};
        defer t.deinit();
        const out = try subsetGlyph(&t, .{ .hinting = false, .desubroutinize = desubroutinize }, &glyph, &.{&.{ 149, 159, 1, 11 }}, &.{});
        defer gpa.free(out);
        try testing.expectEqualSlices(u8, &.{ 150, 139, 139, 21, 14 }, out);
    }
}

test "desubroutinize inlines local and global calls with their bias" {
    const gpa = testing.allocator;
    // 0 0 rmoveto, local 0 (-107), global 0 (-107), endchar
    const glyph = [_]u8{ 139, 139, 21, 32, 10, 32, 29, 14 };
    var t: TestFont = .{};
    defer t.deinit();
    const out = try subsetGlyph(&t, .{ .desubroutinize = true }, &glyph, &.{&.{ 149, 159, 5, 11 }}, &.{&.{ 149, 159, 5, 11 }});
    defer gpa.free(out);
    try testing.expectEqualSlices(u8, &.{ 139, 139, 21, 149, 159, 5, 149, 159, 5, 14 }, out);
    var u: TestFont = .{};
    defer u.deinit();
    // both: hints inside a subroutine go too
    const hinted = [_]u8{ 32, 10, 139, 139, 21, 14 };
    const dehinted = try subsetGlyph(&u, .{ .hinting = false, .desubroutinize = true }, &hinted, &.{&.{ 149, 159, 1, 11 }}, &.{});
    defer gpa.free(dehinted);
    try testing.expectEqualSlices(u8, &.{ 139, 139, 21, 14 }, dehinted);
    // a number that is not a literal is refused
    var v: TestFont = .{};
    defer v.deinit();
    try testing.expectError(error.Malformed, subsetGlyph(&v, .{ .desubroutinize = true }, &.{ 32, 139, 12, 10, 10, 14 }, &.{&.{11}}, &.{}));
}

test "hinting off drops the Private DICT's hint values only" {
    const gpa = testing.allocator;
    // #5176 table 23: BlueValues to FamilyOtherBlues, StdHW, StdVW, BlueScale to
    // StemSnapV, ForceBold, LanguageGroup, ExpansionFactor
    const hint_keys = [_][]const u8{ &.{ 139, 6 }, &.{ 139, 7 }, &.{ 139, 8 }, &.{ 139, 9 }, &.{ 139, 10 }, &.{ 139, 11 }, &.{ 139, 12, 9 }, &.{ 139, 12, 10 }, &.{ 139, 12, 11 }, &.{ 139, 12, 12 }, &.{ 139, 12, 13 }, &.{ 139, 12, 14 }, &.{ 139, 12, 17 }, &.{ 139, 12, 18 } };
    // initialRandomSeed, defaultWidthX, nominalWidthX
    const keep = [_]u8{ 139, 12, 19, 139, 20, 139, 21 };
    var extra: std.ArrayList(u8) = .empty;
    defer extra.deinit(gpa);
    for (hint_keys) |k| try extra.appendSlice(gpa, k);
    try extra.appendSlice(gpa, &keep);
    for ([_]bool{ true, false }) |hinting| {
        var t: TestFont = .{ .extra = extra.items };
        defer t.deinit();
        try t.init(&.{&.{ 139, 139, 21, 14 }}, &.{}, &.{});
        const font = try subset(gpa, &t.cff, &.{0}, .{ .hinting = hinting });
        defer gpa.free(font);
        try testing.expect(std.mem.find(u8, font, &keep) != null);
        for (hint_keys) |k| try testing.expectEqual(hinting, std.mem.find(u8, font, k) != null);
    }
}

// ── dehinting and desubroutinizing against fontTools ────────────────────────

const Crafted = struct {
    name: []const u8,
    glyphs: []const []const u8,
    locals: []const []const u8 = &.{},
    globals: []const []const u8 = &.{},
    /// defaultWidthX and nominalWidthX of the Private DICT.
    default: i32 = 0,
    nominal: i32 = 0,
    /// The charstrings with hinting off; desubroutinized; both.
    off: []const []const u8,
    off_locals: []const []const u8 = &.{},
    off_globals: []const []const u8 = &.{},
    flat: []const []const u8,
    both: []const []const u8,
};

/// What fontTools 4.61.1 writes for the same charstrings: `remove_hints`
/// (without removing unused subroutines) and `desubroutinize`.
const crafted = [_]Crafted{
    .{ .name = "hstem", .glyphs = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "vstem", .glyphs = &.{&.{ 149, 159, 3, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 3, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "hstemhm", .glyphs = &.{&.{ 149, 159, 18, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "vstemhm", .glyphs = &.{&.{ 149, 159, 23, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 23, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "only hints then endchar", .glyphs = &.{&.{ 149, 159, 1, 14 }}, .off = &.{&.{14}}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 14 }}, .both = &.{&.{14}} },
    .{ .name = "hints and nothing after", .glyphs = &.{&.{ 149, 159, 1 }}, .off = &.{&.{14}}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1 }}, .both = &.{&.{14}} },
    .{ .name = "width with a stem", .glyphs = &.{&.{ 189, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 189, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "width equal to the default is dropped", .glyphs = &.{&.{ 89, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .default = 50, .nominal = 100, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 89, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "no width, default is not zero", .glyphs = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "width before rmoveto only, a stem never", .glyphs = &.{&.{ 146, 139, 139, 21, 140, 141, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 146, 139, 139, 21, 140, 141, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 146, 139, 139, 21, 140, 141, 5, 14 }}, .both = &.{&.{ 146, 139, 139, 21, 140, 141, 5, 14 }} },
    .{ .name = "width before hintmask", .glyphs = &.{&.{ 189, 149, 159, 19, 128, 139, 139, 21, 144, 145, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 189, 149, 159, 19, 128, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "width in front of endchar", .glyphs = &.{&.{ 189, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 189, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 189, 14 }}, .both = &.{&.{ 189, 14 }} },
    .{ .name = "two stems take no width", .glyphs = &.{&.{ 149, 159, 169, 179, 1, 139, 139, 21, 144, 145, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 169, 179, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "vstem implied by a hintmask", .glyphs = &.{&.{ 149, 159, 1, 169, 179, 19, 192, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 169, 179, 19, 192, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "hintmask first", .glyphs = &.{&.{ 19, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 19, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "cntrmask", .glyphs = &.{&.{ 149, 159, 18, 169, 179, 23, 20, 192, 19, 128, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 169, 179, 23, 20, 192, 19, 128, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "eight stems, one mask byte", .glyphs = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 19, 255, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 19, 255, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "nine stems, two mask bytes", .glyphs = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 19, 255, 128, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 19, 255, 128, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "hintmask between paths", .glyphs = &.{&.{ 149, 159, 18, 19, 128, 139, 139, 21, 19, 128, 144, 145, 5, 20, 128, 140, 141, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 140, 141, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 19, 128, 139, 139, 21, 19, 128, 144, 145, 5, 20, 128, 140, 141, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 140, 141, 5, 14 }} },
    .{ .name = "numbers, then a hintmask after a path", .glyphs = &.{&.{ 149, 159, 18, 139, 139, 21, 140, 141, 142, 143, 19, 128, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 140, 141, 142, 143, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 139, 139, 21, 140, 141, 142, 143, 19, 128, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 140, 141, 142, 143, 144, 145, 5, 14 }} },
    .{ .name = "hints after hints", .glyphs = &.{&.{ 149, 159, 1, 169, 179, 3, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 169, 179, 3, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "hmoveto ends the width", .glyphs = &.{&.{ 149, 159, 1, 142, 22, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 142, 22, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 142, 22, 14 }}, .both = &.{&.{ 142, 22, 14 }} },
    .{ .name = "hmoveto with a width", .glyphs = &.{&.{ 146, 142, 22, 149, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 146, 142, 22, 149, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 146, 142, 22, 149, 5, 14 }}, .both = &.{&.{ 146, 142, 22, 149, 5, 14 }} },
    .{ .name = "vmoveto with a width", .glyphs = &.{&.{ 146, 142, 4, 149, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 146, 142, 4, 149, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 146, 142, 4, 149, 5, 14 }}, .both = &.{&.{ 146, 142, 4, 149, 5, 14 }} },
    .{ .name = "vmoveto without", .glyphs = &.{&.{ 142, 4, 140, 141, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 142, 4, 140, 141, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 142, 4, 140, 141, 5, 14 }}, .both = &.{&.{ 142, 4, 140, 141, 5, 14 }} },
    .{ .name = "every path operator", .glyphs = &.{&.{ 149, 159, 1, 139, 139, 21, 140, 141, 5, 142, 6, 143, 7, 140, 141, 142, 143, 144, 145, 8, 140, 141, 142, 143, 144, 145, 140, 141, 24, 140, 141, 140, 141, 142, 143, 144, 145, 25, 140, 141, 142, 143, 26, 140, 141, 142, 143, 27, 140, 141, 142, 143, 30, 140, 141, 142, 143, 31, 12, 0, 140, 141, 142, 143, 144, 145, 146, 12, 34, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 12, 35, 140, 141, 142, 143, 144, 145, 146, 147, 148, 12, 36, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 12, 37, 14 }}, .off = &.{&.{ 139, 139, 21, 140, 141, 5, 142, 6, 143, 7, 140, 141, 142, 143, 144, 145, 8, 140, 141, 142, 143, 144, 145, 140, 141, 24, 140, 141, 140, 141, 142, 143, 144, 145, 25, 140, 141, 142, 143, 26, 140, 141, 142, 143, 27, 140, 141, 142, 143, 30, 140, 141, 142, 143, 31, 12, 0, 140, 141, 142, 143, 144, 145, 146, 12, 34, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 12, 35, 140, 141, 142, 143, 144, 145, 146, 147, 148, 12, 36, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 12, 37, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 140, 141, 5, 142, 6, 143, 7, 140, 141, 142, 143, 144, 145, 8, 140, 141, 142, 143, 144, 145, 140, 141, 24, 140, 141, 140, 141, 142, 143, 144, 145, 25, 140, 141, 142, 143, 26, 140, 141, 142, 143, 27, 140, 141, 142, 143, 30, 140, 141, 142, 143, 31, 12, 0, 140, 141, 142, 143, 144, 145, 146, 12, 34, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 12, 35, 140, 141, 142, 143, 144, 145, 146, 147, 148, 12, 36, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 12, 37, 14 }}, .both = &.{&.{ 139, 139, 21, 140, 141, 5, 142, 6, 143, 7, 140, 141, 142, 143, 144, 145, 8, 140, 141, 142, 143, 144, 145, 140, 141, 24, 140, 141, 140, 141, 142, 143, 144, 145, 25, 140, 141, 142, 143, 26, 140, 141, 142, 143, 27, 140, 141, 142, 143, 30, 140, 141, 142, 143, 31, 12, 0, 140, 141, 142, 143, 144, 145, 146, 12, 34, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 12, 35, 140, 141, 142, 143, 144, 145, 146, 147, 148, 12, 36, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 12, 37, 14 }} },
    .{ .name = "path operator clears the stack before a stem", .glyphs = &.{&.{ 139, 139, 21, 140, 141, 5, 149, 159, 1, 144, 145, 5, 14 }}, .off = &.{&.{ 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 139, 139, 21, 140, 141, 5, 149, 159, 1, 144, 145, 5, 14 }}, .both = &.{&.{ 144, 145, 5, 14 }} },
    .{ .name = "path first, stem never removed", .glyphs = &.{&.{ 139, 139, 21, 149, 159, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 149, 159, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 139, 139, 21, 149, 159, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 149, 159, 5, 14 }} },
    .{ .name = "subr of hints only", .glyphs = &.{&.{ 32, 10, 139, 139, 21, 144, 145, 5, 14 }}, .locals = &.{&.{ 149, 159, 1, 11 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "subr of hints only, global", .glyphs = &.{&.{ 32, 29, 139, 139, 21, 144, 145, 5, 14 }}, .globals = &.{&.{ 149, 159, 1, 11 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{&.{11}}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "hint subr called after the path", .glyphs = &.{&.{ 139, 139, 21, 32, 10, 144, 145, 5, 14 }}, .locals = &.{&.{ 149, 159, 1, 11 }}, .off = &.{&.{ 139, 139, 21, 32, 10, 144, 145, 5, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 139, 139, 21, 149, 159, 1, 144, 145, 5, 14 }}, .both = &.{&.{ 144, 145, 5, 14 }} },
    .{ .name = "hint subr called after the path, global", .glyphs = &.{&.{ 139, 139, 21, 32, 29, 144, 145, 5, 14 }}, .globals = &.{&.{ 149, 159, 1, 11 }}, .off = &.{&.{ 139, 139, 21, 32, 29, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{&.{11}}, .flat = &.{&.{ 139, 139, 21, 149, 159, 1, 144, 145, 5, 14 }}, .both = &.{&.{ 144, 145, 5, 14 }} },
    .{ .name = "subr leaves numbers behind the stem", .glyphs = &.{&.{ 32, 10, 21, 144, 145, 5, 14 }}, .locals = &.{&.{ 149, 159, 1, 139, 139, 11 }}, .off = &.{&.{ 32, 10, 21, 144, 145, 5, 14 }}, .off_locals = &.{&.{ 139, 139, 11 }}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "subr draws after the stem", .glyphs = &.{&.{ 32, 10, 144, 145, 5, 14 }}, .locals = &.{&.{ 149, 159, 1, 139, 139, 21, 11 }}, .off = &.{&.{ 32, 10, 144, 145, 5, 14 }}, .off_locals = &.{&.{ 139, 139, 21, 11 }}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "subr of numbers only before a stem", .glyphs = &.{&.{ 32, 10, 1, 139, 139, 21, 144, 145, 5, 14 }}, .locals = &.{&.{ 149, 159, 11 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{&.{ 149, 159, 11 }}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "subr of numbers, stem in the glyph, then another subr", .glyphs = &.{&.{ 32, 10, 1, 33, 10, 144, 145, 5, 14 }}, .locals = &.{ &.{ 149, 159, 11 }, &.{ 139, 139, 21, 11 } }, .off = &.{&.{ 33, 10, 144, 145, 5, 14 }}, .off_locals = &.{ &.{ 149, 159, 11 }, &.{ 139, 139, 21, 11 } }, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "empty subr", .glyphs = &.{&.{ 149, 159, 1, 32, 10, 139, 139, 21, 14 }}, .locals = &.{&.{11}}, .off = &.{&.{ 32, 10, 139, 139, 21, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
    .{ .name = "empty subr after the path", .glyphs = &.{&.{ 149, 159, 1, 139, 139, 21, 32, 10, 144, 145, 5, 14 }}, .locals = &.{&.{11}}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "two deleted calls", .glyphs = &.{&.{ 149, 159, 1, 139, 139, 21, 32, 10, 144, 145, 5, 33, 10, 14 }}, .locals = &.{ &.{ 149, 159, 1, 11 }, &.{11} }, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{ &.{11}, &.{11} }, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 149, 159, 1, 144, 145, 5, 14 }}, .both = &.{&.{ 144, 145, 5, 14 }} },
    .{ .name = "a subr calls a subr of hints", .glyphs = &.{&.{ 32, 10, 139, 139, 21, 144, 145, 5, 14 }}, .locals = &.{ &.{ 33, 10, 11 }, &.{ 149, 159, 1, 11 } }, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{ &.{11}, &.{11} }, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "a subr calls a subr of hints, after a path", .glyphs = &.{&.{ 32, 10, 144, 145, 5, 14 }}, .locals = &.{ &.{ 139, 139, 21, 33, 10, 11 }, &.{ 149, 159, 1, 11 } }, .off = &.{&.{ 32, 10, 144, 145, 5, 14 }}, .off_locals = &.{ &.{ 139, 139, 21, 33, 10, 11 }, &.{11} }, .off_globals = &.{}, .flat = &.{&.{ 139, 139, 21, 149, 159, 1, 144, 145, 5, 14 }}, .both = &.{&.{ 144, 145, 5, 14 }} },
    .{ .name = "stem, then subr that draws", .glyphs = &.{&.{ 149, 159, 1, 32, 10, 14 }}, .locals = &.{&.{ 139, 139, 21, 144, 145, 5, 11 }}, .off = &.{&.{ 32, 10, 14 }}, .off_locals = &.{&.{ 139, 139, 21, 144, 145, 5, 11 }}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "subr with a hintmask", .glyphs = &.{&.{ 149, 159, 18, 32, 10, 144, 145, 5, 14 }}, .locals = &.{&.{ 19, 128, 139, 139, 21, 11 }}, .off = &.{&.{ 32, 10, 144, 145, 5, 14 }}, .off_locals = &.{&.{ 139, 139, 21, 11 }}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 19, 128, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "subr that is a hintmask only", .glyphs = &.{&.{ 149, 159, 18, 32, 10, 139, 139, 21, 14 }}, .locals = &.{&.{ 19, 128, 11 }}, .off = &.{&.{ 139, 139, 21, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 19, 128, 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
    .{ .name = "subr with numbers before hintmask", .glyphs = &.{&.{ 32, 10, 139, 139, 21, 14 }}, .locals = &.{&.{ 149, 159, 19, 128, 11 }}, .off = &.{&.{ 139, 139, 21, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 19, 128, 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
    .{ .name = "stems in the glyph, hintmask in a subr", .glyphs = &.{&.{ 149, 159, 18, 169, 179, 32, 10, 139, 139, 21, 14 }}, .locals = &.{&.{ 19, 192, 11 }}, .off = &.{&.{ 139, 139, 21, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 169, 179, 19, 192, 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
    .{ .name = "subr ends the glyph", .glyphs = &.{&.{ 149, 159, 1, 32, 10 }}, .locals = &.{&.{ 139, 139, 21, 14 }}, .off = &.{&.{ 32, 10 }}, .off_locals = &.{&.{ 139, 139, 21, 14 }}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
    .{ .name = "subr ends the glyph before junk", .glyphs = &.{&.{ 32, 10, 140, 141, 5 }}, .locals = &.{&.{ 139, 139, 21, 14 }}, .off = &.{&.{ 32, 10, 140, 141, 5 }}, .off_locals = &.{&.{ 139, 139, 21, 14 }}, .off_globals = &.{}, .flat = &.{&.{ 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
    .{ .name = "local and global", .glyphs = &.{&.{ 32, 10, 32, 29, 14 }}, .locals = &.{&.{ 149, 159, 1, 11 }}, .globals = &.{&.{ 139, 139, 21, 144, 145, 5, 11 }}, .off = &.{&.{ 32, 29, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{&.{ 139, 139, 21, 144, 145, 5, 11 }}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "local by number one", .glyphs = &.{&.{ 33, 10, 14 }}, .locals = &.{ &.{ 140, 141, 5, 11 }, &.{ 149, 159, 1, 139, 139, 21, 11 } }, .off = &.{&.{ 33, 10, 14 }}, .off_locals = &.{ &.{ 140, 141, 5, 11 }, &.{ 139, 139, 21, 11 } }, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
    .{ .name = "width, then a subr of stems", .glyphs = &.{&.{ 189, 32, 10, 139, 139, 21, 144, 145, 5, 14 }}, .locals = &.{&.{ 149, 159, 1, 11 }}, .default = 500, .nominal = 100, .off = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 189, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "width and stem inside a subr", .glyphs = &.{&.{ 32, 10, 139, 139, 21, 144, 145, 5, 14 }}, .locals = &.{&.{ 189, 149, 159, 1, 11 }}, .default = 500, .nominal = 100, .off = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{&.{ 189, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 189, 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "shared by two glyphs", .glyphs = &.{ &.{ 32, 10, 139, 139, 21, 144, 145, 5, 14 }, &.{ 32, 10, 140, 141, 5, 14 } }, .locals = &.{&.{ 149, 159, 1, 11 }}, .off = &.{ &.{ 139, 139, 21, 144, 145, 5, 14 }, &.{ 140, 141, 5, 14 } }, .off_locals = &.{&.{11}}, .off_globals = &.{}, .flat = &.{ &.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }, &.{ 149, 159, 1, 140, 141, 5, 14 } }, .both = &.{ &.{ 139, 139, 21, 144, 145, 5, 14 }, &.{ 140, 141, 5, 14 } } },
    .{ .name = "two glyphs with widths", .glyphs = &.{ &.{ 189, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }, &.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 } }, .default = 500, .nominal = 100, .off = &.{ &.{ 189, 139, 139, 21, 144, 145, 5, 14 }, &.{ 139, 139, 21, 144, 145, 5, 14 } }, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{ &.{ 189, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }, &.{ 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 } }, .both = &.{ &.{ 189, 139, 139, 21, 144, 145, 5, 14 }, &.{ 139, 139, 21, 144, 145, 5, 14 } } },
    .{ .name = "large width", .glyphs = &.{&.{ 250, 124, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .default = 2000, .nominal = -108, .off = &.{&.{ 250, 124, 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 250, 124, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 250, 124, 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "a number of three bytes", .glyphs = &.{&.{ 28, 7, 208, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 28, 7, 208, 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 28, 7, 208, 149, 159, 1, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 28, 7, 208, 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "odd operands after the width is taken", .glyphs = &.{&.{ 149, 159, 1, 144, 145, 146, 21, 14 }}, .default = 500, .nominal = 100, .off = &.{&.{ 144, 145, 146, 21, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 1, 144, 145, 146, 21, 14 }}, .both = &.{&.{ 144, 145, 146, 21, 14 }} },
    .{ .name = "hintmask in a subr after a path", .glyphs = &.{&.{ 149, 159, 18, 32, 10, 14 }}, .locals = &.{&.{ 139, 139, 21, 19, 128, 144, 145, 5, 11 }}, .off = &.{&.{ 32, 10, 14 }}, .off_locals = &.{&.{ 139, 139, 21, 144, 145, 5, 11 }}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 139, 139, 21, 19, 128, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "nine stems counted before a path", .glyphs = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 139, 139, 21, 19, 255, 128, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 139, 139, 21, 19, 255, 128, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "numbers between two hintmasks", .glyphs = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 19, 255, 140, 141, 19, 255, 139, 139, 21, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 140, 141, 18, 19, 255, 140, 141, 19, 255, 139, 139, 21, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "two hintmasks after a path", .glyphs = &.{&.{ 149, 159, 18, 139, 139, 21, 19, 128, 19, 128, 144, 145, 5, 14 }}, .off = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }}, .off_locals = &.{}, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 139, 139, 21, 19, 128, 19, 128, 144, 145, 5, 14 }}, .both = &.{&.{ 139, 139, 21, 144, 145, 5, 14 }} },
    .{ .name = "a subr of stems then a hintmask, called", .glyphs = &.{&.{ 33, 10, 139, 139, 21, 14 }}, .locals = &.{ &.{ 149, 159, 18, 169, 179, 11 }, &.{ 32, 10, 19, 192, 11 } }, .off = &.{&.{ 139, 139, 21, 14 }}, .off_locals = &.{ &.{ 169, 179, 11 }, &.{11} }, .off_globals = &.{}, .flat = &.{&.{ 149, 159, 18, 169, 179, 19, 192, 139, 139, 21, 14 }}, .both = &.{&.{ 139, 139, 21, 14 }} },
};

/// A Private DICT integer and its operator.
fn dictWidth(v: i32, op: u8) [6]u8 {
    var b: [6]u8 = .{ 29, 0, 0, 0, 0, op };
    put(i32, &b, 1, v);
    return b;
}

fn charstring(over: *const dehint.Overrides, id: u32, src: []const u8) []const u8 {
    return over.get(id) orelse src;
}

test "crafted charstrings dehinted and desubroutinized as fontTools writes them" {
    const gpa = testing.allocator;
    for (crafted) |case| {
        errdefer std.debug.print("case: {s}\n", .{case.name});
        const widths = dictWidth(case.default, 20) ++ dictWidth(case.nominal, 21);
        var t: TestFont = .{ .extra = &widths };
        defer t.deinit();
        try t.init(case.glyphs, case.locals, case.globals);
        var order: [4]u16 = .{ 0, 1, 2, 3 };
        const all = order[0..case.glyphs.len];
        for ([_]Options{ .{ .hinting = false }, .{ .desubroutinize = true }, .{ .hinting = false, .desubroutinize = true } }, [_][]const []const u8{ case.off, case.flat, case.both }) |opts, want| {
            var over = (try dehint.run(gpa, &t.cff, all, opts)).?;
            defer over.deinit(gpa);
            for (want, case.glyphs, 0..) |w, src, i| try testing.expectEqualSlices(u8, w, charstring(&over, @intCast(i), src));
            if (opts.desubroutinize) continue;
            for (case.off_locals, case.locals, 0..) |w, src, i| try testing.expectEqualSlices(u8, w, charstring(&over, csId(.local, 0, i), src));
            for (case.off_globals, case.globals, 0..) |w, src, i| try testing.expectEqualSlices(u8, w, charstring(&over, csId(.global, 0, i), src));
        }
    }
}

test "the subset writes the dehinted glyph, global and local subroutine" {
    const gpa = testing.allocator;
    var t: TestFont = .{};
    defer t.deinit();
    // local 0: a stem, 0 0 rmoveto; global 0: a stem, 5 6 rlineto
    const local = [_]u8{ 149, 159, 1, 139, 139, 21, 11 };
    const global = [_]u8{ 149, 159, 1, 144, 145, 5, 11 };
    try t.init(&.{&.{ 149, 159, 1, 32, 10, 32, 29, 14 }}, &.{&local}, &.{&global});
    const font = try subset(gpa, &t.cff, &.{0}, .{ .hinting = false });
    defer gpa.free(font);
    const c: Cff = try .parse(font);
    try testing.expectEqualSlices(u8, &.{ 32, 10, 32, 29, 14 }, try c.charstrings.get(0));
    try testing.expectEqualSlices(u8, &.{ 139, 139, 21, 11 }, try (try c.fd(0)).subrs.get(0));
    try testing.expectEqualSlices(u8, &.{ 144, 145, 5, 11 }, try c.global.get(0));
}

test "a call behind dropped hints is renumbered where it now stands" {
    const gpa = testing.allocator;
    var t: TestFont = .{};
    defer t.deinit();
    // local 0 unused; local 1: a stem, call local 2; local 2 draws. fontTools'
    // `remove_hints` leaves the glyph calling the first of two subroutines,
    // which calls the second
    try t.init(&.{&.{ 33, 10, 14 }}, &.{ &.{11}, &.{ 149, 159, 1, 34, 10, 11 }, &.{ 139, 139, 21, 144, 145, 5, 11 } }, &.{});
    const font = try subset(gpa, &t.cff, &.{0}, .{ .hinting = false });
    defer gpa.free(font);
    const c: Cff = try .parse(font);
    const subrs = (try c.fd(0)).subrs;
    try testing.expectEqual(2, subrs.count);
    try testing.expectEqualSlices(u8, &.{ 32, 10, 14 }, try c.charstrings.get(0));
    try testing.expectEqualSlices(u8, &.{ 33, 10, 11 }, try subrs.get(0));
    try testing.expectEqualSlices(u8, &.{ 139, 139, 21, 144, 145, 5, 11 }, try subrs.get(1));
}

/// Whether the charstrings are followed: false when everything is kept as it
/// is (`dehint.run` answers null).
fn followed(glyphs: []const []const u8, locals: []const []const u8, globals: []const []const u8, extra: []const u8, opts: Options) !bool {
    const gpa = testing.allocator;
    var t: TestFont = .{ .extra = extra };
    defer t.deinit();
    try t.init(glyphs, locals, globals);
    var order: [8]u16 = .{ 0, 1, 2, 3, 4, 5, 6, 7 };
    var over = (try dehint.run(gpa, &t.cff, order[0..glyphs.len], opts)) orelse return false;
    over.deinit(gpa);
    return true;
}

const no_hints: Options = .{ .hinting = false };
const inlined: Options = .{ .desubroutinize = true };

fn expectRefused(glyph: []const u8, locals: []const []const u8) !void {
    try testing.expectError(error.Malformed, followed(&.{glyph}, locals, &.{}, &.{}, no_hints));
}

test "arithmetic keeps the hints, reserved operators are refused" {
    // Type 2 (#5177) appendix A: and or not abs add sub div neg eq drop put get
    // ifelse random mul sqrt dup exch index roll
    for ([_]u8{ 3, 4, 5, 9, 10, 11, 12, 14, 15, 18, 20, 21, 22, 23, 24, 26, 27, 28, 29, 30 }) |op| {
        const glyph = [_]u8{ 139, 139, 12, op, 14 };
        try testing.expect(!try followed(&.{&glyph}, &.{}, &.{}, &.{}, no_hints));
        try testing.expectError(error.Malformed, followed(&.{&glyph}, &.{}, &.{}, &.{}, inlined));
    }
    for ([_]u8{ 0, 2, 9, 13, 15, 16, 17 }) |op| try expectRefused(&.{ 139, op, 14 }, &.{});
    try expectRefused(&.{ 139, 12, 1, 14 }, &.{});
    // the escape's second byte is missing
    try expectRefused(&.{ 139, 139, 21, 12 }, &.{});
}

test "every path operator clears the argument stack; the stack holds 48" {
    const forty: [40]u8 = @splat(139);
    for ([_][]const u8{ &.{5}, &.{6}, &.{7}, &.{8}, &.{24}, &.{25}, &.{26}, &.{27}, &.{30}, &.{31}, &.{ 12, 0 }, &.{ 12, 34 }, &.{ 12, 35 }, &.{ 12, 36 }, &.{ 12, 37 } }) |op| {
        var glyph: std.ArrayList(u8) = .empty;
        defer glyph.deinit(testing.allocator);
        for (0..2) |_| {
            try glyph.appendSlice(testing.allocator, &forty);
            try glyph.appendSlice(testing.allocator, op);
        }
        try glyph.append(testing.allocator, 14);
        try testing.expect(try followed(&.{glyph.items}, &.{}, &.{}, &.{}, no_hints));
    }
    const full: [48]u8 = @splat(139);
    try testing.expect(try followed(&.{&(full ++ [_]u8{ 5, 14 })}, &.{}, &.{}, &.{}, no_hints));
    try expectRefused(&(full ++ [_]u8{ 139, 5, 14 }), &.{});
}

test "calls, masks and widths that cannot be followed" {
    const sub = [_]u8{11};
    // no number, a fraction, one before the first, one past the last
    try expectRefused(&.{ 10, 14 }, &.{&sub});
    try expectRefused(&.{ 255, 0, 0, 0, 1, 10, 14 }, &.{&sub});
    try expectRefused(&.{ 251, 0, 10, 14 }, &.{&sub}); // -108
    try expectRefused(&.{ 33, 10, 14 }, &.{&sub});
    try testing.expect(try followed(&.{&.{ 32, 10, 14 }}, &.{&sub}, &.{}, &.{}, no_hints));
    // one mask byte for one stem: there, and cut off; two for nine stems, one there
    try testing.expect(try followed(&.{&.{ 149, 159, 1, 19, 0x80 }}, &.{}, &.{}, &.{}, no_hints));
    try expectRefused(&.{ 149, 159, 1, 19 }, &.{});
    try expectRefused(&(@as([18]u8, @splat(139)) ++ [_]u8{ 1, 19, 0x80 }), &.{});
    // hmoveto takes an operand; rmoveto with none is read
    try expectRefused(&.{ 22, 14 }, &.{});
    try testing.expect(try followed(&.{&.{ 21, 14 }}, &.{}, &.{}, &.{}, no_hints));
    // a width with a fraction, before a stem and before endchar
    for ([_][]const u8{ &.{ 255, 0, 1, 0x80, 0, 149, 159, 1, 14 }, &.{ 255, 0, 1, 0x80, 0, 14 } }) |g| {
        try testing.expect(!try followed(&.{g}, &.{}, &.{}, &.{}, no_hints));
    }
    // defaultWidthX with two operands
    const two = [_]u8{ 139, 139, 20 };
    try testing.expect(!try followed(&.{&.{ 149, 159, 1, 14 }}, &.{}, &.{}, &two, no_hints));
}

test "a subroutine number is a whole number, written in the charstring that calls" {
    const sub = [_]u8{11};
    // 108 subroutines: a number read as 0 would name the last one
    var locals: [108][]const u8 = @splat(&sub);
    try testing.expect(try followed(&.{&.{ 139, 10, 14 }}, &locals, &.{}, &.{}, no_hints));
    try expectRefused(&.{ 255, 0, 0, 0, 1, 10, 14 }, &locals);
    // local 0: `return`, call local 1 (empty), then call the subroutine whose
    // number the glyph pushed: what stands before that call when inlined is the
    // `return`, not a number. The glyph runs local 107 first.
    const by_caller = [_]u8{ 11, 33, 10, 10, 11 };
    locals[0] = &by_caller;
    const glyph = [_]u8{ 139, 10, 34, 32, 10, 14 };
    try testing.expect(try followed(&.{&glyph}, &locals, &.{}, &.{}, no_hints));
    try testing.expectError(error.Malformed, followed(&.{&glyph}, &locals, &.{}, &.{}, inlined));
}

test "a stem before a call that has no number of its own is refused" {
    // local 0 calls what its caller pushed, local 1: a stem and numbers behind
    // it, so the hints would end two tokens before the call, and there are none
    const by_caller = [_]u8{ 10, 11 };
    const stem = [_]u8{ 149, 159, 1, 139, 139, 11 };
    try expectRefused(&.{ 33, 32, 10, 14 }, &.{ &by_caller, &stem });
}

test "an empty charstring stays empty, dehinted and inlined" {
    try testing.expect(try followed(&.{""}, &.{}, &.{}, &.{}, .{ .hinting = false, .desubroutinize = true }));
}

test "a subroutine that reads differently from two places keeps the hints" {
    // local 0: a hintmask and its byte, then a number with one stem before (one
    // mask byte) but the second mask byte with nine
    const masked = [_]u8{ 19, 0x80, 0x8b, 11 };
    const one = [_]u8{ 139, 149, 1, 32, 10, 14 };
    const nine = @as([18]u8, @splat(139)) ++ [_]u8{ 1, 32, 10, 14 };
    try testing.expect(try followed(&.{ &one, &one }, &.{&masked}, &.{}, &.{}, no_hints));
    try testing.expect(!try followed(&.{ &one, &nine }, &.{&masked}, &.{}, &.{}, no_hints));
    try testing.expectError(error.Malformed, followed(&.{ &one, &nine }, &.{&masked}, &.{}, &.{}, inlined));
    // local 0 calls the subroutine whose number its caller pushed: local 1 has a
    // stem, local 2 draws
    const by_caller = [_]u8{ 10, 11 };
    const stem = [_]u8{ 149, 159, 1, 11 };
    const draw = [_]u8{ 139, 139, 21, 11 };
    const a = [_]u8{ 33, 32, 10, 14 }; // local 1 by way of local 0
    const b = [_]u8{ 34, 32, 10, 14 }; // local 2
    try testing.expect(try followed(&.{ &a, &a }, &.{ &by_caller, &stem, &draw }, &.{}, &.{}, no_hints));
    try testing.expect(!try followed(&.{ &a, &b }, &.{ &by_caller, &stem, &draw }, &.{}, &.{}, no_hints));
    // and it cannot be inlined: the call has no number in its own charstring
    try testing.expectError(error.Malformed, followed(&.{&a}, &.{ &by_caller, &stem, &draw }, &.{}, &.{}, inlined));
    const after_call = [_]u8{ 33, 10, 10, 11 }; // call local 1, then call again
    const empty = [_]u8{11};
    try testing.expectError(error.Malformed, followed(&.{&.{ 34, 32, 10, 14 }}, &.{ &after_call, &empty, &draw }, &.{}, &.{}, inlined));
    // a hint behind a call that would be deleted (fontTools asserts)
    const late = [_]u8{ 149, 159, 1, 139, 139, 21, 32, 10, 149, 159, 3, 139, 139, 21, 14 };
    try testing.expect(!try followed(&.{&late}, &.{&empty}, &.{}, &.{}, no_hints));
}

test "ten subroutines deep, not eleven; 65 536 tokens a glyph, not one more" {
    const gpa = testing.allocator;
    var bodies: [11][3]u8 = undefined;
    var locals: [11][]const u8 = undefined;
    for ([_]usize{ 10, 11 }, [_]bool{ true, false }) |n, ok| {
        for (bodies[0..n], locals[0..n], 0..) |*b, *l, i| {
            b.* = .{ @intCast(32 + i + 1), 10, 11 };
            l.* = b;
        }
        locals[n - 1] = &.{11};
        for ([_]Options{ no_hints, inlined }) |opts| {
            const got = followed(&.{&.{ 32, 10, 14 }}, locals[0..n], &.{}, &.{}, opts);
            if (ok) try testing.expect(try got) else try testing.expectError(error.Malformed, got);
        }
    }
    const long = try gpa.alloc(u8, (1 << 16) + 1);
    defer gpa.free(long);
    @memset(long, 5);
    long[(1 << 16) - 1] = 14;
    try testing.expect(try followed(&.{long[0 .. 1 << 16]}, &.{}, &.{}, &.{}, no_hints));
    long[(1 << 16) - 1] = 5;
    long[1 << 16] = 14;
    try expectRefused(long, &.{});
}

/// Subroutines that call each other: level 0 is a `return`, each level above
/// calls the one below twenty times. Level 3 runs 1 + 20 * (2 + (1 + 20 * (2 +
/// (1 + 20 * 3)))) ... 25 261 tokens, a glyph that calls it 25 264.
const Fan = struct {
    subs: [4][41]u8 = undefined,
    items: [4][]const u8 = undefined,
    const tokens = 25264;

    fn init(f: *Fan) void {
        for (&f.subs, &f.items, 0..) |*s, *item, k| {
            if (k == 0) {
                s[0] = 11;
                item.* = s[0..1];
                continue;
            }
            for (0..20) |j| s[j * 2 ..][0..2].* = .{ @intCast(139 - 107 + k - 1), 10 };
            s[40] = 11;
            item.* = s;
        }
    }

    const glyph = [_]u8{ 139 - 107 + 3, 10, 14 };
};

test "all glyphs together run 2^24 tokens and 64 a byte of the table, not more" {
    try testing.expectEqual(1 << 24, opsBudget(0));
    try testing.expectEqual((1 << 24) + 64 * 1000, opsBudget(1000));
    var fan: Fan = .{};
    fan.init();
    var glyphs: [700][]const u8 = @splat(&Fan.glyph);
    var order: [700]u16 = undefined;
    for (&order, 0..) |*o, i| o.* = @intCast(i);
    // the most glyphs the budget pays for, by the table's size
    var most: usize = 600;
    while (most < glyphs.len - 1) : (most += 1) {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(glyphs[0 .. most + 1], &fan.items, &.{});
        if ((most + 1) * Fan.tokens > opsBudget(t.cff.data.len)) break;
    }
    try testing.expect(most > 600 and most < glyphs.len - 1);
    for ([_]usize{ most, most + 1 }, [_]bool{ true, false }) |n, ok| {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(glyphs[0..n], &fan.items, &.{});
        const got = dehint.run(testing.allocator, &t.cff, order[0..n], no_hints);
        if (ok) {
            var over = (try got).?;
            over.deinit(testing.allocator);
        } else try testing.expectError(error.Malformed, got);
    }
    // the analysis that follows: exactly the tokens there are, not one fewer
    for ([_]u64{ Fan.tokens, Fan.tokens - 1 }, [_]bool{ true, false }) |left, ok| {
        var t: TestFont = .{};
        defer t.deinit();
        try t.init(glyphs[0..1], &fan.items, &.{});
        t.analysis.ops_left = left;
        if (ok) {
            try t.run(order[0..1]);
            try testing.expectEqual(0, t.analysis.ops_left);
        } else try testing.expectError(error.Malformed, t.run(order[0..1]));
    }
}

test "the Private DICTs and subroutines of the font dicts may be 64 KiB longer than the table" {
    const gpa = testing.allocator;
    var t: TestFont = .{};
    defer t.deinit();
    const glyph = [_]u8{ 139, 139, 21, 14 };
    try t.init(&.{ &glyph, &glyph }, &.{}, &.{});
    const font = try subset(gpa, &t.cff, &.{ 0, 1 }, .{});
    defer gpa.free(font);
    // two font dicts naming one Private DICT of `p` bytes and its subroutine of
    // `s` bytes: held 2 * (p + 4 + s) in a table of the font, p, the Subrs
    // INDEX (7 + s) and the FDArray (28)
    const s = 40_000;
    const limit_p = font.len + 28 + 3 + (1 << 16) - 4 - s;
    for ([_]usize{ limit_p, limit_p + 1 }, [_]bool{ true, false }) |p, ok| {
        var extra: std.ArrayList(u8) = .empty;
        defer extra.deinit(gpa);
        // operand 0 and operator `version`, one of them three bytes long when p is odd
        const pad = p - 6;
        if (pad % 2 == 1) try extra.appendSlice(gpa, &.{ 247, 0, 0 });
        while (extra.items.len < pad) try extra.appendSlice(gpa, &.{ 139, 0 });
        var subrs_entry: [6]u8 = .{ 29, 0, 0, 0, 0, op_subrs };
        put(i32, &subrs_entry, 1, @intCast(p));
        try extra.appendSlice(gpa, &subrs_entry);
        const body = try gpa.alloc(u8, s);
        defer gpa.free(body);
        @memset(body, 11);
        try appendIndex(gpa, &extra, body, &.{s});
        const fd_at = extra.items.len;
        var fd: [11]u8 = .{ 29, 0, 0, 0, 0, 29, 0, 0, 0, 0, op_private };
        put(i32, &fd, 1, @intCast(p));
        put(i32, &fd, 6, @intCast(font.len));
        try appendIndex(gpa, &extra, &(fd ++ fd), &.{ 11, 22 });
        try testing.expectEqual(28, extra.items.len - fd_at);
        const bytes = try gpa.alloc(u8, font.len + extra.items.len);
        defer gpa.free(bytes);
        @memcpy(bytes[0..font.len], font);
        @memcpy(bytes[font.len..], extra.items);
        const e = try topEntry(font, op_fd_array);
        put(i32, bytes, offsetOf(font, e) + 1, @intCast(font.len + fd_at));
        if (ok) _ = try Cff.parse(bytes) else try testing.expectError(error.Malformed, Cff.parse(bytes));
    }
}
