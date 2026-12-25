// SPDX-License-Identifier: MIT

//! CFF charstrings without their hints, and without their subroutines: what
//! fontTools' `CFFFontSet.remove_hints` (`cffLib/transforms.py`) and
//! `desubroutinize` leave, token for token.
//!
//! The charstrings are decoded into tokens (numbers, operators, the bytes of a
//! hintmask) as fontTools decodes them, a glyph after a glyph in the subset's
//! order, a subroutine when a glyph first calls it (the hintmask bytes it holds
//! are as long as the stems before that first call say; a later call that
//! disagrees is a font fontTools refuses, and one this module leaves its hints
//! in). Then the glyphs are run as fontTools' dehinting decompiler runs them: it
//! follows the argument stack to the first width, counts the stems, and notes in
//! each charstring where its hints end (`last_hint`), whether hints may still
//! follow (`status`), which calls to subroutines that hold nothing else go,
//! and whether it has a hintmask; a charstring that has hints begins after its
//! last one, and has no hintmask, with the width put back in front when it is
//! not the default. `Private` DICT hint values go with them (`cff.zig`).
//!
//! Where the stack cannot be followed (arithmetic and storage operators), a
//! width or a subroutine number is a fraction, or the same subroutine reads
//! differently from two callers, nothing is changed: the hints stay, as before
//! (`run` answers null). Desubroutinizing such a charstring is refused.

const std = @import("std");
const builtin = @import("builtin");
const variation = @import("var.zig");
const Allocator = std.mem.Allocator;
const cff = @import("cff.zig");

/// What is asked of the charstrings.
pub const Options = struct {
    /// False: the hints go.
    hinting: bool = true,
    /// True: every subroutine call is replaced by the subroutine, and none is written.
    desubroutinize: bool = false,
};

/// Charstrings the subset writes in place of the source's, by `cff.csId`.
pub const Overrides = struct {
    map: std.AutoHashMapUnmanaged(u32, []u8) = .empty,
    /// No glyph calls a subroutine any more.
    desubroutinized: bool = false,

    pub fn deinit(o: *Overrides, gpa: Allocator) void {
        var it = o.map.valueIterator();
        while (it.next()) |v| gpa.free(v.*);
        o.map.deinit(gpa);
    }

    pub fn get(o: *const Overrides, id: u32) ?[]const u8 {
        return o.map.get(id);
    }
};

const Error = cff.SubsetError || error{Unsupported};

/// A token of a charstring.
const Tok = struct {
    kind: enum { number, op, mask },
    /// As the font writes it (a number, an operator, the bytes of a mask).
    bytes: []const u8,
    /// An operator: its byte, or `0x0c00` and the byte behind its escape.
    op: u16 = 0,
    value: i32 = 0,
    /// A number with a fraction (16.16): no integer.
    fraction: bool = false,
};

/// What fontTools notes of a charstring it has run.
const Hints = struct {
    has_hint: bool = false,
    last_hint: usize = 0,
    last_checked: usize = 0,
    /// 0: nothing is left of it without its hints; 1: perhaps more hints follow;
    /// 2: no more hints can follow.
    status: u2 = 0,
    has_hintmask: bool = false,
    /// Indices behind calls (number, `callsubr`) to subroutines that hold nothing else.
    deletions: std.ArrayList(usize) = .empty,

    fn equal(a: Hints, b: Hints) bool {
        return a.has_hint == b.has_hint and a.last_hint == b.last_hint and a.last_checked == b.last_checked and
            a.status == b.status and a.has_hintmask == b.has_hintmask and std.mem.eql(usize, a.deletions.items, b.deletions.items);
    }
};

/// A glyph or a subroutine.
const Cs = struct {
    id: u32,
    src: []const u8,
    /// Decoded up to here.
    pos: usize = 0,
    toks: std.ArrayList(Tok) = .empty,
    glyph: bool,
    fd: u8,
    hints: ?Hints = null,
    in_css: bool = false,
    /// A glyph's width: whether it was found, and the number that gave it.
    got_width: bool = false,
    width_tok: ?Tok = null,
};

const Info = struct { fd: cff.Fd, nominal: i32, default: i32 };

const Run = struct {
    stack: [cff.max_stack]Tok = undefined,
    sp: usize = 0,
    hint_count: u32 = 0,
    hint_mask_bytes: u32 = 0,
    got_width: bool = false,
    width_tok: ?Tok = null,
    ops: u32 = 0,
};

const Engine = struct {
    arena: Allocator,
    c: *const cff.Cff,
    ops_left: u64,
    map: std.AutoHashMapUnmanaged(u32, *Cs) = .empty,
    css: std.ArrayList(*Cs) = .empty,
    infos: [cff.max_fds]?Info = @splat(null),
    /// A subroutine must give the same hints to every caller, or dropping them
    /// is not safe. Not asked when the calls are inlined: the hints then go
    /// from each glyph's own copy.
    one_reading: bool = true,

    fn info(e: *Engine, f: u8) Error!Info {
        if (e.infos[f]) |i| return i;
        const fd = try e.c.fd(f);
        var out: Info = .{ .fd = fd, .nominal = 0, .default = 0 };
        var dict: cff.Dict = .{ .data = fd.private };
        while (try dict.next()) |ent| switch (ent.op) {
            20 => out.default = (ent.ints(1) catch return error.Unsupported)[0],
            21 => out.nominal = (ent.ints(1) catch return error.Unsupported)[0],
            else => {},
        };
        e.infos[f] = out;
        return out;
    }

    fn cs(e: *Engine, id: u32, src: []const u8, glyph: bool, fd: u8) Allocator.Error!*Cs {
        const got = try e.map.getOrPut(e.arena, id);
        if (!got.found_existing) {
            const x = try e.arena.create(Cs);
            x.* = .{ .id = id, .src = src, .glyph = glyph, .fd = fd };
            got.value_ptr.* = x;
        }
        return got.value_ptr.*;
    }

    /// Token `i` of the charstring, decoded now when it has not been.
    fn token(e: *Engine, x: *Cs, i: usize) Error!?Tok {
        if (i < x.toks.items.len) return x.toks.items[i];
        if (x.pos >= x.src.len) return null;
        const s = x.src[x.pos..];
        const b = s[0];
        var t: Tok = undefined;
        if (b >= 32 or b == 28) {
            const len, const v = try cff.t2Number(s);
            t = .{ .kind = .number, .bytes = s[0..len], .value = v orelse 0, .fraction = v == null };
        } else if (b == 12) {
            if (s.len < 2) return error.Malformed;
            t = .{ .kind = .op, .bytes = s[0..2], .op = 0x0c00 | @as(u16, s[1]) };
        } else t = .{ .kind = .op, .bytes = s[0..1], .op = b };
        x.pos += t.bytes.len;
        try x.toks.append(e.arena, t);
        return t;
    }

    /// The `n` bytes of a hintmask, after its operator at `i - 1`.
    fn mask(e: *Engine, x: *Cs, i: *usize, n: u32) Error!void {
        if (i.* < x.toks.items.len) {
            const m = x.toks.items[i.*];
            // decoded before by a caller that counted other stems: fontTools stops
            if (m.kind != .mask or m.bytes.len != n) return error.Unsupported;
        } else {
            if (x.src.len - x.pos < n) return error.Malformed;
            try x.toks.append(e.arena, .{ .kind = .mask, .bytes = x.src[x.pos..][0..n] });
            x.pos += n;
        }
        i.* += 1;
    }

    fn popAllWidth(r: *Run, odd: bool) Error!u32 {
        const n = r.sp;
        r.sp = 0;
        if (r.got_width) return @intCast(n);
        r.got_width = true;
        if (odd != (n % 2 == 1)) {
            if (n == 0) return error.Malformed;
            if (r.stack[0].fraction) return error.Unsupported;
            r.width_tok = r.stack[0];
            return @intCast(n - 1);
        }
        return @intCast(n);
    }

    fn countHints(r: *Run) Error!void {
        r.hint_count += (try popAllWidth(r, false)) / 2;
    }

    fn execute(e: *Engine, r: *Run, x: *Cs, f: u8, depth: u8) Error!void {
        const prev = x.hints;
        x.hints = .{};
        var i: usize = 0;
        while (try e.token(x, i)) |t| {
            i += 1;
            r.ops += 1;
            if (r.ops > cff.max_ops or e.ops_left == 0) return error.Malformed;
            e.ops_left -= 1;
            if (builtin.is_test) variation.test_work +|= 1;
            switch (t.kind) {
                .number => {
                    if (r.sp == cff.max_stack) return error.Malformed;
                    r.stack[r.sp] = t;
                    r.sp += 1;
                },
                .mask => return error.Malformed,
                .op => try e.operator(r, x, t.op, &i, f, depth),
            }
        }
        const h = &x.hints.?;
        if (h.has_hint or h.has_hintmask) x.in_css = true;
        if (h.status != 2) {
            const n = x.toks.items.len;
            var j = h.last_checked;
            while (j + 1 < n) : (j += 1) {
                if (x.toks.items[j].kind == .op) {
                    h.status = 2;
                    break;
                }
                h.status = 1;
            }
            h.last_checked = n;
        }
        if (e.one_reading) if (prev) |p| if (!p.equal(h.*)) return error.Unsupported; // fontTools asserts here
        if (x.in_css and prev == null) try e.css.append(e.arena, x);
    }

    fn operator(e: *Engine, r: *Run, x: *Cs, op: u16, i: *usize, f: u8, depth: u8) Error!void {
        const after = i.*;
        const h = &x.hints.?;
        switch (op) {
            1, 3, 18, 23 => { // hstem vstem hstemhm vstemhm
                try countHints(r);
                h.has_hint = true;
                h.last_hint = after;
                h.last_checked = after;
            },
            19, 20 => { // hintmask cntrmask
                if (r.hint_mask_bytes == 0) {
                    try countHints(r);
                    r.hint_mask_bytes = (r.hint_count + 7) / 8;
                }
                try e.mask(x, i, r.hint_mask_bytes);
                h.has_hintmask = true;
                if (h.status != 2) {
                    var j = h.last_checked;
                    const implicit_stem = while (j + 1 < after) : (j += 1) {
                        if (x.toks.items[j].kind == .op) break false;
                    } else true;
                    if (implicit_stem) {
                        h.has_hint = true;
                        h.last_hint = after + 1;
                        h.status = 0;
                    } else h.status = 2;
                }
                h.last_checked = after + 1;
            },
            21, 14 => _ = try popAllWidth(r, false), // rmoveto endchar
            22, 4 => _ = try popAllWidth(r, true), // hmoveto vmoveto
            11 => {}, // return
            10, 29 => { // callsubr callgsubr
                if (r.sp == 0) return error.Malformed;
                r.sp -= 1;
                const v = r.stack[r.sp];
                if (v.fraction) return error.Malformed;
                const local = op == 10;
                const subrs = if (local) (try e.info(f)).fd.subrs else e.c.global;
                const n = v.value + cff.bias(subrs.count);
                if (n < 0 or n >= subrs.count) return error.Malformed;
                if (depth == cff.max_depth) return error.Malformed;
                const sub = try e.cs(cff.csId(if (local) .local else .global, f, @intCast(n)), try subrs.get(@intCast(n)), false, f);
                try e.execute(r, sub, f, depth + 1);
                // the call and its subroutine
                const sh = sub.hints.?;
                if (h.status != 2) {
                    var j = h.last_checked;
                    while (j + 1 < after) : (j += 1) {
                        if (x.toks.items[j].kind == .op) {
                            h.status = 2;
                            break;
                        }
                    }
                    h.last_checked = after;
                }
                if (h.status != 2) {
                    if (sh.has_hint) {
                        h.has_hint = true;
                        if (sh.status == 0) {
                            h.last_hint = after;
                        } else {
                            if (after < 2) return error.Malformed;
                            h.last_hint = after - 2;
                        }
                    }
                } else if (sh.status == 0) try h.deletions.append(e.arena, after);
                h.status = @max(h.status, sh.status);
            },
            5, 6, 7, 8, 24, 25, 26, 27, 30, 31 => r.sp = 0, // the path
            0x0c00, 0x0c22, 0x0c23, 0x0c24, 0x0c25 => r.sp = 0, // dotsection, the flexes
            // arithmetic and storage: the stack cannot be followed
            0x0c03, 0x0c04, 0x0c05, 0x0c09, 0x0c0a, 0x0c0b, 0x0c0c, 0x0c0e, 0x0c0f, 0x0c12, 0x0c14, 0x0c15, 0x0c16, 0x0c17, 0x0c18, 0x0c1a, 0x0c1b, 0x0c1c, 0x0c1d, 0x0c1e => return error.Unsupported,
            else => return error.Malformed,
        }
    }

    /// Appends the charstring's tokens with every call replaced by what it
    /// calls (without its `return`), cut after the first `endchar`. Not kept
    /// for a next caller: a global subroutine's local calls are those of the
    /// glyph's own font dict. The tokens are no more than `execute` has run.
    fn flatten(e: *Engine, x: *Cs, f: u8, depth: u8, out: *std.ArrayList(Tok)) Error!void {
        if (depth > cff.max_depth) return error.Malformed;
        const start = out.items.len;
        for (x.toks.items) |t| {
            if (t.kind != .op or (t.op != 10 and t.op != 29)) {
                try out.append(e.arena, t);
                continue;
            }
            // a number just before it in this charstring, as fontTools asserts
            if (out.items.len == start) return error.Malformed;
            const num = out.pop().?;
            if (num.kind != .number or num.fraction) return error.Malformed;
            const local = t.op == 10;
            const subrs = if (local) (try e.info(f)).fd.subrs else e.c.global;
            const n = num.value + cff.bias(subrs.count);
            if (n < 0 or n >= subrs.count) return error.Malformed;
            const sub = e.map.get(cff.csId(if (local) .local else .global, f, @intCast(n))) orelse return error.Malformed;
            const body = out.items.len;
            try e.flatten(sub, f, depth + 1, out);
            if (out.items.len > body and out.items[out.items.len - 1].kind == .op and out.items[out.items.len - 1].op == 11) _ = out.pop();
        }
        for (out.items[start..], start..) |t, k| if (t.kind == .op and t.op == 14) {
            out.shrinkRetainingCapacity(k + 1);
            break;
        };
    }

    /// `_cs_drop_hints`: the program of a charstring without its hints.
    fn drop(e: *Engine, x: *Cs) Error![]const Tok {
        const h = x.hints.?;
        var p: std.ArrayList(Tok) = .empty;
        // each deletion takes the two tokens before its index, the last first.
        // Removed one at a time that is their number times the tokens: the list
        // is built from its end instead, `tail` holding the part behind `cursor`
        // back to front.
        var tail: std.ArrayList(Tok) = .empty;
        var cursor = x.toks.items.len;
        var k = h.deletions.items.len;
        while (k > 0) {
            k -= 1;
            const idx = h.deletions.items[k];
            if (idx < 2 or idx > cursor + tail.items.len) return error.Unsupported;
            while (cursor > idx) {
                cursor -= 1;
                try tail.append(e.arena, x.toks.items[cursor]);
            }
            const behind = idx -| cursor;
            tail.shrinkRetainingCapacity(tail.items.len - behind);
            cursor -= 2 - behind;
        }
        try p.ensureTotalCapacity(e.arena, cursor + tail.items.len);
        p.appendSliceAssumeCapacity(x.toks.items[0..cursor]);
        var t = tail.items.len;
        while (t > 0) {
            t -= 1;
            p.appendAssumeCapacity(tail.items[t]);
        }
        if (h.has_hint) {
            if (h.deletions.items.len > 0 and h.last_hint > h.deletions.items[0]) return error.Unsupported;
            if (h.last_hint > p.items.len) return error.Unsupported;
            try p.replaceRange(e.arena, 0, h.last_hint, &.{});
            if (p.items.len == 0) try p.append(e.arena, .{ .kind = .op, .bytes = &.{14}, .op = 14 });
            if (x.glyph) {
                // the width, put back when it is not the default
                const inf = try e.info(x.fd);
                var width: i64 = 0;
                if (x.got_width) width = if (x.width_tok) |w| @as(i64, inf.nominal) + w.value else inf.default;
                if (width != inf.default) {
                    const v = width - inf.nominal;
                    if (v < -32768 or v > 32767) return error.Unsupported;
                    var b: std.ArrayList(u8) = .empty;
                    try cff.putT2Int(e.arena, &b, @intCast(v));
                    try p.insert(e.arena, 0, .{ .kind = .number, .bytes = b.items, .value = @intCast(v) });
                }
            }
        }
        if (h.has_hintmask) {
            // in one pass: each hintmask goes with the bytes behind it
            var i: usize = 0;
            var kept: usize = 0;
            while (i < p.items.len) {
                if (p.items[i].kind == .op and (p.items[i].op == 19 or p.items[i].op == 20)) {
                    if (i + 1 >= p.items.len) return error.Unsupported;
                    i += 2;
                    continue;
                }
                p.items[kept] = p.items[i];
                kept += 1;
                i += 1;
            }
            p.shrinkRetainingCapacity(kept);
        }
        if (p.items.len == 0) return error.Unsupported;
        return p.items;
    }
};

fn emit(gpa: Allocator, toks: []const Tok) Allocator.Error![]u8 {
    var n: usize = 0;
    for (toks) |t| n += t.bytes.len;
    const out = try gpa.alloc(u8, n);
    var at: usize = 0;
    for (toks) |t| {
        @memcpy(out[at..][0..t.bytes.len], t.bytes);
        at += t.bytes.len;
    }
    return out;
}

/// The charstrings of the glyphs `order` (old ids) and of the subroutines they
/// call that change, with `opts` applied; null when nothing is to change or
/// the font cannot be followed (the doc above). The caller frees them.
pub fn run(gpa: Allocator, c: *const cff.Cff, order: []const u16, opts: Options) cff.SubsetError!?Overrides {
    if (opts.hinting and !opts.desubroutinize) return null;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    return runIn(gpa, arena_state.allocator(), c, order, opts) catch |err| switch (err) {
        error.Unsupported => if (opts.desubroutinize) error.Malformed else null,
        else => |e| e,
    };
}

fn runIn(gpa: Allocator, arena: Allocator, c: *const cff.Cff, order: []const u16, opts: Options) Error!?Overrides {
    var e: Engine = .{ .arena = arena, .c = c, .ops_left = cff.opsBudget(c.data.len), .one_reading = !opts.desubroutinize };
    const glyphs = try arena.alloc(*Cs, order.len);
    for (order, glyphs, 0..) |old, *g, new| {
        const f = c.fdOf(old);
        g.* = try e.cs(@intCast(new), try c.charstrings.get(old), true, f);
        var r: Run = .{};
        try e.execute(&r, g.*, f, 0);
        g.*.got_width = r.got_width;
        g.*.width_tok = r.width_tok;
    }
    var out: Overrides = .{ .desubroutinized = opts.desubroutinize };
    errdefer out.deinit(gpa);
    if (opts.desubroutinize) {
        // the glyphs flat, then (hints off) run again as glyphs of their own
        var flat: Engine = .{ .arena = arena, .c = c, .ops_left = e.ops_left, .infos = e.infos };
        const all = try arena.alloc(*Cs, order.len);
        for (order, glyphs, all, 0..) |old, g, *slot, new| {
            const f = c.fdOf(old);
            const x = try flat.cs(@intCast(new), &.{}, true, f);
            try e.flatten(g, f, 0, &x.toks);
            slot.* = x;
            if (!opts.hinting) {
                var r: Run = .{};
                try flat.execute(&r, x, f, 0);
                x.got_width = r.got_width;
                x.width_tok = r.width_tok;
            }
        }
        for (all) |x| {
            const toks = if (opts.hinting or !x.in_css) x.toks.items else try flat.drop(x);
            try out.map.put(gpa, x.id, try emit(gpa, toks));
        }
        return out;
    }
    for (e.css.items) |x| try out.map.put(gpa, x.id, try emit(gpa, try e.drop(x)));
    return out;
}
