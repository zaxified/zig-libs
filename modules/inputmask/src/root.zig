// SPDX-License-Identifier: MIT

//! inputmask — pattern input masks in Microsoft Access `InputMask` syntax
//! (`(000) 000-0000`, `>L0L 0L0`, `\+420 000 000 000;0;_`) for a one-line
//! field typed in overtype mode: a position per mask character, literals in
//! place, each position taking only what its character allows.
//!
//! `Mask.parse` reads the three `;` sections (the mask, whether literals are
//! stored with the value, the placeholder). `Field` is the editing state a
//! UI keeps for one field: `typeCp` fills the position under the caret and
//! moves on (a literal typed where one comes skips to it), `backspace`
//! empties the position before the caret, `delete` the one under it;
//! `display` writes what the field shows, `value` what is stored: nothing
//! for an empty field, `incomplete` while a required position is empty
//! (Access does not write the record then), else the text with or without
//! the literals. `load` reads a stored value of either form back.
//!
//! The module draws nothing and has no notion of a caret's pixels: the
//! caret is a position (`caret`, an index into the mask's items, which is
//! also the code point column of `display`).

const std = @import("std");
const unitext = @import("unitext");

pub const meta = .{
    .doc = "Pattern input masks in Microsoft Access InputMask syntax ((000) 000-0000, >L0L 0L0, quoted and escaped literals, the stored-literals and placeholder sections) and the overtype editing state of a one-line field: typing per position with literals skipped, Backspace/Delete, required vs optional positions, the stored value with or without literals and read back; Access InputMask as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "Microsoft Access TextBox.InputMask (behaviour); DevExpress MaskType.Simple, .NET MaskedTextBox (same mask characters)",
    .deps = .{"unitext"},
};

/// The most items (positions and literals) a mask may have.
pub const max_items = 64;
/// Bytes enough for any `display` or `value` of a mask (4 per item).
pub const max_bytes = max_items * 4;

pub const Error = error{
    /// The mask section is empty.
    EmptyMask,
    /// More than `max_items` items.
    TooLong,
    /// A `"` without its closing `"`.
    UnterminatedQuote,
    /// A `\` with nothing after it.
    TrailingBackslash,
    /// The second section is not `0`, `1` or empty.
    BadLiteralSection,
    /// The third section is more than one character, or `""` (a blank is `" "`).
    BadPlaceholder,
    /// More than three sections.
    TooManySections,
    /// `Password`: a password field is a UI's own (shows `*`), not a mask.
    PasswordMask,
    /// A mask with no position to type into.
    NoPositions,
    InvalidUtf8,
};

/// What a position takes (Access's mask characters).
pub const Slot = enum {
    /// `0`: a digit, required.
    digit,
    /// `9`: a digit or a space, optional.
    digit_opt,
    /// `#`: a digit, a space, `+` or `-`, optional.
    digit_sign,
    /// `L`: a letter, required.
    letter,
    /// `?`: a letter, optional.
    letter_opt,
    /// `A`: a letter or a digit, required.
    alnum,
    /// `a`: a letter or a digit, optional.
    alnum_opt,
    /// `&`: any character or a space, required.
    any,
    /// `C`: any character or a space, optional.
    any_opt,

    pub fn required(s: Slot) bool {
        return switch (s) {
            .digit, .letter, .alnum, .any => true,
            else => false,
        };
    }

    /// Does the position take `cp`? A space counts for an optional
    /// position (it leaves it empty) and for `&`.
    pub fn accepts(s: Slot, cp: u21) bool {
        const digit = cp >= '0' and cp <= '9';
        const letter = unitext.isAlphaCp(cp);
        // no controls, and only what UTF-8 can hold (no surrogate half)
        const printable = cp >= 0x20 and cp != 0x7f and !(cp >= 0x80 and cp < 0xa0) and std.unicode.utf8ValidCodepoint(cp);
        return switch (s) {
            .digit => digit,
            .digit_opt => digit or cp == ' ',
            .digit_sign => digit or cp == ' ' or cp == '+' or cp == '-',
            .letter => letter,
            .letter_opt => letter or cp == ' ',
            .alnum => letter or digit,
            .alnum_opt => letter or digit or cp == ' ',
            .any, .any_opt => printable,
        };
    }

    fn of(c: u8) ?Slot {
        return switch (c) {
            '0' => .digit,
            '9' => .digit_opt,
            '#' => .digit_sign,
            'L' => .letter,
            '?' => .letter_opt,
            'A' => .alnum,
            'a' => .alnum_opt,
            '&' => .any,
            'C' => .any_opt,
            else => null,
        };
    }
};

/// `<` / `>`: what the following positions convert their letters to.
pub const Case = enum { keep, lower, upper };

pub const Item = union(enum) {
    slot: struct { kind: Slot, case: Case },
    literal: u21,
};

/// Access draws `. , : /` as the Windows regional separators; a consumer
/// passes its locale's (cs: `,` decimal, NBSP thousands, `.` date, `:`
/// time). Null keeps the character as written. `-` and `;` stay as written.
pub const Separators = struct {
    /// `.` in the mask.
    decimal: ?u21 = null,
    /// `,` in the mask.
    thousands: ?u21 = null,
    /// `/` in the mask.
    date: ?u21 = null,
    /// `:` in the mask.
    time: ?u21 = null,
};

pub const Mask = struct {
    items: [max_items]Item = undefined,
    len: u8 = 0,
    /// The second section: `0` stores the literals with the value (`(206)
    /// 555-0248`), `1` or none only what was typed (`2065550248`).
    store_literals: bool = false,
    /// The third section: what an empty position shows (default `_`; `" "`
    /// is a space).
    placeholder: u21 = '_',
    /// `!`: `Field.load` reads a value shorter than the mask into its last
    /// positions. Microsoft describes `!` as a display direction only and
    /// says typing always fills from the left; this reading is ours.
    right_to_left: bool = false,

    /// Reads an Access input mask. An unquoted, unescaped `;` ends a
    /// section; write `\;` for the character.
    pub fn parse(text: []const u8, seps: Separators) Error!Mask {
        if (std.ascii.eqlIgnoreCase(text, "password")) return error.PasswordMask;
        var m: Mask = .{};
        var sections: [3][]const u8 = .{ "", "", "" };
        var count: usize = 0;
        {
            var start: usize = 0;
            var i: usize = 0;
            var quoted = false;
            while (i < text.len) : (i += 1) {
                const c = text[i];
                if (c == '\\' and !quoted) {
                    i += 1;
                    continue;
                }
                if (c == '"') quoted = !quoted;
                if (c == ';' and !quoted) {
                    if (count == 2) return error.TooManySections;
                    sections[count] = text[start..i];
                    count += 1;
                    start = i + 1;
                }
            }
            sections[count] = text[start..];
        }
        if (sections[0].len == 0) return error.EmptyMask;

        var case: Case = .keep;
        var it = (std.unicode.Utf8View.init(sections[0]) catch return error.InvalidUtf8).iterator();
        var quoted = false;
        while (it.nextCodepoint()) |cp| {
            if (quoted) {
                if (cp == '"') quoted = false else try m.add(.{ .literal = cp });
                continue;
            }
            switch (cp) {
                '"' => quoted = true,
                '\\' => try m.add(.{ .literal = it.nextCodepoint() orelse return error.TrailingBackslash }),
                '<' => case = .lower,
                '>' => case = .upper,
                '!' => m.right_to_left = true,
                '.' => try m.add(.{ .literal = seps.decimal orelse '.' }),
                ',' => try m.add(.{ .literal = seps.thousands orelse ',' }),
                '/' => try m.add(.{ .literal = seps.date orelse '/' }),
                ':' => try m.add(.{ .literal = seps.time orelse ':' }),
                else => if (cp < 0x80 and Slot.of(@intCast(cp)) != null)
                    try m.add(.{ .slot = .{ .kind = Slot.of(@intCast(cp)).?, .case = case } })
                else
                    try m.add(.{ .literal = cp }),
            }
        }
        if (quoted) return error.UnterminatedQuote;
        if (m.positions() == 0) return error.NoPositions;

        const lit = std.mem.trim(u8, sections[1], " ");
        m.store_literals = if (lit.len == 0 or std.mem.eql(u8, lit, "1")) false else if (std.mem.eql(u8, lit, "0")) true else return error.BadLiteralSection;

        if (sections[2].len > 0) {
            var ph = sections[2];
            if (ph.len >= 2 and ph[0] == '"' and ph[ph.len - 1] == '"') ph = ph[1 .. ph.len - 1];
            if (ph.len == 0) return error.BadPlaceholder; // `""`
            const n = std.unicode.utf8ByteSequenceLength(ph[0]) catch return error.InvalidUtf8;
            if (ph.len != n) return error.BadPlaceholder;
            m.placeholder = std.unicode.utf8Decode(ph) catch return error.InvalidUtf8;
        }
        return m;
    }

    fn add(m: *Mask, item: Item) Error!void {
        if (m.len == max_items) return error.TooLong;
        m.items[m.len] = item;
        m.len += 1;
    }

    pub fn slice(m: *const Mask) []const Item {
        return m.items[0..m.len];
    }

    /// How many positions there are to type into.
    pub fn positions(m: *const Mask) usize {
        var n: usize = 0;
        for (m.slice()) |it| n += @intFromBool(it == .slot);
        return n;
    }
};

/// What a field holds, for storing.
pub const Value = union(enum) {
    /// Nothing typed: store null.
    empty,
    /// A required position is empty: nothing to store yet.
    incomplete,
    text: []const u8,
};

/// The editing state of one field (overtype, as Access types into a mask).
/// A position holds one code point: text is expected composed (NFC), a
/// combining mark is refused by the letter positions.
pub const Field = struct {
    /// Must outlive the field.
    mask: *const Mask,
    /// What each item's position holds (null: empty; literals unused).
    chars: [max_items]?u21 = @splat(null),
    /// The item the next character goes to: a position, or `mask.len`
    /// (past the end).
    /// The methods keep it at most `mask.len`. A larger value set by hand
    /// indexes past the items: a panic in a safe build, undefined behaviour in
    /// ReleaseFast. The same holds for a `Mask` filled by hand instead of by
    /// `Mask.parse` (`len` over 64, unset items).
    caret: u8 = 0,

    pub fn init(mask: *const Mask) Field {
        var f: Field = .{ .mask = mask };
        f.caret = f.slotAtOrAfter(0);
        return f;
    }

    fn isSlot(f: *const Field, i: usize) bool {
        return i < f.mask.len and f.mask.items[i] == .slot;
    }

    fn slotAtOrAfter(f: *const Field, from: usize) u8 {
        var i = from;
        while (i < f.mask.len and !f.isSlot(i)) i += 1;
        return @intCast(i);
    }

    fn slotBefore(f: *const Field, from: usize) ?u8 {
        var i = from;
        while (i > 0) {
            i -= 1;
            if (f.isSlot(i)) return @intCast(i);
        }
        return null;
    }

    /// Puts `cp` into position `i` if it takes it (a space in an optional
    /// position empties it).
    fn put(f: *Field, i: usize, cp: u21) bool {
        const s = f.mask.items[i].slot;
        if (!s.kind.accepts(cp)) return false;
        f.chars[i] = if (cp == ' ' and !s.kind.required()) null else switch (s.case) {
            .keep => cp,
            .lower => unitext.toLowerCp(cp),
            .upper => unitext.toUpperCp(cp),
        };
        return true;
    }

    /// A typed character: into the position under the caret, which moves
    /// on. A literal typed where the mask has one ahead (with only filled or
    /// optional positions before it) moves past it, so `(206) 555-0248`
    /// typed in full fits `(000) 000-0000`. False when refused.
    pub fn typeCp(f: *Field, cp: u21) bool {
        if (f.isSlot(f.caret) and f.put(f.caret, cp)) {
            f.caret = f.slotAtOrAfter(f.caret + 1);
            return true;
        }
        // one of the literals the caret has just passed (`(` at the start, `)` after `(206`)
        var b: usize = f.caret;
        while (b > 0 and f.mask.items[b - 1] == .literal) : (b -= 1) {
            if (f.mask.items[b - 1].literal == cp) return true;
        }
        var i: usize = f.caret;
        while (i < f.mask.len) : (i += 1) {
            switch (f.mask.items[i]) {
                .literal => |l| if (l == cp) {
                    f.caret = f.slotAtOrAfter(i + 1);
                    return true;
                },
                .slot => |s| if (s.kind.required() and f.chars[i] == null) return false,
            }
        }
        return false;
    }

    /// Types `text` from the caret (a paste); returns how many code points
    /// were taken (refused ones are skipped). Text that is not UTF-8 types
    /// nothing.
    pub fn typeText(f: *Field, text: []const u8) usize {
        var n: usize = 0;
        var it = (std.unicode.Utf8View.init(text) catch return 0).iterator();
        while (it.nextCodepoint()) |cp| {
            if (f.typeCp(cp)) n += 1;
        }
        return n;
    }

    /// Backspace: the position before the caret is emptied and the caret
    /// goes there (Access: "replaced by a blank space").
    pub fn backspace(f: *Field) void {
        const i = f.slotBefore(f.caret) orelse return;
        f.chars[i] = null;
        f.caret = i;
    }

    /// Delete: the position under the caret is emptied.
    pub fn delete(f: *Field) void {
        if (f.isSlot(f.caret)) f.chars[f.caret] = null;
    }

    pub fn left(f: *Field) void {
        if (f.slotBefore(f.caret)) |i| f.caret = i;
    }

    pub fn right(f: *Field) void {
        if (f.caret < f.mask.len) f.caret = f.slotAtOrAfter(f.caret + 1);
    }

    pub fn home(f: *Field) void {
        f.caret = f.slotAtOrAfter(0);
    }

    /// After the last filled position (where typing would go on).
    pub fn end(f: *Field) void {
        var i: usize = f.mask.len;
        while (i > 0) {
            i -= 1;
            if (f.isSlot(i) and f.chars[i] != null) {
                f.caret = f.slotAtOrAfter(i + 1);
                return;
            }
        }
        f.home();
    }

    /// The caret to the position at or after column `col` of `display` (a
    /// click).
    pub fn moveTo(f: *Field, col: usize) void {
        f.caret = f.slotAtOrAfter(@min(col, f.mask.len));
    }

    pub fn clear(f: *Field) void {
        f.chars = @splat(null);
        f.home();
    }

    pub fn isEmpty(f: *const Field) bool {
        for (f.mask.slice(), 0..) |it, i| {
            if (it == .slot and f.chars[i] != null) return false;
        }
        return true;
    }

    /// Every required position filled.
    pub fn isComplete(f: *const Field) bool {
        for (f.mask.slice(), 0..) |it, i| switch (it) {
            .slot => |s| if (s.kind.required() and f.chars[i] == null) return false,
            .literal => {},
        };
        return true;
    }

    /// What the field shows: the literals, what was typed, the placeholder
    /// for an empty position. One code point per item: column `caret` is
    /// the caret's.
    pub fn display(f: *const Field, buf: []u8) error{NoSpaceLeft}![]const u8 {
        var w: std.Io.Writer = .fixed(buf);
        for (f.mask.slice(), 0..) |it, i| {
            const cp = switch (it) {
                .literal => |l| l,
                .slot => f.chars[i] orelse f.mask.placeholder,
            };
            w.print("{u}", .{cp}) catch return error.NoSpaceLeft;
        }
        return w.buffered();
    }

    /// What to store. With the literals (`store_literals`), an empty
    /// optional position is a space and trailing spaces are dropped
    /// (`00000-9999` → `98115-`); without them, only what was typed.
    pub fn value(f: *const Field, buf: []u8) error{NoSpaceLeft}!Value {
        if (f.isEmpty()) return .empty;
        if (!f.isComplete()) return .incomplete;
        var w: std.Io.Writer = .fixed(buf);
        // up to the last literal or typed character: the blanks of empty
        // positions after it are dropped, a space typed into `&` is not
        var keep: usize = 0;
        for (f.mask.slice(), 0..) |it, i| {
            const cp: ?u21 = switch (it) {
                .literal => |l| if (f.mask.store_literals) l else null,
                .slot => f.chars[i] orelse if (f.mask.store_literals) ' ' else null,
            };
            if (cp) |c| w.print("{u}", .{c}) catch return error.NoSpaceLeft;
            if (it == .literal or f.chars[i] != null) keep = w.end;
        }
        return .{ .text = w.buffered()[0..keep] };
    }

    /// Reads a stored value back (null: empty). A value with the literals
    /// in place is read position by position; otherwise its characters fill
    /// the positions in order (from the right with `!`), each skipping what
    /// its position refuses. The caret goes home.
    pub fn load(f: *Field, stored: ?[]const u8) void {
        f.chars = @splat(null);
        defer f.home();
        const s = stored orelse return;
        var cps: [max_items]u21 = undefined;
        var n: usize = 0;
        var it = (std.unicode.Utf8View.init(s) catch return).iterator();
        while (it.nextCodepoint()) |cp| {
            if (n == max_items) break;
            cps[n] = cp;
            n += 1;
        }
        if (f.loadPositional(cps[0..n])) return;
        f.chars = @splat(null);
        const positions = f.mask.positions();
        f.caret = f.slotAtOrAfter(0);
        if (f.mask.right_to_left and n < positions) {
            for (0..positions - n) |_| f.caret = f.slotAtOrAfter(f.caret + 1);
        }
        for (cps[0..n]) |cp| {
            // an optional position a character refuses is passed over; one
            // a required position refuses is dropped, the position kept
            while (f.isSlot(f.caret)) {
                if (f.put(f.caret, cp)) {
                    f.caret = f.slotAtOrAfter(f.caret + 1);
                    break;
                }
                if (f.mask.items[f.caret].slot.kind.required()) break;
                f.caret = f.slotAtOrAfter(f.caret + 1);
            }
        }
    }

    /// The literal form: every literal where the mask has it, every other
    /// character taken by its position (a space: empty). A shorter value
    /// leaves the rest empty (trailing spaces were dropped).
    fn loadPositional(f: *Field, cps: []const u21) bool {
        if (cps.len > f.mask.len) return false;
        var any_literal = false;
        for (cps, 0..) |cp, i| switch (f.mask.items[i]) {
            .literal => |l| {
                if (l != cp) return false;
                any_literal = true;
            },
            .slot => if (!f.put(i, cp)) return false,
        };
        // a mask of positions only reads positionally, except a typed-form value
        // under `!` (no stored literals), which goes into the last positions
        return any_literal or (f.mask.positions() == f.mask.len and (f.mask.store_literals or !f.mask.right_to_left));
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    _ = @import("fuzz_test.zig");
}

fn shows(f: *const Field, want: []const u8) !void {
    var buf: [max_bytes]u8 = undefined;
    try testing.expectEqualStrings(want, try f.display(&buf));
}

fn stores(f: *const Field, want: ?[]const u8) !void {
    var buf: [max_bytes]u8 = undefined;
    switch (try f.value(&buf)) {
        .empty => try testing.expect(want == null),
        .incomplete => return error.TestIncomplete,
        .text => |t| try testing.expectEqualStrings(want orelse return error.TestUnexpectedText, t),
    }
}

fn typed(mask: *const Mask, text: []const u8) Field {
    var f: Field = .init(mask);
    _ = f.typeText(text);
    return f;
}

test "Access's sample masks and values (TextBox.InputMask): typed, shown, stored" {
    // The samples of Microsoft's TextBox.InputMask page, typed as a user
    // would; display with the placeholder a space (the page shows values).
    const Case_ = struct { mask: []const u8, typed: []const u8, shown: []const u8, stored: []const u8 };
    for ([_]Case_{
        .{ .mask = "(000) 000-0000;0; ", .typed = "2065550248", .shown = "(206) 555-0248", .stored = "(206) 555-0248" },
        .{ .mask = "(999) 999-9999;0; ", .typed = "2065550248", .shown = "(206) 555-0248", .stored = "(206) 555-0248" },
        // optional positions skipped with spaces
        .{ .mask = "(999) 999-9999;0; ", .typed = "   5550248", .shown = "(   ) 555-0248", .stored = "(   ) 555-0248" },
        .{ .mask = "(000) AAA-AAAA;0; ", .typed = "206555TELE", .shown = "(206) 555-TELE", .stored = "(206) 555-TELE" },
        .{ .mask = "#999;; ", .typed = "-20", .shown = "-20 ", .stored = "-20" },
        .{ .mask = "#999;; ", .typed = "2000", .shown = "2000", .stored = "2000" },
        .{ .mask = ">L????L?000L0;; ", .typed = "greengr339m3", .shown = "GREENGR339M3", .stored = "GREENGR339M3" },
        // (the page's `MAY R 452B7` has its doubled space collapsed by HTML)
        .{ .mask = ">L????L?000L0;0; ", .typed = "may  r 452b7", .shown = "MAY  R 452B7", .stored = "MAY  R 452B7" },
        .{ .mask = ">L0L 0L0;0; ", .typed = "t2f8m4", .shown = "T2F 8M4", .stored = "T2F 8M4" },
        .{ .mask = "00000-9999;0; ", .typed = "98115", .shown = "98115-    ", .stored = "98115-" },
        .{ .mask = "00000-9999;0; ", .typed = "981153007", .shown = "98115-3007", .stored = "98115-3007" },
        .{ .mask = ">L<??????????????;; ", .typed = "mARIA", .shown = "Maria          ", .stored = "Maria" },
        .{ .mask = ">L<??????????????;; ", .typed = "brendan", .shown = "Brendan        ", .stored = "Brendan" },
        .{ .mask = "SSN 000-00-0000;0; ", .typed = "555555555", .shown = "SSN 555-55-5555", .stored = "SSN 555-55-5555" },
        .{ .mask = ">LL00000-0000;0; ", .typed = "db513920493", .shown = "DB51392-0493", .stored = "DB51392-0493" },
    }) |c| {
        const m = try Mask.parse(c.mask, .{});
        const f = typed(&m, c.typed);
        try shows(&f, c.shown);
        try stores(&f, c.stored);
    }
}

test "the literals typed too are skipped over; without the second section only what was typed is stored" {
    const m = try Mask.parse("(000) 000-0000", .{});
    try testing.expect(!m.store_literals);
    try testing.expectEqual(@as(u21, '_'), m.placeholder);
    var f = typed(&m, "(206) 555-0248");
    try shows(&f, "(206) 555-0248");
    try stores(&f, "2065550248");
    // the literal the caret is already past is taken too (no refusal)
    f = .init(&m);
    try testing.expect(f.typeCp('('));
    try testing.expectEqual(@as(u8, 1), f.caret);
    // every literal of a run the caret has passed, in any order; the caret stays
    f = typed(&m, "(206");
    try testing.expectEqual(@as(u8, 6), f.caret);
    try testing.expect(f.typeCp(')') and f.typeCp(' ') and f.typeCp(')'));
    try testing.expectEqual(@as(u8, 6), f.caret);
    try testing.expect(!f.typeCp('(')); // not one from before the last position
    f = .init(&m);
    try testing.expectEqual(@as(usize, 14), f.typeText("(206) 555-0248")); // nothing refused
    // a typed literal skips the empty optional positions before it
    const z = try Mask.parse("99-000;0", .{});
    f = typed(&z, "-123");
    try shows(&f, "__-123");
    try stores(&f, "  -123");
    // but not a required one
    f = .init(&m);
    try testing.expect(!f.typeCp(')'));
    try testing.expect(!f.typeCp('x'));
    try shows(&f, "(___) ___-____");
}

test "Backspace blanks the position before the caret, Delete the one under it; the caret skips literals" {
    const m = try Mask.parse("(000) 000-0000;;_", .{});
    var f = typed(&m, "2065");
    try testing.expectEqual(@as(u8, 7), f.caret); // after `(206) 5`
    f.backspace();
    try testing.expectEqual(@as(u8, 6), f.caret);
    try shows(&f, "(206) ___-____");
    f.backspace(); // over the `) ` literals to the 6
    try testing.expectEqual(@as(u8, 3), f.caret);
    try shows(&f, "(20_) ___-____");
    f.home();
    try testing.expectEqual(@as(u8, 1), f.caret);
    f.delete();
    try shows(&f, "(_0_) ___-____");
    try testing.expect(!f.isEmpty() and !f.isComplete());
    var vb: [max_bytes]u8 = undefined;
    try testing.expect(try f.value(&vb) == .incomplete);
    // overtype: typing over a filled position replaces it
    f.right();
    try testing.expect(f.typeCp('9'));
    try shows(&f, "(_9_) ___-____");
    f.end();
    try testing.expectEqual(@as(u8, 3), f.caret);
    f.left();
    f.left();
    f.left();
    try testing.expectEqual(@as(u8, 1), f.caret);
    f.backspace(); // nothing before the first position
    try testing.expectEqual(@as(u8, 1), f.caret);
    f.moveTo(5); // a click on the space: the next position
    try testing.expectEqual(@as(u8, 6), f.caret);
    f.clear();
    try testing.expect(f.isEmpty());
    try testing.expect(try f.value(&vb) == .empty);
    try testing.expectEqual(@as(u8, 1), f.caret);
    // past the last position nothing more is taken
    f = typed(&m, "20655502489");
    try testing.expectEqual(@as(u8, m.len), f.caret);
    try stores(&f, "2065550248");
}

test "mask characters: what each position takes; case conversion is Unicode" {
    for ([_]struct { s: Slot, yes: []const u21, no: []const u21 }{
        .{ .s = .digit, .yes = &.{ '0', '9' }, .no = &.{ ' ', '+', 'a', 0x660 } },
        .{ .s = .digit_opt, .yes = &.{ '5', ' ' }, .no = &.{ '+', '-', 'x' } },
        .{ .s = .digit_sign, .yes = &.{ '5', ' ', '+', '-' }, .no = &.{ 'x', '.' } },
        .{ .s = .letter, .yes = &.{ 'a', 'Z', 'Č', 'ß', 'ж' }, .no = &.{ ' ', '1', '-', 0x301 } },
        .{ .s = .letter_opt, .yes = &.{ 'ř', ' ' }, .no = &.{'7'} },
        .{ .s = .alnum, .yes = &.{ 'q', '7', 'Ž' }, .no = &.{ ' ', '-' } },
        .{ .s = .alnum_opt, .yes = &.{ 'q', '7', ' ' }, .no = &.{'-'} },
        .{ .s = .any, .yes = &.{ ' ', '-', 'x', '€' }, .no = &.{ 0x7, 0x7f, 0x85, 0xD800, 0xDFFF, 0x110000 } },
        .{ .s = .any_opt, .yes = &.{ ' ', '-' }, .no = &.{'\t'} },
    }) |c| {
        for (c.yes) |cp| try testing.expect(c.s.accepts(cp));
        for (c.no) |cp| try testing.expect(!c.s.accepts(cp));
    }
    try testing.expect(Slot.digit.required() and Slot.letter.required() and Slot.alnum.required() and Slot.any.required());
    try testing.expect(!Slot.digit_opt.required() and !Slot.digit_sign.required() and !Slot.letter_opt.required() and !Slot.alnum_opt.required() and !Slot.any_opt.required());
    const m = try Mask.parse(">LL<LL", .{});
    const f = typed(&m, "čřÁŽ");
    try shows(&f, "ČŘáž");
    // `&` keeps a typed space as a character; `C` leaves the position empty
    const a = try Mask.parse("&C&;0", .{});
    const g = typed(&a, "   ");
    try stores(&g, "   ");
    try testing.expectEqual(@as(?u21, null), g.chars[1]);
}

test "parse: quoted and escaped literals, the sections, separators, refusals" {
    var m = try Mask.parse("\"SSN \"000\\-00;0;*", .{});
    try testing.expect(m.store_literals);
    try testing.expectEqual(@as(u21, '*'), m.placeholder);
    var f: Field = .init(&m);
    try shows(&f, "SSN ***-**");
    // `\A` is an A, `\;` a semicolon in the mask
    m = try Mask.parse("\\A0\\;0", .{});
    f = typed(&m, "12");
    try shows(&f, "A1;2");
    // `" "`: a space placeholder; a multi-byte placeholder
    m = try Mask.parse("00;;\" \"", .{});
    try testing.expectEqual(@as(u21, ' '), m.placeholder);
    m = try Mask.parse("00;;•", .{});
    try testing.expectEqual(@as(u21, '•'), m.placeholder);
    // the regional separators (cs), `-` as written
    m = try Mask.parse("00.00,0:0/0-0", .{ .decimal = ',', .thousands = 0xa0, .date = '.', .time = ':' });
    f = .init(&m);
    try shows(&f, "__,__\u{a0}_:_._-_");
    try testing.expectEqual(@as(usize, 8), m.positions());
    // `!`
    m = try Mask.parse("!(999) 000-0000", .{});
    try testing.expect(m.right_to_left);
    for ([_]struct { mask: []const u8, err: Error }{
        .{ .mask = "", .err = error.EmptyMask },
        .{ .mask = ";0;_", .err = error.EmptyMask },
        .{ .mask = "00;2", .err = error.BadLiteralSection },
        .{ .mask = "00;;__", .err = error.BadPlaceholder },
        .{ .mask = "00;0;\"\"", .err = error.BadPlaceholder },
        .{ .mask = "00;0;\xff", .err = error.InvalidUtf8 },
        .{ .mask = "00;0;_;x", .err = error.TooManySections },
        .{ .mask = "\"00", .err = error.UnterminatedQuote },
        .{ .mask = "00\\", .err = error.TrailingBackslash },
        .{ .mask = "Password", .err = error.PasswordMask },
        .{ .mask = "PASSWORD", .err = error.PasswordMask },
        .{ .mask = "(+-)", .err = error.NoPositions },
        .{ .mask = "0\xff", .err = error.InvalidUtf8 },
        .{ .mask = &@as([65]u8, @splat('0')), .err = error.TooLong },
    }) |c| try testing.expectError(c.err, Mask.parse(c.mask, .{}));
    _ = try Mask.parse(&@as([64]u8, @splat('0')), .{});
}

test "load: a stored value of either form read back, `!` from the right, junk dropped" {
    const m = try Mask.parse("(000) 000-0000;0;_", .{});
    var f: Field = .init(&m);
    f.load("(206) 555-0248");
    try shows(&f, "(206) 555-0248");
    try testing.expectEqual(@as(u8, 1), f.caret);
    // the typed form into a literal-storing mask
    f.load("2065550248");
    try stores(&f, "(206) 555-0248");
    f.load(null);
    try testing.expect(f.isEmpty());
    // the literal form with trailing optional positions dropped
    const z = try Mask.parse("00000-9999;0;_", .{});
    f = .init(&z);
    f.load("98115-");
    try shows(&f, "98115-____");
    try stores(&f, "98115-");
    // a typed-form value shorter than the mask, from the right with `!`
    const r = try Mask.parse("!(999) 000-0000;;_", .{});
    f = .init(&r);
    f.load("5550248");
    try shows(&f, "(___) 555-0248");
    try stores(&f, "5550248");
    // `!` with the value ending before the mask's literal
    const r2 = try Mask.parse("!999-000;;_", .{});
    f = .init(&r2);
    f.load("12");
    try shows(&f, "___-_12");
    // the literal form with blank optional positions
    const b = try Mask.parse("(999) 999-9999;0;_", .{});
    f = .init(&b);
    f.load("(   ) 555-0248");
    try shows(&f, "(___) 555-0248");
    // the typed form with a blank (a space) in an optional position
    f.load("  55550248");
    try shows(&f, "(__5) 555-0248");
    // without `!` from the left
    const l = try Mask.parse("(999) 000-0000;;_", .{});
    f = .init(&l);
    f.load("5550248");
    try shows(&f, "(555) 024-8___");
    // characters a position refuses are dropped; an optional position is skipped for them
    const p = try Mask.parse(">L0L 0L0;;_", .{});
    f = .init(&p);
    f.load("t2f-8m4");
    try shows(&f, "T2F 8M4");
    const o = try Mask.parse("9L;;_", .{});
    f = .init(&o);
    f.load("x");
    try shows(&f, "_x");
    // hostile input: invalid UTF-8 loads nothing, a long value is cut
    f.load("\xff\xfe");
    try testing.expect(f.isEmpty());
    const d = try Mask.parse("00", .{});
    f = .init(&d);
    f.load(&@as([200]u8, @splat('1')));
    try shows(&f, "11");
    // a mask of positions only reads a value without literals positionally
    f.load("4");
    try shows(&f, "4_");
}

test "display and value refuse a buffer too small instead of cutting the text" {
    const m = try Mask.parse("(000) 000-0000;0;_", .{});
    const f = typed(&m, "2065550248");
    var small: [5]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, f.display(&small));
    try testing.expectError(error.NoSpaceLeft, f.value(&small));
    var big: [max_bytes]u8 = undefined;
    const all: Mask = try .parse(&@as([64]u8, @splat('&')), .{});
    var g: Field = .init(&all);
    for (0..64) |_| try testing.expect(g.typeCp('€'));
    try testing.expectEqual(@as(usize, 64 * 3), (try g.display(&big)).len);
}

test "any mask and any typing: the caret stays on a position or the end, one code point is shown per item, a stored value reads back" {
    var prng: std.Random.DefaultPrng = .init(20261218);
    const rnd = prng.random();
    const mask_chars = "0099##LL??AAaa&&CC<>!()- .,/:\\\";01_";
    const typed_chars = [_]u21{ '0', '7', 'a', 'Z', 'č', 'ß', ' ', '-', '+', '(', ')', '.', '/', 0x301, 0xD800, '€' };
    var parsed: usize = 0;
    for (0..20_000) |_| {
        var text: [14]u8 = undefined;
        const len = rnd.intRangeAtMost(usize, 0, text.len);
        for (text[0..len]) |*c| c.* = mask_chars[rnd.uintLessThan(usize, mask_chars.len)];
        const m = Mask.parse(text[0..len], .{}) catch continue;
        parsed += 1;
        var f: Field = .init(&m);
        for (0..rnd.uintLessThan(usize, 24)) |_| {
            switch (rnd.uintLessThan(u8, 12)) {
                0 => f.backspace(),
                1 => f.delete(),
                2 => f.left(),
                3 => f.right(),
                4 => f.end(),
                5 => f.moveTo(rnd.uintLessThan(usize, 80)),
                else => _ = f.typeCp(typed_chars[rnd.uintLessThan(usize, typed_chars.len)]),
            }
            try testing.expect(f.caret == m.len or m.items[f.caret] == .slot);
        }
        var b1: [max_bytes]u8 = undefined;
        try testing.expectEqual(@as(usize, m.len), try std.unicode.utf8CountCodepoints(try f.display(&b1)));
        // with its literals stored a value reads back as it was
        if (!m.store_literals) continue;
        switch (try f.value(&b1)) {
            .text => |t| {
                var g: Field = .init(&m);
                g.load(t);
                var b2: [max_bytes]u8 = undefined;
                const again = try g.value(&b2);
                if (again != .text or !std.mem.eql(u8, t, again.text)) {
                    std.debug.print("mask \"{s}\": stored \"{s}\", read back {any}\n", .{ text[0..len], t, again });
                    return error.TestValueDoesNotReadBack;
                }
            },
            else => {},
        }
    }
    try testing.expect(parsed > 5_000);
}

test "any position: no control character, the C1 range refused, a no-break space taken" {
    for ([_]Slot{ .any, .any_opt }) |s| {
        for ([_]u21{ 0x1f, 0x80, 0x9f }) |cp| try testing.expect(!s.accepts(cp));
        for ([_]u21{ 0x20, 0xa0 }) |cp| try testing.expect(s.accepts(cp));
    }
}

test "parse: each mask character is its position, quotes protect `;` and `\\`, non-ASCII literals, `1`, a quote as placeholder" {
    const chars = try Mask.parse("09#L?Aa&C", .{});
    const want = [_]Slot{ .digit, .digit_opt, .digit_sign, .letter, .letter_opt, .alnum, .alnum_opt, .any, .any_opt };
    try testing.expectEqual(@as(usize, want.len), chars.slice().len);
    for (want, chars.slice()) |w, it| try testing.expectEqual(w, it.slot.kind);
    // a backslash inside quotes is a literal and escapes nothing; the quote closes
    const q = try Mask.parse("\"a\\\"0;0", .{});
    try testing.expect(q.store_literals);
    try testing.expectEqual(@as(usize, 3), q.slice().len);
    try testing.expectEqual(@as(u21, 'a'), q.slice()[0].literal);
    try testing.expectEqual(@as(u21, '\\'), q.slice()[1].literal);
    try testing.expect(q.slice()[2] == .slot);
    // a `;` inside quotes does not end the section
    const s = try Mask.parse("\"a;b\"0", .{});
    try testing.expect(!s.store_literals);
    try testing.expectEqual(@as(usize, 4), s.slice().len);
    try testing.expectEqual(@as(u21, ';'), s.slice()[1].literal);
    // literals beyond ASCII, below and above 0xff
    const w = try Mask.parse("0€0é0", .{});
    var f: Field = .init(&w);
    try shows(&f, "_€_é_");
    // `1` as the second section: only what was typed is stored
    try testing.expect(!(try Mask.parse("00;1", .{})).store_literals);
    // a single quote is a one-character placeholder, not `""`
    try testing.expectEqual(@as(u21, '"'), (try Mask.parse("00;;\"", .{})).placeholder);
    // the right length for its first byte but not UTF-8
    try testing.expectError(error.InvalidUtf8, Mask.parse("00;;\xe2\x28\xa1", .{}));
    // `:` takes the caller's time separator
    const t = try Mask.parse("0:0", .{ .time = 'h' });
    f = .init(&t);
    try shows(&f, "_h_");
}

test "editing: the first position, the end, a click past the end, literals skipped only when allowed" {
    // a mask that starts with a position
    const z = try Mask.parse("00", .{});
    var f = typed(&z, "1");
    f.backspace();
    try shows(&f, "__");
    try testing.expectEqual(@as(u8, 0), f.caret);
    f = typed(&z, "1");
    f.home();
    f.end();
    try testing.expectEqual(@as(u8, 1), f.caret);
    // end of an empty field is the first position
    const m = try Mask.parse("(000) 000-0000", .{});
    f = .init(&m);
    f.right();
    f.right();
    f.end();
    try testing.expectEqual(@as(u8, 1), f.caret);
    // a click past the last column puts the caret past the end
    f.moveTo(100);
    try testing.expectEqual(@as(u8, m.len), f.caret);
    // `)` typed over a filled position skips to after the literal; a required empty one before it forbids
    f = typed(&m, "206");
    f.home();
    try testing.expect(f.typeCp(')'));
    try testing.expectEqual(@as(u8, 6), f.caret);
    const r = try Mask.parse("0)0", .{});
    f = .init(&r);
    try testing.expect(!f.typeCp(')'));
    try testing.expectEqual(@as(u8, 0), f.caret);
    // a skipped literal counts as taken; text no position takes is refused
    const o = try Mask.parse("99-000;0", .{});
    f = .init(&o);
    try testing.expect(f.typeCp('-'));
    try testing.expectEqual(@as(u8, 3), f.caret);
    const p = try Mask.parse("99", .{});
    f = .init(&p);
    try testing.expect(!f.typeCp('x'));
    try testing.expectEqual(@as(u8, 0), f.caret);
    // a paste: refused code points are not counted, text that is not UTF-8 types nothing
    const d = try Mask.parse("000", .{});
    f = .init(&d);
    try testing.expectEqual(@as(usize, 2), f.typeText("1x2"));
    try shows(&f, "12_");
    f = .init(&d);
    try testing.expectEqual(@as(usize, 0), f.typeText("1\xff2"));
    try shows(&f, "___");
}

test "a mask of 64 positions: at the end Delete and Right change nothing" {
    const full: Mask = try .parse(&@as([64]u8, @splat('&')), .{});
    var f: Field = .init(&full);
    for (0..64) |_| try testing.expect(f.typeCp('x'));
    try testing.expectEqual(@as(u8, 64), f.caret);
    f.delete();
    f.right();
    try testing.expectEqual(@as(u8, 64), f.caret);
    try testing.expect(!f.isEmpty() and f.isComplete());
    var buf: [max_bytes]u8 = undefined;
    try testing.expectEqual(@as(usize, 64), (try f.display(&buf)).len);
}

test "load: the caret goes home; a failed literal form leaves nothing of itself" {
    const m = try Mask.parse("(000) 000-0000;0;_", .{});
    var f = typed(&m, "2065550248");
    try testing.expectEqual(@as(u8, m.len), f.caret);
    f.load("(206) 555-0248");
    try testing.expectEqual(@as(u8, 1), f.caret);
    // `00-00` read as a literal form puts 1 and 2, then fails at the `x`: the typed form takes over
    // from the right with `!`, and what the failed attempt put is gone
    const r = try Mask.parse("!99-00", .{});
    f = .init(&r);
    f.load("5-");
    try testing.expectEqual(@as(?u21, null), f.chars[0]);
    try testing.expectEqual(@as(?u21, null), f.chars[1]);
}

test "load under `!`: a typed-form value goes into the last positions, the literal form (stored literals) stays positional" {
    var f: Field = undefined;
    const r = try Mask.parse("!00", .{});
    f = .init(&r);
    f.load("4");
    try shows(&f, "_4");
    f.load("42");
    try shows(&f, "42");
    // with the literals stored the value is positional: "4_" stored as "4" reads back as "4_"
    const s = try Mask.parse("!99;0", .{});
    f = .init(&s);
    f.load("4");
    try shows(&f, "4_");
    try stores(&f, "4");
    // a typed-form value (no literal in it) into a literal-storing mask with `!`: the last positions
    const t = try Mask.parse("!99-00;0", .{});
    f = .init(&t);
    f.load("12");
    try shows(&f, "__-12");
    // without `!` a mask of positions only is read from the left
    const l = try Mask.parse("00", .{});
    f = .init(&l);
    f.load("4");
    try shows(&f, "4_");
}

test "parse: spaces around the second section are ignored" {
    try testing.expect((try Mask.parse("00; 0 ;_", .{})).store_literals);
    try testing.expect(!(try Mask.parse("00; ;_", .{})).store_literals);
}
