// SPDX-License-Identifier: MIT

//! What a form does with `inputmask`: a phone field with its literals stored,
//! typed key by key, corrected with Backspace, checked before it is saved, and
//! filled again from what was stored; then a postcode pasted in lower case.
//!
//! The masks and the values they give are samples of Microsoft's
//! `TextBox.InputMask` page. Built by `zig build check-examples` against the
//! published module.

const std = @import("std");
const inputmask = @import("inputmask");

/// A check that survives every optimize mode (an `assert` does not).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main() !void {
    var buf: [inputmask.max_bytes]u8 = undefined;

    // the mask must outlive its fields
    const phone = try inputmask.Mask.parse("(000) 000-0000;0;_", .{});
    var field: inputmask.Field = .init(&phone);
    std.debug.print("empty:      {s}\n", .{try field.display(&buf)});
    must(try field.value(&buf) == .empty, @src()); // store null

    for ("206555024") |c| must(field.typeCp(c), @src());
    must(!field.typeCp('x'), @src()); // no letter in a digit position: the UI beeps
    std.debug.print("being typed: {s}  (caret at column {d})\n", .{ try field.display(&buf), field.caret });
    must(try field.value(&buf) == .incomplete, @src()); // the last digit is required

    field.backspace();
    must(std.mem.eql(u8, try field.display(&buf), "(206) 555-02__"), @src());
    must(field.typeText("48") == 2, @src());
    var stored_buf: [inputmask.max_bytes]u8 = undefined;
    const stored = (try field.value(&stored_buf)).text;
    std.debug.print("stored:     {s}\n", .{stored});
    must(std.mem.eql(u8, stored, "(206) 555-0248"), @src());

    // the record read back, with its literals or without them
    for ([_][]const u8{ stored, "2065550248" }) |from_db| {
        var again: inputmask.Field = .init(&phone);
        again.load(from_db);
        must(std.mem.eql(u8, try again.display(&buf), "(206) 555-0248"), @src());
    }

    // letters turned to upper case by `>`, the space a literal
    const postcode = try inputmask.Mask.parse(">L0L 0L0;0;_", .{});
    var pc: inputmask.Field = .init(&postcode);
    _ = pc.typeText("t2f 8m4");
    std.debug.print("postcode:   {s}\n", .{try pc.display(&buf)});
    must(std.mem.eql(u8, (try pc.value(&buf)).text, "T2F 8M4"), @src());

    // a mask someone typed in a form designer can be wrong: an error, not a crash
    must(inputmask.Mask.parse("00;0;\"\"", .{}) == error.BadPlaceholder, @src());
}
