// SPDX-License-Identifier: MIT

//! RFC 4515 string filters → the RFC 4511 §4.5.1 `Filter` BER encoding.
//!
//! Grammar (RFC 4515 §3), strictly: every filter is parenthesised, no
//! whitespace is allowed anywhere, `and`/`or` need at least one operand (but
//! the RFC 4526 absolute filters `(&)` true and `(|)` false, which encode as
//! an `and`/`or` with an empty SET, are accepted), an
//! assertion value escapes `( ) * \ NUL` as `\XX` (two hex digits, either
//! case; any byte may be escaped), a raw `*` is a wildcard only in an equality
//! filter. Departures from the letter of the grammar, all on the tolerant
//! side and encoding to the same meaning: an empty `any` piece (`a**b`) is
//! skipped, and raw bytes >= 0x80 are passed through unvalidated (the caller
//! supplies UTF-8; `\XX` escapes can produce any byte). An attribute
//! description must be RFC 4512 §2.5's (`descr` or `numericoid`, then
//! `;options`), a matching rule an `oid`; a numericoid's numbers may have
//! leading zeros, as libldap allows.
//!
//! Encoding is single pass over the text with a size pre-pass per composite
//! (`and`, `or`, `not`), so the work is O(length × nesting depth) and the
//! writer needs no seeking and no allocation.

const std = @import("std");
const ber = @import("ber.zig");

pub const FilterError = error{InvalidFilter};

/// Deepest allowed nesting of filters (the outermost filter is depth 1).
pub const max_depth = 64;

const Writer = std.Io.Writer;

// Filter CHOICE tags (RFC 4511 §4.5.1).
const t_and: u8 = 0xa0;
const t_or: u8 = 0xa1;
const t_not: u8 = 0xa2;
const t_equality: u8 = 0xa3;
const t_substrings: u8 = 0xa4;
const t_ge: u8 = 0xa5;
const t_le: u8 = 0xa6;
const t_present: u8 = 0x87;
const t_approx: u8 = 0xa8;
const t_extensible: u8 = 0xa9;

/// Writes `value` as an RFC 4515 §3 assertion value: `\`, `*`, `(`, `)` and NUL
/// as `\XX` (two lowercase hex digits), every other byte as it is: the bytes
/// of a UTF-8 text stay raw, which the grammar allows and `writeFilter` takes.
/// For building a filter from untrusted text: `"(uid=" ++ escaped ++ ")"` can
/// then match exactly that value, whatever it holds (go-ldap `EscapeFilter`,
/// ldap3 `escape_filter_chars`, libldap `ldap_bv2escaped_filter_value`).
///
/// For an assertion value only (not an attribute description or an extensible
/// match's rule). RFC 4515 §3 allows raw bytes only as UTF-8: a value that is
/// not UTF-8 text must have its bytes written as `\XX` by the caller for a
/// strict server; this module's own parser takes any byte.
pub fn escapeFilterValue(w: *Writer, value: []const u8) Writer.Error!void {
    var from: usize = 0;
    for (value, 0..) |c, i| {
        if (!needsEscape(c)) continue;
        try w.writeAll(value[from..i]);
        try w.writeAll(&.{ '\\', hex_digits[c >> 4], hex_digits[c & 15] });
        from = i + 1;
    }
    try w.writeAll(value[from..]);
}

/// Size of `value` once escaped by `escapeFilterValue`.
pub fn escapedFilterValueSize(value: []const u8) usize {
    var n = value.len;
    for (value) |c| {
        if (needsEscape(c)) n += 2;
    }
    return n;
}

/// `value` escaped as `escapeFilterValue` does, in memory the caller frees.
pub fn allocEscapedFilterValue(gpa: std.mem.Allocator, value: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, escapedFilterValueSize(value));
    var w: Writer = .fixed(out);
    escapeFilterValue(&w, value) catch unreachable; // sized by the pass above
    std.debug.assert(w.end == out.len);
    return out;
}

const hex_digits = "0123456789abcdef";

fn needsEscape(c: u8) bool {
    return c == 0 or c == '(' or c == ')' or c == '*' or c == '\\';
}

/// Parses the RFC 4515 string `text` and writes the BER `Filter` to `w`. The
/// whole text is validated by a counting pass before the first byte is
/// written, so `InvalidFilter` never leaves a partial filter in `w`.
pub fn writeFilter(w: *Writer, text: []const u8) (FilterError || Writer.Error)!void {
    var i: usize = 0;
    _ = try item(null, text, &i, 1);
    if (i != text.len) return error.InvalidFilter;
    i = 0;
    _ = try item(w, text, &i, 1);
}

/// Encoded size of the filter `text`, or `InvalidFilter`.
pub fn filterSize(text: []const u8) FilterError!usize {
    var i: usize = 0;
    const n = item(null, text, &i, 1) catch |e| switch (e) {
        error.InvalidFilter => return error.InvalidFilter,
        error.WriteFailed => unreachable, // no writer in the counting pass
    };
    if (i != text.len) return error.InvalidFilter;
    return n;
}

const Err = FilterError || Writer.Error;

/// Parses one parenthesised filter at `s[i.*]`. Returns its encoded size;
/// writes it when `w` is non-null.
fn item(w: ?*Writer, s: []const u8, i: *usize, depth: usize) Err!usize {
    if (depth > max_depth) return error.InvalidFilter;
    if (i.* >= s.len or s[i.*] != '(') return error.InvalidFilter;
    i.* += 1;
    if (i.* >= s.len) return error.InvalidFilter;
    const total: usize = switch (s[i.*]) {
        '&', '|' => blk: {
            const t: u8 = if (s[i.*] == '&') t_and else t_or;
            i.* += 1;
            const start = i.*;
            var content: usize = 0;
            while (i.* < s.len and s[i.*] == '(') content += try item(null, s, i, depth + 1);
            // RFC 4526 absolute true `(&)` / false `(|)`: an empty SET OF.
            if (i.* == start and (i.* >= s.len or s[i.*] != ')')) return error.InvalidFilter;
            if (w) |wr| {
                try ber.writeHeader(wr, t, content);
                i.* = start;
                while (i.* < s.len and s[i.*] == '(') _ = try item(wr, s, i, depth + 1);
            }
            break :blk ber.tlvSize(content);
        },
        '!' => blk: {
            i.* += 1;
            const start = i.*;
            const content = try item(null, s, i, depth + 1);
            if (w) |wr| {
                try ber.writeHeader(wr, t_not, content);
                i.* = start;
                _ = try item(wr, s, i, depth + 1);
            }
            break :blk ber.tlvSize(content);
        },
        else => try simple(w, s, i),
    };
    if (i.* >= s.len or s[i.*] != ')') return error.InvalidFilter;
    i.* += 1;
    return total;
}

fn isAttrChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '.' or c == ';';
}

/// RFC 4512 §1.4 `oid`: a `descr` (ALPHA *(ALPHA / DIGIT / "-")) or a
/// `numericoid` (numbers joined by single dots; leading zeros tolerated, as
/// libldap tolerates them).
fn isOid(a: []const u8) bool {
    if (a.len == 0) return false;
    if (std.ascii.isAlphabetic(a[0])) {
        for (a[1..]) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
        return true;
    }
    var dot = true; // at the start, or just after a dot: a digit must follow
    for (a) |c| {
        if (std.ascii.isDigit(c)) {
            dot = false;
        } else if (c == '.' and !dot) {
            dot = true;
        } else return false;
    }
    return !dot;
}

/// RFC 4512 §2.5 `attributedescription`: an `oid`, then `*( ";" option )`
/// with `option = 1*keychar` (ALPHA / DIGIT / "-").
fn isAttrDesc(a: []const u8) bool {
    var it = std.mem.splitScalar(u8, a, ';');
    if (!isOid(it.first())) return false;
    while (it.next()) |opt| {
        if (opt.len == 0) return false;
        for (opt) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    }
    return true;
}

fn hexVal(c: u8) ?u8 {
    return std.fmt.charToDigit(c, 16) catch null;
}

/// Size of the value `v` after unescaping, or InvalidFilter. `v` is a span
/// between operators and the closing parenthesis: it holds no raw `(`, `)`,
/// NUL; `*` is allowed only when `star_ok`.
fn valueLen(v: []const u8, star_ok: bool) FilterError!usize {
    var n: usize = 0;
    var k: usize = 0;
    while (k < v.len) : (n += 1) {
        const c = v[k];
        switch (c) {
            '\\' => {
                if (k + 2 >= v.len) return error.InvalidFilter;
                _ = hexVal(v[k + 1]) orelse return error.InvalidFilter;
                _ = hexVal(v[k + 2]) orelse return error.InvalidFilter;
                k += 3;
            },
            0, '(', ')' => return error.InvalidFilter,
            '*' => {
                if (!star_ok) return error.InvalidFilter;
                k += 1;
            },
            else => k += 1,
        }
    }
    return n;
}

fn writeValue(w: *Writer, v: []const u8) Writer.Error!void {
    var k: usize = 0;
    while (k < v.len) {
        if (v[k] == '\\') {
            try w.writeByte(hexVal(v[k + 1]).? << 4 | hexVal(v[k + 2]).?);
            k += 3;
        } else {
            try w.writeByte(v[k]);
            k += 1;
        }
    }
}

/// An OCTET STRING-like element (`t`) holding the unescaped `v`.
fn emitValue(w: ?*Writer, t: u8, v: []const u8, star_ok: bool) Err!usize {
    const n = try valueLen(v, star_ok);
    if (w) |wr| {
        try ber.writeHeader(wr, t, n);
        try writeValue(wr, v);
    }
    return ber.tlvSize(n);
}

fn emitAttr(w: ?*Writer, t: u8, a: []const u8) Err!usize {
    if (w) |wr| try ber.writeOctets(wr, t, a);
    return ber.tlvSize(a.len);
}

/// Everything after `(` that is not `&`, `|` or `!`: up to (not including)
/// the closing parenthesis.
fn simple(w: ?*Writer, s: []const u8, i: *usize) Err!usize {
    const attr_start = i.*;
    var j = attr_start;
    while (j < s.len and isAttrChar(s[j])) j += 1;
    const attr = s[attr_start..j];
    if (j >= s.len) return error.InvalidFilter;

    // The value runs to the first raw `)` (valid values never contain one).
    const op_at = j;
    var kind: u8 = undefined; // the filter tag, or 0 for `=` (decided below)
    var vstart: usize = undefined;
    switch (s[j]) {
        '=' => {
            kind = 0;
            vstart = j + 1;
        },
        '~', '>', '<' => {
            if (j + 1 >= s.len or s[j + 1] != '=') return error.InvalidFilter;
            kind = switch (s[j]) {
                '~' => t_approx,
                '>' => t_ge,
                else => t_le,
            };
            vstart = j + 2;
        },
        ':' => {
            return extensible(w, s, i, attr, op_at);
        },
        else => return error.InvalidFilter,
    }
    if (!isAttrDesc(attr)) return error.InvalidFilter;
    var vend = vstart;
    while (vend < s.len and s[vend] != ')') vend += 1;
    if (vend >= s.len) return error.InvalidFilter;
    const value = s[vstart..vend];
    i.* = vend;

    if (kind != 0) return assertion(w, kind, attr, value);

    // `=`: present, substrings or equality.
    if (value.len == 1 and value[0] == '*') return emitAttr(w, t_present, attr);
    if (std.mem.findScalar(u8, value, '*') == null) return assertion(w, t_equality, attr, value);
    return substrings(w, attr, value);
}

/// `AttributeValueAssertion` under the context tag `t`.
fn assertion(w: ?*Writer, t: u8, attr: []const u8, value: []const u8) Err!usize {
    const content = ber.tlvSize(attr.len) + ber.tlvSize(try valueLen(value, false));
    if (w) |wr| {
        try ber.writeHeader(wr, t, content);
        try ber.writeOctets(wr, ber.tag.octet_string, attr);
        _ = try emitValue(wr, ber.tag.octet_string, value, false);
    }
    return ber.tlvSize(content);
}

fn substrings(w: ?*Writer, attr: []const u8, value: []const u8) Err!usize {
    // initial = before the first `*`, final = after the last, any = between.
    const first = std.mem.findScalar(u8, value, '*').?;
    const last = std.mem.findScalarLast(u8, value, '*').?;
    const initial = value[0..first];
    const final = value[last + 1 ..];
    const middle = value[first .. last + 1]; // starts and ends with `*`

    var seq: usize = 0; // content size of the SEQUENCE OF substring
    if (initial.len != 0) seq += ber.tlvSize(try valueLen(initial, false));
    var it = std.mem.splitScalar(u8, middle, '*');
    while (it.next()) |piece| {
        if (piece.len == 0) continue; // before the first, after the last, `**`
        seq += ber.tlvSize(try valueLen(piece, false));
    }
    if (final.len != 0) seq += ber.tlvSize(try valueLen(final, false));
    if (seq == 0) return error.InvalidFilter; // `**` and friends: nothing to match

    const content = ber.tlvSize(attr.len) + ber.tlvSize(seq);
    if (w) |wr| {
        try ber.writeHeader(wr, t_substrings, content);
        try ber.writeOctets(wr, ber.tag.octet_string, attr);
        try ber.writeHeader(wr, ber.tag.sequence, seq);
        if (initial.len != 0) _ = try emitValue(wr, ber.tag.context | 0, initial, false);
        var it2 = std.mem.splitScalar(u8, middle, '*');
        while (it2.next()) |piece| {
            if (piece.len == 0) continue;
            _ = try emitValue(wr, ber.tag.context | 1, piece, false);
        }
        if (final.len != 0) _ = try emitValue(wr, ber.tag.context | 2, final, false);
    }
    return ber.tlvSize(content);
}

/// `[attr][:dn][:rule]:=value` (`s[i.*..]` is at the start of attr; `colon`
/// is the index of the first `:`).
fn extensible(w: ?*Writer, s: []const u8, i: *usize, attr: []const u8, colon: usize) Err!usize {
    var j = colon;
    var dn = false;
    var rule: []const u8 = "";
    var have_rule = false;
    while (true) {
        // s[j] == ':'
        if (j + 1 >= s.len) return error.InvalidFilter;
        if (s[j + 1] == '=') {
            j += 2;
            break;
        }
        var k = j + 1;
        while (k < s.len and isAttrChar(s[k])) k += 1;
        if (k >= s.len or s[k] != ':') return error.InvalidFilter;
        const tok = s[j + 1 .. k];
        if (tok.len == 0) return error.InvalidFilter;
        if (!dn and !have_rule and std.ascii.eqlIgnoreCase(tok, "dn")) {
            dn = true;
        } else if (!have_rule) {
            rule = tok;
            have_rule = true;
        } else return error.InvalidFilter;
        j = k;
    }
    if (attr.len == 0 and !have_rule) return error.InvalidFilter;
    if (attr.len != 0 and !isAttrDesc(attr)) return error.InvalidFilter;
    if (have_rule and !isOid(rule)) return error.InvalidFilter;
    var vend = j;
    while (vend < s.len and s[vend] != ')') vend += 1;
    if (vend >= s.len) return error.InvalidFilter;
    const value = s[j..vend];
    i.* = vend;

    const vlen = try valueLen(value, false);
    var content: usize = ber.tlvSize(vlen);
    if (have_rule) content += ber.tlvSize(rule.len);
    if (attr.len != 0) content += ber.tlvSize(attr.len);
    if (dn) content += ber.tlvSize(1);
    if (w) |wr| {
        try ber.writeHeader(wr, t_extensible, content);
        if (have_rule) try ber.writeOctets(wr, ber.tag.context | 1, rule);
        if (attr.len != 0) try ber.writeOctets(wr, ber.tag.context | 2, attr);
        _ = try emitValue(wr, ber.tag.context | 3, value, false);
        if (dn) try ber.writeBool(wr, ber.tag.context | 4, true);
    }
    return ber.tlvSize(content);
}

test "mutation 2026-12-03: valueLen refuses raw parentheses and NUL" {
    try std.testing.expectError(error.InvalidFilter, valueLen("a)b", false));
    try std.testing.expectError(error.InvalidFilter, valueLen("a(b", false));
    try std.testing.expectError(error.InvalidFilter, valueLen("a\x00b", false));
    try std.testing.expectEqual(@as(usize, 3), try valueLen("a\\41b", false));
}

test "mutation 2026-12-03: emitValue returns the size of the element it describes" {
    // "a\41" unescapes to 2 octets: OCTET STRING 04 02 61 41 = 4 octets
    try std.testing.expectEqual(@as(usize, 4), try emitValue(null, ber.tag.octet_string, "a\\41", false));
}
