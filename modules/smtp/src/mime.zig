// SPDX-License-Identifier: MIT

//! RFC 5322 + RFC 2045/2047 — the encoding primitives a message is built from.
//!
//! * **Header folding** (RFC 5322 §2.2.3). Lines fold at whitespace, aiming for
//!   78 octets and never exceeding 998 — the hard limit that makes a message
//!   invalid, not merely ugly. Both are checked, never assumed: a token that
//!   cannot fit on a folded line of its own is `error.LineTooLong`.
//! * **Encoded words** (RFC 2047) for non-ASCII header text, both `B` and `Q`,
//!   choosing whichever is shorter. A word never exceeds the 75-octet limit of
//!   §2 and a multi-octet UTF-8 sequence is never split across two words, which
//!   is the mistake that produces the mojibake every mail client has a bug
//!   report about.
//! * **quoted-printable** (RFC 2045 §6.7) with 76-column soft breaks that never
//!   split an `=XX` triple, and trailing whitespace protected at end of line.
//! * **base64** (§6.8) in 76-column lines.
//! * **RFC 5322 §3.3 dates** from a caller-supplied epoch second and UTC
//!   offset. This module reads no clock: time is an input, exactly like
//!   randomness. That keeps every rendered message reproducible in a test.
//!
//! Header values are validated before anything else: a CR, LF or NUL inside a
//! header value is `error.ControlCharacterInHeader`. That is header injection —
//! a `Subject` taken from a web form and containing `\r\nBcc: someone@else` is
//! how a contact form becomes a spam relay.

const std = @import("std");
const datefmt = @import("datefmt");
const testing = std.testing;

pub const HeaderError = error{
    /// A header name outside RFC 5322 `ftext` (printable ASCII except ':').
    InvalidHeaderName,
    /// CR, LF or NUL inside a header value.
    ControlCharacterInHeader,
    /// A line could not be folded below `Options.max_line`.
    LineTooLong,
    /// `Address.addr` isn't `command.validateMailbox`-shaped. Without this,
    /// `writeAddress`/`writeAddressList` validated only CR/LF/NUL
    /// (`checkValue`) and then interpolated `addr` straight into
    /// `"<{s}>{s}"` -- an `addr` of `a@x.test>, <victim@y.test` produced a
    /// forged second visible recipient for any caller using this layer
    /// directly (`message.writeAddrHeader` already closed this by routing
    /// through `command.validateMailbox` first; this module is documented
    /// as "each usable on its own", so it needed the same gate — wave-2
    /// audit finding `smtp` F4).
    InvalidAddress,
} || std.Io.Writer.Error;

const command = @import("command.zig");

pub const Options = struct {
    /// Where folding starts trying to break (RFC 5322 §2.1.1 "SHOULD").
    fold_at: usize = 78,
    /// The hard ceiling (§2.1.1 "MUST"), excluding CRLF.
    max_line: usize = 998,
    /// Charset announced in encoded words and `Content-Type`.
    charset: []const u8 = "utf-8",
};

pub fn isAscii(s: []const u8) bool {
    for (s) |c| if (c >= 0x80) return false;
    return true;
}

fn validHeaderName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        if (c < 33 or c > 126 or c == ':') return false;
    }
    return true;
}

fn checkValue(v: []const u8) HeaderError!void {
    for (v) |c| {
        if (c == '\r' or c == '\n' or c == 0) return error.ControlCharacterInHeader;
    }
}

// ── folding ────────────────────────────────────────────────────────────────

/// Emits a header line, folding at the whitespace between tokens. The caller
/// pushes tokens; the folder decides where the CRLF-SP goes.
pub const Folder = struct {
    w: *std.Io.Writer,
    opts: Options,
    len: usize = 0,
    /// True when nothing has been written on the current line yet.
    fresh: bool = true,

    pub fn init(w: *std.Io.Writer, opts: Options) Folder {
        return .{ .w = w, .opts = opts };
    }

    /// Write text with no folding opportunity before it (the header name).
    pub fn raw(self: *Folder, s: []const u8) HeaderError!void {
        if (self.len + s.len > self.opts.max_line) return error.LineTooLong;
        try self.w.writeAll(s);
        self.len += s.len;
        self.fresh = false;
    }

    /// Write one token, preceded by a space or by a fold.
    pub fn token(self: *Folder, s: []const u8) HeaderError!void {
        if (self.fresh) {
            if (s.len > self.opts.max_line) return error.LineTooLong;
            try self.w.writeAll(s);
            self.len += s.len;
            self.fresh = false;
            return;
        }
        if (self.len + 1 + s.len > self.opts.fold_at and s.len + 1 <= self.opts.max_line) {
            try self.w.writeAll("\r\n ");
            self.len = 1;
        } else {
            try self.w.writeAll(" ");
            self.len += 1;
        }
        if (self.len + s.len > self.opts.max_line) return error.LineTooLong;
        try self.w.writeAll(s);
        self.len += s.len;
    }

    /// Append to the current token with no fold opportunity (a trailing comma).
    pub fn append(self: *Folder, s: []const u8) HeaderError!void {
        if (self.len + s.len > self.opts.max_line) return error.LineTooLong;
        try self.w.writeAll(s);
        self.len += s.len;
    }

    /// Break the line here regardless of width — used when the next token is
    /// known not to fit and would otherwise be split badly.
    pub fn forceFold(self: *Folder) HeaderError!void {
        try self.w.writeAll("\r\n ");
        self.len = 1;
        self.fresh = false;
    }

    pub fn finishLine(self: *Folder) HeaderError!void {
        try self.w.writeAll("\r\n");
        self.len = 0;
        self.fresh = true;
    }
};

// ── RFC 2047 encoded words ─────────────────────────────────────────────────

fn needsEncoding(c: u8) bool {
    // Q-encoding must escape anything outside printable ASCII, plus '=', '?',
    // '_' and (inside a phrase) the specials. Escaping the specials too keeps
    // the word usable in both contexts.
    return switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '!', '*', '+', '-', '/' => false,
        else => true,
    };
}

/// Whether `s` can go into a header without RFC 2047 encoding.
pub fn headerTextNeedsEncoding(s: []const u8) bool {
    for (s) |c| {
        if (c >= 0x80 or c < 32 or c == 127) return true;
    }
    // A literal "=?" would be read back as the start of an encoded word.
    return std.mem.find(u8, s, "=?") != null;
}

/// Length of one UTF-8 sequence starting at `s[0]`; 1 for anything invalid, so
/// arbitrary bytes still make progress (they are simply encoded octet-wise).
fn utf8Len(s: []const u8) usize {
    const n = std.unicode.utf8ByteSequenceLength(s[0]) catch return 1;
    if (n > s.len) return 1;
    _ = std.unicode.utf8Decode(s[0..n]) catch return 1;
    return n;
}

/// Emit `text` as one or more RFC 2047 encoded words through `f`, each at most
/// 75 octets. Adjacent words are separate tokens, so the folder puts them on
/// separate lines when needed; RFC 2047 §6.2 says a decoder joins adjacent
/// encoded words and drops the whitespace between them.
pub fn writeEncodedWords(f: *Folder, text: []const u8, opts: Options) HeaderError!void {
    // "=?" + charset + "?B?" + payload + "?=" — the fixed part.
    const overhead = 2 + opts.charset.len + 3 + 2;
    if (overhead + 4 > 75) return error.LineTooLong; // absurd charset name

    var rest = text;
    // `preferQ(rest)` for every word re-scanned the whole remaining text: quadratic in the
    // header length. The Q cost is additive per byte, so it is carried and reduced by what
    // each word consumes (same decisions, linear).
    var q_rest = qCost(text);
    while (rest.len != 0) {
        // RFC 2047 §2 caps a word at 75 octets, but a word must also FIT the
        // fold width where it lands, or every header would end up one word per
        // line. Shorten the word to the room left on this line; if there is not
        // enough room for a useful word, fold first and use the full width.
        var avail = if (f.opts.fold_at > f.len + 1) f.opts.fold_at - f.len - 1 else 0;
        if (avail < overhead + 8) {
            try f.forceFold();
            // `Options.fold_at` is a public, caller-set field with no lower
            // bound: a `fold_at` below 2 would underflow here, and a
            // `fold_at` that leaves less room than `overhead` would
            // underflow `budget` below. Neither is a usable fold width for
            // an encoded word, so treat it the same as the "absurd charset
            // name" check above rather than let the subtraction wrap.
            avail = if (f.opts.fold_at > 2) f.opts.fold_at - 2 else 0;
        }
        if (avail < overhead + 1) return error.LineTooLong;

        const budget = @min(@as(usize, 75), avail) - overhead;
        // Q when it is not longer than B: Q keeps ASCII-mostly text readable in a raw header.
        const use_q = q_rest <= 4 * ((rest.len + 2) / 3);
        var taken: usize = 0;
        var cost: usize = 0;
        while (taken < rest.len) {
            const n = utf8Len(rest[taken..]);
            const add = if (use_q) qCost(rest[taken..][0..n]) else 0;
            if (use_q) {
                if (cost + add > budget) break;
                cost += add;
            } else {
                // base64: 4 octets per 3 input octets, rounded up.
                const next = 4 * ((taken + n + 2) / 3);
                if (next > budget) break;
                cost = next;
            }
            taken += n;
        }
        if (taken == 0) {
            // One character alone does not fit the budget — impossible for
            // utf-8 with a sane charset name, but never loop forever.
            return error.LineTooLong;
        }
        var buf: [128]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&buf);
        bw.print("=?{s}?{s}?", .{ opts.charset, if (use_q) "Q" else "B" }) catch return error.LineTooLong;
        if (use_q) {
            writeQWord(&bw, rest[0..taken]) catch return error.LineTooLong;
        } else {
            var enc: [96]u8 = undefined;
            const out = std.base64.standard.Encoder.encode(&enc, rest[0..taken]);
            bw.writeAll(out) catch return error.LineTooLong;
        }
        bw.writeAll("?=") catch return error.LineTooLong;
        try f.token(bw.buffered());
        q_rest -= qCost(rest[0..taken]);
        rest = rest[taken..];
    }
}

/// Encoded width of one source sequence under Q. A space becomes `_`, one
/// octet — forgetting that makes every ASCII-mostly subject pick B.
fn qCost(seq: []const u8) usize {
    var n: usize = 0;
    for (seq) |c| n += if (c != ' ' and needsEncoding(c)) @as(usize, 3) else 1;
    return n;
}

fn writeQWord(w: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    for (text) |c| {
        if (c == ' ') {
            try w.writeByte('_');
        } else if (needsEncoding(c)) {
            try w.print("={X:0>2}", .{c});
        } else {
            try w.writeByte(c);
        }
    }
}

// ── headers ────────────────────────────────────────────────────────────────

/// An unstructured header (`Subject`, `Comments`, …): encoded-word encoded when
/// it is not plain ASCII, folded at whitespace either way.
pub fn writeUnstructured(w: *std.Io.Writer, name: []const u8, value: []const u8, opts: Options) HeaderError!void {
    if (!validHeaderName(name)) return error.InvalidHeaderName;
    try checkValue(value);
    var f: Folder = .init(w, opts);
    try f.raw(name);
    try f.raw(":");
    if (headerTextNeedsEncoding(value)) {
        try writeEncodedWords(&f, value, opts);
    } else {
        var it = std.mem.tokenizeAny(u8, value, " \t");
        while (it.next()) |tok| try f.token(tok);
    }
    try f.finishLine();
}

/// A header whose value is already in its final form (`Content-Type`,
/// `MIME-Version`, a caller-supplied `raw` header). Folded at whitespace, never
/// encoded.
pub fn writeRawHeader(w: *std.Io.Writer, name: []const u8, value: []const u8, opts: Options) HeaderError!void {
    if (!validHeaderName(name)) return error.InvalidHeaderName;
    try checkValue(value);
    var f: Folder = .init(w, opts);
    try f.raw(name);
    try f.raw(":");
    var it = std.mem.tokenizeAny(u8, value, " \t");
    while (it.next()) |tok| try f.token(tok);
    try f.finishLine();
}

/// Writes `name ":" value CRLF` with `value` exactly as given — no whitespace
/// collapsing, no folding of its own — for bytes that are already final (a
/// DKIM signature under `simple` canonicalization, RFC 6376 §3.4.1). `value`
/// may be pre-folded, but only as RFC 5322 §2.2.3 folding: CRLF directly
/// followed by SP or HTAB. Any other CR, LF, or a NUL is
/// `error.ControlCharacterInHeader` (injection); a physical line over
/// `opts.max_line` is `error.LineTooLong`.
pub fn writeVerbatimHeader(w: *std.Io.Writer, name: []const u8, value: []const u8, opts: Options) HeaderError!void {
    if (!validHeaderName(name)) return error.InvalidHeaderName;
    var line_len: usize = name.len + 1;
    var i: usize = 0;
    while (i < value.len) : (i += 1) {
        const c = value[i];
        if (c == 0 or c == '\n') return error.ControlCharacterInHeader;
        if (c == '\r') {
            if (i + 2 >= value.len or value[i + 1] != '\n' or (value[i + 2] != ' ' and value[i + 2] != '\t'))
                return error.ControlCharacterInHeader;
            i += 1; // the LF; the WSP starts the next line
            line_len = 0;
            continue;
        }
        line_len += 1;
        if (line_len > opts.max_line) return error.LineTooLong;
    }
    try w.writeAll(name);
    try w.writeAll(":");
    try w.writeAll(value);
    try w.writeAll("\r\n");
}

/// One mailbox: an addr-spec plus an optional display name.
pub const Address = struct {
    name: ?[]const u8 = null,
    addr: []const u8,
};

fn nameNeedsQuoting(s: []const u8) bool {
    for (s) |c| {
        switch (c) {
            // RFC 5322 §3.2.3 specials, plus anything that would need folding
            // help.
            '(', ')', '<', '>', '[', ']', ':', ';', '@', '\\', ',', '.', '"' => return true,
            else => {},
        }
        if (c < 33 and c != ' ') return true;
    }
    return false;
}

fn writeQuotedName(f: *Folder, s: []const u8) HeaderError!void {
    var buf: [512]u8 = undefined;
    var bw: std.Io.Writer = .fixed(&buf);
    bw.writeByte('"') catch return error.LineTooLong;
    for (s) |c| {
        if (c == '"' or c == '\\') bw.writeByte('\\') catch return error.LineTooLong;
        bw.writeByte(c) catch return error.LineTooLong;
    }
    bw.writeByte('"') catch return error.LineTooLong;
    try f.token(bw.buffered());
}

/// Write one address through the folder. `trailing` is appended with no fold
/// opportunity (the comma of an address list).
pub fn writeAddress(f: *Folder, a: Address, trailing: []const u8, opts: Options) HeaderError!void {
    try checkValue(a.addr);
    command.validateMailbox(a.addr, .{}, true) catch |e| return switch (e) {
        error.ControlCharacterInArgument => error.ControlCharacterInHeader,
        else => error.InvalidAddress,
    };
    if (a.name) |n| {
        try checkValue(n);
        if (headerTextNeedsEncoding(n)) {
            try writeEncodedWords(f, n, opts);
        } else if (nameNeedsQuoting(n)) {
            try writeQuotedName(f, n);
        } else {
            var it = std.mem.tokenizeAny(u8, n, " \t");
            var any = false;
            while (it.next()) |tok| {
                try f.token(tok);
                any = true;
            }
            if (!any) {
                // A name of only whitespace behaves as no name at all.
                var buf: [512]u8 = undefined;
                const angle = std.mem.print(&buf, "<{s}>{s}", .{ a.addr, trailing }) catch return error.LineTooLong;
                try f.token(angle);
                return;
            }
        }
        var buf: [512]u8 = undefined;
        const angle = std.mem.print(&buf, "<{s}>{s}", .{ a.addr, trailing }) catch return error.LineTooLong;
        try f.token(angle);
    } else {
        var buf: [512]u8 = undefined;
        const bare = std.mem.print(&buf, "{s}{s}", .{ a.addr, trailing }) catch return error.LineTooLong;
        try f.token(bare);
    }
}

/// An address-list header (`From`, `To`, `Cc`, `Reply-To`).
pub fn writeAddressList(w: *std.Io.Writer, name: []const u8, list: []const Address, opts: Options) HeaderError!void {
    if (!validHeaderName(name)) return error.InvalidHeaderName;
    if (list.len == 0) return;
    var f: Folder = .init(w, opts);
    try f.raw(name);
    try f.raw(":");
    for (list, 0..) |a, i| {
        try writeAddress(&f, a, if (i + 1 < list.len) "," else "", opts);
    }
    try f.finishLine();
}

// ── RFC 5322 §3.3 dates ────────────────────────────────────────────────────

/// A point in time as the composer needs it: the epoch second plus the UTC
/// offset to display. No clock is read anywhere in this module — the caller
/// supplies both, so a rendered message is reproducible.
pub const DateTime = struct {
    unix: i64,
    offset_minutes: i32 = 0,
};

/// `Tue, 22 Jul 2026 10:00:00 +0200` — RFC 5322 §3.3 `date-time`, written by
/// `datefmt.bufRfc2822`. A date it cannot represent (year outside 0..9999,
/// an offset of a day or more) is `error.WriteFailed`.
pub fn writeDate(w: *std.Io.Writer, dt: DateTime) std.Io.Writer.Error!void {
    // Saturating: an instant within a day of the i64 range stays out of `datefmt`'s year range (so
    // `error.WriteFailed`) instead of trapping on the sum.
    const local = dt.unix +| @as(i64, dt.offset_minutes) * 60;
    const days = @divFloor(local, 86400);
    const rem: u32 = @intCast(@mod(local, 86400)); // [0, 86399]; `days * 86400` overflows at minInt(i64)
    var parts = datefmt.epochDayToYmd(days);
    parts.hour = rem / 3600;
    parts.minute = rem % 3600 / 60;
    parts.second = rem % 60;
    parts.off_min = dt.offset_minutes;
    var buf: [datefmt.rfc2822_len]u8 = undefined;
    datefmt.bufRfc2822(&buf, parts) catch return error.WriteFailed;
    try w.writeAll(&buf);
}

pub fn formatDate(buf: []u8, dt: DateTime) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    writeDate(&w, dt) catch return buf[0..0];
    return w.buffered();
}

// ── content transfer encodings ─────────────────────────────────────────────

/// RFC 2045 §6.7. Writes CRLF-separated lines with **no trailing CRLF** (the
/// caller supplies whatever separator comes next — for a MIME part that is the
/// CRLF belonging to the boundary delimiter).
pub fn writeQuotedPrintable(w: *std.Io.Writer, body: []const u8) std.Io.Writer.Error!void {
    var col: usize = 0;
    var i: usize = 0;
    // Deferred whitespace: a SP/TAB is only safe once a non-whitespace byte
    // follows it on the same line (§6.7 rule 3).
    var held: ?u8 = null;

    while (i < body.len) : (i += 1) {
        const c = body[i];
        const is_eol = c == '\n' or (c == '\r' and i + 1 < body.len and body[i + 1] == '\n');
        if (is_eol) {
            if (held) |h| {
                // Trailing whitespace must be encoded so it survives transport.
                if (col + 3 > 75) {
                    try w.writeAll("=\r\n");
                    col = 0;
                }
                try w.print("={X:0>2}", .{h});
                held = null;
            }
            try w.writeAll("\r\n");
            col = 0;
            if (c == '\r') i += 1;
            continue;
        }
        if (held) |h| {
            if (col + 1 > 75) {
                try w.writeAll("=\r\n");
                col = 0;
            }
            try w.writeByte(h);
            col += 1;
            held = null;
        }
        if (c == ' ' or c == '\t') {
            held = c;
            continue;
        }
        const literal = c >= 33 and c <= 126 and c != '=';
        const width: usize = if (literal) 1 else 3;
        if (col + width > 75) {
            try w.writeAll("=\r\n");
            col = 0;
        }
        if (literal) {
            try w.writeByte(c);
        } else {
            try w.print("={X:0>2}", .{c});
        }
        col += width;
    }
    if (held) |h| {
        if (col + 3 > 75) try w.writeAll("=\r\n");
        try w.print("={X:0>2}", .{h});
    }
}

/// RFC 2045 §6.8 — 76-column base64, no trailing CRLF.
pub fn writeBase64(w: *std.Io.Writer, data: []const u8) std.Io.Writer.Error!void {
    const enc = std.base64.standard.Encoder;
    var buf: [80]u8 = undefined;
    var i: usize = 0;
    var first = true;
    while (i < data.len) : (i += 57) {
        const chunk = data[i..@min(i + 57, data.len)];
        const out = enc.encode(&buf, chunk);
        if (!first) try w.writeAll("\r\n");
        try w.writeAll(out);
        first = false;
    }
}

/// Copy `body` with every line ending normalised to CRLF — the `7bit`/`8bit`
/// path. Nothing is added or removed at the end: the part's own trailing CRLF
/// (or absence of one) is preserved, because the CRLF that precedes a MIME
/// boundary delimiter belongs to the delimiter (RFC 2046 §5.1.1), not to the
/// body, and `message.zig` adds exactly that one.
pub fn writeVerbatimCrlf(w: *std.Io.Writer, body: []const u8) std.Io.Writer.Error!void {
    var i: usize = 0;
    while (i < body.len) : (i += 1) {
        const c = body[i];
        if (c == '\r' or c == '\n') {
            if (c == '\r' and i + 1 < body.len and body[i + 1] == '\n') i += 1;
            try w.writeAll("\r\n");
            continue;
        }
        try w.writeByte(c);
    }
}

/// Every line of `bytes` must be at most `max` octets (RFC 5322 §2.1.1). Run on
/// the finished message: enforcement, not an assumption.
pub fn checkLineLengths(bytes: []const u8, max: usize) error{LineTooLong}!void {
    var start: usize = 0;
    var i: usize = 0;
    while (i < bytes.len) : (i += 1) {
        if (bytes[i] == '\n') {
            var end = i;
            if (end > start and bytes[end - 1] == '\r') end -= 1;
            if (end - start > max) return error.LineTooLong;
            start = i + 1;
        }
    }
    if (bytes.len - start > max) return error.LineTooLong;
}

// ── tests ──────────────────────────────────────────────────────────────────

fn renderHeader(gpa: std.mem.Allocator, comptime f: anytype, args: anytype) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try @call(.auto, f, .{&aw.writer} ++ args);
    return aw.toOwnedSlice();
}

test "formatDate: four-digit years (RFC 5322 §3.3) and dates it cannot represent" {
    var buf: [64]u8 = undefined;
    // Year 999 is padded to four digits.
    try testing.expectEqualStrings("Tue, 01 Jan 0999 00:00:00 +0000", formatDate(&buf, .{ .unix = -30641760000 }));
    // Year 10000, a negative year and an offset of a day or more fail: empty.
    try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = 253402300800 }));
    try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = -62167219201 }));
    try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = 0, .offset_minutes = 1440 }));
    try testing.expectEqualStrings("Fri, 31 Dec 9999 23:59:59 +0000", formatDate(&buf, .{ .unix = 253402300799 }));
    // An instant at the i64 range with a zone offset is not a date either (the sum used to overflow).
    try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = std.math.maxInt(i64), .offset_minutes = 1 }));
    try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = std.math.minInt(i64), .offset_minutes = -1 }));
    try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = std.math.maxInt(i64) }));
    // Saturation never lands on a printable date: every instant within two days of either end of the
    // i64 range, with any offset, is the empty string (its year is ~2.9e11, far past 9999).
    for ([_]i64{ 0, 1, 86399, 86400, 172800 }) |d| for ([_]i32{ -1439, -1, 0, 1, 1439 }) |off| {
        try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = std.math.maxInt(i64) - d, .offset_minutes = off }));
        try testing.expectEqualStrings("", formatDate(&buf, .{ .unix = std.math.minInt(i64) + d, .offset_minutes = off }));
    };
}

test "RFC 5322 §3.3 date formatting, including negative offsets and epoch edges" {
    var buf: [64]u8 = undefined;
    // 2026-07-22T10:00:00Z is a Wednesday.
    try testing.expectEqualStrings("Wed, 22 Jul 2026 10:00:00 +0000", formatDate(&buf, .{ .unix = 1784714400 }));
    try testing.expectEqualStrings("Wed, 22 Jul 2026 12:00:00 +0200", formatDate(&buf, .{ .unix = 1784714400, .offset_minutes = 120 }));
    try testing.expectEqualStrings("Wed, 22 Jul 2026 05:30:00 -0430", formatDate(&buf, .{ .unix = 1784714400, .offset_minutes = -270 }));
    try testing.expectEqualStrings("Thu, 01 Jan 1970 00:00:00 +0000", formatDate(&buf, .{ .unix = 0 }));
    try testing.expectEqualStrings("Wed, 31 Dec 1969 23:59:59 +0000", formatDate(&buf, .{ .unix = -1 }));
    // A leap day, and the 2038 boundary.
    try testing.expectEqualStrings("Sat, 29 Feb 2020 12:00:00 +0000", formatDate(&buf, .{ .unix = 1582977600 }));
    try testing.expectEqualStrings("Tue, 19 Jan 2038 03:14:08 +0000", formatDate(&buf, .{ .unix = 2147483648 }));
}

test "an ASCII header folds at whitespace and never exceeds the limits" {
    const gpa = testing.allocator;
    const long = "The quick brown fox jumps over the lazy dog and keeps on jumping " ++
        "until the line is much longer than seventy-eight characters wide";
    const out = try renderHeader(gpa, writeUnstructured, .{ "Subject", long, Options{} });
    defer gpa.free(out);
    try checkLineLengths(out, 998);
    var it = std.mem.splitSequence(u8, out[0 .. out.len - 2], "\r\n");
    var n: usize = 0;
    while (it.next()) |l| : (n += 1) {
        try testing.expect(l.len <= 78);
        if (n > 0) try testing.expect(l[0] == ' '); // continuation lines are folded
    }
    try testing.expect(n > 1);
    // Unfolding (RFC 5322 §2.2.3) removes the CRLF and keeps the WSP that
    // followed it, so the original text comes back exactly.
    var unfolded: std.ArrayList(u8) = .empty;
    defer unfolded.deinit(gpa);
    var it2 = std.mem.splitSequence(u8, out[0 .. out.len - 2], "\r\n");
    while (it2.next()) |l| try unfolded.appendSlice(gpa, l);
    try testing.expectEqualStrings("Subject: " ++ long, unfolded.items);
}

test "a short header is one line" {
    const gpa = testing.allocator;
    const out = try renderHeader(gpa, writeUnstructured, .{ "Subject", "hello", Options{} });
    defer gpa.free(out);
    try testing.expectEqualStrings("Subject: hello\r\n", out);
}

test "header injection through a value is refused" {
    const gpa = testing.allocator;
    try testing.expectError(error.ControlCharacterInHeader, renderHeader(gpa, writeUnstructured, .{ "Subject", "hi\r\nBcc: victim@example.net", Options{} }));
    try testing.expectError(error.ControlCharacterInHeader, renderHeader(gpa, writeUnstructured, .{ "Subject", "hi\nX: y", Options{} }));
    try testing.expectError(error.ControlCharacterInHeader, renderHeader(gpa, writeUnstructured, .{ "Subject", "hi\x00", Options{} }));
    try testing.expectError(error.InvalidHeaderName, renderHeader(gpa, writeUnstructured, .{ "Sub:ject", "hi", Options{} }));
    try testing.expectError(error.InvalidHeaderName, renderHeader(gpa, writeUnstructured, .{ "", "hi", Options{} }));
    try testing.expectError(error.InvalidHeaderName, renderHeader(gpa, writeUnstructured, .{ "Sub ject", "hi", Options{} }));
}

test "a token that cannot be folded below the hard limit is an error" {
    const gpa = testing.allocator;
    const monster = strRepeat("A", 1200);
    try testing.expectError(error.LineTooLong, renderHeader(gpa, writeUnstructured, .{ "Subject", monster, Options{} }));
    // ...but a 900-octet token is legal, ugly as it is.
    const big = try renderHeader(gpa, writeUnstructured, .{ "Subject", strRepeat("A", 900), Options{} });
    defer gpa.free(big);
    try checkLineLengths(big, 998);
}

// P-19: a `fold_at` too small to fit `writeEncodedWords`'s fixed overhead
// (`"=?" + charset + "?B?" + payload + "?="`) underflowed `usize` arithmetic
// instead of erroring out. `Options.fold_at` is a public, caller-set field
// reachable from `Client.sendMessage` through `message.RenderOptions.mime`,
// with nothing validating it anywhere in the module.
test "a fold_at too small for the encoded-word overhead is a clean error, not an underflow" {
    const gpa = testing.allocator;
    // The audit's reproducer: non-ASCII text forces an encoded word; fold_at
    // = 10 leaves less room than the "=?utf-8?B??=" overhead (12 octets).
    try testing.expectError(
        error.LineTooLong,
        renderHeader(gpa, writeUnstructured, .{ "Subject", "žluťoučký kůň", Options{ .fold_at = 10 } }),
    );
    // fold_at below 2 hits the `fold_at - 2` subtraction directly.
    try testing.expectError(
        error.LineTooLong,
        renderHeader(gpa, writeUnstructured, .{ "Subject", "žluťoučký kůň", Options{ .fold_at = 1 } }),
    );
    try testing.expectError(
        error.LineTooLong,
        renderHeader(gpa, writeUnstructured, .{ "Subject", "žluťoučký kůň", Options{ .fold_at = 0 } }),
    );
    // A fold_at with just enough room still works.
    const out = try renderHeader(gpa, writeUnstructured, .{ "Subject", "žluťoučký kůň", Options{ .fold_at = 20 } });
    defer gpa.free(out);
    try testing.expect(std.mem.find(u8, out, "=?utf-8?") != null);
}

test "RFC 2047: non-ASCII subjects become encoded words under 76 octets" {
    const gpa = testing.allocator;
    const out = try renderHeader(gpa, writeUnstructured, .{ "Subject", "Příliš žluťoučký kůň úpěl ďábelské ódy", Options{} });
    defer gpa.free(out);
    try checkLineLengths(out, 998);
    try testing.expect(std.mem.startsWith(u8, out, "Subject: =?utf-8?"));
    var it = std.mem.splitSequence(u8, out[0 .. out.len - 2], "\r\n");
    while (it.next()) |l| {
        try testing.expect(l.len <= 78);
        // Every encoded word is at most 75 octets (RFC 2047 §2).
        var wit = std.mem.tokenizeAny(u8, l, " ");
        while (wit.next()) |word| {
            if (std.mem.startsWith(u8, word, "=?")) try testing.expect(word.len <= 75);
        }
    }
}

test "RFC 2047: a UTF-8 sequence is never split across two encoded words" {
    const gpa = testing.allocator;
    // 120 two-octet characters — long enough to need several words.
    const text = strRepeat("á", 120);
    const out = try renderHeader(gpa, writeUnstructured, .{ "Subject", text, Options{} });
    defer gpa.free(out);
    // Decode every word and concatenate: the result must be the input.
    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(gpa);
    var it = std.mem.tokenizeAny(u8, out, " \r\n");
    while (it.next()) |word| {
        if (!std.mem.startsWith(u8, word, "=?")) continue;
        try decodeEncodedWord(gpa, word, &joined);
    }
    try testing.expectEqualStrings(text, joined.items);
    try testing.expect(std.unicode.utf8ValidateSlice(joined.items));
}

test "RFC 2047: B and Q are both produced and both decode" {
    const gpa = testing.allocator;
    // Mostly-ASCII text prefers Q...
    const q = try renderHeader(gpa, writeUnstructured, .{ "Subject", "Hello wörld", Options{} });
    defer gpa.free(q);
    try testing.expect(std.mem.find(u8, q, "?Q?") != null);
    // ...text that is almost all non-ASCII prefers B.
    const b = try renderHeader(gpa, writeUnstructured, .{ "Subject", "ěščřžýáíé", Options{} });
    defer gpa.free(b);
    try testing.expect(std.mem.find(u8, b, "?B?") != null);

    for ([_][]const u8{ q, b }) |out| {
        var joined: std.ArrayList(u8) = .empty;
        defer joined.deinit(gpa);
        var it = std.mem.tokenizeAny(u8, out, " \r\n");
        while (it.next()) |word| {
            if (std.mem.startsWith(u8, word, "=?")) try decodeEncodedWord(gpa, word, &joined);
        }
        try testing.expect(joined.items.len != 0);
    }
    try testing.expect(std.mem.find(u8, q, "w=C3=B6rld") != null);
}

test "a literal '=?' in an ASCII subject is encoded so it is not read back as a word" {
    const gpa = testing.allocator;
    const out = try renderHeader(gpa, writeUnstructured, .{ "Subject", "=?utf-8?B?bm90IHJlYWxseQ==?=", Options{} });
    defer gpa.free(out);
    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(gpa);
    var it = std.mem.tokenizeAny(u8, out, " \r\n");
    while (it.next()) |word| {
        if (std.mem.startsWith(u8, word, "=?")) try decodeEncodedWord(gpa, word, &joined);
    }
    try testing.expectEqualStrings("=?utf-8?B?bm90IHJlYWxseQ==?=", joined.items);
}

/// Minimal RFC 2047 decoder, used only by tests as the inverse oracle.
fn decodeEncodedWord(gpa: std.mem.Allocator, word: []const u8, out: *std.ArrayList(u8)) !void {
    try testing.expect(std.mem.startsWith(u8, word, "=?"));
    try testing.expect(std.mem.endsWith(u8, word, "?="));
    const inner = word[2 .. word.len - 2];
    const q1 = std.mem.findScalar(u8, inner, '?').?;
    const q2 = std.mem.findScalarPos(u8, inner, q1 + 1, '?').?;
    const enc = inner[q1 + 1 .. q2];
    const payload = inner[q2 + 1 ..];
    if (enc[0] == 'B' or enc[0] == 'b') {
        const n = try std.base64.standard.Decoder.calcSizeForSlice(payload);
        const buf = try gpa.alloc(u8, n);
        defer gpa.free(buf);
        try std.base64.standard.Decoder.decode(buf, payload);
        try out.appendSlice(gpa, buf);
    } else {
        var i: usize = 0;
        while (i < payload.len) : (i += 1) {
            if (payload[i] == '_') {
                try out.append(gpa, ' ');
            } else if (payload[i] == '=') {
                const v = try std.fmt.parseInt(u8, payload[i + 1 ..][0..2], 16);
                try out.append(gpa, v);
                i += 2;
            } else {
                try out.append(gpa, payload[i]);
            }
        }
    }
}

test "F4 regression: writeAddressList refuses an addr that would forge a second recipient" {
    // Before the fix, `writeAddress`/`writeAddressList` validated only
    // CR/LF/NUL and then interpolated `addr` straight into `"<{s}>{s}"` --
    // an `addr` of `a@x.test>, <victim@y.test` produced `To: <a@x.test>,
    // <victim@y.test>`, a forged second visible recipient, for any caller
    // using this layer directly (`message.writeAddrHeader` already closed
    // this via `command.validateMailbox`, but `mime` is documented as
    // "each usable on its own" -- wave-2 audit finding `smtp` F4).
    const gpa = testing.allocator;
    const hostile = Address{ .addr = "a@x.test>, <victim@y.test" };
    try testing.expectError(
        error.InvalidAddress,
        renderHeader(gpa, writeAddressList, .{ "To", &[_]Address{hostile}, Options{} }),
    );
}

test "address headers: display names plain, quoted and encoded" {
    const gpa = testing.allocator;
    {
        const out = try renderHeader(gpa, writeAddressList, .{ "From", &[_]Address{.{ .name = "Alice Example", .addr = "alice@example.com" }}, Options{} });
        defer gpa.free(out);
        try testing.expectEqualStrings("From: Alice Example <alice@example.com>\r\n", out);
    }
    {
        // A '.' or a ',' in a display name forces a quoted-string.
        const out = try renderHeader(gpa, writeAddressList, .{ "From", &[_]Address{.{ .name = "Example, Dr. A", .addr = "alice@example.com" }}, Options{} });
        defer gpa.free(out);
        try testing.expectEqualStrings("From: \"Example, Dr. A\" <alice@example.com>\r\n", out);
    }
    {
        const out = try renderHeader(gpa, writeAddressList, .{ "To", &[_]Address{.{ .addr = "bob@example.net" }}, Options{} });
        defer gpa.free(out);
        try testing.expectEqualStrings("To: bob@example.net\r\n", out);
    }
    {
        const out = try renderHeader(gpa, writeAddressList, .{ "To", &[_]Address{.{ .name = "Bůh", .addr = "b@example.net" }}, Options{} });
        defer gpa.free(out);
        try testing.expect(std.mem.find(u8, out, "=?utf-8?") != null);
        try testing.expect(std.mem.find(u8, out, "<b@example.net>") != null);
    }
    {
        // A name containing a quote is escaped, not dropped.
        const out = try renderHeader(gpa, writeAddressList, .{ "To", &[_]Address{.{ .name = "Say \"hi\"", .addr = "b@example.net" }}, Options{} });
        defer gpa.free(out);
        try testing.expectEqualStrings("To: \"Say \\\"hi\\\"\" <b@example.net>\r\n", out);
    }
}

test "a long address list folds between addresses and keeps every comma" {
    const gpa = testing.allocator;
    const list = [_]Address{
        .{ .name = "Recipient One", .addr = "one@example.com" },
        .{ .name = "Recipient Two", .addr = "two@example.com" },
        .{ .name = "Recipient Three", .addr = "three@example.com" },
        .{ .addr = "four@example.com" },
    };
    const out = try renderHeader(gpa, writeAddressList, .{ "To", &list, Options{} });
    defer gpa.free(out);
    try checkLineLengths(out, 998);
    var it = std.mem.splitSequence(u8, out[0 .. out.len - 2], "\r\n");
    while (it.next()) |l| try testing.expect(l.len <= 78);
    try testing.expectEqual(@as(usize, 3), std.mem.count(u8, out, ","));
    try testing.expect(std.mem.find(u8, out, "<four@example.com>") == null);
    try testing.expect(std.mem.find(u8, out, "four@example.com") != null);
}

test "quoted-printable: the RFC 2045 §6.7 rules" {
    const gpa = testing.allocator;
    const cases = [_]struct { in: []const u8, want: []const u8 }{
        .{ .in = "hello", .want = "hello" },
        .{ .in = "a=b", .want = "a=3Db" },
        .{ .in = "caf\xc3\xa9", .want = "caf=C3=A9" },
        // Trailing whitespace must be encoded (rule 3).
        .{ .in = "trailing \r\nnext", .want = "trailing=20\r\nnext" },
        .{ .in = "tab\t\r\n", .want = "tab=09\r\n" },
        // Interior whitespace stays literal.
        .{ .in = "a b\tc", .want = "a b\tc" },
        // Bare LF is a hard line break.
        .{ .in = "one\ntwo", .want = "one\r\ntwo" },
        // A control character is encoded.
        .{ .in = "bell\x07", .want = "bell=07" },
    };
    for (cases) |c| {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        try writeQuotedPrintable(&aw.writer, c.in);
        try testing.expectEqualStrings(c.want, aw.written());
    }
}

test "quoted-printable soft breaks never exceed 76 columns nor split a triple" {
    const gpa = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    // Non-ASCII throughout, so every character is three octets encoded.
    try writeQuotedPrintable(&aw.writer, strRepeat("ř", 200));
    var it = std.mem.splitSequence(u8, aw.written(), "\r\n");
    while (it.next()) |l| {
        try testing.expect(l.len <= 76);
        // A soft break ends the line with '=' and the rest must be whole
        // triples: no line may end with a partial "=X".
        const body = if (std.mem.endsWith(u8, l, "=")) l[0 .. l.len - 1] else l;
        try testing.expect(body.len % 3 == 0);
    }
    // Decoding gives the input back.
    const back = try decodeQuotedPrintable(gpa, aw.written());
    defer gpa.free(back);
    try testing.expectEqualStrings(strRepeat("ř", 200), back);
}

fn decodeQuotedPrintable(gpa: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '=') {
            if (i + 2 < s.len and s[i + 1] == '\r' and s[i + 2] == '\n') {
                i += 2;
                continue;
            }
            const v = try std.fmt.parseInt(u8, s[i + 1 ..][0..2], 16);
            try out.append(gpa, v);
            i += 2;
        } else {
            try out.append(gpa, s[i]);
        }
    }
    return out.toOwnedSlice(gpa);
}

test "base64 bodies are 76-column and decode back" {
    const gpa = testing.allocator;
    var data: [500]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i * 7 + 3);
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try writeBase64(&aw.writer, &data);
    var it = std.mem.splitSequence(u8, aw.written(), "\r\n");
    while (it.next()) |l| try testing.expect(l.len <= 76);
    try testing.expect(!std.mem.endsWith(u8, aw.written(), "\r\n"));

    var joined: std.ArrayList(u8) = .empty;
    defer joined.deinit(gpa);
    var it2 = std.mem.splitSequence(u8, aw.written(), "\r\n");
    while (it2.next()) |l| try joined.appendSlice(gpa, l);
    const n = try std.base64.standard.Decoder.calcSizeForSlice(joined.items);
    const back = try gpa.alloc(u8, n);
    defer gpa.free(back);
    try std.base64.standard.Decoder.decode(back, joined.items);
    try testing.expectEqualSlices(u8, &data, back);
}

test "checkLineLengths finds the offending line" {
    try checkLineLengths("short\r\nalso short\r\n", 998);
    try testing.expectError(error.LineTooLong, checkLineLengths("ok\r\n" ++ strRepeat("A", 999) ++ "\r\n", 998));
    try testing.expectError(error.LineTooLong, checkLineLengths(strRepeat("A", 999), 998));
    try checkLineLengths(strRepeat("A", 998), 998);
}

/// `testkit.fuzz.seed`, aliased so the corpus below reads as the header values
/// it is. A corpus entry is not the frame: `Smith.slice` reads a little-endian
/// `u32` length first, so a raw value would arrive minus its own first four
/// octets. `testkit/src/fuzz.zig` carries the other two hazards.
const seed = @import("testkit").fuzz.seed;

/// Header values, in the format `Smith.slice` reads. The harness hands each
/// one to `writeUnstructured`, to an address list's display name, and to the
/// quoted-printable encoder.
///
/// The three branches that decide what this module does are all
/// content-dependent: pure ASCII is emitted verbatim, non-ASCII forces an
/// RFC 2047 encoded word (Q or B, whichever is shorter), and a CR/LF/NUL is a
/// header-injection refusal. Uniform random octets land in the non-ASCII
/// branch almost always and in the other two almost never, so a corpus is what
/// makes the folding and the injection guard reachable at all.
const header_seeds = [_][]const u8{
    seed("hello"), // plain ASCII, short enough not to fold
    seed("Hello wörld"), // one non-ASCII octet: the Q-encoded word is shorter
    seed("ěščřžýáíé"), // all non-ASCII: the B-encoded word is shorter
    seed("žluťoučký kůň"), // the P-19 reproducer's text
    seed("Příliš žluťoučký kůň úpěl ďábelské ódy"), // long enough to fold across encoded words
    seed("=?utf-8?B?bm90IHJlYWxseQ==?="), // a value that already looks like an encoded word
    seed("Alice Example"), // a display name needing no quoting
    seed("Example, Dr. A"), // a display name whose comma forces quoting
    seed("Say \"hi\""), // a display name with a quote to escape
    seed("Bůh"), // a non-ASCII display name
    seed("hi\r\nBcc: victim@example.net"), // ControlCharacterInHeader: the injection attempt
    seed("hi\nX: y"), // ControlCharacterInHeader: a bare LF
    seed("hi\x00"), // ControlCharacterInHeader: a NUL
    seed(strRepeat("A", 300)), // exactly the harness buffer: one unfoldable token
    seed(strRepeat(" ", 100)), // nothing but fold points
    seed(strRepeat("=", 100)), // every octet quoted-printable must escape
    seed(strRepeat("ř", 100)), // 200 octets of two-octet UTF-8: the QP soft-break path
};

test "fuzz: arbitrary header text never crashes and never emits a bare CR/LF" {
    try testing.fuzz({}, fuzzHeaders, .{ .corpus = &header_seeds });
}

fn fuzzHeaders(_: void, smith: *std.testing.Smith) !void {
    const gpa = testing.allocator;
    var raw: [300]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(raw.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and every renderer was called with an empty
    // value, with the seed sitting unread in `raw`.
    const len = smith.slice(&raw);
    const value = raw[0..len];

    if (renderHeader(gpa, writeUnstructured, .{ "Subject", value, Options{} })) |out| {
        defer gpa.free(out);
        try checkLineLengths(out, 998);
        // Every CR must be followed by LF and every LF preceded by CR.
        for (out, 0..) |c, i| {
            if (c == '\r') std.debug.assert(i + 1 < out.len and out[i + 1] == '\n');
            if (c == '\n') std.debug.assert(i > 0 and out[i - 1] == '\r');
        }
    } else |_| {}

    if (renderHeader(gpa, writeAddressList, .{ "To", &[_]Address{.{ .name = value, .addr = "a@example.com" }}, Options{} })) |out| {
        defer gpa.free(out);
        try checkLineLengths(out, 998);
    } else |_| {}

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try writeQuotedPrintable(&aw.writer, value);
    var it = std.mem.splitSequence(u8, aw.written(), "\r\n");
    while (it.next()) |l| std.debug.assert(l.len <= 76);
}

test "corpus: every header seed reaches the renderers, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment. A seed
    // longer than the harness's buffer reads back EMPTY (`Smith.slice` falls
    // back to the range minimum), which is silent everywhere else.
    //
    // ⚠ "Accepted" alone would be a bad guard here for the reason
    // `bacnet/service` was: rendering `Subject: ` with an empty value succeeds,
    // so the collapsed harness's single execution looked healthy. The second
    // count is the one that says the encoder did work: how many seeds produced
    // an RFC 2047 encoded word. It goes to zero the moment the non-ASCII path
    // stops being taken.
    const gpa = testing.allocator;
    var nonempty: usize = 0;
    var rendered: usize = 0;
    var encoded_words: usize = 0;
    for (header_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [300]u8 = undefined;
        const len = smith.slice(&raw);
        if (len != 0) nonempty += 1;
        const value = raw[0..len];
        if (renderHeader(gpa, writeUnstructured, .{ "Subject", value, Options{} })) |out| {
            defer gpa.free(out);
            rendered += 1;
            if (std.mem.find(u8, out, "=?utf-8?") != null) encoded_words += 1;
        } else |_| {}
    }
    try testing.expectEqual(header_seeds.len, nonempty);
    // Measured: 0 of 17 seeds non-empty before the draw was fixed
    // and every renderer saw the empty value; 17 of 17 after.
    try testing.expectEqual(@as(usize, 14), rendered);
    try testing.expectEqual(@as(usize, 7), encoded_words);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "Folder: widths are inclusive at fold_at and max_line, and every step keeps the count" {
    const h = struct {
        const FoldKind = enum { raw, token, append, fold, finish };
        const FoldStep = struct { k: FoldKind, s: []const u8 = "" };
        fn sRaw(s: []const u8) FoldStep {
            return .{ .k = .raw, .s = s };
        }
        fn sTok(s: []const u8) FoldStep {
            return .{ .k = .token, .s = s };
        }
        fn sApp(s: []const u8) FoldStep {
            return .{ .k = .append, .s = s };
        }
        const sFold: FoldStep = .{ .k = .fold };
        const sFin: FoldStep = .{ .k = .finish };

        fn foldRun(opts: Options, steps: []const FoldStep, w: *std.Io.Writer) HeaderError!void {
            var f: Folder = .init(w, opts);
            for (steps) |st| switch (st.k) {
                .raw => try f.raw(st.s),
                .token => try f.token(st.s),
                .append => try f.append(st.s),
                .fold => try f.forceFold(),
                .finish => try f.finishLine(),
            };
        }

        fn expectFolded(want: []const u8, opts: Options, steps: []const FoldStep) !void {
            var aw: std.Io.Writer.Allocating = .init(testing.allocator);
            defer aw.deinit();
            try foldRun(opts, steps, &aw.writer);
            try testing.expectEqualStrings(want, aw.written());
        }

        fn expectFoldError(want: HeaderError, opts: Options, steps: []const FoldStep) !void {
            var aw: std.Io.Writer.Allocating = .init(testing.allocator);
            defer aw.deinit();
            try testing.expectError(want, foldRun(opts, steps, &aw.writer));
        }
    };
    const sRaw = h.sRaw;
    const sTok = h.sTok;
    const sApp = h.sApp;
    const sFold = h.sFold;
    const sFin = h.sFin;
    const expectFolded = h.expectFolded;
    const expectFoldError = h.expectFoldError;
    const o: Options = .{ .fold_at = 10, .max_line = 15 };
    // raw / a fresh token: exactly max_line fits, one more does not
    try expectFolded("0123456789abcde", o, &.{sRaw("0123456789abcde")});
    try expectFoldError(error.LineTooLong, o, &.{sRaw("0123456789abcdef")});
    try expectFolded("0123456789abcde", o, &.{sTok("0123456789abcde")});
    try expectFoldError(error.LineTooLong, o, &.{sTok("0123456789abcdef")});
    // a fresh token counts toward the line, and clears `fresh`
    try expectFolded("aaaaaa\r\n bbbb", o, &.{ sTok("aaaaaa"), sTok("bbbb") });
    // a fold restarts the count at 1 (the space)
    try expectFolded("aaaaaa\r\n bbbb cc", o, &.{ sTok("aaaaaa"), sTok("bbbb"), sTok("cc") });
    // no fold when len + 1 + token is exactly fold_at
    try expectFolded("ab cdefg", .{ .fold_at = 8, .max_line = 15 }, &.{ sRaw("ab"), sTok("cdefg") });
    try expectFolded("ab\r\n cdefg", .{ .fold_at = 7, .max_line = 15 }, &.{ sRaw("ab"), sTok("cdefg") });
    // a token of max_line - 1 is folded onto a line of its own and fits exactly
    try expectFolded("ab\r\n 12345678", .{ .fold_at = 5, .max_line = 9 }, &.{ sRaw("ab"), sTok("12345678") });
    // append: counts, and is inclusive
    try expectFolded("aaaaaa,,,,,,,,,", o, &.{ sTok("aaaaaa"), sApp(",,,,,,,,,") });
    try expectFoldError(error.LineTooLong, o, &.{ sTok("aaaaaa"), sApp(",,,,,,,,,,") });
    try expectFolded("aaaaaa,,,,\r\n b", o, &.{ sTok("aaaaaa"), sApp(",,,,"), sTok("b") });
    // forceFold: the next token sees a line holding one space, and is not fresh
    try expectFolded("aaaaaa\r\n  bbbb", o, &.{ sTok("aaaaaa"), sFold, sTok("bbbb") });
    try expectFolded("\r\n\r\n  y", o, &.{ sFin, sFold, sTok("y") });
    // finishLine resets the count and makes the next token fresh
    try expectFolded("0123456789\r\n0123456789", o, &.{ sRaw("0123456789"), sFin, sRaw("0123456789") });
    try expectFolded("0123456789\r\nx", o, &.{ sRaw("0123456789"), sFin, sTok("x") });
}

test "encoded words fill their budget exactly, and long Q text is split" {
    const gpa = testing.allocator;
    // Q: "é" (6) + 'a' x 57 = 63 = 75 - 12 fills a word; the rest starts the next one
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    var f: Folder = .init(&aw.writer, .{ .fold_at = 200 });
    const text = "\xc3\xa9" ++ strRepeat("a", 100);
    try writeEncodedWords(&f, text, .{ .fold_at = 200 });
    var it = std.mem.tokenizeAny(u8, aw.written(), " \r\n");
    const w1 = it.next().?;
    try testing.expectEqual(@as(usize, 75), w1.len);
    try testing.expect(std.mem.find(u8, w1, "?Q?") != null);
    while (it.next()) |w| try testing.expect(w.len <= 75);

    // B: charset "utf8" gives a budget of 64; 48 octets of payload encode to exactly 64
    var bw: std.Io.Writer.Allocating = .init(gpa);
    defer bw.deinit();
    var f2: Folder = .init(&bw.writer, .{ .fold_at = 200, .charset = "utf8" });
    try writeEncodedWords(&f2, strRepeat("\xc5\xbe", 30), .{ .fold_at = 200, .charset = "utf8" });
    var it2 = std.mem.tokenizeAny(u8, bw.written(), " \r\n");
    var first_word: std.ArrayList(u8) = .empty;
    defer first_word.deinit(gpa);
    try decodeEncodedWord(gpa, it2.next().?, &first_word);
    try testing.expectEqual(@as(usize, 48), first_word.items.len);

    // a charset name of 64 octets is the longest that leaves room for a word
    const cs64 = strRepeat("c", 64);
    var cw: std.Io.Writer.Allocating = .init(gpa);
    defer cw.deinit();
    var f3: Folder = .init(&cw.writer, .{ .fold_at = 200, .charset = cs64 });
    try writeEncodedWords(&f3, "a", .{ .fold_at = 200, .charset = cs64 });
    var cw2: std.Io.Writer.Allocating = .init(gpa);
    defer cw2.deinit();
    var f4: Folder = .init(&cw2.writer, .{ .fold_at = 200, .charset = cs64 ++ "c" });
    try testing.expectError(error.LineTooLong, writeEncodedWords(&f4, "a", .{ .fold_at = 200, .charset = cs64 ++ "c" }));

    // a word that just fits the room left on the line is not preceded by a fold
    var dw: std.Io.Writer.Allocating = .init(gpa);
    defer dw.deinit();
    var f5: Folder = .init(&dw.writer, .{ .fold_at = 21 });
    try writeEncodedWords(&f5, "a", .{ .fold_at = 21 });
    try testing.expectEqualStrings("=?utf-8?Q?a?=", dw.written());

    // after a fold the room is fold_at - 2; one octet of room is enough for one octet
    var ew: std.Io.Writer.Allocating = .init(gpa);
    defer ew.deinit();
    var f6: Folder = .init(&ew.writer, .{ .fold_at = 15 });
    try writeEncodedWords(&f6, "a", .{ .fold_at = 15 });
    try testing.expectEqualStrings("\r\n  =?utf-8?Q?a?=", ew.written());
}

test "UTF-8 sequences are measured exactly" {
    try testing.expectEqual(@as(usize, 2), utf8Len("\xc3\xa1"));
    try testing.expectEqual(@as(usize, 1), utf8Len("\xc3"));
    try testing.expect(headerTextNeedsEncoding("\x80") and !headerTextNeedsEncoding("~"));
    try testing.expect(isAscii("\x7f") and !isAscii("\x80"));
    try testing.expect(validHeaderName("!a~") and !validHeaderName(" a") and !validHeaderName("a\x7f") and !validHeaderName("a:b"));
    try testing.expect(!nameNeedsQuoting("a!b") and nameNeedsQuoting("a\x01b") and !nameNeedsQuoting("a b"));
}

test "verbatim headers: line ceiling, folds and a CRLF with nothing after it" {
    const gpa = testing.allocator;
    const o: Options = .{ .max_line = 10 };
    {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        try writeVerbatimHeader(&aw.writer, "X", "12345678", o);
        try testing.expectError(error.LineTooLong, writeVerbatimHeader(&aw.writer, "X", "123456789", o));
    }
    {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        // each physical line is within the ceiling; the sum is not
        try writeVerbatimHeader(&aw.writer, "X", "aaaa\r\n bbbb", .{ .max_line = 6 });
        try testing.expectEqualStrings("X:aaaa\r\n bbbb\r\n", aw.written());
        try testing.expectError(error.ControlCharacterInHeader, writeVerbatimHeader(&aw.writer, "X", "a\r\n", o));
        try testing.expectError(error.ControlCharacterInHeader, writeVerbatimHeader(&aw.writer, "X", "a\r", o));
    }
}

test "quoted-printable: soft breaks are exact at column 75" {
    const gpa = testing.allocator;
    const cases = [_]struct { in: []const u8, want: []const u8 }{
        // trailing whitespace at a line end: col + 3 == 75 stays, 76 breaks
        .{ .in = strRepeat("a", 72) ++ " \n", .want = strRepeat("a", 72) ++ "=20\r\n" },
        .{ .in = strRepeat("a", 73) ++ " \n", .want = strRepeat("a", 73) ++ "=\r\n=20\r\n" },
        // whitespace followed by text: the held octet needs col + 1 <= 75
        .{ .in = strRepeat("a", 74) ++ " b", .want = strRepeat("a", 74) ++ " =\r\nb" },
        .{ .in = strRepeat("a", 75) ++ " b", .want = strRepeat("a", 75) ++ "=\r\n b" },
        // a literal octet is column 75 at most; a triple needs three columns
        .{ .in = strRepeat("a", 74) ++ "b", .want = strRepeat("a", 74) ++ "b" },
        .{ .in = strRepeat("a", 75) ++ "b", .want = strRepeat("a", 75) ++ "=\r\nb" },
        .{ .in = strRepeat("a", 72) ++ "\xff", .want = strRepeat("a", 72) ++ "=FF" },
        .{ .in = strRepeat("a", 73) ++ "\xff", .want = strRepeat("a", 73) ++ "=\r\n=FF" },
        // trailing whitespace at the very end
        .{ .in = strRepeat("a", 72) ++ " ", .want = strRepeat("a", 72) ++ "=20" },
        .{ .in = strRepeat("a", 73) ++ " ", .want = strRepeat("a", 73) ++ "=\r\n=20" },
        // the printable range is 33..126 minus '='
        .{ .in = "!~", .want = "!~" },
        // the column restarts after a hard break and after a soft one
        .{ .in = strRepeat("a", 70) ++ "\n" ++ strRepeat("b", 10), .want = strRepeat("a", 70) ++ "\r\n" ++ strRepeat("b", 10) },
        .{ .in = strRepeat("a", 160), .want = strRepeat("a", 75) ++ "=\r\n" ++ strRepeat("a", 75) ++ "=\r\n" ++ strRepeat("a", 10) },
        .{ .in = "a b \nc", .want = "a b=20\r\nc" },
    };
    for (cases) |c| {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        try writeQuotedPrintable(&aw.writer, c.in);
        try testing.expectEqualStrings(c.want, aw.written());
    }
}

test "base64 body, verbatim CRLF and line-length checks at their edges" {
    const gpa = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const full: [114]u8 = @splat(0x55);
    try writeBase64(&aw.writer, full[0..57]);
    try testing.expectEqual(@as(usize, 76), aw.written().len);
    aw.clearRetainingCapacity();
    try writeBase64(&aw.writer, &full);
    try testing.expectEqual(@as(usize, 76 + 2 + 76), aw.written().len);

    aw.clearRetainingCapacity();
    try writeVerbatimCrlf(&aw.writer, "a\r");
    try writeVerbatimCrlf(&aw.writer, "a\rb\nc\r\nd");
    try testing.expectEqualStrings("a\r\na\r\nb\r\nc\r\nd", aw.written());

    try checkLineLengths("aaaa\r\n", 4);
    try checkLineLengths("\n", 0);
    try checkLineLengths("a\r\n\r\nb", 1);
    try testing.expectError(error.LineTooLong, checkLineLengths("aaaaa\r\n", 4));
    try testing.expectError(error.LineTooLong, checkLineLengths("aaaaa\n", 4));
    try testing.expectError(error.LineTooLong, checkLineLengths("ok\naaaaa", 4));
}

test "sweep: encoding a large header text takes linear time (preferQ rescanned the whole rest per word)" {
    const gpa = testing.allocator;
    const text = try gpa.alloc(u8, 512 * 1024);
    defer gpa.free(text);
    for (0..text.len / 2) |i| {
        text[2 * i] = 0xc5;
        text[2 * i + 1] = 0xbe;
    }
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    var f: Folder = .init(&aw.writer, .{ .fold_at = 200 });
    const t0 = std.Io.Clock.awake.now(testing.io);
    try writeEncodedWords(&f, text, .{ .fold_at = 200 });
    const ms = t0.durationTo(std.Io.Clock.awake.now(testing.io)).toMilliseconds();
    try testing.expect(ms < 3000);
    try testing.expect(aw.written().len > text.len);
}

test "sweep: the Q-or-B choice follows the text that is left, not the whole text" {
    const gpa = testing.allocator;
    // 40 x U+017E needs B (Q costs 3 per octet); the 300 'a' that follow need Q.
    const text = strRepeat("\xc5\xbe", 40) ++ strRepeat("a", 300);
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    var f: Folder = .init(&aw.writer, .{ .fold_at = 200 });
    try writeEncodedWords(&f, text, .{ .fold_at = 200 });
    var last: []const u8 = "";
    var it = std.mem.tokenizeAny(u8, aw.written(), " \r\n");
    var first: ?[]const u8 = null;
    while (it.next()) |w| {
        if (first == null) first = w;
        last = w;
    }
    try testing.expect(std.mem.find(u8, first.?, "?B?") != null);
    try testing.expect(std.mem.find(u8, last, "?Q?") != null);
}
