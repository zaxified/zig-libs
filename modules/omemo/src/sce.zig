// SPDX-License-Identifier: MIT

//! XEP-0420 (Stanza Content Encryption) `<envelope xmlns='urn:xmpp:sce:1'>`, the plaintext OMEMO 2
//! encrypts with `payload.encrypt`: `<content>` (the stanza's child elements), `<rpad>` (random
//! padding), `<time stamp>`, `<to jid>`, `<from jid>` (the "affix elements").
//!
//! `write` pads with a random-length `rpad` (length uniform in `0..=rpad_max`, from the caller's `io`
//! through the fail-closed `entropy` source). `parse` returns the pieces; it does NOT decide
//! which affix elements a receiver must require or whether they match the stanza's addressing:
//! XEP-0420 5.2 makes that the profile's (XEP-0384's) and the caller's job. What `parse` guarantees: the
//! root is `{urn:xmpp:sce:1}envelope`, `<content>` is present exactly once, each affix element is
//! absent or present exactly once with its required attribute, unknown children are ignored.
//!
//! `content` is raw XML (the serialized child elements of the stanza) and must be SELF-CONTAINED: it is
//! spliced in verbatim, so every top-level element declares its own default namespace (`<body
//! xmlns='jabber:client'>`, as the XEP's examples do) and every prefix it uses is declared inside it.
//! `write` and `parse` both check this by parsing the content on its own, with no inherited namespace:
//! a child relying on the envelope's default (`urn:xmpp:sce:1`) or on a prefix declared on `<envelope>` /
//! `<content>` is refused (`InvalidContent` / `NotSelfContained`, `InvalidXml` for an unbound prefix).
//! Why refuse instead of returning the raw slice: the slice leaves its namespace context behind, so the
//! same bytes would mean one thing in the envelope (SCE default or the outer prefix) and another when the
//! receiver re-parses them in its stanza context, which an attacker could exploit. This is stricter than
//! the XEP asks (its examples are self-contained, nothing requires inheritance).

const std = @import("std");
const xml = @import("xml");
const entropy = @import("entropy");
const stanza = @import("stanza.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const namespace = "urn:xmpp:sce:1";

/// Largest envelope accepted by `parse` and `write`'s `content` (bytes).
pub const max_document_len: usize = stanza.max_document_len;
/// Longest `rpad` `parse` accepts and `Options.rpad_max` may ask for.
pub const max_rpad_len: usize = 4096;
pub const max_jid_len: usize = stanza.max_jid_len;
pub const max_stamp_len: usize = 64;

pub const Error = stanza.Error || error{
    /// A top-level `<content>` child declares no namespace of its own (it would inherit the envelope's).
    NotSelfContained,
};
pub const WriteError = stanza.WriteError || error{InvalidContent};

pub const Envelope = struct {
    /// The raw XML of the children of `<content>` (see the module note).
    content: []const u8,
    from: ?[]const u8 = null,
    to: ?[]const u8 = null,
    /// `<time stamp>`: an XEP-0082 date-time, e.g. from `formatStamp`.
    time: ?[]const u8 = null,
};

pub const Options = struct {
    /// `rpad` length is uniform in `0..=rpad_max` (clamped to `max_rpad_len`).
    rpad_max: usize = 200,
};

pub const Parsed = struct {
    envelope: Envelope,
    /// `null` when the envelope has no `<rpad>`.
    rpad: ?[]const u8 = null,
};

const rpad_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// `<envelope xmlns='urn:xmpp:sce:1'><content>…</content><rpad>…</rpad><time stamp/><to jid/><from jid/></envelope>`.
pub fn write(gpa: Allocator, io: Io, w: *Io.Writer, env: Envelope, options: Options) WriteError!void {
    // everything is checked before the first byte is written
    validateContent(gpa, env.content) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidContent,
    };
    if (env.time) |t| {
        if (t.len > max_stamp_len) return error.TooLong;
        _ = parseStamp(t) catch return error.InvalidValue;
    }
    inline for (.{ env.to, env.from }) |j| if (j) |v| {
        if (v.len == 0) return error.InvalidValue;
        if (v.len > max_jid_len) return error.TooLong;
    };
    var x = xml.Writer.init(gpa, w);
    defer x.deinit();
    try x.startElement("envelope");
    try x.namespace("", namespace);
    try x.startElement("content");
    try x.text(""); // closes the start tag
    try w.writeAll(env.content);
    try x.endElement();

    var pad: [max_rpad_len]u8 = undefined;
    var lenb: [4]u8 = undefined;
    entropy.fill(io, &lenb);
    const max = @min(options.rpad_max, max_rpad_len);
    const len: usize = std.mem.readInt(u32, &lenb, .little) % (max + 1);
    entropy.fill(io, pad[0..len]);
    for (pad[0..len]) |*c| c.* = rpad_alphabet[c.* % rpad_alphabet.len];
    try x.startElement("rpad");
    try x.text(pad[0..len]);
    try x.endElement();

    if (env.time) |t| {
        try x.startElement("time");
        try x.attribute("stamp", t);
        try x.endElement();
    }
    if (env.to) |j| {
        try x.startElement("to");
        try x.attribute("jid", j);
        try x.endElement();
    }
    if (env.from) |j| {
        try x.startElement("from");
        try x.attribute("jid", j);
        try x.endElement();
    }
    try x.endElement();
    try x.end();
}

/// `content` is a sequence of elements and text that parses on its own (no inherited namespace, so an
/// unbound prefix fails) within the parser's limits, and whose top-level elements all carry a namespace.
fn validateContent(gpa: Allocator, content: []const u8) Error!void {
    if (content.len > max_document_len) return error.TooLong;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try buf.appendSlice(gpa, "<c>");
    try buf.appendSlice(gpa, content);
    try buf.appendSlice(gpa, "</c>");
    var doc = try parseDoc(gpa, buf.items);
    defer doc.deinit();
    var it = doc.root.elementIterator();
    while (it.next()) |el| if (el.uri.len == 0) return error.NotSelfContained;
}

fn parseDoc(gpa: Allocator, bytes: []const u8) Error!xml.Document {
    if (bytes.len > max_document_len + 128) return error.TooLong;
    return xml.parse(gpa, bytes, .{
        .max_depth = 64,
        .max_elements = 1 << 16,
        .max_attributes = 64,
        .max_name_len = 256,
        .doctype = .reject,
        // `id` is a plain attribute here (spk/pk/device ids repeat legitimately): no ID typing.
        .id_attr_names = &.{},
        .utf8_only = true,
    }) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidXml,
    };
}

fn isEl(el: *const xml.Element, local: []const u8) bool {
    return std.mem.eql(u8, el.uri, namespace) and std.mem.eql(u8, el.local, local);
}

fn setOnce(slot: *?*const xml.Element, el: *const xml.Element) Error!void {
    if (slot.* != null) return error.DuplicateElement;
    slot.* = el;
}

fn attrOf(el: *const xml.Element, name: []const u8, max: usize) Error![]const u8 {
    const v = el.attr("", name) orelse return error.MissingAttribute;
    if (v.len == 0) return error.BadAttribute;
    if (v.len > max) return error.TooLong;
    return v;
}

pub fn parse(gpa: Allocator, bytes: []const u8) Error!stanza.Owned(Parsed) {
    var doc = try parseDoc(gpa, bytes);
    defer doc.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    if (!isEl(doc.root, "envelope")) return error.WrongElement;

    var content: ?*const xml.Element = null;
    var rpad: ?*const xml.Element = null;
    var time: ?*const xml.Element = null;
    var to: ?*const xml.Element = null;
    var from: ?*const xml.Element = null;
    var it = doc.root.elementIterator();
    while (it.next()) |el| {
        if (isEl(el, "content")) try setOnce(&content, el) else if (isEl(el, "rpad")) try setOnce(&rpad, el) else if (isEl(el, "time")) try setOnce(&time, el) else if (isEl(el, "to")) try setOnce(&to, el) else if (isEl(el, "from")) try setOnce(&from, el);
    }
    const c = content orelse return error.MissingElement;
    var out: Parsed = .{ .envelope = .{ .content = "" } };
    if (c.children.len != 0) {
        const s = c.children[0].span.start;
        const e = c.children[c.children.len - 1].span.end;
        const raw = doc.source[s..e];
        try validateContent(gpa, raw);
        out.envelope.content = try a.dupe(u8, raw);
    }
    if (rpad) |r| {
        var t: std.ArrayList(u8) = .empty;
        for (r.children) |ch| switch (ch.content) {
            .text, .cdata => |s| try t.appendSlice(a, s),
            .element => return error.UnexpectedChild,
            else => {},
        };
        if (t.items.len > max_rpad_len) return error.TooLong;
        out.rpad = t.items;
    }
    if (time) |t| {
        const st = try attrOf(t, "stamp", max_stamp_len);
        _ = parseStamp(st) catch return error.BadAttribute;
        out.envelope.time = try a.dupe(u8, st);
    }
    if (to) |t| out.envelope.to = try a.dupe(u8, try attrOf(t, "jid", max_jid_len));
    if (from) |t| out.envelope.from = try a.dupe(u8, try attrOf(t, "jid", max_jid_len));
    return .{ .value = out, .arena = arena };
}

/// `YYYY-MM-DDTHH:MM:SSZ` (XEP-0082 date-time, UTC) for a unix time in `0..=253402300799`.
pub fn formatStamp(buf: *[20]u8, unix_seconds: i64) error{OutOfRange}![]const u8 {
    if (unix_seconds < 0 or unix_seconds > 253402300799) return error.OutOfRange;
    const es: std.time.epoch.EpochSeconds = .{ .secs = @intCast(unix_seconds) };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        yd.year,              md.month.numeric(),      md.day_index + 1,
        ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
    }) catch unreachable;
}

fn isLeap(y: i64) bool {
    return (@mod(y, 4) == 0 and @mod(y, 100) != 0) or @mod(y, 400) == 0;
}

fn digits(s: []const u8, comptime n: usize) ?u32 {
    if (s.len < n) return null;
    var v: u32 = 0;
    for (s[0..n]) |c| {
        if (c < '0' or c > '9') return null;
        v = v * 10 + (c - '0');
    }
    return v;
}

/// Strict XEP-0082 DateTime, `YYYY-MM-DDTHH:MM:SS[.f+](Z|+HH:MM|-HH:MM)`, to unix seconds (UTC; the
/// fraction is dropped). Refuses an impossible date (month 13, 30 February), hour 24, a leap second,
/// a missing zone and anything after the zone. The caller does the replay-window check.
pub fn parseStamp(s: []const u8) error{InvalidStamp}!i64 {
    if (s.len < 20 or s.len > max_stamp_len) return error.InvalidStamp;
    const y = digits(s[0..], 4) orelse return error.InvalidStamp;
    const mo = digits(s[5..], 2) orelse return error.InvalidStamp;
    const d = digits(s[8..], 2) orelse return error.InvalidStamp;
    const h = digits(s[11..], 2) orelse return error.InvalidStamp;
    const mi = digits(s[14..], 2) orelse return error.InvalidStamp;
    const se = digits(s[17..], 2) orelse return error.InvalidStamp;
    if (s[4] != '-' or s[7] != '-' or s[10] != 'T' or s[13] != ':' or s[16] != ':') return error.InvalidStamp;
    if (mo < 1 or mo > 12 or d < 1 or h > 23 or mi > 59 or se > 59) return error.InvalidStamp;
    const mdays = [_]u32{ 31, if (isLeap(y)) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (d > mdays[mo - 1]) return error.InvalidStamp;
    var i: usize = 19;
    if (s[i] == '.') {
        i += 1;
        const start = i;
        while (i < s.len and s[i] >= '0' and s[i] <= '9') i += 1;
        if (i == start) return error.InvalidStamp;
    }
    if (i >= s.len) return error.InvalidStamp;
    var offset: i64 = 0;
    if (s[i] == 'Z') {
        if (i + 1 != s.len) return error.InvalidStamp;
    } else if (s[i] == '+' or s[i] == '-') {
        if (s.len != i + 6 or s[i + 3] != ':') return error.InvalidStamp;
        const oh = digits(s[i + 1 ..], 2) orelse return error.InvalidStamp;
        const om = digits(s[i + 4 ..], 2) orelse return error.InvalidStamp;
        if (oh > 23 or om > 59) return error.InvalidStamp;
        offset = (@as(i64, oh) * 60 + om) * 60;
        if (s[i] == '-') offset = -offset;
    } else return error.InvalidStamp;
    // days from civil (H. Hinnant)
    const yy: i64 = @as(i64, y) - @intFromBool(mo <= 2);
    const era = @divFloor(yy, 400);
    const yoe = yy - era * 400;
    const mp: i64 = @mod(@as(i64, mo) + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    return days * 86400 + @as(i64, h) * 3600 + @as(i64, mi) * 60 + se - offset;
}
