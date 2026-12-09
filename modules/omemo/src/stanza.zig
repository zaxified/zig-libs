// SPDX-License-Identifier: MIT

//! The XML layer of the three XEP-0384 payloads (`urn:xmpp:omemo:2`), both directions: the device
//! list (`<devices>`, 5.3.1), the bundle (`<bundle>`, 5.3.2) and the message (`<encrypted>`, 4.1).
//! Output goes through `xml.Writer` (escaping and name checks are its), input through `xml.parse`
//! (DOCTYPE refused, depth / element / attribute counts bounded) plus the limits below.
//!
//! Parsing follows the XEP's schema (as python-twomemo's `etree.py` embeds it) and the XEP's
//! extension rule: unknown attributes and unknown child elements are ignored; a missing required
//! element or attribute, a wrong namespace on the root, a value that is not canonical base64 or has
//! the wrong length, a duplicated singleton element and any count above a limit are refused. Key
//! material is decoded with `b64ct` (constant time in the data).
//!
//! What is NOT here: PEP publish / fetch, JID validation (a `jid` is only length-checked and
//! non-empty), de-duplication of device ids, trust. `label` is untrusted until
//! `Device.verifyLabel(ik, label, labelsig)` passes (XEP-0384 5.3.1: ignore it otherwise).

const std = @import("std");
const xml = @import("xml");
const b64 = @import("b64ct");
const device = @import("device.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

/// The OMEMO 2 namespace.
pub const namespace = "urn:xmpp:omemo:2";

// ── limits (parsing) ─────────────────────────────────────────────────────

/// Largest XML document accepted by any `parse*` (bytes).
pub const max_document_len: usize = 1 << 20;
/// Most `<device>` entries in a device list.
pub const max_devices: usize = 4096;
/// Most `<pk>` in a bundle: `device.max_stored_prekeys`.
pub const max_prekeys: usize = device.max_stored_prekeys;
/// Most `<keys>` (recipient JIDs) in a message.
pub const max_recipients: usize = 1024;
/// Most `<key>` in a whole message.
pub const max_keys: usize = 8192;
/// Longest `jid` attribute (bytes): 3 * 1023 + 2 separators, RFC 7622.
pub const max_jid_len: usize = 3071;
/// Longest device `label` (bytes). python-omemo only RECOMMENDS under 53 Unicode code points (its
/// `sign_own_label` doc; the XEP text was not at hand); this is a memory bound, not a protocol one.
pub const max_label_len: usize = 1024;
/// Largest decoded size of one `<key>` / `<payload>` (bytes).
pub const max_blob_len: usize = 1 << 19;

const max_elements: usize = 1 << 15;
const max_depth: usize = 8;

pub const Error = error{
    /// Not well-formed XML (or a DOCTYPE, a non-UTF-8 document, a breach of the parser's limits).
    InvalidXml,
    /// The root element is not the expected one (or is not in the expected namespace:
    /// `urn:xmpp:omemo:2`, for `sce` `urn:xmpp:sce:1`).
    WrongElement,
    MissingElement,
    /// A singleton element (`spk`, `ik`, `header`, ...) appears twice.
    DuplicateElement,
    /// An element that must hold only text has child elements.
    UnexpectedChild,
    MissingAttribute,
    /// An attribute value that is not what the schema says (`id`, `sid`, `rid`, `kex`).
    BadAttribute,
    BadBase64,
    /// A decoded value of the wrong size, or an empty one.
    BadLength,
    /// A count above its limit.
    TooMany,
    /// A document, `jid` or `label` above its limit.
    TooLong,
} || Allocator.Error;

/// `InvalidValue`: a value the parsers would refuse (id 0 or above 2^31-1, empty `jid`, no prekey /
/// recipient / key, empty key or payload, duplicate `rid` or `jid`); `TooMany` / `TooLong`: a count or
/// size above its limit above. Checked before the first byte is written; a string holding a character
/// XML cannot carry (`InvalidCharacter`) is found while writing and may leave partial output.
pub const WriteError = xml.WriteError || error{ InvalidValue, TooMany, TooLong };

/// A parsed value together with the arena that owns its slices.
pub fn Owned(comptime T: type) type {
    return struct {
        value: T,
        arena: std.heap.ArenaAllocator,

        pub fn deinit(self: *@This()) void {
            self.arena.deinit();
            self.* = undefined;
        }
    };
}

// ── device list ──────────────────────────────────────────────────────────

pub const DeviceEntry = struct {
    id: u32,
    /// UTF-8; untrusted until `Device.verifyLabel` holds for `label_signature`.
    label: ?[]const u8 = null,
    label_signature: ?[device.signature_length]u8 = null,
};

/// `<devices xmlns='urn:xmpp:omemo:2'><device id='…' label='…' labelsig='…'/>…</devices>`.
pub fn writeDeviceList(gpa: Allocator, w: *Io.Writer, entries: []const DeviceEntry) WriteError!void {
    if (entries.len > max_devices) return error.TooMany;
    for (entries) |e| {
        try validId(e.id);
        if (e.label) |l| if (l.len > max_label_len) return error.TooLong;
    }
    var ib: [10]u8 = undefined;
    var x = xml.Writer.init(gpa, w);
    defer x.deinit();
    try x.startElement("devices");
    try x.namespace("", namespace);
    for (entries) |e| {
        try x.startElement("device");
        try x.attribute("id", fmtU32(&ib, e.id));
        if (e.label) |l| try x.attribute("label", l);
        if (e.label_signature) |s| {
            var enc: [b64.standard.encodedLen(device.signature_length)]u8 = undefined;
            try x.attribute("labelsig", b64.standard.encode(&enc, &s));
        }
        try x.endElement();
    }
    try x.endElement();
    try x.end();
}

pub fn parseDeviceList(gpa: Allocator, bytes: []const u8) Error!Owned([]const DeviceEntry) {
    var doc = try parseDoc(gpa, bytes);
    defer doc.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    const root = try rootOf(&doc, "devices");
    var list: std.ArrayList(DeviceEntry) = .empty;
    var it = root.elementIterator();
    while (it.next()) |el| {
        if (!isEl(el, "device")) continue;
        if (list.items.len >= max_devices) return error.TooMany;
        var e: DeviceEntry = .{ .id = try attrU32(el, "id") };
        if (el.attr("", "label")) |l| {
            if (l.len > max_label_len) return error.TooLong;
            e.label = try a.dupe(u8, l);
        }
        if (el.attr("", "labelsig")) |s| e.label_signature = try decodeFixed(device.signature_length, s);
        try list.append(a, e);
    }
    return .{ .value = list.items, .arena = arena };
}

// ── bundle ───────────────────────────────────────────────────────────────

/// `<bundle xmlns='urn:xmpp:omemo:2'><spk id=''>…</spk><spks>…</spks><ik>…</ik><prekeys><pk id=''>…</pk>…</prekeys></bundle>`.
pub fn writeBundle(gpa: Allocator, w: *Io.Writer, bundle: *const device.Bundle) WriteError!void {
    if (bundle.prekeys.len == 0) return error.InvalidValue;
    if (bundle.prekeys.len > max_prekeys) return error.TooMany;
    try validId(bundle.signed_prekey_id);
    for (bundle.prekeys) |pk| try validId(pk.id);
    var ib: [10]u8 = undefined;
    var x = xml.Writer.init(gpa, w);
    defer x.deinit();
    try x.startElement("bundle");
    try x.namespace("", namespace);
    try x.startElement("spk");
    try x.attribute("id", fmtU32(&ib, bundle.signed_prekey_id));
    try keyText(&x, &bundle.signed_prekey);
    try x.endElement();
    try x.startElement("spks");
    try keyText(&x, &bundle.signed_prekey_signature);
    try x.endElement();
    try x.startElement("ik");
    try keyText(&x, &bundle.identity_key);
    try x.endElement();
    try x.startElement("prekeys");
    for (bundle.prekeys) |pk| {
        try x.startElement("pk");
        try x.attribute("id", fmtU32(&ib, pk.id));
        try keyText(&x, &pk.key);
        try x.endElement();
    }
    try x.endElement();
    try x.endElement();
    try x.end();
}

/// The bundle; `prekeys` is heap-owned (`Bundle.deinit`). More than `max_prekeys` prekeys is `TooMany`.
// secret-api-ok: Bundle is a peer's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
pub fn parseBundle(gpa: Allocator, bytes: []const u8) Error!device.Bundle {
    var doc = try parseDoc(gpa, bytes);
    defer doc.deinit();
    const root = try rootOf(&doc, "bundle");
    var spk: ?*const xml.Element = null;
    var spks: ?*const xml.Element = null;
    var ik: ?*const xml.Element = null;
    var pks: ?*const xml.Element = null;
    var it = root.elementIterator();
    while (it.next()) |el| {
        if (isEl(el, "spk")) try setOnce(&spk, el) else if (isEl(el, "spks")) try setOnce(&spks, el) else if (isEl(el, "ik")) try setOnce(&ik, el) else if (isEl(el, "prekeys")) try setOnce(&pks, el);
    }
    const spk_el = spk orelse return error.MissingElement;
    const spks_el = spks orelse return error.MissingElement;
    const ik_el = ik orelse return error.MissingElement;
    const pks_el = pks orelse return error.MissingElement;

    var out: device.Bundle = undefined;
    out.signed_prekey_id = try attrU32(spk_el, "id");
    out.signed_prekey = try fixedText(device.key_length, spk_el, gpa);
    out.signed_prekey_signature = try fixedText(device.signature_length, spks_el, gpa);
    out.identity_key = try fixedText(device.key_length, ik_el, gpa);

    var list: std.ArrayList(device.PublicPreKey) = .empty;
    errdefer list.deinit(gpa);
    var pit = pks_el.elementIterator();
    while (pit.next()) |el| {
        if (!isEl(el, "pk")) continue;
        if (list.items.len >= max_prekeys) return error.TooMany;
        const id = try attrU32(el, "id");
        try list.append(gpa, .{ .id = id, .key = try fixedText(device.key_length, el, gpa) });
    }
    if (list.items.len == 0) return error.MissingElement; // the schema: one or more `pk`
    out.prekeys = try list.toOwnedSlice(gpa);
    return out;
}

// ── message ──────────────────────────────────────────────────────────────

/// One `<key rid kex>`: the bytes of `Session.Encrypted.bytes` and its `key_exchange` flag.
pub const KeyEntry = struct {
    rid: u32,
    key_exchange: bool = false,
    data: []const u8,
};

/// One `<keys jid>`: the keys for the devices of one recipient JID.
pub const Recipient = struct {
    jid: []const u8,
    keys: []const KeyEntry,
};

/// `<encrypted>`: the sender's device id, the recipients' keys and the payload (`null`: an empty
/// OMEMO message, XEP 4.5).
pub const Message = struct {
    sid: u32,
    recipients: []const Recipient,
    payload: ?[]const u8 = null,
};

/// `<encrypted xmlns='urn:xmpp:omemo:2'><header sid=''><keys jid=''><key rid='' kex='true'>…</key></keys></header><payload>…</payload></encrypted>`.
pub fn writeMessage(gpa: Allocator, w: *Io.Writer, m: Message) WriteError!void {
    try checkMessage(gpa, m);
    var ib: [10]u8 = undefined;
    var x = xml.Writer.init(gpa, w);
    defer x.deinit();
    try x.startElement("encrypted");
    try x.namespace("", namespace);
    try x.startElement("header");
    try x.attribute("sid", fmtU32(&ib, m.sid));
    for (m.recipients) |r| {
        try x.startElement("keys");
        try x.attribute("jid", r.jid);
        for (r.keys) |k| {
            try x.startElement("key");
            try x.attribute("rid", fmtU32(&ib, k.rid));
            if (k.key_exchange) try x.attribute("kex", "true");
            try blobText(gpa, &x, k.data);
            try x.endElement();
        }
        try x.endElement();
    }
    try x.endElement();
    if (m.payload) |p| {
        try x.startElement("payload");
        try blobText(gpa, &x, p);
        try x.endElement();
    }
    try x.endElement();
    try x.end();
}

fn checkMessage(gpa: Allocator, m: Message) WriteError!void {
    try validId(m.sid);
    if (m.recipients.len == 0) return error.InvalidValue;
    if (m.recipients.len > max_recipients) return error.TooMany;
    if (m.payload) |p| try checkBlob(p);
    var jids: std.StringHashMapUnmanaged(void) = .empty;
    defer jids.deinit(gpa);
    var rids: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer rids.deinit(gpa);
    var total: usize = 0;
    for (m.recipients) |r| {
        try checkJid(r.jid);
        if ((try jids.getOrPut(gpa, r.jid)).found_existing) return error.InvalidValue;
        if (r.keys.len == 0) return error.InvalidValue;
        total += r.keys.len;
        if (total > max_keys) return error.TooMany;
        rids.clearRetainingCapacity();
        for (r.keys) |k| {
            try validId(k.rid);
            try checkBlob(k.data);
            if ((try rids.getOrPut(gpa, k.rid)).found_existing) return error.InvalidValue;
        }
    }
}

fn checkBlob(b: []const u8) WriteError!void {
    if (b.len == 0) return error.InvalidValue;
    if (b.len > max_blob_len) return error.TooLong;
}

pub fn parseMessage(gpa: Allocator, bytes: []const u8) Error!Owned(Message) {
    var doc = try parseDoc(gpa, bytes);
    defer doc.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    const root = try rootOf(&doc, "encrypted");
    var header: ?*const xml.Element = null;
    var payload_el: ?*const xml.Element = null;
    var it = root.elementIterator();
    while (it.next()) |el| {
        if (isEl(el, "header")) try setOnce(&header, el) else if (isEl(el, "payload")) try setOnce(&payload_el, el);
    }
    const h = header orelse return error.MissingElement;
    var m: Message = .{ .sid = try attrU32(h, "sid"), .recipients = &.{} };

    var recipients: std.ArrayList(Recipient) = .empty;
    var total_keys: usize = 0;
    // XEP-0384: one `<keys>` per recipient JID, one `<key>` per device: a repeat is refused.
    var jids: std.StringHashMapUnmanaged(void) = .empty;
    defer jids.deinit(gpa);
    var rids: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer rids.deinit(gpa);
    var kit = h.elementIterator();
    while (kit.next()) |keys_el| {
        if (!isEl(keys_el, "keys")) continue;
        if (recipients.items.len >= max_recipients) return error.TooMany;
        const jid = keys_el.attr("", "jid") orelse return error.MissingAttribute;
        if (jid.len == 0) return error.BadAttribute;
        if (jid.len > max_jid_len) return error.TooLong;
        if ((try jids.getOrPut(gpa, jid)).found_existing) return error.DuplicateElement;
        rids.clearRetainingCapacity();
        var keys: std.ArrayList(KeyEntry) = .empty;
        var eit = keys_el.elementIterator();
        while (eit.next()) |key_el| {
            if (!isEl(key_el, "key")) continue;
            total_keys += 1;
            if (total_keys > max_keys) return error.TooMany;
            const rid = try attrU32(key_el, "rid");
            if ((try rids.getOrPut(gpa, rid)).found_existing) return error.DuplicateElement;
            const kex = if (key_el.attr("", "kex")) |v| try parseBool(v) else false;
            try keys.append(a, .{ .rid = rid, .key_exchange = kex, .data = try blobFrom(a, key_el) });
        }
        if (keys.items.len == 0) return error.MissingElement;
        try recipients.append(a, .{ .jid = try a.dupe(u8, jid), .keys = keys.items });
    }
    if (recipients.items.len == 0) return error.MissingElement;
    m.recipients = recipients.items;
    if (payload_el) |p| m.payload = try blobFrom(a, p);
    return .{ .value = m, .arena = arena };
}

// ── helpers ──────────────────────────────────────────────────────────────

fn parseDoc(gpa: Allocator, bytes: []const u8) Error!xml.Document {
    if (bytes.len > max_document_len) return error.TooLong;
    return xml.parse(gpa, bytes, .{
        .max_depth = max_depth,
        .max_elements = max_elements,
        .max_attributes = 16,
        .max_name_len = 64,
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

fn rootOf(doc: *const xml.Document, local: []const u8) Error!*const xml.Element {
    if (!isEl(doc.root, local)) return error.WrongElement;
    return doc.root;
}

fn setOnce(slot: *?*const xml.Element, el: *const xml.Element) Error!void {
    if (slot.* != null) return error.DuplicateElement;
    slot.* = el;
}

/// An id as the module uses them (`device.max_id`): 1..2^31-1 in canonical decimal (digits only, no
/// sign, no whitespace, no leading zero), so one id has one textual form.
fn parseU32(s: []const u8) Error!u32 {
    if (s.len == 0 or s.len > 10 or s[0] == '0') return error.BadAttribute;
    var v: u64 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') return error.BadAttribute;
        v = v * 10 + (c - '0');
    }
    if (v > device.max_id) return error.BadAttribute;
    return @intCast(v);
}

fn validId(id: u32) WriteError!void {
    if (id == 0 or id > device.max_id) return error.InvalidValue;
}

fn checkJid(jid: []const u8) WriteError!void {
    if (jid.len == 0) return error.InvalidValue;
    if (jid.len > max_jid_len) return error.TooLong;
}

fn attrU32(el: *const xml.Element, name: []const u8) Error!u32 {
    return parseU32(el.attr("", name) orelse return error.MissingAttribute);
}

fn parseBool(s: []const u8) Error!bool {
    if (std.mem.eql(u8, s, "true") or std.mem.eql(u8, s, "1")) return true;
    if (std.mem.eql(u8, s, "false") or std.mem.eql(u8, s, "0")) return false;
    return error.BadAttribute;
}

/// The longest text that can hold `len` base64 characters: 76-column lines with CRLF (`len / 76 * 2`)
/// and 64 more characters of indentation.
fn withWhitespace(len: usize) usize {
    return len + len / 76 * 2 + 64;
}

/// Base64 of exactly `n` bytes (whitespace around and inside is skipped, as `xs:base64Binary`).
fn decodeFixed(comptime n: usize, text: []const u8) Error![n]u8 {
    var buf: [n + 3]u8 = undefined;
    // A text longer than the base64 of `n` bytes plus its whitespace allowance cannot decode to `n`.
    if (text.len > withWhitespace(b64.standard.encodedLen(n))) return error.BadLength;
    const d = b64.standard.decodeIgnoring(&buf, text, b64.pem_whitespace) catch |e| switch (e) {
        error.NoSpaceLeft => return error.BadLength,
        else => return error.BadBase64,
    };
    if (d.len != n) return error.BadLength;
    return d[0..n].*;
}

/// The character content of an element that may hold only text (comments and PIs skipped).
fn textOf(el: *const xml.Element, gpa: Allocator, out: *std.ArrayList(u8)) Error!void {
    for (el.children) |c| switch (c.content) {
        .text, .cdata => |t| try out.appendSlice(gpa, t),
        .element => return error.UnexpectedChild,
        else => {},
    };
}

fn fixedText(comptime n: usize, el: *const xml.Element, gpa: Allocator) Error![n]u8 {
    var t: std.ArrayList(u8) = .empty;
    defer t.deinit(gpa);
    try textOf(el, gpa, &t);
    return decodeFixed(n, t.items);
}

/// A non-empty base64 value of at most `max_blob_len` decoded bytes, in the arena.
fn blobFrom(a: Allocator, el: *const xml.Element) Error![]const u8 {
    var t: std.ArrayList(u8) = .empty;
    try textOf(el, a, &t);
    if (t.items.len > withWhitespace(b64.standard.encodedLen(max_blob_len))) return error.TooLong;
    const out = try a.alloc(u8, t.items.len);
    const d = b64.standard.decodeIgnoring(out, t.items, b64.pem_whitespace) catch return error.BadBase64;
    if (d.len == 0) return error.BadLength;
    if (d.len > max_blob_len) return error.TooLong;
    return d;
}

fn fmtU32(buf: *[10]u8, v: u32) []const u8 {
    return std.fmt.bufPrint(buf, "{d}", .{v}) catch unreachable;
}

fn keyText(x: *xml.Writer, bytes: []const u8) WriteError!void {
    var enc: [b64.standard.encodedLen(device.signature_length)]u8 = undefined;
    try x.text(b64.standard.encode(&enc, bytes));
}

fn blobText(gpa: Allocator, x: *xml.Writer, bytes: []const u8) WriteError!void {
    const buf = try gpa.alloc(u8, b64.standard.encodedLen(bytes.len));
    defer gpa.free(buf);
    try x.text(b64.standard.encode(buf, bytes));
}
