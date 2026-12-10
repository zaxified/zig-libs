// SPDX-License-Identifier: MIT

//! Boundary and refusal tests of `stanza.zig` / `sce.zig` that pin the guards the first round of
//! tests left unobserved (wave 15 delta mutation, 2026-12): inclusive limits (`max_*` accepted,
//! one more refused), the parser's own bounds (elements, attributes, name length, depth, encoding,
//! DOCTYPE, `id` attributes), duplicate and missing singletons by exact error, CDATA, the base64
//! whitespace allowance, `rpad` content, and the strict XEP-0082 stamp grammar. Expected values come from the
//! specs (XEP-0384 / XEP-0420 / XEP-0082) and from Python's `calendar.timegm` for the dates.

const std = @import("std");
const omemo = @import("root.zig");
const stanza = omemo.stanza;
const sce = omemo.sce;
const b64 = @import("b64ct");

const testing = std.testing;
const gpa = testing.allocator;

fn rep(comptime c: u8, comptime n: usize) *const [n]u8 {
    comptime {
        const a: [n]u8 = @splat(c);
        const final = a;
        return &final;
    }
}

const k32 = rep('A', 43) ++ "=";
const s64 = rep('A', 86) ++ "==";

fn expectDevices(err: anyerror, bytes: []const u8) !void {
    if (stanza.parseDeviceList(gpa, bytes)) |p| {
        var q = p;
        q.deinit();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(err, e);
}

fn expectBundle(err: anyerror, bytes: []const u8) !void {
    if (stanza.parseBundle(gpa, bytes)) |b| {
        var q = b;
        q.deinit(gpa);
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(err, e);
}

fn expectMessage(err: anyerror, bytes: []const u8) !void {
    if (stanza.parseMessage(gpa, bytes)) |p| {
        var q = p;
        q.deinit();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(err, e);
}

fn expectSce(err: anyerror, bytes: []const u8) !void {
    if (sce.parse(gpa, bytes)) |p| {
        var q = p;
        q.deinit();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(err, e);
}

fn okDevices(bytes: []const u8) !void {
    var p = try stanza.parseDeviceList(gpa, bytes);
    p.deinit();
}

fn okSce(bytes: []const u8) !void {
    var p = try sce.parse(gpa, bytes);
    p.deinit();
}

fn fmt(comptime f: []const u8, args: anytype) ![]u8 {
    return std.fmt.allocPrint(gpa, f, args);
}

/// `head` ++ `n` spaces ++ `tail`.
fn padded(head: []const u8, n: usize, tail: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, head.len + n + tail.len);
    @memcpy(out[0..head.len], head);
    @memset(out[head.len..][0..n], ' ');
    @memcpy(out[head.len + n ..], tail);
    return out;
}

fn b64of(bytes: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, b64.standard.encodedLen(bytes.len));
    return @constCast(b64.standard.encode(out, bytes));
}

const SPK = "<spk id='1'>" ++ k32 ++ "</spk>";
const SPKS = "<spks>" ++ s64 ++ "</spks>";
const IK = "<ik>" ++ k32 ++ "</ik>";
const PKS = "<prekeys><pk id='1'>" ++ k32 ++ "</pk></prekeys>";

fn bundleXml(parts: []const []const u8) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    errdefer b.deinit(gpa);
    try b.appendSlice(gpa, "<bundle xmlns='urn:xmpp:omemo:2'>");
    for (parts) |p| try b.appendSlice(gpa, p);
    try b.appendSlice(gpa, "</bundle>");
    return b.toOwnedSlice(gpa);
}

fn msgXml(comptime inner: []const u8) []const u8 {
    return "<encrypted xmlns='urn:xmpp:omemo:2'>" ++ inner ++ "</encrypted>";
}

// ── writers: limits are inclusive ────────────────────────────────────────

fn writeDev(entries: []const stanza.DeviceEntry) !void {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try stanza.writeDeviceList(gpa, &aw.writer, entries);
}

fn writeBun(b: *const omemo.Bundle) !void {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try stanza.writeBundle(gpa, &aw.writer, b);
}

fn writeMsg(m: stanza.Message) !void {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try stanza.writeMessage(gpa, &aw.writer, m);
}

test "delta: writeDeviceList limits are inclusive, id and label checks" {
    const ents = try gpa.alloc(stanza.DeviceEntry, stanza.max_devices + 1);
    defer gpa.free(ents);
    for (ents) |*e| e.* = .{ .id = 1 };
    try writeDev(ents[0..stanza.max_devices]);
    try testing.expectError(error.TooMany, writeDev(ents));
    const lab = try gpa.alloc(u8, stanza.max_label_len + 1);
    defer gpa.free(lab);
    @memset(lab, 'l');
    try writeDev(&.{.{ .id = 1, .label = lab[0..stanza.max_label_len] }});
    try testing.expectError(error.TooLong, writeDev(&.{.{ .id = 1, .label = lab }}));
    try testing.expectError(error.InvalidValue, writeDev(&.{.{ .id = 0x8000_0000 }}));
    try writeDev(&.{.{ .id = 0x7fff_ffff }});
}

test "delta: writeBundle refuses a bad signed prekey id, accepts the maximum counts" {
    var pks = [_]omemo.device.PublicPreKey{.{ .id = 1, .key = @splat(4) }};
    var b: omemo.Bundle = .{ .identity_key = @splat(1), .signed_prekey_id = 0, .signed_prekey = @splat(2), .signed_prekey_signature = @splat(3), .prekeys = &pks };
    try testing.expectError(error.InvalidValue, writeBun(&b));
    b.signed_prekey_id = 0x8000_0000;
    try testing.expectError(error.InvalidValue, writeBun(&b));
    b.signed_prekey_id = 0x7fff_ffff;
    try writeBun(&b);
    const many = try gpa.alloc(omemo.device.PublicPreKey, stanza.max_prekeys);
    defer gpa.free(many);
    for (many, 0..) |*p, i| p.* = .{ .id = @intCast(i + 1), .key = @splat(4) };
    b.prekeys = many;
    try writeBun(&b); // exactly max_prekeys
}

test "delta: writeMessage counts are inclusive (recipients, total keys, blob size)" {
    const data = [_]u8{1};
    const keys = try gpa.alloc(stanza.KeyEntry, 1024);
    defer gpa.free(keys);
    for (keys, 0..) |*k, i| k.* = .{ .rid = @intCast(i + 1), .data = &data };

    // recipients: max_recipients one-key recipients pass, one more is TooMany
    var jl: std.ArrayList([]u8) = .empty;
    defer {
        for (jl.items) |j| gpa.free(j);
        jl.deinit(gpa);
    }
    for (0..stanza.max_recipients + 1) |i| try jl.append(gpa, try fmt("u{d}@x", .{i}));
    const jids = jl.items;
    const recips = try gpa.alloc(stanza.Recipient, stanza.max_recipients + 1);
    defer gpa.free(recips);
    for (recips, jids) |*r, j| r.* = .{ .jid = j, .keys = keys[0..1] };
    try writeMsg(.{ .sid = 1, .recipients = recips[0..stanza.max_recipients] });
    try testing.expectError(error.TooMany, writeMsg(.{ .sid = 1, .recipients = recips }));

    // keys in total: 8 x 1024 pass (the same rids under different JIDs are fine), one more is TooMany
    for (recips[0..9]) |*r| r.keys = keys;
    recips[8].keys = keys[0..1];
    try writeMsg(.{ .sid = 1, .recipients = recips[0..8] });
    try testing.expectError(error.TooMany, writeMsg(.{ .sid = 1, .recipients = recips[0..9] }));

    // blob size: max_blob_len passes (and parses back), one more is TooLong, for a key and for the payload
    const big = try gpa.alloc(u8, stanza.max_blob_len + 1);
    defer gpa.free(big);
    @memset(big, 7);
    const one = [_]stanza.KeyEntry{.{ .rid = 1, .data = &data }};
    const r1 = [_]stanza.Recipient{.{ .jid = "a@b", .keys = &one }};
    try writeMsg(.{ .sid = 1, .recipients = &r1, .payload = big[0..stanza.max_blob_len] });
    try testing.expectError(error.TooLong, writeMsg(.{ .sid = 1, .recipients = &r1, .payload = big }));
    const bk = [_]stanza.KeyEntry{.{ .rid = 1, .data = big[0..stanza.max_blob_len] }};
    try writeMsg(.{ .sid = 1, .recipients = &.{.{ .jid = "a@b", .keys = &bk }} });
    const bk2 = [_]stanza.KeyEntry{.{ .rid = 1, .data = big }};
    try testing.expectError(error.TooLong, writeMsg(.{ .sid = 1, .recipients = &.{.{ .jid = "a@b", .keys = &bk2 }} }));

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try stanza.writeMessage(gpa, &aw.writer, .{ .sid = 1, .recipients = &r1, .payload = big[0..stanza.max_blob_len] });
    var p = try stanza.parseMessage(gpa, aw.written());
    defer p.deinit();
    try testing.expectEqual(stanza.max_blob_len, p.value.payload.?.len);
}

test "delta: writeMessage jid of exactly max_jid_len is written" {
    const j = try gpa.alloc(u8, stanza.max_jid_len);
    defer gpa.free(j);
    @memset(j, 'j');
    const data = [_]u8{1};
    const k = [_]stanza.KeyEntry{.{ .rid = 1, .data = &data }};
    try writeMsg(.{ .sid = 1, .recipients = &.{.{ .jid = j, .keys = &k }} });
}

// ── parsers: structure ───────────────────────────────────────────────────

test "delta: bundle singletons, missing elements by exact error, foreign children of <prekeys>" {
    const parts = [_][]const u8{ SPK, SPKS, IK, PKS };
    for (0..4) |i| {
        var dup: [5][]const u8 = undefined;
        var n: usize = 0;
        for (parts, 0..) |p, j| {
            dup[n] = p;
            n += 1;
            if (j == i) {
                dup[n] = p;
                n += 1;
            }
        }
        const x = try bundleXml(dup[0..n]);
        defer gpa.free(x);
        try expectBundle(error.DuplicateElement, x);
        var miss: [3][]const u8 = undefined;
        var m: usize = 0;
        for (parts, 0..) |p, j| if (j != i) {
            miss[m] = p;
            m += 1;
        };
        const y = try bundleXml(miss[0..m]);
        defer gpa.free(y);
        try expectBundle(error.MissingElement, y);
    }
    // a child of <prekeys> that is not <pk> (here with an invalid id and text) is ignored
    const foreign = "<prekeys><foo id='0'>junk</foo><pk xmlns='urn:other' id='x'/><pk id='7'>" ++ k32 ++ "</pk></prekeys>";
    const x = try bundleXml(&.{ SPK, SPKS, IK, foreign });
    defer gpa.free(x);
    var b = try stanza.parseBundle(gpa, x);
    defer b.deinit(gpa);
    try testing.expectEqual(@as(usize, 1), b.prekeys.len);
    try testing.expectEqual(@as(u32, 7), b.prekeys[0].id);
}

test "delta: message structure — foreign children, no recipient, kex spellings, CDATA, jid length" {
    // an unknown child of <header> and of <keys> is ignored
    var p = try stanza.parseMessage(gpa, msgXml("<header sid='1'><other/><keys jid='a@b'><other/><key rid='2'>" ++ k32 ++ "</key></keys></header>"));
    p.deinit();
    // a header without any <keys>
    try expectMessage(error.MissingElement, msgXml("<header sid='1'/>"));
    try expectMessage(error.MissingElement, msgXml("<header sid='1'><other jid='a'/></header>"));
    // <keys> without any <key>
    try expectMessage(error.MissingElement, msgXml("<header sid='1'><keys jid='a@b'><other/></keys></header>"));
    // kex: true / 1 are true, false / 0 are false, anything else is refused
    inline for (.{ .{ "true", true }, .{ "1", true }, .{ "false", false }, .{ "0", false } }) |c| {
        var q = try stanza.parseMessage(gpa, msgXml("<header sid='1'><keys jid='a@b'><key rid='2' kex='" ++ c[0] ++ "'>" ++ k32 ++ "</key></keys></header>"));
        defer q.deinit();
        try testing.expectEqual(c[1], q.value.recipients[0].keys[0].key_exchange);
    }
    // CDATA is text (key and payload)
    var cd = try stanza.parseMessage(gpa, msgXml("<header sid='1'><keys jid='a@b'><key rid='2'><![CDATA[" ++ k32 ++ "]]></key></keys></header><payload><![CDATA[" ++ s64 ++ "]]></payload>"));
    defer cd.deinit();
    try testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), cd.value.recipients[0].keys[0].data);
    try testing.expectEqualSlices(u8, &@as([64]u8, @splat(0)), cd.value.payload.?);
    const ik = try bundleXml(&.{ SPK, SPKS, "<ik><![CDATA[" ++ k32 ++ "]]></ik>", PKS });
    defer gpa.free(ik);
    var b = try stanza.parseBundle(gpa, ik);
    b.deinit(gpa);
    // a jid of exactly max_jid_len is accepted
    const j = try gpa.alloc(u8, stanza.max_jid_len);
    defer gpa.free(j);
    @memset(j, 'j');
    const x = try fmt("<encrypted xmlns='urn:xmpp:omemo:2'><header sid='1'><keys jid='{s}'><key rid='2'>" ++ k32 ++ "</key></keys></header></encrypted>", .{j});
    defer gpa.free(x);
    var q = try stanza.parseMessage(gpa, x);
    defer q.deinit();
    try testing.expectEqualStrings(j, q.value.recipients[0].jid);
}

test "delta: a decoded <key> does not alias the input (jid and data are copied)" {
    const src = try fmt("<encrypted xmlns='urn:xmpp:omemo:2'><header sid='1'><keys jid='alice@x'><key rid='2'>{s}</key></keys></header></encrypted>", .{k32});
    defer gpa.free(src);
    const copy = try gpa.dupe(u8, src);
    var p = try stanza.parseMessage(gpa, copy);
    defer p.deinit();
    @memset(copy, 0xee);
    gpa.free(copy);
    try testing.expectEqualStrings("alice@x", p.value.recipients[0].jid);
}

test "delta: device list label and labelsig are copied, label of exactly max_label_len parses" {
    const lab = try gpa.alloc(u8, stanza.max_label_len);
    defer gpa.free(lab);
    @memset(lab, 'l');
    const src = try fmt("<devices xmlns='urn:xmpp:omemo:2'><device id='1' label='{s}' labelsig='{s}'/><device id='2'/></devices>", .{ lab, s64 });
    defer gpa.free(src);
    const copy = try gpa.dupe(u8, src);
    var p = try stanza.parseDeviceList(gpa, copy);
    defer p.deinit();
    @memset(copy, 0xee);
    gpa.free(copy);
    try testing.expectEqualSlices(u8, lab, p.value[0].label.?);
    try testing.expectEqualSlices(u8, &@as([64]u8, @splat(0)), &p.value[0].label_signature.?);
    try testing.expect(p.value[1].label == null and p.value[1].label_signature == null);
}

test "delta: device list ignores a non-device child, bad ids inside it do not matter" {
    var p = try stanza.parseDeviceList(gpa, "<devices xmlns='urn:xmpp:omemo:2'><thing id='0'/><device id='5'/></devices>");
    defer p.deinit();
    try testing.expectEqual(@as(usize, 1), p.value.len);
}

// ── parsers: size and bound limits ───────────────────────────────────────

test "delta: a document of exactly max_document_len parses, more is TooLong" {
    const base = "<devices xmlns='urn:xmpp:omemo:2'/>";
    const x = try padded(base, stanza.max_document_len - base.len, "");
    defer gpa.free(x);
    try okDevices(x);
    const y = try padded(base, stanza.max_document_len - base.len + 1, "");
    defer gpa.free(y);
    try expectDevices(error.TooLong, y);
}

test "delta: parser bounds of the stanza layer (elements, attributes, name length, encoding)" {
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(gpa);
    try b.appendSlice(gpa, "<devices xmlns='urn:xmpp:omemo:2'>");
    for (0..33000) |_| try b.appendSlice(gpa, "<x/>");
    try b.appendSlice(gpa, "</devices>");
    try expectDevices(error.InvalidXml, b.items);

    b.clearRetainingCapacity();
    try b.appendSlice(gpa, "<devices xmlns='urn:xmpp:omemo:2'><device id='1'");
    for (0..20) |i| try b.print(gpa, " a{d}='v'", .{i});
    try b.appendSlice(gpa, "/></devices>");
    try expectDevices(error.InvalidXml, b.items);

    b.clearRetainingCapacity();
    try b.appendSlice(gpa, "<devices xmlns='urn:xmpp:omemo:2'><");
    try b.appendNTimes(gpa, 'n', 65);
    try b.appendSlice(gpa, "/></devices>");
    try expectDevices(error.InvalidXml, b.items);
    // the same name at 64 bytes is fine
    b.clearRetainingCapacity();
    try b.appendSlice(gpa, "<devices xmlns='urn:xmpp:omemo:2'><");
    try b.appendNTimes(gpa, 'n', 64);
    try b.appendSlice(gpa, "/></devices>");
    try okDevices(b.items);

    // only UTF-8 documents
    try expectDevices(error.InvalidXml, "<?xml version='1.0' encoding='ISO-8859-1'?><devices xmlns='urn:xmpp:omemo:2'/>");
    try expectDevices(error.InvalidXml, "\xff\xfe<\x00d\x00e\x00v\x00i\x00c\x00e\x00s\x00/\x00>\x00");
    try okDevices("<?xml version='1.0' encoding='UTF-8'?><devices xmlns='urn:xmpp:omemo:2'/>");
}

test "delta: ids may repeat across elements (no ID typing)" {
    try okDevices("<devices xmlns='urn:xmpp:omemo:2'><device id='1'/><device id='1'/></devices>");
}

test "delta: absurd id lengths are refused, not overflowed" {
    try expectDevices(error.BadAttribute, "<devices xmlns='urn:xmpp:omemo:2'><device id='99999999999999999999999999'/></devices>");
    try expectDevices(error.BadAttribute, "<devices xmlns='urn:xmpp:omemo:2'><device id='12345678901'/></devices>");
}

// ── base64 whitespace allowance ──────────────────────────────────────────

/// The bundle with `ik` / `spks` text `base64 ++ ws spaces`, parsed.
fn parseWithSpaces(comptime field: []const u8, base64: []const u8, ws: usize) !void {
    const t = try padded(base64, ws, "");
    defer gpa.free(t);
    const el = try fmt("<" ++ field ++ ">{s}</" ++ field ++ ">", .{t});
    defer gpa.free(el);
    const x = if (comptime std.mem.eql(u8, field, "ik")) try bundleXml(&.{ SPK, SPKS, el, PKS }) else try bundleXml(&.{ SPK, el, IK, PKS });
    defer gpa.free(x);
    var b = try stanza.parseBundle(gpa, x);
    b.deinit(gpa);
}

test "delta: the whitespace allowance of a fixed key is exactly len + len/76*2 + 64" {
    // 32-byte key: 44 characters, allowance 44 + 0 + 64
    try parseWithSpaces("ik", k32, 64);
    try testing.expectError(error.BadLength, parseWithSpaces("ik", k32, 65));
    // 64-byte signature: 88 characters, allowance 88 + 2 + 64 = 154
    try parseWithSpaces("spks", s64, 66);
    try testing.expectError(error.BadLength, parseWithSpaces("spks", s64, 67));
}

test "delta: a decoded value longer than the field is BadLength, not BadBase64" {
    // 48 bytes in a 32-byte slot: longer than the decode buffer
    const x = try bundleXml(&.{ SPK, SPKS, "<ik>" ++ comptime rep('A', 64) ++ "</ik>", PKS });
    defer gpa.free(x);
    try expectBundle(error.BadLength, x);
    const y = try bundleXml(&.{ SPK, SPKS, "<ik>" ++ comptime rep('A', 48) ++ "</ik>", PKS });
    defer gpa.free(y);
    try expectBundle(error.BadLength, y);
    const z = try bundleXml(&.{ SPK, SPKS, "<ik>" ++ comptime rep('A', 43) ++ "*</ik>", PKS });
    defer gpa.free(z);
    try expectBundle(error.BadBase64, z);
}

test "delta: blob size and whitespace limits at the boundary (payload)" {
    const head = "<encrypted xmlns='urn:xmpp:omemo:2'><header sid='1'><keys jid='a@b'><key rid='2'>" ++ k32 ++ "</key></keys></header><payload>";
    const tail = "</payload></encrypted>";
    const big = try gpa.alloc(u8, stanza.max_blob_len + 1);
    defer gpa.free(big);
    @memset(big, 9);
    // max_blob_len decoded bytes: accepted; one more: TooLong
    const e1 = try b64of(big[0..stanza.max_blob_len]);
    defer gpa.free(e1);
    const x1 = try fmt("{s}{s}{s}", .{ head, e1, tail });
    defer gpa.free(x1);
    var p = try stanza.parseMessage(gpa, x1);
    try testing.expectEqual(stanza.max_blob_len, p.value.payload.?.len);
    p.deinit();
    const e2 = try b64of(big);
    defer gpa.free(e2);
    const x2 = try fmt("{s}{s}{s}", .{ head, e2, tail });
    defer gpa.free(x2);
    try expectMessage(error.TooLong, x2);
    // text of exactly the allowance (base64 length of max_blob_len, + 76-column CRLF lines, + 64) is
    // accepted, one character more is TooLong
    const enc_len = (stanza.max_blob_len + 2) / 3 * 4;
    const allowance = enc_len + enc_len / 76 * 2 + 64;
    for ([_]usize{ allowance, allowance + 1 }, 0..) |total, i| {
        const t = try padded("AAAA", total - 4, "");
        defer gpa.free(t);
        const x = try fmt("{s}{s}{s}", .{ head, t, tail });
        defer gpa.free(x);
        if (i == 0) {
            var q = try stanza.parseMessage(gpa, x);
            q.deinit();
        } else try expectMessage(error.TooLong, x);
    }
}

// ── SCE ──────────────────────────────────────────────────────────────────

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(gpa, .{});
}

fn writeSce(io: std.Io, env: sce.Envelope, opts: sce.Options) !void {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try sce.write(gpa, io, &aw.writer, env, opts);
}

test "delta: sce.write limits are inclusive (content, time, jid)" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    const el = "<a xmlns='x'/>";
    const c1 = try padded(el, sce.max_document_len - el.len, "");
    defer gpa.free(c1);
    try writeSce(io, .{ .content = c1 }, .{ .rpad_max = 0 });
    const c2 = try padded(el, sce.max_document_len - el.len + 1, "");
    defer gpa.free(c2);
    try testing.expectError(error.InvalidContent, writeSce(io, .{ .content = c2 }, .{ .rpad_max = 0 }));

    const c = "<a xmlns='x'/>";
    // a time of 64 characters (the longest) is written, 65 is TooLong although it is a valid date-time
    const t64 = "2026-12-10T10:00:00." ++ comptime rep('1', 43) ++ "Z";
    const t65 = "2026-12-10T10:00:00." ++ comptime rep('1', 44) ++ "Z";
    try testing.expectEqual(@as(usize, 64), t64.len);
    try writeSce(io, .{ .content = c, .time = t64 }, .{});
    try testing.expectError(error.TooLong, writeSce(io, .{ .content = c, .time = t65 }, .{}));

    const j = try gpa.alloc(u8, sce.max_jid_len + 1);
    defer gpa.free(j);
    @memset(j, 'j');
    try writeSce(io, .{ .content = c, .to = j[0..sce.max_jid_len], .from = j[0..sce.max_jid_len] }, .{});
    try testing.expectError(error.TooLong, writeSce(io, .{ .content = c, .from = j }, .{}));
}

test "delta: rpad is clamped to max_rpad_len, drawn from the alphabet, and random" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    // a huge rpad_max must not overrun the 4096-byte pad buffer
    for (0..8) |_| {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        try sce.write(gpa, io, &aw.writer, .{ .content = "<a xmlns='x'/>" }, .{ .rpad_max = 1 << 20 });
        var p = try sce.parse(gpa, aw.written());
        defer p.deinit();
        try testing.expect(p.value.rpad.?.len <= sce.max_rpad_len);
    }
    // rpad_max = 1: both lengths 0 and 1 occur (the bound is inclusive)
    var seen: [2]bool = .{ false, false };
    for (0..64) |_| {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        try sce.write(gpa, io, &aw.writer, .{ .content = "<a xmlns='x'/>" }, .{ .rpad_max = 1 });
        var p = try sce.parse(gpa, aw.written());
        defer p.deinit();
        seen[p.value.rpad.?.len] = true;
    }
    try testing.expect(seen[0] and seen[1]);
    // the characters: only A-Z a-z 0-9, and (over ~4800 draws) all 62 of them
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    var hit: [62]bool = @splat(false);
    for (0..24) |_| {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        try sce.write(gpa, io, &aw.writer, .{ .content = "<a xmlns='x'/>" }, .{ .rpad_max = 400 });
        var p = try sce.parse(gpa, aw.written());
        defer p.deinit();
        for (p.value.rpad.?) |ch| {
            const at = std.mem.findScalar(u8, alphabet, ch) orelse return error.CharOutsideAlphabet;
            hit[at] = true;
        }
    }
    for (hit) |h| try testing.expect(h);
}

fn sceDoc(comptime middle: []const u8) []const u8 {
    return "<envelope xmlns='urn:xmpp:sce:1'>" ++ middle ++ "</envelope>";
}

test "delta: sce.parse accepts an envelope of max_document_len + 128 bytes, not one more" {
    const base = sceDoc("<content/>");
    const a = try padded(base, sce.max_document_len + 128 - base.len, "");
    defer gpa.free(a);
    try okSce(a);
    const b = try padded(base, sce.max_document_len + 129 - base.len, "");
    defer gpa.free(b);
    try expectSce(error.TooLong, b);
}

test "delta: parser bounds of the sce layer" {
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(gpa);
    const open = "<envelope xmlns='urn:xmpp:sce:1'><content>";
    const close = "</content></envelope>";
    // depth
    try b.appendSlice(gpa, open);
    try b.appendSlice(gpa, "<a xmlns='x'>");
    for (0..70) |_| try b.appendSlice(gpa, "<b>");
    for (0..70) |_| try b.appendSlice(gpa, "</b>");
    try b.appendSlice(gpa, "</a>");
    try b.appendSlice(gpa, close);
    try expectSce(error.InvalidXml, b.items);
    // elements
    b.clearRetainingCapacity();
    try b.appendSlice(gpa, open);
    try b.appendSlice(gpa, "<a xmlns='x'>");
    for (0..70000) |_| try b.appendSlice(gpa, "<b/>");
    try b.appendSlice(gpa, "</a>");
    try b.appendSlice(gpa, close);
    try expectSce(error.InvalidXml, b.items);
    // attributes
    b.clearRetainingCapacity();
    try b.appendSlice(gpa, open);
    try b.appendSlice(gpa, "<a xmlns='x'");
    for (0..70) |i| try b.print(gpa, " a{d}='v'", .{i});
    try b.appendSlice(gpa, "/>");
    try b.appendSlice(gpa, close);
    try expectSce(error.InvalidXml, b.items);
    // name length
    b.clearRetainingCapacity();
    try b.appendSlice(gpa, open);
    try b.appendSlice(gpa, "<a xmlns='x'><");
    try b.appendNTimes(gpa, 'n', 257);
    try b.appendSlice(gpa, "/></a>");
    try b.appendSlice(gpa, close);
    try expectSce(error.InvalidXml, b.items);
    // DOCTYPE and a non-UTF-8 document
    try expectSce(error.InvalidXml, "<!DOCTYPE envelope><envelope xmlns='urn:xmpp:sce:1'><content/></envelope>");
    try expectSce(error.InvalidXml, "<?xml version='1.0' encoding='ISO-8859-1'?><envelope xmlns='urn:xmpp:sce:1'><content/></envelope>");
    // `id` attributes repeat freely in the content
    var p = try sce.parse(gpa, sceDoc("<content><a xmlns='x' id='1'/><b xmlns='x' id='1'/></content>"));
    p.deinit();
}

test "delta: sce.parse affix elements — singletons, attribute bounds, rpad bounds, CDATA" {
    try expectSce(error.DuplicateElement, sceDoc("<content/><rpad/><rpad/>"));
    try expectSce(error.DuplicateElement, sceDoc("<content/><time stamp='2026-12-10T10:00:00Z'/><time stamp='2026-12-10T10:00:00Z'/>"));
    try expectSce(error.DuplicateElement, sceDoc("<content/><from jid='a'/><from jid='b'/>"));
    try expectSce(error.MissingElement, sceDoc("<to jid='a'/>"));
    try expectSce(error.BadAttribute, sceDoc("<content/><to jid=''/>"));
    try expectSce(error.BadAttribute, sceDoc("<content/><from jid=''/>"));
    try expectSce(error.MissingAttribute, sceDoc("<content/><from/>"));

    const j = try gpa.alloc(u8, sce.max_jid_len + 1);
    defer gpa.free(j);
    @memset(j, 'j');
    for ([_][]const u8{ "to", "from" }) |name| {
        const ok = try fmt("<envelope xmlns='urn:xmpp:sce:1'><content/><{s} jid='{s}'/></envelope>", .{ name, j[0..sce.max_jid_len] });
        defer gpa.free(ok);
        try okSce(ok);
        const over = try fmt("<envelope xmlns='urn:xmpp:sce:1'><content/><{s} jid='{s}'/></envelope>", .{ name, j });
        defer gpa.free(over);
        try expectSce(error.TooLong, over);
    }
    // a time of 64 characters parses, 65 is TooLong
    const t64 = "2026-12-10T10:00:00." ++ comptime rep('1', 43) ++ "Z";
    const t65 = "2026-12-10T10:00:00." ++ comptime rep('1', 44) ++ "Z";
    var p = try sce.parse(gpa, sceDoc("<content/><time stamp='" ++ t64 ++ "'/>"));
    p.deinit();
    try expectSce(error.TooLong, sceDoc("<content/><time stamp='" ++ t65 ++ "'/>"));

    // rpad: 4096 characters pass, 4097 are TooLong, CDATA counts as text
    const r = try gpa.alloc(u8, sce.max_rpad_len + 1);
    defer gpa.free(r);
    @memset(r, 'r');
    const rok = try fmt("<envelope xmlns='urn:xmpp:sce:1'><content/><rpad>{s}</rpad></envelope>", .{r[0..sce.max_rpad_len]});
    defer gpa.free(rok);
    var q = try sce.parse(gpa, rok);
    try testing.expectEqual(sce.max_rpad_len, q.value.rpad.?.len);
    q.deinit();
    const rbad = try fmt("<envelope xmlns='urn:xmpp:sce:1'><content/><rpad>{s}</rpad></envelope>", .{r});
    defer gpa.free(rbad);
    try expectSce(error.TooLong, rbad);
    var cd = try sce.parse(gpa, sceDoc("<content/><rpad><![CDATA[abc]]>def</rpad>"));
    defer cd.deinit();
    try testing.expectEqualStrings("abcdef", cd.value.rpad.?);
}

test "delta: sce.parse owns its result (content is copied) and frees on a late error" {
    const src = "<envelope xmlns='urn:xmpp:sce:1'><content><a xmlns='x'>text</a></content><rpad>pad</rpad><to jid='t@x'/></envelope>";
    const copy = try gpa.dupe(u8, src);
    var p = try sce.parse(gpa, copy);
    defer p.deinit();
    @memset(copy, 0xee);
    gpa.free(copy);
    try testing.expectEqualStrings("<a xmlns='x'>text</a>", p.value.envelope.content);
    try testing.expectEqualStrings("pad", p.value.rpad.?);
    try testing.expectEqualStrings("t@x", p.value.envelope.to.?);
    // content copied into the arena, then the time is refused: nothing leaks (testing allocator)
    try expectSce(error.BadAttribute, sceDoc("<content><a xmlns='x'/></content><rpad>pad</rpad><time stamp='x'/>"));
    try expectSce(error.BadAttribute, sceDoc("<content><a xmlns='x'/></content><to jid=''/>"));
}

test "delta: sce content spans several top-level children and text, and the envelope's own whitespace" {
    var p = try sce.parse(gpa, sceDoc("<content> <a xmlns='x'/>mid<b xmlns='y'>z</b> </content>"));
    defer p.deinit();
    try testing.expectEqualStrings(" <a xmlns='x'/>mid<b xmlns='y'>z</b> ", p.value.envelope.content);
    var q = try sce.parse(gpa, sceDoc("<content/>"));
    defer q.deinit();
    try testing.expectEqualStrings("", q.value.envelope.content);
}

// ── XEP-0082 stamps ──────────────────────────────────────────────────────

test "delta: formatStamp range" {
    var buf: [20]u8 = undefined;
    try testing.expectError(error.OutOfRange, sce.formatStamp(&buf, -1));
    try testing.expectError(error.OutOfRange, sce.formatStamp(&buf, 253402300800));
    try testing.expectEqualStrings("1970-01-01T00:00:00Z", try sce.formatStamp(&buf, 0));
    try testing.expectEqualStrings("9999-12-31T23:59:59Z", try sce.formatStamp(&buf, 253402300799));
    try testing.expectEqualStrings("2000-03-01T00:00:00Z", try sce.formatStamp(&buf, 951868800));
    try testing.expectEqualStrings("2100-03-01T00:00:00Z", try sce.formatStamp(&buf, 4107542400));
    try testing.expectEqualStrings("2026-01-02T03:04:05Z", try sce.formatStamp(&buf, 1767323045));
}

test "delta: parseStamp — calendar and era arithmetic (values: Python calendar.timegm)" {
    const cases = [_]struct { []const u8, i64 }{
        .{ "2000-03-01T00:00:00Z", 951868800 },
        .{ "2100-01-01T00:00:00Z", 4102444800 },
        .{ "2100-03-01T00:00:00Z", 4107542400 },
        .{ "1900-03-01T00:00:00Z", -2203891200 },
        .{ "2400-03-01T00:00:00Z", 13574649600 },
        .{ "9999-12-31T00:00:00Z", 253402214400 },
        .{ "2014-07-10T17:06:00+01:30", 1405006560 },
    };
    for (cases) |c| try testing.expectEqual(c[1], try sce.parseStamp(c[0]));
    // 17:06 at +01:30 is 15:36 UTC; 13:36 at -02:00 is 15:36 UTC
    try testing.expectEqual(@as(i64, 1405006560), try sce.parseStamp("2014-07-10T13:36:00-02:00"));
    // seconds, minutes and hours are weighted 1, 60, 3600
    try testing.expectEqual(@as(i64, 3600 * 3 + 60 * 4 + 5), try sce.parseStamp("1970-01-01T03:04:05Z"));
    // the day of month counts from 1
    try testing.expectEqual(@as(i64, 86400), try sce.parseStamp("1970-01-02T00:00:00Z"));
    // February and the leap rules: 1900 and 2100 are not leap years, 2000 and 2400 are, 2024 is
    for ([_][]const u8{ "1900-02-29T00:00:00Z", "2100-02-29T00:00:00Z", "2023-02-29T00:00:00Z", "2024-02-30T00:00:00Z" }) |bad|
        try testing.expectError(error.InvalidStamp, sce.parseStamp(bad));
    for ([_][]const u8{ "2000-02-29T00:00:00Z", "2400-02-29T00:00:00Z", "2024-02-29T00:00:00Z", "2023-02-28T00:00:00Z" }) |good|
        _ = try sce.parseStamp(good);
    // last day of every month, one more is refused
    const mdays = [_]u8{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    for (mdays, 1..) |md, mo| {
        var buf: [20]u8 = undefined;
        const ok = try std.fmt.bufPrint(&buf, "2023-{d:0>2}-{d:0>2}T00:00:00Z", .{ mo, md });
        _ = try sce.parseStamp(ok);
        var buf2: [20]u8 = undefined;
        const over = try std.fmt.bufPrint(&buf2, "2023-{d:0>2}-{d:0>2}T00:00:00Z", .{ mo, md + 1 });
        try testing.expectError(error.InvalidStamp, sce.parseStamp(over));
    }
}

test "delta: parseStamp refusals" {
    const bad = [_][]const u8{
        "2014/07-10T17:06:00Z", "2014-07/10T17:06:00Z", "2014-07-10T17/06:00Z", "2014-07-10T17:06/00Z", // separators
        "2014-07-10T17:06:0/Z", "2014-07-10T17:06:0:Z", "201:-07-10T17:06:00Z", "/014-07-10T17:06:00Z", // not digits
        "2014-00-10T17:06:00Z", "2014-07-00T17:06:00Z", "2014-13-10T17:06:00Z", // month, day
        "2014-07-10T24:00:00Z", "2014-07-10T17:60:00Z", "2014-07-10T17:06:60Z", // hour, minute, second
        "2014-07-10T17:06:00.5", // a fraction and no zone
        "2014-07-10T17:06:00+02-00", "2014-07-10T17:06:00+02:60", "2014-07-10T17:06:00+24:00", // offsets
        "2014-07-10T17:06:00.Z",     "2014-07-10T17:06:00Zx",     "2014-07-10T17:06:00 ",
        "2026-12-10T10:00:00." ++ comptime rep('1', 44) ++ "Z", // 65 characters
    };
    for (bad) |s| testing.expectError(error.InvalidStamp, sce.parseStamp(s)) catch |e| {
        std.debug.print("stamp accepted: {s}\n", .{s});
        return e;
    };
    // 64 characters pass; the largest hour, minute, second and offsets pass
    _ = try sce.parseStamp("2026-12-10T10:00:00." ++ comptime rep('1', 43) ++ "Z");
    _ = try sce.parseStamp("2014-07-10T23:59:59Z");
    _ = try sce.parseStamp("2014-07-10T17:06:00+23:59");
    _ = try sce.parseStamp("2014-07-10T17:06:00-23:59");
    try testing.expectEqual(try sce.parseStamp("2014-07-10T17:06:00Z") - 3600, try sce.parseStamp("2014-07-10T17:06:00+01:00"));
    try testing.expectEqual(try sce.parseStamp("2014-07-10T17:06:00Z") + 3600, try sce.parseStamp("2014-07-10T17:06:00-01:00"));
    try testing.expectEqual(try sce.parseStamp("2014-07-10T17:06:00Z") - 59 * 60, try sce.parseStamp("2014-07-10T17:06:00+00:59"));
}
