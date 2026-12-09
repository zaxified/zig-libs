// SPDX-License-Identifier: MIT

//! Tests of `stanza.zig` (XEP-0384 XML) and `sce.zig` (XEP-0420): build -> parse round trips,
//! parsing of XEP-shaped examples (the XEPs' examples use placeholders such as `BASE64ENCODED...`
//! for key material, so the base64 here is real data of the right size and the surrounding
//! structure — element names, attributes, nesting, whitespace — is the XEP's: XEP-0384 0.9.1 device
//! list (5.3.1), bundle (5.3.2) and `<encrypted>` (4.1) examples, XEP-0420 `<envelope>` example),
//! parsing of python-twomemo's own `etree.py` output (frozen under `testdata/twomemo/xml/`,
//! recipe `tools/twomemo/xml_oracle.py`), refusals, bounds.
//!
//! Live lane: `OMEMO_XML_OUT=<dir>` makes `oracle fixtures` write OUR XML for the same values into
//! `<dir>` (with `expected.json`); `xml_oracle.py check <dir>` then has python-twomemo parse it.

const std = @import("std");
const omemo = @import("root.zig");
const stanza = omemo.stanza;
const sce = omemo.sce;
const b64 = @import("b64ct");

const testing = std.testing;
const gpa = testing.allocator;

fn render(comptime f: anytype, args: anytype) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try @call(.auto, f, .{ gpa, &aw.writer } ++ args);
    return aw.toOwnedSlice();
}

fn b64of(a: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try a.alloc(u8, b64.standard.encodedLen(bytes.len));
    return @constCast(b64.standard.encode(out, bytes));
}

fn zeros(comptime n: usize) []const u8 {
    comptime var buf: [b64.standard.encodedLen(n)]u8 = undefined;
    const z: [n]u8 = @splat(0);
    comptime {
        _ = b64.standard.encode(&buf, &z);
    }
    const final = buf;
    return &final;
}

const k32 = zeros(32);
const s64 = zeros(64);

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(gpa, .{});
}

// ── round trips ──────────────────────────────────────────────────────────

test "device list: round trip, escaping, optional label" {
    var sig: [64]u8 = undefined;
    for (&sig, 0..) |*b, i| b.* = @intCast(i);
    const entries = [_]stanza.DeviceEntry{
        .{ .id = 12345, .label = "Gajim on <Ubuntu> & \"Linux\"\n'x'", .label_signature = sig },
        .{ .id = 4223 },
        .{ .id = 4294967295, .label = "no sig" },
    };
    const xml = try render(stanza.writeDeviceList, .{@as([]const stanza.DeviceEntry, &entries)});
    defer gpa.free(xml);
    try testing.expect(std.mem.startsWith(u8, xml, "<devices xmlns=\"urn:xmpp:omemo:2\">"));
    var p = try stanza.parseDeviceList(gpa, xml);
    defer p.deinit();
    try testing.expectEqual(@as(usize, 3), p.value.len);
    try testing.expectEqual(@as(u32, 12345), p.value[0].id);
    try testing.expectEqualStrings(entries[0].label.?, p.value[0].label.?);
    try testing.expectEqualSlices(u8, &sig, &p.value[0].label_signature.?);
    try testing.expect(p.value[1].label == null and p.value[1].label_signature == null);
    try testing.expectEqual(@as(u32, 4294967295), p.value[2].id);
    try testing.expectEqualStrings("no sig", p.value[2].label.?);
    try testing.expect(p.value[2].label_signature == null);
}

test "device list: empty list, and a signed label verifies end to end" {
    const xml = try render(stanza.writeDeviceList, .{@as([]const stanza.DeviceEntry, &.{})});
    defer gpa.free(xml);
    var p = try stanza.parseDeviceList(gpa, xml);
    defer p.deinit();
    try testing.expectEqual(@as(usize, 0), p.value.len);

    var th = testIo();
    defer th.deinit();
    var d: omemo.Device = undefined;
    omemo.Device.init(th.io(), 1, &d);
    defer d.deinit(gpa);
    const sig = d.signLabel("Phone");
    const xml2 = try render(stanza.writeDeviceList, .{@as([]const stanza.DeviceEntry, &.{.{ .id = 7, .label = "Phone", .label_signature = sig }})});
    defer gpa.free(xml2);
    var p2 = try stanza.parseDeviceList(gpa, xml2);
    defer p2.deinit();
    try testing.expect(omemo.Device.verifyLabel(d.identityKey(), p2.value[0].label.?, p2.value[0].label_signature.?));
}

test "bundle: Device -> XML -> Bundle, verifies and selects" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var d: omemo.Device = undefined;
    omemo.Device.init(io, 1, &d);
    defer d.deinit(gpa);
    try d.generatePreKeys(gpa, io, 30);
    var b = try d.bundle(gpa);
    defer b.deinit(gpa);
    const xml = try render(stanza.writeBundle, .{&b});
    defer gpa.free(xml);
    var q = try stanza.parseBundle(gpa, xml);
    defer q.deinit(gpa);
    try testing.expectEqualSlices(u8, &b.identity_key, &q.identity_key);
    try testing.expectEqual(b.signed_prekey_id, q.signed_prekey_id);
    try testing.expectEqualSlices(u8, &b.signed_prekey, &q.signed_prekey);
    try testing.expectEqualSlices(u8, &b.signed_prekey_signature, &q.signed_prekey_signature);
    try testing.expectEqual(b.prekeys.len, q.prekeys.len);
    for (b.prekeys, q.prekeys) |x, y| {
        try testing.expectEqual(x.id, y.id);
        try testing.expectEqualSlices(u8, &x.key, &y.key);
    }
    try testing.expect(q.verify() and q.hasEnoughPreKeys());
    _ = try q.select(0);
}

test "message: round trip, kex flag, several recipients, empty message" {
    const km1 = [_]u8{ 1, 2, 3, 4, 5 };
    const km2 = [_]u8{ 9, 8, 7 };
    const keys_a = [_]stanza.KeyEntry{
        .{ .rid = 31415, .data = &km1 },
        .{ .rid = 12321, .key_exchange = true, .data = &km2 },
    };
    const keys_b = [_]stanza.KeyEntry{.{ .rid = 1337, .data = &km2 }};
    const recips = [_]stanza.Recipient{
        .{ .jid = "juliet@capulet.lit", .keys = &keys_a },
        .{ .jid = "r&j<>@montague.lit", .keys = &keys_b },
    };
    const m: stanza.Message = .{ .sid = 27183, .recipients = &recips, .payload = "ciphertext!" };
    const xml = try render(stanza.writeMessage, .{m});
    defer gpa.free(xml);
    var p = try stanza.parseMessage(gpa, xml);
    defer p.deinit();
    try testing.expectEqual(@as(u32, 27183), p.value.sid);
    try testing.expectEqual(@as(usize, 2), p.value.recipients.len);
    try testing.expectEqualStrings("r&j<>@montague.lit", p.value.recipients[1].jid);
    try testing.expectEqual(@as(usize, 2), p.value.recipients[0].keys.len);
    try testing.expect(!p.value.recipients[0].keys[0].key_exchange and p.value.recipients[0].keys[1].key_exchange);
    try testing.expectEqualSlices(u8, &km2, p.value.recipients[0].keys[1].data);
    try testing.expectEqualStrings("ciphertext!", p.value.payload.?);

    const empty: stanza.Message = .{ .sid = 1, .recipients = &.{.{ .jid = "a@b", .keys = &.{.{ .rid = 2, .data = &km1 }} }} };
    const xml2 = try render(stanza.writeMessage, .{empty});
    defer gpa.free(xml2);
    try testing.expect(std.mem.indexOf(u8, xml2, "<payload") == null);
    var p2 = try stanza.parseMessage(gpa, xml2);
    defer p2.deinit();
    try testing.expect(p2.value.payload == null);
}

test "message: a real session's output survives the XML layer" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    var alice: omemo.Device = undefined;
    var bob: omemo.Device = undefined;
    omemo.Device.init(io, 1, &alice);
    defer alice.deinit(gpa);
    omemo.Device.init(io, 1, &bob);
    defer bob.deinit(gpa);
    try bob.generatePreKeys(gpa, io, 30);
    var bb = try bob.bundle(gpa);
    defer bb.deinit(gpa);
    var s: omemo.Session = undefined;
    const peer = try bb.pick(io);
    try omemo.Session.initActive(&alice, &peer, io, &s);
    defer s.deinit(gpa);
    const enc = try omemo.payload.encrypt(gpa, io, "<envelope/>");
    defer gpa.free(enc.ciphertext);
    const km = enc.key_material.toBytes();
    const m1 = try s.encrypt(gpa, &km);
    defer gpa.free(m1.bytes);
    try testing.expect(m1.key_exchange);
    const msg: stanza.Message = .{ .sid = 5, .payload = enc.ciphertext, .recipients = &.{.{ .jid = "bob@x", .keys = &.{.{ .rid = 9, .key_exchange = m1.key_exchange, .data = m1.bytes }} }} };
    const xml = try render(stanza.writeMessage, .{msg});
    defer gpa.free(xml);
    var p = try stanza.parseMessage(gpa, xml);
    defer p.deinit();
    const k = p.value.recipients[0].keys[0];
    try testing.expect(k.key_exchange);
    try testing.expectEqualSlices(u8, m1.bytes, k.data);
}

// ── XEP-shaped examples, unknown content ─────────────────────────────────

test "XEP-0384 shaped device list: whitespace, unknown attribute and element ignored" {
    const raw: [64]u8 = @splat(7);
    const sig = try b64of(gpa, &raw);
    defer gpa.free(sig);
    const xml = try std.fmt.allocPrint(gpa,
        \\<devices xmlns='urn:xmpp:omemo:2'>
        \\  <device id='12345' label='Gajim on Ubuntu Linux' labelsig='{s}'/>
        \\  <device id='4223' label='Gajim on Android' extra='x'/>
        \\  <device id='31415'/>
        \\  <future xmlns='urn:example'/>
        \\</devices>
    , .{sig});
    defer gpa.free(xml);
    var p = try stanza.parseDeviceList(gpa, xml);
    defer p.deinit();
    try testing.expectEqual(@as(usize, 3), p.value.len);
    try testing.expectEqualStrings("Gajim on Ubuntu Linux", p.value[0].label.?);
    try testing.expect(p.value[0].label_signature != null);
    try testing.expectEqual(@as(u32, 31415), p.value[2].id);
}

test "XEP-0384 shaped bundle and encrypted element (any child order, whitespace in base64)" {
    const bxml = try std.fmt.allocPrint(gpa,
        \\<bundle xmlns='urn:xmpp:omemo:2'>
        \\  <ik>{s}</ik>
        \\  <spks>{s}</spks>
        \\  <spk id='1'>{s}</spk>
        \\  <prekeys>
        \\    <pk id='1'>{s}</pk>
        \\    <pk id='2'>{s}</pk>
        \\  </prekeys>
        \\</bundle>
    , .{ k32, s64, k32, k32, k32 });
    defer gpa.free(bxml);
    var b = try stanza.parseBundle(gpa, bxml);
    defer b.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), b.prekeys.len);
    try testing.expectEqual(@as(u32, 1), b.signed_prekey_id);

    const mxml = try std.fmt.allocPrint(gpa,
        \\<encrypted xmlns='urn:xmpp:omemo:2'>
        \\  <header sid='27183'>
        \\    <keys jid='juliet@capulet.lit'>
        \\      <key rid='31415'>{s}</key>
        \\      <key rid='12321' kex='true'>
        \\        {s}
        \\      </key>
        \\    </keys>
        \\    <keys jid='romeo@montague.lit'>
        \\      <key rid='1337' kex='1'>{s}</key>
        \\    </keys>
        \\  </header>
        \\  <payload>{s}</payload>
        \\</encrypted>
    , .{ k32, k32, k32, s64 });
    defer gpa.free(mxml);
    var m = try stanza.parseMessage(gpa, mxml);
    defer m.deinit();
    try testing.expectEqual(@as(usize, 2), m.value.recipients.len);
    try testing.expect(m.value.recipients[0].keys[1].key_exchange and m.value.recipients[1].keys[0].key_exchange);
    try testing.expectEqual(@as(usize, 64), m.value.payload.?.len);
}

test "prefixed namespace is the same element" {
    const xml = "<o:devices xmlns:o='urn:xmpp:omemo:2'><o:device id='5'/></o:devices>";
    var p = try stanza.parseDeviceList(gpa, xml);
    defer p.deinit();
    try testing.expectEqual(@as(u32, 5), p.value[0].id);
}

// ── python-twomemo's etree.py output ─────────────────────────────────────

const Expected = struct {
    devices: []const struct { id: u32, label: ?[]const u8, labelsig: ?[]const u8 },
    bundle: struct {
        ik: []const u8,
        spk_id: u32,
        spk: []const u8,
        spks: []const u8,
        prekeys: []const struct { id: u32, key: []const u8 },
    },
    message: struct {
        sid: u32,
        keys: []const struct { jid: []const u8, rid: u32, kex: bool, key: []const u8 },
        payload: ?[]const u8,
    },
};

const fx_devices = @embedFile("testdata/twomemo/xml/devices.xml");
const fx_bundle = @embedFile("testdata/twomemo/xml/bundle.xml");
const fx_message = @embedFile("testdata/twomemo/xml/message.xml");
const fx_expected = @embedFile("testdata/twomemo/xml/expected.json");

fn unb64(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len);
    return @constCast(try b64.standard.decode(out, s));
}

fn checkOracleValues(a: std.mem.Allocator, ex: Expected, devs: []const stanza.DeviceEntry, b: omemo.Bundle, m: stanza.Message) !void {
    try testing.expectEqual(ex.devices.len, devs.len);
    for (ex.devices) |e| {
        const g = for (devs) |d| {
            if (d.id == e.id) break d;
        } else return error.TestUnexpectedResult;
        if (e.label) |l| try testing.expectEqualStrings(l, g.label.?) else try testing.expect(g.label == null);
        if (e.labelsig) |s| try testing.expectEqualSlices(u8, try unb64(a, s), &g.label_signature.?) else try testing.expect(g.label_signature == null);
    }
    try testing.expectEqualSlices(u8, try unb64(a, ex.bundle.ik), &b.identity_key);
    try testing.expectEqualSlices(u8, try unb64(a, ex.bundle.spk), &b.signed_prekey);
    try testing.expectEqualSlices(u8, try unb64(a, ex.bundle.spks), &b.signed_prekey_signature);
    try testing.expectEqual(ex.bundle.spk_id, b.signed_prekey_id);
    try testing.expectEqual(ex.bundle.prekeys.len, b.prekeys.len);
    for (ex.bundle.prekeys) |e| {
        for (b.prekeys) |g| if (g.id == e.id) {
            try testing.expectEqualSlices(u8, try unb64(a, e.key), &g.key);
            break;
        } else {} else return error.TestUnexpectedResult;
    }
    try testing.expectEqual(ex.message.sid, m.sid);
    if (ex.message.payload) |p| try testing.expectEqualSlices(u8, try unb64(a, p), m.payload.?) else try testing.expect(m.payload == null);
    var n: usize = 0;
    for (m.recipients) |r| n += r.keys.len;
    try testing.expectEqual(ex.message.keys.len, n);
    for (ex.message.keys) |e| {
        var found = false;
        for (m.recipients) |r| if (std.mem.eql(u8, r.jid, e.jid)) for (r.keys) |k| if (k.rid == e.rid) {
            try testing.expectEqual(e.kex, k.key_exchange);
            try testing.expectEqualSlices(u8, try unb64(a, e.key), k.data);
            found = true;
        };
        try testing.expect(found);
    }
}

test "oracle fixtures: python-twomemo etree.py output parses to its values, and our output round-trips" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const ex = (try std.json.parseFromSlice(Expected, a, fx_expected, .{ .ignore_unknown_fields = true })).value;

    var devs = try stanza.parseDeviceList(gpa, fx_devices);
    defer devs.deinit();
    var bundle = try stanza.parseBundle(gpa, fx_bundle);
    defer bundle.deinit(gpa);
    var msg = try stanza.parseMessage(gpa, fx_message);
    defer msg.deinit();
    try checkOracleValues(a, ex, devs.value, bundle, msg.value);

    // Our writers -> our parsers give the same values again.
    const x1 = try render(stanza.writeDeviceList, .{devs.value});
    defer gpa.free(x1);
    const x2 = try render(stanza.writeBundle, .{&bundle});
    defer gpa.free(x2);
    const x3 = try render(stanza.writeMessage, .{msg.value});
    defer gpa.free(x3);
    var d2 = try stanza.parseDeviceList(gpa, x1);
    defer d2.deinit();
    var b2 = try stanza.parseBundle(gpa, x2);
    defer b2.deinit(gpa);
    var m2 = try stanza.parseMessage(gpa, x3);
    defer m2.deinit();
    try checkOracleValues(a, ex, d2.value, b2, m2.value);

    // Live lane: hand OUR XML to python-twomemo (`xml_oracle.py check <dir>`).
    if (std.testing.environ.getPosix("OMEMO_XML_OUT")) |dir| {
        var th = testIo();
        defer th.deinit();
        const cwd = std.Io.Dir.cwd();
        try cwd.createDirPath(th.io(), dir);
        inline for (.{ .{ "devices.xml", x1 }, .{ "bundle.xml", x2 }, .{ "message.xml", x3 }, .{ "expected.json", fx_expected } }) |f| {
            const path = try std.fmt.allocPrint(a, "{s}/{s}", .{ dir, f[0] });
            try cwd.writeFile(th.io(), .{ .sub_path = path, .data = f[1] });
        }
    }
}

// ── refusals ─────────────────────────────────────────────────────────────

fn expectDevices(err: anyerror, xml: []const u8) !void {
    if (stanza.parseDeviceList(gpa, xml)) |p| {
        var q = p;
        q.deinit();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(err, e);
}

fn expectBundle(err: anyerror, xml: []const u8) !void {
    if (stanza.parseBundle(gpa, xml)) |p| {
        var q = p;
        q.deinit(gpa);
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(err, e);
}

fn expectMessage(err: anyerror, xml: []const u8) !void {
    if (stanza.parseMessage(gpa, xml)) |p| {
        var q = p;
        q.deinit();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(err, e);
}

test "refusals: device list" {
    try expectDevices(error.WrongElement, "<devices xmlns='urn:xmpp:omemo:0'/>");
    try expectDevices(error.WrongElement, "<devices/>");
    try expectDevices(error.WrongElement, "<bundle xmlns='urn:xmpp:omemo:2'/>");
    try expectDevices(error.InvalidXml, "<devices xmlns='urn:xmpp:omemo:2'>");
    try expectDevices(error.InvalidXml, "<!DOCTYPE devices [<!ENTITY a 'b'>]><devices xmlns='urn:xmpp:omemo:2'/>");
    try expectDevices(error.MissingAttribute, "<devices xmlns='urn:xmpp:omemo:2'><device/></devices>");
    try expectDevices(error.BadAttribute, "<devices xmlns='urn:xmpp:omemo:2'><device id='-1'/></devices>");
    try expectDevices(error.BadAttribute, "<devices xmlns='urn:xmpp:omemo:2'><device id='4294967296'/></devices>");
    try expectDevices(error.BadAttribute, "<devices xmlns='urn:xmpp:omemo:2'><device id='+5'/></devices>");
    try expectDevices(error.BadAttribute, "<devices xmlns='urn:xmpp:omemo:2'><device id=''/></devices>");
    try expectDevices(error.BadBase64, "<devices xmlns='urn:xmpp:omemo:2'><device id='1' label='x' labelsig='!!!!'/></devices>");
    try expectDevices(error.BadLength, "<devices xmlns='urn:xmpp:omemo:2'><device id='1' label='x' labelsig='AAAA'/></devices>");
    // a device in another namespace is not a device
    var p = try stanza.parseDeviceList(gpa, "<devices xmlns='urn:xmpp:omemo:2'><device xmlns='urn:other' id='x'/></devices>");
    defer p.deinit();
    try testing.expectEqual(@as(usize, 0), p.value.len);
}

test "refusals: device list bounds" {
    var entries: std.ArrayList(stanza.DeviceEntry) = .empty;
    defer entries.deinit(gpa);
    for (0..stanza.max_devices + 1) |i| try entries.append(gpa, .{ .id = @intCast(i) });
    const ok = try render(stanza.writeDeviceList, .{entries.items[0..stanza.max_devices]});
    defer gpa.free(ok);
    var p = try stanza.parseDeviceList(gpa, ok);
    p.deinit();
    const big = try render(stanza.writeDeviceList, .{entries.items});
    defer gpa.free(big);
    try expectDevices(error.TooMany, big);

    const long_label = try gpa.alloc(u8, stanza.max_label_len + 1);
    defer gpa.free(long_label);
    @memset(long_label, 'a');
    const x = try render(stanza.writeDeviceList, .{@as([]const stanza.DeviceEntry, &.{.{ .id = 1, .label = long_label }})});
    defer gpa.free(x);
    try expectDevices(error.TooLong, x);

    const huge = try gpa.alloc(u8, stanza.max_document_len + 1);
    defer gpa.free(huge);
    @memset(huge, ' ');
    try expectDevices(error.TooLong, huge);
}

test "refusals: bundle" {
    const good = try std.fmt.allocPrint(gpa, "<bundle xmlns='urn:xmpp:omemo:2'><spk id='1'>{s}</spk><spks>{s}</spks><ik>{s}</ik><prekeys><pk id='1'>{s}</pk></prekeys></bundle>", .{ k32, s64, k32, k32 });
    defer gpa.free(good);
    var ok = try stanza.parseBundle(gpa, good);
    ok.deinit(gpa);
    // wrong namespace
    const wrongns = try std.mem.replaceOwned(u8, gpa, good, "omemo:2", "omemo:1");
    defer gpa.free(wrongns);
    try expectBundle(error.WrongElement, wrongns);
    // missing spk id
    const noid = try std.mem.replaceOwned(u8, gpa, good, "<spk id='1'>", "<spk>");
    defer gpa.free(noid);
    try expectBundle(error.MissingAttribute, noid);
    // missing ik
    const noik = try std.fmt.allocPrint(gpa, "<bundle xmlns='urn:xmpp:omemo:2'><spk id='1'>{s}</spk><spks>{s}</spks><prekeys><pk id='1'>{s}</pk></prekeys></bundle>", .{ k32, s64, k32 });
    defer gpa.free(noik);
    try expectBundle(error.MissingElement, noik);
    // duplicated ik
    const extra_ik = try std.fmt.allocPrint(gpa, "<ik>{s}</ik><prekeys>", .{k32});
    defer gpa.free(extra_ik);
    const dup = try std.mem.replaceOwned(u8, gpa, good, "<prekeys>", extra_ik);
    defer gpa.free(dup);
    try expectBundle(error.DuplicateElement, dup);
    // 31-byte key
    const b31 = try std.mem.replaceOwned(u8, gpa, good, "<ik>" ++ k32 ++ "</ik>", "<ik>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</ik>");
    defer gpa.free(b31);
    try expectBundle(error.BadLength, b31);
    // bad base64 (a stray character; non-canonical trailing bits)
    const bad = try std.mem.replaceOwned(u8, gpa, good, "<ik>" ++ k32 ++ "</ik>", "<ik>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA*=</ik>");
    defer gpa.free(bad);
    try expectBundle(error.BadBase64, bad);
    const noncanon = try std.mem.replaceOwned(u8, gpa, good, "<ik>" ++ k32 ++ "</ik>", "<ik>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=</ik>");
    defer gpa.free(noncanon);
    try expectBundle(error.BadBase64, noncanon);
    // no prekeys
    const nopk = try std.fmt.allocPrint(gpa, "<bundle xmlns='urn:xmpp:omemo:2'><spk id='1'>{s}</spk><spks>{s}</spks><ik>{s}</ik><prekeys/></bundle>", .{ k32, s64, k32 });
    defer gpa.free(nopk);
    try expectBundle(error.MissingElement, nopk);
    // a child element inside a key
    const child = try std.mem.replaceOwned(u8, gpa, good, "<ik>" ++ k32 ++ "</ik>", "<ik><x/></ik>");
    defer gpa.free(child);
    try expectBundle(error.UnexpectedChild, child);
}

test "refusals: bundle prekey count" {
    var pks = try gpa.alloc(omemo.device.PublicPreKey, stanza.max_prekeys + 1);
    defer gpa.free(pks);
    for (pks, 0..) |*p, i| p.* = .{ .id = @intCast(i), .key = @splat(@intCast(i & 0xff)) };
    var b: omemo.Bundle = .{
        .identity_key = @splat(1),
        .signed_prekey_id = 1,
        .signed_prekey = @splat(2),
        .signed_prekey_signature = @splat(3),
        .prekeys = pks[0..stanza.max_prekeys],
    };
    const ok = try render(stanza.writeBundle, .{&b});
    defer gpa.free(ok);
    var q = try stanza.parseBundle(gpa, ok);
    try testing.expectEqual(stanza.max_prekeys, q.prekeys.len);
    q.deinit(gpa);
    b.prekeys = pks;
    const big = try render(stanza.writeBundle, .{&b});
    defer gpa.free(big);
    try expectBundle(error.TooMany, big);
}

test "refusals: message" {
    const good = try std.fmt.allocPrint(gpa, "<encrypted xmlns='urn:xmpp:omemo:2'><header sid='1'><keys jid='a@b'><key rid='2'>{s}</key></keys></header><payload>{s}</payload></encrypted>", .{ k32, s64 });
    defer gpa.free(good);
    var ok = try stanza.parseMessage(gpa, good);
    ok.deinit();
    const R = struct {
        fn rep(g: []const u8, from: []const u8, to: []const u8) ![]u8 {
            return std.mem.replaceOwned(u8, gpa, g, from, to);
        }
    };
    const cases = [_]struct { anyerror, []const u8, []const u8 }{
        .{ error.WrongElement, "omemo:2", "omemo:3" },
        .{ error.MissingAttribute, " sid='1'", "" },
        .{ error.MissingAttribute, " rid='2'", "" },
        .{ error.MissingAttribute, " jid='a@b'", "" },
        .{ error.BadAttribute, " jid='a@b'", " jid=''" },
        .{ error.BadAttribute, "rid='2'", "rid='x'" },
        .{ error.BadAttribute, "rid='2'", "rid='2' kex='maybe'" },
        .{ error.MissingElement, "header", "hdr" },
        .{ error.MissingElement, "<keys jid='a@b'>", "<keys jid='a@b'></keys><keys jid='c@d'>" ++ "" },
        .{ error.BadBase64, "<payload>", "<payload>#" },
        .{ error.BadLength, "<payload>" ++ s64 ++ "</payload>", "<payload></payload>" },
        .{ error.DuplicateElement, "</header>", "</header><header sid='2'/>" },
        .{ error.DuplicateElement, "</encrypted>", "<payload>AAAA</payload></encrypted>" },
    };
    for (cases, 0..) |c, i| {
        const x = try R.rep(good, c[1], c[2]);
        defer gpa.free(x);
        expectMessage(c[0], x) catch |e| {
            std.debug.print("message refusal case {d} ({s})\n", .{ i, @errorName(c[0]) });
            return e;
        };
    }
}

test "refusals: message counts and sizes" {
    const data = [_]u8{1};
    var recips = try gpa.alloc(stanza.Recipient, stanza.max_recipients + 1);
    defer gpa.free(recips);
    const one = [_]stanza.KeyEntry{.{ .rid = 1, .data = &data }};
    for (recips) |*r| r.* = .{ .jid = "a@b", .keys = &one };
    const ok = try render(stanza.writeMessage, .{stanza.Message{ .sid = 1, .recipients = recips[0..stanza.max_recipients] }});
    defer gpa.free(ok);
    var p = try stanza.parseMessage(gpa, ok);
    p.deinit();
    const big = try render(stanza.writeMessage, .{stanza.Message{ .sid = 1, .recipients = recips }});
    defer gpa.free(big);
    try expectMessage(error.TooMany, big);

    // too many keys in total (one recipient, many keys)
    const many = try gpa.alloc(stanza.KeyEntry, stanza.max_keys + 1);
    defer gpa.free(many);
    for (many, 0..) |*k, i| k.* = .{ .rid = @intCast(i), .data = &data };
    const mk = try render(stanza.writeMessage, .{stanza.Message{ .sid = 1, .recipients = &.{.{ .jid = "a@b", .keys = many }} }});
    defer gpa.free(mk);
    try expectMessage(error.TooMany, mk);

    // a jid above the limit
    const jid = try gpa.alloc(u8, stanza.max_jid_len + 1);
    defer gpa.free(jid);
    @memset(jid, 'j');
    const xj = try render(stanza.writeMessage, .{stanza.Message{ .sid = 1, .recipients = &.{.{ .jid = jid, .keys = &one }} }});
    defer gpa.free(xj);
    try expectMessage(error.TooLong, xj);

    // nesting deeper than the parser bound
    var deep_buf: std.ArrayList(u8) = .empty;
    defer deep_buf.deinit(gpa);
    try deep_buf.appendSlice(gpa, "<encrypted xmlns='urn:xmpp:omemo:2'>");
    for (0..20) |_| try deep_buf.appendSlice(gpa, "<a>");
    for (0..20) |_| try deep_buf.appendSlice(gpa, "</a>");
    try deep_buf.appendSlice(gpa, "</encrypted>");
    const deep = deep_buf.items;
    try expectMessage(error.InvalidXml, deep);
}

// ── SCE ──────────────────────────────────────────────────────────────────

test "sce: XEP-0420 example envelope parses" {
    const xml =
        \\<envelope xmlns='urn:xmpp:sce:1'>
        \\  <content>
        \\    <body xmlns='jabber:client'>Hello &amp; welcome</body>
        \\  </content>
        \\  <rpad>%%%%%%%%%%%%</rpad>
        \\  <time stamp='2014-07-10T17:06:00+02:00'/>
        \\  <to jid='juliet@capulet.example'/>
        \\  <from jid='romeo@montague.example/home'/>
        \\  <unknown/>
        \\</envelope>
    ;
    var p = try sce.parse(gpa, xml);
    defer p.deinit();
    try testing.expect(std.mem.indexOf(u8, p.value.envelope.content, "<body xmlns='jabber:client'>Hello &amp; welcome</body>") != null);
    try testing.expectEqualStrings("%%%%%%%%%%%%", p.value.rpad.?);
    try testing.expectEqualStrings("2014-07-10T17:06:00+02:00", p.value.envelope.time.?);
    try testing.expectEqualStrings("juliet@capulet.example", p.value.envelope.to.?);
    try testing.expectEqualStrings("romeo@montague.example/home", p.value.envelope.from.?);
}

test "sce: write -> parse round trip, random rpad within bounds" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    const content = "<body xmlns='jabber:client'>hi &lt;you&gt;</body>";
    var stamp_buf: [20]u8 = undefined;
    const stamp = try sce.formatStamp(&stamp_buf, 1_700_000_000);
    try testing.expectEqualStrings("2023-11-14T22:13:20Z", stamp);
    var lens: [32]usize = undefined;
    for (&lens) |*l| {
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        try sce.write(gpa, io, &aw.writer, .{ .content = content, .from = "a@b/c", .to = "d@e", .time = stamp }, .{});
        var p = try sce.parse(gpa, aw.written());
        defer p.deinit();
        try testing.expectEqualStrings(content, p.value.envelope.content);
        try testing.expectEqualStrings("a@b/c", p.value.envelope.from.?);
        try testing.expectEqualStrings("d@e", p.value.envelope.to.?);
        try testing.expectEqualStrings(stamp, p.value.envelope.time.?);
        l.* = p.value.rpad.?.len;
        try testing.expect(l.* <= 200);
    }
    // the length is random: not all 32 draws equal
    var all_same = true;
    for (lens[1..]) |l| if (l != lens[0]) {
        all_same = false;
    };
    try testing.expect(!all_same);
    // rpad_max = 0 gives an empty rpad
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try sce.write(gpa, io, &aw.writer, .{ .content = content }, .{ .rpad_max = 0 });
    var p = try sce.parse(gpa, aw.written());
    defer p.deinit();
    try testing.expectEqual(@as(usize, 0), p.value.rpad.?.len);
    try testing.expect(p.value.envelope.from == null and p.value.envelope.time == null);
}

test "sce: refusals" {
    var th = testIo();
    defer th.deinit();
    const io = th.io();
    const R = struct {
        fn bad(err: anyerror, xml: []const u8) !void {
            if (sce.parse(gpa, xml)) |p| {
                var q = p;
                q.deinit();
                return error.TestUnexpectedResult;
            } else |e| try testing.expectEqual(err, e);
        }
    };
    try R.bad(error.WrongElement, "<envelope xmlns='urn:xmpp:sce:0'><content/></envelope>");
    try R.bad(error.MissingElement, "<envelope xmlns='urn:xmpp:sce:1'><rpad>x</rpad></envelope>");
    try R.bad(error.DuplicateElement, "<envelope xmlns='urn:xmpp:sce:1'><content/><content/></envelope>");
    try R.bad(error.DuplicateElement, "<envelope xmlns='urn:xmpp:sce:1'><content/><to jid='a'/><to jid='b'/></envelope>");
    try R.bad(error.MissingAttribute, "<envelope xmlns='urn:xmpp:sce:1'><content/><to/></envelope>");
    try R.bad(error.MissingAttribute, "<envelope xmlns='urn:xmpp:sce:1'><content/><time/></envelope>");
    try R.bad(error.UnexpectedChild, "<envelope xmlns='urn:xmpp:sce:1'><content/><rpad><x/></rpad></envelope>");
    try R.bad(error.InvalidXml, "<envelope xmlns='urn:xmpp:sce:1'><content></envelope>");

    // content that is not well-formed is refused when building, nothing is written past the check
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try testing.expectError(error.InvalidContent, sce.write(gpa, io, &aw.writer, .{ .content = "<a>" }, .{}));
    try testing.expectError(error.InvalidContent, sce.write(gpa, io, &aw.writer, .{ .content = "</content><evil/>" }, .{}));
    try testing.expectEqual(@as(usize, 0), aw.written().len);
    // a jid with XML specials is escaped
    try sce.write(gpa, io, &aw.writer, .{ .content = "<a/>", .to = "a\"<&>@b" }, .{ .rpad_max = 1 });
    var p = try sce.parse(gpa, aw.written());
    defer p.deinit();
    try testing.expectEqualStrings("a\"<&>@b", p.value.envelope.to.?);
}
