// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for omemo: `OMEMO_FUZZ=<runs>[,<first seed>]`
//! (testkit's driver; `_ONLY` selects a harness by name). Harnesses:
//!   `omemo-wire`     the three protobuf decoders over genuine messages, damaged ones and
//!                    random bytes: a verdict, never a panic; whatever decodes re-encodes
//!                    to the same bytes (canonical form).
//!   `omemo-session`  a live conversation of two devices (key exchanges, answers, bursts
//!                    delivered out of order with drops, persistence round trips): every
//!                    message is first tried damaged (refused, the session still takes the
//!                    genuine one), a replay is refused.
//!   `omemo-codec`    `Device` / `Session` / `Bundle` `fromBytes` over round trips,
//!                    truncations, trailing bytes, damaged and random bytes.
//!   `omemo-stanza`   the XML codecs (`stanza.zig`: device list, bundle, `<encrypted>`; `sce.zig`:
//!                    XEP-0420 envelope) over the genuine python-twomemo documents, documents our
//!                    encoder makes from random values, and structurally damaged copies (flips,
//!                    truncation, dropped attributes, duplicated or reordered elements, changed
//!                    namespaces, odd ids, bad base64, unknown nodes, spliced bytes): a verdict,
//!                    never a panic or a leak; whatever parses re-encodes, parses again to the same
//!                    value and encodes to the same bytes.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const omemo = @import("root.zig");
const wire = omemo.wire;

const Device = omemo.Device;
const Session = omemo.Session;
const Bundle = omemo.Bundle;

fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

/// `frame` into `buf` with 0-3 octets damaged and maybe truncated.
fn damage(src: anytype, buf: []u8, frame: []const u8) usize {
    var n = @min(frame.len, buf.len);
    @memcpy(buf[0..n], frame[0..n]);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| {
        if (n == 0) break;
        buf[src.index(n)] = src.value(u8);
    }
    if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
    return n;
}

fn smithWrap(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, smith: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, smith, testing.allocator);
        }
    }.f;
}

// ── omemo-wire ─────────────────────────────────────────────────────────────

const WireMark = Marker(enum { genuine_ok, damaged_refused, damaged_ok, random_refused, kex_ok, am_ok });

fn reencodes(gpa: std.mem.Allocator, which: usize, bytes: []const u8) !?bool {
    switch (which) {
        0 => {
            const m = wire.Message.decode(bytes) catch return null;
            const again = try m.encode(gpa);
            defer gpa.free(again);
            return std.mem.eql(u8, again, bytes);
        },
        1 => {
            const m = wire.AuthenticatedMessage.decode(bytes) catch return null;
            const again = try m.encode(gpa);
            defer gpa.free(again);
            return std.mem.eql(u8, again, bytes);
        },
        else => {
            const m = wire.KeyExchange.decode(bytes) catch return null;
            const again = try m.encode(gpa);
            defer gpa.free(again);
            return std.mem.eql(u8, again, bytes);
        },
    }
}

fn fuzzWire(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var ct: [64]u8 = undefined;
    src.bytes(&ct);
    const ct_len = (1 + src.index(4)) * 16;
    var key: [32]u8 = undefined;
    src.bytes(&key);
    var mac: [16]u8 = undefined;
    src.bytes(&mac);
    const m: wire.Message = .{ .n = src.value(u32), .pn = src.value(u32), .dh_pub = key, .ciphertext = ct[0..ct_len] };
    const mb = try m.encode(gpa);
    defer gpa.free(mb);
    const am: wire.AuthenticatedMessage = .{ .mac = mac, .message = mb };
    const ab = try am.encode(gpa);
    defer gpa.free(ab);
    var other = key;
    other[0] ^= 1;
    const kx: wire.KeyExchange = .{ .pk_id = src.value(u32), .spk_id = src.value(u32), .ik = key, .ek = other, .message = am };
    const kb = try kx.encode(gpa);
    defer gpa.free(kb);
    inline for (.{ mb, ab, kb }, 0..) |g, which| {
        const same = (try reencodes(gpa, which, g)) orelse return error.GenuineRefused;
        if (!same) return error.RoundTripDiffers;
        WireMark.mark(.genuine_ok);
    }
    {
        const back = try wire.KeyExchange.decode(kb);
        if (back.pk_id != kx.pk_id or back.spk_id != kx.spk_id or !std.mem.eql(u8, back.message.message, mb)) return error.KexFieldsDiffer;
        WireMark.mark(.kex_ok);
        const inner = try back.message.inner();
        if (inner.n != m.n or inner.pn != m.pn or !std.mem.eql(u8, inner.ciphertext, m.ciphertext)) return error.InnerDiffers;
        WireMark.mark(.am_ok);
    }
    var scratch: [512]u8 = undefined;
    inline for (.{ mb, ab, kb }, 0..) |g, which| {
        const n = damage(src, &scratch, g);
        inline for (0..3) |w| {
            _ = which;
            if (try reencodes(gpa, w, scratch[0..n])) |same| {
                if (!same) return error.AcceptedNotCanonical;
                WireMark.mark(.damaged_ok);
            } else WireMark.mark(.damaged_refused);
        }
    }
    const rn = src.index(200);
    src.bytes(scratch[0..rn]);
    inline for (0..3) |w| {
        if (try reencodes(gpa, w, scratch[0..rn])) |_| return error.RandomBytesDecoded; // 2^-100 odds: a decoder bug
    }
    WireMark.mark(.random_refused);
}

test "fuzz: omemo wire decoders" {
    try testing.fuzz({}, smithWrap(fuzzWire), .{});
}
test "fuzz driver: OMEMO_FUZZ (wire)" {
    try fuzz_driver.run(fuzzWire, .{ .prefix = "OMEMO_FUZZ", .name = "omemo-wire" });
}
test "fuzz harness: wire, 300 seeds, reaches every outcome" {
    try WireMark.reach(fuzzWire, "omemo-wire", 300);
}

// ── omemo-session ──────────────────────────────────────────────────────────

const SessMark = Marker(enum { established, delivered, damaged_refused, replay_refused, reordered, dropped, persisted, bob_replied, kex_resent, stray_kex_refused });

fn persist(gpa: std.mem.Allocator, s: *Session) !void {
    const buf = try gpa.alloc(u8, s.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const enc = try s.toBytes(buf);
    var back: Session = undefined;
    try Session.fromBytes(gpa, enc, &back);
    s.deinit(gpa);
    s.* = back;
    SessMark.mark(.persisted);
}

fn deliver(gpa: std.mem.Allocator, io: std.Io, rx: *Session, m: omemo.session.Encrypted, bytes: []const u8) ![]u8 {
    return if (m.key_exchange) rx.decryptKeyExchange(gpa, bytes, io) else rx.decrypt(gpa, bytes, io);
}

fn fuzzSession(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice: Device = undefined;
    Device.init(io, 0, &alice);
    defer alice.deinit(gpa);
    var bob: Device = undefined;
    Device.init(io, 0, &bob);
    defer bob.deinit(gpa);
    try bob.generatePreKeys(gpa, io, 3);
    var bundle = try bob.bundle(gpa);
    defer bundle.deinit(gpa);
    const peer = try bundle.pick(io);
    var sa: Session = undefined;
    try Session.initActive(&alice, &peer, io, &sa);
    defer sa.deinit(gpa);
    const first = try sa.encrypt(gpa, "first");
    defer gpa.free(first.bytes);
    // A damaged key exchange must not open a session (the prekey stays visible).
    {
        var scratch: [512]u8 = undefined;
        const n = damage(src, &scratch, first.bytes);
        if (!std.mem.eql(u8, scratch[0..n], first.bytes)) {
            var tmp: Session = undefined;
            if (Session.initPassive(&bob, gpa, scratch[0..n], io, &tmp)) |pt| {
                gpa.free(pt);
                tmp.deinit(gpa);
                // The only accepted difference: the unused top bit of an X25519 key (ek).
                const kx = try wire.KeyExchange.decode(scratch[0..n]);
                const g = try wire.KeyExchange.decode(first.bytes);
                if (!std.mem.eql(u8, kx.ek[0..31], g.ek[0..31]) or (kx.ek[31] & 0x7f) != (g.ek[31] & 0x7f)) return error.DamagedKeyExchangeAccepted;
                // it was a real session creation: put the prekey back as visible by regenerating nothing; the
                // hidden key is still usable for the genuine message below.
            } else |_| {}
        }
    }
    var sb: Session = undefined;
    const r = try Session.initPassive(&bob, gpa, first.bytes, io, &sb);
    gpa.free(r);
    defer sb.deinit(gpa);
    SessMark.mark(.established);

    var from_alice = true;
    const turns = src.valueRangeAtMost(u8, 1, 6);
    for (0..turns) |_| {
        const tx = if (from_alice) &sa else &sb;
        const rx = if (from_alice) &sb else &sa;
        const k: usize = src.valueRangeAtMost(u8, 1, 4);
        var encs: [4]omemo.session.Encrypted = undefined;
        var pts: [4][16]u8 = undefined;
        var plen: [4]usize = undefined;
        var n_enc: usize = 0;
        defer for (encs[0..n_enc]) |e| gpa.free(e.bytes);
        for (0..k) |i| {
            plen[i] = src.index(17);
            src.bytes(pts[i][0..plen[i]]);
            encs[i] = try tx.encrypt(gpa, pts[i][0..plen[i]]);
            n_enc += 1;
            if (encs[i].key_exchange and i > 0) SessMark.mark(.kex_resent);
        }
        var order = [_]usize{ 0, 1, 2, 3 };
        if (src.valueRangeAtMost(u8, 0, 1) == 1) {
            var i: usize = k;
            while (i > 1) : (i -= 1) std.mem.swap(usize, &order[i - 1], &order[src.index(i)]);
            SessMark.mark(.reordered);
        }
        const keep: usize = if (k > 1 and src.valueRangeAtMost(u8, 0, 3) == 0) k - 1 else k;
        if (keep < k) SessMark.mark(.dropped);
        var delivered: usize = 0;
        for (order[0..k]) |i| {
            if (delivered == keep) break;
            if (keep < k and i == order[k - 1]) continue;
            delivered += 1;
            const e = encs[i];
            // Damaged copies are refused. The exception is the unused top bit of an X25519 key, which only a key
            // exchange carries (ek); skip key exchanges here, their damage is tried against initPassive above.
            if (!e.key_exchange) {
                var scratch: [256]u8 = undefined;
                const dn = damage(src, &scratch, e.bytes);
                if (!std.mem.eql(u8, scratch[0..dn], e.bytes)) {
                    if (deliver(gpa, io, rx, e, scratch[0..dn])) |p| {
                        gpa.free(p);
                        return error.DamagedAccepted;
                    } else |_| SessMark.mark(.damaged_refused);
                }
            }
            const p = deliver(gpa, io, rx, e, e.bytes) catch return error.GenuineRefused;
            defer gpa.free(p);
            if (!std.mem.eql(u8, p, pts[i][0..plen[i]])) return error.PlaintextDiffers;
            SessMark.mark(.delivered);
            if (deliver(gpa, io, rx, e, e.bytes)) |p2| {
                gpa.free(p2);
                return error.ReplayAccepted;
            } else |_| SessMark.mark(.replay_refused);
        }
        if (!from_alice) SessMark.mark(.bob_replied);
        if (!sb.matchesKeyExchange(first.bytes)) return error.KeyExchangeNotMatched;
        {
            // A key exchange with another ephemeral key is not this session's.
            var stray = try wire.KeyExchange.decode(first.bytes);
            stray.ek[0] ^= 1;
            const sbytes = try stray.encode(gpa);
            defer gpa.free(sbytes);
            if (sb.matchesKeyExchange(sbytes)) return error.StrayKeyExchangeMatched;
            SessMark.mark(.stray_kex_refused);
        }
        if (src.valueRangeAtMost(u8, 0, 3) == 0) try persist(gpa, if (src.valueRangeAtMost(u8, 0, 1) == 0) &sa else &sb);
        from_alice = !from_alice;
    }
}

test "fuzz: omemo session" {
    try testing.fuzz({}, smithWrap(fuzzSession), .{});
}
test "fuzz driver: OMEMO_FUZZ (session)" {
    try fuzz_driver.run(fuzzSession, .{ .prefix = "OMEMO_FUZZ", .name = "omemo-session", .scale = 2 });
}
test "fuzz harness: session, 120 seeds, reaches every outcome" {
    try SessMark.reach(fuzzSession, "omemo-session", 120);
}

// ── omemo-codec ────────────────────────────────────────────────────────────

const CodecMark = Marker(enum { round_trip, truncated_refused, trailing_refused, damaged_accepted, damaged_refused, random_refused });

/// true when `bytes` decoded (and was freed again).
fn decodeAny(gpa: std.mem.Allocator, which: usize, bytes: []const u8) bool {
    switch (which) {
        0 => {
            var d: Device = undefined;
            Device.fromBytes(gpa, bytes, &d) catch return false;
            d.deinit(gpa);
        },
        1 => {
            var s: Session = undefined;
            Session.fromBytes(gpa, bytes, &s) catch return false;
            s.deinit(gpa);
        },
        else => {
            var b = Bundle.fromBytes(gpa, bytes) catch return false;
            b.deinit(gpa);
        },
    }
    return true;
}

fn fuzzCodec(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice: Device = undefined;
    Device.init(io, 5, &alice);
    defer alice.deinit(gpa);
    try alice.generatePreKeys(gpa, io, src.valueRangeAtMost(u8, 0, 6));
    if (alice.prekeys.items.len > 0 and src.valueRangeAtMost(u8, 0, 1) == 1) _ = alice.hidePreKey(alice.prekeys.items[0].id);
    if (src.valueRangeAtMost(u8, 0, 1) == 1) try alice.rotateSignedPreKey(io, 6);
    var bob: Device = undefined;
    Device.init(io, 0, &bob);
    defer bob.deinit(gpa);
    try bob.generatePreKeys(gpa, io, 2);
    var bundle = try bob.bundle(gpa);
    defer bundle.deinit(gpa);
    const peer = try bundle.pick(io);
    var sa: Session = undefined;
    try Session.initActive(&alice, &peer, io, &sa);
    defer sa.deinit(gpa);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| gpa.free((try sa.encrypt(gpa, "x")).bytes);
    var ab = try alice.bundle(gpa);
    defer ab.deinit(gpa);

    const dwire = try alice.toBytes(gpa);
    defer gpa.free(dwire);
    const sbuf = try gpa.alloc(u8, sa.encodedLength() + 1);
    defer gpa.free(sbuf);
    const swire = try sa.toBytes(sbuf);
    const bwire = try ab.toBytes(gpa);
    defer gpa.free(bwire);
    const scratch = try gpa.alloc(u8, @max(@max(dwire.len, sbuf.len), @max(bwire.len, 512)) + 8);
    defer gpa.free(scratch);

    inline for (.{ dwire, swire, bwire }, 0..) |w, which| {
        if (!decodeAny(gpa, which, w)) return error.GenuineRefused;
        CodecMark.mark(.round_trip);
        const cut = src.index(w.len);
        if (decodeAny(gpa, which, w[0..cut])) return error.TruncatedAccepted else CodecMark.mark(.truncated_refused);
        @memcpy(scratch[0..w.len], w);
        scratch[w.len] = src.value(u8);
        if (decodeAny(gpa, which, scratch[0 .. w.len + 1])) return error.TrailingByteAccepted else CodecMark.mark(.trailing_refused);
        const n = damage(src, scratch, w);
        if (decodeAny(gpa, which, scratch[0..n])) CodecMark.mark(.damaged_accepted) else CodecMark.mark(.damaged_refused);
        const rn = src.index(300);
        src.bytes(scratch[0..rn]);
        if (!decodeAny(gpa, which, scratch[0..rn])) CodecMark.mark(.random_refused);
    }
}

test "fuzz: omemo codecs" {
    try testing.fuzz({}, smithWrap(fuzzCodec), .{});
}
test "fuzz driver: OMEMO_FUZZ (codec)" {
    try fuzz_driver.run(fuzzCodec, .{ .prefix = "OMEMO_FUZZ", .name = "omemo-codec" });
}
test "fuzz harness: codec, 150 seeds, reaches every outcome" {
    try CodecMark.reach(fuzzCodec, "omemo-codec", 150);
}

// ── omemo-stanza ───────────────────────────────────────────────────────────

const stanza = omemo.stanza;
const sce = omemo.sce;
const Allocator = std.mem.Allocator;

const StanzaMark = Marker(enum {
    fixture_ok,
    generated_ok,
    value_roundtrip,
    devices_accepted,
    devices_refused,
    bundle_accepted,
    bundle_refused,
    message_accepted,
    message_refused,
    envelope_accepted,
    envelope_refused,
    op_flip,
    op_truncate,
    op_drop_attr,
    op_duplicate,
    op_reorder,
    op_namespace,
    op_number,
    op_base64,
    op_unknown,
    op_splice,
    random_refused,
});

const Kind = enum { devices, bundle, message, envelope };

fn render(gpa: Allocator, comptime f: anytype, args: anytype) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try @call(.auto, f, .{ gpa, &aw.writer } ++ args);
    return aw.toOwnedSlice();
}

fn optEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

fn eqDevices(a: []const stanza.DeviceEntry, b: []const stanza.DeviceEntry) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (x.id != y.id or !optEql(x.label, y.label)) return false;
        if ((x.label_signature == null) != (y.label_signature == null)) return false;
        if (x.label_signature) |s| if (!std.mem.eql(u8, &s, &y.label_signature.?)) return false;
    }
    return true;
}

fn eqBundle(a: Bundle, b: Bundle) bool {
    if (a.signed_prekey_id != b.signed_prekey_id or a.prekeys.len != b.prekeys.len) return false;
    if (!std.mem.eql(u8, &a.identity_key, &b.identity_key) or !std.mem.eql(u8, &a.signed_prekey, &b.signed_prekey)) return false;
    if (!std.mem.eql(u8, &a.signed_prekey_signature, &b.signed_prekey_signature)) return false;
    for (a.prekeys, b.prekeys) |x, y| if (x.id != y.id or !std.mem.eql(u8, &x.key, &y.key)) return false;
    return true;
}

fn eqMessage(a: stanza.Message, b: stanza.Message) bool {
    if (a.sid != b.sid or !optEql(a.payload, b.payload) or a.recipients.len != b.recipients.len) return false;
    for (a.recipients, b.recipients) |x, y| {
        if (!std.mem.eql(u8, x.jid, y.jid) or x.keys.len != y.keys.len) return false;
        for (x.keys, y.keys) |k, l| if (k.rid != l.rid or k.key_exchange != l.key_exchange or !std.mem.eql(u8, k.data, l.data)) return false;
    }
    return true;
}

fn eqEnvelope(a: sce.Envelope, b: sce.Envelope) bool {
    return std.mem.eql(u8, a.content, b.content) and optEql(a.from, b.from) and optEql(a.to, b.to) and optEql(a.time, b.time);
}

/// The verdict on one document of `kind`: `false` = refused (any parser error but OutOfMemory), `true` =
/// accepted AND every invariant held: the value re-encodes (the writer takes what the parser gave), the
/// re-encoding parses to the same value, and (all but the random-padded envelope) encoding that value
/// again gives the same bytes.
fn verdict(gpa: Allocator, io: std.Io, kind: Kind, bytes: []const u8) !bool {
    switch (kind) {
        .devices => {
            var p = stanza.parseDeviceList(gpa, bytes) catch |e| return if (e == error.OutOfMemory) e else false;
            defer p.deinit();
            const y = try render(gpa, stanza.writeDeviceList, .{p.value});
            defer gpa.free(y);
            var q = try stanza.parseDeviceList(gpa, y);
            defer q.deinit();
            if (!eqDevices(p.value, q.value)) return error.RoundTripDiffers;
            const z = try render(gpa, stanza.writeDeviceList, .{q.value});
            defer gpa.free(z);
            if (!std.mem.eql(u8, y, z)) return error.WriterNotStable;
        },
        .bundle => {
            var p = stanza.parseBundle(gpa, bytes) catch |e| return if (e == error.OutOfMemory) e else false;
            defer p.deinit(gpa);
            const y = try render(gpa, stanza.writeBundle, .{&p});
            defer gpa.free(y);
            var q = try stanza.parseBundle(gpa, y);
            defer q.deinit(gpa);
            if (!eqBundle(p, q)) return error.RoundTripDiffers;
            const z = try render(gpa, stanza.writeBundle, .{&q});
            defer gpa.free(z);
            if (!std.mem.eql(u8, y, z)) return error.WriterNotStable;
        },
        .message => {
            var p = stanza.parseMessage(gpa, bytes) catch |e| return if (e == error.OutOfMemory) e else false;
            defer p.deinit();
            const y = try render(gpa, stanza.writeMessage, .{p.value});
            defer gpa.free(y);
            var q = try stanza.parseMessage(gpa, y);
            defer q.deinit();
            if (!eqMessage(p.value, q.value)) return error.RoundTripDiffers;
            const z = try render(gpa, stanza.writeMessage, .{q.value});
            defer gpa.free(z);
            if (!std.mem.eql(u8, y, z)) return error.WriterNotStable;
        },
        .envelope => {
            var p = sce.parse(gpa, bytes) catch |e| return if (e == error.OutOfMemory) e else false;
            defer p.deinit();
            const y = try renderEnvelope(gpa, io, p.value.envelope);
            defer gpa.free(y);
            var q = try sce.parse(gpa, y);
            defer q.deinit();
            if (!eqEnvelope(p.value.envelope, q.value.envelope)) return error.RoundTripDiffers;
        },
    }
    StanzaMark.mark(.value_roundtrip);
    return true;
}

fn renderEnvelope(gpa: Allocator, io: std.Io, env: sce.Envelope) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    try sce.write(gpa, io, &aw.writer, env, .{ .rpad_max = 12 });
    return aw.toOwnedSlice();
}

// ---- genuine documents our encoder makes

const label_pieces = [_][]const u8{ "a", "b", "Z", "0", " ", "<", ">", "&", "\"", "'", "\xc3\xa9", "\t", "x y" };

fn genDevices(comptime S: type, src: *S, gpa: Allocator) ![]u8 {
    var ents: [5]stanza.DeviceEntry = undefined;
    var labels: [5][24]u8 = undefined;
    const n = src.valueRangeAtMost(u8, 0, 5);
    for (ents[0..n], 0..) |*e, i| {
        e.* = .{ .id = src.valueRangeAtMost(u32, 1, 0x7fff_ffff) };
        if (src.valueRangeAtMost(u8, 0, 1) == 1) {
            var len: usize = 0;
            for (0..src.valueRangeAtMost(u8, 0, 8)) |_| {
                const piece = label_pieces[src.index(label_pieces.len)];
                @memcpy(labels[i][len..][0..piece.len], piece);
                len += piece.len;
            }
            e.label = labels[i][0..len];
        }
        if (src.valueRangeAtMost(u8, 0, 1) == 1) {
            var sig: [64]u8 = undefined;
            src.bytes(&sig);
            e.label_signature = sig;
        }
    }
    return render(gpa, stanza.writeDeviceList, .{ents[0..n]});
}

fn genBundle(comptime S: type, src: *S, gpa: Allocator) ![]u8 {
    var pks: [4]omemo.device.PublicPreKey = undefined;
    const n = 1 + src.index(4);
    for (pks[0..n]) |*p| {
        p.id = src.valueRangeAtMost(u32, 1, 0x7fff_ffff);
        src.bytes(&p.key);
    }
    var b: Bundle = .{ .identity_key = undefined, .signed_prekey_id = src.valueRangeAtMost(u32, 1, 0x7fff_ffff), .signed_prekey = undefined, .signed_prekey_signature = undefined, .prekeys = pks[0..n] };
    src.bytes(&b.identity_key);
    src.bytes(&b.signed_prekey);
    src.bytes(&b.signed_prekey_signature);
    return render(gpa, stanza.writeBundle, .{&b});
}

fn genMessage(comptime S: type, src: *S, gpa: Allocator) ![]u8 {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const recips = try a.alloc(stanza.Recipient, 1 + src.index(3));
    for (recips, 0..) |*r, i| {
        const keys = try a.alloc(stanza.KeyEntry, 1 + src.index(3));
        for (keys, 0..) |*k, j| {
            const data = try a.alloc(u8, 1 + src.index(40));
            src.bytes(data);
            // disjoint ranges per key index: unique rids
            k.* = .{ .rid = @as(u32, @intCast(j)) * 100_000_000 + 1 + @as(u32, @intCast(src.index(99_999_999))), .key_exchange = src.valueRangeAtMost(u8, 0, 1) == 1, .data = data };
        }
        r.* = .{ .jid = try std.fmt.allocPrint(a, "u{d}@x/{d}", .{ i, src.index(1000) }), .keys = keys };
    }
    var m: stanza.Message = .{ .sid = src.valueRangeAtMost(u32, 1, 0x7fff_ffff), .recipients = recips };
    if (src.valueRangeAtMost(u8, 0, 1) == 1) {
        const pl = try a.alloc(u8, 1 + src.index(60));
        src.bytes(pl);
        m.payload = pl;
    }
    return render(gpa, stanza.writeMessage, .{m});
}

const env_contents = [_][]const u8{
    "<body xmlns='jabber:client'>hi &amp; bye</body>",
    "<a xmlns='urn:x'/><b xmlns='urn:y' id='1'>t</b>",
    "",
    "<m xmlns='jabber:client'><b xmlns='x'>\xc3\xa9</b></m>",
};
const env_jids = [_][]const u8{ "a@b", "romeo@montague.example/home", "x@y/<&>\"'" };

fn genEnvelope(comptime S: type, src: *S, gpa: Allocator, io: std.Io) ![]u8 {
    var tb: [20]u8 = undefined;
    var env: sce.Envelope = .{ .content = env_contents[src.index(env_contents.len)] };
    if (src.valueRangeAtMost(u8, 0, 1) == 1) env.from = env_jids[src.index(env_jids.len)];
    if (src.valueRangeAtMost(u8, 0, 1) == 1) env.to = env_jids[src.index(env_jids.len)];
    if (src.valueRangeAtMost(u8, 0, 1) == 1) env.time = try sce.formatStamp(&tb, src.valueRangeAtMost(u32, 0, 4_000_000_000));
    return renderEnvelope(gpa, io, env);
}

// ---- structural damage

fn isStartTag(t: []const u8, i: usize) bool {
    return t[i] == '<' and i + 1 < t.len and (std.ascii.isAlphabetic(t[i + 1]) or t[i + 1] == '_');
}

/// The `k`-th start tag's offset, k < number of start tags.
fn nthStartTag(t: []const u8, want: usize) ?usize {
    var k = want;
    for (0..t.len) |i| if (isStartTag(t, i)) {
        if (k == 0) return i;
        k -= 1;
    };
    return null;
}

fn countStartTags(t: []const u8) usize {
    var n: usize = 0;
    for (0..t.len) |i| {
        if (isStartTag(t, i)) n += 1;
    }
    return n;
}

/// End (exclusive) of the element whose start tag is at `a`: a self-closing tag, or the first matching
/// `</name>` (nesting of same-named elements is not tracked: a wrong end only makes a damaged document).
fn elementEnd(t: []const u8, a: usize) ?usize {
    const gt = std.mem.findScalarPos(u8, t, a, '>') orelse return null;
    if (t[gt - 1] == '/') return gt + 1;
    var ne = a + 1;
    while (ne < gt and t[ne] != ' ' and t[ne] != '/' and t[ne] != '\n') ne += 1;
    const name = t[a + 1 .. ne];
    var from = gt;
    while (std.mem.findPos(u8, t, from, "</")) |p| {
        const q = p + 2;
        if (q + name.len < t.len and std.mem.eql(u8, t[q..][0..name.len], name) and t[q + name.len] == '>') return q + name.len + 1;
        from = q;
    }
    return null;
}

fn opFlip(comptime S: type, src: *S, _: Allocator, buf: *std.ArrayList(u8)) !bool {
    if (buf.items.len == 0) return false;
    for (0..1 + src.index(3)) |_| buf.items[src.index(buf.items.len)] = src.value(u8);
    StanzaMark.mark(.op_flip);
    return true;
}

fn opTruncate(comptime S: type, src: *S, _: Allocator, buf: *std.ArrayList(u8)) !bool {
    buf.items.len = src.index(buf.items.len + 1);
    StanzaMark.mark(.op_truncate);
    return true;
}

fn isAttrEq(t: []const u8, i: usize) bool {
    return t[i] == '=' and i + 1 < t.len and (t[i + 1] == '\'' or t[i + 1] == '"');
}

fn opDropAttr(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    const t = buf.items;
    var n: usize = 0;
    for (0..t.len) |i| {
        if (isAttrEq(t, i)) n += 1;
    }
    if (n == 0) return false;
    var k = src.index(n);
    var at: usize = 0;
    for (0..t.len) |i| if (isAttrEq(t, i)) {
        if (k == 0) {
            at = i;
            break;
        }
        k -= 1;
    };
    var s = at;
    while (s > 0 and t[s - 1] != ' ') s -= 1;
    if (s > 0) s -= 1; // and the space before the name
    const e = (std.mem.findScalarPos(u8, t, at + 2, t[at + 1]) orelse return false) + 1;
    try buf.replaceRange(gpa, s, e - s, &.{});
    StanzaMark.mark(.op_drop_attr);
    return true;
}

fn opDuplicate(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    const n = countStartTags(buf.items);
    if (n == 0) return false;
    const a = nthStartTag(buf.items, src.index(n)) orelse return false;
    const end = elementEnd(buf.items, a) orelse return false;
    const copy = try gpa.dupe(u8, buf.items[a..end]);
    defer gpa.free(copy);
    try buf.insertSlice(gpa, end, copy);
    StanzaMark.mark(.op_duplicate);
    return true;
}

fn opReorder(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    const n = countStartTags(buf.items);
    if (n == 0) return false;
    const a = nthStartTag(buf.items, src.index(n)) orelse return false;
    const end = elementEnd(buf.items, a) orelse return false;
    const last = std.mem.findLast(u8, buf.items, "</") orelse return false;
    if (a == 0 or end > last) return false; // the root, or something not before the root's end tag
    const copy = try gpa.dupe(u8, buf.items[a..end]);
    defer gpa.free(copy);
    try buf.replaceRange(gpa, a, end - a, &.{});
    try buf.insertSlice(gpa, last - copy.len, copy);
    StanzaMark.mark(.op_reorder);
    return true;
}

const ns_uris = [_][]const u8{ "urn:xmpp:omemo:2", "urn:xmpp:sce:1" };

fn opNamespace(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    const which = src.index(ns_uris.len);
    const uri = ns_uris[which];
    const p = std.mem.find(u8, buf.items, uri) orelse return false;
    switch (src.index(4)) {
        0 => buf.items[p + uri.len - 1] = '0' + @as(u8, @intCast(src.index(10))),
        1 => try buf.replaceRange(gpa, p, uri.len, ns_uris[1 - which]),
        2 => {
            const s = std.mem.findLast(u8, buf.items[0..p], "xmlns") orelse return false;
            try buf.replaceRange(gpa, s, @min(p + uri.len + 1, buf.items.len) - s, &.{});
        },
        else => try buf.replaceRange(gpa, p, uri.len, &.{}),
    }
    StanzaMark.mark(.op_namespace);
    return true;
}

const odd_numbers = [_][]const u8{ "0", "-1", "2147483648", "2147483647", "4294967295", "4294967296", "99999999999999999999999", "007", "", " 5", "+5", "1.0", "0x10", "1e3" };

fn opNumber(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    const t = buf.items;
    var n: usize = 0;
    var spans: [64][2]usize = undefined;
    for (0..t.len) |i| if (isAttrEq(t, i)) {
        var e = i + 2;
        while (e < t.len and std.ascii.isDigit(t[e])) e += 1;
        if (e > i + 2 and e < t.len and t[e] == t[i + 1] and n < spans.len) {
            spans[n] = .{ i + 2, e };
            n += 1;
        }
    };
    if (n == 0) return false;
    const sp = spans[src.index(n)];
    try buf.replaceRange(gpa, sp[0], sp[1] - sp[0], odd_numbers[src.index(odd_numbers.len)]);
    StanzaMark.mark(.op_number);
    return true;
}

fn isB64Byte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or c == '=';
}

fn opBase64(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    const t = buf.items;
    var n: usize = 0;
    var spans: [64][2]usize = undefined;
    for (0..t.len) |i| if (t[i] == '>') {
        var e = i + 1;
        while (e < t.len and isB64Byte(t[e])) e += 1;
        if (e - (i + 1) >= 8 and e < t.len and t[e] == '<' and n < spans.len) {
            spans[n] = .{ i + 1, e };
            n += 1;
        }
    };
    if (n == 0) return false;
    const sp = spans[src.index(n)];
    const at = sp[0] + src.index(sp[1] - sp[0]);
    switch (src.index(6)) {
        0 => buf.items[at] = '*',
        1 => buf.items[at] = '=',
        2 => try buf.replaceRange(gpa, at, 1, &.{}),
        3 => try buf.insertSlice(gpa, at, "A"),
        4 => try buf.insertSlice(gpa, at, "\r\n    "), // whitespace inside base64 is allowed
        else => buf.items[sp[1] - 1] = if (buf.items[sp[1] - 1] == 'B') 'C' else 'B', // maybe non-canonical padding bits
    }
    StanzaMark.mark(.op_base64);
    return true;
}

const unknown_bits = [_][]const u8{ "<zz xmlns='urn:xmpp:omemo:2' id='0'><y/>t</zz>", "<zz/>", "<!-- c -->", "<?pi x?>", " ", "<key rid='1'/>", "<keys jid='u0@x'/>", "<device id='0'/>", "<pk id='1'>AAAA</pk>" };

fn opUnknown(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    if (src.valueRangeAtMost(u8, 0, 1) == 0) {
        // an unknown or misplaced element after a random '>'
        var n: usize = 0;
        for (buf.items) |c| {
            if (c == '>') n += 1;
        }
        if (n == 0) return false;
        var k = src.index(n);
        for (buf.items, 0..) |c, i| if (c == '>') {
            if (k == 0) {
                try buf.insertSlice(gpa, i + 1, unknown_bits[src.index(unknown_bits.len)]);
                break;
            }
            k -= 1;
        };
    } else {
        // an unknown attribute on a random start tag
        const n = countStartTags(buf.items);
        if (n == 0) return false;
        const a = nthStartTag(buf.items, src.index(n)) orelse return false;
        var gt = std.mem.findScalarPos(u8, buf.items, a, '>') orelse return false;
        if (buf.items[gt - 1] == '/') gt -= 1;
        try buf.insertSlice(gpa, gt, " zz='1'");
    }
    StanzaMark.mark(.op_unknown);
    return true;
}

fn opSplice(comptime S: type, src: *S, gpa: Allocator, buf: *std.ArrayList(u8)) !bool {
    var junk: [8]u8 = undefined;
    const n = 1 + src.index(junk.len);
    src.bytes(junk[0..n]);
    try buf.insertSlice(gpa, src.index(buf.items.len + 1), junk[0..n]);
    StanzaMark.mark(.op_splice);
    return true;
}

fn damageDoc(comptime S: type, src: *S, gpa: Allocator, doc: []const u8) !std.ArrayList(u8) {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    try buf.appendSlice(gpa, doc);
    for (0..1 + src.index(3)) |_| {
        _ = switch (src.index(10)) {
            0 => try opFlip(S, src, gpa, &buf),
            1 => try opTruncate(S, src, gpa, &buf),
            2 => try opDropAttr(S, src, gpa, &buf),
            3 => try opDuplicate(S, src, gpa, &buf),
            4 => try opReorder(S, src, gpa, &buf),
            5 => try opNamespace(S, src, gpa, &buf),
            6 => try opNumber(S, src, gpa, &buf),
            7 => try opBase64(S, src, gpa, &buf),
            8 => try opUnknown(S, src, gpa, &buf),
            else => try opSplice(S, src, gpa, &buf),
        };
    }
    return buf;
}

fn markVerdict(kind: Kind, accepted: bool) void {
    switch (kind) {
        .devices => if (accepted) StanzaMark.mark(.devices_accepted) else StanzaMark.mark(.devices_refused),
        .bundle => if (accepted) StanzaMark.mark(.bundle_accepted) else StanzaMark.mark(.bundle_refused),
        .message => if (accepted) StanzaMark.mark(.message_accepted) else StanzaMark.mark(.message_refused),
        .envelope => if (accepted) StanzaMark.mark(.envelope_accepted) else StanzaMark.mark(.envelope_refused),
    }
}

const fixture_docs = [_]struct { Kind, []const u8 }{
    .{ .devices, @embedFile("testdata/twomemo/xml/devices.xml") },
    .{ .bundle, @embedFile("testdata/twomemo/xml/bundle.xml") },
    .{ .message, @embedFile("testdata/twomemo/xml/message.xml") },
};

fn fuzzStanza(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var bases: [fixture_docs.len + 4]struct { Kind, []const u8 } = undefined;
    var n_bases: usize = 0;
    defer for (bases[fixture_docs.len..n_bases]) |b| gpa.free(b[1]);
    for (fixture_docs) |f| {
        bases[n_bases] = f;
        n_bases += 1;
    }
    bases[n_bases] = .{ .devices, try genDevices(S, src, gpa) };
    n_bases += 1;
    bases[n_bases] = .{ .bundle, try genBundle(S, src, gpa) };
    n_bases += 1;
    bases[n_bases] = .{ .message, try genMessage(S, src, gpa) };
    n_bases += 1;
    bases[n_bases] = .{ .envelope, try genEnvelope(S, src, gpa, io) };
    n_bases += 1;

    for (bases[0..n_bases], 0..) |b, i| {
        // the genuine document is accepted, and every invariant holds on it
        if (!try verdict(gpa, io, b[0], b[1])) return error.GenuineRefused;
        if (i < fixture_docs.len) StanzaMark.mark(.fixture_ok) else StanzaMark.mark(.generated_ok);
        // damaged copies: a verdict (accepted ones hold the invariants, checked inside `verdict`)
        for (0..3) |_| {
            var d = try damageDoc(S, src, gpa, b[1]);
            defer d.deinit(gpa);
            markVerdict(b[0], try verdict(gpa, io, b[0], d.items));
        }
    }

    // random bytes are no document of any kind
    var rnd: [200]u8 = undefined;
    const rn = src.index(rnd.len);
    src.bytes(rnd[0..rn]);
    inline for (comptime std.enums.values(Kind)) |kind| {
        if (try verdict(gpa, io, kind, rnd[0..rn])) return error.RandomBytesAccepted;
    }
    StanzaMark.mark(.random_refused);
}

test "fuzz: omemo stanza and sce codecs" {
    try testing.fuzz({}, smithWrap(fuzzStanza), .{});
}
test "fuzz driver: OMEMO_FUZZ (stanza)" {
    try fuzz_driver.run(fuzzStanza, .{ .prefix = "OMEMO_FUZZ", .name = "omemo-stanza" });
}
test "fuzz harness: stanza, 400 seeds, reaches every outcome" {
    try StanzaMark.reach(fuzzStanza, "omemo-stanza", 400);
}
