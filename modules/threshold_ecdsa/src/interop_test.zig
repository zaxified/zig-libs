// SPDX-License-Identifier: MIT

//! The crate-serde JSON codec (`interop.zig`) against the crate's own transcripts
//! (`testdata/serde.json`, written by `tools/cggmp24` with `serde_json` and stored with
//! sorted keys): every message, the key shares and the presignature public data go
//! JSON → Zig → binary codec → Zig → JSON and come back identical after sorting keys.
//! The aux-info values (no crate-serde transcript committed) go Zig → JSON → Zig.

const std = @import("std");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const keygen = @import("keygen.zig");
const signing = @import("signing.zig");
const codec = @import("codec.zig");
const interop = @import("interop.zig");
const pt = @import("protocol_test.zig");
const tv = @import("testvec_test.zig");
const ct = @import("codec_test.zig");
const Value = std.json.Value;
const Allocator = std.mem.Allocator;
const testing = std.testing;

/// `s` repeated `n` times (`**` is gone in Zig 0.17).
fn rep(comptime s: []const u8, comptime n: usize) []const u8 {
    comptime {
        var out: [s.len * n]u8 = undefined;
        for (0..n) |j| @memcpy(out[j * s.len ..][0..s.len], s);
        const final = out;
        return &final;
    }
}

/// `v` as compact JSON with every object's keys sorted.
fn canon(w: *std.Io.Writer, v: Value) !void {
    switch (v) {
        .object => |o| {
            const keys = try testing.allocator.dupe([]const u8, o.keys());
            defer testing.allocator.free(keys);
            std.mem.sort([]const u8, keys, {}, struct {
                fn lt(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.order(u8, a, b) == .lt;
                }
            }.lt);
            try w.writeByte('{');
            for (keys, 0..) |k, j| {
                if (j != 0) try w.writeByte(',');
                try std.json.Stringify.value(k, .{}, w);
                try w.writeByte(':');
                try canon(w, o.get(k).?);
            }
            try w.writeByte('}');
        },
        .array => |a| {
            try w.writeByte('[');
            for (a.items, 0..) |x, j| {
                if (j != 0) try w.writeByte(',');
                try canon(w, x);
            }
            try w.writeByte(']');
        },
        else => try std.json.Stringify.value(v, .{}, w),
    }
}

fn canonAlloc(v: Value) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try canon(&aw.writer, v);
    return aw.toOwnedSlice();
}

/// Parses `text` and compares it with `want` after sorting keys.
fn expectSameJson(want: Value, text: []const u8) !void {
    var got = try interop.parse(testing.allocator, text);
    defer got.deinit();
    const a = try canonAlloc(want);
    defer testing.allocator.free(a);
    const b = try canonAlloc(got.value);
    defer testing.allocator.free(b);
    try testing.expectEqualStrings(a, b);
}

/// The crate's message → Zig → binary → Zig → crate JSON, identical.
fn messageRoundTrip(comptime k: codec.Kind, msg: Value) !void {
    const alloc = testing.allocator;
    const T = ct.TypeOf(k);
    const x = try alloc.create(T);
    defer alloc.destroy(x);
    try interop.readMessage(T, alloc, msg, x);
    const bytes = blk: {
        defer ct.release(k, alloc, x);
        break :blk try codec.encodeAlloc(alloc, x);
    };
    defer alloc.free(bytes);
    try codec.decode(T, alloc, bytes, x);
    defer ct.release(k, alloc, x);
    var aw: std.Io.Writer.Allocating = .init(alloc);
    defer aw.deinit();
    try interop.writeMessage(&aw.writer, x, .{});
    try expectSameJson(msg, aw.written());
}

fn transcriptRoundTrip(root: Value, comptime proto: []const u8, comptime kinds: anytype) !usize {
    var n: usize = 0;
    for (tv.get(root, &.{ proto, "messages" }).array.items) |m| {
        const variant = interop.messageVariant(m) orelse return error.TestUnexpectedResult;
        var done = false;
        inline for (kinds) |e| {
            if (!done and std.mem.eql(u8, variant, e[1])) {
                try messageRoundTrip(e[0], m);
                done = true;
            }
        }
        if (!done) return error.TestUnexpectedResult;
        n += 1;
    }
    return n;
}

test "cggmp24 interop: the crate's keygen, presigning and signing messages round-trip through the binary codec" {
    var serde = try interop.parse(testing.allocator, ct.serde_json);
    defer serde.deinit();
    const root = serde.value;
    const kg = .{ .{ codec.Kind.keygen_round1, "Round1" }, .{ codec.Kind.keygen_echo, "ReliabilityCheck" }, .{ codec.Kind.keygen_round2_broad, "Round2Broad" }, .{ codec.Kind.keygen_round2_uni, "Round2Uni" }, .{ codec.Kind.keygen_round3, "Round3" } };
    const sg = .{ .{ codec.Kind.signing_round1a, "Round1a" }, .{ codec.Kind.signing_round1b, "Round1b" }, .{ codec.Kind.signing_echo, "ReliabilityCheck" }, .{ codec.Kind.signing_round2, "Round2" }, .{ codec.Kind.signing_round3, "Round3" }, .{ codec.Kind.signing_round4, "Round4" } };
    try testing.expectEqual(@as(usize, 18), try transcriptRoundTrip(root, "keygen", kg));
    try testing.expect(try transcriptRoundTrip(root, "presign", sg) >= 10);
    try testing.expect(try transcriptRoundTrip(root, "sign", sg) >= 12);
}

test "cggmp24 interop: key shares and presignature public data round-trip through the binary codec" {
    const alloc = testing.allocator;
    var serde = try interop.parse(alloc, ct.serde_json);
    defer serde.deinit();
    const root = serde.value;
    for (tv.get(root, &.{ "keygen", "key_shares" }).array.items) |js| {
        var share: protocol.CoreKeyShare = undefined;
        try interop.readSecret(protocol.CoreKeyShare, alloc, js, &share);
        const buf = try alloc.alloc(u8, codec.encodedSecretLen(&share));
        defer alloc.free(buf);
        _ = try codec.encodeSecret(&share, buf);
        share.deinit();
        try codec.decodeSecret(protocol.CoreKeyShare, alloc, buf, &share);
        defer share.deinit();
        var aw: std.Io.Writer.Allocating = .init(alloc);
        defer aw.deinit();
        try interop.writeSecret(&aw.writer, &share);
        try expectSameJson(js, aw.written());
    }
    const pd = tv.get(root, &.{ "presign", "public_data" });
    var public: signing.PresignaturePublicData = undefined;
    try interop.read(signing.PresignaturePublicData, alloc, pd, &public);
    const bytes = try codec.encodeAlloc(alloc, &public);
    defer alloc.free(bytes);
    public.deinit();
    try codec.decode(signing.PresignaturePublicData, alloc, bytes, &public);
    defer public.deinit();
    var aw: std.Io.Writer.Allocating = .init(alloc);
    defer aw.deinit();
    try interop.write(&aw.writer, &public, .{});
    try expectSameJson(pd, aw.written());
}

/// Zig value (binary sample) → JSON → Zig → binary, identical bytes.
fn zigRoundTrip(comptime k: codec.Kind, sample: []const u8) !void {
    const alloc = testing.allocator;
    const T = ct.TypeOf(k);
    const x = try alloc.create(T);
    defer alloc.destroy(x);
    try codec.decode(T, alloc, sample, x);
    var aw: std.Io.Writer.Allocating = .init(alloc);
    defer aw.deinit();
    {
        defer ct.release(k, alloc, x);
        try interop.writeMessage(&aw.writer, x, .{});
    }
    var parsed = try interop.parse(alloc, aw.written());
    defer parsed.deinit();
    try interop.readMessage(T, alloc, parsed.value, x);
    defer ct.release(k, alloc, x);
    const again = try codec.encodeAlloc(alloc, x);
    defer alloc.free(again);
    try testing.expectEqualSlices(u8, sample, again);
}

test "cggmp24 interop: aux-info messages, AuxInfo and the complete KeyShare round-trip" {
    const alloc = testing.allocator;
    var s = try ct.Samples.build(alloc);
    defer s.deinit(alloc);
    try zigRoundTrip(.aux_round1, s.get(.aux_round1));
    try zigRoundTrip(.aux_echo, s.get(.aux_echo));
    try zigRoundTrip(.aux_round2, s.get(.aux_round2));
    try zigRoundTrip(.aux_round3, s.get(.aux_round3));

    var serde = try interop.parse(alloc, ct.serde_json);
    defer serde.deinit();
    var data = try pt.Data.load(alloc);
    defer data.deinit();
    var core: protocol.CoreKeyShare = undefined;
    try interop.readSecret(protocol.CoreKeyShare, alloc, tv.get(serde.value, &.{ "keygen", "key_shares" }).array.items[1], &core);
    defer core.deinit();
    var aux: protocol.AuxInfo = undefined;
    try pt.auxInfo(alloc, data.root(), 1, &aux);
    defer aux.deinit();
    const want = try codec.encodeAlloc(alloc, &codec.PublicAuxInfo.of(&aux));
    defer alloc.free(want);

    var aw: std.Io.Writer.Allocating = .init(alloc);
    defer aw.deinit();
    try interop.writeSecret(&aw.writer, &interop.KeyShare{ .core = &core, .aux = &aux });
    var parsed = try interop.parse(alloc, aw.written());
    defer interop.deinitSecret(&parsed);
    // the crate's field names, null precomputations
    const pp0 = tv.get(parsed.value, &.{ "aux", "pedersen_params" }).array.items[0];
    try testing.expect(pp0.object.get("multiexp").? == .null and pp0.object.get("crt").? == .null);
    try testing.expectEqual(@as(usize, 3), tv.get(parsed.value, &.{ "aux", "N" }).array.items.len);

    var core2: protocol.CoreKeyShare = undefined;
    var aux2: protocol.AuxInfo = undefined;
    var ks2: interop.KeyShare = .{ .core = &core2, .aux = &aux2 };
    try interop.readSecret(interop.KeyShare, alloc, parsed.value, &ks2);
    defer core2.deinit();
    defer aux2.deinit();
    try testing.expect(core2.x.len == core.x.len and std.mem.eql(u8, &core2.x, &core.x));
    const got = try codec.encodeAlloc(alloc, &codec.PublicAuxInfo.of(&aux2));
    defer alloc.free(got);
    try testing.expectEqualSlices(u8, want, got);
    try testing.expect(aux2.p.eql(&aux.p) and aux2.q.eql(&aux.q));

    // a KeyShare whose aux info belongs to another party (N_i ≠ p·q) is refused
    var other: protocol.AuxInfo = undefined;
    try pt.auxInfo(alloc, data.root(), 2, &other);
    defer other.deinit();
    var aw2: std.Io.Writer.Allocating = .init(alloc);
    defer aw2.deinit();
    try interop.writeSecret(&aw2.writer, &interop.KeyShare{ .core = &core, .aux = &other });
    var parsed2 = try interop.parse(alloc, aw2.written());
    defer parsed2.deinit();
    var core_bad: protocol.CoreKeyShare = undefined;
    var aux_bad: protocol.AuxInfo = undefined;
    var ks_bad: interop.KeyShare = .{ .core = &core_bad, .aux = &aux_bad };
    try testing.expectError(error.InvalidValue, interop.readSecret(interop.KeyShare, alloc, parsed2.value, &ks_bad));
    // AuxInfo alone
    var aw3: std.Io.Writer.Allocating = .init(alloc);
    defer aw3.deinit();
    try interop.writeSecret(&aw3.writer, &aux);
    var parsed3 = try interop.parse(alloc, aw3.written());
    defer parsed3.deinit();
    var aux3: protocol.AuxInfo = undefined;
    try interop.readSecret(protocol.AuxInfo, alloc, parsed3.value, &aux3);
    defer aux3.deinit();
    try testing.expect(aux3.p.eql(&aux.p));
}

// ── malformed JSON ───────────────────────────────────────────────────────────────────

/// A message of `serde.json` as an editable tree (owned by the returned `Parsed`).
fn editable(proto: []const u8, variant: []const u8) !std.json.Parsed(Value) {
    var serde = try interop.parse(testing.allocator, ct.serde_json);
    defer serde.deinit();
    for (tv.get(serde.value, &.{ proto, "messages" }).array.items) |m| {
        if (!std.mem.eql(u8, interop.messageVariant(m).?, variant)) continue;
        var aw: std.Io.Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        try std.json.Stringify.value(m, .{}, &aw.writer);
        return interop.parse(testing.allocator, aw.written());
    }
    return error.TestUnexpectedResult;
}

fn body(p: *std.json.Parsed(Value)) *std.json.ObjectMap {
    return &p.value.object.values()[0].object;
}

fn expectReadFails(comptime T: type, v: Value) !void {
    const x = try testing.allocator.create(T);
    defer testing.allocator.destroy(x);
    if (interop.readMessage(T, testing.allocator, v, x)) |_| {
        if (T == keygen.Round2Broad) testing.allocator.free(x.f); // the only slice of these bodies
        return error.TestUnexpectedResult;
    } else |_| {}
}

fn expectReads(comptime T: type, v: Value) !void {
    const x = try testing.allocator.create(T);
    defer testing.allocator.destroy(x);
    try interop.readMessage(T, testing.allocator, v, x);
    if (T == keygen.Round2Broad) testing.allocator.free(x.f);
}

test "cggmp24 interop: malformed JSON is refused, serde's leniencies are kept" {
    const alloc = testing.allocator;
    // the wrong variant
    {
        var p = try editable("sign", "Round3");
        defer p.deinit();
        try expectReadFails(signing.Round4, p.value);
        try expectReads(signing.Round3, p.value);
    }
    // Round1a: radix, missing field, unknown field, an over-wide integer, a compressed
    // point, the wrong curve
    {
        var p = try editable("sign", "Round1a");
        defer p.deinit();
        const a = p.arena.allocator();
        const b = body(&p);
        // (the maps share their storage with any copy: edit in place, restore by value)
        const k = b.getPtr("K").?;
        try k.object.put(a, "radix", .{ .integer = 10 });
        try expectReadFails(signing.Round1a, p.value);
        try k.object.put(a, "radix", .{ .integer = 16 });
        try expectReads(signing.Round1a, p.value);
        const keep_value = k.object.get("value").?;
        const wide = try a.alloc(u8, 1 + 1536);
        @memset(wide, '0');
        wide[0] = '1'; // 2^6144
        try k.object.put(a, "value", .{ .string = wide });
        try expectReadFails(signing.Round1a, p.value);
        try k.object.put(a, "value", .{ .string = "-1" }); // negative in an unsigned field
        try expectReadFails(signing.Round1a, p.value);
        try k.object.put(a, "value", keep_value);
        try expectReads(signing.Round1a, p.value);
        const keep_k = b.get("K").?;
        _ = b.orderedRemove("K");
        try expectReadFails(signing.Round1a, p.value);
        try b.put(a, "K", keep_k);
        try b.put(a, "unknown", .null);
        try expectReads(signing.Round1a, p.value);

        // Y in compressed form reads as the same point; the wrong curve, a bad prefix do not
        var x: signing.Round1a = undefined;
        try interop.readMessage(signing.Round1a, alloc, p.value, &x);
        const y = b.getPtr("Y").?;
        const hex = std.fmt.bytesToHex(x.y, .lower);
        try y.object.put(a, "point", .{ .string = &hex });
        var x2: signing.Round1a = undefined;
        try interop.readMessage(signing.Round1a, alloc, p.value, &x2);
        try testing.expectEqualSlices(u8, &x.y, &x2.y);
        try y.object.put(a, "curve", .{ .string = "secp256r1" });
        try expectReadFails(signing.Round1a, p.value);
        try y.object.put(a, "curve", .{ .string = "secp256k1" });
        try y.object.put(a, "point", .{ .string = "05" ++ comptime rep("00", 32) });
        try expectReadFails(signing.Round1a, p.value);
    }
    // Round1b: "-0" is refused (as the binary codec refuses −0), "0" read
    {
        var p = try editable("sign", "Round1b");
        defer p.deinit();
        const a = p.arena.allocator();
        const z1 = body(&p).getPtr("psi0").?.object.getPtr("proof").?.object.getPtr("z1").?;
        try z1.object.put(a, "value", .{ .string = "-0" });
        try expectReadFails(signing.Round1b, p.value);
        try z1.object.put(a, "value", .{ .string = "-000" });
        try expectReadFails(signing.Round1b, p.value);
        try z1.object.put(a, "value", .{ .string = "0" });
        try expectReads(signing.Round1b, p.value);
    }
    // the presignature public data: an identity commitment is refused (validated)
    {
        var serde = try interop.parse(alloc, ct.serde_json);
        defer serde.deinit();
        const pd = tv.get(serde.value, &.{ "presign", "public_data" });
        const c0 = pd.object.getPtr("commitments").?.array.items[0].object.getPtr("tilde_Delta").?;
        try c0.object.put(serde.arena.allocator(), "point", .{ .string = "00" });
        var public: signing.PresignaturePublicData = undefined;
        try testing.expectError(error.InvalidValue, interop.read(signing.PresignaturePublicData, alloc, pd, &public));
    }
    // Round4: a non-canonical scalar
    {
        var p = try editable("sign", "Round4");
        defer p.deinit();
        const a = p.arena.allocator();
        const sig = body(&p).getPtr("partial_sig").?.object.getPtr("sigma").?;
        try sig.object.put(a, "scalar", .{ .string = comptime rep("ff", 32) });
        try expectReadFails(signing.Round4, p.value);
    }
    // Round2Broad: F out of range
    {
        var p = try editable("keygen", "Round2Broad");
        defer p.deinit();
        const f = body(&p).getPtr("F").?;
        _ = f.array.pop();
        try expectReadFails(keygen.Round2Broad, p.value);
    }
    // a key share whose I is not 1..n, or whose x does not match its public share
    {
        var serde = try interop.parse(alloc, ct.serde_json);
        defer serde.deinit();
        const js = tv.get(serde.value, &.{ "keygen", "key_shares" }).array.items[0];
        const a = serde.arena.allocator();
        var share: protocol.CoreKeyShare = undefined;
        const idx = js.object.getPtr("vss_setup").?.object.getPtr("I").?;
        const keep_i = idx.array.items[0];
        idx.array.items[0] = .{ .string = comptime rep("00", 31) ++ "07" };
        try testing.expectError(error.InvalidJson, interop.readSecret(protocol.CoreKeyShare, alloc, js, &share));
        idx.array.items[0] = keep_i;
        const xs = js.object.getPtr("x").?;
        const keep_x = xs.string;
        const bumped = try a.dupe(u8, keep_x);
        bumped[bumped.len - 1] = if (bumped[bumped.len - 1] == '1') '2' else '1';
        xs.* = .{ .string = bumped };
        try testing.expectError(error.InvalidValue, interop.readSecret(protocol.CoreKeyShare, alloc, js, &share));
        xs.* = .{ .string = keep_x };
        try interop.readSecret(protocol.CoreKeyShare, alloc, js, &share);
        share.deinit();
    }
    // text: too long, duplicate keys, not JSON
    {
        const long = try alloc.alloc(u8, interop.max_json_len + 1);
        defer alloc.free(long);
        @memset(long, ' ');
        try testing.expectError(error.InvalidJson, interop.parse(alloc, long));
        try testing.expectError(error.InvalidJson, interop.parse(alloc, "{\"a\":1,\"a\":2}"));
        try testing.expectError(error.InvalidJson, interop.parse(alloc, "{"));
    }
    // writing refuses what the crate cannot hold
    {
        var s = try ct.Samples.build(alloc);
        defer s.deinit(alloc);
        var m: signing.PresignaturePublicData = undefined;
        try codec.decode(signing.PresignaturePublicData, alloc, s.get(.presignature_public_data), &m);
        defer m.deinit();
        m.gamma = @splat(0);
        var aw: std.Io.Writer.Allocating = .init(alloc);
        defer aw.deinit();
        try testing.expectError(error.InvalidValue, interop.write(&aw.writer, &m, .{}));
    }
}

test "interop.parse refuses an object of more than 1000 members before the parse" {
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(testing.allocator);
    try text.appendSlice(testing.allocator, "{\"k0\":0");
    for (1..1000) |i| try text.print(testing.allocator, ",\"k{d}\":0", .{i});
    try text.append(testing.allocator, '}');
    var ok = try interop.parse(testing.allocator, text.items);
    ok.deinit();
    text.items[text.items.len - 1] = ',';
    try text.appendSlice(testing.allocator, "\"over\":0}");
    try testing.expectError(error.InvalidJson, interop.parse(testing.allocator, text.items));
}
