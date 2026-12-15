// SPDX-License-Identifier: MIT

//! permessage-deflate WITH context takeover (RFC 7692 §7.1.1, §7.2.1,
//! §7.2.3.2): `deflate.Inflater`, `deflate.ContextCompressor`, the
//! negotiation of the four `*_no_context_takeover` combinations and the
//! `Conn` / `Connection` set-up that carries them. Tests only.
//!
//! Evidence from foreign code, frozen under `testdata/takeover/` by
//! `tools/takeover_oracle.py` (python-websockets 15.0.1 and zlib 1.3.1, both
//! with a context kept over the whole message list): `ws-server.bin` /
//! `ws-client.bin` are the frames python-websockets wrote as server / as
//! client, `zlib-msgs.bin` is zlib's raw stream, one message per record. The
//! plain messages are regenerated here from the same xorshift32 recipe as
//! the script's `MSGS`. The live differential against coder/websocket is
//! `zig build interop-websocket` (rows `takeover*`).

const std = @import("std");
const frame = @import("frame.zig");
const deflate = @import("deflate.zig");
const connection = @import("connection.zig");
const handshake = @import("handshake.zig");
const http = @import("http");
const h1 = http.h1;
const Conn = @import("conn.zig").Conn;
const conn_mod = @import("conn.zig");
const fz = @import("fuzz_test.zig");
const fuzz_driver = @import("testkit").fuzz.driver;

const testing = std.testing;

// ── the message list (mirror of tools/takeover_oracle.py MSGS) ──────────────

pub const Spec = struct { text: bool, kind: enum { text, rand }, n: usize, seed: u32, frags: u8 };

const msgs = [_]Spec{
    .{ .text = true, .kind = .text, .n = 0, .seed = 1, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 1, .seed = 1, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 40, .seed = 2, .frags = 1 },
    .{ .text = false, .kind = .rand, .n = 300, .seed = 9, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 600, .seed = 3, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 3000, .seed = 4, .frags = 3 },
    .{ .text = false, .kind = .rand, .n = 33000, .seed = 5, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 600, .seed = 3, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 100, .seed = 3, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 40000, .seed = 8, .frags = 4 },
    .{ .text = false, .kind = .rand, .n = 5000, .seed = 6, .frags = 1 },
    .{ .text = true, .kind = .text, .n = 2, .seed = 7, .frags = 1 },
};

const words = [16][]const u8{ "alpha", "beta", "gamma", "delta", "{\"id\":", "\"name\":", "42,", "true", "null", "\"x\"", "hello", "world", "payload", "stream", "window", "deflate" };

fn xs(x_in: u32) u32 {
    var x = x_in;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

pub fn plainOf(buf: []u8, s: Spec) []u8 {
    var x = s.seed;
    var at: usize = 0;
    switch (s.kind) {
        .text => while (at < s.n) {
            x = xs(x);
            const w = words[x % 16];
            for (w) |c| {
                if (at == s.n) break;
                buf[at] = c;
                at += 1;
            }
            if (at < s.n) {
                buf[at] = ' ';
                at += 1;
            }
        },
        .rand => while (at < s.n) : (at += 1) {
            x = xs(x);
            buf[at] = @truncate(x >> 8);
        },
    }
    return buf[0..s.n];
}

pub const both_keep: deflate.Params = .{ .server_no_context_takeover = false, .client_no_context_takeover = false };

fn newInflater(gpa: std.mem.Allocator) !*deflate.Inflater {
    const i = try gpa.create(deflate.Inflater);
    i.init();
    return i;
}

fn newCompressor(gpa: std.mem.Allocator) !*deflate.ContextCompressor {
    const c = try gpa.create(deflate.ContextCompressor);
    c.init();
    return c;
}

// ── RFC 7692 §7.2.3.2, and the std glue ────────────────────────────────────

test "std glue: RFC 7692 7.2.3.1 then 7.2.3.2 -- the second message references the first" {
    // If a std update changes what `deflate.std_glue` relies on, this and
    // the window-straddling sequence below fail first.
    const i = try newInflater(testing.allocator);
    defer testing.allocator.destroy(i);
    var buf: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    const m1 = [_]u8{ 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };
    @memcpy(buf[0..m1.len], &m1);
    try testing.expectEqualStrings("Hello", try i.inflate(&buf, m1.len, &out));
    const m2 = [_]u8{ 0xf2, 0x00, 0x11, 0x00, 0x00 };
    @memcpy(buf[0..m2.len], &m2);
    try testing.expectEqualStrings("Hello", try i.inflate(&buf, m2.len, &out));
    // And a third time: the window keeps growing, still in step.
    @memcpy(buf[0..m2.len], &m2);
    try testing.expectEqualStrings("Hello", try i.inflate(&buf, m2.len, &out));
}

test "std glue: the 7.2.3.2 payload is refused without the first message (no window)" {
    const i = try newInflater(testing.allocator);
    defer testing.allocator.destroy(i);
    var buf: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    const m2 = [_]u8{ 0xf2, 0x00, 0x11, 0x00, 0x00 };
    @memcpy(buf[0..m2.len], &m2);
    try testing.expectError(error.InvalidCompressedData, i.inflate(&buf, m2.len, &out));
}

test "std glue: zlib's context stream over 12 messages, window straddling 32 KiB" {
    const gpa = testing.allocator;
    const i = try newInflater(gpa);
    defer gpa.destroy(i);
    const golden = @embedFile("testdata/takeover/zlib-msgs.bin");
    var buf: [70000]u8 = undefined;
    var out: [70000]u8 = undefined;
    var want: [70000]u8 = undefined;
    var at: usize = 0;
    for (msgs, 0..) |s, k| {
        const len = std.mem.readInt(u32, golden[at..][0..4], .little);
        at += 4;
        @memcpy(buf[0..len], golden[at..][0..len]);
        at += len;
        const got = i.inflate(&buf, len, &out) catch |err| {
            std.debug.print("zlib message {d}: {t}\n", .{ k, err });
            return err;
        };
        try testing.expectEqualSlices(u8, plainOf(&want, s), got);
    }
    try testing.expectEqual(golden.len, at);
}

test "RFC 7692 7.2.3.4 under context takeover: a FINAL block ends message 1, message 2 (zlib, primed with message 1) keeps the window" {
    // Both from zlib 1.3.1 (`takeover_oracle.py gen`): message 1 closed by
    // Z_FINISH, message 2 a new stream with message 1 as its preset
    // dictionary, i.e. references into message 1.
    const i = try newInflater(testing.allocator);
    defer testing.allocator.destroy(i);
    var buf: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    const m1 = [_]u8{ 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xf0, 0x40, 0x27, 0x01 };
    const m2 = [_]u8{ 0xc2, 0x10, 0x80, 0x90, 0x00, 0x00 };
    @memcpy(buf[0..m1.len], &m1);
    try testing.expectEqualStrings("Hello Hello Hello Hello", try i.inflate(&buf, m1.len, &out));
    @memcpy(buf[0..m2.len], &m2);
    try testing.expectEqualStrings("Hello Hello Hello Hello", try i.inflate(&buf, m2.len, &out));
    // Bytes after a final block are refused as ever, and poison.
    var bad: [64]u8 = undefined;
    @memcpy(bad[0..m1.len], &m1);
    bad[m1.len] = 0x41;
    try testing.expectError(error.InvalidCompressedData, i.inflate(&bad, m1.len + 1, &out));
    @memcpy(buf[0..m2.len], &m2);
    try testing.expectError(error.InvalidCompressedData, i.inflate(&buf, m2.len, &out));
}

// ── whole streams through Conn, both roles ─────────────────────────────────

fn replayWire(role: frame.Role, wire: []const u8) !void {
    const gpa = testing.allocator;
    const msg_buf = try gpa.alloc(u8, 1 << 16);
    defer gpa.free(msg_buf);
    const cbuf = try gpa.alloc(u8, 1 << 17);
    defer gpa.free(cbuf);
    const obuf = try gpa.alloc(u8, deflate.compressBound(1 << 16));
    defer gpa.free(obuf);
    const inflater = try newInflater(gpa);
    defer gpa.destroy(inflater);
    const comp = try newCompressor(gpa);
    defer gpa.destroy(comp);
    // Masked frames are unmasked in place: a copy, not the embedded file.
    const wire_copy = try gpa.dupe(u8, wire);
    defer gpa.free(wire_copy);
    var src: std.Io.Reader = .fixed(wire_copy);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var prng: std.Random.DefaultPrng = .init(1);
    var c: Conn = try .init(role, &src, &out.writer, msg_buf, .{
        .mask_random = if (role == .client) prng.random() else null,
        .deflate = .{ .compressed_buf = cbuf, .params = both_keep, .inflater = inflater, .context_compressor = comp, .out_buf = obuf },
    });
    var want: [70000]u8 = undefined;
    for (msgs, 0..) |s, k| {
        const m = c.readMessage() catch |err| {
            std.debug.print("message {d}: {t}\n", .{ k, err });
            return err;
        };
        try testing.expectEqual(@as(frame.Opcode, if (s.text) .text else .binary), m.opcode);
        try testing.expectEqualSlices(u8, plainOf(&want, s), m.payload);
    }
    try testing.expectError(error.EndOfStream, c.readMessage());
}

test "python-websockets 15.0.1 as server, context takeover both ways: 12 messages incl. fragments with pings, read by our client" {
    try replayWire(.client, @embedFile("testdata/takeover/ws-server.bin"));
}

test "python-websockets 15.0.1 as client, context takeover both ways: the same list, read by our server" {
    try replayWire(.server, @embedFile("testdata/takeover/ws-client.bin"));
}

/// Our side writes `msgs` (the fragmented ones in `frags` frames with a ping
/// between, as the script does), and a second `Conn` in the other role reads
/// them back. `min_size` > 0 sends the short ones uncompressed in between.
fn roundTrip(writer_role: frame.Role, min_size: usize, level: u4) ![]u8 {
    const gpa = testing.allocator;
    const msg_buf = try gpa.alloc(u8, 1 << 16);
    defer gpa.free(msg_buf);
    const cbuf = try gpa.alloc(u8, 1 << 17);
    defer gpa.free(cbuf);
    const obuf = try gpa.alloc(u8, deflate.compressBound(1 << 16));
    defer gpa.free(obuf);
    const w_inf = try newInflater(gpa);
    defer gpa.destroy(w_inf);
    const w_comp = try newCompressor(gpa);
    defer gpa.destroy(w_comp);
    const r_inf = try newInflater(gpa);
    defer gpa.destroy(r_inf);
    const r_comp = try newCompressor(gpa);
    defer gpa.destroy(r_comp);

    var wire: std.Io.Writer.Allocating = .init(gpa);
    errdefer wire.deinit();
    var dead: std.Io.Reader = .fixed(&.{});
    var prng: std.Random.DefaultPrng = .init(7);
    var w: Conn = try .init(writer_role, &dead, &wire.writer, msg_buf, .{
        .mask_random = if (writer_role == .client) prng.random() else null,
        .deflate = .{ .compressed_buf = cbuf, .params = both_keep, .inflater = w_inf, .context_compressor = w_comp, .out_buf = obuf, .min_size = min_size, .level = level },
    });
    var want: [70000]u8 = undefined;
    for (msgs) |s| {
        const data = plainOf(&want, s);
        try w.writeMessage(if (s.text) .text else .binary, data);
    }
    const reader_role: frame.Role = if (writer_role == .client) .server else .client;
    // The reader unmasks in place: it gets a copy, the caller the bytes as sent.
    const copy = try gpa.dupe(u8, wire.written());
    defer gpa.free(copy);
    var src: std.Io.Reader = .fixed(copy);
    var back: std.Io.Writer.Allocating = .init(gpa);
    defer back.deinit();
    var prng2: std.Random.DefaultPrng = .init(8);
    var r: Conn = try .init(reader_role, &src, &back.writer, msg_buf, .{
        .mask_random = if (reader_role == .client) prng2.random() else null,
        .deflate = .{ .compressed_buf = cbuf, .params = both_keep, .inflater = r_inf, .context_compressor = r_comp, .out_buf = obuf },
    });
    for (msgs, 0..) |s, k| {
        const m = r.readMessage() catch |err| {
            std.debug.print("round trip message {d} (min_size {d}): {t}\n", .{ k, min_size, err });
            return err;
        };
        try testing.expectEqualSlices(u8, plainOf(&want, s), m.payload);
    }
    return wire.toOwnedSlice();
}

test "Conn: messages written with context takeover read back in both roles, at several thresholds and levels" {
    const gpa = testing.allocator;
    for ([_]frame.Role{ .client, .server }) |role| {
        for ([_]usize{ 0, 100, 700, 5000 }) |min_size| {
            for ([_]u4{ 1, 6, 9 }) |level| {
                gpa.free(try roundTrip(role, min_size, level));
            }
        }
    }
}

test "context takeover compresses repeated messages better than no takeover" {
    const gpa = testing.allocator;
    const c = try newCompressor(gpa);
    defer gpa.destroy(c);
    const nc = try gpa.create(deflate.Compressor);
    defer gpa.destroy(nc);
    var plain: [800]u8 = undefined;
    const p = plainOf(&plain, .{ .text = true, .kind = .text, .n = 800, .seed = 11, .frags = 1 });
    var out: [deflate.compressBound(800)]u8 = undefined;
    const first = (try c.compressMessage(p, &out, 6)).?.len;
    const second = (try c.compressMessage(p, &out, 6)).?.len;
    var o2: [2000]u8 = undefined;
    const alone = nc.compressMessage(p, &o2, 6).?.len;
    try testing.expect(second * 10 < first); // all of it by reference to the first
    try testing.expect(second * 10 < alone);
}

// ── guards (each is shown to fail with the guard removed) ──────────────────

test "guard: an uncompressed message in between does not enter either window" {
    // 40 bytes < min_size 100 go out plain (RSV1 clear); the compressed ones
    // refer to earlier compressed ones across them. If the compressor were fed
    // the plain ones, the peer (which never sees them in its window) would
    // fail on the first reference past one.
    const gpa = testing.allocator;
    const wire = try roundTrip(.server, 100, 6);
    defer gpa.free(wire);
    // Message 2 (40 B) is plain: its frame starts 0x81 (FIN, text, no RSV1).
    var at: usize = 0;
    var plain_frames: usize = 0;
    var compressed_frames: usize = 0;
    while (at < wire.len) {
        const h = switch (try frame.parseFrameWith(wire[at..], .client, 1 << 20, .{ .allow_rsv1 = true })) {
            .frame => |f| f,
            .need_more => return error.TestUnexpectedResult,
        };
        if (h.opcode == .text or h.opcode == .binary) {
            if (h.rsv1) compressed_frames += 1 else plain_frames += 1;
        }
        at += h.consumed;
    }
    try testing.expect(plain_frames >= 4);
    try testing.expect(compressed_frames >= 4);
}

test "guard: a failed message poisons the Inflater, a fitting one afterwards is refused" {
    const gpa = testing.allocator;
    const c = try newCompressor(gpa);
    defer gpa.destroy(c);
    const i = try newInflater(gpa);
    defer gpa.destroy(i);
    var out_z: [deflate.compressBound(2000)]u8 = undefined;
    var buf: [4000]u8 = undefined;
    var out: [2000]u8 = undefined;
    var plain: [2000]u8 = undefined;
    const p = plainOf(&plain, .{ .text = true, .kind = .text, .n = 2000, .seed = 3, .frags = 1 });
    const z1 = (try c.compressMessage(p, &out_z, 6)).?;
    @memcpy(buf[0..z1.len], z1);
    // The cap is one byte short: MessageTooLarge ...
    try testing.expectError(error.MessageTooLarge, i.inflate(&buf, z1.len, out[0 .. p.len - 1]));
    try testing.expect(i.poisoned);
    // ... and the context is gone: the next message is refused, not garbled.
    const z2 = (try c.compressMessage(p, &out_z, 6)).?;
    @memcpy(buf[0..z2.len], z2);
    try testing.expectError(error.InvalidCompressedData, i.inflate(&buf, z2.len, &out));
    // Garbage poisons too.
    const j = try newInflater(gpa);
    defer gpa.destroy(j);
    @memcpy(buf[0..3], &[_]u8{ 0x06, 0xff, 0xff });
    try testing.expectError(error.InvalidCompressedData, j.inflate(&buf, 3, &out));
    @memcpy(buf[0..7], &[_]u8{ 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 });
    try testing.expectError(error.InvalidCompressedData, j.inflate(&buf, 7, &out));
}

test "guard: the decoder never writes past the cap, and a bomb stops at it" {
    const gpa = testing.allocator;
    const c = try newCompressor(gpa);
    defer gpa.destroy(c);
    const i = try newInflater(gpa);
    defer gpa.destroy(i);
    const plain = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(plain);
    @memset(plain, 'a');
    const zbuf = try gpa.alloc(u8, deflate.compressBound(1 << 20));
    defer gpa.free(zbuf);
    const z = (try c.compressMessage(plain, zbuf, 6)).?;
    try testing.expect(z.len < 4096);
    var buf: [4096 + deflate.inflate_tail.len]u8 = undefined;
    @memcpy(buf[0..z.len], z);
    var out: [1000 + 64]u8 = undefined;
    @memset(&out, 0xAA);
    try testing.expectError(error.MessageTooLarge, i.inflate(&buf, z.len, out[0..1000]));
    for (out[1000..]) |b| try testing.expectEqual(@as(u8, 0xAA), b);
    try testing.expect(i.poisoned);
}

test "guard: compressMessage with too small an out leaves the context untouched" {
    const gpa = testing.allocator;
    const c = try newCompressor(gpa);
    defer gpa.destroy(c);
    const i = try newInflater(gpa);
    defer gpa.destroy(i);
    var plain: [3000]u8 = undefined;
    const p = plainOf(&plain, .{ .text = true, .kind = .text, .n = 3000, .seed = 5, .frags = 1 });
    var zb: [deflate.compressBound(3000)]u8 = undefined;
    var buf: [deflate.compressBound(3000) + 16]u8 = undefined;
    var out: [3000]u8 = undefined;
    var sent: usize = 0;
    for (0..6) |k| {
        const part = p[k * 400 ..][0 .. 400 + k * 100];
        if (k % 2 == 1) {
            // Not enough room: refused up front, the message is "sent plain".
            try testing.expectEqual(@as(?[]u8, null), try c.compressMessage(part, zb[0 .. deflate.compressBound(part.len) - 1], 6));
            continue;
        }
        const z = (try c.compressMessage(part, &zb, 6)).?;
        @memcpy(buf[0..z.len], z);
        try testing.expectEqualSlices(u8, part, try i.inflate(&buf, z.len, &out));
        sent += 1;
    }
    try testing.expectEqual(@as(usize, 3), sent);
}

test "guard: a broken ContextCompressor stays broken" {
    const c = try newCompressor(testing.allocator);
    defer testing.allocator.destroy(c);
    var zb: [deflate.compressBound(10)]u8 = undefined;
    c.broken = true;
    try testing.expectError(error.ContextBroken, c.compressMessage("0123456789", &zb, 6));
}

test "guard: compressBound covers every size, content class and level" {
    const gpa = testing.allocator;
    const c = try newCompressor(gpa);
    defer gpa.destroy(c);
    const plain = try gpa.alloc(u8, 150_000);
    defer gpa.free(plain);
    const zb = try gpa.alloc(u8, deflate.compressBound(150_000));
    defer gpa.free(zb);
    var prng: std.Random.DefaultPrng = .init(0xb0d);
    const r = prng.random();
    const sizes = [_]usize{ 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 255, 256, 257, 1000, 4095, 4096, 4097, 16383, 16384, 16385, 32767, 32768, 32769, 65535, 65536, 65537, 100_000, 150_000 };
    for (sizes) |n| {
        for (0..5) |class| {
            switch (class) {
                0 => r.bytes(plain[0..n]), // incompressible
                1 => @memset(plain[0..n], 'a'),
                2 => for (plain[0..n], 0..) |*b, k| {
                    b.* = @truncate(k * 7); // short period
                },
                3 => for (plain[0..n]) |*b| {
                    b.* = r.uintLessThan(u8, 3) + 250; // few symbols, high-bit literals
                },
                else => for (plain[0..n], 0..) |*b, k| {
                    // matches of the shortest length at long distances, between literals
                    b.* = if (k % 4 == 3) r.int(u8) else @truncate(k / 4 % 251 + 144);
                },
            }
            const level: u4 = @intCast(1 + (n + class) % 9);
            const z = (try c.compressMessage(plain[0..n], zb, level)).?;
            // 8 bytes of the bound are the bit writer's own room.
            try testing.expect(z.len + 8 <= deflate.compressBound(n));
        }
    }
    // One byte under the bound: null, nothing consumed.
    try testing.expectEqual(@as(?[]u8, null), try c.compressMessage("abc", zb[0 .. deflate.compressBound(3) - 1], 6));
}

test "sizes: what a connection pays for context takeover" {
    // Measured with Zig 0.17.1: 68968 and 295672 bytes -- the 64 KiB window
    // plus decoder tables; std's `Compress` (~224 KiB) plus its 64 KiB window.
    try testing.expect(deflate.inflater_size >= 65536 and deflate.inflater_size < 80 * 1024);
    try testing.expect(deflate.context_compressor_size >= 224 * 1024 + 65536 and deflate.context_compressor_size < 320 * 1024);
}

// ── set-up errors: takeover negotiated, state missing ──────────────────────

test "Conn.init: negotiated context takeover without its state is an error, not silence" {
    const gpa = testing.allocator;
    var msg: [256]u8 = undefined;
    var cbuf: [256]u8 = undefined;
    var obuf: [512]u8 = undefined;
    var in: std.Io.Reader = .fixed(&.{});
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const window = try gpa.create(deflate.Window);
    defer gpa.destroy(window);
    const comp = try gpa.create(deflate.Compressor);
    defer gpa.destroy(comp);
    const inflater = try newInflater(gpa);
    defer gpa.destroy(inflater);
    const cctx = try newCompressor(gpa);
    defer gpa.destroy(cctx);
    const D = conn_mod.Deflate;
    // Server: the peer (client) keeps its context -> needs an Inflater.
    const client_keeps: deflate.Params = .{ .client_no_context_takeover = false };
    try testing.expectError(error.MissingInflater, Conn.init(.server, &in, &out.writer, &msg, .{ .deflate = D{ .compressed_buf = &cbuf, .params = client_keeps, .window = window, .compressor = comp, .out_buf = &obuf } }));
    // ... and a per-message window does not stand in for it.
    _ = try Conn.init(.server, &in, &out.writer, &msg, .{ .deflate = D{ .compressed_buf = &cbuf, .params = client_keeps, .inflater = inflater, .compressor = comp, .out_buf = &obuf } });
    // Server keeps its own -> needs a ContextCompressor, a per-message one is refused.
    const server_keeps: deflate.Params = .{ .server_no_context_takeover = false };
    try testing.expectError(error.MissingContextCompressor, Conn.init(.server, &in, &out.writer, &msg, .{ .deflate = D{ .compressed_buf = &cbuf, .params = server_keeps, .window = window, .compressor = comp, .out_buf = &obuf } }));
    _ = try Conn.init(.server, &in, &out.writer, &msg, .{ .deflate = D{ .compressed_buf = &cbuf, .params = server_keeps, .window = window, .context_compressor = cctx, .out_buf = &obuf } });
    // The default: a window and a per-message compressor; an Inflater given
    // although takeover was not negotiated changes nothing, and is no
    // substitute for the window.
    _ = try Conn.init(.server, &in, &out.writer, &msg, .{ .deflate = D{ .compressed_buf = &cbuf, .window = window, .compressor = comp, .inflater = inflater, .out_buf = &obuf } });
    try testing.expectError(error.MissingWindow, Conn.init(.server, &in, &out.writer, &msg, .{ .deflate = D{ .compressed_buf = &cbuf, .inflater = inflater, .compressor = comp, .out_buf = &obuf } }));
    try testing.expectError(error.MissingCompressor, Conn.init(.server, &in, &out.writer, &msg, .{ .deflate = D{ .compressed_buf = &cbuf, .window = window, .out_buf = &obuf } }));
    // The client's mirror image.
    var prng: std.Random.DefaultPrng = .init(1);
    try testing.expectError(error.MissingInflater, Conn.init(.client, &in, &out.writer, &msg, .{ .mask_random = prng.random(), .deflate = D{ .compressed_buf = &cbuf, .params = server_keeps, .window = window, .compressor = comp, .out_buf = &obuf } }));
    try testing.expectError(error.MissingContextCompressor, Conn.init(.client, &in, &out.writer, &msg, .{ .mask_random = prng.random(), .deflate = D{ .compressed_buf = &cbuf, .params = client_keeps, .window = window, .inflater = inflater, .compressor = comp, .out_buf = &obuf } }));
}

test "Connection.enableDeflateParams: the same rule at the lower level" {
    var msg: [64]u8 = undefined;
    var cbuf: [64]u8 = undefined;
    var c: connection.Connection = .init(.client, &msg, 1 << 16);
    try testing.expectError(error.MissingInflater, c.enableDeflateParams(&cbuf, .{ .server_no_context_takeover = false }, null, null));
    try testing.expectError(error.MissingWindow, c.enableDeflateParams(&cbuf, .{}, null, null));
    try testing.expect(c.compressed_buf == null);
    try testing.expectError(error.BufferTooSmall, c.enableDeflateParams(cbuf[0..deflate.inflate_tail.len], .{}, null, null));
}

test "Connection: a compressed message lost half way poisons the Inflater" {
    const gpa = testing.allocator;
    const inflater = try newInflater(gpa);
    defer gpa.destroy(inflater);
    var msg: [256]u8 = undefined;
    var cbuf: [32]u8 = undefined; // 32 - 9 = 23 bytes of compressed message
    var c: connection.Connection = .init(.client, &msg, 1 << 16);
    try c.enableDeflateParams(&cbuf, .{ .server_no_context_takeover = false }, null, inflater);
    var wire: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire);
    try frame.writeFrame(&w, .{ .opcode = .binary, .payload = &(@as([40]u8, @splat(7))), .compressed = true });
    try testing.expectError(error.MessageTooLarge, c.receive(w.buffered()));
    try testing.expect(inflater.poisoned);
    // The same on the second fragment: poisoned by `discardMessage`.
    const inflater2 = try newInflater(gpa);
    defer gpa.destroy(inflater2);
    var c2: connection.Connection = .init(.client, &msg, 1 << 16);
    try c2.enableDeflateParams(&cbuf, .{ .server_no_context_takeover = false }, null, inflater2);
    w = .fixed(&wire);
    try frame.writeFrame(&w, .{ .fin = false, .opcode = .binary, .payload = "abc", .compressed = true });
    const first = w.end;
    try frame.writeFrame(&w, .{ .opcode = .continuation, .payload = &(@as([40]u8, @splat(7))) });
    _ = try c2.receive(wire[0..first]);
    try testing.expect(!inflater2.poisoned);
    try testing.expectError(error.MessageTooLarge, c2.receive(wire[first..w.end]));
    try testing.expect(inflater2.poisoned);
}

test "Connection: an error that drops a compressed fragmented message poisons the Inflater (discardMessage)" {
    const gpa = testing.allocator;
    const inflater = try newInflater(gpa);
    defer gpa.destroy(inflater);
    var msg: [256]u8 = undefined;
    var cbuf: [256]u8 = undefined;
    var c: connection.Connection = .init(.client, &msg, 1 << 16);
    c.max_fragments = 2;
    try c.enableDeflateParams(&cbuf, .{ .server_no_context_takeover = false }, null, inflater);
    var wire: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire);
    var ends: [3]usize = undefined;
    try frame.writeFrame(&w, .{ .fin = false, .opcode = .binary, .payload = "a", .compressed = true });
    ends[0] = w.end;
    try frame.writeFrame(&w, .{ .fin = false, .opcode = .continuation, .payload = "b" });
    ends[1] = w.end;
    try frame.writeFrame(&w, .{ .fin = false, .opcode = .continuation, .payload = "c" });
    ends[2] = w.end;
    _ = try c.receive(wire[0..ends[0]]);
    _ = try c.receive(wire[ends[0]..ends[1]]);
    try testing.expect(!inflater.poisoned);
    try testing.expectError(error.TooManyFragments, c.receive(wire[ends[1]..ends[2]]));
    try testing.expect(inflater.poisoned);
}

// ── negotiation: all four combinations, both sides ─────────────────────────

fn offerFor(want: deflate.Takeover) []const u8 {
    return deflate.offerValueFor(want);
}

test "negotiation: what a server grants for each offer and each grant option" {
    const T = deflate.Takeover;
    const none = offerFor(.{});
    const both = offerFor(.{ .server = true, .client = true });
    const only_server = offerFor(.{ .server = true });
    const only_client = offerFor(.{ .client = true });
    try testing.expectEqualStrings(deflate.offer_value, none);
    try testing.expectEqualStrings("permessage-deflate", both);
    try testing.expectEqualStrings("permessage-deflate; client_no_context_takeover", only_server);
    try testing.expectEqualStrings("permessage-deflate; server_no_context_takeover", only_client);
    const Case = struct { offer: []const u8, grant: T, server_nct: bool, client_nct: bool };
    const cases = [_]Case{
        // Nothing granted: today's answer to every offer.
        .{ .offer = none, .grant = .{}, .server_nct = true, .client_nct = true },
        .{ .offer = both, .grant = .{}, .server_nct = true, .client_nct = true },
        .{ .offer = "permessage-deflate; client_max_window_bits", .grant = .{}, .server_nct = true, .client_nct = true },
        // Granted and the offer does not forbid it.
        .{ .offer = both, .grant = .{ .server = true, .client = true }, .server_nct = false, .client_nct = false },
        .{ .offer = both, .grant = .{ .server = true }, .server_nct = false, .client_nct = true },
        .{ .offer = both, .grant = .{ .client = true }, .server_nct = true, .client_nct = false },
        .{ .offer = "permessage-deflate; client_max_window_bits", .grant = .{ .server = true, .client = true }, .server_nct = false, .client_nct = false },
        // The offer rules a direction out: it stays off whatever the server grants.
        .{ .offer = only_client, .grant = .{ .server = true, .client = true }, .server_nct = true, .client_nct = false },
        .{ .offer = only_server, .grant = .{ .server = true, .client = true }, .server_nct = false, .client_nct = true },
        .{ .offer = none, .grant = .{ .server = true, .client = true }, .server_nct = true, .client_nct = true },
    };
    for (cases, 0..) |cs, k| {
        const p = deflate.selectOfferWith(&.{cs.offer}, cs.grant) orelse {
            std.debug.print("case {d}: declined\n", .{k});
            return error.TestUnexpectedResult;
        };
        testing.expectEqual(cs.server_nct, p.server_no_context_takeover) catch |e| {
            std.debug.print("case {d} server flag\n", .{k});
            return e;
        };
        testing.expectEqual(cs.client_nct, p.client_no_context_takeover) catch |e| {
            std.debug.print("case {d} client flag\n", .{k});
            return e;
        };
        // What the response says is what was decided, and round trips.
        const resp = deflate.responseValueFor(p);
        const back = (try deflate.verifyResponseWith(&.{resp}, .{ .server = !cs.server_nct, .client = !cs.client_nct })) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(p.server_no_context_takeover, back.server_no_context_takeover);
        try testing.expectEqual(p.client_no_context_takeover, back.client_no_context_takeover);
    }
    // Declines are the same with or without takeover.
    try testing.expect(deflate.selectOfferWith(&.{"permessage-deflate; server_max_window_bits=10"}, .{ .server = true, .client = true }) == null);
    try testing.expect(deflate.selectOfferWith(&.{"permessage-deflate; x"}, .{ .server = true }) == null);
    // The default responses are byte-identical to the constants.
    try testing.expectEqualStrings(deflate.response_value, deflate.responseValueFor(.{}));
    try testing.expectEqualStrings("permessage-deflate; server_no_context_takeover", deflate.responseValueFor(.{ .client_no_context_takeover = false }));
    try testing.expectEqualStrings("permessage-deflate; client_no_context_takeover", deflate.responseValueFor(.{ .server_no_context_takeover = false }));
    try testing.expectEqualStrings("permessage-deflate", deflate.responseValueFor(both_keep));
}

test "negotiation: what a client accepts from a server, per offer" {
    const Takeover = deflate.Takeover;
    // We offered nothing (today): the old rules, server_no_context_takeover MUST be echoed.
    try testing.expectError(error.Rejected, deflate.verifyResponseWith(&.{"permessage-deflate"}, .{}));
    try testing.expectError(error.Rejected, deflate.verifyResponseWith(&.{"permessage-deflate; client_no_context_takeover"}, .{}));
    try testing.expectEqual(true, (try deflate.verifyResponseWith(&.{"permessage-deflate; server_no_context_takeover"}, .{})).?.client_no_context_takeover);
    // We want the server's context: a bare response grants it, the param declines it.
    const want_s: Takeover = .{ .server = true };
    try testing.expectEqual(false, (try deflate.verifyResponseWith(&.{"permessage-deflate"}, want_s)).?.server_no_context_takeover);
    try testing.expectEqual(true, (try deflate.verifyResponseWith(&.{"permessage-deflate; server_no_context_takeover"}, want_s)).?.server_no_context_takeover);
    // We promised no client context (not wanted): the response cannot give it back.
    try testing.expectEqual(true, (try deflate.verifyResponseWith(&.{"permessage-deflate"}, want_s)).?.client_no_context_takeover);
    // We want ours: the server may still refuse it.
    const want_c: Takeover = .{ .client = true };
    try testing.expectEqual(false, (try deflate.verifyResponseWith(&.{"permessage-deflate; server_no_context_takeover"}, want_c)).?.client_no_context_takeover);
    try testing.expectEqual(true, (try deflate.verifyResponseWith(&.{"permessage-deflate; server_no_context_takeover; client_no_context_takeover"}, want_c)).?.client_no_context_takeover);
    // Whatever was not offered stays refused.
    for ([_][]const u8{
        "permessage-deflate; server_no_context_takeover; client_max_window_bits=10",
        "permessage-deflate; client_no_context_takeover; client_no_context_takeover",
        "permessage-deflate; x",
        "x-webkit-deflate-frame",
    }) |v| try testing.expectError(error.Rejected, deflate.verifyResponseWith(&.{v}, .{ .server = true, .client = true }));
    // No element at all: the server declined the extension.
    try testing.expectEqual(@as(?deflate.Params, null), try deflate.verifyResponseWith(&.{}, want_s));
}

// ── tests asked for by mutation survivors (websocket delta) ─────────────────

const rfc_m1 = [_]u8{ 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 }; // RFC 7692 §7.2.3.1 "Hello"
const rfc_m2 = [_]u8{ 0xf2, 0x00, 0x11, 0x00, 0x00 }; // §7.2.3.2: "Hello" again, by reference

test "Inflater / ContextCompressor: init needs no zeroed memory; the buffer needs the whole tail" {
    const gpa = testing.allocator;
    const i = try gpa.create(deflate.Inflater);
    defer gpa.destroy(i);
    @memset(std.mem.asBytes(i), 1); // `poisoned` reads as true unless init sets it
    i.init();
    var buf: [rfc_m1.len + deflate.inflate_tail.len]u8 = undefined;
    var out: [16]u8 = undefined;
    @memcpy(buf[0..rfc_m1.len], &rfc_m1);
    try testing.expectEqualStrings("Hello", try i.inflate(&buf, rfc_m1.len, &out));
    // One byte less room than the tail needs: BufferTooSmall, whatever the state.
    const j = try newInflater(gpa);
    defer gpa.destroy(j);
    var small: [rfc_m1.len + deflate.inflate_tail.len - 1]u8 = undefined;
    @memcpy(small[0..rfc_m1.len], &rfc_m1);
    try testing.expectError(error.BufferTooSmall, j.inflate(&small, rfc_m1.len, &out));

    const c = try gpa.create(deflate.ContextCompressor);
    defer gpa.destroy(c);
    @memset(std.mem.asBytes(c), 1); // `broken` reads as true unless init clears it
    c.init();
    var z_out: [deflate.compressBound(11)]u8 = undefined;
    const z = (try c.compressMessage("hello world", &z_out, 6)).?;
    const k = try newInflater(gpa);
    defer gpa.destroy(k);
    var zbuf: [deflate.compressBound(11) + deflate.inflate_tail.len]u8 = undefined;
    @memcpy(zbuf[0..z.len], z);
    try testing.expectEqualStrings("hello world", try k.inflate(&zbuf, z.len, &out));
}

test "Connection: a later enableDeflate / enableDeflateParams drops an earlier Inflater" {
    const gpa = testing.allocator;
    const inflater = try newInflater(gpa);
    defer gpa.destroy(inflater);
    const window = try gpa.create(deflate.Window);
    defer gpa.destroy(window);
    var wire: [64]u8 = undefined;
    for ([_]bool{ false, true }) |via_params| {
        var msg: [64]u8 = undefined;
        var cbuf: [64]u8 = undefined;
        var c: connection.Connection = .init(.client, &msg, 1 << 16);
        try c.enableDeflateParams(&cbuf, .{ .server_no_context_takeover = false }, null, inflater);
        if (via_params) try c.enableDeflateParams(&cbuf, .{}, window, null) else try c.enableDeflate(&cbuf, window);
        var w: std.Io.Writer = .fixed(&wire);
        try frame.writeFrame(&w, .{ .opcode = .binary, .payload = &rfc_m1, .compressed = true });
        const n1 = w.end;
        try frame.writeFrame(&w, .{ .opcode = .binary, .payload = &rfc_m2, .compressed = true });
        const r1 = try c.receive(wire[0..n1]);
        try testing.expectEqualStrings("Hello", r1.event.message.payload);
        // No takeover now: message 2 has no window to refer to (it did, in the inflater).
        try testing.expectError(error.InvalidCompressedData, c.receive(wire[n1..w.end]));
    }
}

test "Connection: a compressed message that exactly fills compressed_buf is accepted, one byte more is not" {
    // A non-final stored block (RFC 1951 §3.2.4: 00, LEN, NLEN, data) and the
    // 00 that opens the sync flush's empty block (RFC 7692 §7.2.1). 17 data
    // bytes make 23 payload bytes; with the 9-byte tail that is 32.
    var blk: [24]u8 = undefined;
    blk[0] = 0x00;
    blk[1] = 17;
    blk[2] = 0;
    blk[3] = ~@as(u8, 17);
    blk[4] = 0xff;
    @memset(blk[5..22], 'a');
    blk[22] = 0x00;
    var msg: [64]u8 = undefined;
    var cbuf: [32]u8 = undefined;
    var window: deflate.Window = undefined;
    var c: connection.Connection = .init(.client, &msg, 1 << 16);
    try c.enableDeflate(&cbuf, &window);
    var wire: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire);
    try frame.writeFrame(&w, .{ .opcode = .binary, .payload = blk[0..23], .compressed = true });
    const r = try c.receive(w.buffered());
    try testing.expectEqualSlices(u8, &(@as([17]u8, @splat('a'))), r.event.message.payload);
    // 18 data bytes: 24 + 9 = 33 > 32.
    blk[1] = 18;
    blk[3] = ~@as(u8, 18);
    blk[22] = 'a';
    blk[23] = 0x00;
    w = .fixed(&wire);
    try frame.writeFrame(&w, .{ .opcode = .binary, .payload = blk[0..24], .compressed = true });
    try testing.expectError(error.MessageTooLarge, c.receive(w.buffered()));
}

test "Connection: a message that fits compressed_buf but not its tail is lost, and poisons the Inflater" {
    const gpa = testing.allocator;
    const inflater = try newInflater(gpa);
    defer gpa.destroy(inflater);
    var msg: [64]u8 = undefined;
    var cbuf: [32]u8 = undefined; // room for 23 payload bytes + the 9-byte tail
    var c: connection.Connection = .init(.client, &msg, 1 << 16);
    try c.enableDeflateParams(&cbuf, .{ .server_no_context_takeover = false }, null, inflater);
    var wire: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire);
    // 25 bytes <= 32, but 25 + 9 > 32.
    try frame.writeFrame(&w, .{ .opcode = .binary, .payload = &(@as([25]u8, @splat(7))), .compressed = true });
    try testing.expectError(error.MessageTooLarge, c.receive(w.buffered()));
    try testing.expect(inflater.poisoned);
}

test "handshake: the takeover options reach negotiation, response, offer and verification" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " ++ key ++
        "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
    const head = try h1.RequestHead.parse(req);
    // RFC 7692 §7.1.1: a bare offer lets the server keep its context; granted or not is the server's choice.
    const d0 = (try handshake.acceptHandshake(head, .{ .permessage_deflate = true })).deflate.?;
    try testing.expect(d0.server_no_context_takeover and d0.client_no_context_takeover);
    const d1 = (try handshake.acceptHandshake(head, .{ .permessage_deflate = true, .deflate_takeover = .{ .server = true, .client = true } })).deflate.?;
    try testing.expect(!d1.server_no_context_takeover and !d1.client_no_context_takeover);
    const d2 = (try handshake.acceptHandshake(head, .{ .permessage_deflate = true, .deflate_takeover = .{ .server = true } })).deflate.?;
    try testing.expect(!d2.server_no_context_takeover and d2.client_no_context_takeover);

    // writeResponse names what was decided: nothing for "both keep", one parameter for one.
    var buf: [512]u8 = undefined;
    var o: std.Io.Writer = .fixed(&buf);
    try handshake.writeResponse(&o, .{ .accept_key = handshake.computeAcceptKey(key), .protocol = null, .deflate = both_keep });
    try testing.expect(std.mem.find(u8, o.buffered(), "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n") != null);
    o.end = 0;
    try handshake.writeResponse(&o, .{ .accept_key = handshake.computeAcceptKey(key), .protocol = null, .deflate = .{ .client_no_context_takeover = false } });
    try testing.expect(std.mem.find(u8, o.buffered(), "\r\nSec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover\r\n") != null);

    // respond (the http server's 101) says the same.
    const H = struct {
        fn handle(r: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
            const accept = try handshake.acceptHandshake(r.head, .{ .permessage_deflate = true, .deflate_takeover = .{ .server = true, .client = true } });
            try handshake.respond(rw, accept);
        }
    };
    var in: std.Io.Reader = .fixed(req);
    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var resp_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    _ = http.Server.serveStep(.{ .handler = H.handle, .server_name = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &body_buf,
        .response_body = &resp_buf,
        .chunk = &chunk_buf,
    }, 0);
    try testing.expect(std.mem.find(u8, out.buffered(), "Sec-WebSocket-Extensions: permessage-deflate\r\n") != null);
    try testing.expect(std.mem.find(u8, out.buffered(), "no_context_takeover") == null);

    // writeRequest offers what the client wants to keep: a direction it keeps does not name its parameter.
    var rb: [512]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&rb);
    try handshake.writeRequest(&rw, .{ .host = "h", .key = key, .permessage_deflate = true, .deflate_takeover = .{ .server = true, .client = true } });
    try testing.expect(std.mem.find(u8, rw.buffered(), "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n") != null);
    rw.end = 0;
    try handshake.writeRequest(&rw, .{ .host = "h", .key = key, .permessage_deflate = true, .deflate_takeover = .{ .client = true } });
    try testing.expect(std.mem.find(u8, rw.buffered(), "\r\nSec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover\r\n") != null);

    // verifyResponseWith: a bare response is accepted only by a client that offered to keep the server's context.
    const resp = try testing.allocator.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", .{handshake.computeAcceptKey(key)});
    defer testing.allocator.free(resp);
    const rhead = try h1.ResponseHead.parse(resp);
    try testing.expectError(error.UnexpectedExtension, handshake.verifyResponseWith(rhead, key, .{ .permessage_deflate = true }));
    const ok = (try handshake.verifyResponseWith(rhead, key, .{ .permessage_deflate = true, .deflate_takeover = .{ .server = true } })).deflate.?;
    try testing.expect(!ok.server_no_context_takeover and ok.client_no_context_takeover);
}

// ── fuzz (WEBSOCKET_FUZZ: takeover-roundtrip, takeover-hostile) ────────────

const frags_text = [_][]const u8{ "{\"id\":", "\"name\":\"", "alpha", "beta", "payload", " ", "true,", "null", "\xc3\xa9", "0123456789" };

/// One drawn message: repetitive (words from a small pool, so references
/// across messages happen), or random, of a drawn size class.
fn drawMessage(comptime S: type, src: *S, buf: []u8) []u8 {
    const n: usize = switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => 0,
        1 => src.valueRangeAtMost(u8, 1, 8),
        2 => src.valueRangeAtMost(u16, 9, 300),
        3 => src.valueRangeAtMost(u16, 300, 3000),
        4 => src.valueRangeAtMost(u16, 30000, 40000),
        else => src.valueRangeAtMost(u16, 0, 5000),
    };
    const n_cap = @min(n, buf.len);
    if (src.valueRangeAtMost(u8, 0, 4) == 0) {
        for (buf[0..n_cap]) |*b| b.* = src.value(u8);
    } else {
        var at: usize = 0;
        while (at < n_cap) {
            const w = frags_text[src.index(frags_text.len)];
            const k = @min(w.len, n_cap - at);
            @memcpy(buf[at..][0..k], w[0..k]);
            at += k;
        }
    }
    return buf[0..n_cap];
}

/// A sequence of drawn messages through one `ContextCompressor` into one
/// `Inflater`, some "sent plain" (not through either), some into a cap that
/// is too small. Oracle: every message that fits comes back byte for byte;
/// a cap too small is `MessageTooLarge` and poisons; after that every message
/// is refused.
fn roundtripHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const c = try gpa.create(deflate.ContextCompressor);
    defer gpa.destroy(c);
    c.init();
    const i = try gpa.create(deflate.Inflater);
    defer gpa.destroy(i);
    i.init();
    const plain = try gpa.alloc(u8, 40000);
    defer gpa.free(plain);
    const zbuf = try gpa.alloc(u8, deflate.compressBound(40000));
    defer gpa.free(zbuf);
    const buf = try gpa.alloc(u8, deflate.compressBound(40000) + deflate.inflate_tail.len);
    defer gpa.free(buf);
    const out = try gpa.alloc(u8, 40000 + 16);
    defer gpa.free(out);
    const count = src.valueRangeAtMost(u8, 1, 10);
    var poisoned = false;
    for (0..count) |_| {
        const p = drawMessage(S, src, plain);
        if (src.valueRangeAtMost(u8, 0, 5) == 0) {
            fz.mark(.takeover_plain_message);
            continue; // sent uncompressed: neither window sees it
        }
        const level: u4 = @intCast(src.valueRangeAtMost(u8, 1, 9));
        const z = (try c.compressMessage(p, zbuf, level)) orelse return error.BoundTooSmall;
        if (z.len + 8 > deflate.compressBound(p.len)) return error.BoundExceeded;
        @memcpy(buf[0..z.len], z);
        @memset(out, 0xAA);
        const short = src.valueRangeAtMost(u8, 0, 9) == 0 and p.len > 0;
        const cap = if (short) src.valueRangeAtMost(u16, 0, @intCast(p.len - 1)) else p.len + src.valueRangeAtMost(u8, 0, 16);
        if (poisoned) {
            if (i.inflate(buf, z.len, out[0..cap])) |_| return error.PoisonedInflaterAnswered else |err| if (err != error.InvalidCompressedData) return err;
            fz.mark(.takeover_poisoned_refused);
            continue;
        }
        const got = i.inflate(buf, z.len, out[0..cap]) catch |err| switch (err) {
            error.MessageTooLarge => {
                if (!short) return error.FitButRefused;
                if (!i.poisoned) return error.NotPoisoned;
                poisoned = true;
                fz.mark(.takeover_too_large);
                continue;
            },
            else => return err,
        };
        if (short) return error.OverCapAccepted;
        if (!std.mem.eql(u8, got, p)) return error.RoundTripMismatch;
        for (out[cap..]) |b| if (b != 0xAA) return error.WroteBeyondCap;
        fz.mark(.takeover_message_ok);
    }
}

/// A live context built from drawn messages, then hostile bytes: a flipped
/// copy of a valid next message, or random bytes. Oracle: no crash; never more
/// than the cap, nothing written past it; whenever it fails the Inflater is
/// poisoned and stays refusing; an unflipped message always works.
fn hostileHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const c = try gpa.create(deflate.ContextCompressor);
    defer gpa.destroy(c);
    c.init();
    const i = try gpa.create(deflate.Inflater);
    defer gpa.destroy(i);
    i.init();
    const plain = try gpa.alloc(u8, 6000);
    defer gpa.free(plain);
    const zbuf = try gpa.alloc(u8, deflate.compressBound(6000));
    defer gpa.free(zbuf);
    const buf = try gpa.alloc(u8, deflate.compressBound(6000) + deflate.inflate_tail.len);
    defer gpa.free(buf);
    const out = try gpa.alloc(u8, 6000 + 64);
    defer gpa.free(out);
    const history = src.valueRangeAtMost(u8, 0, 4);
    for (0..history) |_| {
        var p = drawMessage(S, src, plain);
        if (p.len > 6000) p = p[0..6000];
        const z = (try c.compressMessage(p, zbuf, 3)).?;
        @memcpy(buf[0..z.len], z);
        _ = try i.inflate(buf, z.len, out[0..6000]);
    }
    var p = drawMessage(S, src, plain);
    if (p.len > 6000) p = p[0..6000];
    var len: usize = undefined;
    var flips: u8 = 0;
    if (src.valueRangeAtMost(u8, 0, 3) == 0) {
        len = src.valueRangeAtMost(u16, 0, 300);
        for (buf[0..len]) |*b| b.* = src.value(u8);
        flips = 1;
    } else {
        const z = (try c.compressMessage(p, zbuf, 3)).?;
        len = z.len;
        @memcpy(buf[0..len], z);
        flips = src.valueRangeAtMost(u8, 0, 3);
        if (len == 0) flips = 0;
        for (0..flips) |_| buf[src.index(len)] ^= src.value(u8);
    }
    const cap = src.valueRangeAtMost(u16, 0, 6000);
    @memset(out, 0xAA);
    const got = i.inflate(buf, len, out[0..cap]) catch |err| switch (err) {
        error.MessageTooLarge, error.InvalidCompressedData => {
            fz.mark(.takeover_hostile_refused);
            if (flips == 0 and p.len <= cap) return error.ValidMessageRefused;
            if (!i.poisoned) return error.NotPoisoned;
            for (out[cap..]) |b| if (b != 0xAA) return error.WroteBeyondCap;
            if (i.inflate(buf, len, out[0..cap])) |_| return error.PoisonedInflaterAnswered else |e| if (e != error.InvalidCompressedData) return e;
            return;
        },
        error.BufferTooSmall => return error.ContractBroken,
    };
    fz.mark(.takeover_hostile_accepted);
    if (got.len > cap) return error.OverCap;
    for (out[cap..]) |b| if (b != 0xAA) return error.WroteBeyondCap;
    if (flips == 0 and !std.mem.eql(u8, got, p)) return error.RoundTripMismatch;
}

test "fuzz driver: WEBSOCKET_FUZZ (takeover-roundtrip)" {
    try fuzz_driver.run(roundtripHarness, .{ .prefix = "WEBSOCKET_FUZZ", .name = "takeover-roundtrip" });
}

test "fuzz driver: WEBSOCKET_FUZZ (takeover-hostile)" {
    try fuzz_driver.run(hostileHarness, .{ .prefix = "WEBSOCKET_FUZZ", .name = "takeover-hostile" });
}

test "fuzz harnesses: 200 seeds each in every test run, and the takeover paths get everywhere" {
    fz.resetReach();
    inline for (.{ roundtripHarness, hostileHarness }, .{ "takeover-roundtrip", "takeover-hostile" }) |h, name| {
        for (0..200) |sd| {
            var prng = std.Random.DefaultPrng.init(sd);
            var rng: fuzz_driver.Rng = .{ .r = prng.random() };
            h(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                std.debug.print("websocket {s} seed {d}: {t}\n", .{ name, sd, err });
                return err;
            };
        }
    }
    try fz.expectReached(&.{
        .takeover_plain_message,    .takeover_message_ok,      .takeover_too_large,
        .takeover_poisoned_refused, .takeover_hostile_refused, .takeover_hostile_accepted,
    });
}

// ── our output, read by a foreign decoder (tools/takeover_oracle.py verify) ──

test "dump: WEBSOCKET_DUMP_TAKEOVER=<dir> writes what our Conn sends, for `takeover_oracle.py verify`" {
    const dir = std.testing.environ.getPosix("WEBSOCKET_DUMP_TAKEOVER") orelse return error.SkipZigTest;
    for ([_]frame.Role{ .client, .server }) |role| {
        const wire = try roundTrip(role, 0, 6);
        defer testing.allocator.free(wire);
        var name_buf: [512]u8 = undefined;
        // Read by the other role: our client's frames go to python's server.
        const name = try std.fmt.bufPrint(&name_buf, "{s}/ours-from-{t}.bin", .{ dir, role });
        try std.Io.Dir.cwd().writeFile(testing.io, .{ .sub_path = name, .data = wire });
    }
}
