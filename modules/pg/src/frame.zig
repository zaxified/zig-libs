// SPDX-License-Identifier: MIT

//! Message framing of the PostgreSQL frontend/backend protocol (versions 3.0
//! and 3.2). Every message after the startup packet is a one-byte tag followed
//! by an Int32 length that counts the length field itself and the payload, but
//! not the tag. This file finds message boundaries and nothing else: it does
//! not interpret payloads, and it never needs a payload to judge a header.

const std = @import("std");

/// Bytes of the tag plus the length field.
pub const header_len = 5;

/// The largest payload the length field can describe. The field is a signed
/// Int32 that includes its own four bytes.
pub const max_payload_len: u32 = std.math.maxInt(i32) - 4;

pub const Error = error{
    /// The length field is below 4 (it must count itself) or outside the
    /// Int32 range.
    BadLength,
    /// The payload is longer than the caller's limit (or, when encoding, than
    /// the length field can describe).
    TooLarge,
};

pub const Header = struct {
    tag: u8,
    /// Payload length, excluding the length field.
    payload_len: u32,
};

/// Reads the header at the start of a message.
pub fn parseHeader(bytes: *const [header_len]u8) Error!Header {
    const raw = std.mem.readInt(u32, bytes[1..header_len], .big);
    if (raw < 4 or raw > std.math.maxInt(i32)) return error.BadLength;
    return .{ .tag = bytes[0], .payload_len = raw - 4 };
}

/// Writes the header for a message of `payload_len` payload bytes.
pub fn encodeHeader(tag: u8, payload_len: usize) Error![header_len]u8 {
    if (payload_len > max_payload_len) return error.TooLarge;
    var out: [header_len]u8 = undefined;
    out[0] = tag;
    std.mem.writeInt(u32, out[1..header_len], @intCast(payload_len + 4), .big);
    return out;
}

pub const Message = struct {
    tag: u8,
    payload: []const u8,
};

pub const Next = union(enum) {
    /// `buf` holds no complete message yet: `next` needs at least this many
    /// bytes in total before it can say more.
    need: usize,
    /// The first complete message, and how many bytes of `buf` it took.
    message: struct { msg: Message, consumed: usize },
};

/// Splits the first message off `buf`. `max_payload` is the caller's limit
/// (the protocol's own is `max_payload_len`). A header announcing more is
/// refused as soon as the header has arrived, before any of the payload.
pub fn next(buf: []const u8, max_payload: u32) Error!Next {
    if (buf.len < header_len) return .{ .need = header_len };
    const h = try parseHeader(buf[0..header_len]);
    if (h.payload_len > max_payload) return error.TooLarge;
    const total = header_len + @as(usize, h.payload_len);
    if (buf.len < total) return .{ .need = total };
    return .{ .message = .{
        .msg = .{ .tag = h.tag, .payload = buf[header_len..total] },
        .consumed = total,
    } };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn expectMessage(n: Next, tag: u8, payload: []const u8, consumed: usize) !void {
    switch (n) {
        .need => |want| {
            std.debug.print("expected a message, got need={d}\n", .{want});
            return error.TestExpectedMessage;
        },
        .message => |m| {
            try testing.expectEqual(tag, m.msg.tag);
            try testing.expectEqualSlices(u8, payload, m.msg.payload);
            try testing.expectEqual(consumed, m.consumed);
        },
    }
}

test "a message is split off with its tag and payload, the rest left alone" {
    // ReadyForQuery 'Z', length 5, status 'I', then the first byte of the next message.
    const buf = [_]u8{ 'Z', 0, 0, 0, 5, 'I', 'T' };
    try expectMessage(try next(&buf, max_payload_len), 'Z', "I", 6);
}

test "a length of exactly 4 is a complete message with an empty payload" {
    // ParseComplete '1' carries no payload.
    const buf = [_]u8{ '1', 0, 0, 0, 4 };
    try expectMessage(try next(&buf, 0), '1', "", 5);
}

test "a partial header asks for the header, a partial payload for the whole message" {
    const header_only = [_]u8{ 'D', 0, 0 };
    try testing.expectEqual(Next{ .need = 5 }, try next(&header_only, max_payload_len));
    // Length 10 = payload 6; 8 of the 11 bytes present.
    const partial = [_]u8{ 'D', 0, 0, 0, 10, 1, 2, 3 };
    try testing.expectEqual(Next{ .need = 11 }, try next(&partial, max_payload_len));
    try testing.expectEqual(Next{ .need = 5 }, try next(&.{}, max_payload_len));
}

test "a length field below 4 or above the Int32 range is refused" {
    for ([_]u32{ 0, 1, 2, 3, 0x8000_0000, 0xffff_ffff }) |raw| {
        var buf = [_]u8{ 'E', 0, 0, 0, 0 };
        std.mem.writeInt(u32, buf[1..5], raw, .big);
        try testing.expectError(error.BadLength, next(&buf, max_payload_len));
        try testing.expectError(error.BadLength, parseHeader(&buf));
    }
    // The largest valid field: maxInt(i32) itself.
    const top = [_]u8{ 'D', 0x7f, 0xff, 0xff, 0xff };
    try testing.expectEqual(Header{ .tag = 'D', .payload_len = max_payload_len }, try parseHeader(&top));
}

test "a payload over the caller's limit is refused from the header alone" {
    // Payload 100 announced, only the header present.
    const buf = [_]u8{ 'D', 0, 0, 0, 104 };
    try testing.expectError(error.TooLarge, next(&buf, 99));
    // At exactly the limit the header is accepted and the payload awaited.
    try testing.expectEqual(Next{ .need = 105 }, try next(&buf, 100));
}

test "encodeHeader round-trips through parseHeader and refuses what the field cannot hold" {
    for ([_]usize{ 0, 1, 255, 256, 65_536, max_payload_len }) |len| {
        const h = try encodeHeader('Q', len);
        try testing.expectEqual(Header{ .tag = 'Q', .payload_len = @intCast(len) }, try parseHeader(&h));
    }
    try testing.expectEqualSlices(u8, &.{ 'Q', 0, 0, 0, 4 }, &(try encodeHeader('Q', 0)));
    try testing.expectError(error.TooLarge, encodeHeader('Q', @as(usize, max_payload_len) + 1));
}

test "a stream cut at every byte position yields the same messages in order" {
    var prng = std.Random.DefaultPrng.init(0x7067_6672_616d_65);
    const rand = prng.random();
    var stream: [2048]u8 = undefined;
    var tags: [64]u8 = undefined;
    var lens: [64]usize = undefined;
    var n: usize = 0;
    var w: usize = 0;
    while (n < tags.len) : (n += 1) {
        const len = rand.uintLessThan(usize, 24);
        if (w + header_len + len > stream.len) break;
        tags[n] = rand.int(u8);
        lens[n] = len;
        const h = try encodeHeader(tags[n], len);
        @memcpy(stream[w..][0..header_len], &h);
        rand.bytes(stream[w + header_len ..][0..len]);
        w += header_len + len;
    }
    // For every prefix length, decode what is complete and check it matches.
    var cut: usize = 0;
    while (cut <= w) : (cut += 1) {
        var pos: usize = 0;
        var i: usize = 0;
        while (true) {
            switch (try next(stream[pos..cut], max_payload_len)) {
                .need => |want| {
                    try testing.expect(pos + want > cut);
                    break;
                },
                .message => |m| {
                    try testing.expectEqual(tags[i], m.msg.tag);
                    try testing.expectEqual(lens[i], m.msg.payload.len);
                    pos += m.consumed;
                    i += 1;
                },
            }
        }
        // Everything wholly inside the prefix was found.
        var expect_done: usize = 0;
        var end: usize = 0;
        while (expect_done < n and end + header_len + lens[expect_done] <= cut) : (expect_done += 1) {
            end += header_len + lens[expect_done];
        }
        try testing.expectEqual(expect_done, i);
    }
}
