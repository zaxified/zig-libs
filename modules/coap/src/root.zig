// SPDX-License-Identifier: MIT

//! coap — CoAP (RFC 7252) message codec: the binary wire format for the
//! Constrained Application Protocol, the REST-over-UDP protocol of
//! constrained/IoT devices. This is the message layer (C1): parse and
//! serialize a CoAP message — header, token, delta-encoded options and
//! payload. The typed option registry (Uri-Path/Content-Format/…), the
//! CON/ACK reliability layer, and the client/server sit on top (later parts).
//!
//! Zero-allocation and transport-agnostic: `parse` fills a caller-provided
//! option array from a datagram; `serialize` writes a message into a caller
//! buffer. Wire it to any UDP/DTLS transport.
//!
//! ## Message format (RFC 7252 §3)
//!
//! ```
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |Ver| T |  TKL  |      Code     |          Message ID           |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |   Token (0..8 bytes) ...
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |   Options (delta-encoded TLV) ...
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |1 1 1 1 1 1 1 1|   Payload (if any) ...   (0xFF marker, then bytes)
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```
//!
//! Ver = 1. T = message type. TKL = token length (0..8; 9..15 is a format
//! error). Code = 3-bit class · 5-bit detail (e.g. 0.01 GET, 2.05 Content,
//! 4.04 Not Found). Message ID is big-endian.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "CoAP (RFC 7252) — full client **and** server stack: message codec, options (URI↔options), reliability (CON retransmission + dedup), correlated client/server. Zero-alloc",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure codec over a caller-provided datagram
    .role = .util,
    .concurrency = .reentrant, // no shared state; slices borrow the caller's buffers
    .model_after = "RFC 7252 (CoAP) message format §3 — delta-encoded options",
    .deps = .{},
};

/// The typed option layer (C2): the RFC 7252 §5.10 option registry + class
/// bits, the CoAP uint value format, typed accessors (Content-Format / Accept /
/// Max-Age / Uri-Path / Uri-Query), and the §6 URI ↔ options mapping.
pub const options = @import("options.zig");

/// The message/reliability layer (C3): Confirmable retransmission with
/// exponential backoff (§4.2), message-ID deduplication (§4.5), and the
/// empty-ACK / Reset helpers — transport- and clock-agnostic.
pub const reliability = @import("reliability.zig");

/// The client layer (C4): request building (URI → options → datagram) + reply
/// correlation (`Client`, `Exchange`, `Match`).
pub const client = @import("client.zig");

/// The server layer (C5): request dispatch (`isRequest`) + response building
/// (`piggyback` / `ackOnly` / `Server.separate`).
pub const server = @import("server.zig");

/// The block-wise transfer extension (C6, RFC 7959): the Block1/Block2 option
/// value codec (`Block`), the payload `split` helper, and the caller-storage
/// `Assembler` that reassembles arriving blocks.
pub const block = @import("block.zig");

/// The Observe extension (C7, RFC 7641): the subscription `Registry` over caller
/// storage, the monotonic 24-bit `Sequence` generator, and the RFC 1982
/// "lollipop" freshness test (`isNewer`).
pub const observe = @import("observe.zig");

/// CoRE link-format (RFC 6690): `Writer` (builder), `Parser` (iterator) and the
/// §4.1 query `Filter` used by `/.well-known/core` discovery.
pub const linkformat = @import("linkformat.zig");

/// A resource registry and request dispatcher with `/.well-known/core`
/// discovery over `linkformat`.
pub const resource = @import("resource.zig");

/// CoAP over reliable transports (RFC 8323): the stream framing and the
/// signaling messages and connection state machine (CSM, Ping/Pong, Release,
/// Abort).
pub const tcp = @import("tcp.zig");

/// RFC 9175 server state: the Echo freshness challenge (`EchoVerifier`,
/// `challenge`) and block-wise request-body tracking by Request-Tag
/// (`RequestTagTracker`).
pub const echo = @import("echo.zig");

/// Multicast rules of RFC 7252 §8 (Non-confirmable requests, Leisure and the
/// random answer delay, error suppression).
pub const multicast = @import("multicast.zig");

const external_goldens = @import("external_goldens.zig");

// Flat convenience re-exports of the extensions' primary types.
pub const Block = block.Block;
pub const BlockAssembler = block.Assembler;
pub const ObserveRegistry = observe.Registry;
pub const ObserveSequence = observe.Sequence;

// Pull the submodules' tests into this module's test binary. A `pub const
// @import(...)` re-export does NOT drag in the imported file's `test` blocks —
// they run only when referenced from a `test` here (or via refAllDecls).
test {
    _ = options;
    _ = reliability;
    _ = client;
    _ = server;
    _ = block;
    _ = observe;
    _ = linkformat;
    _ = resource;
    _ = tcp;
    _ = echo;
    _ = multicast;
    _ = external_goldens;
}

/// CoAP version in the 2-bit Ver field (always 1 for RFC 7252).
pub const version = 1;

/// Maximum token length (TKL 0..8; 9..15 are reserved → format error).
pub const max_token_len = 8;

/// Message type (the 2-bit T field, RFC 7252 §3).
pub const Type = enum(u2) {
    /// Confirmable — retransmitted until ACKed.
    confirmable = 0,
    /// Non-confirmable — fire-and-forget.
    non_confirmable = 1,
    /// Acknowledgement of a Confirmable message.
    ack = 2,
    /// Reset — the recipient could not process the message (or is not
    /// interested, for a NON).
    reset = 3,
};

/// Request/response code: 3-bit class (`c`) · 5-bit detail (`dd`), written as
/// `c.dd`. Non-exhaustive — only the common codes are named; build any other
/// with `init`. `0.00` is the Empty message.
pub const Code = enum(u8) {
    empty = 0,

    // 0.xx — request methods (RFC 7252 §12.1.1).
    get = (0 << 5) | 1,
    post = (0 << 5) | 2,
    put = (0 << 5) | 3,
    delete = (0 << 5) | 4,
    /// 0.05 FETCH (RFC 8132 §2): a GET that carries a request body (a selector).
    fetch = (0 << 5) | 5,
    /// 0.06 PATCH (RFC 8132 §3): apply a patch document to the resource.
    patch = (0 << 5) | 6,
    /// 0.07 iPATCH (RFC 8132 §3): the idempotent PATCH.
    ipatch = (0 << 5) | 7,

    // 2.xx — success (RFC 7252 §12.1.2).
    created = (2 << 5) | 1,
    deleted = (2 << 5) | 2,
    valid = (2 << 5) | 3,
    changed = (2 << 5) | 4,
    content = (2 << 5) | 5,
    /// 2.31 Continue — a block of a Block1 request body was accepted; send the
    /// next block (RFC 7959 §2.9.1).
    @"continue" = (2 << 5) | 31,

    // 4.xx — client error.
    bad_request = (4 << 5) | 0,
    /// 4.01 Unauthorized — also the response that carries an Echo challenge
    /// (RFC 9175 §2.4).
    unauthorized = (4 << 5) | 1,
    bad_option = (4 << 5) | 2,
    forbidden = (4 << 5) | 3,
    not_found = (4 << 5) | 4,
    method_not_allowed = (4 << 5) | 5,
    not_acceptable = (4 << 5) | 6,
    /// 4.08 Request Entity Incomplete — the block-wise request body arrived out
    /// of order or a block was missing (RFC 7959 §2.9.2).
    request_entity_incomplete = (4 << 5) | 8,
    /// 4.09 Conflict (RFC 8132 §3.4): the patch cannot be applied to the
    /// resource's current state.
    conflict = (4 << 5) | 9,
    /// 4.12 Precondition Failed (RFC 7252 §5.9.2.10).
    precondition_failed = (4 << 5) | 12,
    request_entity_too_large = (4 << 5) | 13,
    unsupported_content_format = (4 << 5) | 15,
    /// 4.22 Unprocessable Entity (RFC 8132 §3.4): a well-formed but semantically
    /// invalid patch.
    unprocessable_entity = (4 << 5) | 22,

    // 5.xx — server error.
    internal_server_error = (5 << 5) | 0,
    not_implemented = (5 << 5) | 1,
    bad_gateway = (5 << 5) | 2,
    service_unavailable = (5 << 5) | 3,
    gateway_timeout = (5 << 5) | 4,
    proxying_not_supported = (5 << 5) | 5,

    _,

    /// The 3-bit class (0, 2, 4, 5).
    pub fn class(c: Code) u3 {
        return @intCast(@backingInt(c) >> 5);
    }

    /// The 5-bit detail (0..31).
    pub fn detail(c: Code) u5 {
        return @intCast(@backingInt(c) & 0x1f);
    }

    /// Build a code from class + detail (e.g. `Code.init(2, 5)` == `.content`).
    pub fn init(cls: u3, det: u5) Code {
        return @fromBackingInt(@intCast((@as(u8, cls) << 5) | det));
    }

    /// True for the methods that can carry a request body that selects or
    /// modifies the target (POST, PUT, FETCH, PATCH, iPATCH).
    pub fn hasRequestBody(c: Code) bool {
        return switch (c) {
            .post, .put, .fetch, .patch, .ipatch => true,
            else => false,
        };
    }

    /// A request code (class 0, and not the Empty message).
    pub fn isRequest(c: Code) bool {
        return c.class() == 0 and c != .empty;
    }
};

/// One CoAP option as a number + raw value. The value borrows the source
/// datagram (on `parse`) or the caller's memory (on `serialize`). The typed
/// meaning of `number` (Uri-Path = 11, Content-Format = 12, …) is the next
/// part's registry; the codec is value-agnostic.
pub const Option = struct {
    number: u16,
    value: []const u8,
};

/// A decoded CoAP message. All slices borrow the parsed datagram (for `parse`)
/// — copy anything you keep past the buffer's life.
pub const Message = struct {
    type: Type,
    code: Code,
    message_id: u16,
    /// 0..8 bytes.
    token: []const u8 = &.{},
    /// Options in ascending `number` order (guaranteed by `parse`; **required**
    /// by `serialize` — the delta encoding cannot represent an out-of-order
    /// option). Repeated numbers are allowed and kept in order.
    options: []const Option = &.{},
    /// Empty when the message carries no payload.
    payload: []const u8 = &.{},
};

pub const ParseError = error{
    /// Fewer than the 4 header bytes.
    TooShort,
    /// Version field is not 1.
    BadVersion,
    /// Token length 9..15 (reserved).
    BadTokenLength,
    /// A malformed option (reserved nibble 15, or a truncated header/value).
    BadOption,
    /// More options than `options_buf` can hold.
    TooManyOptions,
    /// A 0xFF payload marker with no payload bytes after it (RFC 7252 §3).
    EmptyPayload,
    /// The datagram ended mid-field.
    Truncated,
};

pub const SerializeError = error{
    /// `out` is smaller than the encoded message.
    BufferTooSmall,
    /// `token` longer than 8 bytes.
    BadTokenLength,
    /// `options` are not in ascending `number` order.
    OptionsNotSorted,
};

/// Parse a CoAP datagram. Options are written into `options_buf` (borrowing
/// their values from `bytes`); the returned `Message.options` is the filled
/// prefix. No allocation; everything borrows `bytes`.
pub fn parse(bytes: []const u8, options_buf: []Option) ParseError!Message {
    return parseImpl(bytes, options_buf, false);
}

/// Largest token an RFC 8974 extended-token-length message can carry:
/// 269 + 65535 octets.
pub const max_extended_token_len = 269 + 65535;

/// Like `parse`, but also accepts the RFC 8974 §2.1 extended token length:
/// TKL 13 (one extension octet, length = 13 + octet) and TKL 14 (two octets
/// big-endian, length = 269 + value) after the Message ID; TKL 15 stays a
/// format error. Use it only towards a peer known to support RFC 8974 (on UDP
/// that is found by trial and error, §2.2.2); a plain `parse` keeps rejecting
/// TKL 9..15 as RFC 7252 §3 requires.
pub fn parseExtended(bytes: []const u8, options_buf: []Option) ParseError!Message {
    return parseImpl(bytes, options_buf, true);
}

fn parseImpl(bytes: []const u8, options_buf: []Option, comptime extended: bool) ParseError!Message {
    if (bytes.len < 4) return error.TooShort;
    const b0 = bytes[0];
    if (b0 >> 6 != version) return error.BadVersion;
    const typ: Type = @fromBackingInt(@intCast(@as(u2, @truncate(b0 >> 4))));
    const tkl: u4 = @truncate(b0);
    const code: Code = @fromBackingInt(@intCast(bytes[1]));
    const message_id = std.mem.readInt(u16, bytes[2..4], .big);

    var pos: usize = 4;
    var token_len: usize = tkl;
    if (tkl > max_token_len) {
        if (!extended or tkl == 15) return error.BadTokenLength;
        if (tkl == 13) {
            if (bytes.len < pos + 1) return error.Truncated;
            token_len = @as(usize, bytes[pos]) + 13;
            pos += 1;
        } else {
            if (bytes.len < pos + 2) return error.Truncated;
            token_len = @as(usize, std.mem.readInt(u16, bytes[pos..][0..2], .big)) + 269;
            pos += 2;
        }
    }
    if (bytes.len - pos < token_len) return error.Truncated;
    const token = bytes[pos .. pos + token_len];
    pos += token_len;

    const body = try parseBody(bytes[pos..], options_buf);
    return .{
        .type = typ,
        .code = code,
        .message_id = message_id,
        .token = token,
        .options = body.options,
        .payload = body.payload,
    };
}

/// The options and payload of a message: everything after the token. The
/// codec shared by every framing (this file's UDP one, `tcp.zig`'s): delta
/// encoded options in ascending number order, then an optional 0xFF marker and
/// the payload, which runs to the end of `bytes`.
pub const Body = struct { options: []const Option, payload: []const u8 };

pub fn parseBody(bytes: []const u8, options_buf: []Option) ParseError!Body {
    var pos: usize = 0;
    var n_opts: usize = 0;
    var number: u32 = 0;
    var payload: []const u8 = &.{};
    while (pos < bytes.len) {
        const b = bytes[pos];
        pos += 1;
        if (b == 0xff) {
            if (pos == bytes.len) return error.EmptyPayload;
            payload = bytes[pos..];
            break;
        }
        const delta = try decodeExtended(@truncate(b >> 4), bytes, &pos);
        const len = try decodeExtended(@truncate(b), bytes, &pos);
        number += delta;
        if (number > std.math.maxInt(u16)) return error.BadOption;
        if (bytes.len - pos < len) return error.Truncated;
        if (n_opts == options_buf.len) return error.TooManyOptions;
        options_buf[n_opts] = .{ .number = @intCast(number), .value = bytes[pos .. pos + len] };
        n_opts += 1;
        pos += len;
    }
    return .{ .options = options_buf[0..n_opts], .payload = payload };
}

/// Resolve one option nibble (delta or length) to its value, consuming any
/// extended bytes at `pos` (RFC 7252 §3.1): 0..12 → the nibble; 13 → 1 ext
/// byte + 13; 14 → 2 ext bytes (big-endian) + 269; 15 → reserved.
fn decodeExtended(nibble: u4, bytes: []const u8, pos: *usize) ParseError!u32 {
    switch (nibble) {
        0...12 => return nibble,
        13 => {
            if (pos.* >= bytes.len) return error.Truncated;
            const ext = bytes[pos.*];
            pos.* += 1;
            return @as(u32, ext) + 13;
        },
        14 => {
            if (bytes.len - pos.* < 2) return error.Truncated;
            const ext = std.mem.readInt(u16, bytes[pos.*..][0..2], .big);
            pos.* += 2;
            return @as(u32, ext) + 269;
        },
        15 => return error.BadOption,
    }
}

/// Number of extended bytes the nibble encoding of `value` needs:
/// 0 for ≤ 12, 1 for 13..268, 2 otherwise. Shared by parse/serialize/
/// encodedLen so the three always agree.
fn extBytesFor(value: usize) usize {
    if (value <= 12) return 0;
    if (value <= 268) return 1;
    return 2;
}

/// The nibble for `value` under the extension rule (0..12, 13, or 14).
fn nibbleFor(value: u32) u4 {
    if (value <= 12) return @intCast(value);
    if (value <= 268) return 13;
    return 14;
}

/// Write the extended bytes for `value` (none, 1, or 2 big-endian) at `pos`.
fn writeExtended(value: u32, out: []u8, pos: *usize) SerializeError!void {
    switch (extBytesFor(value)) {
        0 => {},
        1 => {
            if (pos.* >= out.len) return error.BufferTooSmall;
            out[pos.*] = @intCast(value - 13);
            pos.* += 1;
        },
        else => {
            if (out.len - pos.* < 2) return error.BufferTooSmall;
            std.mem.writeInt(u16, out[pos.*..][0..2], @intCast(value - 269), .big);
            pos.* += 2;
        },
    }
}

/// Serialize `msg` into `out`; returns the number of bytes written. `out`
/// should be at least `encodedLen(msg)` bytes. Options must be sorted ascending
/// by `number`.
pub fn serialize(msg: Message, out: []u8) SerializeError!usize {
    return serializeImpl(msg, out, false);
}

/// Like `serialize`, but a token longer than 8 octets is written with the
/// RFC 8974 §2.1 extended token length (see `parseExtended`). Lengths 9..12
/// have no encoding (TKL 13 starts at 13) and are `BadTokenLength`, as are
/// tokens over `max_extended_token_len`.
pub fn serializeExtended(msg: Message, out: []u8) SerializeError!usize {
    return serializeImpl(msg, out, true);
}

/// `encodedLen` for `serializeExtended` (0 for a token no encoding exists for).
pub fn encodedLenExtended(msg: Message) usize {
    const t = msg.token.len;
    const ext: usize = if (t <= max_token_len) 0 else if (t <= 268) 1 else 2;
    return encodedLen(msg) + ext;
}

fn serializeImpl(msg: Message, out: []u8, comptime extended: bool) SerializeError!usize {
    const tlen = msg.token.len;
    var nibble: u8 = @intCast(@min(tlen, max_token_len));
    var ext_len: usize = 0;
    if (tlen > max_token_len) {
        if (!extended or tlen < 13 or tlen > max_extended_token_len) return error.BadTokenLength;
        if (tlen <= 268) {
            nibble = 13;
            ext_len = 1;
        } else {
            nibble = 14;
            ext_len = 2;
        }
    }
    if (out.len < 4 + ext_len + tlen) return error.BufferTooSmall;
    out[0] = (@as(u8, version) << 6) | (@as(u8, @backingInt(msg.type)) << 4) | nibble;
    out[1] = @backingInt(msg.code);
    std.mem.writeInt(u16, out[2..4], msg.message_id, .big);
    var pos: usize = 4;
    if (ext_len == 1) out[pos] = @intCast(tlen - 13);
    if (ext_len == 2) std.mem.writeInt(u16, out[pos..][0..2], @intCast(tlen - 269), .big);
    pos += ext_len;
    @memcpy(out[pos..][0..tlen], msg.token);
    pos += tlen;

    return serializeBody(msg.options, msg.payload, out, pos);
}

/// Writes `options` (ascending by number) and `payload` into `out` from `start`
/// on and returns the end position; the counterpart of `parseBody`.
pub fn serializeBody(opts: []const Option, payload: []const u8, out: []u8, start: usize) SerializeError!usize {
    var pos = start;
    var last_number: u16 = 0;
    for (opts) |opt| {
        if (opt.number < last_number) return error.OptionsNotSorted;
        const delta: u32 = opt.number - last_number;
        last_number = opt.number;
        const len: u32 = @intCast(opt.value.len);
        if (pos >= out.len) return error.BufferTooSmall;
        out[pos] = (@as(u8, nibbleFor(delta)) << 4) | nibbleFor(len);
        pos += 1;
        try writeExtended(delta, out, &pos);
        try writeExtended(len, out, &pos);
        if (out.len - pos < opt.value.len) return error.BufferTooSmall;
        @memcpy(out[pos..][0..opt.value.len], opt.value);
        pos += opt.value.len;
    }
    if (payload.len != 0) {
        if (out.len - pos < 1 + payload.len) return error.BufferTooSmall;
        out[pos] = 0xff;
        pos += 1;
        @memcpy(out[pos..][0..payload.len], payload);
        pos += payload.len;
    }
    return pos;
}

/// The serialized length of `options` and `payload` (what `serializeBody`
/// writes).
pub fn bodyLen(opts: []const Option, payload: []const u8) usize {
    var total: usize = 0;
    var last_number: u16 = 0;
    for (opts) |opt| {
        const delta = opt.number -| last_number;
        last_number = opt.number;
        total += 1 + extBytesFor(delta) + extBytesFor(opt.value.len) + opt.value.len;
    }
    if (payload.len != 0) total += 1 + payload.len;
    return total;
}

/// The exact serialized length of `msg` in bytes (header + token + options +
/// optional payload marker + payload). Handy for sizing the `serialize` buffer.
pub fn encodedLen(msg: Message) usize {
    return 4 + msg.token.len + bodyLen(msg.options, msg.payload);
}

// ── tests ──

const testing = std.testing;

fn expectMessageEqual(expected: Message, actual: Message) !void {
    try testing.expectEqual(expected.type, actual.type);
    try testing.expectEqual(expected.code, actual.code);
    try testing.expectEqual(expected.message_id, actual.message_id);
    try testing.expectEqualSlices(u8, expected.token, actual.token);
    try testing.expectEqual(expected.options.len, actual.options.len);
    for (expected.options, actual.options) |e, a| {
        try testing.expectEqual(e.number, a.number);
        try testing.expectEqualSlices(u8, e.value, a.value);
    }
    try testing.expectEqualSlices(u8, expected.payload, actual.payload);
}

/// serialize → parse → compare with the original; also checks encodedLen.
fn expectRoundTrip(msg: Message) !void {
    var out: [512]u8 = undefined;
    const n = try serialize(msg, &out);
    try testing.expectEqual(encodedLen(msg), n);
    var opts: [16]Option = undefined;
    const back = try parse(out[0..n], &opts);
    try expectMessageEqual(msg, back);
}

test "hand-built datagram: CON GET, token, repeated Uri-Path, no payload" {
    // Ver=1 T=CON TKL=2 | GET | mid 0x3039 | token | 11:"temp" | delta 0:"temp"
    const wire = [_]u8{
        0x42, 0x01, 0x30, 0x39, // header
        0xab, 0xcd, // token
        0xb4, 't', 'e', 'm', 'p', // option 11, len 4
        0x04, 't', 'e', 'm', 'p', // option 11 again (delta 0)
    };
    var opts: [4]Option = undefined;
    const msg = try parse(&wire, &opts);
    try testing.expectEqual(Type.confirmable, msg.type);
    try testing.expectEqual(Code.get, msg.code);
    try testing.expectEqual(@as(u16, 0x3039), msg.message_id);
    try testing.expectEqualSlices(u8, &.{ 0xab, 0xcd }, msg.token);
    try testing.expectEqual(@as(usize, 2), msg.options.len);
    try testing.expectEqual(@as(u16, 11), msg.options[0].number);
    try testing.expectEqualSlices(u8, "temp", msg.options[0].value);
    try testing.expectEqual(@as(u16, 11), msg.options[1].number);
    try testing.expectEqualSlices(u8, "temp", msg.options[1].value);
    try testing.expectEqual(@as(usize, 0), msg.payload.len);

    // Serializing the parsed message reproduces the exact wire bytes.
    var out: [64]u8 = undefined;
    const n = try serialize(msg, &out);
    try testing.expectEqualSlices(u8, &wire, out[0..n]);
    try testing.expectEqual(wire.len, encodedLen(msg));
}

test "extended nibble forms round-trip across the 13 and 269 boundaries" {
    const long20 = "abcdefghijklmnopqrst"; // length 20 → length nibble 13
    const long300 = strRepeat("x", 300); // length 300 → length nibble 14
    try expectRoundTrip(.{
        .type = .non_confirmable,
        .code = .content,
        .message_id = 7,
        .options = &.{
            .{ .number = 12, .value = "a" }, // delta 12 → plain nibble
            .{ .number = 25, .value = long20 }, // delta 13 → nibble 13, ext 0
            .{ .number = 293, .value = "b" }, // delta 268 → nibble 13, ext 255
            .{ .number = 562, .value = long300 }, // delta 269 → nibble 14, ext 0
        },
    });
    // Option number 300 straight from zero → delta nibble 14.
    const one = [_]Option{.{ .number = 300, .value = "v" }};
    const msg: Message = .{ .type = .ack, .code = .changed, .message_id = 1, .options = &one };
    var out: [16]u8 = undefined;
    const n = try serialize(msg, &out);
    try testing.expectEqual(@as(u8, 0xe1), out[4]); // delta nibble 14, len 1
    try testing.expectEqual(@as(u8, 0x00), out[5]); // ext = 300 - 269 = 31
    try testing.expectEqual(@as(u8, 0x1f), out[6]);
    try testing.expectEqual(encodedLen(msg), n);
    try expectRoundTrip(msg);
}

test "payload: marker parses, serialize re-emits it, lone 0xFF errors" {
    const wire = [_]u8{ 0x40, 0x45, 0x00, 0x01, 0xff, 'h', 'i' };
    var opts: [1]Option = undefined;
    const msg = try parse(&wire, &opts);
    try testing.expectEqualSlices(u8, "hi", msg.payload);

    var out: [16]u8 = undefined;
    const n = try serialize(msg, &out);
    try testing.expectEqualSlices(u8, &wire, out[0..n]);

    try expectRoundTrip(.{
        .type = .confirmable,
        .code = .post,
        .message_id = 0xffff,
        .token = &.{ 1, 2, 3, 4, 5, 6, 7, 8 },
        .options = &.{.{ .number = 11, .value = "p" }},
        .payload = "body",
    });

    const lone_marker = [_]u8{ 0x40, 0x45, 0x00, 0x01, 0xff };
    try testing.expectError(error.EmptyPayload, parse(&lone_marker, &opts));
}

test "TEETH: the accumulated option number cannot escape u16" {
    // `number` accumulates deltas in a wide integer and is then `@intCast` to
    // u16 — silent truncation in ReleaseFast if the guard above it goes. Nothing
    // in the suite drove the accumulator past 65535, so the guard SPEC.md lists
    // under "typed errors, never panics" was never once exercised. Ten bytes are
    // enough: two chained nibble-14 delta extensions of 65024+269 each, which
    // lands on 130586.
    const wire = [_]u8{
        0x40, 0x01, 0x00, 0x01, // ver 1, CON, TKL 0, GET, mid 1
        0xE0, 0xFE, 0x00, // delta nibble 14, ext 0xFE00 → +65293
        0xE0, 0xFE, 0x00, // again → 130586, past u16
    };
    var opts: [8]Option = undefined;
    try testing.expectError(error.BadOption, parse(&wire, &opts));

    // One extension alone stays inside u16 and parses, so the rejection above is
    // the ACCUMULATOR crossing the boundary and not the extension form itself.
    var opts2: [8]Option = undefined;
    const ok = try parse(wire[0..7], &opts2);
    try testing.expectEqual(@as(usize, 1), ok.options.len);
    try testing.expectEqual(@as(u16, 65293), ok.options[0].number);
}

test "parse errors" {
    var opts: [1]Option = undefined;
    // 3-byte buffer.
    try testing.expectError(error.TooShort, parse(&.{ 0x40, 0x01, 0x00 }, &opts));
    // Ver = 0.
    try testing.expectError(error.BadVersion, parse(&.{ 0x00, 0x01, 0x00, 0x01 }, &opts));
    // TKL = 9.
    try testing.expectError(error.BadTokenLength, parse(&.{ 0x49, 0x01, 0x00, 0x01 }, &opts));
    // Token shorter than TKL.
    try testing.expectError(error.Truncated, parse(&.{ 0x42, 0x01, 0x00, 0x01, 0xab }, &opts));
    // Option value shorter than its length nibble.
    try testing.expectError(error.Truncated, parse(&.{ 0x40, 0x01, 0x00, 0x01, 0x03, 'a' }, &opts));
    // Truncated 1-byte delta extension.
    try testing.expectError(error.Truncated, parse(&.{ 0x40, 0x01, 0x00, 0x01, 0xd0 }, &opts));
    // Truncated 2-byte length extension.
    try testing.expectError(error.Truncated, parse(&.{ 0x40, 0x01, 0x00, 0x01, 0x0e, 0x01 }, &opts));
    // Reserved delta nibble 15 (byte != 0xFF, so not the payload marker).
    try testing.expectError(error.BadOption, parse(&.{ 0x40, 0x01, 0x00, 0x01, 0xf0 }, &opts));
    // Reserved length nibble 15.
    try testing.expectError(error.BadOption, parse(&.{ 0x40, 0x01, 0x00, 0x01, 0x0f }, &opts));
    // More options than options_buf holds.
    try testing.expectError(error.TooManyOptions, parse(&.{ 0x40, 0x01, 0x00, 0x01, 0x10, 0x10 }, &opts));
}

test "serialize errors" {
    var out: [64]u8 = undefined;
    // Unsorted options.
    const unsorted = [_]Option{
        .{ .number = 11, .value = "a" },
        .{ .number = 4, .value = "b" },
    };
    try testing.expectError(error.OptionsNotSorted, serialize(.{
        .type = .confirmable,
        .code = .get,
        .message_id = 1,
        .options = &unsorted,
    }, &out));
    // Token longer than 8 bytes.
    try testing.expectError(error.BadTokenLength, serialize(.{
        .type = .confirmable,
        .code = .get,
        .message_id = 1,
        .token = &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9 },
    }, &out));
    // Output buffers too small for the header, an option, and a payload.
    const msg: Message = .{
        .type = .confirmable,
        .code = .get,
        .message_id = 1,
        .options = &.{.{ .number = 11, .value = "abc" }},
        .payload = "body",
    };
    try testing.expectError(error.BufferTooSmall, serialize(msg, out[0..2]));
    try testing.expectError(error.BufferTooSmall, serialize(msg, out[0..6]));
    try testing.expectError(error.BufferTooSmall, serialize(msg, out[0..10]));
    // Exactly encodedLen bytes succeeds.
    try testing.expectEqual(encodedLen(msg), try serialize(msg, out[0..encodedLen(msg)]));
}

test "encodedLen matches serialize across shapes" {
    const shapes = [_]Message{
        .{ .type = .reset, .code = .empty, .message_id = 0 },
        .{ .type = .ack, .code = .not_found, .message_id = 2, .token = &.{0x01} },
        .{
            .type = .confirmable,
            .code = .put,
            .message_id = 3,
            .options = &.{
                .{ .number = 1, .value = "" },
                .{ .number = 270, .value = strRepeat("y", 269) },
            },
            .payload = "z",
        },
    };
    var out: [512]u8 = undefined;
    for (shapes) |msg| {
        try testing.expectEqual(encodedLen(msg), try serialize(msg, &out));
        try expectRoundTrip(msg);
    }
}

test "RFC 8974 §2.1: extended token length round-trips, plain parse still refuses it" {
    var tok: [300]u8 = undefined;
    for (&tok, 0..) |*b, i| b.* = @truncate(i *% 7 +% 1);
    const cases = [_]usize{ 0, 8, 13, 14, 268, 269, 270, 300 };
    for (cases) |n| {
        const msg: Message = .{ .type = .confirmable, .code = .get, .message_id = 0x1234, .token = tok[0..n] };
        var out: [512]u8 = undefined;
        const len = try serializeExtended(msg, &out);
        try testing.expectEqual(encodedLenExtended(msg), len);
        var opts: [2]Option = undefined;
        const back = try parseExtended(out[0..len], &opts);
        try expectMessageEqual(msg, back);
        if (n > 8) try testing.expectError(error.BadTokenLength, parse(out[0..len], &opts));
    }
    // Wire shape: TKL 13 + one ext octet (length - 13); TKL 14 + two (length - 269).
    var out: [512]u8 = undefined;
    _ = try serializeExtended(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = tok[0..13] }, &out);
    try testing.expectEqualSlices(u8, &.{ 0x4d, 0x01, 0x00, 0x01, 0x00 }, out[0..5]);
    _ = try serializeExtended(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = tok[0..270] }, &out);
    try testing.expectEqualSlices(u8, &.{ 0x4e, 0x01, 0x00, 0x01, 0x00, 0x01 }, out[0..6]);
}

test "RFC 8974 §2.1: TKL 15, 9..12 tokens and truncation are errors" {
    var opts: [2]Option = undefined;
    try testing.expectError(error.BadTokenLength, parseExtended(&.{ 0x4f, 1, 0, 1 }, &opts));
    try testing.expectError(error.Truncated, parseExtended(&.{ 0x4d, 1, 0, 1 }, &opts)); // no ext octet
    try testing.expectError(error.Truncated, parseExtended(&.{ 0x4e, 1, 0, 1, 0 }, &opts)); // one of two
    try testing.expectError(error.Truncated, parseExtended(&.{ 0x4d, 1, 0, 1, 0, 1, 2 }, &opts)); // 13 declared, 2 present
    var out: [64]u8 = undefined;
    const tok: [12]u8 = @splat(0);
    try testing.expectError(error.BadTokenLength, serializeExtended(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = tok[0..9] }, &out));
    try testing.expectError(error.BadTokenLength, serialize(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = tok[0..9] }, &out));
    const long: [20]u8 = @splat(0);
    try testing.expectError(error.BufferTooSmall, serializeExtended(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = &long }, out[0..20]));
}

test "Code helpers" {
    try testing.expectEqual(@as(u3, 2), Code.content.class());
    try testing.expectEqual(@as(u5, 5), Code.content.detail());
    try testing.expectEqual(Code.not_found, Code.init(4, 4));
    try testing.expect(Code.get.isRequest());
    try testing.expect(!Code.content.isRequest());
    try testing.expect(!Code.empty.isRequest());
}

test "Code: RFC 8132 §6 method and response code numbers" {
    try testing.expectEqual(Code.init(0, 5), Code.fetch);
    try testing.expectEqual(Code.init(0, 6), Code.patch);
    try testing.expectEqual(Code.init(0, 7), Code.ipatch);
    try testing.expectEqual(Code.init(4, 9), Code.conflict);
    try testing.expectEqual(Code.init(4, 22), Code.unprocessable_entity);
    try testing.expectEqual(Code.init(4, 12), Code.precondition_failed);
    try testing.expect(Code.fetch.isRequest() and Code.patch.isRequest() and Code.ipatch.isRequest());
    try testing.expect(Code.patch.hasRequestBody() and !Code.get.hasRequestBody() and !Code.delete.hasRequestBody());
}

// ── fuzz: datagram parse, never panics ──────────────────────────────────────
//
// `parse` is the first thing done with a UDP datagram off the wire — no
// transport-layer authentication, fully attacker-controlled bytes including
// the delta-encoded option lengths (a classic place for an off-by-one to
// walk past the buffer).

/// `testkit.fuzz.seedHex`. A corpus entry is not the datagram: `Smith.slice`
/// reads a little-endian u32 length first, so a raw frame would arrive minus
/// its own first four octets — which for CoAP is exactly the header.
const seed = @import("testkit").fuzz.seedHex;
const fz = @import("fuzz_test.zig");

/// CoAP datagrams, in the format `Smith.slice` reads.
///
/// Lifted from the value tests above: the hand-built CON GET, the payload
/// marker frame, the accumulator overflow from the TEETH test, and every
/// refusal `parse` names. Uniform random octets clear the version check with
/// probability 1/4 and then have to produce self-consistent delta/length
/// nibbles, so without these the harness proves only that `BadVersion` fires.
const parse_seeds = [_][]const u8{
    // CON GET, 2-octet token, Uri-Path "temp" twice — the hand-built datagram.
    seed("42013039" ++ "abcd" ++ "b4" ++ "74656d70" ++ "04" ++ "74656d70"),
    seed("40450001" ++ "ff" ++ "6869"), // 2.05 Content with the payload "hi"
    seed("40450001ff"), // EmptyPayload: a lone payload marker
    seed("400100"), // TooShort: three octets
    seed("00010001"), // BadVersion: Ver = 0
    seed("49010001"), // BadTokenLength: TKL = 9
    seed("42010001ab"), // Truncated: token shorter than TKL
    seed("4001000103" ++ "61"), // Truncated: option value shorter than its nibble
    seed("40010001d0"), // Truncated: 1-octet delta extension with nothing behind it
    seed("400100010e01"), // Truncated: 2-octet length extension, one octet delivered
    seed("40010001f0"), // BadOption: reserved delta nibble 15
    seed("400100010f"), // BadOption: reserved length nibble 15
    seed("40010001" ++ "E0FE00" ++ "E0FE00"), // BadOption: the accumulator past u16
    seed("40010001" ++ "E0FE00"), // the same extension alone: option number 65293
    seed("40010001" ++ "1010"), // two zero-length options, numbers 1 and 2
    seed("70000000"), // RST, code 0.00, no token, no options, no payload
    // The extended-nibble message from the round-trip test, encoded by hand:
    // options 12:"a", 25:<20 octets>, 293:"b", 562:<300 octets>. 337 octets in
    // all — the largest frame this module builds, and the reason the buffer is
    // 512 and not 256.
    seed("50450007" ++
        "c161" ++
        "dd" ++ "0007" ++ "6162636465666768696a6b6c6d6e6f7071727374" ++
        "d1" ++ "ff" ++ "62" ++
        "ee" ++ "0000" ++ "001f" ++ (strRepeat("78", 300))),
};

test "fuzz: parse never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzParseSmith, .{ .corpus = &parse_seeds });
}

const fuzzParseMark = fz.Marker(enum { ran, nonempty, parsed, refused, with_options });

fn fuzzParseSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParse(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzParse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    // ⚠ One `smith.slice` call, never `smith.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets, and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM —
    // so `len` was 0 on every input and `parse` was handed `buf[0..0]` every
    // time, with the datagram sitting unread in `buf`. Measured 2026-09-07 over
    // the corpus above: 0 of 18 seeds non-empty and 0 parsed before, 18 of 18
    // non-empty and 6 parsed after (9 options walked, against 0).
    const len: usize = fz.drawInput(S, src, &buf, &parse_seeds);
    fuzzParseMark.mark(.ran);
    if (len != 0) fuzzParseMark.mark(.nonempty);

    var options_buf: [32]Option = undefined;
    const msg = parse(buf[0..len], &options_buf) catch return fuzzParseMark.mark(.refused);
    fuzzParseMark.mark(.parsed);
    if (msg.options.len != 0) fuzzParseMark.mark(.with_options);

    // What parse promises, asserted rather than assumed: the option numbers do
    // not go backwards (that is what makes the delta encoding invertible), and
    // re-serializing lands on the exact octets it came from.
    var last: u16 = 0;
    for (msg.options) |opt| {
        try testing.expect(opt.number >= last);
        last = opt.number;
    }
    var round: [512]u8 = undefined;
    const n = try serialize(msg, &round);
    try testing.expectEqual(encodedLen(msg), n);
    try testing.expectEqualSlices(u8, buf[0..n], round[0..n]);
}

test "fuzz driver: COAP_FUZZ (fuzzParse)" {
    try fz.fuzz_driver.run(fuzzParse, .{ .prefix = "COAP_FUZZ", .name = "coap-root-parse" });
}

test "fuzz harness: fuzzParse, 400 seeds, reaches every outcome" {
    try fuzzParseMark.reach(fuzzParse, "coap-root-parse", 400);
}

test "corpus: every parse seed reaches the decoder, and the counts are pinned" {
    // Three numbers, not one. `nonempty` is the reach claim. `parsed` says the
    // corpus is not refusals only. `options` is the one an empty datagram
    // cannot produce — a four-octet header parses fine and yields zero options,
    // so acceptance alone would report health while the delta decoder, which is
    // the whole point of this harness, walked nothing.
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var option_count: usize = 0;
    for (parse_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var options_buf: [32]Option = undefined;
        if (parse(buf[0..len], &options_buf)) |msg| {
            parsed += 1;
            option_count += msg.options.len;
        } else |_| {}
    }
    try testing.expectEqual(parse_seeds.len, nonempty);
    try testing.expectEqual(@as(usize, 6), parsed);
    try testing.expectEqual(@as(usize, 9), option_count);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── whole-module mutation (2026-11-17): boundary and exact-fit tests ────────

test "Code: detail covers the full 5 bits; hasRequestBody is exactly the five body methods" {
    try testing.expectEqual(@as(u5, 22), Code.unprocessable_entity.detail());
    try testing.expectEqual(@as(u3, 4), Code.unprocessable_entity.class());
    try testing.expectEqual(Code.unprocessable_entity, Code.init(4, 22));
    try testing.expectEqual(Code.@"continue", Code.init(2, 31));
    for ([_]Code{ .post, .put, .fetch, .patch, .ipatch }) |c| try testing.expect(c.hasRequestBody());
    for ([_]Code{ .get, .delete, .empty, .content, .not_found }) |c| try testing.expect(!c.hasRequestBody());
}

test "parse: option number 65535 is the last valid one, 65536 is not; exact-fit option array; extension byte at the end" {
    var one: [1]Option = undefined;
    // delta 65535 = nibble 14 + ext 65535 - 269 = 0xFEF2, empty value.
    const edge = [_]u8{ 0x40, 0x01, 0, 1, 0xe0, 0xfe, 0xf2 };
    const m = try parse(&edge, &one);
    try testing.expectEqual(@as(usize, 1), m.options.len);
    try testing.expectEqual(@as(u16, 65535), m.options[0].number);
    const over = [_]u8{ 0x40, 0x01, 0, 1, 0xe0, 0xfe, 0xf3 };
    try testing.expectError(error.BadOption, parse(&over, &one));
    // delta 13 whose extension byte is the very last byte of the datagram.
    const ext13 = [_]u8{ 0x40, 0x01, 0, 1, 0xd0, 0x00 };
    const m13 = try parse(&ext13, &one);
    try testing.expectEqual(@as(u16, 13), m13.options[0].number);
}

/// serialize into a buffer of exactly `encodedLen` bytes, then into every
/// shorter one: each must be refused, never panic or report success.
fn expectExactFit(msg: Message, comptime extended: bool) !void {
    const need = if (extended) encodedLenExtended(msg) else encodedLen(msg);
    var buf: [768]u8 = undefined;
    try testing.expect(need <= buf.len);
    const n = if (extended) try serializeExtended(msg, buf[0..need]) else try serialize(msg, buf[0..need]);
    try testing.expectEqual(need, n);
    var len: usize = 0;
    while (len < need) : (len += 1) {
        const r = if (extended) serializeExtended(msg, buf[0..len]) else serialize(msg, buf[0..len]);
        try testing.expectError(error.BufferTooSmall, r);
    }
}

test "serialize: a buffer of exactly encodedLen fits, one byte less is refused (header, token, every option form, payload)" {
    const v13: [13]u8 = @splat(1);
    const v300: [300]u8 = @splat(2);
    const tok2 = [_]u8{ 1, 2 };
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = &tok2 }, false);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .options = &.{.{ .number = 1, .value = "" }} }, false);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .options = &.{.{ .number = 13, .value = "" }} }, false);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .options = &.{.{ .number = 300, .value = "" }} }, false);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .options = &.{.{ .number = 1, .value = &v13 }} }, false);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .options = &.{.{ .number = 1, .value = &v300 }} }, false);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .payload = "x" }, false);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = &tok2, .options = &.{ .{ .number = 11, .value = "a" }, .{ .number = 11, .value = "b" } }, .payload = "xy" }, false);
    // RFC 8974 extended token length: one and two extension octets.
    const t13: [13]u8 = @splat(3);
    const t300: [300]u8 = @splat(4);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = &t13 }, true);
    try expectExactFit(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = &t300, .payload = "p" }, true);
}

test "serializeExtended: lengths 9..12 have no encoding; the maximum token round-trips and one more is refused" {
    var out: [32]u8 = undefined;
    const tok: [12]u8 = @splat(7);
    for (9..13) |l| {
        try testing.expectError(error.BadTokenLength, serializeExtended(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = tok[0..l] }, &out));
    }
    const gpa = testing.allocator;
    const big = try gpa.alloc(u8, max_extended_token_len + 1);
    defer gpa.free(big);
    @memset(big, 0x5a);
    big[0] = 1;
    big[max_extended_token_len - 1] = 2;
    const wire = try gpa.alloc(u8, max_extended_token_len + 16);
    defer gpa.free(wire);
    const max_msg: Message = .{ .type = .confirmable, .code = .get, .message_id = 1, .token = big[0..max_extended_token_len] };
    const n = try serializeExtended(max_msg, wire);
    try testing.expectEqual(encodedLenExtended(max_msg), n);
    var none: [0]Option = undefined;
    const back = try parseExtended(wire[0..n], &none);
    try testing.expectEqualSlices(u8, max_msg.token, back.token);
    try testing.expectError(error.BufferTooSmall, serializeExtended(max_msg, wire[0 .. n - 1]));
    try testing.expectError(error.BadTokenLength, serializeExtended(.{ .type = .confirmable, .code = .get, .message_id = 1, .token = big }, wire));
}

test "serialize (not serializeExtended) rejects every token over 8 octets, the extended-length sizes included" {
    var out: [400]u8 = undefined;
    const tok: [300]u8 = @splat(0xaa);
    for ([_]usize{ 9, 12, 13, 268, 269, 300 }) |n| {
        const msg: Message = .{ .type = .confirmable, .code = .get, .message_id = 1, .token = tok[0..n] };
        try testing.expectError(error.BadTokenLength, serialize(msg, &out));
    }
}
