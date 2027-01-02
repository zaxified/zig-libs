// SPDX-License-Identifier: MIT

//! h2 — HTTP/2 framing and the connection/stream state machine (RFC 9113).
//! Pure wire layer: no sockets, no I/O — bytes in, bytes out, allocator
//! based, and it never panics on malformed peer input (typed errors only,
//! each mapped to an RFC 9113 §7 error code via `errorCode` so a caller
//! can emit the right GOAWAY/RST_STREAM).
//!
//! Contents: the §4 9-octet frame header codec (`FrameHeader`), full
//! encode/decode + validation for every §6 frame type (`parseFrame`,
//! `encode*`), the §3.4 connection preface, §6.5 SETTINGS handling, and
//! `Connection` — the §5.1 stream state machine, §5.1.1 stream-identifier
//! rules, §5.2/§6.9 flow-control accounting and the HEADERS+CONTINUATION
//! header-block assembler/emitter running through `hpack` (RFC 7541).
//! Transport integration (TLS/ALPN, sockets, the h1 upgrade) is the next
//! layer up: feed received bytes to `Connection.recv` and write out the
//! bytes it and the `send*` calls append to `out`.
//!
//! Denial-of-service hardening (all limits configurable via
//! `Connection.Options`, breaches surface as `error.EnhanceYourCalm` so
//! the caller answers GOAWAY(ENHANCE_YOUR_CALM) and closes, §5.4.1):
//! - **Rapid reset (CVE-2023-44487)**: streams reset before completing —
//!   RST_STREAM received on a non-closed stream, or reset by us after a
//!   stream-scoped violation — are counted; over `max_reset_streams` the
//!   connection dies instead of doing unbounded setup/teardown work. The
//!   peer's reset of a tunnel that is open (a CONNECT with its 2xx) is not
//!   counted: it is how a tunnel is closed.
//! - **CONTINUATION flood (CVE-2024-27316)**: one header sequence may use
//!   at most `max_continuation_frames` CONTINUATION frames (so a stream of
//!   zero-length CONTINUATIONs that never sets END_HEADERS dies) *and* at
//!   most `max_header_block` reassembled octets. Connection-scoped, since
//!   the header block is part of the shared HPACK compression context. The
//!   HPACK decoder's own `max_header_list_size` decompression-bomb guard
//!   (RFC 7541) applies after reassembly, independently.
//! - **Control-frame floods**: frames that make no progress (PING,
//!   SETTINGS after the handshake, PRIORITY, zero-length DATA without
//!   END_STREAM, repeated HEADERS on an existing stream, unknown types,
//!   and WINDOW_UPDATE beyond what the DATA we sent accounts for, see
//!   `window_updates_per_data_frame`) consume a shared budget of
//!   `max_unproductive_frames` consecutive frames; progress (a new request
//!   stream, the first head of an answer, DATA that carries bytes or
//!   END_STREAM, the first WINDOW_UPDATE that replenishes credit `sendData`
//!   consumed) resets it. PINGs are still answered while under budget. DATA
//!   for a stream we reset neither burns nor resets it while it fits the
//!   window the stream had; what is beyond that burns it.
//!
//! Provenance: clean-room implementation from RFC 9113 (with RFC 7540
//! consulted only where it clarifies the same rules, e.g. §5.1/§6.9.2)
//! plus, for the hardening, RFC 9113 §10.5 and the public CVE-2023-44487 /
//! CVE-2024-27316 advisories (behavior descriptions only); no HTTP/2
//! implementation source was consulted or copied.

const std = @import("std");
const hpack = @import("hpack.zig");
const zeroize = @import("zeroize.zig");
const rfc9218 = @import("priority.zig");
const Allocator = std.mem.Allocator;

// ── constants (§3.4, §4.1, §4.2, §6.5.2, §6.9.1) ────────────────────────────

/// The client connection preface magic (§3.4).
pub const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Size of the fixed frame header (§4.1).
pub const frame_header_len = 9;

/// Initial and minimum SETTINGS_MAX_FRAME_SIZE (§6.5.2).
pub const default_max_frame_size: u32 = 1 << 14;

/// Largest value SETTINGS_MAX_FRAME_SIZE may take, 2^24-1 (§6.5.2).
pub const max_allowed_frame_size: u32 = (1 << 24) - 1;

/// Initial flow-control window, connection and per-stream (§6.9.2).
pub const default_initial_window_size: u32 = 65_535;

/// Flow-control window ceiling, 2^31-1 (§6.9.1).
pub const max_window_size: u32 = (1 << 31) - 1;

// ── §7 error codes ──────────────────────────────────────────────────────────

/// RFC 9113 §7 error codes as they appear in RST_STREAM/GOAWAY. Unknown
/// codes are representable (non-exhaustive) and must be treated as
/// INTERNAL_ERROR by callers that need to act on them (§7).
pub const ErrorCode = enum(u32) {
    no_error = 0x0,
    protocol_error = 0x1,
    internal_error = 0x2,
    flow_control_error = 0x3,
    settings_timeout = 0x4,
    stream_closed = 0x5,
    frame_size_error = 0x6,
    refused_stream = 0x7,
    cancel = 0x8,
    compression_error = 0x9,
    connect_error = 0xa,
    enhance_your_calm = 0xb,
    inadequate_security = 0xc,
    http_1_1_required = 0xd,
    _,
};

/// Every RFC 9113 protocol violation this layer can detect. Each member
/// maps 1:1 to a §7 code via `errorCode`; `Connection` additionally records
/// scope + stream id in `Connection.violation` so the caller knows whether
/// to answer with GOAWAY (connection scope) or RST_STREAM (stream scope).
pub const Error = error{
    ProtocolError,
    InternalError,
    FlowControlError,
    SettingsTimeout,
    StreamClosed,
    FrameSizeError,
    RefusedStream,
    Cancel,
    CompressionError,
    ConnectError,
    EnhanceYourCalm,
    InadequateSecurity,
    Http11Required,
};

/// The §7 wire code for a detected violation.
pub fn errorCode(e: Error) ErrorCode {
    return switch (e) {
        error.ProtocolError => .protocol_error,
        error.InternalError => .internal_error,
        error.FlowControlError => .flow_control_error,
        error.SettingsTimeout => .settings_timeout,
        error.StreamClosed => .stream_closed,
        error.FrameSizeError => .frame_size_error,
        error.RefusedStream => .refused_stream,
        error.Cancel => .cancel,
        error.CompressionError => .compression_error,
        error.ConnectError => .connect_error,
        error.EnhanceYourCalm => .enhance_your_calm,
        error.InadequateSecurity => .inadequate_security,
        error.Http11Required => .http_1_1_required,
    };
}

/// Details of the violation behind the last error `Connection.recv`
/// returned: what to send before closing (GOAWAY for `.connection` scope,
/// RST_STREAM on `stream_id` for `.stream` scope — §5.4).
pub const Violation = struct {
    scope: enum { connection, stream },
    stream_id: u31,
    code: ErrorCode,
};

/// How many WINDOW_UPDATEs a peer may send for one DATA frame of ours before
/// they count as no progress (`Connection.Options.max_unproductive_frames`);
/// of a frame larger than 16 KiB, for each 16 KiB of it. An honest peer needs
/// two, one for the stream and one for the connection, and more where it
/// reads in small pieces. The value is the default of Envoy's option
/// `max_inbound_window_update_frames_per_data_frame_sent`.
pub const window_updates_per_data_frame = 10;

/// The WINDOW_UPDATEs that `len` octets of DATA account for, sent in frames
/// of at most `max_frag` octets. None for an empty frame: it spends no credit.
fn windowUpdatesFor(len: usize, max_frag: usize) u32 {
    const pieces = std.math.divCeil(usize, len, @min(max_frag, 16384)) catch unreachable; // `max_frag` is not 0
    return std.math.lossyCast(u32, pieces *| window_updates_per_data_frame);
}

// ── §4.1 frame header ───────────────────────────────────────────────────────

/// Frame types (§6). Non-exhaustive: frames of unknown type must be
/// ignored (§4.1), so unknown values stay representable.
pub const FrameType = enum(u8) {
    data = 0x0,
    headers = 0x1,
    priority = 0x2,
    rst_stream = 0x3,
    settings = 0x4,
    push_promise = 0x5,
    ping = 0x6,
    goaway = 0x7,
    window_update = 0x8,
    continuation = 0x9,
    /// RFC 9218 §7.1.
    priority_update = 0x10,
    _,
};

/// Frame flag bits (§6). ACK shares the END_STREAM bit position but
/// applies only to SETTINGS/PING.
pub const Flags = struct {
    pub const end_stream: u8 = 0x01;
    pub const ack: u8 = 0x01;
    pub const end_headers: u8 = 0x04;
    pub const padded: u8 = 0x08;
    pub const priority: u8 = 0x20;
};

/// The 9-octet frame header (§4.1): 24-bit length, type, flags, R bit +
/// 31-bit stream identifier. The reserved bit is written as 0 and ignored
/// on receipt (masked off by `decode`), as §4.1 requires.
pub const FrameHeader = struct {
    /// Payload length; the wire field is 24 bits.
    length: u32,
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,

    /// `error.FrameTooLarge` when `length` does not fit the 24-bit field.
    pub fn encode(h: FrameHeader) error{FrameTooLarge}![frame_header_len]u8 {
        if (h.length > max_allowed_frame_size) return error.FrameTooLarge;
        return h.encodeFitting();
    }

    /// `encode` for a header whose length is already known to fit 24 bits.
    fn encodeFitting(h: FrameHeader) [frame_header_len]u8 {
        std.debug.assert(h.length <= max_allowed_frame_size);
        var out: [frame_header_len]u8 = undefined;
        out[0] = @intCast(h.length >> 16);
        out[1] = @intCast((h.length >> 8) & 0xff);
        out[2] = @intCast(h.length & 0xff);
        out[3] = @backingInt(h.frame_type);
        out[4] = h.flags;
        std.mem.writeInt(u32, out[5..9], h.stream_id, .big);
        return out;
    }

    pub fn decode(bytes: *const [frame_header_len]u8) FrameHeader {
        return .{
            .length = (@as(u32, bytes[0]) << 16) | (@as(u32, bytes[1]) << 8) | bytes[2],
            .frame_type = @fromBackingInt(@intCast(bytes[3])),
            .flags = bytes[4],
            // High bit is the reserved bit — ignored on receipt (§4.1).
            .stream_id = @intCast(std.mem.readInt(u32, bytes[5..9], .big) & max_window_size),
        };
    }
};

/// The §6.3 PRIORITY payload (also embedded in HEADERS when the PRIORITY
/// flag is set). Deprecated by RFC 9113 §5.3 but still parsed/carried.
pub const Priority = struct {
    exclusive: bool,
    /// Stream this one depends on (0 = the root).
    dependency: u31,
    /// Wire weight 0..255, representing 1..256 (§6.3 of RFC 7540).
    weight: u8,
};

// ── §6.5 SETTINGS ───────────────────────────────────────────────────────────

/// The defined SETTINGS parameters (§6.5.2) with their initial values.
/// Unknown parameters received from a peer are ignored (§6.5.2).
pub const Settings = struct {
    /// Our decoder's dynamic table is clamped to `hpack.max_table_size_limit`
    /// (1 MiB) whatever is set here.
    header_table_size: u32 = hpack.default_max_table_size,
    enable_push: bool = true,
    /// null = unlimited (no advertised limit).
    max_concurrent_streams: ?u32 = null,
    initial_window_size: u32 = default_initial_window_size,
    max_frame_size: u32 = default_max_frame_size,
    /// null = unlimited (advisory, §6.5.2).
    max_header_list_size: ?u32 = null,
    /// RFC 8441 §3: a client may send a CONNECT with `:protocol`. Only a server
    /// says it, and it is not taken back on one connection. False is not sent.
    enable_connect_protocol: bool = false,
    /// RFC 9218 §2.1: this side does not look at the priorities of RFC 7540 (the
    /// PRIORITY frame). False is not sent.
    no_rfc7540_priorities: bool = false,

    pub const Id = enum(u16) {
        header_table_size = 0x1,
        enable_push = 0x2,
        max_concurrent_streams = 0x3,
        initial_window_size = 0x4,
        max_frame_size = 0x5,
        max_header_list_size = 0x6,
        enable_connect_protocol = 0x8,
        no_rfc7540_priorities = 0x9,
        _,
    };
};

/// Iterates the 6-octet (identifier, value) pairs of a SETTINGS payload
/// whose length was already validated to be a multiple of 6.
pub const SettingsIterator = struct {
    payload: []const u8,
    pos: usize = 0,

    pub const Entry = struct { id: Settings.Id, value: u32 };

    pub fn next(it: *SettingsIterator) ?Entry {
        // A short tail (payload not a multiple of 6) ends the iteration.
        if (it.payload.len - @min(it.pos, it.payload.len) < 6) return null;
        const chunk = it.payload[it.pos..][0..6];
        it.pos += 6;
        return .{
            .id = @fromBackingInt(@intCast(std.mem.readInt(u16, chunk[0..2], .big))),
            .value = std.mem.readInt(u32, chunk[2..6], .big),
        };
    }
};

// ── §6 frame payload decode ─────────────────────────────────────────────────

/// A structurally decoded and validated frame (§6). Slices borrow from the
/// payload passed to `parseFrame`.
pub const Frame = union(enum) {
    data: struct { stream_id: u31, data: []const u8, end_stream: bool },
    headers: struct {
        stream_id: u31,
        fragment: []const u8,
        end_stream: bool,
        end_headers: bool,
        priority: ?Priority,
    },
    priority: struct { stream_id: u31, priority: Priority },
    rst_stream: struct { stream_id: u31, code: ErrorCode },
    settings: struct { ack: bool, payload: []const u8 },
    push_promise: struct {
        stream_id: u31,
        promised_id: u31,
        fragment: []const u8,
        end_headers: bool,
    },
    ping: struct { ack: bool, data: [8]u8 },
    goaway: struct { last_stream_id: u31, code: ErrorCode, debug: []const u8 },
    window_update: struct { stream_id: u31, increment: u31 },
    continuation: struct { stream_id: u31, fragment: []const u8, end_headers: bool },
    /// RFC 9218 §7.1: the `Priority` field value for the stream `prioritized`.
    priority_update: struct { prioritized: u31, value: []const u8 },
    /// Unknown frame type — must be ignored (§4.1).
    unknown: struct { frame_type: u8, stream_id: u31 },
};

/// Errors `parseFrame` itself can produce; `Connection` maps them to the
/// right connection-vs-stream scope.
pub const ParseError = error{ ProtocolError, FrameSizeError };

/// Structurally decode + validate one frame payload against its header.
/// `payload.len` must equal `h.length` (the caller has already framed it);
/// a mismatch is `error.FrameSizeError`.
/// Enforces the per-type §6 rules: stream-id zero/nonzero, fixed payload
/// sizes (FRAME_SIZE_ERROR), padding bounds (PROTOCOL_ERROR), SETTINGS
/// ACK emptiness, reserved-bit masking in PUSH_PROMISE/GOAWAY/WINDOW_UPDATE.
pub fn parseFrame(h: FrameHeader, payload: []const u8) ParseError!Frame {
    if (payload.len != h.length) return error.FrameSizeError;
    switch (h.frame_type) {
        .data => {
            if (h.stream_id == 0) return error.ProtocolError;
            const data = try stripPadding(payload, h.flags, 0);
            return .{ .data = .{
                .stream_id = h.stream_id,
                .data = data,
                .end_stream = h.flags & Flags.end_stream != 0,
            } };
        },
        .headers => {
            if (h.stream_id == 0) return error.ProtocolError;
            const body = try stripPadding(payload, h.flags, if (h.flags & Flags.priority != 0) 5 else 0);
            var prio: ?Priority = null;
            var fragment = body;
            if (h.flags & Flags.priority != 0) {
                prio = readPriority(body[0..5]);
                fragment = body[5..];
            }
            return .{ .headers = .{
                .stream_id = h.stream_id,
                .fragment = fragment,
                .end_stream = h.flags & Flags.end_stream != 0,
                .end_headers = h.flags & Flags.end_headers != 0,
                .priority = prio,
            } };
        },
        .priority => {
            if (h.stream_id == 0) return error.ProtocolError;
            if (payload.len != 5) return error.FrameSizeError;
            return .{ .priority = .{
                .stream_id = h.stream_id,
                .priority = readPriority(payload[0..5]),
            } };
        },
        .rst_stream => {
            if (h.stream_id == 0) return error.ProtocolError;
            if (payload.len != 4) return error.FrameSizeError;
            return .{ .rst_stream = .{
                .stream_id = h.stream_id,
                .code = @fromBackingInt(@intCast(std.mem.readInt(u32, payload[0..4], .big))),
            } };
        },
        .settings => {
            if (h.stream_id != 0) return error.ProtocolError;
            const ack = h.flags & Flags.ack != 0;
            if (ack and payload.len != 0) return error.FrameSizeError;
            if (payload.len % 6 != 0) return error.FrameSizeError;
            return .{ .settings = .{ .ack = ack, .payload = payload } };
        },
        .push_promise => {
            if (h.stream_id == 0) return error.ProtocolError;
            const body = try stripPadding(payload, h.flags, 4);
            const promised = std.mem.readInt(u32, body[0..4], .big) & max_window_size;
            if (promised == 0) return error.ProtocolError;
            return .{ .push_promise = .{
                .stream_id = h.stream_id,
                .promised_id = @intCast(promised),
                .fragment = body[4..],
                .end_headers = h.flags & Flags.end_headers != 0,
            } };
        },
        .ping => {
            if (h.stream_id != 0) return error.ProtocolError;
            if (payload.len != 8) return error.FrameSizeError;
            return .{ .ping = .{
                .ack = h.flags & Flags.ack != 0,
                .data = payload[0..8].*,
            } };
        },
        .goaway => {
            if (h.stream_id != 0) return error.ProtocolError;
            if (payload.len < 8) return error.FrameSizeError;
            return .{ .goaway = .{
                .last_stream_id = @intCast(std.mem.readInt(u32, payload[0..4], .big) & max_window_size),
                .code = @fromBackingInt(@intCast(std.mem.readInt(u32, payload[4..8], .big))),
                .debug = payload[8..],
            } };
        },
        .window_update => {
            if (payload.len != 4) return error.FrameSizeError;
            const inc = std.mem.readInt(u32, payload[0..4], .big) & max_window_size;
            // A zero increment is a PROTOCOL_ERROR (§6.9).
            if (inc == 0) return error.ProtocolError;
            return .{ .window_update = .{
                .stream_id = h.stream_id,
                .increment = @intCast(inc),
            } };
        },
        .continuation => {
            if (h.stream_id == 0) return error.ProtocolError;
            return .{ .continuation = .{
                .stream_id = h.stream_id,
                .fragment = payload,
                .end_headers = h.flags & Flags.end_headers != 0,
            } };
        },
        .priority_update => {
            if (h.stream_id != 0) return error.ProtocolError;
            if (payload.len < 4) return error.FrameSizeError;
            const id = std.mem.readInt(u32, payload[0..4], .big) & max_window_size;
            if (id == 0) return error.ProtocolError;
            return .{ .priority_update = .{ .prioritized = @intCast(id), .value = payload[4..] } };
        },
        _ => return .{ .unknown = .{
            .frame_type = @backingInt(h.frame_type),
            .stream_id = h.stream_id,
        } },
    }
}

/// Remove the §6.1/§6.2 Pad Length octet + trailing padding when the
/// PADDED flag is set. `fixed_prefix` is the size of any fields that must
/// still fit after the pad-length octet (HEADERS priority = 5,
/// PUSH_PROMISE promised id = 4). Padding that does not fit inside the
/// payload is a PROTOCOL_ERROR (§6.1).
fn stripPadding(payload: []const u8, flags: u8, fixed_prefix: usize) ParseError![]const u8 {
    if (flags & Flags.padded == 0) {
        if (payload.len < fixed_prefix) return error.FrameSizeError;
        return payload;
    }
    if (payload.len < 1) return error.FrameSizeError;
    const pad: usize = payload[0];
    const rest = payload[1..];
    if (rest.len < fixed_prefix or pad > rest.len - fixed_prefix) return error.ProtocolError;
    return rest[0 .. rest.len - pad];
}

fn readPriority(bytes: *const [5]u8) Priority {
    const word = std.mem.readInt(u32, bytes[0..4], .big);
    return .{
        .exclusive = word & 0x8000_0000 != 0,
        .dependency = @intCast(word & max_window_size),
        .weight = bytes[4],
    };
}

// ── §6 frame encode ─────────────────────────────────────────────────────────
//
// All encoders append one complete frame (header + payload) to `out`.
// They are pure — no connection state; `Connection.send*` wraps them with
// state-machine + flow-control bookkeeping.

/// Append a frame with an arbitrary type/flags/payload — the shared
/// primitive under every `encode*`, public so tests and future layers can
/// craft frames (including intentionally invalid ones).
pub fn encodeRawFrame(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,
    payload: []const u8,
) EncodeError!void {
    try appendHeader(gpa, out, payload.len, frame_type, flags, stream_id);
    try out.appendSlice(gpa, payload);
}

/// What the variable-length frame encoders can fail with: the payload does
/// not fit the 24-bit length field (`FrameTooLarge`), or the list cannot grow.
pub const EncodeError = error{FrameTooLarge} || Allocator.Error;

/// Append a frame header for a payload of `len` octets, refusing one over
/// 2^24-1 (the wire field is 24 bits). Makes room for the payload too, so that
/// no half of a frame stays behind when there is none.
fn appendHeader(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    len: usize,
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,
) EncodeError!void {
    if (len > max_allowed_frame_size) return error.FrameTooLarge;
    const h: FrameHeader = .{ .length = @intCast(len), .frame_type = frame_type, .flags = flags, .stream_id = stream_id };
    try out.ensureUnusedCapacity(gpa, frame_header_len + len);
    out.appendSliceAssumeCapacity(&h.encodeFitting());
}

/// SETTINGS with every parameter of `Settings`: the longest fixed payload.
const max_settings_len = 8 * 6;

/// A frame whose payload size is fixed and small (PRIORITY, RST_STREAM,
/// SETTINGS, PING, WINDOW_UPDATE): it always fits, so only the list can fail.
fn encodeFixedFrame(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,
    payload: []const u8,
) Allocator.Error!void {
    std.debug.assert(payload.len <= max_settings_len);
    const h: FrameHeader = .{ .length = @intCast(payload.len), .frame_type = frame_type, .flags = flags, .stream_id = stream_id };
    try out.ensureUnusedCapacity(gpa, frame_header_len + payload.len);
    out.appendSliceAssumeCapacity(&h.encodeFitting());
    out.appendSliceAssumeCapacity(payload);
}

pub const PadOptions = struct {
    /// null = no PADDED flag; 0 = PADDED flag with zero pad octets.
    pad: ?u8 = null,
};

pub const DataOptions = struct {
    end_stream: bool = false,
    pad: ?u8 = null,
};

/// DATA (§6.1).
pub fn encodeData(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    stream_id: u31,
    data: []const u8,
    options: DataOptions,
) EncodeError!void {
    var flags: u8 = 0;
    if (options.end_stream) flags |= Flags.end_stream;
    if (options.pad == null) {
        try encodeRawFrame(gpa, out, .data, flags, stream_id, data);
        return;
    }
    try encodePadded(gpa, out, .data, flags, stream_id, &.{}, data, options.pad.?);
}

pub const HeadersOptions = struct {
    end_stream: bool = false,
    end_headers: bool = true,
    priority: ?Priority = null,
    pad: ?u8 = null,
};

/// HEADERS (§6.2) carrying one already-encoded header-block fragment.
/// For whole header lists use `Connection.sendHeaders`, which HPACK-encodes
/// and fragments across CONTINUATION frames.
pub fn encodeHeaders(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    stream_id: u31,
    fragment: []const u8,
    options: HeadersOptions,
) EncodeError!void {
    var flags: u8 = 0;
    if (options.end_stream) flags |= Flags.end_stream;
    if (options.end_headers) flags |= Flags.end_headers;
    var prefix: [5]u8 = undefined;
    var prefix_len: usize = 0;
    if (options.priority) |p| {
        flags |= Flags.priority;
        writePriorityBytes(prefix[0..5], p);
        prefix_len = 5;
    }
    if (options.pad == null and prefix_len == 0) {
        try encodeRawFrame(gpa, out, .headers, flags, stream_id, fragment);
        return;
    }
    if (options.pad) |pad| {
        try encodePadded(gpa, out, .headers, flags, stream_id, prefix[0..prefix_len], fragment, pad);
        return;
    }
    try appendHeader(gpa, out, prefix_len +| fragment.len, .headers, flags, stream_id);
    try out.appendSlice(gpa, prefix[0..prefix_len]);
    try out.appendSlice(gpa, fragment);
}

/// PRIORITY (§6.3).
pub fn encodePriority(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    stream_id: u31,
    priority: Priority,
) Allocator.Error!void {
    var payload: [5]u8 = undefined;
    writePriorityBytes(&payload, priority);
    try encodeFixedFrame(gpa, out, .priority, 0, stream_id, &payload);
}

/// PRIORITY_UPDATE (RFC 9218 §7.1), which a client sends.
pub fn encodePriorityUpdate(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    prioritized: u31,
    p: rfc9218.Priority,
) Allocator.Error!void {
    var payload: [4 + rfc9218.max_formatted_len]u8 = undefined;
    std.mem.writeInt(u32, payload[0..4], prioritized, .big);
    const value = rfc9218.format(payload[4..], p);
    try encodeFixedFrame(gpa, out, .priority_update, 0, 0, payload[0 .. 4 + value.len]);
}

/// RST_STREAM (§6.4).
pub fn encodeRstStream(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    stream_id: u31,
    code: ErrorCode,
) Allocator.Error!void {
    var payload: [4]u8 = undefined;
    std.mem.writeInt(u32, &payload, @backingInt(code), .big);
    try encodeFixedFrame(gpa, out, .rst_stream, 0, stream_id, &payload);
}

/// SETTINGS (§6.5) advertising `settings`. The four always-meaningful
/// parameters are emitted unconditionally; the optional ones only when set
/// (absent = their initial value).
pub fn encodeSettings(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    settings: Settings,
) Allocator.Error!void {
    var payload: [max_settings_len]u8 = undefined;
    var n: usize = 0;
    putSetting(&payload, &n, .header_table_size, settings.header_table_size);
    putSetting(&payload, &n, .enable_push, @intFromBool(settings.enable_push));
    putSetting(&payload, &n, .initial_window_size, settings.initial_window_size);
    putSetting(&payload, &n, .max_frame_size, settings.max_frame_size);
    if (settings.max_concurrent_streams) |v| putSetting(&payload, &n, .max_concurrent_streams, v);
    if (settings.max_header_list_size) |v| putSetting(&payload, &n, .max_header_list_size, v);
    if (settings.enable_connect_protocol) putSetting(&payload, &n, .enable_connect_protocol, 1);
    if (settings.no_rfc7540_priorities) putSetting(&payload, &n, .no_rfc7540_priorities, 1);
    try encodeFixedFrame(gpa, out, .settings, 0, 0, payload[0..n]);
}

/// SETTINGS acknowledgement (§6.5.3).
pub fn encodeSettingsAck(gpa: Allocator, out: *std.ArrayList(u8)) Allocator.Error!void {
    try encodeFixedFrame(gpa, out, .settings, Flags.ack, 0, &.{});
}

/// PUSH_PROMISE (§6.6) carrying an already-encoded fragment. Decoded and
/// validated on receipt; this encoder exists for completeness/tests — this
/// implementation never promises pushes itself.
pub fn encodePushPromise(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    stream_id: u31,
    promised_id: u31,
    fragment: []const u8,
    end_headers: bool,
) EncodeError!void {
    try appendHeader(gpa, out, 4 +| fragment.len, .push_promise, if (end_headers) Flags.end_headers else 0, stream_id);
    var id_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &id_bytes, promised_id, .big);
    try out.appendSlice(gpa, &id_bytes);
    try out.appendSlice(gpa, fragment);
}

/// PING (§6.7).
pub fn encodePing(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    data: [8]u8,
    ack: bool,
) Allocator.Error!void {
    try encodeFixedFrame(gpa, out, .ping, if (ack) Flags.ack else 0, 0, &data);
}

/// GOAWAY (§6.8).
pub fn encodeGoaway(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    last_stream_id: u31,
    code: ErrorCode,
    debug: []const u8,
) EncodeError!void {
    try appendHeader(gpa, out, 8 +| debug.len, .goaway, 0, 0);
    var fixed: [8]u8 = undefined;
    std.mem.writeInt(u32, fixed[0..4], last_stream_id, .big);
    std.mem.writeInt(u32, fixed[4..8], @backingInt(code), .big);
    try out.appendSlice(gpa, &fixed);
    try out.appendSlice(gpa, debug);
}

/// WINDOW_UPDATE (§6.9). `stream_id` 0 = the connection window.
/// `increment` must be > 0: a zero increment is a PROTOCOL_ERROR on the
/// wire, so it is refused with `error.InvalidIncrement`.
pub fn encodeWindowUpdate(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    stream_id: u31,
    increment: u31,
) WindowUpdateError!void {
    if (increment == 0) return error.InvalidIncrement;
    try appendWindowUpdate(gpa, out, stream_id, increment);
}

pub const WindowUpdateError = error{InvalidIncrement} || Allocator.Error;

/// A WINDOW_UPDATE frame on the wire: its header and the increment.
const window_update_len = frame_header_len + 4;

fn appendWindowUpdate(gpa: Allocator, out: *std.ArrayList(u8), stream_id: u31, increment: u31) Allocator.Error!void {
    std.debug.assert(increment > 0);
    var payload: [4]u8 = undefined;
    std.mem.writeInt(u32, &payload, increment, .big);
    try encodeFixedFrame(gpa, out, .window_update, 0, stream_id, &payload);
}

/// CONTINUATION (§6.10).
pub fn encodeContinuation(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    stream_id: u31,
    fragment: []const u8,
    end_headers: bool,
) EncodeError!void {
    const flags: u8 = if (end_headers) Flags.end_headers else 0;
    try encodeRawFrame(gpa, out, .continuation, flags, stream_id, fragment);
}

fn writePriorityBytes(bytes: *[5]u8, p: Priority) void {
    var word: u32 = p.dependency;
    if (p.exclusive) word |= 0x8000_0000;
    std.mem.writeInt(u32, bytes[0..4], word, .big);
    bytes[4] = p.weight;
}

fn putSetting(buf: *[max_settings_len]u8, n: *usize, id: Settings.Id, value: u32) void {
    std.mem.writeInt(u16, buf[n.*..][0..2], @backingInt(id), .big);
    std.mem.writeInt(u32, buf[n.* + 2 ..][0..4], value, .big);
    n.* += 6;
}

/// Padded frame: Pad Length octet + fixed prefix + body + pad zero octets.
fn encodePadded(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    frame_type: FrameType,
    flags: u8,
    stream_id: u31,
    prefix: []const u8,
    body: []const u8,
    pad: u8,
) EncodeError!void {
    try appendHeader(gpa, out, (1 + @as(usize, pad)) +| prefix.len +| body.len, frame_type, flags | Flags.padded, stream_id);
    try out.append(gpa, pad);
    try out.appendSlice(gpa, prefix);
    try out.appendSlice(gpa, body);
    try out.appendNTimes(gpa, 0, pad);
}

// ── §5 streams + connection ─────────────────────────────────────────────────

/// §5.1 stream states. `reserved_local` is unused by this implementation
/// (we never send PUSH_PROMISE) but kept for the complete state space.
pub const StreamState = enum {
    idle,
    reserved_local,
    reserved_remote,
    open,
    half_closed_local,
    half_closed_remote,
    closed,
};

/// Per-stream bookkeeping. Windows are i64: §6.9.2 SETTINGS changes can
/// legally drive a window negative, and the wide type keeps the 2^31-1
/// overflow check (§6.9.1) trivially exact.
pub const Stream = struct {
    id: u31,
    state: StreamState,
    /// What we may still send them on this stream (peer-controlled).
    send_window: i64,
    /// What they may still send us (we control via WINDOW_UPDATE).
    recv_window: i64,
    /// Padding received and not given back yet (`Connection.creditPadding`).
    pad_owed: u32 = 0,
    /// The peer has sent a HEADERS on this stream. For a server that means
    /// the request head is in, and the only HEADERS still legal from the
    /// client is the trailer section, which carries END_STREAM (§8.1).
    /// A client cannot use the same rule: an informational 1xx response is
    /// a HEADERS without END_STREAM followed by the final one.
    peer_headers_seen: bool = false,
    /// `asked` by a CONNECT, `open` once it has its 2xx. A tunnel has no end to
    /// wait for, and who has enough of one resets it (RFC 8441 §5), so the
    /// peer's reset of an open one is no cancelled work
    /// (`Options.max_reset_streams`): the connection would end, with every
    /// tunnel in it, when the hundredth or so was closed. `h2_server` marks a
    /// response that stays open beside its dispatcher `open` as well: a stream of
    /// events has no end either, and its request is done with.
    tunnel: Tunnel = .none,

    pub const Tunnel = enum { none, asked, open };
};

/// Which endpoint of the connection this is (decides stream-id parity,
/// preface direction and PUSH_PROMISE legality).
pub const Role = enum { client, server };

/// A semantic event produced by `Connection.recv`. `headers`/`push_promise`
/// own their decoded `hpack.HeaderList` — release with `Event.deinit`.
/// `data.data`, `goaway.debug` borrow the connection's receive buffer and
/// are valid only until the next `recv` call.
pub const Event = union(enum) {
    /// Peer SETTINGS applied to `remote_settings`; the ACK was queued.
    settings,
    /// Peer acknowledged our SETTINGS.
    settings_ack,
    headers: struct { stream_id: u31, headers: hpack.HeaderList, end_stream: bool },
    push_promise: struct { stream_id: u31, promised_id: u31, headers: hpack.HeaderList },
    data: struct { stream_id: u31, data: []const u8, end_stream: bool },
    stream_reset: struct { stream_id: u31, code: ErrorCode },
    /// stream_id 0 = the connection window.
    window_update: struct { stream_id: u31, increment: u31 },
    /// Peer PING; the ACK was queued.
    ping: struct { data: [8]u8 },
    ping_ack: struct { data: [8]u8 },
    goaway: struct { last_stream_id: u31, code: ErrorCode, debug: []const u8 },
    priority: struct { stream_id: u31, priority: Priority },
    /// RFC 9218, for a stream that is open (`Connection.Options.priority_updates`).
    priority_update: struct { stream_id: u31, priority: rfc9218.Priority },

    pub fn deinit(ev: *Event, gpa: Allocator) void {
        switch (ev.*) {
            .headers => |*h| h.headers.deinit(gpa),
            .push_promise => |*p| p.headers.deinit(gpa),
            else => {},
        }
        ev.* = undefined;
    }
};

/// Whether returned credit is worth a WINDOW_UPDATE yet (§6.9 leaves the
/// timing to the receiver):
/// send the `unsent` credit once it is at least half the `window` the
/// receiver keeps (nghttp2 `nghttp2_should_send_window_update`, both
/// windows; h2o's connection window), or at least what the peer may
/// still send, `avail` -- i.e. the update would at least double the
/// peer's room (Go x/net/http2 `inflow.add`; h2o's stream window). Go
/// also sends from 4 KiB up; nghttp2 and h2o do not, and neither do we.
/// Below both the peer still has more than half a window to send into,
/// so holding the credit back can never stall it. Before 2026-11-18 every
/// DATA frame was answered at once by a WINDOW_UPDATE on each window: a
/// peer sending 1-octet frames got ~2.6x its bytes back as updates.
pub fn shouldSendCredit(unsent: usize, window: u32, avail: i64) bool {
    if (unsent == 0) return false;
    if (unsent >= window / 2) return true;
    return avail <= 0 or unsent >= @as(u64, @intCast(avail));
}

/// DATA frames whose payloads stay where they are (`Connection.lendData`):
/// each is to be written as its head and then its payload, in order.
pub const LentData = struct {
    frames: [4]Piece = undefined,
    len: usize = 0,

    pub const Piece = struct { head: [frame_header_len]u8, payload: []const u8 };
};

/// The RFC 9113 connection + stream state machine, transport-free.
///
/// Receiving: feed raw bytes (any chunking) to `recv`; it buffers partial
/// frames, validates everything, auto-queues SETTINGS/PING ACKs into `out`
/// and appends semantic `Event`s. On a violation it returns an `Error`
/// (see `violation` for GOAWAY-vs-RST_STREAM scope) and the connection
/// must not be used further except to emit that GOAWAY/RST_STREAM.
///
/// Sending: `sendPreface` first, then `startStream`/`sendHeaders`/
/// `sendData`/... — each appends wire bytes to the caller's `out` list and
/// keeps stream states + flow-control windows in step. `writeData` is the
/// one exception: DATA written straight to a `std.Io.Writer`, payload
/// uncopied, for a caller that has already put its staged list there.
pub const Connection = struct {
    gpa: Allocator,
    role: Role,
    /// Our settings, advertised in `sendPreface` and enforced on receipt.
    local_settings: Settings,
    /// Peer settings; §6.5.2 initial values until its SETTINGS arrives.
    remote_settings: Settings = .{},
    hpack_enc: hpack.Encoder,
    hpack_dec: hpack.Decoder,
    /// All streams ever created, keyed by id; closed streams stay so that
    /// closed-vs-idle can be told apart (§5.1). Bounded in practice by
    /// SETTINGS_MAX_CONCURRENT_STREAMS enforcement in the server layer.
    streams: std.AutoHashMapUnmanaged(u32, Stream) = .empty,
    /// Entries removed from `streams` since it was last rehashed (`retire`).
    streams_removed: u32 = 0,
    conn_send_window: i64 = default_initial_window_size,
    conn_recv_window: i64,
    /// `Stream.pad_owed` for the connection's window.
    conn_pad_owed: u32 = 0,
    next_local_stream_id: u31,
    highest_remote_stream_id: u31 = 0,
    recv_buf: std.ArrayList(u8) = .empty,
    recv_pos: usize = 0,
    /// Scratch for the HPACK block `sendHeaders` builds, reused across
    /// responses. Every response used to allocate this list from empty and
    /// free it again, which on a small response is a measurable share of the
    /// whole cost: profiling a server answering a fixed 112-byte body put
    /// allocator traffic at roughly a fifth of the per-request instructions,
    /// against an h1 response path that allocates nothing at all.
    ///
    /// Its capacity settles at the largest header block this connection has
    /// sent, which `max_header_block` already bounds, so nothing new is
    /// unbounded. Owned exactly like `recv_buf`: freed in `deinit`, and safe
    /// for the same reason the encoder's dynamic table is — `sendHeaders`
    /// already mutates `hpack_enc` on every call, so it has always required
    /// exclusive access to the connection.
    hpack_block: std.ArrayList(u8) = .empty,
    /// Server side: the client preface magic is still expected.
    preface_pending: bool,
    /// The first frame from the peer must be SETTINGS (§3.4).
    first_settings_pending: bool = true,
    /// PINGs of ours without an answer.
    pings_out: u32 = 0,
    assembling: ?Assembly = null,
    /// Header blocks (of requests, responses and trailers) that arrived to
    /// their end. Wraps.
    blocks: u32 = 0,
    /// last_stream_id from a received / sent GOAWAY.
    goaway_recv: ?u31 = null,
    goaway_sent: ?u31 = null,
    /// Set when `recv` returns an `Error`: what to answer before closing.
    violation: ?Violation = null,
    max_header_block: usize,
    max_continuation_frames: u32,
    max_reset_streams: u32,
    max_unproductive_frames: u32,
    /// Streams reset before completing useful work (RST_STREAM received on
    /// a non-closed stream + local `recoverStreamError` resets) —
    /// CVE-2023-44487 rapid-reset accounting.
    reset_streams: u32 = 0,
    /// Consecutive no-progress frames (see the module doc); reset by
    /// productive frames.
    unproductive_frames: u32 = 0,
    /// Set by `sendData`, cleared by the next WINDOW_UPDATE we credit as
    /// progress. A WINDOW_UPDATE that replenishes a window we actually
    /// SPENT is the flow-control loop doing its job; every further one
    /// before we spend again grants room to a sender that is not sending,
    /// which is no progress at all. See the `.window_update` dispatch arm.
    data_sent_since_window_update: bool = false,
    /// How many WINDOW_UPDATEs the peer may still send for the DATA we sent
    /// (`window_updates_per_data_frame`). They neither burn the budget nor
    /// reset it.
    window_updates_due: u32 = 0,
    /// Total peer-initiated streams ever opened on this connection; the
    /// serve layer's `max_streams_per_connection` cap reads this.
    remote_streams_total: u32 = 0,
    /// Live streams we reset (`sendRstStream`, `recoverStreamError`): the
    /// peer may already have frames for them on the wire, and §5.1 says
    /// those MUST be ignored. The last `reset_ring_len` ids only — a frame
    /// for an older one is handled as on any closed stream (a stream
    /// error), which costs a RST_STREAM and counts as a reset
    /// (`max_reset_streams`). So it holds more than the 100 streams that a
    /// server allows by default: all of them may be given up at once.
    reset_by_us: [reset_ring_len]u31 = @splat(0),
    /// What each of them may still bring without being a flood: the octets its
    /// window held when we reset it. An honest peer may have sent them all, in
    /// frames as small as it likes.
    reset_by_us_window: [reset_ring_len]u31 = @splat(0),
    reset_by_us_next: usize = 0,
    priority_updates: bool,
    /// Said of requests that are still to come: `takePriority`.
    early: std.ArrayList(struct { id: u31, priority: rfc9218.Priority }) = .empty,

    const reset_ring_len = 128;
    const max_early = 32;

    const Assembly = struct {
        kind: enum { headers, push_promise },
        stream_id: u31,
        promised_id: u31 = 0,
        end_stream: bool = false,
        buf: std.ArrayList(u8) = .empty,
        /// CONTINUATION frames consumed by this sequence (CVE-2024-27316).
        frames: u32 = 0,
    };

    pub const Options = struct {
        /// Settings we advertise. `header_table_size`/`max_header_list_size`
        /// also configure the HPACK decoder; `initial_window_size` seeds
        /// per-stream receive windows; `max_frame_size` bounds inbound frames.
        settings: Settings = .{},
        /// Cap on one reassembled HEADERS+CONTINUATION block; a peer
        /// exceeding it gets `error.EnhanceYourCalm` (connection scope —
        /// the block is part of the shared HPACK context, §4.3).
        max_header_block: usize = 1 << 20,
        /// CONTINUATION frames allowed in one header sequence
        /// (CVE-2024-27316 flood guard — catches zero-length CONTINUATION
        /// streams the size cap cannot); over → `error.EnhanceYourCalm`.
        max_continuation_frames: u32 = 32,
        /// Streams the peer may reset before completion (CVE-2023-44487
        /// rapid-reset guard); over → `error.EnhanceYourCalm`. Open tunnels
        /// do not count.
        max_reset_streams: u32 = 100,
        /// Budget of consecutive no-progress frames (PING/SETTINGS/
        /// PRIORITY/empty DATA/unknown/…); over → `error.EnhanceYourCalm`.
        max_unproductive_frames: u32 = 1024,
        hpack_huffman: hpack.Encoder.HuffmanMode = .auto,
        /// Server: read PRIORITY_UPDATE frames (RFC 9218); a frame of an unknown
        /// type otherwise.
        priority_updates: bool = false,
    };

    pub fn init(gpa: Allocator, role: Role, options: Options) Connection {
        return .{
            .gpa = gpa,
            .role = role,
            .local_settings = options.settings,
            .hpack_enc = .init(gpa, .{
                // Bounded by the peer default (4096) until its SETTINGS
                // raises/lowers it — see applySettings.
                .max_table_size = hpack.default_max_table_size,
                .huffman = options.hpack_huffman,
            }),
            .hpack_dec = .init(gpa, .{
                .max_table_size = options.settings.header_table_size,
                .max_header_list_size = options.settings.max_header_list_size orelse
                    hpack.default_max_header_list_size,
            }),
            .conn_recv_window = default_initial_window_size,
            .next_local_stream_id = if (role == .client) 1 else 2,
            .preface_pending = role == .server,
            .max_header_block = options.max_header_block,
            .max_continuation_frames = options.max_continuation_frames,
            .max_reset_streams = options.max_reset_streams,
            .max_unproductive_frames = options.max_unproductive_frames,
            .priority_updates = options.priority_updates,
        };
    }

    pub fn deinit(c: *Connection) void {
        c.hpack_enc.deinit();
        c.hpack_dec.deinit();
        c.streams.deinit(c.gpa);
        c.early.deinit(c.gpa);
        // Raw frames: request bodies (DATA) and header blocks, credentials
        // included. Zeroed before they go back to an allocator the next
        // connection draws from -- the whole allocation, since compaction
        // leaves consumed bytes past `len`. A safe build's `free` clobbers
        // freed memory anyway; ReleaseFast does not. `zeroize`, not
        // `std.crypto.secureZero` -- see `zeroize.zig`.
        zeroize.zeroize(c.recv_buf.allocatedSlice());
        c.recv_buf.deinit(c.gpa);
        zeroize.zeroize(c.hpack_block.allocatedSlice());
        c.hpack_block.deinit(c.gpa);
        if (c.assembling) |*a| {
            zeroize.zeroize(a.buf.allocatedSlice());
            a.buf.deinit(c.gpa);
        }
        c.* = undefined;
    }

    /// Zero what finished exchanges left in this connection's buffers (frames
    /// already dispatched, the last header block sent), for a connection that
    /// stays open; `deinit` does it for one that ends. A frame received in part
    /// stays, and so do the HPACK tables: both are live protocol state.
    pub fn wipeUsed(c: *Connection) void {
        zeroize.zeroize(c.recv_buf.items[0..c.recv_pos]);
        zeroize.zeroize(c.recv_buf.unusedCapacitySlice());
        // Scratch: `sendHeaders` clears it before it writes.
        zeroize.zeroize(c.hpack_block.allocatedSlice());
    }

    /// Look up a stream (introspection; e.g. for asserting states in tests
    /// and for the server layer's scheduling decisions).
    ///
    /// A closed stream is answered from `everExisted` rather than from the
    /// table — `retire` drops the entry as soon as the stream closes, so the
    /// table holds live streams only. The windows of a closed stream are
    /// reported as zero because nothing can be spent on one.
    pub fn stream(c: *const Connection, id: u31) ?Stream {
        if (c.streams.get(id)) |s| return s;
        if (!c.everExisted(id)) return null;
        return .{ .id = id, .state = .closed, .send_window = 0, .recv_window = 0 };
    }

    /// A header block on `st`, sent or received, seen from its pseudo-header
    /// fields, which come first (§8.3). `answer`: the server's. What a client
    /// says never opens a tunnel, or it could reset requests uncounted.
    fn noteTunnel(st: *Stream, answer: bool, fields: []const hpack.Field) void {
        if (answer != (st.tunnel == .asked)) return;
        for (fields) |f| {
            if (f.name.len == 0 or f.name[0] != ':') return;
            if (answer) {
                if (std.mem.eql(u8, f.name, ":status") and f.value.len == 3 and f.value[0] == '2') st.tunnel = .open;
            } else {
                if (std.mem.eql(u8, f.name, ":method") and std.mem.eql(u8, f.value, "CONNECT")) st.tunnel = .asked;
            }
        }
    }

    /// Whether an id that is ABSENT from `streams` was once open (closed) or
    /// was never created (idle). §5.1 needs the two told apart on every
    /// receive path, and this is what lets the table forget closed streams.
    ///
    /// ⚠ **This replaces a table entry with arithmetic, and that is the whole
    /// point.** The table used to keep every stream ever created so the two
    /// cases could be distinguished by presence, which made per-connection
    /// memory grow without bound: measured at ~48 B per request served,
    /// never released, on a connection that lives as long as the peer keeps
    /// it. The two watermarks below were already maintained for §5.1.1, so
    /// nothing new is tracked — the entry was simply redundant.
    fn everExisted(c: *const Connection, id: u31) bool {
        if (id == 0) return false;
        // Odd ids are client-initiated (§5.1.1), so "ours" depends on role.
        const is_local = (id % 2 == 1) == (c.role == .client);
        return if (is_local)
            id < c.next_local_stream_id
        else
            id <= c.highest_remote_stream_id;
    }

    /// Forget a stream. Call only once every `*Stream` taken for the current
    /// frame has been finished with, of this stream or any other: the map may
    /// be rehashed here, which moves the entries.
    fn retire(c: *Connection, id: u31) void {
        if (!c.streams.remove(id)) return;
        // std's map leaves a tombstone where an entry was removed and never
        // rehashes by itself, so on a long connection the table would have no
        // free slot left and every new stream and every miss would walk all of
        // it. Rehash in place once an eighth of the capacity was removed.
        c.streams_removed += 1;
        if (c.streams_removed <= c.streams.capacity() / 8) return;
        c.streams.rehash(std.hash_map.AutoContext(u32){});
        c.streams_removed = 0;
    }

    /// Retire `id` if the table says it is closed. The lookup is what makes
    /// this safe to call unconditionally at the tail of a frame handler.
    fn retireIfClosed(c: *Connection, id: u31) void {
        const st = c.streams.getPtr(id) orelse return;
        if (st.state == .closed) c.retire(id);
    }

    /// `window`: what its receive window held.
    fn noteResetByUs(c: *Connection, id: u31, window: i64) void {
        c.reset_by_us[c.reset_by_us_next] = id;
        c.reset_by_us_window[c.reset_by_us_next] = @intCast(std.math.clamp(window, 0, max_window_size));
        c.reset_by_us_next = (c.reset_by_us_next + 1) % reset_ring_len;
    }

    fn wasResetByUs(c: *const Connection, id: u31) bool {
        return id != 0 and std.mem.findScalar(u31, &c.reset_by_us, id) != null;
    }

    /// DATA of `len` octets, padding included, for a stream we reset: whether
    /// the window it had pays for it.
    fn sentBeforeReset(c: *Connection, id: u31, len: u32) bool {
        const left = &c.reset_by_us_window[std.mem.findScalar(u31, &c.reset_by_us, id).?];
        if (len > left.*) return false;
        left.* -= @intCast(len);
        return true;
    }

    /// Give back the connection-window credit of DATA we received and
    /// threw away (§6.9): nothing will ever consume those octets.
    fn creditDiscarded(c: *Connection, out: *std.ArrayList(u8), len: u32) Allocator.Error!void {
        if (len == 0) return;
        c.conn_recv_window += len;
        try appendWindowUpdate(c.gpa, out, 0, @intCast(len));
    }

    /// Give back the padding of DATA (Pad Length octet included): it is
    /// charged to both windows (§6.1), but the `data` event does not show it,
    /// so whoever gives back what it consumed cannot. Asked on every DATA frame
    /// while some is owed; `shouldSendCredit` keeps padded frames from being
    /// answered one by one. Kept apart from the credit of the data: either waits
    /// only while it is smaller than what the peer may still send, so together
    /// they leave the peer a third of the window.
    fn creditPadding(c: *Connection, out: *std.ArrayList(u8), id: u31, st: *Stream, last: bool) Allocator.Error!void {
        if (c.conn_pad_owed != 0)
            try c.returnPadding(out, 0, default_initial_window_size, &c.conn_recv_window, &c.conn_pad_owed);
        if (st.pad_owed != 0 and !last)
            try c.returnPadding(out, id, c.local_settings.initial_window_size, &st.recv_window, &st.pad_owed);
    }

    fn returnPadding(c: *Connection, out: *std.ArrayList(u8), id: u31, full: u32, window: *i64, owed: *u32) Allocator.Error!void {
        if (!shouldSendCredit(owed.*, full, window.*)) return;
        // A window its user has filled up since has the padding in it.
        const n: u32 = @intCast(@min(owed.*, max_window_size - window.*));
        owed.* = 0;
        if (n == 0) return;
        try appendWindowUpdate(c.gpa, out, id, @intCast(n));
        window.* += n;
    }

    // ── send side ───────────────────────────────────────────────────────────

    /// Errors from local send calls. These are caller bugs or local limits
    /// (e.g. flow-control exhaustion needing backpressure), not peer
    /// protocol violations.
    pub const SendError = error{
        /// No such stream (never created, or peer/state unknown).
        InvalidStream,
        /// Stream state does not permit sending this (§5.1).
        StreamNotWritable,
        /// Connection or stream send window has no room; wait for
        /// WINDOW_UPDATE and retry (§5.2).
        WindowExhausted,
        /// `startStream`: the 31-bit locally-initiated stream-id space is
        /// used up (§5.1.1); open a new connection.
        StreamIdsExhausted,
        /// `startStream` on a server connection: servers answer on peer
        /// streams and never open one.
        WrongRole,
        /// `sendWindowUpdate` with an increment of 0 (§6.9).
        InvalidIncrement,
        /// `sendWindowUpdate` would raise a receive window past 2^31-1
        /// (§6.9.1).
        WindowOverflow,
    } || EncodeError;

    /// §3.4 connection preface: client magic (client role) + our SETTINGS.
    /// Call once, before anything else is sent.
    pub fn sendPreface(c: *Connection, out: *std.ArrayList(u8)) Allocator.Error!void {
        if (c.role == .client) try out.appendSlice(c.gpa, preface);
        try encodeSettings(c.gpa, out, c.local_settings);
    }

    /// Open a new locally-initiated stream (client request) and send its
    /// header block. Returns the stream id (§5.1.1: odd, monotonic).
    /// Fails with `error.StreamIdsExhausted` once the id space is used up.
    /// Client role only: a server connection gets `error.WrongRole`.
    pub fn startStream(
        c: *Connection,
        out: *std.ArrayList(u8),
        fields: []const hpack.Field,
        end_stream: bool,
    ) SendError!u31 {
        // servers respond on peer streams
        if (c.role != .client) return error.WrongRole;
        const id = c.next_local_stream_id;
        const next = std.math.add(u31, id, 2) catch return error.StreamIdsExhausted;
        c.next_local_stream_id = next;
        try c.streams.put(c.gpa, id, .{
            .id = id,
            .state = .open,
            .send_window = c.remote_settings.initial_window_size,
            .recv_window = c.local_settings.initial_window_size,
        });
        // The peer never hears of this id; it may be left out (§5.1.1).
        errdefer c.retire(id);
        try c.sendHeaders(out, id, fields, end_stream);
        return id;
    }

    /// HPACK-encode `fields` and emit HEADERS (+ CONTINUATIONs when the
    /// block exceeds the peer's SETTINGS_MAX_FRAME_SIZE, §4.3/§6.10) on an
    /// existing stream. Servers use this for responses and trailers. On an
    /// error `out` is as before, and the connection can go on.
    pub fn sendHeaders(
        c: *Connection,
        out: *std.ArrayList(u8),
        stream_id: u31,
        fields: []const hpack.Field,
        end_stream: bool,
    ) SendError!void {
        const st = c.streams.getPtr(stream_id) orelse
            return if (c.everExisted(stream_id))
                error.StreamNotWritable // closed and retired
            else
                error.InvalidStream;
        switch (st.state) {
            .open, .half_closed_remote => {},
            else => return error.StreamNotWritable,
        }
        const block = &c.hpack_block;
        block.clearRetainingCapacity();
        const before = out.items.len;
        errdefer {
            out.shrinkRetainingCapacity(before);
            // The peer does not see what this block put into the dynamic table:
            // both ends start again with an empty one (RFC 7541 §4.2).
            const max = c.hpack_enc.table.max_size;
            c.hpack_enc.setMaxTableSize(0);
            c.hpack_enc.setMaxTableSize(max);
        }
        try c.hpack_enc.encodeBlock(fields, block);

        // `remote_settings` is a pub field: a hand-set 0 must not spin.
        const max_frag: usize = @max(1, c.remote_settings.max_frame_size);
        var off: usize = 0;
        var first = true;
        while (true) {
            const n = @min(block.items.len - off, max_frag);
            const frag = block.items[off..][0..n];
            off += n;
            const last = off == block.items.len;
            if (first) {
                try encodeHeaders(c.gpa, out, stream_id, frag, .{
                    .end_stream = end_stream,
                    .end_headers = last,
                });
                first = false;
            } else {
                try encodeContinuation(c.gpa, out, stream_id, frag, last);
            }
            if (last) break;
        }
        noteTunnel(st, c.role == .server, fields);
        if (end_stream) {
            sendEndStream(st);
            c.retireIfClosed(stream_id);
        }
    }

    /// Send DATA, split across frames per the peer's SETTINGS_MAX_FRAME_SIZE
    /// and charged against both flow-control windows (§5.2). Fails with
    /// `WindowExhausted` when `data` does not fit — the caller implements
    /// backpressure/queueing on top. On any error `out` is as before.
    pub fn sendData(
        c: *Connection,
        out: *std.ArrayList(u8),
        stream_id: u31,
        data: []const u8,
        end_stream: bool,
    ) SendError!void {
        const before = out.items.len;
        errdefer out.shrinkRetainingCapacity(before); // no frame without its charge
        return c.dataFrames(ListSink, .{ .gpa = c.gpa, .out = out }, stream_id, data, end_stream);
    }

    pub const WriteDataError = SendError || std.Io.Writer.Error;

    /// `sendData` straight into a writer: the same checks, frame split and
    /// flow-control/state accounting, the same frames on the wire -- but
    /// each frame is written to `w` as its 9-octet header followed by the
    /// caller's own slice of `data`, which is never copied into a list
    /// first. For a large payload over a buffered socket or TLS writer that
    /// is one copy fewer: the bytes go from `data` to the writer's sink.
    ///
    /// Ordering is the caller's: anything it staged with the list-based
    /// `send*` calls must reach `w` before this, or the frames go out of
    /// order. On `WindowExhausted`/`InvalidStream`/`StreamNotWritable`
    /// nothing is written. On `WriteFailed` a frame may be partly written
    /// and the windows are not charged: the connection's byte stream is
    /// broken and it must not be used further.
    pub fn writeData(
        c: *Connection,
        w: *std.Io.Writer,
        stream_id: u31,
        data: []const u8,
        end_stream: bool,
    ) WriteDataError!void {
        return c.dataFrames(WriterSink, .{ .w = w }, stream_id, data, end_stream);
    }

    /// `sendData` without the copy, for a caller that writes later: the same
    /// checks and accounting, and the frames in `lent` as their heads and
    /// slices of `data`. Fails with `FrameTooLarge`, nothing charged, when
    /// `data` takes more frames than `lent` has left.
    pub fn lendData(
        c: *Connection,
        lent: *LentData,
        stream_id: u31,
        data: []const u8,
        end_stream: bool,
    ) SendError!void {
        const before = lent.len;
        errdefer lent.len = before;
        return c.dataFrames(LentSink, .{ .lent = lent }, stream_id, data, end_stream);
    }

    const LentSink = struct {
        lent: *LentData,

        const SinkError = EncodeError;

        fn frame(s: LentSink, stream_id: u31, chunk: []const u8, end_stream: bool) SinkError!void {
            if (s.lent.len == s.lent.frames.len) return error.FrameTooLarge;
            const h: FrameHeader = .{
                .length = @intCast(chunk.len), // <= max_frag <= u32 max
                .frame_type = .data,
                .flags = if (end_stream) Flags.end_stream else 0,
                .stream_id = stream_id,
            };
            s.lent.frames[s.lent.len] = .{ .head = try h.encode(), .payload = chunk };
            s.lent.len += 1;
        }
    };

    /// Where `dataFrames` puts each frame: appended to a list (`sendData`).
    const ListSink = struct {
        gpa: Allocator,
        out: *std.ArrayList(u8),

        const SinkError = EncodeError;

        fn frame(s: ListSink, stream_id: u31, chunk: []const u8, end_stream: bool) SinkError!void {
            try encodeData(s.gpa, s.out, stream_id, chunk, .{ .end_stream = end_stream });
        }
    };

    /// ...or written, header then payload, to a writer (`writeData`).
    const WriterSink = struct {
        w: *std.Io.Writer,

        const SinkError = std.Io.Writer.Error || error{FrameTooLarge};

        fn frame(s: WriterSink, stream_id: u31, chunk: []const u8, end_stream: bool) SinkError!void {
            const h: FrameHeader = .{
                .length = @intCast(chunk.len), // <= max_frag <= u32 max
                .frame_type = .data,
                .flags = if (end_stream) Flags.end_stream else 0,
                .stream_id = stream_id,
            };
            try s.w.writeAll(&(try h.encode()));
            try s.w.writeAll(chunk);
        }
    };

    /// The one implementation behind `sendData` and `writeData`: validate,
    /// split per the peer's SETTINGS_MAX_FRAME_SIZE, hand each frame to
    /// `sink`, then charge both windows and move the stream state.
    fn dataFrames(
        c: *Connection,
        comptime Sink: type,
        sink: Sink,
        stream_id: u31,
        data: []const u8,
        end_stream: bool,
    ) (SendError || Sink.SinkError)!void {
        const st = c.streams.getPtr(stream_id) orelse
            return if (c.everExisted(stream_id))
                error.StreamNotWritable // closed and retired
            else
                error.InvalidStream;
        switch (st.state) {
            .open, .half_closed_remote => {},
            else => return error.StreamNotWritable,
        }
        const len: i64 = @intCast(data.len);
        // A zero-length frame consumes no window, even when the peer drove
        // the window to <= 0 via SETTINGS (§6.9.2).
        if (len > 0 and (len > c.conn_send_window or len > st.send_window)) return error.WindowExhausted;

        // `remote_settings` is a pub field: a hand-set 0 must not spin.
        const max_frag: usize = @max(1, c.remote_settings.max_frame_size);
        var off: usize = 0;
        while (true) {
            const n = @min(data.len - off, max_frag);
            const chunk = data[off..][0..n];
            off += n;
            const last = off == data.len;
            try sink.frame(stream_id, chunk, end_stream and last);
            if (last) break;
        }
        c.conn_send_window -= len;
        st.send_window -= len;
        // We just consumed flow-control credit, so the peer's next
        // WINDOW_UPDATE is replenishing something real (see the
        // `.window_update` dispatch arm's flood accounting).
        c.data_sent_since_window_update = true;
        c.window_updates_due +|= windowUpdatesFor(data.len, max_frag);
        if (end_stream) {
            sendEndStream(st);
            c.retireIfClosed(stream_id);
        }
    }

    /// Grant the peer `increment` more octets (§6.9); stream_id 0 = the
    /// connection window. Updates our receive accounting to match.
    /// `increment` must be > 0 (`error.InvalidIncrement`) and the resulting
    /// receive window must stay <= 2^31-1 (§6.9.1, `error.WindowOverflow`);
    /// on any error nothing changes and nothing is written: the frame's room
    /// is taken before a window is raised, or credit that found no memory
    /// would be credit the peer never hears of.
    pub fn sendWindowUpdate(
        c: *Connection,
        out: *std.ArrayList(u8),
        stream_id: u31,
        increment: u31,
    ) SendError!void {
        if (increment == 0) return error.InvalidIncrement;
        try out.ensureUnusedCapacity(c.gpa, window_update_len);
        if (stream_id == 0) {
            if (c.conn_recv_window + increment > max_window_size) return error.WindowOverflow;
            c.conn_recv_window += increment;
        } else if (c.streams.getPtr(stream_id)) |st| {
            if (st.recv_window + increment > max_window_size) return error.WindowOverflow;
            st.recv_window += increment;
        } else if (!c.everExisted(stream_id)) {
            return error.InvalidStream;
        }
        // A retired (closed) stream keeps no accounting to update — credit
        // on it can never be spent — but the frame still goes out, which is
        // exactly what happened when closed streams stayed in the table.
        try appendWindowUpdate(c.gpa, out, stream_id, increment);
    }

    /// PING (§6.7); expect a `ping_ack` event with the same payload.
    pub fn sendPing(c: *Connection, out: *std.ArrayList(u8), data: [8]u8) Allocator.Error!void {
        try encodePing(c.gpa, out, data, false);
        c.pings_out +|= 1;
    }

    /// RST_STREAM (§6.4): abort a stream; it transitions to closed.
    pub fn sendRstStream(
        c: *Connection,
        out: *std.ArrayList(u8),
        stream_id: u31,
        code: ErrorCode,
    ) SendError!void {
        if (c.streams.getPtr(stream_id)) |st| {
            const window = st.recv_window;
            st.state = .closed;
            c.retire(stream_id);
            c.noteResetByUs(stream_id, window);
        } else if (!c.everExisted(stream_id)) {
            return error.InvalidStream;
        }
        try encodeRstStream(c.gpa, out, stream_id, code);
    }

    /// GOAWAY (§6.8). `last_stream_id` defaults to the highest
    /// peer-initiated stream we processed.
    pub fn sendGoaway(
        c: *Connection,
        out: *std.ArrayList(u8),
        code: ErrorCode,
        debug: []const u8,
    ) EncodeError!void {
        // §6.8: a later GOAWAY must not raise the last-stream-id an earlier
        // one announced (refused streams still raise the high-water mark).
        const last = if (c.goaway_sent) |prev| @min(prev, c.highest_remote_stream_id) else c.highest_remote_stream_id;
        c.goaway_sent = last;
        try encodeGoaway(c.gpa, out, last, code, debug);
    }

    /// §5.4.2 stream-error recovery: when the last `recv` failure was
    /// stream-scoped, close the offending stream, clear the violation and
    /// return it — the caller answers with RST_STREAM (carrying the
    /// returned code) and may keep using the connection, including calling
    /// `recv` again to drain frames already buffered behind the bad one.
    /// Returns null (and changes nothing) for connection-scoped violations,
    /// which stay fatal (§5.4.1: GOAWAY and close).
    pub fn recoverStreamError(c: *Connection) ?Violation {
        const v = c.violation orelse return null;
        if (v.scope != .stream) return null;
        // A stream that is gone had at most a whole window: it may be one we
        // reset so long ago that it is forgotten.
        var window: i64 = c.local_settings.initial_window_size;
        if (c.streams.getPtr(v.stream_id)) |st| {
            window = st.recv_window;
            st.state = .closed;
            c.retire(v.stream_id);
        }
        // The caller answers with RST_STREAM: what the peer still has in
        // flight for this stream is ignored from here on (§5.1).
        c.noteResetByUs(v.stream_id, window);
        // CVE-2023-44487: a stream we must reset counts against the same
        // budget as peer resets — a peer forcing us to reset stream after
        // stream is doing the rapid-reset dance in reverse. The next
        // `recv` call fails with `error.EnhanceYourCalm` once exceeded.
        c.reset_streams += 1;
        c.violation = null;
        return v;
    }

    // ── receive side ────────────────────────────────────────────────────────

    pub const RecvError = Error || Allocator.Error;

    /// Consume raw connection bytes (any chunking — partial frames are
    /// buffered). Appends semantic events to `events` and auto-queues
    /// protocol replies (SETTINGS ACK, PING ACK) into `out`. On a protocol
    /// violation returns the typed error, with scope/stream/code detail in
    /// `violation`; the connection is then dead — send the matching
    /// GOAWAY/RST_STREAM and close.
    pub fn recv(
        c: *Connection,
        bytes: []const u8,
        out: *std.ArrayList(u8),
        events: *std.ArrayList(Event),
    ) RecvError!void {
        if (c.violation) |v| {
            // Dead connection; repeat the original violation class.
            _ = v;
            return error.ProtocolError;
        }
        // CVE-2023-44487 rapid reset: too many streams reset before
        // completion (peer RST_STREAMs and/or our own error recoveries).
        if (c.reset_streams > c.max_reset_streams)
            return c.fail(.connection, 0, error.EnhanceYourCalm);
        // Compact the consumed prefix, then buffer the new bytes. Event
        // slices handed out by the previous recv() die here — documented.
        if (c.recv_pos > 0) {
            const remaining = c.recv_buf.items.len - c.recv_pos;
            @memmove(c.recv_buf.items[0..remaining], c.recv_buf.items[c.recv_pos..]);
            c.recv_buf.shrinkRetainingCapacity(remaining);
            c.recv_pos = 0;
        }
        try zeroize.appendSliceWiped(c.gpa, &c.recv_buf, bytes);

        if (c.preface_pending) {
            if (c.recv_buf.items.len < preface.len) return;
            if (!std.mem.eql(u8, c.recv_buf.items[0..preface.len], preface))
                return c.fail(.connection, 0, error.ProtocolError);
            c.recv_pos = preface.len;
            c.preface_pending = false;
        }

        while (c.recv_buf.items.len - c.recv_pos >= frame_header_len) {
            const head = FrameHeader.decode(c.recv_buf.items[c.recv_pos..][0..frame_header_len]);
            if (head.length > c.local_settings.max_frame_size)
                return c.fail(.connection, head.stream_id, error.FrameSizeError);
            if (c.recv_buf.items.len - c.recv_pos < frame_header_len + head.length) return;
            const payload = c.recv_buf.items[c.recv_pos + frame_header_len ..][0..head.length];
            c.recv_pos += frame_header_len + head.length;
            try c.handleFrame(head, payload, out, events);
        }
    }

    /// The peer has begun a header block and not ended it: a part of its first
    /// frame is here, or CONTINUATION is to follow. Nothing else can come on the
    /// connection until it ends (§4.3). A part too short to say what frame it
    /// is does not count, a part of the client's preface does.
    pub fn blockBegun(c: *const Connection) bool {
        if (c.assembling != null) return true;
        const rest = c.recv_buf.items[c.recv_pos..];
        if (c.preface_pending) return rest.len != 0;
        if (rest.len < 4) return false;
        const t = rest[3];
        return t == @backingInt(FrameType.headers) or t == @backingInt(FrameType.continuation);
    }

    /// The DATA frame that has begun and is not whole: its stream, and how many
    /// octets of its data are here, padding not counted. Null: what is not whole
    /// is another frame, or nothing.
    pub fn dataBegun(c: *const Connection) ?struct { stream_id: u31, octets: usize } {
        const rest = c.recv_buf.items[c.recv_pos..];
        if (c.preface_pending or rest.len < frame_header_len) return null;
        const h = FrameHeader.decode(rest[0..frame_header_len]);
        if (h.frame_type != .data) return null;
        var here = rest.len - frame_header_len;
        var whole: usize = h.length;
        if (h.flags & Flags.padded != 0) {
            whole -|= 1 + @as(usize, if (here == 0) 0 else rest[frame_header_len]);
            here -|= 1;
        }
        return .{ .stream_id = h.stream_id, .octets = @min(here, whole) };
    }

    fn handleFrame(
        c: *Connection,
        h: FrameHeader,
        payload: []const u8,
        out: *std.ArrayList(u8),
        events: *std.ArrayList(Event),
    ) RecvError!void {
        // §6.10/§4.3: an unfinished header block admits nothing but its own
        // CONTINUATION — any other frame is a connection PROTOCOL_ERROR.
        if (c.assembling) |a| {
            if (h.frame_type != .continuation or h.stream_id != a.stream_id)
                return c.fail(.connection, h.stream_id, error.ProtocolError);
        }
        if ((h.frame_type == .headers or h.frame_type == .continuation) and h.flags & Flags.end_headers != 0) c.blocks +%= 1;
        // §3.4: the peer's first frame must be its SETTINGS.
        var handshake_settings = false;
        if (c.first_settings_pending) {
            if (h.frame_type != .settings or h.flags & Flags.ack != 0)
                return c.fail(.connection, h.stream_id, error.ProtocolError);
            c.first_settings_pending = false;
            handshake_settings = true;
        }

        // RFC 9218 §7.1: only a client sends it.
        if (h.frame_type == .priority_update and c.role == .server and !c.priority_updates) return c.noteUnproductive();

        const frame = parseFrame(h, payload) catch |err| {
            // Scope per §6.3 (PRIORITY length: stream error) and §6.9 (zero
            // increment on a stream: stream error); everything else is a
            // connection error.
            const scope: @FieldType(Violation, "scope") = switch (h.frame_type) {
                // §6.3: a bad PRIORITY length is a stream error -- but a
                // PRIORITY on stream 0 is a connection error, and answering
                // it with RST_STREAM(0) is itself a protocol violation the
                // peer will tear the connection down over.
                .priority => if (h.stream_id == 0) .connection else .stream,
                .window_update => if (h.stream_id != 0 and err == error.ProtocolError)
                    .stream
                else
                    .connection,
                else => .connection,
            };
            return c.fail(scope, h.stream_id, err);
        };

        switch (frame) {
            .data => |d| {
                const st = c.streams.getPtr(d.stream_id) orelse {
                    if (!c.everExisted(d.stream_id))
                        return c.fail(.connection, d.stream_id, error.ProtocolError); // idle (§6.1)
                    // Closed and retired. §6.9: DATA counts against the
                    // CONNECTION window whatever the stream's state, so the
                    // charge happens before the stream error — otherwise a
                    // peer could drain our window for free by racing the
                    // close.
                    if (h.length > c.conn_recv_window)
                        return c.fail(.connection, 0, error.FlowControlError);
                    c.conn_recv_window -= h.length;
                    // …and discarded, so the credit goes straight back
                    // (§6.9: or the connection window leaks shut, one
                    // abandoned stream at a time).
                    try c.creditDiscarded(out, h.length);
                    // A stream we reset: the peer sent this before it knew
                    // (§5.1, ignored). More than its window let it send, or
                    // frames with nothing in them, are a flood.
                    if (c.wasResetByUs(d.stream_id)) {
                        if (d.data.len != 0 and c.sentBeforeReset(d.stream_id, h.length)) return;
                        return c.noteUnproductive();
                    }
                    return c.fail(.stream, d.stream_id, error.StreamClosed);
                };
                // Flow control charges the whole payload incl. padding (§6.1).
                if (h.length > c.conn_recv_window)
                    return c.fail(.connection, 0, error.FlowControlError);
                if (h.length > st.recv_window) {
                    // Discarded, and charged to the connection all the same:
                    // the peer did (§6.9).
                    c.conn_recv_window -= h.length;
                    try c.creditDiscarded(out, h.length);
                    return c.fail(.stream, d.stream_id, error.FlowControlError);
                }
                c.conn_recv_window -= h.length;
                st.recv_window -= h.length;
                const padding = h.length - @as(u32, @intCast(d.data.len));
                c.conn_pad_owed += padding;
                st.pad_owed += padding;
                switch (st.state) {
                    .open, .half_closed_local => {},
                    else => {
                        c.conn_pad_owed -= padding; // all of it goes back here
                        try c.creditDiscarded(out, h.length); // discarded (§6.9)
                        return c.fail(.stream, d.stream_id, error.StreamClosed);
                    },
                }
                // Zero-length DATA without END_STREAM makes no progress —
                // an empty-frame flood burns the unproductive budget.
                if (d.data.len == 0 and !d.end_stream)
                    try c.noteUnproductive()
                else
                    c.unproductive_frames = 0;
                try c.creditPadding(out, d.stream_id, st, d.end_stream);
                if (d.end_stream) recvEndStream(st);
                try events.append(c.gpa, .{ .data = .{
                    .stream_id = d.stream_id,
                    .data = d.data,
                    .end_stream = d.end_stream,
                } });
                // `st` dies here.
                if (d.end_stream) c.retireIfClosed(d.stream_id);
            },
            .headers => |hd| {
                if (c.streams.getPtr(hd.stream_id)) |st| {
                    switch (st.state) {
                        .open, .half_closed_local => {},
                        .reserved_remote => st.state = .half_closed_local,
                        else => {
                            try c.dropHeaderBlock(hd.stream_id, hd.fragment, hd.end_headers, hd.end_stream);
                            return c.fail(.stream, hd.stream_id, error.StreamClosed);
                        },
                    }
                    // On a server a second client HEADERS can only be the
                    // trailer section, and trailers end the stream: without
                    // END_STREAM it is malformed (§8.1) -- a stream error.
                    if (c.role == .server and st.peer_headers_seen and !hd.end_stream) {
                        try c.dropHeaderBlock(hd.stream_id, hd.fragment, hd.end_headers, hd.end_stream);
                        return c.fail(.stream, hd.stream_id, error.ProtocolError);
                    }
                    const first = !st.peer_headers_seen and hd.stream_id % 2 == 1;
                    st.peer_headers_seen = true;
                    // The first head on a stream a client opened is its answer
                    // (on a server that stream's head was seen when it was
                    // made): progress, also when no body follows, as after a
                    // HEAD or in a 204 or 304. Repeat HEADERS on an existing
                    // stream (trailers at best) are not new work — a trailer
                    // flood on one stream burns the unproductive budget.
                    if (first) c.unproductive_frames = 0 else try c.noteUnproductive();
                } else if (c.everExisted(hd.stream_id)) {
                    if (c.wasResetByUs(hd.stream_id)) {
                        // A stream we reset — a trailer section the peer
                        // sent before it knew (§5.1, ignored). The block is
                        // still decoded and dropped: it moves the HPACK
                        // table both ends share (§4.3).
                        try c.noteUnproductive();
                        if (hd.end_headers)
                            return c.finishHeaderBlock(hd.stream_id, hd.fragment, hd.end_stream, events);
                        return c.beginAssembly(.{
                            .kind = .headers,
                            .stream_id = hd.stream_id,
                            .end_stream = hd.end_stream,
                        }, hd.fragment);
                    }
                    // Closed — either retired after END_STREAM, or implicitly
                    // closed by §5.1.1 when a higher id was opened. The two
                    // cannot be told apart without the table entry this
                    // change exists to drop, and §5.1.1 already answers the
                    // second with a connection PROTOCOL_ERROR, so both get
                    // it. ⚠ That is the ONE wire-visible change here: HEADERS
                    // on a stream closed by END_STREAM used to be a stream
                    // error (STREAM_CLOSED). §5.1 asks for a connection error
                    // in that case too, so this is stricter, not looser — and
                    // no legal flow reaches it, since trailers arrive BEFORE
                    // END_STREAM, not after.
                    return c.fail(.connection, hd.stream_id, error.ProtocolError);
                } else {
                    // New peer-initiated stream: §5.1.1 — clients initiate
                    // odd ids toward a server, monotonically, never reused;
                    // a server may open streams only via PUSH_PROMISE.
                    if (c.role == .client)
                        return c.fail(.connection, hd.stream_id, error.ProtocolError);
                    if (hd.stream_id % 2 == 0 or hd.stream_id <= c.highest_remote_stream_id)
                        return c.fail(.connection, hd.stream_id, error.ProtocolError);
                    c.highest_remote_stream_id = hd.stream_id;
                    c.remote_streams_total +|= 1;
                    c.unproductive_frames = 0; // a new request stream is progress
                    try c.streams.put(c.gpa, hd.stream_id, .{
                        .id = hd.stream_id,
                        .state = .open,
                        .send_window = c.remote_settings.initial_window_size,
                        .recv_window = c.local_settings.initial_window_size,
                        .peer_headers_seen = true,
                    });
                }
                if (hd.priority) |p| {
                    // §5.3.1: a stream cannot depend on itself.
                    if (p.dependency == hd.stream_id) {
                        try c.dropHeaderBlock(hd.stream_id, hd.fragment, hd.end_headers, hd.end_stream);
                        return c.fail(.stream, hd.stream_id, error.ProtocolError);
                    }
                    try events.append(c.gpa, .{ .priority = .{
                        .stream_id = hd.stream_id,
                        .priority = p,
                    } });
                }
                if (hd.end_headers) {
                    try c.finishHeaderBlock(hd.stream_id, hd.fragment, hd.end_stream, events);
                } else {
                    try c.beginAssembly(.{
                        .kind = .headers,
                        .stream_id = hd.stream_id,
                        .end_stream = hd.end_stream,
                    }, hd.fragment);
                }
            },
            .priority => |p| {
                // Legal in any state, including idle (§6.3 / RFC 7540 §5.1)
                // — but advisory only, so it burns the unproductive budget.
                try c.noteUnproductive();
                // §5.3.1: a stream cannot depend on itself.
                if (p.priority.dependency == p.stream_id)
                    return c.fail(.stream, p.stream_id, error.ProtocolError);
                try events.append(c.gpa, .{ .priority = .{
                    .stream_id = p.stream_id,
                    .priority = p.priority,
                } });
            },
            .rst_stream => |r| {
                // CVE-2023-44487 rapid reset: a reset of a stream that had
                // not completed (both sides closed) is cancelled work. A
                // retired stream IS a completed one, so it is not.
                if (c.streams.getPtr(r.stream_id)) |st| {
                    const tunnel = st.tunnel == .open;
                    st.state = .closed;
                    c.retire(r.stream_id);
                    if (!tunnel) c.reset_streams += 1;
                    if (c.reset_streams > c.max_reset_streams)
                        return c.fail(.connection, r.stream_id, error.EnhanceYourCalm);
                } else if (!c.everExisted(r.stream_id)) {
                    return c.fail(.connection, r.stream_id, error.ProtocolError); // idle (§6.4)
                } else {
                    // Closed and retired: legal and ignorable (§5.1 grace),
                    // and it must stay bounded — resetting a stream that is
                    // already gone is not work, so it burns the unproductive
                    // budget instead of the rapid-reset one.
                    try c.noteUnproductive();
                }
                try events.append(c.gpa, .{ .stream_reset = .{
                    .stream_id = r.stream_id,
                    .code = r.code,
                } });
            },
            .settings => |s| {
                // SETTINGS beyond the §3.4 handshake one (and every ACK)
                // burn the unproductive budget — a SETTINGS flood makes us
                // re-apply state and emit an ACK per frame.
                if (!handshake_settings) try c.noteUnproductive();
                if (s.ack) {
                    try events.append(c.gpa, .settings_ack);
                } else {
                    try c.applySettings(s.payload);
                    try encodeSettingsAck(c.gpa, out);
                    try events.append(c.gpa, .settings);
                }
            },
            .push_promise => |pp| {
                // §8.4: only servers push; §6.6: recipient must have push
                // enabled and the associated stream must be peer-writable.
                if (c.role == .server or !c.local_settings.enable_push)
                    return c.fail(.connection, pp.stream_id, error.ProtocolError);
                const st = c.streams.getPtr(pp.stream_id) orelse
                    return c.fail(.connection, pp.stream_id, error.ProtocolError);
                switch (st.state) {
                    .open, .half_closed_local => {},
                    else => return c.fail(.connection, pp.stream_id, error.ProtocolError),
                }
                // §5.1.1: server-promised ids are even and monotonic.
                if (pp.promised_id % 2 != 0 or pp.promised_id <= c.highest_remote_stream_id)
                    return c.fail(.connection, pp.promised_id, error.ProtocolError);
                c.highest_remote_stream_id = pp.promised_id;
                try c.streams.put(c.gpa, pp.promised_id, .{
                    .id = pp.promised_id,
                    .state = .reserved_remote,
                    .send_window = c.remote_settings.initial_window_size,
                    .recv_window = c.local_settings.initial_window_size,
                });
                if (pp.end_headers) {
                    try c.finishPushPromise(pp.stream_id, pp.promised_id, pp.fragment, events);
                } else {
                    try c.beginAssembly(.{
                        .kind = .push_promise,
                        .stream_id = pp.stream_id,
                        .promised_id = pp.promised_id,
                    }, pp.fragment);
                }
            },
            .ping => |p| {
                // PING flood guard: still answered while under budget, but
                // a peer pinging faster than it does real work gets CALM
                // before we amplify its bytes any further.
                // An answer we asked for costs the peer nothing: a connection
                // that is only kept alive would else use up its budget.
                if (p.ack and c.pings_out != 0) c.pings_out -= 1 else try c.noteUnproductive();
                if (p.ack) {
                    try events.append(c.gpa, .{ .ping_ack = .{ .data = p.data } });
                } else {
                    try encodePing(c.gpa, out, p.data, true);
                    try events.append(c.gpa, .{ .ping = .{ .data = p.data } });
                }
            },
            .goaway => |g| {
                // Same no-progress accounting as every sibling frame arm
                // (PING twelve lines up, SETTINGS, PRIORITY, …): a peer can
                // stream GOAWAY frames indefinitely, each parsed and
                // appended as an event, and none of that is progress on
                // the connection. Confirmed A1 http F16 2026-09-11.
                try c.noteUnproductive();
                c.goaway_recv = g.last_stream_id;
                try events.append(c.gpa, .{ .goaway = .{
                    .last_stream_id = g.last_stream_id,
                    .code = g.code,
                    .debug = g.debug,
                } });
            },
            .window_update => |wu| {
                // WINDOW_UPDATE used to be the one no-progress frame class
                // outside the flood budget: PING, SETTINGS, PRIORITY,
                // zero-length DATA, repeat HEADERS and unknown types all
                // charge it, while a `WINDOW_UPDATE(0, +1)` flood was free.
                // The only bound left was §6.9.1's 2^31 ceiling — ~27 GB of
                // wire at 13 bytes a frame, i.e. a bound no attacker reaches
                // and no operator wants to rely on (CVE-2023-44487 is the
                // shape: cheap frames that cost the server real work).
                //
                // "Progress" here is asymmetric on purpose: a WINDOW_UPDATE
                // that replenishes credit we actually SPENT (`sendData` set
                // the flag) is the flow-control loop working, and a long
                // download — where the peer sends nothing but WINDOW_UPDATEs
                // for minutes — must not be mistaken for a flood. A grant to
                // a CLOSED stream can never be spent, so it is never
                // progress.
                //
                // Not progress is not yet a flood: a peer may give back each
                // small frame by itself, and it does so in one burst when it
                // discards what was on its way to a stream it closed. So a
                // grant that the DATA we sent accounts for is free, and only
                // one beyond that is charged like its siblings. (Until
                // 2027-01-02 every grant but the first was charged; a client
                // that closed a tunnel with 1025 small packets in flight
                // lost the connection.)
                var replenishes_spent_credit = false;
                if (wu.stream_id == 0) {
                    c.conn_send_window += wu.increment;
                    if (c.conn_send_window > max_window_size)
                        return c.fail(.connection, 0, error.FlowControlError); // §6.9.1
                    replenishes_spent_credit = c.data_sent_since_window_update;
                } else if (c.streams.getPtr(wu.stream_id)) |st| {
                    if (st.state != .closed) {
                        st.send_window += wu.increment;
                        if (st.send_window > max_window_size)
                            return c.fail(.stream, wu.stream_id, error.FlowControlError);
                        replenishes_spent_credit = c.data_sent_since_window_update;
                    } // closed: ignore (§5.1 short-lived-frame grace) — and never productive
                } else if (!c.everExisted(wu.stream_id)) {
                    return c.fail(.connection, wu.stream_id, error.ProtocolError); // idle
                } // closed and retired: same grace, same lack of progress
                const due = c.window_updates_due != 0;
                c.window_updates_due -|= 1;
                if (replenishes_spent_credit) {
                    c.data_sent_since_window_update = false;
                    c.unproductive_frames = 0;
                } else if (!due) {
                    try c.noteUnproductive();
                }
                try events.append(c.gpa, .{ .window_update = .{
                    .stream_id = wu.stream_id,
                    .increment = wu.increment,
                } });
            },
            .continuation => |ct| {
                // CONTINUATION with no block in progress (§6.10).
                if (c.assembling == null)
                    return c.fail(.connection, ct.stream_id, error.ProtocolError);
                const a = &c.assembling.?;
                // CVE-2024-27316 CONTINUATION flood: bound the frame count
                // (zero-length frames dodge the size cap below) and the
                // reassembled size. Connection-scoped — §4.3: the header
                // block is part of the shared HPACK compression context.
                a.frames += 1;
                if (a.frames > c.max_continuation_frames)
                    return c.fail(.connection, ct.stream_id, error.EnhanceYourCalm);
                if (a.buf.items.len + ct.fragment.len > c.max_header_block)
                    return c.fail(.connection, ct.stream_id, error.EnhanceYourCalm);
                try zeroize.appendSliceWiped(c.gpa, &a.buf, ct.fragment);
                if (ct.end_headers) {
                    var done = c.assembling.?;
                    c.assembling = null;
                    // The block carries the request's header fields
                    // (Authorization, cookies): zero it before the free.
                    defer {
                        zeroize.zeroize(done.buf.allocatedSlice());
                        done.buf.deinit(c.gpa);
                    }
                    switch (done.kind) {
                        .headers => try c.finishHeaderBlock(
                            done.stream_id,
                            done.buf.items,
                            done.end_stream,
                            events,
                        ),
                        .push_promise => try c.finishPushPromise(
                            done.stream_id,
                            done.promised_id,
                            done.buf.items,
                            events,
                        ),
                    }
                }
            },
            // §4.1: ignore frames of unknown type — but an ignored frame is
            // still parse work, so a flood of them burns the budget.
            .unknown => try c.noteUnproductive(),
            .priority_update => |p| {
                if (c.role == .client) return c.fail(.connection, 0, error.ProtocolError);
                try c.noteUnproductive();
                try c.priorityUpdate(p.prioritized, p.value, events);
            },
        }
    }

    /// RFC 9218 §7.1, server.
    fn priorityUpdate(c: *Connection, id: u31, value: []const u8, events: *std.ArrayList(Event)) RecvError!void {
        // A push stream: we open none, so it is idle.
        if (id % 2 == 0) return c.fail(.connection, 0, error.ProtocolError);
        const p = rfc9218.parse(value);
        if (id <= c.highest_remote_stream_id) {
            // Of a stream that is over there is nothing to order.
            if (p != null and c.streams.contains(id)) try events.append(c.gpa, .{ .priority_update = .{ .stream_id = id, .priority = p.? } });
            return;
        }
        for (c.early.items) |*e| if (e.id == id) {
            if (p) |got| e.priority = got;
            return;
        };
        // Those that wait and those that are open are within the limit together.
        if (c.local_settings.max_concurrent_streams) |max| {
            if (c.streams.count() + c.early.items.len >= max) return c.fail(.connection, 0, error.ProtocolError);
        }
        if (c.early.items.len < max_early) try c.early.append(c.gpa, .{ .id = id, .priority = p orelse .{} });
    }

    /// Server: what a PRIORITY_UPDATE said of the request `id` before it came.
    /// To be asked for each new request, in order.
    pub fn takePriority(c: *Connection, id: u31) ?rfc9218.Priority {
        var found: ?rfc9218.Priority = null;
        var i: usize = 0;
        while (i < c.early.items.len) {
            const e = c.early.items[i];
            // A lower one will not come any more (RFC 9113 §5.1.1).
            if (e.id > id) {
                i += 1;
                continue;
            }
            if (e.id == id) found = e.priority;
            _ = c.early.swapRemove(i);
        }
        return found;
    }

    // ── internals ───────────────────────────────────────────────────────────

    /// Charge one no-progress frame against the flood budget; breach it and
    /// the connection dies with `error.EnhanceYourCalm` (§5.4.1 GOAWAY).
    fn noteUnproductive(c: *Connection) Error!void {
        c.unproductive_frames += 1;
        if (c.unproductive_frames > c.max_unproductive_frames)
            return c.fail(.connection, 0, error.EnhanceYourCalm);
    }

    /// Record the violation detail and hand back the typed error.
    fn fail(
        c: *Connection,
        scope: @FieldType(Violation, "scope"),
        stream_id: u31,
        err: Error,
    ) Error {
        c.violation = .{ .scope = scope, .stream_id = stream_id, .code = errorCode(err) };
        return err;
    }

    fn beginAssembly(c: *Connection, a: Assembly, first_fragment: []const u8) RecvError!void {
        std.debug.assert(c.assembling == null);
        if (first_fragment.len > c.max_header_block)
            return c.fail(.connection, a.stream_id, error.EnhanceYourCalm);
        var started = a;
        try zeroize.appendSliceWiped(c.gpa, &started.buf, first_fragment);
        c.assembling = started;
    }

    /// A HEADERS frame is about to be refused with a stream error. Its
    /// header block must still move the HPACK table both ends share
    /// (§4.3, RFC 9113), so decode and drop it (END_HEADERS set) or start
    /// assembling it (CONTINUATIONs follow; `recoverStreamError` retires the
    /// stream, so `finishHeaderBlock` then decodes and drops it).
    fn dropHeaderBlock(
        c: *Connection,
        stream_id: u31,
        fragment: []const u8,
        end_headers: bool,
        end_stream: bool,
    ) RecvError!void {
        if (!end_headers) return c.beginAssembly(.{
            .kind = .headers,
            .stream_id = stream_id,
            .end_stream = end_stream,
        }, fragment);
        var list = c.hpack_dec.decodeBlock(fragment) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return c.fail(.connection, stream_id, error.CompressionError),
        };
        list.deinit(c.gpa);
    }

    /// Run a complete header block through HPACK, apply END_STREAM, emit
    /// the event. HPACK failures are connection errors: COMPRESSION_ERROR
    /// (§4.3).
    fn finishHeaderBlock(
        c: *Connection,
        stream_id: u31,
        block: []const u8,
        end_stream: bool,
        events: *std.ArrayList(Event),
    ) RecvError!void {
        var list = c.hpack_dec.decodeBlock(block) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return c.fail(.connection, stream_id, error.CompressionError),
        };
        // Only a stream we reset gets here without a table entry: decoded
        // for the HPACK table's sake, then dropped.
        const st = c.streams.getPtr(stream_id) orelse {
            list.deinit(c.gpa);
            return;
        };
        errdefer list.deinit(c.gpa);
        // Here and not with the event: a reset may be behind it in this batch.
        noteTunnel(st, c.role == .client, list.fields);
        if (end_stream) recvEndStream(st);
        try events.append(c.gpa, .{ .headers = .{
            .stream_id = stream_id,
            .headers = list,
            .end_stream = end_stream,
        } });
        if (end_stream) c.retireIfClosed(stream_id);
    }

    fn finishPushPromise(
        c: *Connection,
        stream_id: u31,
        promised_id: u31,
        block: []const u8,
        events: *std.ArrayList(Event),
    ) RecvError!void {
        var list = c.hpack_dec.decodeBlock(block) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return c.fail(.connection, stream_id, error.CompressionError),
        };
        errdefer list.deinit(c.gpa);
        try events.append(c.gpa, .{ .push_promise = .{
            .stream_id = stream_id,
            .promised_id = promised_id,
            .headers = list,
        } });
    }

    /// Validate + apply a peer SETTINGS payload (§6.5.2/§6.5.3).
    fn applySettings(c: *Connection, payload: []const u8) RecvError!void {
        var it: SettingsIterator = .{ .payload = payload };
        while (it.next()) |kv| switch (kv.id) {
            .header_table_size => {
                c.remote_settings.header_table_size = kv.value;
                // Our encoder must fit the peer's table; cap our own memory
                // at the default even if the peer allows more.
                c.hpack_enc.setMaxTableSize(@min(kv.value, hpack.default_max_table_size));
            },
            .enable_push => {
                if (kv.value > 1) return c.fail(.connection, 0, error.ProtocolError);
                c.remote_settings.enable_push = kv.value == 1;
            },
            .max_concurrent_streams => c.remote_settings.max_concurrent_streams = kv.value,
            .initial_window_size => {
                if (kv.value > max_window_size)
                    return c.fail(.connection, 0, error.FlowControlError); // §6.5.2
                // §6.9.2: adjust every stream send window by the delta (may
                // go negative); overflow is a FLOW_CONTROL_ERROR.
                const delta = @as(i64, kv.value) - c.remote_settings.initial_window_size;
                c.remote_settings.initial_window_size = kv.value;
                var streams_it = c.streams.valueIterator();
                while (streams_it.next()) |st| {
                    st.send_window += delta;
                    if (st.send_window > max_window_size)
                        return c.fail(.connection, 0, error.FlowControlError);
                }
            },
            .max_frame_size => {
                if (kv.value < default_max_frame_size or kv.value > max_allowed_frame_size)
                    return c.fail(.connection, 0, error.ProtocolError); // §6.5.2
                c.remote_settings.max_frame_size = kv.value;
            },
            .max_header_list_size => c.remote_settings.max_header_list_size = kv.value,
            // RFC 8441 §3: 0 or 1, and never 0 after 1.
            .enable_connect_protocol => {
                if (kv.value > 1 or (kv.value == 0 and c.remote_settings.enable_connect_protocol))
                    return c.fail(.connection, 0, error.ProtocolError);
                c.remote_settings.enable_connect_protocol = kv.value == 1;
            },
            .no_rfc7540_priorities => {
                if (kv.value > 1) return c.fail(.connection, 0, error.ProtocolError);
                c.remote_settings.no_rfc7540_priorities = kv.value == 1;
            },
            _ => {}, // §6.5.2: ignore unknown parameters
        };
    }

    /// §5.1 transitions on receiving END_STREAM.
    fn recvEndStream(st: *Stream) void {
        st.state = switch (st.state) {
            .open => .half_closed_remote,
            .half_closed_local => .closed,
            else => st.state,
        };
    }

    /// §5.1 transitions on sending END_STREAM.
    fn sendEndStream(st: *Stream) void {
        st.state = switch (st.state) {
            .open => .half_closed_local,
            .half_closed_remote => .closed,
            else => st.state,
        };
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// Decode the single frame in `bytes` (header + payload).
fn parseOne(bytes: []const u8) !Frame {
    const h = FrameHeader.decode(bytes[0..frame_header_len]);
    try testing.expectEqual(bytes.len - frame_header_len, h.length);
    return parseFrame(h, bytes[frame_header_len..]);
}

test "sends without memory: nothing of the frame is left, and nothing is counted" {
    const gpa = testing.allocator;
    const data: [40_000]u8 = @splat('d'); // three frames
    const Kind = enum { data, data_end, headers, ping, reset };
    // Room for nothing more, or for the head of a frame.
    for (std.enums.values(Kind)) |what| for ([_]usize{ 0, frame_header_len }) |room| {
        var i: usize = 0;
        while (true) : (i += 1) {
            var failing: std.testing.FailingAllocator = .init(gpa, .{});
            var c: Connection = .init(failing.allocator(), .client, .{});
            defer c.deinit();
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            const id = try c.startStream(&out, &.{.{ .name = ":method", .value = "POST" }}, false);
            out.shrinkAndFree(failing.allocator(), out.items.len);
            try out.ensureTotalCapacityPrecise(failing.allocator(), out.items.len + room);
            const before = out.items.len;
            const windows = .{ c.conn_send_window, c.stream(id).?.send_window };
            failing.fail_index = failing.alloc_index + i;
            failing.resize_fail_index = failing.resize_index;
            const sent = switch (what) {
                .data, .data_end => c.sendData(&out, id, &data, what == .data_end),
                .headers => c.sendHeaders(&out, id, &.{.{ .name = "x-end", .value = &data }}, true),
                .ping => c.sendPing(&out, @splat(0)),
                .reset => encodeRstStream(failing.allocator(), &out, id, .cancel),
            };
            if (sent) |_| {
                try testing.expect(i != 0);
                break;
            } else |err| try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(before, out.items.len);
            try testing.expectEqual(windows, .{ c.conn_send_window, c.stream(id).?.send_window });
            try testing.expectEqual(.open, c.stream(id).?.state);
        }
    };
}

test "frame header: encode/decode round-trip, reserved bit ignored" {
    const h: FrameHeader = .{
        .length = 0x00abcdef,
        .frame_type = .headers,
        .flags = Flags.end_headers | Flags.end_stream,
        .stream_id = 0x7fff_ffff,
    };
    var wire = try h.encode();
    try testing.expectEqual(h, FrameHeader.decode(&wire));
    // Set the reserved bit on the wire — §4.1: must be ignored on receipt.
    wire[5] |= 0x80;
    try testing.expectEqual(h, FrameHeader.decode(&wire));

    const zero: FrameHeader = .{ .length = 0, .frame_type = .data, .flags = 0, .stream_id = 0 };
    try testing.expectEqual(zero, FrameHeader.decode(&(try zero.encode())));
}

test "DATA: round-trip plain, END_STREAM, padded (0 and max-fit)" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try encodeData(gpa, &out, 3, "hello", .{});
    const plain = try parseOne(out.items);
    try testing.expectEqual(@as(u31, 3), plain.data.stream_id);
    try testing.expectEqualStrings("hello", plain.data.data);
    try testing.expect(!plain.data.end_stream);

    out.clearRetainingCapacity();
    try encodeData(gpa, &out, 5, "", .{ .end_stream = true });
    const fin = try parseOne(out.items);
    try testing.expect(fin.data.end_stream);
    try testing.expectEqual(@as(usize, 0), fin.data.data.len);

    out.clearRetainingCapacity();
    try encodeData(gpa, &out, 7, "padded!", .{ .pad = 0 });
    const pad0 = try parseOne(out.items);
    try testing.expectEqualStrings("padded!", pad0.data.data);
    // On the wire: 9 header + 1 pad-length + 7 data + 0 padding.
    try testing.expectEqual(@as(usize, 17), out.items.len);

    out.clearRetainingCapacity();
    try encodeData(gpa, &out, 7, "x", .{ .pad = 255 });
    const padmax = try parseOne(out.items);
    try testing.expectEqualStrings("x", padmax.data.data);
    try testing.expectEqual(@as(usize, 9 + 1 + 1 + 255), out.items.len);
}

test "DATA: padding >= payload and stream 0 rejected" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    // Pad length 4 but only 3 octets follow the pad-length field.
    try encodeRawFrame(gpa, &out, .data, Flags.padded, 1, &.{ 4, 'a', 'b', 'c' });
    try testing.expectError(error.ProtocolError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .data, Flags.padded, 1, &.{}); // PADDED, empty
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .data, 0, 0, "x"); // stream 0
    try testing.expectError(error.ProtocolError, parseOne(out.items));
}

test "HEADERS: round-trip flags, priority fields, priority+padding" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try encodeHeaders(gpa, &out, 9, "frag", .{ .end_stream = true });
    const plain = try parseOne(out.items);
    try testing.expectEqualStrings("frag", plain.headers.fragment);
    try testing.expect(plain.headers.end_stream);
    try testing.expect(plain.headers.end_headers);
    try testing.expectEqual(@as(?Priority, null), plain.headers.priority);

    out.clearRetainingCapacity();
    const prio: Priority = .{ .exclusive = true, .dependency = 11, .weight = 200 };
    try encodeHeaders(gpa, &out, 9, "frag", .{ .end_headers = false, .priority = prio });
    const withprio = try parseOne(out.items);
    try testing.expect(!withprio.headers.end_headers);
    try testing.expectEqual(prio, withprio.headers.priority.?);
    try testing.expectEqualStrings("frag", withprio.headers.fragment);

    out.clearRetainingCapacity();
    try encodeHeaders(gpa, &out, 9, "frag", .{ .priority = prio, .pad = 6 });
    const both = try parseOne(out.items);
    try testing.expectEqual(prio, both.headers.priority.?);
    try testing.expectEqualStrings("frag", both.headers.fragment);

    // Padding that swallows the priority fields → PROTOCOL_ERROR.
    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .headers, Flags.padded | Flags.priority, 9, &.{ 9, 0, 0, 0, 1, 42, 'x', 'y', 'z' });
    try testing.expectError(error.ProtocolError, parseOne(out.items));
}

test "PRIORITY: round-trip and length check" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    const prio: Priority = .{ .exclusive = false, .dependency = max_window_size, .weight = 0 };
    try encodePriority(gpa, &out, 15, prio);
    const p = try parseOne(out.items);
    try testing.expectEqual(@as(u31, 15), p.priority.stream_id);
    try testing.expectEqual(prio, p.priority.priority);

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .priority, 0, 15, &.{ 0, 0, 0, 1 }); // 4 bytes
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .priority, 0, 0, &.{ 0, 0, 0, 1, 5 }); // stream 0
    try testing.expectError(error.ProtocolError, parseOne(out.items));
}

test "RST_STREAM: round-trip incl. unknown code; length check" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try encodeRstStream(gpa, &out, 5, .cancel);
    const r = try parseOne(out.items);
    try testing.expectEqual(ErrorCode.cancel, r.rst_stream.code);

    out.clearRetainingCapacity();
    try encodeRstStream(gpa, &out, 5, @fromBackingInt(@intCast(0xdeadbeef))); // unknown code survives
    const unk = try parseOne(out.items);
    try testing.expectEqual(@as(u32, 0xdeadbeef), @backingInt(unk.rst_stream.code));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .rst_stream, 0, 5, &.{ 0, 0, 8 }); // 3 bytes
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .rst_stream, 0, 0, &.{ 0, 0, 0, 8 }); // stream 0
    try testing.expectError(error.ProtocolError, parseOne(out.items));
}

test "SETTINGS: round-trip via iterator; ACK; malformed lengths" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try encodeSettings(gpa, &out, .{
        .header_table_size = 8192,
        .enable_push = false,
        .initial_window_size = 100_000,
        .max_frame_size = 32_768,
        .max_concurrent_streams = 128,
        .max_header_list_size = 16_384,
        .enable_connect_protocol = true,
        .no_rfc7540_priorities = true,
    });
    const s = try parseOne(out.items);
    try testing.expect(!s.settings.ack);
    var got: Settings = .{};
    var it: SettingsIterator = .{ .payload = s.settings.payload };
    var n: usize = 0;
    while (it.next()) |kv| : (n += 1) switch (kv.id) {
        .header_table_size => got.header_table_size = kv.value,
        .enable_push => got.enable_push = kv.value == 1,
        .max_concurrent_streams => got.max_concurrent_streams = kv.value,
        .initial_window_size => got.initial_window_size = kv.value,
        .max_frame_size => got.max_frame_size = kv.value,
        .max_header_list_size => got.max_header_list_size = kv.value,
        .enable_connect_protocol => got.enable_connect_protocol = kv.value == 1,
        .no_rfc7540_priorities => got.no_rfc7540_priorities = kv.value == 1,
        _ => {},
    };
    try testing.expectEqual(@as(usize, 8), n);
    try testing.expect(got.enable_connect_protocol);
    try testing.expect(got.no_rfc7540_priorities);
    try testing.expectEqual(@as(u32, 8192), got.header_table_size);
    try testing.expect(!got.enable_push);
    try testing.expectEqual(@as(?u32, 128), got.max_concurrent_streams);
    try testing.expectEqual(@as(u32, 100_000), got.initial_window_size);
    try testing.expectEqual(@as(u32, 32_768), got.max_frame_size);
    try testing.expectEqual(@as(?u32, 16_384), got.max_header_list_size);

    out.clearRetainingCapacity();
    try encodeSettingsAck(gpa, &out);
    const ack = try parseOne(out.items);
    try testing.expect(ack.settings.ack);
    try testing.expectEqual(@as(usize, 0), ack.settings.payload.len);

    // ACK with payload → FRAME_SIZE_ERROR (§6.5).
    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .settings, Flags.ack, 0, &@as([6]u8, @splat(0)));
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    // Length not a multiple of 6 → FRAME_SIZE_ERROR (§6.5).
    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .settings, 0, 0, &.{ 0, 1, 0 });
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    // SETTINGS on a stream → PROTOCOL_ERROR (§6.5).
    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .settings, 0, 1, &.{});
    try testing.expectError(error.ProtocolError, parseOne(out.items));
}

test "PUSH_PROMISE / PING / GOAWAY / WINDOW_UPDATE / CONTINUATION round-trips" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try encodePushPromise(gpa, &out, 1, 2, "frag", true);
    const pp = try parseOne(out.items);
    try testing.expectEqual(@as(u31, 1), pp.push_promise.stream_id);
    try testing.expectEqual(@as(u31, 2), pp.push_promise.promised_id);
    try testing.expectEqualStrings("frag", pp.push_promise.fragment);
    try testing.expect(pp.push_promise.end_headers);

    out.clearRetainingCapacity();
    const opaque_data: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    try encodePing(gpa, &out, opaque_data, false);
    const ping = try parseOne(out.items);
    try testing.expect(!ping.ping.ack);
    try testing.expectEqual(opaque_data, ping.ping.data);
    out.clearRetainingCapacity();
    try encodePing(gpa, &out, opaque_data, true);
    try testing.expect((try parseOne(out.items)).ping.ack);

    out.clearRetainingCapacity();
    try encodeGoaway(gpa, &out, 41, .enhance_your_calm, "debug data");
    const ga = try parseOne(out.items);
    try testing.expectEqual(@as(u31, 41), ga.goaway.last_stream_id);
    try testing.expectEqual(ErrorCode.enhance_your_calm, ga.goaway.code);
    try testing.expectEqualStrings("debug data", ga.goaway.debug);

    out.clearRetainingCapacity();
    try encodeGoaway(gpa, &out, 0, .no_error, ""); // minimal: 8-octet payload
    const ga0 = try parseOne(out.items);
    try testing.expectEqual(@as(usize, 0), ga0.goaway.debug.len);

    out.clearRetainingCapacity();
    try encodeWindowUpdate(gpa, &out, 0, max_window_size);
    const wu = try parseOne(out.items);
    try testing.expectEqual(@as(u31, 0), wu.window_update.stream_id);
    try testing.expectEqual(@as(u31, max_window_size), wu.window_update.increment);

    out.clearRetainingCapacity();
    try encodeContinuation(gpa, &out, 5, "more", false);
    const cont = try parseOne(out.items);
    try testing.expectEqualStrings("more", cont.continuation.fragment);
    try testing.expect(!cont.continuation.end_headers);
}

test "PING/GOAWAY/WINDOW_UPDATE/CONTINUATION: malformed rejected" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try encodeRawFrame(gpa, &out, .ping, 0, 0, &.{ 1, 2, 3, 4, 5, 6, 7 }); // 7 bytes
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .ping, 0, 3, &@as([8]u8, @splat(0))); // stream != 0
    try testing.expectError(error.ProtocolError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .goaway, 0, 0, &.{ 0, 0, 0, 1 }); // < 8 bytes
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .goaway, 0, 1, &@as([8]u8, @splat(0))); // stream != 0
    try testing.expectError(error.ProtocolError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .window_update, 0, 1, &.{ 0, 0, 1 }); // 3 bytes
    try testing.expectError(error.FrameSizeError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .window_update, 0, 1, &.{ 0, 0, 0, 0 }); // zero increment
    try testing.expectError(error.ProtocolError, parseOne(out.items));

    out.clearRetainingCapacity();
    try encodeRawFrame(gpa, &out, .continuation, 0, 0, "frag"); // stream 0
    try testing.expectError(error.ProtocolError, parseOne(out.items));
}

test "unknown frame type parses as .unknown; boundary-length payload" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try encodeRawFrame(gpa, &out, @fromBackingInt(@intCast(0xbe)), 0xff, 21, "whatever");
    const u = try parseOne(out.items);
    try testing.expectEqual(@as(u8, 0xbe), u.unknown.frame_type);
    try testing.expectEqual(@as(u31, 21), u.unknown.stream_id);

    // A payload of exactly the default SETTINGS_MAX_FRAME_SIZE.
    out.clearRetainingCapacity();
    const big = try gpa.alloc(u8, default_max_frame_size);
    defer gpa.free(big);
    @memset(big, 0xaa);
    try encodeData(gpa, &out, 1, big, .{});
    const d = try parseOne(out.items);
    try testing.expectEqual(@as(usize, default_max_frame_size), d.data.data.len);
}

// ── connection-level test helpers ───────────────────────────────────────────

fn clearEvents(events: *std.ArrayList(Event)) void {
    for (events.items) |*ev| ev.deinit(testing.allocator);
    events.clearRetainingCapacity();
}

fn freeEvents(events: *std.ArrayList(Event)) void {
    clearEvents(events);
    events.deinit(testing.allocator);
}

/// A server `Connection` that already consumed the client preface + an
/// empty-default SETTINGS frame (handshake done, no events pending).
fn testServer() !Connection {
    const gpa = testing.allocator;
    var conn: Connection = .init(gpa, .server, .{});
    errdefer conn.deinit();
    var handshake: std.ArrayList(u8) = .empty;
    defer handshake.deinit(gpa);
    try handshake.appendSlice(gpa, preface);
    try encodeSettings(gpa, &handshake, .{});
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try conn.recv(handshake.items, &out, &events);
    return conn;
}

/// Feed `bytes` and expect the typed violation with its §7 code + scope.
fn expectViolation(
    conn: *Connection,
    bytes: []const u8,
    expected: Error,
    scope: @FieldType(Violation, "scope"),
) !void {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try testing.expectError(expected, conn.recv(bytes, &out, &events));
    const v = conn.violation.?;
    try testing.expectEqual(errorCode(expected), v.code);
    try testing.expectEqual(scope, v.scope);
}

test "connection: bad client preface → PROTOCOL_ERROR" {
    const gpa = testing.allocator;
    var conn: Connection = .init(gpa, .server, .{});
    defer conn.deinit();
    try expectViolation(&conn, "GET / HTTP/1.1\r\nHost: x\r\n", error.ProtocolError, .connection);
}

test "connection: first frame not SETTINGS → PROTOCOL_ERROR" {
    const gpa = testing.allocator;
    var conn: Connection = .init(gpa, .server, .{});
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try bytes.appendSlice(gpa, preface);
    try encodePing(gpa, &bytes, @splat(0), false);
    try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
}

test "connection: oversized frame → FRAME_SIZE_ERROR" {
    var conn = try testServer();
    defer conn.deinit();
    // Only the 9-octet header is needed — the length field alone convicts.
    const h: FrameHeader = .{
        .length = default_max_frame_size + 1,
        .frame_type = .data,
        .flags = 0,
        .stream_id = 1,
    };
    try expectViolation(&conn, &(try h.encode()), error.FrameSizeError, .connection);
}

test "connection: DATA on idle stream → PROTOCOL_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeData(gpa, &bytes, 1, "boo", .{});
    try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
}

test "connection: RST_STREAM on idle stream → PROTOCOL_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeRstStream(gpa, &bytes, 1, .cancel);
    try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
}

test "connection: HEADERS without END_HEADERS then another frame → PROTOCOL_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeHeaders(gpa, &bytes, 1, &.{0x82}, .{ .end_headers = false });
    try encodePing(gpa, &bytes, @splat(0), false); // must have been CONTINUATION
    try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
}

test "connection: CONTINUATION on the wrong stream → PROTOCOL_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeHeaders(gpa, &bytes, 1, &.{0x82}, .{ .end_headers = false });
    try encodeContinuation(gpa, &bytes, 3, &.{0x87}, true);
    try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
}

test "connection: CONTINUATION without preceding HEADERS → PROTOCOL_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeContinuation(gpa, &bytes, 1, &.{0x82}, true);
    try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
}

test "connection: SETTINGS ACK with payload → FRAME_SIZE_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeRawFrame(gpa, &bytes, .settings, Flags.ack, 0, &@as([6]u8, @splat(0)));
    try expectViolation(&conn, bytes.items, error.FrameSizeError, .connection);
}

test "connection: connection window overflow → FLOW_CONTROL_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    // 65535 (initial) + 2^31-1 exceeds the §6.9.1 cap.
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeWindowUpdate(gpa, &bytes, 0, max_window_size);
    try expectViolation(&conn, bytes.items, error.FlowControlError, .connection);
}

test "connection: STREAM send-window overflow → FLOW_CONTROL_ERROR (F12)" {
    // §6.9.1's 2^31-1 ceiling is checked on both `st.send_window`
    // (h2.zig:1517-1518) and `c.conn_send_window` (:1511-1512, tested
    // above) -- but only the connection arm had a test (A1 audit F12,
    // 2026-09-04): mutation M11 (delete the stream check) left 479/479
    // green while its M12 connection-side twin was already caught.
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    // Open stream 1 first -- a WINDOW_UPDATE on an idle stream is §5.1
    // PROTOCOL_ERROR, not the flow-control violation under test.
    try encodeHeaders(gpa, &bytes, 1, &.{0x82}, .{});
    // 65535 (initial) + 2^31-1 exceeds the cap on THIS stream's window.
    try encodeWindowUpdate(gpa, &bytes, 1, max_window_size);
    try expectViolation(&conn, bytes.items, error.FlowControlError, .stream);
}

test "connection: bad SETTINGS values rejected with the right codes" {
    const gpa = testing.allocator;
    {
        var conn = try testServer();
        defer conn.deinit();
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(gpa);
        var payload: [6]u8 = undefined;
        var n: usize = 0;
        putSetting(@ptrCast(&payload), &n, .enable_push, 2); // must be 0/1
        try encodeRawFrame(gpa, &bytes, .settings, 0, 0, &payload);
        try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
    }
    {
        var conn = try testServer();
        defer conn.deinit();
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(gpa);
        var payload: [6]u8 = undefined;
        var n: usize = 0;
        putSetting(@ptrCast(&payload), &n, .initial_window_size, max_window_size + 1);
        try encodeRawFrame(gpa, &bytes, .settings, 0, 0, &payload);
        try expectViolation(&conn, bytes.items, error.FlowControlError, .connection);
    }
    {
        var conn = try testServer();
        defer conn.deinit();
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(gpa);
        var payload: [6]u8 = undefined;
        var n: usize = 0;
        putSetting(@ptrCast(&payload), &n, .max_frame_size, 1000); // < 16384
        try encodeRawFrame(gpa, &bytes, .settings, 0, 0, &payload);
        try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
    }
}

test "connection: stream id rules — even id and reuse rejected" {
    const gpa = testing.allocator;
    {
        var conn = try testServer();
        defer conn.deinit();
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(gpa);
        try encodeHeaders(gpa, &bytes, 2, &.{0x82}, .{}); // client ids are odd
        try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
    }
    {
        var conn = try testServer();
        defer conn.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        var bytes: std.ArrayList(u8) = .empty;
        defer bytes.deinit(gpa);
        try encodeHeaders(gpa, &bytes, 5, &.{0x82}, .{});
        try conn.recv(bytes.items, &out, &events);
        bytes.clearRetainingCapacity();
        try encodeHeaders(gpa, &bytes, 3, &.{0x82}, .{}); // §5.1.1: not monotonic
        try expectViolation(&conn, bytes.items, error.ProtocolError, .connection);
    }
}

test "connection: garbage HPACK block → COMPRESSION_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try encodeHeaders(gpa, &bytes, 1, &.{ 0x40, 0x7f }, .{}); // truncated literal
    try expectViolation(&conn, bytes.items, error.CompressionError, .connection);
}

/// "Pipe" hop: feed everything `src` accumulated into `dst`, letting `dst`
/// append its automatic replies to `reply`; `src` is drained.
fn deliver(
    src: *std.ArrayList(u8),
    dst: *Connection,
    reply: *std.ArrayList(u8),
    events: *std.ArrayList(Event),
) !void {
    try dst.recv(src.items, reply, events);
    src.clearRetainingCapacity();
}

test "connection: frames in flight for a stream we reset are ignored, their DATA credit returned, HPACK kept" {
    // §5.1: after sending RST_STREAM, frames that arrive on that stream MUST
    // be ignored; §6.9: DATA still counted against the connection window and
    // thrown away must be credited back. Before this, the client answered each
    // in-flight DATA frame with another RST_STREAM and kept the window charged:
    // one abandoned download shut the connection window, and the server could
    // not send a byte on any other stream (found by `Client` over h2, R8).
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var server: Connection = .init(gpa, .server, .{});
    defer server.deinit();
    var c2s: std.ArrayList(u8) = .empty;
    defer c2s.deinit(gpa);
    var s2c: std.ArrayList(u8) = .empty;
    defer s2c.deinit(gpa);
    var c_events: std.ArrayList(Event) = .empty;
    defer freeEvents(&c_events);
    var s_events: std.ArrayList(Event) = .empty;
    defer freeEvents(&s_events);
    try client.sendPreface(&c2s);
    try server.sendPreface(&s2c);
    try deliver(&c2s, &server, &s2c, &s_events);
    try deliver(&s2c, &client, &c2s, &c_events);
    try deliver(&c2s, &server, &s2c, &s_events);
    clearEvents(&s_events);
    clearEvents(&c_events);

    const req: []const hpack.Field = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
    };
    const a = try client.startStream(&c2s, req, true);
    try deliver(&c2s, &server, &s2c, &s_events);
    clearEvents(&s_events);
    try server.sendHeaders(&s2c, a, &.{.{ .name = ":status", .value = "200" }}, false);
    try deliver(&s2c, &client, &c2s, &c_events);
    clearEvents(&c_events);

    // The client gives up on `a`; the server, not knowing yet, keeps sending:
    // DATA, then a trailer section with a field new to the HPACK table.
    try client.sendRstStream(&c2s, a, .cancel);
    c2s.clearRetainingCapacity(); // the RST stays "in flight"
    const body = strRepeat("x", 300);
    try server.sendData(&s2c, a, body, false);
    try server.sendHeaders(&s2c, a, &.{.{ .name = "x-checksum", .value = "c0ffee" }}, true);
    try deliver(&s2c, &client, &c2s, &c_events);
    try testing.expectEqual(@as(usize, 0), c_events.items.len);
    try testing.expectEqual(@as(?Violation, null), client.violation);
    // No RST_STREAM back, one WINDOW_UPDATE(0, 300): the window is whole.
    var wu: std.ArrayList(u8) = .empty;
    defer wu.deinit(gpa);
    try encodeWindowUpdate(gpa, &wu, 0, body.len);
    try testing.expectEqualSlices(u8, wu.items, c2s.items);
    try testing.expectEqual(@as(i64, default_initial_window_size), client.conn_recv_window);
    c2s.clearRetainingCapacity();

    // The next stream decodes a head that indexes the trailer's field.
    const b = try client.startStream(&c2s, req, true);
    try deliver(&c2s, &server, &s2c, &s_events);
    clearEvents(&s_events);
    try server.sendHeaders(&s2c, b, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "x-checksum", .value = "c0ffee" },
    }, true);
    try deliver(&s2c, &client, &c2s, &c_events);
    try testing.expectEqual(@as(usize, 1), c_events.items.len);
    const hd = c_events.items[0].headers;
    try testing.expectEqual(b, hd.stream_id);
    try testing.expectEqualStrings("c0ffee", hd.headers.fields[1].value);
}

test "connection: after a stream error we answered, the stream's in-flight frames are ignored too" {
    // `recoverStreamError` means the caller sends RST_STREAM: what the peer
    // still has in flight for that stream is ignored (§5.1), and a trailer
    // block there must not become a connection error.
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{ .settings = .{ .initial_window_size = 10 } });
    defer client.deinit();
    var server: Connection = .init(gpa, .server, .{});
    defer server.deinit();
    var c2s: std.ArrayList(u8) = .empty;
    defer c2s.deinit(gpa);
    var s2c: std.ArrayList(u8) = .empty;
    defer s2c.deinit(gpa);
    var c_events: std.ArrayList(Event) = .empty;
    defer freeEvents(&c_events);
    var s_events: std.ArrayList(Event) = .empty;
    defer freeEvents(&s_events);
    try client.sendPreface(&c2s);
    try server.sendPreface(&s2c);
    try deliver(&c2s, &server, &s2c, &s_events);
    try deliver(&s2c, &client, &c2s, &c_events);
    try deliver(&c2s, &server, &s2c, &s_events);
    clearEvents(&s_events);
    clearEvents(&c_events);

    const a = try client.startStream(&c2s, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
    }, true);
    try deliver(&c2s, &server, &s2c, &s_events);
    clearEvents(&s_events);
    try server.sendHeaders(&s2c, a, &.{.{ .name = ":status", .value = "200" }}, false);
    // 20 octets into a 10-octet stream window: a stream FLOW_CONTROL_ERROR.
    try encodeData(gpa, &s2c, a, strRepeat("x", 20), .{});
    try testing.expectError(error.FlowControlError, client.recv(s2c.items, &c2s, &c_events));
    s2c.clearRetainingCapacity();
    const v = client.recoverStreamError().?;
    try testing.expectEqual(a, v.stream_id);
    clearEvents(&c_events);
    // The server, not knowing yet, ends the stream with trailers.
    try server.sendHeaders(&s2c, a, &.{.{ .name = "x-t", .value = "1" }}, true);
    try deliver(&s2c, &client, &c2s, &c_events);
    try testing.expectEqual(@as(?Violation, null), client.violation);
    try testing.expectEqual(@as(usize, 0), c_events.items.len);
}

test "connection: full client/server exchange over an in-memory pipe" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var server: Connection = .init(gpa, .server, .{});
    defer server.deinit();
    var c2s: std.ArrayList(u8) = .empty; // client → server wire
    defer c2s.deinit(gpa);
    var s2c: std.ArrayList(u8) = .empty; // server → client wire
    defer s2c.deinit(gpa);
    var c_events: std.ArrayList(Event) = .empty;
    defer freeEvents(&c_events);
    var s_events: std.ArrayList(Event) = .empty;
    defer freeEvents(&s_events);

    // §3.4 handshake: prefaces + SETTINGS, then the auto-ACKs cross.
    try client.sendPreface(&c2s);
    try server.sendPreface(&s2c);
    try deliver(&c2s, &server, &s2c, &s_events); // magic + SETTINGS; ACK queued
    try deliver(&s2c, &client, &c2s, &c_events); // SETTINGS + ACK; ACK queued
    try deliver(&c2s, &server, &s2c, &s_events); // client's ACK
    try testing.expectEqual(@as(usize, 2), s_events.items.len);
    try testing.expectEqual(Event.settings, s_events.items[0]);
    try testing.expectEqual(Event.settings_ack, s_events.items[1]);
    try testing.expectEqual(@as(usize, 2), c_events.items.len);
    try testing.expectEqual(Event.settings, c_events.items[0]);
    try testing.expectEqual(Event.settings_ack, c_events.items[1]);
    clearEvents(&s_events);
    clearEvents(&c_events);

    // Request: HEADERS then DATA with END_STREAM.
    const sid = try client.startStream(&c2s, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/submit" },
        .{ .name = ":authority", .value = "example.com" },
    }, false);
    try testing.expectEqual(@as(u31, 1), sid);
    const request_body = "hello h2";
    try client.sendData(&c2s, sid, request_body, true);
    try testing.expectEqual(StreamState.half_closed_local, client.stream(sid).?.state);
    try deliver(&c2s, &server, &s2c, &s_events);

    try testing.expectEqual(@as(usize, 2), s_events.items.len);
    const req = s_events.items[0].headers;
    try testing.expectEqual(sid, req.stream_id);
    try testing.expect(!req.end_stream);
    try testing.expectEqual(@as(usize, 4), req.headers.fields.len);
    try testing.expectEqualStrings(":method", req.headers.fields[0].name);
    try testing.expectEqualStrings("POST", req.headers.fields[0].value);
    try testing.expectEqualStrings("/submit", req.headers.fields[2].value);
    const req_data = s_events.items[1].data;
    try testing.expectEqualStrings(request_body, req_data.data);
    try testing.expect(req_data.end_stream);
    try testing.expectEqual(StreamState.half_closed_remote, server.stream(sid).?.state);
    clearEvents(&s_events);

    // Both sides charged the request body against their windows.
    const w: i64 = default_initial_window_size;
    try testing.expectEqual(w - request_body.len, client.conn_send_window);
    try testing.expectEqual(w - request_body.len, server.conn_recv_window);
    try testing.expectEqual(w - request_body.len, server.stream(sid).?.recv_window);

    // Response: HEADERS then DATA with END_STREAM → stream fully closed.
    try server.sendHeaders(&s2c, sid, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "text/plain" },
    }, false);
    const response_body = "response body!";
    try server.sendData(&s2c, sid, response_body, true);
    try testing.expectEqual(StreamState.closed, server.stream(sid).?.state);
    try deliver(&s2c, &client, &c2s, &c_events);

    try testing.expectEqual(@as(usize, 2), c_events.items.len);
    const resp = c_events.items[0].headers;
    try testing.expectEqualStrings(":status", resp.headers.fields[0].name);
    try testing.expectEqualStrings("200", resp.headers.fields[0].value);
    try testing.expectEqualStrings(response_body, c_events.items[1].data.data);
    try testing.expect(c_events.items[1].data.end_stream);
    try testing.expectEqual(StreamState.closed, client.stream(sid).?.state);
    clearEvents(&c_events);

    // WINDOW_UPDATE round: each side replenishes what it consumed.
    try server.sendWindowUpdate(&s2c, 0, request_body.len);
    try client.sendWindowUpdate(&c2s, 0, response_body.len);
    try deliver(&s2c, &client, &c2s, &c_events);
    try deliver(&c2s, &server, &s2c, &s_events);
    try testing.expectEqual(
        @as(u31, request_body.len),
        c_events.items[0].window_update.increment,
    );
    clearEvents(&c_events);
    clearEvents(&s_events);
    // Windows reconcile back to the initial values on both sides.
    try testing.expectEqual(w, client.conn_send_window);
    try testing.expectEqual(w, server.conn_recv_window);
    try testing.expectEqual(w, server.conn_send_window);
    try testing.expectEqual(w, client.conn_recv_window);

    // PING / PING-ACK.
    const ping_data: [8]u8 = "ping-pot".*;
    try client.sendPing(&c2s, ping_data);
    try deliver(&c2s, &server, &s2c, &s_events);
    try testing.expectEqual(ping_data, s_events.items[0].ping.data);
    clearEvents(&s_events);
    try deliver(&s2c, &client, &c2s, &c_events); // the auto-ACK
    try testing.expectEqual(ping_data, c_events.items[0].ping_ack.data);
    clearEvents(&c_events);

    // GOAWAY.
    try server.sendGoaway(&s2c, .no_error, "done");
    try deliver(&s2c, &client, &c2s, &c_events);
    const ga = c_events.items[0].goaway;
    try testing.expectEqual(sid, ga.last_stream_id);
    try testing.expectEqual(ErrorCode.no_error, ga.code);
    try testing.expectEqualStrings("done", ga.debug);
    try testing.expectEqual(@as(?u31, sid), client.goaway_recv);
    try testing.expectEqual(@as(?u31, sid), server.goaway_sent);
    clearEvents(&c_events);

    // No violations anywhere; wires drained.
    try testing.expectEqual(@as(?Violation, null), client.violation);
    try testing.expectEqual(@as(?Violation, null), server.violation);
    try testing.expectEqual(@as(usize, 0), c2s.items.len);
    try testing.expectEqual(@as(usize, 0), s2c.items.len);
}

test "connection: header block spans HEADERS + CONTINUATION both directions" {
    const gpa = testing.allocator;
    var server = try testServer();
    defer server.deinit();
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    // Force tiny outgoing frames so the block must fragment (test-only:
    // a real peer could never advertise < 16384).
    client.remote_settings.max_frame_size = 16;

    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    const long_value = strRepeat("0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ", 3);
    const sid = try client.startStream(&wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = "x-long", .value = long_value },
    }, true);

    // Inspect the emitted frame sequence: HEADERS then CONTINUATIONs, with
    // END_HEADERS only on the last.
    var off: usize = 0;
    var count: usize = 0;
    while (off < wire.items.len) : (count += 1) {
        const h = FrameHeader.decode(wire.items[off..][0..frame_header_len]);
        try testing.expect(h.length <= 16);
        if (count == 0) {
            try testing.expectEqual(FrameType.headers, h.frame_type);
        } else {
            try testing.expectEqual(FrameType.continuation, h.frame_type);
        }
        off += frame_header_len + h.length;
        const is_last = off == wire.items.len;
        try testing.expectEqual(is_last, h.flags & Flags.end_headers != 0);
    }
    try testing.expect(count >= 3);

    // The server reassembles and HPACK-decodes the block.
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try server.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 1), events.items.len);
    const hd = events.items[0].headers;
    try testing.expectEqual(sid, hd.stream_id);
    try testing.expect(hd.end_stream);
    try testing.expectEqualStrings("x-long", hd.headers.fields[1].name);
    try testing.expectEqualStrings(long_value, hd.headers.fields[1].value);
    try testing.expectEqual(StreamState.half_closed_remote, server.stream(sid).?.state);
}

test "connection: arbitrary chunking — one byte at a time" {
    const gpa = testing.allocator;
    var conn: Connection = .init(gpa, .server, .{});
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try wire.appendSlice(gpa, preface);
    try encodeSettings(gpa, &wire, .{});
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    try encodePing(gpa, &wire, "dribbled".*, false);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    for (wire.items) |b| try conn.recv(&.{b}, &out, &events);
    try testing.expectEqual(@as(usize, 3), events.items.len);
    try testing.expectEqual(Event.settings, events.items[0]);
    try testing.expectEqualStrings(":method", events.items[1].headers.headers.fields[0].name);
    try testing.expectEqual(@as([8]u8, "dribbled".*), events.items[2].ping.data);
}

test "connection: PUSH_PROMISE — client accepts, server rejects" {
    const gpa = testing.allocator;
    // Client side: promised stream is reserved, then its HEADERS arrive.
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, true);
    try encodeSettings(gpa, &wire, .{}); // server preface SETTINGS
    try encodePushPromise(gpa, &wire, sid, 2, &.{0x82}, true);
    try encodeHeaders(gpa, &wire, 2, &.{0x88}, .{ .end_stream = true }); // :status 200
    try client.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 3), events.items.len);
    const pp = events.items[1].push_promise;
    try testing.expectEqual(sid, pp.stream_id);
    try testing.expectEqual(@as(u31, 2), pp.promised_id);
    try testing.expectEqualStrings(":method", pp.headers.fields[0].name);
    try testing.expectEqualStrings(":status", events.items[2].headers.headers.fields[0].name);
    // reserved_remote → half_closed_local → (END_STREAM) closed (§5.1).
    try testing.expectEqual(StreamState.closed, client.stream(2).?.state);

    // Server side: a client must never promise (§8.4).
    var server = try testServer();
    defer server.deinit();
    wire.clearRetainingCapacity();
    try encodePushPromise(gpa, &wire, 1, 2, &.{0x82}, true);
    try expectViolation(&server, wire.items, error.ProtocolError, .connection);
}

test "connection: SETTINGS_INITIAL_WINDOW_SIZE delta adjusts open streams" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, false);
    try testing.expectEqual(
        @as(i64, default_initial_window_size),
        client.stream(sid).?.send_window,
    );

    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var payload: [6]u8 = undefined;
    var n: usize = 0;
    putSetting(@ptrCast(&payload), &n, .initial_window_size, 70_000);
    try encodeRawFrame(gpa, &wire, .settings, 0, 0, &payload);
    try client.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(i64, 70_000), client.stream(sid).?.send_window); // §6.9.2
    // The connection window is NOT adjusted by SETTINGS (§6.9.2).
    try testing.expectEqual(@as(i64, default_initial_window_size), client.conn_send_window);

    wire.clearRetainingCapacity();
    n = 0;
    putSetting(@ptrCast(&payload), &n, .initial_window_size, 100);
    try encodeRawFrame(gpa, &wire, .settings, 0, 0, &payload);
    try client.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(i64, 100), client.stream(sid).?.send_window);
}

test "connection: DATA past the receive window → FLOW_CONTROL_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{});
    const chunk = @as([16_000]u8, @splat(0xaa));
    // 5 × 16000 = 80000 > 65535: the fifth frame overdraws the window.
    for (0..5) |_| try encodeData(gpa, &wire, 1, &chunk, .{});
    try expectViolation(&conn, wire.items, error.FlowControlError, .connection);
}

test "connection: a WINDOW_UPDATE that finds no memory raises no window, of the connection or of a stream" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{});
    try conn.recv(wire.items, &out, &events);
    // Whatever was answered has left, with its memory.
    out.clearAndFree(gpa);
    const of_conn = conn.conn_recv_window;
    const of_stream = conn.stream(1).?.recv_window;

    var none: testing.FailingAllocator = .init(gpa, .{ .fail_index = 0 });
    conn.gpa = none.allocator();
    defer conn.gpa = gpa;
    for ([_]u31{ 0, 1 }) |id| try testing.expectError(error.OutOfMemory, conn.sendWindowUpdate(&out, id, 1000));
    try testing.expectEqual(of_conn, conn.conn_recv_window);
    try testing.expectEqual(of_stream, conn.stream(1).?.recv_window);
    try testing.expectEqual(@as(usize, 0), out.items.len);

    // With memory each is counted once, and said.
    conn.gpa = gpa;
    for ([_]u31{ 0, 1 }) |id| try conn.sendWindowUpdate(&out, id, 1000);
    try testing.expectEqual(of_conn + 1000, conn.conn_recv_window);
    try testing.expectEqual(of_stream + 1000, conn.stream(1).?.recv_window);
    try testing.expectEqual(@as(usize, 2 * window_update_len), out.items.len);
}

test "connection: DATA past its stream's window is charged to the connection, and given back" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try conn.sendWindowUpdate(&out, 0, 100_000);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{});
    const chunk: [16_000]u8 = @splat(0xaa);
    for (0..4) |_| try encodeData(gpa, &wire, 1, &chunk, .{});
    try conn.recv(wire.items, &out, &events);
    const before = conn.conn_recv_window;
    out.clearRetainingCapacity();
    wire.clearRetainingCapacity();
    // The peer took these octets off its connection window too (§6.9).
    try encodeData(gpa, &wire, 1, &chunk, .{ .pad = 9 });
    try testing.expectError(error.FlowControlError, conn.recv(wire.items, &out, &events));
    try testing.expectEqual(.stream, conn.violation.?.scope);
    try testing.expectEqual(before, conn.conn_recv_window);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 16_010 >> 8, 16_010 & 0xff }, out.items);
}

test "connection: frames on a half-closed(remote) stream → STREAM_CLOSED" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    try encodeData(gpa, &wire, 1, "late", .{});
    try expectViolation(&conn, wire.items, error.StreamClosed, .stream);
    try testing.expectEqual(@as(u31, 1), conn.violation.?.stream_id);
}

test "connection: recoverStreamError clears a stream violation; connection error stays fatal" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    try encodeData(gpa, &wire, 1, "late", .{}); // → stream-scope STREAM_CLOSED
    try expectViolation(&conn, wire.items, error.StreamClosed, .stream);

    // Recover: violation reported + cleared, stream closed, connection lives.
    const v = conn.recoverStreamError().?;
    try testing.expectEqual(@as(u31, 1), v.stream_id);
    try testing.expectEqual(ErrorCode.stream_closed, v.code);
    try testing.expectEqual(@as(?Violation, null), conn.violation);
    try testing.expectEqual(StreamState.closed, conn.stream(1).?.state);

    // The connection accepts further traffic (a new stream works).
    wire.clearRetainingCapacity();
    try encodeHeaders(gpa, &wire, 3, &.{0x82}, .{ .end_stream = true });
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try conn.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 1), events.items.len);
    try testing.expectEqual(@as(u31, 3), events.items[0].headers.stream_id);

    // Connection-scoped violations are not recoverable.
    wire.clearRetainingCapacity();
    try encodeRawFrame(gpa, &wire, .settings, 0, 1, &.{}); // SETTINGS on a stream
    try expectViolation(&conn, wire.items, error.ProtocolError, .connection);
    try testing.expectEqual(@as(?Violation, null), conn.recoverStreamError());
    try testing.expect(conn.violation != null);
}

test "connection: PRIORITY with bad length is a stream-scope FRAME_SIZE_ERROR" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeRawFrame(gpa, &wire, .priority, 0, 1, &.{ 0, 0, 0, 1 });
    try expectViolation(&conn, wire.items, error.FrameSizeError, .stream);
}

test "connection: send-side guards — windows, states, stream ids" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, false);
    try testing.expectEqual(@as(u31, 1), sid);

    // More than the 65535-octet initial window: refused locally, unsent.
    const big = try gpa.alloc(u8, default_initial_window_size + 1);
    defer gpa.free(big);
    @memset(big, 0);
    try testing.expectError(error.WindowExhausted, client.sendData(&out, sid, big, false));

    try testing.expectError(error.InvalidStream, client.sendData(&out, 99, "x", false));

    try client.sendData(&out, sid, "fin", true); // open → half_closed_local
    try testing.expectError(error.StreamNotWritable, client.sendData(&out, sid, "x", false));
    try testing.expectError(error.StreamNotWritable, client.sendHeaders(&out, sid, &.{}, true));

    // §5.1.1: locally-initiated ids stay odd and monotonic.
    const sid2 = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, true);
    try testing.expectEqual(@as(u31, 3), sid2);
    try testing.expectEqual(StreamState.half_closed_local, client.stream(sid2).?.state);
}

test "connection: startStream refuses to overflow the 31-bit stream-id space" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const req: []const hpack.Field = &.{.{ .name = ":method", .value = "GET" }};

    // The last id that still has a successor is handed out; then the space is gone.
    client.next_local_stream_id = std.math.maxInt(u31) - 2;
    try testing.expectEqual(@as(u31, std.math.maxInt(u31) - 2), try client.startStream(&out, req, true));
    try testing.expectError(error.StreamIdsExhausted, client.startStream(&out, req, true));
    // Nothing was opened or sent for the refused call, and it stays refused.
    try testing.expectEqual(@as(u31, std.math.maxInt(u31)), client.next_local_stream_id);
    const sent = out.items.len;
    try testing.expectError(error.StreamIdsExhausted, client.startStream(&out, req, true));
    try testing.expectEqual(sent, out.items.len);
}

test "connection: a zero-length DATA frame passes a non-positive send window" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, false);
    // The peer can drive the stream window negative through SETTINGS (§6.9.2).
    client.streams.getPtr(sid).?.send_window = -5;
    client.conn_send_window = 0;
    try testing.expectError(error.WindowExhausted, client.sendData(&out, sid, "x", false));
    out.clearRetainingCapacity();
    try client.sendData(&out, sid, "", true);
    try testing.expectEqual(@as(usize, frame_header_len), out.items.len);
    try testing.expectEqual(@as(i64, -5), client.stream(sid).?.send_window);
}

test "connection: a refused HEADERS block still moves the HPACK table (RFC 9113 4.3)" {
    // A second client HEADERS without END_STREAM is a stream error, but its
    // block (here: a literal with incremental indexing) is part of the shared
    // compression context. A later block indexing that entry must decode.
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);

    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{});
    try conn.recv(wire.items, &out, &events);
    clearEvents(&events);

    wire.clearRetainingCapacity();
    const literal = [_]u8{ 0x40, 0x03, 'x', '-', 'a', 0x01, 'b' };
    try encodeHeaders(gpa, &wire, 1, &literal, .{});
    try testing.expectError(error.ProtocolError, conn.recv(wire.items, &out, &events));
    try testing.expect(conn.violation.?.scope == .stream);
    try testing.expect(conn.recoverStreamError() != null);

    wire.clearRetainingCapacity();
    try encodeHeaders(gpa, &wire, 3, &.{ 0x82, 0xbe }, .{ .end_stream = true });
    try conn.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 1), events.items.len);
    const hd = events.items[0].headers;
    try testing.expectEqualStrings("x-a", hd.headers.fields[1].name);
    try testing.expectEqualStrings("b", hd.headers.fields[1].value);
}

/// Drive `sendData` on `a` and `writeData` on `b` -- two connections in the
/// same state -- with the same call, and require the same outcome, the same
/// bytes and the same state afterwards.
fn expectSameData(a: *Connection, b: *Connection, sid: u31, data: []const u8, end_stream: bool) !void {
    const gpa = testing.allocator;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();

    const listed = a.sendData(&list, sid, data, end_stream);
    const written = b.writeData(&aw.writer, sid, data, end_stream);
    if (listed) |_| try written else |err| try testing.expectError(err, written);

    try testing.expectEqualSlices(u8, list.items, aw.written());
    try testing.expectEqual(a.conn_send_window, b.conn_send_window);
    try testing.expectEqual(a.data_sent_since_window_update, b.data_sent_since_window_update);
    try testing.expectEqual(a.window_updates_due, b.window_updates_due);
    const sa = a.stream(sid);
    const sb = b.stream(sid);
    try testing.expectEqual(sa == null, sb == null);
    if (sa) |s| {
        try testing.expectEqual(s.state, sb.?.state);
        try testing.expectEqual(s.send_window, sb.?.send_window);
    }
}

test "connection: writeData puts the same frames on the wire as sendData, and fails the same way" {
    const gpa = testing.allocator;
    var a = try testServer();
    defer a.deinit();
    var b = try testServer();
    defer b.deinit();

    // One request stream on each (HEADERS + END_STREAM: half-closed remote,
    // which is where a server's DATA goes), and the response head.
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    for ([_]*Connection{ &a, &b }) |c| {
        try c.recv(wire.items, &out, &events);
        clearEvents(&events);
        try c.sendHeaders(&out, 1, &.{.{ .name = ":status", .value = "200" }}, false);
        // Test-only: a 100-octet frame limit (a real peer cannot advertise
        // less than 16384) and a stingy 250-octet stream window, so splits
        // and refusals happen on small inputs.
        c.remote_settings.max_frame_size = 100;
        c.streams.getPtr(1).?.send_window = 250;
    }

    var payload: [300]u8 = undefined;
    for (&payload, 0..) |*p, i| p.* = @truncate(i *% 7 +% 3);

    try expectSameData(&a, &b, 1, "", false); // an empty DATA frame
    try expectSameData(&a, &b, 1, payload[0..230], false); // 100 + 100 + 30
    try expectSameData(&a, &b, 1, payload[0..21], false); // 20 left: WindowExhausted, nothing sent
    try testing.expectEqual(@as(i64, 20), a.stream(1).?.send_window);
    try expectSameData(&a, &b, 1, payload[0..20], false); // exactly the window
    try expectSameData(&a, &b, 1, payload[0..1], false); // window 0: refused
    try testing.expectEqual(@as(i64, 0), b.stream(1).?.send_window);

    // Credit arrives; the rest goes with END_STREAM on the last frame only,
    // and the stream is retired on both.
    for ([_]*Connection{ &a, &b }) |c| c.streams.getPtr(1).?.send_window += 400;
    try expectSameData(&a, &b, 1, &payload, true); // 100 + 100 + 100, END_STREAM
    try testing.expect(!b.streams.contains(1)); // retired: `stream` reports it .closed
    try testing.expectEqual(StreamState.closed, b.stream(1).?.state);
    try expectSameData(&a, &b, 1, payload[0..1], false); // closed: StreamNotWritable
    try expectSameData(&a, &b, 99, payload[0..1], false); // never existed: InvalidStream
}

test "connection: writeData hands the writer the caller's slice, not a copy of it" {
    // The point of `writeData`: the payload reaches the writer's `drain` as
    // the caller's own memory. A writer with a buffer too small for a frame
    // shows it -- every payload octet has to arrive as a `data` slice.
    const Spy = struct {
        interface: std.Io.Writer,
        sink: std.ArrayList(u8) = .empty,
        watch: []const u8,
        direct: usize = 0,

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const s: *@This() = @fieldParentPtr("interface", w);
            s.sink.appendSlice(testing.allocator, w.buffered()) catch return error.WriteFailed;
            w.end = 0;
            var n: usize = 0;
            for (data, 0..) |d, i| {
                const times = if (i == data.len - 1) splat else 1;
                for (0..times) |_| {
                    s.sink.appendSlice(testing.allocator, d) catch return error.WriteFailed;
                    n += d.len;
                }
                const lo = @intFromPtr(s.watch.ptr);
                if (@intFromPtr(d.ptr) >= lo and @intFromPtr(d.ptr) < lo + s.watch.len) s.direct += d.len;
            }
            return n;
        }
    };

    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try conn.recv(wire.items, &out, &events);

    const payload = try gpa.alloc(u8, 40_000); // 16384 + 16384 + 7232
    defer gpa.free(payload);
    @memset(payload, 'P');
    var buf: [16]u8 = undefined;
    var spy: Spy = .{
        .interface = .{ .vtable = &.{ .drain = Spy.drain }, .buffer = &buf },
        .watch = payload,
    };
    defer spy.sink.deinit(gpa);
    try conn.writeData(&spy.interface, 1, payload, true);
    try spy.interface.flush();

    try testing.expectEqual(payload.len, spy.direct);
    // Three frames, 9 header octets each, the payload unchanged between them.
    try testing.expectEqual(payload.len + 3 * frame_header_len, spy.sink.items.len);
    var off: usize = 0;
    var got: usize = 0;
    while (off < spy.sink.items.len) {
        const h = FrameHeader.decode(spy.sink.items[off..][0..frame_header_len]);
        try testing.expectEqual(FrameType.data, h.frame_type);
        off += frame_header_len;
        try testing.expect(std.mem.allEqual(u8, spy.sink.items[off..][0..h.length], 'P'));
        off += h.length;
        got += h.length;
        try testing.expectEqual(off == spy.sink.items.len, h.flags & Flags.end_stream != 0);
    }
    try testing.expectEqual(payload.len, got);
}

// ── DoS-hardening tests (CVE-2023-44487, CVE-2024-27316, flood guards) ──────

/// A server `Connection` with custom options, handshake already consumed.
fn testServerWith(options: Connection.Options) !Connection {
    const gpa = testing.allocator;
    var conn: Connection = .init(gpa, .server, options);
    errdefer conn.deinit();
    var handshake: std.ArrayList(u8) = .empty;
    defer handshake.deinit(gpa);
    try handshake.appendSlice(gpa, preface);
    try encodeSettings(gpa, &handshake, .{});
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try conn.recv(handshake.items, &out, &events);
    return conn;
}

test "connection: the stream table does not grow with the requests served" {
    // ⭐ The oracle for a bounded connection. The table used to keep every
    // stream ever created — an entry per request, held for the life of the
    // connection — which on a server is memory the peer decides the size of.
    // A count that tracks the request number is the regression; a count that
    // stays at zero is the fix.
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);

    var id: u31 = 1;
    for (0..500) |_| {
        // Request: HEADERS + END_STREAM (":method: GET", static index 2).
        bytes.clearRetainingCapacity();
        try encodeHeaders(gpa, &bytes, id, &.{0x82}, .{ .end_stream = true, .end_headers = true });
        try conn.recv(bytes.items, &out, &events);
        for (events.items) |*ev| ev.deinit(gpa);
        events.clearRetainingCapacity();
        // The stream is only half closed until we answer, so it is still live.
        try testing.expectEqual(@as(u32, 1), conn.streams.count());
        try testing.expectEqual(StreamState.half_closed_remote, conn.stream(id).?.state);

        // Response: HEADERS + END_STREAM closes it from our side too.
        try conn.sendHeaders(&out, id, &.{.{ .name = ":status", .value = "200" }}, true);
        try testing.expectEqual(@as(u32, 0), conn.streams.count());
        // ...and it still reads as closed, not as never-having-existed.
        try testing.expectEqual(StreamState.closed, conn.stream(id).?.state);
        id += 2;
    }
    // An id above the watermark is idle, which is a different answer.
    try testing.expectEqual(@as(?Stream, null), conn.stream(id + 2));
    try testing.expectEqual(@as(u32, 0), conn.streams.count());
    // Capacity settles on the CONCURRENT live streams (one, here), not on the
    // 500 served — the table never sized itself to the request count. Asserted
    // as a bound rather than a number so it survives a hash-map growth policy.
    try testing.expect(conn.streams.capacity() < 32);
}

test "connection: rapid reset (CVE-2023-44487) → ENHANCE_YOUR_CALM" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_reset_streams = 3 });
    defer conn.deinit();

    // Three open-then-cancel rounds stay within the budget…
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var sid: u31 = 1;
    for (0..3) |_| {
        try encodeHeaders(gpa, &wire, sid, &.{0x82}, .{});
        try encodeRstStream(gpa, &wire, sid, .cancel);
        sid += 2;
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try conn.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(u32, 3), conn.reset_streams);
    clearEvents(&events);

    // …the fourth breaches: connection-scoped ENHANCE_YOUR_CALM.
    wire.clearRetainingCapacity();
    try encodeHeaders(gpa, &wire, sid, &.{0x82}, .{});
    try encodeRstStream(gpa, &wire, sid, .cancel);
    try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
}

test "connection: repeated forced stream errors count as resets (rapid reset, server side)" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_reset_streams = 2 });
    defer conn.deinit();

    // Each round: a valid request stream, then DATA on the now half-closed
    // stream → stream-scoped STREAM_CLOSED that we recover (= we RST it).
    var sid: u31 = 1;
    for (0..2) |_| {
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        try encodeHeaders(gpa, &wire, sid, &.{0x82}, .{ .end_stream = true });
        try encodeData(gpa, &wire, sid, "late", .{});
        try expectViolation(&conn, wire.items, error.StreamClosed, .stream);
        try testing.expect(conn.recoverStreamError() != null);
        sid += 2;
    }
    try testing.expectEqual(@as(u32, 2), conn.reset_streams);

    // Budget exhausted: the next recv round convicts the connection.
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, sid, &.{0x82}, .{ .end_stream = true });
    try encodeData(gpa, &wire, sid, "late", .{});
    try expectViolation(&conn, wire.items, error.StreamClosed, .stream);
    try testing.expect(conn.recoverStreamError() != null);
    try expectViolation(&conn, "", error.EnhanceYourCalm, .connection);
}

test "connection: CONTINUATION frame flood (CVE-2024-27316) → ENHANCE_YOUR_CALM" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_continuation_frames = 8 });
    defer conn.deinit();

    // Zero-length CONTINUATIONs never trip the size cap — the frame-count
    // cap has to convict. END_HEADERS is never set.
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{}, .{ .end_headers = false });
    for (0..9) |_| try encodeContinuation(gpa, &wire, 1, &.{}, false);
    try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
}

test "connection: CONTINUATIONs under the limit still assemble" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_continuation_frames = 8 });
    defer conn.deinit();

    // :method GET (0x82) split into one-octet nothing-burgers: HEADERS with
    // an empty fragment + 2 CONTINUATIONs — well under the limit of 8.
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{}, .{ .end_headers = false, .end_stream = true });
    try encodeContinuation(gpa, &wire, 1, &.{}, false);
    try encodeContinuation(gpa, &wire, 1, &.{0x82}, true);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try conn.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 1), events.items.len);
    try testing.expectEqualStrings(":method", events.items[0].headers.headers.fields[0].name);
    try testing.expectEqual(@as(?Violation, null), conn.violation);
}

test "connection: header block over max_header_block → ENHANCE_YOUR_CALM" {
    const gpa = testing.allocator;
    // (a) The first fragment alone blows the cap.
    {
        var conn = try testServerWith(.{ .max_header_block = 64 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        try encodeHeaders(gpa, &wire, 1, &@as([65]u8, @splat(0)), .{ .end_headers = false });
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
    // (b) CONTINUATION growth crosses the cap.
    {
        var conn = try testServerWith(.{ .max_header_block = 64 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        try encodeHeaders(gpa, &wire, 1, &@as([40]u8, @splat(0)), .{ .end_headers = false });
        try encodeContinuation(gpa, &wire, 1, &@as([40]u8, @splat(0)), false);
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
}

test "connection: PING flood → ENHANCE_YOUR_CALM; productive frames reset the budget" {
    const gpa = testing.allocator;
    {
        var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        for (0..8) |_| try encodePing(gpa, &wire, @splat(0), false);
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
    // The same number of PINGs interleaved with real requests is fine —
    // each new request stream resets the budget.
    {
        var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var sid: u31 = 1;
        for (0..4) |_| {
            try encodePing(gpa, &wire, @splat(0), false);
            try encodePing(gpa, &wire, @splat(0), false);
            try encodeHeaders(gpa, &wire, sid, &.{0x82}, .{ .end_stream = true });
            sid += 2;
        }
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(?Violation, null), conn.violation);
        try testing.expectEqual(@as(u32, 4), conn.remote_streams_total);
    }
}

test "connection: SETTINGS and empty-DATA floods → ENHANCE_YOUR_CALM" {
    const gpa = testing.allocator;
    { // SETTINGS spam (each also costs us an ACK).
        var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        for (0..8) |_| try encodeSettings(gpa, &wire, .{});
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
    { // Zero-length DATA without END_STREAM on a live stream.
        var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{});
        for (0..8) |_| try encodeData(gpa, &wire, 1, "", .{});
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
}

test "connection: WINDOW_UPDATE flood → ENHANCE_YOUR_CALM (it is not exempt from the budget)" {
    const gpa = testing.allocator;
    // Connection-level `WINDOW_UPDATE(0, +1)`: no reply frame, no
    // allocation, no window growth worth noticing — and, before this was
    // accounted, no cost to the peer either. The only bound was §6.9.1's
    // 2^31 ceiling: ~2^31 increments at 13 bytes a frame ≈ 27 GB of wire.
    {
        var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        // Exactly the budget: 4 no-progress frames are tolerated…
        for (0..4) |_| try encodeWindowUpdate(gpa, &wire, 0, 1);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(?Violation, null), conn.violation);
        try testing.expectEqual(@as(u32, 4), conn.unproductive_frames);

        // …and the 5th is over it.
        wire.clearRetainingCapacity();
        try encodeWindowUpdate(gpa, &wire, 0, 1);
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
    // Stream-level, on a CLOSED stream: the branch that was a comment-only
    // no-op. It grants credit that can never be spent, so it is never
    // progress no matter what we sent earlier.
    {
        var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
        try encodeRstStream(gpa, &wire, 1, .cancel); // stream closed
        for (0..8) |_| try encodeWindowUpdate(gpa, &wire, 1, 1);
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
}

test "connection: a real download's WINDOW_UPDATE stream is NOT a flood — replenishing spent credit is progress" {
    // The false positive this fix has to avoid: during a large response the
    // peer sends nothing BUT WINDOW_UPDATEs, potentially for minutes. Those
    // replenish credit `sendData` actually consumed, so they must reset the
    // budget rather than burn it. 40 rounds against a budget of 4 — a naive
    // "charge every WINDOW_UPDATE" would have died on round 5.
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
    defer conn.deinit();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);

    // One request stream, then a response we keep feeding.
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    try conn.recv(wire.items, &out, &events);
    try conn.sendHeaders(&out, 1, &.{.{ .name = ":status", .value = "200" }}, false);

    const chunk = "0123456789";
    for (0..40) |_| {
        try conn.sendData(&out, 1, chunk, false);
        wire.clearRetainingCapacity();
        // Both grants a real peer sends per chunk: stream and connection.
        try encodeWindowUpdate(gpa, &wire, 1, chunk.len);
        try encodeWindowUpdate(gpa, &wire, 0, chunk.len);
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(?Violation, null), conn.violation);
    }
    // The second grant of each pair is no progress, but the DATA accounts for it.
    try testing.expectEqual(@as(u32, 0), conn.unproductive_frames);
}

test "connection: one WINDOW_UPDATE for each small DATA frame is NOT a flood, also in one burst and after the stream is over" {
    const gpa = testing.allocator;
    const Burst = struct {
        /// 40 DATA frames of 10 octets go out, then the peer, which reset the
        /// stream where `reset`, answers with `grants` WINDOW_UPDATEs for `sid`.
        fn run(reset: bool, sid: u31, grants: usize) !struct { ?Violation, u32 } {
            var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
            defer conn.deinit();
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            var events: std.ArrayList(Event) = .empty;
            defer freeEvents(&events);
            var wire: std.ArrayList(u8) = .empty;
            defer wire.deinit(gpa);
            try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
            try conn.recv(wire.items, &out, &events);
            try conn.sendHeaders(&out, 1, &.{.{ .name = ":status", .value = "200" }}, false);
            for (0..40) |_| try conn.sendData(&out, 1, "0123456789", false);

            wire.clearRetainingCapacity();
            if (reset) try encodeRstStream(gpa, &wire, 1, .cancel);
            for (0..grants) |_| try encodeWindowUpdate(gpa, &wire, sid, 10);
            conn.recv(wire.items, &out, &events) catch |err| {
                try testing.expectEqual(error.EnhanceYourCalm, err);
                try testing.expect(conn.violation != null);
            };
            return .{ conn.violation, conn.unproductive_frames };
        }
    };
    const allowed = 40 * window_updates_per_data_frame;
    for ([_]bool{ false, true }) |reset| for ([_]u31{ 0, 1 }) |sid| {
        // One for each frame, and all that the 40 frames account for.
        for ([_]usize{ 40, allowed }) |n| {
            const violation, const burnt = try Burst.run(reset, sid, n);
            try testing.expectEqual(@as(?Violation, null), violation);
            try testing.expectEqual(@as(u32, 0), burnt);
        }
        // Beyond that each one burns the budget, and the fifth ends it.
        const at_limit, const burnt = try Burst.run(reset, sid, allowed + 4);
        try testing.expectEqual(@as(?Violation, null), at_limit);
        try testing.expectEqual(@as(u32, 4), burnt);
        const over, _ = try Burst.run(reset, sid, allowed + 5);
        try testing.expect(over.?.scope == .connection);
    };
}

test "windowUpdatesFor: by the frame, by 16 KiB in a large one, and none for an empty one" {
    const k = window_updates_per_data_frame;
    try testing.expectEqual(@as(u32, 0), windowUpdatesFor(0, 16384));
    try testing.expectEqual(@as(u32, k), windowUpdatesFor(1, 16384));
    try testing.expectEqual(@as(u32, k), windowUpdatesFor(16384, 16384));
    try testing.expectEqual(@as(u32, 2 * k), windowUpdatesFor(16385, 16384));
    try testing.expectEqual(@as(u32, 4 * k), windowUpdatesFor(65536, 1 << 20));
    try testing.expectEqual(@as(u32, 3 * k), windowUpdatesFor(300, 100));
    if (@sizeOf(usize) == 8)
        try testing.expectEqual(@as(u32, std.math.maxInt(u32)), windowUpdatesFor(1 << 50, 16384));
}

test "connection: one send in several frames accounts for the WINDOW_UPDATEs of each of them" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{});
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    try conn.recv(wire.items, &out, &events);
    try conn.sendHeaders(&out, 1, &.{.{ .name = ":status", .value = "200" }}, false);
    const body: [40_000]u8 = @splat('x');
    try conn.sendData(&out, 1, &body, false); // 16384, 16384 and 7232
    try testing.expectEqual(@as(u32, 3 * window_updates_per_data_frame), conn.window_updates_due);
    try conn.sendData(&out, 1, "", true);
    try testing.expectEqual(@as(u32, 3 * window_updates_per_data_frame), conn.window_updates_due);
}

/// WINDOW_UPDATE frames in `octets`, for the connection and for a stream.
fn windowUpdates(octets: []const u8) [2]u32 {
    var n: [2]u32 = @splat(0);
    var at: usize = 0;
    while (at < octets.len) {
        const h = FrameHeader.decode(octets[at..][0..frame_header_len]);
        if (h.frame_type == .window_update) n[@intFromBool(h.stream_id != 0)] += 1;
        at += frame_header_len + h.length;
    }
    return n;
}

test "connection: padding of DATA comes back to both windows, in either role" {
    const gpa = testing.allocator;
    for ([_]Role{ .server, .client }) |role| {
        errdefer std.debug.print("role {t}\n", .{role});
        var conn = if (role == .server) try testServer() else Connection.init(gpa, .client, .{});
        defer conn.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        if (role == .server) {
            try encodeHeaders(gpa, &wire, 1, &.{0x83}, .{});
        } else {
            _ = try conn.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, true);
            try encodeSettings(gpa, &wire, .{});
            try encodeHeaders(gpa, &wire, 1, &.{0x88}, .{});
        }
        try conn.recv(wire.items, &out, &events);
        out.clearRetainingCapacity();
        // Whoever uses the connection gives back the octets it sees, no others.
        const frames = 1000;
        for (0..frames) |i| {
            wire.clearRetainingCapacity();
            try encodeData(gpa, &wire, 1, "x", .{ .pad = 255 });
            try conn.recv(wire.items, &out, &events);
            clearEvents(&events);
            try conn.sendWindowUpdate(&out, 0, 1);
            try conn.sendWindowUpdate(&out, 1, 1);
            // The peer always has room for more than it would fill at once.
            errdefer std.debug.print("frame {d}\n", .{i});
            try testing.expect(conn.conn_recv_window >= default_initial_window_size / 2);
            try testing.expect(conn.stream(1).?.recv_window >= default_initial_window_size / 2);
            try testing.expect(conn.conn_recv_window <= default_initial_window_size);
            try testing.expect(conn.stream(1).?.recv_window <= default_initial_window_size);
        }
        // Not a frame for a frame: one for each half window of padding.
        const most = frames * 256 / (default_initial_window_size / 2) + 1;
        for (windowUpdates(out.items)) |n| try testing.expect(n > frames and n <= frames + most);

        // The end of a stream takes its window along; the connection's stays owed.
        out.clearRetainingCapacity();
        wire.clearRetainingCapacity();
        for (0..200) |i| try encodeData(gpa, &wire, 1, "", .{ .pad = 255, .end_stream = i == 199 });
        try conn.recv(wire.items, &out, &events);
        try testing.expect(conn.conn_recv_window >= default_initial_window_size / 2);
        try testing.expect(windowUpdates(out.items)[1] <= 2);
    }
}

test "connection: padding on a window its user filled to the brim does not overflow it" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x83}, .{});
    try conn.recv(wire.items, &out, &events);
    for (0..300) |_| {
        for ([_]u31{ 0, 1 }) |id| {
            const now = if (id == 0) conn.conn_recv_window else conn.stream(1).?.recv_window;
            if (now < max_window_size) try conn.sendWindowUpdate(&out, id, @intCast(max_window_size - now));
        }
        wire.clearRetainingCapacity();
        try encodeData(gpa, &wire, 1, "", .{ .pad = 255 });
        try conn.recv(wire.items, &out, &events);
        try testing.expect(conn.conn_recv_window <= max_window_size);
        try testing.expect(conn.stream(1).?.recv_window <= max_window_size);
    }
}

test "connection: the last DATA of a stream gives padding back to the connection only" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    // The last of them makes it half a window.
    try encodeHeaders(gpa, &wire, 1, &.{0x83}, .{});
    for (0..128) |i| try encodeData(gpa, &wire, 1, "", .{ .pad = 255, .end_stream = i == 127 });
    try conn.recv(wire.items, &out, &events);
    try testing.expectEqual([2]u32{ 1, 0 }, windowUpdates(out.items));
}

test "connection: padding on a stream the peer has ended is given back once" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x83}, .{ .end_stream = true });
    try conn.recv(wire.items, &out, &events);
    wire.clearRetainingCapacity();
    try encodeData(gpa, &wire, 1, "", .{ .pad = 255 });
    try testing.expectError(error.StreamClosed, conn.recv(wire.items, &out, &events));
    try testing.expectEqual(@as(u32, 0), conn.conn_pad_owed);
}

test "connection: DATA of padding only is no progress" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeHeaders(gpa, &wire, 1, &.{0x83}, .{});
    for (0..8) |_| try encodeData(gpa, &wire, 1, "", .{ .pad = 255 });
    try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
}

test "connection: GOAWAY flood → ENHANCE_YOUR_CALM (A1 http F16)" {
    // The .goaway arm parsed and appended an event without ever charging
    // `noteUnproductive`, unlike every sibling frame type (.ping twelve
    // lines above it, .settings, .priority, empty .data, …). A peer could
    // stream GOAWAY frames past any no-progress budget for free.
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    for (0..8) |_| try encodeGoaway(gpa, &wire, 0, .no_error, "");
    try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
}

// ── fuzz: HTTP/2 frame parse + connection recv, never panic ────────────────
//
// `parseFrame` is the pure §6 frame-payload decoder; `Connection.recv` is
// the actual wire-facing entry point (buffers partial frames, enforces
// `max_frame_size` BEFORE slicing a payload out of the receive buffer, then
// calls `parseFrame` with a payload whose `.len` is `h.length` by
// construction — see `recv`'s body). Both see fully attacker-controlled
// bytes: `parseFrame` fuzzed directly for the decode logic itself, `recv`
// fuzzed both cold (still expecting the client preface) and warm (past a
// completed handshake, so frame-type/stream-state dispatch gets exercised
// too) for the end-to-end path.

// ⚠ All three used to slice their drawn bytes to a length that came from
// `smith.valueRangeAtMost(u16, 0, buf.len)`. A ranged draw reads EIGHT input
// octets as a little-endian u64 and returns the range minimum when fewer
// remain, and `bytes` had already consumed `min(buf.len, in.len)` of them — so
// the length was 0 on every input a corpus can carry. `parseFrame` was handed a
// nine-octet header with an EMPTY payload every time (its `h.length` forced to
// 0), and both `recv` harnesses were handed an empty buffer, which returns
// immediately without touching the preface check or the frame loop. One
// `slice` draw per harness reads the corpus entry's own length header instead.

/// `testkit.fuzz.seed`, aliased so the corpora below read as the frame streams
/// they are. A corpus entry is not the frame: the length draw reads a
/// little-endian `u32` first, so a raw frame would arrive minus its own first
/// four octets. `testkit/src/fuzz.zig` carries the other two hazards.
const seed = @import("testkit").fuzz.seed;

/// One §4.1 frame — the nine-octet header its own `encode` produces, followed
/// by `payload`. Built from `FrameHeader.encode` rather than written out as
/// bytes: the first draft of this corpus DID spell the length field by hand and
/// got it wrong (0x11 for a 20-octet HPACK block), which the parser answers by
/// waiting for more input — a seed that reads as a request and decides nothing.
/// Returning an array rather than a slice is what lets `++` build a multi-frame
/// stream out of these.
fn frameArr(
    comptime ft: FrameType,
    comptime flags: u8,
    comptime sid: u31,
    comptime payload: []const u8,
) [frame_header_len + payload.len]u8 {
    return FrameHeader.encodeFitting(.{
        .length = @intCast(payload.len),
        .frame_type = ft,
        .flags = flags,
        .stream_id = sid,
    }) ++ payload[0..payload.len].*;
}

/// The same, wrapped as a single-frame corpus entry.
fn frameSeed(
    comptime ft: FrameType,
    comptime flags: u8,
    comptime sid: u31,
    comptime payload: []const u8,
) []const u8 {
    return seed(&frameArr(ft, flags, sid, payload));
}

/// A HEADERS fragment the module's own HPACK decoder accepts: the RFC 7541 C.3
/// first request (`:method GET`, `:scheme http`, `:path /`, then a literal
/// `:authority www.example.com`).
const hpack_get_request = "\x82\x86\x84\x41\x0fwww.example.com";

/// Whole frames, header and payload in one entry, in the format the length draw
/// reads. Every §6 frame type, each with the payload shape its own parser
/// walks, and beside it the malformed spelling that parser must refuse.
const parse_frame_seeds = [_][]const u8{
    frameSeed(.data, Flags.end_stream, 1, "hello"), // §6.1 DATA, END_STREAM
    frameSeed(.data, Flags.padded, 1, "\x03hi\x00\x00\x00"), // padded DATA: 3 octets of padding
    frameSeed(.data, Flags.padded, 1, "\xff"), // a pad length longer than the payload
    frameSeed(.data, 0, 0, "x"), // DATA on stream 0 is a connection error
    frameSeed(.headers, Flags.end_headers, 1, hpack_get_request), // §6.2 HEADERS
    frameSeed(.headers, Flags.end_headers | Flags.priority, 1, "\x80\x00\x00\x01\x10" ++ hpack_get_request), // HEADERS carrying PRIORITY
    frameSeed(.headers, Flags.priority, 1, "\x80\x00\x00"), // PRIORITY flag with fewer than its 5 octets
    frameSeed(.headers, 0, 0, hpack_get_request), // HEADERS on stream 0
    frameSeed(.priority, 0, 1, "\x00\x00\x00\x00\x10"), // §6.3 PRIORITY
    frameSeed(.priority, 0, 1, "\x00\x00\x00\x00"), // PRIORITY one octet short
    frameSeed(.rst_stream, 0, 1, "\x00\x00\x00\x08"), // §6.4 RST_STREAM, CANCEL
    frameSeed(.rst_stream, 0, 1, "\x00\x00\x00"), // RST_STREAM one octet short
    frameSeed(.settings, 0, 0, "\x00\x03\x00\x00\x00\x64\x00\x04\x00\x01\x00\x00"), // §6.5 two settings
    frameSeed(.settings, Flags.ack, 0, ""), // a SETTINGS ACK carries no payload
    frameSeed(.settings, Flags.ack, 0, "\x00\x03\x00\x00\x00\x64"), // an ACK that does carry one
    frameSeed(.settings, 0, 0, "\x00\x03\x00\x00\x00"), // a length that is not a multiple of six
    frameSeed(.settings, 0, 1, ""), // SETTINGS on a stream other than 0
    frameSeed(.push_promise, Flags.end_headers, 1, "\x00\x00\x00\x02" ++ hpack_get_request), // §6.6 PUSH_PROMISE
    frameSeed(.ping, 0, 0, "\x01\x02\x03\x04\x05\x06\x07\x08"), // §6.7 PING
    frameSeed(.ping, Flags.ack, 0, "\x01\x02\x03\x04\x05\x06\x07\x08"), // a PING ACK
    frameSeed(.ping, 0, 0, "\x01\x02\x03"), // PING with the wrong payload length
    frameSeed(.goaway, 0, 0, "\x00\x00\x00\x03\x00\x00\x00\x01" ++ "why"), // §6.8 GOAWAY with debug data
    frameSeed(.goaway, 0, 0, "\x00\x00\x00\x03"), // GOAWAY truncated inside its fixed part
    frameSeed(.window_update, 0, 0, "\x00\x00\x40\x00"), // §6.9 connection-level WINDOW_UPDATE
    frameSeed(.window_update, 0, 1, "\x00\x00\x00\x00"), // a zero increment is a protocol error
    frameSeed(.window_update, 0, 0, "\x00\x00\x40"), // WINDOW_UPDATE one octet short
    frameSeed(.continuation, Flags.end_headers, 1, "\x82"), // §6.10 CONTINUATION
    frameSeed(@fromBackingInt(@intCast(0xff)), 0, 1, "unknown"), // an unregistered type must be ignored, not refused
};

const fz = @import("fuzz_test.zig");
const FrameMark = fz.Marker(enum { short, rejected, parsed });
const ColdMark = fz.Marker(enum { refused, accepted, with_events });
const WarmMark = fz.Marker(enum { refused, accepted, with_events });

test "fuzz: parseFrame never panics on arbitrary header+payload" {
    try testing.fuzz({}, fuzzParseFrameSmith, .{ .corpus = &parse_frame_seeds });
}

test "fuzz driver: HTTP_FUZZ (h2-parse-frame)" {
    try fz.fuzz_driver.run(fuzzParseFrame, .{ .prefix = "HTTP_FUZZ", .name = "http-h2-parse-frame" });
}

test "fuzz harness: h2 parseFrame, 300 seeds, reaches every outcome" {
    try FrameMark.reach(fuzzParseFrame, "http-h2-parse-frame", 300);
}

fn fuzzParseFrameSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzParseFrame, smith, script[0..n]);
}

fn fuzzParseFrame(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &parse_frame_seeds);
    if (len < frame_header_len) return FrameMark.mark(.short);

    var h = FrameHeader.decode(buf[0..frame_header_len]);
    const payload = buf[frame_header_len..len];
    // `parseFrame` asserts `payload.len == h.length` (its documented
    // precondition, upheld in production by `Connection.recv` slicing
    // exactly `h.length` bytes before calling this) — uphold it here too so
    // the harness targets `parseFrame`'s own decode logic, not a
    // self-inflicted precondition violation. For a well-formed frame in the
    // corpus this is the length the header already declares; the assignment is
    // what lets a mutated or truncated one still be parsed rather than trip an
    // assert the production caller makes impossible.
    h.length = @intCast(payload.len);
    _ = parseFrame(h, payload) catch return FrameMark.mark(.rejected);
    FrameMark.mark(.parsed);
}

test "corpus: every frame seed reaches parseFrame, and the frames decoded are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, drawing
    // exactly the way the harness does.
    //
    // Frames decoded is the number with teeth. The collapsed draw did give
    // `parseFrame` a nine-octet header — the seed's own first nine octets —
    // but with an empty payload and `h.length` forced to 0, so every
    // payload-walking branch in §6 was unreachable: no padding stripped, no
    // settings entry read, no PING data, no GOAWAY debug data. A payload
    // octet consumed is what no zero-length payload can produce.
    var nonempty: usize = 0;
    var decoded: usize = 0;
    var refused: usize = 0;
    var payload_octets: usize = 0;
    for (parse_frame_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (len < frame_header_len) continue;

        var h = FrameHeader.decode(buf[0..frame_header_len]);
        const payload = buf[frame_header_len..len];
        h.length = @intCast(payload.len);
        payload_octets += payload.len;
        if (parseFrame(h, payload)) |_| {
            decoded += 1;
        } else |_| refused += 1;
    }
    try testing.expectEqual(parse_frame_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 28 seeds non-empty and 0 payload octets before
    // the draw was fixed (every call saw an empty payload);
    // 28 / 15 / 13 / 197 after.
    try testing.expectEqual(@as(usize, 15), decoded);
    try testing.expectEqual(@as(usize, 13), refused);
    try testing.expectEqual(@as(usize, 197), payload_octets);
}

/// Byte streams a server sees before the handshake has completed, in the format
/// the length draw reads. The §3.4 preface is 24 fixed octets, which undirected
/// bytes cannot produce, so without these the cold-start harness could only
/// ever exercise `error.BadPreface` — and only once, since the collapsed draw
/// gave it an empty buffer, which returns before even that check.
const empty_settings = frameArr(.settings, 0, 0, "");
const cold_start_seeds = [_][]const u8{
    seed(preface), // the bare magic: enough to clear `preface_pending`
    seed(&(preface.* ++ empty_settings)), // the magic then an empty SETTINGS: a legal handshake
    seed(&(preface.* ++ frameArr(.settings, 0, 0, "\x00\x03\x00\x00\x00\x64\x00\x04\x00\x01\x00\x00"))), // the handshake a real client sends
    seed(&(preface.* ++ empty_settings ++
        frameArr(.headers, Flags.end_headers, 1, hpack_get_request))), // handshake then a request
    seed(preface[0 .. preface.len - 1]), // the magic one octet short: still pending, nothing decided
    seed("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\x00"), // the magic with its last octet wrong
    seed("GET / HTTP/1.1\r\nHost: h\r\n\r\n"), // an HTTP/1.1 request arriving at an h2 server
    seed(&(preface.* ++ frameArr(.headers, Flags.end_headers, 1, ""))), // HEADERS before SETTINGS
    seed(&(preface.* ++ FrameHeader.encodeFitting(.{
        .length = max_allowed_frame_size,
        .frame_type = .settings,
        .flags = 0,
        .stream_id = 0,
    }))), // a first frame claiming the 16 MiB ceiling
};

test "fuzz: Connection.recv never panics on arbitrary bytes (pre-handshake)" {
    try testing.fuzz({}, fuzzConnRecvColdStartSmith, .{ .corpus = &cold_start_seeds });
}

test "fuzz driver: HTTP_FUZZ (h2-recv-cold)" {
    try fz.fuzz_driver.run(fuzzConnRecvColdStart, .{ .prefix = "HTTP_FUZZ", .name = "http-h2-recv-cold" });
}

test "fuzz harness: h2 recv cold start, 300 seeds, reaches every outcome" {
    try ColdMark.reach(fuzzConnRecvColdStart, "http-h2-recv-cold", 300);
}

fn fuzzConnRecvColdStartSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzConnRecvColdStart, smith, script[0..n]);
}

fn fuzzConnRecvColdStart(comptime S: type, src: *S, driver_gpa: std.mem.Allocator) anyerror!void {
    _ = driver_gpa;
    const gpa = testing.allocator; // `freeEvents` and `testServer` free with it
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &cold_start_seeds);

    var conn: Connection = .init(gpa, .server, .{});
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    if (conn.recv(buf[0..len], &out, &events)) |_| ColdMark.mark(.accepted) else |_| ColdMark.mark(.refused);
    if (events.items.len != 0) ColdMark.mark(.with_events);
}

/// Frame streams a server sees after a completed handshake, in the format the
/// length draw reads. This is where frame-type and stream-state dispatch lives,
/// and none of it ran: the collapsed draw handed `recv` an empty buffer, so the
/// `while (… >= frame_header_len)` loop never took a single iteration.
const request_headers = frameArr(.headers, Flags.end_headers, 1, hpack_get_request);
const warm_seeds = [_][]const u8{
    seed(&request_headers), // one HEADERS: opens stream 1
    seed(&(request_headers ++ frameArr(.data, Flags.end_stream, 1, "hello"))), // HEADERS then DATA with END_STREAM
    seed(&(frameArr(.headers, 0, 1, "\x82\x86\x84\x41") ++
        frameArr(.continuation, Flags.end_headers, 1, "\x0fwww.example.com"))), // a header block split across CONTINUATION
    seed(&frameArr(.ping, 0, 0, "\x01\x02\x03\x04\x05\x06\x07\x08")), // PING: must be answered with an ACK
    seed(&frameArr(.settings, Flags.ack, 0, "")), // a SETTINGS ACK for the settings we sent
    seed(&frameArr(.window_update, 0, 0, "\x00\x00\x40\x00")), // WINDOW_UPDATE on the connection
    seed(&frameArr(.rst_stream, 0, 1, "\x00\x00\x00\x08")), // RST_STREAM on a stream never opened
    seed(&frameArr(.goaway, 0, 0, "\x00\x00\x00\x00\x00\x00\x00\x00")), // GOAWAY
    seed(&frameArr(.data, Flags.end_stream, 1, "hello")), // DATA on a stream that was never opened
    seed(&frameArr(.data, 0, 0, "x")), // DATA on stream 0
    seed(&(FrameHeader.encodeFitting(.{
        .length = default_max_frame_size + 1,
        .frame_type = .data,
        .flags = 0,
        .stream_id = 1,
    }) ++ @as([64]u8, @splat('x')))), // a frame declaring one octet more than SETTINGS_MAX_FRAME_SIZE
    seed(&(request_headers ++ request_headers)), // the same stream id opened twice
    seed(&(frameArr(.headers, Flags.end_headers, 3, hpack_get_request) ++ request_headers)), // a stream id going backwards
    seed(&frameArr(.headers, Flags.end_headers, 1, "\xff\xff\xff\xff\xff")), // HEADERS whose HPACK block is malformed
    seed(request_headers[0 .. frame_header_len + 8]), // a frame body truncated mid-stream
    seed(&frameArr(.headers, Flags.end_headers, 1, "\x02\x07CONNECT\x00\x09:protocol\x09websocket\x86\x84\x41\x0fwww.example.com")), // RFC 8441 §5: an extended CONNECT
    seed(&(frameArr(.settings, 0, 0, "\x00\x08\x00\x00\x00\x01") ++ frameArr(.settings, 0, 0, "\x00\x08\x00\x00\x00\x00"))), // §3: offered, then taken back
};

test "fuzz: Connection.recv never panics on arbitrary bytes (post-handshake)" {
    try testing.fuzz({}, fuzzConnRecvWarmSmith, .{ .corpus = &warm_seeds });
}

test "fuzz driver: HTTP_FUZZ (h2-recv-warm)" {
    try fz.fuzz_driver.run(fuzzConnRecvWarm, .{ .prefix = "HTTP_FUZZ", .name = "http-h2-recv-warm" });
}

test "fuzz harness: h2 recv warm, 300 seeds, reaches every outcome" {
    try WarmMark.reach(fuzzConnRecvWarm, "http-h2-recv-warm", 300);
}

fn fuzzConnRecvWarmSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzConnRecvWarm, smith, script[0..n]);
}

fn fuzzConnRecvWarm(comptime S: type, src: *S, driver_gpa: std.mem.Allocator) anyerror!void {
    _ = driver_gpa;
    const gpa = testing.allocator; // `freeEvents` and `testServer` free with it
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &warm_seeds);

    var conn = testServer() catch return;
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    if (conn.recv(buf[0..len], &out, &events)) |_| WarmMark.mark(.accepted) else |_| WarmMark.mark(.refused);
    if (events.items.len != 0) WarmMark.mark(.with_events);
}

test "corpus: every recv seed reaches the connection, and the events raised are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, drawing
    // exactly the way both `recv` harnesses do.
    //
    // Events raised is the second number, and it is the one an empty buffer
    // cannot produce: `recv("")` returns cleanly, having raised nothing and
    // decided nothing — which is what BOTH harnesses did on every input they
    // ever ran. Bytes written back (the SETTINGS the server sends, the PING
    // ACK, a GOAWAY) is the third, for the same reason.
    const gpa = testing.allocator;
    var cold_nonempty: usize = 0;
    var cold_events: usize = 0;
    var cold_written: usize = 0;
    for (cold_start_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) cold_nonempty += 1;

        var conn: Connection = .init(gpa, .server, .{});
        defer conn.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        conn.recv(buf[0..len], &out, &events) catch {};
        cold_events += events.items.len;
        cold_written += out.items.len;
    }
    try testing.expectEqual(cold_start_seeds.len, cold_nonempty);

    var warm_nonempty: usize = 0;
    var warm_events: usize = 0;
    var warm_written: usize = 0;
    for (warm_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) warm_nonempty += 1;

        var conn = testServer() catch continue;
        defer conn.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        conn.recv(buf[0..len], &out, &events) catch {};
        warm_events += events.items.len;
        warm_written += out.items.len;
    }
    try testing.expectEqual(warm_seeds.len, warm_nonempty);

    // Measured 2026-09-07: 0 non-empty seeds, 0 events and 0 octets written
    // on both sides before the draw was fixed; 9 / 4 / 27 cold and
    // 15 / 10 / 17 warm after.
    try testing.expectEqual(@as(usize, 4), cold_events);
    try testing.expectEqual(@as(usize, 27), cold_written);
    try testing.expectEqual(@as(usize, 12), warm_events);
    try testing.expectEqual(@as(usize, 26), warm_written);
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

test "re-audit 2026-10-28: SettingsIterator stops at a short tail instead of slicing past it" {
    // One whole pair plus a 3-octet tail: the second call must end the
    // iteration (a `pos >= len` guard would slice 6 octets out of 3).
    const payload = [_]u8{ 0, 3, 0, 0, 0, 7, 0, 4, 0 };
    var it: SettingsIterator = .{ .payload = &payload };
    const first = it.next().?;
    try testing.expectEqual(Settings.Id.max_concurrent_streams, first.id);
    try testing.expectEqual(@as(u32, 7), first.value);
    try testing.expect(it.next() == null);
    try testing.expect(it.next() == null);
}

/// Feed a refused client HEADERS (`bad`), recover the stream error, then
/// require that a later block indexing the entry the refused block added
/// (dynamic index 62) still decodes.
fn expectRefusedBlockMovedTable(conn: *Connection, bad: []const u8, bad_err: anyerror) !void {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);

    try testing.expectError(bad_err, conn.recv(bad, &out, &events));
    try testing.expect(conn.violation.?.scope == .stream);
    try testing.expect(conn.recoverStreamError() != null);
    clearEvents(&events);
    // Drain anything buffered behind the bad frame (CONTINUATION).
    try conn.recv(&.{}, &out, &events);
    clearEvents(&events);

    try encodeHeaders(gpa, &wire, 7, &.{ 0x82, 0xbe }, .{ .end_stream = true });
    try conn.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(usize, 1), events.items.len);
    const hd = events.items[0].headers;
    try testing.expectEqualStrings("x-a", hd.headers.fields[1].name);
    try testing.expectEqualStrings("b", hd.headers.fields[1].value);
}

test "re-audit 2026-10-28: HEADERS on a half-closed-remote stream still moves the HPACK table" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);

    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    try conn.recv(wire.items, &out, &events);
    clearEvents(&events);

    wire.clearRetainingCapacity();
    const literal = [_]u8{ 0x40, 0x03, 'x', '-', 'a', 0x01, 'b' };
    try encodeHeaders(gpa, &wire, 1, &literal, .{ .end_stream = true });
    try expectRefusedBlockMovedTable(&conn, wire.items, error.StreamClosed);
}

test "re-audit 2026-10-28: HEADERS with a self-dependent PRIORITY still moves the HPACK table" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    const literal = [_]u8{ 0x40, 0x03, 'x', '-', 'a', 0x01, 'b' };
    try encodeHeaders(gpa, &wire, 3, &literal, .{
        .end_stream = true,
        .priority = .{ .exclusive = false, .dependency = 3, .weight = 15 },
    });
    try expectRefusedBlockMovedTable(&conn, wire.items, error.ProtocolError);
}

test "re-audit 2026-10-28: a refused HEADERS split over CONTINUATION still moves the HPACK table" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);

    try encodeHeaders(gpa, &wire, 1, &.{0x82}, .{ .end_stream = true });
    try conn.recv(wire.items, &out, &events);
    clearEvents(&events);

    // The literal is cut in the middle of its name: decoding the first
    // fragment alone would be a COMPRESSION_ERROR (connection scope).
    wire.clearRetainingCapacity();
    try encodeHeaders(gpa, &wire, 1, &.{ 0x40, 0x03, 'x', '-' }, .{ .end_stream = true, .end_headers = false });
    try encodeContinuation(gpa, &wire, 1, &.{ 'a', 0x01, 'b' }, true);
    try expectRefusedBlockMovedTable(&conn, wire.items, error.StreamClosed);
}

// ── whole-module mutation run 2026-11-06: tests the schemata asked for ──────

test "mutation run: a frame of the maximum 24-bit length encodes and decodes" {
    const h: FrameHeader = .{ .length = max_allowed_frame_size, .frame_type = .data, .flags = 0, .stream_id = 1 };
    const back = FrameHeader.decode(&(try h.encode()));
    try testing.expect(back.length == max_allowed_frame_size);
}

test "dataBegun: the octets of a DATA frame that are here, padding not counted, and nothing of any other frame" {
    const gpa = testing.allocator;
    for ([_]struct { bytes: []const u8, here: []const ?usize }{
        .{ .bytes = "\x00\x00\x04\x00\x00\x00\x00\x00\x01abcd", .here = &.{ null, null, null, null, null, null, null, null, null, 0, 1, 2, 3 } },
        // Its pad length, two octets, two of padding.
        .{ .bytes = "\x00\x00\x05\x00\x08\x00\x00\x00\x01\x02ab\x00\x00", .here = &.{ null, null, null, null, null, null, null, null, null, 0, 0, 1, 2, 2 } },
        // More padding than frame.
        .{ .bytes = "\x00\x00\x03\x00\x08\x00\x00\x00\x01\xffab", .here = &.{ null, null, null, null, null, null, null, null, null, 0, 0, 0 } },
        .{ .bytes = "\x00\x00\x04\x01\x04\x00\x00\x00\x01abcd", .here = &@as([13]?usize, @splat(null)) },
    }) |x| {
        for (x.here, 0..) |here, n| {
            var c: Connection = .init(gpa, .server, .{});
            defer c.deinit();
            c.preface_pending = false;
            try c.recv_buf.appendSlice(gpa, x.bytes[0..n]);
            const d = c.dataBegun();
            try testing.expectEqual(here, if (d) |got| got.octets else null);
            if (d) |got| try testing.expectEqual(1, got.stream_id);
        }
    }
}

test "mutation run: a padded DATA frame that is only its pad length byte is an empty DATA frame" {
    // Pad Length 0, no data, no padding: legal (§6.1), 1-byte payload.
    const f = try parseFrame(.{ .length = 1, .frame_type = .data, .flags = Flags.padded, .stream_id = 1 }, &.{0});
    try testing.expectEqual(@as(usize, 0), f.data.data.len);
    // HEADERS with PRIORITY and padding: the 5 priority octets and nothing else.
    const g = try parseFrame(.{ .length = 6, .frame_type = .headers, .flags = Flags.padded | Flags.priority | Flags.end_headers, .stream_id = 1 }, &.{ 0, 0, 0, 0, 0, 0 });
    try testing.expectEqual(@as(usize, 0), g.headers.fragment.len);
    // Pad Length equal to what is left after the prefix is the largest legal pad.
    try testing.expectError(error.ProtocolError, parseFrame(.{ .length = 1, .frame_type = .data, .flags = Flags.padded, .stream_id = 1 }, &.{1}));
    try testing.expectError(error.FrameSizeError, parseFrame(.{ .length = 0, .frame_type = .data, .flags = Flags.padded, .stream_id = 1 }, &.{}));
}

test "mutation run: recv drops the consumed prefix before it appends" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodePing(gpa, &wire, "01234567".*, false);
    for (0..3) |_| try conn.recv(wire.items, &out, &events);
    // Only the last frame is still held: the earlier ones were compacted away.
    try testing.expectEqual(wire.items.len, conn.recv_buf.items.len);
}

test "mutation run: a 24-byte client preface that is wrong in its last byte fails at once" {
    const gpa = testing.allocator;
    var conn: Connection = .init(gpa, .server, .{});
    defer conn.deinit();
    var bad: [preface.len]u8 = undefined;
    @memcpy(&bad, preface);
    bad[bad.len - 1] ^= 1;
    try expectViolation(&conn, &bad, error.ProtocolError, .connection);
}

test "mutation run: a malformed PRIORITY on stream 0 is a connection error, not a stream reset" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeRawFrame(gpa, &wire, .priority, 0, 0, &.{ 0, 0, 0, 0, 1 });
    try expectViolation(&conn, wire.items, error.ProtocolError, .connection);
}

test "mutation run: SETTINGS_INITIAL_WINDOW_SIZE may lift an open stream window to exactly 2^31-1" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, false);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var payload: [6]u8 = undefined;
    var n: usize = 0;
    putSetting(@ptrCast(&payload), &n, .initial_window_size, max_window_size);
    try encodeRawFrame(gpa, &wire, .settings, 0, 0, &payload);
    try client.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(i64, max_window_size), client.stream(sid).?.send_window);
}

test "mutation run: a retired stream is closed, an unused id is invalid, for every send call" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, false);
    try client.sendRstStream(&out, sid, .cancel); // closed and retired from the table
    try testing.expectEqual(StreamState.closed, client.stream(sid).?.state);
    try testing.expectError(error.StreamNotWritable, client.sendHeaders(&out, sid, &.{}, true));
    try testing.expectError(error.StreamNotWritable, client.sendData(&out, sid, "x", false));
    try client.sendRstStream(&out, sid, .cancel); // allowed again: the frame is just sent
    try client.sendWindowUpdate(&out, sid, 5);
    try testing.expectError(error.InvalidStream, client.sendHeaders(&out, 99, &.{}, true));
    try testing.expectError(error.InvalidStream, client.sendData(&out, 99, "x", false));
    try testing.expectError(error.InvalidStream, client.sendRstStream(&out, 99, .cancel));
    try testing.expectError(error.InvalidStream, client.sendWindowUpdate(&out, 99, 5));
}

test "caller-contract violations are errors, not panics (2026-11-07)" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    // FrameHeader.encode: the length field is 24 bits.
    const too_long: FrameHeader = .{ .length = max_allowed_frame_size + 1, .frame_type = .data, .flags = 0, .stream_id = 1 };
    try testing.expectError(error.FrameTooLarge, too_long.encode());
    const longest: FrameHeader = .{ .length = max_allowed_frame_size, .frame_type = .data, .flags = 0, .stream_id = 1 };
    try testing.expectEqual(longest, FrameHeader.decode(&(try longest.encode())));

    // parseFrame: a payload that disagrees with its header.
    try testing.expectError(error.FrameSizeError, parseFrame(.{ .length = 2, .frame_type = .ping, .flags = 0, .stream_id = 0 }, &.{0}));

    // Variable-length encoders refuse a payload over 2^24-1 before writing.
    const big = try gpa.alloc(u8, max_allowed_frame_size + 1);
    defer gpa.free(big);
    try testing.expectError(error.FrameTooLarge, encodeRawFrame(gpa, &out, .data, 0, 1, big));
    try testing.expectError(error.FrameTooLarge, encodeData(gpa, &out, 1, big, .{}));
    try testing.expectError(error.FrameTooLarge, encodeData(gpa, &out, 1, big[0 .. max_allowed_frame_size - 1], .{ .pad = 1 }));
    try testing.expectError(error.FrameTooLarge, encodeHeaders(gpa, &out, 1, big[5..], .{ .priority = .{ .dependency = 0, .exclusive = false, .weight = 0 } }));
    try testing.expectError(error.FrameTooLarge, encodePushPromise(gpa, &out, 1, 2, big[3..], true));
    try testing.expectError(error.FrameTooLarge, encodeGoaway(gpa, &out, 0, .no_error, big[7..]));
    try testing.expectError(error.FrameTooLarge, encodeContinuation(gpa, &out, 1, big, true));
    try testing.expectEqual(@as(usize, 0), out.items.len);
    // ...and accept exactly 2^24-1.
    try encodeGoaway(gpa, &out, 0, .no_error, big[9..]);
    try testing.expectEqual(@as(usize, frame_header_len + max_allowed_frame_size), out.items.len);
    out.clearRetainingCapacity();

    // WINDOW_UPDATE: a zero increment is refused.
    try testing.expectError(error.InvalidIncrement, encodeWindowUpdate(gpa, &out, 0, 0));
    try testing.expectEqual(@as(usize, 0), out.items.len);

    // Connection: wrong role, zero increment, window overflow — no state change, nothing written.
    var server: Connection = .init(gpa, .server, .{});
    defer server.deinit();
    try testing.expectError(error.WrongRole, server.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, true));
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "GET" }}, false);
    out.clearRetainingCapacity();
    const conn_before = client.conn_recv_window;
    const st_before = client.stream(sid).?.recv_window;
    try testing.expectError(error.InvalidIncrement, client.sendWindowUpdate(&out, 0, 0));
    try testing.expectError(error.WindowOverflow, client.sendWindowUpdate(&out, 0, max_window_size));
    try testing.expectError(error.WindowOverflow, client.sendWindowUpdate(&out, sid, max_window_size));
    try testing.expectEqual(conn_before, client.conn_recv_window);
    try testing.expectEqual(st_before, client.stream(sid).?.recv_window);
    try testing.expectEqual(@as(usize, 0), out.items.len);
    // The largest increment that still fits is accepted.
    try client.sendWindowUpdate(&out, 0, @intCast(max_window_size - conn_before));
    try testing.expectEqual(@as(i64, max_window_size), client.conn_recv_window);
}

test "a hand-set zero remote SETTINGS_MAX_FRAME_SIZE does not spin (2026-11-07)" {
    const gpa = testing.allocator;
    var client: Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const sid = try client.startStream(&out, &.{.{ .name = ":method", .value = "POST" }}, false);
    client.remote_settings.max_frame_size = 0;
    out.clearRetainingCapacity();
    try client.sendData(&out, sid, "ab", true);
    try testing.expectEqual(@as(usize, 2 * (frame_header_len + 1)), out.items.len);
}

// ── whole-module mutation run, wave 2 (2026-11-07) ──────────────────────────

test "mutation run 2: a connection WINDOW_UPDATE that replenishes spent credit is progress, not a flood frame" {
    // A long download is the peer sending nothing but WINDOW_UPDATEs; the
    // first one after DATA we sent must reset the unproductive counter, or
    // a legitimate transfer walks into ENHANCE_YOUR_CALM.
    const gpa = testing.allocator;
    var cli = Connection.init(gpa, .client, .{});
    defer cli.deinit();
    var srv = Connection.init(gpa, .server, .{});
    defer srv.deinit();
    var c2s: std.ArrayList(u8) = .empty;
    defer c2s.deinit(gpa);
    var s2c: std.ArrayList(u8) = .empty;
    defer s2c.deinit(gpa);
    var ev: std.ArrayList(Event) = .empty;
    defer {
        for (ev.items) |*e| e.deinit(gpa);
        ev.deinit(gpa);
    }
    try cli.sendPreface(&c2s);
    const sid = try cli.startStream(&c2s, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/" },
    }, true);
    try srv.sendPreface(&s2c);
    try srv.recv(c2s.items, &s2c, &ev);
    c2s.clearRetainingCapacity();
    try cli.sendPing(&c2s, @splat(0)); // one no-progress frame first
    try srv.recv(c2s.items, &s2c, &ev);
    c2s.clearRetainingCapacity();
    try testing.expect(srv.unproductive_frames > 0);
    try srv.sendData(&s2c, sid, "abc", false);
    try encodeWindowUpdate(gpa, &c2s, 0, 3);
    try srv.recv(c2s.items, &s2c, &ev);
    try testing.expectEqual(@as(@TypeOf(srv.unproductive_frames), 0), srv.unproductive_frames);
}

test "mutation run 2: errorCode is the RFC 9113 §7 table — each detected violation goes on the wire with its own code" {
    const cases = [_]struct { Error, ErrorCode }{
        .{ error.ProtocolError, .protocol_error },
        .{ error.InternalError, .internal_error },
        .{ error.FlowControlError, .flow_control_error },
        .{ error.SettingsTimeout, .settings_timeout },
        .{ error.StreamClosed, .stream_closed },
        .{ error.FrameSizeError, .frame_size_error },
        .{ error.RefusedStream, .refused_stream },
        .{ error.Cancel, .cancel },
        .{ error.CompressionError, .compression_error },
        .{ error.ConnectError, .connect_error },
        .{ error.EnhanceYourCalm, .enhance_your_calm },
        .{ error.InadequateSecurity, .inadequate_security },
        .{ error.Http11Required, .http_1_1_required },
    };
    for (cases) |c| try testing.expectEqual(c[1], errorCode(c[0]));
}

test "a second GOAWAY never raises the announced last-stream-id (§6.8, 2026-11-07)" {
    const gpa = testing.allocator;
    var server: Connection = .init(gpa, .server, .{});
    defer server.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    server.highest_remote_stream_id = 5;
    try server.sendGoaway(&out, .no_error, "");
    server.highest_remote_stream_id = 9; // a stream opened (and refused) after the drain GOAWAY
    try server.sendGoaway(&out, .no_error, "");
    try testing.expectEqual(@as(?u31, 5), server.goaway_sent);
    const second = out.items[frame_header_len + 8 ..];
    try testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, second[frame_header_len..][0..4], .big));
}

// ── mutation run 2026-11-12 (client half): the wipes of the raw frame buffer ─

/// An allocator that notes every block handed back with `needle` still in it.
/// It never resizes or remaps in place, so a growing list always takes the
/// allocate-copy-free path.
const WipeWatch = struct {
    backing: Allocator,
    needle: []const u8,
    dirty_frees: u32 = 0,
    frees: u32 = 0,

    fn allocator(s: *WipeWatch) Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *WipeWatch = @ptrCast(@alignCast(ctx));
        return s.backing.rawAlloc(len, a, ra);
    }

    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *WipeWatch = @ptrCast(@alignCast(ctx));
        if (std.mem.find(u8, memory, s.needle) != null) s.dirty_frees += 1;
        s.frees += 1;
        s.backing.rawFree(memory, a, ra);
    }
};

const wipe_secret = "S3CR3T-TOKEN-4711";
/// What the first literal looks like ON THE WIRE: the HPACK prefix (literal
/// without indexing, a one-byte name, a 17-byte value) and then the secret. The
/// decoded copy (`Decoder.storage`, which `toOwnedSlice` shrinks by moving it
/// when the block is left behind) has no such prefix, so it never matches.
const wipe_needle = "\x00\x01x\x11" ++ wipe_secret;

/// A literal header field without indexing (no HPACK table entry, no Huffman):
/// `name` (one byte) and a `value_len`-byte value that starts with the secret.
fn wipeLiteral(buf: []u8, name: u8, value_len: usize) []const u8 {
    buf[0] = 0x00;
    buf[1] = 0x01;
    buf[2] = name;
    buf[3] = @intCast(value_len);
    @memset(buf[4..][0..value_len], '.');
    @memcpy(buf[4..][0..wipe_secret.len], wipe_secret);
    return buf[0 .. 4 + value_len];
}

test "connection: the raw frame buffer and the header-block assembly leave no secret in a block they free (unsafe builds; mutation run 2026-11-12)" {
    // A safe build's `free` overwrites the block with `undefined` before the
    // allocator sees it, so the wipes can only be observed in the unsafe modes.
    // The test still runs everywhere (the frames must parse).
    const unsafe = !std.debug.runtime_safety;
    const tgpa = testing.allocator;
    var lit_buf: [64]u8 = undefined;

    // (1) `recv_buf` grows past its first allocation, whose block still holds
    // the previous call's HEADERS frame (compaction leaves consumed bytes
    // behind `len`): the old block is zeroed before it is freed.
    {
        var ww: WipeWatch = .{ .backing = tgpa, .needle = wipe_needle };
        var conn: Connection = .init(ww.allocator(), .server, .{});
        defer conn.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(tgpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(tgpa);

        try wire.appendSlice(tgpa, preface);
        try encodeSettings(tgpa, &wire, .{});
        try conn.recv(wire.items, &out, &events);
        clearEvents(&events); // the peer's SETTINGS

        wire.clearRetainingCapacity();
        try encodeHeaders(tgpa, &wire, 1, wipeLiteral(&lit_buf, 'x', wipe_secret.len), .{ .end_headers = true });
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(usize, 1), events.items.len);

        wire.clearRetainingCapacity();
        try encodeRawFrame(tgpa, &wire, @fromBackingInt(@intCast(0xEE)), 0, 0, &@as([300]u8, @splat(0)));
        try conn.recv(wire.items, &out, &events);
        try testing.expect(ww.frees >= 1); // the old block really was handed back
        if (unsafe) try testing.expectEqual(@as(u32, 0), ww.dirty_frees);
    }

    // (2) A header block in two frames: the CONTINUATION outgrows the buffer
    // the HEADERS began (its block holds the secret), and the finished block
    // is zeroed before it goes back.
    {
        var ww: WipeWatch = .{ .backing = tgpa, .needle = wipe_needle };
        var conn: Connection = .init(ww.allocator(), .server, .{});
        defer conn.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(tgpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(tgpa);

        try wire.appendSlice(tgpa, preface);
        try encodeSettings(tgpa, &wire, .{});
        try conn.recv(wire.items, &out, &events);
        clearEvents(&events); // the peer's SETTINGS

        wire.clearRetainingCapacity();
        try encodeHeaders(tgpa, &wire, 1, wipeLiteral(&lit_buf, 'x', wipe_secret.len), .{ .end_headers = false });
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(usize, 0), events.items.len);
        try testing.expect(conn.assembling != null);

        wire.clearRetainingCapacity();
        try encodeContinuation(tgpa, &wire, 1, wipeLiteral(&lit_buf, 'y', 58), true);
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(usize, 1), events.items.len);
        try testing.expect(conn.assembling == null);
        const hl = events.items[0].headers.headers;
        try testing.expectEqual(@as(usize, 2), hl.fields.len);
        try testing.expect(ww.frees >= 2); // the grown block and the finished block
        if (unsafe) try testing.expectEqual(@as(u32, 0), ww.dirty_frees);
    }
}

test "connection: the limits are inclusive (frame size, CONTINUATION count, header block) and a dead connection stays dead (mutation run 2026-11-12)" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);

    // A frame of exactly `max_frame_size` is accepted, one octet more is a
    // FRAME_SIZE_ERROR (§4.2).
    {
        var conn = try testServer();
        defer conn.deinit();
        wire.clearRetainingCapacity();
        const max = conn.local_settings.max_frame_size;
        const payload = try gpa.alloc(u8, max + 1);
        defer gpa.free(payload);
        @memset(payload, 0);
        try encodeRawFrame(gpa, &wire, @fromBackingInt(@intCast(0xEE)), 0, 0, payload[0..max]);
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(?Violation, null), conn.violation);
        wire.clearRetainingCapacity();
        try encodeRawFrame(gpa, &wire, @fromBackingInt(@intCast(0xEE)), 0, 0, payload);
        try expectViolation(&conn, wire.items, error.FrameSizeError, .connection);
    }

    // `max_continuation_frames` CONTINUATIONs complete a block; the next one is flood.
    {
        var conn = try testServerWith(.{ .max_continuation_frames = 8 });
        defer conn.deinit();
        wire.clearRetainingCapacity();
        try encodeHeaders(gpa, &wire, 1, &.{}, .{ .end_headers = false, .end_stream = true });
        for (0..7) |_| try encodeContinuation(gpa, &wire, 1, &.{}, false);
        try encodeContinuation(gpa, &wire, 1, &.{0x82}, true);
        clearEvents(&events);
        try conn.recv(wire.items, &out, &events);
        try testing.expectEqual(@as(usize, 1), events.items.len);
        try testing.expectEqual(@as(?Violation, null), conn.violation);
    }

    // A header block of exactly `max_header_block` octets is accepted, whether the
    // HEADERS frame alone or HEADERS plus CONTINUATION reaches it; one more is not.
    {
        var conn = try testServerWith(.{ .max_header_block = 64 });
        defer conn.deinit();
        wire.clearRetainingCapacity();
        try encodeHeaders(gpa, &wire, 1, &@as([64]u8, @splat(0)), .{ .end_headers = false });
        try conn.recv(wire.items, &out, &events);
        try testing.expect(conn.assembling != null);
        try testing.expectEqual(@as(?Violation, null), conn.violation);
        wire.clearRetainingCapacity();
        try encodeContinuation(gpa, &wire, 1, &.{0}, false);
        try expectViolation(&conn, wire.items, error.EnhanceYourCalm, .connection);
    }
    {
        var conn = try testServerWith(.{ .max_header_block = 64 });
        defer conn.deinit();
        wire.clearRetainingCapacity();
        try encodeHeaders(gpa, &wire, 1, &@as([40]u8, @splat(0)), .{ .end_headers = false });
        try encodeContinuation(gpa, &wire, 1, &@as([24]u8, @splat(0)), false);
        try conn.recv(wire.items, &out, &events);
        try testing.expect(conn.assembling != null);
        try testing.expectEqual(@as(?Violation, null), conn.violation);
    }

    // While a block is open, a frame of another TYPE on the SAME stream breaks it (§6.10).
    {
        var conn = try testServer();
        defer conn.deinit();
        wire.clearRetainingCapacity();
        try encodeHeaders(gpa, &wire, 1, &.{}, .{ .end_headers = false });
        try encodeData(gpa, &wire, 1, "x", .{});
        try expectViolation(&conn, wire.items, error.ProtocolError, .connection);
    }

    // A connection that has failed refuses every later byte, valid or not.
    {
        var conn = try testServer();
        defer conn.deinit();
        wire.clearRetainingCapacity();
        try encodeRawFrame(gpa, &wire, .ping, 0, 0, "short"); // §6.7: exactly 8 octets
        try expectViolation(&conn, wire.items, error.FrameSizeError, .connection);
        wire.clearRetainingCapacity();
        try encodePing(gpa, &wire, @splat(0), false);
        try testing.expectError(error.ProtocolError, conn.recv(wire.items, &out, &events));
    }
}

test "wipeUsed: dispatched frames and the spare capacity are zero, a frame received in part stays and completes" {
    const gpa = testing.allocator;
    var conn = Connection.init(gpa, .client, .{});
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);

    try encodeSettings(gpa, &wire, .{}); // a client waits for the server's SETTINGS first
    try encodePing(gpa, &wire, "AAAAAAAA".*, false);
    try encodePing(gpa, &wire, "BBBBBBBB".*, false);
    try conn.recv(wire.items, &out, &events);
    // The second call compacts: C is dispatched, D is there in part, and the
    // bytes of A and B beyond them are still in the spare capacity.
    wire.clearRetainingCapacity();
    try encodePing(gpa, &wire, "CCCCCCCC".*, false);
    try encodePing(gpa, &wire, "DDDDDDDD".*, false);
    const frame_len = frame_header_len + 8;
    try conn.recv(wire.items[0 .. frame_len + 12], &out, &events);
    try testing.expectEqual(@as(usize, frame_len), conn.recv_pos);
    try testing.expect(!std.mem.allEqual(u8, conn.recv_buf.unusedCapacitySlice(), 0));
    try testing.expect(!std.mem.allEqual(u8, conn.recv_buf.items[0..conn.recv_pos], 0));

    conn.wipeUsed();
    try testing.expect(std.mem.allEqual(u8, conn.recv_buf.items[0..conn.recv_pos], 0));
    try testing.expect(std.mem.allEqual(u8, conn.recv_buf.unusedCapacitySlice(), 0));
    try testing.expectEqualSlices(u8, wire.items[frame_len .. frame_len + 12], conn.recv_buf.items[conn.recv_pos..]);

    try conn.recv(wire.items[frame_len + 12 ..], &out, &events);
    try testing.expectEqualStrings("DDDDDDDD", &events.items[events.items.len - 1].ping.data);
}

test "SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 8441, 3): 0 or 1, and never 0 after 1" {
    const gpa = testing.allocator;
    for ([_]struct { []const u32, ?bool }{
        .{ &.{0}, false },
        .{ &.{1}, true },
        .{ &.{ 0, 1, 1 }, true },
        .{ &.{ 1, 0 }, null },
        .{ &.{2}, null },
        .{ &.{std.math.maxInt(u32)}, null },
    }) |c| {
        // Within one frame, and each value in a frame of its own.
        for ([_]bool{ false, true }) |apart| {
            var conn: Connection = .init(gpa, .client, .{});
            defer conn.deinit();
            var wire: std.ArrayList(u8) = .empty;
            defer wire.deinit(gpa);
            var payload: [18]u8 = undefined;
            for (c[0], 0..) |v, i| {
                std.mem.writeInt(u16, payload[i * 6 ..][0..2], 0x8, .big);
                std.mem.writeInt(u32, payload[i * 6 + 2 ..][0..4], v, .big);
                if (apart) try encodeRawFrame(gpa, &wire, .settings, 0, 0, payload[i * 6 ..][0..6]);
            }
            if (!apart) try encodeRawFrame(gpa, &wire, .settings, 0, 0, payload[0 .. c[0].len * 6]);
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            var events: std.ArrayList(Event) = .empty;
            defer events.deinit(gpa);
            const got = conn.recv(wire.items, &out, &events);
            if (c[1]) |want| {
                try got;
                try testing.expectEqual(want, conn.remote_settings.enable_connect_protocol);
            } else try testing.expectError(error.ProtocolError, got);
        }
    }
}

test "PING: the answers to our own are no flood, answers nobody asked for are" {
    const gpa = testing.allocator;
    var conn: Connection = .init(gpa, .client, .{});
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer events.deinit(gpa);
    try encodeSettings(gpa, &wire, .{});
    try conn.recv(wire.items, &out, &events);
    wire.clearRetainingCapacity();
    try encodePing(gpa, &wire, "are-you?".*, true);
    for (0..5000) |_| {
        out.clearRetainingCapacity();
        events.clearRetainingCapacity();
        try conn.sendPing(&out, "are-you?".*);
        try conn.recv(wire.items, &out, &events);
    }
    const flood: ?anyerror = for (0..100_000) |_| {
        out.clearRetainingCapacity();
        events.clearRetainingCapacity();
        conn.recv(wire.items, &out, &events) catch |err| break err;
    } else null;
    try testing.expect(flood.? == error.EnhanceYourCalm);
}

/// Slots of the stream table that a lookup cannot stop at: std's maps probe
/// linearly until a slot that was never used, and a removed one does not count.
fn streamSlotsInUse(c: *const Connection) usize {
    var n: usize = 0;
    for (0..c.streams.capacity()) |i| {
        if (!c.streams.metadata.?[i].isFree()) n += 1;
    }
    return n;
}

test "a long connection leaves the stream table short to probe" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);

    // 50 streams live at any time, 2000 served.
    const live = 50;
    var id: u31 = 1;
    for (0..2000) |i| {
        bytes.clearRetainingCapacity();
        try encodeHeaders(gpa, &bytes, id, &.{0x82}, .{ .end_stream = true, .end_headers = true });
        try conn.recv(bytes.items, &out, &events);
        for (events.items) |*ev| ev.deinit(gpa);
        events.clearRetainingCapacity();
        if (i >= live) {
            out.clearRetainingCapacity();
            try conn.sendHeaders(&out, id - 2 * live, &.{.{ .name = ":status", .value = "200" }}, true);
        }
        id += 2;
    }
    try testing.expectEqual(@as(u32, live), conn.streams.count());
    for (0..live) |k| try testing.expectEqual(StreamState.half_closed_remote, conn.stream(id - 2 - 2 * @as(u31, @intCast(k))).?.state);
    // The live streams and the few removed since the last rehash, never the
    // whole table: the other slots end a lookup.
    try testing.expect(streamSlotsInUse(&conn) <= live + conn.streams.capacity() / 8);
}

test "a PING nobody asked for is charged also while an answer to ours is due" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try conn.sendPing(&out, "are-you?".*);
    try encodePing(gpa, &wire, "it-is-me".*, false);
    try conn.recv(wire.items, &out, &events);
    try testing.expectEqual(@as(u32, 1), conn.unproductive_frames);
    try testing.expectEqual(@as(u32, 1), conn.pings_out);
}

/// A client and what it has sent, its handshake done.
const FloodRig = struct {
    conn: Connection,
    out: std.ArrayList(u8) = .empty,
    wire: std.ArrayList(u8) = .empty,
    events: std.ArrayList(Event) = .empty,

    fn init(options: Connection.Options) !FloodRig {
        var r: FloodRig = .{ .conn = .init(testing.allocator, .client, options) };
        errdefer r.deinit();
        try encodeSettings(testing.allocator, &r.wire, .{});
        try r.take();
        return r;
    }

    fn deinit(r: *FloodRig) void {
        r.conn.deinit();
        r.out.deinit(testing.allocator);
        r.wire.deinit(testing.allocator);
        freeEvents(&r.events);
    }

    fn take(r: *FloodRig) !void {
        defer r.wire.clearRetainingCapacity();
        r.out.clearRetainingCapacity();
        clearEvents(&r.events);
        try r.conn.recv(r.wire.items, &r.out, &r.events);
    }

    fn open(r: *FloodRig) !u31 {
        return r.conn.startStream(&r.out, &.{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":path", .value = "/" },
            .{ .name = ":authority", .value = "example.com" },
        }, true);
    }

    fn head(r: *FloodRig, sid: u31, end: bool) !void {
        try encodeHeaders(testing.allocator, &r.wire, sid, &.{0x88}, .{ .end_stream = end });
        try r.take();
    }

    fn data(r: *FloodRig, sid: u31, bytes: []const u8) !void {
        try encodeData(testing.allocator, &r.wire, sid, bytes, .{});
        try r.take();
    }
};

test "what a stream's window let the peer send before it knew of our reset is no flood, however small its frames" {
    for ([_]bool{ false, true }) |by_error| {
        var r: FloodRig = try .init(.{ .max_unproductive_frames = 4, .settings = .{ .initial_window_size = 100 } });
        defer r.deinit();
        const sid = try r.open();
        try r.head(sid, false);
        try r.data(sid, "ten octets");
        if (by_error) {
            // More than the window has: the stream ends with an error of its own.
            try testing.expectError(error.FlowControlError, r.data(sid, strRepeat("x", 91)));
            try testing.expectEqual(sid, r.conn.recoverStreamError().?.stream_id);
        } else try r.conn.sendRstStream(&r.out, sid, .cancel);
        // 90 octets of it may be on their way.
        for (0..30) |_| try r.data(sid, "abc");
        try testing.expectEqual(@as(u32, 0), r.conn.unproductive_frames);
        try testing.expectEqual(@as(i64, default_initial_window_size - 10), r.conn.conn_recv_window);
        // No honest peer sends more.
        for (0..4) |_| try r.data(sid, "a");
        try testing.expectError(error.EnhanceYourCalm, r.data(sid, "a"));
    }
}

test "the late frames of one stream are not paid from another one's window, and an empty one is never free" {
    var r: FloodRig = try .init(.{ .max_unproductive_frames = 4, .settings = .{ .initial_window_size = 10 } });
    defer r.deinit();
    const a = try r.open();
    const b = try r.open();
    try r.head(a, false);
    try r.head(b, false);
    try r.conn.sendRstStream(&r.out, a, .cancel);
    try r.conn.sendRstStream(&r.out, b, .cancel);
    try r.data(a, "");
    try testing.expectEqual(@as(u32, 1), r.conn.unproductive_frames);
    try r.data(a, "ten octets");
    try testing.expectEqual(@as(u32, 1), r.conn.unproductive_frames); // no progress either
    try r.data(a, "a");
    try testing.expectEqual(@as(u32, 2), r.conn.unproductive_frames);
    try r.data(b, "ten octets");
    try testing.expectEqual(@as(u32, 2), r.conn.unproductive_frames);
}

test "padding of a late frame is paid from the window too" {
    var r: FloodRig = try .init(.{ .settings = .{ .initial_window_size = 20 } });
    defer r.deinit();
    const sid = try r.open();
    try r.head(sid, false);
    try r.conn.sendRstStream(&r.out, sid, .cancel);
    // 11 octets of the window each, one of them data.
    for ([_]u32{ 0, 1 }) |charged| {
        try encodeData(testing.allocator, &r.wire, sid, "a", .{ .pad = 9 });
        try r.take();
        try testing.expectEqual(charged, r.conn.unproductive_frames);
    }
}

test "a stream that is gone and not remembered as reset gets one window of late octets with its stream error" {
    var r: FloodRig = try .init(.{ .settings = .{ .initial_window_size = 20 } });
    defer r.deinit();
    const sid = try r.open();
    try r.head(sid, true);
    try testing.expectError(error.StreamClosed, r.data(sid, "a"));
    try testing.expectEqual(sid, r.conn.recoverStreamError().?.stream_id);
    for ([_]u32{ 0, 0, 1 }) |charged| {
        try r.data(sid, "ten octets");
        try testing.expectEqual(charged, r.conn.unproductive_frames);
    }
}

test "the head of a pushed stream is no answer to a request, and counts" {
    var r: FloodRig = try .init(.{ .settings = .{ .enable_push = true } });
    defer r.deinit();
    const sid = try r.open();
    try r.head(sid, false);
    try encodePushPromise(testing.allocator, &r.wire, sid, 2, &.{0x82}, true);
    try r.take();
    try testing.expectEqual(@as(u32, 0), r.conn.unproductive_frames);
    try r.head(2, true);
    try testing.expectEqual(@as(u32, 1), r.conn.unproductive_frames);
}

test "a tunnel that the peer resets once it is open is no cancelled request, whoever of the two resets it" {
    const gpa = testing.allocator;
    for ([_]struct { []const u8, []const []const u8, u32 }{
        .{ "CONNECT", &.{"200"}, 0 },
        .{ "CONNECT", &.{ "103", "299" }, 0 },
        .{ "CONNECT", &.{}, 1 },
        .{ "CONNECT", &.{"103"}, 1 },
        .{ "CONNECT", &.{"407"}, 1 },
        .{ "CONNECT", &.{"2000"}, 1 },
        .{ "GET", &.{"200"}, 1 },
    }) |case| for ([_]bool{ false, true }) |by_client| {
        errdefer std.debug.print("  {s}, {d} heads, by_client={}\n", .{ case[0], case[1].len, by_client });
        var client: Connection = .init(gpa, .client, .{});
        defer client.deinit();
        var server: Connection = .init(gpa, .server, .{});
        defer server.deinit();
        var c2s: std.ArrayList(u8) = .empty;
        defer c2s.deinit(gpa);
        var s2c: std.ArrayList(u8) = .empty;
        defer s2c.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        try client.sendPreface(&c2s);
        try server.sendPreface(&s2c);
        const sid = try client.startStream(&c2s, &.{
            .{ .name = ":method", .value = case[0] },
            .{ .name = ":authority", .value = "example.com" },
            // A client that would like to be believed: here, and in a block behind it.
            .{ .name = ":status", .value = "200" },
        }, false);
        try client.sendHeaders(&c2s, sid, &.{.{ .name = ":status", .value = "200" }}, true);
        try deliver(&c2s, &server, &s2c, &events);
        clearEvents(&events);
        for (case[1]) |status| try server.sendHeaders(&s2c, sid, &.{
            .{ .name = ":status", .value = status },
            .{ .name = "x-method", .value = "CONNECT" },
        }, false);
        if (by_client) {
            try deliver(&s2c, &client, &c2s, &events);
            clearEvents(&events);
            try client.sendRstStream(&c2s, sid, .cancel);
            try deliver(&c2s, &server, &s2c, &events);
        } else {
            // The head and the reset behind it come with one read.
            try server.sendRstStream(&s2c, sid, .cancel);
            try deliver(&s2c, &client, &c2s, &events);
        }
        try testing.expectEqual(case[2], (if (by_client) server else client).reset_streams);
    };
}

test "as many streams as a server allows by default may be given up at once, each with frames on their way" {
    var r: FloodRig = try .init(.{});
    defer r.deinit();
    var ids: [100]u31 = undefined;
    for (&ids) |*id| {
        id.* = try r.open();
        try r.head(id.*, false);
    }
    for (ids) |id| try r.conn.sendRstStream(&r.out, id, .cancel);
    for (0..3) |_| for (ids) |id| try r.data(id, "late");
    try testing.expectEqual(@as(u32, 0), r.conn.reset_streams);
    try testing.expectEqual(@as(u32, 0), r.conn.unproductive_frames);
}

test "answers without a body are no flood: each is to a request of ours" {
    var r: FloodRig = try .init(.{ .max_unproductive_frames = 4 });
    defer r.deinit();
    for (0..20) |_| try r.head(try r.open(), true);
    // They are progress, as a request is at a server: what was counted before is forgotten.
    for (0..20) |_| {
        try encodePing(testing.allocator, &r.wire, "anybody?".*, false);
        try r.take();
        try r.head(try r.open(), true);
    }
    // A second block on one stream is a flood.
    const sid = try r.open();
    try r.head(sid, false);
    for (0..4) |_| try r.head(sid, false);
    try testing.expectError(error.EnhanceYourCalm, r.head(sid, false));
}

test "frames of an unknown type are a flood like any other" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_unproductive_frames = 4 });
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    const unknown = [_]u8{ 0, 0, 0, 0x42, 0, 0, 0, 0, 0 };
    var wire: [6 * unknown.len]u8 = undefined;
    for (0..6) |i| @memcpy(wire[i * unknown.len ..][0..unknown.len], &unknown);
    try testing.expectError(error.EnhanceYourCalm, conn.recv(&wire, &out, &events));
}

test "SETTINGS_NO_RFC7540_PRIORITIES: 0 or 1, kept; anything else ends the connection (RFC 9218 §2.1)" {
    const gpa = testing.allocator;
    for ([_]u8{ 1, 2 }) |value| {
        var conn = try testServer();
        defer conn.deinit();
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        var events: std.ArrayList(Event) = .empty;
        defer freeEvents(&events);
        const frame = [_]u8{ 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, value };
        if (value == 1) {
            try conn.recv(&frame, &out, &events);
            try testing.expect(conn.remote_settings.no_rfc7540_priorities);
        } else try testing.expectError(error.ProtocolError, conn.recv(&frame, &out, &events));
    }
}

test "blockBegun and dataBegun: what a part of a frame tells, and a part of the preface does not" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    // HEADERS, and a CONTINUATION nobody announced: the type is the 4th octet.
    for ([_]u8{ 0x1, 0x9 }) |frame_type| {
        var conn = try testServer();
        defer conn.deinit();
        try conn.recv(&.{ 0, 0, 1 }, &out, &events);
        try testing.expect(!conn.blockBegun());
        try conn.recv(&.{frame_type}, &out, &events);
        try testing.expect(conn.blockBegun());
    }
    // Twelve octets that would be a DATA frame, in place of the preface.
    var fresh: Connection = .init(gpa, .server, .{});
    defer fresh.deinit();
    try fresh.recv(&.{ 0, 0, 5, 0, 0, 0, 0, 0, 1, 'a', 'b', 'c' }, &out, &events);
    try testing.expect(fresh.dataBegun() == null);
}

test "lendData: more frames than the list takes are refused, and it stays as it was" {
    const gpa = testing.allocator;
    var conn = try testServer();
    defer conn.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    try encodeHeaders(gpa, &wire, 1, &.{ 0x82, 0x86, 0x84 }, .{ .end_stream = true, .end_headers = true });
    try conn.recv(wire.items, &out, &events);
    var lent: LentData = .{ .len = 4 };
    try testing.expectError(error.FrameTooLarge, conn.lendData(&lent, 1, "x", false));
    try testing.expectEqual(@as(usize, 4), lent.len);
}

test "a flood of PRIORITY_UPDATE frames is charged like any flood" {
    const gpa = testing.allocator;
    var conn = try testServerWith(.{ .max_unproductive_frames = 4, .priority_updates = true });
    defer conn.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var events: std.ArrayList(Event) = .empty;
    defer freeEvents(&events);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    for (0..6) |_| try encodePriorityUpdate(gpa, &wire, 1, .{ .urgency = 1 });
    try testing.expectError(error.EnhanceYourCalm, conn.recv(wire.items, &out, &events));
}
