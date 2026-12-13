// SPDX-License-Identifier: MIT

//! A small per-connection state machine on top of `frame`: reassembles a
//! fragmented message (§5.4), tracks the close handshake (§7.1.1/§5.5.1),
//! and enforces an aggregate max-message-size cap (§5.4 doesn't bound
//! this — a fragmented message can otherwise grow unboundedly even with
//! every individual frame under `max_frame_size`).
//!
//! `Connection` owns no I/O: `receive` is fed the caller's read buffer
//! (same streaming `.need_more` contract as `frame.parseFrame`) and
//! returns an `Event` describing what happened; writing replies (pong,
//! close) is the caller's job via `frame.writeFrame` — `frame.pongFor`
//! and `frame.encodeCloseBody` are the matching helpers.

const std = @import("std");
const frame = @import("frame.zig");
const deflate = @import("deflate.zig");

/// Incremental (streaming) UTF-8 validator (RFC 6455 §8.1/§5.6, "Fail-fast
/// UTF-8 across fragments" — found by the web-server consumer's Autobahn lane; fixed). Carries at most the state of one partially-consumed
/// multi-byte sequence across calls, which is what lets a text message's
/// UTF-8 be checked one fragment at a time instead of only once the whole
/// message is reassembled — a code point legitimately split across two
/// WebSocket fragments (§5.4 permits this) must not fail here, but a byte
/// that can never become part of valid UTF-8 must fail as soon as it is
/// seen, not after every remaining fragment has also been read and copied.
///
/// This is NOT a second, independently-invented UTF-8 validator: it is
/// `std.unicode.utf8ValidateSlice`'s own algorithm (a range-table check —
/// see that function's `first[]` table and the `info >> 4`-selected
/// continuation-byte range) decomposed into one state transition per byte,
/// using the identical table and the identical per-position ranges. Whether
/// std rejects a truncated-at-the-end sequence before or after checking an
/// individual continuation byte's range differs from what this validator
/// does step by step, but the two can never disagree on the final verdict
/// for a complete byte string: every check either algorithm makes (valid
/// lead byte, size, per-position continuation range, no trailing partial
/// sequence) is a separate necessary condition ANDed into one boolean, so
/// evaluation order cannot change the result. `Connection`'s equivalence
/// test (below) checks exactly this, over many strings split at every
/// possible fragment boundary.
pub const IncrementalUtf8 = struct {
    /// Continuation bytes still needed to complete the multi-byte sequence
    /// currently in progress. 0 = ready for a new lead byte or an ASCII
    /// byte (the state at a valid message boundary).
    remaining: u2 = 0,
    /// Valid range for the very next continuation byte. Only the byte
    /// immediately following a lead byte is narrowed (this is what excludes
    /// overlong encodings and the surrogate range — exactly what std's
    /// `info >> 4` selects for that one byte); every continuation byte
    /// after that uses the generic 0x80-0xBF range, restored here the
    /// moment the narrowed byte is consumed.
    accept_lo: u8 = 0x80,
    accept_hi: u8 = 0xBF,

    // Lead-byte classification codes and the 256-entry table built from
    // them, copied byte-for-byte from `std.unicode.utf8ValidateSliceImpl`'s
    // private `first[]` table (`.cannot_encode_surrogate_half` variant —
    // WebSocket text must not encode a surrogate half, same as std's
    // default `utf8ValidateSlice`) rather than re-derived, so the two can
    // never silently diverge on which bytes are legal lead bytes or how a
    // lead byte's value narrows its first continuation byte's range.
    const xx: u8 = 0xF1; // invalid start byte
    const as: u8 = 0xF0; // ASCII (never read: filtered by the `< 0x80` check below)
    const s1: u8 = 0x02; // accept 0 (generic), size 2
    const s2: u8 = 0x13; // accept 1 (0xA0-0xBF), size 3 -- excludes overlong 3-byte (lead 0xE0)
    const s3: u8 = 0x03; // accept 0 (generic), size 3
    const s4: u8 = 0x23; // accept 2 (0x80-0x9F), size 3 -- excludes surrogates D800-DFFF (lead 0xED)
    const s5: u8 = 0x34; // accept 3 (0x90-0xBF), size 4 -- excludes overlong 4-byte (lead 0xF0)
    const s6: u8 = 0x04; // accept 0 (generic), size 4
    const s7: u8 = 0x44; // accept 4 (0x80-0x8F), size 4 -- excludes > U+10FFFF (lead 0xF4)
    const lead_byte_info = @as([128]u8, @splat(as)) ++ @as([64]u8, @splat(xx)) ++ [_]u8{
        xx, xx, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1,
        s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1, s1,
        s2, s3, s3, s3, s3, s3, s3, s3, s3, s3, s3, s3, s3, s4, s3, s3,
        s5, s6, s6, s6, s7, xx, xx, xx, xx, xx, xx, xx, xx, xx, xx, xx,
    };

    /// Feed the next chunk of bytes -- a whole frame payload, a handful of
    /// bytes, or the entire message at once; the result is the same either
    /// way. Returns as soon as a byte is seen that can never become part of
    /// valid UTF-8 (RFC 6455 §8.1's "fail the connection" on invalid UTF-8,
    /// applied at the earliest byte that makes it certain, not only once
    /// the complete message has been read).
    pub fn feed(self: *IncrementalUtf8, bytes: []const u8) error{InvalidUtf8}!void {
        var i: usize = 0;
        while (i < bytes.len) {
            if (self.remaining == 0) {
                // Fast path: a run of ASCII bytes needs no state at all;
                // 32 at a time, then one by one up to the first non-ASCII
                // (byte-at-a-time made a fragmented 4 KiB text message
                // 1.2x coder's read, which does not validate at all).
                const V = @Vector(32, u8);
                while (i + 32 <= bytes.len) {
                    const chunk: V = bytes[i..][0..32].*;
                    if (@reduce(.Or, chunk >= @as(V, @splat(0x80)))) break;
                    i += 32;
                }
                while (i < bytes.len and bytes[i] < 0x80) i += 1;
                if (i >= bytes.len) break;
            }
            try self.feedByte(bytes[i]);
            i += 1;
        }
    }

    fn feedByte(self: *IncrementalUtf8, b: u8) error{InvalidUtf8}!void {
        if (self.remaining == 0) {
            if (b < 0x80) return; // ASCII
            const info = lead_byte_info[b];
            if (info == xx) return error.InvalidUtf8;
            self.remaining = @intCast((info & 7) - 1); // size - 1 continuation bytes
            self.accept_lo = 0x80;
            self.accept_hi = 0xBF;
            switch (info >> 4) {
                0 => {},
                1 => self.accept_lo = 0xA0,
                2 => self.accept_hi = 0x9F,
                3 => self.accept_lo = 0x90,
                4 => self.accept_hi = 0x8F,
                else => unreachable,
            }
            return;
        }
        if (b < self.accept_lo or b > self.accept_hi) return error.InvalidUtf8;
        self.remaining -= 1;
        // Only the byte right after the lead byte is narrowed -- every
        // continuation byte after that uses the generic range (matches
        // std: c2/c3 are always checked against plain 0x80-0xBF).
        self.accept_lo = 0x80;
        self.accept_hi = 0xBF;
    }

    /// Call once the message is complete (FIN received). A partial sequence
    /// still pending here means the message ended mid-code-point -- every
    /// byte seen was individually fine, but RFC 3629 requires a complete
    /// sequence, and this one never got its last continuation byte(s).
    pub fn finish(self: *const IncrementalUtf8) error{InvalidUtf8}!void {
        if (self.remaining != 0) return error.InvalidUtf8;
    }
};

pub const Connection = struct {
    role: frame.Role,
    /// Per-frame payload cap, forwarded to `frame.parseFrame` (close 1009).
    max_frame_size: u64,
    /// Reassembly scratch space, caller-owned. Its length *is* the
    /// aggregate max-message-size cap: a fragmented (or oversized single-
    /// frame) message that would not fit triggers `error.MessageTooLarge`
    /// (close 1009).
    message_buf: []u8,
    message_len: usize = 0,
    /// Non-null while a fragmented text/binary message is in progress —
    /// the opcode of the frame that started it (continuation frames don't
    /// carry it). Control frames may still interleave freely while this
    /// is set (§5.4): `receive` dispatches control opcodes before
    /// touching fragmentation state.
    fragment_opcode: ?frame.Opcode = null,
    /// This side has sent a close frame.
    close_sent: bool = false,
    /// This side has received a close frame.
    close_received: bool = false,
    /// W3-websocket-F4: `message_buf` bounds the reassembled message's
    /// aggregate *size*, but §5.4 says nothing about frame *count* — many
    /// small (even zero-byte) CONTINUATION frames can otherwise reassemble
    /// forever without ever tripping `MessageTooLarge` (measured: 20,000,000
    /// empty CONTINUATION frames, 0 bytes of payload, `message_len` stays 0,
    /// the state machine stays open). Bounds how many frames — the initial
    /// TEXT/BINARY frame plus every CONTINUATION — may make up one
    /// reassembled message; exceeding it is `error.TooManyFragments` (close
    /// 1009). The default is generous enough that no legitimate
    /// low-MTU-driven fragmentation pattern should ever reach it (this
    /// module's own consumer, `bacnet`, never fragments at all — one frame
    /// per BVLC message).
    max_fragments: u32 = 1 << 16,
    /// Frames consumed by the message currently being reassembled
    /// (including the initial one); reset when a message starts or ends.
    fragment_count: u32 = 0,
    /// F9 remainder (this module's audit): `DataAfterClose` bounds DATA
    /// frames arriving after `close_received`, but control frames (ping,
    /// a second close) still flowed through unbounded -- measured: 10^6
    /// PINGs after `close_received` produced 10^6 `.ping` events and 0
    /// errors. RFC 6455 §1.4 says a peer "discards any further data
    /// received" once it has seen a close frame; this caps how many
    /// FRAMES of any kind may still arrive afterward before that is
    /// enforced as a protocol violation instead of served forever.
    /// Generous default: a well-behaved peer sends little more than its
    /// own close frame (plus maybe one in-flight ping/pong) once it has
    /// seen ours.
    max_frames_after_close: u32 = 1 << 12,
    /// Frames received while `close_received` was already true (the frame
    /// that SETS `close_received` does not count itself).
    frames_after_close: u32 = 0,
    /// "Fail-fast UTF-8 across fragments": incremental UTF-8
    /// state for the text message currently being reassembled (meaningless,
    /// and never fed, while `fragment_opcode` is `.binary` or null). Reset
    /// to `.{}` whenever a new fragmented TEXT message starts; every
    /// fragment's payload is fed to it as that fragment arrives, so invalid
    /// UTF-8 in an early fragment is caught at that fragment instead of
    /// only once the whole message has been reassembled.
    text_utf8: IncrementalUtf8 = .{},
    /// "Fail fast on invalid UTF-8 within one frame": how far
    /// into a text frame that has not fully arrived yet `receive` has
    /// already checked (see `checkPartialText`).
    partial_text: PartialText = .{},
    /// permessage-deflate (RFC 7692), set by `enableDeflate` once the
    /// handshake negotiated it: RSV1 is then accepted on the first frame of
    /// a text/binary message, and such a message is decompressed into
    /// `message_buf` (whose length stays the cap on the PLAIN message — the
    /// decompression-bomb bound). This buffer holds the compressed bytes of
    /// one message (every fragment's, concatenated) plus
    /// `deflate.inflate_tail.len` bytes the decoder needs after them; its
    /// length is therefore the cap on the COMPRESSED message
    /// (`error.MessageTooLarge`, close 1009). null = not negotiated.
    compressed_buf: ?[]u8 = null,
    compressed_len: usize = 0,
    /// The decoder's window (`deflate.Window`, 64 KiB), set with
    /// `compressed_buf`; used only inside `receive`, so connections that
    /// never receive concurrently may share one.
    inflate_window: ?*deflate.Window = null,
    /// The decoder of a peer that keeps its context (`enableDeflateParams`),
    /// instead of `inflate_window`. Poisoned by any failure that loses a
    /// compressed message.
    inflater: ?*deflate.Inflater = null,
    /// The fragmented message in progress is compressed (its first frame
    /// had RSV1): continuations go to `compressed_buf`, and UTF-8 is checked
    /// once, after decompression.
    fragment_compressed: bool = false,

    /// The part of an incomplete text (or text-continuation) frame that
    /// `receive` has already run through UTF-8 validation, so a caller that
    /// retries with a growing buffer (the `.need_more` contract) costs one
    /// pass over the payload, not one per retry. `header` identifies the
    /// frame the progress belongs to: a retry that starts with different
    /// header bytes (caller broke the contract, or the frame is a new one)
    /// starts over from byte 0 instead of reusing another frame's state.
    ///
    /// Only ever makes `receive` fail EARLIER: when the frame completes, its
    /// whole payload is validated again from `text_utf8`, exactly as before
    /// this existed, so nothing here can make an invalid message pass.
    const PartialText = struct {
        header: [14]u8 = undefined,
        /// 0 = no frame in progress.
        header_len: u8 = 0,
        /// Payload bytes already fed to `utf8`.
        checked: usize = 0,
        utf8: IncrementalUtf8 = .{},
    };

    pub fn init(role: frame.Role, message_buf: []u8, max_frame_size: u64) Connection {
        return .{ .role = role, .max_frame_size = max_frame_size, .message_buf = message_buf };
    }

    /// Turn on permessage-deflate receiving after the handshake agreed on it
    /// (`ServerAccept.deflate` / `ClientVerifyResult.deflate` non-null). See
    /// `compressed_buf` for what `buf` holds and bounds; it must be longer
    /// than `deflate.inflate_tail.len`: `error.BufferTooSmall` otherwise, with
    /// deflate left off.
    pub fn enableDeflate(self: *Connection, buf: []u8, window: *deflate.Window) error{BufferTooSmall}!void {
        if (buf.len <= deflate.inflate_tail.len) return error.BufferTooSmall;
        self.compressed_buf = buf;
        self.inflate_window = window;
        self.inflater = null;
    }

    pub const DeflateSetupError = error{
        /// `buf` is not longer than `deflate.inflate_tail.len`.
        BufferTooSmall,
        /// The peer keeps its context (`Params.peerKeepsContext`) but no
        /// `Inflater` was given; running without one would corrupt every
        /// message after the first.
        MissingInflater,
        /// The peer does not keep its context and no `window` was given.
        MissingWindow,
    };

    /// `enableDeflate` for what the handshake agreed on (`params`, from
    /// `ServerAccept.deflate` / `ClientVerifyResult.deflate`): a peer that
    /// keeps its context needs `inflater`, any other needs `window`. The
    /// unused one may be passed and is ignored, so it cannot change the
    /// result. With deflate left off on every error.
    pub fn enableDeflateParams(self: *Connection, buf: []u8, params: deflate.Params, window: ?*deflate.Window, inflater: ?*deflate.Inflater) DeflateSetupError!void {
        if (buf.len <= deflate.inflate_tail.len) return error.BufferTooSmall;
        if (params.peerKeepsContext(self.role)) {
            const i = inflater orelse return error.MissingInflater;
            self.compressed_buf = buf;
            self.inflate_window = null;
            self.inflater = i;
        } else {
            const wnd = window orelse return error.MissingWindow;
            self.compressed_buf = buf;
            self.inflate_window = wnd;
            self.inflater = null;
        }
    }

    pub const Message = struct { opcode: frame.Opcode, payload: []const u8 };

    pub const Event = union(enum) {
        /// `buf` did not contain a complete frame; read more and retry.
        /// The part of a text frame that did arrive has already been
        /// checked: invalid UTF-8 in it is `error.InvalidUtf8` now, not
        /// once the rest of the frame is in.
        need_more,
        /// A non-final fragment was consumed; no message is ready yet.
        frame_consumed,
        /// A complete text or binary message (single-frame or reassembled
        /// from fragments). `payload` borrows either the input `buf`
        /// (single-frame case) or `message_buf` (reassembled case) —
        /// valid until the next `receive` call.
        message: Message,
        /// A ping was received; reply with `frame.pongFor(payload, ..)`.
        ping: []const u8,
        /// A pong was received (a reply to a ping, or unsolicited).
        pong: []const u8,
        /// A close frame was received (§5.5.1); `Connection.close_received`
        /// is now true. Reply with a close frame (echoing the code is
        /// conventional) to complete the closing handshake, then close
        /// the transport once `bothClosed()` is true.
        close: frame.CloseInfo,
    };

    pub const Result = struct { event: Event, consumed: usize };

    /// `frame.FrameError` plus the two errors only a multi-frame `Connection`
    /// can detect: an aggregate message over the `message_buf` cap, and an
    /// invalid frame sequence (a continuation with nothing to continue, or a
    /// new data frame starting before the previous one finished). Every
    /// variant maps to a close code via `frame.closeCode`.
    pub const Error = frame.FrameError || error{
        /// Reassembled (or single-frame) message exceeds `message_buf.len`.
        /// Close 1009.
        MessageTooLarge,
        /// A continuation frame with no message in progress, or a new
        /// text/binary frame while one is already in progress (§5.4).
        /// Close 1002.
        InvalidFragmentation,
        /// The complete text message (or the close reason) is not valid
        /// UTF-8 (§5.6/§5.5.1). Close 1007.
        InvalidUtf8,
        /// W2-A8/websocket-F3: a data frame (text/binary/continuation)
        /// arrived after a close frame was already received. RFC 6455 §1.4:
        /// "after receiving a control frame indicating the connection
        /// should be closed, a peer discards any further data received."
        /// Close 1002.
        DataAfterClose,
        /// W3-websocket-F4: the reassembled message has consumed more than
        /// `max_fragments` frames. Close 1009.
        TooManyFragments,
        /// F9 remainder: more than `max_frames_after_close` frames (of any
        /// kind, including control frames) arrived after `close_received`
        /// was already set. Close 1002 (falls through `closeCode`'s
        /// default, same as `DataAfterClose`).
        TooManyFramesAfterClose,
        /// A permessage-deflate message that does not decompress: not
        /// DEFLATE, a back-reference before the start of the message (no
        /// context takeover), or bytes after a final block. Close 1007.
        InvalidCompressedData,
    };

    /// Feed the next available bytes. Consumes at most one frame per call
    /// (mirrors `frame.parseFrame`); loop, advancing by `consumed`, until
    /// `.need_more`.
    ///
    /// W3-websocket-F7: any error return discards a fragmented message
    /// in progress (`fragment_opcode`/`message_len`/`fragment_count` reset)
    /// before propagating. Before this, a message rejected mid-reassembly
    /// (e.g. `MessageTooLarge` on its second fragment) left its bytes
    /// sitting in `message_buf` with `fragment_opcode` still set — a later,
    /// unrelated CONTINUATION frame would then complete using those
    /// leftover bytes, splicing a message together from data the caller had
    /// already been told was rejected. This does *not* close the
    /// `Connection` permanently: the module owns no I/O and several
    /// existing call sites (see the tests below) deliberately keep using a
    /// `Connection` after an error to process the caller's next, unrelated
    /// message — RFC 6455 §7.1.7's "Fail the Connection" is the transport
    /// decision the caller makes from the returned error/close-code, same as
    /// everywhere else in this module.
    pub fn receive(self: *Connection, buf: []u8) Error!Result {
        errdefer self.discardMessage();
        const parse_opts: frame.ParseOptions = .{ .allow_rsv1 = self.compressed_buf != null };
        const parsed = switch (try frame.parseFrameWith(buf, self.role, self.max_frame_size, parse_opts)) {
            .need_more => {
                try self.checkPartialText(buf);
                return .{ .event = .need_more, .consumed = 0 };
            },
            .frame => |f| f,
        };
        return self.process(parsed);
    }

    /// Where a data frame's payload may be read straight to, instead of
    /// behind its header in the caller's buffer: `conn.Conn` does this for
    /// a frame its reader's buffer cannot hold whole -- one copy
    /// from the transport into `message_buf`, no buffer shuffling, and no
    /// buffer of `max_frame_size` needed. `h` comes from `frame.parseHeaderWith`
    /// with this connection's role, `max_frame_size` and RSV1 option, so every
    /// header check has been made.
    ///
    /// A frame the state machine refuses whatever its payload is fails here,
    /// with the error and in the order `receive` would give once the whole
    /// frame had arrived (review F3: before, such a frame over
    /// the reader's buffer was `FrameExceedsBuffer`, close 1009, where a
    /// buffered one is 1002): data after a close (`TooManyFramesAfterClose`
    /// / `DataAfterClose`), a frame out of sequence (`InvalidFragmentation`),
    /// one fragment too many (`TooManyFragments`), a payload that does not
    /// fit the rest of `message_buf` (`MessageTooLarge`). Null for a frame
    /// that takes another path: a control frame, a compressed frame or a
    /// continuation of a compressed message (those collect in
    /// `compressed_buf`).
    ///
    /// `utf8` is the validator state the payload continues (a fresh one for a
    /// text frame, the message's own for a continuation of a text message;
    /// null for binary): feeding it the payload as it arrives fails a bad
    /// byte at the chunk it came in, as `checkPartialText` does for a buffered
    /// frame. `receiveFrame` validates the whole payload again regardless.
    pub fn directPayload(self: *const Connection, h: frame.Header) Error!?DirectPayload {
        if (h.opcode.isControl()) return null;
        if (self.close_received) {
            if (self.frames_after_close +| 1 > self.max_frames_after_close) return error.TooManyFramesAfterClose;
            return error.DataAfterClose;
        }
        const at: usize, const utf8: ?IncrementalUtf8 = switch (h.opcode) {
            .text, .binary => blk: {
                if (self.fragment_opcode != null) return error.InvalidFragmentation;
                if (h.rsv1) return null;
                break :blk .{ 0, if (h.opcode == .text) IncrementalUtf8{} else null };
            },
            .continuation => blk: {
                const start = self.fragment_opcode orelse return error.InvalidFragmentation;
                if (self.fragment_count +| 1 > self.max_fragments) return error.TooManyFragments;
                if (self.fragment_compressed) return null;
                break :blk .{ self.message_len, if (start == .text) self.text_utf8 else null };
            },
            else => unreachable,
        };
        if (h.payload_len > self.message_buf.len - at) return error.MessageTooLarge;
        return .{ .dest = self.message_buf[at..][0..@intCast(h.payload_len)], .utf8 = utf8 };
    }

    pub const DirectPayload = struct { dest: []u8, utf8: ?IncrementalUtf8 };

    /// `receive` for a frame whose header was checked by `parseHeaderWith`
    /// and whose payload -- exactly `payload_len` bytes, unmasked -- the
    /// caller read into `directPayload`'s `dest`. Every check `receive` makes
    /// after parsing is made here; `Result.consumed` is `parsed.consumed`.
    pub fn receiveFrame(self: *Connection, parsed: frame.Frame) Error!Result {
        errdefer self.discardMessage();
        return self.process(parsed);
    }

    /// W3-websocket-F7: an error discards the message in progress (see
    /// `receive`). Public for a caller that fails a frame itself, between
    /// `directPayload` and `receiveFrame` (`conn.Conn`, review F1).
    pub fn discardMessage(self: *Connection) void {
        self.fragment_opcode = null;
        self.message_len = 0;
        self.fragment_count = 0;
        self.text_utf8 = .{};
        self.partial_text = .{};
        self.compressed_len = 0;
        // A compressed message dropped half way is missing from our window:
        // the peer's context and ours differ from now on.
        if (self.fragment_compressed) if (self.inflater) |i| {
            i.poisoned = true;
        };
        self.fragment_compressed = false;
    }

    fn process(self: *Connection, parsed: frame.Frame) Error!Result {
        self.partial_text = .{};

        // F9 remainder: bound frames of ANY kind (control included) once
        // the peer has already told us it is closing. Checked before
        // control-frame dispatch below, so it catches ping/pong/a second
        // close too, not just data frames (`DataAfterClose` already
        // covers those). The frame that SETS `close_received` (the first
        // close) is not itself counted -- `self.close_received` is still
        // false when it arrives here.
        if (self.close_received) {
            self.frames_after_close +|= 1; // saturates: a cap of maxInt(u32) must not wrap the count
            if (self.frames_after_close > self.max_frames_after_close) return error.TooManyFramesAfterClose;
        }

        if (parsed.opcode.isControl()) {
            return switch (parsed.opcode) {
                .close => blk: {
                    self.close_received = true;
                    const info = try frame.decodeCloseBody(parsed.payload);
                    break :blk .{ .event = .{ .close = info }, .consumed = parsed.consumed };
                },
                .ping => .{ .event = .{ .ping = parsed.payload }, .consumed = parsed.consumed },
                .pong => .{ .event = .{ .pong = parsed.payload }, .consumed = parsed.consumed },
                else => unreachable,
            };
        }

        // W2-A8/websocket-F3: `close_received` existed but `receive` never
        // consulted it — a data frame arriving after the peer's close frame
        // was silently delivered as an ordinary message. RFC 6455 §1.4
        // requires discarding it instead. Checked once, after control-frame
        // dispatch (a peer's own close/ping/pong in response is unaffected)
        // and before the fragmentation-state machine runs, so a stray data
        // frame post-close can never start or continue a reassembly.
        if (self.close_received) return error.DataAfterClose;

        switch (parsed.opcode) {
            .continuation => {
                const start_opcode = self.fragment_opcode orelse return error.InvalidFragmentation;
                self.fragment_count +|= 1;
                if (self.fragment_count > self.max_fragments) return error.TooManyFragments;
                if (self.fragment_compressed) {
                    try self.appendCompressed(parsed.payload);
                    if (!parsed.fin) return .{ .event = .frame_consumed, .consumed = parsed.consumed };
                    self.fragment_opcode = null;
                    self.fragment_count = 0;
                    self.fragment_compressed = false;
                    const payload = try self.inflateMessage(start_opcode);
                    return .{ .event = .{ .message = .{ .opcode = start_opcode, .payload = payload } }, .consumed = parsed.consumed };
                }
                // The size first, as for a one-frame message: a fragment
                // that cannot fit is `MessageTooLarge` whatever its bytes
                // and however it arrived (`checkPartialText` leaves it
                // alone; found by `conn-direct`).
                if (self.message_len + parsed.payload.len > self.message_buf.len) return error.MessageTooLarge;
                // Fed BEFORE `appendFragment`, so an invalid byte anywhere in
                // THIS fragment's payload fails this call -- the whole point
                // of "fail-fast across fragments" -- rather than after the
                // (pointless, at that point) copy into `message_buf`.
                if (start_opcode == .text) try self.text_utf8.feed(parsed.payload);
                try self.appendFragment(parsed.payload);
                if (!parsed.fin) return .{ .event = .frame_consumed, .consumed = parsed.consumed };

                self.fragment_opcode = null;
                self.fragment_count = 0;
                const payload = self.message_buf[0..self.message_len];
                if (start_opcode == .text) {
                    // A message ending mid-code-point: every byte fed so far
                    // was individually fine, but the sequence never got its
                    // last continuation byte(s) (RFC 3629).
                    try self.text_utf8.finish();
                    // Debug/ReleaseSafe cross-check only (`IncrementalUtf8`'s
                    // doc comment explains why the two can't actually
                    // disagree): `std.debug.assert` is not evaluated for its
                    // side effect in ReleaseFast, so this is never the thing
                    // actually enforcing §5.6 there -- `text_utf8.finish()`
                    // above is.
                    std.debug.assert(std.unicode.utf8ValidateSlice(payload));
                }
                return .{ .event = .{ .message = .{ .opcode = start_opcode, .payload = payload } }, .consumed = parsed.consumed };
            },
            .text, .binary => {
                if (self.fragment_opcode != null) return error.InvalidFragmentation;
                if (parsed.rsv1) {
                    self.compressed_len = 0;
                    try self.appendCompressed(parsed.payload);
                    if (parsed.fin) {
                        const payload = try self.inflateMessage(parsed.opcode);
                        return .{ .event = .{ .message = .{ .opcode = parsed.opcode, .payload = payload } }, .consumed = parsed.consumed };
                    }
                    self.fragment_opcode = parsed.opcode;
                    self.fragment_count = 1;
                    self.fragment_compressed = true;
                    return .{ .event = .frame_consumed, .consumed = parsed.consumed };
                }
                if (parsed.fin) {
                    // The cap is the caller's memory budget, so it has to apply
                    // to a one-frame message too — the doc comment on
                    // `message_buf` says so, and before this check the only
                    // bound on an unfragmented message was `max_frame_size`.
                    // The payload is still returned borrowed from `buf` (no
                    // copy into `message_buf`); the buffer's *length* is what
                    // is being honoured here, not its storage.
                    if (parsed.payload.len > self.message_buf.len) return error.MessageTooLarge;
                    if (parsed.opcode == .text) {
                        // Single-frame message: routed through the same
                        // incremental validator as the reassembly path (one
                        // implementation of "is this valid UTF-8", not two)
                        // — feed the whole payload, then check it didn't end
                        // mid-code-point.
                        var v: IncrementalUtf8 = .{};
                        try v.feed(parsed.payload);
                        try v.finish();
                        std.debug.assert(std.unicode.utf8ValidateSlice(parsed.payload)); // see the .continuation branch's comment
                    }
                    return .{ .event = .{ .message = .{ .opcode = parsed.opcode, .payload = parsed.payload } }, .consumed = parsed.consumed };
                }
                self.fragment_opcode = parsed.opcode;
                self.fragment_count = 1;
                self.message_len = 0;
                // The size before the bytes, as everywhere (see the
                // continuation branch).
                if (parsed.payload.len > self.message_buf.len) return error.MessageTooLarge;
                if (parsed.opcode == .text) {
                    self.text_utf8 = .{};
                    try self.text_utf8.feed(parsed.payload);
                }
                try self.appendFragment(parsed.payload);
                return .{ .event = .frame_consumed, .consumed = parsed.consumed };
            },
            else => unreachable, // control opcodes handled above
        }
    }

    /// "Fail fast on invalid UTF-8 within one frame" (Autobahn §6.4.3-4,
    /// found by the web-server consumer's Autobahn lane). `buf` holds a frame that
    /// has not fully arrived; if it is text -- a new text frame, or a
    /// continuation of a text message -- the payload bytes that did arrive
    /// are validated now, so a byte that can never be valid UTF-8 fails the
    /// connection at the TCP chop it came in, not only after the rest of a
    /// possibly huge frame has been read. `buf` is not modified: the bytes
    /// are unmasked into a small copy (`parseFrame` unmasks in place once,
    /// when the frame completes, and must still find them masked).
    ///
    /// Frames that will fail anyway once complete (a text frame inside a
    /// fragmented message, a continuation with nothing to continue, data
    /// after close) are left to that check, so the error they fail with
    /// does not change.
    fn checkPartialText(self: *Connection, buf: []const u8) Error!void {
        const parse_opts: frame.ParseOptions = .{ .allow_rsv1 = self.compressed_buf != null };
        const h = switch (try frame.parseHeaderWith(buf, self.role, self.max_frame_size, parse_opts)) {
            .need_more => return,
            .header => |h| h,
        };
        if (self.close_received) return;
        // Compressed bytes are not text; the message is checked once it is
        // decompressed.
        if (h.rsv1 or (h.opcode == .continuation and self.fragment_compressed)) return;
        const room = switch (h.opcode) {
            .continuation => self.message_buf.len -| self.message_len,
            else => self.message_buf.len,
        };
        // A frame that cannot fit fails as `MessageTooLarge` once complete,
        // whatever its bytes (found by `conn-direct`).
        if (h.payload_len > room) return;
        const start: IncrementalUtf8 = switch (h.opcode) {
            .text => if (self.fragment_opcode == null) .{} else return,
            // One fragment too many fails as `TooManyFragments` once it is
            // complete, whatever its bytes: the chop must not change that.
            .continuation => if (self.fragment_opcode == .text and self.fragment_count +| 1 <= self.max_fragments) self.text_utf8 else return,
            else => return,
        };
        // `parseFrame` said `.need_more` with the whole header present, so
        // the payload is incomplete: `arrived.len < h.payload_len`.
        const arrived = buf[h.len..];

        const p = &self.partial_text;
        const same_frame = p.header_len == h.len and
            std.mem.eql(u8, p.header[0..h.len], buf[0..h.len]) and
            p.checked <= arrived.len;
        if (!same_frame) {
            p.* = .{ .header_len = h.len, .utf8 = start };
            @memcpy(p.header[0..h.len], buf[0..h.len]);
        }

        var chunk: [256]u8 = undefined;
        while (p.checked < arrived.len) {
            const n = @min(chunk.len, arrived.len - p.checked);
            const bytes = chunk[0..n];
            @memcpy(bytes, arrived[p.checked..][0..n]);
            if (h.mask_key) |key| {
                // Payload byte j was masked with key[j % 4]; rotate the key
                // so `applyMask`'s index 0 lines up with byte `checked`.
                var rotated: [4]u8 = undefined;
                for (&rotated, 0..) |*r, i| r.* = key[(p.checked + i) % 4];
                frame.applyMask(bytes, rotated);
            }
            try p.utf8.feed(bytes);
            p.checked += n;
        }
    }

    fn appendCompressed(self: *Connection, payload: []const u8) Error!void {
        // `receiveFrame` takes a frame the caller parsed: RSV1 there without
        // `enableDeflate` is the peer's protocol error, not a null unwrap.
        if (self.inflate_window == null and self.inflater == null) return error.ReservedRsvBits;
        const cbuf = self.compressed_buf orelse return error.ReservedRsvBits;
        if (self.compressed_len + payload.len + deflate.inflate_tail.len > cbuf.len) {
            // This message is lost: with a kept context, so is the sync.
            if (self.inflater) |i| i.poisoned = true;
            return error.MessageTooLarge;
        }
        @memcpy(cbuf[self.compressed_len..][0..payload.len], payload);
        self.compressed_len += payload.len;
    }

    /// Decompress the message collected in `compressed_buf` into
    /// `message_buf` and check a text message's UTF-8 (the same validator
    /// as every other path).
    fn inflateMessage(self: *Connection, opcode: frame.Opcode) Error![]const u8 {
        const len = self.compressed_len;
        self.compressed_len = 0;
        // `BufferTooSmall` cannot happen: `appendCompressed` keeps
        // `inflate_tail.len` bytes of room after the message. Mapped to the
        // cap error rather than added to `Error` (a shared error set).
        const result = if (self.inflater) |i|
            i.inflate(self.compressed_buf.?, len, self.message_buf)
        else
            deflate.inflate(self.compressed_buf.?, len, self.message_buf, self.inflate_window.?);
        const payload = result catch |err| return switch (err) {
            error.BufferTooSmall => error.MessageTooLarge,
            error.MessageTooLarge => error.MessageTooLarge,
            error.InvalidCompressedData => error.InvalidCompressedData,
        };
        if (opcode == .text) {
            var v: IncrementalUtf8 = .{};
            try v.feed(payload);
            try v.finish();
        }
        return payload;
    }

    fn appendFragment(self: *Connection, payload: []const u8) Error!void {
        if (self.message_len + payload.len > self.message_buf.len) return error.MessageTooLarge;
        const dest = self.message_buf[self.message_len..][0..payload.len];
        // A payload read straight into place (`directPayload`) is not copied
        // onto itself.
        if (dest.ptr != payload.ptr) @memcpy(dest, payload);
        self.message_len += payload.len;
    }

    /// The closing handshake (§7.1.1) is done on both sides — the
    /// transport may now be closed.
    pub fn bothClosed(self: *const Connection) bool {
        return self.close_sent and self.close_received;
    }
};

// ── tests ────────────────────────────────────────────────────────────────

test "directPayload: refuses what receive would, in receive's order; null only for control and compressed frames" {
    var buf: [64]u8 = undefined;
    var c: Connection = .init(.server, &buf, 1 << 20);
    const h = struct {
        fn of(op: frame.Opcode, len: u64, rsv1: bool) frame.Header {
            return .{ .fin = true, .opcode = op, .rsv1 = rsv1, .mask_key = .{ 1, 2, 3, 4 }, .len = 6, .payload_len = len };
        }
    }.of;
    // A fresh text frame: slot at 0, a fresh validator; binary: none.
    const t = (try c.directPayload(h(.text, 10, false))).?;
    try testing.expectEqual(@intFromPtr(&buf), @intFromPtr(t.dest.ptr));
    try testing.expectEqual(@as(usize, 10), t.dest.len);
    try testing.expect(t.utf8 != null);
    try testing.expect((try c.directPayload(h(.binary, 64, false))).?.utf8 == null);
    try testing.expectError(error.MessageTooLarge, c.directPayload(h(.binary, 65, false)));
    try testing.expectEqual(@as(?Connection.DirectPayload, null), try c.directPayload(h(.ping, 5, false)));
    try testing.expectEqual(@as(?Connection.DirectPayload, null), try c.directPayload(h(.text, 5, true)));
    try testing.expectError(error.InvalidFragmentation, c.directPayload(h(.continuation, 5, false)));
    // A new message starts at 0 whatever a finished one left in message_len.
    c.message_len = 20;
    try testing.expectEqual(@intFromPtr(&buf), @intFromPtr((try c.directPayload(h(.binary, 64, false))).?.dest.ptr));
    // Mid-message: the slot follows the message and the message's UTF-8
    // state carries on; a new start is refused.
    c.fragment_opcode = .text;
    c.fragment_count = 1;
    try c.text_utf8.feed("\xc5"); // half a code point pending
    const k = (try c.directPayload(h(.continuation, 44, false))).?;
    try testing.expectEqual(@intFromPtr(&buf) + 20, @intFromPtr(k.dest.ptr));
    var carried = k.utf8.?;
    try carried.feed("\xbe");
    try carried.finish();
    var fresh: IncrementalUtf8 = .{};
    try testing.expectError(error.InvalidUtf8, fresh.feed("\xbe"));
    try testing.expectError(error.MessageTooLarge, c.directPayload(h(.continuation, 45, false)));
    try testing.expectError(error.InvalidFragmentation, c.directPayload(h(.binary, 5, false)));
    c.fragment_count = c.max_fragments - 1;
    try testing.expect((try c.directPayload(h(.continuation, 5, false))) != null);
    c.fragment_count = c.max_fragments;
    try testing.expectError(error.TooManyFragments, c.directPayload(h(.continuation, 5, false)));
    c.fragment_count = 1;
    c.fragment_compressed = true;
    try testing.expectEqual(@as(?Connection.DirectPayload, null), try c.directPayload(h(.continuation, 5, false)));
    // After a close: data is refused, past the frame budget as such.
    c.close_received = true;
    try testing.expectError(error.DataAfterClose, c.directPayload(h(.binary, 5, false)));
    c.frames_after_close = c.max_frames_after_close - 1;
    try testing.expectError(error.DataAfterClose, c.directPayload(h(.binary, 5, false)));
    c.frames_after_close = c.max_frames_after_close;
    try testing.expectError(error.TooManyFramesAfterClose, c.directPayload(h(.binary, 5, false)));
}

const testing = std.testing;

fn unmaskedFrame(comptime opcode_byte: u8, payload: []const u8, comptime buf_len: usize) [buf_len]u8 {
    var out: [buf_len]u8 = undefined;
    out[0] = opcode_byte;
    out[1] = @intCast(payload.len);
    @memcpy(out[2..], payload);
    return out;
}

test "reassembles a fragmented text message (RFC 5.7 'Hel'+'lo')" {
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    var wire1 = [_]u8{ 0x01, 0x03, 'H', 'e', 'l' }; // text, fin=0
    const r1 = try conn.receive(&wire1);
    try testing.expectEqual(Connection.Event.frame_consumed, r1.event);

    var wire2 = [_]u8{ 0x80, 0x02, 'l', 'o' }; // continuation, fin=1
    const r2 = try conn.receive(&wire2);
    switch (r2.event) {
        .message => |m| {
            try testing.expectEqual(frame.Opcode.text, m.opcode);
            try testing.expectEqualStrings("Hello", m.payload);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "a UTF-8 codepoint split across fragment boundaries validates correctly" {
    // "A€B" where '€' = 0xE2 0x82 0xAC, split mid-codepoint across two frames.
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    var wire1 = [_]u8{ 0x01, 0x02, 'A', 0xE2 }; // text, fin=0, "A" + first byte of €
    try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(&wire1)).event);

    // continuation, fin=1: remaining 2 bytes of '€' + "B"
    var wire2 = [_]u8{ 0x80, 0x03, 0x82, 0xAC, 'B' };
    const r2 = try conn.receive(&wire2);
    switch (r2.event) {
        .message => |m| try testing.expectEqualStrings("A€B", m.payload),
        else => return error.TestUnexpectedResult,
    }
}

// External anchor (F5): the real `Autobahn|Testsuite` run this
// finding asks for is unobtainable on this host — `wstest` is a Python-2-era
// package broken under Python 3 (`from _version import __version__`, an
// implicit relative import Python 3 removed; confirmed by running it, see
// SPEC.md "External-anchor investigation"). But the suite's §6 UTF-8 cases
// are *data*, not runner logic: `autobahntestsuite/case/case6_x_x.py`
// (installed locally, readable even though the package cannot be imported)
// embeds Markus Kuhn's UTF-8 decoder stress test verbatim
// (http://www.cl.cam.ac.uk/~mgk25/ucs/examples/UTF-8-test.txt) as
// `(is_valid, byte_string)` pairs. That corpus predates this module, RFC
// 6455 and this repository, and is not something "our reading of RFC 6455"
// would reproduce — RFC 6455 §5.6 only says a text payload must be valid
// UTF-8 per RFC 3629; it does not enumerate overlong encodings, lonely
// continuation bytes or surrogate halves. This is therefore the genuine
// external anchor F5 asked for, obtained without running the dead suite.
//
// A representative subset (every category Kuhn's file distinguishes:
// boundary conditions, unexpected continuation bytes, lonely start bytes,
// truncated sequences, overlong encodings of three different code points,
// UTF-16 surrogate halves and pairs, and the non-character code points that
// RFC 3629 permits) is transcribed below, each wrapped in a real single-frame
// unmasked text message and fed through `Connection.receive` — the same
// validation (`IncrementalUtf8` — `std.unicode.utf8ValidateSlice`
// itself before that date) a live Autobahn run would have exercised. This
// corpus is also reused below (`checkUtf8EquivalenceAtEverySplit`) to prove
// `IncrementalUtf8` agrees with `utf8ValidateSlice` regardless of where a
// message is split into fragments.
const Utf8Vector = struct { bytes: []const u8, valid: bool, label: []const u8 };
const kuhn_utf8_vectors = [_]Utf8Vector{
    // 1 — some correct UTF-8 text.
    .{ .bytes = "hello\x24world", .valid = true, .label = "1: U+0024" },
    .{ .bytes = "hello\xC2\xA2world", .valid = true, .label = "1: U+00A2" },
    .{ .bytes = "hello\xE2\x82\xACworld", .valid = true, .label = "1: U+20AC" },
    .{ .bytes = "hello\xF0\xA4\xAD\xA2world", .valid = true, .label = "1: U+24B62" },
    .{ .bytes = "\xCE\xBA\xE1\xBD\xB9\xCF\x83\xCE\xBC\xCE\xB5", .valid = true, .label = "1: kosme" },
    // 2.1 — first possible sequence of a certain length.
    .{ .bytes = "\x00", .valid = true, .label = "2.1: 1-byte min" },
    .{ .bytes = "\xC2\x80", .valid = true, .label = "2.1: 2-byte min" },
    .{ .bytes = "\xE0\xA0\x80", .valid = true, .label = "2.1: 3-byte min" },
    .{ .bytes = "\xF0\x90\x80\x80", .valid = true, .label = "2.1: 4-byte min" },
    .{ .bytes = "\xF8\x88\x80\x80\x80", .valid = false, .label = "2.1: 5-byte (never valid)" },
    .{ .bytes = "\xFC\x84\x80\x80\x80\x80", .valid = false, .label = "2.1: 6-byte (never valid)" },
    // 2.2 — last possible sequence of a certain length.
    .{ .bytes = "\x7F", .valid = true, .label = "2.2: 1-byte max" },
    .{ .bytes = "\xDF\xBF", .valid = true, .label = "2.2: 2-byte max" },
    .{ .bytes = "\xEF\xBF\xBF", .valid = true, .label = "2.2: 3-byte max" },
    .{ .bytes = "\xF4\x8F\xBF\xBF", .valid = true, .label = "2.2: 4-byte max (U+10FFFF)" },
    .{ .bytes = "\xF7\xBF\xBF\xBF", .valid = false, .label = "2.2: 4-byte (never valid)" },
    // 2.3 — other boundary conditions.
    .{ .bytes = "\xED\x9F\xBF", .valid = true, .label = "2.3: U+D7FF (just below surrogates)" },
    .{ .bytes = "\xEE\x80\x80", .valid = true, .label = "2.3: U+E000 (just above surrogates)" },
    .{ .bytes = "\xF4\x90\x80\x80", .valid = false, .label = "2.3: U+110000 (just past max)" },
    // 3.1 — unexpected continuation bytes.
    .{ .bytes = "\x80", .valid = false, .label = "3.1: lone continuation 0x80" },
    .{ .bytes = "\xBF", .valid = false, .label = "3.1: lone continuation 0xBF" },
    .{ .bytes = "\x80\xBF\x80\xBF", .valid = false, .label = "3.1: four lone continuations" },
    // 3.2 — lonely start characters.
    .{ .bytes = "\xC0 \xDF ", .valid = false, .label = "3.2: lonely 2-byte starts" },
    .{ .bytes = "\xE0 \xEF ", .valid = false, .label = "3.2: lonely 3-byte starts" },
    .{ .bytes = "\xF0 \xF7 ", .valid = false, .label = "3.2: lonely 4-byte starts" },
    // 3.3 — sequences with the last continuation byte missing.
    .{ .bytes = "\xC0", .valid = false, .label = "3.3: truncated 2-byte" },
    .{ .bytes = "\xE0\x80", .valid = false, .label = "3.3: truncated 3-byte" },
    .{ .bytes = "\xF0\x80\x80", .valid = false, .label = "3.3: truncated 4-byte" },
    .{ .bytes = "\xDF", .valid = false, .label = "3.3: truncated 2-byte (max lead)" },
    .{ .bytes = "\xEF\xBF", .valid = false, .label = "3.3: truncated 3-byte (max lead)" },
    // 3.5 — impossible bytes.
    .{ .bytes = "\xFE", .valid = false, .label = "3.5: impossible byte 0xFE" },
    .{ .bytes = "\xFF", .valid = false, .label = "3.5: impossible byte 0xFF" },
    .{ .bytes = "\xFE\xFE\xFF\xFF", .valid = false, .label = "3.5: impossible bytes run" },
    // 4.1/4.2/4.3 — overlong encodings of '/' (U+002F), U+0000 and the
    // largest overlong 2-byte form.
    .{ .bytes = "\xC0\xAF", .valid = false, .label = "4.1: overlong '/' (2-byte)" },
    .{ .bytes = "\xE0\x80\xAF", .valid = false, .label = "4.1: overlong '/' (3-byte)" },
    .{ .bytes = "\xF0\x80\x80\xAF", .valid = false, .label = "4.1: overlong '/' (4-byte)" },
    .{ .bytes = "\xC1\xBF", .valid = false, .label = "4.2: maximum overlong 2-byte" },
    .{ .bytes = "\xE0\x9F\xBF", .valid = false, .label = "4.2: maximum overlong 3-byte" },
    .{ .bytes = "\xC0\x80", .valid = false, .label = "4.3: overlong NUL (2-byte)" },
    .{ .bytes = "\xE0\x80\x80", .valid = false, .label = "4.3: overlong NUL (3-byte)" },
    .{ .bytes = "\xF0\x80\x80\x80", .valid = false, .label = "4.3: overlong NUL (4-byte)" },
    // 5.1 — single UTF-16 surrogates (never valid UTF-8).
    .{ .bytes = "\xED\xA0\x80", .valid = false, .label = "5.1: high surrogate D800" },
    .{ .bytes = "\xED\xAD\xBF", .valid = false, .label = "5.1: high surrogate DB7F" },
    .{ .bytes = "\xED\xB0\x80", .valid = false, .label = "5.1: low surrogate DC00" },
    .{ .bytes = "\xED\xBF\xBF", .valid = false, .label = "5.1: low surrogate DFFF" },
    // 5.2 — paired UTF-16 surrogates (still never valid UTF-8).
    .{ .bytes = "\xED\xA0\x80\xED\xB0\x80", .valid = false, .label = "5.2: paired surrogates" },
    // 5.3 — non-character code points: illegal in some interpretations but
    // *valid* UTF-8 per RFC 3629 — the positive control against a validator
    // that over-rejects the FFFE/FFFF range.
    .{ .bytes = "\xEF\xBF\xBE", .valid = true, .label = "5.3: U+FFFE (non-char, valid UTF-8)" },
    .{ .bytes = "\xEF\xBF\xBF", .valid = true, .label = "5.3: U+FFFF (non-char, valid UTF-8)" },
    .{ .bytes = "\xEF\xBF\xBD", .valid = true, .label = "5.3: U+FFFD (replacement char)" },
};

test "external anchor: Autobahn|Testsuite's frozen UTF-8 stress-test corpus (Markus Kuhn, frozen 2026-08-08)" {
    var scratch: [32]u8 = undefined;
    for (kuhn_utf8_vectors) |v| {
        std.debug.assert(v.bytes.len < 126); // every vector fits the 7-bit length form
        var wire_buf: [2 + 32]u8 = undefined;
        wire_buf[0] = 0x81; // FIN=1, opcode=text
        wire_buf[1] = @intCast(v.bytes.len); // unmasked, 7-bit length
        @memcpy(wire_buf[2..][0..v.bytes.len], v.bytes);
        var conn: Connection = .init(.client, &scratch, 1 << 20);
        const result = conn.receive(wire_buf[0 .. 2 + v.bytes.len]);
        if (v.valid) {
            const r = result catch |e| {
                std.debug.print("expected VALID ({s}) but got {t}\n", .{ v.label, e });
                return e;
            };
            switch (r.event) {
                .message => |m| try testing.expectEqualSlices(u8, v.bytes, m.payload),
                else => return error.TestUnexpectedResult,
            }
        } else {
            testing.expectError(error.InvalidUtf8, result) catch |e| {
                std.debug.print("expected INVALID ({s}) but validation accepted it\n", .{v.label});
                return e;
            };
        }
    }
}

// ── IncrementalUtf8 vs. std.unicode.utf8ValidateSlice: the equivalence ─────
//
// "Fail-fast UTF-8 across fragments". `IncrementalUtf8`'s doc
// comment argues BY CONSTRUCTION that it cannot disagree with
// `utf8ValidateSlice` on a complete byte string, no matter how that string is
// chopped into feed() calls -- every check either algorithm makes is one
// necessary condition ANDed into a single boolean, so evaluation order can't
// change the answer. This is the executable version of that argument: run
// both over the same bytes, at every possible split point, and fail loudly
// on the first disagreement rather than trusting the argument alone.
fn checkUtf8EquivalenceAtEverySplit(bytes: []const u8) !void {
    const want = std.unicode.utf8ValidateSlice(bytes);

    // Two-way split at every boundary, including the two degenerate splits
    // (everything fed in one call, or nothing in the first call at all).
    var split: usize = 0;
    while (split <= bytes.len) : (split += 1) {
        var v: IncrementalUtf8 = .{};
        const got = blk: {
            v.feed(bytes[0..split]) catch break :blk false;
            v.feed(bytes[split..]) catch break :blk false;
            v.finish() catch break :blk false;
            break :blk true;
        };
        if (got != want) {
            std.debug.print("split={d} bytes={x} want={} got={}\n", .{ split, bytes, want, got });
            return error.TestUnexpectedResult;
        }
    }

    // Fully fragmented, one byte per feed() call -- the extreme case that
    // subsumes every coarser split above, since a byte's state transition
    // never depends on where a chunk boundary happened to fall.
    {
        var v: IncrementalUtf8 = .{};
        const got = blk: {
            for (bytes, 0..) |_, i| v.feed(bytes[i .. i + 1]) catch break :blk false;
            v.finish() catch break :blk false;
            break :blk true;
        };
        if (got != want) {
            std.debug.print("byte-by-byte bytes={x} want={} got={}\n", .{ bytes, want, got });
            return error.TestUnexpectedResult;
        }
    }
}

test "IncrementalUtf8 agrees with utf8ValidateSlice at every fragment split (Kuhn corpus)" {
    // Reuses the frozen external-anchor corpus above -- it already covers
    // every UTF-8 edge case that matters (overlongs, surrogates, truncated
    // sequences, boundary code points), so the equivalence claim is checked
    // against real adversarial data, not just a handful of hand-picked
    // strings.
    for (kuhn_utf8_vectors) |v| try checkUtf8EquivalenceAtEverySplit(v.bytes);
    try checkUtf8EquivalenceAtEverySplit("A\xE2\x82\xACB"); // "A€B"
    try checkUtf8EquivalenceAtEverySplit("hello, world");
    try checkUtf8EquivalenceAtEverySplit("");
    try checkUtf8EquivalenceAtEverySplit("\xF0\x9F\x98\x80"); // U+1F600, 4-byte
}

test "IncrementalUtf8 agrees with utf8ValidateSlice on random byte strings (fixed seed)" {
    // Not UTF-8-shaped input in general -- most draws are garbage, which is
    // the point: the Kuhn corpus above is curated edge cases, this is
    // unstructured bytes exercising combinations nobody curated by hand.
    // Fixed seed, so this is deterministic and never skips.
    var prng = std.Random.DefaultPrng.init(20260928);
    const random = prng.random();
    var buf: [24]u8 = undefined;
    var iter: usize = 0;
    while (iter < 500) : (iter += 1) {
        const len = random.intRangeAtMost(usize, 0, buf.len);
        random.bytes(buf[0..len]);
        try checkUtf8EquivalenceAtEverySplit(buf[0..len]);
    }
}

// ── external anchor: three foreign WebSocket implementations, executed ──────
//
// F5 asked for an `Autobahn|Testsuite` result. `wstest` is dead on this host
// (Python-2-era package, see SPEC.md "External-anchor investigation"), and its
// §7.9 close-code *case data* was deliberately refused as a freeze target
// because it is only RFC 6455 §7.4.1 restated in Python — our own reading of
// the spec wearing someone else's name. That refusal stands.
//
// What replaces it is not a suite but three real peers, **run**, not read:
//
//   * python-websockets 15.0.1 (BSD-3-Clause) — its sans-io `ServerProtocol`
//     state machine, driven directly with the bytes below;
//   * github.com/coder/websocket v1.8.15 (ISC) — a real server on loopback;
//   * github.com/gorilla/websocket v1.5.3 (BSD-2-Clause) — likewise.
//
// Each `wire` field is the exact masked client→server byte string that was put
// in front of all three (mask key `37 fa 21 3d`, the RFC 6455 §5.7 key), and
// each `peers` field records what they actually did with it — for the two Go
// servers, decoded from the close frame they wrote back onto the socket. The
// distinction from the refused §7.9 case data is the whole point: nobody's
// source was transcribed, three independently-authored implementations were
// executed and their behaviour recorded. It is an oracle that can disagree
// with us, and on its first run it did — see `close_code_1012`/`1013`.
//
// Frozen by tools/{cases,oracle_python,report,emit_zig}.py +
// tools/oracle_go_main.go. These tests run offline and never skip; all
// three implementations can be deleted and nothing here changes. Licences are
// all permissive and nothing is copied, translated or redistributed from any
// of them — what is frozen is observed numeric behaviour on a public wire
// format, which is not a copyrightable expression of theirs.
//
// Verdicts:
//   .accept      all three accepted; this module must too.
//   .reject      all three rejected; this module must too, with `close_code`
//                when they agreed on one.
//   .divergence  all three accepted, this module deliberately rejects. Two
//                independent causes, both of them findings in their own right:
//                (a) RFC 6455 §5.2's minimal-length-encoding MUST ("the
//                minimal number of bytes MUST be used to encode the length"),
//                which none of the three enforces — a 126/127 form carrying a
//                value the shorter form could hold sails through all of them;
//                (b) RFC 6455 §8.1's MUST to fail a text message that is not
//                valid UTF-8 with close 1007 — none of the three validates
//                UTF-8 on receive, which is precisely why Autobahn's §6
//                section exists and why the Kuhn corpus above is carrying
//                that half of the anchor rather than these peers. Pinned so
//                the choice cannot drift silently.
//   .split       the three disagreed with each other, so there is no foreign
//                verdict to assert against — manufacturing a majority here
//                would be inventing an anchor that does not exist. Their
//                three answers are kept in `peers`, and `ours_rejects` /
//                `close_code` pin *this module's* answer so the choice made
//                in the presence of a genuine disagreement cannot drift
//                silently either.
const ForeignVerdict = enum { accept, reject, divergence, split };
const ForeignCase = struct {
    label: []const u8,
    wire: []const u8,
    verdict: ForeignVerdict,
    /// For `.reject`/`.divergence`: the close code the peers agreed on, if
    /// they agreed on one. For `.split`: the close code *this module*
    /// produces. Unused for `.accept`.
    close_code: ?u16,
    /// `.split` only: whether this module rejects these bytes.
    ours_rejects: bool = false,
    peers: []const u8,
};

const foreign_peer_corpus = [_]ForeignCase{
    .{ .label = "valid_text_hello", .wire = "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_ping_hello", .wire = "\x89\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_pong_hello", .wire = "\x8a\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_text_125", .wire = "\x81\xfd\x37\xfa\x21\x3d" ++ (strRepeat("\x56\x9b\x40\x5c", 31)) ++ "\x56", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_text_126_16bit", .wire = "\x81\xfe\x00\x7e\x37\xfa\x21\x3d" ++ (strRepeat("\x56\x9b\x40\x5c", 31)) ++ "\x56\x9b", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_text_empty", .wire = "\x81\x80\x37\xfa\x21\x3d", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_ctrl_125", .wire = "\x89\xfd\x37\xfa\x21\x3d" ++ (strRepeat("\x56\x9b\x40\x5c", 31)) ++ "\x56", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_close_1000", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x12", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1000 gorilla=ACCEPT/1000" },
    .{ .label = "valid_close_1000_reason", .wire = "\x88\x85\x37\xfa\x21\x3d\x34\x12\x43\x44\x52", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1000 gorilla=ACCEPT/1000" },
    .{ .label = "valid_close_empty", .wire = "\x88\x80\x37\xfa\x21\x3d", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_close_1001", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x13", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1001 gorilla=ACCEPT/1001" },
    .{ .label = "valid_close_1003", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x11", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1003 gorilla=ACCEPT/1003" },
    .{ .label = "valid_close_1007", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x15", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1007 gorilla=ACCEPT/1007" },
    .{ .label = "valid_close_1011", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x09", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1011 gorilla=ACCEPT/1011" },
    .{ .label = "valid_close_3000", .wire = "\x88\x82\x37\xfa\x21\x3d\x3c\x42", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/3000 gorilla=ACCEPT/3000" },
    .{ .label = "valid_close_4999", .wire = "\x88\x82\x37\xfa\x21\x3d\x24\x7d", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/4999 gorilla=ACCEPT/4999" },
    .{ .label = "valid_utf8_2byte", .wire = "\x81\x82\x37\xfa\x21\x3d\xf4\x53", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "valid_utf8_4byte", .wire = "\x81\x84\x37\xfa\x21\x3d\xc7\x65\xb3\x94", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "rsv1_set", .wire = "\xc1\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "rsv2_set", .wire = "\xa1\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "rsv3_set", .wire = "\x91\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "opcode_0x3_reserved", .wire = "\x83\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "opcode_0x7_reserved", .wire = "\x87\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "opcode_0xB_reserved", .wire = "\x8b\x80\x37\xfa\x21\x3d", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "opcode_0xF_reserved", .wire = "\x8f\x80\x37\xfa\x21\x3d", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "fragmented_ping", .wire = "\x09\x81\x37\xfa\x21\x3d\x4f", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "fragmented_close", .wire = "\x08\x82\x37\xfa\x21\x3d\x34\x12", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "control_payload_126", .wire = "\x89\xfe\x00\x7e\x37\xfa\x21\x3d" ++ (strRepeat("\x56\x9b\x40\x5c", 31)) ++ "\x56\x9b", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "nonminimal_len16", .wire = "\x81\xfe\x00\x05\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .divergence, .close_code = 1002, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "nonminimal_len16_zero", .wire = "\x81\xfe\x00\x00\x37\xfa\x21\x3d", .verdict = .divergence, .close_code = 1002, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "nonminimal_len64", .wire = "\x81\xff\x00\x00\x00\x00\x00\x00\x00\x05\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", .verdict = .divergence, .close_code = 1002, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    // SPLIT: py=ACCEPT coder=REJECT gorilla=REJECT
    .{ .label = "len64_msb_set", .wire = "\x81\xff\x80\x00\x00\x00\x00\x00\x00\x00\x37\xfa\x21\x3d", .verdict = .split, .close_code = 1002, .ours_rejects = true, .peers = "py=ACCEPT coder=REJECT gorilla=REJECT" },
    .{ .label = "orphan_continuation", .wire = "\x80\x86\x37\xfa\x21\x3d\x58\x88\x51\x55\x56\x94", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "bad_utf8_text", .wire = "\x81\x82\x37\xfa\x21\x3d\xc8\x04", .verdict = .divergence, .close_code = 1007, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "bad_utf8_overlong", .wire = "\x81\x82\x37\xfa\x21\x3d\xf7\x55", .verdict = .divergence, .close_code = 1007, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "bad_utf8_surrogate", .wire = "\x81\x83\x37\xfa\x21\x3d\xda\x5a\xa1", .verdict = .divergence, .close_code = 1007, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "bad_utf8_truncated", .wire = "\x81\x82\x37\xfa\x21\x3d\xd5\x78", .verdict = .divergence, .close_code = 1007, .peers = "py=ACCEPT coder=ACCEPT gorilla=ACCEPT" },
    .{ .label = "close_code_0", .wire = "\x88\x82\x37\xfa\x21\x3d\x37\xfa", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_999", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x1d", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_1004", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x16", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_1005", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x17", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_1006", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x14", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_1012", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x0e", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1012 gorilla=ACCEPT/1012" },
    .{ .label = "close_code_1013", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x0f", .verdict = .accept, .close_code = null, .peers = "py=ACCEPT coder=ACCEPT/1013 gorilla=ACCEPT/1013" },
    // SPLIT: py=ACCEPT coder=ACCEPT/1014 gorilla=REJECT/1002
    .{ .label = "close_code_1014", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x0c", .verdict = .split, .close_code = null, .ours_rejects = false, .peers = "py=ACCEPT coder=ACCEPT/1014 gorilla=REJECT/1002" },
    .{ .label = "close_code_1015", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x0d", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_1016", .wire = "\x88\x82\x37\xfa\x21\x3d\x34\x02", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_1100", .wire = "\x88\x82\x37\xfa\x21\x3d\x33\xb6", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_2000", .wire = "\x88\x82\x37\xfa\x21\x3d\x30\x2a", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_2999", .wire = "\x88\x82\x37\xfa\x21\x3d\x3c\x4d", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_5000", .wire = "\x88\x82\x37\xfa\x21\x3d\x24\x72", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    .{ .label = "close_code_65535", .wire = "\x88\x82\x37\xfa\x21\x3d\xc8\x05", .verdict = .reject, .close_code = 1002, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=REJECT/1002" },
    // SPLIT: py=REJECT/1002 coder=REJECT/1002 gorilla=ACCEPT
    .{ .label = "close_body_1byte", .wire = "\x88\x81\x37\xfa\x21\x3d\x34", .verdict = .split, .close_code = 1002, .ours_rejects = true, .peers = "py=REJECT/1002 coder=REJECT/1002 gorilla=ACCEPT" },
    // SPLIT: py=REJECT/1007 coder=ACCEPT/1000 gorilla=REJECT/1002
    .{ .label = "close_reason_bad_utf8", .wire = "\x88\x84\x37\xfa\x21\x3d\x34\x12\xde\xc3", .verdict = .split, .close_code = 1007, .ours_rejects = true, .peers = "py=REJECT/1007 coder=ACCEPT/1000 gorilla=REJECT/1002" },
};

/// Do to `wire` exactly what the three foreign servers did with it: hand the
/// bytes to a full server-role connection. This has to be the `Connection`
/// layer, not bare `parseFrame` — the peers are complete stacks, and rules
/// like "a continuation frame with nothing to continue" live above the frame
/// codec here (`orphan_continuation` in the table below is exactly that case,
/// and it is what caught this when the driver was written one layer too low).
fn peerVerdict(buf: []u8) struct { rejected: bool, code: ?u16 } {
    var msg_buf: [1024]u8 = undefined;
    var conn: Connection = .init(.server, &msg_buf, 1 << 20);
    const r = conn.receive(buf) catch |e| return .{ .rejected = true, .code = frame.closeCode(e) };
    return switch (r.event) {
        .need_more => .{ .rejected = true, .code = null },
        else => .{ .rejected = false, .code = null },
    };
}

test "external anchor: frozen verdicts of three foreign WebSocket peers (2026-08-09)" {
    var scratch: [1024]u8 = undefined;
    var checked: usize = 0;
    var splits: usize = 0;
    for (foreign_peer_corpus) |c| {
        @memcpy(scratch[0..c.wire.len], c.wire);
        const buf = scratch[0..c.wire.len];
        const ours = peerVerdict(buf);
        switch (c.verdict) {
            .accept => {
                if (ours.rejected) {
                    std.debug.print("{s}: all three peers accepted ({s}) but we rejected with close {?d}\n", .{ c.label, c.peers, ours.code });
                    return error.TestUnexpectedResult;
                }
                checked += 1;
            },
            .reject, .divergence => {
                if (!ours.rejected) {
                    std.debug.print("{s}: expected rejection ({s}) but we accepted\n", .{ c.label, c.peers });
                    return error.TestUnexpectedResult;
                }
                if (c.close_code) |want| {
                    if (ours.code != want) {
                        std.debug.print("{s}: peers said close {d} ({s}), we said {?d}\n", .{ c.label, want, c.peers, ours.code });
                        return error.TestUnexpectedResult;
                    }
                }
                checked += 1;
            },
            .split => {
                if (ours.rejected != c.ours_rejects) {
                    std.debug.print("{s}: peers disagreed ({s}); this module's pinned answer changed\n", .{ c.label, c.peers });
                    return error.TestUnexpectedResult;
                }
                if (c.ours_rejects and ours.code != c.close_code) {
                    std.debug.print("{s}: peers disagreed ({s}); our close code moved to {?d}\n", .{ c.label, c.peers, ours.code });
                    return error.TestUnexpectedResult;
                }
                splits += 1;
            },
        }
    }
    // Guard against the table being emptied or the loop being short-circuited:
    // a corpus that asserts nothing passes silently otherwise.
    try testing.expect(checked >= 45);
    try testing.expectEqual(@as(usize, 4), splits);
}

test "control frame (ping) interleaves mid-fragmentation without disturbing it" {
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    var wire1 = [_]u8{ 0x01, 0x03, 'H', 'e', 'l' };
    _ = try conn.receive(&wire1);

    var ping_wire = [_]u8{ 0x89, 0x02, 'h', 'i' };
    const rp = try conn.receive(&ping_wire);
    switch (rp.event) {
        .ping => |p| try testing.expectEqualStrings("hi", p),
        else => return error.TestUnexpectedResult,
    }

    var wire2 = [_]u8{ 0x80, 0x02, 'l', 'o' };
    const r2 = try conn.receive(&wire2);
    switch (r2.event) {
        .message => |m| try testing.expectEqualStrings("Hello", m.payload),
        else => return error.TestUnexpectedResult,
    }
}

test "continuation frame with no start is rejected (close 1002)" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var wire = [_]u8{ 0x80, 0x02, 'l', 'o' };
    try testing.expectError(error.InvalidFragmentation, conn.receive(&wire));
    try testing.expectEqual(@as(u16, 1002), frame.closeCode(error.InvalidFragmentation));
}

test "a new data frame before finishing the previous one is rejected (close 1002)" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var wire1 = [_]u8{ 0x01, 0x03, 'H', 'e', 'l' };
    _ = try conn.receive(&wire1);

    var wire2 = [_]u8{ 0x02, 0x01, 0xAA }; // binary, fin=0 -- a second start before finishing
    try testing.expectError(error.InvalidFragmentation, conn.receive(&wire2));
}

test "aggregate message over message_buf cap is rejected (close 1009)" {
    var scratch: [4]u8 = undefined; // tiny cap
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var wire1 = [_]u8{ 0x01, 0x03, 'H', 'e', 'l' }; // 3 bytes, fits
    _ = try conn.receive(&wire1);

    var wire2 = [_]u8{ 0x80, 0x02, 'l', 'o' }; // +2 bytes = 5 > 4-byte cap
    try testing.expectError(error.MessageTooLarge, conn.receive(&wire2));
    try testing.expectEqual(@as(u16, 1009), frame.closeCode(error.MessageTooLarge));
}

test "an UNFRAGMENTED message over message_buf cap is rejected too (close 1009)" {
    // The cap the doc comment on `message_buf` promises used to apply only to
    // the reassembly path: a single FIN frame was returned borrowed from the
    // read buffer with no size check at all, so the only bound on a one-frame
    // message was `max_frame_size` and a caller who sized `message_buf` as its
    // memory budget did not have one. A 4-byte `message_buf` accepted a 10-byte
    // one-shot text frame.
    var scratch: [4]u8 = undefined; // the caller's stated memory budget
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    var wire = [_]u8{ 0x81, 0x0a } ++ "abcdefghij".*; // text, FIN, 10 bytes
    try testing.expectError(error.MessageTooLarge, conn.receive(&wire));
    try testing.expectEqual(@as(u16, 1009), frame.closeCode(error.MessageTooLarge));

    // ...and the same for binary, which has no UTF-8 check to hide behind.
    var bin = [_]u8{ 0x82, 0x05, 1, 2, 3, 4, 5 };
    try testing.expectError(error.MessageTooLarge, conn.receive(&bin));

    // POSITIVE CONTROL: exactly the cap still goes through, and still borrows
    // the caller's read buffer rather than being copied into `message_buf`.
    var fits = [_]u8{ 0x81, 0x04 } ++ "abcd".*;
    const r = try conn.receive(&fits);
    switch (r.event) {
        .message => |m| {
            try testing.expectEqualStrings("abcd", m.payload);
            try testing.expect(m.payload.ptr == fits[2..].ptr);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "invalid UTF-8 single-frame text message is rejected (close 1007)" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var wire = [_]u8{ 0x81, 0x02, 0xff, 0xfe }; // text, invalid UTF-8
    try testing.expectError(error.InvalidUtf8, conn.receive(&wire));
    try testing.expectEqual(@as(u16, 1007), frame.closeCode(error.InvalidUtf8));
}

// "Fail-fast UTF-8 across fragments". Before this fix, invalid
// UTF-8 in the FIRST fragment of a message was not refused until the LAST
// fragment arrived (validation ran once, over the reassembled whole, only
// once `fin` was seen) -- this exact test used to assert `_ = try
// conn.receive(&wire1);` (the first call SUCCEEDING) and only expect
// `InvalidUtf8` from the second call. Autobahn|Testsuite scores this
// NON-STRICT (§6.4.1-4): RFC 6455 §8.1 requires the failure, not a
// particular frame for it to happen on, but every fragment already
// received and copied into `message_buf` before the rejection is wasted
// work an attacker can induce arbitrarily many times over.
test "invalid UTF-8 in the first fragment is rejected at that frame, not delayed to FIN (close 1007)" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var wire1 = [_]u8{ 0x01, 0x01, 0xff }; // text, fin=0, invalid lead byte
    // The error fires on THIS call.
    try testing.expectError(error.InvalidUtf8, conn.receive(&wire1));
    try testing.expectEqual(@as(u16, 1007), frame.closeCode(error.InvalidUtf8));
}

// Same fix, the other fragment position: a LATER fragment's invalid byte
// must also be caught at ITS frame, not only once FIN arrives -- proving the
// per-frame check isn't special-cased to the first fragment.
test "invalid UTF-8 in a later fragment is rejected at that frame, not delayed to FIN" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var wire1 = [_]u8{ 0x01, 0x01, 'A' }; // text, fin=0, valid ASCII
    try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(&wire1)).event);
    var wire2 = [_]u8{ 0x00, 0x01, 0xff }; // continuation, fin=0, invalid lead byte
    try testing.expectError(error.InvalidUtf8, conn.receive(&wire2));
}

// The flip side of fail-fast: a code point legitimately split across
// fragments must still be ACCEPTED (already covered above), but a message
// that ENDS with one still pending -- FIN arrives with no more bytes to
// complete it -- must be refused. Every byte fed so far was individually
// fine; the sequence just never got its last continuation byte(s).
test "a message ending mid-code-point (FIN with a pending sequence) is rejected (close 1007)" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    // 0xE2 0x82 -- the first two bytes of '€' (0xE2 0x82 0xAC) -- a valid,
    // in-progress 3-byte sequence missing its last byte.
    var wire1 = [_]u8{ 0x01, 0x02, 0xE2, 0x82 }; // text, fin=0
    try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(&wire1)).event);
    var wire2 = [_]u8{ 0x80, 0x00 }; // continuation, fin=1, EMPTY -- nothing left to complete it
    try testing.expectError(error.InvalidUtf8, conn.receive(&wire2));
    try testing.expectEqual(@as(u16, 1007), frame.closeCode(error.InvalidUtf8));
}

// ── fail fast on invalid UTF-8 within one frame ───────────────
//
// Autobahn §6.4.3-4, from the web-server consumer's lane: one text frame delivered in TCP chops,
// invalid from an early chop. `receive` used to validate only once the frame
// was complete, so the rest of the frame was read first (NON-STRICT);
// autobahn-python and gorilla fail at the chop.

/// A masked client→server frame (first octet `b0`), as a server-role
/// `Connection` receives it.
fn maskedFrame(out: []u8, b0: u8, payload: []const u8, key: [4]u8) []u8 {
    out[0] = b0;
    var n: usize = 2;
    if (payload.len <= 125) {
        out[1] = 0x80 | @as(u8, @intCast(payload.len));
    } else {
        out[1] = 0x80 | 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
        n = 4;
    }
    @memcpy(out[n..][0..4], &key);
    n += 4;
    @memcpy(out[n..][0..payload.len], payload);
    frame.applyMask(out[n..][0..payload.len], key);
    return out[0 .. n + payload.len];
}

const test_mask: [4]u8 = .{ 0x37, 0xfa, 0x21, 0x3d };

test "Autobahn 6.4.3 shape: a text frame invalid from its second chop fails at that chop" {
    // The case's own payload: "κόσμε", then U+110000 (never valid: 0xF4
    // must be followed by 0x80-0x8F), then "edited" -- one FIN text frame.
    const p1 = "\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5";
    const p2 = "\xf4\x90\x80\x80";
    const p3 = "edited";
    var wire_buf: [64]u8 = undefined;
    const wire = maskedFrame(&wire_buf, 0x81, p1 ++ p2 ++ p3, test_mask);
    const hlen = 6;

    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.server, &scratch, 1 << 20);
    try testing.expectEqual(Connection.Event.need_more, (try conn.receive(wire[0 .. hlen + p1.len])).event);
    try testing.expectError(error.InvalidUtf8, conn.receive(wire[0 .. hlen + p1.len + p2.len]));
}

/// Index of the first byte at which `bytes` can no longer be valid UTF-8,
/// or null if no single byte decides it (valid, or only truncated at the end).
fn firstInvalidByte(bytes: []const u8) ?usize {
    var v: IncrementalUtf8 = .{};
    for (bytes, 0..) |_, i| v.feed(bytes[i .. i + 1]) catch return i;
    return null;
}

/// Feed `wire` (one frame, header `hlen` bytes) to `conn` one byte more per
/// call, as a reader that gets one byte per `read` would. The frame must
/// fail on the call whose prefix first contains its first invalid payload
/// byte (`early`, relative to the payload; it must not be the frame's last
/// byte) and not one call earlier -- returns true then. With no such byte,
/// every incomplete prefix must be `.need_more` and it returns false,
/// leaving the complete frame to the caller (whose `receive` unmasks it in
/// place, so that call can only be made once).
fn expectFailFastByPrefix(conn: *Connection, wire: []u8, hlen: usize, early: ?usize) !bool {
    if (early) |i| std.debug.assert(hlen + i + 1 < wire.len);
    for (0..wire.len) |len| {
        const r = conn.receive(wire[0..len]);
        if (early != null and len == hlen + early.? + 1) {
            try testing.expectError(error.InvalidUtf8, r);
            return true;
        }
        try testing.expectEqual(Connection.Event.need_more, (try r).event);
    }
    return false;
}

/// `firstInvalidByte`, unless that byte is the last one (which only a
/// complete frame can show).
fn earlyInvalidByte(payload: []const u8) ?usize {
    const i = firstInvalidByte(payload) orelse return null;
    return if (i + 1 < payload.len) i else null;
}

test "a text frame fed byte by byte fails exactly at its first invalid byte (Kuhn corpus)" {
    var scratch: [64]u8 = undefined;
    for (kuhn_utf8_vectors) |v| {
        var wire_buf: [64]u8 = undefined;
        const wire = maskedFrame(&wire_buf, 0x81, v.bytes, test_mask);
        var conn: Connection = .init(.server, &scratch, 1 << 20);
        const failed = expectFailFastByPrefix(&conn, wire, 6, earlyInvalidByte(v.bytes)) catch |e| {
            std.debug.print("{s}: {t}\n", .{ v.label, e });
            return e;
        };
        if (failed) continue;
        const r = conn.receive(wire);
        if (v.valid) {
            try testing.expectEqualSlices(u8, v.bytes, (try r).event.message.payload);
        } else {
            try testing.expectError(error.InvalidUtf8, r);
        }
    }
}

test "a continuation frame fed byte by byte fails at its first invalid byte, carrying the message's state" {
    // Every vector split at every point into a complete first fragment and a
    // continuation that arrives byte by byte: the continuation's partial
    // check has to start from the state the first fragment left (a code
    // point split across the two frames is fine, a byte invalid given the
    // previous frame's tail is not).
    var scratch: [64]u8 = undefined;
    for (kuhn_utf8_vectors) |v| {
        for (0..v.bytes.len + 1) |split| {
            var conn: Connection = .init(.server, &scratch, 1 << 20);
            var first_buf: [64]u8 = undefined;
            const first = maskedFrame(&first_buf, 0x01, v.bytes[0..split], test_mask);
            const fail_at = firstInvalidByte(v.bytes);
            if (fail_at != null and fail_at.? < split) {
                try testing.expectError(error.InvalidUtf8, conn.receive(first));
                continue;
            }
            try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(first)).event);

            var cont_buf: [64]u8 = undefined;
            const cont = maskedFrame(&cont_buf, 0x80, v.bytes[split..], test_mask);
            const early = if (fail_at) |i| (if (i + 1 < v.bytes.len) i - split else null) else null;
            const failed = expectFailFastByPrefix(&conn, cont, 6, early) catch |e| {
                std.debug.print("{s} split={d}: {t}\n", .{ v.label, split, e });
                return e;
            };
            if (failed) continue;
            const r = conn.receive(cont);
            if (v.valid) {
                try testing.expectEqualSlices(u8, v.bytes, (try r).event.message.payload);
            } else {
                try testing.expectError(error.InvalidUtf8, r);
            }
        }
    }
}

test "partial check across 256-byte chunks and odd chops: valid text passes, one bad byte fails at its chop" {
    // 233 x '€' (3 bytes each, 699 bytes): code points straddle the partial
    // check's 256-byte chunks and every chop below, and the mask phase is
    // rotated at each odd offset -- a wrong rotation shows as a false
    // rejection here.
    var payload: [699]u8 = undefined;
    for (0..233) |k| @memcpy(payload[k * 3 ..][0..3], "\xE2\x82\xAC");
    var wire_buf: [8 + 699]u8 = undefined;
    var msg: [1024]u8 = undefined;
    {
        const wire = maskedFrame(&wire_buf, 0x81, &payload, test_mask);
        var conn: Connection = .init(.server, &msg, 1 << 20);
        var len: usize = 0;
        while (len + 7 < wire.len) : (len += 7)
            try testing.expectEqual(Connection.Event.need_more, (try conn.receive(wire[0..len])).event);
        try testing.expectEqualSlices(u8, &payload, (try conn.receive(wire)).event.message.payload);
    }
    {
        payload[600] = 0xFF;
        const wire = maskedFrame(&wire_buf, 0x81, &payload, test_mask);
        var conn: Connection = .init(.server, &msg, 1 << 20);
        try testing.expectEqual(Connection.Event.need_more, (try conn.receive(wire[0 .. 8 + 300])).event);
        try testing.expectEqual(Connection.Event.need_more, (try conn.receive(wire[0 .. 8 + 600])).event);
        try testing.expectError(error.InvalidUtf8, conn.receive(wire[0 .. 8 + 601]));
    }
}

test "partial check leaves binary frames, and text frames that will fail otherwise, alone" {
    var scratch: [64]u8 = undefined;
    var wire_buf: [64]u8 = undefined;
    // Binary: no UTF-8 rule at all.
    {
        var conn: Connection = .init(.server, &scratch, 1 << 20);
        const wire = maskedFrame(&wire_buf, 0x82, "\xFF\xFE\xFD\xFC", test_mask);
        try testing.expectEqual(Connection.Event.need_more, (try conn.receive(wire[0 .. wire.len - 1])).event);
    }
    // A continuation of a BINARY message.
    {
        var conn: Connection = .init(.server, &scratch, 1 << 20);
        var first_buf: [16]u8 = undefined;
        _ = try conn.receive(maskedFrame(&first_buf, 0x02, "ab", test_mask));
        const wire = maskedFrame(&wire_buf, 0x80, "\xFF\xFE\xFD\xFC", test_mask);
        try testing.expectEqual(Connection.Event.need_more, (try conn.receive(wire[0 .. wire.len - 1])).event);
    }
    // A text frame inside a fragmented message keeps failing with
    // InvalidFragmentation once complete, not with InvalidUtf8 earlier.
    {
        var conn: Connection = .init(.server, &scratch, 1 << 20);
        var first_buf: [16]u8 = undefined;
        _ = try conn.receive(maskedFrame(&first_buf, 0x01, "ab", test_mask));
        const wire = maskedFrame(&wire_buf, 0x81, "\xFF\xFE\xFD\xFC", test_mask);
        try testing.expectEqual(Connection.Event.need_more, (try conn.receive(wire[0 .. wire.len - 1])).event);
        try testing.expectError(error.InvalidFragmentation, conn.receive(wire));
    }
}

test "partial check progress belongs to one frame: a retry with other header bytes starts over" {
    // The `.need_more` contract is "retry with a longer slice starting at the
    // same offset". A caller that instead retries with a different frame must
    // not have that frame judged by the first one's leftover state: 0xE2
    // (an unfinished '€') followed by 'A' would be invalid, but 'A' starts a
    // different frame here.
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.server, &scratch, 1 << 20);
    var a_buf: [16]u8 = undefined;
    const a = maskedFrame(&a_buf, 0x81, "\xE2\x82\xAC!", test_mask);
    try testing.expectEqual(Connection.Event.need_more, (try conn.receive(a[0 .. 6 + 1])).event);

    var b_buf: [16]u8 = undefined;
    const b = maskedFrame(&b_buf, 0x81, "ABCDE", .{ 1, 2, 3, 4 }); // same opcode, other length + key
    try testing.expectEqual(Connection.Event.need_more, (try conn.receive(b[0 .. 6 + 2])).event);
    try testing.expectEqualStrings("ABCDE", (try conn.receive(b)).event.message.payload);
}

test "close frame surfaces code + reason and updates close_received" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    // 2 status-code bytes + the 6-byte reason. The buffer was [7]u8, one short
    // of "normal", so this test never compiled — it was dark until root.zig
    // gained its aggregator.
    var body: [8]u8 = undefined;
    std.mem.writeInt(u16, body[0..2], 1000, .big);
    @memcpy(body[2..], "normal");
    var wire: [2 + 8]u8 = undefined;
    wire[0] = 0x88;
    wire[1] = 8;
    @memcpy(wire[2..], &body);

    try testing.expect(!conn.close_received);
    const r = try conn.receive(&wire);
    switch (r.event) {
        .close => |info| {
            try testing.expectEqual(@as(?u16, 1000), info.code);
            try testing.expectEqualStrings("normal", info.reason);
        },
        else => return error.TestUnexpectedResult,
    }
    try testing.expect(conn.close_received);
    try testing.expect(!conn.bothClosed());
    conn.close_sent = true;
    try testing.expect(conn.bothClosed());
}

// W2-A8/websocket-F2: `decodeCloseBody` now validates the close code against
// RFC 6455 §7.4.1 (see `frame.zig`'s `isValidCloseCode`) — check the error
// actually surfaces through `Connection.receive`, not just `frame` directly,
// and that it maps to close code 1002 like every other protocol error.
test "a close frame carrying an RFC-illegal code fails through Connection.receive, close 1002" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var wire = [_]u8{ 0x88, 0x02, 0x03, 0xed }; // close, code 1005 — "MUST NOT be set"
    try testing.expectError(error.InvalidCloseCode, conn.receive(&wire));
    try testing.expectEqual(@as(u16, 1002), frame.closeCode(error.InvalidCloseCode));
}

// W2-A8/websocket-F3: `close_received` was tracked but never consulted by
// `receive` — a text/binary/continuation frame arriving after the peer's
// close frame was delivered as an ordinary message instead of being
// discarded per RFC 6455 §1.4.
test "a data frame after close_received is rejected, not delivered (close 1002)" {
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    var close_wire = [_]u8{ 0x88, 0x00 }; // close, no code/reason
    const r1 = try conn.receive(&close_wire);
    try testing.expect(r1.event == .close);
    try testing.expect(conn.close_received);

    var text_wire = unmaskedFrame(0x81, "hi", 4);
    try testing.expectError(error.DataAfterClose, conn.receive(&text_wire));
    try testing.expectEqual(@as(u16, 1002), frame.closeCode(error.DataAfterClose));

    var cont_wire = unmaskedFrame(0x80, "hi", 4);
    try testing.expectError(error.DataAfterClose, conn.receive(&cont_wire));
}

// F9 remainder (this module's audit): `DataAfterClose` only ever bounded
// DATA frames. Control frames (ping, a second close) kept flowing through
// after `close_received` with no cap at all -- the audit measured 10^6
// PINGs producing 10^6 `.ping` events and 0 errors. This is the same shape
// as `max_fragments` (F4): a cap on frame COUNT, not on any one frame's
// size, since no individual frame here is oversized.
test "frames after close_received are bounded, including control frames (close 1002)" {
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    conn.max_frames_after_close = 2;

    var close_wire = [_]u8{ 0x88, 0x00 }; // close, no code/reason -- does not itself count
    const r1 = try conn.receive(&close_wire);
    try testing.expect(r1.event == .close);
    try testing.expect(conn.close_received);
    try testing.expectEqual(@as(u32, 0), conn.frames_after_close);

    var ping1 = [_]u8{ 0x89, 0x00 }; // ping, fin=1, empty -- 1st frame after close (at the cap)
    try testing.expect((try conn.receive(&ping1)).event == .ping);

    var ping2 = [_]u8{ 0x89, 0x00 }; // 2nd frame after close (at the cap)
    try testing.expect((try conn.receive(&ping2)).event == .ping);

    var ping3 = [_]u8{ 0x89, 0x00 }; // 3rd frame after close -- over the cap
    try testing.expectError(error.TooManyFramesAfterClose, conn.receive(&ping3));
    try testing.expectEqual(@as(u16, 1002), frame.closeCode(error.TooManyFramesAfterClose));
}

// Positive control: well under the cap, frames after close keep being
// served normally (not rejected wholesale the moment close is received).
test "positive control: a couple of frames after close still deliver normally" {
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    // Default cap (1 << 12): nowhere near tripped by two frames.

    var close_wire = [_]u8{ 0x88, 0x00 };
    _ = try conn.receive(&close_wire);

    var ping_wire = [_]u8{ 0x89, 0x02, 'h', 'i' };
    const r = try conn.receive(&ping_wire);
    switch (r.event) {
        .ping => |p| try testing.expectEqualStrings("hi", p),
        else => return error.TestUnexpectedResult,
    }
}

test "unmasked client frame is rejected through the Connection too (close 1002)" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.server, &scratch, 1 << 20);
    var wire = unmaskedFrame(0x81, "hi", 4); // no MASK bit, server-role connection
    try testing.expectError(error.UnmaskedClientFrame, conn.receive(&wire));
}

test "need_more propagates from the underlying frame parser" {
    var scratch: [16]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    var partial = [_]u8{0x81};
    const r = try conn.receive(&partial);
    try testing.expectEqual(Connection.Event.need_more, r.event);
    try testing.expectEqual(@as(usize, 0), r.consumed);
}

// W3-websocket-F4: a bound on frame *count*, not just aggregate byte size —
// §5.4 leaves an unbounded number of small (even zero-byte) fragments
// unaddressed, and `message_buf`'s size cap never trips on them. Measured
// on the unbounded code: 20,000,000 empty CONTINUATION frames, 0 bytes of
// payload, no error, state machine still open.
test "a message that exceeds max_fragments is rejected (close 1009)" {
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    conn.max_fragments = 2;

    var wire1 = [_]u8{ 0x01, 0x00 }; // text, fin=0, empty payload -- fragment 1
    try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(&wire1)).event);

    var wire2 = [_]u8{ 0x00, 0x00 }; // continuation, fin=0, empty -- fragment 2 (at the cap)
    try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(&wire2)).event);

    var wire3 = [_]u8{ 0x00, 0x00 }; // continuation, fin=0, empty -- fragment 3 (over the cap)
    try testing.expectError(error.TooManyFragments, conn.receive(&wire3));
    try testing.expectEqual(@as(u16, 1009), frame.closeCode(error.TooManyFragments));
}

// Positive control: a fragmented message within the cap still reassembles.
test "positive control: a message within max_fragments still reassembles" {
    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);
    conn.max_fragments = 2;

    var wire1 = [_]u8{ 0x01, 0x03, 'H', 'e', 'l' }; // text, fin=0
    try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(&wire1)).event);

    var wire2 = [_]u8{ 0x80, 0x02, 'l', 'o' }; // continuation, fin=1 -- fragment 2, at the cap
    const r = try conn.receive(&wire2);
    switch (r.event) {
        .message => |m| try testing.expectEqualStrings("Hello", m.payload),
        else => return error.TestUnexpectedResult,
    }
}

// W3-websocket-F7: an error mid-reassembly used to leave `fragment_opcode`
// and `message_len` dirty, so a later, unrelated CONTINUATION frame would
// complete using bytes from the message that was just rejected. Reproduces
// the audit's exact repro: an 8-byte `message_buf`, a 6-byte first fragment
// (OK), a second 6-byte fragment (`MessageTooLarge`, 12 > 8), then a 1-byte
// FIN continuation — before this fix that returned `.message` with payload
// "abcdefz", spliced together from the six bytes the second call had just
// rejected. The correct outcome is that the dangling continuation now finds
// no fragment in progress at all.
test "an error mid-reassembly discards the in-progress message, no splicing" {
    var scratch: [8]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    var wire1 = [_]u8{ 0x01, 0x06 } ++ "abcdef".*; // text, fin=0, 6 bytes -- OK
    try testing.expectEqual(Connection.Event.frame_consumed, (try conn.receive(&wire1)).event);

    var wire2 = [_]u8{ 0x00, 0x06 } ++ "ghijkl".*; // continuation, fin=0, +6 bytes -- 12 > 8
    try testing.expectError(error.MessageTooLarge, conn.receive(&wire2));

    var wire3 = [_]u8{ 0x80, 0x01, 'z' }; // continuation, fin=1, 1 byte
    try testing.expectError(error.InvalidFragmentation, conn.receive(&wire3));
}

// Positive control: after an error on one message, the connection is still
// usable for the caller's next, unrelated one (the module owns no I/O and
// does not fail itself shut — see the doc comment on `receive`).
test "positive control: a later unrelated message still reassembles after an earlier error" {
    var scratch: [8]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 20);

    var wire1 = [_]u8{ 0x01, 0x06 } ++ "abcdef".*;
    _ = try conn.receive(&wire1);
    var wire2 = [_]u8{ 0x00, 0x06 } ++ "ghijkl".*;
    try testing.expectError(error.MessageTooLarge, conn.receive(&wire2));

    var wire3 = [_]u8{ 0x81, 0x04 } ++ "abcd".*; // a fresh, unfragmented message (FIN=1)
    const r = try conn.receive(&wire3);
    switch (r.event) {
        .message => |m| try testing.expectEqualStrings("abcd", m.payload),
        else => return error.TestUnexpectedResult,
    }
}

// ── fuzz: Connection.receive off the wire, client role, never panics ───────
//
// A1 audit F5's "second half": `frame.parseFrame` got fuzz coverage
// (`857f7014`), but `connection.zig` -- the layer that does
// fragment reassembly, the close handshake, and UTF-8 validation across
// fragment boundaries -- had ZERO harnesses, and the `.client` role had
// none anywhere in the module. `error.MaskedServerFrame` (the one rule that
// only exists for that role -- a masked frame is illegal when it comes FROM
// a server, RFC 6455 §5.1) was therefore never exercised by anything
// adversarial in this repo.
//
// ⭐ Verified the harness actually reaches past a shallow parse before
// trusting it (the `opaque` trap this campaign hit elsewhere: three
// harnesses that never got past `fromBytes`, so no amount of fuzzing could
// have found anything). The reach test below drives the SAME corpus through
// the SAME loop deterministically and pins that it produces reassembled
// messages, a close, a ping, and -- specifically -- `MaskedServerFrame`,
// `InvalidUtf8`, `MessageTooLarge`, `TooManyFragments` and
// `DataAfterClose`, not just early `need_more` returns.

const fuzz = @import("testkit").fuzz;
const seed = fuzz.seedHex;
const fz = @import("fuzz_test.zig");
const fuzz_driver = fuzz.driver;

/// Frames a **client** receives from its server, in the format `Smith.slice`
/// reads (see `frame.zig`'s fuzz harnesses / `testkit.fuzz` for why: one
/// `smith.slice` call, never `smith.bytes` + a ranged length, which always
/// collapses to the empty draw outside `--fuzz`).
///
/// ⚠ Server-to-client frames are UNMASKED by rule (RFC 6455 §5.1) -- the two
/// seeds below that ARE masked are deliberately the illegal case this role
/// exists to catch.
const client_seeds = [_][]const u8{
    seed("810548656c6c6f"), // unfragmented text "Hello"
    seed("0103" ++ "48656c" ++ "8002" ++ "6c6f"), // fragmented "Hel"+"lo" -- reassembly
    seed("880503e8627965"), // close, code 1000 + reason "bye"
    seed("89026869"), // ping "hi"
    seed("818537FA213D7F9F4D5158"), // MASKED text "Hello" -- illegal from a server
    seed("8102FFFE"), // text with an invalid-UTF-8 payload
    seed("0102" ++ "4142" ++ "8042" ++ (strRepeat("43", 66))), // 2-byte fragment + 66-byte continuation, 68 > the harness's 64-byte message_buf -- MessageTooLarge mid-reassembly
    seed("880503e8627965" ++ "810548656c6c6f"), // close, then a data frame after it -- DataAfterClose
    seed("81"), // need_more: one octet, no length byte yet
    seed("8185FA213D7F9F"), // a masked header is rejected before the mask key/payload even need to be present
    seed("0100" ++ strRepeat("0000", 8)), // an empty start + 8 empty continuations against the harness's max_fragments=8 -- TooManyFragments
};

test "fuzz: Connection.receive never panics, client role" {
    try testing.fuzz({}, fuzzConnectionReceiveClient, .{ .corpus = &client_seeds });
}

fn fuzzConnectionReceiveClient(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = buf[0..len] } };
    try connectionHarness(fz.ScriptSource, &src, testing.allocator);
}

fn connectionHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [256]u8 = undefined;
    const len: usize = src.slice(&buf);

    var scratch: [64]u8 = undefined;
    var conn: Connection = .init(.client, &scratch, 1 << 16);
    // Small on purpose: `TooManyFragments` has to be reachable from a short
    // seed, not only from a synthetic multi-megabyte one no corpus entry
    // could plausibly carry.
    conn.max_fragments = 8;

    var off: usize = 0;
    var iterations: usize = 0;
    while (off < len and iterations < 64) : (iterations += 1) {
        const result = conn.receive(buf[off..len]) catch {
            fz.mark(.conn_refused);
            return;
        };
        switch (result.event) {
            .need_more => {
                fz.mark(.conn_need_more);
                return;
            },
            else => {
                fz.mark(.conn_event);
                off += result.consumed;
            },
        }
    }
}

test "fuzz driver: WEBSOCKET_FUZZ (connection)" {
    try fuzz_driver.run(connectionHarness, .{ .prefix = "WEBSOCKET_FUZZ", .name = "connection" });
}

test "fuzz harness: 500 seeds in every test run, and the connection gets everywhere" {
    fz.resetReach();
    for (0..500) |sd| {
        var prng = std.Random.DefaultPrng.init(sd);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        connectionHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("websocket connection seed {d}: {t}\n", .{ sd, err });
            return err;
        };
    }
    try fz.expectReached(&.{ .conn_refused, .conn_need_more, .conn_event });
}

test "corpus: every client seed reaches Connection.receive, and reassembly/close/masking/limits all fire" {
    // ⭐ The measurement, executable rather than asserted in a comment, over
    // the SAME corpus the harness gets — `frame.zig`'s own reach tests are
    // the precedent. `nonempty` catches a seed grown past the 256-octet
    // buffer (`Smith.slice` reads that back as the empty one, silently);
    // every other counter is a claim about what the loop actually DID, not
    // just that it ran.
    var nonempty: usize = 0;
    var messages: usize = 0;
    var closes: usize = 0;
    var pings: usize = 0;
    var masked_server_frame: usize = 0;
    var invalid_utf8: usize = 0;
    var message_too_large: usize = 0;
    var data_after_close: usize = 0;
    var too_many_fragments: usize = 0;
    var need_mores: usize = 0;

    for (client_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;

        var scratch: [64]u8 = undefined;
        var conn: Connection = .init(.client, &scratch, 1 << 16);
        conn.max_fragments = 8;

        var off: usize = 0;
        var iterations: usize = 0;
        while (off < len and iterations < 64) : (iterations += 1) {
            const result = conn.receive(buf[off..len]) catch |e| {
                switch (e) {
                    error.MaskedServerFrame => masked_server_frame += 1,
                    error.InvalidUtf8 => invalid_utf8 += 1,
                    error.MessageTooLarge => message_too_large += 1,
                    error.DataAfterClose => data_after_close += 1,
                    error.TooManyFragments => too_many_fragments += 1,
                    else => {},
                }
                break;
            };
            switch (result.event) {
                .need_more => {
                    need_mores += 1;
                    break;
                },
                .frame_consumed => off += result.consumed,
                .message => {
                    messages += 1;
                    off += result.consumed;
                },
                .close => {
                    closes += 1;
                    off += result.consumed;
                },
                .ping => {
                    pings += 1;
                    off += result.consumed;
                },
                .pong => off += result.consumed,
            }
        }
    }

    try testing.expectEqual(client_seeds.len, nonempty);
    try testing.expectEqual(@as(usize, 2), messages); // seeds 0, 1 (the second via reassembly)
    try testing.expectEqual(@as(usize, 2), closes); // seeds 2, 7 (7's close fires before its own DataAfterClose)
    try testing.expectEqual(@as(usize, 1), pings); // seed 3
    try testing.expectEqual(@as(usize, 2), masked_server_frame); // seeds 4, 9
    try testing.expectEqual(@as(usize, 1), invalid_utf8); // seed 5
    try testing.expectEqual(@as(usize, 1), message_too_large); // seed 6
    try testing.expectEqual(@as(usize, 1), data_after_close); // seed 7, second frame
    try testing.expectEqual(@as(usize, 1), too_many_fragments); // seed 10
    try testing.expectEqual(@as(usize, 1), need_mores); // seed 8
}

// ── permessage-deflate (RFC 7692) ────────────────────────────────────────

var test_window: deflate.Window = undefined;

test "deflate: RFC 7692 7.2.3.1 frames -- one compressed frame, and the same split 3+4" {
    var msg: [64]u8 = undefined;
    var cbuf: [64]u8 = undefined;
    var conn: Connection = .init(.client, &msg, 1 << 20);
    try conn.enableDeflate(&cbuf, &test_window);
    var one = [_]u8{ 0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };
    const r = try conn.receive(&one);
    try testing.expectEqual(one.len, r.consumed);
    try testing.expectEqual(frame.Opcode.text, r.event.message.opcode);
    try testing.expectEqualStrings("Hello", r.event.message.payload);

    var f1 = [_]u8{ 0x41, 0x03, 0xf2, 0x48, 0xcd };
    var f2 = [_]u8{ 0x80, 0x04, 0xc9, 0xc9, 0x07, 0x00 };
    try testing.expect((try conn.receive(&f1)).event == .frame_consumed);
    try testing.expectEqualStrings("Hello", (try conn.receive(&f2)).event.message.payload);

    // 7.2.3.3: a stored block, payload length 11 -- the RFC's text says 7.
    var stored = [_]u8{ 0xc1, 0x0b, 0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00 };
    try testing.expectEqualStrings("Hello", (try conn.receive(&stored)).event.message.payload);
}

test "deflate: RSV1 refused without enableDeflate, on continuation and control frames, and RSV2/RSV3 always" {
    var msg: [64]u8 = undefined;
    var cbuf: [64]u8 = undefined;
    var plain: Connection = .init(.client, &msg, 1 << 20);
    var one = [_]u8{ 0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };
    try testing.expectError(error.ReservedRsvBits, plain.receive(&one));

    var conn: Connection = .init(.client, &msg, 1 << 20);
    try conn.enableDeflate(&cbuf, &test_window);
    var f1 = [_]u8{ 0x41, 0x03, 0xf2, 0x48, 0xcd };
    var f2_rsv1 = [_]u8{ 0xc0, 0x04, 0xc9, 0xc9, 0x07, 0x00 };
    try testing.expect((try conn.receive(&f1)).event == .frame_consumed);
    try testing.expectError(error.ReservedRsvBits, conn.receive(&f2_rsv1));
    var ping_rsv1 = [_]u8{ 0xc9, 0x00 };
    try testing.expectError(error.ReservedRsvBits, conn.receive(&ping_rsv1));
    var rsv2 = [_]u8{ 0xa1, 0x00 };
    try testing.expectError(error.ReservedRsvBits, conn.receive(&rsv2));
    var rsv13 = [_]u8{ 0xd1, 0x00 };
    try testing.expectError(error.ReservedRsvBits, conn.receive(&rsv13));
    // Positive control: an uncompressed message on a deflate connection.
    var hello = [_]u8{ 0x81, 0x05, 'H', 'e', 'l', 'l', 'o' };
    try testing.expectEqualStrings("Hello", (try conn.receive(&hello)).event.message.payload);
}

test "deflate: decompressed text is UTF-8-checked; caps on the plain and the compressed size" {
    const gpa = testing.allocator;
    const comp = try gpa.create(deflate.Compressor);
    defer gpa.destroy(comp);
    var out: [600]u8 = undefined;

    var msg: [300]u8 = undefined;
    var cbuf: [64]u8 = undefined;
    var conn: Connection = .init(.client, &msg, 1 << 20);
    try conn.enableDeflate(&cbuf, &test_window);

    var wire: [700]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire);

    // Invalid UTF-8 inside compressed text: 1007 after decompression.
    const bad = strRepeat("ok \xff", 40);
    try frame.writeFrame(&w, .{ .opcode = .text, .payload = comp.compressMessage(bad, &out, 6).?, .compressed = true });
    try testing.expectError(error.InvalidUtf8, conn.receive(w.buffered()));
    // ...the same bytes as binary are fine.
    w.end = 0;
    try frame.writeFrame(&w, .{ .opcode = .binary, .payload = comp.compressMessage(bad, &out, 6).?, .compressed = true });
    try testing.expectEqualSlices(u8, bad, (try conn.receive(w.buffered())).event.message.payload);

    // 400 plain bytes into a 300-byte message buffer: 1009.
    w.end = 0;
    try frame.writeFrame(&w, .{ .opcode = .text, .payload = comp.compressMessage(strRepeat("a", 400), &out, 6).?, .compressed = true });
    try testing.expectError(error.MessageTooLarge, conn.receive(w.buffered()));
    try testing.expectEqual(@as(u16, 1009), frame.closeCode(error.MessageTooLarge));

    // Compressed bytes over compressed_buf (64 - 9 tail bytes): 1009 too.
    var noise: [200]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(1);
    for (&noise) |*b| b.* = 'a' + prng.random().uintLessThan(u8, 26);
    const z = comp.compressMessage(&noise, &out, 6).?;
    try testing.expect(z.len > 64 - deflate.inflate_tail.len);
    w.end = 0;
    try frame.writeFrame(&w, .{ .opcode = .text, .payload = z, .compressed = true });
    try testing.expectError(error.MessageTooLarge, conn.receive(w.buffered()));

    // Garbage: 1007.
    var garbage = [_]u8{ 0xc2, 0x02, 0xff, 0xff };
    try testing.expectError(error.InvalidCompressedData, conn.receive(&garbage));
    try testing.expectEqual(@as(u16, 1007), frame.closeCode(error.InvalidCompressedData));

    // After all those errors the connection still reads a good message.
    w.end = 0;
    try frame.writeFrame(&w, .{ .opcode = .text, .payload = comp.compressMessage(strRepeat("x", 250), &out, 6).?, .compressed = true });
    try testing.expectEqualStrings(strRepeat("x", 250), (try conn.receive(w.buffered())).event.message.payload);
}

test "deflate: masked client frames, fragmented, with a ping in the middle" {
    const gpa = testing.allocator;
    const comp = try gpa.create(deflate.Compressor);
    defer gpa.destroy(comp);
    var out: [2048]u8 = undefined;
    const text = strRepeat("{\"op\":\"update\",\"id\":17,\"value\":\"hello\"}", 20);
    const z = comp.compressMessage(text, &out, 1).?;
    try testing.expect(z.len < text.len / 4);

    var wire: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire);
    const key: [4]u8 = .{ 0x37, 0xfa, 0x21, 0x3d };
    const third = z.len / 3;
    try frame.writeFrame(&w, .{ .fin = false, .opcode = .text, .payload = z[0..third], .mask_key = key, .compressed = true });
    try frame.writeFrame(&w, .{ .opcode = .ping, .payload = "p", .mask_key = key });
    try frame.writeFrame(&w, .{ .fin = false, .opcode = .continuation, .payload = z[third .. 2 * third], .mask_key = key });
    try frame.writeFrame(&w, .{ .opcode = .continuation, .payload = z[2 * third ..], .mask_key = key });

    var msg: [1024]u8 = undefined;
    var cbuf: [1024]u8 = undefined;
    var conn: Connection = .init(.server, &msg, 1 << 20);
    try conn.enableDeflate(&cbuf, &test_window);
    var buf = w.buffered();
    var events: [4]std.meta.Tag(Connection.Event) = undefined;
    var got: []const u8 = "";
    for (&events) |*e| {
        const r = try conn.receive(buf);
        e.* = r.event;
        if (r.event == .message) got = r.event.message.payload;
        buf = buf[r.consumed..];
    }
    try testing.expectEqual(@as(usize, 0), buf.len);
    try testing.expectEqualSlices(std.meta.Tag(Connection.Event), &.{ .frame_consumed, .ping, .frame_consumed, .message }, &events);
    try testing.expectEqualStrings(text, got);
}

test "deflate: writeFrame refuses compressed control and continuation frames" {
    var wire: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire);
    try testing.expectError(error.CompressedNonDataFrame, frame.writeFrame(&w, .{ .opcode = .ping, .payload = "", .compressed = true }));
    try testing.expectError(error.CompressedNonDataFrame, frame.writeFrame(&w, .{ .opcode = .continuation, .payload = "", .compressed = true }));
    try testing.expectEqual(@as(usize, 0), w.end);
    try frame.writeFrame(&w, .{ .opcode = .text, .payload = &.{ 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 }, .compressed = true });
    try testing.expectEqualSlices(u8, &.{ 0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 }, w.buffered()); // RFC 7692 7.2.3.1
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "no-panic sweep 2026-10-28: receiveFrame with RSV1 but no enableDeflate is ReservedRsvBits" {
    var msg: [64]u8 = undefined;
    var c: Connection = .init(.client, &msg, 1 << 20);
    // The caller parsed with `allow_rsv1` although deflate is off.
    var wire = [_]u8{ 0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };
    const parsed = (try frame.parseFrameWith(&wire, .client, 1 << 20, .{ .allow_rsv1 = true })).frame;
    try testing.expect(parsed.rsv1);
    try testing.expectError(error.ReservedRsvBits, c.receiveFrame(parsed));
    // Half-enabled by field writes (buffer, no window): the same.
    var cbuf: [64]u8 = undefined;
    c.compressed_buf = &cbuf;
    try testing.expectError(error.ReservedRsvBits, c.receiveFrame(parsed));
    c.compressed_buf = null;
    c.inflate_window = &test_window;
    try testing.expectError(error.ReservedRsvBits, c.receiveFrame(parsed));
}

test "no-panic sweep 2026-10-28: a cap of maxInt(u32) saturates the fragment and after-close counts" {
    var msg: [64]u8 = undefined;
    var c: Connection = .init(.client, &msg, 1 << 20);
    c.max_fragments = std.math.maxInt(u32);
    var first = [_]u8{ 0x01, 0x01, 'a' };
    _ = try c.receive(&first);
    c.fragment_count = std.math.maxInt(u32); // as after 2^32 - 1 continuations
    var cont = [_]u8{ 0x00, 0x01, 'b' };
    try testing.expect((try c.receive(&cont)).event == .frame_consumed);
    try testing.expectEqual(std.math.maxInt(u32), c.fragment_count);
    _ = try c.directPayload(.{ .fin = false, .opcode = .continuation, .mask_key = null, .len = 2, .payload_len = 1 });

    var d: Connection = .init(.client, &msg, 1 << 20);
    d.max_frames_after_close = std.math.maxInt(u32);
    var close = [_]u8{ 0x88, 0x02, 0x03, 0xe8 };
    _ = try d.receive(&close);
    d.frames_after_close = std.math.maxInt(u32);
    var late = [_]u8{ 0x82, 0x00 };
    try testing.expectError(error.DataAfterClose, d.receive(&late));
    try testing.expectError(error.DataAfterClose, d.directPayload(.{ .fin = true, .opcode = .binary, .mask_key = null, .len = 2, .payload_len = 0 }));
}
