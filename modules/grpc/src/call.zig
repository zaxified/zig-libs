// SPDX-License-Identifier: MIT

//! The gRPC call engine: one RPC on one HTTP/2 stream.
//!
//! A `Channel` is a thin policy layer over an `http.h2_client.Session` (the
//! multiplexing HTTP/2 client). A `Call` is one stream on it, and *all four*
//! gRPC call shapes are the same object used differently — because on the
//! wire they are the same thing:
//!
//! | shape | request messages | response messages |
//! |---|---|---|
//! | unary | 1, then close | 1, then trailers |
//! | server-streaming | 1, then close | 0..n, then trailers |
//! | client-streaming | 0..n, then close | 1, then trailers |
//! | bidirectional | 0..n, interleaved | 0..n, interleaved |
//!
//! Nothing in the framing distinguishes them; only the service contract
//! does. So there is one engine here, not four, and the typed wrappers in
//! `root.zig` differ only in which calls they make on it.
//!
//! ## The response shape, and the trap in it
//!
//! A normal response is HEADERS → DATA… → TRAILERS, and `grpc-status` is in
//! the **trailers**. But an error usually arrives as **Trailers-Only**: a
//! single HEADERS frame with END_STREAM that carries the status and no body
//! at all. It is the common case, not the rare one — every `abort()` on the
//! server side produces it. A client that waits for a trailer section after
//! a body will wait forever for a response that has neither, so `readHead`
//! checks for `grpc-status` in the *initial* header block first and treats
//! its presence as the whole response.
//!
//! ## Errors
//!
//! A non-OK status is a Zig error, one per code (`status.StatusError`), so
//! it cannot be ignored the way a returned enum can. The human-readable
//! `grpc-message` cannot ride in an error value, so it stays on the call
//! (`statusMessage`) and can be copied out through `CallOptions.failure`.
//!
//! Provenance: clean-room from the published `grpc-over-http2` protocol
//! specification; no gRPC implementation source was consulted or copied.

const std = @import("std");
const http = @import("http");
const status_mod = @import("status.zig");
const frame = @import("frame.zig");
const compress = @import("compress.zig");
const metadata = @import("metadata.zig");

const Allocator = std.mem.Allocator;
const h2c = http.h2_client;
const hpack = http.hpack;
const Status = status_mod.Status;

/// Everything a call can fail with: the HTTP/2 transport's errors, one error
/// per non-OK gRPC status, and the small set of gRPC-specific framing and
/// protocol faults.
pub const Error = h2c.Error || status_mod.StatusError || metadata.DecodeError || error{
    /// The response ended without a `grpc-status` anywhere — neither in the
    /// trailers nor in an initial Trailers-Only block. The peer is broken;
    /// this is deliberately not silently promoted to OK.
    MissingStatus,
    /// `grpc-status` was present but not a bare decimal number.
    MalformedStatus,
    /// The response `content-type` is not an `application/grpc` flavour.
    NotGrpc,
    /// A unary response carried no message, or a second one where the
    /// contract allows exactly one.
    MissingMessage,
    UnexpectedMessage,
    /// An outgoing message exceeds `Options.max_send_message_size`.
    SendMessageTooLarge,
    /// A caller-supplied metadata entry collides with a header this layer
    /// owns (`grpc-timeout`, `content-type`, `:path`, …).
    ReservedMetadata,
};

/// What an `on_start` hook may add to a request.
pub const Outgoing = struct {
    arena: Allocator,
    entries: *std.ArrayList(metadata.Entry),

    /// Add a request metadata entry (`-bin` keys take the raw value, as in
    /// `CallOptions.metadata`). Both strings are copied; a reserved name
    /// (`grpc-timeout`, `content-type`, ...) fails the call with
    /// `error.ReservedMetadata`.
    pub fn add(o: *Outgoing, entry: metadata.Entry) Error!void {
        if (metadata.isReserved(entry.name)) return error.ReservedMetadata;
        try o.entries.append(o.arena, .{
            .name = try o.arena.dupe(u8, entry.name),
            .value = try o.arena.dupe(u8, entry.value),
        });
    }
};

/// Call-level hooks of a `Channel` (`Options.interceptors`): credentials,
/// tracing ids, logging and metrics without wrapping every call by hand.
pub const Interceptor = struct {
    ctx: ?*anyopaque = null,
    /// Runs in `Channel.start` in the order of `Options.interceptors`, after
    /// the call's own metadata is staged and before the request goes out; it
    /// may add metadata (`Outgoing.add`). An error ends `start` with that
    /// error and nothing is sent (`on_finish` does not run for it).
    on_start: ?*const fn (ctx: ?*anyopaque, path: []const u8, out: *Outgoing) Error!void = null,
    /// Runs once when the call is released (`Call.deinit`), in the reverse
    /// order of `Options.interceptors`, with the status the call ended with:
    /// the server's, a local one (`failLocal`), or `.cancelled` when it was
    /// released before a status arrived.
    on_finish: ?*const fn (ctx: ?*anyopaque, path: []const u8, status: Status, message: []const u8) void = null,
};

/// Channel-wide policy. The receive limit is the security-critical one — see
/// `frame.zig`.
pub const Options = struct {
    /// Hard ceiling on a single **received** message, enforced against the
    /// length declared on the wire before any of its payload is accepted.
    /// gRPC's own default, and ours, is 4 MiB.
    max_recv_message_size: u32 = frame.default_max_recv_message_size,
    /// Ceiling on a single **sent** message; null = no local limit.
    max_send_message_size: ?u32 = null,
    /// The `application/grpc+{subtype}` we advertise and require.
    content_subtype: []const u8 = "proto",
    /// `user-agent`; null omits it.
    user_agent: ?[]const u8 = "grpc-zig-libs/0.1",
    /// `grpc-accept-encoding`: what the server may compress its messages with.
    /// A response in an encoding this list does not name (or one this module
    /// cannot undo: only `gzip`, `deflate` and `identity`) fails the call.
    accept_encoding: []const u8 = "gzip,deflate,identity",
    /// Compress every request message with this encoding and say so in
    /// `grpc-encoding`. `.identity` (the default, as in grpc-go and tonic):
    /// never. A server that does not understand it answers UNIMPLEMENTED.
    request_encoding: compress.Encoding = .identity,
    /// Hooks around every call, outermost first (see `Interceptor`).
    interceptors: []const Interceptor = &.{},
    /// `:scheme` — "https" when the session runs over TLS.
    scheme: []const u8 = "http",
    /// Size of the buffer each call reads HTTP/2 body bytes into before
    /// deframing. Not a message limit: a message larger than this is simply
    /// reassembled over several reads.
    read_chunk: usize = 16 * 1024,
};

/// Where a caller can have the failure detail copied to, since a Zig error
/// cannot carry the `grpc-message` string.
pub const Failure = struct {
    status: Status = .ok,
    /// Decoded `grpc-message`, allocated with the channel's allocator when
    /// non-empty. Release with `deinit`.
    message: []const u8 = "",
    /// The raw bytes of `grpc-status-details-bin` (a serialized
    /// `google.rpc.Status`, which the caller decodes with the schema of its
    /// choice: this module does not implement `google.protobuf.Any`),
    /// allocated with the channel's allocator when the peer sent any.
    details: []const u8 = "",

    pub fn deinit(f: *Failure, gpa: Allocator) void {
        if (f.message.len != 0) gpa.free(@constCast(f.message));
        if (f.details.len != 0) gpa.free(@constCast(f.details));
        f.* = .{};
    }
};

/// `grpc-timeout`: a positive integer of **at most 8 digits** plus a unit.
/// The digit cap is in the spec, so a duration is converted to the finest
/// unit that still fits — and always rounded **up**, because rounding a
/// deadline down would cancel a call the caller still wanted.
pub const Timeout = struct {
    value: u64,
    unit: Unit,

    pub const Unit = enum(u8) {
        hours = 'H',
        minutes = 'M',
        seconds = 'S',
        milliseconds = 'm',
        microseconds = 'u',
        nanoseconds = 'n',
    };

    pub const max_value: u64 = 99_999_999;

    /// Rounded up, and at most what 64 bits hold.
    pub fn toMillis(t: Timeout) u64 {
        const per_milli: u64, const millis: u64 = switch (t.unit) {
            .nanoseconds => .{ 1_000_000, 1 },
            .microseconds => .{ 1_000, 1 },
            .milliseconds => .{ 1, 1 },
            .seconds => .{ 1, 1_000 },
            .minutes => .{ 1, 60_000 },
            .hours => .{ 1, 3_600_000 },
        };
        return (t.value / per_milli + @intFromBool(t.value % per_milli != 0)) *| millis;
    }

    /// Longest wire form: 8 digits + unit.
    pub const max_len = 9;

    pub fn fromNanos(ns: u64) Timeout {
        const ladder = [_]struct { u64, Unit }{
            .{ 1, .nanoseconds },
            .{ 1_000, .microseconds },
            .{ 1_000_000, .milliseconds },
            .{ 1_000_000_000, .seconds },
            .{ 60 * 1_000_000_000, .minutes },
            .{ 3600 * 1_000_000_000, .hours },
        };
        for (ladder) |step| {
            const scale, const unit = step;
            const v = ns / scale + @intFromBool(ns % scale != 0); // round up: never shorten; cannot overflow (`fromMillis(huge)` lands here)
            if (v <= max_value) return .{ .value = v, .unit = unit };
        }
        return .{ .value = max_value, .unit = .hours };
    }

    pub fn fromMillis(ms: u64) Timeout {
        return fromNanos(ms *| 1_000_000);
    }

    /// Render into `out` (`out.len >= max_len`). A `value` above `max_value`
    /// (the field is public) is written as `max_value`; an `out` too short for
    /// the wire form gets the empty string, never a trap.
    pub fn write(t: Timeout, out: []u8) []const u8 {
        var digits_buf: [max_len]u8 = undefined;
        const digits = std.mem.print(&digits_buf, "{d}", .{@min(t.value, max_value)}) catch return out[0..0];
        if (out.len < digits.len + 1) return out[0..0];
        @memcpy(out[0..digits.len], digits);
        out[digits.len] = @backingInt(t.unit);
        return out[0 .. digits.len + 1];
    }

    /// Parse a wire value; null when malformed. Present so a test can prove
    /// the round trip, and for anyone proxying the header onward.
    pub fn parse(s: []const u8) ?Timeout {
        if (s.len < 2 or s.len > max_len) return null;
        const unit: Unit = switch (s[s.len - 1]) {
            'H' => .hours,
            'M' => .minutes,
            'S' => .seconds,
            'm' => .milliseconds,
            'u' => .microseconds,
            'n' => .nanoseconds,
            else => return null,
        };
        const digits = s[0 .. s.len - 1];
        for (digits) |c| {
            if (c < '0' or c > '9') return null;
        }
        const v = std.fmt.parseInt(u64, digits, 10) catch return null;
        if (v > max_value) return null;
        return .{ .value = v, .unit = unit };
    }
};

/// Per-call knobs.
pub const CallOptions = struct {
    /// `grpc-timeout`; null omits it (no deadline).
    timeout: ?Timeout = null,
    /// Extra request metadata. `-bin` keys are base64-encoded here, so
    /// `value` is always the raw form.
    metadata: []const metadata.Entry = &.{},
    /// When set and the call ends non-OK, receives the status and an owned
    /// copy of the decoded `grpc-message`.
    failure: ?*Failure = null,
};

/// Build `/{Service}/{Method}` into `out`. The leading slash and the single
/// separator are the whole of the gRPC path grammar — nothing is escaped,
/// because a service or method name containing `/` is not a name.
pub fn methodPath(out: []u8, service: []const u8, method: []const u8) error{NoSpaceLeft}![]const u8 {
    return std.mem.print(out, "/{s}/{s}", .{ service, method });
}

/// A gRPC channel: policy plus the HTTP/2 session every call runs on. The
/// session is borrowed, not owned — the caller connects it (`connectH2c`,
/// or `connectH2Over` after a TLS handshake) and closes it.
pub const Channel = struct {
    gpa: Allocator,
    session: *h2c.Session,
    /// `:authority`; null lets the session's own default stand.
    authority: ?[]const u8 = null,
    options: Options = .{},
    /// Set when several tasks have calls on this session (`Session.share`):
    /// every step of a call then takes the session's lock itself, and the
    /// caller must not hold it. One `Call` still belongs to one task.
    sync: ?*h2c.Session.Sync = null,

    fn lock(ch: *const Channel) void {
        if (ch.sync) |sy| sy.lock();
    }

    fn unlock(ch: *const Channel) void {
        if (ch.sync) |sy| sy.unlock();
    }

    pub fn init(gpa: Allocator, session: *h2c.Session, options: Options) Channel {
        return .{ .gpa = gpa, .session = session, .options = options };
    }

    /// Convenience over `http.Client`'s h2 session wrapper: borrows its
    /// `h2_client.Session` and its default `:authority`.
    pub fn overH2Session(hs: *http.Client.H2Session, options: Options) Channel {
        return .{
            .gpa = hs.gpa,
            .session = &hs.session,
            .authority = hs.authority,
            .options = options,
        };
    }

    /// Open a stream and send the request head. Nothing else goes out yet:
    /// the messages follow via `Call.sendMessage`.
    pub fn start(ch: *Channel, path: []const u8, opts: CallOptions) Error!Call {
        var attempt: Attempt = .{};
        return startAttempt(ch, path, opts, &attempt);
    }
};

/// What `Client` tells and learns about one attempt of a call.
pub const Attempt = struct {
    /// `grpc-previous-rpc-attempts`; 0: not sent.
    previous: u32 = 0,
    /// For the stream (`Session.setDeadline`).
    deadline: ?std.Io.Clock.Timestamp = null,
    /// The session was asked to write the request's HEADERS, whatever became
    /// of them. Never set back.
    wrote: bool = false,
};

/// `Channel.start` with an `Attempt`; not exported from the module.
pub fn startAttempt(ch: *Channel, path: []const u8, opts: CallOptions, attempt: *Attempt) Error!Call {
    var arena_state: std.heap.ArenaAllocator = .init(ch.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var fields: std.ArrayList(http.Header) = .empty;
    // `te: trailers` is mandatory (it is what says "I can read a trailer
    // section", and the status lives there); `content-type` selects the
    // gRPC framing and its subtype the message codec.
    try fields.append(arena, .{ .name = "te", .value = "trailers" });
    try fields.append(arena, .{
        .name = "content-type",
        .value = try arena.print("application/grpc+{s}", .{ch.options.content_subtype}),
    });
    if (ch.options.user_agent) |ua| try fields.append(arena, .{ .name = "user-agent", .value = ua });
    if (opts.timeout) |t| {
        const buf = try arena.alloc(u8, Timeout.max_len);
        try fields.append(arena, .{ .name = "grpc-timeout", .value = t.write(buf) });
    }
    // `grpc-encoding` only when request messages are compressed (identity
    // is the default); the accept list is always advertised.
    if (ch.options.request_encoding != .identity)
        try fields.append(arena, .{ .name = "grpc-encoding", .value = ch.options.request_encoding.name() });
    try fields.append(arena, .{ .name = "grpc-accept-encoding", .value = ch.options.accept_encoding });

    for (opts.metadata) |e| {
        if (metadata.isReserved(e.name)) return error.ReservedMetadata;
        const buf = try arena.alloc(u8, metadata.encodedValueLen(e));
        try fields.append(arena, .{ .name = e.name, .value = metadata.encodeValue(e, buf) });
    }
    if (ch.options.interceptors.len != 0) {
        var added: std.ArrayList(metadata.Entry) = .empty;
        var out: Outgoing = .{ .arena = arena, .entries = &added };
        for (ch.options.interceptors) |ic| {
            if (ic.on_start) |f| try f(ic.ctx, path, &out);
        }
        for (added.items) |e| {
            const buf = try arena.alloc(u8, metadata.encodedValueLen(e));
            try fields.append(arena, .{ .name = e.name, .value = metadata.encodeValue(e, buf) });
        }
    }

    if (attempt.previous != 0) try fields.append(arena, .{
        .name = "grpc-previous-rpc-attempts",
        .value = try arena.print("{d}", .{attempt.previous}),
    });

    const read_buf = try ch.gpa.alloc(u8, ch.options.read_chunk);
    errdefer ch.gpa.free(read_buf);
    // `on_finish` needs the path after `start` returns, and the caller's
    // slice may not live that long.
    const path_owned: ?[]u8 = if (ch.options.interceptors.len != 0) try ch.gpa.dupe(u8, path) else null;
    errdefer if (path_owned) |b| ch.gpa.free(b);

    ch.lock();
    defer ch.unlock();
    const sid = try openStream(ch.session, path, .{
        .scheme = ch.options.scheme,
        .authority = ch.authority,
        .headers = fields.items,
        .deadline = attempt.deadline,
    }, attempt);
    return .{
        .ch = ch,
        .sid = sid,
        .path_owned = path_owned,
        .read_buf = read_buf,
        .de = .{ .max_recv_message_size = ch.options.max_recv_message_size },
        .failure_out = opts.failure,
    };
}

fn openStream(session: *h2c.Session, path: []const u8, head: h2c.StreamOptions, attempt: *Attempt) Error!u31 {
    // The two states in which the session refuses before it writes; asked
    // here because the same errors also stand for a loss after it wrote.
    if (session.broken) |e| return e;
    if (session.goaway != null) return error.GoawayReceived;
    return session.openStream(.post, path, head) catch |err| {
        switch (err) {
            // Every stream id is used up, or the head is not one HTTP can carry.
            error.GoawayReceived, error.InvalidHeader => {},
            else => attempt.wrote = true,
        }
        return err;
    };
}

/// Send `framed` (whole length-prefixed messages, or nothing) for `Client`: as
/// `Session.sendData`, but it looks at the stream between the pieces, for a
/// response that has ended needs no more of the request. `error.SendClosed`:
/// the call is over on the other side, or this one gave it up. After
/// `error.Canceled`, `error.OutOfMemory` and `error.Timeout` the stream has been
/// reset. Not exported from the module.
pub fn sendFramed(c: *Call, framed: []const u8, end: bool) Error!void {
    const s = c.ch.session;
    const sy = c.ch.sync.?;
    sy.lock();
    defer sy.unlock();
    var rest = framed;
    while (rest.len != 0 or end) {
        const p = s.streams.getPtr(c.sid) orelse return error.SendClosed;
        if (p.end or p.send_end) return error.SendClosed;
        const n = s.sendPiece(c.sid, rest, end) catch |err| return switch (err) {
            error.UnknownStream => error.SendClosed,
            else => c.noteReset(err),
        };
        rest = rest[n..];
        if (rest.len == 0 and (!end or s.sendEnded(c.sid))) return;
    }
}

/// Copies of the response's head and trailer fields, made with the session's
/// lock held; null for a section that is not there. Not exported.
pub fn copyMetadata(c: *const Call, arena: Allocator, section: enum { head, trailers }) Allocator.Error!?hpack.HeaderList {
    c.ch.lock();
    defer c.ch.unlock();
    const p = c.ch.session.streams.getPtr(c.sid) orelse return null;
    const list = (if (section == .head) p.headers else p.trailers) orelse return null;
    const fields = try arena.alloc(hpack.Field, list.fields.len);
    for (fields, list.fields) |*to, from| {
        to.* = from;
        to.name = try arena.dupe(u8, from.name);
        to.value = try arena.dupe(u8, from.value);
    }
    var copy = list;
    copy.fields = fields;
    return copy;
}

/// Give the stream up, unless it has ended, and wake a `sendFramed` that waits
/// on it. The response's fields are gone with it. Not exported.
pub fn abandon(c: *Call) void {
    const sy = c.ch.sync.?;
    sy.lock();
    defer sy.unlock();
    if (!c.ch.session.ended(c.sid)) c.ch.session.cancel(c.sid, .cancel);
    sy.progress.broadcast(sy.io);
}

/// One RPC. Send with `sendMessage`/`closeSend`, receive with `receive`
/// until it returns null, then `finish` for the status. `deinit` always.
pub const Call = struct {
    ch: *Channel,
    sid: u31,
    /// The request path, kept only when the channel has interceptors.
    path_owned: ?[]u8 = null,
    read_buf: []u8,
    de: frame.Deframer,
    failure_out: ?*Failure,
    /// What the response's `grpc-encoding` named, and the inflated form of the
    /// message `receive` returned last.
    response_encoding: compress.Encoding = .identity,
    inflated: ?[]u8 = null,

    /// Borrowed from the session, which frees it when the stream is reset:
    /// read it through `initialMetadata`.
    head: ?h2c.Head = null,
    /// The whole response was one HEADERS frame with END_STREAM.
    trailers_only: bool = false,
    /// END_STREAM seen on the receive side and the status resolved.
    recv_done: bool = false,
    /// Final status, once known.
    status: ?Status = null,
    status_message: []const u8 = "",
    status_message_owned: bool = false,
    /// The code of the RST_STREAM behind an `error.StreamReset`.
    reset_code: ?http.h2.ErrorCode = null,
    /// A send ended with a part of a message out: nothing can follow it, and
    /// the call is over (`status`).
    send_cut: bool = false,

    /// Release the call. The underlying HTTP/2 stream is released **here**,
    /// not in `finish` — the response header and trailer lists are borrowed
    /// from the session, so releasing the stream earlier would leave
    /// `initialMetadata`/`trailingMetadata` pointing at freed memory for any
    /// caller that reads metadata after checking the status, which is the
    /// natural order to do it in.
    pub fn deinit(c: *Call) void {
        const gpa = c.ch.gpa;
        if (c.path_owned) |path| {
            var k = c.ch.options.interceptors.len;
            while (k > 0) {
                k -= 1;
                const ic = c.ch.options.interceptors[k];
                if (ic.on_finish) |f| f(ic.ctx, path, c.status orelse .cancelled, c.status_message);
            }
            gpa.free(path);
        }
        if (c.status_message_owned) gpa.free(@constCast(c.status_message));
        if (c.inflated) |b| gpa.free(b);
        c.de.deinit(gpa);
        gpa.free(c.read_buf);
        // A call abandoned before its stream ended is a cancellation — the
        // peer is told, rather than left producing into a void. One whose
        // response has ended before the request did is over too: the stream
        // would stay open at both ends for as long as the connection lives
        // (NO_ERROR, RFC 9113 §8.1).
        const ch = c.ch;
        ch.lock();
        defer ch.unlock();
        const ended = ch.session.ended(c.sid);
        if (ended and ch.session.sendEnded(c.sid)) ch.session.release(c.sid) else ch.session.cancel(c.sid, if (ended) .no_error else .cancel);
        c.* = undefined;
    }

    // ── send ────────────────────────────────────────────────────────────────

    /// Frame and send one message. `end` closes the request side with it.
    ///
    /// Alloc-free: the 5-byte gRPC length-prefix header goes out as its own
    /// `sendData` call from a stack buffer, then `message` itself — mirroring
    /// `Stream(Rep).send`'s server-side path (`server.zig`), which never had
    /// to allocate+memcpy the whole framed message just to hand it to the
    /// transport. The two writes land as separate HTTP/2 DATA frames on the
    /// wire, which is immaterial to the receiver: the deframer reassembles
    /// by the declared length prefix, not by DATA-frame boundaries.
    ///
    /// After `error.Canceled`, `error.Timeout` or `error.OutOfMemory` from the
    /// sending the call is over: the server may have a part of the message, and
    /// would read the next one as its rest. The stream is reset, later sends are
    /// `error.SendClosed`, and `finish` has CANCELLED, DEADLINE_EXCEEDED or
    /// INTERNAL.
    pub fn sendMessage(c: *Call, message: []const u8, end: bool) Error!void {
        if (c.send_cut) return error.SendClosed;
        if (c.ch.options.max_send_message_size) |limit| {
            if (message.len > limit) return error.SendMessageTooLarge;
        }
        if (message.len > std.math.maxInt(u32)) return error.SendMessageTooLarge;
        var packed_msg: ?[]u8 = null;
        defer if (packed_msg) |b| c.ch.gpa.free(b);
        if (c.ch.options.request_encoding != .identity and message.len != 0) {
            packed_msg = try compress.compress(c.ch.gpa, c.ch.options.request_encoding, message);
            if (packed_msg.?.len > std.math.maxInt(u32)) return error.SendMessageTooLarge;
        }
        const wire = packed_msg orelse message;
        var hdr: [frame.header_len]u8 = undefined;
        frame.writeHeader(&hdr, packed_msg != null, @intCast(wire.len));
        c.ch.lock();
        defer c.ch.unlock();
        c.ch.session.sendData(c.sid, &hdr, false) catch |err| return c.sendFailed(err);
        c.ch.session.sendData(c.sid, wire, end) catch |err| return c.sendFailed(err);
    }

    /// Under the session's lock.
    fn sendFailed(c: *Call, err: h2c.Error) h2c.Error {
        const status: Status, const message: []const u8 = switch (err) {
            error.Canceled => .{ .cancelled, "a send was canceled" },
            error.Timeout => .{ .deadline_exceeded, "the deadline passed" },
            error.OutOfMemory => .{ .internal, "out of memory in a send" },
            else => return c.noteReset(err),
        };
        c.send_cut = true;
        c.recv_done = true;
        c.head = null; // goes with the stream
        c.ch.session.cancel(c.sid, .cancel);
        if (c.status == null) {
            c.status = status;
            c.status_message = message;
        }
        return err;
    }

    /// Half-close the request side with no further message.
    pub fn closeSend(c: *Call) Error!void {
        if (c.send_cut) return error.SendClosed;
        c.ch.lock();
        defer c.ch.unlock();
        if (c.ch.session.sendEnded(c.sid)) return;
        c.ch.session.closeSend(c.sid) catch |err| return c.sendFailed(err);
    }

    // ── receive ─────────────────────────────────────────────────────────────

    /// Block for the response head and validate it. Idempotent. After this,
    /// `initialMetadata` is available — and for a Trailers-Only response the
    /// call is already over.
    pub fn readHead(c: *Call) Error!void {
        if (c.head != null) return;
        if (c.send_cut) return status_mod.toError(c.status.?);
        const head = head: {
            c.ch.lock();
            defer c.ch.unlock();
            break :head c.ch.session.awaitHead(c.sid) catch |err| return c.noteReset(err);
        };
        c.head = head;

        if (head.status != 200) {
            // No gRPC layer to ask: the spec's HTTP-status table is the only
            // information available.
            return c.failLocal(status_mod.fromHttpStatus(head.status), "http status is not 200");
        }
        const ct = head.header("content-type") orelse return c.failLocal(.internal, "response has no content-type");
        if (!isGrpcContentType(ct)) return c.failLocal(.internal, "response content-type is not application/grpc");

        // ── Trailers-Only ──
        // `grpc-status` in the *initial* header block means the whole
        // response is this one frame. Detecting it here is what keeps an
        // error response from hanging a client that waits for trailers.
        if (head.header("grpc-status")) |v| {
            c.trailers_only = true;
            c.recv_done = true;
            try c.adoptStatus(v, head.header("grpc-message"));
            return;
        }
        // A body is coming, so the peer must not have compressed it with
        // something we did not accept or cannot undo.
        if (head.header("grpc-encoding")) |enc| {
            const known = compress.Encoding.parse(enc) orelse
                return c.failLocal(.internal, "response uses a message encoding this client did not accept");
            if (known != .identity and !compress.listAccepts(c.ch.options.accept_encoding, known))
                return c.failLocal(.internal, "response uses a message encoding this client did not accept");
            c.response_encoding = known;
            c.de.accept_compressed = known != .identity;
        }
    }

    /// The next response message, or null when the response is complete (at
    /// which point the status is resolved and `finish` will report it).
    ///
    /// The returned slice is **borrowed** from the call's reassembly buffer
    /// and is valid until the next `receive`. Decode or copy it first.
    pub fn receive(c: *Call) Error!?[]const u8 {
        if (!c.recv_done) try c.readHead();
        if (c.recv_done) return null;
        if (c.inflated) |b| {
            c.ch.gpa.free(b);
            c.inflated = null;
        }
        while (true) {
            if (c.de.next() catch |e| return c.mapFrameError(e)) |msg| {
                if (!c.de.last_compressed) return msg;
                // Bounded while inflating, not by the claim (`compress.zig`).
                const plain = compress.decompress(c.ch.gpa, c.response_encoding, msg, c.ch.options.max_recv_message_size) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.TooLarge => return c.failLocal(.resource_exhausted, "decompressed message larger than the maximum receive size"),
                    error.Corrupt => return c.failLocal(.internal, "failed to decompress the response message"),
                };
                c.inflated = plain;
                return plain;
            }
            const n = n: {
                c.ch.lock();
                defer c.ch.unlock();
                break :n c.ch.session.readBody(c.sid, c.read_buf) catch |err| return c.noteReset(err);
            };
            if (n == 0) {
                c.de.endOfStream() catch |e| return c.mapFrameError(e);
                c.recv_done = true;
                try c.readTrailers();
                return null;
            }
            c.de.push(c.ch.gpa, c.read_buf[0..n]) catch |e| return c.mapFrameError(e);
        }
    }

    /// Drain to the end of the response and return the status as an error
    /// when it is not OK. Any message still unread is **discarded** — call
    /// this once `receive` has returned null, or deliberately to abandon the
    /// rest of a server stream.
    pub fn finish(c: *Call) Error!void {
        while (!c.recv_done) _ = try c.receive();
        const s = c.status orelse return error.MissingStatus;
        if (s != .ok) {
            c.exportFailure(s);
            return status_mod.toError(s);
        }
    }

    // ── metadata ────────────────────────────────────────────────────────────

    /// Response header section (initial metadata); null before `readHead`, and
    /// null again once the server has reset the stream: the session frees the
    /// section with the stream. What was returned is valid until the next call
    /// on the stream; copy what is needed longer. So it is on a shared session
    /// (`Channel.sync`) too: a task that reads for the others only marks the
    /// stream as reset, and this call's next step frees it. `ClientCall` has
    /// copies.
    pub fn initialMetadata(c: *const Call) ?hpack.HeaderList {
        const h = c.head orelse return null;
        c.ch.lock();
        defer c.ch.unlock();
        if (!c.ch.session.streams.contains(c.sid)) return null;
        return h.headers;
    }

    /// Response trailer section; null for a Trailers-Only response (whose
    /// fields are in `initialMetadata`) and before the stream ends.
    pub fn trailingMetadata(c: *const Call) ?hpack.HeaderList {
        c.ch.lock();
        defer c.ch.unlock();
        return c.ch.session.trailers(c.sid);
    }

    /// First value of `name` in the response metadata, still in its wire
    /// form — initial section first, then the trailing one, which is the
    /// order in which a peer may legitimately place a field.
    pub fn metadataValue(c: *const Call, name: []const u8) ?[]const u8 {
        if (c.initialMetadata()) |hl| {
            if (findField(hl, name)) |v| return v;
        }
        if (c.trailingMetadata()) |hl| {
            if (findField(hl, name)) |v| return v;
        }
        return null;
    }

    /// `metadataValue`, base64-decoded when `name` is a `-bin` key. The
    /// result is owned by the caller for a binary key and borrowed for an
    /// ASCII one — `Decoded.owned` says which.
    pub fn metadataValueDecoded(c: *const Call, name: []const u8) Error!?metadata.Decoded {
        const raw = c.metadataValue(name) orelse return null;
        return try metadata.decodeValue(c.ch.gpa, name, raw);
    }

    /// Decoded `grpc-message`, or "" — valid until `deinit`.
    pub fn statusMessage(c: *const Call) []const u8 {
        return c.status_message;
    }

    // ── internals ───────────────────────────────────────────────────────────

    /// Under the session's lock: the next reset of another stream replaces
    /// `last_reset_code`.
    fn noteReset(c: *Call, err: h2c.Error) h2c.Error {
        if (err == error.StreamReset) c.reset_code = c.ch.session.last_reset_code;
        return err;
    }

    fn readTrailers(c: *Call) Error!void {
        if (c.status != null) return; // Trailers-Only already resolved it
        const hl = c.trailingMetadata() orelse return error.MissingStatus;
        const v = findField(hl, "grpc-status") orelse return error.MissingStatus;
        try c.adoptStatus(v, findField(hl, "grpc-message"));
    }

    fn adoptStatus(c: *Call, raw_status: []const u8, raw_message: ?[]const u8) Error!void {
        const s = status_mod.parse(raw_status) orelse return error.MalformedStatus;
        c.status = s;
        if (raw_message) |m| {
            if (m.len != 0) {
                c.status_message = try status_mod.decodeMessageAlloc(c.ch.gpa, m);
                c.status_message_owned = true;
            }
        }
    }

    /// A failure this client decided on locally (bad head, oversized
    /// message, truncated stream): give the call the same shape a
    /// server-sent status would, so callers see one model.
    fn failLocal(c: *Call, s: Status, message: []const u8) Error {
        c.recv_done = true;
        if (c.status == null) {
            c.status = s;
            c.status_message = message;
            c.status_message_owned = false;
        }
        c.exportFailure(s);
        return status_mod.toError(s);
    }

    fn mapFrameError(c: *Call, e: frame.Error) Error {
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            // What every other gRPC implementation returns for a message
            // over the receive limit.
            error.MessageTooLarge => c.failLocal(.resource_exhausted, "received message larger than the maximum receive size"),
            error.CompressedUnsupported => c.failLocal(.internal, "received a compressed message but no compression was negotiated"),
            error.TruncatedMessage => c.failLocal(.internal, "stream ended in the middle of a length-prefixed message"),
        };
    }

    fn exportFailure(c: *Call, s: Status) void {
        const out = c.failure_out orelse return;
        out.status = s;
        if (c.status_message.len != 0) {
            out.message = c.ch.gpa.dupe(u8, c.status_message) catch "";
        }
        // The details ride in the trailers, or in the head of a Trailers-Only
        // response.
        const wire = if (c.trailingMetadata()) |hl|
            findField(hl, "grpc-status-details-bin")
        else if (c.initialMetadata()) |hl|
            findField(hl, "grpc-status-details-bin")
        else
            null;
        if (wire) |w| {
            const d = metadata.decodeValue(c.ch.gpa, "grpc-status-details-bin", w) catch return;
            if (d.owned) out.details = d.bytes;
        }
    }
};

pub fn findField(hl: hpack.HeaderList, name: []const u8) ?[]const u8 {
    for (hl.fields) |f| {
        if (std.ascii.eqlIgnoreCase(f.name, name)) return f.value;
    }
    return null;
}

/// `application/grpc`, optionally `+proto`/`;charset=…`. Anything else means
/// something other than a gRPC server answered, and its body must not be
/// deframed as if it were gRPC.
fn isGrpcContentType(ct: []const u8) bool {
    const base = "application/grpc";
    if (ct.len < base.len) return false;
    if (!std.ascii.eqlIgnoreCase(ct[0..base.len], base)) return false;
    if (ct.len == base.len) return true;
    return switch (ct[base.len]) {
        '+', ';', ' ' => true,
        else => false,
    };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "path: /Service/Method, nothing else" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("/echo.Echo/Unary", try methodPath(&buf, "echo.Echo", "Unary"));
    try testing.expectError(error.NoSpaceLeft, methodPath(buf[0..4], "echo.Echo", "Unary"));
}

test "timeout: unit ladder picks the finest unit that fits 8 digits" {
    var buf: [Timeout.max_len]u8 = undefined;
    try testing.expectEqualStrings("100n", Timeout.fromNanos(100).write(&buf));
    try testing.expectEqualStrings("99999999n", Timeout.fromNanos(99_999_999).write(&buf));
    // One nanosecond more no longer fits in 8 digits of nanoseconds.
    try testing.expectEqualStrings("100000u", Timeout.fromNanos(100_000_000).write(&buf));
    // 500 ms does not fit 8 digits of nanoseconds, so it goes out as
    // microseconds — the finest unit that does, which is what grpc's own
    // clients emit.
    try testing.expectEqualStrings("500000u", Timeout.fromMillis(500).write(&buf));
    try testing.expectEqualStrings("100000m", Timeout.fromMillis(100_000).write(&buf));
}

test "timeout: conversion rounds up, never shortening the deadline" {
    // 100000001 ns does not fit in nanoseconds; as microseconds it is
    // 100000.001, which must become 100001u — rounding down would expire the
    // call a microsecond early.
    var buf: [Timeout.max_len]u8 = undefined;
    try testing.expectEqualStrings("100001u", Timeout.fromNanos(100_000_001).write(&buf));
    // …and the same one unit up: 100000001us → 100001ms, not 100000ms.
    try testing.expectEqualStrings("100001m", Timeout.fromNanos(100_000_001_000).write(&buf));
}

test "timeout: wire form round trips" {
    const cases = [_]Timeout{
        .{ .value = 1, .unit = .nanoseconds },
        .{ .value = 250, .unit = .milliseconds },
        .{ .value = 30, .unit = .seconds },
        .{ .value = 99_999_999, .unit = .hours },
    };
    var buf: [Timeout.max_len]u8 = undefined;
    for (cases) |t| {
        const parsed = Timeout.parse(t.write(&buf)).?;
        try testing.expectEqual(t.value, parsed.value);
        try testing.expectEqual(t.unit, parsed.unit);
    }
    try testing.expectEqual(@as(?Timeout, null), Timeout.parse(""));
    try testing.expectEqual(@as(?Timeout, null), Timeout.parse("100"));
    try testing.expectEqual(@as(?Timeout, null), Timeout.parse("100x"));
    try testing.expectEqual(@as(?Timeout, null), Timeout.parse("1000000000S")); // 10 digits
}

test "content-type: only application/grpc flavours are accepted" {
    try testing.expect(isGrpcContentType("application/grpc"));
    try testing.expect(isGrpcContentType("application/grpc+proto"));
    try testing.expect(isGrpcContentType("application/grpc+json"));
    try testing.expect(isGrpcContentType("application/grpc; charset=utf-8"));
    try testing.expect(isGrpcContentType("APPLICATION/GRPC+PROTO"));
    try testing.expect(!isGrpcContentType("application/grpcweb"));
    try testing.expect(!isGrpcContentType("text/html"));
    try testing.expect(!isGrpcContentType(""));
}

// Mutation run 2026-12-15. The grammar (PROTOCOL-HTTP2.md): Timeout → TimeoutValue
// TimeoutUnit, the value ASCII digits only, the unit one of H M S m u n.
test "timeout: every unit letter, and a sign or underscore is not a digit" {
    const cases = [_]struct { []const u8, Timeout.Unit }{
        .{ "5H", .hours },        .{ "5M", .minutes },      .{ "5S", .seconds },
        .{ "5m", .milliseconds }, .{ "5u", .microseconds }, .{ "5n", .nanoseconds },
    };
    for (cases) |c| {
        const t = Timeout.parse(c[0]).?;
        try testing.expectEqual(@as(u64, 5), t.value);
        try testing.expectEqual(c[1], t.unit);
    }
    try testing.expect(Timeout.parse("+5S") == null);
    try testing.expect(Timeout.parse("1_0S") == null);
    try testing.expect(Timeout.parse("S") == null);
    try testing.expect(Timeout.parse("12345678S") != null);
    try testing.expect(Timeout.parse("123456789S") == null);
}

test "content-type: a media type of the same length is not application/grpc; OWS before parameters is" {
    try testing.expect(!isGrpcContentType("application/json"));
    try testing.expect(!isGrpcContentType("application/grpcx"));
    try testing.expect(isGrpcContentType("application/grpc"));
    try testing.expect(isGrpcContentType("application/grpc ;charset=x"));
    try testing.expect(isGrpcContentType("application/grpc;x"));
    try testing.expect(isGrpcContentType("APPLICATION/GRPC+proto"));
}

test "sweep timeout: a huge nanosecond or millisecond count saturates instead of overflowing" {
    var buf: [Timeout.max_len]u8 = undefined;
    // maxInt(u64) ns is 5124095.6 hours, rounded up
    try testing.expectEqualStrings("5124096H", Timeout.fromNanos(std.math.maxInt(u64)).write(&buf));
    try testing.expectEqualStrings("5124096H", Timeout.fromMillis(std.math.maxInt(u64)).write(&buf));
    try testing.expectEqualStrings("5124096H", Timeout.fromNanos(std.math.maxInt(u64) - 1).write(&buf));
    // in-range values are unchanged
    try testing.expectEqualStrings("100n", Timeout.fromNanos(100).write(&buf));
}

test "sweep timeout: write never traps on an oversized value or a short buffer" {
    var buf: [Timeout.max_len]u8 = undefined;
    try testing.expectEqualStrings("99999999n", (Timeout{ .value = std.math.maxInt(u64), .unit = .nanoseconds }).write(&buf));
    var small: [5]u8 = undefined; // the 5 digits fit, the unit does not
    try testing.expectEqual(@as(usize, 0), (Timeout{ .value = 12345, .unit = .seconds }).write(&small).len);
    var exact: [6]u8 = undefined;
    try testing.expectEqualStrings("12345S", (Timeout{ .value = 12345, .unit = .seconds }).write(&exact));
}
