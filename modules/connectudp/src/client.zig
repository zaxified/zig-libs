// SPDX-License-Identifier: MIT

//! The client's side of CONNECT-UDP (RFC 9298): one request through an `http.Client` to the proxy that a URI
//! Template names, and the tunnel it opens. Over HTTP/3 with datagrams on both sides a payload is one QUIC datagram;
//! otherwise it is a DATAGRAM capsule on the request's stream (RFC 9297 section 3.5), which arrives, and in order.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const frame = @import("frame.zig");
const target = @import("target.zig");
const capsule = http3.capsule;

const token = "connect-udp";

/// More fields than this in `ConnectOptions.headers` are `error.InvalidHeader`.
pub const max_headers = 16;

pub const ConnectOptions = struct {
    /// More fields of the request, for instance `Proxy-Authorization`.
    headers: []const http.Header = &.{},
    /// The HTTP/3 client whose round tripper `client` has, with `datagrams` in its options: the tunnel then uses
    /// QUIC datagrams when the proxy takes them. Null: capsules on the stream, over whatever version.
    http3: ?*const http3.Client = null,
    /// `http.Client.RequestOptions.redirect_filter`: asked before the proxy is dialed.
    destination_filter: ?http.Client.RedirectFilter = null,
    /// Where to put the status of the answer, also of a refusal (`error.UnexpectedStatus`).
    status: ?*u16 = null,
};

pub const ConnectError = http.Client.Error || error{
    /// The template has no origin (`Template.parsePath`): there is nobody to ask.
    InvalidTemplate,
    /// The proxy did not accept: any answer but a 101 or a 2xx that opens the tunnel. A redirect is not followed.
    /// An answer with such a status that is no tunnel by the rules is `error.MalformedResponse`: a 101 that
    /// does not switch to "connect-udp" (RFC 9298 section 3.3), or one that says it has content (RFC 9297
    /// section 3.2).
    UnexpectedStatus,
};

pub const SendError = error{
    /// Longer than `maxPayload`.
    TooLarge,
    /// QUIC datagrams only: the queue of this tunnel is full. Drop it, as a network would, or try later.
    QueueFull,
    /// The tunnel is over.
    Closed,
    WriteFailed,
    OutOfMemory,
};

pub const ReceiveError = error{
    /// The payload is longer than the buffer has room for. It is gone; the next call gives the next one.
    BufferTooSmall,
    /// The tunnel is over, and not by its end.
    Closed,
    Canceled,
    ReadFailed,
    /// The stream ended inside a capsule, or the proxy sent a payload longer than UDP has: `deinit`.
    Malformed,
};

/// A tunnel that `connect` opened. One task may receive while another sends. `deinit` it.
pub const Tunnel = struct {
    res: http.Client.Response,
    up: http.Client.Upgraded,
    /// The QUIC datagrams of the request, when both sides have them: `receiveBy` and `listen` of the handle are
    /// there for a wait with a time and for no wait at all, with `frame.unwrap` for what they give. Null: the
    /// tunnel goes in capsules.
    datagrams: ?http3.Datagrams,

    /// The longest payload `send` takes now. With QUIC datagrams it follows the path, and is a hint.
    pub fn maxPayload(t: *const Tunnel) usize {
        const d = t.datagrams orelse return frame.max_payload;
        return @min((d.maxSize() orelse 0) -| frame.prefix_len, frame.max_payload);
    }

    /// One UDP payload to the target. As a QUIC datagram it is copied, goes out when the connection has room,
    /// and may be lost; as a capsule it is written to the stream and flushed, and waits while the proxy takes no
    /// more.
    pub fn send(t: *Tunnel, payload: []const u8) SendError!void {
        if (payload.len > frame.max_payload) return error.TooLarge;
        if (t.datagrams) |d| {
            // What a path usually carries goes through a buffer on the stack of whoever sends; the rare longer
            // one through a function of its own, so that its buffer of 64 KiB is nobody else's.
            if (payload.len > usual_payload) return sendLong(d, payload);
            var buf: [frame.prefix_len + usual_payload]u8 = undefined;
            return sendDatagram(d, frame.wrap(&buf, payload) catch unreachable); // it fits, and is not too long
        }
        const w = t.up.writer();
        var header: [capsule.max_header_len]u8 = undefined;
        try w.writeAll(capsule.writeHeader(&header, capsule.datagram, @intCast(frame.prefix_len + payload.len)));
        try w.writeByte(0); // Context ID 0
        try w.writeAll(payload);
        t.up.flush() catch return error.WriteFailed;
    }

    const usual_payload = 1500;

    noinline fn sendLong(d: http3.Datagrams, payload: []const u8) SendError!void {
        var buf: [frame.prefix_len + frame.max_payload]u8 = undefined;
        return sendDatagram(d, frame.wrap(&buf, payload) catch unreachable);
    }

    fn sendDatagram(d: http3.Datagrams, datagram: []const u8) SendError!void {
        return d.send(datagram) catch |err| switch (err) {
            // The proxy's SETTINGS were there before the request could be sent.
            error.Unsupported, error.Closed => error.Closed,
            error.TooLarge => error.TooLarge,
            error.QueueFull => error.QueueFull,
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    /// The next UDP payload from the target, in `buf`; waits for one. Null: the proxy ended the tunnel (the target
    /// is unreachable, nothing passed for too long, or it shuts down). `buf` takes the payload with its Context ID
    /// in front: give it `frame.max_prefix_len` octets more than the longest payload.
    pub fn receive(t: *Tunnel, buf: []u8) ReceiveError!?[]u8 {
        while (true) {
            const datagram = if (t.datagrams) |d|
                (d.receive(buf) catch |err| return switch (err) {
                    error.BufferTooSmall => error.BufferTooSmall,
                    error.Closed => error.Closed,
                    error.Canceled => error.Canceled,
                }) orelse return null
            else
                (try t.capsuleInto(buf)) orelse return null;
            switch (frame.unwrap(datagram)) {
                .udp => |payload| return buf[datagram.len - payload.len .. datagram.len],
                // RFC 9298 section 5: of a Context ID that nobody registered, dropped.
                .unknown, .malformed => {},
                .too_long => return error.Malformed,
            }
        }
    }

    /// The value of the next DATAGRAM capsule. Other capsules are skipped (RFC 9297 section 3.2).
    fn capsuleInto(t: *Tunnel, buf: []u8) ReceiveError!?[]u8 {
        const r = t.up.reader();
        while (true) {
            const h = (capsule.next(r) catch |err| return failure(err)) orelse return null;
            if (h.type != capsule.datagram or h.len > buf.len) {
                // A datagram that does not fit is told by its first octets: a UDP payload the buffer is too
                // small for, one longer than UDP has (RFC 9298 section 5), or one of another Context ID, which
                // is dropped like a capsule of another type.
                var rest = h.len;
                var what: frame.Kind = .other;
                if (h.type == capsule.datagram) {
                    var first: [frame.max_prefix_len]u8 = undefined;
                    const n: usize = @intCast(@min(h.len, first.len));
                    r.readSliceAll(first[0..n]) catch |err| return switch (err) {
                        error.EndOfStream => error.Malformed,
                        error.ReadFailed => error.ReadFailed,
                    };
                    what = frame.kind(first[0..n], h.len);
                    if (what == .too_long) return error.Malformed;
                    rest -= @intCast(n);
                }
                capsule.skip(r, rest) catch |err| return failure(err);
                if (what == .udp) return error.BufferTooSmall;
                continue;
            }
            const value = buf[0..@intCast(h.len)];
            r.readSliceAll(value) catch |err| return switch (err) {
                error.EndOfStream => error.Malformed,
                error.ReadFailed => error.ReadFailed,
            };
            return value;
        }
    }

    fn failure(err: capsule.Error) ReceiveError {
        return switch (err) {
            error.Truncated => error.Malformed,
            error.ReadFailed => error.ReadFailed,
        };
    }

    /// Ends in good order: tells the proxy that nothing more comes and waits for its end, `timeout_ms` at the
    /// longest (`http.Client.Upgraded.finish`). True when it came. Not while another task sends or receives.
    pub fn finish(t: *Tunnel, timeout_ms: u32) bool {
        return t.up.finish(timeout_ms);
    }

    /// Resets the stream unless `finish` ended it; over HTTP/1.1 closes the connection.
    pub fn deinit(t: *Tunnel) void {
        t.res.deinit();
        t.* = undefined;
    }
};

/// Asks the proxy of `template` for a tunnel to `to`. The template is one with an origin (`Template.parse`): the
/// request goes to its expansion, as an upgrade to "connect-udp" in the form the connection's HTTP version has
/// (RFC 9298 sections 3.2 and 3.4), with `Capsule-Protocol: ?1`. The client's own options hold as for any request.
pub fn connect(client: *http.Client, template: target.Template, to: target.Target, options: ConnectOptions) ConnectError!Tunnel {
    if (template.path_at == 0) return error.InvalidTemplate;
    if (options.headers.len > max_headers) return error.InvalidHeader;
    var fields: [max_headers + 1]http.Header = undefined;
    @memcpy(fields[0..options.headers.len], options.headers);
    fields[options.headers.len] = .{ .name = capsule.header_name, .value = capsule.header_value };
    // The longest name of a host with every octet encoded, and the template around it.
    var url_buf: [4096]u8 = undefined;
    const url = template.expand(&url_buf, to) catch return error.InvalidTemplate;

    var res = try client.request(.get, url, .{
        .headers = fields[0 .. options.headers.len + 1],
        .follow_redirects = false,
        .redirect_filter = options.destination_filter,
        .upgrade = .{ .protocol = token },
    });
    errdefer res.deinit();
    if (options.status) |s| s.* = res.status;
    const up = res.upgraded() orelse return error.UnexpectedStatus;
    // RFC 9297 section 3.2: these three never open a tunnel of capsules.
    if (res.status == 204 or res.status == 205 or res.status == 206) return error.UnexpectedStatus;
    // The same section: nor does an answer that says it has content.
    for ([_][]const u8{ "content-length", "content-type", "transfer-encoding" }) |field| {
        if (res.header(field) != null) return error.MalformedResponse;
    }
    // RFC 9298 section 3.3: a 101 switches to this protocol and to no other, or the attempt has failed.
    if (res.status == 101) {
        const upgrade = res.header("upgrade") orelse return error.MalformedResponse;
        const connection = res.header("connection") orelse return error.MalformedResponse;
        if (!std.ascii.eqlIgnoreCase(upgrade, token)) return error.MalformedResponse;
        if (!http.h1.tokenListContains(connection, "upgrade")) return error.MalformedResponse;
    }
    const d: ?http3.Datagrams = if (options.http3) |h| h.datagrams(&res) else null;
    // A handle that can send nothing: the proxy takes no QUIC datagrams.
    const usable = if (d) |handle| handle.maxSize() != null else false;
    return .{ .res = res, .up = up, .datagrams = if (usable) d else null };
}
