// SPDX-License-Identifier: MIT

//! A WebSocket as an `http` handler and an `http.Client` see it, the same over
//! every HTTP version: `accept` in the handler, `connect` in the client, and
//! from either a reader and a writer for `conn.Conn`.
//!
//! | version  | asked by                                   | accepted by |
//! |----------|--------------------------------------------|-------------|
//! | HTTP/1.1 | `GET` with `Upgrade` (RFC 6455 §4)         | 101         |
//! | HTTP/2   | `CONNECT` with `:protocol` (RFC 8441)      | 2xx         |
//! | HTTP/3   | the same (RFC 9220)                        | 2xx         |
//!
//! Over the last two the WebSocket is one stream of a connection that carries
//! other requests beside it, and it ends as a stream does.

const std = @import("std");
const http = @import("http");
const handshake = @import("handshake.zig");
const deflate = @import("deflate.zig");
const conn_mod = @import("conn.zig");
const Conn = conn_mod.Conn;

pub const AcceptError = handshake.HandshakeError || http.Server.ResponseWriter.UpgradeError;

/// A WebSocket `accept` took. It lives until the handler returns, which ends the
/// connection (HTTP/1.1) or the stream.
pub const Accepted = struct {
    up: http.Server.Upgraded,
    /// The subprotocol both sides know (of `ServerAcceptOptions.protocols`), or
    /// null.
    protocol: ?[]const u8,
    /// Non-null when permessage-deflate was agreed on: `conn.Options.deflate`.
    deflate: ?deflate.Params,
    /// `ServerAcceptOptions.close_timeout_ms`, for `close`.
    close_timeout_ms: u32 = 0,

    /// The client's frames. It may hold the first one already.
    pub fn reader(a: Accepted) *std.Io.Reader {
        return a.up.reader;
    }

    pub fn writer(a: Accepted) *std.Io.Writer {
        return a.up.writer;
    }

    /// Begin the closing handshake with its clock: `c.close(code, reason)`,
    /// and from then the client has `ServerAcceptOptions.close_timeout_ms` for
    /// all it still sends. Go on calling `c.readMessage` until it fails:
    /// `error.Closed` is the client's answer, `error.ReadFailed` a client that
    /// did not give one in time (pings, a message it never ends, nothing).
    /// `Conn.close` alone starts no clock: the idle time then holds as
    /// before, which a client that keeps sending renews for ever, up to
    /// `conn.Options.max_octets_after_close`.
    ///
    /// Call it from the task that reads. A read that another task stands in
    /// at that moment took its deadline before it began: it waits as long as
    /// the idle time allows, and the close clock holds from the read after
    /// it (`http.Server.Upgraded.setReadDeadline`). A server with a task
    /// that writes lets that task ask the reading one to close.
    ///
    /// Over HTTP/2 and HTTP/3 it is `c.close` and nothing more.
    pub fn close(a: Accepted, c: *Conn, code: u16, reason: []const u8) (conn_mod.WriteError || error{ReasonTooLong})!void {
        try c.close(code, reason);
        a.up.setReadDeadline(a.close_timeout_ms);
    }
};

/// Validate the request as a WebSocket handshake and accept it, whichever HTTP
/// version it came over. The HTTP exchange is over then: the request's own time
/// limits are lifted and the handler speaks frames.
///
/// Over HTTP/1.1 the connection gets the WebSocket's clocks in their place,
/// from `options`: a client that sends nothing for `idle_timeout_ms` (two
/// minutes), or takes nothing of a write for `write_timeout_ms` (ten seconds),
/// ends with `error.ReadFailed` / `error.WriteFailed` from the `Conn`. See
/// `ServerAcceptOptions` for what to do about clients that are quiet for
/// longer, and `Accepted.close` for the clock of the closing handshake.
///
/// On an error nothing was sent, and the handler answers as to any request:
/// 403 to `error.OriginNotAllowed`, 400 to the rest is the usual choice.
///
/// Over HTTP/2 and HTTP/3 a server takes WebSockets only with
/// `http.Server.Options.h2_websocket` and `http3.Server`'s `websocket` option.
pub fn accept(req: *http.Server.Request, rw: *http.Server.ResponseWriter, options: handshake.ServerAcceptOptions) AcceptError!Accepted {
    var agreed: handshake.Negotiated = undefined;
    if (req.connect_protocol) |name| {
        if (!std.ascii.eqlIgnoreCase(name, "websocket")) return error.MissingUpgrade;
        agreed = try handshake.acceptExtended(req.head, options);
        try handshake.respondExtended(rw, agreed);
    } else {
        const got = try handshake.acceptHandshake(req.head, options);
        agreed = .{ .protocol = got.protocol, .deflate = got.deflate };
        try handshake.respond(rw, got);
    }
    const up = req.upgraded(rw) orelse return error.Unsupported;
    // `upgraded` took every clock of the request off. These are the
    // WebSocket's own; they do nothing where the stream has its connection's.
    up.setReadTimeout(options.idle_timeout_ms);
    up.setWriteTimeout(options.write_timeout_ms);
    return .{
        .up = up,
        .protocol = agreed.protocol,
        .deflate = agreed.deflate,
        .close_timeout_ms = options.close_timeout_ms,
    };
}

pub const ConnectOptions = struct {
    /// More request fields (`Origin`, `Authorization`). Those of the handshake
    /// are `error.InvalidHeader`.
    headers: []const http.Header = &.{},
    /// Subprotocols to offer, the preferred one first.
    protocols: []const []const u8 = &.{},
    /// Offer permessage-deflate.
    permessage_deflate: bool = false,
    /// `handshake.ClientRequestOptions.deflate_takeover`.
    deflate_takeover: deflate.Takeover = .{},
    /// `http.Client.RequestOptions.redirect_filter`: asked before the dial.
    destination_filter: ?http.Client.RedirectFilter = null,
    /// Where to put the status of the answer, also when it was a refusal
    /// (`error.UnexpectedStatus`).
    status: ?*u16 = null,
};

pub const ConnectError = http.Client.Error || handshake.HandshakeError;

/// A WebSocket `connect` opened. `deinit` it.
pub const Connected = struct {
    res: http.Client.Response,
    up: http.Client.Upgraded,
    /// The subprotocol the server chose, or null. Valid until `deinit`.
    protocol: ?[]const u8,
    /// Non-null when permessage-deflate was agreed on: `conn.Options.deflate`.
    deflate: ?deflate.Params,

    /// The server's frames.
    pub fn reader(c: *Connected) *std.Io.Reader {
        return c.up.reader();
    }

    pub fn writer(c: *Connected) *std.Io.Writer {
        return c.up.writer();
    }

    /// The HTTP version that carries it.
    pub fn proto(c: *const Connected) http.Client.Proto {
        return c.res.proto();
    }

    /// End in good order, after the closing handshake (`conn.Conn.close`, then
    /// `readMessage` until `error.Closed`): see `http.Client.Upgraded.finish`.
    pub fn finish(c: *Connected, timeout_ms: u32) bool {
        return c.up.finish(timeout_ms);
    }

    /// Close the connection, or reset the stream unless `finish` ended it.
    pub fn deinit(c: *Connected) void {
        c.res.deinit();
        c.* = undefined;
    }
};

/// Open a WebSocket at `url` (`ws:`, `wss:`, or the same as `http:`, `https:`)
/// through `client`, over the HTTP version `http.Client.Upgrade` says: over
/// HTTP/2 as one more stream of a connection the client has, when it speaks h2
/// and the server takes WebSockets there, else over HTTP/1.1. The client's
/// options hold as for any request: pool, proxy, cookies, interceptors, time
/// limits (until this returns). A redirect is not followed; it is
/// `error.UnexpectedStatus`, as every other answer that does not accept is.
pub fn connect(client: *http.Client, url: []const u8, options: ConnectOptions) ConnectError!Connected {
    var key_bytes: [16]u8 = undefined;
    try client.io.randomSecure(&key_bytes);
    var key: [24]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&key, &key_bytes);
    if (!handshake.validRequestFields(.{
        .host = "h",
        .key = &key,
        .protocols = options.protocols,
        .extra_headers = options.headers,
    })) return error.InvalidHeader;

    var arena_state: std.heap.ArenaAllocator = .init(client.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var fields: std.ArrayList(http.Header) = .empty;
    try fields.appendSlice(arena, options.headers);
    try fields.append(arena, .{ .name = "Sec-WebSocket-Version", .value = "13" });
    if (options.protocols.len != 0) try fields.append(arena, .{
        .name = "Sec-WebSocket-Protocol",
        .value = try std.mem.join(arena, ", ", options.protocols),
    });
    if (options.permessage_deflate) try fields.append(arena, .{
        .name = "Sec-WebSocket-Extensions",
        .value = deflate.offerValueFor(options.deflate_takeover),
    });

    var res = try client.request(.get, try httpUrl(arena, url), .{
        .headers = fields.items,
        .follow_redirects = false,
        .redirect_filter = options.destination_filter,
        .upgrade = .{
            .protocol = "websocket",
            .h1_headers = &.{.{ .name = "Sec-WebSocket-Key", .value = &key }},
        },
    });
    errdefer res.deinit();
    if (options.status) |st| st.* = res.status;
    const up = res.upgraded() orelse return error.UnexpectedStatus;
    const verify: handshake.ClientVerifyOptions = .{
        .protocols = options.protocols,
        .permessage_deflate = options.permessage_deflate,
        .deflate_takeover = options.deflate_takeover,
    };
    const agreed = if (res.status == 101)
        try handshake.verifyResponseWith(res.head, &key, verify)
    else
        try handshake.verifyExtended(res.head, verify);
    return .{ .res = res, .up = up, .protocol = agreed.protocol, .deflate = agreed.deflate };
}

/// `ws:` and `wss:` name the ports and the TLS of `http:` and `https:` (RFC 6455
/// §3).
fn httpUrl(arena: std.mem.Allocator, url: []const u8) error{OutOfMemory}![]const u8 {
    for ([_][2][]const u8{ .{ "ws://", "http://" }, .{ "wss://", "https://" } }) |pair| {
        if (std.ascii.startsWithIgnoreCase(url, pair[0])) return std.mem.concat(arena, u8, &.{ pair[1], url[pair[0].len..] });
    }
    return url;
}
