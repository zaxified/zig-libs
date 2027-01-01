// SPDX-License-Identifier: MIT

//! RFC 6455 §1.3/§4 opening handshake: server-side request validation +
//! response, and client-side request generation + response verification.
//! Built on `http.h1.RequestHead` / `http.h1.ResponseHead` — this module
//! parses the *WebSocket-specific* headers out of an already-parsed HTTP
//! head; the HTTP framing itself (`readHead`, `RequestHead.parse`,
//! `ResponseHead.parse`) is `http`'s job.

const std = @import("std");
const http = @import("http");
const h1 = http.h1;
const deflate = @import("deflate.zig");

/// RFC 6455 §1.3: fixed GUID concatenated onto the client's key before
/// hashing. Not a secret — it exists only to make the accept value
/// unguessable by anything that didn't see the opening handshake (e.g. a
/// naive HTTP cache).
pub const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const HandshakeError = error{
    /// The request method was not GET (§4.1 point 1).
    NotGet,
    /// The request was HTTP/1.0; the handshake requires HTTP/1.1 or
    /// greater (§4.1 point 1).
    UnsupportedHttpVersion,
    /// No `Upgrade` header, or it does not contain the `websocket` token
    /// (§4.1 point 3 / §4.2.1 point 3).
    MissingUpgrade,
    /// No `Connection` header, or it does not contain the `Upgrade` token
    /// (§4.1 point 4 / §4.2.1 point 4).
    MissingConnection,
    /// `Sec-WebSocket-Version` missing or not `"13"` (§4.2.1 point 6). This
    /// module implements only version 13 (the final RFC version).
    UnsupportedVersion,
    /// `Sec-WebSocket-Key` header missing (§4.2.1 point 5).
    MissingKey,
    /// `Sec-WebSocket-Key` present but not a well-formed 16-byte
    /// base64-encoded nonce (§4.2.1 point 5) — always exactly 24 base64
    /// characters for 16 bytes.
    InvalidKey,
    /// `Upgrade`, `Connection`, `Sec-WebSocket-Version`, `Sec-WebSocket-Key`
    /// or `Origin` appeared more than once (server-side request), or
    /// `Upgrade`, `Connection`, `Sec-WebSocket-Accept` or
    /// `Sec-WebSocket-Protocol` appeared more than once (client-side
    /// response). RFC 6455 §4.1/§4.2.1 say nothing about a duplicated
    /// instance of any of these header fields — fetched and read 2026-08-07
    /// (https://www.rfc-editor.org/rfc/rfc6455.html): the opening-handshake
    /// sections defer silently to general HTTP header processing (RFC 2616)
    /// for anything they do not spell out themselves, and that generic
    /// fallback does not resolve a duplicate either. `h1.RequestHead.header`
    /// / `h1.ResponseHead.header` return only the first occurrence, so a
    /// duplicate used to be silently first-wins — an intermediary in front
    /// of (or behind) this endpoint that combines the values or picks the
    /// last would derive a different accept key, or a different
    /// upgrade/protocol decision, from the same bytes. Undefined + silently
    /// resolved is the dangerous combination, so this is rejected rather
    /// than left to chance.
    DuplicateHeader,
    /// (Client side) the response status was not 101.
    UnexpectedStatus,
    /// (Client side) the response advertised a `Sec-WebSocket-Protocol`
    /// the client never offered (§4.1 point 10 forbids this).
    UnexpectedSubprotocol,
    /// (Client side) the response carried a `Sec-WebSocket-Extensions`
    /// header naming an extension the client never offered (§4.1 point 5:
    /// "the client MUST _Fail the WebSocket Connection_"). Without
    /// `ClientVerifyOptions.permessage_deflate` nothing was offered, so any
    /// value is one the client did not ask for; with it, anything but an
    /// acceptance of the offer `deflate.verifyResponse` describes (a
    /// parameter not offered, `server_no_context_takeover` missing, a second
    /// extension, a malformed value) is this error too.
    UnexpectedExtension,
    /// (Client side) `Sec-WebSocket-Accept` is missing or does not match
    /// the value computed from the key the client sent (§4.1 point 9) —
    /// the core anti-cache-poisoning / anti-cross-protocol check.
    AcceptMismatch,
    /// (Client side, `writeRequest`) `host`, `target`, `key`, a
    /// `protocols` entry, or an `extra_headers` name/value contained a
    /// byte (CR, LF, NUL, or — for `host`/`target` — another control or
    /// disallowed character) that would let the caller's input inject
    /// extra header lines or split the request. Every field is written
    /// verbatim onto the wire, so this is the module's only line of
    /// defense against a caller that forwards attacker-controlled values
    /// (e.g. `extra_headers` built from a cookie or bearer token).
    InvalidRequestField,
    /// (Server side) the request's `Origin` header was rejected by
    /// `ServerAcceptOptions.origins` — see that field's doc comment for the
    /// exact default and matching rule. RFC 6455 itself enforces nothing
    /// about `Origin` (unlike a plain cross-origin HTTP request, CORS never
    /// applies to a WebSocket upgrade), so a server that relies on ambient
    /// browser credentials (a session cookie, a client TLS certificate)
    /// over the resulting connection is otherwise reachable from any page
    /// the victim's browser has open. A typical caller maps this to
    /// HTTP 403.
    OriginNotAllowed,
};

/// SHA-1(key ++ guid), base64-encoded — RFC 6455 §1.3/§4.2.2 point 5.4.
/// `key` is the raw header value (already OWS-trimmed by the HTTP header
/// parser), not base64-decoded — the spec hashes the *encoded* nonce
/// string, not its decoded bytes.
///
/// Verified against the RFC §1.3 worked example:
/// `computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==")` ==
/// `"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="`.
pub fn computeAcceptKey(key: []const u8) [28]u8 {
    var sha: std.crypto.hash.Sha1 = .init(.{});
    sha.update(key);
    sha.update(guid);
    var digest: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
    sha.final(&digest);

    var out: [28]u8 = undefined;
    const written = std.base64.standard.Encoder.encode(&out, &digest);
    std.debug.assert(written.len == 28);
    return out;
}

/// §4.2.1 point 5: the key, base64-decoded, MUST be exactly 16 bytes.
fn validateKey(key: []const u8) HandshakeError!void {
    if (!http.h1.isWebSocketKey(key)) return error.InvalidKey;
}

// ── server side ─────────────────────────────────────────────────────────

pub const ServerAcceptOptions = struct {
    /// Subprotocols this server is willing to speak, in the server's
    /// preference order. `acceptHandshake` selects the first one the
    /// client also offered in its `Sec-WebSocket-Protocol` list (client
    /// preference order, server-supported set) — empty means no
    /// subprotocol negotiation happens and `ServerAccept.protocol` is
    /// always null.
    protocols: []const []const u8 = &.{},
    /// `Origin` allow-list (the web-server consumer security review M6.2). RFC 6455
    /// requires every browser to send `Origin` on a WebSocket handshake
    /// (§1.3) but the base protocol enforces nothing about its value —
    /// unlike an ordinary cross-origin HTTP request, CORS never applies to a
    /// WebSocket upgrade — so without a check here, any page a victim's
    /// browser has open can open a socket to this server *as that browser*,
    /// carrying its cookies and TLS client certificate. gorilla/websocket
    /// (`Upgrader.CheckOrigin`) and Node `ws` (`verifyClient`) both default
    /// to rejecting this; so does this module.
    ///
    /// **Empty (the default): same-host.** A request with no `Origin`
    /// header at all (every browser sends one on a WebSocket handshake, so
    /// this is a non-browser client — curl, a server-to-server client, this
    /// module's own client side) is allowed; otherwise the `Origin`
    /// header's authority (the part after `"scheme://"`) is compared
    /// case-insensitively against the request's own `Host` header and must
    /// match byte-for-byte. There is deliberately no default-port
    /// normalization (`Origin: https://a.example` does NOT match
    /// `Host: a.example:443`): this module is transport-agnostic (root.zig)
    /// and never learns whether the connection arrived over plain TCP, TLS,
    /// or a TLS-terminating proxy on some other port, so guessing which
    /// scheme's default port applies would be guessing blind. `Origin: null`
    /// (a browser's opaque origin — a sandboxed iframe, a `data:`/`file:`
    /// page) and any other value with no `"://"` has no authority to
    /// compare and is rejected.
    ///
    /// **Non-empty: an explicit allow-list, checked instead of (not in
    /// addition to) the same-host default** — the same shape as gorilla's
    /// `Upgrader.CheckOrigin`, where supplying a custom function replaces
    /// its own same-origin default rather than layering onto it. A request
    /// with no `Origin` header is still allowed (it isn't a browser
    /// handshake, so there is nothing for this list to check); a request
    /// that has one must match an entry case-insensitively against the
    /// header's exact value (scheme included), or the list must contain the
    /// literal entry `"*"` (allow any origin, opt-in — matching
    /// `CheckOrigin` unconditionally returning true). A caller that wants
    /// its own site's origin allowed alongside a partner's must list its
    /// own origin explicitly; it is not implied by the same-host rule once
    /// a list is given, so a real deployment doesn't get quietly widened by
    /// forgetting the request wasn't actually cross-site.
    origins: []const []const u8 = &.{},
    /// Accept a permessage-deflate offer (RFC 7692) when the client makes
    /// one this module can honour — see `deflate.selectOffer`. Off by
    /// default (coder/websocket's default too): compression costs CPU and
    /// ~225 KiB of `deflate.Compressor` per concurrent writer, and pays off
    /// only for compressible messages.
    permessage_deflate: bool = false,
    /// Which directions may keep their LZ77 context across messages when the
    /// client's offer allows it (`deflate.selectOfferWith`). Default: none,
    /// the response names both `*_no_context_takeover`. A granted direction
    /// needs the matching `deflate.ContextCompressor` / `deflate.Inflater`
    /// (`ServerAccept.deflate` says which); see the security note in
    /// `deflate.zig` before turning it on.
    deflate_takeover: deflate.Takeover = .{},
    /// The three clocks of an accepted WebSocket over HTTP/1.1. They are read
    /// by `over_http.accept` (`websocket.accept`) only: `acceptHandshake`
    /// does no I/O and has no clock, and over HTTP/2 and HTTP/3 the
    /// WebSocket is a stream of a connection that keeps its own
    /// (`http.Server.Upgraded.setReadTimeout` says where they do nothing).
    ///
    /// How long the client may send nothing at all before a read fails
    /// (`error.ReadFailed`) and the connection ends. Every octet renews it,
    /// a pong as well as a message, so a server whose clients are quiet for
    /// longer raises this, or pings them. A ping needs a second task beside
    /// the one in `readMessage`, and that one what `Conn` asks of a second
    /// writer (its writes serialized against the pongs and the close
    /// `readMessage` writes itself) and, over TLS, `Upgraded.share()` first:
    /// a handler with one task, an echo or a request and its answer, cannot
    /// ping and has this option only. 0: no bound, a silent client holds its connection and the
    /// task that serves it until TCP notices, which without keepalive it
    /// never does. The default is uWebSockets' `idleTimeout`; load balancers
    /// in front cut at 60 to 100 s (nginx `proxy_read_timeout`, AWS ALB,
    /// Cloudflare).
    idle_timeout_ms: u32 = 120_000,
    /// How long a write may wait for a client that takes nothing before it
    /// fails (`error.WriteFailed`): a message, and the pong `readMessage`
    /// owes a ping. 0: no bound, a client that never reads holds the task in
    /// its first full write. The default is `http.Server.Options.write_timeout_ms`'.
    write_timeout_ms: u32 = 10_000,
    /// How long the client has for everything it still sends once the
    /// handler has begun to close through `over_http.Accepted.close`: its
    /// close frame, and whatever it sends before that. 0: no bound beyond the
    /// two above and `conn.Options.max_octets_after_close`.
    close_timeout_ms: u32 = 5_000,
};

pub const ServerAccept = struct {
    /// The value for the response's `Sec-WebSocket-Accept` header.
    accept_key: [28]u8,
    /// The negotiated subprotocol (borrows `options.protocols`), or null.
    protocol: ?[]const u8,
    /// Non-null when permessage-deflate was accepted: the response then
    /// names it (`writeResponse`/`respond`), and the caller turns it on with
    /// `Connection.enableDeflate` and may compress what it sends.
    deflate: ?deflate.Params = null,
};

/// At most this many `Sec-WebSocket-Extensions` field lines are read from
/// one handshake; more is refused like any other unreasonable header block
/// (`DuplicateHeader` on the server side is not right here — the field is a
/// list and may legitimately repeat — so the server then declines every
/// extension and the client fails with `UnexpectedExtension`).
const max_extension_lines = 8;

fn extensionLines(it_in: h1.HeaderIterator, out: *[max_extension_lines][]const u8) ?[]const []const u8 {
    var it = it_in;
    var n: usize = 0;
    while (it.next()) |e| {
        if (!std.ascii.eqlIgnoreCase(e.name, "sec-websocket-extensions")) continue;
        if (n == out.len) return null;
        out[n] = e.value;
        n += 1;
    }
    return out[0..n];
}

/// Validate a client's upgrade request (§4.2.1) and compute the response
/// fields. Does not write anything — pass the result to `writeResponse`.
/// Rejects with a typed `HandshakeError` on any malformed or non-conformant
/// request; never panics on attacker-controlled header values.
pub fn acceptHandshake(head: h1.RequestHead, options: ServerAcceptOptions) HandshakeError!ServerAccept {
    if (!std.ascii.eqlIgnoreCase(head.method, "GET")) return error.NotGet;
    if (head.http1_0) return error.UnsupportedHttpVersion;

    // W3-websocket-F10: `sec-websocket-protocol` was the one handshake
    // header `countHeader` didn't cover — `acceptHandshake` negotiates by
    // taking the *first* occurrence (`selectProtocol` below), same as every
    // other header here, so a duplicate silently negotiated whichever value
    // came first while an intermediary reading the last would believe a
    // different subprotocol won. Same class as the other four, closed the
    // same way.
    inline for (.{ "upgrade", "connection", "sec-websocket-version", "sec-websocket-key", "sec-websocket-protocol", "origin" }) |name| {
        if (countHeader(head, name) > 1) return error.DuplicateHeader;
    }

    const upgrade = head.header("upgrade") orelse return error.MissingUpgrade;
    if (!h1.tokenListContains(upgrade, "websocket")) return error.MissingUpgrade;

    const connection = head.header("connection") orelse return error.MissingConnection;
    if (!h1.tokenListContains(connection, "upgrade")) return error.MissingConnection;

    try checkVersion(head);

    const key = head.header("sec-websocket-key") orelse return error.MissingKey;
    try validateKey(key);

    const agreed = try negotiate(head, options);
    return .{ .accept_key = computeAcceptKey(key), .protocol = agreed.protocol, .deflate = agreed.deflate };
}

/// What a handshake agreed on, whichever HTTP version carried it.
pub const Negotiated = struct {
    /// The subprotocol, or null.
    protocol: ?[]const u8 = null,
    /// Non-null when permessage-deflate was agreed on.
    deflate: ?deflate.Params = null,
};

/// `acceptHandshake` for an extended CONNECT (RFC 8441 §5 over HTTP/2, RFC 9220
/// over HTTP/3), whose `:protocol` said `websocket`
/// (`http.Server.Request.connect_protocol`): version, origin, subprotocol and
/// extensions by the same rules. There is no `Upgrade`, no `Connection` and no
/// key there, and a key that came all the same is not looked at.
pub fn acceptExtended(head: h1.RequestHead, options: ServerAcceptOptions) HandshakeError!Negotiated {
    inline for (.{ "sec-websocket-version", "sec-websocket-protocol", "origin" }) |name| {
        if (countHeader(head, name) > 1) return error.DuplicateHeader;
    }
    try checkVersion(head);
    return negotiate(head, options);
}

fn checkVersion(head: h1.RequestHead) HandshakeError!void {
    const version = head.header("sec-websocket-version") orelse return error.UnsupportedVersion;
    if (!std.mem.eql(u8, version, "13")) return error.UnsupportedVersion;
}

/// The half of the checks that does not depend on the HTTP version: origin,
/// then subprotocol and extensions.
fn negotiate(head: h1.RequestHead, options: ServerAcceptOptions) HandshakeError!Negotiated {
    if (!originAllowed(head, options.origins)) return error.OriginNotAllowed;

    var protocol: ?[]const u8 = null;
    if (options.protocols.len > 0) {
        if (head.header("sec-websocket-protocol")) |offered| {
            protocol = selectProtocol(offered, options.protocols);
        }
    }

    var negotiated: ?deflate.Params = null;
    if (options.permessage_deflate) {
        var lines: [max_extension_lines][]const u8 = undefined;
        if (extensionLines(head.iterate(), &lines)) |values| negotiated = deflate.selectOfferWith(values, options.deflate_takeover);
    }

    return .{ .protocol = protocol, .deflate = negotiated };
}

/// How many header fields named `name` (case-insensitive) appear in `head`.
/// `head.header(name)` only ever returns the first, so this is the only way
/// to notice a duplicate at all.
fn countHeader(head: h1.RequestHead, name: []const u8) usize {
    var n: usize = 0;
    var it = head.iterate();
    while (it.next()) |e| {
        if (std.ascii.eqlIgnoreCase(e.name, name)) n += 1;
    }
    return n;
}

/// First token in the comma-separated `offered` list (client preference
/// order) that is byte-for-byte equal to an entry in `allowed`
/// (server-supported set). Returns a slice of `allowed` (stable regardless
/// of the client buffer's lifetime) — the same bytes the client sent.
///
/// Exact, not case-insensitive: RFC 6455 §4.1 has the
/// client fail the connection when the response names a subprotocol "that
/// was not present in the client's handshake", and gorilla/websocket,
/// python-websockets and browsers compare exactly — answering our own
/// spelling of a differently-cased offer produced handshakes they reject.
fn selectProtocol(offered: []const u8, allowed: []const []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, offered, ',');
    while (it.next()) |raw| {
        const tok = std.mem.trim(u8, raw, " \t");
        for (allowed) |a| {
            if (std.mem.eql(u8, tok, a)) return a;
        }
    }
    return null;
}

/// `ServerAcceptOptions.origins` check (see its doc comment for the full
/// rule). `head`, not just the raw `Origin` value, because the same-host
/// default needs the request's own `Host` header too.
fn originAllowed(head: h1.RequestHead, allowed: []const []const u8) bool {
    const origin = head.header("origin") orelse return true; // no Origin: not a browser handshake

    if (allowed.len == 0) {
        // Default: same-host. The Origin's authority — the part after
        // "scheme://" — compared case-insensitively against `Host`,
        // verbatim, with no default-port guessing (see the doc comment on
        // `ServerAcceptOptions.origins` for why). `Origin: null` and
        // anything else with no "://" has no authority to extract and is
        // rejected.
        const host = head.header("host") orelse return false;
        const sep = std.mem.find(u8, origin, "://") orelse return false;
        const authority = origin[sep + 3 ..];
        return authority.len != 0 and std.ascii.eqlIgnoreCase(authority, host);
    }

    // Non-empty: an explicit allow-list, checked INSTEAD of the same-host
    // default (see the doc comment) — "*" allows any origin, otherwise the
    // header's exact value (scheme included) must match an entry.
    for (allowed) |a| {
        if (std.mem.eql(u8, a, "*")) return true;
        if (std.ascii.eqlIgnoreCase(origin, a)) return true;
    }
    return false;
}

/// Write the `101 Switching Protocols` response (§4.2.2) for a validated
/// `ServerAccept`.
pub fn writeResponse(w: *std.Io.Writer, accept: ServerAccept) std.Io.Writer.Error!void {
    try w.writeAll("HTTP/1.1 101 Switching Protocols\r\n");
    try w.writeAll("Upgrade: websocket\r\n");
    try w.writeAll("Connection: Upgrade\r\n");
    try w.writeAll("Sec-WebSocket-Accept: ");
    try w.writeAll(&accept.accept_key);
    try w.writeAll("\r\n");
    if (accept.protocol) |p| {
        try w.writeAll("Sec-WebSocket-Protocol: ");
        try w.writeAll(p);
        try w.writeAll("\r\n");
    }
    if (accept.deflate != null) {
        try w.writeAll("Sec-WebSocket-Extensions: ");
        try w.writeAll(deflate.responseValueFor(accept.deflate.?));
        try w.writeAll("\r\n");
    }
    try w.writeAll("\r\n");
}

/// Answer a validated handshake through an `http.Server` handler's
/// response: `Sec-WebSocket-Accept` (and `Sec-WebSocket-Protocol` when one
/// was negotiated) plus the 101 itself, by `ResponseWriter.upgrade`. Once it
/// returns the HTTP exchange is over — the serving loop stops, and the
/// caller speaks frames on the connection's reader and writer (the reader
/// may already hold the client's first frame).
///
/// `writeResponse` is the same answer for a caller that owns the raw
/// writer; this one is for a handler, whose `ResponseWriter` would refuse
/// the `Connection: Upgrade` header `writeResponse` writes by hand.
/// `error.Unsupported` (a request with a body, HEAD) leaves the response
/// untouched, so the handler can still answer with an error. A WebSocket over
/// HTTP/2 or HTTP/3 does not get this far: its request has no `Upgrade` and no
/// key, `acceptHandshake` says `error.MissingUpgrade`. `websocket.accept`
/// answers either kind.
pub fn respond(rw: *http.Server.ResponseWriter, accept: ServerAccept) http.Server.ResponseWriter.UpgradeError!void {
    return answer(rw, &accept.accept_key, .{ .protocol = accept.protocol, .deflate = accept.deflate });
}

/// `respond` for a request validated by `acceptExtended`: the 2xx that turns the
/// stream into the WebSocket, without `Sec-WebSocket-Accept` (RFC 8441 §5).
pub fn respondExtended(rw: *http.Server.ResponseWriter, agreed: Negotiated) http.Server.ResponseWriter.UpgradeError!void {
    return answer(rw, null, agreed);
}

fn answer(rw: *http.Server.ResponseWriter, accept_key: ?*const [28]u8, accept: Negotiated) http.Server.ResponseWriter.UpgradeError!void {
    // Checked before a header is set, so a refusal leaves no WebSocket
    // field behind on the ordinary answer the handler gives instead.
    if (!rw.upgradable) return error.Unsupported;
    if (accept_key) |key| rw.setHeader("Sec-WebSocket-Accept", key) catch |err| return switch (err) {
        error.InvalidHeader => unreachable, // base64 of a digest: always valid
        else => |e| e,
    };
    if (accept.protocol) |p| rw.setHeader("Sec-WebSocket-Protocol", p) catch |err| return switch (err) {
        error.InvalidHeader => error.InvalidHeader,
        else => |e| e,
    };
    if (accept.deflate) |dp| rw.setHeader("Sec-WebSocket-Extensions", deflate.responseValueFor(dp)) catch |err| return switch (err) {
        error.InvalidHeader => unreachable, // a constant, valid field value
        else => |e| e,
    };
    return rw.upgrade("websocket");
}

/// `respond`, then the connection itself: the reader and writer the
/// handler runs the WebSocket on (`conn.Conn`), through
/// `http.Server.Request.upgraded` — Go's `Hijack`, which gorilla's and
/// coder's `Accept` do inside. The HTTP timeouts are lifted on it (a
/// WebSocket owns its liveness: `Conn.ping`, an idle bound of the
/// handler's own); the serving loop closes the connection when the handler
/// returns. The reader may already hold the client's first frame. Behind a
/// reverse proxy (`http.proxy`, which relays the Upgrade) nothing changes.
pub fn respondUpgraded(req: *http.Server.Request, rw: *http.Server.ResponseWriter, accept: ServerAccept) http.Server.ResponseWriter.UpgradeError!http.Server.Upgraded {
    try respond(rw, accept);
    return req.upgraded(rw) orelse error.Unsupported;
}

// ── client side ─────────────────────────────────────────────────────────

/// Generate a fresh `Sec-WebSocket-Key` (§4.1 point 7): 16 random bytes,
/// base64-encoded to 24 characters. `random` is caller-supplied — this
/// module never reaches for `std.crypto.random` itself, so the caller
/// controls the CSPRNG (and can substitute a deterministic one in tests).
pub fn generateKey(random: std.Random) [24]u8 {
    var raw: [16]u8 = undefined;
    random.bytes(&raw);
    var out: [24]u8 = undefined;
    const written = std.base64.standard.Encoder.encode(&out, &raw);
    std.debug.assert(written.len == 24);
    return out;
}

pub const ClientRequestOptions = struct {
    /// `Host` header value (`host` or `host:port`).
    host: []const u8,
    /// Request target, e.g. `"/chat"`. Defaults to `"/"`.
    target: []const u8 = "/",
    /// The key from `generateKey` — keep it to pass to `verifyResponse`.
    key: []const u8,
    /// Subprotocols to offer, in preference order. Empty = no
    /// `Sec-WebSocket-Protocol` header sent.
    protocols: []const []const u8 = &.{},
    /// Additional headers to send verbatim (e.g. `Origin`, cookies,
    /// bearer auth) after the required WebSocket headers.
    extra_headers: []const http.Header = &.{},
    /// Offer permessage-deflate (`deflate.offer_value`). Pass the same flag
    /// to `verifyResponseWith`.
    permessage_deflate: bool = false,
    /// Which directions this client wants to keep their context
    /// (`deflate.offerValueFor`); default none. Pass the same value to
    /// `ClientVerifyOptions.deflate_takeover`.
    deflate_takeover: deflate.Takeover = .{},
};

/// W3-websocket-F2: every `ClientRequestOptions` field used to go onto the
/// wire byte-for-byte, with no check at all — `target`, `host`, `key`, each
/// `protocols` entry, and each `extra_headers` name/value. A CR/LF in any of
/// them splits the request line or injects extra header lines (request
/// smuggling); a bare LF alone is enough against a lenient parser. Reuses
/// `http`'s own field-syntax predicates (`h1.isValidHost`,
/// `h1.isValidRequestTarget`, `h1.isToken`, `h1.isValidFieldValue`) — the
/// same ones `http.Server`'s `setHeader` holds outbound response headers to
/// (`Server.zig:2282`), so the client side of this module is now held to the
/// class of check the server side of the sibling module already has.
/// Checked before anything is written, so a rejected call never puts a
/// partially-built request on the wire. `writeRequest` checks it itself.
/// The fields `writeRequest` writes itself; `extra_headers` may not repeat
/// them.
const reserved_request_fields = [_][]const u8{ "host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions" };

pub fn validRequestFields(options: ClientRequestOptions) bool {
    if (!h1.isValidHost(options.host)) return false;
    if (!h1.isValidRequestTarget(options.target)) return false;
    if (!h1.isValidFieldValue(options.key)) return false;
    for (options.protocols) |p| if (!h1.isToken(p)) return false;
    for (options.extra_headers) |h| {
        if (!h1.isToken(h.name)) return false;
        if (!h1.isValidFieldValue(h.value)) return false;
        // Review F9: a field `writeRequest` writes itself would
        // go out twice -- a request this module's own server refuses as
        // `DuplicateHeader`, and an intermediary may read either copy.
        for (reserved_request_fields) |r| if (std.ascii.eqlIgnoreCase(h.name, r)) return false;
    }
    return true;
}

/// Write the client's upgrade request (§4.1). Returns
/// `error.InvalidRequestField` if any field would inject bytes into the
/// header block or split the request line — see `validRequestFields`.
pub fn writeRequest(w: *std.Io.Writer, options: ClientRequestOptions) (std.Io.Writer.Error || error{InvalidRequestField})!void {
    if (!validRequestFields(options)) return error.InvalidRequestField;
    try w.print("GET {s} HTTP/1.1\r\n", .{options.target});
    try w.print("Host: {s}\r\n", .{options.host});
    try w.writeAll("Upgrade: websocket\r\n");
    try w.writeAll("Connection: Upgrade\r\n");
    try w.print("Sec-WebSocket-Key: {s}\r\n", .{options.key});
    try w.writeAll("Sec-WebSocket-Version: 13\r\n");
    if (options.protocols.len > 0) {
        try w.writeAll("Sec-WebSocket-Protocol: ");
        for (options.protocols, 0..) |p, i| {
            if (i > 0) try w.writeAll(", ");
            try w.writeAll(p);
        }
        try w.writeAll("\r\n");
    }
    if (options.permessage_deflate) {
        try w.writeAll("Sec-WebSocket-Extensions: ");
        try w.writeAll(deflate.offerValueFor(options.deflate_takeover));
        try w.writeAll("\r\n");
    }
    for (options.extra_headers) |h| {
        try w.print("{s}: {s}\r\n", .{ h.name, h.value });
    }
    try w.writeAll("\r\n");
}

pub const ClientVerifyResult = struct {
    /// The subprotocol the server selected, or null.
    protocol: ?[]const u8,
    /// Non-null when the server accepted the permessage-deflate offer.
    deflate: ?deflate.Params = null,
};

pub const ClientVerifyOptions = struct {
    /// The subprotocols the request offered.
    protocols: []const []const u8 = &.{},
    /// The request offered permessage-deflate
    /// (`ClientRequestOptions.permessage_deflate`).
    permessage_deflate: bool = false,
    /// What it offered (`ClientRequestOptions.deflate_takeover`).
    deflate_takeover: deflate.Takeover = .{},
};

/// Verify a server's `101` response against the `key` the client sent and
/// the `offered_protocols` it advertised (§4.1 points 8-10). Rejects on
/// any mismatch — in particular an accept-value mismatch, which is the
/// handshake's core integrity check (a transparent proxy or cache that
/// mangled/replayed the response is caught here).
pub fn verifyResponse(head: h1.ResponseHead, key: []const u8, offered_protocols: []const []const u8) HandshakeError!ClientVerifyResult {
    return verifyResponseWith(head, key, .{ .protocols = offered_protocols });
}

/// `verifyResponse` for a request that may have offered an extension.
pub fn verifyResponseWith(head: h1.ResponseHead, key: []const u8, options: ClientVerifyOptions) HandshakeError!ClientVerifyResult {
    if (head.status != 101) return error.UnexpectedStatus;

    // W3-websocket-F3: `verifyResponse` had no duplicate-header check at
    // all, though the server side (`acceptHandshake`) has one and explains
    // at length why (`DuplicateHeader`'s doc comment) — an intermediary that
    // combines or picks-last from a duplicated `Sec-WebSocket-Accept` would
    // derive a different accept key than the one checked below; a
    // duplicated `Upgrade`/`Connection` is the same ambiguity on the
    // negotiation decision itself; a duplicated `Sec-WebSocket-Protocol` is
    // the client-side twin of F10.
    inline for (.{ "upgrade", "connection", "sec-websocket-accept", "sec-websocket-protocol" }) |name| {
        if (countResponseHeader(head, name) > 1) return error.DuplicateHeader;
    }

    const upgrade = head.header("upgrade") orelse return error.MissingUpgrade;
    if (!h1.tokenListContains(upgrade, "websocket")) return error.MissingUpgrade;

    const connection = head.header("connection") orelse return error.MissingConnection;
    if (!h1.tokenListContains(connection, "upgrade")) return error.MissingConnection;

    const accept = head.header("sec-websocket-accept") orelse return error.AcceptMismatch;
    const expected = computeAcceptKey(key);
    if (!std.mem.eql(u8, accept, &expected)) return error.AcceptMismatch;
    return verifyAgreed(head, options);
}

/// `verifyResponseWith` for the answer to an extended CONNECT (RFC 8441 §5):
/// any 2xx accepts, and there is no `Sec-WebSocket-Accept` to check.
pub fn verifyExtended(head: h1.ResponseHead, options: ClientVerifyOptions) HandshakeError!ClientVerifyResult {
    if (head.status < 200 or head.status > 299) return error.UnexpectedStatus;
    if (countResponseHeader(head, "sec-websocket-protocol") > 1) return error.DuplicateHeader;
    return verifyAgreed(head, options);
}

/// The server took nothing that was not offered: extension, then subprotocol.
fn verifyAgreed(head: h1.ResponseHead, options: ClientVerifyOptions) HandshakeError!ClientVerifyResult {
    // W3-websocket-F1: RFC 6455 §4.1 point 5 (the item right before point 6,
    // which `UnexpectedSubprotocol` below already implements) requires
    // failing the connection if the response names an extension the client
    // never offered. This module never offers one (SPEC.md: "no extension
    // negotiation of any kind is implemented"), so any value here is
    // unrequested by construction.
    var negotiated: ?deflate.Params = null;
    if (!options.permessage_deflate) {
        if (head.header("sec-websocket-extensions") != null) return error.UnexpectedExtension;
    } else {
        var lines: [max_extension_lines][]const u8 = undefined;
        const values = extensionLines(head.iterate(), &lines) orelse return error.UnexpectedExtension;
        negotiated = deflate.verifyResponseWith(values, options.deflate_takeover) catch return error.UnexpectedExtension;
    }

    var protocol: ?[]const u8 = null;
    if (head.header("sec-websocket-protocol")) |p| {
        var matched = false;
        // Exact match (RFC 6455 §4.1: a subprotocol "not present in the
        // client's handshake" fails the connection) — see `selectProtocol`.
        for (options.protocols) |o| {
            if (std.mem.eql(u8, o, p)) {
                matched = true;
                break;
            }
        }
        if (!matched) return error.UnexpectedSubprotocol;
        protocol = p;
    }
    return .{ .protocol = protocol, .deflate = negotiated };
}

/// How many header fields named `name` (case-insensitive) appear in `head`.
/// Client-side twin of `countHeader` above, for `verifyResponse` (F3).
fn countResponseHeader(head: h1.ResponseHead, name: []const u8) usize {
    var n: usize = 0;
    var it = head.iterate();
    while (it.next()) |e| {
        if (std.ascii.eqlIgnoreCase(e.name, name)) n += 1;
    }
    return n;
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

// RFC 6455 §1.3 worked example, byte-exact.
test "computeAcceptKey: RFC 1.3 worked example" {
    const accept = computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==");
    try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept);
}

// RFC 6455 §1.3 example request, verbatim.
test "acceptHandshake: RFC 1.3 example request" {
    const req =
        "GET /chat HTTP/1.1\r\n" ++
        "Host: server.example.com\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Origin: http://example.com\r\n" ++
        "Sec-WebSocket-Protocol: chat, superchat\r\n" ++
        "Sec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    // The RFC's own worked example has `Origin: http://example.com` against
    // `Host: server.example.com` -- a real cross-origin request under the
    // default same-host policy (this is a byte-fidelity test of the RFC
    // vector, not an origin-policy test, so `"*"` opts out of it here).
    const accept = try acceptHandshake(head, .{ .protocols = &.{"chat"}, .origins = &.{"*"} });
    try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept.accept_key);
    try testing.expectEqualStrings("chat", accept.protocol.?);

    var out_buf: [256]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    try writeResponse(&out, accept);
    const resp = out.buffered();
    try testing.expect(std.mem.find(u8, resp, "101 Switching Protocols") != null);
    try testing.expect(std.mem.find(u8, resp, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != null);
    try testing.expect(std.mem.find(u8, resp, "Sec-WebSocket-Protocol: chat") != null);
}

test "acceptHandshake: rejects a duplicated Sec-WebSocket-Key" {
    // Two different keys under the same header name. `head.header()` only
    // ever returns the first, so this used to silently accept and hash the
    // first key — a proxy that combined or preferred the last key would
    // compute a different Sec-WebSocket-Accept from the same request.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n" ++
        "Sec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.DuplicateHeader, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects non-GET" {
    const req = "POST /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.NotGet, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects missing Upgrade" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.MissingUpgrade, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects missing Connection: Upgrade" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.MissingConnection, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects wrong version" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.UnsupportedVersion, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects missing key" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.MissingKey, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects malformed key (wrong decoded length)" {
    // "dGVzdA==" decodes to 4 bytes, not 16.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGVzdA==\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.InvalidKey, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects a 24-character key without padding (decodes to 18 octets)" {
    // Regression (WEBSOCKET_FUZZ): the length check alone let this
    // through to a decode into a 16-octet buffer -- a panic in safe builds,
    // two octets written past the buffer in ReleaseFast.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAAAA\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.InvalidKey, acceptHandshake(head, .{}));
}

test "acceptHandshake: rejects key with invalid base64 characters" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: !!!!not-b64!!!!!!!!!!!!!\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.InvalidKey, acceptHandshake(head, .{}));
}

test "acceptHandshake: client's first-choice protocol unsupported, second choice matches" {
    // Client offers "superchat, chat" (its own preference order); the server
    // only supports "chat". This must still find "chat" further down the
    // offered list, not just check the first token.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: superchat, chat\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    const accept = try acceptHandshake(head, .{ .protocols = &.{"chat"} });
    try testing.expectEqualStrings("chat", accept.protocol.?);
}

test "acceptHandshake: no protocols offered -> no negotiation, always null" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    const accept = try acceptHandshake(head, .{});
    try testing.expectEqual(@as(?[]const u8, null), accept.protocol);
}

// ── ServerAcceptOptions.origins (the web-server consumer security review M6.2) ────
//
// Each test would pass vacuously if the `originAllowed` check were deleted
// (every request here is otherwise a valid RFC 6455 upgrade), so the assert
// is always on `acceptHandshake`'s outcome for that exact request, not on a
// helper called in isolation.

test "acceptHandshake: default policy, absent Origin is allowed (not a browser)" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    _ = try acceptHandshake(head, .{});
}

test "acceptHandshake: default policy, same-host Origin is allowed" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://h\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    _ = try acceptHandshake(head, .{});
}

test "acceptHandshake: default policy, same-host match is case-insensitive" {
    const req = "GET /chat HTTP/1.1\r\nHost: Api.Example.Test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: HTTPS://api.EXAMPLE.test\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    _ = try acceptHandshake(head, .{});
}

test "acceptHandshake: default policy, cross-origin Origin is rejected" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://evil.example\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.OriginNotAllowed, acceptHandshake(head, .{}));
}

test "acceptHandshake: default policy, matching port is required (no default-port guessing)" {
    // Positive control: Origin and Host agree on the port, byte-for-byte.
    {
        const req = "GET /chat HTTP/1.1\r\nHost: a.example:8443\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://a.example:8443\r\nSec-WebSocket-Version: 13\r\n";
        const head = try h1.RequestHead.parse(req);
        _ = try acceptHandshake(head, .{});
    }
    // A port in Origin but not in Host (or vice versa) is a mismatch, not a
    // guessed default -- even though 8443 vs. no-port would be a very
    // plausible https-behind-a-reverse-proxy pairing in the real world.
    {
        const req = "GET /chat HTTP/1.1\r\nHost: a.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://a.example:8443\r\nSec-WebSocket-Version: 13\r\n";
        const head = try h1.RequestHead.parse(req);
        try testing.expectError(error.OriginNotAllowed, acceptHandshake(head, .{}));
    }
}

test "acceptHandshake: default policy, malformed Origin (no scheme) is rejected" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: not-a-url\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.OriginNotAllowed, acceptHandshake(head, .{}));
}

test "acceptHandshake: default policy, Origin: null (browser opaque origin) is rejected" {
    // Browsers send the literal string "null" for a sandboxed iframe or a
    // data:/file: page -- not a parse error, but it has no authority to
    // compare and is not automatically trusted just because it's a browser.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: null\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.OriginNotAllowed, acceptHandshake(head, .{}));
}

test "acceptHandshake: origins allow-list matches a listed origin, case-insensitively" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: HTTPS://Partner.Example\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    _ = try acceptHandshake(head, .{ .origins = &.{"https://partner.example"} });
}

test "acceptHandshake: origins allow-list rejects an unlisted origin, even one matching Host" {
    // The list REPLACES the same-host default rather than adding to it
    // (ServerAcceptOptions.origins doc comment) -- this Origin would pass
    // the default policy (it matches Host) but the caller asked for exactly
    // one origin and this isn't it.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://h\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.OriginNotAllowed, acceptHandshake(head, .{ .origins = &.{"https://partner.example"} }));
}

test "acceptHandshake: origins = \"*\" allows any origin" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://anything.example\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    _ = try acceptHandshake(head, .{ .origins = &.{"*"} });
}

test "acceptHandshake: rejects a duplicated Origin header" {
    // Same class as the other five duplicated-header checks above: an
    // intermediary that combines or picks-last from two Origin values would
    // derive a different admit/deny decision than this parser's first-wins
    // `head.header()` does.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://h\r\nOrigin: https://evil.example\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.DuplicateHeader, acceptHandshake(head, .{}));
}

test "client round trip: generateKey + writeRequest + verifyResponse" {
    var prng = std.Random.DefaultPrng.init(0xC0FFEE);
    const key = generateKey(prng.random());

    var req_buf: [512]u8 = undefined;
    var req_out: std.Io.Writer = .fixed(&req_buf);
    try writeRequest(&req_out, .{ .host = "example.com", .target = "/ws", .key = &key, .protocols = &.{"chat"} });
    const req = req_out.buffered();
    try testing.expect(std.mem.find(u8, req, "GET /ws HTTP/1.1") != null);
    try testing.expect(std.mem.find(u8, req, "Sec-WebSocket-Protocol: chat") != null);

    // Server side computes the accept for the same key.
    const accept_key = computeAcceptKey(&key);
    var resp_buf: [256]u8 = undefined;
    var resp_out: std.Io.Writer = .fixed(&resp_buf);
    try writeResponse(&resp_out, .{ .accept_key = accept_key, .protocol = "chat" });

    const resp_head = try h1.ResponseHead.parse(resp_out.buffered());
    const result = try verifyResponse(resp_head, &key, &.{"chat"});
    try testing.expectEqualStrings("chat", result.protocol.?);
}

test "verifyResponse: rejects accept mismatch" {
    var prng = std.Random.DefaultPrng.init(1);
    const key = generateKey(prng.random());
    const resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bm90dGhlcmlnaHR2YWx1ZSE=\r\n\r\n";
    const head = try h1.ResponseHead.parse(resp);
    try testing.expectError(error.AcceptMismatch, verifyResponse(head, &key, &.{}));
}

test "verifyResponse: rejects non-101 status" {
    const resp = "HTTP/1.1 400 Bad Request\r\n\r\n";
    const head = try h1.ResponseHead.parse(resp);
    try testing.expectError(error.UnexpectedStatus, verifyResponse(head, "dGhlIHNhbXBsZSBub25jZQ==", &.{}));
}

test "verifyResponse: rejects an unoffered subprotocol" {
    const accept = computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==");
    var resp_buf: [256]u8 = undefined;
    var resp_out: std.Io.Writer = .fixed(&resp_buf);
    try writeResponse(&resp_out, .{ .accept_key = accept, .protocol = "sneaky" });
    const head = try h1.ResponseHead.parse(resp_out.buffered());
    try testing.expectError(error.UnexpectedSubprotocol, verifyResponse(head, "dGhlIHNhbXBsZSBub25jZQ==", &.{"chat"}));
}

// W3-websocket-F1: RFC 6455 §4.1 point 5 — a response naming an extension
// the client never offered MUST fail the connection. This module never
// offers any extension, so any value here is unrequested by construction.
test "verifyResponse: rejects a Sec-WebSocket-Extensions the client never offered" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const accept = computeAcceptKey(key);
    const resp = try testing.allocator.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", .{accept});
    defer testing.allocator.free(resp);
    const head = try h1.ResponseHead.parse(resp);
    try testing.expectError(error.UnexpectedExtension, verifyResponse(head, key, &.{}));
}

// Positive control: the same response with no Sec-WebSocket-Extensions
// header at all (what a conforming server sends, since this module never
// offers one) must still be accepted.
test "verifyResponse: positive control, no Sec-WebSocket-Extensions header is fine" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const accept = computeAcceptKey(key);
    var resp_buf: [256]u8 = undefined;
    var resp_out: std.Io.Writer = .fixed(&resp_buf);
    try writeResponse(&resp_out, .{ .accept_key = accept, .protocol = null });
    const head = try h1.ResponseHead.parse(resp_out.buffered());
    _ = try verifyResponse(head, key, &.{});
}

// W3-websocket-F3: duplicate handshake-critical response headers used to go
// unchecked on the client side, though the server side (`acceptHandshake`)
// rejects the same shape via `DuplicateHeader`.
test "verifyResponse: rejects duplicate Sec-WebSocket-Accept" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const accept = computeAcceptKey(key);
    const resp = try testing.allocator.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\r\n", .{accept});
    defer testing.allocator.free(resp);
    const head = try h1.ResponseHead.parse(resp);
    try testing.expectError(error.DuplicateHeader, verifyResponse(head, key, &.{}));
}

test "verifyResponse: rejects duplicate Upgrade" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const accept = computeAcceptKey(key);
    const resp = try testing.allocator.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n", .{accept});
    defer testing.allocator.free(resp);
    const head = try h1.ResponseHead.parse(resp);
    try testing.expectError(error.DuplicateHeader, verifyResponse(head, key, &.{}));
}

test "verifyResponse: rejects duplicate Sec-WebSocket-Protocol" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const accept = computeAcceptKey(key);
    const resp = try testing.allocator.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Protocol: superchat\r\n\r\n", .{accept});
    defer testing.allocator.free(resp);
    const head = try h1.ResponseHead.parse(resp);
    try testing.expectError(error.DuplicateHeader, verifyResponse(head, key, &.{ "chat", "superchat" }));
}

// W3-websocket-F10: server-side twin — `sec-websocket-protocol` was the one
// handshake header `countHeader` didn't cover.
test "acceptHandshake: rejects a duplicated Sec-WebSocket-Protocol" {
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Protocol: chat\r\n" ++
        "Sec-WebSocket-Protocol: admin\r\n" ++
        "Sec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectError(error.DuplicateHeader, acceptHandshake(head, .{ .protocols = &.{ "admin", "chat" } }));
}

// W3-websocket-F2: every `ClientRequestOptions` field used to go onto the
// wire byte-for-byte with no check — CR/LF/NUL injection via any of them.
// Naming each vector the way the audit measured it (8 of 8).
test "writeRequest: rejects CR/LF/NUL injection in every field" {
    var buf: [512]u8 = undefined;

    // target: splits the request line into a second request.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h", .target = "/ws\r\nGET /admin HTTP/1.1\r\nX: 1", .key = "k" }));
    }
    // host: RFC 9110-illegal Host bytes, including a CRLF-smuggled second header.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h\r\nX-Injected: yes", .target = "/", .key = "k" }));
    }
    // key: base64 field, but still checked — a NUL must not sail through.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h", .target = "/", .key = "abc\x00def" }));
    }
    // protocols: a comma is legal syntax elsewhere but not inside one token.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h", .target = "/", .key = "k", .protocols = &.{"chat\r\nX-Injected: yes"} }));
    }
    // extra_headers name.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h", .target = "/", .key = "k", .extra_headers = &.{.{ .name = "Cookie\r\nX-Injected", .value = "1" }} }));
    }
    // extra_headers naming a field writeRequest writes itself (review F9).
    for ([_][]const u8{ "Host", "sec-websocket-key", "Sec-WebSocket-Version", "UPGRADE", "Connection", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions" }) |name| {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h", .target = "/", .key = "k", .extra_headers = &.{.{ .name = name, .value = "x" }} }));
    }
    {
        var w: std.Io.Writer = .fixed(&buf);
        try writeRequest(&w, .{ .host = "h", .target = "/", .key = "k", .extra_headers = &.{.{ .name = "Origin", .value = "http://h" }} });
    }
    // extra_headers value: the exact attack from the audit report.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h", .target = "/", .key = "k", .extra_headers = &.{.{ .name = "Cookie", .value = "sid=abc\r\nAuthorization: Bearer attacker-token\r\nX-Smuggled: 1" }} }));
    }
    // a bare LF alone (no CR) is enough against a lenient parser.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h", .target = "/x\nX-Injected: yes", .key = "k" }));
    }
    // NUL alone.
    {
        var w: std.Io.Writer = .fixed(&buf);
        try testing.expectError(error.InvalidRequestField, writeRequest(&w, .{ .host = "h\x00x", .target = "/", .key = "k" }));
    }
}

// Positive control: ordinary fields (including a legitimate extra header)
// still write the exact request they always did.
test "writeRequest: positive control, ordinary fields still write correctly" {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeRequest(&w, .{
        .host = "example.com:8080",
        .target = "/chat?x=1",
        .key = "dGhlIHNhbXBsZSBub25jZQ==",
        .protocols = &.{ "chat", "superchat" },
        .extra_headers = &.{.{ .name = "Origin", .value = "https://example.com" }},
    });
    const req = w.buffered();
    try testing.expect(std.mem.find(u8, req, "GET /chat?x=1 HTTP/1.1\r\n") != null);
    try testing.expect(std.mem.find(u8, req, "Host: example.com:8080\r\n") != null);
    try testing.expect(std.mem.find(u8, req, "Sec-WebSocket-Protocol: chat, superchat\r\n") != null);
    try testing.expect(std.mem.find(u8, req, "Origin: https://example.com\r\n") != null);
}

// ── fuzz: verifyResponse off the wire, client role, never panics ───────────
//
// A1 audit F5's "second half": `handshake.zig` had ZERO fuzz
// harnesses, on either side. `verifyResponse` is the client's ONLY defense
// against a malicious or compromised server response — including the
// accept-key check that RFC 6455 §4.1 point 9 calls the anti-cache-poisoning
// / anti-cross-protocol check — so this is the higher-value direction of the
// two (a server usually sits behind infrastructure that validates its own
// inbound requests; a client dials whatever address it was given).
//
// Genuinely attacker-controlled input is the raw response BYTES, not just
// the already-parsed `h1.ResponseHead` — so the harness fuzzes
// `h1.ResponseHead.parse` and `verifyResponse` together, exactly the two
// calls a real client makes back to back (see "client round trip" above).
// `key`/`offered_protocols` are the CLIENT's own values, not attacker input,
// so they stay fixed.

const fuzz = @import("testkit").fuzz;
const fz = @import("fuzz_test.zig");
const fuzz_driver = fuzz.driver;

/// Response blocks a **client** receives from its server, in the format
/// `Smith.slice` reads (one call, never `smith.bytes` + a ranged length —
/// see `frame.zig`'s fuzz harnesses for the measured reason that collapses
/// outside `--fuzz`). `fixed_key`/`fixed_offered` below are the values the
/// harness verifies every seed against — RFC 6455 §1.3's own worked example
/// key, so `computeAcceptKey(fixed_key)` is a literal anyone can check
/// against the spec rather than a value only this file knows.
const response_seeds = [_][]const u8{
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"), // valid, no subprotocol
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: chat\r\n\r\n"), // valid, offered subprotocol selected
    fuzz.seed("HTTP/1.1 400 Bad Request\r\n\r\n"), // UnexpectedStatus
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"), // MissingUpgrade
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"), // MissingConnection
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\r\n"), // AcceptMismatch -- the anti-cache-poisoning check itself
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"), // DuplicateHeader
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"), // UnexpectedExtension
    fuzz.seed("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: sneaky\r\n\r\n"), // UnexpectedSubprotocol
    fuzz.seed("not even close to an http response\r\n\r\n"), // rejected by h1.ResponseHead.parse itself, verifyResponse never runs
    fuzz.seed(""), // the empty body, deliberately -- also an h1 parse rejection
};

const fixed_key = "dGhlIHNhbXBsZSBub25jZQ==";
const fixed_offered = [_][]const u8{"chat"};

test "fuzz: verifyResponse never panics, client role (h1.ResponseHead.parse + verifyResponse together)" {
    try testing.fuzz({}, fuzzVerifyResponseClient, .{ .corpus = &response_seeds });
}

fn fuzzVerifyResponseClient(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = buf[0..len] } };
    try responseHarness(fz.ScriptSource, &src, testing.allocator);
}

fn responseHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    const len: usize = src.slice(&buf);
    responseCase(buf[0..len]);
}

fn responseCase(bytes: []const u8) void {
    const head = h1.ResponseHead.parse(bytes) catch {
        fz.mark(.response_unparsed);
        return;
    };
    _ = verifyResponse(head, fixed_key, &fixed_offered) catch {
        fz.mark(.response_refused);
        return;
    };
    fz.mark(.response_verified);
}

/// One corpus response with a few octets flipped: random octets never parse
/// as an HTTP response head, so `responseHarness` alone stops at the parser.
fn responseMutatedHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const text = response_seeds[src.index(response_seeds.len)][4..];
    var buf: [512]u8 = undefined;
    @memcpy(buf[0..text.len], text);
    const flips = src.valueRangeAtMost(u8, 0, 3);
    for (0..flips) |_| {
        if (text.len == 0) break;
        buf[src.index(text.len)] ^= src.value(u8);
    }
    responseCase(buf[0..text.len]);
}

// ── fuzz: acceptHandshake off the wire, server role, never panics ──────────
//
// The other direction of the same gap: a server's FIRST look at a client is
// an untrusted upgrade request. Smaller corpus than the client side above —
// `acceptHandshake`'s checks are more numerous but each is a single `orelse`
// off a header lookup, not a multi-field integrity computation like
// `verifyResponse`'s accept-key check — but every named error variant still
// gets its own seed, same discipline.

/// Request blocks a **server** receives from a client, in the format
/// `Smith.slice` reads.
const request_seeds = [_][]const u8{
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"), // valid, no subprotocol
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat\r\n\r\n"), // valid, subprotocol negotiated
    fuzz.seed("POST /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"), // NotGet
    fuzz.seed("GET /chat HTTP/1.0\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"), // UnsupportedHttpVersion
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"), // MissingUpgrade
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"), // MissingConnection
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 12\r\n\r\n"), // UnsupportedVersion
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n"), // MissingKey
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: tooshort\r\nSec-WebSocket-Version: 13\r\n\r\n"), // InvalidKey
    fuzz.seed("GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"), // DuplicateHeader
    fuzz.seed("not even close to an http request\r\n\r\n"), // rejected by h1.RequestHead.parse itself
    fuzz.seed(""), // the empty body, deliberately
};

test "fuzz: acceptHandshake never panics, server role (h1.RequestHead.parse + acceptHandshake together)" {
    try testing.fuzz({}, fuzzAcceptHandshakeServer, .{ .corpus = &request_seeds });
}

fn fuzzAcceptHandshakeServer(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = buf[0..len] } };
    try requestHarness(fz.ScriptSource, &src, testing.allocator);
}

fn requestHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    const len: usize = src.slice(&buf);
    requestCase(buf[0..len]);
}

fn requestCase(bytes: []const u8) void {
    const head = h1.RequestHead.parse(bytes) catch {
        fz.mark(.request_unparsed);
        return;
    };
    _ = acceptHandshake(head, .{ .protocols = &fixed_offered }) catch {
        fz.mark(.request_refused);
        return;
    };
    fz.mark(.request_accepted);
}

/// One corpus request with a few octets flipped (see `responseMutatedHarness`).
fn requestMutatedHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const text = request_seeds[src.index(request_seeds.len)][4..];
    var buf: [512]u8 = undefined;
    @memcpy(buf[0..text.len], text);
    const flips = src.valueRangeAtMost(u8, 0, 3);
    for (0..flips) |_| {
        if (text.len == 0) break;
        buf[src.index(text.len)] ^= src.value(u8);
    }
    requestCase(buf[0..text.len]);
}

test "fuzz driver: WEBSOCKET_FUZZ (response, response-mutated, request, request-mutated)" {
    try fuzz_driver.runAll(.{
        .{ responseHarness, .{ .prefix = "WEBSOCKET_FUZZ", .name = "response" } },
        .{ responseMutatedHarness, .{ .prefix = "WEBSOCKET_FUZZ", .name = "response-mutated" } },
        .{ requestHarness, .{ .prefix = "WEBSOCKET_FUZZ", .name = "request" } },
        .{ requestMutatedHarness, .{ .prefix = "WEBSOCKET_FUZZ", .name = "request-mutated" } },
    });
}

test "fuzz harnesses: 500 seeds each in every test run, and the handshakes get everywhere" {
    fz.resetReach();
    inline for (.{ responseHarness, responseMutatedHarness, requestHarness, requestMutatedHarness }, .{ "response", "response-mutated", "request", "request-mutated" }) |h, name| {
        for (0..500) |sd| {
            var prng = std.Random.DefaultPrng.init(sd);
            var rng: fuzz_driver.Rng = .{ .r = prng.random() };
            h(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                std.debug.print("websocket {s} seed {d}: {t}\n", .{ name, sd, err });
                return err;
            };
        }
    }
    try fz.expectReached(&.{ .response_unparsed, .response_refused, .response_verified, .request_unparsed, .request_refused, .request_accepted });
}

test "corpus: every request seed reaches h1.RequestHead.parse, and acceptHandshake's own checks all fire" {
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var accepted_ok: usize = 0;
    var not_get: usize = 0;
    var unsupported_http_version: usize = 0;
    var missing_upgrade: usize = 0;
    var missing_connection: usize = 0;
    var unsupported_version: usize = 0;
    var missing_key: usize = 0;
    var invalid_key: usize = 0;
    var duplicate_header: usize = 0;

    for (request_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;

        const head = h1.RequestHead.parse(buf[0..len]) catch continue;
        parsed += 1;
        const result = acceptHandshake(head, .{ .protocols = &fixed_offered }) catch |e| {
            switch (e) {
                error.NotGet => not_get += 1,
                error.UnsupportedHttpVersion => unsupported_http_version += 1,
                error.MissingUpgrade => missing_upgrade += 1,
                error.MissingConnection => missing_connection += 1,
                error.UnsupportedVersion => unsupported_version += 1,
                error.MissingKey => missing_key += 1,
                error.InvalidKey => invalid_key += 1,
                error.DuplicateHeader => duplicate_header += 1,
                else => {},
            }
            continue;
        };
        _ = result;
        accepted_ok += 1;
    }

    try testing.expectEqual(request_seeds.len - 1, nonempty); // the empty body is a seed on purpose
    try testing.expectEqual(@as(usize, 10), parsed); // all but the two malformed-input seeds
    try testing.expectEqual(@as(usize, 2), accepted_ok); // seeds 0, 1
    try testing.expectEqual(@as(usize, 1), not_get);
    try testing.expectEqual(@as(usize, 1), unsupported_http_version);
    try testing.expectEqual(@as(usize, 1), missing_upgrade);
    try testing.expectEqual(@as(usize, 1), missing_connection);
    try testing.expectEqual(@as(usize, 1), unsupported_version);
    try testing.expectEqual(@as(usize, 1), missing_key);
    try testing.expectEqual(@as(usize, 1), invalid_key);
    try testing.expectEqual(@as(usize, 1), duplicate_header);
}

test "corpus: every response seed reaches h1.ResponseHead.parse, and verifyResponse's own checks all fire" {
    // ⭐ Executable measurement, not an asserted comment — `frame.zig`'s reach
    // tests are the precedent. `nonempty` catches a seed grown past the
    // 512-octet buffer; `parsed` catches a seed that never got past
    // `h1.ResponseHead.parse` at all (this harness's two malformed-input
    // seeds are DELIBERATELY in that bucket, so `parsed < nonempty` here is
    // the claim, not a bug); the per-error counters are the claim that
    // `verifyResponse`'s OWN checks -- not just the HTTP layer beneath it --
    // are what is being reached.
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var verified_ok: usize = 0;
    var unexpected_status: usize = 0;
    var missing_upgrade: usize = 0;
    var missing_connection: usize = 0;
    var accept_mismatch: usize = 0;
    var duplicate_header: usize = 0;
    var unexpected_extension: usize = 0;
    var unexpected_subprotocol: usize = 0;

    for (response_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;

        const head = h1.ResponseHead.parse(buf[0..len]) catch continue;
        parsed += 1;
        const result = verifyResponse(head, fixed_key, &fixed_offered) catch |e| {
            switch (e) {
                error.UnexpectedStatus => unexpected_status += 1,
                error.MissingUpgrade => missing_upgrade += 1,
                error.MissingConnection => missing_connection += 1,
                error.AcceptMismatch => accept_mismatch += 1,
                error.DuplicateHeader => duplicate_header += 1,
                error.UnexpectedExtension => unexpected_extension += 1,
                error.UnexpectedSubprotocol => unexpected_subprotocol += 1,
                else => {},
            }
            continue;
        };
        _ = result;
        verified_ok += 1;
    }

    // One short of the corpus length: the empty body is a seed on purpose
    // (same convention as `frame.zig`'s `close_seeds`).
    try testing.expectEqual(response_seeds.len - 1, nonempty);
    try testing.expectEqual(@as(usize, 9), parsed); // all but the two malformed-input seeds
    try testing.expectEqual(@as(usize, 2), verified_ok); // seeds 0, 1
    try testing.expectEqual(@as(usize, 1), unexpected_status);
    try testing.expectEqual(@as(usize, 1), missing_upgrade);
    try testing.expectEqual(@as(usize, 1), missing_connection);
    try testing.expectEqual(@as(usize, 1), accept_mismatch);
    try testing.expectEqual(@as(usize, 1), duplicate_header);
    try testing.expectEqual(@as(usize, 1), unexpected_extension);
    try testing.expectEqual(@as(usize, 1), unexpected_subprotocol);
}

test "respond: a handler answers the RFC 1.3 handshake with a 101 through http.Server" {
    const H = struct {
        fn handle(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
            const accept = try acceptHandshake(req.head, .{ .protocols = &.{"chat"} });
            try respond(rw, accept);
        }
    };
    const wire = "GET /chat HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\n" ++
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Protocol: chat, superchat\r\nSec-WebSocket-Version: 13\r\n\r\n\x88\x80";
    var in: std.Io.Reader = .fixed(wire);
    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var resp_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    const d = http.Server.serveStep(.{ .handler = H.handle, .server_name = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &body_buf,
        .response_body = &resp_buf,
        .chunk = &chunk_buf,
    }, 0);
    try std.testing.expectEqual(http.Server.ConnDisposition.close, d);
    try std.testing.expectEqualStrings("HTTP/1.1 101 Switching Protocols\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
        "Sec-WebSocket-Protocol: chat\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Upgrade: websocket\r\n\r\n", out.buffered());
    // The client's first frame (a close) is still there for the frame layer.
    try std.testing.expectEqualStrings("\x88\x80", in.buffered());
}

test "respondUpgraded: the handler speaks frames on the connection after the 101" {
    const conn = @import("conn.zig");
    const H = struct {
        var echoed: [16]u8 = undefined;
        var echoed_len: usize = 0;
        fn handle(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
            const up = try respondUpgraded(req, rw, try acceptHandshake(req.head, .{}));
            var msg_buf: [64]u8 = undefined;
            var c = try conn.Conn.init(.server, up.reader, up.writer, &msg_buf, .{});
            while (true) {
                const m = c.readMessage() catch |err| switch (err) {
                    error.Closed => return,
                    else => return err,
                };
                @memcpy(echoed[0..m.payload.len], m.payload);
                echoed_len = m.payload.len;
                try c.writeMessage(m.opcode, m.payload);
            }
        }
    };
    // RFC 6455 §5.7: a masked "Hello", then a masked close with no body.
    const wire = "GET /chat HTTP/1.1\r\nHost: server.example.com\r\nUpgrade: websocket\r\n" ++
        "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" ++
        "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58" ++ "\x88\x80\x00\x00\x00\x00";
    // Writable: frames are unmasked in place in the reader's buffer.
    var wire_buf = wire.*;
    var in: std.Io.Reader = .fixed(&wire_buf);
    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var body_buf: [64]u8 = undefined;
    var resp_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    http.Server.serveStream(.{ .handler = H.handle, .server_name = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &body_buf,
        .response_body = &resp_buf,
        .chunk = &chunk_buf,
    });
    try std.testing.expectEqualStrings("Hello", H.echoed[0..H.echoed_len]);
    // The 101, then the unmasked echo (§5.7) and the close answered.
    try std.testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\n\x81\x05Hello\x88\x00"));
}

test "respond: refused on a writer that cannot upgrade, with no header left behind" {
    var out_buf: [256]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var body_buf: [64]u8 = undefined;
    var chunk_buf: [64]u8 = undefined;
    var rw: http.Server.ResponseWriter = .init(&out, &body_buf, &chunk_buf, .{});
    const accept: ServerAccept = .{ .accept_key = computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ=="), .protocol = null };
    try std.testing.expectError(error.Unsupported, respond(&rw, accept));
    try std.testing.expectEqual(@as(usize, 0), rw.headers_len);
}

// ── audit: tests asked for by mutation survivors ──────────────────

test "acceptHandshake: Upgrade and Connection must CONTAIN the right token, not merely be present" {
    // §4.2.1 point 3: an |Upgrade| header field containing the value
    // "websocket"; point 4: a |Connection| header field that includes the
    // token "Upgrade". Present-but-wrong is as bad as absent.
    const no_ws = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    try testing.expectError(error.MissingUpgrade, acceptHandshake(try h1.RequestHead.parse(no_ws), .{}));
    const no_up = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";
    try testing.expectError(error.MissingConnection, acceptHandshake(try h1.RequestHead.parse(no_up), .{}));
}

test "acceptHandshake: default same-host policy needs a Host to compare" {
    // `ServerAcceptOptions.origins` doc: the Origin's authority is compared
    // against the request's own Host; with no Host there is nothing to be
    // "same" as — refused.
    const no_host = "GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: http://h\r\nSec-WebSocket-Version: 13\r\n";
    try testing.expectError(error.OriginNotAllowed, acceptHandshake(try h1.RequestHead.parse(no_host), .{}));
}

test "subprotocols match exactly on the server: a differently-cased offer negotiates nothing" {
    // RFC 6455 §4.2.2 /subprotocol/: the server picks one of the values the
    // client sent; §4.1: the client fails a response naming one "not present
    // in the client's handshake". Answering "Chat" to an offer of "chat"
    // would be exactly that, so a case-only match is no match.
    const req = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: chat, superchat\r\nSec-WebSocket-Version: 13\r\n";
    const head = try h1.RequestHead.parse(req);
    try testing.expectEqual(@as(?[]const u8, null), (try acceptHandshake(head, .{ .protocols = &.{"Chat"} })).protocol);
    try testing.expectEqualStrings("superchat", (try acceptHandshake(head, .{ .protocols = &.{ "Chat", "superchat" } })).protocol.?);
}

test "subprotocols match exactly on the client: a differently-cased answer fails the handshake" {
    // RFC 6455 §4.1: "If the response includes a |Sec-WebSocket-Protocol|
    // header field and this header field indicates the use of a subprotocol
    // that was not present in the client's handshake ... the client MUST
    // _Fail the WebSocket Connection_."
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const accept = computeAcceptKey(key);
    var buf: [256]u8 = undefined;
    const resp = try std.mem.print(&buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: Chat\r\n\r\n", .{&accept});
    try testing.expectError(error.UnexpectedSubprotocol, verifyResponse(try h1.ResponseHead.parse(resp), key, &.{"chat"}));
    const ok = try std.mem.print(&buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: chat\r\n\r\n", .{&accept});
    try testing.expectEqualStrings("chat", (try verifyResponse(try h1.ResponseHead.parse(ok), key, &.{"chat"})).protocol.?);
}

// ── permessage-deflate negotiation (RFC 7692) ─────────────────────────────

fn deflateRequest(comptime ext_lines: []const u8) []const u8 {
    return "GET /chat HTTP/1.1\r\n" ++
        "Host: server.example.com\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Version: 13\r\n" ++ ext_lines;
}

test "deflate handshake: server accepts a browser offer only when enabled, and says so in the response" {
    const head = try h1.RequestHead.parse(deflateRequest("Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"));
    const off = try acceptHandshake(head, .{});
    try testing.expectEqual(@as(?deflate.Params, null), off.deflate);
    const on = try acceptHandshake(head, .{ .permessage_deflate = true });
    try testing.expect(on.deflate != null);

    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    try writeResponse(&out, on);
    try testing.expectEqualStrings(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
            "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
            "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n\r\n",
        out.buffered(),
    );
    out.end = 0;
    try writeResponse(&out, off);
    try testing.expect(std.mem.find(u8, out.buffered(), "Extensions") == null);

    // Offers spread over two header lines; the first is declined.
    const two = try h1.RequestHead.parse(deflateRequest(
        "Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=9\r\n" ++
            "Sec-WebSocket-Extensions: permessage-deflate\r\n",
    ));
    try testing.expect((try acceptHandshake(two, .{ .permessage_deflate = true })).deflate != null);
    // No acceptable offer: the handshake still succeeds, without the extension.
    const none = try h1.RequestHead.parse(deflateRequest("Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=9\r\n"));
    try testing.expectEqual(@as(?deflate.Params, null), (try acceptHandshake(none, .{ .permessage_deflate = true })).deflate);
}

test "deflate handshake: client offer and response verification" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    var req_buf: [512]u8 = undefined;
    var req: std.Io.Writer = .fixed(&req_buf);
    try writeRequest(&req, .{ .host = "h", .key = key, .permessage_deflate = true });
    try testing.expect(std.mem.find(u8, req.buffered(), "\r\nSec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover; server_no_context_takeover\r\n") != null);

    // Our own server's acceptance.
    var resp_buf: [512]u8 = undefined;
    var resp: std.Io.Writer = .fixed(&resp_buf);
    try writeResponse(&resp, .{ .accept_key = computeAcceptKey(key), .protocol = null, .deflate = .{} });
    const head = try h1.ResponseHead.parse(resp.buffered());
    try testing.expect((try verifyResponseWith(head, key, .{ .permessage_deflate = true })).deflate != null);
    // The same response to a client that did not offer: refused, as before.
    try testing.expectError(error.UnexpectedExtension, verifyResponse(head, key, &.{}));

    // A server that declined: no header, no extension.
    resp.end = 0;
    try writeResponse(&resp, .{ .accept_key = computeAcceptKey(key), .protocol = null });
    const plain = try h1.ResponseHead.parse(resp.buffered());
    try testing.expectEqual(@as(?deflate.Params, null), (try verifyResponseWith(plain, key, .{ .permessage_deflate = true })).deflate);

    // A server that kept context takeover for itself: refused.
    const bad = try testing.allocator.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", .{computeAcceptKey(key)});
    defer testing.allocator.free(bad);
    try testing.expectError(error.UnexpectedExtension, verifyResponseWith(try h1.ResponseHead.parse(bad), key, .{ .permessage_deflate = true }));
}

test "acceptExtended: version 13 only, and no header twice" {
    const ok = try h1.RequestHead.parse("GET /chat HTTP/1.1\r\nHost: h\r\nSec-WebSocket-Version: 13\r\n");
    _ = try acceptExtended(ok, .{});
    const old = try h1.RequestHead.parse("GET /chat HTTP/1.1\r\nHost: h\r\nSec-WebSocket-Version: 8\r\n");
    try testing.expectError(error.UnsupportedVersion, acceptExtended(old, .{}));
    const twice = try h1.RequestHead.parse("GET /chat HTTP/1.1\r\nHost: h\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Version: 13\r\n");
    try testing.expectError(error.DuplicateHeader, acceptExtended(twice, .{}));
}

test "verifyExtended: any 2xx, and no subprotocol twice" {
    inline for (.{ "101 Switching Protocols", "199 X", "300 Multiple Choices" }) |status| {
        const head = try h1.ResponseHead.parse("HTTP/1.1 " ++ status ++ "\r\n\r\n");
        try testing.expectError(error.UnexpectedStatus, verifyExtended(head, .{}));
    }
    _ = try verifyExtended(try h1.ResponseHead.parse("HTTP/1.1 299 X\r\n\r\n"), .{});
    const twice = try h1.ResponseHead.parse("HTTP/1.1 200 OK\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Protocol: chat\r\n\r\n");
    try testing.expectError(error.DuplicateHeader, verifyExtended(twice, .{ .protocols = &.{"chat"} }));
}
