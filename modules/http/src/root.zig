// SPDX-License-Identifier: MIT

//! http — HTTP/1.1 + HTTP/2 client and server, pure Zig (client TLS via
//! `tlsclient`; server TLS is the caller's, see the ALPN seam below).
//!
//! Phase 1: `Client` — HTTP/1.1 over TCP and TLS, streaming bodies both
//! ways, chunked + Content-Length framing, RFC-conformant redirect
//! following. Phase 2 (this code): `Server` — request codec, response
//! writer and a thread-per-connection serving loop; Phase 2.1 hardened it
//! for **direct internet exposure** (peer address on requests, accept
//! hook + connection accounting, 431/414/413 size limits, stall +
//! whole-request + write timeouts — see `Server`); TLS termination is the
//! caller's (a reverse proxy, the web-server consumer's TLS layer, any Zig TLS server feeding
//! `serveByAlpn`); a native TLS server on our ianic/tls fork is planned
//! after the zig-libs maturity goal (SPEC Backlog). Phase 2.2 adds
//! negotiated gzip response compression (`Server.Options.compression`,
//! off by default; `std.compress.flate` streaming into the chunked
//! framing). Phase 3 adds HTTP/2: `hpack` (RFC 7541) + `h2` (RFC 9113
//! framing/state machine/flow control), and Phase 3.1 wires them into
//! the server as opt-in cleartext h2c via prior knowledge
//! (`Server.Options.enable_h2c`, RFC 9113 §3.3) — the same handler
//! serves both protocols. Phase 3.2 adds the client side and makes the
//! h2 stack bidirectional: `h2_client.Session` multiplexes requests
//! over one connection, and `Client.connectH2c` binds it to a TCP
//! stream (h2c prior knowledge). Phase 3.3 closes the loop with the
//! **TLS-adapter seam**: bring your own TLS (a reverse proxy, an
//! external Zig TLS library, a future std TLS server) and run the h2
//! stack over the established stream — `alpn_offer`/`protocolFromAlpn`
//! consume the ALPN result (RFC 7301; over TLS h2 is selected only via
//! ALPN, RFC 9113 §3.3), then `h2_server.serveStream` serves it and
//! `Client.connectH2Over` drives the client side; `Server.serveStream`
//! is the matching h1-over-provided-stream path.
//! Deliberately NOT built on `std.http` (API
//! churn is the reason this module exists); client TLS is `tlsclient`
//! (std's `std.crypto.tls.Client` plus the RFC 5280 chain checks std lacks).
//!
//! Layout: this file owns the shared vocabulary (methods, URL parsing,
//! redirect rules); `h1.zig` is the pure HTTP/1.1 wire codec (offline
//! testable, shared by both sides); `Client.zig` / `Server.zig` are the
//! transports.

const std = @import("std");
const netaddr = @import("netaddr");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "HTTP/1.1 client **and** server, hardened for direct exposure (slowloris caps, gzip, multipart, Range, negotiation); also speaks HTTP/2 (h2c/h2 client+server). Not `std.http`.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .both, // Client + Server submodules
    // One thread owns a Client (and its responses) or drives a Server;
    // the Server runs its own connection threads internally — handlers
    // must be thread-safe if they share state.
    .concurrency = .single_owner,
    .model_after = "lalinsky/dusty (1.1 client shape) + Go net/http (redirect semantics, Server shape, gzip handler); nghttp2 later for h2",
    // `datefmt` for the `Date` header's calendar: std has one, and it walks a
    // year at a time from 1970 (`Server.formatHttpDate`).
    .deps = .{ "netaddr", "datefmt", "tlsclient", "crc32", "b64ct", "proxyproto", "tlsserver", "deadline" }, // `tlsclient`: std's TLS client with RFC 5280 chain checks (ziglang/zig #35877); also uses std.Io.net, std.compress.flate; `crc32`: the gzip trailer; `deadline`: connect_timeout_ms / total_timeout_ms
};

/// Pure HTTP/1.1 wire framing (request/response head parse, chunked codec,
/// Content-Length reader) — shared by the client and the server.
pub const h1 = @import("h1.zig");

/// HPACK header compression for HTTP/2 (RFC 7541): `hpack.Encoder` /
/// `hpack.Decoder`. Pure codec, verified against the RFC Appendix C
/// vectors; the HTTP/2 framing layer (Phase 3) will build on it.
pub const hpack = @import("hpack.zig");

/// HTTP/2 framing + connection/stream state machine (RFC 9113): the §4/§6
/// frame codec, §5 stream lifecycle, §5.2 flow control and the
/// HEADERS+CONTINUATION assembler over `hpack` — see `h2.Connection`.
/// Pure wire layer; the server integrates it as opt-in cleartext h2c
/// (`Server.Options.enable_h2c`, prior knowledge per RFC 9113 §3.3).
pub const h2 = @import("h2.zig");

/// HTTP/2 client engine (Phase 3.2): `h2_client.Session` drives
/// `h2.Connection` in client role over any byte transport, multiplexing
/// requests (demux by stream id) with §5.2/§6.9 flow control and typed
/// GOAWAY/RST_STREAM handling. Two surfaces over one engine: buffered
/// (`request` + `awaitResponse`) and incremental (`openStream` +
/// `sendData`/`closeSend` on one side, `awaitHead`/`readBody`/`trailers`
/// on the other — both live at once on a stream, with receive-window
/// credit returned as the caller CONSUMES). `Client.connectH2c` binds it to a TCP
/// stream for cleartext h2c via prior knowledge (RFC 9113 §3.3);
/// `Client.connectH2Over` binds it to a caller-provided (e.g. TLS)
/// stream after ALPN selected `alpn_h2`.
pub const h2_client = @import("h2_client.zig");

/// HTTP/2 server integration: the h2c serve loop behind
/// `Server.Options.enable_h2c`, and `h2_server.serveStream` — the
/// BYO-TLS entry point that serves HTTP/2 on one already-established
/// (e.g. TLS) connection when ALPN selected `alpn_h2`.
pub const h2_server = @import("h2_server.zig");
/// Requests, responses and handlers of a multiplexed protocol without its
/// framing: the seam a protocol module (HTTP/3) serves through. Not for
/// applications.
pub const mux = @import("mux.zig");
/// Priorities of responses (RFC 9218): the value, and the order it gives.
pub const priority = @import("priority.zig");
/// The requests every protocol behind `mux` has to answer alike. In test
/// builds only.
pub const mux_scenarios = if (@import("builtin").is_test) @import("mux_scenarios.zig") else struct {};

/// HTTP/2 **upstream** connection pool (`h2_upstream.Pool`): keeps one
/// multiplexed h2 connection per backend origin and runs each proxied
/// request as a stream on it (reusing `h2_client.Session`). The back-side
/// h2 capability the reverse proxy's forward seam uses to forward to an
/// h2/h2c backend (`Backend.protocol`), the multiplexing counterpart of the
/// h1 `Client`'s idle connection pool.
pub const h2_upstream = @import("h2_upstream.zig");

/// A shared, bounded slab pool for client connection read/write buffers
/// (`bufpool.BufferPool`), wired to the h2 client via
/// `Client.Options.buffer_pool` so pooled h2 upstream connections reuse a
/// bounded set of slabs instead of allocating one per dial.
pub const bufpool = @import("bufpool.zig");

/// The HTTP/1.1 client (plus opt-in HTTP/2 h2c via `Client.connectH2c`).
/// See `Client.init` / `Client.request`.
pub const Client = @import("Client.zig");

/// The HTTP/1.1 server: `Server.Request`, `Server.ResponseWriter`, the
/// socket-free `Server.serveStream` codec loop, and the TCP serving loop.
pub const Server = @import("Server.zig");

/// Reverse-proxy handler (`proxy.ProxyHandler`): forwards a `Server`
/// request to a backend via `Client`, streaming both ways, with hop-by-hop
/// stripping, `X-Forwarded-*` / `Via` injection, and 502/503/504 mapping.
/// Backend selection is a seam so `upstream`/`router` compose from above.
pub const proxy = @import("proxy.zig");

/// Conditional requests (RFC 9110 §8.8/§13): ETag / Last-Modified validators
/// with `If-Match` / `If-None-Match` / `If-Modified-Since` /
/// `If-Unmodified-Since` → 304 Not Modified / 412 Precondition Failed.
pub const conditional = @import("conditional.zig");

/// Request-body helpers: the `Content-Type` media-type + parameter parser and
/// an `application/x-www-form-urlencoded` decoder. The `multipart/form-data`
/// parser lives in `multipart`.
pub const body = @import("body.zig");

/// Query-string parameters (`param`, `QueryIterator`) and strict path
/// percent-decoding (`decodePath`: refuses `%2F`, `%00` and malformed
/// escapes) over `Server.Request.query` / `.path`, into caller buffers.
pub const url = @import("url.zig");

/// `multipart/form-data` body parser (RFC 7578): iterate a form's parts —
/// field `name`, optional `filename`, `Content-Type`, and raw (binary-safe)
/// value — from a size-bounded in-memory body (`parse`), or streamed part by
/// part from a `*std.Io.Reader` for uploads too large to hold (`Reader`).
pub const multipart = @import("multipart.zig");

/// Request forms in one call (Go's `ParseForm` + `ParseMultipartForm`,
/// `FormValue` / `PostFormValue` / `FormFile`) into an arena, and the
/// client-side `application/x-www-form-urlencoded` encoder.
pub const form = @import("form.zig");

/// Go's `httptest.ResponseRecorder`, socket-free: `record` runs a handler
/// over canned request bytes through `Server.serveStream` and returns the
/// responses parsed (status, headers, decoded body, trailers, tunnel bytes).
pub const httptest = @import("httptest.zig");

/// Server-Sent Events (`text/event-stream`) encoder over a streaming
/// `ResponseWriter` — the push half of a live HTTP endpoint (SSE / MCP).
pub const sse = @import("sse.zig");

/// Range requests (RFC 7233): the `Range` request-header parser (R1) —
/// `bytes=` byte-range-set into validated `ByteRangeSpec`s (range/from/suffix).
pub const range = @import("range.zig");

/// Proactive content negotiation (RFC 9110 §12): the `Accept` media-range +
/// q-value parser (N1) — media-ranges with integer milli-unit weights.
pub const conneg = @import("conneg.zig");

/// Negotiated response compression for `Server` (`acceptsGzip`,
/// `contentTypeCompressible`, `requestContentEncoding`, the `Scratch` /
/// `DecodeScratch` compression/decompression buffers) — the pure,
/// offline-testable half; the wire-side integration lives in `Server.zig`.
/// Was missing from this list (A1 audit G9, 2026-09-04): every sibling
/// codec module above is reachable by name through `http.<name>`, this one
/// was reachable only by inference through `Server.Options.compression`.
pub const gzip = @import("gzip.zig");

/// Problem details for HTTP APIs (RFC 9457): the `application/problem+json`
/// error body — standard members + caller extensions, always valid UTF-8.
pub const problem = @import("problem.zig");

/// Content sniffing (WHATWG MIME Sniffing; Go's `DetectContentType`): the
/// media type of a body nobody named, from its first 512 bytes.
pub const sniff = @import("sniff.zig");
pub const detectContentType = sniff.detectContentType;

/// Go's `ServeContent` for an in-memory representation: preconditions,
/// If-Range, single and multipart ranges, Content-Type (given or sniffed),
/// Last-Modified, exact Content-Length, HEAD. Files: `staticfiles`.
pub const serveContent = @import("servecontent.zig").serveContent;
pub const ServeContentOptions = @import("servecontent.zig").Options;

/// Token-free CSRF protection from Fetch Metadata (`Sec-Fetch-Site`) and
/// `Origin` — Go 1.25's `http.CrossOriginProtection`.
pub const CrossOriginProtection = @import("crossorigin.zig").CrossOriginProtection;
pub const validateOrigin = @import("crossorigin.zig").validateOrigin;

/// `Host` allowlist against DNS rebinding (Django `ALLOWED_HOSTS`): a
/// refused request gets 421. Covers what `CrossOriginProtection` cannot see.
pub const HostGuard = @import("hostguard.zig").HostGuard;

const helpers = @import("helpers.zig");

/// HTTP Basic credentials out of an `Authorization` value (RFC 7617), as Go's
/// `Request.BasicAuth` — the server side is `Server.Request.basicAuth`.
pub const basicAuth = helpers.basicAuth;
/// The `Authorization: Basic …` value for a client request (Go's `SetBasicAuth`).
pub const basicAuthHeader = helpers.basicAuthHeader;
pub const BasicCredentials = helpers.BasicCredentials;
/// HTML text escaping as Go's `html.EscapeString` / `http.Redirect`
/// (`&` `<` `>` `"` `'` → `&amp;` `&lt;` `&gt;` `&#34;` `&#39;`); `staticfiles`
/// uses it for directory-listing names.
pub const writeHtmlEscaped = helpers.writeHtmlEscaped;

// ── request vocabulary ──────────────────────────────────────────────────────

/// The request methods of RFC 9110 §9.3 (+ PATCH, RFC 5789), plus `other`:
/// any other token (an extension method such as `PURGE` or `PROPFIND`, or a
/// standard name in another case — methods are case-sensitive, so `get` is
/// not GET). Go's `Request.Method` is the token itself; here the server
/// hands the token over as `Server.Request.method_token`, and the client
/// sends one given as `RequestOptions.method_token`.
pub const Method = enum {
    get,
    head,
    post,
    put,
    delete,
    patch,
    options,
    connect,
    trace,
    /// Safe and idempotent like GET, with content that says what is asked for
    /// (RFC 10008).
    query,
    other,

    /// The on-wire token, e.g. `.get` → "GET"; "" for `.other`, which has
    /// no fixed token (read `Server.Request.method_token` instead).
    pub fn token(m: Method) []const u8 {
        return switch (m) {
            .get => "GET",
            .head => "HEAD",
            .post => "POST",
            .put => "PUT",
            .delete => "DELETE",
            .patch => "PATCH",
            .options => "OPTIONS",
            .connect => "CONNECT",
            .trace => "TRACE",
            .query => "QUERY",
            .other => "",
        };
    }

    /// Whether the request asks for nothing but an answer (RFC 9110 §9.2.1,
    /// RFC 10008 for QUERY). Not known, so false, for `.other`.
    pub fn isSafe(m: Method) bool {
        return switch (m) {
            .get, .head, .options, .trace, .query => true,
            .post, .put, .delete, .patch, .connect, .other => false,
        };
    }

    /// Whether the same request twice has the effect of one (RFC 9110 §9.2.2,
    /// RFC 10008 for QUERY). Not known, so false, for `.other`.
    pub fn isIdempotent(m: Method) bool {
        return switch (m) {
            .get, .head, .put, .delete, .options, .trace, .query => true,
            .post, .patch, .connect, .other => false,
        };
    }

    /// Whether a client may send this request a second time when it does not
    /// know what became of the first: `isIdempotent`, or the caller says so with
    /// an `Idempotency-Key` or `X-Idempotency-Key` header, whatever its value
    /// (Go's `isReplayable` reads the same two).
    pub fn isRepeatable(m: Method, headers: []const Header) bool {
        if (m.isIdempotent()) return true;
        for (headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "idempotency-key") or
                std.ascii.eqlIgnoreCase(h.name, "x-idempotency-key")) return true;
        }
        return false;
    }

    /// The method a token names: an exact (case-sensitive) match of a
    /// standard name, `.other` for any other token. The caller checks
    /// that `tok` is a token (`h1.isToken`).
    pub fn fromToken(tok: []const u8) Method {
        inline for (@typeInfo(Method).@"enum".field_values) |v| {
            const m: Method = @fromBackingInt(@intCast(v));
            if (m != .other and std.mem.eql(u8, tok, comptime m.token())) return m;
        }
        return .other;
    }
};

pub const Header = struct { name: []const u8, value: []const u8 };

// ── URL parsing ─────────────────────────────────────────────────────────────

/// A parsed `http(s)` URL. All slices point into the parsed text.
pub const Url = struct {
    scheme: Scheme,
    /// Hostname or IP literal; IPv6 brackets already stripped.
    host: []const u8,
    /// Explicit port, or the scheme default.
    port: u16,
    /// Path component, always at least "/". Percent-encoding is passed
    /// through untouched.
    path: []const u8,
    /// Query without the leading '?', or "".
    query: []const u8,

    pub const Scheme = enum {
        http,
        https,

        pub fn defaultPort(s: Scheme) u16 {
            return switch (s) {
                .http => 80,
                .https => 443,
            };
        }
    };

    pub const ParseError = error{ UnsupportedScheme, BadUrl };

    /// Parse `http[s]://host[:port][/path][?query][#fragment]`. The fragment
    /// is discarded; userinfo (`user@host`) is rejected. So is any byte a
    /// URI cannot contain (RFC 3986 §2: whitespace, a control byte, a byte
    /// >= 0x80) — `BadUrl`. A URL is what a client writes into a request
    /// line, and one with a space or a CR/LF in it would be written as a
    /// second request; a caller that has such a string has unencoded input,
    /// not a URL.
    pub fn parse(text: []const u8) ParseError!Url {
        for (text) |c| if (c <= ' ' or c >= 0x7f) return error.BadUrl;
        var scheme: Scheme = undefined;
        var rest: []const u8 = undefined;
        if (std.ascii.startsWithIgnoreCase(text, "http://")) {
            scheme = .http;
            rest = text["http://".len..];
        } else if (std.ascii.startsWithIgnoreCase(text, "https://")) {
            scheme = .https;
            rest = text["https://".len..];
        } else return error.UnsupportedScheme;

        const authority_end = std.mem.findAny(u8, rest, "/?#") orelse rest.len;
        const authority = rest[0..authority_end];
        if (authority.len == 0) return error.BadUrl;
        if (std.mem.findScalar(u8, authority, '@') != null) return error.BadUrl; // userinfo unsupported

        var host: []const u8 = undefined;
        var port: ?u16 = null;
        if (authority[0] == '[') {
            const close = std.mem.findScalar(u8, authority, ']') orelse return error.BadUrl;
            host = authority[1..close];
            if (netaddr.parseIp6(host) == null) return error.BadUrl;
            if (close + 1 < authority.len) {
                if (authority[close + 1] != ':') return error.BadUrl;
                port = parsePort(authority[close + 2 ..]) orelse return error.BadUrl;
            }
        } else if (std.mem.findScalar(u8, authority, ':') != null) {
            const hp = netaddr.parseHostPort(authority) orelse return error.BadUrl;
            host = hp.host;
            port = hp.port;
        } else {
            host = authority;
        }
        if (host.len == 0) return error.BadUrl;

        var target = rest[authority_end..];
        if (std.mem.findScalar(u8, target, '#')) |i| target = target[0..i];
        var path: []const u8 = target;
        var query: []const u8 = "";
        if (std.mem.findScalar(u8, target, '?')) |i| {
            path = target[0..i];
            query = target[i + 1 ..];
        }
        if (path.len == 0) path = "/";

        return .{
            .scheme = scheme,
            .host = host,
            .port = port orelse scheme.defaultPort(),
            .path = path,
            .query = query,
        };
    }

    pub fn portIsDefault(u: Url) bool {
        return u.port == u.scheme.defaultPort();
    }

    /// True when `host` is an IPv6 literal (needs brackets on the wire).
    pub fn hostIsV6(u: Url) bool {
        return netaddr.parseIp6(u.host) != null;
    }

    /// Write the wire form of the authority for a Host header:
    /// `host` / `[v6]` plus `:port` when non-default.
    pub fn writeHostHeaderValue(u: Url, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (u.hostIsV6()) {
            try w.print("[{s}]", .{u.host});
        } else {
            try w.writeAll(u.host);
        }
        if (!u.portIsDefault()) try w.print(":{d}", .{u.port});
    }
};

const parsePort = netaddr.parsePort;

// ── redirect rules (Go net/http semantics) ──────────────────────────────────

/// Which method a redirect should be retried with, or null when `status` is
/// not an auto-followed redirect. Mirrors Go's `redirectBehavior`: 301/302/303
/// rewrite everything except GET/HEAD to GET (dropping the body); 307/308
/// preserve method and body. So do 301 and 302 for QUERY (RFC 10008 §2.5).
pub fn redirectMethodFor(status: u16, method: Method) ?Method {
    return switch (status) {
        301, 302 => switch (method) {
            .get, .head, .query => method,
            else => .get,
        },
        303 => if (method == .head) .head else .get,
        307, 308 => method,
        else => null,
    };
}

pub const ResolveError = error{ BadRedirect, RedirectTooLong };

/// The URL a `Location` names, seen from the request URL: RFC 3986 §5.2.2,
/// strict. An empty reference is the base itself, and `http:x` is no
/// relative path. A URL of another scheme comes back as such; `Url.parse`
/// refuses it. The fragment is kept.
///
/// `out` has to hold the URL as it is before its dot segments go.
/// `error.BadRedirect` is not returned any more.
pub fn resolveLocation(base: Url, location: []const u8, out: []u8) ResolveError![]const u8 {
    var w: std.Io.Writer = .fixed(out);
    return resolve(base, location, &w) catch |err| switch (err) {
        error.WriteFailed, error.TooLong => error.RedirectTooLong,
    };
}

fn resolve(base: Url, location: []const u8, w: *std.Io.Writer) error{ WriteFailed, TooLong }![]const u8 {
    const scheme_len = schemeLen(location);
    var rest = location[scheme_len..];
    const own_authority = std.mem.startsWith(u8, rest, "//");
    if (scheme_len != 0) {
        try w.writeAll(location[0..scheme_len]);
    } else try w.print("{t}:", .{base.scheme});
    if (own_authority) {
        const end = std.mem.findAnyPos(u8, rest, 2, "/?#") orelse rest.len;
        try w.writeAll(rest[0..end]);
        rest = rest[end..];
    } else if (scheme_len == 0) {
        try w.writeAll("//");
        try base.writeHostHeaderValue(w);
    }

    const path = rest[0 .. std.mem.findAny(u8, rest, "?#") orelse rest.len];
    const tail = rest[path.len..];
    const start = w.end;
    if (scheme_len != 0 or own_authority or std.mem.startsWith(u8, path, "/")) {
        try w.writeAll(path);
    } else if (path.len == 0) {
        try w.writeAll(base.path);
        if (base.query.len != 0 and !std.mem.startsWith(u8, tail, "?")) try w.print("?{s}", .{base.query});
        try w.writeAll(tail);
        return w.buffered();
    } else {
        const dir = if (std.mem.findScalarLast(u8, base.path, '/')) |i| base.path[0 .. i + 1] else "/";
        if (dir.len + path.len > max_merged_path) return error.TooLong;
        try w.writeAll(dir);
        try w.writeAll(path);
    }
    w.end = start + removeDotSegments(w.buffered()[start..]);
    try w.writeAll(tail);
    return w.buffered();
}

/// With its colon; 0 if `ref` is a relative reference.
fn schemeLen(ref: []const u8) usize {
    for (ref, 0..) |c, i| switch (c) {
        'a'...'z', 'A'...'Z' => {},
        '0'...'9', '+', '-', '.' => if (i == 0) return 0,
        ':' => return if (i == 0) 0 else i + 1,
        else => return 0,
    };
    return 0;
}

/// A relative path and the directory it is merged with may have this many octets.
pub const max_merged_path = 4096;

// ── ALPN (RFC 7301) — the bring-your-own-TLS seam ───────────────────────────
//
// This module ships no TLS server: TLS termination is the caller's (a
// reverse proxy in front of the h1/h2c `Server`, an external Zig TLS
// library, a future std TLS server). ALPN itself is negotiated inside the
// caller's TLS handshake (RFC 7301) — the vocabulary below is for *feeding*
// that handshake (`alpn_offer`) and *consuming* its result
// (`protocolFromAlpn`). Over TLS, HTTP/2 is selected exclusively via the
// ALPN id "h2" (RFC 9113 §3.3 — there is no request-based upgrade), so the
// intended deployment flow is:
//
//     terminate TLS with your library, offering `http.alpn_offer`
//     http.serveByAlpn(negotiated, in, out, peer, .{ .gpa = gpa,
//         .h1 = .{ .handler = h }, .h1_buffers = bufs, .h2 = .{ .handler = h } });
//
// which is `switch (protocolFromAlpn(negotiated))` over `h2_server.serveStream`
// (`.h2`) and `Server.serveStream` (`.http11`, and `.unknown` — h1 default),
//
// where `in`/`out` are the TLS connection's plaintext reader/writer. The
// client side mirrors it: offer `alpn_offer`, and when "h2" comes back call
// `Client.connectH2Over` on the TLS stream (RFC 7301 §3.2: an empty or
// absent ALPN result means the server chose nothing — HTTP/1.1 is the safe
// default, hence `.unknown` maps to the h1 path above).

/// ALPN protocol id selecting HTTP/2 over TLS (RFC 9113 §3.3).
pub const alpn_h2 = "h2";

/// ALPN protocol id selecting HTTP/1.1 (RFC 7301 §6 IANA registry).
pub const alpn_http11 = "http/1.1";

/// ALPN protocol id of HTTP/3 (RFC 9114 section 3.1). This module speaks no
/// HTTP/3: it is offered over QUIC only, so it is not in `alpn_offer` and
/// `protocolFromAlpn` answers `.unknown` for it.
pub const alpn_h3 = "h3";

/// The protocol list to offer in a TLS handshake, most-preferred first
/// (RFC 7301 §3.1): clients send it in the ClientHello, servers use it as
/// their preference order when picking against the client's list.
pub const alpn_offer = [_][]const u8{ alpn_h2, alpn_http11 };

/// Dispatch verdict for a negotiated ALPN protocol id — see `protocolFromAlpn`.
pub const AlpnProtocol = enum { http11, h2, unknown };

/// The two serving loops `serveByAlpn` chooses between, configured up front.
pub const AlpnServe = struct {
    /// HTTP/1.1: ALPN selected `http/1.1`, or nothing (RFC 7301 §3.2 default).
    h1: Server.StreamOptions,
    h1_buffers: Server.StreamBuffers,
    /// HTTP/2: ALPN selected `h2` (RFC 9113 §3.3).
    h2: h2_server.Options,
    /// The h2 session's allocator (stream table, HPACK state); h1 allocates nothing.
    gpa: std.mem.Allocator,
};

/// Serve one TLS-terminated connection on the protocol its handshake
/// negotiated — Go's `ServeTLS` choice (HTTP/2 when ALPN selected `h2`,
/// HTTP/1.1 otherwise) without a `switch` at every call site. `in`/`out` are
/// the TLS connection's plaintext reader/writer; `peer` reaches every request
/// on either protocol. Returns when the connection is done; closing the
/// transport stays the caller's.
///
/// Keep TLS 0-RTT off in the TLS layer you bring, or tell both loops when its
/// handshake is still open (`h1.early` and `h2.early`, which mark
/// `Request.early_data` request by request): this module cannot see how the
/// octets of `in` arrived.
pub fn serveByAlpn(
    negotiated: []const u8,
    in: *std.Io.Reader,
    out: *std.Io.Writer,
    peer: ?std.Io.net.IpAddress,
    s: AlpnServe,
) void {
    switch (protocolFromAlpn(negotiated)) {
        .h2 => {
            var opts = s.h2;
            opts.is_tls = true;
            h2_server.serveStream(s.gpa, in, out, peer, opts);
        },
        .http11, .unknown => {
            var opts = s.h1;
            opts.peer = peer;
            opts.is_tls = true;
            Server.serveStream(opts, in, out, s.h1_buffers);
        },
    }
}

/// Map the ALPN protocol id the caller's TLS layer negotiated to the module
/// entry point to use: `.h2` → `h2_server.serveStream` /
/// `Client.connectH2Over`, `.http11` → `Server.serveStream` / the h1
/// `Client`. `.unknown` (anything else, including "" when ALPN was not
/// used) should be treated as HTTP/1.1 per RFC 7301 §3.2 fallback custom.
/// Comparison is exact and case-sensitive — ALPN ids are opaque bytes.
pub fn protocolFromAlpn(selected: []const u8) AlpnProtocol {
    if (std.mem.eql(u8, selected, alpn_h2)) return .h2;
    if (std.mem.eql(u8, selected, alpn_http11)) return .http11;
    return .unknown;
}

/// RFC 3986 §5.2.4 remove_dot_segments, in place; returns the new length.
pub fn removeDotSegments(path: []u8) usize {
    var r: usize = 0;
    var w: usize = 0;
    while (r < path.len) {
        const rest = path[r..];
        if (std.mem.startsWith(u8, rest, "../")) {
            r += 3;
        } else if (std.mem.startsWith(u8, rest, "./")) {
            r += 2;
        } else if (std.mem.eql(u8, rest, ".")) {
            r += 1;
        } else if (std.mem.startsWith(u8, rest, "/./")) {
            r += 2; // keep the leading '/'
        } else if (std.mem.eql(u8, rest, "/.")) {
            path[w] = '/';
            w += 1;
            break;
        } else if (std.mem.startsWith(u8, rest, "/../") or std.mem.eql(u8, rest, "/..")) {
            while (w > 0) {
                w -= 1;
                if (path[w] == '/') break;
            }
            if (std.mem.eql(u8, rest, "/..")) {
                path[w] = '/';
                w += 1;
                break;
            }
            r += 3;
        } else if (std.mem.eql(u8, rest, "..")) {
            r += 2;
        } else {
            const start = r;
            var e = if (path[r] == '/') r + 1 else r;
            while (e < path.len and path[e] != '/') e += 1;
            std.mem.copyForwards(u8, path[w..], path[start..e]);
            w += e - start;
            r = e;
        }
    }
    return w;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    _ = h1;
    _ = hpack;
    _ = h2;
    _ = h2_client;
    _ = h2_server;
    _ = mux;
    _ = h2_upstream;
    _ = bufpool;
    _ = Client;
    _ = Server;
    _ = proxy;
    _ = conditional;
    _ = body;
    _ = url;
    _ = multipart;
    _ = form;
    _ = httptest;
    _ = sse;
    _ = range;
    _ = conneg;
    _ = problem;
    _ = helpers;
    _ = sniff;
    _ = @import("crossorigin.zig");
    _ = @import("hostguard.zig");
    _ = @import("servecontent.zig");
    _ = @import("rebody.zig");
    _ = @import("held.zig");
    _ = @import("zeroize.zig");
    _ = curl_interop;
    _ = gzip_interop;
    _ = h11_interop;
    _ = go_oracle;
    _ = h1_parsers;
    _ = conneg_oracle;
    _ = problem_oracle;
    _ = sse_oracle;
    _ = @import("audit_test.zig");
    _ = @import("client_mut_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("wipespy_test.zig");
    _ = @import("mutation_b_test.zig");
    _ = @import("interceptor_test.zig");
    _ = @import("roundtrip_test.zig");
    _ = @import("body_timeout_test.zig");
    _ = @import("route_body_test.zig");
    _ = @import("wipe_buffers_test.zig");
    _ = @import("widen_test.zig");
    _ = @import("h2_corpus_test.zig");
    _ = @import("mux_test.zig");
    _ = @import("own_answers_test.zig");
    _ = @import("tls_listener.zig");
    _ = @import("tls_threads_test.zig");
    _ = @import("upgrade_tls_test.zig");
    _ = @import("h2_send_test.zig");
    _ = @import("h2_server_clock_test.zig");
    _ = @import("flush_live_test.zig");
    _ = @import("h2_turns_test.zig");
    _ = @import("h2_dialed_test.zig");
    _ = @import("h2_slow_peer_test.zig");
    _ = @import("early_answer_test.zig");
    _ = @import("early_data_test.zig");
    _ = @import("loss_test.zig");
    _ = @import("credit_test.zig");
    _ = @import("priority.zig");
    _ = @import("priority_test.zig");
    _ = @import("h2_gate_test.zig");
    _ = @import("left_tunnel_test.zig");
    _ = @import("h2_detached_test.zig");
    _ = @import("addresses_test.zig");
    _ = @import("anchors_test.zig");
    _ = @import("h1_once_test.zig");
    _ = @import("cut_read_test.zig");
    _ = @import("shared_upload_test.zig");
    _ = @import("refusals_test.zig");
}

/// LIVE third-party interop (response trailers vs real curl/nghttp2) — tests
/// only, nothing importable, so it is not part of the public surface.
const curl_interop = @import("curl_interop.zig");

/// LIVE third-party gzip decoders (curl/zlib, gzip(1), CPython) on this
/// module's compressed responses — tests only, not part of the public surface.
const gzip_interop = @import("gzip_interop.zig");

/// OFFLINE differential anchor for `conneg` (Werkzeug + python-mimeparse
/// answers, frozen) — tests only, not part of the public surface.
const conneg_oracle = @import("conneg_oracle.zig");

/// OFFLINE anchor for `problem` + `reasonPhrase` (CPython's verdicts, frozen by
/// `tools/oracles.zig`) — tests only.
const problem_oracle = @import("problem_oracle.zig");

/// OFFLINE anchor for `sse` (sseclient-py + httpx-sse verdicts, frozen by
/// `tools/oracles.zig`) — tests only.
const sse_oracle = @import("sse_oracle.zig");

/// OFFLINE third-party interop (wire-framing edge cases vs h11, captured
/// once and frozen) — tests only, nothing importable, so it is not part of
/// the public surface.
const h11_interop = @import("h11_interop.zig");

/// OFFLINE differential anchor against Go's standard library (verdicts
/// captured by `tools/go_oracle`) — tests only, not public surface.
const go_oracle = @import("go_oracle.zig");

/// OFFLINE differential anchor against hyper and llhttp on the h1 wires (verdicts
/// frozen by `tools/h1parsers.zig`) — tests only, not public surface.
const h1_parsers = @import("h1_parsers.zig");

test "protocolFromAlpn: exact ALPN ids dispatch, anything else is unknown" {
    try testing.expectEqual(AlpnProtocol.h2, protocolFromAlpn("h2"));
    try testing.expectEqual(AlpnProtocol.http11, protocolFromAlpn("http/1.1"));
    // Not negotiated / ALPN absent → the caller falls back to HTTP/1.1.
    try testing.expectEqual(AlpnProtocol.unknown, protocolFromAlpn(""));
    // Unsupported protocols we never offer.
    try testing.expectEqual(AlpnProtocol.unknown, protocolFromAlpn("h3"));
    try testing.expectEqual(AlpnProtocol.unknown, protocolFromAlpn("http/1.0"));
    // ALPN ids are opaque bytes — no case folding, no prefix matching.
    try testing.expectEqual(AlpnProtocol.unknown, protocolFromAlpn("H2"));
    try testing.expectEqual(AlpnProtocol.unknown, protocolFromAlpn("h2c"));
}

test "alpn_offer: h2 preferred, http/1.1 fallback, nothing else" {
    try testing.expectEqual(@as(usize, 2), alpn_offer.len);
    try testing.expectEqualStrings(alpn_h2, alpn_offer[0]);
    try testing.expectEqualStrings(alpn_http11, alpn_offer[1]);
    // Every offered id round-trips through the dispatcher.
    try testing.expectEqual(AlpnProtocol.h2, protocolFromAlpn(alpn_offer[0]));
    try testing.expectEqual(AlpnProtocol.http11, protocolFromAlpn(alpn_offer[1]));
}

fn alpnTestHandler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = req;
    try rw.writeAll("ok");
}

test "serveByAlpn: h2 gets the HTTP/2 loop, http/1.1 and no ALPN get HTTP/1.1" {
    const peer: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 4433 } };
    var head: [1024]u8 = undefined;
    var req_body: [64]u8 = undefined;
    var resp_body: [256]u8 = undefined;
    var chunk: [64]u8 = undefined;
    const serve: AlpnServe = .{
        .gpa = testing.allocator,
        .h1 = .{ .handler = alpnTestHandler, .server_name = null },
        .h1_buffers = .{ .head = &head, .request_body = &req_body, .response_body = &resp_body, .chunk = &chunk },
        .h2 = .{ .handler = alpnTestHandler },
    };
    for ([_][]const u8{ "http/1.1", "", "h3" }) |negotiated| {
        var in: std.Io.Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        var out_buf: [512]u8 = undefined;
        var out: std.Io.Writer = .fixed(&out_buf);
        serveByAlpn(negotiated, &in, &out, peer, serve);
        try testing.expect(std.mem.startsWith(u8, out.buffered(), "HTTP/1.1 200 "));
        try testing.expect(std.mem.endsWith(u8, out.buffered(), "\r\n\r\nok"));
    }
    // h2: the client preface + an empty SETTINGS; the server's first frame is
    // its own SETTINGS (RFC 9113 §3.4), which an h1 loop would never send.
    var in: std.Io.Reader = .fixed("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00");
    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    serveByAlpn("h2", &in, &out, peer, serve);
    const wire = out.buffered();
    try testing.expect(wire.len >= 9);
    try testing.expectEqual(@as(u8, 0x04), wire[3]); // frame type SETTINGS
    try testing.expectEqual(@as(u8, 0x00), wire[4]); // not an ACK
}

const IsTlsProbe = struct {
    var seen: ?bool = null;
    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        seen = req.is_tls;
        try rw.writeAll("ok");
    }
};

test "mutation 2026-11-28: serveByAlpn marks every request it serves as TLS, on h1 and on h2" {
    var head: [1024]u8 = undefined;
    var req_body: [64]u8 = undefined;
    var resp_body: [256]u8 = undefined;
    var chunk: [64]u8 = undefined;
    const serve: AlpnServe = .{
        .gpa = testing.allocator,
        .h1 = .{ .handler = IsTlsProbe.handler, .server_name = null },
        .h1_buffers = .{ .head = &head, .request_body = &req_body, .response_body = &resp_body, .chunk = &chunk },
        .h2 = .{ .handler = IsTlsProbe.handler },
    };
    IsTlsProbe.seen = null;
    var in: std.Io.Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    var out_buf: [512]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    serveByAlpn("http/1.1", &in, &out, null, serve);
    try testing.expectEqual(@as(?bool, true), IsTlsProbe.seen);

    // h2: a client connection's preface and one GET.
    IsTlsProbe.seen = null;
    var peer: h2.Connection = .init(testing.allocator, .client, .{});
    defer peer.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try peer.sendPreface(&wire);
    _ = try peer.startStream(&wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "t" },
        .{ .name = ":path", .value = "/" },
    }, true);
    var in2: std.Io.Reader = .fixed(wire.items);
    var out2_buf: [2048]u8 = undefined;
    var out2: std.Io.Writer = .fixed(&out2_buf);
    serveByAlpn("h2", &in2, &out2, null, serve);
    try testing.expectEqual(@as(?bool, true), IsTlsProbe.seen);
}

test "Url.parse: happy paths" {
    const a = try Url.parse("http://example.com/x/y?q=1#frag");
    try testing.expectEqual(Url.Scheme.http, a.scheme);
    try testing.expectEqualStrings("example.com", a.host);
    try testing.expectEqual(@as(u16, 80), a.port);
    try testing.expectEqualStrings("/x/y", a.path);
    try testing.expectEqualStrings("q=1", a.query);

    const b = try Url.parse("HTTPS://Example.com:8443");
    try testing.expectEqual(Url.Scheme.https, b.scheme);
    try testing.expectEqual(@as(u16, 8443), b.port);
    try testing.expectEqualStrings("/", b.path);
    try testing.expectEqualStrings("", b.query);

    const c = try Url.parse("https://example.com?x=1"); // query, no path
    try testing.expectEqualStrings("/", c.path);
    try testing.expectEqualStrings("x=1", c.query);

    const v6 = try Url.parse("http://[2001:db8::1]:8080/api");
    try testing.expectEqualStrings("2001:db8::1", v6.host);
    try testing.expectEqual(@as(u16, 8080), v6.port);
    try testing.expect(v6.hostIsV6());

    const v6np = try Url.parse("https://[::1]/");
    try testing.expectEqual(@as(u16, 443), v6np.port);

    const v4 = try Url.parse("http://127.0.0.1:9070/v1/data");
    try testing.expectEqualStrings("127.0.0.1", v4.host);
    try testing.expect(!v4.hostIsV6());
}

test "Url.parse: rejects malformed input" {
    try testing.expectError(error.UnsupportedScheme, Url.parse("ftp://x/"));
    try testing.expectError(error.UnsupportedScheme, Url.parse("example.com/x"));
    try testing.expectError(error.BadUrl, Url.parse("http:///x"));
    try testing.expectError(error.BadUrl, Url.parse("http://user@host/"));
    try testing.expectError(error.BadUrl, Url.parse("http://host:99999/"));
    try testing.expectError(error.BadUrl, Url.parse("http://host:/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[not-v6]/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]8080/"));
    try testing.expectError(error.BadUrl, Url.parse("http://2001:db8::1/")); // v6 needs brackets
}

// audit netaddr F8, closed 2026-09-12: a leading zero on the port used to
// parse (as decimal, e.g. "0080" -> 80) on both authority forms. Now
// rejected on both, so the bracketed and non-bracketed paths agree.
test "Url.parse: a leading zero on the port is rejected on both authority forms" {
    try testing.expectError(error.BadUrl, Url.parse("http://host:0080/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]:0080/"));
    // exactly one leading zero, on both forms (`netaddr.parsePort` is shared)
    try testing.expectError(error.BadUrl, Url.parse("http://host:08/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]:08/"));
    // A bare "0" is not a *leading* zero -- still valid on both forms.
    const a = try Url.parse("http://host:0/");
    try testing.expectEqual(@as(u16, 0), a.port);
    const b = try Url.parse("http://[::1]:0/");
    try testing.expectEqual(@as(u16, 0), b.port);
}

test "Url.parse: whitespace, control bytes and non-ASCII are not URL bytes (RFC 3986 §2)" {
    // Each of these would be written into a request line verbatim; the
    // first two would end that line and start another.
    try testing.expectError(error.BadUrl, Url.parse("http://h/a\r\nX: y\r\n\r\nGET /admin HTTP/1.1"));
    try testing.expectError(error.BadUrl, Url.parse("http://h/a\nb"));
    try testing.expectError(error.BadUrl, Url.parse("http://h/a HTTP/1.1"));
    try testing.expectError(error.BadUrl, Url.parse("http://h/a?q=x y"));
    try testing.expectError(error.BadUrl, Url.parse("http://h/a\x00b"));
    try testing.expectError(error.BadUrl, Url.parse("http://h\r\nX: y/"));
    try testing.expectError(error.BadUrl, Url.parse("http://h/caf\xc3\xa9"));
    try testing.expectError(error.BadUrl, Url.parse("http://h/a\x7f"));
    // Percent-encoded, the same characters are fine — and untouched.
    const u = try Url.parse("http://h/a%20b?q=x%0d%0ay");
    try testing.expectEqualStrings("/a%20b", u.path);
    try testing.expectEqualStrings("q=x%0d%0ay", u.query);
}

test "Url host header form" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try (try Url.parse("https://example.com/")).writeHostHeaderValue(&w);
    try testing.expectEqualStrings("example.com", w.buffered());

    w = .fixed(&buf);
    try (try Url.parse("http://example.com:8080/")).writeHostHeaderValue(&w);
    try testing.expectEqualStrings("example.com:8080", w.buffered());

    w = .fixed(&buf);
    try (try Url.parse("http://[::1]:81/")).writeHostHeaderValue(&w);
    try testing.expectEqualStrings("[::1]:81", w.buffered());

    w = .fixed(&buf);
    try (try Url.parse("http://[::1]/")).writeHostHeaderValue(&w);
    try testing.expectEqualStrings("[::1]", w.buffered());
}

test "redirectMethodFor mirrors Go" {
    try testing.expectEqual(@as(?Method, .get), redirectMethodFor(301, .post));
    try testing.expectEqual(@as(?Method, .get), redirectMethodFor(302, .put));
    try testing.expectEqual(@as(?Method, .get), redirectMethodFor(303, .post));
    try testing.expectEqual(@as(?Method, .get), redirectMethodFor(301, .get));
    try testing.expectEqual(@as(?Method, .head), redirectMethodFor(302, .head));
    try testing.expectEqual(@as(?Method, .post), redirectMethodFor(307, .post));
    try testing.expectEqual(@as(?Method, .delete), redirectMethodFor(308, .delete));
    try testing.expectEqual(@as(?Method, null), redirectMethodFor(200, .get));
    try testing.expectEqual(@as(?Method, null), redirectMethodFor(304, .get));
    try testing.expectEqual(@as(?Method, null), redirectMethodFor(300, .get));
    try testing.expectEqual(@as(?Method, null), redirectMethodFor(404, .get));
}

fn expectResolved(base_url: []const u8, location: []const u8, expected: []const u8) !void {
    const base = try Url.parse(base_url);
    var buf: [512]u8 = undefined;
    try testing.expectEqualStrings(expected, try resolveLocation(base, location, &buf));
}

test "resolveLocation" {
    // Absolute (scheme change allowed, e.g. http→https).
    try expectResolved("http://a.example/x", "https://b.example/y", "https://b.example/y");
    // Scheme-relative.
    try expectResolved("https://a.example/x", "//b.example/z?k=1", "https://b.example/z?k=1");
    // Absolute path keeps host and non-default port.
    try expectResolved("http://a.example:8080/x/y", "/new", "http://a.example:8080/new");
    // Relative path merges with the base directory.
    try expectResolved("http://a.example/dir/page", "other", "http://a.example/dir/other");
    try expectResolved("http://a.example/dir/page", "sub/other", "http://a.example/dir/sub/other");
    // Dot segments per RFC 3986.
    try expectResolved("http://a.example/a/b/c", "./../g", "http://a.example/a/g");
    try expectResolved("http://a.example/a/b/c", "../../../g", "http://a.example/g");
    // Query carried through on relative locations.
    try expectResolved("http://a.example/p/q", "r?s=1", "http://a.example/p/r?s=1");
    // IPv6 host round-trips with brackets.
    try expectResolved("http://[2001:db8::1]:81/x/y", "/z", "http://[2001:db8::1]:81/z");

    // Errors.
    const base = try Url.parse("http://a.example/");
    var tiny: [8]u8 = undefined;
    try testing.expectError(error.RedirectTooLong, resolveLocation(base, "http://very-long-host.example/path", &tiny));
}

test "resolveLocation: the examples of RFC 3986 section 5.4" {
    const Case = struct { []const u8, []const u8 };
    for ([_]Case{
        // 5.4.1, normal.
        .{ "g:h", "g:h" },
        .{ "g", "http://a/b/c/g" },
        .{ "./g", "http://a/b/c/g" },
        .{ "g/", "http://a/b/c/g/" },
        .{ "/g", "http://a/g" },
        .{ "//g", "http://g" },
        .{ "?y", "http://a/b/c/d;p?y" },
        .{ "g?y", "http://a/b/c/g?y" },
        .{ "#s", "http://a/b/c/d;p?q#s" },
        .{ "g#s", "http://a/b/c/g#s" },
        .{ "g?y#s", "http://a/b/c/g?y#s" },
        .{ ";x", "http://a/b/c/;x" },
        .{ "g;x", "http://a/b/c/g;x" },
        .{ "g;x?y#s", "http://a/b/c/g;x?y#s" },
        .{ "", "http://a/b/c/d;p?q" },
        .{ ".", "http://a/b/c/" },
        .{ "./", "http://a/b/c/" },
        .{ "..", "http://a/b/" },
        .{ "../", "http://a/b/" },
        .{ "../g", "http://a/b/g" },
        .{ "../..", "http://a/" },
        .{ "../../", "http://a/" },
        .{ "../../g", "http://a/g" },
        // 5.4.2, abnormal.
        .{ "../../../g", "http://a/g" },
        .{ "../../../../g", "http://a/g" },
        .{ "/./g", "http://a/g" },
        .{ "/../g", "http://a/g" },
        .{ "g.", "http://a/b/c/g." },
        .{ ".g", "http://a/b/c/.g" },
        .{ "g..", "http://a/b/c/g.." },
        .{ "..g", "http://a/b/c/..g" },
        .{ "./../g", "http://a/b/g" },
        .{ "./g/.", "http://a/b/c/g/" },
        .{ "g/./h", "http://a/b/c/g/h" },
        .{ "g/../h", "http://a/b/c/h" },
        .{ "g;x=1/./y", "http://a/b/c/g;x=1/y" },
        .{ "g;x=1/../y", "http://a/b/c/y" },
        .{ "g?y/./x", "http://a/b/c/g?y/./x" },
        .{ "g?y/../x", "http://a/b/c/g?y/../x" },
        .{ "g#s/./x", "http://a/b/c/g#s/./x" },
        .{ "g#s/../x", "http://a/b/c/g#s/../x" },
        .{ "http:g", "http:g" }, // the strict reading; `Url.parse` refuses it
    }) |c| expectResolved("http://a/b/c/d;p?q", c[0], c[1]) catch |err| {
        std.debug.print("reference: {s}\n", .{c[0]});
        return err;
    };
}

test "resolveLocation: dot segments wherever the path is from, and what looks like a scheme" {
    for ([_][3][]const u8{
        .{ "https://a/x", "http://b/y/../z?a/../b#c/../d", "http://b/z?a/../b#c/../d" },
        .{ "https://a/x", "HTTP://b/./y", "HTTP://b/y" },
        .{ "https://a/x", "//b:8443/y/../z", "https://b:8443/z" },
        .{ "https://a/x", "//b?q", "https://b?q" },
        .{ "https://a/x", "ftp://b/../y", "ftp://b/y" },
        .{ "https://a/x", "./b:c", "https://a/b:c" },
        .{ "https://a/x/", "8080:b", "https://a/x/8080:b" }, // a scheme begins with a letter
        .{ "https://a/x/", "b?c:d", "https://a/x/b?c:d" },
        .{ "https://a", "b", "https://a/b" },
        .{ "https://a", "?b", "https://a/?b" },
        .{ "https://a:8443/x?q", "?", "https://a:8443/x?" },
        .{ "https://a/x?q", "", "https://a/x?q" },
    }) |c| try expectResolved(c[0], c[1], c[2]);
}

test "removeDotSegments" {
    const cases = [_]struct { in: []const u8, out: []const u8 }{
        .{ .in = "/a/b/c/./../../g", .out = "/a/g" },
        .{ .in = "/../x", .out = "/x" },
        .{ .in = "/a/../../", .out = "/" },
        .{ .in = "/a/b/..", .out = "/a/" },
        .{ .in = "/a/b/.", .out = "/a/b/" },
        .{ .in = "/a/./b", .out = "/a/b" },
        .{ .in = "/", .out = "/" },
        .{ .in = "/..", .out = "/" },
        .{ .in = "mid/content=5/../6", .out = "mid/6" },
    };
    for (cases) |case| {
        var buf: [64]u8 = undefined;
        @memcpy(buf[0..case.in.len], case.in);
        try testing.expectEqualStrings(case.out, buf[0..removeDotSegments(buf[0..case.in.len])]);
    }
}

test "gzip is reexported at the module root, like every other codec here (G9)" {
    // Before this fix `root.zig` listed h1/hpack/h2/h2_client/h2_server/
    // h2_upstream/bufpool/Client/Server/proxy/conditional/body/multipart/
    // sse/range/conneg but not gzip, so a consumer had no name to reach
    // `acceptsGzip`/`contentTypeCompressible`/etc through `@import("http")`
    // with -- only inference via `Server.Options.compression` (A1 audit G9,
    // 2026-09-04). This resolves iff the `pub const gzip` line exists.
    try testing.expect(!gzip.acceptsGzip(null));
}

// ── whole-module mutation run, wave 2 (REST): URL ports and redirect limits ─

test "Url.parse: a bracketed authority takes ':port' only; ports are 1-5 digits up to 65535; an empty host is refused" {
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]x80/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]:/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]:123456/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]:70000/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]:8a/"));
    try testing.expectError(error.BadUrl, Url.parse("http://[::1]:0080/"));
    try testing.expectError(error.BadUrl, Url.parse("http://:80/"));
    try testing.expectEqual(@as(u16, 65535), (try Url.parse("http://[::1]:65535/")).port);
    try testing.expectEqual(@as(u16, 9), (try Url.parse("http://[::1]:9/")).port);
    try testing.expectEqual(@as(u16, 8080), (try Url.parse("http://[::1]:8080/")).port);
}

test "resolveLocation: an absolute Location fits out exactly or is refused; a merged relative path is bounded at max_merged_path" {
    const base = try Url.parse("http://h/dir/page");
    var out9: [9]u8 = undefined;
    try testing.expectEqualStrings("http://a/", try resolveLocation(base, "http://a/", &out9));
    var out8: [8]u8 = undefined;
    try testing.expectError(error.RedirectTooLong, resolveLocation(base, "http://a/", &out8));
    const rbase = try Url.parse("http://h/");
    var big: [2 * max_merged_path]u8 = undefined;
    var loc: [max_merged_path + 8]u8 = undefined;
    @memset(&loc, 'a');
    const fits = try resolveLocation(rbase, loc[0 .. max_merged_path - 1], &big);
    try testing.expectEqual(@as(usize, "http://h/".len + max_merged_path - 1), fits.len);
    try testing.expectError(error.RedirectTooLong, resolveLocation(rbase, loc[0..max_merged_path], &big));
}

test "redirectMethodFor: a 303 leaves HEAD as it is (RFC 9110 §15.4.4)" {
    try std.testing.expectEqual(@as(?Method, .head), redirectMethodFor(303, .head));
}

test "resolveLocation: an empty reference gets no `?` from a base without a query; a leading colon is no scheme" {
    const base = try Url.parse("http://h/d/p");
    var out: [128]u8 = undefined;
    try std.testing.expectEqualStrings("http://h/d/p", try resolveLocation(base, "", &out));
    try std.testing.expectEqualStrings("http://h/d/:x", try resolveLocation(base, ":x", &out));
}
