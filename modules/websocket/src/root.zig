// SPDX-License-Identifier: MIT

//! websocket — RFC 6455 WebSocket protocol: the opening handshake (§1.3,
//! §4) and the frame layer (§5), transport-agnostic. This module does not
//! open sockets or speak TLS — it operates on byte buffers and
//! `std.Io.Writer`s the caller supplies, so it drops onto any transport
//! (raw TCP, `std.crypto.tls`, the `http` module's TLS-adapter seam) —
//! notably the P2 production HTTPS server's WSS endpoint and WebSocket
//! proxying.
//!
//! Layout: `handshake` is the HTTP-Upgrade opening handshake, built on
//! `http.h1.RequestHead`/`ResponseHead`; `frame` is the pure §5 wire codec
//! (`parseFrame`/`writeFrame`); `connection` is a small optional state
//! machine on top of `frame` that reassembles fragmented messages and
//! tracks the closing handshake; `deflate` is RFC 7692 permessage-deflate;
//! `conn` an optional read/write loop over a reader + writer. See SPEC.md for
//! the security rules (masking direction, size caps, UTF-8, RSV/opcode
//! validation, decompression bounds) and what's deliberately out of scope.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "RFC 6455 WebSocket — handshake + frame layer (masking, fragmentation, UTF-8 validation, size caps), transport-agnostic client + server; permessage-deflate (no context takeover by default, opt-in context takeover) and an optional read/write loop",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .both, // server (accept/parse-inbound-masked) + client (request/parse-inbound-unmasked)
    .concurrency = .reentrant, // no shared/global state; a `Connection` is single-owner if shared across calls
    .model_after = "RFC 6455 (The WebSocket Protocol) §1.3/§4 handshake, §5 framing; RFC 7692 permessage-deflate",
    .deps = .{"http"}, // also uses std.crypto.hash.Sha1, std.base64, std.unicode
};

/// Opening handshake (§1.3/§4): server-side `acceptHandshake` +
/// `writeResponse`, client-side `generateKey` + `writeRequest` +
/// `verifyResponse`, and the shared `computeAcceptKey`.
pub const handshake = @import("handshake.zig");

/// The §5 frame codec: `Opcode`, `Frame`, `parseFrame` (streaming,
/// `.need_more`-aware), `writeFrame`, masking (`applyMask`), and the
/// close-body codec (`encodeCloseBody`/`decodeCloseBody`).
pub const frame = @import("frame.zig");

/// The optional per-connection state machine: fragmentation reassembly,
/// aggregate message-size cap, and close-handshake tracking. See
/// `connection.Connection`.
pub const connection = @import("connection.zig");

/// RFC 7692 permessage-deflate (no context takeover by default, opt-in context
/// takeover with `Inflater` / `ContextCompressor`): the extension
/// offer/response grammar, `Compressor` for sending and the bounded
/// `inflate` that `Connection` uses once `enableDeflate` is called.
pub const deflate = @import("deflate.zig");

/// Optional read/write loop over a `std.Io.Reader` + `std.Io.Writer`:
/// `Conn.readMessage` answers pings and the peer's close itself,
/// `writeMessage` masks and compresses itself.
pub const conn = @import("conn.zig");

/// A WebSocket in an `http` handler and through an `http.Client`, the same over
/// HTTP/1.1, HTTP/2 and HTTP/3. See `accept` and `connect`.
pub const over_http = @import("over_http.zig");
pub const accept = over_http.accept;
pub const Accepted = over_http.Accepted;
pub const connect = over_http.connect;
pub const Connected = over_http.Connected;
pub const ConnectOptions = over_http.ConnectOptions;

// Dark-tests aggregator: a bare `pub const`/`@import` re-export does NOT
// pull a submodule's tests into the test binary — this reference does.
//
// Without it this module ran ZERO of its 52 tests, and had since it was
// written. Nothing could notice: a suite total counts the tests that run, so
// tests that never run are invisible in it. Found by a fuzz sweep, of all
// things — `--fuzz` reports "no fuzz tests found" where a plain run reports
// success, because a *missing* test is only loud when something demands it.
test {
    _ = handshake;
    _ = frame;
    _ = connection;
    _ = deflate;
    _ = conn;
    _ = over_http;
    _ = @import("over_http_test.zig");
    _ = @import("proxy_e2e.zig");
    _ = @import("interop_replay_test.zig");
    _ = @import("audit_test.zig");
    _ = @import("takeover_test.zig");
}
