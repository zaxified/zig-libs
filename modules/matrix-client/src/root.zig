// SPDX-License-Identifier: MIT

//! matrix-client — the client-server API of Matrix, from the client's side:
//!
//!   - `api.zig` — requests as data.
//!   - `sync.zig` — the answer of `/sync` and `/messages`.
//!   - `rooms.zig` — what the client knows about its rooms.
//!   - `oauth.zig` — the OAuth 2.0 API: the server's metadata, registration, the URL for the browser
//!     and its answer.
//!   - `client.zig` — sends the requests over `http`, keeps the session.
//!
//! The first four do no I/O. Message encryption is not here.
//!
//! `Client` may be used from several tasks; `Rooms` by one at a time.

const std = @import("std");

pub const meta = .{
    .doc = "Matrix client-server API: requests, login (password, OAuth 2.0) and token renewal, /sync parsing, room state with display names; a driver over http.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    .concurrency = .threadsafe,
    .model_after = "matrix-rust-sdk (matrix-sdk, matrix-sdk-base); Matrix specification v1.19",
    // wipealloc: answers that hold tokens.
    .deps = .{ "http", "matrix-json", "oauthdevice", "wipealloc" },
};

pub const api = @import("api.zig");
pub const sync = @import("sync.zig");
pub const rooms = @import("rooms.zig");
pub const media = @import("media.zig");
pub const oauth = @import("oauth.zig");
pub const client = @import("client.zig");

pub const Client = client.Client;
pub const Session = client.Session;
pub const Refusal = client.Refusal;
pub const Rooms = rooms.Rooms;
pub const discover = client.discover;

test {
    _ = @import("client_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("snapshot_test.zig");
    _ = @import("sdk_base_test.zig");
    _ = @import("media_test.zig");
    _ = @import("oauth_test.zig");
    _ = @import("audit_test.zig");
    _ = @import("homeserver_interop.zig");
    _ = @import("oauth_interop.zig");
    _ = @import("panic_test.zig");
}
