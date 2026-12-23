// SPDX-License-Identifier: MIT

//! matrix-json — the JSON layer every Matrix client needs under its crypto and
//! its API: canonical JSON, signed JSON, identifiers.
//!
//!   - `canonical.zig` — `parse` (exact numbers, duplicate keys refused,
//!     bounded depth) and `toOwnedSlice` / `write` (the canonical form).
//!   - `signing.zig` — `sign`, `addSignature`, `verify`, and the unpadded
//!     base64 of Matrix's binary values.
//!   - `ids.zig` — `UserId`, `RoomId`, `RoomAlias`, `EventId`, `ServerName`,
//!     `MxcUri`, `KeyId`.
//!   - `uri.zig` — `matrix:` URIs and `matrix.to` links: `parseUri`,
//!     `parseMatrixTo`, `writeUri`, `writeMatrixTo`.
//!
//! Values are `std.json.Value`, so a caller mixes this with `std.json` freely.

const std = @import("std");

pub const meta = .{
    .doc = "Matrix JSON layer: canonical JSON (exact integers, duplicate keys refused), signed JSON (sign, add, strict verify) and the identifier grammar (user, room, event, alias, server name, mxc, key IDs), and matrix: URIs / matrix.to links.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "ruma (ruma-common canonical_json, ruma-signatures, ruma-identifiers-validation); Matrix specification v1.19 appendices",
    // jsontext: string escaping and the depth prescan; ct25519: vodozemac's
    // strict Ed25519 verification; netaddr: the IPv6 literal of a server name.
    .deps = .{ "jsontext", "ct25519", "netaddr" },
};

pub const canonical = @import("canonical.zig");
pub const signing = @import("signing.zig");
pub const ids = @import("ids.zig");
pub const uri = @import("uri.zig");

pub const parse = canonical.parse;
pub const default_max_members = canonical.default_max_members;
pub const sign = signing.sign;
pub const verify = signing.verify;

pub const UserId = ids.UserId;
pub const RoomId = ids.RoomId;
pub const RoomAlias = ids.RoomAlias;
pub const EventId = ids.EventId;
pub const ServerName = ids.ServerName;
pub const MxcUri = ids.MxcUri;
pub const KeyId = ids.KeyId;

test {
    _ = canonical;
    _ = signing;
    _ = ids;
    _ = uri;
    _ = @import("ruma_test.zig");
    _ = @import("uri_test.zig");
    _ = @import("fuzz_test.zig");
}
