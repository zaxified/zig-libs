// SPDX-License-Identifier: MIT

//! pg — PostgreSQL client with libpq parity, in Zig and with no external
//! dependency. libpq is the behaviour reference; the wire format follows the
//! PostgreSQL frontend/backend protocol documentation. No libpq source is
//! translated or copied (see NOTICE).
//!
//! In development: only the message framing exists so far. See SPEC.md for
//! what is planned and what is deliberately not done.
//!
//! No secret is drawn yet. When SCRAM lands, its client nonce becomes a
//! secret and is drawn with `entropy` (CONVENTIONS.md §2.2).

const std = @import("std");

pub const meta = .{
    .doc = "PostgreSQL client with libpq parity (in development; so far the protocol message framing)",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    // One connection owns its parser, buffers and protocol state; nothing is
    // shared or global.
    .concurrency = .single_owner,
    .model_after = "libpq (PostgreSQL 19.0) as the behaviour reference; the PostgreSQL frontend/backend protocol documentation for the wire format",
    .deps = .{},
};

/// The libpq release this module mirrors. Every behaviour-level comparison
/// (the live oracle, the coverage and sync ledgers) is against this release.
pub const libpq_version = "19.0";
/// The upstream git tag of `libpq_version`.
pub const libpq_tag = "REL_19_0";
/// The upstream commit that tag points to.
pub const libpq_commit = "5c839a2a08b9b87a349be97371fac6c5a2873b10";

/// Message boundaries of the frontend/backend protocol.
pub const frame = @import("frame.zig");

test {
    _ = @import("frame.zig");
}

test "the pinned tag names the pinned version" {
    // REL_<major>_<minor>: a bump that changes one and not the other is caught here.
    var buf: [32]u8 = undefined;
    const want = try std.fmt.bufPrint(&buf, "REL_{s}", .{libpq_version});
    std.mem.replaceScalar(u8, want, '.', '_');
    try std.testing.expectEqualStrings(want, libpq_tag);
    try std.testing.expectEqual(@as(usize, 40), libpq_commit.len);
    for (libpq_commit) |c| try std.testing.expect(std.ascii.isHex(c) and !std.ascii.isUpper(c));
}
