// SPDX-License-Identifier: MIT

//! mailauth — what a receiver of mail asks next to DKIM: `spf` (RFC 7208), `dmarc` (RFC 9989),
//! `arc` (RFC 8617) and `authres`, the `Authentication-Results` field (RFC 8601).
//!
//! No DNS and no clock inside: the caller gives one `Lookup`, which serves the `dkim` module too,
//! and the time.

const std = @import("std");

pub const meta = .{
    .doc = "Checks of incoming mail next to DKIM: SPF (RFC 7208), DMARC (RFC 9989), ARC (RFC 8617) and the Authentication-Results field (RFC 8601), DNS and time from the caller.",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .both,
    .concurrency = .reentrant,
    .model_after = "mail-auth, go-msgauth, blitiri.com.ar/go/spf",
    .deps = .{ "dkim", "netaddr" },
};

const lookup = @import("lookup.zig");

pub const Lookup = lookup.Lookup;
pub const Records = lookup.Records;
pub const RecordType = lookup.RecordType;
pub const Answer = lookup.Answer;

pub const spf = @import("spf.zig");
pub const dmarc = @import("dmarc.zig");
pub const authres = @import("authres.zig");
pub const arc = @import("arc.zig");

test {
    _ = @import("names.zig");
    _ = @import("lookup.zig");
    _ = @import("spf_macro.zig");
    _ = @import("spf.zig");
    _ = @import("spf_suite_test.zig");
    _ = @import("address.zig");
    _ = @import("dmarc.zig");
    _ = @import("dmarc_test.zig");
    _ = @import("authres.zig");
    _ = @import("authres_test.zig");
    _ = @import("arc.zig");
    _ = @import("arc_test.zig");
    _ = @import("spf_test.zig");
    _ = @import("fuzz_test.zig");
}
