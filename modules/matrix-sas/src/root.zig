// SPDX-License-Identifier: MIT

//! matrix-sas — the calculations behind Matrix's interactive verification:
//! comparing emoji or numbers (`m.sas.v1`) and scanning a QR code
//! (`m.qr_code.*`, `m.reciprocate.v1`).
//!
//!   - `sas.zig` — `Ephemeral` → `Established`: the short string, the MACs of
//!     the keys being verified, the commitment.
//!   - `emoji.zig` — the 64 emoji.
//!   - `qr.zig` — the QR payload.
//!
//! The event flow around them (request, ready, start, accept, cancel, timeouts)
//! is the caller's.

const std = @import("std");

pub const meta = .{
    .doc = "Matrix device verification: the m.sas.v1 calculations (ephemeral X25519, commitment, emoji and decimal short strings, key MACs) and the verification QR code payload.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "vodozemac 0.12 (sas.rs), matrix-sdk-crypto (verification/sas/helpers.rs), matrix-sdk-qrcode; Matrix specification v1.19",
    // matrix-json: canonical JSON of the start event, unpadded base64;
    // entropy: the ephemeral key draw.
    .deps = .{ "matrix-json", "entropy" },
};

pub const sas = @import("sas.zig");
pub const qr = @import("qr.zig");
pub const emoji = @import("emoji.zig");

pub const Ephemeral = sas.Ephemeral;
pub const Established = sas.Established;
pub const ShortString = sas.ShortString;
pub const Flow = sas.Flow;
pub const Party = sas.Party;
pub const Key = sas.Key;
pub const commitment = sas.commitment;
pub const QrPayload = qr.Payload;

test {
    _ = sas;
    _ = qr;
    _ = @import("sas_test.zig");
    _ = @import("vodozemac_test.zig");
    _ = @import("fuzz_test.zig");

    _ = @import("stackprobe_test.zig");
}
