// SPDX-License-Identifier: MIT

//! omemo — XMPP OMEMO 2 (XEP-0384 0.9.1, `urn:xmpp:omemo:2`, "twomemo"): end-to-end encryption for
//! XMPP clients, interoperable with python-omemo/twomemo. A profile on `x3dh`
//! (`Protocol(omemo_profile)`) and `doubleratchet` (`omemo_suite`).
//!
//! ## Layout
//!
//!   - `device.zig` — `Device`: Ed25519 identity key, signed prekey (current + old, rotation),
//!     one-time prekey pool (hide / delete), `Bundle` (public, with a byte codec) and `PeerBundle`
//!     (a bundle with one prekey chosen), a versioned codec.
//!   - `session.zig` — `Session`: `initActive` (from a bundle), `initPassive` (from an
//!     `OMEMOKeyExchange`), `encrypt` / `decrypt` of the per-device key material, key-exchange
//!     wrapping until the peer answered, a versioned codec; `omemo_suite`.
//!   - `payload.zig` — the content layer: random key, HKDF "OMEMO Payload", AES-256-CBC + 16-byte tag.
//!   - `wire.zig` — `OMEMOMessage`, `OMEMOAuthenticatedMessage`, `OMEMOKeyExchange` (strict canonical
//!     protobuf) and the MAC input.
//!
//! A conversation: Bob's `Device` makes a signed prekey and ≥ 25 one-time prekeys, publishes `bundle()`
//! (XML and the device list are the caller's). Alice fetches the bundle, `Bundle.pick`s a prekey,
//! `Session.initActive`, `payload.encrypt`s her SCE envelope and `encrypt`s `key ‖ tag` for each device
//! (`kex='true'` while `Encrypted.key_exchange`). Bob `Session.initPassive`s from the key exchange,
//! `payload.decrypt`s, answers with an empty OMEMO message. See SPEC for what is not provided.
//!
//! Provenance: XEP-0384 (XSF, permissive licence), the Signal X3DH and Double Ratchet specifications,
//! python-twomemo / python-omemo / python-x3dh / python-doubleratchet (MIT, studied as reference and
//! oracle); see NOTICE.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "OMEMO 2 — XMPP end-to-end encryption (XEP-0384, urn:xmpp:omemo:2), python-omemo/twomemo-compatible: devices with Ed25519 identity and prekey bundles, X3DH + Double Ratchet sessions, key exchange and payload layers, strict protobuf codecs. XML and device lists are the caller's.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util, // pure computation over caller-supplied keys/bytes — no owned socket/transport
    .concurrency = .reentrant, // no globals; every type here is a plain caller-owned value
    .model_after = "XEP-0384 0.9.1 (OMEMO Encryption, urn:xmpp:omemo:2); python-twomemo 2.1.0 / python-omemo 2.1.0 (MIT) as the behavioural reference and oracle; Signal X3DH and Double Ratchet specifications",
    // x3dh: the key agreement (omemo_profile); doubleratchet: the ratchet engine (omemo_suite);
    // aescbc: the payload layer's AES-256-CBC (the engine pulls it too); entropy: the fail-closed draws.
    .deps = .{ "x3dh", "doubleratchet", "aescbc", "ct25519", "entropy" },
};

pub const device = @import("device.zig");
pub const session = @import("session.zig");
pub const payload = @import("payload.zig");
pub const wire = @import("wire.zig");

pub const Device = device.Device;
pub const Bundle = device.Bundle;
pub const PeerBundle = device.PeerBundle;
pub const Session = session.Session;
pub const omemo_suite = session.omemo_suite;
pub const namespace = "urn:xmpp:omemo:2";

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────
test {
    _ = device;
    _ = session;
    _ = payload;
    _ = wire;
    _ = @import("omemo_test.zig");
    _ = @import("interop_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("audit_test.zig");
    _ = @import("stackprobe_test.zig");
}

test "meta.deps is exactly {x3dh, doubleratchet, aescbc, ct25519, entropy}" {
    try std.testing.expectEqual(@as(usize, 5), meta.deps.len);
}
