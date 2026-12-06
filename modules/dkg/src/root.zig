// SPDX-License-Identifier: MIT

//! dkg — key maintenance for `threshold_ecdsa.cggmp24` keys: refreshing the shares and
//! aux info of a committee, and redistributing a key to a new committee, without ever
//! assembling the secret key.
//!
//! Dealer-free key GENERATION is not here: it is `threshold_ecdsa.cggmp24.keygen` plus
//! `threshold_ecdsa.cggmp24.aux_info` (byte-exact against the cggmp24 crate 0.7.0). This
//! module's earlier GJKR DKG and its `threshold_ecdsa` (GG18/GG20 layer) drivers were
//! removed on 2026-12-06.
//!
//! * `share_refresh` — threshold share refresh, byte-exact against the UPSTREAM WORK IN
//!   PROGRESS crate `cggmp24-key-refresh` 0.7.0-alpha.4 at a pinned commit (upstream:
//!   "Do not use it in production").
//! * `EcdsaRefresh` (`ecdsa_refresh.zig`) — OUR OWN COMPOSITION of `share_refresh` and
//!   `cggmp24.aux_info` with fresh primes, refusing reused moduli: new shares of the same
//!   key AND a new `AuxInfo`.
//! * `ReshareDealer` / `ReshareReceiver` (`reshare.zig`) — OUR OWN COMPOSITION:
//!   Desmedt–Jajodia redistribution with Feldman commitments (Wong–Wang–Wing), `(t, n)`
//!   → `(t', n')`, the shared key kept.
//! * `EcdsaReshare` (`ecdsa_reshare.zig`) — OUR OWN COMPOSITION in the shape of tss-lib's
//!   resharing: the dealers above, `cggmp24.aux_info` in the new committee and a
//!   confirmation round, ending in a `CoreKeyShare` + `AuxInfo` per new party.
//!
//! Every driver is caller-driven like the cggmp24 layer: one function per round, received
//! messages as slices indexed by party, a failed check returns the abort reason with the
//! blamed parties and is final. See `SPEC.md`.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Share refresh and resharing for `threshold_ecdsa.cggmp24` keys — the cggmp24 key-refresh crate (upstream WIP) composed with fresh aux info, and redistribution to a new committee.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure protocol logic verified in-process; no OS/network I/O
    .role = .util,
    .concurrency = .single_owner,
    .model_after = "LFDT-Lockness cggmp24-key-refresh 0.7.0-alpha.4 (threshold share refresh, upstream WIP) and cggmp24 0.7.0 aux_info_gen; resharing after Desmedt-Jajodia (1997) / Wong-Wang-Wing (2002), structured like bnb-chain/tss-lib resharing",
    .deps = .{"threshold_ecdsa"},
};

/// Threshold share refresh over `threshold_ecdsa.cggmp24` key shares, byte-exact against
/// the UPSTREAM WORK-IN-PROGRESS crate `cggmp24-key-refresh` 0.7.0-alpha.4 at a pinned
/// commit (`share_refresh.upstream_rev`). Upstream says not to use that crate in
/// production yet; see the file's doc and SPEC.md § "Share refresh".
pub const share_refresh = @import("share_refresh.zig");

/// Full proactive refresh (own composition): `share_refresh` + `cggmp24.aux_info` with
/// fresh primes + a refusal of reused moduli → new `CoreKeyShare` and `AuxInfo`.
pub const ecdsa_refresh = @import("ecdsa_refresh.zig");
pub const EcdsaRefresh = ecdsa_refresh.EcdsaRefresh;
pub const EcdsaRefreshStage = ecdsa_refresh.Stage;

/// Redistribution of a key to a new committee (own composition, Feldman VSS).
pub const reshare = @import("reshare.zig");
pub const ReshareParams = reshare.Params;
pub const ReshareDealer = reshare.ReshareDealer;
pub const ReshareReceiver = reshare.ReshareReceiver;

/// Resharing with fresh aux info in the new committee and a confirmation round (own
/// composition, tss-lib's shape) → new `CoreKeyShare` and `AuxInfo` per new party.
pub const ecdsa_reshare = @import("ecdsa_reshare.zig");
pub const EcdsaReshare = ecdsa_reshare.EcdsaReshare;
pub const EcdsaReshareStage = ecdsa_reshare.Stage;

// ── dark-tests aggregator (CONVENTIONS §6.3) ─────────────────────────────

test {
    _ = share_refresh;
    _ = ecdsa_refresh;
    _ = reshare;
    _ = ecdsa_reshare;
    _ = @import("share_refresh_test.zig");
    _ = @import("ecdsa_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("fuzz_test.zig");
}
