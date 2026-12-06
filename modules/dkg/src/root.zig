// SPDX-License-Identifier: MIT

//! dkg — secure **Distributed Key Generation** for `threshold_ecdsa`,
//! removing the trusted-dealer assumption: `n` parties jointly generate an
//! ECDSA secret sharing with NO party ever holding the whole key and NO
//! dealer to trust.
//!
//! This is the **GJKR** construction (Gennaro-Jarecki-Krawczyk-Rabin,
//! "Secure Distributed Key Generation for Discrete-Log Based
//! Cryptosystems") over secp256k1 — the bias-resistant DKG that fixes the
//! rushing-adversary bias of naive Pedersen-DKG by committing (Pedersen)
//! and fixing the QUAL set BEFORE revealing Feldman commitments. See
//! `SPEC.md` for the full construction, the Fable-vs-mechanical split, and
//! the frost-dedup verdict (frost has NO DKG — trusted dealer only — so
//! this is genuinely new work, not an adaptation).
//!
//! **Scope: the secret-key DKG and resharing.** Output is per-party ECDSA
//! key material (`DkgShareOutput`) directly consumable by the existing
//! `threshold_ecdsa` signing via `assembleKeyShares`. Two ways to run it:
//!
//!   * `Participant` — one party as its own sans-I/O state machine (bytes in,
//!     bytes out), the shape a real deployment needs;
//!   * `Dkg.run` — all parties in lockstep inside one process, the test driver
//!     (the two produce byte-identical outputs for the same randomness).
//!
//! `ReshareDealer` / `ReshareReceiver` move a finished key to a new committee
//! (new `n'`, `t'`, or the same one for proactive refresh) keeping the public
//! key. `EcdsaKeygen` is the whole dealer-free `threshold_ecdsa` keygen: it
//! wraps `Participant` with the rounds that exchange and prove every party's
//! Paillier key and ring-Pedersen tuple (Πmod, Πprm, Πfac) and ends in a
//! `threshold_ecdsa.KeyShare`. Jointly generated aux parameters remain out of
//! scope (see the SPEC's "What is deliberately not done").
//!
//! **Status — COMPLETE.** The five irreducible GJKR functions in
//! `core.zig` (`verifyPedersenShare`, `verifyFeldmanShare`, `computeQual`,
//! `deriveGroupPublicKey`, `combineKeyShare`) are implemented and
//! `gate.fable_core_implemented` is `true`: the formerly-gated tests —
//! including the decisive end-to-end anchor (DKG shares →
//! `threshold_ecdsa.signWithShares` → std-ECDSA verify under `Q`) — run
//! for real. The `BrokenDkg` positive control keeps proving the harness
//! discriminates (it still catches the poisoned key).

const std = @import("std");
const burn = @import("burn.zig");

// Dead-stack burns of the secret entry points (`burn.zig`), each a little
// above the depth its body reached in `stackprobe_test.zig` (ReleaseFast,
// x86_64,; `verbose = true` prints the depths). The probe asserts
// that no secret survives, which a body outgrowing its burn would break.
const assemble_key_shares_stack_burn = 80 * 1024;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Dealer-free Distributed Key Generation (GJKR) for `threshold_ecdsa` — bias-resistant secp256k1 key sharing feeding threshold signing.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure protocol logic verified in-process; no OS/network I/O
    .role = .util,
    .concurrency = .single_owner,
    .model_after = "Gennaro, Jarecki, Krawczyk, Rabin — \"Secure Distributed Key Generation for Discrete-Log Based Cryptosystems\" (J. Cryptology 2007), over secp256k1; feeds this repo's threshold_ecdsa signing",
    .deps = .{ "threshold_ecdsa", "paillier" },
};

// ── submodule re-exports ─────────────────────────────────────────────────

pub const gate = @import("gate.zig");

const types = @import("types.zig");
pub const Config = types.Config;
pub const PedersenBroadcast = types.PedersenBroadcast;
pub const FeldmanBroadcast = types.FeldmanBroadcast;
pub const ShareMsg = types.ShareMsg;
pub const Complaint = types.Complaint;
pub const DkgShareOutput = types.DkgShareOutput;
pub const Scalar = types.Scalar;
pub const Element = types.Element;

pub const ScalarShareMsg = types.ScalarShareMsg;

pub const commit = @import("commit.zig");

/// Frame kinds, routing targets and the typed errors of the per-participant
/// state machines.
pub const wire = @import("wire.zig");
pub const Outgoing = wire.Outgoing;
pub const Target = wire.Target;
pub const MessageError = wire.MessageError;
pub const freeOutgoing = wire.freeOutgoing;

const participant = @import("participant.zig");
pub const Participant = participant.Participant;
/// Versioned snapshot bytes of an in-flight `Participant` / `ReshareReceiver` (`toBytes` / `fromBytes`).
pub const snapshot = @import("snapshot.zig");
pub const Phase = participant.Phase;

const reshare = @import("reshare.zig");
pub const ReshareConfig = reshare.ReshareConfig;
pub const ReshareDealer = reshare.ReshareDealer;
pub const ReshareReceiver = reshare.ReshareReceiver;
/// The role-tagged sender `ReshareReceiver.handle` takes (old dealer or
/// new receiver — the id spaces overlap).
pub const ReshareSender = reshare.Sender;
pub const ReshareReceiverPhase = reshare.ReceiverPhase;
pub const ReshareDealerPhase = reshare.DealerPhase;

const core = @import("core.zig");
pub const verifyPedersenShare = core.verifyPedersenShare;
pub const verifyFeldmanShare = core.verifyFeldmanShare;
pub const computeQual = core.computeQual;
pub const deriveGroupPublicKey = core.deriveGroupPublicKey;
pub const combineKeyShare = core.combineKeyShare;

pub const checks = @import("checks.zig");

/// Dealer-free keygen for `threshold_ecdsa`: GJKR plus every party's
/// Paillier key and ring-Pedersen tuple, each proven (Πmod, Πprm, Πfac)
/// before anyone runs MtA against it. Output: a `threshold_ecdsa.KeyShare`.
pub const ecdsa_keygen = @import("ecdsa_keygen.zig");
pub const EcdsaKeygen = ecdsa_keygen.EcdsaKeygen;
pub const EcdsaKeygenPhase = ecdsa_keygen.Phase;

/// Proactive refresh of a `threshold_ecdsa` key: new shares of the same key,
/// new Paillier, ring-Pedersen and message keys, each proven as in keygen.
pub const ecdsa_refresh = @import("ecdsa_refresh.zig");
pub const EcdsaRefresh = ecdsa_refresh.EcdsaRefresh;
pub const EcdsaRefreshPhase = ecdsa_refresh.Phase;
/// Threshold share refresh over `threshold_ecdsa.cggmp24` key shares, byte-exact against
/// the UPSTREAM WORK-IN-PROGRESS crate `cggmp24-key-refresh` 0.7.0-alpha.4 at a pinned
/// commit (`share_refresh.upstream_rev`). Upstream says not to use that crate in
/// production yet; see the file's doc and SPEC.md § "Share refresh".
pub const share_refresh = @import("share_refresh.zig");

/// Redistribution of a `threshold_ecdsa` key to a new committee (`n'`, `t'`):
/// the old committee deals its shares, the new one runs keygen's proven aux
/// rounds and receives — parties with no `KeyShare` yet included.
pub const ecdsa_reshare = @import("ecdsa_reshare.zig");
pub const EcdsaReshare = ecdsa_reshare.EcdsaReshare;
pub const EcdsaResharePhase = ecdsa_reshare.Phase;

/// Echo-broadcast helper: hash-compare layer that lets a point-to-point
/// transport carry the reliable broadcast the round APIs assume.
pub const echo = @import("echo.zig");
pub const EchoBroadcast = echo.EchoBroadcast;

const protocol = @import("protocol.zig");
pub const Corruption = protocol.Corruption;
pub const DriverError = protocol.DriverError;
pub const Dkg = protocol.Dkg;
pub const BrokenDkg = protocol.BrokenDkg;

const tecdsa = @import("threshold_ecdsa");
const paillier = @import("paillier");

// ── the bridge to threshold_ecdsa signing (REAL, mechanical) ─────────────

pub const AssembleError = error{ LengthMismatch, IndexMismatch } || std.mem.Allocator.Error;

/// Turn `n` `DkgShareOutput`s into `n` `threshold_ecdsa.KeyShare`s by
/// attaching each party's independently-generated Paillier keypair and
/// ring-Pedersen aux params (the DKG generates the ECDSA secret sharing;
/// Paillier/aux are per-party local key material, out of the secret-key
/// DKG's scope). REAL, mechanical assembly — mirrors
/// `threshold_ecdsa.keygenTrustedDealer`'s output shape, including the
/// shared `public_keys.entries` allocation (free it exactly ONCE:
/// `allocator.free(key_shares[0].public_keys.entries)`), then free the
/// `key_shares` slice.
///
/// `outputs`, `paillier_keys`, `aux_params` are index-aligned length `n`;
/// `outputs[r].index` must be `r + 1`. All outputs must carry the same
/// `group_public_key` (checked upstream by `checks.allSameQ`).
pub fn assembleKeyShares(
    allocator: std.mem.Allocator,
    outputs: []const DkgShareOutput,
    t: u32,
    paillier_keys: []const paillier.KeyPair,
    aux_params: []const tecdsa.AuxParams,
    message_seeds: []const [32]u8,
) AssembleError![]tecdsa.KeyShare {
    const result = assembleKeySharesUnburned(allocator, outputs, t, paillier_keys, aux_params, message_seeds);
    burn.stack(assemble_key_shares_stack_burn);
    return result;
}

noinline fn assembleKeySharesUnburned(
    allocator: std.mem.Allocator,
    outputs: []const DkgShareOutput,
    t: u32,
    paillier_keys: []const paillier.KeyPair,
    aux_params: []const tecdsa.AuxParams,
    message_seeds: []const [32]u8,
) AssembleError![]tecdsa.KeyShare {
    const n = outputs.len;
    if (paillier_keys.len != n or aux_params.len != n or message_seeds.len != n) return error.LengthMismatch;

    const entries = try allocator.alloc(tecdsa.PartyPublicKeys, n);
    errdefer allocator.free(entries);
    for (entries, 0..) |*e, i| {
        e.* = .{
            .index = @intCast(i + 1),
            .paillier_pk = paillier_keys[i].public,
            .aux = aux_params[i],
            .verifying_share = outputs[i].verifying_share,
            .message_key = tecdsa.messagePublicKey(&message_seeds[i]) catch unreachable, // a clamped Ed25519 scalar is never zero
        };
    }
    const public_keys: tecdsa.PublicKeys = .{ .entries = entries };

    const shares = try allocator.alloc(tecdsa.KeyShare, n);
    errdefer allocator.free(shares);
    for (shares, 0..) |*s, i| {
        if (outputs[i].index != i + 1) return error.IndexMismatch;
        s.* = .{
            .index = outputs[i].index,
            .t = t,
            .n = @intCast(n),
            .secret_share = outputs[i].secret_share,
            .group_public_key = outputs[i].group_public_key,
            .verifying_share = outputs[i].verifying_share,
            .paillier_secret = paillier_keys[i].secret,
            .public_keys = public_keys,
            .message_seed = message_seeds[i],
        };
    }
    return shares;
}

// ── the end-to-end anchor (GATED on core) ────────────────────────────────

fn randomScalar(random: std.Random) Scalar {
    var buf: [48]u8 = undefined;
    random.bytes(&buf);
    return Scalar.fromBytes48(buf, .big);
}

fn sampleFeBelow(m: tecdsa.AuxModulus, random: std.Random) tecdsa.AuxFe {
    const n_bits = tecdsa.aux_modulus_bits;
    const n_len = (n_bits + 7) / 8;
    var buf: [tecdsa.aux_modulus_bytes]u8 = undefined;
    while (true) {
        random.bytes(buf[0..n_len]);
        buf[0] &= @as(u8, 0xff) >> @intCast(8 * n_len - n_bits);
        const r = tecdsa.AuxFe.fromBytes(m, buf[0..n_len], .big) catch continue;
        if (!r.isZero()) return r;
    }
}

fn testAuxParams(random: std.Random) !tecdsa.AuxParams {
    var nt_kp: paillier.KeyPair = undefined;
    try paillier.generate(random, 2048, &nt_kp);
    var nt_buf: [paillier.modulus_bytes]u8 = undefined;
    const nt_len = nt_kp.public.nByteLen();
    try nt_kp.public.nToBytes(nt_buf[0..nt_len]);
    var strip: usize = 0;
    while (strip < nt_len and nt_buf[strip] == 0) : (strip += 1) {}
    const n_tilde = try tecdsa.AuxModulus.fromBytes(nt_buf[strip..nt_len], .big);
    const x = sampleFeBelow(n_tilde, random);
    const h1 = n_tilde.sq(x);
    const h2 = n_tilde.sq(h1);
    return .{ .n_tilde = n_tilde, .h1 = h1, .h2 = h2 };
}

test "END-TO-END ANCHOR: DKG shares -> threshold sign -> std ECDSA verify under Q — GATED on core" {
    if (!gate.fable_core_implemented) return error.SkipZigTest;
    const testing = std.testing;
    const allocator = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xA9C_0E2E);
    const random = prng.random();
    const cfg: Config = .{ .t = 2, .n = 3 };

    // 1. Run the real DKG (no dealer) to completion.
    const outs = try Dkg.run(allocator, cfg, .{}, random);
    defer {
        for (outs) |*o| o.deinit();
        allocator.free(outs);
    }
    try testing.expect(checks.allSameQ(outs));

    // 2. Attach per-party Paillier + aux material.
    const paillier_keys = try allocator.alloc(paillier.KeyPair, cfg.n);
    defer allocator.free(paillier_keys);
    const aux_params = try allocator.alloc(tecdsa.AuxParams, cfg.n);
    defer allocator.free(aux_params);
    const message_seeds = try allocator.alloc([32]u8, cfg.n);
    defer allocator.free(message_seeds);
    for (message_seeds, 1..) |*sd, i| sd.* = @splat(@intCast(i));
    for (0..cfg.n) |i| {
        try paillier.generate(random, 2048, &paillier_keys[i]);
        aux_params[i] = try testAuxParams(random);
    }
    const key_shares = try assembleKeyShares(allocator, outs, cfg.t, paillier_keys, aux_params, message_seeds);
    defer {
        allocator.free(key_shares[0].public_keys.entries);
        allocator.free(key_shares);
    }

    // 3. Threshold-sign with any t shares, verify under Q with std ECDSA.
    const message = "dkg end-to-end anchor";
    const sig = try tecdsa.signing.signWithShares(allocator, key_shares[0..2], message, random);
    const ecdsa = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
    const pk = try ecdsa.PublicKey.fromSec1(&outs[0].group_public_key.toBytes());
    try sig.verify(message, pk); // the decisive assertion: DKG key is real + std-usable
}

test "END-TO-END (per-participant): DKG over frames -> sign -> refresh -> sign again under the SAME Q — GATED on core" {
    if (!gate.fable_core_implemented) return error.SkipZigTest;
    const testing = std.testing;
    const allocator = testing.allocator;
    const tn = @import("testnet.zig");
    var prng = std.Random.DefaultPrng.init(0xA9C_0E2F);
    const random = prng.random();
    const cfg: Config = .{ .t = 2, .n = 3 };

    // 1. Each party its own state machine; the harness only moves bytes.
    var net = try tn.TestNet.init(allocator, cfg, random);
    defer net.deinit();
    try net.run();
    try testing.expectEqual(@as(usize, 0), net.refused);
    const outs = try net.outputs();
    defer tn.freeOutputs(allocator, outs);
    try testing.expect(checks.allSameQ(outs));

    // 2. Per-party Paillier + aux material (independent of the shares, so it
    //    survives a refresh untouched).
    const paillier_keys = try allocator.alloc(paillier.KeyPair, cfg.n);
    defer allocator.free(paillier_keys);
    const aux_params = try allocator.alloc(tecdsa.AuxParams, cfg.n);
    defer allocator.free(aux_params);
    const message_seeds = try allocator.alloc([32]u8, cfg.n);
    defer allocator.free(message_seeds);
    for (message_seeds, 1..) |*sd, i| sd.* = @splat(@intCast(i));
    for (0..cfg.n) |i| {
        try paillier.generate(random, 2048, &paillier_keys[i]);
        aux_params[i] = try testAuxParams(random);
    }
    const ecdsa = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
    const pk = try ecdsa.PublicKey.fromSec1(&outs[0].group_public_key.toBytes());

    const key_shares = try assembleKeyShares(allocator, outs, cfg.t, paillier_keys, aux_params, message_seeds);
    defer {
        allocator.free(key_shares[0].public_keys.entries);
        allocator.free(key_shares);
    }
    const sig = try tecdsa.signing.signWithShares(allocator, key_shares[0..2], "dkg per-participant anchor", random);
    try sig.verify("dkg per-participant anchor", pk);

    // 3. Proactive refresh: all three old parties reshare to the same committee.
    var xs: [3]Element = undefined;
    for (outs, &xs) |o, *x| x.* = o.verifying_share;
    const rc: reshare.ReshareConfig = .{
        .old = cfg,
        .new = cfg,
        .dealers = &.{ 1, 2, 3 },
        .group_public_key = outs[0].group_public_key,
        .old_verifying_shares = &xs,
    };
    var rig = try reshare.Rig.init(allocator, rc, outs, random);
    defer rig.deinit();
    try rig.run();
    const fresh = try rig.outputs();
    defer allocator.free(fresh);
    try testing.expectEqualSlices(u8, &outs[0].group_public_key.toBytes(), &fresh[0].group_public_key.toBytes());
    try testing.expect(!std.mem.eql(u8, &outs[0].secret_share.toBytes(.big), &fresh[0].secret_share.toBytes(.big)));

    // 4. The refreshed shares sign under the unchanged key.
    const key_shares2 = try assembleKeyShares(allocator, fresh, cfg.t, paillier_keys, aux_params, message_seeds);
    defer {
        allocator.free(key_shares2[0].public_keys.entries);
        allocator.free(key_shares2);
    }
    const sig2 = try tecdsa.signing.signWithShares(allocator, key_shares2[1..3], "dkg refreshed shares", random);
    try sig2.verify("dkg refreshed shares", pk);
}

// ── dark-tests aggregator (CONVENTIONS §6.3) ─────────────────────────────

test {
    _ = types;
    _ = commit;
    _ = core;
    _ = ecdsa_keygen;
    _ = ecdsa_refresh;
    _ = ecdsa_reshare;
    _ = checks;
    _ = protocol;
    _ = wire;
    _ = participant;
    _ = reshare;
    _ = echo;
    _ = snapshot;
    _ = share_refresh;
    _ = @import("share_refresh_test.zig");
    _ = @import("stackprobe_test.zig");
}

test "assembleKeyShares: a Paillier-key or message-seed list of the wrong length is LengthMismatch" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xD16_1006);
    const outs = try Dkg.run(allocator, .{ .t = 2, .n = 3 }, .{}, prng.random());
    defer {
        for (outs) |*o| o.deinit();
        allocator.free(outs);
    }
    // Never read: the lengths are checked first.
    var keys: [3]paillier.KeyPair = undefined;
    var aux: [3]tecdsa.AuxParams = undefined;
    var seeds: [3][32]u8 = undefined;
    try testing.expectError(error.LengthMismatch, assembleKeyShares(allocator, outs, 2, keys[0..2], &aux, &seeds));
    try testing.expectError(error.LengthMismatch, assembleKeyShares(allocator, outs, 2, &keys, &aux, seeds[0..2]));
    try testing.expectError(error.LengthMismatch, assembleKeyShares(allocator, outs, 2, &keys, aux[0..2], &seeds));
    // Outputs out of index order.
    @memset(std.mem.sliceAsBytes(&seeds), 0);
    var swapped: [3]DkgShareOutput = .{ outs[1], outs[0], outs[2] };
    try testing.expectError(error.IndexMismatch, assembleKeyShares(allocator, &swapped, 2, &keys, &aux, &seeds));
}
