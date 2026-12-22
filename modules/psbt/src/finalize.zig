// SPDX-License-Identifier: MIT
//! `finalize`/`extract` — BIP174's **Input Finalizer** and **Transaction
//! Extractor** roles, built on the sibling `bitcoinscript` module (a Script
//! interpreter) and `bitcointx` (transaction model/serialization).
//!
//! ## Scope: standard spend types only
//!
//! `finalize` assembles `PSBT_IN_FINAL_SCRIPTSIG`/`PSBT_IN_FINAL_SCRIPTWITNESS`
//! for: P2PKH, native P2WPKH, P2SH-P2WPKH, bare multisig, P2SH multisig,
//! native P2WSH multisig, P2SH-P2WSH multisig, and P2TR key-path (via
//! `PSBT_IN_TAP_KEY_SIG`, BIP371's field — not part of BIP174 v0 proper, but
//! added to `input_key` in `root.zig` so a taproot input can be finalized at
//! all) and P2TR script path (BIP371 `TAP_LEAF_SCRIPT` + `TAP_SCRIPT_SIG`, for
//! a leaf that is `<key> OP_CHECKSIG` or BIP387 `multi_a`; the control block
//! must commit to the output key). Multisig scripts are recognized only in the `OP_1..OP_16 <pubkey>*
//! OP_1..OP_16 OP_CHECKMULTISIG` shape (every real-world multisig script);
//! `M`/`N` encoded as a generic `CScriptNum` push (valid consensus, but
//! never used in practice since it only matters above 16 keys) is treated as
//! non-standard. Anything else — timelocked scripts, tapscript,
//! non-multisig bare P2SH redeem scripts, any other tapscript leaf — is
//! `error.NonStandardScript`,
//! never silently mis-assembled.
//!
//! ## Verify-on-finalize
//!
//! After assembling a candidate `FINAL_SCRIPTSIG`/`FINAL_SCRIPTWITNESS`,
//! `finalize` runs it through `bitcoinscript.verifyScript` (against the
//! input's actual scriptPubKey, under `ScriptFlags.standard`) before
//! accepting it — a malformed, incomplete, or tampered assembly is rejected
//! there, not just at broadcast time. This is the whole reason this role
//! was deferred until `bitcoinscript` existed (see `root.zig`'s prior module
//! doc comment, still visible in history).
//!
//! "the input's actual scriptPubKey" is only true because the spent output
//! is **bound to the input** first, in `spentOutputFor`: a
//! `PSBT_IN_NON_WITNESS_UTXO` must hash (`txid`) to
//! `unsigned_tx.vin[i].prevout.txid`, and a `PSBT_IN_WITNESS_UTXO` — which
//! carries no such link — is only trusted when there is no non-witness UTXO
//! to check it against, and must agree with it when there is. Skipping that
//! step would leave `verifyScript` running against a scriptPubKey and amount
//! the PSBT's (untrusted) author simply asserted, which verifies nothing.
//!
//! ## BIP174 §"Input Finalizer": what gets cleared
//!
//! Per spec, all input fields except the UTXO and unknown/proprietary
//! fields are cleared once finalized: `PARTIAL_SIG`, `SIGHASH_TYPE`,
//! `REDEEM_SCRIPT`, `WITNESS_SCRIPT`, `BIP32_DERIVATION`, the hash-preimage
//! fields and (this module's addition, per BIP371 "Finalizers should remove")
//! `TAP_KEY_SIG`/`TAP_SCRIPT_SIG`/`TAP_LEAF_SCRIPT`/`TAP_MERKLE_ROOT` are
//! dropped from the input map (`TAP_INTERNAL_KEY` and `TAP_BIP32_DERIVATION`,
//! which BIP371 does not ask to remove, stay); everything else
//! (the UTXO, `PROPRIETARY`, any unrecognized key type) passes through
//! untouched. `finalize` is idempotent: an input that already carries a
//! `FINAL_SCRIPTSIG`/`FINAL_SCRIPTWITNESS` is left exactly as-is (treated as
//! already finalized, not re-verified).
//!
//! ## Allocator contract
//!
//! Like `bitcoinscript.interpreter.eval` (whose doc comment this mirrors),
//! `allocator` is assumed **arena-like**: `finalize` allocates new
//! `FINAL_SCRIPTSIG`/`FINAL_SCRIPTWITNESS` value buffers that are NOT
//! individually tracked by `Psbt.deinit` (which only frees each `Map`'s
//! `records` array, per `root.zig`'s ownership model — see its module doc
//! comment). A non-arena allocator will leak these buffers; callers that
//! need precise frees should finalize/extract inside an arena and free it
//! in bulk once done with the result.
//!
//! ## Sighash-type enforcement
//!
//! If `PSBT_IN_SIGHASH_TYPE` is present, a candidate `PARTIAL_SIG` whose
//! trailing hash-type byte doesn't match is skipped (BIP174: "finalizers
//! must fail to finalize inputs which have signatures that do not match the
//! specified sighash type") — for ECDSA-family spends. Taproot's sighash
//! byte lives inside `TAP_KEY_SIG` itself (BIP341's own encoding) and is
//! left to `verifyScript` to interpret; this module does not additionally
//! cross-check it against `PSBT_IN_SIGHASH_TYPE`.
//!
//! ## Which signature is used (A1 F7)
//!
//! For P2PKH/P2WPKH the `PARTIAL_SIG` is chosen by KEY — its pubkey must hash
//! to the output's key hash — not by map position, so a signature under some
//! other key cannot shadow the right one. For multisig, each script key's
//! signature is verified on its own before it is taken, so an invalid one for
//! an earlier key is skipped in favour of valid later ones (at most one ECDSA
//! verification per script key, the bound CHECKMULTISIG itself has).
//!
//! ## The legacy SIGHASH_SINGLE bug (A1 F4)
//!
//! A legacy SIGHASH_SINGLE signature on an input with no output at its index
//! signs the constant `uint256(1)`; consensus accepts it, and it is valid for
//! any transaction that hits the same bug under the same key. `finalize`
//! refuses to assemble such an input (`error.SighashSingleBug`) unless
//! `FinalizeOptions.allow_sighash_single_bug`. An input that arrives already
//! finalized is only re-verified, not inspected for this.
//!
//! ## Taproot needs every input's UTXO
//!
//! BIP341's sighash commits to every input's spent output, not just the one
//! being signed (`bitcoinscript.txctx.TxContext`'s doc comment). `finalize`
//! resolves every input's UTXO once up front; finalizing a P2TR input when
//! ANY input's UTXO is unresolved fails closed with
//! `error.TaprootMissingAllUtxos`, even if the taproot input's own UTXO is
//! fine.

const std = @import("std");
const Allocator = std.mem.Allocator;
const bitcointx = @import("bitcointx");
const appendCompactSize = bitcointx.tx.appendCompactSize;
const bitcoinscript = @import("bitcoinscript");
const ripemd160 = @import("ripemd160");
const psbt = @import("root.zig");

// ── script template recognition ─────────────────────────────────────────

fn isP2pkh(script: []const u8) bool {
    return script.len == 25 and script[0] == 0x76 and script[1] == 0xa9 and script[2] == 0x14 and script[23] == 0x88 and script[24] == 0xac;
}

fn isP2sh(script: []const u8) bool {
    return script.len == 23 and script[0] == 0xa9 and script[1] == 0x14 and script[22] == 0x87;
}

const WitnessProgram = struct { version: u8, program: []const u8 };

/// `OP_0`/`OP_1..OP_16` followed by a single minimal 2..40-byte push,
/// nothing else, total length 4..42 (Bitcoin Core `CScript::IsWitnessProgram`
/// — mirrors `bitcoinscript.verify`'s private copy of the same check; not
/// exported from there, so this module keeps its own).
fn parseWitnessProgram(script: []const u8) ?WitnessProgram {
    if (script.len < 4 or script.len > 42) return null;
    const first = script[0];
    const version: u8 = if (first == 0x00) 0 else if (first >= 0x51 and first <= 0x60) first - 0x50 else return null;
    const push_len = script[1];
    if (push_len < 2 or push_len > 40) return null;
    if (script.len != @as(usize, 2) + push_len) return null;
    return .{ .version = version, .program = script[2..] };
}

fn smallInt(op: u8) ?u8 {
    if (op >= 0x51 and op <= 0x60) return op - 0x50;
    return null;
}

const max_multisig_keys = 16; // OP_1..OP_16 encoding ceiling (module doc comment: scope cut)

const MultisigShape = struct {
    m: u8,
    n: u8,
    pubkeys: [max_multisig_keys][]const u8,
};

/// Recognizes `OP_<m> <pubkey>{n} OP_<n> OP_CHECKMULTISIG`, `m`/`n` encoded
/// via `OP_1..OP_16` only (module doc comment). `null` for anything else,
/// including a structurally-broken script (`readInstruction` failing).
fn parseMultisig(script: []const u8) ?MultisigShape {
    if (script.len == 0) return null;
    const m = smallInt(script[0]) orelse return null;
    var i: usize = 1;
    var pubkeys: [max_multisig_keys][]const u8 = undefined;
    var count: u8 = 0;
    while (i < script.len) {
        const instr = bitcoinscript.interpreter.readInstruction(script, i) catch return null;
        const data = instr.data orelse break;
        if (data.len != 33 and data.len != 65) return null;
        if (count >= max_multisig_keys) return null;
        pubkeys[count] = data;
        count += 1;
        i = instr.next;
    }
    if (i >= script.len) return null;
    const n_instr = bitcoinscript.interpreter.readInstruction(script, i) catch return null;
    const n = smallInt(n_instr.opcode) orelse return null;
    if (n != count or m == 0 or m > n) return null;
    const cms_instr = bitcoinscript.interpreter.readInstruction(script, n_instr.next) catch return null;
    if (cms_instr.opcode != 0xae or cms_instr.next != script.len) return null; // OP_CHECKMULTISIG
    return .{ .m = m, .n = n, .pubkeys = pubkeys };
}

// ── script/witness assembly ─────────────────────────────────────────────

/// Bitcoin Core `CheckMinimalPush`-compliant data push (needed because
/// `ScriptFlags.standard` sets `minimaldata`). The only case that actually
/// arises for the data this module pushes (signatures, pubkeys, redeem/
/// witness scripts — all >1 byte) is the plain `<len><data>` form; the
/// 0/1..16/-1 special cases are handled anyway for the CHECKMULTISIG dummy
/// (an empty push, i.e. `OP_0`).
fn appendPush(buf: *std.ArrayList(u8), allocator: Allocator, data: []const u8) Allocator.Error!void {
    if (data.len == 0) {
        try buf.append(allocator, 0x00);
        return;
    }
    if (data.len == 1 and data[0] >= 1 and data[0] <= 16) {
        try buf.append(allocator, 0x50 + data[0]);
        return;
    }
    if (data.len == 1 and data[0] == 0x81) {
        try buf.append(allocator, 0x4f);
        return;
    }
    if (data.len < 0x4c) {
        try buf.append(allocator, @intCast(data.len));
    } else if (data.len <= 0xff) {
        try buf.append(allocator, 0x4c);
        try buf.append(allocator, @intCast(data.len));
    } else if (data.len <= 0xffff) {
        try buf.append(allocator, 0x4d);
        var lb: [2]u8 = undefined;
        std.mem.writeInt(u16, &lb, @intCast(data.len), .little);
        try buf.appendSlice(allocator, &lb);
    } else {
        try buf.append(allocator, 0x4e);
        var lb: [4]u8 = undefined;
        std.mem.writeInt(u32, &lb, @intCast(data.len), .little);
        try buf.appendSlice(allocator, &lb);
    }
    try buf.appendSlice(allocator, data);
}

fn buildSinglePush(allocator: Allocator, data: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendPush(&buf, allocator, data);
    return buf.toOwnedSlice(allocator);
}

fn buildP2pkhScriptSig(allocator: Allocator, sig: []const u8, pubkey: []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendPush(&buf, allocator, sig);
    try appendPush(&buf, allocator, pubkey);
    return buf.toOwnedSlice(allocator);
}

/// `sig_value`'s trailing hash-type byte must equal `expected`'s low byte,
/// if `expected` is non-null (BIP174 §"Input Finalizer" sighash-type rule,
/// module doc comment).
fn sighashMatches(sig_value: []const u8, expected: ?u32) bool {
    const exp = expected orelse return true;
    if (sig_value.len == 0) return false;
    return sig_value[sig_value.len - 1] == @as(u8, @truncate(exp));
}

/// The `PARTIAL_SIG` for the one key a P2PKH/P2WPKH output commits to: the
/// record's pubkey (its keydata) must hash to `pubkey_hash`, and its hash-type
/// byte must match `expected_sighash`.
///
/// A1 F7: this used to take the FIRST sighash-eligible record. `combine`
/// orders records by raw key bytes, so "first" was decided by pubkey bytes,
/// and a stale or foreign signature under another key sorted ahead of the
/// right one made the input unfinalizable. A PSBT map carries at most one
/// record per key (`parse` refuses duplicates), so filtering by key finds at
/// most one candidate — no verification per record, nothing to amplify.
fn findMatchingPartialSig(m: psbt.Map, expected_sighash: ?u32, pubkey_hash: []const u8) ?psbt.Record {
    for (m.records) |r| {
        if (r.keytype != psbt.input_key.PARTIAL_SIG or !sighashMatches(r.value, expected_sighash)) continue;
        var h: [20]u8 = undefined;
        ripemd160.hash160(r.keydata, &h);
        if (std.mem.eql(u8, &h, pubkey_hash)) return r;
    }
    return null;
}

/// A legacy signature with base hash type SIGHASH_SINGLE, on an input that
/// has no output at its own index, signs the constant `uint256(1)`
/// (`bitcointx.legacy.sighash_single_bug`) rather than anything about this
/// transaction. Consensus accepts it — and the signature is then valid for
/// ANY transaction that hits the same bug under the same key (A1 F4).
fn hitsSighashSingleBug(sig: []const u8, ctx: bitcoinscript.TxContext) bool {
    if (sig.len == 0) return false;
    const base: u32 = sig[sig.len - 1] & 0x1f;
    return base == bitcointx.legacy.SINGLE and ctx.input_index >= ctx.tx.vout.len;
}

/// Walks `ms.pubkeys[0..ms.n]` in order, taking the first `ms.m` whose
/// `PARTIAL_SIG` is sighash-eligible AND verifies on its own under
/// `script_code` — CHECKMULTISIG's own pubkey-order matching accepts any such
/// subsequence. `error.InsufficientSignatures` if fewer than `ms.m` qualify.
///
/// A1 F7: a present-but-invalid signature for an earlier key used to be taken
/// anyway, so the input failed even with enough valid signatures for later
/// keys on hand. The pre-check is one ECDSA verification per script key, at
/// most `ms.n <= 16` — the bound CHECKMULTISIG itself has, so no new
/// amplification. A legacy signature hitting the SIGHASH_SINGLE bug is
/// refused by name unless `allow_single_bug` (A1 F4).
fn collectMultisigSigs(
    allocator: Allocator,
    m: psbt.Map,
    ms: MultisigShape,
    script_code: []const u8,
    ctx: bitcoinscript.TxContext,
    sig_version: bitcoinscript.SigVersion,
    expected_sighash: ?u32,
    allow_single_bug: bool,
    out: *[max_multisig_keys][]const u8,
) InputFinalizeError!void {
    var found: u8 = 0;
    for (ms.pubkeys[0..ms.n]) |pk| {
        if (found == ms.m) break;
        const sig_rec = m.findKeyed(psbt.input_key.PARTIAL_SIG, pk) orelse continue;
        if (!sighashMatches(sig_rec.value, expected_sighash)) continue;
        const valid = bitcoinscript.sigcheck.checkEcdsaSig(allocator, sig_rec.value, pk, script_code, ctx, sig_version, bitcoinscript.ScriptFlags.standard) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => false,
        };
        if (!valid) continue;
        if (sig_version == .base and !allow_single_bug and hitsSighashSingleBug(sig_rec.value, ctx)) return error.SighashSingleBug;
        out[found] = sig_rec.value;
        found += 1;
    }
    if (found < ms.m) return error.InsufficientSignatures;
}

/// `redeem_push`, if given, is appended as a trailing push after the
/// signatures (P2SH resumption: the redeem script itself must be the last
/// scriptSig element).
fn buildMultisigScriptSig(
    allocator: Allocator,
    m: psbt.Map,
    ms_script: []const u8,
    expected_sighash: ?u32,
    redeem_push: ?[]const u8,
    ctx: bitcoinscript.TxContext,
    allow_single_bug: bool,
) InputFinalizeError![]u8 {
    const ms = parseMultisig(ms_script) orelse return error.NonStandardScript;
    var sigs: [max_multisig_keys][]const u8 = undefined;
    try collectMultisigSigs(allocator, m, ms, ms_script, ctx, .base, expected_sighash, allow_single_bug, &sigs);
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendPush(&buf, allocator, &.{}); // CHECKMULTISIG off-by-one dummy (BIP147: must be empty)
    for (sigs[0..ms.m]) |s| try appendPush(&buf, allocator, s);
    if (redeem_push) |rp| try appendPush(&buf, allocator, rp);
    return buf.toOwnedSlice(allocator);
}

fn buildMultisigWitness(
    allocator: Allocator,
    m: psbt.Map,
    witness_script: []const u8,
    expected_sighash: ?u32,
    ctx: bitcoinscript.TxContext,
) InputFinalizeError![][]const u8 {
    const ms = parseMultisig(witness_script) orelse return error.NonStandardScript;
    var sigs: [max_multisig_keys][]const u8 = undefined;
    // BIP143 has no SIGHASH_SINGLE bug, so the flag is irrelevant here.
    try collectMultisigSigs(allocator, m, ms, witness_script, ctx, .witness_v0, expected_sighash, true, &sigs);
    var items: std.ArrayList([]const u8) = .empty;
    errdefer items.deinit(allocator);
    try items.append(allocator, &.{}); // dummy: a raw empty witness item, no script push needed
    for (sigs[0..ms.m]) |s| try items.append(allocator, s);
    try items.append(allocator, witness_script);
    return items.toOwnedSlice(allocator);
}

// ── P2TR script path (BIP371 PSBT_IN_TAP_LEAF_SCRIPT / TAP_SCRIPT_SIG) ──

/// A recognized tapscript leaf: `n` x-only keys, `m` of which must sign.
/// `n == 1`: `<key> OP_CHECKSIG` (and `m == 1`). `n > 1`: BIP387 `multi_a`,
/// `<k1> OP_CHECKSIG (<ki> OP_CHECKSIGADD)* <m> OP_NUMEQUAL`. Either way key
/// `i` sits at `script[1 + 34 * i ..][0..32]`, because every key element is
/// `0x20 <32 bytes> <opcode>`.
const TapLeafShape = struct { n: usize, m: usize };

fn parseTapLeaf(script: []const u8) ?TapLeafShape {
    const OP_CHECKSIG = 0xac;
    const OP_CHECKSIGADD = 0xba;
    const OP_NUMEQUAL = 0x9c;
    if (script.len == 34 and script[0] == 0x20 and script[33] == OP_CHECKSIG) return .{ .n = 1, .m = 1 };
    // multi_a: n key elements, then the threshold, then OP_NUMEQUAL.
    var n: usize = 0;
    var o: usize = 0;
    while (o + 34 <= script.len and script[o] == 0x20 and script[o + 33] == (if (n == 0) @as(u8, OP_CHECKSIG) else OP_CHECKSIGADD)) {
        n += 1;
        o += 34;
    }
    if (n < 2) return null;
    const tail = script[o..];
    const m: usize = if (tail.len == 2 and tail[0] >= 0x51 and tail[0] <= 0x60 and tail[1] == OP_NUMEQUAL)
        tail[0] - 0x50
    else if (tail.len == 3 and tail[0] == 0x01 and tail[1] >= 17 and tail[1] <= 0x7f and tail[2] == OP_NUMEQUAL)
        tail[1] // a minimal one-byte push of 17..127
    else
        return null;
    if (m > n) return null;
    return .{ .n = n, .m = m };
}

/// Witness stack of a script-path spend: `[sig for key n .. sig for key 1,
/// script, control block]` (the interpreter consumes key 1's signature first,
/// so it is the stack top; a key that does not sign gets an empty item and
/// exactly `m` keys sign -- `OP_NUMEQUAL` rejects more). The first leaf that
/// commits to the output key (BIP341) and that the signatures present
/// satisfy is used; a leaf whose assembled witness does not verify (a bad
/// signature) is skipped and the next leaf tried. When no leaf verifies, the
/// first assembled witness is returned, so the caller's `verifyScript` pass
/// rejects the input with that leaf's own error.
fn finalizeTaprootScriptPath(allocator: Allocator, m: psbt.Map, program: []const u8, ctx: bitcoinscript.TxContext) InputFinalizeError![][]const u8 {
    var first_candidate: ?[][]const u8 = null;
    var spk: [34]u8 = undefined;
    spk[0] = 0x51;
    spk[1] = 0x20;
    @memcpy(spk[2..], program[0..32]);
    var saw_leaf = false;
    var saw_recognized = false;
    var err: InputFinalizeError = error.MissingTaprootSignature;
    var it = psbt.bip371.inputTapLeafScripts(m);
    while (it.next()) |leaf| {
        saw_leaf = true;
        if (leaf.leaf_version != bitcoinscript.tapscript.TAPSCRIPT_LEAF_VERSION) continue;
        if (leaf.control_block[0] & 0xfe != leaf.leaf_version) continue;
        if (!bitcoinscript.tapscript.verifyCommitment(program, leaf.control_block, leaf.script)) continue;
        const shape = parseTapLeaf(leaf.script) orelse continue;
        saw_recognized = true;
        const leaf_hash = bitcoinscript.tapscript.tapleafHash(leaf.leaf_version, leaf.script);

        const items = try allocator.alloc([]const u8, shape.n + 2);
        errdefer allocator.free(items);
        for (items[0..shape.n]) |*item| item.* = &.{};
        var have: usize = 0;
        var i: usize = 0;
        while (i < shape.n and have < shape.m) : (i += 1) {
            const key: [32]u8 = leaf.script[1 + 34 * i ..][0..32].*;
            if (psbt.bip371.inputTapScriptSig(m, key, leaf_hash)) |sig| {
                items[shape.n - 1 - i] = sig; // key 1's signature ends up on top of the stack
                have += 1;
            }
        }
        if (have < shape.m) {
            allocator.free(items);
            // Some but too few signatures on a multi_a leaf is the more telling refusal.
            if (have > 0 and shape.n > 1) err = error.InsufficientSignatures;
            continue;
        }
        items[shape.n] = leaf.script;
        items[shape.n + 1] = leaf.control_block;
        if (bitcoinscript.verifyScript(allocator, &.{}, &spk, items, bitcoinscript.ScriptFlags.standard, ctx)) |_| {
            if (first_candidate) |c| allocator.free(c);
            return items;
        } else |_| {
            if (first_candidate == null) first_candidate = items else allocator.free(items);
        }
    }
    if (first_candidate) |c| return c;
    if (saw_recognized) return err;
    return if (saw_leaf) error.NonStandardScript else error.MissingTaprootSignature;
}

fn finalizeWitnessProgram(
    allocator: Allocator,
    m: psbt.Map,
    wp: WitnessProgram,
    expected_sighash: ?u32,
    all_utxos_resolved: bool,
    ctx: bitcoinscript.TxContext,
) InputFinalizeError![][]const u8 {
    if (wp.version == 0 and wp.program.len == 20) {
        // Native/P2SH-wrapped P2WPKH: the program IS the key hash.
        const sig_rec = findMatchingPartialSig(m, expected_sighash, wp.program) orelse return error.MissingSignature;
        return try allocator.dupe([]const u8, &[_][]const u8{ sig_rec.value, sig_rec.keydata });
    }
    if (wp.version == 0 and wp.program.len == 32) {
        // Native/P2SH-wrapped P2WSH multisig.
        const ws = m.find(psbt.input_key.WITNESS_SCRIPT) orelse return error.NonStandardScript;
        return try buildMultisigWitness(allocator, m, ws.value, expected_sighash, ctx);
    }
    if (wp.version == 1 and wp.program.len == 32) {
        // P2TR: key path when TAP_KEY_SIG is there, else a script path.
        if (!all_utxos_resolved) return error.TaprootMissingAllUtxos;
        if (psbt.inputTapKeySig(m)) |sig| return try allocator.dupe([]const u8, &[_][]const u8{sig});
        return try finalizeTaprootScriptPath(allocator, m, wp.program, ctx);
    }
    return error.NonStandardScript;
}

// ── UTXO resolution ──────────────────────────────────────────────────────

pub const UtxoBindingError = error{
    /// `PSBT_IN_NON_WITNESS_UTXO` is present but `sha256d` of its
    /// non-witness serialization is NOT the txid this input spends
    /// (`unsigned_tx.vin[i].prevout.txid`). Without this check the claimed
    /// previous transaction — and therefore the scriptPubKey and amount
    /// `verifyScript` runs against — is whatever a hostile co-signer chose,
    /// not what the input actually spends. Bitcoin Core raises the same
    /// refusal ("Non-witness UTXO does not match outpoint hash").
    UtxoOutpointMismatch,
    /// Both UTXO fields are present and they disagree about the spent
    /// output. `PSBT_IN_NON_WITNESS_UTXO` is the authoritative one (it is
    /// the only one bound to the outpoint at all), so a `WITNESS_UTXO`
    /// contradicting it is a lie, not a shortcut.
    UtxoFieldsDisagree,
    /// The resolved spent output's `value` is outside `0..=MAX_MONEY`
    /// (A1 audit F1, unconditional half of the fix). Checked regardless of
    /// which UTXO field supplied it: a `PSBT_IN_WITNESS_UTXO` carries no
    /// link to the real previous transaction at all, so its `value` is a
    /// bare assertion by the PSBT's (untrusted) author, and even a
    /// txid-bound `PSBT_IN_NON_WITNESS_UTXO` only proves the bytes came
    /// from *a* transaction with that txid preimage under sha256d, not that
    /// the amount is a sane one -- neither check on its own bounds the
    /// number `verifyScript`'s sighash computation, and downstream fee
    /// arithmetic, will run on.
    AmountOutOfRange,
    /// `FinalizeOptions.require_non_witness_utxo` is set and this input
    /// supplies no `PSBT_IN_NON_WITNESS_UTXO` (A1 audit F1, opt-in half of
    /// the fix). With only a `PSBT_IN_WITNESS_UTXO`, the spent output's
    /// scriptPubKey and amount are exactly what the PSBT's author typed in
    /// -- `AmountOutOfRange` catches values outside the possible supply,
    /// but a lie inside that range (audit's repro: a true 100 000 000 sat
    /// UTXO asserted as 100 000) is internally consistent and passes it.
    /// Off by default: a segwit-only signing flow that never sends
    /// `NON_WITNESS_UTXO` is legitimate and this option would reject it
    /// unconditionally (DECISIONS.md §2, psbt F1: "Vyžadovat
    /// non_witness_utxo vždy ZAMÍTNUTO -- rozbije legitimní P2WPKH toky").
    MissingNonWitnessUtxo,
};

/// Bitcoin's total possible supply in satoshis (21 000 000 BTC ×
/// 100 000 000 sat/BTC) -- the same constant Bitcoin Core calls
/// `MAX_MONEY` (`consensus/amount.h`) and checks every `CTxOut.nValue`
/// against. Exported so callers can use it in their own policy checks too.
pub const MAX_MONEY: i64 = 21_000_000 * 100_000_000;

/// Resolve the output this input spends, **bound to the input**.
///
/// The binding is the whole point: a PSBT arrives from a party who may be
/// hostile, so the UTXO fields are claims, not facts. `NON_WITNESS_UTXO`
/// carries the full previous transaction, so it can be checked against
/// `prevout.txid` and is treated as authoritative. `WITNESS_UTXO` carries a
/// bare `TxOut` with nothing tying it to this input, so it is only trusted
/// when there is no `NON_WITNESS_UTXO` to check it against — and when there
/// is, the two must agree.
fn spentOutputFor(
    allocator: Allocator,
    m: psbt.Map,
    utx: bitcointx.Transaction,
    index: usize,
    require_non_witness_utxo: bool,
) (psbt.WitnessUtxoError || bitcointx.tx.DeserializeError || UtxoBindingError)!?bitcointx.TxOut {
    if (index >= utx.vin.len) return null;
    const prevout = utx.vin[index].prevout;

    var from_non_witness: ?bitcointx.TxOut = null;
    if (try psbt.inputNonWitnessUtxo(m, allocator)) |prevtx| {
        var pt = prevtx;
        defer pt.deinit(allocator); // frees only the vout ARRAY -- the TxOut copied out below still borrows its content bytes from `m`'s original buffer (module doc comment)
        const computed = try pt.txid(allocator);
        if (!std.mem.eql(u8, &computed, &prevout.txid)) return error.UtxoOutpointMismatch;
        if (prevout.vout >= pt.vout.len) return null;
        from_non_witness = pt.vout[prevout.vout];
    }

    if (require_non_witness_utxo and from_non_witness == null) return error.MissingNonWitnessUtxo;

    const result: ?bitcointx.TxOut = blk: {
        if (try psbt.inputWitnessUtxo(m)) |wu| {
            const nw = from_non_witness orelse break :blk wu;
            if (nw.value != wu.value or !std.mem.eql(u8, nw.script_pubkey, wu.script_pubkey))
                return error.UtxoFieldsDisagree;
            break :blk nw;
        }
        break :blk from_non_witness;
    };
    // Unconditional regardless of `require_non_witness_utxo` (A1 F1): an
    // amount outside the possible supply is never legitimate, whichever
    // field supplied it.
    if (result) |r| {
        if (r.value < 0 or r.value > MAX_MONEY) return error.AmountOutOfRange;
    }
    return result;
}

// ── input-map rebuild (the BIP174 "clear consumed fields" step) ────────

fn isClearableOnFinalize(keytype: u64) bool {
    return switch (keytype) {
        psbt.input_key.PARTIAL_SIG,
        psbt.input_key.SIGHASH_TYPE,
        psbt.input_key.REDEEM_SCRIPT,
        psbt.input_key.WITNESS_SCRIPT,
        psbt.input_key.BIP32_DERIVATION,
        psbt.input_key.RIPEMD160,
        psbt.input_key.SHA256,
        psbt.input_key.HASH160,
        psbt.input_key.HASH256,
        psbt.input_key.TAP_KEY_SIG,
        psbt.input_key.TAP_SCRIPT_SIG,
        psbt.input_key.TAP_LEAF_SCRIPT,
        psbt.input_key.TAP_MERKLE_ROOT,
        => true,
        else => false,
    };
}

/// `PSBT_IN_FINAL_SCRIPTWITNESS`'s value shape: a `CompactSize` count
/// followed by that many `CompactSize`-prefixed items -- identical to a
/// single input's witness-stack wire encoding (BIP144).
pub fn encodeWitnessStack(allocator: Allocator, items: []const []const u8) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try appendCompactSize(&buf, allocator, items.len);
    for (items) |it| {
        try appendCompactSize(&buf, allocator, it.len);
        try buf.appendSlice(allocator, it);
    }
    return buf.toOwnedSlice(allocator);
}

pub const WitnessStackError = bitcointx.tx.CompactSizeError || error{TrailingBytes};

/// Inverse of `encodeWitnessStack`. `value` may be untrusted (a
/// `FINAL_SCRIPTWITNESS` a `Psbt` was NOT produced by this module's own
/// `finalize`, e.g. one `extract` is asked to process directly after
/// `parse`) -- fails closed on truncation/trailing bytes, never panics or
/// over-allocates on a hostile count (bounded the same way
/// `bitcointx.tx`'s own witness decoder is: each item needs >=1 byte, so a
/// count exceeding the bytes remaining is rejected before any per-item
/// allocation).
pub fn decodeWitnessStack(allocator: Allocator, value: []const u8) (WitnessStackError || Allocator.Error)![][]const u8 {
    var offset: usize = 0;
    const count_r = try bitcointx.decodeCompactSize(value[offset..]);
    offset += count_r.consumed;
    if (count_r.value > value.len - offset) return error.Truncated;
    var items: std.ArrayList([]const u8) = .empty;
    errdefer items.deinit(allocator);
    var i: u64 = 0;
    while (i < count_r.value) : (i += 1) {
        const len_r = try bitcointx.decodeCompactSize(value[offset..]);
        offset += len_r.consumed;
        if (len_r.value > value.len - offset) return error.Truncated;
        const l: usize = @intCast(len_r.value);
        try items.append(allocator, value[offset .. offset + l]);
        offset += l;
    }
    if (offset != value.len) return error.TrailingBytes;
    return items.toOwnedSlice(allocator);
}

fn rebuildInputMap(
    allocator: Allocator,
    old: psbt.Map,
    final_script_sig: ?[]const u8,
    final_witness: ?[][]const u8,
) Allocator.Error!psbt.Map {
    var list: std.ArrayList(psbt.Record) = .empty;
    errdefer list.deinit(allocator);
    for (old.records) |r| {
        if (isClearableOnFinalize(r.keytype)) continue;
        try list.append(allocator, r);
    }
    if (final_script_sig) |fs| {
        try list.append(allocator, .{ .keytype = psbt.input_key.FINAL_SCRIPTSIG, .keydata = &.{}, .value = fs });
    }
    if (final_witness) |fw| {
        const enc = try encodeWitnessStack(allocator, fw);
        try list.append(allocator, .{ .keytype = psbt.input_key.FINAL_SCRIPTWITNESS, .keydata = &.{}, .value = enc });
    }
    return .{ .records = try list.toOwnedSlice(allocator) };
}

// ── Input Finalizer ──────────────────────────────────────────────────────

pub const InputFinalizeError = error{
    /// Neither `WITNESS_UTXO` nor `NON_WITNESS_UTXO` (or a referenced
    /// non-witness UTXO whose `vout` index doesn't exist) resolves this
    /// input's spent output.
    MissingUtxo,
    /// This input is a P2TR key-path spend, but at least one OTHER input's
    /// UTXO could not be resolved -- BIP341 sighashing needs the full set
    /// (module doc comment).
    TaprootMissingAllUtxos,
    /// The (unwrapped) script is not one of the standard types this
    /// finalizer recognizes.
    NonStandardScript,
    /// No `PARTIAL_SIG`/`TAP_KEY_SIG` matching what's required (and, if
    /// `SIGHASH_TYPE` is set, its sighash type) is present.
    MissingSignature,
    MissingTaprootSignature,
    /// A multisig script needs more matching signatures than are present.
    InsufficientSignatures,
    /// A legacy signature this input would be assembled from is SIGHASH_SINGLE
    /// on an input with no output at its index: it signs the constant
    /// `uint256(1)`, so it is valid for any transaction that hits the same bug
    /// under the same key. Consensus accepts it; `finalize` refuses it unless
    /// `FinalizeOptions.allow_sighash_single_bug` (A1 F4).
    SighashSingleBug,
} || psbt.WitnessUtxoError || bitcointx.tx.DeserializeError || bitcoinscript.VerifyError || UtxoBindingError || WitnessStackError || Allocator.Error;

/// Options for `finalize`. Struct-of-defaults so existing call sites take
/// `.{}` for today's behavior; see each field for what it changes.
pub const FinalizeOptions = struct {
    /// Reject any input whose spent output is resolved from
    /// `PSBT_IN_WITNESS_UTXO` alone, with no `PSBT_IN_NON_WITNESS_UTXO` to
    /// bind it to the real previous transaction (`error.MissingNonWitnessUtxo`).
    /// Off by default because it breaks legitimate P2WPKH-only signing flows
    /// that never send `NON_WITNESS_UTXO` at all (A1 audit F1 / DECISIONS.md
    /// §2). Turning it on closes the "witness_utxo asserts a false amount"
    /// class of attack completely, not just the out-of-range slice of it
    /// `AmountOutOfRange` (checked unconditionally, regardless of this flag)
    /// already closes.
    require_non_witness_utxo: bool = false,
    /// Accept a legacy signature that hits the SIGHASH_SINGLE bug
    /// (`error.SighashSingleBug`). Off by default: consensus accepts such a
    /// signature, but it commits to nothing about the transaction and can be
    /// replayed wherever the bug recurs under the same key, so a finalizer
    /// that verifies before accepting says so instead of passing it silently.
    /// Turn it on only to finalize exactly what the network would accept.
    allow_sighash_single_bug: bool = false,
};

fn finalizeOneInput(
    allocator: Allocator,
    ps: psbt.Psbt,
    utx: bitcointx.Transaction,
    spent: []const bitcointx.TxOut,
    resolved: []const bool,
    binding_err: []const ?UtxoBindingError,
    all_resolved: bool,
    precomputed: ?bitcointx.PrecomputedTransactionData,
    index: usize,
    options: FinalizeOptions,
) InputFinalizeError!void {
    const m = ps.inputs[index];
    const already_sig = m.find(psbt.input_key.FINAL_SCRIPTSIG);
    const already_witness = m.find(psbt.input_key.FINAL_SCRIPTWITNESS);
    const already_finalized = already_sig != null or already_witness != null;

    if (binding_err[index]) |e| return e; // mis-bound UTXO: a named refusal, not "missing"
    if (!resolved[index]) return error.MissingUtxo;

    const script_pubkey = spent[index].script_pubkey;
    const expected_sighash = psbt.inputSighashType(m);

    if (already_finalized) {
        // A1 F2: this used to be a blind `return;` -- "already finalized"
        // was treated as "already verified", so an attacker who supplies
        // FINAL_SCRIPTSIG/FINAL_SCRIPTWITNESS directly (no PARTIAL_SIG, no
        // valid script at all) sailed through as a reported success and
        // `extract` happily spliced the tampered bytes into a "network-
        // ready" transaction. Now the assembly this input already claims
        // to be final is verified through the SAME `verifyScript` gate a
        // freshly-assembled one goes through below, before being trusted.
        // Idempotent success is preserved for a GENUINELY already-finalized
        // input (module doc comment) -- it just now means "still verifies",
        // not merely "a FINAL_* record happens to be present".
        const decoded_witness: []const []const u8 = if (already_witness) |w|
            try decodeWitnessStack(allocator, w.value)
        else
            &.{};
        try bitcoinscript.verifyScript(
            allocator,
            if (already_sig) |r| r.value else &.{},
            script_pubkey,
            decoded_witness,
            bitcoinscript.ScriptFlags.standard,
            .{
                .tx = utx,
                .input_index = index,
                .spent_outputs = spent,
                .precomputed = precomputed,
            },
        );
        return;
    }

    var final_script_sig: ?[]const u8 = null;
    var final_witness: ?[][]const u8 = null;

    // The per-transaction sighash cache was built ONCE by `finalize`, so
    // verifying this input costs O(1) commitment hashes, not a fresh
    // O(vin.len) set per CHECKSIG — BIP143/BIP341's whole point (A1 P1).
    // Built before assembly: the multisig signature pre-check uses it too.
    const ctx: bitcoinscript.TxContext = .{
        .tx = utx,
        .input_index = index,
        .spent_outputs = spent,
        .precomputed = precomputed,
    };
    const allow_single_bug = options.allow_sighash_single_bug;

    if (isP2pkh(script_pubkey)) {
        const sig_rec = findMatchingPartialSig(m, expected_sighash, script_pubkey[3..23]) orelse return error.MissingSignature;
        if (!allow_single_bug and hitsSighashSingleBug(sig_rec.value, ctx)) return error.SighashSingleBug;
        final_script_sig = try buildP2pkhScriptSig(allocator, sig_rec.value, sig_rec.keydata);
    } else if (parseWitnessProgram(script_pubkey)) |wp| {
        final_witness = try finalizeWitnessProgram(allocator, m, wp, expected_sighash, all_resolved, ctx);
    } else if (isP2sh(script_pubkey)) {
        const rs = m.find(psbt.input_key.REDEEM_SCRIPT) orelse return error.NonStandardScript;
        const redeem = rs.value;
        if (parseWitnessProgram(redeem)) |rwp| {
            final_witness = try finalizeWitnessProgram(allocator, m, rwp, expected_sighash, all_resolved, ctx);
            final_script_sig = try buildSinglePush(allocator, redeem);
        } else if (parseMultisig(redeem) != null) {
            final_script_sig = try buildMultisigScriptSig(allocator, m, redeem, expected_sighash, redeem, ctx, allow_single_bug);
        } else {
            return error.NonStandardScript;
        }
    } else if (parseMultisig(script_pubkey) != null) {
        final_script_sig = try buildMultisigScriptSig(allocator, m, script_pubkey, expected_sighash, null, ctx, allow_single_bug);
    } else {
        return error.NonStandardScript;
    }

    try bitcoinscript.verifyScript(
        allocator,
        final_script_sig orelse &.{},
        script_pubkey,
        final_witness orelse &.{},
        bitcoinscript.ScriptFlags.standard,
        ctx,
    );

    const new_map = try rebuildInputMap(allocator, m, final_script_sig, final_witness);
    var old = ps.inputs[index];
    ps.inputs[index] = new_map;
    old.deinit(allocator);
}

pub const FinalizeSetupError = Allocator.Error || psbt.UnsignedTxError || bitcointx.precomputed.PrecomputedError;

/// Finalizes every input of `ps` it can, mutating `ps.inputs` in place
/// (module doc comment: `Psbt.inputs` is a slice, so mutation through this
/// by-value `ps` parameter is visible to the caller's own `Psbt`). Returns
/// one `?InputFinalizeError` per input, in input order -- `null` for a
/// finalized (or already-finalized) input, the specific typed reason
/// otherwise. Never all-or-nothing: an unfinalizable non-standard input
/// doesn't block the rest.
pub fn finalize(allocator: Allocator, ps: psbt.Psbt, options: FinalizeOptions) FinalizeSetupError![]?InputFinalizeError {
    var utx = try ps.unsignedTx(allocator);
    defer utx.deinit(allocator);

    const n = ps.inputs.len;
    const spent = try allocator.alloc(bitcointx.TxOut, n);
    defer allocator.free(spent);
    const resolved = try allocator.alloc(bool, n);
    defer allocator.free(resolved);
    // A UTXO that fails to BIND to its input is a different thing from one
    // that is absent or unparseable: it is an active claim that was refuted,
    // so it is reported under its own name instead of collapsing to
    // `MissingUtxo`.
    const binding_err = try allocator.alloc(?UtxoBindingError, n);
    defer allocator.free(binding_err);

    for (ps.inputs, 0..) |m, i| {
        binding_err[i] = null;
        const so = spentOutputFor(allocator, m, utx, i, options.require_non_witness_utxo) catch |e| blk: {
            switch (e) {
                error.UtxoOutpointMismatch => binding_err[i] = error.UtxoOutpointMismatch,
                error.UtxoFieldsDisagree => binding_err[i] = error.UtxoFieldsDisagree,
                error.AmountOutOfRange => binding_err[i] = error.AmountOutOfRange,
                error.MissingNonWitnessUtxo => binding_err[i] = error.MissingNonWitnessUtxo,
                else => {},
            }
            break :blk null;
        };
        if (so) |v| {
            spent[i] = v;
            resolved[i] = true;
        } else {
            spent[i] = .{ .value = 0, .script_pubkey = &.{} };
            resolved[i] = false;
        }
    }
    var all_resolved = true;
    for (resolved) |r| {
        if (!r) {
            all_resolved = false;
            break;
        }
    }

    // The sighash cache, once per transaction and before the loop — the
    // reason the loop below is linear in the number of inputs rather than
    // quadratic. Measured before this existed (A1 P1, 2026-09-06): every
    // input built its own `TxContext` with `precomputed = null`, so a
    // 614 kB transaction of 8 192 inputs cost 25.9 s of sighashing where
    // the cache costs 10 ms. The BIP341 half needs every spent output; when
    // one is unresolved the placeholder zeros in `spent` must not be baked
    // into a cache (a taproot input's sighash would then be WRONG rather
    // than merely uncached), so only the BIP143 half — a function of the
    // transaction alone — is built then, and taproot inputs, which
    // `finalizeWitnessProgram` refuses without `all_resolved` anyway, fall
    // back to the uncached, byte-exact path.
    const precomputed = try bitcointx.PrecomputedTransactionData.init(allocator, utx, if (all_resolved) spent else null);

    const results = try allocator.alloc(?InputFinalizeError, n);
    for (0..n) |i| {
        results[i] = if (finalizeOneInput(allocator, ps, utx, spent, resolved, binding_err, all_resolved, precomputed, i, options)) |_| null else |e| e;
    }
    return results;
}

// ── Transaction Extractor ────────────────────────────────────────────────

pub const ExtractError = error{
    /// Some input has neither `FINAL_SCRIPTSIG` nor `FINAL_SCRIPTWITNESS`
    /// (BIP174: the Extractor "must not modify the PSBT" if not every input
    /// is complete -- surfaced here as a typed refusal rather than a
    /// partial `Transaction`).
    InputNotFinalized,
} || Allocator.Error || psbt.UnsignedTxError || WitnessStackError;

/// Splices every input's finalized scriptSig/scriptWitness into the
/// unsigned transaction, producing a network-ready `bitcointx.Transaction`
/// (caller owns it, `.deinit`). Requires every input finalized.
pub fn extract(allocator: Allocator, ps: psbt.Psbt) ExtractError!bitcointx.Transaction {
    var utx = try ps.unsignedTx(allocator);
    defer utx.deinit(allocator);

    const n = ps.inputs.len;
    // `parse` and `combine` keep the maps and the transaction's inputs in step; a `Psbt` built by hand may not.
    if (utx.vin.len != n) return error.MissingRequiredField;
    const vin = try allocator.alloc(bitcointx.TxIn, n);
    errdefer allocator.free(vin);
    var any_witness = false;
    for (ps.inputs, 0..) |m, i| {
        const fs = m.find(psbt.input_key.FINAL_SCRIPTSIG);
        const fw = m.find(psbt.input_key.FINAL_SCRIPTWITNESS);
        if (fs == null and fw == null) return error.InputNotFinalized;
        if (fw != null) any_witness = true;
        vin[i] = .{
            .prevout = utx.vin[i].prevout,
            .script_sig = if (fs) |r| r.value else &.{},
            .sequence = utx.vin[i].sequence,
        };
    }

    const vout = try allocator.alloc(bitcointx.TxOut, utx.vout.len);
    errdefer allocator.free(vout);
    for (utx.vout, 0..) |v, i| vout[i] = v;

    var witness: []bitcointx.Witness = &.{};
    if (any_witness) {
        var list: std.ArrayList(bitcointx.Witness) = .empty;
        errdefer {
            for (list.items) |w| allocator.free(w.items);
            list.deinit(allocator);
        }
        for (ps.inputs) |m| {
            if (m.find(psbt.input_key.FINAL_SCRIPTWITNESS)) |r| {
                try list.append(allocator, .{ .items = try decodeWitnessStack(allocator, r.value) });
            } else {
                try list.append(allocator, .{ .items = &.{} });
            }
        }
        witness = try list.toOwnedSlice(allocator);
    }

    return .{
        .version = utx.version,
        .vin = vin,
        .vout = vout,
        .witness = witness,
        .locktime = utx.locktime,
        .has_witness = any_witness,
    };
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

test "parseMultisig recognizes a 2-of-3 OP_CHECKMULTISIG script" {
    const pk1 = [_]u8{0x02} ++ @as([32]u8, @splat(0xaa));
    const pk2 = [_]u8{0x03} ++ @as([32]u8, @splat(0xbb));
    const pk3 = [_]u8{0x02} ++ @as([32]u8, @splat(0xcc));
    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(testing.allocator);
    try script.append(testing.allocator, 0x52); // OP_2
    for ([_][]const u8{ &pk1, &pk2, &pk3 }) |pk| {
        try script.append(testing.allocator, 33);
        try script.appendSlice(testing.allocator, pk);
    }
    try script.append(testing.allocator, 0x53); // OP_3
    try script.append(testing.allocator, 0xae); // OP_CHECKMULTISIG

    const ms = parseMultisig(script.items) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 2), ms.m);
    try testing.expectEqual(@as(u8, 3), ms.n);
    try testing.expectEqualSlices(u8, &pk1, ms.pubkeys[0]);
    try testing.expectEqualSlices(u8, &pk3, ms.pubkeys[2]);
}

test "parseMultisig rejects a non-multisig script" {
    try testing.expect(parseMultisig(&.{ 0x76, 0xa9, 0x88, 0xac }) == null);
    try testing.expect(parseMultisig(&.{}) == null);
}

test "parseWitnessProgram: P2WPKH and P2WSH shapes" {
    var p2wpkh = [_]u8{ 0x00, 0x14 } ++ @as([20]u8, @splat(0xaa));
    const wp1 = parseWitnessProgram(&p2wpkh) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 0), wp1.version);
    try testing.expectEqual(@as(usize, 20), wp1.program.len);

    var p2wsh = [_]u8{ 0x00, 0x20 } ++ @as([32]u8, @splat(0xbb));
    const wp2 = parseWitnessProgram(&p2wsh) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 0), wp2.version);
    try testing.expectEqual(@as(usize, 32), wp2.program.len);

    try testing.expect(parseWitnessProgram(&.{ 0x76, 0xa9 }) == null);
    _ = &p2wpkh;
    _ = &p2wsh;
}

test "parseWitnessProgram: BIP141's extremes (2- and 40-octet programs, version 16) are witness programs" {
    // Mutation run 2026-10-05: each bound could move by one unnoticed.
    var v16_min = [_]u8{ 0x60, 0x02, 0xaa, 0xbb };
    const wp = parseWitnessProgram(&v16_min) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 16), wp.version);
    try testing.expectEqual(@as(usize, 2), wp.program.len);
    var v1_max = [_]u8{ 0x51, 40 } ++ @as([40]u8, @splat(0xcc));
    try testing.expectEqual(@as(usize, 40), (parseWitnessProgram(&v1_max) orelse return error.TestUnexpectedResult).program.len);
    try testing.expect(parseWitnessProgram(&([_]u8{ 0x51, 41 } ++ @as([41]u8, @splat(0xcc)))) == null);
    _ = &v16_min;
    _ = &v1_max;
}

test "parseMultisig refuses m > n, bytes after OP_CHECKMULTISIG, and a 17th key" {
    // Mutation run 2026-10-05: none of the three refusals had a test.
    const pk = [_]u8{0x02} ++ @as([32]u8, @splat(0xaa));
    const a = testing.allocator;
    var s: std.ArrayList(u8) = .empty;
    defer s.deinit(a);
    // OP_3 <pk> <pk> OP_2 OP_CHECKMULTISIG: m = n + 1.
    try s.append(a, 0x53);
    for (0..2) |_| {
        try s.append(a, 33);
        try s.appendSlice(a, &pk);
    }
    try s.appendSlice(a, &.{ 0x52, 0xae });
    try testing.expect(parseMultisig(s.items) == null);
    // OP_2 <pk> <pk> OP_2 OP_CHECKMULTISIG OP_NOP: trailing opcode.
    s.items[0] = 0x52;
    try testing.expect(parseMultisig(s.items) != null); // control
    try s.append(a, 0x61);
    try testing.expect(parseMultisig(s.items) == null);
    // OP_1 <17 keys> OP_16 OP_CHECKMULTISIG.
    s.clearRetainingCapacity();
    try s.append(a, 0x51);
    for (0..17) |_| {
        try s.append(a, 33);
        try s.appendSlice(a, &pk);
    }
    try s.appendSlice(a, &.{ 0x60, 0xae });
    try testing.expect(parseMultisig(s.items) == null);
}

test "decodeWitnessStack: an empty stack and a stack of one empty item decode" {
    // Mutation run 2026-10-05: the count bound's edge (`>` vs `>=`) was unpinned.
    const empty = try decodeWitnessStack(testing.allocator, &.{0x00});
    defer testing.allocator.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
    const one = try decodeWitnessStack(testing.allocator, &.{ 0x01, 0x00 });
    defer testing.allocator.free(one);
    try testing.expectEqual(@as(usize, 1), one.len);
    try testing.expectEqual(@as(usize, 0), one[0].len);
}

test "appendPush: minimal-push encoding, including the empty (OP_0) dummy" {
    const allocator = testing.allocator;
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(allocator);
        try appendPush(&buf, allocator, &.{});
        try testing.expectEqualSlices(u8, &.{0x00}, buf.items);
    }
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(allocator);
        const data = @as([33]u8, @splat(0xab));
        try appendPush(&buf, allocator, &data);
        try testing.expectEqual(@as(u8, 33), buf.items[0]);
        try testing.expectEqual(@as(usize, 34), buf.items.len);
    }
}

test "encodeWitnessStack / decodeWitnessStack round-trip" {
    const allocator = testing.allocator;
    const items = [_][]const u8{ "sig", "pubkey", &.{} };
    const enc = try encodeWitnessStack(allocator, &items);
    defer allocator.free(enc);
    const dec = try decodeWitnessStack(allocator, enc);
    defer allocator.free(dec);
    try testing.expectEqual(@as(usize, 3), dec.len);
    try testing.expectEqualSlices(u8, "sig", dec[0]);
    try testing.expectEqualSlices(u8, "pubkey", dec[1]);
    try testing.expectEqual(@as(usize, 0), dec[2].len);
}

test "hostile: decodeWitnessStack rejects a count exceeding remaining bytes, no over-allocation" {
    // CompactSize count = 0xff-class claiming ~2^64 items, nothing follows.
    const bytes = [_]u8{0xff} ++ @as([8]u8, @splat(0xff));
    try testing.expectError(error.Truncated, decodeWitnessStack(testing.allocator, &bytes));
}

test "hostile: the count-vs-remaining-bytes guard fires BEFORE any per-item allocation (A1 F9)" {
    // count = 5, but only 2 bytes follow (exactly room for one minimal
    // 1-byte item). The doc comment's promise is "rejected before any
    // per-item allocation" -- the test above can't tell that apart from
    // "rejected once the loop's own per-item decode eventually runs out of
    // bytes", because a `count` with ZERO bytes following fails on the
    // very first per-item read either way. This shape has one real item
    // available, so without the guard the loop would decode AND ALLOCATE
    // for that first item before failing on the second. A `FailingAllocator`
    // that refuses the very first allocation turns "did an allocation
    // happen" into an observable pass/fail: with the guard, `count(5) >
    // remaining(2)` trips before the loop ever touches the allocator, so
    // `error.Truncated` comes back with zero allocations attempted -- an
    // allocator that fails on attempt #0 would otherwise surface as
    // `error.OutOfMemory`, not `error.Truncated`.
    const bytes = [_]u8{ 0x05, 0x01, 0xaa };
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.Truncated, decodeWitnessStack(failing.allocator(), &bytes));
    try testing.expectEqual(@as(usize, 0), failing.allocations);
}

test "hostile: decodeWitnessStack rejects trailing bytes after a complete stack" {
    const allocator = testing.allocator;
    const items = [_][]const u8{"x"};
    const enc = try encodeWitnessStack(allocator, &items);
    defer allocator.free(enc);
    var padded = try allocator.alloc(u8, enc.len + 1);
    defer allocator.free(padded);
    @memcpy(padded[0..enc.len], enc);
    padded[enc.len] = 0xff;
    try testing.expectError(error.TrailingBytes, decodeWitnessStack(allocator, padded));
}

// ── tests: whole-module mutation run additions (the private recognisers) ──

test "isP2pkh / isP2sh: every template byte and the exact length are required" {
    const hash: [20]u8 = @splat(0x11);
    const p2pkh = [_]u8{ 0x76, 0xa9, 0x14 } ++ hash ++ [_]u8{ 0x88, 0xac };
    try testing.expect(isP2pkh(&p2pkh));
    for ([_]usize{ 0, 1, 2, 23, 24 }) |i| {
        var s = p2pkh;
        s[i] ^= 1;
        try testing.expect(!isP2pkh(&s));
    }
    try testing.expect(!isP2pkh(&(p2pkh ++ [_]u8{0}))); // 26 bytes, every template byte still in place
    try testing.expect(!isP2pkh(p2pkh[0..24]));

    const p2sh = [_]u8{ 0xa9, 0x14 } ++ hash ++ [_]u8{0x87};
    try testing.expect(isP2sh(&p2sh));
    for ([_]usize{ 0, 1, 22 }) |i| {
        var s = p2sh;
        s[i] ^= 1;
        try testing.expect(!isP2sh(&s));
    }
    try testing.expect(!isP2sh(&(p2sh ++ [_]u8{0})));
    try testing.expect(!isP2sh(p2sh[0..22]));
}

test "parseWitnessProgram and smallInt: version, push length and total length bounds" {
    const wpkh = [_]u8{ 0x00, 0x14 } ++ @as([20]u8, @splat(0x22));
    const p = parseWitnessProgram(&wpkh).?;
    try testing.expectEqual(@as(u8, 0), p.version);
    try testing.expectEqual(@as(usize, 20), p.program.len);
    try testing.expectEqual(@as(u8, 1), parseWitnessProgram(&([_]u8{ 0x51, 0x20 } ++ @as([32]u8, @splat(1)))).?.version);
    try testing.expectEqual(@as(u8, 16), parseWitnessProgram(&.{ 0x60, 0x02, 0xaa, 0xbb }).?.version); // OP_16, shortest program
    try testing.expect(parseWitnessProgram(&([_]u8{ 0x00, 40 } ++ @as([40]u8, @splat(3)))) != null); // longest program, 42 bytes
    try testing.expect(parseWitnessProgram(&([_]u8{ 0x00, 41 } ++ @as([41]u8, @splat(3)))) == null);
    try testing.expect(parseWitnessProgram(&.{ 0x50, 0x02, 0xaa, 0xbb }) == null); // OP_RESERVED is not a version
    try testing.expect(parseWitnessProgram(&.{ 0x61, 0x02, 0xaa, 0xbb }) == null);
    try testing.expect(parseWitnessProgram(&.{ 0x00, 0x01, 0xaa }) == null); // 1-byte program
    try testing.expect(parseWitnessProgram(&.{ 0x00, 0x03, 0xaa, 0xbb }) == null); // push length disagrees with the script length
    // Scripts too short to hold a push length byte at all.
    try testing.expect(parseWitnessProgram(&.{}) == null);
    try testing.expect(parseWitnessProgram(&.{0x00}) == null);
    try testing.expect(parseWitnessProgram(&.{ 0x00, 0x02 }) == null);

    try testing.expectEqual(@as(?u8, null), smallInt(0x50));
    try testing.expectEqual(@as(?u8, 1), smallInt(0x51));
    try testing.expectEqual(@as(?u8, 16), smallInt(0x60));
    try testing.expectEqual(@as(?u8, null), smallInt(0x61));
}

test "parseMultisig: key push lengths, key count, the closing opcodes" {
    const k1 = [_]u8{0x02} ++ @as([32]u8, @splat(0x11));
    const k2 = [_]u8{0x03} ++ @as([32]u8, @splat(0x22));
    const ok = [_]u8{ 0x51, 33 } ++ k1 ++ [_]u8{33} ++ k2 ++ [_]u8{ 0x52, 0xae };
    const ms = parseMultisig(&ok).?;
    try testing.expectEqual(@as(u8, 1), ms.m);
    try testing.expectEqual(@as(u8, 2), ms.n);
    // an uncompressed (65-byte) key is fine; 32 and 34 bytes are not
    const k65 = [_]u8{0x04} ++ @as([64]u8, @splat(0x33));
    try testing.expect(parseMultisig(&([_]u8{ 0x51, 65 } ++ k65 ++ [_]u8{ 0x51, 0xae })) != null);
    try testing.expect(parseMultisig(&([_]u8{ 0x51, 34 } ++ k1 ++ [_]u8{0x00} ++ [_]u8{ 0x51, 0xae })) == null);
    try testing.expect(parseMultisig(&([_]u8{ 0x51, 32 } ++ @as([32]u8, @splat(0x44)) ++ [_]u8{ 0x51, 0xae })) == null);
    // OP_CHECKMULTISIGVERIFY is not OP_CHECKMULTISIG
    try testing.expect(parseMultisig(&([_]u8{ 0x51, 33 } ++ k1 ++ [_]u8{ 0x51, 0xaf })) == null);
    // declared n disagrees with the number of keys; m above n; trailing byte; nothing after the keys
    try testing.expect(parseMultisig(&([_]u8{ 0x51, 33 } ++ k1 ++ [_]u8{33} ++ k2 ++ [_]u8{ 0x53, 0xae })) == null);
    try testing.expect(parseMultisig(&([_]u8{ 0x53, 33 } ++ k1 ++ [_]u8{33} ++ k2 ++ [_]u8{ 0x52, 0xae })) == null);
    try testing.expect(parseMultisig(&(ok ++ [_]u8{0x00})) == null);
    try testing.expect(parseMultisig(&([_]u8{ 0x51, 33 } ++ k1)) == null);
}

test "appendPush: every push form, at its length boundaries" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Case = struct { data: []const u8, want: []const u8 };
    const cases = [_]Case{
        .{ .data = &.{}, .want = &.{0x00} },
        .{ .data = &.{0x05}, .want = &.{0x55} },
        .{ .data = &.{0x01}, .want = &.{0x51} },
        .{ .data = &.{0x10}, .want = &.{0x60} },
        .{ .data = &.{0x11}, .want = &.{ 0x01, 0x11 } },
        .{ .data = &.{0x00}, .want = &.{ 0x01, 0x00 } },
        .{ .data = &.{0x81}, .want = &.{0x4f} },
        .{ .data = &.{0x80}, .want = &.{ 0x01, 0x80 } },
    };
    for (cases) |c| {
        var buf: std.ArrayList(u8) = .empty;
        try appendPush(&buf, a, c.data);
        try testing.expectEqualSlices(u8, c.want, buf.items);
    }
    const Len = struct { n: usize, prefix: []const u8 };
    const lens = [_]Len{
        .{ .n = 75, .prefix = &.{75} },
        .{ .n = 76, .prefix = &.{ 0x4c, 76 } },
        .{ .n = 255, .prefix = &.{ 0x4c, 255 } },
        .{ .n = 256, .prefix = &.{ 0x4d, 0x00, 0x01 } },
        .{ .n = 65535, .prefix = &.{ 0x4d, 0xff, 0xff } },
        .{ .n = 65536, .prefix = &.{ 0x4e, 0x00, 0x00, 0x01, 0x00 } },
    };
    for (lens) |l| {
        const data = try a.alloc(u8, l.n);
        @memset(data, 0xa5);
        var buf: std.ArrayList(u8) = .empty;
        try appendPush(&buf, a, data);
        try testing.expectEqualSlices(u8, l.prefix, buf.items[0..l.prefix.len]);
        try testing.expectEqual(l.prefix.len + l.n, buf.items.len);
        try testing.expectEqualSlices(u8, data, buf.items[l.prefix.len..]);
    }
}

test "sighash helpers: an empty signature never matches and never hits the SINGLE bug" {
    try testing.expect(sighashMatches(&.{}, null));
    try testing.expect(!sighashMatches(&.{}, 1));
    try testing.expect(sighashMatches(&.{ 0x30, 0x01 }, 1));
    try testing.expect(!sighashMatches(&.{ 0x30, 0x02 }, 1));
    const vin = [_]bitcointx.TxIn{.{ .prevout = .{ .txid = @as([32]u8, @splat(0)), .vout = 0 }, .script_sig = &.{}, .sequence = 0 }};
    const tx: bitcointx.Transaction = .{ .version = 1, .vin = @constCast(&vin), .vout = &.{}, .witness = &.{}, .locktime = 0, .has_witness = false };
    const ctx: bitcoinscript.TxContext = .{ .tx = tx, .input_index = 0, .spent_outputs = &.{}, .precomputed = null };
    try testing.expect(!hitsSighashSingleBug(&.{}, ctx));
    try testing.expect(hitsSighashSingleBug(&.{ 0x30, 0x03 }, ctx)); // SINGLE, no output at index 0
    try testing.expect(hitsSighashSingleBug(&.{ 0x30, 0x83 }, ctx)); // SINGLE|ANYONECANPAY
    try testing.expect(!hitsSighashSingleBug(&.{ 0x30, 0x01 }, ctx));
}

test "findMatchingPartialSig: only PARTIAL_SIG records count" {
    const pubkey = [_]u8{0x02} ++ @as([32]u8, @splat(0x5a));
    var h: [20]u8 = undefined;
    ripemd160.hash160(&pubkey, &h);
    var recs = [_]psbt.Record{.{ .keytype = psbt.input_key.SHA256, .keydata = &pubkey, .value = &.{0x30} }};
    const m: psbt.Map = .{ .records = &recs };
    try testing.expect(findMatchingPartialSig(m, null, &h) == null);
    recs[0].keytype = psbt.input_key.PARTIAL_SIG;
    try testing.expect(findMatchingPartialSig(m, null, &h) != null);
}

test "parseTapLeaf: the single-key form and every multi_a threshold encoding" {
    const H = struct {
        fn tapLeaf(a: Allocator, n: usize, tail: []const u8) ![]u8 {
            var buf: std.ArrayList(u8) = .empty;
            for (0..n) |i| {
                try buf.append(a, 0x20);
                try buf.appendNTimes(a, @intCast(i + 1), 32);
                try buf.append(a, if (i == 0) 0xac else 0xba);
            }
            try buf.appendSlice(a, tail);
            return buf.items;
        }
    };
    const tapLeaf = H.tapLeaf;
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const single = try tapLeaf(a, 1, &.{});
    try testing.expectEqual(TapLeafShape{ .n = 1, .m = 1 }, parseTapLeaf(single).?);
    var bad0 = try a.dupe(u8, single);
    bad0[0] = 0x21;
    try testing.expect(parseTapLeaf(bad0) == null);
    var bad33 = try a.dupe(u8, single);
    bad33[33] = 0xad;
    try testing.expect(parseTapLeaf(bad33) == null);

    try testing.expectEqual(TapLeafShape{ .n = 2, .m = 2 }, parseTapLeaf(try tapLeaf(a, 2, &.{ 0x52, 0x9c })).?);
    try testing.expectEqual(TapLeafShape{ .n = 2, .m = 1 }, parseTapLeaf(try tapLeaf(a, 2, &.{ 0x51, 0x9c })).?); // OP_1 is the lowest small int
    try testing.expect(parseTapLeaf(try tapLeaf(a, 2, &.{ 0x52, 0x9d })) == null); // NUMEQUALVERIFY
    try testing.expect(parseTapLeaf(try tapLeaf(a, 1, &.{ 0x51, 0x9c })) == null); // one key is not multi_a
    try testing.expect(parseTapLeaf(try tapLeaf(a, 2, &.{ 0x53, 0x9c })) == null); // m > n
    // A second key element whose push byte is wrong ends the key run at one key.
    var wrong_push = try a.dupe(u8, try tapLeaf(a, 2, &.{ 0x52, 0x9c }));
    wrong_push[34] = 0x21;
    try testing.expect(parseTapLeaf(wrong_push) == null);
    // OP_16 needs 16 keys; the one-byte push form starts at 17 and ends at 127.
    try testing.expectEqual(TapLeafShape{ .n = 16, .m = 16 }, parseTapLeaf(try tapLeaf(a, 16, &.{ 0x60, 0x9c })).?);
    try testing.expect(parseTapLeaf(try tapLeaf(a, 16, &.{ 0x01, 0x10, 0x9c })) == null); // 16 must be OP_16
    try testing.expectEqual(TapLeafShape{ .n = 20, .m = 17 }, parseTapLeaf(try tapLeaf(a, 20, &.{ 0x01, 0x11, 0x9c })).?);
    try testing.expect(parseTapLeaf(try tapLeaf(a, 20, &.{ 0x01, 0x11, 0x9d })) == null);
    try testing.expectEqual(TapLeafShape{ .n = 127, .m = 127 }, parseTapLeaf(try tapLeaf(a, 127, &.{ 0x01, 0x7f, 0x9c })).?);
}
