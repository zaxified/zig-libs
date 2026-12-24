// SPDX-License-Identifier: MIT
//! `psbt` — BIP174 Partially Signed Bitcoin Transaction (PSBT) v0 and BIP370 v2: binary
//! (de)serialization plus the Combiner role. Parses untrusted PSBT bytes
//! fail-closed; see SPEC.md for the full threat model and scope cuts.
//!
//! ## Format (BIP174)
//!
//! `<psbt> := <magic> <global-map> <input-map>* <output-map>*` where
//! `<magic> = 0x70 0x73 0x62 0x74 0xFF` and each `<map>` is a sequence of
//! `<keylen><keytype+keydata><valuelen><valuedata>` records terminated by a
//! `0x00` byte. `<keytype>` is itself a minimally-encoded CompactSize
//! prefix of the key bytes; `<keydata>` is whatever follows it within the
//! key. In a version 0 PSBT the number of input/output maps is exactly the
//! unsigned transaction's `vin`/`vout` count (BIP174 gives no explicit count
//! field for either — the unsigned tx is the sole source of truth); a version 2
//! PSBT (BIP370, see `v2.zig`) has no unsigned tx and declares both counts in
//! its global map.
//!
//! ## Ownership / zero-copy
//!
//! Mirrors `bitcointx.tx`'s model: every `Record.keydata`/`.value` is a
//! **borrowed** slice into the buffer `parse` was called with (never
//! copied) — `bytes` must outlive the returned `Psbt`. `Map.deinit` frees
//! only the `records` array itself. `Psbt.deinit` frees the per-input/
//! per-output `Map` arrays too. Typed accessors that decode a nested
//! Bitcoin transaction (`Psbt.unsignedTx`, `inputNonWitnessUtxo`) return an
//! **owned** `bitcointx.Transaction` the caller must `.deinit()` — its own
//! byte content still borrows from the same original PSBT buffer.
//!
//! ## Known vs. unknown key types
//!
//! Known key types (see `global_key`/`input_key`/`output_key`) get
//! structural validation at parse time (the BIP's "no key data" /
//! pubkey-length / fixed-value-length rules — this is the security core,
//! see SPEC.md) plus a typed decode helper. Every other key type —
//! including `PROPRIETARY = 0xFC` at every scope — is opaque passthrough:
//! it lands in `Map.records` untouched and is reserialized byte-for-byte,
//! per BIP174's "must pass those key-value pairs through" requirement.
//!
//! ## Roles implemented
//!
//! `parse`/`serialize` (Creator/Updater's wire format), `combine`
//! (Combiner: union of key-value pairs, BIP174-example lexicographic
//! ordering, first-PSBT-wins on conflicting values), and — now that a
//! Script interpreter exists (`bitcoinscript`) — `finalize` (Input
//! Finalizer) and `extract` (Transaction Extractor), both in
//! `finalize.zig`: `finalize` assembles `FINAL_SCRIPTSIG`/
//! `FINAL_SCRIPTWITNESS` for the standard spend types, verifying every
//! candidate through `bitcoinscript.verifyScript` before accepting it and
//! clearing the now-consumed fields per BIP174; `extract` splices finalized
//! inputs into a network-ready `bitcointx.Transaction`. The **Signer** role
//! is still NOT implemented — it needs private-key custody and signing
//! policy this module has no opinion about; `PARTIAL_SIG`/`TAP_KEY_SIG`
//! records are expected to already be present by the time `finalize` runs.

const std = @import("std");
const Allocator = std.mem.Allocator;
const bitcointx = @import("bitcointx");
const appendCompactSize = bitcointx.tx.appendCompactSize;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "BIP174 Partially Signed Bitcoin Transaction (PSBT) v0 and BIP370 v2 — binary (de)serialization plus the Combiner (merge) role, over `bitcointx`.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant, // no shared/global state; every call is over caller-owned values
    .model_after = "BIP174 (Partially Signed Bitcoin Transaction Format v0, bitcoin/bips)",
    .deps = .{ "bitcointx", "bitcoinscript", "ripemd160", "bip340" },
};

// ── magic ────────────────────────────────────────────────────────────────

pub const magic = [_]u8{ 0x70, 0x73, 0x62, 0x74, 0xff };

// ── key type registries ─────────────────────────────────────────────────

pub const global_key = struct {
    pub const UNSIGNED_TX: u64 = 0x00;
    pub const XPUB: u64 = 0x01;
    /// BIP370 (PSBTv2): the transaction version, `<i32 LE>`.
    pub const TX_VERSION: u64 = 0x02;
    /// BIP370: the locktime used when no input requires one, `<u32 LE>`.
    pub const FALLBACK_LOCKTIME: u64 = 0x03;
    /// BIP370: the number of inputs, a CompactSize.
    pub const INPUT_COUNT: u64 = 0x04;
    /// BIP370: the number of outputs, a CompactSize.
    pub const OUTPUT_COUNT: u64 = 0x05;
    /// BIP370: one byte of `tx_modifiable` flags (bit 0 inputs, bit 1 outputs, bit 2 has SIGHASH_SINGLE).
    pub const TX_MODIFIABLE: u64 = 0x06;
    pub const VERSION: u64 = 0xfb;
    pub const PROPRIETARY: u64 = 0xfc;
};

pub const input_key = struct {
    pub const NON_WITNESS_UTXO: u64 = 0x00;
    pub const WITNESS_UTXO: u64 = 0x01;
    pub const PARTIAL_SIG: u64 = 0x02;
    pub const SIGHASH_TYPE: u64 = 0x03;
    pub const REDEEM_SCRIPT: u64 = 0x04;
    pub const WITNESS_SCRIPT: u64 = 0x05;
    pub const BIP32_DERIVATION: u64 = 0x06;
    pub const FINAL_SCRIPTSIG: u64 = 0x07;
    pub const FINAL_SCRIPTWITNESS: u64 = 0x08;
    /// `PSBT_IN_RIPEMD160` .. `PSBT_IN_HASH256` (BIP174): keydata is the hash,
    /// value is its preimage. See `PreimageKind`.
    pub const RIPEMD160: u64 = 0x0a;
    pub const SHA256: u64 = 0x0b;
    pub const HASH160: u64 = 0x0c;
    pub const HASH256: u64 = 0x0d;
    /// BIP370: the 32-byte txid of the spent transaction (wire byte order).
    pub const PREVIOUS_TXID: u64 = 0x0e;
    /// BIP370: the spent output index, `<u32 LE>`.
    pub const OUTPUT_INDEX: u64 = 0x0f;
    /// BIP370: the input's sequence number, `<u32 LE>` (absent: 0xffffffff).
    pub const SEQUENCE: u64 = 0x10;
    /// BIP370: a Unix-time lock the input requires, `<u32 LE>` >= 500000000.
    pub const REQUIRED_TIME_LOCKTIME: u64 = 0x11;
    /// BIP370: a block-height lock the input requires, `<u32 LE>` in 1..499999999.
    pub const REQUIRED_HEIGHT_LOCKTIME: u64 = 0x12;
    pub const PROPRIETARY: u64 = 0xfc;
    /// BIP371's taproot key-path signature (not part of BIP174 v0 proper —
    /// added here so `finalize.zig` can assemble a P2TR key-path witness;
    /// see its module doc comment). Value is the 64-byte BIP340 Schnorr
    /// signature, or 65 bytes with an explicit trailing sighash-type byte.
    pub const TAP_KEY_SIG: u64 = 0x13;
    /// BIP371: keydata `<xonlypubkey> <leafhash>`, value a 64/65-byte signature.
    pub const TAP_SCRIPT_SIG: u64 = 0x14;
    /// BIP371: keydata the control block, value `<script> <leaf version>`.
    pub const TAP_LEAF_SCRIPT: u64 = 0x15;
    /// BIP371: keydata an x-only key, value `<n> <leafhash>*n <fingerprint> <path>`.
    pub const TAP_BIP32_DERIVATION: u64 = 0x16;
    /// BIP371: the 32-byte x-only internal key.
    pub const TAP_INTERNAL_KEY: u64 = 0x17;
    /// BIP371: the 32-byte script-tree merkle root.
    pub const TAP_MERKLE_ROOT: u64 = 0x18;
    /// BIP373: keydata the 33-byte aggregate public key, value the participants' 33-byte keys.
    pub const MUSIG2_PARTICIPANT_PUBKEYS: u64 = 0x1a;
    /// BIP373: keydata `<participant 33><aggregate 33>[<leaf hash 32>]`, value a 66-byte public nonce.
    pub const MUSIG2_PUB_NONCE: u64 = 0x1b;
    /// BIP373: same keydata, value a 32-byte partial signature.
    pub const MUSIG2_PARTIAL_SIG: u64 = 0x1c;
};

pub const output_key = struct {
    pub const REDEEM_SCRIPT: u64 = 0x00;
    pub const WITNESS_SCRIPT: u64 = 0x01;
    pub const BIP32_DERIVATION: u64 = 0x02;
    /// BIP370: the output amount in satoshis, `<i64 LE>`.
    pub const AMOUNT: u64 = 0x03;
    /// BIP370: the output script (scriptPubKey).
    pub const SCRIPT: u64 = 0x04;
    /// BIP371 output fields: the internal key, the script tree
    /// (`{depth leaf-version script-len script}*`) and per-key derivations.
    pub const TAP_INTERNAL_KEY: u64 = 0x05;
    pub const TAP_TREE: u64 = 0x06;
    pub const TAP_BIP32_DERIVATION: u64 = 0x07;
    /// BIP373: keydata the 33-byte aggregate public key, value the participants' 33-byte keys.
    pub const MUSIG2_PARTICIPANT_PUBKEYS: u64 = 0x08;
    pub const PROPRIETARY: u64 = 0xfc;
};

// ── record / map model ──────────────────────────────────────────────────

/// One key-value record. `keytype` is the decoded (minimally-encoded)
/// CompactSize prefix of the key; `keydata` is whatever key bytes follow
/// it. Both `keydata` and `value` are borrowed (see module doc comment).
pub const Record = struct {
    keytype: u64,
    keydata: []const u8,
    value: []const u8,
};

/// One global/input/output map: records in **original wire order**
/// (preserved, not canonicalized — this is what makes `serialize` produce
/// a byte-exact round-trip of whatever order a real-world encoder used;
/// `combine` is the one place that re-sorts, matching BIP174's own
/// worked Combiner example).
pub const Map = struct {
    records: []Record,

    pub fn deinit(self: *Map, allocator: Allocator) void {
        allocator.free(self.records);
        self.* = undefined;
    }

    /// The first record of `keytype` with empty `keydata` — for the
    /// "no key data" singleton fields (UNSIGNED_TX, VERSION, WITNESS_UTXO,
    /// SIGHASH_TYPE, REDEEM_SCRIPT, WITNESS_SCRIPT, FINAL_SCRIPTSIG,
    /// FINAL_SCRIPTWITNESS at whichever scope they apply).
    pub fn find(self: Map, keytype: u64) ?Record {
        for (self.records) |r| {
            if (r.keytype == keytype and r.keydata.len == 0) return r;
        }
        return null;
    }

    /// The record of `keytype` whose `keydata` equals `keydata` exactly —
    /// for fields keyed by a pubkey (PARTIAL_SIG, BIP32_DERIVATION) or an
    /// xpub (global XPUB).
    pub fn findKeyed(self: Map, keytype: u64, keydata: []const u8) ?Record {
        for (self.records) |r| {
            if (r.keytype == keytype and std.mem.eql(u8, r.keydata, keydata)) return r;
        }
        return null;
    }

    /// Stores `rec`: replaces the value of the record with the same raw key,
    /// otherwise inserts it before the first record whose raw key sorts after
    /// it (so a map built only through `put` is in BIP174's key order, the
    /// order Bitcoin Core writes). `rec.keydata`/`rec.value` are stored as
    /// given, not copied -- the typed `set*` functions (see `update.zig`) own
    /// their buffers through an arena-like allocator, like `finalize`.
    /// `allocator` must be the one `records` was allocated with.
    pub fn put(self: *Map, allocator: Allocator, rec: Record) Allocator.Error!void {
        for (self.records) |*r| {
            if (keysEqual(r.*, rec)) {
                r.value = rec.value;
                return;
            }
        }
        var at: usize = self.records.len;
        for (self.records, 0..) |r, i| {
            if (lessThanKey({}, rec, r)) {
                at = i;
                break;
            }
        }
        const old_len = self.records.len;
        self.records = try allocator.realloc(self.records, old_len + 1);
        std.mem.copyBackwards(Record, self.records[at + 1 ..], self.records[at..old_len]);
        self.records[at] = rec;
    }
};

pub const Psbt = struct {
    global: Map,
    inputs: []Map,
    outputs: []Map,

    pub fn deinit(self: *Psbt, allocator: Allocator) void {
        self.global.deinit(allocator);
        for (self.inputs) |*m| m.deinit(allocator);
        allocator.free(self.inputs);
        for (self.outputs) |*m| m.deinit(allocator);
        allocator.free(self.outputs);
        self.* = undefined;
    }

    /// The unsigned transaction. Caller owns the returned `Transaction`
    /// (`.deinit`); its byte content still borrows from the buffer `parse`
    /// was called with. A version 0 PSBT decodes its `PSBT_GLOBAL_UNSIGNED_TX`;
    /// a version 2 PSBT (BIP370) has none, so the transaction is built from
    /// the version 2 fields (every scriptSig empty, `PSBT_IN_SEQUENCE` or
    /// 0xffffffff, the locktime of `lockTime`) and fails with
    /// `error.ConflictingLocktimes` when no locktime satisfies all inputs.
    /// Every `Psbt` this module hands back (from `parse` or `combine`) has
    /// the fields this needs; one built by hand without them (`Psbt` and `Map`
    /// are plain public structs) gets `error.MissingRequiredField` (version 2)
    /// or the `bitcointx` decode error of its transaction (version 0), never a panic.
    pub fn unsignedTx(self: Psbt, allocator: Allocator) UnsignedTxError!bitcointx.Transaction {
        if (self.global.find(global_key.UNSIGNED_TX)) |r| return bitcointx.deserialize(allocator, r.value);
        return v2.buildTx(allocator, self, false);
    }

    /// `PSBT_GLOBAL_VERSION`, or `null` if omitted (BIP174: version 0).
    /// `parse` accepts only 0 and 2 (BIP370); see `psbtVersion` for the
    /// effective version.
    pub fn version(self: Psbt) ?u32 {
        const r = self.global.find(global_key.VERSION) orelse return null;
        if (r.value.len != 4) return null; // a hand-built map; `parse` refuses it
        return std.mem.readInt(u32, r.value[0..4], .little);
    }

    /// The effective PSBT version: 0 when `PSBT_GLOBAL_VERSION` is omitted
    /// or 0, otherwise the declared value (2 for BIP370).
    pub fn psbtVersion(self: Psbt) u32 {
        return globalVersion(self.global);
    }
};

fn globalVersion(global: Map) u32 {
    const r = global.find(global_key.VERSION) orelse return 0;
    if (r.value.len != 4) return 0; // a hand-built map (`parse` refuses it): counts as omitted
    return std.mem.readInt(u32, r.value[0..4], .little);
}

/// What `Psbt.unsignedTx` can fail with: the decode of a version 0
/// `PSBT_GLOBAL_UNSIGNED_TX`, or (version 2) allocation and a locktime no
/// input set agrees on.
pub const UnsignedTxError = bitcointx.tx.DeserializeError || error{
    /// BIP370 §"Determining Lock Time": one input requires only a time lock
    /// and another only a height lock, so no `nLockTime` satisfies both.
    ConflictingLocktimes,
    /// A version 2 `Psbt` assembled by hand lacks a field BIP370 requires (`parse` never returns one).
    MissingRequiredField,
};

// ── BIP32 derivation value view (shared by XPUB / BIP32_DERIVATION) ────

/// `<4-byte fingerprint> <32-bit LE uint path element>*` — the value shape
/// shared by `PSBT_GLOBAL_XPUB`, `PSBT_IN_BIP32_DERIVATION`, and
/// `PSBT_OUT_BIP32_DERIVATION`. `parse` already validated `value.len >= 4`
/// and `(value.len - 4) % 4 == 0` for every record this view is built
/// from, so `at` never goes out of bounds.
pub const Bip32Path = struct {
    fingerprint: [4]u8,
    path_bytes: []const u8,

    pub fn len(self: Bip32Path) usize {
        return self.path_bytes.len / 4;
    }

    /// `i < len()`, the caller's part: unchecked beyond the slice bounds check, which ReleaseFast omits.
    pub fn at(self: Bip32Path, i: usize) u32 {
        return std.mem.readInt(u32, self.path_bytes[i * 4 ..][0..4], .little);
    }
};

/// `null` for a value of the wrong shape: `parse` and the setters never store one, but `Map` is a plain
/// public struct a caller can fill by hand.
fn decodeBip32Value(value: []const u8) ?Bip32Path {
    if (value.len < 4 or (value.len - 4) % 4 != 0) return null;
    var fp: [4]u8 = undefined;
    @memcpy(&fp, value[0..4]);
    return .{ .fingerprint = fp, .path_bytes = value[4..] };
}

/// Derivation info for `pubkey` under `PSBT_IN_BIP32_DERIVATION`.
pub fn inputBip32Derivation(m: Map, pubkey: []const u8) ?Bip32Path {
    const r = m.findKeyed(input_key.BIP32_DERIVATION, pubkey) orelse return null;
    return decodeBip32Value(r.value);
}

/// Derivation info for `pubkey` under `PSBT_OUT_BIP32_DERIVATION`.
pub fn outputBip32Derivation(m: Map, pubkey: []const u8) ?Bip32Path {
    const r = m.findKeyed(output_key.BIP32_DERIVATION, pubkey) orelse return null;
    return decodeBip32Value(r.value);
}

/// Derivation info for `xpub` (78-byte serialized extended public key)
/// under `PSBT_GLOBAL_XPUB`.
pub fn globalXpubDerivation(m: Map, xpub: []const u8) ?Bip32Path {
    const r = m.findKeyed(global_key.XPUB, xpub) orelse return null;
    return decodeBip32Value(r.value);
}

/// `PSBT_IN_SIGHASH_TYPE`, or `null` if omitted.
pub fn inputSighashType(m: Map) ?u32 {
    const r = m.find(input_key.SIGHASH_TYPE) orelse return null;
    if (r.value.len != 4) return null; // a hand-built map; `parse` refuses it
    return std.mem.readInt(u32, r.value[0..4], .little);
}

/// `PSBT_IN_TAP_KEY_SIG` (BIP371), or `null` if omitted. The raw 64/65-byte
/// value, unvalidated here -- `finalize.zig` is the only caller, and shape/
/// curve validity is `bitcoinscript.verifyScript`'s job to fail closed on,
/// not this accessor's.
pub fn inputTapKeySig(m: Map) ?[]const u8 {
    const r = m.find(input_key.TAP_KEY_SIG) orelse return null;
    return r.value;
}

/// `<64-bit LE int amount> <compact size scriptPubKeylen> <bytes scriptPubKey>`
/// decode for `PSBT_IN_WITNESS_UTXO`. Unlike the fields `parse` validates
/// structurally up front, this value's *shape* is only checked when this
/// accessor is actually called (see SPEC.md) — still always a typed
/// error, never a panic/OOB read, on malformed bytes.
pub const WitnessUtxoError = bitcointx.tx.CompactSizeError || error{TrailingBytes};

fn decodeWitnessUtxoValue(value: []const u8) WitnessUtxoError!bitcointx.TxOut {
    if (value.len < 8) return error.Truncated;
    const amount = std.mem.readInt(i64, value[0..8], .little);
    const r = try bitcointx.decodeCompactSize(value[8..]);
    const script_start = 8 + r.consumed;
    if (r.value > value.len - script_start) return error.Truncated;
    const script_len: usize = @intCast(r.value);
    if (script_start + script_len != value.len) return error.TrailingBytes;
    return .{ .value = amount, .script_pubkey = value[script_start .. script_start + script_len] };
}

/// `PSBT_IN_WITNESS_UTXO`, or `null` if omitted.
pub fn inputWitnessUtxo(m: Map) WitnessUtxoError!?bitcointx.TxOut {
    const r = m.find(input_key.WITNESS_UTXO) orelse return null;
    return try decodeWitnessUtxoValue(r.value);
}

/// `PSBT_IN_NON_WITNESS_UTXO`, or `null` if omitted. Caller owns the
/// returned `Transaction` (`.deinit`).
pub fn inputNonWitnessUtxo(m: Map, allocator: Allocator) bitcointx.tx.DeserializeError!?bitcointx.Transaction {
    const r = m.find(input_key.NON_WITNESS_UTXO) orelse return null;
    return try bitcointx.deserialize(allocator, r.value);
}

// ── low-level record/map codec ──────────────────────────────────────────

fn readBytes(bytes: []const u8, offset: *usize, n: u64) bitcointx.tx.CompactSizeError![]const u8 {
    const remaining: u64 = bytes.len - offset.*;
    if (n > remaining) return error.Truncated;
    const nu: usize = @intCast(n);
    const s = bytes[offset.* .. offset.* + nu];
    offset.* += nu;
    return s;
}

fn readCompactSizeAdvance(bytes: []const u8, offset: *usize) bitcointx.tx.CompactSizeError!u64 {
    const r = try bitcointx.decodeCompactSize(bytes[offset.*..]);
    offset.* += r.consumed;
    return r.value;
}

/// A key-value record that is shaped wrongly for its (known) key type. Raised
/// by `parse` for every record, and by the typed `set*` functions for the one
/// record they build, so a PSBT assembled through them always parses back.
pub const RecordError = error{
    /// A "no key data" field (see `Map.find`'s doc comment) has extra
    /// bytes in its key beyond the type byte.
    UnexpectedKeyData,
    /// A pubkey-keyed field's keydata is neither 33 (compressed) nor 65
    /// (uncompressed) bytes.
    InvalidPubkeyLength,
    /// A fixed-shape value (VERSION/SIGHASH_TYPE: exactly 4 bytes; XPUB/
    /// BIP32_DERIVATION: a 4-byte fingerprint plus a whole number of
    /// 4-byte path elements; the BIP371 key/signature/derivation values)
    /// doesn't match its required shape.
    InvalidFixedFieldLength,
    /// The keydata of a field whose key carries a fixed-size datum (a BIP371
    /// x-only key, key + leaf hash, control block; a BIP174 preimage hash) has
    /// the wrong size.
    InvalidKeyDataLength,
    /// `PSBT_OUT_TAP_TREE` is empty, has a leaf version with the low bit set or
    /// a depth above 128, or its leaves are not the depth-first listing of one
    /// complete binary tree (BIP371).
    InvalidTapTree,
    /// A BIP373 aggregate or participant key that is not a valid compressed curve point.
    InvalidPublicKey,
    /// `PSBT_IN_REQUIRED_TIME_LOCKTIME` below 500000000, or
    /// `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` of 0 or 500000000 and above (BIP370).
    InvalidLocktime,
    /// `PSBT_GLOBAL_VERSION` is present with a value other than 0 and 2.
    /// BIP174 §"Version 0": "Version 0 PSBTs must either omit PSBT_GLOBAL_VERSION
    /// or include it and set it to 0"; BIP370 defines 2 (1 is skipped). A PSBT
    /// that declares another version cannot be correctly interpreted and
    /// must be rejected rather than silently parsed as if it were v0.
    UnsupportedPsbtVersion,
};

pub const ParseError = bitcointx.tx.DeserializeError || RecordError || error{
    /// The first 5 bytes are not `0x70 0x73 0x62 0x74 0xff`.
    BadMagic,
    /// The same raw key (keytype + keydata) appears twice in one map.
    DuplicateKey,
    /// A version 0 PSBT's global map has no `PSBT_GLOBAL_UNSIGNED_TX` record.
    MissingUnsignedTx,
    /// A version 2 PSBT lacks a field BIP370 requires: `PSBT_GLOBAL_TX_VERSION`,
    /// `_INPUT_COUNT`, `_OUTPUT_COUNT`, an input's `PREVIOUS_TXID` or
    /// `OUTPUT_INDEX`, an output's `AMOUNT` or `SCRIPT`.
    MissingRequiredField,
    /// A field of the other PSBT version: `PSBT_GLOBAL_UNSIGNED_TX` in version 2,
    /// or any BIP370 field in version 0.
    FieldNotAllowedInVersion,
    /// The unsigned tx is BIP144 witness-serialized; BIP174 requires the
    /// old (non-witness) serialization here.
    UnsignedTxNotLegacySerialization,
    /// The unsigned tx has a non-empty scriptSig on some input; BIP174
    /// requires every input's scriptSig to be empty.
    UnsignedTxHasScriptSig,
};

fn parseMap(allocator: Allocator, bytes: []const u8, offset: *usize) ParseError!Map {
    var records: std.ArrayList(Record) = .empty;
    errdefer records.deinit(allocator);

    // The raw keys, for the duplicate check. They are sorted and compared with
    // their neighbours instead of going into a hash table: the file chooses
    // them, and against `std`'s fixed hash it could make a table cost the
    // square of the record count. A repeated key is reported ahead of any later
    // defect of the same map, so the check also runs on the error path.
    var keys: std.ArrayList([]const u8) = .empty;
    defer keys.deinit(allocator);

    readRecords(allocator, bytes, offset, &records, &keys) catch |e| {
        if (e != error.OutOfMemory and hasDuplicate(keys.items)) return error.DuplicateKey;
        return e;
    };
    if (hasDuplicate(keys.items)) return error.DuplicateKey;

    return .{ .records = try records.toOwnedSlice(allocator) };
}

fn readRecords(
    allocator: Allocator,
    bytes: []const u8,
    offset: *usize,
    records: *std.ArrayList(Record),
    keys: *std.ArrayList([]const u8),
) ParseError!void {
    while (true) {
        const keylen = try readCompactSizeAdvance(bytes, offset);
        if (keylen == 0) break; // 0x00 map separator
        const key = try readBytes(bytes, offset, keylen);
        try keys.append(allocator, key);

        const vallen = try readCompactSizeAdvance(bytes, offset);
        const value = try readBytes(bytes, offset, vallen);

        const kt = try bitcointx.decodeCompactSize(key);
        try records.append(allocator, .{
            .keytype = kt.value,
            .keydata = key[kt.consumed..],
            .value = value,
        });
    }
}

/// Key comparisons the duplicate checks made, counted in test builds only: a
/// test bounds it to pin that no record set makes them quadratic.
threadlocal var test_compares: usize = 0;

fn countCompare() void {
    if (@import("builtin").is_test) test_compares += 1;
}

fn lessThanBytes(_: void, a: []const u8, b: []const u8) bool {
    countCompare();
    return std.mem.lessThan(u8, a, b);
}

/// Whether two of `keys` are equal; reorders them.
fn hasDuplicate(keys: [][]const u8) bool {
    std.mem.sort([]const u8, keys, {}, lessThanBytes);
    var i: usize = 1;
    while (i < keys.len) : (i += 1) {
        if (std.mem.eql(u8, keys[i - 1], keys[i])) return true;
    }
    return false;
}

pub fn requireNoKeyData(r: Record) RecordError!void {
    if (r.keydata.len != 0) return error.UnexpectedKeyData;
}

fn requirePubkeyLen(r: Record) RecordError!void {
    if (r.keydata.len != 33 and r.keydata.len != 65) return error.InvalidPubkeyLength;
}

pub fn requireFixedValueLen(r: Record, n: usize) RecordError!void {
    if (r.value.len != n) return error.InvalidFixedFieldLength;
}

/// Lock times below this are block heights, at or above it Unix times (consensus).
const locktime_threshold: u32 = 500_000_000;

/// The CompactSize a count field holds, `null` unless it is minimally encoded and fills `value`.
fn countValue(value: []const u8) ?u64 {
    const r = bitcointx.decodeCompactSize(value) catch return null;
    if (r.consumed != value.len) return null;
    return r.value;
}

fn requireBip32ValueShape(r: Record) RecordError!void {
    if (r.value.len < 4 or (r.value.len - 4) % 4 != 0) return error.InvalidFixedFieldLength;
}

/// Structural check of one global-map record (what `parse` applies to each).
pub fn validateGlobalRecord(r: Record) RecordError!void {
    switch (r.keytype) {
        global_key.UNSIGNED_TX => try requireNoKeyData(r),
        global_key.VERSION => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 4);
            // BIP174 §"Version 0" / BIP370: 0 or 2 only.
            const v = std.mem.readInt(u32, r.value[0..4], .little);
            if (v != 0 and v != 2) return error.UnsupportedPsbtVersion;
        },
        global_key.XPUB => try requireBip32ValueShape(r),
        global_key.TX_VERSION, global_key.FALLBACK_LOCKTIME => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 4);
        },
        global_key.INPUT_COUNT, global_key.OUTPUT_COUNT => {
            try requireNoKeyData(r);
            _ = countValue(r.value) orelse return error.InvalidFixedFieldLength;
        },
        global_key.TX_MODIFIABLE => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 1);
        },
        else => {}, // unknown / PROPRIETARY -- opaque passthrough
    }
}

/// Structural check of one input-map record.
pub fn validateInputRecord(r: Record) RecordError!void {
    switch (r.keytype) {
        input_key.NON_WITNESS_UTXO,
        input_key.WITNESS_UTXO,
        input_key.REDEEM_SCRIPT,
        input_key.WITNESS_SCRIPT,
        input_key.FINAL_SCRIPTSIG,
        input_key.FINAL_SCRIPTWITNESS,
        => try requireNoKeyData(r),
        input_key.SIGHASH_TYPE => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 4);
        },
        input_key.PREVIOUS_TXID => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 32);
        },
        input_key.OUTPUT_INDEX, input_key.SEQUENCE => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 4);
        },
        input_key.REQUIRED_TIME_LOCKTIME => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 4);
            if (std.mem.readInt(u32, r.value[0..4], .little) < locktime_threshold) return error.InvalidLocktime;
        },
        input_key.REQUIRED_HEIGHT_LOCKTIME => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 4);
            const h = std.mem.readInt(u32, r.value[0..4], .little);
            if (h == 0 or h >= locktime_threshold) return error.InvalidLocktime;
        },
        input_key.PARTIAL_SIG => try requirePubkeyLen(r),
        input_key.BIP32_DERIVATION => {
            try requirePubkeyLen(r);
            try requireBip32ValueShape(r);
        },
        else => try bip371.validateInputRecord(r),
    }
}

/// Structural check of one output-map record.
pub fn validateOutputRecord(r: Record) RecordError!void {
    switch (r.keytype) {
        output_key.REDEEM_SCRIPT, output_key.WITNESS_SCRIPT, output_key.SCRIPT => try requireNoKeyData(r),
        output_key.AMOUNT => {
            try requireNoKeyData(r);
            try requireFixedValueLen(r, 8);
        },
        output_key.BIP32_DERIVATION => {
            try requirePubkeyLen(r);
            try requireBip32ValueShape(r);
        },
        else => try bip371.validateOutputRecord(r),
    }
}

fn validateGlobalMap(m: Map) RecordError!void {
    for (m.records) |r| try validateGlobalRecord(r);
}

fn validateInputMap(m: Map) RecordError!void {
    for (m.records) |r| try validateInputRecord(r);
}

fn validateOutputMap(m: Map) RecordError!void {
    for (m.records) |r| try validateOutputRecord(r);
}

const MapCounts = struct { inputs: usize, outputs: usize };

/// Version 0: the input/output map counts are the unsigned transaction's.
fn v0Counts(allocator: Allocator, global: Map) ParseError!MapCounts {
    for (global.records) |r| {
        if (r.keydata.len == 0 and isV2GlobalKey(r.keytype)) return error.FieldNotAllowedInVersion;
    }
    const utx_rec = global.find(global_key.UNSIGNED_TX) orelse return error.MissingUnsignedTx;
    // `bitcointx.deserialize` now refuses a BIP144-marked tx whose witness
    // stacks are all empty (`error.SuperfluousWitnessRecord`, wave-2 audit
    // finding `bitcointx` F3). An UNSIGNED tx's inputs never carry witness
    // data by definition (nothing has signed yet), so a witness-serialized
    // unsigned tx is EXACTLY that shape -- every occurrence of
    // `SuperfluousWitnessRecord` on this specific field means "should have
    // been legacy-serialized", the PSBT-level, BIP174-specific, officially
    // vectored `error.UnsignedTxNotLegacySerialization` this function
    // already raises below for the has_witness-but-nonempty case.
    // Translate it rather than pre-empting it with the generic tx-level
    // error, and rather than re-deriving the marker/flag ambiguity by
    // peeking at the raw bytes here: BIP174's own "0 inputs" vector shows
    // why that would be unsafe (a legacy 0-vin tx can coincidentally start
    // with the same two bytes as a marker+flag -- see `core_kat_test.zig`'s
    // `valid[5]` note), so only `bitcointx`'s own parser -- which resolves
    // the ambiguity by committing to the segwit path and running out of
    // bytes -- gets to decide.
    var utx = bitcointx.deserialize(allocator, utx_rec.value) catch |err| switch (err) {
        error.SuperfluousWitnessRecord => return error.UnsignedTxNotLegacySerialization,
        else => return err,
    };
    defer utx.deinit(allocator);
    for (utx.vin) |vin| {
        if (vin.script_sig.len != 0) return error.UnsignedTxHasScriptSig;
    }
    return .{ .inputs = utx.vin.len, .outputs = utx.vout.len };
}

fn isV2GlobalKey(keytype: u64) bool {
    return switch (keytype) {
        global_key.TX_VERSION, global_key.FALLBACK_LOCKTIME, global_key.INPUT_COUNT, global_key.OUTPUT_COUNT, global_key.TX_MODIFIABLE => true,
        else => false,
    };
}

/// Version 2 (BIP370): no unsigned transaction; the counts are explicit fields.
/// `remaining` is the number of bytes after the global map: every map is at least
/// its terminator byte, so a larger count is truncated input (never allocated for).
fn v2Counts(global: Map, remaining: usize) ParseError!MapCounts {
    if (global.find(global_key.UNSIGNED_TX) != null) return error.FieldNotAllowedInVersion;
    if (global.find(global_key.TX_VERSION) == null) return error.MissingRequiredField;
    const n_in = countValue((global.find(global_key.INPUT_COUNT) orelse return error.MissingRequiredField).value) orelse unreachable;
    const n_out = countValue((global.find(global_key.OUTPUT_COUNT) orelse return error.MissingRequiredField).value) orelse unreachable;
    if (n_in > remaining or n_out > remaining - n_in) return error.Truncated;
    return .{ .inputs = @intCast(n_in), .outputs = @intCast(n_out) };
}

/// Parses a whole PSBT buffer. Rejects on any structural or per-field
/// violation (see `ParseError`) — never panics on malformed/truncated/
/// adversarial bytes (see SPEC.md "Threat model").
pub fn parse(allocator: Allocator, bytes: []const u8) ParseError!Psbt {
    if (bytes.len < magic.len or !std.mem.eql(u8, bytes[0..magic.len], &magic)) return error.BadMagic;
    var offset: usize = magic.len;

    var global = try parseMap(allocator, bytes, &offset);
    errdefer global.deinit(allocator);
    try validateGlobalMap(global);

    const version_value = globalVersion(global);
    const counts: MapCounts = if (version_value == 0)
        try v0Counts(allocator, global)
    else
        try v2Counts(global, bytes.len - offset);
    const n_in = counts.inputs;
    const n_out = counts.outputs;

    var inputs: std.ArrayList(Map) = .empty;
    errdefer {
        for (inputs.items) |*m| m.deinit(allocator);
        inputs.deinit(allocator);
    }
    {
        var i: usize = 0;
        while (i < n_in) : (i += 1) {
            var m = try parseMap(allocator, bytes, &offset);
            errdefer m.deinit(allocator);
            try validateInputMap(m);
            try v2.checkInputMap(m, version_value);
            try inputs.append(allocator, m);
        }
    }

    var outputs: std.ArrayList(Map) = .empty;
    errdefer {
        for (outputs.items) |*m| m.deinit(allocator);
        outputs.deinit(allocator);
    }
    {
        var i: usize = 0;
        while (i < n_out) : (i += 1) {
            var m = try parseMap(allocator, bytes, &offset);
            errdefer m.deinit(allocator);
            try validateOutputMap(m);
            try v2.checkOutputMap(m, version_value);
            try outputs.append(allocator, m);
        }
    }

    if (offset != bytes.len) return error.TrailingBytes;

    return .{
        .global = global,
        .inputs = try inputs.toOwnedSlice(allocator),
        .outputs = try outputs.toOwnedSlice(allocator),
    };
}

// ── serialize ────────────────────────────────────────────────────────────

fn appendMap(buf: *std.ArrayList(u8), allocator: Allocator, m: Map) Allocator.Error!void {
    for (m.records) |r| {
        var kt_buf: [9]u8 = undefined;
        const kt_enc = bitcointx.encodeCompactSize(r.keytype, &kt_buf) catch unreachable;
        try appendCompactSize(buf, allocator, kt_enc.len + r.keydata.len);
        try buf.appendSlice(allocator, kt_enc);
        try buf.appendSlice(allocator, r.keydata);
        try appendCompactSize(buf, allocator, r.value.len);
        try buf.appendSlice(allocator, r.value);
    }
    try buf.append(allocator, 0x00);
}

/// Serializes `p` back to wire bytes. Records are emitted in each map's
/// stored order (see `Map`'s doc comment) — round-tripping a `parse`d PSBT
/// through `serialize` reproduces the original bytes exactly.
pub fn serialize(allocator: Allocator, p: Psbt) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, &magic);
    try appendMap(&buf, allocator, p.global);
    for (p.inputs) |m| try appendMap(&buf, allocator, m);
    for (p.outputs) |m| try appendMap(&buf, allocator, m);
    return buf.toOwnedSlice(allocator);
}

// ── combine (Combiner role) ─────────────────────────────────────────────

pub const CombineError = UnsignedTxError || error{
    /// The two PSBTs describe different transactions (BIP174: "A
    /// Combiner must not combine two different PSBTs"): their
    /// `PSBT_GLOBAL_UNSIGNED_TX` values differ, or (version 2) their unique ids
    /// (BIP370) do, or they are of different versions -- includes the
    /// degenerate case of a differing input/output map count.
    DifferentTransactions,
};

/// Static storage for a merged `PSBT_GLOBAL_TX_MODIFIABLE` byte: records borrow their value, so the combined flags
/// point into this table (every byte value, one entry each) instead of an allocation.
const modifiable_bytes: [256]u8 = blk: {
    var t: [256]u8 = undefined;
    for (&t, 0..) |*e, i| e.* = @intCast(i);
    break :blk t;
};

fn keysEqual(a: Record, b: Record) bool {
    return a.keytype == b.keytype and std.mem.eql(u8, a.keydata, b.keydata);
}

/// Byte-lexicographic order of the raw key (encoded keytype ++ keydata) —
/// matches BIP174's own worked Combiner example ("A combiner which orders
/// keys lexicographically"). CompactSize's width-by-value-range encoding
/// is such that no valid encoding is ever a proper byte-prefix of another
/// (single-byte types are all `< 0xfd`; wider forms are fixed-width per
/// width class), so comparing the encoded-type bytes first and falling
/// back to `keydata` on a tie is equivalent to comparing the full
/// concatenated key bytes lexicographically.
fn lessThanKey(_: void, a: Record, b: Record) bool {
    var abuf: [9]u8 = undefined;
    var bbuf: [9]u8 = undefined;
    const aenc = bitcointx.encodeCompactSize(a.keytype, &abuf) catch unreachable;
    const benc = bitcointx.encodeCompactSize(b.keytype, &bbuf) catch unreachable;
    const ord = std.mem.order(u8, aenc, benc);
    if (ord != .eq) return ord == .lt;
    return std.mem.lessThan(u8, a.keydata, b.keydata);
}

const Sourced = struct { record: Record, from_b: bool };

fn lessThanSourced(_: void, a: Sourced, b: Sourced) bool {
    countCompare();
    return lessThanKey({}, a.record, b.record);
}

/// Every record of `a`, and of `b` those whose key is new, in key order. By
/// sorting, not by a hash set: the keys come from the two files.
fn mergeMaps(allocator: Allocator, a: Map, b: Map) Allocator.Error!Map {
    var all: std.ArrayList(Sourced) = .empty;
    defer all.deinit(allocator);
    try all.ensureTotalCapacity(allocator, a.records.len + b.records.len);
    for (a.records) |r| all.appendAssumeCapacity(.{ .record = r, .from_b = false });
    for (b.records) |r| all.appendAssumeCapacity(.{ .record = r, .from_b = true });
    // Stable, so among equal keys `a`'s records stay first.
    std.mem.sort(Sourced, all.items, {}, lessThanSourced);

    var list: std.ArrayList(Record) = .empty;
    errdefer list.deinit(allocator);
    for (all.items, 0..) |s, i| {
        if (s.from_b and i != 0 and keysEqual(all.items[i - 1].record, s.record)) continue;
        try list.append(allocator, s.record);
    }
    return .{ .records = try list.toOwnedSlice(allocator) };
}

/// The Combiner role: merges `a` and `b` into one PSBT. Every key-value
/// pair from both is present in the result (BIP174: "must contain all of
/// the key-value pairs"), deduplicated by raw key (BIP174: "must remove
/// any duplicate key-value pairs"); on a genuine conflict (same key,
/// different value) `a`'s value wins -- BIP174 explicitly allows a
/// Combiner to "arbitrarily choose" here. Fails if `a`/`b` are not PSBTs
/// for the same transaction.
pub fn combine(allocator: Allocator, a: Psbt, b: Psbt) CombineError!Psbt {
    if (a.psbtVersion() != b.psbtVersion()) return error.DifferentTransactions;
    if (a.inputs.len != b.inputs.len or a.outputs.len != b.outputs.len) return error.DifferentTransactions;
    if (a.psbtVersion() == 2) {
        // BIP370: PSBTs are the same when their unique ids are (sequences can differ).
        const a_id = try v2.uniqueId(allocator, a);
        const b_id = try v2.uniqueId(allocator, b);
        if (!std.mem.eql(u8, &a_id, &b_id)) return error.DifferentTransactions;
    } else {
        // A `Psbt` built by hand may lack it; `parse` never returns one that does.
        const a_tx = a.global.find(global_key.UNSIGNED_TX) orelse return error.MissingRequiredField;
        const b_tx = b.global.find(global_key.UNSIGNED_TX) orelse return error.MissingRequiredField;
        if (!std.mem.eql(u8, a_tx.value, b_tx.value)) return error.DifferentTransactions;
    }

    var global = try mergeMaps(allocator, a.global, b.global);
    errdefer global.deinit(allocator);
    if (a.psbtVersion() == 2) {
        // BIP370 leaves the flags open; Bitcoin Core's `Merge` ANDs them (an absent field counts as 0, so a
        // PSBT that allows nothing stays closed) and ORs bit 2 (some signature uses SIGHASH_SINGLE).
        const fa = v2.txModifiable(a);
        const fb = v2.txModifiable(b);
        if (fa != null or fb != null) {
            const x = fa orelse 0;
            const y = fb orelse 0;
            const merged: u8 = (x & y & ~v2.has_sighash_single) | ((x | y) & v2.has_sighash_single);
            for (global.records) |*r| {
                if (r.keytype == global_key.TX_MODIFIABLE and r.keydata.len == 0) r.value = modifiable_bytes[merged..][0..1];
            }
        }
    }

    var inputs: std.ArrayList(Map) = .empty;
    errdefer {
        for (inputs.items) |*m| m.deinit(allocator);
        inputs.deinit(allocator);
    }
    {
        var i: usize = 0;
        while (i < a.inputs.len) : (i += 1) {
            try inputs.append(allocator, try mergeMaps(allocator, a.inputs[i], b.inputs[i]));
        }
    }

    var outputs: std.ArrayList(Map) = .empty;
    errdefer {
        for (outputs.items) |*m| m.deinit(allocator);
        outputs.deinit(allocator);
    }
    {
        var i: usize = 0;
        while (i < a.outputs.len) : (i += 1) {
            try outputs.append(allocator, try mergeMaps(allocator, a.outputs[i], b.outputs[i]));
        }
    }

    return .{
        .global = global,
        .inputs = try inputs.toOwnedSlice(allocator),
        .outputs = try outputs.toOwnedSlice(allocator),
    };
}

// ── Creator / Updater, BIP371 taproot fields, hash preimages, Base64 ────
//
// Implementations live in `update.zig` and `bip371.zig`; re-exported here so
// callers only need `@import("psbt")`.

pub const bip371 = @import("bip371.zig");
pub const v2 = @import("v2.zig");
const update = @import("update.zig");
pub const CreateError = update.CreateError;
pub const UpdateError = update.UpdateError;
pub const fromUnsignedTx = update.fromUnsignedTx;
pub const setGlobalXpub = update.setGlobalXpub;
pub const setInputNonWitnessUtxo = update.setInputNonWitnessUtxo;
pub const setInputWitnessUtxo = update.setInputWitnessUtxo;
pub const setInputPartialSig = update.setInputPartialSig;
pub const setInputSighashType = update.setInputSighashType;
pub const setInputRedeemScript = update.setInputRedeemScript;
pub const setInputWitnessScript = update.setInputWitnessScript;
pub const setInputBip32Derivation = update.setInputBip32Derivation;
pub const setOutputRedeemScript = update.setOutputRedeemScript;
pub const setOutputWitnessScript = update.setOutputWitnessScript;
pub const setOutputBip32Derivation = update.setOutputBip32Derivation;
pub const PreimageKind = update.PreimageKind;
pub const Preimage = update.Preimage;
pub const Preimages = update.Preimages;
pub const inputPreimages = update.inputPreimages;
pub const inputPreimage = update.inputPreimage;
pub const preimageMatches = update.preimageMatches;
pub const setInputPreimage = update.setInputPreimage;
pub const OwnedPsbt = update.OwnedPsbt;
pub const Base64Error = update.Base64Error;
pub const fromBase64 = update.fromBase64;
pub const toBase64 = update.toBase64;

// ── finalize / extract (Input Finalizer + Transaction Extractor) ───────
//
// Implementation lives in `finalize.zig` (its own module doc comment has
// the full scope/allocator-contract/threat-model story); re-exported here
// so callers only need `@import("psbt")`.

const finalize_mod = @import("finalize.zig");
pub const InputFinalizeError = finalize_mod.InputFinalizeError;
pub const UtxoBindingError = finalize_mod.UtxoBindingError;
pub const FinalizeSetupError = finalize_mod.FinalizeSetupError;
pub const ExtractError = finalize_mod.ExtractError;
pub const WitnessStackError = finalize_mod.WitnessStackError;
pub const FinalizeOptions = finalize_mod.FinalizeOptions;
pub const MAX_MONEY = finalize_mod.MAX_MONEY;
pub const finalize = finalize_mod.finalize;
pub const extract = finalize_mod.extract;
pub const encodeWitnessStack = finalize_mod.encodeWitnessStack;
pub const decodeWitnessStack = finalize_mod.decodeWitnessStack;

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

// dark-tests aggregator (CONVENTIONS.md §6 step 3) -- a bare @import of a
// sibling file does not pull its tests into the test binary on its own.
test {
    _ = @import("kat_vectors.zig");
    _ = @import("kat_test.zig");
    _ = finalize_mod;
    _ = @import("finalize_test.zig");
    _ = @import("core_kat_vectors.zig");
    _ = @import("core_kat_test.zig");
    _ = @import("regtest_kat_test.zig");
    _ = bip371;
    _ = v2;
    _ = update;
    _ = @import("bip_vectors.zig");
    _ = @import("bip370_vectors.zig");
    _ = @import("bip370_test.zig");
    _ = @import("update_test.zig");
    _ = @import("bip371_test.zig");
    _ = @import("finalize_taproot_test.zig");
    _ = @import("panic_test.zig");
}

test "meta.deps names bitcointx, bitcoinscript, ripemd160 and bip340" {
    try testing.expectEqual(@as(usize, 4), meta.deps.len);
    try testing.expect(std.mem.eql(u8, meta.deps[0], "bitcointx"));
    try testing.expect(std.mem.eql(u8, meta.deps[1], "bitcoinscript"));
    try testing.expect(std.mem.eql(u8, meta.deps[2], "ripemd160"));
    try testing.expect(std.mem.eql(u8, meta.deps[3], "bip340"));
}

test "rejects a buffer shorter than the magic" {
    try testing.expectError(error.BadMagic, parse(testing.allocator, &.{ 0x70, 0x73 }));
}

test "rejects the wrong magic" {
    try testing.expectError(error.BadMagic, parse(testing.allocator, &.{ 0x70, 0x73, 0x62, 0x74, 0xfe }));
}

test "hostile: empty global map (no unsigned tx) fails closed with MissingUnsignedTx" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try buf.appendSlice(testing.allocator, &magic);
    try buf.append(testing.allocator, 0x00); // empty global map
    try testing.expectError(error.MissingUnsignedTx, parse(testing.allocator, buf.items));
}

test "hostile: truncated map (keylen with no key bytes following) fails closed, no panic" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try buf.appendSlice(testing.allocator, &magic);
    try buf.append(testing.allocator, 0x05); // keylen=5, but nothing follows
    try testing.expectError(error.Truncated, parse(testing.allocator, buf.items));
}

test "hostile: vallen exceeding remaining bytes fails closed, no panic" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try buf.appendSlice(testing.allocator, &magic);
    try buf.append(testing.allocator, 0x01); // keylen=1
    try buf.append(testing.allocator, 0x00); // key = UNSIGNED_TX (type only)
    try buf.append(testing.allocator, 0xff); // vallen = 9-byte CompactSize form...
    try buf.appendSlice(testing.allocator, &(@as([8]u8, @splat(0xff)))); // ...claiming ~2^64 bytes
    try testing.expectError(error.Truncated, parse(testing.allocator, buf.items));
}

test "hostile: keylen of 0xff-class CompactSize with declared length far beyond buffer fails closed" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try buf.appendSlice(testing.allocator, &magic);
    try buf.append(testing.allocator, 0xfe); // keylen = 4-byte CompactSize form
    try buf.appendSlice(testing.allocator, &[_]u8{ 0xff, 0xff, 0xff, 0x7f }); // huge keylen
    try testing.expectError(error.Truncated, parse(testing.allocator, buf.items));
}

test "Map.find needs an empty keydata; findKeyed the exact keydata" {
    var recs = [_]Record{.{ .keytype = 7, .keydata = &.{1}, .value = &.{9} }};
    const m: Map = .{ .records = &recs };
    try std.testing.expect(m.find(7) == null);
    try std.testing.expect(m.findKeyed(7, &.{1}) != null);
    try std.testing.expect(m.findKeyed(7, &.{2}) == null);
}

test "validate*Record: key data on VERSION and a short output BIP32 derivation are refused" {
    try std.testing.expectError(error.UnexpectedKeyData, validateGlobalRecord(.{ .keytype = global_key.VERSION, .keydata = &.{1}, .value = &.{ 0, 0, 0, 0 } }));
    const pk: [33]u8 = [_]u8{0x02} ++ @as([32]u8, @splat(0x11));
    try std.testing.expectError(error.InvalidFixedFieldLength, validateOutputRecord(.{ .keytype = output_key.BIP32_DERIVATION, .keydata = &pk, .value = &.{ 1, 2, 3 } }));
    try validateOutputRecord(.{ .keytype = output_key.BIP32_DERIVATION, .keydata = &pk, .value = &.{ 1, 2, 3, 4 } });
}

test "mergeMaps sorts by raw key even when b's keys sort before a's" {
    const a = std.testing.allocator;
    var ra = [_]Record{.{ .keytype = 5, .keydata = &.{}, .value = &.{1} }};
    var rb = [_]Record{.{ .keytype = 3, .keydata = &.{}, .value = &.{2} }};
    var merged = try mergeMaps(a, .{ .records = &ra }, .{ .records = &rb });
    defer merged.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), merged.records.len);
    try std.testing.expectEqual(@as(u64, 3), merged.records[0].keytype);
    try std.testing.expectEqual(@as(u64, 5), merged.records[1].keytype);
}

test "combine: a differing output-map count is DifferentTransactions even when the unsigned tx bytes agree" {
    var g = [_]Record{.{ .keytype = global_key.UNSIGNED_TX, .keydata = &.{}, .value = &.{ 1, 2, 3 } }};
    var empty: [0]Record = .{};
    var outs = [_]Map{.{ .records = &empty }};
    const pa: Psbt = .{ .global = .{ .records = &g }, .inputs = &.{}, .outputs = &outs };
    const pb: Psbt = .{ .global = .{ .records = &g }, .inputs = &.{}, .outputs = &.{} };
    try std.testing.expectError(error.DifferentTransactions, combine(std.testing.allocator, pa, pb));
    try std.testing.expectError(error.DifferentTransactions, combine(std.testing.allocator, pb, pa));
}

// ── fuzz: parse never panics on an arbitrary attacker-supplied PSBT ──────
//
// A PSBT is a file two wallets exchange directly over an untrusted
// channel (BIP174's whole reason to exist). Plain random bytes after the
// 5-byte magic would almost always die on the very first CompactSize
// keylen -- so this harness builds a STRUCTURALLY valid skeleton (a real
// legacy, no-witness, no-scriptSig unsigned tx via `bitcointx.
// serializeLegacy`, so `n_in`/`n_out` come out non-degenerate and the
// input/output map loops actually run) and only randomizes the part that
// matters for THIS module: each map's key-value records, with the keytype
// biased toward the real registries (`global_key`/`input_key`/
// `output_key`) and the value bytes biased toward both the exact required
// shape and arbitrary lengths -- this is what drives `validateGlobalMap`/
// `validateInputMap`/`validateOutputMap`'s per-keytype shape checks
// (`requirePubkeyLen`/`requireFixedValueLen`/`requireBip32ValueShape`)
// instead of bouncing off the map-level CompactSize truncation checks
// every time.
/// `testkit.fuzz` — see that module for why a corpus entry is not the frame.
const tkfuzz = @import("testkit").fuzz;
const seed = tkfuzz.seedHex;

/// Scripts for the PSBT skeleton generator, in the format `Smith.slice` reads.
///
/// ⛔ This target BUILDS a PSBT rather than decoding one — a PSBT is
/// length-framed CompactSize records around a serialized transaction, so a
/// hand-written byte string dies at the first `keylen` and never reaches the
/// per-keytype validators the harness exists for. What comes out of the byte
/// draw is therefore the SCRIPT, read with a `testkit.fuzz.Cursor`:
///
///     NN            input count, 0..3
///     MM            output count, 0..3
///     …             consumed sequentially by the record generators below;
///                   the widths are branch-dependent, so the octets are a
///                   stream, not a fixed layout
///
/// A short script CYCLES rather than running out, so a four-octet seed is a
/// repeating pattern and the empty script reproduces the collapsed harness
/// exactly — which is why the last seed here is `""`.
const psbt_seeds = [_][]const u8{
    // ⛔ The empty script: 0 inputs, 0 outputs, no extra records, no
    // finalization. This is the ONE PSBT the harness built for its whole
    // existence — magic, an UNSIGNED_TX over a 0-in/0-out transaction, and a
    // map terminator. Kept deliberately.
    seed(""),
    // 1 in, 1 out, and NOTHING else — the smallest script whose PSBT actually
    // parses. Six octets: n_in, n_out, an empty global map, no finalization,
    // an empty input map, an empty output map.
    seed("010100000000"),
    // The same with a `FINAL_SCRIPTSIG` on the single input, which is what
    // makes `finalize`/`extract` reachable at all (see `appendFinalRecords`).
    seed("010100010000010000"),
    // 3 in, 3 out, all maps empty: the multi-map framing without a validator
    // firing on the way.
    seed("030300000000000000"),
    seed("0101" ++ "01" ++ "01" ++ "01" ++ "01" ++ "01"), // 1 in, 1 out, one known-keytype record each
    seed("0303" ++ "05" ++ "01" ++ "01" ++ "01" ++ "01" ++ "01" ++ "01"), // 3 in, 3 out, a full global map
    seed("0300" ++ "00" ++ "01" ++ "FF" ++ "20" ++ "AA"), // 3 in, 0 out, finalized with a 32-octet script
    seed("0102" ++ "02" ++ "00" ++ "FFFF" ++ "41" ++ "00" ++ "50"), // raw keytypes and a 65-octet keydata
    seed("0201" ++ "03" ++ "01" ++ "00" ++ "01" ++ "01" ++ "04"), // BIP32-shaped 16-octet values
    seed(strRepeat("AA55", 24)), // a repeating pattern the Cursor cycles over every branch
};

const fz = @import("fuzz_test.zig");
const ParseMark = fz.Marker(enum { refused, parsed, round_tripped, witness_decoded, finalized, extracted, typed_walked, tap_field_parsed, created });
const DamageMark = fz.Marker(enum { generated, damaged_refused, damaged_parsed, damaged_roundtrip, combined });

test "fuzz: parse never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzParse, .{ .corpus = &psbt_seeds });
}

test "fuzz driver: PSBT_FUZZ (parse)" {
    try fz.fuzz_driver.run(fuzzParseBody, .{ .prefix = "PSBT_FUZZ", .name = "psbt-parse" });
}

test "fuzz harness: parse, 400 seeds, reaches every outcome" {
    try ParseMark.reach(fuzzParseBody, "psbt-parse", 400);
}

test "fuzz driver: PSBT_FUZZ (damage)" {
    try fz.fuzz_driver.run(fuzzDamage, .{ .prefix = "PSBT_FUZZ", .name = "psbt-damage" });
}

test "fuzz harness: damage, 400 seeds, reaches every outcome" {
    try DamageMark.reach(fuzzDamage, "psbt-damage", 400);
}

/// A generated PSBT with 0-3 octets damaged and maybe truncated: `parse`
/// never panics; whatever it accepts re-serializes to exactly the bytes it
/// came from, and `combine` with itself is a fixpoint after one pass.
fn fuzzDamage(comptime S: type, src: *S, allocator: Allocator) anyerror!void {
    var script: [512]u8 = undefined;
    const n: usize = src.slice(&script);
    var cur: tkfuzz.Cursor = .{ .bytes = script[0..n] };
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    _ = buildFuzzPsbt(&buf, allocator, &cur) catch return;
    DamageMark.mark(.generated);

    const dmg = try allocator.alloc(u8, buf.items.len);
    defer allocator.free(dmg);
    const dn = fz.damage(src, dmg, buf.items);
    var ps = parse(allocator, dmg[0..dn]) catch {
        DamageMark.mark(.damaged_refused);
        return;
    };
    defer ps.deinit(allocator);
    DamageMark.mark(.damaged_parsed);
    const reser = try serialize(allocator, ps);
    defer allocator.free(reser);
    if (!std.mem.eql(u8, reser, dmg[0..dn])) return error.RoundTripNotByteExact;
    DamageMark.mark(.damaged_roundtrip);

    var c1 = combine(allocator, ps, ps) catch return;
    defer c1.deinit(allocator);
    const s1 = try serialize(allocator, c1);
    defer allocator.free(s1);
    var c2 = try combine(allocator, c1, c1);
    defer c2.deinit(allocator);
    const s2 = try serialize(allocator, c2);
    defer allocator.free(s2);
    if (!std.mem.eql(u8, s1, s2)) return error.CombineNotIdempotent;
    DamageMark.mark(.combined);
}

fn appendFuzzRecord(list: *std.ArrayList(u8), allocator: Allocator, keytype: u64, keydata: []const u8, value: []const u8) !void {
    var keytype_buf: [9]u8 = undefined;
    const kt_enc = bitcointx.encodeCompactSize(keytype, &keytype_buf) catch unreachable;
    try appendCompactSize(list, allocator, kt_enc.len + keydata.len);
    try list.appendSlice(allocator, kt_enc);
    try list.appendSlice(allocator, keydata);
    try appendCompactSize(list, allocator, value.len);
    try list.appendSlice(allocator, value);
}

/// Appends `n` Smith-driven pseudo-random records to `list`, biased toward
/// `known_keytypes` and toward the value shapes each keytype's validator
/// actually checks (a 33-byte pubkey keydata, a 4-or-4k-byte BIP32/fixed
/// value) -- with fully random keytype/keydata/value lengths some of the
/// time, so both the "valid shape" and "wrong shape" branches get hit.
fn appendFuzzedRecords(
    list: *std.ArrayList(u8),
    allocator: Allocator,
    cur: *tkfuzz.Cursor,
    known_keytypes: []const u64,
) !void {
    try appendFuzzedRecordsOpen(list, allocator, cur, known_keytypes);
    try list.append(allocator, 0x00); // map terminator
}

/// The same, without the terminating `0x00`, so a caller can append further
/// records of its own to the same map before closing it.
fn appendFuzzedRecordsOpen(
    list: *std.ArrayList(u8),
    allocator: Allocator,
    cur: *tkfuzz.Cursor,
    known_keytypes: []const u64,
) !void {
    const n = cur.ranged(0, 5);
    var i: u32 = 0;
    while (i < n) : (i += 1) {
        const keytype: u64 = if (cur.byte() & 1 == 1)
            known_keytypes[cur.ranged(0, @intCast(known_keytypes.len - 1))]
        else
            cur.word();

        var keydata_buf: [65]u8 = undefined;
        const keydata_len: usize = if (cur.byte() & 1 == 1)
            (if (cur.byte() & 1 == 1) @as(usize, 33) else 65) // pubkey-shaped
        else
            cur.ranged(0, @intCast(keydata_buf.len));
        for (keydata_buf[0..keydata_len]) |*b| b.* = cur.byte();

        var value_buf: [80]u8 = undefined;
        const value_len: usize = if (cur.byte() & 1 == 1)
            4 * (1 + cur.ranged(0, 4)) // BIP32/fixed-field-shaped: 4, 8, 12, ...
        else
            cur.ranged(0, @intCast(value_buf.len));
        for (value_buf[0..value_len]) |*b| b.* = cur.byte();

        try appendFuzzRecord(list, allocator, keytype, keydata_buf[0..keydata_len], value_buf[0..value_len]);
    }
}

/// Appends a `FINAL_SCRIPTSIG` and/or a `FINAL_SCRIPTWITNESS` to the input map
/// currently being written.
///
/// W2 A3 (F4) recorded that `decodeWitnessStack` is documented as taking
/// untrusted input ("one `extract` is asked to process directly after
/// `parse`") yet was not reachable from this harness at all, and that
/// `finalize`/`extract` -- the two roles that run a Script interpreter over
/// attacker-chosen bytes -- had zero fuzz coverage. The obstacle was in the
/// generator, not in the budget: the input keytypes it drew from were
/// `NON_WITNESS_UTXO`/`WITNESS_UTXO`/`PARTIAL_SIG`/`SIGHASH_TYPE`/
/// `BIP32_DERIVATION` and nothing else, so no input ever carried a final
/// field, `extract` returned `InputNotFinalized` at the first input every
/// time, and the witness decoder behind it could not be entered however long
/// the fuzzer ran.
fn appendFinalRecords(list: *std.ArrayList(u8), allocator: Allocator, cur: *tkfuzz.Cursor) !void {
    var script_buf: [64]u8 = undefined;
    const script_len: usize = cur.ranged(0, @intCast(script_buf.len));
    for (script_buf[0..script_len]) |*b| b.* = cur.byte();
    const script = script_buf[0..script_len];

    const with_sig = cur.byte() & 1 == 1;
    if (with_sig) {
        try appendFuzzRecord(list, allocator, input_key.FINAL_SCRIPTSIG, &.{}, script);
    }
    if (!with_sig or cur.byte() & 1 == 1) {
        // Half the time a well-formed witness-stack encoding, half the time
        // arbitrary octets: `decodeWitnessStack` has to survive both, and only
        // the first form gets past it into `extract`.
        if (cur.byte() & 1 == 1) {
            const items = [_][]const u8{ script, script[0..@min(script.len, 8)] };
            const enc = try encodeWitnessStack(allocator, items[0..cur.ranged(0, 2)]);
            defer allocator.free(enc);
            try appendFuzzRecord(list, allocator, input_key.FINAL_SCRIPTWITNESS, &.{}, enc);
        } else {
            try appendFuzzRecord(list, allocator, input_key.FINAL_SCRIPTWITNESS, &.{}, script);
        }
    }
}

/// Appends one well-shaped BIP371 / hash-preimage record (valid for its
/// keytype, so the BIP371 validators accept it) to the map being written.
/// Drawn from its OWN cursor, so adding it leaves every other draw of the
/// generator where it was. `output` selects the output-map keytypes.
fn appendShapedRecord(list: *std.ArrayList(u8), allocator: Allocator, cur: *tkfuzz.Cursor, output: bool) !void {
    var key32: [32]u8 = undefined;
    for (&key32) |*b| b.* = cur.byte();
    var sig: [65]u8 = undefined;
    for (&sig) |*b| b.* = cur.byte();
    const sig_len: usize = if (cur.byte() & 1 == 1) 64 else 65;

    // A BIP371 derivation value: n leaf hashes, a fingerprint, a path.
    var deriv: [1 + 64 + 4 + 12]u8 = undefined;
    const n_hashes: usize = cur.ranged(0, 2);
    const n_steps: usize = cur.ranged(0, 3);
    deriv[0] = @intCast(n_hashes);
    var dn: usize = 1;
    for (0..n_hashes * 32 + 4 + n_steps * 4) |_| {
        deriv[dn] = cur.byte();
        dn += 1;
    }

    if (output) {
        switch (cur.ranged(0, 2)) {
            0 => try appendFuzzRecord(list, allocator, output_key.TAP_INTERNAL_KEY, &.{}, &key32),
            1 => {
                // Depth-first listings of complete trees, and now and then a broken one.
                const leaf = [_]u8{ 0xc0, 0x01, 0x51 };
                var tree: std.ArrayList(u8) = .empty;
                defer tree.deinit(allocator);
                const depths: []const u8 = switch (cur.ranged(0, 4)) {
                    0 => &.{0},
                    1 => &.{ 1, 1 },
                    2 => &.{ 1, 2, 2 },
                    3 => &.{ 2, 2, 1 },
                    else => &.{ 1, 3 }, // incomplete
                };
                for (depths) |d| {
                    try tree.append(allocator, d);
                    try tree.appendSlice(allocator, &leaf);
                }
                try appendFuzzRecord(list, allocator, output_key.TAP_TREE, &.{}, tree.items);
            },
            else => try appendFuzzRecord(list, allocator, output_key.TAP_BIP32_DERIVATION, &key32, deriv[0..dn]),
        }
        return;
    }
    switch (cur.ranged(0, 7)) {
        0 => try appendFuzzRecord(list, allocator, input_key.TAP_INTERNAL_KEY, &.{}, &key32),
        1 => try appendFuzzRecord(list, allocator, input_key.TAP_MERKLE_ROOT, &.{}, &key32),
        2 => try appendFuzzRecord(list, allocator, input_key.TAP_KEY_SIG, &.{}, sig[0..sig_len]),
        3 => try appendFuzzRecord(list, allocator, input_key.TAP_SCRIPT_SIG, &(key32 ++ key32), sig[0..sig_len]),
        4 => {
            var cb: [33 + 96]u8 = undefined;
            for (&cb) |*b| b.* = cur.byte();
            const cb_len = 33 + 32 * cur.ranged(0, 3);
            try appendFuzzRecord(list, allocator, input_key.TAP_LEAF_SCRIPT, cb[0..cb_len], &.{ 0x51, 0xc0 });
        },
        5 => try appendFuzzRecord(list, allocator, input_key.TAP_BIP32_DERIVATION, &key32, deriv[0..dn]),
        6 => try appendFuzzRecord(list, allocator, input_key.SHA256, &key32, sig[0..cur.ranged(0, 65)]),
        else => try appendFuzzRecord(list, allocator, input_key.HASH160, key32[0..20], sig[0..cur.ranged(0, 65)]),
    }
}

/// The PSBT skeleton both `fuzzParse` and its corpus guard build, so the guard
/// cannot drift onto a different generator.
const FuzzPsbtShape = struct { n_in: usize, n_out: usize };

fn buildFuzzPsbt(buf: *std.ArrayList(u8), allocator: Allocator, cur: *tkfuzz.Cursor) !FuzzPsbtShape {
    const n_in: usize = cur.ranged(0, 3);
    const n_out: usize = cur.ranged(0, 3);

    var vin_buf: [3]bitcointx.TxIn = undefined;
    for (vin_buf[0..n_in]) |*vin| {
        vin.* = .{ .prevout = .{ .txid = @splat(0), .vout = 0 }, .script_sig = &.{}, .sequence = 0xffffffff };
    }
    var vout_buf: [3]bitcointx.TxOut = undefined;
    for (vout_buf[0..n_out]) |*vout| {
        vout.* = .{ .value = 0, .script_pubkey = &.{} };
    }
    const utx: bitcointx.Transaction = .{
        .version = 2,
        .vin = vin_buf[0..n_in],
        .vout = vout_buf[0..n_out],
        .witness = &.{},
        .locktime = 0,
        .has_witness = false,
    };
    const utx_bytes = try bitcointx.serializeLegacy(allocator, utx);
    defer allocator.free(utx_bytes);

    try buf.appendSlice(allocator, &magic);

    // Global map: the mandatory UNSIGNED_TX record, then fuzzed extras.
    try appendFuzzRecord(buf, allocator, global_key.UNSIGNED_TX, &.{}, utx_bytes);
    try appendFuzzedRecords(buf, allocator, cur, &.{ global_key.XPUB, global_key.VERSION, global_key.PROPRIETARY });

    // See the note below `parse`: without a `FINAL_SCRIPTSIG`/
    // `FINAL_SCRIPTWITNESS` on *every* input, `extract` refuses at the first
    // one and everything behind it stays unreachable.
    const finalize_them = cur.byte() & 1 == 1;
    var shape_cur: tkfuzz.Cursor = .{ .bytes = cur.bytes, .at = cur.bytes.len / 2 + 3 };
    var i: usize = 0;
    while (i < n_in) : (i += 1) {
        try appendFuzzedRecordsOpen(buf, allocator, cur, &.{
            input_key.NON_WITNESS_UTXO,     input_key.WITNESS_UTXO,     input_key.PARTIAL_SIG,
            input_key.SIGHASH_TYPE,         input_key.BIP32_DERIVATION, input_key.RIPEMD160,
            input_key.TAP_KEY_SIG,          input_key.TAP_SCRIPT_SIG,   input_key.TAP_LEAF_SCRIPT,
            input_key.TAP_BIP32_DERIVATION, input_key.TAP_INTERNAL_KEY,
        });
        if (shape_cur.byte() & 1 == 1) try appendShapedRecord(buf, allocator, &shape_cur, false);
        if (finalize_them) try appendFinalRecords(buf, allocator, cur);
        try buf.append(allocator, 0x00); // map terminator
    }
    i = 0;
    while (i < n_out) : (i += 1) {
        try appendFuzzedRecordsOpen(buf, allocator, cur, &.{ output_key.REDEEM_SCRIPT, output_key.BIP32_DERIVATION, output_key.TAP_INTERNAL_KEY, output_key.TAP_TREE, output_key.TAP_BIP32_DERIVATION });
        if (shape_cur.byte() & 1 == 1) try appendShapedRecord(buf, allocator, &shape_cur, true);
        try buf.append(allocator, 0x00); // map terminator
    }
    return .{ .n_in = n_in, .n_out = n_out };
}

fn fuzzParse(_: void, smith: *std.testing.Smith) !void {
    try fuzzParseBody(std.testing.Smith, smith, testing.allocator);
}

fn fuzzParseBody(comptime S: type, smith: *S, allocator: Allocator) anyerror!void {
    var script: [512]u8 = undefined;
    // ⚠ The script comes out of ONE `smith.slice` call, and it is the FIRST
    // draw. Every choice in this generator used to come from `smith` directly
    // — the input/output counts, the record counts, the keytypes, the keydata
    // and value lengths, `finalize_them`, the witness-stack bytes. All of them
    // collapse outside `--fuzz`: a ranged `Smith` draw reads eight octets as a
    // little-endian u64 and returns the range MINIMUM when fewer remain, and
    // `bool` is a 1-bit range. So this harness built exactly ONE PSBT for its
    // whole existence — magic, an UNSIGNED_TX over a **0-input, 0-output**
    // transaction, and a map terminator — with no input maps and no output
    // maps at all, `finalize_them` false, and `decodeWitnessStack` handed the
    // empty slice.
    //
    // ⛔⛔ And that one PSBT did not even PARSE. A legacy-serialized
    // transaction with zero inputs reads back as a BIP144 witness marker, so
    // `parse` returned `error.InvalidWitnessFlag` — measured 2026-09-07 — and
    // the `catch return` on the next line took every remaining statement of
    // this harness with it: `decodeWitnessStack`, `finalize`, `extract`, and
    // all four of the invariant assertions below (`FinalizeResultCountMismatch`,
    // `ExtractChangedInputCount`, `ExtractChangedOutputCount`,
    // `WitnessCountMismatch`). Every per-keytype validator the long comment
    // above this function describes, and the `finalize`/`extract` coverage the
    // W2 A3 (F4) note says was added, were unreachable — not because the
    // generator was too narrow, but because the harness never got past its
    // first call.
    //
    // Measured over the corpus above: **1 distinct PSBT, 0 input maps, 0
    // output maps, 0 records parsed and 0 finalizations before; 10 distinct
    // PSBTs, 17 input maps, 13 output maps, 3 records parsed and 2
    // finalizations after.**
    const n: usize = smith.slice(&script);
    var cur: tkfuzz.Cursor = .{ .bytes = script[0..n] };

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    const shape = buildFuzzPsbt(&buf, allocator, &cur) catch return;
    const n_in = shape.n_in;
    const n_out = shape.n_out;

    var psbt = parse(allocator, buf.items) catch {
        ParseMark.mark(.refused);
        return;
    };
    ParseMark.mark(.parsed);
    defer psbt.deinit(allocator);

    // Audit F6 (round-trip half): SPEC.md's own headline guarantee is
    // "`parse` -> `serialize` round-trip byte-exact for ANY validly-shaped
    // PSBT" -- the reachability half of this harness (buildFuzzPsbt +
    // Cursor) was fixed 2026-09-07 (see the corpus test below), but nothing
    // fuzzed this specific claim: every fuzz-generated PSBT that parses
    // must serialize back to EXACTLY the bytes it was parsed from.
    const reser = try serialize(allocator, psbt);
    defer allocator.free(reser);
    if (!std.mem.eql(u8, reser, buf.items)) return error.RoundTripNotByteExact;
    ParseMark.mark(.round_tripped);

    // The typed readers over whatever parse accepted: none may panic, every
    // BIP371 value they hand back has the shape its field promises.
    {
        for (psbt.inputs) |m| {
            var leaves = bip371.inputTapLeafScripts(m);
            while (leaves.next()) |l| {
                if (l.control_block.len < 33 or (l.control_block.len - 33) % 32 != 0) return error.BadControlBlock;
                ParseMark.mark(.tap_field_parsed);
            }
            var pre = inputPreimages(m);
            while (pre.next()) |p| {
                if (p.hash.len != p.kind.hashLen()) return error.BadPreimageHash;
                _ = preimageMatches(p.kind, p.hash, p.preimage);
            }
            for (m.records) |r| {
                if (r.keytype == input_key.TAP_BIP32_DERIVATION) {
                    const d = bip371.inputTapBip32Derivation(m, r.keydata[0..32].*) orelse return error.ValidatedDerivationUnreadable;
                    for (0..d.leafHashCount()) |k| _ = d.leafHash(k);
                    for (0..d.path.len()) |k| _ = d.path.at(k);
                }
                if (r.keytype == input_key.TAP_SCRIPT_SIG) _ = bip371.inputTapScriptSig(m, r.keydata[0..32].*, r.keydata[32..64].*);
            }
            _ = bip371.inputTapInternalKey(m);
            _ = bip371.inputTapMerkleRoot(m);
        }
        for (psbt.outputs) |m| {
            if (bip371.outputTapTree(m)) |t| {
                var tree = t;
                var leaves: usize = 0;
                while (tree.next()) |_| leaves += 1;
                if (leaves == 0) return error.ValidatedTreeEmpty;
                ParseMark.mark(.tap_field_parsed);
            } else if (m.find(output_key.TAP_TREE) != null) return error.ValidatedTreeUnreadable;
            _ = bip371.outputTapInternalKey(m);
        }
        ParseMark.mark(.typed_walked);
    }

    // The Creator over the parsed transaction: what it builds must parse back.
    if (n_in > 0) {
        var arena0 = std.heap.ArenaAllocator.init(allocator);
        defer arena0.deinit();
        const a0 = arena0.allocator();
        const utx = try psbt.unsignedTx(a0);
        var created = try fromUnsignedTx(a0, utx);
        try setInputSighashType(a0, &created, 0, 1);
        const cbytes = try serialize(a0, created);
        var cback = try parse(a0, cbytes);
        defer cback.deinit(a0);
        if (cback.inputs.len != n_in or cback.outputs.len != n_out) return error.CreatorShapeChanged;
        ParseMark.mark(.created);
    }

    // `decodeWitnessStack` driven directly as well: it is public, it is
    // documented as untrusted-input, and reaching it only through a PSBT that
    // parses would leave most of its own error paths behind a second gate.
    {
        var wbuf: [96]u8 = undefined;
        const wlen: usize = cur.ranged(0, @intCast(wbuf.len));
        for (wbuf[0..wlen]) |*b| b.* = cur.byte();
        // Half the time a well-formed stack built from the drawn octets
        // (random octets almost never form one): the decoder must then hand
        // every item back.
        var enc: []u8 = &.{};
        defer allocator.free(enc);
        var input: []const u8 = wbuf[0..wlen];
        if (cur.byte() & 1 == 1) {
            const cut1 = cur.ranged(0, @intCast(wlen));
            const cut2 = cur.ranged(@intCast(cut1), @intCast(wlen));
            const items = [_][]const u8{ wbuf[0..cut1], wbuf[cut1..cut2], wbuf[cut2..wlen] };
            enc = try encodeWitnessStack(allocator, items[0..cur.ranged(1, 3)]);
            input = enc;
        }
        if (decodeWitnessStack(allocator, input)) |stack| {
            defer allocator.free(stack);
            // Every item is a subslice of the value it was decoded from, and
            // the stack cannot claim more items than there were octets.
            ParseMark.mark(.witness_decoded);
            if (stack.len > input.len) return error.MoreItemsThanOctets;
            for (stack) |item| {
                const off = @intFromPtr(item.ptr) - @intFromPtr(input.ptr);
                if (off > input.len or item.len > input.len - off) return error.ItemOutsideValue;
            }
        } else |_| {}
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var ps = parse(a, buf.items) catch return;
    defer ps.deinit(a);

    if (finalize(a, ps, .{})) |results| {
        if (results.len != n_in) return error.FinalizeResultCountMismatch;
        ParseMark.mark(.finalized);
    } else |_| {}

    if (extract(a, ps)) |tx| {
        // The extractor splices signatures into the unsigned transaction; it
        // must not invent or drop inputs or outputs while doing it.
        if (tx.vin.len != n_in) return error.ExtractChangedInputCount;
        if (tx.vout.len != n_out) return error.ExtractChangedOutputCount;
        if (tx.has_witness and tx.witness.len != n_in) return error.WitnessCountMismatch;
        ParseMark.mark(.extracted);
    } else |_| {}
}

test "corpus: every script builds a distinct PSBT, and the map/record counts are pinned" {
    // ⭐ Built through `buildFuzzPsbt`, the same call the harness makes: a
    // guard measuring a different generator is not a guard.
    //
    // ⚠ For a generator harness "it parsed" is the wrong number: the collapsed
    // generator's one PSBT parses perfectly well — it is a valid, empty,
    // 0-input/0-output document, so a `parsed > 0` guard would have read 100%
    // while nothing was being generated. The numbers that carry information
    // are how many DISTINCT documents the corpus produces and how many input
    // maps, output maps and records they contain — all pinned at 1, 0, 0 and 1
    // by the collapsed draws.
    const allocator = testing.allocator;
    var distinct: usize = 0;
    var input_maps: usize = 0;
    var output_maps: usize = 0;
    var records: usize = 0;
    var finalized: usize = 0;
    var seen: [psbt_seeds.len]std.ArrayList(u8) = undefined;
    defer for (seen[0..distinct]) |*b| b.deinit(allocator);

    for (psbt_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [512]u8 = undefined;
        const n: usize = smith.slice(&script);
        var cur: tkfuzz.Cursor = .{ .bytes = script[0..n] };

        var buf: std.ArrayList(u8) = .empty;
        const shape = buildFuzzPsbt(&buf, allocator, &cur) catch {
            buf.deinit(allocator);
            continue;
        };
        input_maps += shape.n_in;
        output_maps += shape.n_out;

        if (parse(allocator, buf.items)) |p| {
            var psbt = p;
            defer psbt.deinit(allocator);
            records += psbt.global.records.len;
            for (psbt.inputs) |m| records += m.records.len;
            for (psbt.outputs) |m| records += m.records.len;

            var arena = std.heap.ArenaAllocator.init(allocator);
            defer arena.deinit();
            var ps = parse(arena.allocator(), buf.items) catch unreachable;
            defer ps.deinit(arena.allocator());
            if (finalize(arena.allocator(), ps, .{})) |_| {
                finalized += 1;
            } else |_| {}
        } else |_| {}

        var already = false;
        for (seen[0..distinct]) |s| {
            if (std.mem.eql(u8, s.items, buf.items)) already = true;
        }
        if (already) {
            buf.deinit(allocator);
        } else {
            seen[distinct] = buf;
            distinct += 1;
        }
    }
    // Measured 2026-09-07: with every choice drawn from `smith`, this
    // generator produced exactly 1 PSBT — magic, an UNSIGNED_TX over a
    // 0-input/0-output transaction, a map terminator — with 0 input maps, 0
    // output maps and 1 record, for every input it ever ran. After:
    try testing.expectEqual(@as(usize, 10), distinct);
    try testing.expectEqual(@as(usize, 17), input_maps);
    try testing.expectEqual(@as(usize, 13), output_maps);
    // 2026-11-13: 3 -> 4 -- the shaped BIP371 record (`appendShapedRecord`) lands in one of the corpus PSBTs.
    try testing.expectEqual(@as(usize, 4), records);
    try testing.expectEqual(@as(usize, 2), finalized);
}

// ── A1 audit F3/F8: guards with no teeth ────────────────────────────────
//
// `decodeWitnessUtxoValue`'s two bounds checks and `requireFixedValueLen`/
// `requireBip32ValueShape` (wired into `validateInputMap`/`validateGlobalMap`/
// `validateOutputMap` above) all existed in the tree already -- what was
// missing was a test that would notice their removal. Each test below
// mirrors one specific mutation the audit ran by hand and found survived
// 49/49 green.

test "hostile: WITNESS_UTXO value shorter than the 8-byte amount is rejected, not sliced OOB (A1 F3, isolates M28)" {
    try testing.expectError(error.Truncated, decodeWitnessUtxoValue(&.{ 0x01, 0x02, 0x03 }));
}

test "hostile: WITNESS_UTXO script length claiming ~2^64 bytes is rejected, not overflowed (A1 F3, isolates M11b)" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    var amt: [8]u8 = undefined;
    std.mem.writeInt(i64, &amt, 1000, .little);
    try buf.appendSlice(testing.allocator, &amt);
    try buf.append(testing.allocator, 0xff); // CompactSize 9-byte form
    try buf.appendSlice(testing.allocator, &(@as([8]u8, @splat(0xff)))); // declares len = 2^64-1
    try testing.expectError(error.Truncated, decodeWitnessUtxoValue(buf.items));
}

test "hostile: SIGHASH_TYPE value length != 4 is rejected (A1 F8, isolates requireFixedValueLen)" {
    var recs = [_]Record{
        .{ .keytype = input_key.SIGHASH_TYPE, .keydata = &.{}, .value = &.{ 0x01, 0x00, 0x00 } }, // 3 bytes, not 4
    };
    const bad: Map = .{ .records = &recs };
    try testing.expectError(error.InvalidFixedFieldLength, validateInputMap(bad));
}

test "hostile: PSBT_GLOBAL_VERSION value length != 4 is rejected before its contents are even read (A1 F8, isolates requireFixedValueLen)" {
    var recs = [_]Record{
        .{ .keytype = global_key.VERSION, .keydata = &.{}, .value = &.{ 0x00, 0x00 } }, // 2 bytes, not 4
    };
    const bad: Map = .{ .records = &recs };
    try testing.expectError(error.InvalidFixedFieldLength, validateGlobalMap(bad));
}

test "hostile: BIP32_DERIVATION value whose length isn't 4 + 4k is rejected (A1 F8, isolates requireBip32ValueShape)" {
    const pubkey = [_]u8{0x02} ++ @as([32]u8, @splat(0xaa));
    var recs = [_]Record{
        // Fingerprint (4B) + one path element (4B) + 2 stray bytes = 10, not 4+4k.
        .{ .keytype = input_key.BIP32_DERIVATION, .keydata = &pubkey, .value = &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },
    };
    const bad: Map = .{ .records = &recs };
    try testing.expectError(error.InvalidFixedFieldLength, validateInputMap(bad));
}

// ── mutation run 2026-10-05: edges the tests above left unpinned ─────────

test "WITNESS_UTXO: 7 octets is Truncated; a script followed by stray octets is TrailingBytes" {
    try testing.expectError(error.Truncated, decodeWitnessUtxoValue(&(@as([7]u8, @splat(0)))));
    const ok = @as([8]u8, @splat(0)) ++ [_]u8{ 0x01, 0x51 };
    try testing.expectEqual(@as(usize, 1), (try decodeWitnessUtxoValue(&ok)).script_pubkey.len);
    try testing.expectError(error.TrailingBytes, decodeWitnessUtxoValue(&(ok ++ [_]u8{0x00})));
}

test "PARTIAL_SIG keydata: 33 and 65 octets accepted, 64 refused; SIGHASH_TYPE of 5 octets refused" {
    const sig = [_]u8{0x30};
    const key = @as([65]u8, @splat(0x04));
    for ([_]usize{ 33, 65 }) |n| {
        var recs = [_]Record{.{ .keytype = input_key.PARTIAL_SIG, .keydata = key[0..n], .value = &sig }};
        try validateInputMap(.{ .records = &recs });
    }
    var bad_key = [_]Record{.{ .keytype = input_key.PARTIAL_SIG, .keydata = key[0..64], .value = &sig }};
    try testing.expectError(error.InvalidPubkeyLength, validateInputMap(.{ .records = &bad_key }));
    var long_sighash = [_]Record{.{ .keytype = input_key.SIGHASH_TYPE, .keydata = &.{}, .value = &.{ 1, 0, 0, 0, 0 } }};
    try testing.expectError(error.InvalidFixedFieldLength, validateInputMap(.{ .records = &long_sighash }));
}

test "global XPUB: a value that is not fingerprint + 4k octets is refused" {
    var recs = [_]Record{.{ .keytype = global_key.XPUB, .keydata = &(@as([78]u8, @splat(0))), .value = &(@as([10]u8, @splat(0))) }};
    try testing.expectError(error.InvalidFixedFieldLength, validateGlobalMap(.{ .records = &recs }));
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "hash flooding: a map's duplicate check and the combiner take n log n comparisons" {
    const gpa = std.testing.allocator;
    const n = 4096;
    var map: std.ArrayList(u8) = .empty;
    defer map.deinit(gpa);
    // One map of unknown records, keys in an order a sort cannot use.
    for (0..n) |i| {
        var rec: [5]u8 = .{ 3, 0xf0, 0, 0, 0 };
        std.mem.writeInt(u16, rec[2..4], @intCast((i * 2053) % n), .big);
        try map.appendSlice(gpa, &rec); // keylen 3, key, vallen 0
    }
    try map.append(gpa, 0);

    test_compares = 0;
    var offset: usize = 0;
    var m = try parseMap(gpa, map.items, &offset);
    defer m.deinit(gpa);
    try std.testing.expectEqual(@as(usize, n), m.records.len);
    // log2(4096) = 12
    try std.testing.expect(test_compares >= n - 1 and test_compares <= 2 * 12 * n);

    test_compares = 0;
    var merged = try mergeMaps(gpa, m, m);
    defer merged.deinit(gpa);
    try std.testing.expectEqual(@as(usize, n), merged.records.len);
    try std.testing.expect(test_compares >= n - 1 and test_compares <= 4 * 13 * n);
}

test "parse: a repeated key is reported ahead of a later defect of the same map" {
    const gpa = std.testing.allocator;
    // Two records with key 0xf0, then a record cut off inside its value.
    const bytes = [_]u8{ 1, 0xf0, 0, 1, 0xf0, 0, 1, 0xf1, 9 };
    var offset: usize = 0;
    try std.testing.expectError(error.DuplicateKey, parseMap(gpa, &bytes, &offset));
    offset = 0;
    try std.testing.expectError(error.DuplicateKey, parseMap(gpa, bytes[0..6], &offset));
}

test "parseMap: running out of memory past a repeated key reports OutOfMemory" {
    const gpa = std.testing.allocator;
    var map: std.ArrayList(u8) = .empty;
    defer map.deinit(gpa);
    // Two records with one key, then enough others to make the lists grow.
    for (0..200) |i| try map.appendSlice(gpa, &.{ 2, 0xf0, @intCast(i -| 1), 0 });
    try map.append(gpa, 0);
    var saw_induced = false;
    for (0..64) |fail_index| {
        var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_index });
        var offset: usize = 0;
        const result = parseMap(failing.allocator(), map.items, &offset);
        if (failing.has_induced_failure) {
            saw_induced = true;
            try std.testing.expectError(error.OutOfMemory, result);
        } else try std.testing.expectError(error.DuplicateKey, result);
    }
    try std.testing.expect(saw_induced);
}

test "mergeMaps keeps every record of the first map" {
    const a = std.testing.allocator;
    var ra = [_]Record{ .{ .keytype = 5, .keydata = &.{}, .value = &.{1} }, .{ .keytype = 5, .keydata = &.{}, .value = &.{2} } };
    var rb = [_]Record{.{ .keytype = 5, .keydata = &.{}, .value = &.{3} }};
    var merged = try mergeMaps(a, .{ .records = &ra }, .{ .records = &rb });
    defer merged.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), merged.records.len);
}
